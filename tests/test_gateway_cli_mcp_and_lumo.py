"""Unit, rollback, MCP annotation, and Hypothesis tests for ``conduit.gateway``."""

import asyncio
import email.message
import email.policy
import io
import shutil
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from alloy.domain import encode_jcs_arbitrary
from augur.domain import MutationPosture
from bedrock.aws import (
    DynamoAttrValue,
    DynamoGetItemEnvelope,
    DynamoOperationalStateStore,
    DynamoQueryEnvelope,
    S3ArtifactLake,
    S3GetObjectEnvelope,
    S3HeadObjectEnvelope,
)
from bedrock.domain import (
    BoundedCasVersion,
    BoundedInlineStateBytes,
    BoundedKeyPageLimit,
    CasConflictError,
    OperationalStatePort,
    SseAlgorithm,
    VersionedStateRecord,
    compute_sha256_hex,
    parse_credential_vault_uri,
)
from bedrock.local import LocalCasArtifactLake, LocalSqliteStateStore
from hypothesis import given
from hypothesis import strategies as st
from jezz.agents import DynamicGatePort, WorkspaceSandbox
from jezz.codes import GateAttestation
from jezz.codes.permits import GateKind
from jezz.codes.polyglot_ir import InspectedUnit
from jezz.guards import ContainedPath, IdentifierStr, NonNegativeInt, ShortText
from jezz.secrets import EnvVarSecretProvider
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

import conduit.gateway.bedrock_runtime as runtime_mod
import conduit.gateway.mcp_server as mcp_mod
from conduit.discord import DiscordConnector
from conduit.domain import (
    DiscordConnectorConfig,
    FirefoxConnectorConfig,
    ProtonBridgeConfig,
)
from conduit.firefox import FirefoxConnector
from conduit.gateway import (
    CONDUIT_INGEST_WATERMARK_NAMESPACE,
    CliDraftMailReport,
    CliIngestReport,
    ConduitBedrockPortOverrides,
    ConduitCliDependencies,
    ConduitIngestWatermark,
    LumoBundleExportReport,
    build_conduit_mcp_server,
    coalesce_bedrock_manifest_arg,
    export_lumo_integration_bundle,
    persist_conduit_ingest_batch,
    resolve_conduit_bedrock_ports,
    run_conduit_cli,
    seal_conduit_workspace,
    write_sealed_pair_transactional,
)
from conduit.proton import ProtonBridgeConnector, ProtonRuntimeDeps

_PUBLIC_TEST_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIICiTCCAg+gAwIBAgIQH0evqmIAcFBUTAGem2OZKjAKBggqhkjOPQQDAzCBhTEL\n"
    "MAkGA1UEBhMCR0IxGzAZBgNVBAgTEkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UE\n"
    "BxMHU2FsZm9yZDEaMBgGA1UEChMRQ09NT0RPIENBIExpbWl0ZWQxKzApBgNVBAMT\n"
    "IkNPTU9ETyBFQ0MgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMDgwMzA2MDAw\n"
    "MDAwWhcNMzgwMTE4MjM1OTU5WjCBhTELMAkGA1UEBhMCR0IxGzAZBgNVBAgTEkdy\n"
    "ZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UEBxMHU2FsZm9yZDEaMBgGA1UEChMRQ09N\n"
    "T0RPIENBIExpbWl0ZWQxKzApBgNVBAMTIkNPTU9ETyBFQ0MgQ2VydGlmaWNhdGlv\n"
    "biBBdXRob3JpdHkwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQDR3svdcmCFYX7deSR\n"
    "FtSrYpn1PlILBs5BAH+X4QokPB0BBO490o0JlwzgdeT6+3eKKvUDYEs2ixYjFq0J\n"
    "cfRK9ChQtP6IHG4/bC8vCVlbpVsLM5niwz2J+Wos77LTBumjQjBAMB0GA1UdDgQW\n"
    "BBR1cacZSBm8nZ3qQUfflMRId5nTeTAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/\n"
    "BAUwAwEB/zAKBggqhkjOPQQDAwNoADBlAjEA7wNbeqy3eApyt4jf/7VGFAkK+qDm\n"
    "fQjGGoe9GKhzvSbKYAydzpmfz1wPMOG+FDHqAjAU9JM8SaczepBGR7NjfRObTrdv\n"
    "GDeAU/7dIOA1mjbRxwG55tzd8/8dLDoWV9mSOdY=\n"
    "-----END CERTIFICATE-----\n"
)


@dataclass
class _GatewayImapState:
    fetched: list[tuple[str, bytes]] = field(default_factory=list)
    appended: list[tuple[str, bytes]] = field(default_factory=list)


class _GatewayFakeImapTransport:
    """Cohesive in-memory IMAP fake for CLI and MCP tests (LCOM4 == 1)."""

    def __init__(self, state: _GatewayImapState) -> None:
        self._state = state

    def fetch_recent_rfc822(
        self,
        mailbox: str,
        limit: int,
    ) -> tuple[tuple[str, bytes], ...]:
        _ = mailbox
        return tuple(self._state.fetched[:limit])

    def append_draft_rfc822(self, drafts_mailbox: str, rfc822_bytes: bytes) -> str:
        self._state.appended.append((drafts_mailbox, rfc822_bytes))
        return f"uid_cli_{len(self._state.appended)}"


class _HermeticGateRunner(DynamicGatePort):
    """Hermetic DynamicGatePort runner supporting passing and failing modes."""

    def __init__(self, *, should_pass: bool = True) -> None:
        self._should_pass = should_pass

    def run_gates(
        self,
        sandbox: WorkspaceSandbox,
        units: Sequence[InspectedUnit],
    ) -> tuple[GateAttestation, ...]:
        _ = (sandbox, units)
        code = 0 if self._should_pass else 1
        return (
            GateAttestation(
                gate_kind=GateKind.DYNAMIC_SUITE,
                tool_name="pytest",
                exit_code=code,
                passed=self._should_pass,
                checks_executed=12,
                summary="hermetic pytest check",
            ),
            GateAttestation(
                gate_kind=GateKind.STATIC_TYPES,
                tool_name="mypy",
                exit_code=0,
                passed=True,
                checks_executed=12,
                summary="hermetic mypy check",
            ),
        )


class _MockAwsClientError(Exception):
    """Hermetic AWS ClientError double carrying structured Error.Code metadata."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response: Mapping[str, Mapping[str, object]] = {"Error": {"Code": code}}


class _InMemoryS3Client:
    """Minimal boto3 S3 double satisfying S3ArtifactLake without network I/O (LCOM4 == 1)."""

    def __init__(self) -> None:
        self._objects: dict[tuple[str, str], tuple[bytes, str, str, dict[str, str]]] = {}

    def put_object(self, **kwargs: object) -> dict[str, str]:
        bucket = str(kwargs["Bucket"])
        key = str(kwargs["Key"])
        body = kwargs["Body"]
        assert isinstance(body, bytes)
        ctype = str(kwargs.get("ContentType", "application/octet-stream"))
        chk = str(kwargs.get("ChecksumSHA256", ""))
        raw_meta = kwargs.get("Metadata")
        meta = {str(k): str(v) for k, v in raw_meta.items()} if isinstance(raw_meta, dict) else {}
        self._objects[(bucket, key)] = (body, ctype, chk, meta)
        return {"ETag": "mock-etag"}

    def head_object(self, *, Bucket: str, Key: str) -> S3HeadObjectEnvelope:
        entry = self._objects.get((Bucket, Key))
        if entry is None:
            raise _MockAwsClientError("NoSuchKey")
        body, ctype, chk, meta = entry
        return {
            "ContentLength": len(body),
            "ContentType": ctype,
            "ChecksumSHA256": chk,
            "Metadata": meta,
        }

    def get_object(self, *, Bucket: str, Key: str) -> S3GetObjectEnvelope:
        entry = self._objects.get((Bucket, Key))
        if entry is None:
            raise _MockAwsClientError("NoSuchKey")
        body, ctype, chk, meta = entry
        return {
            "Body": io.BytesIO(body),
            "ContentLength": len(body),
            "ContentType": ctype,
            "ChecksumSHA256": chk,
            "Metadata": meta,
        }


class _InMemoryDynamoClient:
    """Minimal boto3 DynamoDB double enforcing conditional CAS expressions (LCOM4 == 1)."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str, str], dict[str, DynamoAttrValue]] = {}

    def get_item(
        self,
        *,
        TableName: str,
        Key: Mapping[str, DynamoAttrValue],
        ConsistentRead: bool = True,
    ) -> DynamoGetItemEnvelope:
        _ = ConsistentRead
        pk = str(Key["pk"].get("S", ""))
        sk = str(Key["sk"].get("S", ""))
        item = self._items.get((TableName, pk, sk))
        return {"Item": item} if item is not None else {}

    def put_item(
        self,
        *,
        TableName: str,
        Item: Mapping[str, DynamoAttrValue],
        ConditionExpression: str,
        ExpressionAttributeNames: Mapping[str, str] | None = None,
        ExpressionAttributeValues: Mapping[str, DynamoAttrValue] | None = None,
    ) -> dict[str, str]:
        _ = ExpressionAttributeNames
        pk = str(Item["pk"].get("S", ""))
        sk = str(Item["sk"].get("S", ""))
        existing = self._items.get((TableName, pk, sk))
        if "attribute_not_exists" in ConditionExpression and existing is not None:
            raise _MockAwsClientError("ConditionalCheckFailedException")
        if "attribute_exists" in ConditionExpression:
            expected_n = (
                str(ExpressionAttributeValues[":expected_ver"].get("N", ""))
                if ExpressionAttributeValues is not None
                else ""
            )
            if existing is None or str(existing["version"].get("N", "")) != expected_n:
                raise _MockAwsClientError("ConditionalCheckFailedException")
        self._items[(TableName, pk, sk)] = dict(Item)
        return {"status": "ok"}

    def query(
        self,
        *,
        TableName: str,
        KeyConditionExpression: str,
        ExpressionAttributeValues: Mapping[str, DynamoAttrValue],
        ScanIndexForward: bool = True,
        Limit: int = 100,
    ) -> DynamoQueryEnvelope:
        _ = (KeyConditionExpression, ScanIndexForward)
        pk = str(ExpressionAttributeValues[":pk"].get("S", ""))
        sk_prefix = str(ExpressionAttributeValues[":sk_prefix"].get("S", ""))
        matched = [
            item
            for (t_name, row_pk, row_sk), item in sorted(self._items.items())
            if t_name == TableName and row_pk == pk and row_sk.startswith(sk_prefix)
        ]
        return {"Items": matched[:Limit]}


class _ConflictingWatermarkStateProxy:
    """OperationalStatePort proxy simulating a concurrent CAS race on put_state_cas."""

    def __init__(self, inner: OperationalStatePort) -> None:
        self._inner = inner

    def get_state(
        self,
        namespace: IdentifierStr,
        state_key: IdentifierStr,
    ) -> VersionedStateRecord | None:
        return self._inner.get_state(namespace, state_key)

    def put_state_cas(
        self,
        namespace: IdentifierStr,
        state_key: IdentifierStr,
        payload_bytes: BoundedInlineStateBytes,
        *,
        expected_version: BoundedCasVersion,
        updated_at_epoch_ms: NonNegativeInt,
        spill_artifact_uri: ShortText | None = None,
    ) -> VersionedStateRecord:
        self._inner.put_state_cas(
            namespace,
            state_key,
            b'{"competing":"writer"}',
            expected_version=expected_version,
            updated_at_epoch_ms=updated_at_epoch_ms,
        )
        return self._inner.put_state_cas(
            namespace,
            state_key,
            payload_bytes,
            expected_version=expected_version,
            updated_at_epoch_ms=updated_at_epoch_ms,
            spill_artifact_uri=spill_artifact_uri,
        )

    def list_namespace_keys(
        self,
        namespace: IdentifierStr,
        *,
        limit: BoundedKeyPageLimit = 100,
    ) -> tuple[IdentifierStr, ...]:
        return self._inner.list_namespace_keys(namespace, limit=limit)


@dataclass(frozen=True)
class _HermeticAwsHarness:
    s3_client: _InMemoryS3Client
    dyn_client: _InMemoryDynamoClient
    bound_buckets: list[str]
    bound_tables: list[str]


def _lake_for_harness(
    harness: _HermeticAwsHarness,
    bucket_name: str,
    key_prefix: str = "conduit-cas",
) -> S3ArtifactLake:
    return S3ArtifactLake(
        bucket_name,
        key_prefix=key_prefix,
        region_name="us-west-2",
        timeout_sec=20,
        client=harness.s3_client,
    )


def _store_for_harness(
    harness: _HermeticAwsHarness,
    table_name: str,
) -> DynamoOperationalStateStore:
    return DynamoOperationalStateStore(
        table_name,
        region_name="us-west-2",
        timeout_sec=20,
        client=harness.dyn_client,
    )


def _setup_gateway_connectors(
    tmp_path: Path,
    imap_state: _GatewayImapState,
) -> tuple[LocalSqliteStateStore, ProtonRuntimeDeps, tuple[object, ...]]:
    store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "gw_state.db"))
    cert_cp = ContainedPath.from_parts(tmp_path, "bridge_ca.pem")
    cert_cp.resolved_path.write_text(_PUBLIC_TEST_CA_PEM, encoding="utf-8")

    ff_dir = ContainedPath.from_parts(tmp_path, "ff_profile")
    ff_dir.resolved_path.mkdir(parents=True, exist_ok=True)
    firefox = FirefoxConnector(FirefoxConnectorConfig(profile_root=ff_dir))

    secrets = EnvVarSecretProvider(
        environ={
            "DISCORD_BOT_TOKEN": "synthetic_discord_cred",
            "PROTON_BRIDGE_USER": "user@proton.local",
            "PROTON_BRIDGE_PASS": "synthetic_proton_cred",
        }
    )
    discord = DiscordConnector(
        DiscordConnectorConfig(
            guild_id="1450000000000000001",
            allowlisted_channel_ids=("1450000000000000010",),
            credential_ref=parse_credential_vault_uri("env://DISCORD_BOT_TOKEN"),
        ),
        state_store=store,
        secret_provider=secrets,
    )
    p_deps = ProtonRuntimeDeps(
        secret_provider=secrets,
        imap_transport=_GatewayFakeImapTransport(imap_state),
    )
    proton = ProtonBridgeConnector(
        ProtonBridgeConfig(
            bridge_cert_path=cert_cp,
            username_ref=parse_credential_vault_uri("env://PROTON_BRIDGE_USER"),
            credential_ref=parse_credential_vault_uri("env://PROTON_BRIDGE_PASS"),
        ),
        state_store=store,
        deps=p_deps,
    )
    return store, p_deps, (firefox, discord, proton)


async def _verify_mcp_annotations_and_pruning(connectors: tuple[object, ...]) -> None:
    typed_conns = tuple(
        c
        for c in connectors
        if isinstance(c, FirefoxConnector | DiscordConnector | ProtonBridgeConnector)
    )
    server = build_conduit_mcp_server(
        connectors=typed_conns,
        session_ceiling=MutationPosture.GATED_WRITE,
    )
    tools = {t.name: t for t in await server.list_tools()}
    assert "discord_post_message" not in tools
    assert "discord_stage_draft" in tools
    assert "proton_create_draft" in tools
    assert "firefox_search_places" in tools

    ro_tools = {
        "conduit_list_capabilities",
        "firefox_search_places",
        "firefox_list_open_tabs",
        "discord_read_channel_messages",
        "discord_search_channel_messages",
        "proton_list_messages",
        "proton_search_messages",
    }
    stateful_tools = {
        "conduit_ingest_connector",
        "discord_stage_draft",
        "proton_create_draft",
    }
    for name in ro_tools:
        ann = tools[name].annotations
        assert ann is not None and ann.read_only_hint is True and ann.destructive_hint is False
    for name in stateful_tools:
        ann = tools[name].annotations
        assert ann is not None and ann.read_only_hint is False and ann.destructive_hint is False

    ro_server = build_conduit_mcp_server(
        connectors=typed_conns,
        session_ceiling=MutationPosture.READ_ONLY,
    )
    ro_names = {t.name for t in await ro_server.list_tools()}
    assert "proton_create_draft" not in ro_names
    assert "discord_stage_draft" not in ro_names

    await server.call_tool("conduit_list_capabilities", {})
    await server.call_tool(
        "conduit_ingest_connector",
        {"connector_id": "proton_bridge", "limit": 5},
    )
    with pytest.raises(ToolError):
        await server.call_tool("conduit_ingest_connector", {"connector_id": "unknown"})


@pytest.mark.asyncio
async def test_conduit_cli_dry_run_mcp_annotations_and_lumo_bundle(tmp_path: Path) -> None:
    """Verify dry-run CLI defaults, ContainedPath escape bans, MCP annotations, & Lumo bundle."""
    imap_state = _GatewayImapState()
    store, p_deps, connectors = _setup_gateway_connectors(tmp_path, imap_state)
    await _verify_mcp_annotations_and_pruning(connectors)

    typed_conns = tuple(
        c
        for c in connectors
        if isinstance(c, FirefoxConnector | DiscordConnector | ProtonBridgeConnector)
    )
    cli_deps = ConduitCliDependencies(
        state_store=store,
        connectors=typed_conns,
        proton_deps=p_deps,
    )

    out_dry, err_dry = io.StringIO(), io.StringIO()
    rc_dry = run_conduit_cli(
        (
            "draft-mail",
            "--to",
            "peer@example.org",
            "--subject",
            "Dry Run Check",
            "--body",
            "Preview only",
            "--bridge-cert",
            "bridge_ca.pem",
        ),
        stdout=out_dry,
        stderr=err_dry,
        workspace_root=tmp_path,
        deps=cli_deps,
    )
    assert rc_dry == 0
    parsed_dry = CliDraftMailReport.model_validate_json(out_dry.getvalue())
    assert parsed_dry.dry_run is True
    assert parsed_dry.receipt is None
    assert imap_state.appended == []

    out_app, err_app = io.StringIO(), io.StringIO()
    rc_app = run_conduit_cli(
        (
            "draft-mail",
            "--to",
            "peer@example.org",
            "--subject",
            "Applied Draft",
            "--body",
            "Appended to Drafts",
            "--bridge-cert",
            "bridge_ca.pem",
            "--apply",
        ),
        stdout=out_app,
        stderr=err_app,
        workspace_root=tmp_path,
        deps=cli_deps,
    )
    assert rc_app == 0
    parsed_app = CliDraftMailReport.model_validate_json(out_app.getvalue())
    assert parsed_app.dry_run is False
    assert parsed_app.receipt is not None
    assert len(imap_state.appended) == 1

    _verify_cli_on_demand_ingest_and_errors(tmp_path, p_deps)
    _verify_cli_lumo_bundle_and_escape_rejection(tmp_path, cli_deps)


def _verify_cli_on_demand_ingest_and_errors(
    tmp_path: Path,
    p_deps: ProtonRuntimeDeps,
) -> None:
    no_pre_deps = ConduitCliDependencies(proton_deps=p_deps)
    out_p, err_p = io.StringIO(), io.StringIO()
    rc_p = run_conduit_cli(
        ("ingest", "--connector", "proton_bridge", "--proton-cert", "bridge_ca.pem"),
        stdout=out_p,
        stderr=err_p,
        workspace_root=tmp_path,
        deps=no_pre_deps,
    )
    assert rc_p == 0
    assert CliIngestReport.model_validate_json(out_p.getvalue()).envelopes_ingested == 0

    out_ff, err_ff = io.StringIO(), io.StringIO()
    rc_ff = run_conduit_cli(
        ("ingest", "--connector", "firefox", "--firefox-root", "ff_profile"),
        stdout=out_ff,
        stderr=err_ff,
        workspace_root=tmp_path,
        deps=no_pre_deps,
    )
    assert rc_ff == 0

    out_miss, err_miss = io.StringIO(), io.StringIO()
    rc_miss = run_conduit_cli(
        ("ingest", "--connector", "discord"),
        stdout=out_miss,
        stderr=err_miss,
        workspace_root=tmp_path,
        deps=no_pre_deps,
    )
    assert rc_miss == 1
    assert "requires explicit flags" in err_miss.getvalue()

    assert run_conduit_cli(("--help",), stdout=io.StringIO(), stderr=io.StringIO()) == 0
    assert run_conduit_cli(("unknown-cmd",), stdout=io.StringIO(), stderr=io.StringIO()) == 2


def _verify_cli_lumo_bundle_and_escape_rejection(
    tmp_path: Path,
    cli_deps: ConduitCliDependencies,
) -> None:
    out_b_dry, err_b_dry = io.StringIO(), io.StringIO()
    rc_b_dry = run_conduit_cli(
        ("lumo-bundle", "--bundle-dir", "lumo_out"),
        stdout=out_b_dry,
        stderr=err_b_dry,
        workspace_root=tmp_path,
        deps=cli_deps,
    )
    assert rc_b_dry == 0
    b_dry = LumoBundleExportReport.model_validate_json(out_b_dry.getvalue())
    assert b_dry.dry_run is True
    assert not (tmp_path / "lumo_out").exists()

    out_b_app, err_b_app = io.StringIO(), io.StringIO()
    rc_b_app = run_conduit_cli(
        ("lumo-bundle", "--bundle-dir", "lumo_out", "--apply"),
        stdout=out_b_app,
        stderr=err_b_app,
        workspace_root=tmp_path,
        deps=cli_deps,
    )
    assert rc_b_app == 0
    b_app = LumoBundleExportReport.model_validate_json(out_b_app.getvalue())
    assert b_app.dry_run is False
    assert "augur" in b_app.manifest.mcpServers
    assert "conduit" in b_app.manifest.mcpServers
    assert "read_only" in b_app.manifest.mcpServers["augur"].args
    assert "draft_only" in b_app.manifest.mcpServers["conduit"].args
    assert (tmp_path / "lumo_out" / "mcp_servers.json").is_file()

    out_esc, err_esc = io.StringIO(), io.StringIO()
    rc_esc = run_conduit_cli(
        ("lumo-bundle", "--bundle-dir", "../outside_escape", "--apply"),
        stdout=out_esc,
        stderr=err_esc,
        workspace_root=tmp_path,
        deps=cli_deps,
    )
    assert rc_esc == 1
    assert "conduit error:" in err_esc.getvalue()

    out_abs, err_abs = io.StringIO(), io.StringIO()
    rc_abs = run_conduit_cli(
        ("lumo-bundle", "--workspace-anchor", str(tmp_path)),
        stdout=out_abs,
        stderr=err_abs,
        workspace_root=tmp_path,
        deps=cli_deps,
    )
    assert rc_abs == 1


def _seed_mcp_autodiscovery_workspace(mcp_ws: Path) -> None:
    conduit_dir = ContainedPath.from_parts(mcp_ws, ".conduit").resolved_path
    conduit_dir.mkdir(parents=True, exist_ok=True)
    ContainedPath.from_parts(mcp_ws, ".conduit/firefox").resolved_path.mkdir(exist_ok=True)
    ContainedPath.from_parts(mcp_ws, ".conduit/bridge.pem").resolved_path.write_text(
        _PUBLIC_TEST_CA_PEM,
        encoding="utf-8",
    )
    ContainedPath.from_parts(mcp_ws, ".conduit/connectors.toml").resolved_path.write_text(
        '[discord]\nguild_id = "1450000000000000001"\nchannels = ["1450000000000000010"]\n',
        encoding="utf-8",
    )


def _verify_mcp_cli_flag_overrides(
    tmp_path: Path,
    captured: list[MCPServer[object]],
    p_deps: ProtonRuntimeDeps,
) -> None:
    custom_dir = ContainedPath.from_parts(tmp_path, "custom_mcp").resolved_path
    custom_dir.mkdir(parents=True, exist_ok=True)
    ContainedPath.from_parts(custom_dir, "ff_alt/sub_prof").resolved_path.mkdir(parents=True)
    ContainedPath.from_parts(custom_dir, "alt_bridge.pem").resolved_path.write_text(
        _PUBLIC_TEST_CA_PEM,
        encoding="utf-8",
    )
    ContainedPath.from_parts(custom_dir, "custom.toml").resolved_path.write_text(
        '[firefox]\nroot = "ignored_by_cli"\n[proton]\nport = 1999\n',
        encoding="utf-8",
    )
    out, err = io.StringIO(), io.StringIO()
    rc = run_conduit_cli(
        (
            "mcp",
            "--root",
            "custom_mcp",
            "--posture",
            "draft_only",
            "--config",
            "custom.toml",
            "--firefox-root",
            "ff_alt",
            "--firefox-profile",
            "sub_prof",
            "--discord-guild-id",
            "1450000000000000001",
            "--discord-channel",
            "1450000000000000010",
            "--discord-credential-uri",
            "env://DISCORD_BOT_TOKEN",
            "--proton-cert",
            "alt_bridge.pem",
            "--proton-port",
            "1143",
            "--proton-user-uri",
            "env://PROTON_BRIDGE_USER",
            "--proton-credential-uri",
            "env://PROTON_BRIDGE_PASS",
        ),
        stdout=out,
        stderr=err,
        workspace_root=tmp_path,
        deps=ConduitCliDependencies(proton_deps=p_deps),
    )
    assert rc == 0, err.getvalue()
    server = captured[-1]
    names = {t.name for t in asyncio.run(server.list_tools())}
    assert {"firefox_search_places", "discord_stage_draft", "proton_create_draft"} <= names
    asyncio.run(server.call_tool("firefox_search_places", {"query": ""}))
    asyncio.run(
        server.call_tool(
            "conduit_ingest_connector",
            {"connector_id": "proton_bridge", "limit": 5},
        )
    )


def _verify_mcp_config_errors_and_injected_precedence(
    tmp_path: Path,
    captured: list[MCPServer[object]],
) -> None:
    ff_only_dir = ContainedPath.from_parts(tmp_path, "ff_only").resolved_path
    ff_only_dir.mkdir(exist_ok=True)
    only_ff = FirefoxConnector(
        FirefoxConnectorConfig(profile_root=ContainedPath.from_parts(tmp_path, "ff_only"))
    )
    rc_inj = run_conduit_cli(
        ("mcp", "--root", ".", "--posture", "read_only"),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        workspace_root=tmp_path,
        deps=ConduitCliDependencies(connectors=(only_ff,)),
    )
    assert rc_inj == 0
    inj_names = {t.name for t in asyncio.run(captured[-1].list_tools())}
    assert "firefox_search_places" in inj_names
    assert "discord_read_channel_messages" not in inj_names

    for bad_argv in (
        ("mcp", "--config", "../escape.toml"),
        ("mcp", "--config", "nonexistent.toml"),
        ("mcp", "--discord-guild-id", "1450000000000000001"),
    ):
        err = io.StringIO()
        rc_bad = run_conduit_cli(
            bad_argv,
            stdout=io.StringIO(),
            stderr=err,
            workspace_root=tmp_path,
            deps=None,
        )
        assert rc_bad == 1
        assert "conduit error:" in err.getvalue()


def test_conduit_mcp_cli_toml_connector_wiring_and_autodiscovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify conduit mcp constructs TOML, CLI, and auto-discovered connectors (INV-015)."""
    captured_servers: list[MCPServer[object]] = []

    async def _capture_stdio(self: MCPServer[object]) -> None:
        captured_servers.append(self)

    monkeypatch.setattr(MCPServer, "run_stdio_async", _capture_stdio)

    auto_ws = ContainedPath.from_parts(tmp_path, "auto_ws").resolved_path
    auto_ws.mkdir()
    _seed_mcp_autodiscovery_workspace(auto_ws)

    out, err = io.StringIO(), io.StringIO()
    rc = run_conduit_cli(
        ("mcp", "--root", "auto_ws", "--posture", "draft_only"),
        stdout=out,
        stderr=err,
        workspace_root=tmp_path,
        deps=None,
    )
    assert rc == 0, err.getvalue()
    assert len(captured_servers) == 1
    auto_names = {t.name for t in asyncio.run(captured_servers[-1].list_tools())}
    expected_tools = {
        "conduit_list_capabilities",
        "conduit_ingest_connector",
        "firefox_search_places",
        "firefox_list_open_tabs",
        "discord_read_channel_messages",
        "discord_search_channel_messages",
        "discord_stage_draft",
        "proton_list_messages",
        "proton_search_messages",
        "proton_create_draft",
    }
    assert expected_tools <= auto_names
    assert "discord_post_message" not in auto_names

    _, p_deps, _ = _setup_gateway_connectors(tmp_path, _GatewayImapState())
    _verify_mcp_cli_flag_overrides(tmp_path, captured_servers, p_deps)
    _verify_mcp_config_errors_and_injected_precedence(tmp_path, captured_servers)


def _mirror_repo_into_tmp(repo_root: Path, dest_root: Path) -> None:
    shutil.copytree(
        ContainedPath.from_parts(repo_root, "src").resolved_path,
        ContainedPath.from_parts(dest_root, "src").resolved_path,
    )
    shutil.copytree(
        ContainedPath.from_parts(repo_root, "tests").resolved_path,
        ContainedPath.from_parts(dest_root, "tests").resolved_path,
    )
    shutil.copy2(
        ContainedPath.from_parts(repo_root, "pyproject.toml").resolved_path,
        ContainedPath.from_parts(dest_root, "pyproject.toml").resolved_path,
    )
    jezz_dir = ContainedPath.from_parts(dest_root, ".jezz")
    jezz_dir.resolved_path.mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        ContainedPath.from_parts(repo_root, ".jezz/charter.json").resolved_path,
        ContainedPath.from_parts(dest_root, ".jezz/charter.json").resolved_path,
    )


def test_transactional_sealer_two_file_rollback_and_workspace_seal(tmp_path: Path) -> None:
    """Verify transactional rollback restores BOTH blueprint.json and dossier.json on failure."""
    bp_cp = ContainedPath.from_parts(tmp_path, "blueprint.json")
    ds_cp = ContainedPath.from_parts(tmp_path, "dossier.json")
    bp_cp.resolved_path.write_text('{"prior": "blueprint"}\n', encoding="utf-8")
    ds_cp.resolved_path.write_text('{"prior": "dossier"}\n', encoding="utf-8")

    calls = {"count": 0}

    def _failing_second_write(target: ContainedPath, content: str) -> None:
        calls["count"] += 1
        if calls["count"] == 1:
            target.resolved_path.write_text(content, encoding="utf-8")
            return
        target.resolved_path.write_text("CORRUPTED_PARTIAL", encoding="utf-8")
        msg = "Simulated disk full writing dossier.json"
        raise OSError(msg)

    with pytest.raises(OSError, match="Simulated disk full"):
        write_sealed_pair_transactional(
            bp_cp,
            '{"new": "blueprint"}\n',
            ds_cp,
            '{"new": "dossier"}\n',
            writer_fn=_failing_second_write,
        )

    assert bp_cp.resolved_path.read_text(encoding="utf-8") == '{"prior": "blueprint"}\n'
    assert ds_cp.resolved_path.read_text(encoding="utf-8") == '{"prior": "dossier"}\n'

    fresh_bp = ContainedPath.from_parts(tmp_path, "fresh_bp.json")
    fresh_ds = ContainedPath.from_parts(tmp_path, "fresh_ds.json")
    calls["count"] = 0
    with pytest.raises(OSError, match="Simulated disk full"):
        write_sealed_pair_transactional(
            fresh_bp,
            '{"new": "bp"}\n',
            fresh_ds,
            '{"new": "ds"}\n',
            writer_fn=_failing_second_write,
        )
    assert not fresh_bp.resolved_path.exists()
    assert not fresh_ds.resolved_path.exists()

    mirror_root = ContainedPath.from_parts(tmp_path, "mirror_ws").resolved_path
    mirror_root.mkdir()
    _mirror_repo_into_tmp(Path(__file__).resolve().parents[1], mirror_root)
    with pytest.raises(ValueError, match="failing verification gate"):
        seal_conduit_workspace(
            mirror_root,
            gate_runner=_HermeticGateRunner(should_pass=False),
        )
    seal_deps = ConduitCliDependencies(gate_runner_override=_HermeticGateRunner(should_pass=True))
    out_seal, err_seal = io.StringIO(), io.StringIO()
    rc_seal = run_conduit_cli(
        ("seal", "--output-dir", "sealed_out"),
        stdout=out_seal,
        stderr=err_seal,
        workspace_root=mirror_root,
        deps=seal_deps,
    )
    assert rc_seal == 0, err_seal.getvalue()
    assert (mirror_root / "sealed_out" / "blueprint.json").is_file()
    assert (mirror_root / "sealed_out" / "dossier.json").is_file()


def test_sealer_rollback_oserror_chaining(tmp_path: Path) -> None:
    """Verify rollback OSError is surfaced and chained when snapshot restoration fails."""
    sub = ContainedPath.from_parts(tmp_path, "rollback_fault").resolved_path
    sub.mkdir()
    bp_cp = ContainedPath.from_parts(sub, "blueprint.json")
    ds_cp = ContainedPath.from_parts(sub, "dossier.json")
    bp_cp.resolved_path.write_text('{"prior": 1}\n', encoding="utf-8")

    def _replace_with_dir_and_fail(target: ContainedPath, _content: str) -> None:
        target.resolved_path.unlink(missing_ok=True)
        target.resolved_path.mkdir(exist_ok=True)
        msg = "Primary write failure with directory obstruction"
        raise RuntimeError(msg)

    with pytest.raises(OSError) as exc_info:
        write_sealed_pair_transactional(
            bp_cp,
            '{"new": 1}\n',
            ds_cp,
            '{"new": 2}\n',
            writer_fn=_replace_with_dir_and_fail,
        )
    assert isinstance(exc_info.value.__cause__, RuntimeError)


@given(
    anchor=st.from_regex(r"^\.|[a-z][a-z0-9_-]{0,15}$", fullmatch=True),
)
def test_lumo_bundle_manifest_determinism_and_zero_home_paths_property(
    anchor: str,
) -> None:
    """Property: Lumo bundle dry-run manifest is deterministic and contains zero home paths."""
    base = Path(__file__).resolve().parent
    dummy_bundle = ContainedPath.from_parts(base, ".lumo_prop_preview")
    rep_1 = export_lumo_integration_bundle(
        dummy_bundle,
        apply=False,
        workspace_rel_anchor=anchor,
    )
    rep_2 = export_lumo_integration_bundle(
        dummy_bundle,
        apply=False,
        workspace_rel_anchor=anchor,
    )
    assert rep_1.manifest_sha256 == rep_2.manifest_sha256
    serialized = rep_1.manifest.model_dump_json()
    assert str(Path.home()) not in serialized


def _write_bedrock_manifest(
    root: Path,
    rel_path: str,
    bucket_name: str,
    table_name: str,
) -> ContainedPath:
    target = ContainedPath.from_parts(root, rel_path)
    target.resolved_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_toml = "\n".join(
        (
            'schema_version = "1.0"',
            'aws_region = "us-west-2"',
            "timeout_sec = 20",
            "",
            "[lake]",
            f'bucket_name = "{bucket_name}"',
            'key_prefix = "conduit-cas"',
            "enforce_public_access_block = true",
            "enforce_versioning = true",
            'sse_algorithm = "AES256"',
            "",
            "[state]",
            f'table_name = "{table_name}"',
            'billing_mode = "PAY_PER_REQUEST"',
            "deletion_protection = true",
            "",
            "[index]",
            f'storage_uri = "s3://{bucket_name}/lancedb"',
            'table_name = "shared_passages"',
            "",
        )
    )
    target.resolved_path.write_text(manifest_toml, encoding="utf-8")
    return target


def _sample_gateway_rfc822(uid_tag: str, date_header: str) -> bytes:
    crlf_policy = email.policy.default.clone(linesep="\r\n")
    msg = email.message.EmailMessage(policy=crlf_policy)
    msg["From"] = "sender@example.org"
    msg["To"] = "user@proton.local"
    msg["Subject"] = f"Gateway Ingest {uid_tag}"
    msg["Message-ID"] = f"<gw-{uid_tag}@example.org>"
    msg["Date"] = date_header
    msg.set_content(f"Payload body for {uid_tag}")
    return msg.as_bytes()


def _install_hermetic_aws_factories(monkeypatch: pytest.MonkeyPatch) -> _HermeticAwsHarness:
    s3_client = _InMemoryS3Client()
    dyn_client = _InMemoryDynamoClient()
    bound_buckets: list[str] = []
    bound_tables: list[str] = []

    def _s3_factory(
        bucket_name: str,
        *,
        key_prefix: str = "bedrock",
        region_name: str = "us-east-1",
        timeout_sec: int = 15,
        sse_algorithm: SseAlgorithm = "AES256",
    ) -> S3ArtifactLake:
        bound_buckets.append(bucket_name)
        return S3ArtifactLake(
            bucket_name,
            key_prefix=key_prefix,
            region_name=region_name,
            timeout_sec=timeout_sec,
            sse_algorithm=sse_algorithm,
            client=s3_client,
        )

    def _dyn_factory(
        table_name: str,
        *,
        region_name: str = "us-east-1",
        timeout_sec: int = 15,
    ) -> DynamoOperationalStateStore:
        bound_tables.append(table_name)
        return DynamoOperationalStateStore(
            table_name,
            region_name=region_name,
            timeout_sec=timeout_sec,
            client=dyn_client,
        )

    monkeypatch.setattr(runtime_mod, "S3ArtifactLake", _s3_factory)
    monkeypatch.setattr(runtime_mod, "DynamoOperationalStateStore", _dyn_factory)
    return _HermeticAwsHarness(
        s3_client=s3_client,
        dyn_client=dyn_client,
        bound_buckets=bound_buckets,
        bound_tables=bound_tables,
    )


def test_resolve_conduit_bedrock_ports_offline_overrides_and_traversal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify offline .conduit defaults (zero LanceDB), AWS binding, overrides, & '..' ban."""
    assert coalesce_bedrock_manifest_arg(None, None) is None
    assert coalesce_bedrock_manifest_arg(None, "toml_bdk.toml") == "toml_bdk.toml"
    assert coalesce_bedrock_manifest_arg("cli_bdk.toml", "toml_bdk.toml") == "cli_bdk.toml"
    with pytest.raises(ValueError, match="non-empty"):
        coalesce_bedrock_manifest_arg("   ", "toml_bdk.toml")
    with pytest.raises(ValueError, match="non-empty"):
        coalesce_bedrock_manifest_arg(None, "   ")

    offline_ports = resolve_conduit_bedrock_ports(tmp_path)
    assert isinstance(offline_ports.artifact_lake, LocalCasArtifactLake)
    assert isinstance(offline_ports.state_store, LocalSqliteStateStore)
    assert offline_ports.is_aws_backed is False
    assert (tmp_path / ".conduit" / "lake").is_dir()
    assert not (tmp_path / ".conduit" / "lance").exists()

    harness = _install_hermetic_aws_factories(monkeypatch)
    _write_bedrock_manifest(tmp_path, "bedrock.toml", "conduit-rel-lake", "conduit-rel-state")
    abs_cp = _write_bedrock_manifest(
        tmp_path,
        "ops/prod_bedrock.toml",
        "conduit-abs-lake",
        "conduit-abs-state",
    )

    rel_ports = resolve_conduit_bedrock_ports(tmp_path, manifest_path="bedrock.toml")
    assert isinstance(rel_ports.artifact_lake, S3ArtifactLake)
    assert isinstance(rel_ports.state_store, DynamoOperationalStateStore)
    assert rel_ports.is_aws_backed is True
    assert harness.bound_buckets[-1] == "conduit-rel-lake"
    assert harness.bound_tables[-1] == "conduit-rel-state"

    abs_ports = resolve_conduit_bedrock_ports(
        tmp_path,
        manifest_path=str(abs_cp.resolved_path),
        overrides=ConduitBedrockPortOverrides(
            artifact_lake=offline_ports.artifact_lake,
            state_store=offline_ports.state_store,
        ),
    )
    assert abs_ports.is_aws_backed is True
    assert abs_ports.artifact_lake is offline_ports.artifact_lake
    assert abs_ports.state_store is offline_ports.state_store

    with pytest.raises(ValueError, match="traversal"):
        resolve_conduit_bedrock_ports(tmp_path, manifest_path="../escape.toml")
    with pytest.raises(ValueError, match="traversal"):
        resolve_conduit_bedrock_ports(
            tmp_path,
            manifest_path=f"{abs_cp.resolved_path.parent}/../bedrock.toml",
        )


def _verify_cli_manifest_override_and_conflict(
    tmp_path: Path,
    p_deps: ProtonRuntimeDeps,
    harness: _HermeticAwsHarness,
) -> None:
    out_cli = io.StringIO()
    assert (
        run_conduit_cli(
            (
                "ingest",
                "--connector",
                "proton_bridge",
                "--proton-cert",
                "bridge_ca.pem",
                "--bedrock-manifest",
                "cli_bdk.toml",
                "--persist",
            ),
            stdout=out_cli,
            stderr=io.StringIO(),
            workspace_root=tmp_path,
            deps=ConduitCliDependencies(proton_deps=p_deps),
        )
        == 0
    )
    rep_cli = CliIngestReport.model_validate_json(out_cli.getvalue())
    assert rep_cli.persisted_artifact_uri is not None
    assert rep_cli.persisted_artifact_uri.startswith("s3://conduit-cli-lake/")
    assert (
        _store_for_harness(harness, "conduit-cli-state").get_state(
            CONDUIT_INGEST_WATERMARK_NAMESPACE,
            "proton_bridge",
        )
        is not None
    )

    race_store = _ConflictingWatermarkStateProxy(_store_for_harness(harness, "conduit-race-state"))
    race_ports = resolve_conduit_bedrock_ports(
        tmp_path,
        overrides=ConduitBedrockPortOverrides(
            artifact_lake=_lake_for_harness(harness, "conduit-race-lake"),
            state_store=race_store,
        ),
    )
    with pytest.raises(CasConflictError):
        persist_conduit_ingest_batch("proton_bridge", (), race_ports)

    err_race = io.StringIO()
    rc_race = run_conduit_cli(
        (
            "ingest",
            "--connector",
            "proton_bridge",
            "--proton-cert",
            "bridge_ca.pem",
            "--persist",
        ),
        stdout=io.StringIO(),
        stderr=err_race,
        workspace_root=tmp_path,
        deps=ConduitCliDependencies(
            artifact_lake=_lake_for_harness(harness, "conduit-race-lake"),
            state_store=race_store,
            proton_deps=p_deps,
        ),
    )
    assert rc_race == 1
    assert "conduit error:" in err_race.getvalue()


def _advance_synthetic_watermark(tmp_path: Path, rep_1: CliIngestReport) -> None:
    newer_core = rep_1.envelopes[0].core_event.model_copy(
        update={"source_event_at": "2026-12-24T15:00:00.000Z"}
    )
    newer_env = rep_1.envelopes[0].model_copy(update={"core_event": newer_core})
    toml_ports = resolve_conduit_bedrock_ports(tmp_path, manifest_path="toml_bdk.toml")
    persist_conduit_ingest_batch("proton_bridge", (newer_env,), toml_ports)
    persist_conduit_ingest_batch("proton_bridge", (), toml_ports)


def test_conduit_bedrock_manifest_aws_ports_and_ingest_persist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify TOML vs CLI manifest precedence, RFC 8785 JCS archival, & CAS watermarks."""
    harness = _install_hermetic_aws_factories(monkeypatch)
    imap_state = _GatewayImapState(
        fetched=[("101", _sample_gateway_rfc822("101", "Wed, 24 Dec 2026 15:00:00 +0000"))]
    )
    _, p_deps, _ = _setup_gateway_connectors(tmp_path, imap_state)
    _write_bedrock_manifest(tmp_path, "toml_bdk.toml", "conduit-toml-lake", "conduit-toml-state")
    _write_bedrock_manifest(tmp_path, "cli_bdk.toml", "conduit-cli-lake", "conduit-cli-state")
    cfg_cp = ContainedPath.from_parts(tmp_path, ".conduit/connectors.toml")
    cfg_cp.resolved_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_cp.resolved_path.write_text('[bedrock]\nmanifest = "toml_bdk.toml"\n', encoding="utf-8")

    out_1, err_1 = io.StringIO(), io.StringIO()
    rc_1 = run_conduit_cli(
        (
            "ingest",
            "--connector",
            "proton_bridge",
            "--proton-cert",
            "bridge_ca.pem",
            "--persist",
        ),
        stdout=out_1,
        stderr=err_1,
        workspace_root=tmp_path,
        deps=ConduitCliDependencies(proton_deps=p_deps),
    )
    assert rc_1 == 0, err_1.getvalue()
    rep_1 = CliIngestReport.model_validate_json(out_1.getvalue())
    assert rep_1.envelopes_ingested == 1
    assert rep_1.persisted_artifact_uri is not None
    assert rep_1.persisted_artifact_uri.startswith("s3://conduit-toml-lake/conduit-cas/sha256/")

    expected_jcs = encode_jcs_arbitrary([e.model_dump(mode="json") for e in rep_1.envelopes])
    expected_sha = compute_sha256_hex(expected_jcs.encode("utf-8"))
    assert _lake_for_harness(harness, "conduit-toml-lake").get_blob(expected_sha) == (
        expected_jcs.encode()
    )

    toml_store = _store_for_harness(harness, "conduit-toml-state")
    wm_rec_1 = toml_store.get_state(CONDUIT_INGEST_WATERMARK_NAMESPACE, "proton_bridge")
    assert wm_rec_1 is not None and wm_rec_1.version == 1
    assert wm_rec_1.spill_artifact_uri == rep_1.persisted_artifact_uri
    wm_1 = ConduitIngestWatermark.model_validate_json(wm_rec_1.payload_bytes)
    assert wm_1.last_source_event_at == "2026-12-15T00:00:00.000Z"
    _advance_synthetic_watermark(tmp_path, rep_1)

    imap_state.fetched = [("102", _sample_gateway_rfc822("102", "Wed, 24 Dec 2026 12:00:00 +0000"))]
    assert (
        run_conduit_cli(
            (
                "ingest",
                "--connector",
                "proton_bridge",
                "--proton-cert",
                "bridge_ca.pem",
                "--persist",
            ),
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            workspace_root=tmp_path,
            deps=ConduitCliDependencies(proton_deps=p_deps),
        )
        == 0
    )
    wm_rec_2 = toml_store.get_state(CONDUIT_INGEST_WATERMARK_NAMESPACE, "proton_bridge")
    assert wm_rec_2 is not None and wm_rec_2.version == 4
    wm_2 = ConduitIngestWatermark.model_validate_json(wm_rec_2.payload_bytes)
    assert wm_2.last_source_event_at == "2026-12-24T15:00:00.000Z"
    assert wm_2.batches_persisted == 4

    _verify_cli_manifest_override_and_conflict(tmp_path, p_deps, harness)


def _verify_mcp_aws_and_offline_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    p_deps: ProtonRuntimeDeps,
    harness: _HermeticAwsHarness,
) -> None:
    captured_servers: list[MCPServer[object]] = []

    async def _capture_stdio(self: MCPServer[object]) -> None:
        captured_servers.append(self)

    monkeypatch.setattr(MCPServer, "run_stdio_async", _capture_stdio)
    mcp_ws = ContainedPath.from_parts(tmp_path, "mcp_bdk_ws").resolved_path
    mcp_ws.mkdir()
    _seed_mcp_autodiscovery_workspace(mcp_ws)
    _write_bedrock_manifest(mcp_ws, "toml_bdk.toml", "mcp-toml-lake", "mcp-toml-state")
    _write_bedrock_manifest(mcp_ws, "cli_bdk.toml", "mcp-cli-lake", "mcp-cli-state")
    ContainedPath.from_parts(mcp_ws, ".conduit/connectors.toml").resolved_path.write_text(
        '[bedrock]\nmanifest = "toml_bdk.toml"\n'
        '[discord]\nguild_id = "1450000000000000001"\nchannels = ["1450000000000000010"]\n',
        encoding="utf-8",
    )

    err_toml = io.StringIO()
    rc_toml = run_conduit_cli(
        ("mcp", "--root", "mcp_bdk_ws", "--posture", "draft_only"),
        stdout=io.StringIO(),
        stderr=err_toml,
        workspace_root=tmp_path,
        deps=ConduitCliDependencies(proton_deps=p_deps),
    )
    assert rc_toml == 0, err_toml.getvalue()
    asyncio.run(
        captured_servers[-1].call_tool(
            "discord_stage_draft",
            {
                "draft_id": "d_aws_1",
                "channel_id": "1450000000000000010",
                "content": "Staged in DynamoDB",
            },
        )
    )
    assert _store_for_harness(harness, "mcp-toml-state").list_namespace_keys(
        "discord_v10_staged_drafts"
    ) == ("d_aws_1",)

    rc_cli = run_conduit_cli(
        (
            "mcp",
            "--root",
            "mcp_bdk_ws",
            "--bedrock-manifest",
            "cli_bdk.toml",
            "--posture",
            "draft_only",
        ),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        workspace_root=tmp_path,
        deps=ConduitCliDependencies(proton_deps=p_deps),
    )
    assert rc_cli == 0
    asyncio.run(
        captured_servers[-1].call_tool(
            "discord_stage_draft",
            {
                "draft_id": "d_aws_cli",
                "channel_id": "1450000000000000010",
                "content": "Staged via CLI manifest override",
            },
        )
    )
    assert _store_for_harness(harness, "mcp-cli-state").list_namespace_keys(
        "discord_v10_staged_drafts"
    ) == ("d_aws_cli",)


def _verify_traversal_rejections_and_v020_pins(
    tmp_path: Path,
    p_deps: ProtonRuntimeDeps,
) -> None:
    bad_argvs: tuple[tuple[str, ...], ...] = (
        ("ingest", "--connector", "firefox", "--bedrock-manifest", "../escape.toml"),
        (
            "draft-mail",
            "--to",
            "peer@example.org",
            "--subject",
            "Esc",
            "--body",
            "Esc",
            "--bridge-cert",
            "bridge_ca.pem",
            "--bedrock-manifest",
            "../escape.toml",
        ),
        (
            "draft-mail",
            "--to",
            "peer@example.org",
            "--subject",
            "Esc",
            "--body",
            "Esc",
            "--bridge-cert",
            "bridge_ca.pem",
            "--bedrock-manifest",
            "../escape.toml",
            "--apply",
        ),
        ("mcp", "--bedrock-manifest", "../escape.toml"),
    )
    for argv in bad_argvs:
        err_buf = io.StringIO()
        rc = run_conduit_cli(
            argv,
            stdout=io.StringIO(),
            stderr=err_buf,
            workspace_root=tmp_path,
            deps=ConduitCliDependencies(proton_deps=p_deps),
        )
        assert rc == 1
        assert "traversal" in err_buf.getvalue()

    assert mcp_mod._SERVER_VERSION == "0.2.1"
    repo_root = Path(__file__).resolve().parents[1]
    pyproject_cp = ContainedPath.from_parts(repo_root, "pyproject.toml")
    pyproject = tomllib.loads(pyproject_cp.resolved_path.read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "0.2.1"
    augur_tag = pyproject["tool"]["uv"]["sources"]["augur"]["tag"]
    assert isinstance(augur_tag, str)
    assert augur_tag.startswith("v")
    augur_ver = augur_tag.removeprefix("v")
    assert augur_ver
    assert tuple(int(part) for part in augur_ver.split(".")) >= (0, 3, 0)
    assert f"augur>={augur_ver}" in pyproject["project"]["dependencies"]


def test_conduit_offline_persist_draft_mail_and_mcp_manifest_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify offline .conduit fallback, draft-mail AWS DynamoDB CAS, mcp AWS, & v0.2.0 pins."""
    harness = _install_hermetic_aws_factories(monkeypatch)
    imap_state = _GatewayImapState()
    _, p_deps, _ = _setup_gateway_connectors(tmp_path, imap_state)

    out_off = io.StringIO()
    assert (
        run_conduit_cli(
            ("ingest", "--connector", "firefox", "--firefox-root", "ff_profile", "--persist"),
            stdout=out_off,
            stderr=io.StringIO(),
            workspace_root=tmp_path,
            deps=None,
        )
        == 0
    )
    rep_off = CliIngestReport.model_validate_json(out_off.getvalue())
    assert rep_off.persisted_artifact_uri is not None
    assert rep_off.persisted_artifact_uri.startswith("cas://sha256/")
    off_store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, ".conduit/state.db"))
    assert off_store.get_state(CONDUIT_INGEST_WATERMARK_NAMESPACE, "firefox") is not None
    assert not (tmp_path / ".conduit" / "lance").exists()

    _write_bedrock_manifest(tmp_path, "draft_bdk.toml", "draft-s3-lake", "draft-dyn-state")
    custom_cfg = ContainedPath.from_parts(tmp_path, "draft_connectors.toml")
    custom_cfg.resolved_path.write_text(
        '[bedrock]\nmanifest = "draft_bdk.toml"\n',
        encoding="utf-8",
    )
    out_dm, err_dm = io.StringIO(), io.StringIO()
    rc_dm = run_conduit_cli(
        (
            "draft-mail",
            "--draft-id",
            "draft_aws_01",
            "--correlation-key",
            "corr_aws_01",
            "--to",
            "peer@example.org",
            "--subject",
            "AWS Draft",
            "--body",
            "Stored in DynamoDB state",
            "--bridge-cert",
            "bridge_ca.pem",
            "--config",
            "draft_connectors.toml",
            "--apply",
        ),
        stdout=out_dm,
        stderr=err_dm,
        workspace_root=tmp_path,
        deps=ConduitCliDependencies(proton_deps=p_deps),
    )
    assert rc_dm == 0, err_dm.getvalue()
    dm_rep = CliDraftMailReport.model_validate_json(out_dm.getvalue())
    assert dm_rep.dry_run is False and dm_rep.receipt is not None
    assert _store_for_harness(harness, "draft-dyn-state").list_namespace_keys(
        "proton_bridge_draft_watermarks"
    ) == ("corr_aws_01",)

    _verify_mcp_aws_and_offline_binding(tmp_path, monkeypatch, p_deps, harness)
    _verify_traversal_rejections_and_v020_pins(tmp_path, p_deps)
