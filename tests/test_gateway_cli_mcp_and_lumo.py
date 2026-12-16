"""Unit, rollback, MCP annotation, and Hypothesis tests for ``conduit.gateway``."""

import asyncio
import io
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from augur.domain import MutationPosture
from bedrock.domain import parse_credential_vault_uri
from bedrock.local import LocalSqliteStateStore
from hypothesis import given
from hypothesis import strategies as st
from jezz.agents import DynamicGatePort, WorkspaceSandbox
from jezz.codes import GateAttestation
from jezz.codes.permits import GateKind
from jezz.codes.polyglot_ir import InspectedUnit
from jezz.guards import ContainedPath
from jezz.secrets import EnvVarSecretProvider
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from conduit.discord import DiscordConnector
from conduit.domain import (
    DiscordConnectorConfig,
    FirefoxConnectorConfig,
    ProtonBridgeConfig,
)
from conduit.firefox import FirefoxConnector
from conduit.gateway import (
    CliDraftMailReport,
    CliIngestReport,
    ConduitCliDependencies,
    LumoBundleExportReport,
    build_conduit_mcp_server,
    export_lumo_integration_bundle,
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
