"""Stream-injected Conduit CLI for ingest, dry-run draft-mail, MCP, Lumo bundle, & seal."""

import argparse
import asyncio
import concurrent.futures
import io
import sys
import tomllib
from collections.abc import Coroutine, Sequence
from pathlib import Path
from typing import Annotated, Final

import httpx
from alloy.domain import ValidatedCoreEnvelope
from augur.domain import ConnectorPort, MutationPosture
from augur.gateway import resolve_contained_manifest_path
from bedrock.domain import (
    ArtifactLakePort,
    CasConflictError,
    OperationalStatePort,
    Sha256HexStr,
    compute_sha256_hex,
    parse_credential_vault_uri,
)
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    ContainedPath,
    FiniteFloat,
    IdentifierStr,
    InstanceGuard,
    NonNegativeInt,
    ShortText,
    jezz_callable,
    read_bounded_text,
)
from pydantic import AliasChoices, BaseModel, Field, ValidationError

from conduit.discord import DiscordConnector
from conduit.domain import (
    DiscordConnectorConfig,
    FirefoxConnectorConfig,
    ProtonBridgeConfig,
    ProtonDraftAppendReceipt,
    ProtonMailDraftSpec,
)
from conduit.firefox import FirefoxConnector
from conduit.gateway.bedrock_runtime import (
    ConduitBedrockPortOverrides,
    ConduitBedrockPorts,
    coalesce_bedrock_manifest_arg,
    persist_conduit_ingest_batch,
    resolve_conduit_bedrock_ports,
)
from conduit.gateway.lumo_bundle import export_lumo_integration_bundle
from conduit.gateway.mcp_server import run_conduit_mcp_stdio
from conduit.gateway.sealer import GuardedGateRunner, seal_conduit_workspace
from conduit.proton import (
    ProtonBridgeConnector,
    ProtonRuntimeDeps,
    append_proton_draft_idempotent,
    build_rfc5322_draft_bytes,
)

type CliExitCode = Annotated[int, Field(ge=0, le=2)]
type GuardedStream = Annotated[io.TextIOBase, InstanceGuard(io.TextIOBase)]
type CliArgvSeq = Annotated[Sequence[str], Field(max_length=64)]
type GuardedLakePort = Annotated[ArtifactLakePort, InstanceGuard(ArtifactLakePort)]
type GuardedStatePort = Annotated[OperationalStatePort, InstanceGuard(OperationalStatePort)]
type GuardedConnector = Annotated[ConnectorPort, InstanceGuard(ConnectorPort)]
type BoundedCliTimeoutSec = Annotated[FiniteFloat, Field(gt=0.0, le=120.0)]

_CLI_CORO_TIMEOUT_SEC: Final[float] = 120.0
_DEFAULT_MCP_CONFIG_REL: Final[str] = ".conduit/connectors.toml"
_AUTO_FIREFOX_REL: Final[str] = ".conduit/firefox"
_AUTO_PROTON_CERT_REL: Final[str] = ".conduit/bridge.pem"
_DEFAULT_DISCORD_CRED_URI: Final[str] = "env://DISCORD_BOT_TOKEN"
_DEFAULT_PROTON_PORT: Final[int] = 1143
_DEFAULT_PROTON_USER_URI: Final[str] = "env://PROTON_BRIDGE_USER"
_DEFAULT_PROTON_CRED_URI: Final[str] = "env://PROTON_BRIDGE_PASS"


class _BedrockTomlSection(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    manifest: ShortText | None = Field(
        default=None,
        validation_alias=AliasChoices("manifest", "manifest_path", "bedrock_manifest"),
    )


class _FirefoxTomlSection(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    root: ShortText | None = Field(
        default=None,
        validation_alias=AliasChoices("root", "profile_root"),
    )
    profile: IdentifierStr | None = Field(
        default=None,
        validation_alias=AliasChoices("profile", "profile_subpath"),
    )
    profile_name: IdentifierStr | None = None


class _DiscordTomlSection(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    guild_id: ShortText | None = None
    channels: Annotated[
        tuple[ShortText, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=128),
    ] = Field(
        default=(),
        validation_alias=AliasChoices("channels", "channel_ids", "allowlisted_channel_ids"),
    )
    credential_uri: ShortText | None = Field(
        default=None,
        validation_alias=AliasChoices("credential_uri", "credential_ref"),
    )
    timeout_sec: NonNegativeInt = 15


class _ProtonTomlSection(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    cert: ShortText | None = Field(
        default=None,
        validation_alias=AliasChoices("cert", "bridge_cert", "bridge_cert_path"),
    )
    port: NonNegativeInt | None = None
    user_uri: ShortText | None = Field(
        default=None,
        validation_alias=AliasChoices("user_uri", "username_uri", "username_ref"),
    )
    credential_uri: ShortText | None = Field(
        default=None,
        validation_alias=AliasChoices("credential_uri", "credential_ref"),
    )
    timeout_sec: NonNegativeInt = 15


class _McpConnectorsToml(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    bedrock: _BedrockTomlSection = Field(default_factory=_BedrockTomlSection)
    firefox: _FirefoxTomlSection = Field(default_factory=_FirefoxTomlSection)
    discord: _DiscordTomlSection = Field(default_factory=_DiscordTomlSection)
    proton: _ProtonTomlSection = Field(
        default_factory=_ProtonTomlSection,
        validation_alias=AliasChoices("proton", "proton_bridge"),
    )


class ConduitCliDependencies(BaseModel):
    """Injectable runtime ports and connectors for hermetic ``run_conduit_cli`` execution."""

    model_config = STRICT_FROZEN_CONFIG

    artifact_lake: GuardedLakePort | None = None
    state_store: GuardedStatePort | None = None
    connectors: Annotated[
        tuple[GuardedConnector, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=32),
    ] = ()
    proton_deps: ProtonRuntimeDeps | None = None
    gate_runner_override: GuardedGateRunner | None = None
    cli_timeout_sec: BoundedCliTimeoutSec = _CLI_CORO_TIMEOUT_SEC


class CliIngestReport(BaseModel):
    """Typed CLI JSON report for Plane A connector ingestion."""

    model_config = STRICT_FROZEN_CONFIG

    connector_id: IdentifierStr
    envelopes_ingested: NonNegativeInt
    envelopes: Annotated[
        tuple[ValidatedCoreEnvelope, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=500),
    ] = ()
    persisted_artifact_uri: ShortText | None = None


class CliDraftMailReport(BaseModel):
    """Typed CLI JSON report for dry-run preview or applied Proton Bridge Drafts APPEND."""

    model_config = STRICT_FROZEN_CONFIG

    dry_run: bool
    draft_id: IdentifierStr
    rfc822_sha256: Sha256HexStr
    receipt: ProtonDraftAppendReceipt | None = None


def _emit(stream: io.TextIOBase, text: str) -> None:
    stream.write(text if text.endswith("\n") else f"{text}\n")
    stream.flush()


async def _await_with_deadline[T](
    coro: Coroutine[object, object, T],
    timeout_sec: float,
) -> T:
    return await asyncio.wait_for(coro, timeout=timeout_sec)


def _run_coro_sync[T](
    coro: Coroutine[object, object, T],
    *,
    timeout_sec: float = _CLI_CORO_TIMEOUT_SEC,
) -> T:
    effective_timeout = min(_CLI_CORO_TIMEOUT_SEC, max(0.001, float(timeout_sec)))
    bounded = _await_with_deadline(coro, effective_timeout)
    try:
        _ = asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(bounded)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(asyncio.run, bounded)
        return future.result(timeout=effective_timeout)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _coalesce_str(primary: object, secondary: str | None, fallback: str) -> str:
    if primary is not None:
        return str(primary)
    return secondary if secondary is not None else fallback


def _coalesce_port(primary: object, secondary: int | None) -> int:
    if isinstance(primary, int):
        return max(0, primary)
    return max(0, secondary) if secondary is not None else _DEFAULT_PROTON_PORT


def _add_shared_connector_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--firefox-root", dest="firefox_root", default=None)
    parser.add_argument("--firefox-profile", dest="firefox_profile", default=None)
    parser.add_argument("--discord-guild-id", dest="discord_guild_id", default=None)
    parser.add_argument(
        "--discord-channel",
        "--discord-channel-id",
        dest="discord_channels",
        action="append",
        default=None,
    )
    parser.add_argument("--discord-credential-uri", dest="discord_credential_uri", default=None)
    parser.add_argument("--proton-cert", dest="proton_cert", default=None)
    parser.add_argument("--proton-port", dest="proton_port", type=int, default=None)
    parser.add_argument("--proton-user-uri", dest="proton_user_uri", default=None)
    parser.add_argument(
        "--proton-credential-uri",
        dest="proton_credential_uri",
        default=None,
    )


def _add_ingest_and_draft_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    p_ing = sub.add_parser("ingest", help="Execute Plane A connector ingestion into Alloy Core.")
    p_ing.add_argument(
        "--connector",
        dest="connector_id",
        choices=("firefox", "discord", "proton_bridge"),
        default="firefox",
    )
    p_ing.add_argument("--limit", dest="limit", type=int, default=25)
    p_ing.add_argument("--config", dest="config_path", default=None)
    p_ing.add_argument("--bedrock-manifest", dest="bedrock_manifest", default=None)
    p_ing.add_argument("--persist", action="store_true", default=False)
    _add_shared_connector_flags(p_ing)

    p_draft = sub.add_parser("draft-mail", help="Preview or append Proton Bridge Drafts message.")
    p_draft.add_argument("--draft-id", dest="draft_id", default="draft_cli_01")
    p_draft.add_argument("--correlation-key", dest="correlation_key", default=None)
    p_draft.add_argument("--to", dest="to_addresses", action="append", required=True)
    p_draft.add_argument("--cc", dest="cc_addresses", action="append", default=None)
    p_draft.add_argument("--subject", dest="subject", required=True)
    p_draft.add_argument("--body", dest="body_text", required=True)
    p_draft.add_argument("--bridge-cert", dest="bridge_cert", required=True)
    p_draft.add_argument("--port", dest="port", type=int, default=_DEFAULT_PROTON_PORT)
    p_draft.add_argument(
        "--username-uri",
        dest="username_uri",
        default=_DEFAULT_PROTON_USER_URI,
    )
    p_draft.add_argument(
        "--credential-uri",
        dest="credential_uri",
        default=_DEFAULT_PROTON_CRED_URI,
    )
    p_draft.add_argument("--config", dest="config_path", default=None)
    p_draft.add_argument("--bedrock-manifest", dest="bedrock_manifest", default=None)
    p_draft.add_argument("--apply", action="store_true", default=False)


def _add_mcp_lumo_seal_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    p_mcp = sub.add_parser("mcp", help="Run stdio MCP server (Antigravity & Proton Lumo Desktop).")
    p_mcp.add_argument("--root", dest="mcp_root", default=None)
    p_mcp.add_argument(
        "--posture",
        dest="posture",
        choices=("read_only", "draft_only"),
        default="draft_only",
    )
    p_mcp.add_argument("--config", dest="config_path", default=None)
    p_mcp.add_argument("--bedrock-manifest", dest="bedrock_manifest", default=None)
    _add_shared_connector_flags(p_mcp)

    p_lumo = sub.add_parser("lumo-bundle", help="Export Proton Lumo Desktop MCP + Skill bundle.")
    p_lumo.add_argument(
        "--bundle-dir",
        dest="bundle_dir",
        default=".conduit/lumo_bundle",
    )
    p_lumo.add_argument("--command-runner", dest="command_runner", default="uv")
    p_lumo.add_argument("--workspace-anchor", dest="workspace_anchor", default=".")
    p_lumo.add_argument("--apply", action="store_true", default=False)

    p_seal = sub.add_parser("seal", help="Transactionally seal blueprint.json and dossier.json.")
    p_seal.add_argument("--charter", default=".jezz/charter.json")
    p_seal.add_argument("--dossier", default="dossier.json")
    p_seal.add_argument("--blueprint", default="blueprint.json")
    p_seal.add_argument("--output-dir", dest="output_dir", default=None)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="conduit",
        description="Dual-plane Firefox, Discord REST v10, Proton Bridge, & Proton Lumo gateway.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    _add_ingest_and_draft_parsers(sub)
    _add_mcp_lumo_seal_parsers(sub)
    return parser


def _resolve_coro_timeout(deps: ConduitCliDependencies | None) -> float:
    return deps.cli_timeout_sec if deps is not None else _CLI_CORO_TIMEOUT_SEC


def _load_mcp_toml_config(mcp_root: Path, config_rel: str | None) -> _McpConnectorsToml:
    if config_rel is not None:
        cfg_cp = ContainedPath.from_parts(mcp_root, config_rel)
        if not cfg_cp.resolved_path.is_file():
            msg = f"MCP connector config '{cfg_cp.relative_posix}' does not exist."
            raise FileNotFoundError(msg)
        return _McpConnectorsToml.model_validate(tomllib.loads(read_bounded_text(cfg_cp)))
    default_cp = ContainedPath.from_parts(mcp_root, _DEFAULT_MCP_CONFIG_REL)
    if not default_cp.resolved_path.is_file():
        return _McpConnectorsToml()
    return _McpConnectorsToml.model_validate(tomllib.loads(read_bounded_text(default_cp)))


def _resolve_effective_manifest(
    args: argparse.Namespace,
    toml_cfg: _McpConnectorsToml,
) -> ShortText | None:
    raw_cli = str(args.bedrock_manifest) if args.bedrock_manifest is not None else None
    return coalesce_bedrock_manifest_arg(raw_cli, toml_cfg.bedrock.manifest)


def _resolve_cli_bedrock_ports(
    anchor: Path,
    manifest_rel: ShortText | None,
    deps: ConduitCliDependencies | None,
) -> ConduitBedrockPorts:
    overrides = ConduitBedrockPortOverrides(
        artifact_lake=(deps.artifact_lake if deps is not None else None),
        state_store=(deps.state_store if deps is not None else None),
    )
    return resolve_conduit_bedrock_ports(
        anchor,
        manifest_path=manifest_rel,
        overrides=overrides,
    )


def _resolve_mcp_firefox_anchor(
    args: argparse.Namespace,
    mcp_root: Path,
    cfg: _FirefoxTomlSection,
) -> ContainedPath | None:
    ff_rel = str(args.firefox_root) if args.firefox_root is not None else cfg.root
    if ff_rel is not None:
        return ContainedPath.from_parts(mcp_root, ff_rel)
    auto_cp = ContainedPath.from_parts(mcp_root, _AUTO_FIREFOX_REL)
    return auto_cp if auto_cp.resolved_path.is_dir() else None


def _resolve_mcp_discord_config(
    args: argparse.Namespace,
    cfg: _DiscordTomlSection,
) -> DiscordConnectorConfig | None:
    guild = str(args.discord_guild_id) if args.discord_guild_id is not None else cfg.guild_id
    channels = (
        tuple(str(c) for c in args.discord_channels) if args.discord_channels else cfg.channels
    )
    if guild is None and not channels:
        return None
    if guild is None or not channels:
        msg = "Discord MCP configuration requires both guild_id and at least one channel."
        raise ValueError(msg)
    cred_uri = _coalesce_str(
        args.discord_credential_uri,
        cfg.credential_uri,
        _DEFAULT_DISCORD_CRED_URI,
    )
    return DiscordConnectorConfig.from_unclamped(
        guild_id=guild,
        allowlisted_channel_ids=channels,
        credential_ref=parse_credential_vault_uri(cred_uri),
        timeout_sec=cfg.timeout_sec,
    )


def _resolve_mcp_proton_cert(
    args: argparse.Namespace,
    mcp_root: Path,
    cfg: _ProtonTomlSection,
) -> ContainedPath | None:
    cert_rel = str(args.proton_cert) if args.proton_cert is not None else cfg.cert
    if cert_rel is not None:
        return ContainedPath.from_parts(mcp_root, cert_rel)
    auto_cp = ContainedPath.from_parts(mcp_root, _AUTO_PROTON_CERT_REL)
    return auto_cp if auto_cp.resolved_path.is_file() else None


def _build_mcp_proton(
    args: argparse.Namespace,
    cert_cp: ContainedPath,
    cfg: _ProtonTomlSection,
    store: OperationalStatePort,
    deps: ConduitCliDependencies | None,
) -> ProtonBridgeConnector:
    user_uri = _coalesce_str(args.proton_user_uri, cfg.user_uri, _DEFAULT_PROTON_USER_URI)
    cred_uri = _coalesce_str(
        args.proton_credential_uri,
        cfg.credential_uri,
        _DEFAULT_PROTON_CRED_URI,
    )
    p_cfg = ProtonBridgeConfig.from_unclamped(
        bridge_cert_path=cert_cp,
        username_ref=parse_credential_vault_uri(user_uri),
        credential_ref=parse_credential_vault_uri(cred_uri),
        port=_coalesce_port(args.proton_port, cfg.port),
        timeout_sec=cfg.timeout_sec,
    )
    return ProtonBridgeConnector(
        p_cfg,
        state_store=store,
        deps=(deps.proton_deps if deps is not None else None),
    )


def _build_on_demand_connector(
    args: argparse.Namespace,
    root: Path,
    store: OperationalStatePort,
    deps: ConduitCliDependencies | None,
) -> ConnectorPort:
    target_id = str(args.connector_id)
    if target_id == "firefox" and args.firefox_root is not None:
        ff_anchor = ContainedPath.from_parts(root, str(args.firefox_root))
        rel_prof = str(args.firefox_profile) if args.firefox_profile is not None else None
        return FirefoxConnector(
            FirefoxConnectorConfig(profile_root=ff_anchor, profile_subpath=rel_prof)
        )
    if target_id == "discord":
        d_cfg = _resolve_mcp_discord_config(args, _DiscordTomlSection())
        if d_cfg is not None:
            sec = deps.proton_deps.secret_provider if (deps and deps.proton_deps) else None
            return DiscordConnector(d_cfg, state_store=store, secret_provider=sec)
    if target_id == "proton_bridge" and args.proton_cert is not None:
        cert_cp = ContainedPath.from_parts(root, str(args.proton_cert))
        return _build_mcp_proton(args, cert_cp, _ProtonTomlSection(), store, deps)
    msg = f"Connector '{target_id}' requires explicit flags or injected dependencies."
    raise ValueError(msg)


def _resolve_cli_connector(
    args: argparse.Namespace,
    root: Path,
    store: OperationalStatePort,
    deps: ConduitCliDependencies | None,
) -> ConnectorPort:
    target_id = str(args.connector_id)
    if deps is not None:
        for candidate in deps.connectors:
            if candidate.connector_id == target_id:
                return candidate
    return _build_on_demand_connector(args, root, store, deps)


def _resolve_mcp_connectors(
    args: argparse.Namespace,
    mcp_root: Path,
    toml_cfg: _McpConnectorsToml,
    ports: ConduitBedrockPorts,
    deps: ConduitCliDependencies | None,
) -> tuple[ConnectorPort, ...]:
    if deps is not None and deps.connectors:
        return deps.connectors
    built: list[ConnectorPort] = []
    ff_anchor = _resolve_mcp_firefox_anchor(args, mcp_root, toml_cfg.firefox)
    if ff_anchor is not None:
        rel_prof = (
            str(args.firefox_profile)
            if args.firefox_profile is not None
            else toml_cfg.firefox.profile
        )
        built.append(
            FirefoxConnector(
                FirefoxConnectorConfig(
                    profile_root=ff_anchor,
                    profile_subpath=rel_prof,
                    profile_name=toml_cfg.firefox.profile_name,
                )
            )
        )
    d_cfg = _resolve_mcp_discord_config(args, toml_cfg.discord)
    p_cert = _resolve_mcp_proton_cert(args, mcp_root, toml_cfg.proton)
    if d_cfg is not None:
        sec = deps.proton_deps.secret_provider if (deps and deps.proton_deps) else None
        built.append(DiscordConnector(d_cfg, state_store=ports.state_store, secret_provider=sec))
    if p_cert is not None:
        built.append(_build_mcp_proton(args, p_cert, toml_cfg.proton, ports.state_store, deps))
    return tuple(built)


def _handle_ingest(
    args: argparse.Namespace,
    root: Path,
    deps: ConduitCliDependencies | None,
    stdout: io.TextIOBase,
) -> int:
    toml_cfg = _load_mcp_toml_config(root, args.config_path)
    manifest_rel = _resolve_effective_manifest(args, toml_cfg)
    ports = _resolve_cli_bedrock_ports(root, manifest_rel, deps)
    connector = _resolve_cli_connector(args, root, ports.state_store, deps)
    envelopes = _run_coro_sync(
        connector.ingest_batch(limit=int(args.limit)),
        timeout_sec=_resolve_coro_timeout(deps),
    )
    persisted_uri = (
        persist_conduit_ingest_batch(connector.connector_id, envelopes, ports)
        if bool(args.persist)
        else None
    )
    report = CliIngestReport(
        connector_id=connector.connector_id,
        envelopes_ingested=len(envelopes),
        envelopes=envelopes,
        persisted_artifact_uri=persisted_uri,
    )
    _emit(stdout, report.model_dump_json(indent=2))
    return 0


def _handle_draft_mail(
    args: argparse.Namespace,
    root: Path,
    deps: ConduitCliDependencies | None,
    stdout: io.TextIOBase,
) -> int:
    toml_cfg = _load_mcp_toml_config(root, args.config_path)
    manifest_rel = _resolve_effective_manifest(args, toml_cfg)
    cert_cp = ContainedPath.from_parts(root, str(args.bridge_cert))
    cfg = ProtonBridgeConfig.from_unclamped(
        bridge_cert_path=cert_cp,
        username_ref=parse_credential_vault_uri(str(args.username_uri)),
        credential_ref=parse_credential_vault_uri(str(args.credential_uri)),
        port=max(0, int(args.port)),
    )
    cc_tuple = tuple(str(x) for x in args.cc_addresses) if args.cc_addresses else ()
    draft = ProtonMailDraftSpec(
        draft_id=str(args.draft_id),
        to_addresses=tuple(str(x) for x in args.to_addresses),
        cc_addresses=cc_tuple,
        subject=str(args.subject),
        body_text=str(args.body_text),
    )
    preview_sha = compute_sha256_hex(build_rfc5322_draft_bytes(draft))
    if not bool(args.apply):
        if manifest_rel is not None:
            _ = resolve_contained_manifest_path(root, manifest_rel)
        dry_rep = CliDraftMailReport(
            dry_run=True,
            draft_id=draft.draft_id,
            rfc822_sha256=preview_sha,
            receipt=None,
        )
        _emit(stdout, dry_rep.model_dump_json(indent=2))
        return 0

    ports = _resolve_cli_bedrock_ports(root, manifest_rel, deps)
    corr = str(args.correlation_key) if args.correlation_key else f"cli_{draft.draft_id}"
    receipt = append_proton_draft_idempotent(
        cfg,
        draft,
        correlation_key=corr,
        state_store=ports.state_store,
        deps=(deps.proton_deps if deps is not None else None),
    )
    applied_rep = CliDraftMailReport(
        dry_run=False,
        draft_id=draft.draft_id,
        rfc822_sha256=receipt.rfc822_sha256,
        receipt=receipt,
    )
    _emit(stdout, applied_rep.model_dump_json(indent=2))
    return 0


def _handle_lumo_bundle(
    args: argparse.Namespace,
    root: Path,
    stdout: io.TextIOBase,
) -> int:
    bundle_cp = ContainedPath.from_parts(root, str(args.bundle_dir))
    report = export_lumo_integration_bundle(
        bundle_cp,
        apply=bool(args.apply),
        command_runner=str(args.command_runner),
        workspace_rel_anchor=str(args.workspace_anchor),
    )
    _emit(stdout, report.model_dump_json(indent=2))
    return 0


def _handle_mcp(
    args: argparse.Namespace,
    root: Path,
    deps: ConduitCliDependencies | None,
) -> int:
    mcp_root = (
        ContainedPath.from_parts(root, str(args.mcp_root)).resolved_path
        if args.mcp_root is not None
        else root
    )
    toml_cfg = _load_mcp_toml_config(mcp_root, args.config_path)
    manifest_rel = _resolve_effective_manifest(args, toml_cfg)
    ports = _resolve_cli_bedrock_ports(mcp_root, manifest_rel, deps)
    connectors = _resolve_mcp_connectors(args, mcp_root, toml_cfg, ports, deps)
    run_conduit_mcp_stdio(
        workspace_root=mcp_root,
        connectors=connectors,
        session_ceiling=MutationPosture(str(args.posture)),
        bedrock_manifest=manifest_rel,
    )
    return 0


def _dispatch_cli(
    args: argparse.Namespace,
    root: Path,
    deps: ConduitCliDependencies | None,
    stdout: io.TextIOBase,
) -> int:
    if args.command == "ingest":
        return _handle_ingest(args, root, deps, stdout)
    if args.command == "draft-mail":
        return _handle_draft_mail(args, root, deps, stdout)
    if args.command == "lumo-bundle":
        return _handle_lumo_bundle(args, root, stdout)
    if args.command == "mcp":
        return _handle_mcp(args, root, deps)
    out_dir = (
        ContainedPath.from_parts(root, str(args.output_dir)).resolved_path
        if args.output_dir is not None
        else None
    )
    audit = seal_conduit_workspace(
        root,
        output_dir=out_dir,
        charter_rel=str(args.charter),
        dossier_rel=str(args.dossier),
        blueprint_rel=str(args.blueprint),
        gate_runner=(deps.gate_runner_override if deps is not None else None),
    )
    _emit(stdout, audit.to_markdown())
    return 0


@jezz_callable
def run_conduit_cli(
    argv: CliArgvSeq,
    *,
    stdout: GuardedStream,
    stderr: GuardedStream,
    workspace_root: Path | None = None,
    deps: ConduitCliDependencies | None = None,
) -> CliExitCode:
    """Execute a Conduit CLI subcommand with ContainedPath anchors and dry-run defaults."""
    root = workspace_root.resolve() if workspace_root is not None else Path.cwd().resolve()
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    try:
        rc = _dispatch_cli(args, root, deps, stdout)
    except (
        CasConflictError,
        FileNotFoundError,
        ImportError,
        ValidationError,
        ValueError,
        TypeError,
        RuntimeError,
        TimeoutError,
        OSError,
        httpx.HTTPError,
    ) as exc:
        _emit(stderr, f"conduit error: {exc}")
        return 1
    return 0 if rc == 0 else 1


@jezz_callable
def main() -> None:
    """Console script entrypoint for the ``conduit`` CLI."""
    out_stream = sys.stdout if isinstance(sys.stdout, io.TextIOBase) else io.StringIO()
    err_stream = sys.stderr if isinstance(sys.stderr, io.TextIOBase) else io.StringIO()
    rc = run_conduit_cli(tuple(sys.argv[1:64]), stdout=out_stream, stderr=err_stream)
    raise SystemExit(rc)
