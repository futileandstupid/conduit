"""Workspace-contained stdio MCP server for Antigravity and Proton Lumo Desktop (INV-010)."""

import asyncio
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Annotated, Final

from alloy.domain import ValidatedCoreEnvelope
from augur.domain import (
    BoundedIngestBatchLimit,
    ConnectorCapabilitySpec,
    ConnectorPort,
    MutationPosture,
    MutationPostureRank,
    admits_callable_posture,
)
from augur.gateway import resolve_contained_manifest_path
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    IdentifierStr,
    InstanceGuard,
    NonNegativeInt,
    ShortText,
    jezz_callable,
)
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field, ValidationError

type GuardedMcpServer = Annotated[MCPServer[object], InstanceGuard(MCPServer)]
type GuardedConnector = Annotated[ConnectorPort, InstanceGuard(ConnectorPort)]
type ConnectorSeq = Annotated[Sequence[GuardedConnector], Field(max_length=32)]

_SERVER_VERSION: Final[str] = "0.2.0"
_INSTRUCTIONS: Final[str] = (
    "Conduit Dual-Plane Context & Draft Hub (compatible with Antigravity and Proton Lumo "
    "Desktop). Exposes READ_ONLY Firefox, Discord, and loopback 127.0.0.1 Proton Bridge context "
    "lookup plus DRAFT_ONLY local/Drafts staging while pruning all GATED_WRITE mutations."
)
_READ_ONLY_ANNOTATIONS: Final[ToolAnnotations] = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_STATEFUL_INGEST_ANNOTATIONS: Final[ToolAnnotations] = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)


class McpCapabilitiesReport(BaseModel):
    """Structured MCP listing of Plane B connector tools admitted by session posture."""

    model_config = STRICT_FROZEN_CONFIG

    session_ceiling: MutationPosture
    effective_ceiling_rank: MutationPostureRank
    admitted_capabilities: Annotated[
        tuple[ConnectorCapabilitySpec, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=128),
    ] = ()


class McpConnectorIngestReport(BaseModel):
    """Structured MCP report for Plane A connector ingestion into Alloy CoreEvent envelopes."""

    model_config = STRICT_FROZEN_CONFIG

    connector_id: IdentifierStr
    envelopes_ingested: NonNegativeInt
    envelopes: Annotated[
        tuple[ValidatedCoreEnvelope, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=500),
    ] = ()


def _clamp_mcp_ceiling_rank(session_ceiling: MutationPosture) -> MutationPostureRank:
    if session_ceiling == MutationPosture.READ_ONLY:
        return 0
    return 1


def _annotations_for_spec(spec: ConnectorCapabilitySpec) -> ToolAnnotations:
    return ToolAnnotations(
        read_only_hint=(spec.posture_rank == 0),
        destructive_hint=False,
        idempotent_hint=spec.idempotent,
        open_world_hint=True,
    )


async def _execute_mcp_connector_ingest(
    connector_by_id: Mapping[str, ConnectorPort],
    connector_id: str,
    limit: BoundedIngestBatchLimit,
) -> McpConnectorIngestReport:
    connector = connector_by_id.get(connector_id)
    if connector is None:
        known = sorted(connector_by_id)
        msg = f"Unknown connector_id '{connector_id}'. Registered connectors: {known}."
        raise ToolError(msg)
    try:
        envelopes = await connector.ingest_batch(limit=limit)
    except (ValidationError, ValueError, TypeError, OSError) as exc:
        raise ToolError(str(exc)) from exc
    return McpConnectorIngestReport(
        connector_id=connector.connector_id,
        envelopes_ingested=len(envelopes),
        envelopes=envelopes,
    )


def _register_posture_filtered_connectors(
    server: MCPServer[object],
    connectors: Sequence[ConnectorPort],
    effective_rank: MutationPostureRank,
) -> tuple[ConnectorCapabilitySpec, ...]:
    admitted_specs: list[ConnectorCapabilitySpec] = []
    for connector in connectors:
        for bound in connector.bind_capabilities():
            if not admits_callable_posture(effective_rank, bound.spec.posture_rank):
                continue
            admitted_specs.append(bound.spec)
            server.add_tool(
                bound.handler,
                name=bound.spec.name,
                title=bound.spec.name,
                description=bound.spec.description,
                annotations=_annotations_for_spec(bound.spec),
            )
    return tuple(admitted_specs)


@jezz_callable
def build_conduit_mcp_server(
    workspace_root: Path | None = None,
    *,
    connectors: ConnectorSeq = (),
    session_ceiling: MutationPosture = MutationPosture.DRAFT_ONLY,
    bedrock_manifest: ShortText | None = None,
) -> GuardedMcpServer:
    """Build stdio MCP server pruning GATED_WRITE and setting truthful ToolAnnotations (INV-010)."""
    anchor = workspace_root.resolve() if workspace_root is not None else Path.cwd().resolve()
    if bedrock_manifest is not None:
        _ = resolve_contained_manifest_path(anchor, bedrock_manifest)
    effective_rank = _clamp_mcp_ceiling_rank(session_ceiling)
    effective_posture = (
        MutationPosture.READ_ONLY if effective_rank == 0 else MutationPosture.DRAFT_ONLY
    )
    connector_by_id = {c.connector_id: c for c in connectors}
    server: MCPServer[object] = MCPServer(
        name="conduit",
        title="Conduit Personal & Community Context Dual-Plane Hub",
        instructions=_INSTRUCTIONS,
        version=_SERVER_VERSION,
        log_level="WARNING",
    )
    admitted_specs = _register_posture_filtered_connectors(server, connectors, effective_rank)

    def _list_capabilities() -> McpCapabilitiesReport:
        return McpCapabilitiesReport(
            session_ceiling=effective_posture,
            effective_ceiling_rank=effective_rank,
            admitted_capabilities=admitted_specs,
        )

    async def _ingest_connector_tool(
        connector_id: IdentifierStr,
        limit: BoundedIngestBatchLimit = 25,
    ) -> McpConnectorIngestReport:
        return await _execute_mcp_connector_ingest(connector_by_id, connector_id, limit)

    server.add_tool(
        _list_capabilities,
        name="conduit_list_capabilities",
        title="List Posture-Admitted Plane B Capabilities",
        description="Return effective MCP session posture and admitted connector capability specs.",
        annotations=_READ_ONLY_ANNOTATIONS,
        structured_output=True,
    )
    server.add_tool(
        _ingest_connector_tool,
        name="conduit_ingest_connector",
        title="Ingest Plane A Connector Batch Into Alloy Envelopes",
        description="Normalize connector records into Alloy envelopes and update bedrock state.",
        annotations=_STATEFUL_INGEST_ANNOTATIONS,
        structured_output=True,
    )
    return server


@jezz_callable
def run_conduit_mcp_stdio(
    workspace_root: Path | None = None,
    *,
    connectors: ConnectorSeq = (),
    session_ceiling: MutationPosture = MutationPosture.DRAFT_ONLY,
    bedrock_manifest: ShortText | None = None,
) -> None:
    """Run the Conduit stdio MCP server for Antigravity or Proton Lumo Desktop."""
    server = build_conduit_mcp_server(
        workspace_root=workspace_root,
        connectors=connectors,
        session_ceiling=session_ceiling,
        bedrock_manifest=bedrock_manifest,
    )
    asyncio.run(server.run_stdio_async())
