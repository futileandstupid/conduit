"""Public perimeter exports for ``conduit.gateway`` CLI, stdio MCP hub, Lumo bundle, & sealer."""

from conduit.gateway.cli import (
    CliArgvSeq,
    CliDraftMailReport,
    CliExitCode,
    CliIngestReport,
    ConduitCliDependencies,
    main,
    run_conduit_cli,
)
from conduit.gateway.lumo_bundle import (
    LumoBundleExportReport,
    LumoMcpManifest,
    LumoMcpServerEntry,
    export_lumo_integration_bundle,
)
from conduit.gateway.mcp_server import (
    McpCapabilitiesReport,
    McpConnectorIngestReport,
    build_conduit_mcp_server,
    run_conduit_mcp_stdio,
)
from conduit.gateway.sealer import (
    GuardedGateRunner,
    SealedArtifactText,
    atomic_write_contained_text,
    seal_conduit_workspace,
    write_sealed_pair_transactional,
)

__all__ = (
    "CliArgvSeq",
    "CliDraftMailReport",
    "CliExitCode",
    "CliIngestReport",
    "ConduitCliDependencies",
    "GuardedGateRunner",
    "LumoBundleExportReport",
    "LumoMcpManifest",
    "LumoMcpServerEntry",
    "McpCapabilitiesReport",
    "McpConnectorIngestReport",
    "SealedArtifactText",
    "atomic_write_contained_text",
    "build_conduit_mcp_server",
    "export_lumo_integration_bundle",
    "main",
    "run_conduit_cli",
    "run_conduit_mcp_stdio",
    "seal_conduit_workspace",
    "write_sealed_pair_transactional",
)
