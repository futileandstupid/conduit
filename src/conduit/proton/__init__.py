"""Public perimeter exports for ``conduit.proton`` loopback 127.0.0.1 Proton Bridge connector."""

from conduit.proton.connector import (
    BoundedImapFetchLimit,
    BoundedRfc822Bytes,
    LoopbackBridgeImapTransport,
    ProtonBridgeConnector,
    ProtonImapTransportPort,
    ProtonJsonMap,
    ProtonJsonValue,
    ProtonMailRecord,
    ProtonRuntimeDeps,
    append_proton_draft_idempotent,
    build_proton_bridge_tls_context,
    build_rfc5322_draft_bytes,
)

__all__ = (
    "BoundedImapFetchLimit",
    "BoundedRfc822Bytes",
    "LoopbackBridgeImapTransport",
    "ProtonBridgeConnector",
    "ProtonImapTransportPort",
    "ProtonJsonMap",
    "ProtonJsonValue",
    "ProtonMailRecord",
    "ProtonRuntimeDeps",
    "append_proton_draft_idempotent",
    "build_proton_bridge_tls_context",
    "build_rfc5322_draft_bytes",
)
