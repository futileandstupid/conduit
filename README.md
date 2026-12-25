# `conduit` — Core Personal & Community Context Connectors

`futileandstupid/conduit` implements **Stage 4** Dual-Plane capability connectors (`augur.domain.ConnectorPort`) governed by **Jezz Software Building Code (`JBC` Edition 1.3)** and **Permit-and-Contract Engineering (`PCE`)**, pinned downward to `jezz@v0.9.3`, `bedrock@v0.1.1`, `alloy@v0.2.0`, and `augur@v0.2.1`.

## Architecture (`src/conduit/`)

- **`conduit/domain`** — Z3-proved posture, port, timeout, rate-limit, and Snowflake monotonicity kernels (`admits_proton_posture`, `clamp_bridge_port`, `clamp_http_timeout_sec`, `clamp_rate_limit_wait_ms`, `is_monotonic_snowflake_advance`), query/fragment secret URL sanitizer (`sanitize_captured_url`), and frozen Pydantic v2 connector schemas.
- **`conduit/firefox`** — Read-only Firefox profile snapshot reader (`places.sqlite` bookmarks + history) and bounded pure-Python `mozLz40\0` sessionstore decoder (`recovery.jsonlz4` open tabs & window groups) enforcing zero live profile write locks and URL query-secret stripping.
- **`conduit/discord`** — Discord HTTPS REST API v10 connector enforcing strict numeric Snowflake path validation (`^[0-9]{15,20}$`), deterministic `X-RateLimit-*` / `Retry-After` waits, monotonic Snowflake CAS watermarks in `bedrock` `OperationalStatePort`, local `bedrock` `DRAFT_ONLY` staging, and `GATED_WRITE` message/thread publication.
- **`conduit/proton`** — Loopback-only (`127.0.0.1`) Proton Bridge IMAP connector with pinned Bridge TLS certificate verification, RFC 5322 -> `alloy` `ValidatedCoreEnvelope` ingestion, and CAS-deduplicated `DRAFT_ONLY` IMAP `APPEND` into `"Drafts"` (`0` `smtplib` or outbound SMTP code across the repository).
- **`conduit/gateway`** — Stream-injected `conduit` CLI (`ingest`, `draft-mail [--apply]`, `mcp`, `lumo-bundle [--apply]`, `seal`), stdio MCP hub with truthful `ToolAnnotations`, Proton Lumo Desktop MCP + Skill bundle exporter, and transactional `blueprint.json` + `dossier.json` sealer.
