# `conduit` — Statutory Workspace Instructions

## Role & Topological Dependencies
`futileandstupid/conduit` depends downward on `jezz@v0.9.3`, `bedrock@v0.1.0`, `alloy@v0.1.0`, and `augur@v0.1.0` under **Permit-and-Contract Engineering (`PCE`)** and **Jezz Software Building Code (`JBC` Edition 1.3)**:
- Zero hardcoded filesystem paths (`JBC-SEC-006`), Firefox profile directories, Discord guild/channel IDs, Proton Bridge credentials, or raw tokens (`JBC-SEC-002`). All filesystem paths resolve from `ContainedPath` anchors; all credentials resolve via `CredentialVaultUriRef` (`pass://`, `keychain://`, `op://`, `env://`).
- `smtplib` and all outbound SMTP submission code are structurally omitted across the repository (`INV-001`, `INV-009`). Proton Bridge mutations are capped at `MutationPosture.DRAFT_ONLY` (`rank <= 1`) via IMAP `APPEND` to `"Drafts"` over `127.0.0.1` with pinned Bridge TLS CA verification.
- Firefox `places.sqlite` access operates strictly via read-only snapshot copies or `?mode=ro` SQLite URIs, and `mozLz40\0` session decoding enforces `LoopBudget` and byte-cap ceilings during decompression (`INV-004`, `INV-005`).
- Discord REST v10 endpoints validate numeric Snowflake path segments (`^[0-9]{15,20}$`), stream response bodies under a `512 KiB` byte cap with `follow_redirects=False`, and stage `DRAFT_ONLY` messages locally in `bedrock` `OperationalStatePort` (`INV-006`, `INV-007`).

## Compartment Topology (`src/conduit/`)
- `conduit/domain` — Frozen Pydantic v2 schemas, Z3-proved posture/port/timeout/rate-limit/Snowflake kernels, and `sanitize_captured_url`.
- `conduit/firefox` — Read-only `places.sqlite` snapshot reader, pure-Python bounded `mozLz40\0` decoder, and `FirefoxConnector` (`augur.domain.ConnectorPort`).
- `conduit/discord` — Discord REST v10 adapter, rate-limit & Snowflake CAS watermark tracker, local `bedrock` draft stager, and `DiscordConnector`.
- `conduit/proton` — `127.0.0.1` pinned-TLS Proton Bridge IMAP client, RFC 5322 parser/builder, CAS-deduplicated `Drafts` `APPEND`, and `ProtonBridgeConnector`.
- `conduit/gateway` — `conduit` CLI (`ingest`, `draft-mail [--apply]`, `mcp`, `lumo-bundle [--apply]`, `seal`), stdio MCP server, Proton Lumo Desktop MCP + Skill bundle exporter, and transactional workspace sealer.
