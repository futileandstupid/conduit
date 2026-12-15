"""Proton Lumo Desktop stdio MCP manifest and Skill bundle exporter (INV-010)."""

from typing import Annotated, Final

from bedrock.domain import Sha256HexStr, compute_sha256_hex
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    ContainedPath,
    IdentifierStr,
    ShortText,
    jezz_callable,
)
from pydantic import BaseModel, Field

from conduit.gateway.sealer import atomic_write_contained_text

_MANIFEST_FILENAME: Final[str] = "mcp_servers.json"
_TRIAGE_SKILL_REL: Final[str] = "skills/epistemic-triage/SKILL.md"
_DRAFT_SKILL_REL: Final[str] = "skills/draft-synthesis/SKILL.md"

_EPISTEMIC_TRIAGE_SKILL_MD: Final[str] = """---
name: epistemic-triage
description: Combine Augur provenance-verified research with Conduit READ_ONLY personal context.
---

# Epistemic Context Triage (`augur` + `conduit`)

1. Query local browser bookmarks/tabs (`firefox_search_places`, `firefox_list_open_tabs`),
   allowlisted Discord channels (`discord_search_channel_messages`), and loopback Proton Bridge
   mail threads (`proton_search_messages`) in `READ_ONLY` posture.
2. Cross-check external claims through `augur_research` so every synthesized claim carries an
   archived `bedrock` CAS SHA-256 `ProvenanceSpan` audited by an independent model family.
3. Never treat unsanitized query tokens, fragments, or unverified single-model prose as ground
   truth.
"""

_DRAFT_SYNTHESIS_SKILL_MD: Final[str] = """---
name: draft-synthesis
description: Stage DRAFT_ONLY Proton Mail replies and local Discord drafts for human review.
---

# Supervised Draft Synthesis (`DRAFT_ONLY`)

1. Inspect capabilities via `conduit_list_capabilities` to confirm `effective_ceiling_rank <= 1`.
2. For email replies, invoke `proton_create_draft` with a deterministic `correlation_key` to
   execute an idempotent IMAP `APPEND` into Proton Bridge `Drafts` over `127.0.0.1` pinned TLS.
3. For Discord summaries, invoke `discord_stage_draft` to persist the draft inside local `bedrock`
   state with zero outbound HTTP `POST`.
4. Present the staged draft ID and correlation key to the human operator for final review and send.
"""


class LumoMcpServerEntry(BaseModel):
    """Single stdio MCP server command specification without hardcoded home paths."""

    model_config = STRICT_FROZEN_CONFIG

    command: IdentifierStr
    args: Annotated[
        tuple[ShortText, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=32),
    ]


class LumoMcpManifest(BaseModel):
    """Proton Lumo Desktop stdio MCP configuration uniting ``augur`` and ``conduit``."""

    model_config = STRICT_FROZEN_CONFIG

    schema_version: IdentifierStr = "1.0"
    mcpServers: Annotated[
        dict[IdentifierStr, LumoMcpServerEntry],
        Field(min_length=1, max_length=16),
    ]


class LumoBundleExportReport(BaseModel):
    """Dry-run or applied Proton Lumo Desktop integration bundle export receipt."""

    model_config = STRICT_FROZEN_CONFIG

    dry_run: bool
    bundle_rel_dir: IdentifierStr
    manifest_sha256: Sha256HexStr
    files: Annotated[
        tuple[IdentifierStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=16),
    ]
    manifest: LumoMcpManifest


def _reject_absolute_or_home_anchor(value: str, field_name: str) -> None:
    stripped = value.strip()
    if stripped.startswith(("/", "~", "\\")) or ".." in stripped.split("/"):
        msg = (
            f"Lumo bundle {field_name} must be a relative or bare command anchor without "
            f"hardcoded user home or traversal segments, got '{value}' (INV-010, JBC-SEC-006)."
        )
        raise ValueError(msg)


def _build_lumo_manifest(
    command_runner: IdentifierStr,
    workspace_rel_anchor: IdentifierStr,
) -> LumoMcpManifest:
    _reject_absolute_or_home_anchor(command_runner, "command_runner")
    _reject_absolute_or_home_anchor(workspace_rel_anchor, "workspace_rel_anchor")
    return LumoMcpManifest(
        mcpServers={
            "augur": LumoMcpServerEntry(
                command=command_runner,
                args=(
                    "run",
                    "augur",
                    "mcp",
                    "--root",
                    workspace_rel_anchor,
                    "--posture",
                    "read_only",
                ),
            ),
            "conduit": LumoMcpServerEntry(
                command=command_runner,
                args=(
                    "run",
                    "conduit",
                    "mcp",
                    "--root",
                    workspace_rel_anchor,
                    "--posture",
                    "draft_only",
                ),
            ),
        }
    )


@jezz_callable
def export_lumo_integration_bundle(
    bundle_dir: ContainedPath,
    *,
    apply: bool = False,
    command_runner: IdentifierStr = "uv",
    workspace_rel_anchor: IdentifierStr = ".",
) -> LumoBundleExportReport:
    """Preview or write Proton Lumo Desktop MCP manifest + Skill bundle inside ``bundle_dir``."""
    manifest = _build_lumo_manifest(command_runner, workspace_rel_anchor)
    manifest_json = manifest.model_dump_json(indent=2) + "\n"
    manifest_sha = compute_sha256_hex(manifest_json.encode("utf-8"))
    planned: tuple[tuple[str, str], ...] = (
        (_MANIFEST_FILENAME, manifest_json),
        (_DRAFT_SKILL_REL, _DRAFT_SYNTHESIS_SKILL_MD),
        (_TRIAGE_SKILL_REL, _EPISTEMIC_TRIAGE_SKILL_MD),
    )
    rel_names = tuple(rel for rel, _ in planned)

    if apply:
        bundle_root = bundle_dir.resolved_path
        bundle_root.mkdir(parents=True, exist_ok=True)
        for rel_file, text in planned:
            target_cp = ContainedPath.from_parts(bundle_root, rel_file)
            atomic_write_contained_text(target_cp, text)

    return LumoBundleExportReport(
        dry_run=not apply,
        bundle_rel_dir=bundle_dir.relative_posix,
        manifest_sha256=manifest_sha,
        files=rel_names,
        manifest=manifest,
    )
