"""Declarative BedrockManifest AWS/offline runtime port resolver for Conduit (INV-016)."""

import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Final

from alloy.domain import UtcIsoTimestampStr, ValidatedCoreEnvelope, encode_jcs_arbitrary
from augur.gateway import resolve_contained_manifest_path
from bedrock.aws import DynamoOperationalStateStore, S3ArtifactLake
from bedrock.domain import (
    ArtifactLakePort,
    OperationalStatePort,
    Sha256HexStr,
    load_bedrock_manifest,
)
from bedrock.local import LocalCasArtifactLake, LocalSqliteStateStore
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    BoundedText,
    ContainedPath,
    IdentifierStr,
    InstanceGuard,
    NonNegativeInt,
    PositiveInt,
    ShortText,
    jezz_callable,
)
from pydantic import BaseModel, Field, ValidationError

type GuardedLakePort = Annotated[ArtifactLakePort, InstanceGuard(ArtifactLakePort)]
type GuardedStatePort = Annotated[OperationalStatePort, InstanceGuard(OperationalStatePort)]

CONDUIT_INGEST_WATERMARK_NAMESPACE: Final[str] = "conduit_ingest_watermarks"


class ConduitBedrockPortOverrides(BaseModel):
    """Optional caller or test port overrides honored by ``resolve_conduit_bedrock_ports``."""

    model_config = STRICT_FROZEN_CONFIG

    artifact_lake: GuardedLakePort | None = None
    state_store: GuardedStatePort | None = None


class ConduitBedrockPorts(BaseModel):
    """Resolved Bedrock artifact-lake and operational-state ports (zero LanceDB in Conduit)."""

    model_config = STRICT_FROZEN_CONFIG

    artifact_lake: GuardedLakePort
    state_store: GuardedStatePort
    is_aws_backed: bool = False


class ConduitIngestWatermark(BaseModel):
    """Monotonic operational watermark record for Plane A ``conduit ingest --persist``."""

    model_config = STRICT_FROZEN_CONFIG

    connector_id: IdentifierStr
    batches_persisted: PositiveInt
    envelopes_ingested: NonNegativeInt
    total_envelopes_ingested: NonNegativeInt
    last_source_event_at: UtcIsoTimestampStr
    batch_sha256: Sha256HexStr


@jezz_callable
def coalesce_bedrock_manifest_arg(
    cli_manifest: BoundedText | None = None,
    toml_manifest: BoundedText | None = None,
) -> ShortText | None:
    """Resolve ``--bedrock-manifest`` CLI flag with precedence over ``[bedrock].manifest``."""
    if cli_manifest is not None:
        cleaned_cli = cli_manifest.strip()
        if not cleaned_cli:
            msg = "Bedrock manifest path must be non-empty."
            raise ValueError(msg)
        return cleaned_cli
    if toml_manifest is not None:
        cleaned_toml = toml_manifest.strip()
        if not cleaned_toml:
            msg = "Bedrock manifest path must be non-empty."
            raise ValueError(msg)
        return cleaned_toml
    return None


@jezz_callable
def resolve_conduit_bedrock_ports(
    workspace_root: Path,
    *,
    manifest_path: ShortText | None = None,
    overrides: ConduitBedrockPortOverrides | None = None,
) -> ConduitBedrockPorts:
    """Bind offline ``.conduit`` ports or AWS S3/DynamoDB ports from a ``BedrockManifest``."""
    anchor = workspace_root.resolve()
    ov = overrides if overrides is not None else ConduitBedrockPortOverrides()
    if manifest_path is None:
        lake: ArtifactLakePort = (
            ov.artifact_lake
            if ov.artifact_lake is not None
            else LocalCasArtifactLake(ContainedPath.from_parts(anchor, ".conduit/lake"))
        )
        store: OperationalStatePort = (
            ov.state_store
            if ov.state_store is not None
            else LocalSqliteStateStore(ContainedPath.from_parts(anchor, ".conduit/state.db"))
        )
        return ConduitBedrockPorts(
            artifact_lake=lake,
            state_store=store,
            is_aws_backed=False,
        )

    manifest_cp = resolve_contained_manifest_path(anchor, manifest_path)
    manifest = load_bedrock_manifest(manifest_cp)
    aws_lake: ArtifactLakePort = (
        ov.artifact_lake
        if ov.artifact_lake is not None
        else S3ArtifactLake(
            manifest.lake.bucket_name,
            key_prefix=manifest.lake.key_prefix,
            region_name=manifest.aws_region,
            timeout_sec=manifest.timeout_sec,
            sse_algorithm=manifest.lake.sse_algorithm,
        )
    )
    aws_store: OperationalStatePort = (
        ov.state_store
        if ov.state_store is not None
        else DynamoOperationalStateStore(
            manifest.state.table_name,
            region_name=manifest.aws_region,
            timeout_sec=manifest.timeout_sec,
        )
    )
    return ConduitBedrockPorts(
        artifact_lake=aws_lake,
        state_store=aws_store,
        is_aws_backed=True,
    )


def _normalize_utc_ms_iso(raw_iso: str) -> str:
    parsed = datetime.fromisoformat(raw_iso.replace("Z", "+00:00")).astimezone(UTC)
    return f"{parsed.strftime('%Y-%m-%dT%H:%M:%S')}.{parsed.microsecond // 1000:03d}Z"


def _decode_prior_watermark(raw_bytes: bytes) -> ConduitIngestWatermark | None:
    try:
        return ConduitIngestWatermark.model_validate_json(raw_bytes)
    except ValidationError:
        return None


def _next_monotonic_cursor(
    envelopes: Sequence[ValidatedCoreEnvelope],
    prior: ConduitIngestWatermark | None,
) -> str:
    if envelopes:
        candidate = max(_normalize_utc_ms_iso(env.core_event.source_event_at) for env in envelopes)
    elif prior is not None:
        candidate = _normalize_utc_ms_iso(prior.last_source_event_at)
    else:
        candidate = _normalize_utc_ms_iso(datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z"))
    if prior is None:
        return candidate
    return max(_normalize_utc_ms_iso(prior.last_source_event_at), candidate)


@jezz_callable
def persist_conduit_ingest_batch(
    connector_id: IdentifierStr,
    envelopes: Annotated[
        Sequence[ValidatedCoreEnvelope],
        Field(max_length=500),
    ],
    ports: ConduitBedrockPorts,
) -> ShortText:
    """Archive canonical RFC 8785 JCS envelope batch and advance CAS ingest watermark."""
    batch_jcs = encode_jcs_arbitrary([env.model_dump(mode="json") for env in envelopes])
    receipt = ports.artifact_lake.put_blob(
        batch_jcs.encode("utf-8"),
        media_type="application/json",
    )
    existing = ports.state_store.get_state(CONDUIT_INGEST_WATERMARK_NAMESPACE, connector_id)
    expected_version = existing.version if existing is not None else 0
    prior = _decode_prior_watermark(existing.payload_bytes) if existing is not None else None
    prior_batches = prior.batches_persisted if prior is not None else 0
    prior_total = prior.total_envelopes_ingested if prior is not None else 0
    watermark = ConduitIngestWatermark(
        connector_id=connector_id,
        batches_persisted=prior_batches + 1,
        envelopes_ingested=len(envelopes),
        total_envelopes_ingested=prior_total + len(envelopes),
        last_source_event_at=_next_monotonic_cursor(envelopes, prior),
        batch_sha256=receipt.sha256_hex,
    )
    wm_jcs = encode_jcs_arbitrary(watermark.model_dump(mode="json"))
    now_ms = max(0, int(time.time() * 1000))
    ports.state_store.put_state_cas(
        CONDUIT_INGEST_WATERMARK_NAMESPACE,
        connector_id,
        wm_jcs.encode("utf-8"),
        expected_version=expected_version,
        updated_at_epoch_ms=now_ms,
        spill_artifact_uri=receipt.artifact_uri,
    )
    return receipt.artifact_uri
