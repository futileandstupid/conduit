"""Discord HTTPS REST v10 Dual-Plane connector, Snowflake CAS watermarks, & local staging."""

import asyncio
import contextlib
import math
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Annotated, ClassVar, Final, Literal, Self

import httpx
from alloy.domain import (
    AlloyFieldMeta,
    CoreRecord,
    ValidatedCoreEnvelope,
    compile_dataset_contract,
    encode_jcs_arbitrary,
    frame_raw_wire,
    ingest_wire_with_model,
)
from augur.domain import (
    BoundConnectorCapability,
    BoundedIngestBatchLimit,
    ConnectorCapabilitySpec,
    MutationPosture,
)
from bedrock.domain import (
    CasConflictError,
    OperationalStatePort,
)
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    BoundedText,
    BudgetExceededError,
    IdentifierStr,
    InstanceGuard,
    LoopBudget,
    NonNegativeInt,
    ShortText,
    jezz_callable,
)
from jezz.secrets import (
    GuardedSecretProvider,
    SecretProviderPort,
    build_default_secret_registry,
)
from pydantic import BaseModel, Field, TypeAdapter, model_validator

from conduit.domain import (
    DISCORD_API_V10_BASE_URL,
    MAX_RATE_LIMIT_WAIT_MS,
    DiscordConnectorConfig,
    DiscordMessagePostReceipt,
    DiscordMessageText,
    DiscordStagedDraft,
    SnowflakeIdStr,
    clamp_http_timeout_sec,
    clamp_rate_limit_wait_ms,
    is_monotonic_snowflake_advance,
    sanitize_captured_url,
    split_discord_snowflake,
    validate_snowflake_id,
)

type _JsonScalar = str | int | float | bool | None
type DiscordJsonValue = _JsonScalar | list[DiscordJsonValue] | dict[str, DiscordJsonValue]
type DiscordJsonMap = dict[str, DiscordJsonValue]
type GuardedStateStore = Annotated[OperationalStatePort, InstanceGuard(OperationalStatePort)]
type GuardedAsyncHttpClient = Annotated[httpx.AsyncClient, InstanceGuard(httpx.AsyncClient)]
type SleepMsCallable = Callable[[int], Awaitable[None]]
type GuardedSleepFn = Annotated[SleepMsCallable, InstanceGuard(Callable)]
type BoundedChannelFetchLimit = Annotated[int, Field(ge=1, le=100)]

_JSON_VALUE_ADAPTER: Final[TypeAdapter[DiscordJsonValue]] = TypeAdapter(DiscordJsonValue)
_WATERMARK_NAMESPACE: Final[str] = "discord_v10_channel_watermarks"
_STAGED_DRAFT_NAMESPACE: Final[str] = "discord_v10_staged_drafts"
_POST_WATERMARK_NAMESPACE: Final[str] = "discord_v10_post_watermarks"
_SECRET_AUDIT_REASON: Final[str] = "conduit Discord REST API v10 host bot credential resolution"
_STREAM_CHUNK_BYTES: Final[int] = 16_384
_CAS_MAX_ATTEMPTS: Final[int] = 4
_RATE_LIMIT_MAX_ATTEMPTS: Final[int] = 2
_STALE_IN_FLIGHT_LEASE_MS: Final[int] = 120_000
_EMBEDDED_URL_RE: Final[re.Pattern[str]] = re.compile(r"https?://[^\s<>\"')]+")
_BODY_RETRY_AFTER_RE: Final[re.Pattern[bytes]] = re.compile(
    rb'"retry_after"\s*:\s*"?([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?'
    rb'|[+-]?(?:inf|infinity|nan))"?',
    re.IGNORECASE,
)


class DiscordMessageRecord(CoreRecord):
    """Canonical Alloy CoreRecord for normalized Discord REST API v10 channel messages."""

    __event_source__: ClassVar[str] = "discord_v10"
    __event_discriminator__: ClassVar[str] = "channel_message"
    __schema_version__: ClassVar[str] = "1-0-0"

    guild_id: Annotated[
        SnowflakeIdStr,
        AlloyFieldMeta(correlation_namespace="discord_guild"),
    ]
    channel_id: Annotated[
        SnowflakeIdStr,
        AlloyFieldMeta(correlation_namespace="discord_channel"),
    ]
    message_id: Annotated[
        SnowflakeIdStr,
        AlloyFieldMeta(correlation_namespace="discord_message"),
    ]
    author_id: SnowflakeIdStr
    content_sanitized: BoundedText


_DISCORD_CONTRACT: Final = compile_dataset_contract(DiscordMessageRecord)


class DiscordPostRequest(BaseModel):
    """GATED_WRITE Discord message publication specification with correlation key (INV-007)."""

    model_config = STRICT_FROZEN_CONFIG

    correlation_key: IdentifierStr
    channel_id: SnowflakeIdStr
    content: DiscordMessageText
    reply_to_message_id: SnowflakeIdStr | None = None

    @model_validator(mode="after")
    def _verify_snowflakes(self) -> Self:
        validate_snowflake_id(self.channel_id)
        if self.reply_to_message_id is not None:
            validate_snowflake_id(self.reply_to_message_id)
        return self


class _PersistedChannelWatermark(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    last_message_id: SnowflakeIdStr


class _PersistedPostWatermark(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    status: Literal["in_flight", "published", "failed", "ambiguous"]
    channel_id: SnowflakeIdStr
    remote_message_id: IdentifierStr
    claimed_at_epoch_ms: NonNegativeInt


@dataclass(frozen=True)
class _DiscordRuntimeCtx:
    config: DiscordConnectorConfig
    state_store: OperationalStatePort
    secret_provider: SecretProviderPort
    http_client: httpx.AsyncClient | None
    sleep_ms_fn: SleepMsCallable


@dataclass(frozen=True)
class _PreparedDiscordRequest:
    method: Literal["GET", "POST"]
    url: httpx.URL
    headers: Mapping[str, str]
    params: Mapping[str, str] | None = None
    json_body: DiscordJsonMap | None = None


async def _default_sleep_ms(wait_ms: int) -> None:
    if wait_ms > 0:
        await asyncio.sleep(wait_ms / 1000.0)


def _now_ms(override_ms: int | None) -> int:
    if override_ms is not None:
        return max(0, override_ms)
    return max(0, int(time.time() * 1000))


def _extract_non_empty_str(mapping: Mapping[str, DiscordJsonValue], key: str) -> str | None:
    val = mapping.get(key)
    if not isinstance(val, str):
        return None
    stripped = val.strip()
    return stripped if stripped else None


def _sanitize_embedded_urls_in_text(raw_text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        cand = match.group(0)
        try:
            return sanitize_captured_url(cand)
        except ValueError:
            return "[redacted-invalid-url]"

    return _EMBEDDED_URL_RE.sub(_replace, raw_text)[:65_536]


def _require_allowlisted_channel(config: DiscordConnectorConfig, channel_id: str) -> SnowflakeIdStr:
    validate_snowflake_id(config.guild_id)
    valid_channel = validate_snowflake_id(channel_id)
    if valid_channel not in config.allowlisted_channel_ids:
        msg = (
            f"Discord channel_id '{valid_channel}' is not in allowlisted_channel_ids "
            f"for guild '{config.guild_id}' (INV-006)."
        )
        raise ValueError(msg)
    return valid_channel


def _build_channel_messages_url(
    config: DiscordConnectorConfig,
    channel_id: str,
    *,
    message_id: str | None = None,
) -> httpx.URL:
    if config.base_url != DISCORD_API_V10_BASE_URL:
        msg = f"Discord base_url must equal '{DISCORD_API_V10_BASE_URL}'."
        raise ValueError(msg)
    valid_ch = _require_allowlisted_channel(config, channel_id)
    if message_id is not None:
        valid_msg = validate_snowflake_id(message_id)
        return httpx.URL(f"{DISCORD_API_V10_BASE_URL}/channels/{valid_ch}/messages/{valid_msg}")
    return httpx.URL(f"{DISCORD_API_V10_BASE_URL}/channels/{valid_ch}/messages")


def _build_bot_headers(
    config: DiscordConnectorConfig,
    secret_provider: SecretProviderPort,
) -> dict[str, str]:
    resolved = secret_provider.resolve_uri(
        config.credential_ref.uri,
        reason=_SECRET_AUDIT_REASON,
    )
    return {
        "Authorization": f"Bot {resolved.get_secret_value()}",
        "Accept": "application/json",
    }


def _seconds_float_to_wait_ms(parsed: float) -> int:
    if math.isnan(parsed) or parsed <= 0.0:
        return 0
    if math.isinf(parsed) or parsed >= float(MAX_RATE_LIMIT_WAIT_MS):
        return clamp_rate_limit_wait_ms(MAX_RATE_LIMIT_WAIT_MS)
    scaled_ms = parsed * 1000.0
    if math.isinf(scaled_ms) or scaled_ms >= float(MAX_RATE_LIMIT_WAIT_MS):
        return clamp_rate_limit_wait_ms(MAX_RATE_LIMIT_WAIT_MS)
    return clamp_rate_limit_wait_ms(math.ceil(scaled_ms))


def _parse_wait_header_ms(raw_seconds: str | None) -> int:
    if raw_seconds is None or not raw_seconds.strip():
        return 0
    try:
        parsed = float(raw_seconds.strip())
    except ValueError:
        return 0
    return _seconds_float_to_wait_ms(parsed)


async def _read_streamed_response_bytes(resp: httpx.Response, max_bytes: int) -> bytes:
    buf = bytearray()
    max_chunks = (max_bytes // _STREAM_CHUNK_BYTES) + 64
    budget = LoopBudget(max_steps=max_chunks)
    async for chunk in resp.aiter_bytes(chunk_size=_STREAM_CHUNK_BYTES):
        budget.tick()
        if len(buf) + len(chunk) > max_bytes:
            msg = (
                f"Discord HTTP response exceeded {max_bytes}-byte streaming cap "
                "(INV-006, JBC-FLT-006)."
            )
            raise BudgetExceededError(msg)
        buf.extend(chunk)
    return bytes(buf)


def _extract_429_wait_ms(headers: httpx.Headers, body_bytes: bytes) -> int:
    header_ms = _parse_wait_header_ms(headers.get("Retry-After"))
    if header_ms > 0 or not body_bytes:
        return header_ms
    try:
        decoded = _JSON_VALUE_ADAPTER.validate_json(body_bytes)
    except ValueError:
        matched = _BODY_RETRY_AFTER_RE.search(body_bytes[:4096])
        if matched is not None:
            return _parse_wait_header_ms(matched.group(1).decode("ascii", errors="ignore"))
        return 0
    if isinstance(decoded, dict):
        ra = decoded.get("retry_after")
        if isinstance(ra, int | float) and not isinstance(ra, bool):
            return _seconds_float_to_wait_ms(float(ra))
        if isinstance(ra, str):
            return _parse_wait_header_ms(ra)
    return 0


async def _send_single_streamed_request(
    client: httpx.AsyncClient,
    req: httpx.Request,
    timeout_sec: int,
    max_bytes: int,
) -> tuple[int, httpx.Headers, bytes, httpx.Response]:
    async with asyncio.timeout(float(timeout_sec)):
        resp = await client.send(req, stream=True, follow_redirects=False)
        try:
            if 300 <= resp.status_code < 400:
                msg = f"Discord HTTP redirect ({resp.status_code}) rejected fail-closed (INV-006)."
                raise ValueError(msg)
            raw_bytes = await _read_streamed_response_bytes(resp, max_bytes)
        finally:
            await resp.aclose()
    return resp.status_code, resp.headers, raw_bytes, resp


async def _execute_prepared_with_rate_limit(
    ctx: _DiscordRuntimeCtx,
    client: httpx.AsyncClient,
    prepared: _PreparedDiscordRequest,
) -> DiscordJsonValue:
    timeout_sec = clamp_http_timeout_sec(ctx.config.timeout_sec)
    budget = LoopBudget(max_steps=_RATE_LIMIT_MAX_ATTEMPTS)
    attempt = 0
    while attempt < _RATE_LIMIT_MAX_ATTEMPTS:
        budget.tick()
        attempt += 1
        req = client.build_request(
            prepared.method,
            prepared.url,
            headers=prepared.headers,
            params=prepared.params,
            json=prepared.json_body,
            timeout=float(timeout_sec),
        )
        status, resp_headers, body_bytes, resp = await _send_single_streamed_request(
            client,
            req,
            timeout_sec,
            ctx.config.max_response_bytes,
        )
        if status == 429 and attempt < _RATE_LIMIT_MAX_ATTEMPTS:
            await ctx.sleep_ms_fn(_extract_429_wait_ms(resp_headers, body_bytes))
            continue
        resp.raise_for_status()
        if resp_headers.get("X-RateLimit-Remaining") == "0":
            exhaust_ms = _parse_wait_header_ms(
                resp_headers.get("X-RateLimit-Reset-After") or resp_headers.get("Retry-After")
            )
            if exhaust_ms > 0:
                await ctx.sleep_ms_fn(exhaust_ms)
        return _JSON_VALUE_ADAPTER.validate_json(body_bytes) if body_bytes else {}
    msg = "Exhausted Discord REST v10 rate-limit retry budget."
    raise RuntimeError(msg)


async def _dispatch_prepared_discord_request(
    ctx: _DiscordRuntimeCtx,
    prepared: _PreparedDiscordRequest,
) -> DiscordJsonValue:
    if ctx.http_client is not None:
        return await _execute_prepared_with_rate_limit(ctx, ctx.http_client, prepared)
    timeout_sec = clamp_http_timeout_sec(ctx.config.timeout_sec)
    async with httpx.AsyncClient(timeout=float(timeout_sec)) as owned_client:
        return await _execute_prepared_with_rate_limit(ctx, owned_client, prepared)


async def _dispatch_discord_request(
    ctx: _DiscordRuntimeCtx,
    method: Literal["GET", "POST"],
    url: httpx.URL,
    *,
    params: Mapping[str, str] | None = None,
    json_body: DiscordJsonMap | None = None,
) -> DiscordJsonValue:
    headers = _build_bot_headers(ctx.config, ctx.secret_provider)
    prepared = _PreparedDiscordRequest(
        method=method,
        url=url,
        headers=headers,
        params=params,
        json_body=json_body,
    )
    return await _dispatch_prepared_discord_request(ctx, prepared)


@jezz_callable
def advance_channel_snowflake_watermark(
    state_store: GuardedStateStore,
    channel_id: SnowflakeIdStr,
    candidate_id: SnowflakeIdStr,
    *,
    now_epoch_ms: NonNegativeInt | None = None,
) -> tuple[SnowflakeIdStr, bool]:
    """Advance per-channel Snowflake CAS watermark iff strictly monotonic (INV-002, INV-006)."""
    valid_ch = validate_snowflake_id(channel_id)
    valid_next = validate_snowflake_id(candidate_id)
    next_off, next_low = split_discord_snowflake(valid_next)
    state_key = f"channel_{valid_ch}"
    now_val = _now_ms(now_epoch_ms)
    encoded = _PersistedChannelWatermark(last_message_id=valid_next).model_dump_json().encode()

    budget = LoopBudget(max_steps=_CAS_MAX_ATTEMPTS)
    attempt = 0
    while attempt < _CAS_MAX_ATTEMPTS:
        budget.tick()
        attempt += 1
        existing = state_store.get_state(_WATERMARK_NAMESPACE, state_key)
        expected_ver = 0
        if existing is not None:
            prev = _PersistedChannelWatermark.model_validate_json(
                existing.payload_bytes.decode("utf-8")
            )
            prev_off, prev_low = split_discord_snowflake(prev.last_message_id)
            if not is_monotonic_snowflake_advance(prev_off, prev_low, next_off, next_low):
                return prev.last_message_id, False
            expected_ver = existing.version
        try:
            state_store.put_state_cas(
                _WATERMARK_NAMESPACE,
                state_key,
                encoded,
                expected_version=expected_ver,
                updated_at_epoch_ms=now_val,
            )
            return valid_next, True
        except CasConflictError:
            if attempt >= _CAS_MAX_ATTEMPTS:
                raise
    msg = f"Exhausted CAS retry budget advancing Discord watermark for '{valid_ch}'."
    raise CasConflictError(msg)


def _read_channel_watermark(
    state_store: OperationalStatePort,
    channel_id: SnowflakeIdStr,
) -> SnowflakeIdStr | None:
    rec = state_store.get_state(_WATERMARK_NAMESPACE, f"channel_{channel_id}")
    if rec is None:
        return None
    parsed = _PersistedChannelWatermark.model_validate_json(rec.payload_bytes.decode("utf-8"))
    return parsed.last_message_id


@jezz_callable
def stage_discord_draft_locally(
    config: DiscordConnectorConfig,
    *,
    state_store: GuardedStateStore,
    draft_id: IdentifierStr,
    channel_id: SnowflakeIdStr,
    content: DiscordMessageText,
    reply_to_message_id: SnowflakeIdStr | None = None,
) -> DiscordStagedDraft:
    """Persist a Discord DRAFT_ONLY message strictly inside local bedrock state (INV-007)."""
    valid_ch = _require_allowlisted_channel(config, channel_id)
    if reply_to_message_id is not None:
        validate_snowflake_id(reply_to_message_id)
    now_val = _now_ms(None)
    existing = state_store.get_state(_STAGED_DRAFT_NAMESPACE, draft_id)
    expected_ver = 0
    if existing is not None:
        prev = DiscordStagedDraft.model_validate_json(existing.payload_bytes.decode("utf-8"))
        if (
            prev.channel_id == valid_ch
            and prev.content == content
            and prev.reply_to_message_id == reply_to_message_id
        ):
            return prev.model_copy(update={"deduplicated": True, "cas_version": existing.version})
        expected_ver = existing.version

    candidate = DiscordStagedDraft(
        draft_id=draft_id,
        guild_id=config.guild_id,
        channel_id=valid_ch,
        content=content,
        reply_to_message_id=reply_to_message_id,
        staged_at=config.default_ingest_timestamp,
        cas_version=expected_ver + 1,
        deduplicated=False,
    )
    saved = state_store.put_state_cas(
        _STAGED_DRAFT_NAMESPACE,
        draft_id,
        candidate.model_dump_json().encode("utf-8"),
        expected_version=expected_ver,
        updated_at_epoch_ms=now_val,
    )
    return candidate.model_copy(update={"cas_version": saved.version})


def _inspect_post_watermark(
    raw_payload: bytes,
    correlation_key: str,
    version: int,
    now_val: int,
) -> DiscordMessagePostReceipt | None:
    wm = _PersistedPostWatermark.model_validate_json(raw_payload.decode("utf-8"))
    if wm.status == "published":
        valid_remote = validate_snowflake_id(wm.remote_message_id)
        return DiscordMessagePostReceipt(
            correlation_key=correlation_key,
            channel_id=wm.channel_id,
            remote_message_id=valid_remote,
            deduplicated=True,
            cas_version=max(1, version),
        )
    if wm.status == "ambiguous":
        msg = (
            f"Discord GATED_WRITE for '{correlation_key}' has ambiguous post-transmission "
            f"outcome (version={version}); automatic retry blocked fail-closed (INV-013)."
        )
        raise CasConflictError(msg)
    if wm.status == "in_flight" and (now_val - wm.claimed_at_epoch_ms) <= _STALE_IN_FLIGHT_LEASE_MS:
        msg = (
            f"Discord GATED_WRITE for '{correlation_key}' is already in_flight "
            f"(version={version}) (INV-007)."
        )
        raise CasConflictError(msg)
    return None


def _claim_post_lease(
    state_store: OperationalStatePort,
    correlation_key: str,
    channel_id: SnowflakeIdStr,
    now_val: int,
) -> tuple[int | None, DiscordMessagePostReceipt | None]:
    in_flight = (
        _PersistedPostWatermark(
            status="in_flight",
            channel_id=channel_id,
            remote_message_id="pending",
            claimed_at_epoch_ms=now_val,
        )
        .model_dump_json()
        .encode("utf-8")
    )
    budget = LoopBudget(max_steps=_CAS_MAX_ATTEMPTS)
    attempt = 0
    while attempt < _CAS_MAX_ATTEMPTS:
        budget.tick()
        attempt += 1
        existing = state_store.get_state(_POST_WATERMARK_NAMESPACE, correlation_key)
        expected_ver = 0
        if existing is not None:
            dedup = _inspect_post_watermark(
                existing.payload_bytes,
                correlation_key,
                existing.version,
                now_val,
            )
            if dedup is not None:
                return None, dedup
            expected_ver = existing.version
        try:
            claimed = state_store.put_state_cas(
                _POST_WATERMARK_NAMESPACE,
                correlation_key,
                in_flight,
                expected_version=expected_ver,
                updated_at_epoch_ms=now_val,
            )
            return claimed.version, None
        except CasConflictError:
            if attempt >= _CAS_MAX_ATTEMPTS:
                raise
    msg = f"Exhausted CAS retry budget claiming Discord post lease '{correlation_key}'."
    raise CasConflictError(msg)


def _persist_post_outcome(
    state_store: OperationalStatePort,
    correlation_key: str,
    claimed_ver: int,
    now_val: int,
    watermark: _PersistedPostWatermark,
) -> None:
    encoded = watermark.model_dump_json().encode("utf-8")
    try:
        state_store.put_state_cas(
            _POST_WATERMARK_NAMESPACE,
            correlation_key,
            encoded,
            expected_version=claimed_ver,
            updated_at_epoch_ms=now_val,
        )
    except CasConflictError:
        if watermark.status != "ambiguous":
            return
        existing = state_store.get_state(_POST_WATERMARK_NAMESPACE, correlation_key)
        if existing is None:
            return
        cur = _PersistedPostWatermark.model_validate_json(existing.payload_bytes.decode("utf-8"))
        if cur.status == "published":
            return
        with contextlib.suppress(CasConflictError):
            state_store.put_state_cas(
                _POST_WATERMARK_NAMESPACE,
                correlation_key,
                encoded,
                expected_version=existing.version,
                updated_at_epoch_ms=now_val,
            )


def _prepare_discord_post(
    config: DiscordConnectorConfig,
    request: DiscordPostRequest,
    state_store: OperationalStatePort,
    secret_provider: SecretProviderPort | None,
    http_client: httpx.AsyncClient | None,
) -> tuple[_DiscordRuntimeCtx, _PreparedDiscordRequest]:
    active_secrets: SecretProviderPort = (
        secret_provider if secret_provider is not None else build_default_secret_registry()
    )
    url = _build_channel_messages_url(config, request.channel_id)
    headers = _build_bot_headers(config, active_secrets)
    body: DiscordJsonMap = {"content": request.content}
    if request.reply_to_message_id is not None:
        body["message_reference"] = {"message_id": request.reply_to_message_id}
    ctx = _DiscordRuntimeCtx(
        config=config,
        state_store=state_store,
        secret_provider=active_secrets,
        http_client=http_client,
        sleep_ms_fn=_default_sleep_ms,
    )
    prepared = _PreparedDiscordRequest(
        method="POST",
        url=url,
        headers=headers,
        json_body=body,
    )
    return ctx, prepared


@jezz_callable
async def post_discord_message_idempotent(
    config: DiscordConnectorConfig,
    request: DiscordPostRequest,
    *,
    state_store: GuardedStateStore,
    secret_provider: GuardedSecretProvider | None = None,
    http_client: GuardedAsyncHttpClient | None = None,
    now_epoch_ms: NonNegativeInt | None = None,
) -> DiscordMessagePostReceipt:
    """Execute GATED_WRITE Discord POST with pre/post-transmission split & CAS deduplication."""
    valid_ch = _require_allowlisted_channel(config, request.channel_id)
    now_val = _now_ms(now_epoch_ms)
    claimed_ver, dedup = _claim_post_lease(
        state_store,
        request.correlation_key,
        valid_ch,
        now_val,
    )
    if dedup is not None or claimed_ver is None:
        assert dedup is not None
        return dedup

    try:
        ctx, prepared = _prepare_discord_post(
            config,
            request,
            state_store,
            secret_provider,
            http_client,
        )
    except BaseException:
        _persist_post_outcome(
            state_store,
            request.correlation_key,
            claimed_ver,
            now_val,
            _PersistedPostWatermark(
                status="failed",
                channel_id=valid_ch,
                remote_message_id="failed",
                claimed_at_epoch_ms=now_val,
            ),
        )
        raise

    remote_hint = "ambiguous"
    try:
        resp_val = await _dispatch_prepared_discord_request(ctx, prepared)
        raw_id = _extract_non_empty_str(resp_val, "id") if isinstance(resp_val, dict) else None
        if raw_id is None:
            msg = "Discord POST /messages response omitted valid string 'id'."
            raise ValueError(msg)
        remote_id = validate_snowflake_id(raw_id)
        remote_hint = remote_id
        published = _PersistedPostWatermark(
            status="published",
            channel_id=valid_ch,
            remote_message_id=remote_id,
            claimed_at_epoch_ms=now_val,
        )
        sealed = state_store.put_state_cas(
            _POST_WATERMARK_NAMESPACE,
            request.correlation_key,
            published.model_dump_json().encode("utf-8"),
            expected_version=claimed_ver,
            updated_at_epoch_ms=now_val,
        )
    except BaseException:
        _persist_post_outcome(
            state_store,
            request.correlation_key,
            claimed_ver,
            now_val,
            _PersistedPostWatermark(
                status="ambiguous",
                channel_id=valid_ch,
                remote_message_id=remote_hint,
                claimed_at_epoch_ms=now_val,
            ),
        )
        raise

    return DiscordMessagePostReceipt(
        correlation_key=request.correlation_key,
        channel_id=valid_ch,
        remote_message_id=remote_id,
        deduplicated=False,
        cas_version=sealed.version,
    )


def _extract_author_id(raw_msg: Mapping[str, DiscordJsonValue]) -> SnowflakeIdStr | None:
    author = raw_msg.get("author")
    if not isinstance(author, dict):
        return None
    raw_aid = _extract_non_empty_str(author, "id")
    if raw_aid is None:
        return None
    try:
        return validate_snowflake_id(raw_aid)
    except ValueError:
        return None


def _normalize_discord_msg_to_envelope(
    raw_msg: Mapping[str, DiscordJsonValue],
    guild_id: SnowflakeIdStr,
    fallback_channel_id: SnowflakeIdStr,
    default_ts: str,
) -> tuple[ValidatedCoreEnvelope | None, SnowflakeIdStr | None]:
    raw_mid = _extract_non_empty_str(raw_msg, "id")
    if raw_mid is None:
        return None, None
    try:
        msg_id = validate_snowflake_id(raw_mid)
    except ValueError:
        return None, None
    author_id = _extract_author_id(raw_msg)
    if author_id is None:
        return None, msg_id
    raw_ch = _extract_non_empty_str(raw_msg, "channel_id")
    ch_id = fallback_channel_id
    if raw_ch is not None:
        with contextlib.suppress(ValueError):
            ch_id = validate_snowflake_id(raw_ch)
    content_raw = raw_msg.get("content")
    clean_text = (
        _sanitize_embedded_urls_in_text(content_raw) if isinstance(content_raw, str) else ""
    )
    ts = _extract_non_empty_str(raw_msg, "timestamp") or default_ts
    wire = encode_jcs_arbitrary(
        {
            "guild_id": guild_id,
            "channel_id": ch_id,
            "message_id": msg_id,
            "author_id": author_id,
            "content_sanitized": clean_text,
            "source_event_at": ts,
        }
    )
    frame = frame_raw_wire(
        event_source=DiscordMessageRecord.__event_source__,
        event_discriminator=DiscordMessageRecord.__event_discriminator__,
        raw_payload=wire,
        ingested_at=default_ts,
    )
    disp = ingest_wire_with_model(
        frame,
        DiscordMessageRecord,
        default_ts,
        contract=_DISCORD_CONTRACT,
    )
    env = disp if isinstance(disp, ValidatedCoreEnvelope) else None
    return env, msg_id


async def _fetch_channel_raw_messages(
    ctx: _DiscordRuntimeCtx,
    channel_id: SnowflakeIdStr,
    limit: int,
    *,
    use_watermark: bool,
) -> list[DiscordJsonMap]:
    url = _build_channel_messages_url(ctx.config, channel_id)
    params: dict[str, str] = {"limit": str(min(100, max(1, limit)))}
    if use_watermark:
        wm = _read_channel_watermark(ctx.state_store, channel_id)
        if wm is not None:
            params["after"] = wm
    raw = await _dispatch_discord_request(ctx, "GET", url, params=params)
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _sanitize_plane_b_message(raw_msg: Mapping[str, DiscordJsonValue]) -> DiscordJsonValue | None:
    msg_id = _extract_non_empty_str(raw_msg, "id")
    if msg_id is None:
        return None
    try:
        valid_id = validate_snowflake_id(msg_id)
    except ValueError:
        return None
    raw_content = raw_msg.get("content")
    clean_content = (
        _sanitize_embedded_urls_in_text(raw_content) if isinstance(raw_content, str) else ""
    )
    return {
        "id": valid_id,
        "content": clean_content,
        "timestamp": _extract_non_empty_str(raw_msg, "timestamp") or "",
    }


def _build_discord_specs(connector_id: str) -> tuple[ConnectorCapabilitySpec, ...]:
    return (
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="discord_read_channel_messages",
            description="Read sanitized messages from an allowlisted Discord REST v10 channel.",
            posture=MutationPosture.READ_ONLY,
            posture_rank=0,
        ),
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="discord_search_channel_messages",
            description="Search sanitized messages in an allowlisted Discord REST v10 channel.",
            posture=MutationPosture.READ_ONLY,
            posture_rank=0,
        ),
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="discord_stage_draft",
            description="Stage a Discord message draft locally in bedrock with zero HTTP POST.",
            posture=MutationPosture.DRAFT_ONLY,
            posture_rank=1,
        ),
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="discord_post_message",
            description="Publish a CAS-deduplicated Discord message (requires GATED_WRITE).",
            posture=MutationPosture.GATED_WRITE,
            posture_rank=2,
        ),
    )


async def _read_plane_b_channel_messages(
    ctx: _DiscordRuntimeCtx,
    channel_id: SnowflakeIdStr,
    limit: int,
) -> DiscordJsonMap:
    valid_ch = _require_allowlisted_channel(ctx.config, channel_id)
    raw_msgs = await _fetch_channel_raw_messages(ctx, valid_ch, limit, use_watermark=False)
    items: list[DiscordJsonValue] = []
    for raw_item in raw_msgs:
        clean = _sanitize_plane_b_message(raw_item)
        if clean is not None:
            items.append(clean)
            if len(items) >= limit:
                break
    return {"channel_id": valid_ch, "count": len(items), "messages": items}


async def _search_plane_b_channel_messages(
    ctx: _DiscordRuntimeCtx,
    channel_id: SnowflakeIdStr,
    query: str,
    limit: int,
) -> DiscordJsonMap:
    valid_ch = _require_allowlisted_channel(ctx.config, channel_id)
    raw_msgs = await _fetch_channel_raw_messages(ctx, valid_ch, 100, use_watermark=False)
    needle = query.strip().lower()
    matched: list[DiscordJsonValue] = []
    for raw_item in raw_msgs:
        clean = _sanitize_plane_b_message(raw_item)
        if isinstance(clean, dict) and needle in str(clean.get("content", "")).lower():
            matched.append(clean)
            if len(matched) >= limit:
                break
    return {"channel_id": valid_ch, "count": len(matched), "messages": matched}


class DiscordConnector:
    """Dual-Plane Discord HTTPS REST API v10 connector enforcing Snowflake & CAS invariants."""

    @jezz_callable
    def __init__(
        self,
        config: DiscordConnectorConfig,
        *,
        state_store: GuardedStateStore,
        secret_provider: GuardedSecretProvider | None = None,
        http_client: GuardedAsyncHttpClient | None = None,
        sleep_ms_fn: GuardedSleepFn | None = None,
    ) -> None:
        active_secrets: SecretProviderPort = (
            secret_provider if secret_provider is not None else build_default_secret_registry()
        )
        self._ctx: _DiscordRuntimeCtx = _DiscordRuntimeCtx(
            config=config,
            state_store=state_store,
            secret_provider=active_secrets,
            http_client=http_client,
            sleep_ms_fn=sleep_ms_fn if sleep_ms_fn is not None else _default_sleep_ms,
        )

    @property
    def connector_id(self) -> IdentifierStr:
        """Stable connector namespace identifier."""
        return self._ctx.config.connector_id

    @jezz_callable
    def capability_specs(self) -> tuple[ConnectorCapabilitySpec, ...]:
        """Return Plane B capability descriptors across READ_ONLY, DRAFT_ONLY, and GATED_WRITE."""
        return _build_discord_specs(self._ctx.config.connector_id)

    @jezz_callable
    def bind_capabilities(self) -> tuple[BoundConnectorCapability, ...]:
        """Bind Plane B Discord read, search, local draft staging, and gated post callables."""
        ctx = self._ctx
        specs = {s.name: s for s in self.capability_specs()}

        async def discord_read_channel_messages(
            channel_id: SnowflakeIdStr,
            limit: BoundedChannelFetchLimit = 25,
        ) -> DiscordJsonMap:
            return await _read_plane_b_channel_messages(ctx, channel_id, limit)

        async def discord_search_channel_messages(
            channel_id: SnowflakeIdStr,
            query: ShortText,
            limit: BoundedChannelFetchLimit = 25,
        ) -> DiscordJsonMap:
            return await _search_plane_b_channel_messages(ctx, channel_id, query, limit)

        async def discord_stage_draft(
            draft_id: IdentifierStr,
            channel_id: SnowflakeIdStr,
            content: DiscordMessageText,
        ) -> DiscordStagedDraft:
            return stage_discord_draft_locally(
                ctx.config,
                state_store=ctx.state_store,
                draft_id=draft_id,
                channel_id=channel_id,
                content=content,
            )

        async def discord_post_message(
            correlation_key: IdentifierStr,
            channel_id: SnowflakeIdStr,
            content: DiscordMessageText,
        ) -> DiscordMessagePostReceipt:
            req = DiscordPostRequest(
                correlation_key=correlation_key,
                channel_id=channel_id,
                content=content,
            )
            return await post_discord_message_idempotent(
                ctx.config,
                req,
                state_store=ctx.state_store,
                secret_provider=ctx.secret_provider,
                http_client=ctx.http_client,
            )

        return (
            BoundConnectorCapability(
                spec=specs["discord_read_channel_messages"],
                handler=discord_read_channel_messages,
            ),
            BoundConnectorCapability(
                spec=specs["discord_search_channel_messages"],
                handler=discord_search_channel_messages,
            ),
            BoundConnectorCapability(
                spec=specs["discord_stage_draft"],
                handler=discord_stage_draft,
            ),
            BoundConnectorCapability(
                spec=specs["discord_post_message"],
                handler=discord_post_message,
            ),
        )

    @jezz_callable
    async def ingest_batch(
        self,
        *,
        limit: BoundedIngestBatchLimit = 50,
    ) -> tuple[ValidatedCoreEnvelope, ...]:
        """Ingest allowlisted Discord channel messages and advance Snowflake CAS watermarks."""
        ctx = self._ctx
        envelopes: list[ValidatedCoreEnvelope] = []
        for ch_id in ctx.config.allowlisted_channel_ids:
            rem = limit - len(envelopes)
            if rem <= 0:
                break
            raw_msgs = await _fetch_channel_raw_messages(ctx, ch_id, rem, use_watermark=True)
            for raw_msg in raw_msgs:
                if len(envelopes) >= limit:
                    break
                env, msg_id = _normalize_discord_msg_to_envelope(
                    raw_msg,
                    ctx.config.guild_id,
                    ch_id,
                    ctx.config.default_ingest_timestamp,
                )
                if msg_id is not None:
                    advance_channel_snowflake_watermark(ctx.state_store, ch_id, msg_id)
                if env is not None:
                    envelopes.append(env)
        return tuple(envelopes)
