"""Z3-proved Proton posture, loopback port, timeout, rate-limit, and 64-bit Snowflake kernels."""

from typing import Annotated, Final

import icontract
from jezz.guards import NonNegativeInt, jezz_callable
from pydantic import Field

type CandidatePostureRank = Annotated[int, Field(ge=0, le=2)]
type BoundedBridgePort = Annotated[int, Field(ge=1024, le=65535)]
type BoundedHttpTimeoutSec = Annotated[int, Field(ge=1, le=30)]
type BoundedRateLimitWaitMs = Annotated[int, Field(ge=0, le=60_000)]
type DiscordOffsetMs = Annotated[int, Field(ge=0, le=4_398_046_511_103)]
type SnowflakeLow22 = Annotated[int, Field(ge=0, le=4_194_303)]

MIN_BRIDGE_PORT: Final[int] = 1024
MAX_BRIDGE_PORT: Final[int] = 65535
MIN_HTTP_TIMEOUT_SEC: Final[int] = 1
MAX_HTTP_TIMEOUT_SEC: Final[int] = 30
MAX_RATE_LIMIT_WAIT_MS: Final[int] = 60_000
MAX_DISCORD_OFFSET_MS: Final[int] = 4_398_046_511_103
MAX_SNOWFLAKE_LOW22: Final[int] = 4_194_303


@jezz_callable
@icontract.require(lambda callable_rank: 0 <= callable_rank <= 2)
@icontract.ensure(lambda callable_rank, result: result == (callable_rank <= 1))
def admits_proton_posture(callable_rank: CandidatePostureRank) -> bool:
    """Return True iff ``callable_rank`` is READ_ONLY (0) or DRAFT_ONLY (1) (INV-001)."""
    return callable_rank <= 1


@jezz_callable
@icontract.require(lambda requested_port: requested_port >= 0)
@icontract.ensure(lambda result: 1024 <= result <= 65535)
def clamp_bridge_port(requested_port: NonNegativeInt) -> BoundedBridgePort:
    """Clamp loopback Proton Bridge IMAP port into unprivileged ``[1024, 65535]`` (INV-002)."""
    if requested_port < 1024:
        return 1024
    if requested_port > 65535:
        return 65535
    return requested_port


@jezz_callable
@icontract.require(lambda timeout_sec: timeout_sec >= 0)
@icontract.ensure(lambda result: 1 <= result <= 30)
def clamp_http_timeout_sec(timeout_sec: NonNegativeInt) -> BoundedHttpTimeoutSec:
    """Clamp Discord REST v10 and connector socket timeout seconds into ``[1, 30]`` (INV-002)."""
    if timeout_sec < 1:
        return 1
    if timeout_sec > 30:
        return 30
    return timeout_sec


@jezz_callable
@icontract.require(lambda wait_ms: wait_ms >= 0)
@icontract.ensure(lambda result: 0 <= result <= 60_000)
def clamp_rate_limit_wait_ms(wait_ms: NonNegativeInt) -> BoundedRateLimitWaitMs:
    """Clamp Discord ``Retry-After`` backoff milliseconds into ``[0, 60000]`` (INV-002)."""
    if wait_ms > 60_000:
        return 60_000
    return wait_ms


@jezz_callable
@icontract.require(lambda prev_offset_ms: 0 <= prev_offset_ms <= 4_398_046_511_103)
@icontract.require(lambda prev_low22: 0 <= prev_low22 <= 4_194_303)
@icontract.require(lambda next_offset_ms: 0 <= next_offset_ms <= 4_398_046_511_103)
@icontract.require(lambda next_low22: 0 <= next_low22 <= 4_194_303)
@icontract.ensure(
    lambda prev_offset_ms, prev_low22, next_offset_ms, next_low22, result: (
        result
        == (
            (next_offset_ms > prev_offset_ms)
            or (next_offset_ms == prev_offset_ms and next_low22 > prev_low22)
        )
    )
)
def is_monotonic_snowflake_advance(
    prev_offset_ms: DiscordOffsetMs,
    prev_low22: SnowflakeLow22,
    next_offset_ms: DiscordOffsetMs,
    next_low22: SnowflakeLow22,
) -> bool:
    """Return True iff 64-bit Snowflake ``(next_offset_ms, next_low22)`` strictly advances."""
    if next_offset_ms > prev_offset_ms:
        return True
    if next_offset_ms < prev_offset_ms:
        return False
    return next_low22 > prev_low22
