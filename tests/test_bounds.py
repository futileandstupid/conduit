"""Bootstrap tests verifying ``conduit.domain.bounds`` Z3 posture, clamp, and Snowflake kernels."""

from hypothesis import given
from hypothesis import strategies as st

from conduit.domain.bounds import (
    MAX_DISCORD_OFFSET_MS,
    MAX_SNOWFLAKE_LOW22,
    admits_proton_posture,
    clamp_bridge_port,
    clamp_http_timeout_sec,
    clamp_rate_limit_wait_ms,
    is_monotonic_snowflake_advance,
)


def test_admits_proton_posture_caps_at_draft_only() -> None:
    """Proton Bridge capabilities admit READ_ONLY (0) and DRAFT_ONLY (1) and reject GATED_WRITE."""
    assert admits_proton_posture(0) is True
    assert admits_proton_posture(1) is True
    assert admits_proton_posture(2) is False


@given(port=st.integers(min_value=0, max_value=100_000))
def test_clamp_bridge_port_bounds(port: int) -> None:
    """Clamped Proton Bridge loopback ports stay within [1024, 65535]."""
    clamped = clamp_bridge_port(port)
    assert 1024 <= clamped <= 65535


@given(timeout_sec=st.integers(min_value=0, max_value=300))
def test_clamp_http_timeout_sec_bounds(timeout_sec: int) -> None:
    """Clamped HTTP/socket timeouts stay within [1, 30] seconds."""
    clamped = clamp_http_timeout_sec(timeout_sec)
    assert 1 <= clamped <= 30


@given(wait_ms=st.integers(min_value=0, max_value=250_000))
def test_clamp_rate_limit_wait_ms_bounds(wait_ms: int) -> None:
    """Clamped Discord rate-limit waits stay within [0, 60000] milliseconds."""
    clamped = clamp_rate_limit_wait_ms(wait_ms)
    assert 0 <= clamped <= 60_000


_MAX_RAW_SNOWFLAKE = (MAX_DISCORD_OFFSET_MS << 22) | MAX_SNOWFLAKE_LOW22


@given(
    prev_raw=st.integers(min_value=0, max_value=_MAX_RAW_SNOWFLAKE),
    next_raw=st.integers(min_value=0, max_value=_MAX_RAW_SNOWFLAKE),
)
def test_is_monotonic_snowflake_advance_matches_full_64bit_order(
    prev_raw: int,
    next_raw: int,
) -> None:
    """Split (offset_ms, low22) ordering equals full 64-bit Discord Snowflake ordering."""
    actual = is_monotonic_snowflake_advance(
        prev_raw >> 22,
        prev_raw & 0x3FFFFF,
        next_raw >> 22,
        next_raw & 0x3FFFFF,
    )
    assert actual is (next_raw > prev_raw)
