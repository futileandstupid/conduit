"""URL secret/userinfo/fragment sanitization and 64-bit Discord Snowflake decomposition."""

import re
import urllib.parse
from typing import Annotated, Final

import icontract
from jezz.guards import BoundedText, ShortText, jezz_callable
from pydantic import Field

from conduit.domain.bounds import (
    MAX_DISCORD_OFFSET_MS,
    MAX_SNOWFLAKE_LOW22,
    DiscordOffsetMs,
    SnowflakeLow22,
)

type SnowflakeIdStr = Annotated[
    str,
    Field(min_length=15, max_length=20, pattern=r"^[0-9]{15,20}$"),
]
type SanitizedUrlStr = Annotated[
    str,
    Field(min_length=8, max_length=2048, pattern=r"^https?://[^\s#]+$"),
]

MAX_DISCORD_SNOWFLAKE_UINT64: Final[int] = (MAX_DISCORD_OFFSET_MS << 22) | MAX_SNOWFLAKE_LOW22
_MAX_SANITIZED_URL_LEN: Final[int] = 2048
_SNOWFLAKE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9]{15,20}$")
_SENSITIVE_QUERY_KEYS: Final[frozenset[str]] = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "bearer",
        "client_secret",
        "code",
        "csrf",
        "dclid",
        "fbclid",
        "gclid",
        "id_token",
        "jwt",
        "key",
        "mc_eid",
        "msclkid",
        "nonce",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "refresh_token",
        "secret",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "sig",
        "signature",
        "state",
        "token",
        "x_api_key",
        "xsrf",
        "yclid",
    }
)


def _has_ascii_ws_or_control(text: str) -> bool:
    return any(ord(ch) <= 32 or ord(ch) == 127 for ch in text)


def _is_sensitive_query_key(raw_key: str) -> bool:
    normalized = raw_key.strip().lower().replace("-", "_")
    if not normalized:
        return True
    return normalized in _SENSITIVE_QUERY_KEYS or normalized.startswith("utm_")


def _format_clean_netloc(parts: urllib.parse.SplitResult, raw_label: str) -> str:
    hostname = parts.hostname
    if not hostname:
        msg = f"Captured URL '{raw_label}' is missing a valid hostname."
        raise ValueError(msg)
    port = parts.port
    if port is not None and port <= 0:
        msg = f"Captured URL '{raw_label}' specifies an invalid TCP port ({port})."
        raise ValueError(msg)
    lower_host = hostname.lower()
    host_str = f"[{lower_host}]" if ":" in lower_host else lower_host
    return f"{host_str}:{port}" if port is not None else host_str


@jezz_callable
@icontract.ensure(lambda result: len(result) >= 8)
def sanitize_captured_url(raw_url: BoundedText) -> SanitizedUrlStr:
    """Strip userinfo, fragments, and sensitive/tracking query keys from an HTTP(S) URL."""
    cleaned = raw_url.strip()
    preview_label = cleaned[:48]
    if not cleaned or _has_ascii_ws_or_control(cleaned):
        msg = "Captured URL cannot be empty or contain whitespace/control characters."
        raise ValueError(msg)
    parts = urllib.parse.urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        msg = f"Unsupported URL scheme '{parts.scheme}'; expected 'http' or 'https'."
        raise ValueError(msg)
    netloc = _format_clean_netloc(parts, preview_label)
    safe_pairs = [
        (key, val)
        for key, val in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if not _is_sensitive_query_key(key)
    ]
    clean_query = urllib.parse.urlencode(safe_pairs, doseq=True)
    rebuilt = urllib.parse.urlunsplit((scheme, netloc, parts.path, clean_query, ""))
    if len(rebuilt) > _MAX_SANITIZED_URL_LEN:
        msg = f"Sanitized URL length ({len(rebuilt)}) exceeds {_MAX_SANITIZED_URL_LEN} ceiling."
        raise ValueError(msg)
    return rebuilt


@jezz_callable
@icontract.ensure(lambda result: 15 <= len(result) <= 20)
def validate_snowflake_id(raw_id: ShortText) -> SnowflakeIdStr:
    """Validate that ``raw_id`` is a canonical 15..20 digit unsigned 64-bit Discord Snowflake."""
    if _SNOWFLAKE_ID_RE.fullmatch(raw_id) is None:
        msg = f"Invalid Discord Snowflake '{raw_id}': expected 15..20 ASCII digits."
        raise ValueError(msg)
    if int(raw_id) > MAX_DISCORD_SNOWFLAKE_UINT64:
        msg = f"Discord Snowflake '{raw_id}' exceeds 64-bit unsigned integer ceiling."
        raise ValueError(msg)
    return raw_id


@jezz_callable
@icontract.ensure(
    lambda result: 0 <= result[0] <= 4_398_046_511_103 and 0 <= result[1] <= 4_194_303
)
def split_discord_snowflake(
    snowflake_id: SnowflakeIdStr,
) -> tuple[DiscordOffsetMs, SnowflakeLow22]:
    """Decompose a 64-bit Discord Snowflake string into ``(offset_ms, low22)`` (INV-002)."""
    validated = validate_snowflake_id(snowflake_id)
    raw_uint64 = int(validated)
    return (raw_uint64 >> 22, raw_uint64 & MAX_SNOWFLAKE_LOW22)
