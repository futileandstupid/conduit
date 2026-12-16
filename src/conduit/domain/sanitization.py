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
_REDACTED_SEGMENT: Final[str] = "REDACTED"
_SNOWFLAKE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9]{15,20}$")
_CAMEL_ACRONYM_RE: Final[re.Pattern[str]] = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_SEP_RE: Final[re.Pattern[str]] = re.compile(r"[^a-z0-9]+")
_JWT_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_PATH_SECRET_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:sk-|ghp_|github_pat_|xox[a-z]*-|AIza|AKIA)[A-Za-z0-9_-]{12,}"
)
_SECRET_VALUE_PREFIXES: Final[tuple[str, ...]] = (
    "sk-",
    "ghp_",
    "github_pat_",
    "xox",
    "AIza",
    "AKIA",
)
_SINGLE_HOP_SECRET_PATH_KEYS: Final[frozenset[str]] = frozenset(
    {
        "magic",
        "magic-link",
        "reset",
        "reset-password",
        "verify",
    }
)
_SENSITIVE_QUERY_TOKENS: Final[frozenset[str]] = frozenset(
    {
        "accesskey",
        "accesstoken",
        "apikey",
        "apitoken",
        "auth",
        "authorization",
        "bearer",
        "clientsecret",
        "code",
        "cookie",
        "cred",
        "credential",
        "csrf",
        "dclid",
        "fbclid",
        "gclid",
        "idtoken",
        "jwt",
        "key",
        "mc_eid",
        "mceid",
        "msclkid",
        "nonce",
        "oauth",
        "otp",
        "passphrase",
        "passwd",
        "password",
        "privatekey",
        "pwd",
        "refreshtoken",
        "secret",
        "session",
        "sessionid",
        "sessiontoken",
        "sid",
        "sig",
        "signature",
        "state",
        "ticket",
        "tok",
        "token",
        "utm",
        "xsrf",
        "yclid",
    }
)
_SENSITIVE_QUERY_SUBSTRINGS: Final[tuple[str, ...]] = (
    "accesskey",
    "accesstoken",
    "apikey",
    "apitoken",
    "authkey",
    "authorization",
    "bearer",
    "clientsecret",
    "cookie",
    "credential",
    "csrf",
    "dclid",
    "fbclid",
    "gclid",
    "idtoken",
    "jwt",
    "mceid",
    "msclkid",
    "nonce",
    "oauth",
    "passphrase",
    "passwd",
    "password",
    "privatekey",
    "refreshtoken",
    "secret",
    "session",
    "signature",
    "token",
    "xsrf",
    "yclid",
)


def _has_ascii_ws_or_control(text: str) -> bool:
    return any(ord(ch) <= 32 or ord(ch) == 127 for ch in text)


def _tokenize_query_key(raw_key: str) -> tuple[str, str, frozenset[str]]:
    step1 = _CAMEL_ACRONYM_RE.sub(r"\1_\2", raw_key.strip())
    step2 = _CAMEL_LOWER_RE.sub(r"\1_\2", step1).lower()
    normalized = _NON_ALNUM_SEP_RE.sub("_", step2).strip("_")
    compact = normalized.replace("_", "")
    parts = [part for part in normalized.split("_") if part]
    trimmed = [part.rstrip("0123456789") for part in parts]
    tokens = frozenset(parts) | frozenset(part for part in trimmed if part)
    return normalized, compact, tokens


def _is_sensitive_query_key(raw_key: str) -> bool:
    normalized, compact, tokens = _tokenize_query_key(raw_key)
    if not compact:
        return True
    if normalized in _SENSITIVE_QUERY_TOKENS or compact in _SENSITIVE_QUERY_TOKENS:
        return True
    if tokens & _SENSITIVE_QUERY_TOKENS or compact.startswith("utm"):
        return True
    return any(sub in compact for sub in _SENSITIVE_QUERY_SUBSTRINGS)


def _is_sensitive_query_value(raw_value: str) -> bool:
    lstripped = raw_value.lstrip()
    if not lstripped:
        return False
    if lstripped[:7].lower() == "bearer " or lstripped.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return _JWT_TOKEN_RE.match(lstripped) is not None


def _is_sensitive_query_pair(key: str, val: str) -> bool:
    return (
        _is_sensitive_query_key(key)
        or _is_sensitive_query_value(key)
        or _is_sensitive_query_value(val)
    )


def _is_secret_path_segment(
    raw_segments: list[str],
    idx: int,
) -> bool:
    seg = raw_segments[idx]
    if not seg:
        return False
    unquoted = urllib.parse.unquote(seg)
    if (
        _JWT_TOKEN_RE.match(unquoted) is not None
        or _PATH_SECRET_TOKEN_RE.match(unquoted) is not None
    ):
        return True
    if idx >= 1:
        prev_one = urllib.parse.unquote(raw_segments[idx - 1]).strip().lower()
        if prev_one in _SINGLE_HOP_SECRET_PATH_KEYS:
            return True
    if idx >= 2:
        prev_two = urllib.parse.unquote(raw_segments[idx - 2]).strip().lower()
        return prev_two == "webhooks" and bool(raw_segments[idx - 1])
    return False


def _sanitize_url_path(raw_path: str) -> str:
    if not raw_path or raw_path == "/":
        return raw_path
    raw_segments = raw_path.split("/")
    sanitized = [
        _REDACTED_SEGMENT if _is_secret_path_segment(raw_segments, idx) else seg
        for idx, seg in enumerate(raw_segments)
    ]
    return "/".join(sanitized)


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
    """Strip userinfo, fragments, secret path tokens, & sensitive query params (INV-014)."""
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
    clean_path = _sanitize_url_path(parts.path)
    normalized_query = parts.query.replace(";", "&")
    safe_pairs = [
        (key, val)
        for key, val in urllib.parse.parse_qsl(normalized_query, keep_blank_values=True)
        if not _is_sensitive_query_pair(key, val)
    ]
    clean_query = urllib.parse.urlencode(safe_pairs, doseq=True)
    rebuilt = urllib.parse.urlunsplit((scheme, netloc, clean_path, clean_query, ""))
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
