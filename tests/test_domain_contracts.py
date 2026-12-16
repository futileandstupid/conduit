"""Unit and Hypothesis property tests for ``conduit.domain`` sanitization and schemas."""

import ast
from pathlib import Path

import pytest
from bedrock.domain import parse_credential_vault_uri
from hypothesis import given
from hypothesis import strategies as st
from jezz.guards import ContainedPath
from pydantic import ValidationError

from conduit.domain import (
    MAX_DISCORD_OFFSET_MS,
    MAX_DISCORD_SNOWFLAKE_UINT64,
    MAX_SNOWFLAKE_LOW22,
    DiscordConnectorConfig,
    DiscordMessagePostReceipt,
    DiscordStagedDraft,
    FirefoxConnectorConfig,
    ProtonBridgeConfig,
    ProtonDraftAppendReceipt,
    ProtonMailDraftSpec,
    is_monotonic_snowflake_advance,
    sanitize_captured_url,
    split_discord_snowflake,
)

_FORBIDDEN_DOMAIN_IMPORTS: frozenset[str] = frozenset(
    {"httpx", "sqlite3", "imaplib", "smtplib", "mcp"}
)
_CREDENTIAL_KEY_VARIANTS: tuple[str, ...] = (
    "accessToken",
    "refreshToken",
    "idToken",
    "apiKey",
    "apiToken",
    "sessionId",
    "sessionToken",
    "auth_token",
    "oauth_token",
    "authorization",
    "X-Amz-Signature",
    "X-Amz-Credential",
    "X-Amz-Security-Token",
    "secret_key",
    "password1",
    "passwd",
    "passphrase",
    "pwd",
    "tok",
    "cred",
    "bearer_token",
    "otp",
    "csrfToken",
    "xsrf_token",
    "nonce",
    "ticket",
    "cookie",
    "sid",
    "sig",
    "code",
    "state",
    "utm_medium",
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "yclid",
    "mc_eid",
)


def _synthetic_prefixed_tokens() -> tuple[str, ...]:
    tail = "z9x8c7v6b5n4m3q2"
    jwt_seg = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxIn0", "sig0"))
    return (
        jwt_seg,
        "sk-" + tail,
        "ghp_" + tail,
        "github_pat_" + tail,
        "xoxb-" + tail,
        "AIza" + tail,
        "AKIA" + tail,
    )


def test_domain_compartment_imports_zero_io_adapters() -> None:
    """Assert conduit.domain modules never import httpx, sqlite3, imaplib, smtplib, or mcp."""
    repo_root = Path(__file__).resolve().parents[1]
    domain_dir = ContainedPath.from_parts(repo_root, "src/conduit/domain").resolved_path
    py_files = sorted(domain_dir.glob("*.py"))
    assert len(py_files) >= 3
    for py_path in py_files:
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
                assert roots.isdisjoint(_FORBIDDEN_DOMAIN_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                root_mod = node.module.split(".", maxsplit=1)[0]
                assert root_mod not in _FORBIDDEN_DOMAIN_IMPORTS


def test_sanitize_captured_url_strips_tokens_and_userinfo() -> None:
    """Strip userinfo, fragments, OAuth/session query tokens, and tracking params (INV-003)."""
    dirty = (
        "HTTPS://alice:hunter2@Sub.Example.com:8443/docs/report"
        "?page=2&Access_Token=eyJhbGciOi&api-key=sec99&utm_source=newsletter"
        "&fbclid=IwAR123&sort=desc&state=oauth_state&nonce=n1#private-heading"
    )
    cleaned = sanitize_captured_url(dirty)
    assert cleaned == "https://sub.example.com:8443/docs/report?page=2&sort=desc"


def test_sanitize_captured_url_whole_class_query_and_path_redaction() -> None:
    """Enforce ';' query split, whole-class key/value stripping, and path redaction (INV-011)."""
    semicolon_dirty = (
        "https://api.example.org/v1/items?page=1;accessToken=leak_camel"
        ";X-Amz-Signature=leak_sig&X-Amz-Credential=leak_cred"
        ";X-Amz-Security-Token=leak_st&password1=leak_pw;passphrase=leak_pp"
        "&otp=991122;ticket=leak_tkt;cookie=leak_ck&mc_eid=leak_mc;sort=asc"
    )
    assert sanitize_captured_url(semicolon_dirty) == (
        "https://api.example.org/v1/items?page=1&sort=asc"
    )

    synth_tokens = _synthetic_prefixed_tokens()
    val_parts = [f"q{idx}={tok}" for idx, tok in enumerate(synth_tokens)]
    val_parts.append("q_bearer=Bearer%20synthetic_val")
    value_secrets_url = "https://example.org/hook?keep=yes;" + "&".join(val_parts)
    assert sanitize_captured_url(value_secrets_url) == "https://example.org/hook?keep=yes"

    expected_paths: list[tuple[str, str]] = [
        (
            "https://discord.com/api/webhooks/1450000000000000001/hook_tok_99?wait=true",
            "https://discord.com/api/webhooks/1450000000000000001/REDACTED?wait=true",
        ),
        (
            "https://hooks.example.org/webhooks/98765/hook_tok_123/slack",
            "https://hooks.example.org/webhooks/98765/REDACTED/slack",
        ),
        (
            "https://auth.example.org/reset/rst_val_99",
            "https://auth.example.org/reset/REDACTED",
        ),
        (
            "https://auth.example.org/account/reset-password/rp_val_88",
            "https://auth.example.org/account/reset-password/REDACTED",
        ),
        (
            "https://auth.example.org/verify/ver_val_77",
            "https://auth.example.org/verify/REDACTED",
        ),
        (
            "https://auth.example.org/magic/mg_val_66",
            "https://auth.example.org/magic/REDACTED",
        ),
        (
            "https://auth.example.org/login/magic-link/ml_val_55",
            "https://auth.example.org/login/magic-link/REDACTED",
        ),
    ]
    for tok in synth_tokens:
        expected_paths.append(
            (
                f"https://keys.example.org/v1/{tok}/meta",
                "https://keys.example.org/v1/REDACTED/meta",
            )
        )
    for raw_path_url, expected_clean in expected_paths:
        assert sanitize_captured_url(raw_path_url) == expected_clean


def test_sanitize_captured_url_unquotes_path_context_and_valueless_secret_queries() -> None:
    """Redact percent-encoded path context tokens and strip valueless query secrets (INV-014)."""
    encoded_paths: tuple[tuple[str, str], ...] = (
        (
            "https://auth.example.org/%72eset/rst_val_99",
            "https://auth.example.org/%72eset/REDACTED",
        ),
        (
            "https://auth.example.org/account/%72eset-password/rp_val_88",
            "https://auth.example.org/account/%72eset-password/REDACTED",
        ),
        (
            "https://auth.example.org/%76erify/ver_val_77",
            "https://auth.example.org/%76erify/REDACTED",
        ),
        (
            "https://auth.example.org/%6dagic/mg_val_66",
            "https://auth.example.org/%6dagic/REDACTED",
        ),
        (
            "https://auth.example.org/login/magic%2dlink/ml_val_55",
            "https://auth.example.org/login/magic%2dlink/REDACTED",
        ),
        (
            "https://auth.example.org/%20reset%20/rst_trimmed_11",
            "https://auth.example.org/%20reset%20/REDACTED",
        ),
        (
            "https://discord.com/api/%77ebhooks/1450000000000000001/hook_tok_99?wait=true",
            "https://discord.com/api/%77ebhooks/1450000000000000001/REDACTED?wait=true",
        ),
        (
            "https://hooks.example.org/%57ebhooks/98765/hook_tok_123/slack",
            "https://hooks.example.org/%57ebhooks/98765/REDACTED/slack",
        ),
    )
    for raw_url, expected_clean in encoded_paths:
        assert sanitize_captured_url(raw_url) == expected_clean

    for tok in _synthetic_prefixed_tokens():
        assert sanitize_captured_url(f"https://example.org/cb?{tok}") == "https://example.org/cb"
        mixed = f"https://example.org/cb?keep=yes&{tok};sort=asc"
        assert sanitize_captured_url(mixed) == "https://example.org/cb?keep=yes&sort=asc"

    bearer_bare = "https://example.org/cb?Bearer%20synthetic_val&ok=1"
    assert sanitize_captured_url(bearer_bare) == "https://example.org/cb?ok=1"


def test_sanitize_captured_url_handles_ipv6_and_rejects_unsafe_schemes() -> None:
    """Preserve bracketed IPv6 hosts while rejecting non-HTTP(S) schemes and malformed URLs."""
    ipv6_clean = sanitize_captured_url(
        "http://admin:pw@[2001:db8::1]:9000/callback?code=oauth123&ok=1&sessionid=s9#frag"
    )
    assert ipv6_clean == "http://[2001:db8::1]:9000/callback?ok=1"

    for bad_url in (
        "",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https:///missing-host",
        "https://example.com:99999/bad-port",
        "https://example.com/line\nbreak",
    ):
        with pytest.raises(ValueError):
            sanitize_captured_url(bad_url)


@given(
    secret_key=st.sampled_from(_CREDENTIAL_KEY_VARIANTS),
    delim=st.sampled_from(("&", ";")),
    secret_val=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
        min_size=6,
        max_size=32,
    ),
    safe_val=st.integers(min_value=1, max_value=9999),
)
def test_sanitize_captured_url_property_never_leaks_sensitive_params(
    secret_key: str,
    delim: str,
    secret_val: str,
    safe_val: int,
) -> None:
    """Property: whole-class credential keys across '&' and ';' never survive sanitization."""
    varied_key = secret_key.upper() if safe_val % 3 == 0 else secret_key
    raw = (
        f"https://user_a:secret_pw@example.org/webhooks/12345/{secret_val}"
        f"?{varied_key}=val_{secret_val}{delim}page={safe_val}#frag_{secret_val}"
    )
    sanitized = sanitize_captured_url(raw)
    assert sanitized == f"https://example.org/webhooks/12345/REDACTED?page={safe_val}"
    assert f"val_{secret_val}" not in sanitized
    assert "user_a" not in sanitized
    assert "secret_pw" not in sanitized
    assert "#" not in sanitized


@given(
    context_key=st.sampled_from(
        ("reset", "reset-password", "verify", "magic", "magic-link", "webhooks")
    ),
    upper_hex=st.booleans(),
    valueless_tok=st.sampled_from(_synthetic_prefixed_tokens()),
    delim=st.sampled_from(("&", ";")),
    secret_seg=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
        min_size=8,
        max_size=28,
    ),
    safe_val=st.integers(min_value=1, max_value=9999),
)
def test_sanitize_captured_url_property_encoded_context_and_valueless_tokens(
    context_key: str,
    upper_hex: bool,
    valueless_tok: str,
    delim: str,
    secret_seg: str,
    safe_val: int,
) -> None:
    """Property: percent-encoded path context keys and bare query secrets never leak (INV-014)."""
    hex_code = f"{ord(context_key[0]):02X}" if upper_hex else f"{ord(context_key[0]):02x}"
    enc_key = f"%{hex_code}{context_key[1:]}"
    path_part = (
        f"/{enc_key}/12345/{secret_seg}"
        if context_key == "webhooks"
        else f"/{enc_key}/{secret_seg}"
    )
    expected_path = (
        f"/{enc_key}/12345/REDACTED" if context_key == "webhooks" else f"/{enc_key}/REDACTED"
    )
    raw = f"https://example.org{path_part}?{valueless_tok}{delim}page={safe_val}"
    sanitized = sanitize_captured_url(raw)
    assert sanitized == f"https://example.org{expected_path}?page={safe_val}"
    assert secret_seg not in sanitized
    assert valueless_tok not in sanitized


@given(
    raw_a=st.integers(min_value=10**14, max_value=MAX_DISCORD_SNOWFLAKE_UINT64),
    raw_b=st.integers(min_value=10**14, max_value=MAX_DISCORD_SNOWFLAKE_UINT64),
)
def test_split_discord_snowflake_roundtrips_2026_64bit_ids(raw_a: int, raw_b: int) -> None:
    """Decompose 15..20 digit 64-bit Discord Snowflakes losslessly into (offset_ms, low22)."""
    off_a, low_a = split_discord_snowflake(str(raw_a))
    off_b, low_b = split_discord_snowflake(str(raw_b))
    assert 0 <= off_a <= MAX_DISCORD_OFFSET_MS
    assert 0 <= low_a <= MAX_SNOWFLAKE_LOW22
    assert ((off_a << 22) | low_a) == raw_a
    assert is_monotonic_snowflake_advance(off_a, low_a, off_b, low_b) is (raw_b > raw_a)


def test_split_discord_snowflake_rejects_overflow_and_non_digits() -> None:
    """Reject uint64 overflow (> 2^64 - 1) and non-numeric or out-of-length Snowflake IDs."""
    with pytest.raises((ValidationError, ValueError)):
        split_discord_snowflake("99999999999999999999")
    with pytest.raises((ValidationError, ValueError)):
        split_discord_snowflake("12345")
    with pytest.raises((ValidationError, ValueError)):
        split_discord_snowflake("../123456789012345")


def test_connector_schemas_enforce_vault_uris_loopback_and_frozen_bounds(
    tmp_path: Path,
) -> None:
    """Verify Firefox, Discord, and Proton Bridge frozen Pydantic v2 schemas (JBC-SEC-002)."""
    profile_cp = ContainedPath.from_parts(tmp_path, "firefox_profiles")
    cert_cp = ContainedPath.from_parts(tmp_path, "bridge_ca.pem")
    discord_cred = parse_credential_vault_uri("env://DISCORD_BOT_TOKEN")
    proton_user = parse_credential_vault_uri("pass://personal/proton_bridge/username")
    proton_cred = parse_credential_vault_uri("pass://personal/proton_bridge/password")

    ff_cfg = FirefoxConnectorConfig(profile_root=profile_cp, profile_name="default-release")
    assert ff_cfg.connector_id == "firefox"

    dc_cfg = DiscordConnectorConfig.from_unclamped(
        guild_id="1450000000000000001",
        allowlisted_channel_ids=("1450000000000000010",),
        credential_ref=discord_cred,
        timeout_sec=999,
    )
    assert dc_cfg.timeout_sec == 30
    assert dc_cfg.base_url == "https://discord.com/api/v10"

    with pytest.raises(ValidationError):
        DiscordConnectorConfig(
            guild_id="1450000000000000001",
            allowlisted_channel_ids=("1450000000000000010",),
            credential_ref=discord_cred,
            base_url="https://evil.example.com/api/v10",
        )

    staged = DiscordStagedDraft(
        draft_id="draft_dc_01",
        guild_id="1450000000000000001",
        channel_id="1450000000000000010",
        content="Hello allowlisted Discord channel!",
    )
    assert staged.cas_version == 1

    dc_receipt = DiscordMessagePostReceipt(
        correlation_key="dc_post_01",
        channel_id="1450000000000000010",
        remote_message_id="1580000000000000123",
        deduplicated=False,
        cas_version=2,
    )
    assert dc_receipt.deduplicated is False

    pb_cfg = ProtonBridgeConfig.from_unclamped(
        bridge_cert_path=cert_cp,
        username_ref=proton_user,
        credential_ref=proton_cred,
        port=80,
        timeout_sec=0,
    )
    assert pb_cfg.host == "127.0.0.1"
    assert pb_cfg.port == 1024
    assert pb_cfg.timeout_sec == 1

    for bad_host in ("localhost", "0.0.0.0", "mail.proton.me"):
        with pytest.raises(ValidationError):
            ProtonBridgeConfig(
                host=bad_host,
                bridge_cert_path=cert_cp,
                username_ref=proton_user,
                credential_ref=proton_cred,
            )

    draft_spec = ProtonMailDraftSpec(
        draft_id="mail_draft_01",
        to_addresses=("peer@example.org",),
        cc_addresses=("audit@example.org",),
        subject="Quarterly synthesis review",
        body_text="Attached summary notes for review.",
    )
    assert draft_spec.to_addresses == ("peer@example.org",)

    with pytest.raises(ValidationError):
        ProtonMailDraftSpec(
            draft_id="mail_draft_bad",
            to_addresses=("peer@example.org",),
            subject="Injected\r\nBcc: attacker@evil.org",
            body_text="Body",
        )

    pb_receipt = ProtonDraftAppendReceipt(
        correlation_key="proton_draft_01",
        draft_id="mail_draft_01",
        remote_uid="42",
        rfc822_sha256="a" * 64,
        deduplicated=False,
        cas_version=1,
    )
    assert pb_receipt.mailbox == "Drafts"
