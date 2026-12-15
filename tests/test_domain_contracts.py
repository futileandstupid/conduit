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
    secret_key=st.sampled_from(
        (
            "token",
            "access_token",
            "id_token",
            "refresh_token",
            "code",
            "key",
            "api_key",
            "secret",
            "sig",
            "signature",
            "session",
            "sessionid",
            "sid",
            "auth",
            "jwt",
            "password",
            "state",
            "nonce",
            "utm_campaign",
            "fbclid",
            "gclid",
        )
    ),
    secret_val=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
        min_size=4,
        max_size=32,
    ),
    safe_val=st.integers(min_value=1, max_value=9999),
)
def test_sanitize_captured_url_property_never_leaks_sensitive_params(
    secret_key: str,
    secret_val: str,
    safe_val: int,
) -> None:
    """Property: sensitive query keys, userinfo, and fragments are always stripped."""
    varied_key = secret_key.upper() if safe_val % 2 == 0 else secret_key
    raw = (
        f"https://user_a:secret_pw@example.org/items"
        f"?{varied_key}={secret_val}&page={safe_val}#frag_{secret_val}"
    )
    sanitized = sanitize_captured_url(raw)
    assert sanitized == f"https://example.org/items?page={safe_val}"
    assert "user_a" not in sanitized
    assert "secret_pw" not in sanitized
    assert "#" not in sanitized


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
