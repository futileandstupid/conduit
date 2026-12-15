"""Frozen Pydantic v2 connector configs, draft payloads, and receipts for ``conduit.domain``."""

from collections.abc import Sequence
from typing import Annotated, Final, Literal, Self

from alloy.domain import UtcIsoTimestampStr
from bedrock.domain import CredentialVaultUriRef, Sha256HexStr
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    BoundedText,
    ContainedPath,
    IdentifierStr,
    NonNegativeInt,
    PositiveInt,
    ShortText,
    jezz_callable,
)
from pydantic import BaseModel, Field, model_validator

from conduit.domain.bounds import (
    BoundedBridgePort,
    BoundedHttpTimeoutSec,
    clamp_bridge_port,
    clamp_http_timeout_sec,
)
from conduit.domain.sanitization import (
    SanitizedUrlStr,
    SnowflakeIdStr,
    validate_snowflake_id,
)

type EmailAddressStr = Annotated[
    str,
    Field(min_length=3, max_length=254, pattern=r"^[^@\s\r\n]+@[^@\s\r\n]+\.[^@\s\r\n]+$"),
]
type BoundedMozLz4Bytes = Annotated[int, Field(ge=1024, le=67_108_864)]
type BoundedDiscordBodyBytes = Annotated[int, Field(ge=1024, le=524_288)]
type DiscordMessageText = Annotated[str, Field(min_length=1, max_length=2000)]

DISCORD_API_V10_BASE_URL: Final[str] = "https://discord.com/api/v10"
PROTON_BRIDGE_LOOPBACK_HOST: Final[str] = "127.0.0.1"
DEFAULT_INGEST_TIMESTAMP: Final[str] = "2026-12-15T00:00:00.000Z"


def _reject_header_crlf(value: str, field_label: str) -> None:
    if "\r" in value or "\n" in value or "\x00" in value:
        msg = f"RFC 5322 header field '{field_label}' forbids CR/LF/NUL characters."
        raise ValueError(msg)


class FirefoxConnectorConfig(BaseModel):
    """Read-only Firefox profile snapshot and sessionstore connector configuration (INV-004)."""

    model_config = STRICT_FROZEN_CONFIG

    connector_id: IdentifierStr = "firefox"
    profile_root: ContainedPath
    profile_name: IdentifierStr | None = None
    profile_subpath: IdentifierStr | None = None
    max_session_decompressed_bytes: BoundedMozLz4Bytes = 16_777_216
    include_bookmarks: bool = True
    include_history: bool = True
    include_open_tabs: bool = True
    default_ingest_timestamp: UtcIsoTimestampStr = DEFAULT_INGEST_TIMESTAMP


class DiscordConnectorConfig(BaseModel):
    """Discord HTTPS REST API v10 connector configuration with vault-bound auth (INV-006)."""

    model_config = STRICT_FROZEN_CONFIG

    connector_id: IdentifierStr = "discord"
    guild_id: SnowflakeIdStr
    allowlisted_channel_ids: Annotated[
        tuple[SnowflakeIdStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=128),
    ]
    credential_ref: CredentialVaultUriRef
    base_url: SanitizedUrlStr = DISCORD_API_V10_BASE_URL
    timeout_sec: BoundedHttpTimeoutSec = 15
    max_response_bytes: BoundedDiscordBodyBytes = 524_288
    default_ingest_timestamp: UtcIsoTimestampStr = DEFAULT_INGEST_TIMESTAMP

    @model_validator(mode="after")
    def _enforce_discord_v10_and_snowflakes(self) -> Self:
        if self.base_url != DISCORD_API_V10_BASE_URL:
            msg = (
                f"DiscordConnectorConfig base_url must equal '{DISCORD_API_V10_BASE_URL}', "
                f"got '{self.base_url}'."
            )
            raise ValueError(msg)
        validate_snowflake_id(self.guild_id)
        for ch_id in self.allowlisted_channel_ids:
            validate_snowflake_id(ch_id)
        return self

    @classmethod
    @jezz_callable
    def from_unclamped(
        cls,
        *,
        guild_id: SnowflakeIdStr,
        allowlisted_channel_ids: Annotated[
            Sequence[SnowflakeIdStr],
            Field(min_length=1, max_length=128),
        ],
        credential_ref: CredentialVaultUriRef,
        timeout_sec: NonNegativeInt = 15,
        connector_id: IdentifierStr = "discord",
    ) -> DiscordConnectorConfig:
        """Clamp raw HTTP timeout seconds into ``[1, 30]`` via Z3-proved kernel (INV-002)."""
        return cls(
            connector_id=connector_id,
            guild_id=guild_id,
            allowlisted_channel_ids=tuple(allowlisted_channel_ids),
            credential_ref=credential_ref,
            timeout_sec=clamp_http_timeout_sec(timeout_sec),
        )


class DiscordStagedDraft(BaseModel):
    """Locally staged Discord DRAFT_ONLY payload stored in bedrock OperationalStatePort."""

    model_config = STRICT_FROZEN_CONFIG

    draft_id: IdentifierStr
    guild_id: SnowflakeIdStr
    channel_id: SnowflakeIdStr
    content: DiscordMessageText
    reply_to_message_id: SnowflakeIdStr | None = None
    staged_at: UtcIsoTimestampStr = DEFAULT_INGEST_TIMESTAMP
    cas_version: PositiveInt = 1
    deduplicated: bool = False

    @model_validator(mode="after")
    def _validate_snowflakes(self) -> Self:
        validate_snowflake_id(self.guild_id)
        validate_snowflake_id(self.channel_id)
        if self.reply_to_message_id is not None:
            validate_snowflake_id(self.reply_to_message_id)
        return self


class DiscordMessagePostReceipt(BaseModel):
    """Idempotent GATED_WRITE Discord publication receipt backed by bedrock CAS watermarks."""

    model_config = STRICT_FROZEN_CONFIG

    correlation_key: IdentifierStr
    channel_id: SnowflakeIdStr
    remote_message_id: SnowflakeIdStr
    deduplicated: bool
    cas_version: PositiveInt


class ProtonBridgeConfig(BaseModel):
    """Loopback-only 127.0.0.1 Proton Bridge IMAP configuration with pinned TLS CA (INV-008)."""

    model_config = STRICT_FROZEN_CONFIG

    connector_id: IdentifierStr = "proton_bridge"
    host: IdentifierStr = PROTON_BRIDGE_LOOPBACK_HOST
    port: BoundedBridgePort = 1143
    bridge_cert_path: ContainedPath
    username_ref: CredentialVaultUriRef
    credential_ref: CredentialVaultUriRef
    mailbox: IdentifierStr = "INBOX"
    drafts_mailbox: IdentifierStr = "Drafts"
    timeout_sec: BoundedHttpTimeoutSec = 15
    default_ingest_timestamp: UtcIsoTimestampStr = DEFAULT_INGEST_TIMESTAMP

    @model_validator(mode="after")
    def _enforce_literal_loopback_and_drafts_mailbox(self) -> Self:
        if self.host != PROTON_BRIDGE_LOOPBACK_HOST:
            msg = (
                f"ProtonBridgeConfig host must equal literal '{PROTON_BRIDGE_LOOPBACK_HOST}' "
                f"(fail-closed), got '{self.host}' (INV-008)."
            )
            raise ValueError(msg)
        if self.drafts_mailbox != "Drafts":
            msg = (
                f"ProtonBridgeConfig drafts_mailbox must equal 'Drafts', "
                f"got '{self.drafts_mailbox}'."
            )
            raise ValueError(msg)
        return self

    @classmethod
    @jezz_callable
    def from_unclamped(
        cls,
        *,
        bridge_cert_path: ContainedPath,
        username_ref: CredentialVaultUriRef,
        credential_ref: CredentialVaultUriRef,
        port: NonNegativeInt = 1143,
        timeout_sec: NonNegativeInt = 15,
    ) -> ProtonBridgeConfig:
        """Clamp Proton Bridge loopback port into ``[1024, 65535]`` and timeout into ``[1, 30]``."""
        return cls(
            bridge_cert_path=bridge_cert_path,
            username_ref=username_ref,
            credential_ref=credential_ref,
            port=clamp_bridge_port(port),
            timeout_sec=clamp_http_timeout_sec(timeout_sec),
        )


class ProtonMailDraftSpec(BaseModel):
    """RFC 5322 draft message specification for Proton Bridge IMAP Drafts APPEND (INV-009)."""

    model_config = STRICT_FROZEN_CONFIG

    draft_id: IdentifierStr
    to_addresses: Annotated[
        tuple[EmailAddressStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=32),
    ]
    cc_addresses: Annotated[
        tuple[EmailAddressStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=32),
    ] = ()
    subject: ShortText
    body_text: BoundedText
    in_reply_to: ShortText | None = None
    references: Annotated[
        tuple[ShortText, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=32),
    ] = ()

    @model_validator(mode="after")
    def _reject_header_injection(self) -> Self:
        _reject_header_crlf(self.subject, "subject")
        if self.in_reply_to is not None:
            _reject_header_crlf(self.in_reply_to, "in_reply_to")
        for ref in self.references:
            _reject_header_crlf(ref, "references")
        return self


class ProtonDraftAppendReceipt(BaseModel):
    """CAS-deduplicated Proton Bridge IMAP Drafts APPEND receipt (INV-009)."""

    model_config = STRICT_FROZEN_CONFIG

    correlation_key: IdentifierStr
    draft_id: IdentifierStr
    mailbox: Literal["Drafts"] = "Drafts"
    remote_uid: IdentifierStr
    rfc822_sha256: Sha256HexStr
    deduplicated: bool
    cas_version: PositiveInt
