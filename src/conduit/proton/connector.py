"""Loopback 127.0.0.1 Proton Bridge IMAP/Drafts connector with pinned TLS & zero SMTP."""

import contextlib
import email.message
import email.parser
import email.policy
import imaplib
import re
import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Annotated, ClassVar, Final, Literal, Protocol, runtime_checkable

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
    Sha256HexStr,
    compute_sha256_hex,
)
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    BoundedText,
    ContainedPath,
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
from pydantic import BaseModel, Field

from conduit.domain import (
    PROTON_BRIDGE_LOOPBACK_HOST,
    EmailAddressStr,
    ProtonBridgeConfig,
    ProtonDraftAppendReceipt,
    ProtonMailDraftSpec,
    admits_proton_posture,
    clamp_bridge_port,
    clamp_http_timeout_sec,
    sanitize_captured_url,
)

type _JsonScalar = str | int | float | bool | None
type ProtonJsonValue = _JsonScalar | list[ProtonJsonValue] | dict[str, ProtonJsonValue]
type ProtonJsonMap = dict[str, ProtonJsonValue]
type GuardedStateStore = Annotated[OperationalStatePort, InstanceGuard(OperationalStatePort)]
type GuardedSslContext = Annotated[ssl.SSLContext, InstanceGuard(ssl.SSLContext)]
type BoundedImapFetchLimit = Annotated[int, Field(ge=1, le=100)]
type BoundedRfc822Bytes = Annotated[bytes, Field(min_length=1, max_length=2_097_152)]

_DRAFT_WATERMARK_NAMESPACE: Final[str] = "proton_bridge_draft_watermarks"
_SECRET_AUDIT_REASON: Final[str] = "conduit Proton Bridge loopback 127.0.0.1 IMAP authentication"
_MAX_RFC822_MESSAGE_BYTES: Final[int] = 2_097_152
_CAS_MAX_ATTEMPTS: Final[int] = 4
_STALE_IN_FLIGHT_LEASE_MS: Final[int] = 120_000
_EMBEDDED_URL_RE: Final[re.Pattern[str]] = re.compile(r"https?://[^\s<>\"')]+")
_APPENDUID_RE: Final[re.Pattern[bytes]] = re.compile(rb"APPENDUID\s+\d+\s+(\d+)")
_CRLF_EMAIL_POLICY: Final = email.policy.default.clone(linesep="\r\n")


@runtime_checkable
class ProtonImapTransportPort(Protocol):
    """Protocol port for loopback Proton Bridge IMAP fetch and Drafts APPEND operations."""

    def fetch_recent_rfc822(
        self,
        mailbox: IdentifierStr,
        limit: BoundedImapFetchLimit,
    ) -> tuple[tuple[str, bytes], ...]:
        """Fetch up to ``limit`` recent ``(uid, raw_rfc822_bytes)`` pairs from ``mailbox``."""
        ...

    def append_draft_rfc822(
        self,
        drafts_mailbox: IdentifierStr,
        rfc822_bytes: BoundedRfc822Bytes,
    ) -> IdentifierStr:
        """Execute IMAP APPEND with ``(\\Draft)`` into ``drafts_mailbox`` and return remote UID."""
        ...


type GuardedImapTransport = Annotated[
    ProtonImapTransportPort,
    InstanceGuard(ProtonImapTransportPort),
]


@runtime_checkable
class _LowLevelImapClientPort(Protocol):
    def starttls(
        self,
        ssl_context: ssl.SSLContext | None = None,
    ) -> tuple[str, Sequence[object]]: ...
    def login(self, user: str, password: str) -> tuple[str, Sequence[object]]: ...
    def select(
        self,
        mailbox: str = "INBOX",
        readonly: bool = False,
    ) -> tuple[str, Sequence[bytes | None]]: ...
    def uid(self, command: str, *args: str) -> tuple[str, Sequence[object]]: ...
    def append(
        self,
        mailbox: str,
        flags: str,
        date_time: str,
        message: bytes,
    ) -> tuple[str, Sequence[bytes | None]]: ...
    def logout(self) -> tuple[str, Sequence[object]]: ...


type ImapClientFactory = Callable[[str, int, float], _LowLevelImapClientPort]
type GuardedImapFactory = Annotated[ImapClientFactory, InstanceGuard(Callable)]


def _default_imap_factory(host: str, port: int, timeout: float) -> _LowLevelImapClientPort:
    return imaplib.IMAP4(host, port, timeout=timeout)


class ProtonRuntimeDeps(BaseModel):
    """Optional injectable secret provider and IMAP transport for hermetic execution."""

    model_config = STRICT_FROZEN_CONFIG

    secret_provider: GuardedSecretProvider | None = Field(default=None, repr=False)
    imap_transport: GuardedImapTransport | None = None


class ProtonMailRecord(CoreRecord):
    """Canonical Alloy CoreRecord for normalized RFC 5322 Proton Bridge messages."""

    __event_source__: ClassVar[str] = "proton_bridge_imap"
    __event_discriminator__: ClassVar[str] = "rfc5322_message"
    __schema_version__: ClassVar[str] = "1-0-0"

    mailbox: Annotated[
        IdentifierStr,
        AlloyFieldMeta(correlation_namespace="proton_mailbox"),
    ]
    imap_uid: Annotated[
        IdentifierStr,
        AlloyFieldMeta(correlation_namespace="proton_uid"),
    ]
    message_id_header: ShortText
    subject: ShortText
    body_sanitized: BoundedText


_PROTON_CONTRACT: Final = compile_dataset_contract(ProtonMailRecord)


class _PersistedDraftWatermark(BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    status: Literal["in_flight", "appended", "failed", "ambiguous"]
    draft_id: IdentifierStr
    remote_uid: IdentifierStr
    rfc822_sha256: Sha256HexStr
    claimed_at_epoch_ms: NonNegativeInt


@dataclass(frozen=True)
class _ProtonConnectorCtx:
    config: ProtonBridgeConfig
    state_store: OperationalStatePort
    deps: ProtonRuntimeDeps


def _now_ms(override_ms: int | None) -> int:
    if override_ms is not None:
        return max(0, override_ms)
    return max(0, int(time.time() * 1000))


def _enforce_loopback_and_draft_posture(config: ProtonBridgeConfig, posture_rank: int) -> None:
    if not admits_proton_posture(posture_rank):
        msg = (
            f"Proton Bridge capability posture rank {posture_rank} rejected; "
            "maximum admitted rank is 1 (DRAFT_ONLY, INV-001, INV-009)."
        )
        raise ValueError(msg)
    if config.host != PROTON_BRIDGE_LOOPBACK_HOST:
        msg = (
            f"Proton Bridge host must equal literal '{PROTON_BRIDGE_LOOPBACK_HOST}' "
            f"(fail-closed), got '{config.host}' (INV-008)."
        )
        raise ValueError(msg)
    if config.drafts_mailbox != "Drafts":
        msg = f"Proton Bridge drafts_mailbox must equal 'Drafts', got '{config.drafts_mailbox}'."
        raise ValueError(msg)


@jezz_callable
def build_proton_bridge_tls_context(bridge_cert_path: ContainedPath) -> GuardedSslContext:
    """Build a pinned TLS 1.2+ SSLContext verifying Proton Bridge's local CA certificate."""
    cert_file = bridge_cert_path.resolved_path
    if not cert_file.is_file():
        msg = (
            f"Proton Bridge pinned CA certificate does not exist inside containment anchor: "
            f"'{bridge_cert_path.relative_posix}' (INV-008)."
        )
        raise FileNotFoundError(msg)
    tls_ctx = ssl.create_default_context(cafile=str(cert_file))
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_ctx.verify_mode = ssl.CERT_REQUIRED
    return tls_ctx


def _sanitize_embedded_urls(raw_text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        cand = match.group(0)
        try:
            return sanitize_captured_url(cand)
        except ValueError:
            return "[redacted-invalid-url]"

    return _EMBEDDED_URL_RE.sub(_replace, raw_text)[:65_536]


@jezz_callable
def build_rfc5322_draft_bytes(
    draft: ProtonMailDraftSpec,
    *,
    sender_address: EmailAddressStr | None = None,
) -> BoundedRfc822Bytes:
    """Serialize a ``ProtonMailDraftSpec`` into deterministic CRLF RFC 5322 message bytes."""
    msg = email.message.EmailMessage(policy=_CRLF_EMAIL_POLICY)
    if sender_address is not None:
        msg["From"] = sender_address
    msg["To"] = ", ".join(draft.to_addresses)
    if draft.cc_addresses:
        msg["Cc"] = ", ".join(draft.cc_addresses)
    msg["Subject"] = draft.subject
    if draft.in_reply_to is not None:
        msg["In-Reply-To"] = draft.in_reply_to
    if draft.references:
        msg["References"] = " ".join(draft.references)
    msg["X-Conduit-Draft-Id"] = draft.draft_id
    msg.set_content(draft.body_text)
    raw = msg.as_bytes()
    if len(raw) > _MAX_RFC822_MESSAGE_BYTES:
        err = f"RFC 5322 draft '{draft.draft_id}' exceeds {_MAX_RFC822_MESSAGE_BYTES}-byte ceiling."
        raise ValueError(err)
    return raw


def _extract_plain_body(parsed: email.message.EmailMessage) -> str:
    body_part = parsed.get_body(preferencelist=("plain",))
    target = body_part if body_part is not None else parsed
    if target.get_content_type() == "text/plain":
        content = target.get_content()
        if isinstance(content, str):
            return content
    payload = target.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload.decode("utf-8", errors="replace")
    return ""


def _parse_rfc822_summary(uid: str, raw_bytes: bytes) -> dict[str, str] | None:
    if not raw_bytes or len(raw_bytes) > _MAX_RFC822_MESSAGE_BYTES:
        return None
    parsed_msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
    if not isinstance(parsed_msg, email.message.EmailMessage):
        return None
    raw_mid = str(parsed_msg.get("Message-ID", "")).strip() or f"<uid-{uid}@proton.local>"
    raw_subj = str(parsed_msg.get("Subject", "")).strip() or "(no subject)"
    raw_date = str(parsed_msg.get("Date", "")).strip()
    clean_body = _sanitize_embedded_urls(_extract_plain_body(parsed_msg))
    return {
        "uid": uid[:128],
        "message_id": raw_mid[:256],
        "subject": raw_subj[:256],
        "date": raw_date[:128],
        "body": clean_body,
    }


def _extract_uid_from_append_response(
    resp_items: Sequence[bytes | None],
    rfc822_sha256: str,
) -> str:
    for item in resp_items:
        if isinstance(item, bytes):
            matched = _APPENDUID_RE.search(item)
            if matched is not None:
                return f"uid_{matched.group(1).decode('ascii')}"
    return f"draft_{rfc822_sha256[:16]}"


def _extract_fetched_rfc822_bytes(fetch_data: Sequence[object]) -> bytes | None:
    for part in fetch_data:
        if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], bytes):
            raw = part[1]
            if len(raw) <= _MAX_RFC822_MESSAGE_BYTES:
                return raw
    return None


class LoopbackBridgeImapTransport:
    """Pinned-TLS loopback 127.0.0.1 IMAP client for Proton Bridge (zero SMTP)."""

    @jezz_callable
    def __init__(
        self,
        config: ProtonBridgeConfig,
        secret_provider: GuardedSecretProvider,
        *,
        imap_factory: GuardedImapFactory | None = None,
    ) -> None:
        _enforce_loopback_and_draft_posture(config, 1)
        self._config = config
        self._secrets: SecretProviderPort = secret_provider
        self._factory: ImapClientFactory = (
            imap_factory if imap_factory is not None else _default_imap_factory
        )

    def _open_authenticated_client(self) -> _LowLevelImapClientPort:
        _enforce_loopback_and_draft_posture(self._config, 1)
        tls_ctx = build_proton_bridge_tls_context(self._config.bridge_cert_path)
        port = clamp_bridge_port(self._config.port)
        timeout = float(clamp_http_timeout_sec(self._config.timeout_sec))
        username = self._secrets.resolve_uri(
            self._config.username_ref.uri,
            reason=_SECRET_AUDIT_REASON,
        ).get_secret_value()
        credential = self._secrets.resolve_uri(
            self._config.credential_ref.uri,
            reason=_SECRET_AUDIT_REASON,
        ).get_secret_value()
        client = self._factory(PROTON_BRIDGE_LOOPBACK_HOST, port, timeout)
        try:
            client.starttls(ssl_context=tls_ctx)
            client.login(username, credential)
        except BaseException:
            with contextlib.suppress(OSError, imaplib.IMAP4.error):
                client.logout()
            raise
        return client

    @jezz_callable
    def fetch_recent_rfc822(
        self,
        mailbox: IdentifierStr,
        limit: BoundedImapFetchLimit,
    ) -> tuple[tuple[str, bytes], ...]:
        """Fetch up to ``limit`` recent messages over loopback STARTTLS IMAP."""
        client = self._open_authenticated_client()
        try:
            typ, _ = client.select(mailbox, readonly=True)
            if typ != "OK":
                return ()
            s_typ, data = client.uid("SEARCH", "ALL")
            if s_typ != "OK" or not data or not isinstance(data[0], bytes):
                return ()
            uids = [u.decode("ascii", errors="ignore") for u in data[0].split() if u][-limit:]
            results: list[tuple[str, bytes]] = []
            for uid in uids:
                f_typ, f_data = client.uid("FETCH", uid, "(BODY.PEEK[])")
                if f_typ == "OK":
                    raw = _extract_fetched_rfc822_bytes(f_data)
                    if raw is not None:
                        results.append((uid, raw))
            return tuple(results)
        finally:
            with contextlib.suppress(OSError, imaplib.IMAP4.error):
                client.logout()

    @jezz_callable
    def append_draft_rfc822(
        self,
        drafts_mailbox: IdentifierStr,
        rfc822_bytes: BoundedRfc822Bytes,
    ) -> IdentifierStr:
        """Execute IMAP APPEND strictly to ``Drafts`` with ``(\\Draft)`` over loopback TLS."""
        if drafts_mailbox != "Drafts":
            msg = f"Proton Bridge APPEND rejected non-Drafts mailbox '{drafts_mailbox}' (INV-009)."
            raise ValueError(msg)
        digest = compute_sha256_hex(rfc822_bytes)
        client = self._open_authenticated_client()
        try:
            typ, resp = client.append(
                "Drafts",
                "(\\Draft)",
                imaplib.Time2Internaldate(time.time()),
                rfc822_bytes,
            )
            if typ != "OK":
                msg = f"Proton Bridge IMAP APPEND to 'Drafts' returned '{typ}'."
                raise RuntimeError(msg)
            return _extract_uid_from_append_response(resp, digest)
        finally:
            with contextlib.suppress(OSError, imaplib.IMAP4.error):
                client.logout()


def _resolve_proton_transport(
    config: ProtonBridgeConfig,
    deps: ProtonRuntimeDeps | None,
) -> ProtonImapTransportPort:
    if deps is not None and deps.imap_transport is not None:
        return deps.imap_transport
    secrets: SecretProviderPort = (
        deps.secret_provider
        if (deps is not None and deps.secret_provider is not None)
        else build_default_secret_registry()
    )
    return LoopbackBridgeImapTransport(config, secrets)


def _prepare_proton_draft_transport(
    config: ProtonBridgeConfig,
    deps: ProtonRuntimeDeps | None,
) -> ProtonImapTransportPort:
    if deps is not None and deps.imap_transport is not None:
        return deps.imap_transport
    secrets: SecretProviderPort = (
        deps.secret_provider
        if (deps is not None and deps.secret_provider is not None)
        else build_default_secret_registry()
    )
    build_proton_bridge_tls_context(config.bridge_cert_path)
    secrets.resolve_uri(config.username_ref.uri, reason=_SECRET_AUDIT_REASON)
    secrets.resolve_uri(config.credential_ref.uri, reason=_SECRET_AUDIT_REASON)
    return LoopbackBridgeImapTransport(config, secrets)


def _inspect_draft_watermark(
    raw_payload: bytes,
    correlation_key: str,
    version: int,
    now_val: int,
) -> ProtonDraftAppendReceipt | None:
    wm = _PersistedDraftWatermark.model_validate_json(raw_payload.decode("utf-8"))
    if wm.status == "appended":
        return ProtonDraftAppendReceipt(
            correlation_key=correlation_key,
            draft_id=wm.draft_id,
            mailbox="Drafts",
            remote_uid=wm.remote_uid,
            rfc822_sha256=wm.rfc822_sha256,
            deduplicated=True,
            cas_version=max(1, version),
        )
    if wm.status == "ambiguous":
        msg = (
            f"Proton Bridge Drafts APPEND for '{correlation_key}' has ambiguous "
            f"post-transmission outcome (version={version}); automatic retry blocked "
            "fail-closed (INV-013)."
        )
        raise CasConflictError(msg)
    if wm.status == "in_flight" and (now_val - wm.claimed_at_epoch_ms) <= _STALE_IN_FLIGHT_LEASE_MS:
        msg = (
            f"Proton Bridge Drafts APPEND for '{correlation_key}' is already in_flight "
            f"(version={version}) (INV-009)."
        )
        raise CasConflictError(msg)
    return None


def _claim_draft_append_lease(
    state_store: OperationalStatePort,
    correlation_key: str,
    draft_id: str,
    rfc822_sha256: Sha256HexStr,
    now_val: int,
) -> tuple[int | None, ProtonDraftAppendReceipt | None]:
    in_flight = (
        _PersistedDraftWatermark(
            status="in_flight",
            draft_id=draft_id,
            remote_uid="pending",
            rfc822_sha256=rfc822_sha256,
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
        existing = state_store.get_state(_DRAFT_WATERMARK_NAMESPACE, correlation_key)
        expected_ver = 0
        if existing is not None:
            dedup = _inspect_draft_watermark(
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
                _DRAFT_WATERMARK_NAMESPACE,
                correlation_key,
                in_flight,
                expected_version=expected_ver,
                updated_at_epoch_ms=now_val,
            )
            return claimed.version, None
        except CasConflictError:
            if attempt >= _CAS_MAX_ATTEMPTS:
                raise
    msg = f"Exhausted CAS retry budget claiming Proton draft lease '{correlation_key}'."
    raise CasConflictError(msg)


def _persist_draft_append_outcome(
    state_store: OperationalStatePort,
    correlation_key: str,
    claimed_ver: int,
    now_val: int,
    watermark: _PersistedDraftWatermark,
) -> None:
    encoded = watermark.model_dump_json().encode("utf-8")
    try:
        state_store.put_state_cas(
            _DRAFT_WATERMARK_NAMESPACE,
            correlation_key,
            encoded,
            expected_version=claimed_ver,
            updated_at_epoch_ms=now_val,
        )
    except CasConflictError:
        if watermark.status != "ambiguous":
            return
        existing = state_store.get_state(_DRAFT_WATERMARK_NAMESPACE, correlation_key)
        if existing is None:
            return
        cur = _PersistedDraftWatermark.model_validate_json(existing.payload_bytes.decode("utf-8"))
        if cur.status == "appended":
            return
        with contextlib.suppress(CasConflictError):
            state_store.put_state_cas(
                _DRAFT_WATERMARK_NAMESPACE,
                correlation_key,
                encoded,
                expected_version=existing.version,
                updated_at_epoch_ms=now_val,
            )


@jezz_callable
def append_proton_draft_idempotent(
    config: ProtonBridgeConfig,
    draft: ProtonMailDraftSpec,
    *,
    correlation_key: IdentifierStr,
    state_store: GuardedStateStore,
    deps: ProtonRuntimeDeps | None = None,
    now_epoch_ms: NonNegativeInt | None = None,
) -> ProtonDraftAppendReceipt:
    """Execute CAS-deduplicated DRAFT_ONLY IMAP APPEND with pre/post-transmission split."""
    _enforce_loopback_and_draft_posture(config, 1)
    rfc822_bytes = build_rfc5322_draft_bytes(draft)
    rfc822_sha = compute_sha256_hex(rfc822_bytes)
    now_val = _now_ms(now_epoch_ms)

    claimed_ver, dedup = _claim_draft_append_lease(
        state_store,
        correlation_key,
        draft.draft_id,
        rfc822_sha,
        now_val,
    )
    if dedup is not None or claimed_ver is None:
        assert dedup is not None
        return dedup

    try:
        transport = _prepare_proton_draft_transport(config, deps)
    except BaseException:
        _persist_draft_append_outcome(
            state_store,
            correlation_key,
            claimed_ver,
            now_val,
            _PersistedDraftWatermark(
                status="failed",
                draft_id=draft.draft_id,
                remote_uid="failed",
                rfc822_sha256=rfc822_sha,
                claimed_at_epoch_ms=now_val,
            ),
        )
        raise

    remote_hint = "ambiguous"
    try:
        remote_uid = transport.append_draft_rfc822("Drafts", rfc822_bytes)
        clean_uid = remote_uid[:128] or "uid_unknown"
        remote_hint = clean_uid
        appended = _PersistedDraftWatermark(
            status="appended",
            draft_id=draft.draft_id,
            remote_uid=clean_uid,
            rfc822_sha256=rfc822_sha,
            claimed_at_epoch_ms=now_val,
        )
        sealed = state_store.put_state_cas(
            _DRAFT_WATERMARK_NAMESPACE,
            correlation_key,
            appended.model_dump_json().encode("utf-8"),
            expected_version=claimed_ver,
            updated_at_epoch_ms=now_val,
        )
    except BaseException:
        _persist_draft_append_outcome(
            state_store,
            correlation_key,
            claimed_ver,
            now_val,
            _PersistedDraftWatermark(
                status="ambiguous",
                draft_id=draft.draft_id,
                remote_uid=remote_hint,
                rfc822_sha256=rfc822_sha,
                claimed_at_epoch_ms=now_val,
            ),
        )
        raise

    return ProtonDraftAppendReceipt(
        correlation_key=correlation_key,
        draft_id=draft.draft_id,
        mailbox="Drafts",
        remote_uid=appended.remote_uid,
        rfc822_sha256=rfc822_sha,
        deduplicated=False,
        cas_version=sealed.version,
    )


def _normalize_mail_to_envelope(
    mailbox: str,
    uid: str,
    raw_bytes: bytes,
    default_ts: str,
) -> ValidatedCoreEnvelope | None:
    summary = _parse_rfc822_summary(uid, raw_bytes)
    if summary is None:
        return None
    wire = encode_jcs_arbitrary(
        {
            "mailbox": mailbox,
            "imap_uid": summary["uid"],
            "message_id_header": summary["message_id"],
            "subject": summary["subject"],
            "body_sanitized": summary["body"],
            "source_event_at": default_ts,
        }
    )
    frame = frame_raw_wire(
        event_source=ProtonMailRecord.__event_source__,
        event_discriminator=ProtonMailRecord.__event_discriminator__,
        raw_payload=wire,
        ingested_at=default_ts,
    )
    disp = ingest_wire_with_model(
        frame,
        ProtonMailRecord,
        default_ts,
        contract=_PROTON_CONTRACT,
    )
    return disp if isinstance(disp, ValidatedCoreEnvelope) else None


def _list_plane_b_proton_messages(
    ctx: _ProtonConnectorCtx,
    limit: int,
) -> ProtonJsonMap:
    transport = _resolve_proton_transport(ctx.config, ctx.deps)
    fetched = transport.fetch_recent_rfc822(ctx.config.mailbox, limit)
    items: list[ProtonJsonValue] = []
    for uid, raw_bytes in fetched[:limit]:
        summary = _parse_rfc822_summary(uid, raw_bytes)
        if summary is not None:
            items.append(
                {
                    "uid": summary["uid"],
                    "message_id": summary["message_id"],
                    "subject": summary["subject"],
                    "body": summary["body"],
                }
            )
    return {"mailbox": ctx.config.mailbox, "count": len(items), "messages": items}


def _search_plane_b_proton_messages(
    ctx: _ProtonConnectorCtx,
    query: str,
    limit: int,
) -> ProtonJsonMap:
    transport = _resolve_proton_transport(ctx.config, ctx.deps)
    fetched = transport.fetch_recent_rfc822(ctx.config.mailbox, 100)
    needle = query.strip().lower()
    matched: list[ProtonJsonValue] = []
    for uid, raw_bytes in fetched:
        summary = _parse_rfc822_summary(uid, raw_bytes)
        if summary is None:
            continue
        haystack = f"{summary['subject']} {summary['body']}".lower()
        if needle in haystack:
            matched.append(
                {
                    "uid": summary["uid"],
                    "message_id": summary["message_id"],
                    "subject": summary["subject"],
                    "body": summary["body"],
                }
            )
            if len(matched) >= limit:
                break
    return {"mailbox": ctx.config.mailbox, "count": len(matched), "messages": matched}


def _build_proton_specs(connector_id: str) -> tuple[ConnectorCapabilitySpec, ...]:
    return (
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="proton_list_messages",
            description="Read recent sanitized messages from loopback 127.0.0.1 Proton Bridge.",
            posture=MutationPosture.READ_ONLY,
            posture_rank=0,
        ),
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="proton_search_messages",
            description="Search recent sanitized messages in loopback 127.0.0.1 Proton Bridge.",
            posture=MutationPosture.READ_ONLY,
            posture_rank=0,
        ),
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="proton_create_draft",
            description="Create a CAS-deduplicated RFC 5322 draft in Proton Bridge Drafts.",
            posture=MutationPosture.DRAFT_ONLY,
            posture_rank=1,
        ),
    )


class ProtonBridgeConnector:
    """Loopback 127.0.0.1 Proton Bridge IMAP/Drafts connector capped at DRAFT_ONLY (rank <= 1)."""

    @jezz_callable
    def __init__(
        self,
        config: ProtonBridgeConfig,
        *,
        state_store: GuardedStateStore,
        deps: ProtonRuntimeDeps | None = None,
    ) -> None:
        _enforce_loopback_and_draft_posture(config, 1)
        self._ctx = _ProtonConnectorCtx(
            config=config,
            state_store=state_store,
            deps=deps if deps is not None else ProtonRuntimeDeps(),
        )

    @property
    def connector_id(self) -> IdentifierStr:
        """Stable connector namespace identifier."""
        return self._ctx.config.connector_id

    @jezz_callable
    def capability_specs(self) -> tuple[ConnectorCapabilitySpec, ...]:
        """Return Plane B capabilities strictly capped at DRAFT_ONLY (rank <= 1, zero send)."""
        specs = _build_proton_specs(self._ctx.config.connector_id)
        for spec in specs:
            _enforce_loopback_and_draft_posture(self._ctx.config, spec.posture_rank)
        return specs

    @jezz_callable
    def bind_capabilities(self) -> tuple[BoundConnectorCapability, ...]:
        """Bind Plane B Proton Bridge read, search, and Drafts APPEND callables."""
        ctx = self._ctx
        specs = {s.name: s for s in self.capability_specs()}

        async def proton_list_messages(
            limit: BoundedImapFetchLimit = 25,
        ) -> ProtonJsonMap:
            return _list_plane_b_proton_messages(ctx, limit)

        async def proton_search_messages(
            query: ShortText,
            limit: BoundedImapFetchLimit = 25,
        ) -> ProtonJsonMap:
            return _search_plane_b_proton_messages(ctx, query, limit)

        async def proton_create_draft(
            correlation_key: IdentifierStr,
            draft_id: IdentifierStr,
            to_address: EmailAddressStr,
            subject: ShortText,
            body_text: BoundedText,
        ) -> ProtonDraftAppendReceipt:
            spec = ProtonMailDraftSpec(
                draft_id=draft_id,
                to_addresses=(to_address,),
                subject=subject,
                body_text=body_text,
            )
            return append_proton_draft_idempotent(
                ctx.config,
                spec,
                correlation_key=correlation_key,
                state_store=ctx.state_store,
                deps=ctx.deps,
            )

        return (
            BoundConnectorCapability(
                spec=specs["proton_list_messages"],
                handler=proton_list_messages,
            ),
            BoundConnectorCapability(
                spec=specs["proton_search_messages"],
                handler=proton_search_messages,
            ),
            BoundConnectorCapability(
                spec=specs["proton_create_draft"],
                handler=proton_create_draft,
            ),
        )

    @jezz_callable
    async def ingest_batch(
        self,
        *,
        limit: BoundedIngestBatchLimit = 50,
    ) -> tuple[ValidatedCoreEnvelope, ...]:
        """Ingest and sanitize RFC 5322 Proton Bridge messages into Alloy CoreEvent envelopes."""
        ctx = self._ctx
        transport = _resolve_proton_transport(ctx.config, ctx.deps)
        fetched = transport.fetch_recent_rfc822(ctx.config.mailbox, limit)
        envelopes: list[ValidatedCoreEnvelope] = []
        for uid, raw_bytes in fetched[:limit]:
            env = _normalize_mail_to_envelope(
                ctx.config.mailbox,
                uid,
                raw_bytes,
                ctx.config.default_ingest_timestamp,
            )
            if env is not None:
                envelopes.append(env)
        return tuple(envelopes)
