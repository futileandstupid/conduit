"""Unit, AST boundary, and Hypothesis tests for ``conduit.proton`` loopback connector."""

import ast
import email.message
import email.policy
import inspect
import ssl
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from augur.domain import ConnectorPort, MutationPosture
from bedrock.domain import CasConflictError, parse_credential_vault_uri
from bedrock.local import LocalSqliteStateStore
from hypothesis import given
from hypothesis import strategies as st
from jezz.guards import ContainedPath
from jezz.secrets import EnvVarSecretProvider

import conduit
from conduit.domain import (
    ProtonBridgeConfig,
    ProtonMailDraftSpec,
    admits_proton_posture,
)
from conduit.proton import (
    LoopbackBridgeImapTransport,
    ProtonBridgeConnector,
    ProtonImapTransportPort,
    ProtonRuntimeDeps,
    append_proton_draft_idempotent,
    build_proton_bridge_tls_context,
    build_rfc5322_draft_bytes,
)

_PUBLIC_TEST_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIICiTCCAg+gAwIBAgIQH0evqmIAcFBUTAGem2OZKjAKBggqhkjOPQQDAzCBhTEL\n"
    "MAkGA1UEBhMCR0IxGzAZBgNVBAgTEkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UE\n"
    "BxMHU2FsZm9yZDEaMBgGA1UEChMRQ09NT0RPIENBIExpbWl0ZWQxKzApBgNVBAMT\n"
    "IkNPTU9ETyBFQ0MgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMDgwMzA2MDAw\n"
    "MDAwWhcNMzgwMTE4MjM1OTU5WjCBhTELMAkGA1UEBhMCR0IxGzAZBgNVBAgTEkdy\n"
    "ZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UEBxMHU2FsZm9yZDEaMBgGA1UEChMRQ09N\n"
    "T0RPIENBIExpbWl0ZWQxKzApBgNVBAMTIkNPTU9ETyBFQ0MgQ2VydGlmaWNhdGlv\n"
    "biBBdXRob3JpdHkwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQDR3svdcmCFYX7deSR\n"
    "FtSrYpn1PlILBs5BAH+X4QokPB0BBO490o0JlwzgdeT6+3eKKvUDYEs2ixYjFq0J\n"
    "cfRK9ChQtP6IHG4/bC8vCVlbpVsLM5niwz2J+Wos77LTBumjQjBAMB0GA1UdDgQW\n"
    "BBR1cacZSBm8nZ3qQUfflMRId5nTeTAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/\n"
    "BAUwAwEB/zAKBggqhkjOPQQDAwNoADBlAjEA7wNbeqy3eApyt4jf/7VGFAkK+qDm\n"
    "fQjGGoe9GKhzvSbKYAydzpmfz1wPMOG+FDHqAjAU9JM8SaczepBGR7NjfRObTrdv\n"
    "GDeAU/7dIOA1mjbRxwG55tzd8/8dLDoWV9mSOdY=\n"
    "-----END CERTIFICATE-----\n"
)


@dataclass
class _FakeImapState:
    messages: list[tuple[str, bytes]] = field(default_factory=list)
    appended_drafts: list[tuple[str, bytes]] = field(default_factory=list)
    fail_append: bool = False
    on_append_hook: Callable[[], None] | None = None


class _FakeProtonImapTransport:
    """Hermetic in-memory IMAP transport sharing cohesive state (LCOM4 == 1)."""

    def __init__(self, state: _FakeImapState) -> None:
        self._state = state

    def fetch_recent_rfc822(
        self,
        mailbox: str,
        limit: int,
    ) -> tuple[tuple[str, bytes], ...]:
        _ = mailbox
        return tuple(self._state.messages[:limit])

    def append_draft_rfc822(self, drafts_mailbox: str, rfc822_bytes: bytes) -> str:
        if self._state.fail_append:
            msg = "Simulated Proton Bridge IMAP APPEND disconnect"
            raise OSError(msg)
        self._state.appended_drafts.append((drafts_mailbox, rfc822_bytes))
        if self._state.on_append_hook is not None:
            self._state.on_append_hook()
        return f"uid_draft_{len(self._state.appended_drafts)}"


@dataclass
class _LowLevelWireLog:
    events: list[str] = field(default_factory=list)
    raw_msg: bytes = b""
    fail_login: bool = False


class _FakeLowLevelImapClient:
    """Hermetic low-level IMAP4 protocol fake sharing cohesive wire log (LCOM4 == 1)."""

    def __init__(self, wire: _LowLevelWireLog) -> None:
        self._wire = wire

    def starttls(
        self,
        ssl_context: ssl.SSLContext | None = None,
    ) -> tuple[str, Sequence[object]]:
        assert isinstance(ssl_context, ssl.SSLContext)
        assert ssl_context.verify_mode == ssl.CERT_REQUIRED
        self._wire.events.append("starttls")
        return "OK", [b"Begin TLS"]

    def login(self, user: str, password: str) -> tuple[str, Sequence[object]]:
        self._wire.events.append(f"login:{user}:{len(password)}")
        if self._wire.fail_login:
            msg = "Simulated Bridge auth rejection"
            raise OSError(msg)
        return "OK", [b"Logged in"]

    def select(
        self,
        mailbox: str = "INBOX",
        readonly: bool = False,
    ) -> tuple[str, Sequence[bytes | None]]:
        self._wire.events.append(f"select:{mailbox}:ro={readonly}")
        return "OK", [b"1"]

    def uid(self, command: str, *args: str) -> tuple[str, Sequence[object]]:
        self._wire.events.append(f"uid:{command}:{args[0] if args else ''}")
        if command == "SEARCH":
            return "OK", [b"41 42"]
        return "OK", [(b"42 (BODY[] {120}", self._wire.raw_msg), b")"]

    def append(
        self,
        mailbox: str,
        flags: str,
        date_time: str,
        message: bytes,
    ) -> tuple[str, Sequence[bytes | None]]:
        _ = date_time
        self._wire.events.append(f"append:{mailbox}:{flags}:{len(message)}")
        return "OK", [b"[APPENDUID 1 777] APPEND completed"]

    def logout(self) -> tuple[str, Sequence[object]]:
        self._wire.events.append("logout")
        return "BYE", [b"Logging out"]


def _write_valid_ca_cert_anchor(tmp_path: Path) -> ContainedPath:
    cert_cp = ContainedPath.from_parts(tmp_path, "bridge_ca.pem")
    cert_cp.resolved_path.write_text(_PUBLIC_TEST_CA_PEM, encoding="utf-8")
    return cert_cp


def _make_proton_config(tmp_path: Path) -> ProtonBridgeConfig:
    cert_cp = _write_valid_ca_cert_anchor(tmp_path)
    return ProtonBridgeConfig.from_unclamped(
        bridge_cert_path=cert_cp,
        username_ref=parse_credential_vault_uri("env://PROTON_BRIDGE_USER"),
        credential_ref=parse_credential_vault_uri("env://PROTON_BRIDGE_PASS"),
        port=1143,
        timeout_sec=15,
    )


def _make_proton_secrets() -> EnvVarSecretProvider:
    return EnvVarSecretProvider(
        environ={
            "PROTON_BRIDGE_USER": "researcher@proton.local",
            "PROTON_BRIDGE_PASS": "synthetic_bridge_imap_secret",
        }
    )


def _sample_rfc822_message(uid_tag: str, body: str) -> bytes:
    crlf_policy = email.policy.default.clone(linesep="\r\n")
    msg = email.message.EmailMessage(policy=crlf_policy)
    msg["From"] = "sender@example.org"
    msg["To"] = "researcher@proton.local"
    msg["Subject"] = f"Research Thread {uid_tag}"
    msg["Message-ID"] = f"<msg-{uid_tag}@example.org>"
    msg.set_content(body)
    return msg.as_bytes()


def _extract_imported_modules(tree: ast.AST) -> list[str]:
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.append(node.module)
    return modules


def test_zero_smtplib_imports_across_entire_repository() -> None:
    """INV-001 & INV-009: Assert zero modules under src/conduit import smtplib."""
    pkg_root = Path(conduit.__file__).resolve().parent
    py_files = sorted(pkg_root.rglob("*.py"))
    assert len(py_files) >= 6
    offenders: list[str] = []
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for mod_name in _extract_imported_modules(tree):
            if mod_name == "smtplib" or mod_name.startswith("smtplib."):
                offenders.append(f"{py_file.name}:{mod_name}")
    assert offenders == []


def test_loopback_bridge_imap_transport_starttls_fetch_and_append(tmp_path: Path) -> None:
    """Verify LoopbackBridgeImapTransport binds 127.0.0.1 STARTTLS with pinned CA & Drafts guard."""
    cfg = _make_proton_config(tmp_path)
    wire = _LowLevelWireLog(
        raw_msg=_sample_rfc822_message("42", "Loopback wire check https://:bad")
    )
    seen_endpoints: list[tuple[str, int]] = []

    def _factory(host: str, port: int, timeout: float) -> _FakeLowLevelImapClient:
        assert timeout >= 1.0
        seen_endpoints.append((host, port))
        return _FakeLowLevelImapClient(wire)

    transport = LoopbackBridgeImapTransport(
        cfg,
        _make_proton_secrets(),
        imap_factory=_factory,
    )
    fetched = transport.fetch_recent_rfc822("INBOX", 2)
    assert len(fetched) == 2
    assert seen_endpoints[0] == ("127.0.0.1", 1143)
    assert "starttls" in wire.events

    uid_out = transport.append_draft_rfc822("Drafts", wire.raw_msg)
    assert uid_out == "uid_777"

    with pytest.raises(ValueError, match="non-Drafts"):
        transport.append_draft_rfc822("Sent", wire.raw_msg)

    wire.fail_login = True
    with pytest.raises(OSError, match="auth rejection"):
        transport.fetch_recent_rfc822("INBOX", 1)


async def _exercise_proton_plane_b_tools(connector: ProtonBridgeConnector) -> None:
    assert isinstance(connector, ConnectorPort)
    assert connector.connector_id == "proton_bridge"
    specs = connector.capability_specs()
    assert all(admits_proton_posture(s.posture_rank) for s in specs)
    assert all(s.posture != MutationPosture.GATED_WRITE for s in specs)

    bound = {b.spec.name: b.handler for b in connector.bind_capabilities()}
    list_coro = bound["proton_list_messages"](limit=5)
    assert inspect.isawaitable(list_coro)
    listed = await list_coro
    assert isinstance(listed, dict)
    assert listed["count"] == 2

    search_coro = bound["proton_search_messages"](query="provenance", limit=1)
    assert inspect.isawaitable(search_coro)
    searched = await search_coro
    assert isinstance(searched, dict)
    assert searched["count"] == 1

    draft_coro = bound["proton_create_draft"](
        correlation_key="bound_draft_corr_01",
        draft_id="draft_bound_01",
        to_address="peer@example.org",
        subject="Bound Plane B Draft",
        body_text="Prepared strictly inside Drafts for human review.",
    )
    assert inspect.isawaitable(draft_coro)
    await draft_coro


@pytest.mark.asyncio
async def test_proton_loopback_imap_ingest_draft_append_and_zero_smtp(tmp_path: Path) -> None:
    """Verify loopback Proton Bridge ingest sanitization, Drafts APPEND CAS dedup, & Plane B."""
    cfg = _make_proton_config(tmp_path)
    store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "proton_state.db"))
    imap_state = _FakeImapState(
        messages=[
            (
                "101",
                _sample_rfc822_message(
                    "101",
                    "See https://user:pw@notes.example.org/p?access_token=secret77&keep=1#frag",
                ),
            ),
            (
                "102",
                _sample_rfc822_message("102", "Epistemic provenance verification follow-up."),
            ),
        ]
    )
    transport = _FakeProtonImapTransport(imap_state)
    assert isinstance(transport, ProtonImapTransportPort)
    deps = ProtonRuntimeDeps(secret_provider=_make_proton_secrets(), imap_transport=transport)

    connector = ProtonBridgeConnector(cfg, state_store=store, deps=deps)
    envelopes = await connector.ingest_batch(limit=10)
    assert len(envelopes) == 2
    joined = "\n".join(e.model_dump_json() for e in envelopes)
    assert "secret77" not in joined
    assert "https://notes.example.org/p?keep=1" in joined

    await _exercise_proton_plane_b_tools(connector)

    draft_spec = ProtonMailDraftSpec(
        draft_id="draft_mail_01",
        to_addresses=("colleague@example.org",),
        cc_addresses=("observer@example.org",),
        subject="Synthesis Review Draft",
        body_text="Draft body awaiting explicit human send inside Proton Mail.",
        in_reply_to="<msg-101@example.org>",
        references=("<msg-100@example.org>", "<msg-101@example.org>"),
    )
    r1 = append_proton_draft_idempotent(
        cfg,
        draft_spec,
        correlation_key="proton_corr_01",
        state_store=store,
        deps=deps,
        now_epoch_ms=1_000_000,
    )
    assert r1.deduplicated is False
    assert r1.mailbox == "Drafts"
    assert len(imap_state.appended_drafts) == 2

    r2 = append_proton_draft_idempotent(
        cfg,
        draft_spec,
        correlation_key="proton_corr_01",
        state_store=store,
        deps=deps,
        now_epoch_ms=1_000_200,
    )
    assert r2.deduplicated is True
    assert r2.remote_uid == r1.remote_uid
    assert len(imap_state.appended_drafts) == 2


def _verify_proton_ambiguous_seal_cas_failure(
    cfg: ProtonBridgeConfig,
    spec: ProtonMailDraftSpec,
    store: LocalSqliteStateStore,
    imap_state: _FakeImapState,
    deps: ProtonRuntimeDeps,
) -> None:
    def _bump_cas_during_append() -> None:
        existing = store.get_state("proton_bridge_draft_watermarks", "cas_seal_ambiguous")
        assert existing is not None
        store.put_state_cas(
            "proton_bridge_draft_watermarks",
            "cas_seal_ambiguous",
            existing.payload_bytes,
            expected_version=existing.version,
            updated_at_epoch_ms=2_500_001,
        )

    before_count = len(imap_state.appended_drafts)
    imap_state.on_append_hook = _bump_cas_during_append
    with pytest.raises(CasConflictError):
        append_proton_draft_idempotent(
            cfg,
            spec,
            correlation_key="cas_seal_ambiguous",
            state_store=store,
            deps=deps,
            now_epoch_ms=2_500_000,
        )
    imap_state.on_append_hook = None
    assert len(imap_state.appended_drafts) == before_count + 1
    with pytest.raises(CasConflictError, match="ambiguous"):
        append_proton_draft_idempotent(
            cfg,
            spec,
            correlation_key="cas_seal_ambiguous",
            state_store=store,
            deps=deps,
            now_epoch_ms=3_900_000,
        )
    assert len(imap_state.appended_drafts) == before_count + 1


def test_proton_tls_ca_missing_and_stale_lease_recovery(tmp_path: Path) -> None:
    """Enforce pre/post-transmission watermark split, ambiguous lock, & stale lease recovery."""
    missing_cert = ContainedPath.from_parts(tmp_path, "nonexistent_ca.pem")
    with pytest.raises(FileNotFoundError):
        build_proton_bridge_tls_context(missing_cert)

    cfg = _make_proton_config(tmp_path)
    store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "proton_lease.db"))
    imap_state = _FakeImapState(fail_append=True)
    deps = ProtonRuntimeDeps(
        secret_provider=_make_proton_secrets(),
        imap_transport=_FakeProtonImapTransport(imap_state),
    )
    spec = ProtonMailDraftSpec(
        draft_id="draft_recover_01",
        to_addresses=("colleague@example.org",),
        subject="Lease Recovery Check",
        body_text="Testing pre/post-transmission split and stale lease expiry.",
    )

    empty_deps = ProtonRuntimeDeps(secret_provider=EnvVarSecretProvider(environ={}))
    with pytest.raises(Exception, match="PROTON_BRIDGE"):
        append_proton_draft_idempotent(
            cfg,
            spec,
            correlation_key="pre_tx_retryable",
            state_store=store,
            deps=empty_deps,
            now_epoch_ms=1_500_000,
        )

    with pytest.raises(OSError, match="Simulated"):
        append_proton_draft_idempotent(
            cfg,
            spec,
            correlation_key="fail_then_ambiguous",
            state_store=store,
            deps=deps,
            now_epoch_ms=2_000_000,
        )

    imap_state.fail_append = False
    with pytest.raises(CasConflictError, match="ambiguous"):
        append_proton_draft_idempotent(
            cfg,
            spec,
            correlation_key="fail_then_ambiguous",
            state_store=store,
            deps=deps,
            now_epoch_ms=2_900_000,
        )

    retried_pre = append_proton_draft_idempotent(
        cfg,
        spec,
        correlation_key="pre_tx_retryable",
        state_store=store,
        deps=deps,
        now_epoch_ms=1_500_100,
    )
    assert retried_pre.deduplicated is False

    _verify_proton_ambiguous_seal_cas_failure(cfg, spec, store, imap_state, deps)

    active_lease = (
        b'{"status":"in_flight","draft_id":"draft_recover_01",'
        b'"remote_uid":"pending","rfc822_sha256":"' + (b"a" * 64) + b'",'
        b'"claimed_at_epoch_ms":3000000}'
    )
    store.put_state_cas(
        "proton_bridge_draft_watermarks",
        "stale_corr",
        active_lease,
        expected_version=0,
        updated_at_epoch_ms=3_000_000,
    )
    with pytest.raises(CasConflictError):
        append_proton_draft_idempotent(
            cfg,
            spec,
            correlation_key="stale_corr",
            state_store=store,
            deps=deps,
            now_epoch_ms=3_050_000,
        )
    recovered = append_proton_draft_idempotent(
        cfg,
        spec,
        correlation_key="stale_corr",
        state_store=store,
        deps=deps,
        now_epoch_ms=3_200_001,
    )
    assert recovered.deduplicated is False


@given(
    subject=st.text(
        alphabet=st.characters(min_codepoint=32, max_codepoint=126),
        min_size=1,
        max_size=60,
    ),
    body=st.text(
        alphabet=st.characters(min_codepoint=32, max_codepoint=126),
        min_size=1,
        max_size=200,
    ),
)
def test_proton_rfc5322_draft_builder_determinism_property(subject: str, body: str) -> None:
    """Property: RFC 5322 draft serialization is deterministic and preserves headers."""
    clean_subj = subject.strip() or "Draft"
    spec = ProtonMailDraftSpec(
        draft_id="prop_draft",
        to_addresses=("recipient@example.org",),
        subject=clean_subj,
        body_text=body,
    )
    b1 = build_rfc5322_draft_bytes(spec, sender_address="author@proton.local")
    b2 = build_rfc5322_draft_bytes(spec, sender_address="author@proton.local")
    assert b1 == b2
    assert b"To: recipient@example.org\r\n" in b1
