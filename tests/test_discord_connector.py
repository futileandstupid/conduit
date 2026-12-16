"""Unit and Hypothesis property tests for ``conduit.discord`` REST v10 connector."""

import inspect
import tempfile
from pathlib import Path

import httpx
import pytest
from augur.domain import ConnectorPort, MutationPosture
from bedrock.domain import CasConflictError, parse_credential_vault_uri
from bedrock.local import LocalSqliteStateStore
from hypothesis import given
from hypothesis import strategies as st
from jezz.guards import BudgetExceededError, ContainedPath
from jezz.secrets import EnvVarSecretProvider

from conduit.discord import (
    DiscordConnector,
    DiscordPostRequest,
    advance_channel_snowflake_watermark,
    post_discord_message_idempotent,
    stage_discord_draft_locally,
)
from conduit.domain import (
    MAX_DISCORD_SNOWFLAKE_UINT64,
    MAX_RATE_LIMIT_WAIT_MS,
    DiscordConnectorConfig,
)

_GUILD_ID = "1450000000000000001"
_CHAN_ALLOW = "1450000000000000010"
_CHAN_ALLOW_2 = "1450000000000000011"
_CHAN_DENY = "1450000000000000099"
_MSG_1 = "1580000000000000101"
_MSG_2 = "1580000000000000202"
_MSG_POSTED = "1580000000000000999"


def _make_discord_config() -> DiscordConnectorConfig:
    return DiscordConnectorConfig(
        guild_id=_GUILD_ID,
        allowlisted_channel_ids=(_CHAN_ALLOW, _CHAN_ALLOW_2),
        credential_ref=parse_credential_vault_uri("env://DISCORD_BOT_TOKEN"),
    )


def _make_secrets() -> EnvVarSecretProvider:
    return EnvVarSecretProvider(environ={"DISCORD_BOT_TOKEN": "synthetic_discord_bot_credential"})


def _sample_messages_payload() -> list[dict[str, object]]:
    return [
        {
            "id": _MSG_1,
            "channel_id": _CHAN_ALLOW,
            "content": "Check https://u:p@example.com/doc?token=leak99&v=1#top and https://:bad",
            "timestamp": "2026-12-15T12:00:00.000Z",
            "author": {"id": "1450000000000000555", "username": "researcher"},
        },
        {
            "id": None,
            "channel_id": _CHAN_ALLOW,
            "content": "Malformed null-id entry must be skipped, never coerced to 'None'",
            "author": {"id": "1450000000000000555", "username": "researcher"},
        },
        {
            "id": "not_a_snowflake",
            "channel_id": _CHAN_ALLOW,
            "content": "Invalid non-numeric message id",
            "author": {"id": "1450000000000000555"},
        },
        {
            "id": "1580000000000000150",
            "channel_id": _CHAN_ALLOW,
            "content": "Missing author dict",
            "author": "invalid_author",
        },
        {
            "id": "1580000000000000151",
            "channel_id": _CHAN_ALLOW,
            "content": "Invalid author snowflake",
            "author": {"id": "bad_author_id"},
        },
        {
            "id": _MSG_2,
            "channel_id": _CHAN_ALLOW,
            "content": "Follow-up synthesis note",
            "timestamp": "2026-12-15T12:01:00.000Z",
            "author": {"id": "1450000000000000556", "username": "reviewer"},
        },
    ]


def _build_mock_discord_client(
    calls: list[tuple[str, str, str]],
) -> httpx.AsyncClient:
    attempt_counter = {"get_count": 0, "post_count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        assert request.url.host == "discord.com"
        assert request.url.path.startswith("/api/v10/")
        assert request.headers.get("Authorization") == "Bot synthetic_discord_bot_credential"
        calls.append((request.method, request.url.path, request.url.query.decode("utf-8")))
        if request.method == "GET":
            attempt_counter["get_count"] += 1
            if attempt_counter["get_count"] == 1:
                return httpx.Response(
                    429,
                    headers={"Retry-After": "1.25"},
                    json={"message": "You are being rate limited.", "retry_after": 1.25},
                )
            if attempt_counter["get_count"] == 3:
                return httpx.Response(
                    429,
                    json={"message": "Body retry_after fallback", "retry_after": 0.5},
                )
            return httpx.Response(
                200,
                headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset-After": "0.25"},
                json=_sample_messages_payload(),
            )
        attempt_counter["post_count"] += 1
        return httpx.Response(
            200,
            json={"id": _MSG_POSTED, "channel_id": _CHAN_ALLOW, "content": "Published"},
        )

    return httpx.AsyncClient(transport=httpx.MockTransport(_handler))


async def _exercise_plane_b_discord_capabilities(connector: DiscordConnector) -> None:
    assert isinstance(connector, ConnectorPort)
    assert connector.connector_id == "discord"
    specs = {s.name: s for s in connector.capability_specs()}
    assert specs["discord_read_channel_messages"].posture == MutationPosture.READ_ONLY
    assert specs["discord_stage_draft"].posture == MutationPosture.DRAFT_ONLY
    assert specs["discord_post_message"].posture == MutationPosture.GATED_WRITE

    bound = {b.spec.name: b.handler for b in connector.bind_capabilities()}
    read_coro = bound["discord_read_channel_messages"](channel_id=_CHAN_ALLOW, limit=5)
    assert inspect.isawaitable(read_coro)
    read_res = await read_coro
    assert isinstance(read_res, dict)
    assert read_res["count"] == 4

    search_coro = bound["discord_search_channel_messages"](
        channel_id=_CHAN_ALLOW,
        query="synthesis",
        limit=1,
    )
    assert inspect.isawaitable(search_coro)
    search_res = await search_coro
    assert isinstance(search_res, dict)
    assert search_res["count"] == 1

    stage_coro = bound["discord_stage_draft"](
        draft_id="bound_draft_01",
        channel_id=_CHAN_ALLOW,
        content="Bound staged draft",
    )
    assert inspect.isawaitable(stage_coro)
    await stage_coro

    post_coro = bound["discord_post_message"](
        correlation_key="bound_post_01",
        channel_id=_CHAN_ALLOW,
        content="Bound gated post",
    )
    assert inspect.isawaitable(post_coro)
    await post_coro


@pytest.mark.asyncio
async def test_discord_snowflake_watermark_staging_and_rate_limit(tmp_path: Path) -> None:
    """Verify rate-limit clamping, Snowflake CAS watermarks, local draft staging, and CAS post."""
    store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "discord_state.db"))
    cfg = _make_discord_config()
    calls: list[tuple[str, str, str]] = []
    waits_ms: list[int] = []

    async def _record_wait(ms: int) -> None:
        waits_ms.append(ms)

    staged_1 = stage_discord_draft_locally(
        cfg,
        state_store=store,
        draft_id="draft_01",
        channel_id=_CHAN_ALLOW,
        content="Draft synthesis summary",
        reply_to_message_id=_MSG_1,
    )
    assert staged_1.deduplicated is False
    staged_dup = stage_discord_draft_locally(
        cfg,
        state_store=store,
        draft_id="draft_01",
        channel_id=_CHAN_ALLOW,
        content="Draft synthesis summary",
        reply_to_message_id=_MSG_1,
    )
    assert staged_dup.deduplicated is True
    staged_upd = stage_discord_draft_locally(
        cfg,
        state_store=store,
        draft_id="draft_01",
        channel_id=_CHAN_ALLOW,
        content="Updated draft synthesis summary",
        reply_to_message_id=_MSG_1,
    )
    assert staged_upd.deduplicated is False
    assert staged_upd.cas_version == 2
    assert calls == []

    async with _build_mock_discord_client(calls) as client:
        connector = DiscordConnector(
            cfg,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=client,
            sleep_ms_fn=_record_wait,
        )
        envelopes = await connector.ingest_batch(limit=10)
        assert len(envelopes) == 4
        assert waits_ms[:2] == [1250, 250]
        joined = "\n".join(e.model_dump_json() for e in envelopes)
        assert "leak99" not in joined
        assert "https://example.com/doc?v=1" in joined
        assert "[redacted-invalid-url]" in joined

        saturated = await connector.ingest_batch(limit=1)
        assert len(saturated) == 1
        assert any(f"after={_MSG_2}" in query for _, _, query in calls)
        await _exercise_plane_b_discord_capabilities(connector)

        req = DiscordPostRequest(
            correlation_key="post_corr_01",
            channel_id=_CHAN_ALLOW,
            content="Approved GATED_WRITE release note",
            reply_to_message_id=_MSG_2,
        )
        post_1 = await post_discord_message_idempotent(
            cfg,
            req,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=client,
            now_epoch_ms=1_000_000,
        )
        assert post_1.deduplicated is False
        assert post_1.remote_message_id == _MSG_POSTED

        post_2 = await post_discord_message_idempotent(
            cfg,
            req,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=client,
            now_epoch_ms=1_000_500,
        )
        assert post_2.deduplicated is True
        assert sum(1 for method, _, _ in calls if method == "POST") == 2


@pytest.mark.asyncio
async def test_discord_channel_allowlist_oversized_stream_and_stale_lease_recovery(
    tmp_path: Path,
) -> None:
    """Enforce allowlist, 512 KiB stream cap, redirect ban, failure transition, & stale recovery."""
    store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "discord_edge.db"))
    cfg = _make_discord_config()

    with pytest.raises(ValueError, match="not in allowlisted_channel_ids"):
        stage_discord_draft_locally(
            cfg,
            state_store=store,
            draft_id="bad_chan",
            channel_id=_CHAN_DENY,
            content="Blocked",
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, content=b"[" + (b"x" * 600_000) + b"]")
        )
    ) as big_client:
        big_conn = DiscordConnector(
            cfg,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=big_client,
        )
        with pytest.raises(BudgetExceededError):
            await big_conn.ingest_batch(limit=5)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(302, headers={"Location": "https://evil.org/"})
        )
    ) as redir_client:
        redir_conn = DiscordConnector(
            cfg,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=redir_client,
        )
        with pytest.raises(ValueError, match="redirect"):
            await redir_conn.ingest_batch(limit=5)

    fail_req = DiscordPostRequest(
        correlation_key="retry_after_fail",
        channel_id=_CHAN_ALLOW,
        content="Retry me",
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(500, json={"error": "boom"}))
    ) as err_client:
        with pytest.raises(httpx.HTTPStatusError):
            await post_discord_message_idempotent(
                cfg,
                fail_req,
                state_store=store,
                secret_provider=_make_secrets(),
                http_client=err_client,
                now_epoch_ms=2_000_000,
            )

    in_flight_json = (
        b'{"status":"in_flight","channel_id":"1450000000000000010",'
        b'"remote_message_id":"pending","claimed_at_epoch_ms":1000000}'
    )
    store.put_state_cas(
        "discord_v10_post_watermarks",
        "lease_corr",
        in_flight_json,
        expected_version=0,
        updated_at_epoch_ms=1_000_000,
    )
    lease_req = DiscordPostRequest(
        correlation_key="lease_corr",
        channel_id=_CHAN_ALLOW,
        content="Recovered after stale lease expiry",
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"id": _MSG_POSTED}))
    ) as ok_client:
        with pytest.raises(CasConflictError):
            await post_discord_message_idempotent(
                cfg,
                lease_req,
                state_store=store,
                secret_provider=_make_secrets(),
                http_client=ok_client,
                now_epoch_ms=1_050_000,
            )
        recovered = await post_discord_message_idempotent(
            cfg,
            lease_req,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=ok_client,
            now_epoch_ms=1_200_001,
        )
        assert recovered.remote_message_id == _MSG_POSTED
        assert recovered.deduplicated is False


async def _verify_discord_inf_and_nan_rate_limit_waits(
    cfg: DiscordConnectorConfig,
    store: LocalSqliteStateStore,
) -> None:
    waits: list[int] = []
    step = {"idx": 0}
    cases: tuple[tuple[dict[str, str], bytes], ...] = (
        ({"Retry-After": "inf"}, b"{}"),
        ({"Retry-After": "Infinity"}, b"{}"),
        ({"Retry-After": "1e999"}, b"{}"),
        ({}, b'{"retry_after": 1e999}'),
        ({"Retry-After": "NaN"}, b'{"retry_after": -3.0}'),
        ({"Retry-After": "-inf"}, b""),
    )

    async def _record_wait(ms: int) -> None:
        waits.append(ms)

    def _rate_handler(_req: httpx.Request) -> httpx.Response:
        step["idx"] += 1
        if step["idx"] % 2 == 1:
            hdrs, body = cases[(step["idx"] - 1) // 2]
            return httpx.Response(429, headers=hdrs, content=body)
        return httpx.Response(200, json=[])

    one_chan_cfg = cfg.model_copy(update={"allowlisted_channel_ids": (_CHAN_ALLOW,)})
    async with httpx.AsyncClient(transport=httpx.MockTransport(_rate_handler)) as client:
        conn = DiscordConnector(
            one_chan_cfg,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=client,
            sleep_ms_fn=_record_wait,
        )
        for _ in cases:
            assert await conn.ingest_batch(limit=5) == ()
    assert waits == [
        MAX_RATE_LIMIT_WAIT_MS,
        MAX_RATE_LIMIT_WAIT_MS,
        MAX_RATE_LIMIT_WAIT_MS,
        MAX_RATE_LIMIT_WAIT_MS,
        0,
        0,
    ]


@pytest.mark.asyncio
async def test_discord_inf_retry_after_clamp_and_ambiguous_post_fail_closed(
    tmp_path: Path,
) -> None:
    """Clamp +inf Retry-After to 60_000ms and block duplicate POST after ambiguous outcomes."""
    store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "discord_inv013.db"))
    cfg = _make_discord_config()
    await _verify_discord_inf_and_nan_rate_limit_waits(cfg, store)

    post_attempts = {"pre": 0, "timeout": 0, "cas": 0}

    def _post_handler(req: httpx.Request) -> httpx.Response:
        raw_body = req.content.decode("utf-8")
        if "pre_tx" in raw_body:
            post_attempts["pre"] += 1
            return httpx.Response(200, json={"id": _MSG_POSTED})
        if "timeout_tx" in raw_body:
            post_attempts["timeout"] += 1
            raise httpx.ReadTimeout("Simulated mid-POST timeout")
        post_attempts["cas"] += 1
        existing = store.get_state("discord_v10_post_watermarks", "cas_seal_fail")
        assert existing is not None
        store.put_state_cas(
            "discord_v10_post_watermarks",
            "cas_seal_fail",
            existing.payload_bytes,
            expected_version=existing.version,
            updated_at_epoch_ms=1_000_001,
        )
        return httpx.Response(200, json={"id": _MSG_POSTED})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_post_handler)) as client:
        pre_req = DiscordPostRequest(
            correlation_key="pre_tx_fail",
            channel_id=_CHAN_ALLOW,
            content="pre_tx recoverable setup failure",
        )
        with pytest.raises(Exception, match="DISCORD_BOT_TOKEN"):
            await post_discord_message_idempotent(
                cfg,
                pre_req,
                state_store=store,
                secret_provider=EnvVarSecretProvider(environ={}),
                http_client=client,
                now_epoch_ms=1_000_000,
            )
        assert post_attempts["pre"] == 0
        pre_ok = await post_discord_message_idempotent(
            cfg,
            pre_req,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=client,
            now_epoch_ms=1_000_100,
        )
        assert pre_ok.remote_message_id == _MSG_POSTED
        assert post_attempts["pre"] == 1

        timeout_req = DiscordPostRequest(
            correlation_key="timeout_ambiguous",
            channel_id=_CHAN_ALLOW,
            content="timeout_tx uncertain commit",
        )
        with pytest.raises(httpx.ReadTimeout):
            await post_discord_message_idempotent(
                cfg,
                timeout_req,
                state_store=store,
                secret_provider=_make_secrets(),
                http_client=client,
                now_epoch_ms=1_000_000,
            )
        assert post_attempts["timeout"] == 1
        with pytest.raises(CasConflictError, match="ambiguous"):
            await post_discord_message_idempotent(
                cfg,
                timeout_req,
                state_store=store,
                secret_provider=_make_secrets(),
                http_client=client,
                now_epoch_ms=1_900_000,
            )
        assert post_attempts["timeout"] == 1

        cas_req = DiscordPostRequest(
            correlation_key="cas_seal_fail",
            channel_id=_CHAN_ALLOW,
            content="cas_tx post-200 CAS conflict",
        )
        with pytest.raises(CasConflictError):
            await post_discord_message_idempotent(
                cfg,
                cas_req,
                state_store=store,
                secret_provider=_make_secrets(),
                http_client=client,
                now_epoch_ms=1_000_000,
            )
        assert post_attempts["cas"] == 1
        with pytest.raises(CasConflictError, match="ambiguous"):
            await post_discord_message_idempotent(
                cfg,
                cas_req,
                state_store=store,
                secret_provider=_make_secrets(),
                http_client=client,
                now_epoch_ms=1_900_000,
            )
        assert post_attempts["cas"] == 1


@pytest.mark.asyncio
async def test_discord_malformed_wire_defensive_branches(tmp_path: Path) -> None:
    """Verify non-list GET responses, non-numeric Retry-After headers, and missing POST id."""
    store = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "discord_def.db"))
    cfg = _make_discord_config()
    calls = {"n": 0}

    def _weird_handler(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if req.method == "GET" and calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "not-a-float"}, json={})
        if req.method == "GET":
            return httpx.Response(
                200,
                headers={"X-RateLimit-Remaining": "0", "Retry-After": "-1"},
                json={"unexpected": "dict"},
            )
        return httpx.Response(200, json={"id": None})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_weird_handler)) as client:
        conn = DiscordConnector(
            cfg,
            state_store=store,
            secret_provider=_make_secrets(),
            http_client=client,
        )
        assert await conn.ingest_batch(limit=5) == ()
        bad_post = DiscordPostRequest(
            correlation_key="missing_id_corr",
            channel_id=_CHAN_ALLOW,
            content="Missing id check",
        )
        with pytest.raises(ValueError, match="omitted valid string"):
            await post_discord_message_idempotent(
                cfg,
                bad_post,
                state_store=store,
                secret_provider=_make_secrets(),
                http_client=client,
            )


@given(
    ids=st.lists(
        st.integers(min_value=10**14, max_value=MAX_DISCORD_SNOWFLAKE_UINT64),
        min_size=1,
        max_size=12,
    )
)
def test_discord_snowflake_watermark_advances_monotonically_property(
    ids: list[int],
) -> None:
    """Property: Snowflake watermark converges to the maximum 64-bit Snowflake across orders."""
    with tempfile.TemporaryDirectory() as tmp:
        store = LocalSqliteStateStore(ContainedPath.from_parts(Path(tmp), "prop.db"))
        current = ""
        for idx, raw_val in enumerate(ids):
            current, _ = advance_channel_snowflake_watermark(
                store,
                _CHAN_ALLOW,
                str(raw_val),
                now_epoch_ms=idx + 1,
            )
        assert current == str(max(ids))
