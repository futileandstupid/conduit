"""Unit and Hypothesis property tests for ``conduit.firefox`` snapshot & mozlz4 connector."""

import contextlib
import inspect
import json
import sqlite3
from pathlib import Path

import pytest
from augur.domain import ConnectorPort, MutationPosture
from hypothesis import given
from hypothesis import strategies as st
from jezz.guards import BudgetExceededError, ContainedPath

from conduit.domain import FirefoxConnectorConfig
from conduit.firefox import FirefoxConnector, decompress_mozlz4_bytes, resolve_firefox_profile_dir

_MOZLZ4_MAGIC = b"mozLz40\x00"


def _encode_lz4_len_bytes(extra_len: int) -> bytes:
    full_chunks, remainder = divmod(extra_len, 255)
    return (b"\xff" * full_chunks) + bytes([remainder])


def _encode_mozlz4_literal_only(raw: bytes) -> bytes:
    header = _MOZLZ4_MAGIC + len(raw).to_bytes(4, "little")
    if not raw:
        return header
    lit_len = len(raw)
    if lit_len < 15:
        return header + bytes([lit_len << 4]) + raw
    return header + bytes([15 << 4]) + _encode_lz4_len_bytes(lit_len - 15) + raw


def _encode_mozlz4_match_block(
    literal: bytes,
    offset: int,
    match_len: int,
    declared_size: int | None = None,
) -> bytes:
    """Build a single-sequence LZ4 block with literal bytes followed by an offset/match copy."""
    total_size = declared_size if declared_size is not None else (len(literal) + match_len)
    header = _MOZLZ4_MAGIC + total_size.to_bytes(4, "little")
    lit_len = len(literal)
    lit_nib = min(15, lit_len)
    lit_tail = _encode_lz4_len_bytes(lit_len - 15) if lit_len >= 15 else b""
    extra_match = match_len - 4
    match_nib = min(15, extra_match)
    match_tail = _encode_lz4_len_bytes(extra_match - 15) if extra_match >= 15 else b""
    token = (lit_nib << 4) | match_nib
    return header + bytes([token]) + lit_tail + literal + offset.to_bytes(2, "little") + match_tail


def _seed_places_sqlite(db_path: Path) -> None:
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE moz_places (
                id INTEGER PRIMARY KEY,
                url TEXT,
                title TEXT,
                guid TEXT,
                visit_count INTEGER DEFAULT 0,
                last_visit_date INTEGER
            );
            CREATE TABLE moz_bookmarks (
                id INTEGER PRIMARY KEY,
                type INTEGER,
                fk INTEGER,
                title TEXT,
                guid TEXT,
                dateAdded INTEGER,
                lastModified INTEGER
            );
            CREATE TABLE moz_historyvisits (
                id INTEGER PRIMARY KEY,
                place_id INTEGER,
                visit_date INTEGER
            );
            """
        )
        conn.execute(
            "INSERT INTO moz_places (id, url, title, guid, visit_count, last_visit_date) "
            "VALUES (1, ?, ?, 'place_guid_01', 3, 1765800000000000)",
            (
                "https://reader:pw@docs.example.org/spec?access_token=tok_secret&topic=lz4#sec1",
                "LZ4 Spec",
            ),
        )
        conn.execute(
            "INSERT INTO moz_places (id, url, title, guid, visit_count, last_visit_date) "
            "VALUES (2, ?, ?, 'place_guid_02', 5, 1765800100000000)",
            (
                "https://research.example.org/papers?api_key=k_999&year=2026#abstract",
                "Papers 2026",
            ),
        )
        conn.execute(
            "INSERT INTO moz_places (id, url, title, guid, visit_count, last_visit_date) "
            "VALUES (3, 'place:sort=8&maxResults=10', 'Smart Bookmark', 'place_guid_03', 0, NULL)"
        )
        conn.execute(
            "INSERT INTO moz_bookmarks (id, type, fk, title, guid, dateAdded, lastModified) "
            "VALUES (10, 1, 1, 'Bookmarked LZ4 Spec', 'bm_guid_01', "
            "1765799000000000, 1765800000000000)"
        )
        conn.execute(
            "INSERT INTO moz_historyvisits (id, place_id, visit_date) "
            "VALUES (20, 2, 1765800100000000)"
        )
        conn.commit()


def _build_synthetic_firefox_profile(tmp_path: Path) -> tuple[ContainedPath, Path]:
    profiles_root = ContainedPath.from_parts(tmp_path, "ff_root")
    profile_dir = ContainedPath.from_parts(profiles_root.resolved_path, "Profiles/abcd.default")
    backups_dir = ContainedPath.from_parts(profile_dir.resolved_path, "sessionstore-backups")
    backups_dir.resolved_path.mkdir(parents=True, exist_ok=True)
    profiles_ini = ContainedPath.from_parts(profiles_root.resolved_path, "profiles.ini")
    profiles_ini.resolved_path.write_text(
        "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abcd.default\nDefault=1\n",
        encoding="utf-8",
    )
    db_file = ContainedPath.from_parts(profile_dir.resolved_path, "places.sqlite").resolved_path
    _seed_places_sqlite(db_file)
    session_obj = {
        "windows": [
            {
                "tabs": [
                    {
                        "lastAccessed": 1765800200000,
                        "entries": [
                            {
                                "url": "https://user:pass@tab.example.com/view?jwt=eyJ123&tab=open#f",
                                "title": "",
                            }
                        ],
                    },
                    {
                        "index": 1,
                        "entries": [{"url": "about:newtab", "title": "New Tab"}],
                    },
                ]
            }
        ]
    }
    recovery_cp = ContainedPath.from_parts(backups_dir.resolved_path, "recovery.jsonlz4")
    recovery_cp.resolved_path.write_bytes(
        _encode_mozlz4_literal_only(json.dumps(session_obj).encode("utf-8"))
    )
    return profiles_root, db_file


@pytest.mark.asyncio
async def test_firefox_readonly_snapshot_and_mozlz4_session_ingest(tmp_path: Path) -> None:
    """Ingest sanitized bookmarks, visits, and mozlz4 tabs via read-only snapshot (INV-004/005)."""
    profiles_root, db_file = _build_synthetic_firefox_profile(tmp_path)
    db_bytes_before = db_file.read_bytes()

    connector = FirefoxConnector(
        FirefoxConnectorConfig(profile_root=profiles_root, profile_name="default-release")
    )
    assert isinstance(connector, ConnectorPort)
    assert connector.connector_id == "firefox"

    specs = connector.capability_specs()
    assert len(specs) == 2
    assert all(s.posture == MutationPosture.READ_ONLY and s.posture_rank == 0 for s in specs)

    with contextlib.closing(sqlite3.connect(db_file)) as live_conn:
        live_conn.execute("SELECT COUNT(*) FROM moz_places").fetchone()
        envelopes = await connector.ingest_batch(limit=20)

    assert db_file.read_bytes() == db_bytes_before
    assert len(envelopes) == 3
    serialized = "\n".join(env.model_dump_json() for env in envelopes)
    for secret_tok in ("tok_secret", "k_999", "eyJ123", "reader"):
        assert secret_tok not in serialized
    assert "https://docs.example.org/spec?topic=lz4" in serialized
    assert "https://research.example.org/papers?year=2026" in serialized
    assert "https://tab.example.com/view?tab=open" in serialized

    bound_by_name = {b.spec.name: b.handler for b in connector.bind_capabilities()}
    places_coro = bound_by_name["firefox_search_places"](query="2026", limit=10)
    assert inspect.isawaitable(places_coro)
    places_res = await places_coro
    assert isinstance(places_res, dict)
    tabs_coro = bound_by_name["firefox_list_open_tabs"](limit=10)
    assert inspect.isawaitable(tabs_coro)
    tabs_res = await tabs_coro
    assert "eyJ123" not in json.dumps(tabs_res)


@pytest.mark.asyncio
async def test_firefox_rejects_external_is_relative_zero_and_traversal(tmp_path: Path) -> None:
    """Reject IsRelative=0 external profile paths and '../' escapes in profiles.ini."""
    root_cp = ContainedPath.from_parts(tmp_path, "ff_bad")
    root_cp.resolved_path.mkdir(parents=True, exist_ok=True)
    ini_cp = ContainedPath.from_parts(root_cp.resolved_path, "profiles.ini")
    ini_cp.resolved_path.write_text(
        "[Profile0]\nName=external\nIsRelative=0\nPath=/tmp/outside\nDefault=1\n",
        encoding="utf-8",
    )
    connector = FirefoxConnector(FirefoxConnectorConfig(profile_root=root_cp))
    with pytest.raises(ValueError, match="IsRelative=0"):
        await connector.ingest_batch(limit=5)

    ini_cp.resolved_path.write_text(
        "[Profile0]\nName=escape\nIsRelative=1\nPath=../../outside\nDefault=1\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="escapes root"):
        await connector.ingest_batch(limit=5)


@pytest.mark.asyncio
async def test_firefox_prtime_huge_int_and_install_default_containment(
    tmp_path: Path,
) -> None:
    """Bound arbitrary-precision PRTime ints before float division & gate [Install*] Default."""
    root_cp = ContainedPath.from_parts(tmp_path, "ff_bounds")
    p1_cp = ContainedPath.from_parts(root_cp.resolved_path, "Profiles/p1")
    backups_cp = ContainedPath.from_parts(p1_cp.resolved_path, "sessionstore-backups")
    backups_cp.resolved_path.mkdir(parents=True, exist_ok=True)
    ini_cp = ContainedPath.from_parts(root_cp.resolved_path, "profiles.ini")

    for unsafe_default in (
        "/" + "outside_root",
        "\\" + "outside_share",
        "D" + ":" + "\\outside_drive",
        "Profiles/../../outside",
    ):
        ini_cp.resolved_path.write_text(
            f"[Install123]\nDefault={unsafe_default}\n\n"
            "[Profile0]\nName=p1\nIsRelative=1\nPath=Profiles/p1\nDefault=1\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError):
            resolve_firefox_profile_dir(FirefoxConnectorConfig(profile_root=root_cp))

    ini_cp.resolved_path.write_text(
        "[Install123]\nDefault=Profiles/unlisted_ghost\n\n"
        "[Profile0]\nName=p1\nIsRelative=1\nPath=Profiles/p1\nDefault=1\n",
        encoding="utf-8",
    )
    resolved_cp = resolve_firefox_profile_dir(FirefoxConnectorConfig(profile_root=root_cp))
    assert resolved_cp.resolved_path == p1_cp.resolved_path

    huge_session = {
        "windows": [
            {
                "tabs": [
                    {
                        "lastAccessed": 10**400,
                        "entries": [{"url": "https://example.org/huge-int", "title": "Huge Int"}],
                    },
                    {
                        "lastAccessed": 4_102_444_800_001,
                        "entries": [
                            {"url": "https://example.org/post-2100", "title": "Post 2100"}
                        ],
                    },
                ]
            }
        ]
    }
    rec_cp = ContainedPath.from_parts(backups_cp.resolved_path, "recovery.jsonlz4")
    rec_cp.resolved_path.write_bytes(
        _encode_mozlz4_literal_only(json.dumps(huge_session).encode("utf-8"))
    )
    cfg = FirefoxConnectorConfig(
        profile_root=root_cp,
        default_ingest_timestamp="2026-12-15T00:00:00.000Z",
    )
    envelopes = await FirefoxConnector(cfg).ingest_batch(limit=10)
    assert len(envelopes) == 2
    dumped = "\n".join(env.model_dump_json() for env in envelopes)
    assert "https://example.org/huge-int" in dumped
    assert "https://example.org/post-2100" in dumped


@pytest.mark.asyncio
async def test_firefox_profile_resolution_modes_and_minimal_places_fallback(
    tmp_path: Path,
) -> None:
    """Cover Install default, profile_subpath, missing files, and moz_places-only history."""
    root_cp = ContainedPath.from_parts(tmp_path, "ff_modes")
    sub_cp = ContainedPath.from_parts(root_cp.resolved_path, "Profiles/p1")
    sub_cp.resolved_path.mkdir(parents=True, exist_ok=True)

    direct = resolve_firefox_profile_dir(
        FirefoxConnectorConfig(profile_root=root_cp, profile_subpath="Profiles/p1")
    )
    assert direct.resolved_path == sub_cp.resolved_path

    named_no_ini = resolve_firefox_profile_dir(
        FirefoxConnectorConfig(profile_root=root_cp, profile_name="Profiles/p1")
    )
    assert named_no_ini.resolved_path == sub_cp.resolved_path

    ini_cp = ContainedPath.from_parts(root_cp.resolved_path, "profiles.ini")
    ini_cp.resolved_path.write_text(
        "[Install123]\nDefault=Profiles/p1\n\n[Profile0]\nName=p1\nIsRelative=1\nPath=Profiles/p1\n",
        encoding="utf-8",
    )
    assert (
        resolve_firefox_profile_dir(FirefoxConnectorConfig(profile_root=root_cp)).resolved_path
        == sub_cp.resolved_path
    )
    with pytest.raises(FileNotFoundError):
        resolve_firefox_profile_dir(
            FirefoxConnectorConfig(profile_root=root_cp, profile_name="nonexistent")
        )

    # Empty profile directory (no places.sqlite and no recovery.jsonlz4) returns ()
    empty_conn = FirefoxConnector(FirefoxConnectorConfig(profile_root=sub_cp))
    assert await empty_conn.ingest_batch(limit=5) == ()

    # Minimal places.sqlite without moz_historyvisits table falls back to moz_places
    min_db = ContainedPath.from_parts(sub_cp.resolved_path, "places.sqlite").resolved_path
    with contextlib.closing(sqlite3.connect(min_db)) as conn:
        conn.execute(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, "
            "guid TEXT, visit_count INTEGER, last_visit_date INTEGER)"
        )
        conn.execute(
            "INSERT INTO moz_places VALUES (1, 'https://example.org/p?sid=9&k=1', 'Ex', 'g1', 2, 0)"
        )
        conn.commit()
    envs = await empty_conn.ingest_batch(limit=1)
    assert len(envs) == 1
    assert "sid=" not in envs[0].model_dump_json()


@given(payload=st.binary(min_size=0, max_size=2048))
def test_mozlz4_decompress_literal_roundtrip_property(payload: bytes) -> None:
    """Property: arbitrary literal blocks roundtrip cleanly through decompress_mozlz4_bytes."""
    framed = _encode_mozlz4_literal_only(payload)
    assert decompress_mozlz4_bytes(framed, max_decompressed_bytes=4096) == payload


def test_mozlz4_decompress_matches_and_malformed_frames() -> None:
    """Decode non-overlapping/periodic matches and reject malformed or bomb mozlz4 frames."""
    valid_rle = _encode_mozlz4_match_block(b"A", offset=1, match_len=299)
    assert decompress_mozlz4_bytes(valid_rle, max_decompressed_bytes=1024) == (b"A" * 300)

    # Periodic overlapping match with remainder (offset=3, match_len=8 -> 'XYZ' + 'XYZXYZXY')
    periodic = _encode_mozlz4_match_block(b"XYZ", offset=3, match_len=8)
    assert decompress_mozlz4_bytes(periodic, max_decompressed_bytes=1024) == b"XYZXYZXYZXY"

    # Non-overlapping match (match_len <= offset: offset=6, match_len=4)
    non_overlap = _encode_mozlz4_match_block(b"ABCDEF", offset=6, match_len=4)
    assert decompress_mozlz4_bytes(non_overlap, max_decompressed_bytes=1024) == b"ABCDEFABCD"

    header_bomb = _MOZLZ4_MAGIC + (5000).to_bytes(4, "little") + b"\x10A"
    with pytest.raises(BudgetExceededError):
        decompress_mozlz4_bytes(header_bomb, max_decompressed_bytes=1024)

    stream_bomb = _encode_mozlz4_match_block(b"A", offset=1, match_len=2047)
    with pytest.raises(BudgetExceededError):
        decompress_mozlz4_bytes(stream_bomb, max_decompressed_bytes=1024)

    overrun_header = _encode_mozlz4_match_block(b"A", offset=1, match_len=20, declared_size=10)
    with pytest.raises(BudgetExceededError):
        decompress_mozlz4_bytes(overrun_header, max_decompressed_bytes=1024)

    for bad_frame in (
        b"notMozLz\x00\x00\x00\x00",
        _MOZLZ4_MAGIC + (0).to_bytes(4, "little") + b"\x00",
        _MOZLZ4_MAGIC + (20).to_bytes(4, "little") + b"\xf0",
        _MOZLZ4_MAGIC + (10).to_bytes(4, "little") + b"\x50AB",
        _MOZLZ4_MAGIC + (10).to_bytes(4, "little") + b"\x10A\x01",
        _MOZLZ4_MAGIC + (5).to_bytes(4, "little") + b"\x10A\x00\x00",
        _MOZLZ4_MAGIC + (10).to_bytes(4, "little") + b"\x10A",
    ):
        with pytest.raises(ValueError):
            decompress_mozlz4_bytes(bad_frame, max_decompressed_bytes=1024)
