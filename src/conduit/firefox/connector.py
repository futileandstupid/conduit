"""Read-only Firefox profile snapshot and ``mozLz40`` sessionstore Dual-Plane connector."""

import configparser
import contextlib
import re
import sqlite3
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, ClassVar, Final, Literal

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
from jezz.guards import (
    BoundedText,
    BudgetExceededError,
    ContainedPath,
    IdentifierStr,
    LoopBudget,
    ShortText,
    jezz_callable,
    read_bounded_text,
)
from pydantic import Field, TypeAdapter

from conduit.domain import (
    FirefoxConnectorConfig,
    SanitizedUrlStr,
    sanitize_captured_url,
)
from conduit.firefox.mozlz4 import decompress_mozlz4_bytes

type _JsonScalar = str | int | float | bool | None
type FirefoxJsonValue = _JsonScalar | list[FirefoxJsonValue] | dict[str, FirefoxJsonValue]
type FirefoxJsonMap = dict[str, FirefoxJsonValue]
type BoundedFirefoxQueryLimit = Annotated[int, Field(ge=1, le=200)]
type FirefoxArtifactKind = Literal["bookmark", "history_visit", "open_tab"]

_JSON_MAP_ADAPTER: Final[TypeAdapter[FirefoxJsonMap]] = TypeAdapter(FirefoxJsonMap)
_MAX_PLACES_DB_BYTES: Final[int] = 268_435_456
_MAX_PRTIME_US: Final[int] = 4_102_444_800_000_000
_COPY_CHUNK_BYTES: Final[int] = 65_536
_DRIVE_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")
_PLACES_FILES: Final[tuple[str, ...]] = ("places.sqlite", "places.sqlite-wal", "places.sqlite-shm")
_SESSION_RELPATHS: Final[tuple[str, ...]] = (
    "sessionstore-backups/recovery.jsonlz4",
    "sessionstore.jsonlz4",
    "recovery.jsonlz4",
)


class FirefoxContextRecord(CoreRecord):
    """Canonical Alloy CoreRecord for sanitized Firefox bookmarks, visits, and open tabs."""

    __event_source__: ClassVar[str] = "firefox_profile"
    __event_discriminator__: ClassVar[str] = "browser_artifact"
    __schema_version__: ClassVar[str] = "1-0-0"

    artifact_kind: FirefoxArtifactKind
    item_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(correlation_namespace="firefox_item"),
    ]
    sanitized_url: SanitizedUrlStr
    title: ShortText
    window_group: IdentifierStr = "default"


_FIREFOX_CONTRACT: Final = compile_dataset_contract(FirefoxContextRecord)


@dataclass(frozen=True)
class _RawFirefoxItem:
    artifact_kind: FirefoxArtifactKind
    item_id: str
    sanitized_url: str
    title: str
    event_at: str
    window_group: str = "default"


def _prtime_us_to_iso(raw_us: object, fallback_iso: str) -> str:
    if not isinstance(raw_us, int) or isinstance(raw_us, bool) or raw_us <= 0:
        return fallback_iso
    if raw_us > _MAX_PRTIME_US:
        return fallback_iso
    epoch_sec = raw_us / 1_000_000.0
    dt = datetime.fromtimestamp(epoch_sec, tz=UTC)
    ms = dt.microsecond // 1000
    return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}Z"


def _try_sanitize_url(raw_url: object) -> str | None:
    if not isinstance(raw_url, str) or not raw_url.strip():
        return None
    try:
        return sanitize_captured_url(raw_url)
    except ValueError:
        return None


def _clean_title(raw_title: object, fallback_url: str) -> str:
    if isinstance(raw_title, str) and raw_title.strip():
        return raw_title.strip()[:1024]
    return fallback_url[:1024]


def _validate_relative_ini_subpath(raw_subpath: str, label: str) -> str:
    cleaned = raw_subpath.strip()
    segments = cleaned.replace("\\", "/").split("/")
    if (
        not cleaned
        or cleaned.startswith(("/", "\\"))
        or _DRIVE_PREFIX_RE.match(cleaned) is not None
        or ".." in segments
    ):
        msg = (
            f"Firefox profiles.ini {label} '{cleaned}' escapes root or specifies "
            "a non-relative path (INV-004, INV-012, JBC-SEC-006)."
        )
        raise ValueError(msg)
    return "/".join(seg for seg in segments if seg and seg != ".")


def _extract_ini_profiles(
    parser: configparser.RawConfigParser,
    root: Path,
) -> tuple[list[tuple[str, str, ContainedPath, bool]], list[str]]:
    entries: list[tuple[str, str, ContainedPath, bool]] = []
    install_defaults: list[str] = []
    for sec in parser.sections():
        if sec.startswith("Install"):
            cand_def = parser.get(sec, "Default", fallback="").strip()
            if cand_def:
                install_defaults.append(_validate_relative_ini_subpath(cand_def, f"[{sec}]"))
            continue
        if not sec.startswith("Profile"):
            continue
        is_rel = parser.get(sec, "IsRelative", fallback="1").strip()
        if is_rel != "1":
            msg = (
                f"Firefox profiles.ini section '[{sec}]' sets IsRelative={is_rel}; "
                "IsRelative=0 external paths are prohibited (INV-004, JBC-SEC-006)."
            )
            raise ValueError(msg)
        rel_path = parser.get(sec, "Path", fallback="").strip()
        if not rel_path:
            continue
        norm_rel = _validate_relative_ini_subpath(rel_path, f"[{sec}]")
        cp = ContainedPath.from_parts(root, norm_rel)
        name = parser.get(sec, "Name", fallback=sec).strip() or sec
        is_def = parser.get(sec, "Default", fallback="0").strip() == "1"
        entries.append((sec, name, cp, is_def))
    return entries, install_defaults


def _match_profile_entry(
    entries: list[tuple[str, str, ContainedPath, bool]],
    needle: str,
) -> ContainedPath | None:
    for sec, name, cp, _ in entries:
        if needle in {sec, name, cp.relative_posix}:
            return cp
    return None


def _select_ini_profile(
    entries: list[tuple[str, str, ContainedPath, bool]],
    install_defaults: list[str],
    wanted_name: str | None,
) -> ContainedPath:
    if not entries:
        msg = "Firefox profiles.ini defines zero valid IsRelative=1 profile sections."
        raise ValueError(msg)
    if wanted_name is not None:
        matched_wanted = _match_profile_entry(entries, wanted_name)
        if matched_wanted is not None:
            return matched_wanted
        msg = f"Firefox profile '{wanted_name}' not found in profiles.ini."
        raise FileNotFoundError(msg)
    for cand_default in install_defaults:
        matched_install = _match_profile_entry(entries, cand_default)
        if matched_install is not None:
            return matched_install
    for _, _, cp, is_def in entries:
        if is_def:
            return cp
    return entries[0][2]


@jezz_callable
def resolve_firefox_profile_dir(config: FirefoxConnectorConfig) -> ContainedPath:
    """Resolve a Firefox profile directory strictly inside ``config.profile_root`` (INV-004/012)."""
    root = config.profile_root.resolved_path
    if config.profile_subpath is not None:
        return ContainedPath.from_parts(root, config.profile_subpath)
    ini_cp = ContainedPath.from_parts(root, "profiles.ini")
    if ini_cp.resolved_path.is_file():
        parser = configparser.RawConfigParser()
        parser.read_string(read_bounded_text(ini_cp, max_bytes=262_144))
        entries, install_defaults = _extract_ini_profiles(parser, root)
        return _select_ini_profile(entries, install_defaults, config.profile_name)
    if config.profile_name is not None:
        return ContainedPath.from_parts(root, config.profile_name)
    return config.profile_root


def _copy_bounded_file(src: ContainedPath, dst: ContainedPath, max_bytes: int) -> None:
    total = 0
    max_chunks = (max_bytes // _COPY_CHUNK_BYTES) + 4
    budget = LoopBudget(max_steps=max_chunks)
    with src.resolved_path.open("rb") as r_fh, dst.resolved_path.open("wb") as w_fh:
        while True:
            budget.tick()
            chunk = r_fh.read(_COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                msg = f"Firefox DB file '{src.relative_posix}' exceeds {max_bytes} byte ceiling."
                raise BudgetExceededError(msg)
            w_fh.write(chunk)


def _snapshot_places_files(profile_dir: Path, tmp_anchor: Path) -> ContainedPath | None:
    db_src = ContainedPath.from_parts(profile_dir, "places.sqlite")
    if not db_src.resolved_path.is_file():
        return None
    for fname in _PLACES_FILES:
        cand_src = ContainedPath.from_parts(profile_dir, fname)
        if cand_src.resolved_path.is_file():
            dst_cp = ContainedPath.from_parts(tmp_anchor, fname)
            _copy_bounded_file(cand_src, dst_cp, _MAX_PLACES_DB_BYTES)
    return ContainedPath.from_parts(tmp_anchor, "places.sqlite")


def _query_bookmarks(
    conn: sqlite3.Connection,
    tables: set[str],
    default_ts: str,
    limit: int,
) -> list[_RawFirefoxItem]:
    if not {"moz_bookmarks", "moz_places"} <= tables:
        return []
    rows = conn.execute(
        "SELECT COALESCE(b.guid, CAST(b.id AS TEXT)), COALESCE(b.title, p.title, ''), "
        "p.url, COALESCE(b.lastModified, b.dateAdded, 0) "
        "FROM moz_bookmarks AS b JOIN moz_places AS p ON b.fk = p.id "
        "WHERE b.type = 1 AND p.url IS NOT NULL "
        "ORDER BY COALESCE(b.lastModified, b.dateAdded, 0) DESC, b.id DESC LIMIT ?",
        (limit,),
    ).fetchmany(limit)
    out: list[_RawFirefoxItem] = []
    for raw_guid, raw_title, raw_url, raw_ts in rows:
        clean_url = _try_sanitize_url(raw_url)
        if clean_url is None:
            continue
        item_id = f"bm_{raw_guid}" if isinstance(raw_guid, str) and raw_guid else "bm_item"
        out.append(
            _RawFirefoxItem(
                artifact_kind="bookmark",
                item_id=item_id[:256],
                sanitized_url=clean_url,
                title=_clean_title(raw_title, clean_url),
                event_at=_prtime_us_to_iso(raw_ts, default_ts),
            )
        )
    return out


def _query_history_visits(
    conn: sqlite3.Connection,
    tables: set[str],
    default_ts: str,
    limit: int,
) -> list[_RawFirefoxItem]:
    if "moz_places" not in tables:
        return []
    if "moz_historyvisits" in tables:
        sql = (
            "SELECT COALESCE(p.guid, CAST(p.id AS TEXT)), COALESCE(p.title, ''), "
            "p.url, v.visit_date, v.id "
            "FROM moz_historyvisits AS v JOIN moz_places AS p ON v.place_id = p.id "
            "WHERE p.url IS NOT NULL ORDER BY v.visit_date DESC, v.id DESC LIMIT ?"
        )
    else:
        sql = (
            "SELECT COALESCE(p.guid, CAST(p.id AS TEXT)), COALESCE(p.title, ''), "
            "p.url, COALESCE(p.last_visit_date, 0), p.id "
            "FROM moz_places AS p WHERE p.url IS NOT NULL AND p.visit_count > 0 "
            "ORDER BY COALESCE(p.last_visit_date, 0) DESC, p.id DESC LIMIT ?"
        )
    rows = conn.execute(sql, (limit,)).fetchmany(limit)
    out: list[_RawFirefoxItem] = []
    for raw_guid, raw_title, raw_url, raw_ts, visit_id in rows:
        clean_url = _try_sanitize_url(raw_url)
        if clean_url is None:
            continue
        guid_part = raw_guid if isinstance(raw_guid, str) and raw_guid else "place"
        out.append(
            _RawFirefoxItem(
                artifact_kind="history_visit",
                item_id=f"visit_{guid_part}_{visit_id}"[:256],
                sanitized_url=clean_url,
                title=_clean_title(raw_title, clean_url),
                event_at=_prtime_us_to_iso(raw_ts, default_ts),
            )
        )
    return out


def _collect_places_items(
    profile_cp: ContainedPath,
    config: FirefoxConnectorConfig,
    limit: int,
) -> list[_RawFirefoxItem]:
    if not (config.include_bookmarks or config.include_history):
        return []
    with tempfile.TemporaryDirectory(prefix="conduit_ff_ro_") as tmp_dir:
        snap_cp = _snapshot_places_files(profile_cp.resolved_path, Path(tmp_dir).resolve())
        if snap_cp is None:
            return []
        ro_uri = f"{snap_cp.resolved_path.as_uri()}?mode=ro"
        with contextlib.closing(sqlite3.connect(ro_uri, uri=True, timeout=5.0)) as conn:
            table_rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' LIMIT 256"
            ).fetchmany(256)
            tables = {str(r[0]) for r in table_rows if isinstance(r[0], str)}
            items: list[_RawFirefoxItem] = []
            if config.include_bookmarks:
                items.extend(_query_bookmarks(conn, tables, config.default_ingest_timestamp, limit))
            if config.include_history:
                items.extend(
                    _query_history_visits(conn, tables, config.default_ingest_timestamp, limit)
                )
            return items


def _read_bounded_session_bytes(target: ContainedPath, max_bytes: int) -> bytes:
    with target.resolved_path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        msg = f"Sessionstore file '{target.relative_posix}' exceeds {max_bytes} byte ceiling."
        raise BudgetExceededError(msg)
    return raw


def _extract_active_tab_entry(tab_map: Mapping[str, FirefoxJsonValue]) -> FirefoxJsonMap | None:
    entries = tab_map.get("entries")
    if not isinstance(entries, list) or not entries:
        return None
    dict_entries = [e for e in entries if isinstance(e, dict)]
    if not dict_entries:
        return None
    raw_idx = tab_map.get("index")
    idx_1based = (
        raw_idx if isinstance(raw_idx, int) and not isinstance(raw_idx, bool) else len(dict_entries)
    )
    clamped_idx = max(0, min(len(dict_entries) - 1, idx_1based - 1))
    return dict_entries[clamped_idx]


def _tab_obj_to_item(
    tab_obj: object,
    win_idx: int,
    tab_idx: int,
    default_ts: str,
) -> _RawFirefoxItem | None:
    if not isinstance(tab_obj, dict):
        return None
    entry = _extract_active_tab_entry(tab_obj)
    if entry is None:
        return None
    clean_url = _try_sanitize_url(entry.get("url"))
    if clean_url is None:
        return None
    last_ms = tab_obj.get("lastAccessed")
    ts = (
        _prtime_us_to_iso(last_ms * 1000, default_ts)
        if isinstance(last_ms, int) and not isinstance(last_ms, bool)
        else default_ts
    )
    return _RawFirefoxItem(
        artifact_kind="open_tab",
        item_id=f"tab_w{win_idx}_t{tab_idx}",
        sanitized_url=clean_url,
        title=_clean_title(entry.get("title"), clean_url),
        event_at=ts,
        window_group=f"window_{win_idx}",
    )


def _extract_window_tabs(
    win_obj: object,
    win_idx: int,
    default_ts: str,
    remaining: int,
) -> list[_RawFirefoxItem]:
    if not isinstance(win_obj, dict):
        return []
    tabs = win_obj.get("tabs")
    if not isinstance(tabs, list):
        return []
    collected: list[_RawFirefoxItem] = []
    for tab_idx, tab_obj in enumerate(tabs[:512]):
        if len(collected) >= remaining:
            break
        item = _tab_obj_to_item(tab_obj, win_idx, tab_idx, default_ts)
        if item is not None:
            collected.append(item)
    return collected


def _extract_tabs_from_session_map(
    session_map: FirefoxJsonMap,
    default_ts: str,
    limit: int,
) -> list[_RawFirefoxItem]:
    windows = session_map.get("windows")
    if not isinstance(windows, list):
        return []
    out: list[_RawFirefoxItem] = []
    for win_idx, win_obj in enumerate(windows[:64]):
        remaining = limit - len(out)
        if remaining <= 0:
            break
        out.extend(_extract_window_tabs(win_obj, win_idx, default_ts, remaining))
    return out


def _collect_open_tab_items(
    profile_cp: ContainedPath,
    config: FirefoxConnectorConfig,
    limit: int,
) -> list[_RawFirefoxItem]:
    if not config.include_open_tabs:
        return []
    max_comp = config.max_session_decompressed_bytes + 65_536
    for rel in _SESSION_RELPATHS:
        cand = ContainedPath.from_parts(profile_cp.resolved_path, rel)
        if not cand.resolved_path.is_file():
            continue
        comp_bytes = _read_bounded_session_bytes(cand, max_comp)
        raw_json = decompress_mozlz4_bytes(
            comp_bytes,
            max_decompressed_bytes=config.max_session_decompressed_bytes,
        )
        session_map = _JSON_MAP_ADAPTER.validate_json(raw_json)
        return _extract_tabs_from_session_map(session_map, config.default_ingest_timestamp, limit)
    return []


def _item_to_envelope(item: _RawFirefoxItem, default_ts: str) -> ValidatedCoreEnvelope | None:
    wire = encode_jcs_arbitrary(
        {
            "artifact_kind": item.artifact_kind,
            "item_id": item.item_id,
            "sanitized_url": item.sanitized_url,
            "title": item.title,
            "window_group": item.window_group,
            "source_event_at": item.event_at,
        }
    )
    frame = frame_raw_wire(
        event_source=FirefoxContextRecord.__event_source__,
        event_discriminator=FirefoxContextRecord.__event_discriminator__,
        raw_payload=wire,
        ingested_at=default_ts,
    )
    disp = ingest_wire_with_model(
        frame,
        FirefoxContextRecord,
        default_ts,
        contract=_FIREFOX_CONTRACT,
    )
    return disp if isinstance(disp, ValidatedCoreEnvelope) else None


def _item_to_plane_b_dict(item: _RawFirefoxItem) -> FirefoxJsonValue:
    return {
        "artifact_kind": item.artifact_kind,
        "item_id": item.item_id,
        "sanitized_url": item.sanitized_url,
        "title": item.title,
        "window_group": item.window_group,
        "event_at": item.event_at,
    }


def _build_firefox_specs(connector_id: str) -> tuple[ConnectorCapabilitySpec, ...]:
    return (
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="firefox_search_places",
            description="Search sanitized Firefox bookmarks and history via read-only snapshot.",
            posture=MutationPosture.READ_ONLY,
            posture_rank=0,
        ),
        ConnectorCapabilitySpec(
            connector_id=connector_id,
            name="firefox_list_open_tabs",
            description="List sanitized Firefox open tabs from sessionstore recovery.jsonlz4.",
            posture=MutationPosture.READ_ONLY,
            posture_rank=0,
        ),
    )


class FirefoxConnector:
    """Dual-Plane read-only Firefox profile snapshot and mozlz4 sessionstore connector."""

    @jezz_callable
    def __init__(self, config: FirefoxConnectorConfig) -> None:
        self._config: FirefoxConnectorConfig = config

    @property
    def connector_id(self) -> IdentifierStr:
        """Stable connector namespace identifier."""
        return self._config.connector_id

    @jezz_callable
    def capability_specs(self) -> tuple[ConnectorCapabilitySpec, ...]:
        """Return strictly READ_ONLY (rank == 0) Plane B capability descriptors (INV-005)."""
        return _build_firefox_specs(self._config.connector_id)

    @jezz_callable
    def bind_capabilities(self) -> tuple[BoundConnectorCapability, ...]:
        """Bind strictly READ_ONLY Plane B search and open-tab listing callables."""
        cfg = self._config
        specs = {s.name: s for s in self.capability_specs()}

        async def firefox_search_places(
            query: BoundedText = "",
            limit: BoundedFirefoxQueryLimit = 25,
        ) -> FirefoxJsonMap:
            profile_cp = resolve_firefox_profile_dir(cfg)
            raw_items = _collect_places_items(profile_cp, cfg, limit * 4)
            needle = query.strip().lower()
            matched: list[FirefoxJsonValue] = [
                _item_to_plane_b_dict(it)
                for it in raw_items
                if not needle or needle in it.title.lower() or needle in it.sanitized_url.lower()
            ][:limit]
            return {"count": len(matched), "items": matched}

        async def firefox_list_open_tabs(
            limit: BoundedFirefoxQueryLimit = 50,
        ) -> FirefoxJsonMap:
            profile_cp = resolve_firefox_profile_dir(cfg)
            raw_tabs = _collect_open_tab_items(profile_cp, cfg, limit)
            tabs: list[FirefoxJsonValue] = [_item_to_plane_b_dict(it) for it in raw_tabs]
            return {"count": len(tabs), "tabs": tabs[:limit]}

        return (
            BoundConnectorCapability(
                spec=specs["firefox_search_places"],
                handler=firefox_search_places,
            ),
            BoundConnectorCapability(
                spec=specs["firefox_list_open_tabs"],
                handler=firefox_list_open_tabs,
            ),
        )

    @jezz_callable
    async def ingest_batch(
        self,
        *,
        limit: BoundedIngestBatchLimit = 50,
    ) -> tuple[ValidatedCoreEnvelope, ...]:
        """Normalize sanitized Firefox bookmarks, visits, and open tabs into Alloy envelopes."""
        profile_cp = resolve_firefox_profile_dir(self._config)
        places_items = _collect_places_items(profile_cp, self._config, limit)
        tab_items = _collect_open_tab_items(profile_cp, self._config, limit)
        envelopes: list[ValidatedCoreEnvelope] = []
        for item in (*places_items, *tab_items):
            if len(envelopes) >= limit:
                break
            env = _item_to_envelope(item, self._config.default_ingest_timestamp)
            if env is not None:
                envelopes.append(env)
        return tuple(envelopes)
