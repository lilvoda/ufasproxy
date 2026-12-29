"""Combo generator service with single global SQLite WAL DB and FIFO queue."""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime
import itertools
import json
import os
from pathlib import Path
import random
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from typing import Awaitable, Callable

_SEEN_LOCK = threading.RLock()
_SEEN_COUNT_TTL_S = 300.0
_SEEN_COUNT_LOCK = threading.Lock()
_SEEN_COUNT_CACHE: dict[str, tuple[int, float]] = {}
_NAMES_CACHE_LOCK = threading.Lock()
_NAMES_DB_CACHE: dict[
    tuple[str, int, int, tuple[str, ...] | None, str, bool],
    tuple[list[str], list[list[str]], list[int], list[list[str]], list[int]],
] = {}
_SUFFIX_CACHE: dict[tuple[int, int, int], tuple[tuple[str, ...], tuple[str, ...]]] = {}

NUMS_2D = tuple(f"{i:02d}" for i in range(100))
NUMS_1D = tuple(str(i) for i in range(10))
NUMS_3D = tuple(f"{i:03d}" for i in range(1000))
HOT_NUMS = (
    "18", "99", "88", "12", "10", "19", "21", "04", "93", "16",
    "23", "01", "94", "77", "69", "07", "13", "20", "22", "24",
)
HOT_3D = tuple(dict.fromkeys(
    [f"{i:03d}" for i in range(1, 200)]
    + [
        "202", "303", "404", "505", "606", "707", "808", "909",
        "111", "222", "333", "444", "555", "666", "777", "888", "999", "000",
        "123", "321", "515", "520", "420", "007",
        "100", "200", "300", "400", "500", "600", "700", "800", "900",
    ]
))
SPECIAL_NUMS = (
    "123", "1234", "0123", "321", "4321", "100", "777", "888", "999", "007", "6969",
    "515", "520", "420", "000", "111", "222", "333", "444", "555", "666",
    "1122", "2233", "1212", "1010", "2323", "0000", "1111", "2222", "1000", "2000", "12345",
)
BIRTHDAY_DDMM = tuple(
    f"{d:02d}{m:02d}"
    for m, dim in enumerate((31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31), 1)
    for d in range(1, dim + 1)
)
HOT_YEARS = tuple(str(y) for y in range(1995, 2027))
ALL_YEARS = tuple(str(y) for y in range(1985, 2027))
SUFFIXES = tuple(dict.fromkeys(HOT_NUMS + NUMS_2D + ALL_YEARS + HOT_3D + NUMS_1D + SPECIAL_NUMS))
VALID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{5,19}$")
PASS_VALID_RE = re.compile(r"^(?=.*[A-Z])(?=.*[a-z])[A-Za-z0-9]{6,20}$")
SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")
SAFE_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}\Z")


class GenQueueLimitError(PermissionError):
    """Raised when a user exceeds concurrent active Gen jobs."""


def clean_ascii_name(raw: str) -> str:
    s = unicodedata.normalize("NFKD", raw or "").encode("ascii", "ignore").decode("ascii")
    s = re.sub(r"[^A-Za-z]", "", s)
    return (s[0].upper() + s[1:].lower()) if len(s) >= 3 else ""


def validate_vps_label(label: str) -> str:
    val = (label or "").strip()
    if not SAFE_LABEL_RE.fullmatch(val):
        raise ValueError("vps_label must match ^[A-Za-z0-9_-]{1,32}$")
    return val


def _load_names_db_cached(
    db_path: str,
    countries: list[str] | None = None,
    gender: str = "all",
    split_gender: bool = False,
) -> tuple[list[str], list[list[str]], list[int], list[list[str]], list[int]]:
    want = {c.strip().upper() for c in countries if c.strip()} if countries else None
    g = (gender or "all").strip().lower()
    if g not in ("all", "male", "female"):
        raise ValueError(f"Invalid gender: {gender!r}")

    abs_p = os.path.abspath(db_path)
    st = os.stat(abs_p)
    ckey = (abs_p, st.st_mtime_ns, st.st_size, tuple(sorted(want)) if want else None, g, bool(split_gender))
    with _NAMES_CACHE_LOCK:
        cached = _NAMES_DB_CACHE.get(ckey)
    if cached is not None:
        return cached

    with open(abs_p, "r", encoding="utf-8") as f:
        data = json.load(f)
    weights_map = data.get("weights", {})
    all_countries = data.get("countries", {})

    codes, pools, weights = [], [], []
    for code, entry in all_countries.items():
        if want and code.upper() not in want:
            continue
        w = max(1, int(weights_map.get(code, 1)))
        groups = (("male", "female") if g == "all" else (g,)) if (isinstance(entry, dict) and split_gender) else (None,)
        for grp in groups:
            if isinstance(entry, dict):
                raw_names = (
                    (entry.get(grp) or [])
                    if grp
                    else ((entry.get("male") or []) + (entry.get("female") or []) if g == "all" else (entry.get(g) or []))
                )
            else:
                raw_names = entry or []
            cleaned = list(dict.fromkeys(filter(None, (clean_ascii_name(x) for x in raw_names))))
            if cleaned:
                codes.append(code)
                pools.append(cleaned)
                weights.append(w)
    if not pools:
        raise ValueError("Names DB filter matched zero entries")
    dedup_codes = list(dict.fromkeys(codes))
    short_pools = [[x for x in p if 3 <= len(x) <= 7] or p for p in pools]
    cum_weights = list(itertools.accumulate(weights))
    entry_val = (dedup_codes, pools, weights, short_pools, cum_weights)
    with _NAMES_CACHE_LOCK:
        if len(_NAMES_DB_CACHE) >= 64:
            _NAMES_DB_CACHE.clear()
        _NAMES_DB_CACHE[ckey] = entry_val
    return entry_val


def load_names_db(
    db_path: str,
    countries: list[str] | None = None,
    gender: str = "all",
    split_gender: bool = False,
) -> tuple[list[str], list[list[str]], list[int]]:
    codes, pools, weights, _, _ = _load_names_db_cached(
        db_path, countries=countries, gender=gender, split_gender=split_gender
    )
    return list(codes), list(pools), list(weights)


def _open_seen_db(seen_db: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(seen_db)) or ".", exist_ok=True)
    con = sqlite3.connect(seen_db, timeout=30.0)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=30000")
    with contextlib.suppress(sqlite3.Error):
        con.execute("PRAGMA cache_size=-65536")
    with contextlib.suppress(sqlite3.Error):
        con.execute("PRAGMA mmap_size=1073741824")
    with contextlib.suppress(sqlite3.Error):
        con.execute("PRAGMA temp_store=MEMORY")
    con.execute("CREATE TABLE IF NOT EXISTS seen (u TEXT PRIMARY KEY)")
    con.execute("CREATE TABLE IF NOT EXISTS seen_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL DEFAULT 0)")
    return con


def _reconcile_or_bump_seen_meta(con: sqlite3.Connection, delta: int) -> int:
    """Update O(1) seen_meta('count') by delta, reconciling via COUNT(*) only if missing/0 on non-empty seen."""
    row = con.execute("SELECT v FROM seen_meta WHERE k = 'count'").fetchone()
    if row is None or int(row[0] or 0) <= 0:
        has_any = con.execute("SELECT 1 FROM seen LIMIT 1").fetchone() is not None
        if has_any:
            cnt = int(con.execute("SELECT COUNT(*) FROM seen").fetchone()[0])
            con.execute("INSERT OR REPLACE INTO seen_meta (k, v) VALUES ('count', ?)", (cnt,))
            return cnt
        val = max(0, int(delta))
        con.execute("INSERT OR REPLACE INTO seen_meta (k, v) VALUES ('count', ?)", (val,))
        return val
    cur_v = int(row[0])
    if delta > 0:
        cur_v += int(delta)
        con.execute("UPDATE seen_meta SET v = ? WHERE k = 'count'", (cur_v,))
    return cur_v


def validate_gen_username(username: str) -> str:
    val = (username or "").strip()
    if not SAFE_USER_RE.fullmatch(val) or ".." in val:
        raise ValueError("Invalid username for combo generator")
    return val


def _bump_seen_count_cache(abs_p: str, delta: int, *, existed_before: bool) -> None:
    now = time.monotonic()
    with _SEEN_COUNT_LOCK:
        if not existed_before:
            _SEEN_COUNT_CACHE[abs_p] = (max(0, delta), now)
            return
        if delta > 0:
            entry = _SEEN_COUNT_CACHE.get(abs_p)
            if entry is not None:
                _SEEN_COUNT_CACHE[abs_p] = (entry[0] + delta, entry[1])


def count_seen_db(seen_db: str) -> int:
    if not seen_db:
        return 0
    abs_p = os.path.abspath(seen_db)
    if not os.path.exists(abs_p):
        with _SEEN_COUNT_LOCK:
            _SEEN_COUNT_CACHE.pop(abs_p, None)
        return 0
    now = time.monotonic()
    with _SEEN_COUNT_LOCK:
        cached = _SEEN_COUNT_CACHE.get(abs_p)
        if cached is not None and (now - cached[1]) < _SEEN_COUNT_TTL_S:
            return cached[0]
    with _SEEN_LOCK:
        if not os.path.exists(abs_p):
            with _SEEN_COUNT_LOCK:
                _SEEN_COUNT_CACHE.pop(abs_p, None)
            return 0
        now = time.monotonic()
        with _SEEN_COUNT_LOCK:
            cached = _SEEN_COUNT_CACHE.get(abs_p)
            if cached is not None and (now - cached[1]) < _SEEN_COUNT_TTL_S:
                return cached[0]
        con: sqlite3.Connection | None = None
        try:
            ro_uri = f"{Path(abs_p).as_uri()}?mode=ro"
            try:
                con = sqlite3.connect(ro_uri, uri=True, timeout=30.0)
            except (sqlite3.Error, ValueError):
                con = sqlite3.connect(abs_p, timeout=30.0)
            with contextlib.suppress(sqlite3.Error):
                con.execute("PRAGMA mmap_size=268435456")

            cnt: int | None = None
            with contextlib.suppress(sqlite3.OperationalError):
                row_m = con.execute("SELECT v FROM seen_meta WHERE k = 'count'").fetchone()
                if row_m is not None and int(row_m[0] or 0) > 0:
                    cnt = int(row_m[0])

            if cnt is None:
                has_any = con.execute("SELECT 1 FROM seen LIMIT 1").fetchone() is not None
                if not has_any:
                    cnt = 0
                else:
                    row = con.execute("SELECT COUNT(*) FROM seen").fetchone()
                    cnt = int(row[0]) if row else 0
                    con.close()
                    con = None
                    wcon = _open_seen_db(seen_db)
                    try:
                        with wcon:
                            wcon.execute("INSERT OR REPLACE INTO seen_meta (k, v) VALUES ('count', ?)", (cnt,))
                    finally:
                        wcon.close()

            with _SEEN_COUNT_LOCK:
                _SEEN_COUNT_CACHE[abs_p] = (cnt, time.monotonic())
            return cnt
        except sqlite3.OperationalError:
            return 0
        finally:
            if con is not None:
                con.close()


def save_seen_keys(keys: list[str], seen_db: str) -> None:
    if not seen_db or not keys:
        return
    sorted_keys = sorted(set(keys))
    abs_p = os.path.abspath(seen_db)
    with _SEEN_LOCK:
        con = _open_seen_db(seen_db)
        try:
            with con:
                ch0 = con.total_changes
                con.executemany("INSERT OR IGNORE INTO seen (u) VALUES (?)", ((k,) for k in sorted_keys))
                delta = con.total_changes - ch0
                total_cnt = _reconcile_or_bump_seen_meta(con, delta)
            with _SEEN_COUNT_LOCK:
                _SEEN_COUNT_CACHE[abs_p] = (total_cnt, time.monotonic())
        finally:
            con.close()


def _ensure_mlbb_pass(pw: str) -> str:
    pw = re.sub(r"[^A-Za-z0-9]", "", pw)[:20]
    if not pw:
        return ""
    if not (any(c.isupper() for c in pw) and any(c.islower() for c in pw)):
        pw = pw[0].upper() + pw[1:].lower()
    if not any(c.islower() for c in pw):
        pw = (pw[:19] + "a") if len(pw) >= 5 else (pw + "abc")
    if not any(c.isupper() for c in pw):
        pw = "A" + pw[1:] if pw[0].isdigit() else (pw[0].upper() + pw[1:])
    if len(pw) < 6:
        pw = pw + "123"[: 6 - len(pw)]
    return pw[:20]


def gen_pass(user: str) -> str:
    cap = (user[0].upper() + user[1:].lower()) if (user.isupper() or user.islower()) else (user[0].upper() + user[1:])
    return _ensure_mlbb_pass(cap)


def _pick_suffix(base: str, options: tuple[str, ...] = SUFFIXES) -> str:
    lo = max(1, 6 - len(base))
    hi = 20 - len(base)
    ckey = (id(options), lo, hi)
    cached = _SUFFIX_CACHE.get(ckey)
    if cached is None or cached[0] is not options:
        valid = tuple(s for s in options if lo <= len(s) <= hi)
        if len(_SUFFIX_CACHE) < 1024:
            _SUFFIX_CACHE[ckey] = (options, valid)
    else:
        valid = cached[1]
    return random.choice(valid) if valid else ""


def _pick_name(pool: list[str], wide: bool) -> str:
    """Favor front-loaded popular real names in normal mode; sample full pool in wide mode."""
    if not pool:
        return ""
    if wide or len(pool) <= 1:
        return random.choice(pool)
    return pool[min(len(pool) - 1, int(len(pool) * (random.random() ** 1.35)))]


def make_username(
    pools: list[list[str]],
    weights: list[int],
    wide: bool = False,
    short_pools: list[list[str]] | None = None,
    *,
    cum_weights: list[int] | None = None,
) -> str:
    if cum_weights is not None:
        idx = random.choices(range(len(pools)), cum_weights=cum_weights, k=1)[0]
    else:
        idx = random.choices(range(len(pools)), weights=weights, k=1)[0]
    pool = pools[idx]
    spool = short_pools[idx] if short_pools else pool
    r = random.random()

    p_2d = 0.07 if wide else 0.26
    p_yr = p_2d + (0.11 if wide else 0.22)
    p_3d = p_yr + (0.45 if wide else 0.28)
    p_bday = p_3d + (0.30 if wide else 0.14)

    base_pool = spool if random.random() < (0.85 if r >= p_yr else 0.78) else pool
    base = _pick_name(base_pool, wide)
    if not base:
        return ""

    if r < p_2d:
        opts = HOT_NUMS if (not wide and random.random() < 0.40) else NUMS_2D
        sfx = _pick_suffix(base, opts)
        user = base + sfx if sfx else ""
    elif r < p_yr:
        opts = HOT_YEARS if random.random() < 0.80 else ALL_YEARS
        sfx = _pick_suffix(base, opts)
        user = base + sfx if sfx else ""
    elif r < p_3d:
        opts = HOT_3D if random.random() < 0.45 else NUMS_3D
        sfx = _pick_suffix(base, opts)
        user = (base + sfx) if (sfx and len(base) + len(sfx) <= 12) else ""
    elif r < p_bday:
        sfx = _pick_suffix(base, BIRTHDAY_DDMM)
        user = (base + sfx) if (sfx and len(base) + len(sfx) <= 12) else ""
    else:
        opts = NUMS_1D if (len(base) >= 5 and random.random() < 0.45) else SPECIAL_NUMS
        sfx = _pick_suffix(base, opts)
        user = base + sfx if sfx else ""

    if not user or len(user) < 6 or len(user) > 20:
        return ""
    rc = random.random()
    if rc < 0.02:
        return user.upper()
    if rc < 0.08:
        return user.lower()
    return user


def generate_combos(
    count: int,
    *,
    db_path: str,
    seen_db: str,
    countries: list[str] | None = None,
    gender: str = "all",
) -> list[str]:
    _, pools, weights, short_pools, cum_weights = _load_names_db_cached(
        db_path, countries=countries, gender=gender, split_gender=True
    )
    out: list[str] = []
    max_attempts = max(count * 20, 4000)
    attempts = 0
    abs_p = os.path.abspath(seen_db)
    committed_seen: set[str] = set()

    while len(out) < count and attempts < max_attempts:
        need = count - len(out)
        batch_target = min(max(need + 200, 500), 4000)
        pending_batch: list[tuple[str, str, str]] = []
        batch_seen: set[str] = set()
        while len(pending_batch) < batch_target and attempts < max_attempts:
            attempts += 1
            user = make_username(
                pools, weights, wide=(attempts > count * 2), short_pools=short_pools, cum_weights=cum_weights
            )
            if not VALID_RE.fullmatch(user):
                continue
            k = user.lower()
            if k in committed_seen or k in batch_seen:
                continue
            pw = gen_pass(user)
            if not PASS_VALID_RE.fullmatch(pw):
                continue
            pending_batch.append((k, user, pw))
            batch_seen.add(k)

        if not pending_batch:
            continue

        sorted_probe_keys = sorted(k for k, _, _ in pending_batch)
        with _SEEN_LOCK:
            existed_before = os.path.exists(abs_p)
            con = _open_seen_db(seen_db)
            try:
                existing: set[str] = set()
                for i in range(0, len(sorted_probe_keys), 900):
                    chunk = sorted_probe_keys[i : i + 900]
                    ph = ",".join("?" for _ in chunk)
                    existing.update(r[0] for r in con.execute(f"SELECT u FROM seen WHERE u IN ({ph})", chunk))
                batch_new_keys: list[str] = []
                for k, user, pw in pending_batch:
                    if len(out) >= count:
                        break
                    if k in existing or k in committed_seen:
                        continue
                    committed_seen.add(k)
                    batch_new_keys.append(k)
                    out.append(f"{user}:{pw}")
                if batch_new_keys:
                    batch_new_keys.sort()
                    with con:
                        ch0 = con.total_changes
                        con.executemany("INSERT OR IGNORE INTO seen (u) VALUES (?)", ((k,) for k in batch_new_keys))
                        delta = con.total_changes - ch0
                        total_cnt = _reconcile_or_bump_seen_meta(con, delta)
                    with _SEEN_COUNT_LOCK:
                        _SEEN_COUNT_CACHE[abs_p] = (total_cnt, time.monotonic())
                elif not existed_before:
                    with con:
                        _reconcile_or_bump_seen_meta(con, 0)
                    _bump_seen_count_cache(abs_p, 0, existed_before=False)
            finally:
                con.close()
    return out


def build_unique_output_path(
    target_dir: str,
    username: str,
    vps_label: str,
    *,
    now: datetime | None = None,
) -> tuple[str, str]:
    safe_user_raw = validate_gen_username(username)
    safe_user = re.sub(r"[^A-Za-z0-9_-]+", "_", safe_user_raw).strip("_-") or "user"
    safe_label = validate_vps_label(vps_label)
    os.makedirs(target_dir, exist_ok=True)
    date_str = (now or datetime.now()).strftime("%Y%m%d")
    stem = f"{safe_user}_{date_str}_{safe_label}"
    fname = f"{stem}.txt"
    fpath = os.path.join(target_dir, fname)
    suffix = 2
    while os.path.exists(fpath):
        fname = f"{stem}_{suffix}.txt"
        fpath = os.path.join(target_dir, fname)
        suffix += 1
    return fname, fpath


class GenQueueManager:
    """In-process FIFO combo generator backed by a single global combo_seen.db."""

    MAX_HISTORY = 200
    MAX_ACTIVE_PER_VIP = 2
    MAX_ACTIVE_PER_OWNER = 100

    def __init__(
        self,
        *,
        names_db_path: str,
        seen_db_path: str,
        tenant_files_dir_fn: Callable[[str], str],
        on_job_done: Callable[[dict], Awaitable[None]] | None = None,
    ) -> None:
        self.names_db_path = names_db_path
        self.seen_db_path = seen_db_path
        self._tenant_files_dir = tenant_files_dir_fn
        self._on_job_done = on_job_done
        self._jobs: dict[str, dict] = {}
        self._order: list[str] = []
        self._queue: asyncio.Queue[str] | None = None
        self._worker_task: asyncio.Task[None] | None = None

    def start(self) -> None:
        if self._worker_task is not None and not self._worker_task.done():
            return
        self._queue = asyncio.Queue()
        self._worker_task = asyncio.create_task(self._worker_loop(), name="gen-fifo-worker")

    async def stop(self) -> None:
        task = self._worker_task
        self._worker_task = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._queue = None

    def _run_job_sync(self, job: dict) -> tuple[str, int]:
        rows = generate_combos(
            int(job["count"]),
            db_path=self.names_db_path,
            seen_db=self.seen_db_path,
            countries=job["countries"] or None,
            gender=str(job["gender"]),
        )
        tdir = self._tenant_files_dir(str(job["owner_user"]))
        fname, fpath = build_unique_output_path(tdir, str(job["owner_user"]), str(job["vps_label"]))
        tmp = os.path.join(tdir, f".{fname}.tmp.{secrets.token_hex(4)}")
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                if rows:
                    fh.write("\n".join(rows) + "\n")
            os.replace(tmp, fpath)
        finally:
            if os.path.exists(tmp):
                with contextlib.suppress(OSError):
                    os.remove(tmp)
        return fname, len(rows)

    async def _worker_loop(self) -> None:
        assert self._queue is not None
        while True:
            jid = await self._queue.get()
            try:
                job = self._jobs.get(jid)
                if job is None:
                    continue
                job["status"] = "running"
                job["started_at"] = time.time()
                try:
                    fname, total = await asyncio.to_thread(self._run_job_sync, job)
                    job["filename"] = fname
                    job["generated"] = total
                    job["status"] = "done"
                except Exception as exc:
                    job["status"] = "failed"
                    job["error"] = str(exc)[:300]
                finally:
                    job["finished_at"] = time.time()
                if self._on_job_done is not None:
                    with contextlib.suppress(Exception):
                        await self._on_job_done(dict(job))
            finally:
                self._queue.task_done()

    def _prune_history(self) -> None:
        done_ids = [jid for jid in self._order if (self._jobs.get(jid) or {}).get("status") in ("done", "failed")]
        while len(done_ids) > self.MAX_HISTORY:
            old_id = done_ids.pop(0)
            self._jobs.pop(old_id, None)
            with contextlib.suppress(ValueError):
                self._order.remove(old_id)

    def enqueue_batch(
        self,
        username: str,
        *,
        vps_labels: list[str],
        count: int = 1000,
        countries: list[str] | None = None,
        gender: str = "all",
        is_owner: bool = False,
    ) -> list[dict]:
        if self._queue is None or self._worker_task is None or self._worker_task.done():
            self.start()
        safe_user = validate_gen_username(username)
        if not vps_labels or len(vps_labels) > self.MAX_ACTIVE_PER_OWNER:
            raise ValueError(f"vps_labels must contain 1..{self.MAX_ACTIVE_PER_OWNER} items")
        safe_labels = [validate_vps_label(lbl) for lbl in vps_labels]
        if isinstance(count, bool) or not isinstance(count, int) or count < 1 or count > 200000:
            raise ValueError("count must be an integer 1..200000")
        clean_gender = (gender or "all").strip().lower()
        if clean_gender not in ("all", "male", "female"):
            raise ValueError("gender must be 'all', 'male', or 'female'")
        clean_countries = [c.strip().upper() for c in (countries or []) if str(c).strip()]
        limit = self.MAX_ACTIVE_PER_OWNER if is_owner else self.MAX_ACTIVE_PER_VIP
        active_cnt = sum(
            1
            for j in self._jobs.values()
            if j.get("owner_user") == safe_user and j.get("status") in ("queued", "running")
        )
        if active_cnt + len(safe_labels) > limit:
            raise GenQueueLimitError(
                f"Maximum {limit} active Gen jobs in queue (active={active_cnt}, requested={len(safe_labels)})"
            )
        self._prune_history()
        assert self._queue is not None
        created: list[dict] = []
        now = time.time()
        for safe_label in safe_labels:
            jid = f"gen_{int(now)}_{secrets.token_hex(4)}"
            job = {
                "job_id": jid,
                "owner_user": safe_user,
                "vps_label": safe_label,
                "count": count,
                "countries": list(clean_countries),
                "gender": clean_gender,
                "status": "queued",
                "filename": "",
                "generated": 0,
                "error": "",
                "created_at": now,
                "started_at": None,
                "finished_at": None,
            }
            self._jobs[jid] = job
            self._order.append(jid)
            self._queue.put_nowait(jid)
            created.append(job)
        return [self._format_job(j) for j in created]

    def enqueue(
        self,
        username: str,
        *,
        vps_label: str,
        count: int = 1000,
        countries: list[str] | None = None,
        gender: str = "all",
        is_owner: bool = False,
    ) -> dict:
        return self.enqueue_batch(
            username,
            vps_labels=[vps_label],
            count=count,
            countries=countries,
            gender=gender,
            is_owner=is_owner,
        )[0]

    def _format_job(self, job: dict) -> dict:
        out = dict(job)
        if out.get("status") == "queued":
            q_ids = [jid for jid in self._order if (self._jobs.get(jid) or {}).get("status") == "queued"]
            out["queue_pos"] = q_ids.index(out["job_id"]) + 1 if out["job_id"] in q_ids else 1
        else:
            out["queue_pos"] = 0
        return out

    def get_job(self, job_id: str) -> dict | None:
        j = self._jobs.get(job_id)
        return self._format_job(j) if j is not None else None

    def list_jobs(self, *, owner_user: str | None = None, limit: int = 200) -> list[dict]:
        rows = [
            self._format_job(self._jobs[jid])
            for jid in reversed(self._order)
            if jid in self._jobs and (owner_user is None or self._jobs[jid].get("owner_user") == owner_user)
        ]
        return rows[:limit]
