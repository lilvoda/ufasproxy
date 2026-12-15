"""Combo generator service with single global SQLite WAL DB and FIFO queue."""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime
import json
import os
import random
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from typing import Awaitable, Callable

_SEEN_LOCK = threading.RLock()

TAGS = ("gg", "yt", "tzy", "pro", "ml", "xd", "jr", "id", "gaming", "gamer")
ACRONYM_TAGS = {"gg", "yt", "ml", "xd", "jr", "id"}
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
    return (s[0].upper() + s[1:].lower()) if len(s) >= 2 else ""


def validate_vps_label(label: str) -> str:
    val = (label or "").strip()
    if not SAFE_LABEL_RE.fullmatch(val):
        raise ValueError("vps_label must match ^[A-Za-z0-9_-]{1,32}$")
    return val


def load_names_db(
    db_path: str,
    countries: list[str] | None = None,
    gender: str = "all",
    split_gender: bool = False,
) -> tuple[list[str], list[list[str]], list[int]]:
    with open(db_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    weights_map = data.get("weights", {})
    all_countries = data.get("countries", {})
    want = {c.strip().upper() for c in countries if c.strip()} if countries else None
    g = (gender or "all").strip().lower()
    if g not in ("all", "male", "female"):
        raise ValueError(f"Invalid gender: {gender!r}")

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
    return list(dict.fromkeys(codes)), pools, weights


def _open_seen_db(seen_db: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(seen_db)) or ".", exist_ok=True)
    con = sqlite3.connect(seen_db, timeout=30.0)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=30000")
    con.execute("CREATE TABLE IF NOT EXISTS seen (u TEXT PRIMARY KEY)")
    return con


def validate_gen_username(username: str) -> str:
    val = (username or "").strip()
    if not SAFE_USER_RE.fullmatch(val) or ".." in val:
        raise ValueError("Invalid username for combo generator")
    return val


def count_seen_db(seen_db: str) -> int:
    if not seen_db or not os.path.exists(seen_db):
        return 0
    con = sqlite3.connect(seen_db, timeout=30.0)
    try:
        row = con.execute("SELECT COUNT(*) FROM seen").fetchone()
        return int(row[0]) if row else 0
    except sqlite3.OperationalError:
        return 0
    finally:
        con.close()


def save_seen_keys(keys: list[str], seen_db: str) -> None:
    if not seen_db or not keys:
        return
    with _SEEN_LOCK:
        con = _open_seen_db(seen_db)
        try:
            with con:
                con.executemany("INSERT OR IGNORE INTO seen (u) VALUES (?)", ((k,) for k in keys))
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
    valid = [s for s in options if lo <= len(s) <= hi]
    return random.choice(valid) if valid else ""


def _pick_pair(pool: list[str], max_alpha_len: int = 9) -> tuple[str, str]:
    tiny = [x for x in pool if len(x) <= 5] or pool
    n1 = random.choice(tiny)
    a = n1.lower()
    rem = max(2, max_alpha_len - len(n1))
    cands = [x for x in pool if len(x) <= rem and x.lower() != a and a not in x.lower() and x.lower() not in a]
    if cands:
        return n1, random.choice(cands)
    return n1, ""


def make_username(
    pools: list[list[str]],
    weights: list[int],
    wide: bool = False,
    short_pools: list[list[str]] | None = None,
) -> str:
    idx = random.choices(range(len(pools)), weights=weights, k=1)[0]
    pool = pools[idx]
    spool = short_pools[idx] if short_pools else pool
    r = random.random()
    allow_all_upper = False

    # wide mode shifts into deeper fresh 1-word numeric spaces (3D, DDMM) instead of dumping into long 2-word names
    p_2d = 0.12 if wide else 0.24
    p_yr = p_2d + (0.14 if wide else 0.20)
    p_3d = p_yr + (0.36 if wide else 0.24)
    p_bday = p_3d + (0.26 if wide else 0.16)
    p_spec = p_bday + (0.09 if wide else 0.105)
    p_pair = p_spec + (0.02 if wide else 0.025)

    if r < p_2d:
        base = random.choice(spool if random.random() < 0.78 else pool)
        opts = HOT_NUMS if (not wide and random.random() < 0.40) else NUMS_2D
        sfx = _pick_suffix(base, opts)
        user = base + sfx if sfx else ""
        allow_all_upper = True
    elif r < p_yr:
        base = random.choice(spool if random.random() < 0.75 else pool)
        opts = HOT_YEARS if random.random() < 0.80 else ALL_YEARS
        sfx = _pick_suffix(base, opts)
        user = base + sfx if sfx else ""
        allow_all_upper = True
    elif r < p_3d:
        base = random.choice(spool if random.random() < 0.85 else pool)
        opts = HOT_3D if random.random() < 0.45 else NUMS_3D
        sfx = _pick_suffix(base, opts)
        user = (base + sfx) if (sfx and len(base) + len(sfx) <= 11) else ""
        allow_all_upper = True
    elif r < p_bday:
        base = random.choice(spool if random.random() < 0.88 else pool)
        sfx = _pick_suffix(base, BIRTHDAY_DDMM)
        user = (base + sfx) if (sfx and len(base) + len(sfx) <= 11) else ""
        allow_all_upper = True
    elif r < p_spec:
        base = random.choice(spool if random.random() < 0.75 else pool)
        opts = NUMS_1D if (len(base) >= 5 and random.random() < 0.42) else SPECIAL_NUMS
        sfx = _pick_suffix(base, opts)
        user = base + sfx if sfx else ""
        allow_all_upper = True
    elif r < p_pair and len(spool) >= 2:
        n1, n2 = _pick_pair(spool, max_alpha_len=9)
        base = (n1 + n2) if n2 else n1
        num_opts = NUMS_2D if random.random() < 0.75 else NUMS_1D
        sfx = _pick_suffix(base, num_opts)
        user = (base + sfx) if (sfx and 6 <= len(base) + len(sfx) <= 11) else (base if 6 <= len(base) <= 11 else "")
    else:
        tag = random.choice(TAGS)
        if random.random() < 0.75:
            tag = tag.upper() if tag in ACRONYM_TAGS else (tag[0].upper() + tag[1:])
        base = random.choice(spool if random.random() < 0.85 else pool)
        user = base + tag
        if len(user) < 6 or random.random() < 0.75:
            sfx = _pick_suffix(user, NUMS_2D + NUMS_1D + ("123",))
            if sfx:
                user += sfx
        if len(user) > 12:
            user = ""

    if not user or len(user) < 6 or len(user) > 20:
        return ""
    rc = random.random()
    if allow_all_upper and rc < 0.02:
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
    _, pools, weights = load_names_db(db_path, countries=countries, gender=gender, split_gender=True)
    short_pools = [[x for x in p if 2 <= len(x) <= 7] or p for p in pools]
    new_keys: list[str] = []
    out: list[str] = []
    max_attempts = max(count * 15, 2000)
    attempts = 0
    with _SEEN_LOCK:
        con = _open_seen_db(seen_db)
        pending_batch: list[tuple[str, str, str]] = []
        batch_seen: set[str] = set()
        committed_seen: set[str] = set()

        def _flush_probe_batch() -> None:
            if not pending_batch:
                return
            keys = [k for _, k, _ in pending_batch]
            ph = ",".join("?" for _ in keys)
            existing = {r[0] for r in con.execute(f"SELECT u FROM seen WHERE u IN ({ph})", keys)}
            for u, k, pw in pending_batch:
                if len(out) >= count:
                    break
                if k in existing or k in committed_seen:
                    continue
                committed_seen.add(k)
                new_keys.append(k)
                out.append(f"{u}:{pw}")
            pending_batch.clear()
            batch_seen.clear()

        try:
            while len(out) < count and attempts < max_attempts:
                attempts += 1
                user = make_username(pools, weights, wide=(attempts > count * 2), short_pools=short_pools)
                if not VALID_RE.fullmatch(user):
                    continue
                k = user.lower()
                if k in committed_seen or k in batch_seen:
                    continue
                pw = gen_pass(user)
                if not PASS_VALID_RE.fullmatch(pw):
                    continue
                pending_batch.append((user, k, pw))
                batch_seen.add(k)
                if len(pending_batch) >= 500 or (len(out) + len(pending_batch)) >= count:
                    _flush_probe_batch()
            if len(out) < count:
                _flush_probe_batch()
            if new_keys:
                with con:
                    con.executemany("INSERT OR IGNORE INTO seen (u) VALUES (?)", ((k,) for k in new_keys))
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
        if self._queue is None or self._worker_task is None or self._worker_task.done():
            self.start()
        safe_user = validate_gen_username(username)
        safe_label = validate_vps_label(vps_label)
        if isinstance(count, bool) or not isinstance(count, int) or count < 1 or count > 200000:
            raise ValueError("count must be an integer 1..200000")
        clean_gender = (gender or "all").strip().lower()
        if clean_gender not in ("all", "male", "female"):
            raise ValueError("gender must be 'all', 'male', or 'female'")
        clean_countries = [c.strip().upper() for c in (countries or []) if str(c).strip()]
        if not is_owner:
            active_cnt = sum(
                1
                for j in self._jobs.values()
                if j.get("owner_user") == safe_user and j.get("status") in ("queued", "running")
            )
            if active_cnt >= self.MAX_ACTIVE_PER_VIP:
                raise GenQueueLimitError(
                    f"Maximum {self.MAX_ACTIVE_PER_VIP} active Gen jobs in queue; wait for completion"
                )
        self._prune_history()
        jid = f"gen_{int(time.time())}_{secrets.token_hex(4)}"
        job = {
            "job_id": jid,
            "owner_user": safe_user,
            "vps_label": safe_label,
            "count": count,
            "countries": clean_countries,
            "gender": clean_gender,
            "status": "queued",
            "filename": "",
            "generated": 0,
            "error": "",
            "created_at": time.time(),
            "started_at": None,
            "finished_at": None,
        }
        self._jobs[jid] = job
        self._order.append(jid)
        assert self._queue is not None
        self._queue.put_nowait(jid)
        return self._format_job(job)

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

    def list_jobs(self, *, owner_user: str | None = None, limit: int = 50) -> list[dict]:
        rows = [
            self._format_job(self._jobs[jid])
            for jid in reversed(self._order)
            if jid in self._jobs and (owner_user is None or self._jobs[jid].get("owner_user") == owner_user)
        ]
        return rows[:limit]
