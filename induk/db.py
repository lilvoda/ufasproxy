"""SQLite WAL state store for Induk multi-VPS controller."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
import uuid


from induk.card_parser import COLLECTOR_TIERS, RANK_GROUPS, merge_bank_records, parse_full_card
from induk.combo_split import extract_done_key_from_line


TIER_PRESETS: dict[str, dict[str, object]] = {
    "owner": {"role": "owner", "max_vpn_slots": 0, "max_vps": 0},
    "vip20": {"role": "vip", "max_vpn_slots": 20, "max_vps": 4},
    "vip40": {"role": "vip", "max_vpn_slots": 40, "max_vps": 8},
    "custom": {"role": "vip", "max_vpn_slots": 5, "max_vps": 1},
}


def effective_telemetry_rate(telemetry: dict | None) -> float:
    """Return real-time rolling rate (smart.cur_rate) when present, falling back to progress.rate_per_sec."""
    if not isinstance(telemetry, dict):
        return 0.0
    smart = telemetry.get("smart")
    if isinstance(smart, dict) and smart.get("cur_rate") is not None:
        try:
            return max(0.0, float(smart["cur_rate"]))
        except (TypeError, ValueError):
            pass
    prog = telemetry.get("progress")
    if isinstance(prog, dict):
        try:
            return max(0.0, float(prog.get("rate_per_sec") or 0.0))
        except (TypeError, ValueError):
            pass
    return 0.0
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}\Z")
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if not password or not stored_hash or any(ord(c) < 32 for c in password):
        return False
    parts = str(stored_hash).split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_v = int(parts[1])
        r_v = int(parts[2])
        p_v = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False
    if n_v < 1024 or r_v < 1 or p_v < 1 or not salt or not expected:
        return False
    try:
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_v,
            r=r_v,
            p=p_v,
            dklen=len(expected),
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(dk, expected)


_DUMMY_PASSWORD_HASH = _hash_password("ufasproxy-timing-guard-placeholder")


def _parse_own_proxy_cfg(raw_val: object) -> dict:
    default = {"proxies": [], "protocol": "socks5", "region_mode": "all"}
    try:
        obj = json.loads(str(raw_val or "{}"))
    except Exception:
        return default
    if not isinstance(obj, dict):
        return default
    proxies = [str(x).strip() for x in (obj.get("proxies") or []) if isinstance(x, str) and str(x).strip()]
    proto = str(obj.get("protocol") or "socks5").strip().lower()
    if proto not in ("auto", "socks5", "http", "https"):
        proto = "socks5"
    region = str(obj.get("region_mode") or "all").strip().lower()
    if region not in ("all", "sea"):
        region = "all"
    return {"proxies": proxies, "protocol": proto, "region_mode": region}


def _user_row_to_dict(row: sqlite3.Row, include_hash: bool = False) -> dict:
    op_cfg = _parse_own_proxy_cfg(row["own_proxy_cfg"]) if "own_proxy_cfg" in row.keys() else {"proxies": []}
    d = {
        "username": str(row["username"]),
        "role": str(row["role"]),
        "tier": str(row["tier"]),
        "max_vpn_slots": int(row["max_vpn_slots"]),
        "max_vps": int(row["max_vps"]),
        "telegram_chat_id": str(row["telegram_chat_id"] or ""),
        "status": str(row["status"]),
        "expires_at": float(row["expires_at"] or 0.0),
        "token_version": int(row["token_version"] or 1),
        "own_proxy_count": len(op_cfg["proxies"]),
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
    }
    if include_hash:
        d["password_hash"] = str(row["password_hash"])
    return d


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _extract_account_key(raw_line: str, hit_type: str = "") -> str:
    fname = "hit_valid.txt" if hit_type == "VALID" else ("hit_2fa.txt" if hit_type == "OTP" else "")
    return extract_done_key_from_line(fname, raw_line)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS nodes (
    vps_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    os_info TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL,
    default_workers INTEGER NOT NULL DEFAULT 4,
    benchmark_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'OFFLINE',
    last_seen REAL NOT NULL DEFAULT 0,
    last_telemetry_at REAL NOT NULL DEFAULT 0,
    telemetry_json TEXT NOT NULL DEFAULT '{}',
    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'CREATED',
    config_json TEXT NOT NULL DEFAULT '{}',
    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS commands (
    cmd_id TEXT PRIMARY KEY,
    vps_id TEXT NOT NULL,
    type TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'PENDING',
    ack_message TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    delivered_at REAL,
    acked_at REAL
);
CREATE INDEX IF NOT EXISTS idx_cmd_vps_status
    ON commands(vps_id, status, created_at);
CREATE TABLE IF NOT EXISTS hits (
    job_id TEXT NOT NULL,
    hit_type TEXT NOT NULL,
    account_key TEXT NOT NULL,
    raw_line TEXT NOT NULL,
    vps_id TEXT NOT NULL,
    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
    created_at REAL NOT NULL,
    PRIMARY KEY (job_id, hit_type, account_key)
);
CREATE TABLE IF NOT EXISTS bank_items (
    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
    norm_key TEXT NOT NULL,
    upas TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'valid',
    collector_bucket TEXT NOT NULL DEFAULT '99_basic_valid.txt',
    collector_raw TEXT NOT NULL DEFAULT '',
    rank_now TEXT NOT NULL DEFAULT '',
    rank_now_group TEXT NOT NULL DEFAULT 'Unknown',
    rank_max TEXT NOT NULL DEFAULT '',
    rank_max_group TEXT NOT NULL DEFAULT 'Unknown',
    skin_count INTEGER NOT NULL DEFAULT 0,
    nick TEXT NOT NULL DEFAULT '',
    role_id TEXT NOT NULL DEFAULT '',
    fa_active INTEGER NOT NULL DEFAULT 0,
    unbind_clean INTEGER NOT NULL DEFAULT 0,
    not_banned INTEGER NOT NULL DEFAULT 1,
    full_card TEXT NOT NULL DEFAULT '',
    hit_line TEXT NOT NULL DEFAULT '',
    source_folder TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (owner_user, norm_key)
);
CREATE TABLE IF NOT EXISTS bank_withdrawn (
    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
    norm_key TEXT NOT NULL,
    upas TEXT NOT NULL DEFAULT '',
    batch_tag TEXT NOT NULL DEFAULT '',
    withdrawn_at REAL NOT NULL,
    PRIMARY KEY (owner_user, norm_key)
);
CREATE TABLE IF NOT EXISTS bank_tombstones (
    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
    norm_key TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT 'cleared',
    created_at REAL NOT NULL,
    PRIMARY KEY (owner_user, norm_key)
);
CREATE TABLE IF NOT EXISTS revoked_ui_tokens (
    token_hash TEXT PRIMARY KEY,
    revoked_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'vip',
    tier TEXT NOT NULL DEFAULT 'vip20',
    max_vpn_slots INTEGER NOT NULL DEFAULT 20,
    max_vps INTEGER NOT NULL DEFAULT 5,
    telegram_chat_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    expires_at REAL NOT NULL DEFAULT 0,
    token_version INTEGER NOT NULL DEFAULT 1,
    own_proxy_cfg TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS gen_cli_tokens (
    token_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    token_prefix TEXT NOT NULL DEFAULT '',
    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
    max_count INTEGER NOT NULL DEFAULT 50000,
    expires_at REAL NOT NULL DEFAULT 0,
    revoked_at REAL NOT NULL DEFAULT 0,
    last_used_at REAL NOT NULL DEFAULT 0,
    total_pulled INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hits_type_vps
    ON hits(hit_type, vps_id, created_at);
CREATE INDEX IF NOT EXISTS idx_hits_type_key
    ON hits(hit_type, account_key);
CREATE INDEX IF NOT EXISTS idx_hits_vps
    ON hits(vps_id);
CREATE INDEX IF NOT EXISTS idx_jobs_created
    ON jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cmd_vps_type_created
    ON commands(vps_id, type, created_at DESC);
"""


def _norm_key(raw: str) -> str:
    s = str(raw or "").strip()
    if ":" in s:
        u, p = s.split(":", 1)
        return f"{u.strip().lower()}:{p}"
    return s.lower()


def _chunks(seq: list[str], size: int = 400):
    for i in range(0, len(seq), size):
        yield seq[i : i + size]


class IndukDB:
    """Async-safe SQLite WAL store for nodes, jobs, ACKed commands, and deduplicated hits."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = asyncio.Lock()
        self._ro_lock = asyncio.Lock()
        self._mem_lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._ro_conn: sqlite3.Connection | None = None
        self._closed = False
        self._schema_ready = False
        self._telemetry_flush_interval_s = 30.0
        self._telemetry_mem: dict[str, dict] = {}
        self._withdrawn_cache: dict[str, set[str]] = {}

    def _use_ro_pool(self) -> bool:
        return bool(self._schema_ready and self.db_path and self.db_path != ":memory:" and os.path.isfile(self.db_path))

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("IndukDB is closed")
        if self._conn is None:
            parent = os.path.dirname(os.path.abspath(self.db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=5.0)
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute("PRAGMA busy_timeout=5000;")
                conn.execute("PRAGMA journal_size_limit=33554432;")
                conn.execute("PRAGMA cache_size=-65536;")
                conn.execute("PRAGMA temp_store=MEMORY;")
                conn.execute("PRAGMA foreign_keys=ON;")
            except Exception:
                conn.close()
                raise
            self._conn = conn
        return self._conn

    def _ensure_ro_conn(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("IndukDB is closed")
        if self._ro_conn is None:
            abs_p = os.path.abspath(self.db_path)
            try:
                conn = sqlite3.connect(f"{Path(abs_p).as_uri()}?mode=ro", uri=True, check_same_thread=False, timeout=5.0)
            except (sqlite3.Error, ValueError):
                conn = sqlite3.connect(abs_p, check_same_thread=False, timeout=5.0)
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA query_only=ON;")
                conn.execute("PRAGMA busy_timeout=5000;")
                conn.execute("PRAGMA cache_size=-16384;")
                conn.execute("PRAGMA temp_store=MEMORY;")
            except Exception:
                conn.close()
                raise
            self._ro_conn = conn
        return self._ro_conn

    async def _run_read(self, op):
        if self._use_ro_pool():
            async with self._ro_lock:
                return await asyncio.to_thread(lambda: op(self._ensure_ro_conn()))
        async with self._lock:
            return await asyncio.to_thread(lambda: op(self._ensure_conn()))

    @staticmethod
    def _migrate_schema(conn: sqlite3.Connection) -> None:
        ucols = {str(r[1]) for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if ucols and "token_version" not in ucols:
            conn.execute("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1")
        if ucols and "own_proxy_cfg" not in ucols:
            conn.execute("ALTER TABLE users ADD COLUMN own_proxy_cfg TEXT NOT NULL DEFAULT '{}'")
        for tbl in ("nodes", "jobs", "hits"):
            tcols = {str(r[1]) for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
            if tcols and "owner_user" not in tcols:
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN owner_user TEXT NOT NULL DEFAULT 'lilvoda'")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_owner ON nodes(owner_user)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_token_hash ON nodes(token_hash)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gen_cli_token_hash ON gen_cli_tokens(token_hash)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_jobs_owner ON jobs(owner_user, created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_hits_owner ON hits(owner_user, hit_type, created_at)")

        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(bank_items)").fetchall()}
        if "status" not in cols:
            conn.execute("ALTER TABLE bank_items ADD COLUMN status TEXT NOT NULL DEFAULT 'valid'")
        uv = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if uv < 4:
            for nrk, fc, st in conn.execute("SELECT norm_key, full_card, status FROM bank_items WHERE full_card != ''").fetchall():
                rec = parse_full_card(str(fc))
                if rec:
                    is_2fa = (st == "2fa") or bool(rec["fa_active"])
                    conn.execute(
                        "UPDATE bank_items SET fa_active = ?, unbind_clean = ?, status = ? WHERE norm_key = ?",
                        (1 if is_2fa else 0, 0 if is_2fa else int(rec["unbind_clean"]), "2fa" if is_2fa else str(st), str(nrk)),
                    )
            conn.execute("UPDATE bank_items SET status = '2fa', unbind_clean = 0 WHERE status = 'valid' AND fa_active = 1")
            conn.execute("UPDATE bank_items SET fa_active = 1, unbind_clean = 0 WHERE status = '2fa'")
            conn.execute("PRAGMA user_version = 4")
        if uv < 5 or "owner_user" not in cols:
            conn.execute("DROP INDEX IF EXISTS idx_bank_bucket_rank")
            conn.execute("DROP INDEX IF EXISTS idx_bank_status")
            conn.execute("DROP INDEX IF EXISTS idx_bank_tombstones_reason")
            conn.execute(
                """
                CREATE TABLE bank_items_v5 (
                    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
                    norm_key TEXT NOT NULL,
                    upas TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'valid',
                    collector_bucket TEXT NOT NULL DEFAULT '99_basic_valid.txt',
                    collector_raw TEXT NOT NULL DEFAULT '',
                    rank_now TEXT NOT NULL DEFAULT '',
                    rank_now_group TEXT NOT NULL DEFAULT 'Unknown',
                    rank_max TEXT NOT NULL DEFAULT '',
                    rank_max_group TEXT NOT NULL DEFAULT 'Unknown',
                    skin_count INTEGER NOT NULL DEFAULT 0,
                    nick TEXT NOT NULL DEFAULT '',
                    role_id TEXT NOT NULL DEFAULT '',
                    fa_active INTEGER NOT NULL DEFAULT 0,
                    unbind_clean INTEGER NOT NULL DEFAULT 0,
                    not_banned INTEGER NOT NULL DEFAULT 1,
                    full_card TEXT NOT NULL DEFAULT '',
                    hit_line TEXT NOT NULL DEFAULT '',
                    source_folder TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (owner_user, norm_key)
                )
                """
            )
            owner_expr_bi = "owner_user" if "owner_user" in cols else "'lilvoda'"
            conn.execute(
                f"""
                INSERT INTO bank_items_v5 (
                    owner_user, norm_key, upas, status, collector_bucket, collector_raw,
                    rank_now, rank_now_group, rank_max, rank_max_group, skin_count, nick,
                    role_id, fa_active, unbind_clean, not_banned, full_card, hit_line,
                    source_folder, created_at, updated_at
                )
                SELECT {owner_expr_bi}, norm_key, upas, status, collector_bucket, collector_raw,
                       rank_now, rank_now_group, rank_max, rank_max_group, skin_count, nick,
                       role_id, fa_active, unbind_clean, not_banned, full_card, hit_line,
                       source_folder, created_at, updated_at
                FROM bank_items
                """
            )
            conn.execute("DROP TABLE bank_items")
            conn.execute("ALTER TABLE bank_items_v5 RENAME TO bank_items")

            bw_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(bank_withdrawn)").fetchall()}
            conn.execute(
                """
                CREATE TABLE bank_withdrawn_v5 (
                    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
                    norm_key TEXT NOT NULL,
                    upas TEXT NOT NULL DEFAULT '',
                    batch_tag TEXT NOT NULL DEFAULT '',
                    withdrawn_at REAL NOT NULL,
                    PRIMARY KEY (owner_user, norm_key)
                )
                """
            )
            owner_expr_bw = "owner_user" if "owner_user" in bw_cols else "'lilvoda'"
            conn.execute(
                f"INSERT INTO bank_withdrawn_v5(owner_user, norm_key, upas, batch_tag, withdrawn_at) SELECT {owner_expr_bw}, norm_key, upas, batch_tag, withdrawn_at FROM bank_withdrawn"
            )
            conn.execute("DROP TABLE bank_withdrawn")
            conn.execute("ALTER TABLE bank_withdrawn_v5 RENAME TO bank_withdrawn")

            bt_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(bank_tombstones)").fetchall()}
            conn.execute(
                """
                CREATE TABLE bank_tombstones_v5 (
                    owner_user TEXT NOT NULL DEFAULT 'lilvoda',
                    norm_key TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT 'cleared',
                    created_at REAL NOT NULL,
                    PRIMARY KEY (owner_user, norm_key)
                )
                """
            )
            owner_expr_bt = "owner_user" if "owner_user" in bt_cols else "'lilvoda'"
            conn.execute(
                f"INSERT INTO bank_tombstones_v5(owner_user, norm_key, reason, created_at) SELECT {owner_expr_bt}, norm_key, reason, created_at FROM bank_tombstones"
            )
            conn.execute("DROP TABLE bank_tombstones")
            conn.execute("ALTER TABLE bank_tombstones_v5 RENAME TO bank_tombstones")
            conn.execute("PRAGMA user_version = 5")

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_bank_bucket_rank ON bank_items(owner_user, collector_bucket, rank_now_group, rank_max_group)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_bank_status ON bank_items(owner_user, status, collector_bucket)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_bank_tombstones_reason ON bank_tombstones(owner_user, reason, created_at)"
        )

    def _flush_telemetry_sync(self, conn: sqlite3.Connection) -> None:
        with self._mem_lock:
            dirty_items = [
                (vid, dict(m))
                for vid, m in self._telemetry_mem.items()
                if m.get("dirty")
            ]
        if not dirty_items:
            return
        rows = [
            (
                str(m["state"]),
                float(m["last_seen"]),
                float(m["tel_at"]),
                json.dumps(m["telemetry"]),
                str(m["os_info"]),
                str(m["os_info"]),
                vid,
            )
            for vid, m in dirty_items
        ]
        with conn:
            conn.executemany(
                """
                UPDATE nodes
                SET state = ?,
                    last_seen = ?,
                    last_telemetry_at = ?,
                    telemetry_json = ?,
                    os_info = CASE WHEN ? != '' THEN ? ELSE os_info END
                WHERE vps_id = ?
                """,
                rows,
            )
        now_f = time.time()
        with self._mem_lock:
            for vid, m in dirty_items:
                cur = self._telemetry_mem.get(vid)
                if cur is not None and float(cur.get("last_seen") or 0.0) <= float(m["last_seen"]):
                    cur["dirty"] = False
                    cur["last_flush_ts"] = now_f
                    cur["db_last_seen"] = float(m["last_seen"])

    async def init(self) -> None:
        self._closed = False

        def _init() -> None:
            conn = self._ensure_conn()
            with conn:
                conn.executescript(_SCHEMA_SQL)
                self._migrate_schema(conn)
            self._schema_ready = True

        async with self._lock:
            await asyncio.to_thread(_init)

    async def close(self) -> None:
        def _close() -> None:
            if self._ro_conn is not None:
                with contextlib.suppress(Exception):
                    self._ro_conn.close()
                self._ro_conn = None
            if self._conn is not None:
                with contextlib.suppress(Exception):
                    self._flush_telemetry_sync(self._conn)
                self._conn.close()
                self._conn = None
            self._closed = True
            self._schema_ready = False

        async with self._ro_lock:
            async with self._lock:
                await asyncio.to_thread(_close)

    async def replace_from_file(self, src_db_path: str) -> None:
        import shutil

        def _replace() -> None:
            if not os.path.isfile(src_db_path):
                raise ValueError("Source backup DB does not exist")
            chk_conn = sqlite3.connect(src_db_path)
            try:
                qc = chk_conn.execute("PRAGMA quick_check;").fetchone()
                if not qc or str(qc[0]).lower() != "ok":
                    raise ValueError(f"Corrupt backup DB: {qc}")
                tbl = chk_conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='nodes'").fetchone()
                if tbl is None:
                    raise ValueError("Invalid backup DB: missing nodes table")
            finally:
                chk_conn.close()

            if self._ro_conn is not None:
                with contextlib.suppress(Exception):
                    self._ro_conn.close()
                self._ro_conn = None
            if self._conn is not None:
                self._conn.close()
                self._conn = None
            self._schema_ready = False
            with self._mem_lock:
                self._telemetry_mem.clear()
                self._withdrawn_cache.clear()
            bak_path = f"{self.db_path}.bak_swap"
            if os.path.exists(self.db_path):
                shutil.copy2(self.db_path, bak_path)
            try:
                for suffix in ("", "-wal", "-shm"):
                    p = self.db_path + suffix
                    if os.path.exists(p):
                        os.remove(p)
                shutil.copy2(src_db_path, self.db_path)
                self._closed = False
                conn = self._ensure_conn()
                with conn:
                    conn.executescript(_SCHEMA_SQL)
                    self._migrate_schema(conn)
                self._schema_ready = True
            except Exception:
                if self._conn is not None:
                    self._conn.close()
                    self._conn = None
                if os.path.exists(bak_path):
                    shutil.copy2(bak_path, self.db_path)
                raise
            finally:
                if os.path.exists(bak_path):
                    os.remove(bak_path)

        async with self._ro_lock:
            async with self._lock:
                await asyncio.to_thread(_replace)

    async def wal_mode(self) -> str:
        async with self._lock:
            return await asyncio.to_thread(
                lambda: str(self._ensure_conn().execute("PRAGMA journal_mode;").fetchone()[0])
            )

    async def register_node(
        self,
        vps_id: str,
        name: str,
        default_workers: int,
        raw_token: str,
        os_info: str = "",
        benchmark: dict | None = None,
        owner_user: str = "lilvoda",
        max_vps: int | None = None,
    ) -> dict:
        now = time.time()
        thash = _hash_token(raw_token)
        bjson = json.dumps(benchmark or {})
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> dict:
            conn = self._ensure_conn()
            cur_row = conn.execute("SELECT owner_user FROM nodes WHERE vps_id = ?", (vps_id,)).fetchone()
            if cur_row is not None and str(cur_row["owner_user"] or "lilvoda") != eff_owner:
                raise ValueError(f"VPS ID {vps_id!r} is already owned by another user")
            if cur_row is None and max_vps is not None:
                cnt_row = conn.execute(
                    "SELECT COUNT(*) FROM nodes WHERE COALESCE(owner_user, 'lilvoda') = ?",
                    (eff_owner,),
                ).fetchone()
                cnt = int(cnt_row[0] or 0) if cnt_row is not None else 0
                if cnt >= int(max_vps):
                    raise ValueError(f"VPS quota exceeded ({cnt}/{int(max_vps)})")
            conn.execute(
                """
                INSERT INTO nodes(vps_id, name, os_info, token_hash, default_workers, benchmark_json, owner_user, created_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(vps_id) DO UPDATE SET
                    name=excluded.name,
                    os_info=CASE WHEN excluded.os_info != '' THEN excluded.os_info ELSE nodes.os_info END,
                    token_hash=excluded.token_hash,
                    default_workers=excluded.default_workers,
                    benchmark_json=CASE WHEN excluded.benchmark_json != '{}' THEN excluded.benchmark_json ELSE nodes.benchmark_json END
                """,
                (vps_id, name or vps_id, os_info, thash, max(1, int(default_workers)), bjson, eff_owner, now),
            )
            conn.commit()
            return {"vps_id": vps_id, "name": name or vps_id, "default_workers": max(1, int(default_workers)), "owner_user": eff_owner}

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def get_node_owner(self, vps_id: str) -> str | None:
        def _op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute("SELECT owner_user FROM nodes WHERE vps_id = ?", (vps_id,)).fetchone()
            return str(row["owner_user"] or "lilvoda") if row is not None else None

        return await self._run_read(_op)

    async def count_nodes(self, owner_user: str) -> int:
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op(conn: sqlite3.Connection) -> int:
            return int(conn.execute("SELECT COUNT(*) FROM nodes WHERE owner_user = ?", (eff_owner,)).fetchone()[0])

        return await self._run_read(_op)

    async def update_node_benchmark(self, vps_id: str, benchmark: dict, os_info: str = "") -> None:
        rec_w = max(1, min(30, int(benchmark.get("recommended_workers", 4))))
        bjson = json.dumps(benchmark)

        def _op() -> None:
            conn = self._ensure_conn()
            conn.execute(
                """
                UPDATE nodes
                SET default_workers = ?,
                    benchmark_json = ?,
                    os_info = CASE WHEN ? != '' THEN ? ELSE os_info END
                WHERE vps_id = ?
                """,
                (rec_w, bjson, os_info, os_info, vps_id),
            )
            conn.commit()

        async with self._lock:
            await asyncio.to_thread(_op)

    async def rotate_node_token(self, vps_id: str, raw_token: str) -> bool:
        thash = _hash_token(raw_token)

        def _op() -> bool:
            conn = self._ensure_conn()
            cur = conn.execute("UPDATE nodes SET token_hash = ? WHERE vps_id = ?", (thash, vps_id))
            conn.commit()
            return cur.rowcount > 0

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def snapshot_node(self, vps_id: str) -> dict | None:
        def _op() -> dict | None:
            row = self._ensure_conn().execute(
                "SELECT vps_id, name, os_info, token_hash, default_workers, benchmark_json, owner_user FROM nodes WHERE vps_id = ?",
                (vps_id,),
            ).fetchone()
            return dict(row) if row is not None else None

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def restore_node(self, snap: dict) -> None:
        def _op() -> None:
            conn = self._ensure_conn()
            with conn:
                conn.execute(
                    "UPDATE nodes SET name=?, os_info=?, token_hash=?, default_workers=?, benchmark_json=?, owner_user=? WHERE vps_id=?",
                    (
                        snap["name"],
                        snap["os_info"],
                        snap["token_hash"],
                        snap["default_workers"],
                        snap["benchmark_json"],
                        snap.get("owner_user") or "lilvoda",
                        snap["vps_id"],
                    ),
                )
            with self._mem_lock:
                self._telemetry_mem.pop(snap["vps_id"], None)

        async with self._lock:
            await asyncio.to_thread(_op)

    async def delete_node(self, vps_id: str) -> bool:
        def _op() -> bool:
            conn = self._ensure_conn()
            with conn:
                conn.execute("DELETE FROM commands WHERE vps_id = ?", (vps_id,))
                cur = conn.execute("DELETE FROM nodes WHERE vps_id = ?", (vps_id,))
            with self._mem_lock:
                self._telemetry_mem.pop(vps_id, None)
            return cur.rowcount > 0

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def verify_agent_token(self, raw_token: str) -> str | None:
        if not raw_token:
            return None
        cand = _hash_token(raw_token)

        def _op(conn: sqlite3.Connection) -> str | None:
            rows = conn.execute("SELECT vps_id, token_hash FROM nodes WHERE token_hash = ?", (cand,)).fetchall()
            matched: str | None = None
            for row in rows:
                if hmac.compare_digest(row["token_hash"], cand):
                    matched = row["vps_id"]
            return matched

        return await self._run_read(_op)

    async def update_telemetry(self, vps_id: str, payload: dict) -> dict:
        now = time.time()
        clean = dict(payload)
        if isinstance(clean.get("log_tail"), list):
            clean["log_tail"] = [str(x)[:220] for x in clean["log_tail"][-50:]]
        state = str(clean.get("agent_state") or "ONLINE").upper()
        os_info = str(clean.get("os_info") or "")
        benchmark = clean.get("benchmark")
        new_prog = clean.get("progress") if isinstance(clean.get("progress"), dict) else {}
        new_checked = int(new_prog.get("checked") or 0)
        new_job_id = str(clean.get("job_id") or "")
        has_bench = bool(isinstance(benchmark, dict) and benchmark.get("recommended_workers"))

        with self._mem_lock:
            mem_prev = dict(self._telemetry_mem[vps_id]) if vps_id in self._telemetry_mem else None

        if mem_prev is not None and not has_bench:
            prev_state = str(mem_prev["state"] or "").upper()
            prev_at = float(mem_prev["tel_at"] or 0.0)
            prev_checked = int(mem_prev["checked"] or 0)
            prev_job_id = str(mem_prev["job_id"] or "")
            last_flush_ts = float(mem_prev.get("last_flush_ts") or 0.0)
            if (
                state == prev_state
                and new_job_id == prev_job_id
                and (now - last_flush_ts) < self._telemetry_flush_interval_s
            ):
                tel_at = now
                if prev_at > 0 and state in ("RUNNING", "ROTATING") and prev_state in ("RUNNING", "ROTATING"):
                    if new_job_id and new_job_id == prev_job_id and new_checked > 0 and new_checked <= prev_checked:
                        tel_at = prev_at
                with self._mem_lock:
                    cur = self._telemetry_mem.get(vps_id)
                    db_ls = float(cur.get("db_last_seen") or 0.0) if cur is not None else float(mem_prev.get("db_last_seen") or 0.0)
                    l_ft = float(cur.get("last_flush_ts") or last_flush_ts) if cur is not None else last_flush_ts
                    self._telemetry_mem[vps_id] = {
                        "state": state,
                        "last_seen": now,
                        "tel_at": tel_at,
                        "checked": new_checked,
                        "job_id": new_job_id,
                        "telemetry": clean,
                        "os_info": os_info or str(mem_prev.get("os_info") or ""),
                        "last_flush_ts": l_ft,
                        "db_last_seen": db_ls,
                        "dirty": True,
                    }
                return {"vps_id": vps_id, "state": state, "last_seen": now}

        def _op() -> dict:
            conn = self._ensure_conn()
            prev_state = ""
            prev_at = 0.0
            prev_checked = 0
            prev_job_id = ""
            if mem_prev is not None:
                prev_state = str(mem_prev["state"] or "").upper()
                prev_at = float(mem_prev["tel_at"] or 0.0)
                prev_checked = int(mem_prev["checked"] or 0)
                prev_job_id = str(mem_prev["job_id"] or "")
            else:
                row_prev = conn.execute(
                    "SELECT state, last_telemetry_at, telemetry_json FROM nodes WHERE vps_id = ?",
                    (vps_id,),
                ).fetchone()
                if row_prev is not None:
                    prev_state = str(row_prev["state"] or "").upper()
                    prev_at = float(row_prev["last_telemetry_at"] or 0.0)
                    try:
                        prev_tel = json.loads(row_prev["telemetry_json"] or "{}")
                        prev_prog = prev_tel.get("progress") if isinstance(prev_tel.get("progress"), dict) else {}
                        prev_checked = int(prev_prog.get("checked") or 0)
                        prev_job_id = str(prev_tel.get("job_id") or "")
                    except Exception:
                        pass
            tel_at = now
            if prev_at > 0 and state in ("RUNNING", "ROTATING") and prev_state in ("RUNNING", "ROTATING"):
                # Freeze only when same job is actively stalled at >0 progress; never stall during 0-progress warmup or job switches.
                if new_job_id and new_job_id == prev_job_id and new_checked > 0 and new_checked <= prev_checked:
                    tel_at = prev_at
            if has_bench:
                rec_w = max(1, min(30, int(benchmark["recommended_workers"])))
                conn.execute(
                    "UPDATE nodes SET default_workers = ?, benchmark_json = ? WHERE vps_id = ?",
                    (rec_w, json.dumps(benchmark), vps_id),
                )
            conn.execute(
                """
                UPDATE nodes
                SET state = ?,
                    last_seen = ?,
                    last_telemetry_at = ?,
                    telemetry_json = ?,
                    os_info = CASE WHEN ? != '' THEN ? ELSE os_info END
                WHERE vps_id = ?
                """,
                (state, now, tel_at, json.dumps(clean), os_info, os_info, vps_id),
            )
            conn.commit()
            with self._mem_lock:
                self._telemetry_mem[vps_id] = {
                    "state": state,
                    "last_seen": now,
                    "tel_at": tel_at,
                    "checked": new_checked,
                    "job_id": new_job_id,
                    "telemetry": clean,
                    "os_info": os_info or (str(mem_prev.get("os_info") or "") if mem_prev else ""),
                    "last_flush_ts": now,
                    "db_last_seen": now,
                    "dirty": False,
                }
            return {"vps_id": vps_id, "state": state, "last_seen": now}

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def touch_seen(self, vps_id: str, state: str | None = None) -> None:
        now = time.time()

        def _op() -> None:
            conn = self._ensure_conn()
            if state:
                conn.execute("UPDATE nodes SET last_seen = ?, state = ? WHERE vps_id = ?", (now, state, vps_id))
            else:
                conn.execute("UPDATE nodes SET last_seen = ? WHERE vps_id = ?", (now, vps_id))
            conn.commit()
            with self._mem_lock:
                mem = self._telemetry_mem.get(vps_id)
                if mem is not None:
                    mem["last_seen"] = now
                    mem["db_last_seen"] = now
                    if state:
                        mem["state"] = str(state).upper()

        async with self._lock:
            await asyncio.to_thread(_op)

    async def list_nodes(
        self, offline_after_s: float = 45.0, stall_after_s: float = 180.0, owner_user: str | None = None
    ) -> tuple[list[dict], dict]:
        now = time.time()
        eff_owner = owner_user.strip() if isinstance(owner_user, str) and owner_user.strip() else None

        def _op(conn: sqlite3.Connection) -> tuple[list[dict], dict]:
            if eff_owner is not None:
                rows = conn.execute(
                    "SELECT * FROM nodes WHERE owner_user = ? ORDER BY created_at, vps_id",
                    (eff_owner,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM nodes ORDER BY created_at, vps_id").fetchall()
            with self._mem_lock:
                mem_snap = {k: dict(v) for k, v in self._telemetry_mem.items()}
            nodes: list[dict] = []
            summary = {
                "total_nodes": len(rows),
                "online_nodes": 0,
                "running_nodes": 0,
                "checked": 0,
                "total": 0,
                "valid": 0,
                "otp": 0,
                "invalid": 0,
                "error": 0,
                "waf": 0,
                "waf_solved": 0,
                "rate_per_sec": 0.0,
                "cpm": 0,
                "workers_live": 0,
                "workers_total": 0,
            }
            for r in rows:
                vid = str(r["vps_id"])
                bench = json.loads(r["benchmark_json"] or "{}")
                db_last_seen = float(r["last_seen"] or 0.0)
                mem = mem_snap.get(vid)
                if mem is not None:
                    telem = mem["telemetry"]
                    raw_state = str(mem["state"] or "OFFLINE").upper()
                    last_tel = float(mem["tel_at"] or 0.0)
                    os_val = str(mem["os_info"] or r["os_info"])
                    if abs(db_last_seen - float(mem.get("db_last_seen") or 0.0)) > 1e-6:
                        last_seen = db_last_seen
                    else:
                        last_seen = float(mem["last_seen"] or 0.0)
                else:
                    telem = json.loads(r["telemetry_json"] or "{}")
                    last_seen = db_last_seen
                    last_tel = float(r["last_telemetry_at"] or 0.0)
                    raw_state = str(r["state"] or "OFFLINE").upper()
                    os_val = r["os_info"]
                if last_seen <= 0 or (now - last_seen) > offline_after_s:
                    eff_state = "OFFLINE"
                elif raw_state in ("RUNNING", "ROTATING", "STARTING") and last_tel > 0 and (now - last_tel) > stall_after_s:
                    eff_state = "STALLED"
                else:
                    eff_state = raw_state
                if eff_state != "OFFLINE":
                    summary["online_nodes"] += 1
                    prog = telem.get("progress") or {}
                    for k in ("checked", "total", "valid", "otp", "invalid", "error", "waf", "waf_solved", "workers_live", "workers_total"):
                        summary[k] += int(prog.get(k) or 0)
                    if eff_state in ("RUNNING", "ROTATING"):
                        summary["rate_per_sec"] += effective_telemetry_rate(telem)
                if eff_state in ("RUNNING", "ROTATING", "STARTING"):
                    summary["running_nodes"] += 1
                nodes.append(
                    {
                        "vps_id": vid,
                        "name": r["name"],
                        "owner_user": str(r["owner_user"] or "lilvoda"),
                        "os_info": os_val,
                        "default_workers": r["default_workers"],
                        "benchmark": bench,
                        "state": raw_state,
                        "effective_state": eff_state,
                        "last_seen": last_seen,
                        "last_seen_ago_s": round(now - last_seen, 1) if last_seen > 0 else None,
                        "telemetry": telem,
                    }
                )
            raw_rate = summary["rate_per_sec"]
            summary["rate_per_sec"] = round(raw_rate, 2)
            summary["cpm"] = round(raw_rate * 60)
            return nodes, summary

        return await self._run_read(_op)

    async def enqueue_command(self, vps_id: str, cmd_type: str, payload: dict | None = None) -> dict:
        cmd_id = f"cmd_{uuid.uuid4().hex[:12]}"
        now = time.time()
        pjson = json.dumps(payload or {})

        def _op() -> dict:
            conn = self._ensure_conn()
            conn.execute(
                "INSERT INTO commands(cmd_id, vps_id, type, payload_json, status, created_at) VALUES(?, ?, ?, ?, 'PENDING', ?)",
                (cmd_id, vps_id, cmd_type.upper(), pjson, now),
            )
            conn.commit()
            return {"cmd_id": cmd_id, "vps_id": vps_id, "type": cmd_type.upper(), "payload": payload or {}, "created_at": now}

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def get_unacked_commands(self, vps_id: str) -> list[dict]:
        def _op(conn: sqlite3.Connection) -> list[dict]:
            rows = conn.execute(
                "SELECT * FROM commands WHERE vps_id = ? AND status IN ('PENDING', 'DELIVERED') ORDER BY created_at ASC",
                (vps_id,),
            ).fetchall()
            return [
                {
                    "cmd_id": r["cmd_id"],
                    "vps_id": r["vps_id"],
                    "type": r["type"],
                    "payload": json.loads(r["payload_json"] or "{}"),
                    "status": r["status"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

        return await self._run_read(_op)

    async def mark_delivered(self, cmd_ids: list[str]) -> None:
        if not cmd_ids:
            return
        now = time.time()

        def _op() -> None:
            conn = self._ensure_conn()
            with conn:
                for chunk in _chunks(cmd_ids, 400):
                    placeholders = ",".join("?" for _ in chunk)
                    conn.execute(
                        f"UPDATE commands SET status = 'DELIVERED', delivered_at = ? WHERE cmd_id IN ({placeholders}) AND status = 'PENDING'",
                        [now, *chunk],
                    )

        async with self._lock:
            await asyncio.to_thread(_op)

    async def ack_command(self, vps_id: str, cmd_id: str, ok: bool = True, message: str = "") -> bool:
        now = time.time()
        new_status = "ACKED" if ok else "FAILED"

        def _op() -> bool:
            conn = self._ensure_conn()
            cur = conn.execute(
                "UPDATE commands SET status = ?, ack_message = ?, acked_at = ? WHERE cmd_id = ? AND vps_id = ?",
                (new_status, message[:300], now, cmd_id, vps_id),
            )
            conn.commit()
            return cur.rowcount > 0

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def get_command_type(self, vps_id: str, cmd_id: str) -> str:
        def _op() -> str:
            row = self._ensure_conn().execute(
                "SELECT type FROM commands WHERE cmd_id = ? AND vps_id = ?",
                (cmd_id, vps_id),
            ).fetchone()
            return str(row["type"]) if row is not None else ""

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def get_last_start_payload(self, vps_id: str) -> dict | None:
        def _op() -> dict | None:
            row = self._ensure_conn().execute(
                "SELECT payload_json FROM commands WHERE vps_id = ? AND type = 'START' AND status != 'FAILED' ORDER BY created_at DESC LIMIT 1",
                (vps_id,),
            ).fetchone()
            if row is None:
                return None
            return json.loads(row["payload_json"] or "{}")

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def has_unacked_command(self, vps_id: str, cmd_type: str) -> bool:
        def _op() -> bool:
            row = self._ensure_conn().execute(
                "SELECT 1 FROM commands WHERE vps_id = ? AND type = ? AND status IN ('PENDING', 'DELIVERED') LIMIT 1",
                (vps_id, cmd_type),
            ).fetchone()
            return row is not None

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def expire_unacked_commands(self, vps_id: str, reason: str = "replaced") -> int:
        now = time.time()

        def _op() -> int:
            conn = self._ensure_conn()
            cur = conn.execute(
                "UPDATE commands SET status = 'FAILED', ack_message = ?, acked_at = ? "
                "WHERE vps_id = ? AND status IN ('PENDING', 'DELIVERED')",
                (reason[:300], now, vps_id),
            )
            conn.commit()
            return cur.rowcount

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def create_job(self, job_id: str, mode: str, config: dict | None = None, owner_user: str = "lilvoda") -> None:
        now = time.time()
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> None:
            conn = self._ensure_conn()
            conn.execute(
                "INSERT OR IGNORE INTO jobs(job_id, mode, status, config_json, owner_user, created_at) VALUES(?, ?, 'RUNNING', ?, ?, ?)",
                (job_id, mode, json.dumps(config or {}), eff_owner, now),
            )
            conn.commit()

        async with self._lock:
            await asyncio.to_thread(_op)

    async def upsert_manual_job(self, job_id: str, vps_id: str, filename: str = "", owner_user: str | None = None) -> None:
        now = time.time()
        cfg_json = json.dumps({"vps_ids": [vps_id], "filename": filename, "workers": "manual"})

        def _op() -> None:
            conn = self._ensure_conn()
            eff_owner = (owner_user or "").strip()
            if not eff_owner:
                nr = conn.execute("SELECT owner_user FROM nodes WHERE vps_id = ?", (vps_id,)).fetchone()
                eff_owner = str(nr["owner_user"] or "lilvoda") if nr is not None else "lilvoda"
            conn.execute(
                """
                INSERT INTO jobs(job_id, mode, status, config_json, owner_user, created_at)
                VALUES(?, 'manual', 'RUNNING', ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    config_json = CASE WHEN jobs.config_json = '{}' THEN excluded.config_json ELSE jobs.config_json END
                """,
                (job_id, cfg_json, eff_owner, now),
            )
            conn.commit()

        async with self._lock:
            await asyncio.to_thread(_op)

    async def set_job_status(self, job_id: str, status: str) -> None:
        st = str(status or "").upper()
        if not job_id or st not in ("RUNNING", "DONE", "STOPPED"):
            return

        def _op() -> None:
            conn = self._ensure_conn()
            conn.execute("UPDATE jobs SET status = ? WHERE job_id = ?", (st, job_id))
            conn.commit()

        async with self._lock:
            await asyncio.to_thread(_op)

    async def get_job(self, job_id: str) -> dict | None:
        def _op(conn: sqlite3.Connection) -> dict | None:
            row = conn.execute(
                "SELECT job_id, mode, status, config_json, owner_user, created_at FROM jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["config"] = json.loads(d.pop("config_json") or "{}")
            return d

        return await self._run_read(_op)

    async def list_jobs(self, limit: int = 30, owner_user: str | None = None) -> list[dict]:
        eff_owner = owner_user.strip() if isinstance(owner_user, str) and owner_user.strip() else None

        def _op(conn: sqlite3.Connection) -> list[dict]:
            lim = max(1, min(2000, int(limit)))
            if eff_owner is not None:
                rows = conn.execute(
                    """
                    WITH recent_jobs AS (
                        SELECT job_id, mode, status, config_json, owner_user, created_at
                        FROM jobs
                        WHERE owner_user = ?
                        ORDER BY created_at DESC
                        LIMIT ?
                    )
                    SELECT j.job_id, j.mode, j.status, j.config_json, j.owner_user, j.created_at,
                           COALESCE(SUM(CASE WHEN h.hit_type = 'VALID' THEN 1 ELSE 0 END), 0) AS valid_count,
                           COALESCE(SUM(CASE WHEN h.hit_type = 'OTP' THEN 1 ELSE 0 END), 0) AS otp_count
                    FROM recent_jobs j
                    LEFT JOIN hits h ON h.job_id = j.job_id
                    GROUP BY j.job_id
                    ORDER BY j.created_at DESC
                    """,
                    (eff_owner, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    WITH recent_jobs AS (
                        SELECT job_id, mode, status, config_json, owner_user, created_at
                        FROM jobs
                        ORDER BY created_at DESC
                        LIMIT ?
                    )
                    SELECT j.job_id, j.mode, j.status, j.config_json, j.owner_user, j.created_at,
                           COALESCE(SUM(CASE WHEN h.hit_type = 'VALID' THEN 1 ELSE 0 END), 0) AS valid_count,
                           COALESCE(SUM(CASE WHEN h.hit_type = 'OTP' THEN 1 ELSE 0 END), 0) AS otp_count
                    FROM recent_jobs j
                    LEFT JOIN hits h ON h.job_id = j.job_id
                    GROUP BY j.job_id
                    ORDER BY j.created_at DESC
                    """,
                    (lim,),
                ).fetchall()
            out: list[dict] = []
            for r in rows:
                cfg = json.loads(r["config_json"] or "{}")
                out.append(
                    {
                        "job_id": r["job_id"],
                        "mode": r["mode"],
                        "status": r["status"],
                        "owner_user": str(r["owner_user"] or "lilvoda"),
                        "created_at": r["created_at"],
                        "filename": str(cfg.get("filename") or ""),
                        "per_vps_filenames": dict(cfg.get("per_vps_filenames") or {}),
                        "vps_ids": list(cfg.get("vps_ids") or []),
                        "workers": cfg.get("workers", "auto"),
                        "two_tab": cfg.get("two_tab"),
                        "valid_count": int(r["valid_count"] or 0),
                        "otp_count": int(r["otp_count"] or 0),
                    }
                )
            return out

        return await self._run_read(_op)

    async def insert_hits(
        self, job_id: str, vps_id: str, hit_type: str, lines: list[str], owner_user: str | None = None
    ) -> tuple[int, int]:
        now = time.time()
        ht = hit_type.upper()
        cleaned = [ln.strip() for ln in lines if ln and ln.strip()]
        rows = [
            (job_id, ht, _extract_account_key(ln, hit_type=ht), ln, vps_id, "", now)
            for ln in cleaned
        ]

        def _op() -> tuple[int, int]:
            conn = self._ensure_conn()
            eff_owner = (owner_user or "").strip()
            if not eff_owner:
                nr = conn.execute("SELECT owner_user FROM nodes WHERE vps_id = ?", (vps_id,)).fetchone()
                eff_owner = str(nr["owner_user"] or "lilvoda") if nr is not None else "lilvoda"
            batch_rows = [
                (jid, htype, key, ln, vid, eff_owner, ts)
                for jid, htype, key, ln, vid, _, ts in rows
            ]
            with conn:
                conn.execute(
                    "INSERT OR IGNORE INTO jobs(job_id, mode, status, config_json, owner_user, created_at) VALUES(?, 'manual', 'RUNNING', ?, ?, ?)",
                    (job_id, json.dumps({"vps_ids": [vps_id]}), eff_owner, now),
                )
                inserted = 0
                if batch_rows:
                    ch0 = conn.total_changes
                    conn.executemany(
                        "INSERT OR IGNORE INTO hits(job_id, hit_type, account_key, raw_line, vps_id, owner_user, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
                        batch_rows,
                    )
                    inserted = max(0, conn.total_changes - ch0)
            return inserted, len(cleaned)

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def export_hits(
        self, job_id: str | None, hit_type: str = "VALID", dedup: str = "per_job", owner_user: str | None = None
    ) -> list[dict]:
        ht = hit_type.upper()
        eff_owner = owner_user.strip() if isinstance(owner_user, str) and owner_user.strip() else None

        def _op(conn: sqlite3.Connection) -> list[dict]:
            clauses = ["hit_type = ?"]
            params: list[object] = [ht]
            if job_id:
                clauses.append("job_id = ?")
                params.append(job_id)
            if eff_owner is not None:
                clauses.append("owner_user = ?")
                params.append(eff_owner)
            where = " WHERE " + " AND ".join(clauses)
            if dedup == "global":
                rows = conn.execute(
                    f"SELECT account_key, raw_line, vps_id, job_id, MIN(created_at) AS created_at FROM hits{where} GROUP BY account_key ORDER BY created_at ASC",
                    params,
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT account_key, raw_line, vps_id, job_id, created_at FROM hits{where} ORDER BY created_at ASC",
                    params,
                ).fetchall()
            return [dict(r) for r in rows]

        return await self._run_read(_op)

    async def export_hits_for_vps(
        self,
        vps_ids: list[str],
        hit_type: str = "VALID",
        job_ids: list[str] | None = None,
        owner_user: str | None = None,
    ) -> list[dict]:
        ht = hit_type.upper()
        if not vps_ids or (job_ids is not None and not job_ids):
            return []

        def _op(conn: sqlite3.Connection) -> list[dict]:
            out: list[dict] = []
            ow_sql = " AND owner_user = ?" if owner_user is not None else ""
            ow_arg = [owner_user] if owner_user is not None else []
            for vchunk in _chunks(vps_ids, 200):
                vp = ",".join("?" for _ in vchunk)
                if job_ids:
                    for jchunk in _chunks(job_ids, 200):
                        jp = ",".join("?" for _ in jchunk)
                        out.extend(
                            dict(r)
                            for r in conn.execute(
                                f"SELECT account_key, raw_line, vps_id, job_id, created_at FROM hits WHERE hit_type = ? AND vps_id IN ({vp}) AND job_id IN ({jp}){ow_sql}",
                                [ht, *vchunk, *jchunk, *ow_arg],
                            ).fetchall()
                        )
                else:
                    out.extend(
                        dict(r)
                        for r in conn.execute(
                            f"SELECT account_key, raw_line, vps_id, job_id, created_at FROM hits WHERE hit_type = ? AND vps_id IN ({vp}){ow_sql}",
                            [ht, *vchunk, *ow_arg],
                        ).fetchall()
                    )
            out.sort(key=lambda r: float(r.get("created_at") or 0.0))
            return out

        return await self._run_read(_op)

    async def backup_to(self, dest_path: str) -> None:
        async with self._lock:
            await asyncio.to_thread(lambda: self._flush_telemetry_sync(self._ensure_conn()))

        def _op() -> None:
            use_direct_ro = bool(self.db_path and self.db_path != ":memory:" and os.path.isfile(self.db_path))
            if use_direct_ro:
                src = sqlite3.connect(self.db_path, timeout=10.0)
                try:
                    dst = sqlite3.connect(dest_path)
                    try:
                        src.backup(dst)
                    finally:
                        dst.close()
                finally:
                    src.close()
            else:
                src = self._ensure_conn()
                dst = sqlite3.connect(dest_path)
                try:
                    src.backup(dst)
                finally:
                    dst.close()

        if self.db_path and self.db_path != ":memory:" and os.path.isfile(self.db_path):
            await asyncio.to_thread(_op)
        else:
            async with self._lock:
                await asyncio.to_thread(_op)

    async def checkpoint_wal(self) -> None:
        def _op() -> None:
            conn = self._ensure_conn()
            self._flush_telemetry_sync(conn)
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        async with self._lock:
            await asyncio.to_thread(_op)

    async def prune_old_commands(self, max_age_s: float = 7 * 86400.0) -> int:
        cutoff = time.time() - max(60.0, float(max_age_s))

        def _op() -> int:
            conn = self._ensure_conn()
            with conn:
                cur = conn.execute(
                    "DELETE FROM commands WHERE status IN ('ACKED', 'FAILED') AND created_at < ?",
                    (cutoff,),
                )
                return int(cur.rowcount or 0)

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def revoke_ui_token(self, raw_or_hash: str, expires_at: float, *, is_hash: bool = False) -> None:
        th = raw_or_hash if is_hash else _hash_token(raw_or_hash)
        now = time.time()

        def _op() -> None:
            conn = self._ensure_conn()
            with conn:
                conn.execute("DELETE FROM revoked_ui_tokens WHERE expires_at < ?", (now,))
                conn.execute(
                    "INSERT OR REPLACE INTO revoked_ui_tokens(token_hash, revoked_at, expires_at) VALUES(?, ?, ?)",
                    (th, now, float(expires_at)),
                )

        async with self._lock:
            await asyncio.to_thread(_op)

    async def load_revoked_ui_tokens(self) -> dict[str, float]:
        now = time.time()

        def _op() -> dict[str, float]:
            conn = self._ensure_conn()
            with conn:
                conn.execute("DELETE FROM revoked_ui_tokens WHERE expires_at < ?", (now,))
            rows = conn.execute("SELECT token_hash, expires_at FROM revoked_ui_tokens").fetchall()
            return {str(r["token_hash"]): float(r["expires_at"]) for r in rows}

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def clear_outputs_and_history(self, vps_ids: list[str] | None = None, owner_user: str | None = None) -> dict:
        eff_owner = owner_user.strip() if isinstance(owner_user, str) and owner_user.strip() else None

        def _op() -> dict:
            conn = self._ensure_conn()
            with conn:
                if vps_ids:
                    del_hits = 0
                    del_cmds = 0
                    for vchunk in _chunks(vps_ids, 400):
                        vp = ",".join("?" for _ in vchunk)
                        if eff_owner is not None:
                            del_hits += int(conn.execute(f"DELETE FROM hits WHERE owner_user = ? AND vps_id IN ({vp})", [eff_owner, *vchunk]).rowcount or 0)
                            del_cmds += int(conn.execute(f"DELETE FROM commands WHERE vps_id IN ({vp}) AND vps_id IN (SELECT vps_id FROM nodes WHERE owner_user = ?)", [*vchunk, eff_owner]).rowcount or 0)
                        else:
                            del_hits += int(conn.execute(f"DELETE FROM hits WHERE vps_id IN ({vp})", vchunk).rowcount or 0)
                            del_cmds += int(conn.execute(f"DELETE FROM commands WHERE vps_id IN ({vp})", vchunk).rowcount or 0)
                    del_jobs = 0
                elif eff_owner is not None:
                    del_hits = int(conn.execute("DELETE FROM hits WHERE owner_user = ?", (eff_owner,)).rowcount or 0)
                    del_jobs = int(conn.execute("DELETE FROM jobs WHERE owner_user = ?", (eff_owner,)).rowcount or 0)
                    del_cmds = int(
                        conn.execute(
                            "DELETE FROM commands WHERE vps_id IN (SELECT vps_id FROM nodes WHERE owner_user = ?)",
                            (eff_owner,),
                        ).rowcount
                        or 0
                    )
                else:
                    del_hits = int(conn.execute("DELETE FROM hits").rowcount or 0)
                    del_jobs = int(conn.execute("DELETE FROM jobs").rowcount or 0)
                    del_cmds = int(conn.execute("DELETE FROM commands").rowcount or 0)
            return {"hits": del_hits, "jobs": del_jobs, "commands": del_cmds}

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def delete_hits_scope(
        self,
        job_ids: list[str] | None = None,
        vps_ids: list[str] | None = None,
        hit_type: str | None = None,
        owner_user: str | None = None,
    ) -> int:
        if job_ids is not None and not job_ids:
            return 0
        if vps_ids is not None and not vps_ids:
            return 0
        eff_owner = owner_user.strip() if isinstance(owner_user, str) and owner_user.strip() else None

        def _op() -> int:
            conn = self._ensure_conn()
            ht = hit_type.upper() if hit_type else ""
            j_batches = list(_chunks(job_ids, 200)) if job_ids else [None]
            v_batches = list(_chunks(vps_ids, 200)) if vps_ids else [None]
            total = 0
            with conn:
                for jc in j_batches:
                    for vc in v_batches:
                        clauses: list[str] = []
                        params: list[str] = []
                        if eff_owner is not None:
                            clauses.append("owner_user = ?")
                            params.append(eff_owner)
                        if ht:
                            clauses.append("hit_type = ?")
                            params.append(ht)
                        if jc:
                            clauses.append(f"job_id IN ({','.join('?' for _ in jc)})")
                            params.extend(jc)
                        if vc:
                            clauses.append(f"vps_id IN ({','.join('?' for _ in vc)})")
                            params.extend(vc)
                        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
                        total += int(conn.execute(f"DELETE FROM hits{where}", params).rowcount or 0)
            return total

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def delete_hits_by_account_keys(
        self, norm_keys: list[str], hit_type: str = "VALID", owner_user: str | None = None
    ) -> int:
        clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
        if not clean_keys:
            return 0
        eff_owner = owner_user.strip() if isinstance(owner_user, str) and owner_user.strip() else None

        def _op() -> int:
            conn = self._ensure_conn()
            total = 0
            ht = (hit_type or "VALID").upper()
            with conn:
                for chunk in _chunks(clean_keys, 400):
                    ph = ",".join("?" for _ in chunk)
                    if eff_owner is not None:
                        total += int(
                            conn.execute(
                                f"DELETE FROM hits WHERE owner_user = ? AND hit_type = ? AND account_key IN ({ph})",
                                [eff_owner, ht, *chunk],
                            ).rowcount
                            or 0
                        )
                    else:
                        total += int(
                            conn.execute(
                                f"DELETE FROM hits WHERE hit_type = ? AND account_key IN ({ph})",
                                [ht, *chunk],
                            ).rowcount
                            or 0
                        )
            return total

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def list_withdrawn_keys(self, owner_user: str = "lilvoda") -> set[str]:
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"
        with self._mem_lock:
            cached = self._withdrawn_cache.get(eff_owner)
            if cached is not None:
                return set(cached)

        def _op(conn: sqlite3.Connection) -> set[str]:
            keys = {
                _norm_key(str(r["norm_key"]))
                for r in conn.execute("SELECT norm_key FROM bank_withdrawn WHERE owner_user = ?", (eff_owner,)).fetchall()
            }
            with self._mem_lock:
                self._withdrawn_cache[eff_owner] = set(keys)
            return keys

        return await self._run_read(_op)

    async def filter_withdrawn_keys(self, norm_keys: list[str], owner_user: str = "lilvoda") -> set[str]:
        """Check only bounded norm_keys against cached tenant withdrawn set or chunked SQLite IN (...)."""
        clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
        if not clean_keys:
            return set()
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"
        with self._mem_lock:
            cached = self._withdrawn_cache.get(eff_owner)
            if cached is not None:
                return {k for k in clean_keys if k in cached}

        def _op(conn: sqlite3.Connection) -> set[str]:
            found: set[str] = set()
            for chunk in _chunks(clean_keys, 400):
                ph = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"SELECT norm_key FROM bank_withdrawn WHERE owner_user = ? AND norm_key IN ({ph})",
                    [eff_owner, *chunk],
                ).fetchall():
                    found.add(_norm_key(str(row["norm_key"])))
            return found

        return await self._run_read(_op)

    async def unmark_withdrawn(self, norm_keys: list[str], owner_user: str = "lilvoda") -> int:
        clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
        if not clean_keys:
            return 0
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> int:
            conn = self._ensure_conn()
            removed = 0
            with conn:
                for chunk in _chunks(clean_keys, 400):
                    ph = ",".join("?" for _ in chunk)
                    removed += int(
                        conn.execute(
                            f"DELETE FROM bank_withdrawn WHERE owner_user = ? AND norm_key IN ({ph})",
                            [eff_owner, *chunk],
                        ).rowcount
                        or 0
                    )
            with self._mem_lock:
                cached = self._withdrawn_cache.get(eff_owner)
                if cached is not None:
                    cached.difference_update(clean_keys)
            return removed

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def upsert_bank_items(
        self,
        records: list[dict],
        *,
        skip_withdrawn: bool = True,
        skip_tombstones: bool = False,
        prefer_newer: bool = False,
        owner_user: str = "lilvoda",
    ) -> dict:
        if not records:
            return {"inserted": 0, "updated": 0, "skipped_withdrawn": 0}
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> dict:
            conn = self._ensure_conn()
            pre_dedup: dict[str, dict] = {}
            for rec in records:
                nk = _norm_key(str(rec.get("norm_key") or rec.get("upas") or ""))
                if not nk:
                    continue
                rec_n = dict(rec)
                rec_n["norm_key"] = nk
                pre_dedup[nk] = merge_bank_records(pre_dedup.get(nk), rec_n, prefer_newer=prefer_newer)
            if not pre_dedup:
                return {"inserted": 0, "updated": 0, "skipped_withdrawn": 0}

            cand_keys = list(pre_dedup.keys())
            withdrawn: set[str] = set()
            tombstoned: set[str] = set()
            if skip_withdrawn:
                with self._mem_lock:
                    cached_wd = self._withdrawn_cache.get(eff_owner)
                    if cached_wd is not None:
                        withdrawn = {k for k in cand_keys if k in cached_wd}
                if cached_wd is None:
                    for chunk in _chunks(cand_keys, 400):
                        ph = ",".join("?" for _ in chunk)
                        for row in conn.execute(
                            f"SELECT norm_key FROM bank_withdrawn WHERE owner_user = ? AND norm_key IN ({ph})",
                            [eff_owner, *chunk],
                        ).fetchall():
                            withdrawn.add(_norm_key(str(row["norm_key"])))
            if skip_tombstones:
                for chunk in _chunks(cand_keys, 400):
                    ph = ",".join("?" for _ in chunk)
                    for row in conn.execute(
                        f"SELECT norm_key FROM bank_tombstones WHERE owner_user = ? AND norm_key IN ({ph})",
                        [eff_owner, *chunk],
                    ).fetchall():
                        tombstoned.add(_norm_key(str(row["norm_key"])))

            dedup_inc: dict[str, dict] = {}
            skipped = 0
            for nk, rec_n in pre_dedup.items():
                if (skip_withdrawn and nk in withdrawn) or (skip_tombstones and nk in tombstoned):
                    skipped += 1
                    continue
                dedup_inc[nk] = rec_n
            if not dedup_inc:
                return {"inserted": 0, "updated": 0, "skipped_withdrawn": skipped}

            now = time.time()
            existing_map: dict[str, dict] = {}
            keys = list(dedup_inc.keys())
            for chunk in _chunks(keys, 400):
                ph = ",".join("?" for _ in chunk)
                for row in conn.execute(
                    f"SELECT * FROM bank_items WHERE owner_user = ? AND norm_key IN ({ph})",
                    [eff_owner, *chunk],
                ).fetchall():
                    existing_map[str(row["norm_key"])] = dict(row)

            inserted = 0
            updated = 0
            upsert_rows = []
            for nk, inc in dedup_inc.items():
                ex = existing_map.get(nk)
                m = merge_bank_records(ex, inc, prefer_newer=prefer_newer)
                if ex is None:
                    inserted += 1
                    created_at = now
                else:
                    if all(m.get(k) == ex.get(k) for k in (
                        "upas", "status", "collector_bucket", "collector_raw", "rank_now", "rank_now_group",
                        "rank_max", "rank_max_group", "skin_count", "nick", "role_id",
                        "fa_active", "unbind_clean", "not_banned", "full_card", "hit_line", "source_folder",
                    )):
                        continue
                    updated += 1
                    created_at = float(ex.get("created_at") or now)
                upsert_rows.append((
                    eff_owner,
                    nk,
                    str(m.get("upas") or ""),
                    str(m.get("status") or "valid"),
                    str(m.get("collector_bucket") or "99_basic_valid.txt"),
                    str(m.get("collector_raw") or ""),
                    str(m.get("rank_now") or ""),
                    str(m.get("rank_now_group") or "Unknown"),
                    str(m.get("rank_max") or ""),
                    str(m.get("rank_max_group") or "Unknown"),
                    int(m.get("skin_count") or 0),
                    str(m.get("nick") or ""),
                    str(m.get("role_id") or ""),
                    int(m.get("fa_active") or 0),
                    int(m.get("unbind_clean") or 0),
                    int(m.get("not_banned") if m.get("not_banned") is not None else 1),
                    str(m.get("full_card") or ""),
                    str(m.get("hit_line") or ""),
                    str(m.get("source_folder") or ""),
                    created_at,
                    now,
                ))
            if upsert_rows:
                with conn:
                    conn.executemany(
                        """
                        INSERT OR REPLACE INTO bank_items (
                            owner_user, norm_key, upas, status, collector_bucket, collector_raw,
                            rank_now, rank_now_group, rank_max, rank_max_group,
                            skin_count, nick, role_id, fa_active, unbind_clean,
                            not_banned, full_card, hit_line, source_folder, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        upsert_rows,
                    )
            return {"inserted": inserted, "updated": updated, "skipped_withdrawn": skipped}

        async with self._lock:
            return await asyncio.to_thread(_op)

    @staticmethod
    def _build_bank_where(
        *,
        owner_user: str | None = "lilvoda",
        collector_buckets: list[str] | None = None,
        rank_groups: list[str] | None = None,
        rank_basis: str = "now",
        min_skins: int = 0,
        require_full_info: bool = False,
        unbind_only: bool = False,
        not_banned_only: bool = False,
        folder: str = "",
        search: str = "",
        bank_status: str = "valid",
    ) -> tuple[str, list]:
        clauses: list[str] = []
        params: list = []
        if owner_user is not None:
            clauses.append("owner_user = ?")
            params.append(owner_user)
        bs = str(bank_status or "valid").strip().lower()
        if bs in ("valid", "2fa"):
            clauses.append("status = ?")
            params.append(bs)
        if collector_buckets:
            ph = ",".join("?" for _ in collector_buckets)
            clauses.append(f"collector_bucket IN ({ph})")
            params.extend(collector_buckets)
        if rank_groups:
            rcol = "rank_max_group" if rank_basis == "max" else "rank_now_group"
            ph = ",".join("?" for _ in rank_groups)
            clauses.append(f"{rcol} IN ({ph})")
            params.extend(rank_groups)
        if min_skins > 0:
            clauses.append("skin_count >= ?")
            params.append(int(min_skins))
        if require_full_info:
            clauses.append("full_card != ''")
        if unbind_only:
            clauses.append("unbind_clean = 1")
        if not_banned_only:
            clauses.append("not_banned = 1")
        if folder:
            clauses.append("source_folder = ?")
            params.append(folder)
        if search:
            q = f"%{search.strip().lower()}%"
            clauses.append("(LOWER(upas) LIKE ? OR LOWER(nick) LIKE ? OR LOWER(role_id) LIKE ? OR LOWER(rank_now) LIKE ? OR LOWER(collector_raw) LIKE ? OR LOWER(source_folder) LIKE ?)")
            params.extend([q, q, q, q, q, q])
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

    async def query_bank_summary(self, rank_basis: str = "now", bank_status: str = "valid", owner_user: str = "lilvoda") -> dict:
        basis = "max" if str(rank_basis).lower() == "max" else "now"
        rcol = "rank_max_group" if basis == "max" else "rank_now_group"
        bs = "2fa" if str(bank_status).lower() == "2fa" else "valid"
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> dict:
            conn = self._ensure_conn()
            agg = conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN status = 'valid' THEN 1 ELSE 0 END), 0) AS tot_valid,
                    COALESCE(SUM(CASE WHEN status = '2fa' THEN 1 ELSE 0 END), 0) AS tot_2fa,
                    COALESCE(SUM(CASE WHEN status = ? AND full_card != '' THEN 1 ELSE 0 END), 0) AS full_cnt,
                    COALESCE(SUM(CASE WHEN status = 'valid' AND unbind_clean = 1 THEN 1 ELSE 0 END), 0) AS unbind_cnt
                FROM bank_items
                WHERE owner_user = ?
                """,
                (bs, eff_owner),
            ).fetchone()
            tot_valid = int(agg["tot_valid"] or 0)
            tot_2fa = int(agg["tot_2fa"] or 0)
            full_cnt = int(agg["full_cnt"] or 0)
            unbind_cnt = int(agg["unbind_cnt"] or 0)
            wd_cnt = int(conn.execute("SELECT COUNT(*) FROM bank_withdrawn WHERE owner_user = ?", (eff_owner,)).fetchone()[0])

            collector_totals: dict[str, int] = {k: 0 for k, _ in COLLECTOR_TIERS}
            rank_totals: dict[str, int] = {r: 0 for r in RANK_GROUPS}
            matrix: dict[str, dict[str, int]] = {k: {} for k, _ in COLLECTOR_TIERS}

            for row in conn.execute(
                f"SELECT collector_bucket, {rcol} AS rg, COUNT(*) AS c FROM bank_items WHERE owner_user = ? AND status = ? GROUP BY collector_bucket, {rcol}",
                (eff_owner, bs),
            ).fetchall():
                cb = str(row["collector_bucket"])
                rg = str(row["rg"])
                c = int(row["c"])
                collector_totals[cb] = collector_totals.get(cb, 0) + c
                rank_totals[rg] = rank_totals.get(rg, 0) + c
                matrix.setdefault(cb, {})[rg] = c

            return {
                "rank_basis": basis,
                "bank_status": bs,
                "total": tot_valid,
                "twofa_count": tot_2fa,
                "active_total": tot_2fa if bs == "2fa" else tot_valid,
                "full_info_count": full_cnt,
                "unbind_clean_count": unbind_cnt,
                "withdrawn_count": wd_cnt,
                "collectors": [
                    {"key": k, "label": lbl, "count": collector_totals.get(k, 0), "by_rank": matrix.get(k, {})}
                    for k, lbl in COLLECTOR_TIERS
                ],
                "ranks": [{"rank": r, "count": rank_totals.get(r, 0)} for r in RANK_GROUPS],
            }

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def query_bank_items(
        self,
        *,
        owner_user: str = "lilvoda",
        collector_buckets: list[str] | None = None,
        rank_groups: list[str] | None = None,
        rank_basis: str = "now",
        min_skins: int = 0,
        require_full_info: bool = False,
        unbind_only: bool = False,
        not_banned_only: bool = False,
        folder: str = "",
        search: str = "",
        bank_status: str = "valid",
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[dict], int]:
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"
        where, params = self._build_bank_where(
            owner_user=eff_owner,
            collector_buckets=collector_buckets,
            rank_groups=rank_groups,
            rank_basis="max" if str(rank_basis).lower() == "max" else "now",
            min_skins=min_skins,
            require_full_info=require_full_info,
            unbind_only=unbind_only,
            not_banned_only=not_banned_only,
            folder=folder,
            search=search,
            bank_status=bank_status,
        )

        def _op() -> tuple[list[dict], int]:
            conn = self._ensure_conn()
            total = int(conn.execute(f"SELECT COUNT(*) FROM bank_items{where}", params).fetchone()[0])
            order = " ORDER BY collector_bucket ASC, skin_count DESC, created_at ASC"
            if limit > 0:
                q_params = [*params, int(limit), max(0, int(offset))]
                rows = conn.execute(f"SELECT * FROM bank_items{where}{order} LIMIT ? OFFSET ?", q_params).fetchall()
            else:
                rows = conn.execute(f"SELECT * FROM bank_items{where}{order}", params).fetchall()
            return [dict(r) for r in rows], total

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def withdraw_bank_items(self, norm_keys: list[str], batch_tag: str = "", owner_user: str = "lilvoda") -> int:
        clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
        if not clean_keys:
            return 0
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> int:
            conn = self._ensure_conn()
            now = time.time()
            deleted = 0
            with conn:
                for chunk in _chunks(clean_keys, 400):
                    ph = ",".join("?" for _ in chunk)
                    conn.execute(
                        f"""
                        INSERT OR REPLACE INTO bank_withdrawn (owner_user, norm_key, upas, batch_tag, withdrawn_at)
                        SELECT owner_user, norm_key, upas, ?, ? FROM bank_items WHERE owner_user = ? AND norm_key IN ({ph})
                        """,
                        [batch_tag[:80], now, eff_owner, *chunk],
                    )
                    deleted += int(
                        conn.execute(
                            f"DELETE FROM bank_items WHERE owner_user = ? AND norm_key IN ({ph})",
                            [eff_owner, *chunk],
                        ).rowcount
                        or 0
                    )
            with self._mem_lock:
                self._withdrawn_cache.pop(eff_owner, None)
            return deleted

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def delete_bank_items_by_keys(self, norm_keys: list[str], owner_user: str = "lilvoda") -> int:
        """Delete invalidated accounts from bank_items without modifying bank_withdrawn."""
        clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
        if not clean_keys:
            return 0
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> int:
            conn = self._ensure_conn()
            deleted = 0
            with conn:
                for chunk in _chunks(clean_keys, 400):
                    ph = ",".join("?" for _ in chunk)
                    deleted += int(
                        conn.execute(
                            f"DELETE FROM bank_items WHERE owner_user = ? AND norm_key IN ({ph})",
                            [eff_owner, *chunk],
                        ).rowcount
                        or 0
                    )
            with self._mem_lock:
                self._withdrawn_cache.pop(eff_owner, None)
            return deleted

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def delete_withdrawn_keys(self, norm_keys: list[str], owner_user: str = "lilvoda") -> int:
        """Delete specific keys from bank_withdrawn so rechecked accounts can re-enter Bank."""
        clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
        if not clean_keys:
            return 0
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> int:
            conn = self._ensure_conn()
            deleted = 0
            with conn:
                for chunk in _chunks(clean_keys, 400):
                    ph = ",".join("?" for _ in chunk)
                    deleted += int(
                        conn.execute(
                            f"DELETE FROM bank_withdrawn WHERE owner_user = ? AND norm_key IN ({ph})",
                            [eff_owner, *chunk],
                        ).rowcount
                        or 0
                    )
            with self._mem_lock:
                cached = self._withdrawn_cache.get(eff_owner)
                if cached is not None:
                    cached.difference_update(clean_keys)
            return deleted

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def clear_bank_data(self, clear_withdrawn: bool = False, bank_status: str = "", owner_user: str = "lilvoda") -> dict:
        bs = str(bank_status or "").strip().lower()
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> dict:
            conn = self._ensure_conn()
            with conn:
                if bs in ("valid", "2fa"):
                    bi = int(conn.execute("DELETE FROM bank_items WHERE owner_user = ? AND status = ?", (eff_owner, bs)).rowcount or 0)
                else:
                    bi = int(conn.execute("DELETE FROM bank_items WHERE owner_user = ?", (eff_owner,)).rowcount or 0)
                bw = int(conn.execute("DELETE FROM bank_withdrawn WHERE owner_user = ?", (eff_owner,)).rowcount or 0) if clear_withdrawn else 0
            if clear_withdrawn:
                with self._mem_lock:
                    self._withdrawn_cache.pop(eff_owner, None)
            return {"bank_items": bi, "bank_withdrawn": bw}

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def record_bank_tombstones(self, norm_keys: list[str], reason: str = "cleared", owner_user: str = "lilvoda") -> int:
        clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
        if not clean_keys:
            return 0
        now = time.time()
        rs = (reason or "cleared")[:32]
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> int:
            conn = self._ensure_conn()
            added = 0
            with conn:
                for chunk in _chunks(clean_keys, 400):
                    for k in chunk:
                        cur = conn.execute(
                            "INSERT OR REPLACE INTO bank_tombstones(owner_user, norm_key, reason, created_at) VALUES(?, ?, ?, ?)",
                            (eff_owner, k, rs, now),
                        )
                        added += int(cur.rowcount or 0)
            return added

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def clear_bank_tombstones(self, norm_keys: list[str] | None = None, reason: str = "", owner_user: str = "lilvoda") -> int:
        rs = str(reason or "").strip()
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> int:
            conn = self._ensure_conn()
            with conn:
                if norm_keys is not None:
                    clean_keys = list(dict.fromkeys(_norm_key(k) for k in norm_keys if k))
                    if not clean_keys:
                        return 0
                    removed = 0
                    for chunk in _chunks(clean_keys, 400):
                        ph = ",".join("?" for _ in chunk)
                        if rs:
                            removed += int(
                                conn.execute(
                                    f"DELETE FROM bank_tombstones WHERE owner_user = ? AND reason = ? AND norm_key IN ({ph})",
                                    [eff_owner, rs, *chunk],
                                ).rowcount
                                or 0
                            )
                        else:
                            removed += int(
                                conn.execute(
                                    f"DELETE FROM bank_tombstones WHERE owner_user = ? AND norm_key IN ({ph})",
                                    [eff_owner, *chunk],
                                ).rowcount
                                or 0
                            )
                    return removed
                if rs:
                    return int(conn.execute("DELETE FROM bank_tombstones WHERE owner_user = ? AND reason = ?", (eff_owner, rs)).rowcount or 0)
                return int(conn.execute("DELETE FROM bank_tombstones WHERE owner_user = ?", (eff_owner,)).rowcount or 0)

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def list_bank_tombstones(self, reason: str = "", owner_user: str = "lilvoda") -> set[str]:
        rs = str(reason or "").strip()
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"

        def _op() -> set[str]:
            conn = self._ensure_conn()
            if rs:
                rows = conn.execute(
                    "SELECT norm_key FROM bank_tombstones WHERE owner_user = ? AND reason = ?",
                    (eff_owner, rs),
                ).fetchall()
            else:
                rows = conn.execute("SELECT norm_key FROM bank_tombstones WHERE owner_user = ?", (eff_owner,)).fetchall()
            return {_norm_key(str(r["norm_key"])) for r in rows}

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def ensure_owner_user(self, username: str, password: str | None) -> tuple[dict, str | None]:
        uname = (username or "").strip() or "lilvoda"
        if any(ord(c) < 32 for c in uname):
            raise ValueError("Invalid owner username")
        pw = password if password else None
        if pw is not None and any(ord(c) < 32 for c in pw):
            raise ValueError("Invalid owner password")

        def _op() -> tuple[dict, str | None]:
            conn = self._ensure_conn()
            now = time.time()
            row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            with conn:
                if pw is not None:
                    if row is not None and _verify_password(pw, str(row["password_hash"])) and str(row["role"]) == "owner":
                        if str(row["status"]) != "active" or float(row["expires_at"] or 0.0) != 0.0 or str(row["tier"]) != "owner":
                            conn.execute(
                                "UPDATE users SET status = 'active', tier = 'owner', expires_at = 0, updated_at = ? WHERE username = ?",
                                (now, uname),
                            )
                            row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
                        assert row is not None
                        return _user_row_to_dict(row), None
                    pw_hash = _hash_password(pw)
                    if row is None:
                        conn.execute(
                            """
                            INSERT INTO users(username, password_hash, role, tier, max_vpn_slots, max_vps, status, expires_at, token_version, created_at, updated_at)
                            VALUES(?, ?, 'owner', 'owner', 0, 0, 'active', 0, 1, ?, ?)
                            """,
                            (uname, pw_hash, now, now),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE users
                            SET password_hash = ?, role = 'owner', tier = 'owner', max_vpn_slots = 0, max_vps = 0,
                                status = 'active', expires_at = 0, token_version = token_version + 1, updated_at = ?
                            WHERE username = ?
                            """,
                            (pw_hash, now, uname),
                        )
                    new_row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
                    assert new_row is not None
                    return _user_row_to_dict(new_row), None

                if row is not None and str(row["role"]) == "owner" and str(row["status"]) == "active":
                    return _user_row_to_dict(row), None
                existing_owner = conn.execute(
                    "SELECT * FROM users WHERE role = 'owner' AND status = 'active' ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
                if existing_owner is not None:
                    return _user_row_to_dict(existing_owner), None

                gen_pw = secrets.token_urlsafe(18)
                pw_hash = _hash_password(gen_pw)
                if row is None:
                    conn.execute(
                        """
                        INSERT INTO users(username, password_hash, role, tier, max_vpn_slots, max_vps, status, expires_at, token_version, created_at, updated_at)
                        VALUES(?, ?, 'owner', 'owner', 0, 0, 'active', 0, 1, ?, ?)
                        """,
                        (uname, pw_hash, now, now),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE users
                        SET password_hash = ?, role = 'owner', tier = 'owner', max_vpn_slots = 0, max_vps = 0,
                            status = 'active', expires_at = 0, token_version = token_version + 1, updated_at = ?
                        WHERE username = ?
                        """,
                        (pw_hash, now, uname),
                    )
                new_row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
                assert new_row is not None
                return _user_row_to_dict(new_row), gen_pw

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def get_user(self, username: str) -> dict | None:
        uname = (username or "").strip()
        if not uname:
            return None

        def _op() -> dict | None:
            row = self._ensure_conn().execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            return _user_row_to_dict(row) if row is not None else None

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def list_users(self) -> list[dict]:
        def _op() -> list[dict]:
            rows = (
                self._ensure_conn()
                .execute("SELECT * FROM users ORDER BY CASE WHEN role = 'owner' THEN 0 ELSE 1 END, LOWER(username) ASC")
                .fetchall()
            )
            return [_user_row_to_dict(r) for r in rows]

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def create_user(
        self,
        username: str,
        password: str,
        tier: str = "vip20",
        max_vpn_slots: int | None = None,
        max_vps: int | None = None,
        expires_at: float = 0.0,
        telegram_chat_id: str = "",
    ) -> dict:
        uname = (username or "").strip()
        if not _USERNAME_RE.match(uname):
            raise ValueError("Invalid username (2-32 chars: A-Z, 0-9, ., _, -)")
        if not password or len(password) < 8 or any(ord(c) < 32 for c in password):
            raise ValueError("Password must be at least 8 printable characters")
        tkey = (tier or "vip20").strip().lower()
        if tkey not in ("vip20", "vip40", "custom"):
            raise ValueError("Tier must be 'vip20', 'vip40', or 'custom'")
        preset = TIER_PRESETS[tkey]
        slots = int(preset["max_vpn_slots"]) if max_vpn_slots is None else int(max_vpn_slots)
        vps_lim = int(preset["max_vps"]) if max_vps is None else int(max_vps)
        if vps_lim < 1 or slots < 0 or (slots > 0 and slots < vps_lim * 5) or (slots == 0 and tkey != "custom"):
            raise ValueError(f"VIP requires at least 5 VPN slots per VPS (min {max(1, vps_lim) * 5} VPN slots for {vps_lim} VPS)")
        exp_val = max(0.0, float(expires_at or 0.0))
        tg_chat = (telegram_chat_id or "").strip()[:64]

        def _op() -> dict:
            conn = self._ensure_conn()
            now = time.time()
            dup = conn.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(?)", (uname,)).fetchone()
            if dup is not None:
                raise ValueError(f"User already exists: {uname}")
            pw_hash = _hash_password(password)
            with conn:
                conn.execute(
                    """
                    INSERT INTO users(username, password_hash, role, tier, max_vpn_slots, max_vps, telegram_chat_id, status, expires_at, token_version, created_at, updated_at)
                    VALUES(?, ?, 'vip', ?, ?, ?, ?, 'active', ?, 1, ?, ?)
                    """,
                    (uname, pw_hash, tkey, slots, vps_lim, tg_chat, exp_val, now, now),
                )
            row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            assert row is not None
            return _user_row_to_dict(row)

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def update_user(
        self,
        username: str,
        *,
        password: str | None = None,
        tier: str | None = None,
        max_vpn_slots: int | None = None,
        max_vps: int | None = None,
        status: str | None = None,
        expires_at: float | None = None,
        telegram_chat_id: str | None = None,
        bump_token_version: bool = False,
    ) -> dict | None:
        uname = (username or "").strip()
        if not uname:
            return None
        if password is not None and (len(password) < 8 or any(ord(c) < 32 for c in password)):
            raise ValueError("Password must be at least 8 printable characters")
        if max_vpn_slots is not None and int(max_vpn_slots) < 0:
            raise ValueError("max_vpn_slots must be non-negative")
        if max_vps is not None and int(max_vps) < 0:
            raise ValueError("max_vps must be non-negative")

        def _op() -> dict | None:
            conn = self._ensure_conn()
            row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            if row is None:
                return None
            is_owner = str(row["role"]) == "owner"
            eff_tier = str(row["tier"] or "vip20").strip().lower()
            eff_slots = int(row["max_vpn_slots"] or 0)
            eff_vps = int(row["max_vps"] or 0)
            quota_changed = False
            sets: list[str] = []
            vals: list[object] = []
            need_bump = bool(bump_token_version)

            if password is not None:
                sets.append("password_hash = ?")
                vals.append(_hash_password(password))
                need_bump = True
            if tier is not None:
                tkey = tier.strip().lower()
                if is_owner:
                    if tkey != "owner":
                        raise ValueError("Cannot change owner tier")
                elif tkey not in ("vip20", "vip40", "custom"):
                    raise ValueError("Tier must be 'vip20', 'vip40', or 'custom'")
                else:
                    eff_tier = tkey
                    sets.append("tier = ?")
                    vals.append(tkey)
                    if tkey != "custom":
                        if max_vpn_slots is None:
                            eff_slots = int(TIER_PRESETS[tkey]["max_vpn_slots"])
                            sets.append("max_vpn_slots = ?")
                            vals.append(eff_slots)
                            quota_changed = True
                        if max_vps is None:
                            eff_vps = int(TIER_PRESETS[tkey]["max_vps"])
                            sets.append("max_vps = ?")
                            vals.append(eff_vps)
                            quota_changed = True
            if max_vpn_slots is not None:
                eff_slots = int(max_vpn_slots)
                sets.append("max_vpn_slots = ?")
                vals.append(eff_slots)
                quota_changed = True
            if max_vps is not None:
                eff_vps = int(max_vps)
                sets.append("max_vps = ?")
                vals.append(eff_vps)
                quota_changed = True
            if not is_owner and quota_changed and (
                eff_vps < 1 or eff_slots < 0 or (eff_slots > 0 and eff_slots < eff_vps * 5) or (eff_slots == 0 and eff_tier != "custom")
            ):
                raise ValueError(f"VIP requires at least 5 VPN slots per VPS (min {max(1, eff_vps) * 5} VPN slots for {eff_vps} VPS)")
            if status is not None:
                st = status.strip().lower()
                if st not in ("active", "suspended"):
                    raise ValueError("Status must be 'active' or 'suspended'")
                if is_owner and st != "active":
                    raise ValueError("Cannot suspend owner account")
                sets.append("status = ?")
                vals.append(st)
                if st == "suspended":
                    need_bump = True
            if expires_at is not None:
                if is_owner and float(expires_at) > 0:
                    raise ValueError("Cannot set expiry on owner account")
                sets.append("expires_at = ?")
                vals.append(max(0.0, float(expires_at)))
            if telegram_chat_id is not None:
                sets.append("telegram_chat_id = ?")
                vals.append(telegram_chat_id.strip()[:64])
            if need_bump:
                sets.append("token_version = token_version + 1")

            if sets:
                sets.append("updated_at = ?")
                vals.append(time.time())
                vals.append(uname)
                with conn:
                    conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE username = ?", vals)
            new_row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            return _user_row_to_dict(new_row) if new_row is not None else None

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def get_user_proxy_cfg(self, username: str) -> dict:
        uname = (username or "").strip()
        if not uname:
            return _parse_own_proxy_cfg("{}")

        def _op() -> dict:
            row = self._ensure_conn().execute("SELECT own_proxy_cfg FROM users WHERE username = ?", (uname,)).fetchone()
            return _parse_own_proxy_cfg(row["own_proxy_cfg"] if row is not None else "{}")

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def set_user_proxy_cfg(self, username: str, cfg: dict) -> dict | None:
        uname = (username or "").strip()
        if not uname:
            return None
        norm = _parse_own_proxy_cfg(json.dumps(cfg if isinstance(cfg, dict) else {}))

        def _op() -> dict | None:
            conn = self._ensure_conn()
            row = conn.execute("SELECT username FROM users WHERE username = ?", (uname,)).fetchone()
            if row is None:
                return None
            with conn:
                conn.execute(
                    "UPDATE users SET own_proxy_cfg = ?, updated_at = ? WHERE username = ?",
                    (json.dumps(norm, separators=(",", ":")), time.time(), uname),
                )
            return norm

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def delete_user(self, username: str) -> bool:
        uname = (username or "").strip()
        if not uname:
            return False

        def _op() -> bool:
            conn = self._ensure_conn()
            row = conn.execute("SELECT role FROM users WHERE username = ?", (uname,)).fetchone()
            if row is None:
                return False
            if str(row["role"]) == "owner":
                raise ValueError("Cannot delete owner account")
            with conn:
                cur = conn.execute("DELETE FROM users WHERE username = ?", (uname,))
                return int(cur.rowcount or 0) > 0

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def purge_user_data(self, username: str) -> dict[str, int]:
        """Delete all tenant DB records (hits, jobs, bank tables) for a deleted non-owner user."""
        uname = (username or "").strip()
        if not uname:
            return {}

        def _op() -> dict[str, int]:
            conn = self._ensure_conn()
            counts: dict[str, int] = {}
            with conn:
                for tbl in ("hits", "jobs", "bank_items", "bank_withdrawn", "bank_tombstones"):
                    cur = conn.execute(f"DELETE FROM {tbl} WHERE owner_user = ?", (uname,))
                    counts[tbl] = int(cur.rowcount or 0)
            with self._mem_lock:
                self._withdrawn_cache.pop(uname, None)
            return counts

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def authenticate_user(self, username: str, password: str) -> dict | None:
        uname = (username or "").strip()
        if not uname or not password or any(ord(c) < 32 for c in uname) or any(ord(c) < 32 for c in password):
            return None

        def _op() -> dict | None:
            conn = self._ensure_conn()
            row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            stored = str(row["password_hash"]) if row is not None else _DUMMY_PASSWORD_HASH
            pw_ok = _verify_password(password, stored)
            if row is None or not pw_ok:
                return None
            if str(row["status"]) != "active":
                return None
            exp = float(row["expires_at"] or 0.0)
            if exp > 0.0 and exp <= time.time():
                return None
            return _user_row_to_dict(row)

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def create_gen_cli_token(
        self,
        label: str,
        *,
        owner_user: str = "lilvoda",
        max_count: int = 50000,
        expires_days: float = 0.0,
    ) -> dict:
        clean_lbl = (label or "").strip()[:40]
        if not clean_lbl:
            raise ValueError("Token label required")
        eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"
        eff_max = max(100, min(50000, int(max_count)))
        now = time.time()
        exp_at = (now + float(expires_days) * 86400.0) if float(expires_days or 0.0) > 0.0 else 0.0
        raw_tok = f"gcli_{secrets.token_urlsafe(32)}"
        tok_id = f"gt_{secrets.token_hex(6)}"
        tok_hash = _hash_token(raw_tok)
        tok_pref = f"{raw_tok[:12]}..."

        def _op() -> dict:
            conn = self._ensure_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO gen_cli_tokens(
                        token_id, label, token_hash, token_prefix, owner_user,
                        max_count, expires_at, revoked_at, last_used_at, total_pulled, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?)
                    """,
                    (tok_id, clean_lbl, tok_hash, tok_pref, eff_owner, eff_max, exp_at, now),
                )
            return {
                "token_id": tok_id,
                "label": clean_lbl,
                "token": raw_tok,
                "token_prefix": tok_pref,
                "owner_user": eff_owner,
                "max_count": eff_max,
                "expires_at": exp_at,
                "created_at": now,
            }

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def list_gen_cli_tokens(self, owner_user: str | None = None) -> list[dict]:
        def _op(conn: sqlite3.Connection) -> list[dict]:
            if owner_user:
                rows = conn.execute(
                    """
                    SELECT token_id, label, token_prefix, owner_user, max_count,
                           expires_at, revoked_at, last_used_at, total_pulled, created_at
                    FROM gen_cli_tokens WHERE owner_user = ? ORDER BY created_at DESC
                    """,
                    (owner_user,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT token_id, label, token_prefix, owner_user, max_count,
                           expires_at, revoked_at, last_used_at, total_pulled, created_at
                    FROM gen_cli_tokens ORDER BY created_at DESC
                    """
                ).fetchall()
            return [dict(r) for r in rows]

        return await self._run_read(_op)

    async def revoke_gen_cli_token(self, token_id: str) -> bool:
        now = time.time()

        def _op() -> bool:
            conn = self._ensure_conn()
            with conn:
                cur = conn.execute(
                    "UPDATE gen_cli_tokens SET revoked_at = ? WHERE token_id = ? AND revoked_at = 0",
                    (now, token_id),
                )
            return cur.rowcount > 0

        async with self._lock:
            return await asyncio.to_thread(_op)

    async def verify_gen_cli_token(self, raw_token: str) -> dict | None:
        tok = (raw_token or "").strip()
        if not tok.startswith("gcli_") or len(tok) < 20 or any(ord(c) < 32 for c in tok):
            return None
        cand = _hash_token(tok)
        now = time.time()

        def _op(conn: sqlite3.Connection) -> dict | None:
            rows = conn.execute(
                "SELECT token_id, label, token_hash, token_prefix, owner_user, max_count, expires_at, revoked_at "
                "FROM gen_cli_tokens WHERE token_hash = ? AND revoked_at = 0",
                (cand,),
            ).fetchall()
            matched = None
            for row in rows:
                if hmac.compare_digest(str(row["token_hash"]), cand):
                    matched = row
            if matched is None:
                return None
            exp = float(matched["expires_at"] or 0.0)
            if exp > 0.0 and exp <= now:
                return None
            urow = conn.execute(
                "SELECT role, status, expires_at FROM users WHERE username = ?",
                (str(matched["owner_user"]),),
            ).fetchone()
            if urow is not None:
                uexp = float(urow["expires_at"] or 0.0)
                if str(urow["status"]) != "active" or (uexp > 0.0 and uexp <= now):
                    return None
            return {
                "token_id": str(matched["token_id"]),
                "label": str(matched["label"]),
                "token_prefix": str(matched["token_prefix"]),
                "owner_user": str(matched["owner_user"]),
                "max_count": int(matched["max_count"]),
                "expires_at": exp,
            }

        return await self._run_read(_op)

    async def record_gen_cli_usage(self, token_id: str, pulled_count: int) -> None:
        now = time.time()
        pulled = max(0, int(pulled_count))

        def _op() -> None:
            conn = self._ensure_conn()
            with conn:
                conn.execute(
                    "UPDATE gen_cli_tokens SET last_used_at = ?, total_pulled = total_pulled + ? WHERE token_id = ?",
                    (now, pulled, token_id),
                )

        async with self._lock:
            await asyncio.to_thread(_op)
