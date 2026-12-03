#!/usr/bin/env python3
"""vault.py: Local SQLite stock vault for valid full_info accounts (Amateur..World Collector).

Marks taken accounts as USED atomically so once claimed they are never returned again,
and skips re-importing already known or USED accounts on future imports.
"""

from __future__ import annotations

import argparse
import os
import re
import sqlite3
import sys
import time
import zipfile
from typing import Iterable

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "vault.db")

# Amateur (8) .. World (1); excludes plain Collector (<1k) and No Character.
TIERS: tuple[tuple[str, str, int], ...] = (
    ("world", "World Collector", 1),
    ("mega", "Mega Collector", 2),
    ("exalted", "Exalted Collector", 3),
    ("renowned", "Renowned Collector", 4),
    ("expert", "Expert Collector", 5),
    ("seasoned", "Seasoned Collector", 6),
    ("junior", "Junior Collector", 7),
    ("amateur", "Amateur Collector", 8),
)
TIER_BY_KEY = {k: (lbl, r) for k, lbl, r in TIERS}

CARD_SEP = "-" * 60
_SPLIT_RE = re.compile(r"(?m)^-{20,}\s*$")
_ACCT_RE = re.compile(r"(?im)^\s*(?:Account|Akun)\s*:\s*(\S+)")
_GUID_RE = re.compile(r"(?im)^\s*GUID\s*:\s*(\S+)")
_ADV_ROLE_RE = re.compile(r"(?im)^\s*Role ID\s*:\s*\d+\s*\((5[789]\d{3})\)")
_COL_RE = re.compile(r"(?im)^\s*Collector\s*:\s*(.+)$")
_SKIN_RE = re.compile(r"(?im)^\s*Skin\s*:\s*(\d+)")
_PTS_RE = re.compile(r"\(([\d,]+)\)")


def open_db(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    """Open SQLite WAL connection and initialize vault schema."""
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS accounts (
            account_key TEXT PRIMARY KEY,
            upas        TEXT NOT NULL,
            guid        TEXT NOT NULL DEFAULT '',
            tier        TEXT NOT NULL,
            tier_rank   INTEGER NOT NULL,
            points      INTEGER NOT NULL DEFAULT 0,
            skins       INTEGER NOT NULL DEFAULT 0,
            card        TEXT NOT NULL,
            status      TEXT NOT NULL DEFAULT 'AVAILABLE',
            source      TEXT NOT NULL DEFAULT '',
            added_at    REAL NOT NULL,
            used_at     REAL,
            note        TEXT NOT NULL DEFAULT ''
        );
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_accounts_tier_status ON accounts(status, tier_rank, points DESC);"
    )
    return conn


def _parse_int(val: str) -> int:
    try:
        return int(val.replace(",", "").strip())
    except Exception:
        return 0


def parse_card(raw_card: str) -> tuple[dict | None, str]:
    """Parse one full_info card. Returns (record, skip_reason)."""
    card = (raw_card or "").strip()
    if not card:
        return None, "empty"
    if _ADV_ROLE_RE.search(card) or "[ADVANCE]" in card:
        return None, "advance"
    m_col = _COL_RE.search(card)
    if not m_col:
        return None, "below_tier"
    col_line = m_col.group(1).strip()
    col_low = col_line.lower()
    matched_tier = None
    for key, label, rank in TIERS:
        if label.lower() in col_low:
            matched_tier = (key, rank)
            break
    if not matched_tier:
        return None, "below_tier"
    m_acct = _ACCT_RE.search(card)
    if not m_acct:
        return None, "no_account"
    upas = m_acct.group(1).strip()
    if ":" not in upas:
        return None, "no_account"
    m_guid = _GUID_RE.search(card)
    m_pts = _PTS_RE.search(col_line)
    m_skin = _SKIN_RE.search(card)
    return {
        "account_key": upas.lower(),
        "upas": upas,
        "guid": m_guid.group(1).strip() if m_guid else "",
        "tier": matched_tier[0],
        "tier_rank": matched_tier[1],
        "points": _parse_int(m_pts.group(1)) if m_pts else 0,
        "skins": _parse_int(m_skin.group(1)) if m_skin else 0,
        "card": card.replace("\r\n", "\n").replace("\r", "\n"),
    }, ""


def _iter_texts_from_paths(paths: Iterable[str]) -> Iterable[tuple[str, str]]:
    """Yield (source_label, text) from .txt files, folders, and .zip archives."""
    for p in paths:
        if not os.path.exists(p):
            continue
        if os.path.isfile(p):
            low = p.lower()
            if low.endswith(".zip"):
                with zipfile.ZipFile(p, "r") as zf:
                    for name in sorted(zf.namelist()):
                        bn = os.path.basename(name).lower()
                        if bn.endswith(".txt") and ("full_info" in bn or "_collector" in bn):
                            yield f"{p}::{name}", zf.read(name).decode("utf-8", "replace")
            elif low.endswith(".txt"):
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    yield p, fh.read()
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in (".git", ".venv", ".venv_old", "__pycache__", "input"))
                for fn in sorted(files):
                    low = fn.lower()
                    fp = os.path.join(root, fn)
                    if low.endswith(".zip"):
                        yield from _iter_texts_from_paths([fp])
                    elif low.endswith(".txt") and ("full_info" in low or "_collector" in low):
                        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                            yield fp, fh.read()


def import_paths(conn: sqlite3.Connection, paths: Iterable[str]) -> dict[str, int]:
    """Import Amateur..World full_info cards into vault. Skips duplicates, USED, below-tier, and Advance."""
    counts = {"added": 0, "duplicate": 0, "below_tier": 0, "advance": 0, "invalid": 0, "files": 0}
    now = time.time()
    conn.execute("BEGIN IMMEDIATE;")
    try:
        for src, txt in _iter_texts_from_paths(paths):
            counts["files"] += 1
            norm = txt.replace("\r\n", "\n").replace("\r", "\n")
            for blk in _SPLIT_RE.split(norm):
                rec, reason = parse_card(blk)
                if not rec:
                    if reason in ("below_tier", "advance"):
                        counts[reason] += 1
                    elif reason != "empty":
                        counts["invalid"] += 1
                    continue
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO accounts
                        (account_key, upas, guid, tier, tier_rank, points, skins, card, status, source, added_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'AVAILABLE', ?, ?)
                    """,
                    (
                        rec["account_key"],
                        rec["upas"],
                        rec["guid"],
                        rec["tier"],
                        rec["tier_rank"],
                        rec["points"],
                        rec["skins"],
                        rec["card"],
                        src,
                        now,
                    ),
                )
                if cur.rowcount == 1:
                    counts["added"] += 1
                else:
                    counts["duplicate"] += 1
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise
    return counts


def parse_tiers_arg(raw: str) -> list[str]:
    s = (raw or "all").strip().lower()
    if s in ("all", "*"):
        return [k for k, _, _ in TIERS]
    out = []
    for part in s.split(","):
        k = part.strip()
        if not k:
            continue
        if k not in TIER_BY_KEY:
            raise ValueError(f"Unknown tier '{k}'. Valid: {', '.join(TIER_BY_KEY)}")
        if k not in out:
            out.append(k)
    if not out:
        raise ValueError("No tier specified")
    return out


def take_accounts(
    conn: sqlite3.Connection,
    tiers: list[str],
    limit: int | None = None,
    note: str = "",
    dry_run: bool = False,
) -> list[dict]:
    """Atomically fetch AVAILABLE accounts for given tiers and mark them USED (unless dry_run)."""
    placeholders = ",".join("?" for _ in tiers)
    sql = (
        f"SELECT account_key, upas, guid, tier, points, skins, card "
        f"FROM accounts WHERE status='AVAILABLE' AND tier IN ({placeholders}) "
        f"ORDER BY tier_rank ASC, points DESC, added_at ASC"
    )
    params: list = list(tiers)
    if limit is not None:
        if limit <= 0:
            return []
        sql += " LIMIT ?"
        params.append(int(limit))

    conn.execute("BEGIN IMMEDIATE;")
    try:
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        if rows and not dry_run:
            now = time.time()
            keys = [r["account_key"] for r in rows]
            k_ph = ",".join("?" for _ in keys)
            conn.execute(
                f"UPDATE accounts SET status='USED', used_at=?, note=? WHERE account_key IN ({k_ph})",
                [now, note, *keys],
            )
        conn.execute("COMMIT;")
        return rows
    except Exception:
        conn.execute("ROLLBACK;")
        raise


def mark_used(conn: sqlite3.Connection, items: Iterable[str], note: str = "") -> int:
    """Mark accounts as USED from raw user:pass strings, hit_valid lines, or text files."""
    keys: set[str] = set()
    for item in items:
        if os.path.isfile(item):
            with open(item, "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    s = ln.strip()
                    if not s:
                        continue
                    m = _ACCT_RE.match(s)
                    upas = m.group(1).strip() if m else s.split("|", 1)[0].strip()
                    if ":" in upas:
                        keys.add(upas.lower())
        else:
            upas = item.strip().split("|", 1)[0].strip()
            if ":" in upas:
                keys.add(upas.lower())
    if not keys:
        return 0
    now = time.time()
    updated = 0
    conn.execute("BEGIN IMMEDIATE;")
    try:
        for k in keys:
            cur = conn.execute(
                "UPDATE accounts SET status='USED', used_at=?, note=? WHERE account_key=? AND status='AVAILABLE'",
                (now, note, k),
            )
            updated += cur.rowcount
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise
    return updated


def get_stats(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT tier, status, COUNT(*) AS cnt FROM accounts GROUP BY tier, status"
    ).fetchall()
    counts: dict[tuple[str, str], int] = {(r["tier"], r["status"]): int(r["cnt"]) for r in rows}
    out = []
    for key, label, _ in TIERS:
        avail = counts.get((key, "AVAILABLE"), 0)
        used = counts.get((key, "USED"), 0)
        out.append({"tier": key, "label": label, "available": avail, "used": used, "total": avail + used})
    return out


def format_output(rows: list[dict], fmt: str) -> str:
    if not rows:
        return ""
    if fmt == "upas":
        return "\n".join(r["upas"] for r in rows) + "\n"
    return f"\n\n{CARD_SEP}\n\n".join(r["card"] for r in rows) + f"\n\n{CARD_SEP}\n"


def _cmd_stats(conn: sqlite3.Connection) -> int:
    stats = get_stats(conn)
    tot_a = sum(s["available"] for s in stats)
    tot_u = sum(s["used"] for s in stats)
    print(f"{'Tier':<20} {'Avail':>8} {'Used':>8} {'Total':>8}")
    print("-" * 48)
    for s in stats:
        print(f"{s['label']:<20} {s['available']:>8} {s['used']:>8} {s['total']:>8}")
    print("-" * 48)
    print(f"{'TOTAL':<20} {tot_a:>8} {tot_u:>8} {tot_a + tot_u:>8}")
    return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Valid account vault (Amateur..World Collector)")
    ap.add_argument("--db", default=DEFAULT_DB, help=f"SQLite path (default: {DEFAULT_DB})")
    sub = ap.add_subparsers(dest="cmd")

    p_imp = sub.add_parser("import", help="Import full_info files, folders, or .zip archives")
    p_imp.add_argument("paths", nargs="+", help="Files, folders, or .zip paths")

    sub.add_parser("stats", help="Show stock counts per collector tier")

    p_take = sub.add_parser("take", help="Take unused accounts and mark them USED")
    p_take.add_argument("--tier", default="all", help="Tier(s): amateur..world, comma list, or all")
    p_take.add_argument("--limit", type=int, default=None, help="Max accounts to take")
    p_take.add_argument("--format", choices=("card", "upas"), default="card", help="Output format")
    p_take.add_argument("--out", default="", help="Write output to file instead of stdout")
    p_take.add_argument("--note", default="", help="Optional note stored with USED mark")
    p_take.add_argument("--dry-run", action="store_true", help="Preview without marking USED")

    p_used = sub.add_parser("mark-used", help="Manually mark user:pass or file lines as USED")
    p_used.add_argument("items", nargs="+", help="user:pass strings or files")
    p_used.add_argument("--note", default="manual", help="Optional note")

    args = ap.parse_args(argv)
    conn = open_db(args.db)
    try:
        if args.cmd == "import":
            res = import_paths(conn, args.paths)
            print(
                f"files={res['files']} added={res['added']} duplicate={res['duplicate']} "
                f"below_tier={res['below_tier']} advance={res['advance']} invalid={res['invalid']}"
            )
            return 0
        if args.cmd == "take":
            tiers = parse_tiers_arg(args.tier)
            rows = take_accounts(conn, tiers, limit=args.limit, note=args.note, dry_run=args.dry_run)
            out_txt = format_output(rows, args.format)
            if args.out:
                with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(out_txt)
                print(f"taken={len(rows)} dry_run={args.dry_run} -> {args.out}")
            else:
                if out_txt:
                    sys.stdout.write(out_txt)
                print(f"[taken={len(rows)} dry_run={args.dry_run}]", file=sys.stderr)
            return 0
        if args.cmd == "mark-used":
            n = mark_used(conn, args.items, note=args.note)
            print(f"marked_used={n}")
            return 0
        return _cmd_stats(conn)
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
