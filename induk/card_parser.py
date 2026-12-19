"""Parsers and normalizers for MLBB hit_valid lines and full_info_upas_valid cards."""

from __future__ import annotations

import re

from induk.combo_split import _DONE_TS_RE, _extract_upas_pair

CARD_SEP = "-" * 60

COLLECTOR_TIERS: tuple[tuple[str, str], ...] = (
    ("01_world_collector.txt", "World Collector"),
    ("02_mega_collector.txt", "Mega Collector"),
    ("03_exalted_collector.txt", "Exalted Collector"),
    ("04_renowned_collector.txt", "Renowned Collector"),
    ("05_expert_collector.txt", "Expert Collector"),
    ("06_seasoned_collector.txt", "Seasoned Collector"),
    ("07_junior_collector.txt", "Junior Collector"),
    ("08_amateur_collector.txt", "Amateur Collector"),
    ("09_collector.txt", "Collector (<1k)"),
    ("10_belum_buat_karakter.txt", "No Character"),
    ("99_basic_valid.txt", "Basic Valid (No Full Info)"),
)

AMATEUR_TO_WORLD_BUCKETS: tuple[str, ...] = tuple(k for k, _ in COLLECTOR_TIERS[:8])
COLLECTOR_BUCKET_SET: set[str] = {k for k, _ in COLLECTOR_TIERS}
COLLECTOR_LABEL_MAP: dict[str, str] = dict(COLLECTOR_TIERS)

RANK_GROUPS: tuple[str, ...] = (
    "Mythical Immortal",
    "Mythical Glory",
    "Mythical Honor",
    "Mythic",
    "Legend",
    "Epic",
    "Grandmaster",
    "Master",
    "Elite",
    "Warrior",
    "No Character",
    "Unknown",
)

_CARD_SPLIT_RE = re.compile(r"(?m)^-{40,}[ \t]*$")
_KV_RE = re.compile(r"^\s*([A-Za-z0-9 ]+?)\s*:\s*(.*)$")
_SKIN_INT_RE = re.compile(r"(\d+)")
_HIT_SKIN_RE = re.compile(r"\|Skin:(\d+)")
_HIT_RANK_RE = re.compile(r"\|Rank:([^|\r\n]+)")
_HIT_ID_RE = re.compile(r"\|ID:([^|\r\n]+)")


def split_full_cards(text: str) -> list[str]:
    norm = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    for raw in _CARD_SPLIT_RE.split(norm):
        card = raw.strip()
        if card:
            out.append(card)
    return out


_MYTHIC_LABEL_RE = re.compile(
    r"^(.*?\b)(Mythic|Mythical Honor|Mythical Glory|Mythical Immortal)\s+(\d+)\s*$",
    re.IGNORECASE,
)


def _fix_mythic_boundary_label(rank_str: str) -> str:
    s = (rank_str or "").strip()
    m = _MYTHIC_LABEL_RE.match(s)
    if not m:
        return s
    prefix, st = m.group(1), int(m.group(3))
    if st >= 100:
        tier = "Mythical Immortal"
    elif st >= 50:
        tier = "Mythical Glory"
    elif st >= 25:
        tier = "Mythical Honor"
    else:
        tier = "Mythic"
    return f"{prefix}{tier} {st}"


def normalize_rank_group(rank_str: str) -> str:
    s = (rank_str or "").strip().lower()
    if not s or s == "-":
        return "Unknown"
    if "no character" in s or "no role" in s or "belum" in s:
        return "No Character"
    if "immortal" in s:
        return "Mythical Immortal"
    if "glory" in s:
        return "Mythical Glory"
    if "honor" in s:
        return "Mythical Honor"
    if "mythic" in s:
        return "Mythic"
    if "legend" in s:
        return "Legend"
    if "epic" in s:
        return "Epic"
    if "grandmaster" in s:
        return "Grandmaster"
    if "master" in s:
        return "Master"
    if "elite" in s:
        return "Elite"
    if "warrior" in s:
        return "Warrior"
    return "Unknown"


def normalize_collector_bucket(card_or_tier: str, fallback_bucket: str = "") -> str:
    fb = fallback_bucket.replace("\\", "/").rsplit("/", 1)[-1].strip() if fallback_bucket else ""
    tier_line = ""
    is_no_char = False
    lines = (card_or_tier or "").splitlines()
    if len(lines) <= 1 and "\n" not in (card_or_tier or ""):
        tier_line = (card_or_tier or "").lower()
    else:
        for ln in lines:
            m = _KV_RE.match(ln)
            if not m:
                continue
            k = m.group(1).strip().lower()
            v = m.group(2).strip().lower()
            if k == "collector":
                tier_line = v
            elif k == "nickname" and ("no character created" in v or "- (no role" in v):
                is_no_char = True
            elif k == "role id" and "[advance]" in v:
                is_no_char = True
    if is_no_char or "no character" in tier_line or "no role" in tier_line or "belum" in tier_line:
        return "10_belum_buat_karakter.txt"
    for key, label in COLLECTOR_TIERS[:8]:
        if label.lower() in tier_line:
            return key
    if "collector" in tier_line:
        return "09_collector.txt"
    if fb in COLLECTOR_BUCKET_SET:
        return fb
    return "99_basic_valid.txt"


def extract_upas_from_card(card: str) -> tuple[str, str] | None:
    for ln in (card or "").splitlines():
        m = _KV_RE.match(ln)
        if not m:
            continue
        k = m.group(1).strip().lower()
        if k in ("account", "upas"):
            val = m.group(2).strip()
            if ":" in val:
                cu, cp = val.split(":", 1)
                cu_s, cp_s = cu.strip(), cp.strip()
                if cu_s and cp_s:
                    return f"{cu_s.lower()}:{cp_s}", f"{cu_s}:{cp_s}"
    return None


def parse_full_card(card: str, *, fallback_bucket: str = "", source_folder: str = "") -> dict | None:
    """Parse one format_full_card block into structured metadata for Bank indexing & filtering."""
    up_res = extract_upas_from_card(card)
    if not up_res:
        return None
    norm_key, upas = up_res
    fields: dict[str, str] = {}
    section = ""
    for ln in card.splitlines():
        stripped = ln.strip()
        if not stripped:
            continue
        if stripped in ("IDENTITY", "BINDS (UNMASKED)", "WALLET", "RANK", "HERO & SKIN"):
            section = stripped
            continue
        m = _KV_RE.match(ln)
        if not m:
            continue
        key = m.group(1).strip()
        val = m.group(2).strip()
        scoped_key = f"{section}.{key}" if section and key in ("Now", "Max") else key
        fields[scoped_key] = val

    status_s = fields.get("STATUS", "")
    not_banned = 0 if "[BANNED]" in status_s.upper() else 1
    nick = fields.get("Nickname", "")
    role_id = fields.get("Role ID", "")
    nick_low = nick.lower()
    role_low = role_id.strip().lower()
    if role_low in ("no character created", "no character", "-"):
        role_id = ""
    no_char = (
        "no character created" in nick_low
        or "- (no role" in nick_low
        or (role_low == "no character created" and "RANK.Now" not in fields and "Collector" not in fields)
        or ("RANK.Now" not in fields and "Collector" not in fields and not role_id)
    )
    advance_only = "[ADVANCE]" in role_id.upper()

    rank_now_raw = "No Character" if no_char else _fix_mythic_boundary_label(fields.get("RANK.Now", fields.get("Now", "")))
    rank_max_raw = "No Character" if no_char else _fix_mythic_boundary_label(fields.get("RANK.Max", fields.get("Max", "")))
    lvl_m = _SKIN_INT_RE.search(fields.get("Level", ""))
    level_n = int(lvl_m.group(1)) if lvl_m else 0
    if not no_char and level_n >= 1:
        if rank_now_raw.lower() in ("", "unknown", "-"):
            rank_now_raw = "Warrior III"
        if rank_max_raw.lower() in ("", "unknown", "-"):
            rank_max_raw = rank_now_raw
    collector_raw = "No Character" if (no_char or advance_only) else fields.get("Collector", "")
    if no_char or advance_only:
        collector_bucket = "10_belum_buat_karakter.txt"
    else:
        collector_bucket = normalize_collector_bucket(collector_raw, fallback_bucket=fallback_bucket)

    m_skin = _SKIN_INT_RE.search(fields.get("Skin", ""))
    skin_count = int(m_skin.group(1)) if m_skin else 0
    has_mt_email = "@" in fields.get("Moonton", "")
    fa_val = fields.get("2FA", "").strip().upper()
    fa_active = 1 if (fa_val in ("ACTIVE", "AKTIF") or has_mt_email) else 0
    # Valid (no 2FA / email moonton gada): Moonton + 2FA fields present, 2FA INACTIVE, and no '@' email bound
    unbind_clean = 1 if ("Moonton" in fields and "2FA" in fields and not fa_active) else 0

    return {
        "norm_key": norm_key,
        "upas": upas,
        "status": "2fa" if fa_active else "valid",
        "collector_bucket": collector_bucket,
        "collector_raw": collector_raw or COLLECTOR_LABEL_MAP.get(collector_bucket, ""),
        "rank_now": rank_now_raw,
        "rank_now_group": normalize_rank_group(rank_now_raw),
        "rank_max": rank_max_raw,
        "rank_max_group": normalize_rank_group(rank_max_raw),
        "skin_count": skin_count,
        "nick": nick,
        "role_id": role_id,
        "fa_active": fa_active,
        "unbind_clean": unbind_clean,
        "not_banned": not_banned,
        "full_card": card.strip(),
        "hit_line": "",
        "source_folder": source_folder,
    }


def parse_hit_valid_line(raw_line: str, *, source_folder: str = "") -> dict | None:
    """Parse a compact hit_valid.txt line as a fallback Bank record when full_card is absent."""
    pair = _extract_upas_pair("hit_valid.txt", raw_line)
    if not pair or not pair[1]:
        return None
    u, p = pair
    norm_key = f"{u.lower()}:{p}"
    upas = f"{u}:{p}"
    ts_matches = list(_DONE_TS_RE.finditer(raw_line or ""))
    meta_tail = (raw_line or "")[ts_matches[-1].end() :] if ts_matches else ""
    m_skin = _HIT_SKIN_RE.search(meta_tail)
    m_rank = _HIT_RANK_RE.search(meta_tail)
    m_id = _HIT_ID_RE.search(meta_tail)
    rank_raw = _fix_mythic_boundary_label(m_rank.group(1).strip()) if m_rank else ""
    return {
        "norm_key": norm_key,
        "upas": upas,
        "status": "valid",
        "collector_bucket": "99_basic_valid.txt",
        "collector_raw": COLLECTOR_LABEL_MAP["99_basic_valid.txt"],
        "rank_now": rank_raw,
        "rank_now_group": normalize_rank_group(rank_raw),
        "rank_max": rank_raw,
        "rank_max_group": normalize_rank_group(rank_raw),
        "skin_count": int(m_skin.group(1)) if m_skin else 0,
        "nick": "",
        "role_id": m_id.group(1).strip() if m_id else "",
        "fa_active": 0,
        "unbind_clean": 0,
        "not_banned": 1,
        "full_card": "",
        "hit_line": raw_line.strip(),
        "source_folder": source_folder,
    }


def parse_hit_2fa_line(raw_line: str, *, source_folder: str = "") -> dict | None:
    """Parse a hit_2fa.txt / OTP line into a 2FA Bank record."""
    pair = _extract_upas_pair("hit_2fa.txt", raw_line)
    if not pair or not pair[1]:
        return None
    u, p = pair
    return {
        "norm_key": f"{u.lower()}:{p}",
        "upas": f"{u}:{p}",
        "status": "2fa",
        "collector_bucket": "99_basic_valid.txt",
        "collector_raw": COLLECTOR_LABEL_MAP["99_basic_valid.txt"],
        "rank_now": "",
        "rank_now_group": "Unknown",
        "rank_max": "",
        "rank_max_group": "Unknown",
        "skin_count": 0,
        "nick": "",
        "role_id": "",
        "fa_active": 1,
        "unbind_clean": 0,
        "not_banned": 1,
        "full_card": "",
        "hit_line": raw_line.strip(),
        "source_folder": source_folder,
    }


def rc_sort_key(fd: str) -> tuple[str, str]:
    """Chronological sort key for rc_* / recheck_* folder names across nodes."""
    m_full = re.search(r"(\d{8}_\d{6})", fd or "")
    if m_full:
        return (m_full.group(1), fd)
    m = re.search(r"(\d{4}_\d{6})", fd or "")
    return (m.group(1) if m else "", fd)


def _is_rich_collector(b: str) -> bool:
    return bool(b) and b not in ("99_basic_valid.txt", "10_belum_buat_karakter.txt")


def merge_bank_records(existing: dict | None, incoming: dict, *, prefer_newer: bool = False) -> dict:
    """Merge incoming card/hit record into existing cleanly without downgrading richness."""
    if not existing:
        return dict(incoming)
    merged = dict(existing)
    ex_fd = str(existing.get("source_folder") or "")
    inc_fd = str(incoming.get("source_folder") or "")
    ex_is_rc = ex_fd.startswith(("rc_", "recheck_"))
    inc_is_rc = inc_fd.startswith(("rc_", "recheck_"))
    effective_newer = bool(prefer_newer) and not (ex_is_rc and inc_is_rc and rc_sort_key(inc_fd) < rc_sort_key(ex_fd))

    has_full_inc = bool(incoming.get("full_card"))
    has_full_ex = bool(existing.get("full_card"))
    inc_b = str(incoming.get("collector_bucket") or "99_basic_valid.txt")
    ex_b = str(existing.get("collector_bucket") or "99_basic_valid.txt")
    inc_skins = int(incoming.get("skin_count") or 0)
    ex_skins = int(existing.get("skin_count") or 0)

    replace_card = False
    if has_full_inc:
        if not has_full_ex:
            replace_card = True
        elif effective_newer and (_is_rich_collector(inc_b) or not _is_rich_collector(ex_b)):
            replace_card = True
        elif inc_b < ex_b:
            replace_card = True
        elif inc_b == ex_b:
            # Atomic full-card replacement when newer card has ban, 2FA change, bind change, or higher skins
            if (
                int(incoming.get("not_banned", 1)) == 0 and int(existing.get("not_banned", 1)) == 1
            ) or inc_skins > ex_skins or (
                len(str(incoming.get("full_card") or "")) > len(str(existing.get("full_card") or ""))
            ):
                replace_card = True

    if replace_card:
        for k in ("upas", "fa_active", "unbind_clean", "not_banned", "full_card"):
            if incoming.get(k) not in (None, ""):
                merged[k] = incoming[k]
        if _is_rich_collector(inc_b) or not _is_rich_collector(ex_b):
            merged["collector_bucket"] = inc_b
            merged["collector_raw"] = incoming.get("collector_raw") or merged.get("collector_raw", "")
        if inc_skins > 0 or ex_skins == 0:
            merged["skin_count"] = max(inc_skins, ex_skins) if not effective_newer else inc_skins
        if str(incoming.get("rank_now_group") or "Unknown") not in ("Unknown", "No Character") or str(merged.get("rank_now_group") or "Unknown") in ("Unknown", "No Character"):
            if incoming.get("rank_now"):
                merged["rank_now"] = incoming["rank_now"]
            if incoming.get("rank_now_group"):
                merged["rank_now_group"] = incoming["rank_now_group"]
        if str(incoming.get("rank_max_group") or "Unknown") not in ("Unknown", "No Character") or str(merged.get("rank_max_group") or "Unknown") in ("Unknown", "No Character"):
            if incoming.get("rank_max"):
                merged["rank_max"] = incoming["rank_max"]
            if incoming.get("rank_max_group"):
                merged["rank_max_group"] = incoming["rank_max_group"]
        for k in ("nick", "role_id"):
            if incoming.get(k) and (effective_newer or not merged.get(k)):
                merged[k] = incoming[k]
        if inc_fd:
            merged["source_folder"] = inc_fd
    else:
        if inc_skins > ex_skins and not has_full_ex:
            merged["skin_count"] = inc_skins
        if str(merged.get("rank_now_group") or "Unknown") in ("Unknown", "No Character") and str(incoming.get("rank_now_group") or "Unknown") not in ("Unknown", "No Character"):
            merged["rank_now"] = incoming.get("rank_now", "")
            merged["rank_now_group"] = incoming["rank_now_group"]
        if str(merged.get("rank_max_group") or "Unknown") in ("Unknown", "No Character") and str(incoming.get("rank_max_group") or "Unknown") not in ("Unknown", "No Character"):
            merged["rank_max"] = incoming.get("rank_max", "")
            merged["rank_max_group"] = incoming["rank_max_group"]
        if not merged.get("nick") and incoming.get("nick"):
            merged["nick"] = incoming["nick"]
        if not merged.get("role_id") and incoming.get("role_id"):
            merged["role_id"] = incoming["role_id"]
        if merged.get("collector_bucket") == "99_basic_valid.txt" and inc_b != "99_basic_valid.txt":
            merged["collector_bucket"] = inc_b
            merged["collector_raw"] = incoming.get("collector_raw", "")

    inc_status = str(incoming.get("status") or ("2fa" if incoming.get("fa_active") else "valid"))
    ex_status = str(existing.get("status") or "valid")
    if effective_newer:
        merged["status"] = inc_status
        if inc_fd:
            merged["source_folder"] = inc_fd
        if inc_status == "valid":
            merged["fa_active"] = int(incoming.get("fa_active") or 0)
            merged["unbind_clean"] = int(incoming.get("unbind_clean") or (0 if replace_card else existing.get("unbind_clean") or 0)) if not merged["fa_active"] else 0
    elif inc_status == "2fa" and (not ex_is_rc or (inc_fd and inc_fd == ex_fd)):
        # All 2FA/OTP accounts belong in 2FA Bank unless a newer recheck cleared them
        merged["status"] = "2fa"
    else:
        merged["status"] = ex_status

    if merged["status"] == "2fa":
        merged["fa_active"] = 1
        merged["unbind_clean"] = 0

    inc_hl = str(incoming.get("hit_line") or "").strip()
    ex_hl = str(merged.get("hit_line") or "").strip()
    if inc_hl:
        inc_tagged = "|ID:" in inc_hl or "|Skin:" in inc_hl
        ex_tagged = "|ID:" in ex_hl or "|Skin:" in ex_hl
        if not ex_hl or effective_newer or (inc_tagged and not ex_tagged) or (inc_tagged == ex_tagged and len(inc_hl) > len(ex_hl)):
            merged["hit_line"] = inc_hl
    if not merged.get("source_folder") and inc_fd:
        merged["source_folder"] = inc_fd
    return merged
