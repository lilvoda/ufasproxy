"""Combo cleaning and split / per-VPS (1-1) assignment helpers."""

from __future__ import annotations


def clean_combos(raw_text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for ln in (raw_text or "").splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


def split_combos(lines: list[str], vps_weights: dict[str, int]) -> dict[str, list[str]]:
    targets = [(vid, max(1, int(w))) for vid, w in vps_weights.items() if vid]
    if not targets:
        return {}
    total = len(lines)
    total_w = sum(w for _, w in targets)
    out: dict[str, list[str]] = {}
    pos = 0
    for idx, (vid, w) in enumerate(targets):
        if idx == len(targets) - 1:
            out[vid] = lines[pos:]
        else:
            cnt = int(round(total * (w / total_w)))
            cnt = max(0, min(cnt, total - pos))
            out[vid] = lines[pos : pos + cnt]
            pos += cnt
    return out


import re


def _norm_combo_key(u: str, p: str) -> str:
    return f"{u.strip().lower()}:{p}"


_DONE_TS_RE = re.compile(r"\|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?")
_DONE_VALID_RE = re.compile(r"\|[A-Za-z0-9+/=_-]{8,}\|\d+\|[^|]*\Z")
_KNOWN_TAG_SPLIT_RE = re.compile(r"\|(?:ID|Skin|Rank|BANNED|WARN):|\s+\|\s+")


def _extract_upas_pair(fname: str, raw_line: str) -> tuple[str, str] | None:
    """Extract (raw_user, raw_pass) or (single_token, '') from one output/hit line."""
    line = (raw_line or "").strip()
    if not line or line.startswith("#"):
        return None
    base = (fname or "").replace("\\", "/").rsplit("/", 1)[-1]
    if base == "upas":
        up = line
    elif base == ".done_valid.txt":
        ts_matches = list(_DONE_TS_RE.finditer(line))
        if ts_matches or _KNOWN_TAG_SPLIT_RE.search(line):
            return _extract_upas_pair("hit_valid.txt", line)
        up = line
    else:
        ts_matches = list(_DONE_TS_RE.finditer(line))
        m_ts = ts_matches[-1] if ts_matches else None
        if m_ts:
            prefix = line[: m_ts.start()]
            if base == "hit_valid.txt":
                m_val = _DONE_VALID_RE.search(prefix)
                if m_val:
                    up = prefix[: m_val.start()].strip()
                elif prefix.count("|") >= 3:
                    up = prefix.rsplit("|", 3)[0].strip()
                elif "|" in prefix:
                    up = prefix.rsplit("|", 1)[0].strip()
                else:
                    up = prefix.strip()
            elif base in ("hit_2fa.txt", "err.txt"):
                up = prefix.rsplit("|", 1)[0].strip() if "|" in prefix else prefix.strip()
            else:
                if "|BANNED:" in prefix:
                    prefix = prefix.rsplit("|BANNED:", 1)[0]
                up = prefix.strip()
        else:
            head = _KNOWN_TAG_SPLIT_RE.split(line, 1)[0].strip()
            m_val = _DONE_VALID_RE.search(head) if base == "hit_valid.txt" else None
            if m_val:
                up = head[: m_val.start()].strip()
            elif base in ("hit_valid.txt", "hit_2fa.txt", "err.txt") and "|" in head and head == line:
                up = head.split("|", 1)[0].strip()
            else:
                up = head
    if ":" in up:
        cu, cp = up.split(":", 1)
        cu_s, cp_s = cu.strip(), cp.strip()
        if cu_s and cp_s:
            return cu_s, cp_s
        return None
    return (up, "") if up else None


def extract_done_key_from_line(fname: str, raw_line: str) -> str:
    """Extract normalized user:pass key from one output/hit line matching old_browser_vpn.load_done."""
    pair = _extract_upas_pair(fname, raw_line)
    if not pair:
        return ""
    u, p = pair
    return _norm_combo_key(u, p) if p else u.lower()


def extract_recheck_combos(lines: list[str], fname: str = "hit_valid.txt") -> list[str]:
    """Extract deduplicated user:pass combos from result lines for rechecking."""
    seen: set[str] = set()
    out: list[str] = []
    for raw_ln in lines or ():
        pair = _extract_upas_pair(fname, raw_ln)
        if not pair or not pair[1]:
            continue
        u, p = pair
        k = _norm_combo_key(u, p)
        if k in seen:
            continue
        seen.add(k)
        out.append(f"{u}:{p}")
    return out


def extract_done_keys_from_texts(named_texts: dict[str, str]) -> set[str]:
    """Extract normalized user:pass keys completed in result files matching old_browser_vpn.load_done."""
    done: set[str] = set()
    for fname, raw_text in (named_texts or {}).items():
        base = fname.replace("\\", "/").rsplit("/", 1)[-1]
        if base not in ("hit_valid.txt", "hit_2fa.txt", "invalid.txt", ".done_valid.txt"):
            continue
        for raw_ln in (raw_text or "").splitlines():
            key = extract_done_key_from_line(base, raw_ln)
            if key:
                done.add(key)
    return done


def filter_remaining_combos(combo_text: str, done_keys: set[str]) -> tuple[list[str], list[str]]:
    """Return (deduped_input_lines, remaining_unchecked_lines) matching checker normalization."""
    all_lines: list[str] = []
    remaining: list[str] = []
    seen: set[str] = set()
    for raw_ln in (combo_text or "").splitlines():
        s = raw_ln.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        u, p = s.split(":", 1)
        u_s, p_s = u.strip(), p.strip()
        if not u_s or not p_s:
            continue
        k = _norm_combo_key(u_s, p_s)
        if k in seen:
            continue
        seen.add(k)
        canon = f"{u_s}:{p_s}"
        all_lines.append(canon)
        if k not in done_keys:
            remaining.append(canon)
    return all_lines, remaining


def assign_per_vps(per_vps_text: dict[str, str]) -> dict[str, list[str]]:
    return {vid: clean_combos(txt) for vid, txt in per_vps_text.items() if vid}
