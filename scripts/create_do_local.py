"""Standalone local DigitalOcean droplet creator with per-account & global cooldowns.

Runs directly on the local PC (not Induk) using only the Python standard library.
Default pacing:
  - Per-account cooldown : 30-60 min (1800-3600s) randomized between droplets on the same API key
  - Global spacing       : 15 min (900s +/- 10% jitter) between droplets across different API keys
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_PUBKEY = _REPO_ROOT / "induk_data" / "do_ssh_ed25519.pub"
_DEFAULT_OUT = _REPO_ROOT / "induk_data" / "created_droplets.txt"
_DEFAULT_INDUK_URL = "https://veil-store.web.id"
_DEFAULT_API_KEY_FILE = _REPO_ROOT / "induk_data" / "induk_api_key.txt"
_DEFAULT_REPLACED = _REPO_ROOT / "induk_data" / "replaced_ips.txt"
_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?\Z")


def parse_tokens_text(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw_ln in (text or "").splitlines():
        ln = raw_ln.split("#", 1)[0].strip()
        if not ln:
            continue
        for part in re.split(r"[\s,]+", ln):
            t = part.strip()
            if t and len(t) >= 10 and t not in seen:
                seen.add(t)
                out.append(t)
    return out


def do_api_call(token: str, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"https://api.digitalocean.com/v2{path}",
        data=data,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=25.0) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return int(getattr(resp, "status", 200)), (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", "replace")
        try:
            return int(he.code), json.loads(raw)
        except Exception:
            return int(he.code), {"message": raw[:200]}
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return 0, {"message": str(exc)[:200]}


def pick_next_account(
    accounts: list[dict[str, Any]],
    now: float,
    global_next_t: float,
    last_acct_idx: int,
    rng: random.Random | None = None,
) -> tuple[dict[str, Any] | None, float]:
    """Select the next eligible account and absolute timestamp when it may create."""
    r = rng or random
    eligible = [a for a in accounts if not a.get("dead") and int(a.get("remaining") or 0) > 0]
    if not eligible:
        return None, now

    scored: list[tuple[float, dict[str, Any]]] = []
    for a in eligible:
        ready_t = max(now, global_next_t, float(a.get("next_allowed_at") or 0.0))
        scored.append((ready_t, a))

    min_t = min(t for t, _ in scored)
    # Prefer accounts ready at min_t (within 1s), avoiding repeating last_acct_idx when possible.
    near = [(t, a) for t, a in scored if t <= min_t + 1.0]
    non_repeat = [(t, a) for t, a in near if a["idx"] != last_acct_idx]
    pool = non_repeat or near
    r.shuffle(pool)
    pool.sort(key=lambda item: (-int(item[1].get("remaining") or 0), item[0]))
    ready_t, chosen = pool[0]
    return chosen, ready_t


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _fmt_dur(secs: float) -> str:
    s = max(0, int(round(secs)))
    m, rem = divmod(s, 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h{m:02d}m{rem:02d}s"
    if m:
        return f"{m}m{rem:02d}s"
    return f"{rem}s"


def _sync_ssh_key(
    token: str,
    pub_key: str,
    api_fn: Callable[[str, str, str, dict | None], tuple[int, dict]],
) -> list[object]:
    if not pub_key:
        return []
    sig = pub_key.strip().split()[:2]
    st_k, d_k = api_fn(token, "GET", "/account/keys?per_page=200", None)
    if 200 <= st_k < 300:
        for item in (d_k or {}).get("ssh_keys") or []:
            if isinstance(item, dict) and str(item.get("public_key") or "").strip().split()[:2] == sig and item.get("id") is not None:
                return [item["id"]]
    st_ak, d_ak = api_fn(token, "POST", "/account/keys", {"name": "ufasproxy-induk", "public_key": pub_key})
    if 200 <= st_ak < 300 and isinstance((d_ak or {}).get("ssh_key"), dict) and d_ak["ssh_key"].get("id") is not None:
        return [d_ak["ssh_key"]["id"]]
    return []


def run_local_create(
    tokens: list[str],
    *,
    count: int = 0,
    region: str = "sgp1",
    size: str = "s-4vcpu-8gb-intel",
    image: str = "ubuntu-22-04-x64",
    prefix: str = "sgp-4c8g-intel",
    per_acct_min_s: float = 1800.0,
    per_acct_max_s: float = 3600.0,
    global_gap_s: float = 900.0,
    pub_key: str = "",
    out_path: Path | None = None,
    check_only: bool = False,
    api_fn: Callable[[str, str, str, dict | None], tuple[int, dict]] = do_api_call,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.time,
    rng: random.Random | None = None,
) -> list[dict[str, Any]]:
    r = rng or random
    if per_acct_max_s < per_acct_min_s:
        per_acct_max_s = per_acct_min_s
    for lbl, val in (("region", region), ("size", size), ("image", image), ("prefix", prefix)):
        if not _SLUG_RE.match(val):
            raise ValueError(f"Invalid {lbl}: {val!r}")

    accounts: list[dict[str, Any]] = []
    for idx, tok in enumerate(tokens, 1):
        st_a, d_a = api_fn(tok, "GET", "/account", None)
        acc = (d_a or {}).get("account") or {}
        status = str(acc.get("status") or "").lower()
        email = str(acc.get("email") or f"acct#{idx}")
        limit = int(acc.get("droplet_limit") or 0)
        if not (200 <= st_a < 300) or status != "active":
            msg = str(acc.get("status_message") or (d_a or {}).get("message") or f"HTTP {st_a}")
            _log(f"SKIP Key#{idx} ({email}): status={status or st_a} ({msg[:100]})")
            continue
        st_d, d_d = api_fn(tok, "GET", "/droplets?per_page=200", None)
        drs = (d_d or {}).get("droplets") or [] if (200 <= st_d < 300) else []
        rem = max(0, limit - len(drs)) if limit > 0 else 10
        names = {str(d.get("name") or "").strip().lower() for d in drs if isinstance(d, dict)}
        _log(f"OK   Key#{idx} ({email}): status=active existing={len(drs)}/{limit or '?'} remaining={rem}")
        accounts.append({
            "idx": idx,
            "token": tok,
            "email": email,
            "limit": limit,
            "existing": len(drs),
            "remaining": rem,
            "names": names,
            "key_ids": [],
            "next_allowed_at": 0.0,
            "dead": False,
        })

    total_rem = sum(a["remaining"] for a in accounts)
    _log(f"Active accounts: {len(accounts)}/{len(tokens)} | Total remaining quota: {total_rem}")
    if check_only or not accounts or total_rem <= 0:
        return []

    target_count = min(count, total_rem) if count > 0 else total_rem
    user_data = (
        f"#cloud-config\nssh_pwauth: false\nssh_authorized_keys:\n  - {pub_key.strip()}\n"
        if pub_key.strip()
        else ""
    )
    if pub_key.strip():
        for a in accounts:
            a["key_ids"] = _sync_ssh_key(a["token"], pub_key.strip(), api_fn)
            _log(f"SSH key ready for Key#{a['idx']} ({a['email']}): key_ids={a['key_ids'] or 'cloud-init'}")

    created: list[dict[str, Any]] = []
    global_next_t = 0.0
    last_acct_idx = -1
    seq = 0

    while len(created) < target_count:
        now = clock_fn()
        acct, ready_t = pick_next_account(accounts, now, global_next_t, last_acct_idx, rng=r)
        if acct is None:
            _log("No remaining active accounts with quota; stopping.")
            break
        wait_s = max(0.0, ready_t - now)
        if wait_s > 0.0:
            eta = time.strftime("%H:%M:%S", time.localtime(now + wait_s))
            _log(f"Waiting {_fmt_dur(wait_s)} (until {eta}) before droplet {len(created) + 1}/{target_count} [Key#{acct['idx']} {acct['email']}]...")
            sleep_fn(wait_s)

        seq += 1
        d_name = f"{prefix}-{seq}-{secrets.token_hex(2)}"[:63].strip("-")
        while d_name in acct["names"]:
            d_name = f"{prefix}-{seq}-{secrets.token_hex(2)}"[:63].strip("-")
        acct["names"].add(d_name)

        payload: dict[str, Any] = {
            "name": d_name,
            "region": region,
            "size": size,
            "image": image,
            "ipv6": True,
            "backups": False,
        }
        if user_data:
            payload["user_data"] = user_data
        if acct["key_ids"]:
            payload["ssh_keys"] = acct["key_ids"]

        _log(f"Creating ({len(created) + 1}/{target_count}) {d_name} ({size} @ {region}) [Key#{acct['idx']} {acct['email']}]...")
        st_c, d_c = api_fn(acct["token"], "POST", "/droplets", payload)
        if not (200 <= st_c < 300) or not isinstance((d_c or {}).get("droplet"), dict):
            msg = str((d_c or {}).get("message") or f"HTTP {st_c}")
            _log(f"ERROR Key#{acct['idx']} ({acct['email']}): HTTP {st_c} {msg}")
            if st_c in (401, 403, 422) or any(w in msg.lower() for w in ("lock", "suspend", "restrict")):
                acct["dead"] = True
                _log(f"Marked Key#{acct['idx']} ({acct['email']}) inactive; continuing with remaining keys.")
            continue

        dr = d_c["droplet"]
        did = dr.get("id")
        done_t = clock_fn()
        acct["remaining"] = max(0, int(acct["remaining"]) - 1)
        acct_cd = r.uniform(per_acct_min_s, per_acct_max_s) if per_acct_max_s > 0 else 0.0
        acct["next_allowed_at"] = done_t + acct_cd
        g_cd = r.uniform(global_gap_s * 0.9, global_gap_s * 1.1) if global_gap_s >= 10 else global_gap_s
        global_next_t = done_t + g_cd
        last_acct_idx = acct["idx"]

        ip = ""
        for _ in range(40):
            st_g, d_g = api_fn(acct["token"], "GET", f"/droplets/{did}", None)
            if 200 <= st_g < 300 and isinstance((d_g or {}).get("droplet"), dict):
                info = d_g["droplet"]
                if info.get("status") == "active":
                    for v4 in (info.get("networks") or {}).get("v4") or []:
                        if isinstance(v4, dict) and v4.get("type") == "public" and v4.get("ip_address"):
                            ip = str(v4["ip_address"])
                            break
                    if ip:
                        break
            sleep_fn(3.0)

        ready_ts = clock_fn()
        rec = {
            "id": did,
            "name": d_name,
            "ip": ip,
            "user": "root",
            "auth": "ssh_key" if (pub_key.strip() or acct["key_ids"]) else "password",
            "account": acct["email"],
            "acct_idx": acct["idx"],
            "acct_cd_s": round(acct_cd, 1),
            "ready_at": ready_ts,
        }
        created.append(rec)
        _log(f"READY {d_name} -> {ip or 'NO_IP'} (Key#{acct['idx']} next cooldown {_fmt_dur(acct_cd)})")
        if out_path is not None and ip:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(f"{ip} | root | {rec['auth']} | {d_name} | {acct['email']} | {int(ready_ts)}\n")

    return created


def parse_droplet_line(line: str) -> dict[str, Any] | None:
    ln = (line or "").strip()
    if not ln or ln.startswith("#"):
        return None
    parts = [p.strip() for p in ln.split("|")]
    if not parts or not parts[0]:
        return None
    ip = parts[0]
    created_at: float | None = None
    if len(parts) >= 6 and parts[5]:
        try:
            created_at = float(parts[5])
        except ValueError:
            created_at = None
    return {
        "ip": ip,
        "user": parts[1] if len(parts) >= 2 else "root",
        "auth": parts[2] if len(parts) >= 3 else "",
        "name": parts[3] if len(parts) >= 4 else "",
        "email": parts[4] if len(parts) >= 5 else "",
        "created_at": created_at,
    }


def induk_api_call(
    base_url: str,
    api_key: str,
    method: str,
    path: str,
    payload: dict | None = None,
) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=data,
        headers={
            "X-API-Key": api_key,
            "User-Agent": "ufasproxy-local/1.0",
            "Content-Type": "application/json",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=25.0) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return int(getattr(resp, "status", 200)), (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", "replace")
        try:
            return int(he.code), json.loads(raw)
        except Exception:
            return int(he.code), {"detail": raw[:200]}
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return 0, {"detail": str(exc)[:200]}


def pick_next_offline_vps(
    nodes: list[dict[str, Any]],
    skip_vids: set[str] | None = None,
) -> tuple[str, bool] | None:
    skipped = skip_vids or set()
    candidates: list[dict[str, Any]] = []
    for n in nodes:
        if not isinstance(n, dict):
            continue
        vid = str(n.get("vps_id") or "").strip()
        if not vid or vid in skipped:
            continue
        if str(n.get("effective_state") or "").upper() != "OFFLINE":
            continue
        if "win" in str(n.get("os_info") or "").lower():
            continue
        candidates.append(n)
    if not candidates:
        return None
    candidates.sort(key=lambda item: str(item.get("vps_id") or ""))
    chosen = candidates[0]
    vid = str(chosen["vps_id"]).strip()
    prog = (chosen.get("telemetry") or {}).get("progress") or {}
    checked = int(prog.get("checked") or 0)
    total = int(prog.get("total") or 0)
    finished_idle = str(chosen.get("state") or "").upper() == "IDLE" and total > 0 and checked >= total
    return vid, (not finished_idle)


def replace_next_offline_vps(
    ip: str,
    *,
    induk_url: str,
    api_key: str,
    induk_fn: Callable[[str, str, str, str, dict | None], tuple[int, dict]] = induk_api_call,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.time,
    poll_interval_s: float = 5.0,
    poll_timeout_s: float = 420.0,
) -> tuple[str, str, str]:
    st_v, d_v = induk_fn(induk_url, api_key, "GET", "/api/v1/vps", None)
    if not (200 <= st_v < 300):
        msg = str((d_v or {}).get("detail") or (d_v or {}).get("message") or f"HTTP {st_v}")
        return "retry", "", f"list vps failed: {msg}"
    nodes = (d_v or {}).get("nodes") or []
    picked = pick_next_offline_vps(nodes)
    if picked is None:
        return "retry", "", "no offline Linux VPS remaining"
    vid, auto_resume = picked
    _log(f"Replacing offline VPS {vid} -> {ip} (auto_resume={auto_resume})...")
    payload = {
        "host": ip,
        "port": 22,
        "username": "root",
        "use_induk_ssh_key": True,
        "auto_resume": auto_resume,
    }
    st_r, d_r = induk_fn(induk_url, api_key, "POST", f"/api/v1/vps/{vid}/replace", payload)
    if st_r == 0 or st_r >= 500:
        msg = str((d_r or {}).get("detail") or (d_r or {}).get("message") or f"HTTP {st_r}")
        return "retry", vid, f"replace call failed: {msg}"
    if not (200 <= st_r < 300):
        msg = str((d_r or {}).get("detail") or (d_r or {}).get("message") or f"HTTP {st_r}")
        return "error", vid, f"replace rejected: {msg}"

    deadline = clock_fn() + poll_timeout_s
    while clock_fn() < deadline:
        sleep_fn(poll_interval_s)
        st_l, d_l = induk_fn(induk_url, api_key, "GET", f"/api/v1/vps/provision/{vid}/logs", None)
        if not (200 <= st_l < 300):
            continue
        p_status = str((d_l or {}).get("status") or "").lower()
        lines = (d_l or {}).get("lines") or []
        last_line = str(lines[-1]).strip() if lines else ""
        if p_status == "ok":
            return "ok", vid, last_line or "Ready"
        if p_status == "error":
            return "error", vid, last_line or "provision failed"
    return "error", vid, f"timeout after {int(poll_timeout_s)}s"


def _load_handled_ips(replaced_path: Path) -> set[str]:
    if not replaced_path.is_file():
        return set()
    handled: set[str] = set()
    for ln in replaced_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        raw = ln.strip()
        if not raw or raw.startswith("#"):
            continue
        ip = raw.split("|", 1)[0].strip()
        if ip:
            handled.add(ip)
    return handled


def run_watch_replace(
    droplets_path: Path,
    replaced_path: Path,
    *,
    replace_delay_s: float = 600.0,
    induk_url: str = _DEFAULT_INDUK_URL,
    api_key: str = "",
    poll_s: float = 5.0,
    max_cycles: int = 0,
    stop_event: threading.Event | None = None,
    drain_pending: bool = True,
    induk_fn: Callable[[str, str, str, str, dict | None], tuple[int, dict]] = induk_api_call,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.time,
) -> list[dict[str, Any]]:
    handled = _load_handled_ips(replaced_path)
    seen_at: dict[str, float] = {}
    logged_wait: set[str] = set()
    results: list[dict[str, Any]] = []
    cycles = 0

    while True:
        now = clock_fn()
        pending: list[dict[str, Any]] = []
        if droplets_path.is_file():
            try:
                file_mtime = droplets_path.stat().st_mtime
            except OSError:
                file_mtime = now
            for raw_ln in droplets_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                rec = parse_droplet_line(raw_ln)
                if rec is None:
                    continue
                ip = rec["ip"]
                if ip in handled:
                    continue
                created_at = rec["created_at"]
                if created_at is None:
                    if ip not in seen_at:
                        seen_at[ip] = file_mtime if cycles == 0 else now
                    created_at = seen_at[ip]
                due_at = created_at + max(0.0, replace_delay_s)
                rec["created_at"] = created_at
                rec["due_at"] = due_at
                pending.append(rec)

        for rec in pending:
            ip = rec["ip"]
            now = clock_fn()
            rem = rec["due_at"] - now
            if rem > 0.0:
                if ip not in logged_wait:
                    eta = time.strftime("%H:%M:%S", time.localtime(rec["due_at"]))
                    _log(f"Queued {ip} ({rec['name'] or '-'}) for auto-replace in {_fmt_dur(rem)} (at {eta})")
                    logged_wait.add(ip)
                continue
            outcome, vid, detail = replace_next_offline_vps(
                ip,
                induk_url=induk_url,
                api_key=api_key,
                induk_fn=induk_fn,
                sleep_fn=sleep_fn,
                clock_fn=clock_fn,
            )
            if outcome in ("ok", "error"):
                clean_detail = detail.replace("\r", " ").replace("\n", " ").strip()
                replaced_path.parent.mkdir(parents=True, exist_ok=True)
                with open(replaced_path, "a", encoding="utf-8", newline="\n") as fh:
                    fh.write(f"{ip} | {vid or '-'} | {outcome} | {clean_detail}\n")
                handled.add(ip)
                _log(f"REPLACE {outcome.upper()} {ip} -> {vid or '-'} ({clean_detail})")
                results.append({"ip": ip, "vps_id": vid, "outcome": outcome, "detail": clean_detail})
            else:
                _log(f"RETRY {ip} ({vid or '-'}): {detail}")

        cycles += 1
        if max_cycles > 0 and cycles >= max_cycles:
            break
        if stop_event is not None and stop_event.is_set() and (not drain_pending or not pending):
            break
        sleep_fn(poll_s)

    return results


def _load_induk_api_key(key_file: str) -> str:
    env_key = os.environ.get("INDUK_API_KEY", "").strip()
    if env_key:
        return env_key
    if key_file and os.path.isfile(key_file):
        return Path(key_file).read_text(encoding="utf-8").strip()
    return ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Create DigitalOcean droplets locally with per-account (30-60m) and global (15m) pacing.")
    ap.add_argument("--tokens-file", type=str, default="", help="Path to file with DO API tokens (1 per line). If omitted, prompts interactively.")
    ap.add_argument("--count", type=int, default=0, help="Total droplets to create (0 = use total remaining quota).")
    ap.add_argument("--per-acct-min", type=float, default=1800.0, help="Min seconds between creates on SAME account (default 1800 = 30m).")
    ap.add_argument("--per-acct-max", type=float, default=3600.0, help="Max seconds between creates on SAME account (default 3600 = 60m).")
    ap.add_argument("--global-gap", type=float, default=900.0, help="Min seconds between creates across DIFFERENT accounts (default 900 = 15m).")
    ap.add_argument("--region", type=str, default="sgp1")
    ap.add_argument("--size", type=str, default="s-4vcpu-8gb-intel")
    ap.add_argument("--image", type=str, default="ubuntu-22-04-x64")
    ap.add_argument("--prefix", type=str, default="sgp-4c8g-intel")
    ap.add_argument("--pubkey-file", type=str, default=str(_DEFAULT_PUBKEY), help="SSH public key injected into droplets (default: Induk do_ssh_ed25519.pub).")
    ap.add_argument("--out", type=str, default=str(_DEFAULT_OUT), help="File to append active droplet IPs as they become ready.")
    ap.add_argument("--check-only", action="store_true", help="Only check account status and remaining quota.")
    ap.add_argument("--auto-replace", action="store_true", help="Auto-replace next offline Linux VPS on Induk after each created droplet waits --replace-delay.")
    ap.add_argument("--watch-replace", action="store_true", help="Watch --out file and auto-replace offline Linux VPSes without prompting for DO tokens.")
    ap.add_argument("--replace-delay", type=float, default=600.0, help="Seconds to wait after droplet ready before replacing (default 600 = 10m).")
    ap.add_argument("--induk-url", type=str, default=_DEFAULT_INDUK_URL, help="Induk base URL for auto-replace API calls.")
    ap.add_argument("--induk-api-key-file", type=str, default=str(_DEFAULT_API_KEY_FILE), help="File containing INDUK_API_KEY (used if env var not set).")
    ap.add_argument("--replaced-file", type=str, default=str(_DEFAULT_REPLACED), help="File tracking replaced droplet IPs.")
    args = ap.parse_args(argv)

    out_p = Path(args.out) if args.out else _DEFAULT_OUT
    replaced_p = Path(args.replaced_file) if args.replaced_file else _DEFAULT_REPLACED
    replace_delay_s = max(0.0, float(args.replace_delay))

    if args.watch_replace:
        api_key = _load_induk_api_key(args.induk_api_key_file)
        if not api_key:
            print("ERROR: INDUK_API_KEY not found in env or --induk-api-key-file.", file=sys.stderr)
            return 1
        _log(f"Watching {out_p} (delay={_fmt_dur(replace_delay_s)}, induk={args.induk_url}, state={replaced_p})")
        try:
            run_watch_replace(
                out_p,
                replaced_p,
                replace_delay_s=replace_delay_s,
                induk_url=args.induk_url,
                api_key=api_key,
            )
        except KeyboardInterrupt:
            _log("Watcher stopped.")
        return 0

    watcher_stop: threading.Event | None = None
    watcher_thread: threading.Thread | None = None
    if args.auto_replace and not args.check_only:
        api_key = _load_induk_api_key(args.induk_api_key_file)
        if not api_key:
            print("ERROR: INDUK_API_KEY not found in env or --induk-api-key-file.", file=sys.stderr)
            return 1
        watcher_stop = threading.Event()
        watcher_thread = threading.Thread(
            target=run_watch_replace,
            args=(out_p, replaced_p),
            kwargs={
                "replace_delay_s": replace_delay_s,
                "induk_url": args.induk_url,
                "api_key": api_key,
                "stop_event": watcher_stop,
                "drain_pending": True,
            },
            daemon=True,
        )
        watcher_thread.start()
        _log(f"Auto-replace watcher started (delay={_fmt_dur(replace_delay_s)}, induk={args.induk_url})")

    if args.tokens_file:
        raw_tok = Path(args.tokens_file).read_text(encoding="utf-8")
    else:
        print("Paste DO API token(s) (1 per line), lalu tekan Enter 2x:", flush=True)
        lines: list[str] = []
        while True:
            try:
                ln = input()
            except EOFError:
                break
            if not ln.strip():
                if lines:
                    break
                continue
            lines.append(ln)
        raw_tok = "\n".join(lines)

    tokens = parse_tokens_text(raw_tok)
    if not tokens:
        print("ERROR: No valid DO tokens provided.", file=sys.stderr)
        return 1

    pub_key = ""
    if args.pubkey_file and os.path.isfile(args.pubkey_file):
        pub_key = Path(args.pubkey_file).read_text(encoding="utf-8").strip()
        _log(f"Loaded SSH public key from {args.pubkey_file}")
    else:
        _log(f"WARN: SSH public key file not found ({args.pubkey_file}); droplets will use DO default auth.")

    created = run_local_create(
        tokens,
        count=max(0, int(args.count)),
        region=args.region.strip().lower(),
        size=args.size.strip().lower(),
        image=args.image.strip().lower(),
        prefix=args.prefix.strip().lower().strip("-"),
        per_acct_min_s=max(0.0, float(args.per_acct_min)),
        per_acct_max_s=max(0.0, float(args.per_acct_max)),
        global_gap_s=max(0.0, float(args.global_gap)),
        pub_key=pub_key,
        out_path=out_p,
        check_only=bool(args.check_only),
    )
    if watcher_stop is not None and watcher_thread is not None:
        _log("Waiting for pending auto-replace tasks to finish...")
        watcher_stop.set()
        watcher_thread.join()
    if not args.check_only:
        _log(f"Finished: created {len(created)} droplet(s). Output saved to {out_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
