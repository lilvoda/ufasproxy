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
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_PUBKEY = _REPO_ROOT / "induk_data" / "do_ssh_ed25519.pub"
_DEFAULT_OUT = _REPO_ROOT / "induk_data" / "created_droplets.txt"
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

        rec = {
            "id": did,
            "name": d_name,
            "ip": ip,
            "user": "root",
            "auth": "ssh_key" if (pub_key.strip() or acct["key_ids"]) else "password",
            "account": acct["email"],
            "acct_idx": acct["idx"],
            "acct_cd_s": round(acct_cd, 1),
        }
        created.append(rec)
        _log(f"READY {d_name} -> {ip or 'NO_IP'} (Key#{acct['idx']} next cooldown {_fmt_dur(acct_cd)})")
        if out_path is not None and ip:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(f"{ip} | root | {rec['auth']} | {d_name} | {acct['email']}\n")

    return created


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
    args = ap.parse_args(argv)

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

    out_p = Path(args.out) if args.out else None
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
    if not args.check_only:
        _log(f"Finished: created {len(created)} droplet(s). Output saved to {out_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
