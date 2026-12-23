#!/usr/bin/env python3
"""Auto-remove expired/failed VPN auth folders (live via Gateway HTTP or offline systemd fallback)."""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

SVC_PATH = "/etc/systemd/system/ufasproxy.service"
BACKUP_ROOT = "/root/ufasvpn/_ovpn_backup"
TOKEN_ENV = "/root/ufasproxy/token.env"
GATEWAY_URL = "http://127.0.0.1:8080"
_PROVIDERS = ("nord", "purevpn", "proton", "surfshark", "pia", "express", "cyberghost", "hma")


def provider_for(dirname: str) -> str:
    low = dirname.lower()
    if low.startswith(("vpns-", "vpns_")) and len(dirname) > 5:
        low = low[5:]
    for base in _PROVIDERS:
        if low == base or low.startswith((f"{base}-", f"{base}_")):
            return base
    return low or "other"


def parse_ovpn_dirs(exec_line: str) -> tuple[list[str], int, int]:
    tokens = shlex.split(exec_line.removeprefix("ExecStart=").strip())
    if "--ovpn-dir" not in tokens:
        return [], -1, -1
    start = tokens.index("--ovpn-dir") + 1
    end = start
    while end < len(tokens) and not tokens[end].startswith("--"):
        end += 1
    return tokens[start:end], start, end


def read_expire_ts(dpath: str) -> float | None:
    ep = os.path.join(dpath, "expire.txt")
    if not os.path.isfile(ep):
        return None
    try:
        raw = open(ep, "r", encoding="utf-8", errors="ignore").read().strip()
    except OSError:
        return None
    if not raw:
        return None
    try:
        ts = float(raw.split()[0])
        return ts if math.isfinite(ts) and ts > 0 else None
    except ValueError:
        return None


def load_token(token_env: str) -> str:
    if not token_env or not os.path.isfile(token_env):
        return ""
    try:
        with open(token_env, "r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                s = ln.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                if s.startswith("export "):
                    s = s[7:].strip()
                k, _, v = s.partition("=")
                if k.strip() == "UFASPROXY_TOKEN":
                    return v.strip().strip('"').strip("'")
    except OSError:
        return ""
    return ""


def _gateway_check(gateway_url: str, token: str, force: bool = False, timeout_s: float = 60.0) -> dict | None:
    if not token:
        return None
    req = urllib.request.Request(
        f"{gateway_url.rstrip('/')}/auths/check",
        data=json.dumps({"force": bool(force)}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        if resp.status == 200 and isinstance(data, dict) and data.get("ok"):
            return data
    except urllib.error.HTTPError as he:
        if he.code == 404:
            return None
        print(f"gateway /auths/check HTTP {he.code}", file=sys.stderr)
    except Exception:
        return None
    return None


def _backup_and_remove_dir(dpath: str, backup_root: str) -> None:
    if not os.path.isdir(dpath):
        return
    for fn in ("auth.txt", ".auth", "credentials.txt", "pass.txt", "expire.txt"):
        fp = os.path.join(dpath, fn)
        if os.path.isfile(fp):
            os.remove(fp)
    prov = provider_for(os.path.basename(os.path.abspath(dpath)))
    dest = os.path.join(backup_root, prov)
    os.makedirs(dest, exist_ok=True)
    for cfg in glob.glob(os.path.join(dpath, "*.ovpn")):
        target = os.path.join(dest, os.path.basename(cfg))
        if os.path.exists(target):
            os.remove(cfg)
        else:
            shutil.move(cfg, target)
    shutil.rmtree(dpath, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--gateway-url", default=GATEWAY_URL)
    ap.add_argument("--token-env", default=TOKEN_ENV)
    ap.add_argument("--svc-path", default=SVC_PATH)
    ap.add_argument("--backup-root", default=BACKUP_ROOT)
    args = ap.parse_args(argv)

    if not args.dry_run:
        tok = load_token(args.token_env)
        gw_res = _gateway_check(args.gateway_url, tok, force=args.force)
        if gw_res is not None:
            checked = gw_res.get("checked") or []
            removed = gw_res.get("removed") or []
            print(
                f"GATEWAY_OK checked={len(checked)} removed={len(removed)} "
                f"max_slots={gw_res.get('max_slots')} ({removed})"
            )
            return 0

    if not os.path.isfile(args.svc_path):
        print(f"ERROR: unit file not found: {args.svc_path}", file=sys.stderr)
        return 1

    txt = open(args.svc_path, "r", encoding="utf-8").read()
    lines = txt.splitlines()
    exec_idx = next((i for i, ln in enumerate(lines) if ln.startswith("ExecStart=")), -1)
    if exec_idx < 0:
        print("ERROR: ExecStart not found", file=sys.stderr)
        return 1

    exec_line = lines[exec_idx]
    ovpn_dirs, s_idx, e_idx = parse_ovpn_dirs(exec_line)
    if not ovpn_dirs:
        print("No --ovpn-dir entries found")
        return 0

    now = time.time()
    keep: list[str] = []
    expired: list[str] = []
    for d in ovpn_dirs:
        ts = read_expire_ts(d)
        if ts is None:
            print(f"NO_EXP  {d}")
            keep.append(d)
        elif ts > now:
            rem_h = (ts - now) / 3600.0
            print(f"ACTIVE  {d} (rem {rem_h:.1f}h)")
            keep.append(d)
        else:
            print(f"EXPIRED {d} (exp {int(ts)} <= {int(now)})")
            expired.append(d)

    if not expired:
        print("SUMMARY: 0 expired")
        return 0
    if args.dry_run:
        print(f"DRY_RUN: would remove {len(expired)} dirs: {expired}")
        return 0
    if not keep:
        print("ERROR: refusing to leave --ovpn-dir empty", file=sys.stderr)
        return 2

    for d in expired:
        _backup_and_remove_dir(d, args.backup_root)

    tokens = shlex.split(exec_line.removeprefix("ExecStart=").strip())
    new_tokens = tokens[:s_idx] + keep + tokens[e_idx:]
    lines[exec_idx] = "ExecStart=" + " ".join(shlex.quote(t) for t in new_tokens)
    tmp_p = args.svc_path + ".tmp"
    with open(tmp_p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(tmp_p, args.svc_path)

    if shutil.which("systemctl"):
        subprocess.check_call(["systemctl", "daemon-reload"])
        subprocess.check_call(["systemctl", "restart", "ufasproxy"])
    print(f"REMOVED {len(expired)} expired dirs and restarted ufasproxy: {expired}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
