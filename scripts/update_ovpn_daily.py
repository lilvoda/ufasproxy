#!/usr/bin/env python3
"""Daily zero-downtime OVPN updater for ufasproxy VPN Gateway (stdlib only)."""

from __future__ import annotations

import argparse
import glob
import io
import ipaddress
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.request
import zipfile

PROTON_PORTS = (1194, 5060, 4569, 51820, 80)
NORD_ZIP_URL = "https://downloads.nordcdn.com/configs/archives/servers/ovpn.zip"
NORD_API_URL = "https://api.nordvpn.com/v1/servers?limit=10000"
_NORD_EXCLUDED_GROUPS = frozenset({"legacy_dedicated_ip", "legacy_double_vpn", "legacy_onion_over_vpn"})
PIA_ZIP_URL = "https://www.privateinternetaccess.com/openvpn/openvpn.zip"
GLUETUN_BASE = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers"
_IP_RE = re.compile(r"(?m)^\s*remote\s+(\S+)")


def _fetch(url: str, timeout: int = 45) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _is_ipv4(val: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(str(val).strip()), ipaddress.IPv4Address)
    except ValueError:
        return False


def _slug(val: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", str(val or "").lower().replace("#", "-")).strip("-") or "node"


def _check_auth(dirs: list[str]) -> bool:
    for d in dirs:
        ap = os.path.join(d, "auth.txt")
        if not os.path.isfile(ap) or os.path.getsize(ap) < 3:
            return False
    return True


def _fetch_nord_standard_hosts(min_hosts: int = 3000) -> set[str]:
    servers = json.loads(_fetch(NORD_API_URL, timeout=45).decode("utf-8"))
    if not isinstance(servers, list):
        raise RuntimeError("Nord API returned unexpected payload")
    hosts: set[str] = set()
    for srv in servers:
        if not isinstance(srv, dict) or srv.get("status") != "online":
            continue
        groups = {g.get("identifier") for g in (srv.get("groups") or []) if isinstance(g, dict)}
        if "legacy_standard" not in groups or not groups.isdisjoint(_NORD_EXCLUDED_GROUPS):
            continue
        techs = {
            t.get("identifier")
            for t in (srv.get("technologies") or [])
            if isinstance(t, dict) and (t.get("pivot") or {}).get("status") == "online"
        }
        if "openvpn_udp" not in techs:
            continue
        host = str(srv.get("hostname") or "").strip().lower()
        if host:
            hosts.add(host)
    if len(hosts) < min_hosts:
        raise RuntimeError(f"Nord API standard pool too small ({len(hosts)} < {min_hosts})")
    return hosts


def update_nord(base_dir: str, min_ips: int = 3000) -> str:
    dirs = sorted(
        (d for d in glob.glob(os.path.join(base_dir, "vpns-nord*")) if os.path.isdir(d)),
        key=lambda p: (0 if os.path.basename(p) == "vpns-nord" else int(os.path.basename(p).split("-")[-1])),
    )
    if not dirs or not _check_auth(dirs):
        return "nord: skipped (no dirs or missing auth.txt)"
    valid_hosts = _fetch_nord_standard_hosts(min_hosts=min_ips)
    zf = zipfile.ZipFile(io.BytesIO(_fetch(NORD_ZIP_URL, timeout=60)))
    by_ip: dict[str, tuple[str, bytes]] = {}
    for n in sorted(zf.namelist()):
        low = n.lower()
        if "ovpn_udp/" not in low or not low.endswith(".ovpn"):
            continue
        bn = n.rsplit("/", 1)[-1]
        bnl = bn.lower()
        if "onion" in bnl or re.match(r"^[a-z]{2}-[a-z]{2}\d+", bnl):
            continue
        host = bnl[:-9] if bnl.endswith(".udp.ovpn") else ""
        if host not in valid_hosts:
            continue
        data = zf.read(n)
        m = _IP_RE.search(data.decode("utf-8", "ignore"))
        if not m or not _is_ipv4(m.group(1)):
            continue
        ip = m.group(1)
        if ip not in by_ip:
            by_ip[ip] = (bn, data)
    if len(by_ip) < min_ips:
        raise RuntimeError(f"Nord pool too small ({len(by_ip)} < {min_ips})")
    items = sorted(by_ip.values(), key=lambda x: x[0])
    for d in dirs:
        for fp in glob.glob(os.path.join(d, "*.ovpn")):
            os.remove(fp)
    for i, (bn, data) in enumerate(items):
        with open(os.path.join(dirs[i % len(dirs)], bn), "wb") as fh:
            fh.write(data)
    return f"nord: {len(items)} standard IPv4 across {len(dirs)} dirs (api={len(valid_hosts)})"


def update_proton(base_dir: str) -> str:
    dirs = sorted(
        (
            d for d in glob.glob(os.path.join(base_dir, "vpns-proton*"))
            if os.path.isdir(d) and "free" not in os.path.basename(d).lower()
        ),
        key=lambda p: (0 if os.path.basename(p) == "vpns-proton" else int(os.path.basename(p).split("-")[-1])),
    )
    if not dirs or not _check_auth(dirs):
        return "proton: skipped (no dirs or missing auth.txt)"
    p_main = dirs[0]
    cert_tail = ""
    ex_ips: set[str] = set()
    for fp in sorted(glob.glob(os.path.join(p_main, "*.ovpn"))):
        txt = open(fp, encoding="utf-8", errors="replace").read()
        if not cert_tail:
            idx = txt.find("<ca>")
            if idx >= 0 and "<tls-crypt>" in txt[idx:]:
                cert_tail = txt[idx:].rstrip() + "\n"
        for ip in _IP_RE.findall(txt):
            if _is_ipv4(ip):
                ex_ips.add(ip)
    if not cert_tail:
        raise RuntimeError("Missing Proton <ca>/<tls-crypt> template")
    data = json.loads(_fetch(f"{GLUETUN_BASE}/protonvpn.json").decode("utf-8"))
    added = 0
    for srv in data.get("servers") or []:
        if srv.get("vpn", "openvpn") != "openvpn" or not srv.get("udp"):
            continue
        if srv.get("tor") or srv.get("secure_core") or srv.get("free"):
            continue
        sl = _slug(srv.get("server_name") or srv.get("hostname") or "proton")
        for ip in srv.get("ips") or []:
            if not _is_ipv4(ip) or ip in ex_ips:
                continue
            ex_ips.add(ip)
            lines = ["client", "dev tun", "proto udp"]
            lines.extend(f"remote {ip} {pt}" for pt in PROTON_PORTS)
            lines.extend([
                "remote-random", "resolv-retry infinite", "nobind",
                "cipher AES-256-GCM", "setenv CLIENT_CERT 0",
                "tun-mtu 1500", "mssfix 0", "persist-key", "persist-tun",
                "reneg-sec 0", "remote-cert-tls server", "auth-user-pass",
                cert_tail.rstrip(),
            ])
            fn = f"{sl}-{ip.replace('.', '-')}.protonvpn.udp.ovpn"
            with open(os.path.join(p_main, fn), "w", encoding="utf-8", newline="\n") as fh:
                fh.write("\n".join(lines) + "\n")
            added += 1
    main_files = sorted(glob.glob(os.path.join(p_main, "*.ovpn")))
    for pd in dirs[1:]:
        have = {os.path.basename(x) for x in glob.glob(os.path.join(pd, "*.ovpn"))}
        for src in main_files:
            bn = os.path.basename(src)
            if bn not in have:
                shutil.copy2(src, os.path.join(pd, bn))
    return f"proton: {len(main_files)} files (+{added} new IPv4) synced to {len(dirs)} dirs"


def update_gluetun_template(
    base_dir: str, folder: str, json_name: str, prefix: str, min_ips: int, sync_multi: bool = False
) -> str:
    if sync_multi or folder == "vpns-purevpn":
        dirs = sorted(
            (
                d for d in glob.glob(os.path.join(base_dir, f"{folder}*"))
                if os.path.isdir(d) and (
                    os.path.basename(d) == folder
                    or os.path.basename(d).startswith((f"{folder}-", f"{folder}_"))
                )
            ),
            key=lambda p: (
                0 if os.path.basename(p) == folder
                else (1 if os.path.basename(p).split("-")[-1].isdigit() else 2),
                int(os.path.basename(p).split("-")[-1]) if os.path.basename(p).split("-")[-1].isdigit() else 0,
                os.path.basename(p),
            ),
        )
    else:
        dp = os.path.join(base_dir, folder)
        dirs = [dp] if os.path.isdir(dp) else []
    if not dirs or not _check_auth(dirs):
        return f"{prefix}: skipped (no dir or missing auth.txt)"
    dpath = dirs[0]
    old_files = sorted(glob.glob(os.path.join(dpath, "*.ovpn")))
    if not old_files:
        raise RuntimeError(f"No existing .ovpn template in {dpath}")
    tmpl = ""
    for fp in old_files:
        cand = open(fp, encoding="utf-8", errors="ignore").read().replace("\r\n", "\n")
        if _IP_RE.search(cand) and not re.search(r"(?im)^\s*proto\s+tcp", cand):
            tmpl = cand
            break
    if not tmpl:
        tmpl = open(old_files[0], encoding="utf-8", errors="ignore").read().replace("\r\n", "\n")
        tmpl = re.sub(r"(?im)^(\s*proto\s+)tcp\S*", r"\1udp", tmpl)
    if not _IP_RE.search(tmpl):
        raise RuntimeError(f"No remote line in {old_files[0]}")
    data = json.loads(_fetch(f"{GLUETUN_BASE}/{json_name}").decode("utf-8"))
    by_ip: dict[str, str] = {}
    for srv in data.get("servers") or []:
        if srv.get("vpn", "openvpn") != "openvpn" or not srv.get("udp"):
            continue
        cc = re.sub(r"[^a-z0-9]", "", str(srv.get("country") or "xx").lower())[:24] or "xx"
        for ip in srv.get("ips") or []:
            if _is_ipv4(ip) and ip not in by_ip:
                by_ip[ip] = cc
    if len(by_ip) < min_ips:
        raise RuntimeError(f"{prefix} pool too small ({len(by_ip)} < {min_ips})")
    for fp in old_files:
        os.remove(fp)
    for ip, cc in sorted(by_ip.items()):
        body = re.sub(r"(?m)^\s*remote\s+\S+.*$", f"remote {ip} 1194", tmpl, count=1)
        body = "\n".join(
            ln for i, ln in enumerate(body.splitlines())
            if not (i > 0 and re.match(r"^\s*remote\s+", ln) and f"remote {ip} 1194" not in ln)
        ) + "\n"
        with open(os.path.join(dpath, f"{prefix}_{cc}_{ip.replace('.', '-')}.udp.ovpn"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
    if len(dirs) > 1:
        main_files = sorted(glob.glob(os.path.join(dpath, "*.ovpn")))
        for pd in dirs[1:]:
            for fp in glob.glob(os.path.join(pd, "*.ovpn")):
                os.remove(fp)
            for src in main_files:
                shutil.copy2(src, os.path.join(pd, os.path.basename(src)))
        return f"{prefix}: {len(by_ip)} unique IPv4 synced to {len(dirs)} dirs"
    return f"{prefix}: {len(by_ip)} unique IPv4"


def update_pia(base_dir: str) -> str:
    dpath = os.path.join(base_dir, "vpns-pia")
    if not os.path.isdir(dpath) or not _check_auth([dpath]):
        return "pia: skipped (no dir or missing auth.txt)"
    zf = zipfile.ZipFile(io.BytesIO(_fetch(PIA_ZIP_URL, timeout=45)))
    staged: dict[str, bytes] = {}
    ovpn_cnt = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        bn = os.path.basename(info.filename)
        low = bn.lower()
        if low.endswith(".ovpn"):
            clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", bn).strip("_").lower()
            if not clean.endswith(".ovpn"):
                clean += ".ovpn"
            staged[clean] = zf.read(info.filename)
            ovpn_cnt += 1
        elif low.endswith((".crt", ".pem")):
            staged[bn] = zf.read(info.filename)
    if ovpn_cnt < 80:
        raise RuntimeError(f"PIA pool too small ({ovpn_cnt} < 80)")
    for fp in glob.glob(os.path.join(dpath, "*.ovpn")):
        os.remove(fp)
    for fn, raw in staged.items():
        with open(os.path.join(dpath, fn), "wb") as fh:
            fh.write(raw)
    return f"pia: {ovpn_cnt} configs"


def _load_token(token_env: str) -> str:
    if not os.path.isfile(token_env):
        return ""
    for ln in open(token_env, encoding="utf-8", errors="ignore"):
        if "=" in ln and not ln.lstrip().startswith("#"):
            k, v = ln.split("=", 1)
            if k.strip() == "UFASPROXY_TOKEN":
                return v.strip().strip('"').strip("'")
    return ""


def _trigger_reload(gw_url: str, token_env: str) -> None:
    tok = _load_token(token_env)
    if not tok:
        print("reload: skipped (UFASPROXY_TOKEN missing)")
        return
    req = urllib.request.Request(
        f"{gw_url.rstrip('/')}/reload",
        data=b"{}",
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            print(f"reload: HTTP {resp.status} {resp.read().decode('utf-8', 'replace')}")
    except urllib.error.HTTPError as he:
        if he.code == 404:
            print("reload: WARN gateway running older server.py without /reload; configs saved on disk for next restart")
        else:
            print(f"reload: ERROR HTTP {he.code} {he.read().decode('utf-8', 'replace')[:200]}", file=sys.stderr)
    except Exception as exc:
        print(f"reload: ERROR {exc}", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-dir", default="/root/ufasvpn")
    ap.add_argument("--token-env", default="/root/ufasproxy/token.env")
    ap.add_argument("--gateway-url", default="http://127.0.0.1:8080")
    ap.add_argument("--no-reload", action="store_true")
    args = ap.parse_args()

    tasks = (
        ("nord", lambda: update_nord(args.base_dir)),
        ("proton", lambda: update_proton(args.base_dir)),
        ("surfshark", lambda: update_gluetun_template(args.base_dir, "vpns-surfshark", "surfshark.json", "ss", 300)),
        ("purevpn", lambda: update_gluetun_template(args.base_dir, "vpns-purevpn", "purevpn.json", "pure", 150, sync_multi=True)),
        ("pia", lambda: update_pia(args.base_dir)),
    )
    ok_any = False
    for name, fn in tasks:
        try:
            print(fn())
            ok_any = True
        except Exception as exc:
            print(f"{name}: ERROR {exc}", file=sys.stderr)
    if ok_any and not args.no_reload:
        _trigger_reload(args.gateway_url, args.token_env)
    return 0 if ok_any else 1


if __name__ == "__main__":
    raise SystemExit(main())
