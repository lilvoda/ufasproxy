#!/usr/bin/env python3
"""ufasproxy: OpenVPN netns slot manager, MT API probe, HTTP CONNECT bridge, and Lease API."""

from __future__ import annotations

import argparse
import asyncio
import base64
import bisect
from collections import Counter, deque
import contextlib
from dataclasses import dataclass
import glob
import hmac
import html
import inspect
import io
import ipaddress
import json
import logging
import math
import os
import random
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Awaitable, Callable
import urllib.error
import urllib.parse
import urllib.request
import zipfile

try:
    import pwd
except ImportError:
    pwd = None  # type: ignore[assignment]

LOG = logging.getLogger("ufasproxy")

MT_API_HOST = "accountmtapi.mobilelegends.com"
MT_API_PORT = 443
MAX_HEADER_BYTES = 16384
MAX_TTL_S = 86400.0
MAX_TG_MSG_CHARS = 4096
DEFAULT_TG_TOKEN = ""
DEFAULT_TG_CHAT_ID = ""
AUTH_FILENAMES = ("auth.txt", ".auth", "credentials.txt", "pass.txt")
_MT_SSL_CTX: ssl.SSLContext | None = None


def _get_mt_ssl_ctx() -> ssl.SSLContext:
    global _MT_SSL_CTX
    if _MT_SSL_CTX is None:
        _MT_SSL_CTX = ssl.create_default_context()
    return _MT_SSL_CTX
PROXY_407_RESPONSE = (
    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
    b'Proxy-Authenticate: Basic realm="ufasproxy"\r\n'
    b"Connection: close\r\n\r\n"
)


_REGION_TIERS: tuple[tuple[str, ...], ...] = (
    ("sg",),
    ("my", "id", "th", "vn", "hk", "tw", "ph", "mo", "kh", "bn", "la", "mm"),
    ("jp", "kr", "in", "au", "nz", "bd", "pk", "lk", "np", "bt", "mn"),
    ("us", "ca", "nl", "de", "uk", "gb", "fr", "ch"),
)


_REGION_NAME_TIERS: tuple[tuple[str, ...], ...] = (
    ("singap", "sgp"),
    ("malays", "indone", "thaila", "vietna", "hongko", "hong_k", "taiwan", "philip", "macau", "macao", "cambod", "brunei", "laos", "laopeo", "myanma"),
    ("japan", "korea", "southk", "south_k", "republicofkorea", "republic_of_korea", "india", "austra", "newzea", "new_ze", "bangla", "pakist", "sri_la", "srilan", "sri-la", "nepal", "bhutan", "mongol"),
    ("unitedstates", "unitedkingdom", "united_states", "united_kingdom", "united_", "usa", "canada", "nether", "german", "france", "switze"),
)


def _ovpn_region_tier(path: str) -> int:
    """Rank config by proximity to SEA/Singapore targets (0=SG .. 4=distant)."""
    bn = os.path.basename(path).lower()
    stripped = re.sub(r"^(?:ss|pure|cg)_", "", bn)
    for tier, names in enumerate(_REGION_NAME_TIERS):
        if any(stripped.startswith(k) for k in names):
            return tier
    if any(k in bn for k in ("singapore", "sgp")):
        return 0
    m = re.match(r"^([a-z]{2})(?:[-._]|(?=\d)|$)", stripped)
    cc = m.group(1) if m else ""
    if not cc:
        return 4
    for tier, codes in enumerate(_REGION_TIERS):
        if cc in codes:
            return tier
    return 4


def _extract_ovpn_remote_ip(path: str) -> str:
    """Read the first OpenVPN `remote <host>` entry (plus Proton `+b:N` exit tag if present) for dedup/cooldown."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            head = fh.read(4096)
    except OSError:
        return ""
    m = re.search(r"^\s*remote\s+([^\s#;]+)", head, re.M | re.I)
    if not m:
        return ""
    ip = m.group(1).strip().lower()
    m_b = re.search(r"(?m)^#.*\+(b:\d+)\b", head, re.I)
    return f"{ip}+{m_b.group(1).lower()}" if m_b else ip


def discover_ovpn_configs(ovpn_dir: str, shuffle: bool = False) -> tuple[list[str], str]:
    """Scan ovpn_dir case-insensitively for *.ovpn (UDP-first, region-tiered) and credentials file."""
    if not os.path.isdir(ovpn_dir):
        raise FileNotFoundError(f"ovpn_dir not found: {ovpn_dir}")

    udp_cfgs: list[str] = []
    other_cfgs: list[str] = []
    named_auth: dict[str, str] = {}
    dot_auth: list[str] = []

    numbered_proton_cc: set[str] = set()
    # ponytail: flat ovpn_dir scan; switch to os.walk if nested provider trees are added.
    with os.scandir(ovpn_dir) as entries:
        for entry in entries:
            if not entry.is_file():
                continue
            low = entry.name.lower()
            if low.endswith(".ovpn"):
                if "-tor.protonvpn" in low:
                    continue
                m_num = re.match(r"^([a-z]{2})-.*\.protonvpn\.", low)
                if m_num:
                    numbered_proton_cc.add(m_num.group(1))
                (udp_cfgs if low.endswith("udp.ovpn") else other_cfgs).append(entry.path)
            elif low in AUTH_FILENAMES:
                named_auth[low] = entry.path
            elif low.endswith(".auth"):
                dot_auth.append(entry.path)

    if numbered_proton_cc:
        udp_cfgs = [
            p for p in udp_cfgs
            if not (
                (m_gen := re.match(r"^([a-z]{2})\.protonvpn\.(udp|tcp)\.ovpn$", os.path.basename(p).lower()))
                and m_gen.group(1) in numbered_proton_cc
            )
        ]
        other_cfgs = [
            p for p in other_cfgs
            if not (
                (m_gen := re.match(r"^([a-z]{2})\.protonvpn\.(udp|tcp)\.ovpn$", os.path.basename(p).lower()))
                and m_gen.group(1) in numbered_proton_cc
            )
        ]

    if shuffle:
        random.shuffle(udp_cfgs)
        random.shuffle(other_cfgs)
    else:
        udp_cfgs.sort(key=lambda p: (_ovpn_region_tier(p), os.path.basename(p).lower()))
        other_cfgs.sort(key=lambda p: (_ovpn_region_tier(p), os.path.basename(p).lower()))

    auth_file = next((named_auth[n] for n in AUTH_FILENAMES if n in named_auth), "")
    if not auth_file and dot_auth:
        auth_file = sorted(dot_auth, key=lambda p: os.path.basename(p).lower())[0]
    return udp_cfgs + other_cfgs, auth_file


def _ovpn_is_udp(path: str) -> bool:
    """Return True if .ovpn uses UDP (by filename suffix or inspecting proto directive)."""
    low = os.path.basename(path).lower()
    if low.endswith("udp.ovpn"):
        return True
    if low.endswith("tcp.ovpn"):
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            head = fh.read(8192)
        return not bool(re.search(r"(?im)^[ \t]*proto[ \t]+tcp", head))
    except OSError:
        return False


def _parse_ovpn_dirs(ovpn_dirs: str | list[str]) -> list[str]:
    """Parse comma/list-separated ovpn directories preserving order and deduplicating by abspath."""
    raw_items = [ovpn_dirs] if isinstance(ovpn_dirs, str) else list(ovpn_dirs)
    dirs: list[str] = []
    seen_dirs: set[str] = set()
    for item in raw_items:
        for part in str(item).split(","):
            d = part.strip()
            if not d:
                continue
            ad = os.path.abspath(d)
            if ad not in seen_dirs:
                seen_dirs.add(ad)
                dirs.append(d)
    return dirs


def discover_multi_ovpn_configs(
    ovpn_dirs: str | list[str],
    shuffle: bool = False,
    udp_only: bool = False,
) -> tuple[list[str], dict[str, str], str]:
    """Scan one or more ovpn dirs (comma/list separated) tracking per-config auth files."""
    dirs = _parse_ovpn_dirs(ovpn_dirs)

    udp_all: list[str] = []
    other_all: list[str] = []
    auth_map: dict[str, str] = {}
    fallback_auth = ""
    for d in dirs:
        if not os.path.isdir(d):
            LOG.warning("Skipping missing ovpn_dir: %s", d)
            continue
        cfgs, d_auth = discover_ovpn_configs(d, shuffle=False)
        abs_auth = os.path.abspath(d_auth) if d_auth else ""
        if abs_auth and not fallback_auth:
            fallback_auth = abs_auth
        for p in cfgs:
            abs_p = os.path.abspath(p)
            auth_map[abs_p] = abs_auth
            (udp_all if _ovpn_is_udp(abs_p) else other_all).append(abs_p)

    if shuffle:
        random.shuffle(udp_all)
        random.shuffle(other_all)
    combined = udp_all if udp_only else (udp_all + other_all)
    return combined, auth_map, fallback_auth


def _probe_mt_response_ok(status: int) -> bool:
    """Return True iff HTTP status indicates reachable, unblocked MT API endpoint."""
    return 100 <= status < 500 and status not in (400, 402, 403, 405, 407, 429)


def make_basic_auth_fn(expected_user: str, expected_pass: str) -> Callable[[str, str], bool]:
    """Return constant-time BasicAuth credential verifier."""
    exp_u = expected_user.encode("utf-8")
    exp_p = expected_pass.encode("utf-8")

    def _verify(user: str, passwd: str) -> bool:
        u_ok = hmac.compare_digest(user.encode("utf-8"), exp_u)
        p_ok = hmac.compare_digest(passwd.encode("utf-8"), exp_p)
        return bool(u_ok & p_ok)

    return _verify


def _transport_has_socket_error(tr: Any) -> bool:
    sock = tr.get_extra_info("socket") if hasattr(tr, "get_extra_info") else None
    if sock is None:
        return False
    try:
        return bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))
    except OSError:
        return True


def _abort_or_close_writer(writer: asyncio.StreamWriter, *, close_dst: bool) -> None:
    tr = getattr(writer, "transport", None)
    if tr is not None:
        with contextlib.suppress(Exception):
            if tr.get_write_buffer_size() > 0 or _transport_has_socket_error(tr):
                tr.abort()
                return
    if close_dst:
        with contextlib.suppress(Exception):
            writer.close()


async def _close_writer(writer: asyncio.StreamWriter | None, *, abort_on_buffered: bool = False) -> None:
    if writer is None:
        return
    tr = getattr(writer, "transport", None)
    try:
        if tr is not None and tr.get_write_buffer_size() > 0:
            if abort_on_buffered or tr.is_closing() or _transport_has_socket_error(tr):
                with contextlib.suppress(Exception):
                    tr.abort()
                return
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
    except asyncio.TimeoutError:
        if tr is not None:
            with contextlib.suppress(Exception):
                tr.abort()
    except Exception:
        if tr is not None:
            with contextlib.suppress(Exception):
                tr.abort()


def _set_tcp_nodelay(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    sock = writer.get_extra_info("socket")
    if sock is not None:
        with contextlib.suppress(OSError, AttributeError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


async def _send_resp(writer: asyncio.StreamWriter, payload: bytes, timeout_s: float = 15.0) -> None:
    writer.write(payload)
    await asyncio.wait_for(writer.drain(), timeout=timeout_s)


async def _pipe(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    idle_timeout_s: float = 180.0,
    close_dst: bool = False,
) -> bool:
    """Relay src -> dst with a single reusable idle deadline timer; return True on clean EOF."""
    loop = asyncio.get_running_loop()
    pipe_task = asyncio.current_task()
    idle_s = max(0.001, float(idle_timeout_s))
    drain_to = min(30.0, max(5.0, idle_s))
    deadline = loop.time() + idle_s
    timed_out = False
    done = False
    timer: asyncio.TimerHandle | None = None

    def _on_timeout() -> None:
        nonlocal timed_out, timer
        timer = None
        if done:
            return
        cur = loop.time()
        if cur < deadline:
            timer = loop.call_at(deadline, _on_timeout)
            return
        timed_out = True
        if pipe_task is not None and not pipe_task.done():
            pipe_task.cancel()

    timer = loop.call_at(deadline, _on_timeout)
    try:
        while True:
            chunk = await src.read(65536)
            if not chunk:
                break
            deadline = loop.time() + idle_s
            dst.write(chunk)
            tr = getattr(dst, "transport", None)
            if tr is None or tr.get_write_buffer_size() >= 65536:
                drain_dl = loop.time() + drain_to
                if drain_dl < deadline:
                    deadline = drain_dl
                    if timer is not None:
                        timer.cancel()
                    timer = loop.call_at(deadline, _on_timeout)
                await dst.drain()
                deadline = loop.time() + idle_s
        if close_dst:
            dst.close()
        elif dst.can_write_eof():
            dst.write_eof()
        return True
    except asyncio.CancelledError:
        if not timed_out:
            raise
        _abort_or_close_writer(dst, close_dst=close_dst)
        return False
    except Exception:
        _abort_or_close_writer(dst, close_dst=close_dst)
        return False
    finally:
        done = True
        if timer is not None:
            timer.cancel()


async def _socks5_connect(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    timeout_s: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open SOCKS5 no-auth tunnel to target_host:target_port."""
    if not (1 <= target_port <= 65535):
        raise ValueError(f"Invalid target port: {target_port}")

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(socks_host, socks_port),
        timeout=timeout_s,
    )
    _set_tcp_nodelay(writer)
    try:
        await _send_resp(writer, b"\x05\x01\x00")
        auth_rep = await asyncio.wait_for(reader.readexactly(2), timeout=timeout_s)
        if auth_rep != b"\x05\x00":
            raise OSError(f"SOCKS5 auth rejected: {auth_rep!r}")

        try:
            ip = ipaddress.ip_address(target_host)
            addr_part = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        except ValueError:
            host_b = target_host.encode("idna")
            if not (1 <= len(host_b) <= 255):
                raise ValueError(f"Invalid SOCKS5 domain length: {target_host}")
            addr_part = b"\x03" + bytes([len(host_b)]) + host_b

        await _send_resp(writer, b"\x05\x01\x00" + addr_part + struct.pack("!H", target_port))

        rep = await asyncio.wait_for(reader.readexactly(4), timeout=timeout_s)
        if rep[0] != 5 or rep[1] != 0:
            raise OSError(f"SOCKS5 connect failed ver={rep[0]} rep=0x{rep[1]:02x}")

        atyp = rep[3]
        if atyp == 1:
            await asyncio.wait_for(reader.readexactly(6), timeout=timeout_s)
        elif atyp == 4:
            await asyncio.wait_for(reader.readexactly(18), timeout=timeout_s)
        elif atyp == 3:
            ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout_s))[0]
            await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout_s)
        else:
            raise OSError(f"SOCKS5 invalid bind atyp={atyp}")

        return reader, writer
    except BaseException:
        await _close_writer(writer)
        raise


async def _upgrade_tls(
    writer: asyncio.StreamWriter,
    ssl_ctx: ssl.SSLContext,
    server_hostname: str,
) -> None:
    if hasattr(writer, "start_tls"):
        await writer.start_tls(ssl_ctx, server_hostname=server_hostname)
        return
    # Python 3.10 compatibility fallback (StreamWriter.start_tls added in 3.11).
    await writer.drain()
    loop = asyncio.get_running_loop()
    proto = writer._protocol  # type: ignore[attr-defined]
    new_tr = await loop.start_tls(
        writer._transport,  # type: ignore[attr-defined]
        proto,
        ssl_ctx,
        server_hostname=server_hostname,
    )
    writer._transport = new_tr  # type: ignore[attr-defined]
    proto._transport = new_tr
    proto._over_ssl = True
    sr = getattr(proto, "_stream_reader", None)
    if sr is not None:
        sr._transport = None  # Python 3.10 set_transport() asserts _transport is None
        sr.set_transport(new_tr)


async def probe_socks_mt_api(
    socks_host: str,
    socks_port: int,
    timeout_s: float = 6.0,
    max_rtt_ms: int = 5500,
) -> tuple[bool, int, str]:
    """Probe Moonton API over SOCKS5+TLS and enforce HTTP status + RTT budget."""
    t0 = time.monotonic()

    async def _do_probe() -> tuple[bool, int, str]:
        writer: asyncio.StreamWriter | None = None
        try:
            # Resolve host-side via shared IPv4 cache (matching HttpToSocksBridge) so microsocks UDP-53 glitches don't cause false rep=0x09 kills.
            target_host = (
                await HttpToSocksBridge._resolve_ipv4(MT_API_HOST, timeout_s=min(timeout_s * 0.4, 1.5))
            ) or MT_API_HOST
            reader, writer = await _socks5_connect(
                socks_host, socks_port, target_host, MT_API_PORT, min(timeout_s, 5.0)
            )
            await _upgrade_tls(writer, _get_mt_ssl_ctx(), MT_API_HOST)
            req = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {MT_API_HOST}\r\n"
                f"User-Agent: Mozilla/5.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            await _send_resp(writer, req)

            status_line = await reader.readline()
            parts = status_line.decode("latin-1", "replace").split()
            if len(parts) < 2 or not parts[0].startswith("HTTP/"):
                rtt_ms = int((time.monotonic() - t0) * 1000)
                return False, rtt_ms, f"bad status line: {status_line[:64]!r}"

            status = int(parts[1])
            rtt_ms = int((time.monotonic() - t0) * 1000)
            if not _probe_mt_response_ok(status):
                return False, rtt_ms, f"HTTP {status}"
            if rtt_ms > max_rtt_ms:
                return False, rtt_ms, f"RTT {rtt_ms}ms > {max_rtt_ms}ms"
            return True, rtt_ms, f"HTTP {status}"
        finally:
            await _close_writer(writer)

    try:
        return await asyncio.wait_for(_do_probe(), timeout=timeout_s)
    except Exception as exc:
        rtt_ms = int((time.monotonic() - t0) * 1000)
        return False, rtt_ms, f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__


def _nobody_uid_gid() -> tuple[int, int]:
    if pwd is not None:
        with contextlib.suppress(KeyError):
            pw = pwd.getpwnam("nobody")
            return pw.pw_uid, pw.pw_gid
    return 65534, 65534


_OVPN_STRIP_DIRECTIVES = {
    "up", "down", "down-pre", "route-up", "route-pre-down",
    "ipchange", "tls-verify", "plugin", "script-security",
    "block-outside-dns", "ncp-disable", "keysize",
    "config", "iproute", "pkcs11-providers", "cd",
    "log", "log-append", "status", "writepid", "management",
    "setenv", "setenv-safe", "auth-user-pass-verify",
    "client-connect", "client-disconnect", "learn-address",
    "tmp-dir", "chroot",
}
_OVPN_FILE_DIRECTIVES = {
    "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
    "auth-user-pass", "secret", "crl-verify", "askpass", "dh",
}


def _sanitize_ovpn_content(text: str) -> tuple[str, bool]:
    """Strip unsafe/OpenVPN-2.6-incompatible directives (with or without leading --) while preserving inline cert blocks."""
    kept: list[str] = []
    is_tcp = False
    in_inline = ""
    for ln in text.splitlines():
        s = ln.strip()
        if in_inline:
            kept.append(ln)
            if s.lower() == f"</{in_inline}>":
                in_inline = ""
            continue
        if s.startswith("<") and s.endswith(">") and "/" not in s and " " not in s:
            in_inline = s[1:-1].lower()
            kept.append(ln)
            continue
        raw_head = s.split(None, 1)[0] if s and not s.startswith(("#", ";")) else ""
        head = raw_head.lstrip("-").lower()
        if head in _OVPN_STRIP_DIRECTIVES:
            continue
        if head in _OVPN_FILE_DIRECTIVES:
            rest = s[len(raw_head):].strip()
            if rest and ("/" in rest or "\\" in rest or ".." in rest):
                continue
        if head == "proto" and re.search(r"\btcp", s, re.I):
            is_tcp = True
        kept.append(ln)
    return ("\n".join(kept) + "\n") if kept else "", is_tcp


def _ensure_cloexec_fds() -> int:
    """Ensure open FDs > 2 on POSIX have FD_CLOEXEC so close_fds=False cannot leak descriptors."""
    if os.name != "posix":
        return 0
    fixed = 0
    for fd_dir in ("/proc/self/fd", "/dev/fd"):
        if not os.path.isdir(fd_dir):
            continue
        try:
            names = os.listdir(fd_dir)
        except OSError:
            continue
        for name in names:
            if not name.isdigit():
                continue
            fd = int(name)
            if fd <= 2:
                continue
            try:
                if os.get_inheritable(fd):
                    os.set_inheritable(fd, False)
                    fixed += 1
            except OSError:
                pass
        break
    return fixed


def _subprocess_close_fds() -> bool:
    """Skip slow /proc/self/fd close loop on POSIX when no pass_fds are needed (PEP 446 O_CLOEXEC)."""
    return os.name != "posix"


class OvpnSlotManager:
    """Manage isolated ip netns OpenVPN slots with microsocks and kill-switch."""

    MAX_SLOTS = 250  # Safe ceiling within 198.18.{slot}.x IPv4 octet (<= 254)
    HANDSHAKE_TIMEOUT_S = 6.0
    STOP_WAIT_S = 1.2

    def __init__(
        self,
        ovpn_dir: str = "",
        auth_file: str = "",
        state_dir: str = "",
        on_unexpected_exit: Callable[[int, str], Any] | None = None,
        cfg_auth_map: dict[str, str] | None = None,
    ) -> None:
        self.ovpn_dir = ovpn_dir
        self.auth_file = os.path.abspath(auth_file) if auth_file else ""
        self._cfg_auth = {
            os.path.abspath(k): (os.path.abspath(v) if v else "")
            for k, v in (cfg_auth_map or {}).items()
        }
        if not state_dir:
            euid = os.geteuid() if hasattr(os, "geteuid") else 1000
            state_dir = "/run/ufasproxy" if (euid == 0 and os.path.isdir("/run")) else "/tmp/ufasproxy"
        self.state_dir = os.path.abspath(state_dir)
        self._on_unexpected_exit = on_unexpected_exit
        self._slots: dict[int, tuple[str, list[asyncio.subprocess.Process]]] = {}
        self._slot_killswitch: dict[int, bool] = {}
        self._last_rtt_ms: dict[str, int] = {}
        self._auth_failed_events: dict[str, float] = {}
        self._last_fail_kind: dict[str, str] = {}
        self._watchers: dict[int, asyncio.Task[None]] = {}
        self._reap_tasks: set[asyncio.Task[None]] = set()
        self._setup_lock = asyncio.Lock()
        self._wan_iface = ""
        self._wan_mtu: int = 0
        _ensure_cloexec_fds()

    @staticmethod
    def _read_iface_mtu(iface: str) -> int:
        if not iface:
            return 0
        try:
            with open(f"/sys/class/net/{iface}/mtu", "r", encoding="utf-8") as fh:
                val = int(fh.read().strip())
                return val if val > 0 else 0
        except (OSError, ValueError):
            return 0

    def _udp_mssfix(self) -> int:
        """Clamp UDP --mssfix below encapsulated WAN MTU (e.g. 1300 on WARP/WSL -> 1140)."""
        mtu = self._wan_mtu if self._wan_mtu > 0 else self._read_iface_mtu(self._wan_iface)
        return max(576, min(1360, mtu - 160)) if 0 < mtu < 1500 else 1360

    def _schedule_reap(self, proc: asyncio.subprocess.Process | None) -> None:
        """Keep a reference to a killed/timed-out subprocess until PidfdChildWatcher reaps it."""
        if proc is None or getattr(proc, "returncode", 0) is not None:
            return
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _reap() -> None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except Exception:
                pass

        t = asyncio.create_task(_reap())
        self._reap_tasks.add(t)
        t.add_done_callback(self._reap_tasks.discard)

    @staticmethod
    def _validate_slot(slot: int) -> None:
        if not (1 <= slot <= OvpnSlotManager.MAX_SLOTS):
            raise ValueError(f"Slot {slot} out of range 1..{OvpnSlotManager.MAX_SLOTS}")

    def _log_path(self, slot: int) -> str:
        return os.path.abspath(os.path.join(self.state_dir, f"ovns{slot}.log"))

    def _sanitized_cfg_path(self, slot: int) -> str:
        return os.path.abspath(os.path.join(self.state_dir, f"ovns{slot}.ovpn"))

    def _auth_path(self, slot: int) -> str:
        return os.path.abspath(os.path.join(self.state_dir, f"ovns{slot}.auth"))

    def _prepare_slot_auth(self, slot: int, abs_cfg: str, cfg_txt: str) -> str:
        """Return per-slot auth file appending Proton +b:N exit suffix when specified in cfg comments."""
        base_auth = self._cfg_auth.get(abs_cfg, self.auth_file)
        if not base_auth or not os.path.isfile(base_auth):
            return base_auth
        m = re.search(r"(?m)^#.*\+(b:\d+)\b", cfg_txt)
        if not m:
            return base_auth
        suffix = m.group(1)
        try:
            with open(base_auth, "r", encoding="utf-8", errors="replace") as fh:
                lines = [ln.rstrip("\r\n") for ln in fh if ln.strip()]
        except OSError:
            return base_auth
        if len(lines) < 2 or "+b:" in lines[0]:
            return base_auth
        self._ensure_private_state_dir()
        out_path = self._auth_path(slot)
        self._write_private_file(out_path, f"{lines[0]}+{suffix}\n{lines[1]}\n", 0o600)
        return out_path

    def _ensure_private_state_dir(self) -> None:
        if os.path.islink(self.state_dir):
            raise RuntimeError(f"Refusing symlink state_dir: {self.state_dir}")
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.state_dir, 0o700)

    @staticmethod
    def _write_private_file(path: str, content: str, mode: int = 0o600) -> None:
        if os.path.islink(path):
            os.unlink(path)
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, mode)
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(content)

    def _build_ovpn_cmd(
        self,
        slot: int,
        cfg: str,
        auth_file: str = "",
        config_override: str = "",
        is_tcp: bool | None = None,
    ) -> list[str]:
        self._validate_slot(slot)
        abs_cfg = os.path.abspath(cfg)
        cfg_arg = os.path.abspath(config_override) if config_override else abs_cfg
        auth = auth_file or self._cfg_auth.get(abs_cfg, self.auth_file)
        abs_auth = os.path.abspath(auth) if auth else ""
        tcp_mode = is_tcp if is_tcp is not None else bool(re.search(r"tcp", os.path.basename(abs_cfg), re.I))
        cmd = [
            "openvpn",
            "--ignore-unknown-option", "block-outside-dns",
            "--cd", os.path.dirname(abs_cfg),
            "--config", cfg_arg,
            "--pull-filter", "ignore", "block-outside-dns",
            "--pull-filter", "ignore", "ping-restart",
            "--pull-filter", "ignore", "ifconfig-ipv6",
            "--pull-filter", "ignore", "route-ipv6",
            "--pull-filter", "ignore", "tun-ipv6",
            "--data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC",
            "--data-ciphers-fallback", "AES-256-CBC",
            "--script-security", "1",
            "--ping", "15",
            "--ping-exit", "90",
            "--hand-window", "6",
            "--server-poll-timeout", "3",
            "--connect-retry", "1", "1",
            "--resolv-retry", "1",
            "--auth-nocache",
        ]
        if tcp_mode:
            cmd.extend(["--connect-timeout", "4"])
        else:
            cmd.extend(["--mssfix", str(self._udp_mssfix()), "--fast-io", "--explicit-exit-notify", "1"])
        if abs_auth:
            cmd.extend(["--auth-user-pass", abs_auth])
        return cmd

    async def _run(
        self,
        *args: str,
        timeout_s: float = 15.0,
        input_data: bytes | None = None,
    ) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdin=asyncio.subprocess.PIPE if input_data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            close_fds=_subprocess_close_fds(),
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(input_data), timeout=timeout_s)
            return (
                proc.returncode or 0,
                out_b.decode("utf-8", "replace"),
                err_b.decode("utf-8", "replace"),
            )
        except BaseException:
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.kill()
                wait_task = asyncio.create_task(proc.wait())
                try:
                    await asyncio.wait_for(asyncio.shield(wait_task), timeout=2.0)
                except BaseException:
                    if not wait_task.done():
                        wait_task.cancel()
                        with contextlib.suppress(BaseException):
                            await wait_task
                    self._schedule_reap(proc)
            raise

    async def _run_checked(self, *args: str, input_data: bytes | None = None) -> str:
        rc, out, err = await (
            self._run(*args, input_data=input_data) if input_data is not None else self._run(*args)
        )
        if rc != 0:
            raise RuntimeError(f"Command failed ({rc}): {' '.join(args)} -> {err.strip() or out.strip()}")
        return out

    async def _ensure_iptables_rule(self, table: str | None, check_args: list[str], apply_args: list[str]) -> None:
        base = ["iptables", "-w", "5"] + (["-t", table] if table else [])
        rc, _, _ = await self._run(*base, *check_args)
        if rc != 0:
            await self._run_checked(*base, *apply_args)

    async def _ensure_host_setup(self) -> None:
        if self._wan_iface:
            return
        async with self._setup_lock:
            if self._wan_iface:
                return
            rc, out, err = await self._run("ip", "-4", "route", "show", "default")
            matches = list(re.finditer(r"^default\b.*\bdev\s+(\S+)", out, re.MULTILINE))
            m = next((mm for mm in matches if not re.match(r"^(?:tun|tap)", mm.group(1), re.I)), None)
            if m is None and matches:
                m = matches[0]
            if rc != 0 or m is None:
                raise RuntimeError(f"Host IPv4 default route missing: {err.strip() or out.strip()}")
            wan_iface = m.group(1)

            await self._run_checked("sysctl", "-w", "net.ipv4.ip_forward=1")
            await self._ensure_iptables_rule(
                "nat",
                ["-C", "POSTROUTING", "-s", "198.18.0.0/16", "-o", wan_iface, "-j", "MASQUERADE"],
                ["-A", "POSTROUTING", "-s", "198.18.0.0/16", "-o", wan_iface, "-j", "MASQUERADE"],
            )
            await self._ensure_iptables_rule(
                None,
                ["-C", "FORWARD", "-s", "198.18.0.0/16", "-o", wan_iface, "-j", "ACCEPT"],
                ["-I", "FORWARD", "1", "-s", "198.18.0.0/16", "-o", wan_iface, "-j", "ACCEPT"],
            )
            await self._ensure_iptables_rule(
                None,
                ["-C", "FORWARD", "-d", "198.18.0.0/16", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
                ["-I", "FORWARD", "1", "-d", "198.18.0.0/16", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
            )
            await self._ensure_iptables_rule(
                None,
                ["-C", "FORWARD", "-d", "198.18.0.0/16", "-j", "DROP"],
                ["-I", "FORWARD", "2", "-d", "198.18.0.0/16", "-j", "DROP"],
            )
            await self._ensure_iptables_rule(
                None,
                ["-C", "FORWARD", "-s", "198.18.0.0/16", "-d", "169.254.169.254/32", "-j", "DROP"],
                ["-I", "FORWARD", "1", "-s", "198.18.0.0/16", "-d", "169.254.169.254/32", "-j", "DROP"],
            )
            self._wan_iface = wan_iface

    @staticmethod
    def _netns_exists(slot: int) -> bool:
        return os.path.exists(f"/run/netns/ovns{slot}") or os.path.exists(f"/var/run/netns/ovns{slot}")

    async def _setup_slot_netns(self, slot: int) -> bool:
        ns, vh, vw = f"ovns{slot}", f"ovh{slot}", f"ovw{slot}"
        ip_h, ip_w = f"198.18.{slot}.1", f"198.18.{slot}.2"
        if (
            slot in self._slots
            or slot in self._watchers
            or self._netns_exists(slot)
            or os.path.exists(f"/sys/class/net/{vh}")
        ):
            await self.stop_slot(slot)

        self._ensure_private_state_dir()
        ns_etc = f"/etc/netns/{ns}"
        os.makedirs(ns_etc, exist_ok=True)
        with open(os.path.join(ns_etc, "resolv.conf"), "w", encoding="utf-8") as fh:
            fh.write("options timeout:1 attempts:2 single-request-reopen\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n")
        # Prefer IPv4 in glibc getaddrinfo inside IPv6-blocked netns (microsocks 1.0.1 lacks -b <ip>).
        with open(os.path.join(ns_etc, "gai.conf"), "w", encoding="utf-8") as fh:
            fh.write("precedence ::ffff:0:0/96  100\n")

        host_ip_batch = (
            f"netns add {ns}\n"
            f"link add {vh} type veth peer name {vw}\n"
            f"link set {vw} netns {ns}\n"
            f"addr add {ip_h}/30 dev {vh}\n"
            f"link set {vh} up\n"
        ).encode("ascii")
        await self._run_checked("ip", "-batch", "-", input_data=host_ip_batch)

        # Disable IPv6 inside slot netns BEFORE bringing netns interfaces up to prevent SLAAC/IPv6 leak window.
        await self._run_checked(
            "ip", "netns", "exec", ns,
            "sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1",
        )
        if shutil.which("ip6tables-restore"):
            ip6_rules = b"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\nCOMMIT\n"
            await self._run_checked("ip", "netns", "exec", ns, "ip6tables-restore", "-w", "5", input_data=ip6_rules)
        elif shutil.which("ip6tables"):
            for ch_name in ("INPUT", "OUTPUT", "FORWARD"):
                await self._run_checked("ip", "netns", "exec", ns, "ip6tables", "-w", "5", "-A", ch_name, "-j", "DROP")

        ns_ip_batch = (
            f"link set lo up\n"
            f"addr add {ip_w}/30 dev {vw}\n"
            f"link set {vw} up\n"
            f"route add default via {ip_h} dev {vw}\n"
        ).encode("ascii")
        await self._run_checked("ip", "-n", ns, "-batch", "-", input_data=ns_ip_batch)

        # Prevent microsocks inside netns from reaching host/RFC1918/metadata/cross-slot ranges + install kill-switch atomically.
        base_ipt_lines = [
            "*filter",
            ":INPUT ACCEPT [0:0]",
            ":FORWARD ACCEPT [0:0]",
            ":OUTPUT ACCEPT [0:0]",
            *(
                f"-A OUTPUT -o tun+ -d {blk_net} -j REJECT"
                for blk_net in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "198.18.0.0/15", "100.64.0.0/10")
            ),
            "-A OUTPUT -o lo -j REJECT",
        ]
        uid, _ = _nobody_uid_gid()
        ks_ipt_lines = [
            f"-A OUTPUT -o {vw} -d {ip_h}/32 -p tcp --sport 1080 -j ACCEPT",
            f"-A OUTPUT -o {vw} -m owner --uid-owner {uid} -j DROP",
        ]
        full_ipt = ("\n".join(base_ipt_lines + ks_ipt_lines + ["COMMIT"]) + "\n").encode("ascii")
        rc, _, err = await self._run("ip", "netns", "exec", ns, "iptables-restore", "-w", "5", input_data=full_ipt)
        if rc == 0:
            return True
        # Retry base anti-SSRF rules without xt_owner; fail-closed if base rules also fail.
        base_ipt = ("\n".join(base_ipt_lines + ["COMMIT"]) + "\n").encode("ascii")
        await self._run_checked("ip", "netns", "exec", ns, "iptables-restore", "-w", "5", input_data=base_ipt)
        LOG.warning("KILL-SWITCH FAILED in %s (%s); deferring microsocks until tun0 up", ns, err.strip())
        return False

    @staticmethod
    def _primary_killswitch_cmds(slot: int, uid: int) -> tuple[tuple[str, ...], ...]:
        ns = f"ovns{slot}"
        vw = f"ovw{slot}"
        host_ip = f"198.18.{slot}.1/32"
        return (
            # Allow ONLY microsocks replies back to local host bridge; drop ALL states (NEW/INVALID/RST/FIN) from nobody out ovw{slot}.
            ("ip", "netns", "exec", ns, "iptables", "-w", "5", "-A", "OUTPUT", "-o", vw, "-d", host_ip, "-p", "tcp", "--sport", "1080", "-j", "ACCEPT"),
            ("ip", "netns", "exec", ns, "iptables", "-w", "5", "-A", "OUTPUT", "-o", vw, "-m", "owner", "--uid-owner", str(uid), "-j", "DROP"),
        )

    @staticmethod
    def _fallback_host_drop_cmds(slot: int) -> tuple[tuple[str, ...], ...]:
        ns = f"ovns{slot}"
        vw = f"ovw{slot}"
        host_ip = f"198.18.{slot}.1/32"
        return (
            # Allow replies from bound microsocks :1080 back to host bridge while blocking new/untracked egress out ovw{slot}.
            ("ip", "netns", "exec", ns, "iptables", "-w", "5", "-A", "OUTPUT", "-o", vw, "-d", host_ip, "-p", "tcp", "--sport", "1080", "-j", "ACCEPT"),
            ("ip", "netns", "exec", ns, "iptables", "-w", "5", "-A", "OUTPUT", "-o", vw, "-m", "conntrack", "!", "--ctstate", "ESTABLISHED,RELATED", "-j", "DROP"),
        )

    async def _spawn_microsocks(self, slot: int) -> asyncio.subprocess.Process:
        uid, gid = _nobody_uid_gid()
        return await asyncio.create_subprocess_exec(
            "ip", "netns", "exec", f"ovns{slot}",
            "setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups",
            "microsocks", "-i", f"198.18.{slot}.2", "-p", "1080",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            close_fds=_subprocess_close_fds(),
        )

    async def _wait_tcp_ready(
        self,
        host: str,
        port: int,
        proc: asyncio.subprocess.Process,
        timeout_s: float = 1.0,
    ) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                return False
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=0.25)
                await _close_writer(writer)
                return True
            except Exception:
                await asyncio.sleep(0.05)
        return False

    async def _netns_pids(self, slot: int) -> list[int]:
        rc, out, _ = await self._run("ip", "netns", "pids", f"ovns{slot}")
        if rc != 0:
            return []
        return [int(tok) for tok in out.split() if tok.isdigit()]

    @staticmethod
    def _netns_inode(slot: int) -> int:
        for base in ("/run/netns", "/var/run/netns"):
            try:
                return os.stat(f"{base}/ovns{slot}").st_ino
            except OSError:
                continue
        return 0

    async def _tun_is_up(self, slot: int) -> bool:
        if os.name == "posix":
            entry = self._slots.get(slot)
            if entry is not None:
                ns_ino = self._netns_inode(slot)
                if ns_ino:
                    for proc in entry[1]:
                        pid = getattr(proc, "pid", None)
                        if not pid or getattr(proc, "returncode", None) is not None:
                            continue
                        try:
                            if os.stat(f"/proc/{pid}/ns/net").st_ino == ns_ino:
                                with open(f"/proc/{pid}/net/dev", "r", encoding="ascii", errors="ignore") as fh:
                                    net_dev = fh.read()
                                if not re.search(r"^\s*tun\S*:", net_dev, re.MULTILINE):
                                    return False
                                break
                        except OSError:
                            continue
        rc, out, _ = await self._run("ip", "-n", f"ovns{slot}", "-o", "link", "show")
        return rc == 0 and bool(re.search(r"^\d+:\s+tun\S*[:@].*<[^>]*\bUP\b", out, re.MULTILINE))

    async def _watch_ovpn_exit(
        self,
        slot: int,
        ovpn_proc: asyncio.subprocess.Process,
        ms_proc: asyncio.subprocess.Process | None = None,
    ) -> None:
        wait_tasks: dict[asyncio.Task[int], str] = {
            asyncio.create_task(ovpn_proc.wait()): "OpenVPN",
        }
        if ms_proc is not None:
            wait_tasks[asyncio.create_task(ms_proc.wait())] = "microsocks"
        try:
            done, pending = await asyncio.wait(wait_tasks.keys(), return_when=asyncio.FIRST_COMPLETED)
            for p_task in pending:
                p_task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            first_task = next(iter(done))
            proc_name = wait_tasks[first_task]
            rc = first_task.result()
            cur = asyncio.current_task()
            entry = self._slots.get(slot)
            if self._watchers.get(slot) is cur and entry is not None and ovpn_proc in entry[1]:
                cfg = entry[0]
                LOG.warning("slot %d %s exited unexpectedly (rc=%s); tearing down", slot, proc_name, rc)
                if self._on_unexpected_exit is not None:
                    try:
                        res = self._on_unexpected_exit(slot, cfg)
                        if inspect.isawaitable(res):
                            await res
                    except Exception as exc:
                        LOG.warning("slot %d unexpected exit handler error: %s", slot, exc)
                else:
                    await self.stop_slot(slot)
        except asyncio.CancelledError:
            for wt in wait_tasks:
                if not wt.done():
                    wt.cancel()
            await asyncio.gather(*wait_tasks.keys(), return_exceptions=True)
            pass

    async def _reset_slot_routes(self, slot: int) -> bool:
        """Flush stale OpenVPN routes and restore default via ovw{slot} before netns reuse."""
        ns = f"ovns{slot}"
        batch = (
            f"route flush proto boot\n"
            f"route replace default via 198.18.{slot}.1 dev ovw{slot}\n"
        ).encode("ascii")
        rc, _, _ = await self._run("ip", "-n", ns, "-batch", "-", input_data=batch)
        return rc == 0

    async def _stop_openvpn_only(self, slot: int) -> asyncio.subprocess.Process | None:
        """Stop only OpenVPN inside an existing kill-switch netns; return live microsocks if reusable."""
        cur_task = asyncio.current_task()
        w = self._watchers.pop(slot, None)
        if w is not None and w is not cur_task and not w.done():
            w.cancel()
            await asyncio.gather(w, return_exceptions=True)

        entry = self._slots.get(slot)
        if entry is None or not self._slot_killswitch.get(slot):
            return None
        procs = entry[1]
        if len(procs) == 1:
            if entry[0] != "":
                return None
            ms_proc = procs[0]
            if ms_proc.returncode is not None or await self._tun_is_up(slot):
                return None
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._log_path(slot))
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._sanitized_cfg_path(slot))
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._auth_path(slot))
            if not await self._reset_slot_routes(slot):
                return None
            return ms_proc
        if len(procs) < 2:
            return None
        ovpn_proc, ms_proc = procs[0], procs[1]
        if ms_proc.returncode is not None:
            return None

        try:
            if ovpn_proc.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    ovpn_proc.terminate()
                try:
                    await asyncio.wait_for(ovpn_proc.wait(), timeout=self.STOP_WAIT_S)
                except asyncio.TimeoutError:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        ovpn_proc.kill()
                    try:
                        await asyncio.wait_for(ovpn_proc.wait(), timeout=1.5)
                    except asyncio.TimeoutError:
                        self._schedule_reap(ovpn_proc)
                    except Exception:
                        pass
        except BaseException:
            if ovpn_proc.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    ovpn_proc.kill()
                self._schedule_reap(ovpn_proc)
            raise

        # Wait briefly for old tun interface removal so the next OpenVPN binds cleanly.
        if ms_proc.returncode is not None:
            return None
        tun_up = await self._tun_is_up(slot)
        if tun_up:
            tun_deadline = time.monotonic() + 0.5
            while time.monotonic() < tun_deadline:
                await asyncio.sleep(0.05)
                tun_up = await self._tun_is_up(slot)
                if not tun_up:
                    break
        if tun_up or ms_proc.returncode is not None:
            return None

        with contextlib.suppress(FileNotFoundError):
            os.remove(self._log_path(slot))
        with contextlib.suppress(FileNotFoundError):
            os.remove(self._sanitized_cfg_path(slot))
        with contextlib.suppress(FileNotFoundError):
            os.remove(self._auth_path(slot))
        if not await self._reset_slot_routes(slot):
            return None
        self._slots[slot] = ("", [ms_proc])
        return ms_proc

    async def _launch_ovpn_and_probe(
        self,
        slot: int,
        abs_cfg: str,
        cfg_txt: str,
        ms_proc: asyncio.subprocess.Process | None,
        killswitch_ok: bool,
    ) -> bool:
        sanitized_txt, is_tcp = _sanitize_ovpn_content(cfg_txt)
        san_cfg = self._sanitized_cfg_path(slot)
        self._ensure_private_state_dir()
        self._write_private_file(san_cfg, sanitized_txt, 0o600)
        log_path = self._log_path(slot)
        cfg_auth = self._prepare_slot_auth(slot, abs_cfg, cfg_txt)
        ovpn_cmd = self._build_ovpn_cmd(slot, abs_cfg, cfg_auth, config_override=san_cfg, is_tcp=is_tcp)
        log_fh = open(log_path, "w", encoding="utf-8", errors="replace")
        try:
            ovpn_proc = await asyncio.create_subprocess_exec(
                "ip", "netns", "exec", f"ovns{slot}", *ovpn_cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=log_fh,
                stderr=asyncio.subprocess.STDOUT,
                close_fds=_subprocess_close_fds(),
            )
        finally:
            log_fh.close()

        procs: list[asyncio.subprocess.Process] = [ovpn_proc]
        self._slots[slot] = (abs_cfg, procs)
        if ms_proc is None and killswitch_ok:
            ms_proc = await self._spawn_microsocks(slot)
        if ms_proc is not None:
            procs.append(ms_proc)

        deadline = time.monotonic() + self.HANDSHAKE_TIMEOUT_S
        ready = False
        last_sz = 0
        log_chunks: list[str] = []
        log_txt = ""
        auth_failed = False
        dns_failed = False
        def _drain_log() -> None:
            nonlocal last_sz, log_txt
            if os.path.isfile(log_path):
                sz = os.path.getsize(log_path)
                if sz > last_sz:
                    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(last_sz)
                        delta = fh.read(131072)
                    last_sz = sz
                    if delta:
                        log_chunks.append(delta)
                        log_txt = "".join(log_chunks[-4:])

        while time.monotonic() < deadline:
            exited = ovpn_proc.returncode is not None or (ms_proc is not None and ms_proc.returncode is not None)
            _drain_log()
            if "AUTH_FAILED" in log_txt:
                auth_failed = True
                LOG.warning("slot %d auth failed for %s", slot, abs_cfg)
                break
            if (
                "Cannot resolve host address" in log_txt
                or "Name or service not known" in log_txt
                or "No address associated with hostname" in log_txt
            ):
                dns_failed = True
                LOG.warning("slot %d dns resolve failed for %s", slot, abs_cfg)
                break
            if "network-unreachable" in log_txt or "Network unreachable" in log_txt:
                LOG.warning("slot %d network unreachable for %s", slot, abs_cfg)
                break
            if exited:
                break
            if "Initialization Sequence Completed" in log_txt:
                pids, tun_up = await asyncio.gather(self._netns_pids(slot), self._tun_is_up(slot))
                if ovpn_proc.returncode is None and ovpn_proc.pid in set(pids) and tun_up:
                    ready = True
                    break
            await asyncio.sleep(0.05)

        if not ready:
            self._last_rtt_ms[abs_cfg] = 99999 if (auth_failed or dns_failed) else 9999
            self._last_fail_kind[abs_cfg] = (
                "auth" if auth_failed else ("dns" if dns_failed else "handshake")
            )
            if auth_failed:
                ak = self._cfg_auth.get(abs_cfg, self.auth_file) or os.path.dirname(abs_cfg)
                self._auth_failed_events[ak] = time.monotonic()
            return False

        if ms_proc is None:
            # Deferred kill-switch fallback: drop non-VPN default route and isolate host /30 gateway once tun0 is up (fail-closed if any rule fails).
            rc_del, _, err_del = await self._run(
                "ip", "-n", f"ovns{slot}", "route", "del",
                "default", "via", f"198.18.{slot}.1", "dev", f"ovw{slot}",
            )
            if rc_del != 0:
                LOG.warning("slot %d fallback route del failed (%s); aborting slot", slot, err_del.strip())
                return False
            for fb_cmd in self._fallback_host_drop_cmds(slot):
                rc_fb, _, err_fb = await self._run(*fb_cmd)
                if rc_fb != 0:
                    LOG.warning("slot %d fallback iptables failed (%s); aborting slot", slot, err_fb.strip())
                    return False
            ms_proc = await self._spawn_microsocks(slot)
            procs.append(ms_proc)
        if not await self._wait_tcp_ready(f"198.18.{slot}.2", 1080, ms_proc, timeout_s=1.0):
            self._last_fail_kind[abs_cfg] = "probe"
            return False

        ok, rtt_ms, detail = await probe_socks_mt_api(f"198.18.{slot}.2", 1080, timeout_s=6.0, max_rtt_ms=3600)
        if (
            not ok
            and ovpn_proc.returncode is None
            and rtt_ms < 2000
            and not detail.startswith(("HTTP ", "RTT ", "TimeoutError"))
        ):
            await asyncio.sleep(0.35)
            ok, rtt_ms, detail = await probe_socks_mt_api(f"198.18.{slot}.2", 1080, timeout_s=6.0, max_rtt_ms=3600)
        if not ok:
            self._last_rtt_ms[abs_cfg] = max(7500, rtt_ms)
            self._last_fail_kind[abs_cfg] = "probe_ban" if detail in ("HTTP 403", "HTTP 405", "HTTP 429") else "probe"
            LOG.warning("slot %d MT probe failed (%s, %dms) on %s", slot, detail, rtt_ms, abs_cfg)
            return False
        self._last_fail_kind.pop(abs_cfg, None)
        self._last_rtt_ms[abs_cfg] = rtt_ms

        self._watchers[slot] = asyncio.create_task(self._watch_ovpn_exit(slot, ovpn_proc, ms_proc))
        return True

    def _validate_cfg_text(self, slot: int, abs_cfg: str) -> str | None:
        if not os.path.isfile(abs_cfg):
            LOG.warning("slot %d config missing on disk: %s", slot, abs_cfg)
            return None
        with open(abs_cfg, "r", encoding="utf-8", errors="replace") as fh:
            cfg_txt = fh.read()
        if not self._cfg_auth.get(abs_cfg, self.auth_file) and re.search(r"(?im)^[ \t]*(?:--)?auth-user-pass[ \t]*(?:#.*)?$", cfg_txt):
            LOG.warning("slot %d config %s has bare auth-user-pass without auth_file", slot, abs_cfg)
            return None
        return cfg_txt

    async def start_slot(self, slot: int, cfg: str) -> bool:
        self._validate_slot(slot)
        abs_cfg = os.path.abspath(cfg)
        cfg_txt = self._validate_cfg_text(slot, abs_cfg)
        if cfg_txt is None:
            return False

        await self._ensure_host_setup()

        try:
            killswitch_ok = await self._setup_slot_netns(slot)
            self._slot_killswitch[slot] = killswitch_ok
            ok = await self._launch_ovpn_and_probe(slot, abs_cfg, cfg_txt, None, killswitch_ok)
            if not ok:
                await self.stop_slot(slot)
                return False
            return True
        except asyncio.CancelledError:
            await self.stop_slot(slot)
            raise
        except Exception as exc:
            LOG.warning("slot %d start failed (%s): %s", slot, abs_cfg, exc)
            await self.stop_slot(slot)
            return False

    async def rotate_slot(self, slot: int, cfg: str) -> bool:
        self._validate_slot(slot)
        abs_cfg = os.path.abspath(cfg)
        cfg_txt = self._validate_cfg_text(slot, abs_cfg)
        if cfg_txt is None:
            return False

        ms_proc = await self._stop_openvpn_only(slot)
        if ms_proc is None:
            await self.stop_slot(slot)
            return await self.start_slot(slot, cfg)

        try:
            ok = await self._launch_ovpn_and_probe(slot, abs_cfg, cfg_txt, ms_proc, True)
            if not ok:
                # Preserve existing netns + live microsocks for immediate next retry in _api_rotate.
                reusable = await self._stop_openvpn_only(slot)
                if reusable is None:
                    await self.stop_slot(slot)
                return False
            return True
        except asyncio.CancelledError:
            await self.stop_slot(slot)
            raise
        except Exception as exc:
            LOG.warning("slot %d rotate failed (%s): %s", slot, abs_cfg, exc)
            reusable = await self._stop_openvpn_only(slot)
            if reusable is None:
                await self.stop_slot(slot)
            return False

    async def stop_slots_batch(self, slots: list[int]) -> None:
        unique_slots = sorted({s for s in slots if 1 <= s <= self.MAX_SLOTS})
        if not unique_slots:
            return

        cur_task = asyncio.current_task()
        watchers_to_cancel: list[asyncio.Task[None]] = []
        for s in unique_slots:
            w = self._watchers.pop(s, None)
            if w is not None and w is not cur_task and not w.done():
                w.cancel()
                watchers_to_cancel.append(w)
        if watchers_to_cancel:
            await asyncio.gather(*watchers_to_cancel, return_exceptions=True)

        procs: list[asyncio.subprocess.Process] = []
        netns_pids: set[int] = set()
        live_ns_slots = [s for s in unique_slots if self._netns_exists(s)]
        pids_lists = await asyncio.gather(*(self._netns_pids(s) for s in live_ns_slots)) if live_ns_slots else []
        for slot in unique_slots:
            entry = self._slots.get(slot)
            if entry is not None:
                procs.extend(p for p in entry[1] if p.returncode is None)
        for pids in pids_lists:
            netns_pids.update(pids)

        tracked_pids = {p.pid for p in procs}
        for p in procs:
            with contextlib.suppress(ProcessLookupError, OSError):
                p.terminate()
        for pid in netns_pids - tracked_pids:
            with contextlib.suppress(ProcessLookupError, OSError):
                os.kill(pid, signal.SIGTERM)

        deadline = time.monotonic() + self.STOP_WAIT_S
        if procs:
            wait_tasks = [asyncio.create_task(p.wait()) for p in procs]
            try:
                done_w, pending_w = await asyncio.wait(wait_tasks, timeout=self.STOP_WAIT_S)
                for wt in done_w:
                    with contextlib.suppress(BaseException):
                        wt.result()
                for wt in pending_w:
                    wt.cancel()
                if pending_w:
                    await asyncio.gather(*pending_w, return_exceptions=True)
            except BaseException:
                for wt in wait_tasks:
                    if not wt.done():
                        wt.cancel()
                await asyncio.gather(*wait_tasks, return_exceptions=True)
                sigkill_abort = getattr(signal, "SIGKILL", signal.SIGTERM)
                for p in procs:
                    if p.returncode is None:
                        with contextlib.suppress(ProcessLookupError, OSError):
                            p.kill()
                    self._schedule_reap(p)
                for pid in netns_pids - tracked_pids:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        os.kill(pid, sigkill_abort)
                raise
        while live_ns_slots and time.monotonic() < deadline:
            cur_lists = await asyncio.gather(*(self._netns_pids(s) for s in live_ns_slots))
            if not any(cur_lists):
                break
            await asyncio.sleep(0.05)

        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        for p in procs:
            if p.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    p.kill()
        rem_lists = await asyncio.gather(*(self._netns_pids(s) for s in live_ns_slots)) if live_ns_slots else []
        for pids in rem_lists:
            for pid in pids:
                with contextlib.suppress(ProcessLookupError, OSError):
                    os.kill(pid, sigkill)
        if procs:
            wait_tasks2 = [asyncio.create_task(p.wait()) for p in procs]
            try:
                done_w2, pending_w2 = await asyncio.wait(wait_tasks2, timeout=1.5)
                for wt in done_w2:
                    _consume_task_result(wt)
                for wt in pending_w2:
                    if not wt.done():
                        wt.cancel()
                        wt.add_done_callback(_consume_task_result)
                    else:
                        _consume_task_result(wt)
                if pending_w2:
                    for p in procs:
                        self._schedule_reap(p)
            except BaseException:
                for wt in wait_tasks2:
                    if not wt.done():
                        wt.cancel()
                        wt.add_done_callback(_consume_task_result)
                    else:
                        _consume_task_result(wt)
                for p in procs:
                    self._schedule_reap(p)
                raise
        if rem_lists and any(rem_lists):
            kill_dl = time.monotonic() + 0.3
            while time.monotonic() < kill_dl:
                if not any(await asyncio.gather(*(self._netns_pids(s) for s in live_ns_slots))):
                    break
                await asyncio.sleep(0.03)

        async def _cleanup_one(s: int) -> None:
            if self._netns_exists(s):
                await self._run("ip", "netns", "del", f"ovns{s}")
            if os.path.exists(f"/sys/class/net/ovh{s}"):
                await self._run("ip", "link", "del", f"ovh{s}")
            shutil.rmtree(f"/etc/netns/ovns{s}", ignore_errors=True)
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._log_path(s))
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._sanitized_cfg_path(s))
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._auth_path(s))
            self._slots.pop(s, None)
            self._slot_killswitch.pop(s, None)

        await asyncio.gather(*(_cleanup_one(s) for s in unique_slots))

    async def stop_slot(self, slot: int) -> None:
        self._validate_slot(slot)
        await self.stop_slots_batch([slot])

    async def stop_all(self) -> None:
        slots = set(self._slots.keys())
        rc, out, _ = await self._run("ip", "netns", "list")
        if rc == 0:
            for m in re.finditer(r"^ovns(\d+)\b", out, re.MULTILINE):
                slots.add(int(m.group(1)))
        await self.stop_slots_batch(sorted(slots))
        rc, out, _ = await self._run("ip", "-o", "link", "show")
        if rc == 0:
            for m in re.finditer(r"^\d+:\s+(ovh\d+)[:@]", out, re.MULTILINE):
                await self._run("ip", "link", "del", m.group(1))
        if self._reap_tasks:
            await asyncio.gather(*list(self._reap_tasks), return_exceptions=True)


async def _read_http_head(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    timeout_s: float = 10.0,
) -> tuple[str, str, str, dict[str, str], bytes, float] | None:
    """Read HTTP/1.x request head with bounded header size and total deadline."""
    buf = bytearray()
    idx = -1
    deadline = time.monotonic() + timeout_s
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise asyncio.TimeoutError()
        chunk = await asyncio.wait_for(reader.read(4096), timeout=rem)
        if not chunk:
            break
        buf.extend(chunk)
        idx = buf.find(b"\r\n\r\n")
        if idx > MAX_HEADER_BYTES or (idx < 0 and len(buf) > MAX_HEADER_BYTES):
            await _send_resp(writer, b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
            return None
        if idx >= 0:
            break

    if idx < 0:
        await _send_resp(writer, b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        return None

    lines = bytes(buf[:idx]).decode("latin-1").split("\r\n")
    req_parts = lines[0].split()
    if len(req_parts) != 3:
        await _send_resp(writer, b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        return None

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return req_parts[0], req_parts[1], req_parts[2], headers, bytes(buf[idx + 4 :]), deadline


def _consume_task_result(task: asyncio.Task[Any]) -> None:
    """Retrieve a finished task's exception so asyncio never logs unretrieved-exception warnings."""
    if not task.cancelled():
        with contextlib.suppress(BaseException):
            task.exception()


async def _stop_server(
    srv: asyncio.AbstractServer | None,
    tasks: set[asyncio.Task[Any]],
    timeout_s: float = 2.0,
    wait_closed: bool = True,
) -> None:
    """Close listener, cancel/await active handler tasks with bounded timeout, then wait_closed."""
    if srv is not None:
        srv.close()
    pending = list(tasks)
    for t in pending:
        t.cancel()
    if pending:
        try:
            done, still_pending = await asyncio.wait(pending, timeout=max(0.0, timeout_s))
            for t in done:
                _consume_task_result(t)
            for t in still_pending:
                if not t.done():
                    t.cancel()
                    t.add_done_callback(_consume_task_result)
                else:
                    _consume_task_result(t)
        except BaseException:
            for t in pending:
                if not t.done():
                    t.cancel()
                    t.add_done_callback(_consume_task_result)
                else:
                    _consume_task_result(t)
            raise
    if srv is not None and wait_closed:
        with contextlib.suppress(asyncio.TimeoutError, Exception):
            await asyncio.wait_for(srv.wait_closed(), timeout=min(0.5, max(0.05, timeout_s)))


class _AuthFailTracker:
    """Sliding-window per-IP auth failure tracker shared by API and proxy listeners."""

    def __init__(self, max_fails: int = 20, window_s: float = 60.0, max_ips: int = 2048) -> None:
        self.max_fails = max_fails
        self.window_s = window_s
        self.max_ips = max_ips
        self._fails: dict[str, deque[float]] = {}

    def is_limited(self, ip: str, now: float) -> bool:
        q = self._fails.get(ip)
        if not q:
            return False
        cut = now - self.window_s
        while q and q[0] < cut:
            q.popleft()
        if not q:
            self._fails.pop(ip, None)
            return False
        return len(q) >= self.max_fails

    def record_fail(self, ip: str, now: float) -> None:
        if len(self._fails) >= self.max_ips and ip not in self._fails:
            cut = now - self.window_s
            stale = [k for k, q in self._fails.items() if not q or q[-1] < cut]
            for k in stale[: self.max_ips // 2]:
                self._fails.pop(k, None)
            if len(self._fails) >= self.max_ips:
                self._fails.pop(next(iter(self._fails)), None)
        q = self._fails.setdefault(ip, deque())
        cut = now - self.window_s
        while q and q[0] < cut:
            q.popleft()
        q.append(now)

    def clear(self, ip: str) -> None:
        self._fails.pop(ip, None)


class HttpToSocksBridge:
    """Authenticated HTTP CONNECT to SOCKS5 bridge."""

    MAX_PER_IP_CONNS = 64
    _DNS_CACHE: dict[str, tuple[str, float]] = {}
    _DNS_TTL_S = 60.0
    _DNS_CACHE_MAX = 2048

    def __init__(self, host: str = "0.0.0.0", idle_timeout_s: float = 180.0, allow_private_targets: bool = False) -> None:
        self.host = host
        self.idle_timeout_s = idle_timeout_s
        self.allow_private_targets = allow_private_targets
        self.port = 0
        self._socks_host = ""
        self._socks_port = 0
        self._auth_fn: Callable[[str, str], bool] = lambda _u, _p: False
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._per_ip_conns: dict[str, int] = {}
        self._auth_fails = _AuthFailTracker()

    async def start(
        self,
        port: int,
        socks_host: str,
        socks_port: int,
        auth_fn: Callable[[str, str], bool],
    ) -> None:
        if port <= 1024 or port > 65535:
            raise ValueError(f"Refusing privileged/invalid port {port} (must be > 1024)")
        if self._server is not None:
            await self.stop()
        self.port = port
        self._socks_host = socks_host
        self._socks_port = socks_port
        self._auth_fn = auth_fn
        self._server = await asyncio.start_server(self._on_client, self.host, port)

    def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    @staticmethod
    def _parse_basic_auth(header_val: str) -> tuple[str, str] | None:
        parts = header_val.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return None
        try:
            raw = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
        except Exception:
            return None
        if ":" not in raw:
            return None
        user, passwd = raw.split(":", 1)
        return user, passwd

    @staticmethod
    def _parse_target(target: str) -> tuple[str, int] | None:
        if target.startswith("["):
            m = re.fullmatch(r"\[([^\]]+)\]:(\d+)", target)
            if not m:
                return None
            host, port_s = m.group(1), m.group(2)
            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                return None
        else:
            if ":" not in target:
                return None
            host, port_s = target.rsplit(":", 1)
        if not host or not (port_s.isascii() and port_s.isdigit()):
            return None
        port = int(port_s)
        return (host, port) if 1 <= port <= 65535 else None

    @staticmethod
    def _is_blocked_target_host(host: str) -> bool:
        h = (host or "").strip().strip("[]").rstrip(".").lower()
        if not h or h in ("localhost", "localhost.localdomain") or h.endswith(".local"):
            return True
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            # Block non-canonical numeric/hex/octal IPv4 shorthands (e.g. 127.1, 127.0.0.0x1, 0x7f000001, 2130706433)
            # that glibc getaddrinfo inside microsocks would resolve directly to local/metadata IPs.
            labels = h.split(".")
            if (
                not re.search(r"[a-z]", labels[-1])
                or any(re.fullmatch(r"0x[0-9a-f]+", lb) for lb in labels)
                or all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", lb) for lb in labels)
            ):
                return True
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return True
        # 198.18.0.0/15 gateway/benchmark netns range & 100.64.0.0/10 CGNAT
        if isinstance(ip, ipaddress.IPv4Address) and (
            ip in ipaddress.ip_network("198.18.0.0/15") or ip in ipaddress.ip_network("100.64.0.0/10")
        ):
            return True
        return False

    @classmethod
    async def _resolve_ipv4(cls, host: str, timeout_s: float = 2.0) -> str | None:
        key = host.strip().rstrip(".").lower()
        if not key:
            return None
        now = time.monotonic()
        hit = cls._DNS_CACHE.get(key)
        if hit is not None:
            if now < hit[1]:
                return hit[0]
            cls._DNS_CACHE.pop(key, None)
        try:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(
                loop.getaddrinfo(key, None, family=socket.AF_INET, type=socket.SOCK_STREAM),
                timeout=timeout_s,
            )
        except Exception:
            return None
        if not infos:
            return None
        ip_str = str(infos[0][4][0])
        if key not in cls._DNS_CACHE and len(cls._DNS_CACHE) >= cls._DNS_CACHE_MAX:
            expired = [k for k, (_, exp) in cls._DNS_CACHE.items() if exp <= now]
            for k in expired[: max(1, cls._DNS_CACHE_MAX // 2)]:
                cls._DNS_CACHE.pop(k, None)
            if len(cls._DNS_CACHE) >= cls._DNS_CACHE_MAX:
                cls._DNS_CACHE.pop(next(iter(cls._DNS_CACHE)), None)
        cls._DNS_CACHE[key] = (ip_str, now + cls._DNS_TTL_S)
        return ip_str

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        socks_writer: asyncio.StreamWriter | None = None
        t1: asyncio.Task[bool] | None = None
        t2: asyncio.Task[bool] | None = None
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        if len(self._tasks) > 256 or self._per_ip_conns.get(peer_ip, 0) >= self.MAX_PER_IP_CONNS:
            with contextlib.suppress(Exception):
                await _send_resp(writer, b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            await _close_writer(writer)
            return
        self._per_ip_conns[peer_ip] = self._per_ip_conns.get(peer_ip, 0) + 1
        self._active_writers.add(writer)
        try:
            _set_tcp_nodelay(writer)
            now_auth = time.monotonic()
            if self._auth_fails.is_limited(peer_ip, now_auth):
                await _send_resp(writer, b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n")
                return
            head = await _read_http_head(reader, writer, timeout_s=10.0)
            if head is None:
                return
            method, target, _proto, headers, trailing, _deadline = head

            creds = self._parse_basic_auth(headers.get("proxy-authorization", ""))
            if creds is None or not self._auth_fn(*creds):
                self._auth_fails.record_fail(peer_ip, now_auth)
                await _send_resp(writer, PROXY_407_RESPONSE)
                return
            self._auth_fails.clear(peer_ip)

            if method.upper() != "CONNECT":
                await _send_resp(writer, b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                return

            parsed = self._parse_target(target)
            if parsed is None:
                await _send_resp(writer, b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            if (not self.allow_private_targets) and self._is_blocked_target_host(parsed[0]):
                await _send_resp(writer, b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                return

            connect_host = parsed[0]
            try:
                ipaddress.ip_address(connect_host.strip("[]"))
            except ValueError:
                resolved_ip = await self._resolve_ipv4(connect_host)
                if resolved_ip is not None:
                    if (not self.allow_private_targets) and self._is_blocked_target_host(resolved_ip):
                        await _send_resp(writer, b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                        return
                    connect_host = resolved_ip

            try:
                socks_reader, socks_writer = await _socks5_connect(
                    self._socks_host, self._socks_port, connect_host, parsed[1], timeout_s=10.0
                )
            except Exception:
                await _send_resp(writer, b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                return
            self._active_writers.add(socks_writer)
            _set_tcp_nodelay(socks_writer)

            await _send_resp(writer, b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if trailing:
                await _send_resp(socks_writer, trailing)

            t1 = asyncio.create_task(_pipe(reader, socks_writer, self.idle_timeout_s))
            t2 = asyncio.create_task(_pipe(socks_reader, writer, self.idle_timeout_s))
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            first = next(iter(done))
            clean_eof = not first.cancelled() and first.exception() is None and bool(first.result())
            clean_both = clean_eof
            for p in pending:
                if clean_eof:
                    try:
                        if not await asyncio.wait_for(p, timeout=2.0):
                            clean_both = False
                    except (asyncio.TimeoutError, Exception):
                        clean_both = False
                else:
                    p.cancel()
        except Exception:
            clean_both = False
        finally:
            for t in (t1, t2):
                if t is not None:
                    if not t.done():
                        t.cancel()
                    with contextlib.suppress(BaseException):
                        await t
            abort_buf = not locals().get("clean_both", False)
            await asyncio.gather(
                _close_writer(writer, abort_on_buffered=abort_buf),
                _close_writer(socks_writer, abort_on_buffered=abort_buf),
                return_exceptions=True,
            )
            self._active_writers.discard(writer)
            if socks_writer is not None:
                self._active_writers.discard(socks_writer)
            cur_cnt = self._per_ip_conns.get(peer_ip, 1) - 1
            if cur_cnt <= 0:
                self._per_ip_conns.pop(peer_ip, None)
            else:
                self._per_ip_conns[peer_ip] = cur_cnt

    def _abort_active_writers(self) -> None:
        if self._active_writers:
            for w in list(self._active_writers):
                tr = getattr(w, "transport", None)
                if tr is not None:
                    with contextlib.suppress(Exception):
                        tr.abort()
            self._active_writers.clear()

    async def stop(self) -> None:
        srv, self._server = self._server, None
        if srv is not None:
            srv.close()
        self._abort_active_writers()
        try:
            await _stop_server(srv, self._tasks, timeout_s=0.4, wait_closed=False)
        finally:
            self._abort_active_writers()
        if srv is not None:
            with contextlib.suppress(asyncio.TimeoutError, Exception):
                await asyncio.wait_for(srv.wait_closed(), timeout=0.15)


def validate_gateway_config(
    port: int,
    base_proxy_port: int,
    max_slots: int,
    ttl_s: float = 180.0,
    tg_interval_s: float = 15.0,
) -> None:
    """Validate API/proxy ports, slot bounds, port overlap, and TTL/Telegram invariants."""
    if not (1 <= max_slots <= OvpnSlotManager.MAX_SLOTS):
        raise ValueError(f"max_slots must be in 1..{OvpnSlotManager.MAX_SLOTS}, got {max_slots}")
    if port <= 1024 or port > 65535:
        raise ValueError(f"API port {port} must be in 1025..65535 (privileged ports refused)")
    if base_proxy_port <= 1024 or base_proxy_port > 65535:
        raise ValueError(f"base_proxy_port {base_proxy_port} must be in 1025..65535")
    end_proxy_port = base_proxy_port + max_slots - 1
    if end_proxy_port > 65535:
        raise ValueError(f"Proxy port range {base_proxy_port}..{end_proxy_port} exceeds 65535")
    if base_proxy_port <= port <= end_proxy_port:
        raise ValueError(f"API port {port} overlaps proxy range {base_proxy_port}..{end_proxy_port}")
    if not math.isfinite(ttl_s) or ttl_s <= 0 or ttl_s > MAX_TTL_S:
        raise ValueError(f"ttl_s must be in (0, {MAX_TTL_S:g}] and finite, got {ttl_s}")
    if not math.isfinite(tg_interval_s) or tg_interval_s < 3.0 or tg_interval_s > 3600.0:
        raise ValueError(f"tg_interval_s must be in [3, 3600] and finite, got {tg_interval_s}")


def _load_local_env(base_dir: str) -> dict[str, str]:
    """Load non-empty UFASPROXY_* settings with precedence: process env > .env > token.env."""
    env = {
        k: v.strip()
        for k, v in os.environ.items()
        if k.startswith("UFASPROXY_") and v.strip()
    }
    for fn in (".env", "token.env"):
        fp = os.path.join(base_dir, fn)
        if not os.path.isfile(fp):
            continue
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("export "):
                        line = line[7:].strip()
                    if "=" not in line:
                        continue
                    k, _, v = line.partition("=")
                    k = k.strip()
                    v = v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                        v = v[1:-1]
                    if k.startswith("UFASPROXY_") and v and k not in env:
                        env[k] = v
        except OSError:
            pass
    return env


def _provider_label(cfg_path: str) -> str:
    """Normalize multi-account provider folder name (e.g. vpns-proton-2 / vpns-proton-free -> proton)."""
    parent = os.path.basename(os.path.dirname(os.path.abspath(cfg_path))) or "default"
    low = parent.lower()
    if low.startswith(("vpns-", "vpns_")) and len(parent) > 5:
        parent = parent[5:]
        low = parent.lower()
    for base in ("proton", "surfshark", "nord", "purevpn", "pia", "express", "cyberghost", "hma"):
        if low == base or low.startswith((f"{base}-", f"{base}_")):
            return base
    return parent


def _fmt_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {mins}m"
    if mins:
        return f"{mins}m {secs}s"
    return f"{secs}s"


def _fmt_slot_ranges(slots: list[int]) -> str:
    if not slots:
        return "-"
    s_sorted = sorted(slots)
    ranges: list[str] = []
    start = prev = s_sorted[0]
    for cur in s_sorted[1:]:
        if cur == prev + 1:
            prev = cur
        else:
            ranges.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = cur
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(ranges)


def _read_host_mem_gb() -> tuple[float, float] | None:
    try:
        vals: dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    vals[parts[0].rstrip(":")] = int(parts[1])
        total_kb = vals.get("MemTotal", 0)
        if total_kb <= 0:
            return None
        avail_kb = vals.get("MemAvailable")
        if avail_kb is None:
            avail_kb = vals.get("MemFree", 0) + vals.get("Buffers", 0) + vals.get("Cached", 0)
        used_kb = max(0, total_kb - max(0, avail_kb))
        div = 1024.0 * 1024.0
        return used_kb / div, total_kb / div
    except OSError:
        return None


def _redact_tg_secret(text: str, token: str = "") -> str:
    if token:
        text = text.replace(token, "<redacted>")
    return re.sub(r"\bbot[^/\s]+", "bot<redacted>", text)


def _safe_retry_after(resp: dict[str, Any], default: float = 10.0) -> float:
    raw = (resp.get("parameters") or {}).get("retry_after")
    try:
        val = float(raw)
        if math.isfinite(val) and val > 0:
            return min(val, 3600.0)
    except (TypeError, ValueError):
        pass
    return default


def _tg_post_json_sync(
    token: str,
    method: str,
    payload: dict[str, Any],
    timeout_s: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    url = f"https://api.telegram.org/bot{token}/{method}"
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", "replace")
            parsed = json.loads(raw) if raw else {}
            if not isinstance(parsed, dict):
                return int(resp.status), {"ok": False}
            if isinstance(parsed.get("description"), str):
                parsed["description"] = _redact_tg_secret(parsed["description"], token)
            return int(resp.status), parsed
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", "replace")
            parsed = json.loads(raw) if raw else {}
            if not isinstance(parsed, dict):
                return int(exc.code), {"ok": False}
            if isinstance(parsed.get("description"), str):
                parsed["description"] = _redact_tg_secret(parsed["description"], token)
            return int(exc.code), parsed
        except Exception:
            return int(exc.code), {"ok": False, "description": _redact_tg_secret(str(exc), token)}
    except Exception as exc:
        return 0, {"ok": False, "description": _redact_tg_secret(str(exc), token)}


def detect_public_ip() -> str:
    """Auto-detect outbound WAN IPv4, skipping tun/tap interfaces when active."""
    try:
        proc = subprocess.run(
            ["ip", "-4", "route", "get", "1.1.1.1"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        out = proc.stdout or ""
        if not re.search(r"\bdev\s+(?:tun|tap)\S*", out):
            m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b", out)
            if m:
                return m.group(1)
        proc2 = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        for ln in (proc2.stdout or "").splitlines():
            m2 = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/", ln.strip())
            if m2 and not m2.group(1).startswith(("tun", "tap", "ovh", "docker", "br-", "veth", "lo")):
                return m2.group(2)
    except Exception:
        pass
    return "127.0.0.1"


@dataclass
class _SlotEntry:
    slot: int
    port: int
    user: str
    passwd: str
    proxy_url: str
    cfg: str = ""
    bridge: HttpToSocksBridge | None = None
    alive: bool = False


@dataclass
class _Lease:
    lease_id: str
    client: str
    ttl_s: float
    expires_at: float
    deadline_mono: float
    slots: dict[int, _SlotEntry]
    released: bool = False
    tenant: str = ""


class _GatewayLogBuffer(logging.Handler):
    """Bounded ring buffer of gateway warnings/errors and key operational events."""

    _INFO_EVENTS = ("Hot-reloaded", "auto-recovered", "circuit breaker", "Gateway listening")
    _SKIP_NOISE = ("Unknown child process", "child watcher", "_do_waitpid", "exit status already read")
    _OVPN_PATH_RE = re.compile(r'(?:[A-Za-z]:)?[^\s"\'(),]+?\.ovpn\b')
    _OVPN_SUFFIX_RE = re.compile(
        r"(?:\.(?:protonvpn|nordvpn(?:\.com)?|prod\.surfshark\.com)(?:[._](?:udp|tcp))?|\.(?:udp|tcp))?\.ovpn$",
        re.IGNORECASE,
    )
    _BEARER_RE = re.compile(r"\bBearer\s+\S+", re.IGNORECASE)
    _CRED_RE = re.compile(r"[^\s/:@]+:[^\s/@]+@")

    def __init__(self, maxlen: int = 35) -> None:
        super().__init__(level=logging.INFO)
        self._deque: deque[dict[str, Any]] = deque(maxlen=maxlen)

    @classmethod
    def _compact_msg(cls, raw: str) -> str:
        msg = cls._BEARER_RE.sub("Bearer ***", raw)
        msg = cls._CRED_RE.sub("***@", msg)

        def _short_ovpn(m: re.Match[str]) -> str:
            parts = [p for p in m.group(0).replace("\\", "/").split("/") if p]
            name = cls._OVPN_SUFFIX_RE.sub("", parts[-1]) or parts[-1].removesuffix(".ovpn")
            return f"{parts[-2]}/{name}" if len(parts) >= 2 else name

        msg = " ".join(cls._OVPN_PATH_RE.sub(_short_ovpn, msg).split())
        return msg[:137] + "..." if len(msg) > 140 else msg

    def emit(self, record: logging.LogRecord) -> None:
        try:
            raw = record.getMessage()
            if any(s in raw for s in self._SKIP_NOISE):
                return
            if record.levelno >= logging.ERROR:
                lvl = "ERR"
            elif record.levelno >= logging.WARNING:
                lvl = "WARN"
            elif record.levelno >= logging.INFO and any(k in raw for k in self._INFO_EVENTS):
                lvl = "INFO"
            else:
                return
            msg = self._compact_msg(raw)
            if "reap_expired" in msg and self._deque and self._deque[-1]["msg"] == msg:
                return
            self._deque.append({"ts": int(time.time()), "lvl": lvl, "msg": msg})
        except Exception:
            self.handleError(record)

    def snapshot(self) -> list[dict[str, Any]]:
        self.acquire()
        try:
            return list(self._deque)
        finally:
            self.release()


class GatewayServer:
    """HTTP Bearer-authenticated OpenVPN proxy lease gateway with TTL reaper."""

    COOLDOWN_S = 300.0
    FAIL_COOLDOWN_S = 300.0
    MAX_FAIL_COOLDOWN_S = 1800.0
    MAX_WAF_BLOCKED_COOLDOWN_S = 3600.0
    QUARANTINE_COOLDOWN_S = 21600.0
    HANDSHAKE_DEAD_COOLDOWN_S = 14400.0
    MIN_REST_COOLDOWN_S = 60.0
    SLOW_RTT_MS = 1200
    MAX_BODY_BYTES = 65536
    MAX_AUTH_ADD_BODY_BYTES = 16 * 1024 * 1024
    AUTH_CHECK_TTL_S = 600.0
    SYSTEMD_UNIT_PATH = "/etc/systemd/system/ufasproxy.service"
    AUTH_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,20}$")
    REQUEST_TIMEOUT_S = 10.0
    LEASE_CONCURRENCY = 64
    MAX_LEASE_ATTEMPTS_PER_SLOT = 8
    MAX_ROTATE_ATTEMPTS = 12
    ROTATE_TIMEOUT_S = 50.0
    MAX_RECOVERY_ATTEMPTS = 6
    RECOVERY_TIMEOUT_S = 36.0
    MAX_API_CONNS = 256
    MAX_PER_IP_API_CONNS = 128
    AUTH_FAIL_MAX = 20
    AUTH_FAIL_WINDOW_S = 60.0
    AUTH_FAIL_MAX_IPS = 2048
    NORD_MAX_CONCURRENT_HANDSHAKES = 4
    NORD_HANDSHAKE_SPACING_S = 0.5
    NORD_POST_STOP_GRACE_S = 6.0

    def __init__(
        self,
        ovpn_dir: str | list[str],
        host: str = "0.0.0.0",
        port: int = 8080,
        token: str = "",
        base_proxy_port: int = 20001,
        max_slots: int = 45,
        public_ip: str = "",
        ttl_s: float = 180.0,
        slot_manager: Any | None = None,
        reap_interval_s: float = 5.0,
        shuffle_configs: bool = False,
        udp_only: bool = False,
        tg_token: str = "",
        tg_chat_id: str = "",
        tg_interval_s: float = 15.0,
        tg_state_file: str = "",
        tg_sender: Callable[[str, dict[str, Any]], Awaitable[tuple[int, dict[str, Any]]]] | None = None,
        auth_check_interval_s: float = 900.0,
        auth_probe_fn: Callable[[str, str], Awaitable[str]] | None = None,
        slot_sweep_interval_s: float = 0.0,
    ) -> None:
        validate_gateway_config(port, base_proxy_port, max_slots, ttl_s, tg_interval_s=tg_interval_s)
        auth_iv = float(auth_check_interval_s)
        if not math.isfinite(auth_iv) or auth_iv < 0:
            raise ValueError(f"auth_check_interval_s must be >= 0 and finite, got {auth_check_interval_s}")
        self._ovpn_dir_raw = ovpn_dir
        self._shuffle_configs = shuffle_configs
        self._udp_only = udp_only
        self._configured_max_slots = max_slots
        self.ovpn_dir = ovpn_dir if isinstance(ovpn_dir, str) else ",".join(ovpn_dir)
        init_configs, init_cfg_auth, init_auth_file = discover_multi_ovpn_configs(
            ovpn_dir, shuffle=shuffle_configs, udp_only=udp_only
        )
        if not init_configs:
            raise ValueError(f"No .ovpn configs found in {ovpn_dir}")

        self.host = host
        self.port = port
        self.token = token or secrets.token_urlsafe(24)
        self._token_bytes = self.token.encode("utf-8")
        self.base_proxy_port = base_proxy_port
        self.max_slots = max_slots
        self.public_ip = public_ip or detect_public_ip()
        self.default_ttl_s = float(ttl_s)
        self.reap_interval_s = reap_interval_s
        self._apply_config_index(*self._build_config_index(init_configs, init_cfg_auth, init_auth_file))

        self.tg_token = (tg_token or "").strip()
        self.tg_chat_id = str(tg_chat_id or "").strip()
        self.tg_interval_s = float(tg_interval_s)
        if bool(self.tg_token) ^ bool(self.tg_chat_id):
            LOG.warning("Telegram live status disabled: both tg_token and tg_chat_id are required")
        self.tg_enabled = bool(self.tg_token and self.tg_chat_id)
        if tg_state_file:
            self.tg_state_file = tg_state_file
        elif self.tg_enabled and tg_sender is None:
            self.tg_state_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".tg_status_state.json")
        else:
            self.tg_state_file = ""
        self._tg_sender = tg_sender
        self._tg_lock = asyncio.Lock()
        self._tg_wake = asyncio.Event()
        self._tg_task: asyncio.Task[None] | None = None
        self._tg_msg_id: int | None = self._load_tg_msg_id() if self.tg_enabled else None
        self._tg_last_text = ""
        self._tg_last_push_mono = 0.0
        self._tg_retry_after_mono = 0.0
        self._started_mono = time.monotonic()

        if slot_manager is not None:
            self.slot_manager = slot_manager
            if getattr(self.slot_manager, "_on_unexpected_exit", None) is None and hasattr(
                self.slot_manager, "_on_unexpected_exit"
            ):
                self.slot_manager._on_unexpected_exit = self._handle_unexpected_exit
        else:
            self.slot_manager = OvpnSlotManager(
                ovpn_dir=self.ovpn_dir,
                auth_file=self._auth_file,
                on_unexpected_exit=self._handle_unexpected_exit,
                cfg_auth_map=self._cfg_auth,
            )

        self._lock = asyncio.Lock()
        self._start_sem = asyncio.Semaphore(self.LEASE_CONCURRENCY)
        self._slot_locks = {s: asyncio.Lock() for s in range(1, max_slots + 1)}
        self._leases: dict[str, _Lease] = {}
        self._pending_leases: dict[str, list[_SlotEntry]] = {}
        self._pending_clients: dict[str, str] = {}
        self._pending_tenants: dict[str, str] = {}
        self._pending_aborts: dict[str, asyncio.Event] = {}
        self._pending_dones: dict[str, asyncio.Event] = {}
        self._slot_owners: dict[int, str] = {}
        self._reserved_cfgs: dict[int, str] = {}
        self._cooldowns: dict[str, float] = {}
        self._cooldown_started: dict[str, tuple[float, float]] = {}
        self._fail_streaks: dict[str, int] = {}
        self._waf_blocked_streaks: dict[str, int] = {}
        self._hard_bad_cfgs: dict[str, float] = {}
        self._dead_dns_hosts: dict[str, float] = {}
        self._prov_health: dict[str, tuple[float, float]] = {}
        self._auth_cooldowns: dict[str, float] = {}
        self._auth_fail_streaks: dict[str, int] = {}
        self._dns_check_task: asyncio.Task[None] | None = None
        self._nord_handshake_sem = asyncio.Semaphore(self.NORD_MAX_CONCURRENT_HANDSHAKES)
        self._nord_pace_lock = asyncio.Lock()
        self._nord_last_handshake_mono: float | None = None
        self._nord_auth_grace_until: dict[str, float] = {}
        self._rr_idx = 0
        self._server: asyncio.AbstractServer | None = None
        self._reaper_task: asyncio.Task[None] | None = None
        self._slot_sweep_interval_s = max(0.0, float(slot_sweep_interval_s))
        self._last_slot_sweep_mono = time.monotonic()
        self._dead_probe_strikes: dict[int, int] = {}
        self._auth_check_task: asyncio.Task[None] | None = None
        self.auth_check_interval_s = auth_iv
        self._auth_probe_fn = auth_probe_fn
        self._auth_status_cache: dict[str, dict[str, Any]] = {}
        self._auth_ops_lock = asyncio.Lock()
        self._systemd_unit_path = self.SYSTEMD_UNIT_PATH
        self._client_tasks: set[asyncio.Task[None]] = set()
        self._recovery_tasks: set[asyncio.Task[None]] = set()
        self._recovering_slots: set[int] = set()
        self._per_ip_api_conns: dict[str, int] = {}
        self._auth_tracker = _AuthFailTracker(self.AUTH_FAIL_MAX, self.AUTH_FAIL_WINDOW_S, self.AUTH_FAIL_MAX_IPS)
        self._api_auth_fails = self._auth_tracker._fails
        self._stopping = False
        if LOG.level == logging.NOTSET and LOG.getEffectiveLevel() > logging.INFO:
            LOG.setLevel(logging.INFO)
        self._log_buf = _GatewayLogBuffer()
        LOG.addHandler(self._log_buf)

    def _build_config_index(
        self, configs: list[str], cfg_auth: dict[str, str], auth_file: str
    ) -> tuple[list[str], dict[str, str], str, Counter[str], dict[str, dict[str, list[str]]], dict[str, int], dict[str, int], bool, dict[str, tuple[str, int, str, int, str, str]], dict[tuple[str, str], list[str]], dict[str, int], int, tuple[tuple[str, str, int, int, int, int, int, tuple[int, ...], tuple[tuple[int, str, str, int, str, int, str, str], ...]], ...], tuple[str, ...]]:
        pool_by_provider = Counter(_provider_label(c) for c in configs)
        prov_unique_cfgs: dict[str, dict[str, list[str]]] = {}
        prov_caps: dict[str, int] = {}
        auth_caps: dict[str, int] = {}
        cfg_meta: dict[str, tuple[str, int, str, int, str, str]] = {}
        prov_by_ip: dict[tuple[str, str], list[str]] = {}
        prov_t02_ips: dict[str, set[str]] = {}
        seen_ak_prov: set[tuple[str, str]] = set()
        buckets_map: dict[tuple[str, str, int], list[tuple[int, str, str, int, str, int, str, str]]] = {}
        all_capped = bool(configs)
        for idx, c in enumerate(configs):
            prov = _provider_label(c)
            tier = _ovpn_region_tier(c)
            bname = os.path.basename(c).lower()
            prov_unique_cfgs.setdefault(prov, {}).setdefault(bname, []).append(c)
            ak = cfg_auth.get(c, auth_file) or os.path.dirname(os.path.abspath(c))
            cap = self._auth_cap_for(ak, c)
            if (prov, ak) not in seen_ak_prov:
                seen_ak_prov.add((prov, ak))
                if cap > 0:
                    prov_caps[prov] = prov_caps.get(prov, 0) + cap
                    auth_caps[ak] = cap
                else:
                    all_capped = False
            rip = _extract_ovpn_remote_ip(c)
            cfg_meta[c] = (prov, tier, ak, cap, bname, rip)
            buckets_map.setdefault((ak, prov, tier), []).append((idx, c, prov, tier, ak, cap, bname, rip))
            if rip:
                prov_by_ip.setdefault((prov, rip), []).append(c)
            if tier <= 2:
                prov_t02_ips.setdefault(prov, set()).add(rip or bname)
        prov_t02_counts = {p: len(s) for p, s in prov_t02_ips.items()}
        eff_max_slots = self._configured_max_slots
        if all_capped:
            prov_cap_sum = sum(prov_caps.values())
            if prov_cap_sum > 0:
                eff_max_slots = min(eff_max_slots, prov_cap_sum)
        cfg_buckets: list[tuple[str, str, int, int, int, int, int, tuple[int, ...], tuple[tuple[int, str, str, int, str, int, str, str], ...]]] = []
        ak_seen: set[str] = set()
        for (ak, prov, tier), items in buckets_map.items():
            rb = 0 if tier <= 1 else (1 if tier == 2 else (2 if tier == 3 else 3))
            pord = self._PROVIDER_ORDER.get(prov, 99)
            caps = [it[5] for it in items]
            min_cap = min(caps)
            max_cap = max(caps)
            cfg_buckets.append((ak, prov, tier, rb, pord, min_cap, max_cap, tuple(it[0] for it in items), tuple(items)))
            ak_seen.add(ak)
        return (
            configs, cfg_auth, auth_file, pool_by_provider, prov_unique_cfgs, prov_caps, auth_caps,
            all_capped, cfg_meta, prov_by_ip, prov_t02_counts, eff_max_slots, tuple(cfg_buckets), tuple(sorted(ak_seen)),
        )

    def _apply_config_index(
        self,
        configs: list[str],
        cfg_auth: dict[str, str],
        auth_file: str,
        pool_by_provider: Counter[str],
        prov_unique_cfgs: dict[str, dict[str, list[str]]],
        prov_caps: dict[str, int],
        auth_caps: dict[str, int],
        all_capped: bool,
        cfg_meta: dict[str, tuple[str, int, str, int, str, str]],
        prov_by_ip: dict[tuple[str, str], list[str]],
        prov_t02_counts: dict[str, int],
        eff_max_slots: int,
        cfg_buckets: tuple[tuple[str, str, int, int, int, int, int, tuple[int, ...], tuple[tuple[int, str, str, int, str, int, str, str], ...]], ...],
        ak_list: tuple[str, ...],
    ) -> None:
        self._configs = configs
        self._cfg_auth = cfg_auth
        self._auth_file = auth_file
        self._pool_by_provider = pool_by_provider
        self._prov_unique_cfgs = prov_unique_cfgs
        self._prov_caps = prov_caps
        self._auth_caps = auth_caps
        self._all_capped = all_capped
        self._cfg_meta = cfg_meta
        self._prov_by_ip = prov_by_ip
        self._prov_t02_counts = prov_t02_counts
        self.max_slots = eff_max_slots
        self._cfg_buckets = cfg_buckets
        self._ak_list = ak_list

    @staticmethod
    def _remote_hostname(rip: str) -> str:
        if not rip:
            return ""
        host = rip.split("+", 1)[0].strip("[]")
        if not host:
            return ""
        try:
            ipaddress.ip_address(host)
            return ""
        except ValueError:
            return host

    def _apply_dead_dns_hosts_locked(self, now: float) -> None:
        for h in [h for h, exp in self._dead_dns_hosts.items() if exp <= now]:
            self._dead_dns_hosts.pop(h, None)
        if not self._dead_dns_hosts:
            return
        for c, meta in self._cfg_meta.items():
            host = self._remote_hostname(meta[5])
            if not host:
                continue
            exp = self._dead_dns_hosts.get(host, 0.0)
            if exp <= now:
                continue
            dur = max(self.COOLDOWN_S, exp - now)
            self._mark_cooldown(c, dur)
            for sib in self._cooldown_targets(c):
                self._fail_streaks[sib] = max(self._fail_streaks.get(sib, 0), 5)
                self._hard_bad_cfgs[sib] = max(self._hard_bad_cfgs.get(sib, 0.0), now + dur)

    async def _validate_remote_dns_bg(self) -> None:
        try:
            now = time.monotonic()
            async with self._lock:
                host_to_cfgs: dict[str, list[str]] = {}
                for c, meta in self._cfg_meta.items():
                    host = self._remote_hostname(meta[5])
                    if not host:
                        continue
                    if self._dead_dns_hosts.get(host, 0.0) > now:
                        continue
                    host_to_cfgs.setdefault(host, []).append(c)
            if not host_to_cfgs or self._stopping:
                return
            sem = asyncio.Semaphore(16)
            perm_errnos = {
                getattr(socket, "EAI_NONAME", -2),
                getattr(socket, "EAI_NODATA", -5),
                -2,
                -5,
            }

            async def _check_host(host: str) -> tuple[str, int]:
                async with sem:
                    if self._stopping:
                        return host, 0
                    try:
                        await asyncio.to_thread(socket.getaddrinfo, host, None, socket.AF_INET)
                        return host, 1
                    except socket.gaierror as exc:
                        return host, (-1 if exc.errno in perm_errnos else 0)
                    except Exception:
                        return host, 0

            results = await asyncio.gather(*(_check_host(h) for h in host_to_cfgs))
            if self._stopping:
                return
            ok_cnt = sum(1 for _, st in results if st == 1)
            dead_hosts = [h for h, st in results if st == -1]
            # Only bulk-quarantine when live DNS works (ok_cnt > 0) so offline dev/test hosts never false-trigger.
            if ok_cnt <= 0 or not dead_hosts:
                return
            now = time.monotonic()
            dur = max(self.COOLDOWN_S, self.QUARANTINE_COOLDOWN_S)
            q_cnt = 0
            async with self._lock:
                for h in dead_hosts:
                    self._dead_dns_hosts[h] = now + dur
                    for c in host_to_cfgs.get(h, ()):
                        self._mark_cooldown(c, dur)
                        for sib in self._cooldown_targets(c):
                            self._fail_streaks[sib] = max(self._fail_streaks.get(sib, 0), 5)
                            self._hard_bad_cfgs[sib] = max(self._hard_bad_cfgs.get(sib, 0.0), now + dur)
                            q_cnt += 1
            LOG.warning("DNS precheck quarantined %d dead hostnames (%d configs)", len(dead_hosts), q_cnt)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            LOG.warning("DNS precheck error: %s", exc)

    def _schedule_dns_precheck(self) -> None:
        if self._stopping or not isinstance(self.slot_manager, OvpnSlotManager):
            return
        if self._dns_check_task is not None and not self._dns_check_task.done():
            self._dns_check_task.cancel()
        self._dns_check_task = asyncio.create_task(self._validate_remote_dns_bg())

    async def _api_reload(self) -> tuple[int, dict[str, Any]]:
        """Hot-reload .ovpn pool from disk without dropping active leases or tunnels."""
        def _scan_and_index():
            cfgs, c_auth, a_file = discover_multi_ovpn_configs(
                self._ovpn_dir_raw, shuffle=self._shuffle_configs, udp_only=self._udp_only
            )
            if not cfgs:
                return None
            return self._build_config_index(cfgs, c_auth, a_file)

        built = await asyncio.to_thread(_scan_and_index)
        if built is None:
            return 400, {"ok": False, "error": "no .ovpn configs found"}
        async with self._lock:
            prev_meta = self._cfg_meta
            self._apply_config_index(*built)
            for rc in self._reserved_cfgs.values():
                if rc and rc not in self._cfg_meta and rc in prev_meta:
                    self._cfg_meta[rc] = prev_meta[rc]
            if hasattr(self.slot_manager, "_cfg_auth"):
                self.slot_manager._cfg_auth = dict(self._cfg_auth)
            if hasattr(self.slot_manager, "auth_file"):
                self.slot_manager.auth_file = self._auth_file
            valid_set = set(self._configs) | {rc for rc in self._reserved_cfgs.values() if rc and os.path.isfile(rc)}
            for k in [k for k in self._cooldowns if k not in valid_set]:
                self._cooldowns.pop(k, None)
            for k in [k for k in self._cooldown_started if k not in valid_set]:
                self._cooldown_started.pop(k, None)
            for k in [k for k in self._fail_streaks if k not in valid_set]:
                self._fail_streaks.pop(k, None)
            for k in [k for k in self._waf_blocked_streaks if k not in valid_set]:
                self._waf_blocked_streaks.pop(k, None)
            for k in [k for k in self._hard_bad_cfgs if k not in valid_set]:
                self._hard_bad_cfgs.pop(k, None)
            self._apply_dead_dns_hosts_locked(time.monotonic())
            self._rr_idx %= len(self._configs)
            prov_counts = {p: len(v) for p, v in self._prov_unique_cfgs.items()}
            total_cfgs = len(self._configs)
            eff_max = self.max_slots
        if self._server is not None:
            self._schedule_dns_precheck()
        LOG.info("Hot-reloaded %d configs (max_slots=%d)", total_cfgs, eff_max)
        print(f"[ufasproxy] Hot-reloaded {total_cfgs} configs (max_slots={eff_max})", flush=True)
        return 200, {"ok": True, "total_configs": total_cfgs, "max_slots": eff_max, "providers": prov_counts}

    async def start(self) -> None:
        if self._server is not None:
            return
        self._stopping = False
        self._started_mono = time.monotonic()
        if self._log_buf not in LOG.handlers:
            LOG.addHandler(self._log_buf)
        await self.slot_manager.stop_all()
        self._server = await asyncio.start_server(self._on_client, self.host, self.port)
        self._reaper_task = asyncio.create_task(self._reaper_loop())
        if self.auth_check_interval_s > 0:
            self._auth_check_task = asyncio.create_task(self._auth_check_loop())
        if self.tg_enabled:
            self._tg_task = asyncio.create_task(self._tg_loop())
        self._schedule_dns_precheck()
        LOG.info("Gateway listening on %s:%d (public_ip=%s)", self.host, self.port, self.public_ip)

    async def stop(self) -> None:
        self._stopping = True
        if self._dns_check_task is not None:
            self._dns_check_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._dns_check_task
            self._dns_check_task = None
        if self._tg_task is not None:
            self._tg_wake.set()
            self._tg_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._tg_task
            self._tg_task = None
        if self._auth_check_task is not None:
            self._auth_check_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._auth_check_task
            self._auth_check_task = None
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reaper_task
            self._reaper_task = None
        srv, self._server = self._server, None
        await _stop_server(srv, self._client_tasks)
        rec_tasks = [t for t in self._recovery_tasks if not t.done()]
        for t in rec_tasks:
            t.cancel()
        if rec_tasks:
            await asyncio.gather(*rec_tasks, return_exceptions=True)
        self._recovery_tasks.clear()
        self._recovering_slots.clear()

        async with self._lock:
            bridges = [
                e.bridge
                for lease in self._leases.values()
                for e in lease.slots.values()
                if e.bridge is not None
            ] + [
                e.bridge
                for entries in self._pending_leases.values()
                for e in entries
                if e.bridge is not None
            ]
            for ev in self._pending_aborts.values():
                ev.set()
            for dev in self._pending_dones.values():
                dev.set()
            self._leases.clear()
            self._pending_leases.clear()
            self._pending_clients.clear()
            self._pending_tenants.clear()
            self._pending_aborts.clear()
            self._pending_dones.clear()
            self._slot_owners.clear()
            self._reserved_cfgs.clear()

        if bridges:
            await asyncio.gather(*(b.stop() for b in bridges), return_exceptions=True)
        await self.slot_manager.stop_all()
        if self.tg_enabled:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._push_tg_status(offline=True), timeout=5.0)
        LOG.removeHandler(self._log_buf)

    def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        if self._stopping or len(self._client_tasks) >= self.MAX_API_CONNS or self._per_ip_api_conns.get(peer_ip, 0) >= self.MAX_PER_IP_API_CONNS:
            with contextlib.suppress(Exception):
                writer.close()
            return
        self._per_ip_api_conns[peer_ip] = self._per_ip_api_conns.get(peer_ip, 0) + 1
        task = asyncio.create_task(self._handle_http(reader, writer, peer_ip))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_tasks.discard)

    def _is_auth_rate_limited(self, ip: str, now: float) -> bool:
        return self._auth_tracker.is_limited(ip, now)

    def _record_auth_fail(self, ip: str, now: float) -> None:
        self._auth_tracker.record_fail(ip, now)

    def _clear_auth_fail(self, ip: str) -> None:
        self._auth_tracker.clear(ip)

    def _is_authorized(self, headers: dict[str, str]) -> bool:
        auth = headers.get("authorization", "")
        parts = auth.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        return hmac.compare_digest(parts[1].strip().encode("utf-8"), self._token_bytes)

    def _clean_cooldown_for(self, cfg: str) -> float:
        if not cfg:
            return self.COOLDOWN_S
        meta = self._cfg_meta.get(cfg)
        prov = meta[0] if meta else _provider_label(cfg)
        tier = meta[1] if meta else _ovpn_region_tier(cfg)
        if tier <= 2:
            t02_cnt = self._prov_t02_counts.get(prov, 0)
            return max(90.0, min(150.0, t02_cnt * 1.0))
        return min(120.0, self.COOLDOWN_S)

    def _provider_low_ready(self, prov: str, now: float) -> bool:
        bmap = self._prov_unique_cfgs.get(prov)
        if not bmap:
            return False
        threshold = max(2, (self._prov_caps.get(prov, 0) or 10) // 2)
        ready_cnt = 0
        for cpaths in bmap.values():
            if min(self._cooldowns.get(cp, 0.0) for cp in cpaths) <= now:
                ready_cnt += 1
                if ready_cnt > threshold:
                    return False
        return True

    def _cooldown_targets(self, cfg: str) -> set[str]:
        meta = self._cfg_meta.get(cfg)
        if meta is None:
            return {cfg}
        targets = set(self._prov_unique_cfgs.get(meta[0], {}).get(meta[4], (cfg,)))
        if meta[5]:
            targets.update(self._prov_by_ip.get((meta[0], meta[5]), ()))
        return targets

    def _cfg_auth_key(self, cfg: str) -> str:
        meta = self._cfg_meta.get(cfg)
        if meta is not None:
            return meta[2]
        return self._cfg_auth.get(cfg, self._auth_file) or os.path.dirname(os.path.abspath(cfg))

    def _record_nord_grace(self, cfg: str) -> None:
        if not cfg:
            return
        meta = self._cfg_meta.get(cfg)
        prov = meta[0] if meta else _provider_label(cfg)
        if prov != "nord":
            return
        ak = self._cfg_auth_key(cfg)
        if not ak:
            return
        until = time.monotonic() + self.NORD_POST_STOP_GRACE_S
        self._nord_auth_grace_until[ak] = max(self._nord_auth_grace_until.get(ak, 0.0), until)
        self._auth_cooldowns[ak] = max(self._auth_cooldowns.get(ak, 0.0), until)

    def _mark_cooldown(
        self,
        cfg: str,
        duration_s: float | None = None,
        sibling_duration_s: float | None = None,
    ) -> None:
        if cfg:
            now = time.monotonic()
            dur = self.COOLDOWN_S if duration_s is None else duration_s
            sib_dur = dur if sibling_duration_s is None else sibling_duration_s
            cfg_ak = self._cfg_auth_key(cfg)
            for sib in self._cooldown_targets(cfg):
                same_auth = sib == cfg or self._cfg_auth_key(sib) == cfg_ak
                eff_dur = dur if same_auth else sib_dur
                if eff_dur <= 0.0 and sib != cfg:
                    continue
                exp = max(self._cooldowns.get(sib, 0.0), now + eff_dur)
                if exp > self._cooldowns.get(sib, 0.0) or sib not in self._cooldowns:
                    self._cooldowns[sib] = exp
                    self._cooldown_started[sib] = (now, exp)

    def _mark_waf_blocked(self, cfg: str) -> float:
        """Quarantine a hard-405 WAF-blocked config (1800s -> 3600s on repeat)."""
        if not cfg:
            return self.MAX_FAIL_COOLDOWN_S
        now = time.monotonic()
        prev_exp = self._cooldowns.get(cfg, 0.0)
        prev_streak = self._waf_blocked_streaks.get(cfg, 0)
        if prev_exp > 0.0 and (now - prev_exp) >= self.COOLDOWN_S:
            prev_streak = 0
        streak = prev_streak + 1
        dur = min(self.MAX_WAF_BLOCKED_COOLDOWN_S, self.MAX_FAIL_COOLDOWN_S * streak)
        self._mark_cooldown(cfg, dur)
        for sib in self._cooldown_targets(cfg):
            self._waf_blocked_streaks[sib] = max(self._waf_blocked_streaks.get(sib, 0), streak)
        return dur

    def _clear_waf_blocked_streak(self, cfg: str) -> None:
        if cfg:
            for sib in self._cooldown_targets(cfg):
                self._waf_blocked_streaks.pop(sib, None)

    def _record_provider_outcome(self, cfg: str, ok: bool) -> None:
        meta = self._cfg_meta.get(cfg)
        prov = meta[0] if meta else _provider_label(cfg)
        ok_ema, fail_ema = self._prov_health.get(prov, (0.0, 0.0))
        if ok:
            self._prov_health[prov] = (ok_ema * 0.92 + 1.0, fail_ema * 0.92)
        else:
            self._prov_health[prov] = (ok_ema * 0.92, fail_ema * 0.92 + 1.0)

    def _prov_health_penalty(self, prov: str) -> int:
        ok_ema, fail_ema = self._prov_health.get(prov, (0.0, 0.0))
        tot = ok_ema + fail_ema
        if tot < 4.0:
            return 0
        fail_rate = fail_ema / tot
        if fail_rate >= 0.70:
            return 4
        if fail_rate >= 0.45:
            return 2
        if fail_rate >= 0.25:
            return 1
        return 0

    def _mark_failed(self, cfg: str) -> None:
        """Apply escalating cooldown to repeat-failing configs and trip auth-level backoff on bursts."""
        if not cfg:
            return
        now = time.monotonic()
        targets = self._cooldown_targets(cfg)
        prev_exp = self._cooldowns.get(cfg, 0.0)
        stale_decayed = prev_exp > 0.0 and (now - prev_exp) >= self.COOLDOWN_S
        prev_streak = 0 if stale_decayed else self._fail_streaks.get(cfg, 0)
        streak = prev_streak + 1
        for sib in targets:
            if stale_decayed:
                self._fail_streaks[sib] = streak
            else:
                self._fail_streaks[sib] = max(self._fail_streaks.get(sib, 0), streak)
        meta = self._cfg_meta.get(cfg)
        prov = meta[0] if meta else _provider_label(cfg)
        ak = self._cfg_auth_key(cfg)
        fail_kinds = getattr(self.slot_manager, "_last_fail_kind", None)
        fail_kind = fail_kinds.pop(os.path.abspath(cfg), "") if isinstance(fail_kinds, dict) else ""
        auth_ev = getattr(self.slot_manager, "_auth_failed_events", {})
        ev_ts = auth_ev.get(ak)
        is_auth_fail = (fail_kind == "auth") or (
            fail_kind == "" and ev_ts is not None and (now - ev_ts) < 15.0
        )
        has_active_on_auth = any(
            self._cfg_auth_key(rc) == ak
            for rc in self._reserved_cfgs.values()
            if rc and rc != cfg
        )

        sib_dur: float | None = None
        if is_auth_fail and prov == "nord":
            # Nord session-cap / grace collisions are per-account: never 21,600s-quarantine across sibling Nord accounts.
            dur = min(self.MAX_FAIL_COOLDOWN_S, max(self.COOLDOWN_S, self.COOLDOWN_S * min(3, streak)))
            sib_dur = 0.0
        elif fail_kind in ("dns", "auth") or is_auth_fail:
            dur = max(self.COOLDOWN_S, self.QUARANTINE_COOLDOWN_S)
            for sib in targets:
                self._fail_streaks[sib] = max(self._fail_streaks.get(sib, 0), 5)
                self._hard_bad_cfgs[sib] = max(self._hard_bad_cfgs.get(sib, 0.0), now + dur)
        elif fail_kind == "probe_ban":
            ban_base = max(600.0, self.COOLDOWN_S * 2.0)
            dur = min(self.MAX_FAIL_COOLDOWN_S, ban_base * min(3, streak))
        elif fail_kind == "handshake" and streak >= 3:
            dur = 3600.0 if streak == 3 else self.HANDSHAKE_DEAD_COOLDOWN_S
        else:
            base = max(self.COOLDOWN_S, self.FAIL_COOLDOWN_S)
            steps = (base, base * 2.0, base * 3.0)
            dur = min(self.MAX_FAIL_COOLDOWN_S, steps[min(len(steps) - 1, streak - 1)])
        dur = max(self.COOLDOWN_S, dur)
        self._mark_cooldown(cfg, dur, sibling_duration_s=sib_dur)
        if prov == "nord" and fail_kind not in ("probe", "probe_ban", "dns"):
            self._record_nord_grace(cfg)
        if fail_kind != "probe_ban":
            self._record_provider_outcome(cfg, ok=False)
        if fail_kind in ("probe", "probe_ban", "dns"):
            # OpenVPN auth succeeded (or DNS failed on specific server); never ban a healthy account.
            return
        if not is_auth_fail:
            # Non-auth handshake/timeout failures are per-server, never an account-wide credential ban.
            return
        if has_active_on_auth:
            # Account is alive; transient session-cap collision after rotation only needs a brief pause
            # and must not poison _auth_failed_events used by _probe_auth_dir.
            if isinstance(auth_ev, dict):
                auth_ev.pop(ak, None)
                auth_ev.pop(os.path.dirname(os.path.abspath(cfg)), None)
            self._auth_cooldowns[ak] = max(self._auth_cooldowns.get(ak, 0.0), time.monotonic() + 18.0)
        else:
            a_streak = self._auth_fail_streaks.get(ak, 0) + 3
            self._auth_fail_streaks[ak] = a_streak
            if a_streak >= 3:
                cd_s = min(300.0, 45.0 * (2 ** min(3, a_streak - 3)))
                self._auth_cooldowns[ak] = max(self._auth_cooldowns.get(ak, 0.0), time.monotonic() + cd_s)

    def _clear_auth_failures(self, cfg: str) -> None:
        meta = self._cfg_meta.get(cfg)
        prov = meta[0] if meta else _provider_label(cfg)
        ak = meta[2] if meta else (self._cfg_auth.get(cfg, self._auth_file) or os.path.dirname(os.path.abspath(cfg)))
        self._auth_fail_streaks.pop(ak, None)
        self._auth_cooldowns.pop(ak, None)
        for sib in self._cooldown_targets(cfg):
            self._fail_streaks.pop(sib, None)
            self._hard_bad_cfgs.pop(sib, None)
        self._record_provider_outcome(cfg, ok=True)

    @contextlib.asynccontextmanager
    async def _handshake_gate(self, cfg: str):
        if _provider_label(cfg) != "nord":
            yield
            return
        ak = self._cfg_auth_key(cfg)
        grace_until = self._nord_auth_grace_until.get(ak, 0.0) if ak else 0.0
        grace_wait = grace_until - time.monotonic()
        if grace_wait > 0:
            await asyncio.sleep(min(self.NORD_POST_STOP_GRACE_S, grace_wait))
        async with self._nord_handshake_sem:
            async with self._nord_pace_lock:
                if self._nord_last_handshake_mono is not None:
                    wait_s = self._nord_last_handshake_mono + self.NORD_HANDSHAKE_SPACING_S - time.monotonic()
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                self._nord_last_handshake_mono = time.monotonic()
            yield

    _PROVIDER_CAPS = (
        ("proton-free", 1),
        ("proton_free", 1),
        ("proton", 9),
        ("surfshark", 25),
        ("nord", 2),
        ("purevpn", 9),
        ("pia", 5),
        ("express", 10),
        ("cyberghost", 6),
        ("hma", 2),
    )
    _PROVIDER_ORDER = {
        "cyberghost": 0, "surfshark": 1, "purevpn": 2, "pia": 3,
        "nord": 4, "express": 5, "proton": 6, "hma": 7,
    }

    @staticmethod
    def _auth_cap_for(auth_path: str, cfg_path: str = "") -> int:
        """Concurrent tunnel caps per auth account/provider (surfshark=25, express=10, proton=9, purevpn=9, cyberghost=6, pia=5, nord=2, hma=2, free=1)."""
        local_parts: list[str] = []
        for p in (auth_path, cfg_path):
            if not p:
                continue
            local_parts.append(os.path.basename(os.path.dirname(p)))
            local_parts.append(os.path.basename(p))
        local_low = " ".join(local_parts).lower()
        for pat, cap in GatewayServer._PROVIDER_CAPS:
            if pat in local_low:
                return cap
        low = f"{auth_path or ''} {cfg_path or ''}".lower()
        for pat, cap in GatewayServer._PROVIDER_CAPS:
            if pat in low:
                return cap
        return 0

    @staticmethod
    def _rtt_bucket_for(rtt_v: int | float | None) -> int:
        if rtt_v is None:
            return 1
        rtt_i = int(rtt_v)
        if rtt_i < 450:
            return 0
        if rtt_i < 800:
            return 1
        if rtt_i < 1200:
            return 2
        return 3

    def _pick_next_config(self, exclude: set[str], allow_cooldown_fallback: bool, avoid_auth: str = "") -> str | None:
        """Pick pre-indexed healthy configs via O(buckets) pruning while enforcing caps, dedup, and quarantine."""
        now = time.monotonic()
        used = set(self._reserved_cfgs.values()) | exclude
        n = len(self._configs)
        if n == 0:
            return None

        active_by_auth: dict[str, int] = {}
        active_by_prov: dict[str, int] = {}
        for rc_cfg in self._reserved_cfgs.values():
            if not rc_cfg:
                continue
            meta = self._cfg_meta.get(rc_cfg)
            if meta is None:
                ak = self._cfg_auth.get(rc_cfg, self._auth_file) or os.path.dirname(os.path.abspath(rc_cfg))
                pr = _provider_label(rc_cfg)
            else:
                pr, _, ak, _, _, _ = meta
            active_by_auth[ak] = active_by_auth.get(ak, 0) + 1
            active_by_prov[pr] = active_by_prov.get(pr, 0) + 1

        rtt_map = getattr(self.slot_manager, "_last_rtt_ms", None)
        if not isinstance(rtt_map, dict):
            rtt_map = {}
        rtt_get = rtt_map.get
        fast_cfgs = {c for c, rv in rtt_map.items() if rv is not None and int(rv) < 450} if rtt_map else set()

        cfg_meta = self._cfg_meta
        used_bnames = {cfg_meta[c][4] for c in used if c in cfg_meta}
        used_ips = {cfg_meta[c][5] for c in used if c in cfg_meta and cfg_meta[c][5]}

        prov_scores: dict[str, int] = {}
        for pr in self._pool_by_provider:
            pcap = self._prov_caps.get(pr, 0) or self._pool_by_provider.get(pr, 1)
            prov_scores[pr] = int((active_by_prov.get(pr, 0) / max(1, pcap)) * 5) + self._prov_health_penalty(pr)

        cd_get = self._cooldowns.get
        cd_started_get = self._cooldown_started.get
        fs_get = self._fail_streaks.get
        ws_get = self._waf_blocked_streaks.get
        hb_get = self._hard_bad_cfgs.get
        auth_cd_get = self._auth_cooldowns.get
        rr_idx = self._rr_idx
        slow_rtt_ms = self.SLOW_RTT_MS
        min_rest_s = self.MIN_REST_COOLDOWN_S
        clean_cd_fn = self._clean_cooldown_for

        has_auth_cd = any(auth_cd_get(ak, 0.0) > now for ak in self._ak_list)
        skip_modes = (True, False) if has_auth_cd else (True,)

        def _scan_cooldown_buckets(
            max_rb: int | None = None,
            require_healthy_rested: bool = False,
        ) -> tuple[int, str, str, int, str, int, str, str] | None:
            best_cd_key: tuple[int, ...] | None = None
            best_cd_item: tuple[int, str, str, int, str, int, str, str] | None = None
            for is_avoid, rb, p_score, a_cnt, tier, pord, var_cap, idxs, items in elig_buckets:
                if max_rb is not None and rb > max_rb:
                    continue
                if best_cd_key is not None and (0, 0, is_avoid, 0, 0, 0, 0, 0, rb, 0, p_score) > best_cd_key[:11]:
                    break
                blen = len(items)
                start = bisect.bisect_left(idxs, rr_idx)
                if start >= blen:
                    start = 0
                step = 1 if (blen <= 96 or require_healthy_rested) else max(1, blen // 48)
                for off in range(0, blen, step):
                    it = items[(start + off) % blen]
                    if var_cap and it[5] > 0 and a_cnt >= it[5]:
                        continue
                    c = it[1]
                    if c in used:
                        continue
                    ip_used = 1 if (it[7] and it[7] in used_ips) else 0
                    bname_used = 1 if it[6] in used_bnames else 0
                    if require_healthy_rested and (ip_used or bname_used):
                        continue
                    exp = cd_get(c, 0.0)
                    rec = cd_started_get(c)
                    if rec is not None and rec[1] == exp:
                        rested_s = max(0.0, now - rec[0])
                        cd_total_s = max(0.0, rec[1] - rec[0])
                    else:
                        cd_total_s = clean_cd_fn(c)
                        rested_s = max(0.0, cd_total_s - max(0.0, exp - now))
                    f_s = fs_get(c, 0)
                    w_s = ws_get(c, 0)
                    hard_bad = 1 if hb_get(c, 0.0) > now else 0
                    rv = rtt_get(c)
                    if rv is None:
                        rbk, is_slow = 1, 0
                    else:
                        rvi = int(rv)
                        is_slow = 1 if rvi >= slow_rtt_ms else 0
                        rbk = 0 if rvi < 450 else (1 if rvi < 800 else (2 if rvi < 1200 else 3))
                    if require_healthy_rested:
                        if f_s >= 2 or w_s > 0 or hard_bad or is_slow:
                            continue
                        if f_s == 1:
                            req_rest_s = max(min_rest_s, 120.0)
                        elif cd_total_s > 300.0:
                            req_rest_s = min(cd_total_s * 0.5, 300.0)
                        else:
                            req_rest_s = min(min_rest_s, max(30.0, cd_total_s * 0.5))
                        if rested_s < req_rest_s:
                            continue
                        rest_lt = 0
                    else:
                        rest_lt = 1 if rested_s < min_rest_s else 0
                    rem15 = int(max(0.0, exp - now) // 15)
                    rem120 = int(max(0.0, exp - now) // 120)
                    k = (
                        ip_used,
                        bname_used,
                        is_avoid,
                        hard_bad,
                        1 if f_s >= 3 else 0,
                        1 if (f_s > 0 or w_s > 0) else 0,
                        1 if w_s > 0 else 0,
                        rest_lt,
                        rb,
                        is_slow,
                        p_score,
                        rem120,
                        a_cnt,
                        tier,
                        rbk,
                        f_s + w_s,
                        rem15,
                        pord,
                        (it[0] - rr_idx) % n,
                    )
                    if best_cd_key is None or k < best_cd_key:
                        best_cd_key = k
                        best_cd_item = it
                        if k[:8] == (0, 0, is_avoid, 0, 0, 0, 0, 0) and is_slow == 0 and (rbk == 0 or not fast_cfgs) and rem15 == 0:
                            break
            return best_cd_item

        for skip_bad_auth in skip_modes:
            elig_buckets: list[
                tuple[int, int, int, int, int, int, bool, tuple[int, ...], tuple[tuple[int, str, str, int, str, int, str, str], ...]]
            ] = []
            for ak, pr, tier, rb, pord, min_cap, max_cap, idxs, items in self._cfg_buckets:
                if skip_bad_auth and auth_cd_get(ak, 0.0) > now:
                    continue
                a_cnt = active_by_auth.get(ak, 0)
                if min_cap > 0 and min_cap == max_cap and a_cnt >= max_cap:
                    continue
                is_avoid = 1 if (avoid_auth and ak == avoid_auth) else 0
                p_score = prov_scores.get(pr, 0)
                elig_buckets.append((is_avoid, rb, p_score, a_cnt, tier, pord, min_cap != max_cap, idxs, items))
            if not elig_buckets:
                continue
            elig_buckets.sort(key=lambda b: (b[0], b[1], b[2], b[3], b[4], b[5]))

            # Pass 1: fresh (non-cooldown) candidates with bucket lower-bound pruning.
            best_fresh_key: tuple[int, ...] | None = None
            best_fresh_item: tuple[int, str, str, int, str, int, str, str] | None = None
            for is_avoid, rb, p_score, a_cnt, tier, pord, var_cap, idxs, items in elig_buckets:
                if best_fresh_key is not None and (0, 0, is_avoid, rb, 0, p_score, a_cnt, tier, 0, pord) > best_fresh_key[:10]:
                    break
                blen = len(items)
                start = bisect.bisect_left(idxs, rr_idx)
                if start >= blen:
                    start = 0
                for off in range(blen):
                    it = items[(start + off) % blen]
                    if var_cap and it[5] > 0 and a_cnt >= it[5]:
                        continue
                    c = it[1]
                    if c in used or cd_get(c, 0.0) > now:
                        continue
                    rv = rtt_get(c)
                    if rv is None:
                        rbk, is_slow = 1, 0
                    else:
                        rvi = int(rv)
                        is_slow = 1 if rvi >= slow_rtt_ms else 0
                        rbk = 0 if rvi < 450 else (1 if rvi < 800 else (2 if rvi < 1200 else 3))
                    k = (
                        1 if (it[7] and it[7] in used_ips) else 0,
                        1 if it[6] in used_bnames else 0,
                        is_avoid,
                        rb,
                        is_slow,
                        p_score,
                        a_cnt,
                        tier,
                        rbk,
                        pord,
                        (it[0] - rr_idx) % n,
                    )
                    if best_fresh_key is None or k < best_fresh_key:
                        best_fresh_key = k
                        best_fresh_item = it
                        if k[0] == 0 and k[1] == 0 and is_slow == 0 and (rbk == 0 or not fast_cfgs):
                            break

            if best_fresh_item is not None and best_fresh_key is not None:
                # Prefer rested healthy Tier 0..2 configs before spilling into >1200ms / Tier 3-4 servers.
                if allow_cooldown_fallback and (best_fresh_key[3] >= 2 or best_fresh_key[4] == 1):
                    rested_t02 = _scan_cooldown_buckets(max_rb=1, require_healthy_rested=True)
                    if rested_t02 is not None:
                        self._rr_idx = (rested_t02[0] + 1) % n
                        return rested_t02[1]
                chosen_i, chosen_c = best_fresh_item[0], best_fresh_item[1]
                prev_exp = cd_get(chosen_c, 0.0)
                if prev_exp > 0.0 and (now - prev_exp) >= self.COOLDOWN_S:
                    for sib in self._cooldown_targets(chosen_c):
                        self._fail_streaks.pop(sib, None)
                        self._waf_blocked_streaks.pop(sib, None)
                        self._hard_bad_cfgs.pop(sib, None)
                self._rr_idx = (chosen_i + 1) % n
                return chosen_c

            if not allow_cooldown_fallback:
                continue

            # Pass 2: cooldown fallback with bucket lower-bound pruning and bounded sampling on large buckets.
            best_cd_item = _scan_cooldown_buckets(max_rb=None, require_healthy_rested=False)
            if best_cd_item is not None:
                self._rr_idx = (best_cd_item[0] + 1) % n
                return best_cd_item[1]

        return None

    def _schedule_slot_recovery(self, lease_id: str, entry: _SlotEntry, failed_cfg: str) -> None:
        """Queue background slot recovery if lease/slot are active, dead, and not already recovering. Caller holds self._lock."""
        if self._stopping:
            return
        lease = self._leases.get(lease_id)
        if (
            lease is None
            or lease.released
            or entry.alive
            or entry.cfg != ""
            or self._slot_owners.get(entry.slot) != lease_id
            or entry.slot in self._recovering_slots
        ):
            return
        self._recovering_slots.add(entry.slot)
        t = asyncio.create_task(self._recover_dead_slot(lease_id, entry, failed_cfg))
        self._recovery_tasks.add(t)
        t.add_done_callback(self._recovery_tasks.discard)

    async def _maybe_schedule_rotate_recovery(self, body: dict[str, Any]) -> None:
        lease_id = body.get("lease_id")
        proxy_url = body.get("proxy")
        if not isinstance(lease_id, str) or not lease_id or not isinstance(proxy_url, str) or not proxy_url:
            return
        async with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None or lease.released:
                return
            entry = self._match_lease_entry(lease, proxy_url)
            if entry is not None:
                self._schedule_slot_recovery(lease_id, entry, "")

    async def _recover_dead_slot(self, lease_id: str, entry: _SlotEntry, failed_cfg: str) -> None:
        """Attempt bounded single-pass recovery for a slot whose tunnel exited unexpectedly."""
        slot = entry.slot
        lock = self._slot_locks.get(slot)
        if lock is None:
            self._recovering_slots.discard(slot)
            return

        async def _cleanup_attempt(cfg_name: str, br: HttpToSocksBridge | None = None) -> None:
            if br is not None:
                with contextlib.suppress(Exception, asyncio.TimeoutError):
                    await asyncio.wait_for(br.stop(), timeout=3.0)
            with contextlib.suppress(Exception, asyncio.TimeoutError):
                await asyncio.wait_for(self.slot_manager.stop_slot(slot), timeout=6.0)
            async with self._lock:
                if self._reserved_cfgs.get(slot) == cfg_name:
                    self._reserved_cfgs.pop(slot, None)

        lock_wait_s = min(15.0, max(0.05, self.RECOVERY_TIMEOUT_S))
        try:
            await asyncio.wait_for(lock.acquire(), timeout=lock_wait_s)
        except (asyncio.TimeoutError, TimeoutError):
            self._recovering_slots.discard(slot)
            return

        rec_deadline = time.monotonic() + self.RECOVERY_TIMEOUT_S
        try:
            attempted: set[str] = {failed_cfg} if failed_cfg else set()
            failed_ak = self._cfg_meta[failed_cfg][2] if failed_cfg in self._cfg_meta else ""
            min_rec_rem = min(15.0, self.RECOVERY_TIMEOUT_S * 0.45)
            for _attempt in range(self.MAX_RECOVERY_ATTEMPTS):
                rem = rec_deadline - time.monotonic()
                if rem <= (min_rec_rem if _attempt > 0 else 0.0):
                    return
                async with self._lock:
                    if self._stopping:
                        return
                    lease = self._leases.get(lease_id)
                    if (
                        lease is None
                        or lease.released
                        or entry.alive
                        or entry.cfg != ""
                        or self._slot_owners.get(slot) != lease_id
                    ):
                        return
                    new_cfg = self._pick_next_config(attempted, allow_cooldown_fallback=True, avoid_auth=failed_ak)
                    if new_cfg is None:
                        return
                    attempted.add(new_cfg)
                    self._reserved_cfgs[slot] = new_cfg

                ok = False
                start_fn = getattr(self.slot_manager, "start_slot", None) or self.slot_manager.rotate_slot

                async def _attempt_start() -> bool:
                    async with self._handshake_gate(new_cfg):
                        async with self._start_sem:
                            return await start_fn(slot, new_cfg)

                try:
                    ok = await asyncio.wait_for(_attempt_start(), timeout=rem)
                except (asyncio.TimeoutError, TimeoutError):
                    LOG.warning("slot %d auto-recovery timed out after %.1fs", slot, rem)
                    await _cleanup_attempt(new_cfg)
                    return
                except Exception as exc:
                    LOG.warning("slot %d auto-recovery error: %s", slot, exc)
                    ok = False
                except BaseException:
                    await _cleanup_attempt(new_cfg)
                    raise

                if ok:
                    async with self._lock:
                        cur_lease = self._leases.get(lease_id)
                        still_valid = (
                            not self._stopping
                            and cur_lease is not None
                            and not cur_lease.released
                            and not entry.alive
                            and entry.cfg == ""
                            and self._slot_owners.get(slot) == lease_id
                        )
                        ttl_s = cur_lease.ttl_s if cur_lease is not None else self.default_ttl_s
                    if not still_valid:
                        await _cleanup_attempt(new_cfg)
                        return

                    new_bridge = HttpToSocksBridge(host=self.host, idle_timeout_s=min(180.0, max(60.0, ttl_s)))
                    try:
                        await new_bridge.start(
                            entry.port,
                            f"198.18.{slot}.2",
                            1080,
                            make_basic_auth_fn(entry.user, entry.passwd),
                        )
                    except Exception as exc:
                        LOG.warning("slot %d auto-recovery bridge start failed: %s", slot, exc)
                        await _cleanup_attempt(new_cfg, new_bridge)
                        return
                    except BaseException:
                        await _cleanup_attempt(new_cfg, new_bridge)
                        raise

                    commit_ok = False
                    async with self._lock:
                        cur_lease = self._leases.get(lease_id)
                        if (
                            not self._stopping
                            and cur_lease is not None
                            and not cur_lease.released
                            and not entry.alive
                            and entry.cfg == ""
                            and self._slot_owners.get(slot) == lease_id
                        ):
                            entry.cfg = new_cfg
                            entry.bridge = new_bridge
                            entry.alive = True
                            self._fail_streaks.pop(new_cfg, None)
                            self._clear_auth_failures(new_cfg)
                            commit_ok = True
                        elif self._reserved_cfgs.get(slot) == new_cfg:
                            self._reserved_cfgs.pop(slot, None)
                    if not commit_ok:
                        await _cleanup_attempt(new_cfg, new_bridge)
                        return
                    LOG.info("slot %d auto-recovered lease %s with %s", slot, lease_id, os.path.basename(new_cfg))
                    self._notify_tg_dirty()
                    return

                async with self._lock:
                    if self._reserved_cfgs.get(slot) == new_cfg:
                        self._reserved_cfgs.pop(slot, None)
                    self._mark_failed(new_cfg)
        finally:
            lock.release()
            self._recovering_slots.discard(slot)

    async def _handle_unexpected_exit(self, slot: int, cfg: str) -> None:
        lock = self._slot_locks.get(slot)
        if lock is None:
            return
        async with lock:
            bridge: HttpToSocksBridge | None = None
            active_crash = False
            recover_args: tuple[str, _SlotEntry, str] | None = None
            async with self._lock:
                if cfg and self._reserved_cfgs.get(slot) == cfg:
                    self._reserved_cfgs.pop(slot, None)
                lease_id = self._slot_owners.get(slot)
                entry: _SlotEntry | None = None
                lease: _Lease | None = None
                if lease_id:
                    lease = self._leases.get(lease_id)
                    if lease is not None:
                        entry = lease.slots.get(slot)
                    elif lease_id in self._pending_leases:
                        entry = next((e for e in self._pending_leases[lease_id] if e.slot == slot), None)
                active_crash = bool(entry is not None and cfg and entry.cfg == cfg)
                if active_crash:
                    self._mark_failed(cfg)
                else:
                    self._mark_cooldown(cfg, self._clean_cooldown_for(cfg), sibling_duration_s=0.0)
                    self._record_nord_grace(cfg)
                if active_crash and entry is not None:
                    bridge = entry.bridge
                    entry.bridge = None
                    entry.cfg = ""
                    entry.alive = False
                    if not self._stopping and lease is not None and not lease.released and lease_id:
                        recover_args = (lease_id, entry, cfg)
            if bridge is not None:
                await bridge.stop()
            if active_crash:
                with contextlib.suppress(Exception):
                    await self.slot_manager.stop_slot(slot)
                self._notify_tg_dirty()
                if recover_args is not None and not self._stopping:
                    async with self._lock:
                        self._schedule_slot_recovery(*recover_args)

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        lines = [
            f"HTTP/1.1 {status} {reason}",
            "Content-Type: application/json",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        await _send_resp(writer, ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)

    async def _read_json_body(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        trailing: bytes,
        deadline: float,
        max_bytes: int | None = None,
    ) -> dict[str, Any] | None:
        limit = self.MAX_BODY_BYTES if max_bytes is None else max_bytes
        raw_cl = headers.get("content-length")
        body_bytes = b""
        if raw_cl is not None:
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                await self._send_json(writer, 400, "Bad Request", {"ok": False, "error": "invalid Content-Length"})
                return None
            cl = int(raw_cl)
            if cl > limit:
                msg = "body exceeds 64KB" if limit == self.MAX_BODY_BYTES else f"body exceeds {limit} bytes"
                await self._send_json(writer, 413, "Payload Too Large", {"ok": False, "error": msg})
                return None
            if cl > 0:
                if len(trailing) >= cl:
                    body_bytes = trailing[:cl]
                else:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        await self._send_json(writer, 408, "Request Timeout", {"ok": False, "error": "body timeout"})
                        return None
                    try:
                        more = await asyncio.wait_for(reader.readexactly(cl - len(trailing)), timeout=rem)
                    except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                        await self._send_json(writer, 400, "Bad Request", {"ok": False, "error": "incomplete body"})
                        return None
                    body_bytes = trailing + more
        if not body_bytes:
            return {}
        def _reject_json_constant(val: str) -> Any:
            raise ValueError(f"invalid JSON constant: {val}")

        try:
            parsed = json.loads(body_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
        except Exception:
            await self._send_json(writer, 400, "Bad Request", {"ok": False, "error": "invalid JSON"})
            return None
        if not isinstance(parsed, dict):
            await self._send_json(writer, 400, "Bad Request", {"ok": False, "error": "JSON body must be an object"})
            return None
        return parsed

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer_ip: str = "unknown") -> None:
        try:
            head = await _read_http_head(reader, writer, timeout_s=self.REQUEST_TIMEOUT_S)
            if head is None:
                return
            method, raw_path, _proto, headers, trailing, deadline = head
            method = method.upper()
            path = raw_path.split("?", 1)[0]

            now_auth = time.monotonic()
            if self._is_auth_rate_limited(peer_ip, now_auth):
                await self._send_json(
                    writer,
                    429,
                    "Too Many Requests",
                    {"ok": False, "error": "too many failed auth attempts"},
                    {"Retry-After": str(int(self.AUTH_FAIL_WINDOW_S))},
                )
                return

            if not self._is_authorized(headers):
                self._record_auth_fail(peer_ip, now_auth)
                await self._send_json(
                    writer,
                    401,
                    "Unauthorized",
                    {"ok": False, "error": "unauthorized"},
                    {"WWW-Authenticate": 'Bearer realm="ufasproxy"'},
                )
                return
            self._clear_auth_fail(peer_ip)

            if path == "/status":
                if method != "GET":
                    await self._send_json(writer, 405, "Method Not Allowed", {"ok": False, "error": "use GET"})
                    return
                status_code, payload = await self._api_status()
            elif path == "/reload":
                if method != "POST":
                    await self._send_json(writer, 405, "Method Not Allowed", {"ok": False, "error": "use POST"})
                    return
                status_code, payload = await self._api_reload()
            elif path == "/decommission":
                if method != "POST":
                    await self._send_json(writer, 405, "Method Not Allowed", {"ok": False, "error": "use POST"})
                    return
                status_code, payload = await self._api_decommission()
            elif path == "/auths":
                if method != "GET":
                    await self._send_json(writer, 405, "Method Not Allowed", {"ok": False, "error": "use GET"})
                    return
                status_code, payload = await self._api_auths_list()
            elif path in ("/auths/check", "/auths/add", "/auths/remove"):
                if method != "POST":
                    await self._send_json(writer, 405, "Method Not Allowed", {"ok": False, "error": "use POST"})
                    return
                max_b = self.MAX_AUTH_ADD_BODY_BYTES if path == "/auths/add" else self.MAX_BODY_BYTES
                body_dl = max(deadline, time.monotonic() + 30.0) if path == "/auths/add" else deadline
                body = await self._read_json_body(reader, writer, headers, trailing, body_dl, max_bytes=max_b)
                if body is None:
                    return
                if path == "/auths/check":
                    status_code, payload = await self._api_auths_check(body)
                elif path == "/auths/add":
                    status_code, payload = await self._api_auths_add(body)
                else:
                    status_code, payload = await self._api_auths_remove(body)
            elif path in ("/lease", "/rotate", "/heartbeat", "/release"):
                if method != "POST":
                    await self._send_json(writer, 405, "Method Not Allowed", {"ok": False, "error": "use POST"})
                    return
                body = await self._read_json_body(reader, writer, headers, trailing, deadline)
                if body is None:
                    return
                peer_closed = False
                if path in ("/lease", "/rotate"):
                    op_coro = self._api_lease(body) if path == "/lease" else self._api_rotate(body)
                    op_task = asyncio.create_task(op_coro)
                    eof_task = asyncio.create_task(reader.read(1))
                    try:
                        done, _ = await asyncio.wait((op_task, eof_task), return_when=asyncio.FIRST_COMPLETED)
                        if eof_task in done and op_task not in done:
                            eof_val = b""
                            with contextlib.suppress(Exception):
                                eof_val = eof_task.result()
                            if not eof_val:
                                peer_closed = True
                                op_task.cancel()
                                with contextlib.suppress(BaseException):
                                    await op_task
                                if path == "/rotate" and not self._stopping:
                                    await self._maybe_schedule_rotate_recovery(body)
                                return
                        if not op_task.done():
                            status_code, payload = await op_task
                        else:
                            status_code, payload = op_task.result()
                        if eof_task.done():
                            eof_val = b""
                            with contextlib.suppress(Exception):
                                eof_val = eof_task.result()
                            if not eof_val:
                                peer_closed = True
                    finally:
                        if not eof_task.done():
                            eof_task.cancel()
                        with contextlib.suppress(BaseException):
                            await eof_task
                        if not op_task.done():
                            op_task.cancel()
                            with contextlib.suppress(BaseException):
                                await op_task
                    if peer_closed:
                        if path == "/lease" and status_code == 200 and isinstance(payload, dict) and payload.get("lease_id"):
                            with contextlib.suppress(Exception):
                                await self._release_lease(str(payload["lease_id"]))
                        return
                elif path == "/heartbeat":
                    status_code, payload = await self._api_heartbeat(body)
                else:
                    status_code, payload = await self._api_release(body)
            else:
                status_code, payload = 404, {"ok": False, "error": "not found"}

            reasons = {
                200: "OK",
                400: "Bad Request",
                404: "Not Found",
                405: "Method Not Allowed",
                409: "Conflict",
                503: "Service Unavailable",
            }
            created_lease_id = (
                str(payload["lease_id"])
                if path == "/lease" and status_code == 200 and isinstance(payload, dict) and payload.get("lease_id")
                else ""
            )
            try:
                if writer.is_closing():
                    raise ConnectionResetError("client closed connection before response")
                await self._send_json(writer, status_code, reasons.get(status_code, "Error"), payload)
            except BaseException:
                if created_lease_id:
                    with contextlib.suppress(Exception):
                        await self._release_lease(created_lease_id)
                raise
        except asyncio.TimeoutError:
            with contextlib.suppress(Exception):
                await self._send_json(writer, 408, "Request Timeout", {"ok": False, "error": "request timeout"})
        except Exception:
            pass
        finally:
            await _close_writer(writer)
            cur_api = self._per_ip_api_conns.get(peer_ip, 1) - 1
            if cur_api <= 0:
                self._per_ip_api_conns.pop(peer_ip, None)
            else:
                self._per_ip_api_conns[peer_ip] = cur_api

    def _collect_status_locked(self, now: float) -> dict[str, Any]:
        """Collect consistent slot, per-provider pool/cooldown, and lease snapshot. Caller holds self._lock."""
        active_by_prov = Counter(_provider_label(cfg) for cfg in self._reserved_cfgs.values() if cfg)
        providers: list[dict[str, Any]] = []
        tot_pool = 0
        tot_ready = 0
        tot_blk = 0
        for prov in sorted(self._prov_unique_cfgs.keys()):
            bmap = self._prov_unique_cfgs[prov]
            total_u = len(bmap)
            ready_u = 0
            blocked_u = 0
            next_cd = float("inf")
            for cpaths in bmap.values():
                rem_min = min(max(0.0, self._cooldowns.get(cp, 0.0) - now) for cp in cpaths)
                if rem_min <= 0.0:
                    ready_u += 1
                else:
                    if rem_min < next_cd:
                        next_cd = rem_min
                    if any(self._waf_blocked_streaks.get(cp, 0) > 0 for cp in cpaths):
                        blocked_u += 1
            tot_pool += total_u
            tot_ready += ready_u
            tot_blk += blocked_u
            providers.append({
                "provider": prov,
                "active": active_by_prov.get(prov, 0),
                "cap": self._prov_caps.get(prov, 0),
                "ready": ready_u,
                "total": total_u,
                "blocked_405": blocked_u,
                "next_cd_s": round(next_cd, 1) if next_cd < float("inf") else 0.0,
            })
        leases = sorted(
            (
                {
                    "lease_id": ls.lease_id,
                    "client": ls.client,
                    "tenant": ls.tenant,
                    "count": len(ls.slots),
                    "active_proxies": sum(1 for e in ls.slots.values() if e.alive),
                    "slots": sorted(ls.slots.keys()),
                    "ttl_s": ls.ttl_s,
                    "expires_at": ls.expires_at,
                    "rem_ttl_s": max(0, int(ls.deadline_mono - now)),
                }
                for ls in self._leases.values()
                if not ls.released
            ),
            key=lambda item: item["slots"][0] if item["slots"] else 9999,
        )
        return {
            "active_slots": len(self._slot_owners),
            "pending_slots": sum(len(v) for v in self._pending_leases.values()),
            "max_slots": self.max_slots,
            "uptime_s": round(max(0.0, now - self._started_mono), 1),
            "total_configs": len(self._configs),
            "cooldown_configs": sum(1 for until in self._cooldowns.values() if until > now),
            "waf_blocked_configs": tot_blk,
            "unique_configs": tot_pool,
            "fresh_configs": tot_ready,
            "providers": providers,
            "leases": leases,
            "logs": self._log_buf.snapshot(),
        }

    async def _api_status(self) -> tuple[int, dict[str, Any]]:
        now = time.monotonic()
        async with self._lock:
            snap = self._collect_status_locked(now)
            snap.pop("pending_slots", None)
            return 200, {"ok": True, **snap}

    async def _rollback_reserved(
        self, entries: list[_SlotEntry], lease_id: str | None = None, expected_owner: str | None = None
    ) -> None:
        owner_chk = expected_owner or lease_id
        slots = sorted(e.slot for e in entries)
        async with contextlib.AsyncExitStack() as stack:
            for s in slots:
                await stack.enter_async_context(self._slot_locks[s])
            async with self._lock:
                owned = [e for e in entries if not owner_chk or self._slot_owners.get(e.slot) == owner_chk]
            owned_slots = sorted(e.slot for e in owned)
            bridges = [e.bridge for e in owned if e.bridge is not None]
            for e in owned:
                e.bridge = None
                e.alive = False
                e.cfg = ""
            if bridges:
                await asyncio.gather(*(b.stop() for b in bridges), return_exceptions=True)
            if owned_slots:
                with contextlib.suppress(Exception):
                    await self.slot_manager.stop_slots_batch(owned_slots)
            async with self._lock:
                for s in owned_slots:
                    if not owner_chk or self._slot_owners.get(s) == owner_chk:
                        self._slot_owners.pop(s, None)
                        self._reserved_cfgs.pop(s, None)
                if lease_id is not None:
                    self._pending_leases.pop(lease_id, None)
                    self._pending_clients.pop(lease_id, None)
                    self._pending_tenants.pop(lease_id, None)
                    self._pending_aborts.pop(lease_id, None)

    async def _api_lease(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        count = body.get("count")
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            return 400, {"ok": False, "error": "count must be a positive integer"}
        raw_ttl = body.get("ttl_s", self.default_ttl_s)
        if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, (int, float)):
            return 400, {"ok": False, "error": "ttl_s must be > 0"}
        try:
            ttl_s = float(raw_ttl)
        except OverflowError:
            return 400, {"ok": False, "error": "ttl_s must be finite"}
        if not math.isfinite(ttl_s) or ttl_s <= 0 or ttl_s > MAX_TTL_S:
            return 400, {"ok": False, "error": f"ttl_s must be in (0, {MAX_TTL_S:g}]"}
        client = str(body.get("client", ""))[:64]
        tenant = str(body.get("tenant", ""))[:64]
        allow_partial = bool(body.get("allow_partial", False))
        if body.get("replace_client") and client:
            async with self._lock:
                pending_wait = []
                for plid, pcli in list(self._pending_clients.items()):
                    if pcli == client and self._pending_tenants.get(plid, "") == tenant:
                        ev = self._pending_aborts.get(plid)
                        if ev is not None:
                            ev.set()
                        dev = self._pending_dones.get(plid)
                        if dev is not None:
                            pending_wait.append(dev)
            if pending_wait:
                wait_tasks = [asyncio.create_task(d.wait()) for d in pending_wait]
                try:
                    done_w, pending_w = await asyncio.wait(wait_tasks, timeout=15.0)
                    for wt in done_w:
                        with contextlib.suppress(BaseException):
                            wt.result()
                    if pending_w:
                        for wt in pending_w:
                            wt.cancel()
                        await asyncio.gather(*pending_w, return_exceptions=True)
                        return 503, {"ok": False, "error": "previous client lease teardown still finishing; retry"}
                except BaseException:
                    for wt in wait_tasks:
                        if not wt.done():
                            wt.cancel()
                    await asyncio.gather(*wait_tasks, return_exceptions=True)
                    raise
            async with self._lock:
                stale_lids = [
                    lid
                    for lid, ls in self._leases.items()
                    if not ls.released and ls.client == client and ls.tenant == tenant
                ]
            for stale_lid in stale_lids:
                with contextlib.suppress(Exception):
                    await self._release_lease(stale_lid)

        lease_id = secrets.token_hex(12)
        abort_event = asyncio.Event()
        done_event = asyncio.Event()
        async with self._lock:
            if self._stopping:
                return 503, {"ok": False, "error": "server shutting down"}
            pending_unreserved = sum(1 for s in self._slot_owners if s not in self._reserved_cfgs)
            cap_headroom = max(0, self.max_slots - len(self._slot_owners))
            if self._all_capped and self._auth_caps:
                active_by_auth: Counter[str] = Counter()
                for rc_cfg in self._reserved_cfgs.values():
                    if rc_cfg and rc_cfg in self._cfg_meta:
                        active_by_auth[self._cfg_meta[rc_cfg][2]] += 1
                auth_cap_rem = sum(max(0, cap - active_by_auth.get(ak, 0)) for ak, cap in self._auth_caps.items())
                cap_headroom = min(cap_headroom, max(0, auth_cap_rem - pending_unreserved))
            free_slots = [s for s in range(1, self.max_slots + 1) if s not in self._slot_owners][:cap_headroom]
            avail_cfgs = max(0, len(set(self._configs) - set(self._reserved_cfgs.values())) - pending_unreserved)
            if allow_partial and free_slots and avail_cfgs > 0:
                count = min(count, len(free_slots), avail_cfgs)
            if count > len(free_slots):
                return 409, {
                    "ok": False,
                    "error": f"insufficient capacity: requested {count}, available {len(free_slots)}",
                }
            if count > avail_cfgs:
                return 409, {
                    "ok": False,
                    "error": f"insufficient unused configs: requested {count}, available {avail_cfgs}",
                }
            reserved = free_slots[:count]
            entries: list[_SlotEntry] = []
            for s in reserved:
                self._slot_owners[s] = lease_id
                port = self.base_proxy_port + s - 1
                user = f"u{s}_{secrets.token_hex(3)}"
                passwd = secrets.token_hex(12)
                entries.append(
                    _SlotEntry(
                        slot=s,
                        port=port,
                        user=user,
                        passwd=passwd,
                        proxy_url=f"http://{user}:{passwd}@{self.public_ip}:{port}",
                    )
                )
            self._pending_leases[lease_id] = entries
            if client:
                self._pending_clients[lease_id] = client
            if tenant:
                self._pending_tenants[lease_id] = tenant
            self._pending_aborts[lease_id] = abort_event
            self._pending_dones[lease_id] = done_event

        sem = self._start_sem
        attempted: set[str] = set()
        lease_budget_s = min(165.0, max(75.0, count * 8.0))

        async def _start_one(entry: _SlotEntry) -> bool:
            async with self._slot_locks[entry.slot]:
                for _attempt in range(self.MAX_LEASE_ATTEMPTS_PER_SLOT):
                    if abort_event.is_set() or self._stopping:
                        return False
                    async with self._lock:
                        cfg = self._pick_next_config(attempted, allow_cooldown_fallback=True)
                        if cfg is None:
                            if not allow_partial:
                                abort_event.set()
                            return False
                        attempted.add(cfg)
                        self._reserved_cfgs[entry.slot] = cfg

                    ok = False
                    try:
                        async with self._handshake_gate(cfg):
                            async with sem:
                                ok = await self.slot_manager.start_slot(entry.slot, cfg)
                    except Exception as exc:
                        LOG.warning("slot %d start_slot error: %s", entry.slot, exc)
                        ok = False

                    if ok:
                        if abort_event.is_set() or self._stopping:
                            with contextlib.suppress(Exception):
                                await self.slot_manager.stop_slot(entry.slot)
                            async with self._lock:
                                if self._reserved_cfgs.get(entry.slot) == cfg:
                                    self._reserved_cfgs.pop(entry.slot, None)
                            return False
                        bridge = HttpToSocksBridge(host=self.host, idle_timeout_s=min(180.0, max(60.0, ttl_s)))
                        try:
                            await bridge.start(
                                entry.port,
                                f"198.18.{entry.slot}.2",
                                1080,
                                make_basic_auth_fn(entry.user, entry.passwd),
                            )
                            async with self._lock:
                                if self._stopping or abort_event.is_set():
                                    abort_now = True
                                else:
                                    entry.cfg = cfg
                                    entry.bridge = bridge
                                    entry.alive = True
                                    self._fail_streaks.pop(cfg, None)
                                    self._clear_auth_failures(cfg)
                                    abort_now = False
                        except Exception as exc:
                            LOG.warning("slot %d bridge bind failed on %d: %s", entry.slot, entry.port, exc)
                            if not allow_partial:
                                abort_event.set()
                            abort_now = True
                        except BaseException:
                            with contextlib.suppress(Exception):
                                await bridge.stop()
                            with contextlib.suppress(Exception):
                                await self.slot_manager.stop_slot(entry.slot)
                            async with self._lock:
                                if self._reserved_cfgs.get(entry.slot) == cfg:
                                    self._reserved_cfgs.pop(entry.slot, None)
                            raise
                        if abort_now:
                            await bridge.stop()
                            with contextlib.suppress(Exception):
                                await self.slot_manager.stop_slot(entry.slot)
                            async with self._lock:
                                if self._reserved_cfgs.get(entry.slot) == cfg:
                                    self._reserved_cfgs.pop(entry.slot, None)
                            return False
                        return True

                    async with self._lock:
                        if self._reserved_cfgs.get(entry.slot) == cfg:
                            self._reserved_cfgs.pop(entry.slot, None)
                        self._mark_failed(cfg)
                if not allow_partial:
                    abort_event.set()
                return False

        tasks = [asyncio.create_task(_start_one(e)) for e in entries]
        committed = False
        try:
            _done_t, pending_t = await asyncio.wait(tasks, timeout=lease_budget_s)
            if pending_t:
                abort_event.set()
                for t in pending_t:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await self._rollback_reserved(entries, lease_id=lease_id)
                return 503, {"ok": False, "error": f"lease timed out after {int(lease_budget_s)}s"}
            results: list[Any] = []
            for t in tasks:
                if t.cancelled():
                    results.append(asyncio.CancelledError())
                else:
                    exc = t.exception()
                    results.append(exc if exc is not None else t.result())

            if self._stopping or abort_event.is_set():
                await self._rollback_reserved(entries, lease_id=lease_id)
                return 503, {"ok": False, "error": "failed to start all requested OpenVPN slots"}

            commit_entries = entries
            if not all(r is True for r in results):
                if not allow_partial:
                    await self._rollback_reserved(entries, lease_id=lease_id)
                    return 503, {"ok": False, "error": "failed to start all requested OpenVPN slots"}
                ok_entries = [e for e, r in zip(entries, results) if r is True and e.alive and e.cfg]
                bad_entries = [e for e in entries if e not in ok_entries]
                if not ok_entries:
                    await self._rollback_reserved(entries, lease_id=lease_id)
                    return 503, {"ok": False, "error": "failed to start all requested OpenVPN slots"}
                async with self._lock:
                    self._pending_leases[lease_id] = ok_entries
                if bad_entries:
                    await self._rollback_reserved(bad_entries, lease_id=None, expected_owner=lease_id)
                entries = ok_entries
                commit_entries = ok_entries

            now_wall = time.time()
            now_mono = time.monotonic()
            lease = _Lease(
                lease_id=lease_id,
                client=client,
                ttl_s=ttl_s,
                expires_at=now_wall + ttl_s,
                deadline_mono=now_mono + ttl_s,
                slots={e.slot: e for e in commit_entries},
                tenant=tenant,
            )
            async with self._lock:
                if not self._stopping and not abort_event.is_set() and all(
                    e.alive and e.cfg and self._reserved_cfgs.get(e.slot) == e.cfg for e in commit_entries
                ):
                    self._pending_leases.pop(lease_id, None)
                    self._pending_clients.pop(lease_id, None)
                    self._pending_tenants.pop(lease_id, None)
                    self._pending_aborts.pop(lease_id, None)
                    self._leases[lease_id] = lease
                    committed = True
            if not committed:
                await self._rollback_reserved(commit_entries, lease_id=lease_id)
                return 503, {"ok": False, "error": "lease slot exited before commit"}
            self._notify_tg_dirty()
            return 200, {
                "lease_id": lease_id,
                "proxies": [e.proxy_url for e in commit_entries],
                "expires_at": lease.expires_at,
            }
        except BaseException:
            if not committed:
                abort_event.set()
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await self._rollback_reserved(entries, lease_id=lease_id)
            raise
        finally:
            self._pending_leases.pop(lease_id, None)
            self._pending_clients.pop(lease_id, None)
            self._pending_tenants.pop(lease_id, None)
            self._pending_aborts.pop(lease_id, None)
            self._pending_dones.pop(lease_id, None)
            done_event.set()

    @staticmethod
    def _match_lease_entry(lease: _Lease, proxy_url: str) -> _SlotEntry | None:
        exact = next((e for e in lease.slots.values() if e.proxy_url == proxy_url), None)
        if exact is not None:
            return exact
        try:
            parsed = urllib.parse.urlsplit(proxy_url)
            target = (parsed.port, parsed.username, parsed.password)
        except ValueError:
            return None
        if target[0] is None or target[1] is None or target[2] is None:
            return None
        return next(
            (e for e in lease.slots.values() if (e.port, e.user, e.passwd) == target),
            None,
        )

    async def _api_rotate(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        lease_id = body.get("lease_id")
        proxy_url = body.get("proxy")
        if not isinstance(lease_id, str) or not lease_id or not isinstance(proxy_url, str) or not proxy_url:
            return 400, {"ok": False, "error": "lease_id and proxy are required"}

        async with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None or lease.released:
                return 404, {"ok": False, "error": "unknown lease"}
            entry = self._match_lease_entry(lease, proxy_url)
            if entry is None:
                return 404, {"ok": False, "error": "unknown proxy in lease"}

        async def _abort_if_closed(
            cfg_to_clear: str,
            bridge_to_stop: HttpToSocksBridge | None = None,
        ) -> tuple[int, dict[str, Any]] | None:
            async with self._lock:
                cur_lease = self._leases.get(lease_id)
                code = 503 if self._stopping else (404 if (cur_lease is None or cur_lease.released) else 0)
                if not code:
                    if bridge_to_stop is not None:
                        assert cur_lease is not None
                        entry.cfg = cfg_to_clear
                        entry.bridge = bridge_to_stop
                        entry.alive = True
                        self._fail_streaks.pop(cfg_to_clear, None)
                        self._clear_auth_failures(cfg_to_clear)
                        cur_lease.deadline_mono = time.monotonic() + cur_lease.ttl_s
                        cur_lease.expires_at = time.time() + cur_lease.ttl_s
                    return None
                if self._reserved_cfgs.get(entry.slot) == cfg_to_clear:
                    self._reserved_cfgs.pop(entry.slot, None)
            if bridge_to_stop is not None:
                with contextlib.suppress(Exception, asyncio.TimeoutError):
                    await asyncio.wait_for(bridge_to_stop.stop(), timeout=3.0)
            with contextlib.suppress(Exception, asyncio.TimeoutError):
                await asyncio.wait_for(self.slot_manager.stop_slot(entry.slot), timeout=6.0)
            msg = "server shutting down" if code == 503 else "lease closed"
            return code, {"ok": False, "error": msg}

        rot_deadline = time.monotonic() + self.ROTATE_TIMEOUT_S
        slot_lock = self._slot_locks[entry.slot]
        lock_rem = rot_deadline - time.monotonic()
        if lock_rem <= 0:
            async with self._lock:
                self._schedule_slot_recovery(lease_id, entry, entry.cfg)
            return 503, {"ok": False, "error": "rotate timed out"}
        try:
            await asyncio.wait_for(slot_lock.acquire(), timeout=lock_rem)
        except (asyncio.TimeoutError, TimeoutError):
            async with self._lock:
                self._schedule_slot_recovery(lease_id, entry, entry.cfg)
            return 503, {"ok": False, "error": "rotate timed out"}

        old_cfg = ""
        try:
            async with self._lock:
                if self._stopping:
                    return 503, {"ok": False, "error": "server shutting down"}
                lease = self._leases.get(lease_id)
                if lease is None or lease.released:
                    return 404, {"ok": False, "error": "lease closed"}
                old_bridge = entry.bridge
                old_cfg = entry.cfg
                old_ak = self._cfg_meta[old_cfg][2] if old_cfg in self._cfg_meta else ""
                entry.bridge = None
                entry.alive = False
                entry.cfg = ""
                attempted: set[str] = {old_cfg} if old_cfg else set()
                rot_reason = str(body.get("reason", "")).strip().lower()
                if old_cfg and rot_reason == "waf_blocked":
                    dur_wb = self._mark_waf_blocked(old_cfg)
                    self._record_provider_outcome(old_cfg, ok=False)
                    LOG.warning(
                        "slot %d 405-blocked -> quarantine %dm (%s)",
                        entry.slot,
                        max(1, int(round(dur_wb / 60.0))),
                        os.path.basename(old_cfg),
                    )
                else:
                    sib_cd: float | None = 0.0
                    if old_cfg and rot_reason == "waf_f011":
                        rot_cd = 600.0
                        sib_cd = 180.0
                    elif old_cfg and rot_reason in ("waf", "ban", "bad"):
                        meta = self._cfg_meta.get(old_cfg)
                        old_tier = meta[1] if meta is not None else _ovpn_region_tier(old_cfg)
                        rot_cd = 150.0 if old_tier <= 2 else 210.0
                        sib_cd = 45.0
                        if rot_reason == "waf":
                            self._record_provider_outcome(old_cfg, ok=False)
                    else:
                        if old_cfg and not rot_reason:
                            self._clear_waf_blocked_streak(old_cfg)
                            self._record_provider_outcome(old_cfg, ok=True)
                        rot_cd = self._clean_cooldown_for(old_cfg)
                        if old_cfg:
                            meta = self._cfg_meta.get(old_cfg)
                            prov = meta[0] if meta is not None else _provider_label(old_cfg)
                            if self._provider_low_ready(prov, time.monotonic()):
                                rot_cd = min(rot_cd, 45.0)
                    self._mark_cooldown(old_cfg, rot_cd, sibling_duration_s=sib_cd)
                    self._record_nord_grace(old_cfg)
                if not old_cfg or self._reserved_cfgs.get(entry.slot) == old_cfg:
                    self._reserved_cfgs.pop(entry.slot, None)

            if old_bridge is not None:
                try:
                    rot_rem = max(0.0, rot_deadline - time.monotonic())
                    br_rem = min(2.0, max(0.05, min(rot_rem * 0.5, max(0.6, rot_rem * 0.2))))
                    await asyncio.wait_for(old_bridge.stop(), timeout=br_rem)
                except asyncio.TimeoutError:
                    LOG.warning("slot %d old_bridge.stop() timed out; continuing rotate", entry.slot)
                except BaseException:
                    with contextlib.suppress(Exception, asyncio.TimeoutError):
                        await asyncio.wait_for(self.slot_manager.stop_slot(entry.slot), timeout=6.0)
                    async with self._lock:
                        self._reserved_cfgs.pop(entry.slot, None)
                    raise

            stop_err: tuple[int, dict[str, Any]] | None = None
            min_retry_rem = min(15.0, self.ROTATE_TIMEOUT_S * 0.35)
            for _attempt in range(self.MAX_ROTATE_ATTEMPTS):
                rem = rot_deadline - time.monotonic()
                if rem <= (min_retry_rem if _attempt > 0 else 0.0):
                    stop_err = (503, {"ok": False, "error": "rotate timed out"})
                    break
                async with self._lock:
                    if self._stopping:
                        stop_err = (503, {"ok": False, "error": "server shutting down"})
                        break
                    lease = self._leases.get(lease_id)
                    if lease is None or lease.released:
                        stop_err = (404, {"ok": False, "error": "lease closed"})
                        break
                    new_cfg = self._pick_next_config(attempted, allow_cooldown_fallback=True, avoid_auth=old_ak)
                    if new_cfg is None:
                        stop_err = (503, {"ok": False, "error": "no unused .ovpn configs available"})
                        break
                    attempted.add(new_cfg)
                    self._reserved_cfgs[entry.slot] = new_cfg

                async def _attempt_rotate() -> bool:
                    async with self._handshake_gate(new_cfg):
                        async with self._start_sem:
                            return await self.slot_manager.rotate_slot(entry.slot, new_cfg)

                ok = False
                timed_out = False
                try:
                    ok = await asyncio.wait_for(_attempt_rotate(), timeout=rem)
                    if ok:
                        aborted = await _abort_if_closed(new_cfg)
                        if aborted is not None:
                            return aborted
                except (asyncio.TimeoutError, TimeoutError):
                    LOG.warning("slot %d rotate_slot timed out after %.1fs", entry.slot, rem)
                    timed_out = True
                except Exception as exc:
                    LOG.warning("slot %d rotate_slot error: %s", entry.slot, exc)
                    ok = False
                except BaseException:
                    with contextlib.suppress(Exception, asyncio.TimeoutError):
                        await asyncio.wait_for(self.slot_manager.stop_slot(entry.slot), timeout=6.0)
                    async with self._lock:
                        if self._reserved_cfgs.get(entry.slot) == new_cfg:
                            self._reserved_cfgs.pop(entry.slot, None)
                    raise

                if ok:
                    new_bridge = HttpToSocksBridge(host=self.host, idle_timeout_s=min(180.0, max(60.0, lease.ttl_s)))
                    try:
                        await new_bridge.start(
                            entry.port,
                            f"198.18.{entry.slot}.2",
                            1080,
                            make_basic_auth_fn(entry.user, entry.passwd),
                        )
                    except Exception as exc:
                        LOG.warning("slot %d bridge restart failed: %s", entry.slot, exc)
                        with contextlib.suppress(Exception, asyncio.TimeoutError):
                            await asyncio.wait_for(new_bridge.stop(), timeout=3.0)
                        with contextlib.suppress(Exception, asyncio.TimeoutError):
                            await asyncio.wait_for(self.slot_manager.stop_slot(entry.slot), timeout=6.0)
                        async with self._lock:
                            if self._reserved_cfgs.get(entry.slot) == new_cfg:
                                self._reserved_cfgs.pop(entry.slot, None)
                            self._schedule_slot_recovery(lease_id, entry, old_cfg)
                        return 503, {"ok": False, "error": "bridge restart failed"}
                    except BaseException:
                        with contextlib.suppress(Exception, asyncio.TimeoutError):
                            await asyncio.wait_for(new_bridge.stop(), timeout=3.0)
                        with contextlib.suppress(Exception, asyncio.TimeoutError):
                            await asyncio.wait_for(self.slot_manager.stop_slot(entry.slot), timeout=6.0)
                        async with self._lock:
                            if self._reserved_cfgs.get(entry.slot) == new_cfg:
                                self._reserved_cfgs.pop(entry.slot, None)
                        raise
                    try:
                        aborted = await _abort_if_closed(new_cfg, new_bridge)
                    except BaseException:
                        with contextlib.suppress(Exception, asyncio.TimeoutError):
                            await asyncio.wait_for(new_bridge.stop(), timeout=3.0)
                        with contextlib.suppress(Exception, asyncio.TimeoutError):
                            await asyncio.wait_for(self.slot_manager.stop_slot(entry.slot), timeout=6.0)
                        async with self._lock:
                            if self._reserved_cfgs.get(entry.slot) == new_cfg:
                                self._reserved_cfgs.pop(entry.slot, None)
                        raise
                    if aborted is not None:
                        return aborted
                    self._notify_tg_dirty()
                    return 200, {"ok": True, "proxy": entry.proxy_url}

                async with self._lock:
                    if self._reserved_cfgs.get(entry.slot) == new_cfg:
                        self._reserved_cfgs.pop(entry.slot, None)
                    self._mark_failed(new_cfg)
                if timed_out:
                    stop_err = (503, {"ok": False, "error": "rotate timed out"})
                    break

            with contextlib.suppress(Exception, asyncio.TimeoutError):
                await asyncio.wait_for(self.slot_manager.stop_slot(entry.slot), timeout=6.0)
            if stop_err is not None:
                if stop_err[0] == 503:
                    async with self._lock:
                        self._schedule_slot_recovery(lease_id, entry, old_cfg)
                return stop_err
            if self._stopping:
                return 503, {"ok": False, "error": "server shutting down"}
            async with self._lock:
                self._schedule_slot_recovery(lease_id, entry, old_cfg)
            return 503, {"ok": False, "error": "rotate failed after maximum attempts"}
        finally:
            slot_lock.release()

    async def _api_heartbeat(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        lease_id = body.get("lease_id")
        if not isinstance(lease_id, str) or not lease_id:
            return 400, {"ok": False, "error": "lease_id is required"}
        async with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None or lease.released:
                return 404, {"ok": False, "error": "unknown lease"}
            lease.deadline_mono = time.monotonic() + lease.ttl_s
            lease.expires_at = time.time() + lease.ttl_s
            alive_proxies = [e.proxy_url for e in lease.slots.values() if e.alive]
            dead_proxies = [e.proxy_url for e in lease.slots.values() if not e.alive]
            for e in lease.slots.values():
                if not e.alive and e.cfg == "":
                    self._schedule_slot_recovery(lease_id, e, "")
            return 200, {
                "ok": True,
                "expires_at": lease.expires_at,
                "proxies": alive_proxies,
                "dead_proxies": dead_proxies,
                "active_proxies": len(alive_proxies),
                "count": len(lease.slots),
            }

    async def _release_lease(self, lease_id: str) -> int | None:
        async with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None or lease.released:
                return None
            lease.released = True
            slots = sorted(lease.slots.keys())
            entries = [lease.slots[s] for s in slots]

        rel_cfgs: list[str] = []
        async with contextlib.AsyncExitStack() as stack:
            for s in slots:
                await stack.enter_async_context(self._slot_locks[s])
            bridges = [e.bridge for e in entries if e.bridge is not None]
            for e in entries:
                old_cfg = e.cfg
                e.bridge = None
                e.alive = False
                e.cfg = ""
                if old_cfg:
                    rel_cfgs.append(old_cfg)
            if bridges:
                await asyncio.gather(*(b.stop() for b in bridges), return_exceptions=True)
            with contextlib.suppress(Exception):
                await self.slot_manager.stop_slots_batch(slots)
            async with self._lock:
                self._leases.pop(lease_id, None)
                for cfg in rel_cfgs:
                    self._mark_cooldown(cfg, min(90.0, self.COOLDOWN_S), sibling_duration_s=0.0)
                    self._record_nord_grace(cfg)
                for s in slots:
                    self._slot_owners.pop(s, None)
                    self._reserved_cfgs.pop(s, None)
        self._notify_tg_dirty()
        return len(slots)

    async def _api_release(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        lease_id = body.get("lease_id")
        if not isinstance(lease_id, str) or not lease_id:
            return 400, {"ok": False, "error": "lease_id is required"}
        released = await self._release_lease(lease_id)
        if released is None:
            return 404, {"ok": False, "error": "unknown lease"}
        return 200, {"ok": True, "released": released}

    async def _api_decommission(self) -> tuple[int, dict[str, Any]]:
        async with self._lock:
            lease_ids = list(self._leases.keys())
        released_slots = 0
        if lease_ids:
            results = await asyncio.gather(*(self._release_lease(lid) for lid in lease_ids), return_exceptions=True)
            released_slots = sum(r for r in results if isinstance(r, int))
        hook = getattr(self, "_decommission_hook", None)

        async def _exec_decommission() -> None:
            await asyncio.sleep(0.4)
            if hook is not None:
                res = hook()
                if asyncio.iscoroutine(res):
                    await res
                return
            if os.name == "nt":
                return
            import shutil as _shutil
            import subprocess as _sp

            for p in ("/root/ufasvpn", "/root/ufasproxy/token.env"):
                with contextlib.suppress(OSError):
                    if os.path.isdir(p):
                        _shutil.rmtree(p, ignore_errors=True)
                    elif os.path.isfile(p):
                        os.remove(p)
            for cmd in (
                ["pkill", "-9", "openvpn"],
                ["pkill", "-9", "microsocks"],
                ["systemctl", "disable", "--now", "ufasproxy-expire.timer", "ufasvpn-update.timer", "ufasproxy"],
            ):
                with contextlib.suppress(Exception):
                    _sp.run(cmd, stdout=_sp.DEVNULL, stderr=_sp.DEVNULL, timeout=10)

        t = asyncio.create_task(_exec_decommission())
        bg_tasks = getattr(self, "_bg_tasks", None)
        if isinstance(bg_tasks, set):
            bg_tasks.add(t)
            t.add_done_callback(bg_tasks.discard)
        else:
            self._decommission_task = t
        return 200, {"ok": True, "decommissioning": True, "released": released_slots}

    async def reap_expired(self) -> int:
        now = time.monotonic()
        async with self._lock:
            expired_ids = [
                lid for lid, ls in self._leases.items() if not ls.released and now >= ls.deadline_mono
            ]
        if not expired_ids:
            return 0
        res = await asyncio.gather(*(self._release_lease(lid) for lid in expired_ids), return_exceptions=True)
        return sum(1 for r in res if isinstance(r, int))

    async def _sweep_dead_slots(self, probe_fn: Callable[..., Awaitable[tuple[bool, int, str]]] | None = None) -> int:
        """Probe leased live tunnels periodically and recover silently-dead SOCKS5 slots."""
        pfn = probe_fn or probe_socks_mt_api
        async with self._lock:
            targets = [
                (ent.slot, ent.cfg)
                for ls in self._leases.values()
                if not ls.released
                for ent in ls.slots.values()
                if ent.alive and ent.cfg and ent.slot not in self._recovering_slots
            ]
        if not targets:
            return 0
        sem = asyncio.Semaphore(16)

        async def _check(slot: int, cfg: str) -> tuple[int, str, bool, int, str]:
            async with sem:
                try:
                    ok, rtt_ms, detail = await pfn(f"198.18.{slot}.2", 1080, timeout_s=4.5, max_rtt_ms=5500)
                except Exception as exc:
                    return slot, cfg, False, 0, str(exc)[:60]
                return slot, cfg, ok, rtt_ms, detail

        results = await asyncio.gather(*(_check(s, c) for s, c in targets), return_exceptions=True)
        recovered = 0
        for item in results:
            if not isinstance(item, tuple):
                continue
            slot, cfg, ok, rtt_ms, detail = item
            if ok:
                self._dead_probe_strikes.pop(slot, None)
                continue
            strikes = self._dead_probe_strikes.get(slot, 0) + 1
            if strikes >= 2 or "SOCKS5 connect failed" in detail or "HTTP 405" in detail:
                self._dead_probe_strikes.pop(slot, None)
                LOG.warning("slot %d silent-dead sweep (%s, %dms) -> recovering %s", slot, detail[:48], rtt_ms, os.path.basename(cfg))
                await self._handle_unexpected_exit(slot, cfg)
                recovered += 1
            else:
                self._dead_probe_strikes[slot] = strikes
        return recovered

    async def _reaper_loop(self) -> None:
        try:
            while not self._stopping:
                await asyncio.sleep(self.reap_interval_s)
                if not self._stopping:
                    try:
                        await self.reap_expired()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        LOG.warning("reap_expired error: %s", exc)
                    if self._slot_sweep_interval_s > 0.0 and (time.monotonic() - self._last_slot_sweep_mono) >= self._slot_sweep_interval_s:
                        self._last_slot_sweep_mono = time.monotonic()
                        try:
                            await self._sweep_dead_slots()
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            LOG.warning("slot_sweep error: %s", exc)
        except asyncio.CancelledError:
            pass

    def _ovpn_dirs_list(self) -> list[str]:
        return _parse_ovpn_dirs(self._ovpn_dir_raw)

    @staticmethod
    def _read_expire_ts(dpath: str) -> float | None:
        ep = os.path.join(dpath, "expire.txt")
        if not os.path.isfile(ep):
            return None
        try:
            with open(ep, "r", encoding="utf-8", errors="ignore") as fh:
                raw = fh.read(256).strip()
        except OSError:
            return None
        if not raw:
            return None
        try:
            ts = float(raw.split()[0])
            return ts if math.isfinite(ts) and ts > 0 else None
        except ValueError:
            return None

    @staticmethod
    def _read_auth_user_masked(auth_path: str) -> str:
        if not auth_path or not os.path.isfile(auth_path):
            return ""
        try:
            with open(auth_path, "r", encoding="utf-8", errors="ignore") as fh:
                for raw in fh:
                    u = raw.strip()
                    if u:
                        return f"{u[:3]}***" if len(u) > 3 else "***"
        except OSError:
            pass
        return ""

    def _active_slots_by_dir(self) -> Counter[str]:
        counts: Counter[str] = Counter()
        for rc in list(self._reserved_cfgs.values()):
            if rc:
                counts[os.path.dirname(os.path.abspath(rc))] += 1
        return counts

    def _sync_systemd_ovpn_dirs(self, dirs: list[str]) -> None:
        unit_path = getattr(self, "_systemd_unit_path", self.SYSTEMD_UNIT_PATH)
        # Never clobber host systemd unit during pytest runs when unit path is not overridden.
        if unit_path == self.SYSTEMD_UNIT_PATH and os.environ.get("PYTEST_CURRENT_TEST"):
            return
        if not unit_path or not os.path.isfile(unit_path) or not os.access(unit_path, os.W_OK):
            return
        try:
            with open(unit_path, "r", encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            exec_idx = next((i for i, ln in enumerate(lines) if ln.startswith("ExecStart=")), -1)
            if exec_idx < 0:
                return
            tokens = shlex.split(lines[exec_idx].removeprefix("ExecStart=").strip())
            if "--ovpn-dir" not in tokens:
                return
            s_idx = tokens.index("--ovpn-dir") + 1
            e_idx = s_idx
            while e_idx < len(tokens) and not tokens[e_idx].startswith("--"):
                e_idx += 1
            new_tokens = tokens[:s_idx] + list(dirs) + tokens[e_idx:]
            lines[exec_idx] = "ExecStart=" + " ".join(shlex.quote(t) for t in new_tokens)
            fd, tmp_p = tempfile.mkstemp(dir=os.path.dirname(unit_path), prefix=".ufp_unit_")
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("\n".join(lines) + "\n")
                os.chmod(tmp_p, 0o644)
                os.replace(tmp_p, unit_path)
            except Exception:
                with contextlib.suppress(OSError):
                    if os.path.exists(tmp_p):
                        os.unlink(tmp_p)
                raise
            if os.name != "nt" and shutil.which("systemctl"):
                with contextlib.suppress(Exception):
                    subprocess.run(
                        ["systemctl", "daemon-reload"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=10,
                        check=False,
                    )
        except Exception as exc:
            LOG.warning("Failed to sync systemd unit %s: %s", unit_path, exc)

    async def _default_auth_probe(self, cfg_path: str, auth_path: str) -> str:
        abs_cfg = os.path.abspath(cfg_path)
        abs_auth = os.path.abspath(auth_path)
        try:
            with open(abs_cfg, "r", encoding="utf-8", errors="replace") as fh:
                sanitized_cfg, _ = _sanitize_ovpn_content(fh.read())
        except OSError as exc:
            LOG.warning("auth probe read error for %s: %s", abs_cfg, exc)
            return "TIMEOUT"
        async with self._handshake_gate(abs_cfg):
            tmp_cfg = ""
            try:
                fd, tmp_cfg = tempfile.mkstemp(prefix="ufp_probe_", suffix=".ovpn")
                os.chmod(tmp_cfg, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(sanitized_cfg)
                cmd = [
                    "openvpn",
                    "--ignore-unknown-option", "block-outside-dns", "route-method",
                    "--cd", os.path.dirname(abs_cfg),
                    "--config", tmp_cfg,
                    "--auth-user-pass", abs_auth,
                    "--route-nopull",
                    "--ifconfig-noexec",
                    "--dev", "null",
                    "--connect-retry-max", "1",
                    "--hand-window", "8",
                    "--verb", "3",
                    "--script-security", "1",
                    "--data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC",
                    "--data-ciphers-fallback", "AES-256-CBC",
                    "--auth-nocache",
                ]
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.STDOUT,
                        close_fds=_subprocess_close_fds(),
                    )
                except Exception as exc:
                    LOG.warning("auth probe launch error for %s: %s", abs_cfg, exc)
                    return "TIMEOUT"
                deadline = time.monotonic() + 12.0
                result = "TIMEOUT"
                try:
                    assert proc.stdout is not None
                    while True:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            break
                        raw_ln = await asyncio.wait_for(proc.stdout.readline(), timeout=rem)
                        if not raw_ln:
                            break
                        line = raw_ln.decode("utf-8", "replace")
                        if "AUTH_FAILED" in line:
                            result = "AUTH_FAILED"
                            break
                        if "Initialization Sequence Completed" in line:
                            result = "OK"
                            break
                except asyncio.CancelledError:
                    if proc.returncode is None:
                        with contextlib.suppress(ProcessLookupError, OSError):
                            proc.kill()
                        reap_fn = getattr(self.slot_manager, "_schedule_reap", None)
                        if callable(reap_fn):
                            reap_fn(proc)
                    raise
                except Exception:
                    result = "TIMEOUT"
                finally:
                    if proc.returncode is None:
                        with contextlib.suppress(ProcessLookupError, OSError):
                            proc.terminate()
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=1.5)
                        except asyncio.TimeoutError:
                            with contextlib.suppress(ProcessLookupError, OSError):
                                proc.kill()
                            try:
                                await asyncio.wait_for(proc.wait(), timeout=1.5)
                            except Exception:
                                reap_fn = getattr(self.slot_manager, "_schedule_reap", None)
                                if callable(reap_fn):
                                    reap_fn(proc)
                return result
            finally:
                if tmp_cfg:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_cfg)

    async def _probe_auth_dir(self, dpath: str, force: bool = False) -> str:
        """Probe an ovpn auth directory: check expire.txt, active slots, cache TTL, and up to 2 configs."""
        abs_d = os.path.abspath(dpath)
        now_wall = time.time()
        exp_ts = self._read_expire_ts(abs_d)
        if exp_ts is not None and exp_ts <= now_wall:
            self._auth_status_cache[abs_d] = {"status": "EXPIRED", "checked_at": int(now_wall)}
            return "EXPIRED"

        try:
            ovpns, auth_file = discover_ovpn_configs(abs_d, shuffle=False)
        except FileNotFoundError:
            self._auth_status_cache[abs_d] = {"status": "MISSING", "checked_at": int(now_wall)}
            return "MISSING"

        if not ovpns:
            self._auth_status_cache[abs_d] = {"status": "NO_CONFIGS", "checked_at": int(now_wall)}
            return "NO_CONFIGS"
        if not auth_file or not os.path.isfile(auth_file):
            self._auth_status_cache[abs_d] = {"status": "NO_AUTH", "checked_at": int(now_wall)}
            return "NO_AUTH"

        active_counts = self._active_slots_by_dir()
        has_active_slot = active_counts.get(abs_d, 0) > 0
        lease_in_dir = [
            e
            for ls in self._leases.values()
            if not ls.released
            for e in ls.slots.values()
            if e.cfg and os.path.dirname(os.path.abspath(e.cfg)) == abs_d
        ]
        has_live_slot = (has_active_slot and not lease_in_dir) or any(e.alive for e in lease_in_dir)
        auth_ev = getattr(self.slot_manager, "_auth_failed_events", {})
        ev_ts = auth_ev.get(auth_file) or auth_ev.get(abs_d)
        checked_prev = float((self._auth_status_cache.get(abs_d) or {}).get("checked_at") or 0)
        has_recent_auth_fail = ev_ts is not None and (time.monotonic() - ev_ts) < self.AUTH_CHECK_TTL_S and ev_ts > 0
        cap = self._auth_cap_for(auth_file, ovpns[0])
        active_dir_cnt = active_counts.get(abs_d, 0)
        at_cap_live = has_live_slot and cap > 0 and active_dir_cnt >= cap
        if at_cap_live or (not force and has_live_slot):
            self._auth_status_cache[abs_d] = {"status": "OK", "checked_at": int(now_wall)}
            return "OK"

        cached = self._auth_status_cache.get(abs_d)
        if (
            not force
            and not has_recent_auth_fail
            and cached is not None
            and cached.get("status") == "OK"
            and (now_wall - float(cached.get("checked_at", 0))) < self.AUTH_CHECK_TTL_S
        ):
            return "OK"

        probe_fn = self._auth_probe_fn or self._default_auth_probe
        probe_limit = max(1, min(2, cap - active_dir_cnt)) if (has_live_slot and cap > 0) else 2
        target_cfgs = ovpns[:probe_limit]
        need_fails = len(target_cfgs)
        auth_fails = 0
        for cfg in target_cfgs:
            try:
                st = await probe_fn(cfg, auth_file)
            except asyncio.CancelledError:
                raise
            except Exception:
                st = "TIMEOUT"
            if st == "OK":
                if isinstance(auth_ev, dict):
                    auth_ev.pop(auth_file, None)
                    auth_ev.pop(abs_d, None)
                self._auth_status_cache[abs_d] = {"status": "OK", "checked_at": int(time.time())}
                return "OK"
            if st == "AUTH_FAILED":
                auth_fails += 1

        if auth_fails >= need_fails and need_fails > 0 and not at_cap_live and (force or not has_live_slot):
            final_st = "AUTH_FAILED"
        elif has_live_slot:
            # Alive tunnel already passing traffic; extra probe may hit per-account connection cap.
            final_st = "OK"
        else:
            final_st = "TIMEOUT"
        self._auth_status_cache[abs_d] = {"status": final_st, "checked_at": int(time.time())}
        return final_st

    @staticmethod
    def _cleanup_auth_dir_files(abs_d: str) -> None:
        if not os.path.isdir(abs_d):
            return
        prov = _provider_label(os.path.join(abs_d, "_"))
        backup_dir = os.path.join(os.path.dirname(abs_d), "_ovpn_backup", prov)
        for fn in (*AUTH_FILENAMES, "expire.txt"):
            fp = os.path.join(abs_d, fn)
            if os.path.isfile(fp):
                os.remove(fp)
        for af in glob.glob(os.path.join(abs_d, "*.auth")):
            if os.path.isfile(af):
                os.remove(af)
        os.makedirs(backup_dir, exist_ok=True)
        with os.scandir(abs_d) as it:
            for ent in it:
                if ent.is_file() and ent.name.lower().endswith((".ovpn", ".crt", ".key", ".pem")):
                    target = os.path.join(backup_dir, ent.name)
                    if os.path.exists(target):
                        os.remove(ent.path)
                    else:
                        shutil.move(ent.path, target)
        shutil.rmtree(abs_d, ignore_errors=True)

    def _detach_auth_dir(self, dpath: str, reason: str) -> tuple[str, list[str]] | None:
        abs_d = os.path.abspath(dpath)
        dirs = self._ovpn_dirs_list()
        if not any(os.path.abspath(x) == abs_d for x in dirs):
            return None
        remaining = [x for x in dirs if os.path.abspath(x) != abs_d]
        if not remaining:
            LOG.warning("Refusing to remove last remaining auth dir %s (%s)", os.path.basename(abs_d), reason)
            return None
        self._ovpn_dir_raw = remaining
        self.ovpn_dir = ",".join(remaining)
        if hasattr(self.slot_manager, "ovpn_dir"):
            self.slot_manager.ovpn_dir = self.ovpn_dir
        self._auth_status_cache.pop(abs_d, None)
        LOG.warning("Auto-removed expired auth %s (%s)", os.path.basename(abs_d), reason)
        return abs_d, remaining

    async def _evict_removed_auth_slots(self, removed_dirs: list[str]) -> int:
        """Stop and release all active slots bound to configs inside removed_dirs."""
        removed_set = {os.path.abspath(d) for d in removed_dirs if d}
        if not removed_set:
            return 0
        async with self._lock:
            slots_set: set[int] = set()
            lease_map: dict[int, tuple[str, _SlotEntry]] = {}
            for lid, lease in list(self._leases.items()):
                if lease.released:
                    continue
                for s, entry in list(lease.slots.items()):
                    cfg = entry.cfg or self._reserved_cfgs.get(s, "")
                    if cfg and os.path.dirname(os.path.abspath(cfg)) in removed_set:
                        slots_set.add(s)
                        lease_map[s] = (lid, entry)
            for lid, entries in list(self._pending_leases.items()):
                for entry in entries:
                    cfg = entry.cfg or self._reserved_cfgs.get(entry.slot, "")
                    if cfg and os.path.dirname(os.path.abspath(cfg)) in removed_set:
                        slots_set.add(entry.slot)
                        lease_map[entry.slot] = (lid, entry)
                        ev = self._pending_aborts.get(lid)
                        if ev is not None:
                            ev.set()
            for s, cfg in list(self._reserved_cfgs.items()):
                if cfg and os.path.dirname(os.path.abspath(cfg)) in removed_set:
                    slots_set.add(s)
        slots = sorted(slots_set)
        if not slots:
            return 0

        evicted_slots: list[int] = []
        evicted_cfgs: list[str] = []
        evicted_entries: list[tuple[int, str]] = []
        async with contextlib.AsyncExitStack() as stack:
            for s in slots:
                await stack.enter_async_context(self._slot_locks[s])
            bridges = []
            for s in slots:
                lm = lease_map.get(s)
                entry = lm[1] if lm is not None else None
                cfg = (entry.cfg if entry is not None else "") or self._reserved_cfgs.get(s, "")
                if not cfg or os.path.dirname(os.path.abspath(cfg)) not in removed_set:
                    continue
                evicted_slots.append(s)
                evicted_cfgs.append(cfg)
                if lm is not None and entry is not None:
                    evicted_entries.append((s, lm[0]))
                    if entry.bridge is not None:
                        bridges.append(entry.bridge)
                    entry.bridge = None
                    entry.alive = False
                    entry.cfg = ""
            if bridges:
                await asyncio.gather(*(b.stop() for b in bridges), return_exceptions=True)
            if evicted_slots:
                with contextlib.suppress(Exception):
                    await self.slot_manager.stop_slots_batch(evicted_slots)
                async with self._lock:
                    for s in evicted_slots:
                        self._slot_owners.pop(s, None)
                        self._reserved_cfgs.pop(s, None)
                    for cfg in evicted_cfgs:
                        if cfg not in self._configs:
                            self._cfg_meta.pop(cfg, None)
                    for s, lid in evicted_entries:
                        lease = self._leases.get(lid)
                        if lease is not None:
                            lease.slots.pop(s, None)
                            if not lease.slots:
                                lease.released = True
                                self._leases.pop(lid, None)
                        elif lid in self._pending_leases:
                            rem_pending = [e for e in self._pending_leases[lid] if e.slot != s]
                            if rem_pending:
                                self._pending_leases[lid] = rem_pending
                            else:
                                self._pending_leases.pop(lid, None)
                self._notify_tg_dirty()
        return len(evicted_slots)

    async def _remove_auth_dir(self, dpath: str, reason: str, reload_pool: bool = True) -> bool:
        """Detach auth dir, hot-reload pool, evict active slots on that auth, back up .ovpn files, and sync systemd."""
        detached = self._detach_auth_dir(dpath, reason)
        if detached is None:
            return False
        abs_d, remaining = detached
        if reload_pool:
            await self._api_reload()
        await self._evict_removed_auth_slots([abs_d])
        await asyncio.to_thread(self._cleanup_auth_dir_files, abs_d)
        await asyncio.to_thread(self._sync_systemd_ovpn_dirs, remaining)
        return True

    def _auth_dir_entry(self, dpath: str, active_counts: Counter[str], now_wall: float) -> dict[str, Any]:
        abs_d = os.path.abspath(dpath)
        name = os.path.basename(abs_d)
        prov = _provider_label(os.path.join(abs_d, "_"))
        try:
            ovpns, auth_path = discover_ovpn_configs(abs_d, shuffle=False)
        except FileNotFoundError:
            ovpns, auth_path = [], ""
        cap = self._auth_cap_for(auth_path or abs_d, ovpns[0] if ovpns else os.path.join(abs_d, "_"))
        active = active_counts.get(abs_d, 0)
        exp_ts = self._read_expire_ts(abs_d)
        exp_out: int | float | None = (
            int(exp_ts) if exp_ts is not None and exp_ts == int(exp_ts) else exp_ts
        )
        rem_exp = max(0, int(exp_ts - now_wall)) if exp_ts is not None else None
        cached = self._auth_status_cache.get(abs_d)
        if exp_ts is not None and exp_ts <= now_wall:
            st = "EXPIRED"
        elif cached is not None:
            st = str(cached.get("status", "UNKNOWN"))
        elif active > 0:
            st = "OK"
        else:
            st = "UNKNOWN"
        return {
            "name": name,
            "provider": prov,
            "user_masked": self._read_auth_user_masked(auth_path),
            "ovpn_count": len(ovpns),
            "cap": cap,
            "active": active,
            "expire_at": exp_out,
            "rem_expire_s": rem_exp,
            "status": st,
            "checked_at": cached.get("checked_at") if cached else None,
        }

    async def _check_and_prune_auths(self, force: bool = False) -> dict[str, Any]:
        async with self._auth_ops_lock:
            dirs = self._ovpn_dirs_list()
            sem = asyncio.Semaphore(6)

            async def _probe_one(d: str) -> tuple[str, str]:
                async with sem:
                    return d, await self._probe_auth_dir(d, force=force)

            results = await asyncio.gather(*(_probe_one(d) for d in dirs))
            now_wall = time.time()
            active_counts = self._active_slots_by_dir()
            checked = [self._auth_dir_entry(d, active_counts, now_wall) for d in dirs]
            res_map = {os.path.abspath(d): st for d, st in results}
            for item, d in zip(checked, dirs):
                st = res_map.get(os.path.abspath(d))
                if st:
                    item["status"] = st

            bad = [(d, st) for d, st in results if st in ("EXPIRED", "AUTH_FAILED")]
            removed: list[str] = []
            if bad:
                detached_dirs: list[str] = []
                last_remaining: list[str] | None = None
                for d, st in bad:
                    res_det = self._detach_auth_dir(d, st)
                    if res_det is None:
                        continue
                    abs_d, remaining = res_det
                    detached_dirs.append(abs_d)
                    last_remaining = remaining
                    removed.append(os.path.basename(abs_d))
                if removed:
                    await self._api_reload()
                    await self._evict_removed_auth_slots(detached_dirs)
                    for abs_d in detached_dirs:
                        await asyncio.to_thread(self._cleanup_auth_dir_files, abs_d)
                    if last_remaining is not None:
                        await asyncio.to_thread(self._sync_systemd_ovpn_dirs, last_remaining)

            return {
                "ok": True,
                "checked": checked,
                "removed": removed,
                "max_slots": self.max_slots,
                "active_slots": len(self._slot_owners),
            }

    async def _auth_check_loop(self) -> None:
        try:
            await asyncio.sleep(min(60.0, self.auth_check_interval_s))
            while not self._stopping:
                try:
                    await self._check_and_prune_auths(force=False)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    LOG.warning("auth_check_loop error: %s", exc)
                if self._stopping:
                    break
                await asyncio.sleep(self.auth_check_interval_s)
        except asyncio.CancelledError:
            pass

    async def _api_auths_list(self) -> tuple[int, dict[str, Any]]:
        now_wall = time.time()
        active_counts = self._active_slots_by_dir()
        auths = [self._auth_dir_entry(d, active_counts, now_wall) for d in self._ovpn_dirs_list()]
        return 200, {"ok": True, "auths": auths}

    async def _api_auths_check(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        res = await self._check_and_prune_auths(force=bool(body.get("force", False)))
        return 200, res

    async def _api_auths_add(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        provider = str(body.get("provider") or "").strip().lower()
        if not self.AUTH_PROVIDER_RE.fullmatch(provider):
            return 400, {"ok": False, "error": "invalid provider name"}

        username = body.get("username")
        password = body.get("password")
        for label, val in (("username", username), ("password", password)):
            if (
                not isinstance(val, str)
                or not val.strip()
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in val)
            ):
                return 400, {"ok": False, "error": f"{label} must be a non-empty single-line string"}
        assert isinstance(username, str) and isinstance(password, str)

        raw_days = body.get("expire_days", 0)
        if isinstance(raw_days, bool) or not isinstance(raw_days, (int, float)):
            return 400, {"ok": False, "error": "expire_days must be a number >= 0"}
        expire_days = float(raw_days)
        if not math.isfinite(expire_days) or expire_days < 0 or expire_days > 3650:
            return 400, {"ok": False, "error": "expire_days must be in [0, 3650]"}

        ovpn_zip_b64 = body.get("ovpn_zip_b64", "")
        ovpn_files = body.get("ovpn_files", [])
        if not isinstance(ovpn_zip_b64, str):
            return 400, {"ok": False, "error": "ovpn_zip_b64 must be a string"}
        if not isinstance(ovpn_files, list):
            return 400, {"ok": False, "error": "ovpn_files must be a list"}

        allowed_exts = (".ovpn", ".crt", ".key", ".pem")

        async with self._auth_ops_lock:
            dirs = self._ovpn_dirs_list()
            if not dirs:
                return 400, {"ok": False, "error": "no base ovpn_dir configured"}
            base_root = os.path.dirname(os.path.abspath(dirs[0]))
            existing_abs = {os.path.abspath(d) for d in dirs}

            new_dir = ""
            for idx in range(1, 500):
                dname = f"vpns-{provider}" if idx == 1 else f"vpns-{provider}-{idx}"
                cand = os.path.abspath(os.path.join(base_root, dname))
                if os.path.dirname(cand) != base_root:
                    return 400, {"ok": False, "error": "unsafe directory path"}
                if cand not in existing_abs and not os.path.exists(cand):
                    new_dir = cand
                    break
            if not new_dir:
                return 409, {"ok": False, "error": f"too many directories for {provider}"}

            def _prepare_auth_files() -> tuple[tuple[int, dict[str, Any]] | None, list[str]]:
                os.makedirs(new_dir, mode=0o755, exist_ok=False)
                try:
                    if ovpn_zip_b64.strip():
                        b64_txt = ovpn_zip_b64.strip()
                        if b64_txt.startswith("data:") and "," in b64_txt:
                            b64_txt = b64_txt.split(",", 1)[1]
                        b64_txt = "".join(b64_txt.split())
                        try:
                            raw_zip = base64.b64decode(b64_txt, validate=True)
                            zf = zipfile.ZipFile(io.BytesIO(raw_zip))
                        except Exception:
                            shutil.rmtree(new_dir, ignore_errors=True)
                            return (400, {"ok": False, "error": "invalid ovpn_zip_b64"}), []
                        total_sz = 0
                        with zf:
                            for info in zf.infolist():
                                if info.is_dir():
                                    continue
                                rel = info.filename.replace("\\", "/")
                                parts = rel.split("/")
                                if rel.startswith("/") or ".." in parts or ":" in rel:
                                    shutil.rmtree(new_dir, ignore_errors=True)
                                    return (400, {"ok": False, "error": "unsafe path in zip"}), []
                                if "__MACOSX" in parts:
                                    continue
                                bn = os.path.basename(rel)
                                if not bn or not bn.lower().endswith(allowed_exts):
                                    continue
                                if info.file_size > 2 * 1024 * 1024 or total_sz + info.file_size > 32 * 1024 * 1024:
                                    shutil.rmtree(new_dir, ignore_errors=True)
                                    return (400, {"ok": False, "error": "zip content exceeds size limit"}), []
                                dest = os.path.abspath(os.path.join(new_dir, bn))
                                if os.path.dirname(dest) != new_dir:
                                    shutil.rmtree(new_dir, ignore_errors=True)
                                    return (400, {"ok": False, "error": "unsafe filename in zip"}), []
                                data = zf.read(info.filename)
                                total_sz += len(data)
                                with open(dest, "wb") as fh:
                                    fh.write(data)
                    elif ovpn_files:
                        for item in ovpn_files:
                            if not isinstance(item, dict):
                                shutil.rmtree(new_dir, ignore_errors=True)
                                return (400, {"ok": False, "error": "ovpn_files items must be objects"}), []
                            fn = item.get("name")
                            content = item.get("content")
                            if (
                                not isinstance(fn, str)
                                or not isinstance(content, str)
                                or not fn
                                or "/" in fn
                                or "\\" in fn
                                or ".." in fn
                                or any(ord(c) < 32 or ord(c) == 127 for c in fn)
                                or not fn.lower().endswith(allowed_exts)
                            ):
                                shutil.rmtree(new_dir, ignore_errors=True)
                                return (400, {"ok": False, "error": f"invalid filename in ovpn_files: {fn!r}"}), []
                            dest = os.path.abspath(os.path.join(new_dir, fn))
                            if os.path.dirname(dest) != new_dir:
                                shutil.rmtree(new_dir, ignore_errors=True)
                                return (400, {"ok": False, "error": "unsafe filename"}), []
                            with open(dest, "w", encoding="utf-8", newline="\n") as fh:
                                fh.write(content)
                    else:
                        siblings = [
                            d for d in dirs
                            if _provider_label(os.path.join(os.path.abspath(d), "_")) == provider
                        ]
                        siblings.sort(
                            key=lambda d: (
                                0 if os.path.basename(os.path.abspath(d)).lower() == f"vpns-{provider}" else 1,
                                1 if "free" in os.path.basename(os.path.abspath(d)).lower() else 0,
                            )
                        )
                        backup_cand = os.path.join(base_root, "_ovpn_backup", provider)
                        if os.path.isdir(backup_cand):
                            siblings.append(backup_cand)
                        for src_dir in siblings:
                            if not os.path.isdir(src_dir):
                                continue
                            copied_ovpn = 0
                            with os.scandir(src_dir) as it:
                                for ent in it:
                                    if ent.is_file() and ent.name.lower().endswith(allowed_exts):
                                        shutil.copy2(ent.path, os.path.join(new_dir, ent.name))
                                        if ent.name.lower().endswith(".ovpn"):
                                            copied_ovpn += 1
                            if copied_ovpn > 0:
                                break

                    ovpns_local, _ = discover_ovpn_configs(new_dir, shuffle=False)
                    if not ovpns_local:
                        shutil.rmtree(new_dir, ignore_errors=True)
                        return (
                            400,
                            {
                                "ok": False,
                                "error": f"No .ovpn configs found for {provider}; please upload .ovpn or .zip",
                            },
                        ), []

                    OvpnSlotManager._write_private_file(
                        os.path.join(new_dir, "auth.txt"),
                        f"{username}\n{password}\n",
                        0o600,
                    )
                    return None, ovpns_local
                except Exception:
                    shutil.rmtree(new_dir, ignore_errors=True)
                    raise

            try:
                prep_err, ovpns = await asyncio.to_thread(_prepare_auth_files)
                if prep_err is not None:
                    return prep_err
                probe_st = await self._probe_auth_dir(new_dir, force=True)
                if probe_st == "AUTH_FAILED":
                    await asyncio.to_thread(shutil.rmtree, new_dir, True)
                    self._auth_status_cache.pop(new_dir, None)
                    return 400, {"ok": False, "error": "AUTH_FAILED (username/password salah atau expired)"}

                if expire_days > 0:
                    exp_ts = int(time.time() + expire_days * 86400.0)
                    with open(os.path.join(new_dir, "expire.txt"), "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(f"{exp_ts}\n")

                updated_dirs = dirs + [new_dir]
                self._ovpn_dir_raw = updated_dirs
                self.ovpn_dir = ",".join(updated_dirs)
                if hasattr(self.slot_manager, "ovpn_dir"):
                    self.slot_manager.ovpn_dir = self.ovpn_dir
                await asyncio.to_thread(self._sync_systemd_ovpn_dirs, updated_dirs)
                await self._api_reload()
                return 200, {
                    "ok": True,
                    "dir": os.path.basename(new_dir),
                    "provider": provider,
                    "ovpn_count": len(ovpns),
                    "probe": probe_st,
                    "max_slots": self.max_slots,
                }
            except Exception:
                if os.path.abspath(new_dir) not in {os.path.abspath(d) for d in self._ovpn_dirs_list()}:
                    shutil.rmtree(new_dir, ignore_errors=True)
                raise

    async def _api_auths_remove(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        name = body.get("name")
        if not isinstance(name, str) or not name or "/" in name or "\\" in name or ".." in name:
            return 400, {"ok": False, "error": "invalid auth dir name"}
        async with self._auth_ops_lock:
            dirs = self._ovpn_dirs_list()
            target = next((d for d in dirs if os.path.basename(os.path.abspath(d)) == name), None)
            if target is None:
                return 404, {"ok": False, "error": f"unknown auth dir: {name}"}
            if len(dirs) <= 1:
                return 409, {"ok": False, "error": "cannot remove the last remaining auth dir"}
            if not await self._remove_auth_dir(target, "manual remove"):
                return 409, {"ok": False, "error": "cannot remove auth dir"}
            return 200, {
                "ok": True,
                "removed": name,
                "max_slots": self.max_slots,
                "active_slots": len(self._slot_owners),
            }

    def _notify_tg_dirty(self) -> None:
        if self.tg_enabled and not self._stopping:
            self._tg_wake.set()

    def _load_tg_msg_id(self) -> int | None:
        if not self.tg_state_file or not os.path.isfile(self.tg_state_file):
            return None
        try:
            with open(self.tg_state_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and str(data.get("chat_id", "")) == self.tg_chat_id:
                mid = data.get("message_id")
                if isinstance(mid, int) and not isinstance(mid, bool) and mid > 0:
                    return mid
        except Exception:
            pass
        return None

    def _save_tg_msg_id(self, msg_id: int | None) -> None:
        if not self.tg_state_file:
            return
        try:
            if msg_id is None:
                if os.path.exists(self.tg_state_file):
                    os.remove(self.tg_state_file)
                return
            parent = os.path.dirname(os.path.abspath(self.tg_state_file))
            os.makedirs(parent, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=parent, prefix=".tg_state_")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump({"chat_id": self.tg_chat_id, "message_id": msg_id}, fh)
                with contextlib.suppress(OSError):
                    os.chmod(tmp, 0o600)
                os.replace(tmp, self.tg_state_file)
            except Exception:
                if os.path.exists(tmp):
                    with contextlib.suppress(OSError):
                        os.unlink(tmp)
                raise
        except Exception as exc:
            LOG.warning("Failed to persist Telegram status state: %s", exc)

    async def _call_tg(self, method: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if self._tg_sender is not None:
            return await self._tg_sender(method, payload)
        return await asyncio.to_thread(_tg_post_json_sync, self.tg_token, method, payload, 10.0)

    async def _build_tg_status_text(self, offline: bool = False) -> str:
        now = time.monotonic()
        async with self._lock:
            snap = self._collect_status_locked(now)

        active_slots = snap["active_slots"]
        pending_slots = snap["pending_slots"]
        prov_rows_data = snap["providers"]
        leases_snap = snap["leases"]

        free_slots = max(0, self.max_slots - active_slots)
        pct = int(round((active_slots / self.max_slots) * 100)) if self.max_slots else 0
        filled = min(10, max(0, round((active_slots / self.max_slots) * 10))) if self.max_slots else 0
        bar = "█" * filled + "░" * (10 - filled)

        try:
            l1, l5, _l15 = os.getloadavg()
            load_s = f"{l1:.2f}, {l5:.2f}"
        except (AttributeError, OSError):
            load_s = "-"
        mem = _read_host_mem_gb()
        mem_s = f"{mem[0]:.1f}/{mem[1]:.1f} GB" if mem is not None else "-"

        badge = "🔴 <b>ufasproxy OFFLINE</b>" if offline else "🟢 <b>ufasproxy LIVE</b>"
        up_s = _fmt_duration(snap["uptime_s"])
        slot_line = f"Slots: <b>{active_slots}/{self.max_slots}</b> (bebas <b>{free_slots}</b>) <code>[{bar}] {pct}%</code>"
        if pending_slots:
            slot_line += f" · pending {pending_slots}"

        prov_rows = []
        tot_pool = snap["unique_configs"]
        tot_ready = snap["fresh_configs"]
        for pr in prov_rows_data:
            prov, act, cap, rdy, tot, next_cd = (
                pr["provider"], pr["active"], pr["cap"], pr["ready"], pr["total"], pr["next_cd_s"]
            )
            cap_s = f"{act}/{cap}" if cap > 0 else f"{act}"
            p_fill = min(6, max(0, round((act / cap) * 6))) if cap > 0 else 0
            p_bar = ("█" * p_fill + "░" * (6 - p_fill)) if cap > 0 else "------"
            if rdy > 0:
                pool_s = f"fresh {rdy:,}/{tot:,}"
            elif next_cd > 0.0:
                pool_s = f"cd {tot:,} ({_fmt_duration(next_cd)})"
            else:
                pool_s = f"cd {tot:,}"
            prov_rows.append(f"<code>{html.escape(prov):<9} {cap_s:>5} [{p_bar}] {pool_s}</code>")

        lines = [
            f"{badge} · <code>{html.escape(self.public_ip)}:{self.port}</code> · up {up_s}",
            slot_line,
            "",
            f"<b>📡 Tunnel &amp; Pool</b> (fresh <b>{tot_ready:,}/{tot_pool:,}</b>)",
            *prov_rows,
            "",
            f"⚙️ <b>Host:</b> load {load_s} · RAM {mem_s}",
        ]

        if leases_snap:
            lines.append(f"<b>📋 Leases ({len(leases_snap)}):</b>")
            for idx, ls in enumerate(leases_snap):
                client_name = ls["client"] or ls["lease_id"][:8]
                entry_line = (
                    f"• <code>{html.escape(client_name)}</code>: "
                    f"<b>{ls['active_proxies']}/{ls['count']}</b> · slot {_fmt_slot_ranges(ls['slots'])} · {ls['rem_ttl_s']}s"
                )
                projected = "\n".join(lines + [entry_line, "", "<i>Updated: 0000-00-00 00:00:00 UTC</i>"])
                if len(projected) > MAX_TG_MSG_CHARS - 80:
                    lines.append(f"<i>... +{len(leases_snap) - idx} more leases</i>")
                    break
                lines.append(entry_line)
        else:
            lines.append("📋 Leases: <i>empty</i>")

        tz_name = time.strftime("%Z") or "local"
        lines.extend(["", f"🕒 <i>{time.strftime('%Y-%m-%d %H:%M:%S')} {html.escape(tz_name)}</i>"])
        msg = "\n".join(lines)
        if len(msg) > MAX_TG_MSG_CHARS:
            msg = msg[: MAX_TG_MSG_CHARS - 20].rsplit("\n", 1)[0] + "\n<i>...(truncated)</i>"
        return msg

    async def _push_tg_status(self, offline: bool = False) -> bool:
        if not self.tg_enabled:
            return False
        async with self._tg_lock:
            now = time.monotonic()
            if not offline and now < self._tg_retry_after_mono:
                return False

            text = await self._build_tg_status_text(offline=offline)
            sem_key = "\n".join(text.splitlines()[1:-2])
            if not offline and self._tg_last_text and sem_key == getattr(self, "_tg_last_sem_key", "") and self._tg_msg_id is not None:
                return True

            base_payload: dict[str, Any] = {
                "chat_id": self.tg_chat_id,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            }

            if self._tg_msg_id is not None:
                st, resp = await self._call_tg(
                    "editMessageText",
                    {"message_id": self._tg_msg_id, **base_payload},
                )
                desc = _redact_tg_secret(str(resp.get("description", "")), self.tg_token).lower()
                if st == 200 and resp.get("ok"):
                    self._tg_last_text = text
                    self._tg_last_sem_key = sem_key
                    self._tg_last_push_mono = time.monotonic()
                    self._tg_err_streak = 0
                    return True
                if "message is not modified" in desc:
                    self._tg_last_text = text
                    self._tg_last_sem_key = sem_key
                    self._tg_last_push_mono = time.monotonic()
                    self._tg_err_streak = 0
                    return True
                if st == 429:
                    retry_after = _safe_retry_after(resp)
                    self._tg_retry_after_mono = time.monotonic() + retry_after + 1.0
                    self._tg_last_push_mono = time.monotonic()
                    LOG.warning("Telegram rate limited (429), retry after %.0fs", retry_after)
                    return False
                if any(
                    hint in desc
                    for hint in ("message to edit not found", "message can't be edited", "message_id_invalid")
                ):
                    self._tg_msg_id = None
                    self._save_tg_msg_id(None)
                else:
                    self._tg_err_streak = getattr(self, "_tg_err_streak", 0) + 1
                    self._tg_last_push_mono = time.monotonic()
                    self._tg_retry_after_mono = time.monotonic() + min(120.0, 5.0 * (2 ** min(4, self._tg_err_streak)))
                    LOG.warning("Telegram editMessageText failed (%s): %s", st, desc or "unknown error")
                    return False

            if offline and self._tg_msg_id is None:
                return False

            st, resp = await self._call_tg("sendMessage", base_payload)
            if st == 200 and resp.get("ok"):
                mid = (resp.get("result") or {}).get("message_id")
                if isinstance(mid, int) and mid > 0:
                    self._tg_msg_id = mid
                    self._save_tg_msg_id(mid)
                self._tg_last_text = text
                self._tg_last_sem_key = sem_key
                self._tg_last_push_mono = time.monotonic()
                self._tg_err_streak = 0
                return True
            if st == 429:
                retry_after = _safe_retry_after(resp)
                self._tg_retry_after_mono = time.monotonic() + retry_after + 1.0
                self._tg_last_push_mono = time.monotonic()
                LOG.warning("Telegram sendMessage rate limited (429), retry after %.0fs", retry_after)
                return False
            self._tg_err_streak = getattr(self, "_tg_err_streak", 0) + 1
            self._tg_last_push_mono = time.monotonic()
            self._tg_retry_after_mono = time.monotonic() + min(120.0, 5.0 * (2 ** min(4, self._tg_err_streak)))
            desc = _redact_tg_secret(str(resp.get("description", "")), self.tg_token)
            LOG.warning("Telegram sendMessage failed (%s): %s", st, desc or "unknown error")
            return False

    async def _tg_loop(self) -> None:
        min_gap = min(5.0, self.tg_interval_s)
        try:
            try:
                await self._push_tg_status()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                LOG.warning("Telegram status push error: %s", _redact_tg_secret(str(exc), self.tg_token))
            while not self._stopping:
                woke = False
                try:
                    await asyncio.wait_for(self._tg_wake.wait(), timeout=self.tg_interval_s)
                    woke = True
                except asyncio.TimeoutError:
                    woke = False
                self._tg_wake.clear()
                if self._stopping:
                    break
                if woke:
                    wait_s = min_gap - (time.monotonic() - self._tg_last_push_mono)
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                        self._tg_wake.clear()
                if not self._stopping:
                    try:
                        await self._push_tg_status()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        LOG.warning("Telegram status push error: %s", _redact_tg_secret(str(exc), self.tg_token))
        except asyncio.CancelledError:
            pass


async def _selftest_async() -> None:
    # 1. discover_ovpn_configs ordering (UDP before TCP, case-insensitive) + auth detection
    with tempfile.TemporaryDirectory() as tmp:
        for fname in ("b_tcp.ovpn", "z_UDP.OVPN", "a_udp.ovpn", "plain.OvPn", "notes.txt", "auth.txt"):
            with open(os.path.join(tmp, fname), "w", encoding="utf-8") as fh:
                fh.write("client\n")
        cfgs, auth = discover_ovpn_configs(tmp)
        names = [os.path.basename(p) for p in cfgs]
        assert names == ["a_udp.ovpn", "z_UDP.OVPN", "b_tcp.ovpn", "plain.OvPn"], f"bad order: {names}"
        assert os.path.basename(auth) == "auth.txt", f"bad auth: {auth}"

        os.remove(auth)
        with open(os.path.join(tmp, "surf.auth"), "w", encoding="utf-8") as fh:
            fh.write("u\np\n")
        _, auth2 = discover_ovpn_configs(tmp)
        assert os.path.basename(auth2) == "surf.auth", f"bad fallback auth: {auth2}"

        # 2. _build_ovpn_cmd --cd/abspath normalization, argument order, slot bounds & bare auth-user-pass rejection
        rel_cfg = os.path.join(tmp, ".", "a_udp.ovpn")
        abs_cfg = os.path.abspath(rel_cfg)
        abs_auth = os.path.abspath(auth2)
        mgr = OvpnSlotManager(state_dir=tmp)
        for bad_slot in (0, OvpnSlotManager.MAX_SLOTS + 1):
            try:
                mgr._build_ovpn_cmd(bad_slot, rel_cfg)
                raise AssertionError(f"slot {bad_slot} should have been rejected")
            except ValueError:
                pass
        cmd = mgr._build_ovpn_cmd(3, rel_cfg, auth2)
        idx_ign = cmd.index("--ignore-unknown-option")
        idx_cd = cmd.index("--cd")
        idx_cfg = cmd.index("--config")
        assert cmd[idx_ign + 1] == "block-outside-dns", cmd
        assert cmd[idx_cd + 1] == os.path.dirname(abs_cfg), cmd
        assert cmd[idx_cfg + 1] == abs_cfg, cmd
        assert idx_ign < idx_cd < idx_cfg, f"bad order before --config: {cmd}"
        assert "--log" not in cmd, f"unexpected --log in cmd: {cmd}"
        tail = cmd[idx_cfg + 2 :]
        for required in (
            ["--pull-filter", "ignore", "block-outside-dns"],
            ["--pull-filter", "ignore", "ping-restart"],
            ["--pull-filter", "ignore", "ifconfig-ipv6"],
            ["--pull-filter", "ignore", "route-ipv6"],
            ["--data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC"],
            ["--data-ciphers-fallback", "AES-256-CBC"],
            ["--script-security", "1"],
            ["--ping", "15"],
            ["--ping-exit", "90"],
            ["--hand-window", "6"],
            ["--server-poll-timeout", "3"],
            ["--connect-retry", "1", "1"],
            ["--resolv-retry", "1"],
            ["--mssfix", "1360", "--fast-io"],
            ["--auth-nocache"],
            ["--auth-user-pass", abs_auth],
        ):
            pos = next((i for i in range(len(tail) - len(required) + 1) if tail[i : i + len(required)] == required), -1)
            assert pos >= 0, f"missing {required} after --config in {cmd}"

        san_txt, san_tcp = _sanitize_ovpn_content(
            "client\n--proto tcp6-client\n--script-security 2\nup /etc/openvpn/update-resolv-conf\ndown /etc/openvpn/update-resolv-conf\nblock-outside-dns\nncp-disable\nkeysize 256\nconfig /etc/passwd\nremote 1.2.3.4 443\n<ca>\nCERTDATA\n</ca>\n"
        )
        assert san_tcp is True and "update-resolv-conf" not in san_txt and "script-security" not in san_txt and "ncp-disable" not in san_txt and "keysize" not in san_txt and "/etc/passwd" not in san_txt and "CERTDATA" in san_txt
        assert HttpToSocksBridge._is_blocked_target_host("127.1") and HttpToSocksBridge._is_blocked_target_host("0x7f000001") and HttpToSocksBridge._is_blocked_target_host("2852039166")
        assert not HttpToSocksBridge._is_blocked_target_host("mtacc.mobilelegends.com")
        cmd_tcp = mgr._build_ovpn_cmd(3, os.path.join(tmp, "b_tcp.ovpn"), auth2, is_tcp=True)
        assert "--fast-io" not in cmd_tcp and "--mssfix" not in cmd_tcp, cmd_tcp
        ks_cmds = mgr._primary_killswitch_cmds(3, 65534)
        assert len(ks_cmds) == 2 and "--sport" in ks_cmds[0] and "--uid-owner" in ks_cmds[1] and "--ctstate" not in ks_cmds[1] and "DROP" in ks_cmds[1], ks_cmds
        fb_cmds = mgr._fallback_host_drop_cmds(3)
        assert len(fb_cmds) == 2 and "--sport" in fb_cmds[0] and "1080" in fb_cmds[0] and "ovw3" in fb_cmds[1] and "DROP" in fb_cmds[1], fb_cmds

        bare_cfg = os.path.join(tmp, "bare_auth.ovpn")
        with open(bare_cfg, "w", encoding="utf-8") as fh:
            fh.write("client\nauth-user-pass # proton comment\n")
        assert await mgr.start_slot(1, bare_cfg) is False, "expected fail-fast for bare auth-user-pass"

        # 2b. Proton +b:N exit circuit suffix generates per-slot auth without modifying base auth.txt
        mgr_b = OvpnSlotManager(auth_file=auth2, state_dir=tmp)
        b_cfg = os.path.join(tmp, "nl-854.protonvpn.udp.ovpn")
        b_txt = '# Please use "user+b:16" in order to enforce exiting through NL#854.\nclient\n'
        slot_auth_b = mgr_b._prepare_slot_auth(1, os.path.abspath(b_cfg), b_txt)
        assert slot_auth_b == mgr_b._auth_path(1)
        assert open(slot_auth_b, encoding="utf-8").read().splitlines() == ["u+b:16", "p"]
        assert mgr_b._prepare_slot_auth(1, os.path.abspath(rel_cfg), "client\n") == os.path.abspath(auth2)

    # 3. _probe_mt_response_ok status rules
    for ok_code in (100, 200, 204, 301, 302, 401, 404, 418):
        assert _probe_mt_response_ok(ok_code) is True, f"expected True for {ok_code}"
    for bad_code in (0, 99, 400, 402, 403, 405, 407, 429, 500, 502, 503):
        assert _probe_mt_response_ok(bad_code) is False, f"expected False for {bad_code}"

    # 4. _parse_target IPv6 bracket validation & privileged port rejection (<= 1024 including 22)
    assert HttpToSocksBridge._parse_target("[::1]:443") == ("::1", 443)
    assert HttpToSocksBridge._parse_target("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert HttpToSocksBridge._parse_target("[not-ipv6]:443") is None
    assert HttpToSocksBridge._parse_target("[example.com]:443") is None
    assert HttpToSocksBridge._parse_target("127.0.0.1:\u00b2") is None

    bridge = HttpToSocksBridge(host="127.0.0.1")
    auth_fn = make_basic_auth_fn("u1", "p1")
    for bad_port in (0, 22, 80, 443, 1024):
        try:
            await bridge.start(bad_port, "127.0.0.1", 1080, auth_fn)
            raise AssertionError(f"port {bad_port} should have been rejected")
        except ValueError:
            pass

    # 5. Live loopback mock TCP echo + mock SOCKS5 + HttpToSocksBridge (407, CONNECT+trailing, 502, re-entry)
    async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(4096):
                await _send_resp(writer, data.upper())
        finally:
            await _close_writer(writer)

    echo_srv = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
    echo_port = echo_srv.sockets[0].getsockname()[1]

    socks_hits = 0
    socks_fail_mode = False

    async def handle_socks(c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        nonlocal socks_hits
        socks_hits += 1
        t_writer = None
        try:
            greeting = await c_reader.readexactly(2)
            assert greeting[0] == 5, greeting
            methods = await c_reader.readexactly(greeting[1])
            assert 0 in methods, methods
            await _send_resp(c_writer, b"\x05\x00")

            req = await c_reader.readexactly(4)
            assert req[:3] == b"\x05\x01\x00", req
            atyp = req[3]
            if atyp == 1:
                host = str(ipaddress.IPv4Address(await c_reader.readexactly(4)))
            elif atyp == 3:
                ln = (await c_reader.readexactly(1))[0]
                host = (await c_reader.readexactly(ln)).decode("ascii")
            elif atyp == 4:
                host = str(ipaddress.IPv6Address(await c_reader.readexactly(16)))
            else:
                raise AssertionError(f"unexpected atyp {atyp}")
            port = struct.unpack("!H", await c_reader.readexactly(2))[0]

            if socks_fail_mode:
                await _send_resp(c_writer, b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            t_reader, t_writer = await asyncio.open_connection(host, port)
            await _send_resp(c_writer, b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await asyncio.gather(
                _pipe(c_reader, t_writer, close_dst=True),
                _pipe(t_reader, c_writer, close_dst=True),
            )
        except Exception:
            pass
        finally:
            await asyncio.gather(_close_writer(c_writer), _close_writer(t_writer), return_exceptions=True)

    socks_srv = await asyncio.start_server(handle_socks, "127.0.0.1", 0)
    socks_port = socks_srv.sockets[0].getsockname()[1]

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
        probe_sock.bind(("127.0.0.1", 0))
        bridge_port = probe_sock.getsockname()[1]

    await bridge.start(bridge_port, "127.0.0.1", socks_port, auth_fn)
    try:
        # 5a. Re-entry start() safety on already running bridge
        await bridge.start(bridge_port, "127.0.0.1", socks_port, auth_fn)

        # 5b. Unauthenticated CONNECT -> 407 before touching SOCKS5
        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
        await _send_resp(w, f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
        resp_407 = await r.read(4096)
        w.close()
        assert b"407 Proxy Authentication Required" in resp_407, resp_407
        assert b'Proxy-Authenticate: Basic realm="ufasproxy"' in resp_407, resp_407
        assert socks_hits == 0, f"unauthenticated request touched SOCKS5 {socks_hits} times"

        # 5c. Wrong BasicAuth -> 407 before touching SOCKS5
        bad_tok = base64.b64encode(b"u1:wrong").decode()
        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
        await _send_resp(
            w,
            f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: Basic {bad_tok}\r\n\r\n".encode(),
        )
        resp_bad = await r.read(4096)
        w.close()
        assert b"407 Proxy Authentication Required" in resp_bad, resp_bad
        assert socks_hits == 0, f"bad-auth request touched SOCKS5 {socks_hits} times"

        # 5c2. Private/metadata target blocked by default (403) before touching SOCKS5
        good_tok = base64.b64encode(b"u1:p1").decode()
        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
        await _send_resp(
            w,
            f"CONNECT 169.254.169.254:80 HTTP/1.1\r\nProxy-Authorization: Basic {good_tok}\r\n\r\n".encode(),
        )
        assert b"403 Forbidden" in await r.read(4096)
        w.close()
        assert socks_hits == 0

        # 5d. Valid BasicAuth CONNECT + trailing payload right after \r\n\r\n + bidirectional stream
        bridge.allow_private_targets = True
        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
        await _send_resp(
            w,
            f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{echo_port}\r\n"
            f"Proxy-Authorization: Basic {good_tok}\r\n\r\n"
            f"ping-trail\n".encode(),
        )
        hdr = await r.readuntil(b"\r\n\r\n")
        assert hdr.startswith(b"HTTP/1.1 200 Connection Established"), hdr
        echoed1 = await r.readline()
        assert echoed1 == b"PING-TRAIL\n", f"missing/corrupt trailing bytes: {echoed1!r}"
        await _send_resp(w, b"second-msg\n")
        echoed2 = await r.readline()
        assert echoed2 == b"SECOND-MSG\n", echoed2
        w.close()
        assert socks_hits == 1, socks_hits

        # 5e. Authenticated non-CONNECT -> 405, oversized header -> 431
        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
        await _send_resp(
            w,
            f"GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\nProxy-Authorization: Basic {good_tok}\r\n\r\n".encode(),
        )
        assert b"405 Method Not Allowed" in await r.read(4096)
        w.close()

        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
        await _send_resp(
            w,
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nX-Pad: " + b"A" * (MAX_HEADER_BYTES + 64) + b"\r\n\r\n",
        )
        assert b"431 Request Header Fields Too Large" in await r.read(4096)
        w.close()

        # 5f. Upstream SOCKS5 failure -> 502 Bad Gateway + probe_socks_mt_api failure handling
        socks_fail_mode = True
        r, w = await asyncio.open_connection("127.0.0.1", bridge_port)
        await _send_resp(
            w,
            f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: Basic {good_tok}\r\n\r\n".encode(),
        )
        resp_502 = await r.read(4096)
        w.close()
        assert b"502 Bad Gateway" in resp_502, resp_502

        ok_probe, rtt_ms, detail = await probe_socks_mt_api("127.0.0.1", socks_port, timeout_s=2.0)
        assert ok_probe is False and rtt_ms >= 0 and detail, (ok_probe, rtt_ms, detail)

        # 5g. Non-blocking HttpToSocksBridge.stop() while an authenticated CONNECT tunnel stays open
        socks_fail_mode = False
        r_open, w_open = await asyncio.open_connection("127.0.0.1", bridge_port)
        try:
            await _send_resp(
                w_open,
                f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{echo_port}\r\n"
                f"Proxy-Authorization: Basic {good_tok}\r\n\r\n".encode(),
            )
            assert (await r_open.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200 Connection Established")
            await _send_resp(w_open, b"keep-open\n")
            assert await r_open.readline() == b"KEEP-OPEN\n"
            t0 = time.monotonic()
            await bridge.stop()
            elapsed = time.monotonic() - t0
            assert elapsed < 2.0, f"bridge.stop() blocked with open CONNECT tunnel ({elapsed:.2f}s)"
            assert bridge._server is None
        finally:
            await _close_writer(w_open)
    finally:
        await bridge.stop()
        assert bridge._server is None
        socks_srv.close()
        echo_srv.close()
        await asyncio.gather(socks_srv.wait_closed(), echo_srv.wait_closed())


async def _http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    token: str | None = None,
    body: object | None = None,
    raw_body: bytes | None = None,
    content_length_override: str | None = None,
) -> tuple[int, dict]:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        payload = raw_body if raw_body is not None else (json.dumps(body).encode("utf-8") if body is not None else b"")
        hdrs = [f"{method} {path} HTTP/1.1", f"Host: {host}:{port}", "Connection: close"]
        if token is not None:
            hdrs.append(f"Authorization: Bearer {token}")
        if body is not None or raw_body is not None or content_length_override is not None:
            hdrs.append("Content-Type: application/json")
            hdrs.append(
                f"Content-Length: {content_length_override if content_length_override is not None else len(payload)}"
            )
        req = ("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1") + payload
        await _send_resp(writer, req)
        resp = await asyncio.wait_for(reader.read(), timeout=5.0)
        head, _, raw_resp = resp.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        status = int(status_line.split()[1])
        data = json.loads(raw_resp.decode("utf-8")) if raw_resp else {}
        return status, data
    finally:
        await _close_writer(writer)


async def _selftest_gateway_async() -> None:
    # 6. Port validation & CLI rejection (<= 1024, overlap with proxy range, max_slots bounds)
    for bad_port, bad_base, bad_max in (
        (22, 20001, 45),
        (1024, 20001, 45),
        (8080, 22, 45),
        (8080, 1024, 45),
        (20001, 20001, 10),
        (20010, 20001, 10),
        (8080, 20001, 0),
        (8080, 20001, OvpnSlotManager.MAX_SLOTS + 1),
        (8080, 65530, 10),
    ):
        try:
            validate_gateway_config(bad_port, bad_base, bad_max)
            raise AssertionError(f"expected ValueError for {(bad_port, bad_base, bad_max)}")
        except ValueError:
            pass
    validate_gateway_config(20000, 20001, 10)
    validate_gateway_config(20011, 20001, 10)
    for bad_ttl in (0.0, -1.0, MAX_TTL_S + 1.0, float("nan"), float("inf"), float("-inf")):
        try:
            validate_gateway_config(8080, 20001, 10, bad_ttl)
            raise AssertionError(f"expected ValueError for ttl_s={bad_ttl}")
        except ValueError:
            pass

    # 7. OvpnSlotManager._on_unexpected_exit notification & clean cancellation
    with tempfile.TemporaryDirectory() as tmp_mgr:
        events: list[tuple[int, str]] = []

        async def _on_exit(slot: int, cfg: str) -> None:
            events.append((slot, cfg))

        mgr = OvpnSlotManager(state_dir=tmp_mgr, on_unexpected_exit=_on_exit)

        async def _fake_stop(slot: int) -> None:
            mgr._slots.pop(slot, None)

        mgr.stop_slot = _fake_stop  # type: ignore[method-assign]
        proc = await asyncio.create_subprocess_exec(sys.executable, "-c", "import sys; sys.exit(1)")
        mgr._slots[2] = ("x.ovpn", [proc])
        watcher = asyncio.create_task(mgr._watch_ovpn_exit(2, proc))
        mgr._watchers[2] = watcher
        await watcher
        assert events == [(2, "x.ovpn")], f"expected unexpected exit callback, got {events}"

        # microsocks exit must also trigger unexpected exit teardown
        events.clear()
        ovpn_alive = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(5)")
        ms_dead = await asyncio.create_subprocess_exec(sys.executable, "-c", "import sys; sys.exit(2)")
        mgr._slots[4] = ("z.ovpn", [ovpn_alive, ms_dead])
        watcher_ms = asyncio.create_task(mgr._watch_ovpn_exit(4, ovpn_alive, ms_dead))
        mgr._watchers[4] = watcher_ms
        await watcher_ms
        if ovpn_alive.returncode is None:
            ovpn_alive.terminate()
            await ovpn_alive.wait()
        assert events == [(4, "z.ovpn")], f"expected microsocks exit callback, got {events}"

        # Unexpected exit callback during clean stop must NOT fire
        events.clear()
        proc2 = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(2)")
        mgr._slots[3] = ("y.ovpn", [proc2])
        watcher2 = asyncio.create_task(mgr._watch_ovpn_exit(3, proc2))
        mgr._watchers[3] = watcher2
        w_popped = mgr._watchers.pop(3, None)
        if w_popped is not None:
            w_popped.cancel()
            await asyncio.gather(w_popped, return_exceptions=True)
        proc2.terminate()
        await proc2.wait()
        assert events == [], f"unexpected callback fired on clean cancel: {events}"

        # _stop_openvpn_only kills only OpenVPN while keeping live microsocks without firing unexpected exit
        events.clear()
        ovpn_sub = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(5)")
        ms_keep = await asyncio.create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(5)")

        async def _no_tun(slot: int) -> bool:
            return False

        async def _ok_reset(slot: int) -> bool:
            return True

        mgr._tun_is_up = _no_tun  # type: ignore[method-assign]
        mgr._reset_slot_routes = _ok_reset  # type: ignore[method-assign]
        mgr._slot_killswitch[5] = True
        mgr._slots[5] = ("k.ovpn", [ovpn_sub, ms_keep])
        w5 = asyncio.create_task(mgr._watch_ovpn_exit(5, ovpn_sub, ms_keep))
        mgr._watchers[5] = w5
        reused_ms = await mgr._stop_openvpn_only(5)
        assert reused_ms is ms_keep and ovpn_sub.returncode is not None and ms_keep.returncode is None, (
            reused_ms, ovpn_sub.returncode, ms_keep.returncode
        )
        assert events == [], f"unexpected exit callback during _stop_openvpn_only: {events}"
        ms_keep.terminate()
        await ms_keep.wait()

    # 8. GatewayServer full lifecycle with mocked OvpnSlotManager over real TCP HTTP
    class FakeSlotManager:
        MAX_SLOTS = 250

        def __init__(self, fail_cfgs: set[str] | None = None, delay_s: float = 0.0) -> None:
            self.fail_cfgs = set(fail_cfgs or set())
            self.delay_s = delay_s
            self.active: dict[int, str] = {}
            self.start_calls: list[tuple[int, str]] = []
            self.rotate_calls: list[tuple[int, str]] = []
            self.stopped_batches: list[list[int]] = []
            self.stop_all_calls = 0
            self._inflight = 0
            self.max_inflight = 0
            self._on_unexpected_exit = None

        async def start_slot(self, slot: int, cfg: str) -> bool:
            self._inflight += 1
            self.max_inflight = max(self.max_inflight, self._inflight)
            try:
                self.start_calls.append((slot, os.path.basename(cfg)))
                if self.delay_s:
                    await asyncio.sleep(self.delay_s)
                if os.path.basename(cfg) in self.fail_cfgs:
                    return False
                self.active[slot] = cfg
                return True
            finally:
                self._inflight -= 1

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            self.rotate_calls.append((slot, os.path.basename(cfg)))
            self.active.pop(slot, None)
            if self.delay_s:
                await asyncio.sleep(self.delay_s)
            if os.path.basename(cfg) in self.fail_cfgs:
                return False
            self.active[slot] = cfg
            return True

        async def stop_slots_batch(self, slots: list[int]) -> None:
            self.stopped_batches.append(list(slots))
            for s in slots:
                self.active.pop(s, None)

        async def stop_slot(self, slot: int) -> None:
            await self.stop_slots_batch([slot])

        async def stop_all(self) -> None:
            self.stop_all_calls += 1
            self.active.clear()

    with tempfile.TemporaryDirectory() as tmp:
        for name in ("a_udp.ovpn", "b_udp.ovpn", "c_udp.ovpn", "d_tcp.ovpn"):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                fh.write("client\n")

        # CLI main() rejects --port <= 1024
        try:
            rc_cli = main(["--ovpn-dir", tmp, "--port", "22"])
            assert rc_cli != 0, "CLI should reject port 22"
        except SystemExit as exc:
            assert exc.code != 0

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_api, socket.socket(
            socket.AF_INET, socket.SOCK_STREAM
        ) as s_proxy:
            s_api.bind(("127.0.0.1", 0))
            s_proxy.bind(("127.0.0.1", 0))
            api_port = s_api.getsockname()[1]
            base_proxy_port = max(21000, (s_proxy.getsockname()[1] // 10) * 10)
            if base_proxy_port <= api_port <= base_proxy_port + 2:
                base_proxy_port += 100

        token = "test-secret-token"
        fake_mgr = FakeSlotManager(fail_cfgs={"a_udp.ovpn"}, delay_s=0.05)
        gw = GatewayServer(
            ovpn_dir=tmp,
            host="127.0.0.1",
            port=api_port,
            token=token,
            base_proxy_port=base_proxy_port,
            max_slots=3,
            public_ip="127.0.0.1",
            ttl_s=180.0,
            slot_manager=fake_mgr,
            reap_interval_s=0.05,
        )
        await gw.start()
        try:
            # 8a. Bearer auth enforcement (401 without/wrong token)
            st, _ = await _http_req("127.0.0.1", api_port, "GET", "/status")
            assert st == 401, f"expected 401 missing auth, got {st}"
            st, _ = await _http_req("127.0.0.1", api_port, "POST", "/lease", token="wrong", body={"count": 1})
            assert st == 401, f"expected 401 wrong token, got {st}"

            # 8a2. HTTP method/route/validation checks (405, 404, malformed Content-Length, NaN/Inf TTL -> 400)
            st, _ = await _http_req("127.0.0.1", api_port, "POST", "/status", token=token, body={})
            assert st == 405, f"expected 405 for POST /status, got {st}"
            st, _ = await _http_req("127.0.0.1", api_port, "GET", "/lease", token=token)
            assert st == 405, f"expected 405 for GET /lease, got {st}"
            st, _ = await _http_req("127.0.0.1", api_port, "GET", "/nonexistent", token=token)
            assert st == 404, f"expected 404 for unknown route, got {st}"
            for bad_cl in ("abc", "-1"):
                st, _ = await _http_req(
                    "127.0.0.1", api_port, "POST", "/lease", token=token, raw_body=b"{}", content_length_override=bad_cl
                )
                assert st == 400, f"expected 400 for Content-Length {bad_cl!r}, got {st}"
            for bad_json in (b'{"count":1,"ttl_s":NaN}', b'{"count":1,"ttl_s":Infinity}'):
                st, _ = await _http_req(
                    "127.0.0.1", api_port, "POST", "/lease", token=token, raw_body=bad_json
                )
                assert st == 400, f"expected 400 for {bad_json!r}, got {st}"
            st, _ = await gw._api_lease({"count": 1, "ttl_s": float("nan")})
            assert st == 400, f"expected 400 for float nan ttl_s, got {st}"
            st_big, _ = await gw._api_lease({"count": 1, "ttl_s": 1e308})
            assert st_big == 400, f"expected 400 for oversized ttl_s, got {st_big}"

            # 8b. POST /lease starts N=2 in parallel, retries on a_udp.ovpn failure, puts it on cooldown
            st, lease1 = await _http_req(
                "127.0.0.1", api_port, "POST", "/lease", token=token, body={"count": 2, "client": "w1"}
            )
            assert st == 200, (st, lease1)
            assert "lease_id" in lease1 and len(lease1["proxies"]) == 2 and lease1["expires_at"] > time.time(), lease1
            assert fake_mgr.max_inflight >= 2, f"expected parallel startup, max_inflight={fake_mgr.max_inflight}"
            assert all(p.startswith("http://") and "@127.0.0.1:" in p for p in lease1["proxies"]), lease1
            assert len(fake_mgr.active) == 2, fake_mgr.active

            # Verify bridge requires BasicAuth (407 when unauthenticated)
            p_port0 = int(lease1["proxies"][0].rsplit(":", 1)[1])
            br_r, br_w = await asyncio.open_connection("127.0.0.1", p_port0)
            await _send_resp(br_w, b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            assert b"407 Proxy Authentication Required" in await br_r.read(4096)
            await _close_writer(br_w)

            # 8c. 409 Conflict when requesting more slots than remaining max_slots (3 - 2 = 1 left)
            st, _ = await _http_req(
                "127.0.0.1", api_port, "POST", "/lease", token=token, body={"count": 2}
            )
            assert st == 409, f"expected 409 conflict, got {st}"

            # 8d. GET /status returns active slots and lease metadata
            st, status_data = await _http_req("127.0.0.1", api_port, "GET", "/status", token=token)
            assert st == 200, (st, status_data)
            assert status_data["active_slots"] == 2 and status_data["max_slots"] == 3, status_data
            assert len(status_data["leases"]) == 1 and status_data["leases"][0]["lease_id"] == lease1["lease_id"]

            # 8e. POST /rotate skips cooldown a_udp.ovpn and active configs, picks next unused off-cooldown (d_tcp.ovpn)
            fake_mgr.fail_cfgs.discard("a_udp.ovpn")
            target_proxy = lease1["proxies"][0]
            rot_slot = next(
                s for s, e in gw._leases[lease1["lease_id"]].slots.items() if e.proxy_url == target_proxy
            )
            pre_rot_cfg = gw._leases[lease1["lease_id"]].slots[rot_slot].cfg
            st, rot = await _http_req(
                "127.0.0.1",
                api_port,
                "POST",
                "/rotate",
                token=token,
                body={"lease_id": lease1["lease_id"], "proxy": target_proxy},
            )
            assert st == 200 and rot.get("ok") is True and rot.get("proxy"), (st, rot)
            assert fake_mgr.rotate_calls and fake_mgr.rotate_calls[-1][1] == "d_tcp.ovpn", fake_mgr.rotate_calls

            # 8e2. Stale _handle_unexpected_exit(slot, old_cfg) after /rotate must NOT kill newly rotated slot
            await gw._handle_unexpected_exit(rot_slot, pre_rot_cfg)
            assert rot_slot in fake_mgr.active, "stale unexpected_exit stopped newly rotated slot!"
            assert gw._cooldowns.get(pre_rot_cfg, 0.0) > time.monotonic(), "rotated-away config not on cooldown"
            rot_entry = gw._leases[lease1["lease_id"]].slots[rot_slot]
            assert rot_entry.alive is True and rot_entry.bridge is not None, rot_entry
            assert os.path.basename(rot_entry.cfg) == "d_tcp.ovpn", rot_entry.cfg
            assert gw._reserved_cfgs.get(rot_slot) == rot_entry.cfg, gw._reserved_cfgs
            chk_r, chk_w = await asyncio.open_connection("127.0.0.1", rot_entry.port)
            await _send_resp(chk_w, b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            assert b"407 Proxy Authentication Required" in await chk_r.read(4096)
            await _close_writer(chk_w)

            # 8f. POST /heartbeat extends expires_at
            await asyncio.sleep(0.05)
            st, hb = await _http_req(
                "127.0.0.1", api_port, "POST", "/heartbeat", token=token, body={"lease_id": lease1["lease_id"]}
            )
            assert st == 200 and hb.get("ok") is True and hb["expires_at"] > lease1["expires_at"], (st, hb, lease1)

            # 8f2. Unexpected slot exit closes old bridge, cools down failed cfg, and auto-recovers slot
            dead_slot = next(iter(gw._leases[lease1["lease_id"]].slots.keys()))
            dead_entry = gw._leases[lease1["lease_id"]].slots[dead_slot]
            dead_port = dead_entry.port
            dead_cfg = dead_entry.cfg
            old_dead_bridge = dead_entry.bridge
            await gw._handle_unexpected_exit(dead_slot, dead_cfg)
            assert gw._cooldowns.get(dead_cfg, 0.0) > time.monotonic(), "unexpected exit config not on cooldown"
            assert old_dead_bridge is not None and old_dead_bridge._server is None, "old bridge not closed"
            if gw._recovery_tasks:
                await asyncio.gather(*list(gw._recovery_tasks), return_exceptions=True)
            assert dead_entry.alive is True and dead_entry.cfg and dead_entry.cfg != dead_cfg, dead_entry
            rec_r, rec_w = await asyncio.open_connection("127.0.0.1", dead_port)
            await _send_resp(rec_w, b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            assert b"407 Proxy Authentication Required" in await rec_r.read(4096)
            await _close_writer(rec_w)

            # 8g. POST /release cleans up bridges and stops slots; second release -> 404
            st, rel = await _http_req(
                "127.0.0.1", api_port, "POST", "/release", token=token, body={"lease_id": lease1["lease_id"]}
            )
            assert st == 200 and rel == {"ok": True, "released": 2}, (st, rel)
            assert len(fake_mgr.active) == 0, fake_mgr.active
            st, _ = await _http_req(
                "127.0.0.1", api_port, "POST", "/release", token=token, body={"lease_id": lease1["lease_id"]}
            )
            assert st == 404, f"expected 404 for unknown lease, got {st}"

            try:
                _, w_closed = await asyncio.open_connection("127.0.0.1", p_port0)
                await _close_writer(w_closed)
                raise AssertionError(f"bridge port {p_port0} still open after release")
            except OSError:
                pass

            # 8h. Partial /lease failure rollback (503 + 0 leaked slots or bridges)
            fake_mgr2 = FakeSlotManager(fail_cfgs={"a_udp.ovpn", "b_udp.ovpn", "d_tcp.ovpn"})
            gw.slot_manager = fake_mgr2
            gw._cooldowns.clear()
            st, _ = await _http_req("127.0.0.1", api_port, "POST", "/lease", token=token, body={"count": 2})
            assert st == 503, f"expected 503 on partial lease failure, got {st}"
            assert len(fake_mgr2.active) == 0, f"leaked active slots on rollback: {fake_mgr2.active}"
            st, status_after_fail = await _http_req("127.0.0.1", api_port, "GET", "/status", token=token)
            assert status_after_fail["active_slots"] == 0 and status_after_fail["leases"] == [], status_after_fail
            for p_offset in range(3):
                try:
                    _, w_leak = await asyncio.open_connection("127.0.0.1", base_proxy_port + p_offset)
                    await _close_writer(w_leak)
                    raise AssertionError(f"leaked bridge on port {base_proxy_port + p_offset}")
                except OSError:
                    pass

            # 8i. TTL expiry triggers background reaper closing bridge + stopping slots
            fake_mgr2.fail_cfgs.clear()
            st, short_lease = await _http_req(
                "127.0.0.1", api_port, "POST", "/lease", token=token, body={"count": 1, "ttl_s": 0.12}
            )
            assert st == 200, (st, short_lease)
            short_port = int(short_lease["proxies"][0].rsplit(":", 1)[1])
            await asyncio.sleep(0.28)
            assert len(fake_mgr2.active) == 0, f"TTL reaper did not stop expired slot: {fake_mgr2.active}"
            st, status_after_ttl = await _http_req("127.0.0.1", api_port, "GET", "/status", token=token)
            assert status_after_ttl["active_slots"] == 0 and status_after_ttl["leases"] == [], status_after_ttl
            try:
                _, w_ttl = await asyncio.open_connection("127.0.0.1", short_port)
                await _close_writer(w_ttl)
                raise AssertionError(f"bridge port {short_port} still open after TTL reap")
            except OSError:
                pass

            # 8j. /rotate fallback proxy match + /rotate vs /release TOCTOU + pending /lease exit + retry budget cap
            gw._cooldowns.clear()
            st, rot_lease = await _http_req(
                "127.0.0.1", api_port, "POST", "/lease", token=token, body={"count": 1}
            )
            assert st == 200, (st, rot_lease)
            rot_lid = rot_lease["lease_id"]
            rot_e = next(iter(gw._leases[rot_lid].slots.values()))
            alt_proxy = f"http://{rot_e.user}:{rot_e.passwd}@localhost:{rot_e.port}/"
            st, rot2 = await _http_req(
                "127.0.0.1", api_port, "POST", "/rotate", token=token, body={"lease_id": rot_lid, "proxy": alt_proxy}
            )
            assert st == 200 and rot2.get("ok") is True, (st, rot2)

            rot_entered = asyncio.Event()
            rot_proceed = asyncio.Event()
            orig_rotate_slot = fake_mgr2.rotate_slot

            async def _paused_rotate(slot: int, cfg: str) -> bool:
                rot_entered.set()
                await rot_proceed.wait()
                return await orig_rotate_slot(slot, cfg)

            fake_mgr2.rotate_slot = _paused_rotate  # type: ignore[method-assign]
            rot_task = asyncio.create_task(
                _http_req(
                    "127.0.0.1",
                    api_port,
                    "POST",
                    "/rotate",
                    token=token,
                    body={"lease_id": rot_lid, "proxy": rot_e.proxy_url},
                )
            )
            await rot_entered.wait()
            rel_task = asyncio.create_task(
                _http_req("127.0.0.1", api_port, "POST", "/release", token=token, body={"lease_id": rot_lid})
            )
            await asyncio.sleep(0.02)
            rot_proceed.set()
            (rot_st, _), (rel_st, _) = await asyncio.gather(rot_task, rel_task)
            assert rel_st == 200 and rot_st == 404, (rel_st, rot_st)
            assert len(fake_mgr2.active) == 0 and gw._reserved_cfgs == {}, (fake_mgr2.active, gw._reserved_cfgs)

            # Pending /lease unexpected exit before sibling finishes -> 503 + clean rollback
            fake_mgr2.rotate_slot = orig_rotate_slot  # type: ignore[method-assign]
            orig_start_slot = fake_mgr2.start_slot
            slot2_release = asyncio.Event()
            started_slots: list[tuple[int, str]] = []

            async def _racy_start(slot: int, cfg: str) -> bool:
                ok = await orig_start_slot(slot, cfg)
                started_slots.append((slot, cfg))
                if len(started_slots) == 2:
                    await slot2_release.wait()
                return ok

            fake_mgr2.start_slot = _racy_start  # type: ignore[method-assign]
            lease_task = asyncio.create_task(
                _http_req("127.0.0.1", api_port, "POST", "/lease", token=token, body={"count": 2})
            )
            while len(started_slots) < 2:
                await asyncio.sleep(0.01)
            await gw._handle_unexpected_exit(*started_slots[0])
            slot2_release.set()
            racy_st, _ = await lease_task
            assert racy_st == 503, f"expected 503 when pending lease slot exited, got {racy_st}"
            assert len(fake_mgr2.active) == 0 and gw._pending_leases == {} and gw._slot_owners == {}, (
                fake_mgr2.active,
                gw._pending_leases,
                gw._slot_owners,
            )

            # Disconnected HTTP client during /lease must rollback committed lease without leaking slots
            fake_mgr2.fail_cfgs.clear()
            fake_mgr2.delay_s = 0.08
            r_drop, w_drop = await asyncio.open_connection("127.0.0.1", api_port)
            drop_body = json.dumps({"count": 1}).encode("utf-8")
            w_drop.write(
                f"POST /lease HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(drop_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + drop_body
            )
            await w_drop.drain()
            await asyncio.sleep(0.02)
            w_drop.close()
            await asyncio.sleep(0.18)
            assert len(fake_mgr2.active) == 0 and gw._slot_owners == {}, (
                f"leaked lease after client disconnect: active={fake_mgr2.active}, owners={gw._slot_owners}"
            )
            fake_mgr2.delay_s = 0.0

            # Retry budget cap: > 12 failing configs stops at MAX_LEASE_ATTEMPTS_PER_SLOT / MAX_ROTATE_ATTEMPTS
            with tempfile.TemporaryDirectory() as tmp_cap:
                for i in range(16):
                    with open(os.path.join(tmp_cap, f"cfg_{i:02d}_udp.ovpn"), "w", encoding="utf-8") as fh:
                        fh.write("client\n")
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_cap:
                    s_cap.bind(("127.0.0.1", 0))
                    cap_proxy_port = s_cap.getsockname()[1]
                cap_mgr = FakeSlotManager(fail_cfgs={f"cfg_{i:02d}_udp.ovpn" for i in range(16)})
                gw_cap = GatewayServer(
                    ovpn_dir=tmp_cap,
                    host="127.0.0.1",
                    port=19998 if cap_proxy_port != 19998 else 19997,
                    token=token,
                    base_proxy_port=cap_proxy_port,
                    max_slots=1,
                    public_ip="127.0.0.1",
                    slot_manager=cap_mgr,
                )
                try:
                    cap_st, _ = await gw_cap._api_lease({"count": 1})
                    assert cap_st == 503 and len(cap_mgr.start_calls) == GatewayServer.MAX_LEASE_ATTEMPTS_PER_SLOT, (
                        cap_st,
                        len(cap_mgr.start_calls),
                    )
                    gw_cap._cooldowns.clear()
                    gw_cap._rr_idx = 0
                    cap_mgr.fail_cfgs.discard("cfg_00_udp.ovpn")
                    cap_st2, cap_lease = await gw_cap._api_lease({"count": 1})
                    assert cap_st2 == 200, (cap_st2, cap_lease)
                    rot_cap_st, _ = await gw_cap._api_rotate(
                        {"lease_id": cap_lease["lease_id"], "proxy": cap_lease["proxies"][0]}
                    )
                    assert rot_cap_st == 503 and len(cap_mgr.rotate_calls) == GatewayServer.MAX_ROTATE_ATTEMPTS, (
                        rot_cap_st,
                        len(cap_mgr.rotate_calls),
                    )
                finally:
                    await gw_cap.stop()

            # Multi-dir discovery (per-dir auth_file) + true round-robin cycling across all configs
            with tempfile.TemporaryDirectory() as d_a, tempfile.TemporaryDirectory() as d_b:
                for p in (d_a, d_b):
                    with open(os.path.join(p, "auth.txt"), "w", encoding="utf-8") as fh:
                        fh.write(f"user_{os.path.basename(p)}\npass\n")
                with open(os.path.join(d_a, "s1_udp.ovpn"), "w", encoding="utf-8") as fh:
                    fh.write("client\n")
                with open(os.path.join(d_b, "p1.udp.ovpn"), "w", encoding="utf-8") as fh:
                    fh.write("client\n")
                with open(os.path.join(d_b, "p2.tcp.ovpn"), "w", encoding="utf-8") as fh:
                    fh.write("client\nproto tcp\n")
                with open(os.path.join(d_b, "pia_albania.ovpn"), "w", encoding="utf-8") as fh:
                    fh.write("client\nproto udp\n")
                with open(os.path.join(d_b, "ipv_tcp.ovpn"), "w", encoding="utf-8") as fh:
                    fh.write("client\nproto tcp\n")

                cfgs_m, auth_m, _ = discover_multi_ovpn_configs([d_a, d_b], shuffle=False, udp_only=True)
                assert [os.path.basename(x) for x in cfgs_m] == ["s1_udp.ovpn", "p1.udp.ovpn", "pia_albania.ovpn"], cfgs_m
                assert auth_m[cfgs_m[0]] != auth_m[cfgs_m[1]], auth_m
                mgr_m = OvpnSlotManager(cfg_auth_map=auth_m)
                cmd_a = mgr_m._build_ovpn_cmd(1, cfgs_m[0])
                cmd_b = mgr_m._build_ovpn_cmd(1, cfgs_m[1])
                assert cmd_a[cmd_a.index("--auth-user-pass") + 1] == auth_m[cfgs_m[0]]
                assert cmd_b[cmd_b.index("--auth-user-pass") + 1] == auth_m[cfgs_m[1]]

                # Dir without auth.txt must NOT inherit another dir's auth.txt (cross-dir credential isolation)
                with tempfile.TemporaryDirectory() as d_noauth:
                    noauth_cfg = os.path.join(d_noauth, "n1_udp.ovpn")
                    with open(noauth_cfg, "w", encoding="utf-8") as fh:
                        fh.write("client\nauth-user-pass\n")
                    cfgs_iso, auth_iso, fb_iso = discover_multi_ovpn_configs([d_a, d_noauth], shuffle=False, udp_only=True)
                    assert fb_iso == os.path.abspath(os.path.join(d_a, "auth.txt")), fb_iso
                    assert auth_iso[os.path.abspath(noauth_cfg)] == "", auth_iso
                    mgr_iso = OvpnSlotManager(auth_file=fb_iso, cfg_auth_map=auth_iso)
                    assert mgr_iso._validate_cfg_text(1, os.path.abspath(noauth_cfg)) is None
                    assert "--auth-user-pass" not in mgr_iso._build_ovpn_cmd(1, os.path.abspath(noauth_cfg))

                # Round-robin must advance cursor past c0 even after c0 cooldown expires
                for idx_c in range(3):
                    with open(os.path.join(d_a, f"rr_{idx_c}_udp.ovpn"), "w", encoding="utf-8") as fh:
                        fh.write("client\n")
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_rr:
                    s_rr.bind(("127.0.0.1", 0))
                    rr_proxy_port = s_rr.getsockname()[1]
                rr_mgr = FakeSlotManager()
                gw_rr = GatewayServer(
                    ovpn_dir=d_a,
                    host="127.0.0.1",
                    port=19996 if rr_proxy_port != 19996 else 19995,
                    token=token,
                    base_proxy_port=rr_proxy_port,
                    max_slots=1,
                    public_ip="127.0.0.1",
                    slot_manager=rr_mgr,
                )
                try:
                    picks = []
                    for _ in range(len(gw_rr._configs)):
                        picked = gw_rr._pick_next_config(set(), allow_cooldown_fallback=False)
                        assert picked is not None
                        gw_rr._mark_cooldown(picked, 0.0)
                        picks.append(os.path.basename(picked))
                    assert len(set(picks)) == len(gw_rr._configs), f"not round-robin: {picks}"

                    # Cooldown & selection check: untouched configs come first, then least remaining cooldown
                    assert GatewayServer.COOLDOWN_S == 300.0
                    now_q = time.monotonic()
                    gw_rr._cooldowns.clear()
                    gw_rr._rr_idx = 0
                    for idx_q, cfg_q in enumerate(gw_rr._configs[:-1]):
                        gw_rr._cooldowns[cfg_q] = now_q + 21600.0 - (idx_q * 100.0)
                    # Wait: only last config is unflagged -> must be picked first
                    assert gw_rr._pick_next_config(set(), allow_cooldown_fallback=True) == gw_rr._configs[-1]
                    # Now flag the last config too -> must fall back to the one with least remaining time (highest idx_q)
                    gw_rr._cooldowns[gw_rr._configs[-1]] = now_q + 21600.0
                    least_rem = gw_rr._pick_next_config(set(), allow_cooldown_fallback=True)
                    assert least_rem == gw_rr._configs[-2], (least_rem, gw_rr._configs[-2])

                    # Repeat-failure backoff escalates 300 -> 600 -> 900s
                    gw_rr._cooldowns.clear()
                    gw_rr._fail_streaks.clear()
                    for _ in range(4):
                        gw_rr._mark_failed(gw_rr._configs[0])
                    gw_rr._mark_cooldown(gw_rr._configs[1])
                    assert gw_rr._cooldowns[gw_rr._configs[0]] > gw_rr._cooldowns[gw_rr._configs[1]] + 500.0
                    assert gw_rr._fail_streaks[gw_rr._configs[0]] == 4

                    # Proton Tor exits excluded while Toronto Surfshark node stays intact
                    with tempfile.TemporaryDirectory() as d_tor:
                        for fn_t in ("sy-01.protonvpn.udp.ovpn", "sg-02.protonvpn.udp.ovpn", "us-co-21-tor.protonvpn.udp.ovpn", "ca-tor.prod.surfshark.com_udp.ovpn"):
                            with open(os.path.join(d_tor, fn_t), "w", encoding="utf-8") as fh:
                                fh.write("client\n")
                        cfgs_tor, _ = discover_ovpn_configs(d_tor)
                        assert [os.path.basename(x) for x in cfgs_tor] == [
                            "sg-02.protonvpn.udp.ovpn",
                            "ca-tor.prod.surfshark.com_udp.ovpn",
                            "sy-01.protonvpn.udp.ovpn",
                        ], cfgs_tor

                    # Per-auth concurrency caps (proton=9, proton-free=1) spill overflow to unlimited providers
                    with tempfile.TemporaryDirectory() as d_cap_root:
                        d_p = os.path.join(d_cap_root, "vpns-proton")
                        d_pf = os.path.join(d_cap_root, "vpns-proton-free")
                        d_s = os.path.join(d_cap_root, "vpns-surfshark")
                        for dp in (d_p, d_pf, d_s):
                            os.makedirs(dp)
                            with open(os.path.join(dp, "auth.txt"), "w", encoding="utf-8") as fh:
                                fh.write("u\np\n")
                        for idx_p in range(12):
                            with open(os.path.join(d_p, f"p_{idx_p:02d}.udp.ovpn"), "w", encoding="utf-8") as fh:
                                fh.write("client\n")
                        for idx_pf in range(3):
                            with open(os.path.join(d_pf, f"pf_{idx_pf:02d}.udp.ovpn"), "w", encoding="utf-8") as fh:
                                fh.write("client\n")
                        for idx_s in range(6):
                            with open(os.path.join(d_s, f"s_{idx_s:02d}.udp.ovpn"), "w", encoding="utf-8") as fh:
                                fh.write("client\n")
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_c2:
                            s_c2.bind(("127.0.0.1", 0))
                            c2_port = s_c2.getsockname()[1]
                        gw_c2 = GatewayServer(
                            ovpn_dir=[d_p, d_pf, d_s],
                            host="127.0.0.1",
                            port=19996 if c2_port != 19996 else 19995,
                            token=token,
                            base_proxy_port=c2_port,
                            max_slots=16,
                            public_ip="127.0.0.1",
                            slot_manager=FakeSlotManager(),
                        )
                        try:
                            for s_idx in range(1, 17):
                                picked_c2 = gw_c2._pick_next_config(set(), allow_cooldown_fallback=False)
                                assert picked_c2 is not None
                                gw_c2._reserved_cfgs[s_idx] = picked_c2
                            p_cnt = sum(1 for v in gw_c2._reserved_cfgs.values() if "vpns-proton" + os.sep in v)
                            pf_cnt = sum(1 for v in gw_c2._reserved_cfgs.values() if "vpns-proton-free" + os.sep in v)
                            s_cnt = sum(1 for v in gw_c2._reserved_cfgs.values() if "vpns-surfshark" + os.sep in v)
                            assert p_cnt == 9 and pf_cnt == 1 and s_cnt == 6, (p_cnt, pf_cnt, s_cnt)
                            assert gw_c2._auth_cap_for("/vpns-surfshark/auth.txt") == 25
                            assert gw_c2._auth_cap_for("/vpns-proton/auth.txt") == 9
                            assert gw_c2._auth_cap_for("/vpns-proton-free/auth.txt") == 1
                            assert gw_c2._auth_cap_for("/vpns-nord/auth.txt") == 2
                            assert gw_c2._auth_cap_for("/vpns-purevpn/auth.txt") == 9
                            assert gw_c2._auth_cap_for("/vpns-pia/auth.txt") == 5
                            assert gw_c2._auth_cap_for("/vpns-express/auth.txt") == 10
                            assert gw_c2._auth_cap_for("/vpns-cyberghost/auth.txt") == 6
                            assert gw_c2._auth_cap_for("/vpns-hma/auth.txt") == 2
                            # Tripped auth must still be retried (within cap) before exceeding another provider's cap
                            pop_s = next(k for k, v in gw_c2._reserved_cfgs.items() if "vpns-surfshark" + os.sep in v)
                            gw_c2._reserved_cfgs.pop(pop_s)
                            gw_c2._auth_cooldowns[os.path.join(d_s, "auth.txt")] = time.monotonic() + 300.0
                            picked_cap = gw_c2._pick_next_config(set(), allow_cooldown_fallback=False)
                            assert picked_cap is not None and ("vpns-surfshark" + os.sep) in picked_cap, f"expected surfshark before breaching proton cap, got {picked_cap}"
                            gw_c2._auth_cooldowns.clear()

                            # 40-slot allocation: unified proportional utilization across all healthy providers & per-auth caps enforced
                            with tempfile.TemporaryDirectory() as d_bal:
                                spec = [("vpns-proton", 12), ("vpns-proton-2", 12), ("vpns-proton-3", 12), ("vpns-proton-free", 3),
                                        ("vpns-surfshark", 10), ("vpns-pia", 10), ("vpns-express", 10)]
                                dirs_b = []
                                for dn, cnt in spec:
                                    dp = os.path.join(d_bal, dn)
                                    os.makedirs(dp)
                                    with open(os.path.join(dp, "auth.txt"), "w", encoding="utf-8") as fh:
                                        fh.write("u\np\n")
                                    for j in range(cnt):
                                        with open(os.path.join(dp, f"n_{j:02d}.udp.ovpn"), "w", encoding="utf-8") as fh:
                                            fh.write("client\n")
                                    dirs_b.append(dp)
                                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_b:
                                    s_b.bind(("127.0.0.1", 0))
                                    b_port = s_b.getsockname()[1]
                                gw_b = GatewayServer(
                                    ovpn_dir=dirs_b,
                                    host="127.0.0.1",
                                    port=19992 if b_port != 19992 else 19991,
                                    token=token,
                                    base_proxy_port=b_port,
                                    max_slots=40,
                                    public_ip="127.0.0.1",
                                    slot_manager=FakeSlotManager(),
                                )
                                try:
                                    for s_idx in range(1, 41):
                                        pb = gw_b._pick_next_config(set(), allow_cooldown_fallback=True)
                                        assert pb is not None
                                        gw_b._reserved_cfgs[s_idx] = pb
                                    dist = Counter(_provider_label(v) for v in gw_b._reserved_cfgs.values())
                                    assert sum(dist.values()) == 40, dict(dist)
                                    assert all(dist[p] > 0 for p in ("proton", "surfshark", "pia", "express")), dict(dist)
                                    assert dist["proton"] >= dist["surfshark"] >= dist["express"] and dist["proton"] < 28, dict(dist)
                                    assert sum(1 for v in gw_b._reserved_cfgs.values() if "vpns-proton-free" + os.sep in v) <= 1, dict(dist)
                                    for pdir in ("vpns-proton", "vpns-proton-2", "vpns-proton-3"):
                                        assert sum(1 for v in gw_b._reserved_cfgs.values() if pdir + os.sep in v) <= 9, dict(dist)
                                    gw_b._reserved_cfgs.clear()
                                    avoid_p1 = os.path.join(d_bal, "vpns-proton", "auth.txt")
                                    picked_av = gw_b._pick_next_config(set(), allow_cooldown_fallback=False, avoid_auth=avoid_p1)
                                    assert picked_av is not None and gw_b._cfg_meta[picked_av][2] != avoid_p1, picked_av
                                finally:
                                    await gw_b.stop()
                        finally:
                            await gw_c2.stop()
                finally:
                    await gw_rr.stop()
        finally:
            await gw.stop()
            assert fake_mgr.stop_all_calls + (fake_mgr2.stop_all_calls if "fake_mgr2" in locals() else 0) >= 1

        # Telegram live status formatting, persistence, edit/recreate, 429 backoff, redaction, and _load_local_env
        assert _redact_tg_secret("err https://api.telegram.org/bot123456:ABC_def-99/sendMessage") == "err https://api.telegram.org/bot<redacted>/sendMessage"
        with tempfile.TemporaryDirectory() as d_tg:
            d_prov = os.path.join(d_tg, "vpns-pia")
            os.makedirs(d_prov)
            with open(os.path.join(d_prov, "auth.txt"), "w", encoding="utf-8") as fh:
                fh.write("u\np\n")
            with open(os.path.join(d_prov, "albania.ovpn"), "w", encoding="utf-8") as fh:
                fh.write("client\nproto udp\n")
            with open(os.path.join(d_tg, "token.env"), "w", encoding="utf-8") as fh:
                fh.write("UFASPROXY_TOKEN='from-token-env'\nUFASPROXY_TG_CHAT_ID=999\n")
            with open(os.path.join(d_tg, ".env"), "w", encoding="utf-8") as fh:
                fh.write("export UFASPROXY_TOKEN=from-dotenv\n")
            sv_tok = os.environ.pop("UFASPROXY_TOKEN", None)
            sv_cid = os.environ.pop("UFASPROXY_TG_CHAT_ID", None)
            try:
                loaded = _load_local_env(d_tg)
                assert loaded.get("UFASPROXY_TOKEN") == "from-dotenv", loaded
                assert loaded.get("UFASPROXY_TG_CHAT_ID") == "999", loaded
                os.environ["UFASPROXY_TOKEN"] = "from-proc-env"
                assert _load_local_env(d_tg).get("UFASPROXY_TOKEN") == "from-proc-env"
            finally:
                if sv_tok is None:
                    os.environ.pop("UFASPROXY_TOKEN", None)
                else:
                    os.environ["UFASPROXY_TOKEN"] = sv_tok
                if sv_cid is None:
                    os.environ.pop("UFASPROXY_TG_CHAT_ID", None)
                else:
                    os.environ["UFASPROXY_TG_CHAT_ID"] = sv_cid

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_tg:
                s_tg.bind(("127.0.0.1", 0))
                tg_proxy_port = s_tg.getsockname()[1]
            tg_state = os.path.join(d_tg, ".tg_status_state.json")
            tg_calls: list[tuple[str, dict[str, Any]]] = []
            tg_mode = {"mode": "ok", "next_id": 100}

            async def _fake_tg(method: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
                tg_calls.append((method, payload))
                m = tg_mode["mode"]
                if m == "raise":
                    raise RuntimeError("transient telegram hiccup")
                if m == "not_modified":
                    return 400, {"ok": False, "description": "Bad Request: message is not modified"}
                if m == "not_found" and method == "editMessageText":
                    return 400, {"ok": False, "description": "Bad Request: message to edit not found"}
                if m == "rate_limit":
                    return 429, {"ok": False, "description": "Too Many Requests", "parameters": {"retry_after": 5}}
                if method == "sendMessage":
                    tg_mode["next_id"] += 1
                    return 200, {"ok": True, "result": {"message_id": tg_mode["next_id"]}}
                return 200, {"ok": True, "result": {"message_id": payload.get("message_id")}}

            gw_tg = GatewayServer(
                ovpn_dir=d_prov,
                host="127.0.0.1",
                port=19994 if tg_proxy_port != 19994 else 19993,
                token=token,
                base_proxy_port=tg_proxy_port,
                max_slots=2,
                public_ip="127.0.0.1",
                slot_manager=FakeSlotManager(),
                tg_token="123456:TEST_TOKEN",
                tg_chat_id="999999",
                tg_interval_s=30.0,
                tg_state_file=tg_state,
                tg_sender=_fake_tg,
            )
            await gw_tg.start()
            try:
                for _ in range(30):
                    if tg_calls:
                        break
                    await asyncio.sleep(0.02)
                assert tg_calls and tg_calls[0][0] == "sendMessage", tg_calls
                assert os.path.isfile(tg_state) and gw_tg._tg_msg_id == 101
                st_l, res_l = await gw_tg._api_lease({"count": 1, "client": "<bad&client>"})
                assert st_l == 200, (st_l, res_l)
                st_s, res_s = await gw_tg._api_status()
                assert st_s == 200 and res_s["providers"] == [{"provider": "pia", "active": 1, "cap": 5, "ready": 1, "total": 1, "blocked_405": 0, "next_cd_s": 0.0}], res_s
                assert await gw_tg._push_tg_status() is True
                assert tg_calls[-1][0] == "editMessageText", tg_calls[-1]
                txt_edit = tg_calls[-1][1]["text"]
                assert "&lt;bad&amp;client&gt;" in txt_edit and "<b>1/2</b>" in txt_edit and "pia" in txt_edit and "1/5" in txt_edit and "fresh 1/1" in txt_edit, txt_edit
                assert _provider_label("/x/vpns-proton-2/us.ovpn") == "proton"
                assert _provider_label("/x/vpns-proton-free/us.ovpn") == "proton"
                assert _provider_label("/x/vpns-nord-2/sg123.nordvpn.com.udp.ovpn") == "nord"
                assert _provider_label("/x/vpns-purevpn-2/sg2-auto-udp-qr.ovpn") == "purevpn"
                assert _provider_label("/x/vpns-cyberghost/sg_89_187_162_108.udp.ovpn") == "cyberghost"
                assert _provider_label("/x/vpns-hma/uk.ovpn") == "hma"

                # message is not modified -> no fallback sendMessage
                gw_tg._tg_last_text = ""
                tg_mode["mode"] = "not_modified"
                before_cnt = len(tg_calls)
                assert await gw_tg._push_tg_status() is True and len(tg_calls) == before_cnt + 1

                # deleted message -> edit fails once then recreates via sendMessage with new id 102
                gw_tg._tg_last_text = ""
                tg_mode["mode"] = "not_found"
                assert await gw_tg._push_tg_status() is True
                assert [c[0] for c in tg_calls[-2:]] == ["editMessageText", "sendMessage"]
                assert gw_tg._tg_msg_id == 102

                # 429 rate limit sets retry backoff & _safe_retry_after handles non-numeric
                assert _safe_retry_after({"parameters": {"retry_after": "bad"}}) == 10.0
                gw_tg._tg_last_text = ""
                tg_mode["mode"] = "rate_limit"
                assert await gw_tg._push_tg_status() is False
                assert gw_tg._tg_retry_after_mono > time.monotonic()

                # _tg_loop survives transient exception without crashing task
                gw_tg._tg_retry_after_mono = 0.0
                gw_tg._tg_last_push_mono = 0.0
                gw_tg._tg_last_text = ""
                tg_mode["mode"] = "raise"
                gw_tg._notify_tg_dirty()
                await asyncio.sleep(0.08)
                assert gw_tg._tg_task is not None and not gw_tg._tg_task.done()
                tg_mode["mode"] = "ok"
            finally:
                await gw_tg.stop()
            assert tg_calls[-1][0] == "editMessageText" and "OFFLINE" in tg_calls[-1][1]["text"], tg_calls[-1]

    # Python 3.10 _upgrade_tls fallback must replace existing StreamReader._transport without AssertionError
    sr_310 = asyncio.StreamReader()
    sr_310.set_transport("old_tr")  # type: ignore[arg-type]
    proto_310 = type("_P", (), {"_stream_reader": sr_310, "_transport": "old_tr", "_over_ssl": False})()
    w_310 = type("_W", (), {
        "_transport": "old_tr",
        "_protocol": proto_310,
        "drain": lambda self: asyncio.sleep(0),
    })()
    orig_loop = asyncio.get_running_loop()
    orig_start_tls = orig_loop.start_tls
    orig_loop.start_tls = lambda tr, pr, ctx, **kw: asyncio.sleep(0, result="new_tr")  # type: ignore[method-assign]
    try:
        await _upgrade_tls(w_310, _get_mt_ssl_ctx(), "example.com")  # type: ignore[arg-type]
        assert sr_310._transport == "new_tr" and w_310._transport == "new_tr" and proto_310._over_ssl is True
    finally:
        orig_loop.start_tls = orig_start_tls  # type: ignore[method-assign]


def _run_selftest() -> int:
    asyncio.run(_selftest_async())
    asyncio.run(_selftest_gateway_async())
    print("[OK] All self-tests passed!")
    return 0


async def _serve_forever(gw: GatewayServer) -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            with contextlib.suppress(NotImplementedError, ValueError, RuntimeError):
                loop.add_signal_handler(sig, stop_event.set)
    await gw.start()
    try:
        await stop_event.wait()
    finally:
        await gw.stop()


def _install_pidfd_child_watcher() -> bool:
    """Use PidfdChildWatcher on Linux Python < 3.12, reading already-reaped transport returncode to avoid rc=255 warnings."""
    if sys.platform.startswith("linux") and sys.version_info < (3, 12) and hasattr(os, "pidfd_open"):
        watcher_cls = getattr(asyncio, "PidfdChildWatcher", None)
        if watcher_cls is not None:
            class _SafePidfdChildWatcher(watcher_cls):  # type: ignore[valid-type, misc]
                def _do_wait(self, pid: int) -> None:
                    entry = self._callbacks.pop(pid, None)
                    if entry is None:
                        return
                    pidfd, callback, args = entry
                    self._loop._remove_reader(pidfd)
                    try:
                        _, status = os.waitpid(pid, 0)
                    except ChildProcessError:
                        # BaseSubprocessTransport.close() may reap via _proc.poll() on cancellation before _do_wait runs.
                        returncode = None
                        if args:
                            proc = getattr(args[0], "_proc", None)
                            if proc is not None and getattr(proc, "returncode", None) is not None:
                                returncode = proc.returncode
                        if returncode is None:
                            returncode = 255
                    else:
                        waitstatus_to_exitcode = getattr(os, "waitstatus_to_exitcode", None)
                        returncode = waitstatus_to_exitcode(status) if callable(waitstatus_to_exitcode) else (status >> 8)
                    os.close(pidfd)
                    callback(pid, returncode, *args)

            with contextlib.suppress(Exception):
                asyncio.set_child_watcher(_SafePidfdChildWatcher())
                return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ufasproxy OpenVPN proxy gateway")
    parser.add_argument("--ovpn-dir", nargs="+", default=[], help="One or more dirs containing *.ovpn and auth.txt (or comma-separated)")
    parser.add_argument("--udp-only", action="store_true", help="Use only UDP .ovpn configs when available (skip slow TCP configs)")
    parser.add_argument("--host", default="0.0.0.0", help="API & proxy bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="HTTP API port (default: 8080, must be > 1024)")
    parser.add_argument("--token", default="", help="Bearer auth token (env: UFASPROXY_TOKEN; auto-generated if empty)")
    parser.add_argument("--base-proxy-port", type=int, default=20001, help="First slot proxy port (default: 20001)")
    parser.add_argument(
        "--max-slots",
        type=int,
        default=45,
        help=f"Max concurrent VPN slots 1..{OvpnSlotManager.MAX_SLOTS} (default: 45)",
    )
    parser.add_argument("--public-ip", default="", help="Public IP returned in proxy URLs (auto-detected if omitted)")
    parser.add_argument("--ttl-s", type=float, default=180.0, help="Default lease TTL in seconds (default: 180)")
    parser.add_argument("--tg-token", default="", help="Telegram bot token for live status (env: UFASPROXY_TG_TOKEN)")
    parser.add_argument("--tg-chat-id", default="", help="Telegram chat ID for live status (env: UFASPROXY_TG_CHAT_ID)")
    parser.add_argument("--tg-interval", type=float, default=None, help="Telegram live status refresh interval in seconds (default: 15)")
    parser.add_argument("--tg-state-file", default="", help="State file storing Telegram live status message_id")
    parser.add_argument("--no-tg", action="store_true", help="Disable Telegram live status")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests and exit")
    args = parser.parse_args(argv)

    if args.selftest:
        return _run_selftest()

    if not args.ovpn_dir:
        parser.error("--ovpn-dir is required unless --selftest is specified")

    local_env = _load_local_env(os.path.dirname(os.path.abspath(__file__)))
    tg_token = (args.tg_token.strip() or local_env.get("UFASPROXY_TG_TOKEN", "").strip() or DEFAULT_TG_TOKEN)
    tg_chat_id = (args.tg_chat_id.strip() or local_env.get("UFASPROXY_TG_CHAT_ID", "").strip() or DEFAULT_TG_CHAT_ID)
    if args.no_tg or tg_token.lower() in ("off", "none"):
        tg_token = ""
        tg_chat_id = ""
    tg_state_file = args.tg_state_file.strip() or local_env.get("UFASPROXY_TG_STATE_FILE", "").strip()
    tg_active = bool(tg_token and tg_chat_id) or args.tg_interval is not None
    raw_tg_int = (
        str(args.tg_interval)
        if args.tg_interval is not None
        else (local_env.get("UFASPROXY_TG_INTERVAL", "15") if tg_active else "15")
    )
    try:
        tg_interval_s = float(raw_tg_int)
        validate_gateway_config(args.port, args.base_proxy_port, args.max_slots, args.ttl_s, tg_interval_s=tg_interval_s)
    except ValueError as exc:
        parser.error(str(exc))

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    token = args.token.strip() or local_env.get("UFASPROXY_TOKEN", "").strip()
    auto_token = False
    if not token:
        token = secrets.token_urlsafe(24)
        auto_token = True
    public_ip = args.public_ip.strip() or detect_public_ip()

    try:
        gw = GatewayServer(
            ovpn_dir=args.ovpn_dir,
            host=args.host,
            port=args.port,
            token=token,
            base_proxy_port=args.base_proxy_port,
            max_slots=args.max_slots,
            public_ip=public_ip,
            ttl_s=args.ttl_s,
            shuffle_configs=True,
            udp_only=args.udp_only,
            tg_token=tg_token,
            tg_chat_id=tg_chat_id,
            tg_interval_s=tg_interval_s,
            tg_state_file=tg_state_file,
            slot_sweep_interval_s=60.0,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    end_port = args.base_proxy_port + args.max_slots - 1
    print(f"[ufasproxy] API listening on http://{args.host}:{args.port} (public_ip={public_ip})")
    print(f"[ufasproxy] Proxy ports: {args.base_proxy_port}..{end_port} | configs: {len(gw._configs)} | ttl: {args.ttl_s:.0f}s")
    if gw.tg_enabled:
        print(f"[ufasproxy] Telegram live status enabled (chat_id={gw.tg_chat_id}, interval={gw.tg_interval_s:.0f}s)")
    if auto_token:
        tok_f = os.path.join(gw.slot_manager.state_dir, "api_token")
        gw.slot_manager._ensure_private_state_dir()
        gw.slot_manager._write_private_file(tok_f, token + "\n", 0o600)
        print(f"[ufasproxy] Generated Bearer token saved (0600) -> {tok_f}")
    else:
        print("[ufasproxy] Using configured Bearer token")

    _ensure_cloexec_fds()
    using_uvloop = False
    try:
        import uvloop  # type: ignore[import-not-found]
        uvloop.install()
        using_uvloop = True
        LOG.info("Using uvloop event loop")
    except ImportError:
        pass
    if not using_uvloop:
        _install_pidfd_child_watcher()
    try:
        asyncio.run(_serve_forever(gw))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
