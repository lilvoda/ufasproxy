import base64
import datetime
import ipaddress
import os
import time
import random
import socket
import ssl
import struct
import urllib.parse
import zlib
import threading
import re

import zstandard as zstd
from Crypto.Cipher import AES
from enum import Enum
from typing import Any, Tuple, Optional, Dict, List
from collections import defaultdict

DEVICE_MODELS = [
    'Xiaomi:23049PCD8G', 'Xiaomi:2201123G', 'Xiaomi:22011211C', 'Xiaomi:2211133C',
    'Xiaomi:23078PND5G', 'Xiaomi:22101316G', 'Xiaomi:Redmi Note 12', 'Xiaomi:Redmi Note 12 Pro',
    'Xiaomi:Redmi Note 11', 'Xiaomi:Redmi 12C', 'Xiaomi:Redmi 10', 'Xiaomi:Mi 11',
    'Xiaomi:Mi 11 Ultra', 'Xiaomi:23013RK75G', 'Xiaomi:2304FPN6DG', 'Xiaomi:23054RA19I',
    'Xiaomi:22071219CG', 'Xiaomi:2206123SC', 'Xiaomi:220733SG', 'Xiaomi:22041219NY',
    'Xiaomi:2203121C', 'Xiaomi:2201116SG', 'Xiaomi:220333QNY', 'Xiaomi:22101316C',
    'Xiaomi:2210132C', 'Xiaomi:220733SPG', 'Xiaomi:2211133G', 'Xiaomi:2304FPN6DC',
    'Xiaomi:23090RA98C', 'Xiaomi:23106RN0DA', 'Xiaomi:2312DRA50C', 'Xiaomi:2201123C',
    'Xiaomi:2211101C', 'Xiaomi:2304FPN6DI', 'Xiaomi:2207117BPG', 'Xiaomi:2112123AC',
    'Xiaomi:22120RN86G', 'Xiaomi:2206122SC', 'Xiaomi:22041216I', 'Xiaomi:2207117BPI',
    'Xiaomi:Redmi Note 13', 'Xiaomi:Redmi Note 13 Pro', 'Xiaomi:Redmi 13C', 'Xiaomi:Redmi A3',
    'Xiaomi:POCO X6', 'Xiaomi:POCO M6', 'Xiaomi:POCO C65', 'Xiaomi:POCO F6',
    'Xiaomi:Mi 14', 'Xiaomi:Mi 14 Ultra',
]

AES_KEY = bytes.fromhex('f5a193d50ade553e9835595f5cd75ddd')
AES_IV = b'\x00' * 16


class SdpDataType(Enum):
    INTEGER_POSITIVE = 0
    INTEGER_NEGATIVE = 1
    FLOAT = 2
    DOUBLE = 3
    STRING = 4
    LIST = 5
    DICT = 6
    STRUCT_BEGIN = 7
    STRUCT_END = 8


class SdpException(Exception):
    pass


class SdpStruct(dict):
    def __init__(self, data=None, _pack: bool = True):
        super().__init__()
        self.data = b''
        self.offset = 0

        if isinstance(data, bytes):
            self.data = data
            self.offset = 0
            self._unpack_from_binary()
        elif data is not None:
            super().update(data)
            if _pack:
                self._pack_to_binary()

    def _pack_to_binary(self):
        self.data = bytes([SdpDataType.STRUCT_BEGIN.value << 4])
        for tag, value in sorted(self.items(), key=lambda kv: (kv[0] if isinstance(kv[0], int) else 0, str(kv[0]))):
            self._pack(tag, value)
        self.data += bytes([SdpDataType.STRUCT_END.value << 4])

    def _write_number(self, value: int) -> bytes:
        result = bytearray()
        while value >= 0x80:
            result.append((value & 0x7F) | 0x80)
            value >>= 7
        result.append(value & 0x7F)
        return bytes(result)

    def _pack_header(self, tag: int, data_type: SdpDataType) -> None:
        if tag < 15:
            self.data += bytes([(data_type.value << 4) | tag])
        else:
            self.data += bytes([(data_type.value << 4) | 15])
            self.data += self._write_number(tag)

    def _pack(self, tag: int, value: Any) -> None:
        if isinstance(value, bool):
            self._pack_header(tag, SdpDataType.INTEGER_POSITIVE)
            self.data += self._write_number(1 if value else 0)
        elif isinstance(value, int):
            if value < 0:
                self._pack_header(tag, SdpDataType.INTEGER_NEGATIVE)
                self.data += self._write_number(-value)
            else:
                self._pack_header(tag, SdpDataType.INTEGER_POSITIVE)
                self.data += self._write_number(value)
        elif isinstance(value, float):
            self._pack_header(tag, SdpDataType.DOUBLE)
            packed = struct.pack("<d", value)
            self.data += self._write_number(len(packed))
            self.data += packed
        elif isinstance(value, (str, bytes)):
            self._pack_header(tag, SdpDataType.STRING)
            encoded = value.encode('utf-8') if isinstance(value, str) else value
            self.data += self._write_number(len(encoded))
            self.data += encoded
        elif isinstance(value, list):
            self._pack_header(tag, SdpDataType.LIST)
            self.data += self._write_number(len(value))
            for item in value:
                self._pack(0, item)
        elif isinstance(value, dict):
            if isinstance(value, SdpStruct):
                self._pack_header(tag, SdpDataType.STRUCT_BEGIN)
                for k, v in sorted(value.items(), key=lambda kv: (kv[0] if isinstance(kv[0], int) else 0, str(kv[0]))):
                    self._pack(k, v)
                self.data += bytes([SdpDataType.STRUCT_END.value << 4])
            else:
                self._pack_header(tag, SdpDataType.DICT)
                self.data += self._write_number(len(value))
                for k, v in sorted(value.items(), key=lambda kv: str(kv[0])):
                    self._pack(0, k)
                    self._pack(0, v)
        else:
            raise SdpException(f"Unsupported type: {type(value)}")

    def _unpack_from_binary(self):
        if not self.data:
            return
        if self.data[0] >> 4 == SdpDataType.STRUCT_BEGIN.value:
            self.offset = 1
            if (self.data[0] & 0xF) == 15:
                self._read_number()
            while self.offset < len(self.data):
                tag, value = self._unpack()
                if isinstance(value, SdpDataType) and value == SdpDataType.STRUCT_END:
                    break
                self[tag] = value

    def _read_number(self) -> int:
        if self.offset >= len(self.data):
            raise SdpException("Unexpected EOF in varint")
        n = 1
        val = self.data[self.offset] & 0x7F
        while self.data[self.offset + n - 1] >= 0x80:
            if n > 10 or self.offset + n >= len(self.data):
                raise SdpException("Truncated or overflowed varint")
            val |= (self.data[self.offset + n] & 0x7F) << (7 * n)
            n += 1
        self.offset += n
        return val

    def _unpack(self) -> Tuple[int, Any]:
        if self.offset >= len(self.data):
            return 0, None

        header = self.data[self.offset]
        tag = header & 0xF
        try:
            data_type = SdpDataType(header >> 4)
        except ValueError:
            raise SdpException(f"Unknown data type: {header >> 4}")
        self.offset += 1

        if tag == 15:
            tag = self._read_number()

        if data_type == SdpDataType.INTEGER_POSITIVE:
            return tag, self._read_number()
        elif data_type == SdpDataType.INTEGER_NEGATIVE:
            return tag, -self._read_number()
        elif data_type == SdpDataType.FLOAT:
            length = self._read_number()
            if length != 4 or self.offset + length > len(self.data):
                raise SdpException("Invalid float length")
            value = struct.unpack("<f", self.data[self.offset:self.offset + length])[0]
            self.offset += length
            return tag, value
        elif data_type == SdpDataType.DOUBLE:
            length = self._read_number()
            if length != 8 or self.offset + length > len(self.data):
                raise SdpException("Invalid double length")
            value = struct.unpack("<d", self.data[self.offset:self.offset + length])[0]
            self.offset += length
            return tag, value
        elif data_type == SdpDataType.STRING:
            length = self._read_number()
            if self.offset + length > len(self.data):
                raise SdpException("Truncated string")
            raw = self.data[self.offset:self.offset + length]
            self.offset += length
            try:
                return tag, raw.decode('utf-8')
            except UnicodeDecodeError:
                return tag, raw
        elif data_type == SdpDataType.LIST:
            length = self._read_number()
            if length > len(self.data) - self.offset:
                raise SdpException("Truncated list")
            value = []
            for _ in range(length):
                if self.offset >= len(self.data):
                    break
                _, item = self._unpack()
                value.append(item)
            return tag, value
        elif data_type == SdpDataType.DICT:
            length = self._read_number()
            if length > len(self.data) - self.offset:
                raise SdpException("Truncated dict")
            value = {}
            for _ in range(length):
                if self.offset >= len(self.data):
                    break
                _, k = self._unpack()
                if self.offset >= len(self.data):
                    break
                _, v = self._unpack()
                if isinstance(k, (int, str, bytes, float, tuple)):
                    value[k] = v
            return tag, value
        elif data_type == SdpDataType.STRUCT_BEGIN:
            struct_data = {}
            while self.offset < len(self.data):
                sub_tag, sub_value = self._unpack()
                if isinstance(sub_value, SdpDataType) and sub_value == SdpDataType.STRUCT_END:
                    break
                struct_data[sub_tag] = sub_value
            return tag, SdpStruct(struct_data, _pack=False)
        elif data_type == SdpDataType.STRUCT_END:
            return tag, SdpDataType.STRUCT_END
        else:
            raise SdpException(f"Unknown data type: {data_type}")

    def __repr__(self):
        return f"SdpStruct({dict(self)})"

    def copy(self):
        return SdpStruct(super().copy())

    def update(self, other):
        super().update(other)
        self._pack_to_binary()


_RANK_DEFINITIONS = [
    (0, 3, "Warrior III"), (4, 7, "Warrior II"), (8, 11, "Warrior I"),
    (12, 16, "Elite III"), (17, 21, "Elite II"), (22, 26, "Elite I"),
    (27, 31, "Master IV"), (32, 36, "Master III"), (37, 41, "Master II"), (42, 46, "Master I"),
    (47, 52, "Grandmaster V"), (53, 58, "Grandmaster IV"), (59, 64, "Grandmaster III"),
    (65, 70, "Grandmaster II"), (71, 76, "Grandmaster I"),
    (77, 82, "Epic V"), (83, 88, "Epic IV"), (89, 94, "Epic III"),
    (95, 100, "Epic II"), (101, 106, "Epic I"),
    (107, 112, "Legend V"), (113, 118, "Legend IV"), (119, 124, "Legend III"),
    (125, 130, "Legend II"), (131, 136, "Legend I"),
]


def map_rank(p: int) -> str:
    for lo, hi, name in _RANK_DEFINITIONS:
        if lo <= p <= hi:
            return name
    if 137 <= p <= 160:
        return f"Mythic {p - 136}"
    if 161 <= p <= 185:
        return f"Mythical Honor {p - 136}"
    if 186 <= p <= 235:
        return f"Mythical Glory {p - 136}"
    if 236 <= p <= 9999:
        return f"Mythical Immortal {p - 136}"
    return "Unknown"


_SEASON_LOCK = threading.Lock()
_CURRENT_SEASON = int(os.environ.get("MLBB_CURRENT_SEASON", "43") or 43)
# shortcut: default S43 reset ts (16 Dec 2026 15:00 WIB); override MLBB_SEASON_RESET_TS on future seasons for non-Epic accounts lacking ri[132]
_SEASON_RESET_TS = int(os.environ.get("MLBB_SEASON_RESET_TS", "1797408000") or 1797408000)

_SEASON_RESET_TABLE = (
    (0, 3, 0),        # Warrior III -> Warrior III
    (4, 7, 4),        # Warrior II -> Warrior II
    (8, 11, 8),       # Warrior I -> Warrior I
    (12, 16, 12),     # Elite III -> Elite III
    (17, 21, 17),     # Elite II -> Elite II
    (22, 26, 22),     # Elite I -> Elite I
    (27, 41, 27),     # Master IV-II -> Master IV (never drops to Elite I)
    (42, 46, 32),     # Master I -> Master III
    (47, 52, 37),     # Grandmaster V -> Master II
    (53, 58, 42),     # Grandmaster IV -> Master I
    (59, 64, 47),     # Grandmaster III -> Grandmaster V
    (65, 70, 53),     # Grandmaster II -> Grandmaster IV
    (71, 76, 59),     # Grandmaster I -> Grandmaster III
    (77, 82, 65),     # Epic V -> Grandmaster II
    (83, 88, 71),     # Epic IV -> Grandmaster I
    (89, 100, 77),    # Epic III-II -> Epic V
    (101, 112, 83),   # Epic I-Legend V -> Epic IV
    (113, 136, 89),   # Legend IV-I -> Epic III
    (137, 160, 95),   # Mythic 1-24 -> Epic II
    (161, 235, 101),  # Mythical Honor 25-49 & Glory 50-99 -> Epic I
    (236, 9999, 107), # Mythical Immortal 100+ -> Legend V
)


def _int_or_0(val: Any) -> int:
    if val is None or isinstance(val, (bool, dict, list, tuple, set)):
        return 0
    try:
        return int(float(val)) if isinstance(val, str) and "." in val else int(val)
    except Exception:
        return 0


def _observe_season(val: Any) -> int:
    global _CURRENT_SEASON
    s = _int_or_0(val)
    if 43 <= s <= 200:
        with _SEASON_LOCK:
            if s > _CURRENT_SEASON:
                _CURRENT_SEASON = s
            return _CURRENT_SEASON
    return _CURRENT_SEASON


def _apply_season_reset_rank(p: int) -> int:
    for lo, hi, target in _SEASON_RESET_TABLE:
        if lo <= p <= hi:
            return target
    return p


def adjust_rank_for_season(
    rank_val: int,
    *,
    acct_season: Optional[int] = None,
    server_season: Optional[int] = None,
    last_on_ts: int = 0,
) -> int:
    _observe_season(acct_season)
    _observe_season(server_season)
    cur_s = max(_CURRENT_SEASON, _int_or_0(server_season))
    a_s = _int_or_0(acct_season)
    if a_s > 0:
        return rank_val if a_s >= cur_s else _apply_season_reset_rank(rank_val)
    lo_ts = _int_or_0(last_on_ts)
    if 0 < lo_ts < _SEASON_RESET_TS:
        return _apply_season_reset_rank(rank_val)
    return rank_val


def extract_player_data(result, role_info=None, creation_ts=0) -> Optional[Dict]:
    """Lean extractor: Game ID (player_id, server), skin count, and rank (plus level/nickname)."""
    if not isinstance(result, dict) or not result.get(0) or len(result[0]) == 0:
        return None
    try:
        player = result[0][0]
        ri = role_info if isinstance(role_info, dict) else {}
        lvl = player.get(3, ri.get(3, 0))
        tag_8 = player.get(8) if player.get(8) is not None else ri.get(6)
        tag_95 = player.get(95) if player.get(95) is not None else ri.get(15)
        if tag_8 is None and isinstance(lvl, int) and lvl >= 1:
            tag_8 = 0
        if tag_95 is None and tag_8 is not None:
            tag_95 = tag_8
        if isinstance(tag_8, int):
            acct_s = ri.get(132) if ri.get(132) is not None else (ri.get(107) if ri.get(107) is not None else player.get(156))
            srv_s = player.get(122)
            lo_ts = player.get(5) or 0
            tag_8 = adjust_rank_for_season(tag_8, acct_season=acct_s, server_season=srv_s, last_on_ts=lo_ts)
        skin = player.get(83)
        if skin is None:
            skin = ri.get(10, 0)
        return {
            'status': 'success',
            'data': {
                'basic_info': {
                    'nickname': player.get(2, 'Unknown'),
                    'player_id': player.get(0, 'Unknown'),
                    'server': player.get(1, 'Unknown'),
                    'level': lvl,
                    'skin_count': skin,
                },
                'game_info': {
                    'current_rank': map_rank(tag_8) if isinstance(tag_8, int) else 'Unknown',
                    'high_rank': map_rank(tag_95) if isinstance(tag_95, int) else 'Unknown',
                },
            },
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# DeviceManager
# FIX: _load() now deduplicates entries and validates minimum length (88 chars).
# Original only checked startswith('and_'); duplicates would waste rotation
# slots and a malformed short entry could produce empty imei_md5/android_id.
# ---------------------------------------------------------------------------

#: Minimum valid device-string length (supports both 88-char and short `and_...` devices in devices.txt).
_DEVICE_MIN_LEN = 5
_SESSION_RESOLVER_DEVICE = "and_8f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0123456789abcdef01234567-0123-4567-89ab-cdef0123"


class DeviceManager:
    def __init__(self, devices_file: str = "devices.txt"):
        self.devices = self._load(devices_file)
        self.lock = threading.Lock()
        self.failed_devices: set = set()
        self.device_usage: Dict[str, int] = defaultdict(int)

    @staticmethod
    def _load(filename: str) -> List[str]:
        """Load device strings from *filename*.

        Changes from original:
        - Deduplicates entries (set-based seen tracker).
        - Skips entries shorter than _DEVICE_MIN_LEN (avoids feeding truncated
          strings to GameConnection which would produce empty imei_md5 /
          android_id fields).
        - Catches UnicodeDecodeError separately so a corrupt file produces a
          clear warning rather than silently falling back.
        """
        devices: List[str] = []
        seen: set = set()
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if (
                        line.startswith(('and_', 'ios_'))
                        and len(line) >= _DEVICE_MIN_LEN
                        and line not in seen
                    ):
                        seen.add(line)
                        devices.append(line)
        except FileNotFoundError:
            pass
        except UnicodeDecodeError as exc:
            import sys
            print(
                f"[DeviceManager] WARNING: could not decode {filename!r}: {exc}",
                file=sys.stderr,
            )
        if not devices:
            devices = [
                "and_8f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0123456789abcdef01234567-0123-4567-89ab-cdef0123",
            ]
        return devices

    def get_next_device(self, exclude_device: Optional[str] = None) -> Optional[str]:
        with self.lock:
            if not self.devices:
                return None
            avail = [d for d in self.devices if d != exclude_device and d not in self.failed_devices]
            if not avail and self.failed_devices:
                self.failed_devices.clear()
                avail = [d for d in self.devices if d != exclude_device]
            if not avail:
                avail = list(self.devices)
            device = random.choice(avail)
            self.device_usage[device] += 1
            return device

    def mark_device_failure(self, device_id: str):
        with self.lock:
            self.failed_devices.add(device_id)

    def reset_device_failure(self, device_id: str):
        with self.lock:
            self.failed_devices.discard(device_id)


_THREAD_PROXY = threading.local()
_THREAD_RESOLVER = threading.local()
_RESOLVER_POOL_TTL_S = 90.0
_RESOLVER_POOL_MAX_USES = 40


def _get_resolver_pool() -> dict:
    pool = getattr(_THREAD_RESOLVER, "pool", None)
    if pool is None:
        pool = {}
        _THREAD_RESOLVER.pool = pool
    return pool


def _pop_pooled_resolver(proxy_url: str, dm_id: int, conn_cls: Any) -> Optional[tuple[Any, str, float, int]]:
    if conn_cls is not GameConnection:
        return None
    pool = _get_resolver_pool()
    now = time.monotonic()
    for k in list(pool.keys()):
        if k[0] != proxy_url or k[1] != dm_id or k[2] is not conn_cls:
            ent = pool.pop(k, None)
            if ent is not None:
                try:
                    ent["conn"].cleanup()
                except Exception:
                    pass
    key = (proxy_url, dm_id, conn_cls)
    ent = pool.pop(key, None)
    if ent is None:
        return None
    rc = ent["conn"]
    created_at = float(ent["created_at"])
    uses = int(ent["uses"])
    sock = getattr(rc, "socket", None)
    if sock is None or (now - created_at) >= _RESOLVER_POOL_TTL_S or uses >= _RESOLVER_POOL_MAX_USES:
        try:
            rc.cleanup()
        except Exception:
            pass
        return None
    # Non-blocking liveness & unsolicited push drain before reuse.
    try:
        prev_to = sock.gettimeout()
        sock.settimeout(0.0)
        try:
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        rc.cleanup()
                        return None
                    rc.queue_data += chunk
                except BlockingIOError:
                    break
        finally:
            if rc.socket is not None:
                rc.socket.settimeout(prev_to)
    except Exception:
        try:
            rc.cleanup()
        except Exception:
            pass
        return None
    rc._last_ban = {}
    return rc, str(ent["device"]), created_at, uses


def _put_pooled_resolver(
    proxy_url: str, dm_id: int, conn_cls: Any, rc: Any, device_id: str, created_at: float, uses: int
) -> None:
    if conn_cls is not GameConnection or getattr(rc, "socket", None) is None:
        try:
            rc.cleanup()
        except Exception:
            pass
        return
    pool = _get_resolver_pool()
    key = (proxy_url, dm_id, conn_cls)
    old = pool.pop(key, None)
    if old is not None and old.get("conn") is not rc:
        try:
            old["conn"].cleanup()
        except Exception:
            pass
    rc._deadline = None
    rc._last_ban = {}
    pool[key] = {"conn": rc, "device": device_id, "created_at": created_at, "uses": uses}


def set_lookup_proxy(proxy_url: str) -> str:
    """Set thread-local HTTP CONNECT proxy URL for BaseConnection and return previous URL."""
    prev = str(getattr(_THREAD_PROXY, "proxy_url", "") or "")
    new_url = (proxy_url or "").strip()
    _THREAD_PROXY.proxy_url = new_url
    if new_url != prev:
        pool = getattr(_THREAD_RESOLVER, "pool", None)
        if isinstance(pool, dict):
            for k in list(pool.keys()):
                if k[0] != new_url:
                    ent = pool.pop(k, None)
                    if ent is not None:
                        try:
                            ent["conn"].cleanup()
                        except Exception:
                            pass
    return prev


def _recv_exact_sock(sock: socket.socket, n: int) -> bytes:
    """Receive exactly n bytes from a blocking TCP socket or raise ConnectionError."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Proxy closed during SOCKS5 handshake")
        buf.extend(chunk)
    return bytes(buf)


def _open_http_connect_socket(proxy_url: str, target_host: str, target_port: int, timeout_s: float) -> socket.socket:
    """Connect TCP socket to target_host:target_port through an HTTP CONNECT or SOCKS5 proxy."""
    pr = urllib.parse.urlsplit(proxy_url)
    scheme = (pr.scheme or "").lower()
    port = pr.port or (1080 if scheme in ("socks5", "socks5h") else (443 if scheme == "https" else None))
    if not pr.hostname or not port:
        raise ValueError(f"Invalid proxy URL: {proxy_url!r}")
    sock = socket.create_connection((pr.hostname, int(port)), timeout=timeout_s)
    try:
        sock.settimeout(timeout_s)
        if scheme in ("socks5", "socks5h"):
            usr = urllib.parse.unquote(pr.username or "")
            pwd = urllib.parse.unquote(pr.password or "")
            has_creds = bool(usr or pwd)
            sock.sendall(b"\x05\x01\x02" if has_creds else b"\x05\x01\x00")
            sel = _recv_exact_sock(sock, 2)
            if sel[0] != 5:
                raise ConnectionError(f"Invalid SOCKS5 version: {sel[0]}")
            method = sel[1]
            if method == 0x02:
                if not has_creds and pr.username is None:
                    raise ConnectionError("SOCKS5 proxy requires authentication")
                ub = usr.encode("utf-8")
                pb = pwd.encode("utf-8")
                if len(ub) > 255 or len(pb) > 255:
                    raise ValueError("SOCKS5 credentials exceed 255 bytes")
                sock.sendall(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
                aresp = _recv_exact_sock(sock, 2)
                if aresp[0] != 1 or aresp[1] != 0:
                    raise ConnectionError("SOCKS5 authentication failed")
            elif method == 0xFF:
                raise ConnectionError("SOCKS5 proxy rejected authentication methods")
            elif method != 0x00:
                raise ConnectionError(f"Unsupported SOCKS5 auth method: {method}")

            clean_host = (target_host or "").strip().strip("[]")
            try:
                ip_obj = ipaddress.ip_address(clean_host)
                addr_part = (b"\x01" if ip_obj.version == 4 else b"\x04") + ip_obj.packed
            except ValueError:
                hb = clean_host.encode("idna")
                if not hb or len(hb) > 255:
                    raise ValueError("Invalid target hostname for SOCKS5")
                addr_part = b"\x03" + bytes([len(hb)]) + hb
            sock.sendall(b"\x05\x01\x00" + addr_part + struct.pack("!H", int(target_port)))

            rep = _recv_exact_sock(sock, 4)
            if rep[0] != 5:
                raise ConnectionError(f"Invalid SOCKS5 reply version: {rep[0]}")
            atyp = rep[3]
            if atyp == 1:
                _recv_exact_sock(sock, 6)
            elif atyp == 3:
                ln = _recv_exact_sock(sock, 1)[0]
                _recv_exact_sock(sock, ln + 2)
            elif atyp == 4:
                _recv_exact_sock(sock, 18)
            else:
                raise ConnectionError(f"Invalid SOCKS5 ATYP: {atyp}")
            if rep[1] != 0:
                raise ConnectionError(f"SOCKS5 CONNECT rejected with code {rep[1]}")
            return sock

        if scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=pr.hostname)
            sock.settimeout(timeout_s)
        hdrs = [
            f"CONNECT {target_host}:{int(target_port)} HTTP/1.1",
            f"Host: {target_host}:{int(target_port)}",
        ]
        if pr.username is not None:
            raw_creds = f"{urllib.parse.unquote(pr.username)}:{urllib.parse.unquote(pr.password or '')}".encode("utf-8")
            hdrs.append("Proxy-Authorization: Basic " + base64.b64encode(raw_creds).decode("ascii"))
        sock.sendall(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > 8192:
                raise ConnectionError("HTTP CONNECT response header too large")
            chunk = sock.recv(1024)
            if not chunk:
                raise ConnectionError("Proxy closed during HTTP CONNECT")
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        if " 200 " not in status_line:
            raise ConnectionError(f"Proxy CONNECT rejected: {status_line[:80]}")
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


class BaseConnection:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.sequence = 1
        self.socket: Optional[socket.socket] = None
        self.queue_data = b''
        self._deadline: Optional[float] = None
        self._recv_max_to: float = 3.0
        self._last_ban: Dict = {}

    def _rem_to(self, default_t: float, cap_deadline: Optional[float] = None) -> float:
        dl = cap_deadline if cap_deadline is not None else getattr(self, "_deadline", None)
        if dl is None:
            return default_t
        return max(0.15, min(default_t, dl - time.monotonic()))

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.cleanup()

    def connect(self):
        proxy_url = (getattr(_THREAD_PROXY, "proxy_url", "") or os.environ.get("INFO_PROXY_URL", "")).strip()
        if proxy_url:
            self.socket = _open_http_connect_socket(proxy_url, self.host, self.port, self._rem_to(3.0))
            return
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.settimeout(self._rem_to(3.0))
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.connect((self.host, self.port))

    def cleanup(self):
        sock = self.socket
        self.socket = None
        self.sequence = 1
        self.queue_data = b''
        if sock:
            try:
                sock.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)
                )
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

    def send_data(self, cmd_id: int, sdp: SdpStruct):
        packet = SdpStruct({0: cmd_id, 1: self.sequence, 5: sdp.data}).data
        buf = zstd.compress(packet)
        flags = (len(buf) + 4) | (16 << 24)
        self.socket.sendall(flags.to_bytes(4, 'big') + buf)
        self.sequence += 1

    def recv_data(self) -> Tuple[Optional[int], Optional[SdpStruct]]:
        try:
            sock = self.socket
            dl = getattr(self, "_deadline", None)
            if sock is not None and dl is not None:
                rem = dl - time.monotonic()
                if rem <= 0:
                    return -1, None
                sock.settimeout(max(0.15, min(getattr(self, "_recv_max_to", 3.0), rem)))
            while len(self.queue_data) < 4:
                if dl is not None:
                    rem = dl - time.monotonic()
                    if rem <= 0:
                        return -1, None
                    if sock is not None:
                        sock.settimeout(max(0.1, min(getattr(self, "_recv_max_to", 3.0), rem)))
                try:
                    data = self.socket.recv(4096)
                    if not data:
                        return None, None
                    self.queue_data += data
                except socket.timeout:
                    return -1, None

            flags = int.from_bytes(self.queue_data[:4], 'big')
            size = flags & 0xFFFFFF
            compression_type = flags >> 24
            if size < 4 or size > 16 * 1024 * 1024:
                self.queue_data = b''
                return None, None

            wait_count = 0
            while len(self.queue_data) < size:
                if dl is not None:
                    rem = dl - time.monotonic()
                    if rem <= 0:
                        self.queue_data = b''
                        return -1, None
                    if sock is not None:
                        sock.settimeout(max(0.1, min(getattr(self, "_recv_max_to", 3.0), rem)))
                try:
                    data = self.socket.recv(4096)
                    if not data:
                        self.queue_data = b''
                        return None, None
                    self.queue_data += data
                    wait_count = 0
                except socket.timeout:
                    wait_count += 1
                    if wait_count >= 2:
                        self.cleanup()
                        return -1, None

            data = self.queue_data[4:size]
            self.queue_data = self.queue_data[size:]

            if compression_type == 1:
                data = zlib.decompress(data)
            elif compression_type == 16:
                data = zstd.decompress(data)
            elif compression_type in (2, 3, 18):
                blk = len(data) - (len(data) % 16)
                if blk <= 0:
                    return None, None
                cipher = AES.new(AES_KEY, AES.MODE_CBC, iv=AES_IV)
                raw_dec = cipher.decrypt(data[:blk])
                if compression_type == 2:
                    data = raw_dec.rstrip(b'\x00')
                elif compression_type == 3:
                    try:
                        data = zlib.decompress(raw_dec)
                    except zlib.error:
                        data = zlib.decompress(raw_dec.rstrip(b'\x00'))
                else:
                    try:
                        data = zstd.decompress(raw_dec.rstrip(b'\x00'))
                    except Exception:
                        data = zstd.ZstdDecompressor().decompressobj().decompress(raw_dec)

            result = SdpStruct(data)
            cmd = result.get(0)
            if cmd is None:
                return None, None

            res = result.get(6) or result.get(5)
            if isinstance(res, str):
                res = res.encode('utf-8', errors='surrogateescape')
            if not res or not isinstance(res, bytes):
                return cmd, None

            return cmd, SdpStruct(res)

        except socket.timeout:
            return -1, None
        except Exception:
            return None, None


def _is_advance_zone(zid: Any) -> bool:
    """Return True if zone_id belongs to MLBB Advance/Test Server (57xxx-59xxx)."""
    try:
        z = int(zid)
        return 57000 <= z < 60000
    except Exception:
        return False


class GameConnection(BaseConnection):

    LOGIN_HOST = 'login.ml.youngjoygame.com'
    LOGIN_PORT = 30021

    def __init__(self, device_id: str, device_model: Optional[str] = None,
                 device_manager: Optional[DeviceManager] = None):
        super().__init__(self.LOGIN_HOST, self.LOGIN_PORT)
        self.device_id = device_id
        self.device_model = device_model or random.choice(DEVICE_MODELS)
        self.device_manager = device_manager

        parts = self.device_id.split('_')
        device_info = '_'.join(parts[1:]) if len(parts) >= 2 else device_id
        self.imei_md5 = device_info[:32] if len(device_info) >= 32 else device_info
        self.android_id = device_info[32:48] if len(device_info) >= 48 else ""
        self.advertising_id = device_info[48:] if len(device_info) > 48 else ""

        self.channel = 'and_usa'
        self.client_version = '2.2.38.1258.1'
        self.game_version = self.client_version
        self.account_id = 0
        self.session_key = ''
        self.zone_id = 0
        self.game_server_host = ''
        self.game_server_port = 0
        self.creation_ts = 0

    def login_to_login_server(self) -> bool:
        try:
            dl = getattr(self, "_deadline", None)
            if dl is not None and time.monotonic() >= dl:
                return False
            if self.host != self.LOGIN_HOST or self.port != self.LOGIN_PORT:
                self.cleanup()
                self.host = self.LOGIN_HOST
                self.port = self.LOGIN_PORT
                self.connect()

            login_data = SdpStruct({
                0: self.device_id,
                1: (f'gps_adid={self.advertising_id}'
                    f'&android_id={self.android_id}'
                    f'&device_unique_id={self.imei_md5}'),
                2: self.client_version,
                3: self.channel,
                4: 'en',
            })
            self.send_data(1, login_data)

            cmd, res = self.recv_data()
            if res:
                b, bi = inspect_ban(res)
                if b:
                    self._last_ban = dict(bi)
            if cmd == 2 and res:
                self.account_id = res.get(0)
                self.session_key = res[1]
                self.zone_id = res[2][0]
                self.creation_ts = res.get(19, 0)
                return True
        except Exception:
            pass
        return False

    def get_game_server(self) -> bool:
        try:
            dl = getattr(self, "_deadline", None)
            if dl is not None and time.monotonic() >= dl:
                return False
            req = SdpStruct({
                0: self.account_id, 1: self.session_key, 2: self.client_version,
                5: self.zone_id, 6: self.channel,
            })
            self.send_data(5, req)
            cmd, res = self.recv_data()
            if res:
                b, bi = inspect_ban(res)
                if b:
                    self._last_ban = dict(bi)
            if cmd == 6 and res:
                host_port = res[1]
                self.game_server_host, port_str = host_port.split(':')
                self.game_server_port = int(port_str)
                self.game_version = str(res.get(2) or self.client_version)
                return True
        except Exception:
            pass
        return False

    def connect_to_game_server(self, max_retries: int = 5, deadline: Optional[float] = None) -> bool:
        prev_dl = getattr(self, "_deadline", None)
        eff_dl = deadline if prev_dl is None else (prev_dl if deadline is None else min(prev_dl, deadline))
        if eff_dl is not None:
            self._deadline = eff_dl
        try:
            for attempt in range(max_retries):
                if eff_dl is not None and time.monotonic() >= eff_dl:
                    break
                try:
                    self.cleanup()
                    self.host = self.game_server_host
                    self.port = self.game_server_port
                    self.connect()

                    auth = SdpStruct({
                        0: self.account_id, 1: self.session_key, 2: self.zone_id,
                        4: self.game_version, 13: self.channel, 15: self.device_id,
                    })
                    self.send_data(10001, auth)
                    self.send_data(10101, SdpStruct({0: 0, 2: 2}))

                    timeout_count = 0
                    while timeout_count < 2:
                        if eff_dl is not None and time.monotonic() >= eff_dl:
                            break
                        cmd, ac_res = self.recv_data()
                        if ac_res:
                            b, bi = inspect_ban(ac_res)
                            if b:
                                self._last_ban = dict(bi)
                        if cmd in (20001, 20002) or getattr(self, "_last_ban", None):
                            return False
                        if cmd is None:
                            break
                        if cmd == 10002:
                            return True
                        if cmd == -1:
                            timeout_count += 1
                            break

                    if attempt < max_retries - 1 and (eff_dl is None or time.monotonic() < eff_dl):
                        time.sleep(1)
                except Exception:
                    if attempt < max_retries - 1 and (eff_dl is None or time.monotonic() < eff_dl):
                        time.sleep(1)
            return False
        finally:
            self._deadline = prev_dl

    def get_account_info(self, guid: int, session: str,
                         account_type: str = "and", deadline: Optional[float] = None) -> Optional[SdpStruct]:
        prev_dl = getattr(self, "_deadline", None)
        if deadline is not None:
            self._deadline = min(prev_dl, deadline) if prev_dl is not None else deadline
        try:
            payloads = [
                SdpStruct({
                    0: f"mt-{account_type}_{guid}",
                    1: f"token={session}&name=&id={guid}&nid=",
                    2: 0,
                }),
                SdpStruct({
                    0: f"mt-{account_type}_{guid}",
                    1: f"token={session}",
                    2: 0,
                }),
                SdpStruct({
                    0: str(guid),
                    1: session,
                    2: 0,
                })
            ]

            for req in payloads:
                if deadline is not None and time.monotonic() >= deadline:
                    break
                self.send_data(10207, req)

                timeout_count = 0
                while timeout_count < 2:
                    if deadline is not None and time.monotonic() >= deadline:
                        break
                    cmd, res = self.recv_data()
                    if cmd is None or cmd == 20001:
                        break
                    if cmd == -1:
                        timeout_count += 1
                        continue
                    if cmd == 10208:
                        if res and res.get(2):
                            return res
                        break
        except Exception:
            pass
        finally:
            self._deadline = prev_dl
        return None

    def get_highest_level_role(self, account_result) -> Tuple[Optional[int], Optional[int]]:
        if not account_result:
            return None, None
        role_list = account_result.get(2)
        if not role_list:
            return None, None

        best_ori_role = None
        best_ori_lvl = -1
        best_adv_role = None
        best_adv_lvl = -1

        for role in role_list:
            if isinstance(role, dict):
                zone = role.get(0, 0)
                rid = role.get(1, 0)
                lvl = role.get(3, 0)
            else:
                zone = role[0] if len(role) > 0 else 0
                rid = role[1] if len(role) > 1 else 0
                lvl = role[3] if len(role) > 3 else 0

            try:
                lvl_i = int(lvl or 0)
            except Exception:
                lvl_i = 0
            if _is_advance_zone(zone):
                if lvl_i > best_adv_lvl:
                    best_adv_lvl = lvl_i
                    best_adv_role = (rid, zone)
            else:
                if lvl_i > best_ori_lvl:
                    best_ori_lvl = lvl_i
                    best_ori_role = (rid, zone)

        return best_ori_role or best_adv_role or (None, None)

    def _recv_role_packet(
        self,
        expected_cmd: int,
        deadline: Optional[float] = None,
        expected_role_id: int = 0,
    ) -> Optional[SdpStruct]:
        prev_dl = getattr(self, "_deadline", None)
        eff_dl = deadline if prev_dl is None else (prev_dl if deadline is None else min(prev_dl, deadline))
        if eff_dl is not None:
            self._deadline = eff_dl
        max_timeouts = 1 if eff_dl is not None else 2
        try:
            timeout_count = 0
            while timeout_count < max_timeouts:
                if eff_dl is not None and time.monotonic() >= eff_dl:
                    break
                cmd, res = self.recv_data()
                if res:
                    b, bi = inspect_ban(res)
                    if b:
                        self._last_ban = dict(bi)
                if cmd is None or cmd == 20002:
                    break
                if cmd == -1:
                    timeout_count += 1
                    continue
                if cmd == expected_cmd:
                    if expected_role_id > 0 and isinstance(res, dict):
                        if expected_cmd == 10144:
                            got_rid = res.get(0)
                            if got_rid is not None and _int_or_0(got_rid) != expected_role_id:
                                continue
                        elif expected_cmd == 11154:
                            plist = res.get(0)
                            if isinstance(plist, list) and plist and not any(
                                isinstance(p, dict) and _int_or_0(p.get(0)) == expected_role_id
                                for p in plist
                            ):
                                continue
                    return res
        except Exception:
            pass
        finally:
            self._deadline = prev_dl
        return None

    def get_role_detail(self, role_id: int, deadline: Optional[float] = None) -> Optional[SdpStruct]:
        try:
            self.send_data(11153, SdpStruct({1: role_id}))
            return self._recv_role_packet(11154, deadline=deadline, expected_role_id=role_id)
        except Exception:
            return None

    def get_role_info(self, role_id: int, zone_id: int, deadline: Optional[float] = None) -> Optional[SdpStruct]:
        try:
            self.send_data(10143, SdpStruct({0: role_id, 1: zone_id}))
            return self._recv_role_packet(10144, deadline=deadline, expected_role_id=role_id)
        except Exception:
            return None

    def get_role_packets_pipelined(
        self, role_id: int, zone_id: int, deadline: Optional[float] = None
    ) -> Tuple[Optional[SdpStruct], Optional[SdpStruct]]:
        """Send 10143 (role_info) and 11153 (role_detail) back-to-back and collect both responses."""
        ri: Optional[SdpStruct] = None
        rd: Optional[SdpStruct] = None
        prev_dl = getattr(self, "_deadline", None)
        eff_dl = deadline if prev_dl is None else (prev_dl if deadline is None else min(prev_dl, deadline))
        if eff_dl is not None:
            self._deadline = eff_dl
        max_timeouts = 1 if eff_dl is not None else 2
        try:
            self.send_data(10143, SdpStruct({0: role_id, 1: zone_id}))
            self.send_data(11153, SdpStruct({1: role_id}))
            timeout_count = 0
            while (ri is None or rd is None) and timeout_count < max_timeouts:
                if eff_dl is not None and time.monotonic() >= eff_dl:
                    break
                cmd, res = self.recv_data()
                if res:
                    b, bi = inspect_ban(res)
                    if b:
                        self._last_ban = dict(bi)
                if cmd is None or cmd in (20001, 20002):
                    break
                if cmd == -1:
                    timeout_count += 1
                    continue
                if cmd == 10144 and ri is None:
                    if role_id > 0 and isinstance(res, dict):
                        got_rid = res.get(0)
                        if got_rid is not None and _int_or_0(got_rid) != role_id:
                            continue
                    ri = res
                elif cmd == 11154 and rd is None:
                    if role_id > 0 and isinstance(res, dict):
                        plist = res.get(0)
                        if isinstance(plist, list) and plist and not any(
                            isinstance(p, dict) and _int_or_0(p.get(0)) == role_id
                            for p in plist
                        ):
                            continue
                    rd = res
        except Exception:
            pass
        finally:
            self._deadline = prev_dl
        return ri, rd

    def filter_by_server(self, result, target_server):
        if not result or not result.get(0):
            return None
        players_list = result[0]
        for player in players_list:
            if isinstance(player, dict):
                player_server = player.get(1)
                if player_server == target_server:
                    return {0: [player]}
        return None


def _role_detail_from_info(role_id: int, zone_id: int, role_info: Dict) -> Dict:
    return {0: [{
        0: role_id, 1: zone_id,
        2: role_info.get(2, 'Unknown'), 3: role_info.get(3, 0),
        8: role_info.get(6), 95: role_info.get(15),
        83: role_info.get(10, 0),
    }]}


def get_player_info(
    guid: int,
    session: str,
    device_manager: DeviceManager,
    max_device_retries: int = 20,
) -> Optional[Dict]:
    """Fast lookup ONLY for Game ID (role_id, zone_id), skin count, and rank. Use full_info.py for full profile."""
    result = None
    role_id, zone_id = None, None
    deadline = time.monotonic() + 13.5  # ponytail: exit before browser.py 15s wait_for so executor threads never leak
    resolver_devs = [d for d in device_manager.devices if len(d) >= 88] or [_SESSION_RESOLVER_DEVICE]
    for rdev in resolver_devs[:3]:
        if time.monotonic() >= deadline:
            break
        rconn: Optional[GameConnection] = None
        try:
            rconn = GameConnection(device_id=rdev, device_manager=device_manager)
            rconn._deadline = deadline
            rconn.connect()
            if not (rconn.login_to_login_server() and rconn.get_game_server() and rconn.connect_to_game_server(max_retries=2, deadline=deadline)):
                continue
            for atype in ("and", "ios"):
                if time.monotonic() >= deadline:
                    break
                cand = rconn.get_account_info(guid, session, atype, deadline=deadline)
                if cand:
                    rid, zid = rconn.get_highest_level_role(cand)
                    if rid:
                        result, role_id, zone_id = cand, rid, zid
                        # Fast path: query basic role_info (ID, skin, rank) on same open connection (0 extra TCP handshake)
                        ri = rconn.get_role_info(rid, zid, deadline=deadline)
                        if ri and (ri.get(6) is not None or ri.get(10) is not None):
                            pd = extract_player_data(_role_detail_from_info(rid, zid, ri), ri, 0)
                            if pd:
                                return pd
                        break
            if role_id:
                break
        except Exception:
            pass
        finally:
            if rconn:
                rconn.cleanup()

    if not result or not role_id:
        return None

    used_devices: List[str] = []
    for attempt in range(1, max_device_retries + 1):
        if time.monotonic() >= deadline:
            break
        exclude = used_devices[-1] if used_devices else None
        device_id = device_manager.get_next_device(exclude)
        if not device_id:
            break

        used_devices.append(device_id)
        conn: Optional[GameConnection] = None

        try:
            conn = GameConnection(device_id=device_id, device_manager=device_manager)
            conn._deadline = deadline
            conn.connect()

            if not conn.login_to_login_server():
                device_manager.mark_device_failure(device_id)
                conn.cleanup()
                continue

            if not conn.get_game_server() or not conn.connect_to_game_server(deadline=deadline):
                conn.cleanup()
                continue

            role_info = conn.get_role_info(role_id, zone_id, deadline=deadline)
            has_core = bool(role_info and (role_info.get(6) is not None or role_info.get(10) is not None))
            role_detail = _role_detail_from_info(role_id, zone_id, role_info) if has_core else conn.get_role_detail(role_id, deadline=deadline)
            if not role_detail:
                conn.cleanup()
                continue

            player_data = extract_player_data(role_detail, role_info, 0)
            conn.cleanup()
            if player_data:
                return player_data
        except Exception:
            if conn:
                conn.cleanup()
            continue

    return None


_WIB = datetime.timezone(datetime.timedelta(hours=7))
_MONTHS_EN = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_COUNTRY_NAMES = {
    "ID": "Indonesia", "MY": "Malaysia", "PH": "Philippines", "SG": "Singapore",
    "BR": "Brazil", "US": "United States", "VN": "Vietnam", "TH": "Thailand",
    "MM": "Myanmar", "KH": "Cambodia", "IN": "India", "TR": "Turkey",
    "RU": "Russia", "SA": "Saudi Arabia", "JP": "Japan", "KR": "South Korea",
}
_BAN_REASONS = {
    "21": "Using Plug-in Apps to Compromise Competitive Fairness",
    "22": "Account Sharing / Boosting",
    "23": "Verbal Abuse / Toxic Behavior",
    "24": "Cheating in Ranked Match",
    "25": "Payment Fraud / Chargeback",
    "26": "Account Trading / Sale",
}
_COLLECTOR_TIERS = (
    (280000, float("inf"), "World Collector", "01_world_collector.txt", None),
    (160000, 280000, "Mega Collector", "02_mega_collector.txt", (160000, 184000, 208000, 232000, 256000)),
    (84000, 160000, "Exalted Collector", "03_exalted_collector.txt", (84000, 96000, 108000, 124000, 142000)),
    (44000, 84000, "Renowned Collector", "04_renowned_collector.txt", (44000, 52000, 60000, 68000, 76000)),
    (22000, 44000, "Expert Collector", "05_expert_collector.txt", (22000, 25500, 30000, 35000, 39500)),
    (10000, 22000, "Seasoned Collector", "06_seasoned_collector.txt", (10000, 12400, 14500, 16500, 19000)),
    (4000, 10000, "Junior Collector", "07_junior_collector.txt", (4000, 5200, 6400, 7200, 8500)),
    (1000, 4000, "Amateur Collector", "08_amateur_collector.txt", (1000, 1400, 1800, 2200, 3200)),
)
_COLLECTOR_ENUM_BUCKETS = (
    ("Amateur Collector", "08_amateur_collector.txt"),
    ("Junior Collector", "07_junior_collector.txt"),
    ("Seasoned Collector", "06_seasoned_collector.txt"),
    ("Expert Collector", "05_expert_collector.txt"),
    ("Renowned Collector", "04_renowned_collector.txt"),
    ("Exalted Collector", "03_exalted_collector.txt"),
    ("Mega Collector", "02_mega_collector.txt"),
    ("World Collector", "01_world_collector.txt"),
)
_ROMAN_SUBTIERS = ("V", "IV", "III", "II", "I")


def fmt_wib(ts: Any) -> str:
    try:
        t = int(ts)
    except Exception:
        return "-"
    if t < 1400000000 or t > 2000000000:
        return "-"
    dt = datetime.datetime.fromtimestamp(t, datetime.timezone.utc).astimezone(_WIB)
    return f"{dt.day:02d} {_MONTHS_EN[dt.month - 1]} {dt.year} {dt.strftime('%H:%M')} WIB"


def map_collector(pt: Any, tier_enum: Any = None) -> tuple[str, str]:
    try:
        p = int(pt)
    except Exception:
        return "Collector (0)", "09_collector.txt"
    try:
        te = int(tier_enum) if tier_enum is not None else 0
    except Exception:
        te = 0
    if te >= 1:
        major_idx = (te - 1) // 5
        if major_idx >= len(_COLLECTOR_ENUM_BUCKETS) - 1:
            return f"World Collector ({p:,})", "01_world_collector.txt"
        name, bucket = _COLLECTOR_ENUM_BUCKETS[major_idx]
        roman = _ROMAN_SUBTIERS[(te - 1) % 5]
        return f"{name} {roman} ({p:,})", bucket
    for lo, hi, name, bucket, cuts in _COLLECTOR_TIERS:
        if lo <= p < hi:
            if name == "World Collector" or cuts is None:
                return f"{name} ({p:,})", bucket
            lvl = 0
            for idx, cut in enumerate(cuts):
                if p >= cut:
                    lvl = idx
            return f"{name} {_ROMAN_SUBTIERS[lvl]} ({p:,})", bucket
    return f"Collector ({p:,})", "09_collector.txt"


def _si(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, (bool, dict, list, tuple, set)):
        return default
    try:
        return int(float(val)) if isinstance(val, str) and "." in val else int(val)
    except Exception:
        return default


def _nz(val: Any) -> bool:
    if val is None or isinstance(val, (bool, dict, list, tuple, set)):
        return val is True
    if isinstance(val, (int, float)) and val == 0:
        return False
    return str(val).strip().lower() not in ("", "0", "0.0", "false", "none", "no", "normal", "clean")


def _ban_flag(out: Dict) -> bool:
    return bool(
        out.get("ban_code")
        or out.get("ban_status_raw")
        or any(k in out for k in ("endtime_day", "endtime_hour", "endtime_min", "endtime_sec"))
    )


def inspect_ban(obj: Any, out: Optional[Dict] = None, depth: int = 0) -> tuple[bool, Dict]:
    if out is None:
        out = {}
    if depth > 6:
        return _ban_flag(out), out
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl == "ban_reason" and not isinstance(v, (dict, list, tuple, set)) and _nz(v):
                code = str(v).strip()
                out["ban_code"] = code
                out["reason_name"] = _BAN_REASONS.get(code, f"Code {code}")
            elif kl in ("endtime_day", "endtime_hour", "endtime_min", "endtime_sec") and _nz(v):
                out[kl] = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
            elif "ban_status" in kl and not isinstance(v, (dict, list, tuple, set)) and _nz(v):
                out["ban_status_raw"] = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
            if isinstance(v, (dict, list)):
                inspect_ban(v, out, depth + 1)
    elif isinstance(obj, list):
        for it in obj:
            inspect_ban(it, out, depth + 1)
    return _ban_flag(out), out


def parse_binds(cand1: Any) -> tuple[Dict[str, str], int]:
    res = {
        "Moonton": "Connected (Active Moonton Account)",
        "Google": "Unbind",
        "Facebook": "Unbind",
        "Vk": "Unbind",
        "Tiktok": "Unbind",
        "Apple": "Unbind",
        "Whatsapp": "Unbind",
        "Telegram": "Unbind",
    }
    reg_ts = 0
    for entry in (cand1 or []):
        if not isinstance(entry, dict):
            continue
        raw_id = str(entry.get(0, "") or "")
        low = raw_id.lower()
        meta = entry.get(1) if isinstance(entry.get(1), dict) else {}
        if not reg_ts and str(meta.get("register_time", "")).isdigit():
            reg_ts = int(meta["register_time"])
        detail = meta.get("email") or meta.get("name") or meta.get("nick") or ""
        lbl = f"Connected ({detail})" if detail else "Connected"
        if low.startswith(("mt-", "mt_")):
            res["Moonton"] = f"Connected ({detail})" if detail else "Connected (Active Moonton Account)"
        elif low.startswith(("gg_", "gp_", "google_")):
            res["Google"] = lbl
        elif low.startswith(("fb-", "fb_")):
            res["Facebook"] = lbl
        elif low.startswith(("vk-", "vk_")):
            res["Vk"] = lbl
        elif low.startswith(("tt_", "tt-", "tiktok_")):
            res["Tiktok"] = lbl
        elif low.startswith(("apple_", "ap_")):
            res["Apple"] = lbl
        elif low.startswith(("wa_", "wa-", "whatsapp_")):
            res["Whatsapp"] = lbl
        elif low.startswith(("tg_", "tg-", "telegram_")):
            res["Telegram"] = lbl
    return res, reg_ts


def _safe_rank(v: Any) -> str:
    if v is None or v == "":
        return "Unknown"
    try:
        return map_rank(int(v))
    except Exception:
        return str(v)


def _select_role_detail(rd: Any, zid: int) -> Dict:
    if not rd or not isinstance(rd, dict) or not rd.get(0) or not isinstance(rd[0], list):
        return {}
    roles = [r for r in rd[0] if isinstance(r, dict)]
    if not roles:
        return {}
    for r in roles:
        try:
            if int(r.get(1, -1)) == int(zid):
                return r
        except Exception:
            pass
    return roles[0]


def format_full_card(d: Dict) -> str:
    if d.get("ban_seen"):
        bi = d.get("ban_info") or {}
        st_str = f"[BANNED]  ({bi.get('reason_name') or 'Banned'})"
    else:
        st_str = "[NOT BANNED]  (Normal)"
    b = d["binds"]
    fa_str = "ACTIVE" if d["v2l"] else "INACTIVE"
    if d.get("no_role"):
        return "\n".join([
            f"STATUS       : {st_str}",
            "IDENTITY",
            f"  Account    : {d['upas']}",
            f"  GUID       : {d['guid']}",
            "  Nickname   : - (No Character Created)",
            f"  Country    : {d['country'] or '-'}",
            "",
            "BINDS (UNMASKED)",
            f"  Moonton    : {b['Moonton']}",
            f"  Google     : {b['Google']}",
            f"  Facebook   : {b['Facebook']}",
            f"  Vk         : {b['Vk']}",
            f"  Tiktok     : {b['Tiktok']}",
            f"  Apple      : {b['Apple']}",
            f"  Whatsapp   : {b['Whatsapp']}",
            f"  Telegram   : {b['Telegram']}",
            f"  2FA        : {fa_str}",
            "",
            "-" * 60,
            "",
        ])

    srv_lain = ", ".join(d["other_roles"]) if d["other_roles"] else "-"
    adv_tag = " [ADVANCE]" if _is_advance_zone(d.get("zid")) else ""
    return "\n".join([
        f"STATUS       : {st_str}",
        "IDENTITY",
        f"  Account    : {d['upas']}",
        f"  GUID       : {d['guid']}",
        f"  Nickname   : {d['nick']}",
        f"  Role ID    : {d['rid']} ({d['zid']}){adv_tag}",
        f"  Other Srv  : {srv_lain}",
        f"  Level      : {d['level']}",
        f"  Country    : {d['country']}",
        f"  Location   : {d['alamat']}",
        f"  Squad      : {d['squad']}",
        f"  Created    : {d['dibuat']}",
        f"  Last On    : {d['last_on']}",
        f"  Last Match : {d['last_match']}",
        "",
        "BINDS (UNMASKED)",
        f"  Moonton    : {b['Moonton']}",
        f"  Google     : {b['Google']}",
        f"  Facebook   : {b['Facebook']}",
        f"  Vk         : {b['Vk']}",
        f"  Tiktok     : {b['Tiktok']}",
        f"  Apple      : {b['Apple']}",
        f"  Whatsapp   : {b['Whatsapp']}",
        f"  Telegram   : {b['Telegram']}",
        f"  2FA        : {fa_str}",
        "",
        f"RISK         : {d['risk']}  -  Flags {d['flags_pct']:.1f}%  -  Credits {d['credits']}",
        f"Followers    : {d['followers']}  -  Likes {d['likes']}",
        "",
        "WALLET",
        f"  BP         : {d['bp']:,}",
        f"  Diamond    : {d['diamonds']:,}",
        f"  Ticket     : {d['tickets']:,}",
        "",
        "RANK",
        f"  Now        : {d['rank_now']}",
        f"  Max        : {d['rank_max']}",
        f"  WinRate    : {d['wr']}",
        "",
        "HERO & SKIN",
        f"  Hero       : {d['heroes']}/154",
        f"  Skin       : {d['skins']}/1134",
        f"  Supreme    : {d['sup']:<4} | Grand : {d['grd']}",
        f"  Exq        : {d['exq']:<4} | Deluxe: {d['dlx']}",
        f"  Except     : {d['exc']:<4} | Common: {d['com']}",
        f"  Collector  : {d['collector']}",
        "",
        "-" * 60,
        "",
    ])


def _merge_ban_info(dst: Dict, src: Any) -> bool:
    if not isinstance(src, dict) or not src:
        return False
    for k, v in src.items():
        if v is not None:
            dst[k] = v
    return _ban_flag(dst)


def _ban_from_login_msg(msg: Any) -> Optional[Dict]:
    if not isinstance(msg, dict):
        return None
    for v in msg.values():
        if isinstance(v, str):
            vl = v.lower()
            if re.search(r"\b(?:ban|banned|suspend|suspended|freeze|frozen)\b", vl):
                return {"ban_status_raw": v, "reason_name": v.strip()[:120] or "Banned"}
    return None


def _check_account_ban(
    guid: int,
    session: str,
    device_manager: Optional[DeviceManager] = None,
    bind_atype: str = "and",
    deadline: Optional[float] = None,
) -> tuple[bool, Dict, int]:
    """Authenticate as target Moonton account (PID 1->2->5->10001+10101) to catch PID 20001 bans."""
    if not guid or not session or (deadline is not None and time.monotonic() >= deadline):
        return False, {}, 0
    alt_atype = "ios" if bind_atype == "and" else "and"
    creation_ts = 0
    for cur_atype in (bind_atype, alt_atype):
        if deadline is not None and time.monotonic() >= deadline:
            break
        acct_dev = f"mt-{cur_atype}_{guid}"
        conn = GameConnection(device_id=acct_dev, device_manager=device_manager)
        conn._deadline = deadline
        conn._recv_max_to = 1.5
        ban_info: Dict = {}
        try:
            conn.connect()
            conn.send_data(1, SdpStruct({
                0: acct_dev,
                1: f"token={session}&name=&id={guid}&nid=",
                2: conn.client_version,
                3: conn.channel,
                4: "en",
            }))
            p2 = None
            got_p2_reject = False
            for _ in range(6):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                cmd, msg = conn.recv_data()
                if cmd == 2 and isinstance(msg, dict):
                    creation_ts = _si(msg.get(19), creation_ts)
                if msg:
                    b, bi = inspect_ban(msg, out=ban_info)
                    if b:
                        return True, bi, creation_ts
                if cmd in (None, -1, 20001, 20002):
                    break
                if cmd == 2 and isinstance(msg, dict):
                    p2 = msg
                    break
            if not p2:
                continue
            acc_id = _si(p2.get(0), 0)
            if acc_id <= 0:
                bmsg = _ban_from_login_msg(p2)
                if bmsg:
                    return True, bmsg, creation_ts
                got_p2_reject = True
                if cur_atype != alt_atype and got_p2_reject:
                    continue
                break

            skey = str(p2.get(1) or "")
            z2 = p2.get(2)
            zid = 0
            if isinstance(z2, dict):
                zid = _si(z2.get(0), 0)
            elif isinstance(z2, (list, tuple)) and z2:
                zid = _si(z2[0], 0)
            elif z2 is not None:
                zid = _si(z2, 0)
            if not zid and isinstance(p2.get(20), list):
                for ch in p2[20]:
                    if isinstance(ch, dict) and _si(ch.get(0), 0) > 0:
                        zid = _si(ch.get(0), 0)
                        break
            if not skey or zid <= 0:
                return False, {}, creation_ts

            conn.account_id = acc_id
            conn.session_key = skey
            conn.zone_id = zid
            conn.send_data(5, SdpStruct({
                0: acc_id, 1: skey, 2: conn.client_version, 5: zid, 6: conn.channel,
            }))
            got_gs = False
            for _ in range(6):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                cmd, msg = conn.recv_data()
                if msg:
                    b, bi = inspect_ban(msg, out=ban_info)
                    if b:
                        return True, bi, creation_ts
                if cmd in (None, -1, 20001, 20002):
                    break
                if cmd == 6 and isinstance(msg, dict) and msg.get(1):
                    try:
                        h, p = str(msg[1]).split(":")
                        conn.host, conn.port = h, int(p)
                        conn.game_version = str(msg.get(2) or conn.client_version)
                        got_gs = True
                        break
                    except Exception:
                        pass
            if not got_gs:
                return False, {}, creation_ts

            conn.cleanup()
            if deadline is not None and time.monotonic() >= deadline:
                return False, {}, creation_ts
            conn._recv_max_to = 0.8
            conn.connect()
            conn.send_data(10001, SdpStruct({
                0: acc_id, 1: skey, 2: zid, 4: conn.game_version, 13: conn.channel, 15: acct_dev,
            }))
            conn.send_data(10101, SdpStruct({0: 0, 2: 2}))
            saw_10002 = False
            pre_to = 0
            post_to = 0
            for _ in range(12):
                if deadline is not None and time.monotonic() >= deadline:
                    break
                cmd, msg = conn.recv_data()
                if msg:
                    b, bi = inspect_ban(msg, out=ban_info)
                    if b:
                        return True, bi, creation_ts
                if cmd is None or cmd == 20002:
                    break
                if cmd == -1:
                    if saw_10002:
                        post_to += 1
                        if post_to >= 2:
                            break
                    else:
                        pre_to += 1
                        if pre_to >= 2:
                            break
                    continue
                if cmd == 10002:
                    saw_10002 = True
                    conn._recv_max_to = 0.35
            return False, {}, creation_ts
        except Exception:
            continue
        finally:
            conn.cleanup()
    return False, {}, creation_ts


def get_full_upas_info(
    guid: int,
    session: str,
    device_manager: DeviceManager,
    upas: str = "",
    deadline_s: float = 20.0,
) -> Optional[Dict]:
    """Fetch complete UPAS card (binds, status, identity, wallet, rank, skins, collector) for a valid login."""
    t_start = time.monotonic()
    deadline = t_start + deadline_s
    # Reserve ~5s for _check_account_ban so slow resolvers never crowd out ban verification.
    resolver_dl = min(deadline, t_start + max(3.5, deadline_s - 5.5)) if (session and deadline_s > 6.0) else deadline
    cand = None
    cand_atype = "and"
    acct_cts = 0
    ban_seen = False
    ban_info: Dict = {}
    rd = None
    ri = None
    rid = None
    zid = 0
    roles_sorted: List = []

    def _fetch_role_packets(conn: GameConnection, cap_dl: float) -> bool:
        """Fetch target role info/detail; never taint target ban status with helper device kicks."""
        nonlocal rd, ri
        if (
            ri is None
            and rd is None
            and time.monotonic() < cap_dl
            and getattr(type(conn), "get_role_info", None) is GameConnection.get_role_info
            and getattr(type(conn), "get_role_detail", None) is GameConnection.get_role_detail
            and callable(getattr(conn, "get_role_packets_pipelined", None))
        ):
            ri, rd = conn.get_role_packets_pipelined(rid, zid, deadline=cap_dl)
            if getattr(conn, "_last_ban", None):
                return True
        if ri is None and time.monotonic() < cap_dl:
            ri = conn.get_role_info(rid, zid, deadline=cap_dl)
            if getattr(conn, "_last_ban", None):
                return True
        if rd is None and time.monotonic() < cap_dl:
            rd = conn.get_role_detail(rid, deadline=cap_dl)
            if getattr(conn, "_last_ban", None):
                return True
        return False

    # Rotate diverse devices from devices.txt (low-latency SG game servers) first,
    # keeping _SESSION_RESOLVER_DEVICE in reserve rather than bottlenecking 100% on one US host.
    tried_resolvers: List[str] = []
    for _ in range(3):
        d_extra = device_manager.get_next_device(tried_resolvers[-1] if tried_resolvers else None)
        if d_extra and d_extra not in tried_resolvers:
            tried_resolvers.append(d_extra)
    if _SESSION_RESOLVER_DEVICE not in tried_resolvers:
        tried_resolvers.insert(min(2, len(tried_resolvers)), _SESSION_RESOLVER_DEVICE)

    cur_proxy_url = (getattr(_THREAD_PROXY, "proxy_url", "") or os.environ.get("INFO_PROXY_URL", "")).strip()
    dm_id = id(device_manager)
    pooled = _pop_pooled_resolver(cur_proxy_url, dm_id, GameConnection)
    attempts_plan: List[tuple[Any, str, bool, float, int]] = []
    if pooled is not None:
        attempts_plan.append((pooled[0], pooled[1], True, pooled[2], pooled[3]))
    for rdev in tried_resolvers:
        attempts_plan.append((None, rdev, False, 0.0, 0))

    for attempt_idx, (pooled_rc, rdev, is_pooled, created_ts_p, uses_p) in enumerate(attempts_plan):
        if time.monotonic() >= resolver_dl:
            if pooled_rc is not None:
                pooled_rc.cleanup()
            break
        rc = pooled_rc if pooled_rc is not None else GameConnection(device_id=rdev, device_manager=device_manager)
        rc._deadline = resolver_dl
        rc_kicked = False
        role_kicked = False
        conn_created_at = created_ts_p if is_pooled else time.monotonic()
        try:
            connected_ready = is_pooled
            if not is_pooled:
                rc.connect()
                if not rc.login_to_login_server():
                    device_manager.mark_device_failure(rdev)
                    continue
                if rc.get_game_server() and rc.connect_to_game_server(max_retries=1, deadline=resolver_dl):
                    if getattr(rc, "_last_ban", None):
                        device_manager.mark_device_failure(rdev)
                        continue
                    connected_ready = True
            if connected_ready:
                tok_variants = (
                    (f"token={session}&name=&id={guid}&nid=", 2.8),
                    (f"token={session}", 2.2),
                ) if (attempt_idx >= 1 or is_pooled) else ((f"token={session}&name=&id={guid}&nid=", 3.2),)
                for atype in ("and", "ios"):
                    for tok_q, wait_s in tok_variants:
                        if time.monotonic() >= resolver_dl or cand is not None or rc_kicked:
                            break
                        rc.send_data(10207, SdpStruct({0: f"mt-{atype}_{guid}", 1: tok_q, 2: 0}))
                        dl = min(resolver_dl, time.monotonic() + wait_s)
                        rc._deadline = dl
                        while time.monotonic() < dl:
                            cmd, msg = rc.recv_data()
                            if cmd in (20001, 20002) and msg and inspect_ban(msg)[0]:
                                if not is_pooled:
                                    device_manager.mark_device_failure(rdev)
                                rc_kicked = True
                                break
                            if cmd is None:
                                rc_kicked = True
                                break
                            if cmd in (20001, 20002):
                                if is_pooled:
                                    rc_kicked = True
                                break
                            if cmd in (-1, 20313):
                                if cmd == -1 and time.monotonic() >= dl:
                                    break
                                continue
                            if cmd == 10208 and msg:
                                b1_list = msg.get(1) if isinstance(msg.get(1), list) else []
                                g_str = str(guid)
                                if any(
                                    re.search(rf"(?:^|[_-]){re.escape(g_str)}(?:$|[^0-9])", str(x.get(0, "")))
                                    for x in b1_list if isinstance(x, dict)
                                ) or (not msg.get(1) and msg.get(2)):
                                    cand = msg
                                    cand_atype = atype
                                    b_cand, _ = inspect_ban(cand, out=ban_info)
                                    if b_cand:
                                        ban_seen = True
                                    break
                        if cand is not None or rc_kicked:
                            break
                    if cand is not None or rc_kicked:
                        break
                if cand is not None:
                    rc._deadline = deadline
                    c_roles = cand.get(2)
                    roles_raw = [r for r in c_roles if isinstance(r, dict) and r.get(1)] if isinstance(c_roles, list) else []
                    if roles_raw:
                        # Prefer Original Server over Advance Server (57xxx), breaking ties by highest level
                        roles_sorted = sorted(
                            roles_raw,
                            key=lambda r: (1 if _is_advance_zone(r.get(0)) else 0, -_si(r.get(3), 0)),
                        )
                        rid = _si(roles_sorted[0].get(1), 0) or None
                        zid = _si(roles_sorted[0].get(0), 0)
                        if rid:
                            if _fetch_role_packets(rc, deadline):
                                device_manager.mark_device_failure(rdev)
                                role_kicked = True
                            elif ri is None and rd is None:
                                role_kicked = True
                    break
        except Exception:
            rc_kicked = True
        finally:
            can_reuse = (
                cand is not None
                and not rc_kicked
                and not role_kicked
                and not getattr(rc, "_last_ban", None)
                and isinstance(rc, BaseConnection)
                and getattr(rc, "socket", None) is not None
                and time.monotonic() < deadline
            )
            if can_reuse:
                _put_pooled_resolver(cur_proxy_url, dm_id, GameConnection, rc, rdev, conn_created_at, uses_p + 1)
            else:
                rc.cleanup()
        if cand is not None:
            break

    if not ban_seen and session:
        ban_dl = deadline if deadline_s <= 6.0 else min(deadline + 1.0, max(deadline, time.monotonic() + 5.0))
        b_acct, bi_acct, acct_cts = _check_account_ban(
            guid, session, device_manager=device_manager, bind_atype=cand_atype, deadline=ban_dl
        )
        if b_acct and _merge_ban_info(ban_info, bi_acct):
            ban_seen = True

    if cand is None:
        if not ban_seen:
            return None
        binds, _ = parse_binds([])
        d = {
            "upas": upas or f"GUID:{guid}", "guid": guid, "no_role": True,
            "binds": binds, "v2l": False, "ban_seen": True, "ban_info": ban_info,
            "country": "",
        }
        return {
            "status": "success",
            "data": {
                "basic_info": {"nickname": "Banned", "player_id": "Unknown", "server": "Unknown", "level": 0, "skin_count": 0},
                "game_info": {"current_rank": "Unknown", "high_rank": "Unknown"},
                "collector_info": {"collector_tier": "Banned", "collector_point": 0},
            },
            "full_data": d,
            "full_card": format_full_card(d),
            "collector_bucket": "10_belum_buat_karakter.txt",
        }

    acct_label = upas or f"GUID:{guid}"
    binds, reg_ts = parse_binds(cand.get(1))
    v2l = (cand.get(13, 0) == 1)

    if not roles_sorted or not rid:
        d = {
            "upas": acct_label, "guid": guid, "no_role": True,
            "binds": binds, "v2l": v2l, "ban_seen": ban_seen, "ban_info": ban_info,
            "country": (cand.get(23).get(0, "") if isinstance(cand.get(23), dict) else ""),
        }
        return {
            "status": "success",
            "data": {
                "basic_info": {"nickname": "NoCharacter", "player_id": "Unknown", "server": "Unknown", "level": 0, "skin_count": 0},
                "game_info": {"current_rank": "Unknown", "high_rank": "Unknown"},
                "collector_info": {"collector_tier": "No Role", "collector_point": 0},
            },
            "full_data": d,
            "full_card": format_full_card(d),
            "collector_bucket": "10_belum_buat_karakter.txt",
        }

    used_devs: List[str] = []
    max_role_tries = 3 if (rd is not None or ri is not None) else 4
    for _ in range(max_role_tries):
        if ban_seen or (rd is not None and ri is not None) or time.monotonic() >= deadline:
            break
        dev = device_manager.get_next_device(used_devs[-1] if used_devs else None)
        if not dev:
            break
        used_devs.append(dev)
        conn = GameConnection(device_id=dev, device_manager=device_manager)
        conn._deadline = deadline
        try:
            conn.connect()
            if not conn.login_to_login_server():
                device_manager.mark_device_failure(dev)
                continue
            if conn.get_game_server() and conn.connect_to_game_server(max_retries=1, deadline=deadline):
                if getattr(conn, "_last_ban", None) or _fetch_role_packets(conn, deadline):
                    device_manager.mark_device_failure(dev)
                    continue
        except Exception:
            pass
        finally:
            conn.cleanup()

    if not ban_seen and rd is None and ri is None:
        return None

    other_roles = [
        f"{_si(r.get(1))} ({_si(r.get(0))}) Lv.{_si(r.get(3))}{' [ADV]' if _is_advance_zone(r.get(0)) else ''}"
        for r in roles_sorted[1:]
    ]
    p = _select_role_detail(rd, zid)
    ri = ri or {}
    for src_d in (p, ri):
        b, _ = inspect_ban(src_d, out=ban_info)
        if b:
            ban_seen = True

    nick = str(ri.get(2) or p.get(2) or roles_sorted[0].get(2) or "Unknown")
    level = _si(ri.get(3) or p.get(3) or roles_sorted[0].get(3), 0)
    cc_val = p.get(97) or ri.get(136) or (cand.get(23).get(0, "") if isinstance(cand.get(23), dict) else "") or p.get(87) or ""
    cc_raw = (cc_val.decode("utf-8", "ignore") if isinstance(cc_val, bytes) else str(cc_val)).upper()
    loc = p.get(71)
    if isinstance(loc, list) and len(loc) >= 1 and any(loc):
        alamat = ", ".join(str(x) for x in loc if x)
    elif cc_raw in _COUNTRY_NAMES:
        alamat = _COUNTRY_NAMES[cc_raw]
    else:
        alamat = cc_raw or "-"

    sq_icon = str(p.get(31) or "").strip()
    sq_name = str(p.get(30) or "").replace("`", "").strip()
    squad = f"{sq_icon} {sq_name}".strip() if sq_name else "-"

    created_ts = _si(p.get(42), 0) or reg_ts or acct_cts or 0
    if created_ts < 1400000000:
        created_ts = reg_ts or acct_cts or 0
    last_on_ts = _si(p.get(5), 0) or _si(roles_sorted[0].get(4), 0) or 0

    t117 = ri.get(117) or p.get(117) or p.get(135) or {}
    f_raw = _si(t117.get(0), 0) if isinstance(t117, dict) else (_si(t117, 0) if isinstance(t117, int) else 0)
    if isinstance(ri.get(117), dict) or isinstance(p.get(117), dict):
        flags_pct = round((bin(f_raw).count("1") / 7) * 100, 1) if f_raw else 0.0
    else:
        flags_pct = 0.0
    risk_lbl = "Low" if flags_pct < 30 else ("Medium" if flags_pct < 60 else "High")
    cr_raw = ri.get(20) if ri.get(20) is not None else p.get(80)
    credits = _si(cr_raw, 100) if cr_raw is not None else 100
    if credits > 110:
        credits = 100

    followers = _si(ri.get(23), 0)
    likes = _si(ri.get(24) if ri.get(24) is not None else p.get(61), 0)

    cur111 = p.get(111) if isinstance(p.get(111), dict) else None
    diamonds = 0
    bp = 0
    if isinstance(cur111, dict):
        d0 = _si(cur111.get(0), 0)
        d1 = _si(cur111.get(1), 0)
        if d0 < 10_000_000:
            diamonds = d0
        if d1 < 100_000_000:
            bp = d1
    tickets = _si(p.get(49) if p.get(49) is not None else ri.get(49), 0)

    r_now_v = ri.get(6) if ri.get(6) is not None else p.get(8)
    r_max_v = ri.get(15) if ri.get(15) is not None else p.get(95)
    if r_now_v is None and (ri or p) and level >= 1:
        r_now_v = 0
    if r_max_v is None and r_now_v is not None:
        r_max_v = r_now_v
    acct_season = _si(ri.get(132), 0) or _si(ri.get(107), 0) or _si(p.get(156), 0) or None
    srv_season = _si(p.get(122), 0) or None
    if r_now_v is not None:
        try:
            r_now_v = adjust_rank_for_season(
                int(r_now_v), acct_season=acct_season, server_season=srv_season, last_on_ts=last_on_ts
            )
        except Exception:
            pass
    rank_now = _safe_rank(r_now_v)
    rank_max = _safe_rank(r_max_v)

    total_p = _si(p.get(81), 0)
    wins_p = _si(p.get(82), 0)
    if total_p > 0 and 0 <= wins_p <= total_p:
        wr_str = f"{(wins_p / total_p) * 100:.2f}%  ({wins_p}/{total_p})"
    elif _si(ri.get(22), 0) > 0:
        wr_str = f"-  ({_si(ri.get(22)):,} match)"
    else:
        wr_str = "0.00%  (0/0)"

    heroes = _si(ri.get(9), 0)
    skins = _si(ri.get(10) if ri.get(10) is not None else p.get(83), 0)
    t118 = ri.get(118) if isinstance(ri.get(118), dict) else {}
    tier_d = t118.get(4) if isinstance(t118.get(4), dict) else {}
    sup = _si(tier_d.get(6), 0)
    grd = _si(tier_d.get(5), 0)
    exq = _si(tier_d.get(4), 0)
    dlx = _si(tier_d.get(3), 0)
    exc = _si(tier_d.get(2), 0)
    com = _si(tier_d.get(1), 0)
    t136 = p.get(136) if isinstance(p.get(136), dict) else {}
    if t118.get(10) is not None or t136.get(9) is not None:
        col_pts = _si(t118.get(10) if t118.get(10) is not None else t136.get(9), 0)
        col_enum = t118.get(9)
    else:
        col_pts = _si(t118.get(1) if t118.get(1) is not None else t136.get(1), 0)
        col_enum = t118.get(0) or t136.get(0)
    col_label, col_bucket = map_collector(col_pts, col_enum)
    if _is_advance_zone(zid):
        # Advance-only accounts have no Original Server character; keep out of Ori collector tier files
        col_bucket = "10_belum_buat_karakter.txt"

    d = {
        "upas": acct_label, "guid": guid, "no_role": False,
        "ban_seen": ban_seen, "ban_info": ban_info,
        "nick": nick, "rid": rid, "zid": zid, "other_roles": other_roles,
        "level": level, "country": cc_raw or "-", "alamat": alamat, "squad": squad,
        "dibuat": fmt_wib(created_ts), "last_on": fmt_wib(last_on_ts), "last_match": "-",
        "binds": binds, "v2l": v2l,
        "risk": risk_lbl, "flags_pct": flags_pct, "credits": credits,
        "followers": followers, "likes": likes,
        "bp": bp, "diamonds": diamonds, "tickets": tickets,
        "rank_now": rank_now, "rank_max": rank_max, "wr": wr_str,
        "heroes": heroes, "skins": skins,
        "sup": sup, "grd": grd, "exq": exq, "dlx": dlx, "exc": exc, "com": com,
        "collector": col_label,
    }
    return {
        "status": "success",
        "data": {
            "basic_info": {"nickname": nick, "player_id": rid, "server": zid, "level": level, "skin_count": skins},
            "game_info": {"current_rank": rank_now, "high_rank": rank_max},
            "collector_info": {"collector_tier": col_label, "collector_point": col_pts},
        },
        "full_data": d,
        "full_card": format_full_card(d),
        "collector_bucket": col_bucket,
    }
