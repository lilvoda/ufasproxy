"""Multi-distro Linux SSH provisioner with auto-benchmark VPS worker sizing."""

from __future__ import annotations

import asyncio
import base64
import io
import ipaddress
import json
import os
import re
import shlex
import subprocess
import tarfile
import tempfile
import time
from typing import Awaitable, Callable

_SFTP_GW_CODE_PATHS = ("server.py", "requirements.txt", "scripts/login-notify.sh")
_SFTP_CLIENT_CODE_PATHS = (
    "agent.py",
    "old_browser_vpn.py",
    "cli_proxy.py",
    "info.py",
    "install.sh",
    "requirements.txt",
    "sync_ovpn.py",
    "scripts/login-notify.sh",
)


def _resolve_repo_dir() -> str:
    return (
        os.environ.get("INDUK_REPO_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ).strip()


def _read_repo_version_meta(repo_dir: str) -> dict | None:
    """Read HEAD commit|ts|subject from git in repo_dir without modifying the working tree."""
    try:
        rc = subprocess.run(
            ["git", "-c", f"safe.directory={repo_dir}", "-C", repo_dir, "log", "-1", "--abbrev=7", "--format=%h|%ct|%s"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            timeout=2.0,
        )
        if rc.returncode == 0 and "|" in (rc.stdout or ""):
            h, ts_s, subj = (rc.stdout.strip().split("|", 2) + ["", "", ""])[:3]
            commit = h.strip()[:7]
            if commit:
                return {
                    "commit": commit,
                    "ts": int(ts_s) if ts_s.isdigit() else 0,
                    "subject": subj.strip()[:80],
                }
    except Exception:
        pass
    return None


def _pack_sftp_code_tar(repo_dir: str, rel_paths: tuple[str, ...]) -> str:
    """Bundle local source files into a temp .tar.gz for SFTP deploy when GitHub is unavailable."""
    base = os.path.abspath(repo_dir or "")
    if not base or not os.path.isdir(base):
        return ""
    found = [rel for rel in rel_paths if os.path.isfile(os.path.join(base, *rel.split("/")))]
    if not found:
        return ""
    ver_meta = _read_repo_version_meta(base)
    fd, tmp_p = tempfile.mkstemp(prefix=".ufp_code_", suffix=".tar.gz")
    os.close(fd)
    try:
        with tarfile.open(tmp_p, "w:gz") as tf:
            for rel in found:
                src = os.path.join(base, *rel.split("/"))
                tf.add(src, arcname=rel.replace("\\", "/"))
            if ver_meta is not None:
                payload = json.dumps(ver_meta, separators=(",", ":")).encode("utf-8")
                ti = tarfile.TarInfo(name=".ufp_version")
                ti.size = len(payload)
                ti.mode = 0o644
                ti.mtime = int(time.time())
                tf.addfile(ti, io.BytesIO(payload))
        if os.name != "nt":
            os.chmod(tmp_p, 0o600)
        return tmp_p
    except Exception:
        try:
            os.unlink(tmp_p)
        except OSError:
            pass
        return ""


class UnsupportedOSError(RuntimeError):
    """Raised when target host OS/package manager is unknown or unsupported."""


_DISTRO_PKG_MGR = {
    "ubuntu": "apt-get",
    "debian": "apt-get",
    "linuxmint": "apt-get",
    "pop": "apt-get",
    "kali": "apt-get",
    "raspbian": "apt-get",
    "arch": "pacman",
    "manjaro": "pacman",
    "endeavouros": "pacman",
    "cachyos": "pacman",
    "garuda": "pacman",
    "fedora": "dnf",
    "rhel": "dnf",
    "rocky": "dnf",
    "almalinux": "dnf",
    "centos": "dnf",
    "ol": "dnf",
    "opensuse-leap": "zypper",
    "opensuse-tumbleweed": "zypper",
    "sles": "zypper",
}


def validate_supported_os_release(os_release_text: str) -> tuple[str, str]:
    """Parse /etc/os-release and return (os_tag, pkg_mgr) across glibc Linux distros."""
    kv: dict[str, str] = {}
    for ln in (os_release_text or "").splitlines():
        if "=" in ln:
            k, v = ln.strip().split("=", 1)
            kv[k] = v.strip('"').strip("'")
    os_id = kv.get("ID", "").lower()
    ver = kv.get("VERSION_ID", "")
    if not os_id:
        raise UnsupportedOSError("Unsupported OS: missing ID in /etc/os-release")
    if os_id == "alpine":
        raise UnsupportedOSError("Unsupported OS: alpine (musl libc is incompatible with Chromium/Patchright client)")
    pkg_mgr = _DISTRO_PKG_MGR.get(os_id, "")
    if not pkg_mgr:
        id_like = kv.get("ID_LIKE", "").lower().split()
        for cand in id_like:
            if cand in _DISTRO_PKG_MGR:
                pkg_mgr = _DISTRO_PKG_MGR[cand]
                break
    if not pkg_mgr:
        raise UnsupportedOSError(f"Unsupported OS: {os_id} {ver or 'unknown'} (no known package manager)")
    os_tag = f"{os_id}-{ver}".strip("-")
    return os_tag, pkg_mgr


def compute_recommended_workers(
    cpu_cores: int, ram_mb: int, cpu_ops_per_ms: float, *, is_windows: bool = False
) -> dict:
    cores = max(1, int(cpu_cores))
    mem = max(256, int(ram_mb))
    ops = float(cpu_ops_per_ms)
    speed_factor = max(0.6, min(1.5, ops / 180.0))
    ram_cap = max(1, int((mem - 600) // 350))
    cpu_mult = 1.5 if is_windows else 1.0
    cpu_cap = max(1, int(round(cores * speed_factor * cpu_mult)))
    if not is_windows and cores <= 4:
        cpu_cap = min(cpu_cap, max(1, (cores * 3) // 4))
    rec = max(1, min(20, ram_cap, cpu_cap))
    return {
        "cpu_cores": cores,
        "ram_mb": mem,
        "cpu_ops_per_ms": round(ops, 2),
        "recommended_workers": rec,
    }


def _render_bootstrap_body(
    induk_url: str,
    vps_id: str,
    token: str,
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git",
    pointer_url: str = "",
    ufasproxy_url: str = "",
    ufasproxy_token: str = "",
    tg_token: str = "",
    tg_chat_id: str = "",
) -> str:
    for lbl, v in (
        ("induk_url", induk_url),
        ("vps_id", vps_id),
        ("token", token),
        ("repo_url", repo_url),
        ("pointer_url", pointer_url),
        ("ufasproxy_url", ufasproxy_url),
        ("ufasproxy_token", ufasproxy_token),
        ("tg_token", tg_token),
        ("tg_chat_id", tg_chat_id),
    ):
        if any(c in (v or "") for c in ("\n", "\r", "\x00")):
            raise ValueError(f"Invalid control characters in {lbl}")
    # Secrets passed via 0600 temp env inside shell (hidden from ps /proc/<pid>/cmdline)
    env_lines = [
        f"INDUK_URL={shlex.quote(induk_url)}",
        f"AGENT_TOKEN={shlex.quote(token)}",
        f"VPS_ID={shlex.quote(vps_id)}",
    ]
    if pointer_url.strip():
        env_lines.append(f"INDUK_POINTER_URL={shlex.quote(pointer_url.strip())}")
    if ufasproxy_url.strip():
        env_lines.append(f"UFASPROXY_URL={shlex.quote(ufasproxy_url.strip())}")
    if ufasproxy_token.strip():
        env_lines.append(f"UFASPROXY_TOKEN={shlex.quote(ufasproxy_token.strip())}")
    if tg_token.strip() and tg_chat_id.strip():
        env_lines.append(f"UFASPROXY_LOGIN_TG_TOKEN={shlex.quote(tg_token.strip())}")
        env_lines.append(f"UFASPROXY_LOGIN_TG_CHAT={shlex.quote(tg_chat_id.strip())}")
    env_block = "\n".join(env_lines)
    linux_body = f"""#!/usr/bin/env sh
set -eu
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    echo "[!] root or passwordless sudo required" >&2
    exit 1
  fi
fi
if command -v apt-get >/dev/null 2>&1; then
  _apt_ok=0
  for _ in $(seq 1 36); do
    if $SUDO env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -y && \
       $SUDO env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends bash git curl ca-certificates python3 python3-venv python3-pip; then
      _apt_ok=1
      break
    fi
    echo "[*] Waiting for apt lock..." >&2
    sleep 5
  done
  [ "$_apt_ok" -eq 1 ] || exit 100
elif command -v pacman >/dev/null 2>&1; then
  $SUDO pacman -Sy --noconfirm --needed bash git curl ca-certificates python python-pip
elif command -v dnf >/dev/null 2>&1; then
  $SUDO dnf install -y bash git curl ca-certificates python3 python3-pip
elif command -v yum >/dev/null 2>&1; then
  $SUDO yum install -y bash git curl ca-certificates python3 python3-pip
elif command -v apk >/dev/null 2>&1; then
  $SUDO apk add --no-cache bash git curl ca-certificates python3 py3-pip
elif command -v zypper >/dev/null 2>&1; then
  $SUDO zypper --non-interactive install -y bash git curl ca-certificates python3 python3-pip
else
  echo "[!] Unrecognized package manager" >&2
  exit 1
fi
WORK_DIR="/opt/ufasproxy"
if [ -s /tmp/ufasproxy_code.tar.gz ]; then
  $SUDO mkdir -p "$WORK_DIR"
  $SUDO tar -xzf /tmp/ufasproxy_code.tar.gz -C "$WORK_DIR" --no-same-owner
  rm -f /tmp/ufasproxy_code.tar.gz
  if [ ! -d "$WORK_DIR/.git" ] && command -v git >/dev/null 2>&1; then
    $SUDO git -C "$WORK_DIR" init -q || true
    $SUDO git -c safe.directory="$WORK_DIR" -C "$WORK_DIR" remote add origin {shlex.quote(repo_url)} >/dev/null 2>&1 || true
  fi
  $SUDO chown -R "$(id -un):$(id -gn)" "$WORK_DIR"
else
  if [ -d "$WORK_DIR" ] && [ ! -d "$WORK_DIR/.git" ]; then
    $SUDO rm -rf "$WORK_DIR"
  fi
  if [ ! -d "$WORK_DIR/.git" ]; then
    $SUDO git clone -- {shlex.quote(repo_url)} "$WORK_DIR"
    $SUDO chown -R "$(id -un):$(id -gn)" "$WORK_DIR"
  else
    $SUDO chown -R "$(id -un):$(id -gn)" "$WORK_DIR" || true
    git -c safe.directory="$WORK_DIR" -C "$WORK_DIR" pull --ff-only || true
  fi
fi
cd "$WORK_DIR"
ENV_TMP="$(mktemp /tmp/ufp_env.XXXXXX)"
chmod 600 "$ENV_TMP"
trap 'rm -f "$ENV_TMP"' EXIT
cat > "$ENV_TMP" <<'UFP_ENV'
{env_block}
UFP_ENV
set -a
. "$ENV_TMP"
set +a
rm -f "$ENV_TMP"
bash install.sh --client --no-git-push"""
    return f"""#!/usr/bin/env sh
set -eu
IS_TERMUX_NATIVE=0
if [ ! -f /etc/os-release ] && {{ [ -n "${{TERMUX_VERSION:-}}" ] || [ -d /data/data/com.termux/files/usr ]; }}; then
  IS_TERMUX_NATIVE=1
fi
if [ "$IS_TERMUX_NATIVE" -eq 1 ]; then
  BOOT_TMP="${{PREFIX:-/data/data/com.termux/files/usr}}/tmp"
else
  BOOT_TMP="${{TMPDIR:-/tmp}}"
fi
mkdir -p "$BOOT_TMP"
INNER="$(mktemp "$BOOT_TMP/ufp_boot.XXXXXX")"
chmod 600 "$INNER"
trap 'rm -f "$INNER" /tmp/ufasproxy_code.tar.gz' EXIT
cat > "$INNER" <<'UFP_BOOT_INNER'
{linux_body}
UFP_BOOT_INNER
if [ "$IS_TERMUX_NATIVE" -eq 1 ]; then
  pkg update -y
  pkg install -y proot-distro
  PD_ROOT="${{PREFIX:-/data/data/com.termux/files/usr}}/var/lib/proot-distro/installed-rootfs/ubuntu"
  [ -f "$PD_ROOT/etc/os-release" ] || proot-distro install ubuntu
  proot-distro login ubuntu --shared-tmp -- env DEBIAN_FRONTEND=noninteractive UFASPROXY_TERMUX_PROOT=1 sh -eu "/tmp/$(basename "$INNER")"
  rm -f "$INNER"
  cat > "$HOME/start-ufasproxy-agent.sh" <<'UFP_START'
#!/usr/bin/env sh
trap 'command -v termux-wake-unlock >/dev/null 2>&1 && termux-wake-unlock || true' EXIT INT TERM
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true
while true; do
  proot-distro login ubuntu -- env UFASPROXY_TERMUX_PROOT=1 /opt/ufasproxy/.venv/bin/python /opt/ufasproxy/agent.py || rc=$?
  rc=${{rc:-0}}
  [ "$rc" -eq 42 ] && continue
  break
done
UFP_START
  chmod 700 "$HOME/start-ufasproxy-agent.sh"
  echo "[OK] Termux ready! Start agent: ~/start-ufasproxy-agent.sh"
  exit 0
fi
sh -eu "$INNER"
"""


def _ps_quote(val: str) -> str:
    return "'" + (val or "").replace("'", "''") + "'"


def _render_bootstrap_windows_body(
    induk_url: str,
    vps_id: str,
    token: str,
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git",
    pointer_url: str = "",
    ufasproxy_url: str = "",
    ufasproxy_token: str = "",
) -> str:
    for lbl, v in (
        ("induk_url", induk_url),
        ("vps_id", vps_id),
        ("token", token),
        ("repo_url", repo_url),
        ("pointer_url", pointer_url),
        ("ufasproxy_url", ufasproxy_url),
        ("ufasproxy_token", ufasproxy_token),
    ):
        if any(c in (v or "") for c in ("\n", "\r", "\x00")):
            raise ValueError(f"Invalid control characters in {lbl}")
    env_set = [
        f"$env:VPS_ID={_ps_quote(vps_id)}",
        f"$env:INDUK_URL={_ps_quote(induk_url)}",
        f"$env:AGENT_TOKEN={_ps_quote(token)}",
    ]
    if pointer_url.strip():
        env_set.append(f"$env:INDUK_POINTER_URL={_ps_quote(pointer_url.strip())}")
    if ufasproxy_url.strip():
        env_set.append(f"$env:UFASPROXY_URL={_ps_quote(ufasproxy_url.strip())}")
    if ufasproxy_token.strip():
        env_set.append(f"$env:UFASPROXY_TOKEN={_ps_quote(ufasproxy_token.strip())}")
    return (
        "if(-not(Get-Command git -EA SilentlyContinue)){Write-Error 'git missing: winget install Git.Git';exit 1}\n"
        "$env:GIT_TERMINAL_PROMPT='0'\n"
        "$wd=if((Test-Path '.\\agent.py')-and(Test-Path '.\\.git')){(Get-Location).Path}else{Join-Path $env:USERPROFILE 'ufasproxy'}\n"
        "$wds=$wd.Replace('\\','/')\n"
        f"if(-not(Test-Path(Join-Path $wd '.git'))){{if(Test-Path $wd){{Remove-Item -Recurse -Force $wd}};& git clone -- {_ps_quote(repo_url)} $wd;if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}}}}else{{& git -c \"safe.directory=$wds\" -C $wd pull --ff-only;if($LASTEXITCODE -ne 0){{Write-Warning 'git pull failed (offline?); continuing with existing checkout';$global:LASTEXITCODE=0}}}}\n"
        + ";".join(env_set) + "\n"
        "& (Join-Path $wd 'install.ps1') -StartAgent\n"
    )


def render_bootstrap_script(
    induk_url: str,
    vps_id: str,
    token: str,
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git",
    pointer_url: str = "",
    ufasproxy_url: str = "",
    ufasproxy_token: str = "",
    tg_token: str = "",
    tg_chat_id: str = "",
) -> str:
    """Render a shell-agnostic (Linux / Android Termux) single-line bootstrap command."""
    body = _render_bootstrap_body(
        induk_url, vps_id, token, repo_url, pointer_url, ufasproxy_url, ufasproxy_token,
        tg_token=tg_token, tg_chat_id=tg_chat_id,
    )
    b64 = base64.b64encode(body.encode("utf-8")).decode("ascii")
    return f"printf %s {b64} | base64 -d | sh"


def render_bootstrap_windows(
    induk_url: str,
    vps_id: str,
    token: str,
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git",
    pointer_url: str = "",
    ufasproxy_url: str = "",
    ufasproxy_token: str = "",
) -> str:
    """Render a single-line Windows CMD & PowerShell bootstrap command (-EncodedCommand)."""
    body = _render_bootstrap_windows_body(
        induk_url, vps_id, token, repo_url, pointer_url, ufasproxy_url, ufasproxy_token,
    )
    b64 = base64.b64encode(body.encode("utf-16-le")).decode("ascii")
    return f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {b64}"


SSH_BOOT_WAIT_S = 60.0
SSH_RETRY_INTERVAL_S = 3.0


def _has_known_host_entry(known_hosts_path: str, host_tag: str) -> bool:
    if not os.path.isfile(known_hosts_path):
        return False
    try:
        return any(
            ln.strip() and not ln.lstrip().startswith("#") and host_tag in ln.split(None, 1)[0].split(",")
            for ln in open(known_hosts_path, encoding="utf-8", errors="ignore")
        )
    except OSError:
        return False


async def _ssh_connect_with_retry(
    conn_kw: dict,
    log_fn: Callable[[str], Awaitable[None]],
    log_prefix: str,
):
    import asyncssh

    deadline = time.monotonic() + SSH_BOOT_WAIT_S
    last_log = -999.0
    perm_retries = 0
    retryable = (ConnectionRefusedError, TimeoutError, asyncio.TimeoutError, OSError, asyncssh.DisconnectError, asyncssh.ConnectionLost)
    while True:
        try:
            return await asyncssh.connect(**conn_kw)
        except asyncssh.PermissionDenied:
            if conn_kw.get("client_keys") and perm_retries < 3 and time.monotonic() < deadline:
                perm_retries += 1
                await log_fn(f"[{log_prefix}] SSH key not ready yet (cloud-init), retrying...")
                await asyncio.sleep(SSH_RETRY_INTERVAL_S)
                continue
            raise
        except retryable:
            now = time.monotonic()
            if now >= deadline:
                raise
            if now - last_log >= 12.0:
                last_log = now
                await log_fn(f"[{log_prefix}] Waiting for SSH on {conn_kw.get('host')}:{conn_kw.get('port')} (booting)...")
            await asyncio.sleep(SSH_RETRY_INTERVAL_S)


async def _prepare_ssh_conn_kw(
    host: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    known_hosts_path: str,
    log_fn: Callable[[str], Awaitable[None]],
    log_prefix: str,
) -> tuple[dict, str, str, int]:
    import asyncssh

    host = (host or "").strip()
    username = (username or "root").strip() or "root"
    ssh_port = int(port or 22)
    kh_arg: object = None
    if known_hosts_path:
        host_tag = host if ssh_port == 22 else f"[{host}]:{ssh_port}"
        if not _has_known_host_entry(known_hosts_path, host_tag):
            deadline = time.monotonic() + SSH_BOOT_WAIT_S
            last_log = -999.0
            retryable = (ConnectionRefusedError, TimeoutError, asyncio.TimeoutError, OSError, asyncssh.DisconnectError, asyncssh.ConnectionLost)
            while True:
                try:
                    srv_key = await asyncio.wait_for(asyncssh.get_server_host_key(host, port=ssh_port), timeout=10.0)
                    break
                except retryable:
                    now = time.monotonic()
                    if now >= deadline:
                        raise
                    if now - last_log >= 12.0:
                        last_log = now
                        await log_fn(f"[{log_prefix}] Waiting for SSH on {host}:{ssh_port} (booting)...")
                    await asyncio.sleep(SSH_RETRY_INTERVAL_S)
            if srv_key is not None and not _has_known_host_entry(known_hosts_path, host_tag):
                os.makedirs(os.path.dirname(os.path.abspath(known_hosts_path)), exist_ok=True)
                with open(known_hosts_path, "a", encoding="utf-8", newline="\n") as khf:
                    khf.write(f"{host_tag} {srv_key.export_public_key('openssh').decode('ascii').strip()}\n")
                if os.name != "nt":
                    try:
                        os.chmod(known_hosts_path, 0o600)
                    except OSError:
                        pass
                await log_fn(f"[{log_prefix}] Pinned SSH host key (TOFU) -> {known_hosts_path}")
        if os.path.isfile(known_hosts_path):
            kh_arg = known_hosts_path

    conn_kw: dict = {
        "host": host,
        "port": ssh_port,
        "username": username,
        "known_hosts": kh_arg,
        "connect_timeout": 20,
        "login_timeout": 30,
    }
    if private_key and private_key.strip():
        conn_kw["client_keys"] = [asyncssh.import_private_key(private_key.replace("\r\n", "\n").strip())]
    elif password:
        conn_kw["password"] = password
        conn_kw["client_keys"] = []
    return conn_kw, host, username, ssh_port


async def _verify_ssh_host(conn, username: str, log_fn: Callable[[str], Awaitable[None]], log_prefix: str) -> tuple[str, str]:
    if username != "root":
        su_res = await conn.run('[ "$(id -u)" -eq 0 ] || sudo -n true', check=False)
        if su_res.exit_status != 0:
            raise RuntimeError(f"User '{username}' requires passwordless sudo (or use root)")
    os_res = await conn.run("cat /etc/os-release", check=False)
    os_tag, pkg_mgr = validate_supported_os_release(os_res.stdout or "")
    await log_fn(f"[{log_prefix}] OS verified: {os_tag} ({pkg_mgr})")
    return os_tag, pkg_mgr


async def provision_via_ssh(
    host: str,
    port: int,
    username: str,
    password: str | None,
    private_key: str | None,
    vps_id: str,
    token: str,
    induk_url: str,
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git",
    pointer_url: str = "",
    ufasproxy_url: str = "",
    ufasproxy_token: str = "",
    tg_token: str = "",
    tg_chat_id: str = "",
    on_log: Callable[[str], Awaitable[None]] | None = None,
    on_ready: Callable[[str, dict], Awaitable[None]] | None = None,
    known_hosts_path: str = "",
) -> dict:
    import asyncssh

    async def _log(msg: str) -> None:
        if on_log is not None:
            await on_log(msg)

    conn_kw, host, username, _ = await _prepare_ssh_conn_kw(
        host, port, username, password, private_key, known_hosts_path, _log, vps_id,
    )
    await _log(f"[{vps_id}] Connecting SSH {username}@{host}:{port}...")
    async with await _ssh_connect_with_retry(conn_kw, _log, vps_id) as conn:
        os_tag, _ = await _verify_ssh_host(conn, username, _log, vps_id)
        if on_ready is not None:
            await on_ready(os_tag, {})

        use_sftp_bundle = os.environ.get("UFASPROXY_SFTP_DEPLOY", "").strip() == "1"
        code_tar = _pack_sftp_code_tar(_resolve_repo_dir(), _SFTP_CLIENT_CODE_PATHS) if use_sftp_bundle else ""
        try:
            if code_tar:
                await _log(f"[{vps_id}] Uploading client code bundle via SFTP...")
                async with conn.start_sftp_client() as sftp:
                    await sftp.put(code_tar, "/tmp/ufasproxy_code.tar.gz")
                    await sftp.chmod("/tmp/ufasproxy_code.tar.gz", 0o600)
            script = _render_bootstrap_body(
                induk_url, vps_id, token, repo_url, pointer_url, ufasproxy_url, ufasproxy_token,
                tg_token=tg_token, tg_chat_id=tg_chat_id,
            )
            await _log(f"[{vps_id}] Installing ufasproxy client + agent...")
            proc = await conn.create_process("sh -s", input=script, stderr=asyncssh.STDOUT)
            async for line in proc.stdout:
                await _log(f"[{vps_id}] {line.rstrip()}")
            res = await proc.wait()
            if res.exit_status != 0:
                raise RuntimeError(f"Provision failed (exit {res.exit_status})")
            await _log(f"[{vps_id}] Provision complete ✓")
            return {"os_info": os_tag}
        finally:
            if code_tar and os.path.isfile(code_tar):
                try:
                    os.unlink(code_tar)
                except OSError:
                    pass


_SAFE_HOST_PAT = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")


def _validate_gw_inputs(
    host: str,
    backup_tar_path: str,
    induk_ip: str,
    api_port: int,
    max_slots: int,
    gw_token: str = "",
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git",
) -> tuple[str, str, int, int]:
    clean_host = (host or "").strip()
    if not clean_host or not _SAFE_HOST_PAT.fullmatch(clean_host) or clean_host.startswith("-"):
        raise ValueError("Invalid gateway host")
    if not backup_tar_path or not os.path.isfile(backup_tar_path):
        raise FileNotFoundError("Gateway backup archive not found")
    port_i = int(api_port)
    if not (1025 <= port_i <= 65535):
        raise ValueError("api_port must be 1025..65535")
    slots_i = int(max_slots)
    if not (1 <= slots_i <= 300):
        raise ValueError("max_slots must be 1..300")
    clean_induk = (induk_ip or "").strip()
    if clean_induk:
        clean_induk = str(ipaddress.ip_address(clean_induk))
    if gw_token and any(ch.isspace() or ord(ch) < 32 for ch in gw_token):
        raise ValueError("Invalid gateway token")
    clean_repo = (repo_url or "").strip()
    if not clean_repo.startswith(("https://", "http://")) or any(ch.isspace() or ord(ch) < 32 for ch in clean_repo):
        raise ValueError("Invalid repo_url")
    return clean_host, clean_induk, port_i, slots_i


def _render_gateway_setup_script(
    host: str,
    ssh_port: int,
    induk_ip: str,
    api_port: int,
    max_slots: int,
    gw_token: str,
    repo_url: str,
) -> str:
    q = shlex.quote
    return "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"export GW_HOST={q(host)}",
        f"SSH_PORT={int(ssh_port)}",
        f"INDUK_IP={q(induk_ip)}",
        f"export API_PORT={int(api_port)}",
        f"export MAX_SLOTS={int(max_slots)}",
        f"GW_TOK_OVR={q(gw_token)}",
        f"REPO_URL={q(repo_url)}",
        'TAR_PATH="/tmp/ufasvpn_gw_restore.tar.gz"',
        'CODE_TAR_PATH="/tmp/ufasproxy_code.tar.gz"',
        'trap \'rm -f "$TAR_PATH" "$CODE_TAR_PATH"\' EXIT',
        'echo "[gw] Installing gateway packages (openvpn, microsocks, ufw, fail2ban)..."',
        "if command -v apt-get >/dev/null 2>&1; then",
        "  export DEBIAN_FRONTEND=noninteractive",
        "  _apt_ok=0",
        "  for _ in $(seq 1 36); do",
        "    if apt-get -o DPkg::Lock::Timeout=120 update -qq && \\",
        "       apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends git python3 curl ca-certificates openssl openvpn microsocks ufw fail2ban iproute2; then",
        "      _apt_ok=1",
        "      break",
        "    fi",
        '    echo "[gw] Waiting for apt lock..."',
        "    sleep 5",
        "  done",
        '  [ "$_apt_ok" -eq 1 ] || exit 100',
        "elif command -v dnf >/dev/null 2>&1; then",
        "  dnf install -y git python3 curl ca-certificates openssl openvpn ufw fail2ban iproute",
        "  dnf install -y microsocks || true",
        "elif command -v pacman >/dev/null 2>&1; then",
        "  pacman -Sy --noconfirm --needed git python curl ca-certificates openssl openvpn ufw fail2ban iproute2",
        "  pacman -Sy --noconfirm --needed microsocks || true",
        "else",
        '  echo "[!] Unsupported package manager for gateway" >&2; exit 1',
        "fi",
        'if [ -s "$CODE_TAR_PATH" ]; then',
        '  echo "[gw] Syncing /root/ufasproxy + /root/ufasvpn from SFTP bundles..."',
        '  tar -xzpf "$TAR_PATH" -C / --no-same-owner',
        '  mkdir -p /root/ufasvpn /root/ufasproxy',
        '  tar -xzf "$CODE_TAR_PATH" -C /root/ufasproxy --no-same-owner',
        '  rm -f "$CODE_TAR_PATH"',
        'else',
        '  echo "[gw] Syncing /root/ufasproxy repo..."',
        '  if [ ! -d /root/ufasproxy/.git ]; then',
        '    rm -rf /root/ufasproxy',
        '    git clone --depth 1 -- "$REPO_URL" /root/ufasproxy',
        '  else',
        '    git -C /root/ufasproxy fetch --depth 1 origin main && git -C /root/ufasproxy reset --hard FETCH_HEAD',
        '  fi',
        '  echo "[gw] Restoring /root/ufasvpn, token.env, and service from backup..."',
        '  tar -xzpf "$TAR_PATH" -C / --no-same-owner',
        '  mkdir -p /root/ufasvpn /root/ufasproxy',
        'fi',
        'if [ -n "$GW_TOK_OVR" ]; then',
        '  printf "UFASPROXY_TOKEN=%s\\n" "$GW_TOK_OVR" > /root/ufasproxy/token.env',
        'elif [ ! -s /root/ufasproxy/token.env ] || ! grep -q "^UFASPROXY_TOKEN=." /root/ufasproxy/token.env; then',
        '  GEN_TOK=$(openssl rand -base64 24 | tr "+/" "-_" | tr -d "=")',
        '  printf "UFASPROXY_TOKEN=%s\\n" "$GEN_TOK" > /root/ufasproxy/token.env',
        "fi",
        "chmod 600 /root/ufasproxy/token.env",
        "python3 - <<'PYSVC'",
        "import glob, os, re, shlex",
        "svc = '/etc/systemd/system/ufasproxy.service'",
        "host = os.environ.get('GW_HOST', '')",
        "api_port = int(os.environ.get('API_PORT', '8080'))",
        "max_slots = int(os.environ.get('MAX_SLOTS', '80'))",
        "raw = open(svc, encoding='utf-8').read() if os.path.isfile(svc) else ''",
        "def _discover_ovpn_dirs():",
        "    dirs = [",
        "        d for d in sorted(glob.glob('/root/ufasvpn/*'))",
        "        if os.path.isdir(d) and not os.path.basename(d).startswith('_archived_')",
        "        and os.path.isfile(os.path.join(d, 'auth.txt')) and glob.glob(os.path.join(d, '*.ovpn'))",
        "    ]",
        "    has_paid_proton = any('proton' in os.path.basename(d).lower() and 'free' not in os.path.basename(d).lower() for d in dirs)",
        "    if has_paid_proton:",
        "        dirs = [d for d in dirs if 'proton-free' not in os.path.basename(d).lower() and 'proton_free' not in os.path.basename(d).lower()]",
        "    return dirs or ['/root/ufasvpn']",
        "if 'ExecStart=' in raw and 'server.py' in raw:",
        "    lines = []",
        "    for ln in raw.splitlines():",
        "        if ln.startswith('ExecStart='):",
        "            for flg, val in (('--public-ip', host), ('--port', str(api_port)), ('--max-slots', str(max_slots))):",
        "                if re.search(rf'{re.escape(flg)}\\s+\\S+', ln):",
        "                    ln = re.sub(rf'({re.escape(flg)}\\s+)\\S+', lambda m: m.group(1) + shlex.quote(val), ln, count=1)",
        "                else:",
        "                    ln = f'{ln} {flg} {shlex.quote(val)}'",
        "        lines.append(ln)",
        "    out = '\\n'.join(lines) + '\\n'",
        "else:",
        "    ovpns = '--ovpn-dir ' + ' '.join(shlex.quote(d) for d in _discover_ovpn_dirs())",
        "    out = (",
        "        '[Unit]\\nDescription=ufasproxy VPN Gateway\\nAfter=network-online.target\\nWants=network-online.target\\n\\n'",
        "        '[Service]\\nType=simple\\nWorkingDirectory=/root/ufasproxy\\n'",
        "        'EnvironmentFile=/root/ufasproxy/token.env\\n'",
        "        f'ExecStart=/usr/bin/python3 /root/ufasproxy/server.py {ovpns} --udp-only --host 0.0.0.0 --port {api_port} --base-proxy-port 20001 --max-slots {max_slots} --public-ip {shlex.quote(host)} --ttl-s 420 --no-tg\\n'",
        "        'LimitNOFILE=65536\\nRestart=always\\nRestartSec=3\\n\\n[Install]\\nWantedBy=multi-user.target\\n'",
        "    )",
        "open(svc, 'w', encoding='utf-8').write(out)",
        "PYSVC",
        'echo "[gw] Applying SSH, fail2ban, sysctl, and UFW hardening..."',
        'if [ -f /root/ufasproxy/scripts/login-notify.sh ]; then',
        '  install -m 755 /root/ufasproxy/scripts/login-notify.sh /usr/local/bin/ufas-login-notify',
        '  printf \'%s\\n\' \'[ -n "${SSH_CONNECTION:-}" ] && /usr/local/bin/ufas-login-notify >/dev/null 2>&1 || true\' > /etc/profile.d/ufas-login-notify.sh',
        '  chmod 644 /etc/profile.d/ufas-login-notify.sh',
        "fi",
        "mkdir -p /etc/ssh/sshd_config.d /etc/fail2ban/jail.d /etc/sysctl.d",
        'printf "MaxAuthTries 3\\nLoginGraceTime 20\\n" > /etc/ssh/sshd_config.d/99-ufas-hardening.conf',
        "systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true",
        'printf "[sshd]\\nenabled = true\\nmaxretry = 5\\nbantime = 3600\\nfindtime = 600\\n" > /etc/fail2ban/jail.d/sshd-ufas.conf',
        "systemctl enable --now fail2ban >/dev/null 2>&1 || true",
        "systemctl restart fail2ban >/dev/null 2>&1 || true",
        'printf "net.ipv4.tcp_syncookies = 1\\nnet.ipv4.conf.all.rp_filter = 1\\nnet.ipv4.tcp_max_syn_backlog = 2048\\n" > /etc/sysctl.d/99-ufas-ddos.conf',
        "sysctl --system >/dev/null 2>&1 || true",
        "SOCKS_END=$((20000 + MAX_SLOTS))",
        "ufw --force reset >/dev/null",
        "ufw default deny incoming >/dev/null",
        "ufw default allow outgoing >/dev/null",
        'ufw limit "${SSH_PORT}/tcp" >/dev/null',
        'ufw allow "20001:${SOCKS_END}/tcp" >/dev/null',
        'if [ -n "$INDUK_IP" ]; then',
        '  ufw allow from "$INDUK_IP" to any port "$API_PORT" proto tcp >/dev/null',
        "else",
        '  ufw allow "${API_PORT}/tcp" >/dev/null',
        "fi",
        "ufw --force enable >/dev/null",
        'echo "[gw] Starting ufasproxy.service and waiting for /status..."',
        "systemctl daemon-reload",
        "systemctl enable ufasproxy >/dev/null",
        "[ -f /etc/systemd/system/ufasproxy-expire.timer ] && systemctl enable --now ufasproxy-expire.timer >/dev/null 2>&1 || true",
        "[ -f /etc/systemd/system/ufasvpn-update.timer ] && systemctl enable --now ufasvpn-update.timer >/dev/null 2>&1 || true",
        "systemctl restart ufasproxy",
        'LOCAL_TOK=$(grep -m1 "^UFASPROXY_TOKEN=" /root/ufasproxy/token.env | cut -d= -f2- | tr -d "\\"\'\\r\\n")',
        "READY=0",
        "for _ in $(seq 1 30); do",
        '  if curl -fsS --max-time 2 -H "Authorization: Bearer $LOCAL_TOK" "http://127.0.0.1:${API_PORT}/status" >/dev/null 2>&1; then',
        "    READY=1; break",
        "  fi",
        "  sleep 1",
        "done",
        '[ "$READY" -eq 1 ] || { journalctl -u ufasproxy -n 25 --no-pager >&2 || true; echo "[!] ufasproxy failed /status health check" >&2; exit 1; }',
        'echo "[gw] Gateway /status ready on :${API_PORT} ✓"',
    ])


async def provision_gateway_via_ssh(
    host: str,
    port: int = 22,
    username: str = "root",
    password: str | None = None,
    private_key: str | None = None,
    *,
    backup_tar_path: str,
    induk_ip: str = "",
    api_port: int = 8080,
    max_slots: int = 80,
    gw_token: str = "",
    repo_url: str = "https://github.com/lilvoda/ufasproxy.git",
    on_log: Callable[[str], Awaitable[None]] | None = None,
    known_hosts_path: str = "",
) -> dict:
    import asyncssh

    async def _log(msg: str) -> None:
        if on_log is not None:
            await on_log(msg)

    clean_host, clean_induk, port_i, slots_i = _validate_gw_inputs(
        host, backup_tar_path, induk_ip, api_port, max_slots, gw_token=gw_token, repo_url=repo_url,
    )
    conn_kw, clean_host, username, ssh_port = await _prepare_ssh_conn_kw(
        clean_host, port, username, password, private_key, known_hosts_path, _log, "vpn-gateway",
    )
    await _log(f"[vpn-gateway] Connecting SSH {username}@{clean_host}:{ssh_port}...")
    async with await _ssh_connect_with_retry(conn_kw, _log, "vpn-gateway") as conn:
        os_tag, _ = await _verify_ssh_host(conn, username, _log, "vpn-gateway")
        await _log("[vpn-gateway] Uploading gateway backup via SFTP...")
        use_sftp_bundle = os.environ.get("UFASPROXY_SFTP_DEPLOY", "").strip() == "1"
        code_tar = _pack_sftp_code_tar(_resolve_repo_dir(), _SFTP_GW_CODE_PATHS) if use_sftp_bundle else ""
        try:
            async with conn.start_sftp_client() as sftp:
                await sftp.put(backup_tar_path, "/tmp/ufasvpn_gw_restore.tar.gz")
                await sftp.chmod("/tmp/ufasvpn_gw_restore.tar.gz", 0o600)
                if code_tar:
                    await sftp.put(code_tar, "/tmp/ufasproxy_code.tar.gz")
                    await sftp.chmod("/tmp/ufasproxy_code.tar.gz", 0o600)
        finally:
            if code_tar and os.path.isfile(code_tar):
                try:
                    os.unlink(code_tar)
                except OSError:
                    pass

        script = _render_gateway_setup_script(
            clean_host, ssh_port, clean_induk, port_i, slots_i, gw_token, repo_url,
        )
        run_cmd = "sudo -n bash -s" if username != "root" else "bash -s"
        proc = await conn.create_process(run_cmd, input=script, stderr=asyncssh.STDOUT)
        async for line in proc.stdout:
            await _log(f"[vpn-gateway] {line.rstrip()}")
        res = await proc.wait()
        if res.exit_status != 0:
            raise RuntimeError(f"Gateway provision failed (exit {res.exit_status})")

        tok_cmd = (
            "sudo -n grep -m1 '^UFASPROXY_TOKEN=' /root/ufasproxy/token.env"
            if username != "root"
            else "grep -m1 '^UFASPROXY_TOKEN=' /root/ufasproxy/token.env"
        )
        tok_res = await conn.run(tok_cmd, check=False)
        resolved_tok = ""
        for ln in (tok_res.stdout or "").splitlines():
            if ln.startswith("UFASPROXY_TOKEN="):
                resolved_tok = ln.split("=", 1)[1].strip().strip('"').strip("'")
                break
        if not resolved_tok:
            raise RuntimeError("Gateway provisioned but UFASPROXY_TOKEN missing in /root/ufasproxy/token.env")
        url_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
        return {
            "gateway_url": f"http://{url_host}:{port_i}",
            "gateway_token": resolved_tok,
            "os_info": os_tag,
        }
