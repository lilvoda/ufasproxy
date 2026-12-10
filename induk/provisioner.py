"""Multi-distro Linux SSH provisioner with auto-benchmark VPS worker sizing."""

from __future__ import annotations

import base64
import shlex
from typing import Awaitable, Callable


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
        raise UnsupportedOSError("Unsupported OS: alpine (musl libc is incompatible with Chromium/CloakBrowser client)")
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


def compute_recommended_workers(cpu_cores: int, ram_mb: int, cpu_ops_per_ms: float) -> dict:
    cores = max(1, int(cpu_cores))
    mem = max(256, int(ram_mb))
    ops = float(cpu_ops_per_ms)
    speed_factor = max(0.6, min(1.5, ops / 180.0))
    ram_cap = max(1, int((mem - 600) // 350))
    cpu_cap = max(1, int(round(cores * speed_factor * 1.5)))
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
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -y
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends bash git curl ca-certificates python3 python3-venv python3-pip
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
trap 'rm -f "$INNER"' EXIT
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
        f"if(-not(Test-Path(Join-Path $wd '.git'))){{if(Test-Path $wd){{Remove-Item -Recurse -Force $wd}};& git clone -- {_ps_quote(repo_url)} $wd;if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}}}}else{{& git -c \"safe.directory=$wds\" -C $wd pull --ff-only;if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}}}}\n"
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
    import os

    async def _log(msg: str) -> None:
        if on_log is not None:
            await on_log(msg)

    host = (host or "").strip()
    username = (username or "root").strip() or "root"
    ssh_port = int(port or 22)
    kh_arg: object = None
    if known_hosts_path:
        host_tag = host if ssh_port == 22 else f"[{host}]:{ssh_port}"
        has_entry = False
        if os.path.isfile(known_hosts_path):
            try:
                has_entry = any(
                    ln.strip() and not ln.lstrip().startswith("#") and host_tag in ln.split(None, 1)[0].split(",")
                    for ln in open(known_hosts_path, encoding="utf-8", errors="ignore")
                )
            except OSError:
                has_entry = False
        if not has_entry:
            srv_key = await asyncssh.get_server_host_key(host, port=ssh_port)
            if srv_key is not None:
                os.makedirs(os.path.dirname(os.path.abspath(known_hosts_path)), exist_ok=True)
                with open(known_hosts_path, "a", encoding="utf-8", newline="\n") as khf:
                    khf.write(f"{host_tag} {srv_key.export_public_key('openssh').decode('ascii').strip()}\n")
                if os.name != "nt":
                    try:
                        os.chmod(known_hosts_path, 0o600)
                    except OSError:
                        pass
                await _log(f"[{vps_id}] Pinned SSH host key (TOFU) -> {known_hosts_path}")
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

    await _log(f"[{vps_id}] Connecting SSH {username}@{host}:{port}...")
    async with asyncssh.connect(**conn_kw) as conn:
        if username != "root":
            su_res = await conn.run("[ \"$(id -u)\" -eq 0 ] || sudo -n true", check=False)
            if su_res.exit_status != 0:
                raise RuntimeError(f"User '{username}' requires passwordless sudo (or use root)")
        os_res = await conn.run("cat /etc/os-release", check=False)
        os_tag, pkg_mgr = validate_supported_os_release(os_res.stdout or "")
        await _log(f"[{vps_id}] OS verified: {os_tag} ({pkg_mgr})")
        if on_ready is not None:
            await on_ready(os_tag, {})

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
