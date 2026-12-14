#!/usr/bin/env python3
"""Build & audit zero-secret client distribution packages (Cython / PyArmor optional)."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

CLIENT_RUNTIME_FILES = (
    "agent.py",
    "old_browser_vpn.py",
    "info.py",
    "devices.txt",
    "install.sh",
    "install.ps1",
    "requirements.txt",
    "scripts/login-notify.sh",
)
COMPILE_TARGETS = ("old_browser_vpn.py", "agent.py", "info.py")
FORBIDDEN_NAMES = {
    "server.py",
    "vault.py",
    "sync_ovpn.py",
    "token.env",
    "gateway.env",
    ".env",
    "agent.env",
    "broker_leases.json",
    "auth.txt",
    ".tg_status_state.json",
    "combo_seen.db",
    "names_db.json",
    ".owner_bootstrap_password",
    ".ui_secret",
}
FORBIDDEN_DIRS = {"induk", "induk_data", "tests", ".git", "vpn_pool"}
FORBIDDEN_EXTS = {".ovpn", ".db", ".db-wal", ".db-shm"}
SECRET_PATTERNS = (
    ("INDUK_PASS assignment", re.compile(r"(?m)^\s*(?:export\s+)?INDUK_PASS\s*=\s*['\"]?(?![\$%<])[^\s'\"#]{4,}")),
    ("UFASPROXY_TOKEN assignment", re.compile(r"(?m)^\s*(?:export\s+)?UFASPROXY_TOKEN\s*=\s*['\"]?(?![\$%<])[A-Za-z0-9._-]{8,}")),
    ("UFASPROXY_TG_TOKEN assignment", re.compile(r"(?m)^\s*(?:export\s+)?UFASPROXY_TG_TOKEN\s*=\s*['\"]?(?![\$%<])\S{8,}")),
    ("TURNSTILE_SECRET_KEY assignment", re.compile(r"(?m)^\s*(?:export\s+)?(?:CF_)?TURNSTILE_SECRET_KEY\s*=\s*['\"]?(?![\$%<])\S{8,}")),
    ("INDUK_GATEWAY_TOKEN assignment", re.compile(r"(?m)^\s*(?:export\s+)?INDUK_GATEWAY_TOKEN\s*=\s*['\"]?(?![\$%<])\S{8,}")),
    ("AGENT_TOKEN assignment", re.compile(r"(?m)^\s*(?:export\s+)?AGENT_TOKEN\s*=\s*['\"]?(?![\$%<])[A-Za-z0-9._-]{16,}")),
    ("INDUK_TG_TOKEN assignment", re.compile(r"(?m)^\s*(?:export\s+)?INDUK_TG_TOKEN\s*=\s*['\"]?(?![\$%<])\S{8,}")),
    ("TG_BOT_TOKEN assignment", re.compile(r"(?m)^\s*(?:export\s+)?TG_BOT_TOKEN\s*=\s*['\"]?(?![\$%<])\S{8,}")),
    ("Legacy fallback password", re.compile(r"adminvoda@")),
    ("Raw Telegram bot token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b")),
    ("Production domain reference", re.compile(r"veil-store\.web\.id", re.I)),
    ("Private SSH key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("Hardcoded server IP", re.compile(r"\b(?:188\.166\.183\.155|43\.128\.98\.125)\b")),
)


def stage_client_dist(repo_root: str | Path, out_dir: str | Path) -> list[Path]:
    """Copy strictly allowlisted client runtime files into out_dir cleanly."""
    src_root = Path(repo_root).resolve()
    dst_root = Path(out_dir).resolve()
    if dst_root.exists():
        shutil.rmtree(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for rel in CLIENT_RUNTIME_FILES:
        src = src_root / rel
        if src.is_file():
            dst = dst_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            copied.append(dst)
    return copied


def compile_cython(out_dir: str | Path, targets: tuple[str, ...] = COMPILE_TARGETS) -> list[Path]:
    """Compile selected client modules to native .so/.pyd binaries and remove raw .py sources."""
    try:
        import Cython  # noqa: F401
    except ImportError as exc:
        raise RuntimeError("Cython is not installed; run `pip install cython setuptools`") from exc
    root = Path(out_dir).resolve()
    src_paths = [root / name for name in targets if (root / name).is_file()]
    if not src_paths:
        raise FileNotFoundError("No target Python modules found in staged client dist")
    setup_code = (
        "from setuptools import setup\n"
        "from Cython.Build import cythonize\n"
        f"setup(ext_modules=cythonize({[str(p) for p in src_paths]!r}, language_level='3'))\n"
    )
    setup_file = root / "_setup_cython_tmp.py"
    setup_file.write_text(setup_code, encoding="utf-8")
    try:
        proc = subprocess.run(
            [sys.executable, str(setup_file), "build_ext", "--inplace"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Cython build failed:\n{proc.stderr or proc.stdout}")
    finally:
        setup_file.unlink(missing_ok=True)
        shutil.rmtree(root / "build", ignore_errors=True)
    built = list(root.glob("*.so")) + list(root.glob("*.pyd"))
    for sp in src_paths:
        sp.unlink(missing_ok=True)
        sp.with_suffix(".c").unlink(missing_ok=True)
    return built


def obfuscate_pyarmor(out_dir: str | Path, targets: tuple[str, ...] = COMPILE_TARGETS) -> None:
    """Obfuscate client entrypoints using PyArmor if installed."""
    exe = shutil.which("pyarmor")
    if not exe:
        raise RuntimeError("pyarmor CLI not installed; run `pip install pyarmor`")
    root = Path(out_dir).resolve()
    src_paths = [str(root / name) for name in targets if (root / name).is_file()]
    if not src_paths:
        raise FileNotFoundError("No target Python modules found for PyArmor")
    proc = subprocess.run([exe, "gen", "-O", str(root), *src_paths], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"PyArmor failed:\n{proc.stderr or proc.stdout}")


def audit_client_dist(out_dir: str | Path) -> list[str]:
    """Scan out_dir for forbidden server files, VPN configs, or leaked secrets."""
    root = Path(out_dir).resolve()
    if not root.is_dir():
        return [f"Missing output directory: {root}"]
    findings: list[str] = []
    for p in root.rglob("*"):
        rel = p.relative_to(root).as_posix()
        top = rel.split("/", 1)[0]
        if top in FORBIDDEN_DIRS or p.name in FORBIDDEN_NAMES:
            findings.append(f"Forbidden path present: {rel}")
            continue
        if p.is_file() and p.suffix.lower() in FORBIDDEN_EXTS:
            findings.append(f"Forbidden file type present: {rel}")
            continue
        if p.is_file():
            try:
                raw = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for label, pat in SECRET_PATTERNS:
                if pat.search(raw):
                    findings.append(f"{label} detected in {rel}")
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build & audit stripped VIP client distribution")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]), help="Source repo root")
    ap.add_argument("--out", default="dist/client", help="Output distribution directory")
    ap.add_argument("--compile", action="store_true", help="Compile client modules with Cython (.so/.pyd)")
    ap.add_argument("--pyarmor", action="store_true", help="Obfuscate client modules with PyArmor")
    ap.add_argument("--audit", action="store_true", help="Run zero-secret audit (enabled by default)")
    ap.add_argument("--no-audit", action="store_true", help="Skip zero-secret audit (not recommended)")
    ns = ap.parse_args(argv)

    copied = stage_client_dist(ns.repo, ns.out)
    print(f"Staged {len(copied)} client file(s) to {Path(ns.out).resolve()}")
    if not ns.no_audit:
        issues = audit_client_dist(ns.out)
        if issues:
            for item in issues:
                print(f"[AUDIT FAIL] {item}", file=sys.stderr)
            return 1
        print("Client dist audit passed (0 issues)")
    if ns.compile:
        built = compile_cython(ns.out)
        print(f"Compiled {len(built)} native module(s)")
    if ns.pyarmor:
        obfuscate_pyarmor(ns.out)
        print("Applied PyArmor obfuscation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
