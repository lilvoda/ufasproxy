#!/usr/bin/env python3
"""Interactive VPN OpenVPN-credential extractor using CloakBrowser 0.6.5.

Supports NordVPN, ProtonVPN, CyberGhost, and Surfshark accounts from a list
(`provider|email|password` or `email:password` with `--provider`).
Never bypasses CAPTCHA/OTP: opens a visible CloakBrowser 0.6.5 window so you
can complete any human check or email OTP cleanly before extracting and
optionally uploading to Induk (`/api/v1/vpn/gateway/auths/add`).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    login_url: str
    cred_url: str
    cred_match: str
    default_expire_days: float
    needs_zip: bool = False


PROVIDERS: dict[str, ProviderSpec] = {
    "nord": ProviderSpec(
        name="nord",
        login_url="https://my.nordaccount.com/",
        cred_url="https://my.nordaccount.com/dashboard/nordvpn/manual-configuration/service-credentials/",
        cred_match="service-credentials",
        default_expire_days=3.0,
    ),
    "proton": ProviderSpec(
        name="proton",
        login_url="https://account.protonvpn.com/login",
        cred_url="https://account.protonvpn.com/account",
        cred_match="/account",
        default_expire_days=0.0,
    ),
    "cyberghost": ProviderSpec(
        name="cyberghost",
        login_url="https://my.cyberghostvpn.com/login",
        cred_url="https://my.cyberghostvpn.com/download-hub/other/add-other",
        cred_match="download-hub",
        default_expire_days=3.0,
        needs_zip=True,
    ),
    "surfshark": ProviderSpec(
        name="surfshark",
        login_url="https://my.surfshark.com/",
        cred_url="https://my.surfshark.com/vpn/manual-setup/main/openvpn",
        cred_match="manual-setup",
        default_expire_days=7.0,
    ),
}

_PROVIDER_ALIASES = {
    "nord": "nord",
    "nordvpn": "nord",
    "proton": "proton",
    "protonvpn": "proton",
    "cg": "cyberghost",
    "cyberghost": "cyberghost",
    "ss": "surfshark",
    "surfshark": "surfshark",
}

_IGNORE_TOKENS = {
    "username", "password", "copy", "show", "hide", "generate", "reset",
    "credentials", "openvpn", "ikev2", "manual", "setup", "service",
    "email", "account", "copied", "confirm", "revoke",
}


def parse_accounts(raw_text: str, default_provider: str = "") -> list[tuple[str, str, str]]:
    """Parse `provider|email|password` or `email:password` lines cleanly."""
    def_prov = _PROVIDER_ALIASES.get(default_provider.strip().lower(), "")
    out: list[tuple[str, str, str]] = []
    for raw in raw_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "|" in line:
            parts = [p.strip() for p in line.split("|")]
        elif "\t" in line:
            parts = [p.strip() for p in line.split("\t")]
        else:
            parts = [p.strip() for p in line.split(":")]

        if len(parts) >= 3 and parts[0].lower() in _PROVIDER_ALIASES:
            prov = _PROVIDER_ALIASES[parts[0].lower()]
            email, pwd = parts[1], "|".join(parts[2:]) if "|" in line else ":".join(parts[2:])
        elif len(parts) >= 2 and def_prov:
            prov = def_prov
            email = parts[0]
            sep = "|" if "|" in line else ("\t" if "\t" in line else ":")
            pwd = sep.join(parts[1:])
        else:
            continue
        if email and pwd:
            out.append((prov, email, pwd))
    return out


def extract_credentials_from_text(provider: str, text: str, inputs: list[str] | None = None) -> tuple[str, str]:
    """Best-effort OpenVPN/service username+password extraction from visible DOM text and input values."""
    prov = _PROVIDER_ALIASES.get(provider.lower(), provider.lower())
    cand_inputs = [v.strip() for v in (inputs or []) if v and "@" not in v and len(v.strip()) >= 8]

    patterns = {
        "nord": [
            r"(?:Service\s+credentials|Username)[^\n:]*[:\s]+([A-Za-z0-9]{16,32})\s+Password[^\n:]*[:\s]+([A-Za-z0-9]{16,32})",
            r"Username\s*\n+\s*([A-Za-z0-9]{16,32})\s*\n+.*?Password\s*\n+\s*([A-Za-z0-9]{16,32})",
        ],
        "proton": [
            r"(?:OpenVPN\s*/\s*IKEv2\s+username|Username)\s*\n+\s*([A-Za-z0-9]{12,32})\s*\n+.*?Password\s*\n+\s*([A-Za-z0-9]{16,40})",
        ],
        "cyberghost": [
            r"(?:User\s*Name|Username)\s*[:\n]+\s*([A-Za-z0-9_-]{6,32})\s*\n+.*?Password\s*[:\n]+\s*([^\s\*•]{8,40})",
        ],
        "surfshark": [
            r"(?:Username|Service\s+credentials)\s*[:\n]+\s*([A-Za-z0-9]{16,36})\s*\n+.*?Password\s*[:\n]+\s*([A-Za-z0-9]{16,36})",
        ],
    }
    for pat in patterns.get(prov, []):
        m = re.search(pat, text or "", flags=re.I | re.S)
        if m:
            u, p = m.group(1).strip(), m.group(2).strip()
            if u.lower() not in _IGNORE_TOKENS and p.lower() not in _IGNORE_TOKENS and set(p) != {"*"}:
                return u, p

    # Fallback: NordVPN/Surfshark/Proton typically render 24-32 char alphanumeric pairs consecutively.
    tokens = [
        t for t in re.findall(r"\b[A-Za-z0-9]{16,36}\b", text or "")
        if t.lower() not in _IGNORE_TOKENS and not t.isdigit()
    ]
    if len(tokens) >= 2:
        return tokens[0], tokens[1]
    if len(cand_inputs) >= 2:
        return cand_inputs[0], cand_inputs[1]
    if len(cand_inputs) == 1 and tokens:
        return tokens[0], cand_inputs[0]
    return "", ""


def _resolve_cloak_cache() -> None:
    if os.environ.get("CLOAKBROWSER_CACHE_DIR"):
        return
    home_cache = os.path.join(os.path.expanduser("~"), ".cloakbrowser")
    if os.path.isdir(home_cache):
        os.environ["CLOAKBROWSER_CACHE_DIR"] = home_cache


def upload_to_induk(
    induk_url: str,
    api_key: str,
    provider: str,
    username: str,
    password: str,
    expire_days: float,
    ovpn_zip_path: str = "",
) -> dict[str, Any]:
    """Push extracted credentials to Induk `/api/v1/vpn/gateway/auths/add`."""
    payload: dict[str, Any] = {
        "provider": provider,
        "username": username,
        "password": password,
        "expire_days": float(expire_days),
    }
    if ovpn_zip_path and os.path.isfile(ovpn_zip_path):
        raw = open(ovpn_zip_path, "rb").read()
        payload["ovpn_zip_b64"] = base64.b64encode(raw).decode("ascii")
    req = urllib.request.Request(
        f"{induk_url.rstrip('/')}/api/v1/vpn/gateway/auths/add",
        data=json.dumps(payload).encode("utf-8"),
        headers={"X-Api-Key": api_key, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=40.0) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        raise RuntimeError(f"Induk HTTP {exc.code}: {body[:200]}") from exc


def save_local_record(
    out_dir: str,
    provider: str,
    email: str,
    ovpn_user: str,
    ovpn_pass: str,
    expire_days: float,
    ovpn_zip_path: str = "",
) -> dict[str, Any]:
    """Write local `extracted_auths.{jsonl,txt}` and `vpns-<provider>_<slug>/auth.txt`."""
    os.makedirs(out_dir, exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "_", email.split("@", 1)[0].lower()).strip("_")[:24] or "acc"
    folder = os.path.join(out_dir, f"vpns-{provider}_{slug}")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "auth.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{ovpn_user}\n{ovpn_pass}\n")

    rec = {
        "provider": provider,
        "email": email,
        "username": ovpn_user,
        "password": ovpn_pass,
        "expire_days": expire_days,
        "ovpn_zip_path": ovpn_zip_path,
        "auth_dir": folder,
    }
    with open(os.path.join(out_dir, "extracted_auths.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    with open(os.path.join(out_dir, "extracted_auths.txt"), "a", encoding="utf-8") as fh:
        fh.write(f"{provider}|{ovpn_user}|{ovpn_pass}|{email}|{expire_days}\n")
    return rec


def _try_autofill(page: Any, email: str, password: str) -> None:
    """Fill visible email/password inputs best-effort without submitting if 2-step or CAPTCHA is active."""
    email_sels = [
        'input[type="email"]',
        'input[name="email"]',
        'input[name="username"]',
        'input[id*="email" i]',
        'input[id*="username" i]',
    ]
    for sel in email_sels:
        loc = page.locator(sel).first
        try:
            if loc.count() > 0 and loc.is_visible(timeout=800):
                loc.fill(email)
                break
        except Exception:
            continue

    pw_loc = page.locator('input[type="password"]').first
    try:
        if pw_loc.count() > 0 and pw_loc.is_visible(timeout=800):
            pw_loc.fill(password)
    except Exception:
        pass


def _read_page_candidates(page: Any) -> tuple[str, list[str]]:
    text = page.evaluate("() => document.body ? document.body.innerText : ''") or ""
    inputs = page.evaluate(
        "() => Array.from(document.querySelectorAll('input, textarea, code, pre')).map(e => (e.value || e.textContent || '').trim()).filter(Boolean)"
    ) or []
    return text, inputs


def extract_one_account(
    browser: Any,
    spec: ProviderSpec,
    email: str,
    password: str,
    out_dir: str,
    open_webmail: bool = True,
    expire_days: float | None = None,
) -> tuple[str, str, str]:
    """Run one clean isolated CloakBrowser context to extract OpenVPN user/pass."""
    ctx = browser.new_context(accept_downloads=True)
    downloaded_zip = ""
    try:
        page = ctx.new_page()
        dl_dir = os.path.join(out_dir, "_downloads")
        os.makedirs(dl_dir, exist_ok=True)

        def _on_download(dl: Any) -> None:
            nonlocal downloaded_zip
            target = os.path.join(dl_dir, f"{spec.name}_{dl.suggested_filename}")
            try:
                dl.save_as(target)
                downloaded_zip = target
                print(f"  [download] Saved -> {target}")
            except Exception as exc:
                print(f"  [download] Failed: {exc}")

        page.on("download", _on_download)
        print(f"\n[{spec.name.upper()}] Opening {spec.login_url} for {email}")
        page.goto(spec.login_url, wait_until="domcontentloaded", timeout=45_000)
        page.wait_for_timeout(1500)
        _try_autofill(page, email, password)

        if open_webmail and "@" in email and not email.endswith(("@gmail.com", "@outlook.com", "@yahoo.com")):
            mail_tab = ctx.new_page()
            try:
                mail_tab.goto(f"https://generator.email/{email}", wait_until="domcontentloaded", timeout=25_000)
                print(f"  [webmail] Opened https://generator.email/{email} in helper tab")
            except Exception:
                pass
            page.bring_to_front()

        input(
            f"  [action] Complete login / CAPTCHA / OTP in CloakBrowser for {email}.\n"
            f"           Press ENTER here when logged in (script will open {spec.cred_url})..."
        )
        if spec.cred_match not in (page.url or "").lower():
            page.goto(spec.cred_url, wait_until="domcontentloaded", timeout=45_000)
            page.wait_for_timeout(2000)

        if spec.needs_zip:
            input(
                "  [action] On CyberGhost, create/select the OpenVPN device and click Download if needed,\n"
                "           then press ENTER to read credentials..."
            )
        else:
            input("  [action] Make sure credentials are visible (reveal/copy if needed), then press ENTER...")

        text, inputs = _read_page_candidates(page)
        u, p = extract_credentials_from_text(spec.name, text, inputs)
        print(f"  [parsed] username={u or '<not found>'} | password={p or '<not found>'}")

        ovpn_user = input(f"  Confirm OpenVPN username [{u}]: ").strip() or u
        ovpn_pass = input(f"  Confirm OpenVPN password [{p}]: ").strip() or p
        if not ovpn_user or not ovpn_pass:
            raise ValueError(f"Skipped {email}: missing OpenVPN username or password")

        _exp = spec.default_expire_days if expire_days is None else float(expire_days)
        save_local_record(out_dir, spec.name, email, ovpn_user, ovpn_pass, _exp, downloaded_zip)
        return ovpn_user, ovpn_pass, downloaded_zip
    finally:
        ctx.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Extract VPN OpenVPN credentials using CloakBrowser 0.6.5.")
    ap.add_argument("--accounts", required=True, help="Path to accounts file (provider|email|pass or email:pass)")
    ap.add_argument("--provider", default="", choices=("", *PROVIDERS.keys()), help="Default provider when lines omit prefix")
    ap.add_argument("--out-dir", default="extracted_vpn_auths", help="Output directory")
    ap.add_argument("--expire-days", type=float, default=None, help="Override expire_days metadata")
    ap.add_argument("--induk-url", default=os.environ.get("INDUK_URL", "https://veil-store.web.id"), help="Induk base URL")
    ap.add_argument("--api-key", default=os.environ.get("INDUK_API_KEY", ""), help="Induk owner X-Api-Key")
    ap.add_argument("--no-upload", action="store_true", help="Only save locally without uploading to Induk")
    ap.add_argument("--no-webmail", action="store_true", help="Do not auto-open generator.email helper tab")
    args = ap.parse_args(argv)

    raw = open(args.accounts, "r", encoding="utf-8", errors="ignore").read()
    accounts = parse_accounts(raw, default_provider=args.provider)
    if not accounts:
        print("No valid accounts found. Format: provider|email|password (or pass --provider).", file=sys.stderr)
        return 1

    if not args.no_upload and not args.api_key:
        print("[!] Note: --api-key / INDUK_API_KEY not set; saving locally only.", file=sys.stderr)

    _resolve_cloak_cache()
    from cloakbrowser import launch  # CloakBrowser 0.6.5

    with launch(headless=False, humanize=True) as browser:
        for idx, (prov, email, password) in enumerate(accounts, 1):
            spec = PROVIDERS[prov]
            print(f"\n=== [{idx}/{len(accounts)}] {prov.upper()} :: {email} ===")
            try:
                u, p, zip_path = extract_one_account(
                    browser,
                    spec,
                    email,
                    password,
                    args.out_dir,
                    open_webmail=not args.no_webmail,
                    expire_days=args.expire_days,
                )
            except Exception as exc:
                print(f"  [!] Failed/skipped {email}: {exc}", file=sys.stderr)
                continue

            if not args.no_upload and args.api_key:
                exp = spec.default_expire_days if args.expire_days is None else float(args.expire_days)
                try:
                    res = upload_to_induk(args.induk_url, args.api_key, prov, u, p, exp, zip_path)
                    print(f"  [induk] Uploaded OK -> {res.get('dir') or res.get('name') or 'added'}")
                except Exception as exc:
                    print(f"  [!] Induk upload failed (saved locally): {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
