import base64
from pathlib import Path
import re

from fastapi.testclient import TestClient

from induk.app import create_app
from scripts import build_client_dist as bcd


def _decode_unix_b64(cmd: str) -> str:
    m = re.search(r"printf %s ([A-Za-z0-9+/=]+) \| base64 -d \| sh", cmd)
    assert m, f"Unexpected unix bootstrap format: {cmd[:120]}"
    return base64.b64decode(m.group(1)).decode("utf-8")


def _decode_win_b64(cmd: str) -> str:
    m = re.search(r"-EncodedCommand ([A-Za-z0-9+/=]+)", cmd)
    assert m, f"Unexpected win bootstrap format: {cmd[:120]}"
    return base64.b64decode(m.group(1)).decode("utf-16-le")


def test_vip_bootstrap_zero_owner_secrets_and_quota(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("UFASPROXY_URL", "http://188.166.183.155:8080")
    monkeypatch.setenv("UFASPROXY_TOKEN", "OWNER_GW_SECRET_TOKEN_XYZ")
    monkeypatch.delenv("UFASPROXY_CLIENT_REPO_URL", raising=False)

    app = create_app(
        db_path=str(data_dir / "induk.db"),
        data_dir=str(data_dir),
        password="OwnerPass123!",
        tg_token="9988776655:AAEsecretTelegramBotTokenPattern999",
        tg_chat_id="8339459756",
    )

    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_self", "password": "VipSelfPass1!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_other", "password": "VipOtherPass1!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201

        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_self", "password": "VipSelfPass1!"}).json()["token"]}
        ohdr2 = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_other", "password": "VipOtherPass1!"}).json()["token"]}

        # VIP cannot bootstrap/register VPS themselves -> 403
        assert client.post("/api/v1/vip/vps/bootstrap", json={"vps_id": "vip-denied"}, headers=vhdr).status_code == 403

        # Other user owns occupied-1 (assigned by Owner)
        assert client.post("/api/v1/vps", json={"vps_id": "occupied-1", "owner_user": "vip_other"}, headers=ohdr).status_code == 201
        assert client.post("/api/v1/vip/vps/bootstrap", json={"vps_id": "occupied-1", "owner_user": "vip_self"}, headers=ohdr).status_code == 409

        # Owner registers 4 VPS for vip_self via bootstrap (1 VPS >= 5 VPN -> max_vps=4 for vip20), 5th hits quota -> 403
        boot_resp = None
        for idx in range(1, 5):
            r = client.post(
                "/api/v1/vip/vps/bootstrap",
                json={"vps_id": f"vs-{idx}", "name": f"My VPS {idx}", "owner_user": "vip_self"},
                headers=ohdr,
            )
            assert r.status_code == 200, r.text
            if idx == 1:
                boot_resp = r.json()
        assert client.post("/api/v1/vip/vps/bootstrap", json={"vps_id": "vs-5", "owner_user": "vip_self"}, headers=ohdr).status_code == 403

        assert boot_resp is not None and boot_resp["mode"] == "vip_self_service"
        unix_body = _decode_unix_b64(boot_resp["bootstrap_unix"])
        win_body = _decode_win_b64(boot_resp["bootstrap_win"])

        for body in (unix_body, win_body):
            assert "/api/v1/agent/vpn" in body
            assert "https://github.com/lilvoda/ufas-client.git" in body
            assert "188.166.183.155" not in body
            assert "OWNER_GW_SECRET_TOKEN_XYZ" not in body
            assert "9988776655:AAEsecretTelegramBotTokenPattern999" not in body
            assert "8339459756" not in body

        m_tok = re.search(r"AGENT_TOKEN=([^\s'\";\r\n]+)", unix_body)
        m_u_tok = re.search(r"UFASPROXY_TOKEN=([^\s'\";\r\n]+)", unix_body)
        assert m_tok and m_u_tok and m_tok.group(1) == m_u_tok.group(1)


def test_build_client_dist_stage_and_audit(tmp_path: Path):
    repo_root = Path(__file__).resolve().parents[1]
    out_dir = tmp_path / "dist_client"

    assert bcd.main(["--repo", str(repo_root), "--out", str(out_dir), "--audit"]) == 0
    assert (out_dir / "agent.py").is_file()
    assert (out_dir / "old_browser_vpn.py").is_file()
    assert (out_dir / "devices.txt").is_file()
    assert (out_dir / "scripts" / "login-notify.sh").is_file()
    assert not (out_dir / "server.py").exists()
    assert not (out_dir / "induk").exists()
    assert not (out_dir / "token.env").exists()
    assert bcd.audit_client_dist(out_dir) == []

    # Inject forbidden server file & secret -> audit catches them and exits non-zero
    (out_dir / "server.py").write_text("# secret gateway\n", encoding="utf-8")
    (out_dir / "leak.ovpn").write_text("client\n", encoding="utf-8")
    (out_dir / "cfg.env").write_text("UFASPROXY_TOKEN=superSecretToken123\n", encoding="utf-8")
    findings = bcd.audit_client_dist(out_dir)
    assert len(findings) >= 3, findings


def test_agent_login_alert_relay_and_ratelimit(tmp_path):
    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    sent_msgs: list[str] = []

    async def fake_tg(text: str) -> bool:
        sent_msgs.append(text)
        return True

    app.state.tg_send_html = fake_tg

    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_log", "password": "VipLogPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_log", "password": "VipLogPass123!"}).json()["token"]}
        reg = client.post("/api/v1/vip/vps/bootstrap", json={"vps_id": "v-alert-1", "owner_user": "vip_log"}, headers=ohdr)
        assert reg.status_code == 200
        unix_body = _decode_unix_b64(reg.json()["bootstrap_unix"])
        m_tok = re.search(r"AGENT_TOKEN=([^\s'\";\r\n]+)", unix_body)
        assert m_tok
        ag_hdr = {"Authorization": f"Bearer {m_tok.group(1)}"}

        # Invalid agent token rejected
        assert client.post("/api/v1/agent/login-alert", json={"user": "root"}, headers={"Authorization": "Bearer bad"}).status_code == 401

        # Valid login alert relays escaped HTML to Owner TG
        r1 = client.post(
            "/api/v1/agent/login-alert",
            json={
                "user": "root<test>",
                "tty": "pts/0",
                "rhost": "203.0.113.5",
                "server_ip": "198.51.100.10",
                "server_name": "vip-node-1",
                "geo": "Jakarta, ID, ISP",
                "login_time": "14/12/2026 13:00:00 WIB",
            },
            headers=ag_hdr,
        )
        assert r1.status_code == 200 and r1.json() == {"ok": True, "sent": True}
        assert len(sent_msgs) == 1
        assert "vip_log" in sent_msgs[0] and "v-alert-1" in sent_msgs[0]
        assert "203.0.113.5" in sent_msgs[0] and "root&lt;test&gt;" in sent_msgs[0]

        # Console alert format + per-VPS 10/min flood protection
        for _ in range(9):
            assert client.post("/api/v1/agent/login-alert", json={"user": "root", "tty": "tty1"}, headers=ag_hdr).status_code == 200
        assert "CONSOLE / VNC LOGIN" in sent_msgs[-1]
        assert client.post("/api/v1/agent/login-alert", json={"user": "root", "tty": "tty1"}, headers=ag_hdr).status_code == 429


def test_updates_check_and_vip_rbac_multi_repo(tmp_path):
    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    calls: list[bool] = []
    app.state.latest_versions_fn = lambda force: (
        calls.append(force),
        (
            {"commit": "own1234", "ts": 100, "subject": "owner-secret-subject"},
            {"commit": "cli5678", "ts": 0, "subject": "ufas-client"},
        ),
    )[1]

    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post("/api/v1/vps", json={"vps_id": "owner-n1"}, headers=ohdr).status_code == 201
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_u", "password": "VipUpdPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_u", "password": "VipUpdPass123!"}).json()["token"]}
        assert client.post("/api/v1/vip/vps/bootstrap", json={"vps_id": "vip-n1", "owner_user": "vip_u"}, headers=ohdr).status_code == 200

        # Owner gets both owner and client latest versions
        rv_o = client.get("/api/v1/vps", headers=ohdr).json()
        assert rv_o["latest_version"]["commit"] == "own1234"
        assert rv_o["latest_client_version"]["commit"] == "cli5678"

        # VIP gets ONLY client_ver and zero owner repo commit/subject leak
        rv_v = client.get("/api/v1/vps", headers=vhdr).json()
        assert rv_v["latest_version"]["commit"] == "cli5678"
        assert "latest_client_version" not in rv_v
        assert "own1234" not in str(rv_v) and "owner-secret-subject" not in str(rv_v)

        # POST /api/v1/updates/check refreshes versions per role
        rc_v = client.post("/api/v1/updates/check", headers=vhdr)
        assert rc_v.status_code == 200
        assert rc_v.json()["latest_version"]["commit"] == "cli5678"
        assert "latest_client_version" not in rc_v.json()
        assert True in calls

        # VIP can UPDATE_CODE on own VPS, denied 403 on owner VPS
        assert client.post("/api/v1/commands/bulk", json={"vps_ids": ["vip-n1"], "type": "UPDATE_CODE", "payload": {}}, headers=vhdr).status_code == 200
        assert client.post("/api/v1/commands/bulk", json={"vps_ids": ["owner-n1"], "type": "UPDATE_CODE", "payload": {}}, headers=vhdr).status_code == 403

    root = Path(__file__).resolve().parents[1] / "induk" / "static"
    html_txt = (root / "index.html").read_text(encoding="utf-8")
    upd_tag = re.search(r'<section[^>]*id="update-card"[^>]*>', html_txt)
    assert upd_tag and 'data-owner-only="1"' not in upd_tag.group(0)
    assert 'id="update-check-btn"' in html_txt and "app.js?v=73" in html_txt
