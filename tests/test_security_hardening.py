import asyncio
import base64
from pathlib import Path
import re
import socket

from fastapi.testclient import TestClient

import server as _srv
from induk.app import create_app


def _decode_unix(cmd: str) -> str:
    m = re.search(r"printf %s ([A-Za-z0-9+/=]+) \| base64 -d \| sh", cmd)
    assert m
    return base64.b64decode(m.group(1)).decode("utf-8")


def _decode_win(cmd: str) -> str:
    m = re.search(r"-EncodedCommand ([A-Za-z0-9+/=]+)", cmd)
    assert m
    return base64.b64decode(m.group(1)).decode("utf-16-le")


def test_induk_openapi_disabled_hsts_body_limit_ratelimit_and_no_pointer_leak(tmp_path):
    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")

    with TestClient(app, client=("198.51.100.44", 50000)) as client:
        for ep in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(ep).status_code == 404

        r_h = client.get("/api/v1/health", headers={"X-Forwarded-Proto": "https"})
        assert r_h.status_code == 200
        assert "max-age=31536000" in r_h.headers.get("strict-transport-security", "")

        # Oversized body rejected with 413 cleanly
        r_big = client.post(
            "/api/v1/auth/login",
            content=b"{" + b" " * (1024 * 1024 + 64) + b"}",
        )
        assert r_big.status_code == 413

        # /api/v1/jobs/dispatch allows up to 150MB (45MB header allowed past middleware -> 401; 160MB -> 413)
        assert client.post(
            "/api/v1/jobs/dispatch",
            headers={"Content-Length": "45000000", "Content-Type": "application/json"},
            content=b"{}",
        ).status_code == 401
        assert client.post(
            "/api/v1/jobs/dispatch",
            headers={"Content-Length": "160000000", "Content-Type": "application/json"},
            content=b"{}",
        ).status_code == 413

        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_sec", "password": "VipSecPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_sec", "password": "VipSecPass123!"}).json()["token"]}
        rb = client.post("/api/v1/vip/vps/bootstrap", json={"vps_id": "sec-v1", "owner_user": "vip_sec"}, headers=ohdr)
        assert rb.status_code == 200
        unix_txt = _decode_unix(rb.json()["bootstrap_unix"])
        win_txt = _decode_win(rb.json()["bootstrap_win"])
        for body in (unix_txt, win_txt):
            assert "pointer.json" not in body
            assert "INDUK_POINTER_URL" not in body or "INDUK_POINTER_URL=''" in body or "INDUK_POINTER_URL=\n" in body or "INDUK_POINTER_URL=" not in body

        # Global per-IP HTTP rate limiter rejects flood after 300 req/min
        rl_hit = False
        for _ in range(305):
            if client.get("/api/v1/health").status_code == 429:
                rl_hit = True
                break
        assert rl_hit


def test_gateway_auth_rate_limit_and_conn_cap(tmp_path: Path):
    (tmp_path / "cfg1.ovpn").write_text("client\nproto udp\nremote 1.2.3.4 1194\n", encoding="utf-8")

    class _NoopSlotMgr:
        async def start_slot(self, slot: int, cfg: str) -> bool:
            return True

        async def stop_slot(self, slot: int) -> None:
            pass

        async def stop_slots_batch(self, slots: list[int]) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    async def _run():
        with socket.socket() as s_tmp:
            s_tmp.bind(("127.0.0.1", 0))
            free_port = s_tmp.getsockname()[1]
        gw = _srv.GatewayServer(
            ovpn_dir=str(tmp_path),
            host="127.0.0.1",
            port=free_port,
            token="gw-secret-tok",
            max_slots=2,
            public_ip="127.0.0.1",
            slot_manager=_NoopSlotMgr(),
        )
        await gw.start()
        try:
            sock = gw._server.sockets[0]
            port = sock.getsockname()[1]

            async def _raw_req(tok: str) -> int:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    writer.write(f"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n".encode("ascii"))
                    await writer.drain()
                    line = await reader.readline()
                    return int(line.split()[1])
                finally:
                    writer.close()

            for _ in range(gw.AUTH_FAIL_MAX):
                assert await _raw_req("wrong") == 401
            assert await _raw_req("wrong") == 429

            # Cap connections at MAX_API_CONNS
            gw._api_auth_fails.clear()
            dummy_tasks = [asyncio.create_task(asyncio.sleep(5)) for _ in range(gw.MAX_API_CONNS)]
            gw._client_tasks.update(dummy_tasks)
            try:
                r2, w2 = await asyncio.open_connection("127.0.0.1", port)
                try:
                    w2.write(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    await w2.drain()
                    data = await r2.read()
                    assert data == b""
                except (ConnectionResetError, BrokenPipeError):
                    pass
                finally:
                    w2.close()
            finally:
                for t in dummy_tasks:
                    t.cancel()
                await asyncio.gather(*dummy_tasks, return_exceptions=True)
                gw._client_tasks.difference_update(dummy_tasks)
        finally:
            await gw.stop()

    asyncio.run(_run())


def test_switch_gateway_owner_only_and_agent_use_token(tmp_path: Path, monkeypatch):
    from agent import MuseAgent

    for k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(k, raising=False)
    data_dir = tmp_path / "data"
    app = create_app(
        db_path=str(data_dir / "induk.db"),
        data_dir=str(data_dir),
        repo_dir=str(tmp_path),
        password="OwnerPass123!",
    )

    gw_calls: list[tuple[str, str, dict | None]] = []
    decomm_mode = {"status": 200}

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_calls.append((method, path, payload))
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True}
        if method == "POST" and path.endswith("/decommission"):
            return decomm_mode["status"], {"ok": decomm_mode["status"] == 200}
        if method == "POST" and path.endswith("/release"):
            return 200, {"ok": True}
        return 404, {"ok": False}

    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_sw", "password": "VipSwPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_sw", "password": "VipSwPass123!"}).json()["token"]}

        # VIP forbidden from switching Induk gateway
        assert client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "http://10.20.30.40:8080", "gateway_token": "tok-new"},
            headers=vhdr,
        ).status_code == 403

        # Invalid URL rejected cleanly
        assert client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "ftp://bad", "gateway_token": "tok-new"},
            headers=ohdr,
        ).status_code == 400

        # Owner switches gateway cleanly and persists gateway.env
        r_sw = client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "http://10.20.30.40:8080/", "gateway_token": "tok-new", "verify": True},
            headers=ohdr,
        )
        assert r_sw.status_code == 200 and r_sw.json() == {
            "ok": True,
            "gateway_url": "http://10.20.30.40:8080",
            "old_gateway_decommission": "skipped",
        }
        gw_env = (data_dir / "gateway.env").read_text(encoding="utf-8")
        assert "INDUK_GATEWAY_URL=http://10.20.30.40:8080" in gw_env
        assert "INDUK_GATEWAY_TOKEN=tok-new" in gw_env

        # Subsequent switch keeping blank token preserves tok-new
        r_sw2 = client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "http://10.20.30.50:8080", "gateway_token": "", "verify": True},
            headers=ohdr,
        )
        assert r_sw2.status_code == 200 and r_sw2.json()["gateway_url"] == "http://10.20.30.50:8080"
        gw_env2 = (data_dir / "gateway.env").read_text(encoding="utf-8")
        assert "INDUK_GATEWAY_URL=http://10.20.30.50:8080" in gw_env2 and "INDUK_GATEWAY_TOKEN=tok-new" in gw_env2

    # Verify MuseAgent SET_INDUK with use_agent_token=True switches UFASPROXY_TOKEN to self.token
    env_f = tmp_path / "ag.env"
    env_f.write_text("VPS_ID=v1\nINDUK_URL=https://veil-store.web.id\nAGENT_TOKEN=ag-tok-123\n", encoding="utf-8")
    ag = MuseAgent(
        vps_id="v1",
        induk_url="https://veil-store.web.id",
        token="ag-tok-123",
        work_dir=str(tmp_path),
        env_file=str(env_f),
        ufasproxy_url="http://old:8080",
        ufasproxy_token="old-gw-tok",
    )
    ok, msg = ag.execute_command({
        "cmd_id": "cmd-sw-1",
        "type": "SET_INDUK",
        "payload": {"new_ufasproxy_url": "https://veil-store.web.id/api/v1/agent/vpn", "use_agent_token": True},
    })
    assert ok, msg
    assert ag.ufasproxy_url == "https://veil-store.web.id/api/v1/agent/vpn"
    assert ag.ufasproxy_token == "ag-tok-123"
    saved = env_f.read_text(encoding="utf-8")
    assert "UFASPROXY_URL=https://veil-store.web.id/api/v1/agent/vpn" in saved
    assert "UFASPROXY_TOKEN=ag-tok-123" in saved


def test_provision_gateway_owner_only_and_auto_switch(tmp_path: Path):
    import time as _t
    from induk.provisioner import _render_gateway_setup_script, _validate_gw_inputs

    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")

    gw_calls: list[tuple[str, str, dict | None]] = []
    decomm_mode = {"status": 200}

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_calls.append((method, path, payload))
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True}
        if method == "POST" and path.endswith("/decommission"):
            return decomm_mode["status"], {"ok": decomm_mode["status"] == 200}
        if method == "POST" and path.endswith("/release"):
            return 200, {"ok": True}
        return 404, {"ok": False}

    async def fake_prov_gw(**kwargs):
        on_log = kwargs.get("on_log")
        if on_log is not None:
            await on_log("[vpn-gateway] Restoring backup...")
            await on_log("[vpn-gateway] Gateway /status ready on :8080")
        return {
            "gateway_url": f"http://{kwargs['host']}:{kwargs['api_port']}",
            "gateway_token": "tok-restored-999",
            "os_info": "ubuntu-22.04",
        }

    app.state.gw_http_call = fake_gw
    app.state.provision_gw_fn = fake_prov_gw

    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_gw", "password": "VipGwPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_gw", "password": "VipGwPass123!"}).json()["token"]}

        # VIP must get 403
        assert client.post(
            "/api/v1/vpn/gateway/provision",
            json={"host": "203.0.113.55", "password": "Secret"},
            headers=vhdr,
        ).status_code == 403

        # Missing backup archive must fail cleanly with 400
        r_miss = client.post(
            "/api/v1/vpn/gateway/provision",
            json={"host": "203.0.113.55", "password": "Secret"},
            headers=ohdr,
        )
        assert r_miss.status_code == 400 and "backup" in r_miss.json()["detail"].lower()

        # Create dummy backup archive and trigger Owner auto-provision + auto-switch
        bak_dir = data_dir / "gw_backup"
        bak_dir.mkdir(parents=True, exist_ok=True)
        bak_file = bak_dir / "ufasvpn_gateway_backup_latest.tar.gz"
        bak_file.write_bytes(b"dummy-tar")

        r_ok = client.post(
            "/api/v1/vpn/gateway/provision",
            json={"host": "203.0.113.55", "password": "Secret", "max_slots": 60, "auto_switch": True},
            headers=ohdr,
        )
        assert r_ok.status_code == 200 and r_ok.json()["vps_id"] == "vpn-gateway"

        st_data = {}
        for _ in range(30):
            r_log = client.get("/api/v1/vps/provision/vpn-gateway/logs", headers=ohdr)
            assert r_log.status_code == 200
            st_data = r_log.json()
            if st_data.get("status") in ("done", "error"):
                break
            _t.sleep(0.02)
        assert st_data["status"] == "done"
        assert any("Auto-switched Induk gateway" in ln for ln in st_data["lines"])

        gw_env = (data_dir / "gateway.env").read_text(encoding="utf-8")
        assert "INDUK_GATEWAY_URL=http://203.0.113.55:8080" in gw_env
        assert "INDUK_GATEWAY_TOKEN=tok-restored-999" in gw_env

        # Switching to a new gateway must automatically call POST /decommission on the old gateway
        gw_calls.clear()
        r_sw = client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "http://203.0.113.99:8080", "gateway_token": "tok-new-111", "verify": True},
            headers=ohdr,
        )
        assert r_sw.status_code == 200 and r_sw.json()["old_gateway_decommission"] == "decommissioned"
        assert any(m == "POST" and p == "http://203.0.113.55:8080/decommission" for m, p, _ in gw_calls)

        # Fallback to /release all=True when old gateway returns 404 (older server.py)
        gw_calls.clear()
        decomm_mode["status"] = 404
        r_sw2 = client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "http://203.0.113.100:8080", "gateway_token": "tok-new-222", "verify": True},
            headers=ohdr,
        )
        assert r_sw2.status_code == 200 and r_sw2.json()["old_gateway_decommission"] == "released"
        assert any(m == "POST" and p == "http://203.0.113.99:8080/release" and (pl or {}).get("all") is True for m, p, pl in gw_calls)

        # Sanity-check setup script & HTML IDs
        h, ip_c, ap, sl = _validate_gw_inputs("203.0.113.55", str(bak_file), "43.128.98.125", 8080, 160)
        assert (h, ip_c, ap, sl) == ("203.0.113.55", "43.128.98.125", 8080, 160)
        assert _validate_gw_inputs("203.0.113.55", str(bak_file), "43.128.98.125", 8080, 200)[3] == 200
        try:
            _validate_gw_inputs("203.0.113.55", str(bak_file), "43.128.98.125", 8080, 301)
            raise AssertionError("expected ValueError for max_slots=301")
        except ValueError as exc:
            assert "1..300" in str(exc)
        sc = _render_gateway_setup_script(h, 22, ip_c, ap, sl, "", "https://github.com/lilvoda/ufasproxy.git")
        assert "ufw allow from \"$INDUK_IP\" to any port \"$API_PORT\" proto tcp" in sc
        assert "ufasproxy-expire.timer" in sc
        assert "/root/ufasproxy/token.env" in sc
        assert 'CODE_TAR_PATH="/tmp/ufasproxy_code.tar.gz"' in sc
        assert sc.index('tar -xzpf "$TAR_PATH"') < sc.index('tar -xzf "$CODE_TAR_PATH"')

        import os
        import tarfile
        from induk.provisioner import _SFTP_GW_CODE_PATHS, _pack_sftp_code_tar, _render_bootstrap_body, _resolve_repo_dir

        bt = _pack_sftp_code_tar(_resolve_repo_dir(), _SFTP_GW_CODE_PATHS)
        assert bt and os.path.isfile(bt)
        try:
            with tarfile.open(bt, "r:gz") as tf:
                names = tf.getnames()
            assert "server.py" in names and "scripts/login-notify.sh" in names
            assert all("token.env" not in n and "induk_data" not in n for n in names)
        finally:
            os.unlink(bt)
        assert "/tmp/ufasproxy_code.tar.gz" in _render_bootstrap_body("https://x.test", "vps-1", "tok1")

        static_dir = Path(__file__).resolve().parents[1] / "induk" / "static"
        html_txt = (static_dir / "index.html").read_text(encoding="utf-8")
        for eid in ("gw-prov-box", "gw-prov-host", "gw-prov-pass", "gw-prov-btn", "gw-prov-log", "gw-hybrid-box", "hyb-save-btn", "app.js?v=78"):
            assert eid in html_txt


def test_login_cloudflare_turnstile_enforcement(tmp_path: Path):
    # Disabled mode when keys are absent
    data_off = tmp_path / "off"
    app_off = create_app(db_path=str(data_off / "induk.db"), data_dir=str(data_off), password="OwnerPass123!")
    with TestClient(app_off) as c_off:
        r_cfg = c_off.get("/api/v1/auth/config")
        assert r_cfg.status_code == 200
        assert r_cfg.json() == {"turnstile_enabled": False, "turnstile_site_key": ""}
        csp_off = r_cfg.headers.get("content-security-policy", "")
        assert "challenges.cloudflare.com" not in csp_off
        r_ok = c_off.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"})
        assert r_ok.status_code == 200 and r_ok.json().get("token")

    # Enabled mode enforces Turnstile verification before credential check
    data_on = tmp_path / "on"
    app_on = create_app(
        db_path=str(data_on / "induk.db"),
        data_dir=str(data_on),
        password="OwnerPass123!",
        turnstile_site_key="0xTESTSITE",
        turnstile_secret_key="0xTESTSECRET",
    )

    async def fake_verify(token: str, remote_ip: str) -> bool:
        return token == "cf-pass-tok"

    app_on.state.turnstile_verify_fn = fake_verify
    with TestClient(app_on) as c_on:
        r_cfg = c_on.get("/api/v1/auth/config")
        assert r_cfg.status_code == 200
        assert r_cfg.json() == {"turnstile_enabled": True, "turnstile_site_key": "0xTESTSITE"}
        r_home = c_on.get("/")
        assert r_home.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        assert "child-src https://challenges.cloudflare.com" in r_home.headers.get("content-security-policy", "")
        assert "0xTESTSECRET" not in r_cfg.text
        csp_on = r_cfg.headers.get("content-security-policy", "")
        assert "https://challenges.cloudflare.com" in csp_on
        assert "frame-src https://challenges.cloudflare.com" in csp_on

        # Missing token -> 400
        assert c_on.post(
            "/api/v1/auth/login",
            json={"username": "lilvoda", "password": "OwnerPass123!"},
        ).status_code == 400

        # Invalid captcha token -> 403
        assert c_on.post(
            "/api/v1/auth/login",
            json={"username": "lilvoda", "password": "OwnerPass123!", "turnstile_token": "cf-bad-tok"},
        ).status_code == 403

        # Valid captcha token + valid creds -> 200
        r_pass = c_on.post(
            "/api/v1/auth/login",
            json={"username": "lilvoda", "password": "OwnerPass123!", "turnstile_token": "cf-pass-tok"},
        )
        assert r_pass.status_code == 200 and r_pass.json().get("token")

        # HTTP Basic Auth must NOT bypass Turnstile when enabled
        b64_cred = base64.b64encode(b"lilvoda:OwnerPass123!").decode("ascii")
        assert c_on.get("/api/v1/auth/me", headers={"Authorization": f"Basic {b64_cred}"}).status_code == 401

    static_dir = Path(__file__).resolve().parents[1] / "induk" / "static"
    html_txt = (static_dir / "index.html").read_text(encoding="utf-8")
    js_txt = (static_dir / "app.js").read_text(encoding="utf-8")
    for eid in ("turnstile-wrap", "turnstile-box", "sec-traffic3d", "t3d-canvas", "t3d-inspector", "traffic3d.js?v=3", "styles.css?v=27", "app.js?v=78"):
        assert eid in html_txt
    assert "/api/v1/auth/config" in js_txt and "turnstile_token" in js_txt
    t3d_js = (static_dir / "traffic3d.js").read_text(encoding="utf-8")
    assert "window.Traffic3D" in t3d_js and "http://" not in t3d_js and "https://" not in t3d_js
    assert c_on.get("/static/traffic3d.js").status_code == 200


def test_audit_hardening_cross_tenant_bulk_args_and_provisioner(tmp_path: Path):
    import io
    import zipfile
    from induk.provisioner import _render_gateway_setup_script

    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_aud", "password": "VipAudPass123!", "tier": "custom", "max_vpn_slots": 10, "max_vps": 2},
            headers=ohdr,
        ).status_code == 201
        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_aud", "password": "VipAudPass123!"}).json()["token"]}

        t_own = client.post("/api/v1/vps", json={"vps_id": "own-1"}, headers=ohdr).json()["agent_token"]
        t_vip = client.post("/api/v1/vps", json={"vps_id": "vip-1", "owner_user": "vip_aud"}, headers=ohdr).json()["agent_token"]

        # Owner agent uploads hits to a manual job -> VIP agent cannot poison that job or output even if vps_ids were empty
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": "manual_own_1", "hit_type": "VALID", "lines": ["a1:p1"]},
            headers={"Authorization": f"Bearer {t_own}"},
        ).status_code == 200
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": "manual_own_1", "hit_type": "VALID", "lines": ["evil:p2"]},
            headers={"Authorization": f"Bearer {t_vip}"},
        ).status_code == 403
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("hit_valid.txt", "evil:p2\n")
        assert client.post(
            "/api/v1/agent/output/manual_own_1",
            content=zbuf.getvalue(),
            headers={"Authorization": f"Bearer {t_vip}"},
        ).status_code == 403

        # VIP blocked from PUT_FILE via bulk commands and blocked from --workers arg bypass
        assert client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["vip-1"], "type": "PUT_FILE", "payload": {"path": "x.txt", "file_url": "/api/v1/agent/files/x.txt"}},
            headers=vhdr,
        ).status_code == 403
        assert client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["vip-1"], "type": "START", "payload": {"workers": "auto", "args": ["--workers", "11"]}},
            headers=vhdr,
        ).status_code == 403

        # Deleting VIP user revokes their nodes too
        assert client.delete("/api/v1/users/vip_aud", headers=ohdr).status_code == 200
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": "manual_vip_dead", "hit_type": "VALID", "lines": ["x:y"]},
            headers={"Authorization": f"Bearer {t_vip}"},
        ).status_code == 401

    # Provisioner exports GW_HOST/API_PORT/MAX_SLOTS, uses quoted 'PYSVC' heredoc, APT lock retry, and single --ovpn-dir
    sc = _render_gateway_setup_script("203.0.113.55", 22, "43.128.98.125", 8080, 80, "", "https://github.com/lilvoda/ufasproxy.git")
    assert "export GW_HOST=" in sc and "export API_PORT=8080" in sc and "export MAX_SLOTS=80" in sc
    assert "python3 - <<'PYSVC'" in sc and 'git clone --depth 1 -- "$REPO_URL"' in sc
    assert "for _ in $(seq 1 36)" in sc and "--ovpn-dir ' + ' '.join" in sc
    assert "--udp-only" in sc and "LimitNOFILE=65536" in sc


def test_phase3_proton_dedup_tenant_isolation_and_proxy_lookup(tmp_path: Path, monkeypatch):
    import asyncio as _asyncio
    import sys
    import threading
    import types
    import pytest
    from agent import MuseAgent

    # 1. server.discover_ovpn_configs skips country-generic Proton aliases when numbered configs exist
    pdir = tmp_path / "vpns-proton"
    pdir.mkdir()
    (pdir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (pdir / "nl.protonvpn.udp.ovpn").write_text("client\nremote 1.1.1.1 1194\n", encoding="utf-8")
    (pdir / "nl-free-1.protonvpn.udp.ovpn").write_text("client\nremote 2.2.2.2 1194\n", encoding="utf-8")
    (pdir / "sg-01.protonvpn.udp.ovpn").write_text("client\nremote 3.3.3.3 1194\n", encoding="utf-8")
    (pdir / "jp.protonvpn.udp.ovpn").write_text("client\nremote 4.4.4.4 1194\n", encoding="utf-8")
    cfgs, _ = _srv.discover_ovpn_configs(str(pdir))
    bnames = {Path(c).name for c in cfgs}
    assert "nl-free-1.protonvpn.udp.ovpn" in bnames and "sg-01.protonvpn.udp.ovpn" in bnames
    assert "jp.protonvpn.udp.ovpn" in bnames  # country without numbered files kept
    assert "nl.protonvpn.udp.ovpn" not in bnames  # redundant country alias skipped

    # 2. agent._build_checker_cmd rejects disallowed flags and shell metacharacters
    ag = MuseAgent(vps_id="ag-1", induk_url="https://induk.test", token="t", work_dir=str(tmp_path / "ws"), ufasproxy_url="http://10.0.0.1:8080")
    with pytest.raises(ValueError):
        ag._build_checker_cmd("c.txt", "out", "st.json", "rot.trig", {"args": ["--vpn-cmd", "whoami"]})
    with pytest.raises(ValueError):
        ag._build_checker_cmd("c.txt", "out", "st.json", "rot.trig", {"args": ["--workers=4;id"]})
    assert "--workers=4" in ag._build_checker_cmd("c.txt", "out", "st.json", "rot.trig", {"args": ["--workers=4"]})

    # 3. info.set_lookup_proxy routes BaseConnection via HTTP CONNECT tunnel
    if "zstandard" not in sys.modules:
        monkeypatch.setitem(sys.modules, "zstandard", types.ModuleType("zstandard"))
    if "Crypto.Cipher" not in sys.modules:
        cr = types.ModuleType("Crypto")
        cc = types.ModuleType("Crypto.Cipher")
        cc.AES = object()
        cr.Cipher = cc
        monkeypatch.setitem(sys.modules, "Crypto", cr)
        monkeypatch.setitem(sys.modules, "Crypto.Cipher", cc)
    import info as _info_mod

    seen_reqs: list[bytes] = []
    psrv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    psrv.bind(("127.0.0.1", 0))
    psrv.listen(2)
    pport = psrv.getsockname()[1]

    def _serve_connect():
        try:
            conn, _ = psrv.accept()
            with conn:
                seen_reqs.append(conn.recv(1024))
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError:
            pass

    t_srv = threading.Thread(target=_serve_connect, daemon=True)
    t_srv.start()
    try:
        _info_mod.set_lookup_proxy(f"http://u:p@127.0.0.1:{pport}")
        bc = _info_mod.BaseConnection("example.org", 9443)
        bc.connect()
        assert bc.socket is not None
        bc.cleanup()
    finally:
        _info_mod.set_lookup_proxy("")
        psrv.close()
        t_srv.join(timeout=2.0)
    assert seen_reqs and b"CONNECT example.org:9443 HTTP/1.1" in seen_reqs[0] and b"Proxy-Authorization: Basic dTpw" in seen_reqs[0]

    # 4. Cross-tenant isolation & suspended VIP agent HTTP/WS cutoff
    for _k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN"):
        monkeypatch.delenv(_k, raising=False)
    data_dir = tmp_path / "induk_iso"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    (data_dir / "vpn_pool").mkdir(parents=True, exist_ok=True)
    (data_dir / "vpn_pool" / "vip-iso.tar.gz").write_bytes(b"fake-gz")
    (data_dir / "restore_bundles").mkdir(parents=True, exist_ok=True)
    (data_dir / "restore_bundles" / "vip-iso.zip").write_bytes(b"owner-secret-zip")

    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_iso", "password": "VipIsoPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        vhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_iso", "password": "VipIsoPass123!"}).json()["token"]}
        t_vip = client.post("/api/v1/vps", json={"vps_id": "vip-iso", "owner_user": "vip_iso"}, headers=ohdr).json()["agent_token"]
        ah_vip = {"Authorization": f"Bearer {t_vip}"}

        assert client.get("/api/v1/agent/vpn-bundle/vip-iso", headers=ah_vip).status_code == 403
        assert client.get("/api/v1/agent/restore-progress/vip-iso", headers=ah_vip).status_code == 404

        async def _seed_hits():
            await app.state.db.insert_hits("job-a", "vip-iso", "VALID", ["u_other:p1"], owner_user="lilvoda")
            await app.state.db.insert_hits("job-b", "vip-iso", "VALID", ["u_vip:p2"], owner_user="vip_iso")
            own_rows = await app.state.db.export_hits_for_vps(["vip-iso"], "VALID", owner_user="lilvoda")
            vip_rows = await app.state.db.export_hits_for_vps(["vip-iso"], "VALID", owner_user="vip_iso")
            return [r["raw_line"] for r in own_rows], [r["raw_line"] for r in vip_rows]

        own_lines, vip_lines = _asyncio.run(_seed_hits())
        assert own_lines == ["u_other:p1"] and vip_lines == ["u_vip:p2"]

        assert client.patch("/api/v1/users/vip_iso", json={"status": "suspended"}, headers=ohdr).status_code == 200
        assert client.get("/api/v1/agent/files/nonexistent.txt", headers=ah_vip).status_code == 403
        ws_closed = False
        try:
            with client.websocket_connect("/ws/agent", headers=ah_vip):
                pass
        except Exception:
            ws_closed = True
        assert ws_closed

    # 5. server.probe_socks_mt_api finally block never raises NameError
    ps_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ps_probe.bind(("127.0.0.1", 0))
    dead_port = ps_probe.getsockname()[1]
    ps_probe.close()
    ok_p, _rtt, reason_p = _asyncio.run(_srv.probe_socks_mt_api("127.0.0.1", dead_port, timeout_s=1.0))
    assert ok_p is False and "NameError" not in reason_p

    # 6. lookup-valid handles Gateway /lease string proxy list ("proxies": ["http://..."]) without AttributeError
    import json as _json
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen_leases: list[str] = []

    class _MockGwHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(ln)
            if self.path == "/lease":
                seen_leases.append(self.path)
            body = _json.dumps({"ok": True, "lease_id": f"lk_test_{len(seen_leases) or 1}", "proxies": ["http://u:p@127.0.0.1:20001"], "expires_at": 9999999999.0}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    gw_srv = HTTPServer(("127.0.0.1", 0), _MockGwHandler)
    gw_port = gw_srv.server_port
    t_gw = threading.Thread(target=gw_srv.serve_forever, daemon=True)
    t_gw.start()
    seen_px_calls: list[str] = []
    try:
        monkeypatch.setenv("INDUK_GATEWAY_URL", f"http://127.0.0.1:{gw_port}")
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-tok-test")
        orig_set_px = _info_mod.set_lookup_proxy
        monkeypatch.setattr(_info_mod, "set_lookup_proxy", lambda u: (seen_px_calls.append(u), orig_set_px(u))[1])
        monkeypatch.setattr(_info_mod, "get_full_upas_info", lambda guid, sess, dm, upas: {"status": "success", "data": {"basic_info": {"skin_count": 77}}})
        app_lk = create_app(db_path=str(tmp_path / "lk.db"), data_dir=str(tmp_path / "lk_data"), password="OwnerPass123!")
        with TestClient(app_lk) as cl_lk:
            hdr_lk = {"X-UI-Token": cl_lk.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
            tok_lk = cl_lk.post("/api/v1/vps", json={"vps_id": "lk-1"}, headers=hdr_lk).json()["agent_token"]
            res_lk = cl_lk.post("/api/v1/agent/lookup-valid", json={"guid": 123, "session": "s1", "upas": "u:p"}, headers={"Authorization": f"Bearer {tok_lk}"})
            assert res_lk.status_code == 200 and res_lk.json()["info_res"]["data"]["basic_info"]["skin_count"] == 77
            assert len(seen_leases) == 1
            # Two consecutive None lookup results invalidate cached proxy so the 3rd lookup leases a fresh slot
            monkeypatch.setattr(_info_mod, "get_full_upas_info", lambda guid, sess, dm, upas: None)
            for _ in range(3):
                r_none = cl_lk.post("/api/v1/agent/lookup-valid", json={"guid": 123, "session": "s1", "upas": "u:p"}, headers={"Authorization": f"Bearer {tok_lk}"})
                assert r_none.status_code == 200 and r_none.json()["info_res"] is None
            assert len(seen_leases) == 2
    finally:
        gw_srv.shutdown()
        gw_srv.server_close()
        t_gw.join(timeout=2.0)
    assert "http://u:p@127.0.0.1:20001" in seen_px_calls and seen_px_calls[-1] == ""

    # 7. GatewayServer deduplicates and cools down configs sharing the same remote IP
    ip_dir = tmp_path / "vpns-proton-ip"
    ip_dir.mkdir()
    (ip_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    sg1 = ip_dir / "sg-01.protonvpn.udp.ovpn"
    sg2 = ip_dir / "sg-02.protonvpn.udp.ovpn"
    us1 = ip_dir / "us-01.protonvpn.udp.ovpn"
    sg1.write_text("client\nremote 1.2.3.4 1194\n", encoding="utf-8")
    sg2.write_text("client\nremote 1.2.3.4 1194\n", encoding="utf-8")
    us1.write_text("client\nremote 5.6.7.8 1194\n", encoding="utf-8")
    gw_ip = _srv.GatewayServer(
        ovpn_dir=str(ip_dir), host="127.0.0.1", port=18080, token="t",
        max_slots=3, public_ip="127.0.0.1", tg_token="", tg_chat_id="",
    )
    gw_ip._reserved_cfgs[1] = str(sg1)
    nxt = gw_ip._pick_next_config(exclude=set(), allow_cooldown_fallback=False)
    assert nxt == str(us1)
    gw_ip._mark_cooldown(str(sg1), 600.0)
    assert gw_ip._cooldowns.get(str(sg2), 0.0) > 0.0

    # 8. Option 2: proportional utilization first + tier within provider, and max_slots auto-clamped to provider cap sum
    opt2_dir = tmp_path / "opt2"
    p_dir = opt2_dir / "vpns-proton"
    s_dir = opt2_dir / "vpns-surfshark"
    p_dir.mkdir(parents=True)
    s_dir.mkdir(parents=True)
    (p_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (s_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    p_sg1 = p_dir / "sg-01.protonvpn.udp.ovpn"
    p_sg2 = p_dir / "sg-02.protonvpn.udp.ovpn"
    p_us1 = p_dir / "us-01.protonvpn.udp.ovpn"
    s_sg1 = s_dir / "sg-sin.prod.surfshark.com_udp.ovpn"
    s_us1 = s_dir / "us-nyc.prod.surfshark.com_udp.ovpn"
    p_sg1.write_text("client\nremote 10.0.0.1 1194\n", encoding="utf-8")
    p_sg2.write_text("client\nremote 10.0.0.2 1194\n", encoding="utf-8")
    p_us1.write_text("client\nremote 10.0.0.3 1194\n", encoding="utf-8")
    s_sg1.write_text("client\nremote sg-sin.prod.surfshark.com 1194\n", encoding="utf-8")
    s_us1.write_text("client\nremote us-nyc.prod.surfshark.com 1194\n", encoding="utf-8")
    gw_opt2 = _srv.GatewayServer(
        ovpn_dir=[str(p_dir), str(s_dir)], host="127.0.0.1", port=18081, token="t",
        max_slots=5, public_ip="127.0.0.1", tg_token="", tg_chat_id="",
    )
    assert gw_opt2.max_slots == 5
    gw_clamp = _srv.GatewayServer(
        ovpn_dir=[str(p_dir), str(s_dir)], host="127.0.0.1", port=18082, token="t",
        max_slots=80, public_ip="127.0.0.1", tg_token="", tg_chat_id="",
    )
    assert gw_clamp.max_slots == 34
    picked_opt2: list[str] = []
    for idx in range(1, 4):
        c = gw_opt2._pick_next_config(exclude=set(), allow_cooldown_fallback=False)
        assert c is not None
        gw_opt2._reserved_cfgs[idx] = c
        picked_opt2.append(c)
    assert picked_opt2 == [str(p_sg1), str(s_sg1), str(p_sg2)], picked_opt2

    # 9. Gateway provider expiry endpoint: owner-only, sets days, merges into GET /api/v1/vpn/gateway, clears with days=0
    class _MockGwStatusHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            body = _json.dumps({
                "ok": True,
                "active_slots": 9,
                "max_slots": 80,
                "providers": [{"provider": "purevpn", "active": 3, "cap": 9, "ready": 80, "total": 83, "next_cd_s": 0.0}],
                "leases": [],
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    exp_srv = HTTPServer(("127.0.0.1", 0), _MockGwStatusHandler)
    exp_port = exp_srv.server_port
    t_exp = threading.Thread(target=exp_srv.serve_forever, daemon=True)
    t_exp.start()
    try:
        monkeypatch.setenv("INDUK_GATEWAY_URL", f"http://127.0.0.1:{exp_port}")
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-exp-tok")
        exp_dir = tmp_path / "exp_data"
        app_exp = create_app(db_path=str(exp_dir / "induk.db"), data_dir=str(exp_dir), password="OwnerPass123!")
        with TestClient(app_exp) as cl_exp:
            oh = {"X-UI-Token": cl_exp.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
            assert cl_exp.post("/api/v1/users", json={"username": "vip_exp", "password": "VipExpPass123!", "tier": "vip20"}, headers=oh).status_code == 201
            vh = {"X-UI-Token": cl_exp.post("/api/v1/auth/login", json={"username": "vip_exp", "password": "VipExpPass123!"}).json()["token"]}

            assert cl_exp.post("/api/v1/vpn/gateway/expiry", json={"provider": "purevpn", "days": 7}, headers=vh).status_code == 403
            assert cl_exp.post("/api/v1/vpn/gateway/expiry", json={"provider": "../bad", "days": 7}, headers=oh).status_code == 400
            r_set = cl_exp.post("/api/v1/vpn/gateway/expiry", json={"provider": "purevpn", "days": 7}, headers=oh)
            assert r_set.status_code == 200 and float(r_set.json()["expires_at"]) > 0

            r_gw = cl_exp.get("/api/v1/vpn/gateway", headers=oh)
            assert r_gw.status_code == 200
            pr0 = r_gw.json()["providers"][0]
            assert pr0["provider"] == "purevpn" and float(pr0["expires_at"]) > 0 and float(pr0["rem_expire_s"]) > 6 * 86400

            r_clr = cl_exp.post("/api/v1/vpn/gateway/expiry", json={"provider": "purevpn", "days": 0}, headers=oh)
            assert r_clr.status_code == 200 and r_clr.json()["expires_at"] is None
            r_gw2 = cl_exp.get("/api/v1/vpn/gateway", headers=oh)
            assert "expires_at" not in r_gw2.json()["providers"][0]
    finally:
        exp_srv.shutdown()
        exp_srv.server_close()
        t_exp.join(timeout=2.0)


def test_do_auto_create_owner_only_and_quota(tmp_path: Path):
    import time as _t

    data_dir = tmp_path / "do_data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")

    created_seq = [100]
    do_drops = [{"id": 99, "name": "existing-node"}]
    do_keys: list[dict] = []
    captured_ud: list[str] = []
    captured_keys: list[list] = []

    async def fake_do(token: str, method: str, path: str, payload: dict | None = None):
        if token != "dop_v1_valid_secret_token":
            return 401, {"message": "Unable to authenticate"}
        if method == "GET" and path == "/account":
            return 200, {"account": {"email": "do@example.com", "droplet_limit": 3}}
        if method == "GET" and path.startswith("/account/keys"):
            return 200, {"ssh_keys": list(do_keys)}
        if method == "POST" and path == "/account/keys":
            kobj = {"id": 777 + len(do_keys), "name": payload["name"], "public_key": payload["public_key"]}
            do_keys.append(kobj)
            return 201, {"ssh_key": kobj}
        if method == "GET" and path.startswith("/droplets?"):
            return 200, {"droplets": list(do_drops)}
        if method == "POST" and path == "/droplets":
            captured_ud.append(str((payload or {}).get("user_data") or ""))
            captured_keys.append(list((payload or {}).get("ssh_keys") or []))
            created_seq[0] += 1
            did = created_seq[0]
            dr = {"id": did, "name": payload["name"], "status": "new"}
            do_drops.append(dr)
            return 202, {"droplet": dr}
        if method == "GET" and path.startswith("/droplets/"):
            did = int(path.rsplit("/", 1)[-1])
            return 200, {"droplet": {"id": did, "status": "active", "networks": {"v4": [{"type": "public", "ip_address": f"198.51.100.{did - 90}"}]}}}
        return 404, {}

    app.state.do_http_call = fake_do

    with TestClient(app) as client:
        oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post("/api/v1/users", json={"username": "vip_do", "password": "VipDoPass123!", "tier": "vip20"}, headers=oh).status_code == 201
        vh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_do", "password": "VipDoPass123!"}).json()["token"]}

        # VIP forbidden (403); Owner gets managed public key (never private key)
        assert client.get("/api/v1/do/ssh-key", headers=vh).status_code == 403
        rk = client.get("/api/v1/do/ssh-key", headers=oh)
        assert rk.status_code == 200 and rk.json()["public_key"].startswith("ssh-ed25519 ")
        assert "PRIVATE KEY" not in rk.text

        # DO quota check: VIP forbidden (403), bad token (400), valid token returns remaining=2
        assert client.post("/api/v1/do/check", json={"token": "dop_v1_valid_secret_token"}, headers=vh).status_code == 403
        assert client.post("/api/v1/do/check", json={"token": "dop_v1_wrong_token_1234"}, headers=oh).status_code == 400
        rc = client.post("/api/v1/do/check", json={"token": "dop_v1_valid_secret_token"}, headers=oh)
        assert rc.status_code == 200
        rcj = rc.json()
        assert rcj["account_email"] == "do@example.com" and rcj["droplet_limit"] == 3 and rcj["existing_count"] == 1 and rcj["remaining"] == 2

        # VIP forbidden (403)
        assert client.post("/api/v1/do/create", json={"token": "dop_v1_valid_secret_token", "count": 1}, headers=vh).status_code == 403
        # Bad DO token (400)
        assert client.post("/api/v1/do/create", json={"token": "dop_v1_wrong_token_1234", "count": 1}, headers=oh).status_code == 400
        # Quota overflow (1 existing + 3 requested > 3 limit -> 409)
        assert client.post("/api/v1/do/create", json={"token": "dop_v1_valid_secret_token", "count": 3}, headers=oh).status_code == 409

        r_ok = client.post("/api/v1/do/create", json={"token": "dop_v1_valid_secret_token", "count": 2}, headers=oh)
        assert r_ok.status_code == 200
        jid = r_ok.json()["job_id"]
        assert r_ok.json()["remaining_after"] == 0

        st = {}
        for _ in range(40):
            r_j = client.get(f"/api/v1/do/jobs/{jid}", headers=oh)
            assert r_j.status_code == 200
            st = r_j.json()
            if st.get("status") in ("done", "error"):
                break
            _t.sleep(0.05)
        assert st["status"] == "done" and len(st["droplets"]) == 2
        assert "tok_fp" not in st
        assert len(st.get("logs") or []) >= 3
        rj_list = client.get("/api/v1/do/jobs", headers=oh)
        assert rj_list.status_code == 200 and rj_list.json()["jobs"][0]["job_id"] == jid
        assert "tok_fp" not in rj_list.json()["jobs"][0]
        assert all("ssh_pwauth: false" in u and "ssh_authorized_keys:" in u and "chpasswd" not in u for u in captured_ud)
        assert all(ks == [777] for ks in captured_keys)
        assert all(d["ip"].startswith("198.51.100.") and d["auth"] == "ssh_key" and "password" not in d and d["user"] == "root" for d in st["droplets"])
        # Re-check after filling limit -> remaining == 0
        rc2 = client.post("/api/v1/do/check", json={"token": "dop_v1_valid_secret_token"}, headers=oh)
        assert rc2.status_code == 200 and rc2.json()["remaining"] == 0 and rc2.json()["existing_count"] == 3

        # Validate delay_s bounds and verify inter-droplet wait log + real delay
        assert client.post("/api/v1/do/create", json={"token": "dop_v1_valid_secret_token", "count": 1, "delay_s": 1801}, headers=oh).status_code == 422
        do_drops[:] = [{"id": 99, "name": "existing-node"}]
        t_dl0 = _t.monotonic()
        r_dl = client.post("/api/v1/do/create", json={"token": "dop_v1_valid_secret_token", "count": 2, "delay_s": 1}, headers=oh)
        assert r_dl.status_code == 200
        dl_jid = r_dl.json()["job_id"]
        st_dl = {}
        for _ in range(60):
            st_dl = client.get(f"/api/v1/do/jobs/{dl_jid}", headers=oh).json()
            if st_dl.get("status") in ("done", "error"):
                break
            _t.sleep(0.05)
        elapsed_dl = _t.monotonic() - t_dl0
        assert st_dl["status"] == "done" and st_dl["delay_s"] == 1
        assert elapsed_dl >= 0.9
        assert any("Waiting 1s before creating droplet 2/2..." in ln for ln in (st_dl.get("logs") or []))

        # Multi-token (3 API keys) check + balanced anti-adjacent randomized creation without token leaks
        toks_3 = ["dop_v1_multi_acct_one_111", "dop_v1_multi_acct_two_222", "dop_v1_multi_acct_thr_333"]
        acct_drops: dict[str, list[dict]] = {t: [] for t in toks_3}
        acct_keys: dict[str, list[dict]] = {t: [] for t in toks_3}
        create_seq: list[str] = []
        seq_id = [500]

        async def fake_do_multi(token: str, method: str, path: str, payload: dict | None = None):
            if token not in acct_drops:
                return 401, {"message": "Unable to authenticate"}
            idx = toks_3.index(token) + 1
            if method == "GET" and path == "/account":
                return 200, {"account": {"email": f"acct{idx}@example.com", "droplet_limit": 2}}
            if method == "GET" and path.startswith("/account/keys"):
                return 200, {"ssh_keys": list(acct_keys[token])}
            if method == "POST" and path == "/account/keys":
                kobj = {"id": 900 + idx, "name": payload["name"], "public_key": payload["public_key"]}
                acct_keys[token].append(kobj)
                return 201, {"ssh_key": kobj}
            if method == "GET" and path.startswith("/droplets?"):
                return 200, {"droplets": list(acct_drops[token])}
            if method == "POST" and path == "/droplets":
                create_seq.append(token)
                seq_id[0] += 1
                dr = {"id": seq_id[0], "name": payload["name"], "status": "new"}
                acct_drops[token].append(dr)
                return 202, {"droplet": dr}
            if method == "GET" and path.startswith("/droplets/"):
                did = int(path.rsplit("/", 1)[-1])
                return 200, {"droplet": {"id": did, "status": "active", "networks": {"v4": [{"type": "public", "ip_address": f"198.51.101.{did - 490}"}]}}}
            return 404, {}

        app.state.do_http_call = fake_do_multi
        rcm = client.post("/api/v1/do/check", json={"tokens": toks_3}, headers=oh)
        assert rcm.status_code == 200
        rcmj = rcm.json()
        assert rcmj["token_count"] == 3 and rcmj["droplet_limit"] == 6 and rcmj["remaining"] == 6 and len(rcmj["accounts"]) == 3
        r_m = client.post("/api/v1/do/create", json={"tokens": toks_3, "count": 6, "delay_s": 0}, headers=oh)
        assert r_m.status_code == 200 and r_m.json()["token_count"] == 3 and r_m.json()["remaining_after"] == 0
        m_jid = r_m.json()["job_id"]
        st_m = {}
        for _ in range(60):
            st_m = client.get(f"/api/v1/do/jobs/{m_jid}", headers=oh).json()
            if st_m.get("status") in ("done", "error"):
                break
            _t.sleep(0.05)
        assert st_m["status"] == "done" and len(st_m["droplets"]) == 6
        assert len(create_seq) == 6 and all(create_seq.count(t) == 2 for t in toks_3)
        assert all(create_seq[i] != create_seq[i - 1] for i in range(1, len(create_seq)))
        assert "tok_fp" not in st_m and "per_tok_req" not in st_m and "per_tok_done" not in st_m
        assert all(t not in repr(st_m) for t in toks_3)
        app.state.do_http_call = fake_do

        # Index HTML must send Cache-Control: no-store to prevent stale app.js caches
        r_idx = client.get("/")
        assert r_idx.status_code == 200 and "no-store" in r_idx.headers.get("cache-control", "")

        # Token must never be written to data_dir
        for fp in data_dir.rglob("*"):
            if fp.is_file() and fp.suffix in (".json", ".env", ".txt", ".log"):
                txt = fp.read_text(encoding="utf-8", errors="ignore")
                assert "dop_v1_valid_secret_token" not in txt

        # Provision with use_induk_ssh_key=True passes Induk's private key to provision_via_ssh
        import induk.app as _app_m
        seen_ssh: dict = {}

        async def _fake_prov(**kw):
            seen_ssh.update(kw)

        orig_prov = _app_m.provision_via_ssh
        _app_m.provision_via_ssh = _fake_prov
        try:
            rp = client.post(
                "/api/v1/vps/provision",
                json={"vps_id": "do-k1", "host": "198.51.100.11", "username": "root", "use_induk_ssh_key": True},
                headers=oh,
            )
            assert rp.status_code == 200
            for _ in range(30):
                lst = client.get("/api/v1/vps/provision/do-k1/logs", headers=oh).json()
                if lst["status"] != "running":
                    break
                _t.sleep(0.02)
            assert lst["status"] == "ok"
            assert "PRIVATE KEY" in str(seen_ssh.get("private_key") or "")
            assert seen_ssh.get("password") is None
            # Empty password + empty private_key without flag also auto-falls back to Induk SSH key
            seen_ssh.clear()
            rp2 = client.post(
                "/api/v1/vps/provision",
                json={"vps_id": "do-k2", "host": "198.51.100.12", "username": "root"},
                headers=oh,
            )
            assert rp2.status_code == 200
            for _ in range(30):
                lst2 = client.get("/api/v1/vps/provision/do-k2/logs", headers=oh).json()
                if lst2["status"] != "running":
                    break
                _t.sleep(0.02)
            assert lst2["status"] == "ok"
            assert "PRIVATE KEY" in str(seen_ssh.get("private_key") or "")
            assert seen_ssh.get("password") is None
        finally:
            _app_m.provision_via_ssh = orig_prov

        # Auto-detect ANY online Windows node (not hardcoded 'omah') as PC relay
        t_win = client.post("/api/v1/vps", json={"vps_id": "pc-kantor"}, headers=oh).json()["agent_token"]
        t_lin = client.post("/api/v1/vps", json={"vps_id": "vps-lin1"}, headers=oh).json()["agent_token"]
        app.state.do_http_call = None
        with (
            client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t_lin}"}) as ws_lin,
            client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t_win}"}) as ws_win,
        ):
            ws_lin.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04"})
            ws_win.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "windows-11"})
            ws_lin.send_json({"type": "ping"})
            assert ws_lin.receive_json()["type"] == "pong"
            ws_win.send_json({"type": "ping"})
            assert ws_win.receive_json()["type"] == "pong"
            assert client.portal.call(app.state.resolve_do_relay_vid, "auto") == "pc-kantor"

    static_dir = Path(__file__).resolve().parents[1] / "induk" / "static"
    html_txt = (static_dir / "index.html").read_text(encoding="utf-8")
    for eid in ("do-create-box", "do-provider", "do-create-btn", "do-relay", "do-auto-replace", "do-replace-delay", "do-log", "do-use-all-btn", "do-replace-all-btn", "prov-queue-box", "prov-owner", "vps-owner-filter"):
        assert eid in html_txt
    assert "Relay: PC (omah)" not in html_txt
    assert "Relay: Auto PC (Windows)" in html_txt


def test_do_relay_requires_pc_online_and_auto_replace_skips_windows(tmp_path: Path):
    import asyncio
    import time as _t
    import induk.app as _app_m

    data_dir = tmp_path / "do_rel_data"
    app = create_app(
        db_path=str(data_dir / "induk.db"),
        data_dir=str(data_dir),
        password="OwnerPass123!",
    )

    with TestClient(app) as client:
        oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        # Without do_http_call mock and with no relay agent connected, auto relay MUST return 503 (never leak Induk IP)
        r_503 = client.post("/api/v1/do/check", json={"tokens": ["dop_v1_valid_secret_token"], "relay_vps_id": "auto"}, headers=oh)
        assert r_503.status_code == 503

        # Register 1 Windows node (omah) and 1 offline Linux node (vps-off1)
        client.post("/api/v1/vps", json={"vps_id": "omah"}, headers=oh)
        client.post("/api/v1/vps", json={"vps_id": "vps-off1"}, headers=oh)
        asyncio.run(app.state.db.update_telemetry("omah", {"state": "IDLE", "os_info": "windows-11"}))
        asyncio.run(app.state.db.update_telemetry("vps-off1", {"state": "RUNNING", "os_info": "ubuntu-22.04"}))
        import sqlite3
        with sqlite3.connect(str(data_dir / "induk.db")) as _con:
            _con.execute("UPDATE nodes SET last_seen = 1.0 WHERE vps_id IN ('omah', 'vps-off1')")
            _con.commit()

        async def _fake_do(tok: str, method: str, path: str, payload=None):
            if method == "GET" and path == "/account":
                return 200, {"account": {"email": "rel@example.com", "status": "active", "droplet_limit": 5}}
            if method == "GET" and path.startswith("/droplets?"):
                return 200, {"droplets": []}
            if method == "GET" and path.startswith("/account/keys"):
                return 200, {"ssh_keys": [{"id": 1, "public_key": "ssh-ed25519 AAAA induk"}]}
            if method == "POST" and path == "/account/keys":
                return 201, {"ssh_key": {"id": 2}}
            if method == "POST" and path == "/droplets":
                return 202, {"droplet": {"id": 701, "name": payload["name"], "status": "new"}}
            if method == "GET" and path == "/droplets/701":
                return 200, {"droplet": {"id": 701, "status": "active", "networks": {"v4": [{"type": "public", "ip_address": "198.51.100.77"}]}}}
            return 404, {}

        prov_calls: list[dict] = []

        async def _fake_prov(**kw):
            prov_calls.append(dict(kw))
            return {"ok": True}

        app.state.do_http_call = _fake_do
        orig_prov = _app_m.provision_via_ssh
        _app_m.provision_via_ssh = _fake_prov
        try:
            r_cr = client.post(
                "/api/v1/do/create",
                json={"tokens": ["dop_v1_valid_secret_token"], "count": 1, "delay_s": 0, "auto_replace": True, "replace_delay_s": 0},
                headers=oh,
            )
            assert r_cr.status_code == 200
            jid = r_cr.json()["job_id"]
            st = {}
            for _ in range(80):
                st = client.get(f"/api/v1/do/jobs/{jid}", headers=oh).json()
                if st.get("status") in ("done", "error"):
                    break
                _t.sleep(0.05)
            assert st["status"] == "done"
            assert len(prov_calls) == 1
            assert prov_calls[0]["vps_id"] == "vps-off1"
            assert prov_calls[0]["host"] == "198.51.100.77"
            assert "PRIVATE KEY" in str(prov_calls[0].get("private_key") or "")
            assert st["droplets"][0]["replace_vps"] == "vps-off1"
            assert st["droplets"][0]["replace_status"] == "ok"
        finally:
            _app_m.provision_via_ssh = orig_prov

        # Auto-detect ANY online Windows node (not hardcoded 'omah') as PC relay
        t_win = client.post("/api/v1/vps", json={"vps_id": "pc-kantor"}, headers=oh).json()["agent_token"]
        t_lin = client.post("/api/v1/vps", json={"vps_id": "vps-lin1"}, headers=oh).json()["agent_token"]
        app.state.do_http_call = None
        with (
            client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t_lin}"}) as ws_lin,
            client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t_win}"}) as ws_win,
        ):
            ws_lin.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04"})
            ws_win.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "windows-11"})
            ws_lin.send_json({"type": "ping"})
            assert ws_lin.receive_json()["type"] == "pong"
            ws_win.send_json({"type": "ping"})
            assert ws_win.receive_json()["type"] == "pong"
            assert client.portal.call(app.state.resolve_do_relay_vid, "auto") == "pc-kantor"


def test_linode_check_and_create_auto_create_flow(tmp_path: Path):
    import time as _t

    data_dir = tmp_path / "linode_data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")

    created_payloads: list[dict] = []
    polls_by_id: dict[int, int] = {}
    fail_create = [False]

    async def fake_linode(tok: str, method: str, path: str, payload=None, provider: str = "digitalocean"):
        assert provider == "linode"
        if method == "GET" and path == "/account":
            return 200, {"email": "linode-user@example.com", "balance": 0.0}
        if method == "GET" and path.startswith("/linode/instances?"):
            return 200, {"data": [{"id": 99, "label": "existing-1"}], "pages": 1, "results": 1}
        if method == "POST" and path == "/linode/instances":
            if fail_create[0]:
                return 400, {"errors": [{"reason": "Account billing limit reached"}]}
            created_payloads.append(dict(payload or {}))
            nid = 500 + len(created_payloads)
            polls_by_id[nid] = 0
            return 200, {
                "id": nid,
                "label": payload["label"],
                "status": "provisioning",
                "ipv4": [f"172.104.50.{nid - 490}"],
            }
        if method == "GET" and path.startswith("/linode/instances/"):
            nid = int(path.rsplit("/", 1)[-1])
            polls_by_id[nid] = polls_by_id.get(nid, 0) + 1
            st = "running" if polls_by_id[nid] >= 1 else "booting"
            return 200, {"id": nid, "status": st, "ipv4": [f"172.104.50.{nid - 490}"]}
        return 404, {}

    app.state.do_http_call = fake_linode

    with TestClient(app) as client:
        oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        rc = client.post("/api/v1/do/check", json={"provider": "linode", "tokens": ["linode_tok_valid_12345"]}, headers=oh)
        assert rc.status_code == 200, rc.text
        cj = rc.json()
        assert cj["provider"] == "linode"
        assert cj["existing_count"] == 1
        assert cj["remaining"] is None

        r_ok = client.post(
            "/api/v1/do/create",
            json={
                "provider": "linode",
                "tokens": ["linode_tok_valid_12345"],
                "count": 2,
                "region": "ap-south",
                "size": "g6-dedicated-4",
                "image": "linode/ubuntu22.04",
                "name_prefix": "linode--ded-4c8g",
                "delay_s": 0,
            },
            headers=oh,
        )
        assert r_ok.status_code == 200, r_ok.text
        jid = r_ok.json()["job_id"]
        st = {}
        for _ in range(60):
            st = client.get(f"/api/v1/do/jobs/{jid}", headers=oh).json()
            if st.get("status") in ("done", "error"):
                break
            _t.sleep(0.05)
        assert st["status"] == "done", st
        assert st["provider"] == "linode"
        assert len(st["droplets"]) == 2
        assert st["droplets"][0]["ip"] == "172.104.50.11"
        assert st["droplets"][1]["status"] == "running"
        assert all("--" not in p["label"] and p["authorized_keys"] and p["root_pass"] and p["booted"] is True for p in created_payloads)

        fail_create[0] = True
        r_err = client.post(
            "/api/v1/do/create",
            json={
                "provider": "linode",
                "tokens": ["linode_tok_valid_12345"],
                "count": 1,
                "region": "ap-south",
                "size": "g6-dedicated-4",
                "image": "linode/ubuntu22.04",
                "name_prefix": "linode-ded-4c8g",
                "delay_s": 0,
            },
            headers=oh,
        )
        assert r_err.status_code == 200
        ejid = r_err.json()["job_id"]
        est = {}
        for _ in range(40):
            est = client.get(f"/api/v1/do/jobs/{ejid}", headers=oh).json()
            if est.get("status") in ("done", "error"):
                break
            _t.sleep(0.05)
        assert est["status"] == "error"
        assert "Account billing limit reached" in est["error"]


def test_vip_defaults_and_running_only_state_backup(tmp_path: Path):
    import io
    import zipfile

    data_dir = tmp_path / "sb_data"
    app = create_app(
        db_path=str(data_dir / "induk.db"),
        data_dir=str(data_dir),
        password="OwnerPass123!",
        state_backup_interval_s=0.0,
    )

    with TestClient(app) as client:
        oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post("/api/v1/users", json={"username": "vip_sb", "password": "VipSbPass123!", "tier": "vip20"}, headers=oh).status_code == 201
        vh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_sb", "password": "VipSbPass123!"}).json()["token"]}

        t_run = client.post("/api/v1/vps", json={"vps_id": "vsb-run", "owner_user": "vip_sb"}, headers=oh).json()["agent_token"]
        t_idle = client.post("/api/v1/vps", json={"vps_id": "vsb-idle", "owner_user": "vip_sb"}, headers=oh).json()["agent_token"]

        # VIP dispatch defaults to workers=4, tabs=2, browsers=4, two-tab
        rd = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vsb-run", "vsb-idle"], "combo_text": "u1:p1\nu2:p2", "filename": "active_job.txt"},
            headers=vh,
        )
        assert rd.status_code == 200, rd.text
        jid = rd.json()["job_id"]
        cmd_run = rd.json()["queued"][0]["payload"]
        assert ["--workers", "4"] == cmd_run["args"][-4:-2] or "--workers" in cmd_run["args"]
        assert "--tabs" in cmd_run["args"] and cmd_run["args"][cmd_run["args"].index("--tabs") + 1] == "2"
        assert "--browsers" in cmd_run["args"] and cmd_run["args"][cmd_run["args"].index("--browsers") + 1] == "4"
        assert "--two-tab" in cmd_run["args"]

        # Seed old finished vps_outputs zip (must NOT be included by active_only backup)
        for vid in ("vsb-run", "vsb-idle"):
            vo_dir = data_dir / "tenants" / "vip_sb" / "vps_outputs"
            vo_dir.mkdir(parents=True, exist_ok=True)
            zb = io.BytesIO()
            with zipfile.ZipFile(zb, "w") as zf:
                zf.writestr("old_finished/hit_valid.txt", "stale:pass\n")
            (vo_dir / f"{vid}.zip").write_bytes(zb.getvalue())

        # Connect both agents; set vsb-run RUNNING and vsb-idle IDLE, upload partial output for vsb-run
        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t_run}"}) as ws_r, \
             client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t_idle}"}) as ws_i:
            ws_r.send_json({"type": "telemetry", "agent_state": "RUNNING", "job_id": jid, "progress": {"checked": 1, "total": 1}})
            ws_i.send_json({"type": "telemetry", "agent_state": "IDLE", "job_id": "", "progress": {"checked": 0, "total": 0}})
            ws_r.send_json({"type": "ping"})
            while ws_r.receive_json().get("type") != "pong":
                pass
            ws_i.send_json({"type": "ping"})
            while ws_i.receive_json().get("type") != "pong":
                pass

            zp = io.BytesIO()
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("hit_valid.txt", "live_u:live_p\n")
                zf.writestr(".done_valid.txt", "live_u\n")
            assert client.post(
                f"/api/v1/agent/output/{jid}?partial=1",
                content=zp.getvalue(),
                headers={"Authorization": f"Bearer {t_run}"},
            ).status_code == 200
            assert client.post(
                "/api/v1/agent/hits",
                json={"job_id": jid, "hit_type": "OTP", "lines": ["otp_u:otp_p|2FA|2026-12-17"]},
                headers={"Authorization": f"Bearer {t_run}"},
            ).status_code == 200

            res_sb = client.portal.call(app.state.run_state_backup_once)
            assert res_sb["backed_up"] == ["vsb-run"]
            assert res_sb["skipped"] >= 1

        rb_run = data_dir / "tenants" / "vip_sb" / "restore_bundles" / "vsb-run.zip"
        rb_idle = data_dir / "tenants" / "vip_sb" / "restore_bundles" / "vsb-idle.zip"
        assert rb_run.is_file()
        assert not rb_idle.exists()
        with zipfile.ZipFile(rb_run, "r") as zf:
            names = set(zf.namelist())
            assert any(n.endswith("active_job/hit_valid.txt") for n in names)
            assert any(n.endswith("active_job/hit_2fa.txt") for n in names)
            assert not any("old_finished" in n for n in names)


def test_audit_fixes_broker_status_bulk_partial_and_done_strip(tmp_path: Path):
    import io
    import zipfile
    import old_browser_vpn as _obv

    assert _obv._extract_done_norm_key("U1:P1|sess123|guid|2026-12-17T00:00:00", ".done_valid.txt") == "u1:P1"

    data_dir = tmp_path / "aud_data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path == "/status":
            return 200, {"max_slots": 78, "active_slots": 20, "leases": []}
        if method == "POST" and path == "/lease":
            return 200, {"lease_id": "gw_l1", "proxies": ["http://p:1@1.1.1.1:20001"] * int((payload or {}).get("count") or 1)}
        return 200, {"ok": True}

    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.post("/api/v1/users", json={"username": "vip_m", "password": "VipMPass123!", "tier": "custom", "max_vpn_slots": 5, "max_vps": 1}, headers=oh).status_code == 201
        vh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_m", "password": "VipMPass123!"}).json()["token"]}
        tok_v = client.post("/api/v1/vps", json={"vps_id": "vm-1", "owner_user": "vip_m"}, headers=oh).json()["agent_token"]
        ah = {"Authorization": f"Bearer {tok_v}"}

        # GET /api/v1/agent/vpn/status caps available slots to VIP quota (5)
        rs = client.get("/api/v1/agent/vpn/status", headers=ah)
        assert rs.status_code == 200 and rs.json()["max_slots"] == 5

        # Non-numeric ttl_s falls back cleanly without 500
        rl = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": "bad"}, headers=ah)
        assert rl.status_code == 200

        # Bulk START defaults VIP workers=4 and injects --tabs 2 --browsers 4; 2 nodes * 4 > 5 quota rejected
        t_v2 = client.post("/api/v1/vps", json={"vps_id": "vm-2", "owner_user": "lilvoda"}, headers=oh)
        assert t_v2.status_code == 201
        rb = client.post("/api/v1/commands/bulk", json={"vps_ids": ["vm-1"], "type": "START", "payload": {"workers": "auto", "job_id": "j1"}}, headers=vh)
        assert rb.status_code == 200
        b_args = rb.json()["queued"][0]["payload"]["args"]
        assert "--tabs" in b_args and b_args[b_args.index("--tabs") + 1] == "2"
        assert "--browsers" in b_args and b_args[b_args.index("--browsers") + 1] == "4"

        # Finalized output (.done) cannot be overwritten by stale partial=1 upload
        rd = client.post("/api/v1/jobs/dispatch", json={"vps_ids": ["vm-1"], "combo_text": "a:b", "filename": "fin.txt"}, headers=vh)
        jid = rd.json()["job_id"]
        z_fin, z_stale = io.BytesIO(), io.BytesIO()
        with zipfile.ZipFile(z_fin, "w") as zf:
            zf.writestr("hit_valid.txt", "final:hit\n")
        with zipfile.ZipFile(z_stale, "w") as zf:
            zf.writestr("hit_valid.txt", "stale:hit\n")
        assert client.post(f"/api/v1/agent/output/{jid}", content=z_fin.getvalue(), headers=ah).status_code == 200
        assert client.post(f"/api/v1/agent/output/{jid}?partial=1", content=z_stale.getvalue(), headers=ah).status_code == 200
        saved_zip = data_dir / "tenants" / "vip_m" / "jobs" / jid / "outputs" / "vm-1.zip"
        with zipfile.ZipFile(saved_zip, "r") as zf:
            assert "final:hit" in zf.read("hit_valid.txt").decode()
            assert "stale:hit" not in zf.read("hit_valid.txt").decode()


def test_multi_gateway_pool_add_route_aggregate_and_remove(tmp_path: Path, monkeypatch):
    import time

    for env_k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(env_k, raising=False)
    data_dir = tmp_path / "mgw_data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")

    calls: list[tuple[str, str]] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        calls.append((method, path))
        if method == "GET" and path.endswith("/status"):
            if "10.0.0.1" in path:
                return 200, {"ok": True, "active_slots": 70, "max_slots": 81, "total_configs": 5000, "unique_configs": 2000, "fresh_configs": 500, "cooldown_configs": 100, "uptime_s": 50.0, "providers": [{"provider": "proton", "active": 30, "cap": 36, "ready": 500, "total": 893, "next_cd_s": 10.0}], "leases": []}
            if "10.0.0.2" in path:
                return 200, {"ok": True, "active_slots": 5, "max_slots": 60, "total_configs": 4000, "unique_configs": 1500, "fresh_configs": 1200, "cooldown_configs": 20, "uptime_s": 30.0, "providers": [{"provider": "proton", "active": 5, "cap": 36, "ready": 800, "total": 893, "next_cd_s": 5.0}], "leases": []}
            return 200, {"ok": True, "active_slots": 70, "max_slots": 81}
        if method == "POST" and path.endswith("/lease"):
            return 200, {"lease_id": "lid-gw2", "proxies": ["http://u:p@10.0.0.2:20001"] * int((payload or {}).get("count") or 1), "expires_at": time.time() + 300}
        if method == "POST" and (path.endswith("/rotate") or path.endswith("/heartbeat") or path.endswith("/release")):
            return 200, {"ok": True, "expires_at": time.time() + 300}
        return 404, {"ok": False}

    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        tok_a = client.post("/api/v1/vps", json={"vps_id": "n1", "owner_user": "lilvoda"}, headers=oh).json()["agent_token"]
        ah = {"Authorization": f"Bearer {tok_a}"}

        # Initial single gateway switch, then add second gateway
        assert client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh).status_code == 200
        r_add = client.post("/api/v1/vpn/gateway/add", json={"gateway_url": "http://10.0.0.2:8080", "gateway_token": "tok2", "verify": True}, headers=oh)
        assert r_add.status_code == 200 and r_add.json()["count"] == 2

        # Aggregated owner + agent status
        rg = client.get("/api/v1/vpn/gateway", headers=oh)
        assert rg.status_code == 200 and rg.json()["max_slots"] == 141 and rg.json()["active_slots"] == 75
        assert len(rg.json()["gateways"]) == 2
        rs = client.get("/api/v1/agent/vpn/status", headers=ah)
        assert rs.status_code == 200 and rs.json()["max_slots"] == 141 and rs.json()["active_slots"] == 75

        # Lease routes to gw2 (55 free slots vs 11 on gw1), then rotate/heartbeat follow lease to gw2
        calls.clear()
        rl = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah)
        assert rl.status_code == 200 and rl.json()["lease_id"] == "lid-gw2"
        assert ("POST", "http://10.0.0.2:8080/lease") in calls
        assert client.post("/api/v1/agent/vpn/rotate", json={"lease_id": "lid-gw2", "proxy": "http://u:p@10.0.0.2:20001"}, headers=ah).status_code == 200
        assert ("POST", "http://10.0.0.2:8080/rotate") in calls
        assert client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": "lid-gw2"}, headers=ah).status_code == 200
        assert ("POST", "http://10.0.0.2:8080/heartbeat") in calls

        # Removing gw2 succeeds; removing last remaining gw1 returns 400
        r_rm = client.post("/api/v1/vpn/gateway/remove", json={"gateway_url": "http://10.0.0.2:8080"}, headers=oh)
        assert r_rm.status_code == 200 and r_rm.json()["count"] == 1
        assert client.post("/api/v1/vpn/gateway/remove", json={"gateway_url": "http://10.0.0.1:8080"}, headers=oh).status_code == 400


def test_multi_gateway_reconcile_and_reload_preserve_secondary_leases(tmp_path, monkeypatch):
    """Reconcile must poll all pool gateways without wiping gw2 leases, and restart reload must keep gw_url."""
    import time

    for env_k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(env_k, raising=False)
    data_dir = tmp_path / "data"
    calls: list[tuple[str, str]] = []
    now_t = time.time()

    async def _fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        calls.append((method, path))
        if path.endswith("/status"):
            if "10.0.0.2" in path:
                return 200, {
                    "ok": True,
                    "active_slots": 4,
                    "max_slots": 80,
                    "leases": [{"lease_id": "lid-gw2", "client": "lilvoda:vps-r1", "tenant": "lilvoda", "count": 4, "expires_at": now_t + 300}],
                    "providers": [],
                }
            return 200, {"ok": True, "active_slots": 70, "max_slots": 80, "leases": [], "providers": []}
        if path == "http://10.0.0.2:8080/lease":
            return 200, {"ok": True, "lease_id": "lid-gw2", "proxies": ["http://u:p@10.0.0.2:20001"], "expires_at": now_t + 300}
        if path == "http://10.0.0.2:8080/heartbeat":
            return 200, {"ok": True, "expires_at": now_t + 360}
        return 404, {"ok": False, "error": "unknown lease"}

    app1 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app1.state.gw_http_call = _fake_gw
    with TestClient(app1) as c1:
        oh = {"X-UI-Token": c1.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        tok_a = c1.post("/api/v1/vps", json={"vps_id": "vps-r1", "owner_user": "lilvoda"}, headers=oh).json()["agent_token"]
        ah = {"Authorization": f"Bearer {tok_a}"}
        assert c1.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh).status_code == 200
        assert c1.post("/api/v1/vpn/gateway/add", json={"gateway_url": "http://10.0.0.2:8080", "gateway_token": "tok2", "verify": True}, headers=oh).status_code == 200
        rl = c1.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah)
        assert rl.status_code == 200 and rl.json()["lease_id"] == "lid-gw2"

        # Trigger reconcile with an unknown lease id; gw2 lease must survive and still route to gw2
        assert c1.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": "lid-missing"}, headers=ah).status_code == 404
        calls.clear()
        assert c1.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": "lid-gw2"}, headers=ah).status_code == 200
        assert ("POST", "http://10.0.0.2:8080/heartbeat") in calls

    # Simulate Induk restart: reload broker_leases.json and verify gw_url is preserved
    app2 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app2.state.gw_http_call = _fake_gw
    with TestClient(app2) as c2:
        calls.clear()
        assert c2.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": "lid-gw2"}, headers=ah).status_code == 200
        assert ("POST", "http://10.0.0.2:8080/heartbeat") in calls


def test_agent_auto_resume_start_failure_does_not_lock_stop_requested(tmp_path):
    """A transient failure inside _start_checker during auto-resume must not persist stop_requested=True."""
    import json
    import time
    import agent as ag

    work = tmp_path / "work"
    work.mkdir()
    st = work / ".agent_state"
    jid = "job-resume-err"
    jdir = st / "jobs" / jid
    jdir.mkdir(parents=True)
    (jdir / "combo.txt").write_text("a:b\n", encoding="utf-8")
    out_dir = work / "output" / jid
    out_dir.mkdir(parents=True)
    st_json = out_dir / "status.json"
    st_json.write_text(json.dumps({"stats": {"status": "VPN_LEASE_LOST", "total": 100, "checked": 10}}), encoding="utf-8")

    a = ag.MuseAgent(vps_id="vps-1", induk_url="http://127.0.0.1:9", token="tok", work_dir=str(work))
    payload = {"job_id": jid, "sync_vpn": True}
    a.active_job = {
        "job_id": jid,
        "payload": payload,
        "status_json": str(st_json),
        "auto_resumes": 0,
        "lifetime_resumes": 0,
        "started_at": time.time(),
    }
    a.save_active_job(a.active_job)
    a._http_request = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("offline"))  # type: ignore[method-assign]
    a._sync_vpn_bundle = lambda: (_ for _ in ()).throw(RuntimeError("transient vpn sync err"))  # type: ignore[method-assign]

    try:
        a._start_checker(payload, upload_prev=False, auto_resumes=1)
    except RuntimeError:
        pass

    assert not (a.active_job or {}).get("stop_requested")
    can_res, _, _ = a._can_auto_resume(a.active_job)
    assert can_res is True


def test_hybrid_dataimpulse_overflow_rotate_quota_and_traffic_accounting(tmp_path, monkeypatch):
    """Split-pool hybrid routes up to max_vpn_slots to VPN, overflows to DataImpulse, rotates in 0ms, and enforces exact GB cap."""
    import time

    for env_k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(env_k, raising=False)
    data_dir = tmp_path / "hyb_data"
    gw_calls: list[tuple[str, str]] = []

    async def _fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_calls.append((method, path))
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "active_slots": 4, "max_slots": 80, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            return 200, {"lease_id": "lid-vpn1", "proxies": ["http://u:p@10.0.0.1:20001"] * 4, "expires_at": time.time() + 420}
        return 200, {"ok": True, "expires_at": time.time() + 420}

    app1 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app1.state.gw_http_call = _fake_gw
    with TestClient(app1) as c1:
        oh = {"X-UI-Token": c1.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        tok1 = c1.post("/api/v1/vps", json={"vps_id": "vps-h1", "owner_user": "lilvoda"}, headers=oh).json()["agent_token"]
        tok2 = c1.post("/api/v1/vps", json={"vps_id": "vps-h2", "owner_user": "lilvoda"}, headers=oh).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {tok1}"}
        ah2 = {"Authorization": f"Bearer {tok2}"}

        assert c1.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh).status_code == 200
        rh = c1.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:user1:pass1", "max_vpn_slots": 4, "quota_limit_gb": 0.001},
            headers=oh,
        )
        assert rh.status_code == 200
        hdata = rh.json()
        assert hdata["enabled"] is True and hdata["proxy_count"] == 1
        assert hdata["proxies_masked"] == ["socks5://user1:***@gw.dataimpulse.com:823"]

        # VPS 1 fits inside max_vpn_slots=4 -> gets FREE VPN lease
        r1 = c1.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah1)
        assert r1.status_code == 200 and r1.json()["lease_id"] == "lid-vpn1"

        # VPS 2 exceeds max_vpn_slots=4 -> overflows directly to DataImpulse with sticky sessions
        gw_calls.clear()
        r2 = c1.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah2)
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["mode"] == "dataimpulse" and d2["metered"] is True and d2["lease_id"].startswith("di_")
        assert len(d2["proxies"]) == 4 and len(set(d2["proxies"])) == 4
        assert all(";sessid." in p for p in d2["proxies"])
        assert not gw_calls  # zero calls to VPN gateway on overflow!

        # Single-gateway GET /api/v1/vpn/gateway MUST also return hybrid state and [DI] leases
        rg = c1.get("/api/v1/vpn/gateway", headers=oh).json()
        assert rg.get("hybrid", {}).get("enabled") is True and rg["hybrid"]["active_hybrid_slots"] == 4
        assert any(ls.get("lease_id") == d2["lease_id"] for ls in (rg.get("leases") or []))

        # Rotate slot 0 + report traffic delta (500 KB)
        r_rot = c1.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": d2["lease_id"], "proxy": d2["proxies"][0], "traffic_delta": {"tx": 200000, "rx": 300000}},
            headers=ah2,
        )
        assert r_rot.status_code == 200 and r_rot.json()["proxy"] != d2["proxies"][0] and ";sessid." in r_rot.json()["proxy"]

        # Heartbeat pushes cumulative bytes over 0.001 GB (1,000,000 B) -> 403 quota limit
        r_hb = c1.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": d2["lease_id"], "traffic_delta": {"tx": 200000, "rx": 400000}},
            headers=ah2,
        )
        assert r_hb.status_code == 403 and "quota" in r_hb.json()["error"].lower()

    # Restart Induk: traffic totals & quota_exceeded persist on disk
    app2 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app2.state.gw_http_call = _fake_gw
    with TestClient(app2) as c2:
        oh2 = {"X-UI-Token": c2.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        hv = c2.get("/api/v1/vpn/hybrid", headers=oh2).json()
        assert hv["used_bytes_tx"] == 400000 and hv["used_bytes_rx"] == 700000 and hv["used_bytes_total"] == 1100000
        assert hv["per_vps_bytes"]["vps-h2"] == 1100000 and hv["quota_exceeded"] is True


def test_local_metering_proxy_exact_wire_bytes_and_host_block(monkeypatch):
    """_LocalMeteringProxy blocks telemetry hosts at TCP level (0 upstream bytes) and counts exact TX+RX bytes."""
    import asyncio
    import base64
    import sys
    import types

    if "playwright.async_api" not in sys.modules:
        pw_mod = types.ModuleType("playwright")
        pw_async = types.ModuleType("playwright.async_api")
        pw_async.async_playwright = None  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "playwright", pw_mod)
        monkeypatch.setitem(sys.modules, "playwright.async_api", pw_async)
    if "Crypto.Cipher" not in sys.modules:
        c_mod = types.ModuleType("Crypto")
        c_cip = types.ModuleType("Crypto.Cipher")
        c_cip.AES = object  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "Crypto", c_mod)
        monkeypatch.setitem(sys.modules, "Crypto.Cipher", c_cip)
    import old_browser_vpn as obv

    async def _run():
        upstream_seen = []

        async def _mock_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                upstream_seen.append(head)
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                payload = await reader.read(1024)
                if payload:
                    writer.write(b"RESP:" + payload)
                    await writer.drain()
            finally:
                writer.close()

        up_srv = await asyncio.start_server(_mock_upstream, "127.0.0.1", 0)
        up_port = up_srv.sockets[0].getsockname()[1]
        mp = obv._LocalMeteringProxy()
        await mp.start()
        try:
            local_url = mp.register_slot(f"http://di_u:di_p@127.0.0.1:{up_port}")
            parsed = obv.parse_proxy(local_url)
            assert parsed and parsed["username"] == "m1"
            auth_b64 = base64.b64encode(f"{parsed['username']}:{parsed['password']}".encode()).decode()

            # 1. Blocked host rejected locally with 403 and 0 upstream bytes
            r1, w1 = await asyncio.open_connection("127.0.0.1", mp.port)
            w1.write(f"CONNECT google-analytics.com:443 HTTP/1.1\r\nHost: google-analytics.com:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n".encode())
            await w1.drain()
            resp1 = await r1.read(512)
            w1.close()
            assert b"403 Forbidden" in resp1
            assert mp.tx_bytes == 0 and mp.rx_bytes == 0 and not upstream_seen

            # 2. Allowed host relays & counts exact TX (CONNECT + body) and RX (200 head + body)
            r2, w2 = await asyncio.open_connection("127.0.0.1", mp.port)
            w2.write(f"CONNECT accountmtapi.mobilelegends.com:443 HTTP/1.1\r\nHost: accountmtapi.mobilelegends.com:443\r\nProxy-Authorization: Basic {auth_b64}\r\n\r\n".encode())
            await w2.drain()
            est = await r2.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in est
            body_tx = b"HELLO-METER-12345"
            w2.write(body_tx)
            await w2.drain()
            w2.write_eof()
            echo = await r2.read(1024)
            w2.close()
            assert echo == b"RESP:" + body_tx
            await asyncio.sleep(0.05)

            exp_tx = len(upstream_seen[0]) + len(body_tx)
            exp_rx = len(b"HTTP/1.1 200 Connection Established\r\n\r\n") + len(echo)
            assert mp.tx_bytes == exp_tx and mp.rx_bytes == exp_rx
            d1 = mp.take_delta()
            assert d1 == {"tx": exp_tx, "rx": exp_rx}
            assert mp.take_delta() == {"tx": 0, "rx": 0}

            # 3. Static HTML cache helper accepts clean LOGIN_PAGE SPA HTML, rejects Set-Cookie & WAF pages
            good_html = b"<!DOCTYPE html><html><body><div id=\"app\"></div>" + (b"x" * 1100) + b"</body></html>"
            waf_html = b"<!DOCTYPE html><html><body><div id=\"app\">aliyun waf captcha</div>" + (b"x" * 1100) + b"</body></html>"
            assert obv._is_cacheable_static(200, {"content-type": "text/html"}, good_html, allow_html=True) is True
            assert obv._is_cacheable_static(200, {"content-type": "text/html"}, waf_html, allow_html=True) is False
            assert obv._is_cacheable_static(200, {"content-type": "text/html", "set-cookie": "sid=1"}, good_html, allow_html=True) is False
        finally:
            await mp.stop()
            up_srv.close()

    asyncio.run(_run())


def test_provisioner_sftp_version_trap_win_offline_and_microsocks(tmp_path: Path):
    import json
    import os
    import tarfile
    from induk.provisioner import (
        _SFTP_GW_CODE_PATHS,
        _pack_sftp_code_tar,
        _render_bootstrap_body,
        _render_bootstrap_windows_body,
        _render_gateway_setup_script,
        _resolve_repo_dir,
    )

    repo_dir = _resolve_repo_dir()
    assert not os.path.exists(os.path.join(repo_dir, ".ufp_version"))
    tar_p = _pack_sftp_code_tar(repo_dir, _SFTP_GW_CODE_PATHS)
    assert tar_p and os.path.isfile(tar_p)
    try:
        with tarfile.open(tar_p, "r:gz") as tf:
            names = tf.getnames()
            assert ".ufp_version" in names
            ver = json.loads(tf.extractfile(".ufp_version").read().decode("utf-8"))  # type: ignore[union-attr]
            assert isinstance(ver.get("commit"), str) and len(ver["commit"]) >= 7
            assert "ts" in ver and "subject" in ver
    finally:
        os.unlink(tar_p)
    assert not os.path.exists(os.path.join(repo_dir, ".ufp_version"))

    boot_unix = _render_bootstrap_body("https://induk.test", "vps-1", "tok1")
    assert 'trap \'rm -f "$INNER" /tmp/ufasproxy_code.tar.gz\' EXIT' in boot_unix

    boot_win = _render_bootstrap_windows_body("https://induk.test", "win-1", "tok1")
    assert "Write-Warning" in boot_win and "$global:LASTEXITCODE=0" in boot_win

    gw_sc = _render_gateway_setup_script("203.0.113.55", 22, "43.128.98.125", 8080, 80, "", "https://github.com/lilvoda/ufasproxy.git")
    assert "dnf install -y microsocks || true" in gw_sc
    assert "pacman -Sy --noconfirm --needed microsocks || true" in gw_sc


def test_latest_versions_ufp_version_fallback_and_github_offline_cooldown(tmp_path: Path, monkeypatch):
    import json
    import subprocess
    import time

    repo_dir = tmp_path / "sftp_repo"
    repo_dir.mkdir()
    (repo_dir / ".ufp_version").write_text(
        json.dumps({"commit": "abc1234", "ts": 1700000000, "subject": "sftp deploy"}),
        encoding="utf-8",
    )
    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(repo_dir), password="OwnerPass123!")

    ls_remote_calls: list[float] = []
    real_run = subprocess.run

    def _fake_run(cmd, *args, **kwargs):
        if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and cmd[0] == "git":
            if "ls-remote" in cmd:
                ls_remote_calls.append(float(kwargs.get("timeout") or 0.0))
                raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout") or 2.0)
            if "log" in cmd:
                return subprocess.CompletedProcess(cmd, 128, "", "fatal: not a git repository")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", _fake_run)

    with TestClient(app) as client:
        ohdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        r1 = client.get("/api/v1/vps", headers=ohdr)
        assert r1.status_code == 200
        assert r1.json()["latest_version"] == {"commit": "abc1234", "ts": 1700000000, "subject": "sftp deploy"}
        assert ls_remote_calls == [2.0]
        assert app.state._latest_ver_cache["client_fail_until"] > time.monotonic()

        # Simulate 60s cache expiry: cooldown suppresses repeated git ls-remote stalls
        app.state._latest_ver_cache["ts"] = 0.0
        r2 = client.get("/api/v1/vps", headers=ohdr)
        assert r2.status_code == 200
        assert r2.json()["latest_version"] == {"commit": "abc1234", "ts": 1700000000, "subject": "sftp deploy"}
        assert ls_remote_calls == [2.0]
