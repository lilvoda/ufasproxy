import base64
from fastapi.testclient import TestClient
from induk.app import create_app


def test_credential_login_basic_auth_and_rate_limit(tmp_path):
    app = create_app(db_path=str(tmp_path / "cred.db"), data_dir=str(tmp_path))
    with TestClient(app) as client:
        # API key disabled unless explicitly configured
        assert client.get("/api/v1/vps", headers={"X-API-Key": "anything"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "wrong"}).status_code == 401

        res = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "adminvoda@"})
        assert res.status_code == 200
        tok = res.json()["token"]
        assert client.get("/api/v1/vps", headers={"X-UI-Token": tok}).status_code == 200

        # Token survives server restart (new app instance with same credentials)
        app_restarted = create_app(db_path=str(tmp_path / "cred.db"), data_dir=str(tmp_path))
        with TestClient(app_restarted) as c2:
            assert c2.get("/api/v1/vps", headers={"X-UI-Token": tok}).status_code == 200

        # HTTP Basic Auth works directly too
        b64 = base64.b64encode(b"lilvoda:adminvoda@").decode("ascii")
        assert client.get("/api/v1/vps", headers={"Authorization": f"Basic {b64}"}).status_code == 200

        # Logout revokes session token
        assert client.post("/api/v1/auth/logout", headers={"X-UI-Token": tok}).status_code == 200
        assert client.get("/api/v1/vps", headers={"X-UI-Token": tok}).status_code == 401

        # Rate limiter triggers 429 after 10 failures (1 revoked-token fail above + 9 bad logins)
        for _ in range(9):
            assert client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "bad"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "bad"}).status_code == 429


def test_auth_rate_limit(tmp_path):
    app = create_app(db_path=str(tmp_path / "rl.db"), api_key="admin-key", data_dir=str(tmp_path))
    with TestClient(app) as client:
        for _ in range(10):
            assert client.get("/api/v1/vps", headers={"X-API-Key": "bad"}).status_code == 401
        assert client.get("/api/v1/vps", headers={"X-API-Key": "bad"}).status_code == 429


def test_health_and_ws_reconnect_flush(tmp_path):
    app = create_app(db_path=str(tmp_path / "induk.db"), api_key="admin-key", data_dir=str(tmp_path))
    with TestClient(app) as client:
        r = client.get("/api/v1/health")
        assert r.status_code == 200 and r.json()["db"] == "wal"

        hdr = {"X-API-Key": "admin-key"}
        created = client.post("/api/v1/vps", json={"vps_id": "vps-1", "name": "VPS 1", "default_workers": 4}, headers=hdr)
        assert created.status_code == 201
        agent_tok = created.json()["agent_token"]

        blk = client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["vps-1"], "type": "START", "payload": {"workers": 4}},
            headers=hdr,
        )
        assert blk.status_code == 200
        cmd_id = blk.json()["queued"][0]["cmd_id"]

        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {agent_tok}"}) as ws:
            msg = ws.receive_json()
            assert msg["type"] == "command" and msg["command"]["cmd_id"] == cmd_id
            ws.send_json({"type": "cmd_ack", "cmd_id": cmd_id, "ok": True, "message": "ok"})
            ws.send_json(
                {
                    "type": "telemetry",
                    "agent_state": "RUNNING",
                    "progress": {"checked": 5, "total": 10},
                    "log_tail": ["l"] * 80,
                }
            )
            ws.send_json({"type": "ping"})
            assert ws.receive_json()["type"] == "pong"

        assert (
            client.get("/api/v1/agent/pending-commands", headers={"Authorization": f"Bearer {agent_tok}"}).json()[
                "commands"
            ]
            == []
        )
        nodes = client.get("/api/v1/vps", headers=hdr).json()["nodes"]
        assert nodes[0]["telemetry"]["log_tail"] and len(nodes[0]["telemetry"]["log_tail"]) <= 50


def test_vpn_gateway_release_single_and_all(tmp_path, monkeypatch):
    import http.server
    import json
    import threading

    seen: list[tuple[str, str, dict | None]] = []
    active = {
        "lease_aaa": {"lease_id": "lease_aaa", "client": "ct-1", "count": 4, "active_proxies": 4, "slots": [1, 2, 3, 4], "rem_ttl_s": 120},
        "lease_bbb": {"lease_id": "lease_bbb", "client": "vps-1", "count": 3, "active_proxies": 3, "slots": [5, 6, 7], "rem_ttl_s": 110},
    }

    class _MockGw(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append(("GET", self.path, None))
            body = json.dumps({"ok": True, "active_slots": sum(x["count"] for x in active.values()), "max_slots": 80, "leases": list(active.values())}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            payload = json.loads(self.rfile.read(ln).decode()) if ln else {}
            seen.append(("POST", self.path, payload))
            lid = payload.get("lease_id", "")
            item = active.pop(lid, None)
            if item is None:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"ok":false,"error":"unknown lease"}')
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "released": item["count"]}).encode())

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGw)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("INDUK_GATEWAY_URL", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-secret")
        app = create_app(db_path=str(tmp_path / "gw.db"), api_key="admin-key", data_dir=str(tmp_path))
        hdr = {"X-API-Key": "admin-key"}
        with TestClient(app) as client:
            assert client.post("/api/v1/vpn/gateway/release", json={}, headers=hdr).status_code == 422
            r1 = client.post("/api/v1/vpn/gateway/release", json={"lease_id": "lease_aaa"}, headers=hdr)
            assert r1.status_code == 200
            assert r1.json()["released_leases"] == ["lease_aaa"] and r1.json()["released_slots"] == 4
            assert client.post("/api/v1/vpn/gateway/release", json={"lease_id": "lease_aaa"}, headers=hdr).status_code == 404
            r_all = client.post("/api/v1/vpn/gateway/release", json={"all": True}, headers=hdr)
            assert r_all.status_code == 200
            assert r_all.json()["released_leases"] == ["lease_bbb"] and r_all.json()["released_slots"] == 3
    finally:
        srv.shutdown()
        srv.server_close()
