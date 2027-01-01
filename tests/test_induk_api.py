import base64
from fastapi.testclient import TestClient
from induk.app import create_app


def test_credential_login_basic_auth_and_rate_limit(tmp_path):
    app = create_app(db_path=str(tmp_path / "cred.db"), data_dir=str(tmp_path), password="test-owner-pass!")
    with TestClient(app) as client:
        # API key disabled unless explicitly configured
        assert client.get("/api/v1/vps", headers={"X-API-Key": "anything"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "wrong"}).status_code == 401

        res = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "test-owner-pass!"})
        assert res.status_code == 200
        tok = res.json()["token"]
        assert client.get("/api/v1/vps", headers={"X-UI-Token": tok}).status_code == 200

        # Token survives server restart (new app instance with same credentials)
        app_restarted = create_app(db_path=str(tmp_path / "cred.db"), data_dir=str(tmp_path), password="test-owner-pass!")
        with TestClient(app_restarted) as c2:
            assert c2.get("/api/v1/vps", headers={"X-UI-Token": tok}).status_code == 200

        # HTTP Basic Auth works directly too
        b64 = base64.b64encode(b"lilvoda:test-owner-pass!").decode("ascii")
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


def test_remaining_combo_recover_and_done_valid_excluded_from_zip(tmp_path):
    import io
    import os
    import zipfile

    app = create_app(db_path=str(tmp_path / "rec.db"), api_key="admin-key", data_dir=str(tmp_path / "data"), repo_dir=str(tmp_path))
    hdr = {"X-API-Key": "admin-key"}
    with TestClient(app) as client:
        tok = client.post("/api/v1/vps", json={"vps_id": "vps-dead"}, headers=hdr).json()["agent_token"]
        ahdr = {"Authorization": f"Bearer {tok}"}

        assert client.get("/api/v1/vps/vps-dead/remaining-combo", headers=hdr).status_code == 404

        disp = client.post(
            "/api/v1/jobs/dispatch",
            json={
                "vps_ids": ["vps-dead"],
                "mode": "per_vps",
                "per_vps_combos": {"vps-dead": "UserA:pass1\nuserb:p|b2\nuserc:pass3\nuserd:pass4\nusere:pass5\nuserf:pass6\n"},
                "per_vps_filenames": {"vps-dead": "30_vpsdead.txt"},
            },
            headers=hdr,
        )
        assert disp.status_code == 200
        jid = disp.json()["job_id"]

        # Simulate partial progress zip (invalid + BANNED + err + hit_valid with pipe/base64 + .done_valid) plus OTP hit in DB
        pbuf = io.BytesIO()
        with zipfile.ZipFile(pbuf, "w") as zf:
            zf.writestr(
                "invalid.txt",
                "usera:pass1|2026-11-30 01:00:00\nuserf:pass6|BANNED:Cheat|2026-11-30 01:00:01\n",
            )
            zf.writestr("err.txt", "userd:pass4|timeout|2026-11-30 01:00:01\n")  # err must be retried!
            zf.writestr("hit_valid.txt", "userb:p|b2|Ycp9gjrgV8D4u0vmkMfXMg==|55413587|Nick|2026-11-30 01:00:02|ID:1(2)\n")
        assert client.post(f"/api/v1/agent/output/{jid}?partial=1", content=pbuf.getvalue(), headers=ahdr).status_code == 200
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": jid, "hit_type": "OTP", "lines": ["userc:pass3|mail@x.com|2026-11-30 01:00:02"]},
            headers=ahdr,
        ).status_code == 200

        # Recover remaining combos: userd (err) and usere (unchecked) remain; usera/userb/userc/userf(BANNED) skipped
        rec = client.get("/api/v1/vps/vps-dead/remaining-combo", headers=hdr)
        assert rec.status_code == 200
        rj = rec.json()
        assert rj["job_id"] == jid and rj["total"] == 6 and rj["checked_known"] == 4 and rj["remaining_count"] == 2
        assert rj["combo_text"].splitlines() == ["userd:pass4", "usere:pass5"]

        # mode="valid" ("bersih all valid") is removed and rejected with 400
        clr_bad = client.post("/api/v1/results/clear", json={"vps_ids": ["vps-dead"], "clear_server": True, "mode": "valid"}, headers=hdr)
        assert clr_bad.status_code == 400

        # Recheck All Valid extracts canonical user:pass (preserving pipe password!) and saves to server library
        rc = client.post("/api/v1/results/recheck-valid", json={"vps_ids": ["vps-dead"], "run_now": False}, headers=hdr)
        assert rc.status_code == 200
        rcj = rc.json()
        assert rcj["count"] == 1 and rcj["preview"] == ["userb:p|b2"]
        assert client.get(f"/api/v1/files/server/{rcj['filename']}/download", headers=hdr).text.splitlines() == ["userb:p|b2"]

        # Job zip and output.zip must NOT include internal .done_valid.txt
        jz = client.get(f"/api/v1/results/{jid}/zip", headers=hdr)
        assert jz.status_code == 200
        with zipfile.ZipFile(io.BytesIO(jz.content), "r") as zf:
            assert ".done_valid.txt" not in zf.namelist()
            assert "invalid.txt" in zf.namelist() and "hit_2fa.txt" in zf.namelist()
        oz = client.post("/api/v1/results/output.zip", json={"vps_ids": ["vps-dead"]}, headers=hdr)
        assert oz.status_code == 200
        with zipfile.ZipFile(io.BytesIO(oz.content), "r") as zf:
            assert not any(n.endswith(".done_valid.txt") for n in zf.namelist())

        # Migrate endpoint validates control chars & unknown VPS IDs, and allows ufasproxy_url
        assert client.post("/api/v1/system/migrate-induk", json={"new_induk_url": "http://1.1.1.1\nEVIL=1"}, headers=hdr).status_code == 400
        assert client.post("/api/v1/system/migrate-induk", json={"new_induk_url": "http://1.1.1.1", "vps_ids": ["nope"]}, headers=hdr).status_code == 404
        mig = client.post(
            "/api/v1/system/migrate-induk",
            json={"new_ufasproxy_url": "http://10.0.0.2:8080", "vps_ids": ["vps-dead"]},
            headers=hdr,
        )
        assert mig.status_code == 200 and mig.json()["new_ufasproxy_url"] == "http://10.0.0.2:8080"

        # If a newer job for the VPS ran in manual/local mode without an Induk combo file,
        # remaining-combo must NOT silently fall back to the stale previous job.
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_newer_1", "filename": "x.txt"}, headers=ahdr).status_code == 200
        rec_stale = client.get("/api/v1/vps/vps-dead/remaining-combo", headers=hdr)
        assert rec_stale.status_code == 404 and "manual_newer_1" in rec_stale.json()["detail"]


def test_replace_vps_restores_state_outputs_and_resumes_job(tmp_path, monkeypatch):
    import io
    import time
    import zipfile
    import agent as _agent
    import induk.app as _app

    data_dir = tmp_path / "induk_data"
    app = create_app(db_path=str(data_dir / "induk.db"), api_key="k", data_dir=str(data_dir))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}

        # Unknown VPS returns 404
        assert client.post("/api/v1/vps/nope/replace", json={"host": "1.2.3.4"}, headers=hdr).status_code == 404

        reg = client.post("/api/v1/vps", json={"vps_id": "vps-1", "name": "vps1", "default_workers": 4}, headers=hdr)
        assert reg.status_code == 201
        old_tok = reg.json()["agent_token"]
        old_ahdr = {"Authorization": f"Bearer {old_tok}"}

        d = client.post(
            "/api/v1/jobs/dispatch",
            json={
                "vps_ids": ["vps-1"],
                "mode": "per_vps",
                "per_vps_combos": {"vps-1": "u1:p1\nu2:p2\nu3:p3"},
                "per_vps_filenames": {"vps-1": "30_vps1.txt"},
                "filename": "batch_5",
            },
            headers=hdr,
        )
        assert d.status_code == 200
        jid = d.json()["job_id"]
        assert client.post("/api/v1/agent/hits", json={"job_id": jid, "hit_type": "VALID", "lines": ["u1:p1|ID:1"]}, headers=old_ahdr).status_code == 200

        # Stale STOP command left unacked when dead VPS died
        assert client.post("/api/v1/commands/bulk", json={"vps_ids": ["vps-1"], "type": "STOP"}, headers=hdr).status_code == 200

        # Upload saved outputs archive from old VPS
        sep = "-" * 60
        card = f"Account: u1:p1\nCollector: Collector\n{sep}\n"
        arc_buf = io.BytesIO()
        with zipfile.ZipFile(arc_buf, "w") as zf:
            zf.writestr("30_vps1/invalid.txt", "u2:p2\n")
            zf.writestr("30_vps1/hit_valid.txt", "u1:p1|ID:1\n")
            zf.writestr("30_vps1/full_info_upas_valid.txt", card)
            zf.writestr("30_vps1/full_info_by_collector/09_collector.txt", card)
        assert client.post("/api/v1/agent/outputs-archive", content=arc_buf.getvalue(), headers=old_ahdr).status_code == 200

        # Failed SSH replace rolls back old token & does not queue RESTORE/START
        async def _fail_prov(**kw):
            await kw["on_ready"]("ubuntu-24.04", {"recommended_workers": 6})
            raise RuntimeError("ssh down")

        monkeypatch.setattr(_app, "provision_via_ssh", _fail_prov)
        r_fail = client.post("/api/v1/vps/vps-1/replace", json={"host": "9.9.9.9", "password": "pw"}, headers=hdr)
        assert r_fail.status_code == 200
        for _ in range(30):
            st = client.get("/api/v1/vps/provision/vps-1/logs", headers=hdr).json()["status"]
            if st != "running":
                break
            time.sleep(0.02)
        assert st == "error"
        r_cmds_fail = client.get("/api/v1/agent/pending-commands", headers=old_ahdr)
        assert r_cmds_fail.status_code == 200
        assert [c["type"] for c in r_cmds_fail.json()["commands"]] == ["START", "STOP"]

        # Successful SSH replace keeps node name, expires stale STOP, inherits default pointer_url, queues RESTORE_OUTPUTS then START
        seen_prov_kw = {}

        async def _ok_prov(**kw):
            seen_prov_kw.update(kw)
            await kw["on_log"](f"[{kw['vps_id']}] provisioned on {kw['host']}")
            await kw["on_ready"]("ubuntu-24.04", {"recommended_workers": 4})

        monkeypatch.setattr(_app, "provision_via_ssh", _ok_prov)
        r_ok = client.post("/api/v1/vps/vps-1/replace", json={"host": "10.20.30.40", "password": "pw"}, headers=hdr)
        assert r_ok.status_code == 200 and r_ok.json()["status"] == "REPLACING"
        assert "pointer.json" in str(seen_prov_kw.get("pointer_url") or "")
        boot = client.post("/api/v1/vps/provision", json={"vps_id": "vps-boot", "mode": "bootstrap"}, headers=hdr)
        assert boot.status_code == 200
        import base64 as _b64
        boot_raw = _b64.b64decode(boot.json()["bootstrap_script"].split()[2]).decode("utf-8")
        assert "INDUK_POINTER_URL=" in boot_raw and "pointer.json" in boot_raw
        new_tok = r_ok.json()["agent_token"]
        new_ahdr = {"Authorization": f"Bearer {new_tok}"}
        for _ in range(30):
            st = client.get("/api/v1/vps/provision/vps-1/logs", headers=hdr).json()["status"]
            if st != "running":
                break
            time.sleep(0.02)
        assert st == "ok"

        nodes = client.get("/api/v1/vps", headers=hdr).json()["nodes"]
        assert next(n for n in nodes if n["vps_id"] == "vps-1")["name"] == "vps1"

        cmds = client.get("/api/v1/agent/pending-commands", headers=new_ahdr).json()["commands"]
        types = [c["type"] for c in cmds]
        assert types == ["RESTORE_OUTPUTS", "START"]
        assert cmds[0]["payload"]["full_restore"] is True
        assert cmds[1]["payload"]["job_id"] == jid and cmds[1]["payload"]["output_name"] == "30_vps1"

        # Agent executes RESTORE_OUTPUTS -> output/30_vps1 files & cards restored on new VPS disk
        rb = client.get(cmds[0]["payload"]["restore_url"], headers=new_ahdr)
        assert rb.status_code == 200
        work_dir = tmp_path / "new_vps_work"
        work_dir.mkdir()
        ag = _agent.MuseAgent("vps-1", "http://test", new_tok, str(work_dir), str(tmp_path / "ag.env"))
        monkeypatch.setattr(ag, "_http_request", lambda method, path, **kw: rb.content)
        ok, msg = ag.execute_command(cmds[0])
        assert ok is True, msg
        out_p = work_dir / "output" / "30_vps1"
        assert "u2:p2" in (out_p / "invalid.txt").read_text(encoding="utf-8")
        assert "u1:p1|ID:1" in (out_p / "hit_valid.txt").read_text(encoding="utf-8")
        assert "u1:p1|ID:1" in (out_p / ".done_valid.txt").read_text(encoding="utf-8")
        assert "Account: u1:p1" in (out_p / "full_info_upas_valid.txt").read_text(encoding="utf-8")
        assert "Account: u1:p1" in (out_p / "full_info_by_collector" / "09_collector.txt").read_text(encoding="utf-8")


def test_parallel_replace_vps_with_induk_ssh_key(tmp_path, monkeypatch):
    import time
    import induk.app as _app

    data_dir = tmp_path / "induk_par_data"
    app = create_app(db_path=str(data_dir / "induk.db"), api_key="k", data_dir=str(data_dir))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        assert client.post("/api/v1/vps", json={"vps_id": "vps-1", "name": "vps1"}, headers=hdr).status_code == 201
        assert client.post("/api/v1/vps", json={"vps_id": "vps-2", "name": "vps2"}, headers=hdr).status_code == 201

        seen: dict[str, dict] = {}

        async def _ok_prov(**kw):
            seen[kw["vps_id"]] = dict(kw)
            await kw["on_ready"]("ubuntu-22.04", {"recommended_workers": 4})

        monkeypatch.setattr(_app, "provision_via_ssh", _ok_prov)
        r1 = client.post("/api/v1/vps/vps-1/replace", json={"host": "10.0.0.1", "use_induk_ssh_key": True, "auto_resume": True}, headers=hdr)
        r2 = client.post("/api/v1/vps/vps-2/replace", json={"host": "10.0.0.2", "use_induk_ssh_key": True, "auto_resume": True}, headers=hdr)
        assert r1.status_code == 200 and r1.json()["status"] == "REPLACING"
        assert r2.status_code == 200 and r2.json()["status"] == "REPLACING"
        for vid in ("vps-1", "vps-2"):
            st = ""
            for _ in range(40):
                st = client.get(f"/api/v1/vps/provision/{vid}/logs", headers=hdr).json()["status"]
                if st != "running":
                    break
                time.sleep(0.02)
            assert st == "ok", f"{vid} ended with {st}"
            assert seen[vid].get("private_key") and seen[vid].get("password") is None


def test_agent_lookup_valid_endpoint(tmp_path, monkeypatch):
    import info as _info_mod

    for _k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN"):
        monkeypatch.delenv(_k, raising=False)
    monkeypatch.setenv("INDUK_LOOKUP_ALLOW_DIRECT", "1")

    app = create_app(
        db_path=str(tmp_path / "induk.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
    )
    sample_res = {
        "status": "success",
        "data": {"basic_info": {"player_id": 12345, "server": 1001, "skin_count": 12}},
        "full_card": "Account: u1:p1\n",
        "collector_bucket": "09_collector.txt",
    }
    monkeypatch.setattr(_info_mod, "get_full_upas_info", lambda guid, sess, dm, upas: sample_res)
    monkeypatch.setattr(_info_mod, "_check_account_ban", lambda *a, **kw: (False, {}, 0))

    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        r = client.post("/api/v1/vps", json={"vps_id": "ct-1", "name": "cihuy", "default_workers": 10}, headers=hdr)
        assert r.status_code == 201
        tok = r.json()["agent_token"]
        ahdr = {"Authorization": f"Bearer {tok}"}

        assert client.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "s1", "upas": "u1:p1"}).status_code == 401
        res = client.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "s1", "upas": "u1:p1"}, headers=ahdr)
        assert res.status_code == 200
        assert res.json() == {"ok": True, "info_res": sample_res}

        monkeypatch.setattr(_info_mod, "get_full_upas_info", lambda *a, **kw: None)
        monkeypatch.setattr(_info_mod, "_check_account_ban", lambda *a, **kw: (True, {"reason_name": "Cheat"}, 0))
        res_ban = client.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "s1", "upas": "u1:p1"}, headers=ahdr)
        assert res_ban.status_code == 200
        assert res_ban.json()["info_res"] is None

        # When get_full_upas_info is absent, standalone _check_account_ban fallback runs
        monkeypatch.setattr(_info_mod, "get_full_upas_info", None)
        monkeypatch.setattr(_info_mod, "get_player_info", lambda *a, **kw: None)
        res_ban2 = client.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "s1", "upas": "u1:p1"}, headers=ahdr)
        assert res_ban2.status_code == 200
        assert res_ban2.json()["info_res"]["full_data"]["ban_info"]["reason_name"] == "Cheat"

        # Base64 '=' padding in session must succeed (Moonton sessions use '=')
        assert client.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "abc+/123==", "upas": "u:p"}, headers=ahdr).status_code == 200
        # Query-parameter injection in session and out-of-range guid rejected
        assert client.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "s1&id=1", "upas": "u:p"}, headers=ahdr).status_code == 422
        assert client.post("/api/v1/agent/lookup-valid", json={"guid": 10**30, "session": "s1", "upas": "u:p"}, headers=ahdr).status_code == 422

        # When Gateway pool is configured but returns 503 (full/unavailable):
        # 1) With INDUK_LOOKUP_ALLOW_DIRECT=1, lookup falls back to direct Induk IP (200 OK, proxy cleared)
        monkeypatch.setattr(_info_mod, "get_full_upas_info", lambda guid, sess, dm, upas: sample_res)
        seen_proxies: list[str] = []
        orig_set_px = _info_mod.set_lookup_proxy
        monkeypatch.setattr(_info_mod, "set_lookup_proxy", lambda u: (seen_proxies.append(u), orig_set_px(u))[1])
        monkeypatch.setenv("INDUK_GATEWAY_URL", "http://127.0.0.1:9")
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-tok")
        res_fb = client.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "s1", "upas": "u1:p1"}, headers=ahdr)
        assert res_fb.status_code == 200 and res_fb.json()["info_res"] == sample_res
        assert seen_proxies == [""]

        # 2) Without INDUK_LOOKUP_ALLOW_DIRECT=1, backoff/direct is blocked and returns 503
        monkeypatch.delenv("INDUK_LOOKUP_ALLOW_DIRECT", raising=False)
        app2 = create_app(db_path=str(tmp_path / "induk2.db"), api_key="k", data_dir=str(tmp_path / "d2"), repo_dir=str(tmp_path))
        with TestClient(app2) as cl2:
            t2 = cl2.post("/api/v1/vps", json={"vps_id": "ct-2", "name": "c2", "default_workers": 4}, headers=hdr).json()["agent_token"]
            res_503 = cl2.post("/api/v1/agent/lookup-valid", json={"guid": 999, "session": "s1", "upas": "u1:p1"}, headers={"Authorization": f"Bearer {t2}"})
            assert res_503.status_code == 503


def test_ui_secret_revocation_tombstones_and_hits_guards(tmp_path):
    import io
    import zipfile

    db_file = str(tmp_path / "sec.db")
    data_dir = str(tmp_path / "data")
    app1 = create_app(db_path=db_file, api_key="k", data_dir=data_dir, password="test-owner-pass!")
    with TestClient(app1) as c1:
        hdr = {"X-API-Key": "k"}
        t1 = c1.post("/api/v1/vps", json={"vps_id": "v1"}, headers=hdr).json()["agent_token"]
        t2 = c1.post("/api/v1/vps", json={"vps_id": "v2"}, headers=hdr).json()["agent_token"]

        lr1 = c1.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "test-owner-pass!"})
        assert lr1.status_code == 200 and lr1.headers.get("x-content-type-options") == "nosniff"
        ui_keep = lr1.json()["token"]
        ui_revoked = c1.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "test-owner-pass!"}).json()["token"]
        assert c1.post("/api/v1/auth/logout", headers={"X-UI-Token": ui_revoked}).status_code == 200
        assert c1.get("/api/v1/vps", headers={"X-UI-Token": ui_revoked}).status_code == 401

        # Upload hits guard: bad hit_type, wrong-VPS ownership
        d = c1.post("/api/v1/jobs/dispatch", json={"vps_ids": ["v1"], "mode": "split", "combo_text": "u1:p1"}, headers=hdr).json()
        jid = d["job_id"]
        assert c1.post("/api/v1/agent/hits", json={"job_id": jid, "hit_type": "BOGUS", "lines": ["a:b"]}, headers={"Authorization": f"Bearer {t1}"}).status_code == 400
        assert c1.post("/api/v1/agent/hits", json={"job_id": jid, "hit_type": "VALID", "lines": ["u1:p1|t|1|n|2026"]}, headers={"Authorization": f"Bearer {t2}"}).status_code == 403

        # Archive valid account then invalidate via rc_ folder
        zb1 = io.BytesIO()
        with zipfile.ZipFile(zb1, "w") as zf:
            zf.writestr("batch_1/hit_valid.txt", "dead1:p1|t|1|Nick|2026-12-01 00:00:00\n")
            zf.writestr("rc_all_1201_010000/invalid.txt", "dead1:p1|2026-12-02 00:00:00\n")
        assert c1.post("/api/v1/agent/outputs-archive", content=zb1.getvalue(), headers={"Authorization": f"Bearer {t1}"}).status_code == 200
        assert c1.get("/api/v1/bank/summary", headers=hdr).json()["total"] == 0

    # Restart Induk app on same data_dir: ui_keep still valid, ui_revoked stays revoked, stale archive does not resurrect invalidated account
    app2 = create_app(db_path=db_file, api_key="k", data_dir=data_dir)
    with TestClient(app2) as c2:
        assert c2.get("/api/v1/vps", headers={"X-UI-Token": ui_keep}).status_code == 200
        assert c2.get("/api/v1/vps", headers={"X-UI-Token": ui_revoked}).status_code == 401
        zb_stale = io.BytesIO()
        with zipfile.ZipFile(zb_stale, "w") as zf:
            zf.writestr("batch_1/hit_valid.txt", "dead1:p1|t|1|Nick|2026-12-01 00:00:00\n")
        assert c2.post("/api/v1/agent/outputs-archive", content=zb_stale.getvalue(), headers={"Authorization": f"Bearer {t1}"}).status_code == 200
        assert c2.get("/api/v1/bank/summary", headers={"X-API-Key": "k"}).json()["total"] == 0


def test_hardened_web_login_cookie_csrf_and_csp(tmp_path):
    app = create_app(db_path=str(tmp_path / "websec.db"), data_dir=str(tmp_path / "data"), password="test-owner-pass!")
    with TestClient(app) as client:
        idx = client.get("/")
        assert idx.status_code == 200
        assert idx.headers.get("x-frame-options") == "DENY"
        assert idx.headers.get("referrer-policy") == "no-referrer"
        assert "script-src 'self'" in (idx.headers.get("content-security-policy") or "")
        assert "no-store" in (idx.headers.get("cache-control") or "")
        assert "login-screen" in idx.text and "dash-grid" in idx.text

        # Unauthenticated session check fails closed
        assert client.get("/api/v1/auth/me").status_code == 401

        # Cross-origin login rejected
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"username": "lilvoda", "password": "test-owner-pass!"},
                headers={"Origin": "https://evil.example"},
            ).status_code
            == 403
        )

        # Valid login issues HttpOnly + SameSite=Strict cookie and CSRF token
        lr = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "test-owner-pass!"})
        assert lr.status_code == 200
        set_cookie = lr.headers.get("set-cookie") or ""
        assert "ufas_session=" in set_cookie and "httponly" in set_cookie.lower() and "samesite=strict" in set_cookie.lower()
        csrf = lr.json()["csrf_token"]
        assert csrf

        # GET works via HttpOnly cookie alone; unsafe POST requires matching X-CSRF-Token
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200 and me.json()["csrf_token"] == csrf
        assert client.get("/api/v1/vps").status_code == 200
        assert client.post("/api/v1/ui/ws-ticket").status_code == 403
        assert client.post("/api/v1/ui/ws-ticket", headers={"X-CSRF-Token": "wrong"}).status_code == 403
        assert (
            client.post(
                "/api/v1/ui/ws-ticket",
                headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example"},
            ).status_code
            == 403
        )
        wt = client.post("/api/v1/ui/ws-ticket", headers={"X-CSRF-Token": csrf})
        assert wt.status_code == 200 and wt.json()["ticket"]

        # WebSocket connects via single-use ticket or same-origin HttpOnly cookie
        with client.websocket_connect(f"/ws/ui?ticket={wt.json()['ticket']}") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "snapshot"

        # Logout revokes session & clears cookie
        lo = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
        assert lo.status_code == 200
        assert client.get("/api/v1/auth/me").status_code == 401
        assert client.get("/api/v1/vps").status_code == 401


def test_replace_restore_barrier_monotonic_merge_and_skip_failed_start(tmp_path, monkeypatch):
    import io
    import time
    import zipfile
    import induk.app as _app

    data_dir = tmp_path / "induk_barrier_data"
    app = create_app(db_path=str(data_dir / "induk.db"), api_key="k", data_dir=str(data_dir))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1", "name": "vps1"}, headers=hdr).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t1}"}

        # Dispatch job1 and ACK its START
        d1 = client.post(
            "/api/v1/jobs/dispatch",
            json={
                "vps_ids": ["vps-1"],
                "mode": "per_vps",
                "per_vps_combos": {"vps-1": "old1:p1\nold2:p2\nmid1:p1\nnew1:p1\narc_new:p1"},
                "per_vps_filenames": {"vps-1": "combo1.txt"},
                "filename": "combo1.txt",
            },
            headers=hdr,
        )
        assert d1.status_code == 200
        jid1 = d1.json()["job_id"]
        cmds1 = client.get("/api/v1/agent/pending-commands", headers=ah1).json()["commands"]
        assert cmds1[0]["type"] == "START" and cmds1[0]["payload"]["job_id"] == jid1
        with client.websocket_connect("/ws/agent", headers=ah1) as ws:
            ws.send_json({"type": "cmd_ack", "cmd_id": cmds1[0]["cmd_id"], "ok": True, "message": "started"})
            ws.send_json({"type": "telemetry", "agent_state": "RUNNING", "job_id": jid1, "progress": {"checked": 2, "total": 5}})
            ws.send_json({"type": "ping"})
            while ws.receive_json().get("type") != "pong":
                pass

            # Upload initial outputs-archive with combo1 + other_old
            zb_arc1 = io.BytesIO()
            with zipfile.ZipFile(zb_arc1, "w") as zf:
                zf.writestr("combo1/invalid.txt", "old1:p1\nold2:p2\n")
                zf.writestr("other_old/invalid.txt", "x:y\n")
            assert client.post("/api/v1/agent/outputs-archive", content=zb_arc1.getvalue(), headers=ah1).status_code == 200

            # Upload partial job outputs twice where second is smaller -> monotonic union
            zp1 = io.BytesIO()
            with zipfile.ZipFile(zp1, "w") as zf:
                zf.writestr("invalid.txt", "mid1:p1\n")
            assert client.post(f"/api/v1/agent/output/{jid1}?partial=1", content=zp1.getvalue(), headers=ah1).status_code == 200
            zp2 = io.BytesIO()
            with zipfile.ZipFile(zp2, "w") as zf:
                zf.writestr("invalid.txt", "new1:p1\n")
            assert client.post(f"/api/v1/agent/output/{jid1}?partial=1", content=zp2.getvalue(), headers=ah1).status_code == 200
            jzip = data_dir / "jobs" / jid1 / "outputs" / "vps-1.zip"
            with zipfile.ZipFile(jzip, "r") as zf:
                j_lines = set(zf.read("invalid.txt").decode().splitlines())
            assert {"mid1:p1", "new1:p1"}.issubset(j_lines)

            # Upload smaller outputs-archive -> must NOT clobber old1, old2, or other_old
            zb_arc2 = io.BytesIO()
            with zipfile.ZipFile(zb_arc2, "w") as zf:
                zf.writestr("combo1/invalid.txt", "arc_new:p1\n")
            assert client.post("/api/v1/agent/outputs-archive", content=zb_arc2.getvalue(), headers=ah1).status_code == 200
            vzip = data_dir / "vps_outputs" / "vps-1.zip"
            with zipfile.ZipFile(vzip, "r") as zf:
                assert {"old1:p1", "old2:p2", "arc_new:p1"}.issubset(set(zf.read("combo1/invalid.txt").decode().splitlines()))
                assert "x:y" in zf.read("other_old/invalid.txt").decode()

            # active_only 5-min backup merges all combo1 lines and excludes other_old/
            res_sb = client.portal.call(app.state.run_state_backup_once)
            assert res_sb["backed_up"] == ["vps-1"]
            rb_path = data_dir / "restore_bundles" / "vps-1.zip"
            with zipfile.ZipFile(rb_path, "r") as zf:
                names = set(zf.namelist())
                assert not any(n.startswith("other_old/") for n in names)
                rb_lines = set(zf.read("combo1/invalid.txt").decode().splitlines())
            assert {"old1:p1", "old2:p2", "mid1:p1", "new1:p1", "arc_new:p1"}.issubset(rb_lines)

            # Dispatch job2 and ACK it as FAILED -> replace must skip job2 and resume job1
            d2 = client.post(
                "/api/v1/jobs/dispatch",
                json={"vps_ids": ["vps-1"], "mode": "per_vps", "per_vps_combos": {"vps-1": "bad:p"}, "filename": "bad.txt"},
                headers=hdr,
            )
            assert d2.status_code == 200
            jid2 = d2.json()["job_id"]
            c2 = ws.receive_json()
            assert c2["type"] == "command" and c2["command"]["payload"]["job_id"] == jid2
            ws.send_json({"type": "cmd_ack", "cmd_id": c2["command"]["cmd_id"], "ok": False, "message": "failed"})
            ws.send_json({"type": "ping"})
            while ws.receive_json().get("type") != "pong":
                pass

        async def _ok_prov(**kw):
            await kw["on_ready"]("ubuntu-24.04", {"recommended_workers": 4})

        monkeypatch.setattr(_app, "provision_via_ssh", _ok_prov)
        r_rep = client.post("/api/v1/vps/vps-1/replace", json={"host": "10.0.0.9", "password": "pw"}, headers=hdr)
        assert r_rep.status_code == 200
        new_tok = r_rep.json()["agent_token"]
        new_ah = {"Authorization": f"Bearer {new_tok}"}
        for _ in range(30):
            if client.get("/api/v1/vps/provision/vps-1/logs", headers=hdr).json()["status"] != "running":
                break
            time.sleep(0.02)

        # Connect new agent WS: RESTORE_OUTPUTS arrives first, START is HELD until RESTORE_OUTPUTS ACKs
        with client.websocket_connect("/ws/agent", headers=new_ah) as ws_new:
            m1 = ws_new.receive_json()
            assert m1["type"] == "command" and m1["command"]["type"] == "RESTORE_OUTPUTS"
            restore_cmd_id = m1["command"]["cmd_id"]

            # ping/pong must complete without START sneaking ahead
            ws_new.send_json({"type": "ping"})
            m_pong = ws_new.receive_json()
            assert m_pong["type"] == "pong", f"START bypassed RESTORE_OUTPUTS barrier: {m_pong}"

            # restore-progress zip contains merged lines from ALL sources
            rb_resp = client.get(m1["command"]["payload"]["restore_url"], headers=new_ah)
            assert rb_resp.status_code == 200
            with zipfile.ZipFile(io.BytesIO(rb_resp.content), "r") as zf:
                full_lines = set(zf.read("combo1/invalid.txt").decode().splitlines())
                assert "x:y" in zf.read("other_old/invalid.txt").decode()
            assert {"old1:p1", "old2:p2", "mid1:p1", "new1:p1", "arc_new:p1"}.issubset(full_lines)

            # ACKing RESTORE_OUTPUTS immediately releases START for job1 (NOT failed job2)
            ws_new.send_json({"type": "cmd_ack", "cmd_id": restore_cmd_id, "ok": True, "message": "restored"})
            m2 = ws_new.receive_json()
            assert m2["type"] == "command" and m2["command"]["type"] == "START"
            assert m2["command"]["payload"]["job_id"] == jid1


def test_auto_idle_generates_and_restarts_with_previous_config(tmp_path, monkeypatch):
    import time

    for _k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(_k, raising=False)

    app = create_app(
        db_path=str(tmp_path / "ai.db"),
        data_dir=str(tmp_path / "ai_data"),
        repo_dir=str(tmp_path),
        api_key="ai-key",
        auto_idle_poll_s=0.0,
    )
    hdr = {"X-API-Key": "ai-key"}

    with TestClient(app) as client:
        # Owner-only auth and defaults
        assert client.get("/api/v1/auto-idle").status_code == 401
        client.post("/api/v1/users", json={"username": "vip_ai", "password": "VipAiPass123!", "tier": "vip20"}, headers=hdr)
        vh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_ai", "password": "VipAiPass123!"}).json()["token"]}
        assert client.get("/api/v1/auto-idle", headers=vh).status_code == 403
        assert client.post("/api/v1/auto-idle", json={"enabled": False}, headers=vh).status_code == 403

        st0 = client.get("/api/v1/auto-idle", headers=hdr)
        assert st0.status_code == 200
        assert st0.json()["config"] == {
            "enabled": True,
            "idle_minutes": 5,
            "count": 50000,
            "default_workers": 3,
            "default_tabs": 1,
            "default_browsers": 3,
            "skip_windows": True,
        }
        assert isinstance(st0.json()["seen_total"], int)

        # Update to count=1000 and global 5w / 3t / 6b for fast generation in test & confirm persistence
        r_upd = client.post(
            "/api/v1/auto-idle",
            json={
                "enabled": True,
                "idle_minutes": 5,
                "count": 1000,
                "default_workers": 5,
                "default_tabs": 3,
                "default_browsers": 6,
                "skip_windows": True,
            },
            headers=hdr,
        )
        assert r_upd.status_code == 200
        assert r_upd.json()["config"]["count"] == 1000
        assert r_upd.json()["config"]["default_workers"] == 5
        assert r_upd.json()["config"]["default_tabs"] == 3
        assert r_upd.json()["config"]["default_browsers"] == 6

        t_lin = client.post("/api/v1/vps", json={"vps_id": "vps-auto1"}, headers=hdr).json()["agent_token"]
        t_fresh = client.post("/api/v1/vps", json={"vps_id": "vps-fresh"}, headers=hdr).json()["agent_token"]
        t_win = client.post("/api/v1/vps", json={"vps_id": "omah"}, headers=hdr).json()["agent_token"]
        ah_lin = {"Authorization": f"Bearer {t_lin}"}
        ah_fresh = {"Authorization": f"Bearer {t_fresh}"}
        ah_win = {"Authorization": f"Bearer {t_win}"}

        # Initial job with custom args on Linux node (workers=3 should be overridden by global default_workers=5)
        prev_args = ["--tabs", "2", "--browsers", "3", "--workers", "3", "--two-tab"]
        r_d = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-auto1"], "mode": "split", "combo_text": "u1:p1\nu2:p2", "args": prev_args, "workers": "auto"},
            headers=hdr,
        )
        assert r_d.status_code == 200
        first_jid = r_d.json()["job_id"]

        with (
            client.websocket_connect("/ws/agent", headers=ah_lin) as ws_l,
            client.websocket_connect("/ws/agent", headers=ah_fresh) as ws_f,
            client.websocket_connect("/ws/agent", headers=ah_win) as ws_w,
        ):
            # Drain initial START on vps-auto1 and ACK it
            m_init = ws_l.receive_json()
            assert m_init["command"]["type"] == "START"
            ws_l.send_json({"type": "cmd_ack", "cmd_id": m_init["command"]["cmd_id"], "ok": True, "message": "started"})
            # Report IDLE on all nodes (vps-fresh has NO prior last_start)
            ws_l.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04"})
            ws_f.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04"})
            ws_w.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "windows-11"})
            ws_l.send_json({"type": "ping"})
            assert ws_l.receive_json()["type"] == "pong"
            ws_f.send_json({"type": "ping"})
            assert ws_f.receive_json()["type"] == "pong"
            ws_w.send_json({"type": "ping"})
            assert ws_w.receive_json()["type"] == "pong"

            # Tick immediately (< 5 min): nothing triggered
            assert client.portal.call(app.state.run_auto_idle_tick) == []

            # Backdate idle_since by 310s (> 5 min) on all nodes
            old_t = time.time() - 310.0
            app.state.auto_idle_idle_since["vps-auto1"] = old_t
            app.state.auto_idle_idle_since["vps-fresh"] = old_t
            app.state.auto_idle_idle_since["omah"] = old_t
            trig = client.portal.call(app.state.run_auto_idle_tick)
            assert set(trig) == {"vps-auto1", "vps-fresh"}  # omah (windows) skipped!

            # Wait for auto-gen + START push on both Linux nodes
            st_ai = None
            for _ in range(150):
                st_ai = client.get("/api/v1/auto-idle", headers=hdr).json()
                if len(st_ai["recent"]) >= 2:
                    break
                time.sleep(0.05)
            assert st_ai is not None and len(st_ai["recent"]) >= 2, "Auto-idle did not dispatch both STARTs"
            m_auto = ws_l.receive_json()
            m_fresh = ws_f.receive_json()

            assert m_auto["command"]["type"] == "START"
            pl = m_auto["command"]["payload"]
            assert pl["job_id"] != first_jid
            assert pl["args"] == ["--tabs", "3", "--two-tab", "--browsers", "6", "--workers", "5"]
            rec_lin = next(r for r in st_ai["recent"] if r["vps_id"] == "vps-auto1")
            assert rec_lin["workers"] == 5 and rec_lin["tabs"] == 3 and rec_lin["browsers"] == 6
            c_resp = client.get(pl["combo_url"], headers=ah_lin)
            assert c_resp.status_code == 200
            assert len([ln for ln in c_resp.text.splitlines() if ln.strip()]) == 1000

            assert m_fresh["command"]["type"] == "START"
            pl_f = m_fresh["command"]["payload"]
            assert pl_f["args"] == ["--tabs", "3", "--two-tab", "--browsers", "6", "--workers", "5"]
            rec_f = next(r for r in st_ai["recent"] if r["vps_id"] == "vps-fresh")
            assert rec_f["workers"] == 5 and rec_f["tabs"] == 3 and rec_f["browsers"] == 6
            assert st_ai["seen_total"] >= 1000

            # Verify default_tabs=1 and default_browsers=0 (Auto) persist cleanly without coercion
            r_auto_b = client.post(
                "/api/v1/auto-idle",
                json={
                    "enabled": True,
                    "idle_minutes": 5,
                    "count": 1000,
                    "default_workers": 5,
                    "default_tabs": 1,
                    "default_browsers": 0,
                    "skip_windows": True,
                },
                headers=hdr,
            )
            assert r_auto_b.status_code == 200
            st_ab = client.get("/api/v1/auto-idle", headers=hdr).json()["config"]
            assert st_ab["default_tabs"] == 1 and st_ab["default_browsers"] == 0

            # Manual STOP prevents auto-idle restart even after > 5 min IDLE
            client.post("/api/v1/commands/bulk", json={"vps_ids": ["vps-auto1"], "type": "STOP"}, headers=hdr)
            assert "vps-auto1" in app.state.auto_idle_manual_stopped
            app.state.auto_idle_idle_since["vps-auto1"] = time.time() - 400.0
            assert "vps-auto1" not in client.portal.call(app.state.run_auto_idle_tick)


def test_vpn_gateway_logs_single_offline_and_pool(tmp_path, monkeypatch):
    import http.server
    import json
    import threading
    import time

    for k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(k, raising=False)

    # 1. Real HTTP _do() path: /rotate returns 503 (with secret in error), /status returns logs
    class _MockSingleGw(http.server.BaseHTTPRequestHandler):
        offline = False

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.offline:
                self.send_response(502)
                self.end_headers()
                return
            logs = [{"ts": 100 + i, "lvl": "INFO" if i % 2 == 0 else "WARN", "msg": f"ev-{i}"} for i in range(32)]
            body = json.dumps({"ok": True, "active_slots": 1, "max_slots": 10, "leases": [], "logs": logs}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            payload = json.loads(self.rfile.read(ln).decode()) if ln else {}
            if self.path == "/lease":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"lease_id": "lid-1", "proxies": ["http://u:p@127.0.0.1:20001"], "expires_at": time.time() + 300}).encode())
                return
            if self.path == "/rotate":
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": "timed out Bearer secret123"}).encode())
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockSingleGw)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        gw_url = f"http://127.0.0.1:{srv.server_port}"
        monkeypatch.setenv("INDUK_GATEWAY_URL", gw_url)
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-tok-1")
        app = create_app(db_path=str(tmp_path / "gwlog1.db"), data_dir=str(tmp_path / "d1"), password="OwnerPass123!")
        with TestClient(app) as client:
            oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
            ah = {"Authorization": f"Bearer {client.post('/api/v1/vps', json={'vps_id': 'n1', 'owner_user': 'lilvoda'}, headers=oh).json()['agent_token']}"}
            assert client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah).status_code == 200
            assert client.post("/api/v1/agent/vpn/rotate", json={"lease_id": "lid-1", "proxy": "http://u:p@127.0.0.1:20001"}, headers=ah).status_code == 503

            # Single gateway merges logs, caps at 30, preserves ts order, masks Bearer secret
            rg = client.get("/api/v1/vpn/gateway", headers=oh)
            assert rg.status_code == 200
            d = rg.json()
            assert d["ok"] is True and len(d["logs"]) == 30
            assert [x["ts"] for x in d["logs"]] == sorted(x["ts"] for x in d["logs"])
            assert any("Induk->GW POST /rotate: timed out" in x["msg"] and "secret123" not in x["msg"] for x in d["logs"])
            assert not any(x["msg"].startswith("[127.0.0.1:") for x in d["logs"])

            # Offline single gateway still surfaces Induk-side errors + /status failure
            _MockSingleGw.offline = True
            rg_off = client.get("/api/v1/vpn/gateway", headers=oh).json()
            assert rg_off["ok"] is False
            assert any("POST /rotate" in x["msg"] for x in rg_off["logs"])
            assert any("GET /status" in x["msg"] for x in rg_off["logs"])
    finally:
        srv.shutdown()
        srv.server_close()

    # 2. Multi-gateway pool merges logs prefixed with [host:port] + Induk-side errors
    async def fake_pool_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            if "10.0.0.1" in path or path == "/status":
                return 200, {"ok": True, "active_slots": 2, "max_slots": 80, "logs": [{"ts": 200, "lvl": "WARN", "msg": "auth failed"}]}
            if "10.0.0.2" in path:
                return 200, {"ok": True, "active_slots": 3, "max_slots": 80, "logs": [{"ts": 250, "lvl": "INFO", "msg": "auto-recovered slot 1"}]}
        if method == "POST" and path.endswith("/lease"):
            return 502, {"ok": False, "error": "pool node unreachable"}
        return 200, {"ok": True}

    async def _noop_sleep():
        return None

    app2 = create_app(db_path=str(tmp_path / "gwlog2.db"), data_dir=str(tmp_path / "d2"), password="OwnerPass123!")
    app2.state.gw_http_call = fake_pool_gw
    app2.state.gw_retry_sleep_fn = _noop_sleep
    with TestClient(app2) as c2:
        oh2 = {"X-UI-Token": c2.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        ah2 = {"Authorization": f"Bearer {c2.post('/api/v1/vps', json={'vps_id': 'n2', 'owner_user': 'lilvoda'}, headers=oh2).json()['agent_token']}"}
        assert c2.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "t1", "verify": True}, headers=oh2).status_code == 200
        assert c2.post("/api/v1/vpn/gateway/add", json={"gateway_url": "http://10.0.0.2:8080", "gateway_token": "t2", "verify": True}, headers=oh2).status_code == 200
        assert c2.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah2).status_code == 502

        rp = c2.get("/api/v1/vpn/gateway", headers=oh2)
        assert rp.status_code == 200
        plogs = rp.json()["logs"]
        msgs = [x["msg"] for x in plogs]
        assert "[10.0.0.1:8080] auth failed" in msgs
        assert "[10.0.0.2:8080] auto-recovered slot 1" in msgs
        assert any("Induk->GW POST /lease: pool node unreachable" in m for m in msgs)
        assert [x["ts"] for x in plogs] == sorted(x["ts"] for x in plogs)


def test_auto_idle_resumes_incomplete_job_before_generating(tmp_path, monkeypatch):
    import io
    import time
    import zipfile
    from induk.gen_service import GenQueueManager

    for _k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(_k, raising=False)

    enqueue_calls: list[str] = []
    orig_enqueue = GenQueueManager.enqueue

    def _spy_enqueue(self, *args, **kwargs):
        enqueue_calls.append(str(kwargs.get("vps_label") or ""))
        return orig_enqueue(self, *args, **kwargs)

    monkeypatch.setattr(GenQueueManager, "enqueue", _spy_enqueue)

    app = create_app(
        db_path=str(tmp_path / "ai_res.db"),
        data_dir=str(tmp_path / "ai_res_data"),
        repo_dir=str(tmp_path),
        api_key="ai-key",
        auto_idle_poll_s=0.0,
    )
    hdr = {"X-API-Key": "ai-key"}

    with TestClient(app) as client:
        client.post(
            "/api/v1/auto-idle",
            json={"enabled": True, "idle_minutes": 5, "count": 1000, "default_workers": 4, "default_tabs": 2, "default_browsers": 4, "skip_windows": True},
            headers=hdr,
        )
        t0 = client.post("/api/v1/vps", json={"vps_id": "vps-lease0"}, headers=hdr).json()["agent_token"]
        tp = client.post("/api/v1/vps", json={"vps_id": "vps-part"}, headers=hdr).json()["agent_token"]
        ah0, ahp = {"Authorization": f"Bearer {t0}"}, {"Authorization": f"Bearer {tp}"}

        r0 = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-lease0"], "mode": "split", "combo_text": "a1:p1\na2:p2\na3:p3\na4:p4", "filename": "batch_zero.txt"},
            headers=hdr,
        )
        rp = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-part"], "mode": "split", "combo_text": "b1:p1\nb2:p2\nb3:p3\nb4:p4", "filename": "batch_part.txt"},
            headers=hdr,
        )
        assert r0.status_code == 200 and rp.status_code == 200
        jid0, jidp = r0.json()["job_id"], rp.json()["job_id"]

        # Upload empty finished zip for vps-lease0 (like agent after VPN_LEASE_LOST max_r at 0/4)
        z0 = io.BytesIO()
        with zipfile.ZipFile(z0, "w"):
            pass
        assert client.post(f"/api/v1/agent/output/{jid0}", content=z0.getvalue(), headers=ah0).status_code == 200

        # Upload 2/4 checked zip for vps-part (even with .done written on VPN_LEASE_LOST)
        zp = io.BytesIO()
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("invalid.txt", "b1:p1|2026-12-22 01:00:00\n")
            zf.writestr("hit_valid.txt", "b2:p2|x|1|Nick|2026-12-22 01:00:01\n")
        assert client.post(f"/api/v1/agent/output/{jidp}", content=zp.getvalue(), headers=ahp).status_code == 200

        with (
            client.websocket_connect("/ws/agent", headers=ah0) as ws0,
            client.websocket_connect("/ws/agent", headers=ahp) as wsp,
        ):
            for ws in (ws0, wsp):
                m_init = ws.receive_json()
                assert m_init["command"]["type"] == "START"
                ws.send_json({"type": "cmd_ack", "cmd_id": m_init["command"]["cmd_id"], "ok": True, "message": "ok"})

            ws0.send_json({
                "type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04",
                "job_id": jid0, "progress": {"status": "VPN_LEASE_LOST", "checked": 0, "total": 4},
            })
            wsp.send_json({
                "type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04",
                "job_id": jidp, "progress": {"status": "VPN_LEASE_LOST", "checked": 0, "total": 2},
            })
            for ws in (ws0, wsp):
                ws.send_json({"type": "ping"})
                assert ws.receive_json()["type"] == "pong"

            old_t = time.time() - 310.0
            app.state.auto_idle_idle_since["vps-lease0"] = old_t
            app.state.auto_idle_idle_since["vps-part"] = old_t
            trig = client.portal.call(app.state.run_auto_idle_tick)
            assert set(trig) == {"vps-lease0", "vps-part"}

            st_ai = None
            for _ in range(100):
                st_ai = client.get("/api/v1/auto-idle", headers=hdr).json()
                if len(st_ai["recent"]) >= 2:
                    break
                time.sleep(0.05)
            assert st_ai is not None and len(st_ai["recent"]) >= 2
            assert enqueue_calls == []  # Did NOT call gen_mgr.enqueue!

            m0, mp = ws0.receive_json(), wsp.receive_json()
            assert m0["command"]["type"] == "START" and mp["command"]["type"] == "START"
            pl0, plp = m0["command"]["payload"], mp["command"]["payload"]
            assert pl0["output_name"] == "batch_zero"
            assert plp["output_name"] == "batch_part"
            assert client.get(pl0["combo_url"], headers=ah0).text.splitlines() == ["a1:p1", "a2:p2", "a3:p3", "a4:p4"]
            assert client.get(plp["combo_url"], headers=ahp).text.splitlines() == ["b3:p3", "b4:p4"]

            rec0 = next(r for r in st_ai["recent"] if r["vps_id"] == "vps-lease0")
            recp = next(r for r in st_ai["recent"] if r["vps_id"] == "vps-part")
            assert rec0["resumed"] is True and rec0["gen_file"] == f"resume:{jid0}" and rec0["count"] == 4
            assert recp["resumed"] is True and recp["gen_file"] == f"resume:{jidp}" and recp["count"] == 2


def test_auto_idle_generates_new_batch_when_job_completed_or_recheck(tmp_path, monkeypatch):
    import io
    import time
    import zipfile
    from induk.gen_service import GenQueueManager

    for _k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(_k, raising=False)

    enqueue_calls: list[str] = []
    orig_enqueue = GenQueueManager.enqueue

    def _spy_enqueue(self, *args, **kwargs):
        enqueue_calls.append(str(kwargs.get("vps_label") or ""))
        return orig_enqueue(self, *args, **kwargs)

    monkeypatch.setattr(GenQueueManager, "enqueue", _spy_enqueue)

    app = create_app(
        db_path=str(tmp_path / "ai_done.db"),
        data_dir=str(tmp_path / "ai_done_data"),
        repo_dir=str(tmp_path),
        api_key="ai-key",
        auto_idle_poll_s=0.0,
    )
    hdr = {"X-API-Key": "ai-key"}

    with TestClient(app) as client:
        client.post(
            "/api/v1/auto-idle",
            json={"enabled": True, "idle_minutes": 5, "count": 1000, "default_workers": 4, "default_tabs": 2, "default_browsers": 4, "skip_windows": True},
            headers=hdr,
        )
        td = client.post("/api/v1/vps", json={"vps_id": "vps-done"}, headers=hdr).json()["agent_token"]
        tr = client.post("/api/v1/vps", json={"vps_id": "vps-rc"}, headers=hdr).json()["agent_token"]
        ahd, ahr = {"Authorization": f"Bearer {td}"}, {"Authorization": f"Bearer {tr}"}

        rd = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-done"], "mode": "split", "combo_text": "d1:p1\nd2:p2\nd3:p3\nd4:p4", "filename": "done_batch.txt"},
            headers=hdr,
        )
        rr = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-rc"], "mode": "split", "combo_text": "r1:p1\nr2:p2\nr3:p3", "output_name_override": "rc_valid_01"},
            headers=hdr,
        )
        assert rd.status_code == 200 and rr.status_code == 200
        jidd, jidr = rd.json()["job_id"], rr.json()["job_id"]
        assert jidr.startswith("rc_")

        # vps-done zip lagged 1 line, so remaining_count=1, but progress reports checked >= total (DONE)
        zd = io.BytesIO()
        with zipfile.ZipFile(zd, "w") as zf:
            zf.writestr("invalid.txt", "d1:p1|x\nd2:p2|x\nd3:p3|x\n")
        assert client.post(f"/api/v1/agent/output/{jidd}", content=zd.getvalue(), headers=ahd).status_code == 200

        with (
            client.websocket_connect("/ws/agent", headers=ahd) as wsd,
            client.websocket_connect("/ws/agent", headers=ahr) as wsr,
        ):
            for ws in (wsd, wsr):
                m_init = ws.receive_json()
                assert m_init["command"]["type"] == "START"
                ws.send_json({"type": "cmd_ack", "cmd_id": m_init["command"]["cmd_id"], "ok": True, "message": "ok"})

            wsd.send_json({
                "type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04",
                "job_id": jidd, "progress": {"status": "DONE", "checked": 4, "total": 4},
            })
            wsr.send_json({
                "type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04",
                "job_id": jidr, "progress": {"status": "VPN_LEASE_LOST", "checked": 1, "total": 3},
            })
            for ws in (wsd, wsr):
                ws.send_json({"type": "ping"})
                assert ws.receive_json()["type"] == "pong"

            old_t = time.time() - 310.0
            app.state.auto_idle_idle_since["vps-done"] = old_t
            app.state.auto_idle_idle_since["vps-rc"] = old_t
            trig = client.portal.call(app.state.run_auto_idle_tick)
            assert set(trig) == {"vps-done", "vps-rc"}

            st_ai = None
            for _ in range(150):
                st_ai = client.get("/api/v1/auto-idle", headers=hdr).json()
                if len(st_ai["recent"]) >= 2:
                    break
                time.sleep(0.05)
            assert st_ai is not None and len(st_ai["recent"]) >= 2
            assert set(enqueue_calls) == {"vps-done", "vps-rc"}

            md, mr = wsd.receive_json(), wsr.receive_json()
            assert md["command"]["type"] == "START" and mr["command"]["type"] == "START"
            assert len(client.get(md["command"]["payload"]["combo_url"], headers=ahd).text.splitlines()) == 1000
            assert len(client.get(mr["command"]["payload"]["combo_url"], headers=ahr).text.splitlines()) == 1000
            assert all(r["resumed"] is False for r in st_ai["recent"])


def test_vpn_gateway_auths_api_and_ui_contract(tmp_path, monkeypatch):
    from pathlib import Path

    for _k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(_k, raising=False)

    calls: list[tuple[str, str, dict | None, float]] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        calls.append((method, path, payload, timeout_s))
        if method == "GET" and path == "/auths":
            return 200, {
                "ok": True,
                "auths": [
                    {"name": "vpns-proton", "provider": "proton", "user_masked": "usr***", "ovpn_count": 100, "cap": 9, "active": 3, "expire_at": None, "rem_expire_s": None, "status": "OK"},
                ],
            }
        if method == "POST" and path == "/auths/add":
            if (payload or {}).get("password") == "badpass":
                return 400, {"ok": False, "error": "AUTH_FAILED (username/password salah atau expired)"}
            return 200, {"ok": True, "dir": "vpns-proton-2", "provider": "proton", "ovpn_count": 100, "probe": "OK", "max_slots": 188}
        if method == "POST" and path == "/auths/check":
            return 200, {"ok": True, "checked": [{"name": "vpns-proton", "status": "OK"}], "removed": ["vpns-pia-old"], "max_slots": 170}
        if method == "POST" and path == "/auths/remove":
            return 200, {"ok": True, "removed": (payload or {}).get("name"), "max_slots": 161}
        return 200, {"ok": True}

    app = create_app(db_path=str(tmp_path / "gwauth.db"), data_dir=str(tmp_path / "d"), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app) as client:
        oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert client.get("/api/v1/vpn/gateway/auths", headers=oh).status_code == 400

        app.state.gw_http_call = fake_gw
        monkeypatch.setenv("INDUK_GATEWAY_URL", "http://127.0.0.1:8080")
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-tok")

        r_list = client.get("/api/v1/vpn/gateway/auths", headers=oh)
        assert r_list.status_code == 200
        assert r_list.json()["auths"][0]["name"] == "vpns-proton"

        r_bad = client.post(
            "/api/v1/vpn/gateway/auths/add",
            json={"provider": "proton", "username": "u1", "password": "badpass"},
            headers=oh,
        )
        assert r_bad.status_code == 400
        assert "AUTH_FAILED" in r_bad.json()["detail"]

        app.state.gw_cap_cache["updated_at"] = 9999999.0
        r_add = client.post(
            "/api/v1/vpn/gateway/auths/add",
            json={"provider": "proton", "username": "u1", "password": "goodpass", "expire_days": 7},
            headers=oh,
        )
        assert r_add.status_code == 200 and r_add.json()["dir"] == "vpns-proton-2"
        assert app.state.gw_cap_cache["updated_at"] == 0.0

        app.state.gw_cap_cache["updated_at"] = 9999999.0
        r_chk = client.post("/api/v1/vpn/gateway/auths/check", json={"force": True}, headers=oh)
        assert r_chk.status_code == 200
        assert r_chk.json()["removed"] == ["vpns-pia-old"]
        assert app.state.gw_cap_cache["updated_at"] == 0.0

        app.state.gw_cap_cache["updated_at"] = 9999999.0
        r_rm = client.post("/api/v1/vpn/gateway/auths/remove", json={"name": "vpns-proton-2"}, headers=oh)
        assert r_rm.status_code == 200 and r_rm.json()["removed"] == "vpns-proton-2"
        assert app.state.gw_cap_cache["updated_at"] == 0.0

        assert any(c[0] == "POST" and c[1] == "/auths/add" and c[3] >= 30.0 for c in calls)
        assert any(c[0] == "POST" and c[1] == "/auths/check" and c[3] >= 50.0 for c in calls)

        big_zip_b64 = base64.b64encode(b"PK\x03\x04" + b"a" * 1_200_000).decode("ascii")
        assert client.post(
            "/api/v1/vpn/gateway/auths/add",
            json={"provider": "proton", "username": "u1", "password": "goodpass", "ovpn_zip_b64": big_zip_b64},
            headers=oh,
        ).status_code == 200
        assert client.post(
            "/api/v1/vpn/gateway/auths/add",
            json={"provider": "NordVPN", "username": "u2", "password": "goodpass"},
            headers=oh,
        ).status_code == 200
        assert calls[-1][2]["provider"] == "nord"

        async def fail_gw(*_a, **_kw):
            return 502, {"ok": False, "error": "VPN gateway unreachable"}

        app.state.gw_http_call = fail_gw
        assert client.get("/api/v1/vpn/gateway/auths", headers=oh).status_code == 502

    html_txt = (Path(__file__).resolve().parents[1] / "induk" / "static" / "index.html").read_text(encoding="utf-8")
    js_txt = (Path(__file__).resolve().parents[1] / "induk" / "static" / "app.js").read_text(encoding="utf-8")
    assert "hyb-region-mode" in html_txt and "hyb-protocol" in html_txt and "vip-proxy-card" in html_txt
    assert "vpn-gw-card" in html_txt and "gw-auth-box" in html_txt and "gw-prov-box" in html_txt
    assert "_parseGwAuthTxt" in js_txt and "renderVpnGateway" in js_txt


def test_gen_cli_pull_allows_over_20_ok_requests_without_false_rate_limit(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "genpull.db"),
        data_dir=str(tmp_path / "data"),
        api_key="GenPullKey99!",
        password="OwnerPass123!",
    )
    with TestClient(app) as client:
        ohdr = {"X-API-Key": "GenPullKey99!"}
        tok_resp = client.post("/api/v1/gen/tokens", json={"label": "pull-burst", "max_count": 500, "expires_days": 1}, headers=ohdr)
        assert tok_resp.status_code == 201
        ghdr = {"Authorization": f"Bearer {tok_resp.json()['token']['token']}"}

        # 25 consecutive valid pulls must ALL return 200 OK (no longer artificially capped at 20/60s)
        for _ in range(25):
            r = client.post("/api/v1/gen/cli/pull", json={"count": 10}, headers=ghdr)
            assert r.status_code == 200 and r.json()["count"] == 10

        # Invalid pull requests still trip the 20-fail error rate limiter (429)
        bad_statuses = [client.post("/api/v1/gen/cli/pull", json={"count": 9999}, headers=ghdr).status_code for _ in range(21)]
        assert bad_statuses[:20] == [400] * 20 and bad_statuses[20] == 429


def test_live_telemetry_does_not_rewind_after_ping(tmp_path):
    import time

    app = create_app(
        db_path=str(tmp_path / "tel_rewind.db"),
        data_dir=str(tmp_path / "data"),
        api_key="admin-key",
        password="OwnerPass123!",
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "admin-key"}
        created = client.post("/api/v1/vps", json={"vps_id": "vps-1", "name": "VPS 1", "default_workers": 3}, headers=hdr)
        assert created.status_code == 201
        agent_tok = created.json()["agent_token"]

        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {agent_tok}"}) as ws:
            # Frame 1 flushes immediately to DB (checked=10)
            ws.send_json(
                {
                    "type": "telemetry",
                    "agent_state": "RUNNING",
                    "job_id": "job-1",
                    "progress": {"checked": 10, "total": 100},
                    "log_tail": ["  9 x old1", " 10 x old2"],
                }
            )
            # Frame 2 within the 20s DB flush interval updates live_nodes only (checked=15)
            ws.send_json(
                {
                    "type": "telemetry",
                    "agent_state": "RUNNING",
                    "job_id": "job-1",
                    "progress": {"checked": 15, "total": 100},
                    "log_tail": [" 14 x cur1", " 15 x cur2"],
                }
            )
            time.sleep(0.2)
            # Ping advances last_seen > last_tel_recv + 0.1s; /api/v1/vps must stay at checked=15
            ws.send_json({"type": "ping"})
            assert ws.receive_json()["type"] == "pong"

            node = client.get("/api/v1/vps", headers=hdr).json()["nodes"][0]
            assert node["telemetry"]["progress"]["checked"] == 15
            assert node["telemetry"]["log_tail"] == [" 14 x cur1", " 15 x cur2"]


def test_summary_rate_prefers_realtime_smart_cur_rate(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "tel_rate.db"),
        data_dir=str(tmp_path / "data"),
        api_key="admin-key",
        password="OwnerPass123!",
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "admin-key"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-rt", "name": "VPS RT", "default_workers": 4}, headers=hdr).json()["agent_token"]
        t2 = client.post("/api/v1/vps", json={"vps_id": "vps-fb", "name": "VPS FB", "default_workers": 4}, headers=hdr).json()["agent_token"]

        with (
            client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t1}"}) as ws1,
            client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t2}"}) as ws2,
        ):
            ws1.send_json(
                {
                    "type": "telemetry",
                    "agent_state": "RUNNING",
                    "job_id": "job-rt",
                    "progress": {"checked": 100, "total": 1000, "rate_per_sec": 0.25},
                    "smart": {"cur_rate": 1.60},
                }
            )
            ws2.send_json(
                {
                    "type": "telemetry",
                    "agent_state": "RUNNING",
                    "job_id": "job-rt",
                    "progress": {"checked": 50, "total": 1000, "rate_per_sec": 0.40},
                }
            )
            snap = client.get("/api/v1/vps", headers=hdr).json()
            assert snap["summary"]["rate_per_sec"] == 2.0
            assert snap["summary"]["cpm"] == 120


def test_replace_vps_normalizes_stale_args_and_lease_headroom_guard(tmp_path, monkeypatch):
    import time
    import induk.app as _app

    for _k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR"):
        monkeypatch.delenv(_k, raising=False)

    lease_counts: list[int] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 138, "active_slots": 0, "leases": []}
        if method == "POST" and path.endswith("/lease"):
            cnt = int((payload or {}).get("count") or 1)
            lease_counts.append(cnt)
            return 200, {
                "lease_id": f"gw-{len(lease_counts)}",
                "proxies": [f"http://u:p@10.0.0.1:{20001 + i}" for i in range(cnt)],
                "expires_at": time.time() + 300.0,
            }
        return 200, {"ok": True}

    data_dir = tmp_path / "fleet_guard_data"
    app = create_app(db_path=str(data_dir / "induk.db"), api_key="k", data_dir=str(data_dir))
    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        assert client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://127.0.0.1:8080", "gateway_token": "gt", "verify": True}, headers=hdr).status_code == 200

        # Register 12 owner nodes (>= 10 fleet threshold)
        toks = {}
        for idx in range(1, 13):
            vid = f"vps-{idx}"
            toks[vid] = client.post("/api/v1/vps", json={"vps_id": vid}, headers=hdr).json()["agent_token"]

        # Rogue node requesting 9 slots on 138-slot gateway with auto_idle default_workers=3 is capped to 4 slots
        r_rogue = client.post(
            "/api/v1/agent/vpn/lease",
            json={"count": 9, "ttl_s": 300},
            headers={"Authorization": f"Bearer {toks['vps-1']}"},
        )
        assert r_rogue.status_code == 200
        assert len(r_rogue.json()["proxies"]) == 4
        assert lease_counts[-1] == 4

        # Dispatch stale 8w/2t/8b job to vps-2, then replace_vps -> resumed START must normalize to auto_idle_cfg (3w/1t/3b)
        d = client.post(
            "/api/v1/jobs/dispatch",
            json={
                "vps_ids": ["vps-2"],
                "mode": "per_vps",
                "per_vps_combos": {"vps-2": "u1:p1\nu2:p2"},
                "args": ["--workers", "8", "--tabs", "2", "--two-tab", "--browsers", "8", "--debug"],
                "workers": "8",
                "two_tab": True,
            },
            headers=hdr,
        )
        assert d.status_code == 200

        async def _ok_prov(**kw):
            await kw["on_ready"]("ubuntu-22.04", {"recommended_workers": 3})

        monkeypatch.setattr(_app, "provision_via_ssh", _ok_prov)
        r_rep = client.post("/api/v1/vps/vps-2/replace", json={"host": "10.20.30.40", "password": "pw"}, headers=hdr)
        assert r_rep.status_code == 200
        new_tok = r_rep.json()["agent_token"]
        for _ in range(30):
            if client.get("/api/v1/vps/provision/vps-2/logs", headers=hdr).json()["status"] != "running":
                break
            time.sleep(0.02)

        cmds = client.get("/api/v1/agent/pending-commands", headers={"Authorization": f"Bearer {new_tok}"}).json()["commands"]
        start_cmd = next(c for c in cmds if c["type"] == "START")
        assert start_cmd["payload"]["args"] == ["--tabs", "1", "--no-two-tab", "--browsers", "3", "--debug", "--workers", "3"]

