import io
import sqlite3
import zipfile

from fastapi.testclient import TestClient

from induk.app import create_app
from induk.backup import export_induk_bundle, restore_induk_bundle
from induk.db import IndukDB


def test_multitenant_isolation_nodes_bank_files_ws_and_backup(tmp_path):
    data_dir = tmp_path / "data"
    db_file = str(data_dir / "induk.db")
    app = create_app(db_path=db_file, data_dir=str(data_dir), password="OwnerPass123!")

    with TestClient(app) as client:
        o_tok = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]
        ohdr = {"X-UI-Token": o_tok}

        assert client.post(
            "/api/v1/users",
            json={"username": "vip_a", "password": "AlicePass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_b", "password": "BobPass12345!", "tier": "vip40"},
            headers=ohdr,
        ).status_code == 201

        a_tok = client.post("/api/v1/auth/login", json={"username": "vip_a", "password": "AlicePass123!"}).json()["token"]
        b_tok = client.post("/api/v1/auth/login", json={"username": "vip_b", "password": "BobPass12345!"}).json()["token"]
        ahdr = {"X-UI-Token": a_tok}
        bhdr = {"X-UI-Token": b_tok}

        # VIPs cannot self-register VPS; Owner registers nodes per tenant and collision/ownership guards hold
        assert client.post("/api/v1/vps", json={"vps_id": "node-a1", "name": "A1"}, headers=ahdr).status_code == 403
        assert client.post("/api/v1/vps", json={"vps_id": "node-a1"}, headers=bhdr).status_code == 403
        na = client.post("/api/v1/vps", json={"vps_id": "node-a1", "name": "A1", "owner_user": "vip_a"}, headers=ohdr)
        nb = client.post("/api/v1/vps", json={"vps_id": "node-b1", "name": "B1", "owner_user": "vip_b"}, headers=ohdr)
        assert na.status_code == 201 and nb.status_code == 201
        ag_a = {"Authorization": f"Bearer {na.json()['agent_token']}"}
        ag_b = {"Authorization": f"Bearer {nb.json()['agent_token']}"}

        # Cross-tenant vps_id collision & mutation denied
        assert client.post("/api/v1/vps", json={"vps_id": "node-a1", "owner_user": "vip_b"}, headers=ohdr).status_code == 409
        assert client.delete("/api/v1/vps/node-a1", headers=bhdr).status_code == 403
        assert client.post("/api/v1/vps/node-a1/rotate-token", headers=bhdr).status_code == 403
        assert client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["node-a1"], "type": "STOP", "payload": {}},
            headers=bhdr,
        ).status_code == 403

        # /api/v1/vps returns scoped nodes for each VIP, all for Owner
        assert [n["vps_id"] for n in client.get("/api/v1/vps", headers=ahdr).json()["nodes"]] == ["node-a1"]
        assert [n["vps_id"] for n in client.get("/api/v1/vps", headers=bhdr).json()["nodes"]] == ["node-b1"]
        assert {n["vps_id"] for n in client.get("/api/v1/vps", headers=ohdr).json()["nodes"]} == {"node-a1", "node-b1"}

        # WebSocket snapshot scoping per tenant vs Owner
        wa_ticket = client.post("/api/v1/ui/ws-ticket", headers=ahdr).json()["ticket"]
        wb_ticket = client.post("/api/v1/ui/ws-ticket", headers=bhdr).json()["ticket"]
        wo_ticket = client.post("/api/v1/ui/ws-ticket", headers=ohdr).json()["ticket"]
        with client.websocket_connect(f"/ws/ui?ticket={wa_ticket}") as ws_a:
            snap_a = ws_a.receive_json()
            assert [n["vps_id"] for n in snap_a["nodes"]] == ["node-a1"]
        with client.websocket_connect(f"/ws/ui?ticket={wb_ticket}") as ws_b:
            snap_b = ws_b.receive_json()
            assert [n["vps_id"] for n in snap_b["nodes"]] == ["node-b1"]
        with client.websocket_connect(f"/ws/ui?ticket={wo_ticket}") as ws_o:
            snap_o = ws_o.receive_json()
            assert {n["vps_id"] for n in snap_o["nodes"]} == {"node-a1", "node-b1"}

        # Filesystem & agent download isolation
        assert client.post(
            "/api/v1/files/server/save",
            json={"filename": "secret_a.txt", "content": "shared1:pw1\n"},
            headers=ahdr,
        ).status_code == 200
        assert (data_dir / "tenants" / "vip_a" / "files" / "secret_a.txt").is_file()
        assert client.get("/api/v1/files/server/secret_a.txt/content", headers=bhdr).status_code == 404
        assert client.get("/api/v1/agent/files/secret_a.txt", headers=ag_a).status_code == 200
        assert client.get("/api/v1/agent/files/secret_a.txt", headers=ag_b).status_code == 404

        # Dispatch & Jobs isolation + tenant jobs/ dir layout
        disp_a = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["node-a1"], "mode": "split", "combo_text": "shared1:pw1\na_only:pw2\n", "filename": "a_run.txt"},
            headers=ahdr,
        )
        assert disp_a.status_code == 200
        jid_a = disp_a.json()["job_id"]
        assert (data_dir / "tenants" / "vip_a" / "jobs" / jid_a / "node-a1.txt").is_file()
        assert [j["job_id"] for j in client.get("/api/v1/jobs", headers=ahdr).json()["jobs"]] == [jid_a]
        assert client.get("/api/v1/jobs", headers=bhdr).json()["jobs"] == []
        assert client.get(f"/api/v1/results/{jid_a}", headers=bhdr).status_code == 403

        # Same upas account exists independently in vip_a Bank and vip_b Bank
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": jid_a, "hit_type": "VALID", "lines": ["shared1:pw1|t|1|NickA|2026-12-01"]},
            headers=ag_a,
        ).status_code == 200
        assert client.post(
            "/api/v1/agent/register-job",
            json={"job_id": "manual_b1", "filename": "b_run.txt"},
            headers=ag_b,
        ).status_code == 200
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": "manual_b1", "hit_type": "VALID", "lines": ["shared1:pw1|t|1|NickB|2026-12-01"]},
            headers=ag_b,
        ).status_code == 200

        assert client.get("/api/v1/bank/summary", headers=ahdr).json()["total"] == 1
        assert client.get("/api/v1/bank/summary", headers=bhdr).json()["total"] == 1
        assert client.get("/api/v1/bank/summary", headers=ohdr).json()["total"] == 0

        # Clearing vip_a Bank does not affect vip_b Bank or hits
        assert client.delete("/api/v1/bank?include_withdrawn=true", headers=ahdr).status_code == 200
        assert client.get("/api/v1/bank/summary", headers=ahdr).json()["total"] == 0
        assert client.get("/api/v1/bank/summary", headers=bhdr).json()["total"] == 1

        # Full backup bundle exports tenants/ directory cleanly
        bak_res = client.get("/api/v1/system/backup", headers=ohdr)
        assert bak_res.status_code == 200 and len(bak_res.content) > 100

    # Verify backup.py preserves tenants/ and scoped bank zip restore into vip_a leaves vip_b untouched
    import asyncio

    async def _check_backup_and_v4_migration():
        db = IndukDB(db_file)
        await db.init()
        bundle = await export_induk_bundle(db, str(data_dir))
        await db.close()

        restored_dir = tmp_path / "restored"
        db2 = IndukDB(str(restored_dir / "induk.db"))
        res = await restore_induk_bundle(bundle, str(restored_dir), db2)
        assert "tenants" in res["restored_subdirs"]
        assert (restored_dir / "tenants" / "vip_a" / "files" / "secret_a.txt").is_file()

        # Bank zip restore scoped to vip_a does not spill into vip_b or lilvoda
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("hit_valid.txt", "restored_a:pw9|t|1|RA|2026-12-02\n")
        await restore_induk_bundle(zbuf.getvalue(), str(restored_dir), db2, owner_user="vip_a")
        assert (await db2.query_bank_summary(owner_user="vip_a"))["total"] == 1
        assert (await db2.query_bank_summary(owner_user="lilvoda"))["total"] == 0
        await db2.close()

        # Simulate v4 DB without owner_user columns and verify v5 migration succeeds
        v4_path = tmp_path / "legacy_v4.db"
        con = sqlite3.connect(str(v4_path))
        con.executescript(
            """
            CREATE TABLE nodes (vps_id TEXT PRIMARY KEY, name TEXT NOT NULL, os_info TEXT NOT NULL DEFAULT '', token_hash TEXT NOT NULL, default_workers INTEGER NOT NULL DEFAULT 4, benchmark_json TEXT NOT NULL DEFAULT '{}', state TEXT NOT NULL DEFAULT 'OFFLINE', last_seen REAL NOT NULL DEFAULT 0, last_telemetry_at REAL NOT NULL DEFAULT 0, telemetry_json TEXT NOT NULL DEFAULT '{}', created_at REAL NOT NULL);
            CREATE TABLE jobs (job_id TEXT PRIMARY KEY, mode TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'CREATED', config_json TEXT NOT NULL DEFAULT '{}', created_at REAL NOT NULL);
            CREATE TABLE commands (cmd_id TEXT PRIMARY KEY, vps_id TEXT NOT NULL, type TEXT NOT NULL, payload_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'PENDING', ack_message TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, delivered_at REAL, acked_at REAL);
            CREATE TABLE hits (job_id TEXT NOT NULL, hit_type TEXT NOT NULL, account_key TEXT NOT NULL, raw_line TEXT NOT NULL, vps_id TEXT NOT NULL, created_at REAL NOT NULL, PRIMARY KEY (job_id, hit_type, account_key));
            CREATE TABLE bank_items (norm_key TEXT PRIMARY KEY, upas TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'valid', collector_bucket TEXT NOT NULL DEFAULT '99_basic_valid.txt', collector_raw TEXT NOT NULL DEFAULT '', rank_now TEXT NOT NULL DEFAULT '', rank_now_group TEXT NOT NULL DEFAULT 'Unknown', rank_max TEXT NOT NULL DEFAULT '', rank_max_group TEXT NOT NULL DEFAULT 'Unknown', skin_count INTEGER NOT NULL DEFAULT 0, nick TEXT NOT NULL DEFAULT '', role_id TEXT NOT NULL DEFAULT '', fa_active INTEGER NOT NULL DEFAULT 0, unbind_clean INTEGER NOT NULL DEFAULT 0, not_banned INTEGER NOT NULL DEFAULT 1, full_card TEXT NOT NULL DEFAULT '', hit_line TEXT NOT NULL DEFAULT '', source_folder TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL);
            CREATE TABLE bank_withdrawn (norm_key TEXT PRIMARY KEY, upas TEXT NOT NULL DEFAULT '', batch_tag TEXT NOT NULL DEFAULT '', withdrawn_at REAL NOT NULL);
            CREATE TABLE bank_tombstones (norm_key TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT 'cleared', created_at REAL NOT NULL);
            CREATE TABLE revoked_ui_tokens (token_hash TEXT PRIMARY KEY, revoked_at REAL NOT NULL, expires_at REAL NOT NULL);
            INSERT INTO bank_items VALUES ('leg:1', 'leg:1', 'valid', '99_basic_valid.txt', '', '', 'Unknown', '', 'Unknown', 0, '', '', 0, 0, 1, '', '', 'f', 1.0, 1.0);
            PRAGMA user_version = 4;
            """
        )
        con.commit()
        con.close()
        db_v4 = IndukDB(str(v4_path))
        await db_v4.init()
        assert (await db_v4.query_bank_summary(owner_user="lilvoda"))["total"] == 1
        await db_v4.close()

    asyncio.run(_check_backup_and_v4_migration())
