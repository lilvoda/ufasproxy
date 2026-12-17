import time
from pathlib import Path

from fastapi.testclient import TestClient

from induk.app import create_app


def test_owner_bootstrap_rejects_default_and_persists_across_restart(tmp_path):
    db_file = str(tmp_path / "boot.db")
    data_dir = str(tmp_path / "data")
    app = create_app(db_path=db_file, data_dir=data_dir, password="")
    with TestClient(app) as client:
        assert (
            client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "adminvoda@"}).status_code
            == 401
        )
        boot_file = Path(data_dir) / ".owner_bootstrap_password"
        assert boot_file.is_file()
        boot_pw = boot_file.read_text(encoding="utf-8").strip()
        assert len(boot_pw) >= 16

        lr = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": boot_pw})
        assert lr.status_code == 200
        body = lr.json()
        assert body["role"] == "owner" and body["tier"] == "owner"
        tok = body["token"]
        assert client.get("/api/v1/auth/me", headers={"X-UI-Token": tok}).json()["role"] == "owner"

    # Restart without INDUK_PASS keeps same owner credentials and valid session token
    app2 = create_app(db_path=db_file, data_dir=data_dir, password="")
    with TestClient(app2) as c2:
        me = c2.get("/api/v1/auth/me", headers={"X-UI-Token": tok})
        assert me.status_code == 200 and me.json()["username"] == "lilvoda"


def test_owner_user_crud_rbac_and_token_revocation(tmp_path):
    app = create_app(db_path=str(tmp_path / "rbac.db"), data_dir=str(tmp_path / "data"), password="OwnerSecret99!")
    with TestClient(app) as client:
        owner_login = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerSecret99!"})
        assert owner_login.status_code == 200
        ohdr = {"X-UI-Token": owner_login.json()["token"]}

        # Create VIP20 and VIP40 accounts
        r20 = client.post(
            "/api/v1/users",
            json={"username": "vip_alice", "password": "AlicePass123!", "tier": "vip20", "expires_days": 30},
            headers=ohdr,
        )
        assert r20.status_code == 201
        u20 = r20.json()["user"]
        assert u20["role"] == "vip" and u20["tier"] == "vip20"
        assert u20["max_vpn_slots"] == 20 and u20["max_vps"] == 4
        assert "password_hash" not in u20

        r40 = client.post(
            "/api/v1/users",
            json={"username": "vip_bob", "password": "BobPass12345!", "tier": "vip40"},
            headers=ohdr,
        )
        assert r40.status_code == 201
        u40 = r40.json()["user"]
        assert u40["max_vpn_slots"] == 40 and u40["max_vps"] == 8

        # Custom VIP requires >= 5 VPN slots per VPS (12 VPN / 3 VPS rejected with 400)
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_bad", "password": "CustomPass123!", "tier": "custom", "max_vpn_slots": 12, "max_vps": 3},
            headers=ohdr,
        ).status_code == 400

        # Custom VIP creation & slot editing
        rcust = client.post(
            "/api/v1/users",
            json={"username": "vip_custom", "password": "CustomPass123!", "tier": "custom", "max_vpn_slots": 15, "max_vps": 3},
            headers=ohdr,
        )
        assert rcust.status_code == 201
        uc = rcust.json()["user"]
        assert uc["tier"] == "custom" and uc["max_vpn_slots"] == 15 and uc["max_vps"] == 3
        assert client.patch(
            "/api/v1/users/vip_custom",
            json={"tier": "custom", "max_vpn_slots": 30, "max_vps": 7},
            headers=ohdr,
        ).status_code == 400
        r_upd_c = client.patch(
            "/api/v1/users/vip_custom",
            json={"tier": "custom", "max_vpn_slots": 35, "max_vps": 7},
            headers=ohdr,
        )
        assert r_upd_c.status_code == 200
        assert r_upd_c.json()["user"]["max_vpn_slots"] == 35 and r_upd_c.json()["user"]["max_vps"] == 7
        assert client.delete("/api/v1/users/vip_custom", headers=ohdr).status_code == 200

        ul = client.get("/api/v1/users", headers=ohdr)
        assert ul.status_code == 200
        assert [u["username"] for u in ul.json()["users"]] == ["lilvoda", "vip_alice", "vip_bob"]
        assert all("password_hash" not in u for u in ul.json()["users"])

        # Cannot delete owner
        assert client.delete("/api/v1/users/lilvoda", headers=ohdr).status_code == 400

        # VIP login works with HttpOnly cookie + CSRF and returns quotas
        v_login = client.post("/api/v1/auth/login", json={"username": "vip_alice", "password": "AlicePass123!"})
        assert v_login.status_code == 200
        v_data = v_login.json()
        assert v_data["role"] == "vip" and v_data["tier"] == "vip20"
        assert v_data["max_vpn_slots"] == 20 and v_data["max_vps"] == 4
        vhdr = {"X-UI-Token": v_data["token"]}

        # Allowed UI read endpoint for VIP
        assert client.get("/api/v1/vps", headers=vhdr).status_code == 200

        # Owner-only endpoints return 403 for VIP (including VPS creation/bootstrap/delete)
        assert client.post("/api/v1/vps", json={"vps_id": "v-vip-no"}, headers=vhdr).status_code == 403
        assert client.post("/api/v1/vip/vps/bootstrap", json={"vps_id": "v-vip-no"}, headers=vhdr).status_code == 403
        assert client.delete("/api/v1/vps/v-vip-no", headers=vhdr).status_code == 403
        assert client.get("/api/v1/users", headers=vhdr).status_code == 403
        assert client.post("/api/v1/users", json={"username": "x1", "password": "Password123!"}, headers=vhdr).status_code == 403
        assert client.get("/api/v1/vpn/gateway", headers=vhdr).status_code == 403
        assert client.post("/api/v1/vpn/gateway/release", json={"all": True}, headers=vhdr).status_code == 403
        assert client.get("/api/v1/vpn/pool", headers=vhdr).status_code == 403
        assert client.post("/api/v1/vpn/distribute", json={"vps_ids": ["v1"]}, headers=vhdr).status_code == 403
        assert client.get("/api/v1/system/backup", headers=vhdr).status_code == 403
        assert client.post("/api/v1/system/migrate-induk", json={"new_induk_url": "https://x.invalid"}, headers=vhdr).status_code == 403
        assert client.post(
            "/api/v1/vps/provision",
            json={"vps_id": "v1", "host": "1.2.3.4"},
            headers=vhdr,
        ).status_code == 403
        assert client.post(
            "/api/v1/vps/v1/replace",
            json={"host": "1.2.3.4"},
            headers=vhdr,
        ).status_code == 403
        assert client.post("/api/v1/results/output-zip/telegram", json={}, headers=vhdr).status_code == 403
        assert client.post("/api/v1/results/checked/telegram", json={}, headers=vhdr).status_code == 403
        assert client.post("/api/v1/results/job1/telegram", headers=vhdr).status_code == 403
        assert client.post("/api/v1/bank/sync-backup", json={}, headers=vhdr).status_code == 200
        assert client.post("/api/v1/bank/sync-backup", json={"vps_ids": ["owner-v1"]}, headers=vhdr).status_code == 404
        assert client.post("/api/v1/bank/withdraw", json={"format": "telegram"}, headers=vhdr).status_code == 400
        assert client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": [], "type": "SET_INDUK", "payload": {"new_induk_url": "https://x.invalid"}},
            headers=vhdr,
        ).status_code == 403
        assert client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": [], "type": "SYNC_VPN", "payload": {}},
            headers=vhdr,
        ).status_code == 403

        # Suspending VIP immediately invalidates existing token and blocks login
        assert client.patch("/api/v1/users/vip_alice", json={"status": "suspended"}, headers=ohdr).status_code == 200
        assert client.get("/api/v1/vps", headers=vhdr).status_code == 401
        assert client.post("/api/v1/auth/login", json={"username": "vip_alice", "password": "AlicePass123!"}).status_code == 401

        # Reactivating and expiring blocks access
        assert client.patch(
            "/api/v1/users/vip_alice",
            json={"status": "active", "expires_at": time.time() - 60.0},
            headers=ohdr,
        ).status_code == 200
        assert client.post("/api/v1/auth/login", json={"username": "vip_alice", "password": "AlicePass123!"}).status_code == 401

        # Clear expiry, change password via self-service endpoint, verify old token invalidated and new works
        assert client.patch("/api/v1/users/vip_alice", json={"expires_at": 0.0}, headers=ohdr).status_code == 200
        lr2 = client.post("/api/v1/auth/login", json={"username": "vip_alice", "password": "AlicePass123!"})
        assert lr2.status_code == 200
        old_tok = lr2.json()["token"]
        cp = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "AlicePass123!", "new_password": "AliceNewPass99!"},
            headers={"X-UI-Token": old_tok},
        )
        assert cp.status_code == 200
        new_tok = cp.json()["token"]
        assert client.get("/api/v1/vps", headers={"X-UI-Token": old_tok}).status_code == 401
        assert client.get("/api/v1/vps", headers={"X-UI-Token": new_tok}).status_code == 200

        # Delete VIP works
        assert client.delete("/api/v1/users/vip_bob", headers=ohdr).status_code == 200
        assert client.delete("/api/v1/users/vip_bob", headers=ohdr).status_code == 404


def test_per_username_rate_limit_across_forwarded_ips_and_ui_contracts(tmp_path):
    app = create_app(db_path=str(tmp_path / "rlu.db"), data_dir=str(tmp_path / "data"), password="OwnerSecret99!")
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        # 10 failed logins from distinct X-Forwarded-For IPs still trigger username lockout on 11th attempt
        for i in range(10):
            r = client.post(
                "/api/v1/auth/login",
                json={"username": "lilvoda", "password": "wrong-password"},
                headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
            )
            assert r.status_code == 401
        r_lock = client.post(
            "/api/v1/auth/login",
            json={"username": "lilvoda", "password": "OwnerSecret99!"},
            headers={"X-Forwarded-For": "198.51.100.55"},
        )
        assert r_lock.status_code == 429

    root = Path(__file__).resolve().parents[1] / "induk" / "static"
    html_txt = (root / "index.html").read_text(encoding="utf-8")
    js_txt = (root / "app.js").read_text(encoding="utf-8")
    assert 'data-owner-only="1"' in html_txt
    assert "users-card" in html_txt and "users-tbody" in html_txt and "app.js?v=56" in html_txt
    assert "user-new-slots" in html_txt and "user-new-vps" in html_txt and 'value="custom"' in html_txt
    assert 'data-user-act="slots"' in js_txt
    assert "onclick=" not in html_txt
    sec_out_start = html_txt.index('id="sec-outputs"')
    sec_out_end = html_txt.index("</section>", sec_out_start)
    assert 'id="sys-msg"' not in html_txt[sec_out_start:sec_out_end]
    assert 'id="sys-msg"' in html_txt
    assert 'data-owner-only="1"' in js_txt and "loadUsers" in js_txt
