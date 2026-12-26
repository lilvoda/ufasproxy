import asyncio
import time
from pathlib import Path

from fastapi.testclient import TestClient

import server as _srv
from induk.app import create_app


def test_vip_quota_and_induk_vpn_broker(tmp_path):
    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")

    gw_calls: list[tuple[str, str, dict | None]] = []
    gw_leases: dict[str, dict] = {}
    lease_seq = [0]

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_calls.append((method, path, payload))
        assert path in ("/lease", "/heartbeat", "/rotate", "/release"), f"Unexpected gateway path: {path}"
        if path == "/lease":
            cli = (payload or {}).get("client")
            ten = (payload or {}).get("tenant")
            if (payload or {}).get("replace_client") and cli:
                for old_id in [k for k, v in gw_leases.items() if v.get("client") == cli and v.get("tenant") == ten]:
                    gw_leases.pop(old_id, None)
            lease_seq[0] += 1
            lid = f"gw-lease-{lease_seq[0]}"
            cnt = int((payload or {}).get("count") or 1)
            gw_leases[lid] = {"client": cli, "tenant": ten}
            return 200, {
                "lease_id": lid,
                "proxies": [f"http://u:p@127.0.0.1:{31000 + i}" for i in range(cnt)],
                "expires_at": time.time() + 600.0,
            }
        if path in ("/heartbeat", "/rotate"):
            lid = str((payload or {}).get("lease_id") or "")
            if lid not in gw_leases:
                return 404, {"ok": False, "error": "lease not found"}
            return 200, {"ok": True, "expires_at": time.time() + 600.0}
        if path == "/release":
            lid = str((payload or {}).get("lease_id") or "")
            gw_leases.pop(lid, None)
            return 200, {"ok": True}
        return 404, {"ok": False}

    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        o_tok = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]
        ohdr = {"X-UI-Token": o_tok}

        assert client.post(
            "/api/v1/users",
            json={"username": "vip20_u", "password": "VipUserPass1!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        assert client.post(
            "/api/v1/users",
            json={"username": "vip40_u", "password": "VipUserPass2!", "tier": "vip40"},
            headers=ohdr,
        ).status_code == 201

        uhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip20_u", "password": "VipUserPass1!"}).json()["token"]}
        uhdr2 = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip40_u", "password": "VipUserPass2!"}).json()["token"]}

        # VIP cannot self-register VPS; Owner assigns up to max_vps=4 for vip20
        assert client.post("/api/v1/vps", json={"vps_id": "v20-self"}, headers=uhdr).status_code == 403
        tokens: dict[str, str] = {}
        for idx in range(1, 5):
            r = client.post("/api/v1/vps", json={"vps_id": f"v20-{idx}", "name": f"V{idx}", "owner_user": "vip20_u"}, headers=ohdr)
            assert r.status_code == 201, r.text
            tokens[f"v20-{idx}"] = r.json()["agent_token"]
        # Re-registering existing owned VPS succeeds (doesn't consume an extra slot)
        re_reg = client.post("/api/v1/vps", json={"vps_id": "v20-1", "name": "V1-upd", "owner_user": "vip20_u"}, headers=ohdr)
        assert re_reg.status_code == 201
        tokens["v20-1"] = re_reg.json()["agent_token"]
        # 5th new VPS rejected (vip20 max_vps = 4)
        r5 = client.post("/api/v1/vps", json={"vps_id": "v20-5", "owner_user": "vip20_u"}, headers=ohdr)
        assert r5.status_code == 403

        # Other tenant gets VPS + agent token assigned by Owner
        nb = client.post("/api/v1/vps", json={"vps_id": "v40-1", "owner_user": "vip40_u"}, headers=ohdr)
        assert nb.status_code == 201
        tok_b = nb.json()["agent_token"]

        # Numeric worker quota check on bulk START and job dispatch
        r_bulk_bad = client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["v20-1"], "type": "START", "payload": {"workers": 21}},
            headers=uhdr,
        )
        assert r_bulk_bad.status_code == 403
        r_disp_bad = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["v20-1", "v20-2"], "combo_text": "user1:pass1", "workers": "12"},
            headers=uhdr,
        )
        assert r_disp_bad.status_code == 403

        # Broker /lease enforces 20 slots and rewrites client/tenant
        ag1 = {"Authorization": f"Bearer {tokens['v20-1']}"}
        ag2 = {"Authorization": f"Bearer {tokens['v20-2']}"}
        ag_b = {"Authorization": f"Bearer {tok_b}"}

        l1 = client.post("/api/v1/agent/vpn/lease", json={"count": 15, "client": "spoofed"}, headers=ag1)
        assert l1.status_code == 200, l1.text
        lid1 = l1.json()["lease_id"]
        assert gw_calls[-1][2]["client"] == "vip20_u:v20-1"
        assert gw_calls[-1][2]["tenant"] == "vip20_u"

        # 15 + 6 = 21 > 20 -> rejected
        l_over = client.post("/api/v1/agent/vpn/lease", json={"count": 6}, headers=ag2)
        assert l_over.status_code == 403

        # replace_client=True on same VPS replaces its 15 slots with 20 slots cleanly
        l_rep = client.post("/api/v1/agent/vpn/lease", json={"count": 20, "replace_client": True}, headers=ag1)
        assert l_rep.status_code == 200, l_rep.text
        lid2 = l_rep.json()["lease_id"]

        # Cross-tenant heartbeat/rotate/release blocked with 403
        assert client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid2}, headers=ag_b).status_code == 403
        assert client.post("/api/v1/agent/vpn/rotate", json={"lease_id": lid2, "proxy": "http://u:p@127.0.0.1:31000"}, headers=ag_b).status_code == 403
        assert client.post("/api/v1/agent/vpn/release", json={"lease_id": lid2}, headers=ag_b).status_code == 403
        # Same tenant wrong vps_id also blocked
        assert client.post("/api/v1/agent/vpn/rotate", json={"lease_id": lid2, "proxy": "http://u:p@127.0.0.1:31000"}, headers=ag2).status_code == 403

        # Own heartbeat/rotate succeed
        assert client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid2}, headers=ag1).status_code == 200
        assert client.post("/api/v1/agent/vpn/rotate", json={"lease_id": lid2, "proxy": "http://u:p@127.0.0.1:31000"}, headers=ag1).status_code == 200

        # Suspending user releases active broker leases on gateway and blocks further broker ops
        assert client.patch("/api/v1/users/vip20_u", json={"status": "suspended"}, headers=ohdr).status_code == 200
        assert lid2 not in gw_leases
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 1}, headers=ag2).status_code == 403

        # Expiry blocks broker ops and releases active leases
        assert client.post(
            "/api/v1/agent/vpn/lease",
            json={"count": 2},
            headers=ag_b,
        ).status_code == 200
        assert client.patch("/api/v1/users/vip40_u", json={"expires_at": time.time() - 60.0}, headers=ohdr).status_code == 200
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 1}, headers=ag_b).status_code == 403
        assert gw_leases == {}


def test_gateway_tenant_scoped_replace_and_allow_partial(tmp_path: Path):
    for i in range(1, 5):
        (tmp_path / f"cfg{i}.ovpn").write_text("client\nproto udp\nremote 1.2.3.4 1194\n", encoding="utf-8")

    class _FakeSlotMgr:
        def __init__(self, fail_cfgs: set[str] | None = None):
            self.active: dict[int, str] = {}
            self.fail_cfgs = set(fail_cfgs or ())

        async def start_slot(self, slot: int, cfg: str) -> bool:
            if Path(cfg).name in self.fail_cfgs:
                return False
            self.active[slot] = cfg
            return True

        async def stop_slot(self, slot: int) -> None:
            self.active.pop(slot, None)

        async def stop_slots_batch(self, slots: list[int]) -> None:
            for s in slots:
                self.active.pop(s, None)

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            self.active[slot] = cfg
            return True

        async def stop_all(self) -> None:
            self.active.clear()

    async def _run():
        mgr = _FakeSlotMgr()
        gw = _srv.GatewayServer(
            ovpn_dir=str(tmp_path),
            max_slots=6,
            public_ip="127.0.0.1",
            base_proxy_port=45100,
            slot_manager=mgr,
        )
        try:
            s1, d1 = await gw._api_lease({"count": 1, "client": "vps1", "tenant": "alice", "replace_client": True})
            assert s1 == 200, d1
            s2, d2 = await gw._api_lease({"count": 1, "client": "vps1", "tenant": "bob", "replace_client": True})
            assert s2 == 200, d2
            # Both alice:vps1 and bob:vps1 must remain active because tenants differ
            _, st = await gw._api_status()
            assert len(st["leases"]) == 2
            assert {l["tenant"] for l in st["leases"]} == {"alice", "bob"}

            # Replacing alice:vps1 only revokes alice's previous lease, keeping bob's intact
            s3, d3 = await gw._api_lease({"count": 1, "client": "vps1", "tenant": "alice", "replace_client": True})
            assert s3 == 200, d3
            _, st2 = await gw._api_status()
            active_lids = {l["lease_id"] for l in st2["leases"]}
            assert active_lids == {d2["lease_id"], d3["lease_id"]}

            # allow_partial returns surviving slots instead of 503 when some cfgs fail
            mgr.fail_cfgs = {"cfg2.ovpn", "cfg3.ovpn", "cfg4.ovpn"}
            gw._cooldowns.clear()
            await gw._release_lease(d2["lease_id"])
            await gw._release_lease(d3["lease_id"])
            sp, dp = await gw._api_lease({"count": 2, "client": "vps2", "tenant": "alice", "allow_partial": True})
            assert sp == 200, dp
            assert len(dp["proxies"]) == 1
        finally:
            await gw.stop()

    asyncio.run(_run())


def test_broker_lease_persists_and_reconciles_across_induk_restart(tmp_path: Path):
    data_dir = tmp_path / "data"
    gw_leases: dict[str, dict] = {}

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if path == "/status":
            return 200, {
                "ok": True,
                "leases": [
                    {
                        "lease_id": k,
                        "client": v["client"],
                        "tenant": v["tenant"],
                        "count": v["count"],
                        "expires_at": v["expires_at"],
                    }
                    for k, v in gw_leases.items()
                ],
            }
        if path == "/lease":
            lid = "gw-persist-1"
            cnt = int((payload or {}).get("count") or 1)
            exp = time.time() + 420.0
            gw_leases[lid] = {
                "client": (payload or {}).get("client"),
                "tenant": (payload or {}).get("tenant"),
                "count": cnt,
                "expires_at": exp,
            }
            return 200, {"lease_id": lid, "proxies": [f"http://u:p@127.0.0.1:{32000 + i}" for i in range(cnt)], "expires_at": exp}
        if path in ("/heartbeat", "/rotate"):
            lid = str((payload or {}).get("lease_id") or "")
            if lid not in gw_leases:
                return 404, {"ok": False, "error": "lease not found"}
            gw_leases[lid]["expires_at"] = time.time() + 420.0
            return 200, {"ok": True, "expires_at": gw_leases[lid]["expires_at"]}
        return 404, {"ok": False}

    # 1) Lease on first Induk instance -> persisted in broker_leases.json
    app1 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    app1.state.gw_http_call = fake_gw
    with TestClient(app1) as c1:
        ohdr = {"X-UI-Token": c1.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        t_v4 = c1.post("/api/v1/vps", json={"vps_id": "vps-4"}, headers=ohdr).json()["agent_token"]
        t_kntr = c1.post("/api/v1/vps", json={"vps_id": "kntr"}, headers=ohdr).json()["agent_token"]
        r_l = c1.post("/api/v1/agent/vpn/lease", json={"count": 5}, headers={"Authorization": f"Bearer {t_v4}"})
        assert r_l.status_code == 200
        lid = r_l.json()["lease_id"]
    assert (data_dir / "broker_leases.json").is_file()

    # 2) Simulated Induk restart loads persisted broker_leases.json immediately
    app2 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    app2.state.gw_http_call = fake_gw
    with TestClient(app2) as c2:
        h_v4 = {"Authorization": f"Bearer {t_v4}"}
        h_kntr = {"Authorization": f"Bearer {t_kntr}"}
        assert c2.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid}, headers=h_v4).status_code == 200
        assert c2.post("/api/v1/agent/vpn/rotate", json={"lease_id": lid, "proxy": "x"}, headers=h_v4).status_code == 200
        assert c2.post("/api/v1/agent/vpn/rotate", json={"lease_id": lid, "proxy": "x"}, headers=h_kntr).status_code == 403

    # 3) Missing broker_leases.json falls back cleanly to Gateway /status reconcile (and missing lease returns 404, not 403)
    (data_dir / "broker_leases.json").unlink()
    app3 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    app3.state.gw_http_call = fake_gw
    with TestClient(app3) as c3:
        h_v4 = {"Authorization": f"Bearer {t_v4}"}
        h_kntr = {"Authorization": f"Bearer {t_kntr}"}
        assert c3.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid}, headers=h_v4).status_code == 200
        assert c3.post("/api/v1/agent/vpn/rotate", json={"lease_id": lid, "proxy": "x"}, headers=h_v4).status_code == 200
        assert c3.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid}, headers=h_kntr).status_code == 403
        r_gone = c3.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": "nonexistent-lease"}, headers=h_v4)
        assert r_gone.status_code == 404 and "lease" in r_gone.json()["error"].lower()

        # Reconcile also prunes stale local leases absent from Gateway /status
        gw_leases.clear()
        r_pruned = c3.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": "missing-after-clear"}, headers=h_v4)
        assert r_pruned.status_code == 404


def test_vip_custom_zero_slots_byop_isolation_and_vps_limits(tmp_path: Path, monkeypatch):
    for k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    data_dir = tmp_path / "d_byop"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")

    with TestClient(app) as client:
        o_tok = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]
        oh = {"X-UI-Token": o_tok}

        # Non-custom 0 slots or insufficient custom >0 slots rejected; custom 0 slots accepted
        assert client.post(
            "/api/v1/users",
            json={"username": "bad20", "password": "VipPass123!", "tier": "vip20", "max_vpn_slots": 0, "max_vps": 1},
            headers=oh,
        ).status_code == 400
        assert client.post(
            "/api/v1/users",
            json={"username": "bad_c", "password": "VipPass123!", "tier": "custom", "max_vpn_slots": 4, "max_vps": 1},
            headers=oh,
        ).status_code == 400
        r_u = client.post(
            "/api/v1/users",
            json={"username": "vip_byop", "password": "VipByopPass1!", "tier": "custom", "max_vpn_slots": 0, "max_vps": 2},
            headers=oh,
        )
        assert r_u.status_code == 201 and r_u.json()["user"]["max_vpn_slots"] == 0 and r_u.json()["user"]["own_proxy_count"] == 0
        vh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_byop", "password": "VipByopPass1!"}).json()["token"]}

        # Assign 2 VPS to vip_byop
        t_v1 = client.post("/api/v1/vps", json={"vps_id": "byop-1", "owner_user": "vip_byop"}, headers=oh).json()["agent_token"]
        t_v2 = client.post("/api/v1/vps", json={"vps_id": "byop-2", "owner_user": "vip_byop"}, headers=oh).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t_v1}"}
        ah2 = {"Authorization": f"Bearer {t_v2}"}

        # Before configuring BYOP, custom 0-slot VIP still blocked by VPN slot quota (0)
        assert client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["byop-1"], "type": "START", "payload": {}},
            headers=vh,
        ).status_code == 403
        assert client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["byop-1"], "combo_text": "u1:p1"},
            headers=vh,
        ).status_code == 403

        # Configure BYOP via /api/v1/vip/proxy (VIP strictly manages self even if ?username=lilvoda)
        g0 = client.get("/api/v1/vip/proxy?username=lilvoda", headers=vh)
        assert g0.status_code == 200 and g0.json()["username"] == "vip_byop" and g0.json()["proxy_count"] == 0
        p_set = client.post(
            "/api/v1/vip/proxy",
            json={
                "username": "lilvoda",
                "proxies_text": "gw.tprx.io:8080:vipu-rotate:vippw",
                "protocol": "socks5",
                "region_mode": "all",
            },
            headers=vh,
        )
        assert p_set.status_code == 200
        pd = p_set.json()
        assert pd["username"] == "vip_byop" and pd["proxy_count"] == 1 and pd["max_vps"] == 2 and pd["used_vps"] == 2
        assert "***" in pd["proxies_masked"][0]
        assert client.get("/api/v1/auth/me", headers=vh).json()["own_proxy_count"] == 1

        # Owner has exhausted hybrid quota -> BYOP VIP MUST bypass it completely
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:o:p", "quota_limit_gb": 0.0001},
            headers=oh,
        ).status_code == 200
        app.state.hybrid_cfg["used_bytes_rx"] = 500_000

        st1 = client.get("/api/v1/agent/vpn/status", headers=ah1)
        assert st1.status_code == 200 and st1.json()["own_proxy"] is True

        # Per-VPS limit 32 enforced
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 33}, headers=ah1).status_code == 403

        l1 = client.post("/api/v1/agent/vpn/lease", json={"count": 8, "ttl_s": 300}, headers=ah1)
        assert l1.status_code == 200
        d1 = l1.json()
        assert d1["mode"] == "dataimpulse" and d1["own_proxy"] is True and d1["lease_id"].startswith("di_vip_")
        assert len(d1["proxies"]) == 8
        assert all(p.startswith("socks5://vipu-session-") and "@gw.tprx.io:1080" in p and "-country-" not in p for p in d1["proxies"])

        # Heartbeat, rotate, and release do NOT leak bytes into owner's hybrid_cfg
        assert client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": d1["lease_id"], "traffic_total": {"tx": 200_000, "rx": 300_000}},
            headers=ah1,
        ).status_code == 200
        r_rot = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": d1["lease_id"], "proxy": d1["proxies"][0], "traffic_total": {"tx": 250_000, "rx": 350_000}},
            headers=ah1,
        )
        assert r_rot.status_code == 200 and r_rot.json()["proxy"] != d1["proxies"][0] and r_rot.json()["own_proxy"] is True
        assert client.post(
            "/api/v1/agent/vpn/release",
            json={"lease_id": d1["lease_id"], "traffic_total": {"tx": 300_000, "rx": 400_000}},
            headers=ah1,
        ).status_code == 200
        # Trailing release 404 also skips owner hybrid_cfg
        assert client.post(
            "/api/v1/agent/vpn/release",
            json={"lease_id": d1["lease_id"], "traffic_total": {"tx": 350_000, "rx": 450_000}},
            headers=ah1,
        ).status_code == 404
        assert app.state.hybrid_cfg["used_bytes_tx"] == 0 and app.state.hybrid_cfg["used_bytes_rx"] == 500_000

        # Re-lease on already leased v1 works; leasing 2/2 VPS works; exceeding max_vps blocked if shrunk
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 4, "replace_client": True}, headers=ah1).status_code == 200
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 4, "replace_client": True}, headers=ah1).status_code == 200
        assert client.patch("/api/v1/users/vip_byop", json={"max_vps": 1}, headers=oh).status_code == 200
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 4}, headers=ah2).status_code == 403
        assert client.patch("/api/v1/users/vip_byop", json={"max_vps": 2}, headers=oh).status_code == 200

        # Bulk START & jobs/dispatch work for BYOP VIP with defaults (8w, 1t, 8b) and enforce <= 16w & max_vps
        r_blk = client.post("/api/v1/commands/bulk", json={"vps_ids": ["byop-1", "byop-2"], "type": "START", "payload": {}}, headers=vh)
        assert r_blk.status_code == 200
        r_blk_17 = client.post("/api/v1/commands/bulk", json={"vps_ids": ["byop-1"], "type": "START", "payload": {"workers": 17}}, headers=vh)
        assert r_blk_17.status_code == 403
        r_dsp = client.post("/api/v1/jobs/dispatch", json={"vps_ids": ["byop-1", "byop-2"], "combo_text": "u1:p1\nu2:p2"}, headers=vh)
        assert r_dsp.status_code == 200
        r_dsp_17 = client.post("/api/v1/jobs/dispatch", json={"vps_ids": ["byop-1"], "combo_text": "u1:p1", "workers": 17}, headers=vh)
        assert r_dsp_17.status_code == 403
        # Owner can clear VIP proxies via ?username= / body.username
        r_clr = client.post("/api/v1/vip/proxy", json={"username": "vip_byop", "clear_proxies": True}, headers=oh)
        assert r_clr.status_code == 200 and r_clr.json()["proxy_count"] == 0
