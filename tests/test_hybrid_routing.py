"""Unit tests for VPN-first routing, 1-node mixed Hybrid leasing, auto-promotion, monotonic metering, and lookup/agent lifecycle."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from fastapi.testclient import TestClient

import agent as ag_mod
from induk.app import create_app


def _clear_gw_env(monkeypatch) -> None:
    for k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_REPO_DIR", "INDUK_LOOKUP_ALLOW_DIRECT"):
        monkeypatch.delenv(k, raising=False)


def _setup_owner_and_nodes(client: TestClient, vps_ids: list[str]) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    oh = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
    hdrs: dict[str, dict[str, str]] = {}
    for vid in vps_ids:
        tok = client.post("/api/v1/vps", json={"vps_id": vid, "owner_user": "lilvoda"}, headers=oh).json()["agent_token"]
        hdrs[vid] = {"Authorization": f"Bearer {tok}"}
    return oh, hdrs


def test_dynamic_vpn_first_default_lookup_reserve_and_mixed_hybrid_lease(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d1"
    gw_calls: list[tuple[str, str, dict | None]] = []
    seq = [0]
    gw_leases: dict[str, list[str]] = {}

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_calls.append((method, path, payload))
        if method == "GET" and path.endswith("/status"):
            act = sum(len(v) for v in gw_leases.values())
            return 200, {"ok": True, "max_slots": 5, "active_slots": act, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            req_n = int((payload or {}).get("count") or 1)
            seq[0] += 1
            lid = f"gw-lid-{seq[0]}"
            proxies = [f"http://u{seq[0]}_{i}:p@10.0.0.1:{20000 + seq[0] * 10 + i}" for i in range(req_n)]
            gw_leases[lid] = proxies
            return 200, {"lease_id": lid, "proxies": proxies, "expires_at": time.time() + 420.0}
        if method == "POST" and path.endswith("/release"):
            gw_leases.pop(str((payload or {}).get("lease_id") or ""), None)
            return 200, {"ok": True}
        return 200, {"ok": True, "expires_at": time.time() + 420.0}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["n1", "n2", "n3"])
        # Default max_vpn_slots must be 0 (Auto VPN-First)
        h0 = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert h0["max_vpn_slots"] == 0

        assert client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True},
            headers=oh,
        ).status_code == 200
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "max_vpn_slots": 0, "quota_limit_gb": 5.0},
            headers=oh,
        ).status_code == 200

        # Gateway max_slots=5 -> usable worker budget = 4 (1 reserved for induk:lookup)
        # Case A: n1 gets 3 full VPN slots
        r1 = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["n1"])
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["mode"] == "vpn" and d1["metered"] is False
        assert d1["slot_modes"] == ["vpn", "vpn", "vpn"]
        assert len(d1["proxies"]) == 3

        # Case B: n2 asks for 3 -> only 1 VPN slot left in budget -> 1 VPN + 2 DI mixed hybrid lease!
        r2 = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["n2"])
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["mode"] == "hybrid" and d2["metered"] is True
        assert d2["slot_modes"] == ["vpn", "dataimpulse", "dataimpulse"]
        assert len(d2["proxies"]) == 3
        assert ";sessid." not in d2["proxies"][0]
        assert ";sessid." in d2["proxies"][1] and ";sessid." in d2["proxies"][2]
        # Verify gateway /lease was called with count=1 and allow_partial=True
        last_lease_call = [c for c in gw_calls if c[1].endswith("/lease")][-1]
        assert last_lease_call[2]["count"] == 1 and last_lease_call[2]["allow_partial"] is True

        # Hybrid view counts ONLY the DI slots of the hybrid lease (2, not 3)
        hv1 = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert hv1["active_hybrid_leases"] == 1 and hv1["active_hybrid_slots"] == 2

        # Case C: n3 asks for 3 -> 4/4 usable VPN slots already used -> full DI with zero gateway calls
        gw_calls.clear()
        r3 = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["n3"])
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["mode"] == "dataimpulse" and d3["metered"] is True
        assert d3["slot_modes"] == ["dataimpulse", "dataimpulse", "dataimpulse"]
        assert d3["lease_id"].startswith("di_")
        assert not gw_calls

        hv2 = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert hv2["active_hybrid_leases"] == 2 and hv2["active_hybrid_slots"] == 5

        # UI HTML/JS reflect Auto VPN-First default (0)
        static_dir = Path(__file__).resolve().parents[1] / "induk" / "static"
        html_txt = (static_dir / "index.html").read_text(encoding="utf-8")
        assert "0 = Auto VPN-First" in html_txt and 'id="hyb-max-vpn" type="number" value="0"' in html_txt


def test_pending_vpn_slots_prevents_concurrent_toctou_race(tmp_path: Path, monkeypatch):
    import httpx

    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_race"
    gate = asyncio.Event()
    first_entered = asyncio.Event()
    requested_counts: list[int] = []
    seq = [0]

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 5, "active_slots": 0, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            cnt = int((payload or {}).get("count") or 1)
            requested_counts.append(cnt)
            if len(requested_counts) == 1:
                first_entered.set()
                await gate.wait()
            seq[0] += 1
            lid = f"race-lid-{seq[0]}"
            return 200, {
                "lease_id": lid,
                "proxies": [f"http://u:p@10.0.0.1:{21000 + seq[0] * 10 + i}" for i in range(cnt)],
                "expires_at": time.time() + 420.0,
            }
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw

    async def _run():
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                tok_o = (await ac.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"})).json()["token"]
                oh = {"X-UI-Token": tok_o}
                t1 = (await ac.post("/api/v1/vps", json={"vps_id": "r1", "owner_user": "lilvoda"}, headers=oh)).json()["agent_token"]
                t2 = (await ac.post("/api/v1/vps", json={"vps_id": "r2", "owner_user": "lilvoda"}, headers=oh)).json()["agent_token"]
                await ac.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh)
                await ac.post("/api/v1/vpn/hybrid", json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "max_vpn_slots": 0}, headers=oh)

                task1 = asyncio.create_task(ac.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers={"Authorization": f"Bearer {t1}"}))
                await asyncio.wait_for(first_entered.wait(), timeout=2.0)
                task2 = asyncio.create_task(ac.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers={"Authorization": f"Bearer {t2}"}))
                # Allow task2 to read pending_vpn_slots and issue its bounded count=1 call
                await asyncio.sleep(0.05)
                gate.set()
                res1, res2 = await asyncio.gather(task1, task2)
                assert res1.status_code == 200 and res1.json()["mode"] == "vpn"
                assert res2.status_code == 200 and res2.json()["mode"] == "hybrid"
                assert res2.json()["slot_modes"] == ["vpn", "dataimpulse", "dataimpulse"]
                assert requested_counts == [3, 1]

    asyncio.run(_run())


def test_transient_502_503_retry_before_di_overflow(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_retry"
    attempts = [0]
    sleeps = [0]
    fail_forever = [False]

    async def fake_sleep():
        sleeps[0] += 1

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 20, "active_slots": 0, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            attempts[0] += 1
            if fail_forever[0]:
                return 502, {"ok": False, "error": "bad gateway"}
            if attempts[0] == 1:
                return 503, {"ok": False, "error": "transient startup timeout"}
            return 200, {"lease_id": "gw-recovered", "proxies": ["http://u:p@10.0.0.1:20001", "http://u:p@10.0.0.1:20002"], "expires_at": time.time() + 420.0}
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    app.state.gw_retry_sleep_fn = fake_sleep

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["n1", "n2"])
        client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh)
        client.post("/api/v1/vpn/hybrid", json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "max_vpn_slots": 0}, headers=oh)

        # Transient 503 succeeds on 2nd attempt -> stays on VPN (no premature DI overflow)
        r1 = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": 300}, headers=ah["n1"])
        assert r1.status_code == 200 and r1.json()["mode"] == "vpn" and r1.json()["lease_id"] == "gw-recovered"
        assert attempts[0] == 2 and sleeps[0] == 1

        # Persistent 502 retries once (2 attempts) then overflows cleanly to DataImpulse
        attempts[0] = 0
        sleeps[0] = 0
        fail_forever[0] = True
        r2 = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": 300}, headers=ah["n2"])
        assert r2.status_code == 200 and r2.json()["mode"] == "dataimpulse" and r2.json()["lease_id"].startswith("di_")
        assert attempts[0] == 2 and sleeps[0] == 1


def test_hybrid_rotate_heartbeat_release_quota_and_gateway_switch_preserve_di(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_hyb_ops"
    gw_ops: list[tuple[str, str, dict | None]] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_ops.append((method, path, payload))
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 3, "active_slots": 0, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            cnt = int((payload or {}).get("count") or 1)
            return 200, {
                "lease_id": "gw-hyb-1",
                "proxies": [f"http://vpn{i}:p@10.0.0.1:{22000 + i}" for i in range(cnt)],
                "expires_at": time.time() + 420.0,
            }
        if method == "POST" and path.endswith("/rotate"):
            if (payload or {}).get("proxy") == "http://stale-vpn:p@10.0.0.1:29999":
                return 404, {"ok": False, "error": "unknown proxy in lease"}
            return 200, {"ok": True, "proxy": "http://vpn_new:p@10.0.0.1:22099", "expires_at": time.time() + 420.0}
        if method == "POST" and path.endswith("/heartbeat"):
            return 200, {
                "ok": True,
                "expires_at": time.time() + 420.0,
                "proxies": ["http://vpn_new:p@10.0.0.1:22099"],
                "dead_proxies": ["http://vpn1:p@10.0.0.1:22001"],
                "active_proxies": 1,
                "count": 2,
            }
        if method == "POST" and path.endswith("/release"):
            return 200, {"ok": True, "released": 2}
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["h1", "d1"])
        client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh)
        client.post("/api/v1/vpn/hybrid", json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "max_vpn_slots": 0, "quota_limit_gb": 0.001}, headers=oh)

        # max_slots=3 -> usable=2 -> h1 requesting 3 gets 2 VPN + 1 DI hybrid lease
        rh = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["h1"]).json()
        assert rh["mode"] == "hybrid" and rh["slot_modes"] == ["vpn", "vpn", "dataimpulse"]
        lid_h = rh["lease_id"]
        vpn_px0, di_px = rh["proxies"][0], rh["proxies"][2]

        # d1 gets pure DI lease (0 VPN left)
        rd = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": 300}, headers=ah["d1"]).json()
        assert rd["mode"] == "dataimpulse" and rd["lease_id"].startswith("di_")
        lid_d = rd["lease_id"]

        # 1) Rotate DI slot on hybrid lease -> 0ms local mint (zero gateway call) + records monotonic traffic
        gw_ops.clear()
        r_rot_di = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": lid_h, "proxy": di_px, "traffic_total": {"tx": 100_000, "rx": 150_000}},
            headers=ah["h1"],
        )
        assert r_rot_di.status_code == 200
        assert r_rot_di.json()["proxy"] != di_px and ";sessid." in r_rot_di.json()["proxy"]
        assert not gw_ops

        # 1b) Stale DI proxy rotate returns 404 unknown proxy in lease WITHOUT forwarding to gateway or popping live hybrid lease
        r_stale_di = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": lid_h, "proxy": di_px},
            headers=ah["h1"],
        )
        assert r_stale_di.status_code == 404 and "unknown proxy" in r_stale_di.json()["error"].lower()
        assert not gw_ops
        assert lid_h in app.state.active_broker_leases

        # 2) Rotate VPN slot on hybrid lease -> forwards to gateway AND records attached traffic
        r_rot_vpn = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": lid_h, "proxy": vpn_px0, "traffic_total": {"tx": 150_000, "rx": 200_000}},
            headers=ah["h1"],
        )
        assert r_rot_vpn.status_code == 200 and r_rot_vpn.json()["proxy"] == "http://vpn_new:p@10.0.0.1:22099"
        assert len(gw_ops) == 1 and gw_ops[0][1].endswith("/rotate")
        assert "traffic_total" not in (gw_ops[0][2] or {})

        # 3) Heartbeat on hybrid lease -> records DI traffic AND forwards to gateway
        gw_ops.clear()
        r_hb = client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": lid_h, "traffic_total": {"tx": 200_000, "rx": 250_000}},
            headers=ah["h1"],
        )
        assert r_hb.status_code == 200 and r_hb.json()["mode"] == "hybrid"
        hb_j = r_hb.json()
        assert len(hb_j["proxies"]) == 2 and "http://vpn_new:p@10.0.0.1:22099" in hb_j["proxies"]
        assert any(";sessid." in p for p in hb_j["proxies"])
        assert hb_j["dead_proxies"] == ["http://vpn1:p@10.0.0.1:22001"]
        assert hb_j["active_proxies"] == 2 and hb_j["count"] == 3
        assert any(p.endswith("/heartbeat") for _, p, _ in gw_ops)
        hv = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert hv["used_bytes_tx"] == 200_000 and hv["used_bytes_rx"] == 250_000

        # 4) Gateway switch preserves mode=="dataimpulse" lease (lid_d) while clearing old-gateway lease (lid_h)
        assert client.post(
            "/api/v1/vpn/gateway/switch",
            json={"gateway_url": "http://10.0.0.2:8080", "gateway_token": "tok2", "verify": True},
            headers=oh,
        ).status_code == 200
        assert lid_d in app.state.active_broker_leases
        assert lid_h not in app.state.active_broker_leases

        # 5) Create new hybrid lease and push over quota on heartbeat -> 403 quota_exceeded + releases gateway lease!
        rh2 = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["h1"]).json()
        assert rh2["mode"] == "hybrid"
        gw_ops.clear()
        r_q = client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": rh2["lease_id"], "traffic_total": {"tx": 300_000, "rx": 400_000}},
            headers=ah["h1"],
        )
        assert r_q.status_code == 403 and r_q.json()["error_code"] == "quota_exceeded"
        assert any(p.endswith("/release") and (pl or {}).get("lease_id") == rh2["lease_id"] for _, p, pl in gw_ops)

        # 6) Plain VPN lease receiving gateway 404 "unknown proxy in lease" is NOT popped
        rv = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["h1"]).json()
        assert rv["mode"] == "vpn"
        r_upx = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": rv["lease_id"], "proxy": "http://stale-vpn:p@10.0.0.1:29999"},
            headers=ah["h1"],
        )
        assert r_upx.status_code == 404 and "unknown proxy" in r_upx.json()["error"].lower()
        assert rv["lease_id"] in app.state.active_broker_leases


def test_monotonic_traffic_no_double_count_closed_404_and_tg_alerts(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_meter"
    tg_msgs: list[str] = []

    async def fake_tg(text: str) -> bool:
        tg_msgs.append(text)
        return True

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 1, "active_slots": 1, "providers": [], "leases": []}
        return 409, {"ok": False, "error": "full"}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    app.state.tg_send_html = fake_tg

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["m1"])
        client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh)
        # 0.001 GB = 1,000,000 bytes; 80% = 800,000 bytes
        client.post("/api/v1/vpn/hybrid", json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "max_vpn_slots": 0, "quota_limit_gb": 0.001}, headers=oh)

        r_l = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": 300}, headers=ah["m1"]).json()
        lid = r_l["lease_id"]
        assert r_l["mode"] == "dataimpulse"

        # Overlapping traffic_total + traffic_delta -> monotonic high-water mark, zero double-count
        assert client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": lid, "traffic_total": {"tx": 300_000, "rx": 200_000}, "traffic_delta": {"tx": 300_000, "rx": 200_000}},
            headers=ah["m1"],
        ).status_code == 200
        assert client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": lid, "proxy": r_l["proxies"][0], "traffic_total": {"tx": 300_000, "rx": 200_000}, "traffic_delta": {"tx": 300_000, "rx": 200_000}},
            headers=ah["m1"],
        ).status_code == 200
        hv0 = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert hv0["used_bytes_total"] == 500_000 and len(tg_msgs) == 0

        # Cross 80% -> one-shot TG alert fires once
        assert client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": lid, "traffic_total": {"tx": 400_000, "rx": 450_000}},
            headers=ah["m1"],
        ).status_code == 200
        assert len(tg_msgs) == 1 and "80%" in tg_msgs[0]

        # Stay between 80% and 100% -> no duplicate 80% alert
        assert client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": lid, "traffic_total": {"tx": 450_000, "rx": 450_000}},
            headers=ah["m1"],
        ).status_code == 200
        assert len(tg_msgs) == 1

        # Cross 100% -> one-shot 100% TG alert + 403 quota_exceeded + lease closed
        r_over = client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": lid, "traffic_total": {"tx": 500_000, "rx": 550_000}},
            headers=ah["m1"],
        )
        assert r_over.status_code == 403 and r_over.json()["error_code"] == "quota_exceeded"
        assert len(tg_msgs) == 2 and "100%" in tg_msgs[1]

        # Trailing /release on recently-closed lease records final bytes BEFORE returning 404!
        r_fin = client.post(
            "/api/v1/agent/vpn/release",
            json={"lease_id": lid, "traffic_total": {"tx": 520_000, "rx": 600_000}},
            headers=ah["m1"],
        )
        assert r_fin.status_code == 404
        hv1 = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert hv1["used_bytes_tx"] == 520_000 and hv1["used_bytes_rx"] == 600_000 and hv1["used_bytes_total"] == 1_120_000

        # Reset traffic resets one-shot alert flags
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "max_vpn_slots": 0, "quota_limit_gb": 0.001, "reset_traffic": True},
            headers=oh,
        ).status_code == 200
        r_l2 = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["m1"]).json()
        assert client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": r_l2["lease_id"], "traffic_total": {"tx": 400_000, "rx": 450_000}},
            headers=ah["m1"],
        ).status_code == 200
        assert len(tg_msgs) == 3 and "80%" in tg_msgs[2]


def test_auto_promote_di_and_hybrid_hysteresis_and_cooldown(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_prom"
    gw_state = {"max_slots": 10, "active_slots": 10}

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, **gw_state, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            if gw_state["active_slots"] >= gw_state["max_slots"]:
                return 409, {"ok": False, "error": "full"}
            return 200, {"lease_id": "gw-p1", "proxies": ["http://v:p@10.0.0.1:20001"], "expires_at": time.time() + 420.0}
        if method == "POST" and path.endswith("/heartbeat"):
            return 200, {
                "ok": True,
                "expires_at": time.time() + 420.0,
                "proxies": ["http://vpn_new:p@10.0.0.1:22099"],
                "dead_proxies": ["http://vpn1:p@10.0.0.1:22001"],
                "active_proxies": 1,
                "count": 2,
            }
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["p1", "p2"])
        client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh)
        client.post("/api/v1/vpn/hybrid", json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "max_vpn_slots": 0}, headers=oh)

        # Both nodes spill to DI while gateway is full (10/10)
        d1 = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": 420}, headers=ah["p1"]).json()
        d2 = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": 420}, headers=ah["p2"]).json()
        lid1, lid2 = d1["lease_id"], d2["lease_id"]
        assert d1["mode"] == "dataimpulse" and d2["mode"] == "dataimpulse"

        # Free 4 VPN slots on gateway
        gw_state["active_slots"] = 6
        app.state.gw_cap_cache["updated_at"] = 0.0

        # Lease too young (< 300s) -> no promote_to_vpn
        hb0 = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid1}, headers=ah["p1"]).json()
        assert not hb0.get("promote_to_vpn")

        # Age >= 300s, but VPN free < 60s -> no promote_to_vpn
        now_t = time.time()
        app.state.active_broker_leases[lid1]["created_at"] = now_t - 320.0
        app.state.active_broker_leases[lid2]["created_at"] = now_t - 320.0
        app.state.vpn_free_state["since"] = now_t - 20.0
        hb1 = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid1}, headers=ah["p1"]).json()
        assert not hb1.get("promote_to_vpn")

        # Age >= 300s AND VPN free >= 60s -> p1 gets promote_to_vpn=True!
        app.state.vpn_free_state["since"] = now_t - 65.0
        hb2 = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid1}, headers=ah["p1"]).json()
        assert hb2.get("promote_to_vpn") is True

        # Within 30s cooldown -> p2 does NOT get promoted yet (prevents thundering herd)
        hb3 = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid2}, headers=ah["p2"]).json()
        assert not hb3.get("promote_to_vpn")

        # After 30s cooldown -> p2 promotes cleanly
        app.state.vpn_free_state["last_promote_ts"] = now_t - 35.0
        hb4 = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid2}, headers=ah["p2"]).json()
        assert hb4.get("promote_to_vpn") is True


def test_auto_idle_capacity_gate_and_stagger_cap_two(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_ai"
    gw_state = {"max_slots": 5, "active_slots": 5}

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, **gw_state, "providers": [], "leases": []}
        return 200, {"ok": True}

    app = create_app(
        db_path=str(data_dir / "induk.db"),
        data_dir=str(data_dir),
        repo_dir=str(tmp_path),
        password="OwnerPass123!",
        auto_idle_poll_s=0.0,
    )
    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["ai1", "ai2", "ai3"])
        client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh)
        client.post("/api/v1/auto-idle", json={"enabled": True, "idle_minutes": 5, "count": 1000, "default_workers": 2, "default_tabs": 1, "default_browsers": 2, "skip_windows": True}, headers=oh)

        with (
            client.websocket_connect("/ws/agent", headers=ah["ai1"]) as w1,
            client.websocket_connect("/ws/agent", headers=ah["ai2"]) as w2,
            client.websocket_connect("/ws/agent", headers=ah["ai3"]) as w3,
        ):
            for w in (w1, w2, w3):
                w.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "ubuntu-22.04"})
                w.send_json({"type": "ping"})
                assert w.receive_json()["type"] == "pong"

            old_t = time.time() - 400.0
            for vid in ("ai1", "ai2", "ai3"):
                app.state.auto_idle_idle_since[vid] = old_t

            # 1) Gateway full (5/5) + Hybrid OFF -> pauses cleanly (0 triggered, 0 combos burned)
            assert client.portal.call(app.state.run_auto_idle_tick) == []

            # 2) Free VPN slots -> max 2 nodes per tick (not all 3!) with 12s stagger spacing
            gw_state["active_slots"] = 1
            seen_delays: list[float] = []
            orig_sleep = asyncio.sleep

            async def _spy_sleep(sec: float, *a, **kw):
                if abs(float(sec) - 12.0) < 0.01:
                    seen_delays.append(float(sec))
                    await orig_sleep(0)
                    return
                await orig_sleep(sec, *a, **kw)

            monkeypatch.setattr(asyncio, "sleep", _spy_sleep)
            app.state.auto_idle_stagger_s = 12.0
            trig = client.portal.call(app.state.run_auto_idle_tick)
            assert len(trig) == 2 and set(trig).issubset({"ai1", "ai2", "ai3"})
            # Wait briefly for background tasks to invoke staggered sleep on the 2nd node
            for _ in range(40):
                if seen_delays:
                    break
                time.sleep(0.05)
            assert any(abs(d - 12.0) < 0.01 for d in seen_delays)


def test_lookup_proxy_refuses_empty_pool_and_rotates_on_fail_streak(tmp_path: Path, monkeypatch):
    import sys
    import types

    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_lk"

    seen_px: list[str] = []

    class _FakeDM:
        def __init__(self, _path: str = ""):
            self.devices = ["d1", "d2"]

    fake_info = types.ModuleType("info")
    fake_info.DeviceManager = _FakeDM  # type: ignore[attr-defined]
    fake_info.set_lookup_proxy = lambda u: seen_px.append(u)  # type: ignore[attr-defined]
    fake_info.get_full_upas_info = lambda *a, **kw: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "info", fake_info)

    # 1) Empty gateway pool fails closed with 503 (no silent direct-IP fallback)
    app_empty = create_app(db_path=str(data_dir / "e.db"), data_dir=str(data_dir / "e"), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app_empty) as cl_e:
        _, ah_e = _setup_owner_and_nodes(cl_e, ["lk0"])
        r_err = cl_e.post("/api/v1/agent/lookup-valid", json={"guid": 123, "session": "s1", "upas": "u:p"}, headers=ah_e["lk0"])
        assert r_err.status_code == 503

    # 2) With gateway pool, fail_streak >= 2 calls POST /rotate on existing lease (instead of dropping & re-leasing)
    seen_paths: list[str] = []

    class _MockGw(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(ln)
            seen_paths.append(self.path)
            if self.path == "/lease":
                body = json.dumps({"ok": True, "lease_id": "lk-pin-1", "proxies": ["http://u:p@127.0.0.1:25001"], "expires_at": time.time() + 420.0}).encode()
            elif self.path == "/rotate":
                body = json.dumps({"ok": True, "proxy": "http://u:p@127.0.0.1:25002", "expires_at": time.time() + 420.0}).encode()
            else:
                body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _MockGw)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        monkeypatch.setenv("INDUK_GATEWAY_URL", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-tok")
        app_ok = create_app(db_path=str(data_dir / "ok.db"), data_dir=str(data_dir / "ok"), repo_dir=str(tmp_path), password="OwnerPass123!")
        with TestClient(app_ok) as cl_ok:
            _, ah_ok = _setup_owner_and_nodes(cl_ok, ["lk1"])
            for _ in range(3):
                r_lk = cl_ok.post("/api/v1/agent/lookup-valid", json={"guid": 123, "session": "s1", "upas": "u:p"}, headers=ah_ok["lk1"])
                assert r_lk.status_code == 200
        assert seen_paths.count("/lease") == 1
        assert seen_paths.count("/rotate") == 1
        assert "http://u:p@127.0.0.1:25002" in seen_px
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=2.0)


def test_lookup_uses_vpn_gateway_even_when_hybrid_proxy_configured(tmp_path: Path, monkeypatch):
    import sys
    import types

    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_lk_hyb"
    seen_px: list[str] = []
    seen_paths: list[str] = []

    class _FakeDM:
        def __init__(self, _path: str = ""):
            self.devices = ["d1", "d2"]

    fake_info = types.ModuleType("info")
    fake_info.DeviceManager = _FakeDM  # type: ignore[attr-defined]
    fake_info.set_lookup_proxy = lambda u: seen_px.append(u)  # type: ignore[attr-defined]
    fake_info.get_full_upas_info = lambda *a, **kw: {"status": "success"}  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "info", fake_info)

    class _MockGw(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(ln)
            seen_paths.append(self.path)
            if self.path == "/lease":
                body = json.dumps({"ok": True, "lease_id": "lk-vpn-1", "proxies": ["http://u:p@127.0.0.1:25099"], "expires_at": time.time() + 420.0}).encode()
            else:
                body = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _MockGw)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        monkeypatch.setenv("INDUK_GATEWAY_URL", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "gw-tok")
        app = create_app(db_path=str(data_dir / "h.db"), data_dir=str(data_dir / "h"), repo_dir=str(tmp_path), password="OwnerPass123!")
        with TestClient(app) as cl:
            oh, ah = _setup_owner_and_nodes(cl, ["lkh1"])
            assert cl.post(
                "/api/v1/vpn/hybrid",
                json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "quota_limit_gb": 5.0},
                headers=oh,
            ).status_code == 200
            r_lk = cl.post("/api/v1/agent/lookup-valid", json={"guid": 123, "session": "s1", "upas": "u:p"}, headers=ah["lkh1"])
            assert r_lk.status_code == 200
            assert seen_paths.count("/lease") == 1
            assert "http://u:p@127.0.0.1:25099" in seen_px
            assert not any("dataimpulse" in u for u in seen_px)
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=2.0)


def test_agent_exit_reasons_promote_quota_and_stop_lease_release(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    ag = ag_mod.MuseAgent(vps_id="vps-p", induk_url="http://127.0.0.1:8000", token="tok", work_dir=str(tmp_path))
    jdir = tmp_path / ".agent_state" / "jobs" / "job_p"
    odir = tmp_path / "output" / "p"
    jdir.mkdir(parents=True)
    odir.mkdir(parents=True)
    (jdir / "combo.txt").write_text("u1:p1\nu2:p2\n", encoding="utf-8")
    st_p = jdir / "status.json"

    started_args: list[tuple[bool, int]] = []
    rel_calls: list[tuple[str, str, dict | None]] = []

    def fake_start(payload, upload_prev=True, auto_resumes=0):
        started_args.append((upload_prev, auto_resumes))
        ag.active_job = {
            **ag.active_job,
            "auto_resumes": auto_resumes,
            "lifetime_resumes": ag.active_job.get("lifetime_resumes", 0),
        }
        return "ok"

    ag._start_checker = fake_start
    ag._http_request = lambda m, p, body=None, timeout=15.0: (rel_calls.append((m, p, body)) or b'{"ok":true}')
    ag._http_request_raw = lambda *a, **kw: b"{}"

    # 1) exit_reason == "promote_to_vpn": resumes immediately WITHOUT burning lifetime_resumes (even at cap 5!)
    st_p.write_text(json.dumps({"exit_reason": "promote_to_vpn", "stats": {"status": "VPN_LEASE_LOST", "checked": 1, "total": 100}}), encoding="utf-8")
    ag.save_active_job({
        "pid": 9999999,
        "job_id": "job_p",
        "output_dir": str(odir),
        "status_json": str(st_p),
        "offsets": {},
        "payload": {"job_id": "job_p"},
        "auto_resumes": 2,
        "lifetime_resumes": 5,
        "started_at": time.time(),
    })
    assert ag._maybe_auto_resume_dead_job() is True
    assert started_args == [(False, 2)]
    assert ag.active_job["lifetime_resumes"] == 5  # NOT incremented!
    # Stale exit_reason cleared from status.json so immediate crash cannot loop
    assert "exit_reason" not in json.loads(st_p.read_text(encoding="utf-8"))

    # 2) exit_reason == "quota_exceeded": suppresses auto-resume and reports IDLE + QUOTA_EXCEEDED
    started_args.clear()
    st_p.write_text(json.dumps({"stats": {"status": "ABORTED", "exit_reason": "quota_exceeded", "checked": 10, "total": 100}}), encoding="utf-8")
    ag.save_active_job({
        "pid": 9999999,
        "job_id": "job_p",
        "output_dir": str(odir),
        "status_json": str(st_p),
        "offsets": {},
        "payload": {"job_id": "job_p"},
        "auto_resumes": 0,
        "lifetime_resumes": 0,
        "started_at": time.time(),
    })
    assert ag._can_auto_resume(ag.active_job)[0] is False
    assert ag._maybe_auto_resume_dead_job() is False
    assert started_args == []
    tel = ag.build_telemetry()
    assert tel["agent_state"] == "IDLE"
    assert tel["progress"]["status"] == "QUOTA_EXCEEDED"
    assert any("quota" in ln.lower() for ln in tel["log_tail"])

    # 3) STOP command calls /api/v1/agent/vpn/release {"all": True}
    rel_calls.clear()
    ok_stop, _ = ag.execute_command({"type": "STOP", "payload": {}})
    assert ok_stop is True
    assert ("POST", "/api/v1/agent/vpn/release", {"all": True}) in rel_calls

    # 3a) Real _start_checker clears stale exit_reason in status.json on START/RESTART before spawning process
    import sys as _sys

    ag_st = ag_mod.MuseAgent(vps_id="vps-rst", induk_url="http://127.0.0.1:8000", token="tok", work_dir=str(tmp_path / "rst_ws"))
    rst_jdir = tmp_path / "rst_ws" / ".agent_state" / "jobs" / "job_rst"
    rst_jdir.mkdir(parents=True)
    (rst_jdir / "combo.txt").write_text("u1:p1\n", encoding="utf-8")
    rst_st = rst_jdir / "status.json"
    rst_st.write_text(json.dumps({"exit_reason": "quota_exceeded", "stats": {"status": "QUOTA_EXCEEDED", "exit_reason": "quota_exceeded"}}), encoding="utf-8")
    ag_st._build_checker_cmd = lambda cp, od, sj, rt, pl: [_sys.executable, "-c", "pass"]
    ag_st._http_request = lambda *a, **kw: b"u1:p1\n"
    ag_st._http_request_raw = lambda *a, **kw: b"{}"
    ag_st._start_checker({"job_id": "job_rst"}, upload_prev=False)
    try:
        cleared = json.loads(rst_st.read_text(encoding="utf-8"))
        assert "exit_reason" not in cleared and "exit_reason" not in (cleared.get("stats") or {})
    finally:
        ag_st._stop_checker_proc()

    # 3b) Post-SIGKILL cleanup in _stop_checker_proc also calls /api/v1/agent/vpn/release {"all": True}
    rel_calls.clear()
    ag.active_job = {"pid": 424242, "job_id": "job_kill", "cmd_marker": ""}
    t_fake = [100.0]
    with monkeypatch.context() as mp:
        mp.setattr(ag_mod, "_is_checker_pid_alive", lambda pid, marker="": True)
        mp.setattr(ag_mod.time, "monotonic", lambda: (t_fake.__setitem__(0, t_fake[0] + 10.0) or t_fake[0]))
        mp.setattr(ag_mod.time, "sleep", lambda _s: None)
        mp.setattr(ag_mod.subprocess, "run", lambda *a, **kw: None)
        mp.setattr(ag_mod.os, "kill", lambda *a, **kw: None)
        ag._stop_checker_proc()
    assert ("POST", "/api/v1/agent/vpn/release", {"all": True}) in rel_calls

    # 4) Induk endpoint /api/v1/agent/vpn/release {"all": True} and WS STOP cmd_ack release broker leases on gateway
    data_dir = tmp_path / "d_stop_rel"
    released_lids: list[str] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "POST" and path.endswith("/lease"):
            return 200, {"lease_id": "gw-stop-1", "proxies": ["http://u:p@10.0.0.1:20001"], "expires_at": time.time() + 420.0}
        if method == "POST" and path.endswith("/release"):
            released_lids.append(str((payload or {}).get("lease_id") or ""))
            return 200, {"ok": True, "released": 1}
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["s1", "s2"])
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["s1"]).status_code == 200
        assert "gw-stop-1" in app.state.active_broker_leases
        r_rel_all = client.post("/api/v1/agent/vpn/release", json={"all": True}, headers=ah["s1"])
        assert r_rel_all.status_code == 200 and r_rel_all.json()["released"] == 1
        assert "gw-stop-1" not in app.state.active_broker_leases and "gw-stop-1" in released_lids

        # WS STOP cmd_ack also releases active broker leases for that vps_id
        released_lids.clear()
        assert client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["s2"]).status_code == 200
        with client.websocket_connect("/ws/agent", headers=ah["s2"]) as ws_s2:
            assert client.post("/api/v1/commands/bulk", json={"vps_ids": ["s2"], "type": "STOP"}, headers=oh).status_code == 200
            msg = ws_s2.receive_json()
            assert msg["command"]["type"] == "STOP"
            ws_s2.send_json({"type": "cmd_ack", "cmd_id": msg["command"]["cmd_id"], "ok": True, "message": "stopped"})
            ws_s2.send_json({"type": "ping"})
            assert ws_s2.receive_json()["type"] == "pong"
        assert "gw-stop-1" in released_lids
        assert "gw-stop-1" not in app.state.active_broker_leases


def test_per_node_vpn_pct_split_and_no_promote_loop(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_pn_split"
    gw_reqs: list[int] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 88, "active_slots": 10, "leases": []}
        if method == "POST" and path.endswith("/lease"):
            cnt = int((payload or {}).get("count") or 1)
            gw_reqs.append(cnt)
            return 200, {
                "lease_id": f"gw-pn-{len(gw_reqs)}",
                "proxies": [f"http://u:p@10.0.0.1:{20000 + i}" for i in range(cnt)],
                "expires_at": time.time() + 420.0,
            }
        if method == "POST" and path.endswith("/heartbeat"):
            return 200, {
                "ok": True,
                "expires_at": time.time() + 420.0,
                "proxies": ["http://vpn_new:p@10.0.0.1:22099"],
                "dead_proxies": ["http://vpn1:p@10.0.0.1:22001"],
                "active_proxies": 1,
                "count": 2,
            }
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["pn1", "pn2"])
        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": "http://u1:p1@gw.dataimpulse.com:823",
                "max_vpn_slots": 0,
                "per_node_vpn_pct": 50,
                "quota_limit_gb": 10.0,
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200 and r_cfg.json()["per_node_vpn_pct"] == 50

        # count=3 with per_node_vpn_pct=50 -> 2 VPN + 1 DataImpulse
        r1 = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["pn1"])
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["mode"] == "hybrid" and d1["slot_modes"] == ["vpn", "vpn", "dataimpulse"]
        assert gw_reqs == [2]

        # Balanced 2 VPN + 1 DI node must NOT be promoted even when plenty of free VPN slots exist
        rec1 = app.state.active_broker_leases[d1["lease_id"]]
        rec1["created_at"] = time.time() - 600.0
        app.state.vpn_free_state["since"] = time.time() - 120.0
        app.state.vpn_free_state["free_slots"] = 40
        r_hb = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": d1["lease_id"]}, headers=ah["pn1"])
        assert r_hb.status_code == 200 and not r_hb.json().get("promote_to_vpn")

        # When quota is exceeded, falls back to full 3 VPN slots cleanly
        app.state.hybrid_cfg["used_bytes_rx"] = 10_500_000_000
        r2 = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["pn2"])
        assert r2.status_code == 200
        assert r2.json()["mode"] == "vpn" and gw_reqs == [2, 3]


def test_proxyrack_sticky_sea_mint_pure_and_rotate(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_pr"
    gw_calls = [0]

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_calls[0] += 1
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 20, "active_slots": 0, "providers": [], "leases": []}
        return 200, {"ok": True, "lease_id": "gw-unused", "proxies": [], "expires_at": time.time() + 300.0}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["pr1"])
        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": (
                    "http://u_pr:k_pr@unmetered.residential.proxyrack.net:10000\n"
                    "http://u_jp-country-JP-session-old123:k_pr@unmetered.residential.proxyrack.net:10000"
                ),
                "max_vpn_slots": -1,
                "quota_limit_gb": 0.0,
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200 and r_cfg.json()["max_vpn_slots"] == -1

        r1 = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah["pr1"])
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["mode"] == "dataimpulse" and len(d1["proxies"]) == 4
        assert gw_calls[0] == 0  # max_vpn_slots=-1 routes 100% through ProxyRack without touching VPN gateway
        assert "-country-" in d1["proxies"][0] and "-session-" in d1["proxies"][0]
        assert "-country-JP-session-" in d1["proxies"][1] and "old123" not in d1["proxies"][1]
        assert len(set(d1["proxies"])) == 4

        # Rotating a ProxyRack slot mints a fresh sticky session without hitting VPN gateway
        old_p0 = d1["proxies"][0]
        rr = client.post("/api/v1/agent/vpn/rotate", json={"lease_id": d1["lease_id"], "proxy": old_p0}, headers=ah["pr1"])
        assert rr.status_code == 200
        rd = rr.json()
        assert rd["ok"] and rd["proxy"] != old_p0 and "-country-" in rd["proxy"] and "-session-" in rd["proxy"]
        assert gw_calls[0] == 0


def test_proxy_only_vps_pins_nodes_and_leaves_others_vpn(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_pins"
    gw_reqs: list[int] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 40, "active_slots": 0, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            cnt = int((payload or {}).get("count") or 1)
            gw_reqs.append(cnt)
            return 200, {
                "lease_id": f"gw-pin-{len(gw_reqs)}",
                "proxies": [f"http://vpn{i}:p@10.0.0.1:{23000 + i}" for i in range(cnt)],
                "expires_at": time.time() + 420.0,
            }
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["pr1", "vpn1"])
        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": "http://u_pr:k_pr@unmetered.residential.proxyrack.net:10000",
                "max_vpn_slots": 0,
                "per_node_vpn_pct": 100,
                "proxy_only_vps": ["pr1"],
                "quota_limit_gb": 0.0,
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200 and r_cfg.json()["proxy_only_vps"] == ["pr1"]

        r_pr = client.post("/api/v1/agent/vpn/lease", json={"count": 6, "ttl_s": 300}, headers=ah["pr1"])
        assert r_pr.status_code == 200
        d_pr = r_pr.json()
        assert d_pr["mode"] == "dataimpulse" and len(d_pr["proxies"]) == 6
        assert gw_reqs == []

        # Pinned proxy-only node must never be promoted to VPN on heartbeat
        app.state.active_broker_leases[d_pr["lease_id"]]["created_at"] = time.time() - 600.0
        app.state.vpn_free_state["since"] = time.time() - 120.0
        app.state.vpn_free_state["free_slots"] = 30
        hb = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": d_pr["lease_id"]}, headers=ah["pr1"])
        assert hb.status_code == 200 and not hb.json().get("promote_to_vpn")

        # Unpinned node stays 100% on VPN gateway
        r_vpn = client.post("/api/v1/agent/vpn/lease", json={"count": 5, "ttl_s": 300}, headers=ah["vpn1"])
        assert r_vpn.status_code == 200
        d_vpn = r_vpn.json()
        assert d_vpn["mode"] == "vpn" and d_vpn["slot_modes"] == ["vpn"] * 5 and gw_reqs == [5]


def test_trueproxies_strips_rotate_and_mints_sticky_sea_session(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_tprx"
    gw_calls = [0]

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        gw_calls[0] += 1
        return 200, {"ok": True, "max_slots": 20, "active_slots": 0, "providers": [], "leases": []}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["tp1"])
        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": (
                    "gw.tprx.io:8080:u123-rotate:pw123\n"
                    "gw.tprx.io:8080:u123-country-sg-rotate:pw123"
                ),
                "max_vpn_slots": -1,
                "quota_limit_gb": 0.0,
                "region_mode": "sea",
                "protocol": "http",
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200

        r1 = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah["tp1"])
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["mode"] == "dataimpulse" and len(d1["proxies"]) == 4
        assert gw_calls[0] == 0
        for px in d1["proxies"]:
            assert "-rotate" not in px
            assert "-session-" in px and "-country-" in px
        assert "-country-sg-session-" in d1["proxies"][1]
        assert len(set(d1["proxies"])) == 4

        old_p0 = d1["proxies"][0]
        rr = client.post("/api/v1/agent/vpn/rotate", json={"lease_id": d1["lease_id"], "proxy": old_p0}, headers=ah["tp1"])
        assert rr.status_code == 200
        rd = rr.json()
        assert rd["ok"] and rd["proxy"] != old_p0 and "-rotate" not in rd["proxy"] and "-session-" in rd["proxy"]
        assert gw_calls[0] == 0


def test_pure_proxy_empty_gateway_pool_status_lease_heartbeat_rotate(tmp_path: Path, monkeypatch):
    import urllib.request as _ur

    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_pure_empty"
    net_calls: list[str] = []

    def _forbid_urlopen(req, *a, **kw):
        net_calls.append(getattr(req, "full_url", str(req)))
        raise AssertionError(f"Gateway HTTP call should not happen in pure-proxy mode: {net_calls[-1]}")

    monkeypatch.setattr(_ur, "urlopen", _forbid_urlopen)
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["pp1"])
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "proxies_text": "gw.tprx.io:8080:u_pure-rotate:pw_pure", "max_vpn_slots": 0},
            headers=oh,
        ).status_code == 200

        rg = client.get("/api/v1/vpn/gateway", headers=oh)
        assert rg.status_code == 200
        gd = rg.json()
        assert gd["ok"] is True
        assert gd["mode"] == "proxy_only"
        assert gd["slots_used"] == 0 and gd["max_slots"] == 0 and gd["active_slots"] == 0
        assert gd["providers"] == [] and gd["leases"] == [] and gd["logs"] == []
        assert gd["hybrid"]["enabled"] is True
        assert not net_calls

        # Lease, heartbeat, rotate work with max_vpn_slots=0 when pool is empty -> zero gateway calls
        rl = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["pp1"])
        assert rl.status_code == 200
        dl = rl.json()
        assert dl["mode"] == "dataimpulse" and dl["slot_modes"] == ["dataimpulse"] * 3
        assert len(dl["proxies"]) == 3
        assert not net_calls

        rhb = client.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": dl["lease_id"]}, headers=ah["pp1"])
        assert rhb.status_code == 200 and rhb.json()["ok"] is True and rhb.json()["mode"] == "dataimpulse"

        rrot = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": dl["lease_id"], "proxy": dl["proxies"][0]},
            headers=ah["pp1"],
        )
        assert rrot.status_code == 200 and rrot.json()["proxy"] != dl["proxies"][0]
        assert not net_calls


def test_lookup_uses_trueproxies_when_pool_empty_and_bypasses_when_no_proxy(tmp_path: Path, monkeypatch):
    import sys
    import types

    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_lk_tprx"
    seen_px: list[str] = []
    lookup_ok = [True]

    class _FakeDM:
        def __init__(self, _path: str = ""):
            self.devices = ["d1"]

    fake_info = types.ModuleType("info")
    fake_info.DeviceManager = _FakeDM  # type: ignore[attr-defined]
    fake_info.set_lookup_proxy = lambda u: seen_px.append(u)  # type: ignore[attr-defined]
    fake_info.get_full_upas_info = lambda *a, **kw: ({"status": "success"} if lookup_ok[0] else None)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "info", fake_info)

    # 1) Empty pool + TrueProxies (plus DataImpulse which must be excluded) -> uses TrueProxies and rotates on fail_streak >= 1
    app = create_app(db_path=str(data_dir / "t1.db"), data_dir=str(data_dir / "t1"), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app) as cl:
        oh, ah = _setup_owner_and_nodes(cl, ["lk_t"])
        assert cl.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": "gw.dataimpulse.com:823:u_di:p_di\ngw.tprx.io:8080:u_lk-rotate:p_lk",
                "max_vpn_slots": 0,
            },
            headers=oh,
        ).status_code == 200

        r1 = cl.post("/api/v1/agent/lookup-valid", json={"guid": 101, "session": "s1", "upas": "u:p"}, headers=ah["lk_t"])
        assert r1.status_code == 200 and r1.json()["info_res"] == {"status": "success"}
        active_px = [u for u in seen_px if u]
        assert len(active_px) == 1
        assert active_px[0].startswith("socks5://") and "gw.tprx.io:1080" in active_px[0]
        assert "-session-" in active_px[0] and "-country-" not in active_px[0]
        assert not any("dataimpulse" in u for u in active_px)

        # Lookup failure (None) triggers fail_streak >= 1 -> next call rotates to a fresh -session-<sid>
        lookup_ok[0] = False
        r2 = cl.post("/api/v1/agent/lookup-valid", json={"guid": 101, "session": "s1", "upas": "u:p"}, headers=ah["lk_t"])
        assert r2.status_code == 200 and r2.json()["info_res"] is None
        lookup_ok[0] = True
        r3 = cl.post("/api/v1/agent/lookup-valid", json={"guid": 101, "session": "s1", "upas": "u:p"}, headers=ah["lk_t"])
        assert r3.status_code == 200 and r3.json()["info_res"] == {"status": "success"}
        active_px2 = [u for u in seen_px if u]
        assert len(active_px2) == 3
        assert active_px2[0] == active_px2[1]
        assert active_px2[2] != active_px2[0] and active_px2[2].startswith("socks5://") and "gw.tprx.io:1080" in active_px2[2]

    # 2) Empty pool + only DataImpulse (no lookup-capable proxy) + INDUK_LOOKUP_ALLOW_DIRECT=1 -> fast direct bypass
    seen_px.clear()
    monkeypatch.setenv("INDUK_LOOKUP_ALLOW_DIRECT", "1")
    app_dir = create_app(db_path=str(data_dir / "t2.db"), data_dir=str(data_dir / "t2"), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app_dir) as cl2:
        oh2, ah2 = _setup_owner_and_nodes(cl2, ["lk_d"])
        assert cl2.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u_di:p_di", "max_vpn_slots": 0},
            headers=oh2,
        ).status_code == 200
        r_dir = cl2.post("/api/v1/agent/lookup-valid", json={"guid": 102, "session": "s2", "upas": "u:p"}, headers=ah2["lk_d"])
        assert r_dir.status_code == 200 and r_dir.json()["info_res"] == {"status": "success"}
        assert seen_px == [""]


def test_rolling_mbps_and_plan_limit_meter_and_persistence(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_mbps"
    tg_msgs: list[str] = []

    async def fake_tg(text: str) -> bool:
        tg_msgs.append(text)
        return True

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.tg_send_html = fake_tg

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["bw1"])
        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": "gw.tprx.io:8080:u_bw-rotate:p_bw",
                "max_vpn_slots": -1,
                "plan_limit_mbps": 10.0,
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200
        assert r_cfg.json()["plan_limit_mbps"] == 10.0
        assert r_cfg.json()["tx_mbps"] == 0.0 and r_cfg.json()["rx_mbps"] == 0.0 and r_cfg.json()["total_mbps"] == 0.0

        lid = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["bw1"]).json()["lease_id"]
        # Over 30s rolling window: 15,000,000 B TX = 4.0 Mbps; 18,750,000 B RX = 5.0 Mbps -> 9.0 Mbps (90% of 10 Mbps)
        assert client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": lid, "traffic_total": {"tx": 15_000_000, "rx": 18_750_000}},
            headers=ah["bw1"],
        ).status_code == 200

        hv = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert abs(hv["tx_mbps"] - 4.0) < 0.01
        assert abs(hv["rx_mbps"] - 5.0) < 0.01
        assert abs(hv["total_mbps"] - 9.0) < 0.01
        assert hv["plan_limit_mbps"] == 10.0
        assert abs(hv["bw_pct"] - 90.0) < 0.2
        assert len(tg_msgs) == 1 and "BANDWIDTH" in tg_msgs[0].upper()

        # Cooldown prevents duplicate bandwidth warning within 5 min
        assert client.post(
            "/api/v1/agent/vpn/heartbeat",
            json={"lease_id": lid, "traffic_total": {"tx": 16_000_000, "rx": 19_000_000}},
            headers=ah["bw1"],
        ).status_code == 200
        assert len(tg_msgs) == 1

    # Persisted plan_limit_mbps reloads cleanly across restart
    app2 = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app2) as client2:
        oh2, _ = _setup_owner_and_nodes(client2, [])
        hv2 = client2.get("/api/v1/vpn/hybrid", headers=oh2).json()
        assert hv2["plan_limit_mbps"] == 10.0


def test_trueproxies_country_penalty_shifts_selection_and_falls_back(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_cc_pen"

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["cc1"])
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": "gw.tprx.io:8080:u_cc-rotate:p_cc",
                "max_vpn_slots": -1,
                "region_mode": "sea",
                "protocol": "http",
            },
            headers=oh,
        ).status_code == 200

        rl = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["cc1"]).json()
        lid = rl["lease_id"]
        sg_px = next(p for p in rl["proxies"] if "-country-sg-" in p)

        # Rotate SG with 405/waf_blocked -> SG penalized, subsequent mints avoid SG and stay in ID/MY
        for _ in range(2):
            r_rot = client.post(
                "/api/v1/agent/vpn/rotate",
                json={"lease_id": lid, "proxy": sg_px, "reason": "waf_blocked", "error": "405"},
                headers=ah["cc1"],
            )
            assert r_rot.status_code == 200
            assert "-country-sg-" not in r_rot.json()["proxy"]

        rl2 = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah["cc1"]).json()
        assert all("-country-sg-" not in p for p in rl2["proxies"])
        assert all(("-country-id-" in p or "-country-my-" in p) for p in rl2["proxies"])

        # Push SG, ID, and MY all over high-rotation threshold -> falls back to (th, vn, ph)
        id_px = next(p for p in rl2["proxies"] if "-country-id-" in p)
        my_px = next(p for p in rl2["proxies"] if "-country-my-" in p)
        for bad_px in ([sg_px] * 3 + [id_px] * 3 + [my_px] * 3):
            client.post(
                "/api/v1/agent/vpn/rotate",
                json={"lease_id": rl2["lease_id"], "proxy": bad_px, "status_code": 405},
                headers=ah["cc1"],
            )

        rl3 = client.post("/api/v1/agent/vpn/lease", json={"count": 3, "ttl_s": 300}, headers=ah["cc1"]).json()
        ccs_fb = {p.split("-country-")[1].split("-session-")[0] for p in rl3["proxies"]}
        assert ccs_fb == {"th", "vn", "ph"}

        hv = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        cs = hv["country_stats"]
        assert cs["sg"]["errors_405"] >= 2 and cs["sg"]["rotations"] >= 2
        assert cs["th"]["mints"] >= 1 and cs["vn"]["mints"] >= 1 and cs["ph"]["mints"] >= 1


def test_trueproxies_default_all_region_socks5_and_validation(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_tprx_all"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["tp_all"])
        # Invalid region_mode / protocol rejected with 400
        assert client.post("/api/v1/vpn/hybrid", json={"enabled": True, "region_mode": "eu"}, headers=oh).status_code == 400
        assert client.post("/api/v1/vpn/hybrid", json={"enabled": True, "protocol": "ftp"}, headers=oh).status_code == 400

        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": (
                    "gw.tprx.io:8080:ol8hcwgzk1l7-rotate:pw1\n"
                    "socks5:gw.tprx.io:10808:ol8hcwgzk1l7-rotate:pw2\n"
                    "socks5h://ol8hcwgzk1l7-country-jp-rotate:pw3@gw.tprx.io:1080\n"
                    "http://ol8hcwgzk1l7-city-tokyo-rotate:pw4@gw.tprx.io:8080"
                ),
                "max_vpn_slots": -1,
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200
        hd = r_cfg.json()
        assert hd["region_mode"] == "all" and hd["protocol"] == "socks5" and hd["proxy_count"] == 4

        rl = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah["tp_all"])
        assert rl.status_code == 200
        pxs = rl.json()["proxies"]
        assert len(pxs) == 4
        # 8080 -> socks5 :1080 global (no -country-), 10808 kept untouched, explicit -country-jp & -city-tokyo preserved
        assert pxs[0].startswith("socks5://ol8hcwgzk1l7-session-") and "@gw.tprx.io:1080" in pxs[0] and "-country-" not in pxs[0]
        assert pxs[1].startswith("socks5://ol8hcwgzk1l7-session-") and "@gw.tprx.io:10808" in pxs[1] and "-country-" not in pxs[1]
        assert pxs[2].startswith("socks5://") and "-country-jp-session-" in pxs[2] and "@gw.tprx.io:1080" in pxs[2]
        assert pxs[3].startswith("socks5://") and "-city-tokyo-session-" in pxs[3] and "@gw.tprx.io:1080" in pxs[3]

        # Rotate global slot with 405 records under "global"
        r_rot = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": rl.json()["lease_id"], "proxy": pxs[0], "reason": "waf_blocked", "status_code": 405},
            headers=ah["tp_all"],
        )
        assert r_rot.status_code == 200 and r_rot.json()["proxy"] != pxs[0]
        hv = client.get("/api/v1/vpn/hybrid", headers=oh).json()
        assert hv["country_stats"]["global"]["mints"] >= 3
        assert hv["country_stats"]["global"]["errors_405"] >= 1

        # Switching to protocol="http" converts socks5:1080 -> http:8080 while keeping 10808 untouched
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "region_mode": "all", "protocol": "http"},
            headers=oh,
        ).status_code == 200
        rl_h = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah["tp_all"]).json()
        by_pw = {p.split(":pw")[1].split("@")[0]: p for p in rl_h["proxies"]}
        assert by_pw["1"].startswith("http://") and "@gw.tprx.io:8080" in by_pw["1"]
        assert by_pw["2"].startswith("http://") and "@gw.tprx.io:10808" in by_pw["2"]
        assert by_pw["3"].startswith("http://") and "@gw.tprx.io:8080" in by_pw["3"]
        assert by_pw["4"].startswith("http://") and "@gw.tprx.io:8080" in by_pw["4"]

        # Switching to protocol="https" converts 8080/1080 -> https:8443 while keeping 10808 untouched
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "region_mode": "all", "protocol": "https"},
            headers=oh,
        ).status_code == 200
        rl_hs = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah["tp_all"]).json()
        by_pw_hs = {p.split(":pw")[1].split("@")[0]: p for p in rl_hs["proxies"]}
        assert by_pw_hs["1"].startswith("https://") and "@gw.tprx.io:8443" in by_pw_hs["1"]
        assert by_pw_hs["2"].startswith("https://") and "@gw.tprx.io:10808" in by_pw_hs["2"]
        assert by_pw_hs["3"].startswith("https://") and "@gw.tprx.io:8443" in by_pw_hs["3"]
        assert by_pw_hs["4"].startswith("https://") and "@gw.tprx.io:8443" in by_pw_hs["4"]


def test_global_proxy_formats_templates_auto_protocol_lookup_and_rotation(tmp_path: Path, monkeypatch):
    import sys
    import types

    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_global_px"
    seen_lookup: list[str] = []

    class _FakeDM:
        def __init__(self, _path: str = ""):
            self.devices = ["d1"]

    fake_info = types.ModuleType("info")
    fake_info.DeviceManager = _FakeDM  # type: ignore[attr-defined]
    fake_info.set_lookup_proxy = lambda u: seen_lookup.append(u or "")  # type: ignore[attr-defined]
    fake_info.get_full_upas_info = lambda *a, **kw: {"status": "success"}  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "info", fake_info)

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["gp1"])
        # Accepts user:pass@host:port, user:pass:host:port, host:port:user:pass, template {rand}, IP whitelist, and explicit socks5:// with protocol=auto
        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "protocol": "auto",
                "region_mode": "all",
                "max_vpn_slots": -1,
                "proxies_text": "\n".join([
                    "userA:passA@gate.decodo.com:7000 # comment",
                    "socks5://brd-cust-session-{rand}:sec123@brd.superproxy.io:22225",
                    "10.20.30.40:3128",
                    "u_ipr:p_ipr:geo.iproyal.com:12321",
                    "socks5:5.6.7.8:1080:u_st:p_st",
                ]),
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200 and r_cfg.json()["proxy_count"] == 5 and r_cfg.json()["protocol"] == "auto"

        rl = client.post("/api/v1/agent/vpn/lease", json={"count": 5, "ttl_s": 300}, headers=ah["gp1"])
        assert rl.status_code == 200
        pxs = rl.json()["proxies"]
        assert len(pxs) == 5
        assert any(p == "http://userA:passA@gate.decodo.com:7000" for p in pxs)
        brd = [p for p in pxs if "brd.superproxy.io:22225" in p]
        assert len(brd) == 1 and brd[0].startswith("socks5://brd-cust-session-") and "{rand}" not in brd[0]
        assert any(p == "http://10.20.30.40:3128" for p in pxs)
        assert any(p == "http://u_ipr:p_ipr@geo.iproyal.com:12321" for p in pxs)
        assert any(p == "socks5://u_st:p_st@5.6.7.8:1080" for p in pxs)

        # Rotate avoids handing back the exact failing static proxy
        r_rot = client.post(
            "/api/v1/agent/vpn/rotate",
            json={"lease_id": rl.json()["lease_id"], "proxy": pxs[0], "reason": "waf_blocked"},
            headers=ah["gp1"],
        )
        assert r_rot.status_code == 200 and r_rot.json()["proxy"] != pxs[0]

        # Any non-DataImpulse global proxy powers lookup-valid
        r_lk = client.post("/api/v1/agent/lookup-valid", json={"guid": 77, "session": "s1", "upas": "u:p"}, headers=ah["gp1"])
        assert r_lk.status_code == 200 and r_lk.json()["info_res"] == {"status": "success"}
        active_lk = [u for u in seen_lookup if u]
        assert len(active_lk) == 1

        # Schemeless lines respect explicit protocol="socks5"
        r_s5 = client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "protocol": "socks5", "proxies_text": "1.2.3.4:1080:usr1:pwd1"},
            headers=oh,
        )
        assert r_s5.status_code == 200
        px_s5 = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["gp1"]).json()["proxies"][0]
        assert px_s5 == "socks5://usr1:pwd1@1.2.3.4:1080"


def test_bug1_vip_byop_own_proxy_restored_across_restart(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_bug1"
    db_p = str(data_dir / "induk.db")

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        return 200, {"ok": True, "max_slots": 10, "active_slots": 0, "providers": [], "leases": []}

    app1 = create_app(db_path=db_p, data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app1.state.gw_http_call = fake_gw
    with TestClient(app1) as c1:
        oh = {"X-UI-Token": c1.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]}
        assert c1.post("/api/v1/users", json={"username": "vip_r", "password": "VipPass123!", "tier": "vip20"}, headers=oh).status_code == 201
        vh = {"X-UI-Token": c1.post("/api/v1/auth/login", json={"username": "vip_r", "password": "VipPass123!"}).json()["token"]}
        tok_v = c1.post("/api/v1/vps", json={"vps_id": "vr1", "owner_user": "vip_r"}, headers=oh).json()["agent_token"]
        ah_v = {"Authorization": f"Bearer {tok_v}"}
        assert c1.post("/api/v1/vip/proxy", json={"proxies_text": "http://vipu:vipp@gw.vip.local:8080", "protocol": "http"}, headers=vh).status_code == 200
        assert c1.post("/api/v1/vpn/hybrid", json={"enabled": True, "proxies_text": "http://ownu:ownp@gw.owner.local:8080", "quota_limit_gb": 0.0001}, headers=oh).status_code == 200
        app1.state.hybrid_cfg["used_bytes_tx"] = 500_000

        rl = c1.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah_v)
        assert rl.status_code == 200
        lid = rl.json()["lease_id"]
        assert lid.startswith("di_vip_") and rl.json()["own_proxy"] is True

    # Also test legacy broker_leases.json missing explicit own_proxy flag on di_vip_*
    bl_path = data_dir / "broker_leases.json"
    bl_raw = json.loads(bl_path.read_text(encoding="utf-8"))
    bl_raw[lid].pop("own_proxy", None)
    bl_path.write_text(json.dumps(bl_raw), encoding="utf-8")

    app2 = create_app(db_path=db_p, data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app2.state.gw_http_call = fake_gw
    with TestClient(app2) as c2:
        tok_v2 = c2.post("/api/v1/auth/login", json={"username": "vip_r", "password": "VipPass123!"}).json()["token"]
        nodes_v = c2.get("/api/v1/vps", headers={"X-UI-Token": tok_v2}).json()["nodes"]
        assert nodes_v[0]["vps_id"] == "vr1"
        assert app2.state.active_broker_leases[lid]["own_proxy"] is True

        ah_v = {"Authorization": f"Bearer {tok_v}"}
        rr = c2.post("/api/v1/agent/vpn/rotate", json={"lease_id": lid, "proxy": "http://vipu:vipp@gw.vip.local:8080"}, headers=ah_v)
        assert rr.status_code == 200 and rr.json()["own_proxy"] is True
        assert "gw.vip.local:8080" in rr.json()["proxy"] and "gw.owner.local" not in rr.json()["proxy"]

        rhb = c2.post("/api/v1/agent/vpn/heartbeat", json={"lease_id": lid, "traffic_total": {"tx": 1000, "rx": 1000}}, headers=ah_v)
        assert rhb.status_code == 200 and rhb.json()["own_proxy"] is True
        assert "promote_to_vpn" not in rhb.json()


def test_bug2_bug3_numeric_pass_parse_and_di_mint_ipv6_default_port_semicolon(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_bug23"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["p1"])
        r_cfg = client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "protocol": "auto",
                "max_vpn_slots": -1,
                "proxies_text": "\n".join([
                    "u_num:1234:gate.host.com:8080",
                    "u_big:999999:gate2.host.com:8080",
                    "1.2.3.4:8080:u_h:5678",
                    "socks5://u_di__cr.id:pw_di@[2001:db8::1]",
                ]),
            },
            headers=oh,
        )
        assert r_cfg.status_code == 200 and r_cfg.json()["proxy_count"] == 4
        pxs = client.post("/api/v1/agent/vpn/lease", json={"count": 4, "ttl_s": 300}, headers=ah["p1"]).json()["proxies"]
        assert "http://u_num:1234@gate.host.com:8080" in pxs
        assert "http://u_big:999999@gate2.host.com:8080" in pxs
        assert "http://u_h:5678@1.2.3.4:8080" in pxs
        di_px = [p for p in pxs if "2001:db8::1" in p]
        assert len(di_px) == 1
        assert di_px[0].startswith("socks5://u_di__cr.id;sessid.")
        assert ";sessid." in di_px[0] and "%3B" not in di_px[0] and ":None" not in di_px[0]
        assert "@[2001:db8::1]:1080" in di_px[0]


def test_bug4_quota_exceeded_transient_vpn_errors_when_vpn_allowed(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_bug4"
    gw_mode = {"status": 503}

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 3, "active_slots": 0, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            if gw_mode["status"] == 503:
                return 503, {"ok": False, "error": "busy"}
            return 409, {"ok": False, "error": "no free slots"}
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["v_ok", "v_pin"])
        assert client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh).status_code == 200
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={"enabled": True, "proxies_text": "gw.dataimpulse.com:823:u1:p1", "max_vpn_slots": 0, "quota_limit_gb": 0.0001, "proxy_only_vps": ["v_pin"]},
            headers=oh,
        ).status_code == 200
        app.state.hybrid_cfg["used_bytes_tx"] = 500_000

        # Node that CAN use VPN gets transient 503 / 409 instead of 403 quota_exceeded
        r503 = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["v_ok"])
        assert r503.status_code == 503
        gw_mode["status"] = 409
        r409 = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["v_ok"])
        assert r409.status_code == 409

        # Pinned proxy-only node and max_vpn_slots=-1 still get 403 quota_exceeded
        r_pin = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["v_pin"])
        assert r_pin.status_code == 403 and r_pin.json()["error_code"] == "quota_exceeded"
        assert client.post("/api/v1/vpn/hybrid", json={"max_vpn_slots": -1}, headers=oh).status_code == 200
        r_pure = client.post("/api/v1/agent/vpn/lease", json={"count": 1, "ttl_s": 300}, headers=ah["v_ok"])
        assert r_pure.status_code == 403 and r_pure.json()["error_code"] == "quota_exceeded"


def test_bug5_release_orphans_and_scoped_all(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_bug5"
    gw_leases: dict[str, int] = {"vpn_live": 2, "hyb_live": 1}
    released_calls: list[str] = []

    class _MockGw(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            body = {
                "ok": True,
                "max_slots": 10,
                "active_slots": sum(gw_leases.values()),
                "leases": [{"lease_id": k, "count": v} for k, v in gw_leases.items()],
            }
            self.wfile.write(json.dumps(body).encode())

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            pl = json.loads(self.rfile.read(ln) or b"{}")
            lid = str(pl.get("lease_id") or "")
            released_calls.append(lid)
            if lid not in gw_leases:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"ok":false,"error":"unknown lease"}')
                return
            cnt = gw_leases.pop(lid)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "released": cnt}).encode())

    srv = HTTPServer(("127.0.0.1", 0), _MockGw)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
        with TestClient(app) as client:
            oh, _ = _setup_owner_and_nodes(client, ["n1"])
            gw_u = f"http://127.0.0.1:{srv.server_port}"
            assert client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": gw_u, "gateway_token": "tok1", "verify": True}, headers=oh).status_code == 200
            now_t = time.time()
            app.state.active_broker_leases.update({
                "vpn_live": {"owner": "lilvoda", "vps_id": "n1", "count": 2, "vpn_count": 2, "expires_at": now_t + 300, "gw_url": gw_u, "mode": "vpn"},
                "hyb_live": {"owner": "lilvoda", "vps_id": "n1", "count": 3, "vpn_count": 1, "di_slots": ["p1", "p2"], "expires_at": now_t + 300, "gw_url": gw_u, "mode": "hybrid"},
                "hyb_orphan": {"owner": "lilvoda", "vps_id": "n1", "count": 2, "vpn_count": 1, "di_slots": ["p3"], "expires_at": now_t + 300, "gw_url": gw_u, "mode": "hybrid"},
                "di_pure": {"owner": "lilvoda", "vps_id": "n1", "count": 2, "vpn_count": 0, "expires_at": now_t + 300, "gw_url": "hybrid:dataimpulse", "mode": "dataimpulse"},
            })

            # 1) Single-lease release clears orphaned hybrid lease even when GW returns 404
            r_orph = client.post("/api/v1/vpn/gateway/release", json={"lease_id": "hyb_orphan"}, headers=oh)
            assert r_orph.status_code == 200 and r_orph.json()["released_leases"] == ["hyb_orphan"]
            assert "hyb_orphan" not in app.state.active_broker_leases

            # 2) scope="proxy" releases hyb_live + di_pure, leaving vpn_live untouched
            r_px = client.post("/api/v1/vpn/gateway/release", json={"all": True, "scope": "proxy"}, headers=oh)
            assert r_px.status_code == 200
            assert set(r_px.json()["released_leases"]) == {"hyb_live", "di_pure"}
            assert "vpn_live" in gw_leases and "vpn_live" in app.state.active_broker_leases

            # 3) scope="vpn" releases vpn_live + orphaned vpn/hybrid, leaving di_keep untouched
            app.state.active_broker_leases["di_keep"] = {"owner": "lilvoda", "vps_id": "n1", "count": 1, "vpn_count": 0, "expires_at": now_t + 300, "gw_url": "hybrid:dataimpulse", "mode": "dataimpulse"}
            app.state.active_broker_leases["vpn_orphan"] = {"owner": "lilvoda", "vps_id": "n1", "count": 1, "vpn_count": 1, "expires_at": now_t + 300, "gw_url": gw_u, "mode": "vpn"}
            r_vpn = client.post("/api/v1/vpn/gateway/release", json={"all": True, "scope": "vpn"}, headers=oh)
            assert r_vpn.status_code == 200
            assert set(r_vpn.json()["released_leases"]) == {"vpn_live", "vpn_orphan"}
            assert "di_keep" in app.state.active_broker_leases
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=2.0)


def test_bug6_switch_loopback_false_pool_decomm_and_remove_gw(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    monkeypatch.setenv("UFASPROXY_URL", "http://203.0.113.10:8080")
    monkeypatch.setenv("UFASPROXY_TOKEN", "tok1")
    data_dir = tmp_path / "d_bug6"
    decomms: list[str] = []

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 5, "active_slots": 0}
        if method == "POST" and path.endswith("/decommission"):
            decomms.append(path)
            return 200, {"ok": True}
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, _ = _setup_owner_and_nodes(client, ["n1"])
        # Switching to the same public URL from UFASPROXY_URL must NOT self-decommission
        r_same = client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://203.0.113.10:8080", "gateway_token": "tok1", "verify": True}, headers=oh)
        assert r_same.status_code == 200 and r_same.json()["old_gateway_decommission"] == "skipped"
        assert not decomms

        # Add a second GW, attach a hybrid lease to it, then remove it -> _gw_cap_cache invalidated + _recent_closed_leases saved
        assert client.post("/api/v1/vpn/gateway/add", json={"gateway_url": "http://203.0.113.20:8080", "gateway_token": "tok2", "verify": True}, headers=oh).status_code == 200
        app.state.active_broker_leases["h_rm"] = {
            "owner": "lilvoda", "vps_id": "n1", "count": 2, "vpn_count": 1, "di_slots": ["p1"],
            "expires_at": time.time() + 300, "gw_url": "http://203.0.113.20:8080", "mode": "hybrid", "last_tx": 123, "last_rx": 456,
        }
        r_rm = client.post("/api/v1/vpn/gateway/remove", json={"gateway_url": "http://203.0.113.20:8080", "decommission": True}, headers=oh)
        assert r_rm.status_code == 200 and r_rm.json()["decommission"] == "decommissioned"
        assert "http://203.0.113.20:8080/decommission" in decomms
        assert "h_rm" not in app.state.active_broker_leases

        # Re-add second GW and switch to third GW -> BOTH replaced pool URLs decommissioned
        decomms.clear()
        assert client.post("/api/v1/vpn/gateway/add", json={"gateway_url": "http://203.0.113.20:8080", "gateway_token": "tok2", "verify": True}, headers=oh).status_code == 200
        r_sw = client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://203.0.113.30:8080", "gateway_token": "tok3", "verify": True}, headers=oh)
        assert r_sw.status_code == 200 and r_sw.json()["old_gateway_decommission"] == "decommissioned"
        assert set(decomms) == {"http://203.0.113.10:8080/decommission", "http://203.0.113.20:8080/decommission"}


def test_bug7_bug8_bug9_hybrid_rotate_avoid_upload_hits_404_and_ui_partial(tmp_path: Path, monkeypatch):
    _clear_gw_env(monkeypatch)
    data_dir = tmp_path / "d_bug789"

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "max_slots": 2, "active_slots": 0, "providers": [], "leases": []}
        if method == "POST" and path.endswith("/lease"):
            return 200, {"lease_id": "gw-h-1", "proxies": ["http://v:p@10.0.0.1:20001"], "expires_at": time.time() + 100.0}
        return 200, {"ok": True}

    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), repo_dir=str(tmp_path), password="OwnerPass123!")
    app.state.gw_http_call = fake_gw
    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["n1"])
        assert client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://10.0.0.1:8080", "gateway_token": "tok1", "verify": True}, headers=oh).status_code == 200
        assert client.post(
            "/api/v1/vpn/hybrid",
            json={
                "enabled": True,
                "proxies_text": "gw1.dataimpulse.com:823:u1:p1\ngw2.dataimpulse.com:823:u2:p2",
                "max_vpn_slots": 0,
                "per_node_vpn_pct": 50,
                "region_mode": "sea",
                "protocol": "http",
            },
            headers=oh,
        ).status_code == 200

        # Bug 9: partial {reset_traffic: true} preserves per_node_vpn_pct & all other fields
        r_rst = client.post("/api/v1/vpn/hybrid", json={"reset_traffic": True}, headers=oh)
        assert r_rst.status_code == 200
        rj = r_rst.json()
        assert rj["enabled"] is True and rj["per_node_vpn_pct"] == 50 and rj["region_mode"] == "sea" and rj["protocol"] == "http"

        # Bug 7: hybrid DI rotate avoids old minted endpoint host:port and refreshes expires_at
        rl = client.post("/api/v1/agent/vpn/lease", json={"count": 2, "ttl_s": 120}, headers=ah["n1"]).json()
        assert rl["mode"] == "hybrid"
        di_slot = rl["proxies"][1]
        app.state.active_broker_leases[rl["lease_id"]]["expires_at"] = time.time() + 10.0
        r_rot = client.post("/api/v1/agent/vpn/rotate", json={"lease_id": rl["lease_id"], "proxy": di_slot}, headers=ah["n1"])
        assert r_rot.status_code == 200
        new_px = r_rot.json()["proxy"]
        old_host = di_slot.split("@", 1)[1]
        assert old_host not in new_px
        assert r_rot.json()["expires_at"] > time.time() + 300.0

        # Bug 8: upload_hits rejects unknown non-manual_ job_id with 404
        r_hit_404 = client.post("/api/v1/agent/hits", json={"job_id": "rc_ghost_99", "hit_type": "VALID", "lines": ["u:p|t|1|n|2026"]}, headers=ah["n1"])
        assert r_hit_404.status_code == 404
        jobs_list = client.get("/api/v1/jobs", headers=oh).json()["jobs"]
        assert not any(j["job_id"] == "rc_ghost_99" for j in jobs_list)

        # Bug 9: app.js guards
        js_txt = (Path(__file__).resolve().parents[1] / "induk" / "static" / "app.js").read_text(encoding="utf-8")
        assert "if (!d || !d.hybrid)" in js_txt
        assert "per_node_vpn_pct: _hybPerNodeVpnPct" in js_txt
        assert "JSON.stringify({ reset_traffic: true })" in js_txt
        assert 'scope: "proxy"' in js_txt and 'scope: "vpn"' in js_txt
        assert "num(hyb.max_vpn_slots, 0) < 0" in js_txt and "num(h.max_vpn_slots, 0) < 0" in js_txt


def test_disabled_hybrid_with_stale_negative_max_vpn_slots_keeps_auto_idle_working(tmp_path: Path, monkeypatch):
    import asyncio as _asyncio
    import time as _t

    _clear_gw_env(monkeypatch)
    app = create_app(
        db_path=str(tmp_path / "induk.db"),
        data_dir=str(tmp_path),
        repo_dir=str(tmp_path),
        password="OwnerPass123!",
        auto_idle_poll_s=0.0,
    )

    async def fake_gw(method: str, path: str, payload: dict | None = None, *, timeout_s: float = 120.0):
        if method == "GET" and path.endswith("/status"):
            return 200, {"ok": True, "active_slots": 0, "max_slots": 79, "leases": []}
        return 200, {"ok": True}

    app.state.gw_http_call = fake_gw

    with TestClient(app) as client:
        oh, ah = _setup_owner_and_nodes(client, ["omah"])
        assert client.post("/api/v1/vpn/gateway/switch", json={"gateway_url": "http://127.0.0.1:8080", "gateway_token": "gw_tok", "verify": True}, headers=oh).status_code == 200
        # Configure pure-proxy max_vpn_slots=-1 then disable hybrid/proxy mode + allow Windows nodes
        assert client.post("/api/v1/vpn/hybrid", json={"enabled": False, "max_vpn_slots": -1}, headers=oh).status_code == 200
        assert client.post("/api/v1/auto-idle", json={"enabled": True, "skip_windows": False}, headers=oh).status_code == 200
        with client.websocket_connect("/ws/agent", headers=ah["omah"]) as ws:
            ws.send_json({"type": "telemetry", "agent_state": "IDLE", "os_info": "windows-11"})
            ws.send_json({"type": "ping"})
            assert ws.receive_json()["type"] == "pong"
            app.state.auto_idle_idle_since["omah"] = _t.time() - 600.0
            app.state.auto_idle_delay_override_s = 1.0
            app.state.auto_idle_stagger_s = 0.0
            trig = client.portal.call(app.state.run_auto_idle_tick)
            assert "omah" in trig
            assert app.state.vpn_free_state["free_slots"] == 78.0
        assert client.get("/api/v1/auto-idle", headers=oh).status_code == 200
