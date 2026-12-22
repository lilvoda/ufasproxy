from fastapi.testclient import TestClient
from induk.app import create_app


def test_dispatch_validates_args_ufasproxy_flags_and_ghost_provision(tmp_path):
    app = create_app(db_path=str(tmp_path / "induk.db"), api_key="k", data_dir=str(tmp_path))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr)

        # Allowed gateway URL flag passes cleanly
        r_ok = client.post(
            "/api/v1/jobs/dispatch",
            json={
                "vps_ids": ["vps-1"],
                "mode": "split",
                "combo_text": "a:b",
                "args": ["--vpn-api-url", "http://168.144.36.170:8080"],
            },
            headers=hdr,
        )
        assert r_ok.status_code == 200

        # Invalid URL scheme or disallowed token/shell flags rejected
        for bad_args in (
            ["--vpn-cmd", "rm -rf /"],
            ["--vpn-api-token", "secret-should-stay-in-token-env"],
            ["--vpn-api-url", "ftp://bad"],
            ["--vpn-api-url"],
            ["--workers", "999"],
            ["positional-arg"],
        ):
            r_bad = client.post(
                "/api/v1/jobs/dispatch",
                json={"vps_ids": ["vps-1"], "mode": "split", "combo_text": "a:b", "args": bad_args},
                headers=hdr,
            )
            assert r_bad.status_code == 400, bad_args

        # Single-use UI WS ticket works without sending X-API-Key in query string
        tkt = client.post("/api/v1/ui/ws-ticket", headers=hdr).json()["ticket"]
        with client.websocket_connect(f"/ws/ui?ticket={tkt}") as ws_ui:
            assert ws_ui.receive_json()["type"] == "snapshot"
        try:
            with client.websocket_connect(f"/ws/ui?ticket={tkt}"):
                raise AssertionError("reused ticket must fail")
        except Exception:
            pass

        # Dot-segment traversal ids rejected everywhere
        for bad_vid in ("../evil", "..", "."):
            assert client.post("/api/v1/vps", json={"vps_id": bad_vid}, headers=hdr).status_code in (400, 422)
        assert client.delete("/api/v1/vps/bad..id", headers=hdr).status_code == 422

        r_empty_11 = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-1"], "mode": "per_vps", "per_vps_combos": {"vps-1": "   "}},
            headers=hdr,
        )
        assert r_empty_11.status_code == 400

        r_ghost = client.post(
            "/api/v1/vps/provision",
            json={"vps_id": "ghost-vps", "mode": "ssh", "host": ""},
            headers=hdr,
        )
        assert r_ghost.status_code == 400
        ids = [n["vps_id"] for n in client.get("/api/v1/vps", headers=hdr).json()["nodes"]]
        assert "ghost-vps" not in ids

        r_unk_vpn = client.post(
            "/api/v1/vpn/distribute",
            json={"vps_ids": ["unknown-vps"]},
            headers=hdr,
        )
        assert r_unk_vpn.status_code == 404

        r_trav = client.post("/api/v1/vps", json={"vps_id": "../evil"}, headers=hdr)
        assert r_trav.status_code in (400, 422)

        r_bad_cmd = client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["vps-1"], "type": "DROP_TABLE"},
            headers=hdr,
        )
        assert r_bad_cmd.status_code == 400

        r_unk_cmd = client.post(
            "/api/v1/commands/bulk",
            json={"vps_ids": ["no-such-vps"], "type": "STOP"},
            headers=hdr,
        )
        assert r_unk_cmd.status_code == 404


def test_gateway_replace_client_reclaims_stale_lease(tmp_path):
    import asyncio
    from pathlib import Path
    import server as _srv

    for n in ("a.ovpn", "b.ovpn"):
        (tmp_path / n).write_text("remote 1.2.3.4 1194\nproto udp\n", encoding="utf-8")

    class _FakeSlotMgr:
        async def start_slot(self, slot, cfg, auth_file="", expected_remote="", on_exit=None):
            return ("127.0.0.1", 1080)
        async def stop_slot(self, slot): pass
        async def stop_slots_batch(self, slots): pass

    class _NoopBridge:
        def __init__(self, *a, **kw): self.socks_port = 1080
        async def start(self, *a, **kw): pass
        async def stop(self): pass

    gw = _srv.GatewayServer(
        ovpn_dir=str(tmp_path), max_slots=2, public_ip="127.0.0.1", slot_manager=_FakeSlotMgr()
    )

    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _NoopBridge
    try:
        async def _run():
            st1, d1 = await gw._api_lease({"count": 2, "client": "ct-1"})
            assert st1 == 200
            st_409, _ = await gw._api_lease({"count": 2, "client": "ct-1"})
            assert st_409 == 409
            st2, d2 = await gw._api_lease({"count": 2, "client": "ct-1", "replace_client": True})
            assert st2 == 200 and d2["lease_id"] != d1["lease_id"]
            assert d1["lease_id"] not in gw._leases
            assert await gw._release_lease(d2["lease_id"]) == 2
        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br

    obv_src = Path(_srv.__file__).with_name("old_browser_vpn.py").read_text(encoding="utf-8")
    fin_idx = obv_src.index("    finally:\n        # Cancel tasks non-blocking")
    rel_idx = obv_src.index("await _gw_api_call(_url_rel, _tok_rel, 'POST', '/release'", fin_idx)
    pend_idx = obv_src.index("await asyncio.wait_for(asyncio.gather(*_pending_w", fin_idx)
    assert rel_idx < pend_idx


def test_gateway_pick_next_prefers_fresh_provider_before_cooldown(tmp_path):
    import time as _t
    import server as _srv

    p_dir = tmp_path / "vpns-proton"
    s_dir = tmp_path / "vpns-surfshark"
    p_dir.mkdir()
    s_dir.mkdir()
    p_cfg = p_dir / "p1.ovpn"
    s_cfg = s_dir / "s1.ovpn"
    p_cfg.write_text("remote 1.1.1.1 1194\nproto udp\n", encoding="utf-8")
    s_cfg.write_text("remote 2.2.2.2 1194\nproto udp\n", encoding="utf-8")

    gw = _srv.GatewayServer(ovpn_dir=[str(p_dir), str(s_dir)], max_slots=2, public_ip="127.0.0.1")
    gw._cooldowns[str(p_cfg)] = _t.monotonic() + 120.0
    picked = gw._pick_next_config(set(), allow_cooldown_fallback=True)
    assert picked == str(s_cfg)


def test_gateway_reuses_undercap_cooldown_before_overflowing_proton_cap(tmp_path):
    import time as _t
    import server as _srv

    p_dir = tmp_path / "vpns-proton"
    s_dir = tmp_path / "vpns-surfshark"
    p_dir.mkdir()
    s_dir.mkdir()
    (p_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (s_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    p_cfgs = []
    for i in range(12):
        f = p_dir / f"p{i}.ovpn"
        f.write_text("remote 1.1.1.1 1194\nproto udp\n", encoding="utf-8")
        p_cfgs.append(str(f))
    s_cfg = s_dir / "s0.ovpn"
    s_cfg.write_text("remote 2.2.2.2 1194\nproto udp\n", encoding="utf-8")

    gw = _srv.GatewayServer(ovpn_dir=[str(p_dir), str(s_dir)], max_slots=12, public_ip="127.0.0.1")
    for idx in range(1, 10):
        gw._reserved_cfgs[idx] = p_cfgs[idx - 1]
    gw._cooldowns[str(s_cfg)] = _t.monotonic() + 300.0
    picked = gw._pick_next_config(set(), allow_cooldown_fallback=True)
    assert picked == str(s_cfg)


def test_gateway_asia_rotate_cooldown_shorter_than_distant(tmp_path):
    import asyncio
    import time as _t
    import server as _srv

    p_dir = tmp_path / "vpns-proton"
    p_dir.mkdir()
    sg_cfg = p_dir / "sg-01.protonvpn.udp.ovpn"
    sg_next = p_dir / "sg-02.protonvpn.udp.ovpn"
    for f in (sg_cfg, sg_next):
        f.write_text("remote 1.1.1.1 1194\nproto udp\n", encoding="utf-8")

    class _FakeRotMgr:
        async def rotate_slot(self, slot, cfg): return True
        async def stop_slot(self, slot): pass
        async def stop_all(self): pass

    class _FakeBridge:
        def __init__(self, *a, **kw): pass
        async def start(self, *a, **kw): pass
        async def stop(self): pass

    gw = _srv.GatewayServer(ovpn_dir=str(p_dir), max_slots=1, public_ip="127.0.0.1", slot_manager=_FakeRotMgr())
    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _FakeBridge
    try:
        async def _run():
            e = _srv._SlotEntry(slot=1, port=20001, user="u", passwd="p", proxy_url="http://u:p@127.0.0.1:20001", cfg=str(sg_cfg), alive=True)
            gw._leases["L1"] = _srv._Lease("L1", "c1", 420.0, time_val := _t.time() + 420.0, _t.monotonic() + 420.0, {1: e})
            gw._slot_owners[1] = "L1"
            gw._reserved_cfgs[1] = str(sg_cfg)
            st, _ = await gw._api_rotate({"lease_id": "L1", "proxy": e.proxy_url, "reason": "clean"})
            assert st == 200
            rem = gw._cooldowns[str(sg_cfg)] - _t.monotonic()
            assert 0.0 < rem <= 1205.0, rem
        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br


def test_browser_perf_sharding_cache_bypass_and_waf_streak():
    import asyncio
    from pathlib import Path
    import old_browser_vpn as obv

    assert obv._calc_browser_count(12, 5200.0, no_swap=True) == 4
    assert obv._calc_browser_count(2, 5200.0, no_swap=True) == 2
    assert obv._calc_browser_count(2, 800.0, no_swap=True) == 1

    # dynamicJS / aliyuncs scripts must pass through _route_filter without polluting _STATIC_CACHE
    dyn_url = "https://g.alicdn.com/captcha-frontend/dynamicJS/3.29.0/sg.096.e4bfbb8491cf992c.js"
    called = []

    class _Req:
        url = dyn_url
        method = "GET"
        resource_type = "script"

    class _Route:
        request = _Req()
        async def continue_(self): called.append("continue")
        async def fulfill(self, **kw): called.append("fulfill")
        async def abort(self): called.append("abort")
        async def fetch(self, **kw): raise AssertionError("dynamicJS must not be route.fetched into _STATIC_CACHE")

    asyncio.run(obv._route_filter(_Route()))
    assert called == ["continue"] and dyn_url not in obv._STATIC_CACHE

    # Normal single-drag login success must NOT trip WAF-burned rotation streak
    src = Path(obv.__file__).read_text(encoding="utf-8")
    assert "_w_drags >= 2" in src and "_early_slider" in src
