import asyncio
import base64
import json
import os
import sys
import time
import types
import zlib

_REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_DIR not in sys.path:
    sys.path.insert(0, _REPO_DIR)

# Allow running unit tests inside .venv_induk without full Playwright/CloakBrowser binaries
if "playwright" not in sys.modules:
    try:
        import playwright.async_api  # noqa: F401
    except ImportError:
        pw = types.ModuleType("playwright")
        pw_async = types.ModuleType("playwright.async_api")
        pw_async.async_playwright = None
        pw.async_api = pw_async
        sys.modules["playwright"] = pw
        sys.modules["playwright.async_api"] = pw_async

if "Crypto.Cipher" not in sys.modules:
    try:
        import Crypto.Cipher  # noqa: F401
    except ImportError:
        cr = types.ModuleType("Crypto")
        cc = types.ModuleType("Crypto.Cipher")
        cc.AES = object()
        cr.Cipher = cc
        sys.modules["Crypto"] = cr
        sys.modules["Crypto.Cipher"] = cc

if "zstandard" not in sys.modules:
    try:
        import zstandard  # noqa: F401
    except ImportError:
        sys.modules["zstandard"] = types.ModuleType("zstandard")

import old_browser_vpn as obv


def test_hybrid_slot_modes_selective_metering_and_slot_count(monkeypatch):
    # 1:1 worker-to-slot alignment (no idle +1 backup slot)
    assert obv._calc_multi_vpn_slots(1) == 1
    assert obv._calc_multi_vpn_slots(3) == 3
    assert obv._calc_multi_vpn_slots(10) == 10
    assert obv._calc_multi_vpn_slots(29) == 29
    assert obv._calc_multi_vpn_slots(60) == 48

    saved_mp = obv._METER_PROXY
    saved_mode = obv.stats.get("proxy_mode")

    async def _run():
        # 1. Mixed 1-node hybrid: 2 VPN + 1 DataImpulse
        raw3 = [
            "http://v1:p1@10.0.0.1:20001",
            "http://v2:p2@10.0.0.1:20002",
            "http://di_u:di_p@gw.dataimpulse.com:823",
        ]
        out_h, modes_h, lmode_h = await obv._apply_lease_metering(
            raw3,
            {"mode": "hybrid", "metered": True, "slot_modes": ["vpn", "vpn", "dataimpulse"]},
        )
        assert modes_h == ["vpn", "vpn", "dataimpulse"]
        assert lmode_h == "hybrid"
        assert obv.stats["proxy_mode"] == "hybrid"
        assert obv._METER_PROXY is not None
        assert out_h[0] == raw3[0] and out_h[1] == raw3[1]
        assert out_h[2] != raw3[2] and f"127.0.0.1:{obv._METER_PROXY.port}" in out_h[2]
        assert obv._is_metered_slot_url(out_h[0]) is False
        assert obv._is_metered_slot_url(out_h[1]) is False
        assert obv._is_metered_slot_url(out_h[2]) is True
        assert obv._is_metered_slot_url(obv.parse_proxy(out_h[2])) is True
        assert obv._is_metered_slot_url(obv.parse_proxy(out_h[0])) is False
        assert len(obv._METER_PROXY._slots) == 1

        # 2. Legacy metered=True without slot_modes wraps all slots
        raw2 = [
            "http://di_1:p1@gw.dataimpulse.com:823",
            "http://di_2:p2@gw.dataimpulse.com:823",
        ]
        out_leg, modes_leg, lmode_leg = await obv._apply_lease_metering(raw2, {"metered": True})
        assert modes_leg == ["dataimpulse", "dataimpulse"]
        assert lmode_leg == "dataimpulse"
        assert obv.stats["proxy_mode"] == "dataimpulse"
        assert all(obv._is_metered_slot_url(u) for u in out_leg)
        assert len(obv._METER_PROXY._slots) == 2

        # 3. Pure VPN disables _METER_PROXY cleanly
        out_v, modes_v, lmode_v = await obv._apply_lease_metering(
            raw3[:2], {"mode": "vpn", "metered": False, "slot_modes": ["vpn", "vpn"]}
        )
        assert modes_v == ["vpn", "vpn"]
        assert lmode_v == "vpn"
        assert obv.stats["proxy_mode"] == "vpn"
        assert obv._METER_PROXY is None
        assert out_v == raw3[:2]
        assert all(not obv._is_metered_slot_url(u) for u in out_v)

    async def _run_clean():
        try:
            await _run()
        finally:
            if obv._METER_PROXY is not None:
                await obv._METER_PROXY.stop()

    try:
        asyncio.run(_run_clean())
    finally:
        obv._METER_PROXY = saved_mp
        obv.stats["proxy_mode"] = saved_mode


def test_is_cacheable_static_and_route_filter_caching(monkeypatch):
    # 1. HTML: legit SPA containing aliyun/captcha script tags caches; real WAF block pages reject
    legit_spa = (
        b'<!DOCTYPE html><html><head>'
        b'<script src="https://g.alicdn.com/AWSC/AWSC/awsc.js"></script>'
        b'<script src="https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js"></script>'
        b'</head><body><div id="app"></div>' + (b"a" * 1100) + b'</body></html>'
    )
    assert obv._is_cacheable_static(200, {"content-type": "text/html"}, legit_spa, allow_html=True) is True
    for marker in (b"waf_nc_block", b"WAF_NC_WRAPPER", b"acw_sc__v2", b"Access Denied", b"You have been blocked"):
        bad_html = b'<!DOCTYPE html><html><body><div id="app">' + marker + (b"x" * 1100) + b'</div></body></html>'
        assert obv._is_cacheable_static(200, {"content-type": "text/html"}, bad_html, allow_html=True) is False, marker

    # 2. Exact-origin ACAO allowed; Set-Cookie allowed on static JS/CSS/JSON (stripped on cache)
    assert obv._is_cacheable_static(
        200,
        {
            "content-type": "application/javascript",
            "access-control-allow-origin": "https://mtacc.mobilelegends.com",
            "set-cookie": "edge_lb=abc; Path=/",
        },
        b"window.x = 1;",
    ) is True
    assert obv._is_cacheable_static(
        200,
        {"content-type": "application/javascript", "access-control-allow-origin": "https://other.example"},
        b"window.x = 1;",
    ) is False
    assert obv._is_cacheable_static(
        200,
        {"content-type": "application/json", "set-cookie": "lb=1"},
        b'{"login":"Sign In"}',
        allow_json=True,
    ) is True
    assert obv._is_cacheable_static(
        200,
        {"content-type": "image/png", "set-cookie": "lb=1"},
        b"\x89PNG\r\n\x1a\n1234",
        allow_image=True,
    ) is True

    # 3. _route_filter behavior: static CDN JS/CSS/JSON/sprites, query normalization, uncacheable memo, aborts
    class _FakeResp:
        def __init__(self, status=200, headers=None, body=b"console.log(1);"):
            self.status = status
            self.headers = headers or {"content-type": "application/javascript"}
            self._body = body

        async def body(self):
            return self._body

    class _FakeReq:
        def __init__(self, url, rtype="script", method="GET"):
            self.url = url
            self.resource_type = rtype
            self.method = method

    class _FakeRoute:
        def __init__(self, url, rtype="script", resp=None):
            self.request = _FakeReq(url, rtype=rtype)
            self._resp = resp or _FakeResp()
            self.fetches = 0
            self.fulfills = []
            self.continues = 0
            self.aborts = 0

        async def fetch(self, **kw):
            self.fetches += 1
            return self._resp

        async def fulfill(self, **kw):
            self.fulfills.append(kw)

        async def continue_(self):
            self.continues += 1

        async def abort(self):
            self.aborts += 1

    saved_cache = dict(obv._STATIC_CACHE)
    saved_unc = set(obv._UNCACHEABLE_URLS)
    saved_dirty = obv._CACHE_DIRTY
    monkeypatch.setattr(obv, "_schedule_static_cache_save", lambda debounce_s=15.0: None)

    async def _run():
        obv._STATIC_CACHE.clear()
        obv._UNCACHEABLE_URLS.clear()

        # Static CDN JS with cache-buster query strings normalizes to path & strips Set-Cookie on cached response
        awsc_q1 = "https://g.alicdn.com/AWSC/AWSC/awsc.js?t=1111"
        awsc_q2 = "https://g.alicdn.com/AWSC/AWSC/awsc.js?t=2222"
        resp_js = _FakeResp(
            200,
            {
                "content-type": "application/javascript",
                "access-control-allow-origin": "https://mtacc.mobilelegends.com",
                "set-cookie": "acw_tc=edge1",
            },
            b"window.AWSC=1;",
        )
        r1 = _FakeRoute(awsc_q1, resp=resp_js)
        r2 = _FakeRoute(awsc_q2, resp=resp_js)
        await obv._route_filter(r1)
        await obv._route_filter(r2)
        assert r1.fetches == 1 and len(r1.fulfills) == 1
        assert r2.fetches == 0 and len(r2.fulfills) == 1
        assert "set-cookie" not in {k.lower() for k in r2.fulfills[0]["headers"]}

        # o.alicdn.com static locale JSON caches cleanly
        loc_u = "https://o.alicdn.com/captcha-frontend/aliyunCaptcha/locales/en.json?v=1"
        resp_json = _FakeResp(200, {"content-type": "application/json"}, b'{"ok":"OK"}')
        rj1 = _FakeRoute(loc_u, rtype="fetch", resp=resp_json)
        rj2 = _FakeRoute(loc_u + "&bust=2", rtype="fetch", resp=resp_json)
        await obv._route_filter(rj1)
        await obv._route_filter(rj2)
        assert rj1.fetches == 1 and rj2.fetches == 0 and len(rj2.fulfills) == 1

        # Static alicdn UI sprite caches; non-alicdn image aborts
        spr_u = "https://g.alicdn.com/sd/ncpc/sprite.png?v=1"
        resp_img = _FakeResp(200, {"content-type": "image/png"}, b"\x89PNG\r\n\x1a\nsprite")
        ri1 = _FakeRoute(spr_u, rtype="image", resp=resp_img)
        ri2 = _FakeRoute(spr_u + "&x=2", rtype="image", resp=resp_img)
        r_non_ali_img = _FakeRoute("https://mtacc.mobilelegends.com/banner.png", rtype="image")
        await obv._route_filter(ri1)
        await obv._route_filter(ri2)
        await obv._route_filter(r_non_ali_img)
        assert ri1.fetches == 1 and ri2.fetches == 0 and len(ri2.fulfills) == 1
        assert r_non_ali_img.aborts == 1

        # Dynamic/tokenized paths bypass without route.fetch
        for dyn in (
            "https://g.alicdn.com/captcha-frontend/dynamicJS/3.29.0/sg.js",
            "https://cf.aliyun.com/nocaptcha/initialize.js",
            "https://cf.aliyun.com/nocaptcha/analyze.js",
            "https://sg-captcha.alicdn.com/verify.js",
            "https://ynuf.aliapp.org/service/um.json",
            "https://accountmtapi.mobilelegends.com/login.js",
        ):
            rd = _FakeRoute(dyn)
            await obv._route_filter(rd)
            assert rd.fetches == 0 and rd.continues == 1, dyn

        # Uncacheable JS URL memoized in _UNCACHEABLE_URLS -> repeat hit uses continue_() without route.fetch()
        bad_js = "https://aeis.alicdn.com/sd/ncpc/broken.js"
        resp_html_err = _FakeResp(200, {"content-type": "text/html"}, b"<html>error</html>")
        ru1 = _FakeRoute(bad_js, resp=resp_html_err)
        ru2 = _FakeRoute(bad_js, resp=resp_html_err)
        await obv._route_filter(ru1)
        await obv._route_filter(ru2)
        assert ru1.fetches == 1 and ru2.fetches == 0 and ru2.continues == 1
        assert bad_js in obv._UNCACHEABLE_URLS

        # .ico / .map / .woff2 / .mp4 abort regardless of rtype
        for ext_u in (
            "https://mtacc.mobilelegends.com/favicon.ico",
            "https://mtacc.mobilelegends.com/static/js/app.js.map",
            "https://g.alicdn.com/font/a.woff2",
            "https://mtacc.mobilelegends.com/intro.mp4",
        ):
            rext = _FakeRoute(ext_u, rtype="other")
            await obv._route_filter(rext)
            assert rext.aborts == 1, ext_u

    try:
        asyncio.run(_run())
    finally:
        obv._STATIC_CACHE.clear()
        obv._STATIC_CACHE.update(saved_cache)
        obv._UNCACHEABLE_URLS.clear()
        obv._UNCACHEABLE_URLS.update(saved_unc)
        obv._CACHE_DIRTY = saved_dirty


def test_disk_cache_ttl_mtime_refresh_and_debounced_save(tmp_path, monkeypatch):
    saved_cache = dict(obv._STATIC_CACHE)
    saved_dirty = obv._CACHE_DIRTY
    saved_saving = obv._CACHE_SAVING
    saved_task = obv._CACHE_SAVE_TASK
    cache_fp = tmp_path / "cache_state.json"
    monkeypatch.setattr(obv, "CACHE_STATE_FILE", str(cache_fp))

    try:
        # 1. File aged 3 days (>24h, <7d) loads AND refreshes mtime instead of auto-wiping
        payload = {
            "https://g.alicdn.com/AWSC/AWSC/awsc.js": [
                200,
                {"content-type": "application/javascript"},
                base64.b64encode(b"window.AWSC=1;").decode("ascii"),
            ]
        }
        cache_fp.write_bytes(zlib.compress(json.dumps(payload).encode("utf-8"), 6))
        old_ts = time.time() - (3 * 86400)
        os.utime(cache_fp, (old_ts, old_ts))
        obv._STATIC_CACHE.clear()
        loaded = obv._load_static_cache(str(cache_fp))
        assert loaded == 1 and "https://g.alicdn.com/AWSC/AWSC/awsc.js" in obv._STATIC_CACHE
        assert time.time() - os.stat(cache_fp).st_mtime < 30.0

        # 2. File aged 8 days (>7d) is expired and removed
        very_old = time.time() - (8 * 86400)
        os.utime(cache_fp, (very_old, very_old))
        obv._STATIC_CACHE.clear()
        assert obv._load_static_cache(str(cache_fp)) == 0
        assert not cache_fp.exists()

        # 3. _schedule_static_cache_save flushes on _CACHE_DIRTY >= 1 after debounce
        async def _run_debounce():
            obv._STATIC_CACHE.clear()
            obv._STATIC_CACHE["https://o.alicdn.com/a.js"] = (200, {"content-type": "application/javascript"}, b"1;")
            obv._CACHE_DIRTY = 1
            obv._CACHE_SAVING = False
            obv._CACHE_SAVE_TASK = None
            obv._schedule_static_cache_save(debounce_s=0.04)
            assert obv._CACHE_SAVE_TASK is not None
            await asyncio.sleep(0.15)
            assert cache_fp.exists()
            assert obv._CACHE_DIRTY == 0

        asyncio.run(_run_debounce())
    finally:
        obv._STATIC_CACHE.clear()
        obv._STATIC_CACHE.update(saved_cache)
        obv._CACHE_DIRTY = saved_dirty
        obv._CACHE_SAVING = saved_saving
        obv._CACHE_SAVE_TASK = saved_task


def test_metered_allowlist_and_per_host_telemetry():
    # Allowlist checks
    for ok_h in (
        "mtacc.mobilelegends.com",
        "accountmtapi.mobilelegends.com",
        "mtpassapi.mobilelegends.com",
        "mpass.mobilelegends.com",
        "cdn.web.moontontech.com",
        "g.alicdn.com",
        "o.alicdn.com",
        "aeis.alicdn.com",
        "sg-captcha.alicdn.com",
        "cf.aliyun.com",
        "acjs.aliyun.com",
        "ynuf.aliapp.org",
        "captcha-open-southeast.aliyuncs.com",
        "cloudauth-device.ap-southeast-1.aliyuncs.com",
    ):
        assert obv._is_metered_allowed_host(ok_h) is True, ok_h

    for bad_h in (
        "arms-retcode-sg.aliyuncs.com",
        "foo.log.aliyuncs.com",
        "gm.mmstat.com",
        "wgo.mmstat.com",
        "retcode.alicdn.com",
        "errors.aliyun.com",
        "api.moba5v5.com",
        "sg-api.mobilelegends.com",
        "appleid.cdn-apple.com",
        "vk.com",
        "pki.goog",
        "ocsp.digicert.com",
        "clients4.google.com",
        "example.com",
    ):
        assert obv._is_metered_allowed_host(bad_h) is False, bad_h

    async def _run():
        upstream_seen = []

        async def _mock_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                upstream_seen.append(head)
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                data = await reader.read(4096)
                if data:
                    writer.write(b"OK:" + data)
                    await writer.drain()
            finally:
                writer.close()

        up_srv = await asyncio.start_server(_mock_up, "127.0.0.1", 0)
        up_port = up_srv.sockets[0].getsockname()[1]
        mp = obv._LocalMeteringProxy()
        await mp.start()
        try:
            loc = mp.register_slot(f"http://u:p@127.0.0.1:{up_port}")
            parsed = obv.parse_proxy(loc)
            auth = base64.b64encode(f"{parsed['username']}:{parsed['password']}".encode()).decode()

            # 1. Telemetry & unknown hosts rejected with 403 and 0 upstream bytes
            for blocked_host in ("arms-retcode-sg.aliyuncs.com", "gm.mmstat.com", "example.com"):
                r, w = await asyncio.open_connection("127.0.0.1", mp.port)
                w.write(
                    f"CONNECT {blocked_host}:443 HTTP/1.1\r\nHost: {blocked_host}:443\r\n"
                    f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode()
                )
                await w.drain()
                resp = await r.read(256)
                w.close()
                assert b"403 Forbidden" in resp
            assert not upstream_seen and mp.host_bytes == {}

            # 2. Allowed hosts relay and record per-host TX/RX/connect counts
            for host, body in (
                ("mtacc.mobilelegends.com", b"A" * 200),
                ("accountmtapi.mobilelegends.com", b"B" * 50),
                ("mtacc.mobilelegends.com", b"C" * 100),
            ):
                r, w = await asyncio.open_connection("127.0.0.1", mp.port)
                w.write(
                    f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n"
                    f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode()
                )
                await w.drain()
                est = await r.readuntil(b"\r\n\r\n")
                assert b"200 Connection Established" in est
                w.write(body)
                await w.drain()
                w.write_eof()
                echo = await r.read(4096)
                w.close()
                assert echo == b"OK:" + body
            await asyncio.sleep(0.05)

            assert mp.host_bytes["mtacc.mobilelegends.com"]["n"] == 2
            assert mp.host_bytes["accountmtapi.mobilelegends.com"]["n"] == 1
            snap = obv._build_status_snapshot(obv.stats, obv._PERF, meter_proxy=mp)
            mh = snap["meter_hosts"]
            assert len(mh) == 2
            assert mh[0]["host"] == "mtacc.mobilelegends.com" and mh[0]["n"] == 2
            assert mh[0]["total"] > mh[1]["total"]
            assert mh[0]["total"] == mh[0]["tx"] + mh[0]["rx"]
        finally:
            await mp.stop()
            up_srv.close()

    asyncio.run(_run())


def test_metered_churn_controls_waf_decay_single_tab_refresh_and_rotation(monkeypatch):
    # 1. ctx_waf_hits decays by 1 after 5 consecutive OK responses
    hits, streak = 2, 0
    for _ in range(4):
        hits, streak = obv._decay_ctx_waf_hits(hits, streak)
    assert hits == 2 and streak == 4
    hits, streak = obv._decay_ctx_waf_hits(hits, streak)
    assert hits == 1 and streak == 0

    # 2. SmartController respects ctx_age_limit=3000 while still recycling on low RAM
    sc = obv.SmartController()
    sc.reset(now_t=10.0)
    sc.configure_workers(min_w=1, start_w=3, max_w=3, auto_scale=False, now_t=10.0)
    act_hold, _ = sc.decide_action(avail_mb=2000.0, can_rotate_vpn=False, ctx_age=1200, is_recycling=False, now_t=80.0, ctx_age_limit=3000)
    assert act_hold == "NONE"
    act_age, _ = sc.decide_action(avail_mb=2000.0, can_rotate_vpn=False, ctx_age=3000, is_recycling=False, now_t=80.0, ctx_age_limit=3000)
    assert act_age == "RECYCLE_BROWSER"
    act_ram, _ = sc.decide_action(avail_mb=250.0, can_rotate_vpn=False, ctx_age=100, is_recycling=False, now_t=80.0, ctx_age_limit=3000)
    assert act_ram == "RECYCLE_BROWSER"

    # 3. Metered rotation calls Induk /rotate with raw_up and swaps _METER_PROXY slot; VPN slot in hybrid updates proxy dict
    saved_mp = obv._METER_PROXY
    saved_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}

    async def _run_rot():
        mp = obv._LocalMeteringProxy()
        await mp.start()
        obv._METER_PROXY = mp
        mp._add_tx(500, "mtacc.mobilelegends.com")
        mp._add_rx(1200, "mtacc.mobilelegends.com")

        di_raw_old = "http://di_u__s_old:di_p@gw.dataimpulse.com:823"
        di_raw_new = "http://di_u__s_new:di_p@gw.dataimpulse.com:823"
        loc_url = mp.register_slot(di_raw_old)
        di_px = obv.parse_proxy(loc_url)
        vpn_px = obv.parse_proxy("http://v1:vp1@10.0.0.1:20001")

        calls = []

        async def _fake_gw(url, tok, method, path, payload=None, timeout_s=20.0):
            calls.append((path, dict(payload or {})))
            if payload and payload.get("proxy") == di_raw_old:
                return 200, {"ok": True, "proxy": di_raw_new}
            return 200, {"ok": True, "proxy": "http://v2:vp2@10.0.0.1:20001"}

        monkeypatch.setattr(obv, "_gw_api_call", _fake_gw)
        obv._VPNPOOL_CFG.update({
            "api_url": "http://induk.local:8000/api/v1/agent/vpn",
            "api_token": "tok",
            "api_lease_id": "hyb-1",
            "api_lease_dead": False,
            "exit_reason": "",
            "proxy_urls": {
                (di_px["server"], di_px["username"]): loc_url,
                (vpn_px["server"], vpn_px["username"]): "http://v1:vp1@10.0.0.1:20001",
            },
            "rotating": set(),
            "dead_proxies": set(),
            "cooldown": {},
            "tasks": set(),
        })

        ok = await obv._rotate_metered_slot_now(di_px)
        assert ok is True
        assert mp.get_upstream_raw(di_px["username"]) == di_raw_new
        assert calls[0][0] == "/rotate"
        assert calls[0][1]["proxy"] == di_raw_old
        assert calls[0][1]["traffic_total"] == {"tx": 500, "rx": 1200}
        assert calls[0][1]["traffic_delta"] == {"tx": 500, "rx": 1200}

        # Hybrid VPN slot rotation must NOT hijack _METER_PROXY and MUST update vpn_px credentials
        obv._maybe_rotate_vpnpool_slot(vpn_px)
        if obv._VPNPOOL_CFG["tasks"]:
            await asyncio.gather(*list(obv._VPNPOOL_CFG["tasks"]), return_exceptions=True)
        assert vpn_px["username"] == "v2" and vpn_px["password"] == "vp2"
        assert mp.get_upstream_raw(di_px["username"]) == di_raw_new

        # Concurrent _rotate_metered_slot_now serializes via _VPNPOOL_CFG['rotating'] (1 /rotate call only)
        gate = asyncio.Event()
        conc_calls = []

        async def _slow_gw(url, tok, method, path, payload=None, timeout_s=20.0):
            conc_calls.append(dict(payload or {}))
            await gate.wait()
            return 200, {"ok": True, "proxy": "http://di_u__s_c2:di_p@gw.dataimpulse.com:823"}

        monkeypatch.setattr(obv, "_gw_api_call", _slow_gw)
        t_r1 = asyncio.create_task(obv._rotate_metered_slot_now(di_px))
        await asyncio.sleep(0.02)
        ok_r2 = await obv._rotate_metered_slot_now(di_px)
        gate.set()
        ok_r1 = await t_r1
        assert ok_r1 is True and ok_r2 is False and len(conc_calls) == 1
        assert (di_px["server"], di_px["username"]) not in obv._VPNPOOL_CFG["rotating"]

        # 404 'unknown proxy in lease' must NOT kill live lease in either _rotate_metered_slot_now or _maybe_rotate_vpnpool_slot
        async def _gw_404_unknown(url, tok, method, path, payload=None, timeout_s=20.0):
            return 404, {"ok": False, "error": "unknown proxy in lease"}

        monkeypatch.setattr(obv, "_gw_api_call", _gw_404_unknown)
        assert await obv._rotate_metered_slot_now(di_px) is False
        assert obv._VPNPOOL_CFG["api_lease_dead"] is False and obv._VPNPOOL_CFG["api_lease_id"] == "hyb-1"
        obv._VPNPOOL_CFG["cooldown"].clear()
        obv._maybe_rotate_vpnpool_slot(vpn_px)
        if obv._VPNPOOL_CFG["tasks"]:
            await asyncio.gather(*list(obv._VPNPOOL_CFG["tasks"]), return_exceptions=True)
        assert obv._VPNPOOL_CFG["api_lease_dead"] is False and obv._VPNPOOL_CFG["api_lease_id"] == "hyb-1"
        monkeypatch.setattr(obv, "_gw_api_call", _fake_gw)

        # 4. Behavioral run_worker check on metered slot: 1 tab, service_workers="block", ctx.route, _max_ret=3, skips err_retry_map
        ctx_opts_seen = []
        ctx_routes_seen = []
        rot_calls_in_worker = []

        class _MockPage:
            def __init__(self):
                self.gotos = []
                self.url = obv.LOGIN_PAGE

            def set_default_timeout(self, ms):
                pass

            async def goto(self, url, **kw):
                self.gotos.append(url)
                return None

            async def wait_for_selector(self, *a, **kw):
                return None

            async def evaluate(self, js, *a):
                return True if "input[type=\"password\"]" in js else False

            async def unroute_all(self, **kw):
                pass

            async def close(self):
                pass

        class _MockCtx:
            def __init__(self):
                self.pages = []

            async def route(self, pat, fn):
                ctx_routes_seen.append(pat)

            async def add_init_script(self, js):
                pass

            async def new_page(self):
                p = _MockPage()
                self.pages.append(p)
                return p

            async def unroute_all(self, **kw):
                pass

            async def close(self):
                pass

        class _MockBrowser:
            def is_connected(self):
                return True

            async def new_context(self, **opts):
                ctx_opts_seen.append(opts)
                return _MockCtx()

        class _Q(asyncio.Queue):
            def __init__(self):
                super().__init__()
                self.pending = 0

            def put_nowait(self, item):
                super().put_nowait(item)
                self.pending += 1

            def task_done(self):
                self.pending = max(0, self.pending - 1)
                super().task_done()

        login_calls = []

        async def _fake_login(p, ctx, u, pw, wid, **kw):
            login_calls.append(u)
            return "ERR", {"message": "timeout_waiting_response"}

        async def _fake_rot_now(px):
            rot_calls_in_worker.append(px)
            return True

        async def _fake_handle_result(kind, res_data, u, pw, dec_d, info_res=None):
            return None

        monkeypatch.setattr(obv, "do_login_via_browser", _fake_login)
        monkeypatch.setattr(obv, "_rotate_metered_slot_now", _fake_rot_now)
        monkeypatch.setattr(obv, "handle_result", _fake_handle_result)
        monkeypatch.setattr(obv, "print_progress", lambda: None)

        q = _Q()
        q.put_nowait(("u_fail", "p_fail"))
        err_map = {}
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        await obv.run_worker(
            0, [], q, _MockBrowser(), None,
            base_proxy_info=di_px, proxy_pool=[di_px],
            tabs_per_ctx=2, err_retry_map=err_map,
        )
        # Metered slot allows cap=8 for timeout_waiting_response (9 total attempts: initial + 8 retries),
        # uses service_workers="block", registers ctx.route("**/*"), rotates metered slot, and records in err_retry_map
        assert len(login_calls) == 9
        assert obv._norm_combo_key("u_fail", "p_fail") in err_map
        assert ctx_opts_seen and ctx_opts_seen[0].get("service_workers") == "block"
        assert "**/*" in ctx_routes_seen
        assert len(rot_calls_in_worker) >= 8

    async def _run_rot_clean():
        try:
            await _run_rot()
        finally:
            if obv._METER_PROXY is not None:
                await obv._METER_PROXY.stop()

    try:
        asyncio.run(_run_rot_clean())
    finally:
        obv._METER_PROXY = saved_mp
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(saved_cfg)


def test_soft_waf_refresh_reloads_only_affected_tab(monkeypatch):
    saved_mp = obv._METER_PROXY
    obv._METER_PROXY = None

    class _TabPage:
        def __init__(self, idx):
            self.idx = idx
            self.gotos = []
            self.url = obv.LOGIN_PAGE

        def set_default_timeout(self, ms):
            pass

        async def goto(self, url, **kw):
            self.gotos.append(url)
            return None

        async def wait_for_selector(self, *a, **kw):
            return None

        async def evaluate(self, js, *a):
            return True if "input[type=\"password\"]" in js else False

        async def unroute_all(self, **kw):
            pass

        async def close(self):
            pass

    created_pages = []

    class _MultiTabCtx:
        async def route(self, pat, fn):
            pass

        async def add_init_script(self, js):
            pass

        async def new_page(self):
            p = _TabPage(len(created_pages))
            created_pages.append(p)
            return p

        async def unroute_all(self, **kw):
            pass

        async def close(self):
            pass

    class _Browser:
        def is_connected(self):
            return True

        async def new_context(self, **opts):
            return _MultiTabCtx()

    class _Q(asyncio.Queue):
        def __init__(self):
            super().__init__()
            self.pending = 0

        def put_nowait(self, item):
            super().put_nowait(item)
            self.pending += 1

        def task_done(self):
            self.pending = max(0, self.pending - 1)
            super().task_done()

    async def _run():
        tab1_waf_once = [False]

        async def _fake_login(p, ctx, u, pw, wid, **kw):
            if p.idx == 0:
                await asyncio.sleep(0.05)
                return "INVALID", {"code": 1002}
            if not tab1_waf_once[0]:
                tab1_waf_once[0] = True
                return "WAF", {"message": "soft_waf"}
            return "INVALID", {"code": 1002}

        async def _fake_handle(kind, res_data, u, pw, dec_d, info_res=None):
            return None

        monkeypatch.setattr(obv, "do_login_via_browser", _fake_login)
        monkeypatch.setattr(obv, "handle_result", _fake_handle)
        monkeypatch.setattr(obv, "print_progress", lambda: None)

        q = _Q()
        for i in range(6):
            q.put_nowait((f"u{i}", f"p{i}"))
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        await obv.run_worker(0, [], q, _Browser(), None, tabs_per_ctx=2)

        assert len(created_pages) >= 2
        # Tab 0 only did its initial goto(LOGIN_PAGE), NOT reloaded when Tab 1 hit soft waf_refresh!
        assert len(created_pages[0].gotos) == 1
        assert len(created_pages[1].gotos) == 2

    try:
        asyncio.run(_run())
    finally:
        obv._METER_PROXY = saved_mp


def test_monotonic_traffic_rollback_and_broker_exit_signals(tmp_path, monkeypatch):
    # 1. Atomic take_delta() prevents double-counting; rollback_delta() restores on transport error
    mp = obv._LocalMeteringProxy()
    mp._add_tx(1000)
    mp._add_rx(2500)

    p1 = {"lease_id": "l1"}
    p2 = {"lease_id": "l1"}
    d1 = obv._attach_meter_traffic(p1, mp)
    d2 = obv._attach_meter_traffic(p2, mp)
    assert p1["traffic_total"] == {"tx": 1000, "rx": 2500}
    assert p1["traffic_delta"] == {"tx": 1000, "rx": 2500}
    assert d1 == {"tx": 1000, "rx": 2500}
    assert p2["traffic_total"] == {"tx": 1000, "rx": 2500}
    assert "traffic_delta" not in p2 and d2 == {"tx": 0, "rx": 0}

    # Simulate transport failure on p1 -> rollback restores delta; new bytes accumulate cleanly
    obv._rollback_meter_traffic(d1, mp)
    mp._add_tx(300)
    mp._add_rx(400)
    p3 = {"lease_id": "l1"}
    obv._attach_meter_traffic(p3, mp)
    assert p3["traffic_total"] == {"tx": 1300, "rx": 2900}
    assert p3["traffic_delta"] == {"tx": 1300, "rx": 2900}

    # 2. quota_exceeded (403) and promote_to_vpn (200 heartbeat) write exit_reason to status.json & trigger shutdown
    status_file = tmp_path / "status.json"
    saved_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    saved_stats = dict(obv.stats)
    saved_cb = obv._STATUS_FLUSH_CB

    def _flush():
        obv._write_json_atomic(
            str(status_file),
            obv._build_status_snapshot(obv.stats, obv._PERF, vpnpool_cfg=obv._VPNPOOL_CFG, meter_proxy=mp),
        )

    try:
        obv._STATUS_FLUSH_CB = _flush
        for src in ("lease", "heartbeat", "rotate"):
            obv._VPNPOOL_CFG["api_lease_dead"] = False
            obv._VPNPOOL_CFG["exit_reason"] = ""
            obv.stats["exit_reason"] = ""
            obv.stats["status"] = "RUNNING"
            sig = obv._handle_broker_response_signal(
                403, {"ok": False, "error_code": "quota_exceeded", "error": "quota"}, source=src
            )
            assert sig == "quota_exceeded"
            assert obv._VPNPOOL_CFG["api_lease_dead"] is True
            snap = json.loads(status_file.read_text(encoding="utf-8"))
            assert snap["exit_reason"] == "quota_exceeded"
            assert snap["stats"]["exit_reason"] == "quota_exceeded"
            assert snap["stats"]["status"] == "QUOTA_EXCEEDED"

        # promote_to_vpn on 200 heartbeat
        obv._VPNPOOL_CFG["api_lease_dead"] = False
        obv._VPNPOOL_CFG["exit_reason"] = ""
        obv.stats["exit_reason"] = ""
        obv.stats["status"] = "RUNNING"
        assert obv._handle_broker_response_signal(200, {"ok": True, "promote_to_vpn": True}, source="rotate") == ""
        sig_p = obv._handle_broker_response_signal(200, {"ok": True, "promote_to_vpn": True}, source="heartbeat")
        assert sig_p == "promote_to_vpn"
        assert obv._VPNPOOL_CFG["api_lease_dead"] is True
        snap_p = json.loads(status_file.read_text(encoding="utf-8"))
        assert snap_p["exit_reason"] == "promote_to_vpn"
        assert snap_p["stats"]["exit_reason"] == "promote_to_vpn"
        assert snap_p["stats"]["status"] == "PROMOTE_TO_VPN"
    finally:
        obv._STATUS_FLUSH_CB = saved_cb
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(saved_cfg)
        obv.stats.clear()
        obv.stats.update(saved_stats)


def test_immediate_rotation_split_retry_budgets_requeue_and_waf_classification(monkeypatch):
    # 1. _should_rotate_waf_ctx rotates on hard_waf even with pool_len == 1 (DI single-slot)
    assert obv._should_rotate_waf_ctx(False, True, 1, 1, 1) is True
    assert obv._should_rotate_waf_ctx(False, False, 1, 1, 1) is False

    # 2. _classify_retry_policy splits __px: (cap 12) vs WAF/timeout (cap 8) vs unknown (cap 4)
    assert obv._classify_retry_policy("WAF", "waf_challenge_unsolved") == ("", 8, True)
    assert obv._classify_retry_policy("RATE", "rate_limited") == ("", 8, True)
    assert obv._classify_retry_policy("ERR", "timeout_waiting_response") == ("", 8, True)
    assert obv._classify_retry_policy("ERR", "PROXY_HTTP_ERR") == ("__px:", 12, True)
    assert obv._classify_retry_policy("ERR", "407_TRAFFIC_EXHAUSTED", {"proxy_407": True}) == ("__px:", 12, True)
    assert obv._classify_retry_policy("ERR", "net::ERR_TUNNEL_CONNECTION_FAILED") == ("__px:", 12, True)
    assert obv._classify_retry_policy("ERR", "net::ERR_SOCKS_CONNECTION_FAILED") == ("__px:", 12, True)
    assert obv._classify_retry_policy("ERR", "login_form_not_loaded") == ("", 4, False)

    # 3. _next_err_recheck_count allows up to 3 passes and stops early when pass reduces 0 errors
    err_map_test = {"a:1": ("a", "1"), "b:2": ("b", "2"), "c:3": ("c", "3")}
    assert obv._next_err_recheck_count(err_map_test, set(), err_retry_pass=0, prev_recheck_n=0, max_passes=3) == 3
    assert obv._next_err_recheck_count(err_map_test, set(), err_retry_pass=1, prev_recheck_n=3, max_passes=3) == 0
    assert obv._next_err_recheck_count(err_map_test, {"a:1"}, err_retry_pass=1, prev_recheck_n=3, max_passes=3) == 2
    assert obv._next_err_recheck_count(err_map_test, {"a:1"}, err_retry_pass=2, prev_recheck_n=3, max_passes=3) == 2
    assert obv._next_err_recheck_count(err_map_test, {"a:1"}, err_retry_pass=3, prev_recheck_n=3, max_passes=3) == 0

    # 4. _maybe_rotate_vpnpool_slot(force=True) bypasses 12s cooldown and clamps new cooldown <= 2.0s
    saved_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    saved_fails = dict(obv._PROXY_FAILS)
    saved_streak = dict(obv._PROXY_WAF_STREAK)
    saved_mp = obv._METER_PROXY

    async def _run_all():
        obv._METER_PROXY = None
        pk = ("http://10.0.0.1:20001", "u1")
        px = {"server": "http://10.0.0.1:20001", "username": "u1", "password": "p1"}
        rot_calls = []

        async def _fake_gw(url, tok, meth, path, body=None, timeout_s=20.0):
            rot_calls.append(dict(body or {}))
            return 200, {"ok": True, "proxy": "http://u2:p2@10.0.0.1:20001"}

        monkeypatch.setattr(obv, "_gw_api_call", _fake_gw)
        obv._VPNPOOL_CFG.update({
            "api_url": "http://induk.local:8000/api/v1/agent/vpn",
            "api_token": "tok",
            "api_lease_id": "l-force",
            "api_lease_dead": False,
            "proxy_urls": {pk: "http://u1:p1@10.0.0.1:20001"},
            "dead_proxies": set(),
            "rotating": set(),
            "cooldown": {pk: time.monotonic() + 10.0},
            "tasks": set(),
        })
        # Non-forced call skips during active cooldown
        obv._maybe_rotate_vpnpool_slot(px, force=False)
        assert len(obv._VPNPOOL_CFG["tasks"]) == 0 and len(rot_calls) == 0

        # Forced call bypasses cooldown and clamps resulting post-rotation cooldown to <= 2.0s
        obv._maybe_rotate_vpnpool_slot(px, force=True)
        await asyncio.gather(*list(obv._VPNPOOL_CFG["tasks"]), return_exceptions=True)
        assert len(rot_calls) == 1
        assert px["username"] == "u2"
        new_pk = (px["server"], px["username"])
        cd_rem = obv._VPNPOOL_CFG["cooldown"][new_pk] - time.monotonic()
        assert 0.0 < cd_rem <= 2.05, cd_rem

        # 5. on_resp classifies 429/502 WAF HTML as WAF (not PROXY_HTTP_ERR) and genuine 502 as PROXY_HTTP_ERR with HTTP_502 detail
        import hashlib

        class _FakeReq:
            def __init__(self, url, body):
                self.method = "POST"
                self.url = url
                self.post_data = body
                self.failure = ""

        class _FakeResp:
            def __init__(self, req, status, body):
                self.request = req
                self.url = req.url
                self.status = status
                self._body = body

            async def text(self):
                return self._body

        class _FakePage:
            def __init__(self, status, body):
                self.listeners = {}
                self.url = obv.LOGIN_PAGE
                self._status = status
                self._body = body
                self._u = "user_cls"
                self._pw = "Pass1234!"

            def on(self, ev, fn):
                self.listeners.setdefault(ev, []).append(fn)

            def remove_listener(self, ev, fn):
                if ev in self.listeners and fn in self.listeners[ev]:
                    self.listeners[ev].remove(fn)

            async def _emit(self, ev, obj):
                for fn in list(self.listeners.get(ev, [])):
                    res = fn(obj)
                    if asyncio.iscoroutine(res):
                        await res

            async def evaluate(self, js, *args):
                if "formComp.submit()" in js:
                    pbody = json.dumps({
                        "op": "new_login_pwd",
                        "params": {"account": self._u, "md5pwd": hashlib.md5(self._pw.encode()).hexdigest()},
                    })
                    req = _FakeReq("https://accountmtapi.mobilelegends.com/login", pbody)
                    await self._emit("request", req)
                    await self._emit("response", _FakeResp(req, self._status, self._body))
                    return "OK"
                if "vis" in js and "failed" in js:
                    return {"vis": False, "failed": False}
                return False

            async def wait_for_selector(self, *a, **kw):
                return None

        p_waf502 = _FakePage(502, "<html><body>aliyun waf_nc_block</body></html>")
        k_waf, r_waf = await obv.do_login_via_browser(p_waf502, None, p_waf502._u, p_waf502._pw, wid=0)
        assert k_waf == "WAF" and r_waf.get("message") == "waf_challenge_unsolved"

        p_bad502 = _FakePage(502, "Bad Gateway")
        k_502, r_502 = await obv.do_login_via_browser(p_bad502, None, p_bad502._u, p_bad502._pw, wid=0)
        assert k_502 == "ERR" and r_502.get("message") == "PROXY_HTTP_ERR" and r_502.get("detail") == "HTTP_502"

        # 6. Split retry budget + re-queue handoff across hybrid workers (DI transport/WAF errors never exhaust before cap and re-queue to healthy VPN worker)
        class _Q(asyncio.Queue):
            def __init__(self):
                super().__init__()
                self.pending = 0

            def put_nowait(self, item):
                super().put_nowait(item)
                self.pending += 1

            def task_done(self):
                self.pending = max(0, self.pending - 1)
                super().task_done()

        class _WPage:
            def set_default_timeout(self, ms): pass
            async def goto(self, url, **kw): return None
            async def wait_for_selector(self, *a, **kw): return None
            async def evaluate(self, js, *a): return True if "input[type=\"password\"]" in js else False
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        class _WCtx:
            async def route(self, pat, fn): pass
            async def add_init_script(self, js): pass
            async def new_page(self): return _WPage()
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        class _WBrowser:
            def is_connected(self): return True
            async def new_context(self, **opts): return _WCtx()

        mp = obv._LocalMeteringProxy()
        await mp.start()
        try:
            obv._METER_PROXY = mp
            di_url = mp.register_slot("http://di_u:di_p@gw.dataimpulse.com:823")
            di_px = obv.parse_proxy(di_url)
            vpn_px = obv.parse_proxy("http://v1:vp1@10.0.0.2:20002")
            obv._VPNPOOL_CFG.update({
                "api_url": "http://induk.local:8000/api/v1/agent/vpn",
                "api_token": "tok",
                "api_lease_id": "l-hyb",
                "api_lease_dead": False,
                "proxy_urls": {
                    (di_px["server"], di_px["username"]): di_url,
                    (vpn_px["server"], vpn_px["username"]): "http://v1:vp1@10.0.0.2:20002",
                },
                "dead_proxies": set(),
                "rotating": set(),
                "cooldown": {},
                "tasks": set(),
            })

            # 6a. Interleaved 10 PROXY_HTTP_ERR + 6 waf_challenge_unsolved on single DI worker then INVALID -> succeeds and cleans both retry keys!
            seq_outcomes = (
                [("ERR", {"message": "PROXY_HTTP_ERR"})] * 10
                + [("WAF", {"message": "waf_challenge_unsolved"})] * 6
                + [("INVALID", {"code": 1001, "message": "Error_PasswdError"})]
            )
            di_rot_attempts = [0]

            async def _fake_rot_retry_once(px):
                di_rot_attempts[0] += 1
                # First call returns False -> open_context_and_page must sleep 1.0s and retry once
                return di_rot_attempts[0] != 1

            async def _seq_login(p, ctx, u, pw, wid, **kw):
                return seq_outcomes.pop(0)

            async def _fast_sleep(_s):
                return None

            handled = []

            async def _rec_handle(kind, res_data, u, pw, dec_d, info_res=None):
                handled.append((kind, u, res_data.get("message")))
                return None

            monkeypatch.setattr(obv, "do_login_via_browser", _seq_login)
            monkeypatch.setattr(obv, "_rotate_metered_slot_now", _fake_rot_retry_once)
            monkeypatch.setattr(obv, "handle_result", _rec_handle)
            monkeypatch.setattr(obv, "print_progress", lambda: None)

            orig_sleep = asyncio.sleep
            sleep_calls = []

            async def _spy_sleep(sec):
                sleep_calls.append(sec)
                await orig_sleep(0)

            monkeypatch.setattr(obv.asyncio, "sleep", _spy_sleep)
            q1 = _Q()
            q1.put_nowait(("u_split", "p_split"))
            acct_ret = {}
            err_map = {}
            obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
            await obv.run_worker(
                0, [], q1, _WBrowser(), None,
                base_proxy_info=di_px, proxy_pool=[di_px],
                tabs_per_ctx=1, acct_retries=acct_ret, err_retry_map=err_map,
            )
            assert handled == [("INVALID", "u_split", "Error_PasswdError")]
            assert acct_ret == {} and err_map == {}
            assert 1.0 in sleep_calls  # retried _rotate_metered_slot_now after 1.0s when first attempt returned False

            # 6b. Multi-worker re-queue handoff: w0 (DI) hits PROXY_HTTP_ERR -> re-queues to combo_q BEFORE rotating -> w1 (VPN) picks up and solves!
            w_seen = []

            async def _handoff_login(p, ctx, u, pw, wid, **kw):
                w_seen.append(wid)
                if wid == 0:
                    return "ERR", {"message": "PROXY_HTTP_ERR"}
                return "INVALID", {"code": 1001}

            async def _slow_di_rot(px):
                await orig_sleep(0.12)
                return True

            handled.clear()
            monkeypatch.setattr(obv, "do_login_via_browser", _handoff_login)
            monkeypatch.setattr(obv, "_rotate_metered_slot_now", _slow_di_rot)
            q2 = _Q()
            q2.put_nowait(("u_handoff", "p_handoff"))
            obv._PERF.configure_workers(min_w=2, start_w=2, max_w=2, auto_scale=False)
            await asyncio.gather(
                obv.run_worker(0, [], q2, _WBrowser(), None, base_proxy_info=di_px, proxy_pool=[di_px], tabs_per_ctx=1, acct_retries={}),
                obv.run_worker(1, [], q2, _WBrowser(), None, base_proxy_info=vpn_px, proxy_pool=[vpn_px], tabs_per_ctx=1, acct_retries={}),
            )
            assert 0 in w_seen and 1 in w_seen
            assert handled == [("INVALID", "u_handoff", None)]

            # 7. _LocalMeteringProxy logs/counts upstream CONNECT 407 while preserving status_ln + Connection: close
            async def _up_407(reader, writer):
                try:
                    await reader.readuntil(b"\r\n\r\n")
                    writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    await writer.drain()
                finally:
                    writer.close()

            up_srv = await asyncio.start_server(_up_407, "127.0.0.1", 0)
            up_port = up_srv.sockets[0].getsockname()[1]
            try:
                loc_407 = mp.register_slot(f"http://u:p@127.0.0.1:{up_port}")
                p_407 = obv.parse_proxy(loc_407)
                auth_b = base64.b64encode(f"{p_407['username']}:{p_407['password']}".encode()).decode()
                r, w = await asyncio.open_connection("127.0.0.1", mp.port)
                w.write(
                    f"CONNECT mtacc.mobilelegends.com:443 HTTP/1.1\r\nHost: mtacc.mobilelegends.com:443\r\n"
                    f"Proxy-Authorization: Basic {auth_b}\r\n\r\n".encode()
                )
                await w.drain()
                raw_407 = await r.read(256)
                w.close()
                assert b"407 Proxy Authentication Required" in raw_407
                assert b"Connection: close" in raw_407
                assert getattr(mp, "upstream_407s", 0) >= 1
            finally:
                up_srv.close()
        finally:
            await mp.stop()

    try:
        asyncio.run(_run_all())
    finally:
        obv._METER_PROXY = saved_mp
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(saved_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(saved_fails)
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_WAF_STREAK.update(saved_streak)


def test_metered_cdn_direct_bypass_and_upstream_fallback(monkeypatch):
    for h in (
        "g.alicdn.com",
        "o.alicdn.com",
        "aeis.alicdn.com",
        "d.alicdn.com",
        "laz-g-cdn.alicdn.com",
        "cdn.web.moontontech.com",
    ):
        assert h in obv._METERED_CDN_DIRECT_HOSTS
    for non_direct in (
        "sg-captcha.alicdn.com",
        "cf.aliyun.com",
        "acjs.aliyun.com",
        "ynuf.aliapp.org",
        "mtacc.mobilelegends.com",
        "accountmtapi.mobilelegends.com",
        "mtpassapi.mobilelegends.com",
        "mpass.mobilelegends.com",
    ):
        assert non_direct not in obv._METERED_CDN_DIRECT_HOSTS

    saved_tx = obv.stats.get("bytes_tx")
    saved_rx = obv.stats.get("bytes_rx")
    saved_used = obv.stats.get("bytes_used")

    async def _run():
        upstream_seen = []
        direct_seen = []
        fail_direct = {"flag": False}

        async def _mock_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                upstream_seen.append(head)
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                data = await reader.read(4096)
                if data:
                    writer.write(b"UP:" + data)
                    await writer.drain()
            finally:
                writer.close()

        async def _mock_cdn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                data = await reader.read(4096)
                direct_seen.append(data)
                if data:
                    writer.write(b"CDN:" + data)
                    await writer.drain()
            finally:
                writer.close()

        up_srv = await asyncio.start_server(_mock_up, "127.0.0.1", 0)
        cdn_srv = await asyncio.start_server(_mock_cdn, "127.0.0.1", 0)
        up_port = up_srv.sockets[0].getsockname()[1]
        cdn_port = cdn_srv.sockets[0].getsockname()[1]

        orig_open = asyncio.open_connection

        async def _fake_open(host=None, port=None, **kw):
            if host in ("g.alicdn.com", "o.alicdn.com"):
                if fail_direct["flag"]:
                    raise OSError("direct cdn unreachable")
                assert port == 443
                return await orig_open("127.0.0.1", cdn_port)
            return await orig_open(host, port, **kw)

        monkeypatch.setattr(asyncio, "open_connection", _fake_open)

        mp = obv._LocalMeteringProxy()
        await mp.start()
        try:
            loc = mp.register_slot(f"http://u:p@127.0.0.1:{up_port}")
            parsed = obv.parse_proxy(loc)
            auth = base64.b64encode(f"{parsed['username']}:{parsed['password']}".encode()).decode()

            # 1. Pure static CDN hosts go direct with 0 upstream connects and 0 metered bytes
            for cdn_host, payload in (("g.alicdn.com", b"JS_BUNDLE"), ("o.alicdn.com", b"LOCALE_JSON")):
                r, w = await orig_open("127.0.0.1", mp.port)
                w.write(
                    f"CONNECT {cdn_host}:443 HTTP/1.1\r\nHost: {cdn_host}:443\r\n"
                    f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode()
                )
                await w.drain()
                est = await r.readuntil(b"\r\n\r\n")
                assert b"200 Connection Established" in est
                w.write(payload)
                await w.drain()
                w.write_eof()
                echo = await r.read(4096)
                w.close()
                assert echo == b"CDN:" + payload

            await asyncio.sleep(0.05)
            assert len(direct_seen) == 2
            assert len(upstream_seen) == 0
            assert mp.tx_bytes == 0 and mp.rx_bytes == 0
            assert mp.host_bytes == {}

            # 2. Automatic fallback to DataImpulse upstream if direct open_connection raises OSError
            fail_direct["flag"] = True
            r, w = await orig_open("127.0.0.1", mp.port)
            w.write(
                f"CONNECT g.alicdn.com:443 HTTP/1.1\r\nHost: g.alicdn.com:443\r\n"
                f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode()
            )
            await w.drain()
            est = await r.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in est
            w.write(b"FALLBACK_OK")
            await w.drain()
            w.write_eof()
            echo = await r.read(4096)
            w.close()
            assert echo == b"UP:FALLBACK_OK"

            await asyncio.sleep(0.05)
            assert len(upstream_seen) == 1
            assert b"CONNECT g.alicdn.com:443 HTTP/1.1" in upstream_seen[0]
            assert mp.tx_bytes > 0 and mp.rx_bytes > 0
            assert mp.host_bytes["g.alicdn.com"]["n"] == 1
        finally:
            await mp.stop()
            up_srv.close()
            cdn_srv.close()

    try:
        asyncio.run(_run())
    finally:
        obv.stats["bytes_tx"] = saved_tx
        obv.stats["bytes_rx"] = saved_rx
        obv.stats["bytes_used"] = saved_used


def test_cdp_hotswap_reuses_living_chrome_and_clears_state(monkeypatch):
    saved_mp = obv._METER_PROXY
    saved_pb = obv._PROXY_BRIDGE
    saved_px = obv.PROXY_ENABLED
    saved_pr = obv._USING_PATCHRIGHT
    saved_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}

    async def _run():
        mp = obv._LocalMeteringProxy()
        await mp.start()
        obv._METER_PROXY = mp
        obv._PROXY_BRIDGE = None
        obv.PROXY_ENABLED = True
        obv._USING_PATCHRIGHT = True
        try:
            m_url = mp.register_slot("http://di_u__s_1:p@gw.dataimpulse.com:823")
            m_px = obv.parse_proxy(m_url)
            obv._VPNPOOL_CFG.update({
                "api_url": "http://induk.local:8000/api/v1/agent/vpn",
                "api_token": "tok",
                "api_lease_id": "lease-hs",
                "api_lease_dead": False,
                "rotating": set(),
                "dead_proxies": set(),
                "dead_until": {},
                "cooldown": {},
                "tasks": set(),
            })

            events = []
            launch_cnt = [0]
            close_cnt = [0]
            connected_flag = [True]

            class _HSPage:
                def __init__(self, idx):
                    self.idx = idx
                    self.url = obv.LOGIN_PAGE
                    self._obv_warmed = True
                    self.closed = False
                def is_closed(self): return self.closed
                def set_default_timeout(self, ms): pass
                async def goto(self, url, **kw):
                    events.append(("goto", self.idx, self._obv_warmed))
                async def wait_for_selector(self, *a, **kw): pass
                async def evaluate(self, js, *a):
                    if "localStorage.clear" in js:
                        events.append(("clear_storage", self.idx))
                        return None
                    if "vis" in js and "failed" in js:
                        return {"vis": False, "failed": False}
                    return 'input[type="password"]' in js
                async def unroute_all(self, **kw): pass
                async def close(self):
                    self.closed = True
                    events.append(("close_page", self.idx))

            class _HSCtx:
                def __init__(self):
                    self.pages = [_HSPage(0)]
                    self._next_id = 1
                async def clear_cookies(self):
                    events.append(("clear_cookies",))
                async def add_init_script(self, js): pass
                async def new_page(self):
                    p = _HSPage(self._next_id)
                    self._next_id += 1
                    self.pages.append(p)
                    return p

            class _HSBrowser:
                def __init__(self):
                    self.contexts = [_HSCtx()]
                def is_connected(self): return connected_flag[0]
                async def close(self): pass

            async def _fake_launch(**kw):
                launch_cnt[0] += 1
                cb = _HSBrowser()
                obv._BROWSER_META[cb] = (None, None)
                return cb

            async def _fake_close_cdp(b_obj):
                close_cnt[0] += 1
                obv._BROWSER_META.pop(b_obj, None)

            rot_n = [0]
            async def _fake_rot(px):
                rot_n[0] += 1
                mp.update_slot(px["username"], f"http://di_u__s_{rot_n[0] + 1}:p@gw.dataimpulse.com:823")
                events.append(("rotate_slot", rot_n[0]))
                return True

            waf_once = [False]
            async def _fake_login(p, ctx, u, pw, wid=0, **kw):
                if p.idx == 0 and u == "u_hs1" and not waf_once[0]:
                    waf_once[0] = True
                    await asyncio.sleep(0.03)  # let tab 1 create page 1 before hot-swap triggers
                    return ("WAF", {"message": "waf_ip_blocked"})
                return ("INVALID", {"code": 1001, "message": "Error_PasswdError"})

            monkeypatch.setattr(obv, "launch_browser_smart", _fake_launch)
            monkeypatch.setattr(obv, "_close_cdp_browser", _fake_close_cdp)
            monkeypatch.setattr(obv, "_rotate_metered_slot_now", _fake_rot)
            monkeypatch.setattr(obv, "do_login_via_browser", _fake_login)
            monkeypatch.setattr(obv, "handle_result", lambda *a, **kw: asyncio.sleep(0, result=None))
            monkeypatch.setattr(obv, "print_progress", lambda: None)

            class _Q(asyncio.Queue):
                pending = 0
                def put_nowait(self, item):
                    super().put_nowait(item)
                    self.pending += 1
                def task_done(self):
                    super().task_done()
                    self.pending = max(0, self.pending - 1)

            q = _Q()
            q.put_nowait(("u_hs1", "Pass1234!"))
            q.put_nowait(("u_hs2", "Pass1234!"))
            obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
            await obv.run_worker(
                0, [], q, None, None,
                base_proxy_info=m_px, proxy_pool=[m_px],
                tabs_per_ctx=2, cdp_non_incognito=True,
            )

            # Chrome launched ONCE for worker lifetime (closed only in worker finally), NOT respawned on waf_post_405 rotation
            assert launch_cnt[0] == 1
            assert close_cnt[0] == 1
            assert rot_n[0] == 1
            assert ("close_page", 1) in events
            assert ("clear_cookies",) in events
            assert ("clear_storage", 0) in events
            # Second goto on p0 had _obv_warmed reset to False
            p0_gotos = [e for e in events if e[0] == "goto" and e[1] == 0]
            assert len(p0_gotos) == 2 and p0_gotos[1][2] is False
            assert mp.get_upstream_raw(m_px["username"]) == "http://di_u__s_2:p@gw.dataimpulse.com:823"
        finally:
            await mp.stop()

    try:
        asyncio.run(_run())
    finally:
        obv._METER_PROXY = saved_mp
        obv._PROXY_BRIDGE = saved_pb
        obv.PROXY_ENABLED = saved_px
        obv._USING_PATCHRIGHT = saved_pr
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(saved_cfg)

