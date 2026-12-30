from pathlib import Path
import asyncio
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cli_proxy as cp  # noqa: E402
import old_browser_vpn as obv  # noqa: E402


def test_cli_proxy_parse_mint_rotate_and_lookup(monkeypatch):
    assert cp.parse_proxy_line("u:p@host.io:7000 # c") == "http://u:p@host.io:7000"
    assert cp.parse_proxy_line("1.2.3.4:1080:u:p", default_scheme="socks5") == "socks5://u:p@1.2.3.4:1080"
    assert cp.parse_proxy_line("u:p:9.9.9.9:8080") == "http://u:p@9.9.9.9:8080"
    assert cp.parse_proxy_line("10.0.0.1:3128") == "http://10.0.0.1:3128"

    pool = cp.LocalProxyPool([
        "http://usr-session-{rand}:pw@gate.example.com:8000",
        "gw.dataimpulse.com:823:u_di:p_di",
        "socks5://1.2.3.4:1080",
    ], lookup_enabled=True)
    # Exclude DataImpulse from lookup-capable proxies
    lk_list = pool.lookup_capable_proxies()
    assert len(lk_list) == 2 and all("dataimpulse" not in x for x in lk_list)

    async def _run():
        sc, res = await pool.handle_call("POST", "/lease", {"count": 3})
        assert sc == 200 and len(res["proxies"]) == 3
        assert res["proxies"][0].startswith("http://usr-session-") and "{rand}" not in res["proxies"][0]
        assert ";sessid." in res["proxies"][1]
        assert res["proxies"][2] == "socks5://1.2.3.4:1080"

        sc_r, res_r = await pool.handle_call("POST", "/rotate", {"proxy": "socks5://1.2.3.4:1080"})
        assert sc_r == 200 and res_r["proxy"] != "socks5://1.2.3.4:1080"

    asyncio.run(_run())


def test_cli_proxy_auto_loop_and_batch_generation(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cp, "BASE_DIR", tmp_path)
    out_batch = tmp_path / "batch.txt"
    n1 = cp.generate_batch_file(out_batch, 10, seen_db=tmp_path / "seen.db")
    assert n1 == 10
    assert len(out_batch.read_text(encoding="utf-8").splitlines()) == 10

    # Verify _install_local_hooks strips web env vars and keeps lookup + release routing in-process
    for attr in ("_load_gw_env", "_induk_lookup_cfg", "_gw_api_call", "_gw_api_call_sync"):
        monkeypatch.setattr(obv, attr, getattr(obv, attr))
    monkeypatch.setenv("INDUK_URL", "https://should-be-cleared.example")
    monkeypatch.setenv("UFASPROXY_URL", "http://1.2.3.4:8080")
    pool = cp.LocalProxyPool(["http://1.2.3.4:8080"], lookup_enabled=True)
    cp._install_local_hooks(pool)
    assert "INDUK_URL" not in cp.os.environ and "UFASPROXY_URL" not in cp.os.environ
    assert obv._induk_lookup_cfg()[0] == cp._LOCAL_API_URL
    rc_rel, body_rel = obv._gw_api_call_sync(cp._LOCAL_API_URL, "local", "POST", "/release", {"lease_id": "local-cli"})
    assert rc_rel == 200 and body_rel.get("ok") is True


def test_cli_proxy_multi_loop_session_and_prompt(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cp, "BASE_DIR", tmp_path)
    monkeypatch.setattr(obv, "_IS_TTY", False)

    # Simulate interactive stdin for Auto-Loop mode (paste proxy -> DONE -> auto -> all -> mode 1 -> batch 10 -> all -> all -> out -> workers/tabs/browsers/headless -> y lookup)
    answers = iter([
        "1",  # paste proxy
        "gw.example.com:8080:user-session-{rand}:pass",
        "",   # empty line finishes proxy paste
        "http",
        "all",
        "1",  # Auto-Loop mode
        "2",  # Local .cli_seen.db
        "100",
        "ID,MY",
        "male",
        str(tmp_path / "out_loop"),
        "2",
        "2",
        "1",
        "y",
        "y",
        "y",  # confirm launch summary
    ])
    monkeypatch.setattr("builtins.input", lambda _p="": next(answers))
    cfg = cp._prompt_config()
    assert cfg["combo_mode"] == "1" and cfg["batch_size"] == 100
    assert cfg["countries"] == ["ID", "MY"] and cfg["gender"] == "male"
    assert cfg["proxies"] == ["http://user-session-{rand}:pass@gw.example.com:8080"]
    assert cfg["lookup"] is True

    # Simulate 2 consecutive Auto-Loop batches where batch #1 leaves zero unchecked and batch #2 stops with ABORTED
    calls: list[list[str]] = []
    bridge_reset_on_loop2 = []

    async def _fake_async_main():
        calls.append(list(cp.sys.argv))
        if len(calls) == 1:
            obv._PROXY_BRIDGE = object()  # ensure _reset_obv_state_for_loop clears it before loop #2
            out_dir = Path(cfg["out_dir"])
            out_dir.mkdir(parents=True, exist_ok=True)
            combos = obv.load_combos(str(tmp_path / ".cli_loop_batch.txt"))
            (out_dir / "invalid.txt").write_text(
                "\n".join(f"{u}:{p}" for u, p in combos) + "\n", encoding="utf-8"
            )
            obv.stats["status"] = "DONE"
        else:
            bridge_reset_on_loop2.append(obv._PROXY_BRIDGE is None)
            obv.stats["status"] = "ABORTED"

    monkeypatch.setattr(obv, "async_main", _fake_async_main)
    monkeypatch.setattr(obv, "_emergency_cleanup", lambda: None)

    orig_sleep = cp.asyncio.sleep
    monkeypatch.setattr(cp.asyncio, "sleep", lambda _s: orig_sleep(0))

    asyncio.run(cp.run_cli_session(cfg))
    assert len(calls) == 2
    assert bridge_reset_on_loop2 == [True]
    assert (tmp_path / ".cli_seen.db").is_file()


def test_cli_proxy_large_file_chunked_streaming(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cp, "BASE_DIR", tmp_path)
    monkeypatch.setattr(cp, "_CHUNK_THRESHOLD_BYTES", 50)

    big_file = tmp_path / "induk_unchecked.txt"
    lines = [f"user{i}:Pass{i}!" for i in range(15)]
    big_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out_dir = tmp_path / "output" / "induk_unchecked"

    cfg = {
        "proxies": ["http://u:p@1.2.3.4:8080"],
        "protocol": "http",
        "region_mode": "all",
        "combo_mode": "2",
        "combo_file": str(big_file),
        "batch_size": 1000,
        "countries": [],
        "gender": "all",
        "out_dir": "",
        "workers": "2",
        "tabs": "2",
        "browsers": "1",
        "headless": True,
        "lookup": False,
    }
    # Force chunk size=6 via _write_unchecked_chunk test and verify Mode 2 streams all lines cleanly
    n1 = cp._write_unchecked_chunk(big_file, tmp_path / ".cli_file_chunk.txt", out_dir, 6)
    assert n1 == 6
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "invalid.txt").write_text("\n".join(lines[:6]) + "\n", encoding="utf-8")
    n2 = cp._write_unchecked_chunk(big_file, tmp_path / ".cli_file_chunk.txt", out_dir, 6)
    assert n2 == 6 and (tmp_path / ".cli_file_chunk.txt").read_text(encoding="utf-8").splitlines()[0] == lines[6]

    batches_seen = []

    async def _fake_run():
        # Consume entire remaining chunk file and mark checked
        c_p = Path(cp.sys.argv[1])
        chunk_lines = c_p.read_text(encoding="utf-8").splitlines()
        batches_seen.append(len(chunk_lines))
        with (out_dir / "invalid.txt").open("a", encoding="utf-8") as fh:
            fh.write("\n".join(chunk_lines) + "\n")
        obv.stats["status"] = "DONE"

    monkeypatch.setattr(obv, "async_main", _fake_run)
    monkeypatch.setattr(obv, "_emergency_cleanup", lambda: None)
    orig_sleep = cp.asyncio.sleep
    monkeypatch.setattr(cp.asyncio, "sleep", lambda _s: orig_sleep(0))

    asyncio.run(cp.run_cli_session(cfg))
    assert batches_seen == [6, 3]
    assert not (tmp_path / ".cli_file_chunk.txt").exists()


def test_cli_proxy_safe_sigint_and_display(monkeypatch):
    # Verify masked display hides passwords
    masked = cp._mask_proxy_display("http://c8e1989c74c7__cr.sg:SecretPass123@gw.dataimpulse.com:823")
    assert "SecretPass123" not in masked and "DataImpulse" in masked and "gw.dataimpulse.com:823" in masked

    # Verify _SafeSigintGuard: 1st SIGINT cancels gracefully, 2nd debounces without raising, 3rd forces cleanup + KeyboardInterrupt
    cleaned = []
    monkeypatch.setattr(obv, "_emergency_cleanup", lambda: cleaned.append(1))
    monkeypatch.setattr(obv, "_cancel_main_loop_gracefully", lambda: True)
    monkeypatch.setattr(obv, "_SIG_COUNT", getattr(obv, "_SIG_COUNT", 0))
    monkeypatch.setitem(obv.stats, "status", obv.stats.get("status", "RUNNING"))
    with cp._SafeSigintGuard() as g:
        g._handle_sigint(cp.signal.SIGINT, None)
        assert g.stop_requested is True and obv.stats["status"] == "ABORTED"
        g._handle_sigint(cp.signal.SIGINT, None)  # 2nd SIGINT debounced cleanly
        assert cleaned == []
        try:
            g._handle_sigint(cp.signal.SIGINT, None)  # 3rd SIGINT forces exit
            assert False, "expected KeyboardInterrupt on 3rd SIGINT"
        except KeyboardInterrupt:
            assert cleaned == [1]


def test_cli_proxy_induk_gen_db_client_security(tmp_path: Path, monkeypatch):
    # 1. Plaintext HTTP rejected for remote hosts, allowed only for loopback/private or explicit override
    try:
        cp.normalize_induk_url("http://panel.example.com:8080")
        assert False, "remote HTTP must be rejected by default"
    except ValueError:
        pass
    assert cp.normalize_induk_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert cp.normalize_induk_url("https://panel.example.com/") == "https://panel.example.com"
    try:
        cp.normalize_induk_url("https://user:pass@panel.example.com")
        assert False, "URL with embedded credentials must be rejected"
    except ValueError:
        pass

    # 2. Token masking & error scrubbing never expose raw gcli token
    secret_tok = "gcli_SuperSecretTokenValue123456789"
    assert secret_tok not in cp._mask_token_display(secret_tok)
    scrubbed = cp._scrub_secret_text(f"Bearer {secret_tok} failed ({secret_tok})", secret_tok)
    assert secret_tok not in scrubbed and "***" in scrubbed

    # 3. generate_batch_file_induk sanitizes combos, deduplicates, and writes atomically
    out_f = tmp_path / "induk_batch.txt"
    calls = []

    def _fake_req(url, token, method, path, payload=None, **_kw):
        calls.append((method, path, payload))
        return {
            "ok": True,
            "seen_total": 1234,
            "combos": [
                "ValidUser01:Pass01",
                "validuser01:DuplicateCase",
                "bad line without colon",
                "inject\nline:Pass99",
                "SecondUser2:Pass02",
            ],
        }

    monkeypatch.setattr(cp, "_induk_gen_request", _fake_req)
    n, seen_tot = cp.generate_batch_file_induk(
        out_f, 2, induk_url="https://panel.example.com", token=secret_tok, countries=["ID"], gender="all"
    )
    assert n == 2 and seen_tot == 1234
    assert out_f.read_text(encoding="utf-8").splitlines() == ["ValidUser01:Pass01", "SecondUser2:Pass02"]
    assert calls[0][1] == "/api/v1/gen/cli/pull"

    # 4. _induk_gen_request advertises gzip and decodes gzipped server payload
    monkeypatch.undo()
    import gzip as _gzip
    import json as _json
    seen_hdrs = {}
    class _GzResp:
        headers = {"Content-Encoding": "gzip"}
        def read(self):
            return _gzip.compress(_json.dumps({"ok": True, "seen_total": 99}).encode("utf-8"))
        def __enter__(self): return self
        def __exit__(self, *a): pass
    class _FakeOpener:
        def open(self, req, timeout=12):
            seen_hdrs.update(dict(req.header_items()))
            return _GzResp()
    monkeypatch.setattr(cp.urllib.request, "build_opener", lambda *a: _FakeOpener())
    res_gz = cp.fetch_induk_gen_status("https://panel.example.com", secret_tok)
    assert seen_hdrs.get("Accept-encoding") == "gzip" and res_gz["seen_total"] == 99


def test_cli_proxy_slot_modes_avoid_sea_cursor_and_info_pool(tmp_path: Path, monkeypatch):
    # 1. Per-proxy slot_modes (non-DI stays 'vpn', DI stays 'dataimpulse', mixed is 'hybrid')
    mix_pool = cp.LocalProxyPool([
        "http://u1:p1@gw.dataimpulse.com:823",
        "http://u2:p2@tprx.example.com:8080",
        "http://u3__cr.jp:p3@gw.dataimpulse.com:823",
    ], region_mode="sea")

    async def _chk_lease():
        sc, d = await mix_pool.handle_call("POST", "/lease", {"count": 3})
        assert sc == 200 and d["mode"] == "hybrid" and d["metered"] is True
        assert d["slot_modes"] == ["dataimpulse", "vpn", "dataimpulse"]
        # SEA injects __cr.<cc> for DI without explicit __cr., preserves explicit __cr.jp
        assert "__cr." in d["proxies"][0] and ";sessid." in d["proxies"][0]
        assert "__cr.jp;sessid." in d["proxies"][2]
        # avoid matches minted URL against raw base via (host, port, base_user)
        rot_pool = cp.LocalProxyPool([
            "http://u1:p1@gw.dataimpulse.com:823",
            "http://u2:p2@gw.dataimpulse.com:823",
        ], region_mode="sea")
        m_a = rot_pool.mint()
        for _ in range(3):
            m_b = rot_pool.mint(avoid=m_a)
            assert cp._proxy_identity(m_b) != cp._proxy_identity(m_a)

    asyncio.run(_chk_lease())

    # 2. O(1) cursor slicing + incremental done cache + fingerprint invalidation
    cp._DONE_CACHE.clear()
    big = tmp_path / "big_combos.txt"
    big.write_text("\n".join(f"acct{i}:Pass{i}!" for i in range(12)) + "\n", encoding="utf-8")
    out_d = tmp_path / "out_cursor"
    chunk_f = tmp_path / ".cli_file_chunk.txt"
    cursor_f = tmp_path / ".cli_file_cursor.json"

    assert cp._write_unchecked_chunk(big, chunk_f, out_d, 4) == 4
    assert cursor_f.is_file()
    out_d.mkdir(parents=True, exist_ok=True)
    (out_d / "invalid.txt").write_text("\n".join(f"acct{i}:Pass{i}!" for i in range(4)) + "\n", encoding="utf-8")
    assert cp._write_unchecked_chunk(big, chunk_f, out_d, 4) == 4
    assert chunk_f.read_text(encoding="utf-8").splitlines()[0] == "acct4:Pass4!"
    # Append 4 more done lines -> incremental tail read updates done set cleanly
    with (out_d / "invalid.txt").open("a", encoding="utf-8") as fh:
        fh.write("\n".join(f"acct{i}:Pass{i}!" for i in range(4, 8)) + "\n")
    assert len(cp._get_done_cached(out_d)) == 8
    # Editing header invalidates cursor fingerprint and resets from byte 0 (skipping 0..7 already done)
    big.write_text("acct99:Pass99!\n" + "\n".join(f"acct{i}:Pass{i}!" for i in range(12)) + "\n", encoding="utf-8")
    assert cp._write_unchecked_chunk(big, chunk_f, out_d, 4) == 4
    assert chunk_f.read_text(encoding="utf-8").splitlines()[0] == "acct99:Pass99!"

    # 3. info.py pipelined 10143/11153 + thread-local GameConnection pool reuse & kick fallback
    import info as _info

    class _FakeSock:
        def __init__(self):
            self.closed = False
        def gettimeout(self):
            return 3.0
        def settimeout(self, _t):
            pass
        def recv(self, _n):
            raise BlockingIOError()

    class _PooledFakeConn(_info.GameConnection):
        resolver_instances = 0
        kick_next = False

        def __init__(self, device_id, device_manager=None):
            super().__init__(device_id, device_manager=device_manager)
            if not str(device_id).startswith("mt-"):
                _PooledFakeConn.resolver_instances += 1
            self._fake_q = []
            self.sent_cmds = []
            self._dead = False

        def connect(self):
            self.socket = _FakeSock()

        def cleanup(self):
            if self.socket is not None:
                self.socket.closed = True
            self.socket = None
            self._dead = True

        def login_to_login_server(self):
            return True

        def get_game_server(self):
            return True

        def connect_to_game_server(self, max_retries=1, deadline=None):
            return True

        def send_data(self, cmd, data):
            self.sent_cmds.append(cmd)
            if cmd == 10207:
                if _PooledFakeConn.kick_next:
                    _PooledFakeConn.kick_next = False
                    self._fake_q.append((20002, None))
                else:
                    self._fake_q.append((10208, {
                        1: [{0: f"{data.get(0)}", 1: {"email": "u@m.com"}}],
                        2: [{0: 15044, 1: 12345, 2: "PooledHero", 3: 55}],
                        13: 0,
                    }))
            elif cmd == 10143:
                self._fake_q.append((10144, {0: 12345, 2: "PooledHero", 3: 55, 6: 80, 9: 30, 10: 15, 20: 100}))
            elif cmd == 11153:
                self._fake_q.append((11154, {0: [{0: 12345, 1: 15044, 2: "PooledHero", 3: 55, 81: 100, 82: 60}]}))

        def recv_data(self):
            return self._fake_q.pop(0) if self._fake_q else (-1, None)

    class _DM:
        devices = ["and_dev_1"]
        def get_next_device(self, exclude_device=None):
            return "and_dev_1"
        def mark_device_failure(self, _d):
            pass

    monkeypatch.setattr(_info, "GameConnection", _PooledFakeConn)
    _info._get_resolver_pool().clear()
    dm = _DM()
    r1 = _info.get_full_upas_info(777, "sess", dm, upas="u1:p1", deadline_s=2.0)
    assert r1 is not None and r1["full_data"]["nick"] == "PooledHero" and _PooledFakeConn.resolver_instances == 1
    # Second lookup reuses pooled connection (resolver_instances stays 1)
    r2 = _info.get_full_upas_info(778, "sess", dm, upas="u2:p2", deadline_s=2.0)
    assert r2 is not None and _PooledFakeConn.resolver_instances == 1
    # Pooled kick (20002) falls back cleanly to a fresh GameConnection
    _PooledFakeConn.kick_next = True
    r3 = _info.get_full_upas_info(779, "sess", dm, upas="u3:p3", deadline_s=2.0)
    assert r3 is not None and _PooledFakeConn.resolver_instances == 2
    _info._get_resolver_pool().clear()


def test_cli_proxy_warm_batch_refill_cb(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cp, "BASE_DIR", tmp_path)
    monkeypatch.setattr(cp, "_CHUNK_THRESHOLD_BYTES", 50)
    cp._DONE_CACHE.clear()

    # 1. Large-file multi-slice warm refill invokes obv.async_main() ONCE across all slices
    big_file = tmp_path / "warm_slices.txt"
    lines = [f"wuser{i}:Wpass{i}!" for i in range(15)]
    big_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out_d = tmp_path / "out_warm_slice"
    # Pre-seed slice #1 (6 items) + cursor so _BATCH_REFILL_CB streams slices #2 (6 items) and #3 (3 items) -> None
    cp._write_unchecked_chunk(big_file, tmp_path / ".cli_file_chunk.txt", out_d, 6)

    slice_cfg = {
        "proxies": ["http://u:p@1.2.3.4:8080"],
        "protocol": "http",
        "region_mode": "all",
        "combo_mode": "2",
        "combo_file": str(big_file),
        "batch_size": 1000,
        "countries": [],
        "gender": "all",
        "out_dir": str(out_d),
        "workers": "2",
        "tabs": "2",
        "browsers": "1",
        "headless": True,
        "lookup": False,
    }
    orig_write = cp._write_unchecked_chunk
    monkeypatch.setattr(cp, "_write_unchecked_chunk", lambda cf, chf, od, _lim, **kw: orig_write(cf, chf, od, 6, **kw))
    monkeypatch.setattr(obv, "_emergency_cleanup", lambda: None)

    slice_batches: list[int] = []
    async_main_calls = [0]

    async def _fake_slice_main():
        async_main_calls[0] += 1
        out_d.mkdir(parents=True, exist_ok=True)
        cur = cp._parse_unchecked_combos(Path(cp.sys.argv[1]), out_d)
        while cur:
            slice_batches.append(len(cur))
            with (out_d / "invalid.txt").open("a", encoding="utf-8") as fh:
                fh.write("\n".join(f"{u}:{p}" for u, p in cur) + "\n")
            cur = await obv._BATCH_REFILL_CB()
        obv.stats["status"] = "DONE"

    monkeypatch.setattr(obv, "async_main", _fake_slice_main)
    asyncio.run(cp.run_cli_session(slice_cfg))
    assert async_main_calls[0] == 1
    assert slice_batches == [6, 6, 3]
    assert obv._BATCH_REFILL_CB is None

    # 2. Auto-Loop warm refill via _BATCH_REFILL_CB runs multiple batches inside ONE obv.async_main() call
    gen_batches = iter([
        [("genA1:PassA1",), ("genA2:PassA2",)],
        [("genB1:PassB1",), ("genB2:PassB2",)],
        [],
    ])
    def _fake_gen(out_f: Path, cnt: int, **_kw):
        rows = [r[0] for r in next(gen_batches, [])]
        out_f.parent.mkdir(parents=True, exist_ok=True)
        out_f.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")
        return len(rows)

    monkeypatch.setattr(cp, "generate_batch_file", _fake_gen)
    loop_out = tmp_path / "out_warm_loop"
    loop_cfg = {**slice_cfg, "combo_mode": "1", "combo_file": "", "out_dir": str(loop_out), "batch_size": 2}
    loop_batches: list[list[str]] = []
    loop_main_calls = [0]

    async def _fake_loop_main():
        loop_main_calls[0] += 1
        loop_out.mkdir(parents=True, exist_ok=True)
        cur = cp._parse_unchecked_combos(Path(cp.sys.argv[1]), loop_out)
        while cur:
            loop_batches.append([u for u, _ in cur])
            with (loop_out / "invalid.txt").open("a", encoding="utf-8") as fh:
                fh.write("\n".join(f"{u}:{p}" for u, p in cur) + "\n")
            cur = await obv._BATCH_REFILL_CB()
        obv.stats["status"] = "DONE"

    monkeypatch.setattr(obv, "async_main", _fake_loop_main)
    asyncio.run(cp.run_cli_session(loop_cfg))
    assert loop_main_calls[0] == 1
    assert loop_batches == [["genA1", "genA2"], ["genB1", "genB2"]]
    assert obv._BATCH_REFILL_CB is None

    # 3. Single-shot small file (<= threshold) leaves _BATCH_REFILL_CB as None and cleans up
    small_f = tmp_path / "small.txt"
    small_f.write_text("sm1:Pass1!\nsm2:Pass2!\n", encoding="utf-8")
    small_refill = []
    async def _fake_small_main():
        small_refill.append(obv._BATCH_REFILL_CB)
        obv.stats["status"] = "DONE"

    monkeypatch.setattr(obv, "async_main", _fake_small_main)
    asyncio.run(cp.run_cli_session({**slice_cfg, "combo_mode": "2", "combo_file": str(small_f)}))
    assert small_refill == [None]
    assert obv._BATCH_REFILL_CB is None


def test_cli_proxy_lookup_mixed_pool_ipv6_and_mode3_outdir(tmp_path: Path, monkeypatch):
    # 1. Exclude custom-host DataImpulse (__ in username), mint cands[idx] in mixed pool, and bracket IPv6 hosts
    di_ipv6 = cp.LocalProxyPool(["http://u_di__cr.sg:p_di@[2001:db8::1]:823"], region_mode="sea")
    assert "@[2001:db8::1]:823" in di_ipv6.mint()
    rand_ipv6 = cp.LocalProxyPool(["http://u-{rand}:p@[2001:db8::2]:8080"], protocol="http", region_mode="sea")
    assert "@[2001:db8::2]:8080" in rand_ipv6.mint()

    mix = cp.LocalProxyPool([
        "http://u_custom__cr.sg:p_di@custom.example.com:823",
        "http://usr-session-{rand}:pw@gate.example.com:8000",
    ], lookup_enabled=True)
    cands = mix.lookup_capable_proxies()
    assert cands == ["http://usr-session-{rand}:pw@gate.example.com:8000"]

    import info as _info_mod
    seen_lk_proxies = []
    monkeypatch.setattr(mix, "_get_dm", lambda: object())
    monkeypatch.setattr(_info_mod, "set_lookup_proxy", lambda px: (seen_lk_proxies.append(px), "")[1])
    monkeypatch.setattr(obv, "get_full_upas_info", lambda guid, sess, dm, upas: {"ok": True, "guid": guid})
    res_lk = mix.run_lookup_sync(12345, "sess_a", "u:p")
    assert res_lk == {"ok": True, "guid": 12345}
    assert len(seen_lk_proxies) == 2 and "{rand}" not in seen_lk_proxies[0] and seen_lk_proxies[0].startswith("http://usr-session-")

    # 2. combo_mode == "3" with empty out_dir uses output/<combo_stem> for BOTH _run_batch and _next_loop_batch_items dedup
    monkeypatch.setattr(cp, "BASE_DIR", tmp_path)
    monkeypatch.setattr(cp, "_CHUNK_THRESHOLD_BYTES", 10_000_000)
    monkeypatch.setattr(obv, "_emergency_cleanup", lambda: None)
    cp._DONE_CACHE.clear()

    combo_f = tmp_path / "my_combo.txt"
    combo_f.write_text("file1:Pass1!\n", encoding="utf-8")
    expected_out = tmp_path / "output" / "my_combo"

    gen_calls = [0]

    def _fake_gen_m3(out_f: Path, _cnt: int, **_kw):
        gen_calls[0] += 1
        out_f.parent.mkdir(parents=True, exist_ok=True)
        if gen_calls[0] == 1:
            # loop1:already_done must be deduplicated against output/my_combo/invalid.txt!
            out_f.write_text("loop1:DonePass1\nloop2:FreshPass2\n", encoding="utf-8")
            return 2
        out_f.write_text("", encoding="utf-8")
        return 0

    monkeypatch.setattr(cp, "generate_batch_file", _fake_gen_m3)
    seen_out_arg = []
    refill_items = []

    async def _fake_m3_main():
        argv = list(cp.sys.argv)
        seen_out_arg.append(argv[argv.index("--out") + 1] if "--out" in argv else "")
        expected_out.mkdir(parents=True, exist_ok=True)
        (expected_out / "invalid.txt").write_text("file1:Pass1!\nloop1:DonePass1\n", encoding="utf-8")
        cp._DONE_CACHE.clear()
        nxt = await obv._BATCH_REFILL_CB()
        refill_items.append(nxt)
        if nxt:
            with (expected_out / "invalid.txt").open("a", encoding="utf-8") as fh:
                fh.write("\n".join(f"{u}:{p}" for u, p in nxt) + "\n")
            cp._DONE_CACHE.clear()
        obv.stats["status"] = "DONE"

    monkeypatch.setattr(obv, "async_main", _fake_m3_main)
    asyncio.run(cp.run_cli_session({
        "proxies": ["http://u:p@1.2.3.4:8080"],
        "protocol": "http",
        "region_mode": "all",
        "combo_mode": "3",
        "combo_file": str(combo_f),
        "batch_size": 100,
        "countries": [],
        "gender": "all",
        "out_dir": "",
        "workers": "2",
        "tabs": "1",
        "browsers": "1",
        "headless": True,
        "lookup": False,
    }))
    assert seen_out_arg == [str(expected_out)]
    assert refill_items == [[("loop2", "FreshPass2")]]
