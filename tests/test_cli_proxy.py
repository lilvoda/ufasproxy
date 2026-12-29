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
        assert "__s." in res["proxies"][1]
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
