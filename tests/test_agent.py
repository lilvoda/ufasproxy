import io
import json
import subprocess
import sys
import tarfile
import time
import zipfile
from agent import MuseAgent, _is_pid_alive


def test_reattach_pid_idempotent_cmd_benchmark_and_set_induk(tmp_path):
    env_file = tmp_path / "agent.env"
    env_file.write_text("VPS_ID=vps-1\nINDUK_URL=http://1.1.1.1:8000\nAGENT_TOKEN=t\n")
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    try:
        ag = MuseAgent(
            vps_id="vps-1",
            induk_url="http://1.1.1.1:8000",
            token="t",
            work_dir=str(tmp_path),
            env_file=str(env_file),
            ufasproxy_url="http://168.144.36.170:8080",
        )
        ag.save_active_job(
            {
                "pid": proc.pid,
                "job_id": "job-1",
                "output_dir": str(tmp_path / "out"),
                "status_json": str(tmp_path / "st.json"),
                "offsets": {},
            }
        )
        reattached = ag.load_or_reattach_job()
        assert reattached is not None and reattached["pid"] == proc.pid
        assert ag.mark_cmd_seen("cmd-1") is True
        assert ag.mark_cmd_seen("cmd-1") is False

        bench = ag.run_benchmark(duration_s=0.05)
        assert bench["cpu_cores"] >= 1 and bench["recommended_workers"] >= 1

        cmd_gw = ag._build_checker_cmd("c.txt", "out", "st.json", "rot.trig", {"args": ["--workers=6"]})
        assert "--vpn-api-url" in cmd_gw and "http://168.144.36.170:8080" in cmd_gw
        assert "--induk-host" not in cmd_gw
        assert "--workers=6" in cmd_gw and "auto" not in cmd_gw

        # Explicit sync_vpn overrides ufasproxy_url cleanly to use vpns_assigned + --induk-host
        cmd_sync = ag._build_checker_cmd("c.txt", "out", "st.json", "rot.trig", {"sync_vpn": True, "args": []})
        assert "--vpn-ovpn-dir" in cmd_sync and "--induk-host" in cmd_sync and "--vpn-api-url" not in cmd_sync

        ag.apply_new_induk("https://2.2.2.2:8443")
        assert ag.induk_url == "https://2.2.2.2:8443"
        assert "INDUK_URL=https://2.2.2.2:8443" in env_file.read_text()
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_tail_new_hits_offset_retry_safe(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "hit_valid.txt").write_text("u1:p1|t|1|n|2026-11-25 00:00:00\n", encoding="utf-8")
    ag = MuseAgent(vps_id="vps-1", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(tmp_path))
    batch, next_off = ag.tail_new_hits(str(out), {})
    assert len(batch["VALID"]) == 1
    batch_again, _ = ag.tail_new_hits(str(out), {})
    assert len(batch_again["VALID"]) == 1
    batch_empty, _ = ag.tail_new_hits(str(out), next_off)
    assert batch_empty["VALID"] == []


def test_agent_dead_pid_tar_symlink_and_reap(tmp_path):
    ag = MuseAgent(vps_id="vps-1", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(tmp_path))
    st = tmp_path / "status.json"
    st.write_text(json.dumps({"stats": {"status": "RUNNING", "workers_live": 4, "checked": 10, "total": 10}}))
    ag.active_job = {"pid": 9999999, "job_id": "j1", "status_json": str(st), "output_dir": str(tmp_path), "offsets": {}}
    tel = ag.build_telemetry()
    assert tel["agent_state"] == "IDLE" and tel["progress"]["workers_live"] == 0 and tel["progress"]["status"] == "STOPPED"

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        sym = tarfile.TarInfo("vpns-proton/evil")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
        ok = tarfile.TarInfo("vpns-proton/ok.ovpn")
        data = b"client\n"
        ok.size = len(data)
        tf.addfile(ok, io.BytesIO(data))

    ag._http_request = lambda *a, **kw: buf.getvalue()
    dest = ag._sync_vpn_bundle()
    assert (tmp_path / "vpns_assigned" / "vpns-proton" / "ok.ovpn").is_file()
    assert not (tmp_path / "vpns_assigned" / "vpns-proton" / "evil").exists()
    assert dest.endswith("vpns_assigned")

    ag2 = MuseAgent(vps_id="vps-2", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(tmp_path))
    ag2.proc = subprocess.Popen([sys.executable, "-c", "pass"])
    if sys.platform == "win32":
        import _winapi
        _winapi.WaitForSingleObject(int(ag2.proc._handle), 5000)
    else:
        for _ in range(120):
            if not _is_pid_alive(ag2.proc.pid):
                break
            time.sleep(0.05)
    ag2.active_job = {"pid": ag2.proc.pid, "job_id": "j2", "status_json": "", "output_dir": str(tmp_path), "offsets": {}}
    ag2.build_telemetry()
    assert ag2.proc.returncode is not None
    ok_rot, _ = ag2.execute_command({"type": "ROTATE_VPN", "payload": {}})
    assert ok_rot is False

    # Finished output packaging uploads non-empty files once (including full_info_upas_valid & collector buckets)
    out3 = tmp_path / "out_zip"
    out3.mkdir()
    (out3 / "hit_valid.txt").write_text("u:p|t|1|n|2026\n", encoding="utf-8")
    (out3 / "invalid.txt").write_text("x:y|2026\n", encoding="utf-8")
    (out3 / "hit_2fa.txt").write_text("", encoding="utf-8")
    (out3 / "full_info_upas_valid.txt").write_text("STATUS       : [NOT BANNED]\n", encoding="utf-8")
    (out3 / "full_info_by_collector").mkdir()
    (out3 / "full_info_by_collector" / "08_amateur_collector.txt").write_text("STATUS       : [NOT BANNED]\n", encoding="utf-8")
    uploaded = []
    ag2._http_request_raw = lambda m, p, data=None, content_type="", timeout=15.0: uploaded.append((p, data)) or b"{}"
    ag2.active_job = {"pid": ag2.proc.pid, "job_id": "job_zip_1", "status_json": "", "output_dir": str(out3), "offsets": {}}
    ag2._safe_sync_partial_output()
    assert uploaded and uploaded[0][0] == "/api/v1/agent/output/job_zip_1?partial=1"
    assert ag2.upload_finished_output_sync() is True
    assert ag2.upload_finished_output_sync() is False
    assert len(uploaded) == 2 and uploaded[1][0] == "/api/v1/agent/output/job_zip_1"
    with zipfile.ZipFile(io.BytesIO(uploaded[1][1]), "r") as zf:
        assert set(zf.namelist()) == {
            "hit_valid.txt",
            "invalid.txt",
            "full_info_upas_valid.txt",
            "full_info_by_collector/08_amateur_collector.txt",
        }

    # RESTART must NOT trigger finished output upload for the same job_id
    ag2.active_job = {"pid": ag2.proc.pid, "job_id": "job_restart_1", "status_json": "", "output_dir": str(out3), "offsets": {}, "payload": {"job_id": "job_restart_1"}}
    called_restart = []
    ag2._start_checker = lambda p, upload_prev=True: called_restart.append(upload_prev) or "ok"
    ok_rs, _ = ag2.execute_command({"type": "RESTART", "payload": {}})
    assert ok_rs is True and called_restart == [False]

    # Manual run marker (manual_job.json) is auto-adopted, registered, and reports telemetry
    man_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    try:
        ag3 = MuseAgent(vps_id="vps-3", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(tmp_path / "m"))
        reg_calls = []
        ag3._http_request = lambda m, p, body=None, timeout=15.0: reg_calls.append((p, body)) or b'{"ok":true}'
        man_out = tmp_path / "m" / "output" / "koi"
        man_out.mkdir(parents=True)
        man_stat = tmp_path / "m" / ".agent_state" / "manual_status.json"
        man_stat.write_text(json.dumps({"stats": {"status": "RUNNING", "checked": 3, "total": 10}, "log_tail": ["hit ok"]}))
        (tmp_path / "m" / ".agent_state" / "manual_job.json").write_text(
            json.dumps({
                "pid": man_proc.pid,
                "job_id": "manual_123_ab",
                "output_dir": str(man_out),
                "status_json": str(man_stat),
                "combo_name": "koi",
                "manual": True,
            })
        )
        assert ag3.adopt_manual_job_sync() is True
        assert not (tmp_path / "m" / ".agent_state" / "manual_job.json").exists()
        assert reg_calls and reg_calls[0][0] == "/api/v1/agent/register-job" and reg_calls[0][1]["filename"] == "koi"
        mtel = ag3.build_telemetry()
        assert mtel["agent_state"] == "RUNNING" and mtel["job_id"] == "manual_123_ab" and mtel["progress"]["checked"] == 3
    finally:
        man_proc.terminate()
        man_proc.wait(timeout=5)

    # Whole output/ directory archival collects old + active run folders safely and triggers via COLLECT_OUTPUTS
    arc_root = tmp_path / "arc_ws"
    (arc_root / "output" / "batch_old" / "full_info_by_collector").mkdir(parents=True)
    (arc_root / "output" / "batch_old" / "hit_valid.txt").write_text("a:b|t|1|n|2026\n", encoding="utf-8")
    (arc_root / "output" / "batch_old" / "full_info_by_collector" / "08_amateur_collector.txt").write_text("CARD\n", encoding="utf-8")
    (arc_root / "output" / "batch_new").mkdir(parents=True)
    (arc_root / "output" / "batch_new" / "full_info_upas_valid.txt").write_text("FULL\n", encoding="utf-8")
    (arc_root / "output" / "batch_empty").mkdir(parents=True)
    (arc_root / "output" / "batch_empty" / "hit_valid.txt").write_text("", encoding="utf-8")
    ag4 = MuseAgent(vps_id="vps-4", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(arc_root))
    arc_uploads = []
    ag4._http_request_raw = lambda m, p, data=None, content_type="", timeout=15.0: arc_uploads.append((p, data)) or b"{}"
    assert ag4.collect_all_outputs_sync() is True
    assert arc_uploads and arc_uploads[0][0] == "/api/v1/agent/outputs-archive"
    with zipfile.ZipFile(io.BytesIO(arc_uploads[0][1]), "r") as zf:
        assert set(zf.namelist()) == {
            "batch_old/hit_valid.txt",
            "batch_old/full_info_by_collector/08_amateur_collector.txt",
            "batch_new/full_info_upas_valid.txt",
        }
    ok_col, msg_col = ag4.execute_command({"type": "COLLECT_OUTPUTS", "payload": {}})
    assert ok_col is True and "synced" in msg_col and len(arc_uploads) == 2

    # agent_version handles UTF-8 commit subjects & UPDATE_CODE sets/guards _reload_pending
    git_ws = tmp_path / "git_ws"
    (git_ws / "input").mkdir(parents=True)
    (git_ws / "input" / "a.txt").write_text("u1:p1\n", encoding="utf-8")
    subprocess.run(["git", "init", str(git_ws)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(git_ws), "config", "user.email", "t@t.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(git_ws), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(git_ws), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(git_ws), "commit", "-m", "feat: ui ✓ — ok"], check=True, capture_output=True)
    ag5 = MuseAgent(vps_id="vps-5", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(git_ws))
    assert len(ag5.agent_version["commit"]) == 7 and ag5.agent_version["subject"] == "feat: ui ✓ — ok"
    tel5 = ag5.build_telemetry()
    assert tel5["agent_version"] == ag5.agent_version
    assert tel5["local_inputs"] and tel5["local_inputs"][0]["path"] == "input/a.txt"
    ok_upd_fail, msg_upd_fail = ag5.execute_command({"type": "UPDATE_CODE", "payload": {}})
    assert ok_upd_fail is False and ag5._reload_pending is False and msg_upd_fail

    # RESTART with no prior job returns clean error; START with output_name writes to output/<stem> & STOP->RESTART reuses combo.txt
    ok_none, msg_none = ag5.execute_command({"type": "RESTART", "payload": {}})
    assert ok_none is False and "no previous job" in msg_none
    (git_ws / "old_browser_vpn.py").write_text("import time; time.sleep(10)\n", encoding="utf-8")
    ag5._build_checker_cmd = lambda cp, od, sj, rt, pl: [sys.executable, "-c", "import time; time.sleep(10)"]
    http_gets = []
    ag5._http_request = lambda m, p, body=None, timeout=15.0: (http_gets.append((m, p)) or b"u1:p1\nu2:p2\n")
    ag5._http_request_raw = lambda *a, **kw: b"{}"
    ok_st, _ = ag5.execute_command({"type": "START", "payload": {"job_id": "vps31_1_aa", "output_name": "vps31", "combo_url": "/api/v1/agent/combo/vps31_1_aa/vps-5"}})
    assert ok_st is True and ag5.active_job["output_dir"] == str(git_ws / "output" / "vps31")
    assert len(http_gets) == 1
    # Partial sync also uploads hit_2fa.txt / invalid.txt even before hit_valid.txt exists
    part_posts = []
    ag5._http_request_raw = lambda m, p, data=None, content_type="", timeout=15.0: part_posts.append(p) or b"{}"
    (git_ws / "output" / "vps31" / "hit_2fa.txt").write_text("u1:p1|2fa\n", encoding="utf-8")
    ag5._safe_sync_partial_output()
    assert any(p == "/api/v1/agent/output/vps31_1_aa?partial=1" for p in part_posts)
    ag5.execute_command({"type": "STOP", "payload": {}})
    ok_re, _ = ag5.execute_command({"type": "RESTART", "payload": {}})
    try:
        assert ok_re is True and [m for m, _ in http_gets if m == "GET"] == ["GET"]  # zero extra GET on RESTART
        assert ag5.active_job["output_dir"] == str(git_ws / "output" / "vps31")
    finally:
        ag5._stop_checker_proc()

    # Legacy timestamped folders (output/vps31_<ts>_<hex>/) auto-merge into output/vps31/ for seamless resume
    ag5.execute_command({"type": "STOP", "payload": {}})
    leg1 = git_ws / "output" / "vps31_1795922354_b4f611"
    leg1.mkdir(parents=True)
    (leg1 / "hit_valid.txt").write_text("v1:p1|t|1|n|2026\n", encoding="utf-8")
    (leg1 / "invalid.txt").write_text("bad1:p1|2026\n", encoding="utf-8")
    (git_ws / "output" / "vps31" / "hit_2fa.txt").write_text("u1:p1|2fa\n", encoding="utf-8")
    ok_m, _ = ag5.execute_command({"type": "START", "payload": {"job_id": "vps31_1795999999_abcdef", "output_name": "vps31", "combo_url": "/api/v1/agent/combo/vps31_1795999999_abcdef/vps-5"}})
    try:
        assert ok_m is True and not leg1.exists()
        assert (git_ws / "output" / "vps31" / "hit_valid.txt").read_text(encoding="utf-8").strip() == "v1:p1|t|1|n|2026"
        assert (git_ws / "output" / "vps31" / "invalid.txt").read_text(encoding="utf-8").strip() == "bad1:p1|2026"
        assert (git_ws / "output" / "vps31" / "hit_2fa.txt").read_text(encoding="utf-8").strip() == "u1:p1|2fa"
    finally:
        ag5._stop_checker_proc()


def test_pointer_config_and_set_induk_updates_both_urls(tmp_path, monkeypatch):
    import http.server
    import threading

    env_file = tmp_path / "agent.env"
    env_file.write_text(
        "VPS_ID=vps-9\nINDUK_URL=http://1.1.1.1:8000\nUFASPROXY_URL=http://1.1.1.1:8080\nAGENT_TOKEN=t\n",
        encoding="utf-8",
    )
    tok_file = tmp_path / "token.env"
    tok_file.write_text("UFASPROXY_URL=http://1.1.1.1:8080\nUFASPROXY_TOKEN=gw-secret\n", encoding="utf-8")
    ag = MuseAgent(
        vps_id="vps-9",
        induk_url="http://1.1.1.1:8000",
        token="t",
        work_dir=str(tmp_path),
        env_file=str(env_file),
        ufasproxy_url="http://1.1.1.1:8080",
    )

    class _Ptr(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'\xef\xbb\xbf{"induk_url":"http://9.9.9.9:8000/","ufasproxy_url":"http://8.8.8.8:8080/"}')

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ptr)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg = ag.resolve_pointer_config(f"http://127.0.0.1:{srv.server_port}/ptr.json")
        assert cfg == {"induk_url": "http://9.9.9.9:8000", "ufasproxy_url": "http://8.8.8.8:8080"}
        assert ag.resolve_pointer_url(f"http://127.0.0.1:{srv.server_port}/ptr.json") == "http://9.9.9.9:8000"
    finally:
        srv.shutdown()
        srv.server_close()

    ok, msg = ag.execute_command({
        "type": "SET_INDUK",
        "payload": {"new_induk_url": "http://3.3.3.3:8000/", "new_ufasproxy_url": "http://4.4.4.4:8080/"},
    })
    assert ok is True and "induk=http://3.3.3.3:8000" in msg and "gw=http://4.4.4.4:8080" in msg
    assert ag.induk_url == "http://3.3.3.3:8000" and ag.ufasproxy_url == "http://4.4.4.4:8080"
    env_txt = env_file.read_text(encoding="utf-8")
    assert "INDUK_URL=http://3.3.3.3:8000" in env_txt and "UFASPROXY_URL=http://4.4.4.4:8080" in env_txt
    tok_txt = tok_file.read_text(encoding="utf-8")
    assert "UFASPROXY_URL=http://4.4.4.4:8080" in tok_txt and "UFASPROXY_TOKEN=gw-secret" in tok_txt

    ok_gw_only, _ = ag.execute_command({"type": "SET_INDUK", "payload": {"new_ufasproxy_url": "http://5.5.5.5:8080"}})
    assert ok_gw_only is True and ag.induk_url == "http://3.3.3.3:8000" and ag.ufasproxy_url == "http://5.5.5.5:8080"
    ok_empty, _ = ag.execute_command({"type": "SET_INDUK", "payload": {}})
    assert ok_empty is False
    ok_inj, _ = ag.execute_command({"type": "SET_INDUK", "payload": {"new_induk_url": "http://6.6.6.6:8000\nEVIL=1"}})
    assert ok_inj is False and ag.induk_url == "http://3.3.3.3:8000"
    ok_bad_gw, _ = ag.execute_command({"type": "SET_INDUK", "payload": {"new_ufasproxy_url": "ftp://bad"}})
    assert ok_bad_gw is False and ag.ufasproxy_url == "http://5.5.5.5:8080"

    # CLEAR_OUTPUTS no longer supports mode="valid" ("bersih all valid" removed)
    ok_clr, msg_clr = ag.execute_command({"type": "CLEAR_OUTPUTS", "payload": {"mode": "valid"}})
    assert ok_clr is False and "unsupported" in msg_clr

    # Web File Manager commands: PUT_FILE, RENAME_FILE, DELETE_FILE + path traversal & active-job guards
    ok_put, _ = ag.execute_command({"type": "PUT_FILE", "payload": {"scope": "input", "path": "combo.txt", "content": "a:1\nb:2\n"}})
    assert ok_put is True and (tmp_path / "input" / "combo.txt").read_text(encoding="utf-8") == "a:1\nb:2\n"
    assert any(x["path"] == "input/combo.txt" for x in ag._scan_local_inputs())
    ok_trav, _ = ag.execute_command({"type": "PUT_FILE", "payload": {"scope": "input", "path": "../evil.txt", "content": "x"}})
    assert ok_trav is False and not (tmp_path / "evil.txt").exists()
    ok_ren, _ = ag.execute_command({"type": "RENAME_FILE", "payload": {"scope": "input", "src": "combo.txt", "dst": "renamed.txt"}})
    assert ok_ren is True and (tmp_path / "input" / "renamed.txt").is_file() and not (tmp_path / "input" / "combo.txt").exists()
    out_p = tmp_path / "output" / "b1"
    out_p.mkdir(parents=True)
    (out_p / "hit_valid.txt").write_text("u1:p1\n", encoding="utf-8")
    ok_del_out, _ = ag.execute_command({"type": "DELETE_FILE", "payload": {"scope": "output", "path": "b1/hit_valid.txt"}})
    assert ok_del_out is True and not (out_p / "hit_valid.txt").exists()
    ok_del_in, _ = ag.execute_command({"type": "DELETE_FILE", "payload": {"scope": "input", "path": "renamed.txt"}})
    assert ok_del_in is True and not (tmp_path / "input" / "renamed.txt").exists()


def test_auto_resume_and_crash_log_telemetry(tmp_path):
    ag = MuseAgent(vps_id="vps-r", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(tmp_path))
    jdir = tmp_path / ".agent_state" / "jobs" / "job_r1"
    odir = tmp_path / "output" / "r1"
    jdir.mkdir(parents=True)
    odir.mkdir(parents=True)
    (jdir / "combo.txt").write_text("a:1\nb:2\n", encoding="utf-8")
    (jdir / "checker.log").write_text("\x1b[31m[!] Lease 404 expired\x1b[0m\n", encoding="utf-8")
    st_p = jdir / "status.json"
    st_p.write_text(json.dumps({"stats": {"status": "RUNNING", "checked": 1, "total": 100}}), encoding="utf-8")

    started: list[tuple[bool, int]] = []

    def _fake_start(payload, upload_prev=True, auto_resumes=0):
        started.append((upload_prev, auto_resumes))
        ag.active_job = {
            "pid": 9999999,
            "job_id": payload["job_id"],
            "output_dir": str(odir),
            "status_json": str(st_p),
            "offsets": {},
            "payload": payload,
            "auto_resumes": auto_resumes,
        }
        ag.save_active_job(ag.active_job)
        return "ok"

    ag._start_checker = _fake_start
    ag._http_request = lambda *a, **kw: b"{}"
    ag._http_request_raw = lambda *a, **kw: b"{}"
    ag.save_active_job({
        "pid": 9999999,
        "job_id": "job_r1",
        "output_dir": str(odir),
        "status_json": str(st_p),
        "offsets": {},
        "payload": {"job_id": "job_r1", "output_name": "r1"},
        "auto_resumes": 0,
    })

    # First & second unexpected PID exits auto-resume without uploading premature done output
    assert ag.load_or_reattach_job() is not None and started == [(False, 1)]
    assert ag.load_or_reattach_job() is not None and started == [(False, 1), (False, 2)]

    # Third exit reaches cap (2) -> uploads finished, clears active_job, and keeps crash log in telemetry
    assert ag.load_or_reattach_job() is None
    assert len(started) == 2
    tel = ag.build_telemetry()
    assert "[!] Lease 404 expired" in "\n".join(tel["log_tail"])

    # DONE job must NOT auto-resume even if auto_resumes == 0
    started.clear()
    st_p.write_text(json.dumps({"stats": {"status": "DONE", "checked": 100, "total": 100}}), encoding="utf-8")
    ag.save_active_job({
        "pid": 9999999,
        "job_id": "job_r1",
        "output_dir": str(odir),
        "status_json": str(st_p),
        "offsets": {},
        "payload": {"job_id": "job_r1", "output_name": "r1"},
        "auto_resumes": 0,
    })
    assert ag.load_or_reattach_job() is None and started == []


def test_agent_stop_race_manual_no_auto_resume_and_update_code_noop(tmp_path):
    ag = MuseAgent(vps_id="vps-z", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(tmp_path))
    jdir = tmp_path / ".agent_state" / "jobs" / "job_z"
    odir = tmp_path / "output" / "z"
    jdir.mkdir(parents=True)
    odir.mkdir(parents=True)
    (jdir / "combo.txt").write_text("a:1\n", encoding="utf-8")
    st_p = jdir / "status.json"
    st_p.write_text(json.dumps({"stats": {"status": "RUNNING", "checked": 0, "total": 10}}), encoding="utf-8")

    # Manual jobs must NOT auto-resume even if PID died
    base_job = {
        "pid": 9999999,
        "job_id": "job_z",
        "output_dir": str(odir),
        "status_json": str(st_p),
        "offsets": {},
        "manual": True,
        "payload": {"job_id": "job_z", "output_name": "z"},
        "auto_resumes": 0,
    }
    assert ag._can_auto_resume(base_job)[0] is False

    # stop_requested=True OR active _lifecycle_lock blocks _maybe_auto_resume_dead_job
    ag.active_job = {**base_job, "manual": False, "stop_requested": True}
    assert ag._maybe_auto_resume_dead_job() is False
    ag.active_job["stop_requested"] = False
    with ag._lifecycle_lock:
        assert ag._maybe_auto_resume_dead_job() is False

    # UPDATE_CODE must NOT set _reload_pending when already up to date, and MUST set it on new commit
    remote = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    work = tmp_path / "work"
    subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
    subprocess.run(["git", "clone", str(remote), str(seed)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.email", "t@t.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.name", "Tester"], check=True, capture_output=True)
    (seed / "f.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed), "push", "origin", "HEAD:main"], check=True, capture_output=True)
    subprocess.run(["git", "clone", "-b", "main", str(remote), str(work)], check=True, capture_output=True)

    ag_u = MuseAgent(vps_id="vps-u", induk_url="http://127.0.0.1:8000", token="t", work_dir=str(work))
    ok1, msg1 = ag_u.execute_command({"type": "UPDATE_CODE", "payload": {}})
    assert ok1 is True and ag_u._reload_pending is False and "reloading" not in msg1.lower()

    (seed / "f.txt").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed), "commit", "-am", "v2"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed), "push", "origin", "HEAD:main"], check=True, capture_output=True)
    ok2, msg2 = ag_u.execute_command({"type": "UPDATE_CODE", "payload": {}})
    assert ok2 is True and ag_u._reload_pending is True and "reloading" in msg2.lower()

    # Running agent holding stale commit in RAM must reload even if git pull is Already up to date
    ag_u._reload_pending = False
    ag_u.agent_version = {"commit": "deadbee", "ts": 0, "subject": "stale"}
    ok3, msg3 = ag_u.execute_command({"type": "UPDATE_CODE", "payload": {}})
    assert ok3 is True and ag_u._reload_pending is True and "reloading" in msg3.lower()


def test_agent_http_retry_and_stale_resume_reset(tmp_path, monkeypatch):
    import http.server as _hs
    import threading as _th

    ag = MuseAgent(vps_id="vps-r", induk_url="http://127.0.0.1:1", token="tok", work_dir=str(tmp_path))
    jdir = tmp_path / ".agent_state" / "jobs" / "job_long"
    jdir.mkdir(parents=True)
    (jdir / "combo.txt").write_text("u:p\n", encoding="utf-8")
    # Exhausted auto_resumes=2 resets when job actually ran >= 300s earlier
    can_res, _, eff_res = ag._can_auto_resume({
        "job_id": "job_long",
        "auto_resumes": 2,
        "started_at": time.time() - 360.0,
        "payload": {"job_id": "job_long"},
    })
    assert can_res is True and eff_res == 0

    calls = [0]
    seen_ua: list[str] = []

    class _FlakyHandler(_hs.BaseHTTPRequestHandler):
        def do_GET(self):
            calls[0] += 1
            seen_ua.append(str(self.headers.get("User-Agent") or ""))
            code = 503 if calls[0] == 1 else 200
            body = b"err" if code == 503 else b'{"ok":true}'
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a): pass

    srv = _hs.ThreadingHTTPServer(("127.0.0.1", 0), _FlakyHandler)
    thr = _th.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        monkeypatch.setattr("agent.time.sleep", lambda _s: None)
        ag.induk_url = f"http://127.0.0.1:{srv.server_port}"
        res = ag._http_request_raw("GET", "/ping", timeout=2.0)
        assert res == b'{"ok":true}' and calls[0] == 2
        assert seen_ua == ["ufasproxy-agent/1.0", "ufasproxy-agent/1.0"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_agent_refuses_direct_mode_and_no_proxy_without_allow_direct(tmp_path):
    ag = MuseAgent("vps-direct", "http://induk.test", "tok", str(tmp_path), str(tmp_path / "env"))
    try:
        ag._build_checker_cmd("c.txt", "out", "s.json", "r.trig", {"args": []})
        raise AssertionError("Expected ValueError when no proxy/VPN is configured")
    except ValueError as exc:
        assert "No VPN/proxy gateway" in str(exc)

    ag.ufasproxy_url = "http://1.2.3.4:8080"
    try:
        ag._build_checker_cmd("c.txt", "out", "s.json", "r.trig", {"args": ["--no-proxy"]})
        raise AssertionError("Expected ValueError for --no-proxy without --allow-direct")
    except ValueError as exc:
        assert "--allow-direct" in str(exc)

    cmd = ag._build_checker_cmd("c.txt", "out", "s.json", "r.trig", {"args": []})
    assert "--vpn-api-url" in cmd and "http://1.2.3.4:8080" in cmd


def test_tail_new_hits_truncation_and_cmd_seen_atomic(tmp_path):
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    hv = out_dir / "hit_valid.txt"
    hv.write_text("a:1|tok|1|n|2026\nb:2|tok|2|n|2026\n", encoding="utf-8")
    b1, off1 = MuseAgent.tail_new_hits(str(out_dir), {})
    assert len(b1["VALID"]) == 2
    # Simulate file truncation / smaller replacement
    hv.write_text("c:3|tok|3|n|2026\n", encoding="utf-8")
    b2, off2 = MuseAgent.tail_new_hits(str(out_dir), off1)
    assert b2["VALID"] == ["c:3|tok|3|n|2026"]
    assert off2["hit_valid.txt"] == hv.stat().st_size

    ag = MuseAgent("vps-cmd", "http://127.0.0.1:1", "tok", work_dir=str(tmp_path))
    assert ag.mark_cmd_seen("cmd-1") is True
    assert ag.mark_cmd_seen("cmd-1") is False
    assert not (tmp_path / ".agent_state" / "seen_cmds.json.tmp").exists()


def test_cross_os_env_defaults_os_info_and_venv_resolution(tmp_path, monkeypatch):
    import agent as ag_mod

    st = tmp_path / ".agent_state"
    st.mkdir()
    ef = st / "agent.env"
    ef.write_text('\ufeffVPS_ID="win-1"\nexport INDUK_URL=https://induk.test\nAGENT_TOKEN=tok-1\n', encoding="utf-8")
    (tmp_path / "token.env").write_text("UFASPROXY_URL=http://1.2.3.4:8080\nUFASPROXY_TOKEN=gw-tok\n", encoding="utf-8")
    orig_isfile = ag_mod.os.path.isfile
    monkeypatch.setattr(ag_mod.os.path, "isfile", lambda p: False if str(p) == "/etc/ufasproxy-agent/env" else orig_isfile(p))
    monkeypatch.delenv("UFASPROXY_TOKEN", raising=False)
    env = {"VPS_ID": "override-id"}
    ag_mod.load_agent_env_defaults(str(tmp_path), env)
    assert env["VPS_ID"] == "override-id"
    assert env["INDUK_URL"] == "https://induk.test"
    assert env["AGENT_TOKEN"] == "tok-1"
    assert env["UFASPROXY_URL"] == "http://1.2.3.4:8080"
    assert env["UFASPROXY_TOKEN"] == "gw-tok"
    assert env["ENV_FILE"] == str(ef)

    if ag_mod.os.name == "nt":
        vpy = tmp_path / ".venv_win" / "Scripts" / "python.exe"
    else:
        vpy = tmp_path / ".venv" / "bin" / "python"
    vpy.parent.mkdir(parents=True)
    vpy.write_text("", encoding="utf-8")
    ag = MuseAgent("win-1", "https://induk.test", "tok-1", work_dir=str(tmp_path))
    assert ag._resolve_checker_python() == str(vpy)

    tot_mb, pct = ag_mod._read_mem_mb()
    assert tot_mb >= 256 and 0.0 <= pct <= 100.0
    if ag_mod.os.name == "nt":
        assert ag_mod._read_os_info().startswith("windows-")
        assert ag.read_host_metrics()["cpu_pct"] >= 0.0
    monkeypatch.setattr(ag_mod.os, "name", "posix")
    # POSIX host must ignore Windows .venv_win even if synced
    (tmp_path / ".venv_win" / "Scripts").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".venv_win" / "Scripts" / "python.exe").write_text("", encoding="utf-8")
    assert ".venv_win" not in ag._resolve_checker_python()
    monkeypatch.setenv("UFASPROXY_TERMUX_PROOT", "1")
    monkeypatch.setattr(ag_mod.os.path, "isfile", lambda _p: False)
    assert ag_mod._read_os_info() == "termux-android"


def test_agent_throttle_chunking_resume_cap_and_pending_reconnect(tmp_path):
    ag = MuseAgent("vps-adv", "https://induk.test", "tok", work_dir=str(tmp_path))

    # 1) _can_auto_resume rejects ABORTED and caps lifetime resumes at 5
    st = tmp_path / "status.json"
    st.write_text(json.dumps({"stats": {"status": "ABORTED", "checked": 1, "total": 10}}))
    combo_p = tmp_path / ".agent_state" / "jobs" / "j1" / "combo.txt"
    combo_p.parent.mkdir(parents=True, exist_ok=True)
    combo_p.write_text("u:p\n")
    ok_aborted, _, _ = ag._can_auto_resume(
        {"job_id": "j1", "status_json": str(st), "auto_resumes": 0, "payload": {"job_id": "j1"}}
    )
    assert ok_aborted is False
    st.write_text(json.dumps({"stats": {"status": "STOPPED", "checked": 1, "total": 10}}))
    ok_life, _, _ = ag._can_auto_resume(
        {
            "job_id": "j1",
            "status_json": str(st),
            "auto_resumes": 0,
            "lifetime_resumes": 5,
            "started_at": time.time() - 400,
            "payload": {"job_id": "j1"},
        }
    )
    assert ok_life is False

    # 2) SET_INDUK defers reconnect until after cmd_ack and updates token
    ok_set, _ = ag.execute_command(
        {
            "type": "SET_INDUK",
            "payload": {
                "new_induk_url": "https://induk2.test",
                "new_ufasproxy_url": "http://10.0.0.2:8080",
                "new_ufasproxy_token": "new-gw-tok",
            },
        }
    )
    assert ok_set is True
    assert ag._pending_reconnect is True and ag._reconnect_needed is False
    assert ag.ufasproxy_token == "new-gw-tok"

    # 3) flush_hits_sync chunks >2000 lines and saves VALID offset even if OTP POST fails
    out_d = tmp_path / "out_chunk"
    out_d.mkdir()
    (out_d / "hit_valid.txt").write_text("\n".join(f"u{i}:p|t|1|n|2026" for i in range(2505)) + "\n")
    (out_d / "hit_2fa.txt").write_text("otp1:p\n")
    ag.active_job = {"job_id": "jchunk", "output_dir": str(out_d), "offsets": {}, "payload": {"job_id": "jchunk"}}
    posted = []

    def _fake_http(method, path, body=None, timeout=15.0):
        posted.append((body["hit_type"], len(body["lines"])))
        if body["hit_type"] == "OTP":
            raise RuntimeError("boom")
        return b"{}"

    ag._http_request = _fake_http
    try:
        ag.flush_hits_sync()
        raise AssertionError("Expected OTP failure")
    except RuntimeError:
        pass
    assert posted == [("VALID", 2000), ("VALID", 505), ("OTP", 1)]
    assert ag.active_job["offsets"].get("hit_valid.txt") == (out_d / "hit_valid.txt").stat().st_size
    assert "hit_2fa.txt" not in ag.active_job["offsets"]

    # 4) _safe_sync_partial_output throttles inside 45s window; archive upload caches unchanged mtime/size
    uploads = []
    ag._http_request_raw = lambda m, p, data=None, content_type="", timeout=15.0: uploads.append(p) or b"{}"
    ag._safe_sync_partial_output()
    (out_d / "hit_valid.txt").write_text("extra\n")
    ag._safe_sync_partial_output()
    assert uploads == ["/api/v1/agent/output/jchunk?partial=1"]

    arc_dir = tmp_path / "output" / "batch1"
    arc_dir.mkdir(parents=True)
    (arc_dir / "hit_valid.txt").write_text("v:1\n")
    assert ag.collect_all_outputs_sync() is True
    assert ag.collect_all_outputs_sync() is False
    assert ag.collect_all_outputs_sync(force=True) is True
    assert uploads.count("/api/v1/agent/outputs-archive") == 2

    # 5) RESTORE_OUTPUTS refuses while job PID is alive
    live_p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    try:
        ag.active_job = {"pid": live_p.pid, "job_id": "jrun", "output_dir": str(out_d), "offsets": {}}
        ok_rest, msg_rest = ag.execute_command({"type": "RESTORE_OUTPUTS", "payload": {"restore_url": "https://induk2.test/r.zip"}})
        assert ok_rest is False and "running" in msg_rest
    finally:
        live_p.terminate()
        live_p.wait(timeout=5)


def test_ws_receiver_dispatches_stop_without_waiting_on_slow_command(tmp_path):
    import asyncio
    import threading
    import types

    env_file = tmp_path / "agent.env"
    env_file.write_text("VPS_ID=vps-nb\nINDUK_URL=http://1.1.1.1:8000\nAGENT_TOKEN=t\n")
    ag = MuseAgent(vps_id="vps-nb", induk_url="http://1.1.1.1:8000", token="t", work_dir=str(tmp_path), env_file=str(env_file))

    slow_release = threading.Event()
    done_ev = asyncio.Event() if False else threading.Event()
    ack_order = []
    ws_count = [0]

    def _exec(cmd):
        cid = cmd["cmd_id"]
        if cmd["type"] == "SLOW_OP":
            slow_release.wait(timeout=3.0)
            return True, "slow_done"
        return True, f"fast_{cid}"

    ag.execute_command = _exec
    ag._http_request = lambda *a, **kw: b"[]"

    class _FakeWS:
        def __init__(self):
            self._q = asyncio.Queue()
            ws_count[0] += 1
            if ws_count[0] == 1:
                self._q.put_nowait(json.dumps({"type": "command", "command": {"cmd_id": "c_slow", "type": "SLOW_OP", "payload": {}}}))
                self._q.put_nowait(json.dumps({"type": "command", "command": {"cmd_id": "c_stop", "type": "STOP", "payload": {}}}))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def send(self, raw):
            msg = json.loads(raw)
            if msg.get("type") == "cmd_ack":
                ack_order.append(msg["cmd_id"])
                if msg["cmd_id"] == "c_stop":
                    slow_release.set()
                elif len(ack_order) >= 2:
                    done_ev.set()
                    await self._q.put(None)

        async def close(self):
            await self._q.put(None)

        def __aiter__(self):
            return self

        async def __anext__(self):
            item = await self._q.get()
            if item is None:
                raise StopAsyncIteration
            return item

    fake_ws_mod = types.SimpleNamespace(connect=lambda *a, **kw: _FakeWS())
    prev_ws = sys.modules.get("websockets")
    sys.modules["websockets"] = fake_ws_mod

    async def _drive():
        task = asyncio.create_task(ag.run_forever())
        for _ in range(150):
            if done_ev.is_set():
                break
            await asyncio.sleep(0.02)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    try:
        asyncio.run(_drive())
    finally:
        if prev_ws is not None:
            sys.modules["websockets"] = prev_ws
        else:
            sys.modules.pop("websockets", None)

    assert ack_order == ["c_stop", "c_slow"], f"STOP blocked by SLOW_OP: {ack_order}"


def test_ws_receiver_waits_for_restore_before_start(tmp_path):
    import asyncio
    import threading
    import time
    import types

    env_file = tmp_path / "agent.env"
    env_file.write_text("VPS_ID=vps-ord\nINDUK_URL=http://1.1.1.1:8000\nAGENT_TOKEN=t\n")
    ag = MuseAgent(vps_id="vps-ord", induk_url="http://1.1.1.1:8000", token="t", work_dir=str(tmp_path), env_file=str(env_file))

    events = []
    done_ev = threading.Event()
    ws_count = [0]

    def _exec(cmd):
        ctype = cmd["type"]
        if ctype == "RESTORE_OUTPUTS":
            events.append("restore_start")
            time.sleep(0.08)
            events.append("restore_end")
            return True, "restored"
        if ctype == "START":
            events.append("start_begin")
            return True, "started"
        return True, "ok"

    ag.execute_command = _exec
    ag._http_request = lambda *a, **kw: b"[]"

    class _FakeWS:
        def __init__(self):
            self._q = asyncio.Queue()
            ws_count[0] += 1
            if ws_count[0] == 1:
                self._q.put_nowait(json.dumps({"type": "command", "command": {"cmd_id": "c_res", "type": "RESTORE_OUTPUTS", "payload": {}}}))
                self._q.put_nowait(json.dumps({"type": "command", "command": {"cmd_id": "c_st", "type": "START", "payload": {}}}))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def send(self, raw):
            msg = json.loads(raw)
            if msg.get("type") == "cmd_ack":
                events.append(f"ack_{msg['cmd_id']}")
                if msg["cmd_id"] == "c_st":
                    done_ev.set()
                    await self._q.put(None)

        async def close(self):
            await self._q.put(None)

        def __aiter__(self):
            return self

        async def __anext__(self):
            item = await self._q.get()
            if item is None:
                raise StopAsyncIteration
            return item

    fake_ws_mod = types.SimpleNamespace(connect=lambda *a, **kw: _FakeWS())
    prev_ws = sys.modules.get("websockets")
    sys.modules["websockets"] = fake_ws_mod

    async def _drive():
        task = asyncio.create_task(ag.run_forever())
        for _ in range(150):
            if done_ev.is_set():
                break
            await asyncio.sleep(0.02)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    try:
        asyncio.run(_drive())
    finally:
        if prev_ws is not None:
            sys.modules["websockets"] = prev_ws
        else:
            sys.modules.pop("websockets", None)

    assert done_ev.is_set()
    assert events.index("restore_end") < events.index("start_begin"), f"START raced RESTORE_OUTPUTS: {events}"
    assert events.index("ack_c_res") < events.index("start_begin"), f"START began before RESTORE ack: {events}"


def test_agent_do_rpc_allowlist_and_relay(tmp_path, monkeypatch):
    import io
    import urllib.request

    env_file = tmp_path / "agent.env"
    env_file.write_text("VPS_ID=omah\nINDUK_URL=http://1.1.1.1:8000\nAGENT_TOKEN=t\n")
    ag = MuseAgent(vps_id="omah", induk_url="http://1.1.1.1:8000", token="t", work_dir=str(tmp_path), env_file=str(env_file))

    posted: list[tuple[str, dict]] = []
    ag._http_request = lambda method, url, payload, timeout=15.0: posted.append((url, payload)) or b"{}"

    # Reject disallowed method, path traversal, and unknown cloud provider
    ag._run_do_rpc_sync({"upload_url": "/api/v1/agent/do-rpc/r1", "method": "DELETE", "path": "/droplets/1", "token": "dop_v1_abcdefghij"})
    ag._run_do_rpc_sync({"upload_url": "/api/v1/agent/do-rpc/r2", "method": "GET", "path": "/../../etc/passwd", "token": "dop_v1_abcdefghij"})
    ag._run_do_rpc_sync({"upload_url": "/api/v1/agent/do-rpc/r2b", "method": "GET", "path": "/account", "provider": "evil", "token": "dop_v1_abcdefghij"})
    assert len(posted) == 3
    assert posted[0][1]["status"] == 400
    assert posted[1][1]["status"] == 400
    assert posted[2][1]["status"] == 400

    # Valid GET /account relays back cleanly (DO default and Linode)
    class _FakeResp(io.BytesIO):
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    seen_urls: list[str] = []

    def _fake_urlopen(req, timeout=25.0):
        seen_urls.append(req.full_url)
        return _FakeResp(b'{"account":{"email":"pc@example.com","status":"active","droplet_limit":10}}')

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    ag._run_do_rpc_sync({"upload_url": "/api/v1/agent/do-rpc/r3", "method": "GET", "path": "/account", "token": "dop_v1_abcdefghij"})
    ag._run_do_rpc_sync({"upload_url": "/api/v1/agent/do-rpc/r4", "method": "GET", "path": "/account", "provider": "linode", "token": "linode_tok_abcdefghij"})
    assert seen_urls == [
        "https://api.digitalocean.com/v2/account",
        "https://api.linode.com/v4/account",
    ]
    assert posted[3] == (
        "/api/v1/agent/do-rpc/r3",
        {"status": 200, "data": {"account": {"email": "pc@example.com", "status": "active", "droplet_limit": 10}}},
    )
    assert posted[4][0] == "/api/v1/agent/do-rpc/r4"
    assert posted[4][1]["status"] == 200


def test_auto_resume_allows_vpn_lease_lost_and_blocks_aborted(tmp_path):
    import json
    from pathlib import Path

    ag = MuseAgent(vps_id="v1", induk_url="http://127.0.0.1:8000", token="tok", work_dir=str(tmp_path))
    jdir = Path(ag.state_dir) / "jobs" / "j_lease"
    jdir.mkdir(parents=True)
    (jdir / "combo.txt").write_text("u1:p1\n", encoding="utf-8")
    st_f = jdir / "status.json"

    st_f.write_text(json.dumps({"stats": {"status": "VPN_LEASE_LOST", "total": 10, "checked": 2}}), encoding="utf-8")
    job = {
        "payload": {"job_id": "j_lease"},
        "status_json": str(st_f),
        "auto_resumes": 3,
        "lifetime_resumes": 6,
        "started_at": time.time(),
    }
    ok, payload, prev = ag._can_auto_resume(job)
    assert ok is True and payload == {"job_id": "j_lease"} and prev == 3

    st_f.write_text(json.dumps({"stats": {"status": "ABORTED", "total": 10, "checked": 2}}), encoding="utf-8")
    ok_ab, _, _ = ag._can_auto_resume(job)
    assert ok_ab is False

    # Normal crash still respects lower cap (2/5)
    st_f.write_text(json.dumps({"stats": {"status": "CRASHED", "total": 10, "checked": 2}}), encoding="utf-8")
    ok_cr, _, _ = ag._can_auto_resume(job)
    assert ok_cr is False


def test_agent_induk_vpn_token_fallback_and_pointer_repoint(tmp_path, monkeypatch):
    import asyncio as _asyncio

    env_file = tmp_path / "agent.env"
    env_file.write_text("VPS_ID=v1\nINDUK_URL=http://1.1.1.1:8000\nAGENT_TOKEN=ag-tok-123\nUFASPROXY_TOKEN=old-gw-tok\n", encoding="utf-8")
    monkeypatch.delenv("UFASPROXY_TOKEN", raising=False)

    ag = MuseAgent(
        vps_id="v1",
        induk_url="http://1.1.1.1:8000",
        token="ag-tok-123",
        work_dir=str(tmp_path),
        env_file=str(env_file),
        ufasproxy_url="https://induk.example/api/v1/agent/vpn",
        ufasproxy_token="",
    )
    assert ag.ufasproxy_token == "ag-tok-123"

    # Repointing from standalone gateway to Induk /api/v1/agent/vpn via pointer.json switches token to self.token
    ag.ufasproxy_url = "http://old-gw:8080"
    ag.ufasproxy_token = "old-gw-tok"
    ag.pointer_url = "https://ptr.example/pointer.json"
    monkeypatch.setattr(ag, "resolve_pointer_config", lambda _u: {"ufasproxy_url": "https://induk2.example/api/v1/agent/vpn"})

    async def _drive_repoint():
        cfg = await _asyncio.to_thread(ag.resolve_pointer_config, ag.pointer_url)
        if cfg.get("ufasproxy_url") and cfg["ufasproxy_url"] != ag.ufasproxy_url:
            new_gw_tok = ag.token if ag._is_induk_vpn_url(cfg["ufasproxy_url"]) else ""
            await _asyncio.to_thread(ag.apply_new_ufasproxy, cfg["ufasproxy_url"], new_gw_tok)

    _asyncio.run(_drive_repoint())
    assert ag.ufasproxy_url == "https://induk2.example/api/v1/agent/vpn"
    assert ag.ufasproxy_token == "ag-tok-123"
    assert "UFASPROXY_TOKEN=ag-tok-123" in env_file.read_text(encoding="utf-8")


def test_agent_transient_resume_failure_and_quota_exceeded_preserved(tmp_path, monkeypatch):
    ag = MuseAgent(vps_id="v1", induk_url="http://127.0.0.1:8000", token="tok", work_dir=str(tmp_path))
    jdir = tmp_path / ".agent_state" / "jobs" / "j_tr"
    odir = tmp_path / "output" / "j_tr"
    jdir.mkdir(parents=True)
    odir.mkdir(parents=True)
    (jdir / "combo.txt").write_text("u1:p1\n", encoding="utf-8")
    st_f = jdir / "status.json"
    st_f.write_text(json.dumps({"stats": {"status": "STOPPED", "total": 10, "checked": 1}}), encoding="utf-8")

    job = {
        "pid": 9999999,
        "job_id": "j_tr",
        "output_dir": str(odir),
        "status_json": str(st_f),
        "offsets": {},
        "auto_resumes": 0,
        "lifetime_resumes": 0,
        "started_at": time.time(),
        "payload": {"job_id": "j_tr"},
    }
    ag.save_active_job(job)

    uploaded = []
    monkeypatch.setattr(ag, "flush_hits_sync", lambda: None)
    monkeypatch.setattr(ag, "upload_finished_output_sync", lambda force=False: uploaded.append(force) or True)
    monkeypatch.setattr(ag, "_start_checker", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("network down")))

    # Transient _start_checker error must NOT clear active_job, upload output, or burn auto_resumes
    reattached = ag.load_or_reattach_job()
    assert reattached is not None and reattached["job_id"] == "j_tr"
    assert ag.active_job is not None and ag.active_job["auto_resumes"] == 0
    assert uploaded == []
    assert (tmp_path / ".agent_state" / "active_job.json").is_file()

    # Quota exceeded at startup must preserve active_job so build_telemetry() reports QUOTA_EXCEEDED
    st_f.write_text(json.dumps({"stats": {"status": "QUOTA_EXCEEDED", "exit_reason": "quota_exceeded", "total": 10, "checked": 1}}), encoding="utf-8")
    reattached_q = ag.load_or_reattach_job()
    assert reattached_q is not None and ag.active_job is not None
    tel = ag.build_telemetry()
    assert tel["agent_state"] == "IDLE"
    assert tel["progress"]["status"] == "QUOTA_EXCEEDED"
    assert tel["progress"]["exit_reason"] == "quota_exceeded"

    # Non-resumable DONE completion still uploads output and clears active_job
    uploaded.clear()
    st_f.write_text(json.dumps({"stats": {"status": "DONE", "total": 10, "checked": 10}}), encoding="utf-8")
    reattached_d = ag.load_or_reattach_job()
    assert reattached_d is None and ag.active_job is None and uploaded == [True]


def test_agent_bugfixes_token_env_pointer_cooldown_and_ufp_version(tmp_path, monkeypatch):
    import agent as ag_mod

    # 1. load_agent_env_defaults skips token.env UFASPROXY_TOKEN when UFASPROXY_URL targets /api/v1/agent/vpn
    st = tmp_path / ".agent_state"
    st.mkdir()
    (st / "agent.env").write_text(
        "VPS_ID=w-1\nINDUK_URL=https://induk.example\nAGENT_TOKEN=ag-secret\n"
        "UFASPROXY_URL=https://induk.example/api/v1/agent/vpn\n",
        encoding="utf-8",
    )
    (tmp_path / "token.env").write_text("UFASPROXY_URL=http://1.2.3.4:8080\nUFASPROXY_TOKEN=stale-gw-tok\n", encoding="utf-8")
    orig_isfile = ag_mod.os.path.isfile
    monkeypatch.setattr(ag_mod.os.path, "isfile", lambda p: False if str(p) == "/etc/ufasproxy-agent/env" else orig_isfile(p))
    monkeypatch.delenv("UFASPROXY_TOKEN", raising=False)
    env = ag_mod.load_agent_env_defaults(str(tmp_path), {})
    assert env["UFASPROXY_URL"] == "https://induk.example/api/v1/agent/vpn"
    assert "UFASPROXY_TOKEN" not in env
    ag = MuseAgent(
        vps_id=env["VPS_ID"],
        induk_url=env["INDUK_URL"],
        token=env["AGENT_TOKEN"],
        work_dir=str(tmp_path),
        ufasproxy_url=env["UFASPROXY_URL"],
        ufasproxy_token=env.get("UFASPROXY_TOKEN", ""),
    )
    assert ag.ufasproxy_token == "ag-secret"

    # 2. resolve_pointer_config uses timeout=4, sets 120s cooldown on error, and resets on success
    seen_calls = []
    fail_mode = {"fail": True}
    class _FakeResp:
        def __init__(self, body: bytes):
            self._b = body
        def read(self, _n=-1):
            return self._b
        def __enter__(self): return self
        def __exit__(self, *a): return False
    def _fake_urlopen(req, timeout=None):
        seen_calls.append(timeout)
        if fail_mode["fail"]:
            raise OSError("network unreachable")
        return _FakeResp(b'{"induk_url":"https://induk2.example/"}')
    monkeypatch.setattr(ag_mod.urllib.request, "urlopen", _fake_urlopen)
    assert ag.resolve_pointer_config("https://raw.githubusercontent.com/u/r/main/ptr.json") == {}
    assert seen_calls == [4]
    assert ag._pointer_fail_until > ag_mod.time.monotonic()
    # Second call during cooldown skips urlopen completely
    assert ag.resolve_pointer_config("https://raw.githubusercontent.com/u/r/main/ptr.json") == {}
    assert seen_calls == [4]
    # After cooldown expires, success resets _pointer_fail_until
    ag._pointer_fail_until = 0.0
    fail_mode["fail"] = False
    assert ag.resolve_pointer_config("https://raw.githubusercontent.com/u/r/main/ptr.json") == {"induk_url": "https://induk2.example"}
    assert seen_calls == [4, 4]
    assert ag._pointer_fail_until == 0.0

    # 3. _read_git_version falls back to .ufp_version when git fails or returns unknown
    ver_dir = tmp_path / "sftp_worker"
    ver_dir.mkdir()
    (ver_dir / ".ufp_version").write_text(
        json.dumps({"commit": "abc1234", "ts": 1700000000, "subject": "sftp release", "track": "client"}),
        encoding="utf-8",
    )
    class _FailGit:
        returncode = 128
        stdout = ""
    monkeypatch.setattr(ag_mod.subprocess, "run", lambda *a, **kw: _FailGit())
    assert ag_mod._read_git_version(str(ver_dir)) == {
        "commit": "abc1234",
        "ts": 1700000000,
        "subject": "sftp release",
        "track": "client",
    }
    class _UnknownGit:
        returncode = 0
        stdout = "unknown|0|"
    monkeypatch.setattr(ag_mod.subprocess, "run", lambda *a, **kw: _UnknownGit())
    assert ag_mod._read_git_version(str(ver_dir))["commit"] == "abc1234"


def test_ensure_win_chrome_deps_installs_missing_patchright_and_caches(tmp_path, monkeypatch):
    import agent as ag_mod

    ag = ag_mod.MuseAgent("win-test", "http://127.0.0.1:8000", "tok", work_dir=str(tmp_path))
    monkeypatch.setattr(ag_mod.os, "name", "nt")
    monkeypatch.setattr(ag, "_resolve_checker_python", lambda: "py312.exe")
    browser_ok = {"v": False}
    monkeypatch.setattr(ag, "_has_win_browser", lambda: browser_ok["v"])
    has_pr = {"v": False}
    cmds = []

    class _Res:
        def __init__(self, rc):
            self.returncode = rc

    def _fake_run(cmd, **kw):
        cmds.append(cmd)
        if cmd[:2] == ["py312.exe", "-c"]:
            return _Res(0 if has_pr["v"] else 1)
        if cmd[:4] == ["py312.exe", "-m", "pip", "install"]:
            has_pr["v"] = True
            return _Res(0)
        if cmd[:4] == ["py312.exe", "-m", "patchright", "install"]:
            browser_ok["v"] = True
            return _Res(0)
        return _Res(1)

    monkeypatch.setattr(ag_mod.subprocess, "run", _fake_run)
    ag._ensure_win_chrome_deps()
    assert ag._win_deps_ok is True
    assert any(c[:4] == ["py312.exe", "-m", "pip", "install"] for c in cmds)
    assert any(c[:4] == ["py312.exe", "-m", "patchright", "install"] for c in cmds)
    n_calls = len(cmds)
    ag._ensure_win_chrome_deps()
    assert len(cmds) == n_calls


def test_update_code_bootstraps_git_when_sftp_deployed_without_git(tmp_path, monkeypatch):
    import agent as ag_mod

    src = tmp_path / "src_repo"
    bare = tmp_path / "bare.git"
    src.mkdir()
    (src / "agent.py").write_text("# v2\n", encoding="utf-8")
    subprocess.run(["git", "init", "-b", "main", str(src)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(src), "config", "user.email", "t@t.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(src), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(src), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(src), "commit", "-m", "v2"], check=True, capture_output=True)
    subprocess.run(["git", "clone", "--bare", str(src), str(bare)], check=True, capture_output=True)

    sftp_ws = tmp_path / "sftp_ws"
    sftp_ws.mkdir()
    (sftp_ws / "agent.py").write_text("# old_sftp\n", encoding="utf-8")
    (sftp_ws / "token.env").write_text("KEEP=1\n", encoding="utf-8")
    (sftp_ws / ".ufp_version").write_text('{"commit":"be61271","ts":1,"subject":"old","track":"sftp"}', encoding="utf-8")

    ag = ag_mod.MuseAgent("vps-sftp", "http://127.0.0.1:8000", "tok", work_dir=str(sftp_ws))
    monkeypatch.setenv("UFASPROXY_REPO_URL", str(bare))
    ok, msg = ag.execute_command({"type": "UPDATE_CODE", "payload": {}})
    assert ok is True, msg
    assert ag._reload_pending is True
    assert (sftp_ws / ".git").is_dir()
    assert (sftp_ws / "agent.py").read_text(encoding="utf-8") == "# v2\n"
    assert (sftp_ws / "token.env").read_text(encoding="utf-8") == "KEEP=1\n"
    assert not (sftp_ws / ".ufp_version").exists()


def test_provisioner_skips_sftp_code_tar_by_default(monkeypatch):
    import asyncio
    import types
    import induk.provisioner as prov

    monkeypatch.delenv("UFASPROXY_SFTP_DEPLOY", raising=False)
    packed = []
    monkeypatch.setattr(prov, "_pack_sftp_code_tar", lambda *a: packed.append(a) or "should_not_exist.tar.gz")
    monkeypatch.setattr(prov, "_verify_ssh_host", lambda *a, **kw: asyncio.sleep(0, result=("ubuntu-22.04", {})))

    async def _prep(*a, **kw):
        return {}, "1.2.3.4", "root", 22

    monkeypatch.setattr(prov, "_prepare_ssh_conn_kw", _prep)
    sftp_puts = []

    class _Proc:
        stdout = None
        async def wait(self):
            return types.SimpleNamespace(exit_status=0)

    class _AsyncStdout:
        def __aiter__(self):
            return self
        async def __anext__(self):
            raise StopAsyncIteration

    class _FakeSftp:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def put(self, *a): sftp_puts.append(a)
        async def chmod(self, *a): pass

    class _FakeConn:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        def start_sftp_client(self): return _FakeSftp()
        async def create_process(self, cmd, input=None, stderr=None):
            p = _Proc()
            p.stdout = _AsyncStdout()
            return p

    monkeypatch.setattr(prov, "_ssh_connect_with_retry", lambda *a, **kw: asyncio.sleep(0, result=_FakeConn()))
    monkeypatch.setitem(sys.modules, "asyncssh", types.SimpleNamespace(STDOUT=-1))
    res = asyncio.run(prov.provision_via_ssh("1.2.3.4", 22, "root", "pw", None, "vps-1", "tok", "http://induk.example"))
    assert res == {"os_info": "ubuntu-22.04"}
    assert packed == []
    assert sftp_puts == []


def test_run_benchmark_caps_linux_4c_to_3_workers(tmp_path, monkeypatch):
    import agent as _agent

    ag = MuseAgent("vps-1", "http://127.0.0.1:8000", "tok", work_dir=str(tmp_path))
    monkeypatch.setattr(_agent.os, "cpu_count", lambda: 4)
    monkeypatch.setattr(_agent, "_read_mem_mb", lambda: (7937, 15.0))
    monkeypatch.setattr(_agent.os, "name", "posix")
    res_lin = ag.run_benchmark(duration_s=0.03)
    assert res_lin["recommended_workers"] == 3

    monkeypatch.setattr(_agent.os, "name", "nt")
    monkeypatch.setattr(_agent.os, "cpu_count", lambda: 6)
    monkeypatch.setattr(_agent, "_read_mem_mb", lambda: (16313, 30.0))
    res_win = ag.run_benchmark(duration_s=0.03)
    assert res_win["recommended_workers"] >= 6


