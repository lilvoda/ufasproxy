import io
import zipfile
from fastapi.testclient import TestClient
import induk.app as app_mod
from induk.app import create_app


def test_static_ui_and_full_dispatch_hit_flow(tmp_path):
    (tmp_path / "vpns-proton").mkdir()
    (tmp_path / "vpns-proton" / "p1.ovpn").write_text("client\n")
    (tmp_path / "vpns-proton" / "auth.txt").write_text("u\np\n")

    app = create_app(db_path=str(tmp_path / "induk.db"), api_key="k", data_dir=str(tmp_path), repo_dir=str(tmp_path))
    with TestClient(app) as client:
        html = client.get("/").text
        assert 'id="auto-loop-card"' in html and 'id="sec-run"' not in html and 'id="gen-card"' not in html
        assert "backup-btn" in html and "restore-btn" in html and "restore-file" in html
        assert "download-zip-btn" not in html and "send-tg-btn" not in html
        assert "sec-tiers" not in html and "tier-total-note" not in html and "col-tbody" not in html
        assert "gw-providers" in html and "gw-leases" in html
        assert "prov-induk-url" not in html and "prov-ptr-url" not in html
        assert "smart-panel" not in html and "Rotate VPN" not in html
        assert client.get("/static/app.js").status_code == 200
        assert client.get("/static/styles.css").status_code == 200
        hdr = {"X-API-Key": "k"}
        assert client.get("/api/v1/vpn/gateway", headers=hdr).status_code == 200
        tok = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]

        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {tok}"}) as ws:
            disp = client.post(
                "/api/v1/jobs/dispatch",
                json={
                    "vps_ids": ["vps-1"],
                    "mode": "split",
                    "combo_text": "u1:p1\nu2:p2",
                    "workers": "auto",
                    "two_tab": False,
                    "filename": "arch1.txt",
                    "args": [],
                },
                headers=hdr,
            )
            assert disp.status_code == 200
            job_id = disp.json()["job_id"]
            start_cmd = ws.receive_json()["command"]
            assert start_cmd["type"] == "START"
            assert "--no-two-tab" in start_cmd["payload"]["args"]
            assert "--workers" in start_cmd["payload"]["args"] and "auto" in start_cmd["payload"]["args"]
            assert "u1:p1" in client.get(f"/api/v1/agent/combo/{job_id}/vps-1", headers={"Authorization": f"Bearer {tok}"}).text
            assert (
                client.post(
                    "/api/v1/agent/hits",
                    json={"job_id": job_id, "hit_type": "VALID", "lines": ["u1:p1|tok|1|Hero|2026-11-25 00:00:00"]},
                    headers={"Authorization": f"Bearer {tok}"},
                ).json()["inserted"]
                == 1
            )

        assert "u1:p1|tok" in client.get(f"/api/v1/results/{job_id}?hit_type=VALID&format=txt", headers=hdr).text


def test_job_output_zip_and_telegram_auto_and_manual_send(tmp_path, monkeypatch):
    tg_calls = []

    def _fake_tg(tok, chat, fn, data, cap):
        tg_calls.append((tok, chat, fn, data, cap))
        return {"ok": True}

    monkeypatch.setattr(app_mod, "_send_telegram_zip_sync", _fake_tg)
    app = create_app(
        db_path=str(tmp_path / "z.db"),
        api_key="k",
        data_dir=str(tmp_path),
        repo_dir=str(tmp_path),
        tg_token="bot-tok",
        tg_chat_id="chat-1",
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        tok = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        disp = client.post(
            "/api/v1/jobs/dispatch",
            json={
                "vps_ids": ["vps-1"],
                "combo_text": "u1:p1\nu2:p2",
                "workers": "6",
                "two_tab": True,
                "filename": "koi_batch.txt",
            },
            headers=hdr,
        )
        assert disp.status_code == 200
        job_id = disp.json()["job_id"]

        # Disallowed path inside output zip rejected
        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zf:
            zf.writestr("../evil.txt", "x")
        assert (
            client.post(
                f"/api/v1/agent/output/{job_id}",
                content=bad_buf.getvalue(),
                headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/zip"},
            ).status_code
            == 400
        )

        # Valid output zip NEVER auto-sends Telegram; only manual /telegram endpoint sends
        ok_buf = io.BytesIO()
        with zipfile.ZipFile(ok_buf, "w") as zf:
            zf.writestr("hit_valid.txt", "u1:p1|tok|1|Hero|2026-11-28 00:00:00\n")
            zf.writestr("invalid.txt", "u2:p2|2026-11-28 00:00:00\n")
        up = client.post(
            f"/api/v1/agent/output/{job_id}",
            content=ok_buf.getvalue(),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/zip"},
        )
        assert up.status_code == 200 and up.json()["tg_auto_sent"] is False
        assert len(tg_calls) == 0

        # Download zip returns merged results + summary.txt
        zres = client.get(f"/api/v1/results/{job_id}/zip", headers=hdr)
        assert zres.status_code == 200
        with zipfile.ZipFile(io.BytesIO(zres.content), "r") as zf:
            names = set(zf.namelist())
            assert {"summary.txt", "hit_valid.txt", "invalid.txt"}.issubset(names)
            assert "u1:p1|tok" in zf.read("hit_valid.txt").decode("utf-8")

        # Manual Telegram send works & job list reflects tg_sent
        assert client.post(f"/api/v1/results/{job_id}/telegram", headers=hdr).status_code == 200
        assert len(tg_calls) == 1 and tg_calls[0][2] == f"koi_batch_{job_id}.zip"
        jobs = client.get("/api/v1/jobs", headers=hdr).json()["jobs"]
        assert jobs[0]["job_id"] == job_id and jobs[0]["tg_sent"] is True and jobs[0]["filename"] == "koi_batch"

        # Unassigned VPS rejected on agent output upload (403)
        tok2 = client.post("/api/v1/vps", json={"vps_id": "vps-2"}, headers=hdr).json()["agent_token"]
        assert (
            client.post(
                f"/api/v1/agent/output/{job_id}",
                content=ok_buf.getvalue(),
                headers={"Authorization": f"Bearer {tok2}", "Content-Type": "application/zip"},
            ).status_code
            == 403
        )

        # Oversized / newline heredoc breakout rejected cleanly with zero DB side effects
        bad_boot = client.post(
            "/api/v1/vps/provision",
            json={"vps_id": "vps-3", "mode": "bootstrap", "induk_url": "http://ok\nUFP_ENV\nid"},
            headers=hdr,
        )
        assert bad_boot.status_code == 400
        assert "vps-3" not in [n["vps_id"] for n in client.get("/api/v1/vps", headers=hdr).json()["nodes"]]

        # Manual job started locally on worker is registerable and auto-zips + sends to Telegram
        r_reg = client.post(
            "/api/v1/agent/register-job",
            json={"job_id": "manual_999_ab", "filename": "local_combo.txt"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_reg.status_code == 200
        man_buf = io.BytesIO()
        with zipfile.ZipFile(man_buf, "w") as zf:
            zf.writestr("hit_2fa.txt", "u3:p3|a@b.com|2026-11-28\n")
        man_up = client.post(
            "/api/v1/agent/output/manual_999_ab",
            content=man_buf.getvalue(),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/zip"},
        )
        assert man_up.status_code == 200 and man_up.json()["tg_auto_sent"] is False
        assert len(tg_calls) == 1  # manual upload never auto-sends Telegram

        # Combined checked-VPS output merges both vps-1 & vps-2 into ONE zip + Telegram send
        client.post(
            "/api/v1/agent/register-job",
            json={"job_id": "manual_888_cd", "filename": "other.txt"},
            headers={"Authorization": f"Bearer {tok2}"},
        )
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as zf:
            zf.writestr("hit_valid.txt", "u9:p9|tok|9|Mage|2026-11-28\n")
            zf.writestr("err.txt", "u0:p0|Timeout|2026-11-28\n")
        assert (
            client.post(
                "/api/v1/agent/output/manual_888_cd",
                content=buf2.getvalue(),
                headers={"Authorization": f"Bearer {tok2}", "Content-Type": "application/zip"},
            ).status_code
            == 200
        )

        comb_res = client.post(
            "/api/v1/results/checked/zip",
            json={"vps_ids": ["vps-1", "vps-2"], "scope": "all"},
            headers=hdr,
        )
        assert comb_res.status_code == 200
        with zipfile.ZipFile(io.BytesIO(comb_res.content), "r") as zf:
            names = set(zf.namelist())
            assert {"summary.txt", "hit_valid.txt", "hit_2fa.txt", "invalid.txt", "err.txt"}.issubset(names)
            assert "u1:p1|tok" in zf.read("hit_valid.txt").decode("utf-8")
            assert "u9:p9|tok" in zf.read("hit_valid.txt").decode("utf-8")
            assert "u3:p3" in zf.read("hit_2fa.txt").decode("utf-8")

        tg_comb = client.post(
            "/api/v1/results/checked/telegram",
            json={"vps_ids": ["vps-1", "vps-2"], "scope": "latest"},
            headers=hdr,
        )
        assert tg_comb.status_code == 200 and "vps-1_vps-2" in tg_comb.json()["zip_name"]

        # Full info upas card format + collector buckets + partial snapshot vs final upload
        full_card = "\n".join([
            "STATUS       : [NOT BANNED]  (Normal)",
            "IDENTITY",
            "  Account    : Badria02:Badria02",
            "  GUID       : 38189909",
            "  Nickname   : mhineq03",
            "BINDS (UNMASKED)",
            "  Collector  : Amateur Collector V (1,100)",
            "",
            "-" * 60,
            "",
        ])

        client.post(
            "/api/v1/agent/register-job",
            json={"job_id": "manual_full_1", "filename": "upas.txt"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        pbuf = io.BytesIO()
        with zipfile.ZipFile(pbuf, "w") as zf:
            zf.writestr("full_info_upas_valid.txt", full_card)
            zf.writestr("full_info_by_collector/08_amateur_collector.txt", full_card)
        prev_tg = len(tg_calls)
        part_res = client.post(
            "/api/v1/agent/output/manual_full_1?partial=1",
            content=pbuf.getvalue(),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/zip"},
        )
        assert part_res.status_code == 200 and part_res.json()["tg_auto_sent"] is False
        assert len(tg_calls) == prev_tg  # partial never triggers Telegram auto-send

        fin_res = client.post(
            "/api/v1/agent/output/manual_full_1",
            content=pbuf.getvalue(),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/zip"},
        )
        assert fin_res.status_code == 200 and fin_res.json()["tg_auto_sent"] is False
        assert len(tg_calls) == prev_tg

        dl_full = client.get("/api/v1/results/manual_full_1/zip", headers=hdr)
        with zipfile.ZipFile(io.BytesIO(dl_full.content), "r") as zf:
            names = set(zf.namelist())
            assert {"summary.txt", "full_info_upas_valid.txt", "full_info_by_collector/08_amateur_collector.txt"}.issubset(names)
            assert "Full Info: 1" in zf.read("summary.txt").decode("utf-8")


def test_single_output_zip_aggregation(tmp_path, monkeypatch):
    app = create_app(
        db_path=str(tmp_path / "induk.db"),
        api_key="k",
        data_dir=str(tmp_path),
        repo_dir=str(tmp_path),
        tg_token="tg-tok",
        tg_chat_id="tg-chat",
    )
    tg_calls = []
    monkeypatch.setattr(app_mod, "_send_telegram_zip_sync", lambda t, c, fn, b, cap="": tg_calls.append((fn, b, cap)) or {"ok": True})

    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        t2 = client.post("/api/v1/vps", json={"vps_id": "vps-2"}, headers=hdr).json()["agent_token"]

        # Reject invalid archive paths / unsupported files
        bad_buf = io.BytesIO()
        with zipfile.ZipFile(bad_buf, "w") as zf:
            zf.writestr("../evil/hit_valid.txt", "x\n")
        assert client.post(
            "/api/v1/agent/outputs-archive",
            content=bad_buf.getvalue(),
            headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/zip"},
        ).status_code == 400

        card_a = "\n".join(["STATUS       : [NOT BANNED]", "  User:Pass  : u1:p1", "", "-" * 60, ""])
        card_b = "\n".join(["STATUS       : [NOT BANNED]", "  User:Pass  : u2:p2", "", "-" * 60, ""])

        z1 = io.BytesIO()
        with zipfile.ZipFile(z1, "w") as zf:
            zf.writestr("combo_a/hit_valid.txt", "u1:p1|t|1|H1|2026\n")
            zf.writestr("combo_a/full_info_upas_valid.txt", card_a)
            zf.writestr("combo_a/full_info_by_collector/08_amateur_collector.txt", card_a)
            zf.writestr("combo_old/hit_valid.txt", "old1:p1|t|1|O1|2026\n")
        assert client.post(
            "/api/v1/agent/outputs-archive",
            content=z1.getvalue(),
            headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/zip"},
        ).status_code == 200

        # vps-2 also contributes duplicate + unique lines inside combo_a and a separate combo_b
        z2 = io.BytesIO()
        with zipfile.ZipFile(z2, "w") as zf:
            zf.writestr("combo_a/hit_valid.txt", "u1:p1|t|1|H1|2026\nu2:p2|t|1|H2|2026\n")
            zf.writestr("combo_a/full_info_upas_valid.txt", card_a + card_b)
            zf.writestr("combo_b/hit_2fa.txt", "u3:p3|2026\n")
        assert client.post(
            "/api/v1/agent/outputs-archive",
            content=z2.getvalue(),
            headers={"Authorization": f"Bearer {t2}", "Content-Type": "application/zip"},
        ).status_code == 200

        # Download output.zip scoped to vps-1 only vs all VPS
        dl1 = client.post("/api/v1/results/output.zip", json={"vps_ids": ["vps-1"]}, headers=hdr)
        assert dl1.status_code == 200 and 'filename="output.zip"' in dl1.headers.get("content-disposition", "")
        with zipfile.ZipFile(io.BytesIO(dl1.content), "r") as zf:
            names1 = set(zf.namelist())
            assert "combo_a/hit_valid.txt" in names1 and "combo_old/hit_valid.txt" in names1
            assert "combo_b/hit_2fa.txt" not in names1

        # Dispatched job present in BOTH jobs/<jid>/outputs AND vps_outputs/<vid>.zip merges into ONE folder (no dup)
        disp = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-1"], "combo_text": "d1:p1", "workers": "auto", "two_tab": True, "filename": "arch_live.txt"},
            headers=hdr,
        )
        assert disp.status_code == 200
        jid_live = disp.json()["job_id"]
        jl_buf = io.BytesIO()
        with zipfile.ZipFile(jl_buf, "w") as zf:
            zf.writestr("hit_valid.txt", "d1:p1|t|1|DL|2026\n")
        assert client.post(
            f"/api/v1/agent/output/{jid_live}",
            content=jl_buf.getvalue(),
            headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/zip"},
        ).status_code == 200
        z1_both = io.BytesIO()
        with zipfile.ZipFile(z1_both, "w") as zf:
            zf.writestr("combo_a/hit_valid.txt", "u1:p1|t|1|H1|2026\n")
            zf.writestr("combo_a/full_info_upas_valid.txt", card_a)
            zf.writestr("combo_a/full_info_by_collector/08_amateur_collector.txt", card_a)
            zf.writestr("combo_old/hit_valid.txt", "old1:p1|t|1|O1|2026\n")
            zf.writestr(f"{jid_live}/hit_valid.txt", "d1:p1|t|1|DL|2026\n")
        assert client.post(
            "/api/v1/agent/outputs-archive",
            content=z1_both.getvalue(),
            headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/zip"},
        ).status_code == 200

        dl_all = client.post("/api/v1/results/output.zip", json={"vps_ids": []}, headers=hdr)
        assert dl_all.status_code == 200
        with zipfile.ZipFile(io.BytesIO(dl_all.content), "r") as zf:
            names_all = set(zf.namelist())
            assert {
                "summary.txt",
                "arch_live/hit_valid.txt",
                "combo_a/hit_valid.txt",
                "combo_a/full_info_upas_valid.txt",
                "combo_a/full_info_by_collector/08_amateur_collector.txt",
                "combo_old/hit_valid.txt",
            }.issubset(names_all)
            assert "combo_b/hit_2fa.txt" not in names_all
            assert f"{jid_live}/hit_valid.txt" not in names_all
            assert zf.read("arch_live/hit_valid.txt").decode("utf-8").splitlines() == ["d1:p1|t|1|DL|2026"]
            lines_a = zf.read("combo_a/hit_valid.txt").decode("utf-8").splitlines()
            assert lines_a == ["u1:p1|t|1|H1|2026", "u2:p2|t|1|H2|2026"]
            full_a = zf.read("combo_a/full_info_upas_valid.txt").decode("utf-8")
            assert full_a.count("STATUS       : [NOT BANNED]") == 2
            assert "combo_a" in zf.read("summary.txt").decode("utf-8")

        # Hits streamed via /api/v1/agent/hits (e.g. running CT without archive upload yet) also appear in output.zip
        client.post(
            "/api/v1/agent/register-job",
            json={"job_id": "manual_stream_1", "filename": "live_ct.txt"},
            headers={"Authorization": f"Bearer {t2}"},
        )
        client.post(
            "/api/v1/agent/hits",
            json={"job_id": "manual_stream_1", "hit_type": "VALID", "lines": ["s1:p1|t|1|Stream|2026"]},
            headers={"Authorization": f"Bearer {t2}"},
        )
        dl_stream = client.post("/api/v1/results/output.zip", json={"vps_ids": ["vps-2"]}, headers=hdr)
        assert dl_stream.status_code == 200
        with zipfile.ZipFile(io.BytesIO(dl_stream.content), "r") as zf:
            assert "live_ct/hit_valid.txt" in set(zf.namelist())
            assert "s1:p1|t|1|Stream|2026" in zf.read("live_ct/hit_valid.txt").decode("utf-8")

        tg_res = client.post("/api/v1/results/output-zip/telegram", json={"vps_ids": []}, headers=hdr)
        assert tg_res.status_code == 200 and tg_res.json()["zip_name"] == "output.zip"
        assert tg_calls and tg_calls[-1][0] == "output.zip"

        # Collector tier counts API applies ONLY to currently RUNNING jobs (ignores old finished archives)
        col_idle = client.post("/api/v1/results/collectors", json={"vps_ids": []}, headers=hdr)
        assert col_idle.status_code == 200 and col_idle.json()["total_cards"] == 0
        assert col_idle.json()["running_jobs"] == []

        disp_run = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-1"], "combo_text": "d2:p2", "workers": "auto", "two_tab": True, "filename": "arch_running.txt"},
            headers=hdr,
        )
        assert disp_run.status_code == 200
        jid_run = disp_run.json()["job_id"]
        run_buf = io.BytesIO()
        with zipfile.ZipFile(run_buf, "w") as zf:
            zf.writestr("full_info_upas_valid.txt", card_a)
            zf.writestr("full_info_by_collector/08_amateur_collector.txt", card_a)
        assert client.post(
            f"/api/v1/agent/output/{jid_run}?partial=1",
            content=run_buf.getvalue(),
            headers={"Authorization": f"Bearer {t1}", "Content-Type": "application/zip"},
        ).status_code == 200

        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t1}"}) as ws_run:
            while True:
                pkt = ws_run.receive_json()
                if pkt.get("type") == "command" and pkt.get("command", {}).get("payload", {}).get("job_id") == jid_run:
                    break
            ws_run.send_json({"type": "telemetry", "agent_state": "RUNNING", "job_id": jid_run, "progress": {"checked": 1, "total": 2}})
            ws_run.send_json({"type": "ping"})
            while ws_run.receive_json().get("type") != "pong":
                pass
            col_run = client.post("/api/v1/results/collectors", json={"vps_ids": []}, headers=hdr)
            assert col_run.status_code == 200
            cdata = col_run.json()
            assert cdata["total_cards"] == 1 and len(cdata["tiers"]) == 10
            assert cdata["running_jobs"] == [jid_run]
            by_key = {t["key"]: t["count"] for t in cdata["tiers"]}
            assert by_key["08_amateur_collector.txt"] == 1 and by_key["01_world_collector.txt"] == 0

            ws_run.send_json({"type": "telemetry", "agent_state": "IDLE", "job_id": jid_run, "progress": {"checked": 2, "total": 2}})
            ws_run.send_json({"type": "ping"})
            assert ws_run.receive_json()["type"] == "pong"
            col_done = client.post("/api/v1/results/collectors", json={"vps_ids": []}, headers=hdr)
            assert col_done.status_code == 200 and col_done.json()["total_cards"] == 0


def test_vpn_gateway_proxy_reads_token_env_and_requires_auth(tmp_path, monkeypatch):
    (tmp_path / "token.env").write_text(
        "UFASPROXY_URL=http://168.144.36.170:8080\nUFASPROXY_TOKEN='secret-gw-tok'\n",
        encoding="utf-8",
    )
    seen_reqs = []

    class _FakeResp:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def read(self):
            return (
                b'{"ok": true, "active_slots": 40, "max_slots": 80, '
                b'"providers": [{"provider": "proton", "active": 28, "cap": 28, "ready": 100, "total": 200, "next_cd_s": 0}], '
                b'"leases": []}'
            )

    def _fake_urlopen(req, timeout=2.0):
        seen_reqs.append((req.full_url, req.headers.get("Authorization")))
        return _FakeResp()

    monkeypatch.setattr(app_mod.urllib.request, "urlopen", _fake_urlopen)
    for k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    app = create_app(db_path=str(tmp_path / "gw.db"), api_key="k", data_dir=str(tmp_path), repo_dir=str(tmp_path))
    with TestClient(app) as client:
        assert client.get("/api/v1/vpn/gateway").status_code == 401
        r = client.get("/api/v1/vpn/gateway", headers={"X-API-Key": "k"})
        assert r.status_code == 200
        body = r.json()
        assert body["ok"] is True and body["configured"] is True
        assert body["providers"][0]["provider"] == "proton" and body["providers"][0]["active"] == 28
        assert seen_reqs == [("http://127.0.0.1:8080/status", "Bearer secret-gw-tok")]

    # Explicit remote INDUK_GATEWAY_URL preserves external IP/host instead of rewriting to 127.0.0.1
    seen_reqs.clear()
    monkeypatch.setenv("INDUK_GATEWAY_URL", "http://146.190.100.160:8080")
    monkeypatch.setenv("INDUK_GATEWAY_TOKEN", "remote-gw-tok")
    monkeypatch.setenv("INDUK_PUBLIC_URL", "https://veil-store.web.id")
    app_rem = create_app(db_path=str(tmp_path / "gw_rem.db"), api_key="k", data_dir=str(tmp_path), repo_dir=str(tmp_path))
    with TestClient(app_rem) as client:
        r_rem = client.get("/api/v1/vpn/gateway", headers={"X-API-Key": "k"})
        assert r_rem.status_code == 200
        assert seen_reqs == [("http://146.190.100.160:8080/status", "Bearer remote-gw-tok")]
        boot = client.post("/api/v1/vps/provision", json={"vps_id": "vps-r", "mode": "bootstrap"}, headers={"X-API-Key": "k"})
        assert boot.status_code == 200
        import base64 as _b64
        boot_raw = _b64.b64decode(boot.json()["bootstrap_script"].split()[2]).decode("utf-8")
        assert "INDUK_URL='https://veil-store.web.id'" in boot_raw or "INDUK_URL=https://veil-store.web.id" in boot_raw
        assert "UFASPROXY_URL='https://veil-store.web.id/api/v1/agent/vpn'" in boot_raw or "UFASPROXY_URL=https://veil-store.web.id/api/v1/agent/vpn" in boot_raw
        assert f"UFASPROXY_TOKEN={boot.json()['agent_token']}" in boot_raw and "remote-gw-tok" not in boot_raw


def test_provision_autofills_gateway_preserves_existing_on_failure_and_logs(tmp_path, monkeypatch):
    import time as _time
    (tmp_path / "token.env").write_text(
        "UFASPROXY_URL=http://168.144.36.170:8080\nUFASPROXY_TOKEN='live-gw-tok'\n",
        encoding="utf-8",
    )
    for k in ("INDUK_GATEWAY_URL", "INDUK_GATEWAY_TOKEN", "UFASPROXY_URL", "UFASPROXY_TOKEN"):
        monkeypatch.delenv(k, raising=False)

    async def _fail_ssh(**kwargs):
        await kwargs["on_ready"]("ubuntu-24.04", {})
        raise RuntimeError("boom ssh failed")

    monkeypatch.setattr(app_mod, "provision_via_ssh", _fail_ssh)
    app = create_app(db_path=str(tmp_path / "prov.db"), api_key="k", data_dir=str(tmp_path), repo_dir=str(tmp_path))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        old_tok = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]

        boot = client.post(
            "/api/v1/vps/provision",
            json={"vps_id": "vps-boot", "mode": "bootstrap"},
            headers=hdr,
        )
        assert boot.status_code == 200
        import base64
        script = boot.json()["bootstrap_script"]
        assert "\n" not in script and script.startswith("printf %s ") and script.endswith(" | base64 -d | sh")
        decoded = base64.b64decode(script.split()[2]).decode("utf-8")
        assert "UFASPROXY_URL=http://testserver/api/v1/agent/vpn" in decoded
        assert f"UFASPROXY_TOKEN={boot.json()['agent_token']}" in decoded
        assert "live-gw-tok" not in decoded
        assert "DPkg::Lock::Timeout=120" in decoded
        boot_ov = client.post(
            "/api/v1/vps/provision",
            json={"vps_id": "vps-boot-ov", "mode": "bootstrap", "ufasproxy_url": "http://168.144.36.170:8080"},
            headers=hdr,
        )
        assert boot_ov.status_code == 200
        dec_ov = base64.b64decode(boot_ov.json()["bootstrap_script"].split()[2]).decode("utf-8")
        assert "UFASPROXY_URL=http://168.144.36.170:8080" in dec_ov and "UFASPROXY_TOKEN=live-gw-tok" in dec_ov

        r_ssh = client.post(
            "/api/v1/vps/provision",
            json={"vps_id": "vps-1", "mode": "ssh", "host": "10.0.0.2", "password": "pw"},
            headers=hdr,
        )
        assert r_ssh.status_code == 200
        for _ in range(20):
            lg = client.get("/api/v1/vps/provision/vps-1/logs", headers=hdr).json()
            if lg["status"] == "error":
                break
            _time.sleep(0.05)
        assert lg["status"] == "error" and any("boom ssh failed" in ln for ln in lg["lines"])
        # Existing agent token must still work after failed re-provision
        hb = client.post("/api/v1/agent/register-job", json={"job_id": "manual_j1", "filename": "f.txt"}, headers={"Authorization": f"Bearer {old_tok}"})
        assert hb.status_code == 200

        # Dispatch using local file already stored on VPS (without combo_text)
        assert client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-1"], "mode": "local", "local_combo_path": "../etc/passwd"},
            headers=hdr,
        ).status_code == 400
        dl_local = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-1"], "mode": "local", "local_combo_path": "input/vps3.txt", "workers": "auto"},
            headers=hdr,
        )
        assert dl_local.status_code == 200
        q_payload = dl_local.json()["queued"][0]["payload"]
        assert q_payload["local_combo_path"] == "input/vps3.txt" and "combo_url" not in q_payload
        assert q_payload["output_name"] == "vps3"
        dl_split = client.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-1"], "mode": "split", "combo_text": "u1:p1\n", "filename": "vps31.txt"},
            headers=hdr,
        )
        assert dl_split.status_code == 200
        assert dl_split.json()["queued"][0]["payload"]["output_name"] == "vps31"
        html_ui = client.get("/").text
        assert "check-input-btn" not in html_ui and "input-num" not in html_ui
        assert "update-card" in html_ui and "upd-tbody" in html_ui and "update-outdated-btn" in html_ui
        vps_res = client.get("/api/v1/vps", headers=hdr)
        assert vps_res.status_code == 200 and "latest_version" in vps_res.json()


def test_update_dashboard_version_snapshot_and_cmd_type_ack(tmp_path):
    import subprocess as _sp
    repo = tmp_path / "repo"
    repo.mkdir()
    _sp.run(["git", "init", str(repo)], check=True, capture_output=True)
    _sp.run(["git", "-C", str(repo), "config", "user.email", "t@t.local"], check=True, capture_output=True)
    _sp.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
    (repo / "x.txt").write_text("hi\n", encoding="utf-8")
    _sp.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    _sp.run(["git", "-C", str(repo), "commit", "-m", "chore: release — utf8 ✓"], check=True, capture_output=True)

    app = create_app(db_path=str(tmp_path / "u.db"), api_key="k", data_dir=str(tmp_path), repo_dir=str(repo))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        tok = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        vps_json = client.get("/api/v1/vps", headers=hdr).json()
        lv = vps_json["latest_version"]
        assert len(lv["commit"]) == 7 and lv["subject"] == "chore: release — utf8 ✓"

        with client.websocket_connect("/ws/ui", headers=hdr) as ws_ui:
            init_snap = ws_ui.receive_json()
            assert init_snap["type"] == "snapshot" and init_snap["latest_version"]["commit"] == lv["commit"]
            bulk = client.post(
                "/api/v1/commands/bulk",
                json={"vps_ids": ["vps-1"], "type": "UPDATE_CODE", "payload": {}},
                headers=hdr,
            )
            assert bulk.status_code == 200
            cmd_id = bulk.json()["queued"][0]["cmd_id"]

            with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {tok}"}) as ws_ag:
                ws_ag.receive_json()  # UPDATE_CODE command
                ws_ag.send_json({"type": "cmd_ack", "cmd_id": cmd_id, "ok": True, "message": "Already up to date. (reloading)"})
                got_ack = None
                for _ in range(6):
                    m = ws_ui.receive_json()
                    if m.get("type") == "cmd_ack":
                        got_ack = m
                        break
                assert got_ack is not None
                assert got_ack["cmd_type"] == "UPDATE_CODE" and got_ack["vps_id"] == "vps-1" and got_ack["ok"] is True


def test_recheck_valid_and_web_file_manager(tmp_path):
    import os
    import threading
    from agent import MuseAgent

    wdir = tmp_path / "worker"
    (wdir / "input").mkdir(parents=True)
    ag = MuseAgent(vps_id="vps-1", work_dir=str(wdir), induk_url="http://127.0.0.1:9000", token="t")
    ok_bad, _ = ag.execute_command({"type": "CLEAR_OUTPUTS", "payload": {"mode": "valid"}})
    assert ok_bad is False

    app = create_app(db_path=str(tmp_path / "clr.db"), api_key="k", data_dir=str(tmp_path / "data"), repo_dir=str(tmp_path))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        tok = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        t2 = client.post("/api/v1/vps", json={"vps_id": "vps-2"}, headers=hdr).json()["agent_token"]
        ahdr = {"Authorization": f"Bearer {tok}"}

        # Seed hits + server output zip across multiple folders
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_j1", "filename": "a.txt"}, headers=ahdr).status_code == 200
        assert client.post("/api/v1/agent/hits", json={"job_id": "manual_j1", "hit_type": "VALID", "lines": ["u1:p1|Ycp9gjrgV8D4u0vmkMfXMg==|55413587|Nick|2026-11-30 01:00:00|ID:1(2)"]}, headers=ahdr).status_code == 200
        assert client.post("/api/v1/agent/hits", json={"job_id": "manual_j1", "hit_type": "OTP", "lines": ["o1:p1"]}, headers=ahdr).status_code == 200
        os.makedirs(tmp_path / "data" / "vps_outputs", exist_ok=True)
        vz = tmp_path / "data" / "vps_outputs" / "vps-1.zip"
        with zipfile.ZipFile(vz, "w") as zf:
            zf.writestr("a/hit_valid.txt", "u1:p1|dup\nu2:p2|Ycp9gjrgV8D4u0vmkMfXMg==|55413588|N2|2026-11-30 01:00:01|ID:1(2)\n")
            zf.writestr("a/full_info_upas_valid.txt", "Upas: u3:p3\n------------------------------------------------------------\n")
            zf.writestr("a/invalid.txt", "bad:1\n")
            zf.writestr("a/err.txt", "err1:p|1|timeout|2026-11-30 01:00:00\n")

        # UI removes Clear Valid and adds Recheck All Valid + File Manager card
        html = client.get("/").text
        assert "clear-out-btn" not in html
        assert "file-mgr-card" in html and "restore-btn" in html
        assert client.post("/api/v1/results/clear", json={"mode": "valid"}, headers=hdr).status_code == 400

        # Recheck All Valid deduplicates u1:p1, u2:p2, u3:p3 into server library and dispatches fresh job
        rc = client.post("/api/v1/results/recheck-valid", json={"run_now": True, "target_vps_ids": ["vps-1"]}, headers=hdr)
        assert rc.status_code == 200
        rcj = rc.json()
        assert rcj["count"] == 3 and set(rcj["preview"]) == {"u1:p1", "u2:p2", "u3:p3"}
        assert rcj["job"]["queued"][0]["payload"]["output_name"].startswith("rc_recheck_valid_")
        rc_dl = client.get(f"/api/v1/files/server/{rcj['filename']}/download", headers=hdr)
        assert rc_dl.status_code == 200 and set(rc_dl.text.splitlines()) == {"u1:p1", "u2:p2", "u3:p3"}

        # Server Library CRUD + Push + Run + Path Traversal Guards
        assert client.post("/api/v1/files/server/save", json={"filename": "../evil.txt", "content": "x"}, headers=hdr).status_code == 422
        assert client.post("/api/v1/files/server/save", json={"filename": "lib_combo.txt", "content": "x:1\ny:2\n"}, headers=hdr).status_code == 200
        assert any(f["name"] == "lib_combo.txt" for f in client.get("/api/v1/files/server", headers=hdr).json()["files"])
        assert client.post("/api/v1/files/server/rename", json={"old_name": "lib_combo.txt", "new_name": "lib2.txt"}, headers=hdr).status_code == 200
        assert client.get("/api/v1/files/server/lib2.txt/content", headers=hdr).json()["content"] == "x:1\ny:2\n"
        push_res = client.post("/api/v1/files/server/push", json={"filename": "lib2.txt", "vps_ids": ["vps-1"]}, headers=hdr)
        assert push_res.status_code == 200 and push_res.json()["queued"][0]["type"] == "PUT_FILE"
        assert client.get("/api/v1/agent/files/lib2.txt", headers=ahdr).text == "x:1\ny:2\n"
        assert client.delete("/api/v1/files/server/lib2.txt", headers=hdr).status_code == 200

        # Output Files: list, read, download zip, recheck single file, active-job 409 lock, delete file & folder
        outs = client.get("/api/v1/files/outputs", headers=hdr).json()["folders"]
        fd_a = next(x for x in outs if x["folder"] == "a")
        assert fd_a["valid"] == 3 and fd_a["err"] == 1
        assert "err1:p|1" in client.get("/api/v1/files/outputs/file?folder=a&filename=err.txt", headers=hdr).json()["content"]
        dl_zip = client.get("/api/v1/files/outputs/folder/a/zip", headers=hdr)
        assert dl_zip.status_code == 200
        with zipfile.ZipFile(io.BytesIO(dl_zip.content), "r") as zf:
            assert "a/hit_valid.txt" in zf.namelist() and "a/err.txt" in zf.namelist()
        rc_err = client.post("/api/v1/files/outputs/recheck", json={"folder": "a", "filename": "err.txt"}, headers=hdr)
        assert rc_err.status_code == 200 and rc_err.json()["preview"] == ["err1:p|1"]

        # VPS input/ upload, RPC preview/download, rename, delete, and active output 409 conflict
        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {t2}"}) as ws2:
            ws2.send_json({"type": "telemetry", "agent_state": "RUNNING", "job_id": "manual_j1", "local_inputs": [{"path": "input/foo.txt", "size": 4, "mtime": 1}]})
            ws2.send_json({"type": "ping"})
            for _ in range(4):
                if ws2.receive_json().get("type") == "pong":
                    break
            # Active job protects folder 'a' (mapped from manual_j1) from output deletion
            assert client.delete("/api/v1/files/outputs?folder=a", headers=hdr).status_code == 409
            # List VPS input/ from live telemetry
            vps_in = client.get("/api/v1/files/vps/input?vps_id=vps-2", headers=hdr).json()["nodes"][0]
            assert vps_in["files"][0]["name"] == "foo.txt"

            # Upload file to VPS input/ + RPC view/download via WS fetch_file
            up = client.post(
                "/api/v1/files/vps/input/upload",
                data={"vps_ids": "vps-2", "save_to_server": "false"},
                files={"file": ("up.txt", b"k1:v1\n", "text/plain")},
                headers=hdr,
            )
            assert up.status_code == 200 and up.json()["filename"] == "up.txt"
            res_box = []
            t_req = threading.Thread(
                target=lambda: res_box.append(client.get("/api/v1/files/vps/file?vps_id=vps-2&scope=input&path=input/foo.txt", headers=hdr))
            )
            t_req.start()
            for _ in range(6):
                m = ws2.receive_json()
                if m.get("type") == "fetch_file":
                    ahdr2 = {"Authorization": f"Bearer {t2}"}
                    assert client.post(m["upload_url"], content=b"p1:w1\n", headers=ahdr2).status_code == 200
                    break
            t_req.join(timeout=5)
            assert res_box and res_box[0].status_code == 200 and res_box[0].json()["content"] == "p1:w1\n"

            # Mark idle then test output file & folder delete cleanly
            ws2.send_json({"type": "telemetry", "agent_state": "IDLE", "job_id": ""})
            ws2.send_json({"type": "ping"})
            for _ in range(4):
                if ws2.receive_json().get("type") == "pong":
                    break

        del_f = client.delete("/api/v1/files/outputs?folder=a&filename=err.txt", headers=hdr)
        assert del_f.status_code == 200
        del_dir = client.delete("/api/v1/files/outputs?folder=a", headers=hdr)
        assert del_dir.status_code == 200 and del_dir.json()["deleted_hits"] >= 1
        assert client.get("/api/v1/results/manual_j1?hit_type=VALID", headers=hdr).json()["count"] == 0

        # Restore progress bundle endpoint still works & mode="all" still resets cleanly
        rdir = tmp_path / "data" / "restore_bundles"
        rdir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(rdir / "vps-1.zip", "w") as zf:
            zf.writestr("vps3/invalid.txt", "bad1:p1\nbad2:p2\n")
        resp_dl = client.get("/api/v1/agent/restore-progress/vps-1", headers=ahdr)
        assert resp_dl.status_code == 200
        ag._http_request = lambda method, path_or_url, **kw: resp_dl.content
        ok_r, _ = ag.execute_command({"type": "RESTORE_OUTPUTS", "payload": {"restore_url": "/api/v1/agent/restore-progress/vps-1"}})
        assert ok_r is True
        res_all = client.post("/api/v1/results/clear", json={"vps_ids": [], "clear_server": True, "mode": "all"}, headers=hdr)
        assert res_all.status_code == 200 and os.listdir(tmp_path / "data" / "vps_outputs") == []

        # per_vps batch dispatch respects per_vps_filenames for output_name
        bp_res = client.post(
            "/api/v1/jobs/dispatch",
            json={
                "vps_ids": ["vps-1", "vps-2"],
                "mode": "per_vps",
                "per_vps_combos": {"vps-1": "a:1\n", "vps-2": "b:2\n"},
                "per_vps_filenames": {"vps-1": "vps1.txt", "vps-2": "vps2.txt"},
                "filename": "batch_2_files",
            },
            headers=hdr,
        )
        assert bp_res.status_code == 200
        by_v = {q["vps_id"]: q["payload"]["output_name"] for q in bp_res.json()["queued"]}
        assert by_v == {"vps-1": "vps1", "vps-2": "vps2"}
        html_txt = client.get("/").text
        assert 'id="auto-loop-card"' in html_txt
        assert 'id="auto-idle-k"' in html_txt
        assert 'id="auto-idle-workers"' in html_txt
        assert 'id="auto-idle-tabs"' in html_txt
        assert 'id="auto-idle-browsers"' in html_txt
        assert 'id="sec-run"' not in html_txt
        assert 'id="gen-card"' not in html_txt
        assert 'id="combo-file"' not in html_txt




