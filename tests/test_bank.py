"""Tests for card_parser, Bank Sync-Backup, Collector x Rank Explorer, Withdraw, Recheck, and File Tools."""

from __future__ import annotations

from pathlib import Path
import asyncio
import io
import re
import threading
import zipfile

from fastapi.testclient import TestClient

from induk.app import create_app
from induk.card_parser import merge_bank_records, parse_full_card, parse_hit_valid_line, split_full_cards
from induk.combo_split import extract_done_key_from_line, extract_recheck_combos
from induk.db import IndukDB


def _sample_card(
    upas: str,
    nick: str = "ProPlayer",
    rank_now: str = "Mythical Glory 55",
    rank_max: str = "Mythical Immortal 110",
    skins: int = 420,
    collector: str = "Mega Collector (185,000)",
    google: str = "Unbind",
    moonton: str = "Connected (Active Moonton Account)",
    fa: str = "INACTIVE",
    banned: bool = False,
) -> str:
    st = "[BANNED]  (Cheat)" if banned else "[NOT BANNED]  (Normal)"
    return "\n".join(
        [
            f"STATUS       : {st}",
            "IDENTITY",
            f"  Account    : {upas}",
            "  GUID       : 999111222",
            f"  Nickname   : {nick}",
            "  Role ID    : 123456 (3001)",
            "  Level      : 80",
            "",
            "BINDS (UNMASKED)",
            f"  Moonton    : {moonton}",
            f"  Google     : {google}",
            "  Facebook   : Unbind",
            "  Vk         : Unbind",
            "  Tiktok     : Unbind",
            "  Apple      : Unbind",
            "  Whatsapp   : Unbind",
            "  Telegram   : Unbind",
            f"  2FA        : {fa}",
            "",
            "RANK",
            f"  Now        : {rank_now}",
            f"  Max        : {rank_max}",
            "  WinRate    : 58.2%",
            "",
            "HERO & SKIN",
            "  Hero       : 120/154",
            f"  Skin       : {skins}/1134",
            f"  Collector  : {collector}",
        ]
    )


def test_card_parser_handles_account_pipes_and_merge_priority():
    card_full = _sample_card("UserA:pa|ss", rank_now="Mythical Honor 30", rank_max="Mythical Immortal 120", collector="World Collector (310,000)")
    rec_full = parse_full_card(card_full, source_folder="job1")
    assert rec_full is not None
    assert rec_full["norm_key"] == "usera:pa|ss"
    assert rec_full["upas"] == "UserA:pa|ss"
    assert rec_full["collector_bucket"] == "01_world_collector.txt"
    assert rec_full["rank_now_group"] == "Mythical Honor"
    assert rec_full["rank_max_group"] == "Mythical Immortal"
    assert rec_full["skin_count"] == 420
    assert rec_full["unbind_clean"] == 1 and rec_full["not_banned"] == 1

    rec_basic = parse_hit_valid_line("UserA:pa|ss|Ycp9gjrgV8D4u0vmkMfXMg==|55413587|Nick|2026-12-06 01:00:00|ID:1(2)|Skin:10|Rank:Epic II")
    assert rec_basic is not None and rec_basic["norm_key"] == "usera:pa|ss"
    merged = merge_bank_records(rec_full, rec_basic)
    assert merged["full_card"] == card_full.strip()
    assert merged["collector_bucket"] == "01_world_collector.txt"
    assert merged["hit_line"].startswith("UserA:pa|ss|")


def test_bank_sync_backup_withdraw_recheck_and_file_tools(tmp_path, monkeypatch):
    import induk.app as _app_mod

    sent_tg: list[dict] = []

    def _fake_tg(tok, chat, zip_name, zbytes, caption):
        sent_tg.append({"zip_name": zip_name, "size": len(zbytes), "caption": caption, "bytes": zbytes})
        return {"ok": True}

    monkeypatch.setattr(_app_mod, "_send_telegram_zip_sync", _fake_tg)
    app = create_app(
        db_path=str(tmp_path / "bank.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
        tg_token="tok",
        tg_chat_id="123",
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        t2 = client.post("/api/v1/vps", json={"vps_id": "vps-2"}, headers=hdr).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t1}"}

        # Seed job + hits + full info archive
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_b1", "filename": "batch1.txt"}, headers=ah1).status_code == 200
        assert client.post(
            "/api/v1/agent/hits",
            json={
                "job_id": "manual_b1",
                "hit_type": "VALID",
                "lines": [
                    "w1:pw1|tokA|1|NickW|2026-12-06 01:00:00|ID:1(1)",
                    "am1:pw2|tokB|2|NickA|2026-12-06 01:00:01|ID:2(2)",
                    "low1:pw3|tokC|3|NickL|2026-12-06 01:00:02|ID:3(3)",
                ],
            },
            headers=ah1,
        ).status_code == 200

        c_world = _sample_card("w1:pw1", nick="WorldKing", rank_now="Mythical Glory 60", rank_max="Mythical Immortal 120", skins=650, collector="World Collector (300,000)")
        c_amt = _sample_card("am1:pw2", nick="AmtGuy", rank_now="Legend III", rank_max="Mythic 10", skins=80, collector="Amateur Collector (1,500)", google="Connected (g@m.com)")
        c_low = _sample_card("low1:pw3", nick="LowCol", rank_now="Epic IV", rank_max="Epic I", skins=12, collector="Collector (400)", moonton="Connected (low@mail.com)")

        abuf = io.BytesIO()
        sep = f"\n\n{'-' * 60}\n\n"
        with zipfile.ZipFile(abuf, "w") as zf:
            zf.writestr("batch1/hit_valid.txt", "w1:pw1|tokA|1|NickW|2026-12-06 01:00:00\nam1:pw2|tokB|2|NickA|2026-12-06 01:00:01\nlow1:pw3|tokC|3|NickL|2026-12-06 01:00:02\n")
            zf.writestr("batch1/full_info_upas_valid.txt", sep.join([c_world, c_amt, c_low]) + sep)
            zf.writestr("batch1/full_info_by_collector/01_world_collector.txt", c_world + sep)
            zf.writestr("batch1/full_info_by_collector/08_amateur_collector.txt", c_amt + sep)
            zf.writestr("batch1/invalid.txt", "inv1:p1|2026-12-06 01:00:00\n")

        # Simulate live WS connected vps-1 responding to COLLECT_OUTPUTS during sync-backup (no Telegram send)
        sync_box = []
        with client.websocket_connect("/ws/agent", headers=ah1) as ws1:
            t_sync = threading.Thread(
                target=lambda: sync_box.append(client.post("/api/v1/bank/sync-backup", json={}, headers=hdr))
            )
            t_sync.start()
            for _ in range(6):
                m = ws1.receive_json()
                if m.get("type") == "command" and m["command"]["type"] == "COLLECT_OUTPUTS":
                    assert client.post("/api/v1/agent/outputs-archive", content=abuf.getvalue(), headers=ah1).status_code == 200
                    ws1.send_json({"type": "cmd_ack", "cmd_id": m["command"]["cmd_id"], "ok": True, "message": "outputs synced"})
                    break
            t_sync.join(timeout=6)

        assert sync_box and sync_box[0].status_code == 200
        sj = sync_box[0].json()
        assert sj["summary"]["total"] == 2 and sj["summary"]["twofa_count"] == 1 and len(sent_tg) == 0

        # Rank Explorer: Now vs Max summary + filter unbind (low1 with Moonton email went straight to 2FA Bank)
        sum_now = client.get("/api/v1/bank/summary?rank_basis=now", headers=hdr).json()
        sum_max = client.get("/api/v1/bank/summary?rank_basis=max", headers=hdr).json()
        assert sum_now["total"] == 2 and sum_now["twofa_count"] == 1 and sum_now["unbind_clean_count"] == 2
        assert next(r["count"] for r in sum_now["ranks"] if r["rank"] == "Mythical Glory") == 1
        assert next(r["count"] for r in sum_max["ranks"] if r["rank"] == "Mythical Immortal") == 1
        unbind_items = client.get("/api/v1/bank/items?unbind_only=true&rank=Mythical%20Glory", headers=hdr).json()
        assert unbind_items["total"] == 1 and unbind_items["items"][0]["upas"] == "w1:pw1"

        # Withdraw only supports ZIP format (telegram delivery removed cleanly)
        fail_wd = client.post("/api/v1/bank/withdraw", json={"collector_buckets": ["01_world_collector.txt"], "format": "telegram"}, headers=hdr)
        assert fail_wd.status_code == 400
        assert client.get("/api/v1/bank/summary", headers=hdr).json()["total"] == 2

        # Withdraw ZIP succeeds and deletes taken account from Bank + Server ZIPs + DB hits + resists stale archive re-import
        wd_zip = client.post("/api/v1/bank/withdraw", json={"collector_buckets": ["01_world_collector.txt"], "limit": 1, "format": "zip"}, headers=hdr)
        assert wd_zip.status_code == 200 and wd_zip.headers["x-bank-withdrawn-count"] == "1"
        with zipfile.ZipFile(io.BytesIO(wd_zip.content), "r") as zf:
            names = zf.namelist()
            up_file = next(n for n in names if n.startswith("upas_"))
            fi_file = next(n for n in names if n.startswith("full_info_"))
            assert zf.read(up_file).decode("utf-8").splitlines() == ["w1:pw1"]
            assert "WorldKing" in zf.read(fi_file).decode("utf-8")

        assert client.get("/api/v1/bank/summary", headers=hdr).json()["total"] == 1
        assert client.get("/api/v1/bank/summary", headers=hdr).json()["withdrawn_count"] == 1
        assert client.get("/api/v1/results/manual_b1?hit_type=VALID", headers=hdr).json()["count"] == 2

        # Re-uploading stale VPS archive must NOT resurrect withdrawn w1:pw1 into Bank
        assert client.post("/api/v1/agent/outputs-archive", content=abuf.getvalue(), headers=ah1).status_code == 200
        assert client.get("/api/v1/bank/summary", headers=hdr).json()["total"] == 1

        # Recheck Hits: Amateur -> World picks only am1:pw2 (not low1:pw3 <1k collector), auto-names output rc_amt_wld_*, runs on checked VPS
        rc_pre = client.post("/api/v1/bank/recheck", json={"preset": "amateur_to_world", "dry_run": True}, headers=hdr)
        assert rc_pre.status_code == 200 and rc_pre.json()["count"] == 1 and rc_pre.json()["preview"] == ["am1:pw2"]
        rc_go = client.post("/api/v1/bank/recheck", json={"preset": "amateur_to_world", "vps_ids": ["vps-2"]}, headers=hdr)
        assert rc_go.status_code == 200
        rcj = rc_go.json()
        assert rcj["output_name"].startswith("rc_amt_wld_")
        assert rcj["job"]["queued"][0]["vps_id"] == "vps-2"
        assert rcj["job"]["queued"][0]["payload"]["output_name"] == rcj["output_name"]

        # Verify File Inspect (overlap vs invalid/valid + save_unchecked_as), Merge/Subtract, Split-Push
        assert client.post("/api/v1/files/server/save", json={"filename": "combo_new.txt", "content": "inv1:p1\nbrandnew:p9\nbrandnew:p9\nbadline\n"}, headers=hdr).status_code == 200
        insp = client.post("/api/v1/files/inspect?filename=combo_new.txt&save_unchecked_as=clean_new.txt", headers=hdr).json()
        assert insp["duplicates"] == 1 and insp["malformed"] == 1 and insp["overlap_invalid"] == 1 and insp["unchecked_count"] == 1
        assert client.get("/api/v1/files/server/clean_new.txt/content", headers=hdr).json()["content"].strip() == "brandnew:p9"

        assert client.post("/api/v1/files/server/save", json={"filename": "a1.txt", "content": "u1:1\nu2:2\n"}, headers=hdr).status_code == 200
        assert client.post("/api/v1/files/server/save", json={"filename": "b1.txt", "content": "u2:2\nu3:3\n"}, headers=hdr).status_code == 200
        mrg = client.post("/api/v1/files/server/merge", json={"filenames": ["a1.txt", "b1.txt"], "output_name": "m.txt", "mode": "merge"}, headers=hdr).json()
        assert mrg["lines"] == 3
        sub = client.post("/api/v1/files/server/merge", json={"filenames": ["a1.txt", "b1.txt"], "output_name": "s.txt", "mode": "subtract"}, headers=hdr).json()
        assert sub["lines"] == 1
        sp = client.post("/api/v1/files/server/split-push", json={"filename": "m.txt", "vps_ids": ["vps-1", "vps-2"]}, headers=hdr).json()
        assert sp["total_lines"] == 3 and len(sp["queued"]) == 2
        assert "bank-sync-btn" in client.get("/").text


def test_card_parser_and_combo_split_audit_edge_cases():
    # Pipe passwords + embedded date/id/40-hyphen line must not truncate or falsely split cards
    pwd_pipe = "pa|12345678|99|2026-12-06"
    card_adv = _sample_card(
        f"AdvUser:{pwd_pipe}",
        nick="Sep----Check",
        rank_now="[ADVANCE]  Mythical Glory 65",
        rank_max="Mythical Immortal 105",
        skins=310,
        collector="World Collector (305,000)",
        fa="ACTIVE",
        banned=True,
    ).replace("Sep----Check", f"Sep{'-' * 45}Check")
    cards = split_full_cards(card_adv)
    assert len(cards) == 1
    rec = parse_full_card(cards[0])
    assert rec is not None
    assert rec["norm_key"] == f"advuser:{pwd_pipe}"
    assert rec["rank_now_group"] == "Mythical Glory"
    assert rec["fa_active"] == 1 and rec["unbind_clean"] == 0 and rec["not_banned"] == 0

    # Role ID exact "no character created" -> role_id normalized empty, partial card missing bind fields -> unbind_clean=0
    partial_card = "\n".join(
        [
            "STATUS       : [NOT BANNED]  (Normal)",
            f"  Account    : nochar:pw1",
            "  Role ID    : No Character Created",
            "  Google     : Unbind",
            "  2FA        : INACTIVE",
            "  Collector  : Junior Collector (5,000)",
        ]
    )
    rec_part = parse_full_card(partial_card)
    assert rec_part is not None
    assert rec_part["role_id"] == ""
    assert rec_part["unbind_clean"] == 0

    # combo_split: fname="upas" preserves password pipes, hit_valid & .done_valid.txt strip result suffixes
    assert extract_done_key_from_line("upas", f"AdvUser:{pwd_pipe}") == f"advuser:{pwd_pipe}"
    assert extract_recheck_combos([f"AdvUser:{pwd_pipe}"], fname="upas") == [f"AdvUser:{pwd_pipe}"]
    assert extract_done_key_from_line("hit_valid.txt", "AdvUser:pa|99|tok123456|1|Nick|2026-12-06 01:00:00|ID:1") == "advuser:pa|99"
    assert extract_done_key_from_line(".done_valid.txt", "u2:pw2|tok123456|1|Nick|2026-12-06 01:00:00|Rank:Epic") == "u2:pw2"


def test_db_chunking_rollback_and_corrupt_replace(tmp_path):
    async def _run():
        db_path = tmp_path / "chunk.db"
        db = IndukDB(str(db_path))
        await db.init()
        try:
            items = []
            for i in range(1050):
                items.append(
                    {
                        "norm_key": f"u{i}:pw{i}",
                        "upas": f"u{i}:pw{i}",
                        "collector_bucket": "08_amateur_collector.txt",
                        "rank_now_group": "Epic",
                        "rank_max_group": "Legend",
                        "skin_count": i % 50,
                        "unbind_clean": 1,
                        "not_banned": 1,
                    }
                )
            st = await db.upsert_bank_items(items, prefer_newer=True)
            assert st["inserted"] == 1050
            keys = [x["norm_key"] for x in items]
            assert await db.delete_hits_by_account_keys(keys) == 0
            wd = await db.withdraw_bank_items(keys, batch_tag="test")
            assert wd == 1050
            assert (await db.query_bank_summary())["total"] == 0
            assert await db.unmark_withdrawn(keys) == 1050

            bad = tmp_path / "corrupt.db"
            bad.write_bytes(b"not-a-sqlite-database")
            try:
                await db.replace_from_file(str(bad))
                assert False, "Expected corrupt DB restore failure"
            except Exception:
                pass
            assert (await db.query_bank_summary())["withdrawn_count"] == 0
        finally:
            await db.close()

    asyncio.run(_run())


def test_audit_fixes_auth_withdraw_zip_recheck_inspect_ws(tmp_path, monkeypatch):
    import induk.app as _app_mod

    monkeypatch.setattr(_app_mod, "_send_telegram_zip_sync", lambda *a, **kw: {"ok": True})
    app = create_app(
        db_path=str(tmp_path / "audit.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
        tg_token="tok",
        tg_chat_id="123",
    )
    with TestClient(app) as client:
        # /api/v1/auth/logout requires auth
        assert client.post("/api/v1/auth/logout").status_code == 401
        hdr = {"X-API-Key": "k"}

        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t1}"}
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_out1", "filename": "out1.txt"}, headers=ah1).status_code == 200

        # Seed output.zip with two valid accounts
        sep = f"\n\n{'-' * 60}\n\n"
        c1 = _sample_card("take1:pw1", nick="TakeOne", collector="World Collector (310,000)")
        c2 = _sample_card("keep2:pw2", nick="KeepTwo", collector="Amateur Collector (1,500)")
        abuf = io.BytesIO()
        with zipfile.ZipFile(abuf, "w") as zf:
            zf.writestr("out1/hit_valid.txt", "take1:pw1|tok1|1|TakeOne|2026-12-06 01:00:00\nkeep2:pw2|tok2|2|KeepTwo|2026-12-06 01:00:01\n")
            zf.writestr("out1/full_info_upas_valid.txt", c1 + sep + c2 + sep)
            zf.writestr("out1/full_info_by_collector/01_world_collector.txt", c1 + sep)
            zf.writestr("out1/full_info_by_collector/08_amateur_collector.txt", c2 + sep)
        assert client.post("/api/v1/agent/outputs-archive", content=abuf.getvalue(), headers=ah1).status_code == 200

        # Withdraw take1 and verify output.zip archive is ALSO stripped (not only legacy job zips!)
        wd = client.post("/api/v1/bank/withdraw", json={"collector_buckets": ["01_world_collector.txt"], "format": "zip"}, headers=hdr)
        assert wd.status_code == 200
        out_hv = client.get("/api/v1/files/outputs/file?folder=out1&filename=hit_valid.txt", headers=hdr).json()["content"]
        assert "take1:pw1" not in out_hv and "keep2:pw2" in out_hv

        # bank/recheck validation + preset isolation + rc_ prefer_newer update + outputs unmark
        assert client.post("/api/v1/bank/recheck", json={"preset": "bad_preset", "vps_ids": ["vps-1"], "dry_run": True}, headers=hdr).status_code == 400
        assert client.post("/api/v1/bank/recheck", json={"source": "bad_source", "vps_ids": ["vps-1"], "dry_run": True}, headers=hdr).status_code == 400
        assert client.post("/api/v1/bank/recheck", json={"preset": "amateur_to_world", "vps_ids": [], "dry_run": False}, headers=hdr).status_code == 400
        # Pydantic rejects out-of-range min_skins > 5000 with 422; valid min_skins=999 is ignored by amateur_to_world preset
        assert client.post(
            "/api/v1/bank/recheck",
            json={"preset": "amateur_to_world", "min_skins": 9999, "vps_ids": ["vps-1"], "dry_run": True},
            headers=hdr,
        ).status_code == 422
        pre_iso = client.post(
            "/api/v1/bank/recheck",
            json={"preset": "amateur_to_world", "min_skins": 999, "vps_ids": ["vps-1"], "dry_run": True},
            headers=hdr,
        )
        assert pre_iso.status_code == 200 and pre_iso.json()["count"] == 1
        # Custom preset honors require_full_info + search
        pre_cust = client.post(
            "/api/v1/bank/recheck",
            json={"preset": "custom", "require_full_info": True, "search": "KeepTwo", "vps_ids": ["vps-1"], "dry_run": True},
            headers=hdr,
        )
        assert pre_cust.status_code == 200 and pre_cust.json()["count"] == 1

        # Uploading fresher rc_* result updates existing Bank card metadata (prefer_newer=True)
        c2_new = _sample_card("keep2:pw2", nick="KeepPromoted", rank_now="Mythical Glory 70", skins=500, collector="Mega Collector (210,000)")
        rc_buf = io.BytesIO()
        with zipfile.ZipFile(rc_buf, "w") as zf:
            zf.writestr("rc_amt_wld_1206_010000/hit_valid.txt", "keep2:pw2|tok2|2|KeepPromoted|2026-12-06 02:00:00\n")
            zf.writestr("rc_amt_wld_1206_010000/full_info_upas_valid.txt", c2_new + sep)
        assert client.post("/api/v1/agent/outputs-archive", content=rc_buf.getvalue(), headers=ah1).status_code == 200
        items_after = client.get("/api/v1/bank/items?search=KeepPromoted", headers=hdr).json()
        assert items_after["total"] == 1 and items_after["items"][0]["collector_bucket"] == "02_mega_collector.txt"

        # Inspect skips # comments, trims whitespace, reports withdrawn overlap
        assert client.post(
            "/api/v1/files/server/save",
            json={"filename": "commented.txt", "content": "# header comment\n  take1:pw1  \n  fresh1:p1  \n"},
            headers=hdr,
        ).status_code == 200
        insp = client.post("/api/v1/files/inspect?filename=commented.txt&save_unchecked_as=fresh_only.txt", headers=hdr).json()
        assert insp["total_non_empty"] == 2 and insp["overlap_valid"] == 1 and insp["unchecked_count"] == 1
        assert client.get("/api/v1/files/server/fresh_only.txt/content", headers=hdr).json()["content"].strip() == "fresh1:p1"

        # WebSocket reconnect race + Split-push long filename staging cap
        with client.websocket_connect("/ws/agent", headers=ah1) as ws_old:
            with client.websocket_connect("/ws/agent", headers=ah1) as ws_new:
                ws_old.close()
                long_name = "verylong_combo_" + ("x" * 95) + ".txt"
                assert client.post("/api/v1/files/server/save", json={"filename": long_name, "content": "a:b\n"}, headers=hdr).status_code == 200
                sp_res = client.post("/api/v1/files/server/split-push", json={"filename": long_name, "vps_ids": ["vps-1"]}, headers=hdr)
                assert sp_res.status_code == 200
                cmd = ws_new.receive_json()
                assert cmd["type"] == "command" and cmd["command"]["type"] == "PUT_FILE"
                staged_rel = cmd["command"]["payload"]["path"]
                assert staged_rel.endswith("_vps-1.txt") and len(staged_rel) <= 85

        # Static HTML/JS UI contracts from Pass 3 & Login/Modular Layout audit
        root = Path(__file__).resolve().parents[1] / "induk" / "static"
        html_txt = (root / "index.html").read_text(encoding="utf-8")
        js_txt = (root / "app.js").read_text(encoding="utf-8")
        assert "app.js?v=76" in html_txt and "styles.css?v=26" in html_txt and "sec-traffic3d" in html_txt and "sec-live" in html_txt and "sk-feed" in html_txt and "bank-pager" in html_txt and "bank-prev-btn" in html_txt and "bank-next-btn" in html_txt and "bk-twofa" in html_txt and "data-bank-mode=\"2fa\"" in html_txt and 'max="50000"' in html_txt
        assert "auto-loop-card" in html_txt and "auto-idle-workers" in html_txt and "auto-idle-k" in html_txt
        m_ord = re.search(r"const DEFAULT_CARD_ORDER\s*=\s*\[([^\]]+)\]", js_txt)
        assert m_ord and set(re.findall(r'data-card-id="([^"]+)"', html_txt)).issubset(set(re.findall(r'"([^"]+)"', m_ord.group(1))))
        for removed in ("bank-sync-tg-btn", "bank-sync-send-tg", "bank-take-tg-btn", "Send Telegram", "Telegram ZIP", "fm-panel-vps", 'data-fm-tab="vps"', "VPS input/", "check-input-btn", "input-num", "srv-push", "srv-split"):
            assert removed not in html_txt and removed not in js_txt
        assert 'value="upload"' in html_txt and "bank-rc-pick-btn" in html_txt and "bank-rc-file" in html_txt and "bankRcUpload" in js_txt
        assert "provPollInitTimer" in js_txt
        assert "login-screen" in html_txt and "dash-grid" in html_txt and "win-bar" in html_txt and "onclick=" not in html_txt
        assert "Gabungan" not in html_txt and "Gabungan" not in js_txt and "Kosongkan" not in html_txt and "Semua" not in html_txt
        assert "Full Restore Database" in html_txt and "download-zip-btn" not in html_txt
        assert "Valid Only" not in html_txt and "bank-unbind" not in html_txt and "bk-unbind" not in html_txt and "Unbind Only" not in html_txt
        assert js_txt.count("function _fmtBytes(") == 1
        assert "_hasBankFilter" in js_txt and 'qs.set("limit", "10")' in js_txt and "bankStatus" in js_txt
        assert '<span class="badge ERROR">2FA</span>' in js_txt and '<span class="badge UP_TO_DATE">Valid</span>' in js_txt
        assert '>Unbind<' not in js_txt and '>Bind<' not in js_txt
        assert "fmSrvSelected" in js_txt and 'kind === "bank_card"' in js_txt and "wsPingTimer" in js_txt and "state.provTarget" in js_txt
        assert "ufas_layout_v1" in js_txt and 'sessionStorage.setItem("muse_ui_token"' not in js_txt and "/api/v1/auth/me" in js_txt
        assert "ResizeObserver" in js_txt and "job_created_at" in js_txt and "elapsed_sec" in js_txt
        assert 'mode: "none"' in js_txt and '0 VPS selected' in js_txt and "Check VPS to view live feed..." in js_txt


def test_twofa_bank_and_recheck_transition(tmp_path, monkeypatch):
    import induk.app as _app_mod

    monkeypatch.setattr(_app_mod, "_send_telegram_zip_sync", lambda *a, **kw: {"ok": True})
    app = create_app(
        db_path=str(tmp_path / "twofa.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t1}"}
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_init", "filename": "init.txt"}, headers=ah1).status_code == 200

        # Initial archive has valid Amateur account (u1:p1) and initial 2FA account (o1:p2)
        sep = f"\n\n{'-' * 60}\n\n"
        c_amt = _sample_card("u1:p1", nick="AmtUser", collector="Amateur Collector (1,500)")
        init_buf = io.BytesIO()
        with zipfile.ZipFile(init_buf, "w") as zf:
            zf.writestr("init/hit_valid.txt", "u1:p1|tok1|1|AmtUser|2026-12-06 01:00:00\n")
            zf.writestr("init/full_info_upas_valid.txt", c_amt + sep)
            zf.writestr("init/hit_2fa.txt", "o1:p2|x***@g.com|2026-12-06 01:00:01\n")
        assert client.post("/api/v1/agent/outputs-archive", content=init_buf.getvalue(), headers=ah1).status_code == 200

        sum_v = client.get("/api/v1/bank/summary?bank_status=valid", headers=hdr).json()
        sum_2 = client.get("/api/v1/bank/summary?bank_status=2fa", headers=hdr).json()
        assert sum_v["total"] == 1 and sum_v["twofa_count"] == 1
        assert sum_2["active_total"] == 1
        assert client.get("/api/v1/bank/items?bank_status=2fa", headers=hdr).json()["items"][0]["upas"] == "o1:p2"

        # Recheck dispatches rc_* job, live OTP hit moves u1:p1 to 2FA Bank WHILE preserving its Amateur Collector & full_card
        rc = client.post("/api/v1/bank/recheck", json={"preset": "amateur_to_world", "vps_ids": ["vps-1"]}, headers=hdr)
        assert rc.status_code == 200
        rc_jid = rc.json()["job"]["job_id"]
        rc_out = rc.json()["output_name"]

        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": rc_jid, "hit_type": "OTP", "lines": ["u1:p1|x***@g.com|2026-12-06 02:00:00"]},
            headers=ah1,
        ).status_code == 200

        # Valid Bank now empty, 2FA Bank now holds both u1:p1 (with Amateur metadata preserved) & o1:p2
        s_after = client.get("/api/v1/bank/summary?bank_status=2fa", headers=hdr).json()
        assert s_after["total"] == 0 and s_after["twofa_count"] == 2
        items_2fa = client.get("/api/v1/bank/items?bank_status=2fa", headers=hdr).json()
        u1_row = next(x for x in items_2fa["items"] if x["upas"] == "u1:p1")
        assert u1_row["collector_bucket"] == "08_amateur_collector.txt" and u1_row["nick"] == "AmtUser" and u1_row["has_full_card"]

        # Final recheck archive upload containing hit_2fa.txt AND older non-recheck/older rc_* archives keep u1:p1 in 2FA Bank
        t2 = client.post("/api/v1/vps", json={"vps_id": "vps-2"}, headers=hdr).json()["agent_token"]
        ah2 = {"Authorization": f"Bearer {t2}"}
        assert client.post("/api/v1/agent/outputs-archive", content=init_buf.getvalue(), headers=ah2).status_code == 200
        rc_older = io.BytesIO()
        with zipfile.ZipFile(rc_older, "w") as zf:
            zf.writestr("rc_amt_wld_1205_010000/hit_valid.txt", "u1:p1|tok1|1|AmtUser|2026-12-05 01:00:00\n")
        assert client.post("/api/v1/agent/outputs-archive", content=rc_older.getvalue(), headers=ah2).status_code == 200
        rc_buf = io.BytesIO()
        with zipfile.ZipFile(rc_buf, "w") as zf:
            zf.writestr(f"{rc_out}/hit_2fa.txt", "u1:p1|x***@g.com|2026-12-06 02:00:00\n")
        assert client.post("/api/v1/agent/outputs-archive", content=rc_buf.getvalue(), headers=ah1).status_code == 200
        # Re-uploading stale init_buf & older rc_older AFTER rc_out must NOT pull u1:p1 back to Valid Bank
        assert client.post("/api/v1/agent/outputs-archive", content=init_buf.getvalue(), headers=ah2).status_code == 200
        assert client.post("/api/v1/agent/outputs-archive", content=rc_older.getvalue(), headers=ah2).status_code == 200
        s_stay = client.get("/api/v1/bank/summary?sync=true", headers=hdr).json()
        assert s_stay["total"] == 0 and s_stay["twofa_count"] == 2

        # Direct full_card with 2FA ACTIVE/AKTIF also enters 2FA Bank automatically
        assert parse_full_card(_sample_card("fa1:pw", fa="ACTIVE"))["status"] == "2fa"
        assert parse_full_card(_sample_card("fa2:pw", fa="AKTIF"))["status"] == "2fa"

        # Withdraw from 2FA Bank deletes only taken 2FA item, strips archive hit_2fa.txt, keeps o1:p2
        wd2 = client.post(
            "/api/v1/bank/withdraw",
            json={"bank_status": "2fa", "collector_buckets": ["08_amateur_collector.txt"], "format": "zip"},
            headers=hdr,
        )
        assert wd2.status_code == 200 and wd2.headers["x-bank-withdrawn-count"] == "1"
        with zipfile.ZipFile(io.BytesIO(wd2.content), "r") as zf:
            up2 = next(n for n in zf.namelist() if n.startswith("upas_2fa_"))
            assert zf.read(up2).decode("utf-8").strip() == "u1:p1"
        assert client.get("/api/v1/bank/summary?bank_status=2fa", headers=hdr).json()["twofa_count"] == 1
        assert client.get(f"/api/v1/files/outputs/file?folder={rc_out}&filename=hit_2fa.txt", headers=hdr).status_code == 404
        assert client.get("/api/v1/bank/summary?sync=true&bank_status=2fa", headers=hdr).json()["twofa_count"] == 1

        # Clear 2FA Bank specifically does NOT wipe withdrawn ledger
        clr = client.delete("/api/v1/bank?bank_status=2fa&include_withdrawn=false", headers=hdr).json()
        assert clr["bank_items"] == 1
        assert client.get("/api/v1/bank/summary?bank_status=2fa", headers=hdr).json()["twofa_count"] == 0


def test_existing_db_migration_adds_bank_status(tmp_path):
    import sqlite3

    db_path = tmp_path / "legacy.db"
    raw = sqlite3.connect(str(db_path))
    raw.execute(
        """
        CREATE TABLE bank_items (
            norm_key TEXT PRIMARY KEY,
            upas TEXT NOT NULL,
            collector_bucket TEXT NOT NULL DEFAULT '99_basic_valid.txt',
            collector_raw TEXT NOT NULL DEFAULT '',
            rank_now TEXT NOT NULL DEFAULT '',
            rank_now_group TEXT NOT NULL DEFAULT 'Unknown',
            rank_max TEXT NOT NULL DEFAULT '',
            rank_max_group TEXT NOT NULL DEFAULT 'Unknown',
            skin_count INTEGER NOT NULL DEFAULT 0,
            nick TEXT NOT NULL DEFAULT '',
            role_id TEXT NOT NULL DEFAULT '',
            fa_active INTEGER NOT NULL DEFAULT 0,
            unbind_clean INTEGER NOT NULL DEFAULT 0,
            not_banned INTEGER NOT NULL DEFAULT 1,
            full_card TEXT NOT NULL DEFAULT '',
            hit_line TEXT NOT NULL DEFAULT '',
            source_folder TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    legacy_fc = _sample_card("leg2:pw2", google="Connected (g@m.com)", moonton="Connected (Active Moonton Account)", fa="INACTIVE")
    legacy_mt = _sample_card("leg3:pw3", moonton="Connected (foo****@gmail.com)", fa="INACTIVE")
    raw.execute(
        "INSERT INTO bank_items (norm_key, upas, created_at, updated_at) VALUES ('leg:1', 'leg:1', 1.0, 1.0)"
    )
    raw.execute(
        "INSERT INTO bank_items (norm_key, upas, fa_active, unbind_clean, full_card, created_at, updated_at) VALUES ('leg2:pw2', 'leg2:pw2', 0, 0, ?, 1.0, 1.0)",
        (legacy_fc,),
    )
    raw.execute(
        "INSERT INTO bank_items (norm_key, upas, fa_active, unbind_clean, full_card, created_at, updated_at) VALUES ('leg3:pw3', 'leg3:pw3', 0, 1, ?, 1.0, 1.0)",
        (legacy_mt,),
    )
    raw.commit()
    raw.close()

    async def _run():
        db = IndukDB(str(db_path))
        await db.init()
        try:
            s = await db.query_bank_summary()
            assert s["total"] == 2 and s["twofa_count"] == 1 and s["unbind_clean_count"] == 1
            rows, tot = await db.query_bank_items(unbind_only=True)
            assert tot == 1 and rows[0]["upas"] == "leg2:pw2"
        finally:
            await db.close()

    asyncio.run(_run())


def test_recheck_outputs_and_rc_uploads_never_erase_or_resurrect_withdrawn(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "wd_guard.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t1}"}
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_init", "filename": "init.txt"}, headers=ah1).status_code == 200

        sep = f"\n\n{'-' * 60}\n\n"
        c_wd = _sample_card("taken1:pw1", nick="TakenUser", collector="World Collector (310,000)")
        c_keep = _sample_card("keep1:pw2", nick="KeepUser", collector="Amateur Collector (1,500)")
        abuf = io.BytesIO()
        with zipfile.ZipFile(abuf, "w") as zf:
            zf.writestr("init/hit_valid.txt", "taken1:pw1|tok1|1|TakenUser|2026-12-06 01:00:00\nkeep1:pw2|tok2|2|KeepUser|2026-12-06 01:00:01\n")
            zf.writestr("init/full_info_upas_valid.txt", c_wd + sep + c_keep + sep)
        assert client.post("/api/v1/agent/outputs-archive", content=abuf.getvalue(), headers=ah1).status_code == 200

        assert client.post("/api/v1/bank/withdraw", json={"collector_buckets": ["01_world_collector.txt"], "format": "zip"}, headers=hdr).status_code == 200

        # Re-uploading an rc_* folder in outputs-archive, /agent/output/rc_*, or /agent/hits must filter withdrawn taken1:pw1
        rc_arc = io.BytesIO()
        with zipfile.ZipFile(rc_arc, "w") as zf:
            zf.writestr("rc_old/hit_valid.txt", "taken1:pw1|tok1|1|TakenUser|2026-12-06 02:00:00\nkeep1:pw2|tok2|2|KeepUser|2026-12-06 02:00:01\n")
            zf.writestr("rc_old/full_info_upas_valid.txt", c_wd + sep + c_keep + sep)
        assert client.post("/api/v1/agent/outputs-archive", content=rc_arc.getvalue(), headers=ah1).status_code == 200
        assert "taken1:pw1" not in client.get("/api/v1/files/outputs/file?folder=rc_old&filename=hit_valid.txt", headers=hdr).json()["content"]

        rc_pre = client.post("/api/v1/bank/recheck", json={"preset": "all", "source": "outputs", "vps_ids": ["vps-1"], "dry_run": True}, headers=hdr)
        assert rc_pre.status_code == 200 and rc_pre.json()["count"] == 1 and rc_pre.json()["preview"] == ["keep1:pw2"]
        rc_job = client.post("/api/v1/bank/recheck", json={"preset": "all", "source": "outputs", "vps_ids": ["vps-1"]}, headers=hdr)
        assert rc_job.status_code == 200 and rc_job.json()["count"] == 1
        assert client.get(f"/api/v1/files/server/{rc_job.json()['filename']}/content", headers=hdr).json()["content"].strip() == "keep1:pw2"
        assert client.get("/api/v1/bank/summary", headers=hdr).json()["withdrawn_count"] == 1

        rc_jid = rc_job.json()["job"]["job_id"]
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": rc_jid, "hit_type": "VALID", "lines": ["taken1:pw1|tok1|1|TakenUser|2026-12-06 03:00:00"]},
            headers=ah1,
        ).status_code == 200
        j_zip = io.BytesIO()
        with zipfile.ZipFile(j_zip, "w") as zf:
            zf.writestr("hit_valid.txt", "taken1:pw1|tok1|1|TakenUser|2026-12-06 03:00:00\n")
        assert client.post(f"/api/v1/agent/output/{rc_jid}", content=j_zip.getvalue(), headers=ah1).status_code == 200

        s_end = client.get("/api/v1/bank/summary", headers=hdr).json()
        assert s_end["withdrawn_count"] == 1 and s_end["total"] == 1
        assert client.get(f"/api/v1/results/{rc_jid}?hit_type=VALID", headers=hdr).json()["count"] == 0


def test_recheck_prunes_invalid_chronologically_and_results_recheck_skips_withdrawn(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "rc_prune.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t1}"}
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_init", "filename": "init.txt"}, headers=ah1).status_code == 200

        sep = f"\n\n{'-' * 60}\n\n"
        c_wd = _sample_card("taken1:pw1", nick="TakenUser", collector="World Collector (310,000)")
        c_dead = _sample_card("dead1:pw2", nick="DeadUser", collector="Amateur Collector (1,500)")
        c_live = _sample_card("live1:pw3", nick="LiveUser", collector="Junior Collector (5,000)")
        abuf = io.BytesIO()
        with zipfile.ZipFile(abuf, "w") as zf:
            zf.writestr(
                "init/hit_valid.txt",
                "taken1:pw1|tok1|1|TakenUser|2026-12-06 01:00:00\ndead1:pw2|tok2|2|DeadUser|2026-12-06 01:00:01\nlive1:pw3|tok3|3|LiveUser|2026-12-06 01:00:02\n",
            )
            zf.writestr("init/full_info_upas_valid.txt", c_wd + sep + c_dead + sep + c_live + sep)
        assert client.post("/api/v1/agent/outputs-archive", content=abuf.getvalue(), headers=ah1).status_code == 200
        assert client.post("/api/v1/bank/withdraw", json={"collector_buckets": ["01_world_collector.txt"], "format": "zip"}, headers=hdr).status_code == 200

        # Recheck marks dead1:pw2 invalid -> pruned from Bank even if init/hit_valid.txt stays present in archive
        rc_job = client.post("/api/v1/bank/recheck", json={"preset": "all", "vps_ids": ["vps-1"]}, headers=hdr)
        assert rc_job.status_code == 200
        rc_jid = rc_job.json()["job"]["job_id"]
        rc_out = rc_job.json()["output_name"]

        rc_zip = io.BytesIO()
        with zipfile.ZipFile(rc_zip, "w") as zf:
            zf.writestr("hit_valid.txt", "live1:pw3|tok3|3|LiveUser|2026-12-08 02:00:00\n")
            zf.writestr("full_info_upas_valid.txt", c_live + sep)
            zf.writestr("invalid.txt", "dead1:pw2|2026-12-08 02:00:01\n")
        assert client.post(f"/api/v1/agent/output/{rc_jid}", content=rc_zip.getvalue(), headers=ah1).status_code == 200

        assert client.get("/api/v1/bank/summary", headers=hdr).json()["total"] == 1
        assert client.get("/api/v1/bank/items?search=dead1", headers=hdr).json()["total"] == 0
        # outputs recheck excludes dead1:pw2 too
        pre_out = client.post("/api/v1/bank/recheck", json={"preset": "all", "source": "outputs", "vps_ids": ["vps-1"], "dry_run": True}, headers=hdr)
        assert pre_out.status_code == 200 and pre_out.json()["preview"] == ["live1:pw3"]

        # Re-uploading full archive (init + rc_* invalid + later rc_2 valid) keeps dead1 pruned while newer rc_* wins
        arc2 = io.BytesIO()
        with zipfile.ZipFile(arc2, "w") as zf:
            zf.writestr("init/hit_valid.txt", "taken1:pw1|tok1|1|TakenUser|2026-12-06 01:00:00\ndead1:pw2|tok2|2|DeadUser|2026-12-06 01:00:01\nlive1:pw3|tok3|3|LiveUser|2026-12-06 01:00:02\n")
            zf.writestr("init/full_info_upas_valid.txt", c_wd + sep + c_dead + sep + c_live + sep)
            zf.writestr(f"{rc_out}/invalid.txt", "dead1:pw2|2026-12-08 02:00:01\n")
            zf.writestr("rc_all_1231_235959/hit_valid.txt", "dead1:pw2|tok2|2|DeadUser|2026-12-31 23:59:59\n")
            zf.writestr("rc_all_1231_235959/full_info_upas_valid.txt", c_dead + sep)
        assert client.post("/api/v1/agent/outputs-archive", content=arc2.getvalue(), headers=ah1).status_code == 200
        # Newer rc_all_1231_235959 beats older rc_* invalid; sync-from-outputs only deletes dead1 when no newer rc revives it
        assert client.get("/api/v1/bank/summary?sync=true", headers=hdr).json()["total"] == 2

        # Withdrawn taken1:pw1 injected into hits/outputs must still be excluded by results/recheck-valid and files/outputs/recheck
        rv = client.post("/api/v1/results/recheck-valid", json={"run_now": False}, headers=hdr).json()
        assert rv["preview"] and "taken1:pw1" not in rv["preview"]
        assert "taken1:pw1" not in client.post("/api/v1/files/outputs/recheck", json={"folder": "init", "filename": "hit_valid.txt", "run_now": False}, headers=hdr).json()["preview"]


def test_bank_upload_recheck_clears_temporarily_and_restores_valid_2fa_prunes_banned(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "rc_upload.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        t1 = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        ah1 = {"Authorization": f"Bearer {t1}"}
        assert client.post("/api/v1/agent/register-job", json={"job_id": "manual_init", "filename": "init.txt"}, headers=ah1).status_code == 200

        sep = f"\n\n{'-' * 60}\n\n"
        c_wd = _sample_card("wd1:pw1", nick="WdOne", collector="Master Collector I (1,200)")
        c_v2fa = _sample_card("v2fa:pw2", nick="V2faTwo", collector="Amateur Collector I (1,100)")
        c_ban = _sample_card("ban1:pw3", nick="BanThree", collector="Junior Collector I (1,300)")
        c_keep = _sample_card("keep1:pw4", nick="KeepFour", collector="Amateur Collector II (1,400)")
        z_init = io.BytesIO()
        with zipfile.ZipFile(z_init, "w") as zf:
            zf.writestr(
                "hit_valid.txt",
                "wd1:pw1|tok1|1|Wd|2026-12-06 01:00:00\nv2fa:pw2|tok2|2|V2fa|2026-12-06 01:00:01\nban1:pw3|tok3|3|Ban|2026-12-06 01:00:02\nkeep1:pw4|tok4|4|Keep|2026-12-06 01:00:03\n",
            )
            zf.writestr("full_info_upas_valid.txt", c_wd + sep + c_v2fa + sep + c_ban + sep + c_keep + sep)
        assert client.post("/api/v1/agent/output/manual_init", content=z_init.getvalue(), headers=ah1).status_code == 200

        # Withdraw wd1:pw1 so it sits in bank_withdrawn (0 in bank_items for wd1)
        wd = client.post("/api/v1/bank/withdraw", json={"search": "wd1", "format": "zip"}, headers=hdr)
        assert wd.status_code == 200
        s0 = client.get("/api/v1/bank/summary", headers=hdr).json()
        assert s0["total"] == 3 and s0["withdrawn_count"] == 1

        up_text = "wd1:pw1\nv2fa:pw2\nban1:pw3\n"
        # Dry run must NOT touch DB
        pre = client.post(
            "/api/v1/bank/recheck",
            json={"preset": "upload", "combo_text": up_text, "upload_name": "available_upas.txt", "dry_run": True},
            headers=hdr,
        )
        assert pre.status_code == 200 and pre.json()["count"] == 3
        s_pre = client.get("/api/v1/bank/summary", headers=hdr).json()
        assert s_pre["total"] == 3 and s_pre["withdrawn_count"] == 1

        # Start upload recheck -> temporarily clears uploaded keys from bank_items & bank_withdrawn, leaving keep1 intact
        go = client.post(
            "/api/v1/bank/recheck",
            json={"preset": "upload", "combo_text": up_text, "upload_name": "available_upas.txt", "vps_ids": ["vps-1"]},
            headers=hdr,
        )
        assert go.status_code == 200
        gj = go.json()
        assert gj["count"] == 3 and gj["removed_bank"] == 2 and gj["removed_withdrawn"] == 1
        assert gj["output_name"].startswith("rc_up_")
        s_mid = client.get("/api/v1/bank/summary", headers=hdr).json()
        assert s_mid["total"] == 1 and s_mid["withdrawn_count"] == 0
        assert [it["upas"] for it in client.get("/api/v1/bank/items", headers=hdr).json()["items"]] == ["keep1:pw4"]

        # Agent reports results: wd1 VALID, v2fa OTP/2FA, ban1 BANNED (invalid.txt + [BANNED] card guard)
        rc_jid = gj["job"]["job_id"]
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": rc_jid, "hit_type": "VALID", "lines": ["wd1:pw1|tok_new|1|Wd|2026-12-14 01:00:00"]},
            headers=ah1,
        ).status_code == 200
        assert client.post(
            "/api/v1/agent/hits",
            json={"job_id": rc_jid, "hit_type": "OTP", "lines": ["v2fa:pw2|w***@mail.com|2026-12-14 01:00:01"]},
            headers=ah1,
        ).status_code == 200

        c_ban_flag = _sample_card("ban1:pw3", nick="BanThree", collector="Junior Collector I (1,300)", banned=True)
        z_rc = io.BytesIO()
        with zipfile.ZipFile(z_rc, "w") as zf:
            zf.writestr("hit_valid.txt", "wd1:pw1|tok_new|1|Wd|2026-12-14 01:00:00\n")
            zf.writestr("full_info_upas_valid.txt", c_wd + sep + c_ban_flag + sep)
            zf.writestr("hit_2fa.txt", "v2fa:pw2|w***@mail.com|2026-12-14 01:00:01\n")
            zf.writestr("invalid.txt", "ban1:pw3|BANNED:Cheat|2026-12-14 01:00:02\n")
        assert client.post(f"/api/v1/agent/output/{rc_jid}", content=z_rc.getvalue(), headers=ah1).status_code == 200

        # Final state: valid=2 (keep1 + wd1), 2fa=1 (v2fa), ban1 discarded (0), withdrawn=0
        s_end = client.get("/api/v1/bank/summary", headers=hdr).json()
        assert s_end["total"] == 2 and s_end["twofa_count"] == 1 and s_end["withdrawn_count"] == 0
        valid_upas = {it["upas"] for it in client.get("/api/v1/bank/items?bank_status=valid", headers=hdr).json()["items"]}
        fa_upas = {it["upas"] for it in client.get("/api/v1/bank/items?bank_status=2fa", headers=hdr).json()["items"]}
        assert valid_upas == {"keep1:pw4", "wd1:pw1"}
        assert fa_upas == {"v2fa:pw2"}
        assert client.get("/api/v1/bank/items?search=ban1", headers=hdr).json()["total"] == 0


def test_parse_full_card_fixes_mythic_boundary_labels():
    card = _sample_card("b1:pw1", rank_now="Mythic 25", rank_max="Mythical Honor 50")
    rec = parse_full_card(card)
    assert rec is not None
    assert rec["rank_now"] == "Mythical Honor 25"
    assert rec["rank_now_group"] == "Mythical Honor"
    assert rec["rank_max"] == "Mythical Glory 50"
    assert rec["rank_max_group"] == "Mythical Glory"
    card_adv = _sample_card("b2:pw2", rank_now="[ADVANCE]  Mythical Glory 100", rank_max="Mythical Glory 100")
    rec_adv = parse_full_card(card_adv)
    assert rec_adv is not None
    assert rec_adv["rank_now"] == "[ADVANCE]  Mythical Immortal 100"
    assert rec_adv["rank_max_group"] == "Mythical Immortal"
    card_unk = _sample_card("b3:pw3", rank_now="Unknown", rank_max="Unknown").replace("Level      : 50", "Level      : 4")
    rec_unk = parse_full_card(card_unk)
    assert rec_unk is not None
    assert rec_unk["rank_now"] == "Warrior III"
    assert rec_unk["rank_now_group"] == "Warrior"
    assert rec_unk["rank_max"] == "Warrior III"


def test_manual_stopped_grace_window_prevents_early_auto_idle_clear(tmp_path):
    import time as _t

    app = create_app(
        db_path=str(tmp_path / "grace.db"),
        api_key="k",
        data_dir=str(tmp_path / "data"),
        repo_dir=str(tmp_path),
    )
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        tok = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        ah = {"Authorization": f"Bearer {tok}"}

        with client.websocket_connect("/ws/agent", headers=ah) as ws:
            ws.send_json({
                "type": "telemetry",
                "agent_state": "RUNNING",
                "progress": {"checked": 1, "total": 10},
            })
            # Wait briefly until live state reflects RUNNING
            for _ in range(20):
                nodes = client.get("/api/v1/vps", headers=hdr).json()["nodes"]
                if nodes and nodes[0]["effective_state"] == "RUNNING":
                    break
                _t.sleep(0.05)
            assert nodes[0]["effective_state"] == "RUNNING"

            # STOP records monotonic timestamp and keeps vid protected while RUNNING for < 45s
            t_before = _t.monotonic()
            client.portal.call(app.state.push_command_to_node, "vps-1", "STOP", {})
            assert "vps-1" in app.state.auto_idle_manual_stopped
            assert app.state.auto_idle_manual_stopped_at["vps-1"] >= t_before

            # Simulate 30s elapsed (< 45.0s grace window): must NOT discard
            app.state.auto_idle_manual_stopped_at["vps-1"] = _t.monotonic() - 30.0
            client.portal.call(app.state.run_auto_idle_tick)
            assert "vps-1" in app.state.auto_idle_manual_stopped
            assert "vps-1" in app.state.auto_idle_manual_stopped_at

            # Simulate 46s elapsed (>= 45.0s grace window) while RUNNING: auto-idle clears both
            app.state.auto_idle_manual_stopped_at["vps-1"] = _t.monotonic() - 46.0
            client.portal.call(app.state.run_auto_idle_tick)
            assert "vps-1" not in app.state.auto_idle_manual_stopped
            assert "vps-1" not in app.state.auto_idle_manual_stopped_at

            # Explicit START clears both immediately even inside the 45s window
            client.portal.call(app.state.push_command_to_node, "vps-1", "STOP", {})
            assert "vps-1" in app.state.auto_idle_manual_stopped
            assert "vps-1" in app.state.auto_idle_manual_stopped_at
            client.portal.call(app.state.push_command_to_node, "vps-1", "START", {})
            assert "vps-1" not in app.state.auto_idle_manual_stopped
            assert "vps-1" not in app.state.auto_idle_manual_stopped_at

            # Explicit RESTART also clears both immediately
            client.portal.call(app.state.push_command_to_node, "vps-1", "STOP", {})
            assert "vps-1" in app.state.auto_idle_manual_stopped
            assert "vps-1" in app.state.auto_idle_manual_stopped_at
            client.portal.call(app.state.push_command_to_node, "vps-1", "RESTART", {})
            assert "vps-1" not in app.state.auto_idle_manual_stopped
            assert "vps-1" not in app.state.auto_idle_manual_stopped_at
