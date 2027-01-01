import asyncio
import pytest
from induk.db import IndukDB


@pytest.mark.asyncio
async def test_wal_and_concurrent_writes(tmp_path):
    db = IndukDB(str(tmp_path / "induk.db"))
    await db.init()
    assert (await db.wal_mode()).lower() == "wal"
    await db.register_node("vps-1", "VPS 1", 4, "tok-1")
    await db.create_job("job-a", "split", {})
    await asyncio.gather(
        *[
            db.update_telemetry("vps-1", {"agent_state": "RUNNING", "progress": {"checked": i, "total": 100}})
            for i in range(25)
        ],
        *[
            db.insert_hits("job-a", "vps-1", "VALID", [f"u{i}:p{i}|tok|1|n|2026-11-25 00:00:00"])
            for i in range(25)
        ],
    )
    hits = await db.export_hits("job-a", "VALID", dedup="per_job")
    assert len(hits) == 25


@pytest.mark.asyncio
async def test_command_ack_and_per_job_dedup(tmp_path):
    db = IndukDB(str(tmp_path / "induk.db"))
    await db.init()
    await db.register_node("vps-1", "VPS 1", 4, "secret-token")
    assert await db.verify_agent_token("secret-token") == "vps-1"
    assert await db.verify_agent_token("wrong") is None
    cmd = await db.enqueue_command("vps-1", "START", {"workers": 4})
    assert [c["cmd_id"] for c in await db.get_unacked_commands("vps-1")] == [cmd["cmd_id"]]
    await db.mark_delivered([cmd["cmd_id"]])
    assert len(await db.get_unacked_commands("vps-1")) == 1
    assert await db.ack_command("vps-1", cmd["cmd_id"], ok=True, message="started")
    assert await db.get_unacked_commands("vps-1") == []

    await db.create_job("job-1", "split", {})
    await db.create_job("job-2", "split", {})
    ins1, _ = await db.insert_hits("job-1", "vps-1", "VALID", ["a@b.com:123|x", "a@b.com:123|x"])
    ins2, _ = await db.insert_hits("job-2", "vps-1", "VALID", ["a@b.com:123|x"])
    assert (ins1, ins2) == (1, 1)
    assert len(await db.export_hits(None, "VALID", dedup="global")) == 1


@pytest.mark.asyncio
async def test_update_telemetry_zero_checked_and_offline_kpi(tmp_path):
    db = IndukDB(str(tmp_path / "induk2.db"))
    await db.init()
    await db.register_node("vps-1", "VPS 1", 4, "tok-1")
    await db.register_node("vps-off", "VPS Off", 4, "tok-2")

    async def _tel_at(vid: str) -> float:
        async with db._lock:
            row = db._ensure_conn().execute(
                "SELECT last_telemetry_at FROM nodes WHERE vps_id = ?", (vid,)
            ).fetchone()
            return float(row[0])

    # Warmup (checked=0) must NOT freeze last_telemetry_at even across consecutive polls
    await db.update_telemetry("vps-1", {"agent_state": "RUNNING", "job_id": "j1", "progress": {"checked": 0, "total": 10, "valid": 1, "workers_live": 4}})
    t_first = await _tel_at("vps-1")
    await db.update_telemetry("vps-1", {"agent_state": "RUNNING", "job_id": "j1", "progress": {"checked": 0, "total": 10, "valid": 1, "workers_live": 4}})
    t_second = await _tel_at("vps-1")
    n2 = (await db.list_nodes(offline_after_s=60.0, stall_after_s=180.0))[0][0]
    assert t_second >= t_first and n2["effective_state"] == "RUNNING"

    # Advancing checked>0 then holding checked steady DOES freeze last_telemetry_at
    await db.update_telemetry("vps-1", {"agent_state": "RUNNING", "job_id": "j1", "progress": {"checked": 5, "total": 10, "valid": 2, "workers_live": 4}})
    t_five = await _tel_at("vps-1")
    await db.update_telemetry("vps-1", {"agent_state": "RUNNING", "job_id": "j1", "progress": {"checked": 5, "total": 10, "valid": 2, "workers_live": 4}})
    t_five_again = await _tel_at("vps-1")
    assert t_five_again == t_five

    # OFFLINE node is excluded from KPI summary totals
    await db.update_telemetry("vps-off", {"agent_state": "RUNNING", "job_id": "j1", "progress": {"checked": 9, "total": 10, "valid": 99, "workers_live": 12}})
    async with db._lock:
        conn = db._ensure_conn()
        conn.execute("UPDATE nodes SET last_seen = 1.0 WHERE vps_id = 'vps-off'")
        conn.commit()
    _, summary = await db.list_nodes(offline_after_s=60.0, stall_after_s=180.0)
    assert summary["online_nodes"] == 1
    assert summary["workers_live"] == 4
    assert summary["valid"] == 2


@pytest.mark.asyncio
async def test_db_summary_rate_prefers_smart_cur_rate_with_fallback(tmp_path):
    db = IndukDB(str(tmp_path / "rt.db"))
    await db.init()
    await db.register_node("vps-rt", "VPS RT", 4, "tok-rt")
    await db.register_node("vps-fb", "VPS FB", 4, "tok-fb")
    await db.update_telemetry(
        "vps-rt",
        {"agent_state": "RUNNING", "job_id": "j1", "progress": {"checked": 10, "total": 100, "rate_per_sec": 0.2}, "smart": {"cur_rate": 1.5}},
    )
    await db.update_telemetry(
        "vps-fb",
        {"agent_state": "RUNNING", "job_id": "j1", "progress": {"checked": 10, "total": 100, "rate_per_sec": 0.35}},
    )
    _, summary = await db.list_nodes(offline_after_s=60.0, stall_after_s=180.0)
    assert summary["rate_per_sec"] == 1.85
    assert summary["cpm"] == 111


@pytest.mark.asyncio
async def test_db_cache_size_filter_withdrawn_and_debounced_telemetry_flush(tmp_path):
    db = IndukDB(str(tmp_path / "opt.db"))
    await db.init()
    async with db._lock:
        cs = int(db._ensure_conn().execute("PRAGMA cache_size;").fetchone()[0])
    assert cs == -65536

    await db.register_node("vps-opt", "VPS Opt", 4, "tok-opt")
    await db.create_job("job-opt", "split", {})
    ins, rec = await db.insert_hits("job-opt", "vps-opt", "VALID", [f"u{i}:p{i}|tok" for i in range(15)])
    assert (ins, rec) == (15, 15)

    # First telemetry flushes; second within 30s stays in RAM until close()
    await db.update_telemetry("vps-opt", {"agent_state": "RUNNING", "job_id": "job-opt", "progress": {"checked": 1, "total": 15}})
    await db.update_telemetry("vps-opt", {"agent_state": "RUNNING", "job_id": "job-opt", "progress": {"checked": 12, "total": 15}})
    nodes_mem, _ = await db.list_nodes()
    assert nodes_mem[0]["telemetry"]["progress"]["checked"] == 12
    # Before close, DB still has checked=1 (debounced); after close, DB has checked=12
    async with db._lock:
        raw_t = db._ensure_conn().execute("SELECT telemetry_json FROM nodes WHERE vps_id = 'vps-opt'").fetchone()[0]
        assert '"checked": 1,' in raw_t or '"checked":1,' in raw_t
    await db.close()

    import sqlite3
    with sqlite3.connect(str(tmp_path / "opt.db")) as chk:
        flushed_t = chk.execute("SELECT telemetry_json FROM nodes WHERE vps_id = 'vps-opt'").fetchone()[0]
        assert '"checked": 12' in flushed_t or '"checked":12' in flushed_t

    # Bounded filter_withdrawn_keys & cache invalidation
    db2 = IndukDB(str(tmp_path / "opt.db"))
    await db2.init()
    await db2.upsert_bank_items([{"upas": "wd_user:pw1", "status": "valid"}, {"upas": "keep_user:pw2", "status": "valid"}])
    await db2.withdraw_bank_items(["wd_user:pw1"], batch_tag="b1")
    assert await db2.filter_withdrawn_keys(["wd_user:pw1", "keep_user:pw2"]) == {"wd_user:pw1"}
    assert await db2.list_withdrawn_keys() == {"wd_user:pw1"}
    await db2.unmark_withdrawn(["wd_user:pw1"])
    assert await db2.filter_withdrawn_keys(["wd_user:pw1"]) == set()
    await db2.close()
