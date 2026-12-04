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
