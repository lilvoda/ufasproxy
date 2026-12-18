from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import time

from fastapi.testclient import TestClient

from induk.app import create_app


def _wait_gen_job(client: TestClient, hdr: dict[str, str], job_id: str, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        r = client.get(f"/api/v1/gen/jobs/{job_id}", headers=hdr)
        assert r.status_code == 200, r.text
        j = r.json()["job"]
        if j["status"] in ("done", "failed"):
            return j
        time.sleep(0.05)
    raise AssertionError(f"Gen job {job_id} did not finish within {timeout_s}s")


def test_gen_queue_parallel_dedup_naming_and_isolation(tmp_path):
    data_dir = tmp_path / "data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    today = datetime.now().strftime("%Y%m%d")

    with TestClient(app) as client:
        o_tok = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]
        ohdr = {"X-UI-Token": o_tok}

        assert client.post(
            "/api/v1/users",
            json={"username": "vip_a", "password": "VipAPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_b", "password": "VipBPass123!", "tier": "vip40"},
            headers=ohdr,
        ).status_code == 201

        ahdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_a", "password": "VipAPass123!"}).json()["token"]}
        bhdr = {"X-UI-Token": client.post("/api/v1/auth/login", json={"username": "vip_b", "password": "VipBPass123!"}).json()["token"]}

        # Invalid labels & path traversal rejected
        for bad in ("../evil", "a/b", "vps 1", "a.b", ""):
            r_bad = client.post("/api/v1/gen", json={"vps_label": bad, "count": 50}, headers=ahdr)
            assert r_bad.status_code in (400, 422), (bad, r_bad.status_code)

        # Simultaneous requests from 2 VIP users -> queued FIFO, zero SQLite lock errors, zero duplicates
        def _submit(hdr, label, cnt):
            return client.post("/api/v1/gen", json={"vps_label": label, "count": cnt}, headers=hdr)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_submit, ahdr, "vps1", 250)
            f2 = pool.submit(_submit, bhdr, "vps2", 250)
            r1, r2 = f1.result(), f2.result()

        assert r1.status_code == 202, r1.text
        assert r2.status_code == 202, r2.text
        jid1 = r1.json()["job"]["job_id"]
        jid2 = r2.json()["job"]["job_id"]

        j1 = _wait_gen_job(client, ahdr, jid1)
        j2 = _wait_gen_job(client, bhdr, jid2)
        assert j1["status"] == "done" and j1["generated"] == 250, j1
        assert j2["status"] == "done" and j2["generated"] == 250, j2
        assert j1["filename"] == f"vip_a_{today}_vps1.txt"
        assert j2["filename"] == f"vip_b_{today}_vps2.txt"

        # Tenant isolation on job lookup & file listing
        assert client.get(f"/api/v1/gen/jobs/{jid1}", headers=bhdr).status_code == 403
        a_files = {f["name"] for f in client.get("/api/v1/files/server", headers=ahdr).json()["files"]}
        b_files = {f["name"] for f in client.get("/api/v1/files/server", headers=bhdr).json()["files"]}
        assert j1["filename"] in a_files and j2["filename"] not in a_files
        assert j2["filename"] in b_files and j1["filename"] not in b_files

        # Cross-user global combo_seen.db guarantee: zero overlapping usernames
        c1 = client.get(f"/api/v1/files/server/{j1['filename']}/download", headers=ahdr).text.splitlines()
        c2 = client.get(f"/api/v1/files/server/{j2['filename']}/download", headers=bhdr).text.splitlines()
        u1 = {ln.split(":", 1)[0].lower() for ln in c1 if ":" in ln}
        u2 = {ln.split(":", 1)[0].lower() for ln in c2 if ":" in ln}
        assert len(u1) == 250 and len(u2) == 250
        assert u1.isdisjoint(u2)

        # Same-day collision appends _2.txt, _3.txt
        r_col2 = client.post("/api/v1/gen", json={"vps_label": "vps1", "count": 40}, headers=ahdr)
        r_col3 = client.post("/api/v1/gen", json={"vps_label": "vps1", "count": 40}, headers=ahdr)
        assert r_col2.status_code == 202 and r_col3.status_code == 202
        j_col2 = _wait_gen_job(client, ahdr, r_col2.json()["job"]["job_id"])
        j_col3 = _wait_gen_job(client, ahdr, r_col3.json()["job"]["job_id"])
        assert j_col2["filename"] == f"vip_a_{today}_vps1_2.txt"
        assert j_col3["filename"] == f"vip_a_{today}_vps1_3.txt"

        # Non-owner active queue cap (max 2 active jobs in queue) -> 3rd gets 429
        # Submit 3 large-ish jobs rapidly so the 3rd checks active >= 2
        statuses = []
        for idx in range(3):
            rr = client.post("/api/v1/gen", json={"vps_label": f"cap{idx}", "count": 4000}, headers=ahdr)
            statuses.append(rr.status_code)
            if rr.status_code == 202:
                last_jid = rr.json()["job"]["job_id"]
        assert statuses[:2] == [202, 202]
        assert statuses[2] == 429
        _wait_gen_job(client, ahdr, last_jid, timeout_s=30.0)

        # Gen count upper bound: 200000 allowed by schema, 200001 rejected with 422
        from induk.app import GenRequestBody
        assert GenRequestBody(vps_label="vps1", count=200000).count == 200000
        assert client.post("/api/v1/gen", json={"vps_label": "vps1", "count": 200001}, headers=ahdr).status_code == 422


def test_real_names_db_pure_name_plus_digits(tmp_path):
    import os
    import re
    from induk.gen_service import generate_combos, load_names_db

    db_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "induk", "names_db.json")
    codes, pools, _ = load_names_db(db_path, split_gender=True)
    expected_codes = {"RU", "KZ", "UA", "MX", "PE", "AR", "EG", "PK", "BD", "DE", "FR", "PL", "JP", "KR"}
    assert len(codes) >= 25 and expected_codes.issubset(set(codes)) and all(len(p) >= 60 for p in pools)

    combos = generate_combos(400, db_path=db_path, seen_db=str(tmp_path / "seen.db"))
    assert len(combos) == 400
    banned = {"bank", "mouse", "beer", "phoenix", "king", "star", "golf", "team", "kocak", "gaming", "gamer", "server", "ball", "oven", "usa"}
    for row in combos:
        user, _ = row.split(":", 1)
        m = re.fullmatch(r"([A-Za-z]{3,10})([0-9]{1,5})", user)
        assert m is not None, f"Unexpected format: {user}"
        assert m.group(1).lower() not in banned, f"Non-person stem leaked: {user}"


def test_gen_bulk_labels_owner_100_queue_and_ui_elements(tmp_path):
    from pathlib import Path
    from induk.gen_service import GenQueueLimitError, GenQueueManager

    data_dir = tmp_path / "bulk_data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), password="OwnerPass123!")
    with TestClient(app) as client:
        o_tok = client.post("/api/v1/auth/login", json={"username": "lilvoda", "password": "OwnerPass123!"}).json()["token"]
        ohdr = {"X-UI-Token": o_tok}

        r_bulk = client.post("/api/v1/gen", json={"vps_labels": ["vps1", "vps2", "vps3", "vps4", "vps5"], "count": 20}, headers=ohdr)
        assert r_bulk.status_code == 202, r_bulk.text
        body = r_bulk.json()
        assert body["queued"] == 5 and len(body["jobs"]) == 5
        files = []
        seen_users = set()
        for j in body["jobs"]:
            done = _wait_gen_job(client, ohdr, j["job_id"])
            assert done["status"] == "done" and done["generated"] == 20
            files.append(done["filename"])
            txt = client.get(f"/api/v1/files/server/{done['filename']}/download", headers=ohdr).text.splitlines()
            for ln in txt:
                u = ln.split(":", 1)[0].lower()
                assert u not in seen_users
                seen_users.add(u)
        assert len(set(files)) == 5 and len(seen_users) == 100

        html_txt = client.get("/").text
        assert 'id="gen-vps-list"' in html_txt and 'id="gen-vps-all"' in html_txt and 'id="gen-dl-all-btn"' in html_txt
        assert 'id="gen-label"' not in html_txt

    # Unit check owner 100-job active queue cap and full 100-job visibility in list_jobs()
    mgr = GenQueueManager(
        names_db_path=str(Path(__file__).resolve().parents[1] / "induk" / "names_db.json"),
        seen_db_path=str(tmp_path / "seen100.db"),
        tenant_files_dir_fn=lambda u: str(tmp_path / u),
    )
    assert mgr.MAX_ACTIVE_PER_OWNER == 100
    import asyncio
    mgr._queue = asyncio.Queue()  # hold jobs in queued state without starting background worker
    class _DummyTask:
        def done(self):
            return False
    mgr._worker_task = _DummyTask()  # type: ignore[assignment]
    q100 = mgr.enqueue_batch("lilvoda", vps_labels=[f"v{i}" for i in range(1, 101)], count=10, is_owner=True)
    assert len(q100) == 100
    assert len(mgr.list_jobs(owner_user="lilvoda")) == 100
    import pytest
    with pytest.raises(GenQueueLimitError):
        mgr.enqueue("lilvoda", vps_label="v101", count=10, is_owner=True)
