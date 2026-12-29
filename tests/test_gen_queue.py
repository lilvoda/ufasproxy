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
        assert 'id="gen-card"' not in html_txt and 'id="gen-vps-list"' not in html_txt and 'id="auto-loop-card"' in html_txt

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


def test_gen_cli_token_access_scope_dedup_and_security(tmp_path):
    data_dir = tmp_path / "sec_data"
    app = create_app(
        db_path=str(data_dir / "induk.db"),
        data_dir=str(data_dir),
        api_key="OwnerApiKey99!",
        password="OwnerPass123!",
        turnstile_site_key="1x00000000000000000000AA",
        turnstile_secret_key="1x0000000000000000000000000000000AA",
    )

    with TestClient(app) as client:
        ohdr = {"X-API-Key": "OwnerApiKey99!"}
        assert client.post(
            "/api/v1/users",
            json={"username": "vip_sec", "password": "VipSecPass123!", "tier": "vip20"},
            headers=ohdr,
        ).status_code == 201
        app.state.turnstile_verify_fn = lambda _t, _ip: __import__("asyncio").sleep(0, result=True)
        vip_tok = client.post(
            "/api/v1/auth/login",
            json={"username": "vip_sec", "password": "VipSecPass123!", "turnstile_token": "ok"},
        ).json()["token"]
        vhdr = {"X-UI-Token": vip_tok}

        # 1. VIP cannot mint/list/revoke gen CLI tokens or access /api/v1/gen/cli/*
        assert client.post("/api/v1/gen/tokens", json={"label": "vip-try"}, headers=vhdr).status_code == 403
        assert client.get("/api/v1/gen/tokens", headers=vhdr).status_code == 403
        assert client.get("/api/v1/gen/cli/status", headers=vhdr).status_code == 401
        assert client.post("/api/v1/gen/cli/pull", json={"count": 10}, headers=vhdr).status_code == 401

        # 2. Owner creates scoped gcli token (raw token returned ONCE; list only shows prefix/metadata)
        r_tok = client.post(
            "/api/v1/gen/tokens",
            json={"label": "pc-rumah", "max_count": 500, "expires_days": 7},
            headers=ohdr,
        )
        assert r_tok.status_code == 201, r_tok.text
        tok_obj = r_tok.json()["token"]
        raw_gcli = tok_obj["token"]
        tid = tok_obj["token_id"]
        assert raw_gcli.startswith("gcli_")

        r_list = client.get("/api/v1/gen/tokens", headers=ohdr)
        assert r_list.status_code == 200
        row_meta = r_list.json()["tokens"][0]
        assert "token" not in row_meta and "token_hash" not in row_meta
        assert raw_gcli not in r_list.text and row_meta["token_prefix"].startswith("gcli_")

        ghdr = {"Authorization": f"Bearer {raw_gcli}"}

        # 3. Scope isolation: gcli token MUST be rejected everywhere outside /api/v1/gen/cli/*
        for method, route in (
            ("GET", "/api/v1/users"),
            ("GET", "/api/v1/vps"),
            ("GET", "/api/v1/files/server"),
            ("GET", "/api/v1/system/backup"),
            ("POST", "/api/v1/gen"),
            ("GET", "/api/v1/agent/pending-commands"),
        ):
            rr = client.request(method, route, headers=ghdr)
            assert rr.status_code in (401, 403), (route, rr.status_code)

        # 4. Scoped gcli token accesses Induk combo_seen.db even with Turnstile active
        st = client.get("/api/v1/gen/cli/status", headers=ghdr)
        assert st.status_code == 200 and st.json()["seen_total"] == 0 and st.json()["max_count"] == 500

        # Validation guards: exceeding token max_count / bad country / bad gender rejected
        assert client.post("/api/v1/gen/cli/pull", json={"count": 501}, headers=ghdr).status_code == 400
        assert client.post("/api/v1/gen/cli/pull", json={"count": 10, "countries": ["../bad"]}, headers=ghdr).status_code == 400
        assert client.post("/api/v1/gen/cli/pull", json={"count": 10, "gender": "robot"}, headers=ghdr).status_code == 400

        p1 = client.post("/api/v1/gen/cli/pull", json={"count": 120, "countries": ["ID"]}, headers=ghdr)
        assert p1.status_code == 200, p1.text
        d1 = p1.json()
        assert d1["count"] == 120 and d1["seen_total"] == 120 and len(d1["combos"]) == 120

        p2 = client.post("/api/v1/gen/cli/pull", json={"count": 120, "countries": ["ID"]}, headers=ghdr)
        assert p2.status_code == 200
        d2 = p2.json()
        assert d2["count"] == 120 and d2["seen_total"] == 240
        u1 = {x.split(":", 1)[0].lower() for x in d1["combos"]}
        u2 = {x.split(":", 1)[0].lower() for x in d2["combos"]}
        assert u1.isdisjoint(u2)

        # Web /api/v1/gen job shares the exact same combo_seen.db -> zero overlap with CLI pulls
        r_web = client.post("/api/v1/gen", json={"vps_label": "vweb", "count": 80}, headers=ohdr)
        assert r_web.status_code == 202
        j_web = _wait_gen_job(client, ohdr, r_web.json()["job"]["job_id"])
        web_lines = client.get(f"/api/v1/files/server/{j_web['filename']}/download", headers=ohdr).text.splitlines()
        u_web = {x.split(":", 1)[0].lower() for x in web_lines}
        assert len(u_web) == 80 and u_web.isdisjoint(u1 | u2)

        # Usage accounting recorded
        meta_after = client.get("/api/v1/gen/tokens", headers=ohdr).json()["tokens"][0]
        assert meta_after["total_pulled"] == 240 and meta_after["last_used_at"] > 0

        # 5. Revoking token immediately blocks further CLI access
        assert client.delete(f"/api/v1/gen/tokens/{tid}", headers=ohdr).status_code == 200
        assert client.get("/api/v1/gen/cli/status", headers=ghdr).status_code == 401
        assert client.post("/api/v1/gen/cli/pull", json={"count": 10}, headers=ghdr).status_code == 401

        # 6. Brute-force invalid gcli tokens trigger 429 rate limit
        statuses = [client.get("/api/v1/gen/cli/status", headers={"X-Gen-Token": "gcli_wrong_token_0000000"}).status_code for _ in range(11)]
        assert 429 in statuses


def test_gen_service_caches_chunked_probes_and_gzip(tmp_path):
    import json
    import os
    import time
    from pathlib import Path
    from induk import gen_service

    seen_p = tmp_path / "seen_cache.db"
    db_src = Path(__file__).resolve().parents[1] / "induk" / "names_db.json"
    db_copy = tmp_path / "names_db.json"
    db_copy.write_bytes(db_src.read_bytes())

    # 1. count_seen_db cache + exact delta updates on generate_combos & save_seen_keys
    assert gen_service.count_seen_db(str(seen_p)) == 0
    rows_2500 = gen_service.generate_combos(2500, db_path=str(db_copy), seen_db=str(seen_p))
    assert len(rows_2500) == 2500
    assert gen_service.count_seen_db(str(seen_p)) == 2500

    first_key = rows_2500[0].split(":", 1)[0].lower()
    gen_service.save_seen_keys([first_key, "extra_key_one", "extra_key_two", "extra_key_one"], str(seen_p))
    assert gen_service.count_seen_db(str(seen_p)) == 2502

    # Missing file resets cache
    seen_p.unlink()
    assert gen_service.count_seen_db(str(seen_p)) == 0

    # Cache hit returns cached value; expired TTL triggers fresh read from SQLite
    gen_service.save_seen_keys(["alpha1", "beta2"], str(seen_p))
    assert gen_service.count_seen_db(str(seen_p)) == 2
    abs_seen = os.path.abspath(str(seen_p))
    with gen_service._SEEN_COUNT_LOCK:
        cnt_val, _ = gen_service._SEEN_COUNT_CACHE[abs_seen]
        gen_service._SEEN_COUNT_CACHE[abs_seen] = (cnt_val + 999, time.monotonic())
    assert gen_service.count_seen_db(str(seen_p)) == 1001
    with gen_service._SEEN_COUNT_LOCK:
        gen_service._SEEN_COUNT_CACHE[abs_seen] = (cnt_val + 999, time.monotonic() - 301.0)
    assert gen_service.count_seen_db(str(seen_p)) == 2

    # 2. load_names_db caches identical file metadata and invalidates on mtime/size change
    c1, p1, w1 = gen_service.load_names_db(str(db_copy), countries=["ID"], split_gender=True)
    c2, p2, w2 = gen_service.load_names_db(str(db_copy), countries=["ID"], split_gender=True)
    assert c1 == c2 and p1 == p2 and w1 == w2
    custom_db = tmp_path / "custom_names.json"
    custom_db.write_text(json.dumps({"weights": {"XX": 1}, "countries": {"XX": ["AlphaOne", "BetaTwo"]}}), encoding="utf-8")
    _, p_old, _ = gen_service.load_names_db(str(custom_db))
    assert p_old == [["Alphaone", "Betatwo"]]
    custom_db.write_text(json.dumps({"weights": {"XX": 1}, "countries": {"XX": ["GammaThree", "DeltaFour", "EchoFive"]}}), encoding="utf-8")
    os.utime(custom_db, (time.time() + 5, time.time() + 5))
    _, p_new, _ = gen_service.load_names_db(str(custom_db))
    assert p_new == [["Gammathree", "Deltafour", "Echofive"]]

    # 3. GZipMiddleware compresses >=1024B pull responses and leaves small responses uncompressed
    data_dir = tmp_path / "gz_data"
    app = create_app(db_path=str(data_dir / "induk.db"), data_dir=str(data_dir), api_key="GzKey99!", password="OwnerPass123!")
    with TestClient(app) as client:
        ohdr = {"X-API-Key": "GzKey99!"}
        r_tok = client.post("/api/v1/gen/tokens", json={"label": "gz-test", "max_count": 5000, "expires_days": 1}, headers=ohdr)
        gcli = r_tok.json()["token"]["token"]
        ghdr = {"Authorization": f"Bearer {gcli}", "Accept-Encoding": "gzip"}

        r_small = client.get("/api/v1/gen/cli/status", headers=ghdr)
        assert r_small.status_code == 200
        assert "gzip" not in (r_small.headers.get("content-encoding") or "").lower()

        r_big = client.post("/api/v1/gen/cli/pull", json={"count": 500}, headers=ghdr)
        assert r_big.status_code == 200
        assert (r_big.headers.get("content-encoding") or "").lower() == "gzip"
        body_big = r_big.json()
        assert body_big["count"] == 500 and body_big["seen_total"] == 500 and len(body_big["combos"]) == 500

    # 4. seen_meta O(1) reconciliation on legacy DB missing seen_meta + sorted key persistence
    import sqlite3
    legacy_db = tmp_path / "legacy_seen.db"
    with sqlite3.connect(str(legacy_db)) as lcon:
        lcon.execute("CREATE TABLE seen (u TEXT PRIMARY KEY)")
        lcon.executemany("INSERT INTO seen (u) VALUES (?)", [(f"legacy_{i}",) for i in range(7)])
        lcon.commit()
    with gen_service._SEEN_COUNT_LOCK:
        gen_service._SEEN_COUNT_CACHE.clear()
    assert gen_service.count_seen_db(str(legacy_db)) == 7
    with sqlite3.connect(str(legacy_db)) as lcon:
        meta_row = lcon.execute("SELECT v FROM seen_meta WHERE k = 'count'").fetchone()
        assert meta_row is not None and int(meta_row[0]) == 7
