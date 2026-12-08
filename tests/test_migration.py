import io
import sqlite3
import tarfile

from fastapi.testclient import TestClient
from induk.app import create_app


def test_backup_restore_preserves_tokens_hits_and_migrate_push(tmp_path):
    d1, d2, d3 = tmp_path / "induk1", tmp_path / "induk2", tmp_path / "induk3"
    app1 = create_app(db_path=str(d1 / "induk.db"), api_key="k", data_dir=str(d1), repo_dir=str(tmp_path))
    with TestClient(app1) as c1:
        hdr = {"X-API-Key": "k"}
        tok = c1.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        disp = c1.post(
            "/api/v1/jobs/dispatch",
            json={"vps_ids": ["vps-1"], "mode": "split", "combo_text": "u1:p1"},
            headers=hdr,
        )
        job_id = disp.json()["job_id"]
        c1.post(
            "/api/v1/agent/hits",
            json={"job_id": job_id, "hit_type": "VALID", "lines": ["u1:p1|t|1|n|2026-11-25 00:00:00"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
        c1.post(
            "/api/v1/agent/hits",
            json={"job_id": job_id, "hit_type": "OTP", "lines": ["o2:p2|x@g.com|2026-11-25 00:00:01"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert c1.post("/api/v1/files/server/save", json={"filename": "srv_keep.txt", "content": "x:y\n"}, headers=hdr).status_code == 200

        with c1.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {tok}"}) as ws:
            _ = ws.receive_json()  # START
            mig = c1.post("/api/v1/system/migrate-induk", json={"new_induk_url": "http://new-induk:8000"}, headers=hdr)
            assert mig.status_code == 200
            cmd = ws.receive_json()
            assert cmd["command"]["type"] == "SET_INDUK"
            assert cmd["command"]["payload"]["new_induk_url"] == "http://new-induk:8000"

        bundle = c1.get("/api/v1/system/backup", headers=hdr).content

    # 1) Full restore of flat induk-backup.tar.gz restores nodes, hits, Bank Valid, 2FA Bank, and Server Library files/
    app2 = create_app(db_path=str(d2 / "induk.db"), api_key="k", data_dir=str(d2), repo_dir=str(tmp_path))
    with TestClient(app2) as c2:
        hdr = {"X-API-Key": "k"}
        r = c2.post(
            "/api/v1/system/restore",
            files={"bundle": ("backup.tar.gz", bundle, "application/gzip")},
            headers=hdr,
        )
        assert r.status_code == 200
        rj = r.json()
        assert rj["restored_nodes"] == 1 and rj["bank_valid"] == 1 and rj["bank_2fa"] == 1
        assert "files" in rj["restored_subdirs"]
        assert c2.get("/api/v1/files/server/srv_keep.txt/content", headers=hdr).json()["content"].strip() == "x:y"
        with c2.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {tok}"}) as ws2:
            assert ws2 is not None
        assert "u1:p1|t" in c2.get(f"/api/v1/results/{job_id}?format=txt", headers=hdr).text

        # Corrupt restore returns clean 400
        assert c2.post("/api/v1/system/restore", files={"bundle": ("bad.tar.gz", b"not-a-tar", "application/gzip")}, headers=hdr).status_code == 400

    # 2) Also supports GNU-tar Telegram state_backup.tar.gz format (leading '.' + './etc/' + './induk_data/'), bank .zip, and raw .db
    nested_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:gz") as tf_in, tarfile.open(fileobj=nested_buf, mode="w:gz") as tf_out:
        root_dir = tarfile.TarInfo(name=".")
        root_dir.type = tarfile.DIRTYPE
        root_dir.mode = 0o755
        tf_out.addfile(root_dir)
        etc_dir = tarfile.TarInfo(name="./etc")
        etc_dir.type = tarfile.DIRTYPE
        etc_dir.mode = 0o700
        tf_out.addfile(etc_dir)
        data_dir_ti = tarfile.TarInfo(name="./induk_data")
        data_dir_ti.type = tarfile.DIRTYPE
        data_dir_ti.mode = 0o700
        tf_out.addfile(data_dir_ti)
        raw_db_bytes = b""
        for m in tf_in.getmembers():
            m_new = tarfile.TarInfo(name=f"./induk_data/{m.name.lstrip('./')}")
            m_new.type = m.type
            m_new.mode = 0o500 if m.isdir() else 0o400
            m_new.size = m.size
            if m.isreg():
                fobj = tf_in.extractfile(m)
                data = fobj.read()
                if m.name == "induk.db":
                    raw_db_bytes = data
                tf_out.addfile(m_new, io.BytesIO(data))
            else:
                tf_out.addfile(m_new)

    app3 = create_app(db_path=str(d3 / "induk.db"), api_key="k", data_dir=str(d3), repo_dir=str(tmp_path))
    with TestClient(app3) as c3:
        hdr = {"X-API-Key": "k"}
        rn = c3.post(
            "/api/v1/system/restore",
            files={"bundle": ("state_backup.tar.gz", nested_buf.getvalue(), "application/gzip")},
            headers=hdr,
        )
        assert rn.status_code == 200 and rn.json()["bank_valid"] == 1 and rn.json()["bank_2fa"] == 1
        assert c3.get("/api/v1/files/server/srv_keep.txt/content", headers=hdr).json()["content"].strip() == "x:y"

        # Raw .db file restore also works directly
        assert sqlite3 is not None and raw_db_bytes[:16] == b"SQLite format 3\x00"
        rd = c3.post("/api/v1/system/restore", files={"bundle": ("induk.db", raw_db_bytes, "application/octet-stream")}, headers=hdr)
        assert rd.status_code == 200 and rd.json()["bank_valid"] == 1 and rd.json()["bank_2fa"] == 1

        # Bank Telegram backup .zip (hit_valid.txt + hit_2fa.txt) also restores directly
        import zipfile
        zb = io.BytesIO()
        with zipfile.ZipFile(zb, "w") as zf:
            zf.writestr("hit_valid.txt", "z1:p1|tok1|1|ZNick|2026-12-06 01:00:00\n")
            zf.writestr("hit_2fa.txt", "z2:p2|x@g.com|2026-12-06 01:00:01\n")
        rz = c3.post("/api/v1/system/restore", files={"bundle": ("bank_backup.zip", zb.getvalue(), "application/zip")}, headers=hdr)
        assert rz.status_code == 200 and rz.json()["bank_valid"] >= 2 and rz.json()["bank_2fa"] >= 2

        # Split extras archive (jobs/ or vps_outputs/ without induk.db) & .tar.xz core restore directly
        jobs_buf = io.BytesIO()
        with tarfile.open(fileobj=jobs_buf, mode="w:gz") as jtf:
            ti = tarfile.TarInfo(name="./induk_data/jobs/extra_job_1/hit_note.txt")
            raw_note = b"restored-job-note\n"
            ti.size = len(raw_note)
            ti.mode = 0o644
            jtf.addfile(ti, io.BytesIO(raw_note))
        rj_extra = c3.post("/api/v1/system/restore", files={"bundle": ("server_backup_jobs.tar.gz", jobs_buf.getvalue(), "application/gzip")}, headers=hdr)
        assert rj_extra.status_code == 200 and "jobs" in rj_extra.json()["restored_subdirs"]
        assert (d3 / "jobs" / "extra_job_1" / "hit_note.txt").read_text(encoding="utf-8") == "restored-job-note\n"
        assert (d3 / "files" / "srv_keep.txt").exists()  # existing data_dir files preserved during merge

        xz_buf = io.BytesIO()
        with tarfile.open(fileobj=xz_buf, mode="w:xz") as xtf:
            xti = tarfile.TarInfo(name="./induk_data/induk.db")
            xti.size = len(raw_db_bytes)
            xti.mode = 0o600
            xtf.addfile(xti, io.BytesIO(raw_db_bytes))
        rxz = c3.post("/api/v1/system/restore", files={"bundle": ("state_backup.tar.xz", xz_buf.getvalue(), "application/x-xz")}, headers=hdr)
        assert rxz.status_code == 200 and rxz.json()["restored_nodes"] == 1 and rxz.json()["bank_valid"] == 1
