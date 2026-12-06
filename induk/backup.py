"""WAL-safe online backup and restore for portable Induk migration."""

from __future__ import annotations

import io
import os
import shutil
import tarfile
import tempfile

from induk.db import IndukDB


_BUNDLE_SUBDIRS = ("jobs", "vpn_pool", "vps_outputs", "files")


def _safe_extract_tar(tar_bytes: bytes, dest_dir: str) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            safe_members: list[tarfile.TarInfo] = []
            for member in tf.getmembers():
                norm = os.path.normpath(member.name)
                if norm.startswith("..") or os.path.isabs(norm) or norm == ".":
                    raise ValueError(f"Unsafe archive path: {member.name}")
                if not (member.isreg() or member.isdir()):
                    raise ValueError(f"Unsafe archive entry type: {member.name}")
                member.mode &= 0o777
                safe_members.append(member)
            tf.extractall(dest_dir, members=safe_members)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError(f"Invalid backup archive: {exc}") from exc


async def export_induk_bundle(db: IndukDB, data_dir: str) -> bytes:
    """Create .tar.gz bundle containing consistent SQLite backup + jobs + vpn_pool + vps_outputs + files."""
    buf = io.BytesIO()
    with tempfile.TemporaryDirectory() as tmpd:
        snap_db = os.path.join(tmpd, "induk.db")
        await db.backup_to(snap_db)
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            tf.add(snap_db, arcname="induk.db")
            for sub in _BUNDLE_SUBDIRS:
                sp = os.path.join(data_dir, sub)
                if os.path.isdir(sp):
                    tf.add(sp, arcname=sub)
    return buf.getvalue()


async def restore_induk_bundle(raw_bytes: bytes, data_dir: str, db: IndukDB) -> dict:
    """Safely validate and restore full backup (.tar.gz flat or induk_data/ nested, or raw SQLite .db)."""
    if not raw_bytes:
        raise ValueError("Empty restore file")
    os.makedirs(data_dir, exist_ok=True)
    restored_subdirs: list[str] = []
    with tempfile.TemporaryDirectory() as tmpd:
        if raw_bytes[:16] == b"SQLite format 3\x00":
            raw_db = os.path.join(tmpd, "induk.db")
            with open(raw_db, "wb") as f:
                f.write(raw_bytes)
            await db.replace_from_file(raw_db)
        else:
            _safe_extract_tar(raw_bytes, tmpd)
            if os.path.isfile(os.path.join(tmpd, "induk.db")):
                base_src = tmpd
            elif os.path.isfile(os.path.join(tmpd, "induk_data", "induk.db")):
                base_src = os.path.join(tmpd, "induk_data")
            else:
                raise ValueError("Invalid backup bundle: missing induk.db")

            await db.replace_from_file(os.path.join(base_src, "induk.db"))
            for sub in _BUNDLE_SUBDIRS:
                src = os.path.join(base_src, sub)
                dst = os.path.join(data_dir, sub)
                if os.path.isdir(src):
                    shutil.rmtree(dst, ignore_errors=True)
                    shutil.copytree(src, dst)
                    restored_subdirs.append(sub)

    await db.init()
    nodes, _ = await db.list_nodes()
    jobs = await db.list_jobs(limit=2000)
    summary = await db.query_bank_summary()
    return {
        "ok": True,
        "restored_nodes": len(nodes),
        "restored_jobs": len(jobs),
        "bank_valid": summary["total"],
        "bank_2fa": summary["twofa_count"],
        "bank_withdrawn": summary["withdrawn_count"],
        "restored_subdirs": restored_subdirs,
    }
