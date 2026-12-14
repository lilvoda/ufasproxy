"""WAL-safe online backup and restore for portable Induk migration."""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import posixpath
import shutil
import tarfile
import tempfile
import zipfile

from induk.card_parser import parse_full_card, parse_hit_2fa_line, parse_hit_valid_line, split_full_cards
from induk.db import IndukDB


_BUNDLE_SUBDIRS = ("jobs", "vpn_pool", "vps_outputs", "files", "tenants")
_MAX_ARCHIVE_ENTRIES = 25000
_MAX_ENTRY_BYTES = 256 * 1024 * 1024
_MAX_TOTAL_BYTES = 1024 * 1024 * 1024


def _validate_rel_member(name: str) -> str:
    rel = posixpath.normpath((name or "").replace("\\", "/"))
    first = rel.split("/", 1)[0]
    if rel.startswith("..") or rel.startswith("/") or os.path.isabs(rel) or ":" in first:
        raise ValueError(f"Unsafe archive path: {name}")
    return rel


def _safe_extract_tar(tar_bytes: bytes, dest_dir: str) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
            safe_members: list[tarfile.TarInfo] = []
            total_bytes = 0
            for idx, member in enumerate(tf.getmembers()):
                if idx >= _MAX_ARCHIVE_ENTRIES:
                    raise ValueError("Archive exceeds entry count limit")
                rel = _validate_rel_member(member.name)
                if rel in (".", "") and member.isdir():
                    continue
                if rel in (".", ""):
                    raise ValueError(f"Unsafe archive path: {member.name}")
                if member.issym() or member.islnk() or not (member.isreg() or member.isdir()):
                    raise ValueError(f"Unsafe archive entry type: {member.name}")
                if member.isreg():
                    if member.size < 0 or member.size > _MAX_ENTRY_BYTES:
                        raise ValueError(f"Archive entry too large: {member.name}")
                    total_bytes += member.size
                    if total_bytes > _MAX_TOTAL_BYTES:
                        raise ValueError("Archive exceeds uncompressed size limit")
                member.name = rel
                member.mode = (member.mode & 0o777) | (0o700 if member.isdir() else 0o600)
                safe_members.append(member)
            kw = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
            tf.extractall(dest_dir, members=safe_members, **kw)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError(f"Invalid backup archive: {exc}") from exc


def _safe_extract_zip(zip_bytes: bytes, dest_dir: str) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            total_bytes = 0
            infos = zf.infolist()
            if len(infos) > _MAX_ARCHIVE_ENTRIES:
                raise ValueError("Zip archive exceeds entry count limit")
            for info in infos:
                if info.is_dir():
                    continue
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ValueError(f"Unsafe symlink in zip: {info.filename}")
                if info.file_size > _MAX_ENTRY_BYTES:
                    raise ValueError(f"Zip entry too large: {info.filename}")
                total_bytes += info.file_size
                if total_bytes > _MAX_TOTAL_BYTES:
                    raise ValueError("Zip archive exceeds uncompressed size limit")
                rel = _validate_rel_member(info.filename)
                if rel in (".", ""):
                    continue
                target = os.path.join(dest_dir, *rel.split("/"))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                chunks: list[bytes] = []
                entry_len = 0
                with zf.open(info, "r") as zfh, open(target, "wb") as f:
                    while True:
                        blk = zfh.read(65536)
                        if not blk:
                            break
                        entry_len += len(blk)
                        if entry_len > _MAX_ENTRY_BYTES:
                            raise ValueError(f"Zip entry payload exceeds limit: {info.filename}")
                        if sum(len(v) for v in out.values()) + entry_len > _MAX_TOTAL_BYTES:
                            raise ValueError("Zip archive exceeds uncompressed size limit")
                        chunks.append(blk)
                        f.write(blk)
                out[rel] = b"".join(chunks)
    except (zipfile.BadZipFile, OSError, EOFError) as exc:
        raise ValueError(f"Invalid zip backup: {exc}") from exc
    return out


def _locate_extracted_base(tmpd: str) -> str:
    for cand in (tmpd, os.path.join(tmpd, "induk_data")):
        if os.path.isfile(os.path.join(cand, "induk.db")):
            return cand
    for entry in sorted(os.listdir(tmpd)):
        sub = os.path.join(tmpd, entry)
        if os.path.isdir(sub) and os.path.isfile(os.path.join(sub, "induk.db")):
            return sub
    raise ValueError("Invalid backup bundle: missing induk.db")


def _locate_subdir_base(tmpd: str) -> str | None:
    """Locate extracted directory containing _BUNDLE_SUBDIRS for split extras archives."""
    cands = [tmpd, os.path.join(tmpd, "induk_data")]
    cands.extend(os.path.join(tmpd, e) for e in sorted(os.listdir(tmpd)) if os.path.isdir(os.path.join(tmpd, e)))
    for cand in cands:
        if any(os.path.isdir(os.path.join(cand, sub)) for sub in _BUNDLE_SUBDIRS):
            return cand
    return None


def _copy_bundle_subdirs(base_src: str, data_dir: str, *, merge: bool = False) -> list[str]:
    copied: list[str] = []
    for sub in _BUNDLE_SUBDIRS:
        src = os.path.join(base_src, sub)
        dst = os.path.join(data_dir, sub)
        if os.path.isdir(src):
            if not merge:
                shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(src, dst, dirs_exist_ok=merge)
            copied.append(sub)
    return copied


async def export_induk_bundle_to_file(db: IndukDB, data_dir: str) -> str:
    """Create .tar.gz bundle on disk inside a temp directory and return its file path."""
    tmpd = tempfile.mkdtemp(prefix="induk_bak_")
    try:
        snap_db = os.path.join(tmpd, "induk.db")
        out_tgz = os.path.join(tmpd, "induk-backup.tar.gz")
        await db.backup_to(snap_db)

        def _pack() -> str:
            with tarfile.open(out_tgz, mode="w:gz") as tf:
                tf.add(snap_db, arcname="induk.db")
                for sub in _BUNDLE_SUBDIRS:
                    sp = os.path.join(data_dir, sub)
                    if os.path.isdir(sp):
                        tf.add(sp, arcname=sub)
            return out_tgz

        return await asyncio.to_thread(_pack)
    except Exception:
        shutil.rmtree(tmpd, ignore_errors=True)
        raise


async def export_induk_bundle(db: IndukDB, data_dir: str) -> bytes:
    """Create .tar.gz bundle containing consistent SQLite backup + jobs + vpn_pool + vps_outputs + files."""
    out_tgz = await export_induk_bundle_to_file(db, data_dir)
    try:
        return await asyncio.to_thread(lambda: open(out_tgz, "rb").read())
    finally:
        shutil.rmtree(os.path.dirname(out_tgz), ignore_errors=True)


async def restore_induk_bundle(raw_bytes: bytes, data_dir: str, db: IndukDB, owner_user: str = "lilvoda") -> dict:
    """Safely validate and restore full backup (.tar.gz/.tgz flat or induk_data/ nested, .db, or bank .zip)."""
    if not raw_bytes:
        raise ValueError("Empty restore file")
    eff_owner = (owner_user or "lilvoda").strip() or "lilvoda"
    os.makedirs(data_dir, exist_ok=True)
    restored_subdirs: list[str] = []
    with tempfile.TemporaryDirectory() as tmpd:
        if raw_bytes[:16] == b"SQLite format 3\x00":
            raw_db = os.path.join(tmpd, "induk.db")
            await asyncio.to_thread(lambda: open(raw_db, "wb").write(raw_bytes))
            await db.replace_from_file(raw_db)
        elif raw_bytes[:4] == b"PK\x03\x04":
            entries = await asyncio.to_thread(_safe_extract_zip, raw_bytes, tmpd)
            if any(k == "induk.db" or k.endswith("/induk.db") for k in entries):
                base_src = await asyncio.to_thread(_locate_extracted_base, tmpd)
                await db.replace_from_file(os.path.join(base_src, "induk.db"))
                restored_subdirs = await asyncio.to_thread(_copy_bundle_subdirs, base_src, data_dir)
            else:
                def _parse_bank_zip() -> list[dict]:
                    recs: list[dict] = []
                    for rel, raw in entries.items():
                        base = rel.rsplit("/", 1)[-1]
                        txt = raw.decode("utf-8", errors="ignore")
                        if base == "hit_valid.txt":
                            for ln in txt.splitlines():
                                if r := parse_hit_valid_line(ln, source_folder="tg_backup"):
                                    recs.append(r)
                        elif base == "full_info_upas_valid.txt" or rel.startswith("full_info_by_collector/"):
                            fb = rel if rel.startswith("full_info_by_collector/") else ""
                            for card in split_full_cards(txt):
                                if r := parse_full_card(card, fallback_bucket=fb, source_folder="tg_backup"):
                                    recs.append(r)
                        elif base == "hit_2fa.txt":
                            for ln in txt.splitlines():
                                if r := parse_hit_2fa_line(ln, source_folder="tg_backup"):
                                    recs.append(r)
                    return recs

                recs = await asyncio.to_thread(_parse_bank_zip)
                if not recs:
                    raise ValueError("Invalid backup archive: missing induk.db or bank data")
                await db.clear_bank_tombstones(
                    [str(r.get("norm_key") or "") for r in recs if r.get("norm_key")],
                    owner_user=eff_owner,
                )
                await db.upsert_bank_items(recs, skip_withdrawn=False, prefer_newer=False, owner_user=eff_owner)
                restored_subdirs = ["bank_zip"]
        else:
            await asyncio.to_thread(lambda: _safe_extract_tar(raw_bytes, tmpd))
            db_base: str | None = None
            with contextlib.suppress(ValueError):
                db_base = _locate_extracted_base(tmpd)
            if db_base is not None:
                await db.replace_from_file(os.path.join(db_base, "induk.db"))
                restored_subdirs = await asyncio.to_thread(_copy_bundle_subdirs, db_base, data_dir)
            else:
                sub_base = _locate_subdir_base(tmpd)
                if sub_base is None:
                    raise ValueError("Invalid backup bundle: missing induk.db")
                restored_subdirs = await asyncio.to_thread(_copy_bundle_subdirs, sub_base, data_dir, merge=True)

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
