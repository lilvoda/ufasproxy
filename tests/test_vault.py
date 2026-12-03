import pathlib
import sys
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import vault


def _card(upas: str, collector: str, zid: int = 10376, extra_role: str = "-") -> str:
    return "\n".join(
        [
            "STATUS       : [NOT BANNED]  (Normal)",
            "IDENTITY",
            f"  Account    : {upas}",
            "  GUID       : 123456",
            f"  Role ID    : 999 ({zid})",
            f"  Other Srv  : {extra_role}",
            "HERO & SKIN",
            "  Skin       : 55/1134",
            f"  Collector  : {collector}",
        ]
    )


def test_vault_import_take_dedup_and_no_reappear(tmp_path):
    db_path = str(tmp_path / "vault.db")
    src_dir = tmp_path / "src"
    src_dir.mkdir()

    c_world = _card("uWorld:p1", "World Collector (300,000)")
    c_amateur = _card("uAma:p2", "Amateur Collector V (1,200)")
    c_low = _card("uLow:p3", "Collector (500)")
    c_adv = _card("uAdv:p4", "Exalted Collector V (90,000)", zid=57033)
    c_nochar = "STATUS : [NOT BANNED]\nAccount : uNo:p5\nNickname : - (Belum Buat Karakter)"

    txt_path = src_dir / "full_info_upas_valid.txt"
    sep = f"\n\n{'-' * 60}\n\n"
    txt_path.write_text(sep.join([c_world, c_amateur, c_low, c_adv, c_nochar]) + sep, encoding="utf-8")

    # Duplicate inside a zip + one new Exalted card
    c_exalted = _card("uExa:p6", "Exalted Collector V (86,485)")
    zip_path = src_dir / "batch.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("sub/full_info_upas_valid.txt", sep.join([c_world, c_exalted]) + sep)

    conn = vault.open_db(db_path)
    try:
        res1 = vault.import_paths(conn, [str(src_dir)])
        assert res1["added"] == 3  # world, amateur, exalted
        assert res1["duplicate"] == 1
        assert res1["advance"] == 1
        assert res1["below_tier"] == 2  # Collector(500) + nochar

        # Dry run must not consume
        dry = vault.take_accounts(conn, ["world"], limit=1, dry_run=True)
        assert [r["upas"] for r in dry] == ["uWorld:p1"]

        # Take world + exalted -> marked USED
        taken1 = vault.take_accounts(conn, ["world", "exalted"], note="sold")
        assert [r["upas"] for r in taken1] == ["uWorld:p1", "uExa:p6"]

        # Second take for world/exalted returns nothing
        assert vault.take_accounts(conn, ["world", "exalted"]) == []

        # Re-importing the same files must NOT bring USED accounts back
        res2 = vault.import_paths(conn, [str(src_dir)])
        assert res2["added"] == 0
        assert res2["duplicate"] == 4
        assert vault.take_accounts(conn, ["world", "exalted"]) == []

        # Remaining available is only amateur; mark_used consumes it
        assert vault.mark_used(conn, ["uAma:p2|extra"]) == 1
        assert vault.take_accounts(conn, ["all" if False else "amateur"]) == []

        stats = {s["tier"]: s for s in vault.get_stats(conn)}
        assert stats["world"]["used"] == 1 and stats["world"]["available"] == 0
        assert stats["exalted"]["used"] == 1 and stats["exalted"]["available"] == 0
        assert stats["amateur"]["used"] == 1 and stats["amateur"]["available"] == 0
    finally:
        conn.close()


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        test_vault_import_take_dedup_and_no_reappear(pathlib.Path(td))
    print("OK")
