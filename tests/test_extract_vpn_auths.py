import json
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import extract_vpn_auths as ex


def test_parse_accounts_mixed_formats():
    raw = """
    # comment
    nord|a@b.com|Pass123!
    proton:c@d.com:P:ass456
    cyberghost|e@f.com|CgPass
    surfshark\tg@h.com\tSsPass
    only@two.com:DefaultPass
    """
    rows = ex.parse_accounts(raw, default_provider="surfshark")
    assert rows == [
        ("nord", "a@b.com", "Pass123!"),
        ("proton", "c@d.com", "P:ass456"),
        ("cyberghost", "e@f.com", "CgPass"),
        ("surfshark", "g@h.com", "SsPass"),
        ("surfshark", "only@two.com", "DefaultPass"),
    ]


def test_extract_credentials_all_four_providers():
    nord_txt = "Service credentials\nUsername\nJ5cbg7PGCZv64pdicWBsXr5n\nCopy\nPassword\n2wvV96RN1kR3yBE3e9eLot2y\nCopy"
    assert ex.extract_credentials_from_text("nord", nord_txt) == ("J5cbg7PGCZv64pdicWBsXr5n", "2wvV96RN1kR3yBE3e9eLot2y")

    proton_txt = "OpenVPN / IKEv2 username\nabCDef1234567890\nPassword\nPqRsTuVwXyZ12345678"
    assert ex.extract_credentials_from_text("proton", proton_txt) == ("abCDef1234567890", "PqRsTuVwXyZ12345678")

    cg_txt = "Manual Setup\nUser Name\ncg_dev_991234\nPassword\nSuperSecretCg#9"
    assert ex.extract_credentials_from_text("cyberghost", cg_txt) == ("cg_dev_991234", "SuperSecretCg#9")

    ss_txt = "OpenVPN credentials\nUsername\nssUser12345678901234\nPassword\nssPass12345678901234"
    assert ex.extract_credentials_from_text("surfshark", ss_txt) == ("ssUser12345678901234", "ssPass12345678901234")


def test_save_local_and_upload_to_induk(tmp_path: Path):
    out_dir = tmp_path / "out"
    rec = ex.save_local_record(str(out_dir), "nord", "cheraser@audrianaputri.com", "u1234567", "p1234567", 3.0)
    assert (Path(rec["auth_dir"]) / "auth.txt").read_text(encoding="utf-8") == "u1234567\np1234567\n"
    jl = [json.loads(x) for x in (out_dir / "extracted_auths.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(jl) == 1 and jl[0]["provider"] == "nord"

    fake_resp = mock.MagicMock()
    fake_resp.read.return_value = b'{"ok":true,"dir":"vpns-nord-1"}'
    fake_resp.__enter__.return_value = fake_resp
    with mock.patch("urllib.request.urlopen", return_value=fake_resp) as m_open:
        res = ex.upload_to_induk("https://veil-store.web.id", "secret-key", "nord", "u1234567", "p1234567", 3.0)
        assert res["ok"] is True
        req = m_open.call_args.args[0]
        assert req.full_url == "https://veil-store.web.id/api/v1/vpn/gateway/auths/add"
        body = json.loads(req.data.decode("utf-8"))
        assert body == {"provider": "nord", "username": "u1234567", "password": "p1234567", "expire_days": 3.0}
