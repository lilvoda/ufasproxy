import json
import sys
import types

# Allow running unit tests inside .venv_induk without full Patchright/Playwright binaries
if "playwright" not in sys.modules:
    try:
        import playwright.async_api  # noqa: F401
    except ImportError:
        pw = types.ModuleType("playwright")
        pw_async = types.ModuleType("playwright.async_api")
        pw_async.async_playwright = None
        pw.async_api = pw_async
        sys.modules["playwright"] = pw
        sys.modules["playwright.async_api"] = pw_async

if "Crypto.Cipher" not in sys.modules:
    try:
        import Crypto.Cipher  # noqa: F401
    except ImportError:
        cr = types.ModuleType("Crypto")
        cc = types.ModuleType("Crypto.Cipher")
        cc.AES = object()
        cr.Cipher = cc
        sys.modules["Crypto"] = cr
        sys.modules["Crypto.Cipher"] = cc

if "zstandard" not in sys.modules:
    try:
        import zstandard  # noqa: F401
    except ImportError:
        sys.modules["zstandard"] = types.ModuleType("zstandard")

import info as _info
import old_browser_vpn as obv


def test_status_snapshot_gateway_and_induk_host_route(tmp_path):
    snap = obv._build_status_snapshot(
        obv.stats,
        obv._PERF,
        None,
        [],
        ["ok"],
        {"cause": "WAF", "at": 1.0},
        live_pool=[{"server": "http://168.144.36.170:20001"}],
        vpnpool_cfg={"api_url": "http://168.144.36.170:8080", "api_lease_id": "abc", "rotating": set()},
    )
    assert "stats" in snap and "smart" in snap and "vpn" in snap
    assert snap["vpn"]["mode"] == "ufasproxy" and snap["vpn"]["proxy_live"] == 1
    assert "target_workers" in snap["smart"] and "node_score" in snap["vpn"]

    p = tmp_path / "status.json"
    obv._write_json_atomic(str(p), snap)
    assert json.loads(p.read_text())["smart"]["last_heal"]["cause"] == "WAF"
    assert obv._resolve_host_ipv4("127.0.0.1") == "127.0.0.1"
    assert obv._build_induk_bypass_route_cmd("1.2.3.4", "eth0", "1.2.3.1") == [
        "route",
        "replace",
        "1.2.3.4/32",
        "via",
        "1.2.3.1",
        "dev",
        "eth0",
    ]


def test_vpncoordinator_recursive_provider_subfolders_and_per_dir_auth(tmp_path, monkeypatch):
    monkeypatch.setattr(obv, "_find_openvpn_bin", lambda: "openvpn")
    for prov in ("vpns-proton", "vpns-surfshark"):
        d = tmp_path / "vpns_assigned" / prov
        d.mkdir(parents=True)
        (d / "auth.txt").write_text(f"u_{prov}\np_{prov}\n")
        (d / f"{prov}_0.ovpn").write_text("client\n")
    vc = obv.VpnCoordinator(ovpn_dir=str(tmp_path / "vpns_assigned"), ip_check=False)
    assert len(vc.ovpn_files) == 2
    cmd0 = vc._build_ovpn_cmd(vc.ovpn_files[0], is_win=False)
    cmd1 = vc._build_ovpn_cmd(vc.ovpn_files[1], is_win=False)
    a0 = cmd0[cmd0.index("--auth-user-pass") + 1]
    a1 = cmd1[cmd1.index("--auth-user-pass") + 1]
    assert a0 != a1 and "vpns-proton" in a0 and "vpns-surfshark" in a1


def test_full_upas_info_formatter_and_collector_buckets():
    binds, reg_ts = _info.parse_binds([
        {0: "mt-and_1", 1: {"email": "a@b.com", "register_time": "1619606100"}},
        {0: "gg_123", 1: {"email": "g@gmail.com"}},
    ])
    assert reg_ts == 1619606100 and "a@b.com" in binds["Moonton"] and "g@gmail.com" in binds["Google"]
    lbl, bkt = _info.map_collector(49420)
    assert lbl == "Renowned Collector V (49,420)" and bkt == "04_renowned_collector.txt"
    banned, binfo = _info.inspect_ban({"ban_reason": "24", "endtime_day": 30})
    assert banned and binfo["reason_name"] == "Cheating in Ranked Match"
    card = _info.format_full_card({
        "upas": "u:p", "guid": 123, "no_role": False, "ban_seen": False, "ban_info": {},
        "nick": "Hero", "rid": 111, "zid": 222, "other_roles": [], "level": 45,
        "country": "ID", "alamat": "Indonesia", "squad": "-", "dibuat": "28 Apr 2021 17:35 WIB",
        "last_on": "-", "last_match": "-", "binds": binds, "v2l": False,
        "risk": "Low", "flags_pct": 0.0, "credits": 100, "followers": 10, "likes": 20,
        "bp": 1000, "diamonds": 5, "tickets": 2, "rank_now": "Epic II", "rank_max": "Mythic 10",
        "wr": "55.00%  (11/20)", "heroes": 19, "skins": 8,
        "sup": 0, "grd": 0, "exq": 0, "dlx": 1, "exc": 0, "com": 7, "collector": lbl,
    })
    assert "STATUS       : [NOT BANNED]  (Normal)" in card and "BINDS (UNMASKED)" in card and "WALLET" in card
    norole_card = _info.format_full_card({
        "upas": "x:y", "guid": 456, "no_role": True, "ban_seen": False, "ban_info": {},
        "binds": binds, "v2l": True, "country": "ID",
    })
    assert "No Character Created" in norole_card and "2FA        : ACTIVE" in norole_card
    assert obv._extract_ban_reason(None) is None
    assert obv._extract_ban_reason({"full_data": {"ban_seen": False}}) is None
    assert obv._extract_ban_reason({"full_data": {"ban_seen": True, "ban_info": {"reason_name": "Cheat"}}}) == "Cheat"


def test_full_upas_info_accuracy_fixes(monkeypatch):
    # Official server tier enum takes precedence over linear fallback
    assert _info.map_collector(2080, 3) == ("Amateur Collector III (2,080)", "08_amateur_collector.txt")
    assert _info.map_collector(7400, 9) == ("Junior Collector II (7,400)", "07_junior_collector.txt")
    assert _info.map_collector(10030, 11) == ("Seasoned Collector V (10,030)", "06_seasoned_collector.txt")
    assert _info.map_collector(110585, 28) == ("Exalted Collector III (110,585)", "03_exalted_collector.txt")
    assert _info.map_collector(300000, 36) == ("World Collector (300,000)", "01_world_collector.txt")
    assert _info._safe_rank(None) == "Unknown"

    # Multi-server rd selection matches target zone_id
    rd_multi = {0: [{0: 1271, 1: 15164, 3: 34, 136: {9: 4085}}, {0: 1271, 1: 57055, 3: 111, 136: {9: 110585}}]}
    assert _info._select_role_detail(rd_multi, 57055)[3] == 111

    class _FakeDM:
        devices = ["and_bad", "and_good"]
        def __init__(self):
            self.failed = set()
            self.idx = 0
        def get_next_device(self, exclude_device=None):
            d = self.devices[self.idx % len(self.devices)]
            self.idx += 1
            return d
        def mark_device_failure(self, d):
            self.failed.add(d)

    state = {"ri_calls": 0, "rd_calls": 0}
    class _FakeConn:
        def __init__(self, device_id, device_manager=None):
            self.device_id = device_id
        def connect(self): pass
        def cleanup(self): pass
        def login_to_login_server(self):
            return self.device_id != "and_bad"
        def get_game_server(self): return True
        def connect_to_game_server(self, max_retries=1, deadline=None): return True
        def send_data(self, cmd, data): pass
        def recv_data(self):
            return 10208, {1: [{0: "mt-and_99", 1: {"email": "u@m.com"}}], 2: [{0: 57055, 1: 1271, 2: "T0xicc", 3: 111}], 13: 0}
        def get_role_info(self, rid, zid, deadline=None):
            state["ri_calls"] += 1
            if state["ri_calls"] == 1:
                return None  # simulate first connection dropping ri even though rd succeeded!
            return {
                2: "T0xicc", 3: 111, 6: 80, 9: 39, 10: 23, 15: 113, 20: 109, 22: 1875, 23: 198, 24: 520, 66: 12000, 77: 1980,
                118: {0: 4, 1: 2400, 4: {1: 22, 2: 1}, 9: 4, 10: 2910}, 136: "id",
            }
        def get_role_detail(self, rid, deadline=None):
            state["rd_calls"] += 1
            return {0: [{0: 1271, 1: 15164, 4: 105, 15: 25, 49: 40, 66: 12000, 81: 909, 82: 438, 136: {9: 999}},
                        {0: 1271, 1: 57055, 4: 105, 15: 25, 49: 40, 66: 12000, 81: 909, 82: 438, 136: {9: 2910}}]}

    monkeypatch.setattr(_info, "GameConnection", _FakeConn)
    dm = _FakeDM()
    res = _info.get_full_upas_info(99, "sess", dm, upas="u:p")
    assert res is not None and "and_bad" in dm.failed
    fd = res["full_data"]
    assert fd["heroes"] == 39        # NOT p[4]=105!
    assert fd["skins"] == 23
    assert fd["followers"] == 198    # NOT p[15]=25!
    assert fd["credits"] == 109      # prefers ri[20]=109
    assert fd["bp"] == 0             # NOT weekly cap ri[66]=12000!
    assert fd["wr"] == "48.18%  (438/909)"  # uses p[81/82], NOT ri[22]/ri[77]
    assert fd["collector"] == "Amateur Collector II (2,910)"
    assert "[ADVANCE]" in res["full_card"]
    assert res["collector_bucket"] == "10_belum_buat_karakter.txt"

    # Prefer Original Server (e.g. 10589 Lv.52) over higher-level Advance Server (57xxx Lv.86)
    assert _info._is_advance_zone(57033) is True and _info._is_advance_zone(58001) is True and _info._is_advance_zone(10589) is False and _info._is_advance_zone(39001) is False
    class _MixedSrvConn(_FakeConn):
        def recv_data(self):
            return 10208, {1: [{0: "mt-and_99", 1: {"email": "u@m.com"}}], 2: [
                {0: 57033, 1: 831113460, 2: "AdvChar", 3: 86},
                {0: 10589, 1: 831113460, 2: "OriChar", 3: 52},
            ], 13: 0}
        def get_role_info(self, rid, zid, deadline=None):
            assert zid == 10589
            return {
                2: "OriChar", 3: 52, 6: 102, 9: 49, 10: 34, 15: 120, 20: 101, 22: 893, 23: 45, 24: 418,
                118: {0: 5, 1: 3600, 4: {1: 32, 2: 2}, 9: 5, 10: 3955}, 136: "is",
            }
        def get_role_detail(self, rid, deadline=None):
            return {0: [
                {0: 831113460, 1: 10589, 4: 102, 15: 36, 81: 100, 82: 50, 136: {9: 3955}},
                {0: 831113460, 1: 57033, 4: 102, 15: 36, 81: 424, 82: 254, 136: {9: 92035}},
            ]}
    monkeypatch.setattr(_info, "GameConnection", _MixedSrvConn)
    res_mixed = _info.get_full_upas_info(99, "sess", dm, upas="ChloeGrace:ChloeGrace")
    assert res_mixed is not None
    assert res_mixed["full_data"]["zid"] == 10589
    assert res_mixed["full_data"]["other_roles"] == ["831113460 (57033) Lv.86 [ADV]"]
    assert res_mixed["collector_bucket"] == "08_amateur_collector.txt"
    assert "[ADVANCE]" not in res_mixed["full_card"] and "831113460 (57033) Lv.86 [ADV]" in res_mixed["full_card"]
    monkeypatch.setattr(_info, "GameConnection", _FakeConn)

    # Returns None instead of fabricating fake 0/154 card when both rd & ri fail
    class _FailConn(_FakeConn):
        def get_role_info(self, rid, zid, deadline=None): return None
        def get_role_detail(self, rid, deadline=None): return None
    monkeypatch.setattr(_info, "GameConnection", _FailConn)
    assert _info.get_full_upas_info(99, "sess", _FakeDM(), upas="u:p", deadline_s=0.3) is None


def test_rank_accuracy_mythic_boundaries_omitted_zero_and_season_reset(monkeypatch):
    # Exact Mythic star thresholds (no off-by-one at 25 / 50 / 100)
    assert _info.map_rank(136) == "Legend I"
    assert _info.map_rank(137) == "Mythic 1"
    assert _info.map_rank(160) == "Mythic 24"
    assert _info.map_rank(161) == "Mythical Honor 25"
    assert _info.map_rank(185) == "Mythical Honor 49"
    assert _info.map_rank(186) == "Mythical Glory 50"
    assert _info.map_rank(235) == "Mythical Glory 99"
    assert _info.map_rank(236) == "Mythical Immortal 100"

    monkeypatch.setattr(_info, "_CURRENT_SEASON", 43)
    monkeypatch.setattr(_info, "_SEASON_RESET_TS", 1797408000)

    # Un-reset S42 accounts with server_season=43 (exact 0-star reset floors)
    assert _info.adjust_rank_for_season(194, acct_season=42, server_season=43) == 101  # Glory 58 -> Epic I
    assert _info.adjust_rank_for_season(150, acct_season=42, server_season=43) == 95   # Mythic 14 -> Epic II
    assert _info.adjust_rank_for_season(125, acct_season=42, server_season=43) == 89   # Legend II -> Epic III
    assert _info.adjust_rank_for_season(250, acct_season=42, server_season=43) == 107  # Immortal 114 -> Legend V

    # Already-reset S43 account never double-drops even with old last_on_ts
    assert _info.adjust_rank_for_season(104, acct_season=43, server_season=43, last_on_ts=1794000000) == 104

    # Non-Epic accounts lacking ri[132] use last_on_ts vs _SEASON_RESET_TS
    assert _info.adjust_rank_for_season(27, acct_season=None, last_on_ts=1794000000) == 27   # Master IV stays Master IV
    assert _info.adjust_rank_for_season(34, acct_season=None, last_on_ts=1794000000) == 27   # Master III -> Master IV (never Elite I)
    assert _info.adjust_rank_for_season(39, acct_season=None, last_on_ts=1794000000) == 27   # Master II -> Master IV (never Elite I)
    assert _info.map_rank(_info.adjust_rank_for_season(34, acct_season=None, last_on_ts=1794000000)) == "Master IV"
    assert _info.adjust_rank_for_season(45, acct_season=None, last_on_ts=1794000000) == 32   # Master I -> Master III
    assert _info.adjust_rank_for_season(25, acct_season=None, last_on_ts=1794000000) == 22   # Elite I -> Elite I
    assert _info.adjust_rank_for_season(50, acct_season=None, last_on_ts=1794000000) == 37   # GM V -> Master II
    assert _info.adjust_rank_for_season(91, acct_season=None, last_on_ts=1794000000) == 77   # Epic III -> Epic V
    assert _info.adjust_rank_for_season(5, acct_season=None, last_on_ts=1794000000) == 4     # Warrior II -> Warrior II
    assert _info.adjust_rank_for_season(50, acct_season=None, last_on_ts=1797600000) == 50   # Post-reset kept

    # Auto-ratchet when server_season=44 appears
    assert _info.adjust_rank_for_season(104, acct_season=43, server_season=44) == 83  # Epic I -> Epic IV
    assert _info._CURRENT_SEASON == 44
    monkeypatch.setattr(_info, "_CURRENT_SEASON", 43)

    class _BaseDM:
        devices = ["and_good"]
        def get_next_device(self, exclude_device=None):
            return "and_good"
        def mark_device_failure(self, d):
            pass

    class _ZeroRankConn:
        def __init__(self, device_id, device_manager=None):
            pass
        def connect(self): pass
        def cleanup(self): pass
        def login_to_login_server(self): return True
        def get_game_server(self): return True
        def connect_to_game_server(self, max_retries=1, deadline=None): return True
        def send_data(self, cmd, data): pass
        def recv_data(self):
            return 10208, {1: [{0: "mt-and_1", 1: {"email": "n@m.com"}}], 2: [{0: 15044, 1: 1243642586, 2: "Newbie", 3: 4}], 13: 0}
        def get_role_info(self, rid, zid, deadline=None):
            return {2: "Newbie", 3: 4}
        def get_role_detail(self, rid, deadline=None):
            return {0: [{0: 1243642586, 1: 15044, 2: "Newbie", 3: 4}]}

    monkeypatch.setattr(_info, "GameConnection", _ZeroRankConn)
    res_zero = _info.get_full_upas_info(1, "sess", _BaseDM(), upas="n:p")
    assert res_zero is not None
    assert res_zero["full_data"]["rank_now"] == "Warrior III"
    assert res_zero["full_data"]["rank_max"] == "Warrior III"

    class _S42GloryConn(_ZeroRankConn):
        def get_role_info(self, rid, zid, deadline=None):
            return {2: "Pro", 3: 80, 6: 194, 15: 194, 132: 42}
        def get_role_detail(self, rid, deadline=None):
            return {0: [{0: 1, 1: 2000, 2: "Pro", 3: 80, 5: 1797170000, 8: 194, 95: 194, 122: 43, 156: 42}]}

    monkeypatch.setattr(_info, "GameConnection", _S42GloryConn)
    res_s42 = _info.get_full_upas_info(1, "sess", _BaseDM(), upas="p:p")
    assert res_s42 is not None
    assert res_s42["full_data"]["rank_now"] == "Epic I"
    assert res_s42["full_data"]["rank_max"] == "Mythical Glory 58"

    class _S43Ri107Conn(_ZeroRankConn):
        def get_role_info(self, rid, zid, deadline=None):
            return {2: "PostS43", 3: 60, 6: 95, 15: 194, 107: 43}
        def get_role_detail(self, rid, deadline=None):
            return {0: [{0: 1, 1: 2000, 2: "PostS43", 3: 60, 5: 1794000000, 8: 95, 95: 194}]}

    monkeypatch.setattr(_info, "GameConnection", _S43Ri107Conn)
    res_107 = _info.get_full_upas_info(1, "sess", _BaseDM(), upas="r107:p")
    assert res_107 is not None
    assert res_107["full_data"]["rank_now"] == "Epic II"


def test_load_done_skips_cleared_valid_tracker(tmp_path, monkeypatch):
    monkeypatch.setattr(obv, "OUTPUT_DIR", str(tmp_path))
    (tmp_path / ".done_valid.txt").write_text("UserOne:Pass1\n", encoding="utf-8")
    done = obv.load_done()
    assert obv._norm_combo_key("UserOne", "Pass1") in done


def test_role_packets_abort_immediately_on_disconnect():
    import info as _info

    class _DisconnectConn(_info.GameConnection):
        def __init__(self):
            self.sent = []
            self.recv_calls = 0

        def send_data(self, cmd, data):
            self.sent.append(cmd)

        def recv_data(self):
            self.recv_calls += 1
            return 20002, None

    conn = _DisconnectConn()
    assert conn.get_role_detail(123) is None
    assert conn.recv_calls == 1
    assert conn.get_role_info(123, 456) is None
    assert conn.recv_calls == 2


def test_role_packets_discard_stale_mismatched_role_id():
    import info as _info

    class _StaleSeqConn(_info.GameConnection):
        def __init__(self, seq):
            self._seq = list(seq)

        def send_data(self, cmd, data):
            pass

        def recv_data(self):
            return self._seq.pop(0) if self._seq else (-1, None)

    c_info = _StaleSeqConn([
        (10144, {0: 111, 6: 0}),
        (10144, {0: 222, 6: 29}),
    ])
    assert c_info.get_role_info(222, 1000) == {0: 222, 6: 29}

    c_det = _StaleSeqConn([
        (11154, {0: [{0: 111, 8: 0}]}),
        (11154, {0: [{0: 222, 8: 29}]}),
    ])
    assert c_det.get_role_detail(222) == {0: [{0: 222, 8: 29}]}


def test_full_upas_info_resolver_rotation_20002_and_compact_token_retry(monkeypatch):
    import info as _info

    class _FakeDM:
        def __init__(self):
            self.devs = ["dev_sg_1", "dev_sg_2", "dev_sg_3", "dev_sg_4", "dev_sg_5"]
            self.i = 0

        def get_next_device(self, exclude=None):
            d = self.devs[self.i % len(self.devs)]
            self.i += 1
            return d

        def mark_device_failure(self, d):
            pass

    seen_devs = []
    seen_queries = []

    class _StubConn:
        def __init__(self, device_id=None, device_manager=None):
            self.device_id = device_id
            seen_devs.append(device_id)
            self._last_q = None
            self._recv_count = 0

        def connect(self): pass
        def cleanup(self): pass
        def login_to_login_server(self): return True
        def get_game_server(self): return True
        def connect_to_game_server(self, max_retries=1, deadline=None): return True

        def send_data(self, cmd, data):
            if cmd == 10207:
                self._last_q = (data.get(0), data.get(1))
                seen_queries.append((self.device_id, data.get(0), data.get(1)))

        def recv_data(self):
            self._recv_count += 1
            if self.device_id == _info._SESSION_RESOLVER_DEVICE and self._last_q == ("mt-and_99", "token=sess"):
                return 10208, {1: [{0: "mt-and_99", 1: "u@x"}], 2: [{0: 1001, 1: 777, 3: 10}], 13: 0, 23: {0: "ID"}}
            return 20002, None

        def get_role_info(self, rid, zid, deadline=None):
            return {1: 5, 2: "Hero", 3: 30, 8: 20, 9: 5, 21: 12, 22: 20, 25: 15, 27: 5000}

        def get_role_detail(self, rid, deadline=None):
            return {1: {2: 25, 3: 5, 4: 4, 8: 3}}

    monkeypatch.setattr(_info, "GameConnection", _StubConn)
    res = _info.get_full_upas_info(99, "sess", _FakeDM(), upas="u:p", deadline_s=2.0)
    assert res is not None
    assert res["data"]["basic_info"]["nickname"] == "Hero"
    assert [d for d in seen_devs if not str(d).startswith("mt-")] == ["dev_sg_1", "dev_sg_2", _info._SESSION_RESOLVER_DEVICE]
    assert "mt-and_99" in seen_devs
    assert (_info._SESSION_RESOLVER_DEVICE, "mt-and_99", "token=sess") in seen_queries


def test_account_ban_detection_from_pid_10101_and_inspect_ban_edge_cases(monkeypatch):
    # String zero fields must not false-positive
    assert _info.inspect_ban({"ban_reason": "0", "endtime_day": "0", "ban_status": "0"}) == (False, {})

    # < 1 day bans (endtime_day == "0" / 0, positive hours/reason) must still trigger banned=True
    b_short, bi_short = _info.inspect_ban({"ban_reason": "24", "endtime_day": "0", "endtime_hour": "3"})
    assert b_short is True and bi_short["reason_name"] == "Cheating in Ranked Match" and "endtime_day" not in bi_short

    # Observed live Karl50 PID 20001 payload
    karl_20001 = {0: {"ban_reason": "1", "endtime_day": "10050", "endtime_hour": "20", "endtime_min": "4", "endtime_sec": "32"}}
    b_karl, bi_karl = _info.inspect_ban(karl_20001)
    assert b_karl is True and bi_karl["ban_code"] == "1" and bi_karl["endtime_day"] == "10050"

    class _BanDM:
        def get_next_device(self, exclude=None): return "and_res_1"
        def mark_device_failure(self, d): pass

    sent_log = []

    class _BanConn:
        def __init__(self, device_id=None, device_manager=None):
            self.device_id = device_id
            self.client_version = "2.1.95.1232.1"
            self.game_version = self.client_version
            self.channel = "and_usa"
            self.host = ""
            self.port = 0
            self.account_id = 0
            self.session_key = ""
            self.zone_id = 0
            self._q = []

        def connect(self): pass
        def cleanup(self): pass
        def login_to_login_server(self): return True
        def get_game_server(self): return True
        def connect_to_game_server(self, max_retries=1, deadline=None): return True
        def get_role_info(self, rid, zid, deadline=None):
            return {2: "carl pogi", 3: 27, 6: 66, 9: 19, 10: 40, 20: 100}
        def get_role_detail(self, rid, deadline=None):
            return {0: [{0: 1262857328, 1: 57003, 2: "carl pogi", 3: 27, 81: 20, 82: 10, 136: {9: 1000}}]}

        def send_data(self, cmd, data):
            sent_log.append((self.device_id, cmd))
            if cmd == 10207:
                self._q.append((10208, {
                    0: 1262857328,
                    1: [{0: "mt-and_74654312", 1: {"name": "Karl50"}}],
                    2: [{0: 57003, 1: 1262857328, 2: "carl pogi", 3: 27}],
                    13: 0, 23: {0: "PH"},
                }))
            elif cmd == 1 and str(self.device_id).startswith("mt-"):
                self._q.append((2, {0: 1262857328, 1: "skey_ok", 2: {0: 14025}, 19: 1657925402}))
            elif cmd == 5:
                self._q.append((6, {0: 14025, 1: "127.0.0.1:30102", 2: "2.2.23.1235.1"}))
            elif cmd == 10001:
                self._q.append((10002, {1: 3600}))
            elif cmd == 10101:
                self._q.append((20001, karl_20001))

        def recv_data(self):
            return self._q.pop(0) if self._q else (-1, None)

    monkeypatch.setattr(_info, "GameConnection", _BanConn)
    res = _info.get_full_upas_info(74654312, "sess_tok", _BanDM(), upas="Karl50:Karl50", deadline_s=2.0)
    assert res is not None
    assert res["full_data"]["ban_seen"] is True
    assert res["full_data"]["dibuat"].startswith("16 Jul 2022")
    assert "STATUS       : [BANNED]  (Code 1)" in res["full_card"]
    assert obv._extract_ban_reason(res) == "Code 1 (10050d 20h 4m 32s)"
    assert ("mt-and_74654312", 10101) in sent_log


def test_inspect_ban_normalization_ios_fallback_and_lookup_ban_fallback(monkeypatch):
    # Nested empty/normal values must NOT false-positive; mixed-case keys MUST match
    assert _info.inspect_ban({"ban_status": {"nested": 0}, "ban_reason": "0.0"}) == (False, {})
    assert _info.inspect_ban({"ban_status": "normal", "ban_endtime": "none"}) == (False, {})
    b_mix, bi_mix = _info.inspect_ban({"Ban_Reason": "24", "EndTime_Day": "7", "EndTime_Hour": "2"})
    assert b_mix is True and bi_mix["ban_code"] == "24" and bi_mix["endtime_day"] == "7"

    # _check_account_ban falls back from 'and' to 'ios' when PID 2 rejects android device_id
    class _IosDM:
        def get_next_device(self, exclude=None): return "dev_ios_1"
        def mark_device_failure(self, d): pass

    tried_devs = []

    class _IosConn:
        def __init__(self, device_id=None, device_manager=None):
            self.device_id = device_id
            self.client_version = "2.1.95.1232.1"
            self.game_version = self.client_version
            self.channel = "and_usa"
            self.host = ""
            self.port = 0
            self.account_id = 0
            self.session_key = ""
            self.zone_id = 0
            self._q = []

        def connect(self): tried_devs.append(self.device_id)
        def cleanup(self): pass
        def send_data(self, cmd, data):
            if cmd == 1 and str(self.device_id).startswith("mt-and"):
                self._q.append((2, {0: 0, 1: ""}))
            elif cmd == 1 and str(self.device_id).startswith("mt-ios"):
                self._q.append((2, {0: 1262857328, 1: "sk", 2: {0: 14025}}))
            elif cmd == 5:
                self._q.append((6, {0: 14025, 1: "127.0.0.1:30102", 2: "2.2.23.1235.1"}))
            elif cmd == 10001:
                self._q.append((10002, {}))
            elif cmd == 10101:
                self._q.append((20001, {0: {"ban_reason": "1", "endtime_day": "500"}}))
        def recv_data(self):
            return self._q.pop(0) if self._q else (-1, None)

    monkeypatch.setattr(_info, "GameConnection", _IosConn)
    banned, binfo, reg_ts = _info._check_account_ban(123456, "sess", _IosDM(), deadline=None)
    assert banned is True and binfo["endtime_day"] == "500"
    assert tried_devs == ["mt-and_123456", "mt-ios_123456", "mt-ios_123456"]

    # old_browser_vpn._lookup_valid_info_async falls back to _check_account_ban if get_full_upas_info returns None
    import asyncio as _asyncio
    prev_exec = obv._lookup_exec
    monkeypatch.delenv("INDUK_URL", raising=False)
    monkeypatch.setattr(obv, "_load_gw_env", lambda base_dir="": {})
    monkeypatch.setattr(obv, "_lookup_exec", None)
    monkeypatch.setattr(obv, "INFO_OK", True)
    monkeypatch.setattr(obv, "get_full_upas_info", lambda *a, **kw: None)
    monkeypatch.setattr(
        obv, "_check_account_ban",
        lambda *a, **kw: (True, {"ban_code": "1", "reason_name": "Code 1", "endtime_day": "101"}, 0),
    )
    try:
        fb = _asyncio.run(obv._lookup_valid_info_async(_IosDM(), 123456, "tok", "u:p"))
        assert fb is not None and fb["full_data"]["ban_seen"] is True
        assert obv._extract_ban_reason(fb) == "Code 1 (101d)"
        assert obv._lookup_exec._max_workers == 32
    finally:
        created_exec = obv._lookup_exec
        obv._lookup_exec = prev_exec
        if created_exec is not None and created_exec is not prev_exec:
            created_exec.shutdown(wait=False)


def test_banned_resolver_device_not_misattributed_to_target(monkeypatch):
    class _MixDM:
        def __init__(self):
            self.failed = []
        def get_next_device(self, exclude=None):
            return "and_good_res" if (exclude == "and_bad_res" or "and_bad_res" in self.failed) else "and_bad_res"
        def mark_device_failure(self, d):
            self.failed.append(d)

    class _MixConn:
        def __init__(self, device_id=None, device_manager=None):
            self.device_id = device_id
            self.client_version = "2.1.95.1232.1"
            self.game_version = self.client_version
            self.channel = "and_usa"
            self.host = ""
            self.port = 0
            self.account_id = 0
            self.session_key = ""
            self.zone_id = 0
            self._last_ban = None
            self._q = []

        def connect(self): pass
        def cleanup(self): pass
        def login_to_login_server(self): return True
        def get_game_server(self): return True
        def connect_to_game_server(self, max_retries=1, deadline=None):
            if self.device_id == "and_bad_res":
                self._last_ban = {"ban_code": "1", "reason_name": "Code 1", "endtime_day": "9999"}
            return True
        def get_role_info(self, rid, zid, deadline=None):
            return {2: "HealthyNick", 3: 55, 6: 66}
        def get_role_detail(self, rid, deadline=None):
            return {0: [{0: 987654, 1: 4321, 2: "HealthyNick", 3: 55, 81: 10, 82: 5, 136: {9: 500}}]}
        def send_data(self, cmd, data):
            if cmd == 10207 and self.device_id == "and_good_res":
                self._q.append((10208, {1: [{0: "mt-and_555666"}], 2: [{0: 4321, 1: 987654, 2: "HealthyNick", 3: 55}], 13: 0}))
            elif cmd == 1 and str(self.device_id).startswith("mt-"):
                self._q.append((2, {0: 987654, 1: "sk", 2: {0: 4321}}))
            elif cmd == 5:
                self._q.append((6, {0: 4321, 1: "127.0.0.1:30102", 2: "2.2.23.1235.1"}))
            elif cmd == 10001:
                self._q.append((10002, {}))
        def recv_data(self):
            return self._q.pop(0) if self._q else (-1, None)

    monkeypatch.setattr(_info, "GameConnection", _MixConn)
    dm = _MixDM()
    res = _info.get_full_upas_info(555666, "sess_ok", dm, upas="u:p", deadline_s=2.0)
    assert res is not None
    assert "and_bad_res" in dm.failed
    assert res["full_data"]["ban_seen"] is False
    assert "STATUS       : [NOT BANNED]" in res["full_card"]


def test_dual_pipeline_valid_lookup_worker_filters_bans_and_drains(tmp_path, monkeypatch):
    import asyncio as _asyncio

    out_dir = tmp_path / "out_dp"
    out_dir.mkdir()
    monkeypatch.delenv("INDUK_URL", raising=False)
    monkeypatch.setattr(obv, "_load_gw_env", lambda base_dir="": {})
    monkeypatch.setattr(obv, "OUTPUT_DIR", str(out_dir))
    monkeypatch.setattr(obv, "INFO_OK", True)
    saved_stats = dict(obv.stats)
    saved_hits = list(obv._TOP_HITS)
    saved_logs = list(obv._LIVE_LOGS)
    obv._TOP_HITS.clear()
    obv._LIVE_LOGS.clear()
    obv.stats.update({
        "valid": 0, "invalid": 0, "otp": 0, "error": 0,
        "checked": 0, "lookup_pending": 0,
        "rank_mythic": 0, "rank_legend": 0, "rank_epic": 0, "rank_other": 0,
        "peak_skins": 0, "peak_lvl": 0,
    })

    tg_sent = []
    async def _fake_tg(txt):
        tg_sent.append(txt)

    def _fake_get_full(guid, sess, dm, upas=""):
        import time as _t
        _t.sleep(0.08)
        if str(upas).startswith("ban_u:"):
            return {
                "status": "success",
                "full_data": {"ban_seen": True, "ban_info": {"reason_name": "Code 1", "endtime_day": "500"}},
                "data": {"basic_info": {}, "game_info": {}, "collector_info": {}},
            }
        return {
            "status": "success",
            "full_data": {"ban_seen": False, "ban_info": {}},
            "data": {
                "basic_info": {"nickname": "OkHero", "player_id": "123", "server": "45", "level": 30, "skin_count": 5},
                "game_info": {"current_rank": "Epic II"},
                "collector_info": {"collector_tier": "Amateur Collector V (1,000)"},
            },
            "full_card": f"STATUS       : [NOT BANNED]\n  Account    : {upas}\n" + "-" * 60 + "\n",
            "collector_bucket": "08_amateur_collector.txt",
        }

    prev_exec = obv._lookup_exec
    monkeypatch.setattr(obv, "_lookup_exec", None)
    monkeypatch.setattr(obv, "get_full_upas_info", _fake_get_full)
    monkeypatch.setattr(obv, "send_tg", _fake_tg)

    async def _run():
        q = _asyncio.Queue()
        dev_f = tmp_path / "devices.txt"
        dev_f.write_text("and_123457\n", encoding="utf-8")
        dm = obv.DeviceManager(str(dev_f))
        workers = [_asyncio.create_task(obv._valid_lookup_worker(q, dm, wid=i)) for i in range(2)]
        try:
            obv.stats["lookup_pending"] += 3
            q.put_nowait(({"code": 0}, "ok_u", "p1", {"guid": "111", "session": "s1", "name": "Ok"}))
            q.put_nowait(({"code": 0}, "ban_u", "p2", {"guid": "222", "session": "s2", "name": "Ban"}))
            q.put_nowait(({"code": 0}, "none_u", "p3", None))
            assert obv.stats["lookup_pending"] == 3
            await _asyncio.wait_for(q.join(), timeout=5.0)
        finally:
            for w in workers:
                w.cancel()
            await _asyncio.gather(*workers, return_exceptions=True)

    try:
        _asyncio.run(_run())
        assert obv.stats["lookup_pending"] == 0
        assert obv.stats["checked"] == 3
        assert obv.stats["valid"] == 2
        assert obv.stats["invalid"] == 1
        hv = (out_dir / "hit_valid.txt").read_text(encoding="utf-8")
        inv = (out_dir / "invalid.txt").read_text(encoding="utf-8")
        col = (out_dir / "full_info_by_collector" / "08_amateur_collector.txt").read_text(encoding="utf-8")
        assert "ok_u:p1|" in hv and "none_u:p3|" in hv and "ban_u:p2" not in hv
        assert "ban_u:p2|BANNED:Code 1 (500d)|" in inv
        assert "Account    : ok_u:p1" in col
        assert len(tg_sent) == 2 and any("ok_u" in m for m in tg_sent)
    finally:
        created_exec = obv._lookup_exec
        obv._lookup_exec = prev_exec
        if created_exec is not None and created_exec is not prev_exec:
            created_exec.shutdown(wait=False)
        obv.stats.clear()
        obv.stats.update(saved_stats)
        obv._TOP_HITS[:] = saved_hits
        obv._LIVE_LOGS.clear()
        obv._LIVE_LOGS.extend(saved_logs)


def test_solve_waf_verdict_hook_fast_fail_and_cleanup(monkeypatch):
    import asyncio as _asyncio

    class _FakeResp:
        def __init__(self, url, body, delay=0.0):
            self.url = url
            self.headers = {"content-type": "application/json"}
            self._body = body
            self._delay = delay

        async def text(self):
            if self._delay > 0:
                await _asyncio.sleep(self._delay)
            return self._body

    class _FakePage:
        def __init__(self, hide_on_drag=2):
            self.listeners = {}
            self.eval_calls = 0
            self.drag_n = 0
            self.hide_on_drag = hide_on_drag

        def on(self, ev, fn):
            self.listeners.setdefault(ev, []).append(fn)

        def remove_listener(self, ev, fn):
            if ev in self.listeners and fn in self.listeners[ev]:
                self.listeners[ev].remove(fn)

        async def emit_resp(self, url, body, delay=0.0):
            for fn in list(self.listeners.get("response", [])):
                await fn(_FakeResp(url, body, delay=delay))

        async def evaluate(self, js, *args):
            self.eval_calls += 1
            if "getBoundingClientRect" in js and "rawMt" in js:
                return {"x": 100.0, "y": 200.0, "w": 40.0, "h": 40.0, "mt": 280}
            if "vis" in js and "failed" in js:
                return {"vis": self.drag_n < self.hide_on_drag, "failed": False}
            return None

    page = _FakePage(hide_on_drag=2)
    drag_dists = []
    pending_tasks = []

    async def _fake_drag(p, ctx, sx, sy, dist):
        p.drag_n += 1
        drag_dists.append(dist)
        if p.drag_n == 1:
            # Emit async delayed F015 during polling + a slower stale F001 that arrives on try 2 and must be ignored
            pending_tasks.append(_asyncio.create_task(p.emit_resp(
                "https://sg-captcha.alicdn.com/verify",
                '{"Result":{"VerifyCode":"f015","VerifyResult":false}}',
                delay=0.04,
            )))
            pending_tasks.append(_asyncio.create_task(p.emit_resp(
                "https://sg-captcha.alicdn.com/verify",
                '{"Result":{"VerifyCode":"F001","VerifyResult":false}}',
                delay=0.60,
            )))
        else:
            pending_tasks.append(_asyncio.create_task(p.emit_resp(
                "https://sg-captcha.alicdn.com/verify",
                '{"Result":{"VerifyCode":"T001","VerifyResult":true}}',
                delay=0.04,
            )))
        return True

    saved_waf_solved = obv.stats["waf_solved"]
    monkeypatch.setattr(obv, "_human_drag", _fake_drag)
    monkeypatch.setattr(obv, "print_progress", lambda: None)

    async def _run():
        try:
            return await obv._solve_waf_impl(page, None)
        finally:
            if pending_tasks:
                await _asyncio.gather(*pending_tasks, return_exceptions=True)

    try:
        t0 = obv.time.monotonic()
        ok = _asyncio.run(_run())
        dt = obv.time.monotonic() - t0
        assert ok is True
        assert obv.stats["waf_solved"] == saved_waf_solved + 1
        assert dt < 1.5
        assert drag_dists == [280, int(280 * 1.04)]
        assert page.listeners.get("response", []) == []

        # T001 returned while overlay stays visible in DOM -> must accept T001 without a 2nd drag
        page_t001 = _FakePage(hide_on_drag=99)
        t001_dists = []

        async def _drag_t001_stuck(p, ctx, sx, sy, dist):
            p.drag_n += 1
            t001_dists.append(dist)
            await p.emit_resp("https://sg-captcha.alicdn.com/verify", '{"Result":{"VerifyResult": true}}')
            return True

        monkeypatch.setattr(obv, "_human_drag", _drag_t001_stuck)
        t_t001 = obv.time.monotonic()
        ok_t001 = _asyncio.run(obv._solve_waf_impl(page_t001, None))
        assert ok_t001 is True
        assert obv.time.monotonic() - t_t001 < 1.2
        assert t001_dists == [280]
        assert page_t001.listeners.get("response", []) == []
    finally:
        obv.stats["waf_solved"] = saved_waf_solved


def test_info_ban_timeout_uses_035_after_10002(monkeypatch):
    import info as _info

    class _BanDM:
        def get_next_device(self, exclude=None): return "and_t"
        def mark_device_failure(self, d): pass

    observed_tos = []

    class _SlowBanConn:
        def __init__(self, device_id=None, device_manager=None):
            self.device_id = device_id
            self.client_version = "2.1.95"
            self.game_version = "2.1.95"
            self.channel = "and_usa"
            self.host = ""
            self.port = 0
            self.account_id = 0
            self.session_key = ""
            self.zone_id = 0
            self._recv_max_to = 0.8
            self._step = 0

        def connect(self): pass
        def cleanup(self): pass
        def login_to_login_server(self): return True
        def get_game_server(self): return True
        def connect_to_game_server(self, max_retries=1, deadline=None): return True
        def send_data(self, cmd, data): pass

        def recv_data(self):
            observed_tos.append(self._recv_max_to)
            self._step += 1
            if self._step == 1:
                return 10208, {0: 123, 1: "sess", 2: 55}
            if self._step == 2:
                return 2, {0: 123, 1: "skey", 2: 55}
            if self._step == 3:
                return 6, {1: "127.0.0.1:5000", 2: "2.1.95"}
            if self._step == 4:
                return 10002, {}
            return -1, None

    monkeypatch.setattr(_info, "GameConnection", _SlowBanConn)
    banned, bi, _ = _info._check_account_ban(123, "sess", _BanDM())
    assert banned is False and bi == {}
    assert observed_tos[-2:] == [0.35, 0.35]


def test_gateway_rotating_badge_only_when_workers_starved():
    pool3 = [
        {"server": "http://1.1.1.1:20001", "username": "u1"},
        {"server": "http://1.1.1.1:20002", "username": "u2"},
        {"server": "http://1.1.1.1:20003", "username": "u3"},
    ]
    st_2w = {**obv.stats, "workers": 2, "workers_total": 2}
    # Partial background slot rotation (>=1 usable remains) stays RUNNING -> NOT ROTATING
    snap_ok = obv._build_status_snapshot(
        st_2w, obv._PERF, None, [], [], None,
        live_pool=pool3,
        vpnpool_cfg={"api_url": "http://1.1.1.1:8080", "api_lease_id": "l1", "rotating": {"http://1.1.1.1:20001", "http://1.1.1.1:20002"}, "dead_proxies": set()},
    )
    assert snap_ok["vpn"]["rotating"] is False
    # All pool slots rotating/dead (0 usable) stalls workers -> marked ROTATING
    snap_starved = obv._build_status_snapshot(
        st_2w, obv._PERF, None, [], [], None,
        live_pool=pool3,
        vpnpool_cfg={"api_url": "http://1.1.1.1:8080", "api_lease_id": "l1", "rotating": {"http://1.1.1.1:20001", "http://1.1.1.1:20002"}, "dead_proxies": {"http://1.1.1.1:20003"}},
    )
    assert snap_starved["vpn"]["rotating"] is True


def test_client_lookup_valid_uses_induk_server_without_local_fallback(monkeypatch):
    import asyncio
    local_calls = []
    srv_calls = []

    monkeypatch.setenv("INDUK_URL", "http://157.245.196.6:8000")
    monkeypatch.setenv("AGENT_TOKEN", "agtok_test")
    monkeypatch.setattr(obv, "INFO_OK", True)
    monkeypatch.setattr(obv, "get_full_upas_info", lambda *a, **kw: local_calls.append(a))
    monkeypatch.setattr(obv, "get_player_info", lambda *a, **kw: local_calls.append(a))
    monkeypatch.setattr(obv, "_check_account_ban", lambda *a, **kw: local_calls.append(a))

    sample = {"status": "success", "data": {"basic_info": {"player_id": 77, "server": 2001}}}

    async def _fake_gw(url, tok, method, path, payload=None, timeout_s=30.0):
        srv_calls.append((url, tok, method, path, payload))
        return 200, {"ok": True, "info_res": sample}

    monkeypatch.setattr(obv, "_gw_api_call", _fake_gw)
    res = asyncio.run(obv._lookup_valid_info_async(None, 12345, "sess_x", "u1:p1", wid=1))
    assert res == sample
    assert local_calls == []
    assert srv_calls == [("http://157.245.196.6:8000", "agtok_test", "POST", "/api/v1/agent/lookup-valid", {"guid": 12345, "session": "sess_x", "upas": "u1:p1"})]

    async def _fail_gw(url, tok, method, path, payload=None, timeout_s=30.0):
        return 500, {"ok": False}

    monkeypatch.setattr(obv, "_gw_api_call", _fail_gw)
    res_fail = asyncio.run(obv._lookup_valid_info_async(object(), 12345, "sess_x", "u1:p1", wid=1))
    assert res_fail is None
    assert local_calls == []

    # Even without INDUK_URL, PROXY_ENABLED=True must refuse local info.py socket lookup
    monkeypatch.delenv("INDUK_URL", raising=False)
    monkeypatch.delenv("AGENT_TOKEN", raising=False)
    monkeypatch.setattr(obv, "PROXY_ENABLED", True)
    monkeypatch.setattr(obv, "_load_gw_env", lambda base_dir="": {})
    res_px = asyncio.run(obv._lookup_valid_info_async(object(), 12345, "sess_x", "u1:p1", wid=1))
    assert res_px is None
    assert local_calls == []


def test_load_gw_env_reads_agent_env_file(tmp_path, monkeypatch):
    for k in ("UFASPROXY_URL", "UFASPROXY_TOKEN", "INDUK_URL", "AGENT_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    ag_dir = tmp_path / ".agent_state"
    ag_dir.mkdir()
    (ag_dir / "agent.env").write_text(
        "INDUK_URL=http://10.0.0.1:8000\nAGENT_TOKEN=tok123\nUFASPROXY_URL=http://10.0.0.1:8080\n",
        encoding="utf-8",
    )
    env = obv._load_gw_env(str(tmp_path))
    assert env["INDUK_URL"] == "http://10.0.0.1:8000"
    assert env["AGENT_TOKEN"] == "tok123"
    assert env["UFASPROXY_URL"] == "http://10.0.0.1:8080"


def test_proxy_dns_resolver_rules_and_direct_probe_guard(monkeypatch):
    import asyncio
    monkeypatch.setattr(obv, "PROXY_ENABLED", True)
    ok, reason, ms = asyncio.run(obv._probe_direct_moonton_ms(timeout_s=1.0))
    assert ok is False and "proxy mode" in reason.lower() and ms == 99999

    monkeypatch.setenv("UFASPROXY_URL", "http://157.245.196.6:8080")
    monkeypatch.setattr(obv, "_VPNPOOL_CFG", {"api_url": "http://10.20.30.40:8080"})
    monkeypatch.setattr(obv, "_LEASED_PROXIES_MEM", ["http://u:p@gw.example.com:8080", "http://1.2.3.4:20001"])
    rules = obv._build_proxy_host_resolver_rules()
    assert rules.startswith("MAP * ~NOTFOUND")
    assert "EXCLUDE 127.0.0.1" in rules and "EXCLUDE localhost" in rules
    assert "EXCLUDE gw.example.com" in rules
    assert "EXCLUDE 157.245.196.6" in rules and "EXCLUDE 1.2.3.4" in rules and "EXCLUDE 10.20.30.40" in rules
    assert "mtacc.mobilelegends.com" not in rules


def test_parallel_cdp_drag_waf_streak_and_graceful_signal(monkeypatch):
    import asyncio as _asyncio

    moves = []

    class _FakeMouse:
        async def move(self, x, y):
            moves.append(("move", x, y))

        async def down(self):
            moves.append(("down",))

        async def up(self):
            moves.append(("up",))

    class _FakePage:
        def __init__(self):
            self.mouse = _FakeMouse()

    async def _run_mouse():
        page = _FakePage()
        monkeypatch.setitem(obv._PLAT, "is_android", False)
        monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
        monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", False)
        ok1 = await obv._human_drag(page, None, 50.0, 20.0, 200.0, fast=True)
        assert ok1 is True and moves[0][0] == "move" and moves[1] == ("down",) and moves[-1] == ("up",)
        assert len(moves) >= 4 and abs(moves[-2][1] - 250.0) < 0.01

    _asyncio.run(_run_mouse())

    # Drag lock only protects shared headful/stealth multi-tab mouse state; headless Chromium/Android stay unlocked
    monkeypatch.setattr(obv, "HEADLESS", True)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", False)
    assert obv._needs_browser_drag_lock(False, 2) == (False, False)
    assert obv._needs_browser_drag_lock(True, 1) == (False, False)
    monkeypatch.setattr(obv, "HEADLESS", False)
    assert obv._needs_browser_drag_lock(True, 1) == (True, True)
    assert obv._needs_browser_drag_lock(False, 2) == (True, True)
    assert obv._needs_browser_drag_lock(False, 1) == (True, False)
    monkeypatch.setitem(obv._PLAT, "is_android", True)
    assert obv._needs_browser_drag_lock(False, 2) == (False, False)
    monkeypatch.setitem(obv._PLAT, "is_android", False)
    monkeypatch.setattr(obv, "HEADLESS", True)

    # _should_rotate_waf_ctx rotates on VPN switch, hard/repeated WAF (>=2 hits or >=3 retries)
    assert obv._should_rotate_waf_ctx(False, False, 1, 1, 4) is False
    assert obv._should_rotate_waf_ctx(False, False, 1, 2, 1) is False
    assert obv._should_rotate_waf_ctx(False, True, 1, 1, 4) is True
    assert obv._should_rotate_waf_ctx(False, False, 2, 1, 1) is True
    assert obv._should_rotate_waf_ctx(False, False, 1, 3, 1) is True
    assert obv._should_rotate_waf_ctx(True, False, 1, 1, 1) is True

    # Preserve swapless OOM budget guard in _calc_browser_count
    assert obv._calc_browser_count(12, 5200.0, no_swap=True) == 4

    # Graceful loop cancellation avoids raw SystemExit inside select()
    async def _run_sig():
        loop = _asyncio.get_running_loop()
        dummy = _asyncio.create_task(_asyncio.sleep(10.0))
        monkeypatch.setattr(obv, "_ACTIVE_MAIN_LOOP", loop)
        monkeypatch.setattr(obv, "_ACTIVE_MAIN_TASK", dummy)
        monkeypatch.setattr(obv, "_SIG_COUNT", 0)
        obv._signal_exit_handler(15, None)
        await _asyncio.gather(dummy, return_exceptions=True)
        assert dummy.cancelled()

    _asyncio.run(_run_sig())

    # Static filter caches immutable awsc.js on repeat hits while bypassing dynamic WAF/API endpoints
    class _FakeResp:
        status = 200
        headers = {"content-type": "application/javascript"}
        async def body(self):
            return b"window.AWSC=1;"

    class _FakeReq:
        def __init__(self, url):
            self.url = url
            self.resource_type = "script"
            self.method = "GET"

    class _FakeRoute:
        def __init__(self, url):
            self.request = _FakeReq(url)
            self.fetches = 0
            self.fulfills = 0
            self.continues = 0
        async def fetch(self, **kw):
            self.fetches += 1
            return _FakeResp()
        async def fulfill(self, **kw):
            self.fulfills += 1
        async def continue_(self):
            self.continues += 1

    async def _run_route():
        app_u = "https://mtacc.mobilelegends.com/static/js/app.18c8814f3aeee9cb1476.js"
        dyn_u = "https://cf.aliyun.com/nocaptcha/initialize.js"
        awsc_u = "https://g.alicdn.com/AWSC/AWSC/awsc.js"
        obv._STATIC_CACHE.pop(app_u, None)
        obv._STATIC_CACHE.pop(awsc_u, None)
        obv._UNCACHEABLE_URLS.discard(app_u)
        obv._UNCACHEABLE_URLS.discard(awsc_u)
        r1 = _FakeRoute(app_u)
        r2 = _FakeRoute(app_u)
        rdyn = _FakeRoute(dyn_u)
        rawsc1 = _FakeRoute(awsc_u)
        rawsc2 = _FakeRoute(awsc_u)
        await obv._route_filter(r1)
        await obv._route_filter(r2)
        await obv._route_filter(rdyn)
        await obv._route_filter(rawsc1)
        await obv._route_filter(rawsc2)
        assert r1.fetches == 1 and r1.fulfills == 1
        assert r2.fetches == 0 and r2.fulfills == 1
        assert rdyn.fetches == 0 and rdyn.continues == 1
        assert rawsc1.fetches == 1 and rawsc1.fulfills == 1
        assert rawsc2.fetches == 0 and rawsc2.fulfills == 1
        obv._STATIC_CACHE.pop(app_u, None)
        obv._STATIC_CACHE.pop(awsc_u, None)

    _asyncio.run(_run_route())


def test_cross_os_platform_and_windows_chromium_detection(tmp_path, monkeypatch):
    import old_browser_vpn as obv

    monkeypatch.setattr(obv.os, "name", "posix")
    monkeypatch.setenv("UFASPROXY_TERMUX_PROOT", "1")
    monkeypatch.setattr(obv.os.path, "exists", lambda p: p == "/etc/os-release")
    plat = obv._detect_platform()
    assert plat["is_android"] is True and plat["is_proot"] is True and plat["tag"] == "Termux-Proot"

    fake_chrome = tmp_path / "Google" / "Chrome" / "Application" / "chrome.exe"
    fake_chrome.parent.mkdir(parents=True)
    fake_chrome.write_text("", encoding="utf-8")
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("PROGRAMFILES", "")
    monkeypatch.setenv("PROGRAMFILES(X86)", "")
    monkeypatch.setattr(obv.shutil, "which", lambda _n: None)
    assert obv._find_system_chromium() == str(fake_chrome)


def test_post_slider_callback_waits_for_req_sent_without_double_submit(monkeypatch):
    import asyncio as _asyncio
    import hashlib as _hashlib
    import json as _json
    import old_browser_vpn as obv

    async def _run():
        # 1. _wait_req_or_resp wakes promptly on req_sent and returns False on idle timeout
        req_e, rsp_e = _asyncio.Event(), _asyncio.Event()
        async def _fire():
            await _asyncio.sleep(0.05)
            req_e.set()
        _t = _asyncio.create_task(_fire())
        t0 = obv.time.monotonic()
        assert await obv._wait_req_or_resp(req_e, rsp_e, timeout_s=2.0) is True
        assert obv.time.monotonic() - t0 < 0.5
        await _t
        assert await obv._wait_req_or_resp(_asyncio.Event(), _asyncio.Event(), timeout_s=0.05) is False

        # 2. do_login_via_browser waits past 0.35s for Aliyun ?u_atoken callback without double-submitting
        class _FakeLoginReq:
            def __init__(self, url, body):
                self.method = "POST"
                self.url = url
                self.post_data = body

        class _FakeLoginResp:
            def __init__(self, req, status, body):
                self.request = req
                self.url = req.url
                self.status = status
                self._body = body
            async def text(self):
                return self._body

        class _FakeLoginPage:
            def __init__(self):
                self.listeners = {}
                self.submit_calls = 0
                self.url = obv.LOGIN_PAGE
                self._tasks = []
                self._pw = "Pass1234!"
                self._u = "user_cb"

            def on(self, ev, fn):
                self.listeners.setdefault(ev, []).append(fn)

            def remove_listener(self, ev, fn):
                if ev in self.listeners and fn in self.listeners[ev]:
                    self.listeners[ev].remove(fn)

            async def _emit(self, ev, obj):
                for fn in list(self.listeners.get(ev, [])):
                    res = fn(obj)
                    if _asyncio.iscoroutine(res):
                        await res

            async def evaluate(self, js, *args):
                if "formComp.submit()" in js:
                    self.submit_calls += 1
                    body = _json.dumps({"op": "new_login_pwd", "params": {"account": self._u, "md5pwd": _hashlib.md5(self._pw.encode()).hexdigest()}})
                    req1 = _FakeLoginReq("https://accountmtapi.mobilelegends.com/?ssxmod_itna=test", body)
                    await self._emit("request", req1)
                    await self._emit("response", _FakeLoginResp(req1, 200, "<html>waf</html>"))
                    return "OK"
                if "vis" in js and "failed" in js:
                    return {"vis": self.submit_calls >= 1, "failed": False}
                return False

            async def wait_for_selector(self, *a, **kw):
                return None

        page = _FakeLoginPage()
        async def _fake_solve(p, ctx, **kw):
            async def _delayed_cb():
                await _asyncio.sleep(0.55)  # > old 0.35s regression timeout!
                body = _json.dumps({"op": "new_login_pwd", "params": {"account": page._u, "md5pwd": _hashlib.md5(page._pw.encode()).hexdigest()}})
                req2 = _FakeLoginReq("https://accountmtapi.mobilelegends.com/?u_atoken=tok1&u_asig=sig1", body)
                await page._emit("request", req2)
                await _asyncio.sleep(0.05)
                await page._emit("response", _FakeLoginResp(req2, 200, '{"code":1001,"message":"Error_PasswdError"}'))
            page._tasks.append(_asyncio.create_task(_delayed_cb()))
            return True

        monkeypatch.setattr(obv, "solve_waf", _fake_solve)
        kind, res = await obv.do_login_via_browser(page, None, page._u, page._pw, wid=0)
        if page._tasks:
            await _asyncio.gather(*page._tasks, return_exceptions=True)
        assert kind == "INVALID" and res.get("message") == "Error_PasswdError", (kind, res)
        assert page.submit_calls == 1, f"unexpected double-submit: {page.submit_calls}"

        # 3. _solve_waf_impl passes stuckRight=True on retries when knob moved right with no verdict
        stuck_flags = []
        class _StuckPage:
            def __init__(self):
                self.listeners = {}
                self.calls = 0
            def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
            def remove_listener(self, ev, fn): self.listeners.get(ev, []).remove(fn) if fn in self.listeners.get(ev, []) else None
            async def evaluate(self, js, *args):
                if "vis" in js and "failed" in js:
                    return {"vis": True, "failed": False}
                if "getBoundingClientRect" in js and "rawMt" in js:
                    self.calls += 1
                    return {"x": 480.0 if self.calls == 1 else 760.0, "tx": 480.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280}
                if "stuckRight" in js:
                    stuck_flags.append(bool(args[0]) if args else False)
                    return None
                return None

        async def _no_drag(*a, **kw):
            return False

        sp = _StuckPage()
        monkeypatch.setattr(obv, "_human_drag", _no_drag)
        assert await obv._solve_waf_impl(sp, None) is False
        assert stuck_flags == [True, True]

    _asyncio.run(_run())


def test_prepare_err_recheck_requeues_errors_and_strips_err_file(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    monkeypatch.setattr(obv, "OUTPUT_DIR", str(tmp_path))
    monkeypatch.setitem(obv.stats, "checked", 10)
    monkeypatch.setitem(obv.stats, "error", 2)

    (tmp_path / obv.FILES["VALID"]).write_text("DoneU:ok|tok|1|Nick|2026-12-14 01:00:00\n", encoding="utf-8")
    (tmp_path / obv.FILES["ERR"]).write_text(
        "\n".join([
            "WafUser:pa|ss|waf_challenge_unsolved|2026-12-14 01:00:01",
            "DoneU:ok|timeout_waiting_response|2026-12-14 01:00:02",
            "KeepOld:p9|PROXY_HTTP_ERR|2026-12-14 01:00:03",
        ]) + "\n",
        encoding="utf-8",
    )

    done = obv.load_done()
    assert obv._norm_combo_key("DoneU", "ok") in done
    assert obv._extract_done_norm_key("WafUser:pa|ss|waf_challenge_unsolved|2026-12-14 01:00:01", obv.FILES["ERR"]) == "wafuser:pa|ss"

    err_map = {
        "wafuser:pa|ss": ("WafUser", "pa|ss"),
        "doneu:ok": ("DoneU", "ok"),
    }
    acct_retries = {"wafuser:pa|ss": 7}
    q = _asyncio.Queue()

    requeued = obv._prepare_err_recheck(err_map, done, q, acct_retries)
    assert requeued == 1
    assert q.get_nowait() == ("WafUser", "pa|ss")
    assert q.empty()
    assert err_map == {} and acct_retries == {}
    assert obv.stats["checked"] == 9 and obv.stats["error"] == 1

    err_after = (tmp_path / obv.FILES["ERR"]).read_text(encoding="utf-8")
    assert "WafUser:pa|ss" not in err_after
    assert "KeepOld:p9" in err_after


def test_api_rotate_retries_first_503_and_disables_on_second(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    pk = ("http://188.166.183.155:20001", "u1")
    proxy = {"server": "http://188.166.183.155:20001", "username": "u1", "password": "p1"}

    async def _fast_sleep(_s):
        return None

    async def _run():
        # 1. Single 503 does NOT retry after 2s; immediately quarantines slot in dead_proxies (35s) without popping proxy_urls or killing lease
        rot_calls = 0

        async def _gw1(url, tok, meth, path, body, timeout_s=0.0):
            nonlocal rot_calls
            rot_calls += 1
            return 503, {"error": "busy"}

        monkeypatch.setattr(obv, "_gw_api_call", _gw1)
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)
        obv._VPNPOOL_CFG.update({
            "api_url": "http://188.166.183.155:8080",
            "api_token": "tok",
            "api_lease_id": "lease1",
            "api_lease_dead": False,
            "proxy_urls": {pk: "http://u1:p1@188.166.183.155:20001"},
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": set(),
            "cooldown": {},
            "rot_503": {},
        })
        obv._maybe_rotate_vpnpool_slot(proxy)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        assert rot_calls == 1
        assert obv._VPNPOOL_CFG["rot_503"].get(pk) == 1
        assert pk in obv._VPNPOOL_CFG["dead_proxies"]
        assert pk in obv._VPNPOOL_CFG["proxy_urls"]
        assert obv._VPNPOOL_CFG["api_lease_dead"] is False
        rem1 = obv._VPNPOOL_CFG["dead_until"][pk] - _time.monotonic()
        assert 30.0 < rem1 <= 35.5, rem1

        # 2. Second consecutive 503 escalates quarantine to 70s (still 1 /rotate call, no retry doubling)
        rot_calls = 0
        obv._VPNPOOL_CFG["cooldown"].clear()
        obv._maybe_rotate_vpnpool_slot(proxy, force=True)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        assert rot_calls == 1
        assert obv._VPNPOOL_CFG["rot_503"].get(pk) == 2
        rem2 = obv._VPNPOOL_CFG["dead_until"][pk] - _time.monotonic()
        assert 65.0 < rem2 <= 70.5, rem2

        # 3. Heartbeat sync quarantines dead_proxies and immediately recovers alive proxies
        live_p = {"server": "http://188.166.183.155:20001", "username": "u1", "password": "p1"}
        obv._PROXY_FAILS[pk] = 4
        rec_n, quar_n = obv._sync_vpnpool_heartbeat(
            {"ok": True, "proxies": ["http://u2_new:p2_new@188.166.183.155:20001"], "dead_proxies": []},
            live_pool=[live_p],
        )
        assert rec_n == 1 and quar_n == 0
        assert pk not in obv._VPNPOOL_CFG["dead_proxies"]
        assert obv._VPNPOOL_CFG["dead_until"] == {}
        assert obv._VPNPOOL_CFG["rot_503"] == {}
        assert live_p["username"] == "u2_new" and live_p["password"] == "p2_new"
        new_pk2 = ("http://188.166.183.155:20001", "u2_new")
        assert obv._PROXY_FAILS[new_pk2] == 0

        rec_n2, quar_n2 = obv._sync_vpnpool_heartbeat(
            {"ok": True, "proxies": [], "dead_proxies": ["http://u2_new:p2_new@188.166.183.155:20001"]},
            live_pool=[live_p],
        )
        assert rec_n2 == 0 and quar_n2 == 1
        assert new_pk2 in obv._VPNPOOL_CFG["dead_proxies"]
        assert obv._prune_expired_dead_proxies(obv._VPNPOOL_CFG["dead_until"][new_pk2] + 1.0) == 1
        assert new_pk2 not in obv._VPNPOOL_CFG["dead_proxies"]

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    try:
        _asyncio.run(_run())
    finally:
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)


def test_api_rotate_retries_transient_502_504_and_network_err_with_short_cooldown(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    pk = ("http://188.166.183.155:20001", "u1")
    proxy = {"server": "http://188.166.183.155:20001", "username": "u1", "password": "p1"}
    sleeps = []

    async def _fast_sleep(s):
        sleeps.append(s)
        return None

    async def _run():
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)

        # 1. Transient 502, 504, and network exception each retry once after 2.0s without incrementing rot_503
        for first_resp in (
            (502, {"error": "bad gateway"}),
            (504, {"error": "gateway timeout"}),
            OSError("connection reset"),
            (0, {"error": "network error"}),
        ):
            proxy.update({"server": "http://188.166.183.155:20001", "username": "u1", "password": "p1"})
            sleeps.clear()
            seq = iter([first_resp, (200, {"ok": True, "proxy": "http://u2:p2@188.166.183.155:20001"})])

            async def _gw_retry(url, tok, meth, path, body, timeout_s=0.0):
                item = next(seq)
                if isinstance(item, Exception):
                    raise item
                return item

            monkeypatch.setattr(obv, "_gw_api_call", _gw_retry)
            obv._VPNPOOL_CFG.update({
                "api_url": "http://188.166.183.155:8080",
                "api_token": "tok",
                "api_lease_id": "lease1",
                "api_lease_dead": False,
                "proxy_urls": {pk: "http://u1:p1@188.166.183.155:20001"},
                "dead_proxies": set(),
                "rotating": set(),
                "cooldown": {},
                "rot_503": {},
                "tasks": set(),
            })
            obv._maybe_rotate_vpnpool_slot(proxy)
            for t in list(obv._VPNPOOL_CFG["tasks"]):
                await t
            assert proxy["username"] == "u2" and proxy["password"] == "p2"
            assert pk not in obv._VPNPOOL_CFG["dead_proxies"]
            assert obv._VPNPOOL_CFG["rot_503"] == {}
            assert sleeps == [2.0]

        # 2. Persistent 502 keeps slot out of dead_proxies, caps _PROXY_FAILS at 2 for fast re-rotation, and uses short <= 3s cooldown
        proxy.update({"server": "http://188.166.183.155:20001", "username": "u1", "password": "p1"})
        sleeps.clear()

        async def _gw_502_both(url, tok, meth, path, body, timeout_s=0.0):
            return 502, {"error": "bad gateway"}

        monkeypatch.setattr(obv, "_gw_api_call", _gw_502_both)
        obv._VPNPOOL_CFG.update({
            "proxy_urls": {pk: "http://u1:p1@188.166.183.155:20001"},
            "dead_proxies": set(),
            "rotating": set(),
            "cooldown": {},
            "rot_503": {},
            "tasks": set(),
        })
        obv._PROXY_FAILS[pk] = 3
        obv._maybe_rotate_vpnpool_slot(proxy)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        assert pk not in obv._VPNPOOL_CFG["dead_proxies"]
        assert pk in obv._VPNPOOL_CFG["proxy_urls"]
        assert obv._VPNPOOL_CFG["rot_503"] == {}
        assert obv._PROXY_FAILS[pk] == 2
        cd_rem = obv._VPNPOOL_CFG["cooldown"][pk] - _time.monotonic()
        assert 0.0 < cd_rem <= 3.05, cd_rem
        assert sleeps == [2.0]

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    try:
        _asyncio.run(_run())
    finally:
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)


def test_heartbeat_sync_ignores_metered_di_slots_and_503_escalates_backoff(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    vpn_px = {"server": "http://188.166.183.155:20001", "username": "v1", "password": "vp1"}
    vpn_pk = ("http://188.166.183.155:20001", "v1")
    di_px = {"server": "http://127.0.0.1:41234", "username": "di_u", "password": "di_p"}
    di_pk = ("http://127.0.0.1:41234", "di_u")

    async def _fast_sleep(_s):
        return None

    async def _gw_503(_url, _tok, _meth, _path, _body, timeout_s=0.0):
        return 503, {"error": "busy"}

    async def _run():
        monkeypatch.setattr(obv, "_gw_api_call", _gw_503)
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)
        obv._VPNPOOL_CFG.update({
            "api_url": "http://188.166.183.155:8080",
            "api_token": "tok",
            "api_lease_id": "lease-hyb",
            "api_lease_dead": False,
            "proxy_urls": {
                vpn_pk: "http://v1:vp1@188.166.183.155:20001",
                di_pk: "http://di_u:di_p@127.0.0.1:41234",
            },
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": set(),
            "cooldown": {},
            "rot_503": {},
            "tasks": set(),
        })
        # Repeated 503 escalates quarantine 35s -> 70s without popping proxy_urls
        obv._maybe_rotate_vpnpool_slot(vpn_px)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        rem1 = obv._VPNPOOL_CFG["dead_until"][vpn_pk] - _time.monotonic()
        assert 30.0 < rem1 <= 35.5
        obv._VPNPOOL_CFG["cooldown"].clear()
        obv._maybe_rotate_vpnpool_slot(vpn_px, force=True)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        rem2 = obv._VPNPOOL_CFG["dead_until"][vpn_pk] - _time.monotonic()
        assert 65.0 < rem2 <= 70.5
        assert vpn_pk in obv._VPNPOOL_CFG["proxy_urls"]

        # Heartbeat returning VPN + upstream DI URL must recover VPN slot and NOT add gw.dataimpulse.com to proxy_urls
        rec_n, quar_n = obv._sync_vpnpool_heartbeat(
            {
                "ok": True,
                "proxies": [
                    "http://v1:vp1@188.166.183.155:20001",
                    "http://u__s.abc:p@gw.dataimpulse.com:823",
                ],
                "dead_proxies": [],
            },
            live_pool=[vpn_px, di_px],
        )
        assert rec_n == 1 and quar_n == 0
        assert vpn_pk not in obv._VPNPOOL_CFG["dead_proxies"]
        assert all("gw.dataimpulse.com" not in k[0] for k in obv._VPNPOOL_CFG["proxy_urls"])
        assert di_pk in obv._VPNPOOL_CFG["proxy_urls"]

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    try:
        _asyncio.run(_run())
    finally:
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)


def test_proxy_live_reports_usable_count_and_502_backoff(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    p1 = {"server": "http://10.0.0.1:20001", "username": "u1", "password": "p1"}
    p2 = {"server": "http://10.0.0.1:20002", "username": "u2", "password": "p2"}
    p3 = {"server": "http://10.0.0.1:20003", "username": "u3", "password": "p3"}
    snap = obv._build_status_snapshot(
        obv.stats,
        obv._PERF,
        None,
        [],
        [],
        None,
        live_pool=[p1, p2, p3],
        vpnpool_cfg={
            "api_url": "http://10.0.0.1:8080",
            "api_lease_id": "l-cnt",
            "rotating": {("http://10.0.0.1:20002", "u2")},
            "dead_proxies": {("http://10.0.0.1:20003", "u3")},
        },
    )
    assert snap["vpn"]["proxy_live"] == 1
    assert snap["vpn"]["rotating"] is False

    pk1 = ("http://10.0.0.1:20001", "u1")

    async def _fast_sleep(_s):
        return None

    async def _run():
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)

        # 1. Successful API rotation applies ~45s cooldown (preventing 12s churn)
        async def _gw_ok(_url, _tok, _meth, _path, _body, timeout_s=0.0):
            return 200, {"ok": True, "proxy": "http://u1_new:p1_new@10.0.0.1:20001"}

        monkeypatch.setattr(obv, "_gw_api_call", _gw_ok)
        obv._VPNPOOL_CFG.update({
            "api_url": "http://10.0.0.1:8080",
            "api_token": "tok",
            "api_lease_id": "l-cd",
            "api_lease_dead": False,
            "proxy_urls": {pk1: "http://u1:p1@10.0.0.1:20001"},
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": set(),
            "cooldown": {},
            "rot_503": {},
            "rot_502": {},
            "tasks": set(),
        })
        px = dict(p1)
        obv._maybe_rotate_vpnpool_slot(px)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        new_pk = (px["server"], px["username"])
        cd_ok = obv._VPNPOOL_CFG["cooldown"][new_pk] - _time.monotonic()
        assert 40.0 < cd_ok <= 46.0, cd_ok

        # 2. Consecutive 502s escalate cooldown (2.5s -> 20s)
        async def _gw_502(_url, _tok, _meth, _path, _body, timeout_s=0.0):
            return 502, {"error": "bad gateway"}

        monkeypatch.setattr(obv, "_gw_api_call", _gw_502)
        obv._VPNPOOL_CFG["cooldown"].clear()
        obv._maybe_rotate_vpnpool_slot(px)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        cd_502_1 = obv._VPNPOOL_CFG["cooldown"][new_pk] - _time.monotonic()
        assert 0.0 < cd_502_1 <= 3.05, cd_502_1

        obv._VPNPOOL_CFG["cooldown"].clear()
        obv._maybe_rotate_vpnpool_slot(px)
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        cd_502_2 = obv._VPNPOOL_CFG["cooldown"][new_pk] - _time.monotonic()
        assert 15.0 <= cd_502_2 <= 21.0, cd_502_2

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    try:
        _asyncio.run(_run())
    finally:
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)


def test_waf_post_405_uses_warm_waf_refresh_and_protects_last_slot(monkeypatch):
    import asyncio as _asyncio
    import hashlib as _hashlib
    import json as _json
    import old_browser_vpn as obv

    async def _run():
        # 1. do_login_via_browser distinguishes post-slider 405 ('waf_post_405') from slider solve failure ('waf_challenge_unsolved')
        class _FakeReq:
            def __init__(self, url, body):
                self.method = "POST"
                self.url = url
                self.post_data = body
                self.failure = ""

        class _FakeResp:
            def __init__(self, req, status, body):
                self.request = req
                self.url = req.url
                self.status = status
                self._body = body

            async def text(self):
                return self._body

        class _SliderPage:
            def __init__(self):
                self.listeners = {}
                self.url = obv.LOGIN_PAGE
                self._u = "u_waf"
                self._pw = "Pass1234!"

            def on(self, ev, fn):
                self.listeners.setdefault(ev, []).append(fn)

            def remove_listener(self, ev, fn):
                if ev in self.listeners and fn in self.listeners[ev]:
                    self.listeners[ev].remove(fn)

            async def _emit(self, ev, obj):
                for fn in list(self.listeners.get(ev, [])):
                    res = fn(obj)
                    if _asyncio.iscoroutine(res):
                        await res

            async def evaluate(self, js, *args):
                if "formComp.submit()" in js:
                    pbody = _json.dumps({
                        "op": "new_login_pwd",
                        "params": {"account": self._u, "md5pwd": _hashlib.md5(self._pw.encode()).hexdigest()},
                    })
                    req = _FakeReq("https://accountmtapi.mobilelegends.com/login", pbody)
                    await self._emit("request", req)
                    await self._emit("response", _FakeResp(req, 405, ""))
                    return "OK"
                if "vis" in js and "failed" in js:
                    return {"vis": True, "failed": False}
                return False

            async def wait_for_selector(self, *a, **kw):
                return None

        async def _solve_ok(*a, **kw):
            return True

        async def _solve_fail(*a, **kw):
            return False

        monkeypatch.setattr(obv, "solve_waf", _solve_ok)
        k_post, r_post = await obv.do_login_via_browser(_SliderPage(), None, "u_waf", "Pass1234!", wid=0)
        assert k_post == "WAF" and r_post.get("message") == "waf_post_405"

        monkeypatch.setattr(obv, "solve_waf", _solve_fail)
        k_fail, r_fail = await obv.do_login_via_browser(_SliderPage(), None, "u_waf", "Pass1234!", wid=0)
        assert k_fail == "WAF" and r_fail.get("message") == "waf_challenge_unsolved"

        # 2. run_worker keeps warm context (waf_refresh) on single waf_post_405 and never WAF-rotates last usable slot
        class _Q(_asyncio.Queue):
            def __init__(self):
                super().__init__()
                self.pending = 0

            def put_nowait(self, item):
                super().put_nowait(item)
                self.pending += 1

            def task_done(self):
                self.pending = max(0, self.pending - 1)
                super().task_done()

        pages_created = []

        class _WPage:
            def __init__(self):
                self.gotos = []
                self.url = obv.LOGIN_PAGE

            def set_default_timeout(self, ms): pass

            async def goto(self, url, **kw):
                self.gotos.append(url)
                return None

            async def wait_for_selector(self, *a, **kw): return None
            async def evaluate(self, js, *a): return True if 'input[type="password"]' in js else False
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        ctx_count = [0]

        class _WCtx:
            async def route(self, pat, fn): pass
            async def add_init_script(self, js): pass
            async def new_page(self):
                p = _WPage()
                pages_created.append(p)
                return p
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        class _WBrowser:
            def is_connected(self): return True
            async def new_context(self, **opts):
                ctx_count[0] += 1
                return _WCtx()

        rot_calls = []
        def _rec_rot(px, force=False, reason=""):
            rot_calls.append((px, force, reason))
            pk_r = (px["server"], px.get("username") or "")
            obv._VPNPOOL_CFG["rotating"].add(pk_r)

            async def _clear_rot():
                obv._VPNPOOL_CFG["rotating"].discard(pk_r)

            try:
                _asyncio.get_running_loop().create_task(_clear_rot())
            except RuntimeError:
                pass
        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", _rec_rot)

        p_alive = obv.parse_proxy("http://u1:p1@10.0.0.1:20001")
        p_dead = obv.parse_proxy("http://u2:p2@10.0.0.1:20002")
        obv._VPNPOOL_CFG.update({
            "api_url": "http://10.0.0.1:8080",
            "api_token": "tok",
            "api_lease_id": "l-protect",
            "api_lease_dead": False,
            "proxy_urls": {
                (p_alive["server"], p_alive["username"]): "http://u1:p1@10.0.0.1:20001",
                (p_dead["server"], p_dead["username"]): "http://u2:p2@10.0.0.1:20002",
            },
            "dead_proxies": {(p_dead["server"], p_dead["username"])},
            "dead_until": {},
            "rotating": set(),
            "cooldown": {},
            "tasks": set(),
        })
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()

        outcomes = iter([
            ("WAF", {"message": "waf_post_405"}),
            ("INVALID", {"code": 1001}),
            ("WAF", {"message": "waf_challenge_unsolved"}),
            ("WAF", {"message": "waf_challenge_unsolved"}),
            ("WAF", {"message": "waf_challenge_unsolved"}),
            ("INVALID", {"code": 1001}),
        ])

        async def _seq_login(p, ctx, u, pw, wid, **kw):
            return next(outcomes)

        _orig_sleep = _asyncio.sleep

        async def _fast_sleep(_s):
            await _orig_sleep(0)
            return None

        async def _fake_handle(kind, res_data, u, pw, dec_d, info_res=None):
            return None

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_login)
        monkeypatch.setattr(obv, "handle_result", _fake_handle)
        monkeypatch.setattr(obv, "print_progress", lambda: None)
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)

        q = _Q()
        q.put_nowait(("acct1", "pw1"))
        q.put_nowait(("acct2", "pw2"))
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        await obv.run_worker(0, [], q, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)

        assert rot_calls == []
        # First waf_post_405 stays warm via waf_refresh; 2nd+ WAF hits (>=2) rotate context cleanly
        assert len(pages_created) == 4 and len(pages_created[0].gotos) == 2

        # 3. With >=2 usable slots, 1 transient WAF stays warm without rotating; 2nd consecutive slot WAF rotates with reason='waf'
        obv._VPNPOOL_CFG["dead_proxies"].clear()
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        rot_calls.clear()
        outcomes2 = iter([
            ("WAF", {"message": "waf_post_405"}),
            ("INVALID", {"code": 1001}),
        ])

        async def _seq_login2(p, ctx, u, pw, wid, **kw):
            return next(outcomes2)

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_login2)
        q2 = _Q()
        q2.put_nowait(("acct3", "pw3"))
        await obv.run_worker(0, [], q2, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert rot_calls == []

        # Repeat waf_post_405 / waf_challenge_unsolved (2 consecutive on same slot) escalates and rotates with reason='waf'
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        rot_calls.clear()
        outcomes_rep = iter([
            ("WAF", {"message": "waf_post_405"}),
            ("WAF", {"message": "waf_post_405"}),
            ("INVALID", {"code": 1001}),
        ])

        async def _seq_login_rep(p, ctx, u, pw, wid, **kw):
            return next(outcomes_rep)

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_login_rep)
        q_rep = _Q()
        q_rep.put_nowait(("acct_rep", "pw_rep"))
        await obv.run_worker(0, [], q_rep, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert len(rot_calls) == 1 and rot_calls[0][2] == "waf"

        # 2 consecutive waf_challenge_unsolved on same slot escalates and rotates VPN slot when >=2 usable slots exist
        obv._VPNPOOL_CFG["rotating"].clear()
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        rot_calls.clear()
        outcomes3 = iter([
            ("WAF", {"message": "waf_challenge_unsolved"}),
            ("WAF", {"message": "waf_challenge_unsolved"}),
            ("INVALID", {"code": 1001}),
        ])

        async def _seq_login3(p, ctx, u, pw, wid, **kw):
            return next(outcomes3)

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_login3)
        q3 = _Q()
        q3.put_nowait(("acct4", "pw4"))
        await obv.run_worker(0, [], q3, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert len(rot_calls) == 1 and rot_calls[0][2] == "waf"

        # waf_slider_f001 (kinematics fail) keeps warm slot without rotating on repeated retries
        assert obv._should_rotate_waf_ctx(False, False, 2, 1, 4, is_f001=True) is False
        assert obv._should_rotate_waf_ctx(False, False, 1, 5, 4, is_f001=True) is False
        assert obv._should_rotate_waf_ctx(False, False, 4, 1, 4, is_f001=True) is True
        sc_traj = obv.SmartController()
        sc_traj.reset(now_t=10.0)
        for j in range(16):
            sc_traj.on_outcome("TRAJ", resp_dt=2.0, now_t=30.0 + j * 0.5)
        assert sc_traj.decide_action(avail_mb=3000.0, can_rotate_vpn=True, ctx_age=50, is_recycling=False, now_t=48.0)[0] == "NONE"
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_F010_HITS.clear()
        rot_calls.clear()
        outcomes_f001 = iter([
            ("WAF", {"message": "waf_slider_f001", "waf_f001": True}),
            ("WAF", {"message": "waf_slider_f001", "waf_f001": True}),
            ("INVALID", {"code": 1001}),
        ])
        async def _seq_f001(p, ctx, u, pw, wid, **kw):
            return next(outcomes_f001)
        monkeypatch.setattr(obv, "do_login_via_browser", _seq_f001)
        qf = _Q()
        qf.put_nowait(("acct_f1", "pw_f1"))
        await obv.run_worker(0, [], qf, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert rot_calls == []

        # waf_f010 rolling score: single F010 decays to 0 over 3 clean checks without rotation,
        # while intermittent F010s across INVALID passes accumulate (+3 vs -1) and rotate that slot at >=6.
        pk_alive = obv._proxy_key(p_alive)
        obv._PROXY_LOAD.clear()
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_F010_HITS.clear()
        rot_calls.clear()
        outcomes_f010_ok = iter([
            ("WAF", {"message": "waf_f010", "waf_f010": True}),
            ("INVALID", {"code": 1001}),
            ("INVALID", {"code": 1001}),
            ("INVALID", {"code": 1001}),
        ])
        async def _seq_f010_ok(p, ctx, u, pw, wid, **kw):
            return next(outcomes_f010_ok)
        monkeypatch.setattr(obv, "do_login_via_browser", _seq_f010_ok)
        qf10_a = _Q()
        qf10_a.put_nowait(("acct_f10a", "pw_f10a"))
        qf10_a.put_nowait(("acct_f10b", "pw_f10b"))
        qf10_a.put_nowait(("acct_f10c", "pw_f10c"))
        await obv.run_worker(0, [], qf10_a, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert rot_calls == []
        assert obv._PROXY_F010_HITS.get(pk_alive, 0) == 0

        obv._PROXY_LOAD.clear()
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_F010_HITS.clear()
        rot_calls.clear()
        outcomes_f010_bad = iter([
            ("WAF", {"message": "waf_f010", "waf_f010": True}),
            ("INVALID", {"code": 1001}),
            ("INVALID", {"code": 1001}),
            ("WAF", {"message": "waf_f010", "waf_f010": True}),
            ("INVALID", {"code": 1001}),
            ("WAF", {"message": "waf_f010", "waf_f010": True}),
            ("INVALID", {"code": 1001}),
        ])
        async def _seq_f010_bad(p, ctx, u, pw, wid, **kw):
            return next(outcomes_f010_bad)
        monkeypatch.setattr(obv, "do_login_via_browser", _seq_f010_bad)
        qf10_b = _Q()
        qf10_b.put_nowait(("acct_f10d", "pw_f10d"))
        qf10_b.put_nowait(("acct_f10e", "pw_f10e"))
        qf10_b.put_nowait(("acct_f10f", "pw_f10f"))
        qf10_b.put_nowait(("acct_f10g", "pw_f10g"))
        await obv.run_worker(0, [], qf10_b, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert len(rot_calls) == 1 and rot_calls[0][2] == "waf"
        assert obv._PROXY_F010_HITS.get(pk_alive, 0) == 0

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    prev_streak = dict(obv._PROXY_WAF_STREAK)
    prev_f010 = dict(obv._PROXY_F010_HITS)
    prev_mp = obv._METER_PROXY
    try:
        obv._METER_PROXY = None
        _asyncio.run(_run())
    finally:
        obv._METER_PROXY = prev_mp
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_WAF_STREAK.update(prev_streak)
        obv._PROXY_F010_HITS.clear()
        obv._PROXY_F010_HITS.update(prev_f010)


def test_waf_ip_blocked_405_fast_skip_rotates_even_last_slot_and_fast_cooldown(monkeypatch):
    import asyncio as _asyncio
    import hashlib as _hashlib
    import json as _json
    import time as _time
    import old_browser_vpn as obv

    async def _run():
        class _FakeReq:
            def __init__(self, url, body):
                self.method = "POST"
                self.url = url
                self.post_data = body
                self.failure = ""

        class _FakeResp:
            def __init__(self, req, status, body):
                self.request = req
                self.url = req.url
                self.status = status
                self._body = body

            async def text(self):
                return self._body

        class _BlockPage:
            def __init__(self, resp_status, resp_body, has_slider_vis=False):
                self.listeners = {}
                self.url = obv.LOGIN_PAGE
                self._u = "u_blk"
                self._pw = "Pass1234!"
                self._status = resp_status
                self._body = resp_body
                self._has_slider_vis = has_slider_vis
                self.wait_timeouts = []

            def on(self, ev, fn):
                self.listeners.setdefault(ev, []).append(fn)

            def remove_listener(self, ev, fn):
                if ev in self.listeners and fn in self.listeners[ev]:
                    self.listeners[ev].remove(fn)

            async def _emit(self, ev, obj):
                for fn in list(self.listeners.get(ev, [])):
                    res = fn(obj)
                    if _asyncio.iscoroutine(res):
                        await res

            async def evaluate(self, js, *args):
                if "formComp.submit()" in js:
                    pbody = _json.dumps({
                        "op": "new_login_pwd",
                        "params": {"account": self._u, "md5pwd": _hashlib.md5(self._pw.encode()).hexdigest()},
                    })
                    req = _FakeReq("https://accountmtapi.mobilelegends.com/login", pbody)
                    await self._emit("request", req)
                    await self._emit("response", _FakeResp(req, self._status, self._body))
                    return "OK"
                if "vis" in js and "failed" in js:
                    return {"vis": self._has_slider_vis, "failed": False}
                if "thumb:" in js and "nc:" in js:
                    return getattr(self, "_dom_st", {"thumb": False, "nc": False})
                return False

            async def wait_for_selector(self, sel, *a, **kw):
                if "sliding" in str(sel):
                    self.wait_timeouts.append(kw.get("timeout"))
                return None

        # 1. Hard-blocked 405 HTML (no slider markers) skips slider wait immediately (0ms) -> waf_ip_blocked
        hard_html = (
            "<html><body>Sorry, your request has been blocked. "
            "<div class='block_message'>blocked</div>"
            "<script>window.renderData={};</script></body></html>"
        )
        p_hard = _BlockPage(405, hard_html, has_slider_vis=False)
        t0 = _time.monotonic()
        k_blk, r_blk = await obv.do_login_via_browser(p_hard, None, "u_blk", "Pass1234!", wid=0)
        assert _time.monotonic() - t0 < 0.5
        assert k_blk == "WAF" and r_blk.get("message") == "waf_ip_blocked"
        assert p_hard.wait_timeouts == []

        # 2. 405 WITH slider marker uses snappy wait (1200ms when no DOM slider yet) and does NOT misclassify as waf_ip_blocked
        sl_html = "<html><script src='https://g.alicdn.com/AWSC/AWSC/awsc.js'></script>nocaptcha block_message</html>"
        p_sl = _BlockPage(405, sl_html, has_slider_vis=False)
        k_sl, r_sl = await obv.do_login_via_browser(p_sl, None, "u_blk", "Pass1234!", wid=0)
        assert k_sl == "WAF" and r_sl.get("message") == "waf_challenge_unsolved"
        assert p_sl.wait_timeouts == [1200]

        # 3. Empty 405 uses snappy 2500ms wait (not 4500ms)
        p_empty = _BlockPage(405, "", has_slider_vis=False)
        k_em, r_em = await obv.do_login_via_browser(p_empty, None, "u_blk", "Pass1234!", wid=0)
        assert k_em == "WAF" and r_em.get("message") == "waf_challenge_unsolved"
        assert p_empty.wait_timeouts == [2500]

        # 3b. 200_nonjson with nc container/thumb uses 3500ms wait and _solve_waf_impl caps mount waits at 28 (~4.5s)
        p_nc = _BlockPage(200, "<html><div id='waf_nc_block'></div><script src='awsc.js'></script></html>", has_slider_vis=False)
        p_nc._dom_st = {"thumb": False, "nc": True}
        k_nc, r_nc = await obv.do_login_via_browser(p_nc, None, "u_blk", "Pass1234!", wid=0)
        assert k_nc == "WAF" and r_nc.get("message") == "waf_challenge_unsolved"
        assert p_nc.wait_timeouts == [3500]

        p_th = _BlockPage(200, "<html><div class='btn_slide'></div></html>", has_slider_vis=False)
        p_th._dom_st = {"thumb": True, "nc": True}
        k_th, r_th = await obv.do_login_via_browser(p_th, None, "u_blk", "Pass1234!", wid=0)
        assert k_th == "WAF" and r_th.get("message") == "waf_challenge_unsolved"
        assert p_th.wait_timeouts == [3500]

        # 4. run_worker on waf_ip_blocked prevents 1->0 cascade during ongoing recovery, rotates when >1 usable or lone blocked slot
        class _Q(_asyncio.Queue):
            def __init__(self):
                super().__init__()
                self.pending = 0

            def put_nowait(self, item):
                super().put_nowait(item)
                self.pending += 1

            def task_done(self):
                self.pending = max(0, self.pending - 1)
                super().task_done()

        class _WPage:
            def __init__(self):
                self.url = obv.LOGIN_PAGE
            def set_default_timeout(self, ms): pass
            async def goto(self, url, **kw): return None
            async def wait_for_selector(self, *a, **kw): return None
            async def evaluate(self, js, *a): return True if 'input[type="password"]' in js else False
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        ctx_count = [0]

        class _WCtx:
            async def route(self, pat, fn): pass
            async def add_init_script(self, js): pass
            async def new_page(self): return _WPage()
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        class _WBrowser:
            def is_connected(self): return True
            async def new_context(self, **opts):
                ctx_count[0] += 1
                return _WCtx()

        rot_calls = []

        def _rec_rot(px, force=False, reason=""):
            rot_calls.append((px, force, reason))
            pk_r = (px["server"], px.get("username") or "")
            obv._VPNPOOL_CFG["rotating"].add(pk_r)

            async def _clear_rot():
                obv._VPNPOOL_CFG["rotating"].discard(pk_r)

            try:
                _asyncio.get_running_loop().create_task(_clear_rot())
            except RuntimeError:
                pass

        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", _rec_rot)
        p_alive = obv.parse_proxy("http://u1:p1@10.0.0.1:20001")
        p_dead = obv.parse_proxy("http://u2:p2@10.0.0.1:20002")
        pk_alive = (p_alive["server"], p_alive["username"])
        obv._VPNPOOL_CFG.update({
            "api_url": "http://10.0.0.1:8080",
            "api_token": "tok",
            "api_lease_id": "l-blk",
            "api_lease_dead": False,
            "proxy_urls": {
                pk_alive: "http://u1:p1@10.0.0.1:20001",
                (p_dead["server"], p_dead["username"]): "http://u2:p2@10.0.0.1:20002",
            },
            "dead_proxies": {(p_dead["server"], p_dead["username"])},
            "dead_until": {},
            "rotating": set(),
            "cooldown": {},
            "tasks": set(),
        })
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()

        outcomes_blk = iter([
            ("WAF", {"message": "waf_ip_blocked"}),
            ("INVALID", {"code": 1001}),
        ])

        async def _seq_blk(p, ctx, u, pw, wid, **kw):
            return next(outcomes_blk)

        _orig_sleep = _asyncio.sleep

        async def _fast_sleep(_s):
            await _orig_sleep(0)
            return None

        async def _fake_handle(kind, res_data, u, pw, dec_d, info_res=None):
            return None

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_blk)
        monkeypatch.setattr(obv, "handle_result", _fake_handle)
        monkeypatch.setattr(obv, "print_progress", lambda: None)
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)

        q = _Q()
        q.put_nowait(("acct_blk", "pw_blk"))
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        await obv.run_worker(0, [], q, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        # 4a. With p_dead in dead_proxies (usable==1), 1st waf_ip_blocked MUST NOT rotate p_alive (prevents 1->0 ROTATING cascade)
        assert rot_calls == []
        assert ctx_count[0] == 2
        assert obv._PROXY_FAILS[pk_alive] == 3  # +5 on waf_ip_blocked, -2 on subsequent INVALID

        # 4a-bis. After 3x consecutive waf_ip_blocked on lone slot while other is dead (nothing rotating), escapes via rotation
        obv._PROXY_FAILS[pk_alive] = 10
        rot_calls.clear()
        outcomes_esc = iter([("WAF", {"message": "waf_ip_blocked"}), ("INVALID", {"code": 1001})])

        async def _seq_esc(p, ctx, u, pw, wid, **kw):
            return next(outcomes_esc)

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_esc)
        q_esc = _Q()
        q_esc.put_nowait(("acct_esc", "pw_esc"))
        await obv.run_worker(0, [], q_esc, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert len(rot_calls) == 1 and rot_calls[0][2] == "waf_blocked"

        # 4b. With p_dead in rotating (usable==1), waf_ip_blocked MUST NOT rotate p_alive
        obv._VPNPOOL_CFG["dead_proxies"].clear()
        obv._VPNPOOL_CFG["rotating"].add((p_dead["server"], p_dead["username"]))
        obv._PROXY_FAILS.clear()
        rot_calls.clear()
        outcomes_blk_rot = iter([("WAF", {"message": "waf_ip_blocked"}), ("INVALID", {"code": 1001})])

        async def _seq_blk_rot(p, ctx, u, pw, wid, **kw):
            return next(outcomes_blk_rot)

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_blk_rot)
        q_rot = _Q()
        q_rot.put_nowait(("acct_blk_rot", "pw_blk"))
        await obv.run_worker(0, [], q_rot, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert rot_calls == []

        # 4c. Lone permanently blocked IP (no dead/rotating slots) DOES rotate to escape
        obv._VPNPOOL_CFG["rotating"].clear()
        obv._PROXY_FAILS.clear()
        rot_calls.clear()
        outcomes_lone = iter([("WAF", {"message": "waf_ip_blocked"}), ("INVALID", {"code": 1001})])

        async def _seq_lone(p, ctx, u, pw, wid, **kw):
            return next(outcomes_lone)

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_lone)
        q_lone = _Q()
        q_lone.put_nowait(("acct_lone", "pw_lone"))
        await obv.run_worker(0, [], q_lone, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive], tabs_per_ctx=1)
        assert len(rot_calls) == 1 and rot_calls[0][2] == "waf_blocked"

        # 4d. With >=2 usable slots, waf_ip_blocked rotates immediately
        obv._VPNPOOL_CFG["rotating"].clear()
        obv._PROXY_FAILS.clear()
        rot_calls.clear()
        outcomes_two = iter([("WAF", {"message": "waf_ip_blocked"}), ("INVALID", {"code": 1001})])

        async def _seq_two(p, ctx, u, pw, wid, **kw):
            return next(outcomes_two)

        monkeypatch.setattr(obv, "do_login_via_browser", _seq_two)
        q_two = _Q()
        q_two.put_nowait(("acct_two", "pw_two"))
        await obv.run_worker(0, [], q_two, _WBrowser(), None, base_proxy_info=p_alive, proxy_pool=[p_alive, p_dead], tabs_per_ctx=1)
        assert len(rot_calls) == 1 and rot_calls[0][2] == "waf_blocked"

    # 5. _maybe_rotate_vpnpool_slot forwards reason in /rotate payload and enforces throttled waf_blocked (15s->30s) & waf (10s) cooldowns
    async def _run_rot_cd():
        monkeypatch.undo()  # restore real _maybe_rotate_vpnpool_slot
        sent_payloads = []
        rot_seq = [0]

        async def _gw_ok(_url, _tok, _meth, _path, body, timeout_s=0.0):
            sent_payloads.append(dict(body))
            rot_seq[0] += 1
            return 200, {"ok": True, "proxy": f"http://u{rot_seq[0]}:p{rot_seq[0]}@10.0.0.1:20001"}

        _orig_sleep = _asyncio.sleep

        async def _fast_sleep(_s):
            await _orig_sleep(0)
            return None

        monkeypatch.setattr(obv, "_gw_api_call", _gw_ok)
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)
        px = obv.parse_proxy("http://u0:p0@10.0.0.1:20001")
        pk0 = (px["server"], px["username"])
        obv._VPNPOOL_CFG.update({
            "api_url": "http://10.0.0.1:8080",
            "api_token": "tok",
            "api_lease_id": "l-rcd",
            "api_lease_dead": False,
            "proxy_urls": {pk0: "http://u0:p0@10.0.0.1:20001"},
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": set(),
            "cooldown": {},
            "rot_503": {},
            "rot_502": {},
            "rot_waf_blk": {},
            "tasks": set(),
        })
        obv._maybe_rotate_vpnpool_slot(px, reason="waf_blocked")
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        assert sent_payloads[-1].get("reason") == "waf_blocked"
        cd1 = obv._VPNPOOL_CFG["cooldown"][(px["server"], px["username"])] - _time.monotonic()
        assert 12.0 <= cd1 <= 16.0, cd1

        obv._VPNPOOL_CFG["cooldown"].clear()
        obv._maybe_rotate_vpnpool_slot(px, reason="waf_blocked")
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        cd1_rep = obv._VPNPOOL_CFG["cooldown"][(px["server"], px["username"])] - _time.monotonic()
        assert 20.0 <= cd1_rep <= 24.0, cd1_rep

        obv._VPNPOOL_CFG["cooldown"].clear()
        obv._maybe_rotate_vpnpool_slot(px, reason="waf")
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        assert sent_payloads[-1].get("reason") == "waf"
        assert obv._VPNPOOL_CFG["rot_waf_blk"].get((px["server"], px["username"])) is None
        cd2 = obv._VPNPOOL_CFG["cooldown"][(px["server"], px["username"])] - _time.monotonic()
        assert 8.0 <= cd2 <= 12.5, cd2

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    prev_streak = dict(obv._PROXY_WAF_STREAK)
    prev_mp = obv._METER_PROXY
    try:
        obv._METER_PROXY = None
        _asyncio.run(_run())
        _asyncio.run(_run_rot_cd())
    finally:
        obv._METER_PROXY = prev_mp
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_WAF_STREAK.update(prev_streak)


def test_open_context_waits_70s_for_gw_dead_until_and_spreads_dogpile(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    class _Q(_asyncio.Queue):
        def __init__(self):
            super().__init__()
            self.pending = 0

        def put_nowait(self, item):
            super().put_nowait(item)
            self.pending += 1

        def task_done(self):
            self.pending = max(0, self.pending - 1)
            super().task_done()

    class _WPage:
        def __init__(self):
            self.url = obv.LOGIN_PAGE
        def set_default_timeout(self, ms): pass
        async def goto(self, url, **kw): return None
        async def wait_for_selector(self, *a, **kw): return None
        async def evaluate(self, js, *a): return True if 'input[type="password"]' in js else False
        async def unroute_all(self, **kw): pass
        async def close(self): pass

    class _WCtx:
        async def route(self, pat, fn): pass
        async def add_init_script(self, js): pass
        async def new_page(self): return _WPage()
        async def unroute_all(self, **kw): pass
        async def close(self): pass

    class _WBrowser:
        def __init__(self, picked_proxies):
            self.picked_proxies = picked_proxies
        def is_connected(self): return True
        async def new_context(self, **opts):
            px = opts.get("proxy") or {}
            self.picked_proxies.append((px.get("server", ""), px.get("username", "")))
            return _WCtx()

    async def _run():
        clock = [_time.monotonic()]
        on_sleep_hooks = []

        async def _fake_sleep(s):
            clock[0] += float(s)
            for fn in list(on_sleep_hooks):
                fn(clock[0])
            return None

        async def _ok_login(p, ctx, u, pw, wid, **kw):
            return ("INVALID", {"code": 1001})

        async def _fake_handle(kind, res_data, u, pw, dec_d, info_res=None):
            return None

        monkeypatch.setattr(obv.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(obv.asyncio, "sleep", _fake_sleep)
        monkeypatch.setattr(obv, "do_login_via_browser", _ok_login)
        monkeypatch.setattr(obv, "handle_result", _fake_handle)
        monkeypatch.setattr(obv, "print_progress", lambda: None)
        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda *a, **kw: None)

        p1 = obv.parse_proxy("http://u1:p1@10.0.0.1:20001")
        p2 = obv.parse_proxy("http://u2:p2@10.0.0.1:20002")
        pk1 = (p1["server"], p1["username"])
        pk2 = (p2["server"], p2["username"])

        # 1. All GW lease slots quarantined for 55s (> old 45s cap, < new 70s cap) -> recovers cleanly without RuntimeError
        t_start = clock[0]
        picked_1 = []
        obv._VPNPOOL_CFG.update({
            "api_url": "http://10.0.0.1:8080",
            "api_token": "tok",
            "api_lease_id": "l-70s",
            "api_lease_dead": False,
            "proxy_urls": {pk1: "http://u1:p1@10.0.0.1:20001", pk2: "http://u2:p2@10.0.0.1:20002"},
            "dead_proxies": {pk1, pk2},
            "dead_until": {pk1: t_start + 55.0, pk2: t_start + 80.0},
            "rotating": set(),
            "cooldown": {},
            "tasks": set(),
        })
        obv._PROXY_FAILS.clear()
        obv._PROXY_LOAD.clear()
        q1 = _Q()
        q1.put_nowait(("acct1", "pw1"))
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        await obv.run_worker(0, [], q1, _WBrowser(picked_1), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        assert len(picked_1) == 1 and picked_1[0][0] == p1["server"]
        assert 55.0 <= (clock[0] - t_start) < 60.0

        # 2. Spread anti-dogpile waits up to 3.5s ONLY when a slot is actively rotating -> picks p2 when rotation clears at 2.5s
        t_start = clock[0]
        picked_2 = []
        obv._VPNPOOL_CFG.update({
            "api_lease_dead": False,
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": {pk2},
        })
        obv._PROXY_FAILS.clear()
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD[pk1] = 2
        obv._PROXY_LOAD[pk1[0]] = 2

        def _finish_rot2(now_t):
            if now_t - t_start >= 2.5:
                obv._VPNPOOL_CFG["rotating"].discard(pk2)

        on_sleep_hooks[:] = [_finish_rot2]
        q2 = _Q()
        q2.put_nowait(("acct2", "pw2"))
        await obv.run_worker(0, [], q2, _WBrowser(picked_2), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        assert len(picked_2) == 1 and picked_2[0][0] == p2["server"]
        assert 2.5 <= (clock[0] - t_start) < 3.2

        # 2b. When dead_proxies has long TTL (35s) and NO slot is rotating, u_now == 1 does NOT burn 8-9.5s (<= 1.5s)
        t_start = clock[0]
        picked_2b = []
        obv._VPNPOOL_CFG.update({
            "api_lease_dead": False,
            "dead_proxies": {pk2},
            "dead_until": {pk2: t_start + 35.0},
            "rotating": set(),
        })
        obv._PROXY_FAILS.clear()
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD[pk1] = 3
        obv._PROXY_LOAD[pk1[0]] = 3
        on_sleep_hooks[:] = []
        q2b = _Q()
        q2b.put_nowait(("acct2b", "pw2b"))
        obv._PERF.configure_workers(min_w=1, start_w=4, max_w=4, auto_scale=False)
        await obv.run_worker(2, [], q2b, _WBrowser(picked_2b), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        assert len(picked_2b) == 1 and picked_2b[0][0] == p1["server"]
        assert (clock[0] - t_start) <= 1.5, clock[0] - t_start

        # 3. Spread loop breaks early when current slot load drops below initial (>=2) load
        t_start = clock[0]
        picked_3 = []
        obv._VPNPOOL_CFG.update({
            "api_lease_dead": False,
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": {pk2},
        })
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD[pk1] = 2
        obv._PROXY_LOAD[pk1[0]] = 2

        def _drop_load(now_t):
            if now_t - t_start >= 1.0:
                obv._PROXY_LOAD[pk1] = 1
                obv._PROXY_LOAD[pk1[0]] = 1

        on_sleep_hooks[:] = [_drop_load]
        q3 = _Q()
        q3.put_nowait(("acct3", "pw3"))
        await obv.run_worker(0, [], q3, _WBrowser(picked_3), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        assert len(picked_3) == 1 and picked_3[0][0] == p1["server"]
        assert 1.0 <= (clock[0] - t_start) < 2.0

        # 4. Race guard: if p1 enters rotating during spread-wait sleep, worker never picks p1; picks p2 when ready
        t_start = clock[0]
        picked_4 = []
        obv._VPNPOOL_CFG.update({
            "api_lease_dead": False,
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": {pk2},
        })
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD[pk1] = 2
        obv._PROXY_LOAD[pk1[0]] = 2

        def _swap_rot(now_t):
            dt = now_t - t_start
            if dt >= 0.25:
                obv._VPNPOOL_CFG["rotating"].add(pk1)
            if dt >= 1.25:
                obv._VPNPOOL_CFG["rotating"].discard(pk2)

        on_sleep_hooks[:] = [_swap_rot]
        q4 = _Q()
        q4.put_nowait(("acct4", "pw4"))
        await obv.run_worker(0, [], q4, _WBrowser(picked_4), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        assert len(picked_4) == 1 and picked_4[0][0] == p2["server"]

        # 5. Spread loop honors api_lease_dead and exits promptly without opening a context
        t_start = clock[0]
        picked_5 = []
        obv._VPNPOOL_CFG.update({
            "api_lease_dead": False,
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": {pk2},
        })
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD[pk1] = 2
        obv._PROXY_LOAD[pk1[0]] = 2

        def _kill_lease(now_t):
            if now_t - t_start >= 0.5:
                obv._VPNPOOL_CFG["api_lease_dead"] = True

        on_sleep_hooks[:] = [_kill_lease]
        q5 = _Q()
        q5.put_nowait(("acct5", "pw5"))
        await obv.run_worker(0, [], q5, _WBrowser(picked_5), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        assert picked_5 == []
        assert (clock[0] - t_start) < 1.5

        # 6. Post-wait (_cands2) ALSO spreads load while a slot is actively rotating instead of dumping onto 1 recovered slot
        t_start = clock[0]
        picked_6 = []
        obv._VPNPOOL_CFG.update({
            "api_lease_dead": False,
            "dead_proxies": {pk1},
            "dead_until": {pk1: t_start + 1.0},
            "rotating": {pk2},
        })
        obv._PROXY_FAILS.clear()
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD[pk1] = 2
        obv._PROXY_LOAD[pk1[0]] = 2

        def _finish_rot6(now_t):
            if now_t - t_start >= 2.5:
                obv._VPNPOOL_CFG["rotating"].discard(pk2)

        on_sleep_hooks[:] = [_finish_rot6]
        q6 = _Q()
        q6.put_nowait(("acct6", "pw6"))
        await obv.run_worker(0, [], q6, _WBrowser(picked_6), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        assert len(picked_6) == 1 and picked_6[0][0] == p2["server"]
        assert 2.5 <= (clock[0] - t_start) < 3.2

        # 7. _scan_cands does not strand _PROXY_FAILS >= 3 slot that is blocked by rotation cooldown
        t_start = clock[0]
        picked_7 = []
        obv._VPNPOOL_CFG.update({
            "api_lease_dead": False,
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": set(),
            "cooldown": {pk1: t_start + 10.0, pk2: t_start + 10.0},
        })
        obv._PROXY_FAILS[pk1] = 3
        obv._PROXY_FAILS[pk2] = 3
        obv._PROXY_LOAD.clear()
        q7 = _Q()
        q7.put_nowait(("acct7", "pw7"))
        await obv.run_worker(0, [], q7, _WBrowser(picked_7), None, base_proxy_info=p1, proxy_pool=[p1, p2], tabs_per_ctx=1)
        assert len(picked_7) == 1

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    prev_load = dict(obv._PROXY_LOAD)
    prev_mp = obv._METER_PROXY
    try:
        obv._METER_PROXY = None
        _asyncio.run(_run())
    finally:
        obv._METER_PROXY = prev_mp
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD.update(prev_load)


def test_rot_bg_drains_coworkers_up_to_5s(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    async def _run():
        clock = [_time.monotonic()]
        t_start = clock[0]
        rot_at = []
        px = obv.parse_proxy("http://u1:p1@10.0.0.1:20001")
        pk = (px["server"], px["username"])

        async def _fake_sleep(s):
            clock[0] += float(s)
            if clock[0] - t_start >= 5.8:
                obv._PROXY_LOAD[pk] = 0
                obv._PROXY_LOAD[pk[0]] = 0

        async def _gw_ok(_url, _tok, _meth, _path, body, timeout_s=0.0):
            rot_at.append(clock[0] - t_start)
            return 200, {"ok": True, "proxy": "http://u2:p2@10.0.0.1:20001"}

        monkeypatch.setattr(obv.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(obv.asyncio, "sleep", _fake_sleep)
        monkeypatch.setattr(obv, "_gw_api_call", _gw_ok)
        obv._VPNPOOL_CFG.update({
            "api_url": "http://10.0.0.1:8080",
            "api_token": "tok",
            "api_lease_id": "l-drain",
            "api_lease_dead": False,
            "proxy_urls": {pk: "http://u1:p1@10.0.0.1:20001"},
            "dead_proxies": set(),
            "dead_until": {},
            "rotating": set(),
            "cooldown": {},
            "rot_503": {},
            "rot_502": {},
            "rot_waf_blk": {},
            "tasks": set(),
        })
        obv._PROXY_LOAD[pk] = 1
        obv._PROXY_LOAD[pk[0]] = 1
        obv._maybe_rotate_vpnpool_slot(px, reason="waf_blocked")
        for t in list(obv._VPNPOOL_CFG["tasks"]):
            await t
        assert len(rot_at) == 1 and 5.5 <= rot_at[0] < 6.5

    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_load = dict(obv._PROXY_LOAD)
    prev_mp = obv._METER_PROXY
    try:
        obv._METER_PROXY = None
        _asyncio.run(_run())
    finally:
        obv._METER_PROXY = prev_mp
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD.update(prev_load)


def test_solve_waf_impl_mount_wait_capped_at_16(monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    class _NoBoxPage:
        def __init__(self):
            self.box_calls = 0

        async def evaluate(self, js, *args):
            if "vis" in js and "failed" in js:
                return {"vis": True, "failed": False}
            self.box_calls += 1
            return None

    async def _run():
        slept = []

        async def _fake_sleep(s):
            slept.append(s)
            return None

        monkeypatch.setattr(obv.asyncio, "sleep", _fake_sleep)
        page = _NoBoxPage()
        ok = await obv._solve_waf_impl(page, None)
        assert ok is False
        assert page.box_calls == 28
        assert len(slept) == 28
        assert 4.0 <= sum(slept) <= 4.7

    _asyncio.run(_run())


def test_smart_405_blocked_dom_telemetry_and_metered_rotation(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    assert obv._is_hard_waf_block_html("<html><center><h1>405 not allowed</h1></center></html>")
    assert not obv._is_hard_waf_block_html("<div id='waf_nc_block'>405 not allowed</div>nocaptcha")
    assert not obv._is_hard_waf_block_html("")

    class _DomBlockPage:
        def __init__(self):
            self.url = obv.LOGIN_PAGE
            self.waited = []

        def set_default_timeout(self, ms):
            pass

        async def goto(self, url, **kw):
            return None

        async def wait_for_selector(self, sel, **kw):
            self.waited.append(sel)
            return None

        async def evaluate(self, js, *a):
            if "#block_message" in js or "405 not allowed" in js:
                return True
            return False

        async def unroute_all(self, **kw):
            pass

        async def close(self):
            pass

    class _DomCtx:
        async def route(self, pat, fn):
            pass

        async def add_init_script(self, js):
            pass

        async def new_page(self):
            return _DomBlockPage()

        async def unroute_all(self, **kw):
            pass

        async def close(self):
            pass

    class _DomBrowser:
        def is_connected(self):
            return True

        async def new_context(self, **kw):
            return _DomCtx()

    class _Q(_asyncio.Queue):
        def __init__(self):
            super().__init__()
            self.pending = 0

        def put_nowait(self, item):
            super().put_nowait(item)
            self.pending += 1

        def task_done(self):
            self.pending = max(0, self.pending - 1)
            super().task_done()

    rot_calls = []
    obv._PROXY_FAILS.clear()
    obv._PROXY_LOAD.clear()
    obv._LIVE_LOGS.clear()
    prev_stats = dict(obv.stats)
    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}

    async def _run():
        px_di = {"server": "http://127.0.0.1:44001", "username": "m1", "password": "tok"}
        obv.stats["waf"] = 0
        obv.stats["waf_blocked"] = 0
        obv._PERF.reset(_time.monotonic())
        obv._VPNPOOL_CFG.update({
            "api_url": "http://induk.local/api/v1/agent/vpn",
            "api_lease_id": "di_test",
            "lease_mode": "dataimpulse",
            "slot_modes": ["dataimpulse"],
            "proxy_urls": {(px_di["server"], px_di["username"]): "http://u__s.1:p@gw.dataimpulse.com:823"},
            "dead_proxies": set(),
            "rotating": set(),
            "cooldown": {},
        })
        async def _fast_sleep(_s):
            return None

        sync_rot_calls = []

        async def _rec_sync_rot(px):
            sync_rot_calls.append(px)
            return True

        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)
        monkeypatch.setattr(obv, "_METER_PROXY", type("_MP", (), {"port": 44001})())
        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda px, force=False, reason="": rot_calls.append((px, force, reason)))
        monkeypatch.setattr(obv, "_rotate_metered_slot_now", _rec_sync_rot)

        # Page itself loads 405 block DOM -> detected immediately, increments waf_blocked & rotates metered slot once per retry (no duplicate bg rot)
        q = _Q()
        q.put_nowait(("acct1", "Pass123!"))
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        try:
            await obv.run_worker(0, [], q, _DomBrowser(), None, base_proxy_info=px_di, proxy_pool=[px_di], tabs_per_ctx=1)
        except Exception:
            pass
        assert obv.stats["waf_blocked"] >= 1
        assert obv.stats["waf"] >= 1
        assert rot_calls == []
        assert len(sync_rot_calls) >= 1
        assert not any("405 BLOCKED" in ln or "IP blocked" in ln for ln in obv._LIVE_LOGS)
        _, tag, desc, _, _, _ = obv._PERF.evaluate()
        assert tag == "405BLK" and desc == "405 IP Blocked"

    try:
        _asyncio.run(_run())
    finally:
        obv.stats.clear()
        obv.stats.update(prev_stats)
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_LOAD.clear()


def test_local_metering_proxy_socks5_upstream_and_407():
    import asyncio as _asyncio
    import base64 as _base64
    import ipaddress as _ipaddress
    import struct as _struct
    import old_browser_vpn as obv

    up_def = obv._LocalMeteringProxy._parse_upstream("socks5://u1:p1@gw.example")
    assert up_def is not None and up_def["scheme"] == "socks5" and up_def["port"] == 1080
    assert up_def["user"] == "u1" and up_def["pass"] == "p1"
    up_5h = obv._LocalMeteringProxy._parse_upstream("socks5h://gw.example")
    assert up_5h is not None and up_5h["scheme"] == "socks5h" and up_5h["port"] == 1080

    prev_stats = dict(obv.stats)

    async def _run():
        # Local echo target server
        async def _echo(reader, writer):
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()

        echo_srv = await _asyncio.start_server(_echo, "127.0.0.1", 0)
        echo_port = echo_srv.sockets[0].getsockname()[1]

        # Lightweight mock SOCKS5 server (RFC 1928 + RFC 1929)
        socks_stats = {"reqs": []}

        async def _mock_socks5(reader, writer):
            tgt_w = None
            try:
                ver_n = await reader.readexactly(2)
                assert ver_n[0] == 5
                methods = await reader.readexactly(ver_n[1])
                if 2 in methods:
                    writer.write(b"\x05\x02")
                    await writer.drain()
                    av = await reader.readexactly(2)
                    u = (await reader.readexactly(av[1])).decode("utf-8")
                    pl = (await reader.readexactly(1))[0]
                    p = (await reader.readexactly(pl)).decode("utf-8")
                    if (u, p) != ("u_ok", "p_ok"):
                        writer.write(b"\x01\x01")
                        await writer.drain()
                        return
                    writer.write(b"\x01\x00")
                    await writer.drain()
                else:
                    writer.write(b"\x05\x00")
                    await writer.drain()

                hdr = await reader.readexactly(4)
                atyp = hdr[3]
                if atyp == 1:
                    t_host = str(_ipaddress.IPv4Address(await reader.readexactly(4)))
                elif atyp == 3:
                    ln = (await reader.readexactly(1))[0]
                    t_host = (await reader.readexactly(ln)).decode("ascii")
                elif atyp == 4:
                    t_host = str(_ipaddress.IPv6Address(await reader.readexactly(16)))
                else:
                    writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                    await writer.drain()
                    return
                t_port = _struct.unpack("!H", await reader.readexactly(2))[0]
                socks_stats["reqs"].append((atyp, t_host, t_port))
                if t_host == "accountmtapi.mobilelegends.com":
                    writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                    await writer.drain()
                    return

                tgt_r, tgt_w = await _asyncio.open_connection("127.0.0.1", echo_port)
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + _struct.pack("!H", echo_port))
                await writer.drain()

                async def _pipe(src, dst):
                    try:
                        while True:
                            chunk = await src.read(4096)
                            if not chunk:
                                break
                            dst.write(chunk)
                            await dst.drain()
                    except Exception:
                        pass

                await _asyncio.gather(_pipe(reader, tgt_w), _pipe(tgt_r, writer))
            except Exception:
                pass
            finally:
                for w in (tgt_w, writer):
                    if w is not None:
                        try:
                            w.close()
                        except Exception:
                            pass

        socks_srv = await _asyncio.start_server(_mock_socks5, "127.0.0.1", 0)
        socks_port = socks_srv.sockets[0].getsockname()[1]

        mp = obv._LocalMeteringProxy()
        await mp.start()
        prev_mp = obv._METER_PROXY
        obv._METER_PROXY = mp
        try:
            # 1. Successful SOCKS5 tunnel + TX/RX byte metering
            loc_ok = mp.register_slot(f"socks5://u_ok:p_ok@127.0.0.1:{socks_port}")
            assert obv._is_metered_slot_url(loc_ok) is True
            p_ok = obv.parse_proxy(loc_ok)
            assert obv._is_metered_slot_url(p_ok) is True
            auth_ok = _base64.b64encode(f"{p_ok['username']}:{p_ok['password']}".encode()).decode()

            r, w = await _asyncio.open_connection("127.0.0.1", mp.port)
            w.write(
                f"CONNECT mtacc.mobilelegends.com:443 HTTP/1.1\r\n"
                f"Host: mtacc.mobilelegends.com:443\r\n"
                f"Proxy-Authorization: Basic {auth_ok}\r\n\r\n".encode()
            )
            await w.drain()
            resp_head = await r.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in resp_head
            payload = b"hello-socks5-meter"
            w.write(payload)
            await w.drain()
            echoed = await r.readexactly(len(payload))
            assert echoed == payload
            w.close()

            # Expected SOCKS5 handshake bytes for mtacc.mobilelegends.com:443:
            # TX: greeting(3) + auth(1+1+4+1+4=11) + connect(4+1+25+2=32) + payload(18) = 64
            # RX: sel(2) + auth_resp(2) + reply(10) + payload(18) = 32
            assert mp.tx_bytes == 3 + 11 + (4 + 1 + len(b"mtacc.mobilelegends.com") + 2) + len(payload)
            assert mp.rx_bytes == 2 + 2 + 10 + len(payload)
            assert mp.host_bytes["mtacc.mobilelegends.com"]["tx"] == mp.tx_bytes
            assert mp.host_bytes["mtacc.mobilelegends.com"]["rx"] == mp.rx_bytes
            assert socks_stats["reqs"][-1] == (3, "mtacc.mobilelegends.com", 443)

            # 2. Bad SOCKS5 credentials -> HTTP 407 + upstream_407s += 1
            loc_bad = mp.register_slot(f"socks5h://bad:wrong@127.0.0.1:{socks_port}")
            p_bad = obv.parse_proxy(loc_bad)
            auth_bad = _base64.b64encode(f"{p_bad['username']}:{p_bad['password']}".encode()).decode()
            r2, w2 = await _asyncio.open_connection("127.0.0.1", mp.port)
            w2.write(
                f"CONNECT mtacc.mobilelegends.com:443 HTTP/1.1\r\n"
                f"Host: mtacc.mobilelegends.com:443\r\n"
                f"Proxy-Authorization: Basic {auth_bad}\r\n\r\n".encode()
            )
            await w2.drain()
            resp_407 = await r2.read(256)
            w2.close()
            assert b"407 Proxy Authentication Required" in resp_407
            assert getattr(mp, "upstream_407s", 0) == 1

            # 3. SOCKS5 CONNECT rejected (rep[1] != 0) -> HTTP 502 Bad Gateway
            r3, w3 = await _asyncio.open_connection("127.0.0.1", mp.port)
            w3.write(
                f"CONNECT accountmtapi.mobilelegends.com:443 HTTP/1.1\r\n"
                f"Host: accountmtapi.mobilelegends.com:443\r\n"
                f"Proxy-Authorization: Basic {auth_ok}\r\n\r\n".encode()
            )
            await w3.drain()
            resp_502 = await r3.read(256)
            w3.close()
            assert b"502 Bad Gateway" in resp_502
        finally:
            obv._METER_PROXY = prev_mp
            await mp.stop()
            socks_srv.close()
            echo_srv.close()

    try:
        _asyncio.run(_run())
    finally:
        obv.stats.clear()
        obv.stats.update(prev_stats)


def test_info_open_http_connect_socket_socks5_and_bad_auth():
    import ipaddress as _ipaddress
    import socket as _socket
    import struct as _struct
    import threading as _threading
    import pytest as _pytest
    import info as _info

    stop_evt = _threading.Event()
    seen_targets = []

    def _recv_n(conn, n):
        buf = bytearray()
        while len(buf) < n:
            c = conn.recv(n - len(buf))
            if not c:
                raise EOFError
            buf.extend(c)
        return bytes(buf)

    def _echo_loop(srv_sock):
        while not stop_evt.is_set():
            try:
                conn, _ = srv_sock.accept()
            except Exception:
                break
            def _h(c=conn):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(d)
                except Exception:
                    pass
                finally:
                    c.close()
            _threading.Thread(target=_h, daemon=True).start()

    echo_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    echo_sock.bind(("127.0.0.1", 0))
    echo_sock.listen(8)
    echo_sock.settimeout(0.2)
    echo_port = echo_sock.getsockname()[1]
    _threading.Thread(target=_echo_loop, args=(echo_sock,), daemon=True).start()

    def _socks_loop(srv_sock):
        while not stop_evt.is_set():
            try:
                conn, _ = srv_sock.accept()
            except Exception:
                break
            def _h(c=conn):
                tgt = None
                try:
                    c.settimeout(3.0)
                    ver_n = _recv_n(c, 2)
                    methods = _recv_n(c, ver_n[1])
                    if 2 in methods:
                        c.sendall(b"\x05\x02")
                        av = _recv_n(c, 2)
                        u = _recv_n(c, av[1]).decode("utf-8")
                        pl = _recv_n(c, 1)[0]
                        p = _recv_n(c, pl).decode("utf-8")
                        if (u, p) != ("u_ok", "p_ok"):
                            c.sendall(b"\x01\x01")
                            return
                        c.sendall(b"\x01\x00")
                    else:
                        c.sendall(b"\x05\x00")
                    hdr = _recv_n(c, 4)
                    atyp = hdr[3]
                    if atyp == 1:
                        th = str(_ipaddress.IPv4Address(_recv_n(c, 4)))
                    elif atyp == 3:
                        ln = _recv_n(c, 1)[0]
                        th = _recv_n(c, ln).decode("ascii")
                    elif atyp == 4:
                        th = str(_ipaddress.IPv6Address(_recv_n(c, 16)))
                    else:
                        c.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    tp = _struct.unpack("!H", _recv_n(c, 2))[0]
                    seen_targets.append((atyp, th, tp))
                    if th == "refused.invalid":
                        c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    tgt = _socket.create_connection(("127.0.0.1", echo_port), timeout=2.0)
                    c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + _struct.pack("!H", echo_port))
                    def _fwd(a, b):
                        try:
                            while True:
                                buf = a.recv(4096)
                                if not buf:
                                    break
                                b.sendall(buf)
                        except Exception:
                            pass
                        finally:
                            try:
                                b.shutdown(_socket.SHUT_WR)
                            except Exception:
                                pass
                    t1 = _threading.Thread(target=_fwd, args=(c, tgt), daemon=True)
                    t2 = _threading.Thread(target=_fwd, args=(tgt, c), daemon=True)
                    t1.start()
                    t2.start()
                    t1.join(timeout=2.0)
                    t2.join(timeout=2.0)
                except Exception:
                    pass
                finally:
                    for s in (tgt, c):
                        if s is not None:
                            try:
                                s.close()
                            except Exception:
                                pass
            _threading.Thread(target=_h, daemon=True).start()

    socks_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    socks_sock.bind(("127.0.0.1", 0))
    socks_sock.listen(8)
    socks_sock.settimeout(0.2)
    socks_port = socks_sock.getsockname()[1]
    _threading.Thread(target=_socks_loop, args=(socks_sock,), daemon=True).start()

    try:
        # IPv4, domain (socks5h), and IPv6 targets all succeed
        s1 = _info._open_http_connect_socket(f"socks5://u_ok:p_ok@127.0.0.1:{socks_port}", "127.0.0.1", echo_port, 3.0)
        try:
            s1.sendall(b"ping-v4")
            assert _recv_n(s1, 7) == b"ping-v4"
        finally:
            s1.close()

        s2 = _info._open_http_connect_socket(f"socks5h://u_ok:p_ok@127.0.0.1:{socks_port}", "game.example.com", 9001, 3.0)
        try:
            s2.sendall(b"ping-dom")
            assert _recv_n(s2, 8) == b"ping-dom"
        finally:
            s2.close()

        s3 = _info._open_http_connect_socket(f"socks5://u_ok:p_ok@127.0.0.1:{socks_port}", "::1", 9002, 3.0)
        s3.close()

        assert seen_targets == [(1, "127.0.0.1", echo_port), (3, "game.example.com", 9001), (4, "::1", 9002)]

        # Bad auth raises ConnectionError
        with _pytest.raises(ConnectionError):
            _info._open_http_connect_socket(f"socks5://bad:wrong@127.0.0.1:{socks_port}", "127.0.0.1", echo_port, 3.0)

        # Rejected CONNECT raises ConnectionError
        with _pytest.raises(ConnectionError):
            _info._open_http_connect_socket(f"socks5://u_ok:p_ok@127.0.0.1:{socks_port}", "refused.invalid", 443, 3.0)
    finally:
        stop_evt.set()
        echo_sock.close()
        socks_sock.close()


def test_metered_waf_ip_blocked_rotates_once_and_405_backoff(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    class _Q(_asyncio.Queue):
        def __init__(self):
            super().__init__()
            self.pending = 0

        def put_nowait(self, item):
            super().put_nowait(item)
            self.pending += 1

        def task_done(self):
            self.pending = max(0, self.pending - 1)
            super().task_done()

    prev_stats = dict(obv.stats)
    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    prev_fails = dict(obv._PROXY_FAILS)
    prev_streak = dict(obv._PROXY_WAF_STREAK)
    prev_load = dict(obv._PROXY_LOAD)
    prev_mp = obv._METER_PROXY

    async def _run():
        px_di = {"server": "http://127.0.0.1:44002", "username": "m1", "password": "tok"}
        obv._METER_PROXY = type("_MP", (), {"port": 44002})()

        # Case A: waf_ip_blocked in _tab_loop rotates metered slot EXACTLY ONCE (not twice!)
        block_first = [True]

        class _P:
            def __init__(self):
                self.url = obv.LOGIN_PAGE
            def set_default_timeout(self, ms): pass
            async def goto(self, url, **kw): return None
            async def wait_for_selector(self, *a, **kw): return None
            async def evaluate(self, js, *a):
                if "#block_message" in js or "405 not allowed" in js:
                    return block_first[0]
                if 'input[type="password"]' in js:
                    return not block_first[0]
                return False
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        class _Ctx:
            async def route(self, pat, fn): pass
            async def add_init_script(self, js): pass
            async def new_page(self): return _P()
            async def unroute_all(self, **kw): pass
            async def close(self): pass

        class _Browser:
            def is_connected(self): return True
            async def new_context(self, **kw): return _Ctx()

        bg_rots = []
        sync_rots = []
        sleeps = []

        async def _sync_rot(px):
            sync_rots.append(px)
            block_first[0] = False
            return True

        _orig_sleep = _asyncio.sleep

        async def _spy_sleep(sec):
            sleeps.append(float(sec))
            await _orig_sleep(0)

        async def _fake_handle(kind, res_data, u, pw, dec_d, info_res=None):
            return None

        obv._VPNPOOL_CFG.update({
            "api_url": "http://induk.local/api/v1/agent/vpn",
            "api_token": "tok",
            "api_lease_id": "di_single_rot",
            "api_lease_dead": False,
            "proxy_urls": {(px_di["server"], px_di["username"]): "socks5://u:p@127.0.0.1:1080"},
            "dead_proxies": set(),
            "rotating": set(),
            "cooldown": {},
        })

        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda px, force=False, reason="": bg_rots.append((px, force, reason)))
        monkeypatch.setattr(obv, "_rotate_metered_slot_now", _sync_rot)
        monkeypatch.setattr(obv.asyncio, "sleep", _spy_sleep)
        monkeypatch.setattr(obv, "handle_result", _fake_handle)
        monkeypatch.setattr(obv, "print_progress", lambda: None)
        monkeypatch.setattr(obv.random, "uniform", lambda a, b: 1.0)

        # Case A1: ensure_slider_cleared sees 405 block DOM on t=0 -> rotates ONCE via _rotate_metered_slot_now on t=1
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        obv._PERF.reset(_time.monotonic())
        q_dom = _Q()
        q_dom.put_nowait(("u_dom", "p_dom"))
        block_first[0] = True
        outcomes_dom = iter([("INVALID", {"code": 1001})])

        async def _login_ok(p, ctx, u, pw, wid, **kw):
            return next(outcomes_dom)

        monkeypatch.setattr(obv, "do_login_via_browser", _login_ok)
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        await obv.run_worker(0, [], q_dom, _Browser(), None, base_proxy_info=px_di, proxy_pool=[px_di], tabs_per_ctx=1)
        assert bg_rots == []
        assert len(sync_rots) == 1

        # Case A2: _tab_loop gets waf_ip_blocked -> rotates ONCE, and consecutive 405s trigger 0 -> 1.5 -> 3.0 -> 6.0 -> 8.0 backoff, resetting on INVALID
        bg_rots.clear()
        sync_rots.clear()
        sleeps.clear()
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        obv._PERF.reset(_time.monotonic())
        block_first[0] = False

        seq_405 = iter([
            ("WAF", {"message": "waf_ip_blocked"}),  # 1st 405 -> 0s sleep
            ("WAF", {"message": "waf_post_405"}),    # 2nd 405 -> 1.5s sleep
            ("WAF", {"message": "waf_ip_blocked"}),  # 3rd 405 -> 3.0s sleep
            ("WAF", {"message": "waf_ip_blocked"}),  # 4th 405 -> 6.0s sleep
            ("WAF", {"message": "waf_ip_blocked"}),  # 5th 405 -> 8.0s cap
            ("INVALID", {"code": 1001}),             # resets consec_405 -> 0
            ("WAF", {"message": "waf_ip_blocked"}),  # 1st after reset -> 0s sleep again
            ("INVALID", {"code": 1001}),
        ])

        async def _login_405(p, ctx, u, pw, wid, **kw):
            return next(seq_405)

        monkeypatch.setattr(obv, "do_login_via_browser", _login_405)
        q_405 = _Q()
        q_405.put_nowait(("u_405a", "p_405a"))
        q_405.put_nowait(("u_405b", "p_405b"))
        await obv.run_worker(0, [], q_405, _Browser(), None, base_proxy_info=px_di, proxy_pool=[px_di], tabs_per_ctx=1)

        assert bg_rots == []
        # 5 waf_ip_blocked immediate rotations (1st waf_post_405 stays warm via waf_refresh)
        assert len(sync_rots) == 5
        assert [s for s in sleeps if s in (1.5, 3.0, 6.0, 8.0)] == [1.5, 3.0, 6.0, 8.0]

    try:
        _asyncio.run(_run())
    finally:
        obv._METER_PROXY = prev_mp
        obv.stats.clear()
        obv.stats.update(prev_stats)
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(prev_fails)
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_WAF_STREAK.update(prev_streak)
        obv._PROXY_LOAD.clear()
        obv._PROXY_LOAD.update(prev_load)


def test_patchright_chrome_detection_and_xvfb_lifecycle(tmp_path, monkeypatch):
    import old_browser_vpn as obv

    fake_chrome = tmp_path / "Google" / "Chrome" / "Application" / "chrome.exe"
    fake_chrome.parent.mkdir(parents=True)
    fake_chrome.write_text("", encoding="utf-8")
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.delenv("UFASPROXY_CHROME_PATH", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("PROGRAMFILES", "")
    monkeypatch.setenv("PROGRAMFILES(X86)", "")
    monkeypatch.setattr(obv.shutil, "which", lambda _n: None)
    assert obv._find_google_chrome() == str(fake_chrome)

    monkeypatch.setitem(obv._PLAT, "is_win", False)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    monkeypatch.setattr(obv.os, "name", "posix")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setattr(obv.shutil, "which", lambda n: "/usr/bin/Xvfb" if n == "Xvfb" else None)

    class _FakeXvfb:
        def __init__(self):
            self.terminated = False
        def poll(self):
            return 0 if self.terminated else None
        def terminate(self):
            self.terminated = True
        def wait(self, timeout=None):
            return 0
        def kill(self):
            self.terminated = True

    fake_proc = _FakeXvfb()
    started = {"ok": False}
    def _fake_popen(*a, **kw):
        started["ok"] = True
        return fake_proc
    monkeypatch.setattr(obv.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(obv.os.path, "exists", lambda p: started["ok"] and p == "/tmp/.X11-unix/X90")
    disp = obv._ensure_xvfb_display()
    assert disp == ":90"
    assert obv.os.environ.get("DISPLAY") == ":90"
    obv._kill_driver_tree()
    assert fake_proc.terminated is True and obv._XVFB_PROC is None


def test_patchright_solve_waf_overshoot_and_stuck_right_retry(monkeypatch):
    """Patchright slider uses +4px track clamp overshoot and refreshes stuck knob even after F008."""
    import asyncio as _asyncio

    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    monkeypatch.setattr(obv, "print_progress", lambda: None)

    drag_dists = []
    stuck_args = []
    pending_tasks = []

    class _FakeResp:
        def __init__(self, code):
            self.url = "https://91b88bfa1d2370355377a8568184628c-verify.captcha-open-southeast.aliyuncs.com/"
            self.status = 200
            self._code = code
        async def text(self):
            ok_v = "true" if self._code == "T001" else "false"
            return f'{{"Result":{{"VerifyCode":"{self._code}","VerifyResult":{ok_v}}}}}'

    class _Page:
        def __init__(self):
            self.handlers = {}
            self.try_n = 0
        def on(self, ev, fn):
            self.handlers.setdefault(ev, []).append(fn)
        def remove_listener(self, ev, fn):
            lst = self.handlers.get(ev, [])
            if fn in lst:
                lst.remove(fn)
        async def emit_resp(self, code, delay=0.02):
            import inspect as _inspect
            await _asyncio.sleep(delay)
            for fn in list(self.handlers.get("response", [])):
                r = fn(_FakeResp(code))
                if _inspect.isawaitable(r):
                    await r
        async def evaluate(self, js, *args):
            if "stuckRight" in js:
                stuck_args.append(args[0] if args else None)
                return None
            if "rawMt" in js:
                return {"x": 480 if self.try_n == 0 else 760, "y": 346, "w": 40, "h": 40, "mt": 280, "tx": 480}
            if "vis" in js and "failed" in js:
                return {"vis": self.try_n < 3, "failed": False}
            return None

    page = _Page()

    async def _fake_drag(_p, _ctx, _sx, _sy, dist, fast=True):
        drag_dists.append(dist)
        cur = page.try_n
        page.try_n += 1
        if cur == 0:
            # Drag failed without verdict -> _next_mult must pick 1.04 (not 0.96) under Patchright
            return False
        if cur == 1:
            pending_tasks.append(_asyncio.create_task(page.emit_resp("F008", delay=0.02)))
        elif cur == 2:
            pending_tasks.append(_asyncio.create_task(page.emit_resp("T001", delay=0.02)))
        return True

    monkeypatch.setattr(obv, "_human_drag", _fake_drag)

    async def _run():
        try:
            return await obv._solve_waf_impl(page, None)
        finally:
            if pending_tasks:
                await _asyncio.gather(*pending_tasks, return_exceptions=True)

    ok = _asyncio.run(_run())
    assert ok is True
    assert drag_dists[:2] == [280, int(280 * 1.04)]
    assert stuck_args == [True, True]


def test_patchright_clean_chrome_cdp_launch_and_cleanup(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    fake_chrome = tmp_path / "chrome"
    fake_chrome.write_text("", encoding="utf-8")
    monkeypatch.setattr(obv, "_find_google_chrome", lambda: str(fake_chrome))
    monkeypatch.setattr(obv, "_PATCHRIGHT_AVAILABLE", True)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", False)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT_LINUX", False)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", False)
    monkeypatch.setattr(obv, "_ensure_xvfb_display", lambda force_new=False: ":91")
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    monkeypatch.setattr(obv, "_alloc_free_port", lambda: 41234)
    ud_root = tmp_path / "cdp_profile"
    monkeypatch.setattr(obv.tempfile, "mkdtemp", lambda prefix="obv_cdp_": (ud_root.mkdir(exist_ok=True) or str(ud_root)))

    launched_cmds = []

    class _FakeProc:
        pid = 987654
        returncode = None
        def __init__(self):
            self.terminated = False
        def poll(self):
            return 0 if self.terminated else None
        def terminate(self):
            self.terminated = True
        def wait(self, timeout=None):
            return 0
        def kill(self):
            self.terminated = True

    fake_proc = _FakeProc()
    monkeypatch.setattr(obv.subprocess, "Popen", lambda cmd, **kw: (launched_cmds.append(cmd) or fake_proc))

    class _Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    class _Opener:
        def open(self, url, timeout=1.0): return _Resp()

    monkeypatch.setattr(obv.urllib.request, "build_opener", lambda *a: _Opener())

    class _FakeBrowser:
        async def close(self): pass

    class _FakePW:
        def __init__(self):
            class _Chr:
                def __init__(self):
                    self.cdp_urls = []
                async def connect_over_cdp(self, url):
                    self.cdp_urls.append(url)
                    return _FakeBrowser()
                async def launch(self, **kw):
                    raise AssertionError("pw.chromium.launch must not be called")
            self.chromium = _Chr()
        async def start(self): return self
        async def stop(self): pass

    fake_pw = _FakePW()
    monkeypatch.setattr(obv, "_pr_async_playwright", lambda: fake_pw)

    try:
        b = _asyncio.run(obv._launch_browser_smart_locked(headless=True))
        assert b is not None
        assert obv._USING_PATCHRIGHT is True
        assert obv._USING_PATCHRIGHT_LINUX is False
        assert fake_pw.chromium.cdp_urls == ["http://127.0.0.1:41234"]
        assert any(a == "--remote-debugging-port=41234" for a in launched_cmds[0])
        assert any(a == f"--user-data-dir={ud_root}" for a in launched_cmds[0])
        assert ud_root.exists()
    finally:
        obv._kill_driver_tree()

    assert fake_proc.terminated is True
    assert not ud_root.exists()


def test_patchright_human_drag_clearance_and_early_snapback_exit(monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", True)
    monkeypatch.setitem(obv._PLAT, "is_android", False)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)

    moves = []

    class _Mouse:
        async def move(self, x, y):
            moves.append((x, y))
        async def down(self): pass
        async def up(self): pass

    class _DragPage:
        mouse = _Mouse()

    async def _fast_sleep(_): pass
    monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)

    ok_drag = _asyncio.run(obv._human_drag(_DragPage(), None, 100.0, 200.0, 280.0))
    assert ok_drag is True
    assert moves[-1][0] == 100.0 + 280.0  # settles at exact dist without F008 overshoot

    # Early snapback exit: knob returns to left (x - tx < 15) with no verdict -> skips 13s wait
    class _SnapPage:
        def __init__(self):
            self.listeners = {}
            self.drag_n = 0
        def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
        def remove_listener(self, ev, fn): self.listeners.get(ev, []).remove(fn) if fn in self.listeners.get(ev, []) else None
        async def evaluate(self, js, *args):
            if "rawMt" in js:
                return {"x": 480.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0}
            if "vis" in js and "failed" in js:
                return {"vis": True, "failed": False}
            return None

    sp = _SnapPage()
    async def _ok_snap(*a, **kw):
        sp.drag_n += 1
        return True
    monkeypatch.setattr(obv, "_human_drag", _ok_snap)
    res = _asyncio.run(obv._solve_waf_impl(sp, None))
    assert res is False
    assert sp.drag_n == 3


def test_patchright_non_incognito_warm_and_waf_req_guard(monkeypatch):
    import asyncio as _asyncio
    import types as _types
    real_human_drag = obv._human_drag

    # 1. _solve_waf_impl waits for in-flight verify.captcha when ver_req_evt fires instead of snapback-aborting at 0.4s
    class _InFlightPage:
        def __init__(self):
            self.listeners = {}
            self.drag_n = 0
        def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
        def remove_listener(self, ev, fn):
            if fn in self.listeners.get(ev, []):
                self.listeners[ev].remove(fn)
        async def emit(self, ev, arg):
            for fn in list(self.listeners.get(ev, ())):
                r = fn(arg)
                if _asyncio.iscoroutine(r):
                    await r
        async def evaluate(self, js, *args):
            if "rawMt" in js:
                return {"x": 480.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0}
            if "vis" in js and "failed" in js:
                return {"vis": True, "failed": False}
            return None

    saved_waf_solved = obv.stats["waf_solved"]
    saved_pr = obv._USING_PATCHRIGHT
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    monkeypatch.setattr(obv, "print_progress", lambda: None)

    async def _run_inflight():
        ip = _InFlightPage()
        pending = []
        async def _drag_req(*a, **kw):
            ip.drag_n += 1
            await ip.emit("request", _types.SimpleNamespace(url="https://sg-captcha.alicdn.com/verify.captcha"))
            async def _late_t001():
                await _asyncio.sleep(0.55)
                await ip.emit("response", _types.SimpleNamespace(
                    url="https://sg-captcha.alicdn.com/verify.captcha",
                    headers={"content-type": "application/json"},
                    text=lambda: _asyncio.sleep(0, result='{"Result":{"VerifyCode":"T001","VerifyResult":true}}'),
                ))
            pending.append(_asyncio.create_task(_late_t001()))
            return True
        monkeypatch.setattr(obv, "_human_drag", _drag_req)
        try:
            ok = await obv._solve_waf_impl(ip, None)
            assert ok is True
            assert ip.drag_n == 1
        finally:
            if pending:
                await _asyncio.gather(*pending, return_exceptions=True)

    try:
        _asyncio.run(_run_inflight())
    finally:
        obv.stats["waf_solved"] = saved_waf_solved
        obv._USING_PATCHRIGHT = saved_pr

    # 2. do_login_via_browser skips redundant networkidle on _obv_warmed page and catches active WAF mask safely
    async def _run_login_guards():
        netidle_calls = []
        class _FakeBtn:
            async def get_attribute(self, k): return "content-but"
            async def click(self, **kw): pass
        class _FakeInput:
            async def fill(self, v): pass
        class _WarmPage:
            url = obv.LOGIN_PAGE
            _obv_warmed = True
            def __init__(self):
                self.listeners = {}
                self.vis_before_click = False
            def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
            def remove_listener(self, ev, fn):
                if fn in self.listeners.get(ev, []):
                    self.listeners[ev].remove(fn)
            async def wait_for_load_state(self, state="load", timeout=5000):
                netidle_calls.append(state)
            async def wait_for_selector(self, sel, timeout=3500): return _FakeInput()
            async def query_selector_all(self, sel): return [_FakeInput(), _FakeInput()]
            async def query_selector(self, sel):
                if ".content-but" in sel:
                    return _FakeBtn()
                return _FakeInput()
            async def evaluate(self, js, *args):
                if "vis" in js and "failed" in js:
                    return {"vis": self.vis_before_click, "failed": False}
                return False

        wp = _WarmPage()
        wp.vis_before_click = True
        monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
        monkeypatch.setattr(obv, "solve_waf", lambda *a, **kw: _asyncio.sleep(0, result=False))
        kind, res = await obv.do_login_via_browser(wp, None, "user1", "Pass123!", wid=0)
        assert netidle_calls == []
        assert kind == "WAF" and res["message"] == "waf_challenge_unsolved"

        # 2b. Slow submit with content-but-no class never triggers false Client_InvalidPasswordRule without DOM error
        class _SlowSubmitBtn:
            async def get_attribute(self, k): return "content-but phonebut btn"
            async def click(self, **kw):
                async def _delayed_resp():
                    await _asyncio.sleep(0.05)
                    class _FakeReq:
                        method = "POST"
                        url = "https://accountmtapi.mobilelegends.com/"
                        post_data = '{"op":"new_login_pwd"}'
                    class _FakeResp:
                        status = 200
                        url = "https://accountmtapi.mobilelegends.com/"
                        request = _FakeReq()
                        async def text(self): return '{"code":1001,"message":"Error_PasswdError"}'
                    for fn in list(wp2.listeners.get("request", [])):
                        fn(_FakeReq())
                    for fn in list(wp2.listeners.get("response", [])):
                        await fn(_FakeResp())
                _asyncio.create_task(_delayed_resp())
        class _SlowPage(_WarmPage):
            async def query_selector(self, sel):
                if ".content-but" in sel:
                    return _SlowSubmitBtn()
                return _FakeInput()
            async def evaluate(self, js, *args):
                assert "content-but-no" not in js
                return False
        wp2 = _SlowPage()
        wp2.vis_before_click = False
        kind2, res2 = await obv.do_login_via_browser(wp2, None, "user1", "TestPass123", wid=0)
        assert kind2 == "INVALID" and res2.get("message") == "Error_PasswdError"

        # 2c. _get_win_fill_lock returns shared asyncio.Lock per event loop
        assert obv._get_win_fill_lock() is obv._get_win_fill_lock()

        # 2d. fill() retry recovers if initial focus loss drops password characters
        fill_counts = {"n": 0}
        class _FlakyPwdInput:
            async def fill(self, v): fill_counts["n"] += 1
            async def input_value(self): return "T" if fill_counts["n"] == 1 else "TestPass123"
        class _EmailOkInput:
            async def fill(self, v): pass
            async def input_value(self): return "user1"
        flaky_pwd = _FlakyPwdInput()
        email_ok = _EmailOkInput()
        class _RetryFillPage(_SlowPage):
            async def query_selector_all(self, sel): return [email_ok, flaky_pwd]
        wp3 = _RetryFillPage()
        wp3.vis_before_click = False
        class _Btn3:
            async def get_attribute(self, k): return "content-but phonebut btn"
            async def click(self, **kw):
                async def _delayed_resp():
                    await _asyncio.sleep(0.05)
                    class _FakeReq:
                        method = "POST"
                        url = "https://accountmtapi.mobilelegends.com/"
                        post_data = '{"op":"new_login_pwd"}'
                    class _FakeResp:
                        status = 200
                        url = "https://accountmtapi.mobilelegends.com/"
                        request = _FakeReq()
                        async def text(self): return '{"code":1001,"message":"Error_PasswdError"}'
                    for fn in list(wp3.listeners.get("request", [])): fn(_FakeReq())
                    for fn in list(wp3.listeners.get("response", [])): await fn(_FakeResp())
                _asyncio.create_task(_delayed_resp())
        wp3.query_selector = lambda sel: _asyncio.sleep(0, result=(_Btn3() if ".content-but" in sel else (flaky_pwd if "password" in sel else email_ok)))
        kind3, res3 = await obv.do_login_via_browser(wp3, None, "user1", "TestPass123", wid=0)
        assert fill_counts["n"] == 2
        assert kind3 == "INVALID" and res3.get("message") == "Error_PasswdError"

        # 2e. CDP Input.insertText runs on real input handles and unready fill returns ERR instead of false INVALID
        kb_calls = []
        class _CdpInput:
            def __init__(self, val): self._v = val
            async def evaluate(self, js, *a): return None
            async def fill(self, v): pass
            async def input_value(self): return self._v
        class _FakeKb:
            def __init__(self, em, pw):
                self._em = em; self._pw = pw
            async def insert_text(self, txt):
                kb_calls.append(txt)
                if len(kb_calls) == 1: self._em._v = txt
                elif len(kb_calls) == 2: self._pw._v = txt
        em_i = _CdpInput(""); pw_i = _CdpInput("")
        class _CdpPage(_SlowPage):
            keyboard = _FakeKb(em_i, pw_i)
            async def query_selector_all(self, sel): return [em_i, pw_i]
            async def query_selector(self, sel):
                if ".content-but" in sel: return _Btn3()
                return pw_i if "password" in sel else em_i
        wp4 = _CdpPage()
        wp4.vis_before_click = False
        class _Btn4:
            async def get_attribute(self, k): return "content-but phonebut btn"
            async def click(self, **kw):
                async def _delayed():
                    await _asyncio.sleep(0.05)
                    class _Req: method = "POST"; url = "https://accountmtapi.mobilelegends.com/"; post_data = '{"op":"new_login_pwd"}'
                    class _Resp:
                        status = 200; url = "https://accountmtapi.mobilelegends.com/"; request = _Req()
                        async def text(self): return '{"code":1001,"message":"Error_PasswdError"}'
                    for fn in list(wp4.listeners.get("request", [])): fn(_Req())
                    for fn in list(wp4.listeners.get("response", [])): await fn(_Resp())
                _asyncio.create_task(_delayed())
        wp4.query_selector = lambda sel: _asyncio.sleep(0, result=(_Btn4() if ".content-but" in sel else (pw_i if "password" in sel else em_i)))
        kind4, res4 = await obv.do_login_via_browser(wp4, None, "user4", "TestPass123", wid=0)
        assert kb_calls == ["user4", "TestPass123"]
        assert kind4 == "INVALID" and res4.get("message") == "Error_PasswdError"

        # If input_value never stabilizes, return retryable ERR instead of false Client_InvalidPasswordRule
        class _DeadPwd:
            async def fill(self, v): pass
            async def input_value(self): return ""
        dead_pw = _DeadPwd()
        class _DeadPage(_SlowPage):
            async def query_selector_all(self, sel): return [email_ok, dead_pw]
            async def query_selector(self, sel): return _Btn3() if ".content-but" in sel else (dead_pw if "password" in sel else email_ok)
        kind5, res5 = await obv.do_login_via_browser(_DeadPage(), None, "user1", "TestPass123", wid=0)
        assert kind5 == "ERR" and res5.get("message") == "form_input_not_ready"

        # 2f. _human_drag under Patchright performs off-knob Bezier approach + smooth single-arc ballistic drag (Win & Linux)
        ev_trace = []
        class _MouseSpy2:
            async def move(self, x, y): ev_trace.append(("M", x, y))
            async def down(self): ev_trace.append(("D",))
            async def up(self): ev_trace.append(("U",))
        class _DragPage2:
            mouse = _MouseSpy2()
        saved_pr_f = obv._USING_PATCHRIGHT
        saved_sp_f = obv._USING_STEALTH_PATCH
        obv._USING_PATCHRIGHT = True
        obv._USING_STEALTH_PATCH = False
        saved_win_f = obv._PLAT.get("is_win")
        try:
            for w_flag in (True, False):
                obv._PLAT["is_win"] = w_flag
                ev_trace.clear()
                ok_d = await real_human_drag(_DragPage2(), None, 480.0, 346.0, 280.0, fast=True)
                assert ok_d is True
                d_idx = next(i for i, e in enumerate(ev_trace) if e[0] == "D")
                u_idx = next(i for i, e in enumerate(ev_trace) if e[0] == "U")
                drag_pts = [e[1] for e in ev_trace[d_idx + 1:u_idx]]
                assert d_idx >= 5
                assert (33 <= len(drag_pts) <= 50) if w_flag else (12 <= len(drag_pts) <= 21)
                assert max(drag_pts) <= 480.0 + 280.0 + 7.5
                assert abs(drag_pts[-1] - (480.0 + 280.0)) <= 0.01
        finally:
            obv._PLAT["is_win"] = saved_win_f
            obv._USING_PATCHRIGHT = saved_pr_f
            obv._USING_STEALTH_PATCH = saved_sp_f

    _asyncio.run(_run_login_guards())

    # 3. _open_cdp_proxy_bridge + non-incognito contexts[0] path & 2-tab metered allowance
    async def _run_bridge_and_worker():
        seen_target = []
        async def _up_srv(reader, writer):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                seen_target.append(head.decode("latin-1").splitlines()[0])
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()
        srv = await _asyncio.start_server(_up_srv, "127.0.0.1", 0)
        uport = srv.sockets[0].getsockname()[1]
        saved_mp = obv._METER_PROXY
        saved_pb = obv._PROXY_BRIDGE
        saved_px = obv.PROXY_ENABLED
        saved_pr = obv._USING_PATCHRIGHT
        saved_plat_termux = obv._PLAT["is_termux_native"]
        mp = obv._LocalMeteringProxy()
        await mp.start()
        obv._METER_PROXY = mp
        obv._PROXY_BRIDGE = None
        try:
            # Zero-auth port over _METER_PROXY metered slot
            m_url = mp.register_slot(f"http://up:pw@127.0.0.1:{uport}")
            px_url, ref = await obv._open_cdp_proxy_bridge(obv.parse_proxy(m_url))
            bhost, bport_s = px_url.replace("http://", "").split(":")
            r, w = await _asyncio.open_connection(bhost, int(bport_s))
            w.write(b"CONNECT mtacc.mobilelegends.com:443 HTTP/1.1\r\nHost: mtacc.mobilelegends.com:443\r\n\r\n")
            await w.drain()
            resp = await r.read(128)
            w.close()
            assert b"200 Connection Established" in resp
            assert seen_target and "CONNECT mtacc.mobilelegends.com:443" in seen_target[0]
            ref[0].close_zero_auth_port(ref[1], remove_slot_user=ref[2])

            # Non-incognito CDP default context uses b.contexts[0] and allows tabs_per_ctx=2 on metered slot
            css_evals = []
            init_scripts = []
            class _FakePage:
                def set_default_timeout(self, ms): pass
                async def goto(self, u, **kw): pass
                async def wait_for_selector(self, s, **kw): pass
                async def evaluate(self, js, *a):
                    if "__cb_ob_css" in js:
                        css_evals.append(js)
                    if "vis" in js and "failed" in js:
                        return {"vis": False, "failed": False}
                    return 'input[type="password"]' in js
                async def unroute_all(self, **kw): pass
                async def close(self): pass
            class _FakeCtx:
                def __init__(self):
                    self.pages = [_FakePage()]
                async def add_init_script(self, js):
                    init_scripts.append(js)
                async def new_page(self):
                    p = _FakePage()
                    self.pages.append(p)
                    return p
            created_proxies = []
            closed_browsers = []
            class _FakeCdpBrowser:
                def __init__(self, px):
                    self.contexts = [_FakeCtx()]
                    self._px = px
                def is_connected(self): return True
                async def close(self): closed_browsers.append(self._px)
            async def _fake_launch(headless=True, humanize=True, proxy_server=""):
                created_proxies.append(proxy_server)
                cb = _FakeCdpBrowser(proxy_server)
                obv._BROWSER_META[cb] = (None, None)
                return cb
            monkeypatch.setattr(obv, "launch_browser_smart", _fake_launch)
            monkeypatch.setattr(obv, "PROXY_ENABLED", True)
            monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
            monkeypatch.setitem(obv._PLAT, "is_termux_native", False)

            seen_wids = []
            class _Q(_asyncio.Queue):
                pending = 2
                def task_done(self):
                    super().task_done()
                    self.pending = max(0, self.pending - 1)
            q = _Q()
            q.put_nowait(("acc1", "Pass123!"))
            q.put_nowait(("acc2", "Pass123!"))
            async def _fast_login(p, c, u, pw, wid=0, **kw):
                seen_wids.append((wid, isinstance(c, _FakeCtx)))
                return "INVALID", {"code": 1001, "message": "Error_PasswdError"}
            monkeypatch.setattr(obv, "do_login_via_browser", _fast_login)
            monkeypatch.setattr(obv, "handle_result", lambda *a, **kw: _asyncio.sleep(0, result=None))
            monkeypatch.setattr(obv, "print_progress", lambda: None)

            m_px = obv.parse_proxy(m_url)
            await obv.run_worker(0, [], q, None, None, base_proxy_info=m_px, proxy_pool=[m_px], tabs_per_ctx=2, cdp_non_incognito=True)
            assert len(seen_wids) == 2 and all(ok_c for _, ok_c in seen_wids)
            assert init_scripts == [] and len(css_evals) >= 2
            assert len(created_proxies) == 1 and created_proxies[0].startswith("http://127.0.0.1:")
            assert len(closed_browsers) == 1

            # Verify Linux Patchright also avoids ctx.add_init_script and injects Win32 spoof via CDP Page.addScriptToEvaluateOnNewDocument
            cdp_cmds = []
            class _DocCdp:
                async def send(self, method, params=None):
                    cdp_cmds.append((method, params or {}))
                async def detach(self):
                    pass
            _FakeCtx.new_cdp_session = lambda self, _p: _asyncio.sleep(0, result=_DocCdp())
            monkeypatch.setattr(obv, "_USING_PATCHRIGHT_LINUX", True)
            q2 = _Q()
            q2.pending = 1
            q2.put_nowait(("acc3", "Pass123!"))
            await obv.run_worker(0, [], q2, None, None, base_proxy_info=m_px, proxy_pool=[m_px], tabs_per_ctx=1, cdp_non_incognito=True)
            assert init_scripts == []
            assert any(m == "Page.addScriptToEvaluateOnNewDocument" and "Win32" in p.get("source", "") for m, p in cdp_cmds)
            assert len(closed_browsers) == 2
        finally:
            await mp.stop()
            if obv._PROXY_BRIDGE is not None:
                await obv._PROXY_BRIDGE.stop()
            obv._METER_PROXY = saved_mp
            obv._PROXY_BRIDGE = saved_pb
            obv.PROXY_ENABLED = saved_px
            obv._USING_PATCHRIGHT = saved_pr
            obv._PLAT["is_termux_native"] = saved_plat_termux
            srv.close()

    _asyncio.run(_run_bridge_and_worker())


def test_cross_os_xvfb_arm64_proot_and_termux_paths(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import os as _os
    import agent as ag
    import old_browser_vpn as obv

    # 1. Per-CDP Xvfb cleanup closes only that browser's display while leaving sibling Xvfb intact
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", obv._USING_PATCHRIGHT)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", obv._USING_STEALTH_PATCH)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT_LINUX", obv._USING_PATCHRIGHT_LINUX)
    saved_xv = (obv._XVFB_PROC, list(obv._XVFB_PROCS), set(obv._XVFB_OWNED_DISPS), dict(obv._CDP_XVFBS))
    class _XvProc:
        def __init__(self, disp):
            self.disp = disp
            self.killed = False
        def poll(self): return 0 if self.killed else None
        def terminate(self): self.killed = True
        def wait(self, timeout=None): return 0
        def kill(self): self.killed = True

    try:
        obv._XVFB_PROCS.clear()
        obv._XVFB_OWNED_DISPS.clear()
        obv._CDP_XVFBS.clear()
        x90, x91 = _XvProc(":90"), _XvProc(":91")
        obv._XVFB_PROCS.extend([x90, x91])
        obv._XVFB_PROC = x91
        obv._XVFB_OWNED_DISPS.update({":90", ":91"})
        obv._CDP_XVFBS[1001] = (x90, ":90")
        obv._CDP_XVFBS[1002] = (x91, ":91")
        monkeypatch.setenv("DISPLAY", ":90")

        obv._cleanup_cdp_proc(1001)
        assert x90.killed is True
        assert x91.killed is False and obv._XVFB_PROC is x91
        assert ":90" not in obv._XVFB_OWNED_DISPS and ":91" in obv._XVFB_OWNED_DISPS
        assert obv.os.environ.get("DISPLAY") is None

        obv._cleanup_cdp_proc(1002)
        assert x91.killed is True and not obv._XVFB_PROCS and obv._XVFB_PROC is None
    finally:
        obv._XVFB_PROC = saved_xv[0]
        obv._XVFB_PROCS[:] = saved_xv[1]
        obv._XVFB_OWNED_DISPS.clear()
        obv._XVFB_OWNED_DISPS.update(saved_xv[2])
        obv._CDP_XVFBS.clear()
        obv._CDP_XVFBS.update(saved_xv[3])

    # 2. Linux/ARM64 _find_google_chrome falls back to chromium when google-chrome is absent
    fake_chrm = tmp_path / "chromium"
    fake_chrm.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_chrm.chmod(0o755)
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    monkeypatch.delenv("UFASPROXY_CHROME_PATH", raising=False)
    monkeypatch.setenv("UFASPROXY_CHROMIUM_PATH", str(fake_chrm))
    monkeypatch.setattr(obv.shutil, "which", lambda _n: None)
    monkeypatch.setattr(obv.os, "access", lambda p, m: str(p) == str(fake_chrm))
    assert obv._find_google_chrome() == str(fake_chrm)

    # 3. Headless Linux fallback adds --headless=new when Xvfb unavailable, and Proot adds --no-zygote
    fake_pr = obv._pr_async_playwright
    launched_cmds = []
    class _FakeProc:
        pid = 777001
        returncode = None
        def poll(self): return None
        def terminate(self): pass
        def wait(self, timeout=None): return 0
        def kill(self): pass
    class _Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
    class _Opener:
        def open(self, url, timeout=1.0): return _Resp()
    class _FakeB:
        async def close(self): pass
    class _FakePW:
        def __init__(self):
            class _C:
                async def connect_over_cdp(self, url): return _FakeB()
            self.chromium = _C()
        async def start(self): return self
        async def stop(self): pass

    monkeypatch.setattr(obv, "_find_google_chrome", lambda: str(fake_chrm))
    monkeypatch.setattr(obv, "_PATCHRIGHT_AVAILABLE", True)
    monkeypatch.setattr(obv, "_ensure_xvfb_display", lambda force_new=False: None)
    monkeypatch.setitem(obv._PLAT, "is_proot", True)
    monkeypatch.setitem(obv._PLAT, "is_android", True)
    monkeypatch.setattr(obv, "_alloc_free_port", lambda: 42345)
    monkeypatch.setattr(obv.subprocess, "Popen", lambda cmd, **kw: (launched_cmds.append(cmd) or _FakeProc()))
    monkeypatch.setattr(obv.urllib.request, "build_opener", lambda *a: _Opener())
    monkeypatch.setattr(obv, "_pr_async_playwright", lambda: _FakePW())
    ud_root = tmp_path / "proot_cdp"
    monkeypatch.setattr(obv.tempfile, "mkdtemp", lambda prefix="obv_cdp_": (ud_root.mkdir(exist_ok=True) or str(ud_root)))
    try:
        b = _asyncio.run(obv._launch_browser_smart_locked(headless=True))
        assert b is not None
        assert "--headless=new" in launched_cmds[0]
        assert "--no-zygote" in launched_cmds[0]
        assert "--no-sandbox" in launched_cmds[0]
    finally:
        obv._kill_driver_tree()

    # 4. Termux-Proot with Patchright uses desktop Bezier mouse + drag lock (not Touch CDP)
    saved_pr = obv._USING_PATCHRIGHT
    try:
        monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
        monkeypatch.setitem(obv._PLAT, "is_android", True)
        monkeypatch.setitem(obv._PLAT, "is_proot", True)
        monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
        assert obv._needs_browser_drag_lock(False, 2) == (True, True)
        moves = []
        class _Mouse:
            async def move(self, x, y): moves.append(("m", x, y))
            async def down(self): moves.append(("d",))
            async def up(self): moves.append(("u",))
        class _P:
            mouse = _Mouse()
        ok_p = _asyncio.run(obv._human_drag(_P(), None, 300.0, 200.0, 260.0))
        assert ok_p is True
        down_i = moves.index(("d",))
        assert down_i >= 5 and moves[-1] == ("u",)
    finally:
        obv._USING_PATCHRIGHT = saved_pr

    # 5. agent._linux_chrome_deps_needed triggers on aarch64 Linux when Xvfb/browser missing
    inst = ag.MuseAgent.__new__(ag.MuseAgent)
    inst.work_dir = str(tmp_path)
    vpy = tmp_path / ".venv" / "bin" / "python"
    vpy.parent.mkdir(parents=True)
    vpy.write_text("", encoding="utf-8")
    monkeypatch.setattr(ag.os, "name", "posix")
    monkeypatch.setattr(ag.sys, "platform", "linux")
    monkeypatch.setattr(ag.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(ag.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(ag.shutil, "which", lambda _n: None)
    assert inst._linux_chrome_deps_needed() is True


def test_patchright_early_slider_breakout_and_per_browser_fill_lock(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    async def _run():
        saved_pr = obv._USING_PATCHRIGHT
        try:
            obv._USING_PATCHRIGHT = True
            lk = _asyncio.Lock()
            used_lock = {"clicks": [], "clicked": False, "solved": False}

            class _FakeIn:
                async def evaluate(self, *a): return None
                async def fill(self, v): pass
                async def input_value(self): return self._v

            in_e, in_p = _FakeIn(), _FakeIn()
            in_e._v, in_p._v = "u@gmail.com", "Pass1234"

            class _Kb:
                async def insert_text(self, t): pass

            class _FastWafPage:
                url = obv.LOGIN_PAGE
                _obv_warmed = False
                def __init__(self):
                    self.listeners = {}
                    self.keyboard = _Kb()
                    self.load_states = []
                def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
                def remove_listener(self, ev, fn):
                    if fn in self.listeners.get(ev, []):
                        self.listeners[ev].remove(fn)
                async def _emit(self, ev, obj):
                    for fn in list(self.listeners.get(ev, [])):
                        res = fn(obj)
                        if _asyncio.iscoroutine(res):
                            await res
                async def wait_for_load_state(self, state="load", timeout=2500):
                    self.load_states.append(state)
                async def wait_for_selector(self, *a, **kw): return None
                async def query_selector_all(self, sel): return [in_e, in_p]
                async def query_selector(self, sel):
                    if ".content-but" in sel: return _Btn(self)
                    return in_e if "text" in sel else in_p
                async def evaluate(self, js, *a):
                    if "vis" in js and "failed" in js:
                        return {"vis": used_lock["clicked"] and not used_lock["solved"], "failed": False}
                    return False

            class _Btn:
                def __init__(self, pg): self._pg = pg
                async def get_attribute(self, k): return "content-but"
                async def click(self, **kw):
                    used_lock["clicks"].append(lk.locked())
                    used_lock["clicked"] = True
                    if used_lock["solved"]:
                        class _Req:
                            method = "POST"
                            url = "https://accountmtapi.mobilelegends.com/login"
                            post_data = '{"op":"new_login_pwd"}'
                        class _Rsp:
                            status = 200
                            url = _Req.url
                            request = _Req()
                            async def text(self): return '{"code":1001,"message":"Error_PasswdError"}'
                        await self._pg._emit("request", _Req())
                        await self._pg._emit("response", _Rsp())

            fp = _FastWafPage()
            async def _fake_solve(p, ctx, **kw):
                used_lock["solved"] = True
                return True
            monkeypatch.setattr(obv, "solve_waf", _fake_solve)
            t0 = _time.monotonic()
            kind, res = await obv.do_login_via_browser(fp, None, "u@gmail.com", "Pass1234", wid=0, fill_lock=lk)
            dt = _time.monotonic() - t0
            assert used_lock["clicks"] == [True, True]
            assert fp.load_states == ["load", "networkidle"]
            assert dt < 2.2, f"expected early slider breakout (<2.2s instead of 4.5s+ stalls), got {dt:.2f}s"
            assert kind == "INVALID" and res.get("message") == "Error_PasswdError"
        finally:
            obv._USING_PATCHRIGHT = saved_pr

    _asyncio.run(_run())


def test_patchright_high_rtt_waf_html_wait_and_linux_cpu_flags(monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    async def _run():
        saved_pr = obv._USING_PATCHRIGHT
        try:
            obv._USING_PATCHRIGHT = True
            waits = []

            class _SlowWafPage:
                url = obv.LOGIN_PAGE
                _obv_warmed = True
                def __init__(self):
                    self.listeners = {}
                def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
                def remove_listener(self, ev, fn):
                    if fn in self.listeners.get(ev, []):
                        self.listeners[ev].remove(fn)
                async def wait_for_selector(self, sel, **kw):
                    if "sliding-slider" in sel and "timeout" in kw:
                        waits.append(kw["timeout"])
                async def evaluate(self, js, *a):
                    if "thumb:" in js:
                        return {"thumb": False, "nc": True}
                    if "vis" in js and "failed" in js:
                        return {"vis": False, "failed": False}
                    return False

            sp = _SlowWafPage()
            class _FakeIn:
                async def evaluate(self, *a): return None
                async def input_value(self): return self._v
            in_e, in_p = _FakeIn(), _FakeIn()
            in_e._v, in_p._v = "u@gmail.com", "Pass123456"
            class _Btn:
                async def get_attribute(self, k): return "content-but"
                async def click(self, **kw):
                    class _Req:
                        method = "POST"
                        url = "https://accountmtapi.mobilelegends.com/"
                        post_data = '{"op":"new_login_pwd"}'
                    class _Rsp:
                        status = 200
                        url = _Req.url
                        request = _Req()
                        async def text(self): return "<html>aliyun_waf_aa</html>"
                    for fn in list(sp.listeners.get("request", [])):
                        fn(_Req())
                    for fn in list(sp.listeners.get("response", [])):
                        await fn(_Rsp())
            class _Kb:
                async def insert_text(self, t): pass
            sp.keyboard = _Kb()
            sp.query_selector_all = lambda _s: _asyncio.sleep(0, result=[in_e, in_p])
            sp.query_selector = lambda s: _asyncio.sleep(0, result=_Btn() if ".content-but" in s else (in_e if ("text" in s or "email" in s) else in_p))

            k, r = await obv.do_login_via_browser(sp, None, "u@gmail.com", "Pass123456", wid=0)
            assert waits == [12500]
            assert k == "WAF"
        finally:
            obv._USING_PATCHRIGHT = saved_pr

    _asyncio.run(_run())


def test_patchright_perf_flags_bridge_and_slider_inner_edge(monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    assert "clientLeft" in obv._SLIDER_BOX_JS and "tr.x + cLeft + inner" in obv._SLIDER_BOX_JS
    assert obv._LocalMeteringProxy().allow_cdn_direct is True
    saved_pb = obv._PROXY_BRIDGE
    obv._PROXY_BRIDGE = None
    try:
        pb = _asyncio.run(obv._get_proxy_bridge())
        assert pb.allow_cdn_direct is False
    finally:
        if obv._PROXY_BRIDGE is not None:
            _asyncio.run(obv._PROXY_BRIDGE.stop())
        obv._PROXY_BRIDGE = saved_pb


def test_metered_slot_allows_up_to_6_tabs_per_context(monkeypatch):
    import asyncio as _asyncio
    import inspect as _ins
    import old_browser_vpn as obv

    src = _ins.getsource(obv.run_worker)
    assert "min(2 if is_metered_slot" not in src
    assert "min(6, _req_tabs)" in src

    async def _run():
        mp = obv._LocalMeteringProxy()
        await mp.start()
        saved_mp = obv._METER_PROXY
        saved_pb = obv._PROXY_BRIDGE
        saved_px = obv.PROXY_ENABLED
        saved_pr = obv._USING_PATCHRIGHT
        obv._METER_PROXY = mp
        obv._PROXY_BRIDGE = None
        obv.PROXY_ENABLED = True
        obv._USING_PATCHRIGHT = True
        try:
            m_url = mp.register_slot("http://u:p@gw.tprx.io:8080")
            m_px = obv.parse_proxy(m_url)
            assert m_px is not None and obv._is_metered_slot_url(m_px) is True

            class _FakePage:
                def set_default_timeout(self, ms): pass
                async def goto(self, u, **kw): pass
                async def wait_for_selector(self, s, **kw): pass
                async def evaluate(self, js, *a):
                    if "vis" in js and "failed" in js:
                        return {"vis": False, "failed": False}
                    return 'input[type="password"]' in js
                async def unroute_all(self, **kw): pass
                async def close(self): pass

            class _FakeCtx:
                def __init__(self): self.pages = [_FakePage()]
                async def add_init_script(self, js): pass
                async def new_page(self):
                    p = _FakePage()
                    self.pages.append(p)
                    return p

            fake_ctx = _FakeCtx()
            class _B:
                contexts = [fake_ctx]
                def is_connected(self): return True
                async def close(self): pass

            async def _fake_launch(**kw):
                cb = _B()
                obv._BROWSER_META[cb] = (None, None)
                return cb

            monkeypatch.setattr(obv, "launch_browser_smart", _fake_launch)
            monkeypatch.setattr(obv, "handle_result", lambda *a, **kw: _asyncio.sleep(0, result=None))
            monkeypatch.setattr(obv, "print_progress", lambda: None)

            seen = []
            class _Q(_asyncio.Queue):
                pending = 4
                def task_done(self):
                    super().task_done()
                    self.pending = max(0, self.pending - 1)
            q = _Q()
            for i in range(4):
                q.put_nowait((f"u{i}", "Pass123456"))

            async def _slow_login(p, c, u, pw, wid=0, **kw):
                seen.append(u)
                await _asyncio.sleep(0.05)
                return "INVALID", {"code": 1001, "message": "Error_PasswdError"}
            monkeypatch.setattr(obv, "do_login_via_browser", _slow_login)

            await obv.run_worker(0, [], q, None, None, base_proxy_info=m_px, proxy_pool=[m_px], tabs_per_ctx=4, cdp_non_incognito=True)
            assert len(seen) == 4
            assert len(fake_ctx.pages) == 4
        finally:
            await mp.stop()
            if obv._PROXY_BRIDGE is not None:
                await obv._PROXY_BRIDGE.stop()
            obv._METER_PROXY = saved_mp
            obv._PROXY_BRIDGE = saved_pb
            obv.PROXY_ENABLED = saved_px
            obv._USING_PATCHRIGHT = saved_pr

    _asyncio.run(_run())


def test_http_cache_seed_save_and_clone_filters_secrets_and_respects_ttl(tmp_path):
    seed_dir = tmp_path / "seed"
    w0_dir = tmp_path / "w0_cache"
    w1_dir = tmp_path / "w1_cache"
    (w0_dir / "Cache_Data").mkdir(parents=True)
    (w0_dir / "Cache_Data" / "data_0").write_bytes(b"bundle-bytes")
    (w0_dir / "Cookies").write_text("secret-cookie", encoding="utf-8")
    (w0_dir / "Cache_Data" / "temp.tmp").write_text("partial", encoding="utf-8")

    assert obv._save_http_cache_seed(str(w0_dir), seed_dir=str(seed_dir), ttl_s=3600.0) is True
    assert (seed_dir / "Cache_Data" / "data_0").read_bytes() == b"bundle-bytes"
    assert not (seed_dir / "Cookies").exists()
    assert not (seed_dir / "Cache_Data" / "temp.tmp").exists()

    # Fresh seed within TTL is not overwritten unnecessarily
    (w0_dir / "Cache_Data" / "data_1").write_bytes(b"newer")
    assert obv._save_http_cache_seed(str(w0_dir), seed_dir=str(seed_dir), ttl_s=3600.0) is False

    # Cloning into empty worker dir populates cache; non-empty worker dir is left untouched
    w1_dir.mkdir()
    assert obv._seed_worker_cache_dir(str(w1_dir), seed_dir=str(seed_dir)) is True
    assert (w1_dir / "Cache_Data" / "data_0").read_bytes() == b"bundle-bytes"
    assert obv._seed_worker_cache_dir(str(w1_dir), seed_dir=str(seed_dir)) is False


def test_efficiency_cache_prune_blocked_hosts_and_benchmark_scaling(tmp_path, monkeypatch):
    import asyncio
    import os
    import time

    # 1. _prune_stale_cache_dirs deletes only stale obv_cache_* dirs
    old_c = tmp_path / "obv_cache_old_1"
    fresh_c = tmp_path / "obv_cache_fresh_2"
    other_d = tmp_path / "keep_other"
    for d in (old_c, fresh_c, other_d):
        d.mkdir()
    stale_t = time.time() - 3600
    os.utime(old_c, (stale_t, stale_t))
    monkeypatch.setattr(obv.tempfile, "gettempdir", lambda: str(tmp_path))
    assert obv._prune_stale_cache_dirs(max_age_s=600.0) == 1
    assert not old_c.exists() and fresh_c.exists() and other_d.exists()

    # 2. Expanded _BLOCKED_HOSTS drops DoH/trackers/fonts while keeping login/captcha hosts
    for bh in ("dns.google", "googletagmanager.com", "fonts.gstatic.com", "connect.facebook.net"):
        assert obv._is_blocked_host_only(bh) is True
    for okh in ("mtacc.mobilelegends.com", "accountmtapi.mobilelegends.com", "sg-captcha.alicdn.com"):
        assert obv._is_blocked_host_only(okh) is False

    # 3. _benchmark_vps_capacity does not stall at best_n=1 on fast multi-core IPC flat curve at n=2
    class _FastPage:
        async def evaluate(self, _js):
            return 50.0
    class _FastCtx:
        async def new_page(self):
            return _FastPage()
        async def close(self):
            pass
    class _FastBrowser:
        def __init__(self):
            self._ipc_lock = asyncio.Lock()
        async def new_context(self):
            # Brief IPC lock + parallel renderer work; n=2 yields flat/sub-1.15x tp vs n=1
            async with self._ipc_lock:
                await asyncio.sleep(0.015)
            await asyncio.sleep(0.04)
            return _FastCtx()

    hw = {"cpus": 12.0, "avail_mb": 4800, "no_swap": False, "hw_max": 12}
    monkeypatch.setattr(obv, "_read_linux_cpu_ticks", lambda: None)
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw)
    best_n, two_t, headroom_max, _ = asyncio.run(obv._benchmark_vps_capacity(_FastBrowser(), hw=hw))
    assert best_n >= 4 and two_t is True and headroom_max >= best_n

    # 4. Non-WSL Linux _benchmark_vps_capacity allows >1 context when CPU/RAM fit (no SwiftShader 1-ctx cap)
    class _SwiftPage:
        async def evaluate(self, _js):
            return 125.0
    class _SwiftCtx:
        async def new_page(self):
            return _SwiftPage()
        async def close(self):
            pass
    class _SwiftBrowser:
        async def new_context(self):
            return _SwiftCtx()
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    monkeypatch.setenv("UFASPROXY_WSL_GPU", "0")
    bn_sw, t2_sw, hmax_sw, _ = asyncio.run(obv._benchmark_vps_capacity(_SwiftBrowser(), hw=hw))
    assert bn_sw > 1 and t2_sw is True and hmax_sw >= bn_sw
    hw_small = {"cpus": 2.0, "avail_mb": 2000, "no_swap": False, "hw_max": 4}
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw_small)
    bn_sm, t2_sm, hmax_sm, _ = asyncio.run(obv._benchmark_vps_capacity(_SwiftBrowser(), hw=hw_small))
    assert bn_sm > 1 and t2_sm is False and hmax_sm >= bn_sm
    # 4c. WSLg D3D12 GPU lifts SwiftShader 1-ctx cap and honors UFASPROXY_WSL_MAX_CTX
    monkeypatch.setenv("UFASPROXY_WSL_GPU", "1")
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw)
    monkeypatch.setattr(obv, "_has_wsl_d3d12_gpu", lambda: True)
    bn_wsl, _, hmax_wsl, _ = asyncio.run(obv._benchmark_vps_capacity(_SwiftBrowser(), hw=hw))
    assert bn_wsl >= 2 and hmax_wsl >= bn_wsl
    monkeypatch.setenv("UFASPROXY_WSL_MAX_CTX", "3")
    bn_wcap, _, hmax_wcap, _ = asyncio.run(obv._benchmark_vps_capacity(_SwiftBrowser(), hw=hw))
    assert bn_wcap <= 3 and hmax_wcap <= 3
    monkeypatch.delenv("UFASPROXY_WSL_MAX_CTX", raising=False)
    monkeypatch.setattr(obv, "_has_wsl_d3d12_gpu", lambda: False)
    # 4b. cdp_per_worker prefers 1 tab/Chrome when >=2 isolated contexts are viable and accounts ~280MB/process
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw)
    bn_cdp, t2_cdp, hmax_cdp, _ = asyncio.run(obv._benchmark_vps_capacity(_FastBrowser(), hw=hw, cdp_per_worker=True))
    assert bn_cdp >= 2 and t2_cdp is False and hmax_cdp >= bn_cdp
    hw_tight = {"cpus": 4.0, "avail_mb": 950, "no_swap": False, "hw_max": 4}
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw_tight)
    bn_tight, t2_tight, _, _ = asyncio.run(obv._benchmark_vps_capacity(_FastBrowser(), hw=hw_tight, cdp_per_worker=True))
    assert bn_tight == 1 and t2_tight is False
    # 4d. Windows native GPU CDP does not force the SwiftShader 1-ctx cap
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw)
    bn_win, t2_win, hmax_win, _ = asyncio.run(obv._benchmark_vps_capacity(_FastBrowser(), hw=hw, cdp_per_worker=True))
    assert bn_win >= 4 and t2_win is False and hmax_win >= bn_win
    monkeypatch.setitem(obv._PLAT, "is_win", False)

    # 5. Telemetry host api.moba5v5.com is blocked at socket level too, and _close_cdp_browser flushes Browser.close
    assert obv._is_blocked_host_only("api.moba5v5.com") is True
    assert obv._is_metered_allowed_host("api.moba5v5.com") is False
    cdp_sent = []
    class _FakeCdpSess:
        async def send(self, method): cdp_sent.append(method)
    class _FakeCdpBrowser:
        async def new_browser_cdp_session(self): return _FakeCdpSess()
        async def close(self): cdp_sent.append("handle_close")
    obv._BROWSER_META[(_fb := _FakeCdpBrowser())] = (None, None)
    asyncio.run(obv._close_cdp_browser(_fb))
    assert cdp_sent == ["Browser.close", "handle_close"]


def test_tier_s_and_a_wingui_redirect_guard_early_slider_fonts_and_cancel_cleanup(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    # 1. Windows WinGUI launch uses positive coords + DPI=1 + DEVNULL + CREATE_NEW_PROCESS_GROUP, and cleans pw_pr on CancelledError
    fake_chrome = tmp_path / "chrome.exe"
    fake_chrome.write_text("", encoding="utf-8")
    monkeypatch.setattr(obv, "_find_google_chrome", lambda: str(fake_chrome))
    monkeypatch.setattr(obv, "_PATCHRIGHT_AVAILABLE", True)
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    monkeypatch.setitem(obv._PLAT, "is_proot", False)
    monkeypatch.setattr(obv, "_alloc_free_port", lambda: 43210)
    ud_win = tmp_path / "win_cdp"
    monkeypatch.setattr(obv.tempfile, "mkdtemp", lambda prefix="obv_cdp_": (ud_win.mkdir(exist_ok=True) or str(ud_win)))

    popen_records = []
    class _WinProc:
        pid = 55123
        returncode = None
        def __init__(self): self.killed = False
        def poll(self): return 0 if self.killed else None
        def terminate(self): self.killed = True
        def wait(self, timeout=None): return 0
        def kill(self): self.killed = True
    win_proc = _WinProc()
    def _rec_popen(cmd, **kw):
        popen_records.append((cmd, kw))
        return win_proc
    monkeypatch.setattr(obv.subprocess, "Popen", _rec_popen)
    monkeypatch.setattr(obv, "_kill_pid_tree", lambda _pid: None)
    class _OkResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
    class _OkOpener:
        def open(self, url, timeout=1.0): return _OkResp()
    monkeypatch.setattr(obv.urllib.request, "build_opener", lambda *a: _OkOpener())

    pw_events = []
    class _CancelPW:
        def __init__(self):
            class _Chr:
                async def connect_over_cdp(self, url):
                    raise _asyncio.CancelledError("abort mid-launch")
            self.chromium = _Chr()
        async def start(self):
            pw_events.append("start")
            return self
        async def stop(self):
            pw_events.append("stop")
    cancel_pw = _CancelPW()
    monkeypatch.setattr(obv, "_pr_async_playwright", lambda: cancel_pw)

    try:
        try:
            _asyncio.run(obv._launch_browser_smart_locked(headless=True))
            raise AssertionError("Expected CancelledError")
        except _asyncio.CancelledError:
            pass
        assert pw_events == ["start", "stop"]
        assert cancel_pw not in obv._pw_instances
        assert win_proc.killed is True
        cmd0, kw0 = popen_records[0]
        assert "--window-size=1280,720" in cmd0
        assert "--use-angle=swiftshader" not in cmd0
        assert "--force-device-scale-factor=1" not in cmd0
        assert kw0.get("stdin") == obv.subprocess.DEVNULL
    finally:
        obv._kill_driver_tree()

    # 2. _needs_browser_drag_lock drops bring_front for isolated Linux Xvfb 1-tab, while WinGUI always serializes bring_front
    monkeypatch.setattr(obv, "HEADLESS", False)
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    assert obv._needs_browser_drag_lock(True, 1, cdp_per_worker=True) == (True, False)
    assert obv._needs_browser_drag_lock(False, 2, cdp_per_worker=True) == (True, True)
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    assert obv._needs_browser_drag_lock(True, 1, cdp_per_worker=True) == (True, True)

    # 3. _apply_cdp_asset_blocks blocks fonts/sourcemaps via CDP Network.setBlockedURLs and respects env toggle
    cdp_cmds = []
    class _BlkSess:
        async def send(self, m, params=None):
            cdp_cmds.append((m, params))
    class _BlkCtx:
        async def new_cdp_session(self, p):
            return _BlkSess()
    class _BlkPage:
        pass
    monkeypatch.delenv("UFASPROXY_CDP_BLOCK_FONTS", raising=False)
    assert _asyncio.run(obv._apply_cdp_asset_blocks(_BlkPage(), _BlkCtx())) is False
    monkeypatch.setenv("UFASPROXY_CDP_BLOCK_FONTS", "1")
    assert _asyncio.run(obv._apply_cdp_asset_blocks(_BlkPage(), _BlkCtx())) is True
    assert cdp_cmds[0][0] == "Network.enable" and cdp_cmds[1][0] == "Network.setBlockedURLs"
    assert "*.woff2" in cdp_cmds[1][1]["urls"] and "*.map" in cdp_cmds[1][1]["urls"]
    monkeypatch.setenv("UFASPROXY_CDP_BLOCK_FONTS", "0")
    assert _asyncio.run(obv._apply_cdp_asset_blocks(_BlkPage(), _BlkCtx())) is False

    # 4. Patchright _pr_fill_and_submit skips networkidle when ancestor Vue is mounted, stubs jump/$router.push, and polls early slider fast
    async def _run_s4():
        saved_pr = obv._USING_PATCHRIGHT
        obv._USING_PATCHRIGHT = True
        try:
            eval_calls = []
            load_calls = []
            class _In:
                def __init__(self, v): self._v = v
                async def evaluate(self, *a): return None
                async def input_value(self): return self._v
            in_e, in_p = _In("u@m.com"), _In("Pass1234!")
            class _Kb:
                async def insert_text(self, t): pass
            class _PageS4:
                url = obv.LOGIN_PAGE
                _obv_warmed = False
                keyboard = _Kb()
                def __init__(self):
                    self.listeners = {}
                    self.click_t = 0.0
                    self.solved = False
                def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
                def remove_listener(self, ev, fn):
                    if fn in self.listeners.get(ev, []):
                        self.listeners[ev].remove(fn)
                async def emit(self, ev, obj):
                    for fn in list(self.listeners.get(ev, [])):
                        r = fn(obj)
                        if _asyncio.iscoroutine(r):
                            await r
                async def wait_for_load_state(self, st="load", timeout=2500):
                    load_calls.append(st)
                async def wait_for_selector(self, *a, **kw): return None
                async def query_selector_all(self, s): return [in_e, in_p]
                async def query_selector(self, s):
                    if ".content-but" in s:
                        return _BtnS4(self)
                    return in_e if ("text" in s or "email" in s) else in_p
                async def evaluate(self, js, *a):
                    eval_calls.append(js)
                    if "el.__vue__.submit) return true" in js:
                        return True  # _VUE_MOUNTED_JS ready
                    if "el.__vue__.jump" in js:
                        return True
                    if "vis" in js and "failed" in js:
                        # Captcha pops ~0.22s after click (must break out of 1.5s wait fast!)
                        popped = (not self.solved) and self.click_t > 0 and (_time.monotonic() - self.click_t) >= 0.22
                        return {"vis": popped, "failed": False}
                    return False
            class _BtnS4:
                def __init__(self, pg): self._pg = pg
                async def get_attribute(self, k): return "content-but"
                async def click(self, **kw):
                    if self._pg.click_t == 0.0:
                        self._pg.click_t = _time.monotonic()
                    if self._pg.solved:
                        class _Req:
                            method = "POST"; url = "https://accountmtapi.mobilelegends.com/"; post_data = '{"op":"new_login_pwd"}'
                        class _Rsp:
                            status = 200; url = _Req.url; request = _Req()
                            async def text(self): return '{"code":1086}'
                        await self._pg.emit("request", _Req())
                        await self._pg.emit("response", _Rsp())
            pg = _PageS4()
            async def _solve_fast(p, ctx, **kw):
                pg.solved = True
                return True
            monkeypatch.setattr(obv, "solve_waf", _solve_fast)
            t0 = _time.monotonic()
            k, r = await obv.do_login_via_browser(pg, None, "u@m.com", "Pass1234!", wid=0)
            dt = _time.monotonic() - t0
            assert k == "OTP"
            assert load_calls == []  # skipped load + 700ms networkidle because Vue ancestor was mounted
            assert any("el.__vue__.jump" in js and "$router.push" in js for js in eval_calls)
            assert dt < 1.15, f"early slider poll should wake near 0.25s instead of 1.32s blind sleep, took {dt:.2f}s"
        finally:
            obv._USING_PATCHRIGHT = saved_pr
    _asyncio.run(_run_s4())

    # 5. _is_http_cache_seed_fresh respects empty/missing and TTL
    sdir = tmp_path / "seed_chk"
    assert obv._is_http_cache_seed_fresh(str(sdir)) is False
    sdir.mkdir()
    assert obv._is_http_cache_seed_fresh(str(sdir)) is False
    (sdir / "data_0").write_bytes(b"ok")
    assert obv._is_http_cache_seed_fresh(str(sdir), ttl_s=60.0) is True
    old_t = _time.time() - 120.0
    obv.os.utime(sdir, (old_t, old_t))
    assert obv._is_http_cache_seed_fresh(str(sdir), ttl_s=60.0) is False


def test_wsl_gpu_flags_fast_win_start_scale_up_and_warm_batch_refill(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    # 1. _has_wsl_d3d12_gpu detection & _launch_browser_smart_locked GPU args
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    monkeypatch.setitem(obv._PLAT, "is_proot", False)
    monkeypatch.delenv("UFASPROXY_WSL_GPU", raising=False)
    _orig_exists = obv.os.path.exists
    monkeypatch.setattr(obv.os.path, "exists", lambda p: True if p in ("/dev/dxg", "/usr/lib/dri/d3d12_dri.so") else _orig_exists(p))
    assert obv._has_wsl_d3d12_gpu() is False  # Windows never enables WSL D3D12
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    assert obv._has_wsl_d3d12_gpu() is False  # Default opt-out on Linux/WSL unless UFASPROXY_WSL_GPU=1
    monkeypatch.setenv("UFASPROXY_WSL_GPU", "1")
    assert obv._has_wsl_d3d12_gpu() is True
    monkeypatch.delenv("UFASPROXY_WSL_GPU", raising=False)

    fake_chrome = tmp_path / "google-chrome"
    fake_chrome.write_text("", encoding="utf-8")
    monkeypatch.setattr(obv, "_find_google_chrome", lambda: str(fake_chrome))
    monkeypatch.setattr(obv, "_PATCHRIGHT_AVAILABLE", True)
    monkeypatch.setattr(obv, "_alloc_free_port", lambda: 43211)
    monkeypatch.setattr(obv, "_ensure_xvfb_display", lambda force_new=False: ":99")
    monkeypatch.setattr(obv, "_LAST_XVFB", None)
    monkeypatch.setattr(obv, "_kill_pid_tree", lambda _pid: None)
    ud_wsl = tmp_path / "wsl_cdp"
    monkeypatch.setattr(obv.tempfile, "mkdtemp", lambda prefix="obv_cdp_": (ud_wsl.mkdir(exist_ok=True) or str(ud_wsl)))

    popen_cmds = []
    class _FakeProc:
        pid = 66100
        returncode = None
        def __init__(self): self.killed = False
        def poll(self): return 0 if self.killed else None
        def terminate(self): self.killed = True
        def wait(self, timeout=None): return 0
        def kill(self): self.killed = True
    def _rec_popen(cmd, **kw):
        popen_cmds.append(cmd)
        return _FakeProc()
    monkeypatch.setattr(obv.subprocess, "Popen", _rec_popen)
    class _OkResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
    class _OkOpener:
        def open(self, url, timeout=1.0): return _OkResp()
    monkeypatch.setattr(obv.urllib.request, "build_opener", lambda *a: _OkOpener())
    class _CancelPW:
        def __init__(self):
            class _Chr:
                async def connect_over_cdp(self, url):
                    raise _asyncio.CancelledError("abort")
            self.chromium = _Chr()
        async def start(self): return self
        async def stop(self): pass
    monkeypatch.setattr(obv, "_pr_async_playwright", lambda: _CancelPW())

    try:
        for wsl_gpu_env in ("1", None):
            if wsl_gpu_env is None:
                monkeypatch.delenv("UFASPROXY_WSL_GPU", raising=False)
            else:
                monkeypatch.setenv("UFASPROXY_WSL_GPU", wsl_gpu_env)
            try:
                _asyncio.run(obv._launch_browser_smart_locked(headless=True))
            except _asyncio.CancelledError:
                pass
    finally:
        obv._kill_driver_tree()

    cmd_d3d12, cmd_sw = popen_cmds[0], popen_cmds[1]
    assert "--use-angle=gl" in cmd_d3d12 and "--use-gl=angle" in cmd_d3d12 and "--ignore-gpu-blocklist" in cmd_d3d12
    assert "--use-angle=swiftshader" not in cmd_d3d12 and "--disable-gpu" not in cmd_d3d12
    assert "--disable-gpu" in cmd_sw and "--window-size=1280,720" in cmd_sw and "--use-angle=swiftshader" not in cmd_sw and "--use-angle=gl" not in cmd_sw

    # 2. Faster SmartController SCALE_UP (6 checks, pause+6s, 12s scale interval) & Windows fast cdp_per_worker start
    sc = obv.SmartController()
    sc.reset(now_t=10.0)
    sc.configure_workers(min_w=2, start_w=4, max_w=8, auto_scale=True, now_t=10.0)
    sc.scale_up_cooldown_t = 10.0
    sc.pause_until_t = 16.0  # pause+6s == 22.0
    for ts in (12.0, 14.0, 16.0, 18.0, 20.0):
        sc.mark_check(now_t=ts)
    act_5, _ = sc.decide_action(avail_mb=2000.0, can_rotate_vpn=False, ctx_age=10, is_recycling=False, now_t=22.0)
    assert act_5 == "NONE"  # only 5 checks
    sc.mark_check(now_t=21.5)  # now 6 checks
    act_early_pause, _ = sc.decide_action(avail_mb=2000.0, can_rotate_vpn=False, ctx_age=10, is_recycling=False, now_t=21.9)
    assert act_early_pause == "NONE"  # < pause_until_t + 6.0
    act_ok, info_ok = sc.decide_action(avail_mb=2000.0, can_rotate_vpn=False, ctx_age=10, is_recycling=False, now_t=22.0)
    assert act_ok == "SCALE_UP" and info_ok["new_w"] == 5
    # AIMD SCALE_DOWN steps back to start_w on post-scale WAF spike and sets anti-oscillation cooldown
    _asyncio.run(sc.set_target_workers(5, "UP", now_t=22.0))
    for _wi in range(10):
        sc.on_outcome("WAF" if _wi < 4 else "OK", resp_dt=2.0, now_t=30.0 + _wi * 0.5)
    act_dn, info_dn = sc.decide_action(avail_mb=2000.0, can_rotate_vpn=False, ctx_age=10, is_recycling=False, now_t=38.0)
    assert act_dn == "SCALE_DOWN" and info_dn["new_w"] == 4 and sc.scale_up_cooldown_t >= 95.0
    # Routine 1-check variance on 1-2w does not emit false WAF DROP alerts when recent solves are healthy
    sc_q = obv.SmartController()
    sc_q.reset(now_t=10.0)
    sc_q.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=True, now_t=10.0)
    for _qi in range(18):
        sc_q.mark_check(now_t=11.0 + _qi * 1.0)
        sc_q.on_outcome("OK", resp_dt=1.5, now_t=11.0 + _qi * 1.0)
    sc_q.record_stall("waf", 5.0, now_t=29.0)
    sc_q.session_peak = 0.60
    assert sc_q.maybe_alert(now_t=29.5) is None

    class _EarlyStopPage:
        async def evaluate(self, _js):
            return 45.0
    class _EarlyStopCtx:
        async def new_page(self): return _EarlyStopPage()
        async def close(self): pass
    class _EarlyStopBrowser:
        async def new_context(self):
            return _EarlyStopCtx()
    # Force probe loop to break after n=2 while safe_cap > 6 -> Windows cdp_per_worker boosts start safely by free RAM
    orig_gather = obv.asyncio.gather
    async def _slow_n4(*coros, **kw):
        res = await orig_gather(*coros, **kw)
        if len(res) >= 4:
            await _asyncio.sleep(0.95)
        return res
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.setattr(obv, "_read_linux_cpu_ticks", lambda: None)
    hw_win = {"cpus": 12.0, "avail_mb": 4800, "no_swap": False, "hw_max": 12}
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw_win)
    monkeypatch.setattr(obv.asyncio, "gather", _slow_n4)
    bn_win, t2_win, hmax_win, _ = _asyncio.run(obv._benchmark_vps_capacity(_EarlyStopBrowser(), hw=hw_win, cdp_per_worker=True))
    assert bn_win == 2 and t2_win is False and hmax_win >= 3
    hw_win_tight = {"cpus": 12.0, "avail_mb": 3400, "no_swap": False, "hw_max": 12}
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw_win_tight)
    bn_wt, t2_wt, hmax_wt, _ = _asyncio.run(obv._benchmark_vps_capacity(_EarlyStopBrowser(), hw=hw_win_tight, cdp_per_worker=True))
    assert bn_wt == 2 and t2_wt is False and hmax_wt >= 2
    # WSLg GPU + cdp_per_worker runs 2 ctx x 1 tab (0% lock) even if probe breaks early
    class _WslSlowPage:
        async def evaluate(self, _js):
            return 149.0
    class _WslSlowCtx:
        async def new_page(self): return _WslSlowPage()
        async def close(self): pass
    class _WslSlowBrowser:
        async def new_context(self): return _WslSlowCtx()
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    monkeypatch.setattr(obv, "_has_wsl_d3d12_gpu", lambda: True)
    hw_wsl = {"cpus": 12.0, "avail_mb": 7000, "no_swap": False, "hw_max": 12}
    monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw_wsl)
    bn_wg, t2_wg, hmax_wg, _ = _asyncio.run(obv._benchmark_vps_capacity(_WslSlowBrowser(), hw=hw_wsl, cdp_per_worker=True))
    monkeypatch.setattr(obv.asyncio, "gather", orig_gather)
    assert bn_wg == 2 and t2_wg is False and hmax_wg == 2

    # 3. Warm Batch Refill Hook keeps live browser/context open across delayed batches
    assert obv._BATCH_REFILL_CB is None
    async def _run_refill():
        saved_px = obv.PROXY_ENABLED
        saved_pr = obv._USING_PATCHRIGHT
        saved_cb = obv._BATCH_REFILL_CB
        obv.PROXY_ENABLED = False
        obv._USING_PATCHRIGHT = True
        try:
            batches = [[("b2_u1", "Pass12345"), ("b2_u2", "Pass12345")], []]
            async def _cb():
                await _asyncio.sleep(0.08)
                return batches.pop(0) if batches else None
            obv._BATCH_REFILL_CB = _cb

            launches = []
            closes = []
            class _FakePage:
                def set_default_timeout(self, ms): pass
                async def goto(self, u, **kw): pass
                async def wait_for_selector(self, s, **kw): pass
                async def evaluate(self, js, *a):
                    if "vis" in js and "failed" in js:
                        return {"vis": False, "failed": False}
                    return 'input[type="password"]' in js
                async def unroute_all(self, **kw): pass
                async def close(self): pass
            class _FakeCtx:
                def __init__(self): self.pages = [_FakePage()]
                async def add_init_script(self, js): pass
                async def new_page(self):
                    p = _FakePage(); self.pages.append(p); return p
            fake_ctx = _FakeCtx()
            class _FakeBrowser:
                contexts = [fake_ctx]
                def is_connected(self): return True
                async def new_browser_cdp_session(self):
                    class _S:
                        async def send(self, m): pass
                    return _S()
                async def close(self): closes.append(1)
            async def _fake_launch(**kw):
                launches.append(1)
                cb = _FakeBrowser()
                obv._BROWSER_META[cb] = (None, None)
                return cb
            monkeypatch.setattr(obv, "launch_browser_smart", _fake_launch)
            monkeypatch.setattr(obv, "handle_result", lambda *a, **kw: _asyncio.sleep(0, result=None))
            monkeypatch.setattr(obv, "print_progress", lambda: None)
            seen = []
            async def _fake_login(p, c, u, pw, wid=0, **kw):
                seen.append(u)
                return "INVALID", {"code": 1001, "message": "Error_PasswdError"}
            monkeypatch.setattr(obv, "do_login_via_browser", _fake_login)

            q = obv._TrackQueue(refill_eof=False, low_wm=1)
            q.put_nowait(("b1_u1", "Pass12345"))
            q.put_nowait(("b1_u2", "Pass12345"))
            st_d = {"total": 2}
            lk = _asyncio.Lock()
            async def _feeder():
                while not q.refill_eof:
                    if q.qsize() <= q.low_wm:
                        if await obv._pull_batch_refill(obv._BATCH_REFILL_CB, q, st_d, lk) < 0:
                            break
                        continue
                    q.low_evt.clear()
                    await _asyncio.wait_for(q.low_evt.wait(), timeout=0.5)
            ft = _asyncio.create_task(_feeder())
            await obv.run_worker(0, [], q, None, None, tabs_per_ctx=1, cdp_non_incognito=True)
            await ft
            assert seen == ["b1_u1", "b1_u2", "b2_u1", "b2_u2"]
            assert st_d["total"] == 4
            assert q.pending == 0 and q.refill_eof is True
            assert len(launches) == 1 and len(closes) == 1

            # Abort flag stops refill cleanly
            q2 = obv._TrackQueue(refill_eof=False)
            res_dead = await obv._pull_batch_refill(lambda: [("x", "y")], q2, {"total": 0}, _asyncio.Lock(), vpnpool_cfg={"api_lease_dead": True})
            assert res_dead == -1 and q2.refill_eof is True and q2.pending == 0
        finally:
            obv.PROXY_ENABLED = saved_px
            obv._USING_PATCHRIGHT = saved_pr
            obv._BATCH_REFILL_CB = saved_cb

    _asyncio.run(_run_refill())


def test_parse_dataimpulse_user_strips_sessid_and_rotated_user_no_double():
    tok, regs = obv.parse_dataimpulse_user("myuser;sessid.old123")
    assert tok == "myuser" and regs == obv.DATAIMPULSE_REGIONS
    tok2, regs2 = obv.parse_dataimpulse_user("myuser;sessid.old123__cr.sg,my")
    assert tok2 == "myuser" and regs2 == ["sg", "my"]
    tok3, _ = obv.parse_dataimpulse_user("myuser__s.abc123")
    assert tok3 == "myuser"

    rot = obv.rotated_user("myuser;sessid.old123", server="gw.dataimpulse.com:823")
    assert rot["user"].count(";sessid.") == 1
    assert rot["user"].startswith("myuser__cr.")


def test_metering_proxy_socks4_and_rotate_reason(monkeypatch):
    import asyncio as _asyncio
    import struct as _struct

    seen_socks4_reqs = []

    async def _run_socks4_test():
        async def _socks4_srv(reader, writer):
            try:
                hdr = await reader.readexactly(8)
                vn, cd, port = _struct.unpack("!BBH", hdr[:4])
                dst_ip = hdr[4:8]
                uid = bytearray()
                while (b := await reader.readexactly(1)) != b"\x00":
                    uid.extend(b)
                dom = bytearray()
                if dst_ip == b"\x00\x00\x00\x01":
                    while (b := await reader.readexactly(1)) != b"\x00":
                        dom.extend(b)
                seen_socks4_reqs.append((vn, cd, port, dst_ip, bytes(uid), bytes(dom)))
                writer.write(b"\x00\x5a" + _struct.pack("!H", port) + b"\x7f\x00\x00\x01")
                await writer.drain()
                data = await reader.read(64)
                if data:
                    writer.write(b"ECHO:" + data)
                    await writer.drain()
            finally:
                writer.close()

        s4_srv = await _asyncio.start_server(_socks4_srv, "127.0.0.1", 0)
        s4_port = s4_srv.sockets[0].getsockname()[1]
        mp = obv._LocalMeteringProxy(enforce_allowlist=False, allow_cdn_direct=False, track_stats=False)
        await mp.start()
        try:
            slot_url = mp.register_slot(f"socks4a://uid4@127.0.0.1:{s4_port}")
            sp = obv.urllib.parse.urlsplit(slot_url)
            assert sp.username and sp.password
            import base64 as _b64
            auth = _b64.b64encode(f"{sp.username}:{sp.password}".encode()).decode()

            r, w = await _asyncio.open_connection("127.0.0.1", mp.port)
            w.write(f"CONNECT target.example.com:443 HTTP/1.1\r\nHost: target.example.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
            await w.drain()
            head = await r.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in head
            w.write(b"ping")
            await w.drain()
            echo = await r.read(32)
            assert echo == b"ECHO:ping"
            w.close()
        finally:
            await mp.stop()
            s4_srv.close()
            await s4_srv.wait_closed()

        assert seen_socks4_reqs == [(4, 1, 443, b"\x00\x00\x00\x01", b"uid4", b"target.example.com")]
        assert mp.tx_bytes > 0 and mp.rx_bytes > 0

        # _rotate_metered_slot_now forwards non-empty reason and omits empty reason
        mp2 = obv._LocalMeteringProxy(track_stats=False)
        mp2.port = 19999
        reg_u = mp2.register_slot("http://u1:p1@gw.dataimpulse.com:823")
        rot_calls = []

        async def _fake_gw(api_url, tok, method, path, payload=None, timeout_s=20.0):
            rot_calls.append((path, dict(payload or {})))
            return 200, {"ok": True, "proxy": "http://u1__cr.my;sessid.new1:p1@gw.dataimpulse.com:823"}

        monkeypatch.setattr(obv, "_METER_PROXY", mp2)
        monkeypatch.setattr(obv, "_gw_api_call", _fake_gw)
        monkeypatch.setitem(obv._VPNPOOL_CFG, "api_url", "http://127.0.0.1:8000/api/v1/agent/vpn")
        monkeypatch.setitem(obv._VPNPOOL_CFG, "api_lease_id", "lease-r1")
        monkeypatch.setitem(obv._VPNPOOL_CFG, "api_token", "tok-r1")
        assert await obv._rotate_metered_slot_now(reg_u, reason="waf_blocked") is True
        assert await obv._rotate_metered_slot_now(reg_u) is True
        assert rot_calls[0][1].get("reason") == "waf_blocked"
        assert "reason" not in rot_calls[1][1]

    _asyncio.run(_run_socks4_test())


def test_async_main_resets_proxy_bridge_and_agent_token_fallback(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import sys as _sys

    for attr in ("PROXY_ENABLED", "PROXY_FILE", "OUTPUT_DIR", "NUM_CONTEXTS", "TWO_TAB", "HEADLESS", "DEBUG", "TRACK_BYTES", "_ACTIVE_TABS", "_METER_PROXY", "_STATUS_FLUSH_CB"):
        monkeypatch.setattr(obv, attr, getattr(obv, attr))
    prev_stats = dict(obv.stats)
    prev_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}

    combo = tmp_path / "c.txt"
    combo.write_text("u1:p1\n", encoding="utf-8")
    seen_gw = []

    class _FakeBridge:
        def __init__(self):
            self.stopped = False
        async def stop(self):
            self.stopped = True

    fb = _FakeBridge()
    monkeypatch.setattr(obv, "_PROXY_BRIDGE", fb)
    monkeypatch.setattr(obv, "_load_gw_env", lambda *_a, **_kw: {"AGENT_TOKEN": "agent-tok-xyz"})
    monkeypatch.setattr(obv, "_acquire_instance_lock", lambda: None)
    monkeypatch.setattr(obv, "_will_use_cdp_chrome", lambda: True)

    async def _fake_gw(api_url, tok, method, path, payload=None, timeout_s=12.0):
        seen_gw.append((api_url, tok, method, path))
        return 401, {"error": "test_stop"}

    monkeypatch.setattr(obv, "_gw_api_call", _fake_gw)
    monkeypatch.setattr(
        _sys,
        "argv",
        ["old_browser_vpn.py", str(combo), "--no-prompt", "--vpn-api-url", "https://induk.example/api/v1/agent/vpn", "--workers", "1", "--out", str(tmp_path / "out")],
    )
    try:
        _asyncio.run(obv.async_main())
        assert fb.stopped is True
        assert obv._PROXY_BRIDGE is None
        assert seen_gw and seen_gw[0] == ("https://induk.example/api/v1/agent/vpn", "agent-tok-xyz", "POST", "/lease")
    finally:
        obv.stats.clear()
        obv.stats.update(prev_stats)
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(prev_cfg)
        obv._LEASED_PROXIES_MEM.clear()


def test_info_https_proxy_tls_wrap_and_default_443(monkeypatch):
    import ssl as _ssl

    dialed = []
    wrapped = []

    class _FakeSock:
        def __init__(self):
            self.sent = bytearray()
            self.closed = False
            self.timeout = None
        def settimeout(self, t):
            self.timeout = t
        def sendall(self, data):
            self.sent.extend(data)
        def recv(self, _n):
            return b"HTTP/1.1 200 Connection Established\r\n\r\n"
        def close(self):
            self.closed = True

    raw_sock = _FakeSock()
    tls_sock = _FakeSock()

    class _FakeCtx:
        def wrap_socket(self, sock, server_hostname=None):
            wrapped.append((sock, server_hostname))
            return tls_sock

    monkeypatch.setattr(_info.socket, "create_connection", lambda addr, timeout=None: dialed.append((addr, timeout)) or raw_sock)
    monkeypatch.setattr(_ssl, "create_default_context", lambda: _FakeCtx())

    out = _info._open_http_connect_socket("https://u1:p1@tls.proxy.example", "game.mlbb.example", 5500, 4.0)
    assert out is tls_sock
    assert dialed == [(("tls.proxy.example", 443), 4.0)]
    assert wrapped == [(raw_sock, "tls.proxy.example")]
    assert b"CONNECT game.mlbb.example:5500 HTTP/1.1" in bytes(tls_sock.sent)
    assert b"Proxy-Authorization: Basic " in bytes(tls_sock.sent)


def test_client_bugfixes_bridge_chrome_xvfb_and_t001_nav_race(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", obv._USING_PATCHRIGHT)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT_LINUX", obv._USING_PATCHRIGHT_LINUX)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", obv._USING_STEALTH_PATCH)
    monkeypatch.setattr(obv, "_driver_pid", obv._driver_pid)
    monkeypatch.setattr(obv, "_pw_instance", obv._pw_instance)

    # 1. _get_proxy_bridge disables allow_cdn_direct so non-metered slots never leak CDN IPs
    saved_pb = obv._PROXY_BRIDGE
    obv._PROXY_BRIDGE = None
    try:
        pb = _asyncio.run(obv._get_proxy_bridge())
        assert pb.allow_cdn_direct is False
    finally:
        if obv._PROXY_BRIDGE is not None:
            _asyncio.run(obv._PROXY_BRIDGE.stop())
        obv._PROXY_BRIDGE = saved_pb

    # 2a. Windows _find_google_chrome prefers Chrome -> Brave -> Edge -> Chromium -> ms-playwright Chromium
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.delenv("UFASPROXY_CHROME_PATH", raising=False)
    monkeypatch.delenv("UFASPROXY_CHROMIUM_PATH", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("PROGRAMFILES", "")
    monkeypatch.setenv("PROGRAMFILES(X86)", "")
    monkeypatch.setattr(obv.shutil, "which", lambda _n: None)
    pw_chr = tmp_path / "ms-playwright" / "chromium-1200" / "chrome-win64" / "chrome.exe"
    pw_chr.parent.mkdir(parents=True)
    pw_chr.write_text("", encoding="utf-8")
    assert obv._find_google_chrome() == str(pw_chr)
    chrm_exe = tmp_path / "Chromium" / "Application" / "chrome.exe"
    chrm_exe.parent.mkdir(parents=True)
    chrm_exe.write_text("", encoding="utf-8")
    assert obv._find_google_chrome() == str(chrm_exe)
    edge_exe = tmp_path / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge_exe.parent.mkdir(parents=True)
    edge_exe.write_text("", encoding="utf-8")
    assert obv._find_google_chrome() == str(edge_exe)
    brave_exe = tmp_path / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"
    brave_exe.parent.mkdir(parents=True)
    brave_exe.write_text("", encoding="utf-8")
    assert obv._find_google_chrome() == str(brave_exe)
    chrome_exe = tmp_path / "Google" / "Chrome" / "Application" / "chrome.exe"
    chrome_exe.parent.mkdir(parents=True)
    chrome_exe.write_text("", encoding="utf-8")
    assert obv._find_google_chrome() == str(chrome_exe)

    # 2b. _launch_browser_smart_locked fallback honors WinGUI without forcing SwiftShader when chrome_bin is None
    launch_calls = []
    class _FbBrowser:
        pass
    class _FbPW:
        def __init__(self):
            class _C:
                async def launch(self, **kw):
                    launch_calls.append(kw)
                    return _FbBrowser()
            self.chromium = _C()
        async def start(self): return self
        async def stop(self): pass
    monkeypatch.setattr(obv, "_find_google_chrome", lambda: None)
    monkeypatch.setattr(obv, "_find_system_chromium", lambda: None)
    monkeypatch.setattr(obv, "_pr_async_playwright", lambda: _FbPW())
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    monkeypatch.setitem(obv._PLAT, "is_proot", False)
    fb_b = _asyncio.run(obv._launch_browser_smart_locked(headless=True))
    assert fb_b is not None and len(launch_calls) == 1
    assert launch_calls[0]["headless"] is False
    assert "--use-angle=swiftshader" not in launch_calls[0]["args"]
    assert "--window-size=1280,720" in launch_calls[0]["args"]
    obv._BROWSER_META.pop(fb_b, None)
    obv._LAUNCHED_BROWSERS.discard(fb_b)
    obv._pw_instances.clear()
    obv._pw_instance = None

    # 3. _close_cdp_browser stops Xvfb inside _proc_clean after Chrome termination, off event-loop thread
    order = []
    class _FakeB2:
        async def close(self): pass
    b2 = _FakeB2()
    obv._BROWSER_META[b2] = (999123, None)
    obv._CDP_PROCS[999123] = ("proc_entry", None)
    obv._CDP_XVFBS[999123] = ("xv_entry", ":99")
    monkeypatch.setattr(obv, "_terminate_cdp_proc_entry", lambda e: order.append(("term", e)))
    monkeypatch.setattr(obv, "_kill_pid_tree", lambda p: order.append(("kill", p)))
    monkeypatch.setattr(obv, "_stop_xvfb_entry", lambda x: order.append(("xvfb", x)))
    async def _fake_blocking(fn, *a, **kw):
        order.append(("blocking_enter", None))
        fn(*a)
        order.append(("blocking_exit", None))
    monkeypatch.setattr(obv, "_run_daemon_blocking", _fake_blocking)
    _asyncio.run(obv._close_cdp_browser(b2))
    assert order == [
        ("blocking_enter", None),
        ("term", ("proc_entry", None)),
        ("kill", 999123),
        ("xvfb", ("xv_entry", ":99")),
        ("blocking_exit", None),
    ]

    # 4. _solve_waf_impl breaks with success when T001 arrives and navigation destroys execution context
    class _NavPage:
        def __init__(self):
            self._handlers = {}
            self.eval_calls = 0
        def on(self, ev, fn):
            self._handlers.setdefault(ev, []).append(fn)
        def remove_listener(self, ev, fn):
            pass
        async def evaluate(self, js, *a):
            self.eval_calls += 1
            if self.eval_calls == 1:
                return {"vis": True, "failed": False}
            if self.eval_calls in (2, 3):
                return {"x": 50, "y": 50, "w": 40, "h": 40, "mt": 180, "tx": 50}
            class _Resp:
                url = "https://example.com/verify"
                headers = {"content-type": "application/json"}
                async def text(self):
                    return '{"VerifyCode":"T001","VerifyResult":true}'
            for fn in self._handlers.get("response", []):
                await fn(_Resp())
            raise RuntimeError("Page.evaluate: Execution context was destroyed, most likely because of a navigation")
    async def _fast_drag(*a, **kw):
        return True
    monkeypatch.setattr(obv, "_human_drag", _fast_drag)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", False)
    nav_page = _NavPage()
    assert _asyncio.run(obv._solve_waf_impl(nav_page, None)) is True
    assert nav_page.eval_calls == 5


def test_proxy_bridge_concurrent_startup_cdp_fallback_guard_and_bring_front_retry(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", obv._USING_PATCHRIGHT)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", obv._USING_STEALTH_PATCH)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT_LINUX", obv._USING_PATCHRIGHT_LINUX)

    # 1. Concurrent _get_proxy_bridge() and _open_cdp_proxy_bridge() share one started bridge with valid port
    saved_pb = obv._PROXY_BRIDGE
    obv._PROXY_BRIDGE = None
    try:
        async def _run_bridge_race():
            bridges = await _asyncio.gather(*(obv._get_proxy_bridge() for _ in range(4)))
            assert len({id(b) for b in bridges}) == 1
            assert bridges[0].port > 0
            px_confs = [{"server": f"http://127.0.0.1:{50000 + i}", "username": f"u{i}", "password": f"p{i}"} for i in range(4)]
            opened = await _asyncio.gather(*(obv._open_cdp_proxy_bridge(c) for c in px_confs))
            for url, (pb_obj, b_port, loc_slot) in opened:
                assert pb_obj is bridges[0]
                assert pb_obj.port > 0 and b_port > 0 and loc_slot.startswith("m")
                assert url == f"http://127.0.0.1:{b_port}"
                assert loc_slot in pb_obj._slots
        _asyncio.run(_run_bridge_race())
    finally:
        if obv._PROXY_BRIDGE is not None:
            _asyncio.run(obv._PROXY_BRIDGE.stop())
        obv._PROXY_BRIDGE = saved_pb

    # 2. PROXY_ENABLED refuses unstealthed bare pw.chromium.launch when chrome_bin/sys_bin unavailable; CDP timeout retries once
    monkeypatch.setattr(obv, "PROXY_ENABLED", True)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    monkeypatch.setitem(obv._PLAT, "is_proot", False)
    monkeypatch.setattr(obv, "_find_google_chrome", lambda: None)
    monkeypatch.setattr(obv, "_find_system_chromium", lambda: None)
    fb_called = []
    class _FailIfCalledPW:
        class _C:
            async def launch(self, **kw):
                fb_called.append(kw)
                return object()
        chromium = _C()
        async def start(self): return self
        async def stop(self): pass
    monkeypatch.setattr(obv, "_pr_async_playwright", lambda: _FailIfCalledPW())
    try:
        try:
            _asyncio.run(obv._launch_browser_smart_locked(headless=True))
            raise AssertionError("Expected RuntimeError refusing unstealthed fallback in proxy mode")
        except RuntimeError as exc:
            assert "refusing unstealthed" in str(exc)
        assert fb_called == []
    finally:
        obv._pw_instance = None

    # CDP timeout on first attempt retries once and succeeds on second attempt
    fake_ch = tmp_path / "brave.exe"
    fake_ch.write_text("", encoding="utf-8")
    monkeypatch.setattr(obv, "_find_google_chrome", lambda: str(fake_ch))
    monkeypatch.setattr(obv, "_PATCHRIGHT_AVAILABLE", True)
    monkeypatch.setattr(obv, "_alloc_free_port", lambda: 44444)
    ud_r = tmp_path / "cdp_retry"
    monkeypatch.setattr(obv.tempfile, "mkdtemp", lambda prefix="obv_cdp_": (ud_r.mkdir(exist_ok=True) or str(ud_r)))
    monkeypatch.setattr(obv, "_kill_pid_tree", lambda _pid: None)
    class _PProc:
        pid = 77111
        returncode = None
        def poll(self): return None
        def terminate(self): pass
        def wait(self, timeout=None): return 0
        def kill(self): pass
    monkeypatch.setattr(obv.subprocess, "Popen", lambda cmd, **kw: _PProc())
    class _OkR:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
    class _OkO:
        def open(self, url, timeout=1.0): return _OkR()
    monkeypatch.setattr(obv.urllib.request, "build_opener", lambda *a: _OkO())
    cdp_attempts = []
    class _RetryB:
        async def close(self): pass
    class _RetryPW:
        def __init__(self):
            class _C:
                async def connect_over_cdp(self, url):
                    cdp_attempts.append(url)
                    if len(cdp_attempts) == 1:
                        raise _asyncio.TimeoutError("cdp connect timeout")
                    return _RetryB()
            self.chromium = _C()
        async def start(self): return self
        async def stop(self): pass
    monkeypatch.setattr(obv, "_pr_async_playwright", lambda: _RetryPW())
    try:
        rb = _asyncio.run(obv._launch_browser_smart_locked(headless=True))
        assert rb is not None and len(cdp_attempts) == 2
        obv._BROWSER_META.pop(rb, None)
        obv._LAUNCHED_BROWSERS.discard(rb)
    finally:
        obv._pw_instances.clear()
        obv._pw_instance = None
        obv._kill_driver_tree()

    # 3. _pr_fill_and_submit calls bring_to_front() on _ftry == 0 and retries btn.click(timeout=1500) on non-slider error
    async def _run_bring_front():
        saved_pr = obv._USING_PATCHRIGHT
        obv._USING_PATCHRIGHT = True
        try:
            events = []
            click_timeouts = []
            class _Inp:
                def __init__(self, v): self._v = v
                async def evaluate(self, *a): return None
                async def input_value(self): return self._v
                async def click(self): events.append("inp_click")
            in_e, in_p = _Inp("u@m.com"), _Inp("Pass1234!")
            class _Kb:
                async def insert_text(self, t): events.append(("ins", t))
            class _Pg:
                url = obv.LOGIN_PAGE
                _obv_warmed = True
                keyboard = _Kb()
                def __init__(self):
                    self.listeners = {}
                    self.clicks = 0
                def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
                def remove_listener(self, ev, fn):
                    if fn in self.listeners.get(ev, []):
                        self.listeners[ev].remove(fn)
                async def bring_to_front(self):
                    events.append("bring_to_front")
                async def wait_for_selector(self, *a, **kw): return None
                async def query_selector_all(self, s): return [in_e, in_p]
                async def query_selector(self, s):
                    if ".content-but" in s:
                        return _Btn(self)
                    return in_e if ("text" in s or "email" in s) else in_p
                async def evaluate(self, js, *a):
                    if ".notice-mask" in js:
                        return False
                    if "vis" in js and "failed" in js:
                        return {"vis": False, "failed": False}
                    return True
            class _Btn:
                def __init__(self, pg): self._pg = pg
                async def get_attribute(self, k): return "content-but"
                async def click(self, **kw):
                    click_timeouts.append(kw.get("timeout"))
                    self._pg.clicks += 1
                    events.append(("btn_click", self._pg.clicks))
                    if self._pg.clicks == 1:
                        raise TimeoutError("click timeout on background tab")
                    class _Req:
                        method = "POST"; url = "https://accountmtapi.mobilelegends.com/"; post_data = '{"op":"new_login_pwd"}'
                    class _Rsp:
                        status = 200; url = _Req.url; request = _Req()
                        async def text(self): return '{"code":1086}'
                    for fn in list(self._pg.listeners.get("request", [])):
                        fn(_Req())
                    for fn in list(self._pg.listeners.get("response", [])):
                        await fn(_Rsp())
            pg = _Pg()
            k, r = await obv.do_login_via_browser(pg, None, "u@m.com", "Pass1234!", wid=0, bring_front=True, fill_lock=_asyncio.Lock())
            assert k == "OTP"
            assert events[0] == "bring_to_front"
            assert events.count("bring_to_front") == 2
            assert click_timeouts == [2500, 2500]
        finally:
            obv._USING_PATCHRIGHT = saved_pr
    _asyncio.run(_run_bring_front())


def test_on_resp_http200_body_timeout_and_shared_cdp_context_bridge(monkeypatch):
    import asyncio as _asyncio
    import time as _time
    import old_browser_vpn as obv

    # (a) on_resp() wraps HTTP 200 resp.text() with 5s timeout instead of hanging forever
    async def _run_resp_timeout():
        saved_pr = obv._USING_PATCHRIGHT
        obv._USING_PATCHRIGHT = True
        orig_wf = _asyncio.wait_for
        seen_5s = []
        async def _cap_wf(coro, timeout=None):
            if timeout == 5.0:
                seen_5s.append(timeout)
                return await orig_wf(coro, timeout=0.05)
            return await orig_wf(coro, timeout=timeout)
        monkeypatch.setattr(obv.asyncio, "wait_for", _cap_wf)
        monkeypatch.setattr(obv._PERF, "adaptive_wait_s", lambda _s: 0.2)
        try:
            class _Inp:
                def __init__(self, v): self._v = v
                async def evaluate(self, *a): return None
                async def input_value(self): return self._v
            in_e, in_p = _Inp("u@m.com"), _Inp("Pass1234!")
            class _Kb:
                async def insert_text(self, t): pass
            class _Pg:
                url = obv.LOGIN_PAGE
                _obv_warmed = True
                keyboard = _Kb()
                def __init__(self): self.listeners = {}
                def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
                def remove_listener(self, ev, fn):
                    if fn in self.listeners.get(ev, []):
                        self.listeners[ev].remove(fn)
                async def wait_for_selector(self, *a, **kw): return None
                async def query_selector_all(self, s): return [in_e, in_p]
                async def query_selector(self, s):
                    if ".content-but" in s: return _Btn(self)
                    return in_e if ("text" in s or "email" in s) else in_p
                async def evaluate(self, js, *a):
                    if "vis" in js and "failed" in js: return {"vis": False, "failed": False}
                    return False
            class _Btn:
                def __init__(self, pg): self._pg = pg
                async def get_attribute(self, k): return "content-but"
                async def click(self, **kw):
                    class _Req:
                        method = "POST"; url = "https://accountmtapi.mobilelegends.com/"; post_data = '{"op":"new_login_pwd"}'
                    class _HungResp:
                        status = 200; url = _Req.url; request = _Req()
                        async def text(self):
                            await _asyncio.sleep(30.0)
                            return '{"code":0}'
                    for fn in list(self._pg.listeners.get("request", [])):
                        fn(_Req())
                    _asyncio.create_task(self._emit_hung(_HungResp()))
                async def _emit_hung(self, r):
                    for fn in list(self._pg.listeners.get("response", [])):
                        await fn(r)
            t0 = _time.monotonic()
            k, r = await obv.do_login_via_browser(_Pg(), None, "u@m.com", "Pass1234!", wid=0)
            assert (_time.monotonic() - t0) < 2.0
            assert seen_5s == [5.0]
            assert k == "ERR" and r.get("message") == "timeout_waiting_response"
        finally:
            obv._USING_PATCHRIGHT = saved_pr
    _asyncio.run(_run_resp_timeout())

    # (c) _pr_fill_and_submit dismisses .notice-mask overlay if btn.click fails and retries btn.click cleanly
    async def _run_notice_mask():
        saved_pr = obv._USING_PATCHRIGHT
        obv._USING_PATCHRIGHT = True
        try:
            notice_state = {"mask": False, "dismiss_calls": 0, "clicks": 0, "bring_front": 0}
            class _Inp:
                def __init__(self, v): self._v = v
                async def evaluate(self, *a): return None
                async def input_value(self): return self._v
            in_e, in_p = _Inp("u@m.com"), _Inp("Pass1234!")
            class _Kb:
                async def insert_text(self, t): pass
            class _Pg:
                url = obv.LOGIN_PAGE
                _obv_warmed = True
                keyboard = _Kb()
                def __init__(self): self.listeners = {}
                def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
                def remove_listener(self, ev, fn):
                    if fn in self.listeners.get(ev, []):
                        self.listeners[ev].remove(fn)
                async def bring_to_front(self):
                    notice_state["bring_front"] += 1
                async def wait_for_selector(self, *a, **kw): return None
                async def query_selector_all(self, s): return [in_e, in_p]
                async def query_selector(self, s):
                    if ".content-but" in s: return _Btn(self)
                    return in_e if ("text" in s or "email" in s) else in_p
                async def evaluate(self, js, *a):
                    if ".notice-mask" in js:
                        notice_state["dismiss_calls"] += 1
                        if notice_state["mask"]:
                            notice_state["mask"] = False
                            return True
                        return False
                    if "vis" in js and "failed" in js:
                        return {"vis": False, "failed": False}
                    return False
            class _Btn:
                def __init__(self, pg): self._pg = pg
                async def get_attribute(self, k): return "content-but"
                async def click(self, **kw):
                    notice_state["clicks"] += 1
                    if notice_state["clicks"] == 1:
                        notice_state["mask"] = True  # simulate popup appearing right after pre-check
                        raise TimeoutError("click intercepted by .notice-mask")
                    class _Req:
                        method = "POST"; url = "https://accountmtapi.mobilelegends.com/"; post_data = '{"op":"new_login_pwd"}'
                    class _Rsp:
                        status = 200; url = _Req.url; request = _Req()
                        async def text(self): return '{"code":1086}'
                    for fn in list(self._pg.listeners.get("request", [])):
                        fn(_Req())
                    for fn in list(self._pg.listeners.get("response", [])):
                        await fn(_Rsp())
            k, _ = await obv.do_login_via_browser(_Pg(), None, "u@m.com", "Pass1234!", wid=0, bring_front=True, fill_lock=_asyncio.Lock())
            assert k == "OTP"
            assert notice_state["dismiss_calls"] == 2
            assert notice_state["clicks"] == 2
            assert notice_state["bring_front"] == 1
        finally:
            obv._USING_PATCHRIGHT = saved_pr
    _asyncio.run(_run_notice_mask())

    # (b) Shared Chrome CDP (cdp_per_worker=False) bridges proxy via _open_cdp_proxy_bridge before b.new_context()
    saved_pb = obv._PROXY_BRIDGE
    obv._PROXY_BRIDGE = None
    ctx_proxy_seen = []
    class _SharedPage:
        url = obv.LOGIN_PAGE
        def set_default_timeout(self, ms): pass
        async def goto(self, *a, **kw): return None
        async def wait_for_selector(self, *a, **kw): return None
        async def evaluate(self, js, *a):
            if "vis" in js and "failed" in js:
                return {"vis": False, "failed": False}
            return 'input[type="password"]' in js
        async def unroute_all(self, **kw): pass
        async def close(self): pass
        def is_closed(self): return False
    class _SharedCtx:
        pages = []
        async def new_page(self): return _SharedPage()
        async def unroute_all(self, **kw): pass
        async def close(self): pass
    class _SharedCdpBrowser:
        def is_connected(self): return True
        async def new_context(self, **kw):
            ctx_proxy_seen.append(kw.get("proxy"))
            return _SharedCtx()
    shared_b = _SharedCdpBrowser()
    monkeypatch.setattr(obv, "PROXY_ENABLED", True)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT_LINUX", False)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", True)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    obv._BROWSER_META[shared_b] = (12345, None)
    obv._LAUNCHED_BROWSERS.discard(shared_b)
    async def _fake_rot(u, s, session_id=""):
        return {"user": f"{u}-s1", "region": "sg"}
    monkeypatch.setattr(obv, "rotated_user_async", _fake_rot)
    async def _done_login(*a, **kw):
        return "INVALID", {"code": 1001, "message": "Error_PasswdError"}
    monkeypatch.setattr(obv, "do_login_via_browser", _done_login)
    monkeypatch.setattr(obv, "handle_result", lambda *a, **kw: _asyncio.sleep(0, result=None))
    monkeypatch.setattr(obv, "print_progress", lambda: None)
    class _Q(_asyncio.Queue):
        pending = 1
        def task_done(self):
            super().task_done()
            self.pending = max(0, self.pending - 1)
    try:
        async def _run_shared():
            q = _Q()
            await q.put(("u@m.com", "Pass1234!"))
            px = {"server": "http://127.0.0.1:59999", "username": "usr", "password": "pwd"}
            await obv.run_worker(0, [], q, shared_b, None, base_proxy_info=px, proxy_pool=[px], tabs_per_ctx=1, shared_browser=True, cdp_non_incognito=False)
        _asyncio.run(_run_shared())
        assert len(ctx_proxy_seen) == 1
        assert isinstance(ctx_proxy_seen[0], dict)
        assert set(ctx_proxy_seen[0].keys()) == {"server"}
        assert ctx_proxy_seen[0]["server"].startswith("http://127.0.0.1:")
        assert ctx_proxy_seen[0]["server"] != "http://127.0.0.1:59999"
        assert obv._PROXY_BRIDGE is not None and len(obv._PROXY_BRIDGE._slots) == 0
    finally:
        obv._BROWSER_META.pop(shared_b, None)
        if obv._PROXY_BRIDGE is not None:
            _asyncio.run(obv._PROXY_BRIDGE.stop())
        obv._PROXY_BRIDGE = saved_pb


def test_linux_vps_optimizations_and_single_proxy_rotate(monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    # 1. _calc_browser_count gives w<=4 Linux workers 1 Chrome each when RAM fits, keeping Windows & no_swap=True guards
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    monkeypatch.setitem(obv._PLAT, "is_android", False)
    monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
    assert obv._calc_browser_count(3, 4000.0) == 3
    assert obv._calc_browser_count(12, 5200.0, no_swap=True) == 4
    monkeypatch.setitem(obv._PLAT, "is_win", True)
    assert obv._calc_browser_count(3, 4000.0) == 1

    # 2. Linux _attach_page leaves fonts unblocked unless UFASPROXY_CDP_BLOCK_FONTS=1, and boot time is excluded from 'proxy' stall
    monkeypatch.setitem(obv._PLAT, "is_win", False)
    monkeypatch.delenv("UFASPROXY_CDP_BLOCK_FONTS", raising=False)
    monkeypatch.setattr(obv, "PROXY_ENABLED", False)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT_LINUX", False)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", True)
    monkeypatch.setattr(obv, "TRACK_BYTES", False)
    monkeypatch.setattr(obv, "print_progress", lambda: None)
    monkeypatch.setattr(obv, "handle_result", lambda *a, **kw: _asyncio.sleep(0, result=None))
    monkeypatch.setattr(obv, "_close_cdp_browser", lambda *a, **kw: _asyncio.sleep(0, result=None))
    async def _done_login(*a, **kw):
        return "INVALID", {"code": 1001, "message": "Error_PasswdError"}
    monkeypatch.setattr(obv, "do_login_via_browser", _done_login)

    cdp_cmds = []
    class _Sess:
        async def send(self, m, params=None):
            cdp_cmds.append((m, params))
    class _Pg:
        url = obv.LOGIN_PAGE
        def set_default_timeout(self, ms): pass
        async def goto(self, *a, **kw): return None
        async def evaluate(self, js, *a):
            if "vis" in js and "failed" in js:
                return {"vis": False, "failed": False}
            return 'input[type="password"]' in js
        async def unroute_all(self, **kw): pass
        async def close(self): pass
        def is_closed(self): return False
    class _Ctx:
        pages = [_Pg()]
        async def new_cdp_session(self, p): return _Sess()
        async def unroute_all(self, **kw): pass
        async def close(self): pass
    class _CdpB:
        contexts = [_Ctx()]
        def is_connected(self): return True

    import time as _time
    _orig_mono = _time.monotonic
    _boot_off = [0.0]
    monkeypatch.setattr(obv.time, "monotonic", lambda: _orig_mono() + _boot_off[0])
    async def _slow_boot_launch(**kw):
        _boot_off[0] += 6.5  # >4s Chrome+Xvfb boot must NOT count as 'proxy' stall
        return _CdpB()
    monkeypatch.setattr(obv, "launch_browser_smart", _slow_boot_launch)
    class _Q(_asyncio.Queue):
        pending = 1
        def task_done(self):
            super().task_done()
            self.pending = max(0, self.pending - 1)
    obv._PERF.reset()
    try:
        async def _run_boot():
            q = _Q()
            await q.put(("u@m.com", "Pass1234!"))
            await obv.run_worker(0, [], q, None, None, tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True)
        _asyncio.run(_run_boot())
        assert not any(m == "Network.setBlockedURLs" for m, _p in cdp_cmds)
        assert obv._PERF.totals["proxy"] == 0.0
    finally:
        obv._PERF.reset()

    # 3. _smart_rotate_proxy_pool rotates only worst non-metered proxy and only recycles browsers when <=1 pool slot
    rot_seen = []
    monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda px, force=False, reason="": rot_seen.append((px["server"], reason)))
    p_di = {"server": "socks5://127.0.0.1:1081", "username": "di_u", "password": "p"}
    p_ok = {"server": "socks5://10.200.1.2:1080"}
    p_bad = {"server": "socks5://10.200.2.2:1080"}
    monkeypatch.setattr(obv, "_is_metered_slot_url", lambda px: (px or {}).get("username") == "di_u")
    obv._PROXY_FAILS.clear()
    obv._PROXY_FAILS[obv._proxy_key(p_ok)] = 1
    obv._PROXY_FAILS[obv._proxy_key(p_bad)] = 7
    slots = [{"state": {"force_recycle": False}}, {"state": {"force_recycle": False}}]
    obv._smart_rotate_proxy_pool([p_di, p_ok, p_bad], slots, reason="smart_slow")
    assert rot_seen == [("socks5://10.200.2.2:1080", "smart_slow")]
    assert all(not sl["state"]["force_recycle"] for sl in slots)
    rot_seen.clear()
    obv._smart_rotate_proxy_pool([p_ok], slots, reason="smart_slow")
    assert rot_seen == [("socks5://10.200.1.2:1080", "smart_slow")]
    assert all(sl["state"]["force_recycle"] for sl in slots)
    rot_seen.clear()
    # Skip cascading rotation when any slot is already rotating or all candidates are in cooldown
    obv._VPNPOOL_CFG["rotating"].add(obv._proxy_key(p_ok))
    try:
        assert obv._smart_rotate_proxy_pool([p_ok, p_bad], slots, reason="smart_slow") is False
        assert rot_seen == []
    finally:
        obv._VPNPOOL_CFG["rotating"].discard(obv._proxy_key(p_ok))
    obv._PROXY_FAILS.clear()
    obv._SMART_ROT_TS.clear()
    obv._PROXY_FAILS[obv._proxy_key(p_ok)] = 0
    obv._PROXY_FAILS[obv._proxy_key(p_bad)] = 0
    assert obv._smart_rotate_proxy_pool([p_ok, p_bad], slots, reason="rr") is True
    assert obv._smart_rotate_proxy_pool([p_ok, p_bad], slots, reason="rr") is True
    assert rot_seen == [("socks5://10.200.1.2:1080", "rr"), ("socks5://10.200.2.2:1080", "rr")]
    obv._PROXY_FAILS.clear()
    obv._SMART_ROT_TS.clear()

    # 4. _solve_waf_impl dismisses .notice-mask before slider check when _USING_PATCHRIGHT is True
    evals = []
    class _NoticePage:
        async def evaluate(self, js, *a):
            evals.append(js)
            if ".notice-mask" in js:
                return True
            return {"vis": False, "failed": False}
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    assert _asyncio.run(obv._solve_waf_impl(_NoticePage(), None)) is True
    assert len(evals) >= 2 and ".notice-mask" in evals[0]

    # 5. Hung do_login_via_browser hits 75s watchdog -> respawns browser context without falsely rotating healthy proxy
    orig_wait_for = obv.asyncio.wait_for
    tmo_calls = [0]
    async def _fast_75s_tmo(coro, timeout=None, **kw):
        if timeout == 75.0 and tmo_calls[0] == 0:
            tmo_calls[0] += 1
            try:
                coro.close()
            except Exception:
                pass
            raise _asyncio.TimeoutError()
        return await orig_wait_for(coro, timeout=timeout, **kw)
    monkeypatch.setattr(obv.asyncio, "wait_for", _fast_75s_tmo)
    rot_seen2 = []
    monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda px, force=False, reason="": rot_seen2.append(reason))
    ctx_cnt = [0]
    class _HCtx:
        pages = [_Pg()]
        async def add_init_script(self, js): pass
        async def new_cdp_session(self, p): return _Sess()
        async def new_page(self): return _Pg()
        async def unroute_all(self, **kw): pass
        async def close(self): pass
    class _HB:
        contexts = [_HCtx()]
        def is_connected(self): return True
    async def _hb_launch(**kw):
        ctx_cnt[0] += 1
        return _HB()
    monkeypatch.setattr(obv, "launch_browser_smart", _hb_launch)
    calls_h = [0]
    async def _hung_then_ok(p, ctx, u, pw, wid, **kw):
        calls_h[0] += 1
        return "INVALID", {"code": 1001, "message": "Error_PasswdError"}
    monkeypatch.setattr(obv, "do_login_via_browser", _hung_then_ok)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", True)
    monkeypatch.setattr(obv, "PROXY_ENABLED", True)
    class _HQ2(_asyncio.Queue):
        pending = 1
        def task_done(self):
            super().task_done()
            self.pending = max(0, self.pending - 1)
    hq = _HQ2()
    hq.put_nowait(("huser", "hpw1"))
    p_h = {"server": "http://10.0.0.1:20001"}
    obv._PROXY_FAILS.clear()
    _asyncio.run(obv.run_worker(0, [], hq, None, None, base_proxy_info=p_h, proxy_pool=[p_h, {"server": "http://10.0.0.1:20002"}], tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True))
    assert tmo_calls[0] == 1 and calls_h[0] == 1 and ctx_cnt[0] == 2 and rot_seen2 == []


def test_smart_rotate_idle_first_and_late_slider_early_catch(monkeypatch):
    """_smart_rotate_proxy_pool prefers idle spare on fail tie; late DOM slider breaks wait early without proxy stall."""
    rot_idle = []
    monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda px, force=False, reason="": rot_idle.append(px["server"]))
    monkeypatch.setitem(obv._VPNPOOL_CFG, "rotating", set())
    monkeypatch.setitem(obv._VPNPOOL_CFG, "cooldown", {})
    p_busy = {"server": "http://10.0.0.1:20001"}
    p_idle = {"server": "http://10.0.0.1:20004"}
    obv._PROXY_FAILS.clear()
    obv._PROXY_LOAD.clear()
    obv._SMART_ROT_TS.clear()
    obv._PROXY_LOAD[obv._proxy_key(p_busy)] = 1
    assert obv._smart_rotate_proxy_pool([p_busy, p_idle], [], reason="smart_waf") is True
    assert rot_idle == ["http://10.0.0.1:20004"]

    import time as _time, asyncio as _asyncio
    class _LateSliderPage:
        def __init__(self):
            self._handlers = {}
            self._t0 = _time.monotonic()
            self._solved = False
            self.mouse = None
        def on(self, ev, fn):
            self._handlers.setdefault(ev, []).append(fn)
        def remove_listener(self, ev, fn):
            if ev in self._handlers and fn in self._handlers[ev]:
                self._handlers[ev].remove(fn)
        async def evaluate(self, js, arg=None):
            if "__obv_sub_hook" in js or "input" in js:
                return None
            if "vis" in js and "left" in js:
                if not self._solved and (_time.monotonic() - self._t0) >= 1.75:
                    return {"vis": True, "failed": False, "rect": {"x": 100, "y": 200, "w": 40, "h": 40}, "dist": 260, "txt": ""}
                return {"vis": False, "failed": False}
            return False
        async def query_selector(self, sel):
            class _Btn:
                async def click(self): pass
            return _Btn()
        async def fill(self, *a, **kw): pass
        async def click(self, *a, **kw): pass
        async def wait_for_selector(self, *a, **kw): return None

    saved_pr = obv._USING_PATCHRIGHT
    saved_sp = obv._USING_STEALTH_PATCH
    obv._USING_PATCHRIGHT = False
    obv._USING_STEALTH_PATCH = False
    obv._PERF.reset()
    async def _late_solve(page, ctx, **kw):
        page._solved = True
        return True
    monkeypatch.setattr(obv, "solve_waf", _late_solve)
    try:
        pg = _LateSliderPage()
        # Fake 1.5s already elapsed before slider pops by returning SLIDER on poll; should exit way below 5s and log 0 proxy stall.
        kind, info = _asyncio.run(obv.do_login_via_browser(pg, None, "u1", "Pass1234!", 0))
        assert obv._PERF.totals["proxy"] == 0.0, obv._PERF.totals
        assert kind == "WAF" or info  # slider solved path entered without 5s blind proxy stall
    finally:
        obv._USING_PATCHRIGHT = saved_pr
        obv._USING_STEALTH_PATCH = saved_sp
        obv._PROXY_LOAD.clear()

    # Single waf_challenge_unsolved on fresh CDP context (ctx_accts==0) refreshes in place without rotating slot or killing browser
    rot_cdp = []
    launch_cnt = [0]
    monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda px, force=False, reason="": rot_cdp.append((px["server"], reason)))
    monkeypatch.setattr(obv, "PROXY_ENABLED", True)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
    monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", True)
    class _CPg:
        url = obv.LOGIN_PAGE
        def set_default_timeout(self, ms): pass
        async def goto(self, *a, **kw): return None
        async def reload(self, *a, **kw): return None
        async def evaluate(self, js, *a): return 'input[type="password"]' in js
        async def unroute_all(self, **kw): pass
        async def close(self): pass
        def is_closed(self): return False
    class _CCtx:
        pages = [_CPg()]
        async def new_page(self): return _CPg()
        async def new_cdp_session(self, p):
            class _S:
                async def send(self, *a, **kw): return None
            return _S()
        async def clear_cookies(self): pass
        async def unroute_all(self, **kw): pass
        async def close(self): pass
    class _CB:
        contexts = [_CCtx()]
        def is_connected(self): return True
    async def _cdp_launch(**kw):
        launch_cnt[0] += 1
        return _CB()
    monkeypatch.setattr(obv, "launch_browser_smart", _cdp_launch)
    seq_c = iter([("WAF", {"message": "waf_challenge_unsolved"}), ("INVALID", {"code": 1001, "message": "Error_PasswdError"})])
    async def _cdp_login(*a, **kw): return next(seq_c)
    monkeypatch.setattr(obv, "do_login_via_browser", _cdp_login)
    class _CQ(_asyncio.Queue):
        pending = 1
        def task_done(self):
            super().task_done()
            self.pending = max(0, self.pending - 1)
    cq = _CQ()
    cq.put_nowait(("cuser", "cpw1"))
    obv._PROXY_FAILS.clear()
    obv._PROXY_WAF_STREAK.clear()
    _asyncio.run(obv.run_worker(0, [], cq, None, None, base_proxy_info=p_busy, proxy_pool=[p_busy, p_idle], tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True))
    assert launch_cnt[0] == 1 and rot_cdp == []

    # Desktop Linux CDP _human_drag uses page.mouse Bezier (not Input.dispatchTouchEvent); Android non-Patchright keeps touch
    touch_evs = []
    mouse_evs = []
    class _TCdp:
        async def send(self, m, params=None):
            if m == "Input.dispatchTouchEvent":
                touch_evs.append(params.get("type"))
    class _TCtx:
        async def new_cdp_session(self, pg): return _TCdp()
    class _TMouse:
        async def move(self, x, y): mouse_evs.append("move")
        async def down(self): mouse_evs.append("down")
        async def up(self): mouse_evs.append("up")
    class _TPg:
        mouse = _TMouse()
    saved_plat = (obv._PLAT.get("is_win"), obv._PLAT.get("is_android"), obv._PLAT.get("is_termux_native"))
    saved_pr_m = obv._USING_PATCHRIGHT
    try:
        obv._PLAT["is_win"] = False
        obv._PLAT["is_android"] = False
        obv._PLAT["is_termux_native"] = False
        obv._USING_PATCHRIGHT = True
        assert _asyncio.run(obv._human_drag(_TPg(), _TCtx(), 120.0, 260.0, 240.0)) is True
        assert touch_evs == [] and mouse_evs[0] == "move" and "down" in mouse_evs and mouse_evs[-1] == "up"
        obv._PLAT["is_android"] = True
        obv._USING_PATCHRIGHT = False
        monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", False)
        assert _asyncio.run(obv._human_drag(_TPg(), _TCtx(), 120.0, 260.0, 240.0)) is True
        assert touch_evs[0] == "touchStart" and touch_evs[-1] == "touchEnd"
    finally:
        obv._USING_PATCHRIGHT = saved_pr_m
        obv._PLAT["is_win"], obv._PLAT["is_android"], obv._PLAT["is_termux_native"] = saved_plat

    # SmartController must not trigger ROTATE_VPN on WAF stall when actual WAF/TMO failure rate is healthy (<25%)
    sc_ok = obv.SmartController()
    sc_ok.reset(now_t=100.0)
    sc_ok.configure_workers(min_w=2, start_w=3, max_w=3, auto_scale=False, now_t=100.0)
    for j in range(25):
        sc_ok.mark_check(now_t=100.0 + j * 0.7)
        sc_ok.on_outcome("OK", resp_dt=1.5, now_t=100.0 + j * 0.7)
    sc_ok.evaluate(now_t=120.0)
    sc_ok.record_stall("waf", 18.0, now_t=145.0)
    sc_ok.evaluate(now_t=148.0)
    assert sc_ok.should_auto_heal(now_t=162.0)[0] is True
    assert sc_ok.decide_action(avail_mb=3000.0, can_rotate_vpn=True, ctx_age=50, is_recycling=False, now_t=162.0)[0] == "NONE"

    # _LocalMeteringProxy.refresh_upstream redirects matching bridge slots + closes stale writers; _DISMISS_NOTICE_JS removes mask
    assert "m.remove()" in obv._DISMISS_NOTICE_JS and "else m.remove()" not in obv._DISMISS_NOTICE_JS
    pb = obv._LocalMeteringProxy(enforce_allowlist=False, allow_cdn_direct=False, track_stats=False)
    pb.register_slot("http://uold:pw@10.0.0.9:20002")
    su = next(iter(pb._slots))
    closed_w = []
    class _W:
        def close(self): closed_w.append(True)
    pb._slot_writers[su].add(_W())
    assert pb.refresh_upstream("http://10.0.0.9:20002", "uold", "http://unew:pw@10.0.0.9:20002") == 1
    assert closed_w == [True] and pb._slots[su]["user"] == "unew"

    # Consecutive timeout_waiting_response across distinct combos (FIFO queue) escalates to proxy rotation via ctx_err_streak >= 3
    sw_cnt = [0]
    clear_cnt = [0]
    class _ELaunchCtx:
        pages = [_CPg()]
        async def new_page(self): return _CPg()
        async def new_cdp_session(self, p):
            class _S:
                async def send(self, *a, **kw): return None
            return _S()
        async def clear_cookies(self):
            clear_cnt[0] += 1
        async def unroute_all(self, **kw): pass
        async def close(self): pass
    class _EB:
        contexts = [_ELaunchCtx()]
        def is_connected(self): return True
    async def _e_launch(**kw):
        sw_cnt[0] += 1
        return _EB()
    monkeypatch.setattr(obv, "launch_browser_smart", _e_launch)
    monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda *a, **kw: None)
    monkeypatch.setattr(obv, "PROXY_ENABLED", True)
    class _EQ(_asyncio.Queue):
        pending = 4
        def task_done(self):
            super().task_done()
            self.pending = max(0, self.pending - 1)
    eq = _EQ()
    for _i in range(4):
        eq.put_nowait((f"euser{_i}", "epw1"))
    # Stop once ctx_err_streak >= 3 triggers proxy rotation (via hotswap clear_cookies or browser relaunch)
    async def _stop_after_swap(p, ctx, u, pw, wid, **kw):
        if sw_cnt[0] >= 2 or clear_cnt[0] >= 1:
            while not eq.empty():
                try:
                    eq.get_nowait()
                    eq.task_done()
                except Exception:
                    break
            return "INVALID", {"code": 1001, "message": "Error_PasswdError"}
        return "ERR", {"message": "timeout_waiting_response"}
    monkeypatch.setattr(obv, "do_login_via_browser", _stop_after_swap)
    obv._PROXY_FAILS.clear()
    try:
        _asyncio.run(obv.run_worker(0, [], eq, None, None, base_proxy_info=p_busy, proxy_pool=[p_busy, p_idle], tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True))
        assert clear_cnt[0] >= 1 and sw_cnt[0] == 1
    finally:
        if obv._PROXY_BRIDGE is not None:
            _asyncio.run(obv._PROXY_BRIDGE.stop())
            obv._PROXY_BRIDGE = None


def test_waf_hardening_born_chk_linux_cap_and_bridge_hotswap(monkeypatch):
    import asyncio as _asyncio
    import old_browser_vpn as obv

    # 1. _calc_auto_safe_cap caps non-Win <=4 vCPU Linux to 3 workers while keeping >=8 vCPU and Win uncapped
    saved_plat = (obv._PLAT.get("is_win"), obv._PLAT.get("is_android"))
    try:
        obv._PLAT["is_win"] = False
        obv._PLAT["is_android"] = False
        assert obv._calc_auto_safe_cap(4.0, 7000.0, 80.0, steal_pct=0.0, no_swap=True) == 3
        assert obv._calc_auto_safe_cap(8.0, 14000.0, 80.0, steal_pct=0.0, no_swap=True) > 3
        obv._PLAT["is_win"] = True
        assert obv._calc_auto_safe_cap(4.0, 7000.0, 80.0, steal_pct=0.0, no_swap=False) > 3
    finally:
        obv._PLAT["is_win"], obv._PLAT["is_android"] = saved_plat

    # 2. _solve_waf_impl refreshes immediately when st0['failed'] is True without spinning 35 mount waits
    class _FailRefPage:
        def __init__(self):
            self.listeners = {}
            self.refreshed = False
            self.box_calls = 0
            self.mouse = None
        def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
        def remove_listener(self, ev, fn):
            if fn in self.listeners.get(ev, []):
                self.listeners[ev].remove(fn)
        async def evaluate(self, js, *a):
            if "vis" in js and "failed" in js:
                return {"vis": True, "failed": not self.refreshed}
            if "aliyunCaptcha-sliding-refresh" in js:
                self.refreshed = True
                return None
            if "rawMt" in js:
                self.box_calls += 1
                return {"x": 480.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0} if self.refreshed else None
            return None

    async def _fast_sleep(_s): return None
    monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)
    monkeypatch.setattr(obv, "_USING_PATCHRIGHT", False)
    monkeypatch.setattr(obv, "print_progress", lambda: None)
    saved_ws = obv.stats["waf_solved"]
    try:
        fp = _FailRefPage()
        async def _ok_d(*a, **kw):
            fp.refreshed = True
            return True
        monkeypatch.setattr(obv, "_human_drag", _ok_d)
        # On 1st box check inside _try_refresh_slider, refreshed_box returns box and solve succeeds
        async def _eval_after(js, *a):
            if "vis" in js and "failed" in js:
                return {"vis": False, "failed": False} if fp.box_calls >= 2 else {"vis": True, "failed": not fp.refreshed}
            if "aliyunCaptcha-sliding-refresh" in js:
                fp.refreshed = True
                return None
            if "rawMt" in js:
                fp.box_calls += 1
                return {"x": 480.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0} if fp.refreshed else None
            return None
        fp.evaluate = _eval_after
        assert _asyncio.run(obv._solve_waf_impl(fp, None)) is True
        assert fp.refreshed is True and fp.box_calls <= 3
    finally:
        obv.stats["waf_solved"] = saved_ws

    # 3. SmartController ROTATE_VPN uses 75s cooldown (after first heal), >=16 outcomes / >=70% WAF, and suppresses >=0.30/s
    sc = obv.SmartController()
    sc.reset(now_t=10.0)
    sc.configure_workers(min_w=2, start_w=3, max_w=3, auto_scale=False, now_t=10.0)
    sc.last_heal_t = 40.0
    for j in range(16):
        sc.on_outcome("WAF" if j < 12 else "OK", resp_dt=1.5, now_t=80.0 + j * 0.5)
    assert sc.decide_action(avail_mb=3000.0, can_rotate_vpn=True, ctx_age=50, is_recycling=False, now_t=95.0)[0] == "NONE"  # <75s since last_heal_t
    assert sc.decide_action(avail_mb=3000.0, can_rotate_vpn=True, ctx_age=50, is_recycling=False, now_t=116.0)[0] == "ROTATE_VPN"

    # 4. cdp_per_worker updates browser_state['born_chk'] on launch so ctx_age does not loop RECYCLE_BROWSER after 900 checks
    saved_pb = obv._PROXY_BRIDGE
    obv._PROXY_BRIDGE = None
    saved_px = obv.PROXY_ENABLED
    saved_pr = obv._USING_PATCHRIGHT
    saved_sp = obv._USING_STEALTH_PATCH
    saved_checked = obv.stats["checked"]
    try:
        obv.PROXY_ENABLED = True
        obv._USING_PATCHRIGHT = True
        obv._USING_STEALTH_PATCH = True
        obv.stats["checked"] = 950
        class _BPg:
            url = obv.LOGIN_PAGE
            def set_default_timeout(self, ms): pass
            async def goto(self, *a, **kw): return None
            async def evaluate(self, js, *a):
                if "vis" in js and "failed" in js: return {"vis": False, "failed": False}
                return 'input[type="password"]' in js
            async def unroute_all(self, **kw): pass
            async def close(self): pass
            def is_closed(self): return False
        class _BCtx:
            pages = [_BPg()]
            async def new_cdp_session(self, p):
                class _S:
                    async def send(self, *a, **kw): return None
                return _S()
            async def clear_cookies(self): pass
            async def unroute_all(self, **kw): pass
            async def close(self): pass
        class _BB:
            contexts = [_BCtx()]
            def is_connected(self): return True
        launch_n = [0]
        async def _b_launch(**kw):
            launch_n[0] += 1
            return _BB()
        monkeypatch.setattr(obv, "launch_browser_smart", _b_launch)
        monkeypatch.setattr(obv, "_close_cdp_browser", lambda *a, **kw: _asyncio.sleep(0, result=None))
        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda *a, **kw: None)
        monkeypatch.setattr(obv, "handle_result", lambda *a, **kw: _asyncio.sleep(0, result=None))
        monkeypatch.setattr(obv, "print_progress", lambda: None)
        # 2 consecutive waf_ip_blocked? No: periodic_rotate at 250 or ctx_err_streak=3 hotswaps via _PROXY_BRIDGE without relaunching
        calls_b = [0]
        async def _b_login(*a, **kw):
            calls_b[0] += 1
            if calls_b[0] <= 3:
                return ("ERR", {"message": "timeout_waiting_response"})
            return ("INVALID", {"code": 1001, "message": "Error_PasswdError"})
        monkeypatch.setattr(obv, "do_login_via_browser", _b_login)
        b_state = {"born_ctx": 0, "born_chk": 0, "force_recycle": False, "active": 0, "recycling": False, "gate": _asyncio.Event(), "zero_evt": _asyncio.Event()}
        b_state["gate"].set()
        b_state["zero_evt"].set()
        class _BQ(_asyncio.Queue):
            pending = 4
            def task_done(self):
                super().task_done()
                self.pending = max(0, self.pending - 1)
        bq = _BQ()
        for bi in range(4):
            bq.put_nowait((f"bu{bi}", "bp1"))
        p_b1 = {"server": "http://10.0.0.1:20001"}
        p_b2 = {"server": "http://10.0.0.1:20002"}
        obv._PROXY_FAILS.clear()
        _asyncio.run(obv.run_worker(0, [], bq, None, None, base_proxy_info=p_b1, proxy_pool=[p_b1, p_b2], browser_state=b_state, tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True))
        assert b_state["born_chk"] >= 950
        assert launch_n[0] == 1  # ctx_err_streak=3 rotated proxy slot via _PROXY_BRIDGE hotswap without killing Chrome
    finally:
        obv.stats["checked"] = saved_checked
        obv.PROXY_ENABLED = saved_px
        obv._USING_PATCHRIGHT = saved_pr
        obv._USING_STEALTH_PATCH = saved_sp
        if obv._PROXY_BRIDGE is not None:
            _asyncio.run(obv._PROXY_BRIDGE.stop())
        obv._PROXY_BRIDGE = saved_pb


def test_f011_fast_abort_hotswap_cdp_clear_and_4vcpu_single_tab(monkeypatch):
    import asyncio as _asyncio
    import types as _types
    import old_browser_vpn as obv

    saved_pr = obv._USING_PATCHRIGHT
    saved_sp = obv._USING_STEALTH_PATCH
    saved_px = obv.PROXY_ENABLED
    saved_pb = obv._PROXY_BRIDGE
    saved_waf_solved = obv.stats.get("waf_solved", 0)
    saved_cfg = {k: (v.copy() if isinstance(v, (dict, set, list)) else v) for k, v in obv._VPNPOOL_CFG.items()}
    saved_fails = dict(obv._PROXY_FAILS)
    saved_streak = dict(obv._PROXY_WAF_STREAK)

    try:
        obv._USING_PATCHRIGHT = True
        obv._USING_STEALTH_PATCH = True
        monkeypatch.setattr(obv, "print_progress", lambda: None)

        # 1. _solve_waf_impl aborts 13s dead poll when knob lands >12px short of target with no ver_req_evt
        class _ShortDragPage:
            def __init__(self):
                self.listeners = {}
                self.drag_n = 0
            def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
            def remove_listener(self, ev, fn):
                if fn in self.listeners.get(ev, []):
                    self.listeners[ev].remove(fn)
            async def evaluate(self, js, *args):
                if "rawMt" in js:
                    # 732 is 28px short of tx+mt (480+280=760), yet x-tx=252 >= 15
                    return {"x": 732.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0}
                if "vis" in js and "failed" in js:
                    return {"vis": True, "failed": False}
                return None

        sp = _ShortDragPage()
        async def _short_drag(*a, **kw):
            sp.drag_n += 1
            return True
        monkeypatch.setattr(obv, "_human_drag", _short_drag)
        _orig_sleep = _asyncio.sleep
        async def _fast_sleep(_s):
            await _orig_sleep(0)
        monkeypatch.setattr(obv.asyncio, "sleep", _fast_sleep)
        assert _asyncio.run(obv._solve_waf_impl(sp, None)) is False
        assert sp.drag_n == 3 and getattr(sp, "_waf_f011", False) is False

        # 2. _solve_waf_impl immediately aborts remaining retries on VerifyCode == 'F011'
        class _F011Page:
            def __init__(self):
                self.listeners = {}
                self.drag_n = 0
            def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
            def remove_listener(self, ev, fn):
                if fn in self.listeners.get(ev, []):
                    self.listeners[ev].remove(fn)
            async def emit(self, ev, arg):
                for fn in list(self.listeners.get(ev, ())):
                    r = fn(arg)
                    if _asyncio.iscoroutine(r):
                        await r
            async def evaluate(self, js, *args):
                if "rawMt" in js:
                    return {"x": 480.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0}
                if "vis" in js and "failed" in js:
                    return {"vis": True, "failed": False}
                return None

        fp = _F011Page()
        async def _f011_text():
            return '{"Result":{"VerifyCode":"F011","VerifyResult":false}}'
        async def _f011_drag(*a, **kw):
            fp.drag_n += 1
            await fp.emit("request", _types.SimpleNamespace(url="https://sg-captcha.alicdn.com/verify.captcha"))
            await fp.emit("response", _types.SimpleNamespace(
                url="https://sg-captcha.alicdn.com/verify.captcha",
                headers={"content-type": "application/json"},
                text=_f011_text,
            ))
            return True
        monkeypatch.setattr(obv, "_human_drag", _f011_drag)
        assert _asyncio.run(obv._solve_waf_impl(fp, None)) is False
        assert fp.drag_n == 1 and fp._waf_f011 is True

        # 3. do_login_via_browser propagates waf_f011 when solve_waf hits F011
        class _PreWafPage:
            url = obv.LOGIN_PAGE
            _waf_f011 = False
            async def wait_for_selector(self, *a, **kw):
                raise TimeoutError("slider blocking form")
            async def evaluate(self, *a, **kw):
                return False
            async def goto(self, *a, **kw):
                return None
            def on(self, *a, **kw): pass
            def remove_listener(self, *a, **kw): pass
        async def _fake_solve_f011(p, *a, **kw):
            p._waf_f011 = True
            return False
        monkeypatch.setattr(obv, "solve_waf", _fake_solve_f011)
        k_f11, r_f11 = _asyncio.run(obv.do_login_via_browser(_PreWafPage(), None, "u_f11", "pw_f11", wid=0))
        assert k_f11 == "WAF" and r_f11.get("waf_f011") is True and r_f11.get("message") == "waf_f011"

        # 4. Hotswap clears CDP origin storage BEFORE about:blank, and F011 triggers rotate?reason=waf_f011 via fast hotswap (no Chrome respawn)
        obv.PROXY_ENABLED = True
        obv._PROXY_BRIDGE = obv._OpenCdpProxyBridge() if hasattr(obv, "_OpenCdpProxyBridge") else obv._LocalMeteringProxy()
        _hs_events = []
        class _HSPage:
            def __init__(self):
                self.url = obv.LOGIN_PAGE
            def set_default_timeout(self, ms): pass
            async def goto(self, url, **kw):
                _hs_events.append(("goto", url))
            async def evaluate(self, js, *a):
                if "localStorage.clear" in js:
                    _hs_events.append(("broken_ls_clear", self.url))
                return 'input[type="password"]' in js
            async def unroute_all(self, **kw): pass
            async def close(self): pass
            def is_closed(self): return False
        class _HSCdp:
            async def send(self, m, params=None):
                _hs_events.append(("cdp", m, (params or {}).get("storageTypes")))
            async def detach(self):
                _hs_events.append(("cdp_detach",))
        class _HSCtx:
            def __init__(self):
                self.pages = [_HSPage()]
            async def new_page(self): return self.pages[0]
            async def new_cdp_session(self, p): return _HSCdp()
            async def clear_cookies(self): _hs_events.append(("clear_cookies",))
            async def unroute_all(self, **kw): pass
            async def close(self): pass
        class _HSBrowser:
            def __init__(self):
                self.contexts = [_HSCtx()]
            def is_connected(self): return True
            async def close(self): pass
        launch_n = [0]
        async def _hs_launch(**kw):
            launch_n[0] += 1
            return _HSBrowser()
        class _StubBridge:
            def open_zero_auth_port(self, px): return 19999, "slot1"
            def update_slot(self, s, u): return True
            def close_zero_auth_port(self, p, remove_slot_user=""): pass
        async def _fake_open_bridge(px):
            return ("http://127.0.0.1:19999", (_StubBridge(), 19999, "slot1"))
        async def _noop_async(*a, **kw):
            return None
        monkeypatch.setattr(obv, "_open_cdp_proxy_bridge", _fake_open_bridge)
        monkeypatch.setattr(obv, "launch_browser_smart", _hs_launch)
        monkeypatch.setattr(obv, "_close_cdp_browser", _noop_async)
        rot_reasons = []
        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda px, force=False, reason="": rot_reasons.append(reason))
        monkeypatch.setattr(obv, "handle_result", _noop_async)
        obv._VPNPOOL_CFG.update({"api_url": "http://10.0.0.1:8080", "api_token": "t", "api_lease_id": "l", "api_lease_dead": False, "dead_proxies": set(), "rotating": set(), "cooldown": {}})
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()

        seq_hs = iter([
            ("ERR", {"message": "timeout_waiting_response"}),
            ("ERR", {"message": "timeout_waiting_response"}),
            ("ERR", {"message": "timeout_waiting_response"}),  # triggers hotswap rotate
            ("WAF", {"message": "waf_f011", "waf_f011": True}),  # triggers immediate waf_f011 rotate via hotswap
            ("INVALID", {"code": 1001}),
        ])
        async def _seq_hs_login(*a, **kw):
            return next(seq_hs)
        monkeypatch.setattr(obv, "do_login_via_browser", _seq_hs_login)
        class _HQ(_asyncio.Queue):
            pending = 2
            def task_done(self):
                super().task_done()
                self.pending = max(0, self.pending - 1)
        hq = _HQ()
        hq.put_nowait(("u_hs1", "pw1"))
        hq.put_nowait(("u_hs2", "pw2"))
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        _asyncio.run(obv.run_worker(0, [], hq, None, None, base_proxy_info={"server": "http://10.0.0.1:20001"}, proxy_pool=[{"server": "http://10.0.0.1:20001"}, {"server": "http://10.0.0.1:20002"}], tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True))

        assert not any(ev[0] == "broken_ls_clear" for ev in _hs_events)
        idx_clear = next(i for i, ev in enumerate(_hs_events) if ev[:2] == ("cdp", "Storage.clearDataForOrigin") and ev[2] == "all")
        idx_blank = next(i for i, ev in enumerate(_hs_events) if ev == ("goto", "about:blank"))
        assert idx_clear < idx_blank
        assert ("cdp", "Network.clearBrowserCookies", None) in _hs_events
        assert ("cdp", "Network.clearBrowserCache", None) not in _hs_events
        assert "waf_f011" in rot_reasons
        assert launch_n[0] == 1  # single Chrome reused via CDP hotswap (origin cleared cleanly)
        assert sum(1 for ev in _hs_events if ev[:2] == ("cdp", "Storage.clearDataForOrigin") and ev[2] == "all") >= 2

        # 4b. force_respawn (e.g. waf_ip_blocked) clears HTTP cache via Network.clearBrowserCache and respawns Chrome
        _hs_events.clear()
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()
        seq_fr = iter([
            ("WAF", {"message": "waf_ip_blocked"}),
            ("INVALID", {"code": 1001}),
        ])
        async def _seq_fr_login(*a, **kw):
            return next(seq_fr)
        monkeypatch.setattr(obv, "do_login_via_browser", _seq_fr_login)
        hq_fr = _HQ()
        hq_fr.pending = 1
        hq_fr.put_nowait(("u_fr1", "pw1"))
        _asyncio.run(obv.run_worker(0, [], hq_fr, None, None, base_proxy_info={"server": "http://10.0.0.1:20001"}, proxy_pool=[{"server": "http://10.0.0.1:20001"}, {"server": "http://10.0.0.1:20002"}], tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True))
        assert ("cdp", "Network.clearBrowserCache", None) in _hs_events
        assert launch_n[0] == 3

        # 5. _benchmark_vps_capacity forces two_t=False on <=4 vCPU Linux even when cdp_per_worker=False
        class _BPage:
            async def evaluate(self, _js): return 90.0
        class _BCtx:
            async def new_page(self): return _BPage()
            async def close(self): pass
        class _BBrowser:
            async def new_context(self): return _BCtx()
        monkeypatch.setitem(obv._PLAT, "is_win", False)
        monkeypatch.setattr(obv, "_read_linux_cpu_ticks", lambda: None)
        hw4 = {"cpus": 4.0, "avail_mb": 4800, "no_swap": False, "hw_max": 4}
        monkeypatch.setattr(obv, "_detect_vps_hw", lambda: hw4)
        _, two_t4, _, _ = _asyncio.run(obv._benchmark_vps_capacity(_BBrowser(), hw=hw4, choose_two_tab=True, cdp_per_worker=False))
        assert two_t4 is False
    finally:
        obv.stats["waf_solved"] = saved_waf_solved
        obv._USING_PATCHRIGHT = saved_pr
        obv._USING_STEALTH_PATCH = saved_sp
        obv.PROXY_ENABLED = saved_px
        obv._PROXY_BRIDGE = saved_pb
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(saved_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(saved_fails)
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_WAF_STREAK.update(saved_streak)


def test_cdp_cache_lifetime_beacon_block_shared_xvfb_and_slider_trim(tmp_path, monkeypatch):
    import asyncio as _asyncio
    import fnmatch as _fnmatch
    import old_browser_vpn as obv

    saved_pr = obv._USING_PATCHRIGHT
    saved_sp = obv._USING_STEALTH_PATCH
    saved_px = obv.PROXY_ENABLED
    saved_pb = obv._PROXY_BRIDGE
    saved_cfg = dict(obv._VPNPOOL_CFG)
    saved_fails = dict(obv._PROXY_FAILS)
    saved_streak = dict(obv._PROXY_WAF_STREAK)
    saved_waf_solved = obv.stats["waf_solved"]
    real_close_cdp = obv._close_cdp_browser
    real_do_login = obv.do_login_via_browser
    try:
        # 1. ctx_count >= 60 hotswap lifetime (reuses 1 Chrome across >=26 rotations before respawning at 60)
        obv.PROXY_ENABLED = True
        obv._USING_PATCHRIGHT = True
        obv._USING_STEALTH_PATCH = True
        monkeypatch.setattr(obv, "print_progress", lambda: None)
        monkeypatch.setattr(obv, "TRACK_BYTES", False)
        monkeypatch.setattr(obv, "_METER_PROXY", None)
        monkeypatch.delenv("UFASPROXY_CDP_BLOCK_FONTS", raising=False)

        cdp_log = []
        class _LifePage:
            url = obv.LOGIN_PAGE
            def set_default_timeout(self, ms): pass
            async def goto(self, url, **kw): pass
            async def evaluate(self, js, *a): return 'input[type="password"]' in js
            async def unroute_all(self, **kw): pass
            async def close(self): pass
            def is_closed(self): return False
        class _LifeCdp:
            async def send(self, m, params=None):
                cdp_log.append((m, params))
            async def detach(self): pass
        class _LifeCtx:
            def __init__(self): self.pages = [_LifePage()]
            async def new_page(self): return self.pages[0]
            async def new_cdp_session(self, p): return _LifeCdp()
            async def clear_cookies(self): pass
            async def unroute_all(self, **kw): pass
            async def close(self): pass
        class _LifeBrowser:
            def __init__(self): self.contexts = [_LifeCtx()]
            def is_connected(self): return True
            async def close(self): pass
        life_launches = [0]
        async def _life_launch(**kw):
            life_launches[0] += 1
            return _LifeBrowser()
        class _LifeBridge:
            def update_slot(self, s, u): return True
            def close_zero_auth_port(self, p, remove_slot_user=""): pass
        async def _life_open_bridge(px):
            return ("http://127.0.0.1:19998", (_LifeBridge(), 19998, "slot_life"))
        async def _noop_async(*a, **kw): return None
        monkeypatch.setattr(obv, "_open_cdp_proxy_bridge", _life_open_bridge)
        monkeypatch.setattr(obv, "launch_browser_smart", _life_launch)
        monkeypatch.setattr(obv, "_close_cdp_browser", _noop_async)
        monkeypatch.setattr(obv, "_maybe_rotate_vpnpool_slot", lambda *a, **kw: None)
        monkeypatch.setattr(obv, "handle_result", _noop_async)
        obv._VPNPOOL_CFG.update({"api_url": "http://10.0.0.1:8080", "api_token": "t", "api_lease_id": "l", "api_lease_dead": False, "dead_proxies": set(), "rotating": set(), "cooldown": {}})
        obv._PROXY_FAILS.clear()
        obv._PROXY_WAF_STREAK.clear()

        # 60 consecutive waf_f011 rotations across 10 accounts: ctx_count reaches 60 on the 59th rotation, so 60th rotation respawns (2 launches total)
        life_calls = [0]
        async def _life_login(*a, **kw):
            life_calls[0] += 1
            if life_calls[0] <= 60:
                return ("WAF", {"message": "waf_f011", "waf_f011": True})
            return ("INVALID", {"code": 1001})
        monkeypatch.setattr(obv, "do_login_via_browser", _life_login)
        class _LQ(_asyncio.Queue):
            pending = 10
            def task_done(self):
                super().task_done()
                self.pending = max(0, self.pending - 1)
        lq = _LQ()
        for _li in range(10):
            lq.put_nowait((f"u_life_{_li}", "pw1"))
        obv._PERF.configure_workers(min_w=1, start_w=1, max_w=1, auto_scale=False)
        _asyncio.run(obv.run_worker(0, [], lq, None, None, base_proxy_info={"server": "http://10.0.0.1:20001"}, proxy_pool=[{"server": "http://10.0.0.1:20001"}, {"server": "http://10.0.0.1:20002"}], tabs_per_ctx=1, shared_browser=False, cdp_non_incognito=True))
        assert life_launches[0] == 2  # stayed on 1st Chrome through ctx_count 59, respawned at ctx_count >= 60
        assert not any(m == "Network.clearBrowserCache" for m, _p in cdp_log)

        # 2. CDP beacon/heavy-asset blocking on proxy/VPN contexts leaves auth/Moonton/Aliyun endpoints untouched
        blocked_cmds = [p["urls"] for m, p in cdp_log if m == "Network.setBlockedURLs"]
        assert blocked_cmds, "expected Network.setBlockedURLs in proxy CDP context"
        expected_beacons = [
            "*/favicon.ico*",
            "*api.moba5v5.com*",
            "*akmweb.youngjoygame.com*",
            "*but@3x.png*",
            "*bg@3x.png*",
        ]
        for pat in expected_beacons:
            assert pat in blocked_cmds[0]
        assert "*report-india.js*" not in blocked_cmds[0]
        for critical_url in (
            "https://mtacc.mobilelegends.com/v3.0/inapp/login-new",
            "https://accountmtapi.mobilelegends.com/api",
            "https://mpass.mobilelegends.com/login",
            "https://sg-captcha.alicdn.com/verify.captcha",
            "https://cf.aliyun.com/nocaptcha/initialize.jsonp",
        ):
            assert not any(_fnmatch.fnmatch(critical_url, pat) for pat in blocked_cmds[0])
        assert cdp_log[0][0] == "Network.enable" and cdp_log[1][0] == "Network.setBlockedURLs"

        # 3. Linux CDP launches share 1 Xvfb (force_new=False), preserve shared Xvfb until last Chrome closes, and retry with force_new=True if Xvfb died
        monkeypatch.setattr(obv, "_close_cdp_browser", real_close_cdp)
        monkeypatch.setitem(obv._PLAT, "is_win", False)
        monkeypatch.setitem(obv._PLAT, "is_android", False)
        monkeypatch.setitem(obv._PLAT, "is_termux_native", False)
        monkeypatch.setitem(obv._PLAT, "is_proot", False)
        fake_ch = tmp_path / "google-chrome"
        fake_ch.write_text("", encoding="utf-8")
        monkeypatch.setattr(obv, "_find_google_chrome", lambda: str(fake_ch))
        monkeypatch.setattr(obv, "_PATCHRIGHT_AVAILABLE", True)
        monkeypatch.setattr(obv, "_alloc_free_port", lambda: 44555)
        monkeypatch.setattr(obv, "_kill_pid_tree", lambda _p: None)
        monkeypatch.setattr(obv.tempfile, "mkdtemp", lambda prefix="obv_cdp_": str(tmp_path / f"{prefix}{len(xvfb_force_calls)}"))
        for _d_idx in range(5):
            (tmp_path / f"obv_cdp_{_d_idx}").mkdir(exist_ok=True)
        xvfb_force_calls = []
        xv_proc_1 = type("_Xv", (), {"poll": lambda self: None, "terminate": lambda self: None, "kill": lambda self: None, "wait": lambda self, timeout=None: 0})()
        xv_proc_2 = type("_Xv", (), {"poll": lambda self: None, "terminate": lambda self: None, "kill": lambda self: None, "wait": lambda self, timeout=None: 0})()
        stopped_xvs = []
        monkeypatch.setattr(obv, "_stop_xvfb_entry", lambda x: stopped_xvs.append(x) if x else None)
        def _fake_ensure_xvfb(force_new=False):
            xvfb_force_calls.append(force_new)
            if not force_new and len(xvfb_force_calls) == 1:
                obv._LAST_XVFB = (xv_proc_1, ":95")
                return ":95"
            if not force_new:
                obv._LAST_XVFB = None
                return ":95"
            obv._LAST_XVFB = (xv_proc_2, ":96")
            return ":96"
        monkeypatch.setattr(obv, "_ensure_xvfb_display", _fake_ensure_xvfb)

        next_pid = [88000]
        class _XvCdpProc:
            def __init__(self, exit_code=None):
                next_pid[0] += 1
                self.pid = next_pid[0]
                self._exit = exit_code
                self.returncode = exit_code
            def poll(self): return self._exit
            def terminate(self): pass
            def wait(self, timeout=None): return 0
            def kill(self): pass
        exit_codes = iter([None, None, 1, None])
        monkeypatch.setattr(obv.subprocess, "Popen", lambda cmd, **kw: _XvCdpProc(next(exit_codes)))
        class _OkResp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
        monkeypatch.setattr(obv.urllib.request, "build_opener", lambda *a: type("_Op", (), {"open": lambda self, u, timeout=1.0: _OkResp()})())
        class _XvB:
            async def close(self): pass
        class _XvPW:
            class _C:
                async def connect_over_cdp(self, u): return _XvB()
            chromium = _C()
            async def start(self): return self
            async def stop(self): pass
        monkeypatch.setattr(obv, "_pr_async_playwright", lambda: _XvPW())

        saved_meta = (dict(obv._CDP_PROCS), dict(obv._CDP_XVFBS), dict(obv._CDP_XVFB_DISPS))
        obv._CDP_PROCS.clear(); obv._CDP_XVFBS.clear(); obv._CDP_XVFB_DISPS.clear()
        try:
            b1 = _asyncio.run(obv._launch_browser_smart_locked(headless=True))
            b2 = _asyncio.run(obv._launch_browser_smart_locked(headless=True))
            assert xvfb_force_calls == [False, False]
            assert len(obv._CDP_XVFBS) == 1
            _asyncio.run(obv._close_cdp_browser(b1))
            assert stopped_xvs == []  # Xvfb kept alive while b2 still shares :95
            _asyncio.run(obv._close_cdp_browser(b2))
            assert stopped_xvs == [(xv_proc_1, ":95")]
            # Retry fallback when shared Xvfb died (Chrome exited early on _cdp_try == 0)
            b3 = _asyncio.run(obv._launch_browser_smart_locked(headless=True))
            assert xvfb_force_calls[2:] == [False, True]
            _asyncio.run(obv._close_cdp_browser(b3))
            assert stopped_xvs[-1] == (xv_proc_2, ":96")
        finally:
            obv._CDP_PROCS.clear(); obv._CDP_PROCS.update(saved_meta[0])
            obv._CDP_XVFBS.clear(); obv._CDP_XVFBS.update(saved_meta[1])
            obv._CDP_XVFB_DISPS.clear(); obv._CDP_XVFB_DISPS.update(saved_meta[2])
            obv._pw_instances.clear()
            obv._pw_instance = None

        # 4. Trimmed WAF sleeps, warmed skip, fresh _SLIDER_BOX_JS when bring_front=False, 60Hz Linux dsteps, & adaptive_wait_s wiring
        real_human_drag = obv._human_drag
        sleeps = []
        _orig_asleep = _asyncio.sleep
        async def _rec_sleep(s):
            sleeps.append(round(float(s), 4))
            await _orig_asleep(0)
        monkeypatch.setattr(obv.asyncio, "sleep", _rec_sleep)

        drag_calls = []
        class _TrimPage:
            _obv_warmed = True
            def __init__(self):
                self.listeners = {}
                self.box_n = 0
            def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
            def remove_listener(self, ev, fn):
                if fn in self.listeners.get(ev, []):
                    self.listeners[ev].remove(fn)
            async def evaluate(self, js, *a):
                if "vis" in js and "failed" in js:
                    return {"vis": len(drag_calls) == 0, "failed": False}
                if "rawMt" in js:
                    self.box_n += 1
                    # Return shifted box on the fresh pre-drag refresh even with bring_front=False
                    x_val = 480.0 if self.box_n == 1 else 512.0
                    return {"x": x_val, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": x_val}
                return None
        async def _cap_drag(p, c, sx, sy, dist, fast=True):
            drag_calls.append((sx, sy, dist, fast))
            return True
        monkeypatch.setattr(obv, "_human_drag", _cap_drag)
        tp = _TrimPage()
        assert _asyncio.run(obv._solve_waf_impl(tp, None, bring_front=False)) is True
        assert drag_calls and drag_calls[0][0] == 512.0 + 20.0  # refreshed _SLIDER_BOX_JS used
        assert 0.28 not in sleeps and 0.18 not in sleeps  # _obv_warmed=True skipped 280ms/180ms sleep

        # _try_refresh_slider uses 0.10s + 0.05s sleeps and retry uses 0.20s
        sleeps.clear()
        class _RfPage:
            def __init__(self):
                self.polls = 0
            async def evaluate(self, js, *a):
                if "rawMt" in js:
                    self.polls += 1
                    if self.polls >= 2:
                        return {"x": 480.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0}
                    return {"x": 760.0, "y": 346.0, "w": 40.0, "h": 40.0, "mt": 280.0, "tx": 480.0}
                return None
        rf_b = _asyncio.run(obv._try_refresh_slider(_RfPage(), stuck_right=True))
        assert rf_b and sleeps == [0.1, 0.1, 0.05]

        # Linux _human_drag(fast=False) uses 15-18 dsteps (16..24 total moves with optional 2-5 overshoot + final)
        monkeypatch.setattr(obv, "_human_drag", real_human_drag)
        monkeypatch.setattr(obv.asyncio, "sleep", _orig_asleep)
        monkeypatch.setitem(obv._PLAT, "is_win", False)
        monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
        monkeypatch.setattr(obv, "_USING_STEALTH_PATCH", False)
        async def _fast_hr(_s): return None
        monkeypatch.setattr(obv, "_win_hr_sleep", _fast_hr)
        ev_tr = []
        class _M2:
            async def move(self, x, y): ev_tr.append(("M", x, y))
            async def down(self): ev_tr.append(("D",))
            async def up(self): ev_tr.append(("U",))
        assert _asyncio.run(obv._human_drag(type("_DP", (), {"mouse": _M2()})(), None, 480.0, 346.0, 280.0, fast=False)) is True
        d_i = next(i for i, e in enumerate(ev_tr) if e[0] == "D")
        u_i = next(i for i, e in enumerate(ev_tr) if e[0] == "U")
        assert 16 <= (u_i - d_i - 1) <= 24

        # Linux _human_drag(fast=False, retry_slow=True) uses 18-22 dsteps (19..29 total moves) on 3rd attempt after F001
        ev_tr.clear()
        assert _asyncio.run(obv._human_drag(type("_DP", (), {"mouse": _M2()})(), None, 480.0, 346.0, 280.0, fast=False, retry_slow=True)) is True
        d_i2 = next(i for i, e in enumerate(ev_tr) if e[0] == "D")
        u_i2 = next(i for i, e in enumerate(ev_tr) if e[0] == "U")
        assert 19 <= (u_i2 - d_i2 - 1) <= 29

        # _solve_waf_impl passes retry_slow=True only on 3rd attempt (_try_idx == 2) after F001
        seen_retry_flags = []
        class _R3Page(_TrimPage):
            def __init__(self):
                super().__init__()
                self.reqs = 0
            async def evaluate(self, js, *a):
                if "vis" in js and "failed" in js:
                    return {"vis": len(seen_retry_flags) < 3, "failed": False}
                return await super().evaluate(js, *a)
        r3p = _R3Page()
        async def _cap_retry_drag(p, c, sx, sy, dist, fast=True, retry_slow=False):
            seen_retry_flags.append((fast, retry_slow))
            vc = "T001" if len(seen_retry_flags) == 3 else "F001"
            for fn in list(p.listeners.get("response", [])):
                await fn(_FakeResp("https://sg-captcha.alicdn.com/verify", f'{{"Result":{{"VerifyCode":"{vc}"}}}}'))
            return True
        class _FakeResp:
            def __init__(self, url, body):
                self.url, self._body, self.headers = url, body, {"content-type": "application/json"}
            async def text(self): return self._body
        monkeypatch.setattr(obv, "_human_drag", _cap_retry_drag)
        monkeypatch.setattr(obv.asyncio, "sleep", _rec_sleep)
        assert _asyncio.run(obv._solve_waf_impl(r3p, None, bring_front=False)) is True
        assert seen_retry_flags == [(True, False), (False, False), (False, True)]

        # F010 keeps exact mult=1.0, triggers retry_slow=True on 3rd attempt, and flags _waf_f001 on 3x F010
        seen_f010 = []
        class _R3F010Page(_TrimPage):
            async def evaluate(self, js, *a):
                if "vis" in js and "failed" in js:
                    return {"vis": True, "failed": False}
                return await super().evaluate(js, *a)
        f10p = _R3F010Page()
        async def _cap_f010_drag(p, c, sx, sy, dist, fast=True, retry_slow=False):
            seen_f010.append((dist, fast, retry_slow))
            for fn in list(p.listeners.get("response", [])):
                await fn(_FakeResp("https://sg-captcha.alicdn.com/verify", '{"Result":{"VerifyCode":"F010"}}'))
            return True
        monkeypatch.setattr(obv, "_human_drag", _cap_f010_drag)
        assert _asyncio.run(obv._solve_waf_impl(f10p, None, bring_front=False)) is False
        assert seen_f010 == [(280, True, False), (280, False, False), (280, False, True)]
        assert getattr(f10p, "_waf_f001", False) is True
        monkeypatch.setattr(obv.asyncio, "sleep", _orig_asleep)

        # Post-submit adaptive_wait_s(True) wiring at L5706 & L5753
        monkeypatch.setattr(obv, "do_login_via_browser", real_do_login)
        monkeypatch.setattr(obv, "_USING_PATCHRIGHT", True)
        seen_adaptive = []
        monkeypatch.setattr(obv._PERF, "adaptive_wait_s", lambda req_d: (seen_adaptive.append(req_d) or 0.15))
        class _PostInp:
            async def evaluate(self, *a): return None
            async def fill(self, v): pass
            async def input_value(self): return "u_aw@m.com"
        class _PostPwd:
            async def evaluate(self, *a): return None
            async def fill(self, v): pass
            async def input_value(self): return "Pass1234!"
        class _PostKb:
            async def insert_text(self, t): pass
        class _PostPage:
            url = obv.LOGIN_PAGE
            _obv_warmed = True
            keyboard = _PostKb()
            def __init__(self, emit_req_on_solve=False):
                self.listeners = {}
                self.vis_n = 0
                self.emit_req_on_solve = emit_req_on_solve
            def on(self, ev, fn): self.listeners.setdefault(ev, []).append(fn)
            def remove_listener(self, ev, fn):
                if fn in self.listeners.get(ev, []):
                    self.listeners[ev].remove(fn)
            async def wait_for_selector(self, *a, **kw): return None
            async def query_selector_all(self, s): return [_PostInp(), _PostPwd()]
            async def query_selector(self, s):
                if ".content-but" in s:
                    return type("_B", (), {"get_attribute": lambda self, k: _asyncio.sleep(0, result="content-but"), "click": lambda self, **kw: _asyncio.sleep(0, result=None)})()
                return _PostPwd() if "password" in s else _PostInp()
            async def evaluate(self, js, *a):
                if "vis" in js and "failed" in js:
                    self.vis_n += 1
                    return {"vis": self.vis_n in (2, 3), "failed": False}
                return False
        async def _solve_emit(p, *a, **kw):
            if getattr(p, "emit_req_on_solve", False):
                req_obj = type("_Req", (), {"method": "POST", "url": "https://accountmtapi.mobilelegends.com/", "post_data": '{"op":"new_login_pwd"}'})()
                for fn in list(p.listeners.get("request", [])):
                    fn(req_obj)
            return True
        monkeypatch.setattr(obv, "solve_waf", _solve_emit)
        # Path 1: L5706 (req_sent already set by captcha callback)
        k_aw1, r_aw1 = _asyncio.run(obv.do_login_via_browser(_PostPage(emit_req_on_solve=True), None, "u_aw@m.com", "Pass1234!", wid=0))
        assert k_aw1 == "ERR" and r_aw1.get("message") == "timeout_waiting_response"
        assert seen_adaptive.count(True) >= 1
        # Path 2: L5753 (fallback btn.click resubmit)
        seen_adaptive.clear()
        k_aw2, r_aw2 = _asyncio.run(obv.do_login_via_browser(_PostPage(emit_req_on_solve=False), None, "u_aw@m.com", "Pass1234!", wid=0))
        assert k_aw2 == "ERR" and r_aw2.get("message") == "timeout_waiting_response"
        assert seen_adaptive.count(True) >= 1
    finally:
        obv.stats["waf_solved"] = saved_waf_solved
        obv._USING_PATCHRIGHT = saved_pr
        obv._USING_STEALTH_PATCH = saved_sp
        obv.PROXY_ENABLED = saved_px
        obv._PROXY_BRIDGE = saved_pb
        obv._VPNPOOL_CFG.clear()
        obv._VPNPOOL_CFG.update(saved_cfg)
        obv._PROXY_FAILS.clear()
        obv._PROXY_FAILS.update(saved_fails)
        obv._PROXY_WAF_STREAK.clear()
        obv._PROXY_WAF_STREAK.update(saved_streak)

















