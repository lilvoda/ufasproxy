"""Regression tests for ufasproxy gateway server fixes."""

from __future__ import annotations

import asyncio
from pathlib import Path
import time

import server as _srv


def test_ovpn_slot_manager_initializes_auth_failed_events(tmp_path):
    auth_f = tmp_path / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    cfg = tmp_path / "sg1.ovpn"
    cfg.write_text("client\nproto udp\nremote 1.2.3.4 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file=str(auth_f), state_dir=str(tmp_path / "st"))
    assert isinstance(mgr._auth_failed_events, dict) and mgr._auth_failed_events == {}
    mgr._auth_failed_events[str(auth_f)] = time.monotonic()
    assert str(auth_f) in mgr._auth_failed_events

    gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
    assert gw.reap_interval_s == 5.0

    # Simulate _mark_failed reading _auth_failed_events right after auth_failed timestamp
    gw._mark_failed(str(cfg))
    assert gw._cooldowns.get(str(cfg), 0.0) > time.monotonic()
    assert gw._auth_cooldowns.get(str(auth_f), 0.0) > time.monotonic()


def test_udp_cmd_has_explicit_exit_notify_and_tcp_does_not(tmp_path):
    auth_f = tmp_path / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    udp_cfg = tmp_path / "uk1.nordvpn.com.udp.ovpn"
    udp_cfg.write_text("client\nproto udp\nremote 1.2.3.4 1194\n", encoding="utf-8")
    tcp_cfg = tmp_path / "uk1.nordvpn.com.tcp.ovpn"
    tcp_cfg.write_text("client\nproto tcp\nremote 1.2.3.4 443\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file=str(auth_f), state_dir=str(tmp_path / "st"))
    udp_cmd = mgr._build_ovpn_cmd(1, str(udp_cfg), is_tcp=False)
    idx = udp_cmd.index("--explicit-exit-notify")
    assert udp_cmd[idx + 1] == "1"

    tcp_cmd = mgr._build_ovpn_cmd(1, str(tcp_cfg), is_tcp=True)
    assert "--explicit-exit-notify" not in tcp_cmd


def test_auth_fail_soft_backoff_when_account_has_active_slot(tmp_path):
    auth_f = tmp_path / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    cfg1 = tmp_path / "us1.nordvpn.com.udp.ovpn"
    cfg2 = tmp_path / "us2.nordvpn.com.udp.ovpn"
    cfg1.write_text("client\nproto udp\nremote 1.2.3.4 1194\n", encoding="utf-8")
    cfg2.write_text("client\nproto udp\nremote 1.2.3.5 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file=str(auth_f), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=2, public_ip="127.0.0.1", slot_manager=mgr)
    gw._reserved_cfgs[1] = str(cfg1)
    mgr._auth_failed_events[str(auth_f)] = time.monotonic()

    gw._mark_failed(str(cfg2))
    rem = gw._auth_cooldowns.get(str(auth_f), 0.0) - time.monotonic()
    assert 0.0 < rem <= 22.0
    assert gw._auth_fail_streaks.get(str(auth_f), 0) == 0


def test_gateway_hot_reload_updates_configs_without_dropping_active_leases(tmp_path):
    nord_dir = tmp_path / "vpns-nord"
    nord_dir.mkdir()
    (nord_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    cfg1 = nord_dir / "us1.nordvpn.com.udp.ovpn"
    cfg1.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(nord_dir), auth_file=str(nord_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=str(nord_dir), max_slots=6, public_ip="127.0.0.1", slot_manager=mgr)
    assert len(gw._configs) == 1

    # Simulate an active reserved lease & cooldown
    gw._reserved_cfgs[1] = str(cfg1)
    gw._slot_owners[1] = "lease-1"
    gw._leases["lease-1"] = object()  # type: ignore[assignment]
    cd_val = time.monotonic() + 120.0
    gw._cooldowns[str(cfg1)] = cd_val

    cfg2 = nord_dir / "us2.nordvpn.com.udp.ovpn"
    cfg2.write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")

    status, res = asyncio.run(gw._api_reload())
    assert status == 200 and res["ok"] is True
    assert res["total_configs"] == 2 and res["providers"]["nord"] == 2
    assert gw._reserved_cfgs[1] == str(cfg1)
    assert "lease-1" in gw._leases
    assert gw._cooldowns[str(cfg1)] == cd_val


def test_gateway_decommission_releases_leases_and_calls_hook(tmp_path):
    auth_f = tmp_path / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    cfg1 = tmp_path / "sg1.ovpn"
    cfg1.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file=str(auth_f), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
    called: list[str] = []
    gw._decommission_hook = lambda: called.append("wiped")  # type: ignore[attr-defined]
    released_ids: list[str] = []

    async def _fake_rel(lid: str):
        released_ids.append(lid)
        gw._leases.pop(lid, None)
        return 2

    gw._release_lease = _fake_rel  # type: ignore[method-assign]
    gw._leases["lease-a"] = object()  # type: ignore[assignment]
    gw._leases["lease-b"] = object()  # type: ignore[assignment]

    async def _run():
        st, res = await gw._api_decommission()
        await asyncio.sleep(0.55)
        return st, res

    st, res = asyncio.run(_run())
    assert st == 200 and res == {"ok": True, "decommissioning": True, "released": 4}
    assert sorted(released_ids) == ["lease-a", "lease-b"]
    assert gw._leases == {}
    assert called == ["wiped"]


def test_update_nord_filters_dedicated_ip_and_offline(tmp_path, monkeypatch):
    import io
    import json
    import zipfile
    import pytest
    from scripts import update_ovpn_daily as upd

    d1 = tmp_path / "vpns-nord"
    d2 = tmp_path / "vpns-nord-2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (d2 / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (d1 / "stale.nordvpn.com.udp.ovpn").write_text("client\nremote 198.51.100.250 1194\n", encoding="utf-8")

    def _srv_entry(host: str, status: str, groups: list[str], udp_status: str = "online") -> dict:
        return {
            "hostname": host,
            "status": status,
            "groups": [{"identifier": g} for g in groups],
            "technologies": [{"identifier": "openvpn_udp", "pivot": {"status": udp_status}}],
        }

    api_payload = [
        _srv_entry("sg554.nordvpn.com", "online", ["legacy_standard", "asia_pacific"]),
        _srv_entry("jp1284.nordvpn.com", "online", ["legacy_standard", "legacy_p2p"]),
        _srv_entry("sg607.nordvpn.com", "online", ["legacy_dedicated_ip"]),
        _srv_entry("kr164.nordvpn.com", "online", ["legacy_standard", "legacy_dedicated_ip"]),
        _srv_entry("us500.nordvpn.com", "offline", ["legacy_standard"]),
        _srv_entry("nl100.nordvpn.com", "online", ["legacy_standard"], udp_status="offline"),
    ]
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        for idx, host in enumerate([
            "sg554.nordvpn.com",
            "jp1284.nordvpn.com",
            "sg607.nordvpn.com",
            "kr164.nordvpn.com",
            "us500.nordvpn.com",
            "nl100.nordvpn.com",
            "de999.nordvpn.com",
        ], 1):
            zf.writestr(f"ovpn_udp/{host}.udp.ovpn", f"client\nproto udp\nremote 198.51.100.{idx} 1194\n")
    zip_bytes = zip_buf.getvalue()

    def _fake_fetch(url: str, timeout: int = 45) -> bytes:
        if url == upd.NORD_API_URL:
            return json.dumps(api_payload).encode("utf-8")
        if url == upd.NORD_ZIP_URL:
            return zip_bytes
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setattr(upd, "_fetch", _fake_fetch)
    msg = upd.update_nord(str(tmp_path), min_ips=2)
    assert "2 standard IPv4 across 2 dirs" in msg

    f1 = sorted(p.name for p in d1.glob("*.ovpn"))
    f2 = sorted(p.name for p in d2.glob("*.ovpn"))
    assert len(f1) == 1 and len(f2) == 1
    assert sorted(f1 + f2) == ["jp1284.nordvpn.com.udp.ovpn", "sg554.nordvpn.com.udp.ovpn"]

    # Fail-closed: API returning fewer than min_ips must raise and keep existing files untouched.
    monkeypatch.setattr(
        upd,
        "_fetch",
        lambda url, timeout=45: json.dumps([api_payload[0]]).encode("utf-8"),
    )
    with pytest.raises(RuntimeError, match="standard pool too small"):
        upd.update_nord(str(tmp_path), min_ips=2)
    assert sorted(p.name for p in d1.glob("*.ovpn")) == f1
    assert sorted(p.name for p in d2.glob("*.ovpn")) == f2


def test_stop_openvpn_only_restores_default_route_and_falls_back(tmp_path):
    class _FakeProc:
        def __init__(self, rc: int | None = None):
            self.returncode = rc

        def terminate(self) -> None:
            self.returncode = 0

        def kill(self) -> None:
            self.returncode = -9

        async def wait(self) -> int:
            if self.returncode is None:
                self.returncode = 0
            return self.returncode

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file="", state_dir=str(tmp_path / "st"))
    cmds: list[tuple[str, ...]] = []
    replace_rc = {"val": 0}

    async def _fake_tun_up(_slot: int) -> bool:
        return False

    async def _fake_run(*args: str, timeout_s: float = 15.0) -> tuple[int, str, str]:
        cmds.append(args)
        if args[-1] == "ovw5" and "replace" in args:
            return replace_rc["val"], "", ""
        return 0, "", ""

    mgr._tun_is_up = _fake_tun_up  # type: ignore[method-assign]
    mgr._run = _fake_run  # type: ignore[method-assign]

    ovpn_proc = _FakeProc(rc=None)
    ms_proc = _FakeProc(rc=None)
    mgr._slot_killswitch[5] = True
    mgr._slots[5] = ("old.ovpn", [ovpn_proc, ms_proc])  # type: ignore[list-item]

    got = asyncio.run(mgr._stop_openvpn_only(5))
    assert got is ms_proc
    assert ("ip", "-n", "ovns5", "route", "flush", "proto", "boot") in cmds
    assert ("ip", "-n", "ovns5", "route", "replace", "default", "via", "198.18.5.1", "dev", "ovw5") in cmds

    # Failure path: route replace failure forces rotate_slot to rebuild the namespace
    cmds.clear()
    replace_rc["val"] = 1
    ovpn_proc2 = _FakeProc(rc=None)
    mgr._slots[5] = ("old2.ovpn", [ovpn_proc2, ms_proc])  # type: ignore[list-item]
    assert asyncio.run(mgr._stop_openvpn_only(5)) is None


def test_update_proton_skips_free_servers(tmp_path, monkeypatch):
    import json
    from scripts import update_ovpn_daily as upd

    pdir = tmp_path / "vpns-proton"
    pdir.mkdir()
    (pdir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (pdir / "tmpl.protonvpn.udp.ovpn").write_text(
        "client\nproto udp\nremote 198.51.100.1 1194\n<ca>\nCERT\n</ca>\n<tls-crypt>\nKEY\n</tls-crypt>\n",
        encoding="utf-8",
    )
    payload = {
        "servers": [
            {"vpn": "openvpn", "udp": True, "free": False, "server_name": "SG#10", "ips": ["198.51.100.10"]},
            {"vpn": "openvpn", "udp": True, "free": True, "server_name": "JP-FREE#99", "ips": ["198.51.100.99"]},
        ]
    }
    monkeypatch.setattr(upd, "_fetch", lambda url, timeout=45: json.dumps(payload).encode("utf-8"))
    msg = upd.update_proton(str(tmp_path))
    assert "+1 new IPv4" in msg
    names = sorted(p.name for p in pdir.glob("*.ovpn"))
    assert "sg-10-198-51-100-10.protonvpn.udp.ovpn" in names
    assert not any("free" in n.lower() for n in names)


def test_nord_auth_cap_and_circuit_breaker_across_folders(tmp_path):
    n1 = tmp_path / "vpns-nord"
    n2 = tmp_path / "vpns-nord-2"
    p1 = tmp_path / "vpns-proton"
    for d in (n1, n2, p1):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")
    nc1 = n1 / "us1.nordvpn.com.udp.ovpn"
    nc2 = n2 / "uk1.nordvpn.com.udp.ovpn"
    pc1 = p1 / "sg1.protonvpn.udp.ovpn"
    nc1.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    nc2.write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")
    pc1.write_text("client\nproto udp\nremote 198.51.100.3 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file=str(n1 / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(
        ovpn_dir=[str(n1), str(n2), str(p1)],
        max_slots=6,
        public_ip="127.0.0.1",
        slot_manager=mgr,
    )
    assert gw._auth_cap_for("/vpns-nord/auth.txt") == 5
    assert gw._auth_cap_for("/vpns-surfshark/auth.txt") == 25
    assert gw.NORD_MAX_CONCURRENT_HANDSHAKES == 4
    assert gw.NORD_HANDSHAKE_SPACING_S == 0.5
    assert gw.NORD_AUTH_FAIL_TRIP == 5
    assert gw.NORD_CIRCUIT_BREAKER_S == 600.0

    # Simulate 4 consecutive AUTH_FAILED across Nord folders: circuit stays closed.
    for i in range(4):
        cfg = str(nc1 if i % 2 == 0 else nc2)
        ak = gw._cfg_meta[cfg][2]
        mgr._auth_failed_events[ak] = time.monotonic()
        gw._mark_failed(cfg)
    assert gw._nord_circuit_until == 0.0
    assert gw._nord_auth_fail_streak == 4

    # 5th consecutive AUTH_FAILED trips the 600s circuit breaker across all Nord folders.
    ak1 = gw._cfg_meta[str(nc1)][2]
    mgr._auth_failed_events[ak1] = time.monotonic()
    gw._mark_failed(str(nc1))
    rem = gw._nord_circuit_until - time.monotonic()
    assert 595.0 <= rem <= 600.5

    # Selecting configs skips Nord even with allow_cooldown_fallback=True and Proton excluded.
    assert gw._pick_next_config({str(pc1)}, allow_cooldown_fallback=True) is None
    assert gw._pick_next_config(set(), allow_cooldown_fallback=False) == str(pc1)

    # A successful Nord connection resets streak and closes the circuit breaker.
    gw._clear_auth_failures(str(nc2))
    assert gw._nord_auth_fail_streak == 0
    assert gw._nord_circuit_until == 0.0
    gw._cooldowns.clear()
    gw._auth_cooldowns.clear()
    assert gw._pick_next_config({str(pc1)}, allow_cooldown_fallback=False) in {str(nc1), str(nc2)}


def test_nord_handshake_gate_limits_concurrency_and_spacing(tmp_path):
    n1 = tmp_path / "vpns-nord"
    p1 = tmp_path / "vpns-proton"
    n1.mkdir()
    p1.mkdir()
    (n1 / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (p1 / "auth.txt").write_text("u\np\n", encoding="utf-8")
    nc = n1 / "us1.nordvpn.com.udp.ovpn"
    pc = p1 / "sg1.protonvpn.udp.ovpn"
    nc.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    pc.write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(n1), auth_file=str(n1 / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=[str(n1), str(p1)], max_slots=4, public_ip="127.0.0.1", slot_manager=mgr)
    gw.NORD_HANDSHAKE_SPACING_S = 0.06  # speed up test while exercising real gate logic

    active = 0
    peak = 0
    starts: list[float] = []

    async def _run():
        nonlocal active, peak

        async def _nord_task():
            nonlocal active, peak
            async with gw._handshake_gate(str(nc)):
                active += 1
                peak = max(peak, active)
                starts.append(time.monotonic())
                await asyncio.sleep(0.14)
                active -= 1

        async def _proton_task():
            async with gw._handshake_gate(str(pc)):
                return time.monotonic()

        t_p_start = time.monotonic()
        _, _, _, _, _, _, p_done = await asyncio.gather(
            _nord_task(), _nord_task(), _nord_task(), _nord_task(), _nord_task(), _nord_task(), _proton_task()
        )
        return p_done - t_p_start

    proton_elapsed = asyncio.run(_run())
    assert peak <= 4
    assert len(starts) == 6
    starts.sort()
    gaps = [starts[i + 1] - starts[i] for i in range(len(starts) - 1)]
    assert all(g >= 0.05 for g in gaps), f"expected >=0.05s spacing, got {gaps}"
    assert proton_elapsed < 0.05, f"non-nord should not be paced, took {proton_elapsed:.3f}s"


def test_update_purevpn_syncs_all_directories(tmp_path, monkeypatch):
    import json
    from scripts import update_ovpn_daily as upd

    d1 = tmp_path / "vpns-purevpn"
    d2 = tmp_path / "vpns-purevpn-2"
    d3 = tmp_path / "vpns-purevpn-3"
    other = tmp_path / "vpns-purevpnextra"
    for d in (d1, d2, d3, other):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (d1 / "tmpl.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    (d2 / "stale_old.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.250 1194\n", encoding="utf-8")
    (other / "keep.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.251 1194\n", encoding="utf-8")

    payload = {
        "servers": [
            {"vpn": "openvpn", "udp": True, "country": "SG", "ips": ["198.51.100.10"]},
            {"vpn": "openvpn", "udp": True, "country": "US", "ips": ["198.51.100.11"]},
        ]
    }
    monkeypatch.setattr(upd, "_fetch", lambda url, timeout=45: json.dumps(payload).encode("utf-8"))
    msg = upd.update_gluetun_template(str(tmp_path), "vpns-purevpn", "purevpn.json", "pure", 2)
    assert "2 unique IPv4 synced to 3 dirs" in msg

    expected = ["pure_sg_198-51-100-10.udp.ovpn", "pure_us_198-51-100-11.udp.ovpn"]
    assert sorted(p.name for p in d1.glob("*.ovpn")) == expected
    assert sorted(p.name for p in d2.glob("*.ovpn")) == expected
    assert sorted(p.name for p in d3.glob("*.ovpn")) == expected
    assert sorted(p.name for p in other.glob("*.ovpn")) == ["keep.udp.ovpn"]


def test_extract_ovpn_remote_ip_keeps_proton_b_exit_distinct(tmp_path):
    p_dir = tmp_path / "vpns-proton"
    p_dir.mkdir()
    (p_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    node1 = p_dir / "node1.protonvpn.udp.ovpn"
    node2 = p_dir / "node2.protonvpn.udp.ovpn"
    plain1 = p_dir / "plain1.protonvpn.udp.ovpn"
    plain2 = p_dir / "plain2.protonvpn.udp.ovpn"
    node1.write_text(
        '# Please use "proton+b:1" in order to enforce exiting through CH#1.\nclient\nproto udp\nremote 198.51.100.10 1194\n',
        encoding="utf-8",
    )
    node2.write_text(
        '# Please use "proton+b:2" in order to enforce exiting through CH#2.\nclient\nproto udp\nremote 198.51.100.10 1194\n',
        encoding="utf-8",
    )
    plain1.write_text("client\nproto udp\nremote 198.51.100.20 1194\n", encoding="utf-8")
    plain2.write_text("client\nproto udp\nremote 198.51.100.20 1194\n", encoding="utf-8")

    assert _srv._extract_ovpn_remote_ip(str(node1)) == "198.51.100.10+b:1"
    assert _srv._extract_ovpn_remote_ip(str(node2)) == "198.51.100.10+b:2"
    assert _srv._extract_ovpn_remote_ip(str(plain1)) == "198.51.100.20"
    assert _srv._extract_ovpn_remote_ip(str(plain2)) == "198.51.100.20"

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(p_dir), auth_file=str(p_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=str(p_dir), max_slots=4, public_ip="127.0.0.1", slot_manager=mgr)

    now = time.monotonic()
    gw._mark_cooldown(str(node1), 600.0)
    assert gw._cooldowns.get(str(node2), 0.0) <= now

    gw._mark_cooldown(str(plain1), 600.0)
    assert gw._cooldowns.get(str(plain2), 0.0) > now


def test_pick_next_config_cooldown_prefers_longest_rested_across_providers(tmp_path):
    pure_dir = tmp_path / "vpns-purevpn"
    ss_dir = tmp_path / "vpns-surfshark"
    pure_dir.mkdir()
    ss_dir.mkdir()
    (pure_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (ss_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    pure1 = pure_dir / "pure_sg_1.udp.ovpn"
    ss1 = ss_dir / "ss_sg_1.udp.ovpn"
    ss2 = ss_dir / "ss_sg_2.udp.ovpn"
    pure1.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    ss1.write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")
    ss2.write_text("client\nproto udp\nremote 198.51.100.3 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(pure_dir), auth_file=str(pure_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=[str(pure_dir), str(ss_dir)], max_slots=6, public_ip="127.0.0.1", slot_manager=mgr)

    gw._reserved_cfgs[1] = str(ss1)
    now = time.monotonic()
    gw._cooldowns[str(pure1)] = now + 900.0
    gw._cooldowns[str(ss2)] = now + 30.0

    assert gw._pick_next_config(set(), allow_cooldown_fallback=True) == str(ss2)


def test_ovpn_region_tier_handles_surfshark_purevpn_and_pia():
    assert _srv._ovpn_region_tier("ss_singap_1-2-3-4.udp.ovpn") == 0
    assert _srv._ovpn_region_tier("pure_singap_1-2-3-4.udp.ovpn") == 0
    assert _srv._ovpn_region_tier("singapore.ovpn") == 0
    assert _srv._ovpn_region_tier("ss_malays_1-2-3-4.udp.ovpn") == 1
    assert _srv._ovpn_region_tier("ss_indone_1-2-3-4.udp.ovpn") == 1
    assert _srv._ovpn_region_tier("ss_hongko_1-2-3-4.udp.ovpn") == 1
    assert _srv._ovpn_region_tier("hong_kong.ovpn") == 1
    assert _srv._ovpn_region_tier("ss_japan_1-2-3-4.udp.ovpn") == 2
    assert _srv._ovpn_region_tier("pure_korea_1-2-3-4.udp.ovpn") == 2
    assert _srv._ovpn_region_tier("ss_austra_1-2-3-4.udp.ovpn") == 2
    assert _srv._ovpn_region_tier("ss_austri_1-2-3-4.udp.ovpn") == 4
    assert _srv._ovpn_region_tier("ss_southa_1-2-3-4.udp.ovpn") == 4
    assert _srv._ovpn_region_tier("ss_united_1-2-3-4.udp.ovpn") == 3
    assert _srv._ovpn_region_tier("ss_unitedstates_1-2-3-4.udp.ovpn") == 3
    assert _srv._ovpn_region_tier("ss_unitedarabemirates_1-2-3-4.udp.ovpn") == 4
    assert _srv._ovpn_region_tier("us_california.ovpn") == 3
    assert _srv._ovpn_region_tier("uk_london.ovpn") == 3
    assert _srv._ovpn_region_tier("ss_bhutan_1-2-3-4.udp.ovpn") == 4


def test_probe_failure_does_not_ban_auth_and_nord_streak_resets_on_trip(tmp_path):
    n_dir = tmp_path / "vpns-nord"
    n_dir.mkdir()
    auth_f = n_dir / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    cfg = n_dir / "sg1.nordvpn.com.udp.ovpn"
    cfg.write_text("client\nproto udp\nremote 198.51.100.10 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(n_dir), auth_file=str(auth_f), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=str(n_dir), max_slots=5, public_ip="127.0.0.1", slot_manager=mgr)

    abs_cfg = str(cfg.resolve())
    for _ in range(5):
        mgr._last_fail_kind[abs_cfg] = "probe"
        gw._mark_failed(str(cfg))
    assert gw._auth_fail_streaks.get(str(auth_f), 0) == 0
    assert gw._auth_cooldowns.get(str(auth_f), 0.0) == 0.0
    assert gw._nord_auth_fail_streak == 0

    for _ in range(gw.NORD_AUTH_FAIL_TRIP):
        mgr._last_fail_kind[abs_cfg] = "auth"
        gw._mark_failed(str(cfg))
    assert gw._nord_circuit_until > time.monotonic()
    assert gw._nord_auth_fail_streak == 0


def test_update_gluetun_skips_tcp_template_and_preserves_country_name(tmp_path, monkeypatch):
    import json
    from scripts import update_ovpn_daily as upd

    d1 = tmp_path / "vpns-purevpn"
    d1.mkdir()
    (d1 / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (d1 / "aa_bad_tcp.ovpn").write_text("client\nproto tcp\nremote 198.51.100.1 443\n", encoding="utf-8")
    (d1 / "zz_good_udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")

    payload = {
        "servers": [
            {"vpn": "openvpn", "udp": True, "country": "Singapore", "ips": ["198.51.100.10"]},
            {"vpn": "openvpn", "udp": True, "country": "United States", "ips": ["198.51.100.11"]},
        ]
    }
    monkeypatch.setattr(upd, "_fetch", lambda url, timeout=45: json.dumps(payload).encode("utf-8"))
    upd.update_gluetun_template(str(tmp_path), "vpns-purevpn", "purevpn.json", "pure", 2)

    names = sorted(p.name for p in d1.glob("*.ovpn"))
    assert names == ["pure_singapore_198-51-100-10.udp.ovpn", "pure_unitedstates_198-51-100-11.udp.ovpn"]
    assert "proto udp" in (d1 / names[0]).read_text(encoding="utf-8")
    assert "proto tcp" not in (d1 / names[0]).read_text(encoding="utf-8")
