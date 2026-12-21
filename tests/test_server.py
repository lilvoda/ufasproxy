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
