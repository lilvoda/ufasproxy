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
