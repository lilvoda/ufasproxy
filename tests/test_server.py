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
