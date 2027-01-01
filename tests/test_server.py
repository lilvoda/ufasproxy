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
    cmds: list[tuple[tuple[str, ...], bytes | None]] = []
    replace_rc = {"val": 0}

    async def _fake_tun_up(_slot: int) -> bool:
        return False

    async def _fake_run(*args: str, timeout_s: float = 15.0, input_data: bytes | None = None) -> tuple[int, str, str]:
        cmds.append((args, input_data))
        if input_data and b"route replace default via 198.18.5.1 dev ovw5" in input_data:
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
    assert len(cmds) == 1
    assert cmds[0][0] == ("ip", "-n", "ovns5", "-batch", "-")
    assert cmds[0][1] == b"route flush proto boot\nroute replace default via 198.18.5.1 dev ovw5\n"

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


def test_nord_auth_cap_and_no_global_circuit_breaker(tmp_path):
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
    assert gw._auth_cap_for("/vpns-nord/auth.txt") == 2
    assert gw._auth_cap_for("/vpns-surfshark/auth.txt") == 25
    assert gw.NORD_MAX_CONCURRENT_HANDSHAKES == 4
    assert gw.NORD_HANDSHAKE_SPACING_S == 0.5
    assert not hasattr(gw, "_nord_circuit_until")

    # Even after >=5 AUTH_FAILED events on n1, n2 remains selectable (no global Nord circuit breaker).
    ak1 = gw._cfg_meta[str(nc1)][2]
    for _ in range(5):
        mgr._auth_failed_events[ak1] = time.monotonic()
        gw._mark_failed(str(nc1))
    assert gw._pick_next_config({str(pc1)}, allow_cooldown_fallback=False) == str(nc2)

    # Cooldown fallback can still retry n1 after clearing other candidates.
    assert gw._pick_next_config({str(pc1), str(nc2)}, allow_cooldown_fallback=True) == str(nc1)
    gw._clear_auth_failures(str(nc2))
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


def test_update_pia_and_cyberghost_multi_and_reload_skip_unchanged(tmp_path, monkeypatch):
    import io
    import json
    import sys
    import zipfile
    from scripts import update_ovpn_daily as upd

    for dn in ("vpns-pia", "vpns-pia-2", "vpns-cyberghost", "vpns-cyberghost-2"):
        d = tmp_path / dn
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (tmp_path / "vpns-cyberghost" / "ad_1-2-3-4.udp.ovpn").write_text(
        "remote 1.2.3.4 443\nclient\ndev tun\nproto udp\n", encoding="utf-8"
    )

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        for i in range(85):
            zf.writestr(f"server_{i:02d}.ovpn", f"client\nproto udp\nremote 198.51.100.{i + 1} 1198\n")
        zf.writestr("ca.rsa.2048.crt", "CERT")
    pia_zip = zip_buf.getvalue()
    cg_payload = json.dumps({
        "servers": [
            {"vpn": "openvpn", "udp": True, "country": "Singapore", "ips": ["198.51.100.10"]},
            {"vpn": "openvpn", "udp": True, "country": "Japan", "ips": ["198.51.100.11"]},
        ]
    }).encode("utf-8")

    monkeypatch.setattr(upd, "_fetch", lambda url, timeout=45: pia_zip if "privateinternetaccess" in url else cg_payload)
    msg_pia = upd.update_pia(str(tmp_path))
    assert "85 configs synced to 2 dirs" in msg_pia
    assert (tmp_path / "vpns-pia-2" / "server_00.ovpn").is_file()
    assert (tmp_path / "vpns-pia-2" / "ca.rsa.2048.crt").is_file()

    msg_cg = upd.update_gluetun_template(
        str(tmp_path), "vpns-cyberghost", "cyberghost.json", "cg", 2, sync_multi=True, remote_port=443
    )
    assert "2 unique IPv4 synced to 2 dirs" in msg_cg
    cg2_text = (tmp_path / "vpns-cyberghost-2" / "cg_singapore_198-51-100-10.udp.ovpn").read_text(encoding="utf-8")
    assert "remote 198.51.100.10 443" in cg2_text

    # Re-running main with only pia & cyberghost unchanged skips _trigger_reload.
    reloads = []
    monkeypatch.setattr(upd, "_trigger_reload", lambda *a, **kw: reloads.append(True))
    monkeypatch.setattr(upd, "update_nord", lambda *a, **kw: "nord: skipped")
    monkeypatch.setattr(upd, "update_proton", lambda *a, **kw: "proton: skipped")
    monkeypatch.setattr(upd, "GLUETUN_BASE", "https://example.invalid")
    monkeypatch.setattr(
        upd,
        "update_gluetun_template",
        lambda base, folder, json_name, prefix, min_ips, **kw: (
            f"{prefix}: skipped" if folder != "vpns-cyberghost" else (
                "cg: unchanged" if (tmp_path / "vpns-cyberghost-2" / "cg_singapore_198-51-100-10.udp.ovpn").is_file() else ""
            )
        ),
    )
    monkeypatch.setattr(sys, "argv", ["update_ovpn_daily.py", "--base-dir", str(tmp_path)])
    assert upd.main() == 0
    assert reloads == []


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
    assert _srv._ovpn_region_tier("ss_brazil_1-2-3-4.udp.ovpn") == 4
    for fn in (
        "bd-01.protonvpn.udp.ovpn",
        "ss_bangla_1-2-3-4.udp.ovpn",
        "pure_bangladesh_1-2-3-4.udp.ovpn",
        "pk-01.protonvpn.udp.ovpn",
        "ss_pakist_1-2-3-4.udp.ovpn",
        "lk-01.protonvpn.udp.ovpn",
        "ss_srilan_1-2-3-4.udp.ovpn",
        "pure_sri_lanka_1-2-3-4.udp.ovpn",
        "np-01.protonvpn.udp.ovpn",
        "ss_nepal_1-2-3-4.udp.ovpn",
        "bt-01.protonvpn.udp.ovpn",
        "ss_bhutan_1-2-3-4.udp.ovpn",
        "mn-01.protonvpn.udp.ovpn",
        "ss_mongol_1-2-3-4.udp.ovpn",
    ):
        assert _srv._ovpn_region_tier(fn) == 2, fn


def test_probe_failure_does_not_ban_auth(tmp_path):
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

    for _ in range(3):
        mgr._last_fail_kind[abs_cfg] = "auth"
        gw._mark_failed(str(cfg))
    assert gw._auth_fail_streaks.get(str(auth_f), 0) > 0
    assert gw._auth_cooldowns.get(str(auth_f), 0.0) > time.monotonic()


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


def test_region_tiers_include_missing_sea_and_republic_of_korea():
    for fn in (
        "kh-01.protonvpn.udp.ovpn",
        "pure_cambodia_1-2-3-4.udp.ovpn",
        "ss_cambod_1-2-3-4.udp.ovpn",
        "bn-01.protonvpn.udp.ovpn",
        "pure_brunei_1-2-3-4.udp.ovpn",
        "la-01.protonvpn.udp.ovpn",
        "pure_laos_1-2-3-4.udp.ovpn",
        "mm-01.protonvpn.udp.ovpn",
        "pure_myanmar_1-2-3-4.udp.ovpn",
        "ss_myanma_1-2-3-4.udp.ovpn",
        "cg_malaysia_1-2-3-4.udp.ovpn",
        "cg_laopeoplesdemocraticrepu_1-2-3-4.udp.ovpn",
    ):
        assert _srv._ovpn_region_tier(fn) == 1, fn
    for fn in ("pure_republicofkorea_1-2-3-4.udp.ovpn", "republic_of_korea.ovpn", "cg_korea_1-2-3-4.udp.ovpn"):
        assert _srv._ovpn_region_tier(fn) == 2, fn


def test_tier02_clean_rotation_cooldown_scaling_and_fail_escalation(tmp_path):
    pure_dir = tmp_path / "vpns-purevpn"
    ss_dir = tmp_path / "vpns-surfshark"
    pr_dir = tmp_path / "vpns-proton"
    for d in (pure_dir, ss_dir, pr_dir):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")

    # PureVPN: 60 Tier 0-2 unique IPs -> max(90, 60*1.0)=90s; Surfshark: 120 -> 120s; Proton: 160 -> cap 150s; Tier >=3 -> 120s
    for i in range(60):
        (pure_dir / f"pure_sg_{i:03d}.udp.ovpn").write_text(f"client\nproto udp\nremote 198.51.1.{i + 1} 1194\n", encoding="utf-8")
    (pure_dir / "pure_us_001.udp.ovpn").write_text("client\nproto udp\nremote 198.51.10.1 1194\n", encoding="utf-8")
    (pure_dir / "pure_br_001.udp.ovpn").write_text("client\nproto udp\nremote 198.51.10.2 1194\n", encoding="utf-8")

    for i in range(120):
        (ss_dir / f"ss_sg_{i:03d}.udp.ovpn").write_text(f"client\nproto udp\nremote 198.51.2.{i + 1} 1194\n", encoding="utf-8")
    for i in range(160):
        (pr_dir / f"sg-{i:03d}.protonvpn.udp.ovpn").write_text(f"client\nproto udp\nremote 198.51.3.{i + 1} 1194\n", encoding="utf-8")

    class _FakeRotMgr:
        def __init__(self):
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            return True

        async def stop_slot(self, slot: int) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    class _NoopBridge:
        def __init__(self, *a, **kw):
            pass

        async def start(self, *a, **kw):
            pass

        async def stop(self):
            pass

    mgr = _FakeRotMgr()
    gw = _srv.GatewayServer(
        ovpn_dir=[str(pure_dir), str(ss_dir), str(pr_dir)],
        max_slots=6,
        public_ip="127.0.0.1",
        slot_manager=mgr,
    )
    pure_sg = str((pure_dir / "pure_sg_000.udp.ovpn").resolve())
    pure_us = str((pure_dir / "pure_us_001.udp.ovpn").resolve())
    pure_br = str((pure_dir / "pure_br_001.udp.ovpn").resolve())
    ss_sg = str((ss_dir / "ss_sg_000.udp.ovpn").resolve())
    pr_sg = str((pr_dir / "sg-000.protonvpn.udp.ovpn").resolve())

    assert gw._clean_cooldown_for(pure_sg) == 90.0
    assert gw._clean_cooldown_for(ss_sg) == 120.0
    assert gw._clean_cooldown_for(pr_sg) == 150.0
    assert gw._clean_cooldown_for(pure_us) == 120.0
    assert gw._clean_cooldown_for(pure_br) == 120.0

    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _NoopBridge  # type: ignore[misc]
    try:
        async def _run_rot():
            for slot_i, cfg_path, exp_cd, reason in (
                (1, pure_sg, 90.0, "clean"),
                (2, pr_sg, 150.0, "scheduled"),
                (3, pure_sg, 90.0, ""),
                (4, ss_sg, 150.0, "waf"),
            ):
                lid = f"L{slot_i}"
                ent = _srv._SlotEntry(
                    slot=slot_i,
                    port=20000 + slot_i,
                    user="u",
                    passwd="p",
                    proxy_url=f"http://u:p@127.0.0.1:{20000 + slot_i}",
                    cfg=cfg_path,
                    alive=True,
                )
                gw._leases[lid] = _srv._Lease(lid, "c", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {slot_i: ent})
                gw._slot_owners[slot_i] = lid
                gw._reserved_cfgs[slot_i] = cfg_path
                body = {"lease_id": lid, "proxy": ent.proxy_url}
                if reason:
                    body["reason"] = reason
                st, _ = await gw._api_rotate(body)
                assert st == 200
                rem = gw._cooldowns[cfg_path] - time.monotonic()
                assert exp_cd - 5.0 <= rem <= exp_cd + 2.0, (cfg_path, exp_cd, rem)

        asyncio.run(_run_rot())
    finally:
        _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]

    # Transient handshake/probe failure escalation: 300 -> 600 -> 900s (never below COOLDOWN_S)
    fail_cfg = str((pure_dir / "pure_sg_010.udp.ovpn").resolve())
    for expected in (300.0, 600.0, 900.0, 900.0):
        gw._cooldowns.pop(fail_cfg, None)
        mgr._last_fail_kind[fail_cfg] = "probe"
        gw._mark_failed(fail_cfg)
        rem = gw._cooldowns[fail_cfg] - time.monotonic()
        assert expected - 3.0 <= rem <= expected + 2.0, (expected, rem)
    assert gw._auth_cooldowns == {}

    # HTTP 403/429 probe_ban keeps 600s base without banning VPN auth account
    ban_cfg = str((pure_dir / "pure_sg_011.udp.ovpn").resolve())
    mgr._last_fail_kind[ban_cfg] = "probe_ban"
    gw._mark_failed(ban_cfg)
    rem_ban = gw._cooldowns[ban_cfg] - time.monotonic()
    assert 595.0 <= rem_ban <= 602.0, rem_ban
    assert gw._auth_cooldowns == {}


def test_pick_next_config_region_first_strict_cap_and_rested_tier02(tmp_path):
    p_dir = tmp_path / "vpns-proton"
    pure_dir = tmp_path / "vpns-purevpn"
    p_dir.mkdir()
    pure_dir.mkdir()
    (p_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (pure_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")

    p_sgs = []
    for i in range(11):
        f = p_dir / f"sg-{i:02d}.protonvpn.udp.ovpn"
        f.write_text(f"client\nproto udp\nremote 198.51.10.{i + 1} 1194\n", encoding="utf-8")
        p_sgs.append(str(f.resolve()))
    pure_br = pure_dir / "pure_br_01.udp.ovpn"
    pure_us = pure_dir / "pure_us_01.udp.ovpn"
    pure_br.write_text("client\nproto udp\nremote 198.51.20.1 1194\n", encoding="utf-8")
    pure_us.write_text("client\nproto udp\nremote 198.51.20.2 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(p_dir), auth_file=str(p_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=[str(p_dir), str(pure_dir)], max_slots=12, public_ip="127.0.0.1", slot_manager=mgr)

    # Proton already at 3/9 (33% util) vs PureVPN at 0/9 (0% util): coarse region band 0 beats Tier 3/4
    for s in range(1, 4):
        gw._reserved_cfgs[s] = p_sgs[s - 1]
    picked = gw._pick_next_config(set(), allow_cooldown_fallback=False)
    assert picked in p_sgs[3:], f"expected Tier 0 proton over 0%-util PureVPN Tier 3/4, got {picked}"

    # Fill Proton to strict cap 9/9: enforce_cap=True must pick PureVPN Tier 3 (before Tier 4) instead of breaching cap
    for s in range(1, 10):
        gw._reserved_cfgs[s] = p_sgs[s - 1]
    picked_cap = gw._pick_next_config(set(), allow_cooldown_fallback=False)
    assert picked_cap == str(pure_us.resolve())

    # When allow_cooldown_fallback=False, fresh Tier 4 wins; when True, rested healthy Tier 0-2 beats Tier 4
    gw._reserved_cfgs.clear()
    now = time.monotonic()
    gw._cooldowns[str(pure_us.resolve())] = now + 1800.0
    for c in p_sgs:
        gw._cooldowns[c] = now + 280.0
        gw._cooldown_started[c] = (now - 320.0, now + 280.0)
    assert gw._pick_next_config(set(), allow_cooldown_fallback=False) == str(pure_br.resolve())
    assert gw._pick_next_config(set(), allow_cooldown_fallback=True) in p_sgs

    # When ALL configs are on cooldown, rested Tier 0-2 beats Tier 4, and MIN_REST_COOLDOWN_S blocks <60s hot-IP reuse
    gw._cooldowns[str(pure_br.resolve())] = now + 60.0
    gw._cooldown_started[str(pure_br.resolve())] = (now - 240.0, now + 60.0)
    gw._cooldowns[p_sgs[0]] = now + 260.0
    gw._cooldown_started[p_sgs[0]] = (now - 40.0, now + 260.0)
    assert gw._pick_next_config(set(), allow_cooldown_fallback=True) == p_sgs[1]

    # Within Tier 0, shortest remaining cooldown wins once all have rested >= MIN_REST_COOLDOWN_S
    for idx_s, sg_p in enumerate(p_sgs):
        rem_s = 120.0 if idx_s != 5 else 30.0
        gw._cooldowns[sg_p] = now + rem_s
        gw._cooldown_started[sg_p] = (now - (300.0 - rem_s), now + rem_s)
    assert gw._pick_next_config(set(), allow_cooldown_fallback=True) == p_sgs[5]


def test_probe_defaults_rtt_buckets_and_ovpn_timeouts(tmp_path):
    import inspect

    sig = inspect.signature(_srv.probe_socks_mt_api)
    assert sig.parameters["timeout_s"].default == 6.0
    assert sig.parameters["max_rtt_ms"].default == 5500
    assert _srv.OvpnSlotManager.HANDSHAKE_TIMEOUT_S == 6.0

    # _rtt_bucket_for thresholds
    assert _srv.GatewayServer._rtt_bucket_for(200) == 0
    assert _srv.GatewayServer._rtt_bucket_for(449) == 0
    assert _srv.GatewayServer._rtt_bucket_for(450) == 1
    assert _srv.GatewayServer._rtt_bucket_for(799) == 1
    assert _srv.GatewayServer._rtt_bucket_for(None) == 1
    assert _srv.GatewayServer._rtt_bucket_for(800) == 2
    assert _srv.GatewayServer._rtt_bucket_for(1199) == 2
    assert _srv.GatewayServer._rtt_bucket_for(1200) == 3
    assert _srv.GatewayServer._rtt_bucket_for(4500) == 3

    p_dir = tmp_path / "vpns-proton"
    p_dir.mkdir()
    (p_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    c_fast = p_dir / "sg-01.protonvpn.udp.ovpn"
    c_none = p_dir / "sg-02.protonvpn.udp.ovpn"
    c_slow = p_dir / "sg-03.protonvpn.udp.ovpn"
    for idx, f in enumerate((c_fast, c_none, c_slow), 1):
        f.write_text(f"client\nproto udp\nremote 198.51.30.{idx} 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(p_dir), auth_file=str(p_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
    cmd = mgr._build_ovpn_cmd(1, str(c_fast), is_tcp=False)
    assert cmd[cmd.index("--ping") + 1] == "15"
    assert cmd[cmd.index("--ping-exit") + 1] == "90"
    assert cmd[cmd.index("--hand-window") + 1] == "6"

    gw = _srv.GatewayServer(ovpn_dir=str(p_dir), max_slots=3, public_ip="127.0.0.1", slot_manager=mgr)
    mgr._last_rtt_ms[str(c_fast.resolve())] = 300
    mgr._last_rtt_ms[str(c_slow.resolve())] = 950
    # Proven fast (<450ms -> 0) beats untested (None -> 1) which beats 950ms (2)
    assert gw._pick_next_config(set(), allow_cooldown_fallback=False) == str(c_fast.resolve())
    assert gw._pick_next_config({str(c_fast.resolve())}, allow_cooldown_fallback=False) == str(c_none.resolve())


def test_launch_ovpn_probe_retry_rules_and_ban_kind(tmp_path, monkeypatch):
    auth_f = tmp_path / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    cfg = tmp_path / "sg-01.protonvpn.udp.ovpn"
    cfg_txt = "client\nproto udp\nremote 198.51.40.1 1194\n"
    cfg.write_text(cfg_txt, encoding="utf-8")
    abs_cfg = str(cfg.resolve())

    class _FakeProc:
        def __init__(self, pid: int = 1234):
            self.pid = pid
            self.returncode = None

        async def wait(self) -> int:
            await asyncio.sleep(10)
            return 0

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file=str(auth_f), state_dir=str(tmp_path / "st"))
    async def _fake_exec(*args, **kw):
        stdout_fh = kw.get("stdout")
        if stdout_fh is not None and hasattr(stdout_fh, "write"):
            stdout_fh.write("Initialization Sequence Completed\n")
            stdout_fh.flush()
        return _FakeProc(pid=4321)

    async def _fake_pids(_slot: int) -> list[int]:
        return [4321]

    async def _fake_tun(_slot: int) -> bool:
        return True

    async def _fake_tcp(_h: str, _p: int, _proc, timeout_s: float = 1.0) -> bool:
        return True

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)
    mgr._netns_pids = _fake_pids  # type: ignore[method-assign]
    mgr._tun_is_up = _fake_tun  # type: ignore[method-assign]
    mgr._wait_tcp_ready = _fake_tcp  # type: ignore[method-assign]

    async def _run_case(probe_seq: list[tuple[bool, int, str]]) -> tuple[bool, int, str]:
        calls = 0

        async def _fake_probe(_h: str, _p: int, **_kw):
            nonlocal calls
            res = probe_seq[min(calls, len(probe_seq) - 1)]
            calls += 1
            return res

        monkeypatch.setattr(_srv, "probe_socks_mt_api", _fake_probe)
        ms = _FakeProc(pid=4322)
        ok = await mgr._launch_ovpn_and_probe(1, abs_cfg, cfg_txt, ms, True)  # type: ignore[arg-type]
        w = mgr._watchers.pop(1, None)
        if w is not None:
            w.cancel()
            await asyncio.gather(w, return_exceptions=True)
        return ok, calls, mgr._last_fail_kind.get(abs_cfg, "")

    # 1. TimeoutError -> no retry (1 call)
    ok1, c1, k1 = asyncio.run(_run_case([(False, 3000, "TimeoutError")]))
    assert (ok1, c1, k1) == (False, 1, "probe")

    # 2. Slow non-HTTP error (>= 2000ms) -> no retry (1 call)
    ok2, c2, k2 = asyncio.run(_run_case([(False, 2050, "OSError: reset")]))
    assert (ok2, c2, k2) == (False, 1, "probe")

    # 3. Fast transient reset (< 2000ms) -> retries once and succeeds
    ok3, c3, k3 = asyncio.run(_run_case([(False, 120, "ConnectionResetError: reset"), (True, 240, "HTTP 200")]))
    assert (ok3, c3, k3) == (True, 2, "")

    # 4. HTTP 403/429 -> no retry, classified as probe_ban
    ok4, c4, k4 = asyncio.run(_run_case([(False, 220, "HTTP 403")]))
    assert (ok4, c4, k4) == (False, 1, "probe_ban")


def test_bridge_dns_cache_atyp1_ssrf_block_nodelay_and_pipe_drain_guard(monkeypatch):
    import base64
    import ipaddress
    import socket
    import struct

    async def _run():
        _srv.HttpToSocksBridge._DNS_CACHE.clear()
        orig_max = _srv.HttpToSocksBridge._DNS_CACHE_MAX
        socks_reqs: list[tuple[int, str, int]] = []
        nodelay_seen: list[int] = []

        async def _mock_socks(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                g = await r.readexactly(2)
                await r.readexactly(g[1])
                await _srv._send_resp(w, b"\x05\x00")
                hdr = await r.readexactly(4)
                atyp = hdr[3]
                if atyp == 1:
                    host = str(ipaddress.IPv4Address(await r.readexactly(4)))
                elif atyp == 3:
                    ln = (await r.readexactly(1))[0]
                    host = (await r.readexactly(ln)).decode("ascii")
                else:
                    host = str(ipaddress.IPv6Address(await r.readexactly(16)))
                port = struct.unpack("!H", await r.readexactly(2))[0]
                socks_reqs.append((atyp, host, port))
                await _srv._send_resp(w, b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                await r.read(16)
            except Exception:
                pass
            finally:
                await _srv._close_writer(w)

        socks_srv = await asyncio.start_server(_mock_socks, "127.0.0.1", 0)
        socks_port = socks_srv.sockets[0].getsockname()[1]

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_br:
            s_br.bind(("127.0.0.1", 0))
            br_port = s_br.getsockname()[1]

        orig_set_nd = _srv._set_tcp_nodelay

        def _spy_nodelay(writer):
            orig_set_nd(writer)
            sock = writer.get_extra_info("socket") if writer is not None else None
            if sock is not None:
                nodelay_seen.append(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))

        monkeypatch.setattr(_srv, "_set_tcp_nodelay", _spy_nodelay)

        loop = asyncio.get_running_loop()
        orig_gai = loop.getaddrinfo
        gai_calls: list[str] = []

        async def _fake_gai(host, port, **kw):
            gai_calls.append(str(host))
            if host == "public.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
            if host == "rebind.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
            if host == "fallback.test":
                raise socket.gaierror("not found locally")
            return await orig_gai(host, port, **kw)

        monkeypatch.setattr(loop, "getaddrinfo", _fake_gai)

        bridge = _srv.HttpToSocksBridge(host="127.0.0.1", allow_private_targets=False)
        await bridge.start(br_port, "127.0.0.1", socks_port, _srv.make_basic_auth_fn("u1", "p1"))
        tok = base64.b64encode(b"u1:p1").decode("ascii")
        try:
            async def _connect_req(target: str) -> bytes:
                r, w = await asyncio.open_connection("127.0.0.1", br_port)
                await _srv._send_resp(
                    w,
                    f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {tok}\r\n\r\n".encode(),
                )
                resp = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=2.0)
                await _srv._close_writer(w)
                return resp

            # 1. Public domain resolved once -> cached 60s -> sent as ATYP=1 IPv4 both times
            assert b"200 Connection Established" in await _connect_req("public.test:443")
            assert b"200 Connection Established" in await _connect_req("public.test:443")
            assert gai_calls == ["public.test"]
            assert socks_reqs[-2:] == [(1, "93.184.216.34", 443), (1, "93.184.216.34", 443)]
            assert nodelay_seen and all(v != 0 for v in nodelay_seen)

            # 2. DNS-rebinding to 127.0.0.1 -> 403 Forbidden, never touches SOCKS5
            before_n = len(socks_reqs)
            assert b"403 Forbidden" in await _connect_req("rebind.test:80")
            assert len(socks_reqs) == before_n

            # 3. DNS lookup failure -> falls back to ATYP=3 domain
            assert b"200 Connection Established" in await _connect_req("fallback.test:443")
            assert socks_reqs[-1] == (3, "fallback.test", 443)

            # 4. Bounded cache size eviction
            _srv.HttpToSocksBridge._DNS_CACHE.clear()
            _srv.HttpToSocksBridge._DNS_CACHE_MAX = 2
            for h in ("a.test", "b.test", "c.test"):
                async def _g(host, port, **kw):
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
                monkeypatch.setattr(loop, "getaddrinfo", _g)
                await _srv.HttpToSocksBridge._resolve_ipv4(h)
            assert len(_srv.HttpToSocksBridge._DNS_CACHE) <= 2
        finally:
            _srv.HttpToSocksBridge._DNS_CACHE_MAX = orig_max
            _srv.HttpToSocksBridge._DNS_CACHE.clear()
            await bridge.stop()
            socks_srv.close()
            await socks_srv.wait_closed()

        # 5. _pipe uses 65536 read chunks and guards dst.drain() on write buffer >= 65536
        read_sizes: list[int] = []

        class _FakeReader:
            def __init__(self, chunks: list[bytes]):
                self._chunks = list(chunks)

            async def read(self, n: int) -> bytes:
                read_sizes.append(n)
                return self._chunks.pop(0) if self._chunks else b""

        class _FakeTransport:
            def __init__(self, buf_sz: int):
                self._buf_sz = buf_sz

            def get_write_buffer_size(self) -> int:
                return self._buf_sz

        class _FakeWriter:
            def __init__(self, buf_sz: int):
                self.transport = _FakeTransport(buf_sz)
                self.written: list[bytes] = []
                self.drain_calls = 0

            def write(self, data: bytes) -> None:
                self.written.append(data)

            async def drain(self) -> None:
                self.drain_calls += 1

            def can_write_eof(self) -> bool:
                return False

            def close(self) -> None:
                pass

        w_small = _FakeWriter(buf_sz=1024)
        assert await _srv._pipe(_FakeReader([b"abc"]), w_small) is True  # type: ignore[arg-type]
        assert read_sizes[0] == 65536 and w_small.drain_calls == 0

        w_full = _FakeWriter(buf_sz=65536)
        assert await _srv._pipe(_FakeReader([b"xyz"]), w_full) is True  # type: ignore[arg-type]
        assert w_full.drain_calls == 1

    asyncio.run(_run())


def test_setup_slot_netns_batched_resolv_and_skip_missing_stop(tmp_path, monkeypatch):
    import io
    import os
    import shutil

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file="", state_dir=str(tmp_path / "st"))
    written_files: dict[str, str] = {}
    orig_open = open
    orig_makedirs = os.makedirs

    def _fake_makedirs(path, *a, **kw):
        if str(path).replace("\\", "/").startswith("/etc/netns/"):
            return
        return orig_makedirs(path, *a, **kw)

    class _CaptureFile(io.StringIO):
        def __init__(self, key: str):
            super().__init__()
            self._key = key

        def __exit__(self, *a):
            written_files[self._key] = self.getvalue()
            super().__exit__(*a)

    def _fake_open(path, mode="r", *a, **kw):
        norm = str(path).replace("\\", "/")
        if norm.startswith("/etc/netns/") and "w" in mode:
            return _CaptureFile(norm)
        return orig_open(path, mode, *a, **kw)

    monkeypatch.setattr(os, "makedirs", _fake_makedirs)
    monkeypatch.setattr("builtins.open", _fake_open)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/sbin/{name}" if "ip6tables" in name else None)
    monkeypatch.setattr(mgr, "_netns_exists", lambda _s: False)

    calls: list[tuple[tuple[str, ...], bytes | None]] = []
    fail_first_ipt = {"val": False}

    async def _fake_run(*args: str, timeout_s: float = 15.0, input_data: bytes | None = None):
        calls.append((args, input_data))
        if "iptables-restore" in args and fail_first_ipt["val"]:
            fail_first_ipt["val"] = False
            return 1, "", "xt_owner missing"
        return 0, "", ""

    mgr._run = _fake_run  # type: ignore[method-assign]

    # 1. stop_slots_batch skips all subprocess calls when netns doesn't exist
    asyncio.run(mgr.stop_slots_batch([9]))
    assert calls == []

    # 2. _setup_slot_netns uses 5 batched calls (ip -batch -, sysctl, ip6tables-restore, ip -n -batch -, iptables-restore)
    ok = asyncio.run(mgr._setup_slot_netns(7))
    assert ok is True
    assert len(calls) == 5, calls
    assert calls[0][0] == ("ip", "-batch", "-") and b"netns add ovns7" in (calls[0][1] or b"")
    assert calls[1][0][:4] == ("ip", "netns", "exec", "ovns7") and "sysctl" in calls[1][0]
    assert calls[2][0] == ("ip", "netns", "exec", "ovns7", "ip6tables-restore", "-w", "5")
    assert calls[3][0] == ("ip", "-n", "ovns7", "-batch", "-") and b"route add default" in (calls[3][1] or b"")
    assert calls[4][0] == ("ip", "netns", "exec", "ovns7", "iptables-restore", "-w", "5")
    assert b"--uid-owner" in (calls[4][1] or b"") and b"169.254.0.0/16" in (calls[4][1] or b"")
    assert "options timeout:1 attempts:2 single-request-reopen" in written_files["/etc/netns/ovns7/resolv.conf"]

    # 3. xt_owner failure retries base anti-SSRF rules cleanly and returns False
    calls.clear()
    fail_first_ipt["val"] = True
    ok_fb = asyncio.run(mgr._setup_slot_netns(7))
    assert ok_fb is False
    ipt_calls = [c for c in calls if "iptables-restore" in c[0]]
    assert len(ipt_calls) == 2
    assert b"--uid-owner" in (ipt_calls[0][1] or b"")
    assert b"--uid-owner" not in (ipt_calls[1][1] or b"") and b"169.254.0.0/16" in (ipt_calls[1][1] or b"")


def test_pidfd_child_watcher_and_clean_timeout_cancellation(tmp_path, monkeypatch):
    import os
    import sys

    installed = []

    class _DummyWatcher:
        pass

    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "linux")
        m.setattr(sys, "version_info", (3, 11, 9, "final", 0))
        m.setattr(os, "pidfd_open", lambda pid: 0, raising=False)
        m.setattr(asyncio, "PidfdChildWatcher", _DummyWatcher, raising=False)
        m.setattr(asyncio, "set_child_watcher", lambda w: installed.append(w), raising=False)
        assert _srv._install_pidfd_child_watcher() is True
        assert len(installed) == 1 and isinstance(installed[0], _DummyWatcher)

        installed.clear()
        m.setattr(sys, "version_info", (3, 12, 0, "final", 0))
        assert _srv._install_pidfd_child_watcher() is False and installed == []

    # Verify stop_slots_batch timeout + _api_lease timeout/cancellation emit zero unretrieved future warnings
    (tmp_path / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (tmp_path / "sg-01.protonvpn.udp.ovpn").write_text("client\nproto udp\nremote 198.51.50.1 1194\n", encoding="utf-8")

    async def _run_clean():
        loop = asyncio.get_running_loop()
        loop_errors: list[dict] = []
        loop.set_exception_handler(lambda _l, ctx: loop_errors.append(ctx))

        class _SlowProc:
            def __init__(self):
                self.pid = 99999
                self.returncode = None
                self.killed = False

            def terminate(self):
                pass

            def kill(self):
                self.killed = True
                self.returncode = -9

            async def wait(self):
                if not self.killed:
                    await asyncio.sleep(5.0)
                return self.returncode or 0

        mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file="", state_dir=str(tmp_path / "st"))
        mgr.STOP_WAIT_S = 0.05
        monkeypatch.setattr(mgr, "_netns_exists", lambda _s: False)
        sp = _SlowProc()
        mgr._slots[1] = ("x.ovpn", [sp])  # type: ignore[list-item]
        await mgr.stop_slots_batch([1])
        assert sp.killed is True

        # _api_lease cancellation while _start_one is awaiting must not leak _GatheringFuture
        class _HangingMgr:
            async def start_slot(self, slot: int, cfg: str) -> bool:
                await asyncio.sleep(5.0)
                return True

            async def stop_slot(self, slot: int) -> None:
                pass

            async def stop_slots_batch(self, slots: list[int]) -> None:
                pass

            async def stop_all(self) -> None:
                pass

        gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=_HangingMgr())
        lease_task = asyncio.create_task(gw._api_lease({"count": 1, "client": "c1"}))
        await asyncio.sleep(0.05)
        lease_task.cancel()
        try:
            await lease_task
        except asyncio.CancelledError:
            pass
        assert gw._slot_owners == {} and gw._pending_leases == {}

        # _run timeout kills and reaps child cleanly
        import pytest
        mgr_real = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file="", state_dir=str(tmp_path / "st"))
        with pytest.raises(asyncio.TimeoutError):
            await mgr_real._run(sys.executable, "-c", "import time; time.sleep(5)", timeout_s=0.1)

        await asyncio.sleep(0.02)
        import gc
        gc.collect()
        assert loop_errors == [], loop_errors

    asyncio.run(_run_clean())


def test_api_lease_allow_partial_clamps_available_slots_and_configs(tmp_path):
    for i in range(4):
        (tmp_path / f"sg-{i:02d}.protonvpn.udp.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.60.{i + 1} 1194\n", encoding="utf-8"
        )

    class _FastMgr:
        async def start_slot(self, slot: int, cfg: str) -> bool:
            return True

        async def stop_slot(self, slot: int) -> None:
            pass

        async def stop_slots_batch(self, slots: list[int]) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    class _NoopBridge:
        def __init__(self, *a, **kw):
            pass

        async def start(self, *a, **kw):
            pass

        async def stop(self):
            pass

    gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=3, public_ip="127.0.0.1", slot_manager=_FastMgr())
    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _NoopBridge  # type: ignore[misc]
    try:
        async def _run():
            # Take 1 of 3 slots -> 2 free slots left
            st1, d1 = await gw._api_lease({"count": 1, "client": "a"})
            assert st1 == 200 and len(d1["proxies"]) == 1

            # allow_partial=False still returns 409 when requesting 5 > 2 free slots
            st_409, _ = await gw._api_lease({"count": 5, "client": "b", "allow_partial": False})
            assert st_409 == 409

            # allow_partial=True clamps count to min(5, 2, 3) = 2 instead of returning 409
            st2, d2 = await gw._api_lease({"count": 5, "client": "b", "allow_partial": True})
            assert st2 == 200 and len(d2["proxies"]) == 2

            # Now 0 free slots remain -> allow_partial=True MUST return 409
            st_zero, _ = await gw._api_lease({"count": 2, "client": "c", "allow_partial": True})
            assert st_zero == 409

            await gw._release_lease(d1["lease_id"])
            await gw._release_lease(d2["lease_id"])

            # Clamp by avail_cfgs when configs < free_slots
            gw_cfg = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=6, public_ip="127.0.0.1", slot_manager=_FastMgr())
            st3, d3 = await gw_cfg._api_lease({"count": 6, "client": "d", "allow_partial": True})
            assert st3 == 200 and len(d3["proxies"]) == 4
            # 0 unused configs left -> 409
            st_nocfg, _ = await gw_cfg._api_lease({"count": 1, "client": "e", "allow_partial": True})
            assert st_nocfg == 409
            await gw_cfg._release_lease(d3["lease_id"])

        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]


def test_mark_failed_enforces_cooldown_s_floor_across_fail_kinds(tmp_path):
    auth_f = tmp_path / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    cfgs = []
    for i, fk in enumerate(("", "probe", "handshake", "auth", "probe_ban")):
        p = tmp_path / f"sg-{i:02d}.protonvpn.udp.ovpn"
        p.write_text(f"client\nproto udp\nremote 198.51.70.{i + 1} 1194\n", encoding="utf-8")
        cfgs.append((str(p.resolve()), fk))

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), auth_file=str(auth_f), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
    assert gw.FAIL_COOLDOWN_S >= gw.COOLDOWN_S
    # Even if FAIL_COOLDOWN_S is lowered, COOLDOWN_S remains the minimum floor.
    gw.FAIL_COOLDOWN_S = 60.0
    for cfg_path, fk in cfgs:
        if fk:
            mgr._last_fail_kind[cfg_path] = fk
        gw._mark_failed(cfg_path)
        rem = gw._cooldowns[cfg_path] - time.monotonic()
        assert rem >= gw.COOLDOWN_S - 2.0, (fk, rem)


def test_api_rotate_timeout_bounds_stuck_rotate_and_cleans_reservation(tmp_path):
    for i in range(3):
        (tmp_path / f"sg-{i:02d}.protonvpn.udp.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.71.{i + 1} 1194\n", encoding="utf-8"
        )

    class _StuckRotMgr:
        def __init__(self):
            self.stopped: list[int] = []
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            await asyncio.sleep(10.0)
            return True

        async def stop_slot(self, slot: int) -> None:
            self.stopped.append(slot)

        async def stop_all(self) -> None:
            pass

    mgr = _StuckRotMgr()
    gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
    assert gw.ROTATE_TIMEOUT_S == 50.0
    gw.ROTATE_TIMEOUT_S = 0.12

    orig_cfg = gw._configs[0]
    ent = _srv._SlotEntry(
        slot=1,
        port=20001,
        user="u1",
        passwd="p1",
        proxy_url="http://u1:p1@127.0.0.1:20001",
        cfg=orig_cfg,
        alive=True,
    )
    gw._leases["L1"] = _srv._Lease("L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent})
    gw._slot_owners[1] = "L1"
    gw._reserved_cfgs[1] = orig_cfg

    t0 = time.monotonic()
    st, res = asyncio.run(gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url}))
    elapsed = time.monotonic() - t0
    assert st == 503 and res == {"ok": False, "error": "rotate timed out"}
    assert elapsed < 1.0, elapsed
    assert 1 not in gw._reserved_cfgs
    assert 1 in mgr.stopped


def test_unexpected_exit_auto_recovers_dead_slot_and_stop_cancels_tasks(tmp_path):
    for i in range(4):
        (tmp_path / f"sg-{i:02d}.protonvpn.udp.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.72.{i + 1} 1194\n", encoding="utf-8"
        )

    class _RecovMgr:
        def __init__(self, fail_cfgs: set[str], hang: bool = False):
            self.fail_cfgs = set(fail_cfgs)
            self.hang = hang
            self.started: list[tuple[int, str]] = []
            self.stopped: list[int] = []
            self.cancelled = False
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def start_slot(self, slot: int, cfg: str) -> bool:
            self.started.append((slot, cfg))
            if self.hang:
                try:
                    await asyncio.sleep(10.0)
                except asyncio.CancelledError:
                    self.cancelled = True
                    raise
            return cfg not in self.fail_cfgs

        async def stop_slot(self, slot: int) -> None:
            self.stopped.append(slot)

        async def stop_slots_batch(self, slots: list[int]) -> None:
            self.stopped.extend(slots)

        async def stop_all(self) -> None:
            pass

    class _FakeBridge:
        instances: list["_FakeBridge"] = []

        def __init__(self, *a, **kw):
            self.started_args: tuple | None = None
            self.stopped = False
            _FakeBridge.instances.append(self)

        async def start(self, port, host, socks_port, auth_fn):
            self.started_args = (port, host, socks_port, auth_fn("u1", "p1"))

        async def stop(self):
            self.stopped = True

    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _FakeBridge  # type: ignore[misc]
    try:
        async def _run():
            # 1. Crash on dead_cfg -> skips failing next candidate -> recovers on 2nd candidate keeping port/creds
            dead_cfg = gw._configs[0]
            fail_first = gw._configs[1]
            mgr.fail_cfgs.add(fail_first)
            old_br = _FakeBridge()
            ent = _srv._SlotEntry(
                slot=1,
                port=20555,
                user="u1",
                passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20555",
                cfg=dead_cfg,
                bridge=old_br,  # type: ignore[arg-type]
                alive=True,
            )
            gw._leases["L1"] = _srv._Lease("L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent})
            gw._slot_owners[1] = "L1"
            gw._reserved_cfgs[1] = dead_cfg

            await gw._handle_unexpected_exit(1, dead_cfg)
            assert old_br.stopped is True
            for _ in range(40):
                if ent.alive:
                    break
                await asyncio.sleep(0.01)

            assert ent.alive is True
            assert ent.cfg not in ("", dead_cfg, fail_first)
            assert gw._reserved_cfgs.get(1) == ent.cfg
            assert ent.port == 20555 and ent.user == "u1" and ent.passwd == "p1"
            assert isinstance(ent.bridge, _FakeBridge)
            assert ent.bridge.started_args == (20555, "198.18.1.2", 1080, True)
            assert gw._recovery_tasks == set()
            await gw.stop()

            # 2. GatewayServer.stop() cancels in-flight recovery tasks cleanly
            hang_mgr = _RecovMgr(set(), hang=True)
            gw2 = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=hang_mgr)
            ent2 = _srv._SlotEntry(
                slot=1,
                port=20556,
                user="u1",
                passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20556",
                cfg=gw2._configs[0],
                alive=True,
            )
            gw2._leases["L2"] = _srv._Lease("L2", "c2", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent2})
            gw2._slot_owners[1] = "L2"
            gw2._reserved_cfgs[1] = gw2._configs[0]

            await gw2._handle_unexpected_exit(1, gw2._configs[0])
            await asyncio.sleep(0.02)
            assert len(gw2._recovery_tasks) == 1
            await gw2.stop()
            assert hang_mgr.cancelled is True
            assert gw2._recovery_tasks == set()
            assert gw2._reserved_cfgs == {}

        mgr = _RecovMgr(set())
        gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]


def test_status_logs_buffer_compacts_redacts_caps_and_cleans_handler(tmp_path):
    vpns = tmp_path / "vpns-proton-3"
    vpns.mkdir()
    (vpns / "nl-701.protonvpn.udp.ovpn").write_text("client\nproto udp\nremote 198.51.73.1 1194\n", encoding="utf-8")

    class _NoopMgr:
        async def stop_all(self) -> None:
            pass

    async def _run():
        before_n = len(_srv.LOG.handlers)
        gw = _srv.GatewayServer(ovpn_dir=str(vpns), max_slots=1, public_ip="127.0.0.1", slot_manager=_NoopMgr())
        assert gw._log_buf in _srv.LOG.handlers
        assert len(_srv.LOG.handlers) == before_n + 1

        try:
            _srv.LOG.info("unrelated noise should be ignored")
            _srv.LOG.warning("Unknown child process 999")
            _srv.LOG.warning("slot 1 auth failed for /root/ufasvpn/vpns-proton-3/nl-701.protonvpn.udp.ovpn")
            _srv.LOG.error(
                "bridge error http://u1:secretpass@127.0.0.1:20001 Bearer tok_abc123 "
                "on /root/ufasvpn/vpns-pia/us_chicago.ovpn " + ("x" * 160)
            )
            await gw._api_reload()
            _srv.LOG.info("slot 1 auto-recovered lease L1 with nl-701.protonvpn.udp.ovpn")

            st, payload = await gw._api_status()
            assert st == 200 and isinstance(payload.get("logs"), list)
            logs = payload["logs"]
            msgs = [e["msg"] for e in logs]
            assert all(set(e.keys()) == {"ts", "lvl", "msg"} and isinstance(e["ts"], int) for e in logs)
            assert not any("unrelated noise" in m or "Unknown child process" in m for m in msgs)
            assert any(e["lvl"] == "WARN" and "vpns-proton-3/nl-701" in e["msg"] and ".ovpn" not in e["msg"] for e in logs)
            err_e = next(e for e in logs if e["lvl"] == "ERR")
            assert "secretpass" not in err_e["msg"] and "tok_abc123" not in err_e["msg"]
            assert "vpns-pia/us_chicago" in err_e["msg"] and len(err_e["msg"]) <= 140
            assert any(e["lvl"] == "INFO" and "Hot-reloaded" in e["msg"] for e in logs)
            assert any(e["lvl"] == "INFO" and "auto-recovered" in e["msg"] and "nl-701" in e["msg"] for e in logs)

            # Cap history at maxlen=35
            for i in range(40):
                _srv.LOG.warning("burst warning #%d", i)
            _, payload2 = await gw._api_status()
            assert len(payload2["logs"]) == 35
            assert payload2["logs"][0]["msg"] == "burst warning #5"
            assert payload2["logs"][-1]["msg"] == "burst warning #39"
        finally:
            await gw.stop()

        assert gw._log_buf not in _srv.LOG.handlers
        assert len(_srv.LOG.handlers) == before_n

        # Verify zero handler leak across multiple instances
        gw2 = _srv.GatewayServer(ovpn_dir=str(vpns), max_slots=1, public_ip="127.0.0.1", slot_manager=_NoopMgr())
        await gw2.stop()
        assert len(_srv.LOG.handlers) == before_n

    asyncio.run(_run())


def test_provider_hma_and_gateway_auth_list_add_check_remove(tmp_path):
    import base64
    import io
    import json
    import socket
    import zipfile

    assert _srv._provider_label("/x/vpns-hma/uk.ovpn") == "hma"
    assert _srv._provider_label("/x/vpns-hma-2/sg.ovpn") == "hma"
    assert _srv.GatewayServer._auth_cap_for("/vpns-hma/auth.txt") == 2

    d_nord = tmp_path / "vpns-nord"
    d_nord.mkdir()
    (d_nord / "auth.txt").write_text("mysecretuser\nmysecretpass\n", encoding="utf-8")
    (d_nord / "sg1.nordvpn.com.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")

    unit_file = tmp_path / "ufasproxy.service"
    unit_file.write_text(
        "[Service]\nExecStart=/usr/bin/python3 /root/ufasproxy/server.py "
        f"--ovpn-dir {d_nord.as_posix()} --udp-only --port 8080\n",
        encoding="utf-8",
    )

    class _NoopMgr:
        def __init__(self):
            self.ovpn_dir = ""
            self._cfg_auth = {}
            self.auth_file = ""

        async def stop_all(self) -> None:
            pass

    probe_outcomes: dict[str, str] = {}
    probe_calls: list[tuple[str, str]] = []

    async def _fake_probe(cfg_path: str, auth_path: str) -> str:
        probe_calls.append((cfg_path, auth_path))
        bdir = Path(auth_path).parent.name
        cfg_name = Path(cfg_path).name
        if f"{bdir}/{cfg_name}" in probe_outcomes:
            return probe_outcomes[f"{bdir}/{cfg_name}"]
        return probe_outcomes.get(bdir, "OK")

    async def _http_req(port: int, method: str, path: str, token: str, body: dict | None = None) -> tuple[int, dict]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {token}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(raw_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + raw_body
        writer.write(req)
        await writer.drain()
        resp = await reader.read()
        writer.close()
        await writer.wait_closed()
        head_b, _, body_b = resp.partition(b"\r\n\r\n")
        status_code = int(head_b.decode("latin-1").split("\r\n")[0].split()[1])
        return status_code, json.loads(body_b.decode("utf-8"))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_api, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_px:
        s_api.bind(("127.0.0.1", 0))
        s_px.bind(("127.0.0.1", 0))
        api_port = s_api.getsockname()[1]
        px_port = s_px.getsockname()[1]

    async def _run():
        gw = _srv.GatewayServer(
            ovpn_dir=[str(d_nord)],
            host="127.0.0.1",
            port=api_port,
            token="tok-test",
            base_proxy_port=px_port,
            max_slots=20,
            public_ip="127.0.0.1",
            slot_manager=_NoopMgr(),
            auth_check_interval_s=900.0,
            auth_probe_fn=_fake_probe,
        )
        gw._systemd_unit_path = str(unit_file)
        await gw.start()
        try:
            assert gw._auth_check_task is not None and not gw._auth_check_task.done()

            # 1. GET /auths masks username and never exposes password
            st, res = await _http_req(api_port, "GET", "/auths", "tok-test")
            assert st == 200 and res["ok"] is True
            assert len(res["auths"]) == 1
            a0 = res["auths"][0]
            assert a0["name"] == "vpns-nord" and a0["provider"] == "nord"
            assert a0["user_masked"] == "mys***" and "mysecret" not in json.dumps(res)
            assert a0["ovpn_count"] == 1 and a0["cap"] == 2 and a0["expire_at"] is None
            assert gw.max_slots == 2

            # 2. POST /auths/add copies sibling configs; AUTH_FAILED rejects 400 cleanly without leaking dir
            probe_outcomes["vpns-nord-2"] = "AUTH_FAILED"
            st, res = await _http_req(
                api_port, "POST", "/auths/add", "tok-test",
                {"provider": "nord", "username": "baduser", "password": "badpass", "expire_days": 3},
            )
            assert st == 400 and res["ok"] is False and "AUTH_FAILED" in res["error"]
            assert not (tmp_path / "vpns-nord-2").exists()
            assert gw.max_slots == 2

            # 3. POST /auths/add with valid auth activates, writes expire.txt, updates unit & hot-reloads max_slots
            probe_outcomes["vpns-nord-2"] = "OK"
            st, res = await _http_req(
                api_port, "POST", "/auths/add", "tok-test",
                {"provider": "nord", "username": "gooduser", "password": "goodpass", "expire_days": 5},
            )
            assert st == 200 and res == {
                "ok": True,
                "dir": "vpns-nord-2",
                "provider": "nord",
                "ovpn_count": 1,
                "probe": "OK",
                "max_slots": 4,
            }
            assert (tmp_path / "vpns-nord-2" / "auth.txt").is_file()
            assert (tmp_path / "vpns-nord-2" / "expire.txt").is_file()
            assert gw.max_slots == 4
            assert "vpns-nord-2" in unit_file.read_text(encoding="utf-8")

            # 4. POST /auths/add via zip upload for hma (cap=2) + zip-slip check
            bad_zip = io.BytesIO()
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../evil.ovpn", "client\n")
            st, res = await _http_req(
                api_port, "POST", "/auths/add", "tok-test",
                {
                    "provider": "hma",
                    "username": "hmauser",
                    "password": "hmapass",
                    "ovpn_zip_b64": base64.b64encode(bad_zip.getvalue()).decode("ascii"),
                },
            )
            assert st == 400 and "unsafe path" in res["error"]
            assert not (tmp_path / "vpns-hma").exists()

            good_zip = io.BytesIO()
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("sub/uk.ovpn", "client\nproto udp\nremote 198.51.100.50 1194\n")
                zf.writestr("sub/sg.ovpn", "client\nproto udp\nremote 198.51.100.51 1194\n")
            probe_outcomes["vpns-hma"] = "OK"
            st, res = await _http_req(
                api_port, "POST", "/auths/add", "tok-test",
                {
                    "provider": "hma",
                    "username": "hmauser",
                    "password": "hmapass",
                    "ovpn_zip_b64": base64.b64encode(good_zip.getvalue()).decode("ascii"),
                },
            )
            assert st == 200 and res["dir"] == "vpns-hma" and res["provider"] == "hma"
            assert res["ovpn_count"] == 2 and res["max_slots"] == 6

            # 4b. Body > 64KB rejected on /lease (413) but allowed on /auths/add (ovpn_files)
            st, res = await _http_req(
                api_port, "POST", "/lease", "tok-test",
                {"count": 1, "client": "x" * 70000},
            )
            assert st == 413
            probe_outcomes["vpns-hma-2"] = "OK"
            pad_comment = "# " + ("a" * 70000) + "\n"
            st, res = await _http_req(
                api_port, "POST", "/auths/add", "tok-test",
                {
                    "provider": "hma",
                    "username": "hma2",
                    "password": "p2",
                    "ovpn_files": [{"name": "uk2.ovpn", "content": pad_comment + "client\nproto udp\nremote 198.51.100.52 1194\n"}],
                },
            )
            assert st == 200 and res["dir"] == "vpns-hma-2" and res["max_slots"] == 8

            # 5. Active slot skips probe, TTL cache skips repeat probe when force=False
            probe_calls.clear()
            gw._reserved_cfgs[1] = str(tmp_path / "vpns-hma" / "sg.ovpn")
            st, res = await _http_req(api_port, "POST", "/auths/check", "tok-test", {"force": False})
            assert st == 200
            probed_dirs = {Path(ap).parent.name for _, ap in probe_calls}
            assert "vpns-hma" not in probed_dirs  # active slot skipped
            assert "vpns-hma-2" not in probed_dirs  # fresh cache within TTL skipped
            gw._reserved_cfgs.pop(1, None)

            # 6. POST /auths/remove removes vpns-nord-2 and vpns-hma-2, backs up .ovpn, updates unit & max_slots
            st, res = await _http_req(api_port, "POST", "/auths/remove", "tok-test", {"name": "vpns-nord-2"})
            assert st == 200 and res == {"ok": True, "removed": "vpns-nord-2", "max_slots": 6, "active_slots": 0}
            assert not (tmp_path / "vpns-nord-2").exists()
            assert (tmp_path / "_ovpn_backup" / "nord" / "sg1.nordvpn.com.udp.ovpn").is_file()
            assert "vpns-nord-2" not in unit_file.read_text(encoding="utf-8")
            st, res = await _http_req(api_port, "POST", "/auths/remove", "tok-test", {"name": "vpns-hma-2"})
            assert st == 200 and res["max_slots"] == 4
        finally:
            await gw.stop()
        assert gw._auth_check_task is None

    asyncio.run(_run())


def test_probe_auth_check_expiry_2x_auth_fail_timeout_and_last_dir_guard(tmp_path):
    d1 = tmp_path / "vpns-proton"
    d2 = tmp_path / "vpns-cyberghost"
    d3 = tmp_path / "vpns-hma"
    d4 = tmp_path / "vpns-pia"
    for d in (d1, d2, d3, d4):
        d.mkdir()
        (d / "auth.txt").write_text("user1234\npass1234\n", encoding="utf-8")

    # d1: 1 config, expired via expire.txt
    (d1 / "sg1.protonvpn.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    (d1 / "expire.txt").write_text(f"{int(time.time()) - 60}\n", encoding="utf-8")

    # d2: 2 configs, only 1st AUTH_FAILED and 2nd OK -> must stay OK!
    (d2 / "sg_1.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.2 443\n", encoding="utf-8")
    (d2 / "sg_2.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.3 443\n", encoding="utf-8")

    # d3: 2 configs, BOTH AUTH_FAILED -> must be removed!
    (d3 / "sg_1.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.4 1194\n", encoding="utf-8")
    (d3 / "sg_2.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.5 1194\n", encoding="utf-8")

    # d4: 2 configs, both TIMEOUT -> must NEVER be removed!
    (d4 / "sg_1.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.6 1198\n", encoding="utf-8")
    (d4 / "sg_2.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.7 1198\n", encoding="utf-8")

    class _NoopMgr:
        async def stop_all(self) -> None:
            pass

    async def _probe(cfg_path: str, auth_path: str) -> str:
        bdir = Path(auth_path).parent.name
        cname = Path(cfg_path).name
        if bdir == "vpns-cyberghost":
            return "AUTH_FAILED" if cname == "sg_1.udp.ovpn" else "OK"
        if bdir == "vpns-hma":
            return "AUTH_FAILED"
        if bdir == "vpns-pia":
            return "TIMEOUT"
        return "OK"

    async def _run():
        gw = _srv.GatewayServer(
            ovpn_dir=[str(d1), str(d2), str(d3), str(d4)],
            max_slots=30,
            public_ip="127.0.0.1",
            slot_manager=_NoopMgr(),
            auth_check_interval_s=0.0,
            auth_probe_fn=_probe,
        )
        try:
            st, res = await gw._api_auths_check({"force": True})
            assert st == 200 and res["ok"] is True
            assert sorted(res["removed"]) == ["vpns-hma", "vpns-proton"]
            assert not d1.exists() and not d3.exists()
            assert d2.exists() and d4.exists()
            assert (tmp_path / "_ovpn_backup" / "proton" / "sg1.protonvpn.udp.ovpn").is_file()
            assert (tmp_path / "_ovpn_backup" / "hma" / "sg_1.udp.ovpn").is_file()
            by_name = {c["name"]: c for c in res["checked"]}
            assert by_name["vpns-cyberghost"]["status"] == "OK"
            assert by_name["vpns-pia"]["status"] == "TIMEOUT"

            # Never remove the last remaining directory even if expired
            assert await gw._remove_auth_dir(str(d2), "manual") is True
            assert len(gw._ovpn_dirs_list()) == 1
            (d4 / "expire.txt").write_text("1000\n", encoding="utf-8")
            st2, res2 = await gw._api_auths_check({"force": True})
            assert st2 == 200 and res2["removed"] == []
            assert d4.exists()
        finally:
            await gw.stop()

    asyncio.run(_run())


def test_expire_vpn_auths_offline_fallback_supports_cyberghost_and_hma(tmp_path):
    import expire_vpn_auths as eva

    d_cg = tmp_path / "vpns-cyberghost"
    d_hma = tmp_path / "vpns-hma"
    for d in (d_cg, d_hma):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")
        (d / "s1.udp.ovpn").write_text("client\n", encoding="utf-8")
    (d_cg / "expire.txt").write_text(f"{int(time.time()) - 10}\n", encoding="utf-8")

    svc = tmp_path / "ufasproxy.service"
    svc.write_text(
        f"[Service]\nExecStart=/usr/bin/python3 /root/ufasproxy/server.py --ovpn-dir {d_cg.as_posix()} {d_hma.as_posix()} --udp-only\n",
        encoding="utf-8",
    )
    backup_root = tmp_path / "_ovpn_backup"
    orig_which = eva.shutil.which
    eva.shutil.which = lambda _name: None  # skip systemctl on host
    try:
        rc = eva.main([
            "--gateway-url", "http://127.0.0.1:1",
            "--token-env", str(tmp_path / "missing.env"),
            "--svc-path", str(svc),
            "--backup-root", str(backup_root),
        ])
    finally:
        eva.shutil.which = orig_which
    assert rc == 0
    assert not d_cg.exists() and d_hma.exists()
    assert (backup_root / "cyberghost" / "s1.udp.ovpn").is_file()
    assert "vpns-cyberghost" not in svc.read_text(encoding="utf-8")
    assert "vpns-hma" in svc.read_text(encoding="utf-8")


def test_handshake_failures_do_not_ban_healthy_auth_account(tmp_path):
    pure_dir = tmp_path / "vpns-purevpn"
    pia_dir = tmp_path / "vpns-pia"
    for d in (pure_dir, pia_dir):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")

    pure_cfgs = []
    for i in range(6):
        p = pure_dir / f"pure_sg_{i:02d}.udp.ovpn"
        p.write_text(f"client\nproto udp\nremote 198.51.80.{i + 1} 1194\n", encoding="utf-8")
        pure_cfgs.append(str(p.resolve()))
    pia_cfg = pia_dir / "sg_pia.ovpn"
    pia_cfg.write_text("client\nproto udp\nremote 198.51.81.1 1194\n", encoding="utf-8")
    pia_abs = str(pia_cfg.resolve())

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(pure_dir), auth_file=str(pure_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=[str(pure_dir), str(pia_dir)], max_slots=4, public_ip="127.0.0.1", slot_manager=mgr)

    pure_ak = gw._cfg_meta[pure_cfgs[0]][2]
    for cfg in pure_cfgs[:5]:
        mgr._last_fail_kind[cfg] = "handshake"
        gw._mark_failed(cfg)

    assert gw._auth_fail_streaks.get(pure_ak, 0) == 0
    assert gw._auth_cooldowns.get(pure_ak, 0.0) == 0.0

    # Even with pia on cooldown, fresh purevpn config must still be selected over cooled-down pia.
    gw._cooldowns[pia_abs] = time.monotonic() + 600.0
    assert gw._pick_next_config(set(), allow_cooldown_fallback=True) == pure_cfgs[5]


def test_api_rotate_deadline_recovery_and_heartbeat_sync(tmp_path):
    for i in range(4):
        (tmp_path / f"sg-{i:02d}.protonvpn.udp.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.90.{i + 1} 1194\n", encoding="utf-8"
        )

    class _FlakyRotMgr:
        def __init__(self):
            self.fail_rot = True
            self.fail_rec = False
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            return not self.fail_rot

        async def start_slot(self, slot: int, cfg: str) -> bool:
            return not self.fail_rec

        async def stop_slot(self, slot: int) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    class _FakeBridge:
        def __init__(self, *a, **kw):
            pass

        async def start(self, *a, **kw):
            pass

        async def stop(self):
            pass

    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _FakeBridge  # type: ignore[misc]
    try:
        async def _run():
            mgr = _FlakyRotMgr()
            gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
            gw.ROTATE_TIMEOUT_S = 0.15

            orig_cfg = gw._configs[0]
            ent = _srv._SlotEntry(
                slot=1,
                port=20001,
                user="u1",
                passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20001",
                cfg=orig_cfg,
                bridge=_FakeBridge(),  # type: ignore[arg-type]
                alive=True,
            )
            gw._leases["L1"] = _srv._Lease("L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent})
            gw._slot_owners[1] = "L1"
            gw._reserved_cfgs[1] = orig_cfg

            # 1. Stacked /rotate while slot lock is held times out within ROTATE_TIMEOUT_S
            await gw._slot_locks[1].acquire()
            t0 = time.monotonic()
            st_lk, res_lk = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
            gw._slot_locks[1].release()
            assert st_lk == 503 and res_lk == {"ok": False, "error": "rotate timed out"}
            assert time.monotonic() - t0 < 0.6

            # 2. Failed /rotate (503) schedules background recovery; /heartbeat reflects dead -> healed transition
            mgr.fail_rec = True
            st_rot, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
            assert st_rot == 503
            st_hb1, hb1 = await gw._api_heartbeat({"lease_id": "L1"})
            assert st_hb1 == 200 and hb1["proxies"] == [] and hb1["dead_proxies"] == [ent.proxy_url]
            assert hb1["active_proxies"] == 0 and hb1["count"] == 1
            if gw._recovery_tasks:
                await asyncio.gather(*list(gw._recovery_tasks), return_exceptions=True)

            # Retry recovery with healthy start_slot (simulates peer-close cancel cleanup path too)
            mgr.fail_rec = False
            await gw._maybe_schedule_rotate_recovery({"lease_id": "L1", "proxy": ent.proxy_url})
            if gw._recovery_tasks:
                await asyncio.gather(*list(gw._recovery_tasks), return_exceptions=True)
            assert ent.alive is True and ent.cfg != ""
            st_hb2, hb2 = await gw._api_heartbeat({"lease_id": "L1"})
            assert st_hb2 == 200 and hb2["proxies"] == [ent.proxy_url] and hb2["dead_proxies"] == []
            assert hb2["active_proxies"] == 1 and hb2["count"] == 1
            await gw.stop()

        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]


def test_bridge_stop_aborts_lingering_tasks_and_heartbeat_heals_dead_slots(tmp_path):
    for i in range(4):
        (tmp_path / f"sg-{i:02d}.protonvpn.udp.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.91.{i + 1} 1194\n", encoding="utf-8"
        )

    async def _run():
        # 1. _stop_server + HttpToSocksBridge.stop() bound stubborn tasks and abort lingering writers
        aborted = []

        class _FakeTr:
            def __init__(self, name: str):
                self.name = name

            def abort(self) -> None:
                aborted.append(self.name)

        class _FakeWriter:
            def __init__(self, name: str):
                self.transport = _FakeTr(name)

        br = _srv.HttpToSocksBridge(host="127.0.0.1")
        fw = _FakeWriter("w1")
        br._active_writers.add(fw)  # type: ignore[arg-type]

        async def _stubborn_task():
            while True:
                try:
                    await asyncio.sleep(10.0)
                except asyncio.CancelledError:
                    await asyncio.sleep(10.0)

        t_stub = asyncio.create_task(_stubborn_task())
        br._tasks.add(t_stub)
        t0 = time.monotonic()
        await _srv._stop_server(None, br._tasks, timeout_s=0.1)
        assert time.monotonic() - t0 < 0.5
        t_stub.cancel()
        await br.stop()
        assert aborted == ["w1"] and br._active_writers == set()

        # 2. _api_rotate bounds a hanging old_bridge.stop() and _api_heartbeat triggers recovery for dead slots
        class _HangBridge:
            async def start(self, *a, **kw):
                pass

            async def stop(self):
                await asyncio.sleep(10.0)

        class _GoodBridge:
            def __init__(self, *a, **kw):
                pass

            async def start(self, *a, **kw):
                pass

            async def stop(self):
                pass

        class _RecMgr:
            def __init__(self):
                self._last_fail_kind: dict[str, str] = {}
                self._auth_failed_events: dict[str, float] = {}
                self.rot_calls = 0
                self.start_calls = 0

            async def rotate_slot(self, slot: int, cfg: str) -> bool:
                self.rot_calls += 1
                return True

            async def start_slot(self, slot: int, cfg: str) -> bool:
                self.start_calls += 1
                return True

            async def stop_slot(self, slot: int) -> None:
                pass

            async def stop_all(self) -> None:
                pass

        orig_br = _srv.HttpToSocksBridge
        _srv.HttpToSocksBridge = _GoodBridge  # type: ignore[misc]
        try:
            mgr = _RecMgr()
            gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=2, public_ip="127.0.0.1", slot_manager=mgr)
            gw.ROTATE_TIMEOUT_S = 0.25
            ent1 = _srv._SlotEntry(
                slot=1, port=20001, user="u1", passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20001", cfg=gw._configs[0],
                bridge=_HangBridge(),  # type: ignore[arg-type]
                alive=True,
            )
            ent2 = _srv._SlotEntry(
                slot=2, port=20002, user="u2", passwd="p2",
                proxy_url="http://u2:p2@127.0.0.1:20002", cfg="", bridge=None, alive=False,
            )
            gw._leases["L1"] = _srv._Lease(
                "L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent1, 2: ent2}
            )
            gw._slot_owners[1] = "L1"
            gw._slot_owners[2] = "L1"
            gw._reserved_cfgs[1] = gw._configs[0]

            t_rot0 = time.monotonic()
            st_r, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent1.proxy_url})
            assert st_r == 200 and mgr.rot_calls == 1
            assert time.monotonic() - t_rot0 < 1.5

            # Dead slot 2 gets healed via _api_heartbeat
            st_hb, hb = await gw._api_heartbeat({"lease_id": "L1"})
            assert st_hb == 200 and ent2.proxy_url in hb["dead_proxies"]
            if gw._recovery_tasks:
                await asyncio.gather(*list(gw._recovery_tasks), return_exceptions=True)
            assert ent2.alive is True and ent2.cfg != "" and mgr.start_calls == 1
            await gw.stop()
        finally:
            _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]

    asyncio.run(_run())


def test_pia_cap_5_lease_concurrency_64_and_stop_never_leaks_gathering_future(tmp_path, monkeypatch):
    assert _srv.GatewayServer._auth_cap_for("/vpns-pia/auth.txt") == 5
    assert _srv.GatewayServer.LEASE_CONCURRENCY == 64

    pia_dir = tmp_path / "vpns-pia"
    pia_dir.mkdir()
    (pia_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    for i in range(4):
        (pia_dir / f"sg_pia_{i:02d}.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.96.{i + 1} 1194\n", encoding="utf-8"
        )

    async def _run():
        loop = asyncio.get_running_loop()
        loop_errors: list[dict] = []
        loop.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))

        # 1. Cancelling bridge.stop() while _stop_server awaits failing/stubborn tasks must not leak _GatheringFuture
        br = _srv.HttpToSocksBridge(host="127.0.0.1")

        async def _stubborn_err():
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                await asyncio.sleep(0.2)
                raise RuntimeError("cleanup boom")

        t1 = asyncio.create_task(_stubborn_err())
        t2 = asyncio.create_task(_stubborn_err())
        br._tasks.update({t1, t2})
        t1.add_done_callback(br._tasks.discard)
        t2.add_done_callback(br._tasks.discard)
        try:
            await asyncio.wait_for(br.stop(), timeout=0.05)
        except asyncio.TimeoutError:
            pass
        await asyncio.sleep(0.3)

        # 2. _api_rotate with near-expired rot_deadline still gives real HttpToSocksBridge.stop() >= 0.6s
        class _SlowOkBridge(_srv.HttpToSocksBridge):
            async def stop(self) -> None:
                await asyncio.sleep(0.45)
                await super().stop()

        class _OkMgr:
            def __init__(self):
                self._last_fail_kind: dict[str, str] = {}
                self._auth_failed_events: dict[str, float] = {}

            async def rotate_slot(self, slot: int, cfg: str) -> bool:
                return True

            async def stop_slot(self, slot: int) -> None:
                pass

            async def stop_all(self) -> None:
                pass

        orig_br = _srv.HttpToSocksBridge
        _srv.HttpToSocksBridge = _SlowOkBridge  # type: ignore[misc]
        try:
            gw = _srv.GatewayServer(ovpn_dir=str(pia_dir), max_slots=2, public_ip="127.0.0.1", slot_manager=_OkMgr())
            gw.ROTATE_TIMEOUT_S = 1.5  # (rot_deadline - now) * 0.2 = 0.3s, raised to >= 0.6s when rot_rem allows
            ent = _srv._SlotEntry(
                slot=1, port=20001, user="u1", passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20001", cfg=str((pia_dir / "sg_pia_00.ovpn").resolve()),
                bridge=_SlowOkBridge(host="127.0.0.1"),
                alive=True,
            )
            gw._leases["L1"] = _srv._Lease(
                "L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent}
            )
            gw._slot_owners[1] = "L1"
            gw._reserved_cfgs[1] = ent.cfg
            st, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
            assert st == 200
            await gw.stop()
        finally:
            _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]

        # 3. Cancelling stop_slots_batch mid-STOP_WAIT_S still SIGKILLs live procs
        class _UnkillableUntilKill:
            def __init__(self):
                self.pid = 99999
                self.returncode = None
                self.killed = False

            def terminate(self):
                pass

            def kill(self):
                self.killed = True
                self.returncode = -9

            async def wait(self):
                while not self.killed:
                    await asyncio.sleep(0.05)
                return -9

        mgr = _srv.OvpnSlotManager(ovpn_dir=str(pia_dir), auth_file="", state_dir=str(tmp_path / "st"))
        mgr.STOP_WAIT_S = 5.0
        monkeypatch.setattr(mgr, "_netns_exists", lambda _s: False)
        sp = _UnkillableUntilKill()
        mgr._slots[1] = ("x.ovpn", [sp])  # type: ignore[list-item]
        try:
            await asyncio.wait_for(mgr.stop_slots_batch([1]), timeout=0.05)
        except asyncio.TimeoutError:
            pass
        assert sp.killed is True
        if mgr._reap_tasks:
            await asyncio.gather(*list(mgr._reap_tasks), return_exceptions=True)

        import gc
        gc.collect()
        assert loop_errors == [], loop_errors

    asyncio.run(_run())


def test_exhausted_pool_half_cooldown_fail_decay_and_slow_rtt_demotion(tmp_path):
    pia_dir = tmp_path / "vpns-pia"
    pr_dir = tmp_path / "vpns-proton"
    for d in (pia_dir, pr_dir):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")

    pia_cfgs = []
    for i in range(4):
        f = pia_dir / f"sg_pia_{i:02d}.ovpn"
        f.write_text(f"client\nproto udp\nremote 198.51.92.{i + 1} 1194\n", encoding="utf-8")
        pia_cfgs.append(str(f.resolve()))
    pr_slow = pr_dir / "sg-01.protonvpn.udp.ovpn"
    pr_fast = pr_dir / "sg-02.protonvpn.udp.ovpn"
    pr_tier4 = pr_dir / "al-01.protonvpn.udp.ovpn"
    pr_slow.write_text("client\nproto udp\nremote 198.51.93.1 1194\n", encoding="utf-8")
    pr_fast.write_text("client\nproto udp\nremote 198.51.93.2 1194\n", encoding="utf-8")
    pr_tier4.write_text("client\nproto udp\nremote 198.51.93.3 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(pia_dir), auth_file=str(pia_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=[str(pia_dir), str(pr_dir)], max_slots=12, public_ip="127.0.0.1", slot_manager=mgr)

    # 1. Slow RTT (>= 2500ms) is demoted behind normal/fast configs in fresh selection
    mgr._last_rtt_ms[str(pr_slow.resolve())] = 4200
    mgr._last_rtt_ms[str(pr_fast.resolve())] = 180
    gw._reserved_cfgs[1] = pia_cfgs[0]
    for c in pia_cfgs[1:]:
        gw._cooldowns[c] = time.monotonic() + 300.0
    assert gw._pick_next_config(set(), allow_cooldown_fallback=False) == str(pr_fast.resolve())

    # 2. Stale fail streak decays after COOLDOWN_S past expiry
    stale_cfg = pia_cfgs[1]
    gw._fail_streaks[stale_cfg] = 3
    gw._cooldowns[stale_cfg] = time.monotonic() - (gw.COOLDOWN_S + 5.0)
    mgr._last_fail_kind[stale_cfg] = "handshake"
    gw._mark_failed(stale_cfg)
    assert gw._fail_streaks[stale_cfg] == 1
    rem_stale = gw._cooldowns[stale_cfg] - time.monotonic()
    assert 295.0 <= rem_stale <= 302.0, rem_stale

    # 3. _provider_low_ready triggers when ready configs <= max(2, cap // 2)
    assert gw._provider_low_ready("pia", time.monotonic()) is True
    gw._cooldowns.clear()
    for i in range(6):
        f_extra = pia_dir / f"sg_pia_ex_{i:02d}.ovpn"
        f_extra.write_text(f"client\nproto udp\nremote 198.51.94.{i + 1} 1194\n", encoding="utf-8")
    asyncio.run(gw._api_reload())
    assert gw._provider_low_ready("pia", time.monotonic()) is False

    # 4. When all configs on cooldown, under-utilized provider (pia 1/5) + Tier 0 beats full proton (9/9) or Tier 4
    now = time.monotonic()
    for s in range(1, 10):
        gw._reserved_cfgs[s] = str(pr_fast.resolve()) if s == 1 else str(pr_slow.resolve())
    for c in gw._configs:
        gw._cooldowns[c] = now + 200.0
        gw._cooldown_started[c] = (now - 100.0, now + 200.0)
    gw._cooldowns[str(pr_tier4.resolve())] = now + 20.0
    gw._cooldown_started[str(pr_tier4.resolve())] = (now - 280.0, now + 20.0)
    picked_under = gw._pick_next_config(set(), allow_cooldown_fallback=True)
    assert picked_under is not None and _srv._provider_label(picked_under) == "pia", picked_under


def test_rotate_waf_blocked_quarantine_escalation_and_bridge_stop_timeout(tmp_path):
    exp_dir = tmp_path / "vpns-express"
    exp_dir.mkdir()
    (exp_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    cfgs = []
    for i in range(4):
        f = exp_dir / f"sg_exp_{i:02d}.ovpn"
        f.write_text(f"client\nproto udp\nremote 198.51.95.{i + 1} 1194\n", encoding="utf-8")
        cfgs.append(str(f.resolve()))

    async def _run():
        class _StubbornBridge:
            def __init__(self, *a, **kw):
                pass

            async def start(self, *a, **kw):
                pass

            async def stop(self):
                pass

        class _OkMgr:
            def __init__(self):
                self._last_fail_kind: dict[str, str] = {}
                self._auth_failed_events: dict[str, float] = {}

            async def rotate_slot(self, slot: int, cfg: str) -> bool:
                return True

            async def stop_slot(self, slot: int) -> None:
                pass

            async def stop_all(self) -> None:
                pass

        # 1. Real HttpToSocksBridge.stop() aborts lingering CLOSE-WAIT / stubborn tasks in <= 1.2s
        aborted = []

        class _FakeTr:
            def abort(self) -> None:
                aborted.append(True)

        class _FakeWriter:
            def __init__(self):
                self.transport = _FakeTr()

        br = _srv.HttpToSocksBridge(host="127.0.0.1")
        br._active_writers.add(_FakeWriter())  # type: ignore[arg-type]

        async def _stuck_task():
            while True:
                try:
                    await asyncio.sleep(10.0)
                except asyncio.CancelledError:
                    await asyncio.sleep(10.0)

        t_stuck = asyncio.create_task(_stuck_task())
        br._tasks.add(t_stuck)
        t0 = time.monotonic()
        await br.stop()
        elapsed = time.monotonic() - t0
        assert elapsed <= 1.2, f"bridge.stop() took {elapsed:.2f}s (> 1.2s)"
        assert aborted == [True] and br._active_writers == set()
        t_stuck.cancel()
        await asyncio.gather(t_stuck, return_exceptions=True)

        # 2. _api_rotate reason handling: waf_blocked=1800s->3600s (immune to low-ready), waf=600s, clean=120s
        orig_br = _srv.HttpToSocksBridge
        _srv.HttpToSocksBridge = _StubbornBridge  # type: ignore[misc]
        try:
            gw = _srv.GatewayServer(ovpn_dir=str(exp_dir), max_slots=4, public_ip="127.0.0.1", slot_manager=_OkMgr())
            assert gw._provider_low_ready("express", time.monotonic()) is True

            ent = _srv._SlotEntry(
                slot=1, port=20001, user="u1", passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20001", cfg=cfgs[0],
                bridge=_StubbornBridge(),  # type: ignore[arg-type]
                alive=True,
            )
            gw._leases["L1"] = _srv._Lease(
                "L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent}
            )
            gw._slot_owners[1] = "L1"
            gw._reserved_cfgs[1] = cfgs[0]

            # 2a. First waf_blocked -> 1800s even though pia is low-ready
            st, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url, "reason": "waf_blocked"})
            assert st == 200
            rem0 = gw._cooldowns[cfgs[0]] - time.monotonic()
            assert 1790.0 <= rem0 <= 1805.0, rem0
            assert gw._waf_blocked_streaks[cfgs[0]] == 1

            # 2b. Second waf_blocked on same config -> escalates to 3600s
            ent.cfg = cfgs[0]
            gw._reserved_cfgs[1] = cfgs[0]
            st2, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url, "reason": "waf_blocked"})
            assert st2 == 200
            rem0_2 = gw._cooldowns[cfgs[0]] - time.monotonic()
            assert 3590.0 <= rem0_2 <= 3605.0, rem0_2
            assert gw._waf_blocked_streaks[cfgs[0]] == 2

            # 2c. Soft "waf" -> 150s for tier<=2 even when low-ready
            ent.cfg = cfgs[1]
            gw._reserved_cfgs[1] = cfgs[1]
            st3, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url, "reason": "waf"})
            assert st3 == 200
            rem1 = gw._cooldowns[cfgs[1]] - time.monotonic()
            assert 145.0 <= rem1 <= 155.0, rem1

            # 2d. Clean rotation (no reason) -> scaled to 45s when low-ready & clears waf_blocked streak
            ent.cfg = cfgs[2]
            gw._reserved_cfgs[1] = cfgs[2]
            gw._waf_blocked_streaks[cfgs[2]] = 2
            st4, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
            assert st4 == 200
            rem2 = gw._cooldowns[cfgs[2]] - time.monotonic()
            assert 40.0 <= rem2 <= 50.0, rem2
            assert cfgs[2] not in gw._waf_blocked_streaks

            # 2e. Fallback selection prefers clean/soft-WAF config over waf_blocked config
            now = time.monotonic()
            for c in cfgs:
                gw._cooldowns[c] = now + 400.0
                gw._cooldown_started[c] = (now - 100.0, now + 400.0)
            gw._reserved_cfgs[1] = cfgs[3]
            picked = gw._pick_next_config(set(), allow_cooldown_fallback=True)
            assert picked in (cfgs[1], cfgs[2]), picked

            await gw.stop()
        finally:
            _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]

    asyncio.run(_run())


def test_pia_cap_5_lease_concurrency_64_and_stop_never_leaks_gathering_future(tmp_path, monkeypatch):
    assert _srv.GatewayServer._auth_cap_for("/vpns-pia/auth.txt") == 5
    assert _srv.GatewayServer.LEASE_CONCURRENCY == 64

    pia_dir = tmp_path / "vpns-pia"
    pia_dir.mkdir()
    (pia_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
    for i in range(4):
        (pia_dir / f"sg_pia_{i:02d}.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.96.{i + 1} 1194\n", encoding="utf-8"
        )

    async def _run():
        loop = asyncio.get_running_loop()
        loop_errors: list[dict] = []
        loop.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))

        # 1. Cancelling bridge.stop() while _stop_server awaits failing/stubborn tasks must not leak _GatheringFuture
        br = _srv.HttpToSocksBridge(host="127.0.0.1")

        async def _stubborn_err():
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                await asyncio.sleep(0.2)
                raise RuntimeError("cleanup boom")

        t1 = asyncio.create_task(_stubborn_err())
        t2 = asyncio.create_task(_stubborn_err())
        br._tasks.update({t1, t2})
        t1.add_done_callback(br._tasks.discard)
        t2.add_done_callback(br._tasks.discard)
        try:
            await asyncio.wait_for(br.stop(), timeout=0.05)
        except asyncio.TimeoutError:
            pass
        await asyncio.sleep(0.3)

        # 2. _api_rotate with near-expired rot_deadline still gives real HttpToSocksBridge.stop() >= 0.6s
        class _SlowOkBridge(_srv.HttpToSocksBridge):
            async def stop(self) -> None:
                await asyncio.sleep(0.45)
                await super().stop()

        class _OkMgr:
            def __init__(self):
                self._last_fail_kind: dict[str, str] = {}
                self._auth_failed_events: dict[str, float] = {}

            async def rotate_slot(self, slot: int, cfg: str) -> bool:
                return True

            async def stop_slot(self, slot: int) -> None:
                pass

            async def stop_all(self) -> None:
                pass

        orig_br = _srv.HttpToSocksBridge
        _srv.HttpToSocksBridge = _SlowOkBridge  # type: ignore[misc]
        try:
            gw = _srv.GatewayServer(ovpn_dir=str(pia_dir), max_slots=2, public_ip="127.0.0.1", slot_manager=_OkMgr())
            gw.ROTATE_TIMEOUT_S = 1.5  # (rot_deadline - now) * 0.2 = 0.3s, raised to >= 0.6s when rot_rem allows
            ent = _srv._SlotEntry(
                slot=1, port=20001, user="u1", passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20001", cfg=str((pia_dir / "sg_pia_00.ovpn").resolve()),
                bridge=_SlowOkBridge(host="127.0.0.1"),
                alive=True,
            )
            gw._leases["L1"] = _srv._Lease(
                "L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent}
            )
            gw._slot_owners[1] = "L1"
            gw._reserved_cfgs[1] = ent.cfg
            st, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
            assert st == 200
            await gw.stop()
        finally:
            _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]

        # 3. Cancelling stop_slots_batch mid-STOP_WAIT_S still SIGKILLs live procs
        class _UnkillableUntilKill:
            def __init__(self):
                self.pid = 99999
                self.returncode = None
                self.killed = False

            def terminate(self):
                pass

            def kill(self):
                self.killed = True
                self.returncode = -9

            async def wait(self):
                while not self.killed:
                    await asyncio.sleep(0.05)
                return -9

        mgr = _srv.OvpnSlotManager(ovpn_dir=str(pia_dir), auth_file="", state_dir=str(tmp_path / "st"))
        mgr.STOP_WAIT_S = 5.0
        monkeypatch.setattr(mgr, "_netns_exists", lambda _s: False)
        sp = _UnkillableUntilKill()
        mgr._slots[1] = ("x.ovpn", [sp])  # type: ignore[list-item]
        try:
            await asyncio.wait_for(mgr.stop_slots_batch([1]), timeout=0.05)
        except asyncio.TimeoutError:
            pass
        assert sp.killed is True
        if mgr._reap_tasks:
            await asyncio.gather(*list(mgr._reap_tasks), return_exceptions=True)

        import gc
        gc.collect()
        assert loop_errors == [], loop_errors

    asyncio.run(_run())


def test_strict_per_auth_cap_overcapacity_lease_headroom_and_reload_order(tmp_path):
    cg_dir = tmp_path / "vpns-cyberghost"
    pia_dir = tmp_path / "vpns-pia"
    nord1 = tmp_path / "vpns-nord"
    nord2 = tmp_path / "vpns-nord-2"
    for d in (cg_dir, pia_dir, nord1, nord2):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")

    cg_cfgs = []
    for i in range(12):
        f = cg_dir / f"us_cg_{i:02d}.udp.ovpn"
        f.write_text(f"client\nproto udp\nremote 198.51.101.{i + 1} 443\n", encoding="utf-8")
        cg_cfgs.append(str(f.resolve()))
    pia_cfgs = []
    for i in range(8):
        f = pia_dir / f"sg_pia_{i:02d}.udp.ovpn"
        f.write_text(f"client\nproto udp\nremote 198.51.102.{i + 1} 1198\n", encoding="utf-8")
        pia_cfgs.append(str(f.resolve()))
    for idx, nd in enumerate((nord1, nord2), start=1):
        for j in range(4):
            (nd / f"sg{idx}_{j}.nordvpn.com.udp.ovpn").write_text(
                f"client\nproto udp\nremote 198.51.103.{idx * 10 + j} 1194\n", encoding="utf-8"
            )
        (nd / "expire.txt").write_text(f"{int(time.time()) - 30}\n", encoding="utf-8")

    class _NoopMgr:
        def __init__(self):
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def start_slot(self, slot: int, cfg: str) -> bool:
            return True

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            return True

        async def stop_slot(self, slot: int) -> None:
            pass

        async def stop_slots_batch(self, slots: list[int]) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    class _NoopBridge:
        def __init__(self, *a, **kw):
            pass

        async def start(self, *a, **kw):
            pass

        async def stop(self):
            pass

    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _NoopBridge  # type: ignore[misc]
    try:
        async def _run():
            # 1. _validate_cfg_text returns None cleanly when file is missing on disk
            real_mgr = _srv.OvpnSlotManager(ovpn_dir=str(cg_dir), auth_file=str(cg_dir / "auth.txt"), state_dir=str(tmp_path / "st"))
            assert real_mgr._validate_cfg_text(1, str(tmp_path / "deleted.ovpn")) is None

            # 2. Strict per-auth cap enforcement: never breach cyberghost cap=6 even when all other auths are full/cooled-down
            gw = _srv.GatewayServer(
                ovpn_dir=[str(cg_dir), str(pia_dir), str(nord1), str(nord2)],
                max_slots=20,
                public_ip="127.0.0.1",
                slot_manager=_NoopMgr(),
                auth_check_interval_s=0.0,
                auth_probe_fn=lambda _c, _a: asyncio.sleep(0, result="OK"),
            )
            assert gw.max_slots == 15  # 6 + 5 + 2 + 2
            for s in range(1, 7):
                gw._reserved_cfgs[s] = cg_cfgs[s - 1]
            for s in range(7, 12):
                gw._reserved_cfgs[s] = pia_cfgs[s - 7]
            # Even with 6 unused fresh cyberghost configs and pia full, only nord (under cap) can be picked; once full, None!
            picked_nord = []
            for s in range(12, 16):
                pn = gw._pick_next_config(set(), allow_cooldown_fallback=True)
                assert pn is not None and "vpns-nord" in pn, pn
                gw._reserved_cfgs[s] = pn
                picked_nord.append(pn)
            assert gw._pick_next_config(set(), allow_cooldown_fallback=True) is None

            # Even if cyberghost was already over-cap (8/6), nord is full (4/4), and pia (4/5) is completely in cooldown, pick pia (not cyberghost!)
            gw._reserved_cfgs.clear()
            for s in range(1, 9):
                gw._reserved_cfgs[s] = cg_cfgs[s - 1]
            for s in range(9, 13):
                gw._reserved_cfgs[s] = pia_cfgs[s - 9]
            for idx_n, pn in enumerate(picked_nord, start=13):
                gw._reserved_cfgs[idx_n] = pn
            now = time.monotonic()
            for c in pia_cfgs:
                gw._cooldowns[c] = now + 300.0
                gw._cooldown_started[c] = (now - 100.0, now + 300.0)
            picked_under = gw._pick_next_config(set(), allow_cooldown_fallback=True)
            assert picked_under in pia_cfgs, f"must pick under-cap pia, got {picked_under}"

            # 3. use_cooldown=True prefers non-waf_blocked config even when waf_blocked has less remaining cooldown
            gw._reserved_cfgs.clear()
            gw._cooldowns.clear()
            gw._cooldown_started.clear()
            gw._fail_streaks.clear()
            gw._waf_blocked_streaks.clear()
            for c in gw._configs:
                gw._cooldowns[c] = now + 400.0
                gw._cooldown_started[c] = (now - 100.0, now + 400.0)
                gw._waf_blocked_streaks[c] = 1
            non_waf = pia_cfgs[0]
            gw._fail_streaks[non_waf] = 1
            gw._waf_blocked_streaks.pop(non_waf, None)
            gw._cooldowns[non_waf] = now + 900.0
            gw._cooldown_started[non_waf] = (now - 100.0, now + 900.0)
            assert gw._pick_next_config(set(), allow_cooldown_fallback=True) == non_waf

            # 4. Overcapacity headroom after expiry reload: 13 occupied slots, 2 nord dirs expire -> max_slots=11
            gw._reserved_cfgs.clear()
            gw._cooldowns.clear()
            gw._fail_streaks.clear()
            gw._waf_blocked_streaks.clear()
            for s in range(1, 14):
                gw._slot_owners[s] = f"L-{s}"
            gw._reserved_cfgs[1] = cg_cfgs[0]
            # Track that _api_reload drops nord configs BEFORE _cleanup_auth_dir_files deletes them
            orig_cleanup = gw._cleanup_auth_dir_files
            configs_at_cleanup: list[int] = []

            def _spy_cleanup(abs_d: str) -> None:
                configs_at_cleanup.append(sum(1 for c in gw._configs if abs_d in c))
                orig_cleanup(abs_d)

            gw._cleanup_auth_dir_files = _spy_cleanup  # type: ignore[method-assign]
            st_chk, res_chk = await gw._api_auths_check({"force": True})
            assert st_chk == 200 and sorted(res_chk["removed"]) == ["vpns-nord", "vpns-nord-2"]
            assert gw.max_slots == 11
            assert configs_at_cleanup == [0, 0], f"reload must drop configs before deleting files: {configs_at_cleanup}"

            # Release slot 1 -> 12 slots still owned (> max_slots=11) -> _api_lease MUST return 409!
            gw._slot_owners.pop(1)
            gw._reserved_cfgs.pop(1, None)
            st_over, _ = await gw._api_lease({"count": 1, "client": "new-c", "allow_partial": True})
            assert st_over == 409

            # Release 3 more slots -> 9 owned (< 11), headroom = 2; allow_partial=True clamps count=5 to 2
            for s in (2, 3, 4):
                gw._slot_owners.pop(s)
            st_ok, res_ok = await gw._api_lease({"count": 5, "client": "new-c", "allow_partial": True})
            assert st_ok == 200 and len(res_ok["proxies"]) == 2, res_ok
            await gw._release_lease(res_ok["lease_id"])
            await gw.stop()

        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]


def test_safe_pidfd_child_watcher_recovers_already_reaped_returncode_and_retry_guards(tmp_path, monkeypatch):
    import os
    import sys

    # 1. _SafePidfdChildWatcher uses args[0]._proc.returncode instead of 255 on ChildProcessError
    installed = []

    class _FakePidfdWatcher:
        def __init__(self):
            self._callbacks = {}
            self._loop = type("_L", (), {"_remove_reader": lambda _s, _fd: None})()

    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "linux")
        m.setattr(sys, "version_info", (3, 10, 12, "final", 0))
        m.setattr(os, "pidfd_open", lambda pid: 99, raising=False)
        m.setattr(asyncio, "PidfdChildWatcher", _FakePidfdWatcher, raising=False)
        m.setattr(asyncio, "set_child_watcher", lambda w: installed.append(w), raising=False)
        assert _srv._install_pidfd_child_watcher() is True
        w = installed[0]
        assert isinstance(w, _FakePidfdWatcher)

        got = []
        r_fd, w_fd = os.pipe()
        os.close(w_fd)
        fake_transp = type("_T", (), {"_proc": type("_P", (), {"returncode": 0})()})()
        w._callbacks[4242] = (r_fd, lambda pid, rc, tr: got.append((pid, rc, tr)), (fake_transp,))

        def _raise_echld(pid, opts):
            raise ChildProcessError(10, "No child processes")

        m.setattr(os, "waitpid", _raise_echld)
        w._do_wait(4242)
        assert got == [(4242, 0, fake_transp)], got

    # 2. _api_rotate stops retrying when remaining budget < min(15.0, ROTATE_TIMEOUT_S * 0.35)
    for i in range(4):
        (tmp_path / f"sg-{i:02d}.protonvpn.udp.ovpn").write_text(
            f"client\nproto udp\nremote 198.51.104.{i + 1} 1194\n", encoding="utf-8"
        )

    class _SlowFailRotMgr:
        def __init__(self):
            self.calls = 0
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            self.calls += 1
            await asyncio.sleep(0.16)
            return False

        async def stop_slot(self, slot: int) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    async def _run_guard():
        mgr = _SlowFailRotMgr()
        gw = _srv.GatewayServer(ovpn_dir=str(tmp_path), max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
        gw.ROTATE_TIMEOUT_S = 0.20  # min_retry_rem = 0.07s -> after 0.16s first fail, rem ~0.04s <= 0.07s -> stops!
        ent = _srv._SlotEntry(
            slot=1, port=20001, user="u1", passwd="p1",
            proxy_url="http://u1:p1@127.0.0.1:20001", cfg=gw._configs[0], alive=True,
        )
        gw._leases["L1"] = _srv._Lease("L1", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent})
        gw._slot_owners[1] = "L1"
        gw._reserved_cfgs[1] = gw._configs[0]

        st, res = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
        assert st == 503 and res == {"ok": False, "error": "rotate timed out"}
        assert mgr.calls == 1, f"expected 1 attempt without starting doomed retry, got {mgr.calls}"
        await gw.stop()

    asyncio.run(_run_guard())


def test_dns_auth_quarantine_streak_propagation_provider_health_and_recovery_budget(tmp_path, monkeypatch):
    p_dir = tmp_path / "vpns-proton"
    pure1 = tmp_path / "vpns-purevpn"
    pure2 = tmp_path / "vpns-purevpn-2"
    pia1 = tmp_path / "vpns-pia"
    pia2 = tmp_path / "vpns-pia-2"
    for d in (p_dir, pure1, pure2, pia1, pia2):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")

    p_cfgs = []
    for i in range(10):
        f = p_dir / f"sg-{i:02d}.protonvpn.udp.ovpn"
        f.write_text(f"client\nproto udp\nremote 198.51.110.{i + 1} 1194\n", encoding="utf-8")
        p_cfgs.append(str(f.resolve()))

    pure1_cfgs = []
    pure2_cfgs = []
    for i in range(6):
        f1 = pure1 / f"pure_sg_{i:02d}.udp.ovpn"
        f2 = pure2 / f"pure_sg_{i:02d}.udp.ovpn"
        f1.write_text(f"client\nproto udp\nremote 198.51.111.{i + 1} 1194\n", encoding="utf-8")
        f2.write_text(f"client\nproto udp\nremote 198.51.111.{i + 1} 1194\n", encoding="utf-8")
        pure1_cfgs.append(str(f1.resolve()))
        pure2_cfgs.append(str(f2.resolve()))

    pia_dead1 = pia1 / "us-streaming.ovpn"
    pia_dead2 = pia2 / "us-streaming.ovpn"
    pia_dead1.write_text("client\nproto udp\nremote dead.invalid.example 1194\n", encoding="utf-8")
    pia_dead2.write_text("client\nproto udp\nremote dead.invalid.example 1194\n", encoding="utf-8")
    pia_dead1_s = str(pia_dead1.resolve())
    pia_dead2_s = str(pia_dead2.resolve())

    # 1. Runtime OpenVPN log detection classifies RESOLVE: Cannot resolve host address as "dns" fast
    class _FakeDnsProc:
        def __init__(self, pid: int = 7777):
            self.pid = pid
            self.returncode = 1

        async def wait(self) -> int:
            return 1

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(pia1), auth_file=str(pia1 / "auth.txt"), state_dir=str(tmp_path / "st"))
    mgr.HANDSHAKE_TIMEOUT_S = 3.0

    async def _fake_dns_exec(*_args, **kw):
        stdout_fh = kw.get("stdout")
        if stdout_fh is not None and hasattr(stdout_fh, "write"):
            stdout_fh.write("RESOLVE: Cannot resolve host address: dead.invalid.example:1194 (No address associated with hostname)\n")
            stdout_fh.flush()
        return _FakeDnsProc()

    async def _run_dns_detect():
        with monkeypatch.context() as m:
            m.setattr(asyncio, "create_subprocess_exec", _fake_dns_exec)
            t0 = time.monotonic()
            ok = await mgr._launch_ovpn_and_probe(
                1, pia_dead1_s, "client\nremote dead.invalid.example 1194\n", _FakeDnsProc(7778), True  # type: ignore[arg-type]
            )
            assert ok is False
            assert time.monotonic() - t0 < 1.0
            assert mgr._last_fail_kind[pia_dead1_s] == "dns"

    asyncio.run(_run_dns_detect())

    # 2. _mark_failed quarantines dns & auth (>= 21600s), propagates _fail_streaks across siblings, and clears on success
    gw = _srv.GatewayServer(
        ovpn_dir=[str(p_dir), str(pure1), str(pure2), str(pia1), str(pia2)],
        max_slots=30,
        public_ip="127.0.0.1",
        slot_manager=mgr,
        auth_check_interval_s=0.0,
    )
    assert gw.RECOVERY_TIMEOUT_S == 36.0

    gw._mark_failed(pia_dead1_s)
    now = time.monotonic()
    assert gw._cooldowns[pia_dead1_s] - now >= 21590.0
    assert gw._cooldowns[pia_dead2_s] - now >= 21590.0
    assert gw._fail_streaks[pia_dead1_s] >= 5 and gw._fail_streaks[pia_dead2_s] >= 5
    assert gw._hard_bad_cfgs[pia_dead1_s] > now and gw._hard_bad_cfgs[pia_dead2_s] > now

    # Auth fail quarantines specific server across -1/-2 without banning active account
    gw._reserved_cfgs[1] = pure1_cfgs[0]
    mgr._last_fail_kind[pure1_cfgs[1]] = "auth"
    gw._mark_failed(pure1_cfgs[1])
    now = time.monotonic()
    assert gw._cooldowns[pure1_cfgs[1]] - now >= 21590.0
    assert gw._cooldowns[pure2_cfgs[1]] - now >= 21590.0
    assert gw._fail_streaks[pure2_cfgs[1]] >= 5
    assert gw._hard_bad_cfgs[pure2_cfgs[1]] > now

    # Handshake streak propagates across siblings & escalates at streak 3 -> 3600s, 4 -> 14400s
    for step_idx, exp_s in enumerate((300.0, 600.0, 3600.0, 14400.0), start=1):
        gw._cooldowns.pop(pure1_cfgs[2], None)
        gw._cooldowns.pop(pure2_cfgs[2], None)
        mgr._last_fail_kind[pure1_cfgs[2]] = "handshake"
        gw._mark_failed(pure1_cfgs[2])
        rem = gw._cooldowns[pure1_cfgs[2]] - time.monotonic()
        assert exp_s - 5.0 <= rem <= exp_s + 2.0, (step_idx, exp_s, rem)
        assert gw._fail_streaks[pure2_cfgs[2]] == step_idx

    # Clearing auth failures clears sibling streaks & hard_bad_cfgs
    gw._clear_auth_failures(pure1_cfgs[2])
    assert pure1_cfgs[2] not in gw._fail_streaks and pure2_cfgs[2] not in gw._fail_streaks

    # 3. Failing provider (purevpn) gets demoted behind healthy proton in _pick_next_config even with lower util
    gw._reserved_cfgs.clear()
    gw._cooldowns.clear()
    gw._cooldown_started.clear()
    gw._fail_streaks.clear()
    gw._hard_bad_cfgs.clear()
    gw._prov_health.clear()
    for i in range(6):
        mgr._last_fail_kind[pure1_cfgs[i]] = "handshake"
        gw._mark_failed(pure1_cfgs[i])
    for i in range(6):
        gw._clear_auth_failures(p_cfgs[i])
    # Proton at 4/9 util (p_score=2) vs PureVPN at 0/18 util with 0/6 health (p_score=0+4=4)
    for s in range(1, 5):
        gw._reserved_cfgs[s] = p_cfgs[s - 1]
    now = time.monotonic()
    gw._fail_streaks.clear()
    for c in gw._configs:
        gw._cooldowns[c] = now + 300.0
        gw._cooldown_started[c] = (now - 100.0, now + 300.0)
    gw._cooldowns[pia_dead1_s] = now + 21600.0
    gw._cooldowns[pia_dead2_s] = now + 21600.0
    gw._hard_bad_cfgs[pia_dead1_s] = now + 21600.0
    gw._hard_bad_cfgs[pia_dead2_s] = now + 21600.0
    picked_healthy = gw._pick_next_config(set(), allow_cooldown_fallback=True)
    assert picked_healthy in p_cfgs, f"expected healthy proton over failing purevpn, got {picked_healthy}"

    # 4. _recover_dead_slot starts rec_deadline AFTER lock.acquire() and stops before doomed retries
    class _BudgetRecMgr:
        def __init__(self):
            self.calls = 0
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def start_slot(self, _slot: int, _cfg: str) -> bool:
            self.calls += 1
            await asyncio.sleep(0.16)
            return False

        async def stop_slot(self, _slot: int) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    async def _run_rec_budget():
        rmgr = _BudgetRecMgr()
        rgw = _srv.GatewayServer(ovpn_dir=str(p_dir), max_slots=1, public_ip="127.0.0.1", slot_manager=rmgr)
        rgw.RECOVERY_TIMEOUT_S = 0.20  # min_rec_rem = 0.09s -> after 0.16s first fail, rem ~0.04s <= 0.09s -> 1 attempt
        ent = _srv._SlotEntry(
            slot=1, port=20001, user="u", passwd="p", proxy_url="http://u:p@127.0.0.1:20001", cfg="", alive=False
        )
        rgw._leases["L1"] = _srv._Lease("L1", "c", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent})
        rgw._slot_owners[1] = "L1"
        # Hold slot lock for 0.14s: 0.14s + 0.16s > RECOVERY_TIMEOUT_S=0.20s, so attempt 0 only succeeds because rec_deadline starts post-lock!
        await rgw._slot_locks[1].acquire()

        async def _release_soon():
            await asyncio.sleep(0.14)
            rgw._slot_locks[1].release()

        rel_t = asyncio.create_task(_release_soon())
        rgw._recovering_slots.add(1)
        await rgw._recover_dead_slot("L1", ent, p_cfgs[0])
        await rel_t
        assert rmgr.calls == 1, f"expected 1 attempt post-lock without doomed retry, got {rmgr.calls}"
        await rgw.stop()

    asyncio.run(_run_rec_budget())

    # 5. _validate_remote_dns_bg quarantines unresolvable remote hostnames when live DNS resolves >= 1 host
    async def _run_dns_precheck():
        import socket
        dns_dir = tmp_path / "vpns-express"
        dns_dir.mkdir()
        (dns_dir / "auth.txt").write_text("u\np\n", encoding="utf-8")
        good_f = dns_dir / "sg_good.ovpn"
        bad_f = dns_dir / "ba_dead.ovpn"
        good_f.write_text("client\nproto udp\nremote good.express.test 1194\n", encoding="utf-8")
        bad_f.write_text("client\nproto udp\nremote dead.express.test 1194\n", encoding="utf-8")
        good_s, bad_s = str(good_f.resolve()), str(bad_f.resolve())

        dmgr = _srv.OvpnSlotManager(ovpn_dir=str(dns_dir), auth_file=str(dns_dir / "auth.txt"), state_dir=str(tmp_path / "stdns"))
        async def _noop_stop_all():
            pass
        dmgr.stop_all = _noop_stop_all  # type: ignore[method-assign]
        dgw = _srv.GatewayServer(ovpn_dir=str(dns_dir), max_slots=2, public_ip="127.0.0.1", slot_manager=dmgr, auth_check_interval_s=0.0)

        def _fake_gai(host, *_a, **_kw):
            if host == "good.express.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.120.1", 0))]
            raise socket.gaierror(getattr(socket, "EAI_NONAME", -2), "Name or service not known")

        with monkeypatch.context() as m:
            m.setattr(socket, "getaddrinfo", _fake_gai)
            await dgw._validate_remote_dns_bg()
        assert dgw._cooldowns.get(bad_s, 0.0) - time.monotonic() >= 21590.0
        assert dgw._hard_bad_cfgs.get(bad_s, 0.0) > time.monotonic()
        assert dgw._cooldowns.get(good_s, 0.0) == 0.0
        assert dgw._pick_next_config(set(), allow_cooldown_fallback=False) == good_s
        await dgw.stop()

    asyncio.run(_run_dns_precheck())

    # 6. Auth expiry reload shrinking max_slots keeps active client leases <= new max_slots healthy
    async def _run_shrink():
        exp_pure = tmp_path / "vpns-purevpn-exp"
        exp_pure.mkdir()
        (exp_pure / "auth.txt").write_text("u\np\n", encoding="utf-8")
        (exp_pure / "expire.txt").write_text(f"{int(time.time()) - 10}\n", encoding="utf-8")
        ep_cfg = exp_pure / "pure_sg_exp.udp.ovpn"
        ep_cfg.write_text("client\nproto udp\nremote 198.51.130.1 1194\n", encoding="utf-8")
        smgr = _srv.OvpnSlotManager(ovpn_dir=str(p_dir), auth_file=str(p_dir / "auth.txt"), state_dir=str(tmp_path / "st_sh"))
        async def _noop_stop_all2():
            pass
        smgr.stop_all = _noop_stop_all2  # type: ignore[method-assign]
        sgw = _srv.GatewayServer(
            ovpn_dir=[str(p_dir), str(exp_pure)],
            max_slots=20,
            public_ip="127.0.0.1",
            slot_manager=smgr,
            auth_check_interval_s=0.0,
            auth_probe_fn=lambda _c, _a: asyncio.sleep(0, result="OK"),
        )
        assert sgw.max_slots == 18  # proton(9) + purevpn(9)
        for s in range(1, 9):
            sgw._slot_owners[s] = "L_KEEP"
            sgw._reserved_cfgs[s] = p_cfgs[s - 1]
        st_c, res_c = await sgw._api_auths_check({"force": True})
        assert st_c == 200 and res_c["removed"] == ["vpns-purevpn-exp"]
        assert sgw.max_slots == 9
        assert len(sgw._slot_owners) == 8
        await sgw.stop()

    asyncio.run(_run_shrink())

    # 7. Pass 2 cooldown fallback drains shortest-remaining (rem120) within same (rb, p_score) before lower a_cnt/tier
    p_dir2 = tmp_path / "vpns-proton-2"
    p_dir2.mkdir()
    (p_dir2 / "auth.txt").write_text("u2\np2\n", encoding="utf-8")
    p2_t2 = p_dir2 / "tw-01.protonvpn.udp.ovpn"
    p2_t2.write_text("client\nproto udp\nremote 198.51.140.1 1194\n", encoding="utf-8")
    p2_t2_free = p_dir2 / "tw-02.protonvpn.udp.ovpn"
    p2_t2_free.write_text("client\nproto udp\nremote 198.51.140.2 1194\n", encoding="utf-8")
    p2_t2_s = str(p2_t2.resolve())
    p2_t2_free_s = str(p2_t2_free.resolve())
    mgr7 = _srv.OvpnSlotManager(ovpn_dir=str(p_dir), auth_file=str(p_dir / "auth.txt"), state_dir=str(tmp_path / "st7"))
    gw7 = _srv.GatewayServer(ovpn_dir=[str(p_dir), str(p_dir2)], max_slots=12, public_ip="127.0.0.1", slot_manager=mgr7)
    now7 = time.monotonic()
    for c in gw7._configs:
        gw7._cooldowns[c] = now7 + 3500.0
        gw7._cooldown_started[c] = (now7 - 100.0, now7 + 3500.0)
    gw7._reserved_cfgs[1] = p2_t2_s  # ensure proton-2 has higher a_cnt=1 than proton-1 a_cnt=0
    gw7._cooldowns[p2_t2_free_s] = now7 + 15.0
    gw7._cooldown_started[p2_t2_free_s] = (now7 - 285.0, now7 + 15.0)
    # Even though proton-2 has higher a_cnt=1 and tier=2 > tier=0, rem120=0 beats newly-blocked rem120=29
    assert gw7._pick_next_config(set(), allow_cooldown_fallback=True) == p2_t2_free_s


def test_gateway_405_blocked_status_telemetry_and_provider_health(tmp_path):
    async def _run():
        dir_exp = tmp_path / "vpns-express"
        dir_exp.mkdir()
        (dir_exp / "auth.txt").write_text("u\np\n", encoding="utf-8")
        c1 = dir_exp / "sg-01.ovpn"
        c2 = dir_exp / "sg-02.ovpn"
        c1.write_text("client\nproto udp\nremote 198.51.150.1 1195\n", encoding="utf-8")
        c2.write_text("client\nproto udp\nremote 198.51.150.2 1195\n", encoding="utf-8")

        class _OkMgr:
            def __init__(self):
                self._last_fail_kind = {}
                self._auth_failed_events = {}
                self._last_rtt_ms = {}

            async def rotate_slot(self, slot, cfg):
                return True

            async def stop_slot(self, slot):
                pass

            async def stop_all(self):
                pass

        class _NoopBridge:
            def __init__(self, *a, **kw):
                pass

            async def start(self, *a, **kw):
                pass

            async def stop(self):
                pass

        orig_br = _srv.HttpToSocksBridge
        _srv.HttpToSocksBridge = _NoopBridge  # type: ignore[misc]
        try:
            gw = _srv.GatewayServer(ovpn_dir=str(dir_exp), max_slots=2, public_ip="127.0.0.1", slot_manager=_OkMgr())
            ent = _srv._SlotEntry(
                slot=1, port=20001, user="u1", passwd="p1",
                proxy_url="http://u1:p1@127.0.0.1:20001", cfg=str(c1.resolve()),
                bridge=_NoopBridge(),  # type: ignore[arg-type]
                alive=True,
            )
            gw._leases["L_BLK"] = _srv._Lease("L_BLK", "c1", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent})
            gw._slot_owners[1] = "L_BLK"
            gw._reserved_cfgs[1] = str(c1.resolve())

            st, _ = await gw._api_rotate({"lease_id": "L_BLK", "proxy": ent.proxy_url, "reason": "waf_blocked"})
            assert st == 200
            sc, st_snap = await gw._api_status()
            assert sc == 200
            assert st_snap["waf_blocked_configs"] == 1
            assert st_snap["providers"][0]["blocked_405"] == 1
            assert gw._prov_health["express"][1] > 0.0  # negative outcome recorded
            await gw.stop()
        finally:
            _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]

    asyncio.run(_run())


def test_auth_remove_and_forced_check_evict_active_slots(tmp_path):
    d_nord = tmp_path / "vpns-nord"
    d_nord2 = tmp_path / "vpns-nord-2"
    d_proton = tmp_path / "vpns-proton"
    for d, cfg_name in (
        (d_nord, "sg1.nordvpn.com.udp.ovpn"),
        (d_nord2, "sg2.nordvpn.com.udp.ovpn"),
        (d_proton, "sg1.protonvpn.udp.ovpn"),
    ):
        d.mkdir()
        (d / "auth.txt").write_text("user1234\npass1234\n", encoding="utf-8")
        (d / cfg_name).write_text("client\nproto udp\nremote 198.51.100.10 1194\n", encoding="utf-8")

    stopped_batches: list[list[int]] = []
    bridge_stops: list[int] = []
    probe_mode = {"nord": "AUTH_FAILED", "nord2": "TIMEOUT", "proton": "OK"}

    class _Mgr:
        def __init__(self):
            self._auth_failed_events = {}

        async def stop_slots_batch(self, slots):
            stopped_batches.append(list(slots))

        async def stop_all(self):
            pass

    class _Br:
        def __init__(self, slot):
            self.slot = slot

        async def stop(self):
            bridge_stops.append(self.slot)

    async def _probe(cfg_path: str, auth_path: str) -> str:
        name = Path(auth_path).parent.name
        if name == "vpns-nord":
            return probe_mode["nord"]
        if name == "vpns-nord-2":
            return probe_mode["nord2"]
        return probe_mode["proton"]

    async def _run():
        gw = _srv.GatewayServer(
            ovpn_dir=[str(d_nord), str(d_nord2), str(d_proton)],
            max_slots=30,
            public_ip="127.0.0.1",
            slot_manager=_Mgr(),
            auth_check_interval_s=0.0,
            auth_probe_fn=_probe,
        )
        try:
            c1 = str((d_nord / "sg1.nordvpn.com.udp.ovpn").resolve())
            c2 = str((d_nord2 / "sg2.nordvpn.com.udp.ovpn").resolve())
            c3 = str((d_proton / "sg1.protonvpn.udp.ovpn").resolve())
            e1 = _srv._SlotEntry(1, 20001, "u", "p", "http://u:p@127.0.0.1:20001", c1, bridge=_Br(1), alive=True)  # type: ignore[arg-type]
            e2 = _srv._SlotEntry(2, 20002, "u", "p", "http://u:p@127.0.0.1:20002", c2, bridge=_Br(2), alive=True)  # type: ignore[arg-type]
            e3 = _srv._SlotEntry(3, 20003, "u", "p", "http://u:p@127.0.0.1:20003", c3, bridge=_Br(3), alive=True)  # type: ignore[arg-type]
            e4 = _srv._SlotEntry(4, 20004, "u", "p", "http://u:p@127.0.0.1:20004", c2, bridge=_Br(4), alive=True)  # type: ignore[arg-type]
            gw._leases["L1"] = _srv._Lease("L1", "c", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: e1, 2: e2, 3: e3, 4: e4})
            gw._slot_owners = {1: "L1", 2: "L1", 3: "L1", 4: "L1"}
            gw._reserved_cfgs = {1: c1, 2: c2, 3: c3, 4: c2}
            gw._leases["L1"].slots[1].alive = True
            gw.slot_manager._auth_failed_events[str((d_nord / "auth.txt").resolve())] = time.monotonic()

            # 1. Forced /auths/check probes active dir with recent auth fail (vpns-nord -> AUTH_FAILED -> removed + slot 1 evicted)
            # while healthy vpns-nord-2 stays OK!
            st, res = await gw._api_auths_check({"force": True})
            assert st == 200 and res["removed"] == ["vpns-nord"]
            assert res["max_slots"] == 11 and res["active_slots"] == 3
            assert 1 in bridge_stops and [1] in stopped_batches
            assert 1 not in gw._slot_owners and 1 not in gw._leases["L1"].slots
            assert {c["name"]: c["status"] for c in res["checked"]}["vpns-nord-2"] == "OK"

            # 2. Manual /auths/remove evicts remaining active slots on vpns-nord-2 immediately
            st2, res2 = await gw._api_auths_remove({"name": "vpns-nord-2"})
            assert st2 == 200 and res2 == {"ok": True, "removed": "vpns-nord-2", "max_slots": 9, "active_slots": 1}
            assert 2 in bridge_stops and 4 in bridge_stops and [2, 4] in stopped_batches
            assert 2 not in gw._slot_owners and 4 not in gw._slot_owners and list(gw._leases["L1"].slots.keys()) == [3]

            sc, snap = await gw._api_status()
            assert sc == 200 and snap["active_slots"] == 1 and snap["max_slots"] == 9
            assert [(p["provider"], p["active"], p["cap"]) for p in snap["providers"]] == [("proton", 1, 9)]
        finally:
            await gw.stop()

    asyncio.run(_run())


def test_evict_removed_auth_slots_stops_pending_lease_bridge_without_port_leak(tmp_path):
    import socket

    d_nord = tmp_path / "vpns-nord"
    d_proton = tmp_path / "vpns-proton"
    d_nord.mkdir()
    d_proton.mkdir()
    (d_nord / "auth.txt").write_text("u1\np1\n", encoding="utf-8")
    (d_proton / "auth.txt").write_text("u2\np2\n", encoding="utf-8")
    c_nord = d_nord / "sg1.nordvpn.com.udp.ovpn"
    c_proton = d_proton / "sg1.protonvpn.udp.ovpn"
    c_nord.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    c_proton.write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        base_port = s.getsockname()[1]

    started_nord = asyncio.Event()
    release_proton = asyncio.Event()
    stopped_batches: list[list[int]] = []

    class _PendingMgr:
        def __init__(self):
            self._auth_failed_events = {}

        async def start_slot(self, slot: int, cfg: str) -> bool:
            if "vpns-nord" in cfg:
                return True
            started_nord.set()
            await release_proton.wait()
            return True

        async def stop_slot(self, slot: int) -> None:
            stopped_batches.append([slot])

        async def stop_slots_batch(self, slots) -> None:
            stopped_batches.append(list(slots))

        async def stop_all(self) -> None:
            pass

    async def _run():
        gw = _srv.GatewayServer(
            ovpn_dir=[str(d_nord), str(d_proton)],
            host="127.0.0.1",
            base_proxy_port=base_port,
            max_slots=10,
            public_ip="127.0.0.1",
            slot_manager=_PendingMgr(),
            auth_check_interval_s=0.0,
        )
        try:
            lease_task = asyncio.create_task(gw._api_lease({"count": 2, "client": "pending-cli"}))
            await asyncio.wait_for(started_nord.wait(), timeout=3.0)
            # Wait briefly for the nord slot inside _start_one to bind its HttpToSocksBridge
            nord_entry = None
            for _ in range(50):
                for ents in gw._pending_leases.values():
                    for ent in ents:
                        if ent.alive and ent.bridge is not None and "vpns-nord" in ent.cfg:
                            nord_entry = ent
                            break
                if nord_entry is not None:
                    break
                await asyncio.sleep(0.01)
            assert nord_entry is not None, f"expected started pending nord slot, got {gw._pending_leases}"
            bound_port = nord_entry.port

            # Evict vpns-nord while sibling proton slot is still pending start
            evict_task = asyncio.create_task(gw._remove_auth_dir(str(d_nord), "AUTH_FAILED"))
            await asyncio.sleep(0.05)
            release_proton.set()

            removed = await asyncio.wait_for(evict_task, timeout=5.0)
            st, res = await asyncio.wait_for(lease_task, timeout=5.0)
            assert removed is True
            assert st == 503 and res["ok"] is False
            assert gw._pending_leases == {} and gw._slot_owners == {} and gw._reserved_cfgs == {}

            # Bridge port must be freed (no leaked HttpToSocksBridge listener)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
                probe_sock.bind(("127.0.0.1", bound_port))
        finally:
            release_proton.set()
            await gw.stop()

    asyncio.run(_run())


def test_forced_auths_check_skips_prune_when_at_cap_healthy_without_recent_fail(tmp_path):
    d_nord = tmp_path / "vpns-nord"
    d_proton = tmp_path / "vpns-proton"
    d_nord.mkdir()
    d_proton.mkdir()
    (d_nord / "auth.txt").write_text("u1\np1\n", encoding="utf-8")
    (d_proton / "auth.txt").write_text("u2\np2\n", encoding="utf-8")
    c_nord = d_nord / "sg1.nordvpn.com.udp.ovpn"
    c_proton = d_proton / "sg1.protonvpn.udp.ovpn"
    c_nord.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    c_proton.write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")

    probe_calls: list[str] = []

    class _Mgr:
        def __init__(self):
            self._auth_failed_events = {}

        async def stop_all(self) -> None:
            pass

    async def _probe(cfg_path: str, auth_path: str) -> str:
        probe_calls.append(Path(auth_path).parent.name)
        return "AUTH_FAILED" if Path(auth_path).parent.name == "vpns-nord" else "OK"

    async def _run():
        gw = _srv.GatewayServer(
            ovpn_dir=[str(d_nord), str(d_proton)],
            max_slots=10,
            public_ip="127.0.0.1",
            slot_manager=_Mgr(),
            auth_check_interval_s=0.0,
            auth_probe_fn=_probe,
        )
        try:
            c1 = str(c_nord.resolve())
            e1 = _srv._SlotEntry(1, 20001, "u", "p", "http://u:p@127.0.0.1:20001", c1, alive=True)
            e2 = _srv._SlotEntry(2, 20002, "u", "p", "http://u:p@127.0.0.1:20002", c1, alive=True)
            gw._leases["L1"] = _srv._Lease("L1", "c", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: e1, 2: e2})
            gw._slot_owners = {1: "L1", 2: "L1"}
            gw._reserved_cfgs = {1: c1, 2: c1}

            st, res = await gw._api_auths_check({"force": True})
            assert st == 200 and res["removed"] == []
            assert {c["name"]: c["status"] for c in res["checked"]}["vpns-nord"] == "OK"
            assert "vpns-nord" not in probe_calls
            assert d_nord.exists() and 1 in gw._slot_owners
        finally:
            await gw.stop()

    asyncio.run(_run())


def test_default_auth_probe_sanitizes_temp_ovpn_and_auths_add_uses_to_thread(tmp_path, monkeypatch):
    import base64
    import io
    import os
    import stat
    import zipfile

    d_base = tmp_path / "vpns-ipvanish"
    d_base.mkdir()
    auth_f = d_base / "auth.txt"
    auth_f.write_text("user\npass\n", encoding="utf-8")
    raw_cfg = d_base / "sg1.ovpn"
    raw_cfg.write_text(
        "client\nproto udp\nremote 198.51.100.9 443\nkeysize 256\nup /bin/evil\nplugin /tmp/bad.so\nscript-security 2\n",
        encoding="utf-8",
    )

    class _Mgr:
        def __init__(self):
            self._auth_failed_events = {}

        async def stop_all(self) -> None:
            pass

    captured: dict[str, object] = {}

    class _FakeStdout:
        def __init__(self):
            self._lines = [b"Initialization Sequence Completed\n"]

        async def readline(self) -> bytes:
            return self._lines.pop(0) if self._lines else b""

    class _FakeProc:
        def __init__(self):
            self.stdout = _FakeStdout()
            self.returncode = 0

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            return 0

    async def _fake_exec(*cmd, **_kw):
        cfg_idx = list(cmd).index("--config") + 1
        tmp_cfg = cmd[cfg_idx]
        captured["cmd"] = list(cmd)
        captured["tmp_cfg"] = tmp_cfg
        captured["txt"] = Path(tmp_cfg).read_text(encoding="utf-8")
        captured["mode"] = stat.S_IMODE(os.stat(tmp_cfg).st_mode)
        return _FakeProc()

    async def _run():
        gw = _srv.GatewayServer(
            ovpn_dir=str(d_base),
            max_slots=4,
            public_ip="127.0.0.1",
            slot_manager=_Mgr(),
            auth_check_interval_s=0.0,
        )
        gw._systemd_unit_path = str(tmp_path / "ufasproxy.service")
        try:
            with monkeypatch.context() as m:
                m.setattr(asyncio, "create_subprocess_exec", _fake_exec)
                res_probe = await gw._default_auth_probe(str(raw_cfg), str(auth_f))

            assert res_probe == "OK"
            tmp_cfg = str(captured["tmp_cfg"])
            assert tmp_cfg != str(raw_cfg.resolve())
            assert not os.path.exists(tmp_cfg), "sanitized probe temp file must be removed in finally"
            if os.name != "nt":
                assert captured["mode"] == 0o600
            san_txt = str(captured["txt"])
            assert "remote 198.51.100.9 443" in san_txt
            for bad in ("keysize", "up /bin/evil", "plugin", "script-security"):
                assert bad not in san_txt

            # Verify _api_auths_add offloads file prep to asyncio.to_thread
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("sg2.ovpn", "client\nproto udp\nremote 198.51.100.10 443\n")
            zip_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

            to_thread_calls: list[str] = []
            orig_to_thread = asyncio.to_thread

            async def _spy_to_thread(func, /, *args, **kwargs):
                to_thread_calls.append(getattr(func, "__name__", repr(func)))
                return await orig_to_thread(func, *args, **kwargs)

            gw._auth_probe_fn = lambda _c, _a: asyncio.sleep(0, result="OK")
            with monkeypatch.context() as m:
                m.setattr(asyncio, "to_thread", _spy_to_thread)
                st_add, res_add = await gw._api_auths_add(
                    {"provider": "proton", "username": "u2", "password": "p2", "ovpn_zip_b64": zip_b64}
                )
            assert st_add == 200 and res_add["ok"] is True
            assert "_prepare_auth_files" in to_thread_calls
            assert (tmp_path / "vpns-proton" / "sg2.ovpn").is_file()
        finally:
            await gw.stop()

    asyncio.run(_run())


def test_api_rotate_commits_streaks_and_ttl_under_single_lock(tmp_path):
    d_p = tmp_path / "vpns-proton"
    d_p.mkdir()
    auth_f = d_p / "auth.txt"
    auth_f.write_text("u\np\n", encoding="utf-8")
    c1 = d_p / "sg1.protonvpn.udp.ovpn"
    c2 = d_p / "sg2.protonvpn.udp.ovpn"
    c1.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    c2.write_text("client\nproto udp\nremote 198.51.100.2 1194\n", encoding="utf-8")
    c1_s = str(c1.resolve())
    c2_s = str(c2.resolve())
    auth_s = str(auth_f.resolve())

    class _Mgr:
        def __init__(self):
            self._auth_failed_events = {}
            self._last_fail_kind = {}
            self._last_rtt_ms = {}

        async def rotate_slot(self, slot: int, cfg: str) -> bool:
            return True

        async def stop_slot(self, slot: int) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    lock_acquires_after_bridge: list[int] = []
    bridge_started = False

    class _SpyBridge:
        def __init__(self, *a, **kw):
            pass

        async def start(self, *a, **kw) -> None:
            nonlocal bridge_started
            bridge_started = True

        async def stop(self) -> None:
            pass

    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _SpyBridge  # type: ignore[misc]
    try:
        async def _run():
            gw = _srv.GatewayServer(
                ovpn_dir=str(d_p),
                max_slots=2,
                public_ip="127.0.0.1",
                slot_manager=_Mgr(),
                auth_check_interval_s=0.0,
            )
            orig_lock = gw._lock

            class _LockSpy:
                async def __aenter__(self):
                    if bridge_started:
                        lock_acquires_after_bridge.append(1)
                    return await orig_lock.__aenter__()

                async def __aexit__(self, *exc):
                    return await orig_lock.__aexit__(*exc)

            gw._lock = _LockSpy()  # type: ignore[assignment]
            try:
                ent = _srv._SlotEntry(
                    slot=1, port=20001, user="u1", passwd="p1",
                    proxy_url="http://u1:p1@127.0.0.1:20001", cfg=c1_s,
                    bridge=_SpyBridge(), alive=True,  # type: ignore[arg-type]
                )
                old_dl = time.monotonic() + 5.0
                lease = _srv._Lease("L_ROT", "cli", 180.0, time.time() + 5.0, old_dl, {1: ent})
                gw._leases["L_ROT"] = lease
                gw._slot_owners[1] = "L_ROT"
                gw._reserved_cfgs[1] = c1_s
                gw._fail_streaks[c2_s] = 3
                gw._hard_bad_cfgs[c2_s] = time.monotonic() + 60.0
                gw._auth_fail_streaks[auth_s] = 2
                gw._auth_cooldowns[auth_s] = time.monotonic() + 60.0

                st, res = await gw._api_rotate({"lease_id": "L_ROT", "proxy": ent.proxy_url})
                assert st == 200 and res["ok"] is True
                assert len(lock_acquires_after_bridge) == 1, f"expected single commit lock, got {len(lock_acquires_after_bridge)}"
                assert ent.cfg == c2_s and ent.alive is True
                assert c2_s not in gw._fail_streaks and c2_s not in gw._hard_bad_cfgs
                assert auth_s not in gw._auth_fail_streaks and auth_s not in gw._auth_cooldowns
                assert lease.deadline_mono > old_dl + 100.0
            finally:
                gw._lock = orig_lock
                await gw.stop()

        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]


def test_udp_mssfix_clamps_to_low_wan_mtu(tmp_path):
    cfg = tmp_path / "sg1.ovpn"
    cfg.write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    mgr = _srv.OvpnSlotManager(str(tmp_path))
    assert mgr._udp_mssfix() == 1360
    mgr._wan_mtu = 1500
    assert mgr._udp_mssfix() == 1360
    mgr._wan_mtu = 1300
    assert mgr._udp_mssfix() == 1140
    cmd = mgr._build_ovpn_cmd(1, str(cfg), "")
    idx = cmd.index("--mssfix")
    assert cmd[idx + 1] == "1140"
    mgr._wan_mtu = 600
    assert mgr._udp_mssfix() == 576


def test_discover_multi_skips_missing_dir_and_cleanup_preserves_certs(tmp_path):
    import pytest

    with pytest.raises(FileNotFoundError):
        _srv.discover_ovpn_configs(str(tmp_path / "does-not-exist"))

    d_ok = tmp_path / "vpns-proton"
    d_ok.mkdir()
    (d_ok / "auth.txt").write_text("u\np\n", encoding="utf-8")
    (d_ok / "sg-01.protonvpn.udp.ovpn").write_text("client\nproto udp\nremote 198.51.100.1 1194\n", encoding="utf-8")
    d_miss = tmp_path / "vpns-missing"

    cfgs, auth_map, fb = _srv.discover_multi_ovpn_configs([str(d_ok), str(d_miss)], udp_only=True)
    assert len(cfgs) == 1 and cfgs[0].endswith("sg-01.protonvpn.udp.ovpn")
    assert auth_map[cfgs[0]] == str((d_ok / "auth.txt").resolve())
    assert fb == str((d_ok / "auth.txt").resolve())

    # GatewayServer._api_reload survives a missing dir in _ovpn_dir_raw
    mgr = _srv.OvpnSlotManager(ovpn_dir=str(d_ok), auth_file=str(d_ok / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=[str(d_ok), str(d_miss)], max_slots=1, public_ip="127.0.0.1", slot_manager=mgr)
    st, res = asyncio.run(gw._api_reload())
    assert st == 200 and res["ok"] is True and res["total_configs"] == 1

    # _cleanup_auth_dir_files preserves .ovpn, .crt, .key, .pem into _ovpn_backup/<prov>
    d_bad = tmp_path / "vpns-nord"
    d_bad.mkdir()
    for fn in ("us1.nordvpn.com.udp.ovpn", "ca.crt", "client.key", "ta.pem", "auth.txt", "expire.txt", "extra.auth"):
        (d_bad / fn).write_text(f"data:{fn}", encoding="utf-8")
    _srv.GatewayServer._cleanup_auth_dir_files(str(d_bad))
    assert not d_bad.exists()
    bak = tmp_path / "_ovpn_backup" / "nord"
    for fn in ("us1.nordvpn.com.udp.ovpn", "ca.crt", "client.key", "ta.pem"):
        assert (bak / fn).read_text(encoding="utf-8") == f"data:{fn}"
    for fn in ("auth.txt", "expire.txt", "extra.auth"):
        assert not (bak / fn).exists()


def test_nord_session_collision_no_sibling_quarantine_and_live_probe_safety(tmp_path):
    n1 = tmp_path / "vpns-nord"
    n2 = tmp_path / "vpns-nord-2"
    n3 = tmp_path / "vpns-nord-3"
    n_dead = tmp_path / "vpns-nord-4"
    for d, up in ((n1, "u1\np1\n"), (n2, "u2\np2\n"), (n3, "u3\np3\n"), (n_dead, "dead\nbad\n")):
        d.mkdir()
        (d / "auth.txt").write_text(up, encoding="utf-8")
        (d / "sg702.nordvpn.com.udp.ovpn").write_text("client\nproto udp\nremote 198.51.200.1 1194\n", encoding="utf-8")
        (d / "tw246.nordvpn.com.udp.ovpn").write_text("client\nproto udp\nremote 198.51.200.2 1194\n", encoding="utf-8")

    probe_calls: list[str] = []

    class _Mgr:
        def __init__(self):
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def stop_slots_batch(self, _slots):
            pass

        async def stop_all(self):
            pass

    async def _probe(_cfg_path: str, auth_path: str) -> str:
        name = Path(auth_path).parent.name
        probe_calls.append(name)
        return "AUTH_FAILED" if name in ("vpns-nord", "vpns-nord-3", "vpns-nord-4") else "OK"

    mgr = _Mgr()
    gw = _srv.GatewayServer(
        ovpn_dir=[str(n1), str(n2), str(n3), str(n_dead)],
        max_slots=12,
        public_ip="127.0.0.1",
        slot_manager=mgr,
        auth_check_interval_s=0.0,
        auth_probe_fn=_probe,
    )
    c1_sg = str((n1 / "sg702.nordvpn.com.udp.ovpn").resolve())
    c1_tw = str((n1 / "tw246.nordvpn.com.udp.ovpn").resolve())
    c2_sg = str((n2 / "sg702.nordvpn.com.udp.ovpn").resolve())
    c3_sg = str((n3 / "sg702.nordvpn.com.udp.ovpn").resolve())

    # 1. Nord AUTH_FAILED on n1 must NOT 21,600s-quarantine sg702 on sibling n2
    e1 = _srv._SlotEntry(1, 20001, "u", "p", "http://u:p@127.0.0.1:20001", c1_tw, alive=True)
    e2 = _srv._SlotEntry(2, 20002, "u", "p", "http://u:p@127.0.0.1:20002", c1_sg, alive=True)
    e3 = _srv._SlotEntry(3, 20003, "u", "p", "http://u:p@127.0.0.1:20003", c3_sg, alive=True)
    gw._leases["L1"] = _srv._Lease("L1", "c", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: e1, 2: e2, 3: e3})
    gw._slot_owners = {1: "L1", 2: "L1", 3: "L1"}
    gw._reserved_cfgs = {1: c1_tw, 3: c3_sg}

    ak1 = str((n1 / "auth.txt").resolve())
    mgr._last_fail_kind[c1_sg] = "auth"
    mgr._auth_failed_events[ak1] = time.monotonic()
    gw._mark_failed(c1_sg)
    assert gw._cooldowns.get(c2_sg, 0.0) == 0.0
    assert c1_sg not in gw._hard_bad_cfgs and c2_sg not in gw._hard_bad_cfgs
    assert ak1 not in mgr._auth_failed_events

    # 2. Periodic auth check (force=False) skips probing live n1 (even with a synthetic recent fail) and n3,
    # while truly dead n_dead (0 active slots) IS probed and auto-removed.
    gw._reserved_cfgs = {1: c1_tw, 2: c1_sg, 3: c3_sg}
    mgr._auth_failed_events[ak1] = time.monotonic()
    mgr._auth_failed_events[str((n3 / "auth.txt").resolve())] = time.monotonic()

    async def _run():
        res = await gw._check_and_prune_auths(force=False)
        assert res["removed"] == ["vpns-nord-4"], res
        st_map = {c["name"]: c["status"] for c in res["checked"]}
        assert st_map["vpns-nord"] == "OK" and st_map["vpns-nord-3"] == "OK"
        assert "vpns-nord" not in probe_calls and "vpns-nord-3" not in probe_calls
        # Forced check at_cap_live on vpns-nord (2/2) STILL skips probe even with recent fail event,
        # while 1/2 live vpns-nord-3 with recent fail probes at most cap-active=1 config (never exceeding cap).
        probe_calls.clear()
        st_f, res_f = await gw._api_auths_check({"force": True})
        assert st_f == 200 and res_f["removed"] == ["vpns-nord-3"]
        assert "vpns-nord" not in probe_calls
        assert probe_calls.count("vpns-nord-3") == 1
        await gw.stop()

    asyncio.run(_run())


def test_nord_post_stop_grace_and_decoupled_clean_waf_cooldowns(tmp_path):
    p1 = tmp_path / "vpns-proton"
    p2 = tmp_path / "vpns-proton-2"
    cg = tmp_path / "vpns-cyberghost"
    n1 = tmp_path / "vpns-nord"
    for d in (p1, p2, cg, n1):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")

    p1_sg = p1 / "sg-01.protonvpn.udp.ovpn"
    p2_sg = p2 / "sg-01.protonvpn.udp.ovpn"
    p1_us = p1 / "us-01.protonvpn.udp.ovpn"
    cg_sg = cg / "sg_01.udp.ovpn"
    n1_sg = n1 / "sg1.nordvpn.com.udp.ovpn"
    n1_my = n1 / "my1.nordvpn.com.udp.ovpn"
    for idx, f in enumerate((p1_sg, p2_sg, p1_us, cg_sg, n1_sg, n1_my), 1):
        ip_tail = 1 if f in (p1_sg, p2_sg) else idx
        f.write_text(f"client\nproto udp\nremote 198.51.210.{ip_tail} 1194\n", encoding="utf-8")

    class _NoopBridge:
        def __init__(self, *a, **kw):
            pass

        async def start(self, *a, **kw):
            pass

        async def stop(self):
            pass

    class _OkMgr:
        def __init__(self):
            self._last_fail_kind: dict[str, str] = {}
            self._auth_failed_events: dict[str, float] = {}

        async def rotate_slot(self, _slot: int, _cfg: str) -> bool:
            return True

        async def stop_slot(self, _slot: int) -> None:
            pass

        async def stop_all(self) -> None:
            pass

    assert _srv.GatewayServer.SLOW_RTT_MS == 1200
    assert _srv.GatewayServer._PROVIDER_ORDER["cyberghost"] < _srv.GatewayServer._PROVIDER_ORDER["nord"] < _srv.GatewayServer._PROVIDER_ORDER["proton"]
    assert _srv.GatewayServer._PROVIDER_ORDER["surfshark"] < _srv.GatewayServer._PROVIDER_ORDER["nord"]
    assert _srv.GatewayServer._PROVIDER_ORDER["purevpn"] < _srv.GatewayServer._PROVIDER_ORDER["nord"]

    orig_br = _srv.HttpToSocksBridge
    _srv.HttpToSocksBridge = _NoopBridge  # type: ignore[misc]
    try:
        async def _run():
            gw = _srv.GatewayServer(
                ovpn_dir=[str(p1), str(p2), str(cg), str(n1)],
                max_slots=10,
                public_ip="127.0.0.1",
                slot_manager=_OkMgr(),
                auth_check_interval_s=0.0,
            )
            p1_sg_s = str(p1_sg.resolve())
            p2_sg_s = str(p2_sg.resolve())
            n1_sg_s = str(n1_sg.resolve())
            n1_my_s = str(n1_my.resolve())

            # Clean rotate on vpns-proton does NOT cool down vpns-proton-2 sibling copy
            ent = _srv._SlotEntry(1, 20001, "u", "p", "http://u:p@127.0.0.1:20001", p1_sg_s, bridge=_NoopBridge(), alive=True)  # type: ignore[arg-type]
            gw._leases["L1"] = _srv._Lease("L1", "c", 180.0, time.time() + 180.0, time.monotonic() + 180.0, {1: ent})
            gw._slot_owners[1] = "L1"
            gw._reserved_cfgs[1] = p1_sg_s
            st1, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
            assert st1 == 200
            assert gw._cooldowns.get(p1_sg_s, 0.0) > time.monotonic()
            assert gw._cooldowns.get(p2_sg_s, 0.0) == 0.0

            # Soft "waf" cools down same-account 150s and sibling account only ~45s
            gw._cooldowns.clear()
            ent.cfg = p1_sg_s
            gw._reserved_cfgs[1] = p1_sg_s
            st2, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url, "reason": "waf"})
            assert st2 == 200
            rem_self = gw._cooldowns[p1_sg_s] - time.monotonic()
            rem_sib = gw._cooldowns[p2_sg_s] - time.monotonic()
            assert 140.0 <= rem_self <= 155.0, rem_self
            assert 40.0 <= rem_sib <= 50.0, rem_sib

            # waf_f011 cools down single exit IP for 600s and sibling account on same IP for 180s
            gw._cooldowns.clear()
            ent.cfg = p1_sg_s
            gw._reserved_cfgs[1] = p1_sg_s
            st_f011, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url, "reason": "waf_f011"})
            assert st_f011 == 200
            rem_f011 = gw._cooldowns[p1_sg_s] - time.monotonic()
            rem_sib_f011 = gw._cooldowns[p2_sg_s] - time.monotonic()
            assert 590.0 <= rem_f011 <= 605.0, rem_f011
            assert 170.0 <= rem_sib_f011 <= 185.0, rem_sib_f011

            # Nord rotate sets post-stop grace cooldown and _handshake_gate enforces remaining grace
            gw._cooldowns.clear()
            gw._auth_cooldowns.clear()
            gw._nord_auth_grace_until.clear()
            gw.NORD_POST_STOP_GRACE_S = 0.08
            gw.NORD_HANDSHAKE_SPACING_S = 0.0
            ent.cfg = n1_sg_s
            gw._reserved_cfgs[1] = n1_sg_s
            st3, _ = await gw._api_rotate({"lease_id": "L1", "proxy": ent.proxy_url})
            assert st3 == 200
            n1_ak = str((n1 / "auth.txt").resolve())
            assert gw._nord_auth_grace_until.get(n1_ak, 0.0) > time.monotonic()
            t0 = time.monotonic()
            async with gw._handshake_gate(n1_my_s):
                pass
            assert time.monotonic() - t0 >= 0.03
            await gw.stop()

        asyncio.run(_run())
    finally:
        _srv.HttpToSocksBridge = orig_br  # type: ignore[misc]


def test_sweep_dead_slots_recovers_silent_failures(tmp_path) -> None:
    d = tmp_path / "vpns"
    d.mkdir()
    (d / "auth.txt").write_text("u\np\n", encoding="utf-8")
    cfg1 = str((d / "sg1.ovpn").resolve())
    cfg2 = str((d / "sg2.ovpn").resolve())
    for c in (cfg1, cfg2):
        with open(c, "w", encoding="utf-8") as fh:
            fh.write("client\ndev tun\nremote 1.2.3.4 1194 udp\n")
    class _SweepMgr:
        _last_fail_kind: dict[str, str] = {}
        _auth_failed_events: dict[str, float] = {}
        async def stop_slot(self, _s: int) -> None: pass
        async def stop_all(self) -> None: pass

    gw = _srv.GatewayServer(ovpn_dir=str(d), host="127.0.0.1", port=19987, token="t", base_proxy_port=29901, max_slots=4, slot_manager=_SweepMgr(), auth_check_interval_s=0.0)
    e1 = _srv._SlotEntry(1, 29901, "u1", "p1", "http://u1:p1@127.0.0.1:29901", cfg1, alive=True)
    e2 = _srv._SlotEntry(2, 29902, "u2", "p2", "http://u2:p2@127.0.0.1:29902", cfg2, alive=True)
    gw._leases["L1"] = _srv._Lease("L1", "c", 300.0, time.time() + 300.0, time.monotonic() + 300.0, {1: e1, 2: e2})
    gw._slot_owners[1] = "L1"
    gw._slot_owners[2] = "L1"
    exits: list[tuple[int, str]] = []

    async def _fake_exit(slot: int, cfg: str) -> None:
        exits.append((slot, cfg))

    gw._handle_unexpected_exit = _fake_exit  # type: ignore[method-assign]

    async def _probe_round1(host: str, _port: int, **_kw):
        if host == "198.18.1.2":
            return True, 120, "HTTP 200"
        return False, 4500, "TimeoutError"

    async def _probe_round2(host: str, _port: int, **_kw):
        if host == "198.18.1.2":
            return False, 20, "OSError: SOCKS5 connect failed ver=5 rep=0x09"
        return False, 4500, "TimeoutError"

    async def _run() -> None:
        r1 = await gw._sweep_dead_slots(probe_fn=_probe_round1)
        assert r1 == 0 and exits == [] and gw._dead_probe_strikes.get(2) == 1
        r2 = await gw._sweep_dead_slots(probe_fn=_probe_round2)
        assert r2 == 2 and (1, cfg1) in exits and (2, cfg2) in exits

    asyncio.run(_run())


def test_probe_socks_mt_api_prefers_resolved_ipv4(monkeypatch) -> None:
    seen_targets: list[str] = []
    seen_sni: list[str] = []

    async def _fake_resolve(host: str, timeout_s: float = 2.0):
        return "203.0.113.42" if host == _srv.MT_API_HOST else None

    class _FakeReader:
        async def readline(self) -> bytes:
            return b"HTTP/1.1 200 OK\r\n"

    class _FakeWriter:
        def is_closing(self) -> bool:
            return False

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def _fake_connect(_sh: str, _sp: int, th: str, _tp: int, timeout_s: float = 5.0):
        seen_targets.append(th)
        return _FakeReader(), _FakeWriter()

    async def _fake_tls(_w, _ctx, server_hostname: str) -> None:
        seen_sni.append(server_hostname)

    async def _fake_send(_w, _data: bytes) -> None:
        pass

    monkeypatch.setattr(_srv.HttpToSocksBridge, "_resolve_ipv4", staticmethod(_fake_resolve))
    monkeypatch.setattr(_srv, "_socks5_connect", _fake_connect)
    monkeypatch.setattr(_srv, "_upgrade_tls", _fake_tls)
    monkeypatch.setattr(_srv, "_send_resp", _fake_send)

    ok, _rtt, detail = asyncio.run(_srv.probe_socks_mt_api("198.18.1.2", 1080, timeout_s=2.0))
    assert ok is True and detail == "HTTP 200"
    assert seen_targets == ["203.0.113.42"] and seen_sni == [_srv.MT_API_HOST]

    async def _none_resolve(host: str, timeout_s: float = 2.0):
        return None

    monkeypatch.setattr(_srv.HttpToSocksBridge, "_resolve_ipv4", staticmethod(_none_resolve))
    ok2, _rtt2, _d2 = asyncio.run(_srv.probe_socks_mt_api("198.18.1.2", 1080, timeout_s=2.0))
    assert ok2 is True and seen_targets[-1] == _srv.MT_API_HOST


def test_subprocess_close_fds_and_cloexec_helper(tmp_path, monkeypatch) -> None:
    import os

    with monkeypatch.context() as m:
        m.setattr(os, "name", "posix")
        assert _srv._subprocess_close_fds() is False
        seen_close_fds: list[bool | None] = []

        class _Proc:
            pid = 101
            returncode = 0

            async def communicate(self, _inp=None):
                return b"", b""

            async def wait(self):
                return 0

        async def _fake_exec(*_a, **kw):
            seen_close_fds.append(kw.get("close_fds"))
            return _Proc()

        m.setattr(asyncio, "create_subprocess_exec", _fake_exec)
        mgr = _srv.OvpnSlotManager(ovpn_dir=str(tmp_path), state_dir=str(tmp_path / "st"))
        asyncio.run(mgr._run("ip", "netns", "list"))
        asyncio.run(mgr._spawn_microsocks(1))
        assert seen_close_fds == [False, False]

    with monkeypatch.context() as m:
        m.setattr(os, "name", "nt")
        assert _srv._subprocess_close_fds() is True


def test_pipe_single_timer_and_close_writer_abort_on_buffered_error() -> None:
    async def _run() -> None:
        # 1. _pipe enforces idle timeout without per-chunk wait_for and aborts buffered writer on error
        class _HangingReader:
            async def read(self, _n: int) -> bytes:
                await asyncio.sleep(5.0)
                return b""

        class _BufTransport:
            def __init__(self, buf_sz: int = 128):
                self._buf_sz = buf_sz
                self.aborted = False
                self._closing = False

            def get_write_buffer_size(self) -> int:
                return self._buf_sz

            def is_closing(self) -> bool:
                return self._closing

            def get_extra_info(self, _k: str, default=None):
                return default

            def abort(self) -> None:
                self.aborted = True

        class _BufWriter:
            def __init__(self, buf_sz: int = 128):
                self.transport = _BufTransport(buf_sz)
                self.closed = False

            def write(self, _d: bytes) -> None:
                pass

            async def drain(self) -> None:
                pass

            def can_write_eof(self) -> bool:
                return True

            def write_eof(self) -> None:
                pass

            def close(self) -> None:
                self.closed = True

            async def wait_closed(self) -> None:
                pass

        bw = _BufWriter(256)
        ok = await _srv._pipe(_HangingReader(), bw, idle_timeout_s=0.05)  # type: ignore[arg-type]
        assert ok is False and bw.transport.aborted is True

        # 2. _close_writer aborts buffered transport when abort_on_buffered=True or SO_ERROR != 0
        bw2 = _BufWriter(64)
        await _srv._close_writer(bw2, abort_on_buffered=True)  # type: ignore[arg-type]
        assert bw2.transport.aborted is True and bw2.closed is False

        bw3 = _BufWriter(64)
        bw3.transport.get_extra_info = lambda k, d=None: type("_S", (), {"getsockopt": lambda *_a: 104})() if k == "socket" else d  # type: ignore[method-assign]
        await _srv._close_writer(bw3)  # type: ignore[arg-type]
        assert bw3.transport.aborted is True and bw3.closed is False

        # 3. Clean _pipe relay transfers chunks and calls write_eof
        sr = asyncio.StreamReader()
        sr.feed_data(b"hello ")
        sr.feed_data(b"world")
        sr.feed_eof()
        sent = bytearray()

        class _RecWriter(_BufWriter):
            def __init__(self):
                super().__init__(0)
                self.eof_written = False

            def write(self, d: bytes) -> None:
                sent.extend(d)

            def write_eof(self) -> None:
                self.eof_written = True

        rw = _RecWriter()
        ok2 = await _srv._pipe(sr, rw, idle_timeout_s=1.0)  # type: ignore[arg-type]
        assert ok2 is True and bytes(sent) == b"hello world" and rw.eof_written is True

    asyncio.run(_run())


def test_pick_next_config_rb_before_is_slow_and_rested_t02_with_avoid_auth(tmp_path) -> None:
    exp1 = tmp_path / "vpns-express"
    exp2 = tmp_path / "vpns-express-2"
    for d in (exp1, exp2):
        d.mkdir()
        (d / "auth.txt").write_text("u\np\n", encoding="utf-8")

    e1_sg = exp1 / "sg-01.ovpn"
    e1_us = exp1 / "us-01.ovpn"
    e1_co = exp1 / "co-01.ovpn"
    e2_us = exp2 / "us-02.ovpn"
    for idx, f in enumerate((e1_sg, e1_us, e1_co, e2_us), 1):
        f.write_text(f"client\nproto udp\nremote 198.51.180.{idx} 1194\n", encoding="utf-8")

    mgr = _srv.OvpnSlotManager(ovpn_dir=str(exp1), auth_file=str(exp1 / "auth.txt"), state_dir=str(tmp_path / "st"))
    gw = _srv.GatewayServer(ovpn_dir=[str(exp1), str(exp2)], max_slots=6, public_ip="127.0.0.1", slot_manager=mgr)

    # 1. Tier 3 measured >=1200ms (is_slow=1) still beats untried Tier 4 (is_slow=0) because rb ranks ahead of is_slow
    e1_sg_s = str(e1_sg.resolve())
    e1_us_s = str(e1_us.resolve())
    e1_co_s = str(e1_co.resolve())
    e2_us_s = str(e2_us.resolve())
    gw._cooldowns[e1_sg_s] = time.monotonic() + 300.0
    mgr._last_rtt_ms[e1_us_s] = 1500
    mgr._last_rtt_ms[e2_us_s] = 1500
    picked = gw._pick_next_config(set(), allow_cooldown_fallback=False)
    assert picked in (e1_us_s, e2_us_s), picked
    assert picked != e1_co_s

    # 2. rested_t02 finds rested Tier 0-2 under avoid_auth even when another auth bucket already reached rb=2
    now = time.monotonic()
    gw._cooldowns[e1_sg_s] = now + 10.0
    gw._cooldown_started[e1_sg_s] = (now - 35.0, now + 10.0)  # 45s low-ready cooldown, rested 35s >= 30s
    picked_avoid = gw._pick_next_config(set(), allow_cooldown_fallback=True, avoid_auth=str(exp1 / "auth.txt"))
    assert picked_avoid == e1_sg_s, picked_avoid


def test_main_installs_uvloop_when_available(monkeypatch) -> None:
    import sys
    import types

    calls = []
    fake_uvloop = types.SimpleNamespace(install=lambda: calls.append("installed"))
    with monkeypatch.context() as m:
        m.setitem(sys.modules, "uvloop", fake_uvloop)
        m.setattr(_srv, "detect_public_ip", lambda: "127.0.0.1")
        m.setattr(_srv, "GatewayServer", lambda **_kw: type("_GW", (), {"slot_manager": type("_M", (), {"state_dir": "."})(), "_configs": ["a"], "tg_enabled": False})())
        m.setattr(asyncio, "run", lambda coro: coro.close())
        rc = _srv.main(["--ovpn-dir", ".", "--token", "tok"])
        assert rc == 0 and calls == ["installed"]


