import io
import tarfile
import pytest
from fastapi.testclient import TestClient

from induk.app import create_app
from induk.combo_split import assign_per_vps, clean_combos, split_combos
from induk.provisioner import (
    UnsupportedOSError,
    compute_recommended_workers,
    render_bootstrap_script,
    validate_supported_os_release,
)
from induk.vpn_pool import build_vpn_tarball, interleave_and_shard, scan_vpn_folders


def test_3folder_vpn_interleave_no_duplicates_and_tarball(tmp_path):
    for prov, cnt in (("vpns-proton", 5), ("vpns-proton-free", 3), ("vpns-surfshark", 4)):
        d = tmp_path / prov
        d.mkdir()
        (d / "auth.txt").write_text(f"u_{prov}\np_{prov}\n")
        for i in range(cnt):
            (d / f"{prov}_{i}.ovpn").write_text("client\n")

    pool = scan_vpn_folders(str(tmp_path))
    shards = interleave_and_shard(pool, ["vps-1", "vps-2", "vps-3"])
    all_ovpns = [ov for items in shards.values() for _, ov, _ in items]
    assert len(all_ovpns) == 12 and len(set(all_ovpns)) == 12
    for vid in ("vps-1", "vps-2", "vps-3"):
        assert {p for p, _, _ in shards[vid]} == {"vpns-proton", "vpns-proton-free", "vpns-surfshark"}

    raw = build_vpn_tarball(shards["vps-1"])
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        names = tf.getnames()
        assert any(n.endswith("vpns-proton/auth.txt") for n in names)
        assert any(n.endswith("vpns-surfshark/auth.txt") for n in names)


def test_distribute_vpn_blocks_running_vps(tmp_path):
    (tmp_path / "vpns-proton").mkdir()
    (tmp_path / "vpns-proton" / "a.ovpn").write_text("client\n")
    (tmp_path / "vpns-proton" / "auth.txt").write_text("u\np\n")
    app = create_app(db_path=str(tmp_path / "i.db"), api_key="k", data_dir=str(tmp_path), repo_dir=str(tmp_path))
    with TestClient(app) as client:
        hdr = {"X-API-Key": "k"}
        tok = client.post("/api/v1/vps", json={"vps_id": "vps-1"}, headers=hdr).json()["agent_token"]
        with client.websocket_connect("/ws/agent", headers={"Authorization": f"Bearer {tok}"}) as ws:
            ws.send_json({"type": "telemetry", "agent_state": "RUNNING", "progress": {"checked": 1, "total": 10}})
            ws.send_json({"type": "ping"})
            assert ws.receive_json()["type"] == "pong"
            res = client.post(
                "/api/v1/vpn/distribute",
                json={"vps_ids": ["vps-1"], "folders": ["vpns-proton"]},
                headers=hdr,
            )
            assert res.status_code == 409 and "vps-1" in res.json()["detail"]["busy_nodes"]


def test_combo_split_even_weighted_and_one_to_one():
    lines = clean_combos("a:1\nb:2\na:1\n\nc:3\nd:4\ne:5\nf:6\n")
    assert lines == ["a:1", "b:2", "c:3", "d:4", "e:5", "f:6"]
    weighted = split_combos(lines, {"vps-1": 2, "vps-2": 1})
    assert len(weighted["vps-1"]) == 4 and len(weighted["vps-2"]) == 2
    assert weighted["vps-1"] + weighted["vps-2"] == lines
    assert assign_per_vps({"vps-1": "x:1\ny:2", "vps-2": "z:3\nz:3"}) == {"vps-1": ["x:1", "y:2"], "vps-2": ["z:3"]}


def test_multidistro_os_validation_and_auto_benchmark():
    assert validate_supported_os_release('ID=ubuntu\nVERSION_ID="24.04"\n') == ("ubuntu-24.04", "apt-get")
    assert validate_supported_os_release('ID=debian\nVERSION_ID="12"\n') == ("debian-12", "apt-get")
    assert validate_supported_os_release('ID=arch\nBUILD_ID=rolling\n') == ("arch", "pacman")
    assert validate_supported_os_release('ID=fedora\nVERSION_ID="41"\n') == ("fedora-41", "dnf")
    for bad in ("", "VERSION_ID=1.0\n", "ID=unknownos\n", 'ID=alpine\nVERSION_ID="3.20"\n'):
        with pytest.raises(UnsupportedOSError):
            validate_supported_os_release(bad)

    low = compute_recommended_workers(cpu_cores=2, ram_mb=1024, cpu_ops_per_ms=150.0)
    lin4 = compute_recommended_workers(cpu_cores=4, ram_mb=7937, cpu_ops_per_ms=1100.0)
    high = compute_recommended_workers(cpu_cores=8, ram_mb=16384, cpu_ops_per_ms=220.0)
    win6 = compute_recommended_workers(cpu_cores=6, ram_mb=16313, cpu_ops_per_ms=1200.0, is_windows=True)
    assert low["recommended_workers"] == 1
    assert lin4["recommended_workers"] == 3
    assert high["recommended_workers"] >= 8
    assert win6["recommended_workers"] == 14

    import base64
    script = render_bootstrap_script(
        "https://induk.test", "vps-4", "tok-4", "https://github.com/lilvoda/ufasproxy.git", "https://ptr.test/induk.json",
        tg_token="123:ABC", tg_chat_id="987654321",
    )
    assert "\n" not in script and "\r" not in script
    assert script.startswith("printf %s ") and script.endswith(" | base64 -d | sh")
    raw_script = base64.b64decode(script.split()[2]).decode("utf-8")
    assert "vps-4" in raw_script and "install.sh --client" in raw_script and "INDUK_POINTER_URL=" in raw_script
    assert "UFASPROXY_LOGIN_TG_TOKEN=" in raw_script and "UFASPROXY_LOGIN_TG_CHAT=" in raw_script
    assert "INDUK_PASS" not in raw_script and "INDUK_API_KEY" not in raw_script
    assert "--agent-token" not in raw_script and "chmod 600" in raw_script
    assert "proot-distro" in raw_script and "UFASPROXY_TERMUX_PROOT=1" in raw_script
    assert "start-ufasproxy-agent.sh" in raw_script
    assert "git clone -- " in raw_script
    assert "mkdir -p \"$BOOT_TMP\"" in raw_script
    assert '[ -f "$PD_ROOT/etc/os-release" ]' in raw_script
    assert "termux-wake-unlock" in raw_script

    from induk.provisioner import render_bootstrap_windows
    win_cmd = render_bootstrap_windows(
        "https://induk.test", "win-1", "tok-$'abc",
        "https://github.com/lilvoda/ufasproxy.git",
        "https://ptr.test/induk.json",
        "http://1.2.3.4:8080", "gw-tok",
    )
    assert "\n" not in win_cmd and "\r" not in win_cmd
    assert win_cmd.startswith("powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand ")
    assert len(win_cmd) < 4000
    raw_ps = base64.b64decode(win_cmd.split()[-1]).decode("utf-16-le")
    assert "tok-$''abc" in raw_ps and "install.ps1" in raw_ps and "-StartAgent" in raw_ps
    assert "$env:INDUK_URL=" in raw_ps and "$env:AGENT_TOKEN=" in raw_ps
    assert "$env:GIT_TERMINAL_PROMPT='0'" in raw_ps
    assert "safe.directory=$wds" in raw_ps
    with pytest.raises(ValueError):
        render_bootstrap_windows("https://induk.test", "win-1", "bad\ntok")

    for bad_dir in ("../outside", "/etc", "."):
        with pytest.raises(ValueError):
            scan_vpn_folders(str(__import__("pathlib").Path(".")), [bad_dir])

    sh_txt = (__import__("pathlib").Path(__file__).resolve().parent.parent / "install.sh").read_text(encoding="utf-8")
    assert 'WorkingDirectory="' not in sh_txt and 'EnvironmentFile="$' not in sh_txt
    assert "WorkingDirectory=$SCRIPT_DIR" in sh_txt
    assert "EnvironmentFile=$ag_env" in sh_txt and "EnvironmentFile=$env_file" in sh_txt


def test_ssh_retry_on_boot_connection_refused_and_cloud_init_key(tmp_path, monkeypatch):
    import asyncio
    import asyncssh
    import pytest
    import induk.provisioner as _prov

    monkeypatch.setattr(_prov, "SSH_RETRY_INTERVAL_S", 0.01)
    monkeypatch.setattr(_prov, "SSH_BOOT_WAIT_S", 1.0)

    class _FakeKey:
        def export_public_key(self, fmt="openssh"):
            return b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest"

    logs: list[str] = []

    async def _log(msg: str) -> None:
        logs.append(msg)

    hk_calls = 0

    async def _fake_host_key(host, port=22):
        nonlocal hk_calls
        hk_calls += 1
        if hk_calls < 3:
            raise ConnectionRefusedError(111, "Connection refused")
        return _FakeKey()

    monkeypatch.setattr(asyncssh, "get_server_host_key", _fake_host_key)
    kh_path = tmp_path / "known_hosts"
    kw, *_ = asyncio.run(_prov._prepare_ssh_conn_kw("203.0.113.10", 22, "root", "pw", None, str(kh_path), _log, "vps-2"))
    assert hk_calls == 3 and kw["known_hosts"] == str(kh_path)
    lines = [ln for ln in kh_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1 and lines[0].startswith("203.0.113.10 ssh-ed25519 ")

    conn_calls = 0
    fake_conn = object()

    async def _fake_connect(**kwargs):
        nonlocal conn_calls
        conn_calls += 1
        if conn_calls == 1:
            raise ConnectionRefusedError(111, "Connection refused")
        if conn_calls == 2:
            raise asyncssh.PermissionDenied("Permission denied")
        return fake_conn

    monkeypatch.setattr(asyncssh, "connect", _fake_connect)
    res = asyncio.run(_prov._ssh_connect_with_retry({"host": "203.0.113.10", "port": 22, "client_keys": [object()]}, _log, "vps-2"))
    assert res is fake_conn and conn_calls == 3
    assert any("cloud-init" in ln for ln in logs)

    # Password-only auth must fail immediately on PermissionDenied without retrying
    pw_calls = 0

    async def _fake_connect_pw(**kwargs):
        nonlocal pw_calls
        pw_calls += 1
        raise asyncssh.PermissionDenied("Permission denied")

    monkeypatch.setattr(asyncssh, "connect", _fake_connect_pw)
    with pytest.raises(asyncssh.PermissionDenied):
        asyncio.run(_prov._ssh_connect_with_retry({"host": "203.0.113.10", "port": 22, "password": "bad", "client_keys": []}, _log, "vps-4"))
    assert pw_calls == 1
