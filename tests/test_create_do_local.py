import os
import random
from pathlib import Path

from scripts.create_do_local import (
    parse_tokens_text,
    pick_next_offline_vps,
    run_local_create,
    run_watch_replace,
)


def _make_fake_do(acct_specs: dict[str, dict]):
    seq = [100]
    events: list[tuple[float, str]] = []
    now_ref = [1000.0]

    def clock() -> float:
        return now_ref[0]

    def sleep(secs: float) -> None:
        now_ref[0] += float(secs)

    def api(token: str, method: str, path: str, payload: dict | None = None):
        spec = acct_specs.get(token)
        if not spec:
            return 401, {"message": "Unable to authenticate"}
        if method == "GET" and path == "/account":
            return 200, {
                "account": {
                    "email": spec["email"],
                    "status": spec.get("status", "active"),
                    "status_message": spec.get("msg", ""),
                    "droplet_limit": spec.get("limit", 10),
                }
            }
        if method == "GET" and path.startswith("/account/keys"):
            return 200, {"ssh_keys": list(spec.setdefault("keys", []))}
        if method == "POST" and path == "/account/keys":
            kobj = {"id": 900 + len(spec["keys"]), "name": payload["name"], "public_key": payload["public_key"]}
            spec["keys"].append(kobj)
            return 201, {"ssh_key": kobj}
        if method == "GET" and path.startswith("/droplets?"):
            return 200, {"droplets": list(spec.setdefault("droplets", []))}
        if method == "POST" and path == "/droplets":
            if spec.get("fail_after") is not None and len(spec["droplets"]) >= spec["fail_after"]:
                return 422, {"message": "There is currently a lock on the account"}
            seq[0] += 1
            did = seq[0]
            dr = {"id": did, "name": payload["name"], "status": "new"}
            spec["droplets"].append(dr)
            events.append((now_ref[0], token))
            return 202, {"droplet": dr}
        if method == "GET" and path.startswith("/droplets/"):
            did = int(path.rsplit("/", 1)[-1])
            return 200, {
                "droplet": {
                    "id": did,
                    "status": "active",
                    "networks": {"v4": [{"type": "public", "ip_address": f"198.51.102.{did - 90}"}]},
                }
            }
        return 404, {}

    return api, sleep, clock, events


def test_local_do_single_account_waits_30_to_60_minutes(tmp_path: Path):
    tok1 = "dop_v1_single_acct_token_1111"
    api, sleep, clock, events = _make_fake_do({tok1: {"email": "one@example.com", "limit": 5}})
    out_f = tmp_path / "drops.txt"
    created = run_local_create(
        [tok1],
        count=3,
        per_acct_min_s=1800.0,
        per_acct_max_s=3600.0,
        global_gap_s=900.0,
        pub_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey induk-do",
        out_path=out_f,
        api_fn=api,
        sleep_fn=sleep,
        clock_fn=clock,
        rng=random.Random(42),
    )
    assert len(created) == 3
    gaps = [events[i][0] - events[i - 1][0] for i in range(1, len(events))]
    assert all(1800.0 <= g <= 3600.0 for g in gaps), f"Expected 30-60m gaps on 1 account, got {gaps}"
    saved = out_f.read_text(encoding="utf-8")
    assert len(saved.splitlines()) == 3
    assert tok1 not in saved


def test_local_do_three_accounts_interleave_15m_global_and_30_60m_per_account(tmp_path: Path):
    toks = [
        "dop_v1_multi_one_token_11111",
        "dop_v1_multi_two_token_22222",
        "dop_v1_multi_thr_token_33333",
        "dop_v1_locked_token_44444444",
    ]
    api, sleep, clock, events = _make_fake_do({
        toks[0]: {"email": "a1@example.com", "limit": 2},
        toks[1]: {"email": "a2@example.com", "limit": 2},
        toks[2]: {"email": "a3@example.com", "limit": 2},
        toks[3]: {"email": "locked@example.com", "status": "locked", "limit": 10},
    })
    assert parse_tokens_text(f"{toks[0]} # note\n\n{toks[1]},{toks[0]}") == [toks[0], toks[1]]

    created = run_local_create(
        toks,
        count=6,
        per_acct_min_s=1800.0,
        per_acct_max_s=3600.0,
        global_gap_s=900.0,
        pub_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey induk-do",
        out_path=tmp_path / "m.txt",
        api_fn=api,
        sleep_fn=sleep,
        clock_fn=clock,
        rng=random.Random(7),
    )
    assert len(created) == 6
    # Locked account skipped; 2 droplets per active account; no consecutive repeats
    seq_toks = [t for _, t in events]
    assert all(seq_toks.count(t) == 2 for t in toks[:3])
    assert toks[3] not in seq_toks
    assert all(seq_toks[i] != seq_toks[i - 1] for i in range(1, len(seq_toks)))
    # Global gap >= 900 * 0.9 = 810s between every consecutive create
    global_gaps = [events[i][0] - events[i - 1][0] for i in range(1, len(events))]
    assert all(g >= 810.0 for g in global_gaps), f"Global gap too small: {global_gaps}"
    # Same-account gap >= 1800s (30m)
    by_tok: dict[str, list[float]] = {}
    for ts, t in events:
        by_tok.setdefault(t, []).append(ts)
    for t, tss in by_tok.items():
        assert tss[1] - tss[0] >= 1800.0, f"Per-account gap < 30m for {t}: {tss}"


def test_pick_next_offline_vps_skips_online_and_windows_and_respects_finished_idle():
    nodes = [
        {"vps_id": "omah", "effective_state": "OFFLINE", "os_info": "Windows-11", "state": "IDLE"},
        {"vps_id": "kntr", "effective_state": "RUNNING", "os_info": "ubuntu-22.04", "state": "RUNNING"},
        {
            "vps_id": "vps-21",
            "effective_state": "OFFLINE",
            "os_info": "ubuntu-22.04",
            "state": "IDLE",
            "telemetry": {"progress": {"checked": 998, "total": 998}},
        },
        {
            "vps_id": "vps-22",
            "effective_state": "OFFLINE",
            "os_info": "ubuntu-22.04",
            "state": "RUNNING",
            "telemetry": {"progress": {"checked": 100, "total": 5000}},
        },
    ]
    assert pick_next_offline_vps(nodes) == ("vps-21", False)
    assert pick_next_offline_vps(nodes, skip_vids={"vps-21"}) == ("vps-22", True)


def test_watch_replace_waits_10_minutes_before_replacing_new_droplet(tmp_path: Path):
    drops = tmp_path / "created_droplets.txt"
    replaced = tmp_path / "replaced_ips.txt"
    drops.write_text("203.0.113.10 | root | ssh_key | sgp-1 | a@example.com | 1000\n", encoding="utf-8")

    now_ref = [1000.0]
    calls: list[tuple[float, str, str, dict | None]] = []
    log_polls = [0]

    def clock() -> float:
        return now_ref[0]

    def sleep(secs: float) -> None:
        now_ref[0] += float(secs)

    def fake_induk(url: str, key: str, method: str, path: str, payload: dict | None = None):
        calls.append((now_ref[0], method, path, payload))
        if method == "GET" and path == "/api/v1/vps":
            return 200, {
                "nodes": [
                    {
                        "vps_id": "kntr",
                        "effective_state": "OFFLINE",
                        "os_info": "ubuntu-22.04",
                        "state": "RUNNING",
                        "telemetry": {"progress": {"checked": 12, "total": 1000}},
                    }
                ]
            }
        if method == "POST" and path == "/api/v1/vps/kntr/replace":
            return 200, {"ok": True}
        if method == "GET" and path == "/api/v1/vps/provision/kntr/logs":
            log_polls[0] += 1
            return 200, {"status": "ok" if log_polls[0] >= 2 else "running", "lines": ["[kntr] Ready"]}
        return 404, {}

    # Wait 595s: must NOT replace before t=1600
    res_early = run_watch_replace(
        drops,
        replaced,
        replace_delay_s=600.0,
        induk_url="https://example.test",
        api_key="testkey",
        poll_s=5.0,
        max_cycles=120,
        induk_fn=fake_induk,
        sleep_fn=sleep,
        clock_fn=clock,
    )
    assert res_early == []
    assert not any(m == "POST" for _, m, _, _ in calls)

    # Advance to t=1600 and run 1 cycle: must replace now
    now_ref[0] = 1600.0
    res = run_watch_replace(
        drops,
        replaced,
        replace_delay_s=600.0,
        induk_url="https://example.test",
        api_key="testkey",
        poll_s=5.0,
        max_cycles=1,
        induk_fn=fake_induk,
        sleep_fn=sleep,
        clock_fn=clock,
    )
    assert len(res) == 1
    assert res[0]["ip"] == "203.0.113.10"
    assert res[0]["vps_id"] == "kntr"
    assert res[0]["outcome"] == "ok"
    post_calls = [c for c in calls if c[1] == "POST"]
    assert len(post_calls) == 1
    assert post_calls[0][0] >= 1600.0
    assert post_calls[0][3] == {
        "host": "203.0.113.10",
        "port": 22,
        "username": "root",
        "use_induk_ssh_key": True,
        "auto_resume": True,
    }
    assert "203.0.113.10 | kntr | ok |" in replaced.read_text(encoding="utf-8")

    # Subsequent scan skips already-replaced IP
    calls.clear()
    res_again = run_watch_replace(
        drops,
        replaced,
        replace_delay_s=600.0,
        induk_url="https://example.test",
        api_key="testkey",
        poll_s=5.0,
        max_cycles=1,
        induk_fn=fake_induk,
        sleep_fn=sleep,
        clock_fn=clock,
    )
    assert res_again == []
    assert calls == []


def test_watch_replace_triggers_immediately_for_old_legacy_5field_line(tmp_path: Path):
    drops = tmp_path / "created_droplets.txt"
    replaced = tmp_path / "replaced_ips.txt"
    drops.write_text("152.42.212.78 | root | ssh_key | sgp-4c8g-intel-1-5391 | a@example.com\n", encoding="utf-8")
    os.utime(drops, (1000.0, 1000.0))

    now_ref = [2200.0]

    def clock() -> float:
        return now_ref[0]

    def sleep(secs: float) -> None:
        now_ref[0] += float(secs)

    def fake_induk(url: str, key: str, method: str, path: str, payload: dict | None = None):
        if method == "GET" and path == "/api/v1/vps":
            return 200, {"nodes": [{"vps_id": "kntr", "effective_state": "OFFLINE", "os_info": "ubuntu-22.04"}]}
        if method == "POST" and path == "/api/v1/vps/kntr/replace":
            return 200, {"ok": True}
        if method == "GET" and path == "/api/v1/vps/provision/kntr/logs":
            return 200, {"status": "ok", "lines": ["[kntr] Ready"]}
        return 404, {}

    res = run_watch_replace(
        drops,
        replaced,
        replace_delay_s=600.0,
        induk_url="https://example.test",
        api_key="testkey",
        poll_s=1.0,
        max_cycles=1,
        induk_fn=fake_induk,
        sleep_fn=sleep,
        clock_fn=clock,
    )
    assert len(res) == 1
    assert res[0]["ip"] == "152.42.212.78"
    assert res[0]["vps_id"] == "kntr"
    assert res[0]["outcome"] == "ok"
