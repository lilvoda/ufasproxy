import random
from pathlib import Path

from scripts.create_do_local import parse_tokens_text, run_local_create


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
