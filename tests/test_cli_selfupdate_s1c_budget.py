"""Cell self-update S1c, the audit log and the rate (a4sx-protocol §43.9, v0.12.16): one record per request and
outcome (time in whole seconds, req_id, source, target, versions, state, code; never text, a token or an origin),
0600 and append-only, kept for at least 1,000 records or 90 days; the local budget (4 requests that reach the swap per
24 h) and the no-op limit (12 accepted per 24 h, at most 4 per requester) recomputed from the log at every request, so
a restart of the proxy or the computer resets nothing; `cli` exempt only in tiers (a) and (b); peers counted apart."""
from __future__ import annotations

import json
import os
import pathlib
import time

import pytest
from tests.test_cli_selfupdate_s1b import cell, key  # noqa: F401  (fixtures)
from tests.test_cli_selfupdate_s1c_hook import (CUR, StandIn, _cleanup, _short_dir, amdx, ask, audit,  # noqa: F401
                                                hook, ipc, pending, su_enabled)

DAY = 86400


def _log(state, *recs):
    for r in recs:
        ipc.su_audit_append(state, r)


def _acc(rid, source="cell-local", t=None, exempt=False):
    return {"t": int(time.time() if t is None else t), "req_id": rid, "source": source, "target": "latest",
            "state": "accepted", "exempt": exempt}


def _swapped(rid, source="cell-local", t=None):
    return {"t": int(time.time() if t is None else t), "req_id": rid, "source": source, "target": "latest",
            "state": "swapped"}


def _restart(ns):
    """A new proxy on the same state: nothing of the old one's memory, only what's on disk."""
    ns.h.stop()
    _cleanup(ns.rt)
    ns.rt = _short_dir()
    ns.h = ipc.UpdateHook(StandIn(), os.path.join(ns.rt, ipc.SU_HOOK_SOCK), ns.state)
    ns.h._parent = os.getpid
    ns.h.start()
    return ns.h


def _end(ns):
    """End the pending request as the launcher would (manifest_unavailable today)."""
    ns.jobs.tick()
    ns.jobs.thread.join(30)
    assert pending(ns.state) is None


# --- the local budget and the no-op limit ---------------------------------------------------------------------------

def test_four_noop_requests_per_requester_then_rate_limited_also_after_a_restart(hook):
    for _ in range(4):
        assert ask(hook.h, "cell-local", op="update", target="latest")["ok"] is True
        _end(hook)
    assert ask(hook.h, "cell-local", op="update", target="latest") == {"ok": False, "err": "rate_limited"}
    h = _restart(hook)
    assert ask(h, "cell-local", op="update", target="latest") == {"ok": False, "err": "rate_limited"}
    # the person's `cli` (not exempt in tier c) is another requester, its own four
    assert ask(h, "cli", op="update", target="latest")["ok"] is True


def test_four_swaps_in_24h_use_up_the_local_budget(hook):
    now = time.time()
    _log(hook.state, *[r for i in range(4) for r in (_acc(f"s{i}", "cli", now - 3600), _swapped(f"s{i}", "cli",
                                                                                              now - 3600))])
    assert ipc.su_local_counts(audit(hook.state)) == (4, 0, ipc.collections.Counter())
    assert ask(hook.h, "cell-local", op="update", target="latest")["err"] == "rate_limited"
    assert _restart(hook) and ask(hook.h, "cell-local", op="update", target="latest")["err"] == "rate_limited"


def test_the_window_is_24_hours(hook):
    old = time.time() - DAY - 5
    _log(hook.state, *[r for i in range(4) for r in (_acc(f"s{i}", t=old), _swapped(f"s{i}", t=old))],
         *[_acc(f"n{i}", t=old) for i in range(4)])
    assert ipc.su_local_counts(audit(hook.state))[:2] == (0, 0)
    assert ask(hook.h, "cell-local", op="update", target="latest")["ok"] is True


def test_the_noop_limit_is_12_per_budget():
    recs = [_acc(f"n{i}", src) for i in range(6) for src in ("cli", "cell-local")]
    assert ipc.su_local_counts(recs)[1] == 12
    assert ipc.su_rate_refusal(recs[:11], "other") is None
    assert ipc.su_rate_refusal(recs, "other") == "rate_limited"


def test_refusals_dont_count(hook):
    for _ in range(10):
        ask(hook.h, "cell-local", op="update", target="0.1.0")        # downgrade_refused
        ask(hook.h, "cell-local", op="update", target="bad")          # bad_request
    assert ipc.su_local_counts(audit(hook.state))[1] == 0
    assert ask(hook.h, "cell-local", op="update", target="latest")["ok"] is True


def test_peer_requests_count_apart_from_the_local_budget(hook):
    peer = {"peer": "ins_abc", "mesh": "m1"}
    _log(hook.state, *[r for i in range(6) for r in (dict(_acc(f"p{i}"), source=peer),
                                                      dict(_swapped(f"p{i}"), source=peer))])
    assert ipc.su_local_counts(audit(hook.state))[:2] == (0, 0)
    assert ask(hook.h, "cell-local", op="update", target="latest")["ok"] is True


@pytest.mark.parametrize("tier,exempt", [("sandbox", True), ("uid", True), ("reduced", False), (None, False)])
def test_cli_is_exempt_only_in_tiers_a_and_b(hook, tier, exempt):
    hook.h.p.mesh = type("M", (), {"tier": tier})() if tier else None
    _log(hook.state, *[_acc(f"c{i}", "cli") for i in range(4)])     # the person's four, used up unless exempt
    ans = ask(hook.h, "cli", op="update", target="latest")
    assert ans["ok"] is exempt
    if exempt:
        assert pending(hook.state)["exempt"] is True and audit(hook.state)[-1]["exempt"] is True


@pytest.mark.parametrize("tier", ["sandbox", "uid"])
def test_cell_local_is_never_exempt(hook, tier):
    hook.h.p.mesh = type("M", (), {"tier": tier})()
    _log(hook.state, *[_acc(f"c{i}") for i in range(4)])
    assert ask(hook.h, "cell-local", op="update", target="latest")["err"] == "rate_limited"


def test_exempt_requests_never_use_up_the_budget():
    recs = [_acc(f"x{i}", "cli", exempt=True) for i in range(20)]
    assert ipc.su_local_counts(recs) == (0, 0, ipc.collections.Counter())


# --- the audit log -------------------------------------------------------------------------------------------------

def test_records_carry_only_the_section_43_9_fields(hook):
    ask(hook.h, "cell-local", op="update", target="latest")
    _end(hook)
    ask(hook.h, "cli", op="update", target=CUR)                         # up_to_date
    allowed = {"t", "req_id", "source", "target", "from", "to", "state", "code", "exempt", "version"}
    for rec in audit(hook.state):
        assert set(rec) <= allowed and isinstance(rec["t"], int) and rec["source"] in ("cli", "cell-local")
        assert rec["req_id"].startswith("u-")
    raw = pathlib.Path(hook.state, ipc.SU_AUDIT_FILE).read_text()
    assert "releases.example" not in raw and "http" not in raw


def test_the_log_is_private_and_only_appended(hook):
    path = os.path.join(hook.state, ipc.SU_AUDIT_FILE)
    ask(hook.h, "cell-local", op="update", target="0.1.0")
    ino, size = os.stat(path).st_ino, os.stat(path).st_size
    ask(hook.h, "cell-local", op="update", target="latest")
    st = os.stat(path)
    assert oct(st.st_mode & 0o777) == "0o600" and st.st_ino == ino and st.st_size > size


def test_a_link_in_place_of_the_log_is_never_followed(hook, tmp_path):
    path = os.path.join(hook.state, ipc.SU_AUDIT_FILE)
    target = tmp_path / "elsewhere"
    target.write_text("")
    os.symlink(target, path)
    assert ask(hook.h, "cell-local", op="update", target="latest") == {"ok": False, "err": "stage_failed"}
    assert target.read_text() == "" and pending(hook.state) is None   # never accepted without its record


def test_a_repeated_refusal_is_logged_once_a_minute(hook):
    for _ in range(5):
        ask(hook.h, "cell-local", op="update", target="0.1.0")
    assert len(audit(hook.state)) == 1
    ask(hook.h, "cli", op="update", target="0.1.0")                    # another source
    ask(hook.h, "cell-local", op="update", target="bad")               # another code
    assert len(audit(hook.state)) == 3


def test_trim_keeps_1000_records_or_90_days_whichever_is_more(hook):
    now = time.time()
    old = [dict(_acc(f"o{i}", t=now - 100 * DAY), state="refused", code="busy") for i in range(600)]
    mid = [dict(_acc(f"m{i}", t=now - 30 * DAY), state="refused", code="busy") for i in range(900)]
    _log(hook.state, *old, *mid)
    ipc.su_audit_trim(hook.state, now)
    kept = audit(hook.state)
    assert [r["req_id"] for r in kept] == [f"o{i}" for i in range(500, 600)] + [f"m{i}" for i in range(900)]
    many = [dict(_acc(f"r{i}", t=now - 10 * DAY), state="refused", code="busy") for i in range(400)]
    _log(hook.state, *many)
    ipc.su_audit_trim(hook.state, now)
    kept = audit(hook.state)                         # 1,300 within 90 days are more than the last 1,000
    assert len(kept) == 1300 and all(r["t"] >= now - 90 * DAY for r in kept)
    small = os.path.join(hook.state, "x")
    os.makedirs(small, mode=0o700)
    _log(small, *old[:10])
    ipc.su_audit_trim(small, now)
    assert len(ipc.su_audit_read(small)) == 10                          # under 1,000: untouched


def test_the_proxy_trims_at_start(hook):
    now = time.time()
    _log(hook.state, *[dict(_acc(f"o{i}", t=now - 200 * DAY), state="refused", code="busy") for i in range(1200)])
    _restart(hook)
    assert len(audit(hook.state)) == 1000


def test_launcher_and_proxy_write_the_same_record_shape(hook):
    ask(hook.h, "cell-local", op="update", target="latest")
    _end(hook)
    a, b = audit(hook.state)
    assert set(b) - {"code"} <= set(a) and b["source"] == a["source"] and b["from"] == a["from"]
    r = amdx._su_audit_record("u-1", "cell-local", "https://x", "refused", "busy", "0.59.170")
    assert r["target"] is None and set(r) == {"t", "req_id", "source", "target", "state", "code", "from"}
