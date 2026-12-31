"""C15 a cell whose clock is off BEFORE it registers (a4sx-protocol mesh registry v0.12.15 §4.3a; #3138): it registers
with the registry's challenge (`c1.new.<challenge>.<sig>`, no time of its own), its later PoPs take the registry's
Date offset (§4.3, at most an hour, #3041), and it links and messages, with no false "own sign-in failing". An OLDER
registry that serves no challenges (the platform's unknown-path 404) gets the timestamp form, as before.

Black box: the fake registry's `pop_clock_offset` (its PoP window, its challenge clock, its notBefore check and its
Date header; tokens keep the host clock) is set before either cell starts, so each cell makes its key and certificate
at a clock that is off against the registry's. What the registry saw is read from its own record (`reg_forms`), what a
cell says from its stderr and its peers.json.

Both implementations: the Go ipc-proxy implements §4.3a too (ipcproxy-go internal/mesh/regchallenge.go), so every
pairing runs (A4SX_IPC_PROXY_IMPL=go or both, with A4SX_IPC_PROXY_BIN).
"""
from __future__ import annotations

import pytest

from ._proc import unwrap, wait_for

SIGNIN_FAILING = "own sign-in to the registry is failing"


def _publish(cell):
    d = cell.key_file("peers.json")
    return d.get("publish", {}) if isinstance(d, dict) else {}


@pytest.mark.parametrize("off", [-600, 300], ids=["cells-10min-ahead", "cells-5min-behind"])
def test_cells_whose_clock_is_off_before_they_register_get_on_the_mesh(net, impls, off):
    net.open()
    net.reg.pop_clock_offset = off
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    ids = net.registered(a, b)
    assert wait_for(lambda: set(ids) <= net.reg.mt_ok, timeout=30), (a.stderr()[-1500:], b.stderr()[-1500:])
    assert net.reg.reg_forms[:2] == ["c1", "c1"], net.reg.reg_forms
    code = "behind" if off > 0 else "ahead"
    for c in (a, b):
        assert wait_for(lambda c=c: [e for e in c.events("mesh_clock_skew")
                                     if e.get("code") == code and abs(e["offset_s"] - off) <= 2], timeout=30), \
            (c.name, c.events("mesh_clock_skew"), c.stderr()[-2000:])
    net.linked(a, b)
    a.send("bob", "registered with a clock that is off")
    hit = wait_for(lambda: b.cc.got("registered with a clock that is off"))
    assert hit and unwrap(hit[0][3])["body"] == "registered with a clock that is off"
    for c in (a, b):
        assert "auth_error" not in _publish(c), (c.name, _publish(c))
        assert SIGNIN_FAILING not in c.stderr(), (c.name, c.stderr()[-2000:])


def test_an_older_registry_without_challenges_gets_the_timestamp_form(net, impls):
    net.open()
    net.reg.reg_challenge = False
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    ids = net.registered(a, b)
    assert wait_for(lambda: set(ids) <= net.reg.mt_ok, timeout=30), (a.stderr()[-1500:], b.stderr()[-1500:])
    assert net.reg.reg_forms[:2] == ["v1", "v1"], net.reg.reg_forms
    for c in (a, b):
        assert [e for e in c.events("mesh_reg_challenge_absent") if e.get("status") == 404], c.events()[-20:]
    net.linked(a, b)
    a.send("bob", "timestamp form")
    assert wait_for(lambda: b.cc.got("timestamp form"))


def test_a_certificate_more_than_an_hour_ahead_stops_mesh_mode_without_spending_challenges(net, impls):
    """#3166 review (finding 1): a refusal that won't go away (here 400 bad_pop_key: the cells' clocks more than an hour
    and a bit ahead, so even the challenge form's notBefore allowance is past) ends mesh mode for the session with one
    line, as in Python's MeshMode._bootstrap; it never retries, so no cell spends a challenge per backoff step. (A Go
    certificate starts 5 minutes back: 4300 s puts both implementations' certificates past the 3600 s allowance.)"""
    import re
    import time

    net.reg.pop_clock_offset = -4300
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    for c in (a, b):
        assert wait_for(lambda c=c: [e for e in c.events("mesh_stopped") if e.get("code") == "bad_pop_key"],
                        timeout=30), (c.name, c.events()[-20:], c.stderr()[-2000:])
        assert re.search(r"bad_pop_key: .*[Mm]esh mode is off for this session", c.stderr()), c.stderr()[-2000:]
        assert not c.events("mesh_bootstrap_retry"), c.events("mesh_bootstrap_retry")
    route = f"/meshes/{net.mesh_id}/registration-challenge"
    time.sleep(3)   # the backoff would have retried by now (conformance timings)
    assert [c for c in net.reg.calls if c[1] == route] == [("POST", route)] * 2, net.reg.calls
    assert not a.iid() and not b.iid()


def test_a_mint_refused_for_good_after_registration_stops_mesh_mode_and_is_not_tried_again(net, impls):
    """#3166 review (round 3): a refusal MESH_MINT_STOP_CODES names (here 403 member_inactive, the membership ended
    while the cells ran) ends mesh mode for the session at the next mint with one line, as in Python's
    MeshMode._mint_or_stop, and the mint is never tried again (it used to be, every second, for the rest of the
    process in Go). Registration isn't repeated either, so no challenge is spent."""
    import time

    from ._proc import FAST

    timing = {"timing": dict(FAST, token_refresh_s=1.0)}
    a, b = net.cell("alice", impls[0], mesh_extra=timing), net.cell("bob", impls[1], mesh_extra=timing)
    net.registered(a, b)
    assert wait_for(lambda: len(net.reg.mints) >= 2, timeout=30)
    challenges = len([c for c in net.reg.calls if c[1].endswith("/registration-challenge")])
    net.reg.mint_refuse = (403, "member_inactive")
    for c in (a, b):
        assert wait_for(lambda c=c: [e for e in c.events("mesh_stopped") if e.get("code") == "member_inactive"],
                        timeout=30), (c.name, c.events()[-20:], c.stderr()[-2000:])
        assert "member_inactive: member_inactive; mesh mode is off for this session" in c.stderr(), c.stderr()[-2000:]
        assert wait_for(lambda c=c: (c.key_file("peers.json") or {}).get("publish", {}).get("mesh_stopped")
                        == "member_inactive", timeout=10), c.key_file("peers.json")
    n = len(net.reg.mints)
    time.sleep(3)   # the mint would have been tried again by now (token_refresh_s 1 s, a 1 s control tick)
    assert len(net.reg.mints) == n, (n, len(net.reg.mints))
    assert len([c for c in net.reg.calls if c[1].endswith("/registration-challenge")]) == challenges
