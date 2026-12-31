"""C14 the cell's own clock against the registry's (#3041; Go #3042, the review's ask): a registry whose clock is ahead of
the cells' refuses their PoP (§4.3: 120 s window) with 401 pop_invalid and its Date header; a cell then corrects its
PoP timestamps by the difference when it is over a minute and at most an hour, says so once, and stays on the mesh
(it links and messages); past an hour it corrects nothing, says the clock is too far off, and its peer view shows
its own sign-in failing as clock_skew (never the other cell's fault); once the clocks agree again the next answer
clears both.

Black box: the fake registry's `pop_clock_offset` moves only its PoP window and its Date header (tokens keep the
host clock), set once both cells are up (a member-token call of each passed: the registration proof carries no
instance and no offset, in both implementations); a good token with a refused PoP is 401 pop_invalid, as the
registry answers. What a cell says is read from its stderr, its events and its peers.json."""
from __future__ import annotations

import time

from ._proc import unwrap, wait_for

BOUNDED = "a4sx corrects for that for now, so this cell stays on the mesh"
UNBOUNDED = "which is more than a4sx corrects for, so this cell can't reach the mesh"
SIGNIN_FAILING = "own sign-in to the registry is failing"


def _skew_events(cell, code):
    return [e for e in cell.events("mesh_clock_skew") if e.get("code") == code]


def _publish(cell):
    d = cell.key_file("peers.json")
    return d.get("publish", {}) if isinstance(d, dict) else {}


def test_a_registry_clock_ahead_is_corrected_up_to_an_hour_and_named_past_it(net, impls):
    net.open()
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    ids = net.registered(a, b)
    # up first: a member-token call of each cell got through, so its bootstrap is past the registration (whose proof
    # carries no offset: a skew during it would leave the cell retrying it) and every later call carries a PoP
    assert wait_for(lambda: set(ids) <= net.reg.mt_ok, timeout=30), (a.stderr()[-1500:], b.stderr()[-1500:])
    # five minutes ahead: every PoP is refused until the cell takes the Date's offset; then it links and messages
    net.reg.pop_clock_offset = 300
    for c in (a, b):
        assert wait_for(lambda c=c: [e for e in _skew_events(c, "behind") if abs(e["offset_s"] - 300) <= 2],
                        timeout=30), (c.name, c.events("mesh_clock_skew"), c.stderr()[-2000:])
    net.linked(a, b)
    a.send("bob", "five minutes behind")
    hit = wait_for(lambda: b.cc.got("five minutes behind"))
    assert hit and unwrap(hit[0][3])["body"] == "five minutes behind"
    for c in (a, b):
        assert c.stderr().count(BOUNDED) == 1, (c.name, c.stderr()[-2000:])   # said once, not per call
        assert wait_for(lambda c=c: abs(_publish(c).get("clock_skew_s", 0) - 300) <= 2), (c.name, _publish(c))
        if c.impl == "py":
            # #3137: a call refused concurrently with the one that took the offset finds the offset moved
            # since it signed and retries once, so the Python cell never notes a sign-in failure at all (the strict
            # check this scenario had before it was relaxed)
            assert "auth_error" not in _publish(c), (c.name, _publish(c), c.stderr()[-1500:])
            assert SIGNIN_FAILING not in c.stderr(), (c.name, c.stderr()[-2000:])
        else:
            # the Go ipc-proxy has no #3137 retry yet: such a call notes pop_invalid until the next answer clears it;
            # the cell ends with no sign-in failure
            assert wait_for(lambda c=c: "auth_error" not in _publish(c)), (c.name, _publish(c), c.stderr()[-1500:])
    # more than an hour ahead: nothing is corrected, the cell says why, and its own sign-in fails as clock_skew
    net.reg.pop_clock_offset = 4000
    for c in (a, b):
        assert wait_for(lambda c=c: _publish(c).get("auth_error") == "clock_skew", timeout=30), (c.name, _publish(c))
        assert _skew_events(c, "unbounded") and UNBOUNDED in c.stderr(), (c.name, c.stderr()[-2000:])
        assert abs(_publish(c)["clock_skew_s"] - 4000) <= 2
    # the clocks agree again: the next answer clears the stale skew and the sign-in failure
    net.reg.pop_clock_offset = 0
    for c in (a, b):
        assert wait_for(lambda c=c: _publish(c) and "auth_error" not in _publish(c)
                        and "clock_skew_s" not in _publish(c), timeout=30), (c.name, _publish(c))
    time.sleep(0.5)
    a.send("bob", "clocks agree again")
    assert wait_for(lambda: b.cc.got("clocks agree again"))
