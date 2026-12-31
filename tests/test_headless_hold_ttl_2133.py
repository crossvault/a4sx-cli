"""#2133 (#2128 item 1) with #2141 (#2130 Phase 2, the delivery time limit) and #2142 (#2129, the agent host).

A cell started without a terminal (or with -p) gets `crossSessionInbound: "hold"` in a4sx's layer and the inbound hint
`hold`, so its proxy tells a sender "held" at once. These tests run two real proxies with fake Claude Code inboxes
(test_ipc_proxy_delivery_2130) under a 1 s mesh time limit:

- a held message is never given to Claude by a4sx, and the time limit doesn't turn a confirmed hold into "didn't
  confirm": the sender's next news is Claude Code's own outcome (here "expired", the receipt for a hold that ran out);
- a message that reaches a headless cell after the time limit is refused there (`rcpt expired`/`ttl`), never held.
"""
from __future__ import annotations

import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_delivery_2130 as base  # noqa: E402
import test_ipc_proxy_delivery_ttl_2130 as ttl  # noqa: E402
from test_ipc_proxy_delivery_2130 import clean_store, pair, reg, short_tmp  # noqa: E402,F401  (fixtures)

wait_for = base.wait_for
HELD = "received your message, but its agent has not seen it"


def test_a_headless_hold_outlasts_the_time_limit_and_its_expiry_is_told(pair, reg, monkeypatch):
    ttl._fast_ttl(monkeypatch, reg)
    a, b = pair(bob_policy="hold", bob_hint="hold")
    assert wait_for(lambda: a.p.mesh.delivery()["ttl_s"] == 1)
    a.send("bob", "for a headless bob")
    assert wait_for(lambda: b.got("for a headless bob"))       # in Claude Code's hold, not given to Claude
    held = wait_for(lambda: [n for n in a.notices() if HELD in n])
    assert held and "crossSessionInbound: hold" in held[0] and "for a headless bob" not in held[0]
    assert [e for e in b.events("outcome") if e["status"] == "held" and e.get("reason") == "setting"]
    time.sleep(1.25)                                             # past the 1 s limit: a confirmed hold isn't "expired"
    assert not [n for n in a.notices() if "expired after" in n or "did not confirm" in n], a.notices()
    assert not [e for e in a.events("outcome") if e["status"] in ("released", "inbox", "unconfirmed")]
    b.settle("expired")                                          # the hold runs out (unattended, or the session ends)
    exp = wait_for(lambda: [n for n in a.notices() if "was held and expired without approval" in n])
    assert exp and "for a headless bob" not in exp[0]
    assert [e for e in a.events("outcome") if e["status"] == "expired"]
    assert [e for e in b.events("outcome") if e["status"] == "expired"]
    time.sleep(0.15)
    assert len([n for n in a.notices() if HELD in n]) == 1      # "held" said once
    assert not [n for n in a.notices() if "has now reached" in n]


def test_a_late_message_to_a_headless_cell_is_refused_not_held(pair, reg):
    a, b = pair(bob_policy="hold", bob_hint="hold")
    now = int(time.time() * 1000)

    def stale(fr):        # on its way for 20 min: past the receiver's own 15 min limit
        fr["ts"], fr["exp"] = now - 20 * 60_000, now - 5 * 60_000
    ttl._capture(a, b, stale)
    a.send("bob", "late for headless bob")
    late = wait_for(lambda: [n for n in a.notices() if "only after" in n])
    assert late and "late for headless bob" not in late[0]
    assert not b.got("late for headless bob")
    assert [e for e in b.events("outcome") if e["status"] == "expired" and e.get("reason") == "ttl"]
    time.sleep(0.15)
    assert not [n for n in a.notices() if HELD in n]
