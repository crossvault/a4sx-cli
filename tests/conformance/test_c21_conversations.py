"""C21 messages and replies between two mesh cells of which one may write and the other only answer (spec mesh-registry §26.8,
frame table §12): the frame fields `conv` and `reply`, and the limits of a conversation. Every pairing of implementations: the
starter's proxy and the replier's each keep their own count."""
from __future__ import annotations

import time

import pytest

from ._proc import NOTICE, wait_for
from .conftest import ALL_BITS

OUT, IN, IN_NAMED, REPLY_TO, REPLY_FROM, REPLY_FROM_NAMED = 1, 2, 4, 8, 16, 32
ASKS = OUT | REPLY_FROM | REPLY_FROM_NAMED
ANSWERS = IN | IN_NAMED | REPLY_TO
RATE = {"rate": {"burst": 1000, "per_min": 6000, "total_burst": 1000, "total_per_min": 6000}}   # never the limit here


def _pair(net, impls, a_bits=ASKS, b_bits=ANSWERS, **kw):
    a = net.cell("alice", impls[0], extra_conf=RATE, **kw)
    b = net.cell("bob", impls[1], extra_conf=RATE)
    net.grants(7, {(a, b): a_bits, (b, a): b_bits})
    assert wait_for(lambda: a.mirror("bob"), timeout=30), a.stderr()[-800:]
    return a, b


def _ask(a, b, body="question"):
    a.send("bob", body)
    assert wait_for(lambda: b.cc.got(body)), (a.events("drop"), b.events("drop"))


def _burst(b, word, n):
    """bob's harness writes n messages to the row it has for alice, also when that row goes meanwhile."""
    sock = wait_for(lambda: b.mirror("alice"))["messagingSocketPath"]
    for i in range(n):
        b.cc.send(sock, f"{word}-{i:02d}.")
        time.sleep(0.1)


def _settled(a, word):
    """How many of the messages reached alice, once no more come."""
    last, since = -1, time.monotonic()
    while time.monotonic() - since < 2.5:
        n = len({f[3] for f in a.cc.got(f"{word}-")})
        if n != last:
            last, since = n, time.monotonic()
        time.sleep(0.1)
    return last


def test_twenty_replies_to_one_question(net, impls):
    a, b = _pair(net, impls)
    _ask(a, b)
    _burst(b, "answer", 30)
    assert _settled(a, "answer") == 20
    told = wait_for(lambda: [n for n in b.cc.notices() if "used its 20 replies" in n])
    assert told and told[0].startswith("not sent to «alice»: ") and NOTICE in told[0], b.cc.notices()
    assert not a.events("drop")                       # bob's own proxy stopped the rest
    _ask(a, b, "another question")                    # opens a new conversation
    b.send("alice", "one more answer")
    assert wait_for(lambda: a.cc.got("one more answer"))


def test_a_cell_that_may_only_answer_starts_nothing(net, impls):
    a, b = _pair(net, impls)
    assert not wait_for(lambda: b.mirror("alice"), timeout=4)
    _ask(a, b)
    assert wait_for(lambda: b.mirror("alice"))


@pytest.mark.parametrize("asked", (False, True))
def test_only_a_reply_that_says_so_is_one(net, impls, asked):
    """bob's proxy takes him for a cell that may write; alice's rules only let him answer."""
    a, b = _pair(net, impls, b_bits=ALL_BITS)
    if asked:
        _ask(a, b)
    _burst(b, "message", 60 if asked else 1)
    assert _settled(a, "message") == 0
    assert {e.get("reason") for e in a.outcomes(status="refused")} == {"not_granted"}


@pytest.mark.parametrize("b_bits", (ANSWERS, ALL_BITS))
def test_no_right_to_answer(net, impls, b_bits):
    a, b = _pair(net, impls, a_bits=OUT, b_bits=b_bits)
    _ask(a, b)
    _burst(b, "answer", 1)
    assert _settled(a, "answer") == 0
    assert wait_for(lambda: a.outcomes(status="refused", reason="not_granted"))


def test_nothing_is_counted_where_both_may_write(net, impls):
    a, b = _pair(net, impls, a_bits=ALL_BITS, b_bits=ALL_BITS)
    _ask(a, b)
    _burst(b, "message", 25)
    assert _settled(a, "message") == 25


def test_a_marked_message_where_both_may_write(net, impls):
    """bob's rules let him only answer, alice's let him write too: his replies are ordinary messages for her."""
    a, b = _pair(net, impls, a_bits=OUT | IN | IN_NAMED)
    _ask(a, b)
    _burst(b, "answer", 5)
    assert _settled(a, "answer") == 5


def test_a_reply_that_waits_in_the_agent_host(net, impls):
    a, b = _pair(net, impls, host=True)
    _ask(a, b)
    b.send("alice", "the answer")
    held = wait_for(lambda: a.host.held())
    assert held, a.stderr()[-800:]
    a.host.ask("deliver", id=held[0]["id"])
    assert wait_for(lambda: a.cc.got("the answer"))


def test_a_restart_ends_the_conversation(net, impls):
    a, b = _pair(net, impls)
    _ask(a, b)
    assert wait_for(lambda: b.mirror("alice"))
    a.stop()
    a.start()
    _ask(a, b, "after the restart")
    b.send("alice", "the answer")
    assert wait_for(lambda: a.cc.got("the answer"))
    b.stop()
    b.start()
    assert wait_for(lambda: a.mirror("bob"))
    assert not wait_for(lambda: b.mirror("alice"), timeout=4)
