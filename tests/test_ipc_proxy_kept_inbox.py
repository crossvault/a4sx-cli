"""KeptInbox: a claude-stream cell's proxy keeps the messages that wait for its agent (mesh-registry §28.11). Switched
off: only with the config's `kept_inbox`, which nothing sets. The receiving end is the real on_msg with access rules;
the runner is a stand-in, or the real driver on the fake `claude`."""
from __future__ import annotations

import json
import pathlib
import re
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_grants_p2 import (IN, ME, OUT, PEER_AID, PEER_HEX, PEER_IID, RFROM, RTO, FakeLink,  # noqa: E402
                                      _host_sync, grants_proxy, ipc, msg, receive, rules, short_tmp)  # noqa: F401
from test_cli_claude_stream_turn_ids import Cell, FakeClock, amdx, call as rpc, ready, wait_for  # noqa: E402

from test_ipc_proxy_mesh import MESH, nodes, reg  # noqa: E402,F401
ROOT = pathlib.Path(__file__).resolve().parents[1]
THIRD, THIRD_AID = "ins_" + "3" * 32, "I" + "Q" * 43
BOTH = IN | OUT
KINDS = ("not_now", "no_session", "stopping", "refused", "too_large", "bad_request", "bad_body")


class Runner:
    """a4sx/status, a4sx/turn and a4sx/turn_state as the driver answers them; `then` is what becomes of a turn."""

    def __init__(self):
        self.state, self.ids, self.busy, self.answered = "idle", True, False, None
        self.turns, self.states, self.then, self.fail, self.tries = [], {}, {"turn": "taken"}, None, 0

    def __call__(self, method, params, timeout, sent=None):
        if self.fail == "down":
            raise OSError("no runner")
        if method == "a4sx/status":
            return {"state": self.state, "busy": self.busy, "answeredAt": self.answered,
                    **({"turnIds": True} if self.ids else {})}
        if method == "a4sx/turn_state":
            if self.fail == "no word":
                raise OSError("no answer")
            return {"id": params["id"], **self.states.get(params["id"], {"turn": "unknown"})}
        if method == "a4sx/try_now":
            self.tries += 1
            if self.state == "limited":
                self.state = "idle"
            return {"ok": True}
        if self.fail in KINDS:
            raise ipc.AcpCellRefused(self.fail)
        self.turns.append(params)
        sent["out"] = True
        self.states[params["id"]] = self.then(params["text"]) if callable(self.then) else self.then
        if self.fail == "cut off":
            raise OSError("the connection ended")
        return {"how": "turn", "id": params["id"], "turn": "running"}


class Box:
    def __init__(self, tmp, bits=BOTH):
        self.tmp, self.clock, self.run = tmp, FakeClock(time.time()), Runner()
        self.q, self.m, self.flows = grants_proxy(tmp, {PEER_HEX: bits, THIRD[4:]: bits}, attended=True)
        self.m.peers_applied = 1
        self.q.harness = lambda *a: {"harness": "claude-stream", "sessionId": "s", "acpSock": "x"}
        self.log = []
        ev = self.q.event
        self.q.event = lambda e, **k: (self.log.append((e, k)), ev(e, **k))[1]
        self.k = None
        self.start()

    def start(self):
        """A new process, on the same disk."""
        if self.k is not None:
            self.k.store.close()
        self.k = self.q.kept = ipc.KeptInbox(self.q, str(self.tmp / "a4sx" / "inbox"), ME, clock=self.clock)
        self.k.store.steady = self.clock
        self.k.call = lambda *a: self.run(*a)
        self.k.store.open()
        return self.k

    def link(self, iid=PEER_IID, aid=PEER_AID, mbr="mbr_me", name="bob"):
        lk = FakeLink(iid, aid, mbr)
        lk.entry["name"] = name
        lk.info.update(iat=int(time.time()) - 60, kid="k1")
        self.q.links[iid] = lk
        self.q.mesh_aids.add(aid)
        self.q.by_name[name] = aid
        return lk

    def send(self, link, mid, body="hello", rcpt=True, **more):
        fr = {**msg(link, mid=mid), "body": body, **({"rcpt": True} if rcpt else {}), **more}
        name = link.entry["name"]
        fr["from"]["name"] = name
        self.q.routes[link.entry["aid"]] = {"name": name, "origin": link.peer, "slots": {}, "link": link}
        self.q._me = lambda _l: ("I" + "M" * 43, ME)
        n = len(link.sent)
        self.q.on_msg(link, fr)
        return [(f["op"], f.get("status") or f.get("reason"), f.get("detail")) for f in link.sent[n:]]

    def steps(self, n=1):
        for _ in range(n):
            self.k.step()

    def waiting(self):
        return [m["msg_id"] for m in self.k.store.waiting()]

    def told(self, ev):
        return [k for e, k in self.log if e == ev]


@pytest.fixture
def box(short_tmp):
    b = Box(short_tmp)
    yield b
    b.k.store.close()


NOT_READY = [("nack", "offline", "not_ready")]
INBOX = [("rcpt", "inbox", None)]


# -- a message comes
def test_on_disk_before_inbox_and_through_once(box):
    lk = box.link()
    seen = []
    real = lk.send
    lk.send = lambda fr: (seen.append([m["msg_id"] for m in json.loads(
        (box.tmp / "a4sx" / "inbox" / (ME + ".json")).read_text("utf-8"))["messages"]]), real(fr))[1]
    assert box.send(lk, "m1") == INBOX and seen == [["m1"]] and box.run.turns == []
    box.steps(3)
    turn, = box.run.turns
    assert turn["id"] == ipc.kept_turn_id(PEER_IID, "m1", 1) and "> hello" in turn["text"]
    assert "«bob»" in turn["text"].splitlines()[0] and "Received" not in turn["text"]
    assert box.waiting() == [] and box.k.store.handing() == [] and box.k.store.known(PEER_IID, "m1")["outcome"] is None


def test_the_same_message_again_is_not_a_second_one_also_after_a_restart_without_dedup(box):
    """The store alone knows it: Dedup may have forgotten the id, or never have written it."""
    lk = box.link()
    box.send(lk, "m1")
    assert box.send(lk, "m1") == INBOX and box.waiting() == ["m1"]
    box.start()
    box.q.dedup.remove("m1")
    assert box.send(lk, "m1") == INBOX and box.waiting() == ["m1"]
    box.steps(2)
    box.q.dedup.remove("m1")
    assert box.send(lk, "m1") == INBOX and box.waiting() == [] and len(box.run.turns) == 1
    assert box.send(lk, "m1", rcpt=False) == []


def test_a_message_that_is_here_is_answered_also_while_the_cell_cannot_answer(box):
    """Else its sender would think that it isn't, and send it again until its own time is over."""
    lk = box.link()
    box.send(lk, "m1")
    box.run.state = "limited"
    box.k.st_at = float("-inf")
    assert box.send(lk, "m2") == NOT_READY and box.send(lk, "m1") == INBOX and box.waiting() == ["m1"]


def test_two_senders_may_use_the_same_message_id(box):
    a, b = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    assert box.send(a, "m1") == INBOX
    box.q.dedup.remove("m1")                                           # it knows ids only, not whose they are
    assert box.send(b, "m1") == INBOX
    box.steps(4)
    assert len({t["id"] for t in box.run.turns}) == 2 and box.waiting() == []


def test_the_agent_may_answer_from_when_it_has_the_message(box, monkeypatch):
    """Not from when it came: a reply window or a conversation lasts an hour, a wait may last days."""
    opened, conv, key = [], "c" * 26, (MESH, PEER_IID)
    monkeypatch.setattr(box.q, "open_window", lambda *a: opened.append(a))
    box.send(box.link(), "m1", conv=conv)
    box.m.convs.received.clear()                                       # its hour is over
    box.run.then = {"turn": "running"}
    box.steps(1)
    assert opened == [] and box.m.convs.reply_conv(key, False) is None
    box.run.states[box.run.turns[0]["id"]] = {"turn": "taken"}
    box.steps(1)
    assert opened == [("bob", "erin")] and box.m.convs.reply_conv(key, False) == conv


def test_a_sender_that_may_not_write_any_more_sees_no_difference(box):
    """A message that is here, one that isn't, a cell that can't answer: the same refusal."""
    lk = box.link()
    box.send(lk, "m1")
    box.m.rules = ipc.mesh_rules_ok(rules({}, attended=True), ME)
    said = [box.send(lk, "m1"), box.send(lk, "m2")]
    box.run.state = "limited"
    said += [box.send(lk, "m1"), box.send(lk, "m3")]
    assert len({json.dumps(s) for s in said}) == 1 and said[0][0][0] == "nack" and said[0] != NOT_READY
    assert box.waiting() == ["m1"]


@pytest.mark.parametrize("why", ["limited", "signin_expired", "access_held", "down", "full", "share", "no store", "disk"])
def test_every_reason_not_to_take_one_is_the_same_refusal_and_gives_the_id_back(box, monkeypatch, why):
    lk = box.link()
    if why == "down":
        box.run.fail = "down"
    elif why in ("full", "share"):
        monkeypatch.setattr(box.k.store, "add", lambda *a: why)
    elif why == "no store":
        box.k.store.close()
    elif why == "disk":
        monkeypatch.setattr(ipc, "pf_write_private", lambda *a: (_ for _ in ()).throw(OSError(28, "no space")))
    else:
        box.run.state = why
    assert box.send(lk, "m1") == NOT_READY and "m1" not in box.q.dedup and box.run.turns == []
    monkeypatch.undo()


def test_a_message_as_long_as_a_turn_is_refused_before_it_is_kept(box):
    lk = box.link()
    assert box.send(lk, "m1", body="x" * (ipc.KEPT_TURN_MAX - 100)) == NOT_READY and box.waiting() == []
    assert ipc.KEPT_TURN_MAX == amdx.CSTREAM_TURN_MAX


def test_a_runner_without_turn_ids_gets_messages_as_before(box):
    box.run.ids = False
    old = []
    box.q.ensure_mirror = lambda name: {"sock": "x"}
    box.q.deliver = lambda *a, **k: old.append(a[4]) or True
    box.q.want_mirror = lambda name: True
    assert box.send(box.link(), "m1") == INBOX
    assert old == ["m1"] and box.waiting() == []


# -- the hand-over
def test_one_at_a_time_and_in_order(box):
    lk = box.link()
    for i in range(3):
        box.send(lk, f"m{i}")
    box.run.then = {"turn": "running"}
    box.steps(5)
    assert len(box.run.turns) == 1 and box.waiting() == ["m1", "m2"]
    box.run.states[box.run.turns[0]["id"]] = {"turn": "taken"}
    box.run.busy = True                                                # the model answers: its turn isn't over
    box.steps(3)
    assert len(box.run.turns) == 1
    box.run.busy, box.run.then = False, {"turn": "taken"}
    box.steps(6)
    assert [t["id"] for t in box.run.turns] == [ipc.kept_turn_id(PEER_IID, f"m{i}", 1) for i in range(3)]


def test_a_used_up_plan_holds_all_then_one_goes_first_and_the_others_only_when_it_went_through(box):
    lk = box.link()
    for i in range(3):
        box.send(lk, f"m{i}")
    box.run.then = {"turn": "held", "why": "plan", "resetAt": None}
    box.steps(4)
    assert len(box.run.turns) == 1 and box.waiting() == ["m0", "m1", "m2"] and box.k.store.waiting()[0]["tries"] == 0
    assert box.send(lk, "m9") == NOT_READY
    box.clock.t += 1801
    box.steps(4)
    assert len(box.run.turns) == 2 and box.k.store.hold["probes"] == 2   # the same one again, and no other
    assert box.run.turns[1]["id"] == ipc.kept_turn_id(PEER_IID, "m0", 2)
    assert "It may be a repeat." in box.run.turns[1]["text"].splitlines()[0]
    box.clock.t += 1801
    box.run.then = {"turn": "taken"}
    box.steps(2)                                                       # held twice: now its sender's next one
    assert box.k.store.hold is None and box.send(lk, "m9") == INBOX and "m1" not in box.waiting()
    box.steps(6)
    assert box.waiting() == ["m0"]
    box.clock.t += 1800
    box.steps(2)
    assert box.waiting() == [] and len(box.run.turns) == 6
    assert "Later messages from this sender were handed over before it." in box.run.turns[-1]["text"].splitlines()[0]
    assert not any("Later messages" in t["text"] for t in box.run.turns[:-1])


def test_one_message_that_always_looks_like_a_used_up_plan_holds_nobody_up_for_long(box):
    """Such a try isn't counted, so nothing but the 7 days would end it."""
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0", body="bad"), box.send(a, "a1"), box.send(c, "c0")
    box.run.then = lambda text: {"turn": "held", "why": "plan", "resetAt": None} if "> bad" in text else {"turn": "taken"}
    box.steps(4)
    assert box.waiting() == ["a0", "a1", "c0"] and len(box.run.turns) == 1
    box.clock.t += 1801
    box.steps(2)
    assert box.waiting() == ["a0", "a1"]                               # the other sender's went first, after one wait
    box.steps(4)                                                       # held again after an answer: its next one at once
    assert box.waiting() == ["a0"] and box.k.store.waiting()[0]["tries"] == 1 and box.k.store.hold is None


def test_an_answer_to_somebody_else_ends_the_wait(box):
    box.send(box.link(), "m1")
    box.run.then = {"turn": "held", "why": "signin", "resetAt": None}
    box.steps(3)
    assert box.k.store.held_for() == "signin" and len(box.run.turns) == 1
    box.run.answered = box.clock.t - 5                                 # before it: says nothing
    box.steps(2)
    assert len(box.run.turns) == 1
    box.clock.t += 60
    box.run.answered, box.run.then = box.clock.t, {"turn": "taken"}
    box.steps(2)
    assert box.waiting() == [] and len(box.run.turns) == 2


def test_a_wait_with_nothing_left_to_try_refuses_nobody(box):
    lk = box.link()
    box.send(lk, "m1")
    box.run.then = {"turn": "held", "why": "plan", "resetAt": None}
    box.steps(2)
    box.k.store.drop(PEER_IID, "m1", "refused", "out_of_reach")
    assert box.send(lk, "m2") == NOT_READY
    box.clock.t += 1801
    assert box.send(lk, "m2") == INBOX


@pytest.mark.parametrize("fail, ends", [("not_now", "waits"), ("refused", "waits"), ("too_large", "three tries")])
def test_a_refused_turn_was_never_handed_over_and_one_that_can_never_go_ends(box, fail, ends):
    box.send(box.link(), "m1")
    box.run.fail = fail
    box.steps(8)
    if ends == "waits":
        m, = box.k.store.waiting()
        assert (m["tries"], m["repeat"]) == (0, False)
    else:
        assert box.waiting() == [] and box.k.store.untold(PEER_IID) == [("m1", "dropped", "not_taken")]


def test_an_answer_that_got_lost_is_asked_for_and_counts_nothing(box):
    box.send(box.link(), "m1")
    box.run.fail = "cut off"
    box.steps(1)
    assert [m["msg_id"] for m in box.k.store.handing()] == ["m1"]
    box.run.fail = None
    box.steps(1)
    assert len(box.run.turns) == 1 and box.k.store.handing() == box.k.store.waiting() == []


# -- a pause after a try that nobody knows about, and after one that didn't go out
@pytest.fixture
def mono(monkeypatch):
    now = [float(int(time.monotonic()) + 1)]
    monkeypatch.setattr(ipc.time, "monotonic", lambda: now[0])
    return now


def goes(box, n=3):
    """How many hand-overs began by the end of these steps."""
    box.steps(n)
    return len(box.told("kept_handing"))


def order(box):
    return [k["msg_id"] for k in box.told("kept_handing")]


def bad(text):
    return {"turn": "uncertain" if "bad" in text else "taken"}


def test_the_pause_grows_and_holds_for_the_whole_cell(box, mono):
    """Else a service that is overloaded for some minutes uses up every message's tries within seconds. The next try is
    another sender's; after a message's last one the pause is short again."""
    lk, other = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(lk, "a1"), box.send(other, "c1")
    box.run.then = {"turn": "uncertain"}
    assert goes(box) == 1
    assert box.send(lk, "a2") == INBOX                                 # it can wait here
    for n, secs in enumerate((60, 600, 600, 600, 60, 60), 2):
        mono[0] += secs - 1
        assert goes(box) == n - 1
        mono[0] += 1
        assert goes(box) == n
    assert order(box) == ["a1", "c1", "a1", "c1", "a1", "c1", "a2"]
    assert box.k.store.untold(PEER_IID) == [("a1", "dropped", "not_taken")]


def test_one_message_that_never_goes_through_holds_the_others_up_for_one_pause(box, mono):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0", body="bad"), box.send(a, "a1")
    box.run.then = bad
    assert goes(box) == 1
    good = [f"c{i}" for i in range(10)]
    for mid in good:                                                   # they come during the pause
        assert box.send(c, mid) == INBOX
    mono[0] += 60
    assert goes(box, 40) == 12 and order(box) == ["a0", *good, "a0"]   # then its next try, at once
    assert box.k.store.waiting()[0]["tries"] == 2
    mono[0] += 59                                                      # they went through: a short pause again
    assert goes(box) == 12
    mono[0] += 1
    assert goes(box) == 13 and box.k.store.untold(PEER_IID) == [("a0", "dropped", "not_taken")]
    mono[0] += 60
    assert goes(box) == 14 and order(box)[-1] == "a1" and box.waiting() == []


def test_a_sender_whose_message_never_goes_through_gets_its_turn_although_others_go_on_writing(box, mono):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0", body="bad"), box.send(c, "c0"), box.send(c, "c1")
    box.run.then = bad
    assert goes(box) == 1
    mono[0] += 60
    assert goes(box, 1) == 2
    box.send(c, "c2")                                                  # after a0 got its place behind c0 and c1
    assert goes(box, 20) == 4
    assert order(box) == ["a0", "c0", "c1", "a0"]
    mono[0] += 60
    assert goes(box, 20) == 6 and order(box)[4:] == ["c2", "a0"]


@pytest.mark.parametrize("senders, dropped, done", [(1, ["a0"], 32), (2, [], 31)])
def test_an_overload_of_25_minutes(box, mono, senders, dropped, done):
    """From two senders on nothing is lost; the only sender's first message has had its three tries after 11 minutes."""
    links = {"a": box.link(), "c": box.link(THIRD, THIRD_AID, name="carol")}
    for who in "ac"[:senders]:
        for i in range(3):
            box.send(links[who], f"{who}{i}")
    start = mono[0]
    box.run.then = lambda _t: {"turn": "uncertain" if mono[0] - start < 25 * 60 else "taken"}
    while box.waiting() or box.k.store.handing():
        box.steps(1)
        mono[0] += 5
    assert [m for m, *_ in box.k.store.untold(PEER_IID) + box.k.store.untold(THIRD)] == dropped
    assert done <= (mono[0] - start) / 60 < done + 2


def test_with_one_sender_the_next_message_goes_12_minutes_after_one_that_never_does(box, mono):
    lk, start = box.link(), mono[0]
    box.send(lk, "a0", body="bad"), box.send(lk, "a1")
    box.run.then = bad
    while box.waiting() or box.k.store.handing():
        box.steps(1)
        mono[0] += 1
    assert order(box) == ["a0", "a0", "a0", "a1"] and 720 <= mono[0] - start <= 730


def test_a_message_that_others_overtake_keeps_when_it_came_and_that_it_may_be_a_repeat(box, mono):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0", body="bad")
    at = box.k.store.waiting()[0]["at"]
    box.run.then = bad
    assert goes(box) == 1
    box.clock.t += 1000
    mono[0] += 1000
    box.send(c, "c0")
    assert goes(box, 10) == 3 and order(box) == ["a0", "c0", "a0"]
    first, over, again = [t["text"].splitlines()[0] for t in box.run.turns]
    line = ipc.kept_late_line({"at": at, "repeat": True}, box.clock.t)
    assert line and again == first + line and "Received" not in over
    assert box.k.store.waiting()[0]["at"] == at


def test_after_a_restart_an_unclear_hand_over_is_followed_by_one_try_of_somebody_else(box, mono):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0"), box.send(c, "c0")
    box.run.then = {"turn": "running"}
    assert goes(box, 1) == 1
    box.start()
    box.run.states.clear()                                             # the runner is a new one, too
    box.run.then = {"turn": "uncertain"}
    assert goes(box, 10) == 2 and order(box) == ["a0", "c0"]
    mono[0] += 59
    assert goes(box) == 2
    mono[0] += 1
    assert goes(box) == 3 and order(box)[-1] == "a0"


def test_an_answer_to_somebody_since_ends_the_pause(box, mono):
    box.send(box.link(), "m1")
    box.run.then = {"turn": "uncertain"}
    box.run.answered = box.clock.t
    assert goes(box) == 1                                              # that one was before
    box.clock.t += 10
    mono[0] += 10
    box.run.answered = box.clock.t
    assert goes(box) == 2
    mono[0] += 59                                                      # and the next pause is a first one again
    assert goes(box) == 2
    mono[0] += 1
    assert goes(box) == 3


@pytest.mark.parametrize("how", ["not_now", "no_session", "stopping", "refused", "down", "given_back"])
def test_one_that_never_went_out_goes_again_after_some_seconds(box, mono, how):
    box.send(box.link(), "m1")
    if how == "given_back":
        box.run.then = {"turn": how}
    elif how == "down":                                                # the runner ended right after its status
        real = box.run
        box.k.call = lambda method, *a: real(method, *a) if method == "a4sx/status" else (_ for _ in ()).throw(OSError())
    else:
        box.run.fail = how
    assert goes(box) == 1
    box.clock.t += 4
    mono[0] += 4
    box.run.answered = box.clock.t                                     # an answer to somebody doesn't shorten this one
    assert goes(box) == 1
    mono[0] += 1
    assert goes(box) == 2
    m, = box.k.store.waiting()
    assert (m["tries"], m["repeat"]) == (0, False)


def test_one_that_never_went_out_goes_behind_the_other_senders(box, mono):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0"), box.send(c, "c0")
    box.run.then = {"turn": "running"}
    assert goes(box) == 1
    box.run.states[box.run.turns[0]["id"]] = {"turn": "given_back"}
    box.steps(1)
    mono[0] += 5
    assert goes(box) == 2 and order(box) == ["a0", "c0"]


@pytest.mark.parametrize("kind", ["too_large", "bad_request", "bad_body"])
def test_one_that_the_runner_will_never_take_makes_nobody_wait(box, mono, kind):
    lk = box.link()
    box.send(lk, "m1"), box.send(lk, "m2")
    box.run.fail = kind
    box.steps(3)
    box.run.fail = None
    box.steps(2)
    assert len(box.run.turns) == 1 and box.waiting() == []
    assert box.k.store.untold(PEER_IID) == [("m1", "dropped", "not_taken")]


def test_a_new_process_tries_once_at_once_and_its_pauses_begin_again(box, mono):
    box.send(box.link(), "m1")
    box.run.then = {"turn": "uncertain"}
    assert goes(box) == 1
    box.start()
    assert goes(box) == 2
    mono[0] += 59
    assert goes(box) == 2
    mono[0] += 1
    assert goes(box) == 3


@pytest.mark.parametrize("what, secs", [
    ("empty", 30), ("a message", 1), ("handing", 1), ("held", 5), ("limited", 5), ("a pause", 5), ("no store", 1)])
def test_how_often_it_looks(box, what, secs):
    """Each look asks the runner and looks at every sender, and a used-up plan can last days."""
    if what != "empty":
        box.send(box.link(), "m1")
    box.k.status()
    if what == "limited":
        box.run.state = "limited"
        box.k.status()
    elif what == "no store":
        box.k.store.close()
    elif what in ("handing", "held", "a pause"):
        box.run.then = {"handing": {"turn": "running"}, "held": {"turn": "held", "why": "plan", "resetAt": None},
                        "a pause": {"turn": "uncertain"}}[what]
        box.steps(1 if what == "handing" else 2)
    assert box.k.next_step() == secs


def test_a_new_message_ends_the_wait_between_two_looks(box, monkeypatch):
    monkeypatch.setattr(box.k, "next_step", lambda: 60.0)
    box.k.start()
    wait_for(lambda: box.k.tick_at > 0)                                # the first look is over: nothing to do
    box.send(box.link(), "m1")
    wait_for(lambda: len(box.run.turns) == 1)
    box.k.stop()


# -- the process ends while a message is handed over
@pytest.mark.parametrize("word, tries, repeat, turns", [
    ({"turn": "taken"}, None, None, 1), ({"turn": "given_back"}, 0, False, 2),
    ({"turn": "held", "why": "plan", "resetAt": None}, 0, True, 1), ({"turn": "held", "why": "a later word"}, 1, True, 2),
    ({"turn": "uncertain"}, 1, True, 2), (None, 1, True, 2), ("no ids", 1, True, 1)])
def test_after_a_restart_the_runner_is_asked_first(box, word, tries, repeat, turns):
    lk = box.link()
    box.send(lk, "m1"), box.send(lk, "m2")
    box.run.then = {"turn": "running"}
    box.steps(1)
    box.start()
    box.steps(3)                                                       # it still runs: nothing else goes
    assert len(box.run.turns) == 1 and box.k.store.waiting()[0]["msg_id"] == "m2"
    tid = box.run.turns[0]["id"]
    if word == "no ids":
        box.run.ids = False
    elif word is None:
        del box.run.states[tid]                                        # the runner is a new one, too
    else:
        box.run.states[tid] = word
    box.steps(1)
    m = box.k.store.known(PEER_IID, "m1")
    assert (m.get("tries"), m.get("repeat")) == (tries, repeat)
    box.steps(1)
    if tries is not None:
        assert len(box.run.turns) == turns
        if turns == 2:
            assert box.run.turns[1]["id"] == ipc.kept_turn_id(PEER_IID, "m1", 2)
            assert ("It may be a repeat." in box.run.turns[1]["text"]) is repeat


def test_no_answer_about_a_hand_over_ends_after_a_short_limit_as_a_try(box, monkeypatch):
    box.send(box.link(), "m1")
    box.run.then = {"turn": "running"}
    box.steps(1)
    box.start()
    now = [1000.0]
    monkeypatch.setattr(ipc.time, "monotonic", lambda: now[0])
    box.run.fail = "no word"
    box.steps(1)
    now[0] += ipc.KEPT_ASK_S - 1
    box.steps(1)
    assert box.k.store.handing() and len(box.run.turns) == 1
    now[0] += 2
    box.steps(1)
    m, = box.k.store.waiting()
    assert (m["tries"], m["repeat"]) == (1, True)


def test_a_second_proxy_neither_asks_nor_hands_over(box):
    lk = box.link()
    box.send(lk, "m1"), box.send(lk, "m2")
    box.run.then = {"turn": "running"}
    box.steps(1)
    second = ipc.KeptInbox(box.q, str(box.tmp / "a4sx" / "inbox"), ME, clock=box.clock)
    calls = []
    second.call = lambda *a: calls.append(a)
    for _ in range(3):
        second.open_at = float("-inf")
        second.step()
    assert calls == [] and not second.is_open() and box.told("kept_unavailable")
    box.q.kept = second
    second.call = box.k.call
    assert box.send(lk, "m3") == NOT_READY


def test_a_clean_stop_lets_no_hand_over_begin_and_the_next_start_goes_on(box):
    box.send(box.link(), "m1")
    box.k.stop()
    box.steps(2)
    assert box.run.turns == [] and not box.k.is_open()                 # and it doesn't take the store again
    box.start()
    box.steps(2)
    assert len(box.run.turns) == 1


# -- the sender is looked at again, without a link
def gone(box, iid=PEER_IID):
    box.q.links.pop(iid).alive = False
    box.m.peers.pop(iid, None)
    box.q.routes.clear(), box.q.by_name.clear()


def test_a_message_of_a_sender_that_is_offline_goes_after_a_restart(box):
    box.send(box.link(), "m1")
    gone(box)
    box.start()
    box.steps(2)
    assert len(box.run.turns) == 1 and box.waiting() == []


def own_list(box, **new):
    box.m.lists[MESH] = {**box.m.lists[MESH], **new}


def revoked(box, kind="instance", who=PEER_IID, ago=0):
    own_list(box, entries=[{"kind": kind, "id": who, "at": int(time.time()) - ago}])


@pytest.mark.parametrize("online", [False, True])
@pytest.mark.parametrize("what, detail", [
    ("cell revoked", "sender_revoked"), ("member revoked", "sender_revoked"), ("cell paused", "sender_paused"),
    ("rules", "out_of_reach"), ("block", "out_of_reach")])
def test_a_sender_that_may_not_write_any_more_loses_its_message_at_once(box, online, what, detail):
    """Also while the cell can't answer: the time of it must not show when that changes."""
    box.send(box.link(), "m1")
    box.run.state = "limited"
    if not online:
        gone(box)
    if what == "cell revoked":
        revoked(box)
    elif what == "member revoked":
        revoked(box, "member", "mbr_me")
        box.m.token_claims["mbr"] = "mbr_x"                            # else it is this cell's own member, too
    elif what == "cell paused":
        revoked(box)
        box.m.peer_gone_why = {PEER_IID: "paused"}
    elif what == "rules":
        box.m.rules = ipc.mesh_rules_ok(rules({}, attended=True), ME)
    else:
        box.flows.write_text(json.dumps({"version": 1, "rev": 2, "flows": [], "denies": [
            {"from_aid": PEER_AID, "to_aid": box.q.aid, "from_name": "bob", "to_name": "erin"}]}))
    box.steps(1)
    assert box.waiting() == [] and box.run.turns == []
    assert box.k.store.untold(PEER_IID) == [("m1", "refused", detail)]


def test_a_new_sign_on_after_an_old_revocation_counts_when_the_sender_is_here(box):
    lk = box.link()
    box.send(lk, "m1")
    revoked(box, ago=30)
    lk.info["iat"] = int(time.time())                                  # its link has a newer token now
    box.steps(2)
    assert len(box.run.turns) == 1


def test_a_cell_that_belongs_to_another_person_now_is_refused(box):
    box.send(box.link(), "m1")
    box.link(mbr="mbr_other")
    box.steps(1)
    assert box.k.store.untold(PEER_IID) == [("m1", "refused", "sender_revoked")]


@pytest.mark.parametrize("what", ["list too old", "no list", "own token", "rules unreadable", "signing key", "no mesh"])
def test_while_nobody_can_say_the_message_waits(box, monkeypatch, what):
    box.send(box.link(), "m1")
    gone(box)
    keep = dict(box.m.lists[MESH]), box.m.rules, dict(box.m.token_claims)
    if what == "list too old":
        own_list(box, exp=time.time() - 1)
    elif what == "no list":
        box.m.lists.clear()
    elif what == "own token":
        box.m.token_claims["exp"] = time.time() - 1
    elif what == "rules unreadable":
        box.m.rules = None
    elif what == "signing key":
        own_list(box, kids_revoked=["k1"])
    else:
        box.q.mesh = None
    box.steps(3)
    assert box.waiting() == ["m1"] and box.run.turns == []
    box.q.mesh, box.m.lists[MESH], box.m.rules, box.m.token_claims = box.m, *keep
    box.steps(2)
    assert box.waiting() == [] and len(box.run.turns) == 1


def instructor(box, link):
    box.m.instructors = frozenset({PEER_IID})
    box.m.peers[PEER_IID].update(kind="cell", name="bob")
    box.m.humans = {}
    assert box.q.sender_class(link)[0] == "instructor"


@pytest.mark.parametrize("known, taken_off", [(False, False), (True, False), (True, True)])
def test_an_instructor_that_nobody_can_confirm_waits_and_never_goes_as_an_ordinary_one(box, known, taken_off):
    """Surely off the list: what the rules say today, they still let it write, so it goes as one that may not instruct."""
    lk, other = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    instructor(box, lk)
    box.send(lk, "m1"), box.send(lk, "m2")
    box.send(other, "m3")
    gone(box)
    box.start()
    box.m.peers_applied, box.m.instructors = int(known), frozenset() if taken_off else frozenset({PEER_IID})
    if known and not taken_off:
        box.m.peers_away = True                                        # an answer, but the registry is gone since
    box.steps(6)
    firsts = [t["text"].splitlines()[0] for t in box.run.turns]
    if not taken_off:
        assert box.waiting() == ["m1", "m2"] and len(firsts) == 1 and "«carol»" in firsts[0]
        box.m.peers_applied, box.m.peers_away = 1, False
        box.steps(6)
        firsts = [t["text"].splitlines()[0] for t in box.run.turns[1:]]
    want = ipc.SENDER_CLASS_PHRASES["other"] if taken_off else "allowed to instruct you, from"
    assert box.waiting() == [] and sum("«bob»" in f and want in f for f in firsts) == 2


def test_an_ordinary_sender_that_may_instruct_now_stays_an_ordinary_one(box):
    lk = box.link()
    box.send(lk, "m1")
    instructor(box, lk)
    box.steps(1)
    assert ipc.SENDER_CLASS_PHRASES["other"] in box.run.turns[0]["text"]


def test_an_entry_nobody_can_read_holds_only_its_own_sender_up(box):
    lk, other = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(lk, "m1"), box.send(other, "m2"), box.send(lk, "m3")
    box.k.store.msgs[0]["info"].pop("aud")
    box.steps(3)
    assert box.waiting() == ["m1", "m3"] and len(box.run.turns) == 1 and box.told("kept_look_error")


def test_a_reply_needs_the_right_to_reply(box):
    box.m.rules = ipc.mesh_rules_ok(rules({PEER_HEX: OUT | RFROM}, attended=True), ME)
    m = {"peer": PEER_IID, "person": "mbr_me", "info": {"aud": MESH, "iat": int(time.time()), "kid": "k", "link": None,
         "aid": PEER_AID, "name": "bob", "cls": "other", "reply": True}}
    assert box.k.look(m) == ("ok", "other")
    m["info"]["reply"] = False
    assert box.k.look(m) == ("refused", "out_of_reach")


@pytest.mark.parametrize("traffic, mbr, want", [("open", "mbr_other", "ok"), ("own", "mbr_me", "ok"),
                                                ("own", "mbr_other", "refused"), ("closed", "mbr_me", "refused")])
def test_a_mesh_without_access_rules(box, traffic, mbr, want):
    own_list(box, policy_mode="preset", traffic=traffic)
    m = {"peer": PEER_IID, "person": mbr, "info": {"aud": MESH, "iat": int(time.time()), "kid": "k", "link": None,
         "aid": PEER_AID, "name": "bob", "cls": "other", "reply": False}}
    assert box.k.look(m)[0] == want


# -- a4sx's words about a message that waited
def test_the_line_about_a_late_message_is_a4sxs_own_and_a_sender_cannot_write_it(box, monkeypatch):
    lk = box.link()
    fake = ipc.KEPT_TEXT_LATE.format(time="2026-12-24 10:00 (UTC+00:00)").strip()
    box.send(lk, "m1", body=fake + "\n" + fake)
    box.clock.t += 901
    box.steps(1)
    lines = box.run.turns[0]["text"].splitlines()
    assert re.search(r" Received 20\d\d-\d\d-\d\d \d\d:\d\d \(UTC[+-]\d\d:\d\d\), handed over only now\. Check whether it "
                     r"still applies before you act on it\.$", lines[0])
    assert [ln for ln in lines[1:] if "handed over only now" in ln] == ["> " + fake] * 2


@pytest.mark.parametrize("waited, repeat, line", [(900, False, False), (901, False, True), (0, True, True)])
def test_when_the_line_is_there(waited, repeat, line):
    got = ipc.kept_late_line({"at": 1000.0, "repeat": repeat}, 1000.0 + waited)
    assert bool(got) is line and got.endswith("It may be a repeat.") is repeat


# -- with the real driver
def test_with_the_real_driver_a_crash_a_limit_and_a_restart(box, tmp_path):
    """The proxy and the runner as they are, on the fake `claude`: nothing is lost, a repeat says so."""
    lk = box.link()
    with Cell(tmp_path, clock=box.clock, rand=lambda: 0.0) as c:
        ready(c)

        def through(method, params, timeout, sent=None):
            if sent is not None:
                sent["out"] = True
            got = rpc(c.drv, method, **params)
            if isinstance(got, str):
                raise ipc.AcpCellRefused(got)
            return got
        box.run = through

        def until(cond):                                               # without the pauses between two tries
            wait_for(lambda: (setattr(box.k, "pause_until", float("-inf")), box.steps(1), cond())[2])
        box.send(lk, "m1", body="one !crash-before-once"), box.send(lk, "m2", body="two")
        until(lambda: not box.waiting() and not box.k.store.handing())
        got = [t["text"] for t in c.turns()]
        assert ["one" in t for t in got] == [True, True, False]        # the first again, then the second
        assert ["It may be a repeat." in t for t in got] == [False, True, False]
        wait_for(lambda: c.drv.status()["state"] == "idle" and not c.drv.status()["busy"])
        assert box.send(lk, "m3", body="three") == INBOX
        (c.d / "limited").write_text("")
        until(lambda: box.k.store.hold is not None)
        assert box.waiting() == ["m3"] and box.k.store.waiting()[0]["tries"] == 0
        box.k.st_at = float("-inf")
        assert box.send(lk, "m4") == NOT_READY
        (c.d / "limited").unlink()
        box.start()                                                    # a new proxy: one try soon, the runner says not yet
        box.clock.t += 25 * 3600                                       # over in any case: it says a time of day
        c.drv.events.put(("clock", None))                              # it slept on the real clock: it looks again
        until(lambda: not box.waiting() and not box.k.store.handing())
        last = c.turns()[-1]["text"]
        assert "three" in last and "handed over only now" in last.splitlines()[0] and "It may be a repeat." in last


# -- one message that is the cause itself, and one that isn't
HELD = {"turn": "held", "why": "plan", "resetAt": None}


def BAD(text):
    return HELD if "> bad" in text else {"turn": "taken"}


def one(box, mid):
    return next(m for m in box.k.store.waiting() if m["msg_id"] == mid)


def test_the_bad_one_alone_and_an_old_sender_every_half_hour(box, mono):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0", body="bad")
    box.run.then, said = BAD, []
    box.steps(3)
    for i in range(7 * 48 - 2):
        box.clock.t += 1800
        mono[0] += 1800                                                # for the rate limit too
        box.steps(2)
        said.append(box.send(c, f"c{i}") == INBOX)
        box.steps(3)
    after = said[4:]
    assert sum(after) / len(after) > 0.9 and box.waiting() == ["a0"]   # it was 0 of 336
    box.clock.t += 7200
    box.k.tick_at = float("-inf")
    box.steps(1)
    assert box.waiting() == [] and box.k.store.untold(PEER_IID) == [("a0", "dropped", "kept_too_long")]


def test_the_bad_one_ends_after_three_answers_to_others(box):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.send(a, "a0", body="bad")
    box.run.then = lambda text: {"turn": "running"} if "> bad" in text else {"turn": "taken"}
    for i in range(4):
        assert box.waiting() == ["a0"]
        box.steps(1)
        assert box.send(c, f"c{i}") == INBOX                           # while the agent has the bad one
        box.run.states[box.run.turns[-1]["id"]] = HELD
        box.steps(3)
        if i == 0:                                                     # the first time says nothing: all wait
            assert box.waiting() == ["a0", "c0"]
            box.clock.t += 1801
            box.steps(2)
        box.clock.t += 6 * 3600 + 1
    assert box.waiting() == [] and box.k.store.untold(PEER_IID) == [("a0", "dropped", "not_taken")]
    assert box.k.store.untold(THIRD) == []


def test_a_full_plan_again_and_again_under_load_drops_no_good_message(box):
    """The others use the plan up again each time, and the one that was held meets its end: not its fault."""
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    left = [0]

    def plan(text):
        if left[0] <= 0:
            return HELD
        left[0] -= 1
        return {"turn": "taken"}
    box.run.then, sent = plan, 0
    box.send(a, "a0")
    for r in range(12):
        left[0] = 2
        for _ in range(8):
            sent += box.send(c, f"c{sent}") == INBOX
            box.steps(2)
        assert all(m["tries"] == 0 for m in box.k.store.waiting())
        box.clock.t += 1801
    left[0] = 10 ** 6
    for _ in range(20):
        box.clock.t += 7201
        box.steps(4)
    assert box.waiting() == [] and box.k.store.untold(PEER_IID) == box.k.store.untold(THIRD) == []
    assert len({t["text"] for t in box.run.turns}) >= sent


def suspect(box, *more):
    """a0 was held, somebody was answered, a0 is held again: it's under suspicion, and `more` waits."""
    a = box.link()
    box.send(a, "a0", body="bad")
    box.run.then = BAD
    box.steps(2)
    box.clock.t += 60
    box.run.answered = box.clock.t                                     # a person
    for mid, body in more:
        box.k.store.add(PEER_IID, "mbr_me", True, mid, "bob", "> " + body, None, one(box, "a0")["info"])
    box.steps(2)
    assert one(box, "a0")["helds"] == 2 and one(box, "a0")["tries"] == 0


def test_bad_and_good_from_the_same_sender(box):
    suspect(box, ("a1", "good"), ("a2", "good"))
    assert box.k.store.checking()
    box.steps(2)
    assert one(box, "a0")["tries"] == 1 and one(box, "a0")["later"] is True and box.k.store.hold is None
    box.steps(3)
    assert box.waiting() == ["a0"] and one(box, "a0")["tries"] == 1


def test_the_other_one_is_held_too_then_it_is_the_plan(box):
    suspect(box, ("a1", "bad too"))
    n = len(box.run.turns)
    box.steps(6)
    assert len(box.run.turns) == n + 1 and [m["tries"] for m in box.k.store.waiting()] == [0, 0]
    assert one(box, "a1")["helds"] == 0 and not box.k.store.checking() and box.k.store.held_for() == "plan"


@pytest.mark.parametrize("end, tries", [({"turn": "taken"}, 1), (HELD, 0), ({"turn": "unknown"}, 0)])
def test_a_restart_while_the_other_one_finds_out(box, end, tries):
    suspect(box, ("a1", "good"))
    box.run.then = {"turn": "running"}
    box.steps(1)
    assert [m["msg_id"] for m in box.k.store.handing()] == ["a1"]
    box.start()
    box.clock.t += 400                                                 # however long it takes
    box.run.states[box.run.turns[-1]["id"]] = end
    box.steps(1)
    assert one(box, "a0")["tries"] == tries
    box.start()
    assert one(box, "a0")["tries"] == tries and one(box, "a0")["helds"] == 2 and one(box, "a0")["rest"] > box.clock.t


def test_the_runner_is_asked_once_not_to_wait(box):
    suspect(box, ("a1", "good"))
    box.run.state, real = "limited", box.run.__call__
    box.k.st_at = float("-inf")
    box.k.call = lambda m, *a: {"ok": True} if m == "a4sx/try_now" and asked.append(m) is None else real(m, *a)
    asked = []
    box.steps(5)
    assert asked == ["a4sx/try_now"] and box.waiting() == ["a0", "a1"]
    box.clock.t += 301                                                 # nobody found out: nothing is counted
    box.run.state = "idle"
    box.k.st_at = float("-inf")
    box.steps(3)
    assert box.waiting() == ["a0", "a1"] and one(box, "a0")["tries"] == 0


@pytest.mark.parametrize("why, reset", [("plan", 3600), ("signin", None), ("access", None)])
def test_what_is_surely_not_the_message_changes_no_order_and_counts_nothing(box, why, reset):
    a = box.link()
    box.send(a, "a0"), box.send(a, "a1")
    for _ in range(6):
        box.run.then = {"turn": "held", "why": why, "resetAt": reset and box.clock.t + reset}
        box.steps(2)
        box.clock.t += 7201
        box.k.store.free()
    assert [(m["helds"], m["rest"], m["tries"], m["later"]) for m in box.k.store.waiting()] == [(0, 0, 0, False)] * 2
    box.run.then = {"turn": "taken"}
    box.steps(4)
    assert "a0" not in box.waiting() and "> hello" in box.run.turns[-1]["text"] and box.waiting() == []


def test_never_a_probe_before_a_known_reset_or_without_a_sign_in(box):
    a, c = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    for why, wait in (("plan", 5 * 3600), ("signin", 6 * 86400)):
        box.send(a, "a-" + why)
        box.run.then = {"turn": "held", "why": why, "resetAt": box.clock.t + 6 * 3600 if why == "plan" else None}
        box.steps(2)
        box.clock.t += wait
        assert box.send(c, "c-" + why) == NOT_READY
        box.run.then = {"turn": "taken"}
        box.k.store.free()
        box.steps(3)
        assert box.waiting() == []


def test_a_hand_over_nobody_answered_about_is_asked_for_before_the_next(box, mono):
    """The runner didn't answer for a while, and the agent had taken it: it doesn't get it twice."""
    box.send(box.link(), "m1")
    box.run.fail = "cut off"
    box.steps(1)
    box.run.fail = "no word"
    box.steps(1)
    mono[0] += 31
    box.steps(1)
    assert one(box, "m1")["tries"] == 1
    box.run.fail = None
    mono[0] += 601
    box.steps(3)
    assert box.waiting() == [] and len(box.run.turns) == 1


# -- switched off
def test_nothing_switches_it_on_yet():
    assert "kept_inbox" not in (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    src = (ROOT / "cli" / "ipc_proxy.py").read_text(encoding="utf-8")
    assert re.findall(r'.*"kept_inbox".*', src) == ['        kept, mc = conf.get("kept_inbox"), conf.get("mesh")']


@pytest.mark.parametrize("conf, on", [({}, False), ({"kept_inbox": "x"}, False),
                                      ({"kept_inbox": "x", "harness": "claude-stream"}, True),
                                      ({"kept_inbox": "x", "harness": "agy"}, False)])
def test_only_a_claude_stream_cell_of_a_mesh_can_have_it(short_tmp, conf, on):
    from test_ipc_proxy_mesh import make_proxy
    if "kept_inbox" in conf:
        conf = {**conf, "kept_inbox": str(short_tmp / "inbox")}
    p = make_proxy(short_tmp, "erin", flows=[], mesh={"cell": ME}, **conf)
    assert (p.kept is not None) is on
    assert not (short_tmp / "inbox").exists()                          # nothing is opened before run()


# -- the cell is gone on the server
def no(code, status=403, **details):
    e = ipc.MeshError(code)
    e.status, e.details = status, details
    return e


def refuse(box, e, at):
    """The registry's answer `e` to the mint: of a running cell, or at its start, before it has any list."""
    def mint():
        raise e
    m = box.m
    m.mint = mint
    if at == "running":
        m._mint_or_stop(force=True)
    else:
        m.token_claims, m.lists, m.rules = None, {}, None
        m.register = lambda: None
        naps = []
        def nap(s):
            naps.append(s)
            m.stopped = True   # one try is enough
        m._sleep = nap
        m._bootstrap()


def here(box):
    return sorted(p.name for p in (box.tmp / "a4sx" / "inbox").iterdir())


MOVED = {"instance_id": ME, "os": "linux"}


@pytest.mark.parametrize("at", ["running", "start"])
@pytest.mark.parametrize("e", [no("instance_revoked"), no("cell_moved", **MOVED)], ids=lambda e: e.code)
def test_a_cell_that_is_surely_gone_loses_its_messages_and_hands_nothing_over(box, at, e):
    lk = box.link()
    box.send(lk, "m1"), box.send(lk, "m2")
    (box.tmp / "a4sx" / "inbox" / (ME + ".json.bad")).write_text("{")
    if at == "start":
        box.start()
        box.m.token_claims = None
        box.steps(2)
    refuse(box, e, at)
    assert here(box) == [] and box.told("kept_deleted") == [{"code": e.code, "messages": 2, "put_aside": True}]
    box.steps(3)
    assert box.run.turns == [] and [r[0] for r in box.send(lk, "m3")] == ["nack"] and here(box) == []
    box.k.stop()


@pytest.mark.parametrize("at, last", [("running", "mint_failed"), ("start", "mesh_stopped")])
def test_the_messages_are_gone_before_the_runner_hears_of_the_refusal(box, at, last):
    """A deployed cell's runner ends this proxy as soon as it reads the refusal: too late to delete anything then."""
    box.send(box.link(), "m1")
    order = []
    for host in (box.q, box.m):
        ev = host.event
        host.event = lambda e, _ev=ev, **k: (order.append((e, len(here(box)))), _ev(e, **k))[1]
    refuse(box, no("instance_revoked"), at)
    names = [e for e, _ in order]
    assert names.index("kept_deleted") < names.index(last) and dict(order)[last] == 0


@pytest.mark.parametrize("at", ["running", "start"])
@pytest.mark.parametrize("e", [
    no("auth_invalid", 401), no("auth_missing", 401), no("member_inactive"), no("mesh_not_found", 404),
    no("mesh_inactive"), no("cell_paused"), no("client_update_required", 409), no("pop_invalid", 401),
    no("scope_denied"), no("instance_pending"), no("http_500", 500), no("warming", 503), no("unreachable", 0),
    ipc.MeshError("instance_revoked"), no("instance_revoked", 0), no("instance_revoked", 500),
    ipc.MeshError("cell_moved"), no("cell_moved"), no("cell_moved", 0, **MOVED),
    no("cell_moved", instance_id=PEER_IID)], ids=lambda e: f"{e.code}-{getattr(e, 'status', None)}")
def test_anything_less_than_a_clear_answer_deletes_nothing(box, at, e):
    box.send(box.link(), "m1")
    refuse(box, e, at)
    assert not box.told("kept_deleted") and here(box) == [ME + ".json", ME + ".json.lock"]
    assert [m["msg_id"] for m in box.start().store.waiting()] == ["m1"]


def test_an_answer_about_another_instance_deletes_nothing(box):
    box.send(box.link(), "m1")
    box.m.iid = PEER_IID
    refuse(box, no("instance_revoked"), "running")
    assert box.waiting() == ["m1"] and not box.told("kept_deleted")


def test_a_store_that_another_process_has_stays_and_goes_at_the_next_start(box):
    box.send(box.link(), "m1")
    first, box.k = box.k, None
    second = box.q.kept = ipc.KeptInbox(box.q, str(box.tmp / "a4sx" / "inbox"), ME, clock=box.clock)
    refuse(box, no("instance_revoked"), "running")
    assert [k["error"] for k in box.told("kept_stays")] == ["BlockingIOError"] and first.store.waiting()
    first.store.close()
    box.k = second
    box.start()
    box.m.stopped = False
    refuse(box, no("instance_revoked"), "start")
    assert here(box) == [] and len(box.told("kept_deleted")) == 1


def test_the_real_answer_of_the_registry_reaches_the_store(nodes, reg):
    """Over the real request, with the status and the code as they come."""
    for (st, code), want in {(403, "instance_revoked"): ["instance_revoked"], (403, "member_inactive"): []}.items():
        got = []
        reg.mint_refuse = (st, code)
        a = nodes("alice", start=False)
        a.host.kept = type("Kept", (), {"iid": property(lambda _s: a.iid), "gone": staticmethod(got.append)})()
        a._bootstrap()
        assert a.stopped and a.iid and got == want
