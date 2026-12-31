"""What a sender hears later about a message that a cell keeps on disk (mesh-registry §28.11, `rcpt_keep`), on both
sides. Switched off: `rcpt_keep` and `kept_inbox` are set by nothing."""
from __future__ import annotations

import json
import pathlib
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_grants_p2 import (ME, PEER_AID, PEER_IID, FakeLink, grants_proxy, ipc, rules,  # noqa: E402
                                      short_tmp)  # noqa: F401
from test_ipc_proxy_kept_inbox import INBOX, NOT_READY, THIRD, THIRD_AID, Box, box  # noqa: E402,F401
from test_cli_claude_stream_turn_ids import FakeClock  # noqa: E402

CANT = [("rcpt", "inbox", "cant_answer")]
CAPS = frozenset(("rcpt", "ttl", ipc.RCPT_KEEP_CAP))


def knows(box, link, mid, **more):
    """box.send from a sender that lists `rcpt_keep`."""
    real = box.k.keeps
    box.k.keeps = lambda lk: lk is link and lk.alive or real(lk)
    try:
        return box.send(link, mid, **more)
    finally:
        box.k.keeps = real
        box.q.routes[link.entry["aid"]]["caps"] = CAPS


def rcpts(link, n=0):
    return [(f["msg_id"], f["status"], f.get("detail")) for f in link.sent[n:] if f["op"] == "rcpt"]


# -- the cell that keeps them
def test_while_it_cannot_answer_it_keeps_the_messages_of_a_sender_that_knows_the_word(box):
    lk, old = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.run.state = "signin_expired"
    assert knows(box, lk, "m1") == CANT and box.send(old, "c1") == NOT_READY and box.waiting() == ["m1"]
    box.k.st_at = float("-inf")
    assert knows(box, lk, "m2", rcpt=False)[0][0] == "nack"             # it didn't ask for one
    box.steps(3)
    assert rcpts(lk) == [("m1", "inbox", "cant_answer")]               # and not a second time
    box.run.state = "idle"
    box.steps(4)
    assert box.waiting() == [] and len(box.run.turns) == 1


def test_a_full_store_is_the_same_refusal_for_it_too(box, monkeypatch):
    box.run.state = "limited"
    monkeypatch.setattr(box.k.store, "add", lambda *a: "share")
    assert knows(box, box.link(), "m1") == NOT_READY


def test_one_that_waits_already_is_told_once(box):
    lk, old = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    assert knows(box, lk, "m1") == INBOX and box.send(old, "c1") == INBOX
    box.run.then = {"turn": "held", "why": "plan", "resetAt": box.clock.t + 7200}
    box.steps(6)
    assert rcpts(lk) == [("m1", "inbox", None), ("m1", "inbox", "cant_answer")] and rcpts(old) == [("c1", "inbox", None)]
    box.start()
    box.steps(3)
    assert len(rcpts(lk)) == 2


def drop(box, link, mid="m1", detail="not_taken"):
    knows(box, link, mid)
    box.k.store.drop(link.peer, mid, "dropped", detail)


def test_a_sender_that_is_away_hears_it_when_it_is_back_until_it_has_arrived(box):
    lk = box.link()
    drop(box, lk)
    lk.alive = False
    box.steps(3)
    assert rcpts(lk) == [("m1", "inbox", None)]
    box.start()                                                        # and this cell started again
    one = box.link()
    box.steps(3)
    assert rcpts(one) == [("m1", "dropped", "not_taken")] and box.k.store.untold(PEER_IID)
    two = box.link()                                                   # that link died: maybe it never arrived
    two.qseq = two.acked_seq = 0
    two.send = lambda fr, seq_out=None: (two.sent.append(fr), seq_out is not None and seq_out.append(5), True)[2]
    box.steps(3)
    assert rcpts(two) == [("m1", "dropped", "not_taken")] and box.k.store.untold(PEER_IID)
    two.acked_seq = 6                                                  # a later ping was answered
    box.steps(1)
    assert box.k.store.untold(PEER_IID) == []
    box.link()
    box.steps(3)
    assert rcpts(box.q.links[PEER_IID]) == [] and box.k.telling == {}
    assert len([1 for e, k in box.log if e == "outcome" and k.get("status") == "dropped"]) <= 2


def test_an_older_sender_hears_nothing(box):
    lk = box.link()
    box.send(lk, "m1")
    box.k.store.drop(PEER_IID, "m1", "dropped", "kept_too_long")
    box.steps(3)
    assert rcpts(lk) == [("m1", "inbox", None)]


def test_a_sender_that_may_not_write_any_more_gets_refused_and_nothing_else(box):
    lk = box.link()
    knows(box, lk, "m1")
    drop(box, lk, "m2", "kept_too_long")
    box.m.rules = ipc.mesh_rules_ok(rules({}, attended=True), ME)
    box.steps(3)
    assert rcpts(lk, 2) == [("m1", "refused", "out_of_reach")] and box.waiting() == []


def test_a_cell_that_is_gone_says_so_before_it_deletes(box):
    lk, old = box.link(), box.link(THIRD, THIRD_AID, name="carol")
    box.run.then = {"turn": "running"}
    knows(box, lk, "m1")
    box.steps(1)
    knows(box, lk, "m2"), box.send(old, "c1")
    box.k.gone("instance_revoked")
    assert rcpts(lk, 2) == [("m2", "dropped", "cell_removed"), ("m1", "dropped", "not_taken")]
    assert rcpts(old) == [("c1", "inbox", None)]


# -- the cell that sent it
class Sender:
    def __init__(self, tmp):
        self.tmp, self.clock, self.n = tmp, FakeClock(time.time()), 0
        self.start()

    def start(self):
        """A new process: only its key folder is the same (Windows: the last one still has its other files open)."""
        self.n += 1
        own = self.tmp / f"n{self.n}"
        own.mkdir()
        self.q, self.m, _ = grants_proxy(own, {})
        d = self.tmp / "ident"
        d.mkdir(mode=0o700, exist_ok=True)
        ipc.pf_make_private(str(d), is_dir=True)
        self.q.kept_sent = ipc.KeptSent(lambda: str(d), clock=self.clock)
        self.said, self.log = [], []
        self.q._say_from = lambda to, text, nid: self.said.append((to, text)) or True
        self.q.outcome = lambda *a: self.log.append(a) if a[4] != "sent" else None
        self.link = self.to()

    def to(self, iid=PEER_IID, aid=PEER_AID, name="bob", caps=CAPS):
        lk = FakeLink(iid, aid, "mbr_me")
        self.q.routes[aid] = {"name": name, "origin": iid, "slots": {}, "link": lk, "caps": caps}
        self.q.links[iid] = lk
        return lk

    def sent(self, mid, link=None, name="bob"):
        self.q.track_sent(mid, name, link or self.link, True, 900)

    def rcpt(self, mid, status, detail=None, link=None):
        self.q.on_rcpt(link or self.link, {"op": "rcpt", "msg_id": mid, "status": status,
                                           **({"detail": detail} if detail else {})})


@pytest.fixture
def snd(short_tmp):
    return Sender(short_tmp)


@pytest.mark.parametrize("detail, words", [("kept_too_long", "for 7 days"), ("cell_removed", "was removed"),
                                           ("not_taken", "may have seen it")])
def test_told_days_later_after_a_restart_and_only_once(snd, detail, words):
    snd.sent("m1")
    snd.rcpt("m1", "inbox")
    assert snd.said == []
    snd.start()
    snd.clock.t += 8 * 86400
    snd.rcpt("m1", "dropped", detail)
    snd.rcpt("m1", "dropped", detail)
    (to, text), = snd.said
    assert to == "bob" and words in str(text) and "held" not in str(text)
    assert [r[4:] for r in snd.log] == [("dropped", detail)]
    snd.start()
    snd.rcpt("m1", "dropped", detail)
    assert snd.said == []


def test_not_taken_never_says_that_it_did_not_arrive(snd):
    snd.sent("m1")
    snd.rcpt("m1", "dropped", "not_taken")                             # its `inbox` was lost
    (_, text), = snd.said
    assert "Not delivered" not in str(text) and "ask bob before you send it again" in str(text)


def test_refused_is_not_said_of_a_held_message(snd):
    snd.sent("m1")
    snd.rcpt("m1", "inbox")
    snd.rcpt("m1", "refused", "out_of_reach")
    assert "held" not in str(snd.said[0][1]) and "no longer allowed to write to bob" in str(snd.said[0][1])
    snd.sent("m2")
    snd.rcpt("m2", "held", "person")
    snd.said.clear()
    snd.rcpt("m2", "refused", "out_of_reach")                          # a hold's release: its own words, as before
    assert "your held message was approved" in str(snd.said[0][1])


def test_cant_answer_is_a_row_and_no_notice(snd):
    snd.sent("m1"), snd.sent("m2")
    snd.rcpt("m1", "inbox"), snd.rcpt("m1", "inbox", "cant_answer"), snd.rcpt("m1", "inbox", "cant_answer")
    snd.rcpt("m2", "inbox", "cant_answer"), snd.rcpt("m2", "inbox", "cant_answer")
    assert snd.said == [] and [(r[3], *r[4:]) for r in snd.log] == [
        ("m1", "inbox", None), ("m1", "inbox", "cant_answer"), ("m2", "inbox", "cant_answer")]


def test_it_is_in_the_answer_of_a_send_that_still_waits(snd):
    answer = snd.q.send_answers["m1"] = []
    snd.sent("m1")
    snd.rcpt("m1", "inbox", "cant_answer")
    assert "keeps it on its disk" in answer[0][0] and snd.said == []


def test_only_the_cell_it_went_to_can_say_so(snd):
    other = snd.to(THIRD, THIRD_AID, "carol")
    snd.sent("m1")
    snd.rcpt("m1", "inbox")
    snd.rcpt("m1", "dropped", "kept_too_long", link=other)
    snd.start()
    snd.rcpt("m1", "dropped", "kept_too_long", link=snd.to(THIRD, THIRD_AID, "carol"))
    snd.rcpt("m9", "dropped", "kept_too_long")                         # nobody knows it
    assert snd.said == []
    snd.rcpt("m1", "dropped", "kept_too_long", link=snd.to())          # another link of the same cell
    assert len(snd.said) == 1


def test_an_older_receiver_is_not_written_down(snd):
    old = snd.to(caps=frozenset(("rcpt", "ttl")))
    snd.sent("m1", old)
    snd.rcpt("m1", "inbox", link=old)
    assert snd.q.kept_sent.rows in (None, [])


def test_the_list_is_bounded_and_the_receiver_with_the_most_loses_its_oldest(tmp_path):
    clk, a, b = FakeClock(), PEER_IID, THIRD
    ipc.pf_make_private(str(tmp_path), is_dir=True)
    ks = ipc.KeptSent(lambda: str(tmp_path), clock=clk)
    ks._save([{"msg_id": f"a{i}", "peer": a, "to": "x", "at": clk.t} for i in range(ipc.KEPT_SENT_MAX - 1)])
    ks.add("b0", b, "y"), ks.add("b1", b, "y")
    assert len(ks.rows) == ipc.KEPT_SENT_MAX and ks.take("a0", a) is None and ks.take("b0", b) == "y"
    clk.t += 15 * 86400
    assert ks.take("b1", b) is None
    ks.add("b2", b, "y")
    text = (tmp_path / ipc.KEPT_SENT_FILE).read_text("utf-8")
    assert [r["msg_id"] for r in json.loads(text)["ids"]] == ["b2"]


@pytest.mark.parametrize("text", ["", "{", "[]", '{"v":1}', '{"ids":[1]}', '{"ids":[{"msg_id":"../x","peer":"y","to":1}]}'])
def test_a_damaged_list_is_an_empty_one(tmp_path, text):
    p = tmp_path / ipc.KEPT_SENT_FILE
    p.write_text(text)
    ipc.pf_make_private(str(p), is_dir=False)
    ks = ipc.KeptSent(lambda: str(tmp_path), clock=FakeClock())
    assert ks.take("m1", PEER_IID) is None
    ks.add("m1", PEER_IID, "bob")
    assert ipc.KeptSent(lambda: str(tmp_path), clock=FakeClock()).take("m1", PEER_IID) == "bob"


def test_no_folder_yet_is_no_error():
    ks = ipc.KeptSent(lambda: None)
    ks.add("m1", PEER_IID, "bob")
    assert ks.take("m1", PEER_IID) is None


# -- switched off
@pytest.mark.parametrize("on", [None, "yes", True])
def test_it_is_announced_only_with_the_config_that_nothing_sets(short_tmp, on):
    from test_ipc_proxy_mesh import make_proxy
    p = make_proxy(short_tmp, "erin", flows=[], **({"rcpt_keep": on} if on else {}))
    assert (p.kept_sent is not None) is (on is True)
    lk = FakeLink(PEER_IID, PEER_AID, "mbr_me")
    p._me = lambda _l: ("I" + "M" * 43, ME)
    p._announce_now(lk, "announce")
    assert (ipc.RCPT_KEEP_CAP in json.loads(lk.sent[0]["ann"])["caps"]) is (on is True)
    root = pathlib.Path(__file__).resolve().parents[1]
    assert '"rcpt_keep"' not in (root / "cli" / "amdx.py").read_text(encoding="utf-8")
