"""The person writes to a cell (§34.21.1 `person_chat`, §34.21.12), through the real entrance with the vectors' devices: a line
carries their authority only under a writing key that they opened with a passkey, and `state` tells the page what is open."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_ipc_proxy_human_chat_c1 import DEV, HIID, K1, KOH, MESH, P, acks, cell, dev_frame, inbox, ipc, msg, pump, send  # noqa: F401
from tests.test_ipc_proxy_person_questions_mode import qc  # noqa: F401

V = json.loads((Path(__file__).parent / "vectors" / "human-cell-writing.json").read_text(encoding="utf-8"))
W = {w["what"]: w for w in V["writing"]}
L = {x["what"]: x for x in V["lines"]}
NOW, HOUR = V["now"], 3600
OPEN1, OPEN2, OPEN3 = "a security key (level 2)", "another device's passkey (level 1)", "this computer's passkey (level 3), rule `any`"
LINE1, LINE3 = "a signed line", "a signed line of another device"
UNCONFIRMED = "not confirmed as them"


@pytest.fixture
def pc(qc, tmp_path):  # noqa: F811
    """The vectors' cell with the person's chat, connected for it, with the rule `any` that the person chose."""
    old = qc.hs
    qc.fm.asks_accepted, qc.fm.key_root = True, str(tmp_path / "root")
    (tmp_path / "root").mkdir(mode=0o700)

    def start(**conf):
        hs = ipc.HcPersonChatSession(qc.p, {"person_questions": True, "person_prompts": True, "person_chat": True, "human_key_origin": KOH, "human_mds": old.mds_path,
                                            "mesh": {"registry": "https://a4sx.example"}, **conf})
        hs._mesh, hs.clock, hs.elapsed = old._mesh, old.clock, lambda: qc.boot[0]
        hs._oworker = hs._cworker = hs._dworker = "test"
        hs.join.tick = lambda: None
        hs.pins().hold = False
        qc.p.human = qc.hs = hs
        hs.fetch()
        return hs

    def rule(approve, rev=1):
        qc.hs.pins().connect_set(MESH, P, held={"pin_id": qc.hs.pin_id()[0], "rule": {"approve": approve, "rev": rev}, "computer": None,
                                                "here": {DEV["f3"]: True}})

    def go(s):
        qc.clock[0] += s
        qc.boot[0] += s * 1000
        qc.fm.lists[MESH]["exp"] = qc.clock[0] + 900
        qc.hs.fetched_at = float("-inf")
        qc.hs.tick()
        pump(qc)
    qc.boot, qc.start, qc.rule, qc.go = [5_000_000], start, rule, go
    start().pins().update(MESH, P, confirmed="questions")
    rule("any")
    return qc


def give(c, x):
    """One of the examples' bodies in a frame of its device."""
    fr = x["frame"]
    name = next(n for n, d in DEV.items() if d == fr["from_dev"])
    writes = json.loads(x["body_jcs"])["t"] == "writing"         # its hash doesn't name the frame's end; a line's signature does
    send(c, dev_frame(name, x["body_jcs"].encode(), msg_id=fr["msg_id"], exp=max(fr["exp"], c.clock[0] + 300) if writes else fr["exp"]))
    return name


def arrived(c):
    """[(confirmed, the text)] of what the harness got."""
    return [(UNCONFIRMED not in d["text"].split("\n")[0], d["text"]) for d in c.p.delivered]


def refusals(c):
    return [e["reason"] for e in c.p.of("writing_refused")]


def hello(c, dev, *kinds, watch=False):
    send(c, dev_frame(dev, {"v": 1, "t": "hello", "kinds": list(kinds or ("state",)), "watch": watch}, exp=c.clock[0] + 300))


def states(c, dev):
    got = [json.loads(raw) for _f, raw in inbox(c, dev)]
    c.fm.frames.clear()
    return [b for b in got if b["t"] == "state"]


# --- lines --------------------------------------------------------------------------------------------------------------
def test_a_signed_line_under_an_open_key_is_the_persons(pc):
    give(pc, W[OPEN1])
    assert not refusals(pc)
    give(pc, L[LINE1])
    (yes, text), = arrived(pc)
    assert yes and "> Please run the tests again." in text and pc.p.delivered[0]["label"] == ipc.HC_CHAT_FROM_OWN
    pc.hs.tick()
    assert [a["status"] for a in acks(pc, "f1")] == ["inbox"]


@pytest.mark.parametrize("what", [x["what"] for x in V["lines"] if x["fits"] is False and x["frame"]["to_iid"] == V["lines"][0]["frame"]["to_iid"]])
def test_a_line_that_isnt_signed_with_it_arrives_as_not_confirmed(pc, what):
    give(pc, W[OPEN1])
    body = json.loads(L[what]["body_jcs"])
    give(pc, L[what])
    if len(body["write_sig"]) != 86:                             # it isn't one of the bodies there are
        assert not pc.p.delivered
        return
    (yes, _text), = arrived(pc)
    assert not yes and pc.p.delivered[0]["label"] == ipc.HC_CHAT_FROM_UNCONFIRMED


@pytest.mark.parametrize("dev", DEV)
def test_an_unsigned_line_is_never_the_persons_whatever_the_level(pc, dev):
    for o in (OPEN1, OPEN2, OPEN3):
        give(pc, W[o])
    send(pc, dev_frame(dev, msg("hello")))
    assert [y for y, _t in arrived(pc)] == [False]


def test_without_an_unlock_a_signed_line_is_not_confirmed(pc):
    give(pc, L[LINE1])
    assert [y for y, _t in arrived(pc)] == [False]


@pytest.mark.parametrize("change", [{"write_sig": None}, {"v": 1}, {"extra": "x"}, {"reply": True}, {"v": 3}])
def test_a_line_with_other_fields_than_its_version_has_is_dropped(pc, change):
    give(pc, W[OPEN1])
    b = {k: v for k, v in {**json.loads(L[LINE1]["body_jcs"]), **change}.items() if v is not None and k != "pad"}
    send(pc, dev_frame("f1", ipc.hc_pad_step(b, K1)))
    assert not pc.p.delivered and pc.p.of("frame_refused")


def test_a_cell_that_only_asks_takes_none_of_it(qc):  # noqa: F811
    for x in (W[OPEN1], L[LINE1]):
        give(qc, x)
    assert not qc.p.delivered and [e["reason"] for e in qc.p.of("frame_refused")] == ["bad_frame"] * 2


# --- what ends it: the next line isn't confirmed, and the same unlock never opens again -----------------------------------
def pause(c):
    c.fm.lists[MESH]["entries"] = [{"kind": "instance", "id": HIID, "at": c.clock[0]}]
    c.hs.tick()
    c.fm.lists[MESH]["entries"] = []


def gone(c):
    c.hs.chain = {**c.hs.chain, "live": {d: r for d, r in c.hs.chain["live"].items() if d != DEV["f1"]}}
    c.hs.look()
    c.hs.fetch()


def signed_out(c):
    c.hs.ends = 1
    c.hs.look()
    c.hs.ends = 2
    c.hs.look()


ENDS = {"the hour": lambda c: c.go(HOUR), "a pause": pause, "the device went": gone, "signed out everywhere": signed_out,
        "its own end": lambda c: give(c, W["end: its own writing"]),
        "another device's end": lambda c: give(c, W["end: another device's writing, from a level-3 device, rule `strong`"])}


@pytest.mark.parametrize("how", ENDS)
def test_what_ends_it_ends_it_for_good(pc, how):
    give(pc, W[OPEN1])
    assert pc.hs.writing().keys
    ENDS[how](pc)
    assert not pc.hs.writing().keys
    x = L[LINE1]
    it = {"head": x["frame"], "body": json.loads(x["body_jcs"])}
    assert not pc.hs.confirmed(it)
    pc.start()                                                   # also after a new start of the proxy
    give(pc, {**W[OPEN1], "frame": {**W[OPEN1]["frame"], "msg_id": "Z" * 22}})
    assert not pc.hs.writing().keys and refusals(pc)[-1] in ("ended", "expired")


def test_the_strict_rule_ends_a_computers_and_only_its(pc):
    give(pc, W[OPEN1])
    give(pc, W[OPEN3])
    pc.rule("strong", 2)
    pc.hs.look()
    assert set(pc.hs.writing().keys) == {DEV["f1"]}
    pc.rule("any", 3)
    give(pc, {**W[OPEN3], "frame": {**W[OPEN3]["frame"], "msg_id": "Z" * 22}})
    assert refusals(pc) == ["ended"]


def test_forgetting_the_pin_ends_all(pc):
    give(pc, W[OPEN1])
    pc.hs.forget_pin()
    assert not pc.hs.writing().keys
    pc.hs.fetch()
    pc.hs.pins().update(MESH, P, confirmed="questions")
    pc.rule("any")
    give(pc, {**W[OPEN1], "frame": {**W[OPEN1]["frame"], "msg_id": "Z" * 22}})
    assert refusals(pc) == ["ended"]


def test_a_line_that_waited_beyond_the_end_is_not_confirmed(pc):
    pc.p.harness_up = False
    give(pc, W[OPEN1])
    give(pc, L[LINE1])
    assert not pc.p.delivered
    give(pc, W["end: its own writing"])
    pc.p.harness_up = True
    pc.hs.tick()
    pump(pc)
    assert [y for y, _t in arrived(pc)] == [False]


def test_a_line_that_waited_within_it_is_confirmed(pc):
    pc.p.harness_up = False
    give(pc, W[OPEN1])
    give(pc, L[LINE1])
    pc.p.harness_up = True
    pc.hs.tick()
    pump(pc)
    assert [y for y, _t in arrived(pc)] == [True]


def test_a_line_from_before_the_unlock_doesnt_become_confirmed(pc):
    pc.p.harness_up = False
    give(pc, L[LINE1])
    give(pc, W[OPEN1])
    pc.p.harness_up = True
    pc.hs.tick()
    pump(pc)
    assert [y for y, _t in arrived(pc)] == [False]


# --- opening ------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("w", [w for w in V["writing"] if w["frame"]["mesh_id"] == MESH and not w["ended"] and not w["resumed_at"]
                               and w["prompts"]], ids=lambda w: w["what"])
def test_the_examples_through_the_entrance(pc, w):
    pc.rule(w["rule"], 1 if w["rule"] != "unknown" else 0)
    pc.go(w["now"] - pc.clock[0])
    give(pc, w)
    reason = "expired" if w["what"] == "in its last second" else w["reason"]    # nothing says yet that this harness asks first
    got = [e.get("reason") for e in pc.p.of("writing_refused") + pc.p.of("frame_refused")]
    assert bool(got) is bool(reason)
    assert bool(pc.hs.writing().keys) is (reason is None and "end:" not in w["what"])


@pytest.mark.parametrize("rule", [("any", 0), ("unknown", 0), ("strong", 1)])
def test_a_computers_passkey_needs_the_rule_that_the_person_chose(pc, rule):
    pc.rule(*rule)
    give(pc, W[OPEN3])
    assert refusals(pc) == ["presence_level"] and not pc.hs.writing().keys


def test_a_connection_for_questions_alone_opens_nothing(pc):
    pins = pc.hs.pins()
    pins.covers = ("questions",)
    pins.update(MESH, P, confirmed="questions")                  # what a cell that only asks wrote
    pins.covers = pc.hs.kinds()
    assert not pc.hs.pin_id()[1] and not pc.hs.covers_chat()
    give(pc, W[OPEN1])
    give(pc, L[LINE1])
    assert not pc.p.delivered and not pc.hs.writing().keys and [e["reason"] for e in pc.p.of("frame_refused")] == ["unconfirmed"] * 2


def test_a_connection_that_covers_the_chat_covers_a_cell_that_only_asks(pc):
    pins = pc.hs.pins()
    for kinds in (("questions",), ("prompts", "questions")):
        pins.covers = kinds
        assert pc.hs.pin_id()[1]


@pytest.mark.parametrize("fewer", [("questions",), ("prompts", "questions")])
def test_a_connection_for_less_never_covers_the_chat(pc, fewer):
    pins = pc.hs.pins()
    pins.covers = fewer
    pins.update(MESH, P, confirmed="questions")
    pins.covers = pc.hs.kinds()
    assert not pc.hs.pin_id()[1]


ALL = {"person_questions": True, "person_prompts": True, "person_chat": True}


@pytest.mark.parametrize("words,conf,chat", [
    ("persontalk", ALL, True), ("personchat, PersonTalk", ALL, True), ("personchat,personprompts,humanchat", ALL, False), ("", ALL, False),
    ("persontalk", {**ALL, "person_chat": "yes"}, False), ("persontalk", {**ALL, "person_prompts": False}, False),
    ("persontalk", {k: v for k, v in ALL.items() if k != "person_chat"}, False), ("persontalk,humanchat", {"person_chat": True, "human_chat": True}, False),
    ("persontalk", {**ALL, "human_chat": True}, False), ("persontalk", {**ALL, "person_hold": True}, False)])
def test_only_a_start_that_names_all_of_it_makes_this_session(monkeypatch, words, conf, chat):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", words)
    assert (ipc.hc_human_client(conf, None) is ipc.HcPersonChatSession) is chat


def test_a_rule_from_the_page_is_answered_refused_and_changes_nothing(pc):
    b = {"v": 1, "t": "rule", "mesh_id": MESH, "cell_iid": "ins_x", "approve": "strong", "rev": NOW, "exp": NOW + 60, "chain_seq": 0,
         "chain_head": "A" * 43, "pad": ""}
    raw = {**b, "pad2": ""}
    send(pc, dev_frame("f1", ipc.hc_jcs({**raw, "pad2": " " * (2048 - len(ipc.hc_jcs(raw)))})))
    pc.hs.tick()
    assert [a["status"] for a in acks(pc, "f1")] == ["refused"] and pc.hs.rule_rev() == ("any", 1) and not pc.p.of("frame_refused")


# --- state --------------------------------------------------------------------------------------------------------------
def test_state_answers_a_hello_and_says_what_is_open(pc):
    hello(pc, "f1")
    pc.hs.tick()
    (s,), none = states(pc, "f1"), states(pc, "f2")
    cid = pc.hs.computer_id({"computer": None, "pin_id": pc.hs.pin_id()[0]})     # as a connection of the cell's own is kept
    assert len(cid) == 22 and cid != pc.hs.computer_id({"pin_id": "another"}) and pc.hs.computer_id({}) is None and pc.hs.computer_id({"computer": "C" * 22}) == "C" * 22
    assert {k: v for k, v in s.items() if k != "pad"} == {
        "v": 1, "t": "state", "approve": "any", "rev": 1, "computer": cid, "here": False, "prompts": False, "writing": [],
        "ended": [{"dev": d, "at": 0} for d in sorted(DEV.values())]} and not none
    give(pc, W[OPEN1])
    pc.hs.tick()
    s, = states(pc, "f1")
    assert s["writing"] == [{"dev": DEV["f1"], "at": NOW, "until": NOW + HOUR}]
    give(pc, W["end: its own writing"])
    pc.hs.tick()
    s, = states(pc, "f1")
    assert s["writing"] == [] and {"dev": DEV["f1"], "at": NOW + 120} in s["ended"]
    pc.hs.tick()
    assert not states(pc, "f1")


def test_only_the_device_of_this_computer_hears_here(pc):
    hello(pc, "f1"), hello(pc, "f3")
    pc.hs.tick()
    got = [json.loads(raw) for d in ("f1", "f3") for _f, raw in inbox(pc, d)]
    assert [b["here"] for b in got if b["t"] == "state"] == [False, True]


def test_the_same_hello_gets_a_state_once_a_minute(pc):
    hello(pc, "f1")
    pc.hs.tick()
    assert len(states(pc, "f1")) == 1
    hello(pc, "f1")
    pc.go(10)
    assert not states(pc, "f1")
    pc.go(51)
    assert len(states(pc, "f1")) == 1
    hello(pc, "f1", "state", "line")                             # it says something new
    pc.hs.tick()
    assert len(states(pc, "f1")) == 1


def test_a_device_that_doesnt_ask_for_it_gets_none(pc):
    hello(pc, "f1", "question")
    pc.hs.tick()
    assert not states(pc, "f1")


def test_the_end_of_the_hour_is_told_by_itself(pc):
    hello(pc, "f1")
    give(pc, W[OPEN1])
    pc.hs.tick()
    states(pc, "f1")
    assert pc.hs._wait_s() <= HOUR
    pc.go(HOUR)
    s, = states(pc, "f1")
    assert s["writing"] == []


def test_nothing_is_told_while_paused_or_not_connected(pc):
    pc.fm.lists[MESH]["entries"] = [{"kind": "instance", "id": HIID, "at": pc.clock[0]}]
    pc.hs.states[DEV["f1"]] = {"said": {}, "heard": pc.boot[0], "due": True, "told": None, "at": float("-inf"), "retry": 0}
    pc.hs.tick()
    assert not states(pc, "f1")


@pytest.mark.parametrize("how", ["a damaged file", "a clock that was far ahead"])
def test_that_nothing_can_be_opened_is_told_once_and_there_is_a_way_out(pc, how):
    w = pc.hs.writing()
    if how == "a damaged file":
        w.end(DEV["f1"], NOW - 1000)
        Path(w.shared.path).write_bytes(b"{")
    else:
        w.end(DEV["f1"], NOW + 10 * 365 * 86400)
    give(pc, W[OPEN1])
    assert refusals(pc) == ["internal" if how == "a damaged file" else "ended"]
    hello(pc, "f1")
    pc.hs.tick()
    s, = states(pc, "f1")
    at = {e["dev"]: e["at"] for e in s["ended"]}[DEV["f1"]]
    assert at > NOW + 9 * 365 * 86400 and s["writing"] == []
    for _ in range(3):
        pc.go(5)
    assert not states(pc, "f1")                                  # it doesn't change with the time
    assert len([t for t in pc.fm.said if w.shared.path in t]) == 1
    Path(w.shared.path).unlink()
    give(pc, {**W[OPEN1], "frame": {**W[OPEN1]["frame"], "msg_id": "Z" * 22}})
    pc.hs.tick()
    s, = states(pc, "f1")
    assert [x["dev"] for x in s["writing"]] == [DEV["f1"]]


def test_the_same_line_twice_arrives_once(pc):
    give(pc, W[OPEN1])
    give(pc, L[LINE1])
    give(pc, L[LINE1])
    assert len(pc.p.delivered) == 1 and [e["reason"] for e in pc.p.of("frame_refused")] == ["replay"]
