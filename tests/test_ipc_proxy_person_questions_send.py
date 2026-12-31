"""A cell's question on its way to its person's devices (`run --person-questions`): who gets it, how long it stays open, what
ends it, and what the registry learns (§34.21.2, §34.21.4, §32.6). No answer is taken yet: a question without one ends."""
from __future__ import annotations

import base64
import json
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from tests.test_ipc_proxy_human_chat_c1 import (DEV, HIID, MESH, NOW, P, cell, dev_frame, inbox, ipc, send)  # noqa: F401
from tests.test_ipc_proxy_person_questions_mode import MARK, logged, qc, reached  # noqa: F401
from tests.vectors import human_cell_questions_ref as ref

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import ipc as mesh_ipc, nodes, reg, wait_for  # noqa: E402,F401

QV = json.loads((Path(__file__).parent / "vectors" / "human-cell-questions.json").read_text(encoding="utf-8"))
ASK = {"question": "May I delete the 3 test databases?", "after": "I delete them for good."}


@pytest.fixture
def ac(qc, monkeypatch):  # noqa: F811
    """`qc` on a registry that takes questions; both clocks stand still until `go` moves them."""
    qc.fm.asks_accepted = True
    boot = [5_000_000]
    qc.hs.elapsed = lambda: boot[0]
    qc.boot = boot

    def go(s):
        qc.clock[0] += s
        boot[0] += s * 1000
        qc.fm.lists[MESH]["exp"] = qc.clock[0] + 900
        with qc.hs.lock:
            qc.hs.fetched_at = float("-inf")
        qc.hs.tick()
    qc.go = go
    return qc


def hello(c, *devs, kinds=("question",)):
    for d in devs:
        send(c, dev_frame(d, ref.hello(list(kinds)).encode(), exp=c.clock[0] + 900))


def got(c, dev, t="question"):
    return [(fr, json.loads(raw)) for fr, raw in inbox(c, dev) if json.loads(raw)["t"] == t]


def ack(c, dev, of):
    send(c, dev_frame(dev, {"v": 1, "t": "ack", "of": of}, exp=c.clock[0] + 900))


def refused(c, **kw):
    with pytest.raises(ipc.HcRefused) as e:
        c.hs.ask(**{**ASK, **kw})
    return e.value.step


# --- hello --------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("v", QV["hellos"], ids=lambda v: v["what"])
def test_a_hello_says_whether_a_device_can_show_a_question(ac, v):
    send(ac, dev_frame("f2", v["body_jcs"].encode()))
    ac.hs.ask(**ASK)
    ac.hs.tick()
    assert [e["reason"] for e in ac.p.of("frame_refused")] == ([] if v["question"] is not None else ["bad_body"])
    assert len(got(ac, "f2")) == (1 if v["question"] else 0)


def test_the_words_of_a_hello_are_kept_nowhere(ac):
    send(ac, dev_frame("f2", ref.hello(["question", "do_what_this_says"], since={"sess": "MARKERMARKERMARKERMARK", "seq": 7}).encode()))
    ac.hs.ask(**ASK)
    ac.hs.tick()
    everything = reached(ac) + logged(ac) + repr({k: v for k, v in vars(ac.hs).items() if k not in ("p", "_mesh")})
    assert ac.hs.hellos and "do_what_this_says" not in everything and "MARKERMARKER" not in everything


def test_a_later_hello_without_the_kind_takes_it_back(ac):
    hello(ac, "f2")
    hello(ac, "f2", kinds=["line"])
    ac.hs.ask(**ASK)
    ac.hs.tick()
    assert not got(ac, "f2")


def test_a_hello_is_forgotten_after_a_day(ac):
    hello(ac, "f2")
    ac.go(86400 - 60)
    ac.hs.ask(**ASK)
    ac.hs.tick()
    assert len(got(ac, "f2")) == 1
    ac.go(301)
    assert not got(ac, "f2")


# --- the question ------------------------------------------------------------------------------------------------------------
def test_every_device_that_said_so_gets_exactly_the_question(ac):
    hello(ac, "f1", "f2")
    hold_id = ac.hs.ask(**ASK, context="They are old.", facts=[{"name": "Size", "value": "41 GB"}])
    ac.hs.tick()
    for d in ("f1", "f2"):
        (fr, b), = got(ac, d)
        it = ref.item(**ASK, context="They are old.", facts=[{"name": "Size", "value": "41 GB"}], cell="shop",
                      where=MESH, host=b["item"]["host"], asked_at=NOW)
        assert ref.jcs(b).decode() == ref.body(it, hold_id=hold_id, hold_exp=NOW + 3600, chain_seq=len(ac.fm.recs) - 1,
                                               chain_head=ipc.hc_rec_hash(ac.fm.recs[-1]))
        assert fr["exp"] == NOW + 900
    assert not inbox(ac, "f3")                                   # it said nothing


def test_a_frame_never_outlives_its_question(ac):
    hello(ac, "f2")
    ac.hs.ask(**ASK, minutes=5)
    ac.hs.tick()
    (fr, b), = got(ac, "f2")
    assert fr["exp"] == b["hold_exp"] == NOW + 300


def test_it_is_sent_again_until_the_device_says_it_can_show_it(ac):
    hello(ac, "f2")
    ac.hs.ask(**ASK)
    ac.hs.tick()
    (first, _b), = got(ac, "f2")
    ac.go(299)
    assert not got(ac, "f2")
    ac.go(1)
    (second, _b), = got(ac, "f2")
    assert second["msg_id"] != first["msg_id"]
    ack(ac, "f2", first["msg_id"])                               # the first one counts as well
    ac.go(600)
    hello(ac, "f2")
    ac.go(60)
    assert not got(ac, "f2")


def test_an_ack_counts_only_from_the_device_that_got_it(ac):
    hello(ac, "f1", "f2")
    ac.hs.ask(**ASK)
    ac.hs.tick()
    (fr, _b), = got(ac, "f2")
    got(ac, "f1")
    ack(ac, "f3", fr["msg_id"])
    ack(ac, "f2", "A" * 22)
    hello(ac, "f3")                                              # its word for a frame it never had counts for nothing
    ac.go(300)
    assert [len(got(ac, d)) for d in ("f1", "f2", "f3")] == [1, 1, 1]


@pytest.mark.parametrize("poke", ["hello", "human_online"])
def test_a_device_that_comes_back_gets_it_at_once(ac, poke):
    hello(ac, "f2")
    ac.hs.ask(**ASK)
    ac.hs.tick()
    got(ac, "f2")

    def back():
        hello(ac, "f2") if poke == "hello" else ac.hs.on_notice({"t": "human_online", "instance": HIID})
    back()
    ac.go(9)
    assert not got(ac, "f2")                                     # not a frame for each of many
    ac.go(1)
    assert len(got(ac, "f2")) == 1
    ac.go(60)
    assert not got(ac, "f2")


def test_an_offline_device_is_forgotten_until_it_says_hello(ac):
    hello(ac, "f2")
    ac.fm.online = set()
    ac.hs.ask(**ASK)
    ac.hs.tick()
    assert not ac.hs.hellos
    ac.fm.online = set(DEV.values())
    ac.go(600)
    assert not got(ac, "f2")
    hello(ac, "f2")
    ac.hs.tick()
    assert len(got(ac, "f2")) == 1


@pytest.mark.parametrize("floor,suites,gets", [
    (None, {"f1": ipc.HC_C1}, ["f2"]), (ipc.HC_PQK1, {"f1": ipc.HC_C1}, ["f2"]), (ipc.HC_PQ1, {}, []), (ipc.HC_PQK1, {}, ["f1", "f2"])])
def test_no_device_with_c1_or_below_the_pins_floor(ac, monkeypatch, floor, suites, gets):
    hello(ac, "f1", "f2")
    q = ac.hs.questions[ac.hs.ask(**ASK)]
    ch = ac.hs.gate(HIID)
    by = {DEV[n]: suite for n, suite in suites.items()}
    live = {d: {**r, "suite": by.get(d, r["suite"])} for d, r in ch["live"].items()}
    monkeypatch.setattr(ac.hs, "gate", lambda iid: {**ch, "live": live})
    monkeypatch.setattr(ac.hs.pins(), "floor", lambda *a: floor)
    ac.hs.send_question(q, {DEV["f1"], DEV["f2"]})
    assert sorted(fr["rcpt_dev"] for fr in ac.fm.frames) == sorted(DEV[n] for n in gets)


def test_no_device_that_isnt_live_or_doesnt_count_here(ac, monkeypatch):
    hello(ac, "f1", "f2")
    ch = ac.hs.gate(HIID)
    monkeypatch.setattr(ac.hs, "gate", lambda iid: {**ch, "inert": {DEV["f1"]}, "live": {d: r for d, r in ch["live"].items() if d != DEV["f2"]}})
    ac.hs.ask(**ASK)
    ac.hs.tick()
    assert not ac.fm.frames


@pytest.mark.parametrize("why", ["unconfirmed", "paused", "stale_chain", "stale_list"])
def test_nothing_is_sealed_meanwhile_and_it_stays_open(ac, why):
    hello(ac, "f2")
    hold_id = ac.hs.ask(**ASK)
    if why == "unconfirmed":
        ac.hs.pins().hold = True
    elif why == "paused":
        ac.fm.lists[MESH]["entries"] = [{"kind": "instance", "id": HIID, "at": NOW}]
    elif why == "stale_chain":
        ac.fm.up = False
    else:
        ac.fm.lists[MESH]["exp"] = NOW - 1
    ac.hs.tick()
    assert not inbox(ac, "f2") and hold_id in ac.hs.questions
    ac.hs.pins().hold, ac.fm.up, ac.fm.lists[MESH] = False, True, {"exp": NOW + 900, "entries": []}
    ac.hs.tick()
    assert len(got(ac, "f2")) == 1


def test_want_while_one_is_open(ac):
    sent = ac.fm.relay_conn.sent
    ac.hs.tick()
    assert sent == []
    ac.hs.ask(**ASK, minutes=5)
    ac.hs.tick()
    ac.hs.tick()
    assert sent == [{"t": "want", "to": HIID}]
    ac.fm.relay_conn = types.SimpleNamespace(sent=[])            # a new connection knows nothing of it
    ac.fm.relay_conn.send_json = lambda o: ac.fm.relay_conn.sent.append(o) or True
    ac.hs.tick()
    assert ac.fm.relay_conn.sent == [{"t": "want", "to": HIID}]
    ac.go(300)
    assert ac.fm.relay_conn.sent[-1] == {"t": "unwant", "to": HIID}


# --- whether it may ask, and the limits -----------------------------------------------------------------------------------------
def test_without_the_registrys_word_nothing_is_asked(ac):
    ac.fm.asks_accepted = False
    assert refused(ac) == "not_available"
    ac.fm.asks_accepted = True
    humans, ac.fm.humans = ac.fm.humans, {}
    assert refused(ac) == "not_available"
    ac.fm.humans = humans
    assert ac.hs.ask(**ASK) and len(ac.hs.questions) == 1        # neither refusal counted


@pytest.mark.parametrize("minutes", [4, 1441, 0, -5, True, 5.0, "60", None])
def test_the_minutes_are_five_to_a_day(ac, minutes):
    assert refused(ac, minutes=minutes) == "bad_minutes"


def test_three_are_open_at_once_and_a_refused_one_isnt_counted(ac):
    for i in range(3):
        ac.hs.ask(f"May I do {i}?", "x", minutes=5)
    for _ in range(5):
        assert refused(ac) == "too_many"
    ac.go(300)
    for i in range(3):
        ac.hs.ask(f"May I do {i}?", "x")
    ac.go(3600)
    assert not ac.hs.questions


def test_six_an_hour_and_after_a_restart_too(ac):
    for i in range(6):
        ac.hs.finish(ac.hs.questions[ac.hs.ask(f"May I do {i}?", "x")], "expired")
    assert refused(ac) == "too_many"
    ac.hs._limits = None
    assert refused(ac) == "too_many"
    ac.go(3600)
    assert ac.hs.ask(**ASK)


def test_the_registry_learns_nothing_while_the_pin_isnt_confirmed(ac):
    ac.hs.ask("May I?", "x")
    ac.clock[0] += 60
    ac.hs.ask("May I now?", "x")
    assert ac.hs.asks_summary() == (2, NOW)
    ac.hs.pins().hold = True
    assert ac.hs.asks_summary() is None


def test_before_the_yes_at_connecting_nobody_is_asked(ac):
    ac.hs.pins().hold = True
    assert refused(ac) == "not_available" and not ac.hs.questions
    ac.hs.pins().hold = False
    assert ac.hs.ask(**ASK) in ac.hs.questions
    assert len(ac.hs.limits().doc["asked"]) == 1                 # and the refusal counted nothing


def test_a_refused_text_counts_nothing(ac):
    for _ in range(9):
        assert refused(ac, after="") == "bad_text"
    assert ac.hs.ask(**ASK)


# --- its end ----------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("which", ["wall", "boot", "both"])
def test_it_ends_by_either_clock(ac, which):
    """`boot` counts the computer's sleep; the wall clock may be set back or forward."""
    hold_id = ac.hs.ask(**ASK, minutes=5)
    if which != "boot":
        ac.clock[0] += 300
    if which != "wall":
        ac.boot[0] += 300_000
    ac.hs.tick()
    assert not ac.hs.questions and ac.hs.ended[hold_id]["status"] == "expired"


def test_a_question_open_now_says_so_until_then(ac):
    hold_id = ac.hs.ask(**ASK, minutes=5)
    ac.go(299)
    assert hold_id in ac.hs.questions and hold_id not in ac.hs.ended


def test_the_worker_wakes_for_the_end(ac):
    ac.hs.keys_published = True
    ac.hs.ask(**ASK, minutes=5)
    ac.go(297)
    assert 0 < ac.hs._wait_s() <= 3


@pytest.mark.parametrize("what", ["the You cell went", "another You cell", "asks went"])
def test_the_registrys_word_ends_all_of_them_at_once(ac, what):
    hello(ac, "f2")
    ids = [ac.hs.ask(f"May I do {i}?", "x") for i in range(3)]
    if what == "asks went":
        ac.fm.asks_accepted = False
    else:
        ac.fm.humans = {} if what == "the You cell went" else {"ins_" + "9" * 32: {**ac.fm.humans[HIID], "instance_id": "ins_" + "9" * 32}}
    ac.hs.check_open()                                           # what MeshMode calls with each answer (below)
    assert not ac.hs.questions and [ac.hs.ended[i]["status"] for i in ids] == ["cancelled"] * 3
    assert ac.hs.asks_summary() is None


def test_a_server_that_doesnt_answer_ends_nothing(ac):
    hello(ac, "f2")
    hold_id = ac.hs.ask(**ASK)
    ac.fm.up = False
    ac.go(600)
    ac.hs.check_open()
    assert hold_id in ac.hs.questions and not inbox(ac, "f2")


@pytest.mark.parametrize("how", ["forget", "another pin"])
def test_the_end_of_the_pin_ends_them(ac, how):
    hello(ac, "f2")
    hold_id = ac.hs.ask(**ASK)
    ac.hs.tick()
    if how == "forget":
        assert ac.hs.forget_pin()["ok"]
        assert not ac.hs.hellos
    else:                                                        # by another cell of this computer: seen at the next round
        ac.hs.pins().forget(MESH, P)
        ac.hs.fetch()
        ac.hs.pins().update(MESH, P, confirmed="questions")
        ac.hs.tick()
    assert ac.hs.ended[hold_id]["status"] == "cancelled" and not ac.hs.questions


def test_nothing_of_a_question_is_logged(ac):
    hello(ac, "f2")
    ac.hs.ask(MARK + "?", MARK + "!", MARK, [{"name": "n", "value": MARK}])
    ac.hs.tick()
    ac.go(3600)
    assert MARK not in logged(ac) + reached(ac)
    assert MARK not in "".join(f.read_text(errors="replace") for f in Path(ac.fm.ident.dir).rglob("*") if f.is_file())


# --- what the registry learns (§32.6), through the real MeshMode ------------------------------------------------------------------------
def asker(m, summary=None, ref=None):
    m.host.human = types.SimpleNamespace(questions_only=True, join=None, checks=0, asks_summary=lambda: summary, ask_ref=lambda: ref, wake=lambda: None,
                                         own_human=lambda: next(iter(m.humans.values()), None))

    def check():
        m.host.human.checks += 1
    m.host.human.check_open = check
    return m.host.human


def up(nodes, reg, asks, mode=True, summary=(2, 1_796_000_123.7)):  # noqa: F811
    reg.asks = asks
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})
    if mode:
        asker(m, summary)
    m.start()
    assert m.started.wait(15)
    return m


def test_the_record_announces_the_mode_then_the_questions(nodes, reg):  # noqa: F811
    m = up(nodes, reg, "limited")
    assert wait_for(lambda: "asks" in reg.puts[-1], timeout=5)
    assert ["person_mode" in p for p in reg.puts[:2]] == [True, True]   # with the very first record
    assert ["asks" in p for p in reg.puts[:2]] == [False, True]
    assert reg.puts[-1]["person_mode"] == "questions" and reg.puts[-1]["asks"] == {"n": 2, "oldest_ts": 1_796_000_100}
    n = len(reg.puts)
    m.publish_if_due()
    assert len(reg.puts) == n and m.host.human.checks


def ref_of(ac, hold_id):
    return ipc.hc_ask_ref(MESH, ac.fm.iid, hold_id)


def test_the_ref_of_a_question_has_one_byte_form():
    v = json.loads((Path(__file__).parent / "vectors" / "ask-ref.json").read_text(encoding="utf-8"))
    parts = [v[k] for k in ("label", "mesh_id", "cell_iid", "hold_id")]
    assert ipc.HC_ASK_REF_LABEL == v["label"] == "a4sx/ask-ref/v1"
    assert b"".join(len(p.encode()).to_bytes(2, "big") + p.encode() for p in parts).hex() == v["input_hex"]
    assert ipc.hc_ask_ref(*parts[1:]) == v["ask_ref"] and len(v["ask_ref"]) == 22
    # the lengths keep the parts apart: a character that moves from one to the next makes another ref
    assert len({ipc.hc_ask_ref(*p) for p in (("ab", "c", "d"), ("a", "bc", "d"), ("a", "b", "cd"), ("abc", "", "d"), ("", "abc", "d"))}) == 5


def test_a_questions_id_has_128_random_bits_which_is_why_its_ref_says_nothing(ac, monkeypatch):
    asked, real = [], ipc.secrets.token_bytes
    monkeypatch.setattr(ipc.secrets, "token_bytes", lambda n=None: asked.append((n, real(n))) or asked[-1][1])
    hold_id = ac.hs.ask(**ASK)
    raw = base64.urlsafe_b64decode(hold_id[2:] + "==")
    assert hold_id[:2] == "h_" and len(raw) == 16 and (16, raw) in asked


def test_only_the_one_open_question_has_a_ref(ac):
    assert ac.hs.ask_ref() is None
    a = ac.hs.ask("May I?", "x")
    assert ac.hs.ask_ref() == ref_of(ac, a)
    b = ac.hs.ask("May I now?", "x")
    assert ac.hs.ask_ref() is None
    ac.hs.finish(ac.hs.questions[a], "expired")
    assert ac.hs.ask_ref() == ref_of(ac, b) != ref_of(ac, a)
    ac.hs.finish(ac.hs.questions[b], "expired")
    assert ac.hs.ask_ref() is None


def test_the_ref_goes_out_only_to_a_registry_that_names_it_and_ends_with_the_question(nodes, reg):  # noqa: F811
    one = (1, 1_796_000_100)
    m = up(nodes, reg, "all", summary=one)
    idle = threading.Event()                                    # the mesh's own tick sends no record from here on, and none is under way
    m.control_tick = idle.set
    assert idle.wait(15)
    m.host.human.ask_ref = lambda: 1 / 0                        # a registry that doesn't name it: not even made
    m.published = None
    m.publish_if_due()
    assert set(reg.puts[-1]["asks"]) == {"n", "oldest_ts"} and not m.ask_ref_accepted
    m.host.human.ask_ref = lambda: "R" * 22
    reg.ask_ref = True
    m.published = None
    m.publish_if_due()                                          # this answer names it
    m.publish_if_due()
    assert m.ask_ref_accepted and reg.puts[-1]["asks"] == {"n": 1, "oldest_ts": 1_796_000_100, "ask_ref": "R" * 22}
    n = len(reg.puts)
    m.publish_if_due()
    assert len(reg.puts) == n                                   # the same question: nothing goes again
    asker(m, (2, one[1]))                                       # a second one: the count goes at once, without a ref
    m.publish_if_due()
    assert len(reg.puts) == n + 1 and reg.puts[-1]["asks"] == {"n": 2, "oldest_ts": 1_796_000_100}
    asker(m, None)                                              # over: no count, no ref
    m.publish_if_due()
    assert "asks" not in reg.puts[-1] and len(reg.puts) == n + 2
    asker(m, one, "R" * 22)
    reg.ask_ref = False                                         # rolled back: refused once, then as before the field
    m.publish_if_due()
    assert "asks" not in reg.puts[-1] and not m.ask_ref_accepted and m.publish_error is None


def test_no_question_no_asks_and_never_more_than_nine(nodes, reg):  # noqa: F811
    m = up(nodes, reg, "all", summary=None)
    assert wait_for(lambda: "person_mode" in reg.puts[-1], timeout=5) and "asks" not in reg.puts[-1]
    asker(m, (12, time.time() + 7200))
    m.publish_if_due()
    assert reg.puts[-1]["asks"]["n"] == 9 and reg.puts[-1]["asks"]["oldest_ts"] <= time.time()


@pytest.mark.parametrize("asks,mode", [("all", False), (None, True)])
def test_neither_field_without_the_mode_or_the_registrys_word(nodes, reg, asks, mode):  # noqa: F811
    m = up(nodes, reg, asks, mode)
    if not mode:                                                 # a client of the chat says nothing of it either
        m.host.human = types.SimpleNamespace(questions_only=False, join=None, asks_summary=lambda: (1, 60))
    m.published = None
    m.publish_if_due()
    assert ["person_mode" in p for p in reg.puts[:2]] == [mode, False]   # an older registry refuses it once, and the record goes again
    assert len(reg.puts) >= 2 and not any({"asks", "person_mode"} & set(p) for p in reg.puts[1:])
    assert len(m.host.ev("person_field_refused")) == mode and m.publish_error is None
    assert len(json.loads(m._shape())) == 5                      # the same comparison as before this mode


def test_an_old_registry_that_refuses_more_than_the_mode_gets_the_record_in_the_first_round(nodes, reg):  # noqa: F811
    reg.pq_tls = False
    m = up(nodes, reg, None)
    assert [sorted({"person_mode", "pq_tls"} & set(p)) for p in reg.puts[:3]] == [["person_mode", "pq_tls"], ["person_mode"], []]
    assert m.published_at is not None and m.publish_error is None and len(m.host.ev("published")) >= 1


def test_a_refusal_of_the_mode_never_brings_another_one(nodes, reg):  # noqa: F811
    """What the cell is comes from its start alone. Nothing in the record or in the client becomes what a cell with a chat has."""
    m = up(nodes, reg, None)
    h = m.host.human
    assert not m.person_mode_accepted and m.asker() is h and h.questions_only is True
    m.published = None
    m.publish_if_due()
    assert set(reg.puts[-1]) == set(reg.puts[0]) - {"person_mode"}
    reg.asks, m.published = "all", None                          # the server was updated: its answer lists the mode, so it is said again
    m.publish_if_due()
    m.publish_if_due()
    assert reg.puts[-1]["person_mode"] == "questions"


@pytest.mark.parametrize("lists", [False, True], ids=["and doesn't list it", "but lists it"])
def test_a_registry_that_refuses_the_mode_every_time_gets_one_more_record_and_no_loop(nodes, reg, monkeypatch, lists):  # noqa: F811
    """§32.7. `accepts` in the answer to the repeated record is no new word on the field that was refused a moment ago."""
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})   # never started: every round here is the test's own
    h, puts = asker(m), []

    def call(method, path, **kw):
        assert method == "PUT" and path.endswith("/peers/self")
        puts.append("person_mode" in kw["body"])
        if puts[-1]:
            e = mesh_ipc.MeshError("bad_field")
            e.status, e.details = 400, {"field": "person_mode"}
            raise e
        return 200, {"accepts": ["person_mode", "asks"] if lists else []}
    monkeypatch.setattr(m, "_call", call)
    for _ in range(10):
        m.publish_if_due()
    assert puts == [True, False] and m.publish_error is None and m.asker() is h
    m.next_publish = 0                                           # the next heartbeat: its answer may say it anew, once
    for _ in range(10):
        m.publish_if_due()
    assert puts[2:] == ([False, True, False] if lists else [False])


@pytest.mark.parametrize("prompts,more,said", [(True, {"not_let_in": ["prompts"]}, "HC_TEXT_NOT_LET_IN"), (True, {}, "HC_TEXT_OLD_SERVER"),
                                               (False, {"not_let_in": ["questions"]}, None)])
def test_a_refused_mode_with_the_harness_questions_is_said_in_the_session(nodes, reg, monkeypatch, prompts, more, said):  # noqa: F811
    m = nodes("alice", start=False, timing={"publish_gap_s": 0.0})
    asker(m).prompts_on = prompts
    modes = []

    def call(method, path, **kw):
        modes.append(kw["body"].get("person_mode"))
        if modes[-1]:
            e = mesh_ipc.MeshError("bad_field")
            e.status, e.details = 400, {"field": "person_mode", **more}
            raise e
        return 200, {"accepts": []}
    monkeypatch.setattr(m, "_call", call)
    m.host.harness_present = False                               # this proxy starts first: nobody is there to hear it yet
    for _ in range(3):
        m.publish_if_due()
    assert not m.host.local
    m.host.harness_present = True
    for _ in range(3):
        m.publish_if_due()
    assert modes[0] == ("prompts+questions" if prompts else "questions") and not any(modes[1:]) and m.publish_error is None
    assert [t for k, t in m.host.local if k == "person_mode_off"] == ([getattr(mesh_ipc, said)] if said else [])


def test_a_registry_that_refuses_the_record_without_the_mode_too_is_left_alone_for_a_while(nodes, reg, monkeypatch):  # noqa: F811
    m = nodes("alice", start=False)
    asker(m)
    puts = []

    def call(method, path, **kw):
        puts.append("person_mode" in kw["body"])
        e = mesh_ipc.MeshError("bad_field")
        e.status, e.details = 400, {"field": "person_mode"}
        raise e
    monkeypatch.setattr(m, "_call", call)
    assert m.publish() is False and puts == [True, False]
    assert m.publish_error is not None and m.publish_backoff > 0


def test_a_registry_that_is_away_at_the_start_hears_of_the_mode_later(nodes, reg):  # noqa: F811
    reg.asks, reg.refuse_put = "all", (503, "unavailable")
    m = nodes("alice", start=False)
    asker(m)
    m.start()
    assert wait_for(lambda: m.publish_error is not None, timeout=15)
    assert all("person_mode" in p for p in reg.puts) and m.person_mode_accepted and not m.asks_accepted
    reg.refuse_put = None
    assert m.publish() is True and "person_mode" in reg.puts[-1] and m.asks_accepted


def test_a_registry_that_goes_back_gets_the_record_without_them(nodes, reg):  # noqa: F811
    m = up(nodes, reg, "all")
    assert wait_for(lambda: "asks" in reg.puts[-1], timeout=5)
    reg.asks, by = None, []
    m.host.human.check_open = lambda: by.append((sys._getframe(1).f_code.co_name, m.asks_accepted))
    m.published = None
    assert m.publish() is True
    assert ("_publish", False) in by                             # the questions end with this very answer
    assert not {"asks", "person_mode"} & set(reg.puts[-1]) and m.asks_accepted is False
    assert [e["field"] for e in m.host.ev("person_field_refused")] == ["asks", "person_mode"]


def test_a_list_without_the_you_cell_is_acted_on_at_once_and_a_failed_one_isnt(nodes, reg, monkeypatch):  # noqa: F811
    m = nodes("alice", start=False)
    me = {"instance_id": "ins_" + "8" * 32, "member_id": "mbr"}
    seen = []
    asker(m).check_open = lambda: seen.append(dict(m.humans))
    monkeypatch.setattr(mesh_ipc, "hc_human_view_ok", lambda h: True)
    answers = [{"peers": [], "cursor": "1", "humans": [me]}, mesh_ipc.MeshError("unreachable"), {"peers": [], "cursor": "2"}]

    def call(*a, **kw):
        r = answers.pop(0)
        if isinstance(r, Exception):
            raise r
        return 200, r
    monkeypatch.setattr(m, "_call", call)
    m.poll_peers(wait=0)
    with pytest.raises(mesh_ipc.MeshError):
        m.poll_peers(wait=0)
    assert seen == [{me["instance_id"]: me}] and m.humans        # the failed one: nothing asked, nothing changed
    m.poll_peers(wait=0)
    assert seen[1:] == [{}]
