"""Turns with an id on a claude-stream cell's control channel (a4sx/turn {"id"}, a4sx/turn_state; mesh-registry §28.11):
the sender keeps the message, so the driver takes it only when it can start at once, never sends it a second time, and
says what became of it. Nothing sends an id yet. The fake `claude` and the driver's harness are those of
test_cli_claude_stream_driver.py."""
from __future__ import annotations

import json
import time

import pytest
from tests.test_cli_claude_stream_driver import Cell, FakeClock, T0, UP, _init_cell, amdx, ipc, wait_for

KEY = "k" * 64


class Conn:
    """One connection to the control channel, without a socket (Windows has another one than Linux)."""

    def __init__(self, data):
        self.data, self.out = data, b""

    def settimeout(self, s):
        pass

    def recv(self, n):
        d, self.data = self.data[:n], self.data[n:]
        return d

    def sendall(self, d):
        self.out += d

    def close(self):
        pass


def call(drv, method, key=None, auth=None, **params):
    """The answer's result, or its refusal's kind."""
    data = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}) + "\n"
    if auth is not None:
        data = json.dumps({"type": "auth", "token": auth}) + "\n" + data
    c = Conn(data.encode())
    amdx._cstream_control_one(drv, c, key)
    d = json.loads(c.out)
    return d["result"] if "result" in d else d["error"]["data"]["kind"]


def give(c, text, tid):
    return call(c.drv, "a4sx/turn", text=text, id=tid)


def state(c, tid):
    got = call(c.drv, "a4sx/turn_state", id=tid)
    assert set(got) == {"id", "turn"} | ({"why", "resetAt"} if got["turn"] == "held" else set()) and got["id"] == tid
    return got["turn"]


def why(c, tid):
    got = call(c.drv, "a4sx/turn_state", id=tid)
    return got["why"], got["resetAt"]


def ready(c):
    wait_for(lambda: c.drv.proc is not None and c.drv.status()["state"] == "idle")


def texts(c):
    return [t["text"] for t in c.turns()]


def test_a_turn_with_an_id_runs_and_its_state_can_be_asked(tmp_path):
    with Cell(tmp_path) as c:
        ready(c)
        assert state(c, "m1") == "unknown"
        got = give(c, "hello !slow=0.5", "m1")
        assert (got["how"], got["id"], got["turn"]) == ("turn", "m1", "running") and set(got) >= {"state", "resetAt"}
        assert state(c, "m1") == "running"
        wait_for(lambda: state(c, "m1") == "taken")
        wait_for(lambda: c.reports)
        assert c.reports == [("m1", "released", None)] and texts(c) == ["hello !slow=0.5"]


def test_the_status_shows_that_the_runner_knows_ids(tmp_path):
    """The proxy never sends an id to a runner without this sign: an older one would queue the turn as any other."""
    with Cell(tmp_path) as c:
        ready(c)
        got = call(c.drv, "a4sx/status")
        assert got["turnIds"] is True and set(got) == {"sessionId", "busy", "state", "resetAt", "answeredAt", "turnIds"}


def test_without_an_id_everything_is_as_before(tmp_path):
    with Cell(tmp_path) as c:
        ready(c)
        assert set(call(c.drv, "a4sx/turn", text="one !slow=0.4")) == {"how", "state", "resetAt"}
        assert call(c.drv, "a4sx/turn", text="two !crash-before-once")["how"] == "turn"   # queued behind the first
        wait_for(lambda: len(c.reports) == 2)
        assert texts(c) == ["one !slow=0.4"] + ["two !crash-before-once"] * 2             # and sent again
        assert not c.drv.turn_ids and not [r for r in c.logs if r["kind"] == "turn_id"]


def test_not_now_while_a_turn_runs_and_nothing_is_kept(tmp_path):
    with Cell(tmp_path) as c:
        ready(c)
        give(c, "first !slow=0.6", "m1")
        assert give(c, "second", "m2") == "not_now"
        assert c.drv.status()["queue"] == 0 and state(c, "m2") == "unknown"
        wait_for(lambda: c.reports and c.drv.status()["state"] == "idle")
        assert texts(c) == ["first !slow=0.6"]
        assert give(c, "second", "m2")["how"] == "turn"          # later it can start
        wait_for(lambda: state(c, "m2") == "taken")


HOLDS = {"no process": {"proc": None}, "a turn runs": {"current": {"id": "x"}}, "one waits": {"pending": [{"id": "x"}]},
         "it is let go": {"closing": True}, "stopping": {"stopping": True}, "sign-in expired": {"auth_failed": True},
         "a new prompt waits": {"restart_pending": True}, "asked to end": {"exit_deadline": 1.0},
         "the mesh tools aren't up": {"expect_mesh": True, "mesh_ready": False}, "plan used up": {"limited_until": 11.0}}


@pytest.mark.parametrize("why", [None, *HOLDS, "a limit that is over"])
def test_not_now_for_every_reason_that_holds_a_turn(why):
    drv = amdx._CStreamDriver(lambda s: [], {}, ".", clock=lambda: 10.0)
    drv.proc = object()
    for k, v in {**HOLDS, None: {}, "a limit that is over": {"limited_until": 9.0}}[why].items():
        setattr(drv, k, v)
    had = list(drv.pending)
    ask = {"id": "m1", "text": "t", "answer": None, "done": amdx._cs_threading.Event()}
    drv._on_submit_once(ask)
    assert ask["done"].is_set()
    if why in HOLDS:
        assert ask["answer"] == "not_now" and drv.pending == had and drv.turn_state("m1") == "unknown"
    else:
        assert ask["answer"] == "started" and [m["id"] for m in drv.pending] == ["m1"]


def test_no_answer_in_time_withdraws_the_turn(tmp_path):
    c = Cell(tmp_path)                                            # its thread doesn't run yet
    assert c.drv.submit_once("late", "m1", wait=0.05) == "not_now"
    with c:
        ready(c)
        give(c, "now", "m2")
        wait_for(lambda: state(c, "m2") == "taken")
    assert texts(c) == ["now"] and c.drv.turn_state("m1") == "unknown"


def test_taken_at_the_first_word_and_it_stays_taken(tmp_path):
    with Cell(tmp_path, rand=lambda: 0.0) as c:
        ready(c)
        give(c, "x !talk=0.6", "m1")
        wait_for(lambda: state(c, "m1") == "taken")
        assert c.drv.status()["busy"]                             # not only at the turn's end
        wait_for(lambda: len(c.spawns()) == 2)
        assert state(c, "m1") == "taken" and c.reports == [("m1", "released", "uncertain")]


def test_the_same_id_never_starts_a_second_turn(tmp_path):
    with Cell(tmp_path, rand=lambda: 0.0) as c:
        ready(c)
        give(c, "a !slow=0.4", "m1")
        got = give(c, "a !slow=0.4", "m1")
        assert (got["how"], got["turn"]) == ("known", "running")
        wait_for(lambda: c.reports and c.drv.status()["state"] == "idle")
        assert give(c, "a !slow=0.4", "m1")["turn"] == "taken"
        give(c, "b !crash", "m2")
        wait_for(lambda: state(c, "m2") == "uncertain" and len(c.spawns()) == 2 and c.drv.status()["state"] == "idle")
        assert give(c, "b !crash", "m2")["turn"] == "uncertain"
        time.sleep(0.2)
    assert texts(c) == ["a !slow=0.4", "b !crash"]


def test_uncertain_when_claude_code_ends_without_any_output_and_the_driver_keeps_nothing(tmp_path):
    """The line went out: it may stand in Claude Code's saved conversation already, and be read again after --resume."""
    with Cell(tmp_path, rand=lambda: 0.0) as c:
        ready(c)
        give(c, "x !crash-before-once", "m1")
        wait_for(lambda: state(c, "m1") == "uncertain")
        wait_for(lambda: len(c.spawns()) == 2 and c.drv.status()["state"] == "idle")
        time.sleep(0.2)
        assert len(c.turns()) == 1 and c.drv.status()["queue"] == 0   # the driver doesn't send it again itself
        assert give(c, "x !crash-before-once", "m1")["how"] == "known"
        assert give(c, "x !crash-before-once", "m1.2")["how"] == "turn"   # a new try has an id of its own
        wait_for(lambda: state(c, "m1.2") == "taken")


@pytest.mark.parametrize("said, reset", [("", T0 + 5 * 3600), ("You've hit your weekly limit", None)])
def test_held_when_the_plan_is_used_up_before_an_answer(tmp_path, said, reset):
    clk = FakeClock()
    with Cell(tmp_path, clock=clk) as c:
        ready(c)
        (c.d / "limited").write_text(said)
        give(c, "x", "m1")
        wait_for(lambda: state(c, "m1") == "held" and c.drv.status()["state"] == "limited")
        assert c.drv.status()["queue"] == 0 and give(c, "y", "m2") == "not_now" and len(c.turns()) == 1
        assert why(c, "m1") == ("plan", reset) and call(c.drv, "a4sx/status")["answeredAt"] is None


@pytest.mark.parametrize("said, goes", [("You've hit your weekly limit", True), ("", False)])
def test_try_now_ends_only_a_wait_whose_end_nobody_knows(tmp_path, said, goes):
    """The clock doesn't move: only a4sx/try_now can end the wait. A known reset stays."""
    with Cell(tmp_path, clock=FakeClock(), rand=lambda: 0.0) as c:
        ready(c)
        (c.d / "limited").write_text(said)
        give(c, "x", "m1")
        wait_for(lambda: state(c, "m1") == "held" and c.drv.status()["state"] == "limited")
        (c.d / "limited").unlink()
        spawns = c.drv.spawns
        assert call(c.drv, "a4sx/try_now") == {"ok": True}
        if goes:
            wait_for(lambda: give(c, "y", "m2") != "not_now")
            wait_for(lambda: state(c, "m2") == "taken")
        else:
            wait_for(lambda: c.drv.proc is None)
            assert call(c.drv, "a4sx/try_now") == {"ok": True}
            time.sleep(0.3)
            assert c.drv.status()["state"] == "limited" and c.drv.spawns == spawns and give(c, "y", "m2") == "not_now"


def test_a_limit_after_a_first_answer_is_taken(tmp_path):
    with Cell(tmp_path, clock=FakeClock()) as c:
        ready(c)
        (c.d / "limited").write_text("")
        give(c, "x !partial", "m1")
        wait_for(lambda: c.drv.status()["state"] == "limited" and c.reports)
        assert state(c, "m1") == "taken"


def test_held_when_the_sign_in_has_expired(tmp_path):
    with Cell(tmp_path) as c:
        ready(c)
        (c.d / "script.json").write_text(json.dumps({"result": {
            "subtype": "success", "is_error": True, "result": "Not logged in", "api_error_status": 401}, "exit": 1}))
        give(c, "x", "m1")
        wait_for(lambda: c.drv.status()["state"] == "signin_expired" and state(c, "m1") == "held")
        assert why(c, "m1") == ("signin", None)
        assert c.drv.status()["queue"] == 0 and give(c, "x", "m2") == "not_now"


@pytest.mark.parametrize("status, text", [
    (None, "something broke"), (529, "API Error: 529 Overloaded"), (500, "API Error: 500 Internal server error"),
    (403, "API Error: 403 Your plan doesn't include this model"), (400, "prompt is too long: over the limit"),
    (None, "the rate limit may be near"), (None, "Please sign in"), ("429", "try again later")])
def test_an_unclear_error_is_never_held(tmp_path, status, text):
    """Only a sure sign (a 429, a 401, Claude Code's own words for them) is "held"; anything else counts as a try."""
    with Cell(tmp_path) as c:
        ready(c)
        (c.d / "script.json").write_text(json.dumps({"result": {
            "subtype": "error_during_execution", "is_error": True, "result": text, "api_error_status": status}}))
        give(c, "x", "m1")
        wait_for(lambda: state(c, "m1") != "running")
        assert state(c, "m1") == "uncertain" and ipc.kept_turn_end("uncertain") == "interrupted"
        assert c.drv.status()["queue"] == 0 and c.drv.status()["state"] not in ("limited", "signin_expired")


def test_a_limit_that_is_over_does_not_make_the_next_error_held(tmp_path):
    clk = FakeClock()
    with Cell(tmp_path, clock=clk, rand=lambda: 0.0) as c:
        ready(c)
        (c.d / "limited").write_text("")
        give(c, "x", "m1")
        wait_for(lambda: state(c, "m1") == "held" and c.drv.status()["state"] == "limited")
        wait_for(lambda: c.drv.proc is None and c.drv.next_spawn == c.drv.limited_until)   # the start after it is planned
        (c.d / "limited").unlink()
        clk.t += 6 * 3600
        wait_for(lambda: give(c, "y !crash", "m2") != "not_now")
        wait_for(lambda: state(c, "m2") != "running")
        assert state(c, "m2") == "uncertain"


@pytest.mark.parametrize("said", ["", "You've hit your weekly limit"])
def test_what_the_runner_says_about_a_limit_is_what_the_store_takes(tmp_path, said):
    """The two halves together: the answer's `why` and `resetAt` go into held() as they are."""
    iid, peer = "ins_" + "0" * 32, "ins_" + "a" * 32
    clk = FakeClock()
    store = ipc.KeptMessages(str(tmp_path / "state" / "inbox"), iid, clock=clk, steady=clk).open()
    try:
        store.add(peer, "", True, "m_1", "x", "text")
        store.begin(peer, "m_1")
        with Cell(tmp_path, clock=clk) as c:
            ready(c)
            (c.d / "limited").write_text(said)
            give(c, "x", "m1")
            wait_for(lambda: state(c, "m1") == "held")
            getattr(store, ipc.kept_turn_end(state(c, "m1")))(peer, "m_1", *why(c, "m1"))
        assert store.held_for() == "plan" and store.waiting()[0]["tries"] == 0
        assert store.not_before() - clk() == (1800 if said else 5 * 3600)
    finally:
        store.close()


def test_given_back_when_the_line_cannot_be_written(tmp_path):
    class Broken:
        def write(self, d):
            raise BrokenPipeError

        def close(self):
            real.close()

    with Cell(tmp_path) as c:
        ready(c)
        real, c.drv.proc.stdin = c.drv.proc.stdin, Broken()
        give(c, "x", "m1")
        wait_for(lambda: state(c, "m1") == "given_back")
        assert c.drv.status()["queue"] == 0 and not c.drv.status()["busy"] and not c.turns()
        c.drv.proc.stdin = real
        assert give(c, "x", "m1")["how"] == "turn"                 # it never went out: the same id may start
        wait_for(lambda: state(c, "m1") == "taken")


@pytest.mark.parametrize("spawns", [3, 1])   # 1: the cell stops for good and drops what waits in its own queue
def test_given_back_when_the_check_before_the_turn_fails(tmp_path, spawns):
    with _init_cell(tmp_path, UP, status_seq=[UP, [{"name": "a4sx_mesh", "status": "failed"}]]) as c:
        c.drv.mesh_spawns = spawns
        wait_for(lambda: c.drv.mesh_ready)
        assert give(c, "x", "m1")["how"] == "turn"
        wait_for(lambda: state(c, "m1") == "given_back")
        assert not c.turns() and c.drv.status()["queue"] == 0
    assert not c.reports and c.drv.status()["meshDropped"] == 0


def test_given_back_when_claude_code_ends_before_the_turn_went_out(tmp_path):
    with _init_cell(tmp_path, UP) as c:
        wait_for(lambda: c.drv.mesh_ready)
        (c.d / "mcp_silent").write_text("")                       # the check before the turn gets no answer
        assert give(c, "x", "m1")["how"] == "turn"
        assert state(c, "m1") == "running" and not c.turns()
        c.drv.proc.kill()
        wait_for(lambda: state(c, "m1") == "given_back")
        assert c.drv.status()["queue"] == 0


@pytest.mark.parametrize("status, text, ends", [
    (401, "API Error: 401 invalid key", "held"), (403, "API Error: 403 not allowed", "uncertain"),
    (None, "the key may be wrong", "uncertain")])
def test_a_launch_profiles_refused_key_is_held_and_nothing_else(tmp_path, status, text, ends):
    """A 401 is a sure sign, but nobody says when the access works again: no time comes with it."""
    with Cell(tmp_path, router=True) as c:
        ready(c)
        (c.d / "script.json").write_text(json.dumps({"result": {
            "subtype": "error_during_execution", "is_error": True, "result": text, "api_error_status": status}}))
        give(c, "x", "m1")
        wait_for(lambda: state(c, "m1") != "running")
        assert state(c, "m1") == ends and c.drv.status()["queue"] == 0
        if ends == "held":
            assert why(c, "m1") == ("access", None) and why(c, "m1")[0] in ipc.KEPT_HELD
            assert give(c, "y", "m2") == "not_now"


def test_the_status_says_when_a_turn_last_came_through(tmp_path):
    clk = FakeClock()
    with Cell(tmp_path, clock=clk) as c:
        ready(c)
        assert call(c.drv, "a4sx/status")["answeredAt"] is None
        give(c, "x", "m1")
        wait_for(lambda: c.reports)
        assert call(c.drv, "a4sx/status")["answeredAt"] == T0


def test_held_when_claude_code_ends_at_a_limit_it_only_said_on_stderr():
    drv = amdx._CStreamDriver(lambda s: [], {}, ".", clock=lambda: 10.0)
    drv.turn_ids["m1"], drv.current, drv.limited_until = {"turn": "running"}, {"id": "m1", "text": "t", "once": True}, 99.0
    drv.turn_lines = 1                                            # its init, no answer
    drv._on_exit(1)
    assert drv.turn_state("m1") == "held" and drv.pending == [] and drv.current is None


def test_uncertain_after_a_line_without_an_answer_after_an_error_and_after_the_time_limit(tmp_path):
    with Cell(tmp_path, rand=lambda: 0.0, turn_timeout=1.5) as c:
        ready(c)
        give(c, "x !crash", "m1")
        wait_for(lambda: state(c, "m1") == "uncertain")
        wait_for(lambda: len(c.spawns()) == 2 and c.drv.status()["state"] == "idle")
        give(c, "y !slow=20", "m2")
        wait_for(lambda: state(c, "m2") == "uncertain")
        wait_for(lambda: len(c.spawns()) == 3 and c.drv.status()["state"] == "idle")
        (c.d / "script.json").write_text(json.dumps({"result": {
            "subtype": "error_during_execution", "is_error": True, "result": "something broke"}}))
        give(c, "z", "m3")
        wait_for(lambda: state(c, "m3") == "uncertain")


def test_after_the_runner_started_again_an_id_is_unknown_and_that_is_never_given_back(tmp_path):
    """The proxy went on, the runner didn't: the new runner knows nothing. The message may have been read."""
    with Cell(tmp_path) as c:
        ready(c)
        give(c, "x", "m1")
        wait_for(lambda: state(c, "m1") == "taken")
    with Cell(tmp_path) as c2:
        ready(c2)
        assert state(c2, "m1") == "unknown"
        assert ipc.kept_turn_end(state(c2, "m1")) == "interrupted"


def test_what_each_answer_means_for_the_store(tmp_path):
    want = {"running": None, "taken": "taken", "given_back": "put_back", "held": "held", "uncertain": "interrupted",
            "unknown": "interrupted", "a word of a later version": "interrupted", None: "interrupted"}
    assert {k: ipc.kept_turn_end(k) for k in want} == want
    assert all(v is None or callable(getattr(ipc.KeptMessages, v)) for v in want.values())


def test_the_remembered_ids_are_bounded_and_the_oldest_becomes_unknown(tmp_path, monkeypatch):
    assert amdx.CSTREAM_TURN_IDS_MAX == 256
    monkeypatch.setattr(amdx, "CSTREAM_TURN_IDS_MAX", 3)
    with Cell(tmp_path) as c:
        ready(c)
        for i in range(5):
            wait_for(lambda: c.drv.status()["state"] == "idle" and len(c.reports) == i)
            assert give(c, f"t{i}", f"m{i}")["how"] == "turn"
            wait_for(lambda: state(c, f"m{i}") == "taken")
        assert [state(c, f"m{i}") for i in range(5)] == ["unknown", "unknown", "taken", "taken", "taken"]


def test_the_log_has_ids_and_states_and_never_the_text(tmp_path):
    with Cell(tmp_path, rand=lambda: 0.0) as c:
        ready(c)
        give(c, "PRIVATE-WORDS !crash", "m1")
        assert give(c, "PRIVATE-WORDS", "m2") == "not_now"
        wait_for(lambda: state(c, "m1") == "uncertain")
        wait_for(lambda: len(c.spawns()) == 2 and c.drv.status()["state"] == "idle")
        give(c, "PRIVATE-WORDS !crash-before-once", "m3")
        wait_for(lambda: state(c, "m3") == "uncertain")
    seen = [(r["msg_id"], r["state"]) for r in c.logs if r["kind"] == "turn_id"]
    assert seen == [("m1", "started"), ("m2", "not_now"), ("m1", "uncertain"), ("m3", "started"), ("m3", "uncertain")]
    assert "PRIVATE-WORDS" not in json.dumps([c.logs, c.statuses, c.reports, c.notices])


@pytest.mark.parametrize("bad", ["", "a b", "a\n", "x" * 129, 5, None, ["m1"]])
def test_a_bad_id_is_refused_and_nothing_starts(bad):
    drv = amdx._CStreamDriver(lambda s: [], {}, ".")
    assert call(drv, "a4sx/turn", text="t", id=bad) == call(drv, "a4sx/turn_state", id=bad) == "bad_request"
    assert drv.events.empty()


def test_too_large_and_a_wrong_key_are_refused_with_an_id_too():
    drv = amdx._CStreamDriver(lambda s: [], {}, ".")
    assert call(drv, "a4sx/turn", text="x" * (amdx.CSTREAM_TURN_MAX + 1), id="m1") == "too_large"
    for m, more in (("a4sx/turn", {"text": "t"}), ("a4sx/turn_state", {})):
        assert call(drv, m, key=KEY, auth="wrong", id="m1", **more) == "refused"
    assert drv.events.empty()
    assert call(drv, "a4sx/turn_state", key=KEY, auth=KEY, id="m1")["turn"] == "unknown"
