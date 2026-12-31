"""The cell wake hook, sender side (12-01; the registry's part is #2560): a message queued for a cell that set up waking
asks the registry to wake it, once per waking window, and its sender is told so (W1 `waking`), told a refusal (W2
`wake_failed`) and, if it never came, told that (W3 `wake_expired`). A cell asleep with no live record that may be
messaged (`dormant` in the peer list) is addressable by name."""
from __future__ import annotations

import sys
import pathlib
import threading
import types
import time

import pytest

from tests.test_ipc_proxy_delivery_2130 import MESH, _stub, ipc, wait_for  # noqa: F401
from tests.test_ipc_proxy_delivery_2130 import clean_store, reg, short_tmp  # noqa: F401  (fixtures)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH as MMESH, ipc as mipc, nodes  # noqa: E402,F401  (the mesh fixture's own copy)
from test_ipc_proxy_mesh import reg as _mreg  # noqa: E402,F401

BOB = "I" + "b" * 43


class _Mesh:
    """What queue_offline needs from MeshMode, with a scripted wake."""

    def __init__(self, wake_now=None, wake=None):
        self.mesh_id, self._now, self._wake, self.woken = MESH, wake_now, wake, []

    def delivery(self, local=True):
        return {"ttl_s": 900, "offline": "drop", "queue_max": 20, "overflow": "drop_newest"}

    def mesh_label(self):
        return "lab"

    def wake_now(self, aid):
        return self._now

    def wake(self, aid):
        self.woken.append(aid)
        return self._wake


def _q(tmp_path, **kw):
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(**kw)
    return p, said


# ---- the sender's texts ----------------------------------------------------------------------------------------------
def test_an_ordinary_cell_is_queued_as_before(tmp_path):
    p, said = _q(tmp_path, wake_now=None)
    assert p.queue_offline("bob", BOB, "hello", "M1")
    assert "«bob» isn't connected to this cell right now" in said[-1][1]
    assert "wake" not in p.queues["bob"][0] and p.mesh.woken == []


def test_a_wakeable_cell_is_told_waking_and_woken_once(tmp_path):
    p, said = _q(tmp_path, wake_now=("waking", None), wake=None)
    assert p.queue_offline("bob", BOB, "hello", "M1")
    assert "queued: «bob» is asleep, so this cell's a4sx keeps your message and has asked for «bob» to be woken" \
        in said[-1][1]
    assert "If this cell stops first, the message is lost." in said[-1][1]
    assert p.queues["bob"][0]["wake"] is True
    assert wait_for(lambda: p.mesh.woken == [BOB], timeout=3)


def test_a_refused_wake_is_told_to_the_sender(tmp_path):
    p, said = _q(tmp_path, wake_now=("waking", None), wake=("failed", "daily_cap"))
    p.queue_offline("bob", BOB, "hello", "M1")
    assert wait_for(lambda: any("can't be woken right now (its wakes for today are used up)" in t for _n, t in said),
                    timeout=3), said
    tag = f"[a4sx msg {ipc.marker('M1')}]"
    assert all(tag in t for _n, t in said)           # both notices are of that message


@pytest.mark.parametrize("reason,why", [("off", "its waking is off"),
                                        ("paused", "its waking is paused after failed wakes"),
                                        ("daily_cap", "its wakes for today are used up"),
                                        ("sender_cap", "this cell's share of its wakes for today is used up"),
                                        ("unknown_future_reason", "its waking is off")])
def test_a_wake_refused_just_now_is_said_at_once_without_asking_again(tmp_path, reason, why):
    p, said = _q(tmp_path, wake_now=("failed", time.time() + 60, reason))
    p.queue_offline("bob", BOB, "hello", "M2")
    assert f"«bob» can't be woken right now ({why}), so your message only waits in case «bob» comes online" \
        in said[-1][1]
    time.sleep(0.2)
    assert p.mesh.woken == []


def test_queue_offline_wake_failed_told_once_when_outcome_arrives_during_tell(tmp_path):
    """When _wake_for records a refusal while queue_offline is still sending the initial `waking` notice,
    the atomic telling handoff must emit `wake_failed` exactly once (never dropped, never duplicated)."""
    p, said = _q(tmp_path, wake_now=("waking", None), wake=None)
    orig_tell = p._tell

    def racing_tell(target, msg_id, text, native=None, at_send=False):
        orig_tell(target, msg_id, text, native=native, at_send=at_send)
        if at_send and "asked for «bob» to be woken" in text:
            t0 = time.time()
            with p.lock:
                p.wake_outcome[BOB] = ("failed", "sender_cap", t0 - 1, t0)

    p._tell = racing_tell
    assert p.queue_offline("bob", BOB, "hello", "M3")
    failed = [t for _n, t in said if "can't be woken right now" in t]
    assert len(failed) == 1, said
    assert "this cell's share of its wakes for today is used up" in failed[0]
    assert "telling" not in p.queues["bob"][0]
    assert p.queues["bob"][0]["wake"] is False


def test_a_woken_cell_that_never_came_is_told_as_such(tmp_path):
    p, said = _q(tmp_path, wake_now=("waking", None))
    p.queue_offline("bob", BOB, "hello", "M1")
    p.queues["bob"][0]["exp"] = time.time() * 1000 - 1
    p.queue_tick()
    assert "not delivered: «bob» was asked to wake up but didn't come online within mesh «lab»'s delivery time" \
        in said[-1][1]


def test_the_texts_are_the_approved_ones():
    t = ipc.DELIVERY_TEXTS
    assert t["waking"].startswith("queued: «{p}» is asleep, so this cell's a4sx keeps your message and has asked")
    assert t["wake_failed"].startswith("«{p}» can't be woken right now ({why}), so your message only waits")
    assert t["wake_expired"].startswith("not delivered: «{p}» was asked to wake up but didn't come online")
    assert ipc.MESH_WAKE_WHY == {"off": "its waking is off", "paused": "its waking is paused after failed wakes",
                                 "daily_cap": "its wakes for today are used up",
                                 "sender_cap": "this cell's share of its wakes for today is used up"}


# ---- MeshMode: dormant cells, the wake call --------------------------------------------------------------------------
DORMANT = {"instance_id": "ins_" + "d" * 32, "aid": "I" + "d" * 43, "name": "bot", "pop_spki_s256": "x" * 43,
           "wakeable": True}


def _answers(m, answers):
    """m._call answers the wake POST from `answers` (a list of results or MeshErrors), records the paths."""
    calls = []
    real = m._call

    def call(method, path, body=None, **kw):
        if path.endswith("/wake"):
            calls.append(path)
            a = answers.pop(0)
            if isinstance(a, Exception):
                raise a
            return 202, a
        return real(method, path, body=body, **kw)
    m._call = call
    return calls


def _refused(reason):
    e = mipc.MeshError("wake_unavailable", "no")
    e.status, e.details = 409, {"reason": reason}
    return e


def test_the_dormant_list_makes_a_cell_addressable(nodes):
    m = nodes("alice")
    m.dormant = {DORMANT["instance_id"]: dict(DORMANT)}
    assert m.dormant_aid("bot") == DORMANT["aid"] and m.dormant_names() == {"bot"}
    m.host.wants = False                                     # the local rules don't let this pair message
    assert m.dormant_aid("bot") is None and m.dormant_names() == set()


def test_the_dormant_list_comes_whole_and_goes_with_a_full_answer_without_it(nodes):
    m = nodes("alice")
    real = m._call

    def peers(answer):
        def call(method, path, body=None, **kw):
            if "/peers" in path and method == "GET":
                return 200, answer
            return real(method, path, body=body, **kw)
        m._call = call
        m.poll_peers(wait=0)
    peers({"peers": [], "dormant": [DORMANT, {"instance_id": "x"}, dict(DORMANT, instance_id="ins_" + "e" * 32,
                                                                       wakeable=False)]})
    assert list(m.dormant) == [DORMANT["instance_id"]]       # only the valid, wakeable one
    peers({"peers": []})                                    # a delta without it: kept
    assert list(m.dormant) == [DORMANT["instance_id"]]
    peers({"peers": [], "full": True})                      # a full list without it (the server's flag off): none
    assert m.dormant == {}


def test_one_wake_per_window_and_the_answers(nodes):
    m = nodes("alice")
    m.dormant = {DORMANT["instance_id"]: dict(DORMANT)}
    until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 300))
    calls = _answers(m, [{"state": "waking", "until": until}])
    assert m.wake_now(DORMANT["aid"]) == ("waking", None)
    assert m.wake(DORMANT["aid"]) is None and calls == [f"/meshes/{MMESH}/peers/{DORMANT['instance_id']}/wake"]
    assert m.wake(DORMANT["aid"]) is None and len(calls) == 1   # within its window: never asked again
    assert m.wake_now(DORMANT["aid"])[0] == "waking"
    assert [e for e in m.host.ev("mesh_wake") if e["outcome"] == "waking"]


def test_a_refusal_holds_and_is_returned(nodes):
    m = nodes("alice")
    m.dormant = {DORMANT["instance_id"]: dict(DORMANT)}
    calls = _answers(m, [_refused("paused")])
    assert m.wake(DORMANT["aid"]) == ("failed", "paused")
    assert m.wake_now(DORMANT["aid"])[0] == "failed" and m.wake_now(DORMANT["aid"])[2] == "paused"
    assert m.wake(DORMANT["aid"]) is None and len(calls) == 1   # not asked again while refused


def test_awake_and_unknown_say_nothing(nodes):
    m = nodes("alice")
    m.dormant = {DORMANT["instance_id"]: dict(DORMANT)}
    nf = mipc.MeshError("peer_not_found", "no")
    nf.status, nf.details = 404, {}
    calls = _answers(m, [{"state": "awake"}, nf])
    assert m.wake(DORMANT["aid"]) == ("none", "awake")
    m.wake_state.clear()
    assert m.wake(DORMANT["aid"]) == ("none", "peer_not_found") and len(calls) == 2
    assert m.wake_now(DORMANT["aid"]) is None                  # held quiet: an ordinary queued message for a while


def test_only_a_wakeable_cell_is_woken(nodes):
    m = nodes("alice")
    calls = _answers(m, [])
    assert m.wake_now("I" + "z" * 43) is None and m.wake("I" + "z" * 43) is None and calls == []
    iid = "ins_" + "f" * 32
    m.peers[iid] = {"instance_id": iid, "aid": "I" + "f" * 43, "mesh_id": MMESH, "name": "carol", "candidates": []}
    assert m.wake_now("I" + "f" * 43) is None                # a live record without `wakeable`
    m.peers[iid]["wakeable"] = True
    assert m.wake_now("I" + "f" * 43) == ("waking", None)


def test_an_asleep_cell_wakes_nobody(nodes):
    m = nodes("alice")
    m.dormant = {DORMANT["instance_id"]: dict(DORMANT)}
    calls = _answers(m, [{"state": "waking"}])
    m.asleep = True
    assert m.wake(DORMANT["aid"]) is None and calls == []


@pytest.mark.parametrize("v,ok", [("2026-12-01T10:00:00Z", True), ("2026-12-01T10:00:00.123+00:00", True),
                                  (1764583200, True), ("tomorrow", False), (True, False), (None, False)])
def test_until_is_read_or_defaulted(v, ok):
    assert (mipc._mesh_parse_until(v) is not None) == ok


def test_a_dormant_cell_is_addressable_on_the_host(tmp_path):
    """cell_aid falls back to the dormant list after the on-demand relay rows; its name gets a mirror row."""
    p, _said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there

    class M(_Mesh):
        def on_demand_aid(self, name):
            return None

        def on_demand_names(self):
            return set()

        def dormant_aid(self, name):
            return "I" + "d" * 43 if name == "bot" else None

        def dormant_names(self):
            return {"bot"}
    p.mesh = M()
    assert p.cell_aid("bot") == "I" + "d" * 43 and p.cell_aid("eve") is None
    src = pathlib.Path(ipc.__file__).read_text()
    assert 'dn = getattr(getattr(self, "mesh", None), "dormant_names", None)' in src   # the mirror rows include them


# ---- #2562 review B1: on a real proxy, a dormant cell is addressable and a message to it queues and wakes ----------
def _real(tmp_path, pol="open", dormant=True, live=None):
    """A real Proxy with a MeshMode that isn't started (no registry): the real dormant_aid / policy_covers /
    grants_identity, and the real host checks (offline_flow, want_mirror, _send_out)."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    m = object.__new__(ipc.MeshMode)
    m.lock, m.peers, m.host, m.mesh_id, m.iid = threading.RLock(), {}, p, MESH, "ins_" + "a" * 32
    m.ident = types.SimpleNamespace(aid="I" + "a" * 43)
    m.traffic_policy = lambda: pol
    m.grants_on = lambda: False
    m.token_claims = {"mbr": "mbr_a"}
    m.link_tokens, m.wake_state, m.stopped, m.asleep = {}, {}, False, False
    m.delivery = lambda local=True: {"ttl_s": 900, "offline": "drop", "queue_max": 20, "overflow": "drop_newest"}
    m.mesh_label = lambda: "lab"
    asked = []
    m.wake = lambda aid: asked.append(aid)
    m.dormant = {DORMANT["instance_id"]: dict(DORMANT)} if dormant else {}
    if live:
        m.peers[live["instance_id"]] = live
    p.mesh = m
    return p, m, said, asked


@pytest.mark.parametrize("pol", ["open", "own"])
def test_a_dormant_cell_is_addressable_and_a_message_queues_and_wakes_it(tmp_path, pol):
    p, m, said, asked = _real(tmp_path, pol)
    assert m.dormant_aid("bot") == DORMANT["aid"] and p.cell_aid("bot") == DORMANT["aid"]
    assert p.offline_flow("bot") == "direct" and p.want_mirror("bot")
    p._send_out("bot", "hi", "M1")
    assert [x["mid"] for x in p.queues.get("bot") or []] == ["M1"], said
    assert any("is asleep, so this cell's a4sx keeps your message" in t for _n, t in said)
    assert wait_for(lambda: asked == [DORMANT["aid"]], timeout=3)


def test_a_closed_mesh_never_addresses_a_dormant_cell(tmp_path):
    p, m, said, asked = _real(tmp_path, "closed")
    assert p.cell_aid("bot") is None                     # #2562 nit: both, not either
    assert not p.want_mirror("bot") and p.offline_flow("bot") is None


def test_grants_mode_knows_a_dormant_cell(tmp_path):
    p, m, said, asked = _real(tmp_path)
    assert m.grants_identity(DORMANT["aid"]) == (MESH, DORMANT["instance_id"], None)   # then grants_check decides


def test_a_live_cell_keeps_its_name(tmp_path):
    """B2: names are unique per member, not per mesh: another member's dormant «bot» never takes a live «bot»'s."""
    live = {"instance_id": "ins_" + "c" * 32, "aid": "I" + "c" * 43, "mesh_id": MESH, "name": "bot",
            "candidates": []}
    p, m, said, asked = _real(tmp_path, live=live)
    assert m.dormant_aid("bot") is None and "bot" not in m.dormant_names()


def test_while_this_cell_sleeps_nothing_says_waking(tmp_path):
    """S1."""
    p, m, said, asked = _real(tmp_path)
    m.asleep = True
    assert ipc.MeshMode.wake_now(m, DORMANT["aid"]) is None


@pytest.mark.parametrize("bad", [dict(DORMANT, instance_id="ins_../../x"), dict(DORMANT, aid="not-an-aid"),
                                 dict(DORMANT, instance_id="ins_" + "a" * 32), dict(DORMANT, name="Bad Name"),
                                 dict(DORMANT, wakeable=False)])
def test_a_dormant_row_is_checked_like_a_record(tmp_path, bad):
    """S6: the instance id goes into a URL path; never ourselves."""
    p, m, said, asked = _real(tmp_path)
    assert not ipc.MeshMode._dormant_ok(m, bad) and ipc.MeshMode._dormant_ok(m, dict(DORMANT))


def test_when_no_wake_comes_the_waiting_messages_lose_the_mark_and_a_refusal_is_told_to_each(tmp_path):
    """S2/S3: every message waiting on the wake: W2 once each; their expiry then says the ordinary text."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(wake_now=("waking", None), wake=None)
    for i in range(3):
        p.queue_offline("bob", BOB, f"m{i}", f"M{i}")
    assert all(x["wake"] for x in p.queues["bob"])
    p.mesh._wake = ("failed", "off")
    said.clear()
    p._wake_for("bob", BOB, "M0", "12:00")
    told = [t for _n, t in said if "can't be woken right now (its waking is off)" in t]
    assert len(told) == 3 and {ipc.marker(f"M{i}") for i in range(3)} == {t.rsplit("[a4sx msg ", 1)[1][:-1] for t in told}
    assert not any(x["wake"] for x in p.queues["bob"])
    p.queues["bob"][0]["exp"] = time.time() * 1000 - 1
    p.queue_tick()
    assert "didn't come back within" in said[-1][1]                    # not "was asked to wake up"


def test_an_awake_or_failed_answer_is_held_and_until_is_clamped(nodes):
    """S4/S5."""
    m = nodes("alice")
    m.dormant = {DORMANT["instance_id"]: dict(DORMANT)}
    calls = _answers(m, [{"state": "awake"}])
    assert m.wake(DORMANT["aid"]) == ("none", "awake")
    assert m.wake_now(DORMANT["aid"]) is None and m.wake(DORMANT["aid"]) is None and len(calls) == 1
    m.wake_state.clear()
    _answers(m, [{"state": "waking", "until": time.time() + 10 ** 7}])
    m.wake(DORMANT["aid"])
    assert m.wake_state[DORMANT["instance_id"]][1] <= time.time() + 3600


# ---- #2562 review leftovers (N1, N2, N4) ---------------------------------------------------------------------------
def _woken(said, mid):
    return [t for _n, t in said if "can't be woken right now" in t and ipc.marker(mid) in t]


def _refused_while_queued(p, wake_reply):
    """Just after M1 is in the queue: another message's wake comes back (`wake_reply`)."""
    p.mesh = _Mesh(wake_now=("waking", None), wake=wake_reply)
    real = p.outcome

    def outcome(*a, **k):
        real(*a, **k)
        if a[3] == "M1" and a[4] == "queued":
            p._wake_for("bob", BOB, "M0", "12:00")
    p.outcome = outcome


def test_a_refusal_while_the_message_is_queued_is_said_once_in_its_answer(tmp_path):
    """N1, #2578 B1: the refusal came back after the message was queued and before its answer: _wake_for leaves it to
    the answer, which says it; told once."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    _refused_while_queued(p, ("failed", "daily_cap"))
    p.queue_offline("bob", BOB, "hello", "M1")
    told = _woken(said, "M1")
    assert len(told) == 1 and "its wakes for today are used up" in told[0]
    assert said[-1][1] == told[0] and p.queues["bob"][0].get("wake") is False


def test_a_refusal_just_after_the_answer_is_told_once_after_it(tmp_path):
    """#2578 B1: between the answer ("asked to wake") and handing the message over to _wake_for: told once, after."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(wake_now=("waking", None), wake=("failed", "paused"))
    real = p._tell
    fired = []

    def tell(target, mid, text, **k):
        real(target, mid, text, **k)
        if mid == "M1" and not fired:
            fired.append(1)
            p._wake_for("bob", BOB, "M0", "12:00")
    p._tell = tell
    p.queue_offline("bob", BOB, "hello", "M1")
    m1 = [t for _n, t in said if ipc.marker("M1") in t]
    assert "can't be woken" not in m1[0] and len(_woken(said, "M1")) == 1 and m1[-1] == _woken(said, "M1")[0]
    assert p.queues["bob"][0].get("wake") is False


def test_no_wake_coming_while_queued_is_the_ordinary_queued(tmp_path):
    """#2578 S1: the registry says it runs (or errs) while the message is queued: no "asked to wake" said or kept."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    _refused_while_queued(p, ("none", "awake"))
    p.queue_offline("bob", BOB, "hello", "M1")
    assert "«bob» isn't connected to this cell right now" in said[-1][1] and p.queues["bob"][0].get("wake") is False


def test_a_wake_long_ago_is_not_this_messages(tmp_path):
    """The kept outcome is only for the marks of its own window."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(wake_now=("waking", None), wake=None)
    p.wake_outcome[BOB] = ("failed", "off", time.time() - 600, time.time() - 590)
    p.queue_offline("bob", BOB, "hello", "M1")
    assert _woken(said, "M1") == [] and p.queues["bob"][0]["wake"] is True


def test_a_later_refusal_keeps_an_earlier_windows_marks(tmp_path):
    """N2: a message whose wake went out in an earlier window keeps its "asked to wake"."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(wake_now=("waking", None), wake=None)
    p.queue_offline("bob", BOB, "old", "M0")
    p.queue_offline("bob", BOB, "new", "M1")
    p.queues["bob"][0]["wake_t"] = time.time() - 600          # its window was ten minutes ago
    p.mesh._wake = ("failed", "paused")
    said.clear()
    p._wake_for("bob", BOB, "M1", "12:00")
    assert p.queues["bob"][0]["wake"] is True and p.queues["bob"][1]["wake"] is False
    told = [t for _n, t in said if "can't be woken right now" in t]
    assert len(told) == 1 and ipc.marker("M1") in told[0]


def test_what_was_queued_while_asleep_asks_its_wake_on_resume(tmp_path):
    """N4: one wake per waiting queue, the messages marked."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(wake_now=None)                           # asleep: no wake asked, the plain "queued"
    p.queue_offline("bob", BOB, "a", "M1")
    p.queue_offline("bob", BOB, "b", "M2")
    assert "«bob» isn't connected to this cell right now" in said[0][1]
    assert not any(x.get("wake") for x in p.queues["bob"])
    p.mesh._now = ("waking", None)                          # awake again
    p.wake_waiting()
    assert wait_for(lambda: p.mesh.woken == [BOB], timeout=3)
    assert all(x["wake"] for x in p.queues["bob"])


def test_resume_asks_no_wake_for_a_cell_with_a_route(tmp_path):
    """#2578 S2: an online cell drains; it needs no wake."""
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(wake_now=None)
    p.queue_offline("bob", BOB, "a", "M1")
    p.by_name["bob"] = BOB
    p.mesh._now = ("waking", None)
    p.wake_waiting()
    time.sleep(0.2)
    assert p.mesh.woken == [] and not p.queues["bob"][0].get("wake")


def test_resume_asks_per_cell_id(tmp_path):
    """#2578 S3: a name whose messages are for two ids (it moved): one wake each, each message marked for its own."""
    other = "I" + "o" * 43
    p, said = _stub(tmp_path)
    p.harness_present = True   # signed on: its session is there
    p.mesh = _Mesh(wake_now=None)
    p.queue_offline("bob", BOB, "a", "M1")
    p.queue_offline("bob", other, "b", "M2")
    p.mesh._now = ("waking", None)
    p.wake_waiting()
    assert wait_for(lambda: sorted(p.mesh.woken) == sorted([BOB, other]), timeout=3)


def test_resume_asks_only_after_a_sleep(nodes):
    m = nodes("alice")
    calls = []
    m.host.wake_waiting = lambda: calls.append(1)
    m.resume_cmd()                                          # awake already: nothing waited on a sleep
    assert calls == []
    m.sleep_cmd()
    m.resume_cmd()
    assert calls == [1]
