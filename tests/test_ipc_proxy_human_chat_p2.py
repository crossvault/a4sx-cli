"""Chat lane P2 (v0.12.6 §34.19): the run mode and the receiving gate.

- §34.19.1 / §34.13: a cell takes part in chat WITHOUT --hold-for-approval (`run --human-chat` with the launcher's
  explicit, experimental opt-in A4SX_EXPERIMENTAL=humanchat); the `human_chat` capability; the cell's keys published
  at start, hold or no hold; chat never turns the hold on, and nothing changes with chat off.
- §34.19.6: the receiving checks of §26.6 applied to a sealed `msg` from a human cell, the own person's or ANOTHER
  person's (`in` / `in_named`, the unattended rule, the reply budget of §26.8, a local deny, preset mode), decided
  from the fresh peer view's `member_id` only, and addressed `me.person` / `person.«handle»`.
- §34.19.5 step 4 (S2): a `decision` from a human cell that isn't the cell's own person's is dropped `bad_frame`
  before the decision queue.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import tempfile
import sys
import threading
import time
import types

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import test_ipc_proxy_human_chat_c1 as c1  # noqa: E402
import test_ipc_proxy_grants_p2 as g2  # noqa: E402
from tests._ipc_proxy_threads import accept_polls_stopped, stop_person_hold  # noqa: E402

ipc = c1.ipc
g2_tmp = g2.short_tmp   # fixture: a short temp dir (unix socket paths)
cell = c1.cell   # fixture: cell A of the vectors, chat on, P's pin confirmed, no worker threads
MESH, HIID, P, A = c1.MESH, c1.HIID, c1.P, c1.A
Q = "mbr_quinn"
QIID = "ins_" + "e" * 32
CONV = "01M8WK6T009ERZYRVX594NK63E"


# --- the run mode: chat without the hold (§34.19.1) ------------------------------------------------------------------

@pytest.fixture
def short_tmp():
    d = tempfile.mkdtemp(prefix="a4-", dir="/tmp" if os.path.isdir("/tmp") else None)
    try:
        yield pathlib.Path(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _proxy(tmp_path, **extra):
    d = tmp_path / "px"
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    local = ipc.ensure_identity(str(d / "state" / "identity.json"), "chat", None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(local)
    (d / "run" / ipc.HRUN_MARKER).write_text("")
    conf = {"proxy_id": "p-chat", "agent": "chat", "state_dir": str(d / "state"), "config_dir": str(d / "cfg"),
            "runtime_dir": str(d / "run"), "links": [], "link_listen": str(d / "l.sock"), "flows": [], **extra}
    return ipc.Proxy(conf)


def _events(p, kind):
    f = pathlib.Path(p.state) / "proxy.log"
    import json
    return [json.loads(x) for x in f.read_text().splitlines() if json.loads(x)["ev"] == kind] if f.exists() else []


def test_chat_on_without_the_hold_runs_the_human_cell_client(short_tmp, monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    p = _proxy(short_tmp, human_chat=True)
    assert p.host_hold is None                                # chat never turns the hold on
    assert isinstance(p.human, ipc.HumanCellClient) and p.human.chat_on


@pytest.mark.parametrize("env,extra", [
    ("", {"human_chat": True}),             # run --human-chat without the launcher's opt-in: off, and said in the log
    ("humanchat", {}),                       # the opt-in without run --human-chat (an older launcher): off
    ("humancell,personhold", {}),            # the other switches don't turn chat on
])
def test_chat_off_runs_no_client_and_changes_nothing(short_tmp, monkeypatch, env, extra):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", env)
    p = _proxy(short_tmp, **extra)
    assert p.human is None and p.host_hold is None
    assert p.chat_mirror() is False
    assert bool(_events(p, "human_chat_off")) is bool(extra)


def test_with_the_hold_and_chat_the_client_does_both(short_tmp, monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humancell,humanchat")
    p = _proxy(short_tmp, human_chat=True, human_cell=True, person_hold=True)
    assert isinstance(p.host_hold, ipc.PersonHold) and isinstance(p.human, ipc.HumanCellClient) and p.human.chat_on


def test_the_hold_without_chat_keeps_h4_as_it_was(short_tmp, monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humancell")
    p = _proxy(short_tmp, human_cell=True, person_hold=True)
    assert isinstance(p.human, ipc.HumanCellClient) and p.human.chat_on is False


def test_run_takes_human_chat_without_the_hold_but_only_for_mesh_cells(tmp_path, capsys):
    argv = ["--agent", "c", "--island", "isl", "--harness-pid", str(os.getpid()), "--config-dir", str(tmp_path),
            "--runtime-dir", str(tmp_path), "--human-chat"]
    with pytest.raises(SystemExit):
        ipc.main_run(argv)
    err = capsys.readouterr().err
    assert "--human-chat is for mesh cells" in err and "--hold-for-approval" not in err


# --- the capability (§34.19.1, §34.13) --------------------------------------------------------------------------------

def test_the_capability_is_advertised_where_the_client_can_run(monkeypatch):
    assert (ipc.HC_CAP_HUMAN_CHAT, ipc.HC_CAP_HUMAN_CHAT_KINDS) == ("human_chat", "human_chat_kinds")
    linux = sys.platform.startswith("linux")
    assert ipc.mesh_capabilities()["human_chat"] is linux     # #2749 M2: where the pin socket runs, as person_hold
    monkeypatch.setattr(ipc.sys, "platform", "darwin")
    assert ipc.mesh_capabilities()["human_chat"] is False and ipc.mesh_capabilities()["person_hold"] is False
    monkeypatch.undo()
    monkeypatch.setattr(ipc, "_HC_CRYPTO", [])
    monkeypatch.setattr(ipc, "HumanCellCrypto", lambda: (_ for _ in ()).throw(ImportError("no cryptography")))
    assert ipc.mesh_capabilities()["human_chat"] is False     # no suite primitives: no chat
    monkeypatch.undo()
    monkeypatch.setattr(ipc, "HC_CHAT_READY", False)
    assert ipc.mesh_capabilities()["human_chat"] is False


# --- the keys at start, hold or no hold (§34.19.1) ---------------------------------------------------------------------

def test_the_keys_are_published_at_start_without_the_hold(cell):
    c = cell
    assert c.p.host_hold is None and c.fm.keys is None and not c.hs.keys_published
    c.hs.start()                                              # the worker's first round runs at once
    try:
        deadline = time.monotonic() + 10
        while c.fm.keys is None and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        c.hs.stop()
    assert c.hs.keys_published and c.p.of("human_keys_published")
    suites = [e["suite"] for e in c.fm.keys["suites"]]
    assert ipc.HC_PQK1 in suites                              # pqk1 at least (§34.15.1a)


# --- the launcher (§34.19.1: the explicit, experimental client opt-in) -------------------------------------------------

from tests.test_cli_mesh_cell_first import amdx, host, reg, MESH as CF_MESH, _store_cell  # noqa: E402,F401


def _launch_argv(host, monkeypatch, caps=None, hold=False):
    key = _store_cell()
    found = amdx._mesh_find_cell("reviewer", None)
    path = str(pathlib.Path(ipc.__file__))
    amdx._mesh_proxy_supports(path)
    if caps is not None:
        monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {**amdx._MESH_PROXY_CAPS[path], **caps})
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": CF_MESH, "registry": "https://r.example",
                    "cell": found}, "cfg": None, "name": "reviewer", "proxy_path": path, "harness": "claude-code",
           "person_hold": hold}
    ns = types.SimpleNamespace(agent_host_fd=None)
    pre["human_chat"] = amdx._ipc_human_chat(ns, pre["mesh"], None, pre["harness"])   # as _ipc_preflight sets it
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], None, {})
    for fd in fds:
        os.close(fd)
    return argv


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the launch fixtures are POSIX")
def test_the_launcher_passes_human_chat_without_the_hold(host, monkeypatch, capsys):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    argv = _launch_argv(host, monkeypatch)
    assert "--human-chat" in argv and "--hold-for-approval" not in argv and "--human-cell" not in argv
    assert "starts without chat" not in capsys.readouterr().err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the launch fixtures are POSIX")
def test_the_launcher_without_the_opt_in_passes_nothing(host, monkeypatch, capsys):
    monkeypatch.delenv("A4SX_EXPERIMENTAL", raising=False)
    argv = _launch_argv(host, monkeypatch)
    assert "--human-chat" not in argv and "--hold-for-approval" not in argv
    assert "humanchat" not in capsys.readouterr().err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the launch fixtures are POSIX")
def test_a_proxy_that_cant_chat_starts_without_chat_and_says_so(host, monkeypatch, capsys):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    argv = _launch_argv(host, monkeypatch, caps={"human_chat": False})   # a Python proxy without cryptography 50+
    assert "--human-chat" not in argv
    assert amdx.IPC_TEXT_HUMAN_CHAT_OFF_CRYPTO in capsys.readouterr().err


# --- the receiving gate (§34.19.6 on §26.6, §26.7, §26.8) -------------------------------------------------------------

def _other(c, handle="quinn", member=Q):
    c.fm.humans[QIID] = {"instance_id": QIID, "kind": "human", "member_id": member, "name": "Quinn (person)",
                         **({"person": "person:" + handle} if handle else {})}


def _rules(c, bits, attended=None, who=QIID):
    c.fm.rules = {"peers": {who[4:]: bits}, **({"attended": attended} if attended is not None else {})}


def _attended(c):
    c.fm.launch_mode = {"permission_bypass": False, "auto_allow_ipc": False}


def _unattended(c):
    c.fm.launch_mode = {"permission_bypass": True, "auto_allow_ipc": False}


def _new(**kw):
    return {"v": 1, "t": "msg", "text": "hi", "conv": CONV, "ts": c1.NOW, **kw}


@pytest.fixture
def gate(cell):
    c = cell
    c.fm.convs = ipc.MeshConvs()
    c.p.conf = {}
    _other(c)
    return c


def test_the_address_of_each_person():
    assert ipc.hc_chat_person_addr({"person": "person:quinn"}, own=False) == "person.quinn"
    assert ipc.hc_chat_person_addr({"person": "person:quinn"}, own=True) == "me.person"
    assert ipc.hc_chat_person_addr({"person": "person:me"}, own=False) == "person.me" != ipc.HC_CHAT_ADDR
    for bad in ({}, {"person": "person:"}, {"person": "person:a b"}, {"person": 7}, None):
        assert ipc.hc_chat_person_addr(bad, own=False) is None


def test_own_or_another_person_comes_from_the_fresh_view_only(gate):
    c = gate
    assert c.hs.chat_peer(HIID)[1] is True and c.hs.chat_peer(QIID)[1] is False
    _other(c, member=P)                                       # another human cell of the SAME member: own
    assert c.hs.chat_peer(QIID)[1] is True
    del c.fm.humans[QIID]
    assert c.hs.chat_peer(QIID) == (None, False)
    assert c.hs.chat_peer_refusal(QIID, _new()) == "out_of_reach"   # not in the view: never taken (SF8)


def test_preset_mode_takes_the_own_person_and_keeps_other_people_out(gate):
    c = gate
    c.fm.rules = None                                         # preset mode
    assert c.hs.chat_peer_refusal(HIID, _new()) is None
    assert c.hs.chat_peer_refusal(QIID, _new()) == "not_granted"   # §34.1 reach: the §33.5 pin
    assert c.hs.chat_peer_allowed(HIID, _new()) and not c.hs.chat_peer_allowed(QIID, _new())


G = ipc
MATRIX = [
    # (who, bits, launch, attended, want): a new message, grants mode
    ("own", G.GRANT_IN, "attended", None, None),
    ("own", G.GRANT_IN, "unattended", None, None),               # §26.7: never within one member
    ("own", 0, "attended", None, "not_granted"),
    ("other", G.GRANT_IN, "attended", True, None),               # attended by its launch and the registry
    ("other", G.GRANT_IN, "unattended", True, "unattended"),     # the unattended rule: only `in_named` counts
    ("other", G.GRANT_IN, "attended", None, "unattended"),       # the registry doesn't say attended: same
    ("other", G.GRANT_IN | G.GRANT_IN_NAMED, "unattended", None, None),
    ("other", G.GRANT_OUT, "attended", True, "not_granted"),     # the person's own consent (out) opens nothing in
    ("other", G.GRANT_REPLY_FROM, "attended", True, "not_granted"),
    ("other", 0, "attended", True, "not_granted"),
]


@pytest.mark.parametrize("who,bits,launch,attended,want", MATRIX)
def test_a_new_message_needs_in_or_in_named(gate, who, bits, launch, attended, want):
    c = gate
    iid = HIID if who == "own" else QIID
    _rules(c, bits, attended, who=iid)
    (_attended if launch == "attended" else _unattended)(c)
    assert c.hs.chat_peer_refusal(iid, _new(), consume=True) == want
    assert ((((MESH, iid), CONV) in c.fm.convs.received)) is (want is None)   # only a taken message opens a conv


def test_grants_mode_without_rules_refuses_everyone(gate):
    c = gate
    c.fm.rules = None
    c.fm.grants_on = lambda: True
    assert c.hs.chat_peer_refusal(HIID, _new()) == "rules_unavailable"
    assert c.hs.chat_peer_refusal(QIID, _new()) == "rules_unavailable"


def test_a_reply_needs_a_conversation_this_cell_started_and_budget(gate):
    c = gate
    _attended(c)
    _rules(c, G.GRANT_REPLY_FROM, True)
    assert c.hs.chat_peer_refusal(QIID, _new(reply=True), consume=True) == "reply_closed"   # none started
    conv = c.fm.convs.start((MESH, QIID))                    # this cell wrote to person.quinn
    assert c.hs.chat_peer_refusal(QIID, _new(reply=True, conv=CONV), consume=True) == "reply_closed"   # another conv
    for _ in range(20):                                       # §26.8: 20 replies per conversation
        assert c.hs.chat_peer_refusal(QIID, _new(reply=True, conv=conv), consume=True) is None
    assert c.hs.chat_peer_refusal(QIID, _new(reply=True, conv=conv), consume=True) == "reply_closed"


def test_a_reply_from_another_person_to_an_unattended_cell_needs_reply_from_named(gate):
    c = gate
    _unattended(c)
    _rules(c, G.GRANT_REPLY_FROM)
    conv = c.fm.convs.start((MESH, QIID))
    assert c.hs.chat_peer_refusal(QIID, _new(reply=True, conv=conv)) == "unattended"
    _rules(c, G.GRANT_REPLY_FROM | G.GRANT_REPLY_FROM_NAMED)
    assert c.hs.chat_peer_refusal(QIID, _new(reply=True, conv=conv)) is None


def test_a_pair_with_message_both_ways_counts_no_conversation(gate):
    c = gate
    _attended(c)
    _rules(c, G.GRANT_IN | G.GRANT_OUT, True)
    for _ in range(25):
        assert c.hs.chat_peer_refusal(QIID, _new(reply=True), consume=True) is None


def test_a_local_deny_wins_and_names_the_persons_address(gate):
    c = gate
    _attended(c)
    c.fm.rules = {"peers": {QIID[4:]: G.GRANT_IN | G.GRANT_IN_NAMED, HIID[4:]: G.GRANT_IN}, "attended": True}
    seen = []
    c.p.aid, c.p.agent = "aid-a", "a"
    c.p.flows = types.SimpleNamespace(denied=lambda src, dst: seen.append(src) or src[1] == "person.quinn")
    assert c.hs.chat_peer_refusal(QIID, _new()) == "local_deny"
    assert c.hs.chat_peer_refusal(HIID, _new()) is None and seen[-1] == (HIID, "me.person")


def test_another_person_without_a_handle_is_never_taken(gate):
    c = gate
    _other(c, handle=None)
    _rules(c, G.GRANT_IN | G.GRANT_IN_NAMED, True)
    assert c.hs.chat_peer_refusal(QIID, _new()) == "person_unknown"   # v0.12.7 SF8 (new)


def test_a_browser_cell_runs_no_agent(gate):
    c = gate
    c.p.conf = {"harness": "browser"}
    assert c.hs.chat_peer_refusal(HIID, _new()) == "not_an_agent"
    assert c.hs.chat_peer_refusal(QIID, _new()) == "not_an_agent"
    assert c.hs.chat_peer_refusal("ins_" + "9" * 32, _new()) == "out_of_reach"   # SF8: identity first
    _other(c, handle=None)
    assert c.hs.chat_peer_refusal(QIID, _new()) == "person_unknown"
    _other(c)
    c.fm.rules = None
    c.fm.grants_on = lambda: True
    assert c.hs.chat_peer_refusal(QIID, _new()) == "not_an_agent"           # before every policy reason (N3)
    assert c.hs.chat_refusal(_new(), consume=False) == "not_an_agent"


@pytest.mark.parametrize("bits,launch,reply", [
    (G.GRANT_IN, "attended", False), (G.GRANT_IN, "unattended", False), (0, "attended", False),
    (G.GRANT_REPLY_FROM, "attended", True), (G.GRANT_IN | G.GRANT_OUT, "attended", True), (None, "attended", False),
])
def test_for_the_own_person_the_gate_agrees_with_the_c1_intakes_check(gate, bits, launch, reply):
    """The own person's line goes through the one gate: the C1 intake's chat_refusal delegates to it."""
    c = gate
    if bits is None:
        c.fm.rules = None
    else:
        _rules(c, bits, who=HIID)
    (_attended if launch == "attended" else _unattended)(c)
    if reply:
        conv = c.fm.convs.start((MESH, HIID))
        body = _new(reply=True, conv=conv)
    else:
        body = _new()
    assert c.hs.chat_peer_refusal(HIID, body) == c.hs.chat_refusal(body, consume=False)


# --- S2: a decision only from the cell's own person (§34.19.5 step 4) ---------------------------------------------------

DECISION = {"v": 2, "t": "decision", "presence": {"pad": ""}}


def test_the_own_persons_decision_goes_to_the_decision_queue(gate):
    c = gate
    c.hs.on_notice({"t": "sealed", "from_instance": HIID, "frame": c1.dev_frame("f1", DECISION)})
    hs = c.hs
    while hs.intake_q:                                         # the opener only: the decision stays queued
        frm, fr, dev = hs.intake_q.popleft()
        hs.intake_n[dev] -= 1
        hs.open_and_dispatch(frm, fr)
    assert not hs.decisions.empty() and "bad_frame" not in c1.refused(c)


def test_another_persons_decision_is_never_queued(gate):
    """S2 and #2749 N1, real frames, no stub: a frame relayed from another person's human cell is dropped before
    opening (`sender`, no chat with other people until C5), so no decision of theirs reaches the decision queue."""
    c = gate
    c1.send(c, c1.dev_frame("f1", DECISION), frm=QIID)
    c1.send(c, c1.dev_frame("f2", c1.msg("from quinn")), frm=QIID)
    assert c1.refused(c) == ["sender", "sender"] and c.hs.decisions.empty() and c.p.delivered == []


def test_s2_at_dispatch_a_foreign_decision_is_bad_frame(gate, monkeypatch):
    """The dispatch's own S2 check, for when C5 opens other people's frames (here the opener is stubbed)."""
    c = gate
    fr = {**c1.V["PQ-17"]["frame"], "from_iid": QIID}
    raw = ipc.hc_pad_step(DECISION, ipc.hc_frame_suite(fr))
    monkeypatch.setattr(c.hs, "open_device_frame", lambda f, fr_: (__import__("json").loads(raw), raw, {}, {}))
    c.hs.open_and_dispatch(QIID, fr)
    assert c.hs.decisions.empty() and c1.refused(c)[-1] == "bad_frame"


def test_n1_a_chat_line_from_another_person_is_refused_sender(gate):
    c = gate
    _rules(c, G.GRANT_IN | G.GRANT_IN_NAMED, True)              # even where the rules would let it in
    c.hs.on_device_msg({"t": "msg", "frm": QIID, "dev": "dq", "msg_id": "m1", "exp": c1.NOW + 600, "body": _new(),
                        "own": False, "authority": False, "label": ""})
    assert [e["reason"] for e in c.p.of("chat_refused")] == ["sender"] and c.p.delivered == []


# --- a chat-only cell's terminal socket: the pin ops only -----------------------------------------------

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the terminal socket is Linux only (as the hold)")


def _ask(path, req):
    import json
    import socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(path)
        s.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            d = s.recv(65536)
            if not d:
                break
            buf += d
    return json.loads(buf.split(b"\n", 1)[0])


@pytest.fixture
def chat_only(short_tmp, monkeypatch):
    """A real Proxy started with chat and WITHOUT the hold, its client on cell A of the vectors (P's PQ-12 chain, not
    pinned yet), its pin socket listening and published in the cell's key dir."""
    import hashlib
    import json
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    monkeypatch.setenv(ipc.HC_MDS_ALLOW_TEST_ENV, "1")
    mds = short_tmp / "snapshot.json"
    mds.write_text(json.dumps(c1.V["mds"]))
    monkeypatch.setattr(ipc, "HC_MDS_SHA256", hashlib.sha256(mds.read_bytes()).hexdigest())
    p = _proxy(short_tmp, human_chat=True, human_key_origin=c1.KOH, human_mds=str(mds))
    assert p.host_hold is None and isinstance(p.pin_ctl, ipc.HcPinControl)
    kd = short_tmp / "keys"
    kd.mkdir(mode=0o700)
    p.human._mesh = c1.ChatMesh(kd)
    accept_polls_stopped(p.pin_ctl).start()   # a test calls expire_all() itself; the loop must still see `stopped`
    p.pin_ctl.publish(str(kd))
    yield types.SimpleNamespace(p=p, kd=kd, sock=p.pin_ctl.sock_path)
    p.pin_ctl.expire_all()
    left = stop_person_hold(p.pin_ctl)
    assert not left, f"pin socket loop still running: {[t.name for t in left]}"


def _target(c):
    return {"label": "chatcell", "key_dir": str(c.kd), "proxy_pid": os.getpid()}


def _cli(monkeypatch, c):
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: True)
    monkeypatch.setattr(amdx, "_cell_cmd_target", lambda name: _target(c))


@linux
def test_a_chat_only_cells_pin_flow_end_to_end_through_a4sx_mesh_me_pin(chat_only, monkeypatch, capsys):
    c = chat_only
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    assert amdx._hold_sock(_target(c)) == c.sock                  # found the same way as the hold socket
    hs, typed = c.p.human, []

    def person_types(_prompt):                                    # what the person reads in the You tab
        pin = hs.pins().pin(MESH, P)
        h, spk, sepk, _ko = hs.challenge["root"]
        _F, words = hs.words({"root_suite": pin.get("root_suite"), "root_sign_pk": spk, "root_seal_pk": sepk})
        typed.append(words)
        return " ".join(words)

    monkeypatch.setattr("builtins.input", person_types)
    _cli(monkeypatch, c)
    assert amdx.cmd_mesh_me_pin(types.SimpleNamespace(action="pin", cell="chatcell")) == 0
    assert typed and hs.pins().pin(MESH, P)["confirmed"] is True
    assert amdx.ME_PIN_TEXT_OK.format(cell="chatcell") in capsys.readouterr().out
    assert amdx.cmd_mesh_me_pin(types.SimpleNamespace(action="fingerprint", cell="chatcell", full=False)) == 0
    assert " ".join(typed[0]) in capsys.readouterr().out
    words = _ask(c.sock, {"op": "cell_words"})                    # `a4sx mesh me cells`
    assert words["ok"] and len(words["words8"]) == 8 and words["instance_id"] == A["instance_id"]
    assert amdx.cmd_mesh_me_pin(types.SimpleNamespace(action="forget-pin", cell="chatcell", allow_legacy_suite=False)) \
        == 0 and hs.pins().pin(MESH, P) is None


@linux
@pytest.mark.parametrize("req", [{"op": "list"}, {"op": "show", "id": "h_" + "0" * 16},
                                 {"op": "deliver", "id": "h_" + "0" * 16}, {"op": "decline", "id": "h_" + "0" * 16}])
def test_held_ops_are_refused_on_a_chat_only_cell(chat_only, monkeypatch, req):
    c = chat_only
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    got = _ask(c.sock, req)
    assert got["ok"] is False and got["err"] == "not_holding" and "held" not in got
    assert _ask(c.sock, {"op": "ping"})["ok"] is True


@linux
def test_a4sx_mesh_held_says_the_cell_doesnt_hold(chat_only, monkeypatch):
    c = chat_only
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    _cli(monkeypatch, c)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_held(types.SimpleNamespace(action="list", n=None, cell="chatcell"))
    assert str(e.value) == f"{amdx.PROG}: " + amdx.HOLD_TEXT_NOT_HOLDING.format(cell="chatcell")


@linux
def test_the_real_caller_check_refuses_an_agent_process(chat_only):
    """Unstubbed: this test runs below the proxy's parent (its anchor), as the agent's tools run below the harness;
    nothing is read or answered but the refusal."""
    c = chat_only
    for req in ({"op": "pin_check"}, {"op": "forget_pin"}, {"op": "cell_words"}, {"op": "list"}):
        assert _ask_refused(c.sock, req) == {"ok": False, "err": "from_cell"}   # refused before the request is read
    assert c.p.human.pins().pin(MESH, P) is None


def _ask_refused(path, req):
    """#2875: _ask for a caller the socket refuses. The proxy answers the refusal and closes WITHOUT reading the
    request, so under load our sendall can meet the closed end (BrokenPipeError / ConnectionResetError). That is
    the refusal itself, not a test error: the refusal line was written before the close, so it is still read from
    our end. Returns the line it answered, or None when it closed without one. A proxy that accepted the caller
    reads the request and answers it, so the send never fails and the answer is not the refusal."""
    import json
    import socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(path)
        try:
            s.sendall((json.dumps(req) + "\n").encode())
        except (BrokenPipeError, ConnectionResetError):
            pass
        buf = b""
        while b"\n" not in buf:
            try:
                d = s.recv(65536)
            except ConnectionResetError:
                break
            if not d:
                break
            buf += d
    return json.loads(buf.split(b"\n", 1)[0]) if b"\n" in buf else None


@linux
@pytest.mark.parametrize("marker", ["A4SX_HARNESS", "A4SX_MESH_SESSION", "GROK_AGENT", "CODEX_THREAD_ID"])
def test_the_cells_markers_include_grok_and_codex(marker):
    import subprocess
    env = {k: v for k, v in os.environ.items() if k not in ("A4SX_HARNESS", "A4SX_MESH_SESSION", "GROK_AGENT",
                                                            "CODEX_THREAD_ID")}
    plain = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], env=env)
    marked = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], env={**env, marker: "1"})
    try:
        time.sleep(0.2)
        assert ipc._proc_environ_has(plain.pid, ipc.PERSON_HOLD_CELL_ENV) is False
        assert ipc._proc_environ_has(marked.pid, ipc.PERSON_HOLD_CELL_ENV) is True
    finally:
        for pr in (plain, marked):
            pr.kill()
            pr.wait()


def test_with_the_hold_there_is_one_socket_the_holds(short_tmp, monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humancell,humanchat")
    p = _proxy(short_tmp, human_chat=True, human_cell=True, person_hold=True)
    assert isinstance(p.host_hold, ipc.PersonHold) and p.pin_ctl is None


def test_chat_off_has_no_pin_socket(short_tmp, monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "")
    p = _proxy(short_tmp, human_chat=True)
    assert p.pin_ctl is None and not os.path.exists(os.path.join(p.rt, ipc.PERSON_HOLD_SOCK))


def test_the_approved_not_set_up_text_of_mesh_me_cells():
    """a chat-only cell has a pin socket too, so the text names both flags."""
    assert amdx.ME_CELLS_TEXT_NOT_ON == ("«{cell}» isn't set up for your You cell (it was started with neither "
                                         "--hold-for-approval nor --human-chat), so it has no words to compare.")


def test_the_approved_not_set_up_text_of_mesh_me_pin():
    """both ways a cell takes the pin, each with its own switches."""
    assert amdx.ME_PIN_TEXT_NOT_ON == (
        "«{cell}» isn't set up for your You cell: it was started with neither --hold-for-approval (with "
        "A4SX_EXPERIMENTAL=personhold,humancell) nor --human-chat (with A4SX_EXPERIMENTAL=humanchat).")


# --- #2749 review fixes ------------------------------------------------------------------------------------------------

def test_b1_the_keys_go_out_after_a_late_member_token(cell):
    """MeshMode mints the member token in its own thread: the client rounds quickly until it is there, so the keys
    don't wait a whole HC_RETRY_S round: the keys are there before one bare HC_RETRY_S round could have published
    them, and publish_keys was called once, only after the token appeared (the ordering is the point; the bound is
    the one round the fix removes)."""
    import threading
    c = cell
    c.fm.token = None
    seen = []
    publish = c.hs.publish_keys
    c.hs.publish_keys = lambda: seen.append(c.fm.token) or publish()
    at = []

    def token_arrives():
        at.append(time.monotonic())
        c.fm.token = "mt"

    c.hs.start()
    threading.Timer(3.0, token_arrives).start()   # well past a pre-fix proxy's only round at HC_RETRY_S
    t0 = time.monotonic()
    try:
        while c.fm.keys is None and time.monotonic() - t0 < 4 * ipc.HC_RETRY_S:
            time.sleep(0.02)
        done = time.monotonic()
    finally:
        c.hs.stop()
    assert c.hs.keys_published and c.fm.keys is not None
    assert seen == ["mt"]                                      # only once the token was there, and only once
    # the token lands at 3 s, so a proxy that only rounds every HC_RETRY_S would publish at ~15 s, 12 s after it:
    # this bound holds only with the fast rounds (checked against a stubbed old _wait_s, #2749 N1')
    assert done - at[0] < 4 * ipc.HC_KEYS_FAST_S
    assert ipc.HC_KEYS_FAST_S <= 1.0 < ipc.HC_RETRY_S          # the round that beats it (_wait_s)


def test_b1_the_first_member_token_wakes_the_human_cell_client(g2_tmp, monkeypatch):
    """Behaviour, through a real MeshMode (its registry call and token check faked): the FIRST token wakes the
    human-cell client so the keys go out at once (§34.19.1, SF7); a refresh doesn't."""
    q, m, _ = g2.grants_proxy(g2_tmp, {})
    woke = []
    q.human = types.SimpleNamespace(wake=lambda: woke.append(m.token))
    m.token, m.token_claims = None, None
    m._credcheck = lambda: None
    m.jwks = types.SimpleNamespace(set_url=lambda u: None, get=lambda: {})
    toks = iter(("t1", "t2"))
    m._call = lambda *a, **k: (200, {"member_token": next(toks), "jwks_url": m.reg.issuer + "/jwks"})
    claims = {"iss": m.reg.issuer, "sub": m.iid, "aud": m.mesh_id, "cnf": {"spki_s256": m.ident.s256},
              "exp": int(time.time()) + 600, "iat": int(time.time()), "mbr": "mbr_me"}
    monkeypatch.setattr(g2.ipc, "_jws_part", lambda tok, i: claims)   # g2 loads its own copy of the proxy
    m.mint()
    assert m.token == "t1" and woke == ["t1"]      # woken with the token already in place
    m.mint()
    assert m.token == "t2" and woke == ["t1"]      # a refresh wakes nobody


def test_b1_rounds_are_quick_only_without_a_token_and_only_for_a_while(cell):
    c = cell
    c.fm.token = None
    c.hs.started_at = time.monotonic()
    assert c.hs._wait_s() == ipc.HC_KEYS_FAST_S
    c.fm.token = "mt"
    assert c.hs._wait_s() == ipc.HC_RETRY_S
    c.fm.token, c.hs.started_at = None, time.monotonic() - ipc.HC_KEYS_FAST_FOR_S - 1
    assert c.hs._wait_s() == ipc.HC_RETRY_S


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the chat-only pin socket is Linux only")
@pytest.mark.parametrize("harness,auto_allow,fd,tier", [
    ("codex", None, None, None), ("browser", None, None, None), ("agy", None, None, None),   # no caller check yet
    ("claude-code", "--auto-allow-ipc-messages", None, None), ("claude-code", None, 7, None),   # the hold's own
    ("claude-code", None, None, "uid"),       # #2749 delta N2': the separate-user tier used to say nothing
])
def test_the_ambient_opt_in_starts_a_cell_that_cant_chat_without_chat(monkeypatch, capsys, harness, auto_allow, fd,
                                                                      tier):
    """The opt-in is one environment variable for EVERY cell, so a cell that
    can't chat starts without it and says so. A stray variable never stops an unrelated cell from starting."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    ns = types.SimpleNamespace(agent_host_fd=fd)
    mesh = {"cell": {"name": "c"}, **({"tier": tier} if tier else {})}
    assert amdx._ipc_human_chat(ns, mesh, auto_allow, harness) is False
    assert amdx.IPC_TEXT_HUMAN_CHAT_WHERE.format(harnesses="Claude Code or Grok Build") in capsys.readouterr().err


@pytest.mark.parametrize("caps,harness,want", [
    ({"human_chat": True, "human_chat_kinds": ["claude", "grok"]}, "claude-code", True),
    ({"human_chat": True, "human_chat_kinds": ["claude", "grok"]}, "grok", True),
    ({"human_chat": True, "human_chat_kinds": ["claude"]}, "grok", False),       # an older proxy: Claude only
    ({"human_chat": True, "human_chat_kinds": []}, "claude-code", False),
    ({"human_chat": True}, "claude-code", True),                                 # no kinds list: Claude at its word
    ({"human_chat": True}, "grok", False),
    ({"human_chat": False, "human_chat_kinds": ["claude"]}, "claude-code", False),
    ({}, "claude-code", False),
])
def test_s1_the_launcher_checks_the_proxys_chat_kinds(caps, harness, want):
    """#2749 S1 (§34.13): `human_chat_kinds` mirrors `person_hold_kinds`, so no CLI/proxy table drift."""
    assert amdx._human_chat_proxy_ok(caps, harness) is want


def test_s1_the_proxy_advertises_its_chat_kinds():
    caps = ipc.mesh_capabilities()
    want = list(ipc.HC_CHAT_KINDS) if sys.platform.startswith("linux") else []
    assert caps[ipc.HC_CAP_HUMAN_CHAT_KINDS] == want and ipc.HC_CHAT_KINDS == ipc.PERSON_HOLD_KINDS
    assert amdx._human_chat_proxy_ok(caps, "claude-code") is sys.platform.startswith("linux")


@pytest.mark.parametrize("extra,want", [
    (["--harness-kind", "codex", "--codex-sock", "/x/s"], "takes no agent host and no other harness"),
    (["--harness-kind", "browser"], "takes no agent host and no other harness"),
    (["--host-control-fd", "3"], "takes no agent host and no other harness"),
    ([], "--human-chat is for mesh cells"),                                       # past the harness checks
])
def test_s1_the_proxy_guards_human_chat_itself(tmp_path, capsys, extra, want):
    """SF10 is normative on the proxy: `run --human-chat` refuses what --hold-for-approval refuses."""
    argv = ["--agent", "cc", "--island", "isl", "--harness-pid", str(os.getpid()), "--config-dir", str(tmp_path),
            "--runtime-dir", str(tmp_path), "--human-chat", *extra]
    with pytest.raises(SystemExit):
        ipc.main_run(argv)
    assert want in capsys.readouterr().err


def test_s1_the_proxy_refuses_human_chat_off_linux(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(ipc.sys, "platform", "darwin")
    argv = ["--agent", "cc", "--island", "isl", "--harness-pid", str(os.getpid()), "--config-dir", str(tmp_path),
            "--runtime-dir", str(tmp_path), "--human-chat"]
    with pytest.raises(SystemExit):
        ipc.main_run(argv)
    assert "--human-chat runs on Linux only for now" in capsys.readouterr().err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the chat-only pin socket is Linux only")
@pytest.mark.parametrize("harness,env,mesh,want", [
    ("claude-code", "humanchat", {"cell": {}}, True), ("grok", "humanchat", {"cell": {}}, True),
    (None, "humanchat", {"cell": {}}, True), ("codex", "", {"cell": {}}, False),
    ("codex", "humanchat", None, False), ("claude-code", "humanchat", {}, False),
])
def test_m1_who_asks_for_chat(monkeypatch, harness, env, mesh, want):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", env)
    assert amdx._ipc_human_chat(types.SimpleNamespace(agent_host_fd=None), mesh, None, harness) is want


def test_m2_off_linux_the_launch_goes_on_without_chat_and_says_so(monkeypatch, capsys):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    monkeypatch.setattr(amdx.sys, "platform", "darwin")
    assert amdx._ipc_human_chat(types.SimpleNamespace(agent_host_fd=None), {"cell": {}}, None, "claude-code") is False
    monkeypatch.undo()
    err = capsys.readouterr().err
    assert amdx.IPC_TEXT_HUMAN_CHAT_LINUX in err and err.count("starts without chat") == 1


def test_the_approved_launcher_texts():
    # the note form naming every condition
    assert amdx.IPC_TEXT_HUMAN_CHAT_WHERE == (
        "note: chat with your You tab (A4SX_EXPERIMENTAL=humanchat) works for now only in a mesh cell (--cell NAME) "
        "running {harnesses}, without --auto-allow-ipc-messages, without an agent host and not in the separate-user "
        "tier. This cell starts without chat.")
    assert amdx.IPC_TEXT_HUMAN_CHAT_LINUX == ("note: chat with your You tab (A4SX_EXPERIMENTAL=humanchat) runs on "
                                             "Linux only for now. The cell starts without chat.")


@linux
def test_n4_an_unknown_op_is_a_bad_request(chat_only, monkeypatch):
    c = chat_only
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    for req in ({"op": "nope"}, {"op": "attach", "pid": 5}, {}):
        got = _ask(c.sock, req)
        assert got["ok"] is False and got["err"] == "bad_request"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX modes and links")
@pytest.mark.parametrize("how", ["mode", "link"])
def test_n6_the_cell_keys_are_read_only_from_a_private_file_of_ours(short_tmp, monkeypatch, how):
    import json
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    p = _proxy(short_tmp, human_chat=True)
    kd = short_tmp / "keys"
    kd.mkdir(mode=0o700)
    p.human._mesh = c1.ChatMesh(kd)
    real = short_tmp / "elsewhere.json"
    real.write_text(json.dumps({"v": 1, "suites": {}}))
    if how == "mode":
        (kd / ipc.HC_KEYS_FILE).write_text(real.read_text())
        os.chmod(kd / ipc.HC_KEYS_FILE, 0o644)
    else:
        os.chmod(real, 0o600)
        os.symlink(real, kd / ipc.HC_KEYS_FILE)
    with pytest.raises(ipc.HcRefused) as e:
        p.human.cell_keys()
    assert e.value.step == "keys_unreadable"
    assert os.path.islink(kd / ipc.HC_KEYS_FILE) is (how == "link")   # never replaced: devices pinned the keys
    p.pin_ctl.expire_all()


@linux
def test_n6_expire_all_leaves_a_hold_json_of_another_proxy(chat_only):
    import json
    c = chat_only
    hj = c.kd / "hold.json"
    assert json.loads(hj.read_text())["pid"] == os.getpid()
    hj.write_text(json.dumps({"v": 1, "pid": os.getpid() + 1, "sock": "/run/other/hold.sock"}))   # a newer proxy's
    c.p.pin_ctl.expire_all()
    assert hj.exists() and os.path.exists(c.sock)              # neither is ours to remove any more
    hj.write_text(json.dumps({"v": 1, "pid": os.getpid(), "sock": c.sock}))
    c.p.pin_ctl.expire_all()
    assert not hj.exists() and not os.path.exists(c.sock)


# --- v0.12.7 errata (#2748): SF8, SF9, SF11 ---------------------------------------------------------------

def test_sf8_rules_unavailable_before_a_local_deny(gate):
    c = gate
    c.fm.rules = None
    c.fm.grants_on = lambda: True
    c.p.aid, c.p.agent = "aid-a", "a"
    c.p.flows = types.SimpleNamespace(denied=lambda src, dst: True)
    assert c.hs.chat_peer_refusal(HIID, _new()) == "rules_unavailable"
    c.fm.grants_on = lambda: False
    assert c.hs.chat_peer_refusal(HIID, _new()) == "local_deny"             # preset mode: the deny still wins


@pytest.mark.parametrize("own", [True, False])
def test_sf9_chat_a_reply_on_a_both_way_pair_is_an_ordinary_message(gate, own):
    c = gate
    iid = HIID if own else QIID
    _attended(c)
    _rules(c, G.GRANT_IN | G.GRANT_IN_NAMED | G.GRANT_OUT, True, who=iid)   # no reply_from bit at all
    for conv in (CONV, "01M8WK6T009ERZYRVX594NK63F"):                       # no conversation this cell started
        assert c.hs.chat_peer_refusal(iid, _new(reply=True, conv=conv), consume=True) is None
    assert not c.fm.convs.started and not c.fm.convs.received              # uncounted, nothing noted
    _rules(c, G.GRANT_IN | G.GRANT_IN_NAMED, True, who=iid)                 # one way: the reply checks apply
    assert c.hs.chat_peer_refusal(iid, _new(reply=True), consume=True) == "not_granted"


def test_sf9_agent_links_a_reply_on_a_both_way_pair_is_an_ordinary_message(g2_tmp):
    q, m, _ = g2.grants_proxy(g2_tmp, {g2.PEER_HEX: g2.OUT | g2.IN | g2.IN_N}, attended=True, launch=g2.ATT)
    link = g2.FakeLink(g2.PEER_IID, g2.PEER_AID, "mbr_bob")
    assert g2.receive(q, link, g2.msg(link, conv="F" * 26, reply=True, mid="r-1")) == ["offline"]   # past every check
    assert not m.convs.started and not m.convs.received
    m.rules = g2.ipc.mesh_rules_ok(g2.rules({g2.PEER_HEX: g2.IN | g2.IN_N | g2.RFROM | g2.RFROM_N}, attended=True),
                                   g2.ME)
    link.sent.clear()                                                        # one way: a reply needs our conversation
    assert g2.receive(q, link, g2.msg(link, conv="F" * 26, reply=True, mid="r-2")) == ["reply_closed"]


def test_sf11_unattended_toward_another_person_stays_local(gate, monkeypatch):
    """The device learns only `refused` (an `ack` carries no reason); the reason is in this proxy's log only."""
    c = gate
    _other(c)
    _rules(c, G.GRANT_IN, True)
    _unattended(c)
    assert c.hs.chat_peer_refusal(QIID, _new()) == "unattended"
    monkeypatch.setattr(c.hs, "chat_peer_refusal", lambda *a, **k: "unattended")   # what C5's intake will hit
    c.hs.on_device_msg({"t": "msg", "frm": HIID, "dev": "d1", "msg_id": "m-u", "exp": c1.NOW + 600, "body": _new(),
                        "own": True, "authority": True, "label": ""})
    ack = c.hs.chat_acks[-1]
    assert ack["status"] == "refused" and b"unattended" not in ack["body"]   # the `ack` carries no reason
    assert [e["reason"] for e in c.p.of("chat_refused")] == ["unattended"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the launch fixtures are POSIX")
def test_the_reduced_isolation_caveat_of_a_chat_only_launch(host, monkeypatch, capsys):
    """Not the hold's caveat (a chat-only cell approves nothing): the agent could write lines as the cell and reach
    the pin socket by leaving its tree (§34.3's limit). ."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    argv = _launch_argv(host, monkeypatch)
    err = capsys.readouterr().err
    assert "--human-chat" in argv
    assert amdx.IPC_TEXT_HUMAN_CHAT_REDUCED.format(cell="reviewer") in err
    assert amdx.HOLD_TEXT_REDUCED.format(cell="reviewer") not in err        # it speaks of held messages
    assert amdx.HOLD_TEXT_REDUCED_NO_TIER.format(cell="reviewer") not in err
    assert amdx.IPC_TEXT_HUMAN_CHAT_REDUCED == (
        "Under reduced isolation your agent runs as you, so it could write chat lines to your You tab that look like "
        "«{cell}»'s own, and it could reach «{cell}»'s pin by leaving its process tree with a cleared environment. "
        "The person check protects against mistakes, not against the agent itself.")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the launch fixtures are POSIX")
def test_a_proxy_that_cant_chat_says_only_that(host, monkeypatch, capsys):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    _launch_argv(host, monkeypatch, caps={"human_chat": False})
    err = capsys.readouterr().err
    assert amdx.IPC_TEXT_HUMAN_CHAT_OFF_CRYPTO in err and "reduced isolation" not in err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the launch fixtures are POSIX")
def test_both_reduced_isolation_caveats_are_said_hold_first(host, monkeypatch, capsys):
    """A cell with the hold AND chat says both caveats — they name different risks and both
    hold — the hold's first, then chat's."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personhold,humancell,humanchat")
    argv = _launch_argv(host, monkeypatch, hold=True)
    err = capsys.readouterr().err
    assert "--hold-for-approval" in argv and "--human-chat" in argv
    hold_at = err.index(amdx.HOLD_TEXT_REDUCED.format(cell="reviewer"))
    chat_at = err.index(amdx.IPC_TEXT_HUMAN_CHAT_REDUCED.format(cell="reviewer"))
    assert hold_at < chat_at
