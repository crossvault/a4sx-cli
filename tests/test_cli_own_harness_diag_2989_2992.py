"""#2992: a text about THIS cell's own harness names that harness (or is neutral), and a peer can't make this cell blame
its own harness. #2989: `a4sx cell diagnose` shows a refusal's detail, and `a4sx mesh deliveries` says only what is
true when a cell's results have rotated."""
from __future__ import annotations

import json
import os
import time
import types

import pytest

from tests.test_cli_cell_diagnose import MESH, ME, PARSER, _log, _private, _snapshot, amdx, host  # noqa: F401
from tests.test_ipc_proxy_delivery_2130 import FakeLink, _stub, ipc

NID = "0123456789abcdef0123456789abcdef"
#: harness kind (the proxy's conf["harness"]; None: Claude Code) -> the name a person reads, None: the neutral text
KINDS = {None: "Claude Code", "claude": "Claude Code", "claude-stream": "Claude Code", "grok": "Grok Build",
         "codex": "Codex", "agy": "agy", "opencode": "OpenCode", "browser": None, "something-new": None}
NAMES = ("Claude", "Grok", "Codex", "agy", "OpenCode", "Gemini")
#: the texts as #2986 pinned them (unchanged for a Claude Code cell)
CLAUDE_NTS = ("a4sx couldn't confirm that it came from this cell's own Claude Code session (the process that wrote it "
              "isn't the one the cell started), so it didn't send it. Fix: quit Claude Code, start the cell again with "
              "`a4sx launch`, then send it again")
CLAUDE_UNREADABLE = ("this cell's a4sx couldn't read what Claude Code wrote (a message format it doesn't know, or text "
                     "that contains the cross-session message tag itself), so it didn't send it. Fix: run `a4sx "
                     "update` and restart the cell, then send it again without that tag in the text")
CLAUDE_UNCERTAIN = "handed to this cell's Claude Code, which didn't confirm it in time (it may be there)"


def _named(text, name):
    """`text` names exactly `name` (None: no harness at all)."""
    others = [n for n in NAMES if n not in (name or "")]
    return (name is None or name in text) and not any(n in text for n in others)


# ---- #2992 (1): the cell's own harness, by name ------------------------------------------------------------------------
@pytest.mark.parametrize("kind,name", KINDS.items())
def test_the_proxy_and_the_cli_name_each_harness_kind_alike(kind, name, amdx):  # noqa: F811
    assert ipc.own_harness_name({"harness": kind} if kind else {}) == name
    assert amdx._own_harness_name(kind or "claude") == name
    assert amdx._own_harness_name(None) is None   # no kind written (an older or the Go proxy): neutral


def test_the_claude_code_form_is_what_2986_pinned_and_the_go_table_holds():
    assert ipc.NOTICE_REASONS["not_this_session"] == CLAUDE_NTS
    assert ipc.NOTICE_REASONS["unreadable"] == CLAUDE_UNREADABLE
    for kind in (None, "claude", "claude-stream"):
        conf = {"harness": kind} if kind else {}
        assert ipc.own_notice_why("not_this_session", conf) == CLAUDE_NTS
        assert ipc.own_notice_why("unreadable", conf) == CLAUDE_UNREADABLE


@pytest.mark.parametrize("kind,name", KINDS.items())
def test_an_unreadable_send_names_this_cells_own_harness(kind, name):
    p, said = _stub(None)
    p.native_receipt = lambda *a, **k: None
    if kind:
        p.conf["harness"] = kind
    p.harness = lambda: {"pid": os.getpid(), "messagingSocketPath": "/nowhere"}
    p.from_harness("bob", {}, os.getpid(), json.dumps({"msgV": 1, "msg_id": NID, "type": "user",
                                                        "message": {"role": "user", "content": "no envelope"}}))
    text = said[-1][1]
    assert _named(text, name), text
    want = (ipc.OWN_NOTICE_TEXTS["unreadable"].format(harness=name) if name
            else ipc.OWN_NOTICE_TEXTS_NEUTRAL["unreadable"])
    assert want in text
    if name is None:
        assert "couldn't read what its agent wrote" in text


@pytest.mark.parametrize("kind,name", KINDS.items())
def test_a_send_from_another_process_names_this_cells_own_harness(kind, name):
    p, said = _stub(None)
    p.native_receipt = lambda *a, **k: None
    if kind:
        p.conf["harness"] = kind
    texts = []
    p.sender_notice = lambda target, nid, text, *a, **k: texts.append(text) or True
    p.harness = lambda: {"pid": 2 ** 22 + 12345, "messagingSocketPath": "/nowhere"}   # not our ancestor
    p.from_harness("bob", {}, os.getpid(), json.dumps({"msgV": 1, "msg_id": NID, "type": "user",
                                                        "message": {"role": "user", "content": "x"}}))
    assert texts and _named(texts[-1], name), texts
    assert (f"this cell's own {name} session" if name else "this cell's own agent session") in texts[-1]
    assert (f"quit {name}," if name else "quit this cell's agent,") in texts[-1]


@pytest.mark.parametrize("kind,name", KINDS.items())
def test_the_uncertain_handover_label_names_this_cells_own_harness(kind, name, amdx):  # noqa: F811
    label = amdx._mesh_delivery_label("unconfirmed", "uncertain", kind or "claude")
    assert _named(label, name), label
    assert label == (CLAUDE_UNCERTAIN.replace("Claude Code", name) if name
                     else "handed to this cell's agent, which didn't confirm it in time (it may be there)")
    assert amdx._mesh_delivery_label("expired", "ttl", kind) == amdx.MESH_DELIVERY_SHOW_WHY[("expired", "ttl")]


#: the three refusal labels about this cell's own send, as #2986 pinned them (unchanged for a Claude Code cell)
CLAUDE_REFUSED = {"not_this_session": "not sent: it didn't come from this cell's own Claude Code session",
                  "session_check_failed": "not sent: a4sx couldn't find out whether it came from this cell's own Claude "
                                          "Code session",
                  "unreadable": "not sent: this cell's a4sx couldn't read what Claude Code wrote",
                  "bad_token": "not sent: a program without this cell's inbox key wrote to it (not its Claude Code)"}
NEUTRAL_REFUSED = {"not_this_session": "not sent: it didn't come from this cell's own agent session",
                   "session_check_failed": "not sent: a4sx couldn't find out whether it came from this cell's own agent "
                                           "session",
                   "unreadable": "not sent: this cell's a4sx couldn't read what its agent wrote",
                   "bad_token": "not sent: a program without this cell's inbox key wrote to it (not its agent)"}


@pytest.mark.parametrize("reason", sorted(CLAUDE_REFUSED))
@pytest.mark.parametrize("kind,name", KINDS.items())
def test_the_refusal_labels_name_this_cells_own_harness(kind, name, reason, amdx):  # noqa: F811
    label = amdx._mesh_delivery_label("refused", reason, kind or "claude")
    assert _named(label, name), label
    assert label == (CLAUDE_REFUSED[reason].replace("Claude Code", name) if name else NEUTRAL_REFUSED[reason])
    assert amdx._mesh_delivery_label("refused", reason, None) == NEUTRAL_REFUSED[reason]


@pytest.mark.parametrize("kind,name", [("grok", "Grok Build"), ("claude", "Claude Code"), (None, None)])
def test_a_refused_row_names_the_cells_own_harness_in_both_reports(kind, name, amdx, host, capsys):  # noqa: F811
    doc = json.loads((host.kd / "deliveries.json").read_text())
    doc["rows"].append({"at": host.now - 5, "dir": "out", "peer": "peer-parser", "peer_id": PARSER,
                        "msg_id": "01JH0000.abcd", "status": "refused", "reason": "unreadable"})
    if kind:
        doc["harness"] = kind
    _private(host.kd / "deliveries.json", json.dumps(doc))
    a = types.SimpleNamespace(peer="peer-parser", mesh=None, last=None, json=False)
    assert amdx.cmd_mesh_deliveries(a) == 0
    out = capsys.readouterr().out
    want = f"couldn't read what {name} wrote" if name else "couldn't read what its agent wrote"
    assert want in out and f"last error: not sent: this cell's a4sx {want}" in out, out
    snap = _snapshot(amdx, host)
    assert any(want in ln for ln in amdx._cell_diag_report(snap, None, True))


@pytest.mark.parametrize("kind,name", [("grok", "Grok Build"), ("claude", "Claude Code"), (None, None)])
def test_mesh_deliveries_and_diagnose_name_the_cells_own_harness(kind, name, amdx, host, capsys):  # noqa: F811
    doc = json.loads((host.kd / "deliveries.json").read_text())
    doc["rows"].append({"at": host.now - 5, "dir": "in", "peer": "peer-parser", "peer_id": PARSER,
                        "msg_id": "01JD0000.abcd", "status": "unconfirmed", "reason": "uncertain"})
    if kind:
        doc["harness"] = kind
    _private(host.kd / "deliveries.json", json.dumps(doc))
    a = types.SimpleNamespace(peer="peer-parser", mesh=None, last=None, json=False)
    assert amdx.cmd_mesh_deliveries(a) == 0
    out = capsys.readouterr().out
    want = f"handed to this cell's {name}," if name else "handed to this cell's agent,"
    assert want in out, out
    snap = _snapshot(amdx, host)   # the launcher's snapshot carries the kind, so `cell diagnose` says the same
    assert snap["meshes"][0].get("harness") == kind
    assert any(want in ln for ln in amdx._cell_diag_report(snap, None, True))


def test_the_proxy_writes_its_own_harness_kind(tmp_path):
    for kind, want in ((None, "claude"), ("grok", "grok"), ("agy", "agy")):
        p, _said = _stub(None)
        if kind:
            p.conf["harness"] = kind
        d = tmp_path / (kind or "claude")
        d.mkdir()
        p.mesh = types.SimpleNamespace(ident=types.SimpleNamespace(dir=str(d)), mesh_id=MESH, iid=ME)
        p.outcome("in", "bob", None, "M1", "unconfirmed", "uncertain")
        p.write_deliveries(force=True)
        assert json.loads((d / "deliveries.json").read_text())["harness"] == want


# ---- #2992 (2): a peer's reason never blames this cell's own harness ---------------------------------------------------
#: The line a sender reads for a bogus own-send reason, by nack and by notice alike
BOGUS = ("[a4sx ipc-proxy notice] your message to bob was NOT delivered: the receiver gave a reason this a4sx doesn't "
         "accept. Nothing reached bob.\n[a4sx msg {m}]")


@pytest.mark.parametrize("reason", sorted(ipc.OWN_SEND_REASONS))
def test_a_peer_nack_cannot_make_this_cell_blame_its_own_harness(reason):
    p, said = _stub(None)
    p.native_receipt = lambda *a, **k: None
    p.conf["harness"] = "grok"
    bob = FakeLink("ins_" + "b" * 32)
    with p.lock:
        p.outbox["N1"] = ("bob", bob.peer)
    p.on_frame(bob, {"v": 1, "op": "nack", "msg_id": "N1", "reason": reason})
    assert said[-1] == ("bob", BOGUS.format(m=ipc.marker("N1"))), said[-1]
    row = list(p.deliveries)[-1]
    assert (row["status"], row["reason"]) == ("refused", ipc.UNACCEPTED_REASON)   # never a row about itself


GATE = ("[a4sx ipc-proxy notice] your message to bob was NOT delivered: the receiver isn't allowed to get it. Nothing "
        "reached bob.\n[a4sx msg {m}]")
NOT_GRANTED = ("[a4sx ipc-proxy notice] your message to bob was NOT delivered: the mesh's access rules don't let this "
               "pair message (an admin of the mesh can permit it in the mesh console or with `a4sx mesh permit`). "
               "Nothing reached bob.\n[a4sx msg {m}]")


def _notice(extra, kind="codex"):
    """A mesh `notice` through MeshMode.on_notice, as real traffic comes: the line the sender reads."""
    p, said = _stub(None)
    p.native_receipt = lambda *a, **k: None
    p.conf["harness"] = kind
    bob = FakeLink("ins_" + "b" * 32)
    with p.lock:
        p.outbox["M2"] = ("bob", bob.peer)
    ipc.MeshMode.on_notice(types.SimpleNamespace(host=p), bob, {"t": "notice", "msg_id": "M2", **extra})
    assert said and said[-1][0] == "bob", said
    return said[-1][1]


@pytest.mark.parametrize("extra", [{"code": "not_this_session"}, {"code": "unreadable"}, {"code": "made_up_code"},
                                   {"code": None}, {"code": "gate_refused", "reason": "not_this_session"},
                                   {"code": "gate_refused", "reason": "unreadable"}], ids=str)
def test_a_notice_this_a4sx_doesnt_accept_says_so(extra):
    """An own-send reason or an unknown code from a peer is not a gate's refusal."""
    assert _notice(extra) == BOGUS.format(m=ipc.marker("M2"))


def _line(why):
    return (f"[a4sx ipc-proxy notice] your message to bob was NOT delivered: {why}. Nothing reached bob.\n"
            f"[a4sx msg {ipc.marker('M2')}]")


@pytest.mark.parametrize("extra", [{"code": c} for c in ipc.MESH_CLOSE_CODES]
                         + [{"code": "gate_refused", "reason": "made_up"}], ids=str)
def test_a_genuine_close_code_or_gate_refusal_keeps_its_text(extra):
    """#2995 review N2: every MESH_CLOSE_CODES code is the gate refusal it was (mesh_notice's fallback for a close code
    without a text of its own), never the unaccepted reason."""
    code = extra["code"]
    why = ipc.NOTICE_REASONS[code] if code in ipc.NOTICE_REASONS else ipc.NOTICE_REASONS["gate_refused"]
    assert _notice(extra) == _line(why)
    assert _notice(extra) == GATE.format(m=ipc.marker("M2"))   # today all of them read as the gate refusal


@pytest.mark.parametrize("reason", ipc.MESH_GRANT_REASONS)
def test_a_grant_reason_keeps_its_own_text(reason):
    assert _notice({"code": "gate_refused", "reason": reason}) == _line(ipc.NOTICE_REASONS[reason])
    if reason == "not_granted":
        assert _notice({"code": "gate_refused", "reason": reason}) == NOT_GRANTED.format(m=ipc.marker("M2"))


def test_mesh_notice_itself_would_not_take_an_own_send_reason_either():
    """Defence in depth: on_notice maps these already; mesh_notice maps the same if one came another way."""
    p, said = _stub(None)
    p.native_receipt = lambda *a, **k: None
    bob = FakeLink("ins_" + "b" * 32)
    with p.lock:
        p.outbox["M3"] = ("bob", bob.peer)
    p.mesh_notice(bob, "unreadable", "M3")
    assert said[-1] == ("bob", BOGUS.format(m=ipc.marker("M3"))), said[-1]


@pytest.mark.parametrize("reason", sorted(ipc.OWN_SEND_REASONS))
def test_a_late_peer_nack_cannot_either(reason):
    p, said = _stub(None)
    p.native_receipt = lambda *a, **k: None
    bob = FakeLink("ins_" + "b" * 32)
    p.track_sent("M1", "bob", bob, True)
    with p.lock:
        p.outbox["M1"] = ("bob", bob.peer)
    bob.alive = False
    p.sweep_link(bob)   # reported "not confirmed": a refusal after that is a late correction
    p.on_frame(bob, {"v": 1, "op": "nack", "msg_id": "M1", "reason": reason})
    t = said[-1][1]
    assert "the receiver gave a reason this a4sx doesn't accept" in t and _named(t, None) and "this cell's" not in t


def test_peer_reason_keeps_every_other_known_reason():
    for r in ipc.NOTICE_REASONS:
        assert ipc.peer_reason(r, "x") == (ipc.UNACCEPTED_REASON if r in ipc.OWN_SEND_REASONS else r)
    assert ipc.peer_reason(None, "x") == "x" and ipc.peer_reason("made_up", "x") == "x"
    assert ipc.NOTICE_REASONS[ipc.UNACCEPTED_REASON] == "the receiver gave a reason this a4sx doesn't accept"


# ---- #2989 (1): the refusal's detail in `cell diagnose` ----------------------------------------------------------------
def test_cell_diagnose_shows_a_refusals_not_ready_detail(amdx, host):  # noqa: F811
    ev = amdx._cell_diag_event({"t": host.now, "ev": "nack_rx", "peer": PARSER, "reason": "offline",
                                "msg_id": "01JE0000.abcd", "detail": "not_ready"})
    assert ev["detail"] == "not_ready"
    tick = amdx._cell_diag_tick(str(host.ov), "cell01", {"cell": "cell01", "mesh_id": MESH}, {})   # the launcher
    _log(host, {"ev": "nack_rx", "peer": PARSER, "reason": "offline", "msg_id": "01JE0000.abcd",
                "detail": "not_ready"})
    tick()
    snap = json.loads((host.ov / "a4sx-diagnose.json").read_text())
    lines = [ln for ln in amdx._cell_diag_report(snap, None, True) if "nack_rx" in ln]
    assert lines and "reason=offline" in lines[-1] and "detail=not_ready" in lines[-1], lines
    assert amdx._cell_diag_event({"t": 1, "ev": "drop", "detail": "x:1234"}).get("detail") is None   # codes only


# ---- #2989 (2): `mesh deliveries` when the history is complete, and when it has rotated --------------------------------
def _fill(host, n):
    rows = [{"at": host.now - n + i, "dir": "out", "peer": "coordinator", "msg_id": f"01JF{i:04d}.abcd",
             "status": "inbox"} for i in range(n)]
    _private(host.kd / "deliveries.json", json.dumps({"v": 1, "mesh_id": MESH, "instance_id": ME, "agent": "cell01",
                                                      "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                      "rows": rows}))


@pytest.mark.parametrize("n,rotated", [(0, False), (199, False), (200, True), (250, True)])
def test_mesh_deliveries_says_since_the_start_only_when_the_history_is_complete(n, rotated, amdx, host,  # noqa: F811
                                                                                 capsys):
    _fill(host, n)
    a = types.SimpleNamespace(peer="nobody", mesh=None, last=None, json=False)
    assert amdx.cmd_mesh_deliveries(a) == 1
    err = capsys.readouterr().err
    want = amdx.MESH_TEXT_DELIVERIES_NONE_ROTATED if rotated else amdx.MESH_TEXT_DELIVERIES_NONE
    assert want.format(peer="nobody", prog=amdx.PROG, keep=200) in err
    assert ("since its proxy started" in err) is not rotated
    assert ("Your cells here keep only their last 200 results" in err) is rotated


@pytest.mark.parametrize("n,rotated", [(10, False), (200, True)])
def test_mesh_deliveries_in_the_cell_says_the_same(n, rotated, amdx, monkeypatch, capsys):  # noqa: F811
    rows = [{"at": 1, "dir": "out", "peer": "coordinator", "msg_id": f"01JG{i:04d}.abcd", "status": "inbox"}
            for i in range(n)]
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    snap = {"v": 1, "at": ts, "launch": {"cell": "cell01", "mesh_id": MESH},
            "meshes": [{"mesh_id": MESH, "deliveries_at": ts, "deliveries": rows}]}
    monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: True)
    monkeypatch.setattr(amdx, "_cell_diag_snapshot", lambda: (snap, "cell01", None))
    a = types.SimpleNamespace(peer="nobody", mesh=None, last=None, json=False)
    assert amdx.cmd_mesh_deliveries(a) == 1
    err = capsys.readouterr().err
    want = amdx.CELL_TEXT_DELIVERIES_NONE_IN_CELL_ROTATED if rotated else amdx.CELL_TEXT_DELIVERIES_NONE_IN_CELL
    assert want.format(peer="nobody", prog=amdx.PROG, keep=200) in err
    assert ("since its proxy started" in err) is not rotated


@pytest.mark.parametrize("n,rotated", [(0, False), (199, False), (200, True)])
def test_cell_diagnose_unknown_peer_says_since_the_start_only_when_complete(n, rotated, amdx):  # noqa: F811
    rows = [{"at": 1, "dir": "out", "peer": "coordinator", "msg_id": f"01JK{i:04d}.abcd", "status": "inbox"}
            for i in range(n)]
    doc = {"v": 1, "agent": "desk", "cli": amdx.__version__, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "launch": {"cell": "desk", "mesh_id": MESH, "mesh_name": "my-mesh"},
           "meshes": [{"mesh_id": MESH, "instance_id": ME, "peers": [], "other_sessions": 0, "deliveries": rows}],
           "errors": []}
    text = "\n".join(amdx._cell_diag_report(doc, "nobody", True))
    key = "unknown_peer_rotated" if rotated else "unknown_peer"
    assert amdx.CELL_TEXT_DIAG_FIX[key].format(peer="nobody", prog=amdx.PROG, mesh="my-mesh", keep=200) in text
    assert ("since this cell's proxy started" in text) is not rotated
    assert ("none of this cell's last 200 delivery results" in text) is rotated


def test_the_kept_count_is_the_proxys(amdx):  # noqa: F811
    assert amdx.MESH_DELIVERIES_KEEP == ipc.DELIVERIES_KEEP == amdx.CELL_DIAG_ROWS_KEEP


APPROVED = "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg ce4d00bd"


def _marker_above(src, head):
    out, i = [], 0
    while (i := src.find(head, i)) != -1:
        out.append(src[:i].rstrip("\n").rsplit("\n", 1)[1].strip())
        i += len(head)
    return out


def test_the_texts_carry_cell01s_approval():
    """Texts 1-9: the review's approval above each; the bogus-reason text as printed."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    proxy, cli = ((root / "cli" / f).read_text("utf-8") for f in ("ipc_proxy.py", "amdx.py"))
    for src, heads in ((proxy, ('    "not_this_session": "a4sx couldn', '    "unreadable": "this cell')),
                       (cli, ('    ("unconfirmed", "uncertain"): "handed', 'MESH_TEXT_DELIVERIES_NONE_ROTATED =',
                              'CELL_TEXT_DELIVERIES_NONE_IN_CELL_ROTATED =', '                     "detail": ',
                              '    ("refused", "not_this_session"): "not sent', '    ("refused", "unreadable"): "not sent',
                              '    ("refused", "bad_token"): "not sent', '    "unknown_peer_rotated": '))):
        for h in heads:
            got = _marker_above(src, h)
            assert got and set(got) == {APPROVED}, (h, got)
    assert proxy.count(APPROVED) == 4 and cli.count(APPROVED) == 12
    assert _marker_above(proxy, "NOTICE_REASONS[UNACCEPTED_REASON] = ") == [
        "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg 8b156e71"]
    assert "PENDING cell01" not in proxy and "PENDING cell01" not in cli


def test_the_approved_texts_byte_for_byte(amdx):  # noqa: F811
    """The texts exactly as printed (the printer adds "a4sx: " to text 7)."""
    p = amdx.PROG
    assert f"{p}: " + amdx.MESH_TEXT_DELIVERIES_NONE_ROTATED.format(peer="X", prog=p, keep=200) == (
        "a4sx: no delivery results for «X» on this host. Your cells here keep only their last 200 results (and lose "
        "them when a cell stops), and none of those is with «X». Check the name with `a4sx mesh peers MESH`, send "
        "again from the cell, then run this once more.")
    assert f"{p}: " + amdx.CELL_TEXT_DELIVERIES_NONE_IN_CELL_ROTATED.format(peer="X", prog=p, keep=200) == (
        "a4sx: no delivery results for «X» in this cell's diagnosis. It keeps only its last 200 results, and none of "
        "those is with «X». `a4sx cell diagnose` shows this cell's peers and links.")
    assert amdx.CELL_TEXT_DIAG_FIX["unknown_peer_rotated"].format(peer="X", prog=p, mesh="M", keep=200) == (
        "no link with «X», and none of this cell's last 200 delivery results is with it (older ones are no longer "
        "kept). Check the name in a normal terminal with `a4sx mesh peers M`; if it is right, its cell may be offline.")
