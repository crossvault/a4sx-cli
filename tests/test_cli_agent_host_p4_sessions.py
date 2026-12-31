"""AHP phase 4, part 3 (C): several sessions of one cell in `a4sx agent-host`.

The fake launch (tests/ahp_fake_cell.py) is also the cell's launcher on --agent-host-attach-fd: it starts another
session's Claude Code with the stdio fds the host passes, and its pair takes `attach` and `deliver … to`. Checked:
- a New Session of a running cell with "New conversation" (0.59.0: without it, it joins the running session) is
  another session of it: the host asks the launcher (its own channel), then names
  the new pid to the proxy (the proxy's channel): never through the cell;
- a held message is asked in the cell's session used last; Deliver goes there; "Another session of this cell" goes to
  the one picked (asked again when none is), and the deciding session is told;
- closing the launch's own session keeps the others (and the cell) running; closing the last ends the cell;
- one session ending says so there only; an attach the proxy refuses is a failed session with its text;
- the supervisor's side (_LaunchAttach), the session-flag strip and the attach fd's checks.
"""
from __future__ import annotations

import importlib.util
from tests._builders import load_python_module
import json
import os
import pathlib
import socket
import subprocess
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from ahp_ws_client import Client  # noqa: E402

amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_p4_sessions", cache=False)

FAKE = ROOT / "tests" / "ahp_fake_cell.py"
CELLS = [{"name": "alpha", "instance_id": "ins_alpha", "mesh_id": "msh_test", "mesh_name": "testmesh", "dup": False}]
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the agent host runs on Linux and macOS")


def _argv(cell, fd, opts, attach=True):
    return [sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
            *([amdx.AGENT_HOST_ATTACH_FLAG, str(opts["attach_fd"])] if attach and opts.get("attach_fd") is not None
              else []), "--", *amdx.AHP_CLAUDE_ARGS]


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("AHP_FAKE_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", _argv)
    said = []
    h = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(tmp_path), said.append,
                      cells=lambda: [dict(c) for c in CELLS], start_timeout=5.0)
    _addr, port = h.listen("127.0.0.1", 0)
    h.port, h.said, h.dir = port, said, tmp_path
    yield h
    h.stop()
    h.tok.remove()


def _client(h):
    c = Client(h.port, h.tok.token())
    assert "result" in c.init()
    return c


def _log(h, kind, name):
    p = h.dir / f"{kind}-{name}.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _go(h, uri):
    """0.59.0: opening a session never starts it, its first message does (test_cli_agent_host_one_row_0570); these
    tests of a running session start it directly, as that first message would."""
    with h.lock:
        x = h.by_uri.get(uri)
        if x is not None:
            if uri in x.drafts:   # a New Session draft: its first prompt makes it the row
                h.promote_draft(x, x.drafts[uri]["chat"])
            x.start()


def _open(c, h, uri, cfg=None):
    r = c.request("createSession", {"channel": uri, "provider": "a4sx-cell", "config": cfg or {"cell": "alpha", "conversation": "new"}})
    assert r.get("result", r) is None, r
    s = c.request("subscribe", {"channel": uri})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": s["defaultChat"]})
    _go(h, uri)
    if h.by_uri.get(uri) is not None:   # 0.59.0: a draft's own chat is an alias; the session's chat too
        c.request("subscribe", {"channel": h.by_uri[uri].chat_uri})
    if s["lifecycle"] == "creating":
        e = c.wait(lambda e: e["channel"] == uri and e["action"]["type"] in ("session/ready", "session/creationFailed"),
                   what="ready")
        assert e["action"]["type"] == "session/ready", e
    return h.by_uri[uri]


def _turn(c, s, text):
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(s.chat_uri, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                            "message": {"text": text, "origin": {"kind": "user"}}})
    return tid


def _ended(c, s, tid):
    return c.wait(lambda e: e["channel"] == s.chat_uri and e["action"].get("turnId") == tid and
                  e["action"]["type"] in ("chat/turnComplete", "chat/error"), what="turn end")


def _attachable(s):
    """#3090, #3174: the launcher's "main" (attach_ok) and Claude Code's ready come on two pipes, read by two
    threads, so session/ready can come first; a phase-4 New Session of the cell needs both (a condition poll)."""
    deadline = time.time() + 10
    while time.time() < deadline and not s.attach_ok:
        time.sleep(0.02)
    assert s.attach_ok and s.harness_pid == s.proc.pid   # the fake is launcher and harness at once
    return s


def _two(c, h):
    one = _attachable(_open(c, h, "ahp-session:/one"))
    two = _open(c, h, "ahp-session:/two")
    return one, two


def _request(c, s, timeout=15):
    return c.wait(lambda e: e["channel"] == s.uri and e["action"]["type"] == "session/inputNeededSet"
                  and e["action"]["request"]["kind"] == "chatInput", timeout=timeout, what="a held message")


def _answer(c, s, rid, decision, session=None, human=True):
    ans = {"decision": {"state": "submitted", "value": {"kind": "selected", "value": decision}}}
    if session is not None:
        ans["session"] = {"state": "submitted", "value": {"kind": "selected", "value": session}}
    c.dispatch(s.chat_uri, {"type": "chat/inputCompleted", "requestId": rid, "response": "accept", "answers": ans,
                            **({"_meta": {"agentHost.inputResponseSource": "human_response"}} if human else {})})


def _parts(h, s):
    return [p for t in h.snapshot(s.chat_uri, start=False)["state"]["turns"] for p in t["responseParts"]]


def _hold_soon(c, one, two):
    """A message held a moment after `one` asked for it, while `two` is the session used last."""
    _ended(c, one, _turn(c, one, "HOLDLATER bob please read this"))
    _ended(c, two, _turn(c, two, "I am the one in use"))
    return _request(c, two)["action"]["request"]["request"]


# ---- another session of a running cell -----------------------------------------------------------------------------
def test_a_new_session_of_a_running_cell_attaches_to_its_launch(host):
    c = _client(host)
    one, two = _two(c, host)
    assert two.attached and two.run is one and one.members == [one, two]
    assert two.session["title"] == "alpha (testmesh) · session 2"
    assert two.first_note == amdx.AGENT_HOST_TEXT_SESSION_NOTE.format(name="alpha", mesh="testmesh")
    att = _log(host, "attach", "alpha")
    assert att and att[0]["op"] == "attach"                           # asked on the launcher's own channel
    pair = [m for m in _log(host, "pair", "alpha") if m["op"] == "attach"]
    assert pair == [{"op": "attach", "rid": pair[0]["rid"], "pid": two.harness_pid}]   # named to the proxy after
    assert _log(host, "argv", "alpha-s2")                             # its own Claude Code
    for s, word in ((one, "first"), (two, "second")):
        assert _ended(c, s, _turn(c, s, word))["action"]["type"] == "chat/turnComplete"
        assert any(p.get("content") == f"echo: {word}" for p in _parts(host, s) if p["kind"] == "markdown")
    items = c.request("listSessions", {"channel": "ahp-root://"})["result"]["items"]
    assert [i["title"] for i in items] == ["alpha (testmesh)", "alpha (testmesh) · session 2"]
    assert host.root["activeSessions"] == 2


def test_a_held_message_is_asked_in_the_session_used_last_and_deliver_goes_there(host):
    c = _client(host)
    one, two = _two(c, host)
    req = _hold_soon(c, one, two)
    q = req["questions"]
    assert [o["label"] for o in q[0]["options"]] == ["Deliver", "Another session of this cell", "Decline"]
    assert q[1]["id"] == "session" and q[1]["options"] == [{"id": one.key(), "label": "alpha (testmesh)"}]
    assert req["message"].endswith(amdx.AGENT_HOST_TEXT_HOLD_MORE.format(cell="alpha", n=2))
    assert not one.holds and len(two.holds) == 1
    _answer(c, two, req["id"], "deliver")
    turn = c.wait(lambda e: e["channel"] == two.chat_uri and e["action"]["type"] == "chat/turnStarted" and
                  "delivered because you chose Deliver" in e["action"]["message"]["text"], what="inbound turn")
    assert turn
    d = [m for m in _log(host, "pair", "alpha") if m["op"] == "deliver"]
    assert d[0]["to"] == two.harness_pid
    time.sleep(0.15)
    assert not [p for p in _parts(host, one) if "got your message" in (p.get("content") or "")]


def test_another_session_of_this_cell_delivers_to_the_one_picked(host):
    c = _client(host)
    one, two = _two(c, host)
    req = _hold_soon(c, one, two)
    _answer(c, two, req["id"], "other", one.key())
    c.wait(lambda e: e["channel"] == one.chat_uri and e["action"]["type"] == "chat/turnStarted" and
           "delivered because you chose Deliver" in e["action"]["message"]["text"], what="inbound turn in one")
    assert [m for m in _log(host, "pair", "alpha") if m["op"] == "deliver"][0]["to"] == one.harness_pid
    c.wait(lambda e: e["channel"] == two.chat_uri and e["action"]["type"] == "chat/responsePart" and
           e["action"]["part"].get("content") == amdx.AGENT_HOST_TEXT_HOLD_SENT_OTHER.format(
               sender="bob", title="alpha (testmesh)"), what="the deciding session is told")


def test_another_session_picked_without_the_persons_mark_declines(host):
    c = _client(host)
    one, two = _two(c, host)
    req = _hold_soon(c, one, two)
    _answer(c, two, req["id"], "other", one.key(), human=False)
    deadline = time.time() + 10
    while time.time() < deadline and not [m for m in _log(host, "pair", "alpha") if m["op"] in ("deliver", "decline")]:
        time.sleep(0.05)
    ops = [m["op"] for m in _log(host, "pair", "alpha") if m["op"] in ("deliver", "decline")]
    assert ops == ["decline"]


def test_another_session_without_a_pick_is_asked_again_and_stays_held(host):
    c = _client(host)
    one, two = _two(c, host)
    req = _hold_soon(c, one, two)
    _answer(c, two, req["id"], "other")
    c.wait(lambda e: e["channel"] == two.chat_uri and e["action"]["type"] == "chat/responsePart" and
           e["action"]["part"].get("content") == amdx.AGENT_HOST_TEXT_HOLD_PICK.format(sender="bob"), what="pick")
    again = c.wait(lambda e: e["channel"] == two.uri and e["action"]["type"] == "session/inputNeededSet"
                   and e["action"]["request"]["id"] != req["id"], what="asked again")
    assert not [m for m in _log(host, "pair", "alpha") if m["op"] in ("deliver", "decline")]
    _answer(c, two, again["action"]["request"]["id"], "other", "not-a-session")
    c.wait(lambda e: e["channel"] == two.uri and e["action"]["type"] == "session/inputNeededSet"
           and e["action"]["request"]["id"] not in (req["id"], again["action"]["request"]["id"]), what="again")
    assert not [m for m in _log(host, "pair", "alpha") if m["op"] in ("deliver", "decline")]


def test_closing_the_launchs_own_session_keeps_the_cell_for_the_others(host):
    c = _client(host)
    one, two = _two(c, host)
    assert c.request("disposeSession", {"channel": "ahp-session:/one"})["result"] is None
    assert one.retired and host.by_iid["ins_alpha"] is one and one.launch_alive()
    assert _ended(c, two, _turn(c, two, "still here"))["action"]["type"] == "chat/turnComplete"
    items = c.request("listSessions", {"channel": "ahp-root://"})["result"]["items"]
    assert [i["title"] for i in items] == ["alpha (testmesh) · session 2"]
    three = _open(c, host, "ahp-session:/three")                     # a new one still joins the running cell
    assert three.run is one and three.session["title"] == "alpha (testmesh) · session 3"
    for u in ("ahp-session:/two", "ahp-session:/three"):
        c.request("disposeSession", {"channel": u})
    assert one.done_ev.wait(20)                                       # the last one closed: the cell ends
    deadline = time.time() + 10
    while time.time() < deadline and "ins_alpha" in host.by_iid:
        time.sleep(0.02)
    assert "ins_alpha" not in host.by_iid
    again = _open(c, host, "ahp-session:/four")                       # and starts afresh
    assert again.run is again and not again.attached


def test_one_session_ending_is_said_there_only(host):
    c = _client(host)
    one, two = _two(c, host)
    err = _ended(c, two, _turn(c, two, "EXIT"))["action"]
    assert err["type"] == "chat/error" and err["part"]["error"]["message"] == amdx.AGENT_HOST_TEXT_SESSION_STOPPED.format(
        name="alpha", rc=5, why=": mesh testmesh: agent x, isolation reduced")
    assert two not in one.members and not one.ended
    assert _ended(c, one, _turn(c, one, "fine"))["action"]["type"] == "chat/turnComplete"


def test_an_attach_the_proxy_refuses_is_a_failed_session(host, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_ATTACH_REFUSE", "1")
    c = _client(host)
    one = _attachable(_open(c, host, "ahp-session:/one"))
    c.request("createSession", {"channel": "ahp-session:/two", "config": {"cell": "alpha", "conversation": "new"}})
    deadline, st = time.time() + 30, {}
    while time.time() < deadline and st.get("lifecycle") != "failed":
        st = host.snapshot("ahp-session:/two", start=False)["state"]
        time.sleep(0.02)
    assert st["creationError"]["message"] == amdx.AGENT_HOST_TEXT_ATTACH_FAILED.format(
        name="alpha", why=amdx.AGENT_HOST_ATTACH_WHY["refused"])
    assert not one.ended and _ended(c, one, _turn(c, one, "ok"))["action"]["type"] == "chat/turnComplete"


def test_a_launch_without_the_attach_channel_says_so(host, monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: _argv(cell, fd, opts, attach=False))
    c = _client(host)
    one = _open(c, host, "ahp-session:/one")
    r = c.request("createSession", {"channel": "ahp-session:/two", "config": {"cell": "alpha", "conversation": "new"}})
    assert r["error"] == {"code": -32003, "message": amdx.AGENT_HOST_TEXT_CELL_NO_ATTACH.format(
        name="alpha", title="alpha (testmesh)", uri=one.uri)}


# ---- the supervisor's side -------------------------------------------------------------------------------------------
def test_the_supervisor_starts_stops_and_reports_sessions(tmp_path):
    host_end, launch_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    host_end.settimeout(10)
    marker = tmp_path / "ran"
    att = amdx._LaunchAttach((launch_end.detach(), [sys.executable, "-c",
                                                    f"import sys,time; open({str(marker)!r},'a').write('x');"
                                                    "sys.stdout.write(sys.stdin.readline()); sys.stdout.flush();"
                                                    "time.sleep(30)"]), dict(os.environ), None)
    att.started(4242)
    assert json.loads(host_end.recv(4096)) == {"ev": "main", "pid": 4242}
    i_r, i_w = os.pipe()
    o_r, o_w = os.pipe()
    e_r, e_w = os.pipe()
    socket.send_fds(host_end, [json.dumps({"op": "attach", "rid": 1}).encode()], [i_r, o_w, e_w])
    for fd in (i_r, o_w, e_w):
        os.close(fd)
    deadline, got = time.time() + 10, None
    while time.time() < deadline and got is None:
        att.poll()
        try:
            host_end.settimeout(0.2)
            got = json.loads(host_end.recv(4096))
        except socket.timeout:
            pass
    assert got["rid"] == 1 and got["ok"] is True and got["pid"] in att.kids
    os.write(i_w, b"hello through the host's pipe\n")
    assert os.read(o_r, 100) == b"hello through the host's pipe\n" and marker.exists()
    socket.send_fds(host_end, [json.dumps({"op": "attach", "rid": 2}).encode()], [])   # no fds: refused
    socket.send_fds(host_end, [json.dumps({"op": "stop", "rid": 3, "pid": got["pid"]}).encode()], [])
    seen, deadline = [], time.time() + 10
    while time.time() < deadline and not any(m.get("ev") == "exited" for m in seen):
        att.poll()
        try:
            seen.append(json.loads(host_end.recv(4096)))
        except socket.timeout:
            pass
    assert {"rid": 2, "ok": False, "err": "bad_request"} in seen and {"rid": 3, "ok": True} in seen
    assert [m for m in seen if m.get("ev") == "exited" and m["pid"] == got["pid"]] and not att.kids
    att.close()
    for fd in (i_w, o_r, e_r):
        os.close(fd)


def test_another_session_never_resumes_the_launchs_session():
    strip = amdx._cc_strip_session_flags
    assert strip(["--resume", "abc", "-p", "--verbose"]) == ["-p", "--verbose"]
    assert strip(["-r", "--input-format", "x"]) == ["--input-format", "x"]       # -r without a value
    assert strip(["--resume=abc", "--continue", "-c", "--session-id", "s1", "--fork-session", "-p"]) == ["-p"]
    assert strip(["--from-pr", "12", "--model", "m"]) == ["--model", "m"]
    assert strip(["-p", "--input-format", "stream-json"]) == ["-p", "--input-format", "stream-json"]


def test_the_attach_fd_is_checked_before_anything_starts():
    import types
    a = types.SimpleNamespace(agent_host_attach_fd=None, agent_host_fd=None)
    assert amdx._ipc_attach_fd(a) is None
    s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    d1, d2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        cases = [(types.SimpleNamespace(agent_host_attach_fd=d1.fileno(), agent_host_fd=None),
                  "it needs " + amdx.AGENT_HOST_FD_FLAG),
                 (types.SimpleNamespace(agent_host_attach_fd=2, agent_host_fd=7), "not an inherited fd (3 or more)"),
                 (types.SimpleNamespace(agent_host_attach_fd=s1.fileno(), agent_host_fd=7),
                  "that socket isn't a unix datagram socket pair")]
        for ns, why in cases:
            with pytest.raises(amdx.ConfigError) as e:
                amdx._ipc_attach_fd(ns)
            assert str(e.value) == amdx.IPC_TEXT_HOST_ATTACH_BAD.format(fd=ns.agent_host_attach_fd, why=why)
        ok = types.SimpleNamespace(agent_host_attach_fd=d1.fileno(), agent_host_fd=7)
        assert amdx._ipc_attach_fd(ok) == d1.fileno() and not os.get_inheritable(d1.fileno())
    finally:
        for x in (s1, s2, d1, d2):
            x.close()


SUPERVISE = r'''
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("amdx_sup", sys.argv[1])
amdx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(amdx)
fd = int(sys.argv[2])
gate = sys.argv[3]
main = [sys.executable, "-c", f"import os, time\nwhile not os.path.exists({gate!r}): time.sleep(0.02)"]
other = [sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.readline()); sys.stdout.flush(); sys.stdin.read()"]
rc = amdx._ipc_supervise(main, dict(os.environ), None, {}, holder={"attach": (fd, other)})
print("supervise-rc", rc, flush=True)
'''


@pytest.mark.skipif(sys.platform != "linux", reason="the supervisor's PDEATHSIG path")
def test_the_launch_lives_on_while_another_session_runs_and_ends_with_the_last(tmp_path):
    """The real supervisor (_ipc_supervise, no proxy): the launch's own harness ends after 1.5 s; the session the
    host attached keeps the launch alive until it ends too, and the host hears both ends."""
    host_end, launch_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    gate = tmp_path / "end_main"
    sup = subprocess.Popen([sys.executable, "-c", SUPERVISE, str(ROOT / "cli" / "amdx.py"), str(launch_end.fileno()), str(gate)],
                           pass_fds=(launch_end.fileno(),), stdout=subprocess.PIPE, text=True)
    launch_end.close()
    host_end.settimeout(10)
    main = json.loads(host_end.recv(4096))
    assert main["ev"] == "main"
    i_r, i_w = os.pipe()
    o_r, o_w = os.pipe()
    e_r, e_w = os.pipe()
    socket.send_fds(host_end, [json.dumps({"op": "attach", "rid": 7}).encode()], [i_r, o_w, e_w])
    for fd in (i_r, o_w, e_w):
        os.close(fd)
    got = json.loads(host_end.recv(4096))
    assert got["rid"] == 7 and got["ok"] is True
    os.write(i_w, b"ping\n")
    assert os.read(o_r, 100) == b"ping\n"
    gate.write_text("go")
    ev = json.loads(host_end.recv(4096))   # the launch's own harness ended: said, the launch stays
    assert ev == {"ev": "exited", "pid": main["pid"], "rc": 0}
    time.sleep(0.25)
    assert sup.poll() is None
    os.close(i_w)                          # the host closes the other session's stdin: it ends, then the launch
    ev = json.loads(host_end.recv(4096))
    assert ev["ev"] == "exited" and ev["pid"] == got["pid"]
    assert sup.wait(timeout=15) == 0 and "supervise-rc 0" in sup.stdout.read()
    for fd in (o_r, e_r):
        os.close(fd)
    host_end.close()


# ---- review of the first head --------------------------------------------------------------------------------------
def test_closing_another_session_ends_it_promptly_while_the_cell_runs_on(host):
    c = _client(host)
    one, two = _two(c, host)
    t0 = time.monotonic()
    assert c.request("disposeSession", {"channel": "ahp-session:/two"})["result"] is None
    assert two.done_ev.wait(6) and two.proc.returncode is not None and time.monotonic() - t0 < 6
    assert two.harness_pid not in one.attached_procs and not one.ended
    assert _ended(c, one, _turn(c, one, "still fine"))["action"]["type"] == "chat/turnComplete"


def test_the_cells_own_uri_after_its_first_session_closed_never_starts_a_second_launch(host):
    c = _client(host)
    one = _attachable(_open(c, host, "ahp-session:/a4sx-cell-ins_alpha"))
    two = _open(c, host, "ahp-session:/two")
    c.request("disposeSession", {"channel": one.uri})
    r = c.request("subscribe", {"channel": "ahp-session:/a4sx-cell-ins_alpha"})
    # 0.59.0: no -32003 for the cell's own uri: it joins the cell's session that still runs (two)
    assert "error" not in r and host.by_uri["ahp-session:/a4sx-cell-ins_alpha"] is two
    assert host.by_iid["ins_alpha"] is one and len(_log(host, "argv", "alpha")) == 1


def test_a_held_message_with_no_session_to_ask_in_is_declined_at_once(host):
    c = _client(host)
    one = _open(c, host, "ahp-session:/one")
    with host.lock:
        one.ended, one.retired = "gone", True
        one._on_hold_event({"ev": "held", "id": "h_" + "7" * 16, "from": "bob", "where": "x", "text": "t"})
    deadline = time.time() + 10
    while time.time() < deadline and not [m for m in _log(host, "pair", "alpha") if m["op"] == "decline"]:
        time.sleep(0.02)
    assert [m for m in _log(host, "pair", "alpha") if m["op"] == "decline"][0]["id"] == "h_" + "7" * 16


def test_on_windows_a_launch_without_the_attach_channel_is_refused_with_the_common_text(host, monkeypatch):
    # CLI 0.44.0: Windows has the attach channel too (test_cli_agent_host_windows_attach.py); a launch without it
    # (an older a4sx or the Go proxy) gets the same text as on Linux
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: _argv(cell, fd, opts, attach=False))
    c = _client(host)
    one = _open(c, host, "ahp-session:/one")
    with monkeypatch.context() as m:   # only for this request: the teardown stops the cell the Linux way
        m.setattr(amdx, "pf_win", lambda: True)
        r = c.request("createSession", {"channel": "ahp-session:/two", "config": {"cell": "alpha", "conversation": "new"}})
    assert r["error"] == {"code": -32003, "message": amdx.AGENT_HOST_TEXT_CELL_NO_ATTACH.format(
        name="alpha", title="alpha (testmesh)", uri=one.uri)}


def test_no_attach_channel_no_attach_reader(host):
    """Review: on Windows a cell has no attach channel; its reader must not start (no thread traceback)."""
    c = _client(host)
    one = _open(c, host, "ahp-session:/one")
    with host.lock:
        one.attach_sock = None
    assert one._read_attach() is None
