"""CLI 0.53.0, from a Windows test (CLI 0.47.2): `agent-host status` showed "a4sx launch didn't start «…»:
--messaging-socket-path points to a live socket: \\\\.\\pipe\\LOCAL\\cc-msg-557d8b…. Another process is listening
there", the session said "isn't running (it is still starting). Close this session…", and closing it didn't end the
process. Checked here:
- another session of a cell gets its own Claude Code inbox (the launch's harness line carried the first one's pipe);
- a start while a process of the cell still holds it (its launch lock, or its ipc-proxy) is refused with what runs,
  why and the fix, as creationFailed and as the next prompt's reason, and nothing is launched;
- a failed start's prompt reply is its own reason, never "still starting"; a start still going gets the wait text;
- stopping a launch ends its verified descendants by pid (no job object on Windows included), never a pid that
  isn't one (a wrong start time or parent); a survivor is said with its pid;
- status and the session list don't keep an ended cell as open; a second open while the first start is still
  going is told to wait, the first start completes, and a later open joins;
- the help texts (the agent's description, the Cell field's, the guide's step 3).
"""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import threading
import time
import types

if sys.platform != "win32":
    import fcntl

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from ahp_ws_client import Client  # noqa: E402

amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_orphans_051", cache=False)

FAKE = ROOT / "tests" / "ahp_fake_cell.py"
CELLS = [{"name": n, "instance_id": f"ins_{n.replace('-', '')}", "mesh_id": "msh_test", "mesh_name": "testmesh",
          "dup": False} for n in ("alpha", "refuse-one", "slow-one")]
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the agent host tests run on Linux and macOS")


def _uri(name, kind="session"):
    return f"ahp-{kind}:/a4sx-cell-ins_{name.replace('-', '')}"


def _argv(cell, fd, opts):
    return [sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
            *([amdx.AGENT_HOST_ATTACH_FLAG, str(opts["attach_fd"])] if opts.get("attach_fd") is not None else []),
            "--", *amdx.AHP_CLAUDE_ARGS]


class _Status:
    def __init__(self):
        self.d, self.errors = {}, []

    def save(self, **kw):
        self.d.update(kw)

    def error(self, text):
        self.errors.append(text)


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("AHP_FAKE_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", _argv)
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **k: "isl-test")
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [])
    said = []
    h = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(tmp_path), said.append,
                      cells=lambda: [dict(c) for c in CELLS], start_timeout=8.0)
    h.status = _Status()
    _addr, port = h.listen("127.0.0.1", 0)
    h.port, h.said, h.dir = port, said, tmp_path
    yield h
    h.stop()
    h.tok.remove()


def _client(h):
    c = Client(h.port, h.tok.token())
    assert "result" in c.init()
    c.h = h
    return c


def _argv_log(h, name):
    p = h.dir / f"argv-{name}.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _create(c, uri, cell=None):
    """createSession, then the start its first message would make (0.59.0: creating never starts a cell; these
    tests are about what a start does)."""
    r = c.request("createSession", {"channel": uri, "provider": "a4sx-cell",
                                    "config": {"cell": cell} if cell else {}})
    if "result" in r and getattr(c, "h", None) is not None:
        with c.h.lock:
            x = c.h.by_uri.get(uri)
            if x is not None:
                if uri in x.drafts:   # a New Session draft: its first prompt makes it the row
                    c.h.promote_draft(x, x.drafts[uri]["chat"])
                x.start()
    return r


def _until(h, uri, pred, secs=20):
    deadline, st = time.time() + secs, {}
    while time.time() < deadline:
        st = h.snapshot(uri, start=False)["state"]
        if pred(st):
            return st
        time.sleep(0.05)
    raise AssertionError(f"{uri}: {st}")


def _prompt(c, chat, text="hi"):
    seq = c.dispatch(chat, {"type": "chat/turnStarted", "turnId": f"t-{time.monotonic_ns()}",
                            "startedAt": amdx._ahp_now(), "message": {"text": text, "origin": {"kind": "user"}}})
    return c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)


# ---- the root cause: another session's Claude Code reused the first one's inbox -----------------------------------
def test_another_session_gets_its_own_inbox(monkeypatch):
    line = ["claude", "--settings", "s.json", "--messaging-socket-path", "\\\\.\\pipe\\LOCAL\\cc-msg-" + "a" * 32,
            "-p", "--", "--messaging-socket-path", "kept"]
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    a, b = amdx._ipc_attach_messaging_argv(line), amdx._ipc_attach_messaging_argv(line)
    pa, pb = a[a.index("--messaging-socket-path") + 1], b[b.index("--messaging-socket-path") + 1]
    assert re.fullmatch(r"\\\\\.\\pipe\\LOCAL\\cc-msg-[0-9a-f]{32}", pa) and pa != pb and "a" * 32 not in pa
    assert a[:3] == line[:3] and a[5:] == line[5:]   # in the flag's place; after `--` nothing is touched
    eq = amdx._ipc_attach_messaging_argv(["claude", "--messaging-socket-path=x", "-p"])
    assert eq[1] == "--messaging-socket-path" and eq[2] != "x" and eq[3] == "-p"
    monkeypatch.setattr(amdx, "pf_win", lambda: False)   # elsewhere Claude Code picks its own
    assert amdx._ipc_attach_messaging_argv(line) == ["claude", "--settings", "s.json", "-p", "--",
                                                     "--messaging-socket-path", "kept"]
    assert amdx._ipc_attach_messaging_argv(["claude", "-p"]) == ["claude", "-p"]


def test_the_launcher_starts_another_session_with_the_fresh_inbox(monkeypatch):
    seen = []

    class P:
        pid = 4321

    def popen(argv, **kw):
        seen.append(argv)
        return P()
    monkeypatch.setattr(subprocess, "Popen", popen)
    import socket
    a_end, b_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    la = amdx._LaunchAttach((b_end.detach(), ["claude", "--messaging-socket-path", "/run/first.sock", "-p"]),
                            {}, None)
    try:
        la._request(json.dumps({"op": "attach", "rid": 1}).encode(), [0, 1, 2])
        assert seen == [["claude", "-p"]] and la.argv == ["claude", "--messaging-socket-path", "/run/first.sock", "-p"]
    finally:
        la.kids.clear()
        la.close()
        a_end.close()


# ---- 1. never a second instance next to a process that holds the cell ------------------------------------------
def _hold_lock(h, name, pid, started):
    lock, info = amdx._ipc_launch_lock_paths(name, "isl-test")
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    pathlib.Path(info).write_text(json.dumps({"v": 1, "pid": pid, "started": started}))
    return fd


def _verified_launch(monkeypatch, pid, started, name="alpha"):
    """The pid looks like a4sx's launch of `name` by this user, started a minute before `started`."""
    real = amdx._proc_facts
    monkeypatch.setattr(amdx, "_proc_facts", lambda p: {"argv": ["/usr/bin/a4sx", "launch", "--cell", name],
                                                         "ppid": 1, "start": "1", "mine": True} if p == pid
                        else real(p))
    real_at = amdx._ahp_epoch_of_start
    monkeypatch.setattr(amdx, "_ahp_epoch_of_start", lambda p: started - 60 if p == pid else real_at(p))


def test_a_start_while_the_cells_launch_lock_is_held_is_refused_and_nothing_is_launched(host, monkeypatch):
    started = int(time.time()) - 60
    pid = os.getpid()
    _verified_launch(monkeypatch, pid, started)
    fd = _hold_lock(host, "alpha", pid, started)
    try:
        c = _client(host)
        assert _create(c, "ahp-session:/one", "alpha").get("result", 1) is None
        st = _until(host, "ahp-session:/one", lambda s: s["lifecycle"] == "failed")
        since = time.strftime(", running since %Y-%m-%d %H:%M:%S", time.localtime(started))
        want = amdx.AGENT_HOST_TEXT_CELL_HELD.format(
            name="alpha", what="a4sx's launch", pid=pid, since=since, check=f"`ps -o pid,lstart,args -p {pid}`",
            kill=f"`kill {pid}`")
        assert st["creationError"] == {"errorType": "launchRefused", "message": want}
        assert want == (
            f"«alpha» wasn't started: it is already running on this host (a4sx's launch, pid {pid}{since}), and this "
            "agent host has no session of it (an earlier start it lost track of, or one in a terminal). A second "
            "start would collide with it on the cell's mesh name and its Claude Code's message pipe, and fail. Stop "
            "it with `a4sx mesh cell stop alpha` (or quit its Claude Code with /exit where it runs). If that can't "
            f"confirm it, check the process first (`ps -o pid,lstart,args -p {pid}`) and end it only if it is still "
            f"that one (`kill {pid}`); one that an earlier agent host started ends when you stop that host (Ctrl-C in "
            "its terminal). Then send your message here again and a4sx starts «alpha». Nothing was started.")
        assert not _argv_log(host, "alpha")                       # never launched
        assert any(want in e for e in host.status.errors)          # the host's terminal and status say it
        c.request("subscribe", {"channel": "ahp-session:/one"})
        chat = host.by_uri["ahp-session:/one"].chat_uri
        c.request("subscribe", {"channel": chat})
        env = _prompt(c, chat)   # the next prompt: that reason, and a retry that is refused again (still held)
        assert want in env["rejectionReason"] and "still starting" not in env["rejectionReason"]
        time.sleep(0.5)
        assert not _argv_log(host, "alpha")
    finally:
        os.close(fd)


@pytest.mark.parametrize("started", [1e300, float("inf"), float("nan"), "soon", -5])
def test_a_forged_info_file_names_no_pid_and_never_hangs_the_start(host, started):
    # the pid in it is a foreign process (pid 1: not ours, not a launch of this cell); `started` is out of range
    lock, info = amdx._ipc_launch_lock_paths("alpha", "isl-test")
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    pathlib.Path(info).write_text(json.dumps({"v": 1, "pid": 1, "started": started}))   # Infinity and NaN as JSON
    try:
        c = _client(host)
        _create(c, "ahp-session:/one", "alpha")
        st = _until(host, "ahp-session:/one", lambda s: s["lifecycle"] == "failed", secs=10)
        assert st["creationError"]["message"] == amdx.AGENT_HOST_TEXT_CELL_HELD_NO_PID.format(
            name="alpha", what="a4sx's launch")
        assert "pid" not in st["creationError"]["message"] and "kill" not in st["creationError"]["message"]
    finally:
        os.close(fd)


def test_since_and_the_held_text_never_raise():
    for at in (1e300, float("inf"), float("-inf"), float("nan"), 2 ** 31, 0, -1, None, "x", True):
        assert amdx._ahp_since(at) == ""
    assert amdx._pf_since_text(", started %Y", 1e300) == ""
    t = amdx._ahp_held_text("alpha", {"what": "a4sx's launch", "pid": 77, "at": float("inf")})
    assert "(a4sx's launch, pid 77)" in t
    assert amdx._ahp_held_text("alpha", {"what": "a4sx's launch", "pid": "77"}) == (
        amdx.AGENT_HOST_TEXT_CELL_HELD_NO_PID.format(name="alpha", what="a4sx's launch"))


def test_a_pid_is_named_only_for_this_users_launch_of_this_cell(monkeypatch):
    now = time.time()
    facts = {"argv": ["/usr/bin/a4sx", "launch", "--cell", "alpha"], "ppid": 1, "start": "1", "mine": True}
    monkeypatch.setattr(amdx, "_proc_facts", lambda p: dict(facts))
    monkeypatch.setattr(amdx, "_ahp_epoch_of_start", lambda p: now - 30)
    assert amdx._ahp_launch_is_cells(42, "alpha", now)
    assert not amdx._ahp_launch_is_cells(42, "beta", now)                  # another cell's launch
    assert not amdx._ahp_launch_is_cells(42, "alpha", now - 100)           # started after the file says: reused
    assert not amdx._ahp_launch_is_cells(42, "alpha", 1e300)
    facts["mine"] = False
    assert not amdx._ahp_launch_is_cells(42, "alpha", now)                 # another user's
    facts.update(mine=True, argv=["/usr/bin/python3", "-c", "x", "--cell", "alpha"])
    assert not amdx._ahp_launch_is_cells(42, "alpha", now)                 # not an a4sx launch


def test_once_the_holder_is_gone_the_retry_starts_the_cell(host, monkeypatch):
    fd = _hold_lock(host, "alpha", os.getpid(), int(time.time()))
    c = _client(host)
    _create(c, "ahp-session:/one", "alpha")
    _until(host, "ahp-session:/one", lambda s: s["lifecycle"] == "failed")
    c.request("subscribe", {"channel": "ahp-session:/one"})
    chat = host.by_uri["ahp-session:/one"].chat_uri
    c.request("subscribe", {"channel": chat})
    os.close(fd)   # the old launch ended
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", 0.0)
    env = _prompt(c, chat)   # #2309 G2: it retries the start, and the message goes along (a note says so)
    assert "rejectionReason" not in env
    tid = env["action"]["turnId"]
    note = c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/responsePart")
    assert note["action"]["part"]["content"].startswith("«alpha» couldn't start before («alpha» wasn't started: ")
    _until(host, "ahp-session:/one", lambda s: s["lifecycle"] == "ready")
    assert len(_argv_log(host, "alpha")) == 1


def test_a_live_ipc_proxy_of_the_cell_refuses_the_start_too(host, monkeypatch):
    me = amdx._proc_facts(os.getpid())
    row = {"instance_id": "ins_alpha", "name": "alpha", "proxy_pid": os.getpid(), "proxy_start": me["start"],
           "launcher_pid": None, "launcher_start": None, "harness_pid": None, "why": "its parent process can't be read"}
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [dict(row)])
    real = amdx._proc_facts
    monkeypatch.setattr(amdx, "_proc_facts", lambda p: {**me, "argv": ["python3", "ipc_proxy.py", "run", "--mesh-cell",
                                                                         "ins_alpha"]} if p == os.getpid() else real(p))
    c = _client(host)
    _create(c, _uri("alpha"))   # the session list's canonical uri: the same check
    st = _until(host, _uri("alpha"), lambda s: s["lifecycle"] == "failed")
    msg = st["creationError"]["message"]
    assert msg.startswith(f"«alpha» wasn't started: it is already running on this host (a4sx's ipc-proxy, pid "
                          f"{os.getpid()}") and f"`kill {os.getpid()}`" in msg
    assert msg.index("a4sx mesh cell stop alpha") < msg.index("kill")   # the a4sx verb leads
    assert not _argv_log(host, "alpha")


def test_a_registry_row_for_another_process_names_no_pid(host, monkeypatch):
    # a row whose process isn't this cell's proxy (another instance id in its argv): refused, but no pid, no kill
    me = amdx._proc_facts(os.getpid())
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [{
        "instance_id": "ins_alpha", "name": "alpha", "proxy_pid": os.getpid(), "proxy_start": me["start"],
        "launcher_pid": None, "launcher_start": None, "harness_pid": None, "why": None}])
    c = _client(host)
    _create(c, _uri("alpha"))
    st = _until(host, _uri("alpha"), lambda s: s["lifecycle"] == "failed")
    assert st["creationError"]["message"] == amdx.AGENT_HOST_TEXT_CELL_HELD_NO_PID.format(
        name="alpha", what="a4sx's ipc-proxy")


def test_a_forged_registry_entry_is_no_running_cell(tmp_path, monkeypatch):
    reg = tmp_path / "reg"
    reg.mkdir()
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **k: "isl-test")
    monkeypatch.setattr(amdx, "_mesh_registry_dir", lambda island: str(reg))
    monkeypatch.setattr(amdx, "_mesh_secure_dir", lambda d, create=False: True)
    me = amdx._proc_facts(os.getpid())
    # pid 1 with a made-up start time; this test process with its true start but no --mesh-cell in its argv
    (reg / "a.json").write_text(json.dumps({"pid": 1, "proc_start": "12345", "name": "alpha"}))
    (reg / "b.json").write_text(json.dumps({"pid": os.getpid(), "proc_start": me["start"], "name": "alpha"}))
    assert amdx._mesh_running_cells() == []


def test_a_holder_without_a_pid_and_on_windows(monkeypatch):
    t = amdx._ahp_held_text("alpha", {"what": "a4sx's ipc-proxy", "pid": None})
    assert t == amdx.AGENT_HOST_TEXT_CELL_HELD_NO_PID.format(name="alpha", what="a4sx's ipc-proxy")
    assert "Stop-Process" not in t and "kill" not in t and "`a4sx mesh cell stop alpha`" in t
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    t = amdx._ahp_held_text("alpha", {"what": "a4sx's ipc-proxy", "pid": 77, "at": None})
    assert ("check the process first (`Get-Process -Id 77 | Format-List Id,ProcessName,StartTime,Path`) and end it "
            "only if it is still that one (`Stop-Process -Id 77`)") in t


def test_the_holder_probe_never_raises_and_never_creates_the_lock(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **k: "isl-test")
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [])
    assert amdx._ahp_cell_holder(dict(CELLS[0])) is None
    assert not os.path.exists(amdx._ipc_launch_lock_paths("alpha", "isl-test")[0])
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **k: 1 / 0)
    assert amdx._ahp_cell_holder(dict(CELLS[0])) is None


# ---- 2. the real error, and the wait text -----------------------------------------------------------------------
def test_a_failed_starts_prompt_reply_is_its_own_reason_never_still_starting(host, monkeypatch):
    c = _client(host)
    _create(c, _uri("refuse-one"))
    st = _until(host, _uri("refuse-one"), lambda s: s["lifecycle"] == "failed")
    why = st["creationError"]["message"]
    assert why.startswith("a4sx launch didn't start «refuse-one»: ")
    monkeypatch.setattr(host, "retryable", lambda cell: False)   # a session that can't be retried
    c.request("subscribe", {"channel": _uri("refuse-one")})
    c.request("subscribe", {"channel": _uri("refuse-one", "chat")})
    env = _prompt(c, _uri("refuse-one", "chat"))
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_NOT_READY.format(name="refuse-one", why=why)
    assert "still starting" not in env["rejectionReason"]


def test_a_start_still_going_gets_the_wait_text(host):
    c = _client(host)
    _create(c, _uri("slow-one"))
    c.request("subscribe", {"channel": _uri("slow-one")})
    c.request("subscribe", {"channel": _uri("slow-one", "chat")})
    env = _prompt(c, _uri("slow-one", "chat"))
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_STILL_STARTING.format(name="slow-one") == (
        "«slow-one» is still starting; wait a moment and send it again. Its Claude Code hasn't answered yet, so this "
        "message wasn't sent; if the start fails, this session says why.")
    assert "Close this session" not in env["rejectionReason"]
    assert amdx.AGENT_HOST_TEXT_PLAIN_STILL_STARTING.format(name="p").startswith(
        "the plain session «p» is still starting; wait a moment and send it again.")
    # a session that can't be retried or started again (#2309): what does go on
    assert amdx.AGENT_HOST_TEXT_NOT_READY.format(name="a", why="w") == (
        "«a» isn't running (w), and this session can't start it again: start a new session of «a» (New Session, "
        "then «a» in its Cell field); this message wasn't sent")


def test_a_request_an_older_launch_doesnt_take_says_how_to_go_on():
    assert amdx.AGENT_HOST_ATTACH_WHY["bad_request"] == (   # #2309 review: true for a running host and launch
        "its launch didn't take the request (the host and the cell's launch may be from different a4sx versions: "
        "run `a4sx update`, then stop `a4sx agent-host` and start it again; your next message in the cell's session "
        "starts the cell with the new version)")


# ---- 3. a stopped launch's verified tree ends --------------------------------------------------------------------
def test_the_tree_takes_only_verified_descendants(monkeypatch):
    table = {100: 1, 150: 100, 160: 150, 50: 100, 170: 999, 180: 160}
    starts = {100: "1000", 150: "1500", 160: "1600", 50: "500", 170: "1700", 180: "1550"}
    monkeypatch.setattr(amdx, "_ahp_proc_table", lambda: dict(table))
    monkeypatch.setattr(amdx, "_mesh_proc_start", lambda pid: starts.get(pid))
    # 50: its parent's pid, but it started before that parent (a reused pid); 170: another parent; 180: started
    # before its parent 160
    assert sorted(amdx._ahp_tree(100, "1000")) == [(150, "1500"), (160, "1600")]
    assert amdx._ahp_tree(100, "999") == []   # the root isn't the process that was started any more


def test_equal_start_times_pass_for_mesh_cell_stop_but_not_into_the_kill_tree(monkeypatch):
    assert amdx._started_after("1501", "1500") and not amdx._started_after("1499", "1500")
    assert amdx._started_after("1500", "1500")                            # `mesh cell stop`, the cell list: same tick
    assert amdx._started_after("1501", "1500", strict=True) and not amdx._started_after("1500", "1500", strict=True)
    # the kill tree is strict: an equal-start child, and its own child through it, are left alone (fail-safe)
    monkeypatch.setattr(amdx, "_ahp_proc_table", lambda: {100: 1, 150: 100, 160: 150, 170: 100})
    monkeypatch.setattr(amdx, "_mesh_proc_start", lambda pid: {100: "1000", 150: "1000", 160: "2000",
                                                               170: "1001"}.get(pid))
    assert amdx._ahp_tree(100, "1000") == [(170, "1001")]


def test_a_wide_tree_is_cut_at_the_cap_and_says_so(monkeypatch):
    table = {100: 1, **{1000 + i: 100 for i in range(amdx.AHP_TREE_MAX + 50)}}
    monkeypatch.setattr(amdx, "_ahp_proc_table", lambda: dict(table))
    monkeypatch.setattr(amdx, "_mesh_proc_start", lambda pid: "1000" if pid == 100 else "2000")
    cut = []
    got = amdx._ahp_tree(100, "1000", cut)
    assert len(got) == amdx.AHP_TREE_MAX and cut == [True]
    said = []
    cell = amdx._AhpCell(types.SimpleNamespace(say=said.append, cell_title=lambda c, m: "t"), dict(CELLS[0]))
    cell.proc = types.SimpleNamespace(pid=100, poll=lambda: None)
    cell.proc_start = "1000"
    cell._snapshot()
    assert len(cell.tree) == amdx.AHP_TREE_MAX and said == [
        f"«alpha»: its launch has more than {amdx.AHP_TREE_MAX} processes; only {amdx.AHP_TREE_MAX} of them are "
        "watched and ended with it"]


def _sleeper():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    return p, amdx._mesh_proc_start(p.pid)


def test_the_check_and_the_signal_are_one_step(monkeypatch):
    p, start = _sleeper()
    try:
        assert amdx._pf_signal_verified(p.pid, str(int(start) + 1), signal.SIGTERM) == amdx.PF_TEXT_SIGNAL_CHANGED
        assert p.poll() is None
        # the pid gets reused between the snapshot and the kill: the start read through the pinned process differs
        real = amdx._mesh_proc_start
        monkeypatch.setattr(amdx, "_mesh_proc_start", lambda pid: "999999999" if pid == p.pid else real(pid))
        assert amdx._pf_signal_verified(p.pid, start, signal.SIGTERM) == amdx.PF_TEXT_SIGNAL_CHANGED
        time.sleep(0.2)
        assert p.poll() is None
        monkeypatch.setattr(amdx, "_mesh_proc_start", real)
        if hasattr(os, "pidfd_open"):   # the pidfd path, not os.kill
            sent = []
            monkeypatch.setattr(amdx.os, "kill", lambda *a: sent.append(a))
        assert amdx._pf_signal_verified(p.pid, start, signal.SIGTERM) is None
        assert p.wait(5) == -signal.SIGTERM
        if hasattr(os, "pidfd_open"):
            assert sent == []
        # gone: no signal, no error raised
        assert amdx._pf_signal_verified(p.pid, start, signal.SIGTERM) == amdx.PF_TEXT_SIGNAL_CHANGED
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


def _fake_w32(monkeypatch, created, alive=True):
    calls = []

    class Fn:
        def __init__(self, name, impl):
            self.name, self.impl = name, impl

        def __call__(self, *a):
            calls.append((self.name, a))
            return self.impl(*a)

    class DWORD:
        def __init__(self):
            self.value = 0

    class FILETIME:
        def __init__(self):
            self.dwHighDateTime = self.dwLowDateTime = 0

    def exit_code(h, code):
        code.value = 259 if alive else 0
        return 1

    def times(h, c0, *rest):
        c0.dwHighDateTime, c0.dwLowDateTime = created >> 32, created & 0xFFFFFFFF
        return 1
    k32 = types.SimpleNamespace(OpenProcess=Fn("OpenProcess", lambda *a: 77), GetExitCodeProcess=Fn("exit", exit_code),
                                GetProcessTimes=Fn("times", times), TerminateProcess=Fn("TerminateProcess",
                                                                                        lambda h, rc: 1),
                                CloseHandle=Fn("CloseHandle", lambda h: 1))
    w = types.SimpleNamespace(DWORD=DWORD, FILETIME=FILETIME, HANDLE=object, BOOL=object, UINT=object)
    monkeypatch.setattr(amdx, "_pf_w32", lambda: {"ctypes": types.SimpleNamespace(byref=lambda x: x), "w": w,
                                                  "k32": k32})
    return calls


def test_windows_terminates_through_the_one_checked_handle_with_exit_code_15(monkeypatch):
    calls = _fake_w32(monkeypatch, created=133000000000000123)
    assert amdx._pf_win_terminate_verified(4242, "133000000000000123") is None
    names = [n for n, _a in calls]
    assert names == ["OpenProcess", "exit", "times", "TerminateProcess", "CloseHandle"]
    assert calls[0][1] == (0x0001 | 0x1000, False, 4242) and calls[3][1] == (77, 15)   # SIGTERM's code, as before
    calls = _fake_w32(monkeypatch, created=133000000000000999)   # the pid now belongs to another process
    assert amdx._pf_win_terminate_verified(4242, "133000000000000123") == amdx.PF_TEXT_SIGNAL_CHANGED
    assert "TerminateProcess" not in [n for n, _a in calls] and calls[-1][0] == "CloseHandle"
    calls = _fake_w32(monkeypatch, created=133000000000000123, alive=False)
    assert amdx._pf_win_terminate_verified(4242, "133000000000000123") == amdx.PF_TEXT_SIGNAL_CHANGED
    assert "TerminateProcess" not in [n for n, _a in calls]


def test_without_pidfds_it_checks_then_kills(monkeypatch):
    p, start = _sleeper()
    try:
        monkeypatch.delattr(amdx.os, "pidfd_open", raising=False)
        assert amdx._pf_signal_verified(p.pid, "1", signal.SIGTERM) == amdx.PF_TEXT_SIGNAL_CHANGED
        assert p.poll() is None
        assert amdx._pf_signal_verified(p.pid, start, signal.SIGTERM) is None and p.wait(5) == -signal.SIGTERM
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


def test_mesh_cell_stop_uses_the_one_step_signal(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_pf_signal_verified", lambda pid, start, sig, start_of=None: seen.append((pid, start))
                        or None)
    assert amdx._mesh_signal_one(42, "7", signal.SIGTERM) is None and seen == [(42, "7")]


def _linux_start(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            s = f.read()
    except OSError:
        return None
    fields = s[s.rindex(")") + 2:].split(" ")
    return None if fields[0] == "Z" else fields[19]


def _linux_table():
    out = {}
    for n in os.listdir("/proc"):
        if n.isdigit():
            try:
                with open(f"/proc/{n}/stat") as f:
                    s = f.read()
                out[int(n)] = int(s[s.rindex(")") + 2:].split(" ")[1])
            except (OSError, ValueError):
                pass
    return out


def _alive(pid):
    return _linux_start(pid) is not None


LAUNCH = r"""
import os, subprocess, sys
kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"], start_new_session=True)
print(kid.pid, flush=True)
sys.stdin.read()          # Claude Code's stdin: the launch ends when the host closes it, and leaves its child
"""


def _cell_with_launch(monkeypatch, win: bool):
    said = []
    h = types.SimpleNamespace(lock=threading.RLock(), say=said.append, error=said.append,
                              cell_title=lambda c, m: "alpha (testmesh)", active_changed=lambda: None)
    if win:   # Windows semantics without Windows: the table, start times and the one-handle kill from /proc stand in
        monkeypatch.setattr(amdx, "pf_win", lambda: True)
        monkeypatch.setattr(amdx, "_pf_win_proc_table", _linux_table)
        monkeypatch.setattr(amdx, "_mesh_proc_start", _linux_start)

        def terminate(pid, start):
            if _linux_start(pid) != str(start):
                return amdx.PF_TEXT_SIGNAL_CHANGED
            os.kill(pid, signal.SIGKILL)   # TerminateProcess
            return None
        monkeypatch.setattr(amdx, "_pf_win_terminate_verified", terminate)
    cell = amdx._AhpCell(h, dict(CELLS[0]))
    p = subprocess.Popen([sys.executable, "-c", LAUNCH], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    kid = int(p.stdout.readline())
    cell.proc, cell.proc_start, cell.job = p, _linux_start(p.pid), None   # NO_JOB_WIN: no job object
    threading.Thread(target=cell._write_stdin, daemon=True).start()
    return cell, p, kid, said


@pytest.mark.parametrize("win", [True, False])
def test_closing_the_last_session_ends_the_launchs_tree_without_a_job_object(monkeypatch, win):
    stranger = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])   # not of the launch
    cell, p, kid, said = _cell_with_launch(monkeypatch, win)
    try:
        assert _alive(kid)
        cell.stop()   # dispose of the last session
        assert p.poll() is not None and not _alive(kid)
        assert stranger.poll() is None and _alive(stranger.pid)   # never a pid that isn't a verified descendant
        assert cell.survived == [] and any("ended 1 process(es) its launch had left running" in x for x in said)
    finally:
        stranger.kill()
        stranger.wait()
        if _alive(kid):
            os.kill(kid, signal.SIGKILL)


def test_a_start_timeout_kill_ends_the_tree_too_and_never_walks_it_under_the_host_lock(monkeypatch):
    cell, p, kid, said = _cell_with_launch(monkeypatch, True)
    held = []
    real_tree = amdx._ahp_tree
    monkeypatch.setattr(amdx, "_ahp_tree", lambda *a: held.append(cell.h.lock._is_owned()) or real_tree(*a))
    cell.h.emit = lambda *a, **k: None
    cell.h.start_timeout = 1.0
    cell.started = True
    try:
        cell._start_timeout()
        assert cell.ended
        assert cell.idle_ev.wait(15) and held == [False]
        assert p.poll() is not None and not _alive(kid)
    finally:
        if _alive(kid):
            os.kill(kid, signal.SIGKILL)


def test_a_survivor_is_said_with_its_pid(monkeypatch):
    cell, p, kid, said = _cell_with_launch(monkeypatch, False)
    monkeypatch.setattr(amdx, "AHP_ORPHAN_GRACE_S", 0.1)
    monkeypatch.setattr(amdx, "AHP_ORPHAN_KILL_WAIT_S", 0.2)
    real_end = amdx._ahp_end_one
    monkeypatch.setattr(amdx, "_ahp_end_one",
                        lambda pid, st, hard=False: None if pid == kid else real_end(pid, st, hard))
    try:
        cell.stop()
        assert cell.survived == [kid]
        want = amdx.AGENT_HOST_TEXT_SURVIVED.format(name="alpha", n=1, pids=str(kid),
                                                    check=f"`ps -o pid,lstart,args -p {kid}`", kill=f"`kill {kid}`")
        assert want in said and want == (
            f"«alpha»: after the agent host stopped its launch, 1 process(es) of a4sx's launch still run (pid {kid}) "
            "and the host couldn't end them. They may hold the cell's mesh name and message pipe, so its next start "
            "here is refused until they end. Run `a4sx mesh cell stop alpha`; if that can't confirm them, check them "
            f"first (`ps -o pid,lstart,args -p {kid}`) and end them only if they are still those (`kill {kid}`). Then "
            "open «alpha» again")
    finally:
        os.kill(kid, signal.SIGKILL)


# ---- 4/5. status, the list, and a second open while the first start goes on -------------------------------------
def test_status_and_the_list_drop_a_closed_cell(host):
    c = _client(host)
    _create(c, _uri("alpha"))
    _until(host, _uri("alpha"), lambda s: s["lifecycle"] == "ready")
    assert host.status.d["open"] == ["alpha (testmesh)"]
    row = next(x for x in c.request("listSessions")["result"]["items"] if x["resource"] == _uri("alpha"))
    assert row["_meta"]["a4sx/running"] is True
    run = host.by_uri[_uri("alpha")]
    assert c.request("disposeSession", {"channel": _uri("alpha")}).get("result", 1) is None
    assert host.status.d["open"] == []
    row = next(x for x in c.request("listSessions")["result"]["items"] if x["resource"] == _uri("alpha"))
    assert row["_meta"]["a4sx/running"] is False
    run.done_ev.wait(15)
    assert not run.launch_alive()


def test_a_second_open_while_the_first_start_goes_on_waits_and_a_later_one_joins(host, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "1.5")
    c = _client(host)
    _create(c, _uri("alpha"))   # opened from the list: still starting
    # 0.59.0 (revised C): a New Session of it joins the starting session (the same conversation), no -32003
    assert c.request("createSession", {"channel": "ahp-session:/two", "provider": "a4sx-cell",
                                       "config": {"cell": "alpha"}})["result"] is None
    assert host.by_uri["ahp-session:/two"] is host.by_uri[_uri("alpha")]
    r = c.request("createSession", {"channel": "ahp-session:/two-b", "provider": "a4sx-cell",
                                    "config": {"cell": "alpha", "conversation": "new"}})
    assert r["error"] == {"code": -32003, "message": amdx.AGENT_HOST_TEXT_CELL_STARTING.format(   # phase 4: wait
        name="alpha", title="alpha (testmesh)")}
    # the first start completes (#3090: and the launcher's "main", read by another thread, came too)
    _until(host, _uri("alpha"), lambda s: s["lifecycle"] == "ready" and host.by_uri[_uri("alpha")].attach_ok)
    assert len(_argv_log(host, "alpha")) == 1
    assert c.request("createSession", {"channel": "ahp-session:/three", "provider": "a4sx-cell", "config": {
        "cell": "alpha", "conversation": "new"}}).get("result", 1) is None   # another session (phase 4)
    three = host.by_uri["ahp-session:/three"]
    assert three.attached and three.run is host.by_uri[_uri("alpha")]
    _until(host, "ahp-session:/three", lambda s: s["lifecycle"] == "ready")
    assert len(_argv_log(host, "alpha")) == 1   # never a second launch


def test_a_reopen_right_after_closing_waits_for_the_sweep_and_never_blames_the_hosts_own_leftover(host, monkeypatch):
    orphans = host.dir / "orphans"
    monkeypatch.setenv("AHP_FAKE_ORPHAN", str(orphans))
    monkeypatch.setattr(amdx, "AHP_ORPHAN_GRACE_S", 1.0)

    def rows(config=None):   # the leftover "proxy" is live in the registry for this cell while it runs
        out = []
        for ln in (orphans.read_text().split() if orphans.exists() else []):
            pid = int(ln)
            f = amdx._proc_facts(pid)
            if f is not None and not amdx._ahp_zombie(pid):
                out.append({"instance_id": "ins_alpha", "name": "alpha", "proxy_pid": pid, "proxy_start": f["start"],
                            "launcher_pid": None, "launcher_start": None, "harness_pid": None, "why": None})
        return out
    monkeypatch.setattr(amdx, "_mesh_running_cells", rows)
    c = _client(host)
    _create(c, _uri("alpha"))
    _until(host, _uri("alpha"), lambda s: s["lifecycle"] == "ready")
    first = host.by_uri[_uri("alpha")]
    assert rows()   # the slow-dying child runs
    monkeypatch.delenv("AHP_FAKE_ORPHAN")
    c.request("disposeSession", {"channel": _uri("alpha")})
    _create(c, _uri("alpha"))   # at once: the previous stop's sweep still goes on
    st = _until(host, _uri("alpha"), lambda s: s["lifecycle"] in ("ready", "failed"), secs=30)
    assert st["lifecycle"] == "ready", st.get("creationError")
    assert host.by_uri[_uri("alpha")] is not first and first.idle_ev.is_set() and not rows()
    assert not any("wasn't started" in e for e in host.status.errors)


# ---- the help texts ---------------------------------------------------------------------------------------------


def test_the_reconnect_texts_name_the_agents_window():
    for t in (amdx.AGENT_HOST_TEXT_HOST_STOPPING, amdx.AGENT_HOST_TEXT_HTTP_TOKEN, amdx.AGENT_HOST_TEXT_REFUSED_TOKEN,
              amdx.AGENT_HOST_TEXT_REFUSED_TOKEN_VSCODE, amdx.AGENT_HOST_TEXT_VSCODE_RELOAD,
              amdx.AGENT_HOST_TEXT_VSCODE_CONNECTS, amdx.AGENT_HOST_TEXT_VSCODE_REFRESHED,
              amdx.AGENT_HOST_TEXT_VSCODE_RUNNING):
        # 0.59.27: "close the Agents window and open it again", or as a sentence "Agents window, close it and open it
        # again"; either way the Agents window is closed and opened, never reloaded
        assert "Agents window" in t and "open it again (Chat: Open Agents Window)" in t, t
        assert "Reload Window)" not in t and "run Developer: Reload Window" not in t, t
    assert amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha") == (
        "The a4sx agent host stopped (Ctrl-C, or the system ended it), so «alpha» isn't running any more and nothing "
        "you send here reaches it. To go on, run `a4sx agent-host` in a terminal, then close VS Code's Agents window "
        "and open it again (Chat: Open Agents Window); a message in a cell's session starts it again on its last "
        "conversation")
