"""`a4sx agent-host` on native Windows, step 2 (CLI 0.40.0): the host's process side, simulated on Linux.

- the hold channel is pf_socketpair's loopback TCP pair (no name: its listener is gone once the pair exists; both
  ends are checked; SO_EXCLUSIVEADDRUSE on the one-shot listener), and the launch inherits its end through its
  STARTUPINFO handle list only (_ahp_win_spawn), in a kill-on-close job object with its own process group and a
  hidden console;
- end to end over a real WebSocket with the fake cell of the phase-2 tests: a held message is delivered only on
  Deliver, over the TCP pair; a launch that never answers is ended through its job (the whole tree);
- the launch hands the handle to the ipc-proxy as `--host-control-handle`, lists it in the proxy's handle list as is
  (no msvcrt), closes it with closesocket (never os.close), and gives Claude Code its std pipes explicitly;
- the WebSocket listener takes SO_EXCLUSIVEADDRUSE on Windows; the host starts on Windows (no refusal).

What only a real Windows PC shows (Winsock inheriting the SOCKET through the handle lists, the job teardown, the
hidden console, VS Code connecting) has to be tried there.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import types

import pytest

from tests.test_cli_agent_host_p2 import (CELLS, FAKE, _answer, _client, _ended, _held, _open, _pair_ops,  # noqa: F401
                                          _ready, _uri, amdx)


# ---- the pair ---------------------------------------------------------------------------------------------------
def test_the_windows_pair_is_connected_loopback_tcp_with_no_name_left():
    a, b = amdx.pf_socketpair(win=True)
    try:
        assert a.family == b.family == socket.AF_INET and a.type == b.type == socket.SOCK_STREAM
        assert a.getpeername() == b.getsockname() and b.getpeername() == a.getsockname()
        a.sendall(b"ping\n")
        assert b.recv(16) == b"ping\n"
        port = a.getpeername()[1]
        with pytest.raises(OSError):   # the listener it came from is closed: nobody can connect to the pair
            socket.create_connection(("127.0.0.1", port), timeout=2)
    finally:
        a.close()
        b.close()


def _socket_ns(**over):
    ns = types.SimpleNamespace(**{k: getattr(socket, k) for k in dir(socket) if not k.startswith("__")})
    for k, v in over.items():
        setattr(ns, k, v)
    return ns


def test_the_windows_pair_refuses_a_connect_that_reached_another_listener(monkeypatch):
    other = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    other.bind(("127.0.0.1", 0))
    other.listen(1)
    try:   # as if another program had taken the port: our client is connected elsewhere
        monkeypatch.setattr(amdx, "_pf_socket", _socket_ns(
            create_connection=lambda addr, timeout=None: socket.create_connection(other.getsockname(), timeout)))
        with pytest.raises(OSError, match="another listener"):
            amdx.pf_socketpair(win=True)
    finally:
        other.close()


def test_the_windows_pair_listener_is_exclusive(monkeypatch):
    seen = []

    class Rec(socket.socket):
        def setsockopt(self, level, opt, value, *rest):
            seen.append((level, opt, value))
            return super().setsockopt(level, opt, value, *rest)
    monkeypatch.setattr(amdx, "_pf_socket", _socket_ns(socket=Rec))
    monkeypatch.setattr(amdx, "PF_SO_EXCLUSIVEADDRUSE", socket.SO_KEEPALIVE)   # Windows' -5 has no Linux twin
    a, b = amdx.pf_socketpair(win=True)
    a.close()
    b.close()
    assert seen == [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]


def test_the_windows_pair_gives_up_after_its_deadline_when_only_strangers_connect(monkeypatch):
    """#2223 review: a local program that keeps connecting to the one-shot listener can't hold the caller: the
    whole pair is bounded (5 s), each stranger's connection is closed, and the error says why (ETIMEDOUT)."""
    import errno
    import time
    strangers, spare = [], []

    class Rec(socket.socket):
        def accept(self):
            time.sleep(0.05)
            x, y = socket.socketpair()
            strangers.append(x)
            spare.append(y)
            return x, ("127.0.0.9", 40000)
    monkeypatch.setattr(amdx, "_pf_socket", _socket_ns(socket=Rec))
    t0 = time.monotonic()
    try:
        with pytest.raises(OSError) as ei:
            amdx.pf_socketpair(win=True)
        took = time.monotonic() - t0
        assert ei.value.errno == errno.ETIMEDOUT and 4.5 <= took <= 7.5
        assert strangers and all(x.fileno() == -1 for x in strangers)   # every stranger's socket closed
    finally:
        for y in spare:
            y.close()


def test_the_platform_block_has_the_exclusive_constant_in_both_files():
    from tests.test_windows_native import ipc
    assert ipc.PF_SO_EXCLUSIVEADDRUSE == amdx.PF_SO_EXCLUSIVEADDRUSE == getattr(socket, "SO_EXCLUSIVEADDRUSE", None)


# ---- the spawn ----------------------------------------------------------------------------------------------------
class FakeSI:
    def __init__(self):
        self.lpAttributeList = None


def test_the_launch_inherits_its_pair_end_and_nothing_else(monkeypatch):
    seen = {}

    class P:
        pid = 4242

        def __init__(self, argv, **kw):
            seen["argv"], seen["kw"] = argv, kw
            seen["inheritable"] = theirs.get_inheritable()
    monkeypatch.setattr(subprocess, "STARTUPINFO", FakeSI, raising=False)
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: ("job", p.pid))
    monkeypatch.setattr(amdx, "_pf_win_harden_child", lambda p: True)   # 0.40.1: created suspended, then these
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: 0)   # STATUS_SUCCESS
    mine, theirs = amdx.pf_socketpair(win=True)
    h = theirs.fileno()
    try:
        p, job = amdx._ahp_win_spawn(["python", "amdx.py", "launch"], theirs, "/w")
        kw = seen["kw"]
        assert job == ("job", 4242) and seen["inheritable"] is True
        assert kw["startupinfo"].lpAttributeList == {"handle_list": [h]}   # Popen adds the 3 std pipes, nothing more
        assert kw["close_fds"] is True and "pass_fds" not in kw and kw["cwd"] == "/w"
        assert kw["stdin"] == kw["stdout"] == kw["stderr"] == subprocess.PIPE
        assert kw["creationflags"] == 0x200 | 0x08000000 | 0x4   # own process group, hidden console, suspended
        assert theirs.fileno() == -1                       # the host's copy is closed
    finally:
        mine.close()
        theirs.close()


def test_a_failed_spawn_closes_the_hosts_copy_too(monkeypatch):
    monkeypatch.setattr(subprocess, "STARTUPINFO", FakeSI, raising=False)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError(2, "not found")))
    mine, theirs = amdx.pf_socketpair(win=True)
    with pytest.raises(OSError):
        amdx._ahp_win_spawn(["x"], theirs, "/w")
    assert theirs.fileno() == -1
    mine.close()


# ---- end to end, the host's Windows branch on Linux -----------------------------------------------------------------
@pytest.fixture
def winhost(tmp_path, monkeypatch):
    """A host that takes its Windows branch (pf_win), with _ahp_win_spawn's handle list played by pass_fds and the
    job object by a recorder whose terminate kills the launch."""
    monkeypatch.setenv("AHP_FAKE_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
        "--", *amdx.AHP_CLAUDE_ARGS])
    jobs = {"made": [], "terminated": [], "closed": []}

    def spawn(argv, theirs, cwd, extra=()):
        assert theirs.family == socket.AF_INET and all(x.family == socket.AF_INET for x in extra)   # TCP pairs
        socks = (theirs, *extra)
        try:
            if os.name == "nt":
                for so in socks:
                    so.set_inheritable(True)
                si = subprocess.STARTUPINFO()
                si.lpAttributeList = {"handle_list": [so.fileno() for so in socks]}
                p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     cwd=cwd, startupinfo=si, close_fds=True)
            else:
                p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     cwd=cwd, pass_fds=tuple(so.fileno() for so in socks), close_fds=True)
        finally:
            for so in socks:
                so.close()
        job = ("job", p.pid)
        jobs["made"].append(job)
        jobs[job] = p
        return p, job
    monkeypatch.setattr(amdx, "_ahp_win_spawn", spawn)

    def terminate(job):
        jobs["terminated"].append(job)
        jobs[job].kill()
        return True
    monkeypatch.setattr(amdx, "_pf_win_job_terminate", terminate)
    monkeypatch.setattr(amdx, "_pf_win_handle_close", lambda job: jobs["closed"].append(job))
    said = []
    h = amdx._AhpHost(amdx._AgentHostTokenMemory(), {"launch_flags": []}, str(tmp_path), said.append,
                      cells=lambda: [dict(c) for c in CELLS], start_timeout=2.0)
    _addr, port = h.listen("127.0.0.1", 0)
    h.port, h.said, h.dir, h.jobs = port, said, tmp_path, jobs
    yield h
    h.stop()


def test_windows_host_delivers_a_held_message_only_on_deliver_over_the_tcp_pair(winhost):
    c = _client(winhost)
    _ready(c)
    req = _held(c, winhost)
    assert _pair_ops(winhost) == []   # held: nothing delivered on its own
    _answer(c, req, "accept", "deliver")
    st = c.wait(lambda e: e["action"]["type"] == "chat/turnStarted" and "delivered because you chose Deliver"
                in e["action"]["message"]["text"], what="the delivered turn")["action"]
    _ended(c, st["turnId"])
    assert _pair_ops(winhost) == [("deliver", req["id"].split("-")[2])]
    assert len(winhost.jobs["made"]) == 1


def test_windows_host_ends_a_launch_that_never_answers_through_its_job(winhost):
    c = _client(winhost)
    _open(c, "slow-one")
    env = c.wait(lambda e: e["action"]["type"] == "session/creationFailed", timeout=20)
    assert env["action"]["error"]["message"] == amdx.AGENT_HOST_TEXT_START_TIMEOUT.format(name="slow-one", s=2)
    job = winhost.jobs["made"][0]
    import time
    deadline = time.time() + 10   # the end comes just after the refusal is said: wait for it (raced under load)
    while job not in winhost.jobs["terminated"] and time.time() < deadline:
        time.sleep(0.05)
    assert winhost.jobs["terminated"] == [job]   # the whole tree, not TerminateProcess of the launch alone
    deadline = time.time() + 10
    while job not in winhost.jobs["closed"] and time.time() < deadline:
        time.sleep(0.05)
    assert winhost.jobs["closed"] == [job]       # closed once the launch is gone (kills what it left behind)


def test_windows_host_without_a_job_object_says_so_and_runs(winhost, monkeypatch):
    real = amdx._ahp_win_spawn
    monkeypatch.setattr(amdx, "_ahp_win_spawn",
                        lambda argv, theirs, cwd, extra=(): (real(argv, theirs, cwd, extra)[0], None))
    c = _client(winhost)
    _ready(c)
    monkeypatch.setattr(amdx, "_pf_win_last_error", lambda: "Windows error 5")
    c2 = _client(winhost)
    _ready(c2, "alpha")
    text = amdx.AGENT_HOST_TEXT_NO_JOB_WIN.format(name="alpha", why="Windows error 5")
    assert any(t.startswith("«alpha»: Windows didn't let the agent host") for t in winhost.said)
    assert "mesh cell stop alpha" in text and "Windows error 5" in text


def test_a_job_is_closed_once_and_never_terminated_after(monkeypatch):
    # review of #2194: _kill and _wait share job_lock, so a closed job handle (whose number Windows may reuse for
    # another cell's job) is never terminated
    closed, killed = [], []
    monkeypatch.setattr(amdx, "_pf_win_handle_close", closed.append)
    monkeypatch.setattr(amdx, "_pf_win_job_terminate", lambda j: killed.append(j) or True)
    cell = amdx._AhpCell(types.SimpleNamespace(cell_title=lambda c, m: "t"), dict(CELLS[0]))
    cell.job = 99
    terminated = []
    cell.proc = types.SimpleNamespace(poll=lambda: None, wait=lambda timeout=None: 0,
                                      terminate=lambda: terminated.append(1), kill=lambda: None)
    cell._close_job()
    cell._close_job()
    cell._kill()
    assert closed == [99] and killed == [] and terminated == [1]   # the launch alone, never a stale job handle


def test_windows_nondumpable_refusal_has_the_windows_fix():
    t = amdx.AGENT_HOST_TEXT_NONDUMPABLE_WIN
    assert "SetSecurityInfo" in t and "runas" in t and "nothing was started" in t and "debugger" not in t


def test_windows_listener_is_exclusive(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "PF_SO_EXCLUSIVEADDRUSE", socket.SO_KEEPALIVE)   # stands in for Windows' -5
    h = amdx._AhpHost(amdx._AgentHostTokenMemory(), {"launch_flags": []}, str(tmp_path), lambda t: None,
                      cells=lambda: [])
    h.listen("127.0.0.1", 0)
    try:
        assert h.lsock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 1
        assert h.lsock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0   # never SO_REUSEADDR there
    finally:
        h.stop()


def test_the_host_starts_on_windows(monkeypatch):
    import inspect
    src = inspect.getsource(amdx.cmd_agent_host)
    assert "pf_win()" not in src.split("_agent_host_bind(a.host)")[0]   # no Windows refusal before the start
    assert not hasattr(amdx, "AGENT_HOST_TEXT_WIN") and not hasattr(amdx, "IPC_TEXT_HOST_FD_WIN")


# ---- the launch side ------------------------------------------------------------------------------------------------
def test_the_proxy_gets_the_handle_as_host_control_handle(monkeypatch, tmp_path):
    sock = amdx._PfWinSock(777)
    monkeypatch.setattr(amdx, "_mesh_open_key_fd", lambda key: os.open(os.devnull, os.O_RDONLY))
    pre = {"mesh": {"tier": "reduced", "key": str(tmp_path / "k"), "mesh_id": "msh_" + "a" * 32,
                    "registry": "https://r.example", "mesh_name": "m", "cell": {"name": "c", "instance_id": "ins_x"}},
           "cfg": None, "name": "c", "proxy_path": "/p/ipc_proxy.py", "host_fd": sock}
    (tmp_path / "k").write_text("x")
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, "/p/ipc_proxy.py", {"cell": True, "host_hold": True})
    monkeypatch.setattr(amdx, "_mesh_proxy_client_info", lambda p: False)
    monkeypatch.setattr(amdx, "_mesh_key_root", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_mesh_recheck", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_ipc_listen_parse", lambda x: x)
    holder = {}
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), holder)
    try:
        assert argv[argv.index("--host-control-handle") + 1] == "777" and "--host-control-fd" not in argv
        assert sock in fds and holder["host_stdio"] is True
    finally:
        for fd in fds:
            if not isinstance(fd, amdx._PfWinSock):
                os.close(fd)


def test_a_socket_handle_is_listed_as_is_and_closed_with_closesocket(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx.os, "set_handle_inheritable", lambda h, v: seen.append((h, v)), raising=False)
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(
        get_osfhandle=lambda fd: pytest.fail("a SOCKET is no CRT fd")))
    assert amdx._pf_win_inheritable(amdx._PfWinSock(888)) == 888 and seen == [(888, True)]
    closed = []
    monkeypatch.setattr(amdx, "_pf_win_closesocket", closed.append)
    monkeypatch.setattr(amdx.os, "close", lambda fd: pytest.fail(f"os.close({fd}) of a SOCKET handle"))
    amdx._launch_close_pass_fds((amdx._PfWinSock(888),), set())
    assert closed == [888]


def test_claude_code_gets_the_launch_pipes_under_the_host_on_windows(monkeypatch):
    starts = []

    class P:
        def __init__(self, argv, **kw):
            starts.append((argv, kw))
            self.pid, self.returncode, self._handle = 100 + len(starts), 0, 0

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(subprocess, "STARTUPINFO", FakeSI, raising=False)
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(amdx, "_pf_win_inheritable", lambda fd: int(fd))
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: None)
    monkeypatch.setattr(amdx, "_pf_win_harden_child", lambda p: True)
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: 0)   # STATUS_SUCCESS
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)
    monkeypatch.setattr(amdx, "_wait_harness", lambda child, on_tick=None: 0)
    monkeypatch.setattr(amdx, "_pf_win_stop", lambda p: None)
    for host_stdio in (True, False):
        starts.clear()
        holder = {"host_stdio": True} if host_stdio else {}
        amdx._ipc_supervise_win(["claude"], {}, ["proxy"], {}, None, (amdx._PfWinSock(5),), None, holder)
        harness, proxy = starts
        want = {"stdin": 0, "stdout": 1, "stderr": 2} if host_stdio else {}
        assert {k: harness[1][k] for k in ("stdin", "stdout", "stderr") if k in harness[1]} == want
        assert "startupinfo" not in harness[1]                               # Claude Code: no handle list of ours
        assert proxy[1]["startupinfo"].lpAttributeList == {"handle_list": [5]}   # the proxy: the channel
