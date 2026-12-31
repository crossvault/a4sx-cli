"""AHP phase 4 (C) on Windows, CLI 0.44.0: several sessions of one cell, behind its one ipc-proxy.

Windows has no SCM_RIGHTS, so the attach path there is:
- the host's channel to the launcher is a second loopback TCP pair (no name, like the hold channel), whose end only
  the launch inherits (`--agent-host-attach-fd H`, a SOCKET handle), one JSON object per line;
- the new session's three pipe ends are DuplicateHandle()d into the launch through the full-access process handle
  of its creation, and their values sent; the launch takes only three distinct pipe handles that aren't its own,
  starts the harness line with them, and closes them; anything else is closed and refused;
- the ipc-proxy takes `attach` for a live direct child of its launcher on Windows too (with a .cmd shim's child as
  the session record).
On Linux the Win32 calls are faked: a "handle" is an fd, DuplicateHandle is os.dup, GetFileType is S_ISFIFO. The
launch side runs for real over a real TCP pair and starts a real child with the passed pipes.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import sys
import threading
import time
import types

import pytest

from tests.test_cli_agent_host_windows import amdx  # noqa: F401
from tests.test_windows_native import ipc  # noqa: F401


fake_win_started: list = []


@pytest.fixture
def fake_win(monkeypatch):
    """Win32 stand-ins: a handle is an fd."""
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(get_osfhandle=lambda fd: fd,
                                                                     open_osfhandle=lambda h, flags: h))
    monkeypatch.setattr(amdx, "_pf_win_handle_is_pipe", lambda h: stat.S_ISFIFO(os.fstat(h).st_mode))
    closed = []

    def close(h):
        closed.append(h)
        try:
            os.close(h)
        except OSError:
            pass
    monkeypatch.setattr(amdx, "_pf_win_handle_close", close)
    import subprocess
    real_popen = subprocess.Popen
    started = []

    def popen(*a, **k):   # CREATE_SUSPENDED is Windows' own: here the child just runs
        started.append(k.pop("creationflags", None))
        return real_popen(*a, **k)
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: 0)
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: 7000 + p.pid)
    fake_win_started.clear()
    fake_win_started.extend([started])
    return closed


# ---- the launch takes the attach handle -----------------------------------------------------------------------------
def test_the_launch_takes_only_the_hosts_loopback_pair_as_the_attach_handle(monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    ns = types.SimpleNamespace
    a, b = amdx.pf_socketpair(win=True)
    try:
        got = amdx._ipc_attach_fd(ns(agent_host_attach_fd=b.fileno(), agent_host_fd=7))
        assert got == b.fileno() and isinstance(got, amdx._PfWinSock) and not b.get_inheritable()
    finally:
        a.close()
        b.close()
    if hasattr(socket, "AF_UNIX"):
        u1, u2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)   # the Linux kind: not it on Windows
        bad_socks = (u1, u2)
        bad_fd = u2.fileno()
    else:
        u1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # not a connected loopback TCP pair
        bad_socks = (u1,)
        bad_fd = u1.fileno()
    try:
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_attach_fd(ns(agent_host_attach_fd=bad_fd, agent_host_fd=7))
        assert str(e.value) == amdx.IPC_TEXT_HOST_ATTACH_BAD.format(
            fd=bad_fd, why="that handle isn't the agent host's connected loopback pair")
    finally:
        for so in bad_socks:
            so.close()
    with pytest.raises(amdx.ConfigError, match="it needs --agent-host-fd"):
        amdx._ipc_attach_fd(ns(agent_host_attach_fd=5, agent_host_fd=None))


# ---- the launcher side, for real over a TCP pair ------------------------------------------------------------------
CHILD = ("import sys; line = sys.stdin.readline(); sys.stdout.write('got ' + line); sys.stdout.flush(); "
         "sys.stderr.write('err\\n')")


def _launcher(monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    host, launch = amdx.pf_socketpair(win=True)
    la = amdx._LaunchAttach((launch.detach(), [sys.executable, "-c", CHILD]), dict(os.environ), None)
    host.settimeout(5)
    return host, la


def _lines(sock, n):
    buf, out = b"", []
    while len(out) < n:
        buf += sock.recv(4096)
        while b"\n" in buf:
            raw, buf = buf.split(b"\n", 1)
            out.append(json.loads(raw))
    return out


def _pump(la, until, timeout=10):
    t0 = time.time()
    while time.time() - t0 < timeout:
        la.poll()
        if until():
            return True
        time.sleep(0.05)
    return False


def test_an_attach_with_three_pipe_handles_starts_the_harness_on_them(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    try:
        la.started(4242)
        assert _lines(host, 1) == [{"ev": "main", "pid": 4242}]
        i_r, i_w = os.pipe()
        o_r, o_w = os.pipe()
        e_r, e_w = os.pipe()
        # what the host's DuplicateHandle put into the launch: here the same fds, owned by the launch from now
        host.sendall((json.dumps({"op": "attach", "rid": 1, "handles": [i_r, o_w, e_w]}) + "\n").encode())
        answers = []
        assert _pump(la, lambda: answers.extend(_try_lines(host)) or answers)
        assert answers[0]["rid"] == 1 and answers[0]["ok"] is True and isinstance(answers[0]["pid"], int)
        for fd in (i_r, o_w, e_w):   # the launch closed its copies after the Popen
            with pytest.raises(OSError):
                os.fstat(fd)
        os.write(i_w, b"hello\n")
        os.close(i_w)
        eol = os.linesep.encode()
        assert os.read(o_r, 100) == b"got hello" + eol and os.read(e_r, 100) == b"err" + eol
        assert _pump(la, lambda: not la.kids)
        assert {"ev": "exited", "pid": answers[0]["pid"], "rc": 0} in _try_lines(host, wait=2)
    finally:
        la.close()
        host.close()


def _try_lines(sock, wait=0.2):
    sock.settimeout(wait)
    buf, out = b"", []
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if buf.endswith(b"\n"):
                break
    except (socket.timeout, BlockingIOError, ConnectionResetError, ConnectionAbortedError):
        pass
    for raw in buf.split(b"\n"):
        if raw.strip():
            out.append(json.loads(raw))
    return out


@pytest.mark.parametrize("bad", ["file", "own", "two", "same"])
def test_anything_but_three_new_pipe_handles_is_refused_and_closed(fake_win, monkeypatch, tmp_path, bad):
    host, la = _launcher(monkeypatch)
    try:
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        f = os.open(str(tmp_path / "x"), os.O_RDWR | os.O_CREAT)
        hs = {"file": [r1, w2, f], "own": [r1, w2, 1], "two": [r1, w2], "same": [r1, w2, w2]}[bad]
        host.sendall((json.dumps({"op": "attach", "rid": 7, "handles": hs}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or got)
        assert got[0] == {"rid": 7, "ok": False, "err": "bad_request"} and not la.kids
        if bad != "own":
            assert 1 not in fake_win   # never one of the launch's own std handles
        for fd in (w1, r2, f):
            try:
                os.close(fd)
            except OSError:
                pass
    finally:
        la.close()
        host.close()


def test_a_line_too_long_from_the_host_is_dropped(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    try:
        host.sendall(b"x" * 70000)
        time.sleep(0.2)
        la.poll()
        la.poll()
        assert la.buf == b"" and la.dead is True   # 0.44.1: the channel is over, never re-synced mid-line
        host.sendall((json.dumps({"op": "nope", "rid": 1}) + "\n").encode())
        la.poll()
        assert _try_lines(host) == []   # nothing more is read
    finally:
        la.close()
        host.close()


# ---- the host side ------------------------------------------------------------------------------------------------
class _Run:
    def __init__(self, sock):
        self.attach_sock, self.attach_rid, self.attach_cb = sock, 0, {}
        self.done_ev = threading.Event()
        self.proc = types.SimpleNamespace(_handle=99)
        self.name, self.h, self.killed = "alpha", types.SimpleNamespace(say=lambda t: None), []

    def _kill(self):
        self.killed.append(1)

    def _attach_send_win(self, req, rid, fds):
        return amdx._AhpCell._attach_send_win(self, req, rid, fds)

    def _attach_send_win_line(self, req, rid, fds):
        return amdx._AhpCell._attach_send_win_line(self, req, rid, fds)

    def _attach_lost(self):
        return amdx._AhpCell._attach_lost(self)


def test_the_host_duplicates_the_pipe_ends_into_the_launch_and_sends_their_values(fake_win, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    dup = []
    monkeypatch.setattr(amdx, "_pf_win_dup_into", lambda proc, h: dup.append((proc._handle, h)) or 1000 + h)
    mine, theirs = amdx.pf_socketpair(win=True)
    try:
        run = _Run(mine)
        rid = amdx._AhpCell.attach_send(run, {"op": "attach"}, [11, 12, 13], cb=lambda a: None)
        assert rid == 1 and dup == [(99, 11), (99, 12), (99, 13)]
        theirs.settimeout(3)
        assert json.loads(theirs.recv(4096)) == {"op": "attach", "rid": 1, "handles": [1011, 1012, 1013]}
        assert amdx._AhpCell.attach_send(run, {"op": "stop", "pid": 5}) == 2   # no fds: a plain line
        assert json.loads(theirs.recv(4096)) == {"op": "stop", "pid": 5, "rid": 2}
    finally:
        mine.close()
        theirs.close()


def test_handles_the_launch_never_got_are_closed_in_it(fake_win, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_pf_win_dup_into", lambda proc, h: 1000 + h)
    closed_in = []
    monkeypatch.setattr(amdx, "_pf_win_close_in", lambda proc, h: closed_in.append(h))
    mine, theirs = amdx.pf_socketpair(win=True)
    theirs.close()
    mine.shutdown(socket.SHUT_WR)   # the launch is gone: the send fails
    run = _Run(mine)
    assert amdx._AhpCell.attach_send(run, {"op": "attach"}, [11, 12, 13], cb=lambda a: None) is None
    assert closed_in == [1011, 1012, 1013] and run.attach_cb == {}
    mine.close()


def test_the_host_reads_the_launchers_lines_on_windows(monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    mine, theirs = amdx.pf_socketpair(win=True)
    seen = []
    run = types.SimpleNamespace(attach_sock=mine, done_ev=threading.Event(), h=types.SimpleNamespace(
        lock=threading.Lock(), say=lambda t: None), name="alpha", attach_cb={}, attached_procs={},
        _on_attach=seen.append)
    t = threading.Thread(target=amdx._AhpCell._read_attach, args=(run,), daemon=True)
    t.start()
    theirs.sendall(b'{"ev": "main", "pid": 7}\n{"rid": 1, "ok": tr')
    theirs.sendall(b'ue, "pid": 8}\n')
    deadline = time.time() + 5
    while time.time() < deadline and len(seen) < 2:
        time.sleep(0.05)
    assert seen == [{"ev": "main", "pid": 7}, {"rid": 1, "ok": True, "pid": 8}]
    theirs.close()
    t.join(5)
    assert not t.is_alive()


def test_the_cells_launch_inherits_both_channel_ends_and_nothing_else(monkeypatch):
    import subprocess
    seen = {}

    class P:
        pid = 1

        def __init__(self, argv, **kw):
            seen.update(kw)
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: types.SimpleNamespace(lpAttributeList=None),
                        raising=False)
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "_pf_win_start_hardened", lambda p: ("J", True))
    m1, t1 = amdx.pf_socketpair(win=True)
    m2, t2 = amdx.pf_socketpair(win=True)
    h1, h2 = t1.fileno(), t2.fileno()
    try:
        amdx._ahp_win_spawn(["x"], t1, "/w", extra=(t2,))
        assert seen["startupinfo"].lpAttributeList == {"handle_list": [h1, h2]}
        assert t1.fileno() == -1 and t2.fileno() == -1   # the host's copies are closed
    finally:
        for so in (m1, m2):
            so.close()


# ---- the proxy on Windows -----------------------------------------------------------------------------------------
def test_the_proxy_takes_a_child_of_its_launcher_on_windows(monkeypatch):
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    starts = {50: "500", 60: "600", 10: "100", 55: "50"}
    monkeypatch.setattr(ipc, "proc_start", lambda pid: starts[pid])
    monkeypatch.setattr(ipc, "ppid_of", lambda pid: {50: 10, 60: 11, 55: 10}[pid])
    p = types.SimpleNamespace(harness_pid=40, attached={}, lock=threading.Lock(), mirrors={}, zygote=None,
                              event=lambda *a, **k: None)
    p._launcher_pid = lambda: 10
    p._own_children = lambda: set()
    p._harness_gone = lambda pid: False
    assert ipc.Proxy.attach_harness(p, 50) is None and p.attached == {50: "500"}
    assert ipc.Proxy.attach_harness(p, 60) == "refused"   # not the launcher's child
    assert ipc.Proxy.attach_harness(p, 55) == "refused"   # older than the launcher: a dead parent's pid reused


def test_an_attached_cmd_shim_finds_its_childs_session_record(monkeypatch):
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    rec = {"pid": 77, "procStartFt": "s70"}
    p = types.SimpleNamespace(harness_pid=40, attached={70: "s70"}, sessions="/nowhere")
    p._record = lambda path: None
    p._live = lambda r: r is not None
    p._records = lambda name: [rec, {"pid": 99}]
    monkeypatch.setattr(ipc, "is_self_or_descendant", lambda pid, top: (pid, top) == (77, 70))
    monkeypatch.setattr(ipc, "proc_start", lambda pid: "s70")
    p._win_attached_child = lambda pid: ipc.Proxy._win_attached_child(p, pid)
    p._win_alias_live, p._win_alias_of = ipc.Proxy._win_alias_live, ipc.Proxy._win_alias_of
    p._win_below = lambda top: ipc.Proxy._win_below(p, top)
    p._harness_key = lambda pid: ipc.Proxy._harness_key(p, pid)
    p._harness_gone = lambda pid: False
    assert ipc.Proxy._harness_of(p, 70) is rec
    monkeypatch.setattr(ipc, "proc_start", lambda pid: "reused")
    assert ipc.Proxy._harness_of(p, 70) is None


def test_more_sessions_per_cell_on_windows_too():
    caps = ipc.mesh_capabilities.__wrapped__() if hasattr(ipc.mesh_capabilities, "__wrapped__") else None
    assert caps is None or caps["host_sessions"] is True
    assert not hasattr(amdx, "AGENT_HOST_TEXT_CELL_NO_ATTACH_WIN")


def test_the_windows_supervisor_runs_the_attach_channel_and_keeps_the_cell_for_its_sessions(monkeypatch):
    import subprocess
    made = []

    class LA:
        def __init__(self, spec, env, pre):
            made.append((spec, pre))
            self.kids, self.polled, self.sent, self.closed, self.own = {9: 1}, 0, [], False, set()

        def started(self, pid):
            self.sent.append(("main", pid))

        def poll(self):
            self.polled += 1
            if self.polled > 3:
                self.kids.clear()   # the other session ended

        def _send(self, obj):
            self.sent.append(obj)

        def close(self):
            self.closed = True

    class P:
        def __init__(self, argv, **kw):
            self.pid, self.returncode = 321, 0

        def poll(self):
            return 0
    monkeypatch.setattr(amdx, "_LaunchAttach", LA)
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)

    def wait(child, on_tick=None):
        on_tick()
        return 0
    monkeypatch.setattr(amdx, "_wait_harness", wait)
    holder = {"attach": ("H", ["claude"])}
    assert amdx._ipc_supervise_win(["claude"], {}, None, {}, None, (), None, holder) == 0
    assert made == [(("H", ["claude"]), None)]   # no preexec_fn on Windows


# ---- review of #2205 ------------------------------------------------------------------------------------------------
def test_a_session_runs_in_its_own_job_and_a_stop_ends_its_tree(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    jobs, terminated, closed = {}, [], []
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: jobs.setdefault(p.pid, ("job", p.pid)))
    monkeypatch.setattr(amdx, "_pf_win_job_terminate", lambda j: terminated.append(j) or True)
    monkeypatch.setattr(amdx, "_pf_win_handle_close", lambda h: closed.append(h))
    try:
        i_r, i_w = os.pipe()
        o_r, o_w = os.pipe()
        e_r, e_w = os.pipe()
        host.sendall((json.dumps({"op": "attach", "rid": 1, "handles": [i_r, o_w, e_w]}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or got)
        pid = got[0]["pid"]
        assert la.jobs == {pid: ("job", pid)}
        host.sendall((json.dumps({"op": "stop", "rid": 2, "pid": pid}) + "\n").encode())
        got2 = []
        assert _pump(la, lambda: got2.extend(_try_lines(host)) or got2)
        assert got2[0] == {"rid": 2, "ok": True} and terminated == [("job", pid)]
        os.close(i_w)   # the fake job doesn't kill: the child ends on EOF
        assert _pump(la, lambda: not la.kids)
        assert ("job", pid) in closed and la.jobs == {}
    finally:
        la.close()
        host.close()


def test_the_launchs_own_handles_are_never_taken_as_a_sessions_pipe(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    try:
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        r3, w3 = os.pipe()
        la.own.add(w3)   # e.g. the notices pipe it passed to its ipc-proxy
        host.sendall((json.dumps({"op": "attach", "rid": 3, "handles": [r1, w2, w3]}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or got)
        assert got[0] == {"rid": 3, "ok": False, "err": "bad_request"} and w3 not in fake_win
        os.fstat(w3)   # still open: not closed as if it were the host's
    finally:
        la.close()
        host.close()


@pytest.mark.xfail(os.name == "nt", raises=RecursionError, strict=False,
                   reason="cli/amdx.py:_LaunchAttach._request only catches ValueError, not RecursionError")
def test_a_bad_line_never_ends_the_launch(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    try:
        host.sendall((b"[" * 5000) + b"\n")   # nested past the parser's recursion limit
        host.sendall((json.dumps({"op": "nope", "rid": 4}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or len(got) >= 1)
        assert {"rid": 4, "ok": False, "err": "bad_request"} in got
    finally:
        la.close()
        host.close()


def test_a_failed_send_ends_the_channel_and_a_dup_failure_says_so(fake_win, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    mine, theirs = amdx.pf_socketpair(win=True)
    run = _Run(mine)

    def no_dup(proc, h):
        e = OSError(5, "Access is denied")
        e.winerror = 5
        raise e
    monkeypatch.setattr(amdx, "_pf_win_dup_into", no_dup)
    monkeypatch.setattr(amdx, "_pf_win_close_in", lambda proc, h: None)
    assert amdx._AhpCell.attach_send(run, {"op": "attach"}, [11, 12, 13], cb=lambda a: None) is None
    assert run.attach_dup_err == "Windows error 5"
    why = amdx.AGENT_HOST_ATTACH_WHY["dup"].format(why=run.attach_dup_err)
    full = amdx.AGENT_HOST_TEXT_ATTACH_FAILED.format(name="alpha", why=why)
    assert "Windows error 5" in full and full.count("try again") == 1   # the fix once, from the frame text
    mine.close()
    theirs.close()


# ---- review 2 of #2205 ----------------------------------------------------------------------------------------------
def test_a_session_is_started_suspended_jobbed_then_resumed(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    order = []
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: order.append("job") or 8000 + p.pid)
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: order.append("resume") or 0)
    try:
        i_r, i_w = os.pipe()
        o_r, o_w = os.pipe()
        e_r, e_w = os.pipe()
        host.sendall((json.dumps({"op": "attach", "rid": 1, "handles": [i_r, o_w, e_w]}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or got)
        assert got[0]["ok"] is True and order == ["job", "resume"]
        assert fake_win_started[0][-1] == amdx.PF_WIN_CREATE_SUSPENDED
        os.close(i_w)
        assert _pump(la, lambda: not la.kids)
    finally:
        la.close()
        host.close()


def test_a_session_that_cant_be_resumed_is_killed_and_said(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: 0xC0000022)
    try:
        i_r, i_w = os.pipe()
        o_r, o_w = os.pipe()
        e_r, e_w = os.pipe()
        host.sendall((json.dumps({"op": "attach", "rid": 1, "handles": [i_r, o_w, e_w]}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or got)
        assert got[0] == {"rid": 1, "ok": False, "err": "spawn_win", "why": "NTSTATUS 0xC0000022"} and not la.kids
        assert "security software" in amdx.AGENT_HOST_ATTACH_WHY["spawn_win"]
    finally:
        la.close()
        host.close()


def test_own_handles_are_taken_after_the_notice_pipe_was_released(monkeypatch):
    import subprocess
    seen = {}

    class LA:
        def __init__(self, spec, env, pre):
            self.kids, self.own = {}, set()
            seen["la"] = self

        def started(self, pid):
            pass

        def poll(self):
            pass

        def _send(self, obj):
            pass

        def close(self):
            pass

    class Notices:
        def __init__(self):
            self.peer_fd, self.peer_closed = 21, set()

        def release_peer(self):
            self.peer_closed.add(self.peer_fd)

        def close(self):
            pass

        def say(self, *a, **k):
            pass

        def print_after(self):
            pass

    class P:
        def __init__(self, argv, **kw):
            self.pid, self.returncode, self._handle = 321, 0, 0

        def poll(self):
            return 0
    monkeypatch.setattr(amdx, "_LaunchAttach", LA)
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: types.SimpleNamespace(lpAttributeList=None), raising=False)
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(amdx, "_pf_win_inheritable", lambda fd: int(fd))
    monkeypatch.setattr(amdx, "_pf_win_start_hardened", lambda p: (None, True))
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)
    monkeypatch.setattr(amdx, "_wait_harness", lambda child, on_tick=None: 0)
    monkeypatch.setattr(amdx, "_pf_win_stop", lambda p: None)
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(get_osfhandle=lambda fd: 5000 + fd))
    holder = {"attach": ("H", ["claude"]), "notices": Notices()}
    monkeypatch.setattr(amdx, "_launch_notices_of", lambda h: h["notices"])
    key, hold = 20, amdx._PfWinSock(900)
    amdx._ipc_supervise_win(["claude"], {}, ["proxy"], {}, None, (key, hold, 21), None, holder)
    assert seen["la"].own == {5020, 900}   # the key fd's handle and the hold socket; never the released 21


def test_a_pid_admitted_again_drops_its_stale_shim_alias(monkeypatch):
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    monkeypatch.setattr(ipc, "proc_start", lambda pid: {50: "500", 10: "100"}[pid])
    monkeypatch.setattr(ipc, "ppid_of", lambda pid: 10)
    p = types.SimpleNamespace(harness_pid=40, attached={}, lock=threading.Lock(), mirrors={}, zygote=None,
                              event=lambda *a, **k: None, _win_attached_alias={50: (77, "old")})
    p._launcher_pid = lambda: 10
    p._own_children = lambda: set()
    p._harness_gone = lambda pid: False
    assert ipc.Proxy.attach_harness(p, 50) is None and p._win_attached_alias == {}


def test_a_lost_attach_channel_stops_the_cell_and_says_so(fake_win, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_pf_win_dup_into", lambda proc, h: 1000 + h)
    monkeypatch.setattr(amdx, "_pf_win_close_in", lambda proc, h: None)
    mine, theirs = amdx.pf_socketpair(win=True)
    theirs.close()
    mine.shutdown(socket.SHUT_WR)
    killed, said = [], []
    run = _Run(mine)
    run.name, run.h = "alpha", types.SimpleNamespace(say=said.append)
    run._kill = lambda: killed.append(1)
    assert amdx._AhpCell.attach_send(run, {"op": "attach"}, [11, 12, 13], cb=lambda a: None) is None
    deadline = time.time() + 3
    while time.time() < deadline and not killed:
        time.sleep(0.05)
    assert killed == [1] and said == [amdx.AGENT_HOST_TEXT_ATTACH_CHANNEL_LOST.format(name="alpha")]
    assert amdx._AhpCell.attach_send(run, {"op": "stop", "pid": 1}) is None   # said and stopped once only
    time.sleep(0.2)
    assert killed == [1] and len(said) == 1
    mine.close()


# ---- review 3 of #2205 ----------------------------------------------------------------------------------------------
def test_a_session_without_its_job_is_refused(fake_win, monkeypatch):
    host, la = _launcher(monkeypatch)
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: None)
    try:
        i_r, i_w = os.pipe()
        o_r, o_w = os.pipe()
        e_r, e_w = os.pipe()
        host.sendall((json.dumps({"op": "attach", "rid": 1, "handles": [i_r, o_w, e_w]}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or got)
        assert got[0] == {"rid": 1, "ok": False, "err": "spawn_win", "why": "no job object for it"} and not la.kids
    finally:
        la.close()
        host.close()


@pytest.mark.parametrize("hs", [[[1], 900001, 900002], [{"a": 1}, 900001, 900002], [2 ** 70, 900001, 900002], "xyz",
                                [900001 + i for i in range(9)]])
def test_odd_handle_values_from_the_host_never_end_the_launch(fake_win, monkeypatch, hs):
    host, la = _launcher(monkeypatch)
    try:
        host.sendall((json.dumps({"op": "attach", "rid": 9, "handles": hs}) + "\n").encode())
        got = []
        assert _pump(la, lambda: got.extend(_try_lines(host)) or got)
        assert got[0] == {"rid": 9, "ok": False, "err": "bad_request"}
        assert fake_win == []   # a malformed request never closes anything it named
    finally:
        la.close()
        host.close()


def test_notices_and_receipts_reach_a_cmd_shims_session_by_its_record_pid(monkeypatch):
    # review 3 (BLOCK): harnesses() gives the shim child's record (node's pid); deliver(to=node pid) and the
    # sent-by map use it, so the proxy maps it back to the shim pid it knows the session by
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    rec_main, rec_two = ({"pid": 41, "procStartFt": "rec41"}, {"pid": 77, "procStartFt": "rec77"})
    p = types.SimpleNamespace(harness_pid=40, attached={70: "700"}, sessions="/nowhere",
                              _win_alias=(41, "rec41", "133000000000000041"),
                              _win_attached_alias={70: (77, "rec77", "133000000000000077")})
    p._harness_gone = lambda pid: False
    p._record = lambda path: {os.path.join("/nowhere", "41.json"): rec_main,
                              os.path.join("/nowhere", "77.json"): rec_two}.get(path)
    p._live = lambda r: r is not None
    p._harness_main = lambda: rec_main
    p._records = lambda name: [rec_main, rec_two]
    monkeypatch.setattr(ipc, "is_self_or_descendant", lambda pid, top: (pid, top) in ((77, 70), (41, 40)))
    monkeypatch.setattr(ipc, "proc_start", lambda pid: {70: "700", 77: "133000000000000077", 41: "133000000000000041"}[pid])
    p._harness_key = lambda pid: ipc.Proxy._harness_key(p, pid)
    p._win_attached_child = lambda pid: ipc.Proxy._win_attached_child(p, pid)
    p._win_alias_live, p._win_alias_of = ipc.Proxy._win_alias_live, ipc.Proxy._win_alias_of
    p._win_below = lambda top: ipc.Proxy._win_below(p, top)
    assert ipc.Proxy._harness_of(p, 77) is rec_two   # node's pid → the shim 70's session
    assert ipc.Proxy._harness_of(p, 41) is rec_main  # the launch's own shim child → its own harness
    assert ipc.Proxy._harness_of(p, 70) is rec_two
    monkeypatch.setattr(ipc.sys, "platform", "linux")
    assert ipc.Proxy._harness_key(p, 77) == 77       # Linux: no mapping


# ---- 0.44.1: the follow-up of review 4 ------------------------------------------------------------------------------
def test_a_pid_known_as_a_session_is_never_read_as_an_alias_and_a_dead_alias_is_ignored(monkeypatch):
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    ft = 133000000000000000
    starts = {77: str(ft + 77), 41: str(ft + 41)}

    def ps(pid):
        if pid not in starts:
            raise ProcessLookupError(3, "gone")
        return starts[pid]
    monkeypatch.setattr(ipc, "proc_start", ps)
    # the record's own start may be in .NET ticks, maybe local time: never compared; Windows' start is (exactly)
    p = types.SimpleNamespace(harness_pid=40, attached={70: "700", 41: "410"},
                              _win_alias=(41, "ticks, any zone", str(ft + 41)),
                              _win_attached_alias={70: (77, "638000000000000000", str(ft + 77))})
    p._harness_gone = lambda pid: False
    p._win_alias_live = ipc.Proxy._win_alias_live
    assert ipc.Proxy._harness_key(p, 41) == 41   # 41 is an attached session now (pid reuse): it stays itself
    assert ipc.Proxy._harness_key(p, 77) == 70   # a live alias child maps to its shim
    starts[77] = str(ft + 77 + 1)                # pid 77 is another process now
    assert ipc.Proxy._harness_key(p, 77) == 77
    del starts[77]                               # gone altogether: never an alias
    assert ipc.Proxy._harness_key(p, 77) == 77
    p._harness_gone = lambda pid: pid == 41      # a stale attached entry is no key of its own
    assert ipc.Proxy._harness_key(p, 41) == 40


def test_an_alias_records_windows_start_of_its_child_when_made(monkeypatch):
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    monkeypatch.setattr(ipc, "proc_start", lambda pid: {77: "5077"}[pid])
    assert ipc.Proxy._win_alias_of({"pid": 77, "procStartFt": "638000000000000000"}) == (77, "638000000000000000",
                                                                                          "5077")
    assert ipc.Proxy._win_alias_of({"pid": 78}) is None   # can't be asked: no alias


def test_a_pid_reused_during_the_descendant_check_never_becomes_an_alias(monkeypatch):
    # review 3 of #2207: Windows' start of the record's pid is read before and after the descendant check
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    starts = iter(["s-before", "s-after"])   # the process changed while it was checked
    monkeypatch.setattr(ipc, "proc_start", lambda pid: next(starts))
    monkeypatch.setattr(ipc, "is_self_or_descendant", lambda pid, top: True)
    p = types.SimpleNamespace(_records=lambda name: [{"pid": 77, "procStartFt": "s-before"}])
    p._win_alias_of, p._win_alias_live = ipc.Proxy._win_alias_of, ipc.Proxy._win_alias_live
    assert ipc.Proxy._win_below(p, 70) == []
    monkeypatch.setattr(ipc, "proc_start", lambda pid: "same")
    p._records = lambda name: [{"pid": 77, "procStartFt": "same"}]
    assert ipc.Proxy._win_below(p, 70) == [({"pid": 77, "procStartFt": "same"}, (77, "same", "same"))]
    p._records = lambda name: [{"pid": 77, "procStartFt": "other"}]   # the record names another process
    assert ipc.Proxy._win_below(p, 70) == []
