"""A Windows harness and its whole process tree in one kill-on-close job object (_PfWinTree): the start (suspended,
assigned, resumed), the stop (TerminateJobObject, graceful-then-hard), the handle's one close, every fallback with its
reason, and the self-update stops that use it (_SuLaunch.stop, _su_try_end, _ipc_supervise_win). On Linux: kernel32
and ntdll are a fake ctypes function table that records every call, so the exact sequence and flags are asserted;
the POSIX paths are checked to be untouched."""
from __future__ import annotations

import ast
import re
import ctypes
import pathlib
import subprocess
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_win_job_tree", cache=False)
SRC = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")

JOB = 0x7A0B          # the job handle the fake CreateJobObjectW gives
PROC = 0x5A1          # the harness's process handle (Popen._handle)
KILL_ON_JOB_CLOSE = 0x2000
BREAKAWAY_OK, SILENT_BREAKAWAY_OK = 0x800, 0x1000
CREATE_SUSPENDED, CREATE_BREAKAWAY_FROM_JOB = 0x4, 0x01000000


class Fn:
    """One DLL export: records (name, args), answers from `ret` (a value, or a function of the args)."""

    def __init__(self, dll, name):
        self.dll, self.name, self.restype, self.argtypes = dll, name, None, None

    def __call__(self, *args):
        self.dll.log.append((self.name, args))
        r = self.dll.ret.get(self.name, 1)
        return r(*args) if callable(r) else r


class Dll:
    def __init__(self, log, ret):
        self.log, self.ret, self.fns = log, ret, {}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self.fns.setdefault(name, Fn(self, name))


class Win:
    """kernel32 + ntdll as one call log; `ret` sets an export's answer (default 1: TRUE)."""

    def __init__(self, monkeypatch):
        self.log, self.ret, self.err = [], {"CreateJobObjectW": JOB, "NtResumeProcess": 0}, 5
        self.dlls = {}
        monkeypatch.setattr(ctypes, "WinDLL", self.dll, raising=False)
        monkeypatch.setattr(ctypes, "get_last_error", lambda: self.err, raising=False)
        monkeypatch.setattr(amdx, "pf_win", lambda: True)
        monkeypatch.setattr(amdx, "_term_modes_k32", lambda: None)   # test_cli_win_term_modes_2343.py has the console

    def dll(self, name, use_last_error=False):
        return self.dlls.setdefault(name.lower(), Dll(self.log, self.ret))

    def names(self):
        return [n for n, _a in self.log]


class Proc:
    """subprocess.Popen in place of a real child: records how it was started and what was done to it."""
    made: list = []

    def __init__(self, argv, **kw):
        self.argv, self.kw, self.done, self._handle, self.pid = argv, kw, [], PROC, 4242
        self.returncode, self.waits = None, []
        Proc.made.append(self)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if self.returncode is None and timeout is not None:
            raise subprocess.TimeoutExpired("harness", timeout)
        return self.returncode

    def terminate(self):
        self.done.append("terminate")

    def kill(self):
        self.done.append("kill")
        self.returncode = 1


@pytest.fixture
def popen(monkeypatch):
    Proc.made = []
    monkeypatch.setattr(subprocess, "Popen", Proc)
    return Proc.made




def start(**kw):
    tree = amdx._PfTree.popen(["opencode.cmd", "acp"], env={"A": "1"}, **kw)
    return tree.proc, tree


def flags_set(w):
    """The LimitFlags of every SetInformationJobObject call, in order."""
    return [a[2]._obj.Basic.LimitFlags for n, a in w.log if n == "SetInformationJobObject"]


# --- the start ---------------------------------------------------------------------------------------------------------

def test_the_harness_starts_suspended_in_its_job_then_runs(monkeypatch, popen):
    w = Win(monkeypatch)
    proc, tree = start(stdin=0)
    assert popen == [proc] and proc.kw == {"env": {"A": "1"}, "stdin": 0, "creationflags": CREATE_SUSPENDED}
    assert w.names() == ["CreateJobObjectW", "SetInformationJobObject", "AssignProcessToJobObject",
                         "NtResumeProcess"]                                   # assigned before it runs a thing
    assert w.log[0][1] == (None, None)                                        # unnamed, no inheritable handle
    _n, (job, cls, info, size) = w.log[1]
    assert (job, cls, size) == (JOB, 9, ctypes.sizeof(info._obj))             # ExtendedLimitInformation
    assert info._obj.Basic.LimitFlags == KILL_ON_JOB_CLOSE                    # No breakaway
    assert w.log[2][1] == (JOB, PROC) and w.log[3][1] == (PROC,)
    assert "ntdll" in w.dlls and tree.job == JOB and tree.why is None and tree.proc is proc and proc.done == []
    assert tree.stopping is False and tree.breakaway_ok is False


def test_flags_the_caller_gave_are_kept_and_no_breakaway_is_asked(monkeypatch, popen):
    Win(monkeypatch)
    proc, _tree = start(creationflags=0x200)
    assert proc.kw["creationflags"] == 0x200 | CREATE_SUSPENDED
    assert not proc.kw["creationflags"] & CREATE_BREAKAWAY_FROM_JOB


def test_no_interrupt_lands_between_the_start_and_the_resume(monkeypatch, popen):
    """Review L6: Ctrl-C is ignored from the Popen to the resume, and as before afterwards."""
    import signal
    w = Win(monkeypatch)
    seen = []
    w.ret["NtResumeProcess"] = lambda h: seen.append(signal.getsignal(signal.SIGINT)) or 0
    before = signal.getsignal(signal.SIGINT)
    start()
    assert seen == [signal.SIG_IGN] and signal.getsignal(signal.SIGINT) is before


@pytest.mark.parametrize("fails,why,closes", [
    ("CreateJobObjectW", "CreateJobObjectW failed (error 5)", False),
    ("SetInformationJobObject", "SetInformationJobObject failed (error 5)", True),
    ("AssignProcessToJobObject", "AssignProcessToJobObject failed (error 5)", True)])
def test_no_job_runs_the_harness_as_today_with_its_reason(monkeypatch, popen, fails, why, closes):
    w = Win(monkeypatch)
    w.ret[fails] = 0
    proc, tree = start()
    assert tree.job is None and tree.why == why and popen == [proc] and proc.done == []
    assert w.names()[-1] == "NtResumeProcess"                                  # it runs anyway
    assert ("CloseHandle", (JOB,)) in w.log if closes else "CloseHandle" not in w.names()
    if fails == "SetInformationJobObject":
        assert "AssignProcessToJobObject" not in w.names()
    w.log.clear()
    assert tree.end() is False                                                 # today's stop: the top process
    assert proc.done == ["terminate"] and w.names() == []


def test_a_ctypes_argument_error_is_no_job_too(monkeypatch, popen):
    """Review L5: ctypes refusing a value (ArgumentError) is fail-open as well, and the job made is closed again."""
    w = Win(monkeypatch)
    w.ret["AssignProcessToJobObject"] = lambda job, h: (_ for _ in ()).throw(ctypes.ArgumentError("bad handle"))
    proc, tree = start()
    assert tree.job is None and tree.why == "no job object here (ArgumentError)" and proc.done == []
    assert ("CloseHandle", (JOB,)) in w.log and w.names()[-1] == "NtResumeProcess"


def test_no_ctypes_win_at_all_is_a_reason_too(monkeypatch, popen):
    w = Win(monkeypatch)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: (_ for _ in ()).throw(OSError("no kernel32")),
                        raising=False)
    _proc, tree = start()
    assert tree.job is None and w.log == [] and len(popen) == 2 and popen[0].done == ["kill"]   # nor a resume
    assert tree.why == "no job object here (OSError); NtResumeProcess failed: NtResumeProcess isn't available"


def test_a_refused_resume_ends_the_never_run_child_and_starts_it_as_today(monkeypatch, popen):
    w = Win(monkeypatch)
    w.ret["NtResumeProcess"] = 0xC0000022                                     # STATUS_ACCESS_DENIED
    proc, tree = start(stdin=0)
    first, again = popen
    assert first.done == ["kill"] and first.waits == [None]                    # gone before the plain start
    assert w.names() == ["CreateJobObjectW", "SetInformationJobObject", "AssignProcessToJobObject",
                         "NtResumeProcess", "CloseHandle"] and w.log[-1][1] == (JOB,)
    assert proc is again and again.kw == {"env": {"A": "1"}, "stdin": 0}      # no CREATE_SUSPENDED, no job
    assert tree.job is None and tree.why == "NtResumeProcess failed: NTSTATUS 0xC0000022"


def test_an_interrupt_before_it_runs_never_leaves_it_suspended(monkeypatch, popen):
    w = Win(monkeypatch)
    w.ret["NtResumeProcess"] = lambda h: (_ for _ in ()).throw(KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        start()
    assert popen[0].done == ["kill"] and len(popen) == 1 and w.log[-1] == ("CloseHandle", (JOB,))


def test_off_windows_nothing_changes(monkeypatch, popen):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: pytest.fail("a Windows call off Windows"), raising=False)
    proc, tree = start(stdin=0)
    assert tree.job is None and tree.why is None and proc.kw == {"env": {"A": "1"}, "stdin": 0}
    assert tree.end() is False and proc.done == ["terminate"]                  # today's stop of the top process


# --- breakaway: off by default, a per-harness opt-in, SILENT never ---------------------------

def test_no_harness_is_opted_in_to_breakaway_today():
    assert amdx.PF_WIN_BREAKAWAY_HARNESSES == frozenset()
    for argv in (["C:\\npm\\codex.cmd"], ["claude"], ["python", "-I", "amdx.py", "opencode-cell-run"], [], None):
        assert amdx._pf_win_breakaway_ok(argv) is False


def test_an_opted_in_harness_kind_gets_breakaway_ok_and_keeps_it_at_release(monkeypatch, popen):
    monkeypatch.setattr(amdx, "PF_WIN_BREAKAWAY_HARNESSES", frozenset({"codex"}))
    assert amdx._pf_win_breakaway_ok(["C:\\npm\\Codex.CMD", "app-server"]) is True
    assert amdx._pf_win_breakaway_ok(["py", "-I", "amdx.py", "codex-cell-run"]) is True
    assert amdx._pf_win_breakaway_ok(["claude"]) is False
    w = Win(monkeypatch)
    _proc, tree = start(breakaway_ok=True)
    assert tree.breakaway_ok is True
    assert tree.release() is True
    assert flags_set(w) == [KILL_ON_JOB_CLOSE | BREAKAWAY_OK, BREAKAWAY_OK]   # the clear keeps BREAKAWAY_OK


def test_silent_breakaway_is_never_set(monkeypatch, popen):
    for opt in (False, True):
        w = Win(monkeypatch)
        _proc, tree = start(breakaway_ok=opt)
        tree.release()
        assert all(not f & SILENT_BREAKAWAY_OK for f in flags_set(w))
    assert "SILENT_BREAKAWAY_OK (0x1000) is never set" in SRC
    for m in re.finditer(r"LimitFlags = ([^\n#]+)", SRC):
        assert "0x1000" not in m.group(1) and "0x1800" not in m.group(1) and "0x3000" not in m.group(1), m.group(0)


def test_the_other_jobs_keep_their_flags(monkeypatch):
    """The ipc-proxy's, the agent host's, an attached session's and the Git unpack's jobs: no breakaway, as before."""
    w = Win(monkeypatch)
    assert amdx._pf_win_kill_on_close_job(types.SimpleNamespace(_handle=PROC)) == JOB
    assert flags_set(w) == [KILL_ON_JOB_CLOSE]


# --- the stop ----------------------------------------------------------------------------------------------------------

def tree_of(monkeypatch, popen):
    w = Win(monkeypatch)
    proc, tree = start()
    w.log.clear()
    return w, proc, tree


def test_end_is_terminate_job_object_never_the_top_process_alone(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    assert tree.end() is True and tree.stopping is True
    assert w.names() == ["TerminateJobObject", "QueryInformationJobObject"] and w.log[0][1] == (JOB, 1)
    assert proc.done == []                                                     # then: the job is empty


def test_a_refused_terminate_job_object_falls_back_to_the_top_process(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    w.ret["TerminateJobObject"] = 0
    assert tree.end() is False
    assert w.names() == ["TerminateJobObject"] and proc.done == ["terminate"]
    assert tree.why == "TerminateJobObject failed"


def test_the_handle_is_closed_once_and_never_used_after(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    tree.close()
    tree.close()
    assert w.log == [("CloseHandle", (JOB,))]
    assert tree.end() is True and tree.active() is None and tree.end(1) is True and tree.release() is True
    assert w.log == [("CloseHandle", (JOB,))] and proc.done == []


def accounting(*counts):
    seq = list(counts)

    def query(job, cls, info, size, ret):
        info._obj.ActiveProcesses = seq.pop(0) if len(seq) > 1 else seq[0]
        return 1
    return query


def test_stop_lets_the_tree_end_on_its_own_first(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    proc.returncode = 0
    w.ret["QueryInformationJobObject"] = accounting(2, 1, 0)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    assert tree.end(5) is True
    assert w.names() == ["QueryInformationJobObject"] * 3 and w.log[0][1][1] == 1   # BasicAccountingInformation
    assert proc.done == []


def test_stop_ends_what_is_left_after_the_grace(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    proc.returncode = 0
    w.ret["QueryInformationJobObject"] = accounting(1)
    clock = [100.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(amdx.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    assert tree.end(1) is True
    i = w.names().index("TerminateJobObject")
    assert set(w.names()[:i]) == set(w.names()[i + 1:]) == {"QueryInformationJobObject"}
    assert 8 <= i <= 12 and 18 <= len(w.names()) - i - 1 <= 22 and proc.done == []   # the grace, then the gone-wait


def test_stop_ends_a_harness_still_there_after_the_grace(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    assert tree.end(3) is True
    assert proc.waits == [pytest.approx(3, abs=0.5)]
    assert w.log[0] == ("TerminateJobObject", (JOB, 1)) and w.names()[1:] == ["QueryInformationJobObject"]


def test_stop_without_a_job_is_todays_wait_then_terminate(monkeypatch, popen):
    w = Win(monkeypatch)
    w.ret["CreateJobObjectW"] = 0
    proc, tree = start()
    w.log.clear()
    assert tree.end(3) is False and proc.done == ["terminate"] and w.log == []
    proc.returncode = 0
    assert tree.end(3) is True and proc.done == ["terminate"]


def test_unknown_accounting_ends_the_rest_at_once(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    proc.returncode = 0
    w.ret["QueryInformationJobObject"] = 0
    assert tree.end(5) is True
    assert w.names() == ["QueryInformationJobObject", "TerminateJobObject", "QueryInformationJobObject"]


def test_end_asks_gently_first_and_a_failing_ask_never_stops_the_hard_part(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    asked = []

    def gently():
        asked.append(w.names()[:])
        raise OSError("the channel is gone")
    assert tree.end(0, gently=gently) is True
    assert asked == [[]] and w.names()[0] == "TerminateJobObject"   # asked before any Win32 call


def test_a_close_while_a_stop_waits_never_uses_the_closed_handle(monkeypatch, popen):
    """The supervisor closes the job while the self-update's stop thread is in its grace: that thread then never
    calls TerminateJobObject on the handle value (Windows may have given it to another job meanwhile)."""
    w, proc, tree = tree_of(monkeypatch, popen)

    def wait(timeout=None):
        tree.close()                                  # the supervisor, meanwhile
        raise subprocess.TimeoutExpired("harness", timeout)
    proc.wait = wait
    assert tree.end(3) is True and w.log == [("CloseHandle", (JOB,))]


# --- review L4: two threads, one lock ------------------------------------------------------------------------------------

def _blocking(w, name, entered, go):
    def call(*a):
        entered.set()
        assert go.wait(5)
        return 1
    w.ret[name] = call


def test_a_close_waits_for_a_terminate_under_way(monkeypatch, popen):
    import threading
    w, proc, tree = tree_of(monkeypatch, popen)
    entered, go = threading.Event(), threading.Event()
    _blocking(w, "TerminateJobObject", entered, go)
    monkeypatch.setattr(amdx, "_pf_win_job_active", lambda job: 0)
    t = threading.Thread(daemon=True, target=tree.end)
    t.start()
    assert entered.wait(5)
    c = threading.Thread(daemon=True, target=tree.close)
    c.start()
    c.join(0.3)
    assert c.is_alive() and "CloseHandle" not in w.names()          # held off by the lock while Windows terminates
    go.set()
    t.join(5)
    c.join(5)
    assert w.names() == ["TerminateJobObject", "CloseHandle"]


def test_a_stop_after_the_release_decided_finds_the_tree_released(monkeypatch, popen):
    """Review L1, the one order a stop can't change: the harness ended by itself and release() has decided, cleared
    and closed in one hold of the lock. A stop arriving meanwhile (a watchdog that saw the harness alive a moment
    earlier) waits for that hold and then finds no handle: that normal exit stands. It never terminates a handle
    value that was closed."""
    import threading
    w, proc, tree = tree_of(monkeypatch, popen)
    entered, go = threading.Event(), threading.Event()
    _blocking(w, "SetInformationJobObject", entered, go)
    r = threading.Thread(daemon=True, target=tree.release)
    r.start()
    assert entered.wait(5)
    got = []
    t = threading.Thread(daemon=True, target=lambda: got.append(tree.end()))
    t.start()
    t.join(0.3)
    assert t.is_alive() and "TerminateJobObject" not in w.names()      # it waits for the hold
    go.set()
    r.join(5)
    t.join(5)
    assert got == [True] and w.names() == ["SetInformationJobObject", "CloseHandle"]


def test_a_stop_asked_before_the_release_decides_keeps_kill_on_close(monkeypatch, popen):
    """Review L1: the decision is taken under the lock. A stop that got the lock first (here: set while the release
    waits for the lock) wins: no clear, the close ends the tree through KILL_ON_JOB_CLOSE."""
    import threading
    w, proc, tree = tree_of(monkeypatch, popen)
    got = []
    with tree.lock:
        r = threading.Thread(daemon=True, target=lambda: got.append(tree.release()))
        r.start()
        r.join(0.2)
        assert r.is_alive()                                                # waiting for the lock
        tree.stopping = True                                               # the stop, inside the lock
    r.join(5)
    assert got == [False] and w.names() == ["CloseHandle"]                 # no SetInformationJobObject: flag kept


def test_stop_asked_and_end_set_the_mark_under_the_lock(monkeypatch, popen):
    import threading
    w, proc, tree = tree_of(monkeypatch, popen)
    for call in (tree.stop_asked, lambda: tree.end(0)):
        tree.stopping = False
        t = threading.Thread(daemon=True, target=call)
        with tree.lock:
            t.start()
            t.join(0.2)
            assert tree.stopping is False                                   # it waits for the lock to mark it
        t.join(5)
        assert tree.stopping is True


def test_a_ctrl_c_handler_from_outside_python_is_left_alone(monkeypatch, popen):
    """Review L3: getsignal None (a handler not installed from Python) can't be put back: nothing is changed."""
    import signal
    Win(monkeypatch)
    calls = []
    monkeypatch.setattr(signal, "getsignal", lambda n: None)
    monkeypatch.setattr(signal, "signal", lambda *a: calls.append(a) or (_ for _ in ()).throw(TypeError("None")))
    _proc, tree = start()
    assert calls == [] and tree.job == JOB


def test_the_agent_host_known_issue_is_stamped_verbatim():
    doc = (ROOT / "docs" / "KNOWN-ISSUES.md").read_text(encoding="utf-8")
    line = ('Windows: under the a4sx agent host (VS Code\'s "Run in Claude Code" and agent-hosted cells), programs a '
            'harness started still end when its launch ends, also after a normal exit.')
    assert doc.count(line) == 1
    head = doc.index("## Windows")
    assert head < doc.index(line)


# --- a normal exit keeps what the session started; a stop or a crash ends it --------------------------

def test_release_clears_kill_on_close_then_closes(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    assert tree.release() is True
    assert w.names() == ["SetInformationJobObject", "CloseHandle"] and flags_set(w) == [0]
    assert w.log[0][1][:2] == (JOB, 9) and "TerminateJobObject" not in w.names()


def test_a_refused_clear_leaves_the_flag_so_the_close_ends_the_tree(monkeypatch, popen):
    """Documented fail-safe: Windows refusing the clear keeps KILL_ON_JOB_CLOSE, so the close ends the tree."""
    w, proc, tree = tree_of(monkeypatch, popen)
    w.ret["SetInformationJobObject"] = 0
    assert tree.release() is False
    assert w.names() == ["SetInformationJobObject", "CloseHandle"] and "clearing KILL_ON_JOB_CLOSE failed" in tree.why


def test_finish_after_a_stop_ends_the_tree_and_never_clears(monkeypatch, popen):
    w, proc, tree = tree_of(monkeypatch, popen)
    tree.stop_asked()
    proc.returncode = 0
    tree.finish()
    assert "SetInformationJobObject" not in w.names() and w.names()[-1] == "CloseHandle"


class Notices:
    def __init__(self, log_path=None, order=None):
        self.log_path, self.logged, self.said, self.order = log_path, [], [], order

    def log(self, text):
        self.logged.append(text)

    def say(self, key, text, *more, **kw):
        self.said.append((key, text, kw))

    def close(self):
        pass

    def print_after(self):
        pass

    def release_peer(self):
        pass


def supervise(monkeypatch, popen, wait, notices=None, proxy=False, stop_proxy=None, prep=None):
    """_ipc_supervise_win with the real _PfTree over the fake kernel32; returns the call log."""
    w = Win(monkeypatch)
    if prep is not None:
        prep(w)
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)
    monkeypatch.setattr(amdx, "_wait_harness", wait)
    monkeypatch.setattr(amdx, "_SU_HARNESS", [])
    monkeypatch.setattr(amdx, "_SU_HARNESS_TREE", [])
    monkeypatch.setattr(amdx, "_launch_notices_of", lambda h: notices or Notices("/log"))
    monkeypatch.setattr(amdx, "_pf_win_stop", stop_proxy or (lambda p: w.log.append(("proxy-stop", ()))))
    monkeypatch.setattr(amdx, "_pf_win_start_hardened", lambda p: (None, True))
    monkeypatch.setattr(amdx, "_pf_win_inheritable", lambda fd: int(fd))
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: types.SimpleNamespace(lpAttributeList=None), raising=False)
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(amdx._SuJobs, "of", staticmethod(lambda argv: None))
    rc = amdx._ipc_supervise_win(["opencode", "acp"], {"A": "1"}, ["proxy"] if proxy else None, {}, None, (), None,
                                 {})
    return w, rc


def exited(rc=0):
    def wait(child, on_tick=None):
        child.returncode = rc
        return rc
    return wait


def test_a_normal_exit_ends_a4sx_own_first_then_clears_then_closes(monkeypatch, popen):
    w, rc = supervise(monkeypatch, popen, exited(3), proxy=True)
    names = w.names()
    assert rc == 3 and names[:4] == ["CreateJobObjectW", "SetInformationJobObject", "AssignProcessToJobObject",
                                     "NtResumeProcess"]
    assert names[4:] == ["proxy-stop", "SetInformationJobObject", "CloseHandle"]   # a4sx's own, the clear, the close
    assert flags_set(w) == [KILL_ON_JOB_CLOSE, 0] and "TerminateJobObject" not in names


def test_a_stop_ends_the_whole_tree(monkeypatch, popen):
    def wait(child, on_tick=None):
        amdx._SU_HARNESS_TREE[0].stop_asked()          # _SuLaunch.stop asked it (a4sx/exit), then it exited
        child.returncode = 0
        return 0
    w, _rc = supervise(monkeypatch, popen, wait, proxy=True)
    names = w.names()[4:]
    assert "TerminateJobObject" in names or names[0] == "QueryInformationJobObject"   # ended (or found empty)
    assert flags_set(w) == [KILL_ON_JOB_CLOSE] and names[-1] == "CloseHandle"         # never cleared


def test_the_stop_with_leftovers_terminates_the_job_before_the_proxy_goes(monkeypatch, popen):
    def wait(child, on_tick=None):
        amdx._SU_HARNESS_TREE[0].stop_asked()
        child.returncode = 0
        return 0
    monkeypatch.setattr(amdx, "_pf_win_job_active", lambda job: 1)
    clock = [0.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(amdx.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    w, _rc = supervise(monkeypatch, popen, wait, proxy=True)
    names = w.names()
    assert names.index("TerminateJobObject") < names.index("proxy-stop") < names.index("CloseHandle")
    assert flags_set(w) == [KILL_ON_JOB_CLOSE]


def test_a_launcher_that_crashes_in_its_teardown_never_clears_the_flag(monkeypatch, popen):
    """A crash (here: the teardown raising) after the harness exited: the clear never comes, so KILL_ON_JOB_CLOSE
    ends the tree when the process dies (the fail-safe direction)."""
    def boom(p):
        raise RuntimeError("the launcher falls over")
    with pytest.raises(RuntimeError):
        supervise(monkeypatch, popen, exited(0), proxy=True, stop_proxy=boom)
    # the log of the Win instance made inside supervise isn't returned on a raise: check through ctypes.WinDLL
    w = ctypes.WinDLL("kernel32").log
    assert [n for n, _a in w if n == "SetInformationJobObject"] == ["SetInformationJobObject"]   # the start's only
    assert "CloseHandle" not in [n for n, _a in w]


@pytest.mark.parametrize("log_path,where", [("/log", "log"), (None, "after")])
def test_the_supervisor_says_why_a_harness_has_no_job(monkeypatch, popen, log_path, where):
    """Review M1: in the launch log, or (no log file) on the terminal after the harness has ended."""
    n = Notices(log_path)
    monkeypatch.setattr(amdx, "_pf_win_job_new", lambda proc, ok=False: (None, "AssignProcessToJobObject failed (error 5)"))
    supervise(monkeypatch, popen, exited(0), notices=n)
    text = amdx.PF_WIN_TEXT_TREE_NO_JOB.format(why="AssignProcessToJobObject failed (error 5)")
    if where == "log":
        assert n.logged == [text] and n.said == []
    else:
        assert n.logged == [] and n.said == [("harness-tree", text, {"session": False})]


def test_the_cell01_text_is_stamped_verbatim():
    i = SRC.index("PF_WIN_TEXT_TREE_NO_JOB = (")
    assert SRC[:i].rstrip().endswith("#: tester-approved (cell01, 2026-12-17), verbatim — a4sx msg b9e28912")
    assert amdx.PF_WIN_TEXT_TREE_NO_JOB == ("a4sx could not put the harness in its own job object ({why}). Stopping it "
                                            "ends the harness only; programs it started may keep running.")
    doc = (ROOT / "docs" / "KNOWN-ISSUES.md").read_text(encoding="utf-8")
    line = ("Windows: a program that tries to start a child outside its job (breakaway), such as Codex's background "
            "server, gets an error under a harness a4sx started.")
    assert doc.count(line) == 1 and "keeps that child running after the harness stops" not in doc


# --- the self-update stops -----------------------------------------------------------------------------------------------

class FakeTree:
    job, why = JOB, None

    def __init__(self, proc=None):
        self.calls, self.proc, self.stopping = [], proc, False

    def stop_asked(self):
        self.calls.append("stop_asked")
        self.stopping = True

    def end(self, grace_s=0.0, gently=None):
        self.calls.append(("end", grace_s))
        self.stopping = True
        return True

    def finish(self, grace_s=None):
        self.calls.append(("finish", self.stopping))

    def close(self):
        self.calls.append("close")


def threads_run_now(monkeypatch):
    monkeypatch.setattr("threading.Thread", lambda target=None, **k: types.SimpleNamespace(start=target))


def test_su_launch_stop_on_windows_ends_the_tree(monkeypatch):
    threads_run_now(monkeypatch)
    p, tree = Proc(["h"]), FakeTree()
    launch = amdx._SuLaunch("cell01", p, ["--acp-sock", "x"], ["launch"], tree=tree)
    monkeypatch.setattr(launch, "call", lambda m, params=None: {"busy": False} if m == "a4sx/status" else None)
    assert launch.stop() is True                     # no a4sx/exit (OpenCode, agy), idle: the whole tree at once
    assert tree.calls == ["stop_asked", ("end", 0), ("end", amdx.SU_STOP_GRACE_S)] and p.done == []


def test_su_launch_stop_after_a4sx_exit_marks_the_stop_first(monkeypatch):
    threads_run_now(monkeypatch)
    p, tree = Proc(["h"]), FakeTree()
    launch = amdx._SuLaunch("cell01", p, ["--acp-sock", "x"], ["launch"], tree=tree)
    seen = []
    monkeypatch.setattr(launch, "call", lambda m, params=None: seen.append(tree.stopping) or {"ok": True})
    assert launch.stop() is True
    assert seen == [True]                            # its exit after a4sx/exit is a stop's, never a normal one
    assert tree.calls == ["stop_asked", ("end", amdx.SU_STOP_GRACE_S)] and p.done == []


def test_su_launch_stop_that_gives_up_leaves_a_normal_exit_normal(monkeypatch):
    threads_run_now(monkeypatch)
    p, tree = Proc(["h"]), FakeTree()
    launch = amdx._SuLaunch("cell01", p, ["--acp-sock", "x"], ["launch"], tree=tree)
    monkeypatch.setattr(launch, "call", lambda m, params=None: {"busy": True} if m == "a4sx/status" else None)
    assert launch.stop() is False and tree.stopping is False and tree.calls == ["stop_asked"]


def test_su_launch_stop_without_a_tree_is_as_before(monkeypatch):
    threads_run_now(monkeypatch)
    p = Proc(["h"])
    launch = amdx._SuLaunch("cell01", p, ["--acp-sock", "x"], ["launch"])
    assert launch.tree is None
    monkeypatch.setattr(launch, "call", lambda m, params=None: {"busy": False} if m == "a4sx/status" else None)
    assert launch.stop() is True and p.done == ["terminate", "kill"] and p.waits == [amdx.SU_STOP_GRACE_S]


def test_a_failed_try_on_windows_ends_the_harness_tree(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr("threading.Thread", lambda *a, **k: types.SimpleNamespace(start=lambda: None))
    monkeypatch.setattr(amdx.os, "kill", lambda *a: pytest.fail("TerminateProcess on itself"))
    p, tree = Proc(["h"]), FakeTree()
    monkeypatch.setattr(amdx, "_SU_HARNESS", [p])
    monkeypatch.setattr(amdx, "_SU_HARNESS_TREE", [tree])
    amdx._su_try_end()
    assert tree.calls == [("end", 0)] and p.done == []
    monkeypatch.setattr(amdx, "_SU_HARNESS_TREE", [None])          # a harness with no tree: today's stop
    amdx._su_try_end()
    assert p.done == ["terminate"]


def test_the_windows_supervisor_holds_the_harness_in_its_tree(monkeypatch):
    trees, made = [], []

    def start_(argv, breakaway_ok=False, **kw):
        made.append((argv, breakaway_ok, kw))
        t = FakeTree(Proc(argv, **kw))
        trees.append(t)
        return t
    monkeypatch.setattr(amdx._PfTree, "popen", staticmethod(start_))
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)
    monkeypatch.setattr(amdx, "_wait_harness", lambda child, on_tick=None: trees[0].calls.append("exited") or 0)
    monkeypatch.setattr(amdx, "_SU_HARNESS", [])
    monkeypatch.setattr(amdx, "_SU_HARNESS_TREE", [])
    monkeypatch.setattr(amdx, "_launch_notices_of", lambda h: Notices("/log"))
    assert amdx._ipc_supervise_win(["opencode", "acp"], {"A": "1"}, None, {}, None, (), None, {}) == 0
    assert made == [(["opencode", "acp"], False, {"env": {"A": "1"}})]
    assert amdx._SU_HARNESS_TREE == trees and trees[0].calls == ["exited", ("finish", False)]


def test_the_windows_supervisor_gives_its_self_update_launch_the_tree():
    body = _body("def _ipc_supervise_win(")
    assert "jobs.attach(_SuLaunch(jobs.cell, child, proxy_argv, tree=tree), notices)" in body


def test_the_posix_paths_are_untouched():
    sup = SRC[SRC.index("def _ipc_supervise(argv"):SRC.index("def _ipc_supervise_win(")]
    assert "_PfTree" not in sup and "tree" not in sup and "_pf_win_" not in sup
    assert "child = subprocess.Popen(argv, env=env, preexec_fn=pre)" in sup
    assert "jobs.attach(_SuLaunch(jobs.cell, child, proxy_argv), notices)" in sup
    end = SRC[SRC.index("def _su_try_end("):SRC.index("def _su_runs_pinned(")]
    assert end.split("    if pf_win():")[1].split("\n    try:\n")[1].startswith(
        "        os.kill(os.getpid(), signal.SIGTERM)")


# --- every Windows-reachable stop: the tree, or left alone on purpose ------------------------------------------------------

#: every function that may run on Windows (it says pf_win(), Windows or TerminateProcess) and ends a process (.kill,
#: .terminate, .send_signal, TerminateProcess, os.kill), with why it isn't a harness stop of the top process alone
LEFT_ALONE = {
    "_grok_mesh_peers": "os.kill(pid, 0) is the POSIX liveness check; Windows takes the pipe's own check",
    "_pf_supervisor_signals": "a SIGTERM handler: on Windows no other process can deliver one (a kill from outside is "
                              "TerminateProcess of the launcher, whose job closes and ends the harness tree)",
    "_wait_harness": "os.kill(os.getpid(), SIGSTOP) and SIGCONT: POSIX job control only",
    "_claude_kill_tree": "`claude --version`, not a harness: already its tree (taskkill /t)",
    "_LaunchAttach._request": "an attached session: its own kill-on-close job first (_pf_win_job_terminate)",
    "_LaunchAttach.close": "attached sessions: their jobs are closed first (KILL_ON_JOB_CLOSE)",
    "_ipc_supervise": "the POSIX supervisor (unchanged)",
    "_pf_win_stop": "the ipc-proxy, not a harness: Ctrl-Break first, killed after 10 s; it is in its own kill-on-close job",
    "_PfTree.end": "the tree helper's own fallback when no job could be made or TerminateJobObject was refused",
    "_PfWinProcess.kill": "the Git unpack's process, in its own kill-on-close job (_deploy_git_unpack_wait)",
    "_su_try_end": "POSIX branch only: os.kill(os.getpid(), SIGTERM); Windows ends the tree",
    "_SuLaunch.stop": "POSIX branch only (tree None); Windows ends the tree",
    "_SuLaunch.stop.last": "POSIX branch only (tree None); Windows: tree.end",
    "_pf_win_terminate_verified": "`mesh cell stop` ends the harness after its stop mark for the launch, which then "
                                  "ends the whole tree (#3229 VM C4, tests/test_cli_win_mesh_cell_stop_tree.py)",
    "_pf_signal_verified": "as _pf_win_terminate_verified on Windows; os.kill on POSIX",
    "_AhpCell._kill": "an attached session: its end goes over the attach channel (_LaunchAttach, job first)",
    "_AhpCell._kill_launch": "the agent host's launch: TerminateJobObject on its job first",
    "_agent_host_pid_alive": "os.kill(pid, 0) on POSIX only",
    "_doctor_pid_alive": "os.kill(pid, 0) on POSIX only; Windows uses read-only _pf_win_pid_alive",
    "_deploy_git_unpack_wait": "the Git unpack: TerminateJobObject on its job first",
    "_DeployConpty.close": "setup-token in a pseudo-console, not a harness; ClosePseudoConsole first",
    "_DeployConpty._interrupt": "setup-token in a pseudo-console, not a harness; sends Ctrl-C first, TerminateProcess fallback",
    "_DeployConpty._interrupt.stop": "setup-token in a pseudo-console, not a harness; sends Ctrl-C first, TerminateProcess fallback",
    "_deploy_run_setup_token": "setup-token, not a harness",
    "_deploy_stop_proxy": "the deployed cell's proxy: terminate, kill, then its kill-on-close job",
    "_deploy_proc_end_checked": "ends a deployed launcher; its job closes and ends the harness tree",
    "_AcpHost.kill_group": "an ACP runner's agent (OpenCode on Windows): TerminateJobObject on its _PfTree job first, "
                           "then its top process (tests/test_cli_opencode2_windows.py)",
    "_cca_target_run_sig_cmd": "OS code-signature verifier (PowerShell / codesign): runs in a KILL_ON_JOB_CLOSE "
                               "_PfTree job on Windows; _kill_tree calls _pf_win_job_terminate first",
    "_cca_target_run_sig_cmd._kill_tree": "OS code-signature verifier stop: TerminateJobObject on its _PfTree job "
                                          "first, proc.kill() only if no job",
}
KILLS = {"kill", "terminate", "send_signal", "TerminateProcess"}
LINES = SRC.split("\n")


def _functions(node, prefix=""):
    for n in ast.iter_child_nodes(node):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield prefix + n.name, n
            yield from _functions(n, prefix + n.name + ".")
        elif isinstance(n, ast.ClassDef):
            yield from _functions(n, prefix + n.name + ".")
        else:
            yield from _functions(n, prefix)


def test_every_windows_stop_ends_the_tree_or_is_listed_with_its_reason():
    """Review L1: the function's text is sliced by its line numbers (get_source_segment per function was quadratic)."""
    found = set()
    for name, f in _functions(ast.parse(SRC)):
        if not any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in KILLS
                   for c in ast.walk(f)):
            continue
        seg = "\n".join(LINES[f.lineno - 1:f.end_lineno])
        if any(k in seg for k in ("pf_win()", "Windows", "TerminateProcess")):
            found.add(name)
    assert found == set(LEFT_ALONE)


def _tree_none_branch(fn_src: str):
    """Each .terminate()/.kill() call of the function, and whether it sits where no tree is (an If on `tree`: the
    branch where it is None)."""
    tree = ast.parse(fn_src)
    parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    for c in ast.walk(tree):
        if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in ("terminate", "kill"):
            node, ok = c, False
            while node in parents:
                p = parents[node]
                if isinstance(p, ast.If) and "tree" in ast.unparse(p.test):
                    is_none = "is None" in ast.unparse(p.test)
                    ok = (node in p.body) == is_none
                    break
                node = p
            yield ast.unparse(c), ok


def test_the_self_update_stops_end_the_top_process_only_without_a_tree():
    cls = ast.parse(SRC[SRC.index("class _SuLaunch:"):SRC.index("def _su_hook_doc(")])
    stop = next(n for n in ast.walk(cls) if isinstance(n, ast.FunctionDef) and n.name == "stop")
    got = list(_tree_none_branch(ast.unparse(stop)))
    assert got and all(ok for _c, ok in got), got
    end = SRC[SRC.index("def _su_try_end("):SRC.index("def _su_runs_pinned(")]
    win = end.split("    if pf_win():")[1].split("\n    try:\n        os.kill")[0]
    assert ".terminate()" not in win and ".kill()" not in win and ").end(0)" in win
    sup = _body("def _ipc_supervise_win(")
    assert "child.terminate()" not in sup and "child.kill()" not in sup


# --- the review D4: every harness a4sx starts on Windows, in its own job --------------------------------------------------

def test_the_other_windows_harness_starts_run_in_a_tree_too(monkeypatch):
    ran = []
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_harness_run", lambda argv, env: ran.append((argv, env)) or 7)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("a harness outside its tree"))
    assert amdx._rproxy_supervise(["claude"], {"A": "1"}) == 7
    a = types.SimpleNamespace(hold_window=False)
    monkeypatch.setattr(amdx, "_claimed_not_started_line", lambda: None)
    assert amdx._launch_harness_exec(a, ["claude"], {"A": "1"}) == 7
    assert [r[0] for r in ran] == [["claude"], ["claude"]]


def test_the_posix_harness_starts_are_as_before():
    for fn, line in (("def _rproxy_supervise(", "child = subprocess.Popen(argv, env=env, preexec_fn=_pdeath_preexec())"),
                     ("def _launch_harness_exec(", "os.execvpe(argv[0], argv, env)")):
        body = _body(fn)
        assert line in body and body.index("if pf_win()") < body.index(line)


def harness_run(monkeypatch, popen, wait):
    w = Win(monkeypatch)
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)
    monkeypatch.setattr(amdx, "_wait_harness", wait)
    return w


def test_a_harness_run_that_ends_normally_keeps_what_it_started(monkeypatch, popen):
    def wait(child):
        child.returncode = 3
        return 3
    w = harness_run(monkeypatch, popen, wait)
    assert amdx._pf_win_harness_run(["claude"], {"A": "1"}) == 3
    assert w.names()[4:] == ["SetInformationJobObject", "CloseHandle"] and flags_set(w) == [KILL_ON_JOB_CLOSE, 0]


def test_a_nested_job_refused_never_stops_the_harness_and_says_why(monkeypatch, popen, capsys):
    """The launcher in a job that can't take a nested one (ERROR_ACCESS_DENIED from the assignment):
    the harness starts anyway, as today; once it ended, the reason is said (review M1: no log file here)."""
    w = harness_run(monkeypatch, popen, lambda child: 0)
    w.ret["AssignProcessToJobObject"] = 0
    assert amdx._pf_win_harness_run(["claude"], {}) == 0
    assert w.names() == ["CreateJobObjectW", "SetInformationJobObject", "AssignProcessToJobObject", "CloseHandle",
                         "NtResumeProcess"]                                   # no job left to clear or close
    err = capsys.readouterr().err
    assert amdx.PF_WIN_TEXT_TREE_NO_JOB.format(why="AssignProcessToJobObject failed (error 5)") in err


REFUSED = ("a4sx: Windows didn't let a4sx leave the programs the harness started running after it exited "
           "(clearing KILL_ON_JOB_CLOSE failed), so they ended with it.")


def refuse_the_clear(w):
    calls = []
    w.ret["SetInformationJobObject"] = lambda *a: calls.append(1) or (1 if len(calls) == 1 else 0)


def test_a_refused_clear_says_its_own_text_never_the_no_job_one(monkeypatch, popen, capsys):
    """A job that was made but whose clear Windows refused at a normal exit: the tree ends (flag
    kept) and this text is said, never the "could not put the harness in its own job object" one."""
    def wait(child):
        child.returncode = 0
        return 0
    w = harness_run(monkeypatch, popen, wait)
    refuse_the_clear(w)
    assert amdx._pf_win_harness_run(["claude"], {}) == 0
    assert flags_set(w) == [KILL_ON_JOB_CLOSE, 0] and w.names()[-1] == "CloseHandle"
    err = capsys.readouterr().err
    assert err.splitlines() == [REFUSED] and "own job object" not in err      # exactly as written, once


def test_a_successful_clear_says_nothing(monkeypatch, popen, capsys):
    def wait(child):
        child.returncode = 0
        return 0
    harness_run(monkeypatch, popen, wait)
    assert amdx._pf_win_harness_run(["claude"], {}) == 0
    assert capsys.readouterr().err == ""


def test_a_start_failure_says_the_no_job_text_only(monkeypatch, popen, capsys):
    w = harness_run(monkeypatch, popen, lambda child: 0)
    w.ret["CreateJobObjectW"] = 0
    assert amdx._pf_win_harness_run(["claude"], {}) == 0
    err = capsys.readouterr().err
    assert err.splitlines() == ["a4sx: " + amdx.PF_WIN_TEXT_TREE_NO_JOB.format(why="CreateJobObjectW failed (error 5)")]
    assert "didn't let a4sx leave" not in err


@pytest.mark.parametrize("log_path", ["/log", None])
def test_the_supervisor_logs_a_refused_clear(monkeypatch, popen, log_path):
    n = Notices(log_path)
    supervise(monkeypatch, popen, exited(0), notices=n, prep=refuse_the_clear)
    body = REFUSED[len("a4sx: "):]                     # the log and the after-exit lines put "a4sx: " in front
    if log_path:
        assert n.logged == [body] and n.said == []
    else:
        assert n.logged == [] and n.said == [("harness-tree", body, {"session": False})]


def test_the_clear_refused_text_is_stamped_verbatim():
    i = SRC.index("PF_WIN_TEXT_TREE_CLEAR_REFUSED = (")
    assert SRC[:i].rstrip().endswith("#: tester-approved (cell01, 2026-12-17), verbatim — a4sx msg c35daa28")
    assert amdx.PF_WIN_TEXT_TREE_CLEAR_REFUSED == ("a4sx: Windows didn't let a4sx leave the programs the harness "
                                                   "started running after it exited ({why}), so they ended with it.")


def test_an_interrupted_wait_is_a_stop_and_ends_the_tree(monkeypatch, popen):
    def wait(child):
        raise KeyboardInterrupt()
    w = harness_run(monkeypatch, popen, wait)
    with pytest.raises(KeyboardInterrupt):
        amdx._pf_win_harness_run(["claude"], {})
    assert w.names()[4] == "TerminateJobObject" and w.log[-1] == ("CloseHandle", (JOB,))
    assert flags_set(w) == [KILL_ON_JOB_CLOSE]


def test_a_killed_launcher_takes_the_tree_with_it():
    """the review D4 (2), what can be checked here: the job's only handle is this launcher's (CreateJobObjectW with no
    security attributes: not inheritable, so the harness can't hold its own job open) and it is KILL_ON_JOB_CLOSE
    from the start until a normal exit clears it, so Windows ends the tree when the launcher dies, however it dies.
    The live check is the VM's."""
    body = _body("def _pf_win_job_new(")
    assert "k32.CreateJobObjectW(None, None)" in body
    assert "_pf_win_job_info(PF_WIN_JOB_KILL_ON_CLOSE | (PF_WIN_JOB_BREAKAWAY_OK if breakaway_ok else 0))" in body
    assert amdx.PF_WIN_JOB_KILL_ON_CLOSE == 0x2000 and amdx.PF_WIN_JOB_BREAKAWAY_OK == 0x800


# --- who holds each harness job, and for how long ---------------------------------------------------

def _body(start, end=None):
    i = SRC.index(start)
    j = SRC.index(end, i) if end else SRC.index("\ndef ", i + 10)
    return SRC[i:j]


@pytest.mark.parametrize("fn,start_line,wait_line,finish_line", [
    ("def _ipc_supervise_win(", "tree = _PfTree.popen(argv, breakaway_ok=_pf_win_breakaway_ok(argv), env=env, **std)",
     "rc = _wait_harness(child, on_tick=tick)", "    tree.finish()"),
    ("def _pf_win_harness_run(", "tree = _PfTree.popen(argv, breakaway_ok=_pf_win_breakaway_ok(argv), env=env)",
     "rc = _wait_harness(tree.proc)", "        tree.finish()"),
])
def test_the_job_holder_waits_for_its_harness_before_it_lets_go(fn, start_line, wait_line, finish_line):
    """The process that holds a harness's job is the launcher that waits for that harness: the job's only handle is
    released (normal exit) or closed (stop) only after the harness has exited, so kill-on-close never cuts a running
    harness short; only the launcher's own death (killed, crashed, its window closed) does, which is the point."""
    body = _body(fn)
    assert body.count("_PfTree.popen(") == 1
    assert body.index(start_line) < body.index(wait_line) < body.index(finish_line)
    assert "os.exec" not in body and "_su_exec" not in body                  # no hand-off while it holds the job


def test_the_supervisor_ends_a4sx_own_before_it_releases():
    body = _body("def _ipc_supervise_win(")
    assert body.index("_pf_win_stop(proxy)") < body.index("    tree.finish()") < body.index("notices.print_after()")


def test_the_windows_restart_starts_the_new_copy_only_after_the_old_tree_is_closed():
    """Self-update on Windows: the start entry (the new copy) runs as this launcher's child in _su_win_child, which
    _su_exec_due reaches only after cmd_launch returned, i.e. after _ipc_supervise_win ended and closed the old tree
    (a restart is a stop: _SuLaunch.stop marks it before it asks); the new copy's launcher makes and holds its own
    harness job. Windows never execs (the exec would end the job's holder)."""
    ex = _body("def _su_exec(")
    assert ex.index("if pf_win():\n        return _su_win_child(argv)") < ex.index("os.execv(")
    assert "subprocess.call(argv" in _body("def _su_win_child(")
    tail = SRC[SRC.index('if __name__ == "__main__":'):]
    assert tail.index("_rc = main()") < tail.index("_su_rc = _su_exec_due()")   # after the launch (and its tree) ended
    assert "_su_exec_due" not in _body("def _ipc_supervise_win(")


def test_a_windows_launch_without_a_supervisor_never_execs():
    body = _body("def _launch_harness_exec(")
    assert body.index("return _pf_win_harness_run(argv, env)") < body.index("os.execvpe(")
    assert body.index("if pf_win() or getattr(a, \"hold_window\", False):") < body.index("return _pf_win_harness_run")


def test_the_deployed_cell_is_started_by_its_task_and_its_runner_holds_its_own_job():
    """The unattended (deployed) cell: `cell start` only starts its Task Scheduler task (outside every job of the
    starter, which may exit at once); the task's runner (`cell run`) starts Claude Code through _deploy_win_popen in its
    own kill-on-close job and lives as long as it (the driver waits). No _PfTree there."""
    assert "_deploy_start_task(a.name)" in _body("def cmd_cell_start(")
    assert "_pf_win_start_hardened(p)" in _body("def _deploy_win_popen(")
    assert "_PfTree" not in _body("def cmd_cell_run(") and "_PfTree" not in _body("def _deploy_run_driver(")


def test_the_agent_host_holds_its_launches_and_each_launch_its_harness():
    """The agent host ("in Claude Code" / the Agents window): the host starts `a4sx launch --cell` in its own
    kill-on-close job (as before) and the launch holds its harness's job while it waits for it."""
    i = SRC.index("AHP_WIN_CREATIONFLAGS | PF_WIN_CREATE_SUSPENDED")
    assert "_pf_win_kill_on_close_job" in SRC[i - 4000:i + 2000]


def test_open_a_terminal_is_as_before_while_breakaway_is_off():
    """No breakaway anywhere by default, so «Open a terminal» starts as it did."""
    body = _body("def _ahp_terminal_spawn(")
    assert 'creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10))' in body and "BREAKAWAY" not in body


@pytest.mark.parametrize("age, waits", [(0.004, 0.496), (0.5, 0.0), (30.0, 0.0), (None, None)])
def test_a_proxy_that_has_just_started_is_asked_to_stop_a_moment_later(monkeypatch, age, waits):
    """A chat that ends right after its start: while Windows still loads the Go ipc-proxy, a Ctrl-Break can get lost, and
    so does every later one; the end then took 10 s. It is asked once, when it is half a second old."""
    import signal
    log = []
    monkeypatch.setattr(signal, "CTRL_BREAK_EVENT", 1, raising=False)
    monkeypatch.setattr(amdx.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: log.append(("sleep", round(s, 3))))
    monkeypatch.setattr(amdx.os, "kill", lambda pid, sig: log.append(("ask", pid, sig)))
    proc = types.SimpleNamespace(pid=4711, wait=lambda timeout=None: log.append(("wait", timeout)))
    if age is not None:
        proc.a4sx_started = 1000.0 - age
    amdx._pf_win_stop(proc)
    assert log == ([] if waits is None else [("sleep", waits)]) + [("ask", 4711, 1), ("wait", 10)]


def test_the_launch_notes_when_its_proxy_started():
    body = _body("def _ipc_supervise_win(")
    assert body.index("_pf_win_start_hardened(proxy)") < body.index("proxy.a4sx_started = time.monotonic()")
