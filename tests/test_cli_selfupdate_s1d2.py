"""Cell self-update S1d-2a (a4sx-protocol §43.7 steps 5-6, §43.8 "in a person's session" and "under a supervisor";
v0.12.16, crossvault/a4sx-protocol#2): Windows. A console launch restarts through the start entry run as its child in
the same console (an exec would hand the console back to the shell); the deploy task's entry launcher (a4sx.ps1, wired
from S1d-2b on: #3193 M3) tells the entry's own ends from its child's, and only the entry's own 7 is never a failure
Task Scheduler restarts on; nothing is ever started elevated. Plus the #3193 review fixes (M1-M3, L1-L7). This host is Linux: the platform is faked where a real run is impossible (pf_win,
the token, the child start), and the child the launcher starts is the start entry's own main() in process."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import types

import pytest
from tests import test_cli_selfupdate_s1b as s1b
from tests import test_cli_selfupdate_s1c_hook as s1c
from tests import test_cli_selfupdate_s1d as s1d_mod
from tests.test_cli_selfupdate_s1b import cell, key  # noqa: F401  (fixtures)
from tests.test_cli_selfupdate_s1c_hook import hook, _no_hook_threads_left  # noqa: F401  (fixtures)
from tests.test_cli_selfupdate_s1d import s1d, su_enabled  # noqa: F401  (fixtures; su_enabled is autouse)

amdx, ipc = s1c.amdx, s1c.ipc
CUR, NEW = s1b.CUR, s1b.NEW
pin, staged_ids, swap_to_new, entry_main = s1d_mod.pin, s1d_mod.staged_ids, s1d_mod.swap_to_new, s1d_mod.entry_main
ready_hook_doc, next_launcher, Harness = s1d_mod.ready_hook_doc, s1d_mod.next_launcher, s1d_mod.Harness
audit, pending = s1c.audit, s1c.pending
REAL_TRY_END = amdx._su_try_end          # the autouse fixture records _su_try_end calls; this file tests the real one
REAL_PF_WIN = amdx.pf_win
SRC = (s1c.REPO / "cli" / "amdx.py").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def win_state(monkeypatch):
    """The process-wide S1d-2 state starts empty; the exit steps of this test run are never run by an `exec`."""
    import atexit
    monkeypatch.setattr(amdx, "_SU_HELD", [])
    monkeypatch.setattr(amdx, "_SU_HARNESS", [])
    monkeypatch.setattr(amdx, "_SU_HARNESS_TREE", [])
    monkeypatch.setattr(amdx, "_SU_CWD0", None)
    monkeypatch.setattr(atexit, "_run_exitfuncs", lambda: None)
    monkeypatch.setattr(amdx, "_update_notice_settle", lambda: None)


def windows(monkeypatch, elevated=False):
    """This process plays a Windows launcher: pf_win, its token (False: a normal user's), and no os.execv ever."""
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: elevated)
    monkeypatch.setattr(amdx.os, "execv", lambda *a: pytest.fail("an exec on Windows"))


class Child:
    """subprocess.call in place of a real child: records what it was asked to start, then plays it (`play`)."""

    def __init__(self, monkeypatch, play=None, rc=0):
        self.calls, self.play, self.rc, self.mp = [], play, rc, monkeypatch
        monkeypatch.setattr(subprocess, "call", self)

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw))
        self.mp.setattr(amdx, "pf_win", REAL_PF_WIN)   # the child is another process: this one's fakes end here
        return self.play(argv) if self.play is not None else self.rc


# --- never elevated ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("token, elevated", [(False, False), (True, True), (None, True)])
def test_windows_never_elevated_and_a_token_it_cant_read_counts_as_elevated(monkeypatch, token, elevated):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: token)
    assert amdx._su_elevated() is elevated


def test_posix_root_is_elevated(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx.os, "geteuid", lambda: 0)
    assert amdx._su_elevated() is True
    monkeypatch.setattr(amdx.os, "geteuid", lambda: 1000)
    assert amdx._su_elevated() is False


@pytest.mark.parametrize("token, usable", [(False, True), (True, False), (None, False)])
def test_the_start_entry_takes_a_windows_start_only_without_elevation(hook, monkeypatch, token, usable):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: token)
    wrote = []
    monkeypatch.setattr(amdx, "_su_start_entry_ensure", lambda root=None: wrote.append(1) or "current")
    assert amdx._su_entry_usable() is usable
    assert wrote == ([1] if usable else [])          # an elevated process doesn't even write the entry
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: False)
    monkeypatch.setattr(amdx, "_su_start_entry_ensure", lambda root=None: "differs")
    assert amdx._su_entry_usable() is False          # another entry is never run, on Windows too


ELEVATED_TEXT = ("a4sx doesn't start a cell as administrator, so nothing was started. Start the cell again from a "
                 "normal terminal, not one opened with 'Run as administrator'.")
NOT_IDLE_TEXT = ("This cell kept working without a break between turns for 30 minutes, so a4sx didn't update it. "
                 "Nothing was changed; ask again when the cell is less busy.")
STAMP_C134 = "# tester-approved (cell01, 2026-12-17), verbatim — a4sx msg c134b0c0"


def test_the_entry_itself_refuses_an_elevated_start_and_starts_nothing(s1d, key, monkeypatch, capsys):  # noqa: F811
    swap_to_new(s1d, key)
    e = amdx._su_entry()
    monkeypatch.setattr(e, "elevated", lambda: True)
    before = pin()
    assert entry_main(s1d, lambda *a: pytest.fail("started elevated")) == e.RC_ELEVATED == 8
    assert pin() == before                           # the try untouched: its one start is still there
    assert capsys.readouterr().err == ELEVATED_TEXT + "\n"   # the review's text, verbatim


class _Fn:
    """A ctypes function stand-in: called with the entry's arguments; restype/argtypes may be set on it."""

    def __init__(self, f):
        self.f = f

    def __call__(self, *a):
        return self.f(*a)


class _Box:
    def __init__(self, value=0):
        self.value = value


def _fake_ctypes(elevation, opened=True, read=True):
    """ctypes as the entry uses it on Windows: OpenProcessToken, GetTokenInformation(TokenElevation), CloseHandle."""
    asked = []

    def get_info(tok, cls, val, size, n):
        asked.append(cls)
        if read:
            val.value = elevation
        return 1 if read else 0
    libs = {"kernel32": types.SimpleNamespace(GetCurrentProcess=_Fn(lambda: -1), CloseHandle=_Fn(lambda h: 1)),
            "advapi32": types.SimpleNamespace(OpenProcessToken=_Fn(lambda p, acc, tok: 1 if opened else 0),
                                              GetTokenInformation=_Fn(get_info))}
    wt = types.SimpleNamespace(HANDLE=_Box, DWORD=_Box, BOOL=int)
    fake = types.SimpleNamespace(WinDLL=lambda name: libs[name], wintypes=wt, byref=lambda x: x,
                                 sizeof=lambda x: 4, POINTER=lambda t: t, c_int=int, c_void_p=object)
    return fake, asked


def test_the_entrys_windows_token_check_is_token_elevation(monkeypatch):
    """#3193 L2: the entry reads TokenElevation (20) as a4sx (_pf_win_elevated) and the deploy launcher do; one it
    can't read counts as elevated."""
    e = amdx._su_entry()
    assert e.elevated() is False                     # POSIX: root is refused by private() instead (exit 4)
    monkeypatch.setattr(e, "sys", types.SimpleNamespace(platform="win32"))
    for value, want in ((0, False), (1, True)):
        fake, asked = _fake_ctypes(value)
        monkeypatch.setitem(sys.modules, "ctypes", fake)
        assert e.elevated() is want and asked == [20]
    for fake, _ in (_fake_ctypes(0, opened=False), _fake_ctypes(0, read=False)):
        monkeypatch.setitem(sys.modules, "ctypes", fake)
        assert e.elevated() is True                  # no token, or no answer: can't tell, so elevated
    monkeypatch.setitem(sys.modules, "ctypes", types.SimpleNamespace())   # no WinDLL at all
    assert e.elevated() is True
    entry = amdx.SU_START_ENTRY_PY
    assert "IsUserAnAdmin" not in entry and "GetTokenInformation(tok, 20," in entry


# --- the console: a child in the same console, through the start entry --------------------------------------------------

def _real_lock_free(monkeypatch):
    """_su_lock_free on this host's own locks (flock) while pf_win plays Windows (msvcrt isn't here)."""
    real = amdx._su_lock_free

    def lf(state, name):
        with monkeypatch.context() as m:
            m.setattr(amdx, "pf_win", REAL_PF_WIN)
            return real(state, name)
    monkeypatch.setattr(amdx, "_su_lock_free", lf)


def test_who_can_restart_on_windows(hook, monkeypatch):
    windows(monkeypatch)
    _real_lock_free(monkeypatch)
    monkeypatch.setattr(amdx, "_su_start_entry_ensure", lambda root=None: "current")
    argv = ["run", "--acp-sock", r"\\.\pipe\a4sx-x", "--island", "home"]
    assert amdx._SuLaunch("cell01", Harness(), argv, ["launch", "--cell", "cell01"]).refusal() is None
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: True)   # an elevated console: never
    assert amdx._SuLaunch("cell01", Harness(), argv, ["launch", "--cell", "cell01"]).refusal() == "cannot_restart"
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: False)
    d = pathlib.Path(amdx._deploy_cell_dir(None, "cell01"))         # a cell `cell deploy` set up: the task's
    d.mkdir(parents=True)
    (d / amdx.DEPLOY_CELL_FILE).write_text("{}")
    assert amdx._SuLaunch("cell01", Harness(), argv, ["launch", "--cell", "cell01"]).refusal() == "cannot_restart"


def test_the_windows_restart_runs_the_entry_as_a_child_in_the_same_console_and_commits(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    (argv,) = amdx._SU_EXEC
    assert amdx._SU_HELD == [s1d.jobs.request_lock]   # kept for the Windows hand-over
    windows(monkeypatch)
    seen = {}

    def play(got):
        seen["lock_free"] = ipc.su_lock_free(s1d.state, ipc.SU_REQUEST_LOCK)   # let go before the child starts
        seen["int"] = signal.getsignal(signal.SIGINT)
        started = []

        def runner(path, rest, stops):
            started.append(path)
            ready_hook_doc(s1d.state)
            next_launcher(s1d, monkeypatch, new)
            return 0
        rc = entry_main(s1d, runner)
        seen["started"] = started
        return rc
    old = signal.getsignal(signal.SIGINT)
    try:
        child = Child(monkeypatch, play)
        assert amdx._su_exec_due() == 0                 # this process ends with the entry's exit code
    finally:
        signal.signal(signal.SIGINT, old)
    assert [c[0] for c in child.calls] == [argv]      # exactly the entry, once, with the console's own handles
    assert set(child.calls[0][1]) <= {"cwd"}          # no new console, no pipes, no other creation flags
    assert argv[1:3] == ["-I", os.path.join(str(s1d.cell.root), amdx.SU_START_ENTRY_FILE)]
    assert seen["lock_free"] is True and seen["int"] == signal.SIG_IGN   # Ctrl+C is the entry's (and its child's)
    assert seen["started"] == [str(s1d.cell.root / "copies" / new / "a4sx.py")]
    assert pin()["run"]["id"] == new and pin()["next"] is None
    assert {"req_id": rid, "state": "done", "code": "updated"}.items() <= audit(s1d.state)[-1].items()
    assert amdx._SU_EXEC == [] and amdx._SU_HELD == []


def test_the_windows_child_says_the_entrys_exit_code_7_and_starts_nothing_else(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)
    windows(monkeypatch)
    old = signal.getsignal(signal.SIGINT)
    try:
        child = Child(monkeypatch, rc=7)
        assert amdx._su_exec_due() == 7
    finally:
        signal.signal(signal.SIGINT, old)
    assert len(child.calls) == 1


def test_an_elevated_windows_launcher_never_starts_the_entry(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)
    windows(monkeypatch, elevated=None)               # the token changed or can't be read by now: still never
    child = Child(monkeypatch)
    assert amdx._su_exec_due() is None and child.calls == []


def test_a_child_that_cant_be_started_is_none(monkeypatch):
    windows(monkeypatch)

    def boom(argv, **kw):
        raise OSError(2, "no python")
    monkeypatch.setattr(subprocess, "call", boom)
    old = signal.getsignal(signal.SIGINT)
    try:
        assert amdx._su_exec([sys.executable, "-I", "/x/start-entry.py"]) is None
    finally:
        signal.signal(signal.SIGINT, old)


def test_the_process_ends_with_the_entrys_code_on_windows():
    tail = SRC[SRC.rindex('if __name__ == "__main__":'):]
    assert "_su_rc = _su_exec_due()" in tail and "raise SystemExit(_rc if _su_rc is None else _su_rc)" in tail


def test_the_windows_gate_runs_the_entry_as_a_child_and_ends_with_its_code(hook, monkeypatch):
    p = pin()
    p["next"], p["tries_left"] = hook.cell.run, 0          # a try to roll back: only the entry may do that
    amdx._su_pin_write("cell01", p)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    monkeypatch.setattr(amdx, "_su_lock_free", lambda state, name: True)   # nobody's restart or try runs now
    calls = []
    for rc, want in ((0, 0), (7, 7), (None, 1)):
        monkeypatch.setattr(amdx, "_su_exec", lambda argv, rc=rc: calls.append(argv) or rc)
        with pytest.raises(SystemExit) as ex:
            amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
        assert ex.value.code == want                       # the child's code; 1 when it couldn't be started
    assert len(calls) == 3 and calls[0][-4:] == ["--", "launch", "--cell", "cell01"]


def test_a_failed_try_on_windows_ends_its_harness_never_itself(monkeypatch):
    windows(monkeypatch)
    threads = []
    monkeypatch.setattr("threading.Thread", lambda *a, **k: types.SimpleNamespace(start=lambda: threads.append(k)))
    monkeypatch.setattr(amdx.os, "kill", lambda *a: pytest.fail("TerminateProcess on itself"))
    exits = []

    def _exit(n):
        exits.append(n)
        raise SystemExit(n)
    monkeypatch.setattr(amdx.os, "_exit", _exit)
    h = Harness()
    amdx._SU_HARNESS[:] = [h]
    REAL_TRY_END()
    assert h.ended == -15 and exits == [] and len(threads) == 1   # the supervisor tears down; the last resort armed
    amdx._SU_HARNESS[:] = []                                       # no harness yet: the launch ends at once
    with pytest.raises(SystemExit):
        REAL_TRY_END()
    assert exits == [1]


def test_the_windows_supervisor_records_its_harness():
    body = SRC[SRC.index("def _ipc_supervise_win("):SRC.index("def _pf_win_handles_of(")]
    i = body.index("tree = _PfTree.popen(argv, breakaway_ok=_pf_win_breakaway_ok(argv), env=env, **std)")
    after = body[i:].split("\n")
    assert after[1].strip() == "child = tree.proc"
    assert after[2].strip().startswith("_SU_HARNESS[:] = [child]")   # right after its start
    assert after[3].strip() == "_SU_HARNESS_TREE[:] = [tree]"        # with its process tree (the job object)


def test_the_request_lock_is_kept_for_the_windows_hand_over_only_when_an_exec_is_due():
    body = SRC[SRC.index("class _SuJobs(_SuJobsS1d):"):SRC.index("def _su_undo(")]
    assert "self.request_lock = held.pop_all()\n                        _SU_HELD.append(self.request_lock)" in body


# --- the deploy task's entry launcher (S1d-2b wires it; #3193 M3: never written in S1d-2a) -----------------------------

PS1 = amdx.DEPLOY_LAUNCHER_PS1_ENTRY
E = amdx._su_entry()


def test_the_task_and_its_action_are_unchanged():
    exe, args = amdx._deploy_task_action(r"C:\Users\a\AppData\Local\a4sx\launcher\a4sx.ps1", "cell01")
    assert exe.endswith("conhost.exe") and args[-4:] == [r"C:\Users\a\AppData\Local\a4sx\launcher\a4sx.ps1",
                                                          "cell", "run", "cell01"]
    xml = amdx._deploy_task_xml("cell01", "PC\\alice", exe, "x", "C:\\")
    assert "<RunLevel>LeastPrivilege</RunLevel>" in xml and "<LogonType>InteractiveToken</LogonType>" in xml
    assert "<RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>" in xml
    assert "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>" in xml


def test_the_entry_launcher_is_built_from_todays_loop_exactly_once():
    """#3193 L6 (was a module-level assert): the loop the entry launcher replaces is in today's launcher once, so the
    replace can't silently leave today's start in place or change two spots."""
    assert amdx.DEPLOY_LAUNCHER_PS1.count(amdx._DEPLOY_PS1_LOOP) == 1
    assert amdx._DEPLOY_PS1_LOOP not in PS1 and PS1 != amdx.DEPLOY_LAUNCHER_PS1
    assert "@SHA@" not in PS1 and "@OWN_" not in PS1


def test_the_entry_launcher_is_todays_plus_the_entry():
    old = amdx.DEPLOY_LAUNCHER_PS1
    assert "start-entry" not in old and E.OWN_RC_ENV not in old and "A4SX_TASK_ENTRY" not in PS1   # L4: removed
    head = old[:old.index("$starts = @()")]
    assert PS1.startswith(head.replace("Remove-Item Env:A4SX_TASK_ROOT -ErrorAction SilentlyContinue\n",
                                       "Remove-Item Env:A4SX_TASK_ROOT -ErrorAction SilentlyContinue\n"
                                       f"Remove-Item Env:{E.OWN_RC_ENV} -ErrorAction SilentlyContinue\n"))
    assert PS1.endswith(old[old.index("  $now = Get-Date"):])   # the 75 restart and its limit as before
    assert PS1.count("Say ") == old.count("Say ")                # no new launcher.log line (a DRAFT text first)


def test_the_launcher_calls_the_entry_for_cell_run_only_with_its_bytes_and_never_elevated():
    want = hashlib.sha256(amdx.SU_START_ENTRY_PY.encode("utf-8")).hexdigest()
    assert amdx.SU_START_ENTRY_SHA == want
    assert "$entry = Join-Path $root 'start-entry.py'" in PS1   # the launcher's own root (R), never the environment
    gate = PS1[PS1.index("if ($isRun -and $args.Count -eq 3"):PS1.index("$starts = @()")]
    assert "$args[2] -cmatch '^[a-z0-9][a-z0-9._-]{0,47}\\z'" in gate and "(Plain $entry)" in gate
    # L2: TokenElevation (20), as the entry and a4sx read it; anything that fails leaves it "elevated"
    assert "IsInRole" not in gate and "$admin = $true" in gate
    assert "[A4sx.Token]::GetTokenInformation($h, 20, [ref]$v, 4, [ref]$r)) { $admin = ($v -ne 0) }" in gate
    assert "[Security.Principal.WindowsIdentity]::GetCurrent().Token" in gate
    assert f"if (-not $admin -and $sha -ceq '{want}')" in gate   # an elevated task, or another entry: today's start
    assert "$via = @('-I', $entry, '--cell', $args[2], '--default', $cli, '--') + $args" in gate
    assert "& $py @via" in PS1 and "& $py -I $cli @args" in PS1   # the version's runtime python, named


def test_only_the_entrys_own_7_is_not_a_task_failure():
    """#3193 M2: the entry is asked for its own codes as OWN_RC_BASE + code (the variable set around its start
    only); its own 7 ends the task with 0, its other own ends with their own code (a failure, RestartOnFailure at
    most 3 times); a child's code, 5, 6 and 7 included, passes unchanged."""
    loop = PS1[PS1.index("while ($true) {"):]
    lines = [ln.strip() for ln in loop.splitlines()]
    b = E.OWN_RC_BASE
    i = lines.index("if ($via) {")
    assert lines[i:i + 15] == [
        "if ($via) {", f"$env:{E.OWN_RC_ENV} = '1'", "& $py @via", "$rc = $LASTEXITCODE",
        f"Remove-Item Env:{E.OWN_RC_ENV} -ErrorAction SilentlyContinue",
        f"if ($rc -ge {b + 2} -and $rc -le {b + 8}) {{", f"if ($rc -eq {b + 7}) {{ exit 0 }}", f"exit ($rc - {b})", "}",
        "} else {", "& $py -I $cli @args", "$rc = $LASTEXITCODE", "}",
        "if (-not $isRun -or $rc -ne 75) { exit $rc }", "$now = Get-Date"]
    assert (min(E.TEXTS), max(E.TEXTS), E.RC_TRY_RUNNING) == (2, 8, 7) and E.RC_ELEVATED in E.TEXTS


def _task(rcs):
    """The launcher's loop for the entry, step by step as PowerShell runs it (see the test above): what the task ends
    with, and how many starts it made."""
    b, starts, it = E.OWN_RC_BASE, 0, iter(rcs)
    while True:
        rc = next(it)
        starts += 1
        if b + 2 <= rc <= b + 8:
            return (0 if rc == b + 7 else rc - b), starts
        if rc != 75:
            return rc, starts


def test_the_ps1_mapping_holds_for_each_code():
    b = E.OWN_RC_BASE
    assert _task([b + 7]) == (0, 1)                               # the entry's own "a try runs": the cell runs
    assert _task([b + 5]) == (5, 1) and _task([b + 6]) == (6, 1)   # its own 5, 6: failures, as themselves
    assert _task([b + 8]) == (8, 1) and _task([b + 2]) == (2, 1)
    assert _task([5]) == (5, 1) and _task([6]) == (6, 1) and _task([7]) == (7, 1)   # a child's: unchanged
    assert _task([75, b + 7]) == (0, 2) and _task([75, 0]) == (0, 2) and _task([3]) == (3, 1)


def _own(monkeypatch, s1d, rc_run, env):  # noqa: F811
    if env:
        monkeypatch.setenv(E.OWN_RC_ENV, "1")
    else:
        monkeypatch.delenv(E.OWN_RC_ENV, raising=False)
    seen = []

    def runner(path, rest, stops):
        seen.append(os.environ.get(E.OWN_RC_ENV))      # what a child would inherit
        return rc_run
    return entry_main(s1d, runner), seen


def test_the_entry_tells_its_own_codes_from_its_childs_only_when_asked(s1d, monkeypatch, capsys):  # noqa: F811
    b = E.OWN_RC_BASE
    for child in (0, 5, 6, 7, 75):                     # no pin: the child (--default) ends with these
        rc, seen = _own(monkeypatch, s1d, child, env=True)
        assert rc == child and type(rc) is int and seen == [None]   # passed on unchanged; never inherited
        assert E.OWN_RC_ENV not in os.environ
    held = E.TryLock(amdx._su_pin_path("cell01"))
    p = pin()
    p["next"], p["tries_left"] = p["run"], 1                         # a try another entry runs right now
    amdx._su_pin_write("cell01", p)
    lk = held.acquire()
    try:
        assert _own(monkeypatch, s1d, 0, env=True) == (b + 7, [])   # its own 7
        assert _own(monkeypatch, s1d, 0, env=False) == (7, [])      # not asked: as before (the console, POSIX)
    finally:
        lk.release()
    monkeypatch.setenv(E.OWN_RC_ENV, "1")
    monkeypatch.setattr(E, "elevated", lambda: True)
    assert entry_main(s1d, lambda *a: pytest.fail("started")) == b + 8
    assert E.main(["--cell"], root=str(s1d.cell.root)) == 2         # not asked any more (it was taken): usage, 2
    capsys.readouterr()


def test_the_cli_exits_with_a_plain_7(gate, capsys):
    _armed(gate, 0)
    held = E.TryLock(amdx._su_pin_path("cell01")).acquire()
    try:
        with pytest.raises(SystemExit) as ex:
            amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    finally:
        held.release()
    assert ex.value.code == 7 and type(ex.value.code) is int


def _runtime(tmp_path):
    rt = tmp_path / "a4sx" / "runtime"
    files = {"python/python.exe": b"py", "openssl/openssl.exe": b"ossl", "openssl/openssl.cnf": b"cnf"}
    for rel, data in files.items():
        (rt / rel).parent.mkdir(parents=True, exist_ok=True)
        (rt / rel).write_bytes(data)
    doc = {"schema_version": "a4sx.win-runtime/1", "runtime_version": "2026.12.09-py3.12.10-openssl3.5.10",
           "signed": False, "files": {f"runtime/{rel}": hashlib.sha256(data).hexdigest() for rel, data in files.items()}}
    (rt / "RUNTIME-MANIFEST.json").write_text(json.dumps(doc))
    return {"runtime": str(rt), "manifest": str(rt / "RUNTIME-MANIFEST.json"),
            "ipc_proxy": str(pathlib.Path(amdx.__file__).resolve().parent / "ipc_proxy.py")}


@pytest.mark.parametrize("on, elevated", [(False, False), (True, False), (True, True)])
def test_deploy_never_writes_the_entry_launcher_or_the_entry_in_s1d_2a(tmp_path, monkeypatch, on, elevated):
    """#3193 M3: with the switch on the entry would run whatever the cell's pin names (a stale console pin of the same
    name) and ignore the version `cell deploy` just installed; a deployed cell can't self-update yet anyway. So
    deploy writes today's launcher byte for byte, and no entry, whatever the switch (S1d-2b wires both)."""
    monkeypatch.setattr(amdx, "SU_SELF_UPDATE_ENABLED", on)
    monkeypatch.setattr(amdx, "_su_elevated", lambda: elevated)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    src = tmp_path / "src.py"
    src.write_text("# a4sx\n")
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(src))
    root = tmp_path / "local" / "a4sx"
    amdx.pf_makedirs_private(str(root))               # as deploy's own first step makes it (_deploy_stage: mk(root))
    got = amdx._deploy_install_version(_runtime(tmp_path / "unpacked"))
    assert pathlib.Path(got["launcher"]).read_text() == amdx.DEPLOY_LAUNCHER_PS1
    assert not (root / amdx.SU_START_ENTRY_FILE).exists() and not (root / amdx.SU_COPIES_DIR).exists()
    amdx._deploy_uninstall_version(got["undo"])
    assert not pathlib.Path(got["launcher"]).exists()


def test_a_deployed_task_keeps_todays_start_and_its_requests_stay_cannot_restart():
    """The task's action and launcher are today's; the deployed cell's runner runs no update jobs, so its hook answers
    cannot_restart (no launcher)."""
    run = SRC[SRC.index("def _deploy_cmd_run_locked("):SRC.index("def _deploy_watch_proxy(")]
    loop = SRC[SRC.index("def _deploy_run_loop("):SRC.index("def _deploy_control_send(")]
    assert "_SuJobs" not in run and "_SuJobs" not in loop
    inst = SRC[SRC.index("def _deploy_install_version("):SRC.index("def _deploy_activate_version(")]
    assert inst.count("DEPLOY_LAUNCHER_PS1.encode") == 2 and "_ENTRY" not in inst and "_su_" not in inst
    code = [ln for ln in SRC.splitlines() if "DEPLOY_LAUNCHER_PS1_ENTRY" in ln and not ln.lstrip().startswith("#")]
    assert code == ["DEPLOY_LAUNCHER_PS1_ENTRY = DEPLOY_LAUNCHER_PS1.replace("]   # defined, wired nowhere


def test_the_new_texts_are_cell01s_verbatim_and_stamped():
    """The texts of not_idle (the request's outcome, said in the cell) and the start entry's exit 8, verbatim."""
    assert E.TEXT_ELEVATED == ELEVATED_TEXT and E.TEXTS[E.RC_ELEVATED] == ELEVATED_TEXT
    assert amdx.SU_TEXTS["not_idle"] == NOT_IDLE_TEXT
    for anchor in ("TEXT_ELEVATED = (", '    "not_idle": ('):
        i = SRC.index(anchor)
        assert SRC[:i].rstrip(" ").splitlines()[-1].strip() == STAMP_C134


def test_no_pending_marker_in_this_prs_code():
    assert "PENDING cell01" not in SRC


# --- the #3182 review (the review, must-fix): the launch gate never replays the raw command line ------------------------

def _committed_newer(hook):
    """A pin whose `run` is a committed copy newer than this file: a plain start goes through the entry."""
    newer = "0.59.182"
    staged = amdx._su_new_copy(str(hook.cell.root), newer, {"a4sx.py": s1b._cli(newer), "ipc_proxy.py": s1b.SIB},
                               "staged")
    p = pin()
    p["run"], p["previous"] = staged, hook.cell.run
    amdx._su_pin_write("cell01", p)
    return staged


def _armed(hook, tries_left=1):
    p = pin()
    p["next"], p["tries_left"] = hook.cell.run, tries_left
    amdx._su_pin_write("cell01", p)


@pytest.fixture
def gate(hook, monkeypatch):  # noqa: F811
    monkeypatch.setattr(amdx, "__version__", CUR)
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: hook.cell.run)
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", lambda argv: execs.append(argv))
    hook.execs = execs
    return hook


@pytest.mark.parametrize("argv", [
    ["launch", "--new-cell"], ["launch", "--cell", "-"], ["launch", "--cell", "ab12-cd34-ef56"],
    ["launch", "--cell", "cell01", "--join", "https://a4sx.example/j/x"],
    ["launch", "--cell", "cell01", "--provision-token-file", "/tmp/ptk"],
    ["launch", "--cell", "cell01", "--set-api-key", "k"], ["launch", "--cell", "cell01", "--from-compact"],
    ["launch", "--cell", "cell01", "--", "--resume"], ["--profile", "p", "launch", "--cell", "cell01"]])
@pytest.mark.parametrize("pinned", ["committed", "armed", "rollback"])
def test_a_claim_or_one_time_start_never_goes_through_the_entry(gate, argv, pinned):
    if pinned == "committed":
        _committed_newer(gate)
    else:
        _armed(gate, 1 if pinned == "armed" else 0)
    before = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()
    amdx._su_launch_gate("cell01", argv)                    # returns: today's start, this file, its own arguments
    assert gate.execs == []
    assert pathlib.Path(amdx._su_pin_path("cell01")).read_bytes() == before   # the try / rollback waits, untouched


@pytest.mark.parametrize("pinned", ["committed", "armed"])
def test_an_agent_host_start_of_a_pinned_cell_keeps_working(gate, pinned):
    """The agent host passes its channel as an inherited descriptor (--agent-host-fd); the entry starts its child with
    close_fds, so such a start never goes through it: it runs this file with the descriptor, as before S1d."""
    if pinned == "committed":
        _committed_newer(gate)
    else:
        _armed(gate)
    argv = ["launch", "--cell", "cell01", "--agent-host-fd", "5"]
    amdx._su_launch_gate("cell01", argv)
    assert gate.execs == []


def test_only_the_allow_listed_form_goes_through_the_entry(gate, monkeypatch, tmp_path):
    _committed_newer(gate)
    monkeypatch.setattr(amdx, "_SU_CWD0", str(tmp_path))
    raw = ["launch", "--cell", "cell01", "--model", "m1", "--config", "rel/conf.json", "--yes"]
    with pytest.raises(SystemExit):
        amdx._su_launch_gate("cell01", raw)
    (argv,) = gate.execs
    assert argv == amdx._su_entry_argv("cell01", amdx._su_restart_argv("cell01", raw))
    assert argv[argv.index("--") + 1:] == ["launch", "--cell", "cell01", "--model", "m1", "--config",
                                            str(tmp_path / "rel" / "conf.json"), "--yes"]   # never the raw line


def test_a_running_try_stops_any_start_even_one_the_entry_wouldnt_take(gate, capsys):
    _armed(gate, 0)
    e = amdx._su_entry()
    held = e.TryLock(amdx._su_pin_path("cell01")).acquire()   # an entry runs the try right now
    try:
        for argv in (["launch", "--cell", "cell01"], ["launch", "--cell", "cell01", "--agent-host-fd", "5"]):
            with pytest.raises(SystemExit) as ex:
                amdx._su_launch_gate("cell01", argv)
            assert ex.value.code == e.RC_TRY_RUNNING
    finally:
        held.release()
    assert gate.execs == [] and "already starting its new a4sx version" in capsys.readouterr().err


# --- the #3182 review lows ------------------------------------------------------------------------------------------------

def test_another_island_is_refused_before_the_person_is_told_anything(s1d, key):  # noqa: F811
    s1d.launch._other = True
    rid = swap_to_new(s1d, key)
    states = [r["state"] for r in audit(s1d.state) if r["req_id"] == rid]
    assert "staged" not in states                            # no text 1 ("will update ...") was ever due
    assert audit(s1d.state)[-1]["code"] == "cannot_restart" and staged_ids(s1d) == []


def test_the_windows_hand_overs_share_one_hold_only_the_launcher_excludes(s1d, monkeypatch):
    """Windows has no shared file lock (msvcrt): the proxy's hand-overs in flight share one exclusive hold
    (_hand_win, played here on this host's own lock), so they never wait on each other; the launcher's exclusive
    boundary lock still excludes them all."""
    src = (s1c.REPO / "cli" / "ipc_proxy.py").read_text()
    hl = src[src.index("    def hand_lock(self):"):src.index("    def _hand_take(self, shared):")]
    assert "if pf_win():\n            return self._hand_win()" in hl
    lock = os.path.join(s1d.state, ipc.SU_BOUNDARY_LOCK)
    a = s1d.h._hand_win()
    b = s1d.h._hand_win()                                    # a second hand-over in flight: never waits on the first
    assert a is not None and b is not None and os.path.lexists(lock)
    assert not ipc.su_lock_free(s1d.state, ipc.SU_BOUNDARY_LOCK)   # the launcher can't write its boundary meanwhile
    a.release()
    a.release()                                              # once only
    assert not ipc.su_lock_free(s1d.state, ipc.SU_BOUNDARY_LOCK)
    b.release()
    assert ipc.su_lock_free(s1d.state, ipc.SU_BOUNDARY_LOCK)
    monkeypatch.setattr(ipc, "SU_HAND_WAIT_S", 0.1)
    with amdx._SuStateLock(s1d.state, amdx.SU_BOUNDARY_LOCK):   # the launcher writes the boundary: not_ready
        with pytest.raises(BlockingIOError):
            s1d.h._hand_win()
    c = s1d.h._hand_win()
    assert c is not None
    c.release()


def test_a_hand_over_that_fails_open_is_logged_once_a_minute(s1d, monkeypatch):
    import errno
    events = []
    monkeypatch.setattr(s1d.h.p, "event", lambda ev, **kw: events.append((ev, kw)), raising=False)
    real = ipc.pf_open_regular
    monkeypatch.setattr(ipc, "pf_open_regular", lambda path, *a, **k: (_ for _ in ()).throw(
        OSError(errno.EMFILE, "too many")) if path.endswith(ipc.SU_BOUNDARY_LOCK) else real(path, *a, **k))
    assert s1d.h.hand_lock() is None and s1d.h.hand_lock() is None   # delivered as usual (fail open)
    assert events == [("update_hand_lock_failed", {"error": "OSError", "errno": errno.EMFILE})]


# --- #3193 review M1: a second update in one session (the try lock is let go once the copy committed) ------------------

def _try_lock_free(timeout=5.0):
    import time
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if amdx._su_lock_free(amdx._ipc_state_dir("cell01"), E.TRY_LOCK):
            return True
        time.sleep(0.01)
    return False


def _second_try(s1d, second):  # noqa: F811
    """The committed copy's own next update, armed: `next` once more (the previous copy, as a stand-in for a newer
    one: the entry's decision is the same), its one start still there."""
    p = pin()
    p["next"], p["tries_left"] = s1d.cell.run, 1
    amdx._su_pin_write("cell01", p)

    def runner(path, rest, stops):                    # the second try runs: never exit 7
        second.append(os.path.basename(os.path.dirname(path)))
        return 0
    return runner


@pytest.mark.parametrize("platform", ["posix", "windows"])
def test_m1_a_committed_copys_next_update_starts_its_own_try(s1d, key, monkeypatch, platform):  # noqa: F811
    monkeypatch.setattr(E, "COMMIT_POLL_S", 0.01)
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    got = {}

    def runner(path, rest, stops):                    # the first try: its launcher commits, then stays up
        assert not _try_lock_free(0.05)               # before the commit: held (a duplicate start is exit 7)
        ready_hook_doc(s1d.state)
        next_launcher(s1d, monkeypatch, new)
        assert pin()["run"]["id"] == new and pin()["next"] is None
        got["free"] = _try_lock_free()                # the entry saw the commit: the lock is let go
        second = []
        nested = _second_try(s1d, second)
        argv = amdx._su_entry_argv("cell01", ["launch", "--cell", "cell01"])
        if platform == "posix":                       # the copy's restart execs the entry in place
            got["rc"] = entry_main(s1d, nested)
        else:                                         # Windows: the entry as the copy launcher's child
            windows(monkeypatch)
            amdx._SU_EXEC[:] = [argv]
            Child(monkeypatch, play=lambda a: entry_main(s1d, nested))
            old = signal.getsignal(signal.SIGINT)
            try:
                got["rc"] = amdx._su_exec_due()
            finally:
                signal.signal(signal.SIGINT, old)
        got["second"] = second
        return 0
    assert entry_main(s1d, runner) == 0
    assert got["free"] is True
    # its try ran (never exit 7); the stand-in try ends uncommitted, so that entry rolls it back and runs `run`
    assert got["rc"] == 0 and got["second"] == [s1d.cell.run["id"], new]
    assert pin()["run"]["id"] == new                   # the first entry rolled nothing back after its child


@pytest.mark.parametrize("platform", ["posix", "windows"])
def test_m1_a_launch_refuses_cannot_restart_while_an_entry_holds_the_try_lock(hook, monkeypatch, platform):
    if platform == "windows":
        windows(monkeypatch)
        _real_lock_free(monkeypatch)
        monkeypatch.setattr(amdx, "_su_start_entry_ensure", lambda root=None: "current")
    else:
        monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    argv = ["run", "--acp-sock", "/x", "--island", "home"]
    launch = amdx._SuLaunch("cell01", Harness(), argv, ["launch", "--cell", "cell01"])
    assert launch.refusal() is None
    held = E.TryLock(amdx._su_pin_path("cell01")).acquire()   # an ancestor entry that hasn't seen the commit yet
    try:
        assert launch.refusal() == "cannot_restart"
    finally:
        held.release()
    assert launch.refusal() is None


def test_m1_the_watch_lets_go_only_at_this_copys_commit(s1d, key, monkeypatch):  # noqa: F811
    """Rolled back or replaced under it: the lock stays until the child's end (a duplicate start stays exit 7)."""
    monkeypatch.setattr(E, "COMMIT_POLL_S", 0.01)
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    seen = []

    def runner(path, rest, stops):
        p = pin()
        p["next"] = s1d.cell.run                     # replaced by another try (not this copy's commit)
        amdx._su_pin_write("cell01", p)
        seen.append(_try_lock_free(0.3))
        return 1
    entry_main(s1d, runner)
    assert seen == [False]
    assert _try_lock_free(0.05)                       # let go at the child's end
    assert pin()["run"] == s1d.cell.run and pin()["next"] == s1d.cell.run   # nothing rolled back: not its try


# --- #3193 review L1: the Windows hand-overs never wait k x 2 s in a row --------------------------------------------------

def test_l1_hand_overs_during_one_take_share_its_wait(s1d, monkeypatch):
    import threading
    import time
    monkeypatch.setattr(ipc, "SU_HAND_WAIT_S", 0.4)
    out, k = [], 5

    def one():
        t0 = time.monotonic()
        try:
            lk = s1d.h._hand_win()
            out.append(("held", time.monotonic() - t0, lk))
        except BlockingIOError:
            out.append(("busy", time.monotonic() - t0, None))
    with amdx._SuStateLock(s1d.state, amdx.SU_BOUNDARY_LOCK):   # the launcher writes its boundary
        ts = [threading.Thread(daemon=True, target=one) for _ in range(k)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
    assert [o[0] for o in out] == ["busy"] * k
    assert max(o[1] for o in out) < 0.4 * 2.5          # one wait for all of them, never k of them in a row
    # the launcher lets go during the wait: they all share the one hold, and the last one out lets it go
    out.clear()
    st = amdx._SuStateLock(s1d.state, amdx.SU_BOUNDARY_LOCK).__enter__()
    ts = [threading.Thread(daemon=True, target=one) for _ in range(k)]
    for t in ts:
        t.start()
    time.sleep(0.1)
    st.__exit__(None, None, None)
    for t in ts:
        t.join(10)
    assert [o[0] for o in out] == ["held"] * k
    assert not ipc.su_lock_free(s1d.state, ipc.SU_BOUNDARY_LOCK)
    for o in out:
        o[2].release()
    assert ipc.su_lock_free(s1d.state, ipc.SU_BOUNDARY_LOCK)


def test_l1_a_take_that_fails_open_is_shared_too(s1d, monkeypatch):
    import threading
    gate_ev, calls = threading.Event(), []

    def take(shared):
        calls.append(shared)
        gate_ev.wait(5)
        return None                                     # failed open
    monkeypatch.setattr(s1d.h, "_hand_take", take, raising=False)
    out = []
    ts = [threading.Thread(daemon=True, target=lambda: out.append(s1d.h._hand_win())) for _ in range(3)]
    for t in ts:
        t.start()
    import time
    time.sleep(0.1)
    gate_ev.set()
    for t in ts:
        t.join(10)
    assert out == [None, None, None] and calls == [False]   # one take for the three


def test_l5_the_hand_lock_comment_says_what_it_does():
    src = (s1c.REPO / "cli" / "ipc_proxy.py").read_text()
    assert "None unless a request is past staging" not in src
    assert "lk = uh.hand_lock() if uh is not None else None   # None: the switch off, or failed open" in src


# --- not_idle: the review's text, said in the cell once nothing of the request is left -------------------------

def test_not_idle_is_said_in_the_cell_with_cell01s_text(s1d, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(amdx, "SU_IDLE_WAIT_S", 0.2)
    s1d.launch.idles = [False]
    swap_to_new(s1d, key)
    assert audit(s1d.state)[-1]["code"] == "not_idle" and staged_ids(s1d) == []
    assert s1d.notices.said == [NOT_IDLE_TEXT]
    assert amdx._su_text("not_idle") == NOT_IDLE_TEXT


def test_not_idle_is_not_said_while_something_it_wrote_is_left(s1d, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(amdx, "SU_IDLE_WAIT_S", 0.2)
    s1d.launch.idles = [False]
    monkeypatch.setattr(amdx, "_su_undo", lambda cell, undo, pin_created=None: {"copy": "x"})
    swap_to_new(s1d, key)
    assert audit(s1d.state)[-1].get("undo_pending") is True
    assert NOT_IDLE_TEXT not in s1d.notices.said


# --- #3193 review L7: the entry's FORMAT is the pin's ---------------------------------------------------------------------

def test_l7_format_is_the_pins_and_stays_1():
    assert E.FORMAT == 1 and E.pin_parse(json.dumps({"format": 1, "run": None}).encode()) is None
    entry = amdx.SU_START_ENTRY_PY
    assert "# The pin's format" in entry and "none was written by any release yet" in entry
