"""#3229 VM C4: `a4sx mesh cell stop` on Windows ended only the harness
(TerminateProcess), and the launch took that as a normal exit: `tree.finish()` cleared KILL_ON_JOB_CLOSE and RELEASED
the harness's job, so a `py -m http.server` its Bash tool had started kept running. A stop must end the whole tree
(the grace, then TerminateJobObject), as #3229 promises.

The fix: before it ends the harness, `mesh cell stop` leaves a stop mark (MESH_CELL_STOP_MARK) in the cell's state dir,
named for exactly the launch it verified (its pid and start); the launch, once its harness has ended, takes its own
mark away and treats the end as a stop. Driven here end to end: cmd_mesh_cell_stop -> _mesh_cell_stop_signal(win=True)
in one thread, the launch's _ipc_supervise_win in this one, with the process facts stubbed (the procs table) and the
real _PfTree over the fake kernel32 of test_cli_win_job_tree."""
from __future__ import annotations

import json
import os
import subprocess
import threading
import types

import pytest

from tests.test_cli_mesh_registry import amdx, host, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _store_cell
from tests.test_cli_cells_profiles_json import HARNESS_PID, _proxy_argv, procs  # noqa: F401
from tests.test_cli_win_job_tree import KILL_ON_JOB_CLOSE, Notices, Proc, Win, flags_set

WIN_LAUNCH_ARGV = ["C:\\Python313\\python.exe", "C:\\Users\\u\\a4sx\\a4sx.py", "launch", "--cell=reviewer"]
ME = os.getpid()                 # the launch is this process: its own pid and start name its mark
LAUNCH_START = "133000000000000100"


@pytest.fixture
def popen(monkeypatch):
    Proc.made = []
    monkeypatch.setattr(subprocess, "Popen", Proc)
    return Proc.made


@pytest.fixture
def cell(host, procs, monkeypatch):  # noqa: F811
    """The running cell «reviewer» as `mesh cell stop` finds it: its proxy in the island registry, the launch (this
    process) its parent, the harness the launch's child. Its state dir exists (proxy.stderr.log lives there)."""
    _store_cell("reviewer", iid=IID)
    state = amdx._ipc_state_dir("reviewer")   # resolved in the launch's environment, as its proxy's --state says
    os.makedirs(state, mode=0o700, exist_ok=True)
    procs.launch(pid=ME, argv=WIN_LAUNCH_ARGV, start=LAUNCH_START)
    procs.proxy(ppid=ME, start="133000000000000110", argv=_proxy_argv(IID) + ["--state", state])
    procs.harness(ppid=ME, start="133000000000000120")
    monkeypatch.setattr(amdx, "_mesh_cell_in_agent_host", lambda c: None)   # not under the agent host
    return types.SimpleNamespace(procs=procs, state=state, log=os.path.join(state, "proxy.stderr.log"))


def marks(state):
    return sorted(n for n in os.listdir(state) if n.startswith("cell-stop-"))


def launcher(monkeypatch, popen, cell, wait):
    """The launch's _ipc_supervise_win (Windows, with its proxy and its proxy.stderr.log) over the real _PfTree and
    the fake kernel32; `wait` is its _wait_harness. The tree's end/release are recorded (and run). A process the
    harness started (the http.server) stays in the job until TerminateJobObject: ActiveProcesses is 1."""
    w = Win(monkeypatch)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)

    def proc_start(pid):   # the creation FILETIME as the process table has it (what _proc_facts' "start" carries)
        f = cell.procs.table.get(pid)
        if f is None:
            raise ProcessLookupError(pid)
        return f["start"]
    monkeypatch.setattr(amdx, "pf_win_proc_start", proc_start)
    calls = []
    real_end, real_release = amdx._PfTree.end, amdx._PfTree.release

    def end(self, grace_s=0.0, gently=None):
        calls.append(("end", grace_s))
        return real_end(self, grace_s, gently)

    def release(self):
        calls.append(("release",))
        return real_release(self)
    monkeypatch.setattr(amdx._PfTree, "end", end)
    monkeypatch.setattr(amdx._PfTree, "release", release)
    active = [1]
    monkeypatch.setattr(amdx, "_pf_win_job_active", lambda job: active[0])
    real_terminate = amdx._pf_win_job_terminate

    def terminate_job(job):
        active[0] = 0                     # the http.server ends with the job
        return real_terminate(job)
    monkeypatch.setattr(amdx, "_pf_win_job_terminate", terminate_job)
    monkeypatch.setattr(amdx, "PF_TREE_GRACE_S", 0.3)   # the 5 s grace, shortened: its use is what is checked
    monkeypatch.setattr(amdx, "PF_TREE_GONE_WAIT_S", 0.3)
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)
    monkeypatch.setattr(amdx, "_wait_harness", wait)
    monkeypatch.setattr(amdx, "_SU_HARNESS", [])
    monkeypatch.setattr(amdx, "_SU_HARNESS_TREE", [])
    monkeypatch.setattr(amdx, "_launch_notices_of", lambda h: Notices("/log"))
    monkeypatch.setattr(amdx, "_pf_win_stop", lambda p: w.log.append(("proxy-stop", ())))
    monkeypatch.setattr(amdx, "_pf_win_start_hardened", lambda p: (None, True))
    monkeypatch.setattr(amdx, "_pf_win_inheritable", lambda fd: int(fd))
    monkeypatch.setattr(amdx, "_a4sx_makedirs", lambda *a, **k: None)
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: types.SimpleNamespace(lpAttributeList=None), raising=False)
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(amdx._SuJobs, "of", staticmethod(lambda argv: None))
    rc = amdx._ipc_supervise_win(["claude"], {"A": "1"}, ["proxy"], {}, cell.log, (), None, {})
    return w, rc, calls


def exited(rc=0):
    def wait(child, on_tick=None):
        child.returncode = rc
        return rc
    return wait


# --- the VM's path: `mesh cell stop` -> the launch ends the harness's whole tree ---------------------------------------

def _vm_stop(cell, popen, monkeypatch, capsys, mark_dir=None, after_target=None):
    """`mesh cell stop` (cmd_mesh_cell_stop -> _mesh_cell_stop_signal(win=True)) in one thread while
    the launch's _ipc_supervise_win waits for its harness in this one; the stop must end the whole tree."""
    mark_dir = mark_dir or cell.state
    terminated, seen_at_kill = threading.Event(), []
    # the cell list and the verified target as the checks find them here (their Windows file and ACL reads are not
    # what this test is about); cmd_mesh_cell_stop then runs on them with pf_win() True
    lst = amdx._mesh_cells_list()
    _c, t = _target(cell)
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda *a, **k: lst)
    monkeypatch.setattr(amdx, "_mesh_cell_stop_target",
                        lambda c, config: t if c["instance_id"] == t["instance_id"] else pytest.fail("other cell"))
    if after_target is not None:   # what differs from here on (the stop's environment, a failing read)
        after_target()

    def terminate_process(pid, start):   # _pf_win_terminate_verified: TerminateProcess on exactly the harness
        seen_at_kill.append((pid, start, marks(mark_dir)))
        cell.procs.table.pop(pid, None)
        terminated.set()
        return None
    monkeypatch.setattr(amdx, "_pf_win_terminate_verified", terminate_process)
    signalled, stop_rc = [], []
    real_signal = amdx._mesh_cell_stop_signal

    def signal_spy(c, t, win):
        signalled.append(win)
        return real_signal(c, t, win)
    monkeypatch.setattr(amdx, "_mesh_cell_stop_signal", signal_spy)

    def stop():
        stop_rc.append(amdx.cmd_mesh_cell_stop(ns(name="reviewer", mesh=None)))
    stopper = threading.Thread(target=stop, daemon=True)

    def wait(child, on_tick=None):   # the harness runs until `mesh cell stop` (another process) ends it
        stopper.start()
        assert terminated.wait(10)
        child.returncode = 15        # TerminateProcess's exit code
        return 15

    w, rc, calls = launcher(monkeypatch, popen, cell, wait)
    cell.procs.table.pop(ME, None)   # the launch exits: the stop's wait sees it gone
    stopper.join(10)
    assert signalled == [True] and stop_rc == [0]
    mark = amdx.MESH_CELL_STOP_MARK.format(pid=ME, start=LAUNCH_START)
    assert seen_at_kill == [(HARNESS_PID, "133000000000000120", [mark])]   # the mark was there before the kill
    assert rc == 15
    assert calls[0] == ("end", amdx.PF_TREE_GRACE_S) and ("release",) not in calls   # the grace, then the job
    names = w.names()
    assert "TerminateJobObject" in names and flags_set(w) == [KILL_ON_JOB_CLOSE]       # never cleared
    assert names.index("TerminateJobObject") < names.index("proxy-stop") < names.index("CloseHandle")
    assert marks(cell.state) == []                                                     # taken away
    assert "«reviewer» stopped." in out_of(capsys)


def test_mesh_cell_stop_on_windows_ends_the_whole_tree_never_a_release(cell, popen, monkeypatch, capsys):
    _vm_stop(cell, popen, monkeypatch, capsys)


def test_a_stop_with_another_state_home_than_the_launch_still_marks_the_launchs_dir(cell, popen, monkeypatch, capsys,
                                                                                      tmp_path):
    """#3260 S1: the stop runs with another XDG_STATE_HOME (a Git Bash profile, say) than the launch did; the island
    registry still finds the cell, and the mark must land in the launch's own state dir (its proxy's --state)."""
    def other_home():   # (the stored cell and the registry row were read before: the registry ignores the variable)
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "other-state-home"))
        assert amdx._ipc_state_dir("reviewer") != cell.state        # this process would have guessed elsewhere
    _vm_stop(cell, popen, monkeypatch, capsys, after_target=other_home)
    assert not (tmp_path / "other-state-home").exists()


def test_the_launch_reads_its_start_without_the_full_process_facts(cell, popen, monkeypatch, capsys):
    """N2: the launch's own start is pf_win_proc_start (what the stop compared), never the full _proc_facts, whose
    cmdline or SID read may fail: then the stop would silently be a release."""
    real, launch_thread = amdx._proc_facts, threading.current_thread()   # the launch runs in this thread

    def facts(pid):   # the launch's own cmdline/SID read fails; the stop (its own thread) still reads it
        return None if pid == ME and threading.current_thread() is launch_thread else real(pid)
    _vm_stop(cell, popen, monkeypatch, capsys, after_target=lambda: monkeypatch.setattr(amdx, "_proc_facts", facts))


def test_the_stop_target_carries_the_launchs_state_dir(cell):
    _c, t = _target(cell)
    assert t["state_dir"] == cell.state


def test_without_state_in_the_proxys_argv_the_mark_goes_to_this_processs_state_dir(cell):
    c, t = _target(cell)
    t = dict(t, state_dir=None)
    assert os.path.dirname(amdx._mesh_cell_stop_mark_write(c, t)) == amdx._ipc_state_dir("reviewer") == cell.state


def test_a_normal_exit_still_releases_the_tree(cell, popen, monkeypatch):
    w, rc, calls = launcher(monkeypatch, popen, cell, exited(0))
    assert rc == 0 and calls == [("release",)]
    assert "TerminateJobObject" not in w.names() and flags_set(w) == [KILL_ON_JOB_CLOSE, 0]


@pytest.mark.parametrize("other_pid,start", [(1, LAUNCH_START),             # another launch (pid)
                                             (0, "133000000000000099"),      # an earlier launch with this pid
                                             (1, "133000000000000099")],     # (ids without the pid: xdist workers
                         ids=["other-pid", "other-start", "both"])           # must collect the same tests)
def test_a_stale_mark_of_another_launch_never_turns_a_normal_exit_into_a_stop(cell, popen, monkeypatch, other_pid,
                                                                              start):
    stale = amdx.MESH_CELL_STOP_MARK.format(pid=ME + other_pid, start=start)
    with open(os.path.join(cell.state, stale), "w") as f:
        f.write("{}")
    w, rc, calls = launcher(monkeypatch, popen, cell, exited(0))
    assert calls == [("release",)] and "TerminateJobObject" not in w.names()
    assert flags_set(w) == [KILL_ON_JOB_CLOSE, 0]
    assert marks(cell.state) == [stale]   # not this launch's: left alone


def test_the_launchs_own_mark_is_taken_away_and_makes_the_exit_a_stop(cell, popen, monkeypatch):
    own = amdx.MESH_CELL_STOP_MARK.format(pid=ME, start=LAUNCH_START)
    with open(os.path.join(cell.state, own), "w") as f:
        f.write("{}")
    w, _rc, calls = launcher(monkeypatch, popen, cell, exited(15))
    assert calls[0] == ("end", amdx.PF_TREE_GRACE_S) and ("release",) not in calls
    assert flags_set(w) == [KILL_ON_JOB_CLOSE] and marks(cell.state) == []


def test_a_mark_that_is_not_a_regular_file_is_no_stop(cell, popen, monkeypatch):
    os.mkdir(os.path.join(cell.state, amdx.MESH_CELL_STOP_MARK.format(pid=ME, start=LAUNCH_START)))
    _w, _rc, calls = launcher(monkeypatch, popen, cell, exited(0))
    assert calls == [("release",)]


# --- the stop's side ----------------------------------------------------------------------------------------------

def _target(cell):
    c = amdx._mesh_cell_pick(amdx._mesh_cells_list(), "reviewer", None)
    return c, amdx._mesh_cell_stop_target(c, None)


def test_the_mark_is_written_private_and_names_the_verified_launch(cell, monkeypatch):
    c, t = _target(cell)
    assert (t["launcher_pid"], t["launcher_start"], t["name"]) == (ME, LAUNCH_START, "reviewer")
    path = amdx._mesh_cell_stop_mark_write(c, t)
    assert path == os.path.join(cell.state, f"cell-stop-{ME}-{LAUNCH_START}.mark")
    assert os.stat(path).st_mode & 0o777 == 0o600 and json.loads(open(path).read())["v"] == 1


def test_a_stop_that_ended_nothing_leaves_no_mark(cell, monkeypatch):
    c, t = _target(cell)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_terminate_verified", lambda pid, start: "access denied")
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_stop_signal(c, t, True)
    assert "access denied" in str(e.value) and marks(cell.state) == []


def test_an_unverified_harness_gets_no_mark(cell, monkeypatch):
    c, t = _target(cell)
    cell.procs.table[HARNESS_PID]["ppid"] = 4      # not the launch's child
    with pytest.raises(SystemExit):
        amdx._mesh_cell_stop_signal(c, t, True)
    assert marks(cell.state) == [] and cell.procs.killed == []


@pytest.mark.parametrize("pid,start", [(None, "1"), (0, "1"), (True, "1"), (5, None), (5, "12:30"), (5, "..\\x")])
def test_a_pid_or_start_that_cant_name_a_file_has_no_mark(pid, start):
    assert amdx._mesh_cell_stop_mark_path("/s", pid, start) is None


def test_an_existing_mark_is_never_overwritten_and_still_stops_the_launch(cell, popen, monkeypatch):
    """N3: O_EXCL. A mark already there (a second stop) stands as it is: "already marked"."""
    c, t = _target(cell)
    path = os.path.join(cell.state, amdx.MESH_CELL_STOP_MARK.format(pid=ME, start=LAUNCH_START))
    with open(path, "w") as f:
        f.write("first")
    assert amdx._mesh_cell_stop_mark_write(c, t) is None
    assert open(path).read() == "first"
    _w, _rc, calls = launcher(monkeypatch, popen, cell, exited(15))
    assert calls[0] == ("end", amdx.PF_TREE_GRACE_S) and marks(cell.state) == []


def test_a_planted_link_at_the_mark_is_never_followed(cell, tmp_path):
    c, t = _target(cell)
    victim = tmp_path / "victim"
    victim.write_text("keep")
    path = os.path.join(cell.state, amdx.MESH_CELL_STOP_MARK.format(pid=ME, start=LAUNCH_START))
    os.symlink(victim, path)
    assert amdx._mesh_cell_stop_mark_write(c, t) is None
    assert victim.read_text() == "keep" and os.path.islink(path)
