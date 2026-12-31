"""Cell self-update S1d-1 (a4sx-protocol §43.7 steps 4-9, §43.8; v0.12.16, crossvault/a4sx-protocol#2): the idle
wait, the tentative swap, the restart in place through the start entry (POSIX), the 120 s start checks, the commit
under the pin lock and the rollback, plus the three carry-overs of the #3180 review (cancel and replace keep their undo
record, a copy that is still there counts as remaining, a pin is matched by its generation). In process: the release
is signed with a key generated here (trusted only inside these tests), the harness is a stand-in, and the restart runs
the start entry's own main() with a runner that plays the copy it starts."""
from __future__ import annotations

import errno
import json
import os
import pathlib
import signal
import sys
import time
import types

if sys.platform != "win32":
    import fcntl

import pytest
from tests import test_cli_selfupdate_s1b as s1b
from tests import test_cli_selfupdate_s1c_hook as s1c
from tests.test_cli_selfupdate_s1b import cell, key  # noqa: F401  (fixtures)
from tests.test_cli_selfupdate_s1c_hook import hook, _no_hook_threads_left  # noqa: F401  (fixtures)

amdx, ipc = s1c.amdx, s1c.ipc
CUR, NEW = s1b.CUR, s1b.NEW
ask, audit, pending, run_job = s1c.ask, s1c.audit, s1c.pending, s1c.run_job
STAMP = "# tester-approved (cell01, 2026-12-16), verbatim — a4sx msg "


class Notices:
    def __init__(self):
        self.said = []

    def say(self, key, text, *more, **kw):
        self.said.append(text)


class Harness:
    """The launch's harness process (only poll/terminate/kill/wait are used)."""

    def __init__(self):
        self.ended = None

    def poll(self):
        return self.ended

    def terminate(self):
        self.ended = -15

    def kill(self):
        self.ended = -9

    def wait(self, timeout=None):
        return self.ended


class Launch:
    """A POSIX launch whose harness serves the control channel: idle() answers from `idles` (the last one repeats)."""

    def __init__(self, idles=(True,), refusal=None, other_island=False, resumes=False, stops=True):
        self.idles, self._refusal, self._other, self._resumes = list(idles), refusal, other_island, resumes
        self.argv, self.stopped, self.asked, self.stops = ["launch", "--cell", "cell01"], 0, 0, stops
        self.child = Harness()

    def restart_argv(self):
        return ["launch", "--cell", "cell01"]

    def refusal(self):
        return self._refusal

    def idle(self):
        self.asked += 1
        return self.idles.pop(0) if len(self.idles) > 1 else self.idles[0]

    def resumes(self):
        return self._resumes

    def other_island(self):
        return self._other

    def stop(self):
        self.stopped += 1
        if isinstance(self.stops, BaseException):
            raise self.stops
        return self.stops


@pytest.fixture(autouse=True)
def su_enabled(monkeypatch):
    """The real path: the off switch (SU_SELF_UPDATE_ENABLED, shipped False) is patched on in both files here (the
    off tests patch nothing); the process-wide S1d state starts empty, and ending this process is only recorded."""
    monkeypatch.setattr(amdx, "SU_SELF_UPDATE_ENABLED", True)
    monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", True)
    monkeypatch.setattr(amdx, "_SU_EXEC", [])
    monkeypatch.setattr(amdx, "_SU_STOP_ASKED", [])
    monkeypatch.setattr(amdx, "_SU_TRY", {})
    monkeypatch.setattr(ipc, "SU_READY_POLL_S", 0.02)
    ended = []
    monkeypatch.setattr(amdx, "_su_try_end", lambda: ended.append(1))
    return ended


@pytest.fixture
def s1d(hook, monkeypatch):  # noqa: F811
    """S1c's hook fixture with a launch that can restart, notices, a short idle poll and the exec captured."""
    monkeypatch.setattr(amdx, "SU_IDLE_POLL_S", 0.01)
    hook.launch, hook.notices = Launch(), Notices()
    hook.jobs.attach(hook.launch, hook.notices)
    return hook


def pin(c=None):
    return json.loads(pathlib.Path(amdx._su_pin_path("cell01")).read_text())


def staged_ids(ns):
    return [c for c in s1b._copies(ns.cell) if c != ns.cell.run["id"]]


def ready_hook_doc(state, **extra):
    """What the new copy's proxy publishes once its checks passed (launched by this process)."""
    me, start = os.getpid(), str(amdx._mesh_proc_start(os.getpid()))
    doc = {"v": 1, "pid": me, "start": start, "launcher": me, "launcher_start": start, "harness": None,
           "harness_start": None, "sock": "/nonexistent", "ready": True, **extra}
    amdx.pf_write_private(os.path.join(state, amdx.SU_HOOK_FILE), json.dumps(doc).encode())


def swap_to_new(ns, key):  # noqa: F811
    ns.cell.origin.release(key, NEW)
    rid = ask(ns.h, op="update", target=NEW)["req_id"]
    run_job(ns)
    return rid


def entry_main(ns, runner, stops=None):
    e = amdx._su_entry()
    args = ["--cell", "cell01", "--default", "/nonexistent/a4sx.py", "--", "launch", "--cell", "cell01"]
    return e.main(args, root=str(ns.cell.root), runner=runner, stops=stops or e.Stops())


def next_launcher(ns, monkeypatch, cid, launch=None):
    """The launcher of a copy the start entry started (this process plays it)."""
    monkeypatch.setattr(amdx, "_su_running_copy", lambda: cid)
    j = amdx._SuJobs("cell01", ns.state)
    j.attach(launch, ns.notices)
    j.publish()
    if j.checking is not None:
        j.checking.join(10)
    return j


def su_enabled_ended(monkeypatch):
    """The record of _su_try_end calls (this launch ending itself), fresh."""
    ended = []
    monkeypatch.setattr(amdx, "_su_try_end", lambda: ended.append(1))
    return ended


# --- the whole flow on POSIX: request -> stage -> idle -> swap -> restart through the entry -> checks -> commit -------

def test_end_to_end_request_stage_idle_swap_restart_check_commit(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    p = pin()
    assert p["next"]["id"] == new and p["tries_left"] == 1 and p["run"] == s1d.cell.run   # tentative: run unchanged
    assert pending(s1d.state)["state"] == "swapped" and "undo" not in pending(s1d.state)
    states = [r["state"] for r in audit(s1d.state) if r["req_id"] == rid]
    assert states == ["accepted", "staged", "swapped"]
    assert s1d.launch.stopped == 1 and s1d.notices.said == [amdx.SU_TEXT_NEW_SESSION]   # text 3 before the relaunch
    (argv,) = amdx._SU_EXEC                               # the exec into the start entry, in place
    assert argv[1:4] == ["-I", os.path.join(str(s1d.cell.root), amdx.SU_START_ENTRY_FILE), "--cell"]
    assert argv[-4:] == ["--", "launch", "--cell", "cell01"]
    assert not ipc.su_lock_free(s1d.state, ipc.SU_REQUEST_LOCK)   # held until this process execs
    s1d.jobs.request_lock.close()
    assert ipc.su_lock_free(s1d.state, ipc.SU_REQUEST_LOCK)
    assert ipc.su_local_counts(ipc.su_audit_read(s1d.state))[0] == 1   # the budget counted it at the swap
    started = []

    def runner(path, rest, stops):
        started.append(path)
        assert pin()["tries_left"] == 0                   # the one start used up BEFORE the copy runs
        ready_hook_doc(s1d.state)
        next_launcher(s1d, monkeypatch, new)              # its start checks pass: it commits
        return 0
    assert entry_main(s1d, runner) == 0
    assert started == [str(s1d.cell.root / "copies" / new / "a4sx.py")]
    p = pin()
    assert p["run"]["id"] == new and p["previous"] == s1d.cell.run and p["next"] is None and p["tries_left"] == 0
    out = audit(s1d.state)[-1]
    assert {"req_id": rid, "state": "done", "code": "updated", "from": CUR, "version": NEW}.items() <= out.items()
    assert pending(s1d.state) is None
    assert s1d.notices.said[-1] == f"a4sx was updated from {CUR} to {NEW} and the cell restarted."   # text 4


def test_a_crash_before_the_commit_rolls_back_to_the_previous_copy(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    started = []

    def runner(path, rest, stops):
        started.append(os.path.basename(os.path.dirname(path)))
        if len(started) == 1:
            return 1                                      # the new copy dies before its checks
        next_launcher(s1d, monkeypatch, s1d.cell.run["id"])   # the previous copy's launcher
        return 0
    assert entry_main(s1d, runner) == 0
    assert started == [new, s1d.cell.run["id"]]           # the try once, then the previous copy
    p = pin()
    assert p["run"] == s1d.cell.run and p["next"] is None and p["rolled_back"] == [NEW]
    out = audit(s1d.state)[-1]
    assert {"req_id": rid, "state": "done", "code": "rolled_back", "from": CUR, "version": CUR}.items() <= out.items()
    assert s1d.notices.said[-1] == (f"The update to {NEW} didn't start correctly, so a4sx went back to {CUR}, the "
                                    "version it ran before.")                          # text 5
    # never tried again: the next start runs the previous copy, and NEW is refused for every source but cli
    assert entry_main(s1d, lambda path, rest, stops: started.append(path) or 0) == 0
    assert started[-1].endswith(os.path.join(s1d.cell.run["id"], "a4sx.py"))
    assert ask(s1d.h, op="update", target=NEW)["err"] == "version_unknown"


def test_failed_start_checks_end_the_launch_and_the_entry_rolls_back(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    monkeypatch.setattr(amdx, "SU_START_CHECK_S", 0.3)
    ended = su_enabled_ended(monkeypatch)

    def runner(path, rest, stops):
        if new in path:                                   # no `ready` published: the checks never pass
            next_launcher(s1d, monkeypatch, new, launch=Launch())
            assert ended == [1]                           # it ended its own launch
            return 1
        return 0
    entry_main(s1d, runner)
    assert pin()["rolled_back"] == [NEW] and pin()["run"] == s1d.cell.run


def test_a_stop_during_the_try_ends_it_and_starts_nothing_else(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    e = amdx._su_entry()
    stops = e.Stops()
    started = []

    def runner(path, rest, st):
        started.append(path)
        st.hit(signal.SIGTERM, forward=False)             # the person (or the system) stops the cell
        return -signal.SIGTERM
    assert entry_main(s1d, runner, stops) == 128 + signal.SIGTERM
    assert len(started) == 1 and pin()["next"] is None and pin()["rolled_back"] == [NEW]
    next_launcher(s1d, monkeypatch, s1d.cell.run["id"])  # its next start reports how the try ended
    assert {"req_id": rid, "code": "rolled_back"}.items() <= audit(s1d.state)[-1].items()


def test_a_running_try_is_never_started_twice_and_exit_7_starts_nothing(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    e = amdx._su_entry()
    inner = []

    def runner(path, rest, stops):                        # while the try runs, a second start of the cell
        inner.append(entry_main(s1d, lambda *a: pytest.fail("started a copy")))
        ready_hook_doc(s1d.state)
        next_launcher(s1d, monkeypatch, path.split(os.sep)[-2])
        return 0
    entry_main(s1d, runner)
    assert inner == [e.RC_TRY_RUNNING]


def test_the_launch_gate_refuses_with_7_while_the_restart_is_under_way(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)                                  # the swapping launcher still holds the request lock
    with pytest.raises(SystemExit) as ex:
        amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    assert ex.value.code == amdx._su_entry().RC_TRY_RUNNING
    s1d.jobs.request_lock.close()                          # its launcher died before the exec: the entry takes it
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    with pytest.raises(SystemExit):                        # the stand-in exec returns: it never goes on
        amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    assert execs and execs[0][-4:] == ["--", "launch", "--cell", "cell01"]


# --- the idle wait (§43.7 step 4) -------------------------------------------------------------------------------------

def test_no_idle_boundary_in_time_is_not_idle_and_nothing_changed(s1d, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(amdx, "SU_IDLE_WAIT_S", 0.2)
    s1d.launch.idles = [False]
    before = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()
    rid = swap_to_new(s1d, key)
    out = audit(s1d.state)[-1]
    assert {"req_id": rid, "state": "refused", "code": "not_idle"}.items() <= out.items()
    assert "undo_pending" not in out and staged_ids(s1d) == []
    assert pathlib.Path(amdx._su_pin_path("cell01")).read_bytes() == before and amdx._SU_EXEC == []
    assert s1d.launch.stopped == 0


def test_a_harness_that_cant_tell_is_never_taken_for_idle(s1d, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(amdx, "SU_IDLE_WAIT_S", 0.2)
    s1d.launch.idles = [None]
    swap_to_new(s1d, key)
    assert audit(s1d.state)[-1]["code"] == "not_idle"


def test_a_turn_that_starts_at_the_boundary_sends_it_back_to_waiting(s1d, key, monkeypatch):  # noqa: F811
    s1d.launch.idles = [True, False, False, True, True]
    seen = []
    real = s1d.jobs._mark

    def mark(rid, state, was, **kw):
        seen.append(state)
        return real(rid, state, was, **kw)
    monkeypatch.setattr(s1d.jobs, "_mark", mark)
    swap_to_new(s1d, key)
    assert seen == ["waiting", "boundary", "waiting", "boundary"] and pending(s1d.state)["state"] == "swapped"


def test_from_the_boundary_on_the_proxy_hands_nothing_new_to_the_harness(s1d):
    assert not s1d.h.holding()
    p = pin()
    p["next"], p["tries_left"] = p["run"], 1               # the swap armed the try (its copy: the pin's `next`)
    amdx._su_pin_write("cell01", p)
    with ipc.SuLock(s1d.state, ipc.SU_REQUEST_LOCK):      # the swapping launcher, until it execs
        for state, held in (("waiting", False), ("boundary", True), ("swapped", True)):
            amdx.pf_write_private(os.path.join(s1d.state, amdx.SU_PENDING_FILE),
                                  json.dumps({"v": 1, "req_id": "u-1", "state": state,
                                              "copy": p["run"]["id"]}).encode())
            assert s1d.h.holding() is held
    src = (s1c.REPO / "cli" / "ipc_proxy.py").read_text()
    on_msg = src[src.index("    def on_msg(self, link, fr):"):src.index("    def own_browser(self, link):")]
    assert 'if not self.harness() or (uh is not None and uh.holding()):' in on_msg
    assert on_msg.index("uh.holding()") < on_msg.index('fr["\\0handed"] = True')   # before any hand-over


def test_a_cancel_during_the_wait_keeps_its_undo_record_and_the_launcher_takes_it_back(s1d, key, monkeypatch):  # noqa: F811
    s1d.cell.origin.release(key, NEW)
    s1d.launch.idles = [False]
    monkeypatch.setattr(amdx, "SU_IDLE_WAIT_S", 30)
    rid = ask(s1d.h, op="update", target=NEW)["req_id"]
    s1d.jobs.tick()
    deadline = time.monotonic() + 10
    while (pending(s1d.state) or {}).get("state") != "waiting" and time.monotonic() < deadline:
        time.sleep(0.02)
    (new,) = staged_ids(s1d)
    assert pending(s1d.state)["copy"] == new
    assert ask(s1d.h, via="cli", op="update_cancel") == {"ok": True, "state": "cancelled", "req_id": rid}
    rec = audit(s1d.state)[-1]
    assert rec["code"] == "cancelled" and rec["undo_pending"] is True            # carry-over 1: no "nothing changed"
    kept = json.loads(pathlib.Path(s1d.state, ipc.SU_UNDO_FILE).read_text())
    assert kept["items"][0]["req_id"] == rid and kept["items"][0]["undo"]["copy"] == new
    s1d.jobs.thread.join(10)
    assert staged_ids(s1d) == [] and not os.path.exists(os.path.join(s1d.state, ipc.SU_UNDO_FILE))
    assert amdx._SU_EXEC == [] and pin()["next"] is None


def test_a_replaced_request_keeps_its_undo_record_too(s1d):
    """Carry-over 1 for the replace (a `cli` request cancels a waiting cell-local one): what the replaced request
    wrote goes to update-undo.json, and its record says something may be left."""
    rid = ask(s1d.h, op="update", target="latest")["req_id"]
    pend = pending(s1d.state)
    amdx.pf_write_private(os.path.join(s1d.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, state="waiting", copy="0.59.171_aaaaaaaaaaaa",
                                          undo={"copy": "0.59.171_aaaaaaaaaaaa"})).encode())
    with s1c.ipc.SuLock(s1d.state, ipc.SU_REQUEST_LOCK):    # its launcher still runs it
        assert ask(s1d.h, via="cli", op="update", target="latest")["ok"] is True
    old = [r for r in audit(s1d.state) if r["req_id"] == rid][-1]
    assert old["code"] == "cancelled" and old["undo_pending"] is True
    items = json.loads(pathlib.Path(s1d.state, ipc.SU_UNDO_FILE).read_text())["items"]
    assert items == [{"req_id": rid, "undo": {"copy": "0.59.171_aaaaaaaaaaaa"}}]


def test_after_the_swap_nothing_cancels_or_replaces_it(s1d, key):  # noqa: F811
    swap_to_new(s1d, key)
    assert ask(s1d.h, via="cli", op="update_cancel") == {"ok": False, "err": "not_cancellable"}
    assert ask(s1d.h, via="cli", op="update", target="latest")["err"] == "busy"
    s1d.jobs.request_lock.close()
    s1d.h.sweep()                                          # its launcher is gone (exec'd): still never ended here
    assert pending(s1d.state)["state"] == "swapped"


def test_a_waiting_request_whose_launcher_died_is_ended_with_its_undo_kept(s1d):
    rid = ask(s1d.h, op="update", target="latest")["req_id"]
    pend = pending(s1d.state)
    amdx.pf_write_private(os.path.join(s1d.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, state="waiting", undo={"copy": "0.59.171_bbbbbbbbbbbb"})).encode())
    s1d.h.sweep()
    assert {"req_id": rid, "code": "cannot_restart", "undo_pending": True}.items() <= audit(s1d.state)[-1].items()


# --- the swap (§43.7 step 5) and who may restart (§43.8) -------------------------------------------------------------

@pytest.mark.parametrize("launch", [None, Launch(refusal="cannot_restart"), Launch(other_island=True)])
def test_cannot_restart_before_the_swap_changes_nothing(hook, key, monkeypatch, launch):  # noqa: F811
    monkeypatch.setattr(amdx, "_SU_EXEC", [])
    hook.jobs.attach(launch, Notices())
    before = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()
    swap_to_new(hook, key)
    assert audit(hook.state)[-1]["code"] == "cannot_restart" and "undo_pending" not in audit(hook.state)[-1]
    assert staged_ids(hook) == [] and pathlib.Path(amdx._su_pin_path("cell01")).read_bytes() == before
    assert amdx._SU_EXEC == []


@pytest.mark.skipif(sys.platform == "win32", reason="fcntl.flock is POSIX-only")
def test_another_islands_launch_of_the_name_is_seen(hook):
    d = hook.state
    launch = amdx._SuLaunch("cell01", None, ["run", "--island", "home"])
    own = open(os.path.join(d, "launch-home.lock"), "w")
    try:
        fcntl.flock(own.fileno(), fcntl.LOCK_EX)
        assert launch.other_island() is False             # its own island's lock is no other launch
        with open(os.path.join(d, "launch-away.lock"), "w") as other:
            assert launch.other_island() is False         # a lock file nobody holds
            fcntl.flock(other.fileno(), fcntl.LOCK_EX)
            assert launch.other_island() is True
    finally:
        own.close()


def test_who_can_restart_in_place(hook, monkeypatch):
    live = Harness()
    argv = ["run", "--acp-sock", "/tmp/x.sock", "--island", "home"]
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    assert amdx._SuLaunch("cell01", live, argv, ["launch", "--cell", "cell01"]).refusal() is None
    # no control channel (interactive Claude Code, Codex, Grok: S1e), not a launch, a harness already gone
    assert amdx._SuLaunch("cell01", live, ["run"], ["launch"]).refusal() == "cannot_restart"
    assert amdx._SuLaunch("cell01", live, argv, ["cell", "run"]).refusal() == "cannot_restart"
    gone = Harness()
    gone.ended = 0
    assert amdx._SuLaunch("cell01", gone, argv, ["launch"]).refusal() == "cannot_restart"
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: False)
    assert amdx._SuLaunch("cell01", live, argv, ["launch"]).refusal() == "cannot_restart"


def test_the_start_entry_is_never_started_as_root_or_elevated_on_windows(hook, monkeypatch):
    monkeypatch.setattr(amdx.os, "geteuid", lambda: 1000)
    assert amdx._su_entry_usable() is True                # written once, then the same file
    monkeypatch.setattr(amdx.os, "geteuid", lambda: 0)
    assert amdx._su_entry_usable() is False
    monkeypatch.setattr(amdx.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)     # S1d-2: Windows only without elevation (test_..._s1d2)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: None)
    assert amdx._su_entry_usable() is False
    assert amdx._SuLaunch("cell01", Harness(), ["--acp-sock", "p"], ["launch"]).refusal() == "cannot_restart"


def test_a_different_start_entry_is_never_run(hook, monkeypatch):
    monkeypatch.setattr(amdx.os, "geteuid", lambda: 1000)
    path = os.path.join(amdx._su_root(), amdx.SU_START_ENTRY_FILE)
    amdx._su_private_dir(amdx._su_root())
    fd = amdx.pf_create_private(path)
    os.write(fd, b"# not ours\n")
    os.close(fd)
    assert amdx._su_entry_usable() is False


def test_the_launcher_stops_its_harness_through_the_control_channel_or_ends_it(hook, monkeypatch):
    calls = []
    h = Harness()
    launch = amdx._SuLaunch("cell01", h, ["--acp-sock", "/tmp/x"], ["launch"])
    monkeypatch.setattr(launch, "call", lambda m, p=None: calls.append((m, p)) or {"ok": True})
    assert launch.stop() is True
    assert calls == [("a4sx/exit", {"code": 75})] and h.ended is None   # it lets the turn finish
    # it doesn't take a4sx/exit (agy, OpenCode): asked once more right before it is ended, idle: ended
    monkeypatch.setattr(launch, "call", lambda m, p=None: {"busy": False} if m == "a4sx/status" else None)
    assert launch.stop() is True
    assert h.ended == -15


@pytest.mark.parametrize("answer,idle", [({"busy": False}, True), ({"busy": True}, False),
                                         ({"busy": False, "queue": 2}, False), ({}, None), (None, None)])
def test_idle_is_read_from_the_harness_status(hook, monkeypatch, answer, idle):
    launch = amdx._SuLaunch("cell01", Harness(), ["--acp-sock", "/tmp/x"], ["launch"])
    monkeypatch.setattr(launch, "call", lambda m, p=None: answer)
    assert launch.idle() is idle


def test_the_exec_ends_the_process_as_usual_first(monkeypatch):
    import atexit
    order = []
    monkeypatch.setattr(atexit, "_run_exitfuncs", lambda: order.append("atexit"))   # never this test run's own
    monkeypatch.setattr(amdx.os, "execv", lambda path, argv: order.append(("exec", path, argv)))
    monkeypatch.setattr(amdx, "_SU_EXEC", [["/usr/bin/python3", "-I", "/x/start-entry.py"]])
    amdx._su_exec_due()
    assert order == ["atexit", ("exec", "/usr/bin/python3", ["/usr/bin/python3", "-I", "/x/start-entry.py"])]
    assert amdx._SU_EXEC == []
    amdx._su_exec_due()                                    # nothing due: nothing happens
    assert len(order) == 2


# --- the commit (§43.7 step 8) and what crosses the restart (§43.8) ----------------------------------------------------

def test_the_commit_checks_next_under_the_pin_lock(s1d, key):  # noqa: F811
    swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    before = pin()
    assert amdx._su_commit("cell01", new) is False        # its one start isn't used up: no commit
    assert amdx._su_commit("cell01", s1d.cell.run["id"]) is False   # another copy: never
    assert {k: v for k, v in pin().items() if k != "gen"} == {k: v for k, v in before.items() if k != "gen"}
    p = pin()
    p["tries_left"] = 0
    amdx._su_pin_write("cell01", p)
    e = amdx._su_entry()
    with e.PinLock(amdx._su_pin_path("cell01")):           # held by someone: the commit waits, never writes past it
        import threading
        got = []
        t = threading.Thread(daemon=True, target=lambda: got.append(amdx._su_commit("cell01", new)))
        t.start()
        time.sleep(0.2)
        assert got == [] and pin()["next"]["id"] == new
    t.join(10)
    assert got == [True] and pin()["run"]["id"] == new


def test_an_unreadable_pin_after_the_swap_is_done_failed_and_keeps_the_copy_it_runs(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    path = amdx._su_pin_path("cell01")
    amdx.pf_write_private(path, b"{not a pin")
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])   # keeps the copy it runs: no entry
    assert execs == []
    next_launcher(s1d, monkeypatch, None)
    out = audit(s1d.state)[-1]
    assert out["req_id"] == rid and out["state"] == "done" and out["code"] == "failed"
    assert "from" not in out and "version" not in out      # `done failed` carries no versions
    assert pathlib.Path(path).read_bytes() == b"{not a pin"   # never overwritten


def test_a_committed_pin_whose_outcome_wasnt_written_is_reported_updated(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    p = pin()
    p["tries_left"] = 0
    amdx._su_pin_write("cell01", p)
    assert amdx._su_commit("cell01", new)
    next_launcher(s1d, monkeypatch, new)
    assert {"req_id": rid, "code": "updated", "version": NEW}.items() <= audit(s1d.state)[-1].items()


def test_text_7_follows_for_a_cell_that_was_marked_attended(s1d, key, monkeypatch):  # noqa: F811
    s1d.p.mesh = types.SimpleNamespace(tier="reduced", rules={"attended": True}, published_at=None, paused=None,
                                       asleep=False)
    swap_to_new(s1d, key)
    assert pending(s1d.state)["attended"] is True
    (new,) = staged_ids(s1d)

    def runner(path, rest, stops):
        ready_hook_doc(s1d.state)
        next_launcher(s1d, monkeypatch, new)
        return 0
    entry_main(s1d, runner)
    assert s1d.notices.said[-2:] == [f"a4sx was updated from {CUR} to {NEW} and the cell restarted.",
                                     amdx.SU_TEXT_UNATTENDED]


@pytest.mark.parametrize("att", [False, None])
def test_no_text_7_unless_it_was_marked_or_with_the_grants_flag_off(s1d, key, monkeypatch, att):  # noqa: F811
    swap_to_new(s1d, key)
    p = pending(s1d.state)
    amdx.pf_write_private(os.path.join(s1d.state, amdx.SU_PENDING_FILE), json.dumps(dict(p, attended=att)).encode())
    (new,) = staged_ids(s1d)

    def runner(path, rest, stops):
        ready_hook_doc(s1d.state)
        next_launcher(s1d, monkeypatch, new)
        return 0
    entry_main(s1d, runner)
    assert amdx.SU_TEXT_UNATTENDED not in s1d.notices.said


def test_the_proxy_publishes_its_start_checks_and_the_attended_mark(hook):
    p = hook.p
    p.harness = lambda: {"pid": 1}
    p.mesh = types.SimpleNamespace(tier="reduced", published_at=None, paused=None, asleep=False,
                                   rules={"attended": True})
    assert hook.h.ready() is False
    p.mesh.published_at = 1.0                             # minted and its peer record published
    assert hook.h.ready() is True
    hook.h.publish()
    doc = json.loads(pathlib.Path(hook.state, ipc.SU_HOOK_FILE).read_text())
    assert doc["ready"] is True and doc["attended"] is True
    p.harness = lambda: None                              # minted, but no harness: not ready
    assert hook.h.ready() is False
    p.mesh.published_at, p.mesh.paused = None, {"text": "", "since": 0}   # §35.4b: paused passes once it read it,
    assert hook.h.ready() is True                                        # without a harness (it doesn't run then)
    p.mesh.rules = None                                   # grants off: the mark can't be read
    assert hook.h.attended() is None


def test_the_command_says_text_1_once_staged_and_returns(s1d, key, monkeypatch, capsys):  # noqa: F811
    rec = {"req_id": "u-1", "state": "staged", "target": NEW, "version": NEW}
    amdx._su_say(rec, False, NEW, "cell01")
    assert capsys.readouterr().out == f"a4sx will update to {NEW} and restart this cell when the current turn is done.\n"
    amdx._su_say(dict(rec, target="latest"), False, "latest", "cell01")
    assert "update to latest and" in capsys.readouterr().out
    amdx._su_say({"req_id": "u-1", "state": "done", "code": "updated"}, False, NEW, "cell01")
    assert capsys.readouterr() == ("", "")


def test_the_outcome_wait_stops_at_staged_not_at_swapped(hook):
    st = hook.state
    with amdx._SuStateLock(st, amdx.SU_STATE_LOCK):
        amdx._su_audit_append(st, amdx._su_audit_record("u-9", "cli", NEW, "accepted"))
        amdx._su_audit_append(st, amdx._su_audit_record("u-9", "cli", NEW, "swapped"))
    assert amdx._su_outcome(st, "u-9", wait=0) is None
    with amdx._SuStateLock(st, amdx.SU_STATE_LOCK):
        amdx._su_audit_append(st, amdx._su_audit_record("u-9", "cli", NEW, "staged"))
    assert amdx._su_outcome(st, "u-9", wait=0)["state"] == "staged"


# --- the carry-overs of the #3180 review -----------------------------------------------------------------------------

def test_carry_over_a_copy_an_unreadable_pin_names_counts_as_remaining(hook):
    root = str(hook.cell.root)
    rec = amdx._su_new_copy(root, NEW, {"a4sx.py": s1b._cli(NEW), "ipc_proxy.py": s1b.SIB}, "staged")
    other = os.path.join(amdx._state_home(), "a4sx", "agents", "cell02", "state")
    os.makedirs(other, mode=0o700)
    amdx.pf_write_private(os.path.join(other, amdx._su_entry().PIN_FILE), b"not json")   # can't be read
    left = amdx._su_undo("cell01", {"copy": rec["id"]})
    assert left == {"copy": rec["id"]} and rec["id"] in s1b._copies(hook.cell)   # kept, and said to be kept


def test_carry_over_the_pin_is_matched_by_its_generation_not_its_content(hook, monkeypatch):
    path = amdx._su_pin_path("cell01")
    os.unlink(path)
    made: list = []
    amdx._su_pin_init("cell01", hook.cell.run, created=made, gen="0123456789abcdef")
    (written,) = made
    assert written["gen"] == "0123456789abcdef" and pin()["gen"] == "0123456789abcdef"
    later = dict(pin())
    amdx._su_pin_write("cell01", later)                     # the same content, written again: another generation
    assert pin()["gen"] != written["gen"]
    amdx._su_unpin_new("cell01", written)
    assert os.path.exists(path)                             # a later pin that looks the same is never taken back
    assert amdx._su_undo("cell01", {"pin": written}) == {}
    amdx._su_unpin_new("cell01", dict(pin()))
    assert not os.path.exists(path)                         # the very write: taken back
    no_gen = {k: v for k, v in written.items() if k != "gen"}
    amdx._su_pin_init("cell01", hook.cell.run)
    amdx._su_unpin_new("cell01", no_gen)                    # a record without one matches nothing
    assert os.path.exists(path)


def test_carry_over_a_staging_d8_pin_records_its_generation_before_it_is_written(hook, key, monkeypatch):  # noqa: F811
    os.unlink(amdx._su_pin_path("cell01"))
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: hook.cell.run)
    monkeypatch.setattr(amdx, "__version__", CUR)
    hook.cell.origin.release(key, NEW)
    seen = []
    res = amdx._su_stage("cell01", NEW, "cell-local", on_write=lambda kind, what: seen.append((kind, what)))
    (_, rec), = [s for s in seen if s[0] == "pin"]
    assert res["ok"] and rec["gen"] == pin()["gen"] == res["pin_created"]["gen"]


# --- the stale pin after a manual `a4sx update` (M1) and the launch gate -----------------------------------------------

def _manual(hook, version):
    return amdx._su_new_copy(str(hook.cell.root), version, {"a4sx.py": s1b._cli(version), "ipc_proxy.py": s1b.SIB},
                             "manual")


def test_m1_a_manual_update_since_the_pin_is_followed(hook, monkeypatch):
    newer = "0.59.182"
    rec = _manual(hook, newer)
    monkeypatch.setattr(amdx, "__version__", newer)
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: rec)
    assert amdx._su_follow_manual("cell01") is True
    p = pin()
    assert p["run"] == rec and p["previous"] == hook.cell.run and p["manual"]["version"] == newer
    assert ipc.su_pin_facts(hook.state)[1] == newer        # the hook decides from what the cell runs now
    assert ask(hook.h, op="update", target=newer)["err"] == "up_to_date"
    assert amdx._su_follow_manual("cell01") is False       # seen: nothing more to do


def test_m1_a_committed_update_newer_than_the_manual_file_runs_through_the_entry(hook, monkeypatch):
    newer = "0.59.182"
    staged = amdx._su_new_copy(str(hook.cell.root), newer, {"a4sx.py": s1b._cli(newer), "ipc_proxy.py": s1b.SIB},
                               "staged")
    p = pin()
    p["run"], p["previous"] = staged, hook.cell.run
    amdx._su_pin_write("cell01", p)
    monkeypatch.setattr(amdx, "__version__", CUR)
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: hook.cell.run)
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    with pytest.raises(SystemExit):                        # the stand-in exec returns: it never goes on
        amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    assert pin()["run"] == staged and len(execs) == 1      # never this older file: the pin's copy, via the entry
    assert pin()["manual"]["version"] == CUR
    # then the person installs another version by hand (a downgrade, too): that one is followed
    other = _manual(hook, "0.59.172")
    monkeypatch.setattr(amdx, "__version__", "0.59.172")
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: other)
    amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    assert pin()["run"] == other and len(execs) == 1


def test_the_gate_leaves_a_cell_without_a_pin_and_a_copys_start_alone(hook, monkeypatch):
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    amdx._su_launch_gate("cell02", ["launch"])             # no pin: today's start
    p = pin()
    p["next"], p["tries_left"] = hook.cell.run, 1
    amdx._su_pin_write("cell01", p)
    monkeypatch.setattr(amdx, "_su_running_copy", lambda: hook.cell.run["id"])
    amdx._su_launch_gate("cell01", ["launch"])             # started by the entry: it decided already
    assert execs == []


def test_an_elevated_windows_start_never_goes_through_the_entry(hook, monkeypatch):
    p = pin()
    p["next"], p["tries_left"] = hook.cell.run, 0          # a try to roll back: only the entry may do that
    amdx._su_pin_write("cell01", p)
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)      # S1d-2: a normal user's start does (test_..._s1d2)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: True)
    monkeypatch.setattr(amdx, "_su_lock_free", lambda state, name: True)   # nobody's restart or try runs now
    amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    assert execs == []


# --- L1: a staged copy waiting for its swap is never swept -------------------------------------------------------------

def test_l1_the_sweep_skips_a_copy_a_pending_request_names(hook):
    root = str(hook.cell.root)
    rec = amdx._su_new_copy(root, NEW, {"a4sx.py": s1b._cli(NEW), "ipc_proxy.py": s1b.SIB}, "staged")
    amdx.pf_write_private(os.path.join(hook.state, amdx.SU_PENDING_FILE),
                          json.dumps({"v": 1, "req_id": "u-1", "state": "waiting", "copy": rec["id"]}).encode())
    later = time.time() + amdx.SU_SWEEP_AGE_S + 60
    assert amdx._su_sweep_staged(root, now=later) == []
    os.unlink(os.path.join(hook.state, amdx.SU_PENDING_FILE))
    assert amdx._su_sweep_staged(root, now=later) == [rec["id"]]


# --- the texts ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,msg,text", [
    ("SU_TEXT_WILL_UPDATE", "9db08ffb",
     "a4sx will update to {target} and restart this cell when the current turn is done."),
    ("SU_TEXT_NEW_SESSION", "9db08ffb", "This harness can't resume its session, so after the update the cell starts "
                                        "a new session; the conversation so far isn't carried over."),
    ("SU_TEXT_UPDATED", "9db08ffb", "a4sx was updated from {from_version} to {version} and the cell restarted."),
    ("SU_TEXT_WENT_BACK", "9db08ffb", "The update to {target} didn't start correctly, so a4sx went back to {version}, "
                                      "the version it ran before."),
    ("SU_TEXT_UNATTENDED", "9d3d868e", "The cell restarted, so it counts as unattended again. To change that, choose "
                                       "\"Mark attended\" for it on the mesh's Cells tab."),
])
def test_the_texts_are_cell01s_verbatim_and_stamped(name, msg, text):
    assert getattr(amdx, name) == text
    src = (s1c.REPO / "cli" / "amdx.py").read_text().splitlines()
    at = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
    assert src[at - 1] == STAMP + msg


def test_no_pending_marker_in_the_s1d_block():
    src = (s1c.REPO / "cli" / "amdx.py").read_text()
    block = src[src.index("# --- cell self-update (a4sx-protocol §43): S1d-1"):src.index("class _SuJobs(_SuJobsS1d):")]
    assert "PENDING cell01" not in block


def test_the_launch_path_reaches_s1d_only_through_its_three_seams():
    """The launch lock (the gate), the supervisors (the launch's restart abilities) and the very end of the process
    (the exec a swap made due): nothing else outside the S1d block calls into it."""
    import ast
    tree = ast.parse((s1c.REPO / "cli" / "amdx.py").read_text())
    seams = {"_su_launch_gate", "_SuLaunch", "_su_exec_due", "_su_stop_asked"}
    users = set()
    for n in tree.body:
        name = getattr(n, "name", None) or "<module>"
        for x in ast.walk(n):
            if isinstance(x, ast.Name) and x.id in seams and name not in seams:
                users.add(name)
    assert users == {"_ipc_launch_lock_or_exit", "_ipc_supervise", "_ipc_supervise_win", "<module>"}


# --- the #3182 review fixes ------------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["launch", "--new-cell"], ["launch", "--new"], ["launch", "--cell", "-"], ["launch", "--cell", "ab12-cd34-ef56"],
    ["launch", "--cell"], ["launch", "--cell", "cell01", "--join", "https://a4sx.example/j/x"],
    ["launch", "--cell", "cell01", "--join=https://a4sx.example/j/x"],
    ["launch", "--cell", "cell01", "--provision-token-file", "/tmp/ptk"],
    ["launch", "--cell", "cell01", "--set-api-key", "k"], ["launch", "--cell", "cell01", "--claude-session", "s"],
    ["launch", "--cell", "cell01", "--agent-host-fd", "5"], ["launch", "--cell", "cell01", "--agent-host-take-back"],
    ["launch", "--cell", "cell01", "--from-compact"], ["launch", "--cell", "cell01", "--preflight"],
    ["launch", "--cell", "cell01", "--new-c"], ["launch", "--cell", "cell01", "--", "--resume"],
    ["launch", "--cell", "cell01", "extra"], ["launch", "--cell", "cell02"], ["launch", "--cell", "cell01", "--cell",
                                                                                 "cell01"],
    ["launch", "--yes=1", "--cell", "cell01"], ["launch", "--cell", "cell01", "--model"], ["cell", "run"], []])
def test_fix1_a_restart_never_replays_a_claim_or_a_one_time_step(hook, argv, monkeypatch):
    assert amdx._su_restart_argv("cell01", argv) is None
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    assert amdx._SuLaunch("cell01", Harness(), ["--acp-sock", "/tmp/x"], argv).refusal() == "cannot_restart"


def test_fix1_the_restart_is_a_fixed_launch_with_the_safe_flags_and_absolute_paths(hook, monkeypatch):
    monkeypatch.setattr(amdx, "_SU_CWD0", "/home/p/work")
    argv = ["launch", "--harness", "agy", "--cell=cell01", "--config", "conf/a.json", "--agy-workdir=../w",
            "--agy-signin-home", "/abs/home", "--ipc-proxy", "--reasoning-proxy=on", "--mesh", "m1", "--yes",
            "--env", "K=V", "--no-update-notice"]
    assert amdx._su_restart_argv("cell01", argv) == [
        "launch", "--cell", "cell01", "--harness", "agy", "--config", "/home/p/work/conf/a.json",
        "--agy-workdir=/home/p/w", "--agy-signin-home", "/abs/home", "--ipc-proxy", "--reasoning-proxy=on",
        "--mesh", "m1", "--yes", "--env", "K=V", "--no-update-notice"]
    monkeypatch.setattr(amdx, "_SU_CWD0", None)   # where it started is unknown: a relative path can't be taken
    assert amdx._su_restart_argv("cell01", ["launch", "--cell", "cell01", "--config", "a.json"]) is None
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    launch = amdx._SuLaunch("cell01", Harness(), ["--acp-sock", "/tmp/x"], ["launch", "--cell", "cell01"])
    assert launch.refusal() is None and launch.restart_argv() == ["launch", "--cell", "cell01"]


def test_fix1_the_exec_starts_in_the_folder_it_was_started_in(monkeypatch, tmp_path):
    import atexit
    monkeypatch.setattr(atexit, "_run_exitfuncs", lambda: None)
    monkeypatch.setattr(amdx, "_SU_CWD0", str(tmp_path))
    seen = []
    monkeypatch.setattr(amdx.os, "chdir", lambda d: seen.append(("chdir", d)))
    monkeypatch.setattr(amdx.os, "execv", lambda path, argv: seen.append(("exec", path)))
    amdx._su_exec(["/usr/bin/python3", "-I", "/x/start-entry.py"])
    assert seen == [("chdir", str(tmp_path)), ("exec", "/usr/bin/python3")]


def test_fix2a_the_try_is_bounded_from_the_gate_even_without_a_proxy_or_jobs(s1d, key, monkeypatch, su_enabled):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    monkeypatch.setattr(amdx, "SU_START_CHECK_S", 0.4)

    def runner(path, rest, stops):                         # the new copy's launch: its proxy never starts
        monkeypatch.setattr(amdx, "_su_running_copy", lambda: new)
        amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
        assert amdx._SU_TRY["cid"] == new
        deadline = time.monotonic() + 5
        while not su_enabled and time.monotonic() < deadline:
            time.sleep(0.05)
        assert su_enabled == [1]                           # ended: no jobs, no proxy, still within the bound
        return -15
    entry_main(s1d, runner)
    assert pin()["rolled_back"] == [NEW] and pin()["next"] is None


def test_fix2b_the_120_s_count_from_the_copys_start_not_from_the_jobs(s1d, key, monkeypatch, su_enabled):  # noqa: F811
    swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    p = pin()
    p["tries_left"], p["tried_at"] = 0, int(time.time()) - amdx.SU_START_CHECK_S - 5   # started 125 s ago
    amdx._su_pin_write("cell01", p)
    e = amdx._su_entry()
    with e.TryLock(amdx._su_pin_path("cell01")):           # its entry is alive
        ready_hook_doc(s1d.state)                          # the checks would pass now: too late
        next_launcher(s1d, monkeypatch, new)
        deadline = time.monotonic() + 5
        while not su_enabled and time.monotonic() < deadline:
            time.sleep(0.02)
    assert su_enabled == [1] and pin()["next"]["id"] == new   # never committed; the entry rolls back
    s1d.jobs.request_lock.close()


def test_fix2b_the_entry_records_the_copys_start_at_the_try(s1d, key):  # noqa: F811
    swap_to_new(s1d, key)
    seen = []

    def runner(path, rest, stops):
        seen.append(pin()["tried_at"])
        return 1
    before = int(time.time())
    entry_main(s1d, runner)
    assert seen and before <= seen[0] <= int(time.time())


@pytest.mark.parametrize("commit", [OSError("disk"), False, ValueError("not a pin")])
def test_fix2c_a_failed_commit_ends_the_launch(s1d, key, monkeypatch, su_enabled, commit):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)

    def failing(cell, cid):
        if isinstance(commit, BaseException):
            raise commit
        return commit
    monkeypatch.setattr(amdx, "_su_commit", failing)

    def runner(path, rest, stops):
        if new in path:
            ready_hook_doc(s1d.state)
            j = next_launcher(s1d, monkeypatch, new)
            assert not j.checking.is_alive() and su_enabled == [1]   # the thread ended it, it didn't die
        return 1
    entry_main(s1d, runner)
    assert pin()["rolled_back"] == [NEW]


def test_fix2d_a_swapped_request_nobody_runs_never_leaves_the_cell_deaf(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    (new,) = staged_ids(s1d)
    assert s1d.h.holding() is True                         # its launcher holds the request lock: the restart is due
    s1d.jobs.request_lock.close()
    assert s1d.h.holding() is False                        # nobody runs it now: messages reach the harness again
    with amdx._su_entry().TryLock(amdx._su_pin_path("cell01")):
        assert s1d.h.holding() is True                     # its try runs
    monkeypatch.setattr(s1d.h, "t0", time.monotonic() - ipc.SU_SWAPPED_GRACE_S - 1)
    s1d.h.sweep()
    assert pending(s1d.state)["state"] == "swapped"       # still armed for the next start: kept
    p = pin()
    p["next"], p["tries_left"], p["rolled_back"] = None, 0, [NEW]   # a rollback nobody reported
    amdx._su_pin_write("cell01", p)
    s1d.h.sweep()
    assert pending(s1d.state) is None
    assert {"req_id": rid, "state": "done", "code": "rolled_back", "version": CUR}.items() <= audit(s1d.state)[-1].items()
    assert ask(s1d.h, via="cli", op="update", target="latest")["ok"] is True   # no longer busy


def test_fix2d_within_the_grace_its_own_start_reports_it(s1d, key):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    p = pin()
    p["next"], p["tries_left"] = None, 0
    amdx._su_pin_write("cell01", p)
    s1d.h.sweep()
    assert pending(s1d.state)["state"] == "swapped"


def test_fix3_a_stop_between_the_swap_and_the_exec_starts_nothing(s1d, key, monkeypatch):  # noqa: F811
    real = s1d.jobs._swap

    def swap_then_stop(rid, res, launch):
        out = real(rid, res, launch)
        amdx._su_stop_asked()                              # SIGTERM / SIGHUP to the launcher right here
        return out
    monkeypatch.setattr(s1d.jobs, "_swap", swap_then_stop)
    swap_to_new(s1d, key)
    assert amdx._SU_EXEC == [] and s1d.launch.stopped == 0
    assert pin()["next"] is not None and pin()["tries_left"] == 1   # the try stays armed for the next start
    assert ipc.su_lock_free(s1d.state, ipc.SU_REQUEST_LOCK)   # nothing to exec: the lock isn't kept
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    amdx._SU_EXEC.append(["x"])                            # even one set anyway is never run after a stop
    amdx._su_exec_due()
    assert execs == [] and amdx._SU_EXEC == []


def test_fix3_the_supervisors_stop_handler_clears_the_exec():
    src = (s1c.REPO / "cli" / "amdx.py").read_text()
    sup = src[src.index("def _ipc_supervise(argv"):src.index("def _ipc_supervise_win(")]
    assert "signal.signal(s, lambda n, _f: (_su_stop_asked(), child.send_signal(n)," in sup
    amdx._SU_EXEC.append(["x"])
    amdx._su_stop_asked()
    assert amdx._SU_EXEC == [] and amdx._SU_STOP_ASKED


def test_fix4_a_harness_that_cant_be_ended_at_the_boundary_disarms_the_try(s1d, key, monkeypatch):  # noqa: F811
    before = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()
    s1d.launch.stops = False                               # a turn started anyway: never cut
    rid = swap_to_new(s1d, key)
    assert pin()["next"] is None and pin()["tries_left"] == 0 and amdx._SU_EXEC == []
    assert {k: v for k, v in pin().items() if k != "gen"} == \
        {k: v for k, v in json.loads(before).items() if k != "gen"}
    assert staged_ids(s1d) == [] and pending(s1d.state) is None
    out = audit(s1d.state)[-1]
    assert {"req_id": rid, "state": "refused", "code": "cannot_restart"}.items() <= out.items()
    assert "undo_pending" not in out and _no_new_session_text(s1d)
    assert ipc.su_lock_free(s1d.state, ipc.SU_REQUEST_LOCK)


def _no_new_session_text(ns):
    return amdx.SU_TEXT_NEW_SESSION not in ns.notices.said


def test_fix4_an_error_after_the_arm_is_never_taken_for_nothing_swapped(s1d, key, monkeypatch):  # noqa: F811
    s1d.launch.stops = RuntimeError("boom")                # before the harness was asked to end: disarmed
    s1d.launch.child = Harness()
    rid = swap_to_new(s1d, key)
    assert pin()["next"] is None and pending(s1d.state) is None and staged_ids(s1d) == []
    assert {"req_id": rid, "code": "cannot_restart"}.items() <= audit(s1d.state)[-1].items()


def test_fix4_an_error_once_the_harness_is_ending_restarts_into_the_try(s1d, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(s1d.jobs, "_say", lambda *t: (_ for _ in ()).throw(RuntimeError("notices")))
    swap_to_new(s1d, key)
    assert pending(s1d.state)["state"] == "swapped" and pin()["tries_left"] == 1 and len(amdx._SU_EXEC) == 1
    s1d.jobs.request_lock.close()


def test_fix4_a_failed_swapped_record_disarms_before_it_answers(s1d, key, monkeypatch):  # noqa: F811
    real = amdx._su_audit_append

    def append(state, rec):
        if rec.get("state") == "swapped":
            raise OSError("disk full")
        return real(state, rec)
    monkeypatch.setattr(amdx, "_su_audit_append", append)
    rid = swap_to_new(s1d, key)
    assert pin()["next"] is None and staged_ids(s1d) == [] and amdx._SU_EXEC == []
    assert {"req_id": rid, "code": "stage_failed"}.items() <= audit(s1d.state)[-1].items()


def test_fix4_finish_never_ends_a_swapped_request(s1d, key):  # noqa: F811
    swap_to_new(s1d, key)
    with amdx._SuStateLock(s1d.state, amdx.SU_STATE_LOCK):
        assert s1d.jobs._finish(pending(s1d.state), "cannot_restart") is False
    assert pending(s1d.state)["state"] == "swapped"
    s1d.jobs.request_lock.close()


def test_fix4_unswap_takes_back_only_its_own_arm(s1d, key):  # noqa: F811
    swap_to_new(s1d, key)
    rid = pending(s1d.state)["req_id"]
    amdx._su_pin_write("cell01", pin())                    # someone wrote the pin since: another generation
    assert s1d.jobs._unswap(rid, "cannot_restart") is None and pin()["next"] is not None
    s1d.jobs.request_lock.close()


def test_fix5a_the_boundary_waits_for_a_hand_over_in_flight(s1d, monkeypatch):
    rid = ask(s1d.h, op="update", target="latest")["req_id"]
    pend = pending(s1d.state)
    amdx.pf_write_private(os.path.join(s1d.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, state="waiting")).encode())
    monkeypatch.setattr(amdx, "SU_HOOK_TIMEOUT_S", 0.2)
    monkeypatch.setattr(amdx, "SU_IDLE_WAIT_S", 0.5)
    held = ipc.SuLock(s1d.state, ipc.SU_REQUEST_LOCK).__enter__()   # its launcher runs it
    lk = s1d.h.hand_lock()                                 # a message passed the check and is being handed over
    try:
        assert s1d.jobs._wait_idle(rid, Launch()) == "not_idle"
        assert pending(s1d.state)["state"] == "waiting"   # no boundary while it was in flight
    finally:
        lk.release()
    try:
        assert s1d.jobs._wait_idle(rid, Launch()) is None and pending(s1d.state)["state"] == "boundary"
    finally:
        held.__exit__()
    with amdx._SuStateLock(s1d.state, amdx.SU_BOUNDARY_LOCK):   # the boundary being written: a hand-over waits
        monkeypatch.setattr(ipc, "SU_HAND_WAIT_S", 0.1)
        with pytest.raises(BlockingIOError):
            s1d.h.hand_lock()


def test_fix5a_on_msg_checks_and_hands_over_under_the_boundary_lock():
    src = (s1c.REPO / "cli" / "ipc_proxy.py").read_text()
    on_msg = src[src.index("    def on_msg(self, link, fr):"):src.index("    def _on_msg_hand(")]
    lock, hand = on_msg.index("lk = uh.hand_lock()"), on_msg.index("return self._on_msg_hand(")
    check = on_msg.index("uh.holding()", lock)   # an earlier look, without the lock, doesn't count
    rel = on_msg.index("lk.release()")
    assert lock < check < hand < rel and "finally:" in on_msg[hand:rel]
    assert ipc.SU_BOUNDARY_LOCK == amdx.SU_BOUNDARY_LOCK


def test_fix5b_a_turn_started_at_the_boundary_is_never_cut(hook, monkeypatch):
    h = Harness()
    launch = amdx._SuLaunch("cell01", h, ["--acp-sock", "/tmp/x"], ["launch", "--cell", "cell01"])
    for status in ({"busy": True}, None, {"busy": False, "queue": 1}):
        monkeypatch.setattr(launch, "call", lambda m, p=None, st=status: st if m == "a4sx/status" else None)
        assert launch.stop() is False and h.ended is None


def test_fix6_with_the_switch_off_no_swap_or_restart_path_runs(s1d, key, monkeypatch):  # noqa: F811
    monkeypatch.setattr(amdx, "SU_SELF_UPDATE_ENABLED", False)
    assert s1d.jobs.after_stage("u-1", {}, {"copy": {"id": "x"}, "version": NEW}) == "self_update_off"
    assert s1d.launch.asked == 0 and s1d.launch.stopped == 0
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    p = pin()
    p["next"], p["tries_left"] = s1d.cell.run, 1
    amdx._su_pin_write("cell01", p)
    amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    amdx._SU_EXEC.append(["x"])
    amdx._su_exec_due()
    assert execs == [] and amdx._SU_EXEC == []
    monkeypatch.setattr(amdx, "_su_running_copy", lambda: s1d.cell.run["id"])
    assert amdx._su_try_begin("cell01", s1d.cell.run["id"]) is None
    amdx.pf_write_private(os.path.join(s1d.state, amdx.SU_PENDING_FILE),
                          json.dumps({"v": 1, "req_id": "u-1", "state": "swapped", "copy": "x"}).encode())
    s1d.jobs.after_restart()
    assert pending(s1d.state)["state"] == "swapped" and audit(s1d.state) == []


def test_fix7_ctrl_c_and_quit_are_defaults_again_before_the_exec(monkeypatch):
    import atexit
    monkeypatch.setattr(atexit, "_run_exitfuncs", lambda: None)
    monkeypatch.setattr(amdx, "_SU_CWD0", None)
    seen = {}
    monkeypatch.setattr(amdx.os, "execv", lambda path, argv: seen.update(
        int=signal.getsignal(signal.SIGINT), quit=signal.getsignal(signal.SIGQUIT)))
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGQUIT)}
    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGQUIT, signal.SIG_IGN)
        amdx._su_exec(["/usr/bin/python3"])
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    assert seen == {"int": signal.SIG_DFL, "quit": signal.SIG_DFL}


def test_fix8_a_copy_started_by_hand_never_arms_the_checks(s1d, key, monkeypatch, su_enabled):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    p = pin()
    p["tries_left"], p["tried_at"] = 0, int(time.time())
    amdx._su_pin_write("cell01", p)                        # no start entry holds the try lock
    commits = []
    monkeypatch.setattr(amdx, "_su_commit", lambda cell, cid: commits.append(cid) or True)
    ready_hook_doc(s1d.state)
    j = next_launcher(s1d, monkeypatch, new)
    assert j.checking is None and commits == [] and amdx._SU_TRY == {}
    assert pin()["next"]["id"] == new


def test_fix9_a_failed_exec_from_the_gate_never_goes_on(hook, monkeypatch):
    p = pin()
    p["next"], p["tries_left"] = hook.cell.run, 1
    amdx._su_pin_write("cell01", p)
    monkeypatch.setattr(amdx, "_su_entry_usable", lambda: True)
    monkeypatch.setattr(amdx, "_su_exec", lambda argv: None)   # the exec failed (after the exit steps)
    with pytest.raises(SystemExit) as ex:
        amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    assert ex.value.code == 1


@pytest.mark.parametrize("raw", [b"[" * 30000 + b"]" * 30000, b'{"a":' * 10000 + b"1" + b"}" * 10000])
def test_fix10_a_deeply_nested_pin_is_no_pin_never_a_traceback(hook, monkeypatch, raw):
    assert len(raw) < 1 << 16                              # all of it is read
    e = amdx._su_entry()
    assert e.pin_parse(raw) is None
    amdx.pf_write_private(amdx._su_pin_path("cell01"), raw)
    assert e.pin_load(amdx._su_pin_path("cell01")) == ("bad", None)
    execs = []
    monkeypatch.setattr(amdx, "_su_exec", execs.append)
    amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])   # no traceback: the copy it runs
    assert execs == []
    path = os.path.join(hook.state, "deep.json")
    amdx.pf_write_private(path, raw)
    assert amdx._su_json_read(path) is None and ipc.su_read_json(path) is None


def test_fix11_the_install_root_is_denied_to_the_agent(hook, tmp_path):
    ov = str(tmp_path / "overlay")
    dirs, files = amdx._ipc_protected_paths(ov, "cell01", "isl", None, None)
    assert os.path.realpath(amdx._su_root()) in dirs


def test_fix11_where_the_root_holds_the_overlay_its_entries_are_denied_by_name(hook, monkeypatch, tmp_path):
    r = tmp_path / "local" / "a4sx"
    monkeypatch.setattr(amdx, "_su_root", lambda: str(r))
    ov = str(r / "harness" / "cell01" / "claude")
    dirs, files = amdx._ipc_protected_paths(ov, "cell01", "isl", None, None)
    assert str(r) not in dirs and str(r / amdx.SU_COPIES_DIR) in dirs
    assert str(r / amdx.SU_LOCK_FILE) in files and str(r / amdx.SU_START_ENTRY_FILE) in files


def test_fix12a_a_previous_copy_that_isnt_the_recorded_one_reports_failed(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    p = pin()
    p["next"], p["tries_left"], p["rolled_back"] = None, 0, [NEW]
    amdx._su_pin_write("cell01", p)
    f = s1d.cell.root / "copies" / s1d.cell.run["id"] / "a4sx.py"
    os.chmod(f, 0o600)
    f.write_bytes(f.read_bytes() + b"# changed\n")
    next_launcher(s1d, monkeypatch, s1d.cell.run["id"])
    out = audit(s1d.state)[-1]
    assert {"req_id": rid, "state": "done", "code": "failed"}.items() <= out.items() and "version" not in out


def test_fix12b_an_undo_record_naming_a_pinned_copy_is_dropped(hook):
    root = str(hook.cell.root)
    rec = amdx._su_new_copy(root, NEW, {"a4sx.py": s1b._cli(NEW), "ipc_proxy.py": s1b.SIB}, "staged")
    p = pin()
    p["next"], p["tries_left"] = rec, 1
    amdx._su_pin_write("cell01", p)
    assert amdx._su_undo("cell01", {"copy": rec["id"]}) == {"copy": rec["id"]}   # still there: said so
    with amdx._SuStateLock(hook.state, amdx.SU_STATE_LOCK):
        amdx._su_undo_keep(hook.state, "u-1", {"copy": rec["id"]})
    amdx._su_undo_leftovers("cell01", hook.state)
    assert not os.path.exists(os.path.join(hook.state, amdx.SU_UNDO_FILE))   # the pin's now: never retried
    assert rec["id"] in s1b._copies(hook.cell)


def test_fix12c_the_leftover_undo_never_holds_the_state_lock_while_it_waits(hook, monkeypatch):
    with amdx._SuStateLock(hook.state, amdx.SU_STATE_LOCK):
        amdx._su_undo_keep(hook.state, "u-1", {"copy": "0.59.171_cccccccccccc"})
    free = []
    monkeypatch.setattr(amdx, "_su_undo", lambda cell, undo, pin_created=None: free.append(
        amdx._su_lock_free(hook.state, amdx.SU_STATE_LOCK)) or {})
    amdx._su_undo_leftovers("cell01", hook.state)
    assert free == [True] and not os.path.exists(os.path.join(hook.state, amdx.SU_UNDO_FILE))


def test_fix12d_text_7_reads_a_mark_published_after_the_boundary(s1d, monkeypatch):
    s1d.jobs.boundary_at = time.time()
    doc = {"v": 1, "attended": True, "t": s1d.jobs.boundary_at - 10}   # an old publish: not taken
    monkeypatch.setattr(amdx, "_su_hook_doc", lambda state: doc)
    monkeypatch.setattr(amdx, "SU_ATTENDED_WAIT_S", 0.2)
    assert s1d.jobs._attended() is None
    doc["t"] = s1d.jobs.boundary_at + 0.01
    assert s1d.jobs._attended() is True


def test_fix13_a_cell_kept_stopped_passes_without_a_harness(hook):
    p = hook.p
    p.harness = lambda: None
    p.mesh = types.SimpleNamespace(tier="reduced", published_at=None, paused=None, asleep=False, rules=None)
    assert hook.h.ready() is False
    p.mesh.paused = {"text": "paused", "since": 1.0}       # §35.4b: a pause this proxy read keeps the cell stopped
    assert hook.h.kept() is True and hook.h.ready() is True
    hook.h.publish()
    doc = json.loads(pathlib.Path(hook.state, ipc.SU_HOOK_FILE).read_text())
    assert doc["ready"] is True and doc["kept"] is True
    p.mesh.paused, p.mesh.asleep = None, True               # a local stop (`a4sx cell sleep`) too
    assert hook.h.kept() is True and hook.h.ready() is True
    p.mesh.asleep = False
    p.mesh.published_at = 1.0
    assert hook.h.kept() is False and hook.h.ready() is False   # minted: its harness must be live then


@pytest.mark.parametrize("last", ["warming", "down", "unreachable"])
def test_m2_a_dead_harness_during_a_registry_outage_never_commits(s1d, key, monkeypatch, last):  # noqa: F811
    p = s1d.p
    p.harness = lambda: None                               # the harness died
    p.mesh = types.SimpleNamespace(tier="reduced", published_at=None, paused=None, asleep=False, rules=None,
                                   _warm_gate=types.SimpleNamespace(last=last))   # a brief outage, nothing read
    assert s1d.h.kept() is False and s1d.h.ready() is False
    s1d.h.publish()
    doc = json.loads(pathlib.Path(s1d.state, ipc.SU_HOOK_FILE).read_text())
    assert doc.get("ready") is not True and not doc.get("kept")
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    monkeypatch.setattr(amdx, "SU_START_CHECK_S", 0.6)
    ended = su_enabled_ended(monkeypatch)
    commits = []
    monkeypatch.setattr(amdx, "_su_commit", lambda *a: commits.append(a) or True)

    def runner(path, rest, stops):
        if new in path:                                    # the new copy's proxy: still no harness, still the outage
            ready_hook_doc(s1d.state, ready=s1d.h.ready(), kept=s1d.h.kept())
            next_launcher(s1d, monkeypatch, new, launch=Launch(idles=[None]))
            return 1
        return 0
    entry_main(s1d, runner)
    assert commits == [] and ended == [1] and pin()["rolled_back"] == [NEW]
    p.harness = lambda: object()                           # the harness runs: the outage alone passes (no mint yet)
    assert s1d.h.ready() is True and s1d.h.kept() is False


def test_fix13_the_launcher_doesnt_wait_for_the_harness_of_a_kept_cell(s1d, monkeypatch):
    ready_hook_doc(s1d.state, kept=True)
    s1d.launch.idles = [None]                              # the harness doesn't answer (it doesn't run)
    assert s1d.jobs._checks_pass({"end": time.time() + 5}) is True
    ready_hook_doc(s1d.state)
    assert s1d.jobs._checks_pass({"end": time.time() + 0.6}) is False


# --- the S1d-1 texts of the review --------------------------------------------------------------------------

STAMP2 = "# tester-approved (cell01, 2026-12-17), verbatim — a4sx msg 65483773"
NAME_TEXTS = {
    "TEXT_USAGE": "a4sx was started for this cell with arguments it doesn't take, so nothing was started. Start the "
                  "cell with `a4sx launch --cell {name}`.",
    "TEXT_RUN_CHANGED": "The files of the a4sx version this cell runs were changed after they were installed, so a4sx "
                        "didn't start them. Install a4sx again with `a4sx update` in a normal terminal, then start "
                        "the cell.",
    "TEXT_NOT_PRIVATE": "a4sx's install folder, a version in it or this cell's update state can be read or changed by "
                        "other users of this computer, so nothing was started.",
    "TEXT_BUSY": "This cell's update state stayed locked for 10 minutes, so nothing was started. Start the cell again; "
                 "if that keeps happening, check it with `a4sx cell diagnose`.",
    "TEXT_STATE": "a4sx couldn't write this cell's update state (a full disk or no access), so nothing was started. "
                  "Free some space or fix the access, then start the cell again.",
    "TEXT_TRY_RUNNING": "This cell is already starting its new a4sx version, so this second start did nothing.",
}


@pytest.mark.parametrize("name", sorted(NAME_TEXTS))
def test_the_entry_texts_are_cell01s_verbatim_and_stamped(name):
    e = amdx._su_entry()
    assert getattr(e, name) == NAME_TEXTS[name]
    src = amdx.SU_START_ENTRY_PY.splitlines()
    at = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
    assert src[at - 1] == STAMP2


def test_text_7_unreadable_state_is_cell01s_verbatim_and_stamped():
    assert amdx.SU_TEXT_STATE_UNREADABLE == ("a4sx couldn't read this cell's update state after the restart, so the "
                                             "cell runs the version it started with; see `a4sx cell update-log`.")
    src = (s1c.REPO / "cli" / "amdx.py").read_text().splitlines()
    at = next(i for i, ln in enumerate(src) if ln.startswith("SU_TEXT_STATE_UNREADABLE = "))
    assert src[at - 1] == STAMP2


def test_the_entry_says_its_text_with_its_own_exit_codes_only(s1d, key, capsys):  # noqa: F811
    e = amdx._su_entry()
    assert e.main(["--cell", "cell01", "--default"], root=str(s1d.cell.root)) == e.RC_USAGE
    assert capsys.readouterr().err == NAME_TEXTS["TEXT_USAGE"].format(name="cell01") + "\n"
    assert e.main(["--nope"], root=str(s1d.cell.root)) == e.RC_USAGE
    assert capsys.readouterr().err == ""                   # no name to give: no text
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    inner = []

    def runner(path, rest, stops):
        if not inner:
            inner.append(entry_main(s1d, lambda *a: pytest.fail("started")))
        return 4                                           # the copy's own exit 4 is never taken for the entry's
    capsys.readouterr()
    assert entry_main(s1d, runner) == 4
    assert inner == [e.RC_TRY_RUNNING]
    err = capsys.readouterr().err
    assert err == NAME_TEXTS["TEXT_TRY_RUNNING"] + "\n"     # the second start's own text, and no other


def test_the_gates_exit_7_says_text_6(s1d, key, capsys):  # noqa: F811
    swap_to_new(s1d, key)
    capsys.readouterr()
    with pytest.raises(SystemExit) as ex:
        amdx._su_launch_gate("cell01", ["launch", "--cell", "cell01"])
    assert ex.value.code == 7 and capsys.readouterr().err == NAME_TEXTS["TEXT_TRY_RUNNING"] + "\n"
    s1d.jobs.request_lock.close()


def test_an_unreadable_state_after_the_restart_says_text_7(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    amdx.pf_write_private(amdx._su_pin_path("cell01"), b"{not a pin")
    next_launcher(s1d, monkeypatch, None)
    assert s1d.notices.said[-1] == amdx.SU_TEXT_STATE_UNREADABLE


# --- the review (second fix round): H1, M1, L1-L4 -----------------------------------------------------------

def _pend_state(ns, state):
    pend = pending(ns.state) or {"req_id": "r1", "source": "cli", "target": "latest"}
    amdx.pf_write_private(os.path.join(ns.state, amdx.SU_PENDING_FILE), json.dumps(dict(pend, state=state)).encode())


def test_h1_the_hand_lock_is_taken_at_every_hand_over_with_the_switch_on_only(s1d, monkeypatch):
    """S1d-2 (the #3182 carry-over): no unlocked read of the pending state decides it any more; nothing pending,
    `accepted` and `staging` take it too. With the switch off: never (no lock file is even made)."""
    lock = os.path.join(s1d.state, ipc.SU_BOUNDARY_LOCK)
    monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", False)
    assert s1d.h.hand_lock() is None and not os.path.lexists(lock)
    monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", True)
    lk = s1d.h.hand_lock()                                               # nothing pending
    assert lk is not None and os.path.lexists(lock)
    lk.release()
    held = ipc.SuLock(s1d.state, ipc.SU_REQUEST_LOCK).__enter__()
    try:
        for state in ("accepted", "staging", "waiting", "boundary", "swapped"):
            _pend_state(s1d, state)
            lk = s1d.h.hand_lock()
            assert lk is not None
            lk.release()
            monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", False)   # the off switch: never a lock
            assert s1d.h.hand_lock() is None
            monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", True)
    finally:
        held.__exit__()


def test_h1_any_open_or_lock_error_but_the_boundary_fails_open(s1d, monkeypatch):
    _pend_state(s1d, "waiting")
    real = ipc.pf_open_regular
    for err in (errno.EACCES, errno.EROFS, errno.ENOSPC, errno.EMFILE, errno.ELOOP):
        monkeypatch.setattr(ipc, "pf_open_regular", lambda path, *a, e=err, **k: (_ for _ in ()).throw(
            OSError(e, os.strerror(e))) if path.endswith(ipc.SU_BOUNDARY_LOCK) else real(path, *a, **k))
        assert s1d.h.hand_lock() is None
    monkeypatch.setattr(ipc, "pf_open_regular", real)
    monkeypatch.setattr(ipc, "pf_lock", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENOLCK, "no locks")))
    assert s1d.h.hand_lock() is None


def test_h1_the_boundary_still_holds_a_hand_over(s1d, monkeypatch):
    _pend_state(s1d, "boundary")
    held = ipc.SuLock(s1d.state, ipc.SU_REQUEST_LOCK).__enter__()
    try:
        assert s1d.h.holding() is True                     # refused not_ready before anything is handed over
        monkeypatch.setattr(ipc, "SU_HAND_WAIT_S", 0.1)
        with amdx._SuStateLock(s1d.state, amdx.SU_BOUNDARY_LOCK):   # the launcher writes the boundary right now
            t0 = time.monotonic()
            with pytest.raises(BlockingIOError):
                s1d.h.hand_lock()
            assert time.monotonic() - t0 < 1.0             # a link reader waits at most SU_HAND_WAIT_S
    finally:
        held.__exit__()


def test_h1_on_msg_releases_in_its_own_try_and_refuses_only_the_boundary():
    src = (s1c.REPO / "cli" / "ipc_proxy.py").read_text()
    on_msg = src[src.index("    def on_msg(self, link, fr):"):src.index("    def _on_msg_hand(")]
    take = on_msg[on_msg.index("lk = uh.hand_lock()"):]
    assert take.index("except BlockingIOError:") < take.index('return nack("offline", "not_ready")')
    tail = take[take.index("finally:"):]
    assert "try:" in tail and tail.index("try:") < tail.index("lk.release()") < tail.index("except OSError:")


def test_h1_waiting_is_written_under_the_exclusive_boundary_lock(s1d, key, monkeypatch):  # noqa: F811
    real, seen = s1d.jobs._mark, []

    def mark(rid, state, was, **extra):
        if state == "waiting" and was == ("staging",):
            seen.append(ipc.su_lock_free(s1d.state, ipc.SU_BOUNDARY_LOCK))
        return real(rid, state, was, **extra)
    monkeypatch.setattr(s1d.jobs, "_mark", mark)
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    assert seen == [False]


def test_m1_a_committed_try_whose_outcome_cant_be_written_never_leaves_the_cell_deaf(s1d, key, monkeypatch):  # noqa: F811
    rid = swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    monkeypatch.setattr(amdx, "SU_DONE_RETRY_S", 0.0)
    tries = []

    def done(*a, **k):
        tries.append(1)
        raise OSError(errno.ENOSPC, "disk full")          # the audit append on a full disk, every time
    monkeypatch.setattr(amdx._SuJobs, "done", done)

    def runner(path, rest, stops):
        if new in path:
            ready_hook_doc(s1d.state)
            j = next_launcher(s1d, monkeypatch, new)
            assert not j.checking.is_alive()
            assert pin()["run"]["id"] == new and pending(s1d.state)["state"] == "swapped"
            assert s1d.h.holding() is False                # the try lock is still held here: committed, not deaf
        return 0
    entry_main(s1d, runner)
    assert len(tries) == amdx.SU_DONE_TRIES
    monkeypatch.setattr(s1d.h, "t0", time.monotonic() - ipc.SU_SWAPPED_GRACE_S - 1)
    with amdx._su_entry().TryLock(amdx._su_pin_path("cell01")):   # even with the try lock held (the child lives on)
        s1d.h.sweep()
    assert pending(s1d.state) is None
    assert {"req_id": rid, "state": "done", "code": "updated", "version": NEW}.items() <= audit(s1d.state)[-1].items()


def test_m1_a_done_that_fails_once_is_tried_again(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    monkeypatch.setattr(amdx, "SU_DONE_RETRY_S", 0.0)
    real, tries = amdx._SuJobs.done, []

    def done(self, *a, **k):
        tries.append(1)
        if len(tries) == 1:
            raise BlockingIOError("update.lock stayed held")
        return real(self, *a, **k)
    monkeypatch.setattr(amdx._SuJobs, "done", done)

    def runner(path, rest, stops):
        if new in path:
            ready_hook_doc(s1d.state)
            next_launcher(s1d, monkeypatch, new)
        return 0
    entry_main(s1d, runner)
    assert len(tries) == 2 and pending(s1d.state) is None and audit(s1d.state)[-1]["code"] == "updated"


def test_l1_a_try_the_watchdog_ended_never_commits(s1d, key, monkeypatch):  # noqa: F811
    swap_to_new(s1d, key)
    s1d.jobs.request_lock.close()
    (new,) = staged_ids(s1d)
    commits = []
    monkeypatch.setattr(amdx, "_su_commit", lambda *a: commits.append(a) or True)
    for why in ("watchdog", "stop"):
        tr = {"end": time.time() + 5, "done": False, "committing": False, "failed": False}

        def passes(t, why=why):
            if why == "watchdog":
                assert amdx._su_try_fail(t, unless_committing=True) is True   # its bound ran out meanwhile
            else:
                amdx._su_stop_asked()                       # a SIGTERM to the session meanwhile
            return True
        monkeypatch.setattr(s1d.jobs, "_checks_pass", passes)
        s1d.jobs.start_check(pending(s1d.state), tr)
        assert commits == [] and tr["failed"] is True and not tr["committing"]
    tr = {"end": 0, "done": False, "committing": True, "failed": False}
    assert amdx._su_try_fail(tr, unless_committing=True) is False and tr["failed"] is False   # a commit under way
    assert pin()["next"]["id"] == new


def test_l2_a_stop_asked_while_the_process_ends_never_execs(monkeypatch):
    import atexit
    monkeypatch.setattr(atexit, "_run_exitfuncs", lambda: amdx._SU_STOP_ASKED.append(1))   # SIGTERM in an exit step
    execs = []
    monkeypatch.setattr(amdx.os, "execv", lambda path, argv: execs.append(path))
    monkeypatch.setattr(amdx, "_SU_CWD0", None)
    amdx._su_exec(["/usr/bin/python3", "-I", "/x/start-entry.py"])
    assert execs == []


def test_l3_a_value_that_starts_with_a_dash_keeps_its_one_word_form(hook):
    argv = ["launch", "--cell", "cell01", "--model=-fast", "--env=-X=1", "--config=/abs/c.json", "--profile", "p"]
    assert amdx._su_restart_argv("cell01", argv) == [
        "launch", "--cell", "cell01", "--model=-fast", "--env=-X=1", "--config=/abs/c.json", "--profile", "p"]


def test_l4_a_stop_that_ended_the_harness_and_then_raised_restarts_into_the_try(s1d, key, monkeypatch):  # noqa: F811
    launch = s1d.launch

    def stop():
        launch.stopped += 1
        launch.ending = True                               # the harness was asked to end (terminate sent) ...
        raise RuntimeError("the grace thread couldn't start")   # ... and then it raised; poll() still says running
    monkeypatch.setattr(launch, "stop", stop)
    swap_to_new(s1d, key)
    assert launch.child.poll() is None
    assert pending(s1d.state)["state"] == "swapped" and pin()["tries_left"] == 1 and len(amdx._SU_EXEC) == 1
    s1d.jobs.request_lock.close()
