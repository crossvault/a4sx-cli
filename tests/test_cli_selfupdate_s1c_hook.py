"""Cell self-update S1c (a4sx-protocol §43.5, §43.7 steps 1-3, §43.9, §43.10; v0.12.16, crossvault/a4sx-protocol#2):
the local update hook of a cell's proxy (ipc_proxy.py UpdateHook), the launcher's side that runs the job (amdx
_SuJobs), `a4sx cell update [<cell>] [--version X] | --cancel` and `a4sx cell update-log`. The hook takes exactly two
requests, checks the caller before it reads anything, sets `via`, refuses what §43.4 rules 4 and 5 refuse, and writes
an accepted request to the cell's state; the launcher holds the request lock from before the pin read to the answer
(#3179 L3) and stops after staging (no swap, no restart: S1d). A plain `a4sx update` stays refused in a session."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import pathlib
import re
import socket
import sys
import threading
import time
import types

import pytest
from tests._builders import load_python_module
from tests import test_cli_selfupdate_s1b as s1b
from tests.test_cli_selfupdate_s1b import cell, key  # noqa: F401  (fixtures)
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

amdx = s1b.amdx
REPO = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(REPO / "cli" / "ipc_proxy.py", "ipc_proxy_selfupdate_s1c", cache=False)
CUR, NEW = s1b.CUR, s1b.NEW
TEXT_8 = ("This cell can't update itself yet: a4sx's releases aren't published with a signature it can check. Update "
          "it by hand with `a4sx update` outside the cell.")


class StandIn:
    """What UpdateHook uses of its proxy."""

    def __init__(self, tier="reduced"):
        self.events, self.harness_pid, self.attached, self.conf = [], None, {}, {}
        self.mesh = types.SimpleNamespace(tier=tier) if tier else None

    def event(self, kind, **kw):
        self.events.append((kind, kw))

    def harnesses(self):
        return []


def _short_dir():
    """A private runtime dir short enough for a unix socket path."""
    return a4t_tmp.short_tmp()


def _cleanup(d):
    if not os.path.isdir(d):
        return
    for n in os.listdir(d):
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(d, n))
    with contextlib.suppress(OSError):
        os.rmdir(d)


@pytest.fixture(autouse=True)
def su_enabled(monkeypatch):
    """These tests test the real path: the off switch (SU_SELF_UPDATE_ENABLED, shipped False in both files) is
    patched on here; tests/test_cli_selfupdate_s1c_off.py tests it off."""
    monkeypatch.setattr(amdx, "SU_SELF_UPDATE_ENABLED", True)
    monkeypatch.setattr(ipc, "SU_SELF_UPDATE_ENABLED", True)


@pytest.fixture(autouse=True)
def _no_hook_threads_left():
    """Every S1c test stops the hooks it starts and joins the launcher's job threads (no loop leaks into a later test
    of this xdist worker)."""
    yield
    names = ("update-hook", "update-hook-sweep", "a4sx-su-job")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        left = [t for t in threading.enumerate() if t.name in names and t.is_alive()]
        if not left:
            return
        time.sleep(0.05)
    pytest.fail(f"threads left alive: {[t.name for t in left]}")


@pytest.fixture
def hook(cell, monkeypatch):  # noqa: F811
    """the review (pinned to CUR, S1b's fixture) with its launcher's jobs published and its proxy's hook bound."""
    state = amdx._ipc_state_dir("cell01")
    jobs = amdx._SuJobs("cell01", state)
    jobs.publish()
    rt = _short_dir()
    p = StandIn()
    h = ipc.UpdateHook(p, os.path.join(rt, ipc.SU_HOOK_SOCK), state)
    h._parent = os.getpid                      # this test process is the launcher
    h.start()
    h.publish()
    ns = types.SimpleNamespace(h=h, p=p, jobs=jobs, state=state, rt=rt, cell=cell)
    yield ns
    ns.h.stop()
    _cleanup(ns.rt)


def ask(h, via="cell-local", **req):
    return h.request(json.dumps({"v": 1, **req}).encode(), via)


def audit(state):
    return amdx._su_audit_lines(state)


def pending(state):
    return amdx._su_json_read(os.path.join(state, amdx.SU_PENDING_FILE))


def run_job(ns):
    ns.jobs.tick()
    if ns.jobs.thread is not None:
        ns.jobs.thread.join(30)


def sock_ask(path, line: bytes):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.settimeout(10)
        c.connect(path)
        if line:
            try:
                c.sendall(line)
            except BrokenPipeError:
                pass   # a refused caller is answered (and closed) before its request is read
        buf = b""
        while b"\n" not in buf:
            d = c.recv(65536)
            if not d:
                break
            buf += d
    return json.loads(buf.split(b"\n", 1)[0])


# --- the request shape (§43.5) ------------------------------------------------------------------------------------

@pytest.mark.parametrize("req", [
    {"v": 1, "op": "update", "target": "latest"}, {"v": 1, "op": "update", "target": "0.59.171-rc.1+b.7"},
    {"v": 1, "op": "update_cancel"}])
def test_the_two_requests_parse(req):
    assert ipc.UpdateHook.parse(json.dumps(req).encode()) == req


@pytest.mark.parametrize("extra", [{"base": "evil.example"}, {"url": "https://evil.example/a4sx.py"},
                                   {"cell": "other"}, {"allow_downgrade": True}, {"mesh_id": "m"},
                                   {"file": "/tmp/x"}, {"key": "k"}, {"instance_id": "ins_x"}])
def test_any_other_field_is_a_bad_request(hook, extra):
    assert hook.h.request(json.dumps({"v": 1, "op": "update", "target": "latest", **extra}).encode(),
                          "cli") == {"ok": False, "err": "bad_request"}
    assert hook.h.request(json.dumps({"v": 1, "op": "update_cancel", **extra}).encode(),
                          "cli") == {"ok": False, "err": "bad_request"}
    assert pending(hook.state) is None


@pytest.mark.parametrize("line", [b'{"v":1,"op":"pause"}', b'{"v":1,"op":"resume"}', b'{"v":2,"op":"update_cancel"}',
                                  b'{"v":true,"op":"update_cancel"}', b'{"op":"update_cancel"}', b"[1]", b"not json",
                                  b'{"v":1,"op":"update"}', b'{"v":1,"op":"update","target":"1.2"}',
                                  b'{"v":1,"op":"update","target":"v1.2.3"}', b'{"v":1,"op":"update","target":"LATEST"}',
                                  b'{"v":1,"op":"update","target":"01.2.3"}',
                                  b'{"v":1,"op":"update","target":"1.2.3-' + b"a" * 30 + b'"}',
                                  b'{"v":1,"op":"update","target":5}', b"\xff\xfe", None])
def test_a_malformed_request_is_a_bad_request(hook, line):
    assert hook.h.request(line, "cli") == {"ok": False, "err": "bad_request"}


def test_a_bad_request_is_logged_without_its_content(hook):
    hook.h.request(b'{"v":1,"op":"update","target":"see https://evil.example now"}', "cell-local")
    (rec,) = audit(hook.state)
    assert rec["state"] == "refused" and rec["code"] == "bad_request" and rec["target"] is None
    assert "evil" not in json.dumps(rec)


# --- the socket, its permissions and the caller check (§43.5 = §35.4a's model) ------------------------------------

def test_the_socket_is_private_and_published_in_the_cells_state(hook):
    path = os.path.join(hook.rt, ipc.SU_HOOK_SOCK)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    doc = json.loads(pathlib.Path(hook.state, ipc.SU_HOOK_FILE).read_text())
    me = str(ipc.proc_start(os.getpid()))
    assert isinstance(doc.pop("t"), float)                 # S1d: when it was published
    assert doc == {"v": 1, "pid": os.getpid(), "start": me, "launcher": os.getpid(), "launcher_start": me,
                   "harness": None, "harness_start": None, "sock": path}
    assert oct(os.stat(os.path.join(hook.state, ipc.SU_HOOK_FILE)).st_mode & 0o777) == "0o600"


def test_a_real_connection_gets_one_answer(hook, monkeypatch):
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    path = os.path.join(hook.rt, ipc.SU_HOOK_SOCK)
    assert sock_ask(path, b'{"v":1,"op":"update_cancel"}\n') == {"ok": False, "err": "not_cancellable"}
    ans = sock_ask(path, b'{"v":1,"op":"update","target":"latest"}\n')
    assert ans["ok"] is True and ans["state"] == "accepted"
    assert pending(hook.state)["source"] == "cli"          # the hold-socket check passed: the person's terminal


def test_no_whole_line_in_time_is_a_bad_request(hook, monkeypatch):
    monkeypatch.setattr(ipc, "SU_HOOK_READ_S", 0.3)
    path = os.path.join(hook.rt, ipc.SU_HOOK_SOCK)
    assert sock_ask(path, b'{"v":1,"op":"update_cancel"}') == {"ok": False, "err": "bad_request"}


def test_another_os_user_is_refused_before_anything_is_read(hook, monkeypatch):
    monkeypatch.setattr(ipc, "peer_cred", lambda c: (4242, os.getuid() + 1))
    path = os.path.join(hook.rt, ipc.SU_HOOK_SOCK)
    assert sock_ask(path, b'{"v":1,"op":"update","target":"latest"}\n') == {"ok": False, "err": "other_user"}
    assert pending(hook.state) is None and audit(hook.state) == []
    assert ("update.refused", {"code": "other_user", "source": None}) in hook.p.events


def test_a_caller_it_cant_identify_is_unverified(hook, monkeypatch):
    def boom(c):
        raise OSError("no creds")
    monkeypatch.setattr(ipc, "peer_cred", boom)
    path = os.path.join(hook.rt, ipc.SU_HOOK_SOCK)
    assert sock_ask(path, b'{"v":1,"op":"update","target":"latest"}\n') == {"ok": False, "err": "unverified"}
    assert pending(hook.state) is None


@pytest.mark.parametrize("platform,refusal,via", [("linux", None, "cli"), ("linux", "from_cell", "cell-local"),
                                                   ("linux", "no_terminal", "cell-local"),
                                                   ("linux", "unverified", "cell-local"),
                                                   ("darwin", None, "cell-local"), ("win32", None, "cell-local")])
def test_via_per_os(hook, monkeypatch, platform, refusal, via):
    """`cli` only where the whole hold-socket check runs and passes (Linux); `cell-local` everywhere else."""
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: refusal)
    monkeypatch.setattr(ipc, "peer_cred", lambda c: (os.getpid(), "S-1-5-21-1-2-3-1001" if platform == "win32"
                                                     else os.getuid()))
    monkeypatch.setattr(ipc, "pf_uid", lambda: "S-1-5-21-1-2-3-1001" if platform == "win32" else os.getuid())
    with monkeypatch.context() as m:   # only around the check: the fixture's teardown runs on this host's OS
        m.setattr(sys, "platform", platform)
        got = hook.h._caller(None)
    assert got == (None, via)


def test_a_hold_check_that_raises_is_never_cli(hook, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError
    monkeypatch.setattr(ipc, "hold_peer_refusal", boom)
    monkeypatch.setattr(ipc, "peer_cred", lambda c: (os.getpid(), os.getuid()))
    assert hook.h._caller(None) == (None, "cell-local")


def test_windows_another_users_sid_is_refused(hook, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "win32")
        m.setattr(ipc, "pf_uid", lambda: "S-1-5-21-1-2-3-1001")
        m.setattr(ipc, "peer_cred", lambda c: (77, "S-1-5-21-1-2-3-1002"))
        assert hook.h._caller(None) == ("other_user", None)
        m.setattr(ipc, "peer_cred", lambda c: (77, None))     # its token couldn't be read
        assert hook.h._caller(None) == ("unverified", None)


def test_the_hook_binds_only_in_a_private_runtime_dir(cell, monkeypatch):  # noqa: F811
    rt = _short_dir()
    try:
        os.chmod(rt, 0o755)
        with pytest.raises(OSError):
            ipc.UpdateHook(StandIn(), os.path.join(rt, ipc.SU_HOOK_SOCK), amdx._ipc_state_dir("cell01"))
        assert not os.path.exists(os.path.join(rt, ipc.SU_HOOK_SOCK))
    finally:
        _cleanup(rt)


def test_windows_the_socket_relies_on_the_private_dir_acl(cell, monkeypatch):  # noqa: F811
    """Windows: no chmod on the socket (no mode bits there); the runtime dir's ACL must be private (pf_owned_private,
    the W1 check), else the hook is off."""
    rt = _short_dir()
    try:
        monkeypatch.setattr(ipc, "pf_win", lambda: True)
        monkeypatch.setattr(ipc, "pf_unix_socket", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        chmods = []
        monkeypatch.setattr(ipc.os, "chmod", lambda *a, **k: chmods.append(a))
        monkeypatch.setattr(ipc, "pf_owned_private", lambda path, st=None, mask=0o077: False)
        with pytest.raises(OSError):
            ipc.UpdateHook(StandIn(), os.path.join(rt, ipc.SU_HOOK_SOCK), amdx._ipc_state_dir("cell01"))
        monkeypatch.setattr(ipc, "pf_owned_private", lambda path, st=None, mask=0o077: True)
        h = ipc.UpdateHook(StandIn(), os.path.join(rt, ipc.SU_HOOK_SOCK), amdx._ipc_state_dir("cell01"))
        assert chmods == [] and os.path.exists(os.path.join(rt, ipc.SU_HOOK_SOCK))
        h.stopped = True
        h.sock.close()
    finally:
        _cleanup(rt)


def test_macos_a_path_too_long_for_its_sockets_is_refused(cell, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ipc, "pf_mac", lambda: True)
    rt = _short_dir()
    try:
        long = os.path.join(rt, "d" * (ipc.SOCK_PATH_MAX_MAC - len(rt)))
        with pytest.raises(OSError):
            ipc.UpdateHook(StandIn(), long, amdx._ipc_state_dir("cell01"))
    finally:
        _cleanup(rt)


def test_stop_removes_the_socket_and_its_file_only_while_they_are_its_own(hook):
    path = os.path.join(hook.rt, ipc.SU_HOOK_SOCK)
    pub = os.path.join(hook.state, ipc.SU_HOOK_FILE)
    doc = json.loads(pathlib.Path(pub).read_text())
    amdx.pf_write_private(pub, json.dumps(dict(doc, pid=doc["pid"] + 1)).encode())   # a newer proxy's now
    hook.h.stop()
    assert os.path.exists(path) and os.path.exists(pub)


def test_stop_removes_its_own(hook):
    hook.h.stop()
    assert not os.path.exists(os.path.join(hook.rt, ipc.SU_HOOK_SOCK))
    assert not os.path.exists(os.path.join(hook.state, ipc.SU_HOOK_FILE))


def test_a_hook_that_cant_bind_never_stops_the_proxy(monkeypatch):
    p = StandIn()
    p.rt, p.state = "/nonexistent-zsu", "/nonexistent-zsu"
    ipc.Proxy.start_update_hook(p)
    assert p.update_hook is None and p.events[-1][0] == "update_hook_off"


def test_the_proxy_starts_the_hook_only_for_a_cell_and_stops_it():
    src = (REPO / "cli" / "ipc_proxy.py").read_text()
    run = src[src.index("    def run(self):\n        _init_prctl()"):src.index("    def start_mesh(self):")]
    assert "if self.mesh is not None:   # §43.5" in run and "self.start_update_hook()" in run
    down = src[src.index("    def shutdown(self):"):]
    assert "self.update_hook.stop()" in down[:down.index("os._exit(0)")]


# --- the checks (§43.4 rules 4 and 5, §43.8, §43.10) ---------------------------------------------------------------

def test_accepted_writes_the_pending_request_and_the_audit_log(hook):
    ans = ask(hook.h, op="update", target="latest")
    assert ans == {"ok": True, "state": "accepted", "req_id": ans["req_id"]}
    pend = pending(hook.state)
    assert pend == {"v": 1, "req_id": ans["req_id"], "source": "cell-local", "target": "latest", "from_version": CUR,
                    "state": "accepted", "t": pend["t"], "exempt": False}
    (rec,) = audit(hook.state)
    assert rec == {"t": rec["t"], "req_id": ans["req_id"], "source": "cell-local", "target": "latest", "state":
                   "accepted", "from": CUR, "exempt": False}
    assert ("update.accepted", {"req_id": ans["req_id"], "source": "cell-local", "code": None}) in hook.p.events


def test_an_equal_target_is_up_to_date_with_the_version(hook):
    assert ask(hook.h, op="update", target=CUR) == {"ok": False, "err": "up_to_date", "version": CUR}
    assert ask(hook.h, op="update", target=CUR + "+build.9")["err"] == "up_to_date"   # build metadata ignored


@pytest.mark.parametrize("via", ["cli", "cell-local"])
def test_a_lower_target_is_refused_from_every_source(hook, via):
    assert ask(hook.h, via, op="update", target="0.59.169") == {"ok": False, "err": "downgrade_refused"}
    assert ask(hook.h, via, op="update", target=CUR + "-rc.1") == {"ok": False, "err": "downgrade_refused"}
    assert pending(hook.state) is None


def test_a_rolled_back_version_is_refused_for_every_source_but_cli(hook):
    path = amdx._su_pin_path("cell01")
    pin = json.loads(pathlib.Path(path).read_text())
    amdx._su_pin_write("cell01", dict(pin, rolled_back=[NEW]))
    assert ask(hook.h, "cell-local", op="update", target=NEW) == {"ok": False, "err": "version_unknown"}
    assert ask(hook.h, "cli", op="update", target=NEW)["ok"] is True


def test_the_current_version_is_the_pins_else_the_launchers(hook):
    os.unlink(amdx._su_pin_path("cell01"))                 # no pin yet (D8): the manual install the launcher runs
    assert ask(hook.h, op="update", target=amdx.__version__)["err"] == "up_to_date"


def test_a_pin_it_cant_read_is_never_acted_on(hook):
    path = amdx._su_pin_path("cell01")
    os.chmod(path, 0o644)
    assert ask(hook.h, op="update", target="latest") == {"ok": False, "err": "stage_failed"}
    os.chmod(path, 0o600)
    pathlib.Path(path).write_text("{not json")
    assert ask(hook.h, op="update", target="latest") == {"ok": False, "err": "stage_failed"}


@pytest.mark.parametrize("doc", [None, {"v": 1, "pid": 1, "version": "0.59.169"},
                                 {"v": 1, "pid": "self", "version": "x"}])
def test_no_launcher_to_run_it_is_cannot_restart(hook, doc):
    path = os.path.join(hook.state, amdx.SU_LAUNCHER_FILE)
    os.unlink(path)
    if doc is not None:
        amdx.pf_write_private(path, json.dumps(dict(doc, pid=os.getpid() if doc["pid"] == "self" else doc["pid"]))
                              .encode())
    assert ask(hook.h, op="update", target="latest") == {"ok": False, "err": "cannot_restart"}


def test_one_request_at_a_time_is_busy(hook):
    assert ask(hook.h, op="update", target="latest")["ok"] is True
    assert ask(hook.h, op="update", target=NEW) == {"ok": False, "err": "busy"}


def test_a_cli_request_replaces_a_waiting_cell_local_one(hook):
    first = ask(hook.h, "cell-local", op="update", target="latest")["req_id"]
    second = ask(hook.h, "cli", op="update", target=NEW)
    assert second["ok"] is True and pending(hook.state)["req_id"] == second["req_id"]
    recs = audit(hook.state)
    assert {"req_id": first, "state": "refused", "code": "cancelled"}.items() <= recs[-2].items()
    assert recs[-1]["req_id"] == second["req_id"] and recs[-1]["state"] == "accepted"


def test_a_cli_request_never_replaces_a_cli_one_and_cell_local_never_any(hook):
    assert ask(hook.h, "cli", op="update", target="latest")["ok"] is True
    assert ask(hook.h, "cli", op="update", target=NEW)["err"] == "busy"
    assert ask(hook.h, "cell-local", op="update", target=NEW)["err"] == "busy"


# --- update_cancel (§43.5) ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("via", ["cli", "cell-local"])
def test_nothing_to_cancel_is_not_cancellable(hook, via):
    assert ask(hook.h, via, op="update_cancel") == {"ok": False, "err": "not_cancellable"}


@pytest.mark.parametrize("first,canceller,ok", [("cell-local", "cell-local", True), ("cell-local", "cli", True),
                                                ("cli", "cli", True), ("cli", "cell-local", False)])
def test_the_cancel_matrix(hook, first, canceller, ok):
    rid = ask(hook.h, first, op="update", target="latest")["req_id"]
    ans = ask(hook.h, canceller, op="update_cancel")
    if ok:
        assert ans == {"ok": True, "state": "cancelled", "req_id": rid} and pending(hook.state) is None
        assert {"req_id": rid, "state": "refused", "code": "cancelled"}.items() <= audit(hook.state)[-1].items()
    else:
        assert ans == {"ok": False, "err": "not_cancellable"} and pending(hook.state)["req_id"] == rid


def test_a_request_cancelled_while_it_stages_leaves_nothing(hook, key, monkeypatch):  # noqa: F811
    hook.cell.origin.release(key, NEW)
    started, go = threading.Event(), threading.Event()
    real = amdx._su_stage

    def slow(*a, **k):
        res = real(*a, **k)
        started.set()
        go.wait(10)
        return res
    monkeypatch.setattr(amdx, "_su_stage", slow)
    rid = ask(hook.h, op="update", target=NEW)["req_id"]
    hook.jobs.tick()
    assert started.wait(10)
    assert ask(hook.h, op="update_cancel")["state"] == "cancelled"
    go.set()
    hook.jobs.thread.join(10)
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]   # the staged copy is gone again
    assert [r.get("code") for r in audit(hook.state) if r["req_id"] == rid] == [None, "cancelled"]
    assert pending(hook.state) is None


# --- the launcher runs the job (§43.7 steps 2-3; S1c stops after staging) ------------------------------------------

def test_todays_prod_ends_manifest_unavailable(hook):
    rid = ask(hook.h, op="update", target="latest")["req_id"]
    run_job(hook)
    assert pending(hook.state) is None
    out = audit(hook.state)[-1]
    assert out == {"t": out["t"], "req_id": rid, "source": "cell-local", "target": "latest", "state": "refused",
                   "code": "manifest_unavailable", "from": CUR}


def test_a_verified_release_is_staged_then_removed_cannot_restart_before_s1d(hook, key):  # noqa: F811
    hook.cell.origin.release(key, NEW)
    pin_before = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()
    rid = ask(hook.h, op="update", target=NEW)["req_id"]
    run_job(hook)
    assert audit(hook.state)[-1]["code"] == "cannot_restart" and audit(hook.state)[-1]["req_id"] == rid
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]   # nothing staged is left, no swap
    assert pathlib.Path(amdx._su_pin_path("cell01")).read_bytes() == pin_before


@pytest.mark.parametrize("err", ["signature_invalid", "file_mismatch", "version_unknown", "up_to_date",
                                 "downgrade_refused", "stage_failed", "bad_request"])
def test_every_pipeline_code_reaches_the_audit_log(hook, monkeypatch, err):
    monkeypatch.setattr(amdx, "_su_stage", lambda *a, **k: {"ok": False, "err": err})
    ask(hook.h, op="update", target="latest")
    run_job(hook)
    assert audit(hook.state)[-1]["code"] == err


def test_a_pipeline_that_raises_ends_stage_failed(hook, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(amdx, "_su_stage", boom)
    ask(hook.h, op="update", target="latest")
    run_job(hook)
    assert audit(hook.state)[-1]["code"] == "stage_failed" and pending(hook.state) is None


def test_busy_covers_the_whole_request_from_the_pin_read_to_the_answer(hook, monkeypatch):
    """#3179 L3: the request lock is held before _su_stage reads the pin and until the outcome is written; meanwhile
    the hook answers `busy` and a second launcher of the same cell (another island) runs nothing."""
    inside, go, seen = threading.Event(), threading.Event(), {}

    def stage(cell, target, source, **k):
        seen["lock_free"] = ipc.su_lock_free(hook.state, ipc.SU_REQUEST_LOCK)
        seen["state"] = pending(hook.state)["state"]
        inside.set()
        go.wait(10)
        return {"ok": False, "err": "manifest_unavailable"}
    monkeypatch.setattr(amdx, "_su_stage", stage)
    ask(hook.h, op="update", target="latest")
    hook.jobs.tick()
    assert inside.wait(10)
    assert seen == {"lock_free": False, "state": "staging"}
    assert ask(hook.h, op="update", target=NEW)["err"] == "busy"
    other = amdx._SuJobs("cell01", hook.state)            # a second launcher of this cell name
    other.run(pending(hook.state)["req_id"])                # it can't take the lock: nothing happens
    assert pending(hook.state)["state"] == "staging"
    go.set()
    hook.jobs.thread.join(10)
    assert ipc.su_lock_free(hook.state, ipc.SU_REQUEST_LOCK) and pending(hook.state) is None
    assert ask(hook.h, op="update", target="latest")["ok"] is True   # free again after the answer


def test_a_staging_request_whose_launcher_is_gone_is_ended_cannot_restart(hook):
    rid = ask(hook.h, op="update", target="latest")["req_id"]
    pend = pending(hook.state)
    amdx.pf_write_private(os.path.join(hook.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, state="staging")).encode())   # nobody holds the request lock
    assert ask(hook.h, op="update", target="latest")["ok"] is True
    assert {"req_id": rid, "state": "refused", "code": "cannot_restart"}.items() <= audit(hook.state)[-2].items()


def test_an_accepted_request_nobody_ran_in_time_is_ended(hook, monkeypatch):
    rid = ask(hook.h, op="update", target="latest")["req_id"]
    pend = pending(hook.state)
    amdx.pf_write_private(os.path.join(hook.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, t=pend["t"] - amdx.SU_PENDING_STALE_S - 5)).encode())
    called = []
    monkeypatch.setattr(amdx, "_su_stage", lambda *a, **k: called.append(1))
    run_job(hook)                                           # the launcher doesn't run an old one either
    assert called == [] and pending(hook.state) is None
    assert {"req_id": rid, "code": "cannot_restart"}.items() <= audit(hook.state)[-1].items()


def test_a_pending_request_survives_a_restart_and_runs_once(hook):
    rid = ask(hook.h, op="update", target="latest")["req_id"]
    later = amdx._SuJobs("cell01", hook.state)              # the next launch's launcher
    later.tick()
    later.thread.join(30)
    assert [r["code"] for r in audit(hook.state) if r["req_id"] == rid and r["state"] == "refused"] == \
        ["manifest_unavailable"]
    run_job(hook)                                           # nothing left to run
    assert len([r for r in audit(hook.state) if r["req_id"] == rid]) == 2


def test_the_launcher_ticks_its_jobs_in_both_supervisors():
    src = (REPO / "cli" / "amdx.py").read_text()
    for fn in ("def _ipc_supervise(", "def _ipc_supervise_win("):
        body = src[src.index(fn):]
        body = body[:body.index("\ndef ", 10)]
        assert "jobs = _SuJobs.of(proxy_argv) if proxy is not None else None" in body
        assert "jobs.tick()" in body and "jobs.close()" in body


def test_jobs_only_for_a_mesh_cell_whose_state_holds_its_pin(cell):  # noqa: F811
    st = amdx._ipc_state_dir("cell01")
    assert amdx._SuJobs.of(["x", "run", "--agent", "cell01", "--state", st, "--mesh", "m1"]).cell == "cell01"
    assert amdx._SuJobs.of(["x", "run", "--agent", "cell01", "--state", st]) is None
    assert amdx._SuJobs.of(["x", "run", "--agent", "cell01", "--state", "/elsewhere", "--mesh", "m1"]) is None
    assert amdx._SuJobs.of(["x", "run", "--agent", "Bad Name", "--state", st, "--mesh", "m1"]) is None
    assert amdx._SuJobs.of(None) is None


def test_the_launcher_file_names_this_launcher_and_goes_with_it(hook):
    path = os.path.join(hook.state, amdx.SU_LAUNCHER_FILE)
    assert json.loads(pathlib.Path(path).read_text()) == {"v": 1, "pid": os.getpid(), "version": amdx.__version__}
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    hook.jobs.close()
    assert not os.path.exists(path)


# --- the commands ----------------------------------------------------------------------------------------------------

def _main(monkeypatch, argv, home):
    """In process, with its own config home (never the real one)."""
    home = str(home)
    monkeypatch.setenv("XDG_CONFIG_HOME", os.path.join(home, "xdg"))
    monkeypatch.setenv("HOME", os.path.join(home, "home"))
    monkeypatch.setattr(amdx, "_migrate_config", lambda: os.path.join(home, "cfg"))
    monkeypatch.setattr(sys, "argv", ["a4sx"] + argv)
    monkeypatch.setattr(amdx, "_rename_notice", lambda: None)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = amdx.main()
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def outside(monkeypatch):
    for k in (amdx.MESH_SESSION_ENV, "A4SX_HARNESS"):
        monkeypatch.delenv(k, raising=False)


def _cmd(fn, **kw):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = fn(argparse.Namespace(**kw))
    return code, [ln for ln in out.getvalue().splitlines() if ln]


def _ticking(ns):
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            ns.jobs.tick()
            time.sleep(0.05)
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return stop


def test_cell_update_prints_the_codes_and_text_8_in_todays_prod(hook, outside, monkeypatch):
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: "no_terminal")
    stop = _ticking(hook)
    try:
        code, lines = _cmd(amdx.cmd_cell_update, cell=None, target_version=None, cancel=False, json=True)
    finally:
        stop.set()
    assert code == 1
    first, outcome = json.loads(lines[0]), json.loads(lines[1])
    assert first["ok"] is True and first["state"] == "accepted"
    assert outcome["req_id"] == first["req_id"] and outcome["code"] == "manifest_unavailable"
    assert len(lines) == 2                                          # --json: the JSON lines only


def test_cell_update_version_and_cancel(hook, outside, monkeypatch):
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: "no_terminal")
    code, lines = _cmd(amdx.cmd_cell_update, cell="cell01", target_version="0.1.0", cancel=False, json=True)
    assert code == 1 and json.loads(lines[0]) == {"ok": False, "err": "downgrade_refused"}
    code, lines = _cmd(amdx.cmd_cell_update, cell="cell01", target_version=None, cancel=True, json=True)
    assert code == 1 and json.loads(lines[0]) == {"ok": False, "err": "not_cancellable"}


def test_cell_update_names_only_running_cells(hook, outside):
    code, lines = _cmd(amdx.cmd_cell_update, cell="nosuch", target_version=None, cancel=False, json=True)
    assert code == 1 and json.loads(lines[0]) == {"ok": False, "err": "not_running"}
    code, lines = _cmd(amdx.cmd_cell_update, cell="Bad Name", target_version=None, cancel=False, json=True)
    assert json.loads(lines[0]) == {"ok": False, "err": "bad_request"}


def test_cell_update_with_two_cells_and_no_name_is_ambiguous(hook, outside):
    other = amdx._ipc_state_dir("cell02")
    os.makedirs(other, mode=0o700)
    doc = json.loads(pathlib.Path(hook.state, ipc.SU_HOOK_FILE).read_text())
    amdx.pf_write_private(os.path.join(other, amdx.SU_HOOK_FILE), json.dumps(doc).encode())
    code, lines = _cmd(amdx.cmd_cell_update, cell=None, target_version=None, cancel=False, json=True)
    assert json.loads(lines[0]) == {"ok": False, "err": "ambiguous"}


def test_in_a_session_only_the_own_cell(hook, monkeypatch):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(amdx, "_su_own_rows", lambda rows: [])
    code, lines = _cmd(amdx.cmd_cell_update, cell=None, target_version=None, cancel=False, json=True)
    assert json.loads(lines[0]) == {"ok": False, "err": "own_not_found"}
    monkeypatch.setattr(amdx, "_su_own_rows", lambda rows: [r for r in rows if r["name"] == "cell01"])
    code, lines = _cmd(amdx.cmd_cell_update, cell="cell02", target_version=None, cancel=False, json=True)
    assert json.loads(lines[0]) == {"ok": False, "err": "own_only"}
    code, lines = _cmd(amdx.cmd_cell_update, cell=None, target_version=None, cancel=True, json=True)
    assert json.loads(lines[0]) == {"ok": False, "err": "not_cancellable"}


def test_the_own_cell_is_found_by_ancestry(monkeypatch):
    rows = [{"name": "a", "launcher": 500, "harness": 501, "pid": 502}, {"name": "b", "launcher": 600}]
    chain = {os.getppid(): 900, 900: 501}
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"ppid": chain.get(pid, 1)})
    assert amdx._su_own_rows(rows) == [rows[0]]


def test_update_log_prints_the_records(hook, outside):
    ask(hook.h, op="update", target="latest")
    run_job(hook)
    code, lines = _cmd(amdx.cmd_cell_update_log, cell="cell01")
    assert code == 0 and [json.loads(x) for x in lines] == audit(hook.state)
    code, lines = _cmd(amdx.cmd_cell_update_log, cell=None)        # the only running one
    assert code == 0 and len(lines) == 2


def test_a_plain_update_stays_refused_in_a_session_and_cell_update_is_not(monkeypatch, tmp_path):
    """§8.8 (a) / §43.5: `update` in a mesh session is refused as before; `cell update` and `cell update-log` reach
    only the cell's own hook and log."""
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(amdx, "cmd_update", lambda a: pytest.fail("`update` ran in a session"))
    code, _out, err = _main(monkeypatch, ["update"], tmp_path)
    assert code == 1 and amdx.MESH_TEXT_IN_SESSION in err
    ns = argparse.Namespace
    assert amdx._mesh_session_blocks(ns(cmd="update"))
    assert not amdx._mesh_session_blocks(ns(cmd="cell", cell_cmd="update"))
    assert not amdx._mesh_session_blocks(ns(cmd="cell", cell_cmd="update-log"))
    assert amdx._mesh_session_blocks(ns(cmd="cell", cell_cmd="deploy"))


def test_the_commands_parse_and_carry_the_approved_help(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(amdx, "cmd_cell_update", lambda a: seen.append(vars(a)) or 0)
    monkeypatch.setattr(amdx, "cmd_cell_update_log", lambda a: seen.append(vars(a)) or 0)
    for k in (amdx.MESH_SESSION_ENV, "A4SX_HARNESS"):
        monkeypatch.delenv(k, raising=False)
    assert _main(monkeypatch, ["cell", "update", "c1", "--version", "1.2.3"], tmp_path)[0] == 0
    assert seen[-1]["cell"] == "c1" and seen[-1]["target_version"] == "1.2.3" and seen[-1]["cancel"] is False
    assert _main(monkeypatch, ["cell", "update", "--cancel"], tmp_path)[0] == 0 and seen[-1]["cancel"] is True
    assert _main(monkeypatch, ["cell", "update-log"], tmp_path)[0] == 0
    code, _o, err = _main(monkeypatch, ["cell", "update", "--cancel", "--version", "1.2.3"], tmp_path)
    assert code == 2 and "not allowed with" in err
    for flag in ("--base", "--allow-downgrade"):                    # §43.5: a target only
        assert _main(monkeypatch, ["cell", "update", flag, "x"], tmp_path)[0] == 2
    _c, out, _e = _main(monkeypatch, ["cell", "--help"], tmp_path)
    flat = " ".join(out.split())
    assert " ".join(amdx.SU_TEXT_HELP_UPDATE.split()) in flat and " ".join(amdx.SU_TEXT_HELP_LOG.split()) in flat
    _c, out, _e = _main(monkeypatch, ["cell", "update", "--help"], tmp_path)
    flat = " ".join(out.split())
    for t in (amdx.SU_TEXT_HELP_CELL, amdx.SU_TEXT_HELP_VERSION, amdx.SU_TEXT_HELP_CANCEL):
        assert " ".join(t.split()) in flat


def test_every_text_is_cell01s_verbatim_with_its_stamp():
    src = (REPO / "cli" / "amdx.py").read_text()
    assert amdx.SU_TEXT_NO_SIGNED == TEXT_8
    i = src.index("SU_TEXT_NO_SIGNED = (")
    assert src[:i].rstrip().endswith("# tester-approved (cell01, 2026-12-16), verbatim — a4sx msg 9db08ffb")
    block = src[src.index("# --- cell self-update (a4sx-protocol §43): S1c"):src.index("\nA4SX_DOCTOR_OUTSIDE = ")]
    assert "PENDING cell01" not in block
    stamp = "# tester-approved (cell01, 2026-12-16), verbatim — a4sx msg 8f1014e7"
    for name in ("SU_TEXT_HELP_UPDATE", "SU_TEXT_HELP_LOG", "SU_TEXT_HELP_CELL", "SU_TEXT_HELP_VERSION",
                 "SU_TEXT_HELP_CANCEL"):
        j = block.index(f"\n{name} = ")
        assert block[:j].rstrip().endswith(stamp), name
    texts = block[block.index("SU_TEXTS = {"):block.index('    "manifest_unavailable": SU_TEXT_NO_SIGNED,')]
    entries = re.findall(r'\n    "([a-z_]+)": ', texts)
    assert len(entries) == 19 and texts.count(stamp) == 19
    for k in entries:
        assert texts[:texts.index(f'\n    "{k}": ')].rstrip().endswith(stamp), k
    assert set(amdx.SU_TEXTS) >= {"up_to_date", "downgrade_refused", "version_unknown", "signature_invalid",
                                  "file_mismatch", "stage_failed", "cannot_restart", "busy", "rate_limited",
                                  "cancelled", "not_cancellable", "bad_request", "other_user", "unverified",
                                  "manifest_unavailable"}
    # the review, verbatim (rendering: a name keeps its «», a version or a command's value goes in bare)
    assert amdx.SU_TEXT_HELP_UPDATE == ("update this cell's a4sx to the newest signed release (or `--version X.Y.Z`) "
                                        "and restart the cell once its current turn is done; works inside the cell")
    assert amdx.SU_TEXTS["cannot_restart"] == (
        "a4sx can't restart this cell by itself, so it didn't update it. Nothing was changed; update by hand with "
        "`a4sx update` in a normal terminal, then start the cell again.")
    assert amdx.SU_TEXTS["downgrade_refused"].endswith(
        "To go back, run `a4sx update --version {target} --allow-downgrade` in a normal terminal.")


def test_no_new_text_ships_without_cell01_and_text_8_is_verbatim():
    src = (REPO / "cli" / "amdx.py").read_text()
    assert amdx.SU_TEXT_NO_SIGNED == TEXT_8
    i = src.index("SU_TEXT_NO_SIGNED = (")
    assert src[:i].rstrip().endswith("# tester-approved (cell01, 2026-12-16), verbatim — a4sx msg 9db08ffb")
    block = src[src.index("# --- cell self-update (a4sx-protocol §43): S1c"):src.index("\nA4SX_DOCTOR_OUTSIDE = ")]
    assert "PENDING cell01" not in block


# --- the #3180 review fixes ------------------------------------------------------------------------------------------

def test_m1_an_unpinned_cell_keeps_no_pin_after_cannot_restart(hook, key, monkeypatch):  # noqa: F811
    """A cell without a pin gets the D8 pin while it stages; stopping before the swap takes it back (text 12: "Nothing
    was changed")."""
    os.unlink(amdx._su_pin_path("cell01"))
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: hook.cell.run)
    monkeypatch.setattr(amdx, "__version__", CUR)
    hook.jobs.publish()                       # the launcher runs CUR too (else NEW may be its own version)
    hook.cell.origin.release(key, NEW)
    real, seen = amdx._su_stage, {}

    def stage(*a, **k):
        res = real(*a, **k)
        seen["pinned_while_staging"] = os.path.exists(amdx._su_pin_path("cell01"))
        return res
    monkeypatch.setattr(amdx, "_su_stage", stage)
    ask(hook.h, op="update", target=NEW)
    run_job(hook)
    assert seen == {"pinned_while_staging": True}
    assert audit(hook.state)[-1]["code"] == "cannot_restart"
    assert not os.path.exists(amdx._su_pin_path("cell01"))                 # taken back: nothing changed
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]


def test_m1_a_pin_changed_meanwhile_is_never_taken_back(hook, key, monkeypatch):  # noqa: F811
    os.unlink(amdx._su_pin_path("cell01"))
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: hook.cell.run)
    monkeypatch.setattr(amdx, "__version__", CUR)
    hook.jobs.publish()                       # the launcher runs CUR (else NEW may be its own version)
    hook.cell.origin.release(key, NEW)
    real = amdx._su_stage

    def stage(*a, **k):
        res = real(*a, **k)
        pin = json.loads(pathlib.Path(amdx._su_pin_path("cell01")).read_text())
        amdx._su_pin_write("cell01", dict(pin, rolled_back=["0.59.1"]))     # someone else's change
        return res
    monkeypatch.setattr(amdx, "_su_stage", stage)
    ask(hook.h, op="update", target=NEW)
    run_job(hook)
    assert os.path.exists(amdx._su_pin_path("cell01"))


def test_m1_stage_says_which_pin_it_made(hook, key, monkeypatch):  # noqa: F811
    hook.cell.origin.release(key, NEW)
    assert amdx._su_stage("cell01", NEW, "cli")["pin_created"] is None   # pinned already: none made


def _big_log(state, n_old_mb=17):
    """A log over 16 MB: old filler (100 days) first, then recent records."""
    old = int(time.time()) - 100 * 86400
    line = (json.dumps({"t": old, "req_id": "u-old", "source": "cell-local", "target": "latest", "state": "refused",
                        "code": "busy", "pad": "x" * 900}) + "\n").encode()
    with open(os.path.join(state, ipc.SU_AUDIT_FILE), "ab") as f:
        for _ in range(n_old_mb * 1024 * 1024 // len(line) + 1):
            f.write(line)
    os.chmod(os.path.join(state, ipc.SU_AUDIT_FILE), 0o600)


def test_m2_both_sides_read_the_newest_records_of_a_log_over_16mb(hook):
    _big_log(hook.state)
    assert os.path.getsize(os.path.join(hook.state, ipc.SU_AUDIT_FILE)) > 16 << 20
    for i in range(4):
        ipc.su_audit_append(hook.state, {"t": int(time.time()), "req_id": f"n{i}", "source": "cell-local",
                                         "target": "latest", "state": "accepted", "exempt": False})
    assert ask(hook.h, op="update", target="latest") == {"ok": False, "err": "rate_limited"}   # proxy: the newest
    ipc.su_audit_append(hook.state, {"t": int(time.time()), "req_id": "n3", "source": "cell-local", "target": "latest",
                                     "state": "refused", "code": "manifest_unavailable"})
    assert amdx._su_audit_lines(hook.state)[-1]["req_id"] == "n3"                             # CLI: the newest too
    assert amdx._su_outcome(hook.state, "n3", wait=0)["code"] == "manifest_unavailable"


def test_m2_trim_streams_the_whole_file_and_keeps_every_record_inside_90_days(hook):
    now = int(time.time())
    pad = "y" * 900
    path = os.path.join(hook.state, ipc.SU_AUDIT_FILE)
    with open(path, "ab") as f:                    # ~18 MB, all within 90 days: more than one 16-MB read
        for i in range(20000):
            f.write((json.dumps({"t": now - 30 * 86400, "req_id": f"k{i}", "source": "cli", "target": "latest",
                                 "state": "refused", "code": "busy", "pad": pad}) + "\n").encode())
        f.write(b"not json\n")
    ipc.su_audit_trim(hook.state, now)
    with open(path, "rb") as f:
        lines = f.read().splitlines()
    assert len(lines) == 20000 and b"not json" not in lines[-1]              # every record kept, the junk line gone
    assert json.loads(lines[0])["req_id"] == "k0"


def test_m2_the_hard_cap_drops_the_oldest_but_never_the_last_1000(hook):
    now = int(time.time())
    path = os.path.join(hook.state, ipc.SU_AUDIT_FILE)
    with open(path, "ab") as f:
        for i in range(3000):
            f.write((json.dumps({"t": now - 86400, "req_id": f"c{i}", "source": "cli", "target": "latest",
                                 "state": "refused", "code": "busy", "pad": "z" * 200}) + "\n").encode())
    ipc.su_audit_trim(hook.state, now, cap=1000 * 300)
    recs = ipc.su_audit_read(hook.state)
    assert recs[-1]["req_id"] == "c2999" and 1000 <= len(recs) < 3000
    assert os.path.getsize(path) <= 1000 * 300 or len(recs) == 1000
    ipc.su_audit_trim(hook.state, now, cap=10)                   # a cap below 1,000 records: the floor holds
    assert len(ipc.su_audit_read(hook.state)) == 1000


def test_m2_the_proxy_trims_when_an_append_passes_the_cap(hook, monkeypatch):
    monkeypatch.setattr(ipc, "SU_AUDIT_CAP", 2000)
    for i in range(1100):
        ipc.su_audit_append(hook.state, {"t": int(time.time()) - 200 * 86400, "req_id": f"o{i}", "source": "cli",
                                         "target": "latest", "state": "refused", "code": "busy"})
    ask(hook.h, op="update", target="0.1.0")                      # one more record through the hook
    assert len(ipc.su_audit_read(hook.state)) == 1000


def test_l1_a_failed_outcome_write_never_leaks_the_staged_copy(hook, key, monkeypatch):  # noqa: F811
    hook.cell.origin.release(key, NEW)

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(amdx, "_su_audit_append", boom)
    ask(hook.h, op="update", target=NEW)
    run_job(hook)
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]


def test_l1_the_sweep_removes_only_old_unpinned_staged_copies(hook):
    root = str(hook.cell.root)
    stale = amdx._su_new_copy(root, NEW, {"a4sx.py": s1b._cli(NEW), "ipc_proxy.py": s1b.SIB}, "staged")
    fresh = amdx._su_new_copy(root, "0.59.172", {"a4sx.py": s1b._cli("0.59.172"), "ipc_proxy.py": s1b.SIB}, "staged")
    manual = amdx._su_new_copy(root, "0.59.173", {"a4sx.py": s1b._cli("0.59.173"), "ipc_proxy.py": s1b.SIB}, "manual")
    pinned = amdx._su_new_copy(root, "0.59.174", {"a4sx.py": s1b._cli("0.59.174"), "ipc_proxy.py": s1b.SIB}, "staged")
    amdx._su_pin_init("cell02", pinned)                       # another cell runs from it
    old = time.time() - 2 * amdx.SU_SWEEP_AGE_S
    for c in (stale, manual, pinned):
        os.utime(os.path.join(root, "copies", c["id"], amdx.SU_COPY_META), (old, old))
    assert amdx._su_sweep_staged(root) == [stale["id"]]
    assert set(s1b._copies(hook.cell)) == {hook.cell.run["id"], fresh["id"], manual["id"], pinned["id"]}


def test_l1_the_launcher_sweeps_when_it_starts(hook, monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_su_sweep_staged", lambda root=None, now=None: seen.append(1) or [])
    amdx._SuJobs("cell01", hook.state).publish()
    assert seen == [1]


def test_l2_the_cli_talks_only_to_its_own_hook_socket(hook, outside, tmp_path):
    (t,) = amdx._su_hooks_running()
    assert amdx._su_hook_call(t, {"v": 1, "op": "update_cancel"}) == {"ok": False, "err": "not_cancellable"}
    assert amdx._su_hook_call(dict(t, pid=t["pid"] + 1), {"v": 1, "op": "update_cancel"}) is None   # not that proxy
    link = tmp_path / "l.sock"
    os.symlink(t["sock"], link)
    assert amdx._su_hook_call(dict(t, sock=str(link)), {"v": 1, "op": "update_cancel"}) is None    # a link
    assert amdx._su_hook_call(dict(t, sock="relative.sock"), {"v": 1, "op": "update_cancel"}) is None
    os.chmod(hook.rt, 0o755)
    try:
        assert amdx._su_hook_call(t, {"v": 1, "op": "update_cancel"}) is None    # not in a private folder
    finally:
        os.chmod(hook.rt, 0o700)


def test_l2_another_users_server_is_refused(hook, outside, monkeypatch):
    (t,) = amdx._su_hooks_running()
    monkeypatch.setattr(amdx, "pf_peer_cred", lambda c: (t["pid"], os.getuid() + 1))
    assert amdx._su_hook_call(t, {"v": 1, "op": "update_cancel"}) is None


def test_l3_a_reused_pid_is_neither_a_hook_nor_an_ancestor(hook, outside):
    pub = os.path.join(hook.state, ipc.SU_HOOK_FILE)
    doc = json.loads(pathlib.Path(pub).read_text())
    assert [r["launcher"] for r in amdx._su_hooks_running()] == [os.getpid()]
    amdx.pf_write_private(pub, json.dumps(dict(doc, launcher_start="1")).encode())
    assert [r["launcher"] for r in amdx._su_hooks_running()] == [None]    # recorded start differs: not that one
    amdx.pf_write_private(pub, json.dumps(dict(doc, start="1")).encode())
    assert amdx._su_hooks_running() == []                                    # the proxy pid was reused


def test_l4_an_unclaimed_request_ends_on_the_timer_cannot_restart(hook, monkeypatch):
    rid = ask(hook.h, op="update", target="latest")["req_id"]
    os.unlink(os.path.join(hook.state, amdx.SU_LAUNCHER_FILE))           # the launcher is gone
    hook.h.sweep()                                                         # what the timer runs
    assert pending(hook.state) is None
    assert {"req_id": rid, "state": "refused", "code": "cannot_restart"}.items() <= audit(hook.state)[-1].items()


def test_l4_a_launcher_that_doesnt_take_it_in_time(hook, monkeypatch):
    rid = ask(hook.h, op="update", target="latest")["req_id"]
    hook.h.sweep()
    assert pending(hook.state)["req_id"] == rid                            # still in time
    pend = pending(hook.state)
    amdx.pf_write_private(os.path.join(hook.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, t=pend["t"] - ipc.SU_UNCLAIMED_S - 1)).encode())
    hook.h.sweep()
    assert pending(hook.state) is None and audit(hook.state)[-1]["code"] == "cannot_restart"


def test_l4_the_sweep_loop_runs_and_stop_ends_it(cell, monkeypatch):  # noqa: F811
    """A named loop with a stop Event, never a threading.Timer; stop() ends and joins both of the hook's threads."""
    monkeypatch.setattr(ipc, "SU_TIMER_S", 0.05)
    rt = _short_dir()
    try:
        h = ipc.UpdateHook(StandIn(), os.path.join(rt, ipc.SU_HOOK_SOCK), amdx._ipc_state_dir("cell01"))
        calls = []
        monkeypatch.setattr(h, "sweep", lambda: calls.append(1))
        h.start()
        assert [t.name for t in h.threads] == ["update-hook", "update-hook-sweep"]
        assert not any(isinstance(t, threading.Timer) for t in h.threads)
        deadline = time.monotonic() + 5
        while not calls and time.monotonic() < deadline:
            time.sleep(0.02)
        assert calls
        h.stop()
        assert not any(t.is_alive() for t in h.threads)
    finally:
        _cleanup(rt)


def test_l5_a_held_state_lock_turns_the_hook_off_never_the_proxy(cell, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ipc, "SU_LOCK_BOUND_S", 0.2)
    state = amdx._ipc_state_dir("cell01")
    rt = _short_dir()
    p = StandIn()
    p.rt, p.state = rt, state
    try:
        with amdx._SuStateLock(state, amdx.SU_STATE_LOCK, wait=0):
            t0 = time.monotonic()
            ipc.Proxy.start_update_hook(p)
            assert time.monotonic() - t0 < 5
        assert p.update_hook is None and p.events[-1] == ("update_hook_off", {"error": "BlockingIOError"})
        assert not os.path.exists(os.path.join(rt, ipc.SU_HOOK_SOCK))
    finally:
        _cleanup(rt)


def test_l5_the_trims_temp_file_is_a_new_regular_file():
    src = (REPO / "cli" / "ipc_proxy.py").read_text()
    body = src[src.index("def su_audit_trim("):src.index("def su_local_counts(")]
    assert "secrets.token_hex(8)" in body and "pf_open_regular(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL" in body


@pytest.mark.parametrize("line", [b'{"v":1,"v":1,"op":"update_cancel"}', b'{"v":1,"op":"update","op":"update",'
                                  b'"target":"latest"}', b'{"v":1.0,"op":"update_cancel"}',
                                  b'{"v":true,"op":"update_cancel"}'])
def test_n1_duplicate_keys_and_a_v_that_isnt_the_int_1_are_bad_requests(line):
    assert ipc.UpdateHook.parse(line) is None


# --- the approved texts in the person's terminal -------------------------------------------------------------------

def _cmd_err(fn, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fn(argparse.Namespace(**kw))
    return code, out.getvalue(), err.getvalue()


def test_text_8_in_todays_prod(hook, outside, monkeypatch):
    stop = _ticking(hook)
    try:
        code, out, err = _cmd_err(amdx.cmd_cell_update, cell=None, target_version=None, cancel=False)
    finally:
        stop.set()
    assert code == 1 and out == "" and err == f"a4sx: {TEXT_8}\n"


@pytest.mark.parametrize("target,code,text", [
    (CUR, "up_to_date", f"This cell already runs a4sx {CUR}. Nothing was changed."),
    ("0.59.100", "downgrade_refused", "a4sx doesn't go back to an older version this way. Nothing was changed. To go "
     "back, run `a4sx update --version 0.59.100 --allow-downgrade` in a normal terminal.")])
def test_the_hooks_refusals_are_said_in_cell01s_words(hook, outside, target, code, text):
    rc, out, err = _cmd_err(amdx.cmd_cell_update, cell="cell01", target_version=target, cancel=False)
    assert rc == 1 and err == f"a4sx: {text}\n"


def test_cancel_texts(hook, outside):
    rc, out, err = _cmd_err(amdx.cmd_cell_update, cell="cell01", target_version=None, cancel=True)
    assert rc == 1 and err == "a4sx: There's no update request of this cell that can still be cancelled.\n"
    ask(hook.h, op="update", target="latest")
    rc, out, err = _cmd_err(amdx.cmd_cell_update, cell="cell01", target_version=None, cancel=True)
    assert rc == 0 and out == "The update request was cancelled.\n"


def test_not_running_names_the_cell_bare_in_its_command(hook, outside):
    rc, out, err = _cmd_err(amdx.cmd_cell_update, cell="nosuch", target_version=None, cancel=False)
    assert err == ("a4sx: No running cell here can take an update request: start it with "
                   "`a4sx launch --cell nosuch` first.\n")


@pytest.mark.parametrize("code,kw,text", [
    ("cannot_restart", {}, "a4sx can't restart this cell by itself, so it didn't update it. Nothing was changed; "
     "update by hand with `a4sx update` in a normal terminal, then start the cell again."),
    ("own_only", {"name": "cell02"}, "Inside a cell, `a4sx cell update` acts on this cell only; for «cell02», run it "
     "in a normal terminal. Nothing was changed."),
    ("unverified", {}, "a4sx couldn't confirm that this request comes from the user account the cell runs under, so "
     "it was refused. Nothing was changed."),
    ("version_unknown", {"target": "0.59.180"}, "There's no signed a4sx release 0.59.180 this cell can update to. "
     "Nothing was changed."),
    ("downgrade_refused", {"target": "latest", "version": "0.59.1"}, "a4sx doesn't go back to an older version this "
     "way. Nothing was changed. To go back, run `a4sx update --version 0.59.1 --allow-downgrade` in a normal "
     "terminal."),
    ("version_unknown", {"target": "latest"}, None),               # no version to name: the code is shown
    ("not_a_code", {}, None)])
def test_su_text_fills_in_only_what_it_may(code, kw, text):
    assert amdx._su_text(code, **kw) == text


def test_a_latest_downgrade_names_the_verified_version(hook, monkeypatch):
    monkeypatch.setattr(amdx, "_su_stage", lambda *a, **k: {"ok": False, "err": "downgrade_refused",
                                                            "version": "0.59.160"})
    ask(hook.h, op="update", target="latest")
    run_job(hook)
    rec = audit(hook.state)[-1]
    assert rec["code"] == "downgrade_refused" and rec["version"] == "0.59.160"


# --- the delta review (D1-D3) and the thread guard -------------------------------------------------------

def test_d1_a_cli_request_that_replaced_a_staging_one_waits_for_the_busy_launcher(hook, monkeypatch):
    """The reviewer's sequence: cell-local accepted and staging; `cli` replaces it; 120 s pass while the launcher still
    ends the old job; the new one is not ended cannot_restart, and the launcher runs it once the old job is done."""
    inside, go = threading.Event(), threading.Event()
    calls = []

    def stage(cell, target, source, **k):
        calls.append(source)
        if len(calls) == 1:
            inside.set()
            go.wait(10)
        return {"ok": False, "err": "manifest_unavailable"}
    monkeypatch.setattr(amdx, "_su_stage", stage)
    old = ask(hook.h, "cell-local", op="update", target="latest")["req_id"]
    hook.jobs.tick()
    assert inside.wait(10)
    new = ask(hook.h, "cli", op="update", target="latest")["req_id"]
    pend = pending(hook.state)
    amdx.pf_write_private(os.path.join(hook.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, t=pend["t"] - ipc.SU_UNCLAIMED_S - 30)).encode())
    hook.h.sweep()                                        # the launcher holds the request lock: not unclaimed
    assert pending(hook.state)["req_id"] == new
    go.set()
    hook.jobs.thread.join(10)
    hook.h.sweep()                                        # right after the old job: still waiting for its tick
    assert pending(hook.state)["req_id"] == new
    run_job(hook)
    assert calls == ["cell-local", "cli"]
    codes = {r["req_id"]: r.get("code") for r in audit(hook.state) if r["state"] == "refused"}
    assert codes == {old: "cancelled", new: "manifest_unavailable"}


def test_d1_a_replaced_job_stops_before_its_next_write(hook, key):  # noqa: F811
    """The old job's next write (recorded first, D2) finds it replaced and stops there: nothing is staged for it."""
    hook.cell.origin.release(key, NEW)
    real = amdx._SuJobs._record

    def record(self, rid, kind, what):
        if kind == "copy":   # the person's request replaces it right before its copy is written
            ask(hook.h, "cli", op="update", target=NEW)
        return real(self, rid, kind, what)
    amdx._SuJobs._record, saved = record, real
    try:
        ask(hook.h, "cell-local", op="update", target=NEW)
        run_job(hook)
    finally:
        amdx._SuJobs._record = saved
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]
    assert pending(hook.state)["source"] == "cli"


def test_d2_writes_are_recorded_before_they_happen(hook, key, monkeypatch):  # noqa: F811
    hook.cell.origin.release(key, NEW)
    seen = []
    real_new = amdx._su_new_copy

    def new_copy(root, version, files, source, cid=None):
        seen.append((cid, pending(hook.state).get("undo")))
        return real_new(root, version, files, source, cid=cid)
    monkeypatch.setattr(amdx, "_su_new_copy", new_copy)
    ask(hook.h, op="update", target=NEW)
    run_job(hook)
    (cid, undo), = seen
    assert undo == {"copy": cid} and cid.startswith(NEW + "_")


def test_d2_the_undo_runs_before_the_outcome_is_written(hook, key, monkeypatch):  # noqa: F811
    hook.cell.origin.release(key, NEW)
    real = amdx._su_audit_append
    at_outcome = []

    def append(state, rec):
        if rec.get("code") == "cannot_restart":
            at_outcome.append(s1b._copies(hook.cell))
        return real(state, rec)
    monkeypatch.setattr(amdx, "_su_audit_append", append)
    ask(hook.h, op="update", target=NEW)
    run_job(hook)
    assert at_outcome == [[hook.cell.run["id"]]]           # the staged copy was already gone
    assert "undo_pending" not in audit(hook.state)[-1]


def test_d2_an_undo_that_cant_finish_is_kept_and_no_text_says_nothing_changed(hook, key, monkeypatch, outside):  # noqa: F811
    hook.cell.origin.release(key, NEW)
    with monkeypatch.context() as m:
        m.setattr(amdx, "_su_remove_copy", lambda root, rec, wait=None: None)   # e.g. the lock stayed held
        stop = _ticking(hook)
        try:
            _rc, out, err = _cmd_err(amdx.cmd_cell_update, cell="cell01", target_version=NEW, cancel=False)
        finally:
            stop.set()
            time.sleep(0.2)
    rec = audit(hook.state)[-1]
    assert rec["code"] == "cannot_restart" and rec["undo_pending"] is True
    assert err == "a4sx: cannot_restart\n"                 # the bare code: text 12 would say "Nothing was changed"
    kept = json.loads(pathlib.Path(hook.state, amdx.SU_UNDO_FILE).read_text())
    staged = [c for c in s1b._copies(hook.cell) if c != hook.cell.run["id"]]
    assert [i["undo"] for i in kept["items"]] == [{"copy": staged[0]}]   # S1d: the v2 list of records
    amdx._SuJobs("cell01", hook.state).publish()            # the next launcher can remove it
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]
    assert not os.path.exists(os.path.join(hook.state, amdx.SU_UNDO_FILE))


def test_d2_a_launcher_that_died_mid_staging_leaves_its_writes_to_the_next_one(hook, key, monkeypatch):  # noqa: F811
    hook.cell.origin.release(key, NEW)
    rid = ask(hook.h, op="update", target=NEW)["req_id"]
    pend = pending(hook.state)
    amdx.pf_write_private(os.path.join(hook.state, amdx.SU_PENDING_FILE),
                          json.dumps(dict(pend, state="staging")).encode())
    jobs = amdx._SuJobs("cell01", hook.state)
    jobs.undo = {}
    res = amdx._su_stage("cell01", NEW, "cell-local", on_write=lambda k, w: jobs._record(rid, k, w))
    assert res["ok"]                                        # staged, then the launcher "dies" (lock free)
    hook.h.sweep()
    rec = audit(hook.state)[-1]
    assert rec["req_id"] == rid and rec["code"] == "cannot_restart" and rec["undo_pending"] is True
    kept = json.loads(pathlib.Path(hook.state, ipc.SU_UNDO_FILE).read_text())
    assert kept == {"v": 2, "items": [{"req_id": rid, "undo": {"copy": res["copy"]["id"]}}]}
    amdx._SuJobs("cell01", hook.state).publish()            # the next launcher
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]
    assert not os.path.exists(os.path.join(hook.state, ipc.SU_UNDO_FILE))


def test_d2_a_recorded_copy_a_pin_names_is_never_removed(hook):
    left = amdx._su_undo("cell01", {"copy": hook.cell.run["id"]})
    # S1d carry-over: a copy that is still there counts as remaining (never as gone because a pin names it)
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]] and left == {"copy": hook.cell.run["id"]}


def test_d3_past_the_cap_the_log_is_trimmed_to_three_quarters(hook):
    now = int(time.time())
    path = os.path.join(hook.state, ipc.SU_AUDIT_FILE)
    with open(path, "ab") as f:
        for i in range(4000):
            f.write((json.dumps({"t": now - 86400, "req_id": f"c{i}", "source": "cli", "target": "latest",
                                 "state": "refused", "code": "busy", "pad": "z" * 200}) + "\n").encode())
    size = os.path.getsize(path)
    cap = size - 1000
    ipc.su_audit_trim(hook.state, now, cap=cap)
    after = os.path.getsize(path)
    assert after <= cap * 3 // 4 and after > cap * 3 // 4 - 400
    ipc.su_audit_trim(hook.state, now, cap=cap)              # under the cap now: nothing to do
    assert os.path.getsize(path) == after


def test_the_thread_guard_knows_and_stops_the_hooks_loops(cell, monkeypatch):  # noqa: F811
    from tests import _ipc_proxy_threads as guard
    assert {"_accept", "_sweep_loop"} <= guard.PROXY_LOOPS
    rt = _short_dir()
    try:
        p = StandIn()
        p.rt, p.state = rt, amdx._ipc_state_dir("cell01")
        ipc.Proxy.start_update_hook(p)
        names = {d.split(": ")[1].split(" ")[0] for _t, d in guard.proxy_loop_threads()}
        assert {"_accept", "_sweep_loop"} <= names
        assert guard.stop_proxy_threads(p) == []
        assert not any(t.is_alive() for t in p.update_hook.threads)
    finally:
        _cleanup(rt)
