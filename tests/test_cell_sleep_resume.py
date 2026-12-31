"""`a4sx cell sleep` / `a4sx cell resume` (the cell wake hook's routine, 2026-11-30): the proxy side (MeshMode.sleep_cmd,
resume_cmd, cell-state.json) and the CLI side (the target, the signal, the confirmation, the wait for messages)."""
from __future__ import annotations

import json
import os
import pathlib
import signal
import sys
import threading
import time

import pytest
from tests._builders import load_python_module

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, clean_store, ipc, link_between, nodes, reg, rec_of, wait_for  # noqa: E402,F401

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load():
    return load_python_module(ROOT / "cli" / "amdx.py", "amdx_cell_sleep", cache=False)


amdx = _load()


def _state(m):
    with open(os.path.join(m.ident.dir, ipc.MESH_CELL_STATE_FILE)) as f:
        return json.load(f)


# ---- the proxy ----------------------------------------------------------------------------------------------------
def test_sleep_leaves_the_mesh_and_resume_comes_back(nodes, reg):
    a, b = nodes("alice"), nodes("bob")
    la = link_between(a, b)
    assert la is not None
    rec_of(reg, a)
    a.sleep_cmd()
    st = _state(a)
    assert st["asleep"] is True and st["seq"] == 1 and st["instance_id"] == a.iid and st["pid"] == os.getpid()
    assert (MESH, a.iid) not in reg.records                # peers see it offline at once
    assert wait_for(lambda: not la.alive and b.iid not in a.direct, timeout=5)
    assert any(e["code"] == "leaving" for e in a.host.ev("mesh_link_down"))
    assert a.own_ok() == "leaving"
    time.sleep(0.4)                                        # no publish, no dial while asleep
    assert (MESH, a.iid) not in reg.records and b.iid not in a.direct and a.iid not in b.direct
    n = len(reg.mints)
    a.resume_cmd()
    st = _state(a)
    assert st["asleep"] is False and st["seq"] == 2
    assert len(reg.mints) == n + 1 and a.own_ok() is None
    assert wait_for(lambda: (MESH, a.iid) in reg.records, timeout=5)
    assert link_between(a, b, timeout=15)


def test_a_second_sleep_is_confirmed_and_changes_nothing(nodes, reg):
    a = nodes("alice")
    a.sleep_cmd()
    a.sleep_cmd()
    assert _state(a)["seq"] == 2 and _state(a)["asleep"] is True
    assert len(a.host.ev("mesh_asleep")) == 1


def test_resume_on_an_awake_cell_still_runs_the_fast_path(nodes, reg):
    """The wake routine runs it first after every freeze, slept or not."""
    a = nodes("alice")
    n = len(reg.mints)
    a.resume_cmd()
    assert _state(a)["asleep"] is False and _state(a)["seq"] == 1 and len(reg.mints) == n + 1


def test_an_arriving_message_is_counted_never_its_text(nodes):
    a, b = nodes("alice"), nodes("bob")
    assert link_between(a, b)
    b.direct[a.iid].send({"v": 1, "op": "msg", "msg_id": "m-1", "body": "secret body text"})
    assert wait_for(lambda: a.msgs_in == 1, timeout=5)
    st = _state(a)
    assert st["msgs_in"] == 1 and isinstance(st["msgs_in_at"], float)
    raw = open(os.path.join(a.ident.dir, ipc.MESH_CELL_STATE_FILE)).read()
    assert "secret" not in raw and "m-1" not in raw and "bob" not in raw
    assert os.stat(os.path.join(a.ident.dir, ipc.MESH_CELL_STATE_FILE)).st_mode & 0o077 == 0


def test_an_asleep_cell_refuses_an_incoming_link(nodes, reg):
    a, b = nodes("alice", wants=False), nodes("bob", wants=False)   # neither dials on its own: only the test does
    rec = rec_of(reg, a)
    a.sleep_cmd()
    port = a.listen_sock.getsockname()[1]
    assert b.dial_tls(rec, "127.0.0.1", port) is None
    assert a.iid not in b.direct and b.iid not in a.direct


def test_the_clock_watch_rests_while_asleep(nodes, monkeypatch):
    real = ipc.mesh_clocks
    skip = [0.0]
    monkeypatch.setattr(ipc, "mesh_clocks", lambda: (lambda w, b, m: (w + skip[0], b + skip[0], m))(*real()))
    a = nodes("alice", timing={"clock_watch_s": 0.05, "freeze_gap_s": 5.0})
    time.sleep(0.15)
    a.sleep_cmd()
    skip[0] += 3600
    time.sleep(0.2)
    assert not a.host.ev("mesh_resumed")
    a.resume_cmd()                                         # the watch did run: awake, the next jump resumes
    time.sleep(0.15)
    skip[0] += 3600
    assert wait_for(lambda: a.host.ev("mesh_resumed"), timeout=5)


def test_asleep_nothing_reaches_the_registry(nodes, reg):
    """#2557 review S5: a mint counts as the cell running on the server; no poll, check or publish either."""
    a = nodes("alice", timing={"token_refresh_s": 0.3, "revocations_wait_s": 1})
    a.sleep_cmd()
    time.sleep(1.2)                                        # polls already in flight end (waits: 1 s)
    n = len(reg.calls)
    time.sleep(0.7)
    assert reg.calls[n:] == [], reg.calls[n:]
    assert a.publish() is None and (MESH, a.iid) not in reg.records


def test_a_link_or_via_that_comes_up_while_asleep_is_closed(nodes):
    """#2557 review S3: a dial or accept that was in flight when the sleep came."""
    from test_ipc_proxy_mesh import FakeLink
    a = nodes("solo", start=False)
    a.asleep = True
    peer = "ins_" + "6" * 32

    class Sock:
        closed = False

        def close(self):
            Sock.closed = True
    link = FakeLink(peer)
    link.sock = Sock()
    assert a._link_up(link) is False and Sock.closed and peer not in a.direct
    sess = FakeLink(peer)
    sess.relay_link = FakeLink("ins_" + "7" * 32)
    assert a._via_up(sess) is False and sess.closed == "leaving" and peer not in a.vias


def test_who_asked_is_in_the_event(nodes):
    a = nodes("alice")
    with open(os.path.join(a.ident.dir, ipc.MESH_CELL_CMD_FILE), "w") as f:
        json.dump({"by": "cell", "pid": 4321, "ppid": 4320, "at": 1}, f)
    a.sleep_cmd()
    assert a.host.ev("mesh_asleep")[-1] == {"by": "cell", "pid": 4321, "ppid": 4320}
    assert not os.path.exists(os.path.join(a.ident.dir, ipc.MESH_CELL_CMD_FILE))
    a.resume_cmd()                                         # no record: said so
    assert a.host.ev("mesh_awake")[-1] == {"was_asleep": True, "by": "unknown"}


def test_a_sleep_on_a_stopped_mesh_is_still_confirmed(nodes):
    a = nodes("alice")
    a.stopped = True
    a.sleep_cmd()
    assert _state(a)["asleep"] is True and _state(a)["seq"] == 1


def test_the_signals_reach_the_mesh_and_never_end_the_process(monkeypatch):
    calls = []

    class Mesh:
        def resume_cmd(self):
            calls.append("resume")

        def sleep_cmd(self):
            calls.append("sleep")
    old = (signal.getsignal(signal.SIGUSR1), signal.getsignal(signal.SIGUSR2))
    try:
        ipc.mesh_cell_signals(Mesh())
        os.kill(os.getpid(), signal.SIGUSR1)
        os.kill(os.getpid(), signal.SIGUSR2)
        assert wait_for(lambda: sorted(calls) == ["resume", "sleep"], timeout=3)
    finally:
        signal.signal(signal.SIGUSR1, old[0])
        signal.signal(signal.SIGUSR2, old[1])
    src = (ROOT / "cli" / "ipc_proxy.py").read_text()
    run = src[src.index("    def run(self):"):]
    # ignored from the first line of run(): the CLI finds the proxy (its registry entry) before the mesh is up
    assert run.index("signal.signal(signal.SIGUSR1, signal.SIG_IGN)") < run.index("self.reg.publish(")


def test_the_file_names_agree():
    assert amdx.CELL_STATE_FILE == ipc.MESH_CELL_STATE_FILE and amdx.CELL_CMD_FILE == ipc.MESH_CELL_CMD_FILE


# ---- the CLI ------------------------------------------------------------------------------------------------------
def _row(**kw):
    r = {"instance_id": "ins_" + "a" * 32, "name": "bot", "proxy_pid": 4242, "proxy_start": "99",
         "launcher_pid": 4241, "launcher_start": "98", "harness_pid": 4243, "why": None}
    r.update(kw)
    return r


@pytest.mark.parametrize("rows,name,code", [
    ([], None, "not_running"),
    ([_row(launcher_pid=None, why="it runs as another user")], None, "other_user"),
    ([_row(launcher_pid=None, why="its parent process can't be read")], None, "unverified"),
    ([_row(), _row(name="other", instance_id="ins_" + "b" * 32)], None, "ambiguous"),
    ([_row()], "nope", "not_running"),
])
def test_the_target_refusals(monkeypatch, rows, name, code):
    _outside(monkeypatch)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: rows)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": [], "ppid": 1, "start": "1", "mine": True})
    with pytest.raises(amdx._CliRefusal) as e:
        amdx._cell_cmd_target(name)
    assert e.value.code == code


def _outside(monkeypatch):
    monkeypatch.delenv("A4SX_MESH_SESSION", raising=False)
    monkeypatch.delenv("A4SX_HARNESS", raising=False)


def _inside(monkeypatch):
    monkeypatch.setenv("A4SX_MESH_SESSION", "1")


_UNREACHABLE_PID = 2**22 + 1  # above Linux PID_MAX_LIMIT (2**22); no container process can match it


@pytest.mark.parametrize("rows,name,code", [
    ([_row(harness_pid=_UNREACHABLE_PID)], None, "own_not_found"),     # the only one running isn't ours
    ([_row(harness_pid=_UNREACHABLE_PID)], "bot", "own_not_found"),
    ([_row(harness_pid=os.getppid()),
      _row(name="other", instance_id="ins_" + "b" * 32, harness_pid=_UNREACHABLE_PID)], "other",
     "own_only"),                                                        # never another cell from inside one
])
def test_inside_a_cell_only_its_own(monkeypatch, rows, name, code):
    _inside(monkeypatch)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: rows)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": [], "ppid": 1, "start": "1", "mine": True})
    with pytest.raises(amdx._CliRefusal) as e:
        amdx._cell_cmd_target(name)
    assert e.value.code == code


def test_the_commands_pass_the_in_session_guard(monkeypatch):
    """#2557 review B1: the wake routine runs them inside the cell."""
    import argparse
    _inside(monkeypatch)
    for cmd in ("sleep", "resume", "diagnose", "who"):
        assert not amdx._mesh_session_blocks(argparse.Namespace(cmd="cell", cell_cmd=cmd))
    assert amdx._mesh_session_blocks(argparse.Namespace(cmd="cell", cell_cmd="anything-else"))


def test_windows_is_refused_cleanly(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_sleep(_args())
    assert "don't work on Windows yet" in str(e.value)


@pytest.mark.parametrize("inside", [False, True])
def test_its_own_is_found_among_several(monkeypatch, tmp_path, inside):
    (_inside if inside else _outside)(monkeypatch)
    mid = "msh_" + "c" * 32
    kd = tmp_path / "keys" / "bot" / "mesh" / mid
    kd.mkdir(parents=True, mode=0o700)
    for p in (tmp_path / "keys", tmp_path / "keys" / "bot", tmp_path / "keys" / "bot" / "mesh"):
        p.chmod(0o700)
    rows = [_row(harness_pid=os.getppid()),
            _row(name="other", instance_id="ins_" + "b" * 32, harness_pid=_UNREACHABLE_PID)]
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: rows)
    argv = ["python", "ipc_proxy.py", "run", "--mesh-key-root", str(tmp_path / "keys"), "--agent", "bot",
            "--mesh", mid]
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": argv, "ppid": 1, "start": "99", "mine": True})
    t = amdx._cell_cmd_target(None)
    assert t["name"] == "bot" and t["key_dir"] == str(kd)


class FakeProxy:
    """Answers the CLI's signal the way MeshMode does: cell-state.json with the next seq."""

    def __init__(self, tmp_path, asleep=False, msgs=0):
        self.dir, self.seq, self.asleep, self.msgs, self.signals = str(tmp_path), 0, asleep, msgs, []
        self.write()

    def write(self):
        with open(os.path.join(self.dir, "cell-state.json"), "w") as f:
            json.dump({"v": 1, "instance_id": "ins_" + "a" * 32, "pid": 4242, "asleep": self.asleep, "seq": self.seq,
                       "msgs_in": self.msgs, "msgs_in_at": None}, f)

    def signal(self, pid, start, sig):
        self.signals.append(sig)
        self.seq += 1
        self.asleep = sig == signal.SIGUSR2
        self.write()
        return None


@pytest.fixture
def cli(monkeypatch, tmp_path):
    _outside(monkeypatch)
    p = FakeProxy(tmp_path)
    monkeypatch.setattr(amdx, "_cell_cmd_target", lambda name: dict(_row(), label="bot", key_dir=str(tmp_path)))
    monkeypatch.setattr(amdx, "_mesh_signal_one", p.signal)
    monkeypatch.setattr(amdx, "CELL_RESUME_QUIET_S", 0.6)
    monkeypatch.setattr(amdx, "CELL_CMD_CONFIRM_S", 1.0)
    return p


def _args(**kw):
    import argparse
    return argparse.Namespace(**dict({"cell": None, "no_wait": False}, **kw))


def test_sleep_signals_and_says_so(cli, capsys, tmp_path):
    assert amdx.cmd_cell_sleep(_args()) == 0
    assert cli.signals == [signal.SIGUSR2]
    who = json.loads((tmp_path / "cell-cmd.json").read_text())   # what the proxy logs as who asked
    assert who["by"] == "terminal" and who["pid"] == os.getpid()
    assert (tmp_path / "cell-cmd.json").stat().st_mode & 0o077 == 0
    out = capsys.readouterr().out
    assert out.strip() == amdx.CELL_TEXT_ASLEEP.format(name="bot", prog=amdx.PROG)
    assert "15 min by default" in out


def test_a_cell_already_asleep_is_not_signalled(cli, capsys):
    cli.asleep = True
    cli.write()
    assert amdx.cmd_cell_sleep(_args()) == 0
    assert cli.signals == [] and "already asleep" in capsys.readouterr().out


def test_resume_waits_for_the_messages_and_counts_them(cli, capsys):
    cli.asleep = True
    cli.write()

    def arrive():
        for _ in range(3):
            time.sleep(0.3)
            cli.msgs += 1
            cli.write()
    threading.Thread(target=arrive, daemon=True).start()
    t0 = time.monotonic()
    assert amdx.cmd_cell_resume(_args()) == 0
    assert cli.signals == [signal.SIGUSR1]
    assert capsys.readouterr().out.strip() == amdx.CELL_TEXT_AWAKE.format(name="bot", n=3)
    assert time.monotonic() - t0 >= 0.9 + 0.6 - 0.2   # waited until messages stopped, then the quiet time


def test_resume_no_wait(cli, capsys):
    assert amdx.cmd_cell_resume(_args(no_wait=True)) == 0
    assert capsys.readouterr().out.strip() == amdx.CELL_TEXT_AWAKE_NO_WAIT.format(name="bot")


def test_resume_goes_through_on_an_awake_cell(cli, capsys):
    assert amdx.cmd_cell_resume(_args()) == 0
    assert cli.signals == [signal.SIGUSR1] and "back in the mesh: 0 message(s)" in capsys.readouterr().out


def test_no_confirmation_is_said(cli, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_signal_one", lambda pid, start, sig: None)   # the proxy never answers
    assert amdx.cmd_cell_sleep(_args()) == 1
    assert "didn't confirm in 1 s" in capsys.readouterr().err


def test_a_state_file_of_another_process_is_not_believed(cli, tmp_path):
    with open(tmp_path / "cell-state.json", "w") as f:
        json.dump({"v": 1, "instance_id": "ins_" + "a" * 32, "pid": 1, "asleep": True, "seq": 9, "msgs_in": 0}, f)
    assert amdx._cell_state({"key_dir": str(tmp_path), "instance_id": "ins_" + "a" * 32, "proxy_pid": 4242}) is None


def test_the_commands_are_wired():
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert 'cs.add_parser("sleep"' in src and 'cs.add_parser("resume"' in src and "--no-wait" in src


def test_a_fifo_at_the_who_record_never_blocks_a_command(nodes):
    """#2557 re-review n3: a FIFO (or a link) planted at cell-cmd.json is not read: the command goes on, by unknown."""
    a = nodes("alice")
    os.mkfifo(os.path.join(a.ident.dir, ipc.MESH_CELL_CMD_FILE))
    t = threading.Thread(target=a.sleep_cmd, daemon=True)
    t.start()
    t.join(5)
    assert not t.is_alive() and _state(a)["asleep"] is True
    assert a.host.ev("mesh_asleep")[-1] == {"by": "unknown"}


def test_a_slow_resume_never_holds_a_sleep_up(nodes):
    """#2557 re-review n1: the registry steps run outside cmd_lock."""
    a = nodes("alice")
    gate = threading.Event()
    a._resume_registry = lambda: gate.wait(10)
    threading.Thread(target=a.resume_cmd, daemon=True).start()
    assert wait_for(lambda: os.path.exists(os.path.join(a.ident.dir, ipc.MESH_CELL_STATE_FILE))
                    and _state(a)["seq"] == 1, timeout=3)
    t0 = time.monotonic()
    a.sleep_cmd()
    gate.set()
    assert time.monotonic() - t0 < 5 and _state(a)["asleep"] is True and _state(a)["seq"] == 2
