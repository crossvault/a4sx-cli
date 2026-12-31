"""#2309: `a4sx agent-host stop` asks the running agent host to stop: the same stop as Ctrl-C in its
terminal (the note to VS Code, the cells ended), on every platform. The request is a file in the host's private
folder naming the host's pid and its start's token fingerprint; it reaches that start only. Inside a mesh session
`agent-host` (stop included) is refused like every agent-host command."""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import threading
import time
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_stop_2309", cache=False)


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    (tmp_path / "home").mkdir()
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])
    monkeypatch.setattr(amdx, "_agent_host_port_free", lambda a, p: True)
    return tmp_path


def _ns(**kw):
    d = dict(host="127.0.0.1", port=0, local_login=False, mesh_reduced_isolation=False, mesh_isolated=False,
             profile=None, editor=None, no_start=False, off=False, json=False)
    d.update(kw)
    return types.SimpleNamespace(**d)


def _request():
    return amdx._agent_host_private_read(amdx.AGENT_HOST_STOP_FILE)


def test_a_running_host_reads_the_request_and_stops_as_on_ctrl_c(monkeypatch, capsys):
    """The real host (listening on a free loopback port): `agent-host stop` from another thread is its first stop."""
    import signal as _signal
    monkeypatch.setattr(_signal, "signal", lambda *x: None)
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    monkeypatch.setattr(amdx, "AHP_STOP_REQUEST_EVERY", 1)
    stops = []
    real_stop = amdx._AhpHost.stop
    monkeypatch.setattr(amdx._AhpHost, "stop", lambda self: stops.append("stop") or real_stop(self))
    out = {}

    def stopper():
        for _ in range(200):   # until the host wrote its status
            st = amdx._agent_host_private_read(amdx.AGENT_HOST_STATUS_FILE)
            if st and st.get("port") and not st.get("stopped_at"):
                break
            time.sleep(0.05)
        try:
            out["rc"] = amdx.cmd_agent_host_stop(_ns())
        except SystemExit as e:
            out["exit"] = e
    t = threading.Thread(target=stopper, daemon=True)
    # the pid is this test's own process: it is alive until the host has saved stopped_at
    t.start()
    assert amdx.cmd_agent_host(_ns()) == 0
    t.join(10)
    assert out.get("rc") == 0, out
    assert stops == ["stop"], "the same stop as Ctrl-C"
    text = capsys.readouterr()
    assert "a4sx agent host: stopping, as `a4sx agent-host stop` asked" in text.out + text.err
    assert "a4sx agent host: a4sx agent host" not in text.out + text.err, "the prefix once"
    assert f"a4sx agent host: asked it to stop (pid {os.getpid()})" in text.out
    assert f"a4sx agent host: stopped (pid {os.getpid()})" in text.out
    assert _request() is None, "the host took the request away"
    st = amdx._agent_host_private_read(amdx.AGENT_HOST_STATUS_FILE)
    assert st["stopped_at"] and st["stop_request"] == 2   # 0.59.12: cell stops too (F1)


def test_a_request_for_another_start_is_left_alone():
    amdx._agent_host_private_write(amdx.AGENT_HOST_STOP_FILE, {"v": 1, "pid": os.getpid(), "token_fp": "a" * 16})
    assert amdx._agent_host_stop_asked(os.getpid(), "b" * 16) is False, "another start's token"
    assert amdx._agent_host_stop_asked(os.getpid() + 1, "a" * 16) is False, "another pid"
    assert amdx._agent_host_stop_asked(os.getpid(), None) is False
    assert _request() is not None
    assert amdx._agent_host_stop_asked(os.getpid(), "a" * 16) is True
    assert _request() is None


def test_the_wait_reads_the_request_about_once_a_second(monkeypatch):
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    asked = []
    assert amdx._agent_host_wait_for_stop(lambda: False, lambda: asked.append(1) or len(asked) == 3) is True
    assert len(asked) == 3
    calls = iter([False] * 4 + [True])
    assert amdx._agent_host_wait_for_stop(lambda: next(calls), lambda: pytest.fail("not asked before 5 slices")) \
        is False


def test_not_running_says_so(capsys):
    assert amdx.cmd_agent_host_stop(_ns()) == 0
    assert capsys.readouterr().out.strip() == "a4sx agent host: not running, so there is nothing to stop"
    assert _request() is None


def test_a_host_from_an_older_a4sx_is_refused_with_ctrl_c(monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 4242, "token_fp": "a" * 16})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_stop(_ns())
    assert str(e.value) == ("a4sx: the agent host that runs as pid 4242 was started by an a4sx older than 0.59.10 and "
                            "doesn't read stop requests, so it can't be stopped from here. Stop it with Ctrl-C in its "
                            "terminal; nothing was changed")
    assert _request() is None


def test_a_host_that_doesnt_stop_in_time_is_said_and_the_request_stays(monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 4242, "pid_start": "x",
                                                                           "token_fp": "a" * 16, "stop_request": 1})
    monkeypatch.setattr(amdx, "_agent_host_pid_alive", lambda pid, start=None: True)
    monkeypatch.setattr(amdx, "AHP_STOP_CMD_WAIT_S", 0.3)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_stop(_ns())
    assert str(e.value).startswith("a4sx: the agent host (pid 4242) hasn't stopped within 0.3 s: it is still ending")
    assert _request()["pid"] == 4242 and _request()["token_fp"] == "a" * 16


def test_a_request_that_cant_be_written_is_said(monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 4242, "token_fp": "a" * 16,
                                                                           "stop_request": 1})
    def fail(name, data):
        raise ValueError("it isn't a private directory of yours")
    monkeypatch.setattr(amdx, "_agent_host_private_write", fail)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_stop(_ns())
    assert "couldn't ask the agent host (pid 4242) to stop: writing the request in" in str(e.value)
    assert "(it isn't a private directory of yours). Stop it with Ctrl-C in its terminal; nothing was changed" \
        in str(e.value)


def test_status_names_stop_for_a_host_that_proved_itself(monkeypatch, capsys):
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"v": 1, "pid": 1, "addr": "127.0.0.1", "port": 8765,
                                                                 "started_at": "now", "stopped_at": None})
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 1, "silent": False})
    amdx.cmd_agent_host_status(_ns())
    assert "  stop it: `a4sx agent-host stop`, or Ctrl-C in its terminal" in capsys.readouterr().out
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 1, "unproved": True})
    amdx.cmd_agent_host_status(_ns())
    assert "agent-host stop`, or Ctrl-C" not in capsys.readouterr().out, "an unproved host: Ctrl-C, as before"


def test_inside_a_mesh_session_it_is_refused_like_every_agent_host_command():
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="agent-host", agent_host_cmd="stop")) is True


def test_the_command_is_parsed(monkeypatch):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "agent-host", "stop"])
    seen = {}
    monkeypatch.setattr(amdx, "cmd_agent_host_stop", lambda a: seen.setdefault("a", a) and 0)
    try:
        amdx.main()
    except SystemExit:
        pass
    assert "a" in seen


def test_a_request_a_ctrl_c_stop_never_read_goes_with_the_host(monkeypatch, capsys):
    import signal as _signal
    monkeypatch.setattr(_signal, "signal", lambda *x: None)
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)

    def ctrl_c(stopped, asked=None):   # Ctrl-C first; a request for this start lands meanwhile
        st = amdx._agent_host_private_read(amdx.AGENT_HOST_STATUS_FILE)
        amdx._agent_host_private_write(amdx.AGENT_HOST_STOP_FILE, {"v": 1, "pid": os.getpid(), "token_fp": st["token_fp"]})
        return False
    monkeypatch.setattr(amdx, "_agent_host_wait_for_stop", ctrl_c)
    assert amdx.cmd_agent_host(_ns()) == 0
    assert _request() is None


def test_an_earlier_request_is_replaced(monkeypatch):
    amdx._agent_host_private_write(amdx.AGENT_HOST_STOP_FILE, {"v": 1, "pid": 1, "token_fp": "c" * 16})
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 4242, "pid_start": "x",
                                                                           "token_fp": "a" * 16, "stop_request": 1})
    monkeypatch.setattr(amdx, "_agent_host_pid_alive", lambda pid, start=None: False)
    assert amdx.cmd_agent_host_stop(_ns()) == 0
    assert _request()["pid"] == 4242


def test_status_names_stop_for_an_unproved_host_that_reads_requests(monkeypatch, capsys):
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"v": 1, "pid": 1, "addr": "127.0.0.1", "port": 8765,
                                                                 "started_at": "now", "stopped_at": None})
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 1, "unproved": True, "stop_request": 1})
    amdx.cmd_agent_host_status(_ns())
    assert "  stop it: `a4sx agent-host stop`, or Ctrl-C in its terminal" in capsys.readouterr().out
