"""An agent host that ends because its terminal went away (SIGHUP on Linux/macOS,
CTRL_CLOSE_EVENT on Windows; closing VS Code closes the terminal it runs in) records why: status.json and
`agent-host status --json` carry `ended_why: "terminal closed"`, and the text says "it ended when its terminal or
VS Code was closed". Without a recorded reason the old texts stay."""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import signal
import threading
import time
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_ended_reason", cache=False)

CLOSED = "a4sx agent host: not running (it ended when its terminal or VS Code was closed"


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch, capsys):   # capsys: stdout is never a regular file here
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    (tmp_path / "home").mkdir()
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])
    monkeypatch.setattr(amdx, "_agent_host_port_free", lambda a, p: True)
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    return tmp_path


def _ns(**kw):
    d = dict(host="127.0.0.1", port=0, local_login=False, mesh_reduced_isolation=False, mesh_isolated=False,
             profile=None, editor=None, no_start=False, off=False, json=False)
    d.update(kw)
    return types.SimpleNamespace(**d)


def _status():
    return amdx._agent_host_private_read(amdx.AGENT_HOST_STATUS_FILE)


def _when_listening(fn):
    def run():
        for _ in range(400):
            st = _status()
            if st and st.get("port") and not st.get("stopped_at"):
                break
            time.sleep(0.05)
        fn()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def _run_host(monkeypatch, fire):
    handlers = {}
    monkeypatch.setattr(signal, "signal", lambda sig, h: handlers.__setitem__(sig, h))
    t = _when_listening(lambda: fire(handlers))
    assert amdx.cmd_agent_host(_ns()) == 0
    t.join(10)
    return _status()


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="POSIX")
def test_sighup_records_terminal_closed(monkeypatch):
    st = _run_host(monkeypatch, lambda h: h[signal.SIGHUP](signal.SIGHUP, None))
    assert st["stopped_at"] and st["ended_why"] == "terminal closed"


@pytest.mark.parametrize("sig", ["SIGINT", "SIGTERM"])
def test_ctrl_c_or_sigterm_records_no_reason(monkeypatch, sig):
    s = getattr(signal, sig)
    st = _run_host(monkeypatch, lambda h: h[s](s, None))
    assert st["stopped_at"] and st["ended_why"] is None


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="POSIX")
def test_a_sighup_during_a_stop_that_already_runs_changes_no_reason(monkeypatch):
    def fire(h):
        h[signal.SIGINT](signal.SIGINT, None)
        h[signal.SIGHUP](signal.SIGHUP, None)
    assert _run_host(monkeypatch, fire)["ended_why"] is None


def test_windows_close_event_saves_the_reason_first_and_the_handler_waits_for_the_stop(monkeypatch):
    got = {}
    monkeypatch.setattr(amdx, "_agent_host_on_console_close",
                        lambda on_close, finished: got.update(on_close=on_close, finished=finished) or object())
    seen = {}

    def fire(_h):
        got["on_close"]()
        seen["early"] = dict(_status())          # before the stop has run: the reason is already there
        seen["finished_early"] = got["finished"].is_set()
    st = _run_host(monkeypatch, fire)
    assert seen["early"]["ended_why"] == "terminal closed" and not seen["early"]["stopped_at"]
    assert seen["finished_early"] is False
    assert got["finished"].is_set() and st["stopped_at"] and st["ended_why"] == "terminal closed"


def test_the_console_handler_takes_only_the_close_event():
    calls, fin = [], threading.Event()
    h = amdx._agent_host_close_handler(lambda: calls.append(1), fin)
    for ev in (0, 1, 5, 6):   # Ctrl-C, Ctrl-Break, log-off, shutdown: the next handler's
        assert h(ev) is False
    assert calls == []
    fin.set()
    assert h(2) is True and calls == [1]


def test_the_console_handler_waits_at_most_the_close_budget(monkeypatch):
    monkeypatch.setattr(amdx, "AHP_CLOSE_WAIT_S", 0.2)
    h = amdx._agent_host_close_handler(lambda: (_ for _ in ()).throw(OSError("gone")), threading.Event())
    t0 = time.monotonic()
    assert h(2) is True                    # a failing on_close doesn't stop it either
    assert 0.15 <= time.monotonic() - t0 < 2
    assert amdx.AHP_CLOSE_WAIT_S < 5, "Windows ends the process about 5 s after the close event"


@pytest.mark.skipif(os.name == "nt", reason="off Windows")
def test_no_console_handler_off_windows():
    assert amdx._agent_host_on_console_close(lambda: None, threading.Event()) is None
    assert amdx._AHP_CONSOLE_HANDLERS == []


def test_an_installed_handler_is_kept_for_the_life_of_the_process(monkeypatch):
    """review: the console calls a registered handler after cmd_agent_host returned; its ctypes callback must live."""
    import ctypes
    installed = []
    fake_k32 = types.SimpleNamespace(SetConsoleCtrlHandler=lambda cb, add: installed.append((cb, add)) or 1)
    monkeypatch.setattr(amdx.os, "name", "nt")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=False: fake_k32, raising=False)
    monkeypatch.setattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE, raising=False)
    monkeypatch.setattr(amdx, "_AHP_CONSOLE_HANDLERS", [])
    fin = threading.Event()
    fin.set()
    cb = amdx._agent_host_on_console_close(lambda: None, fin)
    assert cb is not None and installed == [(cb, True)] and amdx._AHP_CONSOLE_HANDLERS == [cb]
    assert cb(2) == 1 and cb(0) == 0                # the real callback: TRUE for the close event only
    fake_k32.SetConsoleCtrlHandler = lambda cb, add: 0
    assert amdx._agent_host_on_console_close(lambda: None, fin) is None and len(amdx._AHP_CONSOLE_HANDLERS) == 1


def _write(**kw):
    d = {"v": 1, "pid": 1, "addr": "127.0.0.1", "port": 8765, "started_at": "2026-11-22T18:00:00Z",
         "stopped_at": "2026-11-22T19:00:00Z", "ended_why": None}
    d.update(kw)
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, d)


@pytest.mark.parametrize("kw, line", [
    ({"ended_why": "terminal closed"}, CLOSED + ", 2026-11-22T19:00:00Z)"),
    ({"ended_why": "terminal closed", "stopped_at": None}, CLOSED + ")"),   # Windows ended it before the stop
    ({}, "a4sx agent host: not running (it stopped 2026-11-22T19:00:00Z)"),
    ({"ended_why": "something else"}, "a4sx agent host: not running (it stopped 2026-11-22T19:00:00Z)"),
    ({"stopped_at": None}, "a4sx agent host: not running (it ended without a clean stop, started "
                           "2026-11-22T18:00:00Z)"),
])
def test_status_text(monkeypatch, capsys, kw, line):
    _write(**kw)
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: None)
    amdx.cmd_agent_host_status(_ns())
    assert capsys.readouterr().out.splitlines()[0] == line


@pytest.mark.parametrize("stored, shown", [("terminal closed", "terminal closed"), (None, None),
                                           ("other", None), (5, None)])
def test_status_json_passes_on_a_known_reason_only(monkeypatch, capsys, stored, shown):
    _write(ended_why=stored)
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: None)
    amdx.cmd_agent_host_status(_ns(json=True))
    assert json.loads(capsys.readouterr().out)["ended_why"] == shown


def test_a_running_host_shows_no_reason(monkeypatch, capsys):
    _write(ended_why="terminal closed", stopped_at=None)
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: {"pid": 1, "silent": False})
    amdx.cmd_agent_host_status(_ns(json=True))
    assert json.loads(capsys.readouterr().out)["ended_why"] is None


def test_a_new_start_clears_the_last_reason():
    assert amdx._AgentHostStatus("127.0.0.1", 8765).d["ended_why"] is None
