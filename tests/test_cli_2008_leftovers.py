"""Regression tests for #2008 (cli 0.30.1 leftovers):
1. Both A4SX_BASE and AGENT_MDX_BASE unusable -> unset hint lists every set base variable.
2. _PromptSignal inherits from BaseException so SIGTERM during tcsetattr isn't swallowed as plain prompt.
3. Terminal restore error after hang-up in _posix_hidden_lines is caught without traceback.
"""
from __future__ import annotations

import io
import signal
import sys
import types

import pytest

from cli import amdx


def test_update_base_lists_both_set_base_vars(monkeypatch):
    monkeypatch.setenv("A4SX_BASE", "https://")
    monkeypatch.setenv("AGENT_MDX_BASE", "http://bad host")

    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    with pytest.raises(SystemExit) as e_posix:
        amdx._update_base(types.SimpleNamespace(base=None))
    assert "env -u A4SX_BASE -u AGENT_MDX_BASE a4sx update" in str(e_posix.value.code)

    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    with pytest.raises(SystemExit) as e_win:
        amdx._update_base(types.SimpleNamespace(base=None))
    assert "Remove-Item Env:A4SX_BASE, Env:AGENT_MDX_BASE; a4sx update" in str(e_win.value.code)

    # _update_failed_text on 401/403 also lists both
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    msg_p = amdx._update_failed_text("example.org", "A4SX_BASE", 401)
    assert "env -u A4SX_BASE -u AGENT_MDX_BASE a4sx update" in msg_p
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    msg_w = amdx._update_failed_text("example.org", "A4SX_BASE", 401)
    assert "Remove-Item Env:A4SX_BASE, Env:AGENT_MDX_BASE; a4sx update" in msg_w


def test_prompt_signal_is_base_exception_and_propagates_from_tcsetattr(monkeypatch):
    assert issubclass(amdx._PromptSignal, BaseException)
    assert not issubclass(amdx._PromptSignal, Exception)

    class FakeTermios:
        ECHO = 8
        TCSANOW = 0
        error = OSError

        @staticmethod
        def tcgetattr(_fd):
            return [0, 0, 0, 8, 0, 0, []]

        @staticmethod
        def tcsetattr(_fd, _when, _attr):
            raise amdx._PromptSignal(signal.SIGTERM)

    monkeypatch.setitem(sys.modules, "termios", FakeTermios)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(fileno=lambda: 0))
    with pytest.raises(amdx._PromptSignal) as exc:
        amdx._posix_hidden_lines("Code: ", 1)
    assert exc.value.signum == signal.SIGTERM


def test_posix_hidden_lines_catches_restore_error_on_hangup(monkeypatch):
    calls = {"setattr": 0}

    class FakeTermios:
        ECHO = 8
        TCSANOW = 0
        error = OSError

        @staticmethod
        def tcgetattr(_fd):
            return [0, 0, 0, 8, 0, 0, []]

        @staticmethod
        def tcsetattr(_fd, _when, _attr):
            calls["setattr"] += 1
            if calls["setattr"] == 2:
                raise OSError("Input/output error (hangup)")

    monkeypatch.setitem(sys.modules, "termios", FakeTermios)
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(fileno=lambda: 0))
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    monkeypatch.setattr("os.write", lambda _fd, b: len(b))
    monkeypatch.setattr("os.read", lambda _fd, _n: (_ for _ in ()).throw(amdx._PromptSignal(signal.SIGHUP)))

    with pytest.raises(amdx._PromptSignal) as exc:
        amdx._posix_hidden_lines("Code: ", 1)
    assert exc.value.signum == signal.SIGHUP
    assert calls["setattr"] == 2
