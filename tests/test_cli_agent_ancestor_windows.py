"""An agent up this process's parent chain on Windows (`a4sx mesh me connect` and `a4sx host test-pass` ask a person only). The
process list, the start times and the command lines are stand-ins; the walk is the real one."""
from __future__ import annotations

import os

import pytest

from tests.test_cli_host_test_pass import _REAL_ANCESTOR, amdx

ME = os.getpid()
NODE = ["C:\\Program Files\\nodejs\\node.exe", "C:\\Users\\p\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js"]


@pytest.fixture
def win(monkeypatch):
    """procs: {pid: (parent, name, start or None (can't be read), argv or None)}, this process (start 1000) below `parent`."""
    def table(parent, procs, me=1000):
        procs = {ME: (parent, "a4sx.exe", me, ["a4sx"]), 4: (0, "System", None, None), 0: (0, "[System Process]", None, None), **procs}

        def start(pid):
            if pid not in procs or procs[pid][2] is None:
                raise PermissionError(5, "Access is denied")
            return str(procs[pid][2])
        monkeypatch.setattr(amdx.sys, "platform", "win32")
        monkeypatch.setattr(amdx, "_pf_win_proc_names", lambda: {k: v[:2] for k, v in procs.items()})
        monkeypatch.setattr(amdx, "pf_win_proc_start", start)
        monkeypatch.setattr(amdx, "_pf_win_cmdline", lambda pid: procs[pid][3])
        return _REAL_ANCESTOR()
    return table


@pytest.mark.parametrize("name,argv,shown", [("claude.exe", None, "claude.exe"), ("Claude.EXE", [], "Claude.EXE"), ("codex.exe", None, "codex.exe"),
                                             ("grok.exe", None, "grok.exe"), ("node.exe", NODE, "node.exe")])
def test_an_agent_above_is_found(win, name, argv, shown):
    assert win(900, {900: (800, "pwsh.exe", 900, ["pwsh"]), 800: (700, name, 800, argv), 700: (4, "explorer.exe", 700, [])}) == (shown, 800)


def test_a_persons_own_terminal(win):
    assert win(900, {900: (800, "pwsh.exe", 900, ["pwsh"]), 800: (700, "WindowsTerminal.exe", 800, []), 700: (600, "explorer.exe", 700, []),
                     500: (700, "claude.exe", 750, [])}) is None             # one that runs beside it
    assert win(900, {900: (4, "node.exe", 900, ["node", "server.js"])}) is None


def test_a_parent_id_that_was_given_away_again(win):
    """The shell's parent has ended; its id now belongs to a claude that started later."""
    assert win(900, {900: (800, "cmd.exe", 900, []), 800: (4, "claude.exe", 950, [])}) is None
    assert win(900, {900: (800, "cmd.exe", 900, []), 800: (4, "claude.exe", 900, [])}) == ("claude.exe", 800)
    # nor behind one whose start can't be read: it is compared with the last one that is known
    assert win(900, {900: (850, "cmd.exe", 900, []), 850: (800, "x.exe", None, None), 800: (4, "claude.exe", 950, [])}) is None


def test_what_cant_be_read_ends_nothing_and_refuses_nothing(win, monkeypatch):
    up = {900: (850, "cmd.exe", 900, []), 850: (800, "x.exe", None, None), 800: (4, "claude.exe", None, None)}
    assert win(900, up) == ("claude.exe", 800) == win(900, up, me=None)
    assert win(900, {900: (800, "cmd.exe", 900, [])}) is None                  # the parent has ended
    assert win(900, {900: (901, "a.exe", 900, []), 901: (900, "b.exe", 900, [])}) is None        # a ring ends

    def no(*a):
        raise OSError(5, "no")
    monkeypatch.setattr(amdx, "_pf_win_proc_names", no)
    assert _REAL_ANCESTOR() is None
