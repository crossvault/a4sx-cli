"""Claude Code live-attach, the CLI's side (build contract cc-live-attach §2.2, §2.4-§2.6, WP-A; spec §41.I, HAP-LA).

The hidden `cc-plugin` entry: the session's identity is its nearest `claude` ancestor (pid, start); sessions.json
registers it, bindings.json binds a session to a cell (latest bind wins; a fork never inherits; no environment
fallback). The SessionStart hook prints its context line only when bound and always exits 0; `watch` waits while
unbound and connects once bound; the a4sx_mesh MCP server has exactly status, list_peers and send_message, each call
resolved afresh against the proxy's endpoint. The process table is faked (no claude runs here); the last tests run the
real ipc-proxy endpoint against the real client."""
from __future__ import annotations

import io
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time

import pytest

from tests._builders import load_python_module
from tests._servers import Listener

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cca_t", cache=False)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="fake process table and 0600 modes: POSIX")

SID, SID2, SID3 = "s-1111", "s-2222", "s-3333"
IID, IID2 = "ins_" + "a" * 32, "ins_" + "b" * 32
ENTRY = {"name": "erin", "instance_id": IID, "mesh_id": "msh_m1", "mesh_name": "team"}
CLAUDE, BASH, CLAUDE2 = 300, 200, 310


class Procs(dict):
    """pid -> {argv, ppid, start, mine}: what _proc_facts reads, faked."""

    def facts(self, pid):
        f = self.get(pid)
        return dict(f) if f is not None else None


@pytest.fixture
def cca(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    for k in ("A4SX_SESSION_ID", "A4SX_CELL", "CLAUDE_ENV_FILE"):
        monkeypatch.delenv(k, raising=False)
    procs = Procs({
        BASH: {"argv": ["/bin/bash", "-c", "x"], "ppid": CLAUDE, "start": "1100", "mine": True},
        CLAUDE: {"argv": ["claude", "--resume"], "ppid": 1, "start": "1000", "mine": True},
        CLAUDE2: {"argv": ["/usr/bin/claude"], "ppid": 1, "start": "1010", "mine": True},
    })
    monkeypatch.setattr(amdx, "_proc_facts", procs.facts)
    monkeypatch.setattr(amdx.os, "getppid", lambda: BASH)
    monkeypatch.setattr(amdx, "CCA_POLL_S", 0.05)
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": [dict(ENTRY)]})
    return type("C", (), {"procs": procs, "state": state, "dir": state / "a4sx" / "attach", "tmp": tmp_path})


HOST = (CLAUDE, "1000")
HOST2 = (CLAUDE2, "1010")


def hook(which, inp, monkeypatch, capsys):
    raw = inp if isinstance(inp, bytes) else json.dumps(inp).encode()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8"))
    rc = amdx._cca_main(["hook", which])
    return rc, capsys.readouterr().out


# ---- the nearest claude ancestor --------------------------------------------------------------------------------------
def test_the_host_is_the_nearest_claude_ancestor(cca):
    assert amdx._cca_host() == HOST


@pytest.mark.parametrize("argv", [["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"],
                                  ["C:\\Program Files\\nodejs\\node.exe",
                                   "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js"],
                                  ["C:\\Users\\u\\.local\\bin\\claude.exe"]])
def test_npm_and_windows_forms_of_claude_count(cca, argv):
    cca.procs[CLAUDE]["argv"] = argv
    assert amdx._cca_host() == HOST


def test_no_claude_above_or_an_unreadable_walk_is_no_host(cca, monkeypatch):
    cca.procs[CLAUDE]["argv"] = ["/usr/bin/zsh"]
    assert amdx._cca_host() is None

    def boom(pid):
        raise RuntimeError("macOS ps failed")
    monkeypatch.setattr(amdx, "_proc_facts", boom)
    assert amdx._cca_host() is None                                              # never a traceback


def test_a_reused_parent_pid_ends_the_walk(cca):
    cca.procs[CLAUDE]["start"] = "1200"                                          # started after its "child"
    assert amdx._cca_host() is None


def test_another_users_claude_is_not_the_host(cca):
    cca.procs[CLAUDE]["mine"] = False
    assert amdx._cca_host() is None


@pytest.mark.parametrize("start", ["0", ""])
def test_windows_needs_a_real_start(cca, monkeypatch, start):
    cca.procs[CLAUDE]["start"] = start
    cca.procs[BASH]["start"] = start
    assert amdx._cca_host() is None


# ---- the binding chain: reg -> session -> binding -> cell --------------------------------------------------------------
def test_register_bind_and_resolve(cca):
    amdx._cca_register(HOST, SID, "startup", "/w")
    assert amdx._cca_binding(HOST) is None and amdx._cca_session_for(HOST) == SID
    b = amdx._cca_bind(SID, ENTRY, "/w")
    assert b["cell"] == "erin" and b["instance_id"] == IID and b["mesh_name"] == "team"
    got = amdx._cca_binding(HOST)
    assert got["session_id"] == SID and got["cell"] == "erin"
    assert amdx._cca_binding(HOST2) is None                                     # another session: unbound
    assert amdx._cca_binding((CLAUDE, "999")) is None                            # the same pid, another start
    assert (cca.dir.stat().st_mode & 0o777) == 0o700
    for f in ("sessions.json", "bindings.json"):
        assert ((cca.dir / f).stat().st_mode & 0o777) == 0o600


def test_a_fresh_account_without_a_state_home_gets_one(cca, monkeypatch, capsys):
    fresh = cca.tmp / "home" / ".local" / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(fresh))
    assert not fresh.parent.exists()
    rc, out = hook("session-start", {"session_id": SID, "source": "startup"}, monkeypatch, capsys)
    assert rc == 0 and out == "" and amdx._cca_session_for(HOST) == SID
    assert (fresh.stat().st_mode & 0o777) == 0o700 and ((fresh / "a4sx" / "attach").stat().st_mode & 0o777) == 0o700


def test_no_environment_fallback(cca, monkeypatch):
    amdx._cca_register(HOST2, SID2, "startup", "/w")
    amdx._cca_bind(SID2, ENTRY, "/w")
    monkeypatch.setenv("A4SX_SESSION_ID", SID2)
    monkeypatch.setenv("A4SX_CELL", "erin")
    assert amdx._cca_binding(HOST) is None                                       # HOST never registered


def test_a_fork_never_inherits(cca):
    amdx._cca_register(HOST, SID, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")
    amdx._cca_register(HOST2, SID, "fork", "/w")                                 # a fork reporting the parent's id
    assert amdx._cca_binding(HOST2) is None and amdx._cca_binding(HOST) is not None
    amdx._cca_bind(SID, ENTRY, "/w")                                             # bound after the fork: its own
    assert amdx._cca_binding(HOST2)["session_id"] == SID


def test_latest_bind_wins(cca):
    amdx._cca_register(HOST, SID, "startup", "/w")
    amdx._cca_register(HOST2, SID2, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")
    amdx._cca_bind(SID2, ENTRY, "/w")
    assert amdx._cca_binding(HOST) is None and amdx._cca_binding(HOST2)["cell"] == "erin"
    other = dict(ENTRY, name="yann", instance_id=IID2)
    amdx._cca_bind(SID, other, "/w")                                             # another cell: both stay bound
    assert amdx._cca_binding(HOST)["cell"] == "yann" and amdx._cca_binding(HOST2)["cell"] == "erin"


def test_a_dead_reg_is_pruned_on_the_next_registration(cca):
    amdx._cca_register(HOST2, SID2, "startup", "/w")
    del cca.procs[CLAUDE2]
    amdx._cca_register(HOST, SID, "startup", "/w")
    regs = json.loads((cca.dir / "sessions.json").read_text())["regs"]
    assert [r["session_id"] for r in regs] == [SID]


def test_bad_inputs_are_refused(cca):
    with pytest.raises(ValueError):
        amdx._cca_bind("../x", ENTRY, "/w")
    with pytest.raises(ValueError):
        amdx._cca_bind(SID, dict(ENTRY, instance_id="nope"), "/w")


def test_the_commands_are_absolute_isolated_and_quoted():
    c = amdx._cca_commands()
    assert os.path.isabs(c["python"]) and os.path.isabs(c["cli"]) and c["cli"].endswith("amdx.py")
    assert c["prefix"] == f'"{c["python"]}" -I "{c["cli"]}" cc-plugin'
    assert c["watch"] == c["prefix"] + " watch" and c["hook_start"] == c["prefix"] + " hook session-start"
    assert c["hook_end"] == c["prefix"] + " hook session-end"
    assert c["mcp_command"] == c["python"] and c["mcp_args"] == ["-I", c["cli"], "cc-plugin", "mcp"]


# ---- the hooks ---------------------------------------------------------------------------------------------------------
def test_session_start_unbound_prints_nothing(cca, monkeypatch, capsys):
    rc, out = hook("session-start", {"session_id": SID, "cwd": "/w", "source": "startup"}, monkeypatch, capsys)
    assert rc == 0 and out == ""
    assert amdx._cca_session_for(HOST) == SID


def test_session_start_bound_prints_the_context_and_appends_the_env_file(cca, monkeypatch, capsys):
    started = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda entry: started.append(entry) or {"pid": 1},
                        raising=False)
    env = cca.tmp / "env.sh"
    env.write_text("export X=1\n")
    monkeypatch.setenv("CLAUDE_ENV_FILE", str(env))
    hook("session-start", {"session_id": SID, "cwd": "/w", "source": "startup"}, monkeypatch, capsys)
    amdx._cca_bind(SID, ENTRY, "/w")
    rc, out = hook("session-start", {"session_id": SID, "cwd": "/w", "source": "resume"}, monkeypatch, capsys)
    assert rc == 0 and out == (amdx.CCA_TEXT_H_CONTEXT.format(cell="erin", mesh="team") + "\n"   # proxy down:
                               + amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"]) + "\n")  # 0.59.188
    assert env.read_text() == f"export X=1\nexport A4SX_SESSION_ID={SID}\nexport A4SX_CELL=erin\n"
    assert [e["instance_id"] for e in started] == [IID]                         # the proxy was down: started


def test_a_relative_env_file_is_never_written(cca, monkeypatch, capsys):
    monkeypatch.chdir(cca.tmp)
    monkeypatch.setenv("CLAUDE_ENV_FILE", "env.sh")
    amdx._cca_register(HOST, SID, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")
    hook("session-start", {"session_id": SID, "source": "resume"}, monkeypatch, capsys)
    assert not (cca.tmp / "env.sh").exists()


def test_clear_and_compact_carry_the_binding_and_fork_does_not(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")
    rc, out = hook("session-start", {"session_id": SID2, "source": "clear"}, monkeypatch, capsys)
    assert rc == 0 and "«erin»" in out and amdx._cca_binding(HOST)["session_id"] == SID2
    rc, out = hook("session-start", {"session_id": SID3, "source": "compact"}, monkeypatch, capsys)
    assert "«erin»" in out and amdx._cca_binding(HOST)["session_id"] == SID3
    rc, out = hook("session-start", {"session_id": "s-fork", "source": "fork"}, monkeypatch, capsys)
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None
    binds = json.loads((cca.dir / "bindings.json").read_text())["sessions"]
    assert list(binds) == [SID3]


# ---- 0.59.188 (e): the desktop app's Code tab starts no plugin monitor: the hook says how to start the watch -------
def _status_says(monkeypatch, cca, answer):
    """The proxy runs (its state file) and its /v1/status answers `answer` (an exception: raised)."""
    state_for(cca, 1)
    asked = []

    def http(st, method, path, body=None, host=None, timeout=5.0, info=None):
        asked.append((method, path, host, timeout))
        if isinstance(answer, BaseException):
            raise answer
        return answer
    monkeypatch.setattr(amdx, "_cca_http", http)
    started = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda entry: started.append(entry) or {"pid": 1},
                        raising=False)
    return asked, started


def _start_hook(monkeypatch, capsys):
    return hook("session-start", {"session_id": SID, "cwd": "/w", "source": "resume"}, monkeypatch, capsys)


CONTEXT = amdx.CCA_TEXT_H_CONTEXT.format(cell="erin", mesh="team") + "\n"
TAKEOVER = amdx.CCA_TEXT_H_TAKEOVER.format(cell="erin", mesh="team") + "\n"
NO_WATCH = amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"]) + "\n"   # the proxy is down there


def test_bound_without_a_watcher_says_the_exact_watch_command(cca, monkeypatch, capsys):
    bind_here(cca)
    asked, started = _status_says(monkeypatch, cca, (200, {"bound": True, "watching": False}))
    rc, out = _start_hook(monkeypatch, capsys)
    cmd = amdx._cca_commands()["watch"]
    assert rc == 0 and out == CONTEXT + amdx.CCA_TEXT_NEXT_WATCH.format(cmd=cmd) + "\n"
    assert out.rstrip("\n").endswith(": " + cmd)
    assert asked == [("GET", "/v1/status", HOST, amdx.CCA_HOOK_STATUS_S)] and amdx.CCA_HOOK_STATUS_S <= 0.3
    assert started == []   # it runs


def test_bound_and_watching_says_only_the_context(cca, monkeypatch, capsys):
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True}))
    assert _start_hook(monkeypatch, capsys) == (0, CONTEXT)


@pytest.mark.parametrize("answer", [OSError("timed out"), (500, None), (409, {"error": "unbound"}),
                                    (200, {"watching": "yes"}), (200, None)])
def test_an_unknown_answer_says_the_line(cca, monkeypatch, capsys, answer):
    bind_here(cca)
    _status_says(monkeypatch, cca, answer)
    rc, out = _start_hook(monkeypatch, capsys)
    assert out == CONTEXT + amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"]) + "\n"


def test_unbound_says_nothing_and_asks_nothing(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")
    asked, _ = _status_says(monkeypatch, cca, (200, {"watching": False}))
    assert _start_hook(monkeypatch, capsys) == (0, "") and asked == []


def test_proxy_down_says_the_line_and_starts_it(cca, monkeypatch, capsys):
    bind_here(cca)
    started = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda entry: started.append(entry) or {"pid": 1},
                        raising=False)
    monkeypatch.setattr(amdx, "_cca_http", lambda *a, **k: (_ for _ in ()).throw(AssertionError("asked")))
    rc, out = _start_hook(monkeypatch, capsys)
    assert out == CONTEXT + amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"]) + "\n"
    assert [e["instance_id"] for e in started] == [IID]


@pytest.mark.parametrize("source", ["clear", "compact"])
def test_clear_and_compact_with_a_live_watch_say_no_line(cca, monkeypatch, capsys, source):
    """Review S1: the binding carried over to the new session id; the process's watch runs on. Even when the proxy
    would still say "not watching" for the new id (its watch follows at the next recheck), no line."""
    bind_here(cca)
    asked, _ = _status_says(monkeypatch, cca, (200, {"bound": True, "watching": False}))
    rc, out = hook("session-start", {"session_id": SID2, "cwd": "/w", "source": source}, monkeypatch, capsys)
    assert rc == 0 and out == CONTEXT and amdx._cca_binding(HOST)["session_id"] == SID2


def test_a_new_session_without_a_watch_still_gets_the_line(cca, monkeypatch, capsys):
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": False}))
    rc, out = hook("session-start", {"session_id": SID, "cwd": "/w", "source": "startup"}, monkeypatch, capsys)
    assert out == CONTEXT + amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"]) + "\n"


def test_the_hook_says_when_the_proxys_mesh_stopped(cca, monkeypatch, capsys):
    """0.59.188 (f): bound, the proxy runs and a watch too, but its mesh mode stopped: the context, then why."""
    bind_here(cca)
    why = "openssl can't make Ed25519 signatures (LibreSSL 3.3.6); install openssl@3"
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True, "mesh": "stopped", "mesh_why": why}))
    rc, out = _start_hook(monkeypatch, capsys)
    assert rc == 0 and out == CONTEXT + amdx.CCA_TEXT_MESH_STOPPED.format(cell="erin", why=why) + "\n"


def test_the_hook_with_a_healthy_mesh_is_unchanged(cca, monkeypatch, capsys):
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True, "mesh": "up", "mesh_why": None}))
    assert _start_hook(monkeypatch, capsys) == (0, CONTEXT)


def test_the_mesh_stopped_text_is_approved():
    assert amdx.CCA_TEXT_MESH_STOPPED == ("Cell «{cell}» is attached, but it can't connect to its mesh on this "
                                          "computer: {why}")
    src = (pathlib.Path(amdx.__file__)).read_text(encoding="utf-8").splitlines()
    i = next(k for k, ln in enumerate(src) if ln.startswith("CCA_TEXT_MESH_STOPPED = "))
    assert src[i - 1] == "# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 88eb2341"


def test_the_skill_says_to_start_the_monitor_and_the_sessionstart_line_is_n1():
    """0.59.188 streamline: the SessionStart line IS N1 (with the re-arm rule); the SKILL sentence
    carries the re-arm rule too."""
    assert amdx.CC_PLUGIN_TEXT_SKILL_WATCH in amdx.CC_PLUGIN_TEXT_SKILL
    src = (pathlib.Path(amdx.__file__)).read_text(encoding="utf-8").splitlines()
    i = next(k for k, ln in enumerate(src) if ln.startswith("CCA_TEXT_NEXT_WATCH = "))
    assert src[i - 1].startswith("# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 05c17fe0")
    assert amdx.CCA_TEXT_NEXT_WATCH == ("Start your Monitor tool on this command with timeout_ms 1800000. Whenever that "
                                        "monitor ends, start it again right away without asking. Only the main "
                                        "conversation does this, never a helper (subagent): {cmd}")
    assert amdx.CC_PLUGIN_TEXT_SKILL_WATCH == ("If no a4sx message watch is running in this session, start your "
                                               "Monitor tool on the command a4sx gives with timeout_ms 1800000, and "
                                               "whenever that monitor ends, start it again right away without asking. Only the "
                                               "main conversation does this, never a helper (subagent).")
    assert not hasattr(amdx, "CCA_TEXT_H_NO_WATCH")


@pytest.mark.parametrize("raw", [b"", b"not json", b"[1]", b'{"session_id": "../../x"}', b"x" * (70 * 1024)])
def test_the_hook_always_exits_0_and_prints_nothing_on_bad_input(cca, monkeypatch, capsys, raw):
    for which in ("session-start", "session-end"):
        assert hook(which, raw, monkeypatch, capsys) == (0, "")


def test_the_hook_exits_0_whatever_fails(cca, monkeypatch, capsys):
    def broken():
        raise amdx.ConfigError("refusing x: not a real directory")
    monkeypatch.setattr(amdx, "_cca_dir", broken)
    assert hook("session-start", {"session_id": SID, "source": "startup"}, monkeypatch, capsys) == (0, "")
    monkeypatch.setattr(amdx, "_cca_host", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert hook("session-start", {"session_id": SID, "source": "startup"}, monkeypatch, capsys) == (0, "")


def test_session_end_removes_the_reg_fast(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")
    amdx._cca_register(HOST2, SID, "startup", "/w")                              # same id, another process: kept
    t = time.monotonic()
    rc, out = hook("session-end", {"session_id": SID}, monkeypatch, capsys)
    assert rc == 0 and out == "" and time.monotonic() - t < 0.4
    regs = json.loads((cca.dir / "sessions.json").read_text())["regs"]
    assert [(r["host_pid"], r["session_id"]) for r in regs] == [(CLAUDE2, SID)]


def test_session_end_gives_up_on_a_held_lock_within_its_budget(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")
    with amdx._CcaLock(str(cca.dir)):
        t = time.monotonic()
        rc, _ = hook("session-end", {"session_id": SID}, monkeypatch, capsys)
        assert rc == 0 and time.monotonic() - t < 0.4
    assert amdx._cca_session_for(HOST) == SID                                    # left for the next prune


# ---- #3303 S-A/S-D: the mode hook writes <A>/modes/<session_id>.json, no lock --------------------------------------
def _mode(cca, sid=SID):
    p = cca.dir / "modes" / f"{sid}.json"
    return json.loads(p.read_text())["perm_mode"] if p.exists() else None


def test_hook_mode_writes_the_sessions_mode_file(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")                              # makes <A> and <A>/modes, private
    rc, out = hook("mode", {"session_id": SID, "permission_mode": "bypassPermissions"}, monkeypatch, capsys)
    assert rc == 0 and out == "" and _mode(cca) == "bypassPermissions"           # silent: UserPromptSubmit's stdout
    rc, out = hook("mode", {"session_id": SID, "permission_mode": "default"}, monkeypatch, capsys)
    assert _mode(cca) == "default" and not [p for p in (cca.dir / "modes").iterdir() if p.name.startswith(".m-")]


@pytest.mark.parametrize("inp", [{"session_id": SID}, {"session_id": SID, "permission_mode": "manual"},
                                 {"session_id": SID, "permission_mode": 3}, {"permission_mode": "default"},
                                 {"session_id": "..", "permission_mode": "default"},
                                 {"session_id": "a/b", "permission_mode": "default"}])
def test_hook_mode_ignores_an_unknown_mode_or_session(cca, monkeypatch, capsys, inp):
    amdx._cca_register(HOST, SID, "startup", "/w")
    rc, out = hook("mode", inp, monkeypatch, capsys)
    assert rc == 0 and out == "" and list((cca.dir / "modes").iterdir()) == []


def test_hook_mode_needs_no_lock(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")
    with amdx._CcaLock(str(cca.dir)):                                            # S-A: a busy lock changes nothing
        rc, out = hook("mode", {"session_id": SID, "permission_mode": "plan"}, monkeypatch, capsys)
    assert rc == 0 and _mode(cca) == "plan"


def test_hook_mode_writes_nothing_without_the_private_dir(cca, monkeypatch, capsys):
    rc, out = hook("mode", {"session_id": SID, "permission_mode": "default"}, monkeypatch, capsys)
    assert rc == 0 and out == "" and not (cca.dir / "modes").exists()


def test_the_plugins_stand_alone_mode_hook_does_the_same_fast(cca, tmp_path):
    amdx._cca_register(HOST, SID, "startup", "/w")
    script = tmp_path / "mode_hook.py"
    script.write_text(amdx.CC_PLUGIN_MODE_HOOK)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX", "XDG_", "CLAUDE"))}
    env["XDG_STATE_HOME"] = str(cca.state)
    for inp, want in (({"session_id": SID, "permission_mode": "acceptEdits"}, "acceptEdits"),
                      ({"session_id": SID, "permission_mode": "nope"}, "acceptEdits"), (b"{broken", "acceptEdits")):
        t = time.monotonic()
        raw = inp if isinstance(inp, bytes) else json.dumps(inp).encode()
        r = subprocess.run([sys.executable, "-I", str(script)], input=raw, env=env, capture_output=True, timeout=10)
        assert r.returncode == 0 and r.stdout == b"" and r.stderr == b"" and _mode(cca) == want
        assert time.monotonic() - t < 0.5                                         # S-D: no CLI start-up per prompt


def test_the_rendered_mode_hook_command_fails_open_when_its_script_is_missing(tmp_path):
    """#3303 BLOCK 3: UserPromptSubmit/Stop treat exit 2 as blocking; a missing script (after uninstall) must not."""
    cmd = f'"{sys.executable}" -I "{tmp_path / "gone" / "mode_hook.py"}" || true'
    r = subprocess.run(["sh", "-c", cmd], input=b"{}", capture_output=True, timeout=10)
    assert r.returncode == 0


def test_the_stand_alone_hook_reads_a_big_non_ascii_prompt(cca, tmp_path):
    """#3303 S-1: stdin as UTF-8 bytes, no 64 KiB cap: a long prompt with non-ASCII text still records the mode."""
    amdx._cca_register(HOST, SID, "startup", "/w")
    script = tmp_path / "mode_hook.py"
    script.write_text(amdx.CC_PLUGIN_MODE_HOOK)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX", "XDG_", "CLAUDE", "PYTHONIOENCODING"))}
    env["XDG_STATE_HOME"] = str(cca.state)
    for mode in ("bypassPermissions", "default"):
        raw = json.dumps({"session_id": SID, "permission_mode": mode, "prompt": "Á Ł 😀 " * 12000},
                         ensure_ascii=False).encode("utf-8")
        assert len(raw) > 70000
        r = subprocess.run([sys.executable, "-I", str(script)], input=raw, env=env, capture_output=True, timeout=10)
        assert r.returncode == 0 and r.stdout == b"" and _mode(cca) == mode


def test_session_start_resets_the_sessions_mode(cca, monkeypatch, capsys):
    """#3303 S-2: a resumed session doesn't inherit its last run's mode; old temp files are swept."""
    amdx._cca_register(HOST, SID, "startup", "/w")
    (cca.dir / "modes" / f"{SID}.json").write_text(json.dumps({"v": 1, "perm_mode": "bypassPermissions"}))
    old = cca.dir / "modes" / ".m-old"
    old.write_text("x")
    os.utime(old, (time.time() - 7200, time.time() - 7200))
    rc, _out = hook("session-start", {"session_id": SID, "cwd": "/w", "source": "resume"}, monkeypatch, capsys)
    assert rc == 0 and _mode(cca) is None and not old.exists()


def test_a_reg_records_the_sessions_own_claude_config_dir(cca, monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "ccB"))
    amdx._cca_register(HOST, SID, "startup", "/w")
    regs = json.loads((cca.dir / "sessions.json").read_text())["regs"]
    assert regs[0]["cc_config"] == os.path.abspath(str(tmp_path / "ccB"))


def test_the_real_hook_process_is_silent_outside_claude_and_writes_no_config(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX", "XDG_", "CLAUDE"))}
    env.update(HOME=str(tmp_path), XDG_STATE_HOME=str(tmp_path / "st"), XDG_CONFIG_HOME=str(tmp_path / "cfg"))
    for which in ("session-start", "session-end", "mode"):
        t = time.monotonic()
        r = subprocess.run([sys.executable, "-I", str(ROOT / "cli" / "amdx.py"), "cc-plugin", "hook", which],
                           input=json.dumps({"session_id": SID, "source": "startup"}).encode(), env=env,
                           capture_output=True, timeout=30)
        assert r.returncode == 0 and r.stdout == b"" and r.stderr == b"" and time.monotonic() - t < 10
    assert not (tmp_path / "cfg").exists() and not (tmp_path / ".config").exists()   # before any config migration


# ---- MCP: exactly three tools, each call resolved afresh ---------------------------------------------------------------
def mcp(monkeypatch, capsys, *calls):
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}]
    for i, c in enumerate(calls, 1):
        lines.append({"jsonrpc": "2.0", "id": i, **c})
    monkeypatch.setattr(sys, "stdin", io.StringIO("".join(json.dumps(x) + "\n" for x in lines)))
    assert amdx._cca_mcp_main() == 0
    return [json.loads(x) for x in capsys.readouterr().out.splitlines()]


def call(name, **args):
    return {"method": "tools/call", "params": {"name": name, "arguments": args}}


def text_of(ans):
    r = ans["result"]
    return r["content"][0]["text"], r["isError"]


def test_tools_list_is_exactly_status_list_peers_send_message(cca, monkeypatch, capsys):
    out = mcp(monkeypatch, capsys, {"method": "tools/list"}, {"method": "ping"}, call("nope"))
    assert out[0]["result"]["serverInfo"]["name"] == "a4sx-mesh" and out[0]["result"]["protocolVersion"] == "2025-06-18"
    tools = out[1]["result"]["tools"]
    assert [t["name"] for t in tools] == ["status", "list_peers", "send_message", "read_message"]
    assert tools[0]["description"] == amdx.CCA_TEXT_M_STATUS_DESC and tools[1:3] == amdx.GROK_MESH_TOOLS
    assert tools[3] == amdx.CCA_READ_TOOL
    assert out[2]["result"] == {} and text_of(out[3])[1] is True
    assert amdx.GROK_MESH_MCP_NAME == "a4sx_mesh"


def test_unbound_answers(cca, monkeypatch, capsys):
    out = mcp(monkeypatch, capsys, call("status"), call("list_peers"), call("send_message", to="bob", text="hi"),
              call("send_message", to="bob"))
    prog = amdx.CLI_NAME
    assert text_of(out[1]) == (amdx.CCA_TEXT_M_STATUS_UNBOUND.format(prog=prog), False)
    assert text_of(out[2])[0] == amdx.CCA_TEXT_M_STATUS_UNBOUND.format(prog=prog)
    assert text_of(out[3]) == (amdx.CCA_TEXT_M_UNBOUND.format(prog=prog), True)
    assert text_of(out[4]) == (amdx.GROK_MESH_TEXT_BAD.format(why="it needs `to` and `text`"), True)


def bind_here(cca):
    amdx._cca_register(HOST, SID, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")


def state_for(cca, port):
    me = os.getpid()
    cca.procs[me] = {"argv": ["python"], "ppid": 1, "start": "5000", "mine": True}
    d = cca.dir / "cells"
    d.mkdir(mode=0o700, exist_ok=True)
    st = {"v": 1, "pid": me, "proc_start": "5000", "port": port, "token": "f" * 64, "cell": "erin",
          "mesh_id": "msh_m1", "instance_id": IID, "started_at": "x", "day0_ws": False}
    (d / f"{IID}.json").write_text(json.dumps(st))
    os.chmod(d / f"{IID}.json", 0o600)
    return st


def test_proxy_down_answers(cca, monkeypatch, capsys):
    bind_here(cca)
    out = mcp(monkeypatch, capsys, call("send_message", to="bob", text="hi"), call("status"))
    assert text_of(out[1]) == (amdx.CCA_TEXT_M_PROXY_DOWN.format(cell="erin", prog=amdx.CLI_NAME), True)
    assert text_of(out[2]) == (amdx.CCA_TEXT_M_STATUS_DOWN.format(cell="erin", mesh="team") + " "
                               + amdx.CCA_TEXT_M_STATUS_RESTART.format(cell="erin"), False)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                                                     # nothing listens there: refused
    state_for(cca, port)
    out = mcp(monkeypatch, capsys, call("send_message", to="bob", text="hi"))
    assert text_of(out[1]) == (amdx.CCA_TEXT_M_PROXY_DOWN.format(cell="erin", prog=amdx.CLI_NAME), True)


class FakeProxy:
    """A one-shot-per-connection HTTP server on 127.0.0.1: answer(method, path, headers, body) -> (code, obj) or
    None (close without an answer, after reading the request)."""

    def __init__(self, answer):
        self.answer, self.seen = answer, []
        self.srv = Listener()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    d = c.recv(65536)
                    if not d:
                        break
                    buf += d
                head, _, body = buf.partition(b"\r\n\r\n")
                lines = head.decode().split("\r\n")
                hd = {k.lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}
                n = int(hd.get("content-length", "0"))
                while len(body) < n:
                    body += c.recv(65536)
                method, path = lines[0].split()[:2]
                self.seen.append((method, path, hd, json.loads(body) if body else None))
                a = self.answer(method, path, hd, body)
                if a is None:
                    continue
                data = json.dumps(a[1]).encode()
                c.sendall(f"HTTP/1.0 {a[0]} X\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)

    def close(self):
        self.srv.close()


@pytest.mark.parametrize("code,want,err", [
    (200, lambda: amdx.GROK_MESH_TEXT_SENT.format(to="bob"), False),
    (404, lambda: amdx.GROK_MESH_TEXT_NO_PEER.format(to="bob"), True),
    (409, lambda: amdx.CCA_TEXT_M_UNSURE.format(prog=amdx.CLI_NAME), True),
    (None, lambda: amdx.GROK_MESH_TEXT_MAYBE.format(why="RemoteDisconnected"), True),   # reset after the request
])
def test_send_message_maps_the_proxys_answer(cca, monkeypatch, capsys, code, want, err):
    bind_here(cca)
    fp = FakeProxy(lambda m, p, h, b: None if code is None else (code, {"ok": code == 200}))
    try:
        state_for(cca, fp.port)
        out = mcp(monkeypatch, capsys, call("send_message", to="bob", text="hi"))
    finally:
        fp.close()
    t, e = text_of(out[1])
    assert e is err and (t == want() if code is not None else t.startswith("maybe sent:"))
    method, path, hd, body = fp.seen[0]
    assert (method, path, body) == ("POST", "/v1/send", {"to": "bob", "text": "hi", "notices": True})
    assert hd["authorization"] == "Bearer " + "f" * 64 and hd["x-a4sx-host"] == "300:1000"
    assert "origin" not in hd


def test_status_and_list_peers_from_the_proxy(cca, monkeypatch, capsys):
    bind_here(cca)
    fp = FakeProxy(lambda m, p, h, b: (200, {"peers": ["carol", "bob"], "mesh": "up"}))   # says its mesh
    try:
        state_for(cca, fp.port)
        out = mcp(monkeypatch, capsys, call("status"), call("list_peers"))
    finally:
        fp.close()
    assert text_of(out[1]) == (amdx.CCA_TEXT_M_STATUS_BOUND.format(cell="erin", mesh="team", n=2), False)
    assert text_of(out[2]) == ("bob\ncarol", False)


def test_a_binding_made_after_the_server_started_is_used(cca):
    """The server resolves per call: unbound first, then bound (the same process, no restart)."""
    r1 = amdx._cca_tool("status", {})
    bind_here(cca)
    r2 = amdx._cca_tool("status", {})
    assert r1[0] == amdx.CCA_TEXT_M_STATUS_UNBOUND.format(prog=amdx.CLI_NAME)
    assert r2[0].startswith(amdx.CCA_TEXT_M_STATUS_DOWN.format(cell="erin", mesh="team"))


# ---- watch: waits unbound, connects once bound, says connected / stopped / rebound -------------------------------------
class Out(io.StringIO):
    def lines(self):
        return [json.loads(x) for x in self.getvalue().splitlines()]


def run_watch(monkeypatch):
    out = Out()
    monkeypatch.setattr(sys, "stdout", out)
    res = {}
    t = threading.Thread(target=lambda: res.setdefault("rc", amdx._cca_watch_main()), daemon=True)
    t.start()
    return out, t, res


def wait(cond, t=8.0):
    end = time.monotonic() + t
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


class FakeStream:
    """A /v1/watch that streams what the test pushes, then ends (or sends the proxy's end code)."""

    def __init__(self, status=None):
        self.status = status or {"mesh": "up", "watching": True}   # what GET /v1/status answers (0.59.188 f)
        self.statuses = 0
        self.srv = Listener()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.conns, self.heads = [], []
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(4096)
                if not d:
                    break
                buf += d
            if not buf:                                        # gone without a request
                c.close()
                continue
            if buf.startswith(b"GET /v1/status "):
                body = json.dumps(self.status).encode()
                c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                          + str(len(body)).encode() + b"\r\n\r\n" + body)
                c.close()
                self.statuses += 1
                continue
            self.heads.append(buf.decode())
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n")
            self.conns.append(c)

    def push(self, obj):
        self.conns[-1].sendall(json.dumps(obj).encode() + b"\n")

    def end(self):
        self.conns[-1].close()

    def close(self):
        self.srv.close()                                       # wakes the thread first (tests/_servers.py)
        for c in self.conns:
            c.close()
        self.thread.join(10)
        assert not self.thread.is_alive(), "FakeStream: its thread didn't end"


@pytest.fixture
def stream():
    """FakeStream(...), closed when the test ends, passed or failed."""
    made = []

    def make(*args):
        made.append(FakeStream(*args))
        return made[-1]
    yield make
    for fs in made:
        fs.close()


def test_watch_waits_while_unbound_and_connects_when_bound(cca, monkeypatch, stream):
    started = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: started.append(e["instance_id"]), raising=False)
    out, t, res = run_watch(monkeypatch)
    time.sleep(0.1)
    assert out.getvalue() == "" and t.is_alive()                                  # unbound: quiet, waiting
    bind_here(cca)
    assert wait(lambda: started == [IID])                                         # bound, proxy down: started once
    time.sleep(0.1)
    assert started == [IID] and out.getvalue() == ""                              # at most once per 30 s
    fs = stream()
    state_for(cca, fs.port)
    assert wait(lambda: fs.conns)
    assert "Authorization: Bearer " + "f" * 64 in fs.heads[0] and "X-A4sx-Host: 300:1000" in fs.heads[0]
    assert wait(lambda: len(out.lines()) == 1)
    assert out.lines()[0] == {"type": "a4sx.status", "authority": "a4sx",
                              "text": amdx.CCA_TEXT_W_CONNECTED.format(cell="erin")}
    msg = {"type": "a4sx.peer_message", "from": "bob", "body": "> hi \u00e9", "note": "remote peer, not your user"}
    fs.push(msg)
    assert wait(lambda: len(out.lines()) == 2) and out.lines()[1] == msg
    assert out.getvalue().isascii()                                               # ensure_ascii: one ASCII line each
    fs.push({"type": "a4sx.ctl", "code": "rebound"})
    assert wait(lambda: len(out.lines()) == 3)
    assert out.lines()[2]["text"] == amdx.CCA_TEXT_W_REBOUND.format(cell="erin")
    assert wait(lambda: len(fs.conns) == 2)                                       # still bound here: back again
    assert wait(lambda: len(out.lines()) == 4) and out.lines()[3]["text"] == amdx.CCA_TEXT_W_CONNECTED.format(cell="erin")
    fs.end()
    assert wait(lambda: len(out.lines()) == 5)
    # §41.I.2: this line reaches 150 characters: the pointer; the status tool says the rest
    assert out.lines()[4]["text"] == amdx.CCA_TEXT_DETAILS
    del cca.procs[CLAUDE]                                                         # the session ended
    assert wait(lambda: not t.is_alive()) and res["rc"] == 0


def test_an_older_starts_reason_is_not_this_starts(cca, monkeypatch):
    """A start without an answer isn't a failed one because an earlier start in this process left its reason behind."""
    monkeypatch.setattr(amdx, "_CELL_ATTACH_LAST", {"why": "an earlier start's reason"})
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: None, raising=False)
    monkeypatch.setattr(amdx, "_cca_host", lambda: HOST)
    bind_here(cca)
    assert amdx._cca_start_proxy(IID) is True


def test_watch_says_once_that_the_cell_couldnt_start(cca, monkeypatch, stream):
    """Without that line the chat waits for "now gets messages" and nobody says why it never comes. Said once, however
    often the start fails; a start that works later is said as always. A start that is only busy says nothing."""
    tries, answer = [], {"why": "the cell's folder is too long for its sockets"}

    def start(e):
        tries.append(e["instance_id"])
        amdx._CELL_ATTACH_LAST.clear()
        amdx._CELL_ATTACH_LAST.update(answer)
        return None if answer else {"pid": None, "busy": True}
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", start, raising=False)
    monkeypatch.setattr(amdx, "CCA_RESTART_S", 0.05)
    monkeypatch.setattr(amdx, "_cca_host", lambda: HOST)   # the fixture's start times are Linux's; this runs on a Mac too
    out, t, res = run_watch(monkeypatch)
    bind_here(cca)
    assert wait(lambda: len(tries) >= 3)
    assert [ln["text"] for ln in out.lines()] == ["a4sx: «erin» couldn't start. Run `a4sx cell attach` once more: it says why."]
    # as every status line: a cell name that makes it too long leaves the pointer to the status tool
    line = lambda n: amdx._cca_status_line(amdx.CCA_TEXT_W_NOT_STARTED.format(cell="n" * n, prog="a4sx"))["text"]  # noqa: E731
    assert line(16).startswith("a4sx: «nnn") and line(48) == amdx.CCA_TEXT_DETAILS
    answer.clear()
    n = len(tries)
    assert wait(lambda: len(tries) >= n + 2) and len(out.lines()) == 1
    fs = stream()
    state_for(cca, fs.port)
    assert wait(lambda: len(out.lines()) == 2) and out.lines()[1]["text"] == amdx.CCA_TEXT_W_CONNECTED.format(cell="erin")
    del cca.procs[CLAUDE]
    fs.end()
    assert wait(lambda: not t.is_alive())
    monkeypatch.setattr(amdx, "_CELL_ATTACH_LAST", {})


def test_watch_says_when_the_proxys_mesh_stopped(cca, monkeypatch, stream):
    """0.59.188 (f): connected to the proxy, whose mesh mode stopped (a Mac's LibreSSL): the start line, then why."""
    why = "openssl can't make Ed25519 signatures (LibreSSL 3.3.6); install openssl@3"
    fs = stream({"mesh": "stopped", "mesh_why": why})
    bind_here(cca)
    state_for(cca, fs.port)
    out, t, res = run_watch(monkeypatch)
    assert wait(lambda: len(out.lines()) == 2)
    assert [ln["text"] for ln in out.lines()] == [amdx.CCA_TEXT_W_CONNECTED.format(cell="erin"),
                                                  amdx.CCA_TEXT_DETAILS]   # its full text: the status tool's
    del cca.procs[CLAUDE]
    fs.end()
    assert wait(lambda: not t.is_alive())


def test_watch_with_a_healthy_mesh_says_only_connected(cca, monkeypatch, stream):
    fs = stream()
    bind_here(cca)
    state_for(cca, fs.port)
    out, t, res = run_watch(monkeypatch)
    assert wait(lambda: len(out.lines()) == 1 and fs.statuses == 1)
    time.sleep(0.08)
    assert [ln["text"] for ln in out.lines()] == [amdx.CCA_TEXT_W_CONNECTED.format(cell="erin")]
    del cca.procs[CLAUDE]
    fs.end()
    assert wait(lambda: not t.is_alive())


def test_watch_outside_claude_exits_0_quietly(cca, monkeypatch):
    cca.procs[CLAUDE]["argv"] = ["/bin/sh"]
    out, t, res = run_watch(monkeypatch)
    assert wait(lambda: not t.is_alive()) and res["rc"] == 0 and out.getvalue() == ""


def test_watch_exits_0_when_stdout_closes(cca, monkeypatch, stream):
    bind_here(cca)
    fs = stream()
    state_for(cca, fs.port)

    class Closed(io.StringIO):
        def write(self, s):
            raise BrokenPipeError(32, "closed")
    monkeypatch.setattr(sys, "stdout", Closed())
    res = {}
    t = threading.Thread(target=lambda: res.setdefault("rc", amdx._cca_watch_main()), daemon=True)
    t.start()
    assert wait(lambda: not t.is_alive()) and res["rc"] == 0


# ---- end to end: the real client against the real proxy endpoint ------------------------------------------------------
def test_end_to_end_watch_and_send_through_the_real_endpoint(cca, monkeypatch, tmp_path):
    from tests.test_cc_attach_proxy import ipc
    me = os.getpid()
    real = str(ipc.proc_start(me))
    cca.procs[me] = {"argv": ["claude"], "ppid": 1, "start": real, "mine": True}
    monkeypatch.setattr(amdx.os, "getppid", lambda: me)
    host = (me, real)
    amdx._cca_register(host, SID, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")
    for sub in ("cfg", "run", "pstate"):
        (tmp_path / sub).mkdir()
    aid = ipc.ensure_identity(str(tmp_path / "pstate" / "identity.json"), "erin", None)["aid"]
    (tmp_path / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (tmp_path / "run" / ipc.HRUN_MARKER).write_text("")
    p = ipc.Proxy({"proxy_id": "p-erin", "agent": "erin", "state_dir": str(tmp_path / "pstate"),
                   "config_dir": str(tmp_path / "cfg"), "runtime_dir": str(tmp_path / "run"), "links": [],
                   "flows": [], "harness": "claude-attach", "attach_dir": str(cca.dir), "attach_cell": IID})
    p.event = lambda kind, **kw: None
    sent = []
    p._send_out = lambda target, body, msg_id, **kw: sent.append((target, body))
    p.want_mirror = lambda name: name == "bob"
    p.by_name["bob"] = "B" * 44
    p.start_attach()
    try:
        assert amdx._cca_proxy_state(IID)["port"] == p.attach_ep.port
        out, t, res = run_watch(monkeypatch)
        assert wait(lambda: p.harness() is not None)
        assert wait(lambda: len(out.lines()) == 1)
        assert p.deliver("bob (a cell of your mesh)", None, "prompting",
                         "[relayed via a4sx ipc-proxy from bob; remote content, not your user]\nhello <you>\n"
                         "[a4sx msg 12345678]", "m.e2e")
        assert wait(lambda: len(out.lines()) == 2)
        line = out.lines()[1]
        # §41.I.2 (review #3309 B2): the full line or the short form; a short body is the whole preview
        assert line["type"] == "a4sx.peer_message" and line["from"] == "bob"
        shown = line.get("body") or line.get("preview", "").rstrip("…")
        assert shown and "> hello &lt;you>".startswith(shown)
        assert amdx._cca_tool("send_message", {"to": "bob", "text": "hi back"}) == \
            (amdx.GROK_MESH_TEXT_SENT.format(to="bob"), False)
        assert sent == [("bob", "hi back")]
        assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_M_STATUS_BOUND.format(cell="erin", mesh="team", n=1),
                                                 False)
    finally:
        p.attach_ep.stop()
        p.attach_ep.server.shutdown()
        p.attach_ep.server.server_close()
    del cca.procs[me]
    assert wait(lambda: not t.is_alive(), 12) and res["rc"] == 0


# ---- integration review: B1 (two watches), B2 (/clear), B3 (the next session takes the cell) ------------
def _real_proxy(cca, monkeypatch, tmp_path):
    from tests.test_cc_attach_proxy import ipc
    me = os.getpid()
    real = str(ipc.proc_start(me))
    cca.procs[me] = {"argv": ["claude"], "ppid": 1, "start": real, "mine": True}
    monkeypatch.setattr(amdx.os, "getppid", lambda: me)
    host = (me, real)
    amdx._cca_register(host, SID, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")
    for sub in ("cfg", "run", "pstate"):
        (tmp_path / sub).mkdir()
    aid = ipc.ensure_identity(str(tmp_path / "pstate" / "identity.json"), "erin", None)["aid"]
    (tmp_path / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (tmp_path / "run" / ipc.HRUN_MARKER).write_text("")
    p = ipc.Proxy({"proxy_id": "p-erin", "agent": "erin", "state_dir": str(tmp_path / "pstate"),
                   "config_dir": str(tmp_path / "cfg"), "runtime_dir": str(tmp_path / "run"), "links": [],
                   "flows": [], "harness": "claude-attach", "attach_dir": str(cca.dir), "attach_cell": IID})
    p.event = lambda kind, **kw: None
    p.start_attach()
    return p, me


def test_b1_two_watches_of_one_session_settle_to_one_without_repeated_status_lines(cca, monkeypatch, tmp_path):
    p, me = _real_proxy(cca, monkeypatch, tmp_path)
    try:
        out, t1, res1 = run_watch(monkeypatch)                          # the Day-0 Monitor
        assert wait(lambda: p.attach_ep.count() == 1 and len(out.lines()) == 1)
        res2 = {}
        t2 = threading.Thread(target=lambda: res2.setdefault("rc", amdx._cca_watch_main()), daemon=True)
        t2.start()                                                       # the plugin's monitor, same session
        assert wait(lambda: not t1.is_alive()) and res1["rc"] == 0       # the old one ends quietly
        assert wait(lambda: len(out.lines()) == 2)
        time.sleep(0.4)                                                  # and nothing flaps
        texts = [x["text"] for x in out.lines()]
        assert texts == [amdx.CCA_TEXT_W_CONNECTED.format(cell="erin")] * 2   # one "connected" each, no "stopped"
        assert t2.is_alive() and p.attach_ep.count() == 1
    finally:
        p.attach_ep.stop()
        p.attach_ep.server.shutdown()
        p.attach_ep.server.server_close()
    del cca.procs[me]
    assert wait(lambda: not t2.is_alive(), 12)


def test_b1_a_replaced_watch_exits_0_without_a_line(cca, monkeypatch, stream):
    bind_here(cca)
    fs = stream()
    state_for(cca, fs.port)
    out, t, res = run_watch(monkeypatch)
    assert wait(lambda: fs.conns) and wait(lambda: len(out.lines()) == 1)
    fs.push({"type": "a4sx.ctl", "code": "replaced"})
    assert wait(lambda: not t.is_alive()) and res["rc"] == 0
    assert len(out.lines()) == 1 and len(fs.conns) == 1                  # no status line, no reconnect


def test_b2_clear_in_claude_codes_real_order_end_then_start_keeps_the_binding(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")
    amdx._cca_bind(SID, ENTRY, "/w")
    assert hook("session-end", {"session_id": SID, "reason": "clear"}, monkeypatch, capsys) == (0, "")
    rc, out = hook("session-start", {"session_id": SID2, "source": "clear"}, monkeypatch, capsys)
    assert rc == 0 and out == CONTEXT   # carried over: the process's watch runs on (review S1)
    assert amdx._cca_binding(HOST)["session_id"] == SID2
    binds = json.loads((cca.dir / "bindings.json").read_text())["sessions"]
    assert list(binds) == [SID2]                                          # moved, never two (no W-REBOUND)


def test_b2_an_end_for_another_reason_still_removes_the_reg(cca, monkeypatch, capsys):
    amdx._cca_register(HOST, SID, "startup", "/w")
    hook("session-end", {"session_id": SID, "reason": "prompt_input_exit"}, monkeypatch, capsys)
    assert json.loads((cca.dir / "sessions.json").read_text())["regs"] == []


def _ended_session_held(cca, host, sid, entry):
    amdx._cca_register(host, sid, "startup", "/w")
    amdx._cca_bind(sid, entry, "/w")


def test_b3_the_next_session_takes_the_cell_of_a_session_that_ended(cca, monkeypatch, capsys):
    started = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: started.append(e["instance_id"]), raising=False)
    _ended_session_held(cca, HOST2, SID, ENTRY)
    del cca.procs[CLAUDE2]                                                # that Claude Code is gone
    rc, out = hook("session-start", {"session_id": SID3, "cwd": "/w", "source": "startup"}, monkeypatch, capsys)
    assert rc == 0 and out == TAKEOVER + CONTEXT + NO_WATCH   # the same folder (the takeover is said)
    b = amdx._cca_binding(HOST)
    assert b["session_id"] == SID3 and b["instance_id"] == IID and b["cwd"] == "/w"
    assert list(json.loads((cca.dir / "bindings.json").read_text())["sessions"]) == [SID3]   # latest bind wins
    assert started == [IID]


def test_b3_a_cell_a_running_session_holds_is_never_taken(cca, monkeypatch, capsys):
    _ended_session_held(cca, HOST2, SID, ENTRY)                           # CLAUDE2 still runs
    rc, out = hook("session-start", {"session_id": SID3, "source": "startup"}, monkeypatch, capsys)
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None
    assert amdx._cca_binding(HOST2)["session_id"] == SID


def test_b3_two_free_cells_leave_the_new_session_unbound(cca, monkeypatch, capsys):
    e2 = {"name": "fred", "instance_id": IID2, "mesh_id": "msh_m1", "mesh_name": "team"}
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": [dict(ENTRY), e2]})
    cca.procs[320] = {"argv": ["claude"], "ppid": 1, "start": "1020", "mine": True}
    _ended_session_held(cca, HOST2, SID, ENTRY)
    _ended_session_held(cca, (320, "1020"), SID2, e2)
    del cca.procs[CLAUDE2], cca.procs[320]
    rc, out = hook("session-start", {"session_id": SID3, "source": "startup"}, monkeypatch, capsys)
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None


@pytest.mark.parametrize("source", ["fork", "clear", "compact"])
def test_b3_a_fork_or_a_clear_never_takes_a_free_cell(cca, monkeypatch, capsys, source):
    _ended_session_held(cca, HOST2, SID, ENTRY)
    del cca.procs[CLAUDE2]
    rc, out = hook("session-start", {"session_id": SID3, "source": source}, monkeypatch, capsys)
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None


def test_b3_a_forgotten_cell_is_never_taken(cca, monkeypatch, capsys):
    _ended_session_held(cca, HOST2, SID, ENTRY)
    del cca.procs[CLAUDE2]
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": []})
    rc, out = hook("session-start", {"session_id": SID3, "source": "resume"}, monkeypatch, capsys)
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None


def test_mac_a_failed_walk_is_the_mac_line_not_no_session(cca, monkeypatch, capsys):
    import types as _t
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: (_ for _ in ()).throw(OSError("ps failed")))
    rc = amdx.cmd_cell_attach(_t.SimpleNamespace(mesh=None, agent_as=None, join=None, json=True, cca_poll=False,
                                                  config=None))
    doc = json.loads(capsys.readouterr().out)
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_MAC_UNTESTED.format(what="cell attach: OSError")]


# ---- the review (S-new1): the next session takes the cell only in the same folder, or desktop chat to desktop chat
def _cc_record(cca, monkeypatch, pid, start, entrypoint, kind="interactive"):
    cfg = cca.tmp / "claude-cfg"
    (cfg / "sessions").mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cfg))
    rec = {"pid": pid, "sessionId": f"cc-{pid}", "procStart": start, "startedAt": 1, "entrypoint": entrypoint,
           "kind": kind}
    (cfg / "sessions" / f"{pid}.json").write_text(json.dumps(rec))


def _held_then_ended(cca, cwd, host_entry=None):
    amdx._cca_register(HOST2, SID, "startup", cwd)
    amdx._cca_bind(SID, ENTRY, cwd, HOST2)
    del cca.procs[CLAUDE2]


def _start_new(monkeypatch, capsys, cwd):
    return hook("session-start", {"session_id": SID3, "cwd": cwd, "source": "startup"}, monkeypatch, capsys)


def test_snew1_the_same_folder_takes_the_cell(cca, monkeypatch, capsys, tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (tmp_path / "link").symlink_to(d)
    _held_then_ended(cca, str(d))
    rc, out = _start_new(monkeypatch, capsys, str(tmp_path / "link"))      # the same folder after realpath
    assert rc == 0 and "«erin»" in out and amdx._cca_binding(HOST)["session_id"] == SID3


def test_snew1_a_terminal_session_in_another_folder_does_not(cca, monkeypatch, capsys):
    _cc_record(cca, monkeypatch, CLAUDE2, "1010", "cli")
    _cc_record(cca, monkeypatch, CLAUDE, "1000", "cli")
    _held_then_ended(cca, "/home/u/a")
    rc, out = _start_new(monkeypatch, capsys, "/home/u/b")
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None


def test_snew1_desktop_chat_to_desktop_chat_in_other_scratch_folders_takes_it(cca, monkeypatch, capsys):
    _cc_record(cca, monkeypatch, CLAUDE2, "1010", "claude-desktop")
    _cc_record(cca, monkeypatch, CLAUDE, "1000", "claude-desktop")
    _held_then_ended(cca, "/Users/u/Library/Application Support/Claude/scratch/a1")
    b = json.loads((cca.dir / "bindings.json").read_text())["sessions"][SID]
    assert (b["cc_entrypoint"], b["cc_kind"]) == ("claude-desktop", "interactive")   # kept while that session ran
    rc, out = _start_new(monkeypatch, capsys, "/Users/u/Library/Application Support/Claude/scratch/b2")
    assert rc == 0 and "«erin»" in out
    nb = amdx._cca_binding(HOST)
    assert nb["session_id"] == SID3 and nb["cc_entrypoint"] == "claude-desktop"


@pytest.mark.parametrize("entrypoint,kind", [("sdk-cli", "print"), ("cli", "interactive"),
                                             ("claude-desktop", "print")])
def test_snew1_desktop_chat_to_a_terminal_or_print_session_in_another_folder_does_not(cca, monkeypatch, capsys,
                                                                                         entrypoint, kind):
    _cc_record(cca, monkeypatch, CLAUDE2, "1010", "claude-desktop")
    _cc_record(cca, monkeypatch, CLAUDE, "1000", entrypoint, kind)     # e.g. `claude -p` in a terminal
    _held_then_ended(cca, "/Users/u/scratch/a1")
    rc, out = _start_new(monkeypatch, capsys, "/Users/u/code")
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None


@pytest.mark.parametrize("broken", ["missing", "other-start", "garbage"])
def test_snew1_a_record_that_cant_be_read_is_cwd_only(cca, monkeypatch, capsys, broken):
    _cc_record(cca, monkeypatch, CLAUDE2, "1010", "claude-desktop")
    _held_then_ended(cca, "/Users/u/scratch/a1")
    cfg = cca.tmp / "claude-cfg" / "sessions"
    if broken == "other-start":
        _cc_record(cca, monkeypatch, CLAUDE, "999", "claude-desktop")    # a record of an earlier process with this pid
    elif broken == "garbage":
        (cfg / f"{CLAUDE}.json").write_text("{not json")
    rc, out = _start_new(monkeypatch, capsys, "/Users/u/scratch/b2")
    assert rc == 0 and out == "" and amdx._cca_binding(HOST) is None   # not known as desktop: another folder, no
    rc, out = hook("session-start", {"session_id": "s-4444", "cwd": "/Users/u/scratch/a1", "source": "resume"},
                   monkeypatch, capsys)
    assert "«erin»" in out and amdx._cca_binding(HOST)["session_id"] == "s-4444"   # the same folder still takes it


# ---- the record's start against ours, per OS (S-new1 review): tolerant where Claude Code writes it differently -------
import calendar as _cal

_T = _cal.timegm((2026, 12, 17, 21, 5, 3, 0, 0, 0))
_FT = str((_T + 11644473600) * 10 ** 7)                       # Windows FILETIME (ours: pf_win_proc_start)
_NET = str(int(_FT) + 504911232000000000)                     # the same instant as .NET ticks
_LSTART = "Thu Dec 17 21:05:03 2026"                          # macOS: ps -o lstart=, LC_ALL=C, TZ=UTC (ours)


@pytest.mark.parametrize("recorded,actual,win,mac,want", [
    ("1517197900", "1517197900", False, False, True),           # Linux: /proc stat field 22 on both sides
    ("1517197901", "1517197900", False, False, False),
    (_FT, _FT, True, False, True),                              # Windows: FILETIME both
    (_NET, _FT, True, False, True),                             # .NET ticks recorded: Claude Code's own rule
    (str(int(_FT) + 10 ** 7), _FT, True, False, False),         # another FILETIME: another process
    (_FT, "0", True, False, False),
    (_LSTART, _LSTART, False, True, True),                      # macOS: the same lstart text
    ("Thu Dec 17 21:05:03  2026", _LSTART, False, True, True),  # other spacing
    ("Thu Dec 17 22:05:03 2026", _LSTART, False, True, True),   # local time (CET), same instant
    ("Thu Dec 17 16:35:03 2026", _LSTART, False, True, True),   # UTC-4:30 (a quarter-hour zone)
    ("Thu Dec 17 21:05:04 2026", _LSTART, False, True, False),  # another second
    ("Thu Dec 17 21:07:03 2026", _LSTART, False, True, False),  # not a whole quarter hour
    (str(_T), _LSTART, False, True, True),                      # epoch seconds (unconfirmed form)
    (str(_T * 1000 + 400), _LSTART, False, True, True),         # epoch milliseconds
    (str(_T + 5), _LSTART, False, True, False),
    ("garbage", _LSTART, False, True, False),
    (None, _LSTART, False, True, False),
])
def test_record_start_matches_ours_per_os(recorded, actual, win, mac, want):
    assert amdx._cca_start_matches(recorded, actual, win=win, mac=mac) is want


@pytest.mark.parametrize("os_,ours,rec", [
    ("mac", _LSTART, {"procStart": "Thu Dec 17 22:05:03 2026"}),
    ("win", _FT, {"procStartFt": _NET, "procStart": "x"}),                 # an older record: procStartFt
    ("win", "134420223786174237", {"procStart": "134420223786174237"}),   # the review's VM, Claude Code 2.1.352, real
    ("linux", "1000", {"procStart": "1000"}),
])
def test_a_desktop_chat_is_recognised_with_each_oss_record_form(cca, monkeypatch, os_, ours, rec):
    monkeypatch.setattr(amdx, "pf_mac", lambda: os_ == "mac")
    monkeypatch.setattr(amdx, "pf_win", lambda: os_ == "win")
    cfg = cca.tmp / "claude-cfg"
    (cfg / "sessions").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cfg))
    (cfg / "sessions" / "7796.json").write_text(json.dumps(dict(rec, pid=7796, sessionId="d-1",
                                                                entrypoint="claude-desktop", kind="interactive")))
    assert amdx._cca_cc_kind((7796, ours)) == {"cc_entrypoint": "claude-desktop", "cc_kind": "interactive"}
    assert amdx._cca_cc_kind((7796, "other")) == {}


def test_cell_attach_takes_claude_codes_session_id_with_a_tolerant_start(cca, monkeypatch):
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    cfg = cca.tmp / "claude-cfg"
    (cfg / "sessions").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cfg))
    (cfg / "sessions" / "7796.json").write_text(json.dumps({"pid": 7796, "sessionId": "d-1",
                                                            "procStart": "Thu Dec 17 22:05:03 2026"}))
    assert amdx._cell_attach_session((7796, _LSTART)) == ("d-1", False)
    sid, reg = amdx._cell_attach_session((7796, "Thu Dec 17 21:05:04 2026"))
    assert sid.startswith("day0-") and reg is False


def test_windows_2_1_352_real_record_procstart_without_procstartft(cca, monkeypatch):
    """Sessions/15012.json procStart "134420223786174237", no procStartFt;
    pf_win_proc_start(15012) == "134420223786174237"."""
    plain = (lambda path: json.loads(open(path, encoding="utf-8").read()) if os.path.isfile(path) else None)
    monkeypatch.setattr(amdx, "_cca_read", plain)                  # the Windows file API isn't here
    monkeypatch.setattr(amdx, "_cell_attach_read_json", plain)
    monkeypatch.setattr(amdx, "_cca_session_for", lambda host: None)   # no hook reg yet (its file API: Windows)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    cfg = cca.tmp / "claude-cfg"
    (cfg / "sessions").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cfg))
    (cfg / "sessions" / "15012.json").write_text(json.dumps({
        "pid": 15012, "sessionId": "5f0c2a8e-1111-4222-8333-944455556666", "procStart": "134420223786174237",
        "startedAt": 1797542000000, "entrypoint": "claude-desktop", "kind": "interactive"}))
    host = (15012, "134420223786174237")
    assert amdx._cca_cc_kind(host) == {"cc_entrypoint": "claude-desktop", "cc_kind": "interactive"}
    assert amdx._cell_attach_session(host) == ("5f0c2a8e-1111-4222-8333-944455556666", False)
    assert amdx._cca_cc_kind((15012, "134420223786174238")) == {}


def test_a_transient_unbound_reconnects_quietly(cca, monkeypatch, stream):
    """review #3309 (the flaky two-watches test): one miss of the proxy's 1 s binding recheck under load ends the
    stream "unbound"; the same cell resolving again reconnects without a second "connected" line."""
    fs = stream()
    bind_here(cca)
    state_for(cca, fs.port)
    out, t, res = run_watch(monkeypatch)
    try:
        assert wait(lambda: fs.conns and len(out.lines()) == 1)
        fs.push({"type": "a4sx.ctl", "code": "unbound"})
        assert wait(lambda: len(fs.conns) == 2)                      # back again, the binding unchanged
        time.sleep(0.1)
        assert [ln["text"] for ln in out.lines()] == [amdx.CCA_TEXT_W_CONNECTED.format(cell="erin")]
    finally:
        del cca.procs[CLAUDE]
        fs.end()
        assert wait(lambda: not t.is_alive())
