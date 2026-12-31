"""AHP MVP phase 1 (#2129, #2128 item 2), the launcher's side.

- `launch --agent-host-fd N` (hidden; `a4sx agent-host` passes it): one end of a socket pair the agent host made.
  It is checked before anything starts, goes to the ipc-proxy only (`--host-control-fd`, never to Claude Code), and
  a4sx's settings layer then accepts (the proxy is the gate, one message at a time). A repo's or the organization's
  hold would make every delivery fail, so that launch is refused; so is --auto-allow-ipc-messages with it.
- The agent host's dir in the a4sx state tree is denied to every cell (Edit and Read rules, sandbox), also before it
  exists.
- One launch per cell: a second start of a running cell is refused with the running launch's pid (before 0.32.3 it
  ran on without its ipc-proxy and said nothing: AHP prototype F5).
"""
from __future__ import annotations

import json
import os
import pathlib
import socket
import types

import pytest

from tests.test_local_mode_p2_launch import PROF, _ns, _wire, amdx, env  # noqa: F401
from tests.test_cli_mesh_registry import MESH, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _store_cell  # noqa: F401


@pytest.fixture(autouse=True)
def _no_launch_lock_left():
    """A refused launch exits with its early lock still in the table (a real process ends there): free it."""
    yield
    for name, island in list(amdx._LAUNCH_LOCKS):
        amdx._ipc_launch_unlock(name, island)


@pytest.fixture
def pair_fd():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    fd = b.detach()
    yield fd
    a.close()
    try:
        os.close(fd)
    except OSError:
        pass


CELL_MESH = {"tier": "reduced", "cell": {"name": "reviewer"}}


# ---- the fd -----------------------------------------------------------------------------------------------------
def test_no_flag_no_fd():
    assert amdx._ipc_host_fd(types.SimpleNamespace(), CELL_MESH, None) is None


def test_a_socket_pair_end_for_a_cell_is_taken(pair_fd, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    assert amdx._ipc_host_fd(types.SimpleNamespace(agent_host_fd=pair_fd), CELL_MESH, None) == pair_fd


@pytest.mark.parametrize("mesh", [None, {"tier": "reduced"}, {"tier": "uid", "cell": {"name": "reviewer"}}])
def test_only_with_a_cell_that_runs_a_local_proxy(pair_fd, mesh, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_host_fd(types.SimpleNamespace(agent_host_fd=pair_fd), mesh, None)
    assert str(e.value) == amdx.IPC_TEXT_HOST_FD_WHERE


def test_never_with_auto_allow(pair_fd, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_host_fd(types.SimpleNamespace(agent_host_fd=pair_fd), CELL_MESH, "flag")
    assert str(e.value) == amdx.IPC_TEXT_HOST_FD_AUTO_ALLOW


def test_on_windows_only_a_connected_loopback_pair_handle_is_taken(pair_fd, monkeypatch):
    # AHP on Windows (CLI 0.40.0): the flag carries the SOCKET handle of the host's loopback TCP pair. On Linux a
    # socket's fd plays the handle: socket(fileno=) asks the kernel what it is, as Winsock does on Windows
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    ns = types.SimpleNamespace

    def why(h):
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_host_fd(ns(agent_host_fd=h), CELL_MESH, None)
        return str(e.value)
    assert "isn't the agent host's connected loopback pair" in why(pair_fd)   # a unix pair is not it on Windows
    a, b = amdx.pf_socketpair(win=True)
    try:
        b.set_inheritable(True)
        got = amdx._ipc_host_fd(ns(agent_host_fd=b.fileno()), CELL_MESH, None)
        assert got == b.fileno() and isinstance(got, amdx._PfWinSock)
        assert not os.get_inheritable(b.fileno())   # nothing else this launch starts inherits it
        a.sendall(b"x")
        assert b.recv(1) == b"x"   # validated, not closed
    finally:
        a.close()
        b.close()
    r, w = os.pipe()
    try:
        assert "that handle isn't a socket this launch inherited" in why(r)
    finally:
        os.close(r)
        os.close(w)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        assert "isn't the agent host's connected loopback pair" in why(srv.fileno())   # a listener, not a pair
    finally:
        srv.close()
    assert "not an inherited socket handle" in why(0) and "not an inherited socket handle" in why(True)
    text = why(0)
    assert text == amdx.IPC_TEXT_HOST_FD_BAD_WIN.format(fd=0, why="not an inherited socket handle")
    assert "nothing was started" in text


def test_a_bad_fd_is_named(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    ns = types.SimpleNamespace

    def why(fd):
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_host_fd(ns(agent_host_fd=fd), CELL_MESH, None)
        return str(e.value)
    assert "not an inherited fd (3 or more)" in why(1)
    r, w = os.pipe()
    try:
        assert "that fd isn't a socket" in why(r)
    finally:
        os.close(r)
        os.close(w)
    closed = os.open(str(tmp_path), os.O_RDONLY)
    os.close(closed)
    assert "that fd isn't open in this launch" in why(closed)
    u = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        assert "isn't a unix stream socket pair" in why(u.fileno())
    finally:
        u.close()
    assert why(1) == amdx.IPC_TEXT_HOST_FD_BAD.format(fd=1, why="not an inherited fd (3 or more)")


def test_without_a_cell_the_flag_is_refused_never_ignored(monkeypatch, capsys):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_ns(agent_host_fd=7, ipc_proxy="on", agent_as="alice"))
    assert str(e.value) == f"{amdx.PROG}: {amdx.IPC_TEXT_HOST_FD_WHERE}"


def test_seed_only_refuses_it(capsys):
    a = types.SimpleNamespace(seed_only=True, session="saved-one", agent_host_fd=7, passthrough=[], harness=None)
    assert amdx._launch_seed_only(a) == 2
    assert f"--seed-only cannot be combined with {amdx.AGENT_HOST_FD_FLAG}" in capsys.readouterr().err


def test_the_flag_parses_and_is_hidden(monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr(amdx, "cmd_launch", lambda a: seen.update(fd=a.agent_host_fd) or 0)
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "launch", "--cell", "reviewer", "--agent-host-fd", "5"])
    amdx.main()
    assert seen["fd"] == 5
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "launch", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    assert "--agent-host-fd" not in capsys.readouterr().out


def test_the_resume_line_never_carries_the_fd():
    toks = amdx._cell_resume_tokens("reviewer", ["launch", "--cell", "reviewer", "--agent-host-fd", "5",
                                                 "--agent-host-fd=6", "--local-login"], "sid-1")
    assert "--agent-host-fd" not in " ".join(toks) and "5" not in toks and "--local-login" in toks


# ---- the settings layer and the hint ------------------------------------------------------------------------------
def test_the_layer_accepts_under_the_host_and_nothing_else_changes(env):
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    base = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True)).read())
    on = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True, host_held=True)).read())
    assert on.pop("crossSessionInbound") == "accept"
    assert on == base   # no write-ask hook either: that one belongs to --auto-allow-ipc-messages


def test_a_strict_hold_refuses_the_hosted_launch(env, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert amdx._ipc_launch_hint([], None, True) == "accept"
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"crossSessionInbound": "hold"}))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_launch_hint([], None, True)
    assert str(e.value) == amdx.IPC_TEXT_HOST_FD_STRICT_HOLD
    assert amdx._ipc_launch_hint([], None, False) == "hold"   # without the host: only the hint


def test_a_user_level_hold_is_outranked_by_a4sxs_layer(env, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (pathlib.Path(env["user"]) / "settings.json").write_text(json.dumps({"crossSessionInbound": "hold"}))
    assert amdx._ipc_launch_hint([], None, True) == "accept"


def test_the_agent_host_dir_is_denied_to_every_cell_before_it_exists(env):
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    hd = os.path.join(amdx._state_home(), "a4sx", amdx.AGENT_HOST_DIR)
    assert not os.path.exists(hd)
    dirs, _files = amdx._ipc_protected_paths(overlay, "alice", "isl-abc123", None, None)
    assert hd in dirs
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True, mesh=CELL_MESH,
                                           host_held=True)).read())
    deny = " ".join(s["permissions"]["deny"])
    assert f"Edit(/{hd}" in deny and f"Read(/{hd}" in deny
    assert any(p.rstrip("/").endswith(amdx.AGENT_HOST_DIR) for p in s["sandbox"]["filesystem"]["denyRead"])
    assert any(p.rstrip("/").endswith(amdx.AGENT_HOST_DIR) for p in s["sandbox"]["filesystem"]["denyWrite"])



@pytest.mark.parametrize("exists", [False, True])
@pytest.mark.parametrize("sandbox", [True, False])
def test_the_token_file_is_in_every_cells_read_and_edit_rules(env, exists, sandbox):
    """#2143 (decision ahp-token-storage: A): the token file, by its exact path and through its dir, in the Read and
    Edit deny rules (with or without the sandbox) and in the sandbox's denyRead/denyWrite."""
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    hd = os.path.join(amdx._state_home(), "a4sx", amdx.AGENT_HOST_DIR)
    tf = os.path.join(hd, amdx.AGENT_HOST_TOKEN_FILE)
    assert amdx._agent_host_token_path() == tf
    if exists:
        os.makedirs(hd, mode=0o700)
        pathlib.Path(tf).write_text("x\n")
    assert tf in amdx._mesh_read_denied("alice")[1] and hd in amdx._mesh_read_denied("alice")[0]
    assert tf in amdx._ipc_protected_paths(overlay, "alice", "isl-abc123", None, None)[1]
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", sandbox, mesh=CELL_MESH,
                                           host_held=True)).read())
    deny = s["permissions"]["deny"]
    for f in amdx._path_forms(tf):
        assert f"Read(/{f})" in deny and f"Edit(/{f})" in deny
    for d in amdx._path_forms(hd):
        assert {f"Read(/{d})", f"Read(/{d}/**)", f"Edit(/{d})", f"Edit(/{d}/**)"} <= set(deny)
    assert not any(r.startswith("Bash(") for r in deny)
    if sandbox:
        fs = s["sandbox"]["filesystem"]
        assert tf in fs["denyRead"] and hd in fs["denyRead"] and tf in fs["denyWrite"] and hd in fs["denyWrite"]
    else:
        assert "sandbox" not in s


def test_the_token_file_is_read_denied_to_a_launch_outside_a_mesh_too(env):
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    tf = amdx._agent_host_token_path()
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True)).read())
    for f in amdx._path_forms(tf):
        assert f"Read(/{f})" in s["permissions"]["deny"] and f"Edit(/{f})" in s["permissions"]["deny"]
        assert f in s["sandbox"]["filesystem"]["denyRead"] and f in s["sandbox"]["filesystem"]["denyWrite"]

# ---- only the proxy gets the fd -----------------------------------------------------------------------------------
def _parts_pre(tmp_path, fd):
    from tests.test_cli_mesh_cell_first import ipc
    key = _store_cell()
    cell = amdx._mesh_find_cell("reviewer", None)
    path = str(pathlib.Path(ipc.__file__))
    assert amdx._mesh_proxy_supports(path)
    return {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example",
                     "mesh_name": "review-ring", "cell": cell}, "cfg": None, "name": "reviewer", "proxy_path": path,
            "host_fd": fd}


def test_the_proxy_alone_inherits_the_fd(host, tmp_path, pair_fd):
    pre = _parts_pre(tmp_path, pair_fd)
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    try:
        assert argv[argv.index("--host-control-fd") + 1] == str(pair_fd) and pair_fd in fds
    finally:
        for fd in fds:
            if fd != pair_fd:
                os.close(fd)


def test_an_older_proxy_is_refused(host, tmp_path, pair_fd, monkeypatch):
    pre = _parts_pre(tmp_path, pair_fd)
    caps = dict(amdx._MESH_PROXY_CAPS[pre["proxy_path"]])
    caps.pop("host_hold", None)
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, pre["proxy_path"], caps)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    assert str(e.value) == amdx.IPC_TEXT_HOST_FD_OLD_PROXY


def test_the_supervisor_starts_claude_code_without_inherited_fds():
    """Claude Code is started with Popen's default close_fds=True; only the proxy gets proxy_pass_fds."""
    import inspect
    src = inspect.getsource(amdx._ipc_supervise)
    assert "child = subprocess.Popen(argv, env=env, preexec_fn=pre)" in src
    assert "pass_fds=tuple(proxy_pass_fds)" in src


# ---- one launch per cell (#2128 item 2) ---------------------------------------------------------------------------
def _pre(name="alice", island="isl-abc123", cell=None):
    return {"name": name, "island": island, "mesh": {"cell": {"name": cell}} if cell else None}


def _held_elsewhere(pre):
    """The lock as another launch holds it: this process's own table doesn't know the fd (a lock this process
    already holds would be handed back, not refused)."""
    fd = amdx._ipc_launch_lock(pre)
    amdx._LAUNCH_LOCKS.pop((pre["name"], pre["island"]))
    return fd


def test_a_second_launch_of_a_running_cell_is_refused_with_its_pid(env):
    fd = _held_elsewhere(_pre(name="reviewer", cell="reviewer"))
    try:
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_launch_lock(_pre(name="reviewer", cell="reviewer"))
        msg = str(e.value)
        assert msg.startswith(f"refusing to start the cell reviewer: it is already running on this host (its launch "
                              f"has pid {os.getpid()}, started ")
        # #2289 item 2: a cell names the command that stops it, wherever on this host it runs (VS Code too)
        assert "`a4sx mesh cell stop reviewer`" in msg and "kill" not in msg and "maybe in VS Code" in msg
        assert msg.endswith("Nothing was started.")
        _lock, info = amdx._ipc_launch_lock_paths("reviewer", "isl-abc123")
        assert oct(os.stat(info).st_mode & 0o777) == "0o600"
        assert json.loads(pathlib.Path(info).read_text())["pid"] == os.getpid()
        # another cell, or the same name on another island, is not this one
        amdx._ipc_launch_lock(_pre(name="reviewer", island="isl-other1"))
        amdx._ipc_launch_unlock("reviewer", "isl-other1")
    finally:
        os.close(fd)
    amdx._ipc_launch_lock(_pre(name="reviewer", cell="reviewer"))   # free again once the first ends
    amdx._ipc_launch_unlock("reviewer", "isl-abc123")
    assert not os.path.exists(info)   # released: no stale pid for a later refusal to name


def test_a_lock_this_process_holds_is_handed_back(env):
    fd = amdx._ipc_launch_lock(_pre())
    try:
        assert amdx._ipc_launch_lock(_pre()) == fd   # cmd_launch took it early; _ipc_launch takes the same one
    finally:
        amdx._ipc_launch_unlock("alice", "isl-abc123")
    assert ("alice", "isl-abc123") not in amdx._LAUNCH_LOCKS


def test_without_a_recorded_pid_it_still_refuses(env):
    fd = _held_elsewhere(_pre())
    try:
        _lock, info = amdx._ipc_launch_lock_paths("alice", "isl-abc123")
        pathlib.Path(info).write_text("garbage")
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_launch_lock(_pre())
        assert str(e.value) == amdx.CELL_TEXT_ALREADY_RUNNING_NO_PID.format(what="the agent alice")
    finally:
        os.close(fd)


def test_the_launch_refuses_before_it_writes_anything(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9   # the first one ran (and ended)
    island = calls["ipc"][2][calls["ipc"][2].index("--island") + 1]
    settings = pathlib.Path(calls["ipc"][0][calls["ipc"][0].index("--settings") + 1])
    before = settings.stat().st_mtime_ns
    fd = _held_elsewhere(_pre(island=island))   # as if a first launch still ran
    try:
        calls = _wire(monkeypatch, env, PROF)
        with pytest.raises(SystemExit) as e:
            amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice"))
        assert "it is already running on this host" in str(e.value) and "ipc" not in calls
        assert settings.stat().st_mtime_ns == before   # the running one's settings layer is untouched
    finally:
        os.close(fd)


def test_the_lock_is_never_inherited(env):
    fd = amdx._ipc_launch_lock(_pre())
    try:
        assert os.get_inheritable(fd) is False
    finally:
        amdx._ipc_launch_unlock("alice", "isl-abc123")


def test_the_texts():
    assert amdx.CELL_TEXT_ALREADY_RUNNING.format(what="the cell reviewer", pid=42, since="", kill="kill 42") == (
        "refusing to start the cell reviewer: it is already running on this host (its launch has pid 42). A second "
        "start would run without its ipc-proxy, so it would be off the mesh without saying so, and it would rewrite "
        "the running one's settings. Stop the running one first (quit its Claude Code, or `kill 42`), then start it "
        "again. Nothing was started.")


def test_a_cell_without_a_recorded_pid_names_the_stop_command_too(env):
    fd = _held_elsewhere(_pre(name="reviewer", cell="reviewer"))
    try:
        _lock, info = amdx._ipc_launch_lock_paths("reviewer", "isl-abc123")
        pathlib.Path(info).write_text("garbage")
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_launch_lock(_pre(name="reviewer", cell="reviewer"))
        assert str(e.value) == amdx.CELL_TEXT_ALREADY_RUNNING_CELL_NO_PID.format(
            name="reviewer", stop="a4sx mesh cell stop reviewer")
    finally:
        os.close(fd)


def test_the_stop_command_names_the_mesh_when_two_stored_cells_share_the_name(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [
        {"name": "reviewer", "mesh_id": "m-1"}, {"name": "reviewer", "mesh_id": "m-2"}, {"name": "x"}]})
    assert amdx._cell_stop_cmd({"name": "reviewer", "mesh_id": "m-2"}) == "a4sx mesh cell stop reviewer --mesh m-2"
    assert amdx._cell_stop_cmd({"name": "x", "mesh_id": "m-1"}) == "a4sx mesh cell stop x"
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [
        {"name": "solo", "mesh_id": "m-1"}, {"name": "solo", "mesh_id": None}]})
    assert amdx._cell_stop_cmd({"name": "solo", "mesh_id": None}) == "a4sx mesh cell stop solo --mesh standalone"


def test_the_cell_texts():
    assert amdx.CELL_TEXT_ALREADY_RUNNING_CELL.format(name="reviewer", pid=42, since="",
                                                      stop="a4sx mesh cell stop reviewer") == (
        "refusing to start the cell reviewer: it is already running on this host (its launch has pid 42), maybe in "
        "VS Code or another terminal. A second start would run without its ipc-proxy, so it would be off the mesh "
        "without saying so, and it would rewrite the running one's settings. Stop it with `a4sx mesh cell stop "
        "reviewer` (or /exit in its Claude Code), then start it again. Nothing was started.")


def test_sandbox_denies_reads_of_all_vscode_settings_paths_2216(tmp_path, monkeypatch):
    """#2216: every VS Code settings.json path setup-vscode can write is in the cell read-deny list."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    expected = [amdx._vscode_settings_path(k) for k, _, _ in amdx.VSCODE_FLAVORS]
    assert len(expected) == len(amdx.VSCODE_FLAVORS) >= 4
    _dirs, read_files = amdx._mesh_read_denied("alice")
    _sdirs, sandbox_files = amdx._mesh_sandbox_read_denied("alice")
    for p in expected:
        assert p in read_files
        assert p in sandbox_files
    overlay = tmp_path / "overlay"
    overlay.mkdir()
    doc = json.loads(pathlib.Path(
        amdx._ipc_settings(str(overlay), "alice", "isl-2216", 5555, "sec", True, mesh={"tier": "sandbox"})
    ).read_text())
    deny_read = doc["sandbox"]["filesystem"]["denyRead"]
    perm_deny = doc["permissions"]["deny"]
    for p in expected:
        for form in amdx._path_forms(p):
            assert form in deny_read
            assert f"Read(/{form})" in perm_deny
