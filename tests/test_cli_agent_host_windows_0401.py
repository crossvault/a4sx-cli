"""`a4sx agent-host` on Windows, CLI 0.40.1: what a user's Windows 11 PC showed.

- port 8765 can be taken by another program (a VS Code helper there): setup-vscode says so and takes a free port, or
  refuses an explicit --port; whether "the host runs" is proved with the token (an HMAC probe that never sends it),
  never by "something listens on the port";
- a same-user program could DuplicateHandle the hold channel out of a process: children are created suspended and
  get the restrictive process access list (no DUP_HANDLE, WRITE_DAC, VM_READ, QUERY_INFORMATION) and their job before
  they run;
- a rename over a file another program holds open fails: said as "in use", never a leftover temp file;
- `code` on PATH can be an old VS Code: setup-vscode names the install to open, read from each install's version.
Linux runs these with the Win32 calls faked; the PC checks are the review's.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import types

import pytest

from tests.test_cli_agent_host_windows import ME, _hostdir, _ns, _user, amdx, win  # noqa: F401
from tests._servers import Listener

REAL_KEEP_ACL = amdx._pf_win_replace_keep_acl   # the win fixture fakes it; the ReplaceFileW tests need the real one


# ---- the identity probe ---------------------------------------------------------------------------------------------
def _host(tmp_path, tok="tok_" + "x" * 40):
    store = amdx._AgentHostTokenMemory()
    store._tok = tok
    h = amdx._AhpHost(store, {"launch_flags": []}, str(tmp_path), lambda t: None, cells=lambda: [])
    h.listen("127.0.0.1", 0)
    return h, h.lsock.getsockname()[1]


def test_the_probe_proves_the_token_without_sending_it(tmp_path):
    h, port = _host(tmp_path)
    try:
        assert amdx._agent_host_probe("127.0.0.1", port, h.tok.token()) == "proved"
        assert amdx._agent_host_probe("127.0.0.1", port, "tok_" + "y" * 40) is None   # another start's token
    finally:
        h.stop()


def test_a_foreign_listener_is_not_the_host_and_never_sees_the_token(tmp_path):
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def serve():   # like the VS Code helper on a user's PC: takes the connection, answers anything
        c, _ = srv.accept()
        got.append(c.recv(4096))
        c.sendall(b"HTTP/1.1 200 OK\r\n\r\nwhatever")
        c.close()
    t = threading.Thread(daemon=True, target=serve)
    t.start()
    tok = "tok_" + "s" * 40
    assert amdx._agent_host_probe("127.0.0.1", srv.getsockname()[1], tok) is None
    t.join(5)
    srv.close()
    assert got and tok.encode() not in got[0] and b"x-a4sx-probe: " in got[0]


def test_running_means_the_probe_answered_not_that_the_port_is_open(monkeypatch):
    tok = "tok_" + "r" * 40
    st = {"pid": 4242, "addr": "127.0.0.1", "port": 8765, "token_fp": amdx._agent_host_token_fp(tok)}
    monkeypatch.setattr(amdx, "_agent_host_private_read", lambda name: dict(st))
    monkeypatch.setattr(amdx, "_agent_host_pid_alive", lambda pid, start=None: True)
    monkeypatch.setattr(amdx, "_agent_host_read_token", lambda: (tok, None))
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: pytest.fail("identity by an open port"))
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: None)
    assert amdx._agent_host_running() is None
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: "proved" if t == tok else None)
    assert amdx._agent_host_running()["port"] == 8765 and not amdx._agent_host_running().get("unproved")
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: "unproved")   # a host from before 0.40.1
    assert amdx._agent_host_running()["unproved"] is True and amdx._agent_host_running(strict=True)["unproved"]
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: "proved" if t == tok else None)
    monkeypatch.setattr(amdx, "_agent_host_read_token", lambda: ("tok_" + "o" * 40, None))   # another start's file
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: False)
    assert amdx._agent_host_running() is None and amdx._agent_host_running(strict=True) is None
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: True)   # runs, can't be proved: said so
    assert amdx._agent_host_running(strict=True)["unproved"] is True


def test_a_bad_probe_is_answered_and_nothing_else_happens(tmp_path):
    h, port = _host(tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as c:
            c.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nx-a4sx-probe: nothex\r\n\r\n".encode())
            assert c.recv(4096).startswith(b"HTTP/1.1 400 ")
    finally:
        h.stop()


# ---- setup-vscode and a taken port --------------------------------------------------------------------------------
@pytest.fixture
def linux_env(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    if os.name == "nt":
        monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "state"))
        monkeypatch.setenv("APPDATA", str(tmp_path / "cfg"))
    (tmp_path / "home").mkdir()
    (tmp_path / "cfg" / "Code" / "User").mkdir(parents=True)
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])
    return tmp_path


def _setup_ns(**kw):
    d = dict(host="127.0.0.1", port=None, local_login=False, mesh_reduced_isolation=False, mesh_isolated=False,
             profile=None, editor=None, no_start=True, off=False, json=False)
    d.update(kw)
    return types.SimpleNamespace(**d)


def test_a_taken_default_port_moves_the_entry_to_a_free_one(linux_env, monkeypatch, capsys):
    taken = {8765, 8766}
    monkeypatch.setattr(amdx, "_agent_host_port_free", lambda a, p: p not in taken)
    assert amdx.cmd_agent_host_setup_vscode(_setup_ns()) == 0
    out = capsys.readouterr().out
    assert amdx.AGENT_HOST_TEXT_SETUP_PORT_MOVED.format(old="127.0.0.1:8765", port=8767) in out
    text = (linux_env / "cfg" / "Code" / "User" / "settings.json").read_text()
    assert '"ws://127.0.0.1:8767"' in text and "8765" not in text
    saved = json.loads((linux_env / "state" / "a4sx" / "agent-host" / "vscode.json").read_text())
    assert saved["port"] == 8767


def test_a_taken_explicit_port_is_refused_before_any_change(linux_env, monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_port_free", lambda a, p: False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_setup_ns(port=9000))
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_SETUP_PORT_TAKEN.format(addr="127.0.0.1:9000")
    assert not (linux_env / "cfg" / "Code" / "User" / "settings.json").exists()
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_setup_ns())
    assert "found no port for the host" in e.value.code and "--port N" in e.value.code


def test_port_free_sees_a_real_listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        assert amdx._agent_host_port_free("127.0.0.1", srv.getsockname()[1]) is False
    finally:
        srv.close()


# ---- children hardened before they run -----------------------------------------------------------------------------
def test_children_are_created_suspended_hardened_jobbed_then_resumed(monkeypatch):
    order = []
    monkeypatch.setattr(amdx, "_pf_win_harden_child", lambda p: order.append("harden") or True)
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: order.append("job") or "J")
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: order.append("resume") and 1 or 0)
    seen = {}

    class P:
        pid = 7

        def __init__(self, argv, **kw):
            seen.update(kw)
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: types.SimpleNamespace(lpAttributeList=None),
                        raising=False)
    monkeypatch.setattr(subprocess, "Popen", P)
    mine, theirs = amdx.pf_socketpair(win=True)
    try:
        _p, job = amdx._ahp_win_spawn(["x"], theirs, "/w")
    finally:
        mine.close()
    assert order == ["harden", "job", "resume"] and job == "J"
    assert seen["creationflags"] & amdx.PF_WIN_CREATE_SUSPENDED


def test_a_child_that_cant_be_resumed_is_killed(monkeypatch):
    killed = []
    monkeypatch.setattr(amdx, "_pf_win_harden_child", lambda p: True)
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: None)
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: 0xC0000022)   # STATUS_ACCESS_DENIED
    with pytest.raises(OSError, match="NTSTATUS 0xC0000022"):
        amdx._pf_win_start_hardened(types.SimpleNamespace(kill=lambda: killed.append(1)))
    assert killed == [1]


def test_the_child_access_list_is_the_process_one(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_w32", lambda: {"a32": None})
    monkeypatch.setattr(amdx, "_pf_win_apply_sddl", lambda sddl, setter: seen.append(sddl))
    assert amdx._pf_win_harden_child(types.SimpleNamespace(_handle=5)) is True
    assert seen == [f"D:P(A;;0x101001;;;{ME})(A;;0x101001;;;OW)(A;;GA;;;SY)"]
    assert 0x101001 & (0x40 | 0x40000 | 0x10 | 0x400) == 0   # DUP_HANDLE, WRITE_DAC, VM_READ, QUERY_INFORMATION


def test_the_proxy_is_started_suspended_and_hardened_too():
    import inspect
    src = inspect.getsource(amdx._ipc_supervise_win)
    assert "CREATE_NEW_PROCESS_GROUP | PF_WIN_CREATE_SUSPENDED" in src and "_pf_win_start_hardened(proxy)" in src


# ---- "in use" ----------------------------------------------------------------------------------------------------
def test_a_settings_file_held_open_is_said_as_in_use(win, tmp_path, monkeypatch, capsys):
    u = _user(tmp_path)
    (u / "settings.json").write_text("{}\n")
    real = amdx.pf_replace

    def held(a, b):   # VS Code holds settings.json (and its backup's folder) open; a4sx's own folder is free
        if str(b).startswith(str(u)):
            raise PermissionError(13, "denied")
        return real(a, b)
    monkeypatch.setattr(amdx, "pf_replace", held)
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    err = capsys.readouterr().err
    assert "another program has the file open (VS Code saving it?" in err and "Nothing was changed" in err
    assert "Access is denied" not in err and (u / "settings.json").read_text() == "{}\n"
    assert sorted(os.listdir(u)) == ["settings.json"]   # no temp file left


def test_an_existing_settings_file_keeps_its_access_list_a_new_one_is_private(win, tmp_path, capsys):
    # a user's PC: settings.json had inherited entries for Administrators and a second admin; after setup it was
    # you + SYSTEM only. An existing file is now replaced with ReplaceFileW, which keeps its own access list
    u = _user(tmp_path)
    (u / "settings.json").write_text("{\r\n}\r\n")
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    assert win.kept == [str(u / "settings.json")]
    u2 = _user(tmp_path, "VSCodium")
    win.kept.clear()
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True, editor="vscodium")) == 0
    assert win.kept == [] and (u2 / "settings.json").exists()   # made by a4sx: created private


def test_replacefile_held_open_is_in_use_too(win, tmp_path, monkeypatch, capsys):
    u = _user(tmp_path)
    (u / "settings.json").write_text("{}\n")
    (u / "settings.json.a4sx-backup").write_text("{}\n")   # a backup exists: only the settings file is replaced
    err5 = OSError(13, "Access is denied")
    err5.winerror = 5
    monkeypatch.setattr(amdx, "_pf_win_replace_keep_acl", lambda a, b: (_ for _ in ()).throw(err5))
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    err = capsys.readouterr().err
    assert "another program has the file open" in err and "Access is denied" not in err
    assert sorted(os.listdir(u)) == ["settings.json", "settings.json.a4sx-backup"]


def test_a_token_file_held_open_is_said_as_in_use(win, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_win_put", lambda p, d: (_ for _ in ()).throw(PermissionError(13, "x")))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._AgentHostTokenFile()
    tp = str(_hostdir(tmp_path) / "connection-token")
    want = amdx.AGENT_HOST_TEXT_TOKEN_IN_USE_WIN.format(path=tp, qpath=tp)
    assert str(e.value) == want and "nothing was started" in want


# ---- which VS Code to open ------------------------------------------------------------------------------------------
def _install(base, version):
    d = base / "Microsoft VS Code" / "resources" / "app"
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"version": version}))


def test_an_old_code_on_path_and_a_new_user_install_name_the_new_one(win, tmp_path, monkeypatch):
    _install(tmp_path / "lad" / "Programs", "1.145.1")
    _install(tmp_path / "pf", "1.75.1")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    lines = amdx._vscode_win_install_lines()
    new = str(tmp_path / "lad" / "Programs" / "Microsoft VS Code")
    assert lines[0] == amdx.AGENT_HOST_TEXT_VSCODE_OPEN.format(v="1.145.1", where=new)
    assert "VS Code 1.75.1" in lines[1] and "`code` in a terminal may start that one" in lines[1]


def test_only_an_old_vscode_says_update(win, tmp_path, monkeypatch):
    _install(tmp_path / "pf", "1.75.1")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    assert amdx._vscode_win_install_lines() == [amdx.AGENT_HOST_TEXT_VSCODE_ALL_OLD.format(
        v="1.75.1", where=str(tmp_path / "pf" / "Microsoft VS Code"))]
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    assert amdx._vscode_win_install_lines() == []


def test_a4sx_never_runs_code_on_path():
    import re
    src = open(amdx.__file__).read()
    assert not re.search(r'(Popen|run|check_output|which)\(\s*\[?\s*"code(\.cmd|\.exe)?"', src)


# ---- review of #2200: a host from before 0.40.1 (no probe) ----------------------------------------------------------
def _old_host():
    """A listener that answers like a host before 0.40.1: 401 with its token text, whatever the probe."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            c.recv(4096)
            body = amdx.AGENT_HOST_TEXT_HTTP_TOKEN.encode()
            c.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv, stop


def test_an_older_host_is_unproved_and_only_refusals_follow(linux_env, monkeypatch, capsys):
    srv, stop = _old_host()
    port = srv.getsockname()[1]
    try:
        tokf = amdx._AgentHostTokenFile()
        assert amdx._agent_host_probe("127.0.0.1", port, tokf.token()) == "unproved"
        amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {
            "pid": os.getpid(), "addr": "127.0.0.1", "port": port, "stopped_at": None, "started_at": "t",
            "token_fp": amdx._agent_host_token_fp(tokf.token())})
        with pytest.raises(SystemExit) as e:   # setup-vscode never writes that host's token, never moves its port
            amdx.cmd_agent_host_setup_vscode(_setup_ns(no_start=False))
        assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_OLD_HOST.format(addr=f"127.0.0.1:{port}",
                                                                             pid=os.getpid())
        assert not (linux_env / "cfg" / "Code" / "User" / "settings.json").exists()
        monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
        monkeypatch.setattr(amdx, "_agent_host_token_store", lambda: pytest.fail("a second start replaced the token"))
        with pytest.raises(SystemExit) as e:
            amdx.cmd_agent_host(_setup_ns(port=None))
        assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_OLD_HOST.format(addr=f"127.0.0.1:{port}",
                                                                              pid=os.getpid())
        assert amdx.cmd_agent_host_status(_setup_ns()) == 0
        out = capsys.readouterr().out
        assert amdx.AGENT_HOST_TEXT_STATUS_UNPROVED in out and "running on" in out
        tokf.remove()
    finally:
        stop.set()
        srv.close()


def test_the_probe_has_one_deadline_against_a_slow_drip(monkeypatch):
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    stop = threading.Event()

    def drip():
        c, _ = srv.accept()
        while not stop.is_set():
            try:
                c.sendall(b"H")
            except OSError:
                break
            stop.wait(0.3)
        c.close()
    threading.Thread(target=drip, daemon=True).start()
    monkeypatch.setattr(amdx, "AHP_PROBE_DEADLINE_S", 1.0)
    import time as _t
    t0 = _t.monotonic()
    try:
        assert amdx._agent_host_probe("127.0.0.1", srv.getsockname()[1], "tok_" + "d" * 40) is None
        assert _t.monotonic() - t0 < 3
    finally:
        stop.set()
        srv.close()


def test_a_failure_before_resume_kills_the_child_and_closes_its_pipes(monkeypatch):
    killed, closed = [], []
    monkeypatch.setattr(amdx, "_pf_win_harden_child", lambda p: (_ for _ in ()).throw(TypeError("ctypes")))
    monkeypatch.setattr(amdx, "_pf_win_last_error", lambda: "Windows error 5")
    pipe = types.SimpleNamespace(close=lambda: closed.append(1))
    proc = types.SimpleNamespace(kill=lambda: killed.append(1), stdin=pipe, stdout=pipe, stderr=None)
    with pytest.raises(OSError) as e:
        amdx._pf_win_start_hardened(proc)
    assert killed == [1] and closed == [1, 1]
    assert str(e.value.strerror) == amdx.PF_WIN_TEXT_RESUME_FAILED.format(why="TypeError")
    assert "was ended and nothing else changed" in str(e.value.strerror)


def test_ctrl_c_while_a_child_starts_stays_an_interrupt_and_the_child_goes(monkeypatch):
    killed, closed = [], []
    monkeypatch.setattr(amdx, "_pf_win_harden_child", lambda p: True)
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: "J")
    monkeypatch.setattr(amdx, "_pf_win_handle_close", closed.append)
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        amdx._pf_win_start_hardened(types.SimpleNamespace(kill=lambda: killed.append(1), stdin=None, stdout=None,
                                                          stderr=None))
    assert killed == [1] and closed == ["J"]


def test_a_silent_listener_is_silent_and_a_silent_own_host_only_refuses(linux_env, monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    monkeypatch.setattr(amdx, "AHP_PROBE_DEADLINE_S", 0.5)
    try:   # like the VS Code helper on 8765: takes the connection, says nothing
        assert amdx._agent_host_probe("127.0.0.1", srv.getsockname()[1], "tok_" + "q" * 40) == "silent"
    finally:
        srv.close()
    tok = amdx._AgentHostTokenFile()
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {
        "pid": os.getpid(), "pid_start": amdx._mesh_proc_start(os.getpid()), "addr": "127.0.0.1", "port": 9,
        "stopped_at": None, "token_fp": amdx._agent_host_token_fp(tok.token())})
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: "silent")
    run = amdx._agent_host_running()
    assert run["unproved"] and run["silent"]
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_setup_ns(no_start=False))
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_SILENT_HOST.format(addr="127.0.0.1:9", pid=os.getpid(),
                                                                            s="0.5")
    tok.remove()


def test_a_stale_status_with_a_reused_pid_never_blocks_the_new_hosts_status(linux_env, monkeypatch):
    # review of #2200 (B1): the last host ended without a clean stop, its pid now belongs to another process and
    # another program holds its port: the new start writes its own status, and status shows it
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {
        "pid": 1, "pid_start": "not-the-same-process", "addr": "127.0.0.1", "port": 8765, "stopped_at": None,
        "token_fp": "0123456789abcdef"})
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: True)
    tok = amdx._AgentHostTokenFile()
    st = amdx._AgentHostStatus("127.0.0.1", 8766, token_fp=amdx._agent_host_token_fp(tok.token()))
    st.save()
    cur = amdx._agent_host_private_read(amdx.AGENT_HOST_STATUS_FILE)
    assert cur["pid"] == os.getpid() and cur["port"] == 8766
    # and a status that IS another live start's (its token file, its process) is left alone
    other = dict(cur, pid=os.getpid() + 0, token_fp=amdx._agent_host_token_fp(tok.token()))
    mine = {"pid": -5, "token_fp": "ffffffffffffffff"}
    assert amdx._agent_host_status_is_others(other, mine) is True
    assert amdx._agent_host_status_is_others(dict(other, pid_start="reused"), mine) is False
    tok.remove()


# ---- 0.40.1 (a user's PC): a refusal names the access entry and the exact fix -----------------------------------
def test_a_settings_folder_another_account_can_change_names_that_account(win, tmp_path, monkeypatch, capsys):
    u = _user(tmp_path)
    other = "S-1-5-21-1111-2222-3333-1007"
    win.acls[str(u)] = (ME, [(0, 0, 0x1F01FF, ME), (0, 0, 0x1F01FF, other)])   # a second account: full control
    monkeypatch.setattr(amdx, "_pf_win_label", lambda sid: f"PC\\other ({sid})")
    monkeypatch.setattr(amdx, "_pf_win_real_path", lambda p: str(p))
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    err = capsys.readouterr().err
    assert f"(VS Code's settings folder) gives PC\\other ({other}) full control on it" in err
    assert f"icacls '{u}' /inheritance:d" in err and f"icacls '{u}' /remove:g '*{other}'" in err
    assert "isn't a regular file" not in err and "nothing was changed" in err.lower()


def test_an_enabled_admin_member_is_trusted_in_the_settings_folder(win, tmp_path, monkeypatch, capsys):
    # a user's profile: an explicit full-control entry for a second local admin account must not refuse it
    u = _user(tmp_path)
    admin = "S-1-5-21-1111-2222-3333-1008"
    win.acls[str(u)] = (ME, [(0, 0, 0x1F01FF, ME), (0, 0, 0x1F01FF, admin)])
    monkeypatch.setattr(amdx, "_pf_win_account_info",
                        lambda s: (True, ["S-1-5-32-544"]) if s == admin else (True, ["S-1-5-32-545"]))
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    assert (u / "settings.json").exists()


# ---- a user's run -------------------------------------------------------------------------------------
class _FakeKey:
    def __init__(self, subs=None, values=None):
        self.subs, self.values = subs or {}, values or {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_a_vscode_registered_elsewhere_is_found_through_the_registry(win, tmp_path, monkeypatch):
    elsewhere = tmp_path / "D" / "Tools" / "VS Code"
    d = elsewhere / "resources" / "app"
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"version": "1.145.1"}))
    _install(tmp_path / "pf", "1.75.1")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    hkcu = _FakeKey({"{771FD6B0}_is1": _FakeKey(values={"DisplayName": "Microsoft Visual Studio Code (User)",
                                                        "InstallLocation": str(elsewhere) + "\\"})})
    fake = types.SimpleNamespace(
        HKEY_CURRENT_USER="HKCU", HKEY_LOCAL_MACHINE="HKLM", KEY_READ=1, KEY_WOW64_32KEY=0x200,
        OpenKey=lambda root, sub, *a: (hkcu if root == "HKCU" and sub == amdx.VSCODE_UNINSTALL_KEY else
                                       root.subs[sub] if isinstance(root, _FakeKey) else
                                       (_ for _ in ()).throw(OSError(2, "no key"))),
        EnumKey=lambda k, i: list(k.subs)[i] if i < len(k.subs) else (_ for _ in ()).throw(OSError(259, "end")),
        QueryValueEx=lambda k, n: (k.values[n], 1) if n in k.values else (_ for _ in ()).throw(OSError(2, "x")))
    monkeypatch.setitem(__import__("sys").modules, "winreg", fake)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "redirected"))   # the scratch run: Programs isn't there
    lines = amdx._vscode_win_install_lines()
    assert lines[0] == amdx.AGENT_HOST_TEXT_VSCODE_OPEN.format(v="1.145.1", where=str(elsewhere))


def test_the_windows_token_note_names_who_can_read_it_and_no_mode(win, monkeypatch):
    t = amdx._vscode_token_note()
    assert "mode 0600" not in t and "when only you, SYSTEM and administrators can open it" in t
    assert "else a4sx makes it private" in t
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    assert "mode 0600" in amdx._vscode_token_note()


def test_a_wrong_token_is_not_blamed_on_vscode_alone():
    for t in (amdx.AGENT_HOST_TEXT_REFUSED_TOKEN, amdx.AGENT_HOST_TEXT_REFUSED_TOKEN_VSCODE):
        assert t.endswith("If you didn't just restart the host, another program on this computer tried to connect "
                          "with a wrong token")


def test_status_says_the_token_was_checked(linux_env, monkeypatch, capsys):
    tok = amdx._AgentHostTokenFile()
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {
        "pid": os.getpid(), "pid_start": amdx._mesh_proc_start(os.getpid()), "addr": "127.0.0.1", "port": 9,
        "stopped_at": None, "started_at": "t", "token_fp": amdx._agent_host_token_fp(tok.token())})
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: "proved")
    assert amdx.cmd_agent_host_status(_setup_ns()) == 0
    assert amdx.AGENT_HOST_TEXT_STATUS_PROVED in capsys.readouterr().out
    tok.remove()


# ---- review 3 of #2200 ---------------------------------------------------------------------------------------------
def test_a_settings_file_others_can_read_is_made_private_not_kept(win, tmp_path, capsys):
    u = _user(tmp_path)
    (u / "settings.json").write_text("{}\n")
    win.acls[str(u / "settings.json")] = (ME, [(0, 0, 0x1F01FF, ME), (0, 0, 0x120089, "S-1-5-32-545")])   # Users: read
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    assert win.kept == []                                    # not ReplaceFileW: the Users read entry would stay
    assert any(p.startswith(str(u / ".settings.json.a4sx-")) and not d for p, d in win.made)   # created private


class _FakeK32:
    """ReplaceFileW as Windows documents it: 1177 = the old file moved to the backup name, the new one not moved."""

    def __init__(self, mode):
        self.mode, self.calls = mode, 0
        self.ReplaceFileW = self

    def __call__(self, dst, src, bak, flags, a, b):
        self.calls += 1
        if self.mode == "1177":
            os.replace(dst, bak)
        self.err = 1177 if self.mode == "1177" else 1176
        return 0


def _fake_ctypes(monkeypatch, k32):
    import ctypes
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: k32, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: k32.err, raising=False)
    monkeypatch.setattr(ctypes, "WinError", lambda code: OSError(code, f"winerror {code}"), raising=False)


@pytest.mark.parametrize("mode", ["1176", "1177"])
def test_a_failed_replacefile_never_loses_the_settings(win, tmp_path, monkeypatch, mode):
    u = _user(tmp_path)
    dst, src = u / "settings.json", u / ".new.tmp"
    dst.write_text("OLD")
    src.write_text("NEW")
    _fake_ctypes(monkeypatch, _FakeK32(mode))
    with pytest.raises(OSError):
        REAL_KEEP_ACL(str(src), str(dst))
    assert dst.read_text() == "OLD"                                  # the old file is back under its own name
    assert sorted(os.listdir(u)) == [".new.tmp", "settings.json"]    # no backup with the old token left


def test_the_powershell_fix_lines_use_single_quotes_and_takeown_a():
    assert "icacls '{real}' /inheritance:d" in amdx.AGENT_HOST_TEXT_VSCODE_FIX_ACE
    assert "takeown /a /f '{real}'" in amdx.AGENT_HOST_TEXT_VSCODE_FIX_OWNER
    assert "{s} s" in amdx.AGENT_HOST_TEXT_SILENT_HOST


# ---- 0.40.2: the follow-up of review 4 and a user's request ------------------------------------------------------
def test_making_an_existing_settings_file_private_says_who_lost_access(win, tmp_path, monkeypatch, capsys):
    u = _user(tmp_path)
    (u / "settings.json").write_text("{}\n")
    win.acls[str(u / "settings.json")] = (ME, [(0, 0, 0x1F01FF, ME), (0, 0, 0x1F01FF, "S-1-5-18"),
                                              (0, 0, 0x120089, "S-1-5-32-545"), (0, 0, 0x1F01FF, "S-1-5-32-544")])
    monkeypatch.setattr(amdx, "_pf_win_label", lambda sid: {"S-1-5-32-545": "Users",
                                                            "S-1-5-32-544": "Administrators"}.get(sid, sid))
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    out = capsys.readouterr().out
    assert amdx.AGENT_HOST_TEXT_VSCODE_MADE_PRIVATE.format(editor="VS Code", path=amdx._tilde(str(u / "settings.json")),
                                                           who="Users, Administrators") in out
    assert amdx.AGENT_HOST_TEXT_VSCODE_TOKEN_NOTE_WIN_PRIVATE.format(
        which=amdx._tilde(str(u / "settings.json")), above="line above names", other="") in out
    amdx._VSCODE_MADE_PRIVATE.clear()
    win.acls.pop(str(u / "settings.json"))   # private already: kept as it is, nothing said
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    assert "made" not in capsys.readouterr().out


def test_a_failed_restore_after_1177_names_where_the_settings_are(win, tmp_path, monkeypatch):
    u = _user(tmp_path)
    dst, src = u / "settings.json", u / ".new.tmp"
    dst.write_text("OLD")
    src.write_text("NEW")
    _fake_ctypes(monkeypatch, _FakeK32("1177"))
    monkeypatch.setattr(amdx, "pf_replace", lambda a, b: (_ for _ in ()).throw(PermissionError(13, "denied")))
    with pytest.raises(amdx.ConfigError) as e:
        REAL_KEEP_ACL(str(src), str(dst))
    bak = [n for n in os.listdir(u) if n.endswith(".old")]
    assert len(bak) == 1 and (u / bak[0]).read_text() == "OLD"   # nothing lost, and named
    assert amdx._tilde(str(u / bak[0])) in str(e.value) and "Move-Item -Force -LiteralPath" in str(e.value)


def test_a_failed_restore_keeps_the_old_file_even_when_settings_reappeared(win, tmp_path, monkeypatch):
    # review of #2202 (BLOCK): VS Code or a sync tool recreates settings.json in between; the .old file is the copy
    u = _user(tmp_path)
    dst, src = u / "settings.json", u / ".new.tmp"
    dst.write_text("OLD")
    src.write_text("NEW")
    _fake_ctypes(monkeypatch, _FakeK32("1177"))

    def recreate_then_fail(a, b):
        open(b, "w").write("{}")
        raise PermissionError(13, "denied")
    monkeypatch.setattr(amdx, "pf_replace", recreate_then_fail)
    with pytest.raises(amdx.ConfigError):
        REAL_KEEP_ACL(str(src), str(dst))
    bak = [n for n in os.listdir(u) if n.endswith(".old")]
    assert len(bak) == 1 and (u / bak[0]).read_text() == "OLD"


def test_the_fix_lines_paste_into_powershell(win, tmp_path, monkeypatch, capsys):
    u = _user(tmp_path, "Code")
    other = "S-1-5-21-1111-2222-3333-1007"
    win.acls[str(u)] = (ME, [(0, 0, 0x1F01FF, ME), (0, 0, 0x1F01FF, other)])
    monkeypatch.setattr(amdx, "_pf_win_label", lambda sid: "PC\\other")
    monkeypatch.setattr(amdx, "_pf_win_real_path", lambda p: "C:\\Users\\O'Neil\\Code\\User")
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    err = capsys.readouterr().err
    lines = err.splitlines()
    cmd = [ln for ln in lines if "/remove:g" in ln][0]
    assert cmd == "  icacls 'C:\\Users\\O''Neil\\Code\\User' /remove:g '*" + other + "'"   # alone on its line
    assert amdx._pf_win_ps_quote("C:\\O\u2019Neil") == "C:\\O\u2019\u2019Neil"
    assert any(ln.startswith("Then run `a4sx agent-host setup-vscode` again") for ln in lines)


def _versioned_install(base, versions):
    """The current VS Code user install layout (a user's PC): Code.exe next to one folder per version."""
    base.mkdir(parents=True)
    (base / "Code.exe").write_text("x")
    for i, v in enumerate(versions):
        d = base / f"{i:010x}" / "resources" / "app"
        d.mkdir(parents=True)
        (d / "package.json").write_text(json.dumps({"version": v}))


def test_a_versioned_user_install_is_found_and_never_told_to_update(win, tmp_path, monkeypatch):
    user = tmp_path / "lad" / "Programs" / "Microsoft VS Code"
    _versioned_install(user, ["1.145.1", "1.145.2", "1.145.3", "1.146.0", "1.147.0"])
    _install(tmp_path / "pf", "1.75.1")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    for k in ("ProgramFiles(x86)", "ProgramW6432"):
        monkeypatch.delenv(k, raising=False)
    lines = amdx._vscode_win_install_lines()
    assert lines[0] == amdx.AGENT_HOST_TEXT_VSCODE_OPEN.format(v="1.147.0", where=str(user))
    assert not any("has no Agents window yet" in ln for ln in lines)


def test_the_registry_version_counts_when_no_package_json_is_readable(win, tmp_path, monkeypatch):
    elsewhere = tmp_path / "D" / "VS Code"
    elsewhere.mkdir(parents=True)
    monkeypatch.setattr(amdx, "_vscode_win_registry_dirs", lambda: [(str(elsewhere), "1.147.0")])
    _install(tmp_path / "pf", "1.75.1")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    for k in ("ProgramFiles(x86)", "ProgramW6432"):
        monkeypatch.delenv(k, raising=False)
    lines = amdx._vscode_win_install_lines()
    assert lines[0] == amdx.AGENT_HOST_TEXT_VSCODE_OPEN.format(v="1.147.0", where=str(elsewhere))


def test_a_hung_host_is_not_shown_as_plainly_running(linux_env, monkeypatch, capsys):
    tok = amdx._AgentHostTokenFile()
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {
        "pid": os.getpid(), "pid_start": amdx._mesh_proc_start(os.getpid()), "addr": "127.0.0.1", "port": 9,
        "stopped_at": None, "started_at": "t", "token_fp": amdx._agent_host_token_fp(tok.token())})
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: "silent")
    assert amdx.cmd_agent_host_status(_setup_ns()) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("a4sx agent host: running, but not answering (can't prove it holds this machine's token)")
    assert lines[1] == amdx.AGENT_HOST_TEXT_STATUS_SILENT_NEXT.format(s="3") and "can't prove" not in lines[1]
    assert amdx.cmd_agent_host_status(_setup_ns(json=True)) == 0
    assert json.loads(capsys.readouterr().out)["answering"] is False
    monkeypatch.setattr(amdx, "_agent_host_probe", lambda a, p, t: "proved")
    assert amdx.cmd_agent_host_status(_setup_ns(json=True)) == 0
    assert json.loads(capsys.readouterr().out)["answering"] is True
    monkeypatch.setattr(amdx, "_agent_host_read_token", lambda: (None, "gone"))   # can't be asked: unknown
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: True)
    assert amdx.cmd_agent_host_status(_setup_ns(json=True)) == 0
    assert json.loads(capsys.readouterr().out)["answering"] is None
    tok.remove()


def test_version_detection_reads_at_most_64_entries_and_skips_junctions(win, tmp_path, monkeypatch):
    d = tmp_path / "VS Code"
    d.mkdir()
    for i in range(200):
        (d / f"x{i:03d}").mkdir()
    real = os.scandir
    seen = []

    class Counting:
        def __init__(self, p):
            self.it = real(p)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.it.close()

        def __iter__(self):
            for e in self.it:
                seen.append(e.name)
                yield e
    monkeypatch.setattr(amdx.os, "scandir", Counting)
    assert amdx._vscode_install_version(str(d)) is None and len(seen) == 64
    # a junction (reparse point) to a folder with a package.json is never followed
    monkeypatch.setattr(amdx.os, "scandir", real)
    e = tmp_path / "VS Code 2"
    (e / "j" / "resources" / "app").mkdir(parents=True)
    (e / "j" / "resources" / "app" / "package.json").write_text(json.dumps({"version": "9.9.9"}))
    ino = os.lstat(e / "j").st_ino
    monkeypatch.setattr(amdx, "_pf_reparse", lambda st: st.st_ino == ino if st.st_ino else True)
    assert amdx._vscode_install_version(str(e)) is None


def test_the_note_names_the_files_that_kept_their_list_only_when_written(win, tmp_path, monkeypatch, capsys):
    amdx._VSCODE_MADE_PRIVATE.append("C:\\a\\settings.json")
    amdx._VSCODE_KEPT_ACL.append("C:\\b\\settings.json")
    t = amdx._vscode_token_note()
    assert "(the line above names who could read it before; " in t and "C:\\b\\settings.json kept its list" in t
    amdx._VSCODE_MADE_PRIVATE.append("C:\\c\\settings.json")
    assert "(the lines above name who could read it before" in amdx._vscode_token_note()
