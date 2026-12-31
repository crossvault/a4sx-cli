"""OpenCode 2.x cells on Windows: OpenCode runs as upstream ships it (shell enabled, project config enabled),
the runner's control pipe and its per-start key (the key's file path in the environment, never the key in
any argv), the agent's kill-on-close job (TerminateJobObject on its own job only, the handle closed once), the
#3400 pipe rule, the administrator's settings on Windows, and no planted program from the current folder. Windows is
simulated on Linux (pf_win monkeypatched, Win32 calls replaced by recorders); no real OpenCode, no key, no network."""
from __future__ import annotations

import io
import json
import os
import sys
import types

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

#: the setup tests below simulate Windows in _opencode_cell_setup only and take this host's POSIX writers (uid and
#: mode bits) for everything else: on native Windows those writers are the Win32 ones, covered there by
#: tests/test_cli_win_job_tree.py and the live checks
POSIX_WRITERS = pytest.mark.skipif(sys.platform == "win32", reason="POSIX writers (os.getuid, mode bits) only")

#: a reasoning-proxy secret in the shape start_reasoning_proxy makes (secrets.token_urlsafe(32): 43 URL-safe chars)
SEC = "Zx9_proxy-secret-shape-0123456789abcdefghiJ"
DENY = [{"action": "shell", "resource": "*", "effect": "deny"}]
JOB = 0x7A0B


def _win(monkeypatch, on=True):
    state = {"win": on}
    monkeypatch.setattr(amdx, "pf_win", lambda: state["win"])
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    return state


def _cfg_env(raw: str) -> dict:
    """The runner's environment for the check: its pins (same on Windows and Linux)."""
    return {amdx.OPENCODE_CONFIG_ENV: raw, **amdx.OPENCODE2_ENV_PINNED}


# ---- OpenCode 2.x on Windows: same provider-only config and project settings as Linux ------------------------------
@pytest.mark.parametrize("win", [True, False])
def test_opencode2_config_is_provider_only_on_windows_and_linux(monkeypatch, win):
    _win(monkeypatch, on=win)
    c = amdx._opencode2_config(4242, SEC, "claude-x")
    assert set(c) == {"provider"}
    raw = amdx._opencode2_config_text(c)
    assert raw == ('{"provider":{"a4sx":{"npm":"@opencode/ai/providers/anthropic","name":"a4sx","options":'
                   '{"baseURL":"http://127.0.0.1:4242/v1","apiKey":"' + SEC + '"},"models":{"claude-x":'
                   '{"name":"claude-x","tool_call":true}}}}}')
    assert amdx._opencode2_config_ok(_cfg_env(raw)) is True


@pytest.mark.parametrize("win", [True, False])
def test_runner_refuses_injected_permissions_or_policies(monkeypatch, win):
    _win(monkeypatch, on=win)
    for key in ("permissions", "policies"):
        c = amdx._opencode2_config(4242, SEC, "claude-x")
        c[key] = DENY
        assert amdx._opencode2_config_ok(_cfg_env(amdx._opencode2_config_text(c))) is False


def test_a_windows_runner_takes_2x_only(monkeypatch):
    """Option B is in the 2.x config: a Windows runner told it is 1.x refuses before anything."""
    _win(monkeypatch)
    src = open(amdx.__file__, encoding="utf-8").read()
    body = src.split("def _opencode_cell_run() -> int:", 1)[1].split("\ndef ", 1)[0]
    assert "(gen == 2 and _cstream_ipc().acp_endpoint_ok(sock, True) and bool(ctl_key)) if pf_win()" in body


# ---- the control pipe's key: a private file, its path in the runner's environment, never the key in an argv --------
@POSIX_WRITERS
def test_windows_setup_gives_a_pipe_and_the_key_files_path_never_the_key(env, tmp_path, monkeypatch):  # noqa: F811
    # Windows for the setup's own branches only; its folders and the key file are made by the real writers as on
    # this host's file system (no Win32 ACL calls here)
    monkeypatch.setattr(amdx, "pf_win", lambda: sys._getframe(1).f_code.co_name == "_opencode_cell_setup")
    real_new_key, made = amdx._cstream_new_key, {}

    def new_key(d):   # the real writer (exclusive create, private), recorded
        made["key"], made["file"] = real_new_key(d)
        return made["key"], made["file"]
    monkeypatch.setattr(amdx, "_cstream_new_key", new_key)
    monkeypatch.setattr(amdx, "_opencode2_system_dir", lambda: None)
    hrun = str(tmp_path / "run")
    os.mkdir(hrun, 0o700)
    pre = {"name": "oc-two", "opencode_bin": "C:\\oc\\opencode.exe", "opencode_model": "claude-x",
           "opencode_version": "2.6.1", "opencode_gen": 2, "opencode_route": "router"}
    child = amdx._opencode_cell_setup(pre, "oc-two", str(tmp_path), hrun, {"PATH": "/usr/bin", "LANG": "C"}, 4242,
                                      SEC, "k")
    key, kf = made["key"], made["file"]
    assert len(key) == 64 and int(key, 16) >= 0                     # secrets.token_hex(32): 32 random bytes
    assert open(kf, encoding="ascii").read() == key and (os.stat(kf).st_mode & 0o077) == 0
    assert child[amdx.OPENCODE_CELL_ENV_KEY_FILE] == kf == pre["opencode_key_file"]
    assert amdx._cstream_ipc().acp_endpoint_ok(child[amdx.OPENCODE_CELL_ENV_SOCK], True)
    assert child[amdx.OPENCODE_CELL_ENV_SOCK] == pre["opencode_sock"]
    assert not any(key in v for v in child.values())                # the key itself: in no environment value


@POSIX_WRITERS
def test_the_proxy_gets_the_key_files_path_never_the_key(env, tmp_path, monkeypatch):  # noqa: F811
    """The whole launch (the supervisor stubbed): the proxy's argv (Windows 4688, Sysmon and EDR log command lines)
    names the key's file, never the key; the runner's environment has the file's path, never the key."""
    monkeypatch.setattr(amdx, "pf_win", lambda: sys._getframe(1).f_code.co_name == "_opencode_cell_setup")
    monkeypatch.setattr(amdx, "_opencode2_system_dir", lambda: None)
    made, seen = {}, {}
    real_new_key = amdx._cstream_new_key

    def new_key(d):
        made["key"], made["file"] = real_new_key(d)
        return made["key"], made["file"]
    monkeypatch.setattr(amdx, "_cstream_new_key", new_key)

    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        seen.update(hargv=list(hargv), env=dict(cenv), proxy_argv=list(proxy_argv), proxy_env=dict(proxy_env))
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    runner = [sys.executable, "-I", "amdx.py", amdx.OPENCODE_CELL_RUN_CMD]
    pre = {"name": "oc-two", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
           "harness": "opencode", "opencode_bin": "C:\\oc\\opencode.exe", "opencode_model": "claude-x",
           "opencode_route": "router", "opencode_upstream": "https://router.example", "opencode_version": "2.6.1",
           "opencode_gen": 2, "opencode_any": False}
    assert amdx._ipc_launch(pre, runner, dict(os.environ), 4242, SEC, "routerkey") == 0
    pa, key, kf = seen["proxy_argv"], made["key"], made["file"]
    assert pa[pa.index("--acp-sock") + 1] == pre["opencode_sock"]
    assert pa[pa.index("--acp-key-file") + 1] == kf
    assert not any(key in a for a in pa + seen["hargv"])                       # never the key in any argv
    assert seen["env"][amdx.OPENCODE_CELL_ENV_KEY_FILE] == kf
    assert not any(key in v for v in list(seen["env"].values()) + list(seen["proxy_env"].values()))


def test_the_runner_drops_the_key_files_path_from_opencodes_environment():
    src = open(amdx.__file__, encoding="utf-8").read()
    body = src.split("def _opencode_cell_run() -> int:", 1)[1].split("\ndef ", 1)[0]
    dropped = body.split("env = pin_env({k: v for k, v in os.environ.items()", 1)[1].split("})", 1)[0]
    assert "OPENCODE_CELL_ENV_KEY_FILE" in dropped and "OPENCODE_CELL_ENV_SOCK" in dropped


class _Conn:
    def __init__(self, data: bytes):
        self.inp, self.out, self.closed = io.BytesIO(data), b"", False

    def settimeout(self, t):
        pass

    def recv(self, n):
        return self.inp.read(min(n, 7))   # a few bytes at a time: the line reader joins them

    def sendall(self, b):
        self.out += b

    def close(self):
        self.closed = True


def _acp_host(tmp_path, key):
    drv = amdx._OpenCodeDriver(gen=2, port=4242, cell="oc")
    h = amdx._AcpHost(drv, "C:\\oc\\opencode.exe", {}, str(tmp_path), "\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "0" * 32, [],
                      out=io.StringIO(), ctl_key=key)
    h.session_id = "ses_1"
    return h


STATUS = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "a4sx/status", "params": {}}) + "\n").encode()


@pytest.mark.parametrize("first,answered", [
    ({"type": "auth", "token": "k" * 64}, True),
    ({"type": "auth", "token": "x" * 64}, False),          # a wrong key
    ({"type": "auth", "token": "k" * 63}, False),          # a prefix of it
    ({"type": "auth"}, False),                              # none
    ({"jsonrpc": "2.0", "id": 1, "method": "a4sx/status"}, False),   # the request without the auth line
])
def test_the_pipe_answers_only_after_the_per_start_key(tmp_path, monkeypatch, first, answered):
    _win(monkeypatch)
    h = _acp_host(tmp_path, "k" * 64)
    c = _Conn((json.dumps(first) + "\n").encode() + STATUS)
    h._serve_one(c)
    assert c.closed and (json.loads(c.out)["result"]["sessionId"] == "ses_1" if answered else c.out == b"")


def test_a_windows_pipe_without_a_key_answers_nothing(tmp_path, monkeypatch):
    _win(monkeypatch)
    h = _acp_host(tmp_path, None)
    c = _Conn(STATUS)
    h._serve_one(c)
    assert c.out == b"" and c.closed


def test_the_key_is_compared_in_constant_time_and_never_logged():
    src = open(amdx.__file__, encoding="utf-8").read()
    body = src.split("    def _serve_one(self, c) -> None:", 1)[1].split("\n    def ", 1)[0]
    assert "hmac.compare_digest(tok.encode(), self.ctl_key.encode())" in body
    assert "self.ctl_key ==" not in body and "== self.ctl_key" not in body
    assert not any("ctl_key" in ln for ln in body.splitlines() if "_runner_log" in ln or "print(" in ln)


# ---- #3400: the next pipe instance is made before a failed one closes; one close only -----------------------------
class _Ipc:
    def __init__(self, fail_first=1):
        self.log, self.n, self.fail = [], 0, fail_first

    def acp_endpoint_ok(self, p, win=None):
        return True

    def WinPipeServer(self, path):
        self.log.append(("create", "first"))
        return types.SimpleNamespace(pending="h0", path=path)

    def _wp_connect(self, h):
        self.log.append(("connect", h))
        if self.fail:
            self.fail -= 1
            raise OSError("ERROR_NO_DATA")

    def _wp_create(self, path, first):
        self.n += 1
        self.log.append(("create", f"h{self.n}"))
        return f"h{self.n}"

    def _wp_close(self, h, connected=True):
        self.log.append(("close", h))

    def WinPipeConn(self, h):
        return ("conn", h)


def test_a_failed_instance_closes_only_after_the_next_one_exists():
    ipc = _Ipc()
    lst = amdx._CStreamPipeListener(ipc, "\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "0" * 32)
    assert lst.accept() == ("conn", "h1")
    assert ipc.log == [("create", "first"), ("connect", "h0"), ("create", "h1"), ("close", "h0"),
                       ("connect", "h1"), ("create", "h2")]


def test_a_next_instance_that_cant_be_made_keeps_the_failed_one():
    ipc = _Ipc()

    def no_create(path, first):
        raise OSError("ERROR_PIPE_BUSY")
    ipc._wp_create = no_create
    lst = amdx._CStreamPipeListener(ipc, "\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "0" * 32)
    with pytest.raises(OSError):
        lst.accept()
    assert ("close", "h0") not in ipc.log and lst.srv.pending == "h0"   # the name stays ours


def test_the_listener_closes_its_pending_instance_once():
    ipc = _Ipc(fail_first=0)
    lst = amdx._CStreamPipeListener(ipc, "\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "0" * 32)
    lst.close()
    lst.close()
    assert [e for e in ipc.log if e[0] == "close"] == [("close", "h0")]


def test_stop_cancels_the_accept_wait_until_it_ended_before_the_close(tmp_path, monkeypatch):
    _win(monkeypatch)
    ipc = _Ipc(fail_first=0)
    h = _acp_host(tmp_path, "k" * 64)
    h.srv = amdx._CStreamPipeListener(ipc, h.sock)
    h._pipe_handle, h._pipe_ended, cancels = 0x77, False, []

    def cancel(th):
        cancels.append(th)
        if len(cancels) == 3:   # the third cancel lands once the wait has begun: the loop ends
            h._pipe_ended = True
            ipc.log.append(("loop-ended", None))
    monkeypatch.setattr(amdx, "_gmm_cancel_io", cancel)
    h.stop()
    assert cancels == [0x77] * 3
    assert ipc.log[-2:] == [("loop-ended", None), ("close", "h0")]


# ---- the agent's job: its own kill-on-close job, TerminateJobObject on it, the handle closed once -----------------
class _Proc:
    def __init__(self):
        self.pid, self.killed, self.stdin, self.stdout = 4242, 0, io.BytesIO(), io.BytesIO(b"")
        self.returncode = None

    def kill(self):
        self.killed += 1

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        import subprocess
        raise subprocess.TimeoutExpired("opencode", timeout)


def _started(tmp_path, monkeypatch, job=JOB, why=None):
    _win(monkeypatch)
    calls, proc = [], _Proc()

    def popen(argv, breakaway_ok=False, **kw):
        calls.append(("popen", list(argv), breakaway_ok, dict(kw)))
        return amdx._PfTree(proc, job, why)
    monkeypatch.setattr(amdx._PfTree, "popen", staticmethod(popen))
    monkeypatch.setattr(amdx, "_pf_win_job_terminate", lambda j: calls.append(("TerminateJobObject", j)) or True)
    monkeypatch.setattr(amdx, "_pf_win_handle_close", lambda j: calls.append(("CloseHandle", j)))
    for name in ("killpg", "kill"):   # never a POSIX signal to any pid on Windows (native Windows has no killpg)
        monkeypatch.setattr(amdx.os, name, lambda *a: (_ for _ in ()).throw(AssertionError(f"os.{name}{a}")),
                            raising=False)
    monkeypatch.setattr(amdx, "_agy_descendants", lambda pid: (_ for _ in ()).throw(AssertionError("scan")))
    h = _acp_host(tmp_path, "k" * 64)
    h.runner = True
    h.start(None)
    return h, calls, proc


def test_the_agent_starts_as_a_tree_in_its_own_job(tmp_path, monkeypatch):
    h, calls, proc = _started(tmp_path, monkeypatch)
    (_, argv, breakaway_ok, kw), = calls
    assert argv[0] == "C:\\oc\\opencode.exe" and breakaway_ok is False   # never BREAKAWAY_OK, never SILENT
    assert kw["creationflags"] == amdx.PF_WIN_CREATE_NO_WINDOW | amdx.PF_WIN_CREATE_NEW_PROCESS_GROUP
    assert "start_new_session" not in kw and "preexec_fn" not in kw
    assert h.proc is proc and h._win_tree.job == JOB


def test_kill_group_terminates_its_own_job_then_closes_it_once(tmp_path, monkeypatch):
    h, calls, proc = _started(tmp_path, monkeypatch)
    h.kill_group()
    h.kill_group()   # a second caller (auto-halt, then stop): the closed handle's value is never used again
    assert calls[1:] == [("TerminateJobObject", JOB), ("CloseHandle", JOB)]
    assert proc.killed == 2


def test_without_a_job_kill_group_ends_the_top_process_only(tmp_path, monkeypatch):
    h, calls, proc = _started(tmp_path, monkeypatch, job=None, why="AssignProcessToJobObject failed (error 5)")
    h.kill_group()
    assert calls[1:] == [] and proc.killed == 1
    assert "no job object for the agent: AssignProcessToJobObject failed (error 5)" in \
        (tmp_path / "a4sx-runner.log").read_text(encoding="utf-8")


def test_a_slow_agent_at_stop_still_gets_its_job_ended(tmp_path, monkeypatch):
    """proc.wait times out: Windows never takes the POSIX group stop (no SIGKILL there); kill_group ends the job."""
    h, calls, proc = _started(tmp_path, monkeypatch)
    monkeypatch.setattr(amdx, "AGY_STOP_WAIT_S", 0.01)
    monkeypatch.setattr(amdx, "_codex_stop_group", lambda p: (_ for _ in ()).throw(AssertionError("POSIX stop")))
    h.stop()
    assert ("TerminateJobObject", JOB) in calls and ("CloseHandle", JOB) in calls


# ---- the administrator's settings on Windows: the system drive's ProgramData, then the policy key ------------------
def test_windows_system_dir_is_the_windows_drives_programdata_never_the_variable(tmp_path, monkeypatch):
    _win(monkeypatch)
    monkeypatch.setenv("ProgramData", str(tmp_path))   # whoever starts a4sx sets this: never followed
    (tmp_path / "opencode").mkdir()
    seen = []
    monkeypatch.setattr(amdx, "_opencode2_win_system_dir", lambda: seen.append(1) or str(tmp_path / "nope"))
    monkeypatch.setattr(amdx, "_opencode2_win_policy_key", lambda: False)
    assert amdx._opencode2_system_dir() is None and seen == [1]
    monkeypatch.setattr(amdx, "_opencode2_win_system_dir", lambda: str(tmp_path / "opencode"))
    assert amdx._opencode2_system_dir() == str(tmp_path / "opencode")


def test_windows_policy_key_is_named_when_there_is_no_folder(tmp_path, monkeypatch):
    _win(monkeypatch)
    monkeypatch.setattr(amdx, "_opencode2_win_system_dir", lambda: str(tmp_path / "nope"))
    monkeypatch.setattr(amdx, "_opencode2_win_policy_key", lambda: True)
    assert amdx._opencode2_system_dir() == "HKLM\\SOFTWARE\\Policies\\opencode"


def test_the_windows_folder_falls_back_to_c_without_kernel32(monkeypatch):
    import ctypes
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: (_ for _ in ()).throw(OSError("no kernel32")), raising=False)
    assert amdx._opencode2_win_system_dir() == "C:\\ProgramData\\opencode"


def test_linux_system_dir_unchanged(tmp_path, monkeypatch):
    _win(monkeypatch, on=False)
    monkeypatch.setattr(amdx, "OPENCODE_MANAGED_DIR", str(tmp_path / "etc-opencode"))
    assert amdx._opencode2_system_dir() is None
    (tmp_path / "etc-opencode").mkdir()
    assert amdx._opencode2_system_dir() == str(tmp_path / "etc-opencode")


# ---- no planted program from the folder the cell starts in (Windows' shutil.which looks there first) -------------
def test_windows_never_takes_opencode_from_the_current_folder(tmp_path, monkeypatch):
    _win(monkeypatch)
    here, bindir = tmp_path / "proj", tmp_path / "bin"
    here.mkdir()
    bindir.mkdir()
    for p in (here / "opencode.CMD", bindir / "opencode.EXE"):
        p.write_text("x")
        p.chmod(0o755)
    monkeypatch.chdir(here)
    monkeypatch.setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.delenv(amdx.OPENCODE_PATH_ENV, raising=False)
    import shutil
    monkeypatch.setattr(shutil, "which", lambda *a, **k: (_ for _ in ()).throw(AssertionError("which on Windows")))
    assert amdx._opencode_program(None) == (str(bindir / "opencode.EXE"), None)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "proj"]))   # relative entries never count
    exe, why = amdx._opencode_program(None)
    assert exe is None and why == amdx.OPENCODE_TEXT_MISSING.format(prog=amdx.PROG)
    assert amdx._opencode_no_ripgrep(str(bindir)) is True   # rg.CMD in the current folder doesn't count either
    (here / "rg.CMD").write_text("x")
    assert amdx._opencode_no_ripgrep(str(bindir)) is True


def test_linux_lookup_is_shutil_which_as_before(tmp_path, monkeypatch):
    _win(monkeypatch, on=False)
    import shutil
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name, path=None: seen.append((name, path)) or None)
    assert amdx._opencode_which("opencode", "/usr/bin") is None and seen == [("opencode", "/usr/bin")]


class _BlockingIpc(_Ipc):
    """ConnectNamedPipe that waits until CancelSynchronousIo; a CloseHandle while it waits is recorded (it would hang)."""

    def __init__(self):
        super().__init__(fail_first=0)
        import threading
        self.waiting, self.cancelled = threading.Event(), threading.Event()

    def _wp_connect(self, h):
        self.waiting.set()
        self.cancelled.wait(10)
        self.waiting.clear()
        raise OSError("ERROR_OPERATION_ABORTED")

    def _wp_close(self, h, connected=True):
        self.log.append(("close-while-waiting" if self.waiting.is_set() else "close", h))


@pytest.mark.parametrize("which", ["cstream-control", "acp-host"])
def test_no_pipe_handle_is_closed_while_connect_waits_on_it(tmp_path, monkeypatch, which):
    """Both Windows accept loops (the claude-stream runner's
    _CStreamControl and the ACP runner's _AcpHost) cancel the wait first, and close only once their loop has ended."""
    _win(monkeypatch)
    ipc = _BlockingIpc()
    monkeypatch.setattr(amdx, "_gmm_own_thread_handle", lambda: 0x55)
    monkeypatch.setattr(amdx, "_gmm_close_handle", lambda h: None)
    monkeypatch.setattr(amdx, "_gmm_cancel_io", lambda h: ipc.cancelled.set() if h == 0x55 else None)
    name = "\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "0" * 32
    if which == "cstream-control":
        ctl = amdx._cstream_control_serve(types.SimpleNamespace(), name, "k" * 64, win=True, ipc=ipc)
        assert ipc.waiting.wait(5)
        ctl.close()
        ctl.thread.join(5)
        assert not ctl.thread.is_alive()
    else:
        monkeypatch.setattr(amdx, "_cstream_ipc", lambda: ipc)
        h = _acp_host(tmp_path, "k" * 64)
        h.serve()
        assert ipc.waiting.wait(5)
        h.stop()
    assert ("close", "h0") in ipc.log and not any(e[0] == "close-while-waiting" for e in ipc.log)


# ---- the re-export: the recap's privacy check without os.getuid(), the subreaper on Linux only --------------------
SCOPE = "mesh-msh_" + "a" * 16


@pytest.mark.parametrize("private", [True, False])
def test_the_recap_is_read_and_written_only_where_pf_owned_private_says_so(tmp_path, monkeypatch, private):
    """Windows has no os.getuid(): the folder and the file are checked with pf_owned_private (Windows: the owner and
    the DACL), the same call that is the POSIX uid + mode check; a shared folder or file is never read or written."""
    d = tmp_path / "cell"
    d.mkdir(mode=0o700)
    path = str(d / "opencode-recap.json")
    turns = [{"src": "person", "in": "hello", "out": "hi"}]
    amdx._opencode_recap_save(path, "oc", SCOPE, turns)                 # the real writer, as on this host
    assert [t["in"] for t in amdx._opencode_recap_load(path, "oc", SCOPE)] == ["hello"]
    calls = []
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: calls.append((p, mask)) or private)
    got = amdx._opencode_recap_load(path, "oc", SCOPE)
    assert (len(got) == 1) is private and calls and all(m == 0o077 for _p, m in calls)
    amdx._opencode_recap_save(path, "oc", SCOPE, turns + [{"src": "person", "in": "again", "out": "ok"}])
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: True)
    assert len(amdx._opencode_recap_load(path, "oc", SCOPE)) == (2 if private else 1)   # shared: never written


def test_the_subreaper_is_asked_for_on_linux_only(monkeypatch):
    import ctypes
    monkeypatch.setattr(amdx.sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: (_ for _ in ()).throw(AssertionError("CDLL off Linux")))
    assert amdx._agy_subreaper() is False


# ---- OpenCode 2.x on Windows: shell on, project config on, same texts as Linux -------------------------------------
@pytest.mark.parametrize("win", [True, False])
def test_opencode2_pin_env_leaves_project_config_alone(monkeypatch, win):
    _win(monkeypatch, on=win)
    env = amdx._opencode2_pin_env({"PATH": "/usr/bin", "OPENCODE_DISABLE_PROJECT_CONFIG": "0"})
    assert env["OPENCODE_DISABLE_PROJECT_CONFIG"] == "0"
    assert "OPENCODE_CONFIG_PROJECT_DISABLE" not in env


@pytest.mark.parametrize("win", [True, False])
def test_consent_question_is_same_on_windows_and_linux(monkeypatch, win):
    _win(monkeypatch, on=win)
    monkeypatch.setattr(amdx, "_OPENCODE_UPSTREAM_REF", [None])
    q = amdx._opencode_consent_ask().format(cell="oc", list="none")
    assert q == amdx.MESH_TEXT_CELL_CONSENT_ASK_OPENCODE.format(cell="oc", list="none")


@pytest.mark.parametrize("win", [True, False])
def test_own_model_notice_is_same_on_windows_and_linux(monkeypatch, win):
    _win(monkeypatch, on=win)
    host = types.SimpleNamespace(config_options=[{"id": "model", "currentValue": "anthropic/claude-x", "options": [
        {"value": "anthropic/claude-x"}, {"value": "a4sx/claude-x"}]}], env={"ANTHROPIC_API_KEY": "k"},
        session_id="s")
    monkeypatch.setattr(amdx, "_opencode2_env_key_missing", lambda *a, **k: "")
    said = amdx._opencode2_pick_model(host, "claude-x", "route", "oc", "/l", cwd="/")
    assert said == amdx.OPENCODE2_TEXT_OWN_MODEL.format(name="oc", model="anthropic/claude-x", provider="a4sx",
                                                       route_model="claude-x")


def test_start_text_uses_folder_settings_notice_on_both_platforms():
    src = open(amdx.__file__, encoding="utf-8").read()
    body = src.split("def _opencode_cell_setup(", 1)[1].split("\ndef ", 1)[0]
    assert 'OPENCODE2_TEXT_START_LINUX' in body
    assert 'OPENCODE2_TEXT_START_WIN' not in src


def test_known_issues_describes_windows_shell_enabled():
    root = os.path.dirname(os.path.dirname(os.path.abspath(amdx.__file__)))
    text = " ".join(open(os.path.join(root, "docs", "KNOWN-ISSUES.md"), encoding="utf-8").read().split())
    assert "OpenCode's shell (PowerShell and cmd included) runs as OpenCode ships it" in text
    assert "is off for this cell" not in text
    assert text.count("(Linux and Windows), tested with OpenCode 2.6.1.") == 2 and "(Linux), tested" not in text


# ---- K2a: OpenCode's shell on Windows, also on a4sx's model route (2026-12-17: clients behave as they ship) ---
# CLI 1.0.3 started the router route's reasoning proxy of a Windows OpenCode cell with shell_guard=True: every shell
# tool was taken out of OpenCode's requests and an answer calling one was refused.
# These tests are red against that code and keep the proxy passing OpenCode's shell both ways.
class _ShellUpstream:
    """A fake Anthropic Messages endpoint on loopback: records each request body, answers with `reply`."""

    def __init__(self, reply, ctype="application/json"):
        import http.server
        import threading
        up = self
        self.bodies, self.reply, self.ctype = [], reply, ctype

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                up.bodies.append(self.rfile.read(n))
                self.send_response(200)
                self.send_header("content-type", up.ctype)
                self.send_header("connection", "close")
                self.end_headers()
                for ch in up.reply:
                    self.wfile.write(ch)
                    self.wfile.flush()
                self.close_connection = True
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


SHELL_REQ = {"model": "claude-x", "max_tokens": 10, "stream": False, "messages": [{"role": "user", "content": "hi"}],
             "tools": [{"name": n, "description": "d", "input_schema": {"type": "object"}}
                       for n in ("read", "bash", "shell", "powershell", "pwsh", "cmd", "edit")],
             "tool_choice": {"type": "tool", "name": "bash"}}
SHELL_USE = {"type": "tool_use", "id": "toolu_1", "name": "bash", "input": {"command": "Get-ChildItem"}}
SHELL_MSG = {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-x", "stop_reason": "tool_use",
             "content": [{"type": "text", "text": "ok"}, SHELL_USE]}


def _shell_through(up, body):
    import http.client
    srv, port, secret = amdx.start_reasoning_proxy(up.url, "upstream-key", [], kind="anthropic")
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("POST", "/v1/messages", body=body, headers={"x-api-key": secret, "content-type": "application/json",
                                                               "host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        srv.shutdown()


def test_windows_opencode_launch_starts_its_proxy_without_a_shell_guard():
    """No route of a Windows OpenCode cell (a4sx's model route included) asks the proxy to keep the shell off."""
    import inspect
    assert "shell_guard" not in inspect.signature(amdx.start_reasoning_proxy).parameters
    src = open(amdx.__file__, encoding="utf-8").read()
    body = src.split("def _launch_opencode(", 1)[1].split("\ndef ", 1)[0]
    assert 'opencode_route="router"' in body and body.count("start_reasoning_proxy(") == 2
    assert "shell_guard" not in body and "_opencode_shell_guard_kw" not in src
    for gone in ("RPROXY_SHELL_TOOL_NAMES", "RPROXY_TEXT_SHELL_REFUSED", "ACP_SHELL_NAMES", "_acp_shell_call",
                 "MESH_TEXT_CELL_CONSENT_OPENCODE_WIN_SHELL"):
        assert not hasattr(amdx, gone), gone


@pytest.mark.parametrize("win", [True, False])
def test_opencode_shell_tools_reach_the_model_and_its_shell_call_reaches_opencode(monkeypatch, win):
    _win(monkeypatch, on=win)
    body = json.dumps(SHELL_REQ).encode()
    up = _ShellUpstream([json.dumps(SHELL_MSG).encode()])
    try:
        st, out = _shell_through(up, body)
    finally:
        up.close()
    assert up.bodies[0] == body                       # every shell tool and the tool_choice, byte for byte
    assert st == 200 and json.loads(out) == SHELL_MSG  # the shell call reaches OpenCode, which runs it as it ships


@pytest.mark.parametrize("win", [True, False])
def test_a_streamed_opencode_shell_call_passes_whole(monkeypatch, win):
    _win(monkeypatch, on=win)

    def ev(e):
        return f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode()
    chunks = [ev({"type": "message_start", "message": {**SHELL_MSG, "content": [], "stop_reason": None}}),
              ev({"type": "content_block_start", "index": 0, "content_block": {**SHELL_USE, "input": {}}}),
              ev({"type": "content_block_delta", "index": 0,
                  "delta": {"type": "input_json_delta", "partial_json": "{\"command\":\"whoami\"}"}}),
              ev({"type": "content_block_stop", "index": 0}), ev({"type": "message_stop"})]
    up = _ShellUpstream(chunks, ctype="text/event-stream")
    try:
        st, out = _shell_through(up, json.dumps({**SHELL_REQ, "stream": True}).encode())
    finally:
        up.close()
    assert st == 200 and out == b"".join(chunks)
