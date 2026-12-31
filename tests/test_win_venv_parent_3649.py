"""Tests for #3649: strict Windows virtualenv starter hop in cli/ipc_proxy.py _die_with_parent."""
import json
import os
import shutil
import subprocess
import sys
import time
import venv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "cli") not in sys.path:
    sys.path.insert(0, str(ROOT / "cli"))

import ipc_proxy as ipc  # noqa: E402


# --------------------------------------------------------------------------- unit tests (cross-platform)

def _setup_fake_win(monkeypatch, tmp_path, *, my_pid=300, starter_pid=200, gp_pid=100,
                    my_start="3000", starter_start="2000", gp_start="1000",
                    starter_name="python.exe", make_cfg=True, cfg_text=None,
                    starter_sid="S-1-5-21-1", my_sid="S-1-5-21-1",
                    gp_of_starter=100, starter_starts_seq=None):
    base_dir = tmp_path / "base"
    base_dir.mkdir(exist_ok=True)
    base_exe = base_dir / "python.exe"
    base_exe.write_bytes(b"base")

    venv_dir = tmp_path / "venv"
    scripts_dir = venv_dir / "Scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    starter_exe = scripts_dir / starter_name
    starter_exe.write_bytes(b"stub")

    if make_cfg:
        text = cfg_text if cfg_text is not None else f"home = {base_dir}\n"
        (venv_dir / "pyvenv.cfg").write_text(text, encoding="utf-8")

    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc, "_pf_win_user_sid", lambda: my_sid)
    monkeypatch.setattr(ipc, "_pf_win_proc_sid", lambda pid: starter_sid if pid == starter_pid else my_sid)
    monkeypatch.setattr(ipc, "pf_win_proc_exe",
                        lambda pid: str(starter_exe) if pid == starter_pid else str(base_exe))

    seq = list(starter_starts_seq) if starter_starts_seq is not None else None

    def fake_start(pid):
        if pid == my_pid:
            return my_start
        if pid == starter_pid:
            if seq:
                return seq.pop(0)
            return starter_start
        if pid == gp_pid:
            return gp_start
        raise ProcessLookupError(pid)

    monkeypatch.setattr(ipc, "pf_win_proc_start", fake_start)
    monkeypatch.setattr(ipc, "pf_win_ppid", lambda pid: gp_of_starter if pid == starter_pid else 4)
    return base_exe, starter_exe, venv_dir


def test_direct_parent_without_start_accepted(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path)
    assert ipc._win_resolve_parent("200", None, my_pid=300, ppid=200) == [(200, None)]


def test_direct_parent_matching_start_accepted(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path)
    assert ipc._win_resolve_parent("200", "2000", my_pid=300, ppid=200) == [(200, "2000")]


def test_direct_parent_wrong_start_rejected(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path)
    assert ipc._win_resolve_parent("200", "9999", my_pid=300, ppid=200) is None


def test_starter_hop_valid_accepted(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path)
    res = ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200)
    assert res == [(200, "2000"), (100, "1000")]


def test_starter_hop_requires_want_start(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path)
    assert ipc._win_resolve_parent("100", None, my_pid=300, ppid=200) is None
    assert ipc._win_resolve_parent("100", "", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_missing_pyvenv_cfg(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path, make_cfg=False)
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_wrong_home_in_pyvenv_cfg(monkeypatch, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    _setup_fake_win(monkeypatch, tmp_path, cfg_text=f"home = {other}\n")
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


@pytest.mark.parametrize("bad_name", ["cmd.exe", "powershell.exe", "evil.exe", "python3.exe"])
def test_starter_hop_rejects_non_python_basename(monkeypatch, tmp_path, bad_name):
    _setup_fake_win(monkeypatch, tmp_path, starter_name=bad_name)
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_different_sid(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path, starter_sid="S-1-5-21-999")
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_two_hops(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path, gp_of_starter=99)
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_grandparent_start_mismatch(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path, gp_start="1001")
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_starter_toctou_pid_reuse(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path, starter_starts_seq=["2000", "2001"])
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_non_monotonic_times(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path, starter_start="999")
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None
    _setup_fake_win(monkeypatch, tmp_path, starter_start="3001")
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_starter_hop_rejects_reparse_point_starter(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path)
    monkeypatch.setattr(ipc, "_win_reparse", lambda st: True)
    assert ipc._win_resolve_parent("100", "1000", my_pid=300, ppid=200) is None


def test_die_with_parent_exits_on_reject(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path, make_cfg=False)
    exits = []
    monkeypatch.setattr(ipc.os, "_exit", lambda code: (_ for _ in ()).throw(SystemExit(code)))
    monkeypatch.setattr(ipc.os, "getpid", lambda: 300)
    monkeypatch.setattr(ipc.os, "getppid", lambda: 200)
    monkeypatch.setenv("A4SX_IPC_PARENT_START", "1000")
    with pytest.raises(SystemExit) as exc:
        ipc._die_with_parent("100")
    assert exc.value.code == 1
    assert not exits


def test_die_with_parent_returns_on_valid_starter(monkeypatch, tmp_path):
    _setup_fake_win(monkeypatch, tmp_path)
    monkeypatch.setattr(ipc.os, "getpid", lambda: 300)
    monkeypatch.setattr(ipc.os, "getppid", lambda: 200)
    monkeypatch.setenv("A4SX_IPC_PARENT_START", "1000")
    ipc._die_with_parent("100")


# --------------------------------------------------------------------------- live Windows venv E2E tests

_CHILD_CHECK = r"""
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import ipc_proxy as ipc
sentinel = sys.argv[2]
if sentinel != "-":
    with open(sentinel, "w", encoding="utf-8") as f:
        f.write("started\n")
want_pid = os.environ.get("A4SX_IPC_PARENT_PID")
want_start = os.environ.get("A4SX_IPC_PARENT_START")
ipc._die_with_parent(want_pid, want_start)
resolved = ipc._win_resolve_parent(want_pid, want_start)
if sys.argv[3] == "watch":
    ipc._win_start_parent_watch(want_pid, want_start)
    with open(sentinel, "a", encoding="utf-8") as f:
        f.write(json.dumps({"watching": True, "pid": os.getpid(), "ppid": os.getppid(),
                            "resolved": resolved}) + "\n")
    time.sleep(20)
    sys.exit(99)
print(json.dumps({"ok": True, "pid": os.getpid(), "ppid": os.getppid(),
                  "sys_executable": sys.executable, "resolved": resolved}))
"""


def _base_python():
    cand = Path(r"C:\Program Files\Python312\python.exe")
    if cand.is_file():
        return str(cand)
    return getattr(sys, "_base_executable", sys.executable)


@pytest.fixture(scope="module")
def real_venv_python(tmp_path_factory):
    if sys.platform != "win32":
        pytest.skip("Windows-only live venv test")
    existing = Path(r"C:\Users\exampleuser\work\winpc-agy-test\venv\Scripts\python.exe")
    if existing.is_file():
        return str(existing)
    vdir = tmp_path_factory.mktemp("venv3649") / "venv"
    venv.create(vdir, with_pip=False)
    return str(vdir / "Scripts" / "python.exe")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_venv_starter_stays_alive_with_matching_caller(real_venv_python):
    caller_pid = os.getpid()
    caller_start = ipc.pf_win_proc_start(caller_pid)
    env = {**os.environ, "A4SX_IPC_PARENT_PID": str(caller_pid), "A4SX_IPC_PARENT_START": caller_start}
    p = subprocess.Popen([real_venv_python, "-c", _CHILD_CHECK, str(ROOT / "cli"), "-", "once"],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    live_starter_start = ipc.pf_win_proc_start(p.pid)
    out, err = p.communicate(timeout=15)
    assert p.returncode == 0, f"stdout={out!r} stderr={err!r}"
    data = json.loads(out.strip())
    assert data["ok"] is True
    # Confirm we actually went through the real venv stub hop (ppid == p.pid != caller_pid).
    assert data["ppid"] == p.pid and data["ppid"] != caller_pid
    assert data["resolved"] == [[p.pid, live_starter_start], [caller_pid, caller_start]]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_venv_child_exits_when_caller_exits(real_venv_python, tmp_path):
    sentinel = tmp_path / "watch.log"
    child_pid_file = tmp_path / "child.pid"
    caller_code = f"""
import os, subprocess, sys, time
sys.path.insert(0, {str(ROOT / "cli")!r})
import ipc_proxy as ipc
env = {{**os.environ, "A4SX_IPC_PARENT_PID": str(os.getpid()),
       "A4SX_IPC_PARENT_START": ipc.pf_win_proc_start(os.getpid())}}
p = subprocess.Popen([{real_venv_python!r}, "-c", {_CHILD_CHECK!r}, {str(ROOT / "cli")!r},
                      {str(sentinel)!r}, "watch"],
                     env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    if os.path.exists({str(sentinel)!r}) and "watching" in open({str(sentinel)!r}).read():
        break
    time.sleep(0.05)
with open({str(child_pid_file)!r}, "w") as f:
    f.write(str(p.pid))
"""
    r = subprocess.run([_base_python(), "-c", caller_code], capture_output=True, text=True, timeout=15)
    assert r.returncode == 0, f"caller failed: {r.stderr!r}"
    lines = sentinel.read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 2 and json.loads(lines[1])["watching"] is True
    watch_info = json.loads(lines[1])
    child_pid = watch_info["pid"]
    # Wait for the watcher thread inside the detached mirror child to detect caller exit and call os._exit(1).
    deadline = time.monotonic() + 5.0
    alive = True
    while time.monotonic() < deadline:
        try:
            ipc.pf_win_proc_start(child_pid)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.05)
    assert not alive, f"orphan child {child_pid} stayed alive after caller exited"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_venv_wrong_pid_exits_immediately(real_venv_python, tmp_path):
    sentinel = tmp_path / "s.txt"
    env = {**os.environ, "A4SX_IPC_PARENT_PID": str(os.getpid() + 400000),
           "A4SX_IPC_PARENT_START": ipc.pf_win_proc_start(os.getpid())}
    p = subprocess.run([real_venv_python, "-c", _CHILD_CHECK, str(ROOT / "cli"), str(sentinel), "once"],
                       env=env, capture_output=True, text=True, timeout=15)
    assert sentinel.read_text(encoding="utf-8").strip() == "started"
    assert p.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_venv_wrong_start_exits_immediately(real_venv_python, tmp_path):
    sentinel = tmp_path / "s.txt"
    real_start = int(ipc.pf_win_proc_start(os.getpid()))
    env = {**os.environ, "A4SX_IPC_PARENT_PID": str(os.getpid()),
           "A4SX_IPC_PARENT_START": str(real_start - 1)}
    p = subprocess.run([real_venv_python, "-c", _CHILD_CHECK, str(ROOT / "cli"), str(sentinel), "once"],
                       env=env, capture_output=True, text=True, timeout=15)
    assert sentinel.read_text(encoding="utf-8").strip() == "started"
    assert p.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_venv_missing_start_exits_immediately(real_venv_python, tmp_path):
    sentinel = tmp_path / "s.txt"
    env = dict(os.environ)
    env["A4SX_IPC_PARENT_PID"] = str(os.getpid())
    env.pop("A4SX_IPC_PARENT_START", None)
    p = subprocess.run([real_venv_python, "-c", _CHILD_CHECK, str(ROOT / "cli"), str(sentinel), "once"],
                       env=env, capture_output=True, text=True, timeout=15)
    assert sentinel.read_text(encoding="utf-8").strip() == "started"
    assert p.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_cmd_intermediate_exits_immediately(tmp_path):
    script = tmp_path / "child.py"
    script.write_text(_CHILD_CHECK, encoding="utf-8")
    sentinel = tmp_path / "s.txt"
    env = {**os.environ, "A4SX_IPC_PARENT_PID": str(os.getpid()),
           "A4SX_IPC_PARENT_START": ipc.pf_win_proc_start(os.getpid())}
    cmd = [os.environ.get("COMSPEC", "cmd.exe"), "/c",
           _base_python(), str(script), str(ROOT / "cli"), str(sentinel), "once"]
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
    assert sentinel.read_text(encoding="utf-8").strip() == "started"
    assert p.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_copied_python_without_pyvenv_cfg_exits_immediately(tmp_path):
    base_exe = Path(_base_python())
    fake_dir = tmp_path / "not_a_venv"
    fake_dir.mkdir()
    fake_py = fake_dir / "python.exe"
    shutil.copy2(base_exe, fake_py)
    sentinel = tmp_path / "s.txt"
    env = {**os.environ,
           "PATH": str(base_exe.parent) + os.pathsep + os.environ.get("PATH", ""),
           "A4SX_IPC_PARENT_PID": str(os.getpid()),
           "A4SX_IPC_PARENT_START": ipc.pf_win_proc_start(os.getpid())}
    hop_code = f"""
import subprocess, sys
r = subprocess.run([{str(base_exe)!r}, "-c", {_CHILD_CHECK!r}, {str(ROOT / "cli")!r}, {str(sentinel)!r}, "once"])
sys.exit(r.returncode)
"""
    p = subprocess.run([str(fake_py), "-c", hop_code], env=env, capture_output=True, text=True, timeout=15)
    assert sentinel.read_text(encoding="utf-8").strip() == "started"
    assert p.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_two_hop_venv_chain_exits_immediately(real_venv_python, tmp_path):
    sentinel = tmp_path / "s.txt"
    env = {**os.environ, "A4SX_IPC_PARENT_PID": str(os.getpid()),
           "A4SX_IPC_PARENT_START": ipc.pf_win_proc_start(os.getpid())}
    hop_code = f"""
import subprocess, sys
r = subprocess.run([{real_venv_python!r}, "-c", {_CHILD_CHECK!r}, {str(ROOT / "cli")!r}, {str(sentinel)!r}, "once"])
sys.exit(r.returncode)
"""
    p = subprocess.run([real_venv_python, "-c", hop_code], env=env, capture_output=True, text=True, timeout=15)
    assert sentinel.read_text(encoding="utf-8").strip() == "started"
    assert p.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_direct_non_venv_launch_still_works(tmp_path):
    caller_pid = os.getpid()
    caller_start = ipc.pf_win_proc_start(caller_pid)
    # With matching start time
    env = {**os.environ, "A4SX_IPC_PARENT_PID": str(caller_pid), "A4SX_IPC_PARENT_START": caller_start}
    p = subprocess.run([_base_python(), "-c", _CHILD_CHECK, str(ROOT / "cli"), "-", "once"],
                       env=env, capture_output=True, text=True, timeout=15)
    assert p.returncode == 0, f"stderr={p.stderr!r}"
    data = json.loads(p.stdout.strip())
    assert data["ppid"] == caller_pid and data["resolved"] == [[caller_pid, caller_start]]
    # Without start time (backwards-compatible direct launch)
    env2 = dict(os.environ)
    env2["A4SX_IPC_PARENT_PID"] = str(caller_pid)
    env2.pop("A4SX_IPC_PARENT_START", None)
    p2 = subprocess.run([_base_python(), "-c", _CHILD_CHECK, str(ROOT / "cli"), "-", "once"],
                        env=env2, capture_output=True, text=True, timeout=15)
    assert p2.returncode == 0
    # With mismatched start time (PID reuse)
    sentinel = tmp_path / "s.txt"
    env3 = {**os.environ, "A4SX_IPC_PARENT_PID": str(caller_pid),
            "A4SX_IPC_PARENT_START": str(int(caller_start) - 1)}
    p3 = subprocess.run([_base_python(), "-c", _CHILD_CHECK, str(ROOT / "cli"), str(sentinel), "once"],
                        env=env3, capture_output=True, text=True, timeout=15)
    assert sentinel.read_text(encoding="utf-8").strip() == "started"
    assert p3.returncode == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live venv test")
def test_live_mirror_main_via_venv_stays_ready_and_exits_on_eof(real_venv_python, tmp_path):
    sessions = tmp_path / "sessions"
    sockdir = tmp_path / "sockdir"
    sessions.mkdir()
    sockdir.mkdir()
    env = ipc.mirror_env(os.environ)
    assert env["A4SX_IPC_PARENT_PID"] == str(os.getpid())
    assert env["A4SX_IPC_PARENT_START"] == ipc.pf_win_proc_start(os.getpid())
    p = subprocess.Popen(
        [real_venv_python, str(ROOT / "cli" / "ipc_proxy.py"), "mirror", "peer3649",
         str(sessions), str(sockdir), "sid-3649"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", env=env,
    )
    try:
        line = p.stdout.readline()
        assert line, f"mirror exited early rc={p.poll()} stderr={p.stderr.read()!r}"
        ready = json.loads(line)
        assert ready.get("ready") is True and isinstance(ready.get("pid"), int)
        p.stdin.close()
        rc = p.wait(timeout=10)
        assert rc == 0
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=5)
