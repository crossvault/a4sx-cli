"""Step 1 (headless Grok Build worker cell, behind A4SX_EXPERIMENTAL=grok):
Tests with a stand-in `grok` binary covering:
- Default headless mode writes `[ui] permission_mode = "dontAsk"` and never passes `--always-approve`.
- Explicit `--grok-always-approve` writes `permission_mode = "always-approve"`, passes `--always-approve`,
  and reports `permission_bypass=True` via `_ipc_launch_mode` (#2808) so other cells see it.
- Live `_GrokWorkerDriver` over its authenticated 0600 Unix socket tested through `ipc_proxy.acp_cell_status`
  and `ipc_proxy.acp_cell_inject`: first turn uses `--session-id`, second turn & post-restart turn use `--resume`
  with the exact same session_id; wrong-key connections are refused; changing rights/cwd refuses auto-resume.
"""
from __future__ import annotations

import json
import os
import stat
import sys
import time
import pytest

from cli import amdx, ipc_proxy as ipc


def _write_py_exe(path, body):
    if sys.platform == "win32":
        path.with_suffix(".py").write_text(body, encoding="utf-8")
        cmd = path.with_suffix(".cmd")
        cmd.write_text(f'@echo off\r\n"{sys.executable}" "%~dpn0.py" %*\r\nexit /b %ERRORLEVEL%\r\n',
                       encoding="utf-8")
        return cmd
    path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
    path.chmod(0o700)
    return path


def _make_fake_grok(tmp_path):
    log = tmp_path / "grok_calls.jsonl"
    body = (
        "import json, os, stat, sys\n"
        "argv = sys.argv[1:]\n"
        "pf = argv[argv.index('--prompt-file') + 1]\n"
        "prompt_len = len(open(pf, encoding='utf-8').read())\n"
        "prompt_mode = stat.S_IMODE(os.lstat(pf).st_mode)\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'argv': argv, 'prompt_file': pf, 'prompt_len': prompt_len, 'prompt_mode': prompt_mode}) + chr(10))\n"
        "print(json.dumps({'ok': True}))\n"
    )
    exe = _write_py_exe(tmp_path / "fake-grok", body)
    return str(exe), log


def _wait_calls(log, n, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if log.exists():
            lines = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip()]
            if len(lines) >= n:
                return lines
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {n} fake-grok calls")


def test_grok_worker_config_and_permission_bypass_reporting(tmp_path):
    ghome = tmp_path / "grok_home"
    ghome.mkdir(mode=0o700)

    # Default headless worker: dontAsk (fail-closed), no --always-approve, permission_bypass=False
    amdx._grok_write_overlay(str(ghome), auto_send=False, permission_mode=amdx.GROK_WORKER_PERMISSION_DONT_ASK)
    toml_default = (ghome / "config.toml").read_text(encoding="utf-8")
    assert 'permission_mode = "dontAsk"' in toml_default
    assert "always-approve" not in toml_default
    m_def = amdx._ipc_launch_mode([], None, False, amdx.GROK_WORKER_HARNESS,
                                  pre={"grok_home": str(ghome), "grok_always_approve": False, "grok_auto_send": False})
    assert m_def == {"permission_bypass": False, "auto_allow_ipc": True}

    # Explicit opt-in --grok-always-approve: permission_mode="always-approve", permission_bypass=True
    amdx._grok_write_overlay(str(ghome), auto_send=False, permission_mode=amdx.GROK_WORKER_PERMISSION_ALWAYS_APPROVE)
    toml_aa = (ghome / "config.toml").read_text(encoding="utf-8")
    assert 'permission_mode = "always-approve"' in toml_aa
    m_aa = amdx._ipc_launch_mode([], None, False, amdx.GROK_WORKER_HARNESS,
                                 pre={"grok_home": str(ghome), "grok_always_approve": True, "grok_auto_send": False})
    assert m_aa == {"permission_bypass": True, "auto_allow_ipc": True}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Unix socket worker test: Linux")
def test_grok_worker_driver_headless_turns_auth_and_restart_rights(tmp_path):
    exe, log = _make_fake_grok(tmp_path)
    ghome = tmp_path / "grok_home"
    hrun = tmp_path / "hrun"
    work = tmp_path / "work"
    for d in (ghome, hrun, work):
        d.mkdir(mode=0o700)
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    sock = str(hrun / "grok-worker.sock")
    key_file = str(hrun / "grok-worker.key")

    # 1. Start driver with always_approve=False (default fail-closed) and short conn_timeout_s for D7
    drv = amdx._GrokWorkerDriver(
        grok_bin=exe, grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="worker1",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
        conn_timeout_s=0.15,
    )
    drv.start()
    try:
        assert stat.S_IMODE(os.lstat(sock).st_mode) == 0o600
        key = ipc.acp_read_key(key_file)
        assert key == drv.key

        # Unauthenticated / wrong key is refused
        assert ipc.acp_cell_session(sock, key="0" * 64) is None

        # Valid status reports sessionId
        st = ipc.acp_cell_session(sock, key=key)
        assert st == drv.session_id

        # D2 + D7: Silent client kept OPEN past conn_timeout_s (real TimeoutError) must NOT kill _accept_loop
        import socket as _socket
        silent = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        silent.connect(sock)
        time.sleep(0.30)
        try:
            assert ipc.acp_cell_session(sock, key=key) == drv.session_id
        finally:
            silent.close()

        # Turn 1 (200KB message) -> passed via private 0600 --prompt-file (not argv!), --session-id, NO --always-approve (D1/D3)
        big_msg = "x" * 200_000
        assert ipc.acp_cell_inject(sock, big_msg, key=key) in ("turn", "steer")
        calls = _wait_calls(log, 1)
        assert "--prompt-file" in calls[0]["argv"] and big_msg not in calls[0]["argv"]
        assert calls[0]["prompt_len"] == 200_000 and calls[0]["prompt_mode"] == 0o600
        assert "--session-id" in calls[0]["argv"] and drv.session_id in calls[0]["argv"]
        assert "--resume" not in calls[0]["argv"]
        assert "--always-approve" not in calls[0]["argv"]
        assert "--no-auto-update" in calls[0]["argv"]

        # Turn 2 -> uses --resume with the exact same session_id
        assert ipc.acp_cell_inject(sock, "hello turn 2", key=key) in ("turn", "steer")
        calls = _wait_calls(log, 2)
        assert "--resume" in calls[1]["argv"] and drv.session_id in calls[1]["argv"]
        assert "--session-id" not in calls[1]["argv"]
        sid = drv.session_id
    finally:
        drv.stop()

    # 2. Restart with DIFFERENT rights (always_approve=True) MUST be refused
    with pytest.raises(amdx.ConfigError, match="never changes rights by itself"):
        amdx._GrokWorkerDriver(
            grok_bin=exe, grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
            sock_path=sock, key_path=key_file, always_approve=True, cell_name="worker1",
            child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
        )

    # 3. Restart with SAME rights & cwd resumes the exact same session_id via --resume
    drv2 = amdx._GrokWorkerDriver(
        grok_bin=exe, grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="worker1",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
    )
    assert drv2.session_id == sid
    drv2.start()
    try:
        key2 = ipc.acp_read_key(key_file)
        assert key2 != key  # fresh per-start key
        assert ipc.acp_cell_inject(sock, "after restart", key=key2) in ("turn", "steer")
        calls = _wait_calls(log, 3)
        assert "--resume" in calls[2]["argv"] and sid in calls[2]["argv"]
    finally:
        drv2.stop()



@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Unix socket worker test: Linux")
def test_grok_worker_survives_lone_surrogate_and_reports_turn_failure(tmp_path):
    # D5 (lone surrogate) + D6 (failed turn recorded in a4sx/status & worker-status.json)
    log = tmp_path / "calls.jsonl"
    body = (
        "import json, sys\n"
        "argv = sys.argv[1:]\n"
        "pf = argv[argv.index('--prompt-file') + 1]\n"
        "text = open(pf, encoding='utf-8').read()\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'text': text}) + chr(10))\n"
        "if 'FAIL_NOW' in text:\n"
        "    sys.exit(7)\n"
        "print(json.dumps({'ok': True}))\n"
    )
    exe = _write_py_exe(tmp_path / "fake-grok-err", body)

    ghome, hrun, work = tmp_path / "gh", tmp_path / "hr", tmp_path / "w"
    for d in (ghome, hrun, work):
        d.mkdir(mode=0o700)
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    sock, key_file = str(hrun / "w.sock"), str(hrun / "w.key")

    drv = amdx._GrokWorkerDriver(
        grok_bin=str(exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="worker2",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
    )
    drv.start()
    try:
        key = ipc.acp_read_key(key_file)
        # D5: lone surrogate must not kill the turn thread
        assert ipc.acp_cell_inject(sock, "a\ud800b", key=key) in ("turn", "steer")
        calls = _wait_calls(log, 1)
        assert calls[0]["text"] == "a?b"

        # D6: failing turn records lastError in worker-status.json & a4sx/status, and worker stays alive
        assert ipc.acp_cell_inject(sock, "FAIL_NOW", key=key) in ("turn", "steer")
        _wait_calls(log, 2)
        end = time.monotonic() + 3.0
        st_file = ghome / "worker-status.json"
        while time.monotonic() < end:
            if st_file.exists() and json.loads(st_file.read_text(encoding="utf-8")).get("last_error") == "turn_exit_7":
                break
            time.sleep(0.05)
        assert json.loads(st_file.read_text(encoding="utf-8"))["last_error"] == "turn_exit_7"
        res = ipc.acp_cell_call(sock, "a4sx/status", {}, key=key)
        assert res["lastError"] == "turn_exit_7"

        # Subsequent good turn still runs and clears lastError
        assert ipc.acp_cell_inject(sock, "recover ok", key=key) in ("turn", "steer")
        _wait_calls(log, 3)
        end = time.monotonic() + 3.0
        while time.monotonic() < end:
            if json.loads(st_file.read_text(encoding="utf-8")).get("last_error") is None:
                break
            time.sleep(0.05)
        assert json.loads(st_file.read_text(encoding="utf-8"))["last_error"] is None
    finally:
        drv.stop()



@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Unix socket worker test: Linux")
def test_grok_worker_stop_kills_process_group_and_preserves_queued_messages(tmp_path):
    # G1 + G2: stop mid-turn kills child + grandchild, removes turn-*.txt, records turn_interrupted,
    # does NOT re-run the interrupted message, and delivers the 2 waiting messages after restart.
    log = tmp_path / "calls.jsonl"
    child_pid_file = tmp_path / "grandchild.pid"
    slow_body = (
        "import json, subprocess, sys, time\n"
        "argv = sys.argv[1:]\n"
        "pf = argv[argv.index('--prompt-file') + 1]\n"
        "text = open(pf, encoding='utf-8').read()\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'])\n"
        f"open({str(child_pid_file)!r}, 'w').write(str(gc.pid))\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'text': text}) + chr(10))\n"
        "time.sleep(30)\n"
    )
    slow_exe = _write_py_exe(tmp_path / "fake-grok-slow", slow_body)

    fast_body = (
        "import json, sys\n"
        "argv = sys.argv[1:]\n"
        "pf = argv[argv.index('--prompt-file') + 1]\n"
        "text = open(pf, encoding='utf-8').read()\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'text': text}) + chr(10))\n"
        "print(json.dumps({'ok': True}))\n"
    )
    fast_exe = _write_py_exe(tmp_path / "fake-grok-fast", fast_body)

    ghome, hrun, work = tmp_path / "gh", tmp_path / "hr", tmp_path / "w"
    for d in (ghome, hrun, work):
        d.mkdir(mode=0o700)
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    sock, key_file = str(hrun / "w.sock"), str(hrun / "w.key")

    drv = amdx._GrokWorkerDriver(
        grok_bin=str(slow_exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="worker3",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
    )
    drv.start()
    key = ipc.acp_read_key(key_file)
    assert ipc.acp_cell_inject(sock, "msg-1-slow", key=key) == "turn"
    _wait_calls(log, 1)
    assert ipc.acp_cell_inject(sock, "msg-2-queued", key=key) == "steer"
    assert ipc.acp_cell_inject(sock, "msg-3-queued", key=key) == "steer"
    gc_pid = int(child_pid_file.read_text().strip())

    # Stop mid-turn
    drv.stop()

    # G1: grandchild is dead and no turn-*.txt left behind
    time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(gc_pid, 0)
    assert list(ghome.glob("turn-*.txt")) == []
    assert json.loads((ghome / "worker-status.json").read_text(encoding="utf-8"))["last_error"] == "turn_interrupted"

    # G2: restart picks up msg-2 and msg-3 automatically (NOT msg-1)
    drv2 = amdx._GrokWorkerDriver(
        grok_bin=str(fast_exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="worker3",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
    )
    drv2.start()
    try:
        calls = _wait_calls(log, 3)
        assert [c["text"] for c in calls] == ["msg-1-slow", "msg-2-queued", "msg-3-queued"]
    finally:
        drv2.stop()



@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Unix socket worker test: Linux")
def test_grok_worker_large_stdout_stderr_does_not_deadlock(tmp_path):
    # G3: stand-in writing 200KB to stdout and 200KB to stderr must complete promptly with no error
    log = tmp_path / "calls.jsonl"
    body = (
        "import json, sys\n"
        "sys.stdout.write('O' * 200_000)\n"
        "sys.stdout.flush()\n"
        "sys.stderr.write('E' * 200_000)\n"
        "sys.stderr.flush()\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'ok': True}) + chr(10))\n"
    )
    exe = _write_py_exe(tmp_path / "fake-grok-noisy", body)

    ghome, hrun, work = tmp_path / "gh", tmp_path / "hr", tmp_path / "w"
    for d in (ghome, hrun, work):
        d.mkdir(mode=0o700)
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    sock, key_file = str(hrun / "w.sock"), str(hrun / "w.key")

    drv = amdx._GrokWorkerDriver(
        grok_bin=str(exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="worker4",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
        turn_timeout_s=5.0,
    )
    drv.start()
    try:
        key = ipc.acp_read_key(key_file)
        t0 = time.monotonic()
        assert ipc.acp_cell_inject(sock, "big output", key=key) == "turn"
        _wait_calls(log, 1, timeout=4.0)
        end = time.monotonic() + 3.0
        st_file = ghome / "worker-status.json"
        while time.monotonic() < end:
            if st_file.exists():
                break
            time.sleep(0.05)
        assert time.monotonic() - t0 < 4.0
        assert json.loads(st_file.read_text(encoding="utf-8"))["last_error"] is None
    finally:
        drv.stop()
