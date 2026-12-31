"""Tests for real-Grok D4 repairs:
1. started flips true as soon as GROK_HOME/sessions/<id> exists (even on timeout), and 'already in use' retries once with --resume.
2. Every failed/timed-out turn notifies its sender once in plain words.
3. Default turn timeout is 7200s (2 hours) and --grok-worker-turn-timeout configures it.
4. Normal start clears stale last_error in worker-status.json and writes an 'at' timestamp."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))
import amdx  # noqa: E402
import ipc_proxy as ipc  # noqa: E402


def _wait_calls(log: Path, n: int, timeout: float = 5.0) -> list[dict]:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if log.exists():
            rows = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip()]
            if len(rows) >= n:
                return rows
        time.sleep(0.05)
    raise AssertionError(f"expected {n} calls in {log}")


def test_default_turn_timeout_is_two_hours_and_unit_forwards_custom(tmp_path):
    assert amdx.GROK_WORKER_DEFAULT_TURN_TIMEOUT_S == 7200.0
    work = tmp_path / "w"
    work.mkdir(mode=0o700)
    unit = amdx._grok_worker_unit_text(
        cell_name="grok-one", mesh_arg="msh_1", cwd=str(work),
        self_cmd=["/usr/bin/a4sx"], always_approve=True, turn_timeout=3600,
    )
    assert '"--grok-worker-turn-timeout" "3600"' in unit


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


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Unix socket worker test")
def test_timeout_marks_session_started_and_notifies_sender(tmp_path):
    log = tmp_path / "calls.jsonl"
    # On --session-id: creates GROK_HOME/sessions/<id>, then sleeps past timeout.
    # On --resume: succeeds immediately.
    body = (
        "import json, os, sys, time\n"
        "argv = sys.argv[1:]\n"
        "mode = 'resume' if '--resume' in argv else 'session-id'\n"
        "sid = argv[argv.index('--resume' if mode == 'resume' else '--session-id') + 1]\n"
        "if mode == 'session-id':\n"
        "    os.makedirs(os.path.join(os.environ['GROK_HOME'], 'sessions', sid), exist_ok=True)\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'mode': mode, 'sid': sid}) + chr(10))\n"
        "    f.flush()\n"
        "if mode == 'session-id':\n"
        "    time.sleep(10.0)\n"
    )
    exe = _write_py_exe(tmp_path / "fake-grok-timeout", body)

    ghome, hrun, work = tmp_path / "gh", tmp_path / "hr", tmp_path / "w"
    for d in (ghome, hrun, work):
        d.mkdir(mode=0o700)
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    # Pre-seed a stale last_error to verify normal start clears it
    (ghome / "worker-status.json").write_text(json.dumps({"v": 1, "last_error": "old_stale_err"}), encoding="utf-8")

    notices = []
    drv = amdx._GrokWorkerDriver(
        grok_bin=str(exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=str(hrun / "w.sock"), key_path=str(hrun / "w.key"),
        always_approve=False, cell_name="grok-one",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
        turn_timeout_s=0.4,
        notify_fn=lambda peer, msg: (notices.append((peer, msg)), True)[1],
    )
    drv.start()
    try:
        # Normal start cleared stale last_error and set 'at'
        st0 = json.loads((ghome / "worker-status.json").read_text(encoding="utf-8"))
        assert st0["last_error"] is None
        assert isinstance(st0["at"], int) and st0["at"] > 0

        key = ipc.acp_read_key(str(hrun / "w.key"))
        # Turn 1 times out after creating sessions/<sid>
        assert ipc.acp_cell_inject(str(hrun / "w.sock"), "slow first", key=key, peer="demo-desktop3") == "turn"
        _wait_calls(log, 1)
        end = time.monotonic() + 3.0
        while time.monotonic() < end and not notices:
            time.sleep(0.05)
        assert len(notices) == 1
        assert notices[0][0] == "demo-desktop3"
        assert "ran out of time" in notices[0][1]

        # worker-session.json is now started: true despite turn 1 timing out!
        sess = json.loads((ghome / amdx.GROK_WORKER_SESSION_FILE).read_text(encoding="utf-8"))
        assert sess["started"] is True

        # Turn 2 uses --resume and succeeds
        assert ipc.acp_cell_inject(str(hrun / "w.sock"), "second task", key=key, peer="demo-desktop3") == "turn"
        calls = _wait_calls(log, 2)
        assert [c["mode"] for c in calls] == ["session-id", "resume"]
        assert calls[0]["sid"] == calls[1]["sid"]
    finally:
        drv.stop()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Unix socket worker test")
def test_already_in_use_retries_once_with_resume_and_exit_error_notifies_sender(tmp_path):
    log = tmp_path / "calls.jsonl"
    body = (
        "import json, sys\n"
        "argv = sys.argv[1:]\n"
        "mode = 'resume' if '--resume' in argv else 'session-id'\n"
        "pf = argv[argv.index('--prompt-file') + 1]\n"
        "txt = open(pf, 'r', encoding='utf-8').read()\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'mode': mode, 'txt': txt}) + chr(10))\n"
        "    f.flush()\n"
        "if mode == 'session-id':\n"
        "    sys.stderr.write('Error: Session ID abc is already in use.\\n')\n"
        "    sys.exit(1)\n"
        "if 'boom' in txt:\n"
        "    sys.stderr.write('unexpected failure\\n')\n"
        "    sys.exit(2)\n"
    )
    exe = _write_py_exe(tmp_path / "fake-grok-inuse", body)

    ghome, hrun, work = tmp_path / "gh", tmp_path / "hr", tmp_path / "w"
    for d in (ghome, hrun, work):
        d.mkdir(mode=0o700)
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")

    notices = []
    drv = amdx._GrokWorkerDriver(
        grok_bin=str(exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=str(hrun / "w.sock"), key_path=str(hrun / "w.key"),
        always_approve=False, cell_name="grok-one",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
        notify_fn=lambda peer, msg: (notices.append((peer, msg)), True)[1],
    )
    drv.start()
    try:
        key = ipc.acp_read_key(str(hrun / "w.key"))
        # Turn 1: --session-id gets "already in use" -> auto-retries once with --resume and succeeds!
        assert ipc.acp_cell_inject(str(hrun / "w.sock"), "hello", key=key, peer="demo-desktop3") == "turn"
        calls = _wait_calls(log, 2)
        assert [c["mode"] for c in calls] == ["session-id", "resume"]
        time.sleep(0.15)
        assert notices == []  # succeeded on retry, so no error notice

        # Turn 2: fails with exit 2 -> notifies sender once in plain words
        assert ipc.acp_cell_inject(str(hrun / "w.sock"), "boom", key=key, peer="demo-desktop3") == "turn"
        _wait_calls(log, 3)
        end = time.monotonic() + 3.0
        while time.monotonic() < end and not notices:
            time.sleep(0.05)
        assert len(notices) == 1
        assert notices[0] == ("demo-desktop3", amdx.GROK_TEXT_WORKER_ERROR)
    finally:
        drv.stop()
