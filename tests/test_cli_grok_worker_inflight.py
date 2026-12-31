"""Tests for Grok worker interrupted-turn sender notice (worker-inflight.json)."""
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))
import amdx  # noqa: E402
import ipc_proxy as ipc  # noqa: E402


def _make_fake_grok(path: Path, log: Path, sleep_s: float = 0.0) -> Path:
    body = (
        "import json, sys, time\n"
        "argv = sys.argv[1:]\n"
        "pf = argv[argv.index('--prompt-file') + 1]\n"
        "txt = open(pf, 'r', encoding='utf-8').read()\n"
        f"with open({str(log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps({'text': txt}) + chr(10))\n"
        "    f.flush()\n"
        f"if {sleep_s!r} > 0:\n"
        f"    time.sleep({sleep_s!r})\n"
    )
    if sys.platform == "win32":
        path.with_suffix(".py").write_text(body, encoding="utf-8")
        cmd = path.with_suffix(".cmd")
        cmd.write_text(f'@echo off\r\n"{sys.executable}" "%~dpn0.py" %*\r\nexit /b %ERRORLEVEL%\r\n',
                       encoding="utf-8")
        return cmd
    path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
    path.chmod(0o700)
    return path


def _wait_lines(path: Path, n: int, timeout: float = 4.0) -> list[dict]:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if path.exists():
            lines = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
            if len(lines) >= n:
                return lines
        time.sleep(0.05)
    raise AssertionError(f"expected {n} log entries in {path}")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Unix socket worker test")
def test_graceful_stop_mid_turn_leaves_inflight_and_notifies_once_on_restart(tmp_path):
    log = tmp_path / "calls.jsonl"
    slow_exe = _make_fake_grok(tmp_path / "slow-grok", log, sleep_s=10.0)
    fast_exe = _make_fake_grok(tmp_path / "fast-grok", log, sleep_s=0.0)
    ghome, hrun, work = tmp_path / "gh", tmp_path / "hr", tmp_path / "w"
    for d in (ghome, hrun, work):
        d.mkdir(mode=0o700)
    auth = tmp_path / "auth.json"
    auth.write_text("{}", encoding="utf-8")
    sock, key_file = str(hrun / "w.sock"), str(hrun / "w.key")

    # 1. Start turn from peer "demo-desktop3", stop gracefully mid-turn
    drv1 = amdx._GrokWorkerDriver(
        grok_bin=str(slow_exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="grok-one",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
    )
    drv1.start()
    try:
        key = ipc.acp_read_key(key_file)
        assert ipc.acp_cell_inject(sock, "long task", key=key, peer="demo-desktop3") == "turn"
        _wait_lines(log, 1)
    finally:
        drv1.stop()

    # worker-inflight.json must remain on disk (0600, peer only, NO message body)
    inf = ghome / amdx.GROK_WORKER_INFLIGHT_FILE
    assert inf.exists()
    assert stat.S_IMODE(inf.stat().st_mode) == 0o600
    doc = json.loads(inf.read_text(encoding="utf-8"))
    assert doc["peer"] == "demo-desktop3"
    assert "long task" not in inf.read_text(encoding="utf-8")

    # 2. Restart: if send fails, worker still starts and file stays
    attempts = []
    attempted = threading.Event()

    def _fail_notify(peer, msg):
        attempts.append((peer, msg))
        attempted.set()
        return False

    drv2 = amdx._GrokWorkerDriver(
        grok_bin=str(fast_exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="grok-one",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
        notify_fn=_fail_notify,
        notify_timeout_s=0.3,
    )
    drv2.start()
    try:
        assert attempted.wait(5.0)
        assert len(attempts) >= 1
        assert inf.exists()  # not removed when outbox send failed
    finally:
        drv2.stop()

    # 3. Next restart: send succeeds -> exact notice sent once, file removed, interrupted turn NOT re-run
    sent = []
    drv3 = amdx._GrokWorkerDriver(
        grok_bin=str(fast_exe), grok_home=str(ghome), grok_auth=str(auth), cwd=str(work),
        sock_path=sock, key_path=key_file, always_approve=False, cell_name="grok-one",
        child_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GROK_HOME": str(ghome)},
        notify_fn=lambda peer, msg: (sent.append((peer, msg)), True)[1],
        notify_timeout_s=2.0,
    )
    drv3.start()
    try:
        end = time.monotonic() + 2.0
        while time.monotonic() < end and inf.exists():
            time.sleep(0.05)
        assert not inf.exists()
        assert sent == [("demo-desktop3", amdx.GROK_TEXT_WORKER_INTERRUPTED)]
        # Interrupted turn was NOT re-run
        assert len(_wait_lines(log, 1)) == 1
        # Clean turn completes and removes worker-inflight.json immediately
        key3 = ipc.acp_read_key(key_file)
        assert ipc.acp_cell_inject(sock, "fresh task", key=key3, peer="demo-desktop3") == "turn"
        _wait_lines(log, 2)
        end = time.monotonic() + 2.0
        while time.monotonic() < end and inf.exists():
            time.sleep(0.05)
        assert not inf.exists()
    finally:
        drv3.stop()
