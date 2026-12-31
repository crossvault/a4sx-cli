"""Since 1.0.8 a4sx sends the last messages for up to 5 s after the harness has ended. A start in that time (a terminal
pane started again) waits for it; one beside a cell that really runs is still refused."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

CLI = Path(__file__).resolve().parents[1] / "cli"
sys.path.insert(0, str(CLI))
import amdx  # noqa: E402

HOLD = """
import sys, time
sys.path.insert(0, sys.argv[1])
import amdx
amdx._ipc_launch_lock({"name": "alpha", "island": "isle"})
print("held", flush=True)
if sys.stdin.readline().strip() == "end":
    amdx._ipc_launch_ending()
    print("ending", flush=True)
    time.sleep(float(sys.argv[2]))
"""


def _holder(for_s):
    p = subprocess.Popen([sys.executable, "-c", HOLD, str(CLI), str(for_s)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "held"
    return p


def test_a_start_waits_for_a_launch_that_ends(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    pre = {"name": "alpha", "island": "isle"}
    p = _holder(amdx.LAUNCH_LOCK_WAIT_S + 1)
    try:
        t0 = time.monotonic()
        with pytest.raises(amdx.ConfigError, match="already running"):
            amdx._ipc_launch_lock(pre)
        assert time.monotonic() - t0 < amdx.LAUNCH_LOCK_WAIT_S + 3
        p.stdin.write("end\n")
        p.stdin.flush()
        assert p.stdout.readline().strip() == "ending"
        t0 = time.monotonic()
        amdx._ipc_launch_lock(pre)
        assert time.monotonic() - t0 >= amdx.LAUNCH_LOCK_WAIT_S - 0.5
        info = json.loads(Path(amdx._ipc_launch_lock_paths("alpha", "isle")[1]).read_text())
        assert info["pid"] == os.getpid() and "ending" not in info
    finally:
        amdx._ipc_launch_unlock("alpha", "isle")
        p.kill()
        p.wait()


@pytest.mark.parametrize("at, ending", [(0, True), (-14, True), (-60, False), (60, False), (None, False), ("x", False)])
def test_an_old_or_wrong_note_doesnt_count(tmp_path, at, ending):
    f = tmp_path / "launch-isle.json"
    f.write_text(json.dumps({"pid": 1, "ending": int(time.time()) + at if isinstance(at, int) else at}))
    assert amdx._ipc_launch_is_ending(str(f)) is ending


NAME = """
import os, sys, time
sys.path.insert(0, sys.argv[1])
import amdx
fd = os.open(sys.argv[2], os.O_RDWR | os.O_CREAT, 0o600)
amdx.pf_lock(fd, blocking=False)
print("held", flush=True)
time.sleep(float(sys.argv[3]))
"""


def test_a_start_waits_for_the_proxy_of_a_killed_launcher(tmp_path, monkeypatch):
    """The launcher's lock is free, but its proxy still sends the last messages and holds the cell's name."""
    monkeypatch.setattr(amdx, "_ipc_registry_dir", lambda island: str(tmp_path))
    path, t0 = tmp_path / "name-alpha.lock", time.monotonic()
    amdx._ipc_wait_for_old_proxy("alpha", "isle")
    assert not path.exists() and time.monotonic() - t0 < 1
    p = subprocess.Popen([sys.executable, "-c", NAME, str(CLI), str(path), "1.5"], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "held"
        t0 = time.monotonic()
        amdx._ipc_wait_for_old_proxy("alpha", "isle")
        assert 1 < time.monotonic() - t0 < 5 and not amdx._ahp_lock_held(str(path))
    finally:
        p.kill()
        p.wait()
    monkeypatch.setattr(amdx, "LAUNCH_ENDING_WAIT_S", 0.5)
    monkeypatch.setattr(amdx, "_ahp_lock_held", lambda path: True)   # one that never ends doesn't stop the start
    amdx._ipc_wait_for_old_proxy("alpha", "isle")
