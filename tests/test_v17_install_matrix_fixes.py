"""Regression tests for V17 install matrix fixes (Python 3.8 compat & rename-notice-day permissions)."""
from __future__ import annotations

import ast
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
AMDX_PY = REPO / "cli" / "amdx.py"
IPC_PROXY_PY = REPO / "cli" / "ipc_proxy.py"


def test_cli_scripts_python38_compatible_no_removeprefix():
    for path in (AMDX_PY, IPC_PROXY_PY):
        src = path.read_text(encoding="utf-8")
        ast.parse(src, filename=str(path), feature_version=(3, 8))
        assert ".removeprefix(" not in src, f"{path.name} uses Python 3.9+ str.removeprefix"
        assert ".removesuffix(" not in src, f"{path.name} uses Python 3.9+ str.removesuffix"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_amdx_rename_notice_day_is_private_0600(tmp_path):
    home = tmp_path / "Müll Ord ner" / "hóme"
    cfg = tmp_path / "Müll Ord ner" / "cönfig"
    state = tmp_path / "Müll Ord ner" / "stäte"
    home.mkdir(parents=True)
    cfg.mkdir(parents=True)
    state.mkdir(parents=True)

    # Invoke cli/amdx.py as `amdx` via a symlink so _rename_notice writes rename-notice-day.
    amdx_link = tmp_path / "amdx"
    amdx_link.symlink_to(AMDX_PY)

    env = {
        **os.environ,
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(cfg),
        "XDG_STATE_HOME": str(state),
        "A4SX_HINTS": "1",
    }
    res = subprocess.run(
        [sys.executable, str(amdx_link), "--version"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr

    # the settings folder is fixed at ~/.config, whatever XDG_CONFIG_HOME says
    assert not (cfg / "a4sx").exists()
    stamp = home / ".config" / "a4sx" / "rename-notice-day"
    assert stamp.is_file(), "expected rename-notice-day to be written"
    mode = stat.S_IMODE(stamp.stat().st_mode)
    assert mode & 0o077 == 0, f"rename-notice-day must be private (0600), got {oct(mode)}"
