"""Focused unit tests for W7 Windows/WSL helper parity in cli/amdx.py."""

import io
import shutil
import sys
from unittest.mock import patch

from cli import amdx
_REAL_BROWSER_WSL = amdx._browser_wsl


def _fake_osrelease(text: str):
    def _open(path, *args, **kwargs):
        if path == "/proc/sys/kernel/osrelease":
            return io.StringIO(text)
        raise OSError(f"unexpected open: {path}")

    return _open


def test_browser_wsl_matches_microsoft_and_wsl():
    with patch.object(sys, "platform", "linux"):
        for rel, want in [
            ("5.15.153.1-microsoft-standard-WSL2\n", True),
            ("4.4.0-19041-Microsoft\n", True),
            ("6.6.0-custom-wsl\n", True),
            ("6.8.0-45-generic\n", False),
        ]:
            with patch("builtins.open", _fake_osrelease(rel)):
                assert _REAL_BROWSER_WSL() is want, (rel, want)


def test_no_browser_reason_wsl_requires_wslpath_with_explorer(monkeypatch):
    monkeypatch.delenv("A4SX_NO_BROWSER", raising=False)
    monkeypatch.delenv("AGENT_MDX_NO_BROWSER", raising=False)
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    monkeypatch.delenv("SSH_TTY", raising=False)
    monkeypatch.delenv("SSH_CLIENT", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(amdx, "_browser_wsl", lambda: True)

    # explorer.exe without wslpath cannot open the redirect page -> must report WSL without wslview.
    monkeypatch.setattr(shutil, "which", lambda name: "/mnt/c/Windows/explorer.exe" if name == "explorer.exe" else None)
    assert amdx._no_browser_reason() == "WSL without wslview"

    # explorer.exe + wslpath -> reachable.
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("explorer.exe", "wslpath") else None,
    )
    assert amdx._no_browser_reason() is None

    # wslview alone -> reachable.
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/wslview" if name == "wslview" else None)
    assert amdx._no_browser_reason() is None


def test_mesh_claim_os_matches_microsoft_and_wsl(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(sys, "platform", "linux")
    for rel, want in [
        ("6.18.58.1-microsoft-standard-WSL2\n", "wsl"),
        ("4.4.0-19041-Microsoft\n", "wsl"),
        ("6.6.0-custom-wsl\n", "wsl"),
        ("6.8.0-45-generic\n", "linux"),
    ]:
        with patch("builtins.open", _fake_osrelease(rel)):
            assert amdx._mesh_claim_os() == want, (rel, want)
