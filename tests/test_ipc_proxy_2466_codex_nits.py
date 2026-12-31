"""Regression tests for #2466 (Codex adapter follow-up nits)."""
from __future__ import annotations

import os
import socket
import stat
from pathlib import Path

from cli import ipc_proxy as ipc


def test_codex_socket_path_does_not_normpath_before_resolving_links(tmp_path):
    """N1: `<E>/x/../sock` where `x` is a directory symlink must not collapse `x/..` as text before lstat."""
    os.chmod(tmp_path, 0o700)
    real_sub = tmp_path / "a" / "sub"
    real_sub.mkdir(parents=True)
    os.chmod(tmp_path / "a", 0o700)
    os.chmod(real_sub, 0o700)

    # Create a real unix socket at tmp_path/a/sock (reached by kernel via x/../sock)
    sock_a = tmp_path / "a" / "sock"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.bind(str(sock_a))
        os.chmod(sock_a, 0o600)
        # Symlink tmp_path/x -> tmp_path/a/sub
        link_x = tmp_path / "x"
        link_x.symlink_to(real_sub)
        # Path through symlink: tmp_path/x/../sock -> kernel resolves to tmp_path/a/sock
        via_link = os.path.join(str(tmp_path), "x", "..", "sock")
        got = ipc.codex_socket_path(via_link)
        assert got == os.path.realpath(str(sock_a))
    finally:
        s.close()


def test_mesh_ws_connect_has_two_blank_lines_pep8():
    src = Path(ipc.__file__).read_text(encoding="utf-8")
    assert "\n\n\ndef mesh_ws_connect(" in src
