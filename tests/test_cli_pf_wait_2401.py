"""Regression tests for #2401: pipe() and arrow menu use pf_wait (no 1024-fd select() limit)."""
from __future__ import annotations

import importlib.util
import io
import os
import pathlib
import resource
import socket
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _raise_fds(min_fd=1050):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < min_fd + 64:
        target = min(hard, min_fd + 128)
        if target < min_fd + 64:
            pytest.skip(f"RLIMIT_NOFILE hard limit too low ({hard})")
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    opened = []
    try:
        while True:
            fd = os.open(os.devnull, os.O_RDONLY)
            opened.append(fd)
            if fd >= min_fd:
                return opened
    except BaseException:
        for fd in opened:
            os.close(fd)
        raise


@pytest.mark.skipif(os.name == "nt", reason="POSIX fd >= 1024")
def test_pipe_works_with_high_fds(monkeypatch):
    ipc = _load("ipc_proxy_2401", ROOT / "cli" / "ipc_proxy.py")
    opened = _raise_fds()
    a, b = socket.socketpair()
    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    try:
        assert r_in >= 1024 and a.fileno() >= 1024
        monkeypatch.setattr(sys, "stdin", io.FileIO(r_in, "r", closefd=False))
        monkeypatch.setattr(sys, "stdout", io.FileIO(w_out, "w", closefd=False))
        os.write(w_in, b"ping")
        os.close(w_in)
        w_in = -1
        # Wait: pipe() returns on EOF from stdin after forwarding b"ping"
        ipc.pipe(a)
        assert b.recv(64) == b"ping"
    finally:
        for fd in (w_in, r_in, w_out, r_out):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        a.close()
        b.close()
        for fd in opened:
            os.close(fd)


@pytest.mark.skipif(os.name == "nt", reason="POSIX fd >= 1024")
def test_amdx_pf_wait_handles_high_fd():
    amdx = _load("amdx_2401", ROOT / "cli" / "amdx.py")
    opened = _raise_fds()
    r_fd, w_fd = os.pipe()
    try:
        assert r_fd >= 1024
        assert amdx.pf_wait([r_fd], timeout=0.03) == ([], [])
        os.write(w_fd, b"[")
        assert amdx.pf_wait([r_fd], timeout=0.03) == ([r_fd], [])
    finally:
        os.close(r_fd)
        os.close(w_fd)
        for fd in opened:
            os.close(fd)
