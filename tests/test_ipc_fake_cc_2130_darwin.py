"""Unit tests for tests/ipc_fake_cc_2130.py and tests/ipc_poc_fake_harness.py without /proc (macOS)."""
from __future__ import annotations

import os
import socket
import struct
import subprocess
import sys

import pytest

from tests import ipc_fake_cc_2130, ipc_poc_fake_harness


@pytest.mark.parametrize("mod", [ipc_fake_cc_2130, ipc_poc_fake_harness])
def test_proc_start_darwin_uses_ps_lstart_without_proc(mod, monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        seen["env"] = kw.get("env", {})
        return subprocess.CompletedProcess(cmd, 0, stdout="Thu Dec 25 04:00:00 2026\n", stderr="")

    monkeypatch.setattr(mod.sys, "platform", "darwin")
    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    # Must never attempt to open /proc on macOS.
    real_open = open

    def guard_open(path, *a, **k):
        if str(path).startswith("/proc"):
            raise AssertionError(f"unexpected /proc open on darwin: {path}")
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", guard_open)

    assert mod.proc_start(4242) == "Thu Dec 25 04:00:00 2026"
    assert seen["cmd"] == ["/bin/ps", "-o", "lstart=", "-p", "4242"]
    assert seen["env"]["LC_ALL"] == "C"
    assert seen["env"]["TZ"] == "UTC"


@pytest.mark.parametrize("mod", [ipc_fake_cc_2130, ipc_poc_fake_harness])
def test_proc_start_darwin_raises_on_ps_failure(mod, monkeypatch):
    def fake_run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no such process")

    monkeypatch.setattr(mod.sys, "platform", "darwin")
    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="ps lstart failed"):
        mod.proc_start(999999)


def test_peer_pid_darwin_uses_local_peerpid(monkeypatch):
    calls = []

    class FakeSock:
        def getsockopt(self, level, optname, buflen):
            calls.append((level, optname, buflen))
            return struct.pack("i", 54321)

    monkeypatch.setattr(ipc_fake_cc_2130.sys, "platform", "darwin")
    assert ipc_fake_cc_2130.peer_pid(FakeSock()) == 54321
    assert calls == [(0, 0x002, struct.calcsize("i"))]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc and SO_PEERCRED live check")
def test_linux_proc_start_and_peer_pid_live():
    me = os.getpid()
    stat = open(f"/proc/{me}/stat").read()
    expected = stat[stat.rindex(")") + 2:].split(" ")[19]
    assert ipc_fake_cc_2130.proc_start(me) == expected
    assert ipc_poc_fake_harness.proc_start(me) == expected

    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        assert ipc_fake_cc_2130.peer_pid(a) == me
        assert ipc_fake_cc_2130.peer_pid(b) == me
    finally:
        a.close()
        b.close()
