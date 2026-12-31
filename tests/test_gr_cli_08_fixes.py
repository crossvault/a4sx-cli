"""Tests for cli/amdx.py, repairs of 1.1.1: part 8."""
from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
import types

import pytest

from tests.test_cli_mesh_cell_first import IID, _store_cell  # noqa: F401
from tests.test_cli_mesh_registry import MESH, amdx, host, reg  # noqa: F401


def _pin_ns(**kw):
    return types.SimpleNamespace(name="reviewer", mesh=None, **kw)


@pytest.mark.parametrize("details", ["join", ["join"], 42, True])
def test_mesh_claim_start_non_dict_details_does_not_crash(monkeypatch, details):
    monkeypatch.setattr(
        amdx,
        "_http",
        lambda *a, **kw: (400, {"error": {"code": "bad_field", "message": "bad", "details": details}}),
    )
    monkeypatch.setattr(amdx, "_mesh_server_spec_at_least", lambda *a, **kw: False)
    with pytest.raises(SystemExit):
        amdx._mesh_claim_start("example.com", "alpha", join="a4sx_minv_" + "x" * 22)


def test_mesh_cell_stop_attached_reports_still_running_when_proxy_survives(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "MESH_CELL_STOP_WAIT_S", 0.05)
    monkeypatch.setattr(amdx, "_cell_attach_stop_mark_locked", lambda *a, **kw: None)
    monkeypatch.setattr(amdx, "_mesh_signal_one", lambda *a, **kw: None)
    monkeypatch.setattr(
        amdx,
        "_proc_facts",
        lambda pid: {"start": "12345", "argv": [], "ppid": 1, "mine": True},
    )
    c = {"name": "alpha", "instance_id": "ins_1"}
    t = {"proxy_pid": 4242, "proxy_start": "12345", "harness_kind": "claude-attach"}
    rc = amdx._mesh_cell_stop_attached(c, t)
    cap = capsys.readouterr()
    assert rc == 1
    assert "stopped the ipc-proxy" not in cap.out
    assert "still running" in cap.err and "4242" in cap.err


def test_mesh_cell_stop_attached_all_reports_still_running_when_proxy_survives(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "MESH_CELL_STOP_WAIT_S", 0.05)
    monkeypatch.setattr(amdx, "_cell_attach_stop_mark_locked", lambda *a, **kw: None)
    monkeypatch.setattr(amdx, "_mesh_signal_one", lambda *a, **kw: None)
    monkeypatch.setattr(
        amdx,
        "_proc_facts",
        lambda pid: {"start": "12345", "argv": [], "ppid": 1, "mine": True},
    )
    c = {"name": "alpha", "instance_id": "ins_1"}
    t = {"proxy_pid": 4242, "proxy_start": "12345", "harness_kind": "claude-attach"}
    rc = amdx._mesh_cell_stop_attached_all(c, [t])
    cap = capsys.readouterr()
    assert rc == 1
    assert "stopped the ipc-proxy" not in cap.out
    assert "still running" in cap.err and "4242" in cap.err


def test_cmd_mesh_cell_pin_limit_one_reports_real_limit(reg, monkeypatch):
    _store_cell()
    monkeypatch.setattr(amdx, "_mesh_usage_fetch", lambda: {"links": {"open": 0, "limit": 1}})
    assert amdx.cmd_mesh_cell_pin(_pin_ns(peer="a1"), True) == 0
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_pin(_pin_ns(peer="a2"), True)
    msg = str(e.value.code)
    assert "2 relay links" not in msg
    assert "1 relay link" in msg


def test_cmd_mesh_cell_pin_keeps_concurrent_pin(reg, monkeypatch):
    _store_cell()
    monkeypatch.setattr(amdx, "_mesh_usage_fetch", lambda: {"links": {"open": 0, "limit": 16}})
    assert amdx.cmd_mesh_cell_pin(_pin_ns(peer="a1"), True) == 0
    real_set = amdx._mesh_cells_list_set

    injected = [False]

    def racing_set(update):
        if not injected[0]:
            injected[0] = True
            real_set(lambda lst: lst.setdefault("relay_pins", {}).setdefault(IID, []).append("a2"))
        return real_set(update)

    monkeypatch.setattr(amdx, "_mesh_cells_list_set", racing_set)
    assert amdx.cmd_mesh_cell_pin(_pin_ns(peer="a3"), True) == 0
    assert amdx._cell_relay_pins(IID) == ["a1", "a2", "a3"]


def test_cmd_mesh_cell_pin_enforces_cap_under_concurrent_pin(reg, monkeypatch):
    _store_cell()
    monkeypatch.setattr(amdx, "_mesh_usage_fetch", lambda: {"links": {"open": 0, "limit": 4}})
    assert amdx.cmd_mesh_cell_pin(_pin_ns(peer="a1"), True) == 0
    real_set = amdx._mesh_cells_list_set

    injected = [False]

    def racing_set(update):
        if not injected[0]:
            injected[0] = True
            real_set(lambda lst: lst.setdefault("relay_pins", {}).setdefault(IID, []).append("a2"))
        return real_set(update)

    monkeypatch.setattr(amdx, "_mesh_cells_list_set", racing_set)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_pin(_pin_ns(peer="a3"), True)
    assert "already pins 2 peers" in str(e.value.code)
    assert amdx._cell_relay_pins(IID) == ["a1", "a2"]


def test_mesh_usage_lines_bool_limit_and_non_dict_sections():
    u = {
        "v": 1,
        "links": [],
        "bytes_today": {"used": 10, "limit": True},
        "meshes": [],
        "cells": "bad",
        "warnings": "bad",
        "mesh_plan": {
            "plan_name": "Free",
            "cells": {"used": 2, "max": None, "over": True},
        },
    }
    text = "\n".join(amdx._mesh_usage_lines(u))
    assert "1 B" not in text
    assert amdx.MESH_TEXT_USAGE_UNKNOWN in text
    assert "over the Free plan's 0" not in text


def test_mesh_me_lines_mesh_name_with_placeholder_literal():
    mesh_name = "ops-{cell}-{what}"
    o = {
        "cells": [
            {"instance_id": "ins_1", "name": "alpha", "mesh_id": "msh_1", "mesh_name": mesh_name, "state": "online"}
        ],
        "activity": [
            {"kind": "cell_created", "instance_id": "ins_1", "mesh_id": "msh_1", "mesh_name": mesh_name, "at": 1700000000}
        ],
        "warnings": [
            {"code": "relay_mesh_links_high", "mesh_id": "msh_1", "limit_of": "cells"}
        ],
    }
    text = "\n".join(amdx._mesh_me_lines(o))
    assert f"«{mesh_name}»" in text
    assert "«alpha» was added to «ops-{cell}-{what}»" in text
    assert "Relay links in «ops-{cell}-{what}» are near the limit." in text


def test_mesh_uid_session_closes_fds_and_reaps_child_on_error(monkeypatch, tmp_path):
    # 1. systemd connect error closes both ours and theirs
    created_pairs = []
    real_pair = socket.socketpair

    def track_pair(*a, **kw):
        p = real_pair(*a, **kw)
        created_pairs.append(p)
        return p

    monkeypatch.setattr(socket, "socketpair", track_pair)
    monkeypatch.setattr(amdx, "MESH_UID_SOCKET", str(tmp_path / "missing.sock"))
    with pytest.raises(amdx.ConfigError):
        amdx._mesh_uid_session({"mesh_id": MESH, "uid": {"uid": os.getuid() + 1, "supervisor": "systemd"}}, "alice")
    ours, theirs = created_pairs[-1]
    assert ours.fileno() == -1
    assert theirs.fileno() == -1

    # 2. sudo _mesh_sudo_ok failure closes both ours and theirs
    monkeypatch.setattr(amdx, "_mesh_sudo_ok", lambda problems: (problems.append("no sudo"), False)[1])
    with pytest.raises(amdx.ConfigError):
        amdx._mesh_uid_session({"mesh_id": MESH, "uid": {"uid": os.getuid() + 1, "supervisor": "sudo"}}, "alice")
    ours, theirs = created_pairs[-1]
    assert ours.fileno() == -1
    assert theirs.fileno() == -1

    # 3. sudo refusal terminates and reaps child
    events = []

    class FakeChild:
        def poll(self):
            return None

        def terminate(self):
            events.append("terminate")

        def wait(self, timeout=None):
            events.append("wait")
            return -15

        def kill(self):
            events.append("kill")

    class FakeSock:
        def __init__(self, reply: bytes):
            self._reply = reply
            self._sent = False
            self.closed = False

        def fileno(self):
            return -1 if self.closed else 99

        def settimeout(self, _):
            pass

        def sendall(self, _):
            pass

        def recv(self, _):
            if self._sent:
                return b""
            self._sent = True
            return self._reply

        def close(self):
            self.closed = True

    def make_pair_refused(*a, **kw):
        o = FakeSock(json.dumps({"ok": False, "reason": "denied"}).encode() + b"\n")
        t = FakeSock(b"")
        return o, t

    monkeypatch.setattr(socket, "socketpair", make_pair_refused)
    monkeypatch.setattr(amdx, "_mesh_sudo_ok", lambda problems: True)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: FakeChild())
    with pytest.raises(amdx.ConfigError):
        amdx._mesh_uid_session({"mesh_id": MESH, "uid": {"uid": os.getuid() + 1, "supervisor": "sudo"}}, "alice")
    assert events == ["terminate", "wait"]

    # 4. sudo wrong pid uid terminates and reaps child
    events.clear()

    def make_pair_wrong_uid(*a, **kw):
        o = FakeSock(json.dumps({"ok": True, "tier": "uid", "pid": 99999}).encode() + b"\n")
        t = FakeSock(b"")
        return o, t

    monkeypatch.setattr(socket, "socketpair", make_pair_wrong_uid)
    monkeypatch.setattr(amdx, "_mesh_proc_uid", lambda pid: 0)
    with pytest.raises(amdx.ConfigError):
        amdx._mesh_uid_session({"mesh_id": MESH, "uid": {"uid": os.getuid() + 1, "supervisor": "sudo"}}, "alice")
    assert events == ["terminate", "wait"]
