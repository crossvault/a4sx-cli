"""Focused regression tests for Wave 35 CLI bug fixes."""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cli import amdx, ipc_proxy


def test_price_cents_rejects_non_ascii_digits():
    assert amdx._price_cents({"price_cents": "1250"}) == 1250
    assert amdx._price_cents({"price_cents": "  42  "}) == 42
    # Unicode superscripts previously passed .isdigit() and raised ValueError in int()
    assert amdx._price_cents({"price_cents": "²"}) is None
    assert amdx._price_cents({"price_cents": "¹⁰"}) is None
    # Non-ASCII decimal digits previously parsed to ASCII ints instead of being rejected
    assert amdx._price_cents({"price_cents": "٣٠٠"}) is None


def test_ipc_name_re_rejects_trailing_newline():
    assert amdx.IPC_NAME_RE.match("cell-1_a.b") is not None
    # Trailing newline previously matched due to '$' instead of '\Z'
    assert amdx.IPC_NAME_RE.match("cell-1\n") is None
    assert amdx.IPC_NAME_RE.match("abc\n") is None


def test_cca_target_live_started_at_rejects_non_ascii_digits(monkeypatch):
    # Windows branch
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    assert amdx._cca_target_live_started_at("²") is None
    assert amdx._cca_target_live_started_at("١٣٣٧") is None
    assert amdx._cca_target_live_started_at("133000000000000000") is not None

    # Linux branch
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    assert amdx._cca_target_live_started_at("²") is None
    assert amdx._cca_target_live_started_at("١٣٣٧") is None


def test_mesh_running_cells_rejects_non_ascii_harness_pid(monkeypatch):
    fake_iid = "ins_" + "a" * 16
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **kw: "isl-test")
    monkeypatch.setattr(amdx, "_mesh_registry_dir", lambda island: "/fake/reg")
    monkeypatch.setattr(amdx, "_mesh_secure_dir", lambda d, create=False: True)
    monkeypatch.setattr(amdx.os, "listdir", lambda d: ["c1.json"])
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda p: '{"pid": 1234, "proc_start": "100", "name": "c1"}')

    for bad_hp in ("²", "١٢٣", "12²"):
        monkeypatch.setattr(
            amdx,
            "_proc_facts",
            lambda pid, hp=bad_hp: {
                "start": "100",
                "mine": True,
                "argv": [
                    "python", "ipc_proxy.py",
                    "--mesh-cell", fake_iid,
                    "--harness-pid", hp,
                    "--harness-kind", amdx.CELL_ATTACH_HARNESS,
                ],
            },
        )
        rows = amdx._mesh_running_cells()
        assert len(rows) == 1
        assert rows[0]["harness_pid"] is None

    monkeypatch.setattr(
        amdx,
        "_proc_facts",
        lambda pid: {
            "start": "100",
            "mine": True,
            "argv": [
                "python", "ipc_proxy.py",
                "--mesh-cell", fake_iid,
                "--harness-pid", "4321",
                "--harness-kind", amdx.CELL_ATTACH_HARNESS,
            ],
        },
    )
    rows = amdx._mesh_running_cells()
    assert len(rows) == 1
    assert rows[0]["harness_pid"] == 4321


def test_attach_endpoint_identify_rejects_non_ascii_pid(monkeypatch):
    ep = object.__new__(ipc_proxy.AttachEndpoint)
    ep.dir = "/fake/dir"
    ep.iid = "ins_test"
    monkeypatch.setattr(ipc_proxy, "attach_live", lambda pid, start: True)
    monkeypatch.setattr(ipc_proxy, "attach_resolve", lambda d, pid, start: ("sid-1", {"instance_id": "ins_test"}))

    # Previously raised ValueError on '²:123' and resolved Arabic-Indic digits as a PID
    assert ep.identify("²:123") is None
    assert ep.identify("١٢٣:456") is None
    assert ep.identify("1234:456") == ("sid-1", {"instance_id": "ins_test"})
