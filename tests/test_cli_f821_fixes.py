"""Unit tests for the ruff F821 undefined-name fixes in cli/amdx.py."""

from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cli import amdx  # noqa: E402


def test_doctor_pid_alive_windows_paths(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)

    # Running process: pf_win_proc_start returns creation FILETIME string
    monkeypatch.setattr(amdx, "pf_win_proc_start", lambda pid: "133500000000000000")
    assert amdx._doctor_pid_alive(12345) is True

    # Exited / missing process: ProcessLookupError -> False
    def _gone(pid):
        raise ProcessLookupError(3, f"no process {pid}")

    monkeypatch.setattr(amdx, "pf_win_proc_start", _gone)
    assert amdx._doctor_pid_alive(12345) is False

    # Process exists but GetProcessTimes failed: OSError -> True
    def _oserr(pid):
        raise PermissionError(5, "access denied")

    monkeypatch.setattr(amdx, "pf_win_proc_start", _oserr)
    assert amdx._doctor_pid_alive(12345) is True

    # Non-positive PIDs are never alive
    assert amdx._doctor_pid_alive(0) is False
    assert amdx._doctor_pid_alive(-1) is False


def test_cell_unattended_status_note_reads_cell_last_start_file(monkeypatch, tmp_path):
    assert amdx.CELL_LAST_START_FILE == "cell-last-start.json"
    state_dir = tmp_path / "cell01" / "state"
    state_dir.mkdir(parents=True)

    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda: {"cells": []})
    monkeypatch.setattr(amdx, "_load_config", lambda _: {})
    monkeypatch.setattr(amdx, "_ipc_state_dir", lambda name: str(state_dir))

    ls_file = state_dir / amdx.CELL_LAST_START_FILE
    ls_file.write_text(json.dumps({"mode": "bypassPermissions"}), encoding="utf-8")

    enabled, note = amdx._cell_unattended_status_note("cell01")
    assert enabled is True
    assert "unattended action: enabled" in note

    ls_file.write_text(json.dumps({"mode": "default"}), encoding="utf-8")
    enabled2, note2 = amdx._cell_unattended_status_note("cell01")
    assert enabled2 is False
    assert note2 == ""


def test_doctor_check_clock_naive_date_header(monkeypatch):
    # A Date header without a timezone offset parses to a naive datetime (tzinfo is None),
    # exercising the `datetime.timezone.utc` branch in _doctor_check_clock.
    fixed_dt = datetime.datetime(2026, 12, 26, 10, 0, 0, tzinfo=datetime.timezone.utc)
    monkeypatch.setattr(amdx, "_doctor_now", lambda: fixed_dt.timestamp())

    res_ok = amdx._doctor_check_clock("Sat, 26 Dec 2026 10:00:00")
    assert res_ok["status"] == "ok"

    # Skewed beyond _DOCTOR_CLOCK_SKEW_MAX_S -> fail (not skip from NameError)
    skew = amdx._DOCTOR_CLOCK_SKEW_MAX_S + 30.0
    monkeypatch.setattr(amdx, "_doctor_now", lambda: fixed_dt.timestamp() + skew)
    res_fail = amdx._doctor_check_clock("Sat, 26 Dec 2026 10:00:00")
    assert res_fail["status"] == "fail"
