"""The strict review (0.59.188): its three scenarios, adopted, and the plugin refresh's budget.

- B1: a watch of this claude process runs while the cell's mesh still connects: N2, never a second Monitor;
- S1: a second proxy of the cell exits with its own code (CELL_ATTACH_ALREADY_EXIT), read from the spawn's own handle
  also on Windows (no waitpid there): the start goes on waiting, never PROXY_FAILED; any other code is a failure;
- S2: an earlier run's mesh-off reason is gone once a later start came up (the reviewer's log, as written);
- S3: the refresh inside `cell attach` has ONE budget for all `claude plugin` steps, and doesn't run `claude` again
  when the record says it's registered for these very paths.
"""
from __future__ import annotations

import os
import stat
import sys
import time
import types

import pytest

from tests.test_cc_attach_cli import cca, _attach, IID, _store_cell, MESH  # noqa: F401
from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401
from tests.test_cc_attach_streamline import _status
from tests.test_cc_attach_mac_items import state  # noqa: F401


def test_n2_while_the_mesh_is_still_connecting(cca, capsys, monkeypatch):
    """A watch of this claude process runs, the proxy is live but not registered yet (registry slow/offline)."""
    _store_cell("reviewer", iid=IID)
    _status(monkeypatch, cca, (200, {"watching": True, "watch_origin": "plugin", "mesh": "connecting"}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["proxy"] == "starting"
    assert "day0_watch_command" not in doc, doc
    assert doc["next"] == amdx.CCA_TEXT_NEXT_DONE, doc


@pytest.mark.parametrize("code,want", [(17, None), (1, 1)])
def test_windows_a_second_proxys_own_exit_code_is_not_a_failure(monkeypatch, code, want):
    """Adopted with the fix's shape: the exit code comes from the spawn's handle (Windows can't waitpid it)."""
    assert amdx.CELL_ATTACH_ALREADY_EXIT == 17
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: None)   # gone, as the second proxy is at once
    monkeypatch.setattr(amdx, "CELL_ATTACH_START_WAIT_S", 0.3)
    monkeypatch.setitem(amdx._CCA_SPAWNED, 424242, types.SimpleNamespace(poll=lambda: code))
    assert amdx._cell_attach_wait_start(IID, 424242) == want


def test_windows_without_a_handle_a_vanished_proxy_is_unknown(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: None)
    assert amdx._cell_attach_wait_start(IID, 424243) == "?"


def test_diagnose_forgets_an_old_runs_reason_after_a_healthy_restart(state):
    """Run 1 (the Mac, before the fix) logged the reason; run 2 came up on the first try (no retry line)."""
    (state / "proxy.log").write_text(
        "ipc-proxy: mesh: internal: ValueError: Unsupported protocol version 0x304; mesh mode is off (local peers "
        "keep working)\n"
        '{"t": 1, "proxy": "p2", "ev": "start"}\n'
        '{"t": 2, "proxy": "p2", "ev": "mesh_up", "mesh": "msh_x"}\n')
    assert amdx._cell_diag_mesh_off("erin") is None


# ---- S3: the plugin refresh's budget -----------------------------------------------------------------------------------
def _slow_claude(tmp_path, secs):
    """A stand-in `claude` (never the real one): it sleeps, then says nothing."""
    p = tmp_path / "claude"
    p.write_text(f"#!{sys.executable}\nimport time\ntime.sleep({secs})\n")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


def test_one_budget_for_all_registration_steps(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_claude_resolve", lambda x: (_slow_claude(tmp_path, 5), None))
    t0 = time.monotonic()
    ok, why = amdx._cc_plugin_register(str(tmp_path / "m"), True, budget=1.0)
    assert not ok and time.monotonic() - t0 < 3.0 and "took longer than 1 s" in why


def test_attach_never_reregisters_for_the_same_paths_and_files(cca, capsys, monkeypatch):
    import json as _json
    _store_cell("reviewer", iid=IID)
    _attach(capsys, agent_as="reviewer")
    assert len(cca.registered) == 1
    m = cca.reg.home / "state" / "a4sx" / "claude-code-plugin"
    skill = m / "a4sx-mesh" / "skills" / "a4sx-mesh" / "SKILL.md"
    skill.write_text("changed")              # a file changed on disk; what a4sx renders is what it registered: no `claude`
    assert amdx._cc_plugin_status() == "stale"
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["plugin"] == "installed" and len(cca.registered) == 1 and skill.read_text() != "changed"
    # re-review: a NEW plugin (another version, other files) than the registered one is registered again
    rec_p = m / "a4sx-install.json"
    rec = _json.loads(rec_p.read_text())
    rec["version"], rec["sha256"]["a4sx-mesh/skills/a4sx-mesh/SKILL.md"] = "0.59.187", "0" * 64
    rec_p.write_text(_json.dumps(rec))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and len(cca.registered) == 2 and cca.registered[1][1] is True


def test_attach_passes_its_budget(cca, capsys, monkeypatch):
    got = []
    monkeypatch.setattr(amdx, "_cc_plugin_register", lambda m, reinstall, budget=None: got.append(budget) or (True, None))
    _store_cell("reviewer", iid=IID)
    _attach(capsys, agent_as="reviewer")
    assert got == [amdx.CELL_ATTACH_PLUGIN_BUDGET_S] and amdx.CELL_ATTACH_PLUGIN_BUDGET_S <= 15.0
    assert os.environ.get("CLAUDE_CONFIG_DIR")                  # the cca fixture's temp config dir, never the host's
