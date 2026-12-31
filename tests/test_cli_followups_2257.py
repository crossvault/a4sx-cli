"""CLI 0.57.0 (#2257): `mesh list` / `mesh show` tell an admin how many cells wait for approval; and the #2227 review
follow-ups: the LAST --effort counts, `--set effort` runs after every other --set, and a codex profile's refusal says
what to do instead (harness-default there is a no-op)."""
from __future__ import annotations

import pytest

from tests.test_cli_default_profile_local_login import _pns, plain  # noqa: F401
from tests.test_cli_harness_default_0480 import _put_body, _stored  # noqa: F401
from tests.test_cli_mesh_registry import MESH, amdx, ns, out_of, reg  # noqa: F401


def test_version():
    assert amdx.__version__ == "1.1.2"


@pytest.mark.parametrize("n,want", [(1, "1 cell waits for approval"), (3, "3 cells wait for approval")])
def test_the_list_line_names_the_waiting_cells(n, want):
    line = amdx._mesh_card_line({"mesh_id": MESH, "name": "lab", "role": "owner", "protocol": "p",
                                 "protocol_version": "1", "visibility": "private", "pending_cell_count": n})
    assert line.endswith("  " + want)


@pytest.mark.parametrize("v", [0, None, True, "2", -1])
def test_nothing_waiting_or_not_an_admin_adds_nothing(v):
    line = amdx._mesh_card_line({"mesh_id": MESH, "name": "lab", "pending_cell_count": v})
    assert "approval" not in line


def test_show_prints_the_count(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "lab", "pending_cell_count": 2}))
    assert amdx.cmd_mesh_show(ns(mesh=MESH, json=False)) == 0
    out = out_of(capsys)
    assert "  pending_cell_count: 2" in out and "2 cells wait for approval" in out


@pytest.mark.parametrize("flags,want", [(["--effort", "low", "--effort", "max"], "max"),
                                        (["--effort=high", "--effort", "low"], "low"),
                                        (["--effort", "low", "--effort="], "low")])
def test_the_last_effort_flag_counts(flags, want):
    assert amdx._profile_effort_flag(flags) == want


def test_set_effort_runs_after_a_harness_change_in_the_same_command(plain):
    _stored(plain, {"harness": "claude-code"})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["effort=high", "harness=codex"]))
    assert "harness is codex" in str(e.value)
    assert not [c for c in plain.calls if c[0] == "PUT"]


def test_harness_default_on_a_codex_profile_is_a_no_op(plain):
    _stored(plain, {"harness": "codex"})
    assert amdx.cmd_profile(_pns(set=["effort=harness-default"])) == 0
    assert "CLAUDE_CODE_EFFORT_LEVEL" not in str(_put_body(plain))


def test_the_codex_refusal_names_the_launch_flag(plain):
    _stored(plain, {"harness": "codex"})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["effort=high"]))
    msg = str(e.value)
    assert "nothing was changed" in msg
    assert "`a4sx profile --flag=-c --flag=model_reasoning_effort=<level>` (--flag replaces the profile's flags)" in msg


def test_harness_default_on_a_codex_profile_removes_a_stray_effort(plain):
    _stored(plain, {"harness": "codex", "env": {"CLAUDE_CODE_EFFORT_LEVEL": "high"}})
    assert amdx.cmd_profile(_pns(set=["effort=harness-default"])) == 0
    assert _put_body(plain)["env"] == {}
