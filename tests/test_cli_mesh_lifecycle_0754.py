"""`a4sx mesh archive | restore | transfer` (deleting a mesh stays in the browser)."""
from __future__ import annotations

import pytest

from tests.test_cli_mesh_registry import CARD, MESH, amdx, ns, out_of, reg  # noqa: F401

BOB = "mbr_" + "b" * 32


def test_archive_asks_unless_yes_and_says_how_to_restore(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    reg.on("POST", f"/meshes/{MESH}/archive", (200, {**CARD, "status": "archived"}))
    assert amdx.cmd_mesh_archive(ns(mesh=MESH, yes=True)) == 0
    assert reg.paths("POST") == [f"/meshes/{MESH}/archive"]
    out = out_of(capsys)
    assert "archived «review-ring»" in out and "mesh restore review-ring" in out


def test_restore_hands_over_to_the_browser_and_says_a_plan_refusal(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/restore", reg.needs_signin())
    assert amdx.cmd_mesh_restore(ns(mesh=MESH)) == amdx.MESH_EXIT_NEEDS_BROWSER
    reg.on("POST", f"/meshes/{MESH}/restore", (403, {"error": {"code": "mesh_limit_restore",
                                                               "message": "This mesh's owner already owns 3 active meshes."}}))
    assert amdx.cmd_mesh_restore(ns(mesh=MESH)) != 0
    assert "already owns 3 active meshes" in out_of(capsys)


def test_transfer_finds_the_member_by_name_and_goes_to_the_confirm_page(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/members.*", (200, {"members": [
        {"member_id": BOB, "display_name": "bob", "role": "member", "status": "active"},
        {"member_id": "mbr_" + "c" * 32, "display_name": "carol", "role": "admin", "status": "active"},
        {"member_id": "mbr_" + "d" * 32, "display_name": "carol", "role": "member", "status": "active"}]}))
    reg.on("POST", f"/meshes/{MESH}/transfer", reg.needs_signin())
    assert amdx.cmd_mesh_transfer(ns(mesh=MESH, to="bob")) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.calls[-1].body == {"to_member_id": BOB}
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_transfer(ns(mesh=MESH, to="carol"))
    assert "several members" in str(e.value)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_transfer(ns(mesh=MESH, to="nobody"))
    assert "no active member" in str(e.value)
    assert amdx.cmd_mesh_transfer(ns(mesh=MESH, to=BOB)) == amdx.MESH_EXIT_NEEDS_BROWSER   # an id: no lookup
