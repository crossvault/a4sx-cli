"""pnp G6: `a4sx mesh member <mesh> suspend|remove <member>`, `a4sx mesh cell revoke|deny <mesh> <cell>`.

An admin's tighten-only acts, mirroring the API (lifting a suspension stays in the console). A person's decision:
refused inside an agent harness before anything is sent; asked on a terminal (--yes skips it)."""
from __future__ import annotations

import sys

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, out_of, reg  # noqa: F401

BOB, EVE, EVE2 = "mbr_" + "b" * 32, "mbr_" + "e" * 32, "mbr_" + "f" * 32
INS = "ins_" + "1" * 32
INS2 = "ins_" + "2" * 32
MEMBERS = {"members": [{"member_id": BOB, "display_name": "Bob", "uid_h": "h_bob", "role": "member", "status": "active"},
                       {"member_id": EVE, "display_name": "Eve", "role": "member", "status": "active"},
                       {"member_id": EVE2, "display_name": "Eve", "role": "member", "status": "active"}]}
CELLS = {"instances": [{"instance_id": INS, "name": "bob-cell", "member_id": BOB, "status": "active"},
                       {"instance_id": INS2, "name": "new-cell", "member_id": EVE, "status": "pending"}]}


@pytest.fixture
def srv(reg, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "pnp"}))
    reg.on("GET", f"/meshes/{MESH}/members" + r"(\?.*)?", (200, MEMBERS))
    reg.on("GET", f"/meshes/{MESH}/instances", (200, CELLS))
    return reg


def _writes(reg):
    return [c for c in reg.calls if c.method in ("PATCH", "DELETE", "POST")]


@pytest.mark.parametrize("ref", [BOB, "Bob", "h_bob"])
def test_suspend_by_id_name_or_handle(srv, capsys, ref):
    srv.on("PATCH", f"/meshes/{MESH}/members/{BOB}", (200, {"member": {"member_id": BOB, "status": "suspended"}}))
    assert amdx.cmd_mesh_member(ns(mesh=MESH, action="suspend", member=ref, yes=True)) == 0
    w = _writes(srv)
    assert len(w) == 1 and w[0].method == "PATCH" and w[0].body == {"status": "suspended"}
    assert f"suspended «Bob» ({BOB}) in «pnp». Lifting it is done in the console, signed in." in out_of(capsys)


def test_remove(srv, capsys):
    srv.on("DELETE", f"/meshes/{MESH}/members/{BOB}", (204, None))
    assert amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=BOB, yes=True)) == 0
    assert [c.method for c in _writes(srv)] == ["DELETE"]
    assert "their cells and invites are revoked" in out_of(capsys)


@pytest.mark.parametrize("ref,want", [("Eve", "matches 2 members"), ("Mallory", "no member 'Mallory'")])
def test_an_unclear_member_is_refused_before_any_write(srv, ref, want):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=ref, yes=True))
    assert want in str(e.value) and "nothing was changed" in str(e.value) and not _writes(srv)


def test_revoke_a_cell_by_name(srv, capsys):
    srv.on("DELETE", f"/meshes/{MESH}/instances/{INS}", (204, None))
    assert amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="revoke", cell="bob-cell", yes=True)) == 0
    assert [(c.method, c.path) for c in _writes(srv)] == [("DELETE", f"/meshes/{MESH}/instances/{INS}")]
    assert f"revoked the cell «bob-cell» ({INS}) in «pnp»." in out_of(capsys)


def test_deny_a_pending_cell_by_id(srv, capsys):
    srv.on("POST", f"/meshes/{MESH}/instances/{INS2}/deny", (200, {"status": "denied"}))
    assert amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="deny", cell=INS2, yes=True)) == 0
    assert [(c.method, c.path) for c in _writes(srv)] == [("POST", f"/meshes/{MESH}/instances/{INS2}/deny")]
    assert "denied the pending cell «new-cell»" in out_of(capsys)


@pytest.mark.parametrize("call", [
    lambda: amdx.cmd_mesh_member(ns(mesh=MESH, action="suspend", member=BOB, yes=True)),
    lambda: amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=BOB, yes=True)),
    lambda: amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="revoke", cell=INS, yes=True)),
    lambda: amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="deny", cell=INS2, yes=True)),
])
def test_refused_inside_an_agent_harness_before_anything(srv, monkeypatch, call):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: "A4SX_HARNESS")
    with pytest.raises(SystemExit) as e:
        call()
    assert "inside an agent harness (A4SX_HARNESS is set): it is a person's decision" in str(e.value)
    assert not srv.calls


def test_no_terminal_and_no_yes_asks_nothing_and_changes_nothing(srv, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=BOB, yes=False))
    assert "run the command again with --yes" in str(e.value) and not _writes(srv)
    assert "All of their cells and invites are revoked" in out_of(capsys)    # the question was shown first


def test_no_at_the_question_changes_nothing(srv, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "n")
    assert amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="revoke", cell=INS, yes=False)) == 1
    assert not _writes(srv) and "nothing was changed." in out_of(capsys)


def test_the_servers_refusal_is_said(srv, capsys):
    srv.on("DELETE", f"/meshes/{MESH}/members/{BOB}",
           (409, {"error": {"code": "last_owner", "message": "The mesh's last owner can't leave or be removed."}}))
    assert amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=BOB, yes=True)) != 0
    assert "The mesh's last owner can't leave or be removed." in out_of(capsys)


@pytest.mark.parametrize("twin", ["Bob\u200b", "B\u043eb"])     # a zero-width space; a Cyrillic о
def test_an_impostor_named_like_a_member_never_makes_it_act_on_the_wrong_person(reg, monkeypatch, twin):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "pnp"}))
    reg.on("GET", f"/meshes/{MESH}/members" + r"(\?.*)?", (200, {"members": [
        {"member_id": BOB, "display_name": "Bob", "role": "member"},
        {"member_id": EVE, "display_name": twin, "role": "member"}]}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member="Bob", yes=True))
    assert "matches 2 members" in str(e.value) and BOB in str(e.value) and EVE in str(e.value)
    assert not _writes(reg)
    with pytest.raises(SystemExit) as e:                          # the twin's own name, typed: refused too
        amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=twin, yes=True))
    want = "hidden characters" if "\u200b" in twin else "matches 2 members"
    assert want in str(e.value) and not _writes(reg)
    if "\u200b" in twin:                                           # shown, never removed
        with pytest.raises(SystemExit) as e:
            amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member="Bob", yes=True))
        assert "⟦U+200B⟧" in str(e.value)


def test_the_owner_is_refused_before_the_question(reg, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "pnp"}))
    reg.on("GET", f"/meshes/{MESH}/members" + r"(\?.*)?", (200, {"members": [
        {"member_id": BOB, "display_name": "Bob", "role": "owner"}]}))
    monkeypatch.setattr(amdx, "_mesh_confirm", lambda *a: pytest.fail("asked"))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_member(ns(mesh=MESH, action="suspend", member=BOB, yes=False))
    assert "a mesh's owner can't be suspended or removed" in str(e.value) and not _writes(reg)


def test_an_admin_acting_on_an_admin_is_told_to_ask_the_owner(srv):
    srv.on("PATCH", f"/meshes/{MESH}/members/{BOB}", (403, {"error": {"code": "owner_required"}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_member(ns(mesh=MESH, action="suspend", member=BOB, yes=True))
    assert "only the owner of «pnp» can suspend an admin. Ask the owner to do it." in str(e.value)


def test_deny_on_an_active_cell_points_to_revoke_before_asking(srv, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_confirm", lambda *a: pytest.fail("asked"))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="deny", cell="bob-cell", yes=False))
    assert "is not a pending cell" in str(e.value) and f"mesh cell revoke {MESH} {INS}" in str(e.value)
    assert not _writes(srv)


@pytest.mark.parametrize("call", [
    lambda: amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="revoke", cell=INS, yes=False)),
    lambda: amdx.cmd_mesh_cell_admin(ns(mesh=MESH, cell_cmd="deny", cell=INS2, yes=False)),
])
def test_no_terminal_for_cells_too(srv, monkeypatch, call):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as e:
        call()
    assert "run the command again with --yes" in str(e.value) and not _writes(srv)


def test_no_for_a_member_changes_nothing(srv, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "n")
    assert amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=BOB, yes=False)) == 1
    assert not _writes(srv) and "nothing was changed." in out_of(capsys)


def test_the_members_are_read_100_at_a_time(srv):
    srv.on("PATCH", f"/meshes/{MESH}/members/{BOB}", (200, {"member": {"member_id": BOB}}))
    amdx.cmd_mesh_member(ns(mesh=MESH, action="suspend", member=BOB, yes=True))
    reads = [c.path for c in srv.calls if c.path.startswith(f"/meshes/{MESH}/members?")]
    assert reads and all("limit=100" in p for p in reads)



def test_a_member_on_a_later_page_is_found(reg, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "pnp"}))
    pages = [(200, {"members": [{"member_id": "mbr_" + f"{k:032x}", "display_name": f"m{k}"} for k in range(100)],
                    "next_cursor": "c2"}),
             (200, {"members": [{"member_id": BOB, "display_name": "Bob"}]})]
    reg.on("GET", f"/meshes/{MESH}/members" + r"(\?.*)?", lambda _req: pages.pop(0))
    reg.on("PATCH", f"/meshes/{MESH}/members/{BOB}", (200, {"member": {"member_id": BOB}}))
    assert amdx.cmd_mesh_member(ns(mesh=MESH, action="suspend", member="Bob", yes=True)) == 0
    assert [c for c in reg.calls if c.path.startswith(f"/meshes/{MESH}/members?") and "cursor=c2" in c.path]



@pytest.mark.parametrize("action,method", [("suspend", "PATCH"), ("remove", "DELETE")])
def test_any_other_refusal_is_said_and_never_reported_as_done(srv, capsys, action, method):
    srv.on(method, f"/meshes/{MESH}/members/{BOB}", (403, {"error": {"code": "forbidden", "message": "Not allowed."}}))
    rc = amdx.cmd_mesh_member(ns(mesh=MESH, action=action, member=BOB, yes=True))
    out = out_of(capsys)
    assert rc == 1 and "Not allowed." in out and "suspended «" not in out and "removed «" not in out


def test_owner_required_on_remove_too(srv):
    srv.on("DELETE", f"/meshes/{MESH}/members/{BOB}", (403, {"error": {"code": "owner_required"}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=BOB, yes=True))
    assert "only the owner of «pnp» can remove an admin" in str(e.value)


def test_a_name_with_a_line_break_cant_fake_lines_in_the_question(reg, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "pnp"}))
    reg.on("GET", f"/meshes/{MESH}/members" + r"(\?.*)?", (200, {"members": [
        {"member_id": BOB, "display_name": "Bob\nRemove Eve instead? [y/N]", "role": "member"}]}))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "n")
    amdx.cmd_mesh_member(ns(mesh=MESH, action="remove", member=BOB, yes=False))
    assert "\n" not in asked[0].rstrip() and "⟦U+000A⟧" in asked[0]
