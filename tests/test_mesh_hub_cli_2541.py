"""#2541: `a4sx mesh hub <mesh> [--cell NAME...] [--off]` CLI wrapper and approved texts."""
from __future__ import annotations

import json
import pytest

from tests.test_cli_mesh_registry import MESH, amdx, ns, out_of, reg  # noqa: F401

ADMIN_MID = "mbr_" + "1" * 32
MEMBER_MID = "mbr_" + "2" * 32
HUB_ID = "ins_" + "a" * 32
PEER_ID = "ins_" + "b" * 32

POL_BASE = {
    "policy_mode": "grants",
    "preset": "open",
    "version": 3,
    "document": {"grants": [], "deny": [], "groups": {}, "tests": []},
    "cells": [
        {"instance_id": HUB_ID, "name": "guardian", "member_id": ADMIN_MID, "status": "active"},
        {"instance_id": PEER_ID, "name": "worker", "member_id": MEMBER_MID, "status": "active"},
    ],
}

MEMBERS = {
    "members": [
        {"member_id": ADMIN_MID, "role": "owner", "status": "active"},
        {"member_id": MEMBER_MID, "role": "member", "status": "active"},
    ]
}


def test_mesh_hub_help_matches_clau_desktop3_approved_text():
    # the review, 2026-12-25
    assert amdx.MESH_TEXT_HUB_HELP == (
        "Show or change which cells act as this mesh's hub. Only live cells of the owner or an admin can be one."
    )


def test_mesh_hub_show_off_and_on(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "alpha"}))
    reg.on("GET", f"/meshes/{MESH}/policy", (200, POL_BASE))
    assert amdx.cmd_mesh_hub(ns(mesh=MESH, cells=None, off=False, json=False)) == 0
    assert "«alpha»: hub mode is off." in out_of(capsys)

    pol_on = {**POL_BASE, "document": {**POL_BASE["document"], "hub": [f"cell:{HUB_ID}"]}}
    reg.on("GET", f"/meshes/{MESH}/policy", (200, pol_on))
    assert amdx.cmd_mesh_hub(ns(mesh=MESH, cells=None, off=False, json=False)) == 0
    assert "«alpha»: hub mode is on (hub cells: guardian)." in out_of(capsys)

    assert amdx.cmd_mesh_hub(ns(mesh=MESH, cells=None, off=False, json=True)) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["hub_on"] is True
    assert data["hub"] == [f"cell:{HUB_ID}"]


def test_mesh_hub_refuses_both_cell_and_off():
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_hub(ns(mesh=MESH, cells=["guardian"], off=True, json=False))
    assert "Pass either --cell or --off, not both. Nothing was changed." in str(e.value.code)


def test_mesh_hub_refuses_non_admin_cell(reg, monkeypatch):
    monkeypatch.setattr(amdx, "_grants_guard", lambda _name: None)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "alpha"}))
    reg.on("GET", f"/meshes/{MESH}/policy", (200, POL_BASE))
    reg.on("GET", rf"/meshes/{MESH}/members\?limit=100", (200, MEMBERS))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_hub(ns(mesh=MESH, cells=["worker"], off=False, json=False))
    assert "«worker» belongs to a member, not the owner or an admin." in str(e.value.code)


def test_mesh_hub_turn_on_previews_pairs_lost_and_puts(reg, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_grants_guard", lambda _name: None)
    captured = {}

    def fake_put(a, base, token, mid, name, doc, ver, file=None, preset=None):
        captured["doc"] = doc
        captured["preset"] = preset
        return 0

    monkeypatch.setattr(amdx, "_grants_put", fake_put)
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "alpha"}))
    reg.on("GET", f"/meshes/{MESH}/policy", (200, POL_BASE))
    reg.on("GET", rf"/meshes/{MESH}/members\?limit=100", (200, MEMBERS))
    reg.on("POST", f"/meshes/{MESH}/policy/test", (200, {"valid": True, "diff": {"gained": 0, "lost": 3}}))

    assert amdx.cmd_mesh_hub(ns(mesh=MESH, cells=["guardian"], off=False, json=False)) == 0
    out = out_of(capsys)
    assert "3 pairs of cells will no longer be able to message each other directly." in out
    assert "Turning on hub mode sets guardian as the hub (access rules, closed preset)." in out
    assert captured["doc"]["hub"] == [f"cell:{HUB_ID}"]
    assert captured["preset"] == "closed"


def test_mesh_hub_turn_off_removes_hub_and_introductions(reg, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_grants_guard", lambda _name: None)
    captured = {}

    def fake_put(a, base, token, mid, name, doc, ver, file=None, preset=None):
        captured["doc"] = doc
        return 0

    monkeypatch.setattr(amdx, "_grants_put", fake_put)
    pol_on = {
        **POL_BASE,
        "document": {**POL_BASE["document"], "hub": [f"cell:{HUB_ID}"], "introductions": {"days": 14}},
    }
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "alpha"}))
    reg.on("GET", f"/meshes/{MESH}/policy", (200, pol_on))

    assert amdx.cmd_mesh_hub(ns(mesh=MESH, cells=None, off=True, json=False)) == 0
    assert "Turning off hub mode removes the hub setting from this mesh's access rules." in out_of(capsys)
    assert "hub" not in captured["doc"]
    assert "introductions" not in captured["doc"]
