"""V27-1: cell@mesh shorthand across Python CLI helpers and commands."""

from __future__ import annotations

import json
import types

import pytest

import cli.amdx as amdx


class TestSplitCellAtMesh:
    def test_plain_cell_without_mesh(self):
        assert amdx.split_cell_at_mesh("reviewer", None) == ("reviewer", None)

    def test_plain_cell_with_explicit_mesh(self):
        assert amdx.split_cell_at_mesh("reviewer", "msh_abc123") == ("reviewer", "msh_abc123")

    def test_cell_at_mesh_name(self):
        assert amdx.split_cell_at_mesh("reviewer@team-mesh", None) == ("reviewer", "team-mesh")

    def test_cell_at_mesh_id(self):
        assert amdx.split_cell_at_mesh("reviewer@msh_abc123", None) == ("reviewer", "msh_abc123")

    def test_cell_at_standalone(self):
        assert amdx.split_cell_at_mesh("reviewer@standalone", None) == ("reviewer", "standalone")

    def test_cell_at_mesh_matching_explicit_mesh(self):
        assert amdx.split_cell_at_mesh("reviewer@team-mesh", "team-mesh") == ("reviewer", "team-mesh")

    def test_cell_at_mesh_conflicting_explicit_mesh(self):
        with pytest.raises(SystemExit) as exc:
            amdx.split_cell_at_mesh("reviewer@team-mesh", "other-mesh")
        msg = str(exc.value)
        assert "conflicts with --mesh" in msg
        assert "team-mesh" in msg
        assert "other-mesh" in msg

    def test_malformed_at_forms_left_unsplit(self):
        assert amdx.split_cell_at_mesh("@team-mesh", None) == ("@team-mesh", None)
        assert amdx.split_cell_at_mesh("reviewer@", None) == ("reviewer@", None)
        assert amdx.split_cell_at_mesh("a@b@c", None) == ("a@b@c", None)
        assert amdx.split_cell_at_mesh(None, "msh_abc") == (None, "msh_abc")


class TestMeshCellPickAtMesh:
    @pytest.fixture
    def sample_list(self):
        return {
            "cells": [
                {"name": "reviewer", "mesh_id": "msh_aaa111", "mesh_name": "team-mesh", "instance_id": "ins_1"},
                {"name": "reviewer", "mesh_id": "msh_bbb222", "mesh_name": "ops-mesh", "instance_id": "ins_2"},
                {"name": "reviewer", "mesh_id": None, "mesh_name": None, "instance_id": "ins_3"},
            ]
        }

    def test_pick_by_cell_at_mesh_name(self, sample_list):
        c = amdx._mesh_cell_pick(sample_list, "reviewer@team-mesh", None)
        assert c["instance_id"] == "ins_1"

    def test_pick_by_cell_at_mesh_id(self, sample_list):
        c = amdx._mesh_cell_pick(sample_list, "reviewer@msh_bbb222", None)
        assert c["instance_id"] == "ins_2"

    def test_pick_by_cell_at_standalone(self, sample_list):
        c = amdx._mesh_cell_pick(sample_list, "reviewer@standalone", None)
        assert c["instance_id"] == "ins_3"

    def test_pick_by_cell_at_mesh_matching_flag(self, sample_list):
        c = amdx._mesh_cell_pick(sample_list, "reviewer@msh_aaa111", "msh_aaa111")
        assert c["instance_id"] == "ins_1"

    def test_pick_by_cell_at_mesh_conflicting_flag(self, sample_list):
        with pytest.raises(SystemExit) as exc:
            amdx._mesh_cell_pick(sample_list, "reviewer@team-mesh", "msh_bbb222")
        assert "conflicts with --mesh" in str(exc.value)

    def test_pick_plain_name_and_explicit_mesh_unchanged(self, sample_list):
        c = amdx._mesh_cell_pick(sample_list, "reviewer", "msh_bbb222")
        assert c["instance_id"] == "ins_2"


class TestDeployFindAtMesh:
    def test_deploy_find_accepts_cell_at_mesh_id_and_name(self, tmp_path, monkeypatch):
        cell_dir = tmp_path / "deploy" / "reviewer"
        cell_dir.mkdir(parents=True)
        cell_doc = {"name": "reviewer", "mesh_id": "msh_aaa111", "mesh_name": "team-mesh"}
        (cell_dir / amdx.DEPLOY_CELL_FILE).write_text(json.dumps(cell_doc), encoding="utf-8")

        monkeypatch.setattr(amdx, "_deploy_target", lambda a: {"account": "me"})
        monkeypatch.setattr(amdx, "_deploy_cell_dir", lambda target, name: str(tmp_path / "deploy" / name))

        a1 = types.SimpleNamespace(name="reviewer@team-mesh")
        _target, d1, got1 = amdx._deploy_find(a1)
        assert a1.name == "reviewer"
        assert d1 == str(cell_dir)
        assert got1["mesh_id"] == "msh_aaa111"

        a2 = types.SimpleNamespace(name="reviewer@msh_aaa111")
        _target, _d2, got2 = amdx._deploy_find(a2)
        assert a2.name == "reviewer"
        assert got2["mesh_id"] == "msh_aaa111"

    def test_deploy_find_rejects_mismatched_mesh_suffix(self, tmp_path, monkeypatch):
        cell_dir = tmp_path / "deploy" / "reviewer"
        cell_dir.mkdir(parents=True)
        cell_doc = {"name": "reviewer", "mesh_id": "msh_aaa111", "mesh_name": "team-mesh"}
        (cell_dir / amdx.DEPLOY_CELL_FILE).write_text(json.dumps(cell_doc), encoding="utf-8")

        monkeypatch.setattr(amdx, "_deploy_target", lambda a: {"account": "me"})
        monkeypatch.setattr(amdx, "_deploy_cell_dir", lambda target, name: str(tmp_path / "deploy" / name))

        a = types.SimpleNamespace(name="reviewer@other-mesh")
        with pytest.raises(SystemExit):
            amdx._deploy_find(a)


@pytest.mark.parametrize("typed", ["reviewer@team-mesh", "reviewer@msh_aaa111", "reviewer"])
def test_launch_takes_the_name_of_the_mesh(monkeypatch, typed):
    """`launch --cell NAME@MESHNAME` compared the typed name with the mesh's id at its end and refused every start."""
    cell = {"name": "reviewer", "mesh_id": "msh_aaa111", "mesh_name": "team-mesh", "instance_id": "ins_1"}
    monkeypatch.setattr(amdx, "_load_config", lambda a: {})
    monkeypatch.setattr(amdx, "_mesh_cell_uid_host", lambda cfg: False)
    monkeypatch.setattr(amdx, "_mesh_cell_stored", lambda *a, **k: cell)
    monkeypatch.setattr(amdx, "_cell_start_here", lambda *a, **k: cell)

    class Reached(Exception):
        pass

    class Args(types.SimpleNamespace):
        def __setattr__(self, k, v):
            super().__setattr__(k, v)
            if k == "mesh_cell":
                raise Reached

    with pytest.raises(Reached):
        amdx._launch_cell(Args(cell=typed))
