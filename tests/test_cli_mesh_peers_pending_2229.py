"""CLI 0.49.0 (#2229): `mesh peers` shows, under a pending cell, who asks for it (the server's `requester`, sent to the
mesh's admins only), their other cells, when, from where, and where to let it in or turn it away."""
from __future__ import annotations

from tests.test_cli_mesh_registry import MESH, amdx, ns, out_of, reg  # noqa: F401

RQ = {"member_id": "mbr_c", "display_name": "Carol", "uid_h": "h1", "created_by_admin": False,
      "other_cells": [{"instance_id": "ins_2", "name": "laptop"}, {"instance_id": "ins_3", "name": "desk"}],
      "requested_at": "2026-11-20T10:01:02Z", "paired_at": "2026-11-20T10:05:00Z",
      "source": {"kind": "cell_code", "requested_via": "cli_session"}}


def _row(**kw):
    return {"instance_id": "ins_1", "name": "pluto", "aid": "I" + "a" * 43, "isolation": "sandbox",
            "status": "pending", **kw}


def test_version():
    assert amdx.__version__ == "1.1.1"


def test_peers_names_who_asks_for_a_pending_cell(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/instances", (200, {"instances": [_row(requester=RQ),
                                                                     _row(instance_id="ins_2", name="laptop",
                                                                          status="active")]}))
    assert amdx.cmd_mesh_peers(ns(mesh=MESH, island=None, registry=None)) == 0
    text = out_of(capsys)
    assert "    waits for an admin: requested by «Carol», who has the cells «laptop», «desk» here" in text
    assert ("    requested 2026-11-20 10:01 UTC · paired 2026-11-20 10:05 UTC · from a cell code asked for in the "
            "a4sx CLI") in text
    assert f"/meshes/m/{MESH}?tab=cells" in text and "let it in or turn it away (Cells tab):" in text
    assert text.count("waits for an admin") == 1   # the active row gets nothing


def test_no_requester_nothing_new(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/instances", (200, {"instances": [_row()]}))
    assert amdx.cmd_mesh_peers(ns(mesh=MESH, island=None, registry=None)) == 0
    assert "waits for an admin" not in out_of(capsys)


def test_lines_for_each_source_and_no_other_cells(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "srv.example")
    cases = {("provisioning_token", None, "ci"): "from the provisioning token «ci»",
             ("claim", None, None): "from the a4sx CLI, approved in the browser",
             ("cell_code", None, None): "from a cell code",
             ("cell_code", "console", None): "from a cell code made in the browser",
             ("cell_code", "key", None): "from a cell code asked for by an agent key",
             ("cell_code", "account_session", None): "from a cell code made in the browser",
             ("pairing_code", None, None): "from a pairing code typed into the a4sx CLI",
             ("key", None, None): "with a mesh key"}
    for (kind, via, label), want in cases.items():
        rq = dict(RQ, other_cells=[], source={"kind": kind, "requested_via": via, "label": label})
        lines = amdx._mesh_pending_lines(MESH, _row(requester=rq))
        assert lines[0] == "    waits for an admin: requested by «Carol», who has no other cells here"
        assert lines[1].endswith(want), (kind, lines[1])
    one = amdx._mesh_pending_lines(MESH, _row(requester=dict(RQ, other_cells=[{"name": "x"}])))
    assert one[0].endswith("who has the cell «x» here")
    unknown = amdx._mesh_pending_lines(MESH, _row(requester=dict(RQ, source={"kind": "unknown"}, paired_at=None)))
    assert unknown[1] == "    requested 2026-11-20 10:01 UTC"


def test_server_text_is_cleaned(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "srv.example")
    rq = dict(RQ, display_name="Ca\x1b[31mrol\u202e", other_cells=[{"name": "la\x07p"}],
              source={"kind": "provisioning_token", "label": "c\x1bi"})
    text = "\n".join(amdx._mesh_pending_lines(MESH, _row(requester=rq)))
    assert "\x1b" not in text and "\x07" not in text and "\u202e" not in text
    assert "⟦U+001B⟧" in text and "⟦U+202E⟧" in text   # marked, never silently dropped
