"""#2318: `a4sx mesh usage [--json]` and the `mesh cells --refresh` footer: where you are against the relay limits."""
from __future__ import annotations

import json
import types

from tests.test_cli_mesh_registry import MESH, amdx, ns, out_of, reg  # noqa: F401

U = {"v": 1, "at": "2026-11-21T20:00:00Z", "plan": "free", "more_on_paid": True, "links": {"open": 13, "limit": 16},
     "bytes_today": {"used": 900 << 20, "limit": 1 << 30}, "day_resets_at": "2026-11-22T00:00:00Z",
     "meshes": {MESH: {"links": {"open": 52, "limit": 64}}}, "cells": {"live": 10},
     "warnings": [{"code": "relay_links_high", "used": 13, "limit": 16, "at_limit": False, "scope": "account"},
                  {"code": "relay_mesh_links_high", "used": 52, "limit": 64, "at_limit": False, "scope": "mesh",
                   "mesh_id": MESH}]}


def test_mesh_usage_says_where_you_are_and_warns(reg, capsys):
    reg.on("GET", "/me/mesh/usage", (200, U))
    assert amdx.cmd_mesh_usage(ns()) == 0
    text = out_of(capsys)
    assert "relay links open now: 13 of 16 (free plan)" in text
    assert "relay traffic today: 900.0 MB of 1.0 GB (resets 2026-11-22T00:00:00Z)" in text
    assert f"«{MESH}»: 52 of 64 relay links open in the mesh" in text and "cells of yours in your meshes: 10" in text
    assert "warning: 13 of your 16 relay links are open" in text and "has 52 of its 64 relay links open" in text


def test_mesh_usage_json_is_the_servers_answer(reg, capsys):
    reg.on("GET", "/me/mesh/usage", (200, U))
    assert amdx.cmd_mesh_usage(ns(json=True)) == 0
    assert json.loads(capsys.readouterr().out) == U


def test_an_older_server_says_so_and_cells_refresh_shows_the_footer(reg, capsys):
    reg.on("GET", "/me/mesh/usage", (404, {"error": {"code": "not_found", "message": "x"}}))
    assert amdx.cmd_mesh_usage(ns()) == 0
    assert "doesn't report relay usage" in out_of(capsys)
    reg.on("GET", "/me/mesh/usage", (200, U))
    assert amdx._mesh_usage_lines(U)[0] == "relay links open now: 13 of 16 (free plan)"


def test_cells_json_never_stops_on_a_sign_in_for_another_server_and_asks_usage_only_with_refresh(reg, monkeypatch,
                                                                                               capsys):
    reg.on("GET", "/me/mesh/usage", (200, U))
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [], "machines": []}))
    assert amdx._mesh_cells_json(types.SimpleNamespace(refresh=False, config=None)) == 0
    assert json.loads(capsys.readouterr().out)["usage"] is None and "/me/mesh/usage" not in reg.paths("GET")
    assert amdx._mesh_cells_json(types.SimpleNamespace(refresh=True, config=None)) == 0
    assert json.loads(capsys.readouterr().out)["usage"] == U
    monkeypatch.setattr(amdx, "_mesh_session", lambda *a, **k: (_ for _ in ()).throw(SystemExit("elsewhere")))
    assert amdx._mesh_usage_fetch() is None


def test_unknown_limits_and_a_paid_plan_say_no_paid_upsell():
    u = {**U, "plan": "unknown", "more_on_paid": False, "links": {"open": 3, "limit": None},
         "bytes_today": {"used": 0, "limit": None}, "warnings": [], "meshes": {}}
    lines = amdx._mesh_usage_lines(u)
    assert lines[0] == "relay links open now: 3 of a limit that can't be read right now (unknown plan)"
    paid = {**U, "plan": "paid", "more_on_paid": False}
    assert not any("a paid plan has more" in x for x in amdx._mesh_usage_lines(paid))
    assert any("a paid plan has more" in x for x in amdx._mesh_usage_lines(U))


def test_mesh_usage_says_the_real_reason(reg, monkeypatch, capsys):
    reg.on("GET", "/me/mesh/usage", (429, {"error": {"code": "rate_limited", "message": "slow down"}}))
    assert amdx.cmd_mesh_usage(ns()) != 0
    assert "doesn't report relay usage" not in out_of(capsys)
    monkeypatch.setattr(amdx, "_mesh_session", lambda *a, **k: (_ for _ in ()).throw(SystemExit("signed in elsewhere")))
    import pytest
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_usage(ns())
    assert str(e.value.code) == "signed in elsewhere"


def test_mesh_cells_refresh_prints_the_usage_footer(reg, capsys):
    reg.on("GET", "/me/mesh/usage", (200, U))
    assert amdx.cmd_mesh_cells(types.SimpleNamespace(json=False, refresh=True)) == 0
    assert "relay links open now: 13 of 16 (free plan)" in capsys.readouterr().out


def test_a_404_for_a_sign_in_that_ended_says_so(reg, capsys):
    reg.on("GET", "/me/mesh/usage", (404, {"error": {"code": "not_found", "message": "x"}}))
    reg.on("GET", "/accounts/me", (401, {"error": {"code": "auth_invalid", "message": "x"}}))
    assert amdx.cmd_mesh_usage(ns()) != 0
    assert "doesn't report relay usage" not in out_of(capsys)


def test_cell01_the_personal_admin_line_names_the_owner_and_relay_lines_show_mesh_names():
    u = {"v": 1, "plan": "personal", "links": {"open": 1, "limit": 8}, "bytes_today": {"used": 0, "limit": 1 << 20},
         "meshes": {"msh_" + "a" * 20: {"links": {"open": 1, "limit": 4}, "name": "their-team"}},
         "cells": {"live": 1},
         "warnings": [{"code": "relay_mesh_links_high", "used": 4, "limit": 4, "mesh_id": "msh_" + "a" * 20}],
         "mesh_plan": {"plan": "personal", "plan_name": "Personal",
                       "admins_per_mesh": {"used": 1, "max": 1, "full": True},
                       "meshes": {"used": 3, "max": 3, "full": True}}}
    lines = amdx._mesh_usage_lines(u)
    assert "  admins in your busiest mesh: 1 of 1 (on the Personal plan the owner is the mesh's one admin)" in lines
    assert any(x.startswith("  meshes you own: 3 of 3 (that is all the Personal plan includes") for x in lines)
    assert any("«their-team»: 1 of 4 relay links" in x for x in lines)
    assert any(x.startswith("warning: «their-team» has 4") for x in lines)
    assert not any("msh_" in x for x in lines)


def test_mesh_names_fall_back_to_the_cells_list_then_the_id():
    """#2380 review nit: without the server's `name` a relay line shows the cells list's name, else the id; a
    warning for a mesh not in `meshes` does the same."""
    known, unknown = "msh_" + "b" * 20, "msh_" + "c" * 20
    u = {"v": 1, "plan": "personal", "links": {"open": 1, "limit": 8}, "bytes_today": {"used": 0, "limit": 1 << 20},
         "meshes": {known: {"links": {"open": 1, "limit": 4}}, unknown: {"links": {"open": 0, "limit": 4}}},
         "cells": {"live": 1},
         "warnings": [{"code": "relay_mesh_links_high", "used": 4, "limit": 4, "mesh_id": "msh_" + "d" * 20}]}
    lines = amdx._mesh_usage_lines(u, {known: "from-cells"})
    assert any("«from-cells»: 1 of 4 relay links" in x for x in lines)
    assert any(f"«{unknown}»: 0 of 4 relay links" in x for x in lines)
    assert any(x.startswith("warning: «msh_" + "d" * 20 + "» has 4") for x in lines)
