"""CLI 0.27.1 (#1888, decision #1889 = B): a reduced-isolation cell says what its agent can read.

Since #1886 a cell's model-only key also reads its workspace's routing table and the provider sign-ins and keys that
table names, in plain text, to whoever holds it. In reduced isolation the agent can read the cell's key, so:

- a --cell launch that keeps no sign-ins warns with MESH_TEXT_CELL_REDUCED_NO_KEEP_WARNING (its "It can't act outside"
  sentence replaced); a plain --mesh launch keeps MESH_TEXT_REDUCED_WARNING unchanged;
- a cell that takes the router in the reduced tier prints MESH_TEXT_CELL_REDUCED_ROUTER once, right after its
  model-access line, naming the workspace; in any other tier it doesn't.
"""
from __future__ import annotations

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, la, out_of, reg, _store_pinned  # noqa: F401
from tests.test_cli_mesh_cell_first import _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import ROUTER, _cell_ns, _mint_route, _reply, run  # noqa: F401

NO_KEEP = ("Reduced isolation for «review-ring»: this host can't sandbox your agent or run the proxy as another user. "
           "Here, your agent can act as any of your sessions in «review-ring» and skip their outgoing checks. It can "
           "read this cell's key, and with it use the cell's model access and read, in plain text, the provider "
           "sign-ins and keys of the workspace the cell is billed to. It can't use any other a4sx sign-in, and every "
           "other session still checks everything it receives. Continue only if you trust the agent on this host.")
ROUTER_LINE = ("a4sx: Reduced isolation: your agent can read this cell's model-only key, and with it the provider "
               "sign-ins and keys that «Acme»'s routing table uses, in plain text. Removing the cell doesn't undo "
               "that; replace them at the provider.")
MODEL_LINE = ("a4sx: --cell: launch profile «Work»: using the a4sx router @ https://router.example with a model-only key "
              "for this cell (usage meters your workspace «Acme»; the key is kept in memory only).")


def test_the_texts_are_exactly_the_ones_for_owner_ok():
    assert amdx.MESH_TEXT_CELL_REDUCED_NO_KEEP_WARNING.format(a="review-ring") == NO_KEEP
    assert "a4sx: " + amdx.MESH_TEXT_CELL_REDUCED_ROUTER.format(w="Acme") == ROUTER_LINE
    # the plain --mesh text is unchanged
    assert "It can't act outside «{a}» or use any other a4sx sign-in" in amdx.MESH_TEXT_REDUCED_WARNING
    assert "can't act outside" not in amdx.MESH_TEXT_CELL_REDUCED_NO_KEEP_WARNING


def test_a_cell_without_kept_sign_ins_gets_the_cell_warning(host):
    _store_cell()
    cell = amdx._mesh_find_cell("reviewer", None)
    sel = amdx._mesh_select_tier(la(mesh_cell=cell, agent_as="reviewer", mesh_reduced_isolation=True), None)
    assert sel["tier"] == "reduced" and sel["ready"] and not sel.get("keep_signins")
    assert sel["reason"] == NO_KEEP


def test_a_plain_mesh_launch_keeps_the_old_warning(host):
    _store_pinned()
    plain = amdx._mesh_select_tier(la(mesh=MESH, mesh_reduced_isolation=True), None)
    assert plain["tier"] == "reduced" and plain["ready"]
    assert plain["reason"] == amdx.MESH_TEXT_REDUCED_WARNING.format(a="review-ring")


def test_the_helper_picks_the_cell_text_only_for_a_cell():
    assert amdx._mesh_reduced_warning("review-ring", {"name": "reviewer"}) == NO_KEEP
    for cell in (None, {}, "reviewer"):
        assert amdx._mesh_reduced_warning("review-ring", cell) == amdx.MESH_TEXT_REDUCED_WARNING.format(a="review-ring")


def test_a_reduced_cell_on_the_router_prints_the_exposure_once_right_after_the_model_access_line(
        run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    lines = out_of(capsys).splitlines()
    assert lines.count(ROUTER_LINE) == 1
    assert lines[lines.index(ROUTER_LINE) - 1] == MODEL_LINE


@pytest.mark.parametrize("tier", [None, "sandbox", "uid"])
def test_no_exposure_line_outside_the_reduced_tier(tier):
    out = amdx._cell_router_line(_reply(), ROUTER, tier)
    assert out == MODEL_LINE and "Reduced isolation" not in out


def test_the_exposure_line_names_the_workspace_without_a_profile_too():
    out = amdx._cell_router_line(_reply(profile=None), ROUTER, "reduced").splitlines()
    assert len(out) == 2 and out[0].startswith("a4sx: --cell: you have no launch profile") and out[1] == ROUTER_LINE


def test_the_cells_start_prints_the_cell_warning_and_a_plain_start_the_old_one(host, tmp_path, capsys):
    import os
    import pathlib
    from tests.test_cli_mesh_cell_first import ipc
    key = _store_cell()
    cell = amdx._mesh_find_cell("reviewer", None)
    path = str(pathlib.Path(ipc.__file__))
    assert amdx._mesh_proxy_supports(path)
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example",
                    "mesh_name": "review-ring", "cell": cell}, "cfg": None, "name": "reviewer", "proxy_path": path}
    _argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    out = out_of(capsys)
    assert f"a4sx: {NO_KEEP}" in out and "can't act outside" not in out
    pinned = _store_pinned()
    pre = {"mesh": {"tier": "reduced", "key": str(pinned), "mesh_id": MESH, "registry": "https://r.example",
                    "mesh_name": "review-ring"}, "cfg": None, "name": "alice"}
    _argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert f"a4sx: {amdx.MESH_TEXT_REDUCED_WARNING.format(a='review-ring')}" in out_of(capsys)
