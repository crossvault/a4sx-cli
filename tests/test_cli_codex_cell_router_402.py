"""A Codex cell whose mint answers 402 router_needs_paid_workspace said "Turn the router on with
`a4sx profile --set use_router=true`" although use_router was on already. The 402 is its own case: no Claude Code
sign-in to fall back to, no use_router hint, the approved text, and nothing started. A Claude cell keeps its own
sign-in default on the same 402 (the decision of 2026-11-06), a normal router still works, and a launch with
no router at all still gets the old text."""
from __future__ import annotations

import sys

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _empty_xdg, _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import _cell_ns, _mint_route, _mints, _reply, run  # noqa: F401
from tests.test_cli_local_login_cells import local  # noqa: F401
from tests.test_cli_cell_local_default import NO_ROUTER, newuser, _on_own_sign_in  # noqa: F401

PAID_TEXT = ("a4sx: not started: «reviewer» gets model access from a paid workspace you own or manage, and this "
             "account has none. Ask a workspace owner to add you, or pass --upstream <url> with your own key. "
             "Nothing was started.")


@pytest.fixture
def codex(newuser, monkeypatch):
    """A typed `A4SX_EXPERIMENTAL=codex … --harness codex --cell`: codex itself is fine here (its preflight passes)."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "codex")
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_codex_preflight", lambda: "/opt/codex/codex")
    monkeypatch.setattr(amdx, "_CODEX_CELL", [False])
    return newuser


def test_the_text_is_the_approved_one():
    assert amdx.CODEX_TEXT_CELL_NEEDS_PAID_WORKSPACE.format(cell="reviewer") == PAID_TEXT[len("a4sx: "):]


def test_a_codex_cell_on_a_402_says_it_needs_a_paid_workspace_and_starts_nothing(codex, tmp_path, capsys):
    reg = codex
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_cell_ns(tmp_path, reg, harness="codex", mesh_reduced_isolation=True))
    assert str(e.value) == PAID_TEXT
    assert "use_router" not in str(e.value) and "own sign-in" not in str(e.value)
    assert len(_mints(reg)) == 1
    assert not reg.seen.get("ipc") and "argv" not in reg.seen and "proxy" not in reg.seen   # nothing was started
    assert "Claude Code runs on its own sign-in" not in out_of(capsys)


def test_the_old_use_router_text_is_never_shown_for_the_402(codex, tmp_path):
    reg = codex
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_cell_ns(tmp_path, reg, harness="codex", mesh_reduced_isolation=True))
    assert amdx.CODEX_TEXT_NO_LOCAL_LOGIN.format(prog=amdx.PROG) not in str(e.value)


def test_a_claude_cell_on_the_same_402_keeps_its_own_sign_in_default(newuser, tmp_path, capsys):
    reg = newuser
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    _on_own_sign_in(reg)
    assert amdx.CODEX_TEXT_CELL_NEEDS_PAID_WORKSPACE.split("«")[0] not in out_of(capsys)


def test_a_codex_cell_with_a_router_still_mints_and_goes_on(codex, tmp_path, monkeypatch):
    """A working router: the 201 mint is taken and the launch goes on to the cell's ipc-proxy (stopped there)."""
    reg = codex
    _store_cell()
    _mint_route(reg, (201, _reply()))

    class Reached(Exception):
        pass

    def stop(*a, **k):
        raise Reached
    monkeypatch.setattr(amdx, "_launch_local_login", stop)
    monkeypatch.setattr(amdx, "_ipc_preflight", stop)   # the next step of the launch, after the mint
    with pytest.raises(Reached):
        amdx.cmd_launch(_cell_ns(tmp_path, reg, harness="codex", mesh_reduced_isolation=True))
    assert len(_mints(reg)) == 1


# a launch with no router at all (not a 402) keeps the old text: test_cli_codex_launch_2463.py
# test_claude_codes_own_sign_in_is_refused_for_codex_with_the_fix (part of this fix's gate)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
