"""F6 (create/join walkthrough 2026-11-16, #2106): an invite link or secret pasted at the `launch --cell -` cell-code
prompt gets a refusal that says what it is (invite link vs invite secret), why it can't be used there, the fix and the
consequence, and never echoes it."""
from __future__ import annotations

import io
import sys

import pytest

from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _launch, _launch_ns, launcher  # noqa: F401

SECRET = "a4sx_minv_" + "Q" * 22
INVITE_LINKS = [
    f"https://session-exchange.com/meshes/invite#{SECRET}",
    f"\x1b[200~https://session-exchange.com/meshes/invite#{SECRET}\x1b[201~",
    "https://session-exchange.com/meshes/invite#a4sx_minv_cut",
]
INVITE_SECRETS = [
    SECRET,
    f"  {SECRET}  ",
    "a4sx_minv_cut",   # #2106 F6: bare secret cut very short is still recognized as an invite secret
]
WANT_LINK = (f"{amdx.PROG}: that is an invite link, not a cell code. Join the mesh first (open the link, or "
             f"`{amdx.PROG} mesh join -`), then create a cell on the mesh's Cells tab and use its code here. "
             "Nothing was sent or stored.")
WANT_SECRET = (f"{amdx.PROG}: that is an invite secret, not a cell code. Join the mesh first "
               f"(`{amdx.PROG} mesh join -`), then create a cell on the mesh's Cells tab and use its code here. "
               "Nothing was sent or stored.")


def test_cli_version_bumped():
    assert amdx.__version__ == "1.1.1"


@pytest.mark.parametrize("pasted", INVITE_LINKS)
def test_an_invite_link_at_the_cell_code_prompt_is_named_and_never_echoed(monkeypatch, pasted):
    monkeypatch.setattr(sys, "stdin", io.StringIO(pasted + "\n"))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_read_cell_code("-")
    msg = str(e.value.code)
    assert msg == WANT_LINK
    assert "a4sx_minv_" not in msg and "#" not in msg


@pytest.mark.parametrize("pasted", INVITE_SECRETS)
def test_an_invite_secret_at_the_cell_code_prompt_is_named_and_never_echoed(monkeypatch, pasted):
    monkeypatch.setattr(sys, "stdin", io.StringIO(pasted + "\n"))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_read_cell_code("-")
    msg = str(e.value.code)
    assert msg == WANT_SECRET
    assert "a4sx_minv_" not in msg and "#" not in msg


def test_other_wrong_values_keep_the_plain_refusal(monkeypatch):
    for bad in ("a4sx_mcc_short", "hello", "a4sx_mpc_" + "A" * 22):
        monkeypatch.setattr(sys, "stdin", io.StringIO(bad + "\n"))
        with pytest.raises(SystemExit) as e:
            amdx._mesh_read_cell_code("-")
        assert "isn't a cell code" in str(e.value.code) and "invite" not in str(e.value.code)
        assert bad not in str(e.value.code)


def test_the_launch_sends_nothing_and_stores_nothing_for_an_invite(launcher, tmp_path, monkeypatch):
    reg = launcher
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"https://session-exchange.com/meshes/invite#{SECRET}\n"))
    e = _launch(_launch_ns(tmp_path, cell="-"))
    assert str(e) == WANT_LINK and SECRET not in str(e)
    assert reg.calls == []
