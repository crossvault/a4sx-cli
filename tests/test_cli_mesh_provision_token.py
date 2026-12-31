"""CLI 0.45.0: `a4sx launch --cell - --provision-token-file <file> --mesh <mesh> --as <name>` (cell provisioning
tokens, specs/mesh-registry/v0.9 §29).

The token comes from a 0600 file of the user outside the start folder (or the file named by
A4SX_PROVISION_TOKEN_FILE, which is taken out of the environment before the session starts); it is sent once, as a
Bearer header, to the configured server only; the answer's code is redeemed in the same step; the token never
reaches the output, argv, a stored file or the session's environment. A token typed on the command line is masked
before argparse sees it and refused.
"""
from __future__ import annotations

import os
import stat

import pytest

from tests.test_cli_mesh_cell_first import (CODE, IID, REDEEM, _empty_xdg, _everything_written, _launch,  # noqa: F401
                                            _launch_ns, _no_argv_codes, _redeem_ok, launcher)
from tests.test_cli_mesh_registry import MESH, _run, amdx, host, out_of, reg  # noqa: F401

TOKEN = "a4sx_mpt_" + "ab" * 16 + "_" + "Zq9-_x" * 7 + "K"
assert amdx.MESH_PROVISION_TOKEN_RE.fullmatch(TOKEN)
PROVISION = "/meshes/cells/provision"


def _token_file(tmp_path, mode=0o600, content=TOKEN + "\n"):
    d = tmp_path / "secrets"
    d.mkdir(exist_ok=True)
    f = d / "lane.token"
    f.write_text(content)
    os.chmod(f, mode)
    return f


def _provisioned(**over):
    r = {"instance_id": IID, "name": "test-1", "mesh_id": MESH, "mesh_name": "review-ring", "code": CODE,
         "expires_at": "2026-11-20T00:15:00Z", "provisioned_by": {"token_id": "mpt_" + "ab" * 16, "label": "lane"},
         "cells_left": 4, "pending": False}
    r.update(over)
    return 201, r


def _ready(reg):
    reg.on("POST", PROVISION, _provisioned())
    reg.on("POST", REDEEM, _redeem_ok(name="test-1"))
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))


def test_the_token_creates_the_cell_and_its_code_is_redeemed_in_one_step(launcher, tmp_path, capsys, monkeypatch):
    reg = launcher
    _ready(reg)
    f = _token_file(tmp_path)
    a = _launch_ns(tmp_path, cell="-", mesh="review-ring", agent_as="test-1", provision_token_file=str(f))
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    prov = [c for c in reg.calls if c.path == PROVISION]
    assert len(prov) == 1 and prov[0].auth == f"Bearer {TOKEN}" and prov[0].body == {"mesh": "review-ring",
                                                                                      "name": "test-1"}
    red = [c for c in reg.calls if c.path == REDEEM]
    assert len(red) == 1 and red[0].auth is None and red[0].body["code"] == CODE
    assert all(c.auth != f"Bearer {TOKEN}" for c in reg.calls if c.path != PROVISION)   # sent once, nowhere else
    assert (a.mesh, a.agent_as) == (MESH, "test-1")
    out = out_of(capsys)
    assert TOKEN not in out and CODE not in out
    assert "created the cell «test-1» in «review-ring» with the provisioning token «lane» (4 more cells on it)" in out
    assert TOKEN not in _everything_written(reg).replace(f.read_text(), "")
    assert amdx.MESH_PROVISION_ENV not in os.environ


def test_the_env_var_names_the_file_and_is_taken_out_of_the_environment(launcher, tmp_path, monkeypatch):
    reg = launcher
    _ready(reg)
    f = _token_file(tmp_path)
    monkeypatch.setenv(amdx.MESH_PROVISION_ENV, str(f))
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1")
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    assert [c.auth for c in reg.calls if c.path == PROVISION] == [f"Bearer {TOKEN}"]
    assert amdx.MESH_PROVISION_ENV not in os.environ          # the session started next never inherits it


def test_a_pending_cell_is_said(launcher, tmp_path, capsys):
    reg = launcher
    _ready(reg)
    reg.on("POST", PROVISION, _provisioned(pending=True))
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", provision_token_file=str(_token_file(tmp_path)))
    _launch(a)
    out = out_of(capsys)   # review #2833 S2: a guess about its first start, and the not-started line on the way out
    assert "approves new cells, so once this one starts, it waits for an admin" in out
    assert "is stored on this computer but was not started" in out


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660])
def test_a_file_others_can_read_is_refused_before_anything_is_sent(launcher, tmp_path, mode):
    reg = launcher
    f = _token_file(tmp_path, mode=mode)
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", provision_token_file=str(f))
    e = _launch(a)
    assert "can be read by other users of this computer" in str(e) and "chmod 600" in str(e)
    assert TOKEN not in str(e) and not [c for c in reg.calls if c.path == PROVISION]


def test_a_file_inside_the_start_folder_is_refused(launcher, tmp_path, monkeypatch):
    reg = launcher
    f = _token_file(tmp_path)
    monkeypatch.chdir(tmp_path)
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", provision_token_file=str(f))
    e = _launch(a)
    assert "where the agent you start here could read it" in str(e)
    assert not [c for c in reg.calls if c.path == PROVISION]


@pytest.mark.parametrize("content", ["", "a4sx_mpt_short\n", TOKEN + " extra\n", TOKEN + "\n" + TOKEN + "\n",
                                     "x" * 2000])
def test_a_file_that_holds_no_token_is_refused_without_echoing_it(launcher, tmp_path, content):
    reg = launcher
    f = _token_file(tmp_path, content=content)
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", provision_token_file=str(f))
    e = _launch(a)
    assert "doesn't hold a provisioning token" in str(e) and TOKEN not in str(e)
    assert not [c for c in reg.calls if c.path == PROVISION]


def test_a_missing_file_is_refused(launcher, tmp_path):
    reg = launcher
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", provision_token_file=str(tmp_path / "nope"))
    e = _launch(a)
    assert "can't read the provisioning token file" in str(e)
    assert not [c for c in reg.calls if c.path == PROVISION]


@pytest.mark.parametrize("kw", [dict(mesh=None, agent_as="test-1"), dict(mesh=MESH, agent_as=None),
                                dict(mesh="Bad Name", agent_as="test-1"), dict(mesh=MESH, agent_as="Bad_Name")])
def test_it_needs_a_mesh_and_a_name(launcher, tmp_path, kw):
    a = _launch_ns(tmp_path, cell="-", provision_token_file=str(_token_file(tmp_path)), **kw)
    e = _launch(a)
    assert "--provision-token-file needs --mesh <mesh name or id> and --as <new cell name>" in str(e)


def test_a_stored_cell_by_name_ignores_the_token_and_never_reads_it(launcher, tmp_path, monkeypatch):
    """A resume line or a restore keeps the flag; starting the stored cell by name never reads or sends the token."""
    reg = launcher
    read = []
    monkeypatch.setattr(amdx, "_read_provision_token", lambda p: read.append(p) or TOKEN)
    a = _launch_ns(tmp_path, cell="reviewer", mesh=MESH, agent_as="reviewer",
                   provision_token_file=str(_token_file(tmp_path)))
    e = _launch(a)
    assert "use it with `--cell -`" not in str(e) and not read
    assert not [c for c in reg.calls if c.path == PROVISION]


def test_a_hard_linked_token_file_is_refused(launcher, tmp_path):
    reg = launcher
    f = _token_file(tmp_path)
    os.link(f, tmp_path / "secrets" / "copy")
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", provision_token_file=str(f))
    assert "more than one name" in str(_launch(a))
    assert not [c for c in reg.calls if c.path == PROVISION]


def test_the_variable_alone_never_blocks_a_claim_or_a_stored_cell(launcher, tmp_path, monkeypatch):
    """An agent host started from a shell that exports the variable: "New cell…" (a claim) goes on as without it."""
    read = []
    monkeypatch.setattr(amdx, "_read_provision_token", lambda p: read.append(p) or TOKEN)
    monkeypatch.setattr(amdx, "_mesh_cell_claim", lambda *a, **k: (_ for _ in ()).throw(SystemExit("claim-started")))
    monkeypatch.setenv(amdx.MESH_PROVISION_ENV, str(_token_file(tmp_path)))
    a = _launch_ns(tmp_path, cell=None, new_cell=True, agent_as="test-1")
    e = _launch(a)
    assert str(e) == "claim-started" and not read and amdx.MESH_PROVISION_ENV not in os.environ


def test_the_variable_alone_is_ignored_for_bare_cell(launcher, tmp_path, monkeypatch):
    """#2221: A4SX_PROVISION_TOKEN_FILE alone with bare `--cell` (stored cell) is ignored, never read, and dropped."""
    reg = launcher
    read = []
    monkeypatch.setattr(amdx, "_read_provision_token", lambda p: read.append(p) or TOKEN)
    monkeypatch.setenv(amdx.MESH_PROVISION_ENV, str(_token_file(tmp_path)))
    a = _launch_ns(tmp_path, cell="")
    _launch(a)
    assert not read
    assert not [c for c in reg.calls if c.path == PROVISION]
    assert amdx.MESH_PROVISION_ENV not in os.environ


def test_the_variable_alone_is_ignored_for_masked_cell_code(launcher, tmp_path, monkeypatch):
    """#2221: A4SX_PROVISION_TOKEN_FILE alone with `--cell <cell code>` is ignored, never read, and dropped."""
    reg = launcher
    read = []
    monkeypatch.setattr(amdx, "_read_provision_token", lambda p: read.append(p) or TOKEN)
    monkeypatch.setenv(amdx.MESH_PROVISION_ENV, str(_token_file(tmp_path)))
    a = _launch_ns(tmp_path, cell="a4sx_mcc_" + "a" * 32)
    _launch(a)
    assert not read
    assert not [c for c in reg.calls if c.path == PROVISION]
    assert amdx.MESH_PROVISION_ENV not in os.environ


def test_with_new_cell_the_token_is_refused(launcher, tmp_path):
    a = _launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH, agent_as="test-1",
                   provision_token_file=str(_token_file(tmp_path)))
    assert "use it with `--cell -`" in str(_launch(a))


def test_a_refusal_is_explained_and_nothing_is_stored(launcher, tmp_path, capsys):
    reg = launcher
    # a server that (wrongly) echoed the token in its message: the CLI never prints it
    reg.on("POST", PROVISION, (401, {"error": {"code": "provisioning_token_revoked",
                                               "message": f"This provisioning token was revoked ({TOKEN})."}}))
    a = _launch_ns(tmp_path, cell="-", mesh=MESH, agent_as="test-1", provision_token_file=str(_token_file(tmp_path)))
    e = _launch(a)
    out = out_of(capsys) + str(e)
    assert "provisioning_token_revoked" in out and TOKEN not in out and "nothing was stored" in out
    assert not [c for c in reg.calls if c.path == REDEEM]


@pytest.mark.parametrize("argv", [["launch", "--cell", TOKEN], ["launch", "--cell", "-", "--as", TOKEN],
                                  ["launch", f"--provision-token-file={TOKEN}"], ["mesh", "list", TOKEN]])
def test_a_token_on_the_command_line_is_refused_and_never_echoed(tmp_path, argv):
    home = tmp_path / "h"
    home.mkdir()
    r = _run(home, *argv)
    assert r.returncode != 0
    assert "that is a provisioning token. It never goes on a command line" in r.stderr
    assert TOKEN not in r.stdout + r.stderr and TOKEN[9:] not in r.stdout + r.stderr


def test_without_a_cell_the_flag_is_refused_and_the_variable_dropped(launcher, tmp_path, monkeypatch):
    monkeypatch.setenv(amdx.MESH_PROVISION_ENV, str(_token_file(tmp_path)))
    a = _launch_ns(tmp_path, cell=None, provision_token_file=str(_token_file(tmp_path)))
    e = _launch(a)
    assert "use it with `--cell -`" in str(e)
    assert amdx.MESH_PROVISION_ENV not in os.environ


def test_the_flag_is_a_lab_flag_with_its_help():
    assert "--provision-token-file" not in amdx.MESH_FLAGS_IN_HELP
    assert stat.S_IMODE(0o600) == 0o600
