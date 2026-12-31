"""`a4sx mesh deny` / `mesh allow` and what the CLI shows of the person's blocks: the same rule and texts as the proxies
(texts-local-block-1, tests/test_ipc_proxy_block_file.py)."""
from __future__ import annotations

import json
import os
import pathlib

import pytest

from cli import amdx, ipc_proxy as ipc

from .test_cli_mesh import flows_doc, home, ident, run  # noqa: F401 — `home` is a fixture

VECTORS = json.loads((pathlib.Path(__file__).parent / "fixtures" / "flows_file_vectors.json").read_text())
REMOTE = "I" + "R" * 43


def key_folder(home, name, seed, mesh="msh_1"):
    """The cell's key folder in a mesh as its proxy makes it; its mesh aid."""
    d = home / "state" / "a4sx" / "keys"
    for part in ("", name, "mesh", mesh):
        d = d / part
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
    der = ipc.mesh_cert_der(bytes([seed]) * 32, bytes(range(16)))
    (d / "cert.der").write_bytes(der)
    (d / "cert.der").chmod(0o600)
    return ipc.mesh_aid_from_spki(ipc.cert_spki(der))


def two(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    return key_folder(home, "alice", 1), key_folder(home, "bob", 2)


def flows_path(home):
    isl, _ = flows_doc(home)
    return home / ".config" / "a4sx" / "mesh" / isl / "flows.json"


def test_the_same_words_as_the_proxy():
    assert amdx.MESH_FLOWS_WHY == {k: ipc.BLOCKS_WHY[k] for k in amdx.MESH_FLOWS_WHY}
    assert amdx.CELL_DIAG_BLOCKS_FILE == ipc.BLOCKS_NOTES_FILE and amdx.MESH_FLOWS_MAX_BYTES == ipc.MAX_FLOWS_BYTES


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_a_file_the_command_takes_is_one_the_proxies_take(tmp_path, v):
    f = tmp_path / "flows.json"
    f.write_bytes(bytes.fromhex(v["hex"]))
    if v["state"] == "ok":
        amdx._mesh_read_flows(str(f))
    else:
        with pytest.raises(amdx.MeshFlowsError) as e:
            amdx._mesh_read_flows(str(f))
        assert e.value.why == v["why"]


@pytest.mark.parametrize("cmd", (("deny", "alice", "bob"), ("allow", "alice", "bob"), ("deny", "--id", "d-1")))
def test_a_damaged_file_stays_as_it_is_and_no_word_of_it_is_shown(home, cmd):
    two(home)
    f = flows_path(home)
    f.write_text('{"version": 1,\n GEHEIMWORT')
    p = run(home, *cmd, check=False)
    assert p.returncode != 0 and f.read_text() == '{"version": 1,\n GEHEIMWORT'
    path = str(f).replace(str(home), "~")
    assert p.stderr.strip() == "amdx: " + amdx.MESH_TEXT_FLOWS_BAD.format(path=path, why="it isn't valid JSON, line 2")


@pytest.mark.parametrize("which", ("local", "mesh"))
def test_an_allow_lifts_a_deny_set_with_another_address(home, which):
    a, b = two(home)
    local = {n: ident(home, n)["aid"] for n in ("alice", "bob")}
    if which == "local":
        run(home, "deny", "alice", "bob")
        out = run(home, "allow", a, b, check=False)       # two mesh aids: not a flow of this computer
        assert out.returncode != 0
        out = run(home, "allow", "alice", b)
    else:
        run(home, "deny", a, b)
        assert flows_doc(home)[1]["denies"][0]["from_aid"] == a != local["alice"]
        out = run(home, "allow", "alice", "bob")
    assert "lifted deny" in out.stdout and flows_doc(home)[1]["denies"] == []


def test_an_allow_lifts_no_other_deny(home):
    a, b = two(home)
    run(home, "deny", "bob", "alice")
    run(home, "deny", "alice", REMOTE)
    run(home, "allow", "alice", "bob")
    assert len(flows_doc(home)[1]["denies"]) == 2


@pytest.mark.parametrize("both", ((), ("--both",)))
def test_the_line_about_a_cell_that_moves(home, both):
    _a, b = two(home)
    assert run(home, "deny", "alice", REMOTE, *both).stdout.count(amdx.MESH_TEXT_DENY_MOVES) == 1
    for who in (b, "bob"):                                   # a neighbour in a mesh may move as well
        assert run(home, "deny", "alice", who, *both).stdout.count(amdx.MESH_TEXT_DENY_MOVES) == 1


def test_no_line_about_moving_for_cells_that_are_in_no_mesh(home):
    run(home, "allow", "alice", "bob", "--create-identity")
    out = run(home, "deny", "alice", "bob").stdout
    assert "denied" in out and amdx.MESH_TEXT_DENY_MOVES not in out


def test_the_display_says_blocked_whatever_address_the_deny_names(home, monkeypatch):
    a, b = two(home)
    run(home, "deny", "alice", "bob")
    f = flows_path(home)
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(home / "state" / "a4sx"))
    monkeypatch.setattr(amdx, "_mesh_key_root", lambda: str(home / "state" / "a4sx" / "keys"))
    monkeypatch.setattr(amdx, "_mesh_island", lambda *x, **k: "isl")
    monkeypatch.setattr(amdx, "_mesh_flows_paths", lambda isl: (str(f), ""))
    rows = [{"aid": a, "member_id": "m", "name": "alice", "instance_id": "ins_1"},
            {"aid": b, "member_id": "m", "name": "bob", "instance_id": "ins_2"}]
    local, pairs = amdx._acl_host_rules("msh_1", rows, "m")
    assert amdx._acl_local_denies(pairs, a, b) and not amdx._acl_local_denies(pairs, b, a)
    assert local == [{"cell": "alice", "instance_id": "ins_1", "allows": [], "denies": [{"peer": "ins_2", "direction": "to"}]}]


@pytest.mark.parametrize("pid, shown", ((None, True), (2 ** 22 + 5, False)))
def test_diagnose_shows_what_the_running_proxy_says(tmp_path, monkeypatch, pid, shown):
    monkeypatch.setattr(amdx, "_ipc_state_dir", lambda name: str(tmp_path))
    (tmp_path / "blocks.json").write_text(json.dumps({"v": 1, "pid": pid or os.getpid(), "lines": ["The file\nwith", 5]}))
    assert amdx._cell_diag_blocks("alice") == (["The file\nwith"] if shown else [])
