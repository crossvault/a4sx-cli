"""a4sx and its proxy read the same rules file, on Windows. test_cli_one_rules_file.py needs signals and /proc; here the
functions of both are called directly, in a home folder made up for the test."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import types

import pytest

from cli import amdx
from cli import ipc_proxy as ipc

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows only")
CLI, ISL = pathlib.Path(__file__).resolve().parents[1] / "cli", "isl-rules"
A, B = "I" + "A" * 43, "I" + "B" * 43
ME, BOB = (A, "alice"), (B, "bob")


def files(home, xdg):
    """(the command's rules file, its second file, the same two of the proxy) of a new process with these folders."""
    code = ("import sys, json; sys.path.insert(0, sys.argv[1]); import amdx, ipc_proxy as p; f = p.default_flows('isl-rules'); "
            "print(json.dumps([amdx._mesh_flows_paths('isl-rules')[0], amdx._mesh_other_flows('isl-rules'), f, "
            "p.other_flows('isl-rules', f)]))")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("XDG_", "A4SX_", "AMDX_", "CLAUDE"))}
    env.update(HOME=str(home), USERPROFILE=str(home), LOCALAPPDATA=str(home / "local"), APPDATA=str(home / "roaming"))
    if xdg:
        env["XDG_CONFIG_HOME"] = str(xdg)
    r = subprocess.run([sys.executable, "-c", code, str(CLI)], env=env, cwd=home, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return [x and os.path.normpath(x) for x in json.loads(r.stdout.splitlines()[-1])]   # (expanduser mixes both slashes)


def write(path, *denies, flows=((A, B),)):
    """A rules file in a folder that only this person may use, as a4sx makes it."""
    ipc.pf_makedirs_private(str(path.parent))
    doc = {"version": 1, "rev": 1, "flows": [{"from_aid": a, "to_aid": b} for a, b in flows],
           "denies": [{"id": "d-1", "from_aid": a, "to_aid": b} for a, b in denies]}
    ipc.pf_write_private(str(path), json.dumps(doc).encode())
    return path


def cell(tmp_path):
    """What the rules and the registry ask of a proxy."""
    return types.SimpleNamespace(id="p-1", agent="alice", aid=A, island=ISL, mesh=None, mesh_aids=set(), said=[],
                                 agents_root=str(tmp_path / "agents"), key_root=str(tmp_path / "keys"),
                                 event=lambda ev, **kw: None, same_person=lambda aid: False, peer_label=lambda aid: None)


def test_a4sx_and_the_proxy_take_the_same_files(tmp_path):
    ours = str(tmp_path / ".config" / "a4sx" / "mesh" / ISL / "flows.json")
    second = str(tmp_path / "else" / "a4sx" / "mesh" / ISL / "flows.json")
    assert files(tmp_path, None) == [ours, None, ours, None]
    assert files(tmp_path, tmp_path / "else") == [ours, second, ours, second]


def test_upper_and_lower_case_of_one_path_is_one_file(tmp_path):
    upper = str(tmp_path / ".config").upper()
    assert files(tmp_path, upper)[1::2] == [None, None]              # nothing is there yet
    write(tmp_path / ".config" / "a4sx" / "mesh" / ISL / "flows.json")
    assert files(tmp_path, upper)[1::2] == [None, None]


def test_a_second_file_adds_its_block(tmp_path):
    ours, second = write(tmp_path / "one" / "flows.json"), tmp_path / "two" / "flows.json"
    fs = ipc.FlowSource(cell(tmp_path), path=str(ours), other=str(second))
    assert not fs.denied(ME, BOB)                                      # it isn't there yet
    write(second, (A, B), flows=())
    fs.poll(force=True)
    assert fs.shut() is None and fs.denied(ME, BOB) and not fs.denied(BOB, ME)
    assert [d["id"] for d in amdx._mesh_read_other(str(second))["denies"]] == ["d-1"]
    second.write_text("{")
    fs.poll(force=True)
    assert fs.shut() is fs.other and fs.denied(BOB, ME)


def test_a_junction_that_leads_nowhere_cant_be_read(tmp_path):
    """A folder above the second file is a junction (it needs no admin rights) to a place that is gone. The same holds for
    a drive that isn't there."""
    ours, real = write(tmp_path / "one" / "flows.json"), tmp_path / "real"
    second = tmp_path / "mesh" / "flows.json"
    write(real / "flows.json", (A, B), flows=())
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(second.parent), str(real)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    start = lambda p: ipc.FlowSource(cell(tmp_path), path=str(ours), other=str(p))   # noqa: E731
    assert start(second).shut() is None and start(second).denied(ME, BOB)
    real.rename(tmp_path / "gone")
    fs = start(second)
    assert fs.shut() is fs.other and fs.other.why == ipc.BLOCKS_WHY["unreadable"] and amdx._mesh_there(str(second))
    free = [f"{d}:\\" for d in "QRSTUVWXYZ" if not os.path.exists(f"{d}:\\")]
    if free:
        away = os.path.join(free[-1], "mesh", "flows.json")
        fs = start(away)
        assert fs.shut() is fs.other and fs.other.why == ipc.BLOCKS_WHY["unreadable"] and amdx._mesh_there(away)


def test_only_a_proxys_own_note_confirms_a_change(tmp_path, monkeypatch, capsys):
    ours, folder = write(tmp_path / "one" / "flows.json"), tmp_path / "reg"
    ipc.pf_makedirs_private(str(folder))
    monkeypatch.setattr(amdx, "_mesh_registry_dir", lambda island: str(folder))
    monkeypatch.setattr(amdx, "_mesh_flows_paths", lambda island: (str(ours), str(ours) + ".lock"))
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "RULES_CONFIRM_S", 0.3)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    p = cell(tmp_path)
    reg, fs = ipc.Registry(p, str(folder), str(tmp_path)), ipc.FlowSource(p, path=str(ours))
    reg.publish(None)

    def in_force():
        rc = amdx._mesh_say_in_force(ISL)
        said = capsys.readouterr()
        assert (rc == 0) == ("in force" in said.out) == ("didn't confirm it: alice" not in said.err), (rc, said)
        return rc == 0
    assert not in_force()                                              # no note
    reg.say_rules(fs.read_state())
    assert in_force()
    write(ours, (A, B))
    assert not in_force()                                              # the note is about the version before
    fs.poll(force=True)
    reg.say_rules(fs.read_state())
    assert in_force()
    note = folder / "p-1.rules"
    good = json.loads(note.read_text())
    assert good["sha"] == hashlib.sha256(ours.read_bytes()).hexdigest()
    for old in ({"proc_start": "1"}, {"pid": good["pid"] + 1}):       # the same number, used again; another number
        note.write_text(json.dumps({**good, **old}))
        assert not in_force()
