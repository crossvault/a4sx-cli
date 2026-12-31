"""Regression tests for #2259 (#2244 follow-ups):
- Direct unit test of pf_win_utf8_stdio (non-tty cp1252 reconfigured; tty left alone).
- `a4sx cell who --json` emits structured JSON errors for not_in_cell, no_snapshot, no_cell, ambiguous.
- Parametrized _cell_resume_tokens cases (#2245).
"""
from __future__ import annotations

import json
import types

import pytest

from cli import amdx


class _FakeStream:
    def __init__(self, tty: bool, encoding: str = "cp1252"):
        self._tty = tty
        self.encoding = encoding
        self.calls = []

    def isatty(self):
        return self._tty

    def reconfigure(self, **kw):
        self.calls.append(kw)
        self.encoding = kw.get("encoding", self.encoding)


def test_pf_win_utf8_stdio_reconfigures_non_tty_and_leaves_tty_alone(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    s_in = _FakeStream(tty=False, encoding="cp1252")
    s_out = _FakeStream(tty=False, encoding="cp1252")
    s_err = _FakeStream(tty=True, encoding="cp1252")
    fake_sys = types.SimpleNamespace(stdin=s_in, stdout=s_out, stderr=s_err)
    monkeypatch.setattr(amdx, "_pf_sys", fake_sys)

    amdx.pf_win_utf8_stdio()
    assert s_in.calls == [{"encoding": "utf-8", "errors": "replace"}]
    assert s_out.calls == [{"encoding": "utf-8", "errors": "backslashreplace"}]
    assert s_err.calls == []   # tty is left alone


@pytest.mark.parametrize("case,err_code", [
    ("not_in_cell", "not_in_cell"),
    ("no_snapshot", "no_snapshot"),
    ("no_cell", "no_cell"),
    ("ambiguous", "ambiguous"),
])
def test_cell_who_json_errors(monkeypatch, capsys, case, err_code):
    ident = "deadbeef"
    if case == "not_in_cell":
        monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: True)
        monkeypatch.setattr(amdx, "_cell_diag_snapshot", lambda: (None, None, None))
    elif case == "no_snapshot":
        monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: True)
        monkeypatch.setattr(amdx, "_cell_diag_snapshot", lambda: (None, "alpha", None))
    elif case == "no_cell":
        monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: False)
        monkeypatch.setattr(amdx, "_cell_diag_host_agents", lambda: [])
    elif case == "ambiguous":
        monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: True)
        doc = {"meshes": [{"mesh_id": "msh_1", "peers": [
            {"instance_id": "ins_deadbeef1", "name": "a"},
            {"instance_id": "ins_deadbeef2", "name": "b"},
        ]}]}
        monkeypatch.setattr(amdx, "_cell_diag_snapshot", lambda: (doc, "alpha", None))
        monkeypatch.setattr(amdx, "_cell_who_match", lambda d, i: [
            (d["meshes"][0], d["meshes"][0]["peers"][0]),
            (d["meshes"][0], d["meshes"][0]["peers"][1]),
        ])

    rc = amdx.cmd_cell_who(types.SimpleNamespace(id=ident, cell=None, json=True))
    assert rc == 2
    out = json.loads(capsys.readouterr().out)
    assert out == {"v": 1, "id": ident, "found": False, "error": err_code}


@pytest.mark.parametrize("argv,stored_count,want_mesh_kept", [
    (["launch", "--cell", "-", "--mesh=msh_1111111111111111"], 1, False),
    (["launch", "--cell", "-", "--mesh=msh_1111111111111111"], 2, True),
    (["launch", "--cell", "-", "--mesh=msh_1111111111111111"], 0, False),
    (["launch", "--cell", "-", "--provision-token-file=/tmp/tok"], 1, False),
    (["launch", "--cell", "-", "--prov", "/tmp/tok"], 1, False),
    (["launch", "--cell=a4sx_mcc_" + "A" * 22], 1, False),
    (["launch", "--new-cell"], 1, False),
    (["launch", "--new"], 1, False),
])
def test_cell_resume_tokens_2245_cases(monkeypatch, argv, stored_count, want_mesh_kept):
    fake_cells = [{"name": "alpha", "mesh_id": f"msh_{i}"} for i in range(stored_count)]
    monkeypatch.setattr(amdx, "_mesh_stored_cells", lambda name=None: fake_cells)
    toks = amdx._cell_resume_tokens("alpha", argv, None)
    assert toks[:4] == [amdx.PROG, "launch", "--cell", "alpha"]
    assert not any(t.startswith("--prov") or t.startswith("--new") for t in toks)
    assert not any("a4sx_mcc_" in t for t in toks)
    has_mesh = any(t.startswith("--mesh") for t in toks)
    assert has_mesh is want_mesh_kept
