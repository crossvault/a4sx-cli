"""0.40.1 (found on a user's Windows PC): cli/amdx.py defined `_pf_win_lookup_sid` twice; the later one (a SID
string, (domain, name)) shadowed the platform block's (a binary SID, (name, domain, use)), so
`_pf_win_account_info` always failed, its broad except made every account "not an Administrators member", and #2110
was off in the CLI while the proxy (one definition) worked. A second top-level definition of a name in cli/*.py
is now a test failure."""
from __future__ import annotations

import ast
import collections
import inspect
import pathlib

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILES = sorted((ROOT / "cli").glob("*.py"))


@pytest.mark.parametrize("path", FILES, ids=[p.name for p in FILES])
def test_no_top_level_name_is_defined_twice(path):
    tree = ast.parse(path.read_text("utf-8"))
    names = collections.Counter(n.name for n in tree.body
                                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
    assert [n for n, k in names.items() if k > 1] == []


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


def test_the_account_lookup_takes_a_binary_sid_in_both_files():
    for mod in (_load("amdx_dupdefs", "cli/amdx.py"), _load("ipc_dupdefs", "cli/ipc_proxy.py")):
        assert list(inspect.signature(mod._pf_win_lookup_sid).parameters) == ["psid"]
        assert "_pf_win_lookup_sid(psid)" in inspect.getsource(mod._pf_win_account_info)
    amdx = _load("amdx_dupdefs2", "cli/amdx.py")
    assert list(inspect.signature(amdx._pf_win_lookup_sid_str).parameters) == ["sid"]
    assert "_pf_win_lookup_sid_str(sid)" in inspect.getsource(amdx._pf_win_label)


def test_a_programming_error_in_the_admin_check_fails_closed_and_says_so_under_debug(monkeypatch, capsys):
    amdx = _load("amdx_dupdefs3", "cli/amdx.py")
    sid = "S-1-5-21-1-2-3-1009"
    monkeypatch.setattr(amdx, "_pf_win_account_info", lambda s: (_ for _ in ()).throw(TypeError("wrong argtype")))
    monkeypatch.setenv("A4SX_DEBUG", "1")
    assert amdx._pf_win_admin_member(sid) is False
    assert f"the Administrators check for {sid} failed: TypeError: wrong argtype" in capsys.readouterr().err
    monkeypatch.setattr(amdx, "_PF_ADMIN_MEMBER", {})
    monkeypatch.setattr(amdx, "_pf_win_account_info", lambda s: (_ for _ in ()).throw(OSError(5, "denied")))
    monkeypatch.delenv("A4SX_DEBUG")
    assert amdx._pf_win_admin_member(sid) is False and capsys.readouterr().err == ""
    monkeypatch.setattr(amdx, "_PF_ADMIN_MEMBER", {})
    monkeypatch.setattr(amdx, "_pf_win_account_info", lambda s: (True, ["S-1-5-32-545", "S-1-5-32-544"]))
    assert amdx._pf_win_admin_member(sid) is True   # a user's second local admin account: trusted


@pytest.mark.parametrize("path", FILES, ids=[p.name for p in FILES])
def test_no_top_level_constant_is_silently_rebound(path):
    """A top-level name assigned twice is a bug unless the later value builds on the earlier one (it reads the name:
    `_SCRUB = [r for r in _SCRUB …]`, a reordering) or a def rebinds a constant: those are deliberate."""
    tree = ast.parse(path.read_text("utf-8"))
    seen, bad = set(), []
    for n in tree.body:
        targets = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, ast.AnnAssign) and n.value \
            else []
        for t in targets:
            if not isinstance(t, ast.Name):
                continue
            if t.id in seen:
                reads = {x.id for x in ast.walk(n.value) if isinstance(x, ast.Name)}
                if t.id not in reads:
                    bad.append(f"{t.id} (line {n.lineno})")
            seen.add(t.id)
    assert bad == []
