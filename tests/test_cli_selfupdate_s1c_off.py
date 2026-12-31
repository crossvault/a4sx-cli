"""Cell self-update S1c, the off switch (SU_SELF_UPDATE_ENABLED): shipped False in amdx.py and ipc_proxy.py alike,
flipped only by its own approved PR after a4sx-protocol §43 (crossvault/a4sx-protocol#2) is on main. While it is
False the hook refuses every `update` request `self_update_off` (a local code, never on the wire) before anything is
fetched, staged or written to the pending request, the launcher never runs _su_stage, `a4sx cell update` shows the review's
off text (text 8 stays for a real manifest_unavailable) and update_cancel still answers (nothing to
cancel)."""
from __future__ import annotations

import json
import os
import pathlib
import re

import pytest
from tests.test_cli_selfupdate_s1b import cell, key  # noqa: F401  (fixtures)
from tests.test_cli_selfupdate_s1c_hook import (NEW, REPO, TEXT_8, _cmd, _no_hook_threads_left,  # noqa: F401
                                                _ticking, amdx, ask, audit, hook, ipc, outside, pending, s1b)

OFF_TEXT = ("This cell can't update itself with this version of a4sx yet. Update it by hand: run `a4sx update` in a "
            "normal terminal, then start the cell again.")
_SWITCH_RX = re.compile(r"^SU_SELF_UPDATE_ENABLED = (True|False)\n", re.M)


def _shipped(name):
    found = _SWITCH_RX.findall((REPO / "cli" / name).read_text(encoding="utf-8"))
    assert len(found) == 1, name
    return found[0]


def test_the_switch_ships_off_in_both_files():
    """The guard against an accidental flip: the source text, not a module a test may have patched."""
    assert _shipped("amdx.py") == "False"
    assert _shipped("ipc_proxy.py") == "False"


def test_the_two_switches_agree():
    assert _shipped("amdx.py") == _shipped("ipc_proxy.py")
    assert amdx.SU_SELF_UPDATE_ENABLED is ipc.SU_SELF_UPDATE_ENABLED is False


def test_never_an_env_var_or_config_value():
    for name in ("amdx.py", "ipc_proxy.py"):
        uses = [ln for ln in (REPO / "cli" / name).read_text(encoding="utf-8").splitlines()
                if "SU_SELF_UPDATE_ENABLED" in ln and not ln.lstrip().startswith("#")]
        assert all("environ" not in ln and "getenv" not in ln and "conf" not in ln for ln in uses), name
        assert sum(ln.startswith("SU_SELF_UPDATE_ENABLED") for ln in uses) == 1, name


@pytest.fixture
def no_fetch(monkeypatch):
    def fail(*a, **k):
        pytest.fail("fetched while self-update is off")
    monkeypatch.setattr(amdx, "_su_fetch", fail)
    monkeypatch.setattr(amdx, "_su_stage", fail)


@pytest.mark.parametrize("via", ["cli", "cell-local"])
@pytest.mark.parametrize("target", ["latest", NEW])
def test_off_an_update_is_self_update_off_before_anything(hook, key, no_fetch, via, target):  # noqa: F811
    hook.cell.origin.release(key, NEW)               # a signed release is there: still nothing is fetched
    assert ask(hook.h, via, op="update", target=target) == {"ok": False, "err": "self_update_off"}
    assert pending(hook.state) is None
    assert not os.path.exists(os.path.join(hook.state, amdx.SU_PENDING_FILE))
    hook.jobs.tick()
    assert hook.jobs.thread is None                  # no job: nothing pending
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]   # no staged copy
    assert hook.cell.origin.asked == []
    rec = audit(hook.state)[-1]
    assert rec["state"] == "refused" and rec["code"] == "self_update_off" and rec["source"] == via


def test_off_the_launcher_never_stages_a_request_it_finds(hook, key, no_fetch):  # noqa: F811
    """An accepted request already on disk (e.g. written while the switch was on) ends self_update_off."""
    hook.cell.origin.release(key, NEW)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(ipc, "SU_SELF_UPDATE_ENABLED", True)
        rid = ask(hook.h, op="update", target=NEW)["req_id"]
    hook.jobs.tick()
    hook.jobs.thread.join(30)
    assert pending(hook.state) is None
    assert s1b._copies(hook.cell) == [hook.cell.run["id"]]
    assert hook.cell.origin.asked == []
    assert [r.get("code") for r in audit(hook.state) if r["req_id"] == rid] == [None, "self_update_off"]


def test_off_cancel_still_answers(hook, no_fetch):
    assert ask(hook.h, "cli", op="update_cancel") == {"ok": False, "err": "not_cancellable"}


def test_off_cell_update_shows_the_off_text(hook, outside, monkeypatch, capsys, no_fetch):
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: "no_terminal")
    stop = _ticking(hook)
    try:
        code, _ = _cmd(amdx.cmd_cell_update, cell=None, target_version=None, cancel=False, json=False)
    finally:
        stop.set()
    assert code == 1
    assert capsys.readouterr().err.strip() == f"{amdx.PROG}: {OFF_TEXT}"
    code, lines = _cmd(amdx.cmd_cell_update, cell=None, target_version=None, cancel=False, json=True)
    assert code == 1 and json.loads(lines[0]) == {"ok": False, "err": "self_update_off"}


def test_the_s1c_tests_patch_the_switch_on():
    """The S1c tests keep testing the real path (their autouse fixture), not the switch."""
    for name in ("test_cli_selfupdate_s1c_hook.py", "test_cli_selfupdate_s1c_budget.py"):
        assert "su_enabled" in pathlib.Path(__file__).with_name(name).read_text(encoding="utf-8"), name


def test_the_off_text_is_cell01s_verbatim_and_stamped_and_text_8_stays_for_the_real_code():
    assert amdx.SU_TEXTS["self_update_off"] == OFF_TEXT and amdx.SU_TEXTS["manifest_unavailable"] == TEXT_8
    src = (REPO / "cli" / "amdx.py").read_text(encoding="utf-8").splitlines()
    at = next(i for i, ln in enumerate(src) if ln.lstrip().startswith('"self_update_off": ('))
    assert src[at - 1].strip() == "# tester-approved (cell01, 2026-12-17), verbatim — a4sx msg 15a4015f"
    assert amdx.SU_OFF_CODE == ipc.SU_OFF_CODE == "self_update_off"


def test_with_the_switch_on_a_missing_manifest_still_shows_text_8(hook, monkeypatch):
    monkeypatch.setattr(amdx, "SU_SELF_UPDATE_ENABLED", True)
    assert amdx._su_text("manifest_unavailable") == TEXT_8


@pytest.mark.parametrize("name", ["amdx.py", "ipc_proxy.py"])
def test_the_switch_is_written_once_and_never_changed_in_code(name):
    """AST guard: exactly one module-level `SU_SELF_UPDATE_ENABLED = False`; no `global` naming it; no other
    assignment (plain, augmented, annotated, walrus, for/with/import targets), no setattr and no globals() write."""
    import ast
    tree = ast.parse((REPO / "cli" / name).read_text(encoding="utf-8"))
    top = [n for n in tree.body if isinstance(n, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id == "SU_SELF_UPDATE_ENABLED" for t in n.targets)]
    assert len(top) == 1 and len(top[0].targets) == 1
    assert isinstance(top[0].value, ast.Constant) and top[0].value.value is False
    key = "SU_SELF_UPDATE_ENABLED"
    stores = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Global) and key in n.names:
            stores.append(("global", n.lineno))
        if isinstance(n, ast.Name) and n.id == key and isinstance(n.ctx, (ast.Store, ast.Del)):
            stores.append(("store", n.lineno))
        if isinstance(n, (ast.Import, ast.ImportFrom)) and any((a.asname or a.name) == key for a in n.names):
            stores.append(("import", n.lineno))
        if isinstance(n, ast.Call):
            f = n.func
            fname = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
            texts = [a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            if fname in ("setattr", "__setattr__") and key in texts:
                stores.append(("setattr", n.lineno))
        if isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)):
            sl = n.slice
            if isinstance(sl, ast.Constant) and sl.value == key:
                stores.append(("subscript", n.lineno))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("update", "__setitem__",
                                                                                              "setdefault"):
            v = n.func.value
            if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in ("globals", "vars"):
                stores.append(("globals", n.lineno))
    assert stores == [("store", top[0].lineno)], stores
    assert key not in {a.arg for n in ast.walk(tree) if isinstance(n, ast.arguments)
                       for a in n.args + n.kwonlyargs + n.posonlyargs}
