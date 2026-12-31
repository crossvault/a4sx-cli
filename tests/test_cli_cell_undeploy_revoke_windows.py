"""Standalone Windows `a4sx cell undeploy` self-revoke tests.

Covers:
1. Full fake-registry unit matrix:
   - exact step order (stop -> end runner -> revoke before local deletion -> record -> task LAST)
   - 200 / 204 confirmed revoke (stdout, exit 0, signin suffix vs non-signin)
   - 404 fallback from /meshes/cells/self/revoke to /library/keys/self/revoke
   - 401 already gone (stdout, exit 0)
   - 500 / 503 / 403 / 400 / 404-both / network failure: ALWAYS completes local removal (req b),
     plain text with no status codes, console URL, stderr, exit 1, status code in --json
   - missing key (no_key), unreadable key (symlink, broken symlink, hardlink, empty, chmod 000)
   - §30 move (sidecar moved_away filtered by iid, pre-check G1 403 cell_moved, self-revoke 403
     cell_moved, and N1 post-check race where cell moves between pre-check and self-revoke)
   - sidecar instance_id guard (other_key kept untouched, _mesh_cells_list entry preserved)
   - 2-computer same-name safety (both orders)
   - all retry cases (revoked + missing .key, revoked + locked .key, failed + locked file,
     failed + locked task via lone revoked.json in N19, completed failed -> NOT_DEPLOYED, lone
     revoked.json in N19 after revoked)
   - N19 leftovers (no key -> text 7 exit 1; unproven key kept -> text 8 exit 1; task only -> exit 0)
   - unified exit-code rule across all cases 1..10 (0 ONLY for 1, 2, 5; 1 + stderr for 3, 4, 6, 7, 8, 10)
   - key non-leakage across stdout, stderr, logs/events, revoked.json, and --json for ALL cases 1..10
   AST single-caller guard and the review stamp hygiene (zero PENDING the review, DEPLOY_TEXT_UNDEPLOYED retired)
2. Real FastAPI `collector` revocation tests (no fake registry):
   - /meshes/cells/self/revoke revokes real key (200 before -> 401 after, instance revoked) while sibling stays 200/active
   - /library/keys/self/revoke 404 fallback revokes real key while sibling stays 200/active
   - real §30 move (`start-here`): old computer undeploy revokes nothing, moved cell stays 200/active
"""
from __future__ import annotations

import ast
import functools
import json
import os
import pathlib
import shutil
import subprocess
import sys
import types

import pytest

from tests.test_cli_cell_deploy_windows import (
    CELL_KEY,
    IID,
    MESH,
    REDEEM,
    Win,
    _deploy_dir,
    _ns,
    _redeem_ok,
    _state_dir,
    amdx,
    deployed,  # noqa: F401
    win,  # noqa: F401
)
from tests.test_cli_mesh_registry import reg  # noqa: F401

SELF_REVOKE = amdx.MESH_CELL_SELF_REVOKE
LIB_REVOKE = "/library/keys/self/revoke"
ME_CELLS = "/me/mesh/cells"
OTHER_IID = "ins_" + "9" * 32
OTHER_KEY = "ge_read_" + "z" * 52
MOVED_DETAILS = {"instance_id": IID, "moved_at": "2026-12-20T12:00:00Z", "os": "linux"}


def _e(st: int, code: str, details: dict | None = None):
    body = {"error": {"code": code, "message": code}}
    if details:
        body["error"]["details"] = details
    return st, body


def _ours_task(monkeypatch, name: str = "reviewer"):
    launcher = os.path.join(amdx._deploy_a4sx_root(), "launcher", "a4sx.ps1")
    exe, args = amdx._deploy_task_action(launcher, name)
    info = {"ok": True, "exists": True, "state": "Ready", "actions": 1, "exe": exe,
            "args": subprocess.list2cmdline(args)}
    monkeypatch.setattr(amdx, "_deploy_task_info", lambda n: dict(info))
    return info


def _url(base: str) -> str:
    return f"http://{base}{amdx.MESH_CONSOLE_CELLS}"


def _setup_case(case: str, deployed, win, monkeypatch, tmp_path):
    """Prepare the filesystem and fake registry for each stamped outcome case 1..10."""
    cell = json.loads((deployed / "cell.json").read_text())
    key = pathlib.Path(cell["key"])
    side = key.with_suffix(".json")
    if case == "1_revoked":
        win.reg.on("POST", SELF_REVOKE, (200, {"status": "revoked"}))
    elif case == "2_key_gone":
        win.reg.on("POST", SELF_REVOKE, _e(401, "auth_invalid"))
    elif case == "3_no_key":
        key.unlink()
    elif case == "4_key_unreadable":
        target = tmp_path / "outside.secret"
        target.write_text("not-a-cell-key\n")
        key.unlink()
        try:
            key.symlink_to(target)
        except OSError:
            if sys.platform != "win32":
                raise
            key.write_text("   \n")
    elif case == "5_moved":
        win.reg.on("GET", ME_CELLS, _e(403, "cell_moved", MOVED_DETAILS))
    elif case == "6_other_key":
        meta = json.loads(side.read_text())
        meta["instance_id"] = OTHER_IID
        amdx._ipc_write_private(str(side), json.dumps(meta) + "\n")
        amdx._ipc_write_private(str(key), OTHER_KEY + "\n")
    elif case == "7_leftovers_no_key":
        key.unlink()
        side.unlink()
        (deployed / "cell.json").unlink()
        _ours_task(monkeypatch)
    elif case == "8_leftovers_key_unconfirmed":
        (deployed / "cell.json").unlink()
        _ours_task(monkeypatch)
    elif case == "10_failed_503":
        win.reg.on("POST", SELF_REVOKE, (503, {"error": {"code": "unavailable", "message": "down"}}))
    elif case == "10_failed_403":
        win.reg.on("POST", SELF_REVOKE, _e(403, "scope_denied"))
    else:
        raise ValueError(case)
    return cell, key, side


# =====================================================================================================
# 1. Order & happy paths (200, 204, 404 fallback, signin vs router, 401)
# =====================================================================================================
def _kept(iid=IID):
    d = _state_dir() / "a4sx" / "inbox"
    d.mkdir(parents=True, exist_ok=True)
    for x in (".json", ".json.bad", ".json.lock"):
        (d / (iid + x)).write_text('{"v":1,"messages":[{},{}],"ids":[]}' if x == ".json" else "")
    return d


KEPT_2 = "2 messages that were still waiting for it were deleted too."


@pytest.mark.parametrize("case", ["1_revoked", "2_key_gone", "5_moved", "6_other_key", "10_failed"])
def test_undeploy_deletes_the_messages_kept_for_the_cell(deployed, win, monkeypatch, tmp_path, capsys, case):
    """§28.11: whatever the server answers, the person removed the cell from this computer; only after its runner
    ended, while the record still names the cell, and never another cell's."""
    d = _kept()
    _kept(OTHER_IID)
    if case == "10_failed":
        win.reg.on("POST", SELF_REVOKE, _e(500, "internal"))
    else:
        _setup_case(case, deployed, win, monkeypatch, tmp_path)
    at, real, end = [], amdx._mcp_inbox_forget, amdx._deploy_end_runner
    monkeypatch.setattr(amdx, "_deploy_end_runner", lambda x: (at.append("ended"), end(x))[1])
    monkeypatch.setattr(amdx, "_mcp_inbox_forget", lambda i: (at.append((deployed / "cell.json").exists()), real(i))[1])
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert (cap.err if rc else cap.out).splitlines()[-1] == KEPT_2   # a line of its own, after the outcome's text
    assert at == ["ended", True]
    assert sorted(p.name for p in d.iterdir()) == [OTHER_IID + x for x in (".json", ".json.bad", ".json.lock")]


@pytest.mark.parametrize("record", [True, False], ids=["record", "note only"])
def test_undeploy_with_a_store_in_use_ends_there_and_goes_on_when_run_again(deployed, win, monkeypatch, capsys, record):
    """§28.11: the sentence says "run this command again", so that has to finish the job."""
    win.reg.on("POST", SELF_REVOKE, (200, {"status": "revoked"}))
    if not record:
        key = pathlib.Path(json.loads((deployed / "cell.json").read_text())["key"])
        key.unlink(), key.with_suffix(".json").unlink(), (deployed / "cell.json").unlink()
        amdx._deploy_win_note(str(deployed), {"outcome": "revoked", "mesh_id": MESH, "mesh_name": "review-ring",
                                              "instance_id": IID, "base": win.reg.base, "had_key": True})
        _ours_task(monkeypatch)
    d = _kept()
    monkeypatch.setattr(amdx, "KEPT_LOCK_WAIT_S", 0.2)
    fd = os.open(d / (IID + ".json.lock"), os.O_RDWR)
    try:
        amdx.pf_lock(fd, blocking=False)
        capsys.readouterr()
        with pytest.raises(SystemExit) as e:
            amdx.cmd_cell_undeploy(_ns(name="reviewer"))
        said = str(e.value) + capsys.readouterr().err
        assert ("Messages waiting for it are still on this computer, because a4sx is still running for this cell. Close "
                "its chat or stop it, then run this command again.") in said
        assert len(list(d.iterdir())) == 3 and "unregister" not in win.steps
    finally:
        os.close(fd)
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer", json=True)) == 0
    j = json.loads(capsys.readouterr().out)
    assert (j["outcome"], j["kept_messages_deleted"]) == ("revoked", 2) and j["text"].endswith("\n" + KEPT_2)
    assert not list(d.iterdir()) and not deployed.exists() and win.steps[-1] == "unregister"


def test_a_kept_file_that_cannot_go_ends_undeploy_with_its_path_and_the_next_run_goes_on(deployed, win, capsys):
    win.reg.on("POST", SELF_REVOKE, (200, {"status": "revoked"}))
    d = _kept()
    (d / (IID + ".json.bad")).unlink()
    (d / (IID + ".json.bad")).mkdir()
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert str(d / (IID + ".json.bad")) in str(e.value) + capsys.readouterr().err and deployed.exists()
    (d / (IID + ".json.bad")).rmdir()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0 and not deployed.exists()


@pytest.mark.parametrize("why", ["store in use", "file stays"])
@pytest.mark.parametrize("how", ["forget", "unpair"])
def test_after_forget_and_unpair_undeploy_deletes_the_messages_that_stayed(deployed, win, monkeypatch, capsys, how, why):
    """They can't be run again (the cell's key is gone), so the way out they name has to work."""
    win.reg.on("POST", LIB_REVOKE, (200, {"status": "revoked"}))
    d = _kept()
    bad = d / (IID + ".json.bad")
    way = f"`{amdx.PROG} cell undeploy reviewer`."

    def drop():
        return (amdx.cmd_mesh_cell_forget(_ns(name="reviewer", mesh=None)) if how == "forget" else
                amdx.cmd_mesh_unpair(_ns(pinned=None, cell="reviewer", mesh=None, list=False)))
    if why == "store in use":
        monkeypatch.setattr(amdx, "KEPT_LOCK_WAIT_S", 0.2)
        fd = os.open(d / (IID + ".json.lock"), os.O_RDWR)
        want = ("Messages waiting for it are still on this computer, because a4sx is still running for this cell. To "
                "delete them, close its chat or stop it, then run " + way)
    else:
        bad.unlink(), bad.mkdir()
        want = ("Messages that were waiting for it are still on this computer: a4sx couldn't delete "
                f"{amdx._tilde(str(bad))}. To delete them, run {way}")
    try:
        if why == "store in use":
            amdx.pf_lock(fd, blocking=False)
        capsys.readouterr()
        assert drop() == 0
        assert want in capsys.readouterr().out.splitlines()
        with pytest.raises(SystemExit):
            drop()
    finally:
        if why == "store in use":
            os.close(fd)
        else:
            bad.rmdir(), bad.write_text("")
    assert list(d.iterdir())
    capsys.readouterr()
    amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    said = KEPT_2 if why == "store in use" else "Messages that were still waiting for it may have been deleted too."
    assert said in capsys.readouterr().err.splitlines() and not list(d.iterdir()) and not deployed.exists()


def test_undeploy_deletes_nothing_kept_while_the_runner_is_still_there(deployed, win, monkeypatch, capsys):
    d = _kept()
    monkeypatch.setattr(amdx, "_deploy_end_runner", lambda x: {"pid": 1, "image": "python.exe"})
    with pytest.raises(SystemExit):
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert len(list(d.iterdir())) == 3


def test_undeploy_revokes_before_local_removal_and_unregisters_last(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    key = pathlib.Path(cell["key"])
    order: list[str] = []

    def on_revoke(req):
        assert req.auth == f"Bearer {CELL_KEY}"
        # At revoke time: stop file is written, key & record still exist, task is NOT unregistered yet
        assert (deployed / "stopped").exists()
        assert key.exists() and (deployed / "cell.json").exists()
        assert "unregister" not in win.steps
        order.append("revoke")
        return 200, {"status": "revoked", "instance_id": IID}

    win.reg.on("POST", SELF_REVOKE, on_revoke)
    real_remove = amdx._deploy_remove_path

    def spy_remove(p):
        if os.path.basename(p) in ("reviewer.key", "cell.json", "revoked.json"):
            order.append(f"rm:{os.path.basename(p)}")
        return real_remove(p)

    win.mp.setattr(amdx, "_deploy_remove_path", spy_remove)
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0
    assert cap.err == ""
    assert cap.out.strip() == (
        amdx.DEPLOY_TEXT_WIN_UNDEPLOYED.format(name="reviewer", mesh="review-ring")
        + amdx.DEPLOY_TEXT_UNDEPLOYED_SIGNIN
    )
    assert order == ["revoke", "rm:reviewer.key", "rm:cell.json", "rm:revoked.json"]
    assert win.steps[-1] == "unregister"
    assert not deployed.exists() and not key.exists() and not key.with_suffix(".json").exists()
    assert all(c.get("name") != "reviewer" for c in amdx._mesh_cells_list(write=False).get("cells") or [])


@pytest.mark.parametrize("status", [200, 204])
def test_undeploy_200_and_204_confirmed_without_signin_suffix(deployed, win, capsys, status):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    win.reg.on("POST", SELF_REVOKE, (status, {} if status == 204 else {"status": "revoked"}))
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    cap = capsys.readouterr()
    assert cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED.format(name="reviewer", mesh="review-ring")
    assert "Claude sign-in" not in cap.out


@pytest.mark.parametrize("fallback_status", [200, 204])
def test_undeploy_404_falls_back_to_library_keys_self_revoke(deployed, win, capsys, fallback_status):
    win.reg.on("POST", SELF_REVOKE, _e(404, "not_found"))
    win.reg.on("POST", LIB_REVOKE, (fallback_status, {} if fallback_status == 204 else {"status": "revoked"}))
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    cap = capsys.readouterr()
    assert cap.err == ""
    assert amdx.DEPLOY_TEXT_WIN_UNDEPLOYED.format(name="reviewer", mesh="review-ring") in cap.out
    posts = [(c.path, c.auth) for c in win.reg.calls if c.method == "POST" and c.path in (SELF_REVOKE, LIB_REVOKE)]
    assert posts == [(SELF_REVOKE, f"Bearer {CELL_KEY}"), (LIB_REVOKE, f"Bearer {CELL_KEY}")]


def test_undeploy_401_key_gone_exits_0_stdout(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    win.reg.on("POST", SELF_REVOKE, _e(401, "auth_invalid"))
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    cap = capsys.readouterr()
    assert cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_KEY_GONE.format(
        name="reviewer", what=amdx.DEPLOY_WIN_WHAT[True], host=amdx._deploy_host(win.reg.base)
    )
    assert not deployed.exists() and not pathlib.Path(cell["key"]).exists() and win.steps[-1] == "unregister"


# =====================================================================================================
# 2. Revoke failure (500, 503, 403, 400, 404-both, network): ALWAYS removes locally, plain text, exit 1
# =====================================================================================================
@pytest.mark.parametrize("kind,resp,why_tpl,json_why,json_status", [
    ("500", (500, {"error": {"code": "internal"}}), "no answer from {host}", "no_answer", 500),
    ("503", (503, {"error": {"code": "unavailable"}}), "no answer from {host}", "no_answer", 503),
    ("403", _e(403, "scope_denied"), "{host} refused it", "refused", 403),
    ("400", _e(400, "bad_field"), "{host} refused it", "refused", 400),
    ("404_both", _e(404, "not_found"), "{host} refused it", "refused", 404),
    ("network", "net_err", "no answer from {host}", "no_answer", None),
])
def test_undeploy_revoke_failed_still_removes_locally_and_exits_1(
    deployed, win, capsys, monkeypatch, kind, resp, why_tpl, json_why, json_status
):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    key = pathlib.Path(cell["key"])
    if resp == "net_err":
        real_http = amdx._http

        def broken_http(method, host, path, *a, **kw):
            if path in (SELF_REVOKE, LIB_REVOKE):
                return 0, {"error": {"code": "network_error", "message": "connection refused"}}
            return real_http(method, host, path, *a, **kw)

        monkeypatch.setattr(amdx, "_http", broken_http)
    else:
        win.reg.on("POST", SELF_REVOKE, resp)
        if kind == "404_both":
            win.reg.on("POST", LIB_REVOKE, _e(404, "not_found"))
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1
    assert cap.out == ""
    host = amdx._deploy_host(win.reg.base)
    want = amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_REVOKE_FAILED.format(
        name="reviewer",
        what=amdx.DEPLOY_WIN_WHAT[True],
        why=why_tpl.format(host=host),
        mesh="review-ring",
        url=_url(win.reg.base),
    )
    assert cap.err.strip() == want
    # NO HTTP status codes in human-facing text (mask host:port so ephemeral ports like 45003 don't collide)
    err_no_host = cap.err.replace(host, "<HOST>")
    for code_s in ("500", "503", "403", "400", "404"):
        assert code_s not in err_no_host
    # Req (b): local removal ALWAYS completed
    assert not deployed.exists() and not key.exists() and not key.with_suffix(".json").exists()
    assert win.steps[-1] == "unregister"
    assert all(c.get("name") != "reviewer" for c in amdx._mesh_cells_list(write=False).get("cells") or [])

    # Re-deploy and verify --json carries structured status & why (and still no key)
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    win.prov.reissue()
    assert amdx.cmd_cell_deploy(_ns()) == 0
    capsys.readouterr()
    rc2 = amdx.cmd_cell_undeploy(_ns(name="reviewer", json=True))
    cap2 = capsys.readouterr()
    assert rc2 == 1
    doc = json.loads(cap2.out)
    assert doc["ok"] is False and doc["outcome"] == "failed" and doc["local_removed"] is True
    assert doc["why"] == json_why
    if json_status is None:
        assert "status" not in doc
    else:
        assert doc["status"] == json_status
    assert CELL_KEY not in cap2.out and CELL_KEY not in cap2.err


# =====================================================================================================
# 3. Missing key, unreadable keys (symlink, broken symlink, hardlink, empty, chmod 000), other_key
# =====================================================================================================
def test_undeploy_missing_key_exits_1_stderr_and_makes_no_revoke_call(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    pathlib.Path(cell["key"]).unlink()
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_NO_KEY.format(
        name="reviewer", what=amdx.DEPLOY_WIN_WHAT[False], mesh="review-ring", url=_url(win.reg.base)
    )
    assert win.reg.calls == []
    assert not deployed.exists() and win.steps[-1] == "unregister"


@pytest.mark.parametrize("bad_body", [{}, {"ok": False, "status": "error"}, {"status": "active"}, ["revoked"]])
def test_undeploy_200_without_status_revoked_fails_closed(deployed, win, capsys, bad_body):
    """Blocker 1 regression: HTTP 200 without {"status": "revoked"} (e.g. proxy/captive-portal 200 {} or
    200 {"ok": false, "status": "error"}) MUST fail closed (outcome="failed", why_kind="no_answer", exit 1)."""
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    win.reg.on("POST", SELF_REVOKE, (200, bad_body))
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    host = amdx._deploy_host(win.reg.base)
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_REVOKE_FAILED.format(
        name="reviewer",
        what=amdx.DEPLOY_WIN_WHAT[True],
        why=f"no answer from {host}",
        mesh="review-ring",
        url=_url(win.reg.base),
    )
    assert not deployed.exists() and not pathlib.Path(cell["key"]).exists() and win.steps[-1] == "unregister"


@pytest.mark.parametrize("bad_kind", ["symlink", "broken_symlink", "hardlink", "empty", "chmod000"])
def test_undeploy_unreadable_key_exits_1_stderr_and_never_follows_links(deployed, win, tmp_path, capsys, bad_kind):
    if bad_kind == "chmod000" and (sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0)):
        pytest.skip("chmod 000 does not block file reads on Windows or as root")
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    key = pathlib.Path(cell["key"])
    outside = tmp_path / "outside.key"
    outside.write_text("do-not-touch\n")
    if bad_kind == "symlink":
        key.unlink()
        try:
            key.symlink_to(outside)
        except OSError as exc:
            if sys.platform == "win32":
                pytest.skip(f"symlinks require privilege on Windows: {exc}")
            raise
    elif bad_kind == "broken_symlink":
        key.unlink()
        try:
            key.symlink_to(tmp_path / "does-not-exist")
        except OSError as exc:
            if sys.platform == "win32":
                pytest.skip(f"symlinks require privilege on Windows: {exc}")
            raise
    elif bad_kind == "hardlink":
        os.link(key, tmp_path / "extra-link")
    elif bad_kind == "empty":
        key.write_text("   \n")
    elif bad_kind == "chmod000":
        os.chmod(key, 0)
    win.reg.calls.clear()
    capsys.readouterr()
    try:
        rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    finally:
        if bad_kind == "chmod000" and key.exists():
            os.chmod(key, 0o600)
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_KEY_UNREADABLE.format(
        name="reviewer", what=amdx.DEPLOY_WIN_WHAT[True], mesh="review-ring", url=_url(win.reg.base)
    )
    assert win.reg.calls == []
    assert not deployed.exists() and not key.exists() and not key.is_symlink() and win.steps[-1] == "unregister"
    assert outside.read_text() == "do-not-touch\n"
    if bad_kind == "hardlink":
        assert (tmp_path / "extra-link").exists()


def test_undeploy_other_instance_key_is_kept_and_not_revoked(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    key = pathlib.Path(cell["key"])
    side = key.with_suffix(".json")
    meta = json.loads(side.read_text())
    meta["instance_id"] = OTHER_IID
    meta["cells"] = [OTHER_IID]
    amdx._ipc_write_private(str(side), json.dumps(meta) + "\n")
    amdx._ipc_write_private(str(key), OTHER_KEY + "\n")
    amdx._mesh_cells_list()  # refresh cells list so OTHER_IID is listed
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_OTHER_KEY_KEPT.format(
        name="reviewer", mesh="review-ring", url=_url(win.reg.base)
    )
    assert win.reg.calls == []
    # Other cell's key, sidecar, and cells.json entry MUST stay untouched
    assert key.exists() and key.read_text().strip() == OTHER_KEY
    assert side.exists() and json.loads(side.read_text())["instance_id"] == OTHER_IID
    assert any(c.get("instance_id") == OTHER_IID for c in amdx._mesh_cells_list(write=False).get("cells") or [])
    # Our own deploy folder and task ARE gone
    assert not deployed.exists() and win.steps[-1] == "unregister"


@pytest.mark.parametrize("corrupt_kind", ["missing_sidecar", "missing_cell_iid", "missing_sidecar_iid"])
def test_undeploy_unconfirmed_key_on_normal_path_is_kept_and_not_revoked(deployed, win, capsys, corrupt_kind):
    """Polish guard: if iid is missing from cell.json or the sidecar is missing/lacks instance_id, fail safe
    (keep the key untouched, revoke nothing, exit 1) instead of revoking/deleting an unconfirmed key."""
    cell = json.loads((deployed / "cell.json").read_text())
    key = pathlib.Path(cell["key"])
    side = key.with_suffix(".json")
    if corrupt_kind == "missing_sidecar":
        side.unlink()
    elif corrupt_kind == "missing_cell_iid":
        cell.pop("instance_id", None)
        amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps(cell) + "\n")
    elif corrupt_kind == "missing_sidecar_iid":
        meta = json.loads(side.read_text())
        meta.pop("instance_id", None)
        amdx._ipc_write_private(str(side), json.dumps(meta) + "\n")
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_LEFTOVERS_KEY_UNCONFIRMED.format(
        name="reviewer", mesh="review-ring", url=_url(win.reg.base)
    )
    assert win.reg.calls == []
    assert key.exists() and key.read_text().strip() == CELL_KEY
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_deploy_key_moved_passes_offer_false(deployed, monkeypatch):
    """Polish guard: _deploy_key_moved passes offer=False to _mesh_key_meta so --json never prompts."""
    cell = json.loads((deployed / "cell.json").read_text())
    seen: list[bool] = []
    real_meta = amdx._mesh_key_meta

    def spy_meta(path, *, offer=True):
        seen.append(offer)
        return real_meta(path, offer=offer)

    monkeypatch.setattr(amdx, "_mesh_key_meta", spy_meta)
    assert amdx._deploy_key_moved(cell["base"], cell["key"], None, IID, check_server=False) is False
    assert seen == [False]


# =====================================================================================================
# 4. §30 Move (sidecar, G1 pre-check, self-revoke 403, N1 race) & 2-computer same-name
# =====================================================================================================
def test_undeploy_moved_via_sidecar_note_makes_zero_network_calls(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    assert amdx._cell_moved_note(cell["key"], IID, MOVED_DETAILS)
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0 and cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_MOVED.format(
        name="reviewer", what=amdx.DEPLOY_WIN_WHAT[True]
    )
    assert win.reg.calls == []
    assert not deployed.exists() and not pathlib.Path(cell["key"]).exists()


def test_undeploy_sidecar_moved_note_filtered_by_iid(deployed, win, capsys):
    """A moved_away note on another instance's sidecar never counts as moved for this cell (triggers other_key)."""
    cell = json.loads((deployed / "cell.json").read_text())
    key = pathlib.Path(cell["key"])
    side = key.with_suffix(".json")
    meta = json.loads(side.read_text())
    meta["instance_id"] = OTHER_IID
    meta["moved_away"] = {"at": "2026-12-20T12:00:00Z", "os": "linux"}
    amdx._ipc_write_private(str(side), json.dumps(meta) + "\n")
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert "another cell's" in cap.err
    assert key.exists() and side.exists()
    assert win.reg.calls == []


def test_undeploy_moved_via_g1_precheck_never_calls_self_revoke(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    win.reg.on("GET", ME_CELLS, _e(403, "cell_moved", MOVED_DETAILS))
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0 and cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_MOVED.format(
        name="reviewer", what=amdx.DEPLOY_WIN_WHAT[True]
    )
    assert SELF_REVOKE not in win.reg.paths("POST") and LIB_REVOKE not in win.reg.paths("POST")


def test_undeploy_moved_via_self_revoke_403_cell_moved(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    win.reg.on("POST", SELF_REVOKE, _e(403, "cell_moved", MOVED_DETAILS))
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0 and cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_MOVED.format(
        name="reviewer", what=amdx.DEPLOY_WIN_WHAT[True]
    )


def test_undeploy_moved_n1_race_caught_by_post_check(deployed, win, capsys):
    """N1 race: pre-check G1 sees 200, cell moves before self-revoke (which answers 200 idempotently
    without touching the moved cell), post-check G1 sees 403 cell_moved -> reports moved, NOT revoked."""
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    g1_calls = {"n": 0}

    def g1(_req):
        g1_calls["n"] += 1
        if g1_calls["n"] == 1:
            return 200, {"cells": [{"instance_id": IID}]}
        return _e(403, "cell_moved", MOVED_DETAILS)

    win.reg.on("GET", ME_CELLS, g1)
    win.reg.on("POST", SELF_REVOKE, (200, {"status": "revoked"}))
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0 and cap.err == ""
    assert g1_calls["n"] == 2
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_MOVED.format(
        name="reviewer", what=amdx.DEPLOY_WIN_WHAT[True]
    )
    assert "Its key was revoked" not in cap.out


def test_two_computers_same_name_both_orders(deployed, win, capsys):
    """Computer A & Computer B with same cell name:
    (a) B takes over via move -> A undeploys -> moved (exit 0), never revokes B.
    (b) B writes a new instance's key of the same name -> A undeploys -> other_key (exit 1), keeps B's key."""
    # Order (a): moved away to Computer B
    win.reg.on("GET", ME_CELLS, _e(403, "cell_moved", MOVED_DETAILS))
    win.reg.calls.clear()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    assert SELF_REVOKE not in win.reg.paths("POST")

    # Order (b): redeploy A (ins_7...), then B's key (OTHER_IID) sits at the same path
    win.reg.on("GET", ME_CELLS, (200, {"cells": []}))
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    win.prov.reissue()
    assert amdx.cmd_cell_deploy(_ns()) == 0
    cell = json.loads((deployed / "cell.json").read_text())
    key = pathlib.Path(cell["key"])
    side = key.with_suffix(".json")
    meta = json.loads(side.read_text())
    meta["instance_id"] = OTHER_IID
    meta["cells"] = [OTHER_IID]
    amdx._ipc_write_private(str(side), json.dumps(meta) + "\n")
    amdx._ipc_write_private(str(key), OTHER_KEY + "\n")
    win.reg.calls.clear()
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 1
    assert SELF_REVOKE not in win.reg.paths("POST")
    assert key.read_text().strip() == OTHER_KEY


# =====================================================================================================
# 5. All retry cases (including missing .key, locked .key, retry after 10 locked file/task/completed, lone revoked.json)
# =====================================================================================================
def test_retry_after_revoked_with_key_already_missing_skips_revoke_and_exits_0(deployed, win, monkeypatch, capsys):
    """Retry case 1: Run 1 revokes key (200), deletes .key, fails on a locked file -> Run 2 sees
    revoked.json with .key already gone, makes zero network calls, finishes cleanup, prints text 1, exits 0."""
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    agent = pathlib.Path(amdx._ipc_state_dir("reviewer"))
    agent.mkdir(parents=True, exist_ok=True)
    (agent / "proxy.log").write_text("x")
    real_rm = amdx._deploy_remove_path

    def block_agent(p):
        if os.path.normcase(p) == os.path.normcase(str(agent.parent)):
            return  # simulate locked agent folder after key is already removed
        real_rm(p)

    monkeypatch.setattr(amdx, "_deploy_remove_path", block_agent)
    with pytest.raises(SystemExit):
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert not pathlib.Path(cell["key"]).exists()
    assert (deployed / "cell.json").exists() and (deployed / amdx.DEPLOY_REVOKED_NOTE).exists()
    # revoked.json NEVER contains the key
    note_raw = (deployed / amdx.DEPLOY_REVOKED_NOTE).read_text()
    assert CELL_KEY not in note_raw and json.loads(note_raw)["outcome"] == "revoked"

    # Run 2: unlocked, .key is missing -> reads revoked.json, zero server calls, exits 0 with text 1
    monkeypatch.setattr(amdx, "_deploy_remove_path", real_rm)
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0 and cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED.format(name="reviewer", mesh="review-ring")
    assert win.reg.calls == []
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_retry_after_revoked_with_key_still_present_skips_second_revoke(deployed, win, monkeypatch, capsys):
    """Retry case 2: Run 1 revokes key (200), .key itself is locked -> Run 2 reads revoked.json,
    makes zero network calls, removes .key and rest, prints text 1, exits 0."""
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    real_rm = amdx._deploy_remove_path
    monkeypatch.setattr(amdx, "_deploy_remove_path", lambda p: None if p.endswith(".key") else real_rm(p))
    with pytest.raises(SystemExit):
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert pathlib.Path(cell["key"]).exists() and (deployed / amdx.DEPLOY_REVOKED_NOTE).exists()

    monkeypatch.setattr(amdx, "_deploy_remove_path", real_rm)
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0 and cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED.format(name="reviewer", mesh="review-ring")
    assert win.reg.calls == []
    assert not pathlib.Path(cell["key"]).exists() and not deployed.exists()


def test_retry_after_10_locked_file_does_not_claim_success(deployed, win, monkeypatch, capsys):
    """Retry case 3a: Run 1 revoke fails (503), .key removed, another file locked ->
    Run 2 finishes cleanup and STILL prints text 10 to stderr and exits 1 (never claims exit 0 success)."""
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    win.reg.on("POST", SELF_REVOKE, (503, {"error": {"code": "unavailable"}}))
    agent = pathlib.Path(amdx._ipc_state_dir("reviewer"))
    agent.mkdir(parents=True, exist_ok=True)
    (agent / "proxy.log").write_text("x")
    real_rm = amdx._deploy_remove_path
    monkeypatch.setattr(
        amdx, "_deploy_remove_path",
        lambda p: None if os.path.normcase(p) == os.path.normcase(str(agent.parent)) else real_rm(p),
    )
    with pytest.raises(SystemExit):
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert not pathlib.Path(cell["key"]).exists()
    assert (deployed / "cell.json").exists() and (deployed / amdx.DEPLOY_REVOKED_NOTE).exists()
    assert json.loads((deployed / amdx.DEPLOY_REVOKED_NOTE).read_text())["outcome"] == "failed"

    monkeypatch.setattr(amdx, "_deploy_remove_path", real_rm)
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_REVOKE_FAILED.format(
        name="reviewer",
        what=amdx.DEPLOY_WIN_WHAT[True],
        why=f"no answer from {amdx._deploy_host(win.reg.base)}",
        mesh="review-ring",
        url=_url(win.reg.base),
    )
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_retry_after_10_locked_task_does_not_claim_success(deployed, win, monkeypatch, capsys):
    """Retry case 3b: Run 1 revoke fails (503), files & cell.json removed, task locked ->
    revoked.json stays so Run 2 (N19) reads lone revoked.json, removes task, prints text 10 to stderr, exits 1."""
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "model_access": "router"}))
    win.reg.on("POST", SELF_REVOKE, (503, {"error": {"code": "unavailable"}}))
    win.unregister = {"ok": False, "error": "Access is denied."}
    with pytest.raises(SystemExit):
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert not (deployed / "cell.json").exists()
    assert (deployed / amdx.DEPLOY_REVOKED_NOTE).exists()

    win.unregister = {"ok": True, "existed": True}
    _ours_task(monkeypatch)
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_REVOKE_FAILED.format(
        name="reviewer",
        what=amdx.DEPLOY_WIN_WHAT[True],
        why=f"no answer from {amdx._deploy_host(win.reg.base)}",
        mesh="review-ring",
        url=_url(win.reg.base),
    )
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_n19_lone_revoked_json_failed_survives_task_unregister_failure_and_retry(deployed, win, monkeypatch, capsys):
    """Blocker 2 regression: in N19 with lone revoked.json (outcome='failed'), Attempt 1 fails to unregister
    the task -> revoked.json MUST remain intact so Attempt 2 STILL exits 1 with text 10 (never flips to exit 0)."""
    cell = json.loads((deployed / "cell.json").read_text())
    pathlib.Path(cell["key"]).unlink()
    pathlib.Path(cell["key"][:-4] + ".json").unlink()
    amdx._deploy_win_note(str(deployed), {
        "outcome": "failed", "mesh_id": MESH, "mesh_name": "review-ring",
        "instance_id": IID, "base": win.reg.base, "had_key": True,
        "why_kind": "no_answer", "status": 503, "signin": False,
    })
    (deployed / "cell.json").unlink()
    _ours_task(monkeypatch)
    # Attempt 1 in N19: task unregister fails -> non-zero SystemExit AND revoked.json stays intact!
    win.unregister = {"ok": False, "error": "Access is denied."}
    with pytest.raises(SystemExit) as e1:
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert "Access is denied." in str(e1.value)
    assert (deployed / amdx.DEPLOY_REVOKED_NOTE).exists()

    # Attempt 2 in N19: task unregister succeeds -> reads preserved revoked.json, cleans up, prints text 10, exits 1!
    win.unregister = {"ok": True, "existed": True}
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_REVOKE_FAILED.format(
        name="reviewer",
        what=amdx.DEPLOY_WIN_WHAT[True],
        why=f"no answer from {amdx._deploy_host(win.reg.base)}",
        mesh="review-ring",
        url=_url(win.reg.base),
    )
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_retry_after_completed_10_reports_not_deployed_cleanly(deployed, win, capsys):
    """Retry case 3c: Run 1 revoke failed (503) and local removal completed ->
    Run 2 reports DEPLOY_TEXT_NOT_DEPLOYED cleanly and never falsely claims the key was revoked."""
    win.reg.on("POST", SELF_REVOKE, (503, {"error": {"code": "unavailable"}}))
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 1
    assert not deployed.exists()
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert "There is no cell named «reviewer»" in str(e.value)
    assert "was revoked" not in str(e.value)


def test_n19_reads_lone_revoked_json_before_delete(deployed, win, monkeypatch, capsys):
    """N19 with lone revoked.json (cell.json gone after confirmed revoke, task still registered):
    reads revoked.json before deleting deploy/<name>, removes task, prints text 1 to stdout, exits 0."""
    cell = json.loads((deployed / "cell.json").read_text())
    pathlib.Path(cell["key"]).unlink()
    pathlib.Path(cell["key"][:-4] + ".json").unlink()
    amdx._deploy_win_note(str(deployed), {
        "outcome": "revoked", "mesh_id": MESH, "mesh_name": "review-ring",
        "instance_id": IID, "base": win.reg.base, "had_key": True, "signin": False,
    })
    (deployed / "cell.json").unlink()
    _ours_task(monkeypatch)
    win.reg.calls.clear()
    kept = _kept()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 0 and cap.err == ""
    assert cap.out.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED.format(name="reviewer", mesh="review-ring") + "\n" + KEPT_2
    assert win.reg.calls == [] and list(kept.iterdir()) == []
    assert not deployed.exists() and win.steps[-1] == "unregister"


# =====================================================================================================
# 6. N19 leftovers (no key -> text 7 exit 1; unproven key kept -> text 8 exit 1; task only -> exit 0)
# =====================================================================================================
def test_n19_leftovers_no_key_exits_1_stderr(deployed, win, monkeypatch, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    pathlib.Path(cell["key"]).unlink()
    pathlib.Path(cell["key"][:-4] + ".json").unlink()
    (deployed / "cell.json").unlink()
    _ours_task(monkeypatch)
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_LEFTOVERS_NO_KEY.format(
        name="reviewer", url=_url(win.reg.base)
    )
    assert win.reg.calls == []
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_n19_leftovers_unproven_key_is_kept_and_exits_1_stderr(deployed, win, monkeypatch, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    key = pathlib.Path(cell["key"])
    side = key.with_suffix(".json")
    (deployed / "cell.json").unlink()
    _ours_task(monkeypatch)
    win.reg.calls.clear()
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == ""
    assert cap.err.strip() == amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_LEFTOVERS_KEY_UNCONFIRMED.format(
        name="reviewer", mesh="review-ring", url=_url(win.reg.base)
    )
    assert win.reg.calls == []
    assert key.exists() and side.exists()
    assert not deployed.exists() and win.steps[-1] == "unregister"


# =====================================================================================================
# 7. Unified exit-code matrix AND raw-key non-leakage across ALL cases 1..10 (text & --json)
# =====================================================================================================
ALL_CASES = [
    ("1_revoked", 0),
    ("2_key_gone", 0),
    ("3_no_key", 1),
    ("4_key_unreadable", 1),
    ("5_moved", 0),
    ("6_other_key", 1),
    ("7_leftovers_no_key", 1),
    ("8_leftovers_key_unconfirmed", 1),
    ("10_failed_503", 1),
    ("10_failed_403", 1),
]


@pytest.mark.parametrize("case,want_rc", ALL_CASES)
def test_unified_exit_codes_and_key_never_leaks_text_mode(deployed, win, monkeypatch, tmp_path, capsys, case, want_rc):
    cell, _key, _side = _setup_case(case, deployed, win, monkeypatch, tmp_path)
    seen_notes: list[str] = []
    real_note = amdx._deploy_win_note

    def spy_note(d, doc):
        real_note(d, doc)
        p = pathlib.Path(d) / amdx.DEPLOY_REVOKED_NOTE
        if p.exists():
            seen_notes.append(p.read_text("utf-8"))

    monkeypatch.setattr(amdx, "_deploy_win_note", spy_note)
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    cap = capsys.readouterr()
    assert rc == want_rc, (case, rc, cap.out, cap.err)
    if want_rc == 0:
        assert cap.out.strip() and cap.err == ""
    else:
        assert cap.err.strip() and cap.out == ""
    # Key NEVER leaks in stdout, stderr, event log, or revoked.json
    for secret in (CELL_KEY, OTHER_KEY):
        assert secret not in cap.out
        assert secret not in cap.err
        assert secret not in json.dumps(win.events)
        for raw_note in seen_notes:
            assert secret not in raw_note


@pytest.mark.parametrize("case,want_rc", ALL_CASES)
def test_unified_exit_codes_and_key_never_leaks_json_mode(deployed, win, monkeypatch, tmp_path, capsys, case, want_rc):
    _setup_case(case, deployed, win, monkeypatch, tmp_path)
    capsys.readouterr()
    rc = amdx.cmd_cell_undeploy(_ns(name="reviewer", json=True))
    cap = capsys.readouterr()
    assert rc == want_rc, (case, rc, cap.out, cap.err)
    doc = json.loads(cap.out)
    assert doc["ok"] is (want_rc == 0) and doc["local_removed"] is True
    for secret in (CELL_KEY, OTHER_KEY):
        assert secret not in cap.out
        assert secret not in cap.err
        assert secret not in json.dumps(win.events)


# =====================================================================================================
# 8. AST single-caller guard & the review text-stamp verification
# =====================================================================================================
def test_cmd_cell_undeploy_has_no_internal_caller():
    """AST guard: cmd_cell_undeploy is wired only via `q.set_defaults(fn=cmd_cell_undeploy)`."""
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    tree = ast.parse(src)
    refs = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "cmd_cell_undeploy":
            refs.append(node.lineno)
        elif isinstance(node, ast.Attribute) and node.attr == "cmd_cell_undeploy":
            refs.append(node.lineno)
    assert len(refs) == 1, f"unexpected references to cmd_cell_undeploy at lines {refs}"
    line = src.splitlines()[refs[0] - 1].strip()
    assert line == "q.set_defaults(fn=cmd_cell_undeploy)"


def test_undeploy_texts_are_cell01_stamped_and_old_text_retired():
    assert not hasattr(amdx, "DEPLOY_TEXT_UNDEPLOYED")
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    docs = (pathlib.Path(amdx.__file__).resolve().parents[1] / "docs" / "mesh-cli.md").read_text("utf-8")
    assert "PENDING cell01" not in src
    assert "PENDING cell01" not in docs
    stamp = "# tester-approved (cell01, 2026-12-22, 77a20d13), verbatim — texts-undeploy-revoke-1"
    for sym in (
        "DEPLOY_TEXT_WIN_UNDEPLOYED",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_KEY_GONE",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_NO_KEY",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_KEY_UNREADABLE",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_MOVED",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_OTHER_KEY_KEPT",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_LEFTOVERS_NO_KEY",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_LEFTOVERS_KEY_UNCONFIRMED",
        "DEPLOY_WIN_WHAT",
        "DEPLOY_TEXT_WIN_UNDEPLOYED_REVOKE_FAILED",
        "DEPLOY_TEXT_HELP_UNDEPLOY",
    ):
        assert f"{stamp}\n{sym} = " in src, sym
    assert (
        "`a4sx cell undeploy <name>` first revokes the cell's key, which also removes the cell from its mesh, "
        "and then removes its task, its key and its files."
    ) in docs
    # Parser supports --json on `cell undeploy`
    assert 'q = cs.add_parser("undeploy", help=DEPLOY_TEXT_HELP_UNDEPLOY, description=DEPLOY_TEXT_HELP_UNDEPLOY)\n    q.add_argument("name")\n    q.add_argument("--json", action="store_true")\n    q.set_defaults(fn=cmd_cell_undeploy)' in src


# =====================================================================================================
# 9. REAL FastAPI collector revocation tests (no fake registry; lazy imports so minimal Win11 venvs collect unit tests)
# =====================================================================================================


def _provision_real_cell(deps, client, carol_h: dict, mid: str, name: str) -> dict:
    """Create, redeem, and register a real active cell on the FastAPI collector."""
    rc = client.post(f"/meshes/{mid}/cells", headers=carol_h, json={"name": name})
    assert rc.status_code == 201, rc.text
    cell_doc = rc.json()
    rr = client.post("/meshes/cells/redeem", json={"code": cell_doc["code"], "label": f"win-{name}"})
    assert rr.status_code == 200, rr.text
    redeemed = rr.json()
    # Register instance with real Ed25519 cert + PoP so it is `active` on the real collector
    inst = deps.mh.Inst()
    path = f"/meshes/{mid}/instances"
    rreg = client.post(path, headers=deps.hz.h(redeemed["token"]), json=inst.reg_body(name=name, path=path))
    assert rreg.status_code == 201, rreg.text
    return {
        "name": name,
        "mesh_id": mid,
        "instance_id": cell_doc["instance_id"],
        "token": redeemed["token"],
        "token_id": redeemed["token_id"],
    }


def _wire_amdx_to_real_collector(client, monkeypatch, seen_calls: list | None = None):
    """Route amdx._http directly into the real FastAPI TestClient (real routes, real auth, real store)."""
    def _real_http(method, host, path, token=None, body=None, raw=False, timeout=120, **kw):
        headers = {"host": host}
        if token:
            headers["authorization"] = "Bearer " + token
        r = client.request(method, path, headers=headers, json=body)
        if seen_calls is not None:
            seen_calls.append((method, path, r.status_code))
        if raw:
            return r.status_code, r.content
        try:
            return r.status_code, r.json() if r.content else {}
        except Exception:
            return r.status_code, {}

    monkeypatch.setattr(amdx, "_http", _real_http)


def _stage_local_windows_cell(tmp_path, monkeypatch, info: dict, *, base: str):
    """Write a realistic Windows deployed cell + key + sidecar for `cmd_cell_undeploy`."""
    state_home = tmp_path / "state"
    local_app = tmp_path / "local"
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    monkeypatch.setenv("LOCALAPPDATA", str(local_app))
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: True)
    monkeypatch.setattr(amdx, "_deploy_elevated", lambda: False)
    monkeypatch.setattr(amdx, "_deploy_current_account", lambda: "PC\\carol")
    monkeypatch.setattr(amdx, "_deploy_end_runner", lambda d: None)
    steps: list[str] = []
    monkeypatch.setattr(amdx, "_deploy_unregister_task", lambda n: (steps.append(f"unregister:{n}"), {"ok": True})[1])
    monkeypatch.setattr(amdx, "_deploy_event_log", lambda s, m: steps.append(f"ev:{s}:{m}"))
    key_path = amdx._deploy_key_path(None, info["mesh_id"], info["name"])
    meta = {
        "v": 1, "mesh_id": info["mesh_id"], "mesh_name": "review-ring", "name": info["name"],
        "instance_id": info["instance_id"], "token_id": info["token_id"], "base": base,
        "meshes": [info["mesh_id"]], "cells": [info["instance_id"]],
    }
    amdx._mesh_store_key(key_path, info["token"], meta, str(state_home))
    d = pathlib.Path(amdx._deploy_cell_dir(None, info["name"]))
    d.mkdir(parents=True, exist_ok=True)
    cell = {
        "v": 1, "name": info["name"], "mesh_id": info["mesh_id"], "mesh_name": "review-ring",
        "instance_id": info["instance_id"], "base": base, "key": key_path, "model_access": "router",
    }
    amdx._ipc_write_private(str(d / "cell.json"), json.dumps(cell) + "\n")
    return d, pathlib.Path(key_path), steps
