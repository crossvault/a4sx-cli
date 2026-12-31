"""`cell attach`: only the link that was shown last for a session counts.

The claim status file names the claim a session waits for. A poller takes an approval only while that file is there and
names its own claim; else the key is given back, and nothing is stored, bound or started.
"""
from __future__ import annotations

import json
import os
import sys
import threading

import pytest

from tests.test_cc_attach_cli import HOST, _attach, _attach_dir, _poll, cca  # noqa: F401
from tests.test_cc_attach_landing import _expire_poller, _nothing_kept, _revokes, _second_claim  # noqa: F401
from tests.test_cli_mesh_cell_claim import KEY, _approved, _claim_server, _host_name  # noqa: F401
from tests.test_cli_mesh_cell_first import _empty_xdg, _no_argv_codes, _store_cell  # noqa: F401
from tests.test_cli_mesh_registry import MESH, OTHER, amdx, host, reg  # noqa: F401
from tests.test_cli_cells_profiles_json import procs  # noqa: F401

from tests._win_hold import held

IID_2 = "ins_" + "2" * 32


def _file(cca):  # noqa: F811
    return next((_attach_dir(cca.reg) / "claims").glob("*.json"))


def _bound(cca) -> list:  # noqa: F811
    p = _attach_dir(cca.reg) / "bindings.json"
    return [v["mesh_id"] for v in json.loads(p.read_text())["sessions"].values()] if p.exists() else []


def test_an_older_link_no_longer_counts_after_the_newer_one_attached(cca, capsys, monkeypatch):  # noqa: F811
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    _attach(capsys)
    _expire_poller(cca)
    clm2 = _second_claim(cca.reg)
    cca.reg.on("GET", f"/meshes/cells/claim/{clm2}", (200, {**_approved(mesh=MESH, iid=IID_2), "token": KEY[:-1] + "2"}))
    _attach(capsys, mesh=MESH)
    assert _poll(monkeypatch, cca.spawned[1].stdin) == 0 and _bound(cca) == [MESH]
    rc, doc, *_ = _attach(capsys)                                  # the answer that ends the claim's status file
    assert (rc, doc["state"], doc["mesh_id"]) == (0, "attached", MESH)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1           # now the first link is approved
    assert _bound(cca) == [MESH] and len(_revokes(cca.reg)) == 1
    assert not (cca.reg.home / "state" / "a4sx" / "keys" / "cells" / OTHER).exists()


@pytest.mark.parametrize("damage", [
    lambda p: p.unlink(), lambda p: p.write_text(""), lambda p: p.write_text("{"), lambda p: p.write_text("[]"),
    lambda p: p.write_text(json.dumps({"v": 1, "state": "approve_in_browser"})),
    lambda p: p.write_text(json.dumps({"v": 1, "state": "approve_in_browser", "verification_url": 7})),
    lambda p: p.write_text(json.dumps({"v": 1, "state": "approve_in_browser", "verification_url": "http://x/#clm_1"}))],
    ids=["missing", "empty", "cut", "list", "no-url", "bad-url", "other"])
def test_a_status_file_that_doesnt_name_this_claim_ends_it(cca, capsys, monkeypatch, damage):  # noqa: F811
    _claim_server(cca.reg, (200, _approved()))
    _attach(capsys)
    damage(_file(cca))
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    _nothing_kept(cca)
    assert [c.auth for c in _revokes(cca.reg)] == [f"Bearer {KEY}"]


def test_attaching_a_stored_cell_ends_the_waiting_link(cca, capsys, monkeypatch):  # noqa: F811
    _store_cell(mesh=MESH)
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    _attach(capsys)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert (rc, doc["state"]) == (0, "attached"), doc
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    assert _bound(cca) == [MESH] and len(_revokes(cca.reg)) == 1


def test_it_looks_again_right_before_storing(cca, capsys, monkeypatch):  # noqa: F811
    _claim_server(cca.reg, (200, _approved()))
    _attach(capsys)
    keep = amdx._mesh_claim_keep_stored_key

    def slow(*a, **k):                                             # a newer link while the server is being asked
        amdx._cell_attach_claim_status_write(amdx._cca_session_for(amdx._cca_host()), {
            "state": "approve_in_browser", "verification_url": "http://x/meshes/claim#clm_" + "b" * 32})
        return keep(*a, **k)
    monkeypatch.setattr(amdx, "_mesh_claim_keep_stored_key", slow)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    _nothing_kept(cca)
    assert len(_revokes(cca.reg)) == 1


def test_attaching_from_a_terminal_ends_the_waiting_link_too(cca, capsys, monkeypatch):  # noqa: F811
    _store_cell(mesh=MESH)
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    _attach(capsys, agent_as="reviewer")
    sid = amdx._cca_session_for(HOST)
    amdx._cell_attach_claim_status_write(sid, {"state": "approve_in_browser", "verification_url": "http://x/#clm_1"})
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert (rc, doc["state"]) == (0, "attached"), doc
    assert amdx._cell_attach_claim_status_read(sid) is None


@pytest.mark.parametrize("confirmed", [True, False])
def test_a_late_approval_that_stays_on_the_server_is_said_once(cca, capsys, monkeypatch, confirmed):  # noqa: F811
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    if not confirmed:
        cca.reg.on("POST", "/meshes/cells/self/revoke", (500, {"error": {"code": "internal"}}))
    _attach(capsys)
    _expire_poller(cca)
    _second_claim(cca.reg)
    _attach(capsys, mesh=MESH)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    _nothing_kept(cca)
    want = ("An earlier link of this session was approved too late. Its cell wasn't stored here and can't reach this session, "
            "but a4sx couldn't confirm that it was removed. If you approved it, remove it in the mesh console, "
            f"http://{cca.reg.base}/meshes?tab=cells. If you didn't, someone else used that link.")
    said = [_attach(capsys, mesh=MESH)[1] for _ in range(2)]
    assert [d["state"] for d in said] == ["approve_in_browser"] * 2
    assert [d["say"].count(want) for d in said] == [0 if confirmed else 1, 0]


@pytest.mark.parametrize("name", ["\u2800", "\u2800 \u2800", "\u3164", "\u115f\u1160", "\uffa0", "\u0301", "\ufe0f", "«\u2800»",
                                  "\U0001d159", "\u200b"])
def test_a_name_that_shows_nothing_is_no_name(cca, capsys, monkeypatch, name):  # noqa: F811
    _claim_server(cca.reg, (200, _approved(label=name)))
    _attach(capsys)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 0
    say = "\n".join(_attach(capsys)[1]["say"])
    assert "The server didn't say who approved it." in say and "approved by" not in say


@pytest.mark.parametrize("name", ["Ada", "7", "李", "Ж", "🙂", "-", "e\u0301"])
def test_a_name_that_can_be_seen_is_kept(name):
    assert amdx._cell_attach_person(name) == name


@pytest.mark.parametrize("confirmed", [True, False])
@pytest.mark.parametrize("over,old,new", [
    ({"meshes": [MESH, OTHER]}, "the server answered with a key that is not a key for one cell; it was revoked and nothing "
     "was stored", "the server's answer doesn't hold a key for exactly one cell. Nothing was stored, and a4sx couldn't "
     "confirm that the key was revoked. Check your cells in the mesh console, {url}."),
    ({"cell_name": "a" * 60}, f"the cell's name «{'a' * 60}» has more than 48 characters, more than a session name may have "
     "here; its key was revoked and nothing was stored", f"the cell's name «{'a' * 60}» has more than 48 characters, more "
     "than a session name may have here. Nothing was stored, and a4sx couldn't confirm that its key was revoked. Remove the "
     "cell in the mesh console, {url}.")], ids=["two-meshes", "long-name"])
def test_revoked_is_said_only_when_it_was(cca, capsys, monkeypatch, over, old, new, confirmed):  # noqa: F811
    _claim_server(cca.reg, (200, _approved(**over)))
    if not confirmed:
        cca.reg.on("POST", "/meshes/cells/self/revoke", (500, {"error": {"code": "internal"}}))
    _attach(capsys)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    _nothing_kept(cca)
    want = old if confirmed else new.format(url=f"http://{cca.reg.base}/meshes?tab=cells")
    assert _attach(capsys)[1] == {"v": 1, "state": "failed", "say": [want]}


def _no(monkeypatch, owner, name, path):
    """`path` is there, but this call can't use it: an error that no system waits for."""
    real = getattr(owner, name)

    def no(p, *a, **k):
        if os.fspath(p) == str(path):
            raise OSError(5, "Input/output error", str(p))
        return real(p, *a, **k)
    monkeypatch.setattr(owner, name, no)


def test_a_status_file_that_cant_be_read_is_not_written_over(cca, capsys, monkeypatch):  # noqa: F811
    _claim_server(cca.reg, (200, _approved()))
    sid = _attach(capsys)[1]["session_id"]
    before = _file(cca).read_bytes()
    with monkeypatch.context() as m:
        _no(m, amdx, "pf_open_regular", _file(cca))
        for only in (None, "approve_in_browser"):
            with pytest.raises(amdx.ConfigError, match="^cannot read "):
                amdx._cell_attach_claim_status_write(sid, {"poller_pid": 7}, only_if_state=only)
    assert _file(cca).read_bytes() == before


@pytest.mark.parametrize("how", ["here", "terminal"])
def test_attaching_stops_when_the_link_file_cant_be_removed(cca, capsys, monkeypatch, how):  # noqa: F811
    _store_cell(mesh=MESH)
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    if how == "here":
        _attach(capsys)
    else:
        _attach(capsys, agent_as="reviewer")
        amdx._cell_attach_claim_status_write(amdx._cca_session_for(HOST), {
            "state": "approve_in_browser", "verification_url": "http://x/#clm_1"})
        monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    f, bound, n = _file(cca), _bound(cca), len(cca.spawned)
    _no(monkeypatch, os, "remove", f)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and "cannot write " in doc["say"][0], doc
    assert f.exists() and _bound(cca) == bound and len(cca.spawned) == n
    if how == "here":   # that link has ended: an approval goes back
        assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
        assert _bound(cca) == [] and [c.auth for c in _revokes(cca.reg)] == [f"Bearer {KEY}"]


@pytest.mark.skipif(sys.platform != "win32", reason="another program's hold on Windows")
@pytest.mark.parametrize("hold", ["alone", "kept"])
def test_the_attach_stops_and_the_link_has_ended(cca, capsys, monkeypatch, hold):  # noqa: F811
    """Another program holds the link file. An approval of that link goes back."""
    _store_cell(mesh=MESH)
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    _attach(capsys)
    with held(_file(cca), hold):
        rc, doc, *_ = _attach(capsys, agent_as="reviewer")
        assert rc == 1 and _bound(cca) == [], doc
        assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1   # nor when the file is free again
    assert _bound(cca) == [] and [c.auth for c in _revokes(cca.reg)] == [f"Bearer {KEY}"] * 2
    assert not (cca.reg.home / "state" / "a4sx" / "keys" / "cells" / OTHER).exists()
    clm2 = _second_claim(cca.reg)   # a new link counts
    cca.reg.on("GET", f"/meshes/cells/claim/{clm2}", (200, {**_approved(mesh=MESH, iid=IID_2), "token": KEY[:-1] + "2"}))
    assert _attach(capsys)[1]["state"] == "approve_in_browser"
    assert _poll(monkeypatch, cca.spawned[1].stdin) == 0 and _bound(cca) == [MESH]


@pytest.mark.skipif(sys.platform != "win32", reason="another program's hold on Windows")
@pytest.mark.parametrize("what", ["approval", "end"])
def test_a_status_file_held_for_a_moment_is_waited_for(cca, capsys, monkeypatch, what):  # noqa: F811
    _store_cell(mesh=MESH)
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    _attach(capsys)
    f, up, name = _file(cca), threading.Event(), {"approval": "_cell_attach_claim_current",
                                                  "end": "_cell_attach_claim_status_drop"}[what]

    def hold():
        with held(f, "alone" if what == "approval" else "kept"):
            up.set()
            threading.Event().wait(0.8)   # (time.sleep is off here)
    th, real = threading.Thread(target=hold), getattr(amdx, name)

    def then(*a, **k):   # held from the moment the file is looked at
        if not up.is_set():
            th.start()
            assert up.wait(20)
        return real(*a, **k)
    monkeypatch.setattr(amdx, name, then)
    if what == "approval":
        assert _poll(monkeypatch, cca.spawned[0].stdin) == 0 and _bound(cca) == [OTHER] and not _revokes(cca.reg)
    else:
        assert _attach(capsys, agent_as="reviewer")[1]["state"] == "attached" and not f.exists()
    th.join()
