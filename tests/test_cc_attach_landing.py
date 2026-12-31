"""`cell attach`: where an approved cell lands, and who approved it.

- with `--mesh` the cell must be in exactly that mesh, compared by its id; else its key is given back first and nothing
  is stored, bound or started;
- the attached answer names the mesh and the approver; the link and the code come with one warning;
- a newer `cell attach` of the same session replaces an older claim;
- Python and Go say the same (the last test runs both, with their real detached pollers, against a loopback server).
"""
from __future__ import annotations

import json
import os
import pathlib
import time

import pytest

from tests.cli_contract import ClaudeHost, StubRegistryServer, reap_claim_pollers
from tests.test_cc_attach_cli import (IID_NEW, _attach, _attach_dir, _claim_posts, _files_with, _poll,  # noqa: F401
                                      cca)
from tests.test_cli_go_m2b_attach import env, go_bin, py_bin  # noqa: F401
from tests.test_cli_mesh_cell_claim import (CLM, KEY, SECRET, USER_CODE, _approved, _claim_server,  # noqa: F401
                                            _host_name)
from tests.test_cli_mesh_cell_first import IID, _empty_xdg, _no_argv_codes, _store_cell  # noqa: F401
from tests.test_cli_mesh_registry import INVITE, MESH, OTHER, amdx, host, reg  # noqa: F401
from tests.test_cli_cells_profiles_json import procs  # noqa: F401

REMOVED = "This cell was approved for the mesh «{got}», not for «{want}». It was removed again, and nothing was stored."
KEPT = ("This cell was approved for the mesh «{got}», not for «{want}». Nothing was stored here, but the cell couldn't "
        "be removed. Remove it on the page of that mesh.")
NO_MESH = "This cell was approved without a mesh, not for «{want}». It was removed again, and nothing was stored."
NO_MESH_KEPT = ("This cell was approved without a mesh, not for «{want}». It wasn't stored here, and a4sx couldn't confirm "
                "that it was removed. Remove it in the mesh console, http://{base}/meshes?tab=cells.")
UNKNOWN = ("The server didn't say who approved it. Check this cell in the mesh console: http://{base}/meshes?tab=cells. "
           "If it isn't in your list there, check that you're signed in with the right account. If you are, someone else "
           f"may have approved it: run `{amdx.PROG} mesh cell stop work-station`, then `{amdx.PROG} mesh cell forget "
           "work-station` to end it here.")
KEEP_PRIVATE = "Don't give this link or code to anyone. Whoever approves it can write to this session."


def _revokes(reg):  # noqa: F811
    return [c for c in reg.calls if c.method == "POST" and c.path.endswith("/self/revoke")]


def _nothing_kept(cca):  # noqa: F811
    assert _files_with(cca.reg.home, KEY) == [] and cca.started == []
    assert not (_attach_dir(cca.reg) / "bindings.json").exists()
    keys = cca.reg.home / "state" / "a4sx" / "keys" / "cells"
    assert [p for p in keys.rglob("*") if p.is_file()] == []


def _status(reg) -> dict:  # noqa: F811
    return json.loads(next((_attach_dir(reg) / "claims").glob("*.json")).read_text())


@pytest.mark.parametrize("answer,got", [
    (_approved(mesh=OTHER, mesh_name="review-ring"), OTHER),     # the name of the wanted mesh, another id
    (_approved(mesh=MESH.upper().replace("MSH_", "msh_") + "X"), MESH.upper().replace("MSH_", "msh_") + "X"),
    (_approved(mesh=None), None),                          # it names no mesh
])
@pytest.mark.parametrize("revoked", [True, False])
def test_another_mesh_is_given_back_before_anything_is_stored(cca, capsys, monkeypatch, answer, got, revoked):  # noqa: F811
    _claim_server(cca.reg, (200, answer))
    if not revoked:
        cca.reg.on("POST", "/meshes/cells/self/revoke", (500, {"error": {"code": "internal"}}))
    _attach(capsys, mesh=MESH)
    never = []
    for fn in ("_mesh_store_key", "_mesh_cells_list_set", "_cca_bind", "_cell_attach_store"):
        monkeypatch.setattr(amdx, fn, lambda *a, _fn=fn, **k: never.append(_fn))
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    assert never == [] and [c.auth for c in _revokes(cca.reg)][:1] == [f"Bearer {KEY}"]
    _nothing_kept(cca)
    want = ((REMOVED if revoked else KEPT) if got else (NO_MESH if revoked else NO_MESH_KEPT)).format(
        got=got, want=MESH, base=cca.reg.base)
    assert revoked or "removed again" not in want                   # never said without the server's confirmation
    rc, doc, *_ = _attach(capsys)
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [want]}


def test_ctrl_c_while_giving_it_back_stores_nothing_and_says_so(cca, capsys, monkeypatch):  # noqa: F811
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    _attach(capsys, mesh=MESH)

    def stop(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(amdx, "_mesh_cell_revoke_new", stop)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    _nothing_kept(cca)
    assert _status(cca.reg)["text"] == KEPT.format(got=OTHER, want=MESH)


@pytest.mark.parametrize("kw,stdin", [({}, None), ({"join": "-"}, INVITE + "\n")])
def test_without_mesh_the_person_chooses(cca, capsys, monkeypatch, kw, stdin):  # noqa: F811
    import io
    _claim_server(cca.reg, (200, _approved(mesh=OTHER)))
    if stdin:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    rc, doc, *_ = _attach(capsys, **kw)
    assert rc == 0, doc
    assert json.loads(cca.spawned[0].stdin)["want_mesh"] is None
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 0 and _revokes(cca.reg) == []


@pytest.mark.parametrize("want", ["", "review-ring", "MSH_1", MESH + "\n", 7, ["x"], False])
def test_the_poller_refuses_a_job_whose_mesh_is_no_mesh_id(cca, capsys, monkeypatch, want):  # noqa: F811
    _claim_server(cca.reg, (200, _approved()))
    _attach(capsys, mesh=MESH)
    job = json.loads(cca.spawned[0].stdin)
    assert _poll(monkeypatch, json.dumps({**job, "want_mesh": want}).encode()) == 2
    assert not [c for c in cca.reg.calls if c.method == "GET" and c.path.startswith("/meshes/cells/claim/")]


@pytest.mark.parametrize("label,shown", [
    ("Ada", "Ada"),
    ("A\u202eda\x1b[31m\u200b\n", "Ada[31m"),
    ("Bob», approved by «Ada", "Bob, approved by Ada"),
    ("x" * 300, "x" * 64),
    (None, None), ("", None), (" \u202e\u2066 ", None), ("«»", None),
])
def test_the_attached_answer_names_mesh_and_approver(cca, capsys, monkeypatch, label, shown):  # noqa: F811
    _claim_server(cca.reg, (200, _approved(label=label)))
    _attach(capsys, mesh=MESH)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 0
    done = amdx.CELL_ATTACH_TEXT_DONE.format(cell="work-station", mesh="review-ring")
    now = [UNKNOWN.format(base=cca.reg.base)] if shown is None else [
        f"This session is now the cell «work-station» in the mesh «review-ring», approved by «{shown}»."]
    for kw in ({}, {"agent_as": "work-station"}, {"agent_as": "work-station", "mesh": MESH}):   # also a stored cell
        rc, doc, *_ = _attach(capsys, **kw)
        assert rc == 0 and doc["say"] == [done, amdx.CELL_ATTACH_TEXT_SECOND_CHAT] + now, kw


def test_the_console_address_is_never_the_servers_word(cca, capsys, monkeypatch):  # noqa: F811
    answer = {**_approved(label=None), "base": "evil.example", "url": "https://evil.example/x"}
    answer["landing"] = {**answer["landing"], "url": "https://evil.example/y", "console_url": "https://evil.example/z"}
    _claim_server(cca.reg, (200, answer))
    _attach(capsys, mesh=MESH)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 0
    _rc, doc, *_ = _attach(capsys)
    assert doc["say"][-1] == UNKNOWN.format(base=cca.reg.base) and "evil" not in json.dumps(doc)


def test_a_sidecar_of_another_cell_names_nobody(cca, capsys, monkeypatch):  # noqa: F811
    _claim_server(cca.reg, (200, _approved()))
    _attach(capsys, mesh=MESH)
    _poll(monkeypatch, cca.spawned[0].stdin)
    e = {"name": "work-station", "mesh_id": MESH, "mesh_name": "review-ring", "instance_id": IID_NEW}
    assert "approved by «Ada" in amdx._cell_attach_now_text(e)
    side = pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station")[:-4] + ".json")
    meta = json.loads(side.read_text())
    side.write_text(json.dumps({**meta, "approved_by": ""}))
    monkeypatch.setenv("A4SX_BASE", "127.0.0.1:9")                  # the cell's own server, not the one in effect now
    assert amdx._cell_attach_now_text(e) == UNKNOWN.format(base=cca.reg.base)
    del meta["approved_by"]
    side.write_text(json.dumps(meta))                               # stored by an older version: nothing is claimed
    assert amdx._cell_attach_now_text(e) is None
    side.write_text(json.dumps({**meta, "approved_by": "Ada"}))
    assert amdx._cell_attach_now_text({**e, "instance_id": "ins_" + "9" * 32}) is None
    assert amdx._cell_attach_now_text({**e, "name": "../x"}) is None


def test_a_cell_list_that_cant_be_read_gives_the_long_commands(cca, capsys, monkeypatch):  # noqa: F811
    _claim_server(cca.reg, (200, _approved(label=None)))
    _attach(capsys, mesh=MESH)
    _poll(monkeypatch, cca.spawned[0].stdin)
    e = {"name": "work-station", "mesh_id": MESH, "mesh_name": "review-ring", "instance_id": IID_NEW}
    assert amdx._cell_attach_now_text(e) == UNKNOWN.format(base=cca.reg.base)

    def unreadable():
        raise OSError("no")
    monkeypatch.setattr(amdx, "_mesh_cells_list_read", unreadable)
    text = amdx._cell_attach_now_text(e)
    assert all(f"`{amdx.PROG} mesh cell {c} work-station --mesh {MESH}`" in text for c in ("stop", "forget")), text


def test_the_warning_is_shown_once_next_to_the_code(cca, capsys):  # noqa: F811
    _claim_server(cca.reg, (200, {"status": "pending"}))
    _rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert doc["say"].count(KEEP_PRIVATE) == 1
    assert doc["say"][doc["say"].index(amdx.MESH_TEXT_CLAIM_CODE.format(code=USER_CODE)) + 1] == KEEP_PRIVATE
    _rc, _doc, _out, err = _attach(capsys, mesh=MESH, json=False)
    assert err.count(KEEP_PRIVATE) == 1


def _second_claim(reg):  # noqa: F811
    clm2 = "clm_" + "b" * 32
    reg.on("POST", r"/meshes/cells/claim", (201, {"claim_id": clm2, "user_code": "QRST-6789", "poll_secret": SECRET,
                                                  "expires_in": 600}))
    return clm2


def _expire_poller(cca):  # noqa: F811
    """Mark the current claim's poller as no longer live so a follow-up `--mesh` attach may open a new claim (#3733)."""
    p = next((_attach_dir(cca.reg) / "claims").glob("*.json"))
    d = json.loads(p.read_text())
    d["poller_pid"] = 0
    p.write_text(json.dumps(d))


def test_a_waiting_claim_for_any_mesh_isnt_shown_for_a_named_one(cca, capsys):  # noqa: F811
    _claim_server(cca.reg, (200, {"status": "pending"}))
    _attach(capsys)
    clm2 = _second_claim(cca.reg)
    # #3733: while the first claim's poller is still live, --mesh MESH refuses without posting a second claim.
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert rc == 1 and doc["state"] == "failed" and len(_claim_posts(cca.reg)) == 1
    assert amdx.CELL_ATTACH_TEXT_PENDING_OTHER in doc["say"]
    # Once the first poller is gone, --mesh MESH opens a fresh claim for MESH.
    _expire_poller(cca)
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert rc == 0 and doc["verification_url"].endswith("#" + clm2 + "&from=claude-code") and doc["mesh_id"] == MESH
    assert json.loads(cca.spawned[1].stdin)["want_mesh"] == MESH and len(_claim_posts(cca.reg)) == 2
    rc, doc, *_ = _attach(capsys, mesh=MESH)                       # the same mesh again: the same claim
    assert doc["verification_url"].endswith("#" + clm2 + "&from=claude-code") and len(_claim_posts(cca.reg)) == 2


@pytest.mark.parametrize("answer", [_approved(mesh=OTHER), {"status": "denied"}])
def test_an_older_claim_answered_later_changes_nothing(cca, capsys, monkeypatch, answer):  # noqa: F811
    _claim_server(cca.reg, (200, answer))
    _attach(capsys)
    _expire_poller(cca)
    clm2 = _second_claim(cca.reg)
    _attach(capsys, mesh=MESH)
    before = _status(cca.reg)
    assert before["verification_url"].endswith("#" + clm2)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1           # the first claim's poller
    _nothing_kept(cca)
    assert _status(cca.reg) == before and len(_revokes(cca.reg)) == (1 if "token" in answer else 0)


@pytest.mark.skipif(os.name == "nt", reason="the link a4sx.py needs POSIX here")
@pytest.mark.parametrize("mesh,revoke,text", [
    (OTHER, (200, {"status": "revoked"}), REMOVED), (OTHER, (500, {}), KEPT),
    (None, (200, {"status": "revoked"}), NO_MESH), (None, (500, {}), NO_MESH_KEPT)])
def test_python_and_go_say_the_same(env, monkeypatch, py_bin, go_bin, mesh, revoke, text):  # noqa: F811
    seen = []
    for impl, binary in (("python", py_bin), ("go", go_bin)):
        monkeypatch.setenv("A4SX_CLI_IMPL", impl)
        monkeypatch.setenv("A4SX_CLI_BIN", binary)
        with StubRegistryServer() as srv, ClaudeHost(env, f"landing-{impl}") as session:
            srv.on("POST", r"/meshes/cells/claim", (201, {"claim_id": CLM, "user_code": USER_CODE,
                                                          "poll_secret": SECRET, "expires_in": 600}))
            srv.on("GET", rf"/meshes/cells/claim/{CLM}", (200, _approved(mesh=mesh)))
            srv.on("POST", r"/meshes/cells/self/revoke", revoke)
            fake, _ = env.install_fake_claude(rc=0)
            e = {"A4SX_BASE": srv.base, "PATH": str(fake)}
            try:
                r = session.run(["cell", "attach", "--mesh", MESH, "--json"], env=e)
                doc = r.json()
                end = time.monotonic() + 20
                while doc["state"] == "approve_in_browser" and time.monotonic() < end:
                    assert KEEP_PRIVATE in doc["say"]
                    time.sleep(0.2)
                    r = session.run(["cell", "attach", "--json"], env=e)
                    doc = r.json()
                calls = [c.path for c in srv.snapshot_calls() if c.path.endswith("/self/revoke")]
                doc["say"] = [x.replace(srv.base, "SERVER") for x in doc["say"]]
                seen.append((r.returncode, doc, calls))
                assert not any(KEY in p.read_text(errors="replace") for p in env.tmp_path.rglob("*") if p.is_file())
            finally:
                reap_claim_pollers(env.attach_dir)
    assert seen[0] == seen[1]
    assert seen[0][:2] == (1, {"v": 1, "state": "failed", "say": [text.format(got=mesh, want=MESH, base="SERVER")]})
