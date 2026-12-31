"""`cell attach --mesh Y` in a session that is a cell in mesh X already: it stops, says so and changes nothing (it used
to ignore Y and report success for X). The cases are in tests/fixtures/attach_other_mesh.json; the Go CLI runs the
same ones (ipcproxy-go/internal/attachcmd/other_mesh_test.go)."""
from __future__ import annotations

import json
import pathlib

import pytest

from tests.test_cc_attach_cli import ME, ME_START, _attach, _attach_dir, _claim_posts, cca  # noqa: F401
from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _empty_xdg, _no_argv_codes, _store_cell  # noqa: F401
from tests.test_cli_mesh_cell_claim import _claim_server, _host_name, seen_http  # noqa: F401

FIX = json.loads((pathlib.Path(__file__).parent / "fixtures" / "attach_other_mesh.json").read_text(encoding="utf-8"))
MESHES, NAMES, TEXTS = FIX["meshes"], FIX["mesh_names"], FIX["texts"]
SID = "sess-1"
LINK = "http://127.0.0.1/meshes/claim#clm_" + "e" * 32


def _tree(root: pathlib.Path) -> dict:
    return {str(p.relative_to(root)): p.read_bytes() if p.is_file() else None for p in sorted(root.rglob("*"))}


def _iid(name: str, mesh: str) -> str:
    return "ins_" + (name + mesh).encode().hex().ljust(32, "0")


def _setup(cca, case):  # noqa: F811
    b = case["bound"]
    cells = [tuple(x) for x in case["stored"]] + ([(b["cell"], b["mesh"])] if b and b["key_here"] else [])
    for i, (name, mesh) in enumerate(cells):
        _store_cell(name, mesh=MESHES[mesh], iid=_iid(name, mesh), key="ge_read_" + str(i) * 52, mesh_name=NAMES[mesh])
    via = b["via"] if b else "host"
    if via == "session":   # Claude Code's own record names the session; a4sx has no registration of this process
        d = cca.reg.home / "claude-cfg" / "sessions"
        d.mkdir(parents=True)
        (d / f"{ME}.json").write_text(json.dumps({"sessionId": SID, "procStart": ME_START}))
    elif via == "host":
        amdx._cca_register((ME, ME_START), SID, "startup", "/")
    if b:
        amdx._cca_bind(SID, {"name": b["cell"], "instance_id": _iid(b["cell"], b["mesh"]),
                             "mesh_id": MESHES[b["mesh"]], "mesh_name": NAMES[b["mesh"]]}, "/")
    if via == "fork":
        amdx._cca_register((ME, ME_START), SID, "fork", "/")
    p = case["pending"]
    if p:
        amdx._cell_attach_claim_status_write(SID, {
            "state": "approve_in_browser", "verification_url": LINK, "user_code": "AAAA-BBBB",
            "expires_at": "2099-01-01T00:00:00Z", "mesh_id": p["mesh"] and MESHES[p["mesh"]],
            "poller_pid": ME, "poller_start": ME_START if p["live"] else "1"})


@pytest.mark.parametrize("as_json", [True, False], ids=["json", "text"])
@pytest.mark.parametrize("case", FIX["cases"], ids=lambda c: c["id"])
def test_attach_with_a_mesh(cca, capsys, monkeypatch, case, as_json):  # noqa: F811
    _claim_server(cca.reg, (200, {"status": "pending"}))
    _setup(cca, case)
    if case["offline"]:
        monkeypatch.setenv("A4SX_BASE", "127.0.0.1:9")
    want, before = case["want"], _tree(cca.reg.home)
    mesh = None if case["mesh"] is None else MESHES[case["mesh"]]
    rc, doc, out, err = _attach(capsys, mesh=mesh, agent_as=case["as"], json=as_json)
    if want["result"] in TEXTS:
        text = TEXTS[want["result"]]
        assert rc == 1
        assert (doc, err) == ({"v": 1, "state": "failed", "say": [text]}, "") if as_json else \
            (out, err) == ("", f"{amdx.PROG}: {text}\n")
        # no claim, no relink, no proxy started or stopped, no plugin written, no request: nothing at all
        assert _tree(cca.reg.home) == before
        assert cca.reg.calls == [] and cca.spawned == [] and cca.started == [] and cca.registered == []
        return
    assert rc == 0
    posts = _claim_posts(cca.reg)
    if want["result"] == "claim":
        assert len(posts) == len(cca.spawned) == 1 and posts[0].body["mesh_id"] == MESHES[want["in_mesh"]]
        assert json.loads(cca.spawned[0].stdin)["want_mesh"] == MESHES[want["in_mesh"]] and cca.started == []
        assert doc is None or (doc["state"], doc["mesh_id"]) == ("approve_in_browser", MESHES[want["in_mesh"]])
        return
    assert posts == [] and cca.spawned == []
    if want["result"] == "pending":
        assert LINK in (out if as_json else err) and cca.started == []
        return
    assert want["result"] == "attached"
    iid = _iid(want["cell"], want["in_mesh"])
    assert [e["instance_id"] for e in cca.started] == [iid]
    assert doc is None or (doc["state"], doc["cell"], doc["mesh_id"]) == ("attached", want["cell"],
                                                                          MESHES[want["in_mesh"]])
    binds = json.loads((_attach_dir(cca.reg) / "bindings.json").read_text())["sessions"]
    assert binds[SID]["instance_id"] == iid


def test_a_cell_bound_while_the_plugin_is_installed_counts_too(cca, capsys, monkeypatch):  # noqa: F811
    """A claim approved during the plugin step binds the session to X: the attach for Y still stops."""
    amdx._cca_register((ME, ME_START), SID, "startup", "/")
    monkeypatch.setattr(amdx, "_cell_attach_plugin", lambda: amdx._cca_bind(SID, {
        "name": "builder", "instance_id": _iid("builder", "X"), "mesh_id": MESHES["X"], "mesh_name": NAMES["X"]}, "/"))
    rc, doc, *_ = _attach(capsys, mesh=MESHES["Y"])
    assert rc == 1 and doc["say"] == [TEXTS["other_mesh"]]
    assert cca.reg.calls == [] and cca.spawned == [] and cca.started == []
