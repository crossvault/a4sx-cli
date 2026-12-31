"""CLI 0.25.0: the VS Code extension's Phase 1 (cell / profile management) — its JSON contract and two cell actions.

- `a4sx mesh cells --json`: {"v":1,"default","cells":[{name, mesh_id, mesh_name, instance_id, profile, local{state,pid},
  registry{state}, path, mesh_policy, tags}]}. `local` from the island registry of running proxies (the proxy started
  for the cell, `--mesh-cell <iid>`, and its parent: the launch); `registry`, `profile`, `mesh_name` and `mesh_policy`
  from the server with the sign-in, else "unknown" / null, and the local cells are still listed.
- `a4sx mesh peers <mesh> --json`: {"v":1,"mesh_id","peers":[{instance_id,name,aid,tier,state,own,tags}]}.
- `a4sx profiles --json`: header NAMES only; the X-Fleet-Operator value as `operator`; `used_by_cells` from the server.
- `a4sx profile --copy SRC --name DST`: the overwrite guard (--force), header names only.
- `a4sx mesh cell rename OLD NEW`: the console's rename route, then the key here.
- `a4sx mesh cell stop NAME`: one verified pid (the launch of exactly that cell), SIGTERM; never a pattern kill.
- every --json refusal: {"v":1,"error":{"code","message"}} and a non-zero exit; inside a mesh session too.
"""
from __future__ import annotations

import json
import os
import signal
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, OTHER, SESSION, amdx, host, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CELL_KEY, IID, _store_cell  # noqa: F401

IID2 = "ins_" + "8" * 32
IID3 = "ins_" + "9" * 32
AID = "I" + "a" * 43
AID2 = "I" + "b" * 43
SECRET_HDR = "sk-ant-api03-" + "S" * 40
OPERATOR = "dev-container"
CELL_KEYS = ("mesh_id", "mesh_name", "instance_id", "profile", "local", "registry", "path", "mesh_policy", "tags",
             "policy",                                       # 0.28.0 (#1861 P1, additive)
             "default", "standalone", "needs_approval", "duplicate", "created", "base",
             # 0.27.0 (#1910, additive)
             "launch_profile", "profile_source", "operator", "router", "route_model", "route_effort",
             "moved_away", "last_session")                   # 0.59.13 (#2309 e, additive)
OLD = {"standalone": False, "needs_approval": False, "duplicate": False, "created": None, "base": None}
#: 0.27.0 (#1910): a server that says nothing about the profile's source, operator, router or route
NO_ROUTE = {"profile_source": None, "operator": None, "router": None, "route_model": None, "route_effort": None}


def _doc(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def _signed_out(monkeypatch):
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    assert not amdx._have_token()


def _g1(reg, rows, profiles=True, claim=True):
    body = {"machines": [], "cells": rows, "cell_claim": claim, "next_cursor": None}
    if profiles:
        body["launch_profiles"] = [{"id": "work", "name": "work", "default": True, "router_workspace": None}]
    reg.on("GET", r"/me/mesh/cells", (200, body))


def _g1_row(iid, name, status="active", mesh=MESH, profile="work"):
    return {"mesh_id": mesh, "mesh_name": "review-ring", "instance_id": iid, "name": name, "status": status,
            "launch_profile_id": profile, "launch_profile": {"id": profile, "name": profile, "default": True,
                                                             "fallback": False} if profile else None}


# ---- running cells: the island registry + the process checks -----------------------------------------------------
PROXY_PID, LAUNCH_PID, HARNESS_PID = 5001, 5000, 5002


def _proxy_argv(iid=IID):
    return ["/usr/bin/python3", "/home/u/.local/share/a4sx/ipc_proxy.py", "--name", "reviewer", "--mesh", MESH,
            "--mesh-cell", iid, "--harness-pid", str(HARNESS_PID)]


LAUNCH_ARGV = ["/usr/bin/python3", "/home/u/.local/bin/a4sx.py", "launch", "--cell", "reviewer"]


@pytest.fixture
def procs(monkeypatch, tmp_path):
    """A fake process table (pid -> facts) behind _proc_facts, and an island registry dir with one entry per proxy."""
    table: dict = {}
    regdir = tmp_path / "run" / "a4sx-mesh" / "isl-test"
    regdir.mkdir(parents=True, mode=0o700)
    for d in (regdir, regdir.parent, regdir.parent.parent):
        os.chmod(d, 0o700)
    monkeypatch.setattr(amdx, "_mesh_island", lambda *a, **k: "isl-test")
    monkeypatch.setattr(amdx, "_mesh_registry_dir", lambda island: str(regdir))
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: table.get(pid))
    killed: list = []
    monkeypatch.setattr(amdx.os, "kill", lambda pid, sig: killed.append((pid, sig)) or table.pop(pid, None))
    monkeypatch.delattr(amdx.os, "pidfd_open", raising=False)   # 0.52.0: these pids are fake: the check-then-kill path

    def proxy(pid=PROXY_PID, iid=IID, ppid=LAUNCH_PID, start="111", name="reviewer", argv=None, mine=True):
        table[pid] = {"argv": argv or _proxy_argv(iid), "ppid": ppid, "start": start, "mine": mine}
        p = regdir / f"prx{pid}.json"
        p.write_text(json.dumps({"v": 1, "proxy_id": f"prx{pid}", "aid": AID, "name": name, "island": "isl-test",
                                 "pid": pid, "proc_start": start, "sock": "x", "started": 1}))
        os.chmod(p, 0o600)

    def launch(pid=LAUNCH_PID, argv=None, start="100", mine=True):
        table[pid] = {"argv": LAUNCH_ARGV if argv is None else argv, "ppid": 1, "start": start, "mine": mine}

    def harness(pid=HARNESS_PID, ppid=LAUNCH_PID, start="120"):
        table[pid] = {"argv": ["claude"], "ppid": ppid, "start": start, "mine": True}
    return type("Procs", (), {"table": table, "proxy": staticmethod(proxy), "launch": staticmethod(launch),
                              "harness": staticmethod(harness), "killed": killed, "dir": regdir})


# ---- mesh cells --json -------------------------------------------------------------------------------------------
def test_cells_json_shape_is_pinned_with_the_server_and_a_running_cell(reg, capsys, procs):
    _store_cell("reviewer", iid=IID)
    _store_cell("gone", iid=IID2, key="ge_read_" + "g" * 52)
    _store_cell("waiting", mesh=OTHER, iid=IID3, key="ge_read_" + "w" * 52, mesh_name="other-ring")
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    _g1(reg, [_g1_row(IID, "reviewer"), _g1_row(IID3, "waiting", status="pending", mesh=OTHER, profile=None)])
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring", "traffic_policy": "own"}))
    reg.on("GET", f"/meshes/{OTHER}", (200, {"mesh_id": OTHER, "name": "other-ring"}))
    procs.proxy()
    procs.launch()
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    doc = _doc(capsys)
    assert list(doc) == ["v", "default", "cells", "elsewhere", "usage"] and doc["v"] == 1 and doc["default"] == "reviewer"
    rows = {c["name"]: c for c in doc["cells"]}
    assert all(list(c) == ["name", *CELL_KEYS] for c in doc["cells"])
    assert rows["reviewer"] == {"name": "reviewer", "mesh_id": MESH, "mesh_name": "review-ring", "instance_id": IID,
                                "profile": "work",
                                "local": {"state": "running", "pid": LAUNCH_PID, "consent": "not_needed"},
                                "registry": {"state": "active"}, "path": None, "mesh_policy": "own", "tags": [],
                                "policy": None, "default": True, **OLD, "launch_profile": "work", **NO_ROUTE,
                                "moved_away": None, "last_session": None}
    assert rows["gone"]["default"] is False and rows["waiting"]["default"] is False
    assert rows["gone"]["registry"] == {"state": "revoked"}
    assert rows["gone"]["local"] == {"state": "stored", "pid": None, "consent": "not_needed"}   # 0.59.8: sandbox (reg)
    assert rows["waiting"]["registry"] == {"state": "reserved"} and rows["waiting"]["profile"] is None
    assert rows["waiting"]["mesh_policy"] is None and rows["waiting"]["mesh_name"] == "review-ring"
    assert all(c.auth == f"Bearer {SESSION}" for c in reg.calls)          # the sign-in; never a cell's key


def test_cells_json_keeps_the_old_list_fields_for_standalone_duplicate_and_base(reg, capsys, monkeypatch):
    _signed_out(monkeypatch)
    p = _store_cell("alpha", iid=IID)
    meta = json.loads(p.with_suffix(".json").read_text())
    amdx._ipc_write_private(str(p.with_suffix(".json")), json.dumps({**meta, "base": "elsewhere.example",
                                                                    "created": "2026-11-01T00:00:00Z"}))
    _store_cell("aaa-planted", iid=IID, key="ge_read_" + "z" * 52)
    amdx._mesh_store_key(amdx._mesh_standalone_key_path("solo"), CELL_KEY,
                         {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID2], "name": "solo",
                          "instance_id": IID2, "standalone": True, "needs_approval": True}, amdx._state_home())
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    rows = {c["name"]: c for c in _doc(capsys)["cells"]}
    assert rows["alpha"]["duplicate"] is True and rows["aaa-planted"]["duplicate"] is True
    assert rows["alpha"]["base"] == "elsewhere.example" and rows["alpha"]["created"] == "2026-11-01T00:00:00Z"
    assert rows["solo"]["standalone"] is True and rows["solo"]["needs_approval"] is True
    assert rows["solo"]["duplicate"] is False and rows["alpha"]["standalone"] is False


def test_cells_json_without_a_sign_in_lists_the_local_cells_as_unknown_and_asks_nobody(reg, capsys, monkeypatch):
    _signed_out(monkeypatch)
    _store_cell("reviewer", iid=IID)
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    doc = _doc(capsys)
    assert doc["cells"][0]["registry"] == {"state": "unknown"} and doc["cells"][0]["mesh_name"] == "review-ring"
    assert doc["cells"][0]["mesh_policy"] is None and doc["cells"][0]["tags"] == [] and not reg.calls


@pytest.mark.parametrize("answer", [(500, {"error": {"code": "internal", "message": "x"}}), (404, {})])
def test_cells_json_with_an_unusable_server_answer_is_unknown_not_revoked(reg, capsys, answer):
    _store_cell("reviewer", iid=IID)
    reg.on("GET", r"/me/mesh/cells", answer)
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["registry"] == {"state": "unknown"}


def test_cells_json_an_unlisted_standalone_cell_is_unknown_and_a_revoked_row_stays_revoked(reg, capsys):
    """`cell_claim` says the server lists standalone cells, not that this sign-in holds this one
    (another account, a pinned key): an unlisted standalone cell has no verdict, as at launch. An explicit revoked row
    is still revoked."""
    amdx._mesh_store_key(amdx._mesh_standalone_key_path("solo"), CELL_KEY,
                         {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID2], "name": "solo",
                          "instance_id": IID2, "standalone": True}, amdx._state_home())
    _g1(reg, [], claim=False)
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["registry"] == {"state": "unknown"}
    _g1(reg, [], claim=True)
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    c = _doc(capsys)["cells"][0]
    assert c["registry"] == {"state": "unknown"} and c["mesh_id"] is None and c["mesh_policy"] is None
    _g1(reg, [{**_g1_row(IID2, "solo", status="revoked", profile=None), "mesh_id": None}], claim=True)
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["registry"] == {"state": "revoked"}


def test_cells_json_unlisted_cell_under_another_accounts_sign_in_is_not_revoked(reg, capsys):
    """A complete list with no row of the cell's mesh, from a sign-in that is no member of it (another
    account, or a pinned key whose list doesn't cover that mesh): no verdict, never a false "revoked"."""
    _store_cell("reviewer", iid=IID)
    _g1(reg, [_g1_row(IID3, "elsewhere", mesh=OTHER)])
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))     # no my_member_id
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["registry"] == {"state": "unknown"}
    reg.on("GET", f"/meshes/{MESH}", (404, {"error": {"code": "not_found", "message": "x"}}))
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["registry"] == {"state": "unknown"}


def test_cells_json_unlisted_cell_of_an_active_member_is_revoked(reg, capsys):
    """#3317's rule: the sign-in's member read of the mesh names my_member_id: it is the account that holds the cell."""
    _store_cell("reviewer", iid=IID)
    _g1(reg, [])
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring", "my_member_id": "mem_1"}))
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["registry"] == {"state": "revoked"}


def test_cells_json_an_explicit_revoked_row_stays_revoked(reg, capsys):
    _store_cell("reviewer", iid=IID)
    _g1(reg, [_g1_row(IID, "reviewer", status="revoked")])
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))     # not a member: still
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["registry"] == {"state": "revoked"}


def test_launch_and_cells_json_share_one_rule():
    import inspect
    src = inspect.getsource(amdx)
    assert src.count("_cell_unlisted_is_removed(") == 4   # the def, the launch/attach check (twice), mesh cells --json


def test_cells_json_a_proxy_whose_parent_is_no_cell_launch_is_running_without_a_pid(reg, capsys, procs):
    _store_cell("reviewer", iid=IID)
    procs.proxy()
    procs.launch(argv=["/bin/bash"])
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["local"] == {"state": "running", "pid": None, "consent": "not_needed"}


def test_cells_json_a_stale_registry_entry_is_not_running(reg, capsys, procs):
    _store_cell("reviewer", iid=IID)
    procs.proxy(start="111")
    procs.table[PROXY_PID]["start"] = "999"                  # the pid was reused by another process
    procs.launch()
    assert amdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    assert _doc(capsys)["cells"][0]["local"] == {"state": "stored", "pid": None, "consent": "not_needed"}


# ---- mesh peers --json -------------------------------------------------------------------------------------------
def test_peers_json_shape_is_pinned(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring", "my_member_id": "mbr_me"}))
    reg.on("GET", f"/meshes/{MESH}/instances", (200, {"instances": [
        {"instance_id": IID, "mesh_id": MESH, "member_id": "mbr_me", "aid": AID, "name": "reviewer",
         "status": "active", "isolation": "sandbox", "presence": "online"},
        {"instance_id": IID2, "mesh_id": MESH, "member_id": "mbr_other", "aid": AID2, "name": "bob",
         "status": "active"}]}))
    assert amdx.cmd_mesh_peers(ns(mesh=MESH, island=None, registry=None, json=True)) == 0
    assert _doc(capsys) == {"v": 1, "mesh_id": MESH, "peers": [
        {"instance_id": IID, "name": "reviewer", "aid": AID, "tier": "sandbox", "state": "active", "own": True,
         "tags": [], "presence": "online"},                  # 0.28.0 (#1861 P1, additive): presence when given
        {"instance_id": IID2, "name": "bob", "aid": AID2, "tier": None, "state": "active", "own": False, "tags": []}]}


def test_peers_json_a_server_refusal_is_the_json_error_with_a_non_zero_exit(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (403, {"error": {"code": "not_a_member", "message": "You are not a member"}}))
    assert amdx.cmd_mesh_peers(ns(mesh=MESH, island=None, registry=None, json=True)) == 1
    o = capsys.readouterr()
    doc = json.loads(o.out)
    assert list(doc) == ["v", "error"] and doc["v"] == 1 and doc["error"]["code"] == "not_a_member"
    assert "Nothing was changed." in doc["error"]["message"] and "HTTP 403" in doc["error"]["message"]
    assert doc["error"]["message"] in o.err


def test_peers_json_an_unknown_mesh_name_is_the_json_error(reg, capsys):
    reg.on("GET", r"/meshes\?.*", (200, {"meshes": []}))
    assert amdx.cmd_mesh_peers(ns(mesh="nope", island=None, registry=None, json=True)) == 1
    doc = _doc(capsys)
    assert doc["error"]["code"] == "refused" and "no mesh named 'nope'" in doc["error"]["message"]


# ---- profiles --json ---------------------------------------------------------------------------------------------
PROFILES = {"default": "work", "profiles": {
    "work": {"name": "Work", "harness": "claude-code", "model": "claude-opus-4-8", "base_url": "https://router.example",
             "headers": {"X-Fleet-Operator": OPERATOR, "X-Api-Key": SECRET_HDR, "anthropic-beta": "b1"},
             "flags": ["--permission-mode", "plan", f"--api-key={SECRET_HDR}", SECRET_HDR],
             "env": {"API_TIMEOUT_MS": 600000, "MAX_THINKING_TOKENS": None}},
    "bare": {}}}


def test_profiles_json_shape_names_only_never_a_header_value(reg, capsys):
    reg.on("GET", r"/library/profiles", (200, PROFILES))
    _g1(reg, [_g1_row(IID, "a"), _g1_row(IID2, "b"), _g1_row(IID3, "c", profile="bare")])
    assert amdx.cmd_profiles(ns(json=True)) == 0
    o = capsys.readouterr()
    doc = json.loads(o.out)
    assert doc == {"v": 1, "default": "work", "profiles": [
        {"id": "work", "harness": "claude-code", "model": "claude-opus-4-8", "base_url": "https://router.example",
         "operator": OPERATOR, "header_names": ["X-Api-Key", "X-Fleet-Operator", "anthropic-beta"],
         "flags": ["--permission-mode", "plan", "--api-key=<redacted>", "<redacted>"],
         "env_keys": ["API_TIMEOUT_MS", "MAX_THINKING_TOKENS"], "used_by_cells": 2, "name": "Work"},
        {"id": "bare", "harness": "claude-code", "model": None, "base_url": None, "operator": None, "header_names": [],
         "flags": [], "env_keys": [], "used_by_cells": 1, "name": None}], "local_profiles": []}
    assert SECRET_HDR not in o.out + o.err and "b1" not in o.out


@pytest.mark.parametrize("flags,shown", [
    (["--api-key=plain123", "--token", "plain456", "--password=hunter2", "--secret", "x"],
     ["--api-key=<redacted>", "--token", "<redacted>", "--password=<redacted>", "--secret", "<redacted>"]),
    (["--my-key-file", "/k", "--access-token=t", "--db-passwd", "p", "--client-secret=s"],
     ["--my-key-file", "<redacted>", "--access-token=<redacted>", "--db-passwd", "<redacted>",
      "--client-secret=<redacted>"]),
    (["--token", "--verbose"], ["--token", "--verbose"]),                     # no value follows: nothing to redact
    (["--permission-mode", "plan", "--model=opus", "-v"], ["--permission-mode", "plan", "--model=opus", "-v"]),
    ([f"--x={SECRET_HDR}", SECRET_HDR], ["--x=<redacted>", "<redacted>"]),    # the shape rule stays
])
def test_profiles_json_redacts_flag_values_by_flag_name(flags, shown):
    assert amdx._profile_flags_shown(flags) == shown


def test_profiles_json_never_prints_a_header_name_shaped_like_a_secret(reg, capsys):
    reg.on("GET", r"/library/profiles", (200, {"default": "x", "profiles": {
        "x": {"headers": {SECRET_HDR: "v", "X-Fleet-Operator": OPERATOR}}}}))
    assert amdx.cmd_profiles(ns(json=True)) == 0
    o = capsys.readouterr()
    assert json.loads(o.out)["profiles"][0]["header_names"] == ["<redacted>", "X-Fleet-Operator"]
    assert SECRET_HDR not in o.out + o.err


def test_profiles_json_used_by_cells_is_null_when_the_server_does_not_say(reg, capsys):
    reg.on("GET", r"/library/profiles", (200, PROFILES))
    _g1(reg, [_g1_row(IID, "a")], profiles=False)            # no launch_profiles: the cell router is off there
    assert amdx.cmd_profiles(ns(json=True)) == 0
    assert {p["used_by_cells"] for p in _doc(capsys)["profiles"]} == {None}


def test_profiles_json_an_operator_value_shaped_like_a_credential_is_not_shown(reg, capsys):
    reg.on("GET", r"/library/profiles", (200, {"default": "x", "profiles": {
        "x": {"headers": {"x-fleet-operator": SECRET_HDR}}}}))
    assert amdx.cmd_profiles(ns(json=True)) == 0
    o = capsys.readouterr()
    assert json.loads(o.out)["profiles"][0]["operator"] is None and SECRET_HDR not in o.out + o.err


def test_profiles_json_without_a_sign_in_is_the_json_error(reg, capsys, monkeypatch):
    _signed_out(monkeypatch)
    assert amdx.cmd_profiles(ns(json=True)) == 1
    doc = _doc(capsys)
    assert doc == {"v": 1, "error": {"code": "signin_required", "message": (
        "there is no a4sx sign-in on this host, and launch profiles live in your account, so nothing could be read. "
        "Run `a4sx login`, then try again. Nothing was changed.")}}
    assert not reg.calls


@pytest.mark.parametrize("argv", [["profiles", "--json"], ["mesh", "cells", "--json"],
                                  ["mesh", "peers", MESH, "--json"]])
def test_inside_a_mesh_session_json_commands_refuse_with_the_existing_text_as_json(reg, capsys, monkeypatch, argv):
    monkeypatch.setenv("A4SX_MESH_SESSION", "1")
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
    assert amdx.main() == 1
    o = capsys.readouterr()
    assert json.loads(o.out) == {"v": 1, "error": {"code": "in_mesh_session", "message": (
        "Run this outside the mesh session: inside one, a4sx refuses commands that use your a4sx sign-in or change "
        "your meshes, keys or settings, so that the agent in it doesn't run them for you. Fix: open a normal terminal "
        "outside the cell and run it there: a4sx "
        + " ".join(argv))}}
    assert "can't read" not in o.err   # #2192: under reduced isolation the session's shell can read it
    assert "Run this outside the mesh session" in o.err and not reg.calls


# ---- profile --copy ----------------------------------------------------------------------------------------------
def _copy_ns(**kw):
    base = dict(copy="work", name="work-2", force=False, set=None, header=None, flag=None, env=None, env_null=None,
                env_unset=None, set_default=None, delete=None, effective=False, exports=False)
    base.update(kw)
    return ns(**base)


def _copy_server(reg, profiles=None):
    profs = profiles or PROFILES
    reg.on("GET", r"/library/profiles", (200, profs))
    reg.on("GET", r"/library/profile\?name=work", (200, {"profile": profs["profiles"]["work"]}))

    def put(req):
        return 200, {"default": "work", "profiles": {**profs["profiles"], req.path.rsplit("/", 1)[1]:
                                                     req.body["profile"]}}
    reg.on("PUT", r"/library/profiles/[a-z0-9_-]+", put)


def test_copy_puts_the_source_with_the_overrides_and_prints_header_names_only(reg, capsys):
    _copy_server(reg)
    assert amdx.cmd_profile(_copy_ns(set=["model=claude-sonnet-4-6"], header=["X-Fleet-Operator=other-op"])) == 0
    put = [c for c in reg.calls if c.method == "PUT"]
    assert [c.path for c in put] == ["/library/profiles/work-2"]
    body = put[0].body["profile"]
    assert body["model"] == "claude-sonnet-4-6" and body["headers"]["X-Fleet-Operator"] == "other-op"
    assert body["headers"]["X-Api-Key"] == SECRET_HDR and body["env"] == PROFILES["profiles"]["work"]["env"]
    out = out_of(capsys)
    assert "Copied the profile «work» to «work-2»." in out
    assert "  headers: X-Api-Key, X-Fleet-Operator, anthropic-beta" in out and "  operator: other-op" in out
    assert SECRET_HDR not in out and "b1" not in out


def test_copy_refuses_an_existing_destination_unless_force(reg, capsys):
    _copy_server(reg)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_copy_ns(name="bare"))
    assert str(e.value) == ("a4sx: the profile «bare» already exists, so it was not overwritten. Pick another --name, "
                            "or add --force to replace it with a copy of «work». Nothing was changed.")
    assert not [c for c in reg.calls if c.method == "PUT"]
    assert amdx.cmd_profile(_copy_ns(name="bare", force=True)) == 0
    assert [c.path for c in reg.calls if c.method == "PUT"] == ["/library/profiles/bare"]


@pytest.mark.parametrize("kw,text", [
    (dict(name=None), "a4sx: --copy needs --name, the new profile's name (e.g. `a4sx profile --copy work --name "
                      "work-2`), so nothing was copied."),
    (dict(name="Bad Name"), "a4sx: «Bad Name» can't be a profile name: use 1-64 lowercase letters, digits, dashes and "
                            "underscores, starting with a letter or digit. Nothing was copied."),
    (dict(name="work"), "a4sx: --copy and --name both name «work», so there is nothing to copy. Give the copy another "
                        "--name. Nothing was changed."),
    (dict(copy="nope"), "a4sx: there is no profile «nope» in your account, so nothing was copied. `a4sx profiles` "
                        "lists your profiles."),
])
def test_copy_refusals(reg, kw, text):
    _copy_server(reg)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_copy_ns(**kw))
    assert str(e.value) == text and not [c for c in reg.calls if c.method == "PUT"]


def test_copy_applies_env_overrides_and_flags(reg, capsys):
    _copy_server(reg)
    assert amdx.cmd_profile(_copy_ns(env=["API_TIMEOUT_MS=1000"], env_unset=["MAX_THINKING_TOKENS"],
                                     flag=["--verbose"])) == 0
    (put,) = [c for c in reg.calls if c.method == "PUT"]
    assert put.body["profile"]["env"] == {"API_TIMEOUT_MS": "1000"} and put.body["profile"]["flags"] == ["--verbose"]


@pytest.mark.parametrize("kw,flag", [(dict(set_default="x"), "--set-default"), (dict(delete="x"), "--delete"),
                                     (dict(effective=True), "--effective"), (dict(exports=True), "--exports")])
def test_copy_refuses_options_it_does_not_take(reg, kw, flag):
    _copy_server(reg)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_copy_ns(**kw))
    assert str(e.value) == (f"a4sx: --copy can't be combined with {flag}: a copy only takes --name, --set, --header, "
                            f"--flag, --env, --env-null, --env-unset and --force. Run {flag} as its own command. "
                            "Nothing was changed.")
    assert not reg.calls


def test_copy_replaces_a_header_whatever_its_case(reg, capsys):
    src = {"default": "work", "profiles": {"work": {"headers": {"x-fleet-operator": "old-op", "X-Other": "1"}}}}
    _copy_server(reg, src)
    assert amdx.cmd_profile(_copy_ns(header=["X-Fleet-Operator=new-op"])) == 0
    (put,) = [c for c in reg.calls if c.method == "PUT"]
    assert put.body["profile"]["headers"] == {"X-Other": "1", "X-Fleet-Operator": "new-op"}
    assert "  operator: new-op" in out_of(capsys)


def test_force_without_copy_is_refused(reg):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_copy_ns(copy=None, force=True, set=["model=x"]))
    assert "--force works only with --copy" in str(e.value) and not reg.calls


# ---- mesh cell rename --------------------------------------------------------------------------------------------
def _rename_route(reg, answer=None):
    def patch(req):
        if answer is not None:
            return answer
        return 200, {"instance": {"instance_id": IID, "name": req.body["name"], "status": "active"}}
    reg.on("PATCH", f"/meshes/{MESH}/instances/{IID}", patch)


def test_rename_uses_the_console_route_then_moves_the_key_and_keeps_the_default(host, capsys):
    reg = host
    old = _store_cell("reviewer", iid=IID)
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))
    _rename_route(reg)
    assert amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None)) == 0
    (call,) = [c for c in reg.calls if c.method == "PATCH"]
    assert call.body == {"name": "critic"} and call.auth == f"Bearer {SESSION}"
    new = amdx._mesh_cell_key_path(MESH, "critic")
    assert not old.exists() and not old.with_suffix(".json").exists()
    assert open(new).read().strip() == CELL_KEY and json.loads(open(new[:-4] + ".json").read())["name"] == "critic"
    lst = amdx._mesh_cells_list(write=False)
    assert [c["name"] for c in lst["cells"]] == ["critic"] and lst["default"] == IID
    assert ("Renamed the cell «reviewer» to «critic» (mesh «review-ring»). Start it with `a4sx launch --cell critic`."
            in out_of(capsys))


@pytest.mark.parametrize("answer,text", [
    ((409, {"error": {"code": "cell_name_taken", "message": "x"}}),
     "a4sx: you already have a cell «critic» in that mesh (a person's cell names are unique per mesh), so «reviewer» "
     "was not renamed. Pick another name. Nothing was changed."),
    ((404, {"error": {"code": "instance_not_found", "message": "x"}}),
     "a4sx: the server has no live cell «reviewer» in that mesh any more (it may have been removed in the console), "
     "so nothing was renamed. `a4sx mesh cell forget reviewer` removes it here."),
    ((403, {"error": {"code": "mesh_role_required", "message": "x"}}),
     "a4sx: only the cell's owner or a mesh admin can rename «reviewer», so nothing was renamed. Ask the owner or an "
     "admin of the mesh."),
    ((400, {"error": {"code": "bad_field", "message": "name too long", "details": {"field": "name"}}}),
     "a4sx: the server doesn't accept «critic» as a cell name (name too long), so «reviewer» was not renamed. Pick "
     "another name. Nothing was changed."),
])
def test_rename_server_refusals_change_nothing_here(host, answer, text):
    reg = host
    old = _store_cell("reviewer", iid=IID)
    _rename_route(reg, answer)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None))
    assert str(e.value) == text
    assert old.exists() and not os.path.exists(amdx._mesh_cell_key_path(MESH, "critic"))


def test_rename_refuses_a_bad_name_a_standalone_cell_and_a_name_taken_here_before_any_call(host):
    reg = host
    _store_cell("reviewer", iid=IID)
    _store_cell("critic", iid=IID2, key="ge_read_" + "z" * 52)
    amdx._mesh_store_key(amdx._mesh_standalone_key_path("solo"), CELL_KEY,
                         {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID3], "name": "solo",
                          "instance_id": IID3, "standalone": True}, amdx._state_home())
    for old, new, text in (
            ("reviewer", "Bad_Name", "a4sx: «Bad_Name» can't be a cell name: use 1-48 lowercase letters, digits and "
                                     "dashes, starting and ending with a letter or digit. Nothing was renamed."),
            ("solo", "duo", "a4sx: «solo» is a standalone cell, and only a cell in a mesh can be renamed. Add it to a "
                            "mesh in the console (Cells, \"Add to mesh\"), then rename it. Nothing was renamed."),
            ("reviewer", "critic", f"a4sx: this host already holds a cell «critic» in that mesh, so «reviewer» was not "
                                   f"renamed. Pick another name, or forget that cell first (`a4sx mesh cell forget "
                                   f"critic --mesh {MESH}`). Nothing was changed.")):
        with pytest.raises(SystemExit) as e:
            amdx.cmd_mesh_cell_rename(ns(old=old, new=new, mesh=None))
        assert str(e.value) == text
    assert not reg.calls


# ---- mesh cell stop ----------------------------------------------------------------------------------------------
@pytest.fixture
def posix(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)


def test_stop_signals_exactly_the_verified_launch_with_sigterm(host, capsys, procs, posix):
    _store_cell("reviewer", iid=IID)
    procs.proxy()
    procs.launch()
    assert amdx.cmd_mesh_cell_stop(ns(name="reviewer", mesh=None)) == 0
    assert procs.killed == [(LAUNCH_PID, signal.SIGTERM)]
    out = out_of(capsys)
    assert ("Stopping «reviewer»: asked its launch (pid 5000) to end the session; the cell leaves the mesh with it."
            in out and "«reviewer» stopped." in out)


@pytest.mark.parametrize("case,why", [
    ("not_a_launch", "its parent (pid 5000) is not an a4sx launch of a cell"),
    ("no_cell_flag", "its parent (pid 5000) is not an a4sx launch of a cell"),
    ("other_user", "it runs as another user"),
    ("no_parent", "its parent process can't be read"),
])
def test_stop_refuses_when_the_parent_is_not_that_cells_launch(host, procs, posix, case, why):
    _store_cell("reviewer", iid=IID)
    procs.proxy()
    if case == "not_a_launch":
        procs.launch(argv=["/usr/bin/python3", "/srv/other-tool.py", "launch", "--cell"])
    elif case == "no_cell_flag":
        procs.launch(argv=["/usr/bin/python3", "/home/u/.local/bin/a4sx.py", "launch", "--", "--cell"])
    elif case == "other_user":
        procs.launch(mine=False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_stop(ns(name="reviewer", mesh=None))
    assert str(e.value) == (f"a4sx: the process that runs «reviewer» could not be confirmed as its a4sx launch ({why}), "
                            "so nothing was signalled. End the session in its terminal instead.")
    assert procs.killed == []


def test_stop_refuses_a_cell_that_is_not_running_here(host, procs, posix):
    _store_cell("reviewer", iid=IID)
    procs.proxy(iid=IID2)                          # a proxy of another cell, under the same name
    procs.launch()
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_stop(ns(name="reviewer", mesh=None))
    assert str(e.value) == ("a4sx: «reviewer» isn't running on this host: no a4sx launch running here has this cell, "
                            "so nothing was stopped. `a4sx mesh cells` shows which cells run here.")
    assert procs.killed == []


def test_stop_never_signals_a_pid_that_changed_after_the_check(host, procs, posix, monkeypatch):
    _store_cell("reviewer", iid=IID)
    procs.proxy()
    procs.launch()
    real = amdx._mesh_cell_stop_target

    def swap(c, config):
        t = real(c, config)
        procs.table[LAUNCH_PID] = {**procs.table[LAUNCH_PID], "start": "777"}     # pid reused after the check
        return t
    monkeypatch.setattr(amdx, "_mesh_cell_stop_target", swap)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_stop(ns(name="reviewer", mesh=None))
    assert str(e.value) == ("a4sx: could not signal the launch of «reviewer» (pid 5000: it ended or changed in the "
                            "meantime), so it keeps running. End the session in its terminal instead.")
    assert procs.killed == []


def test_stop_says_so_when_the_launch_is_still_running(host, capsys, procs, posix, monkeypatch):
    _store_cell("reviewer", iid=IID)
    procs.proxy()
    procs.launch()
    monkeypatch.setattr(amdx.os, "kill", lambda pid, sig: procs.killed.append((pid, sig)))   # it doesn't exit
    monkeypatch.setattr(amdx, "MESH_CELL_STOP_WAIT_S", 0)
    assert amdx.cmd_mesh_cell_stop(ns(name="reviewer", mesh=None)) == 1
    assert procs.killed == [(LAUNCH_PID, signal.SIGTERM)]
    assert ("a4sx: «reviewer» was asked to stop, but its launch (pid 5000) is still running after 0 s (the session may "
            "be waiting for an answer in its terminal). Check that terminal, or run `a4sx mesh cell stop reviewer` "
            "again.") in out_of(capsys)


def _win_target(procs, harness_ppid=LAUNCH_PID):
    """The verified target as the (POSIX-run) checks find it; the Windows signalling is then run on it."""
    _store_cell("reviewer", iid=IID)
    procs.proxy()
    procs.launch(argv=["C:\\Python313\\python.exe", "C:\\Users\\u\\a4sx\\a4sx.py", "launch", "--cell=reviewer"])
    procs.harness(ppid=harness_ppid)
    c = amdx._mesh_cell_pick(amdx._mesh_cells_list(), "reviewer", None)
    return c, amdx._mesh_cell_stop_target(c, None)


def test_stop_on_windows_ends_the_verified_harness_child_of_the_launch(host, capsys, procs, monkeypatch):
    c, t = _win_target(procs)

    def kill(pid, sig):   # the harness ends; its launch then stops the proxy and exits
        procs.killed.append((pid, sig))
        procs.table.pop(pid, None)
        procs.table.pop(LAUNCH_PID, None)
    monkeypatch.setattr(amdx.os, "kill", kill)
    assert amdx._mesh_cell_stop_signal(c, t, True) == 0
    assert procs.killed == [(HARNESS_PID, signal.SIGTERM)]
    assert ("Stopping «reviewer»: ended its harness (pid 5002); its launch (pid 5000) then stops the cell's proxy, and "
            "the cell leaves the mesh.") in out_of(capsys)


@pytest.mark.parametrize("change", ["harness_older", "launch_restarted"])
def test_stop_on_windows_checks_creation_times_so_a_reused_pid_never_matches(host, procs, change):
    c, t = _win_target(procs)
    if change == "harness_older":     # its parent pid now names a process that started after it: a reused pid
        procs.table[HARNESS_PID]["start"] = "50"
    else:                             # the launch pid was reused after the check
        procs.table[LAUNCH_PID]["start"] = "130"
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_stop_signal(c, t, True)
    assert "its harness process can't be confirmed" in str(e.value) and procs.killed == []


def test_a_proxy_older_than_its_parent_pid_is_not_that_launchs(host, procs, posix):
    _store_cell("reviewer", iid=IID)
    procs.proxy(start="111")
    procs.launch(start="200")         # the launch pid was reused by a process younger than the proxy
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_stop(ns(name="reviewer", mesh=None))
    assert "its parent pid 5000 now belongs to a process that started after it" in str(e.value)
    assert procs.killed == []


@pytest.mark.parametrize("child,parent,ok", [("120", "100", True), ("100", "100", True), ("99", "100", False),
                                             ("x", "100", False), (None, "1", False),
                                             ("133000000000000001", "133000000000000000", True)])
def test_started_after(child, parent, ok):
    assert amdx._started_after(child, parent) is ok


def test_stop_on_windows_refuses_a_harness_that_is_not_the_launchs_child(host, procs):
    c, t = _win_target(procs, harness_ppid=4)
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_stop_signal(c, t, True)
    assert "its harness process can't be confirmed" in str(e.value) and procs.killed == []


@pytest.mark.parametrize("argv,ok", [
    (["/usr/bin/python3", "/home/u/.local/bin/a4sx.py", "launch", "--cell"], True),
    (["/usr/bin/python3", "/home/u/.local/bin/amdx.py", "launch", "--cell", "-"], True),
    (["a4sx", "launch", "--new-cell", "--yes"], True),
    (["C:\\a4sx\\a4sx.exe", "launch", "--cell=reviewer"], True),
    (["/usr/bin/python3", "/home/u/.local/bin/a4sx.py", "launch", "--mesh", MESH], False),
    (["/usr/bin/python3", "/home/u/.local/bin/a4sx.py", "mesh", "cells", "--cell"], False),
    (["/usr/bin/python3", "-I", "/home/u/.local/bin/a4sx.py", "launch", "--cell"], True),
    (["/usr/bin/python3", "/srv/evil.py", "a4sx", "launch", "--cell"], False),   # a4sx only as another script's arg
    (["/usr/bin/perl", "a4sx.py", "launch", "--cell"], False),
    (["/bin/sh", "-c", "sleep 1; a4sx launch --cell"], False),
    (["/usr/bin/python3", "/home/u/.local/bin/a4sx.py", "launch", "--", "--cell"], False),
    ([], False),
])
def test_the_launch_argv_check(argv, ok):
    assert amdx._argv_is_cell_launch(argv) is ok


def test_proc_facts_reads_this_process_on_linux():
    if not sys.platform.startswith("linux"):
        pytest.skip("linux /proc")
    f = amdx._proc_facts(os.getpid())
    assert f["ppid"] == os.getppid() and f["mine"] is True and f["argv"] and f["start"] == amdx._mesh_proc_start(os.getpid())
    assert amdx._proc_facts(0) is None and amdx._proc_facts(True) is None


def test_version():
    assert amdx.__version__ == "1.1.2"


# ---- the review (0.754.0): a rename keeps the cell's identity and Claude state ----------------------------------------
def _agent_folders(name, aid="I" + "a" * 43):
    root = os.path.join(amdx._state_home(), amdx.BRAND_SLUG)
    ag = os.path.join(root, "agents", name)
    os.makedirs(os.path.join(ag, "state"), mode=0o700)
    for d in (os.path.join(root, "agents"), ag):
        os.chmod(d, 0o700)
    ident = {"v": 1, "aid": aid, "name": name, "island": "isl-test", "created": "2026-11-01T00:00:00Z",
             "inception": {"v": "a4sx-icp-0", "k": ["ab" * 32], "nt": [], "bt": 0, "b": []}}
    with open(os.path.join(ag, "identity.json"), "w") as f:
        json.dump(ident, f)
    kd = os.path.join(amdx._mesh_key_root(), name, "mesh", MESH)
    os.makedirs(kd, mode=0o700)
    for d in (amdx._mesh_key_root(), os.path.join(amdx._mesh_key_root(), name), os.path.join(amdx._mesh_key_root(), name, "mesh")):
        os.chmod(d, 0o700)
    with open(os.path.join(kd, "key.pem"), "w") as f:
        f.write("PEM-" + name)
    hz = os.path.join(root, "harness", name, "claude")
    os.makedirs(hz, mode=0o700)
    for d in (os.path.join(root, "harness"), os.path.join(root, "harness", name)):
        os.chmod(d, 0o700)
    with open(os.path.join(hz, amdx.IPC_OVERLAY_MARKER), "w") as f:
        f.write(aid + "\n")
    with open(os.path.join(hz, "settings.json"), "w") as f:
        f.write("{}")
    return root, ident


def test_rename_moves_the_identity_and_the_claude_state_so_the_next_launch_is_the_same_cell(host, capsys):
    reg = host
    _store_cell("reviewer", iid=IID)
    root, ident = _agent_folders("reviewer")
    _rename_route(reg)
    assert amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None)) == 0
    assert not os.path.exists(os.path.join(root, "agents", "reviewer"))
    assert not os.path.exists(os.path.join(root, "harness", "reviewer"))
    moved = json.load(open(os.path.join(root, "agents", "critic", "identity.json")))
    assert moved == {**ident, "name": "critic"}                       # same aid, island, created, inception
    assert open(os.path.join(root, "harness", "critic", "claude", amdx.IPC_OVERLAY_MARKER)).read().strip() == ident["aid"]
    # the launch's reads see the SAME identity under the new name (no new aid is minted)
    assert amdx._mesh_identity("critic")["aid"] == ident["aid"]
    # review M1: the proxy's instance key (the server binds the cell to it) moves too
    assert open(os.path.join(amdx._mesh_key_root(), "critic", "mesh", MESH, "key.pem")).read() == "PEM-reviewer"
    assert not os.path.exists(os.path.join(amdx._mesh_key_root(), "reviewer"))
    import importlib.util
    spec = importlib.util.spec_from_file_location("ipc_proxy_rename_t", os.path.join(os.path.dirname(amdx.__file__),
                                                                                       "ipc_proxy.py"))
    ipc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ipc)
    got = ipc.ensure_identity(os.path.join(root, "agents", "critic", "identity.json"), "critic", "isl-test")
    assert got["aid"] == ident["aid"]
    # and renaming back works the same way
    assert amdx.cmd_mesh_cell_rename(ns(old="critic", new="reviewer", mesh=None)) == 0
    assert amdx._mesh_identity("reviewer")["aid"] == ident["aid"]


def test_rename_is_refused_while_the_cell_runs_or_when_the_new_folders_exist(host, monkeypatch):
    reg = host
    _store_cell("reviewer", iid=IID)
    root, _ident = _agent_folders("reviewer")
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda *a, **k: [{"instance_id": IID, "name": "reviewer"}])
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None))
    assert "is running on this host, so it was not renamed" in str(e.value) and "mesh cell stop reviewer" in str(e.value)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda *a, **k: [])
    os.makedirs(os.path.join(root, "harness", "critic"), mode=0o700)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None))
    assert "already has an agent «critic»" in str(e.value)
    assert not reg.calls and os.path.isdir(os.path.join(root, "agents", "reviewer"))


def test_a_server_refusal_puts_the_folders_back(host):
    reg = host
    _store_cell("reviewer", iid=IID)
    root, ident = _agent_folders("reviewer")
    _rename_route(reg, (409, {"error": {"code": "cell_name_taken", "message": "x"}}))
    with pytest.raises(SystemExit):
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None))
    assert json.load(open(os.path.join(root, "agents", "reviewer", "identity.json"))) == ident
    assert os.path.isdir(os.path.join(root, "harness", "reviewer", "claude"))
    assert not os.path.exists(os.path.join(root, "agents", "critic"))
    assert not os.path.exists(os.path.join(root, "harness", "critic"))


def test_rename_review_m2_a_sign_in_refusal_moves_nothing(host, monkeypatch):
    reg = host
    _store_cell("reviewer", iid=IID)
    root, ident = _agent_folders("reviewer")

    def no_session():
        raise SystemExit("a4sx: sign in first")
    monkeypatch.setattr(amdx, "_mesh_session", no_session)
    with pytest.raises(SystemExit):
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None))
    assert os.path.isdir(os.path.join(root, "agents", "reviewer")) and not os.path.exists(os.path.join(root, "agents", "critic"))
    assert os.path.isdir(os.path.join(amdx._mesh_key_root(), "reviewer"))


def test_rename_review_s3_a_held_launch_lock_and_reserved_names(host, monkeypatch):
    reg = host
    _store_cell("reviewer", iid=IID)
    root, ident = _agent_folders("reviewer")
    monkeypatch.setattr(amdx, "_cell_launch_lock_held", lambda name: True)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None))
    assert "is running on this host" in str(e.value)
    monkeypatch.setattr(amdx, "_cell_launch_lock_held", lambda name: False)
    for bad in ("cells", "pinned"):
        with pytest.raises(SystemExit) as e:
            amdx.cmd_mesh_cell_rename(ns(old="reviewer", new=bad, mesh=None))
        assert "a4sx uses for its own folders" in str(e.value)
    assert not reg.calls and os.path.isdir(os.path.join(root, "agents", "reviewer"))


def test_rename_review_s8_an_interrupt_between_moves_puts_back_what_moved(host, monkeypatch):
    _store_cell("reviewer", iid=IID)
    root, ident = _agent_folders("reviewer")
    real = amdx._cell_folder_rename
    calls = {"n": 0}

    def flaky(parent, a, b):
        calls["n"] += 1
        if calls["n"] == 2 and a == "reviewer":
            raise KeyboardInterrupt
        return real(parent, a, b)
    monkeypatch.setattr(amdx, "_cell_folder_rename", flaky)
    plan, _busy, _l = amdx._cell_folders_plan("reviewer", "critic")
    with pytest.raises(KeyboardInterrupt):
        amdx._cell_folders_move(plan, "reviewer", "critic")
    assert json.load(open(os.path.join(root, "agents", "reviewer", "identity.json"))) == ident
    assert not os.path.exists(os.path.join(root, "agents", "critic"))


def test_the_launch_lock_probe_sees_a_held_lock_on_any_island(host, tmp_path, monkeypatch):
    lock, _info = amdx._ipc_launch_lock_paths("reviewer", "isl-other")     # not the default island
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    assert amdx._cell_launch_lock_held("reviewer") is False         # no lock file
    fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        assert amdx._cell_launch_lock_held("reviewer") is False     # nobody holds it
        import subprocess, sys as _sys
        p = subprocess.Popen([_sys.executable, "-c", "import fcntl,os,sys,time; fd=os.open(sys.argv[1], os.O_RDWR); "
                              "fcntl.flock(fd, fcntl.LOCK_EX); print('ok', flush=True); time.sleep(30)", lock],
                             stdout=subprocess.PIPE, text=True)
        try:
            assert p.stdout.readline().strip() == "ok"
            assert amdx._cell_launch_lock_held("reviewer") is True
        finally:
            p.terminate()
            p.wait()
    finally:
        os.close(fd)


def test_rename_refuses_a_twin(host):
    reg = host
    _store_cell("reviewer", iid=IID)
    _store_cell("reviewer", iid=IID2, mesh="msh_" + "2" * 32, key="ge_read_" + "q" * 52)
    _agent_folders("reviewer")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=MESH))
    assert "shares its identity" in str(e.value) and "mesh cell forget reviewer --mesh" in str(e.value)
    assert not reg.calls


def test_rename_refuses_a_linked_folder(host, tmp_path):
    reg = host
    _store_cell("reviewer", iid=IID)
    root = os.path.join(amdx._state_home(), amdx.BRAND_SLUG)
    os.makedirs(os.path.join(root, "harness"), mode=0o700, exist_ok=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), os.path.join(root, "harness", "reviewer"))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None))
    assert "is a link, not a folder" in str(e.value)
    assert not reg.calls and os.path.islink(os.path.join(root, "harness", "reviewer"))


def test_rename_says_when_a_launch_of_the_old_name_remade_its_folders(host, monkeypatch, capsys):
    reg = host
    _store_cell("reviewer", iid=IID)
    root, _ident = _agent_folders("reviewer")

    def patch(req):   # a launch of the old name starts while the server renames
        os.makedirs(os.path.join(root, "agents", "reviewer"), mode=0o700)
        return 200, {"instance": {"instance_id": IID, "name": req.body["name"], "status": "active"}}
    reg.on("PATCH", f"/meshes/{MESH}/instances/{IID}", patch)
    assert amdx.cmd_mesh_cell_rename(ns(old="reviewer", new="critic", mesh=None)) == 0
    err = capsys.readouterr().err
    assert "a launch of «reviewer» started while the cell was being renamed" in err
    assert "a4sx mesh cell stop critic" in err and "a4sx launch --cell critic" in err
    assert os.path.isdir(os.path.join(root, "agents", "reviewer"))        # never removed
