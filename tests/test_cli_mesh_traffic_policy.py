"""CLI 0.23.0: mesh traffic policies (specs/mesh-registry/v0.4 §23; decision 2026-11-04).

`mesh create --policy`, the first-mesh briefing (a real choice at a terminal, one line without one), `mesh policy`
(show; stricter direct; wider through the confirm page), `mesh flows` saying "open by policy", and deny entries
that `mesh deny` writes and `mesh allow` lifts.
"""
from __future__ import annotations

import json
import os
import time

import pytest

from tests.test_cli_mesh_registry import CARD, CFI, MESH, amdx, ns, out_of, reg  # noqa: F401

CREATE = dict(name="review-ring", protocol="review", protocol_version="1", description=None, visibility=None,
              join_policy=None, manifest_digest=None, manifest_ref=None)


class Tty:
    def __init__(self, answers):
        self.answers = list(answers)

    def isatty(self):
        return True


@pytest.fixture
def tty(monkeypatch):
    def make(*answers):
        t = Tty(answers)
        monkeypatch.setattr(amdx.sys, "stdin", t)
        monkeypatch.setattr("builtins.input", lambda prompt="": print(prompt, end="") or t.answers.pop(0))
        return t
    return make


def test_version():
    assert amdx.__version__ == "1.1.0"


def test_create_with_the_flag_sends_it_and_says_what_the_mesh_got(reg, capsys):
    reg.on("POST", "/meshes", lambda r: (201, {**CARD, "traffic_policy": r.body["traffic_policy"]}))
    assert amdx.cmd_mesh_create(ns(**CREATE, policy="closed")) == 0
    assert reg.calls[-1].body["traffic_policy"] == "closed"
    assert [c.method for c in reg.calls] == ["POST"]                    # no lookup: the person chose
    assert ("traffic policy: closed — no cell can message another until you allow each pair with "
            "`a4sx mesh allow`") in out_of(capsys)


def test_first_mesh_at_a_terminal_is_briefed_and_asked(reg, capsys, tty):
    reg.on("GET", r"/meshes\?owner=me&limit=1", (200, {"meshes": [], "traffic_policy_default": "open"}))
    reg.on("POST", "/meshes", lambda r: (201, {**CARD, "traffic_policy": r.body["traffic_policy"]}))
    tty("maybe", "own")
    assert amdx.cmd_mesh_create(ns(**CREATE)) == 0
    text = out_of(capsys)
    assert amdx.MESH_TEXT_POLICY_BRIEF in text
    assert "  open    Every cell in this mesh can message the others, unless you set rules.  (default)" in text
    assert "  own     each person's cells can message each other; cells of different people need `a4sx mesh allow`" in text
    assert "  closed  no cell can message another until you allow each pair with `a4sx mesh allow`" in text
    assert "`a4sx mesh deny A B` always blocks a pair, whatever the policy." in text
    assert "Traffic policy [open/own/closed] (Enter = open): " in text
    assert "type one of: open, own, closed (or press Enter for open)" in text
    assert reg.calls[-1].body["traffic_policy"] == "own"
    assert "traffic policy: own — each person's cells" in text


def test_enter_takes_the_default(reg, capsys, tty):
    reg.on("GET", r"/meshes\?owner=me&limit=1", (200, {"meshes": [], "traffic_policy_default": "open"}))
    reg.on("POST", "/meshes", lambda r: (201, {**CARD, "traffic_policy": r.body["traffic_policy"]}))
    tty("")
    assert amdx.cmd_mesh_create(ns(**CREATE)) == 0
    assert reg.calls[-1].body["traffic_policy"] == "open"


def test_not_the_first_mesh_no_question(reg, capsys, tty):
    reg.on("GET", r"/meshes\?owner=me&limit=1", (200, {"meshes": [CARD], "traffic_policy_default": "open"}))
    reg.on("POST", "/meshes", (201, {**CARD, "traffic_policy": "open"}))
    tty()
    assert amdx.cmd_mesh_create(ns(**CREATE)) == 0
    text = out_of(capsys)
    assert amdx.MESH_TEXT_POLICY_BRIEF not in text and "traffic_policy" not in reg.calls[-1].body
    assert ("traffic policy: open (the default; choose with --policy open|own|closed, or later with "
            "`a4sx mesh policy review-ring`)") in text


def test_no_terminal_no_flag_uses_the_default_in_one_line(reg, capsys):
    reg.on("POST", "/meshes", (201, {**CARD, "traffic_policy": "open"}))
    assert amdx.cmd_mesh_create(ns(**CREATE)) == 0
    assert [c.method for c in reg.calls] == ["POST"] and "traffic_policy" not in reg.calls[-1].body
    lines = [ln for ln in out_of(capsys).splitlines() if "traffic policy" in ln]
    assert lines == ["traffic policy: open (the default; choose with --policy open|own|closed, or later with "
                     "`a4sx mesh policy review-ring`)"]


def test_a_registry_without_policies_says_closed_and_asks_nothing(reg, capsys, tty):
    reg.on("GET", r"/meshes\?owner=me&limit=1", (200, {"meshes": []}))
    reg.on("POST", "/meshes", (201, CARD))
    tty()
    assert amdx.cmd_mesh_create(ns(**CREATE)) == 0
    text = out_of(capsys)
    assert amdx.MESH_TEXT_POLICY_BRIEF not in text
    assert ("traffic policy: closed (this registry has no traffic policies yet: allow each pair with "
            "`a4sx mesh allow`)") in text


# ---- mesh policy -------------------------------------------------------------------------------------
def test_policy_shows_the_current_one(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "traffic_policy": "open"}))
    assert amdx.cmd_mesh_policy(ns(mesh=MESH, policy=None)) == 0
    assert "«review-ring» traffic policy: open — Every cell in this mesh can message the others, unless you set rules." in out_of(capsys)


def test_policy_stricter_is_direct(reg, capsys):
    reg.on("PUT", f"/meshes/{MESH}/traffic-policy", lambda r: (200, {"traffic_policy": r.body["traffic_policy"], "rev": 4}))
    assert amdx.cmd_mesh_policy(ns(mesh=MESH, policy="closed")) == 0
    assert reg.calls[-1].body == {"traffic_policy": "closed"}
    text = out_of(capsys)
    assert f"«{MESH}» traffic policy: closed" in text
    assert "Running proxies apply it at their next list refresh, within a minute." in text


def test_policy_wider_goes_to_the_browser(reg, capsys):
    url = f"http://{reg.base}/meshes/confirm/{CFI}"
    reg.on("PUT", f"/meshes/{MESH}/traffic-policy",
           (202, {"intent_id": CFI, "confirm_url": url, "expires_at": "2026-11-04T20:00:00Z"}))
    assert amdx.cmd_mesh_policy(ns(mesh=MESH, policy="open")) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.opened == [url]
    assert amdx.MESH_TEXT_NEEDS_BROWSER in out_of(capsys)
    # a key's answer is the 409 needs_signin with the intent: the same
    reg.on("PUT", f"/meshes/{MESH}/traffic-policy", reg.needs_signin())
    assert amdx.cmd_mesh_policy(ns(mesh=MESH, policy="open")) == amdx.MESH_EXIT_NEEDS_BROWSER


def test_the_parser_knows_both_commands():
    import argparse
    p = argparse.ArgumentParser()
    amdx._mesh_add_parser(p.add_subparsers(dest="cmd"))
    a = p.parse_args(["mesh", "create", "x", "--protocol", "p", "--protocol-version", "1", "--policy", "own"])
    assert a.policy == "own"
    a = p.parse_args(["mesh", "policy", "x", "closed"])
    assert a.fn is amdx.cmd_mesh_policy and a.policy == "closed"
    with pytest.raises(SystemExit):
        p.parse_args(["mesh", "policy", "x", "wide"])


# ---- flows: deny entries and "open by policy" ------------------------------------------------------------
def test_deny_writes_an_entry_and_allow_lifts_it(tmp_path):
    from tests.test_cli_mesh import flows_doc, run
    home = tmp_path / "h"
    home.mkdir()
    run(home, "allow", "alice", "bob", "--create-identity")
    p = run(home, "deny", "alice", "bob")
    (den,) = flows_doc(home)[1]["denies"]
    assert (den["from_name"], den["to_name"]) == ("alice", "bob") and den["id"].startswith("d-")
    assert f"denied {den['id']} alice -x-> bob (beats every allow and the mesh's traffic policy; `" in p.stdout
    run(home, "deny", "alice", "bob")                                   # a second deny adds nothing
    assert len(flows_doc(home)[1]["denies"]) == 1
    assert f"{den['id']}  alice -x-> bob  deny (beats every allow and the mesh policy)" in run(home, "flows").stdout
    p = run(home, "allow", "alice", "bob")
    assert flows_doc(home)[1]["denies"] == [] and f"lifted deny {den['id']} alice -x-> bob" in p.stdout
    # --both lifts both directions
    run(home, "deny", "alice", "bob")
    run(home, "deny", "bob", "alice")
    run(home, "allow", "alice", "bob", "--both")
    assert flows_doc(home)[1]["denies"] == []


def test_deny_both_blocks_the_pair_and_deny_id_removes_a_printed_deny(tmp_path):
    """#2172: `mesh deny A B` blocks only A -> B (and says so); --both blocks the pair. #2174: `--id d-…` removes the
    deny it printed; an unknown id changes nothing, not even the rev."""
    from tests.test_cli_mesh import flows_doc, run
    home = tmp_path / "h"
    home.mkdir()
    run(home, "allow", "alice", "bob", "--both", "--create-identity")
    p = run(home, "deny", "alice", "bob")
    assert "This blocks only messages from alice to bob. To block messages the other way too, run it again with " \
           "--both." in p.stdout
    (one,) = flows_doc(home)[1]["denies"]
    q = run(home, "deny", "--id", one["id"], check=False, A4SX_HARNESS="1")   # inside a cell: refused
    assert q.returncode != 0 and "refusing to lift deny" in q.stderr and "nothing was changed" in q.stderr
    assert len(flows_doc(home)[1]["denies"]) == 1
    p = run(home, "deny", "--id", one["id"])
    assert f"lifted deny {one['id']} alice -x-> bob" in p.stdout and flows_doc(home)[1]["denies"] == []
    assert "no flow matched" not in p.stdout
    rev = flows_doc(home)[1]["rev"]
    p = run(home, "deny", "--id", "d-nothere")
    assert "no flow or deny has the id d-nothere: nothing was changed" in p.stdout and "mesh allow A B` lifts a deny" in p.stdout
    assert flows_doc(home)[1]["rev"] == rev                             # nothing matched: no new rev
    p = run(home, "deny", "alice", "bob", "--both")
    pairs = {(d["from_name"], d["to_name"]) for d in flows_doc(home)[1]["denies"]}
    assert pairs == {("alice", "bob"), ("bob", "alice")} and "This blocks only" not in p.stdout
    assert not [f for f in flows_doc(home)[1]["flows"] if {f.get("from_name"), f.get("to_name")} == {"alice", "bob"}]
    run(home, "allow", "alice", "bob", "--both")
    assert flows_doc(home)[1]["denies"] == []


def test_flows_says_open_by_policy_from_the_proxys_peer_view(reg, capsys, monkeypatch):
    root = reg.home / "keys"
    monkeypatch.setattr(amdx, "_mesh_key_root", lambda: str(root))
    d = root / "alice" / "mesh" / MESH
    d.mkdir(parents=True)
    for p in (root, root / "alice", root / "alice" / "mesh", d):
        os.chmod(p, 0o700)
    doc = {"v": 1, "mesh_id": MESH, "instance_id": "ins_1", "peers": [], "traffic": "open",
           "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (d / "peers.json").write_text(json.dumps(doc))
    assert amdx._mesh_policy_views() == [("alice", MESH, "open")]
    amdx._mesh_print_policies()
    assert (f"  alice in mesh {MESH}: open by policy: every session of that mesh may message it and receive from it, "
            "unless a deny below blocks the pair") in out_of(capsys)
    doc["traffic"] = "closed"
    (d / "peers.json").write_text(json.dumps(doc))
    assert amdx._mesh_policy_views() == []
