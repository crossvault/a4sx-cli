"""AHP phase 4, part 2 (A + E): "New cell…" and "Convert to a cell…" in `a4sx agent-host`'s New Session.

The mesh pick comes from the person's a4sx sign-in (GET /meshes, here a fake server on loopback); the cell is made
by the same CLI path as the VS Code extension's Convert to cell: `a4sx launch --new-cell [--as NAME] --mesh ID --yes
--agent-host-fd N -- [--resume ID] …` (the browser-approved claim). The fake launch (tests/ahp_fake_cell.py) prints
the claim's link and code like the real one, then "stores" the cell and runs as it:
- the Mesh field lists only active meshes the person is a member of; without a sign-in it has one entry that says
  `a4sx login`, and createSession refuses with that text; a refused sign-in and a failing server are said too;
- the Cell name field offers what is typed (only a name a new cell can take), the converted session's title as a
  name, and "Let the server propose a name";
- the claim's link and code are said in the chat; once approved the session IS the stored cell (its title, its
  instance id, listed once); a declined claim is a failed session with the launch's own text;
- Convert continues the transcript (`--resume`) in its folder, with D's refusals.
"""
from __future__ import annotations

import http.server
import itertools
from tests._builders import load_python_module
import json
import os
import pathlib
import sys
import threading
import time
import uuid

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from ahp_ws_client import Client  # noqa: E402

amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_p4_new_cell", cache=False)

FAKE = ROOT / "tests" / "ahp_fake_cell.py"
CELLS = [{"name": "alpha", "instance_id": "ins_alpha", "mesh_id": "msh_test", "mesh_name": "testmesh", "dup": False}]
REAL_CLAIM_ARGV = amdx._agent_host_claim_argv
MESHES = [{"mesh_id": "msh_test", "name": "testmesh", "role": "admin", "status": "active"},
          {"mesh_id": "msh_old", "name": "oldmesh", "role": "member", "status": "active",
           "archived_at": "2026-01-01T00:00:00Z"},
          {"mesh_id": "msh_public", "name": "notmine", "status": "active"},
          {"mesh_id": "msh_team", "name": "team", "role": "member", "status": "active"},
          {"mesh_id": "msh_wait", "name": "frozen", "role": "member", "status": "suspended"}]


class _Server(http.server.BaseHTTPRequestHandler):
    answer = (200, {"meshes": MESHES})
    seen = []

    def do_GET(self):  # noqa: N802
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        st, body = type(self).answer
        data = json.dumps(body).encode()
        self.send_response(st)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture
def server(monkeypatch):
    _Server.answer, _Server.seen = (200, {"meshes": MESHES}), []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("A4SX_BASE", f"127.0.0.1:{srv.server_address[1]}")
    monkeypatch.setenv("A4SX_SESSION", "amdx_test_signin")
    yield _Server
    srv.shutdown()


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True)
    cc = tmp_path / "claude"
    (cc / "projects").mkdir(parents=True)
    (cc / "sessions").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cc))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("AHP_FAKE_DIR", str(tmp_path))
    for v in ("A4SX_SESSION", "AGENT_MDX_SESSION"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(amdx, "SESSION_FILE", str(tmp_path / "no-signin"))
    monkeypatch.setattr(amdx, "LIB_FILE", str(tmp_path / "no-amdx.json"))
    monkeypatch.setitem(amdx._AHP_TX_CACHE, "rows", None)
    monkeypatch.setitem(amdx._AHP_MESHES_CACHE, "val", None)
    monkeypatch.setitem(amdx._AHP_MESHES_CACHE, "fail", None)
    return {"home": home, "cc": cc, "dir": tmp_path}


def _cells(d):
    p = d / "claimed.jsonl"
    extra = [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
    return [dict(c) for c in CELLS] + extra


@pytest.fixture
def host(env, monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd), "--",
        *amdx.AHP_CLAUDE_ARGS])
    monkeypatch.setattr(amdx, "_agent_host_claim_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), *REAL_CLAIM_ARGV(cell, fd, opts)[2:]])
    said = []
    h = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": ["--local-login"]}, str(env["dir"]),
                      said.append, cells=lambda: _cells(env["dir"]), start_timeout=3.0)
    _addr, port = h.listen("127.0.0.1", 0)
    h.port, h.said, h.dir = port, said, env["dir"]
    yield h
    h.stop()
    h.tok.remove()


_TURN_SEQ = itertools.count(1)


def _client(h):
    c = Client(h.port, h.tok.token())
    assert "result" in c.init()
    return c


def _log(h, kind, name):
    p = h.dir / f"{kind}-{name}.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _cfg(c, config):
    return c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": config})["result"]


def _create(c, uri, cfg):
    return c.request("createSession", {"channel": uri, "provider": "a4sx-cell", "config": cfg})


def _talk(folder, prompt, title):
    return [{"type": "user", "cwd": str(folder), "message": {"role": "user", "content": prompt}},
            {"type": "assistant", "cwd": str(folder), "message": {"role": "assistant", "content": [
                {"type": "text", "text": "ok"}]}}, {"type": "ai-title", "aiTitle": title}]


def _transcript(env, folder, records):
    sid = str(uuid.uuid4())
    d = env["cc"] / "projects" / amdx._project_dir_name(str(folder))
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{sid}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    old = time.time() - 120   # not "written a moment ago"
    os.utime(d / f"{sid}.jsonl", (old, old))
    amdx._AHP_TX_CACHE["rows"] = None
    return sid


def _go(h, uri):
    """0.59.0: opening a session never starts it, its first message does (test_cli_agent_host_one_row_0570); these
    tests of a running session start it directly, as that first message would."""
    with h.lock:
        x = h.by_uri.get(uri)
        if x is not None:
            if uri in x.drafts:   # a New Session draft: its first prompt makes it the row
                h.promote_draft(x, x.drafts[uri]["chat"])
            x.start()


def _ready(c, h, uri, ok=True):
    s = c.request("subscribe", {"channel": uri})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": s["defaultChat"]})
    _go(h, uri)
    if h.by_uri.get(uri) is not None:   # 0.59.0: a draft's own chat is an alias; the session's chat too
        c.request("subscribe", {"channel": h.by_uri[uri].chat_uri})
    if s["lifecycle"] == "creating":
        e = c.wait(lambda e: e["channel"] == uri and e["action"]["type"] in ("session/ready", "session/creationFailed"),
                   what="ready")
        assert (e["action"]["type"] == "session/ready") == ok, e
        return h.by_uri.get(uri), e
    return h.by_uri[uri], None


# ---- the fields ---------------------------------------------------------------------------------------------------
def test_the_cell_field_offers_new_cell_and_convert(host, server):
    c = _client(host)
    p = _cfg(c, {})["schema"]["properties"]["cell"]
    assert p["enum"][-2:] == ["a4sx-new-cell", "a4sx-convert"]
    assert p["enumLabels"][-2:] == ["New cell…", "Convert to a cell…"]


def test_the_mesh_field_lists_only_active_meshes_you_are_a_member_of(host, server):
    c = _client(host)
    r = _cfg(c, {"cell": "a4sx-new-cell"})
    m = r["schema"]["properties"]["mesh"]
    assert m["title"] == "Mesh" and m["enum"] == ["msh_test", "msh_team"] and m["enumLabels"] == ["testmesh", "team"]
    assert r["schema"]["required"] == ["cell", "mesh"] and r["values"]["mesh"] == "msh_test"
    assert r["values"]["name"] == "" and r["schema"]["properties"]["name"]["title"] == "Cell name"
    assert server.seen[0] == ("/meshes?limit=100", "Bearer amdx_test_signin")
    assert _cfg(c, {"cell": "a4sx-new-cell", "mesh": "msh_team"})["values"]["mesh"] == "msh_team"
    items = c.request("sessionConfigCompletions", {"channel": "ahp-root://", "property": "mesh"})["result"]["items"]
    assert [i["value"] for i in items] == ["msh_test", "msh_team"]


def test_the_name_field_takes_what_is_typed_when_a_cell_can_have_it(host, server):
    c = _client(host)

    def names(q, cfg=None):
        r = c.request("sessionConfigCompletions", {"channel": "ahp-root://", "property": "name", "query": q,
                                                   "config": cfg or {"cell": "a4sx-new-cell"}})
        return [(i["value"], i["label"], i["description"]) for i in r["result"]["items"]]
    assert names("my-cell")[0] == ("my-cell", "my-cell", amdx.AGENT_HOST_NAME_ITEM)
    assert names("My Cell!")[0] == ("", "My Cell!", amdx.AGENT_HOST_NAME_RULE)
    assert names("alpha")[0] == ("", "alpha", amdx.AGENT_HOST_NAME_TAKEN)
    assert names("")[-1] == ("", amdx.AGENT_HOST_NAME_SERVER, amdx.AGENT_HOST_LABEL_NAME_DESC) and len(names("")) == 1


def test_convert_suggests_a_name_from_the_sessions_title(host, server, env):
    sid = _transcript(env, env["home"] / "proj", _talk(env["home"] / "proj", "go", "Fix the Löwen login bug now"))
    c = _client(host)
    r = _cfg(c, {"cell": "a4sx-convert", "transcript": sid})
    assert set(r["schema"]["properties"]) == {"cell", "transcript", "mesh", "name"}
    assert r["values"]["name"] == "fix-the-lowen-login"
    assert amdx._ahp_suggest_name("Fix the Löwen login bug", {"fix-the-lowen-login"}) == "fix-the-lowen-login-2"
    assert amdx._ahp_suggest_name("!!!", set()) == ""


# ---- no sign-in, a refused one, a failing server -------------------------------------------------------------------
def test_without_a_signin_the_mesh_field_and_create_say_a4sx_login(host, env):
    c = _client(host)
    m = _cfg(c, {"cell": "a4sx-new-cell"})["schema"]["properties"]["mesh"]
    assert m["enum"] == ["a4sx-signin"] and m["enumLabels"] == ["Not signed in: run `a4sx login` in a terminal"]
    assert m["enumDescriptions"] == [amdx.AGENT_HOST_TEXT_SIGNIN.format(label="New cell…")]
    for cell, label in (("a4sx-new-cell", "New cell…"), ("a4sx-convert", "Convert to a cell…")):
        r = _create(c, f"ahp-session:/s-{cell}", {"cell": cell, "mesh": "msh_test"})
        assert r["error"] == {"code": -32602, "message": amdx.AGENT_HOST_TEXT_SIGNIN.format(label=label)}
    assert "a4sx login" in amdx.AGENT_HOST_TEXT_SIGNIN and not list(host.dir.glob("argv-*.jsonl"))


@pytest.mark.parametrize("answer,text", [((401, {"error": {"code": "unauthorized"}}), "SIGNIN_REFUSED"),
                                         ((503, {}), "MESHES_FAILED")])
def test_a_refused_signin_or_a_failing_server_is_said(host, server, answer, text):
    server.answer = answer
    c = _client(host)
    r = _create(c, "ahp-session:/f-1", {"cell": "a4sx-new-cell", "mesh": "msh_test"})
    want = (amdx.AGENT_HOST_TEXT_SIGNIN_REFUSED.format(label="New cell…") if text == "SIGNIN_REFUSED" else
            amdx.AGENT_HOST_TEXT_MESHES_FAILED.format(why="the server had a temporary problem"))
    assert r["error"] == {"code": -32602, "message": want}


def test_the_mesh_and_name_refusals(host, server):
    c = _client(host)
    cases = [({"cell": "a4sx-new-cell"}, amdx.AGENT_HOST_TEXT_MESH_PICK.format(label="New cell…", got="none")),
             ({"cell": "a4sx-new-cell", "mesh": "msh_public"}, amdx.AGENT_HOST_TEXT_MESH_PICK.format(
                 label="New cell…", got="'msh_public'")),
             ({"cell": "a4sx-new-cell", "mesh": "a4sx-signin"}, amdx.AGENT_HOST_TEXT_MESH_PICK.format(
                 label="New cell…", got="'a4sx-signin'")),
             ({"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "Bad Name"},
              amdx.AGENT_HOST_TEXT_CELL_NAME.format(name="Bad Name")),
             ({"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "alpha"},
              amdx.AGENT_HOST_TEXT_CELL_NAME_TAKEN.format(name="alpha")),
             ({"cell": "a4sx-convert", "mesh": "msh_test", "name": "x1"}, amdx.AGENT_HOST_TEXT_TX_NONE)]
    for i, (cfg, text) in enumerate(cases):
        assert _create(c, f"ahp-session:/m-{i}", cfg)["error"] == {"code": -32602, "message": text}
    server.answer = (200, {"meshes": [MESHES[2]]})
    amdx._AHP_MESHES_CACHE["val"] = None
    r = _create(c, "ahp-session:/m-none", {"cell": "a4sx-new-cell", "mesh": "msh_test"})
    assert r["error"]["message"] == amdx.AGENT_HOST_TEXT_MESHES_NONE.format(label="New cell…")
    assert not list(host.dir.glob("argv-*.jsonl"))


# ---- A: a new cell -------------------------------------------------------------------------------------------------
def test_a_new_cell_is_claimed_said_in_the_chat_and_then_is_that_cell(host, server):
    c = _client(host)
    assert _create(c, "ahp-session:/new-1", {"cell": "a4sx-new-cell", "mesh": "msh_team",
                                             "name": "scout"})["result"] is None
    s = host.by_uri["ahp-session:/new-1"]
    assert s.session["title"] == "scout (team) · new" + amdx.AGENT_HOST_IDLE_SUFFIX   # 0.59.0: until it starts
    s, _ = _ready(c, host, "ahp-session:/new-1")
    a = _log(host, "argv", "scout")[0]["argv"][1:]
    fd = a[a.index(amdx.AGENT_HOST_FD_FLAG) + 1]
    afd = a[a.index(amdx.AGENT_HOST_ATTACH_FLAG) + 1]   # phase 4 (C): the launcher's channel for more sessions
    assert a == ["launch", "--new-cell", "--as", "scout", "--mesh", "msh_team", "--yes", amdx.AGENT_HOST_FD_FLAG, fd,
                 amdx.AGENT_HOST_ATTACH_FLAG, afd, "--local-login", "--", *amdx.AHP_CLAUDE_ARGS]
    notes = [p["content"] for t in host.snapshot(s.chat_uri, start=False)["state"]["turns"]
             for p in t["responseParts"] if p["kind"] == "systemNotification"]
    assert notes[0] == amdx.AGENT_HOST_TEXT_CLAIM_NOTE.format(mesh="team", lines="\n".join([
        f"http://{os.environ['A4SX_BASE']}/meshes/claim#clm_0123456789abcdef0123456789abcdef",
        "Enter this code on the page: ABCD-1234"]))
    assert s.name == "scout" and s.cell["instance_id"] == "ins_newscout" and host.by_iid["ins_newscout"] is s
    c.wait(lambda e: e["action"]["type"] == "session/titleChanged" and e["action"]["title"] == "scout (testmesh)",
           what="title")
    items = c.request("listSessions", {"channel": "ahp-root://"})["result"]["items"]
    assert [i["title"] for i in items] == ["alpha (testmesh)" + amdx.AGENT_HOST_IDLE_SUFFIX,   # alpha isn't running
                                           "scout (testmesh)"]   # listed once, as this session
    tid = f"t-{next(_TURN_SEQ)}-{time.monotonic_ns()}"
    c.dispatch(s.chat_uri, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                            "message": {"text": "hello", "origin": {"kind": "user"}}})
    c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/turnComplete", what="turn")
    parts = [p for t in host.snapshot(s.chat_uri, start=False)["state"]["turns"] for p in t["responseParts"]]
    assert any(p.get("content") == amdx.AGENT_HOST_TEXT_NEW_NOTE.format(name="scout", mesh="testmesh") for p in parts)
    # a second session of it: another session of the same cell (phase 4 part 3)
    r = c.request("createSession", {"channel": "ahp-session:/new-2", "config": {"cell": "ins_newscout"}})
    assert r["result"] is None and host.by_uri["ahp-session:/new-2"].run is s


def test_a_new_cell_that_ran_and_ended_starts_again_at_its_next_message(host, server, monkeypatch):
    """#2309 review: once its claim stored it, a new cell is a stored cell: when its launch ends, its next message
    starts it again (the stored cell's launch, once, with --resume of its conversation), as its stop text says."""
    sid = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd), "--",
        *(["--resume", cell["resume"]] if cell.get("resume") else []), *amdx.AHP_CLAUDE_ARGS])
    uri = "ahp-session:/new-9"
    c = _client(host)
    _create(c, uri, {"cell": "a4sx-new-cell", "mesh": "msh_team", "name": "scout"})
    s, _ = _ready(c, host, uri)
    assert s.adopted()

    def turn(text):
        tid = f"t-{next(_TURN_SEQ)}-{time.monotonic_ns()}"
        c.dispatch(s.chat_uri, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                                "message": {"text": text, "origin": {"kind": "user"}}})
        return c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] in (
            "chat/turnComplete", "chat/error"), what="turn end", timeout=20)["action"]
    assert turn("hello")["type"] == "chat/turnComplete" and s.sid == sid
    err = turn("EXIT")
    assert err["type"] == "chat/error" and err["part"]["error"]["message"].endswith(
        "Your next message here starts it again, on this conversation")
    assert s.done_ev.wait(15)
    assert host.snapshot(uri)["state"]["title"].endswith(amdx.AGENT_HOST_STOPPED_SUFFIX)
    assert turn("go on")["type"] == "chat/turnComplete"
    n = host.by_uri[uri]
    assert n is not s and not n.claim and n.uri == uri and host.by_iid["ins_newscout"] is n
    runs = [x["argv"] for x in _log(host, "argv", "scout")]
    assert len(runs) == 2 and "--new-cell" in runs[0] and runs[1][runs[1].index("--resume") + 1] == sid


def test_without_a_name_the_server_proposes_one(host, server):
    c = _client(host)
    _create(c, "ahp-session:/new-3", {"cell": "a4sx-new-cell", "mesh": "msh_test", "name": ""})
    s, _ = _ready(c, host, "ahp-session:/new-3")
    a = _log(host, "argv", "brave-otter")[0]["argv"]
    assert "--as" not in a and s.name == "brave-otter"


def test_a_declined_claim_is_a_failed_session_with_the_launchs_text(host, server, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_CLAIM", "deny")
    c = _client(host)
    _create(c, "ahp-session:/new-4", {"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "nope"})
    _s, e = _ready(c, host, "ahp-session:/new-4", ok=False)
    assert e["action"]["error"]["message"] == amdx.AGENT_HOST_TEXT_CLAIM_ENDED.format(
        why="the cell was declined in the browser; nothing was stored", label="New cell…")
    # #2309: a claim is never started again by a message; its title and the answer say what to do instead
    s = host.by_uri["ahp-session:/new-4"]
    assert host.snapshot("ahp-session:/new-4")["state"]["title"].endswith(amdx.AGENT_HOST_ENDED_SUFFIX)
    c.request("subscribe", {"channel": s.chat_uri})
    seq = c.dispatch(s.chat_uri, {"type": "chat/turnStarted", "turnId": "t-claim", "startedAt": amdx._ahp_now(),
                                  "message": {"text": "again", "origin": {"kind": "user"}}})
    env = c.wait(lambda x: (x.get("origin") or {}).get("clientSeq") == seq, what="the rejection")
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_CLAIM_NOT_READY.format(why=s.ended, label="New cell…")
    assert env["rejectionReason"].startswith("the new cell isn't running (") and env["rejectionReason"].endswith(
        "If its key was stored, it is in the Cell field of a new session (`a4sx mesh cells` lists it); otherwise "
        "start a new session with \"New cell…\" again; this message wasn't sent")


def test_the_claim_launch_line():
    sid = str(uuid.uuid4())
    a = REAL_CLAIM_ARGV({"name": "x1", "mesh_id": "msh_a", "resume": sid}, 9,
                        {"launch_flags": ["--mesh-reduced-isolation"], "profile": "p"})
    assert a[2:] == ["launch", "--new-cell", "--as", "x1", "--mesh", "msh_a", "--yes", amdx.AGENT_HOST_FD_FLAG, "9",
                     "--mesh-reduced-isolation", "--profile", "p", "--", "--resume", sid, *amdx.AHP_CLAUDE_ARGS]


def test_a_client_cannot_smuggle_the_mesh_answer(host, server):
    c = _client(host)
    r = c.request("createSession", {"channel": "ahp-session:/sm-1", "provider": "a4sx-cell",
                                    "config": {"cell": "a4sx-new-cell", "mesh": "msh_evil"},
                                    "\u0000meshes": ["ok", [{"id": "msh_evil", "name": "evil"}]]})
    assert r["error"]["message"] == amdx.AGENT_HOST_TEXT_MESH_PICK.format(label="New cell…", got="'msh_evil'")


# ---- E: convert to a cell ------------------------------------------------------------------------------------------
def test_convert_continues_the_session_in_a_new_cell_in_its_folder(host, server, env):
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "build the thing", "Build the thing"))
    c = _client(host)
    assert _create(c, "ahp-session:/cv-1", {"cell": "a4sx-convert", "transcript": sid, "mesh": "msh_test",
                                            "name": "builder"})["result"] is None
    s, _ = _ready(c, host, "ahp-session:/cv-1")
    log = _log(host, "argv", "builder")[0]
    assert log["cwd"] == str(proj) and log["argv"][-len(amdx.AHP_CLAUDE_ARGS) - 2:-len(amdx.AHP_CLAUDE_ARGS)] == [
        "--resume", sid]
    assert s.first_note == amdx.AGENT_HOST_TEXT_CONVERT_NOTE.format(name="builder", mesh="testmesh",
                                                                    title="Build the thing", sid=sid[:8], folder=proj,
                                                                    history=amdx.AHP_HISTORY_SLOT)
    r = _create(c, "ahp-session:/cv-2", {"cell": "a4sx-continue", "transcript": sid})
    assert r["error"]["code"] == -32003   # it is open here now, in the new cell


def test_the_claim_note_keeps_only_the_bare_link_even_from_an_older_link_line(host, server, monkeypatch):
    """2026-12-03: the code is always typed; a link line with anything after `#<claim_id>` is shown bare."""
    monkeypatch.setenv("AHP_FAKE_CLAIM", "oldlink")
    c = _client(host)
    _create(c, "ahp-session:/ol-1", {"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "oldlink"})
    s, _ = _ready(c, host, "ahp-session:/ol-1")
    notes = [p["content"] for t in host.snapshot(s.chat_uri, start=False)["state"]["turns"]
             for p in t["responseParts"] if p["kind"] == "systemNotification"]
    claim = [n for n in notes if n.startswith("To make the new cell")]
    link = f"http://{os.environ['A4SX_BASE']}/meshes/claim#clm_0123456789abcdef0123456789abcdef"
    assert len(claim) == 1 and f"{link}\n" in claim[0] and f"{link}/" not in claim[0]
    assert s.session["_meta"]["a4sx/claim"] == link


# ---- review of the first head --------------------------------------------------------------------------------------
def test_lines_after_the_claim_never_show_a_second_link_or_take_over_another_cell(host, server, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_CLAIM", "phish")
    c = _client(host)
    _create(c, "ahp-session:/ph-1", {"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "honest"})
    s, _ = _ready(c, host, "ahp-session:/ph-1")
    notes = [p["content"] for t in host.snapshot(s.chat_uri, start=False)["state"]["turns"]
             for p in t["responseParts"] if p["kind"] == "systemNotification"]
    claim = [n for n in notes if n.startswith("To make the new cell")]
    assert len(claim) == 1 and "evil.example" not in claim[0] and "ZZZZ-9999" not in claim[0]
    assert s.name == "honest" and s.cell["instance_id"] == "ins_newhonest" and "ins_alpha" not in host.by_iid


def test_while_a_claim_is_stored_but_not_running_its_cell_is_not_started_twice(host, server):
    c = _client(host)
    _create(c, "ahp-session:/cl-1", {"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "twice"})
    s = host.by_uri["ahp-session:/cl-1"]
    with host.lock:
        s.claimed, s.claim_state = ("twice", "ins_newtwice"), "landed"
        assert host._claiming("ins_newtwice") is s


def test_an_unapproved_claim_times_out_with_its_own_text():
    assert "{min} minutes" in amdx.AGENT_HOST_TEXT_CLAIM_TIMEOUT and "{label}" in amdx.AGENT_HOST_TEXT_CLAIM_TIMEOUT
    assert amdx.AHP_CLAIM_TIMEOUT_S > amdx.MESH_CLAIM_TTL_MAX


def test_a_failing_server_is_asked_once_per_few_seconds(host, server):
    server.answer = (503, {})
    c = _client(host)
    for _ in range(3):
        c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": {"cell": "a4sx-new-cell"}})
    assert len(server.seen) == 1


def _say(c, s, text):
    tid = f"t-{next(_TURN_SEQ)}-{time.monotonic_ns()}"
    c.dispatch(s.chat_uri, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                            "message": {"text": text, "origin": {"kind": "user"}}})
    c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/turnComplete", what="turn")


def test_a_new_and_a_converted_cell_get_their_last_conversation_recorded_in_their_folder(host, server, env, monkeypatch):
    sid_new = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid_new)
    c = _client(host)
    _create(c, "ahp-session:/rec-1", {"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "rec"})
    s, _ = _ready(c, host, "ahp-session:/rec-1")
    _say(c, s, "hi")   # Claude Code names its session at the first turn
    assert amdx._cell_last_get("rec", "ins_newrec") == {"sid": sid_new, "cwd": os.path.realpath(str(host.dir))}
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "carry on", "Carry on"))
    _create(c, "ahp-session:/rec-2", {"cell": "a4sx-convert", "transcript": sid, "mesh": "msh_test", "name": "conv"})
    s2, _ = _ready(c, host, "ahp-session:/rec-2")
    _say(c, s2, "hi")
    assert amdx._cell_last_get("conv", "ins_newconv") == {"sid": sid, "cwd": os.path.realpath(str(proj))}
    assert s2.cell["cwd"] == str(proj)


def test_a_converted_claims_texts_name_convert(host, server, env, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_CLAIM", "deny")
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "x", "Y"))
    c = _client(host)
    _create(c, "ahp-session:/cd-1", {"cell": "a4sx-convert", "transcript": sid, "mesh": "msh_test", "name": "cd"})
    _s, e = _ready(c, host, "ahp-session:/cd-1", ok=False)
    assert e["action"]["error"]["message"] == amdx.AGENT_HOST_TEXT_CLAIM_ENDED.format(
        why="the cell was declined in the browser; nothing was stored", label="Convert to a cell…")


# ---- review ------------------------------------------------------------------------------------------
def test_convert_from_a_symlinked_folder_runs_in_the_folder_as_recorded(host, server, env):
    real = env["home"] / "proj"
    link = env["home"] / "link"
    try:
        link.symlink_to(real)
    except OSError as e:
        if getattr(e, "winerror", None) == 1314:
            pytest.skip(f"Windows symlink privilege unavailable (WinError 1314): {e}")
        raise
    sid = _transcript(env, link, _talk(link, "via a link", "Via a link"))
    c = _client(host)
    _create(c, "ahp-session:/ln-1", {"cell": "a4sx-convert", "transcript": sid, "mesh": "msh_test", "name": "lnk"})
    _ready(c, host, "ahp-session:/ln-1")
    log = _log(host, "argv", "lnk")[0]
    assert host.by_uri["ahp-session:/ln-1"].cell["cwd"] == str(link) and os.path.samefile(log["cwd"], link)


def test_a_launch_that_ends_after_its_claim_stored_the_cell_names_that_cell(host, server, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_CLAIM", "stored-then-gone")
    c = _client(host)
    _create(c, "ahp-session:/sg-1", {"cell": "a4sx-new-cell", "mesh": "msh_test"})
    _s, e = _ready(c, host, "ahp-session:/sg-1", ok=False)
    msg = e["action"]["error"]["message"]
    assert "brave-otter" in msg and "was stored" in msg and "launch --cell brave-otter" in msg
    assert "brave-otter" in host.by_uri["ahp-session:/sg-1"].session["title"]


def test_a_refused_adoption_stops_its_launch(host, server, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_CLAIM", "phish")
    c = _client(host)
    _create(c, "ahp-session:/ra-1", {"cell": "a4sx-new-cell", "mesh": "msh_test", "name": "taken"})
    s = host.by_uri["ahp-session:/ra-1"]
    with host.lock:   # the landing line names a cell that was stored before this claim
        s.claim_before.add("ins_newtaken")
    _s, e = _ready(c, host, "ahp-session:/ra-1", ok=False)
    assert e["action"]["error"]["errorType"] == "claimRefused"
    assert s.ended == amdx.AGENT_HOST_TEXT_CLAIM_ODD and s.done_ev.wait(15) and "ins_newtaken" not in host.by_iid


def test_an_unapproved_claim_stops_after_its_time_with_its_text(host, server, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_CLAIM", "hang")
    monkeypatch.setattr(amdx, "AHP_CLAIM_TIMEOUT_S", 1.0)
    monkeypatch.setattr(host, "start_timeout", 1.0)
    c = _client(host)
    _create(c, "ahp-session:/to-1", {"cell": "a4sx-new-cell", "mesh": "msh_test"})
    _s, e = _ready(c, host, "ahp-session:/to-1", ok=False)
    assert e["action"]["error"]["message"] == amdx.AGENT_HOST_TEXT_CLAIM_TIMEOUT.format(min=0, label="New cell…")
    assert host.by_uri["ahp-session:/to-1"].done_ev.wait(15)


# ---- #2623: the claim's landed line (stderr) and Claude Code's ready (stdout) come in either order -----------------
def _until(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


def _stderr_after_ready(monkeypatch):
    """Claude Code's ready is always read first: the claim's stderr is read once the ready waits for it, however long the
    start takes."""
    real = amdx._AhpCell._read_stderr

    def late(self):
        _until(lambda: self.ready_pending)
        return real(self)
    monkeypatch.setattr(amdx._AhpCell, "_read_stderr", late)


@pytest.mark.parametrize("ready_first", [False, True])
def test_a_new_cell_is_adopted_even_when_its_ready_is_read_before_the_claims_line(host, server, monkeypatch, ready_first):
    """#2623: Claude Code's ready came first (its stdout was read before the claim's stderr): the ready waits for the
    landed line, and the session is the stored cell (it starts again at its next message)."""
    if ready_first:
        _stderr_after_ready(monkeypatch)
    c = _client(host)
    _create(c, "ahp-session:/r-1", {"cell": "a4sx-new-cell", "mesh": "msh_team", "name": "scout"})
    s, _ = _ready(c, host, "ahp-session:/r-1")
    assert s.ready and not s.ready_pending and s.claim_state == "landed"
    t = s.ready_timer   # 0.59.170: the wait for the landed line ends at the real ready (its default: 5 s)
    if ready_first:
        assert t is not None and t.daemon
    if t is not None:
        t.join(1.0)
        assert not t.is_alive() and t.finished.is_set()
    assert s.adopted() and host.by_iid["ins_newscout"] is s and s.name == "scout"
    assert isinstance(s._stderr_thread, threading.Thread) and isinstance(s._stdout_thread, threading.Thread)


def test_without_the_claims_line_a_new_cell_is_ready_after_the_wait_as_before(host, server, monkeypatch):
    """#2623: a launch that never prints the landed line is ready after AHP_CLAIM_LINE_WAIT_S, as before (not
    adopted); its ready waited for that line, not longer."""
    monkeypatch.setattr(amdx, "AHP_CLAIM_LINE_WAIT_S", 1.0)
    monkeypatch.setattr(amdx._AhpCell, "_CLAIM_LANDED", amdx.re.compile(r"(?!)"))   # the line is never recognised
    seen = []
    real = amdx._AhpCell._mark_ready

    def mark(self, force=False):
        seen.append((time.monotonic(), force, self.ready_pending))
        return real(self, force)
    monkeypatch.setattr(amdx._AhpCell, "_mark_ready", mark)
    c = _client(host)
    _create(c, "ahp-session:/r-2", {"cell": "a4sx-new-cell", "mesh": "msh_team", "name": "scout"})
    s, _ = _ready(c, host, "ahp-session:/r-2")
    assert s.ready and not s.ended and not s.ready_pending and s.claimed is None and not s.adopted()
    first = next(t for t, force, _p in seen if not force)
    done = next(t for t, force, pending in seen if force and pending)
    assert done - first >= 0.9 and "ins_newscout" not in host.by_iid


def test_a_claims_line_read_after_ready_is_still_ignored(host, server, monkeypatch):
    """#2623 keeps the one-shot reader: once the session is ready (here after the wait), a landed line read later
    never makes it a stored cell."""
    monkeypatch.setattr(amdx, "AHP_CLAIM_LINE_WAIT_S", 0.3)
    real = amdx._AhpCell._read_stderr

    def after_ready(self):   # review: no time window: stderr is read only once the session is ready
        _until(lambda: self.ready or self.ended, timeout=60)
        return real(self)
    monkeypatch.setattr(amdx._AhpCell, "_read_stderr", after_ready)
    c = _client(host)
    _create(c, "ahp-session:/r-3", {"cell": "a4sx-new-cell", "mesh": "msh_team", "name": "scout"})
    s, _ = _ready(c, host, "ahp-session:/r-3")
    assert s.ready and s.claimed is None
    assert _until(lambda: any("«scout» (ins_newscout)" in x for x in list(s.err_tail)))
    with host.lock:
        assert s.claimed is None and s.claim_state == "collect" and not s.adopted()
        assert "ins_newscout" not in host.by_iid


class _Proc:
    """A launch that has ended (or is stopped) for the direct tests below: its stderr is what is left in the pipe."""
    pid = 999999

    def __init__(self, err=b""):
        self.stderr = __import__("io").BytesIO(err)
        self.calls = []

    def wait(self, timeout=None):
        self.calls.append(("wait", timeout))
        return 0

    def poll(self):
        return 0

    def terminate(self):
        self.calls.append(("terminate",))

    def kill(self):
        self.calls.append(("kill",))


def _pending(host, uri, name):
    c = _client(host)
    _create(c, uri, {"cell": "a4sx-new-cell", "mesh": "msh_team", "name": name})
    s = host.by_uri[uri]
    with host.lock:
        s.claim_state, s.ready_pending = "said", True   # Claude Code said ready, the landed line isn't read yet
    return c, s


def _landed(host, name):
    iid = f"ins_new{name}"
    with open(host.dir / "claimed.jsonl", "a") as f:
        f.write(json.dumps({"name": name, "instance_id": iid, "mesh_id": "msh_team", "mesh_name": "team",
                            "dup": False}) + "\n")
    return f"a4sx: the cell «{name}» ({iid}) is in the mesh «team», approved by «me».\n".encode(), iid


def test_at_the_end_of_stderr_a_ready_that_waited_is_ready_as_before(host, server, monkeypatch):
    """#2623: stderr ends without the landed line: the ready that waited for it completes there (not adopted)."""
    monkeypatch.setattr(amdx, "AHP_CLAIM_LINE_WAIT_S", 60.0)   # never the timer here
    _c, s = _pending(host, "ahp-session:/eof-1", "scout")
    s.proc = _Proc(b"some other line\n")
    s._read_stderr()
    assert s.ready and not s.ready_pending and s.claimed is None and not s.adopted() and not s.ended


def test_a_launch_that_ends_while_ready_waits_still_reads_its_claims_line(host, server, monkeypatch):
    """#2623 review: the launch ended with the landed line still in the pipe: _wait lets the stderr reader drain it
    first, so the session is adopted (and then stopped), never judged before that line."""
    monkeypatch.setattr(amdx, "AHP_CLAIM_LINE_WAIT_S", 60.0)
    _c, s = _pending(host, "ahp-session:/eof-2", "scout")
    line, iid = _landed(host, "scout")
    s.proc = _Proc(line)
    real = amdx._AhpCell._read_stderr

    def late():
        assert s.done_ev.wait(5.0), "_wait never reached done_ev"
        real(s)
    s._stderr_thread = threading.Thread(target=late, daemon=True)
    s._stderr_thread.start()
    s._wait()
    s._stderr_thread.join(5.0)
    assert not s._stderr_thread.is_alive()
    assert s.ready and s.claimed == ("scout", iid) and s.adopted() and host.by_iid[iid] is s
    assert s.ended and host.snapshot("ahp-session:/eof-2")["state"]["title"].endswith(amdx.AGENT_HOST_STOPPED_SUFFIX)


def test_a_launch_that_ends_while_its_stderr_stays_open_is_ready_as_before(host, server, monkeypatch):
    """#2623 review: a child holds stderr open after the launch ended: _wait waits AHP_STDERR_DRAIN_S, then the
    ready that waited completes as before (not adopted), and the launch's end is said."""
    monkeypatch.setattr(amdx, "AHP_CLAIM_LINE_WAIT_S", 60.0)
    monkeypatch.setattr(amdx, "AHP_STDERR_DRAIN_S", 0.2)
    _c, s = _pending(host, "ahp-session:/eof-3", "scout")
    s.proc = _Proc()
    hold = threading.Event()
    s._stderr_thread = threading.Thread(target=hold.wait, daemon=True)
    s._stderr_thread.start()
    t0 = time.monotonic()
    s._wait()
    hold.set()
    assert time.monotonic() - t0 >= 0.15
    assert s.ready and not s.ready_pending and not s.adopted() and s.ended


@pytest.mark.skipif(amdx.pf_win(), reason="the POSIX stop paths")
@pytest.mark.parametrize("pending", [True, False])
def test_a_stop_while_ready_waits_ends_the_launch_at_once(host, server, monkeypatch, pending):
    """#2623 review: while ready waits only for the landed line (Claude Code runs), a stop terminates the launch at
    once, as before; a real claim wait still gets the launch's Ctrl-C path (it revokes the key)."""
    _c, s = _pending(host, f"ahp-session:/stop-{pending}", "scout")
    with host.lock:
        s.ready_pending = pending
    sigs = []
    monkeypatch.setattr(amdx.os, "killpg", lambda pid, sig: sigs.append(sig))
    p = _Proc()
    s._kill_launch(p)
    if pending:
        assert sigs == [] and p.calls[0] == ("terminate",)
    else:
        import signal
        assert sigs == [signal.SIGINT] and ("terminate",) not in p.calls


def test_a_new_cell_whose_launch_ends_with_its_claims_line_unread_is_still_adopted(host, server, monkeypatch):
    """#2623 review, end to end through _spawn_cell: Claude Code said ready, then the launch ended while the claim's
    landed line was still unread in the stderr pipe: _wait lets the stderr reader drain it first, so the session is
    adopted (then it has stopped, as a stored cell that starts again at its next message)."""
    monkeypatch.setattr(amdx, "AHP_CLAIM_LINE_WAIT_S", 60.0)   # never the timer here
    real = amdx._AhpCell._read_stderr

    def after_exit(self):   # stderr is read only once the launch has ended and _wait runs
        _until(lambda: self.done_ev.is_set(), timeout=60)
        return real(self)
    monkeypatch.setattr(amdx._AhpCell, "_read_stderr", after_exit)
    uri = "ahp-session:/e2e-1"
    c = _client(host)
    _create(c, uri, {"cell": "a4sx-new-cell", "mesh": "msh_team", "name": "scout"})
    st = c.request("subscribe", {"channel": uri})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": st["defaultChat"]})
    _go(host, uri)
    s = host.by_uri[uri]
    assert _until(lambda: s.ready_pending, timeout=30)   # stdout handled the ready reply; the claim's line waits
    with host.lock:   # the launch ends (Claude Code's stdin closes)
        s.stdin_q.append(None)
        s.stdin_ev.set()
    assert s.done_ev.wait(30) and _until(lambda: s.ended, timeout=30)
    with host.lock:
        assert s.ready and s.claimed == ("scout", "ins_newscout") and s.adopted() and host.by_iid["ins_newscout"] is s
        assert host.snapshot(uri)["state"]["title"].endswith(amdx.AGENT_HOST_STOPPED_SUFFIX)
