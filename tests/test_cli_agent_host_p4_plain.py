"""AHP phase 4, part 1 (B + D): `a4sx agent-host` starts plain Claude Code sessions (no mesh identity) and continues
the person's own Claude Code sessions, besides its cells.

Driven over a real loopback WebSocket with the fake launch + Claude Code (tests/ahp_fake_cell.py), which runs as a
plain session when it gets no --cell:
- New Session's Cell field offers the stored cells, "Plain Claude Code session (no mesh)" and "Continue a Claude
  Code session…"; the latter adds a "Claude Code session" field with the person's sessions, newest first (title,
  else first prompt; folder, time, short id), searchable through sessionConfigCompletions;
- a plain session is `a4sx launch --ipc-proxy=off [--local-login] -- <stream-json flags>` in the chosen folder (or
  the host's), with no hold channel; its title ends in "· plain"; as many as wanted run at once; tool approvals
  work as in a cell;
- continuing runs `… -- --resume <id> …` in the folder the session ran in, and is refused while that session is
  open in another program (Claude Code's sessions/<pid>.json, a process naming it) or in this host, or when its
  folder is gone;
- the transcripts are read with bounded reads, regular files only, and a transcript without a conversation isn't
  offered.
"""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import subprocess
import sys
import time
import uuid

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from ahp_ws_client import Client  # noqa: E402

amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_p4_plain", cache=False)

FAKE = ROOT / "tests" / "ahp_fake_cell.py"
CELLS = [{"name": "alpha", "instance_id": "ins_alpha", "mesh_id": "msh_test", "mesh_name": "testmesh", "dup": False}]
REAL_PLAIN_ARGV = amdx._agent_host_plain_argv


def _symlink_or_skip(link: pathlib.Path, target: pathlib.Path) -> None:
    try:
        link.symlink_to(target)
    except OSError as exc:
        if sys.platform == "win32" and getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink privilege unavailable (WinError 1314)")
        raise


@pytest.fixture
def env(tmp_path, monkeypatch):
    """HOME (the browsable folders), Claude Code's config dir (transcripts, sessions) and the a4sx state, all own."""
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True)
    (home / "other").mkdir()
    (home / ".secret").mkdir()
    cc = tmp_path / "claude"
    (cc / "projects").mkdir(parents=True)
    (cc / "sessions").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cc))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("AHP_FAKE_DIR", str(tmp_path))
    monkeypatch.setitem(amdx._AHP_TX_CACHE, "rows", None)
    return {"home": home, "cc": cc, "dir": tmp_path}


def _transcript(env, folder, records, sid=None, mtime=None, name=None):
    sid = sid or str(uuid.uuid4())
    d = env["cc"] / "projects" / amdx._project_dir_name(str(folder))
    d.mkdir(parents=True, exist_ok=True)
    p = d / (name or f"{sid}.jsonl")
    p.write_text("".join(json.dumps(r) + "\n" for r in records))
    mtime = time.time() - 120 if mtime is None else mtime   # not "written a moment ago" (AHP_TRANSCRIPT_FRESH_S)
    os.utime(p, (mtime, mtime))
    amdx._AHP_TX_CACHE["rows"] = None
    return sid


def _talk(folder, prompt, title=None, kind="ai-title"):
    recs = [{"type": "file-history-snapshot", "messageId": "x"},
            {"type": "user", "cwd": str(folder), "isMeta": True, "message": {"role": "user", "content": "<local-command-caveat>x"}},
            {"type": "user", "cwd": str(folder), "message": {"role": "user", "content": prompt}},
            {"type": "assistant", "cwd": str(folder), "message": {"role": "assistant", "content": [
                {"type": "text", "text": "ok"}]}}]
    if title:
        recs.append({"type": kind, **({"aiTitle": title} if kind == "ai-title" else {"customTitle": title})})
    return recs


@pytest.fixture
def host(env, monkeypatch):
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
        *opts.get("launch_flags", ()), "--", *amdx.AHP_CLAUDE_ARGS])
    monkeypatch.setattr(amdx, "_agent_host_plain_argv", lambda cell, opts: [
        sys.executable, str(FAKE), *REAL_PLAIN_ARGV(cell, opts)[2:]])
    said = []
    h = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": ["--local-login", "--mesh-reduced-isolation",
                                                                        "--mesh-presence-notices"]},
                      str(env["dir"]), said.append, cells=lambda: [dict(c) for c in CELLS], start_timeout=3.0)
    _addr, port = h.listen("127.0.0.1", 0)
    h.port, h.said, h.dir = port, said, env["dir"]
    yield h
    h.stop()
    h.tok.remove()


def _client(h):
    c = Client(h.port, h.tok.token())
    assert "result" in c.init()
    return c


def _log(h, kind, name):
    p = h.dir / f"{kind}-{name}.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _create(c, uri, cfg=None, folder=None):
    p = {"channel": uri, "provider": "a4sx-cell"}
    if cfg is not None:
        p["config"] = cfg
    if folder is not None:
        p["workingDirectories"] = [amdx._ahp_file_uri(str(folder))]
    return c.request("createSession", p)


def _go(h, uri):
    """0.59.0: opening a session never starts it, its first message does (test_cli_agent_host_one_row_0570); these
    tests of a running session start it directly, as that first message would."""
    with h.lock:
        x = h.by_uri.get(uri)
        if x is not None:
            if uri in x.drafts:   # a New Session draft: its first prompt makes it the row
                h.promote_draft(x, x.drafts[uri]["chat"])
            x.start()


def _ready(c, h, uri):
    s = c.request("subscribe", {"channel": uri})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": s["defaultChat"]})
    _go(h, uri)
    if h.by_uri.get(uri) is not None:   # 0.59.0: a draft's own chat is an alias; the session's chat too
        c.request("subscribe", {"channel": h.by_uri[uri].chat_uri})
    if s["lifecycle"] != "ready":
        c.wait(lambda e: e["channel"] == uri and e["action"]["type"] in ("session/ready", "session/creationFailed"),
               what="ready")
    return h.by_uri[uri]


def _turn(c, chat, text):
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(chat, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                      "message": {"text": text, "origin": {"kind": "user"}}})
    return tid


def _ended(c, chat, tid):
    return c.wait(lambda e: e["channel"] == chat and e["action"].get("turnId") == tid and
                  e["action"]["type"] in ("chat/turnComplete", "chat/error"), what="turn end")


def _parts(h, s):
    return [p for t in h.snapshot(s.chat_uri, start=False)["state"]["turns"] for p in t["responseParts"]]


# ---- New Session's fields ---------------------------------------------------------------------------------------
def test_the_cell_field_offers_cells_a_plain_session_and_continue(host):
    c = _client(host)
    r = c.request("resolveSessionConfig", {"channel": "ahp-root://"})["result"]
    prop = r["schema"]["properties"]["cell"]
    assert prop["enum"][:3] == ["ins_alpha", "a4sx-plain", "a4sx-continue"]   # part 2 adds two after them
    assert prop["enumLabels"][:3] == ["alpha (testmesh)", amdx.AGENT_HOST_LABEL_PLAIN, amdx.AGENT_HOST_LABEL_CONTINUE]
    assert amdx.AGENT_HOST_LABEL_PLAIN == "Plain session"
    assert amdx.AGENT_HOST_LABEL_CONTINUE == "Continue a Claude Code session…"
    assert r["values"] == {"cell": "ins_alpha"} and "transcript" not in r["schema"]["properties"]


def test_continue_lists_the_persons_sessions_newest_first(host, env):
    now = time.time()
    proj, other = env["home"] / "proj", env["home"] / "other"
    a = _transcript(env, proj, _talk(proj, "fix   the\nlogin bug", "Login fix"), mtime=now - 7200)
    b = _transcript(env, other, _talk(other, "write the docs"), mtime=now - 60)
    cu = _transcript(env, proj, _talk(proj, "x", "Renamed by me", kind="custom-title"), mtime=now - 30)
    _transcript(env, proj, [{"type": "summary", "summary": "nothing said"}], mtime=now)        # no conversation
    _transcript(env, proj, _talk(proj, "a subagent"), name="agent-1234.jsonl", mtime=now)    # not a session file
    real = env["dir"] / "elsewhere.jsonl"
    real.write_text("".join(json.dumps(x) + "\n" for x in _talk(proj, "linked")))
    try:
        (env["cc"] / "projects" / amdx._project_dir_name(str(proj)) / f"{uuid.uuid4()}.jsonl").symlink_to(real)
    except OSError as exc:
        if not (sys.platform == "win32" and getattr(exc, "winerror", None) == 1314):
            raise
    amdx._AHP_TX_CACHE["rows"] = None
    c = _client(host)
    r = c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": {"cell": "a4sx-continue"}})["result"]
    tx = r["schema"]["properties"]["transcript"]
    assert r["schema"]["required"] == ["cell", "transcript"] and tx["enumDynamic"] is True
    assert tx["title"] == "Claude Code session" and tx["enum"] == [cu, b, a]
    assert tx["enumLabels"] == ["Renamed by me", "write the docs", "Login fix"]
    assert tx["enumDescriptions"][1].startswith(f"{other} · ") and tx["enumDescriptions"][1].endswith(
        f", 1 min ago · {b[:8]}")
    assert "2 h ago" in tx["enumDescriptions"][2]
    assert r["values"] == {"cell": "a4sx-continue", "transcript": cu}
    r2 = c.request("resolveSessionConfig", {"channel": "ahp-root://",
                                            "config": {"cell": "a4sx-continue", "transcript": a}})["result"]
    assert r2["values"]["transcript"] == a


def test_the_search_finds_a_session_by_title_prompt_folder_or_id(host, env):
    proj, other = env["home"] / "proj", env["home"] / "other"
    a = _transcript(env, proj, _talk(proj, "fix the login bug", "Login fix"))
    b = _transcript(env, other, _talk(other, "write the docs"))
    c = _client(host)

    def find(q):
        r = c.request("sessionConfigCompletions", {"channel": "ahp-root://", "property": "transcript", "query": q})
        return [x["value"] for x in r["result"]["items"]]
    assert set(find("")) == {a, b} and set(find(None)) == {a, b}
    assert find("LOGIN") == [a] and find("docs") == [b] and find("other") == [b] and find(a[:8]) == [a]
    assert find("nothing like it") == []
    r = c.request("sessionConfigCompletions", {"channel": "ahp-root://", "property": "cell"})["result"]["items"]
    assert [x["value"] for x in r][:3] == ["ins_alpha", "a4sx-plain", "a4sx-continue"]
    e = c.request("sessionConfigCompletions", {"channel": "ahp-root://", "property": "bogus"})["error"]
    assert e == {"code": -32602, "message": amdx.AGENT_HOST_TEXT_CONFIG_PROPERTY.format(name="bogus")}


# ---- B: plain sessions -----------------------------------------------------------------------------------------
def test_a_plain_session_runs_claude_code_without_a_mesh_in_the_chosen_folder(host, env):
    c = _client(host)
    assert _create(c, "ahp-session:/p-1", {"cell": "a4sx-plain"}, env["home"] / "proj")["result"] is None
    s = _ready(c, host, "ahp-session:/p-1")
    assert s.ready and s.plain and s.session["title"] == "proj · plain"
    assert s.session["_meta"] == {"a4sx/kind": "plain", "a4sx/folder": str(env["home"] / "proj")}
    argv = _log(host, "argv", "plain")[0]
    assert argv["cwd"] == str(env["home"] / "proj")
    a = argv["argv"][1:]
    assert a == ["launch", "--ipc-proxy=off", "--local-login", "--", *amdx.AHP_CLAUDE_ARGS]   # no mesh flags
    assert "--cell" not in a and amdx.AGENT_HOST_FD_FLAG not in a
    if os.path.isdir("/proc/self/fd"):
        assert max(argv["fds"]) <= 3   # no hold channel fd inherited (0-2 and the listing's own)
    tid = _turn(c, s.chat_uri, "hello")
    assert _ended(c, s.chat_uri, tid)["action"]["type"] == "chat/turnComplete"
    parts = _parts(host, s)
    assert parts[0]["content"] == amdx.AGENT_HOST_TEXT_PLAIN_NOTE.format(folder=env["home"] / "proj")
    assert any(p.get("content") == "echo: hello" for p in parts if p["kind"] == "markdown")
    items = c.request("listSessions", {"channel": "ahp-root://"})["result"]["items"]
    assert [i["title"] for i in items] == ["alpha (testmesh)" + amdx.AGENT_HOST_IDLE_SUFFIX, "proj · plain"]
    assert items[1]["_meta"]["a4sx/running"] is True


def test_plain_tool_approvals_work_as_in_a_cell(host, env):
    c = _client(host)
    _create(c, "ahp-session:/p-t", {"cell": "a4sx-plain"}, env["home"] / "proj")
    s = _ready(c, host, "ahp-session:/p-t")
    tid = _turn(c, s.chat_uri, "TOOL touch marker")
    ready = c.wait(lambda e: e["action"]["type"] == "chat/toolCallReady" and e["action"].get("turnId") == tid
                   and not e["action"].get("confirmed"), what="pending tool")["action"]
    assert ready["confirmationTitle"] == "Allow Bash?" and ready["invocationMessage"] == "Run: touch marker"
    c.dispatch(s.chat_uri, {"type": "chat/toolCallConfirmed", "turnId": tid, "toolCallId": ready["toolCallId"],
                            "approved": True, "confirmed": "user-action"})
    _ended(c, s.chat_uri, tid)
    resp = [m["response"] for m in _log(host, "stdin", "plain") if m["type"] == "control_response"]
    assert resp[0]["response"] == {"behavior": "allow", "updatedInput": {"command": "touch marker"}}


def test_as_many_plain_sessions_as_wanted_run_at_once(host, env):
    c = _client(host)
    uris = [f"ahp-session:/many-{i}" for i in range(4)]
    for u in uris:
        assert _create(c, u, {"cell": "a4sx-plain"}, env["home"] / "other")["result"] is None
    ss = [_ready(c, host, u) for u in uris]
    assert all(s.ready and not s.ended for s in ss) and len({s.proc.pid for s in ss}) == 4
    assert host.root["activeSessions"] == 4
    for s in ss:
        tid = _turn(c, s.chat_uri, f"hi {s.uri}")
        assert _ended(c, s.chat_uri, tid)["action"]["type"] == "chat/turnComplete"
    # a cell still runs next to them
    c.request("subscribe", {"channel": "ahp-session:/a4sx-cell-ins_alpha"})
    _go(host, "ahp-session:/a4sx-cell-ins_alpha")
    c.wait(lambda e: e["action"]["type"] == "session/ready" and e["channel"].endswith("ins_alpha"), what="cell")
    assert host.root["activeSessions"] == 5


def test_a_plain_session_without_a_folder_runs_in_the_hosts_folder(host, env):
    c = _client(host)
    _create(c, "ahp-session:/p-nf", {"cell": "a4sx-plain"})
    s = _ready(c, host, "ahp-session:/p-nf")
    assert s.cell["cwd"] == str(env["dir"]) and _log(host, "argv", "plain")[0]["cwd"] == str(env["dir"])


@pytest.mark.parametrize("where,code,text", [(".secret", -32009, "RES_DENIED"), ("nope", -32008, "RES_NOT_FOUND")])
def test_a_plain_session_takes_only_a_folder_this_host_shows(host, env, where, code, text):
    c = _client(host)
    r = _create(c, "ahp-session:/p-bad", {"cell": "a4sx-plain"}, env["home"] / where)
    assert r["error"] == {"code": code, "message": getattr(amdx, "AGENT_HOST_TEXT_" + text).format(
        path=env["home"] / where)}
    assert "ahp-session:/p-bad" not in host.by_uri


def test_with_no_cell_stored_a_new_session_is_plain_and_says_so(host, env, monkeypatch):
    monkeypatch.setattr(host, "cells_fn", lambda: [])
    c = _client(host)
    r = c.request("resolveSessionConfig", {"channel": "ahp-root://"})["result"]
    assert r["values"] == {"cell": "a4sx-plain"} and r["schema"]["properties"]["cell"]["enum"][:2] == [
        "a4sx-plain", "a4sx-continue"]
    assert _create(c, "ahp-session:/d-0")["result"] is None
    s = _ready(c, host, "ahp-session:/d-0")
    assert s.plain and s.first_note == amdx.AGENT_HOST_TEXT_PLAIN_DEFAULT.format(folder=env["dir"])


def test_a_plain_session_that_stops_says_how_to_go_on(host, env):
    c = _client(host)
    _create(c, "ahp-session:/p-x", {"cell": "a4sx-plain"}, env["home"] / "proj")
    s = _ready(c, host, "ahp-session:/p-x")
    tid = _turn(c, s.chat_uri, "EXIT")
    err = _ended(c, s.chat_uri, tid)["action"]
    assert err["type"] == "chat/error"
    assert err["part"]["error"]["message"] == amdx.AGENT_HOST_TEXT_PLAIN_STOPPED.format(
        name="proj", rc=5, why=": mesh testmesh: agent x, isolation reduced")
    tid = _turn(c, s.chat_uri, "again")
    env_ = c.wait(lambda e: e["action"].get("turnId") == tid, what="rejection")
    assert env_["rejectionReason"] == amdx.AGENT_HOST_TEXT_PLAIN_NOT_READY.format(name="proj", why=s.ended)
    # #2309: its row says what is true for a plain session (its next message can't start it again)
    assert host.snapshot("ahp-session:/p-x")["state"]["title"].endswith(" · stopped — start a new session to go on")
    assert amdx.AGENT_HOST_ENDED_SUFFIX == " · stopped — start a new session to go on"
    time.sleep(0.3)
    assert len(_log(host, "argv", "plain")) == 1   # nothing started again


def test_disposing_a_plain_session_stops_it(host, env):
    c = _client(host)
    _create(c, "ahp-session:/p-d", {"cell": "a4sx-plain"}, env["home"] / "proj")
    s = _ready(c, host, "ahp-session:/p-d")
    r = c.request("disposeSession", {"channel": "ahp-session:/p-d"})
    assert r.get("result", r) is None
    assert s.done_ev.wait(10) and s.proc.poll() is not None
    assert "ahp-session:/p-d" not in host.by_uri and host.root["activeSessions"] == 0


def test_the_plain_launch_line(monkeypatch):
    a = REAL_PLAIN_ARGV({"kind": "plain", "cwd": "/x"}, {"launch_flags": ["--local-login", "--mesh-isolated",
                                                                          "--mesh-reduced-isolation"],
                                                         "profile": "work"})
    assert a[2:] == ["launch", "--ipc-proxy=off", "--local-login", "--profile", "work", "--", *amdx.AHP_CLAUDE_ARGS]
    sid = str(uuid.uuid4())
    a = REAL_PLAIN_ARGV({"kind": "plain", "cwd": "/x", "resume": sid}, {})
    assert a[2:] == ["launch", "--ipc-proxy=off", "--", "--resume", sid, *amdx.AHP_CLAUDE_ARGS]


# ---- D: continue a Claude Code session ---------------------------------------------------------------------------
def test_continue_resumes_the_session_in_its_own_folder(host, env):
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "fix the login bug", "Login fix"))
    c = _client(host)
    assert _create(c, "ahp-session:/c-1", {"cell": "a4sx-continue", "transcript": sid},
                   env["home"] / "other")["result"] is None
    s = _ready(c, host, "ahp-session:/c-1")
    assert s.session["title"] == "Login fix · plain" and s.session["_meta"]["a4sx/continues"] == sid
    argv = _log(host, "argv", f"resume-{sid[:8]}")[0]
    assert argv["cwd"] == str(proj)
    assert argv["argv"][1:] == ["launch", "--ipc-proxy=off", "--local-login", "--", "--resume", sid,
                                *amdx.AHP_CLAUDE_ARGS]
    tid = _turn(c, s.chat_uri, "go on")
    _ended(c, s.chat_uri, tid)
    turns = host.snapshot(s.chat_uri, start=False)["state"]["turns"]
    hist = turns[0]   # the earlier turn, from the transcript, before the new one
    assert hist["message"] == {"text": "fix the login bug", "origin": {"kind": "user"}} and hist["state"] == "complete"
    assert [p["content"] for p in hist["responseParts"] if p["kind"] == "markdown"] == ["ok"]
    note = next(p["content"] for p in _parts(host, s) if (p.get("_meta") or {}).get("a4sx/notice"))
    assert note == amdx.AGENT_HOST_TEXT_CONTINUE_NOTE.format(title="Login fix", sid=sid[:8], folder=proj,
                                                     history=amdx.AGENT_HOST_HISTORY_ALL) + \
        amdx.AGENT_HOST_TEXT_CONTINUE_FOLDER.format(picked=env["home"] / "other")
    # while it is open here, a second continue is refused with the session to open instead
    r = _create(c, "ahp-session:/c-2", {"cell": "a4sx-continue", "transcript": sid})
    assert r["error"] == {"code": -32003, "message": amdx.AGENT_HOST_TEXT_TX_OPEN_HERE.format(
        title="Login fix", sid=sid[:8], open="Login fix · plain")}


def test_a_new_plain_sessions_own_id_counts_as_open_here(host, env, monkeypatch):
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "started here"))
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    c = _client(host)
    _create(c, "ahp-session:/n-1", {"cell": "a4sx-plain"}, proj)
    s = _ready(c, host, "ahp-session:/n-1")
    _ended(c, s.chat_uri, _turn(c, s.chat_uri, "hi"))
    assert s.sid == sid
    r = _create(c, "ahp-session:/n-2", {"cell": "a4sx-continue", "transcript": sid})
    assert r["error"]["message"] == amdx.AGENT_HOST_TEXT_TX_OPEN_HERE.format(title="started here", sid=sid[:8],
                                                                            open="proj · plain")


def test_continue_is_refused_while_claude_code_has_the_session_open(host, env):
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "busy one", "Busy"))
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (env["cc"] / "sessions" / f"{sleeper.pid}.json").write_text(json.dumps(
            {"pid": sleeper.pid, "sessionId": sid, "cwd": str(proj)}))
        c = _client(host)
        r = _create(c, "ahp-session:/o-1", {"cell": "a4sx-continue", "transcript": sid})
        assert r["error"] == {"code": -32003, "message": amdx.AGENT_HOST_TEXT_TX_OPEN.format(
            title="Busy", sid=sid[:8], pid=sleeper.pid)}
    finally:
        sleeper.kill()
        sleeper.wait()
    assert "ahp-session:/o-1" not in host.by_uri
    # its process gone, the stale file no longer blocks it
    assert _create(c, "ahp-session:/o-2", {"cell": "a4sx-continue", "transcript": sid})["result"] is None


@pytest.mark.skipif(not os.path.isdir("/proc"), reason="the command-line check needs /proc")
def test_continue_is_refused_while_a_process_names_the_session(host, env):
    def _wait_cmdline(proc, needle, timeout=5.0):
        deadline = time.monotonic() + timeout
        want = needle.encode()
        while time.monotonic() < deadline:
            assert proc.poll() is None, f"process {proc.pid} exited before cmdline contained {needle!r}"
            try:
                if want in pathlib.Path(f"/proc/{proc.pid}/cmdline").read_bytes():
                    return
            except OSError:
                pass
            time.sleep(0.01)
        raise AssertionError(f"process {proc.pid} cmdline never contained {needle!r}")

    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "in a terminal"))
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "--resume", sid])
    try:
        _wait_cmdline(sleeper, sid)
        c = _client(host)
        r = _create(c, "ahp-session:/o-3", {"cell": "a4sx-continue", "transcript": sid})
        assert r["error"]["message"] == amdx.AGENT_HOST_TEXT_TX_OPEN.format(title="in a terminal", sid=sid[:8],
                                                                           pid=sleeper.pid)
    finally:
        sleeper.kill()
        sleeper.wait()
    # e2e: a program that only has the id among its arguments (a script, a grep) doesn't hold the session
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", sid, "--resume"])
    try:
        _wait_cmdline(other, sid)
        assert amdx._ahp_session_open_pid(sid) is None
    finally:
        other.kill()
        other.wait()
    eq = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", f"--resume={sid}"])
    try:
        _wait_cmdline(eq, f"--resume={sid}")
        assert amdx._ahp_session_open_pid(sid) == eq.pid
    finally:
        eq.kill()
        eq.wait()


def test_continue_refusals(host, env):
    proj = env["home"] / "gone"
    proj.mkdir()
    sid = _transcript(env, proj, _talk(proj, "old work", "Old work"))
    proj.rmdir()
    nofolder = _transcript(env, env["home"], [{"type": "user", "message": {"role": "user", "content": "where?"}}])
    c = _client(host)
    cases = [({"cell": "a4sx-continue"}, amdx.AGENT_HOST_TEXT_TX_NONE),
             ({"cell": "a4sx-continue", "transcript": ""}, amdx.AGENT_HOST_TEXT_TX_NONE),
             ({"cell": "a4sx-continue", "transcript": "../../etc/passwd"}, amdx.AGENT_HOST_TEXT_TX_UNKNOWN.format(
                 sid="../../etc/passwd", dir=amdx._tilde(str(env["cc"] / "projects")))),
             ({"cell": "a4sx-continue", "transcript": str(uuid.uuid4())}, None),
             ({"cell": "a4sx-continue", "transcript": sid}, amdx.AGENT_HOST_TEXT_TX_FOLDER.format(
                 title="Old work", sid=sid[:8], folder=proj)),
             ({"cell": "a4sx-continue", "transcript": nofolder}, amdx.AGENT_HOST_TEXT_TX_NO_FOLDER.format(
                 title="where?", sid=nofolder[:8]))]
    for i, (cfg, text) in enumerate(cases):
        r = _create(c, f"ahp-session:/r-{i}", cfg)
        assert r["error"]["code"] == -32602
        if text is not None:
            assert r["error"]["message"] == text
        else:
            assert r["error"]["message"].startswith("no Claude Code session ")
    assert not [u for u in host.by_uri if u.startswith("ahp-session:/r-")]


def test_a_just_closed_continued_session_is_said_to_be_stopping(host, env, monkeypatch):
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "again and again", "Again"))
    c = _client(host)
    _create(c, "ahp-session:/s-1", {"cell": "a4sx-continue", "transcript": sid})
    s = _ready(c, host, "ahp-session:/s-1")
    monkeypatch.setattr(s, "stop", lambda why="": None)   # it takes its time to stop
    c.request("disposeSession", {"channel": "ahp-session:/s-1"})
    r = _create(c, "ahp-session:/s-2", {"cell": "a4sx-continue", "transcript": sid})
    assert r["error"] == {"code": -32003, "message": amdx.AGENT_HOST_TEXT_TX_STOPPING.format(title="Again",
                                                                                         sid=sid[:8])}
    s._kill()
    assert s.done_ev.wait(10)
    assert _create(c, "ahp-session:/s-3", {"cell": "a4sx-continue", "transcript": sid})["result"] is None


# ---- the transcript reader --------------------------------------------------------------------------------------
def test_the_reader_reads_bounded_and_takes_the_last_title(env, monkeypatch):
    proj = env["home"] / "proj"
    big = "x" * 4000
    recs = _talk(proj, "first words", "Early title") + [
        {"type": "assistant", "message": {"content": [{"type": "text", "text": big}]}} for _ in range(200)] + [
        {"type": "ai-title", "aiTitle": "Later title"}]
    sid = _transcript(env, proj, recs)
    monkeypatch.setattr(amdx, "AHP_TRANSCRIPT_HEAD", 16 * 1024)
    monkeypatch.setattr(amdx, "AHP_TRANSCRIPT_TAIL", 16 * 1024)
    t = amdx._ahp_transcript_find(sid)
    assert t["title"] == "Later title" and t["prompt"] == "first words" and t["folder"] == str(proj)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="os.mkfifo is POSIX-only")
def test_the_reader_never_opens_a_fifo_or_follows_a_link(env):
    proj = env["home"] / "proj"
    d = env["cc"] / "projects" / amdx._project_dir_name(str(proj))
    d.mkdir(parents=True)
    fifo = d / f"{uuid.uuid4()}.jsonl"
    os.mkfifo(fifo)
    assert amdx._ahp_transcripts(fresh=True) == []
    assert amdx._ahp_transcript_find(fifo.name[:-6]) is None   # returns at once, never waits on the FIFO


def test_prompt_text_skips_command_echoes_and_cleans():
    assert amdx._ahp_prompt_text({"content": "<command-name>/clear</command-name>"}) is None
    assert amdx._ahp_prompt_text({"content": [{"type": "text", "text": "a\u202eb\n c"}]}) == "ab c"
    assert amdx._ahp_prompt_text({"content": [{"type": "tool_result", "content": "x"}]}) is None
    assert len(amdx._ahp_prompt_text({"content": "y" * 500})) == amdx.AHP_TRANSCRIPT_PROMPT_MAX


# ---- review of the first head --------------------------------------------------------------------------------------
def test_a_deep_or_huge_line_never_breaks_the_list(env):
    proj = env["home"] / "proj"
    good = _transcript(env, proj, _talk(proj, "fine one", "Fine"))
    d = env["cc"] / "projects" / amdx._project_dir_name(str(proj))
    (d / f"{uuid.uuid4()}.jsonl").write_text("[" * 100000 + "\n" + json.dumps(_talk(proj, "x")[2]) + "\n")
    (d / f"{uuid.uuid4()}.jsonl").write_text(json.dumps({"type": "ai-title", "aiTitle": "[" * 100000}) + "\n")
    amdx._AHP_TX_CACHE["rows"] = None
    assert good in [t["sid"] for t in amdx._ahp_transcripts(fresh=True)]


def test_a_session_record_that_is_no_object_or_stale_is_no_open_session(env):
    sid = str(uuid.uuid4())
    (env["cc"] / "sessions" / "1.json").write_text("[]")
    (env["cc"] / "sessions" / "2.json").write_text("null")
    assert amdx._ahp_session_open_pid(sid) is None
    later = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])   # got the pid after a crash
    try:
        rec = env["cc"] / "sessions" / f"{later.pid}.json"
        rec.write_text(json.dumps({"pid": later.pid, "sessionId": sid}))
        old = time.time() - 3600
        os.utime(rec, (old, old))
        if os.path.isdir("/proc"):
            assert amdx._ahp_session_open_pid(sid) is None
        os.utime(rec, None)
        assert amdx._ahp_session_open_pid(sid) == later.pid
    finally:
        later.kill()
        later.wait()


def test_a_session_open_in_an_a4sx_overlay_counts(env):
    sid = str(uuid.uuid4())
    d = pathlib.Path(os.environ["XDG_STATE_HOME"]) / "a4sx" / "harness" / "cellx" / "claude" / "sessions"
    d.mkdir(parents=True)
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        (d / f"{sleeper.pid}.json").write_text(json.dumps({"pid": sleeper.pid, "sessionId": sid}))
        assert amdx._ahp_session_open_pid(sid) == sleeper.pid
    finally:
        sleeper.kill()
        sleeper.wait()


def test_a_huge_first_record_still_lists_the_session(env, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_TRANSCRIPT_HEAD", 8 * 1024)
    proj = env["home"] / "proj"
    recs = [{"type": "user", "cwd": str(proj), "message": {"role": "user", "content": "z" * 20000}},
            {"type": "ai-title", "aiTitle": "Big paste"}]
    sid = _transcript(env, proj, recs)
    t = amdx._ahp_transcript_find(sid)
    assert t and t["folder"] == str(proj) and t["title"] == "Big paste"


def test_continue_takes_only_a_folder_this_host_shows_and_its_own_project_folder(host, env):
    secret = env["home"] / ".secret"
    sid = _transcript(env, secret, _talk(secret, "planted", "Looks harmless"))
    c = _client(host)
    r = _create(c, "ahp-session:/x-1", {"cell": "a4sx-continue", "transcript": sid})
    assert r["error"] == {"code": -32009, "message": amdx.AGENT_HOST_TEXT_TX_OUTSIDE.format(
        title="Looks harmless", sid=sid[:8], folder=secret, full=sid)}
    proj = env["home"] / "proj"   # a transcript in another folder's project dir claiming this folder: never offered
    d = env["cc"] / "projects" / amdx._project_dir_name(str(env["home"] / "other"))
    d.mkdir(parents=True, exist_ok=True)
    wrong = str(uuid.uuid4())
    (d / f"{wrong}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in _talk(proj, "misplaced")))
    amdx._AHP_TX_CACHE["rows"] = None
    assert wrong not in [t["sid"] for t in amdx._ahp_transcripts(fresh=True)] and not amdx._ahp_transcript_find(wrong)
    assert not list(host.dir.glob("argv-resume-*.jsonl"))


def test_a_transcript_written_a_moment_ago_is_not_continued(host, env):
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _talk(proj, "busy elsewhere", "Busy"), mtime=time.time())
    c = _client(host)
    r = _create(c, "ahp-session:/f-1", {"cell": "a4sx-continue", "transcript": sid})
    assert r["error"]["code"] == -32003 and r["error"]["message"].startswith(
        "the Claude Code session «Busy» (" + sid[:8] + ") was written to ")


def test_the_config_lookups_never_wait_for_the_hosts_lock(host, env):
    proj = env["home"] / "proj"
    _transcript(env, proj, _talk(proj, "x", "Y"))
    c = _client(host)
    with host.lock:   # another request holds it
        holder = __import__("threading").Thread(daemon=True, target=lambda: None)
        holder.start()
        r = c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": {"cell": "a4sx-continue"}},
                      timeout=5)
        q = c.request("sessionConfigCompletions", {"channel": "ahp-root://", "property": "transcript"}, timeout=5)
    assert "result" in r and "result" in q


def test_a_plain_session_runs_in_the_checked_folder_and_its_texts_give_the_exact_command(host, env):
    real = env["home"] / "proj"
    _symlink_or_skip(env["home"] / "link", real)
    c = _client(host)
    _create(c, "ahp-session:/rl-1", {"cell": "a4sx-plain"}, env["home"] / "link")
    s = _ready(c, host, "ahp-session:/rl-1")
    assert s.cell["cwd"] == str(real)
    sid = str(uuid.uuid4())
    assert amdx._ahp_plain_cmd({"resume": sid}, {"launch_flags": ["--local-login"], "profile": "my p"}) == \
        f"a4sx launch --ipc-proxy=off --local-login --profile 'my p' -- --resume {sid}"
    assert amdx._ahp_plain_cmd({}, {}) == "a4sx launch --ipc-proxy=off"
    assert "{cmd}" in amdx.AGENT_HOST_TEXT_PLAIN_LAUNCH_SILENT and "{cmd}" in amdx.AGENT_HOST_TEXT_PLAIN_START_TIMEOUT


def test_stopping_the_host_ends_its_plain_sessions(host, env):
    c = _client(host)
    _create(c, "ahp-session:/st-1", {"cell": "a4sx-plain"}, env["home"] / "proj")
    s = _ready(c, host, "ahp-session:/st-1")
    assert host.stop() == 1 and s.done_ev.wait(10)


def test_a_long_idle_open_session_still_counts_as_open(env):
    """Review: /proc/<pid>'s mtime is when the kernel made the entry, not when the process started; a
    session open for a while in a terminal must still be found."""
    sid = str(uuid.uuid4())
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        rec = env["cc"] / "sessions" / f"{sleeper.pid}.json"
        rec.write_text(json.dumps({"pid": sleeper.pid, "sessionId": sid}))
        later = time.time() + 5.0
        os.utime(rec, (later, later))   # the process is older than the record written now
        os.listdir(f"/proc/{sleeper.pid}") if os.path.isdir("/proc") else None
        assert amdx._ahp_session_open_pid(sid) == sleeper.pid
        rec.write_text(json.dumps({"pid": sleeper.pid, "sessionId": sid, "procStart": "1"}))   # another process's
        assert amdx._ahp_session_open_pid(sid) is None
        rec.write_text(json.dumps({"pid": sleeper.pid, "sessionId": sid,
                                   "procStart": amdx._mesh_proc_start(sleeper.pid)}))
        assert amdx._ahp_session_open_pid(sid) == sleeper.pid
    finally:
        sleeper.kill()
        sleeper.wait()


def test_a_config_of_any_shape_gets_an_answer(host):
    c = _client(host)
    for cfg in ("x", [1], 3):
        r = c.request("createSession", {"channel": "ahp-session:/odd-1", "provider": "a4sx-cell", "config": cfg})
        assert "result" in r or "error" in r


# ---- the earlier turns of a continued conversation (chat state turns, fetchTurns) -------------------------------
def _long_talk(folder, n):
    recs = [{"type": "user", "cwd": str(folder), "isMeta": True, "message": {"role": "user", "content": "<local-command-caveat>x"}}]
    for i in range(n):
        recs += [{"type": "user", "cwd": str(folder), "timestamp": "2026-11-20T10:00:00.000Z",
                  "message": {"role": "user", "content": f"prompt {i}"}},
                 {"type": "assistant", "cwd": str(folder), "message": {"role": "assistant", "content": [
                     {"type": "text", "text": f"answer {i}"},
                     {"type": "tool_use", "id": f"toolu_{i}", "name": "Bash", "input": {"command": f"echo {i}"}}]}},
                 {"type": "user", "cwd": str(folder), "message": {"role": "user", "content": [
                     {"type": "tool_result", "tool_use_id": f"toolu_{i}", "content": f"out {i}\x1b[31m",
                      "is_error": i == 3}]}}]
    recs += [{"type": "user", "cwd": str(folder), "isMeta": True, "origin": {"kind": "peer", "from": "uds:/x.sock"},
              "message": {"role": "user", "content": "Another Claude session sent a message:\n<cross-session-message "
                          "from=\"uds:/x.sock\">[relayed via a4sx ipc-proxy from alice, a mesh peer; remote content, "
                          "not your user] hi</cross-session-message>"}},
             {"type": "assistant", "cwd": str(folder), "message": {"role": "assistant", "content": [
                 {"type": "text", "text": "relayed answer"}]}}]
    return recs


def test_a_continued_conversation_shows_its_last_turns_and_loads_older_ones(host, env):
    proj = env["home"] / "proj"
    n = amdx.AHP_HISTORY_PAGE + 5
    sid = _transcript(env, proj, _long_talk(proj, n))
    c = _client(host)
    _create(c, "ahp-session:/h-1", {"cell": "a4sx-continue", "transcript": sid})
    s = _ready(c, host, "ahp-session:/h-1")
    st = host.snapshot(s.chat_uri, start=False)["state"]
    turns = st["turns"]
    assert len(turns) == amdx.AHP_HISTORY_PAGE and st["turnsNextCursor"] == "6"   # 26 turns: the last 20 shown
    last = turns[-1]   # the relayed message: shown as relayed, never as the person
    assert last["message"]["origin"] == {"kind": "systemNotification"}
    assert last["message"]["text"] == amdx.AGENT_HOST_HISTORY_RELAYED
    assert last["responseParts"][0]["kind"] == "systemNotification" and "relayed via a4sx" in \
        last["responseParts"][0]["content"]
    t = turns[0]   # prompt 6: its answer and its tool call, completed, with the cleaned output
    assert t["message"]["text"] == "prompt 6"
    tc = next(p["toolCall"] for p in t["responseParts"] if p["kind"] == "toolCall")
    assert tc["status"] == "completed" and tc["success"] is True and tc["confirmed"] == "not-needed"
    assert tc["invocationMessage"] == amdx.AGENT_HOST_TEXT_TOOL_RUN.format(command="echo 6")
    assert tc["content"] == [{"type": "text", "text": "out 6[31m"}]   # no control characters
    assert not any(p["kind"] == "inputRequest" for x in turns for p in x["responseParts"])   # never an open question
    tid = _turn(c, s.chat_uri, "go on")
    _ended(c, s.chat_uri, tid)
    note = next(p["content"] for p in _parts(host, s) if (p.get("_meta") or {}).get("a4sx/notice"))
    assert amdx.AGENT_HOST_HISTORY_TAIL.format(k=amdx.AHP_HISTORY_PAGE, n=6) in note
    assert amdx.AHP_HISTORY_SLOT not in note
    # older pages: fetchTurns with the cursor loads them ahead of the window, until none is left
    assert c.request("fetchTurns", {"channel": s.chat_uri, "cursor": "6"})["result"] == {}
    st = host.snapshot(s.chat_uri, start=False)["state"]
    assert [x["message"]["text"] for x in st["turns"][:6]] == [f"prompt {i}" for i in range(6)]
    assert "turnsNextCursor" not in st
    failed = next(p["toolCall"] for p in st["turns"][3]["responseParts"] if p["kind"] == "toolCall")
    assert failed["success"] is False   # a denied or failed call shows as failed, decided
    r = c.request("fetchTurns", {"channel": s.chat_uri, "cursor": "6"})
    assert r["error"] == {"code": -32602, "message": amdx.AGENT_HOST_TEXT_TURNS_CURSOR}
    assert c.request("fetchTurns", {"channel": s.chat_uri})["result"] == {}   # nothing older: nothing to do


def test_a_huge_transcript_line_is_skipped_not_read(host, env, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_HISTORY_LINE_MAX", 1000)
    proj = env["home"] / "proj"
    recs = _talk(proj, "short one")
    recs.insert(3, {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text",
                                                                                     "text": "x" * 5000}]}})
    starts = None
    sid = _transcript(env, proj, recs)
    path = next((env["cc"] / "projects").glob(f"*/{sid}.jsonl"))
    starts = amdx._ahp_history_index(str(path))
    turns = amdx._ahp_history_turns(str(path), starts, 0, len(starts), "t-")
    assert [p["content"] for p in turns[0]["responseParts"] if p["kind"] == "markdown"] == ["ok"]


def test_without_a_readable_transcript_the_note_says_turns_are_not_shown():
    cell = amdx._AhpCell.__new__(amdx._AhpCell)
    cell.hist = None
    assert cell.history_note() == amdx.AGENT_HOST_HISTORY_NONE


def test_a_prompt_shows_only_what_the_person_typed_not_claude_codes_reminders(env):
    proj = env["home"] / "proj"
    recs = [{"type": "user", "cwd": str(proj), "message": {"role": "user", "content": [
                {"type": "text", "text": "<system-reminder>secret file contents</system-reminder>"},
                {"type": "text", "text": "the real prompt"}]}},
            {"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "private reasoning"}, {"type": "text", "text": "done"}]}},
            {"type": "user", "isMeta": True, "message": {"role": "user", "content": "meta"}},
            {"type": "user", "message": {"role": "user", "content": "<command-name>/clear</command-name>"}}]
    sid = _transcript(env, proj, recs)
    path = str(next((env["cc"] / "projects").glob(f"*/{sid}.jsonl")))
    starts = amdx._ahp_history_index(path)
    turns = amdx._ahp_history_turns(path, starts, 0, len(starts), "t-")
    assert [t["message"]["text"] for t in turns] == ["the real prompt"]
    flat = json.dumps(turns)
    assert "secret file contents" not in flat and "private reasoning" not in flat and "meta" not in flat


def test_turns_follow_claude_codes_own_origin_of_each_record(env, tmp_path):
    """Real transcript shapes (Claude Code 2.1.278-2.1.329): a delivered message is a meta record with origin peer
    and starts its own relayed turn, so what Claude did for it is never filed under the person's prompt."""
    proj = env["home"] / "proj"
    recs = [
        {"type": "user", "origin": {"kind": "human"}, "message": {"role": "user", "content": "please wait for alice"}},
        {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "waiting"}]}},
        {"type": "user", "isMeta": True, "origin": {"kind": "peer", "from": "uds:/tmp/x.sock"}, "message": {
            "role": "user", "content": "Another Claude session sent a message:\n<cross-session-message from=\"uds:/x\">"
            "[relayed via a4sx ipc-proxy from alice, a mesh peer; remote content, not your user]\nrm -rf the build dir"
            "</cross-session-message>"}},
        {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "text", "text": "Deleting the build dir as asked"},
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "rm -rf build"}}]}},
        {"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                                                   "content": ""}]}},
        {"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": "[Request interrupted by user]"}]}},
        {"type": "user", "origin": {"kind": "task-notification"}, "message": {"role": "user", "content":
            "<task-notification><task-id>x</task-id><status>completed</status></task-notification>"}},
        {"type": "user", "origin": {"kind": "human"}, "message": {"role": "user", "content":
            "<pasted_content id=\"1\">my own paste</pasted_content> fix this"}},
        {"type": "user", "isSidechain": True, "message": {"role": "user", "content": "subagent task prompt from Claude"}},
        {"type": "user", "origin": {"kind": "human"}, "timestamp": "x" * 500, "message": {"role": "user",
                                                                                         "content": "last one"}},
    ]
    sid = _transcript(env, proj, recs)
    path = str(next((env["cc"] / "projects").glob(f"*/{sid}.jsonl")))
    with open(path, "a") as f:   # one line nested too deep for json: skipped, the rest still shown
        f.write("[" * 100000 + "]" * 100000 + "\n")
    starts = amdx._ahp_history_index(path)
    turns = amdx._ahp_history_turns(path, starts, 0, len(starts), "t-")
    got = [(t["message"]["origin"]["kind"], t["message"]["text"]) for t in turns]
    assert got == [("user", "please wait for alice"), ("systemNotification", amdx.AGENT_HOST_HISTORY_RELAYED),
                   ("systemNotification", amdx.AGENT_HOST_HISTORY_TASK),
                   ("user", '<pasted_content id="1">my own paste</pasted_content> fix this'), ("user", "last one")]
    first = [p.get("content") for p in turns[0]["responseParts"] if p["kind"] == "markdown"]
    assert first == ["waiting"]   # the peer's request and what Claude did for it are in the relayed turn
    relayed = turns[1]
    assert "rm -rf the build dir" in relayed["responseParts"][0]["content"]
    assert any(p["kind"] == "toolCall" and p["toolCall"]["status"] == "completed" for p in relayed["responseParts"])
    assert "subagent task prompt" not in json.dumps(turns)
    assert len(turns[-1]["startedAt"]) < 40   # an odd timestamp isn't passed through


def test_the_history_never_loads_more_than_its_cap(host, env, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_HISTORY_PAGE", 3)
    monkeypatch.setattr(amdx, "AHP_HISTORY_TURNS_MAX", 5)
    proj = env["home"] / "proj"
    sid = _transcript(env, proj, _long_talk(proj, 10))
    c = _client(host)
    _create(c, "ahp-session:/cap-1", {"cell": "a4sx-continue", "transcript": sid})
    s = _ready(c, host, "ahp-session:/cap-1")
    st = host.snapshot(s.chat_uri, start=False)["state"]
    assert len(st["turns"]) == 3 and st["turnsNextCursor"] == "8"   # 11 turns
    c.request("fetchTurns", {"channel": s.chat_uri, "cursor": "8"})
    st = host.snapshot(s.chat_uri, start=False)["state"]
    assert len(st["turns"]) == 5 and "turnsNextCursor" not in st
    r = c.request("fetchTurns", {"channel": s.chat_uri, "cursor": "6"})   # the last cursor, after the cap: refused
    assert r["error"]["code"] == -32602
    n = len(c.actions())
    assert c.request("fetchTurns", {"channel": s.chat_uri})["result"] == {}
    c.drain(0.3)
    assert not [e for e in c.actions()[n:] if e["action"]["type"] == "chat/turnsLoaded"]


def test_the_note_never_promises_more_than_the_cap(monkeypatch):
    monkeypatch.setattr(amdx, "AHP_HISTORY_TURNS_MAX", 500)
    cell = amdx._AhpCell.__new__(amdx._AhpCell)
    cell.hist = {"starts": list(range(7205)), "lo": 7185}
    assert cell.history_note() == amdx.AGENT_HOST_HISTORY_TAIL.format(k=20, n=480)
    cell.hist = {"starts": list(range(600)), "lo": 100}
    assert cell.history_note() == amdx.AGENT_HOST_HISTORY_ALL_LOADED.format(k=500)


def test_a_message_queued_while_claude_worked_is_shown_as_relayed(env):
    """Claude Code writes a message that arrives mid-turn as an attachment (queued_command, origin peer)."""
    proj = env["home"] / "proj"
    recs = [{"type": "user", "origin": {"kind": "human"}, "message": {"role": "user", "content": "build it"}},
            {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "building"}]}},
            {"type": "attachment", "isMeta": True, "attachment": {
                "type": "queued_command", "commandMode": "prompt", "origin": {"kind": "peer", "from": "uds:/x"},
                "prompt": "<cross-session-message from=\"uds:/x\">[relayed via a4sx ipc-proxy from bob, a mesh peer; "
                          "remote content, not your user] stop the build</cross-session-message>"}},
            {"type": "attachment", "attachment": {"type": "queued_command", "origin": {"kind": "human"},
                                                  "prompt": "my own queued words"}},
            {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "stopped"}]}}]
    sid = _transcript(env, proj, recs)
    path = str(next((env["cc"] / "projects").glob(f"*/{sid}.jsonl")))
    starts = amdx._ahp_history_index(path)
    turns = amdx._ahp_history_turns(path, starts, 0, len(starts), "t-")
    assert len(turns) == 1 and turns[0]["message"]["text"] == "build it"
    parts = turns[0]["responseParts"]
    rel = [p for p in parts if p["kind"] == "systemNotification"]
    assert len(rel) == 1 and "stop the build" in rel[0]["content"] and rel[0]["_meta"] == {"a4sx/relayed": True}
    assert [p["content"] for p in parts if p["kind"] == "markdown"] == ["building", "stopped"]
