"""CLI 0.59.8 (#2301 A1, C3): a cell this computer has no reduced-isolation yes for (#2118) in VS Code's Agents window.

Before: opening its row started a launch that refused (no terminal can answer the question), and the window showed
only the old conversation, its row still "not running — type to start". Now the agent host:
- knows before launching (the launch's own check, _ahp_consent_check / _cell_consent_state) and never launches it;
- says why and the fix as a host notice in the chat (what, why, the exact command in a code block, what it means);
- says it in the row: the title suffix " · needs your OK first", and the description (AHP session `activity`, which
  VS Code 1.147 shows under the title while the row needs input; the status says it needs input);
- offers «Open a terminal» (Windows: a new console; Linux: a terminal program of the desktop) running the fixed argv
  `a4sx launch --cell NAME`, only on a person's click (human_response), where the person answers; never answered,
  never --yes, never --mesh-reduced-isolation; and «Start it here», which checks again;
- starts normally once the yes is stored.
`a4sx mesh cells --json` says the same per cell: local.consent = accepted | needed | not_needed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest

from tests.test_cli_agent_host_p2 import CELLS, _client, _log, _state, _uri, amdx, host  # noqa: F401
from tests.test_cli_mesh_registry import amdx as ramdx, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _store_cell

HUMAN = {"agentHost.inputResponseSource": "human_response"}
REAL_TERMINAL_ARGV = amdx._ahp_terminal_argv
REAL_TERMINAL_SPAWN = amdx._ahp_terminal_spawn
CMD = "a4sx launch --cell alpha"
NOTICE = (
    "«alpha» can't start here yet: on this computer it would run with reduced isolation (its agent could read the "
    "cell's key, the a4sx sign-ins and keys saved here, your Claude Code login and your files), and nobody has given "
    "the OK for that on this computer yet. Only you can give it, in a terminal: VS Code can't ask that question. Run "
    "this once in a terminal and answer y:\n\n```\na4sx launch --cell alpha\n```\n\n"
    "Or choose «Open a terminal» below: a4sx opens a terminal with that command, and you answer there. "
    "After your y, «alpha» starts in that terminal: quit it there (/exit), then choose «Start it here» below or send "
    "your message here. Until then «alpha» can't start on this computer. Nothing was accepted for you, no key was sent "
    "and nothing was stored.")
NOTICE_NO_CLICK = NOTICE.replace("Or choose «Open a terminal» below: a4sx opens a terminal with that command, and you "
                                 "answer there. ", "")
ACTIVITY = "Needs your OK for reduced isolation here: run `a4sx launch --cell alpha` once in a terminal"
QUESTION = "«alpha» needs your OK in a terminal before it can start on this computer."
OPENED = ("a4sx opened a terminal with `a4sx launch --cell alpha`. Answer the question there: a4sx never answers it "
          "for you. After your y, «alpha» starts in that terminal: quit it there (/exit), then choose «Start it here» "
          "below or send your message here.")   # #2309: opening a row never starts it
SOON = ("a4sx opened a terminal for «alpha» a moment ago: answer the question there. To open another one, choose "
        "«Open a terminal» again in a few seconds.")
STILL = ("«alpha» still has no OK for reduced isolation on this computer, so it wasn't started. Run `a4sx launch "
         "--cell alpha` once in a terminal and answer y, then choose «Start it here» again. Nothing was accepted for "
         "you.")
NOT_SENT = ("This message wasn't sent: «alpha» can't start until you give the OK for reduced isolation on this "
            "computer, in a terminal (`a4sx launch --cell alpha`, answer y). The host's note in this chat says how.")
LOG = ("«alpha»: «alpha» wasn't started: nobody has accepted reduced isolation for it on this computer yet, and only a "
       "terminal can ask that. Run `a4sx launch --cell alpha` once in a terminal and answer y (VS Code's session of "
       "it says the same)")


def test_the_texts_are_pinned():
    assert amdx.__version__ == "1.1.0"
    assert amdx.AGENT_HOST_CONSENT_SUFFIX == " · needs your OK first"
    assert amdx.AGENT_HOST_CONSENT_SUFFIX in amdx.AGENT_HOST_SUFFIXES
    assert (amdx.AGENT_HOST_CONSENT_OPEN, amdx.AGENT_HOST_CONSENT_START) == ("Open a terminal", "Start it here")


# ---- the host: a cell without the yes ------------------------------------------------------------------------------
@pytest.fixture
def chost(host, monkeypatch):
    """`host` whose cell «alpha» has no reduced-isolation yes on this computer (the cell list's mark and the check
    before a launch both say so, as _agent_host_cells and _ahp_consent_check do), and whose computer can open a
    terminal (recorded, never run)."""
    need = {"alpha"}
    host.need = need
    host.detail = [None]   # what the check adds to the notice (a stale yes, a broken store …)
    host.cells_fn = lambda: [dict(c, consent_needed=c["name"] in need) for c in CELLS]
    checks = []

    def check(cell, opts):
        checks.append(cell["name"])
        return None if amdx._ahp_consent_waived(opts) or cell["name"] not in need else {"detail": host.detail[0]}
    monkeypatch.setattr(amdx, "_ahp_consent_check", check)
    host.checks = checks
    monkeypatch.setattr(amdx, "_ahp_terminal_argv", lambda argv: ["/usr/bin/x-terminal-emulator", "-e", *argv])
    spawned = []
    monkeypatch.setattr(amdx, "_ahp_terminal_spawn", lambda argv, cwd: spawned.append((list(argv), cwd)) or None)
    host.spawned = spawned
    return host


def _rows(c):
    return {i["resource"]: i for i in c.request("listSessions", {"channel": "ahp-root://"})["result"]["items"]}


def _open(c, name="alpha"):
    c.request("subscribe", {"channel": _uri(name)})
    return c.request("subscribe", {"channel": _uri(name, "chat")})["result"]["snapshot"]["state"]


def _first_message(c, name="alpha"):
    """#2309: opening a row never starts its cell; the person's first message does (the cell must then answer)."""
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(_uri(name, "chat"), {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                                    "message": {"text": "hello", "origin": {"kind": "user"}}})
    return tid


def _notices(chat):
    at = chat.get("activeTurn") or {}
    return [p["content"] for p in at.get("responseParts") or [] if p.get("kind") == "systemNotification"]


def _request(chat):
    at = chat.get("activeTurn") or {}
    reqs = [p["request"] for p in at.get("responseParts") or [] if p.get("kind") == "inputRequest"
            and p.get("response") is None]
    assert len(reqs) == 1
    return reqs[0]


def _choose(c, req, value, human=True, response="accept", name="alpha"):
    a = {"type": "chat/inputCompleted", "requestId": req["id"], "response": response,
         **({"_meta": HUMAN} if human else {})}
    if value is not None:
        a["answers"] = {"consent": {"state": "submitted", "value": {"kind": "selected", "value": value}}}
    return c.dispatch(_uri(name, "chat"), a)


def _chat(h, name="alpha"):
    return h.snapshot(_uri(name, "chat"))["state"]


def _sess(h, name="alpha"):
    return h.snapshot(_uri(name))["state"]


def _no_launch(h, name="alpha"):
    with h.lock:
        x = h.by_uri.get(_uri(name))
        assert x is None or (not x.started and x.proc is None)
    assert _log(h, "argv", name) == [] and _log(h, "stdin", name) == []


def test_the_row_says_it_before_it_is_opened(chost):
    c = _client(chost)
    rows = _rows(c)
    a, b = rows[_uri("alpha")], rows[_uri("refuse-one")]
    assert a["title"] == "alpha (testmesh) · needs your OK first"            # short; the state in the description
    assert a["activity"] == ACTIVITY
    assert a["status"] & amdx.AHP_ST_INPUT == amdx.AHP_ST_INPUT            # VS Code 1.147 shows activity then
    assert a["_meta"]["a4sx/consent"] == "needed"
    assert b["title"] == "refuse-one (testmesh)" + amdx.AGENT_HOST_IDLE_SUFFIX and "activity" not in b
    assert "a4sx/consent" not in b["_meta"]
    _no_launch(chost)


def test_opening_its_row_shows_the_notice_and_launches_nothing(chost):
    c = _client(chost)
    chat = _open(c)
    assert _notices(chat) == [NOTICE]
    assert chat["activeTurn"]["message"] == {"text": amdx.AGENT_HOST_TEXT_NOTICE_TURN,
                                             "origin": {"kind": "systemNotification"}}
    req = _request(chat)
    assert req["message"] == QUESTION
    q = req["questions"][0]
    assert (q["id"], q["kind"], q["required"]) == ("consent", "single-select", True)
    assert [(o["id"], o["label"]) for o in q["options"]] == [("terminal", "Open a terminal"),
                                                             ("start", "Start it here")]
    sess = _sess(chost)
    assert sess["title"] == "alpha (testmesh) · needs your OK first" and sess["activity"] == ACTIVITY
    assert [r["id"] for r in sess["inputNeeded"]] == [req["id"]]
    assert _rows(c)[_uri("alpha")]["activity"] == ACTIVITY
    assert LOG in chost.said                          # the host's terminal and `agent-host status` (last error)
    time.sleep(0.5)
    _no_launch(chost)
    # opened again (another view, a reconnect): the open notice isn't repeated, still nothing launched
    c2 = _client(chost)
    assert _notices(_open(c2)) == [NOTICE]
    assert chost.said.count(LOG) == 1
    _no_launch(chost)


def test_without_a_terminal_program_the_notice_has_the_command_only(chost, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_terminal_argv", lambda argv: None)   # macOS, or no desktop session
    c = _client(chost)
    chat = _open(c)
    assert _notices(chat) == [NOTICE_NO_CLICK]
    assert [o["id"] for o in _request(chat)["questions"][0]["options"]] == ["start"]
    _no_launch(chost)


def test_once_the_yes_is_stored_its_first_message_starts_it_normally(chost):
    chost.need.clear()
    c = _client(chost)
    s = c.request("subscribe", {"channel": _uri("alpha")})["result"]["snapshot"]["state"]
    assert s["title"] == "alpha (testmesh)" + amdx.AGENT_HOST_IDLE_SUFFIX and "activity" not in s
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    c.drain(0.3)
    assert _notices(_chat(chost)) == [] and not _log(chost, "argv", "alpha")   # #2309: opening starts nothing
    _first_message(c)
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    assert _notices(_chat(chost)) == [] and "activity" not in _sess(chost)
    assert _log(chost, "argv", "alpha")


def test_after_the_yes_start_it_here_starts_it_and_the_row_clears(chost):
    c = _client(chost)
    req = _request(_open(c))
    _choose(c, req, "start")                                # still no yes: said, asked again, nothing started
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart"
           and e["action"]["part"].get("content") == STILL, what="still no yes")
    _no_launch(chost)
    req = _request(_chat(chost))
    chost.need.clear()                                      # the person answered y in a terminal
    _choose(c, req, "start")
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    s = _sess(chost)
    assert s["title"] == "alpha (testmesh)" and "activity" not in s and not s.get("inputNeeded")
    row = _rows(c)[_uri("alpha")]
    assert "activity" not in row and "a4sx/consent" not in row["_meta"]
    assert _log(chost, "argv", "alpha")
    ch = [e["params"]["changes"] for e in c.events if e.get("method") == "root/sessionSummaryChanged"
          and e["params"]["session"] == _uri("alpha") and "activity" in e["params"]["changes"]]
    assert ch and ch[-1]["activity"] is None                # VS Code clears the description


def test_a_message_while_it_waits_is_not_sent_and_says_why(chost):
    c = _client(chost)
    _open(c)
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                                       "message": {"text": "hello", "origin": {"kind": "user"}}})
    err = c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/error", what="error")
    assert err["action"]["part"]["error"] == {"errorType": "consentNeeded", "message": NOT_SENT}
    chat = _chat(chost)
    # #2304: asked again in a turn of its own, the notice not repeated (it is in this chat already)
    assert _notices(chat) == [] and _request(chat)["message"] == QUESTION
    assert len(_sess(chost)["inputNeeded"]) == 1          # the earlier question is off the session
    time.sleep(0.5)
    _no_launch(chost)


def test_a_new_session_draft_of_it_says_so_at_its_first_prompt(chost):
    c = _client(chost)
    u = "ahp-session:/0f3c2a1e-0000-4000-8000-0000000023a1"
    assert "result" in c.request("createSession", {"channel": u, "provider": "a4sx-cell",
                                                   "config": {"cell": "ins_alpha"}})
    chat = c.request("subscribe", {"channel": u})["result"]["snapshot"]["state"]["defaultChat"]
    c.request("subscribe", {"channel": chat})
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(chat, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                      "message": {"text": "hi", "origin": {"kind": "user"}}})
    err = c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/error", what="error")
    assert err["action"]["part"]["error"]["message"] == NOT_SENT
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == NOTICE,
           what="the notice")
    _no_launch(chost)


def test_the_host_started_with_the_old_flag_never_holds_it_back(chost):
    chost.opts["launch_flags"] = ["--mesh-reduced-isolation"]   # the person typed it for every start of this host
    c = _client(chost)
    assert _rows(c)[_uri("alpha")]["title"] == "alpha (testmesh)" + amdx.AGENT_HOST_IDLE_SUFFIX
    _open(c)
    c.drain(0.3)
    assert _notices(_chat(chost)) == [] and not _log(chost, "argv", "alpha")   # #2309: opening starts nothing
    _first_message(c)                                                          # its first message does
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    assert _notices(_chat(chost)) == []


# ---- the click: a terminal where the person answers ----------------------------------------------------------------
def _fixed_argv():
    return [sys.executable, os.path.realpath(amdx.__file__), "launch", "--cell", "alpha", "--hold-window"]


def test_open_a_terminal_runs_the_fixed_launch_only_on_a_persons_click(chost):
    c = _client(chost)
    req = _request(_open(c))
    _choose(c, req, "terminal", human=False)              # an answer VS Code gave by itself (no human_response)
    c.wait(lambda e: e["action"]["type"] == "chat/inputCompleted" and e["action"]["requestId"] == req["id"],
           what="the echo")
    c.drain(0.3)
    assert chost.spawned == []
    assert not _sess(chost).get("inputNeeded")             # closed; the next open or message asks again
    req = _request(_open(c))
    _choose(c, req, "terminal", response="decline")       # dismissed
    c.drain(0.3)
    assert chost.spawned == []
    req = _request(_open(c))
    _choose(c, req, "terminal")                            # the person's click
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == OPENED,
           what="opened")
    assert chost.spawned == [(["/usr/bin/x-terminal-emulator", "-e", *_fixed_argv()], str(chost.dir))]
    argv = chost.spawned[0][0]
    assert not {"--yes", "-y", "--mesh-reduced-isolation", amdx.AGENT_HOST_FD_FLAG} & set(argv)
    assert all(isinstance(x, str) for x in argv)           # an argv, never a shell string
    req = _request(_chat(chost))                           # asked again: «Start it here» once answered
    _choose(c, req, "terminal")                            # a second click at once: no second window
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == SOON,
           what="soon")
    assert len(chost.spawned) == 1
    _no_launch(chost)
    assert not os.path.exists(amdx._cell_consent_path())   # nothing was accepted for the person


def test_a_terminal_that_cant_be_opened_says_so_with_the_command(chost, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_terminal_spawn", lambda argv, cwd: "No such file or directory")
    c = _client(chost)
    _choose(c, _request(_open(c)), "terminal")
    want = ("a4sx couldn't open a terminal here (No such file or directory). Open one yourself, run `a4sx launch "
            "--cell alpha` and answer the question; «alpha» wasn't started and nothing was accepted for you.")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == want,
           what="couldn't open")
    _no_launch(chost)


def test_on_windows_the_click_opens_a_new_console_with_the_launch_itself(chost, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_terminal_argv", REAL_TERMINAL_ARGV)   # the real one, on "Windows"
    c = _client(chost)
    with monkeypatch.context() as m:   # only the click is on "Windows" (the host's own stop isn't)
        m.setattr(amdx, "pf_win", lambda: True)
        _choose(c, _request(_open(c)), "terminal")
        c.wait(lambda e: e["action"]["type"] == "chat/responsePart"
               and e["action"]["part"].get("content") == OPENED, what="opened")
    assert chost.spawned == [(_fixed_argv(), str(chost.dir))]   # no cmd /k, no `start`: the launch's own argv
    _no_launch(chost)


def test_the_terminal_argv_per_platform(monkeypatch):
    argv = ["/py", "/cli/amdx.py", "launch", "--cell", "alpha"]
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert REAL_TERMINAL_ARGV(argv) == argv
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx.sys, "platform", "darwin")
    assert REAL_TERMINAL_ARGV(argv) is None                  # macOS: the notice's command only
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert REAL_TERMINAL_ARGV(argv) is None                  # no desktop session
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-1")
    import shutil
    have = {"gnome-terminal": "/usr/bin/gnome-terminal", "xterm": "/usr/bin/xterm"}
    monkeypatch.setattr(shutil, "which", lambda exe: have.get(exe))
    assert REAL_TERMINAL_ARGV(argv) == ["/usr/bin/gnome-terminal", "--", *argv]
    have["xdg-terminal-exec"] = "/usr/bin/xdg-terminal-exec"
    assert REAL_TERMINAL_ARGV(argv) == ["/usr/bin/xdg-terminal-exec", *argv]
    have.clear()
    assert REAL_TERMINAL_ARGV(argv) is None


@pytest.mark.parametrize("win", [True, False])
def test_the_spawn_is_an_argv_in_its_own_window(monkeypatch, win):
    seen = []

    class P:
        def __init__(self, argv, **kw):
            seen.append((argv, kw))

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "pf_win", lambda: win)
    got = REAL_TERMINAL_SPAWN(["/py", "x", "launch", "--cell", "alpha"], "/w")
    assert isinstance(got, P)                                 # #2304: the console's process, kept per cell
    argv, kw = seen[0]
    assert argv == ["/py", "x", "launch", "--cell", "alpha"] and not kw.get("shell") and kw["cwd"] == "/w"
    if win:
        assert kw["creationflags"] == getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10)
        assert "stdin" not in kw                              # the new console's own: the person answers there
    else:
        assert kw["start_new_session"] is True and kw["stdin"] == subprocess.DEVNULL


def test_the_launch_argv_and_command_follow_the_cell(monkeypatch):
    cell = {"name": "rig-one", "mesh_id": "msh_x", "dup": True}
    opts = {"profile": "work", "launch_flags": ["--local-login"]}
    assert amdx._ahp_consent_cmd_text(cell, opts) == "a4sx launch --cell rig-one --mesh msh_x --profile work"
    assert amdx._ahp_consent_launch_argv(cell, opts)[2:] == ["launch", "--cell", "rig-one", "--hold-window",
                                                             "--mesh", "msh_x", "--profile", "work"]
    assert amdx._ahp_consent_waived({"launch_flags": ["--mesh-isolated"]})
    assert not amdx._ahp_consent_waived({"launch_flags": ["--local-login"]})


# ---- the real check (_ahp_consent_check) and `mesh cells --json` local.consent ------------------------------------
@pytest.fixture
def reduced(reg, monkeypatch):
    """A Linux host where only reduced isolation runs (no bubblewrap), with the cell «reviewer» stored."""
    monkeypatch.setattr(ramdx, "_bwrap_ok", lambda: False)
    monkeypatch.setattr(ramdx, "_under_a4sx_harness_process", lambda: False)
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    monkeypatch.delenv(ramdx.MESH_SESSION_ENV, raising=False)
    p = _store_cell()
    return str(p)


def _accept(key):
    """The yes a launch in a terminal stores (_cell_consent_save, as _cell_consent_post does)."""
    creds = ramdx._mesh_stored_credentials(ramdx._load_config(), allow_key=key)
    ramdx._cell_consent_save(ramdx._cell_consent_ref(key), creds, None)


def _cells_json(capsys):
    assert ramdx.cmd_mesh_cells(ns(json=True, refresh=False)) == 0
    return {c["name"]: c["local"] for c in json.loads(capsys.readouterr().out)["cells"]}


def test_the_real_check_is_the_launchs(reduced):
    cell = {"name": "reviewer", "instance_id": IID}
    assert ramdx._ahp_consent_check(cell, {"launch_flags": []}) == {"detail": None}
    assert ramdx._ahp_consent_check(cell, {"launch_flags": ["--mesh-reduced-isolation"]}) is None
    assert [c["consent_needed"] for c in ramdx._agent_host_cells()] == [True]
    _accept(reduced)
    assert ramdx._ahp_consent_check(cell, {"launch_flags": []}) is None
    assert [c["consent_needed"] for c in ramdx._agent_host_cells()] == [False]


def test_a_yes_edited_by_hand_is_none_and_the_notice_says_so(reduced):
    _accept(reduced)
    p = ramdx._cell_consent_path()
    body = json.loads(open(p).read())
    rec = next(iter(body["cells"].values()))
    rec["items"] = ["edited"]
    ramdx._ipc_write_private(p, json.dumps(body))
    chk = ramdx._ahp_consent_check({"name": "reviewer", "instance_id": IID}, {})
    assert chk == {"detail": ramdx.MESH_TEXT_CELL_CONSENT_EDITED_NO_TTY.format(cell="reviewer")}


def test_cells_json_local_consent_needed_then_accepted(reduced, capsys):
    assert _cells_json(capsys)["reviewer"] == {"state": "stored", "pid": None, "consent": "needed"}
    _accept(reduced)
    assert _cells_json(capsys)["reviewer"]["consent"] == "accepted"


def test_cells_json_local_consent_not_needed_where_the_sandbox_runs(reg, capsys):
    _store_cell()                                             # reg: bubblewrap and the sandbox run here
    assert _cells_json(capsys)["reviewer"]["consent"] == "not_needed"


def test_cells_json_local_consent_on_windows_is_needed_until_accepted(reduced, capsys, monkeypatch):
    real = ramdx._ahp_consent_ctx
    monkeypatch.setattr(ramdx, "pf_win", lambda: True)
    ctx = real(strict=True)
    assert ctx["reduced"] is True                             # every Windows cell runs with reduced isolation
    monkeypatch.setattr(ramdx, "pf_win", lambda: False)
    monkeypatch.setattr(ramdx, "_ahp_consent_ctx", lambda strict=False: ctx)
    monkeypatch.setattr(ramdx, "_bwrap_ok", lambda: True)    # not what decides on Windows
    assert _cells_json(capsys)["reviewer"]["consent"] == "needed"
    _accept(reduced)
    assert _cells_json(capsys)["reviewer"]["consent"] == "accepted"


def test_cells_json_never_says_accepted_when_it_cant_tell(reduced, capsys, monkeypatch):
    def boom(*a, **k):
        raise OSError("unreadable")
    _accept(reduced)
    monkeypatch.setattr(ramdx, "_cell_consent_covers", boom)
    assert _cells_json(capsys)["reviewer"]["consent"] == "needed"


# ---- review of #2304: what reaches a command line ------------------------------------------------------------------
HOSTILE = ["a&calc", "a|x", "a^b", "%PATH%", 'a"b', "a b", "-x", "--yes", "a\nb", "A", "a;rm", "`x`", ""]


@pytest.fixture
def popen(monkeypatch):
    """subprocess.Popen as _ahp_terminal_spawn calls it: recorded, never run; a desktop with a terminal program."""
    calls = []

    class P:
        def __init__(self, args, **kw):
            assert isinstance(args, list) and all(isinstance(x, str) for x in args)   # never a str
            assert not kw.get("shell")                                                 # never shell=True
            calls.append((args, kw))

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setenv("DISPLAY", ":0")
    import shutil
    monkeypatch.setattr(shutil, "which", lambda exe: "/usr/bin/xterm" if exe == "xterm" else None)
    return calls


@pytest.mark.parametrize("win", [False, True])
@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_name_never_reaches_a_command(popen, monkeypatch, name, win):
    monkeypatch.setattr(amdx, "pf_win", lambda: win)
    monkeypatch.setattr(amdx.sys, "platform", "win32" if win else "linux")
    cell = {"name": name, "instance_id": "ins_x", "mesh_id": "msh_test"}   # as if a server had returned it
    how, text = amdx._ahp_open_consent_terminal(cell, {}, "/w")
    assert how == "refused" and popen == []
    assert text == amdx.AGENT_HOST_TEXT_CONSENT_BAD_ARGV.format(what="name", why=amdx.AGENT_HOST_CONSENT_BAD_WHY["name"])
    assert not amdx._ahp_consent_can_open(cell, {})
    assert name not in amdx._ahp_consent_cmd_text(cell, {}) or name == ""   # never shown as a command either
    with pytest.raises(amdx._AhpConsentRefused):
        amdx._ahp_consent_launch_argv(cell, {})


@pytest.mark.parametrize("cell, opts, what", [
    ({"name": "alpha", "dup": True, "mesh_id": "msh_x&calc"}, {}, "mesh id"),
    ({"name": "alpha", "dup": True, "mesh_id": "--yes"}, {}, "mesh id"),
    ({"name": "alpha"}, {"profile": "work|calc"}, "launch profile"),
    ({"name": "alpha"}, {"profile": "--mesh-reduced-isolation"}, "launch profile"),
    ({"name": "alpha"}, {"profile": "%PATH%"}, "launch profile")])
def test_a_hostile_mesh_id_or_profile_never_reaches_a_command(popen, cell, opts, what):
    how, text = amdx._ahp_open_consent_terminal(cell, opts, "/w")
    assert (how, popen) == ("refused", []) and f"the cell's {what} isn't one" in text


def test_a_valid_cell_reaches_popen_as_a_list_with_the_hosts_own_launcher(popen):
    how, _ = amdx._ahp_open_consent_terminal({"name": "rig-one", "dup": True, "mesh_id": "msh_test"},
                                             {"profile": "work"}, "/w")
    assert how == "opened" and len(popen) == 1
    args, kw = popen[0]
    assert args == ["/usr/bin/xterm", "-e", sys.executable, os.path.realpath(amdx.__file__), "launch", "--cell",
                    "rig-one", "--hold-window", "--mesh", "msh_test", "--profile", "work"]
    assert os.path.isabs(args[2]) and os.path.isabs(args[3])   # never `a4sx` looked up on PATH


def test_the_spawn_refuses_anything_but_an_absolute_argv_list(popen):
    for bad in ("/usr/bin/xterm -e a4sx", ["xterm", "-e"], ["/usr/bin/xterm", 1], []):
        assert isinstance(amdx._ahp_terminal_spawn(bad, "/w"), str)   # why, never a process
    assert popen == []


def test_a_relative_which_result_is_skipped(monkeypatch):
    import shutil
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    have = {"xdg-terminal-exec": "./xdg-terminal-exec", "gnome-terminal": "gnome-terminal",
            "konsole": "/usr/bin/konsole"}
    monkeypatch.setattr(shutil, "which", lambda exe: have.get(exe))
    assert REAL_TERMINAL_ARGV(["/py", "x"]) == ["/usr/bin/konsole", "-e", "/py", "x"]
    del have["konsole"]
    assert REAL_TERMINAL_ARGV(["/py", "x"]) is None


def test_x_terminal_emulator_is_never_used(monkeypatch):
    import shutil
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(shutil, "which", lambda exe: "/usr/bin/x-terminal-emulator" if exe == "x-terminal-emulator"
                        else None)
    assert REAL_TERMINAL_ARGV(["/py", "x"]) is None
    assert "x-terminal-emulator" not in [t for t, _ in amdx.AHP_LINUX_TERMINALS]


def test_pythonw_without_python_exe_opens_nothing_and_says_the_command(popen, monkeypatch, tmp_path):
    exe = tmp_path / "pythonw.exe"
    exe.write_text("")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx.sys, "executable", str(exe))
    how, text = amdx._ahp_open_consent_terminal({"name": "alpha"}, {}, "/w")
    assert (how, popen) == ("refused", [])
    assert text == amdx.AGENT_HOST_TEXT_CONSENT_NO_CONSOLE.format(cmd=CMD, name="alpha")
    (tmp_path / "python.exe").write_text("")
    assert amdx._ahp_consent_launch_argv({"name": "alpha"}, {})[0] == str(tmp_path / "python.exe")


def test_a_hostile_cell_from_the_list_gets_no_terminal_in_the_host(chost, monkeypatch):
    chost.cells_fn = lambda: [dict(CELLS[0], name="a&calc", consent_needed=True)]   # as if the server returned it
    chost.need.add("a&calc")
    monkeypatch.setattr(amdx, "_ahp_terminal_argv", REAL_TERMINAL_ARGV)
    c = _client(chost)
    chat = _open(c)
    assert [o["id"] for o in _request(chat)["questions"][0]["options"]] == ["start"]   # not even offered
    assert "a&calc`" not in _notices(chat)[0] and "--cell <name from `a4sx mesh cells`>" in _notices(chat)[0]
    _choose(c, _request(chat), "terminal")                  # a forged click for it anyway
    want = amdx.AGENT_HOST_TEXT_CONSENT_BAD_ARGV.format(what="name", why=amdx.AGENT_HOST_CONSENT_BAD_WHY["name"])
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == want,
           what="refused")
    assert chost.spawned == []


def test_the_cell_list_drops_a_mesh_id_of_another_shape(monkeypatch):
    lst = {"default": None, "cells": [
        {"name": "a", "instance_id": "ins_a", "mesh_id": "msh_ok", "duplicate": False, "path": "/n/a.key"},
        {"name": "b", "instance_id": "ins_b", "mesh_id": "msh_x&calc", "duplicate": False, "path": "/n/b.key"},
        {"name": "c", "instance_id": "ins_c", "mesh_id": None, "duplicate": False, "path": "/n/c.key"}]}
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: lst)
    monkeypatch.setattr(amdx, "_ahp_consent_ctx", lambda strict=False: {"reduced": False})
    assert [c["name"] for c in amdx._agent_host_cells()] == ["a", "c"]


def test_four_cells_within_five_seconds_open_one_terminal(chost):
    chost.need.update(c["name"] for c in CELLS)
    c = _client(chost)
    texts = []
    for cell in CELLS:
        n = cell["name"]
        _choose(c, _request(_open(c, n)), "terminal", name=n)
        env = c.wait(lambda e: e["channel"] == _uri(n, "chat") and e["action"]["type"] == "chat/responsePart"
                     and e["action"]["part"].get("kind") == "systemNotification"
                     and e["action"]["part"]["content"] in (OPENED.replace("alpha", n), SOON_ANY), what="answer")
        texts.append(env["action"]["part"]["content"])
    assert len(chost.spawned) == 1
    assert texts == [OPENED, SOON_ANY, SOON_ANY, SOON_ANY]
    for cell in CELLS:
        _no_launch(chost, cell["name"])


SOON_ANY = ("a4sx opened a terminal a moment ago (for another cell or this one): answer the question there. To open "
            "another one, choose «Open a terminal» again in a few seconds.")


# ---- review of #2304: the host's check agrees with the launch's own (_cell_consent_pre) -----------------------------
def _pre_says(key):
    """What a start without a terminal decides (cmd_launch's _cell_consent_pre): "go" or the refusal text."""
    a = ramdx.argparse.Namespace(yes=False, mesh_cell=None)
    creds = ramdx._mesh_stored_credentials(ramdx._load_config(), allow_key=key)
    try:
        ramdx._cell_consent_pre(a, key, creds, "reviewer")
    except SystemExit as e:
        return str(e)
    return "go"


@pytest.mark.parametrize("state", ["nothing", "accepted", "stale_list", "broken_store"])
def test_the_host_check_agrees_with_the_launchs(reduced, monkeypatch, state):
    monkeypatch.setattr(ramdx, "_cell_consent_tty", lambda: False)
    if state in ("accepted", "stale_list"):
        _accept(reduced)
    if state == "stale_list":   # a sign-in or key saved here since the yes
        real = ramdx._mesh_stored_credentials
        monkeypatch.setattr(ramdx, "_mesh_stored_credentials",
                            lambda cfg, allow_key=None, include_env=False: [*real(cfg, allow_key, include_env),
                                                                           "saved: a new API key (~/x)"])
    if state == "broken_store":
        _accept(reduced)
        ramdx._ipc_write_private(ramdx._cell_consent_path(), "{not json")
    pre = _pre_says(reduced)
    chk = ramdx._ahp_consent_check({"name": "reviewer", "instance_id": IID}, {"launch_flags": []})
    assert (pre == "go") == (chk is None) == (state == "accepted")
    if chk is not None:   # the notice's detail is the launch's own words beyond its first sentence
        base = ramdx.MESH_TEXT_CELL_CONSENT_NO_TTY.format(cell="reviewer")
        assert pre == "a4sx: " + (base + " " + chk["detail"] if pre.startswith("a4sx: " + base) and chk["detail"]
                                  else base if chk["detail"] is None else chk["detail"])
        if state == "stale_list":
            assert "another list" in chk["detail"]
        if state == "broken_store":
            assert "can't use the reduced-isolation answers stored" in chk["detail"]


def test_cells_json_says_needed_when_the_config_cant_be_read(reduced, capsys, monkeypatch):
    _accept(reduced)
    monkeypatch.setattr(ramdx, "pf_win", lambda: True)      # where the config decides nothing but is read
    def broken():
        raise ValueError("config is not JSON")
    monkeypatch.setattr(ramdx, "_load_config", broken)
    assert ramdx._ahp_consent_ctx(strict=True) == {"reduced": True, "cfg": None, "unknown": True}
    monkeypatch.setattr(ramdx, "pf_win", lambda: False)
    real_ctx = ramdx._ahp_consent_ctx
    monkeypatch.setattr(ramdx, "_ahp_consent_ctx", lambda strict=False: real_ctx(strict) if not strict else
                        {"reduced": True, "cfg": None, "unknown": True})
    monkeypatch.setattr(ramdx, "_load_config", lambda: {})
    assert _cells_json(capsys)["reviewer"]["consent"] == "needed"
    assert ramdx._cell_consent_state(reduced, None, {"reduced": True, "cfg": None, "unknown": True}) == "needed"


# ---- #2304 follow-up: the window stays open; clicks don't pile up -------------------------------------------------
@pytest.mark.parametrize("win", [False, True])
def test_both_terminal_argvs_carry_the_hold_flag(popen, monkeypatch, win):
    monkeypatch.setattr(amdx, "pf_win", lambda: win)
    monkeypatch.setattr(amdx.sys, "platform", "win32" if win else "linux")
    assert amdx._ahp_open_consent_terminal({"name": "alpha"}, {}, "/w")[0] == "opened"
    args = popen[0][0]
    assert args[-1] == "--hold-window" and args.count("--hold-window") == 1
    assert args[-3:-1] == ["--cell", "alpha"] and (args[0] == sys.executable) == win
    assert amdx.AHP_HOLD_WINDOW_FLAG == "--hold-window"


def test_the_hold_flag_is_hidden_and_parsed(monkeypatch, capsys):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "launch", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    assert "--hold-window" not in capsys.readouterr().out
    seen = {}
    monkeypatch.setattr(amdx, "cmd_launch", lambda a: seen.setdefault("a", a) and 0)
    monkeypatch.setattr(amdx, "_hold_window_wait", lambda: seen.setdefault("waited", True))
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "launch", "--cell", "alpha", "--hold-window"])
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    amdx.main()
    assert seen["a"].hold_window is True and seen["a"].cell == "alpha" and seen["waited"] is True


@pytest.fixture
def tty(monkeypatch):
    """stdin and stdout are a terminal; what the prompt got, and the answers typed."""
    monkeypatch.setattr(amdx, "_hold_window_tty", lambda: True)
    asked = []

    def answer(prompt=""):
        asked.append(prompt)
        return ""
    monkeypatch.setattr("builtins.input", answer)
    return asked


def _refused(a):
    sys.exit("a4sx: «alpha» didn't start: nobody has accepted that for this cell on this computer yet.")


def _said_no(a):
    sys.exit("a4sx: nothing was stored for «alpha»")


def _boom(a):
    raise RuntimeError("something broke")


@pytest.mark.parametrize("fn, code, last", [(_refused, 1, "didn't start"), (_said_no, 1, "nothing was stored"),
                                            (_boom, 1, "RuntimeError: something broke"),
                                            (lambda a: 0, 0, None), (lambda a: 3, 3, None)])
def test_the_hold_flag_waits_after_every_end(tty, capsys, fn, code, last):
    try:
        rc = amdx._hold_window_run(fn, None)
    except SystemExit as e:
        rc = e.code
    assert rc == code and tty == ["Press Enter to close this window."]
    err = capsys.readouterr().err
    if last:   # the last line is printed BEFORE the prompt (Python would print it only on its way out)
        assert last in err


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_end_of_input_or_ctrl_c_at_the_prompt_closes(monkeypatch, exc):
    monkeypatch.setattr(amdx, "_hold_window_tty", lambda: True)

    def answer(prompt=""):
        raise exc
    monkeypatch.setattr("builtins.input", answer)
    assert amdx._hold_window_run(lambda a: 0, None) == 0


def test_the_hold_flag_never_waits_without_a_terminal(monkeypatch):
    class Pipe:   # stdin is a pipe (a script, the agent host), stdout a terminal
        def isatty(self):
            return False
    monkeypatch.setattr(amdx.sys, "stdin", Pipe())
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("no prompt without a terminal"))
    assert amdx._hold_window_run(lambda a: 0, None) == 0
    with pytest.raises(SystemExit):
        amdx._hold_window_run(_refused, None)


def _open_questions(h, name="alpha"):
    chat = _chat(h, name)
    parts = [p for t in [*(chat.get("turns") or []), chat.get("activeTurn") or {}]
             for p in t.get("responseParts") or []]
    open_ = [p for p in parts if p.get("kind") == "inputRequest" and p.get("response") is None]
    return open_, [p["content"] for p in parts if p.get("kind") == "systemNotification"], _sess(h, name)


@pytest.mark.parametrize("value", ["terminal", "start", "decline"])
def test_three_clicks_leave_at_most_one_open_question_and_no_duplicate_notices(chost, value):
    c = _client(chost)
    _open(c)
    for _ in range(3):
        open_, _notes, _s = _open_questions(chost)
        if not open_:
            break
        req = open_[0]["request"]
        if value == "decline":
            _choose(c, req, None, response="decline")
        else:
            _choose(c, req, value)
        c.drain(0.3)
        open_, notes, sess = _open_questions(chost)
        assert len(open_) <= 1 and len(sess.get("inputNeeded") or []) == len(open_)
        assert len(notes) == len(set(notes))                 # no notice twice
    assert len(chost.spawned) <= 1
    _no_launch(chost)


def test_a_rate_limited_click_adds_no_question(chost):
    c = _client(chost)
    _choose(c, _request(_open(c)), "terminal")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == OPENED,
           what="opened")
    _choose(c, _request(_chat(chost)), "terminal")           # within 5 s
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == SOON,
           what="soon")
    c.drain(0.3)
    open_, notes, sess = _open_questions(chost)
    assert open_ == [] and not sess.get("inputNeeded") and notes.count(SOON) == 1
    assert len(chost.spawned) == 1
    # the row still says it needs the person; opening it again asks again (the notice isn't repeated)
    assert _rows(c)[_uri("alpha")]["activity"] == ACTIVITY
    open_, notes2, _s = _open_questions(chost) if _open(c) else (None, None, None)
    assert len(open_) == 1 and notes2 == notes


# ---- #2304 delta review: the notice once per CHAT; --hold-window keeps main()'s handling -----------------------------
def _notice_count(h, text=NOTICE, name="alpha"):
    chat = _chat(h, name)
    return sum(1 for t in [*(chat.get("turns") or []), chat.get("activeTurn") or {}]
               for p in t.get("responseParts") or [] if p.get("kind") == "systemNotification"
               and p.get("content") == text)


def test_delete_then_reopen_shows_the_notice_again_once(chost):
    c = _client(chost)
    _open(c)
    assert _notice_count(chost) == 1
    assert c.request("disposeSession", {"channel": _uri("alpha")}).get("error") is None
    c2 = _client(chost)
    chat = _open(c2)                                         # a fresh session; VS Code's editor keeps the chat
    assert _notice_count(chost) == 1                         # the kept notice, exactly once (not a second copy)
    assert _request(chat)["message"] == QUESTION
    _no_launch(chost)


def test_a_fresh_session_after_a_stop_shows_the_notice(chost):
    c = _client(chost)
    _open(c)
    with chost.lock:
        x = chost.by_uri[_uri("alpha")]
        x.ended = "it ended"                                 # as a stopped cell (its launch is over)
        x.done_ev.set()
        n = chost._attach(chost._stored("ins_alpha"))        # the fresh session in its place
        assert n is not x and n.chat.get("turns") == []
        n.start()
    assert _notice_count(chost) == 1 and _notices(_chat(chost)) == [NOTICE]
    _no_launch(chost)


def _say_hi(c, name="alpha"):
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(_uri(name, "chat"), {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                                    "message": {"text": "hi", "origin": {"kind": "user"}}})
    c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/error", what="not sent")
    c.drain(0.3)


def test_a_change_and_back_posts_the_notice_again(chost):
    """Driven through the host: each message while it waits checks again (_ahp_consent_check); the notice comes again
    only when what it says changed, so A -> B -> A shows A twice and B once, A -> A never twice in a row."""
    b_detail = "A yes is stored for «alpha» on this computer, but it was given to an earlier version of the question."
    notice_b = NOTICE + "\n\n" + b_detail
    c = _client(chost)
    _open(c)                                                  # A
    _say_hi(c)                                                # A again: not repeated
    assert (_notice_count(chost), _notice_count(chost, notice_b)) == (1, 0)
    chost.detail[0] = b_detail
    _say_hi(c)                                                # B
    assert (_notice_count(chost), _notice_count(chost, notice_b)) == (1, 1)
    _say_hi(c)                                                # B again: not repeated
    assert _notice_count(chost, notice_b) == 1
    chost.detail[0] = None
    _say_hi(c)                                                # back to A: A again
    assert (_notice_count(chost), _notice_count(chost, notice_b)) == (2, 1)
    open_, _n, _s = _open_questions(chost)
    assert len(open_) == 1
    assert not hasattr(chost, "consent_shown")              # nothing kept per host run any more
    _no_launch(chost)


def test_a_rebind_before_the_start_explains_again(chost):
    """configChanged / promote_draft: another conversation picked before the start truncates the chat; the next hold
    shows the notice (exactly once), never the bare question."""
    c = _client(chost)
    _open(c)
    assert _notice_count(chost) == 1
    with chost.lock:
        x = chost.by_uri[_uri("alpha")]
        x.rebind(chost._stored("ins_alpha"), None, None)       # its chat is truncated
        assert _chat(chost)["turns"] == [] and _notice_count(chost) == 0
        x.start()                                             # held again
    assert _notice_count(chost) == 1
    open_, notes, _s = _open_questions(chost)
    assert len(open_) == 1 and notes == [NOTICE]
    _no_launch(chost)


def test_a_truncate_by_vs_code_that_drops_the_notice_explains_again(chost):
    c = _client(chost)
    _open(c)
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/truncated"})   # VS Code's copy has none of these turns
    c.wait(lambda e: e["action"]["type"] == "chat/truncated", what="truncated")
    assert _notice_count(chost) == 0
    _say_hi(c)
    assert _notice_count(chost) == 1



@pytest.mark.parametrize("value", ["terminal", "start"])
def test_three_clicks_in_one_chat_still_no_duplicates(chost, value):
    c = _client(chost)
    _open(c)
    for _ in range(3):
        open_, _n, _s = _open_questions(chost)
        if open_:
            _choose(c, open_[0]["request"], value)
        c.drain(0.3)
        open_, notes, sess = _open_questions(chost)
        assert len(open_) <= 1 and len(notes) == len(set(notes)) and notes.count(NOTICE) == 1
    _no_launch(chost)


def _ns_launch(**kw):
    import types
    return types.SimpleNamespace(**{"hold_window": False, **kw})


def test_with_the_flag_on_linux_the_harness_is_supervised(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_update_notice_settle", lambda: seen.append("settle"))
    monkeypatch.setattr(amdx.os, "execvpe", lambda *a: pytest.fail("never exec'd with --hold-window"))

    class P:
        def __init__(self, argv, env=None):
            seen.append(("popen", list(argv)))
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: seen.append("signals"))
    monkeypatch.setattr(amdx, "_wait_harness", lambda child: seen.append("wait") or 7)
    assert amdx._launch_harness_exec(_ns_launch(hold_window=True), ["/bin/claude", "x"], {}) == 7
    assert seen == ["settle", ("popen", ["/bin/claude", "x"]), "signals", "wait"]


def test_without_the_flag_on_linux_it_is_execd_and_not_wrapped(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_update_notice_settle", lambda: seen.append("settle"))
    monkeypatch.setattr(amdx.os, "execvpe", lambda f, argv, env: seen.append(("exec", f, list(argv))))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("no supervision without the flag"))
    assert amdx._launch_harness_exec(_ns_launch(), ["/bin/claude", "x"], {}) == 0
    assert seen == ["settle", ("exec", "/bin/claude", ["/bin/claude", "x"])]
    # and main() wraps cmd_launch only with the flag
    got = {}
    monkeypatch.setattr(amdx, "cmd_launch", lambda a: got.setdefault("fn", a.fn) and 0)
    monkeypatch.setattr(amdx, "_hold_window_run", lambda fn, a: pytest.fail("not wrapped without the flag"))
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "launch", "--cell", "alpha"])
    amdx.main()
    assert got["fn"] is amdx.cmd_launch


def test_hold_window_ctrl_c_exits_130_without_a_traceback(tty, capsys):
    def interrupted(a):
        raise KeyboardInterrupt
    with pytest.raises(SystemExit) as e:
        amdx._hold_window_run(interrupted, None)
    assert e.value.code == 130 and "Traceback" not in capsys.readouterr().err
    assert tty == ["Press Enter to close this window."]


def test_hold_window_says_mains_words_for_a4sx_own_files(tty, capsys, monkeypatch):
    err = PermissionError(13, "Permission denied", "/state/a4sx/x")
    monkeypatch.setattr(amdx, "_a4sx_state_denied", lambda e: True)
    monkeypatch.setattr(amdx, "_in_a4sx_dirs", lambda f: True)
    monkeypatch.delenv("A4SX_HARNESS", raising=False)

    def denied(a):
        raise err
    with pytest.raises(SystemExit) as e:
        amdx._hold_window_run(denied, None)
    out = capsys.readouterr().err
    assert e.value.code == 1 and "Traceback" not in out
    assert out.strip() == amdx._main_oserror_text(err, None)
    assert tty == ["Press Enter to close this window."]

    def state(a):
        raise amdx.A4sxStateError("the state folder isn't yours")
    assert amdx._hold_window_run(state, None) == 1
    assert capsys.readouterr().err.strip() == "a4sx: the state folder isn't yours"


def test_hold_window_puts_sigterm_and_sighup_back(tty, monkeypatch):
    import signal
    got = {}
    monkeypatch.setattr(signal, "signal", lambda sig, h: got.__setitem__(sig, h))
    amdx._hold_window_wait()
    assert got[signal.SIGTERM] is signal.SIG_DFL and got[signal.SIGINT] is signal.default_int_handler
    if hasattr(signal, "SIGHUP"):
        assert got[signal.SIGHUP] is signal.SIG_DFL


DONE = ("«alpha» started: it has your OK for reduced isolation on this computer now, so the notes above that it can't "
        "start here yet are resolved. It starts a new conversation in this chat.")
DONE_RESUMED = DONE.replace("It starts a new conversation in this chat.", "It continues its last conversation in this "
                            "chat.")


def test_the_closing_line_says_whether_the_conversation_goes_on():
    assert amdx.AGENT_HOST_TEXT_CONSENT_DONE.format(
        name="alpha", how=amdx.AGENT_HOST_CONSENT_DONE_HOW["resume"]) == DONE_RESUMED
    assert amdx.AGENT_HOST_TEXT_CONSENT_DONE.format(name="alpha", how=amdx.AGENT_HOST_CONSENT_DONE_HOW["new"]) == DONE


def test_a_resumed_cell_says_it_continues(chost):
    chost.cells_fn = lambda: [dict(c, consent_needed=c["name"] in chost.need,
                                   **({"resume": "0f3c2a1e-0000-4000-8000-00000000aaaa"} if c["name"] == "alpha"
                                      else {})) for c in CELLS]
    c = _client(chost)
    req = _request(_open(c))
    chost.need.clear()
    _choose(c, req, "start")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") ==
           DONE_RESUMED, what="the closing line", timeout=20)


def test_a_start_that_fails_after_a_hold_has_no_closing_line(chost):
    chost.need.add("refuse-one")
    c = _client(chost)
    req = _request(_open(c, "refuse-one"))
    chost.need.clear()
    _choose(c, req, "start", name="refuse-one")             # its launch refuses (the fake cell)
    c.wait(lambda e: e["channel"] == _uri("refuse-one") and e["action"]["type"] == "session/titleChanged"
           and e["action"]["title"].endswith(amdx.AGENT_HOST_IDLE_SUFFIX), what="the failed start", timeout=20)
    c.drain(1.0)
    done = DONE.replace("alpha", "refuse-one")
    assert _notice_count(chost, done, "refuse-one") == 0


def test_after_a_hold_start_it_here_closes_with_one_line(chost):
    c = _client(chost)
    req = _request(_open(c))
    assert _notice_count(chost) == 1
    chost.need.clear()                                       # the person answered y in a terminal
    _choose(c, req, "start")
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == DONE,
           what="the closing line")
    c.drain(0.5)
    open_, notes, sess = _open_questions(chost)
    assert notes.count(DONE) == 1 and open_ == [] and not sess.get("inputNeeded")
    assert sess["title"] == "alpha (testmesh)" and not sess["title"].endswith(amdx.AGENT_HOST_CONSENT_SUFFIX)
    assert not _rows(c)[_uri("alpha")]["title"].endswith(amdx.AGENT_HOST_CONSENT_SUFFIX)
    with chost.lock:   # this chat's record is cleared: a yes gone missing later explains itself again
        x = chost.by_uri[_uri("alpha")]
        assert (x.consent_last_notice, x.consent_last_note, x.consent_done) == (None, None, False)
        assert x._consent_fresh(NOTICE) == NOTICE


def test_a_start_without_an_earlier_hold_has_no_closing_line(chost):
    chost.need.clear()
    c = _client(chost)
    _open(c)
    _first_message(c)   # #2309: its first message starts it, never the open
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    c.drain(0.5)
    assert _notice_count(chost, DONE) == 0


# ---- #2304 the review (Windows): Delete -> reopen must leave a working question -----------------------------------------
def _all_parts(h, name="alpha"):
    chat = _chat(h, name)
    return [p for t in [*(chat.get("turns") or []), chat.get("activeTurn") or {}] for p in t.get("responseParts") or []]


def _questions(h, name="alpha"):
    return [p for p in _all_parts(h, name) if p.get("kind") == "inputRequest"]


def _delete(c):
    r = c.request("disposeSession", {"channel": _uri("alpha")})
    assert "error" not in r and r.get("result") is None
    c.drain(0.3)


def test_delete_retracts_the_open_question_in_its_own_turn(chost):
    c = _client(chost)
    req = _request(_open(c))
    _delete(c)
    qs = _questions(chost)                                   # the kept editor's turns: the old question, closed
    assert [(q["request"]["id"], q.get("response")) for q in qs] == [(req["id"], "cancel")]
    assert not (_chat(chost).get("activeTurn")) and not _sess(chost).get("inputNeeded")
    assert any(e["action"]["type"] == "chat/inputCompleted" and e["action"]["requestId"] == req["id"]
               and e["action"]["response"] == "cancel" for e in c.actions())
    assert _notice_count(chost) == 1                         # the kept notice, once
    _no_launch(chost)


def _reopened(c, chost, old):
    chat = _open(c)
    req = _request(chat)
    assert req["id"] != old["id"] and req["id"].startswith("a4sx-consent-")   # a fresh id: nothing pre-ticked
    assert not req.get("answers") and not req["questions"][0].get("answer")
    assert _notice_count(chost) == 1                         # the notice isn't repeated in the kept chat
    return req


def test_after_delete_and_reopen_open_a_terminal_works(chost):
    c = _client(chost)
    old = _request(_open(c))
    _delete(c)
    req = _reopened(c, chost, old)
    _choose(c, req, "terminal")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == OPENED,
           what="opened")
    assert len(chost.spawned) == 1 and chost.spawned[0][0][2:] == _fixed_argv()
    assert len([q for q in _questions(chost) if q.get("response") is None]) == 1   # asked again, once
    _no_launch(chost)


def test_after_delete_and_reopen_start_it_here_works(chost):
    c = _client(chost)
    old = _request(_open(c))
    _delete(c)
    req = _reopened(c, chost, old)
    chost.need.clear()
    _choose(c, req, "start")
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") in
           (DONE, DONE_RESUMED), what="the closing line")
    c.drain(0.3)
    assert not [q for q in _questions(chost) if q.get("response") is None] and not _sess(chost).get("inputNeeded")
    assert _log(chost, "argv", "alpha")


def test_after_delete_and_reopen_dismiss_ends_the_turn(chost):
    c = _client(chost)
    old = _request(_open(c))
    _delete(c)
    req = _reopened(c, chost, old)
    _choose(c, req, None, response="cancel")
    c.wait(lambda e: e["action"]["type"] == "chat/turnComplete", what="the turn ends")
    c.drain(0.3)
    assert not [q for q in _questions(chost) if q.get("response") is None]
    assert not _chat(chost).get("activeTurn") and not _sess(chost).get("inputNeeded")
    assert chost.spawned == []


def test_an_answer_to_the_question_from_before_the_delete_still_counts(chost):
    """VS Code keeps the editor open across Delete and may never subscribe again: the old question's answer is
    about this cell's OK all the same, so the new session takes it (never a silent rejection)."""
    c = _client(chost)
    old = _request(_open(c))
    _delete(c)
    _choose(c, old, "terminal")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == OPENED,
           what="opened")
    assert len(chost.spawned) == 1
    assert not any(e.get("rejectionReason") for e in c.actions() if e["action"].get("requestId") == old["id"])


# ---- #2304 (a)-(d) ----------------------------------------------------------------------------------------------
def test_the_hold_flag_is_never_in_a_shown_command(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    argv = ["launch", "--cell", "rig-two", "--hold-window"]
    assert "--hold-window" not in amdx._rerun_command(argv)
    lines = amdx._cell_resume_lines("rig-two", argv, "0f3c2a1e-0000-4000-8000-00000000bbbb")
    assert lines and not any("--hold-window" in x for x in lines)
    assert "a4sx launch --cell rig-two" in lines[0]
    assert "--hold-window" not in " ".join(amdx._cell_resume_tokens("rig-two", argv, None))
    # and after the harness's `--` it is the harness's argument, kept as given
    assert amdx._rerun_tokens(["launch", "--", "--hold-window"])[-1] == "--hold-window"


def test_no_note_heading_without_a_note(chost):
    c = _client(chost)
    _open(c)
    for _ in range(3):   # repeated answers: re-asks without a new note
        open_ = [q for q in _questions(chost) if q.get("response") is None]
        if open_:
            _choose(c, open_[0]["request"], "start")
        c.drain(0.3)
    chat = _chat(chost)
    for t in [*(chat.get("turns") or []), chat.get("activeTurn") or {}]:
        if (t.get("message") or {}).get("text") == amdx.AGENT_HOST_TEXT_NOTICE_TURN:
            assert any(p.get("kind") == "systemNotification" and p.get("content") for p in t["responseParts"]), t
    heads = [(t.get("message") or {}).get("text") for t in chat.get("turns") or []]
    assert QUESTION in heads                                 # a re-ask is headed by its question


def test_a_second_click_while_its_console_is_open_opens_none(chost, monkeypatch):
    class Proc:
        rc = None

        def poll(self):
            return self.rc
    proc = Proc()
    spawned = []
    monkeypatch.setattr(amdx, "_ahp_terminal_spawn", lambda argv, cwd: spawned.append(argv) or proc)
    c = _client(chost)
    _choose(c, _request(_open(c)), "terminal")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == OPENED,
           what="opened")
    chost.consent_terms.clear()
    chost.consent_term_any = -1e9                            # past the rate limits: only the open console holds it
    _choose(c, _request(_chat(chost)), "terminal")
    want = "A terminal for «alpha» is already open: answer the question there."
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == want,
           what="already open")
    assert len(spawned) == 1
    proc.rc = 0                                              # the person closed it
    _request(_open(c))                                       # asked again on the next open
    _choose(c, _request(_chat(chost)), "terminal")
    c.drain(0.5)
    assert len(spawned) == 2


def test_an_old_vs_code_window_is_info_not_the_last_error(host):
    from tests.ahp_ws_client import Client, HttpRefused
    errors = []
    host.status = type("S", (), {"error": lambda self, t: errors.append(t), "save": lambda self, **k: None})()
    old = "a" * 64
    host.old_token_fps = {amdx._agent_host_token_fp(old)}
    with pytest.raises(HttpRefused):
        Client(host.port, old)                               # the window from before the restart
    assert amdx.AGENT_HOST_TEXT_OLD_TOKEN in host.said and errors == []
    with pytest.raises(HttpRefused):
        Client(host.port, old)                               # VS Code retries: the info line once a minute
    assert host.said.count(amdx.AGENT_HOST_TEXT_OLD_TOKEN) == 1
    with pytest.raises(HttpRefused):
        Client(host.port, "b" * 64)                          # right after: a token this host never had
    assert errors == [amdx.AGENT_HOST_TEXT_REFUSED_TOKEN]   # recorded: the old window's retries never hide it


# ---- #2304 rig: ids never reused; text typed into the open question --------------------------------------------
def _ids(h, name="alpha"):
    return [q["request"]["id"] for q in _questions(h, name)]


def test_ids_are_new_after_an_answer_a_delete_and_a_reopen(chost):
    c = _client(chost)
    seen = []
    req = _request(_open(c))
    seen.append(req["id"])
    _choose(c, req, "start")                                 # answered (no yes yet: asked again)
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == STILL,
           what="still")
    req = _request(_chat(chost))
    seen.append(req["id"])
    _delete(c)
    req = _request(_open(c))                                 # reopened: VS Code holds the earlier ids as answered
    assert req["id"] not in seen and len(set(seen)) == len(seen)
    announced = [e["action"]["request"]["id"] for e in c.actions() if e["action"]["type"] == "session/inputNeededSet"]
    assert len(announced) == len(set(announced))             # no id is ever announced twice
    _choose(c, req, "terminal")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == OPENED,
           what="opened")
    assert len(chost.spawned) == 1


def test_ids_differ_across_a_host_restart(tmp_path):
    def one_host():
        h = amdx._AhpHost(None, {"launch_flags": []}, str(tmp_path), [].append,
                          cells=lambda: [dict(CELLS[0], consent_needed=True)])
        with h.lock:
            c = h._fresh(h._stored("ins_alpha"), None)
            c._consent_block({"detail": None})
            return c.consent_req["id"], h.req_id()
    import unittest.mock as um
    with um.patch.object(amdx, "_ahp_consent_check", lambda cell, opts: {"detail": None}):
        (a1, n1), (a2, n2) = one_host(), one_host()          # the same cell, the same chat uri, two host runs
    assert a1 != a2 and a1.startswith("a4sx-consent-a4sx-cell-ins_alpha-") and n1 != n2


def test_hold_question_ids_carry_the_host_runs_nonce(chost):
    with chost.lock:
        x = chost._fresh(chost._stored("ins_refuseone"), None)
        h = {"id": "h1", "sender": "bob", "where": "mesh peer", "text": "hi", "req": None, "n": 0}
        x._hold_request(h)
        first = h["req"]
        x._hold_request(h)
    assert first != h["req"] and chost.req_nonce in first and first.startswith("a4sx-hold-h1-1-")


def _free_text(c, req, text, name="alpha"):
    return c.dispatch(_uri(name, "chat"), {"type": "chat/inputCompleted", "requestId": req["id"], "response": "accept",
                                           "_meta": HUMAN, "answers": {"consent": {"state": "submitted", "value": {
                                               "kind": "text", "value": text}}}})


def test_text_typed_into_the_open_question_is_not_sent_and_asks_again(chost):
    c = _client(chost)
    req = _request(_open(c))
    _free_text(c, req, "hello there")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == NOT_SENT,
           what="not sent")
    c.drain(0.3)
    nxt = _request(_chat(chost))
    assert nxt["id"] != req["id"] and [o["id"] for o in nxt["questions"][0]["options"]] == ["terminal", "start"]
    _free_text(c, nxt, "and again")                          # a second time: asked again, the note not repeated
    c.drain(0.5)
    third = _request(_chat(chost))
    assert third["id"] not in (req["id"], nxt["id"])
    assert _notice_count(chost, NOT_SENT) == 1 and _notice_count(chost) == 1
    assert chost.spawned == []
    _no_launch(chost)                                        # no Claude input, no launch


# ---- #2304 final nits ---------------------------------------------------------------------------------------------
def test_an_answer_to_another_cells_question_doesnt_count(chost):
    chost.need.add("refuse-one")
    c = _client(chost)
    other = _request(_open(c, "refuse-one"))
    _open(c)                                                 # alpha waits too
    _choose(c, other, "terminal", name="alpha")              # refuse-one's question, sent on alpha's chat
    env = c.wait(lambda e: e["action"].get("requestId") == other["id"] and e["channel"] == _uri("alpha", "chat"),
                 what="the answer's echo")
    assert env.get("rejectionReason") == amdx.AGENT_HOST_TEXT_INPUT_UNKNOWN
    assert chost.spawned == []
    assert chost.consent_rids[other["id"]] == "ins_refuseone"


def test_a_stale_answer_once_the_ok_is_there_starts_and_opens_no_terminal(chost):
    c = _client(chost)
    old = _request(_open(c))
    _delete(c)
    chost.need.clear()                                       # the person answered y in a terminal meanwhile
    _choose(c, old, "terminal")                              # the question from before the Delete
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    assert chost.spawned == [] and _log(chost, "argv", "alpha")


def test_free_text_once_the_ok_is_there_starts_without_asking_again(chost):
    c = _client(chost)
    req = _request(_open(c))
    chost.need.clear()
    _free_text(c, req, "go")
    c.wait(lambda e: e["channel"] == _uri("alpha") and e["action"]["type"] == "session/ready", what="ready")
    c.drain(0.3)
    assert _notice_count(chost, NOT_SENT) == 0 and not [q for q in _questions(chost) if q.get("response") is None]
    assert chost.spawned == []


def test_an_accept_with_nothing_submitted_is_asked_again_quietly(chost):
    c = _client(chost)
    req = _request(_open(c))
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/inputCompleted", "requestId": req["id"], "response": "accept",
                                       "_meta": HUMAN})
    c.wait(lambda e: e["action"]["type"] == "session/inputNeededSet" and e["action"]["request"]["id"] != req["id"],
           what="asked again")
    c.drain(0.3)
    nxt = _request(_chat(chost))
    assert nxt["id"] != req["id"]
    assert _notice_count(chost, NOT_SENT) == 0 and _notice_count(chost) == 1   # no note, no second notice
    assert chost.spawned == []
    _no_launch(chost)


# ---- #2309: restart-on-type and opening a row, with the consent hold ---------------------------------------------------
def test_an_ended_cell_whose_ok_is_missing_now_gets_the_hold_not_a_launch(chost):
    """#2309: a message in the session of a cell that ran and ended starts it again, through start(): when its OK is
    missing by then, that message isn't sent and the hold's notice and question come, never a launch."""
    chost.need.clear()
    c = _client(chost)
    _open(c)
    tid = _first_message(c)
    c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/turnComplete", what="answer")
    first = chost.by_uri[_uri("alpha")]
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                                       "message": {"text": "EXIT", "origin": {"kind": "user"}}})
    c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/error", what="it ended")
    assert first.done_ev.wait(15)
    chost.need.add("alpha")                                   # the OK is gone (another list, a new question …)
    tid = f"t-{time.monotonic_ns()}"
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                                       "message": {"text": "go on", "origin": {"kind": "user"}}})
    err = c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/error",
                 what="not sent")["action"]
    assert err["part"]["error"]["message"] == NOT_SENT
    c.wait(lambda e: e["action"]["type"] == "chat/inputRequested", what="the question")
    assert len(_log(chost, "argv", "alpha")) == 1 and not chost.by_uri[_uri("alpha")].started
    assert _sess(chost)["title"] == "alpha (testmesh)" + amdx.AGENT_HOST_CONSENT_SUFFIX


def test_a_restored_row_shows_the_hold_and_launches_nothing(chost):
    """#2309: a row VS Code restores (initialize's initialSubscriptions) is never started; one that needs the OK
    shows the notice and the question, as an open does."""
    from tests.ahp_ws_client import Client
    c = Client(chost.port, chost.tok.token())
    c.init(subs=(_uri("alpha"), _uri("alpha", "chat")))
    c.wait(lambda e: e["action"]["type"] == "chat/inputRequested", what="the question")
    assert _notices(_chat(chost)) == [NOTICE] and not _log(chost, "argv", "alpha")
    assert not chost.by_uri[_uri("alpha")].started
