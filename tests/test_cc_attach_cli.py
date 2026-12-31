"""Claude Code live-attach, the CLI side (#3262 §41.I; build contract WP-B): `a4sx cell attach`.

- a new claim answers `approve_in_browser` at once (one POST, one detached spawn), never opens a browser (D8), and
  hands the claim's poll secret to the detached poller over its stdin only: never argv, env, output or a file (D7);
- the poller stores the approved cell (key 0600, cells.json), binds the session (WP-A's _cca_bind) and starts the
  attached proxy; denied / expired / a failed store end in the claim status file, nothing stored;
- `--join -` reads the invite from stdin and sends it only in the claim POST (D12); `--join <link>`, `--join` with
  `--mesh` and a server without join-on-claim are one-line refusals with nothing sent;
- `--as` a stored cell binds it (no claim); a cell a launch runs is refused; no Claude Code above: one line;
- a second call answers the same pending claim (no new claim) or the attached state (idempotent status);
- the detached spawn: Windows CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP|CREATE_BREAKAWAY_FROM_JOB and a retry without
  the breakaway on winerror 5; POSIX a new session, stdin delivered;
- the attached proxy's argv: --harness-kind claude-attach, --attach-dir, no --harness-pid, the key as an fd;
- `mesh cell stop` on an attached proxy signals the proxy itself; `_mesh_running_cells` marks the row `attached`;
- on macOS an unexpected failure is one line (T-MAC-UNTESTED), and every write stays under HOME / the state home.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import time
import types

import pytest

from tests.test_cli_mesh_registry import MESH, OTHER, INVITE, _run, amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _empty_xdg, _no_argv_codes, _store_cell  # noqa: F401
from tests.test_cli_mesh_cell_claim import CLM, SECRET, USER_CODE, KEY, POLL, _approved, _claim_server, seen_http  # noqa: F401
from tests.test_cli_mesh_cell_claim import _host_name  # noqa: F401
from tests.test_cli_cells_profiles_json import PROXY_PID, procs  # noqa: F401

ME = os.getpid()
ME_START = str(amdx._proc_facts(ME)["start"])     # read before any test stubs _proc_facts
HOST = (ME, ME_START)
IID_NEW = "ins_" + "5" * 32                       # the claimed cell (_approved's default)


@pytest.fixture
def cca(host, monkeypatch, tmp_path):  # noqa: F811
    """This process is "the Claude Code session" (the host); the detached spawn and the proxy start are recorded."""
    monkeypatch.setattr(amdx, "_cca_host", lambda: HOST)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(host.home / "claude-cfg"))
    spawned: list = []

    def spawn(argv, stdin_bytes=None, log_path=None, handles=(), env=None):
        spawned.append(types.SimpleNamespace(argv=list(argv), stdin=stdin_bytes, log=log_path,
                                             env=dict(os.environ if env is None else env)))
        return ME   # a live pid with a readable start: the poller counts as running
    monkeypatch.setattr(amdx, "_cca_spawn_detached", spawn)
    started: list = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: started.append(dict(e)) or {"pid": 4242})
    live: dict = {}
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: live.get(iid))
    registered: list = []   # never a real `claude plugin` against this host (0.59.188: attach installs the plugin)
    monkeypatch.setattr(amdx, "_cc_plugin_register", lambda m, reinstall, budget=None: registered.append((m, reinstall)) or
                        (True, None))
    import webbrowser

    def never(*a, **k):
        raise AssertionError("cell attach opened a browser")
    monkeypatch.setattr(webbrowser, "open", never)
    monkeypatch.setattr(webbrowser, "open_new_tab", never)
    return types.SimpleNamespace(reg=host, spawned=spawned, started=started, live=live, registered=registered)


def _ns(**kw):
    base = dict(mesh=None, agent_as=None, join=None, json=True, cca_poll=False, config=None)
    base.update(kw)
    return types.SimpleNamespace(**base)


def _attach(capsys, **kw):
    rc = amdx.cmd_cell_attach(_ns(**kw))
    out, err = capsys.readouterr()
    doc = json.loads(out) if kw.get("json", True) and out.strip() else None
    return rc, doc, out, err


def _poll(monkeypatch, data: bytes) -> int:
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(data)))
    return amdx._cell_attach_poll_main()


def _attach_dir(reg) -> pathlib.Path:
    return reg.home / "state" / "a4sx" / "attach"


def _files_with(root: pathlib.Path, needle: str) -> list:
    return [p for p in root.rglob("*") if p.is_file() and needle in p.read_text(errors="replace")]


def _claim_posts(reg) -> list:
    return [c for c in reg.calls if c.method == "POST" and c.path == "/meshes/cells/claim"]


# ---- a new claim: approve_in_browser at once, the secret only on the poller's stdin -------------------------------
def test_attach_answers_approve_in_browser_at_once_and_never_opens_a_browser(cca, capsys):
    _claim_server(cca.reg, (200, {"status": "pending"}))
    t0 = time.monotonic()
    rc, doc, out, err = _attach(capsys, mesh=MESH)
    assert time.monotonic() - t0 < 2.0
    assert rc == 0 and doc["v"] == 1 and doc["state"] == "approve_in_browser"
    assert cca.reg.opened == []                                   # D8: never the browser
    link = f"http://{cca.reg.base}/meshes/claim#{CLM}"
    assert doc["verification_url"] == link + "&from=claude-code"   # the claim page speaks of the chat then
    kept = amdx._cell_attach_claim_status_read(amdx._cca_session_for(amdx._cca_host()))
    assert kept["verification_url"] == link                        # the poller compares what stands behind the "#"
    assert doc["user_code"] == USER_CODE and doc["mesh_id"] == MESH and 0 < doc["expires_in"] <= 600
    # 0.59.188 streamline: the link, the code, the machine check, ONE short boundary line; N3
    assert doc["say"] == _approve_say(doc)
    assert doc["next"] == amdx.CCA_TEXT_NEXT_APPROVE_CHAT.format(
        cmd=re.sub(r'"([^"]+)"', lambda m: amdx._cell_attach_bare_path(m[1]),
                   amdx._cca_commands()["prefix"].removesuffix(" cc-plugin"))
        + " cell attach --json")
    assert "note" not in doc and "boundary" not in doc
    assert doc["day0_watch_command"] == amdx._cca_commands()["watch"]
    assert doc["plugin"] == "installed" and len(cca.registered) == 1   # attach installed the plugin itself
    # one claim POST with the mesh as the page's starting point; one detached poller
    assert len(_claim_posts(cca.reg)) == 1 and _claim_posts(cca.reg)[0].body["mesh_id"] == MESH
    assert len(cca.spawned) == 1
    sp = cca.spawned[0]
    assert sp.argv[-3:] == ["cell", "attach", amdx.CELL_ATTACH_POLL_FLAG] and "-I" in sp.argv


def _approve_say(doc):
    machine = [x for x in doc["say"] if x.startswith("Before you approve, check that the page shows this machine")]
    assert len(machine) <= 1 and all(m == amdx.MESH_TEXT_CLAIM_CHECK_MACHINE_NO_HOST or m.startswith(
        amdx.MESH_TEXT_CLAIM_CHECK_MACHINE.split("{host}")[0]) for m in machine)
    return ["Approve this cell in your browser:", doc["verification_url"],   # The lead-in first
            amdx.MESH_TEXT_CLAIM_CODE.format(code=USER_CODE), amdx.CELL_ATTACH_TEXT_KEEP_PRIVATE] + machine + [
        amdx.CCA_TEXT_BOUNDARY_SHORT]


def test_the_poll_secret_reaches_the_poller_only_over_stdin(cca, capsys):
    _claim_server(cca.reg, (200, {"status": "pending"}))
    rc, doc, out, err = _attach(capsys, mesh=MESH)
    assert rc == 0
    sp = cca.spawned[0]
    job = json.loads(sp.stdin)
    assert job["poll_secret"] == SECRET and job["claim_id"] == CLM and job["session_id"] == doc["session_id"]
    assert SECRET not in out and SECRET not in err
    assert not any(SECRET in a for a in sp.argv)
    assert not any(SECRET in v or SECRET in k for k, v in sp.env.items())
    assert not any(SECRET in v for v in os.environ.values())
    assert _files_with(cca.reg.home, SECRET) == []                       # no file anywhere under HOME
    # the claim status file: private, and never the secret
    claims = list((_attach_dir(cca.reg) / "claims").glob("*.json"))
    assert len(claims) == 1
    assert stat.S_IMODE(claims[0].stat().st_mode) == 0o600
    c = json.loads(claims[0].read_text())
    assert c["state"] == "approve_in_browser" and c["poller_pid"] == ME and "poll_secret" not in c


def test_a_second_call_shows_the_same_pending_claim_without_a_new_one(cca, capsys):
    _claim_server(cca.reg, (200, {"status": "pending"}))
    rc1, d1, *_ = _attach(capsys, mesh=MESH)
    rc2, d2, *_ = _attach(capsys)
    assert rc1 == rc2 == 0 and d2["state"] == "approve_in_browser"
    assert d2["user_code"] == d1["user_code"] and d2["verification_url"] == d1["verification_url"]
    assert d2["session_id"] == d1["session_id"]
    assert len(_claim_posts(cca.reg)) == 1 and len(cca.spawned) == 1


def test_the_human_form_goes_to_stderr_and_exits_0(cca, capsys):
    _claim_server(cca.reg, (200, {"status": "pending"}))
    rc, _doc, out, err = _attach(capsys, mesh=MESH, json=False)
    assert rc == 0 and out == ""
    assert f"\n  {USER_CODE}" not in err and USER_CODE in err
    assert f"{amdx.PROG}: {amdx.CCA_TEXT_BOUNDARY_SHORT}" in err
    assert amdx.CELL_ATTACH_TEXT_PERSON_ONLY.format(brand=amdx.BRAND_NAME) not in err
    assert cca.reg.opened == []


# ---- the poller ---------------------------------------------------------------------------------------------------
def test_the_poller_stores_binds_and_starts_the_proxy_then_attach_answers_attached(cca, capsys, monkeypatch):
    _claim_server(cca.reg, (200, _approved()))
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    sid = doc["session_id"]
    assert rc == 0 and doc["state"] == "approve_in_browser"
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 0
    # the key: 0600, listed; the session bound; the proxy started for exactly that cell
    key = cca.reg.home / "state" / "a4sx" / "keys" / "cells" / MESH / "work-station.key"
    assert key.read_text().strip() == KEY and stat.S_IMODE(key.stat().st_mode) == 0o600
    lst = json.loads((cca.reg.home / "state" / "a4sx" / "cells.json").read_text())
    assert [c["instance_id"] for c in lst["cells"]] == [IID_NEW]
    binds = json.loads((_attach_dir(cca.reg) / "bindings.json").read_text())
    assert binds["sessions"][sid]["instance_id"] == IID_NEW and binds["sessions"][sid]["cell"] == "work-station"
    assert [e["instance_id"] for e in cca.started] == [IID_NEW]
    c = json.loads(next((_attach_dir(cca.reg) / "claims").glob("*.json")).read_text())
    assert c["state"] == "attached" and c["cell"] == "work-station" and c["mesh_id"] == MESH
    # the poll used the header, never the query
    polls = [x for x in cca.reg.calls if x.method == "GET" and x.path.startswith(POLL)]
    assert polls and all("?" not in x.path for x in polls)
    # attach again: the attached answer (proxy down -> started again, "starting")
    rc, doc2, *_ = _attach(capsys)
    assert rc == 0 and doc2["state"] == "attached" and doc2["cell"] == "work-station" and doc2["proxy"] == "starting"
    assert doc2["say"] == [amdx.CELL_ATTACH_TEXT_DONE.format(cell="work-station", mesh="review-ring"),
                           amdx.CELL_ATTACH_TEXT_SECOND_CHAT,
                           amdx.CELL_ATTACH_TEXT_NOW.format(name="work-station", mesh="review-ring",
                                                            person="Ada (ada@example.com)")]
    assert doc2["next"] == amdx.CCA_TEXT_NEXT_WATCH.format(cmd=doc2["day0_watch_command"])   # N1: proxy not up yet
    assert "day0_ws_url" not in doc2 and "boundary" not in doc2   # No WS channel, no field
    # proxy live: "running", and it is idempotent (no claim, no spawn, no new start)
    cca.live[IID_NEW] = {"pid": 4242, "port": 1, "token": "0" * 64, "day0_ws": False}
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        (200, {"mesh": "up", "watching": False}))   # registered, so "running"
    n_started, n_posts = len(cca.started), len(_claim_posts(cca.reg))
    for _ in range(2):
        rc, d3, *_ = _attach(capsys)
        assert rc == 0 and d3["state"] == "attached" and d3["proxy"] == "running"
    assert len(cca.started) == n_started and len(_claim_posts(cca.reg)) == n_posts and len(cca.spawned) == 1
    assert _files_with(cca.reg.home, SECRET) == []


@pytest.mark.parametrize("answer,state,text", [
    ({"status": "denied"}, "denied", amdx.MESH_TEXT_CLAIM_DENIED),
    ({"status": "expired"}, "expired", amdx.CELL_ATTACH_TEXT_EXPIRED.format(prog=amdx.PROG)),
])
def test_a_denied_or_expired_claim_stores_nothing_and_is_shown_once(cca, capsys, monkeypatch, answer, state, text):
    _claim_server(cca.reg, (200, answer))
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    assert not (cca.reg.home / "state" / "a4sx" / "keys" / "cells").exists() or not [
        p for p in (cca.reg.home / "state" / "a4sx" / "keys" / "cells").rglob("*") if p.is_file()]
    assert cca.started == []
    rc, d2, *_ = _attach(capsys)
    assert rc == 1 and d2 == {"v": 1, "state": state, "say": [text]}
    # shown once: the next call starts a new claim
    rc, d3, *_ = _attach(capsys)
    assert d3["state"] == "approve_in_browser" and len(_claim_posts(cca.reg)) == 2


def test_a_store_failure_revokes_the_key_and_stores_nothing(cca, capsys, monkeypatch):
    _claim_server(cca.reg, (200, _approved()))
    _attach(capsys, mesh=MESH)

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "_mesh_store_key", boom)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    c = json.loads(next((_attach_dir(cca.reg) / "claims").glob("*.json")).read_text())
    assert c["state"] == "failed" and "No space left on device" in c["text"]
    revokes = [x for x in cca.reg.calls if x.method == "POST" and x.path == "/meshes/cells/self/revoke"]
    assert revokes and revokes[0].auth == f"Bearer {KEY}"
    assert cca.started == [] and not (_attach_dir(cca.reg) / "bindings.json").exists()
    assert _files_with(cca.reg.home, KEY) == []


def test_a_standalone_approval_is_stored_but_not_bound(cca, capsys, monkeypatch):
    _claim_server(cca.reg, (200, _approved(mesh=None)))
    _attach(capsys)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    c = json.loads(next((_attach_dir(cca.reg) / "claims").glob("*.json")).read_text())
    assert c["state"] == "standalone"
    assert c["text"] == amdx.CELL_ATTACH_TEXT_STANDALONE.format(name="work-station", prog=amdx.PROG)
    assert cca.started == []


def test_the_poller_refuses_a_job_without_a_secret_shape(cca, monkeypatch, capsys):
    assert _poll(monkeypatch, b'{"session_id": "s"}') == 2
    assert _poll(monkeypatch, b"x" * (amdx.CELL_ATTACH_JOB_MAX + 2)) == 2


# ---- --join - (D12) -----------------------------------------------------------------------------------------------
def test_join_dash_reads_the_invite_from_stdin_and_sends_it_only_in_the_claim_post(cca, capsys, monkeypatch):
    _claim_server(cca.reg, (200, {"status": "pending"}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(INVITE + "\n"))
    rc, doc, out, err = _attach(capsys, join="-")
    assert rc == 0 and doc["state"] == "approve_in_browser"
    posts = _claim_posts(cca.reg)
    assert len(posts) == 1 and posts[0].body["join"] == INVITE
    assert INVITE not in out and INVITE not in err
    sp = cca.spawned[0]
    assert INVITE not in sp.stdin.decode() and not any(INVITE in a for a in sp.argv)
    assert not any(INVITE in v for v in sp.env.values())
    assert _files_with(cca.reg.home, INVITE) == []
    assert amdx._LAUNCH_JOIN == {}


@pytest.mark.parametrize("value", [INVITE, f"https://example.com/join#{INVITE}", "x"])
def test_join_takes_only_dash(cca, capsys, value):
    rc, doc, *_ = _attach(capsys, join=value)
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [amdx.CELL_ATTACH_TEXT_JOIN_ARGV]}
    assert cca.reg.calls == [] and cca.spawned == []


def test_join_with_mesh_is_refused(cca, capsys):
    rc, doc, *_ = _attach(capsys, join="-", mesh=MESH)
    assert rc == 1 and doc["say"] == [amdx.JOIN_TEXT_WITH.format(flag="--mesh")]
    assert cca.reg.calls == [] and cca.spawned == []


def test_join_unsupported_is_one_line_and_starts_no_poller(cca, capsys, monkeypatch):
    cca.reg.on("POST", r"/meshes/cells/claim", lambda req: (400, {"error": {
        "code": "bad_field", "message": "unknown field", "details": {"field": "join"}}}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(INVITE + "\n"))
    rc, doc, *_ = _attach(capsys, join="-")
    assert rc == 1 and doc == {"v": 1, "state": "failed",
                               "say": [amdx.CELL_ATTACH_TEXT_JOIN_UNSUPPORTED.format(prog=amdx.PROG)]}
    assert cca.spawned == [] and amdx._LAUNCH_JOIN == {}


def test_join_unsupported_human_form_is_one_line(cca, capsys, monkeypatch):
    cca.reg.on("POST", r"/meshes/cells/claim", lambda req: (400, {"error": {
        "code": "bad_field", "message": "unknown field", "details": {"field": "join"}}}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(INVITE + "\n"))
    rc, _d, out, err = _attach(capsys, join="-", json=False)
    assert rc == 1 and out == ""
    assert err == f"{amdx.PROG}: " + amdx.CELL_ATTACH_TEXT_JOIN_UNSUPPORTED.format(prog=amdx.PROG) + "\n"


def test_a_bad_mesh_id_is_refused_before_anything(cca, capsys):
    rc, doc, *_ = _attach(capsys, mesh="review-ring")
    assert rc == 1 and doc["say"] == ["--mesh takes a mesh id (msh_…); nothing was sent"]
    assert cca.reg.calls == []


# ---- --as, no session, running elsewhere --------------------------------------------------------------------------
def test_as_a_stored_cell_binds_it_and_starts_its_proxy_without_a_claim(cca, capsys):
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["state"] == "attached" and doc["cell"] == "reviewer" and doc["mesh_id"] == MESH
    assert doc["proxy"] == "starting" and [e["instance_id"] for e in cca.started] == [IID]
    assert _claim_posts(cca.reg) == [] and cca.spawned == []
    binds = json.loads((_attach_dir(cca.reg) / "bindings.json").read_text())
    assert binds["sessions"][doc["session_id"]]["instance_id"] == IID


def test_as_rebinding_a_cell_from_another_session_says_so(cca, capsys):
    _store_cell("reviewer", iid=IID)
    amdx._cca_bind("other-session", {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}, "/")
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["say"][0] == amdx.CELL_ATTACH_TEXT_REBOUND.format(cell="reviewer")
    binds = json.loads((_attach_dir(cca.reg) / "bindings.json").read_text())
    assert "other-session" not in binds["sessions"]


def test_as_a_cell_a_launch_runs_is_refused(cca, capsys, procs, monkeypatch):  # noqa: F811
    _store_cell("reviewer", iid=IID)
    procs.table[ME] = {"argv": ["claude"], "ppid": 1, "start": ME_START, "mine": True}
    procs.proxy()
    procs.launch()
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_RUNNING_ELSEWHERE.format(name="reviewer", prog=amdx.PROG)]
    assert cca.started == [] and not (_attach_dir(cca.reg) / "bindings.json").exists()


def test_as_a_standalone_cell_says_what_to_do(cca, capsys):
    p = amdx._mesh_standalone_key_path("loner")
    amdx._mesh_store_key(p, "ge_read_" + "l" * 52, {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID],
                                                    "name": "loner", "instance_id": IID, "standalone": True},
                         amdx._state_home())
    rc, doc, *_ = _attach(capsys, agent_as="loner")
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_STANDALONE.format(name="loner", prog=amdx.PROG)]


def test_no_claude_code_above_is_one_line(cca, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [amdx.CELL_ATTACH_TEXT_NO_SESSION]}
    rc, _d, out, err = _attach(capsys, mesh=MESH, json=False)
    assert rc == 1 and err == f"{amdx.PROG}: {amdx.CELL_ATTACH_TEXT_NO_SESSION}\n"
    assert cca.reg.calls == []


def test_the_session_id_is_claude_codes_own_when_its_record_matches(cca, capsys):
    d = cca.reg.home / "claude-cfg" / "sessions"
    d.mkdir(parents=True)
    (d / f"{ME}.json").write_text(json.dumps({"sessionId": "3f2a-real", "procStart": ME_START}))
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert doc["session_id"] == "3f2a-real"
    regs = json.loads((_attach_dir(cca.reg) / "sessions.json").read_text())["regs"]
    assert [(r["session_id"], r["source"]) for r in regs] == [("3f2a-real", "day0")]


def test_a_record_of_another_process_start_is_not_used(cca, capsys):
    d = cca.reg.home / "claude-cfg" / "sessions"
    d.mkdir(parents=True)
    (d / f"{ME}.json").write_text(json.dumps({"sessionId": "3f2a-real", "procStart": "1"}))
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert doc["session_id"].startswith("day0-") and len(doc["session_id"]) == 5 + 32


def test_mac_an_unexpected_failure_is_one_line(cca, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)

    def boom(*a, **k):
        raise RuntimeError("sysctl")
    monkeypatch.setattr(amdx, "_cca_register", boom)
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_MAC_UNTESTED.format(what="cell attach: RuntimeError")]
    rc, _d, out, err = _attach(capsys, mesh=MESH, json=False)
    assert rc == 1 and err.count("\n") == 1 and "Traceback" not in err


# ---- the detached spawn -------------------------------------------------------------------------------------------
class _FakePopen:
    calls: list = []
    fail_first: list = []

    def __init__(self, argv, **kw):
        _FakePopen.calls.append((list(argv), kw))
        if _FakePopen.fail_first:
            e = OSError(13, "Access is denied")
            e.winerror = _FakePopen.fail_first.pop(0)
            raise e
        self.pid = 777
        self.stdin = io.BytesIO() if kw.get("stdin") == subprocess.PIPE else None
        if self.stdin is not None:
            self.stdin.close = lambda: _FakePopen.calls.append(("stdin", self.stdin.getvalue()))


@pytest.fixture
def fake_popen(monkeypatch):
    _FakePopen.calls, _FakePopen.fail_first = [], []
    monkeypatch.setattr(subprocess, "Popen", _FakePopen)
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: types.SimpleNamespace(lpAttributeList=None), raising=False)
    return _FakePopen


def test_windows_spawn_is_windowless_its_own_group_and_breaks_away(fake_popen, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    pid = amdx._cca_spawn_detached(["py.exe", "-I", "a4sx.py"], stdin_bytes=b"job", handles=(1234,))
    assert pid == 777
    argv, kw = fake_popen.calls[0]
    want = 0x08000000 | 0x00000200 | 0x01000000
    assert kw["creationflags"] == want
    assert kw["stdin"] == subprocess.PIPE and kw["stdout"] == subprocess.DEVNULL and kw["close_fds"] is True
    assert kw["startupinfo"].lpAttributeList == {"handle_list": [1234]}
    assert "start_new_session" not in kw and "pass_fds" not in kw
    assert fake_popen.calls[1] == ("stdin", b"job")


def test_windows_spawn_retries_without_breakaway_when_the_job_forbids_it(fake_popen, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    hardened = []
    monkeypatch.setattr(amdx, "_pf_win_start_hardened", lambda p: hardened.append(p))
    fake_popen.fail_first = [5]
    assert amdx._cca_spawn_detached(["py.exe"]) == 777
    assert [kw["creationflags"] for _a, kw in fake_popen.calls[:2]] == [0x08000000 | 0x200 | 0x01000000,
                                                                        0x08000000 | 0x200]
    assert fake_popen.calls[1][1]["stdin"] == subprocess.DEVNULL
    assert hardened == []


def test_windows_spawn_other_errors_are_not_retried(fake_popen, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    fake_popen.fail_first = [2]
    with pytest.raises(OSError):
        amdx._cca_spawn_detached(["py.exe"])
    assert len(fake_popen.calls) == 1


def test_posix_spawn_flags(fake_popen, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    amdx._cca_spawn_detached(["python3"], handles=(7,))
    _argv, kw = fake_popen.calls[0]
    assert kw["start_new_session"] is True and kw["pass_fds"] == (7,) and kw["close_fds"] is True
    assert kw["stdin"] == subprocess.DEVNULL and kw["stdout"] == subprocess.DEVNULL
    assert "creationflags" not in kw


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX spawn")
def test_posix_spawn_really_detaches_and_delivers_stdin(tmp_path):
    out = tmp_path / "child.out"
    log = tmp_path / "child.log"
    r, w = os.pipe()
    try:
        code = ("import os,sys\n"
                "data=sys.stdin.read()\n"
                "os.fstat(int(sys.argv[2]))\n"
                "sys.stderr.write('to the log\\n')\n"
                "open(sys.argv[1],'w').write(data+'|'+str(os.getsid(0)))\n")
        pid = amdx._cca_spawn_detached([sys.executable, "-I", "-c", code, str(out), str(w)], stdin_bytes=b"the job",
                                       log_path=str(log), handles=(w,))
    finally:
        os.close(r)
        os.close(w)
    end = time.time() + 20
    while time.time() < end and not (out.exists() and out.read_text().count("|") == 1):
        time.sleep(0.05)
    data, sid = out.read_text().split("|")
    assert data == "the job" and int(sid) == pid and int(sid) != os.getsid(0)   # a session of its own
    assert stat.S_IMODE(log.stat().st_mode) == 0o600 and "to the log" in log.read_text()
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


# ---- the attached proxy: argv and start ---------------------------------------------------------------------------
@pytest.fixture
def proxy_env(host, monkeypatch, tmp_path):  # noqa: F811
    fake = tmp_path / "ipc_proxy.py"
    fake.write_text("# fake\n")
    caps = {"mesh": [amdx.MESH_PROTO], "cell": True, "client_info": True, "launch_mode": True, "keep_signins": True,
            "claude_attach": True}

    def supports(p):
        amdx._MESH_PROXY_CAPS[p] = dict(caps)
        return True
    monkeypatch.setattr(amdx, "_cell_attach_proxy_file", lambda cfg=None: str(fake))
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", supports)
    prepared = []
    monkeypatch.setattr(amdx, "_deploy_proxy_prepare", lambda d, name, p=None: prepared.append((d, name)) or {})
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_deploy_island", lambda: "isl-test")
    _store_cell("reviewer", iid=IID)
    entry = next(c for c in amdx._mesh_cells_list()["cells"] if c["instance_id"] == IID)
    return types.SimpleNamespace(caps=caps, entry=entry, prepared=prepared, fake=str(fake))


def test_the_attached_proxy_argv(proxy_env):
    argv, fds = amdx._cell_attach_proxy_argv(proxy_env.entry)
    try:
        assert argv[:2] == [sys.executable, proxy_env.fake] and argv[2] == "run"
        assert amdx._argv_flag_value(argv, "--harness-kind") == "claude-attach"
        assert amdx._argv_flag_value(argv, "--attach-dir") == amdx._cca_dir()
        assert "--harness-pid" not in argv
        assert amdx._argv_flag_value(argv, "--mesh-cell") == IID
        assert amdx._argv_flag_value(argv, "--mesh") == MESH
        assert amdx._argv_flag_value(argv, "--mesh-tier") == "reduced"
        assert amdx._argv_flag_value(argv, "--mesh-launch-mode") == "permission_bypass=0,auto_allow_ipc=1"
        assert amdx._argv_flag_value(argv, "--state") == amdx._ipc_state_dir("reviewer")
        d = amdx._cell_attach_proxy_dir(IID)
        assert amdx._argv_flag_value(argv, "--config-dir") == os.path.join(d, "claude")
        assert amdx._argv_flag_value(argv, "--runtime-dir") == os.path.join(d, "run")
        assert proxy_env.prepared == [(d, "reviewer")]
        fd = int(amdx._argv_flag_value(argv, "--mesh-key-fd"))
        assert fds == (fd,) and os.read(fd, 100).decode().strip().startswith("ge_read_")
        # the guard's socket probe fits even under a long Windows %LOCALAPPDATA% (107 bytes)
        assert len("C:\\Users\\christian.mustermann\\AppData\\Local\\a4sx\\attach\\p\\" + "0" * 16
                   + "\\run\\cc-socks\\4194304.sock") <= 107
    finally:
        for f in fds:
            os.close(f)


def test_an_old_proxy_is_refused_with_its_line(proxy_env, monkeypatch):
    proxy_env.caps.pop("claude_attach")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._cell_attach_proxy_argv(proxy_env.entry)
    assert str(e.value) == amdx.CELL_ATTACH_TEXT_PROXY_OLD.format(prog=amdx.PROG)


def test_start_proxy_spawns_detached_with_the_key_fd_and_closes_it_here(proxy_env, monkeypatch):
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    got = []
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda argv, stdin_bytes=None, log_path=None, handles=(), env=None:
                        got.append((argv, stdin_bytes, log_path, list(handles), env)) or 999)
    monkeypatch.setattr(amdx, "_cell_attach_wait_start", lambda iid, pid: None)   # it listens (its tests: below)
    assert amdx._cell_attach_start_proxy(proxy_env.entry) == {"pid": 999}
    argv, stdin_bytes, log, handles, env = got[0]
    assert stdin_bytes is None and log == os.path.join(amdx._cell_attach_proxy_dir(IID), "proxy.log")
    assert handles == [int(amdx._argv_flag_value(argv, "--mesh-key-fd"))]
    with pytest.raises(OSError):
        os.fstat(handles[0])   # closed in this process once the proxy has it
    assert "ANTHROPIC_API_KEY" not in env


def test_start_proxy_of_a_live_proxy_starts_nothing(proxy_env, monkeypatch):
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"pid": 31})
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda *a, **k: pytest.fail("spawned"))
    assert amdx._cell_attach_start_proxy(proxy_env.entry) == {"pid": 31}


def test_start_proxy_never_raises_and_logs_why(proxy_env, monkeypatch):
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    proxy_env.caps.pop("claude_attach")
    assert amdx._cell_attach_start_proxy(proxy_env.entry) is None
    log = pathlib.Path(amdx._cell_attach_proxy_dir(IID)) / "proxy.log"
    assert amdx.CELL_ATTACH_TEXT_PROXY_OLD.format(prog=amdx.PROG) in log.read_text()
    assert amdx._CELL_ATTACH_LAST["old"] is True
    assert amdx._cell_attach_start_proxy({"instance_id": "nope"}) is None


def test_attach_as_with_an_old_proxy_says_so(cca, capsys, proxy_env, monkeypatch):
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", _real_start)
    proxy_env.caps.pop("claude_attach")
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert doc["state"] == "attached" and amdx.CELL_ATTACH_TEXT_PROXY_OLD.format(prog=amdx.PROG) in doc["say"]


_real_start = amdx._cell_attach_start_proxy


# ---- mesh cell stop / the running rows ----------------------------------------------------------------------------
def _attached_proxy_argv(iid=IID):
    return ["/usr/bin/python3", "/home/u/a4sx/ipc_proxy.py", "run", "--agent", "reviewer", "--mesh", MESH,
            "--mesh-cell", iid, "--harness-kind", "claude-attach", "--attach-dir", "/home/u/.local/state/a4sx/attach"]


def test_running_cells_marks_an_attached_proxy(host, procs):  # noqa: F811
    _store_cell("reviewer", iid=IID)
    procs.proxy(argv=_attached_proxy_argv(), ppid=1)
    rows = amdx._mesh_running_cells(None)
    assert len(rows) == 1 and rows[0]["attached"] is True and rows[0]["why"] is None
    assert rows[0]["launcher_pid"] is None and rows[0]["proxy_pid"] == PROXY_PID


def test_running_cells_a_launch_row_is_not_attached(host, procs, monkeypatch):  # noqa: F811
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)   # the fixture's start times are Linux's
    _store_cell("reviewer", iid=IID)
    procs.proxy()
    procs.launch()
    rows = amdx._mesh_running_cells(None)
    assert rows[0]["attached"] is False and rows[0]["launcher_pid"] is not None


def test_mesh_cell_stop_signals_the_attached_proxy_itself(host, procs, capsys, monkeypatch):  # noqa: F811
    _store_cell("reviewer", iid=IID)
    procs.proxy(argv=_attached_proxy_argv(), ppid=1)
    monkeypatch.setattr(amdx, "_mesh_cell_in_agent_host", lambda c: None)
    rc = amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="reviewer", mesh=None, config=None))
    assert rc == 0 and procs.killed == [(PROXY_PID, signal.SIGTERM)]
    assert capsys.readouterr().out.strip() == amdx.CELL_ATTACH_TEXT_STOP_ATTACHED.format(name="reviewer",
                                                                                         prog=amdx.PROG)


def test_a_stopped_attached_cell_stays_stopped_until_cell_attach_starts_it(host, procs, capsys, monkeypatch):  # noqa: F811
    """Integration (smoke 12-17): `mesh cell stop` writes the stop mark before its signal, so the session's watch and
    hook (_cca_start_proxy) don't start the proxy again by themselves (its stop text: "until cell attach --as");
    the explicit start of `cell attach` / the poller (_cell_attach_start_proxy) removes the mark."""
    _store_cell("reviewer", iid=IID)
    procs.proxy(argv=_attached_proxy_argv(), ppid=1)
    monkeypatch.setattr(amdx, "_mesh_cell_in_agent_host", lambda c: None)
    marked = []
    real_signal = amdx._mesh_signal_one
    monkeypatch.setattr(amdx, "_mesh_signal_one", lambda *a: marked.append(amdx._cell_attach_stopped(IID))
                        or real_signal(*a))
    assert amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="reviewer", mesh=None, config=None)) == 0
    assert marked == [True] and amdx._cell_attach_stopped(IID)
    capsys.readouterr()
    started = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: started.append(e["instance_id"]) or {"pid": 1})
    amdx._cca_start_proxy(IID)            # the watch / the hook
    assert started == []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", _real_start)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"pid": 4242})   # it runs again: nothing spawned
    assert _real_start(next(c for c in amdx._mesh_cells_list()["cells"] if c["instance_id"] == IID)) == {"pid": 4242}
    assert not amdx._cell_attach_stopped(IID)
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: started.append(e["instance_id"]) or {"pid": 1})
    amdx._cca_start_proxy(IID)
    assert started == [IID]


def test_a_failed_stop_of_an_attached_cell_leaves_no_stop_mark(host, procs, monkeypatch):  # noqa: F811
    _store_cell("reviewer", iid=IID)
    procs.proxy(argv=_attached_proxy_argv(), ppid=1)
    monkeypatch.setattr(amdx, "_mesh_cell_in_agent_host", lambda c: None)
    monkeypatch.setattr(amdx, "_mesh_signal_one", lambda *a: "permission denied")
    with pytest.raises(SystemExit):
        amdx.cmd_mesh_cell_stop(types.SimpleNamespace(name="reviewer", mesh=None, config=None))
    assert not amdx._cell_attach_stopped(IID)


def test_mesh_cells_json_labels_an_attached_cell(host, procs, capsys, monkeypatch):  # noqa: F811
    _store_cell("reviewer", iid=IID)
    procs.proxy(argv=_attached_proxy_argv(), ppid=1)
    lst = amdx._mesh_cells_list()
    doc = amdx._mesh_cells_doc(lst, None, amdx._mesh_running_cells(None))
    loc = doc["cells"][0]["local"]
    assert loc["state"] == "running" and loc["attached"] is True
    assert loc["attached_text"] == amdx.CELL_ATTACH_TEXT_CELLS_ATTACHED


# ---- writes stay under HOME / the state home (rule for the test Mac) ----------------------------------------
_AUDIT = {"on": False, "paths": []}


def _audit(event, args):
    if not _AUDIT["on"]:
        return
    if event == "open" and args and isinstance(args[0], (str, bytes)):
        mode, flags = args[1], args[2] if len(args) > 2 else 0
        writes = (isinstance(mode, str) and any(c in mode for c in "wax+")) or (
            mode is None and isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
        if writes:
            _AUDIT["paths"].append(os.fsdecode(args[0]))
    elif event in ("os.mkdir", "os.rename", "os.replace", "os.remove", "os.chmod", "os.symlink", "os.link"):
        for a in args[:2]:
            if isinstance(a, (str, bytes)):
                _AUDIT["paths"].append(os.fsdecode(a))


sys.addaudithook(_audit)


def test_attach_and_the_poller_write_only_under_the_temp_home(cca, capsys, monkeypatch):
    _claim_server(cca.reg, (200, _approved()))
    _AUDIT["paths"] = []
    _AUDIT["on"] = True
    try:
        _attach(capsys, mesh=MESH)
        _poll(monkeypatch, cca.spawned[0].stdin)
        _attach(capsys)
    finally:
        _AUDIT["on"] = False
    home = str(cca.reg.home)
    outside = [p for p in _AUDIT["paths"] if not os.path.abspath(p).startswith(home + os.sep)
               and p != os.devnull and not p.endswith(".pyc")]
    assert _AUDIT["paths"] and outside == []


# ---- attach's own expired / claim-gone texts: never `launch`'s "Start again with `a4sx launch …`" ---
@pytest.mark.parametrize("answer,text", [
    ((200, {"status": "expired"}), amdx.CELL_ATTACH_TEXT_EXPIRED),
    ((404, {"error": {"code": "not_found", "message": "No such claim"}}), amdx.CELL_ATTACH_TEXT_CLAIM_GONE),
])
@pytest.mark.parametrize("as_json", [True, False])
def test_expired_and_gone_claims_use_attachs_own_texts(cca, capsys, monkeypatch, answer, text, as_json):
    _claim_server(cca.reg, answer)
    _attach(capsys, mesh=MESH)
    assert _poll(monkeypatch, cca.spawned[0].stdin) == 1
    rc, doc, out, err = _attach(capsys, json=as_json)
    want = text.format(prog=amdx.PROG)
    assert rc == 1
    if as_json:
        assert doc == {"v": 1, "state": "expired", "say": [want]}
    else:
        assert out == "" and err == f"{amdx.PROG}: {want}\n"
    assert "launch" not in (out + err)


def test_the_local_deadline_is_attachs_expired_text_too(cca, capsys, monkeypatch):
    _claim_server(cca.reg, (200, {"status": "pending"}))
    _attach(capsys, mesh=MESH)
    job = json.loads(cca.spawned[0].stdin)
    job["ttl"] = 1
    real, tick = amdx.time, iter(range(10 ** 6))

    class Clock:   # only amdx's clock jumps 100 s a read; everything else is the real time module
        def __getattr__(self, n):
            return getattr(real, n)

        def time(self):
            return real.time() + next(tick) * 100.0
    monkeypatch.setattr(amdx, "time", Clock())
    assert _poll(monkeypatch, json.dumps(job).encode()) == 1
    c = json.loads(next((_attach_dir(cca.reg) / "claims").glob("*.json")).read_text())
    assert c["state"] == "expired" and c["text"] == amdx.CELL_ATTACH_TEXT_EXPIRED.format(prog=amdx.PROG)


def test_launchs_own_claim_texts_are_unchanged():
    assert amdx.MESH_TEXT_CLAIM_EXPIRED == ("the claim expired before it was approved; nothing was stored. Start again "
                                           "with `{prog} launch {flag}`")
    assert amdx.MESH_TEXT_CLAIM_404 == ("the server no longer knows this claim; nothing was stored. Start again with "
                                       "`{prog} launch {flag}`")


_REAL_SPAWN = amdx._cca_spawn_detached   # read at import, before any fixture stubs it


# ---- integration review: the Day-0 watch only without a watch (B1/S2), a failing start (S1), no browser ----
@pytest.mark.parametrize("watching,plugin", [(True, "not_installed"), (False, "installed"), (None, "installed")])
def test_the_day0_watch_command_only_while_this_session_has_no_watch(cca, capsys, monkeypatch, watching, plugin):
    _store_cell("reviewer", iid=IID)
    cca.live[IID] = {"pid": ME, "port": 1, "token": "f" * 64, "instance_id": IID}
    monkeypatch.setattr(amdx, "_cc_plugin_status", lambda: plugin)
    asked = []

    def http(st, method, path, body=None, host=None, timeout=5.0, info=None):
        asked.append((method, path, host))
        if watching is None:
            raise OSError("refused")               # unknown: the command stays
        return 200, {"watching": watching, "mesh": "up"}   # a status without `mesh` isn't believed
    monkeypatch.setattr(amdx, "_cca_http", http)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    # "running" only when the live proxy answers (an unknown answer: "starting")
    assert rc == 0 and doc["state"] == "attached" and doc["proxy"] == ("starting" if watching is None else "running")
    if watching is not None:   # 0.59.188 (f): the mesh check asks first, without a host; then this session's watch
        assert ("GET", "/v1/status", HOST) in asked
    assert doc["say"] == [amdx.CELL_ATTACH_TEXT_DONE.format(cell="reviewer", mesh=doc["mesh_name"] or MESH)]
    if watching:   # N2: never a second, capped Monitor on top of a running watch
        assert "day0_watch_command" not in doc and doc["next"] == amdx.CCA_TEXT_NEXT_DONE
    else:   # no watch yet (or unknown): N1 with the command, whatever the plugin's state (S2)
        assert doc["day0_watch_command"] == amdx._cca_commands()["watch"]
        assert doc["next"] == amdx.CCA_TEXT_NEXT_WATCH.format(cmd=doc["day0_watch_command"])


def test_s1_a_proxy_that_ends_at_once_is_proxy_failed_with_its_log(proxy_env, monkeypatch):
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    real = _REAL_SPAWN
    code = "import sys; sys.stderr.write('ipc-proxy: boom; nothing was started\\n'); sys.exit(3)"
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda argv, stdin_bytes=None, log_path=None, handles=(),
                        env=None: real([sys.executable, "-I", "-c", code], log_path=log_path))
    t0 = time.monotonic()
    assert amdx._cell_attach_start_proxy(proxy_env.entry) is None
    assert time.monotonic() - t0 < amdx.CELL_ATTACH_START_WAIT_S + 1
    log = os.path.join(amdx._cell_attach_proxy_dir(IID), "proxy.log")
    assert amdx._CELL_ATTACH_LAST == {"why": "ipc-proxy: boom; nothing was started", "log": log}


def test_s1_attach_says_proxy_failed_when_the_proxy_ends_at_once(cca, capsys, proxy_env, monkeypatch):
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", _real_start)
    real = _REAL_SPAWN
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda argv, stdin_bytes=None, log_path=None, handles=(),
                        env=None: real([sys.executable, "-I", "-c", "import sys; sys.exit(4)"], log_path=log_path))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    log = os.path.join(amdx._cell_attach_proxy_dir(IID), "proxy.log")
    assert doc["proxy"] == "starting"
    assert amdx.CELL_ATTACH_TEXT_PROXY_FAILED.format(cell="reviewer", why="exit code 4", log=log) in doc["say"]


def test_s1_a_proxy_that_listens_is_running_before_the_wait_ends(proxy_env, monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: ({"pid": 999} if len(calls) > 2 else None)
                        if calls.append(1) is None else None)
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda *a, **k: ME)
    t0 = time.monotonic()
    assert amdx._cell_attach_start_proxy(proxy_env.entry) == {"pid": ME}
    assert time.monotonic() - t0 < 2.0


def test_attach_never_starts_any_program_that_could_open_a_browser(cca, capsys, monkeypatch):
    import subprocess
    ran = []
    real_popen = subprocess.Popen

    def popen(*a, **k):
        # a Mac has no /proc: _proc_facts reads a process through `ps`, by its full path, and that opens nothing
        if amdx.pf_mac() and a and isinstance(a[0], list) and a[0][:2] == ["/bin/ps", "-o"]:
            return real_popen(*a, **k)
        ran.append(("Popen", a))
        pytest.fail("Popen")
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(os, "system", lambda *a: ran.append(("system", a)) or pytest.fail("system"))
    monkeypatch.setattr(os, "startfile", lambda *a, **k: ran.append(("startfile", a)), raising=False)
    _claim_server(cca.reg, (200, {"status": "pending"}))
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser" and ran == [] and cca.reg.opened == []
    import inspect
    for fn in (amdx.cmd_cell_attach, amdx._cell_attach_run, amdx._cell_attach_claim, amdx._cell_attach_pending,
               amdx._cell_attach_emit, amdx._cell_attach_poll_main):
        src = inspect.getsource(fn)
        assert not any(w in src for w in ("webbrowser", "xdg-open", "startfile", "os.system", "_open_browser"))


def test_snew1_attach_as_keeps_the_sessions_claude_code_kind_in_its_binding(cca, capsys):
    rec = cca.reg.home / "claude-cfg" / "sessions"
    rec.mkdir(parents=True, exist_ok=True)
    (rec / f"{ME}.json").write_text(json.dumps({"pid": ME, "sessionId": "x", "procStart": ME_START,
                                                "entrypoint": "claude-desktop", "kind": "interactive"}))
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    b = json.loads((_attach_dir(cca.reg) / "bindings.json").read_text())["sessions"][doc["session_id"]]
    assert rc == 0 and (b["cc_entrypoint"], b["cc_kind"]) == ("claude-desktop", "interactive")


def test_snew1_the_poller_keeps_the_sessions_claude_code_kind_too(cca, capsys, monkeypatch):
    rec = cca.reg.home / "claude-cfg" / "sessions"
    rec.mkdir(parents=True, exist_ok=True)
    (rec / f"{ME}.json").write_text(json.dumps({"pid": ME, "sessionId": "x", "procStart": ME_START,
                                                "entrypoint": "claude-desktop", "kind": "interactive"}))
    got = []
    monkeypatch.setattr(amdx, "_cca_bind", lambda sid, entry, cwd, host=None: got.append(host) or {})
    monkeypatch.setattr(amdx, "_mesh_claim_wait", lambda base, claim, flag: {"token": "t"})
    monkeypatch.setattr(amdx, "_cell_attach_store", lambda base, reply, current: {"name": "reviewer", "instance_id": IID,
                                                                                 "mesh_id": MESH, "mesh_name": "r"})
    job = {"claim_id": CLM, "poll_secret": SECRET, "ttl": 600, "base": cca.reg.base, "want_mesh": MESH,
           "session_id": "s-1", "host_pid": ME, "proc_start": ME_START, "cwd": "/w"}
    amdx._cell_attach_claim_status_write("s-1", {"state": "approve_in_browser", "verification_url": f"http://x/#{CLM}"})
    assert _poll(monkeypatch, json.dumps(job).encode()) == 0
    assert got == [(ME, ME_START)]


def test_the_attached_proxy_runs_the_private_verified_copy_even_when_the_sibling_isnt_private(host, monkeypatch):  # noqa: F811
    """Amdx.py with ipc_proxy.py next to it in a person's folder (the right
    sha, but not private) gave "… no longer matches the verified ipc_proxy.py; refusing to run it". Attach runs
    launch's private copy (_ipc_proxy_path) in <state>/a4sx/bin, never the sibling (_deploy_proxy_file)."""
    sibling = os.path.realpath(os.path.join(os.path.dirname(amdx.__file__), amdx.IPC_PROXY_FILE))
    real_ok = amdx._ipc_private_file_ok
    monkeypatch.setattr(amdx, "_ipc_private_file_ok",
                        lambda p, *a, **k: False if os.path.realpath(p) == sibling else real_ok(p, *a, **k))
    monkeypatch.setattr(amdx, "_deploy_proxy_prepare", lambda d, name, p=None: {})   # pytest's long tmp: sockets
    _store_cell("reviewer", iid=IID)
    entry = next(c for c in amdx._mesh_cells_list()["cells"] if c["instance_id"] == IID)
    argv, fds = amdx._cell_attach_proxy_argv(entry)
    try:
        want = os.path.join(amdx._state_home(), "a4sx", "bin", f"ipc_proxy-{amdx.IPC_PROXY_SHA[:16]}.py")
        assert argv[1] == want and os.path.realpath(argv[1]) != sibling
        assert amdx._sha256_file(argv[1]) == amdx.IPC_PROXY_SHA
        assert argv[2] == "run" and amdx._argv_flag_value(argv, "--harness-kind") == "claude-attach"
        assert "--harness-pid" not in argv and amdx._argv_flag_value(argv, "--mesh-cell") == IID
        assert amdx._argv_flag_value(argv, "--attach-dir") == amdx._cca_dir()
    finally:
        for f in fds:
            os.close(f)
