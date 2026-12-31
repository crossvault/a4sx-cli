"""CLI 0.30.1: the stranger-test findings (#1954) in the installer (#1998) and on cell machines (#1999).

#1998, install.sh:
- A4SX_BASE (else AGENT_MDX_BASE) is read exactly as the CLI reads it: a bare host or a URL, scheme,
  path and slashes dropped, https (plain http only for this machine);
- a failed download says which URL failed, why, the fix and the consequence, never curl's bare `curl: (22) … 401`;
- missing curl / python3 is named with the install line for Debian/Ubuntu, macOS and Windows.

#1999, the CLI on a machine that only holds cell keys:
- `mesh peers <mesh name>` (and `--json`, and `mesh allow X NAME@MESH`) resolve the name from the stored cell keys;
- the "Later starts" line keeps --mesh-reduced-isolation when the start had it;
- no `push --latest` hint on a cell launch;
- mesh commands that need the sign-in say so in mesh words, not the upload ones;
- `mesh peers` suggests no `mesh allow` when the mesh is Open, and otherwise a command that works: <cell>@<mesh> for
  registry-vouched sessions, <ins_ id>@<mesh> for ones known only from peer records (#2006 review M1);
- Claude Code's first run: finish its setup (text style, sign-in), then /login if it asks.
"""
from __future__ import annotations

import http.server
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time
import types

import pytest
from tests._netguard import guarded_env

from tests.test_cli_mesh_registry import MESH, OTHER, amdx, host, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _launch, _launch_ns, _redeem_ok, _store_cell, launcher  # noqa: F401
from tests.test_cli_mesh_0121 import CAROL_AID, CAROL_INS, allow, flows, owner  # noqa: F401
from tests.test_cli_cell_launch_profile import _cell_ns, _mint_route, _reply, run  # noqa: F401
from tests.test_cli_local_login_cells import local, plain  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = ROOT / "cli" / "amdx.py"


@pytest.fixture(autouse=True)
def _no_harness(monkeypatch):
    """These texts depend on whether a harness runs (the test runner may itself run inside one)."""
    for k in amdx.MESH_HARNESS_ENV + (amdx.MESH_SESSION_ENV,):
        monkeypatch.delenv(k, raising=False)


def test_the_cli_version_is_the_hotfix():
    assert amdx.__version__ == "1.1.2"


# =====================================================================================================================
# #1998 the installer
# =====================================================================================================================


def test_the_cli_reads_a_bracketed_loopback_alone_as_this_machine():
    """#2006 review N1: `[::1]` without a port came out as https."""
    assert amdx._scheme_for("[::1]") == "http" and amdx._scheme_for("[::1]:8443") == "http"
    assert amdx._scheme_for("[2001:db8::1]") == "https" and amdx._scheme_for("[2001:db8::1]:8443") == "https"
    assert amdx._norm_base("") == amdx.DEFAULT_BASE and amdx._norm_base("   ") == amdx.DEFAULT_BASE


# =====================================================================================================================
# #1999 item 1: a mesh name from the stored cell keys
# =====================================================================================================================
@pytest.fixture
def cell_host(owner, monkeypatch):
    """A machine that only runs cells: signed out, no pinned key, one stored cell key of «review-ring»."""
    monkeypatch.delenv("A4SX_SESSION")
    assert not amdx._have_token()
    _store_cell()
    return owner


def _view(agent, rows, mesh=MESH, **extra):
    d = pathlib.Path(amdx._mesh_key_root(), agent, "mesh", mesh)
    d.mkdir(parents=True, exist_ok=True)
    for p in (pathlib.Path(amdx._mesh_key_root()), d.parent.parent, d.parent, d):
        p.chmod(0o700)
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (d / "peers.json").write_text(json.dumps({"v": 1, "mesh_id": mesh, "instance_id": IID, "at": at, "peers": rows,
                                              **extra}))


CAROL = {"instance_id": CAROL_INS, "aid": CAROL_AID, "name": "carol", "path": "relay"}


def test_a_mesh_name_resolves_from_a_stored_cell_key(cell_host):
    assert amdx._mesh_pinned_keys() == []
    assert amdx._mesh_ref_to_id(ns(), "review-ring") == MESH
    assert amdx._mesh_ref_to_id(ns(), MESH) == MESH


def test_an_unknown_name_says_where_the_ids_are(cell_host):
    with pytest.raises(SystemExit) as e:
        amdx._mesh_ref_to_id(ns(), "stranger-run1")
    assert str(e.value.code) == (
        "a4sx: no mesh named 'stranger-run1' among the meshes this host holds a key for (pinned keys and cell keys), "
        "so nothing was looked up. Use the mesh id (msh_…): `a4sx mesh cells` and `a4sx mesh unpair --list` show the "
        "stored ones")


def test_two_stored_meshes_of_one_name_are_refused_with_both_ids(cell_host):
    _store_cell(name="laptop", mesh=OTHER, iid="ins_" + "8" * 32)    # another mesh, also named «review-ring»
    with pytest.raises(SystemExit) as e:
        amdx._mesh_ref_to_id(ns(), "review-ring")
    assert str(e.value.code) == (
        "a4sx: several meshes this host holds a key for are named 'review-ring', so the name can't pick one and nothing "
        f"was looked up. Use the mesh id instead: {MESH}, {OTHER}")


def test_a_cell_key_and_a_pinned_key_of_the_same_mesh_are_one_mesh(cell_host):
    from tests.test_cli_mesh_registry import _store_pinned
    _store_pinned()
    assert amdx._mesh_ref_to_id(ns(), "review-ring") == MESH


def test_mesh_peers_by_name_on_a_cell_machine(cell_host, capsys):
    _view("reviewer", [CAROL], traffic="closed")
    assert amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None)) == 0
    out = out_of(capsys)
    assert CAROL_INS in out and "carol" in out and "via a4sx relay" in out


def test_mesh_peers_json_by_name_on_a_cell_machine(cell_host, capsys):
    _view("reviewer", [CAROL])
    assert amdx._mesh_peers_json(ns(mesh="review-ring", json=True)) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["mesh_id"] == MESH and [p["instance_id"] for p in doc["peers"]] == [CAROL_INS]


def test_mesh_allow_name_at_mesh_name_on_a_cell_machine(cell_host):
    _view("reviewer", [CAROL])
    # signed out a peer record's name never vouches for its owner (#1702 B2), so the exact id, at the mesh's name
    assert amdx.cmd_mesh_allow(allow("bob", f"{CAROL_INS}@review-ring")) == 0
    assert [f["to_aid"] for f in flows()] == [CAROL_AID]


# =====================================================================================================================
# #1999 item 5: `mesh peers` and the `mesh allow` hint
# =====================================================================================================================
def _source_line(out: str) -> str:
    return next(line for line in out.splitlines() if line.startswith("  (from "))


def test_an_open_mesh_suggests_no_rule(cell_host, capsys):
    _view("reviewer", [CAROL], traffic="open")
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    line = _source_line(out_of(capsys))
    assert line.endswith("; the mesh is Open, so these cells may already message each other: no rule needed)")
    assert "mesh allow" not in line and "ins_ id" not in line


def _follow(line: str, **fill) -> int:
    """Run the `mesh allow` command the hint printed, with its placeholders filled in (#2006 review M1)."""
    import re
    cmd = re.search(r"`(a4sx mesh allow [^`]+)`", line).group(1)
    for k, v in {"<your agent>": "bob", **fill}.items():
        cmd = cmd.replace(k, v)
    assert "<" not in cmd, cmd
    _prog, _mesh, _allow, mine, theirs = cmd.split()
    return amdx.cmd_mesh_allow(allow(mine, theirs))


@pytest.mark.parametrize("extra", [{"traffic": "closed"}, {"traffic": "own"}])
def test_a_peer_known_only_from_peer_records_is_named_by_its_id_and_the_hint_works(cell_host, capsys, extra):
    _view("reviewer", [CAROL], **extra)
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    line = _source_line(out_of(capsys))
    assert line.endswith("; to let your agent message one of them, allow it: "
                         "`a4sx mesh allow <your agent> <ins_ id>@review-ring`)")
    assert _follow(line, **{"<ins_ id>": CAROL_INS}) == 0       # not refused by #1702 B2
    assert [f["to_aid"] for f in flows()] == [CAROL_AID]


def test_the_name_from_peer_records_is_what_the_hint_avoids(cell_host, capsys):
    """Why M1 matters: the `<cell>` form is refused for a session the registry doesn't vouch for."""
    _view("reviewer", [CAROL], traffic="closed")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_allow(allow("bob", "carol@review-ring"))
    assert "owner unverified" in str(e.value.code)


def test_registry_vouched_sessions_are_named_as_cells_and_the_hint_works(cell_host, capsys):
    from tests.test_cli_mesh_0121 import ALICE_AID, ALICE_INS, member, members_reply
    from tests.test_cli_mesh_registry import _store_pinned
    _store_pinned()                                              # your own sessions, through the registry
    cell_host.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    line = _source_line(out_of(capsys))
    assert line.endswith("`a4sx mesh allow <your agent> <cell>@review-ring`)")
    assert _follow(line, **{"<cell>": "alice"}) == 0
    assert [f["to_aid"] for f in flows()] == [ALICE_AID]


def test_registry_rows_plus_peer_record_rows_name_the_id(cell_host, capsys):
    from tests.test_cli_mesh_0121 import ALICE_AID, ALICE_INS, member, members_reply
    from tests.test_cli_mesh_registry import _store_pinned
    _store_pinned()
    cell_host.on("GET", rf"/meshes/{MESH}/members\?.*", members_reply([member("me", (ALICE_INS, ALICE_AID, "alice"))]))
    _view("reviewer", [CAROL], traffic="closed")
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    assert _source_line(out_of(capsys)).endswith("`a4sx mesh allow <your agent> <ins_ id>@review-ring`)")


def test_two_views_that_disagree_on_the_policy_keep_the_hint(cell_host, capsys):
    _view("reviewer", [CAROL], traffic="open")
    _view("laptop", [CAROL], traffic="closed")
    amdx.cmd_mesh_peers(ns(mesh=MESH, island=None, registry=None))
    assert _source_line(out_of(capsys)).endswith(f"`a4sx mesh allow <your agent> <ins_ id>@{MESH}`)")


def test_own_cells_policy_covers_only_your_own_rows(cell_host, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_view_policy", lambda mid: "own")
    assert amdx._mesh_peers_allow_hint("review-ring", MESH, [{"mine": True}]) == amdx.MESH_TEXT_PEERS_COVERED["own"]
    assert "mesh allow" in amdx._mesh_peers_allow_hint("review-ring", MESH, [{"mine": True}, {"mine": None}])


def test_inside_a_cell_the_hint_says_where_to_run_it(cell_host, capsys, monkeypatch):
    monkeypatch.setenv("A4SX_HARNESS", "1")
    _view("reviewer", [CAROL], traffic="closed")
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    assert _source_line(out_of(capsys)).endswith(
        "`a4sx mesh allow <your agent> <ins_ id>@review-ring` (in a normal terminal, outside any cell))")


# =====================================================================================================================
# #1999 item 4: the not-signed-in text of mesh commands
# =====================================================================================================================
def test_a_mesh_command_without_a_sign_in_says_so_in_mesh_words(cell_host):
    with pytest.raises(SystemExit) as e:
        amdx._mesh_session()
    assert str(e.value.code) == (
        "a4sx: this mesh command needs your a4sx sign-in, and this host has none, so nothing was sent. Run `a4sx login` "
        "in a normal terminal, outside any cell, then run the command again. (`a4sx mesh peers <mesh>` works without a "
        "sign-in.)")
    assert "upload" not in str(e.value.code)


def test_mesh_policy_explain_by_name_without_a_sign_in(cell_host):
    with pytest.raises(SystemExit) as e:
        amdx._mesh_resolve_id(ns(), "review-ring")
    assert "this mesh command needs your a4sx sign-in" in str(e.value.code)


def test_other_commands_keep_their_not_logged_in_text(cell_host):
    with pytest.raises(SystemExit) as e:
        amdx._load_session()
    assert str(e.value.code).startswith("not logged in — provide your session token")


# =====================================================================================================================
# #1999 item 2: the "Later starts" line keeps --mesh-reduced-isolation
# =====================================================================================================================
def _redeem(launcher, monkeypatch, tmp_path, **kw):
    import io
    from tests.test_cli_mesh_cell_first import CARD, CODE, REDEEM
    launcher.on("POST", REDEEM, _redeem_ok())
    launcher.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert str(_launch(_launch_ns(tmp_path, cell="-", **kw))) == "stop-at-ipc-preflight"


def test_the_later_starts_line_keeps_the_reduced_isolation_flag(launcher, monkeypatch, tmp_path, capsys):
    _redeem(launcher, monkeypatch, tmp_path)
    assert "Later starts on this host: a4sx launch --cell reviewer --mesh-reduced-isolation\n" in out_of(capsys)


def test_the_later_starts_line_has_no_flag_when_the_start_had_none(launcher, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)              # tier (a): the flag isn't needed here
    _redeem(launcher, monkeypatch, tmp_path, mesh_reduced_isolation=False)
    out = out_of(capsys)
    assert "Later starts on this host: a4sx launch --cell reviewer\n" in out and "--mesh-reduced-isolation" not in out


# =====================================================================================================================
# #1999 item 3: no `push --latest` hint on a cell launch
# =====================================================================================================================
def _record_hints(monkeypatch) -> list:
    got: list = []
    monkeypatch.setattr(amdx, "_hint", lambda text: got.append(text))
    return got


def test_a_cell_launch_through_the_router_has_no_push_hint(run, tmp_path, monkeypatch):
    hints = _record_hints(monkeypatch)
    _store_cell()
    _mint_route(run, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, run)) == 0
    assert not [h for h in hints if "push --latest" in h]


def test_a_cell_launch_on_the_own_sign_in_has_no_push_hint(local, tmp_path, monkeypatch):
    hints = _record_hints(monkeypatch)
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    _store_cell()
    _mint_route(local, (402, {"error": {"code": "router_needs_paid_workspace", "message": "paid workspace"}}))
    assert amdx.cmd_launch(_cell_ns(tmp_path, local, mesh_reduced_isolation=False)) == 0
    assert not [h for h in hints if "push --latest" in h]


def test_a_plain_launch_keeps_the_push_hint(plain, monkeypatch):
    hints = _record_hints(monkeypatch)
    amdx.cmd_launch(plain.ns())
    assert [h for h in hints if h.startswith("when you're done, save it back with `a4sx push --latest`")]


# =====================================================================================================================
# #1999 item 6: Claude Code's first run
# =====================================================================================================================
@pytest.fixture
def no_login(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "_claude_login_state", lambda claude, env: False)
    monkeypatch.setattr(amdx, "_claude_console_key", lambda: False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    (tmp_path / "home").mkdir()
    ovl = tmp_path / "ovl"
    ovl.mkdir()
    return {"CLAUDE_CONFIG_DIR": str(ovl), amdx.CLAUDE_SECURESTORAGE_ENV: str(tmp_path / "real")}


def test_where_claude_code_never_ran_the_session_says_finish_its_setup_first(no_login, capsys):
    assert amdx._local_login_overlay_check("claude", no_login) is None
    err = capsys.readouterr().err
    assert err.strip() == (
        "a4sx: Claude Code hasn't been set up on this host yet, so the session opens with Claude Code's first-run "
        "setup: finish it (it asks for a text style, then for a sign-in), then type /login if it asks. Claude Code "
        f"saves that sign-in in {amdx._tilde(no_login[amdx.CLAUDE_SECURESTORAGE_ENV] + '/.credentials.json')}, as a "
        "plain `claude` would, and the next start of this session uses it.")


@pytest.mark.parametrize("where", ["overlay", "user"])
def test_where_claude_code_was_set_up_it_says_run_login(no_login, capsys, tmp_path, where):
    path = (pathlib.Path(no_login["CLAUDE_CONFIG_DIR"]) if where == "overlay" else tmp_path / "home") / ".claude.json"
    path.write_text(json.dumps({"hasCompletedOnboarding": True, "theme": "dark"}))
    assert amdx._local_login_overlay_check("claude", no_login) is None
    assert "run /login in it." in capsys.readouterr().err


def test_an_unfinished_or_broken_claude_json_counts_as_a_first_run(no_login, tmp_path):
    (tmp_path / "home" / ".claude.json").write_text(json.dumps({"hasCompletedOnboarding": False}))
    (pathlib.Path(no_login["CLAUDE_CONFIG_DIR"]) / ".claude.json").write_text("{not json")
    assert amdx._claude_first_run(no_login) is True


# =====================================================================================================================
# #2003 review: the `--cell -` prompt takes a pasted code (bracketed-paste markers, leading blank lines)
# =====================================================================================================================
def _code():
    from tests.test_cli_mesh_cell_first import CODE
    return CODE


class _WinConsole:
    """stdin as Windows' getpass sees it: a console (isatty), read key by key by getpass (msvcrt.getwch), so a paste
    loses nothing between prompts. No fileno: the POSIX reader isn't used for it."""
    def isatty(self):
        return True


@pytest.fixture
def win_console(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _WinConsole())
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_drain_tty_input", lambda: None)
    return monkeypatch


@pytest.mark.parametrize("pasted", ["\x1b[200~{c}\x1b[201~", "\x1b[200~{c}\x1b[201~\n", "[200~{c}[201~", "  {c}  "])
def test_a_pasted_code_with_bracketed_paste_markers_is_accepted(win_console, pasted):
    win_console.setattr(amdx.getpass, "getpass", lambda prompt: pasted.format(c=_code()))
    assert amdx._mesh_read_cell_code("-") == _code()


def test_on_windows_the_prompt_reads_past_the_blank_lines_of_a_paste(win_console):
    lines = iter(["", "\x1b[200~", "  ", _code() + "\x1b[201~"])
    asked = []
    win_console.setattr(amdx.getpass, "getpass", lambda prompt: asked.append(prompt) or next(lines))
    assert amdx._mesh_read_cell_code("-") == _code()
    assert len(asked) == 4


def test_leading_blank_lines_of_a_piped_code_are_skipped(monkeypatch):
    import io
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n\n\x1b[200~" + _code() + "\x1b[201~\n"))
    assert amdx._mesh_read_cell_code("-") == _code()


def test_only_blank_lines_are_still_refused_and_the_prompt_stops_asking(win_console):
    asked = []
    win_console.setattr(amdx.getpass, "getpass", lambda prompt: asked.append(prompt) or "")
    with pytest.raises(SystemExit) as e:
        amdx._mesh_read_cell_code("-")
    assert "isn't a cell code" in str(e.value.code) and len(asked) == amdx.MESH_CELL_CODE_READS


def test_a_code_that_is_not_one_stays_refused_after_the_markers_go(win_console):
    win_console.setattr(amdx.getpass, "getpass", lambda prompt: "\x1b[200~a4sx_mcc_short\x1b[201~")
    with pytest.raises(SystemExit) as e:
        amdx._mesh_read_cell_code("-")
    assert "isn't a cell code" in str(e.value.code) and "a4sx_mcc_short" not in str(e.value.code)


def test_after_the_prompt_the_rest_of_the_paste_is_drained_on_a_terminal(win_console):
    drained = []
    win_console.setattr(amdx, "_drain_tty_input", lambda: drained.append(1))
    win_console.setattr(amdx.getpass, "getpass", lambda prompt: _code())
    amdx._mesh_read_cell_code("-")
    assert drained == [1]


def test_the_windows_drain_reads_the_waiting_keys(monkeypatch):
    import types as _types
    waiting = list("\n")
    fake = _types.SimpleNamespace(kbhit=lambda: bool(waiting), getwch=lambda: waiting.pop(0))
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    amdx._drain_tty_input()
    assert waiting == []


class _Fd0:
    def isatty(self):
        return True

    def fileno(self):
        return 0


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX termios")
def test_the_posix_drain_flushes_the_terminal_input(monkeypatch):
    import termios
    got = []
    monkeypatch.setattr(sys, "stdin", _Fd0())
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(termios, "tcflush", lambda fd, how: got.append((fd, how)))
    amdx._drain_tty_input()
    assert got == [(0, termios.TCIFLUSH)]


# ---- #2006 review L1: a real POSIX terminal (a pty), where getpass would drop the rest of one paste ----------------
_PTY_CHILD = r"""
import importlib.util, os, selectors, sys, termios
spec = importlib.util.spec_from_file_location("amdx_pty", sys.argv[1])
amdx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(amdx)
rc = 0
try:
    out = "GOT:" + amdx._mesh_read_cell_code("-")
except SystemExit as e:
    out = "EXIT:" + str(e.code).strip()
    rc = e.code if isinstance(e.code, int) else 0
with selectors.PollSelector() as sel:   # poll, not select(): select refuses fds >= 1024 (poll also takes any fd kind, as select does)
    sel.register(0, selectors.EVENT_READ)
    r = sel.select(0.5)
left = os.read(0, 4096) if r else b""
echo = bool(termios.tcgetattr(0)[3] & termios.ECHO)
sys.stdout.write(out + " LEFT:" + str(len(left)) + " ECHO:" + str(echo) + "\n")
sys.stdout.flush()
sys.exit(rc)
"""


def _on_pty(paste: bytes, early: bool = False, timeout: float = 30) -> str:
    """Run _mesh_read_cell_code("-") in a child whose stdin, stdout and stderr are a real pty, paste `paste` in ONE
    write once the prompt shows (`early`: right away, before the prompt), and return all the child wrote to the
    terminal."""
    return _pty_session(paste=paste, early=early, timeout=timeout)[0]


def _on_pty_signal(signum: int) -> tuple[str, bool, int]:
    """(output, echo on afterwards, exit status) of a child sent `signum` while its prompt waits."""
    return _pty_session(signum=signum, timeout=20)


def _pty_session(paste: bytes = b"", early: bool = False, signum: int | None = None, timeout: float = 30):
    import pty
    import selectors
    import termios
    master, slave = pty.openpty()
    child = subprocess.Popen([sys.executable, "-c", _PTY_CHILD, str(CLI_FILE)], stdin=slave, stdout=slave,
                             stderr=slave, start_new_session=True, close_fds=True)
    out, deadline, sent = b"", time.time() + timeout, False
    if early and paste:
        os.write(master, paste)
        sent = True
    try:
        while time.time() < deadline:
            if not sent and b"not shown): " in out:
                if signum is not None:
                    time.sleep(0.2)   # the prompt is written just after echo goes off; let the read start
                    child.send_signal(signum)
                else:
                    os.write(master, paste)
                sent = True
            with selectors.PollSelector() as sel:   # not select(): a long xdist worker's pty fd can be >= 1024
                sel.register(master, selectors.EVENT_READ)
                r = sel.select(0.2)
            if not r:
                if child.poll() is not None and sent:
                    break
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:   # EIO: the child closed the terminal
                break
            if not chunk:
                break
            out += chunk
            if b" ECHO:" in out and out.endswith(b"\n"):
                break
        rc = child.wait(timeout=10) if child.poll() is not None or signum is not None else None
        echo = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)
        os.close(slave)
        os.close(master)
    return out.decode("utf-8", "replace"), echo, rc


needs_pty = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="a Linux pty")


@needs_pty
@pytest.mark.parametrize("paste", [b"\r{c}\r", b"\x1b[200~\r{c}\x1b[201~\r", b"\r\r  {c}  \r"])
def test_on_a_real_terminal_one_paste_with_leading_blank_lines_is_read(paste):
    out = _on_pty(paste.replace(b"{c}", _code().encode()))
    assert f"GOT:{_code()} LEFT:0 ECHO:True" in out, out
    assert out.count("not shown): ") == 1                       # one prompt: the blank lines didn't re-ask
    assert _code() not in out.split("GOT:")[0]                  # never echoed


@needs_pty
def test_on_a_real_terminal_the_rest_of_a_paste_never_reaches_the_session(tmp_path):
    out = _on_pty(_code().encode() + b"\r\r")                   # a pasted trailing newline: a stray Enter
    assert f"GOT:{_code()} LEFT:0 ECHO:True" in out, out


@needs_pty
def test_on_a_real_terminal_ctrl_d_cancels_and_restores_the_echo():
    out = _on_pty(b"\x04")
    assert "EXIT:cancelled; nothing was sent LEFT:0 ECHO:True" in out, out


@pytest.fixture
def high_fds():
    """Fill the fd numbers below 1100, so what opens next is numbered 1024 and up (as test_ipc_proxy_many_fds_2166,
    kept local: importing that module would skip this whole file wherever `resource` is missing)."""
    resource = pytest.importorskip("resource")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 1400
    if hard != resource.RLIM_INFINITY and hard < want:
        pytest.skip("the hard fd limit is too low to test fds above 1024")
    if soft != resource.RLIM_INFINITY and soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    held = []
    try:
        while True:
            try:
                r, w = os.pipe()
            except OSError:
                pytest.skip("couldn't open enough fds here")
            held += [r, w]
            if w >= 1100:
                break
        yield
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@needs_pty
def test_the_pty_harness_works_when_the_worker_holds_fds_above_1024(high_fds, monkeypatch):
    """A long xdist worker can hold fds >= 1024 by now; select() refused the pty master there (#2397 suite)."""
    import pty
    seen = []
    real = pty.openpty

    def openpty():
        pair = real()
        seen.append(pair[0])
        return pair
    monkeypatch.setattr(pty, "openpty", openpty)
    out = _on_pty(_code().encode() + b"\r")
    assert seen and seen[0] >= 1024, seen                       # the master _pty_session waited on
    assert f"GOT:{_code()} LEFT:0 ECHO:True" in out, out


# =====================================================================================================================
# #2006 second review
# =====================================================================================================================
from tests.test_cli_0192_cell_messages import APEX, updater  # noqa: E402,F401


BAD_SAVED = [("user:pw@staging.example.com", "has '@' in its host part (a user name or password before the host), "
              "which a4sx no longer takes, so nothing was sent."),
             ("https://", "names no host, so nothing was sent.")]


@pytest.mark.parametrize("saved,problem", BAD_SAVED)
def test_a_saved_server_address_it_cant_use_names_its_file_and_the_fix(updater, saved, problem):
    """Item 1: an older CLI could save `base` with `@` (`login --base user@host`); that must not brick the CLI blindly."""
    amdx._save_lib({"base": saved})
    lib = amdx._tilde(amdx.LIB_FILE)
    want = (f'a4sx: the server address saved in {lib} (its "base") {problem} To fix it, sign in again with the host '
            "alone: `a4sx login --base <host>` (it saves the host), or edit that \"base\" line to a host like "
            "session-exchange.com.")
    for read in (amdx._load_lib, amdx._signin_base):
        with pytest.raises(SystemExit) as e:
            read()
        assert str(e.value.code) == want and "pw" not in str(e.value.code)


def test_a_saved_key_sidecar_address_names_the_sidecar(tmp_path, monkeypatch):
    key = tmp_path / "m.key"
    monkeypatch.setattr(amdx, "_mesh_key_meta", lambda path: {"base": "tok@staging.example.com"})
    with pytest.raises(SystemExit) as e:
        amdx._mesh_key_base(str(key))
    assert str(e.value.code) == (
        f"a4sx: the server address saved in {amdx._tilde(str(tmp_path / 'm.json'))} (its \"base\") has '@' in its host "
        "part (a user name or password before the host), which a4sx no longer takes, so nothing was sent. To fix it, "
        "edit that \"base\" line to the host alone, like session-exchange.com.")


@pytest.mark.parametrize("saved,_problem", BAD_SAVED)
def test_update_keeps_working_with_a_bad_saved_address(updater, capsys, saved, _problem):
    amdx._save_lib({"base": saved})
    assert amdx.cmd_update(types.SimpleNamespace(base=None)) == 0
    assert {h for h, *_ in updater.calls} == {APEX}
    assert updater.cli.read_bytes() == updater.body


@pytest.mark.parametrize("src,value,problem", [
    ("A4SX_BASE", "user:pw@staging.example.com", "has '@' in its host part (a user name or password before the host)"),
    ("A4SX_BASE", "https://", "names no host"),
    ("--base", "tok@staging.example.com", "has '@' in its host part (a user name or password before the host)")])
def test_update_refuses_an_explicit_address_it_cant_use_and_never_switches_servers(updater, capsys, monkeypatch, src,
                                                                                   value, problem):
    """rule: an explicit --base / A4SX_BASE may be a self-hosted server, so `update` never falls back to
    session-exchange.com on its own, not even with a note."""
    if src == "--base":
        a = types.SimpleNamespace(base=value)
        how, unset = "`a4sx update --base <host>`", "run `a4sx update` without --base"
    else:
        monkeypatch.setenv(src, value)
        a = types.SimpleNamespace(base=None)
        how, unset = f"`export {src}=<host>`", f"run `env -u {src} a4sx update`"
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(a)
    assert str(e.value.code) == (
        f"update failed: {src} {problem}, so a4sx can't download from it, and it doesn't switch to another server on "
        f"its own. Nothing was downloaded. To fix it, give the host alone ({how}), or {unset} to update from "
        "session-exchange.com.")
    assert updater.calls == []                                   # nothing was downloaded, from anywhere
    assert updater.cli.read_bytes() == b'__version__ = "0.0.1"\n'
    assert "pw" not in str(e.value.code) and "tok@" not in str(e.value.code)


def test_login_base_repairs_a_bad_saved_address(updater, monkeypatch):
    amdx._save_lib({"base": "user:pw@staging.example.com"})
    monkeypatch.setattr(amdx, "_http", lambda method, host, path, token=None, **k: (200, {"user_id": "u"}))
    monkeypatch.setattr(amdx, "_save_session", lambda s: None)
    assert amdx.cmd_login(types.SimpleNamespace(base="staging.example.com", token="ge_sess_x", provider=None)) == 0
    assert amdx._load_lib()["base"] == "staging.example.com"



@needs_pty
def test_on_a_real_terminal_input_typed_before_the_prompt_is_kept():
    """Item 5 (L1-b): the echo switch doesn't flush (TCSANOW, not TCSAFLUSH): a code pasted before the prompt shows
    is still read."""
    out = _on_pty(b"\r" + _code().encode() + b"\r", early=True, timeout=12)
    assert f"GOT:{_code()} LEFT:0 ECHO:True" in out, out


@needs_pty
@pytest.mark.parametrize("sig", ["SIGTERM", "SIGHUP"])
def test_on_a_real_terminal_a_kill_during_the_prompt_restores_the_echo(sig):
    """Item 2 (L1-a)."""
    import signal
    out, echo, rc = _on_pty_signal(getattr(signal, sig))
    assert echo is True, out
    assert rc == 128 + getattr(signal, sig) and "cancelled; nothing was sent" in out
    assert f"EXIT:{128 + getattr(signal, sig)} LEFT:0 ECHO:True" in out


@needs_pty
def test_when_echo_cant_be_switched_off_the_plain_prompt_is_used(monkeypatch):
    """Item 4: tcsetattr failing after tcgetattr worked: getpass, not a traceback."""
    import termios
    monkeypatch.setattr(sys, "stdin", _Fd0())
    monkeypatch.setattr(termios, "tcgetattr", lambda fd: [0, 0, 0, termios.ECHO, 0, 0, []])

    def boom(fd, when, attrs):
        raise termios.error(5, "Input/output error")
    monkeypatch.setattr(termios, "tcsetattr", boom)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_drain_tty_input", lambda: None)
    import signal
    before = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(amdx.getpass, "getpass", lambda prompt: _code())
    assert amdx._mesh_read_cell_code("-") == _code()
    assert signal.getsignal(signal.SIGTERM) is before            # the previous handler is back
