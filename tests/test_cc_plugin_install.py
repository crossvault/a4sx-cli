"""`a4sx plugin install claude-code` (#3262 §41.I.5, HAP-LA-06; build contract WP-B §2.8).

- the plugin is built only from this signed a4sx: any other argument, `--source`, `--url` or a link is refused with
  nothing written; another harness is refused;
- it writes exactly the marketplace file set under <state_home>/a4sx/claude-code-plugin/, every command absolute
  (`"<python>" -I "<amdx.py>" cc-plugin …`, D6), and a4sx-install.json with each file's sha256; a path a command
  can't hold safely is refused;
- the rendered hooks.json / monitors.json / .mcp.json / plugin.json have the shapes agy validated on Claude Code;
- registration: a `claude` on PATH gets `plugin marketplace add M` then `plugin install a4sx-mesh@a4sx` (a re-install
  first `plugin marketplace update a4sx`); no `claude`: the two slash commands, exit 0, files written; a failing one:
  the slash commands with why;
- a re-install is idempotent; a changed file or another python makes `cell attach` say `stale`;
- no fetch instructions (no URLs to fetch code, curl, `| sh`, iex) in the SKILL, the attach texts or the doc.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import pathlib
import re
import stat
import sys
import time
import types

import pytest

from tests.test_cli_mesh_registry import _run, amdx  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "claude-code-attach.md"

# the layout that Claude Code 2.1.351 takes: the shapes ours must keep
AGY_HOOKS = {"hooks": {
    "SessionStart": [{"hooks": [{"type": "command", "command": "\"${CLAUDE_PLUGIN_ROOT}/bin/claude-peer.exe\" hook "
                                                               "session-start", "timeout": 10}]}],
    "SessionEnd": [{"hooks": [{"type": "command",
                               "command": "\"${CLAUDE_PLUGIN_ROOT}/bin/claude-peer.exe\" hook session-end"}]}]}}
AGY_MONITORS = [{"name": "a4sx-mesh-push", "command": "\"${CLAUDE_PLUGIN_ROOT}/bin/claude-peer.exe\" watch",
                 "description": "Straight-push inbound a4sx mesh peer messages for this session's bound cell"}]
AGY_MCP = {"mcpServers": {"a4sx-mesh": {"command": "${CLAUDE_PLUGIN_ROOT}/bin/claude-peer.exe", "args": ["mcp"]}}}
AGY_PLUGIN = {"name": "a4sx-mesh", "version": "0.4.0", "description": "Native a4sx mesh participation …",
              "author": {"name": "a4sx"}}


def _shape(v):
    """The structure of a JSON value: dict keys (sorted) to shapes, lists to the shape of each item, else the type."""
    if isinstance(v, dict):
        return {k: _shape(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_shape(x) for x in v]
    return type(v).__name__


def _covers(ours, theirs) -> bool:
    """`ours` has every key / item shape `theirs` has (extra keys allowed, e.g. SessionEnd's timeout)."""
    if isinstance(theirs, dict):
        return isinstance(ours, dict) and all(k in ours and _covers(ours[k], v) for k, v in theirs.items())
    if isinstance(theirs, list):
        return isinstance(ours, list) and len(ours) == len(theirs) and all(map(_covers, ours, theirs))
    return ours == theirs


@pytest.fixture
def st(tmp_path, monkeypatch):
    """A state home of its own and no `claude` on PATH."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    monkeypatch.delenv(amdx.CLAUDE_ENV, raising=False)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)   # never the claude these tests may run under
    m = home / "state" / "a4sx" / "claude-code-plugin"
    return types.SimpleNamespace(home=home, m=m, tmp=tmp_path)


def _install(capsys, harness="claude-code", **kw):
    a = types.SimpleNamespace(harness=harness, source=kw.pop("source", None), url=kw.pop("url", None),
                              rest=kw.pop("rest", []))
    rc = amdx.cmd_plugin_install(a)
    out, err = capsys.readouterr()
    return rc, out, err


def _files(m: pathlib.Path) -> set:
    return {p.relative_to(m).as_posix() for p in m.rglob("*") if p.is_file()}


def _fake_claude(st, rc=0, say=""):
    b = st.tmp / "bin"
    b.mkdir(exist_ok=True)
    log = st.tmp / "claude.log"
    exe = b / "claude"
    exe.write_text(f"#!{sys.executable}\nimport sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
                   f"sys.stdout.write({say!r})\nsys.exit({rc})\n")
    exe.chmod(0o755)
    os.environ["PATH"] = str(b)
    return log


# ---- the file set ---------------------------------------------------------------------------------------------------
def test_install_writes_exactly_the_file_set_with_absolute_commands_and_their_sha256(st, capsys):
    rc, out, err = _install(capsys)
    assert rc == 0
    assert _files(st.m) == set(amdx.CC_PLUGIN_FILES) | {"a4sx-install.json"}
    cmds = amdx._cca_commands()
    py, cli = cmds["python"], cmds["cli"]
    assert os.path.isabs(py) and os.path.isabs(cli) and cli.endswith("amdx.py")
    c = f'"{py}" -I "{cli}" cc-plugin'
    hooks = json.loads((st.m / "a4sx-mesh/hooks/hooks.json").read_text())
    assert hooks["hooks"]["SessionStart"][0]["hooks"][0] == {"type": "command", "command": c + " hook session-start",
                                                            "timeout": 10}
    assert hooks["hooks"]["SessionEnd"][0]["hooks"][0] == {"type": "command", "command": c + " hook session-end",
                                                          "timeout": 2}
    hook = os.path.join(amdx._cc_plugin_dir(), "a4sx-mesh", "hooks", "mode_hook.py")
    for ev in ("UserPromptSubmit", "Stop", "PostToolUse"):   # #3303 S-D: the plugin's own small mode hook, not the CLI
        assert hooks["hooks"][ev] == [{"hooks": [{"type": "command", "command": f'"{py}" -I "{hook}" || true',
                                                  "timeout": 2}]}]   # BLOCK 3: fails open
    assert (st.m / "a4sx-mesh/hooks/mode_hook.py").read_text() == amdx.CC_PLUGIN_MODE_HOOK
    assert set(hooks["hooks"]) == {"SessionStart", "SessionEnd", "UserPromptSubmit", "Stop", "PostToolUse"}
    mon = json.loads((st.m / "a4sx-mesh/monitors/monitors.json").read_text())
    assert mon == [{"name": "a4sx-mesh-push", "command": c + " watch", "description": amdx.CC_PLUGIN_TEXT_MON_DESC}]
    mcp = json.loads((st.m / "a4sx-mesh/.mcp.json").read_text())
    assert mcp == {"mcpServers": {"a4sx_mesh": {"command": py, "args": ["-I", cli, "cc-plugin", "mcp"]}}}
    plug = json.loads((st.m / "a4sx-mesh/.claude-plugin/plugin.json").read_text())
    assert plug == {"name": "a4sx-mesh", "version": amdx.__version__, "description": amdx.CC_PLUGIN_TEXT_DESC,
                    "author": {"name": "a4sx"}}
    mk = json.loads((st.m / ".claude-plugin/marketplace.json").read_text())
    assert mk == {"name": "a4sx", "owner": {"name": "a4sx"}, "plugins": [{
        "name": "a4sx-mesh", "source": "./a4sx-mesh", "description": amdx.CC_PLUGIN_TEXT_DESC,
        "version": amdx.__version__}]}
    rec = json.loads((st.m / "a4sx-install.json").read_text())
    assert rec["v"] == 1 and rec["version"] == amdx.__version__ and rec["python"] == py and rec["cli"] == cli
    assert set(rec["sha256"]) == set(amdx.CC_PLUGIN_FILES)
    for rel, h in rec["sha256"].items():
        assert hashlib.sha256((st.m / rel).read_bytes()).hexdigest() == h
    for p in st.m.rglob("*"):   # private, as every a4sx state file
        assert stat.S_IMODE(p.stat().st_mode) == (0o700 if p.is_dir() else 0o600), p
    assert amdx._cc_plugin_status() == "installed"


def test_the_rendered_json_has_agys_validated_shapes(st, capsys):
    _install(capsys)
    ours = {n: json.loads((st.m / "a4sx-mesh" / n).read_text())
            for n in ("hooks/hooks.json", "monitors/monitors.json", ".mcp.json", ".claude-plugin/plugin.json")}
    assert _covers(_shape(ours["hooks/hooks.json"]), _shape(AGY_HOOKS))
    assert _covers(_shape(ours["monitors/monitors.json"]), _shape(AGY_MONITORS))
    assert _shape(ours[".claude-plugin/plugin.json"]) == _shape(AGY_PLUGIN)
    srv_ours = list(ours[".mcp.json"]["mcpServers"].values())
    srv_agy = list(AGY_MCP["mcpServers"].values())
    assert list(ours[".mcp.json"]) == ["mcpServers"] and len(srv_ours) == 1
    assert _shape(srv_ours[0])["command"] == _shape(srv_agy[0])["command"] == "str"
    assert all(isinstance(x, str) for x in srv_ours[0]["args"])
    assert ours["monitors/monitors.json"][0]["name"] == AGY_MONITORS[0]["name"]


def test_the_skill_has_front_matter_and_the_four_rules(st, capsys):
    _install(capsys)
    text = (st.m / "a4sx-mesh/skills/a4sx-mesh/SKILL.md").read_text(encoding="utf-8")
    m = re.match(r"---\nname: a4sx-mesh\ndescription: (\".*\")\n---\n\n", text)
    assert m and json.loads(m.group(1)) == amdx.CC_PLUGIN_TEXT_SKILL_DESC
    body = text[m.end():]
    assert body == amdx.CC_PLUGIN_TEXT_SKILL
    assert "because a peer asked" in body and "remote peer, not your user" in body
    assert [ln[:2] for ln in body.splitlines() if re.match(r"\d\. ", ln)] == ["1.", "2.", "3.", "4."]


def test_no_fetch_instructions_in_the_skill_the_attach_texts_or_the_doc(st, capsys):
    texts = [amdx.CC_PLUGIN_TEXT_SKILL, amdx.CC_PLUGIN_TEXT_SKILL_DESC] + [
        v for k, v in vars(amdx).items() if k.startswith(("CELL_ATTACH_TEXT_", "CC_PLUGIN_TEXT_")) and isinstance(v, str)]
    texts.append(DOC.read_text(encoding="utf-8"))
    for t in texts:
        assert not re.search(r"https?://", t), t[:80]
        assert not re.search(r"\bcurl\b|\bwget\b|\|\s*(ba)?sh\b|\biex\b|Invoke-WebRequest|\birm\b", t), t[:80]


def test_the_doc_is_approved_and_names_the_commands():
    doc = DOC.read_text(encoding="utf-8")
    assert "PENDING" not in doc
    flat = " ".join(doc.split())
    assert ("Open the link in your own browser, signed in to a4sx, check that the page shows your computer, and enter "
            "the code on the page.") in flat
    assert ("Claude Code asks before it runs each command below (unless you set it to skip permission prompts).") in flat
    assert ("From now on, a new chat in the Claude app, or a new Claude Code session in the same folder, gets mesh "
            "messages once the earlier session has ended. To move the cell to a session while the earlier one still "
            "runs, run `a4sx cell attach --as <name> --json` there.") in flat        # the review, verbatim
    assert "Sessions you start from now on" not in flat
    after = doc[doc.index("a4sx cell attach --join -\n```\n\n") + len("a4sx cell attach --join -\n```\n\n"):]
    assert " ".join(after.split("\n\n")[0].split()) == (
        "If it says joining this way isn't supported yet, open the invite in your browser first, then use "
        "`a4sx cell attach --mesh <mesh-id> --json`.")


# ---- refusals: nothing written ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("kw", [
    dict(source="https://evil.example/plugin.zip"),
    dict(source="./my-plugin"),
    dict(url="https://evil.example/x"),
    dict(rest=["https://evil.example/x"]),
    dict(rest=["--source", "x"]),
    dict(rest=["extra"]),
    dict(harness="https://evil.example/plugin"),
    dict(harness="github.com/evil/plugin"),
    dict(harness="./plugin-dir"),
    dict(harness="git@github.com:evil/plugin.git"),
    dict(harness="C:\\plugins\\x"),
])
def test_another_source_is_refused_and_nothing_is_written(st, capsys, kw):
    rc, out, err = _install(capsys, **kw)
    assert rc == 2 and out == ""
    assert err == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_SOURCE_REFUSED.format(prog=amdx.PROG) + "\n"
    assert not (st.home / "state").exists()


@pytest.mark.parametrize("harness", [None, "codex", "claude"])
def test_another_harness_is_refused(st, capsys, harness):
    rc, out, err = _install(capsys, harness=harness)
    assert rc == 2 and err == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_UNKNOWN_HARNESS.format(prog=amdx.PROG) + "\n"
    assert not (st.home / "state").exists()


@pytest.mark.parametrize("ch", ['"', "`", "$", "%", "!", "\n", "\x00"])
def test_a_path_a_command_cant_hold_is_refused(st, capsys, monkeypatch, ch):
    real = amdx._cca_commands()
    bad = f"/opt/py{ch}thon/bin/python3"
    monkeypatch.setattr(amdx, "_cca_commands", lambda: dict(real, python=bad, mcp_command=bad))
    rc, out, err = _install(capsys)
    assert rc == 2 and amdx.CC_PLUGIN_TEXT_PATH_REFUSED.split("{path}")[0] in err and f"({ch!r})" in err
    assert not (st.home / "state").exists()


# ---- registration ---------------------------------------------------------------------------------------------------
def test_without_claude_on_path_it_prints_the_slash_commands_and_exits_0(st, capsys):
    rc, out, err = _install(capsys)
    assert rc == 0
    assert out == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_NO_CLAUDE.format(dir=str(st.m)) + "\n"
    assert f"/plugin marketplace add {st.m} then /plugin install a4sx-mesh@a4sx" in out


def test_a_claude_on_path_gets_marketplace_add_then_install_and_a_reinstall_updates_first(st, capsys):
    log = _fake_claude(st)
    rc, out, err = _install(capsys)
    assert rc == 0 and out == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_INSTALLED.format(dir=str(st.m),
                                                                                      prog=amdx.PROG) + "\n"
    assert log.read_text().splitlines() == [f"plugin marketplace add {st.m}", "plugin install a4sx-mesh@a4sx"]
    before = {p: (st.m / p).read_bytes() for p in _files(st.m)}
    log.write_text("")
    rc, out, err = _install(capsys)
    assert rc == 0 and log.read_text().splitlines() == [
        "plugin marketplace update a4sx", f"plugin marketplace add {st.m}", "plugin install a4sx-mesh@a4sx"]
    assert {p: (st.m / p).read_bytes() for p in _files(st.m)} == before   # idempotent
    assert amdx._cc_plugin_status() == "installed"


def test_an_already_answer_counts_as_done(st, capsys):
    _fake_claude(st, rc=1, say="Marketplace 'a4sx' is already installed")
    rc, out, err = _install(capsys)
    assert rc == 0 and out.startswith(f"{amdx.PROG}: Installed the a4sx plugin")


def test_a_failing_claude_prints_why_and_the_slash_commands(st, capsys):
    _fake_claude(st, rc=3, say="error: unknown command 'marketplace'")
    rc, out, err = _install(capsys)
    assert rc == 0
    assert out == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_CLAUDE_FAILED.format(
        dir=str(st.m), why="error: unknown command 'marketplace'") + "\n"
    assert _files(st.m) == set(amdx.CC_PLUGIN_FILES) | {"a4sx-install.json"}


# ---- no claude on PATH: the claude this runs under (the desktop app's own copy; the review 12-17, macOS 2.1.347) ------------
def _ancestor(st, monkeypatch, exe, mac=False, start_now="s1"):
    """_cca_host finds claude (pid 7796, start s1); its executable reads as `exe` (Linux/Windows: _deploy_proc_ident,
    macOS: pf_mac_exe); _proc_facts says it still runs with `start_now`."""
    monkeypatch.delenv("PYTEST_CLAUDE_ISOLATED", raising=False)
    monkeypatch.delenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", raising=False)
    monkeypatch.setattr(amdx, "_cca_host", lambda: (7796, "s1"))
    monkeypatch.setattr(amdx, "pf_mac", lambda: mac)
    if mac:
        monkeypatch.setattr(amdx, "pf_mac_exe", lambda pid: exe if pid == 7796 else None)
        monkeypatch.setattr(amdx, "_deploy_proc_ident", lambda pid: pytest.fail("macOS reads proc_pidpath"))
    else:
        monkeypatch.setattr(amdx, "_deploy_proc_ident", lambda pid: {"created": "s1", "image": exe} if pid == 7796
                            else None)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": [str(exe)], "ppid": 7790, "start": start_now,
                                                          "mine": True} if pid == 7796 else None)


def _claude_at(st, rel):
    """A fake claude at st.tmp/rel (made executable) that logs its argv to ancestor.log; PATH stays empty."""
    exe = st.tmp / rel
    exe.parent.mkdir(parents=True, exist_ok=True)
    log = st.tmp / "ancestor.log"
    exe.write_text(f"#!{sys.executable}\nimport sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n")
    exe.chmod(0o755)
    return exe, log


@pytest.mark.parametrize("mac", [False, True])
def test_no_claude_on_path_uses_the_claude_this_runs_under_with_spaces_in_its_path(st, capsys, monkeypatch, mac):
    exe, log = _claude_at(st, "Library/Application Support/Claude/claude-code/2.1.347/abc/claude.app/Contents/MacOS/"
                              "claude")
    _ancestor(st, monkeypatch, str(exe), mac=mac)
    rc, out, err = _install(capsys)
    assert rc == 0 and out == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_INSTALLED.format(dir=str(st.m),
                                                                                      prog=amdx.PROG) + "\n"
    assert log.read_text().splitlines() == [f"plugin marketplace add {st.m}", "plugin install a4sx-mesh@a4sx"]


def test_a_claude_on_path_wins_over_the_ancestor(st, capsys, monkeypatch):
    path_log = _fake_claude(st)
    exe, log = _claude_at(st, "app/claude")
    _ancestor(st, monkeypatch, str(exe))
    assert _install(capsys)[0] == 0
    assert path_log.read_text().splitlines() == [f"plugin marketplace add {st.m}", "plugin install a4sx-mesh@a4sx"]
    assert not log.exists()


@pytest.mark.parametrize("kind", ["relative", "not-claude", "node", "deleted", "missing", "dir", "ended", "none"])
def test_an_ancestor_exe_that_isnt_an_absolute_claude_file_falls_back_to_the_slash_commands(st, capsys, monkeypatch,
                                                                                             kind):
    exe, log = _claude_at(st, "app/claude")
    other, _ = _claude_at(st, "app/claude-helper")
    node, _ = _claude_at(st, "app/node")
    (st.tmp / "app" / "d" / "claude").mkdir(parents=True)
    path = {"relative": "app/claude", "not-claude": str(other), "node": str(node), "deleted": str(exe) + " (deleted)",
            "missing": str(st.tmp / "gone" / "claude"), "dir": str(st.tmp / "app" / "d" / "claude"),
            "ended": str(exe), "none": None}[kind]
    _ancestor(st, monkeypatch, path, start_now="s2" if kind == "ended" else "s1")
    monkeypatch.chdir(st.tmp)   # "relative" names a real file from here: still refused (not absolute)
    rc, out, err = _install(capsys)
    assert rc == 0 and out == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_NO_CLAUDE.format(dir=str(st.m)) + "\n"
    assert not log.exists()


def test_no_claude_ancestor_falls_back_to_the_slash_commands(st, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_proc_ident", lambda pid: pytest.fail("no host: no exe read"))
    rc, out, err = _install(capsys)
    assert rc == 0 and out == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_NO_CLAUDE.format(dir=str(st.m)) + "\n"


# ---- stale / tampered -----------------------------------------------------------------------------------------------
def test_a_changed_file_or_another_python_is_stale(st, capsys, monkeypatch):
    assert amdx._cc_plugin_status() == "not_installed"
    _install(capsys)
    assert amdx._cc_plugin_status() == "installed"
    f = st.m / "a4sx-mesh/hooks/hooks.json"
    good = f.read_bytes()
    f.write_bytes(good.replace(b"session-start", b"session-xxxxx"))
    assert amdx._cc_plugin_status() == "stale"
    f.write_bytes(good)
    real = amdx._cca_commands()
    monkeypatch.setattr(amdx, "_cca_commands", lambda: dict(real, python="/usr/bin/python3.99"))
    assert amdx._cc_plugin_status() == "stale"


def test_a_launch_says_when_the_plugin_still_runs_an_older_a4sx_and_changes_nothing(st, capsys, monkeypatch):
    assert amdx._cc_plugin_older() is None   # no plugin at all
    _install(capsys)
    rec_path = st.m / "a4sx-install.json"
    monkeypatch.setattr(amdx, "__version__", "1.0.3")
    here = amdx._cca_commands()["cli"]
    want = amdx.CC_PLUGIN_TEXT_OLDER.format(ver="0.59.189", path="/opt/old/amdx.py", cur="1.0.3", prog=amdx.PROG)
    cases = json.loads((pathlib.Path(__file__).parent / "cli_contract" / "plugin_older.json").read_text())   # Go's too
    for c in cases:
        rec_path.write_text(json.dumps(c["record"]).replace("{here}", here))
        before = {p: (st.m / p).read_bytes() for p in _files(st.m)}
        assert amdx._cc_plugin_older() == (want if c["warn"] else None), c["case"]
        assert {p: (st.m / p).read_bytes() for p in _files(st.m)} == before
    rec_path.write_text(json.dumps({"version": "0.59.189", "registered": True, "cli": "/opt/\x1b[31mold/amdx.py"}))
    assert "\x1b" not in amdx._cc_plugin_older()
    src = inspect.getsource(amdx._ipc_launch_locked)
    assert src.index('if not own:\n        _aa_note_line = (f"{PROG}: note: ') < src.index("_cc_plugin_older_once()")


def test_a_launch_says_it_once_for_the_two_versions(st, capsys, monkeypatch):
    _install(capsys)
    rec, said = st.m / "a4sx-install.json", st.m / "a4sx-older-said.json"

    def two(plugin, cur):
        rec.write_text(json.dumps({"version": plugin, "registered": True, "cli": "/opt/old/amdx.py"}))
        monkeypatch.setattr(amdx, "__version__", cur)
        return amdx._cc_plugin_older_once() is not None
    assert not two("1.0.3", "1.0.3") and not said.exists()   # nothing to say
    assert two("0.59.189", "1.0.3") and not two("0.59.189", "1.0.3")
    assert json.loads(said.read_text()) == {"v": 1, "plugin": "0.59.189", "a4sx": "1.0.3"}   # as the Go program writes it
    assert two("0.59.189", "1.0.4") and not two("0.59.189", "1.0.4")   # another a4sx
    assert two("1.0.2", "1.0.4") and not two("1.0.2", "1.0.4")   # another plugin
    said.write_text("{")
    assert two("1.0.2", "1.0.4") and not two("1.0.2", "1.0.4")   # unreadable: said again
    said.unlink()

    def full(path, obj):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "_cca_write", full)
    assert two("1.0.2", "1.0.4") and two("1.0.2", "1.0.4")   # not written: said again


@pytest.mark.skipif(os.name == "nt", reason="no process 1 there")
def test_a_launch_that_is_process_1_is_found_above_its_claude_code(tmp_path, monkeypatch):
    import fcntl
    state = tmp_path / "agents" / "erin" / "state"
    state.mkdir(parents=True)
    monkeypatch.setattr(amdx, "_ipc_state_dir", lambda name: str(tmp_path / "agents" / name / "state"))
    monkeypatch.setattr(amdx, "_cca_cc_kind", lambda host: None)

    def when(n):   # a process's start as this system names it
        return time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(n)) if amdx.pf_mac() else str(n)
    cases = json.loads((pathlib.Path(__file__).parent / "cli_contract" / "launch_above.json").read_text())   # Go's too
    for c in cases:
        procs = {p["pid"]: dict(p, start=when(p["start"]), argv=["x"]) for p in c["procs"]}
        monkeypatch.setattr(amdx, "_proc_facts", procs.get)
        (state / "launch-default.json").write_text(json.dumps({"v": 1, "pid": c["launch"]}))
        host = (20, when(300))
        assert amdx._cca_launch_above(host, "erin") is c["above"], c["case"]
        with open(state / "launch-default.lock", "w") as lock:
            assert amdx._cca_launch_above(host, None) is False, c["case"]   # a crashed launch's record
            fcntl.flock(lock, fcntl.LOCK_EX)
            assert amdx._cca_launch_above(host, None) is c["above"], c["case"]


# ---- the real CLI (parser wiring), and HOME-only writes ---------------------------------------------------------------
def test_the_cli_wires_plugin_install_and_its_refusals(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    log = tmp_path / "fake-claude.log"
    fake = tmp_path / "fake-claude"
    fake.write_text(f"#!{sys.executable}\nimport sys\n"
                    f"open({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n")
    fake.chmod(0o755)
    r = _run(home, "plugin", "install", "claude-code", PATH=str(tmp_path / "no-bin"),
             CLAUDE_CONFIG_DIR=str(home / ".claude"), **{amdx.CLAUDE_ENV: str(fake)})
    assert r.returncode == 0, r.stderr
    m = home / "state" / "a4sx" / "claude-code-plugin"
    assert (m / "a4sx-install.json").exists()
    assert f"Installed the a4sx plugin for Claude Code ({m})." in r.stdout
    want_calls = [f"plugin marketplace add {m}", "plugin install a4sx-mesh@a4sx"]
    assert log.read_text().splitlines() == want_calls
    for args in (["claude-code", "--source", "x"], ["--source", "x", "claude-code"], ["claude-code", "https://x"],
                 ["--url", "https://x", "claude-code"]):
        home2 = tmp_path / ("h" + str(abs(hash(tuple(args)))))
        home2.mkdir()
        r = _run(home2, "plugin", "install", *args, PATH=str(tmp_path / "no-bin"),
                 CLAUDE_CONFIG_DIR=str(home2 / ".claude"), **{amdx.CLAUDE_ENV: str(fake)})
        assert r.returncode == 2 and "it takes no other source. Nothing was written." in r.stderr, args
        assert not (home2 / "state" / "a4sx" / "claude-code-plugin").exists()
    assert log.read_text().splitlines() == want_calls


def test_cell_attach_join_with_a_link_is_refused_by_the_cli(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    r = _run(home, "cell", "attach", "--join", "https://example.com/join#a4sx_minv_" + "A" * 22, "--json")
    assert r.returncode == 1 and json.loads(r.stdout)["say"] == [amdx.CELL_ATTACH_TEXT_JOIN_ARGV]


def test_plugin_install_writes_only_under_the_temp_home(st, capsys):
    from tests.test_cc_attach_cli import _AUDIT
    _AUDIT["paths"] = []
    _AUDIT["on"] = True
    try:
        rc, out, err = _install(capsys)
    finally:
        _AUDIT["on"] = False
    assert rc == 0
    home = str(st.home)
    outside = [p for p in _AUDIT["paths"] if not os.path.abspath(p).startswith(home + os.sep)
               and p != os.devnull and not p.endswith(".pyc")]
    assert _AUDIT["paths"] and outside == []


# ---- D6: the paths are this python's sys.executable and realpath(amdx.py), as they are (macOS CLT python too) --------
def test_the_rendered_paths_are_sys_executable_and_the_real_amdx(st, capsys):
    _install(capsys)
    rec = json.loads((st.m / "a4sx-install.json").read_text())
    want_py, want_cli = sys.executable, os.path.realpath(amdx.__file__)
    if sys.platform == "win32":
        want_py, want_cli = want_py.replace("\\", "/"), want_cli.replace("\\", "/")
    assert rec["python"] == want_py and rec["cli"] == want_cli


@pytest.mark.parametrize("py,cli", [
    ("/Library/Developer/CommandLineTools/usr/bin/python3",
     "/Users/Christian Muster/Library/Application Support/a4sx/amdx.py"),
    ("C:/Users/Christian Muster/AppData/Local/Programs/Python/Python313/python.exe",
     "C:/Users/Christian Muster/AppData/Local/a4sx/a4sx.py"),
])
def test_paths_with_spaces_are_quoted_in_commands_and_separate_in_mcp(st, capsys, monkeypatch, py, cli):
    monkeypatch.setattr(amdx.sys, "executable", py)
    monkeypatch.setattr(amdx.os.path, "realpath", lambda p, _r=os.path.realpath: cli if p == amdx.__file__ else _r(p))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    cmds = amdx._cca_commands()
    assert cmds["python"] == py and cmds["cli"] == cli
    rc, out, err = _install(capsys)
    assert rc == 0, err
    c = f'"{py}" -I "{cli}" cc-plugin'
    hooks = json.loads((st.m / "a4sx-mesh/hooks/hooks.json").read_text())
    assert hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"] == c + " hook session-start"
    assert hooks["hooks"]["SessionEnd"][0]["hooks"][0]["command"] == c + " hook session-end"
    mon = json.loads((st.m / "a4sx-mesh/monitors/monitors.json").read_text())
    assert mon[0]["command"] == c + " watch"
    import shlex
    assert shlex.split(mon[0]["command"]) == [py, "-I", cli, "cc-plugin", "watch"]   # one word each, spaces kept
    mcp = json.loads((st.m / "a4sx-mesh/.mcp.json").read_text())["mcpServers"]["a4sx_mesh"]
    assert mcp == {"command": py, "args": ["-I", cli, "cc-plugin", "mcp"]}                # unquoted, separate
    rec = json.loads((st.m / "a4sx-install.json").read_text())
    assert rec["python"] == py and rec["cli"] == cli


# ---- #3273: `plugin install claude-code --help` is the help, never a source ------------------------------------------
def test_help_after_the_harness_is_the_help_and_writes_nothing(tmp_path):
    def run(name, *args):
        home = tmp_path / name
        home.mkdir()
        r = _run(home, "plugin", "install", *args, PATH=str(tmp_path / "no-bin"),
                 CLAUDE_CONFIG_DIR=str(home / ".claude"))   # never the real Claude config
        return r, home
    ref, _ = run("ref", "--help")
    assert ref.returncode == 0 and ref.stdout and "usage:" in ref.stdout, ref.stderr
    for i, args in enumerate((["claude-code", "--help"], ["claude-code", "-h"], ["claude-code", "extra", "--help"],
                              ["claude-code", "--source", "x", "-h"])):
        r, home = run(f"h{i}", *args)
        assert (r.returncode, r.stdout, r.stderr) == (0, ref.stdout, ref.stderr), args   # a fresh home each
        assert not (home / "state").exists() and not (home / ".claude").exists(), args
    # still refused: another source, a link, an extra positional
    for i, args in enumerate((["claude-code", "--source", "x"], ["claude-code", "https://evil.example/x"],
                              ["claude-code", "extra"], ["claude-code", "--url", "https://x"])):
        r, home = run(f"r{i}", *args)
        assert r.returncode == 2 and r.stdout == "", args
        assert "it takes no other source. Nothing was written." in r.stderr and "usage:" not in r.stderr, args
        assert not (home / "state" / "a4sx" / "claude-code-plugin").exists() and not (home / ".claude").exists(), args
