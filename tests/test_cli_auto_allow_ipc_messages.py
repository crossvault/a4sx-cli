"""CLI 0.24.2: `launch --auto-allow-ipc-messages` / config `ipc.auto_allow_messages` (decision 2026-11-05).

Opt-in only: the a4sx --settings layer then carries "crossSessionInbound": "accept" (and nothing else changes), so
Claude Code delivers messages from the peers the proxy lets through without its hold dialog. Refused outside the
ipc-proxy / mesh / cell launches; one launch line says it is on, a sharper one when permission prompts are skipped.
"""
from __future__ import annotations

import json
import os
import pathlib

import pytest

from tests.test_local_mode_p2_launch import (PROF, _Launched, _ns, _pre_ns, _wire, amdx, env, pre_ok)  # noqa: F401


def _layer(calls) -> dict:
    argv = calls["ipc"][0]
    return json.loads(pathlib.Path(argv[argv.index("--settings") + 1]).read_text())


def _interactive(monkeypatch) -> None:
    """A launch in a terminal (#2128 item 1: without one the layer holds peer messages, see the tests below)."""
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: True, raising=False)


def _write_cfg(ipc: dict) -> None:
    os.makedirs(amdx.CFG_DIR, exist_ok=True)
    pathlib.Path(amdx.CFG_DIR, "config.json").write_text(json.dumps({"version": 1, "ipc": ipc}))


# ---- the settings layer ---------------------------------------------------------------------------------------

def test_off_by_default_no_key_and_no_line(monkeypatch, env, capsys):
    _interactive(monkeypatch)
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    assert "crossSessionInbound" not in _layer(calls)
    assert "auto-allow ipc messages" not in capsys.readouterr().err


def test_flag_adds_only_the_accept_key(monkeypatch, env, capsys):
    _interactive(monkeypatch)
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    base = _layer(calls)
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", auto_allow_ipc_messages=True)) == 9
    on = _layer(calls)
    assert on.pop("crossSessionInbound") == "accept"
    assert "hooks" not in on   # CLI 1.0.3: write-ask hook is off by default (opt-in via auto_allow_writes_outside_cwd=false)
    on["env"].pop("ANTHROPIC_AUTH_TOKEN"), base["env"].pop("ANTHROPIC_AUTH_TOKEN")
    assert on == base   # nothing else in the layer changes
    err = capsys.readouterr().err
    line = ("a4sx: auto-allow ipc messages is on (--auto-allow-ipc-messages): messages from peers the proxy lets "
            "through (the flows you allowed with `a4sx mesh allow`) go straight to Claude, without asking you first. "
            "a4sx found no permission mode for this cell, so it may work without asking: such a message can lead to tool "
            "calls without any prompt. To be asked, start it with `-- --permission-mode default`.")
    assert err.count("auto-allow ipc messages is on") == 1
    assert line.replace("a4sx", amdx.PROG) in err and "WARNING" not in err


def test_config_key_turns_it_on(monkeypatch, env, capsys):
    _interactive(monkeypatch)
    calls = _wire(monkeypatch, env, PROF)
    _write_cfg({"proxy": "on", "name": "alice", "auto_allow_messages": True})
    assert amdx.cmd_launch(_ns()) == 9
    assert _layer(calls)["crossSessionInbound"] == "accept"
    assert "(config ipc.auto_allow_messages)" in capsys.readouterr().err


def test_config_false_is_off(monkeypatch, env):
    _interactive(monkeypatch)
    calls = _wire(monkeypatch, env, PROF)
    _write_cfg({"proxy": "on", "name": "alice", "auto_allow_messages": False})
    assert amdx.cmd_launch(_ns()) == 9
    assert "crossSessionInbound" not in _layer(calls)


def test_settings_function_directly(env):
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True)).read())
    assert "crossSessionInbound" not in s
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True,
                                           auto_allow_messages=True)).read())
    assert s["crossSessionInbound"] == "accept"


def test_preflight_carries_the_source(pre_ok):
    assert amdx._ipc_preflight(_pre_ns(), None, "off")["auto_allow"] is None
    assert amdx._ipc_preflight(_pre_ns(auto_allow_ipc_messages=True), None, "off")["auto_allow"] \
        == "--auto-allow-ipc-messages"
    cfg = {"version": 1, "ipc": {"auto_allow_messages": True}}
    assert amdx._ipc_preflight(_pre_ns(), cfg, "off")["auto_allow"] == "config ipc.auto_allow_messages"


# ---- refused outside the ipc-proxy / mesh / cell launches -------------------------------------------------------

def test_refused_without_the_ipc_proxy(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_mint_router_token_full", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_ns(auto_allow_ipc_messages=True))
    assert str(e.value) == (f"{amdx.PROG}: --auto-allow-ipc-messages only applies to sessions that run through the "
                            "ipc-proxy (--ipc-proxy, --mesh or --cell): without one there are no peer messages to "
                            "allow, so nothing was started. Add one of those flags, or drop "
                            "--auto-allow-ipc-messages.")
    assert not calls and not (env["state"] / "a4sx").exists()
    with pytest.raises(SystemExit, match="only applies to sessions that run through the ipc-proxy"):
        amdx.cmd_launch(_ns(ipc_proxy="off", agent_as="alice", auto_allow_ipc_messages=True))


def test_config_key_alone_is_unused_outside_ipc(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    _write_cfg({"auto_allow_messages": True})
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    argv = calls["exec"][0]
    # Plain launches may still pass --settings for the #2883 settings-command deny speed bump,
    # never for crossSessionInbound / ipc auto-allow.
    for i, tok in enumerate(argv):
        if tok == "--settings" and i + 1 < len(argv):
            raw = argv[i + 1]
            data = json.loads(raw) if raw.lstrip().startswith("{") else json.loads(pathlib.Path(raw).read_text())
            assert "crossSessionInbound" not in data


def test_seed_only_refuses_the_flag(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    rc = amdx._launch_seed_only(_ns(seed_only=True, session="s", harness=None, auto_allow_ipc_messages=True))
    assert rc == 2 and "--seed-only cannot be combined with --auto-allow-ipc-messages" in capsys.readouterr().err


# ---- the notice: general and the bypass variant ----------------------------------------------------------------

@pytest.mark.parametrize("prof_flags,passthrough", [(["--dangerously-skip-permissions"], []),
                                                   ([], ["--permission-mode", "bypassPermissions"]),
                                                   (["--permission-mode=bypassPermissions"], [])])
def test_bypass_launch_gets_the_sharper_line(monkeypatch, env, capsys, prof_flags, passthrough):
    # #2463: the bypass as root needs IS_SANDBOX (refused before the start otherwise); this test is not about root
    monkeypatch.setenv("IS_SANDBOX", "1")
    calls = _wire(monkeypatch, env, {**PROF, "flags": prof_flags})
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", auto_allow_ipc_messages=True,
                               passthrough=passthrough)) == 9
    assert _layer(calls)["crossSessionInbound"] == "accept"
    err = capsys.readouterr().err
    assert (f"{amdx.PROG}: WARNING: auto-allow ipc messages is on (--auto-allow-ipc-messages) and this session works "
            "without asking you: a message from a peer the proxy lets through (the flows you allowed with "
            f"`{amdx.PROG} mesh allow`) can lead to tool calls without any prompt. Only use it with peers you trust."
            ) in err
    assert "auto-allow ipc messages is on" in err and err.count("auto-allow ipc messages is on") == 1


def test_mesh_wording():
    line = amdx._ipc_auto_allow_notice("--auto-allow-ipc-messages", True, [])
    assert "(the mesh policy and your flows)" in line and "WARNING" not in line and "may work without asking" in line
    line = amdx._ipc_auto_allow_notice("--auto-allow-ipc-messages", True, ["--dangerously-skip-permissions"])
    assert line.startswith(f"{amdx.PROG}: WARNING:") and "peers you trust" in line


# ---- config set ------------------------------------------------------------------------------------------------

def _cfg_set(key, value, path):
    import argparse
    return amdx.cmd_config(argparse.Namespace(action="set", key=key, value=value, config=str(path)))


def test_config_set_is_a_bool(env, capsys):
    path = env["tmp"] / "c.json"
    assert _cfg_set("ipc.auto_allow_messages", "maybe", path) == 2
    assert "ipc.auto_allow_messages: true or false" in capsys.readouterr().err
    assert _cfg_set("ipc.auto_allow_messages", "true", path) == 0
    assert json.loads(path.read_text())["ipc"]["auto_allow_messages"] is True
    err = capsys.readouterr().err
    # #2872 piece 2: `false` asks before each message now, also in a cell with permission prompts skipped
    assert amdx.IPC_TEXT_AUTO_ALLOW_CONFIG.format(prog=amdx.PROG) in err
    assert "also in a cell with permission prompts on" in err
    assert _cfg_set("ipc.auto_allow_messages", "false", path) == 0
    assert json.loads(path.read_text())["ipc"]["auto_allow_messages"] is False
    err = capsys.readouterr().err
    assert "without asking" not in err and amdx.IPC_TEXT_AUTO_ALLOW_CONFIG_OFF.format(prog=amdx.PROG) in err
    with pytest.raises(amdx.ConfigError, match="true or false"):
        amdx._validate_config({"version": 1, "ipc": {"auto_allow_messages": "yes"}})


def test_flag_parses(monkeypatch):
    import argparse
    seen = {}
    real = argparse.ArgumentParser.parse_args

    def grab(self, args=None, namespace=None):
        seen["ns"] = real(self, args, namespace)
        raise SystemExit(0)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", grab)
    for argv, want in ((["launch", "--ipc-proxy", "--as", "alice", "--auto-allow-ipc-messages"], True),
                       (["launch"], False)):
        monkeypatch.setattr("sys.argv", ["a4sx"] + argv)
        with pytest.raises(SystemExit):
            amdx.main()
        assert seen["ns"].auto_allow_ipc_messages is want


# ---- review nit 1: prompt-skipping modes from --permission-mode and from the settings the harness loads ----------

def _settings(path: pathlib.Path, mode) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"permissions": {"defaultMode": mode}}))


def _kind(args, cwd, src="--auto-allow-ipc-messages") -> str:
    """Which of the three start lines this is, by its whole text."""
    line = amdx._ipc_auto_allow_notice(src, False, args, cwd=str(cwd))
    allowed = f"the flows you allowed with `{amdx.PROG} mesh allow`"
    for kind, text in (("unasked", amdx.IPC_TEXT_AUTO_ALLOW_BYPASS), ("asks", amdx.IPC_TEXT_AUTO_ALLOW_ON),
                       ("cant-tell", amdx.IPC_TEXT_AUTO_ALLOW_CANT_TELL)):
        if line == f"{amdx.PROG}: " + text.format(src=src, allowed=allowed):
            return kind
    raise AssertionError(line)


@pytest.fixture(autouse=True)
def _no_managed_settings(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_mesh_managed_settings_dirs", lambda: [str(tmp_path / "managed")])


@pytest.mark.parametrize("args,want", [
    (["--permission-mode", "auto"], "unasked"), (["--permission-mode=auto"], "unasked"),
    (["--permission-mode", "bypassPermissions"], "unasked"), (["--allow-dangerously-skip-permissions"], "unasked"),
    (["--permission-mode", "dontAsk"], "asks"),   # never prompts, but denies what isn't pre-approved
    (["--permission-mode", "acceptEdits"], "unasked"),   # edits without asking (#1846 review)
    (["--permission-mode", "plan"], "asks"), (["--permission-mode", "default"], "asks"),
    (["--permission-mode", "Manual"], "asks"),   # Claude Code's other name for default
    (["--permission-mode", "newmode"], "cant-tell"),
    ([], "cant-tell"), (["--model", "opus"], "cant-tell"),   # Claude Code 2.1.283 starts in auto mode then
    (["-p", "hello"], "asks"), (["--print"], "asks"),   # but not in print mode
    (["-p", "--permission-mode", "auto"], "unasked")])
def test_cli_permission_modes(env, args, want):
    assert _kind(args, env["tmp"]) == want


@pytest.mark.parametrize("where", ["user", "project", "project-local", "managed"])
@pytest.mark.parametrize("mode,want", [("bypassPermissions", "unasked"), ("auto", "unasked"), ("acceptEdits", "unasked"),
                                       ("dontAsk", "asks"), ("default", "asks"), ("manual", "asks"), ("newmode", "cant-tell")])
def test_settings_default_mode(env, tmp_path, where, mode, want):
    proj = env["tmp"] / "proj"
    target = {"user": env["user"] / "settings.json", "project": proj / ".claude" / "settings.json",
              "project-local": proj / ".claude" / "settings.local.json",
              "managed": tmp_path / "managed" / "managed-settings.json"}[where]
    _settings(target, mode)
    assert _kind([], proj) == want


def test_one_file_that_works_without_asking_is_enough(env):
    proj = env["tmp"] / "proj"
    _settings(env["user"] / "settings.json", "auto")
    _settings(proj / ".claude" / "settings.json", "default")
    (proj / ".claude" / "settings.local.json").write_text("{not json")
    assert _kind([], proj) == "unasked"


def test_a_file_that_cant_be_read_outweighs_one_that_asks(env):
    proj = env["tmp"] / "proj"
    _settings(env["user"] / "settings.json", "default")
    assert _kind([], proj) == "asks"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text("{not json")
    assert _kind([], proj) == "cant-tell"


def test_an_explicit_cli_mode_outranks_the_settings(env):
    proj = env["tmp"] / "proj"
    _settings(proj / ".claude" / "settings.json", "bypassPermissions")
    assert _kind(["--permission-mode", "default"], proj) == "asks"
    assert _kind([], proj) == "unasked"


@pytest.mark.parametrize("body", ["{not json", "[]", '{"permissions": "bypassPermissions"}',
                                  '{"permissions": {"defaultMode": 7}}', "[" * 100000])
@pytest.mark.parametrize("args", [[], ["-p"]])
def test_unreadable_or_odd_settings_cant_tell(env, body, args):
    proj = env["tmp"] / "proj"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text(body)
    assert _kind(args, proj, src="x") == "cant-tell"


def test_a_folder_where_the_settings_belong_cant_tell(env):
    (env["user"] / "settings.json").mkdir()
    assert _kind(["-p"], env["tmp"]) == "cant-tell"


@pytest.mark.parametrize("body", ["", "{}", '{"permissions": {}}', '{"permissions": null}'])
def test_settings_without_a_mode_say_nothing(env, body):
    (env["user"] / "settings.json").write_text(body)
    assert _kind([], env["tmp"]) == "cant-tell" and _kind(["-p"], env["tmp"]) == "asks"


def test_the_answer_changes_only_the_words(env):
    """With no mode set, what is held, auto-allowed and counted as unattended stays as it was."""
    cwd = str(env["tmp"])
    assert _kind([], cwd) == "cant-tell"
    assert amdx._mesh_launch_mode([], None, cwd=cwd) == {"permission_bypass": False, "auto_allow_ipc": False}
    assert amdx._mesh_inbound_detail([], None, cwd) == ("prompting", "prompting")
    assert amdx._ipc_auto_allow_default((False, "default"), None, [], False, False, True, cwd) is False


def test_launch_reads_the_user_settings_mode(monkeypatch, env, capsys):
    _settings(env["user"] / "settings.json", "auto")
    _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", auto_allow_ipc_messages=True)) == 9
    assert f"{amdx.PROG}: WARNING: auto-allow ipc messages is on" in capsys.readouterr().err


# ---- shown in `launch --help` (decision), unlike the lab flags ---------------------------------------------

def test_flag_is_in_launch_help(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["a4sx", "launch", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    out = " ".join(capsys.readouterr().out.split())
    assert "--auto-allow-ipc-messages" in out and "the mesh's rules are the control" in out   # #2872 piece 2
    assert "else on for a mesh or cell launch in bypassPermissions, else off" in out
    assert "--preflight" not in out and "--no-sandbox" not in out   # the other lab flags stay hidden (#1892:
    # --mesh, --cell, --new-cell and --mesh-reduced-isolation show)


def test_a_fifo_settings_file_never_hangs_the_launch(tmp_path, monkeypatch):
    """Review of #1846: a FIFO (or a link to a tty) at .claude/settings.json must not block the launch."""
    import os, threading
    if not hasattr(os, "mkfifo"):
        return
    (tmp_path / ".claude").mkdir()
    os.mkfifo(tmp_path / ".claude" / "settings.json")
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(tmp_path / "nouser"))
    out = []
    t = threading.Thread(target=lambda: out.append(amdx._ipc_settings_ask_answer(str(tmp_path))), daemon=True)
    t.start()
    t.join(5)
    assert out == [amdx.IPC_CANT_TELL]


def test_accept_edits_counts_as_promptless(tmp_path, monkeypatch):
    import json
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"defaultMode": "acceptEdits"}}))
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(tmp_path / "nouser"))
    assert amdx._ipc_settings_ask_answer(str(tmp_path)) == amdx.IPC_WORKS_UNASKED


# ---- #2128 item 1: through cmd_launch, a launch without a terminal holds unless the opt-in is set ---------------
def test_without_a_terminal_the_layer_holds_and_says_so(monkeypatch, env, capsys):
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    assert _layer(calls)["crossSessionInbound"] == "hold"
    assert "a4sx: " + amdx.IPC_TEXT_HEADLESS_HOLD in capsys.readouterr().err


def test_without_a_terminal_the_flag_or_the_config_still_accepts(monkeypatch, env, capsys):
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", auto_allow_ipc_messages=True)) == 9
    assert _layer(calls)["crossSessionInbound"] == "accept"
    assert amdx.IPC_TEXT_HEADLESS_HOLD not in capsys.readouterr().err
    calls = _wire(monkeypatch, env, PROF)
    _write_cfg({"proxy": "on", "name": "alice", "auto_allow_messages": True})
    assert amdx.cmd_launch(_ns()) == 9
    assert _layer(calls)["crossSessionInbound"] == "accept"


def test_print_mode_in_a_terminal_holds_too(monkeypatch, env):
    _interactive(monkeypatch)
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", passthrough=["-cp", "hi"])) == 9
    assert _layer(calls)["crossSessionInbound"] == "hold"


def test_under_the_agent_host_a_headless_launch_isnt_held_by_the_layer(monkeypatch, env, capsys):
    """#2133 with #2129 (CLI 0.32.4): a launch the agent host runs has no terminal, but there the ipc-proxy holds every
    message until the host decides (it hands in only what the host delivers), so a4sx's layer accepts and the
    headless notice isn't printed. A layer hold would make every delivery of the host fail."""
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(amdx, "_ipc_host_fd", lambda a, mesh, auto_allow: 99)
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", passthrough=["-p", "hi"])) == 9
    assert _layer(calls)["crossSessionInbound"] == "accept"
    assert amdx.IPC_TEXT_HEADLESS_HOLD not in capsys.readouterr().err


def test_the_hint_follows_the_layer_hold_and_the_host(env, tmp_path, monkeypatch):
    """The hint senders get (#2130 §3.4) is "hold" exactly when a4sx's layer holds; under the host it accepts."""
    monkeypatch.chdir(tmp_path)
    assert amdx._ipc_launch_hint([], None, False, layer_hold=True) == "hold"
    assert amdx._ipc_launch_hint([], None, True, layer_hold=False) == "accept"
    assert amdx._ipc_launch_hint([], None, False) != "hold"
