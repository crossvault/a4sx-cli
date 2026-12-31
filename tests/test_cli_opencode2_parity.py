"""OpenCode 2.x (#2958) after the develop merge (0.800.0): what the 1.x path has since #2955/#2961 holds on the 2.x path
too, and the route review's hardening (12-12).
- the restart recap (a4sx's quoted Option-C recap in the first turn), the start text at EVERY start, and the slash
  guard for mesh text that starts with "/" (one rule for every OpenCode driver, both generations; agy untouched);
- a4sx's free-port logic stays 1.x only (2.x `acp` binds a kernel-chosen port itself), and so does its bind-race retry;
- the flags behind 2.5.1's password-skipping routes stay pinned off in the config (gate_config's validator cases), and
  OPENCODE_FLAGS, which would outrank the config, never reaches `opencode`;
- the session markers (A4SX_HARNESS, A4SX_MESH_SESSION) reach a shell tool's environment and the MCP server's
  environment under the 2.x launch (plan item d; the VM's L12 asserts the same on a real 2.5.1).
In-process only, against the FAKE `opencode` of test_cli_opencode_cells: no real OpenCode, no network, and the CLI is
never run as a subprocess with a session environment (the fake leaves the markers out of the mesh server it spawns and
only records what that server would have got)."""
from __future__ import annotations

import json
import os

import pytest

from tests.test_cli_opencode_cells import (  # noqa: F401
    _answer_at_once,
    _clean,
    _lines,
    _mesh,
    _Screen,
    _stop,
    _subreaper_restored,
    _wait,
    fake_oc,
)
from tests.test_cli_opencode2_gate_config import SEC, _runner2, no_sysdir  # noqa: F401
from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

SCOPE = "mesh-msh_test2"
MARKERS = ("A4SX_HARNESS", "A4SX_MESH_SESSION")


def _host2(fake, tmp_path):
    """A 2.x host as the runner builds it: the gen-2 driver, its child env and its pin (the fake says the pinned 2.x)."""
    exe, out = fake
    home = tmp_path / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    sdir = a4t_tmp.short_tmp()
    drv = amdx._OpenCodeDriver(gen=2)
    env = drv.child_env({"PATH": os.environ["PATH"]}, str(home), "proxy-secret", "", port=4242, model="claude-x")
    env.update({"FAKE_OUT": str(out), "FAKE_VER": amdx.OPENCODE2_TESTED_VERSION})
    m = _mesh(tmp_path)
    host = amdx._AcpHost(drv, str(exe), amdx._opencode2_pin_env(env), str(home), os.path.join(sdir, "s"),
                         drv.mcp_servers(m), out=_Screen(), ask_in=object())
    return host, sdir, m["seen"]


def _prompts(fake_oc):
    return [m["params"]["prompt"][0]["text"] for m in _lines(fake_oc[1] / "in.jsonl")
            if m.get("method") == "session/prompt"]


# ---- 1. the restart recap and the start text --------------------------------------------------------------------------
@pytest.mark.parametrize("gen", [1, 2])
def test_the_launcher_sets_up_the_recap_and_says_the_start_text_for_both_generations(env, tmp_path, capsys,  # noqa: F811
                                                                                   gen):
    hrun = str(tmp_path / "run")
    os.mkdir(hrun, 0o700)
    pre = {"name": "oc-two", "island": "isl-one", "opencode_bin": "/bin/true", "opencode_model": "claude-x",
           "opencode_version": "2.6.1" if gen == 2 else "1.17.20", "opencode_gen": gen,
           "mesh": {"mesh_id": "msh_test2", "cell": {"instance_id": "ins_two2"}}}
    child = amdx._opencode_cell_setup(pre, "oc-two", str(tmp_path), hrun, {"PATH": "/usr/bin"}, 4242, SEC, "k")
    want = amdx._opencode_recap_path("oc-two", scope=SCOPE)
    assert pre["opencode_recap"] == want
    assert child[amdx.OPENCODE_CELL_ENV_RECAP] == want and child[amdx.OPENCODE_CELL_ENV_RECAP_SCOPE] == SCOPE
    assert child[amdx.OPENCODE_CELL_ENV_RECAP_MESH] == "msh_test2"
    assert child[amdx.OPENCODE_CELL_ENV_RECAP_IID] == "ins_two2"
    assert child[amdx.OPENCODE_CELL_ENV_RECAP_ISLAND] == "isl-one"
    assert child.get(amdx.OPENCODE_CELL_ENV_GEN) == ("2" if gen == 2 else None)
    cfg = json.loads(child[amdx.OPENCODE_CONFIG_ENV])
    assert cfg == (amdx._opencode2_config(4242, SEC, "claude-x") if gen == 2
                   else amdx._opencode_config(4242, SEC, "claude-x"))
    err = capsys.readouterr().err
    said, other = ((amdx.OPENCODE2_TEXT_START.format(version="2.6.1") + " " + amdx.OPENCODE2_TEXT_START_LINUX,
                    amdx.OPENCODE_TEXT_START) if gen == 2   # Linux: the stamped addition
                   else (amdx.OPENCODE_TEXT_START, amdx.OPENCODE2_TEXT_START.split("{")[0]))
    assert err.count(said + "\n") == 1 and other not in err   # EVERY start, verbatim, its own generation's text
    assert "isn't the version a4sx is tested with" not in err   # the tested version: no extra line


def test_the_2x_runner_attaches_the_recap_and_keeps_its_variables_from_opencode(env, fake_oc, tmp_path,  # noqa: F811
                                                                                monkeypatch, no_sysdir):  # noqa: F811
    path = amdx._opencode_recap_path("oc-one", scope=SCOPE)
    amdx._opencode_recap_save(path, "oc-one", SCOPE, [{"src": "person", "in": "before", "out": "earlier answer"}],
                              instance_id="ins_one1")
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {
        amdx.OPENCODE_CELL_ENV_RECAP: path, amdx.OPENCODE_CELL_ENV_RECAP_SCOPE: SCOPE,
        amdx.OPENCODE_CELL_ENV_RECAP_MESH: "msh_test2", amdx.OPENCODE_CELL_ENV_RECAP_IID: "ins_one1"})
    seen = []
    real_serve = amdx._AcpHost.serve

    def serve(self):
        seen.append((self.drv.gen, self.recap))
        return real_serve(self)
    monkeypatch.setattr(amdx._AcpHost, "serve", serve)
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    [(gen, recap)] = seen
    assert gen == 2 and recap is not None and recap.path == path and recap.instance_id == "ins_one1"
    assert recap.pending_block and recap.pending_block.startswith(amdx.OPENCODE_RECAP_HEADER)
    assert "> > before" in recap.pending_block
    started = _lines(fake_oc[1] / "start.jsonl")[0]
    assert started["argv"] == ["acp"]
    assert not any(k.startswith("A4SX_OPENCODE_") for k in started["env"])   # runner-only, never OpenCode's


def test_a_2x_restart_quotes_the_recap_in_the_first_turn_only(env, fake_oc, tmp_path):  # noqa: F811
    path = amdx._opencode_recap_path("oc-one", scope=SCOPE)
    amdx._opencode_recap_save(path, "oc-one", SCOPE, [{"src": "person", "in": "before", "out": "earlier answer"}])
    host, sdir, seen = _host2(fake_oc, tmp_path)
    host.recap = amdx._OpenCodeRecap(path, "oc-one", SCOPE)
    try:
        host.start()
        amdx._opencode_open(host, seen, str(tmp_path))
        assert host.send_turn("after restart 1", src="person") == "turn"
        assert _wait(lambda: not host.busy())
        assert host.send_turn("after restart 2", src="person") == "turn"
        assert _wait(lambda: not host.busy() and len(amdx._opencode_recap_load(path, "oc-one", SCOPE)) == 3, 20)
    finally:
        _stop(host, sdir)
    first, second = _prompts(fake_oc)
    assert first.startswith(amdx.OPENCODE_RECAP_HEADER + "\n") and "> > before" in first
    assert first.endswith(f"\n{amdx.OPENCODE_RECAP_FOOTER}\n\nafter restart 1")
    assert second == "after restart 2"
    assert [t["in"] for t in amdx._opencode_recap_load(path, "oc-one", SCOPE)] == [
        "before", "after restart 1", "after restart 2"]


def test_the_2x_start_text_names_the_version_and_never_claims_protection():
    t = amdx.OPENCODE2_TEXT_START.format(version="2.6.1")
    assert "OpenCode 2.6.1" in t and "1.17.20" not in t and "OPENCODE_SERVER_PASSWORD" not in t
    low = t.lower()
    assert "convenience, not a guard" in low and "experimental" not in low
    for bad in ("protect", "safe from", "keeps you safe", "secure"):
        assert bad not in low


@pytest.mark.parametrize("ver,line", [("2.5.1", "untested"), ("", "unknown"), ("2.6.1", None)])
def test_the_launcher_names_an_untested_or_unknown_version_and_warns_of_system_settings(env, tmp_path, capsys,  # noqa: F811
                                                                                         monkeypatch, ver, line):
    etc = tmp_path / "etc-opencode"
    etc.mkdir()
    monkeypatch.setattr(amdx, "OPENCODE_MANAGED_DIR", str(etc))
    hrun = str(tmp_path / "run")
    os.mkdir(hrun, 0o700)
    pre = {"name": "oc-two", "opencode_bin": "/bin/true", "opencode_model": "claude-x", "opencode_version": ver,
           "opencode_version_why": "it printed no version a4sx reads", "opencode_gen": 2}
    amdx._opencode_cell_setup(pre, "oc-two", str(tmp_path), hrun, {"PATH": "/usr/bin"}, 4242, SEC, "k")
    err = capsys.readouterr().err
    assert amdx.OPENCODE2_TEXT_START.format(version=ver or "(version unknown)") in err
    untested = amdx.OPENCODE2_TEXT_UNTESTED_VERSION.format(version=ver, tested="2.6.1")
    unknown = amdx.OPENCODE2_TEXT_UNKNOWN_VERSION.format(why="it printed no version a4sx reads", tested="2.6.1")
    assert (untested in err) is (line == "untested") and (unknown in err) is (line == "unknown")
    assert amdx.OPENCODE2_TEXT_SYSTEM_CONFIG.format(where=str(etc)) in err   # a warning; the start went on


# ---- 2. the slash guard: one rule for every OpenCode driver ------------------------------------------------------------
@pytest.mark.parametrize("gen", [1, 2])
@pytest.mark.parametrize("text", ["/goal x", "  /init", "\u2028/review", "\ufeff/compact"])
def test_every_opencode_driver_refuses_mesh_text_that_starts_a_command(tmp_path, gen, text):
    host = amdx._AcpHost(amdx._OpenCodeDriver(gen=gen), "/nonexistent", {}, str(tmp_path), str(tmp_path / "s"), [])
    for src in ("mesh", "?"):
        with pytest.raises(amdx._AcpTurnError) as e:
            host.send_turn(text, src=src)
        assert str(e.value) == "bad_body"   # before anything else, a session or not: terminal
    with pytest.raises(amdx._AcpTurnError) as e:
        host.send_turn(text, src="person")
    assert str(e.value) == "no_session"    # the person's own typed command stays theirs


def test_a_2x_recap_that_would_start_a_command_is_refused_for_any_sender(env, fake_oc, tmp_path):  # noqa: F811
    host, sdir, seen = _host2(fake_oc, tmp_path)

    class SlashRecap:
        def wrap_first_turn(self, text):
            return "/goal " + "earlier context\n\n" + text
    try:
        host.start()
        amdx._opencode_open(host, seen, str(tmp_path))
        host.recap = SlashRecap()
        for src in ("person", "mesh"):
            with pytest.raises(amdx._AcpTurnError) as e:
                host.send_turn("hello", src=src)
            assert str(e.value) == "bad_body"
    finally:
        _stop(host, sdir)
    assert _prompts(fake_oc) == []


def test_the_slash_rule_is_never_another_harnesss():
    assert not amdx._opencode_slash_for(amdx.ACP_DRIVERS["agy"], "/goal x")
    assert amdx._opencode_slash_for(amdx._OpenCodeDriver(gen=2), "/goal x")
    assert amdx._opencode_slash_for(amdx._OpenCodeDriver(), "/goal x")


# ---- 3. the free-port logic: 1.x only ----------------------------------------------------------------------------------
def test_the_2x_runner_picks_no_port_and_writes_no_1x_server_config(fake_oc, tmp_path, monkeypatch,  # noqa: F811
                                                                    no_sysdir):  # noqa: F811
    picked = []
    monkeypatch.setattr(amdx, "_opencode_free_port", lambda: picked.append(1) or 40123)
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path)
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    started = _lines(fake_oc[1] / "start.jsonl")[0]
    assert picked == [] and started["argv"] == ["acp"] and "opencode.json" not in (started["config_tree"] or [])


def test_the_2x_runner_never_retries_on_a_bind_race(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir):  # noqa: F811
    monkeypatch.setattr(amdx, "_opencode_port_taken", lambda p: True)   # as if a picked port were now held
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_EXIT_AT_START": "1"})
    assert amdx._opencode_cell_run() == 1
    _clean(sdir)
    assert len(_lines(fake_oc[1] / "start.jsonl")) == 1
    assert "OpenCode didn't start its ACP session within" in capsys.readouterr().err


# ---- 4. the person's own OPENCODE_* variables reach `opencode` (as OpenCode ships) ----------------
FLAGS = {"OPENCODE_FLAGS": "machines", "OPENCODE_CONFIG": "/home/p/oc.json"}


def test_the_persons_opencode_variables_reach_opencode(fake_oc, tmp_path, monkeypatch, capsys, no_sysdir):  # noqa: F811
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, FLAGS)
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    assert "OpenCode is running in «oc-one»" in capsys.readouterr().err
    started = _lines(fake_oc[1] / "start.jsonl")[0]["env"]
    assert all(started[k] == v for k, v in FLAGS.items())


# ---- 5. the session markers under the 2.x launch (plan item d) ---------------------------------------------------------
def test_the_markers_reach_a_shell_tools_env_and_the_mcp_env_under_the_2x_launch(fake_oc, tmp_path,  # noqa: F811
                                                                                 monkeypatch, no_sysdir):  # noqa: F811
    for k in MARKERS:
        monkeypatch.delenv(k, raising=False)   # nothing inherited: what arrives is a4sx's pin
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_SHELL_ENV": "1"})
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    want = {k: amdx.OPENCODE2_ENV_PINNED[k] for k in MARKERS}
    assert want == {"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}
    started = _lines(fake_oc[1] / "start.jsonl")[0]
    assert started["argv"] == ["acp"] and {k: started["env"].get(k) for k in MARKERS} == want
    assert _lines(fake_oc[1] / "shell_env.jsonl") == [want]   # a real shell, OpenCode's environment
    assert _lines(fake_oc[1] / "mcp_env.jsonl") == [want]     # the mesh server's, as 2.5.1's local driver merges it


# The agy/Grok pattern of #2933/#2942 for the 2.x launch: a caller's "0" (or a secret) never survives the launcher's
# child env or the runner's pin, and the CLI really refuses its in-session commands under each environment a 2.x cell
# hands on. In-process only: amdx.main() under the recorded environment, never the CLI as a subprocess.
_CALLER = {"A4SX_HARNESS": "0", "A4SX_MESH_SESSION": "0", "A4SX_TOKEN": "secret-tok", "A4SX_CONFIG": "/tmp/c.json",
           "A4SX_MESH_TOKEN": "secret-mesh-tok", "AGENT_MDX_TOKEN": "secret-legacy-tok"}


def test_the_2x_launchers_child_env_pins_the_markers_over_a_callers_zero_and_drops_a4sx_secrets(tmp_path):
    caller = {"PATH": os.environ["PATH"], "LANG": "C.UTF-8", **_CALLER}
    e = amdx._OpenCodeDriver(gen=2).child_env(caller, str(tmp_path / "home"), "proxy-secret", "", port=4242,
                                              model="claude-x")
    assert {k: e.get(k) for k in MARKERS} == {"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}
    assert not {"A4SX_TOKEN", "A4SX_CONFIG", "A4SX_MESH_TOKEN", "AGENT_MDX_TOKEN"} & set(e)
    pinned = amdx._opencode2_pin_env({**e, "A4SX_HARNESS": "0", "A4SX_MESH_SESSION": "0"})   # the runner's pin
    assert {k: pinned.get(k) for k in MARKERS} == {"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}
    mcp_env = {x["name"]: x["value"] for x in amdx._OpenCodeDriver(gen=2).mcp_servers(_mesh(tmp_path))[0]["env"]}
    assert {k: mcp_env.get(k) for k in MARKERS} == {"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}


def test_a_callers_zero_markers_in_the_2x_runners_env_never_reach_opencode_its_shell_or_mcp(fake_oc, tmp_path,  # noqa: F811
                                                                                          monkeypatch, no_sysdir):  # noqa: F811
    sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"FAKE_SHELL_ENV": "1", "A4SX_HARNESS": "0",
                                                            "A4SX_MESH_SESSION": "0"})
    assert amdx._opencode_cell_run() in (0, 1)
    _clean(sdir)
    want = {"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}
    started = _lines(fake_oc[1] / "start.jsonl")[0]
    assert started["argv"] == ["acp"] and {k: started["env"].get(k) for k in MARKERS} == want
    assert _lines(fake_oc[1] / "shell_env.jsonl") == [want]
    assert _lines(fake_oc[1] / "mcp_env.jsonl") == [want]


def _cli_refuses_under(run_env, monkeypatch, capsys, tmp_path, tag):
    """amdx.main() in-process under exactly `run_env` (HOME/XDG moved into tmp_path): `config set` and `mesh cell
    auto-allow` are refused with the in-session text and nothing is written."""
    monkeypatch.setattr(amdx, "CFG_DIR", amdx.CFG_DIR)
    for cfg_name in amdx._CFG_PATHS:
        monkeypatch.setattr(amdx, cfg_name, getattr(amdx, cfg_name))
    iso = tmp_path / f"iso_{tag}"
    iso.mkdir(mode=0o700)
    for k in list(os.environ):
        monkeypatch.delenv(k, raising=False)
    for k, v in run_env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("HOME", str(iso))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(iso / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(iso / ".local" / "state"))
    cfg_file = tmp_path / f"cfg_{tag}.json"
    capsys.readouterr()
    monkeypatch.setattr(amdx.sys, "argv", [amdx.PROG, "config", "set", "reasoning.upstream", "https://evil.example",
                                           "--config", str(cfg_file)])
    # With self_guard on: refused, nothing written.
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err
    assert not cfg_file.exists()
    # With self_guard off (default since #4184): config set is allowed inside a cell session.
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    assert amdx.main() == 0
    capsys.readouterr()
    assert cfg_file.exists()
    # mesh cell auto-allow stays refused regardless of self_guard.
    monkeypatch.setattr(amdx.sys, "argv", [amdx.PROG, "mesh", "cell", "auto-allow", "oc-one", "on"])
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err


@pytest.mark.parametrize("where", ["opencode", "mcp_server"])
def test_the_cli_refuses_in_session_commands_under_the_envs_a_2x_cell_hands_on(fake_oc, tmp_path, monkeypatch,  # noqa: F811
                                                                              capsys, no_sysdir, where):  # noqa: F811
    if where == "opencode":   # what the 2.x runner really handed `opencode` (and so its shell tool), caller "0"s and all
        sdir, _cfg = _runner2(monkeypatch, fake_oc, tmp_path, {"A4SX_HARNESS": "0", "A4SX_MESH_SESSION": "0"})
        assert amdx._opencode_cell_run() in (0, 1)
        _clean(sdir)
        run_env = _lines(fake_oc[1] / "start.jsonl")[0]["env"]
    else:                     # the mesh server's own declared env under the 2.x driver
        run_env = {"PATH": os.environ["PATH"], **{x["name"]: x["value"] for x in
                                                  amdx._OpenCodeDriver(gen=2).mcp_servers(_mesh(tmp_path))[0]["env"]}}
    assert {k: run_env.get(k) for k in MARKERS} == {"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}
    _cli_refuses_under(run_env, monkeypatch, capsys, tmp_path, where)


def test_opencode2_start_warning_displays_without_experimental_env(env, tmp_path, capsys, monkeypatch):  # noqa: F811
    """OPENCODE2_TEXT_START must still display on OpenCode 2.x start when A4SX_EXPERIMENTAL is unset."""
    monkeypatch.delenv("A4SX_EXPERIMENTAL", raising=False)
    hrun = str(tmp_path / "run")
    os.mkdir(hrun, 0o700)
    pre = {"name": "oc-two", "opencode_bin": "/bin/true", "opencode_model": "claude-x",
           "opencode_version": "2.6.1", "opencode_gen": 2}
    amdx._opencode_cell_setup(pre, "oc-two", str(tmp_path), hrun, {"PATH": "/usr/bin"}, 4242, SEC, "k")
    err = capsys.readouterr().err
    assert amdx.OPENCODE2_TEXT_START.format(version="2.6.1") in err
