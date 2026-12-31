"""Grok cells: mesh sends without a per-message yes (12-01;, and yes to asking once at the
cell's start). Grok 1.0.96's reviewer asks before every a4sx_mesh send; a person may allow that one tool for one cell,
once (off by default), and take it back with --grok-ask-before-send. The rule goes only into the cell's own overlay."""
from __future__ import annotations

import os
import pathlib
import stat
import sys
import tomllib
import types

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

CELL = {"name": "grok-m1", "mesh_id": "msh_" + "a" * 32, "instance_id": "ins_" + "a" * 32,
        "base": "https://a4sx.example"}
MCP = {"python": "/usr/bin/python3", "cli": "/opt/a4sx/amdx.py", "cfg": "/s/cfg", "run": "/r/run", "name": "grok-m1"}


@pytest.fixture
def outside(monkeypatch):
    for k in ("A4SX_HARNESS", amdx.MESH_SESSION_ENV):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: False)
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: True)


@pytest.fixture
def stored(monkeypatch):
    """This computer's cell list holds CELL."""
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [dict(CELL)]})


def _args(**kw):
    return types.SimpleNamespace(**dict({"yes": False, "grok_ask_before_send": False}, **kw))


def _answer(monkeypatch, text):
    asked = []

    def inp(prompt=""):
        asked.append(prompt)
        if text is None:
            raise EOFError
        return text
    monkeypatch.setattr("builtins.input", inp)
    return asked


# ---- the overlay -------------------------------------------------------------------------------------------------
def test_off_by_default_no_allow_rule_but_the_ask_guards():
    t = tomllib.loads(amdx._grok_config_toml(MCP))
    assert t["permission"] == {"ask": ["MCPTool(a4sx_mesh__send_message)"]}   # 12-07 security: a person is asked
    assert t["ui"] == {"permission_mode": "ask"}


def test_the_yes_allows_exactly_the_send_tool():
    t = tomllib.loads(amdx._grok_config_toml(MCP, auto_send=True))
    assert t["permission"] == {"allow": ["MCPTool(a4sx_mesh__send_message)"]}
    assert amdx.GROK_AUTO_SEND_RULE == f"MCPTool({amdx.GROK_MESH_MCP_NAME}__send_message)"
    assert t["mcp_servers"][amdx.GROK_MESH_MCP_NAME]["command"] == MCP["python"]   # the rest is unchanged


# ---- the question, the stored yes, the off switch ---------------------------------------------------------------
def test_asked_once_and_a_yes_is_stored(env, outside, monkeypatch, capsys):
    asked = _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    err = capsys.readouterr().err
    assert amdx.GROK_TEXT_AUTO_SEND_ASK.format(cell="grok-m1", prog=amdx.PROG) in err
    assert amdx.GROK_TEXT_AUTO_SEND_ON.format(cell="grok-m1") in err
    p = amdx._grok_auto_send_path()
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    asked.clear()
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True   # the next start: not asked again, said
    assert asked == [] and amdx.GROK_TEXT_AUTO_SEND_ON.format(cell="grok-m1") in capsys.readouterr().err


@pytest.mark.parametrize("answer", ["", "n", "no", "yes please", None])
def test_anything_but_yes_is_no_and_nothing_is_stored(env, outside, monkeypatch, answer):
    _answer(monkeypatch, answer)
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is False
    assert amdx._grok_auto_send_read() == {}


def test_never_asked_with_yes_flag_or_without_a_terminal(env, outside, monkeypatch):
    asked = _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(yes=True), CELL, "grok-m1") is False
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: False)
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is False
    assert asked == []


def test_an_agent_can_never_give_it(env, outside, monkeypatch):
    asked = _answer(monkeypatch, "y")
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is False and asked == []
    with pytest.raises(amdx.ConfigError):
        amdx._grok_auto_send_write("k", {"text": "x"})


def test_the_off_switch_takes_it_back_and_keeps_the_cell(env, outside, monkeypatch, capsys):
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    asked = _answer(monkeypatch, "y")
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [dict(CELL)]})
    assert amdx._grok_ask_before_send(_args(grok_ask_before_send=True, cell="grok-m1", mesh=None)) == 0
    assert amdx._grok_auto_send(_args(grok_ask_before_send=True), CELL, "grok-m1") is False
    assert asked == [] and amdx._grok_auto_send_read() == {}
    capsys.readouterr()
    _answer(monkeypatch, "")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is False   # asked again next time, default no
    assert "Let Grok in «grok-m1»" in capsys.readouterr().err


def test_a_yes_for_another_cell_or_an_older_question_doesnt_count(env, outside, monkeypatch):
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    other = dict(CELL, instance_id="ins_" + "b" * 32)
    _answer(monkeypatch, "")
    assert amdx._grok_auto_send(_args(), other, "grok-m1") is False
    monkeypatch.setattr(amdx, "GROK_TEXT_AUTO_SEND_ASK", amdx.GROK_TEXT_AUTO_SEND_ASK + " (changed)")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is False


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits (chmod 0o666) are not enforced on Windows")
def test_a_store_that_isnt_private_counts_for_nothing(env, outside, monkeypatch):
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    os.chmod(amdx._grok_auto_send_path(), 0o666)   # another account could change it
    assert amdx._grok_auto_send_read() == {}


def test_forgetting_the_cell_drops_the_yes(env, outside, monkeypatch):
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    amdx._cell_consent_forget(CELL)
    assert amdx._grok_auto_send_read() == {}


def test_the_texts():
    assert amdx.GROK_TEXT_AUTO_SEND_ASK.endswith("[y/N]") and "{prog} launch --cell {cell} --grok-ask-before-send" \
        in amdx.GROK_TEXT_AUTO_SEND_ASK
    assert "{path}" in amdx.GROK_TEXT_START   # G3: the Grok that actually starts, and where it came from


# ---- #2561 review ------------------------------------------------------------------------------------------------
def test_the_off_switch_works_without_harness_grok_and_starts_nothing(env, outside, stored, monkeypatch, capsys):
    """B1/B1': G1's own command has no --harness grok: it takes the yes back from this computer's cell list before
    any step of a start (no server, no question, no re-keying), says G4 and starts nothing."""
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    for f in ("_launch_cell", "_cell_start_here", "_mesh_preflight", "_load_config", "_cell_running_first"):
        if hasattr(amdx, f):
            monkeypatch.setattr(amdx, f, lambda *x, **k: (_ for _ in ()).throw(AssertionError("a start step ran")))
    a = types.SimpleNamespace(harness=None, grok_ask_before_send=True, cell="grok-m1", mesh=None)
    assert amdx.cmd_launch(a) == 0
    assert amdx._grok_auto_send_read() == {}
    assert amdx.GROK_TEXT_AUTO_SEND_OFF.format(cell="grok-m1") in capsys.readouterr().err


def test_with_harness_grok_the_start_goes_on_and_says_only_the_first_sentence(env, outside, stored, monkeypatch,
                                                                                capsys):
    """N9: the Grok start goes on after it; G4's "start it as usual" is not said then."""
    amdx._GROK_LAUNCH[0] = True
    try:
        assert amdx._grok_ask_before_send(_args(grok_ask_before_send=True, cell="grok-m1", mesh=None)) is None
    finally:
        amdx._GROK_LAUNCH[0] = False
    err = capsys.readouterr().err
    assert amdx.GROK_TEXT_AUTO_SEND_OFF_GOING.format(cell="grok-m1") in err and "start it as usual" not in err


def test_a_cell_not_stored_here_changes_nothing(env, outside, monkeypatch, capsys):
    """B1': never the server's "start here" path (that re-keys the cell to this computer)."""
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": []})
    monkeypatch.setattr(amdx, "_cell_start_here", lambda *x, **k: (_ for _ in ()).throw(AssertionError("re-keyed")))
    a = types.SimpleNamespace(harness=None, grok_ask_before_send=True, cell="grok-m1", mesh=None)
    assert amdx.cmd_launch(a) == 1
    assert amdx.GROK_TEXT_ASK_NOT_HERE.format(cell="grok-m1") in capsys.readouterr().err


def test_the_flag_without_a_cell_is_never_ignored(env, outside, capsys):
    """N8."""
    a = types.SimpleNamespace(harness=None, grok_ask_before_send=True, cell=None, mesh=None)
    assert amdx.cmd_launch(a) == 2 and amdx.GROK_TEXT_ASK_NEEDS_CELL in capsys.readouterr().err


def test_taking_it_back_works_inside_an_agent_session(env, outside, stored, monkeypatch):
    """S2: an agent may never give the yes, but taking it back is never refused."""
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    assert amdx._grok_ask_before_send(_args(grok_ask_before_send=True, cell="grok-m1", mesh=None)) == 0
    assert amdx._grok_auto_send_read() == {}


def test_a_grok_cells_shell_counts_as_inside_an_agent_session(env, outside, monkeypatch, tmp_path):
    """S1: the overlay keeps A4SX_* out of Grok's commands; its GROK_HOME (or Grok's own environment) gives it away."""
    monkeypatch.setattr(amdx, "_under_a4sx_harness_process", amdx.__dict__["_under_a4sx_harness_process"])
    home = os.path.join(amdx._state_home(), "a4sx", "grok", "grok-m1")
    monkeypatch.setenv("GROK_HOME", home)
    assert amdx._in_a4sx_harness()
    monkeypatch.setenv("GROK_HOME", str(tmp_path / "my-own-grok"))
    assert not amdx._in_a4sx_harness() or os.environ.get("A4SX_HARNESS") == "1"
    monkeypatch.delenv("GROK_HOME")
    env_file = tmp_path / "environ"
    env_file.write_bytes(b"PATH=/usr/bin\0A4SX_HARNESS=1\0")
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(env_file, *a, **k)
                        if str(p).endswith("/environ") else real_open(p, *a, **k))
    assert amdx._proc_env_marks_harness(12345)
    env_file.write_bytes(b"PATH=/usr/bin\0GROK_HOME=" + home.encode() + b"\0")
    assert amdx._proc_env_marks_harness(12345)
    env_file.write_bytes(b"PATH=/usr/bin\0GROK_HOME=/home/me/.grok\0")
    assert not amdx._proc_env_marks_harness(12345)
    # S1': the marker counts only on a process an a4sx cell launch started (never a daemon that outlived its cell)
    src = pathlib.Path(amdx.__file__).read_text()
    assert "if _proc_env_marks_harness(pid) and _proc_parent_is_cell_launch(stat):" in src


def test_a_daemon_that_once_inherited_the_marker_is_not_a_harness(monkeypatch, tmp_path):
    """S1': a tmux/nohup started inside a cell keeps A4SX_HARNESS=1 in its environment; its parent is no launch."""
    files = {"/proc/50/cmdline": b"/usr/bin/tmux\0new\0-d\0", "/proc/60/cmdline":
             b"python3\0/opt/a4sx/amdx.py\0launch\0--cell\0grok-m1\0"}
    real_open = open

    def fake_open(p, *a, **k):
        if str(p) in files:
            import io
            return io.BytesIO(files[str(p)])
        return real_open(p, *a, **k)
    monkeypatch.setattr("builtins.open", fake_open)
    assert not amdx._proc_parent_is_cell_launch(b"99 (tmux) S 50 1 1")
    assert amdx._proc_parent_is_cell_launch(b"99 (grok) S 60 1 1")


def test_a_symlinked_store_counts_for_nothing(env, outside, monkeypatch, tmp_path):
    _answer(monkeypatch, "y")
    assert amdx._grok_auto_send(_args(), CELL, "grok-m1") is True
    p = amdx._grok_auto_send_path()
    real = tmp_path / "elsewhere.json"
    os.replace(p, real)
    try:
        os.symlink(real, p)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink creation requires Developer Mode or SeCreateSymbolicLinkPrivilege")
        raise
    assert amdx._grok_auto_send_read() == {}


def test_the_rule_lands_in_the_overlay_on_disk_and_goes_with_the_flag(env, outside, monkeypatch, tmp_path):
    """S4: through _launch_grok's own overlay write (the second write, with the mesh tools, gets the same flag)."""
    import sys as _sys
    monkeypatch.setattr(amdx, "_grok_preflight", lambda: "/opt/grok/bin/grok")
    monkeypatch.setattr(amdx, "_grok_auth_path", lambda cfg: str(tmp_path / "auth.json"))
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: None)
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, *x, **k: 0)
    _answer(monkeypatch, "y")
    a = _args(mesh_cell=CELL)
    pre = {"name": "grok-m1"}
    assert amdx._launch_grok(a, None, pre) == 0 and pre["grok_auto_send"] is True
    cfg = tomllib.loads(open(os.path.join(pre["grok_home"], "config.toml")).read())
    assert cfg["permission"]["allow"] == [amdx.GROK_AUTO_SEND_RULE]
    a2 = _args(mesh_cell=CELL, grok_ask_before_send=True)
    assert amdx._grok_ask_before_send(a2)
    pre2 = {"name": "grok-m1"}
    assert amdx._launch_grok(a2, None, pre2) == 0 and pre2["grok_auto_send"] is False
    assert tomllib.loads(open(os.path.join(pre2["grok_home"], "config.toml")).read())["permission"] == \
        {"ask": [amdx.GROK_AUTO_SEND_RULE]}   # taken back: the send is asked again (12-07 security)
    src = pathlib.Path(amdx.__file__).read_text()
    assert 'auto_send=bool(pre.get("grok_auto_send")))' in src   # the rewrite with the mesh tools keeps it


def test_the_start_line_names_the_binary(env, outside, monkeypatch, tmp_path, capsys):
    """N6: G3, as printed."""
    monkeypatch.setattr(amdx, "_grok_preflight", lambda: "/opt/grok/bin/grok")
    monkeypatch.setitem(amdx._GROK_PREFLIGHT_VER, "/opt/grok/bin/grok", (1, 0, 96))
    monkeypatch.setattr(amdx, "_grok_auth_path", lambda cfg: str(tmp_path / "auth.json"))
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: None)
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, *x, **k: 0)
    _answer(monkeypatch, "")
    amdx._launch_grok(_args(mesh_cell=CELL), None, {"name": "grok-m1"})
    assert "starting Grok Build 1.0.96 (/opt/grok/bin/grok; experimental) as the cell «grok-m1»" \
        in capsys.readouterr().err


def test_a_grok_cell_environment_carries_no_key_or_token(tmp_path):
    """Grok in a headless run reads /proc/self/environ unasked. A Grok cell gets only its working
    environment (and what --grok-env names); never a sign-in of a4sx, Claude Code, an AI provider or Grok's own, and
    none of the person's other variables (their own exported tokens)."""
    secret = "s3cret-value"
    env = {"PATH": "/usr/bin", "HOME": "/home/me", "LANG": "C.UTF-8", "LC_ALL": "C", "XDG_CONFIG_HOME": "/home/me/.c",
           "TERM": "xterm", "HTTPS_PROXY": "http://proxy:3128", "SSH_AUTH_SOCK": "/run/ssh",
           "SSL_CERT_FILE": "/etc/corp-ca.pem", "MISE_DATA_DIR": "/home/me/.local/share/mise",
           "MISE_GITHUB_TOKEN": secret, "MISE_SOPS_AGE_KEY": secret, "XDG_SECRET_TOKEN": secret, "LC_API_KEY": secret,
           "GITHUB_TOKEN": secret, "AWS_SECRET_ACCESS_KEY": secret, "MY_TOOL_HOME": "/opt/tool",
           "A4SX_TOKEN": secret, "AMDX_TOKEN": secret, "A4SX_MESH_KEY": secret, "EMIT_TOKEN_FILE": "/x",
           "AMDX_DEFAULT_HEADERS": "Authorization: Bearer " + secret,
           "ANTHROPIC_API_KEY": secret, "ANTHROPIC_AUTH_TOKEN": secret, "CLAUDE_CODE_OAUTH_TOKEN": secret,
           "OPENAI_API_KEY": secret, "CODEX_API_KEY": secret, "XAI_API_KEY": secret, "GROK_API_KEY": secret,
           "GROK_HOME": "/elsewhere"}
    for p in amdx.ENV_PREFIXES:
        env[p + "SECRET"] = secret
    child = amdx._grok_child_env(env, "/state/a4sx/grok/c", "/home/me/.grok/auth.json")
    assert secret not in "".join(child.values()), {k: v for k, v in child.items() if secret in v}
    assert set(child) == {"PATH", "HOME", "LANG", "LC_ALL", "XDG_CONFIG_HOME", "TERM", "HTTPS_PROXY", "SSH_AUTH_SOCK",
                          "SSL_CERT_FILE", "MISE_DATA_DIR",
                          "GROK_HOME", amdx.GROK_AUTH_ENV} | {f"GROK_CLAUDE_{x}_ENABLED" for x in amdx.GROK_CLAUDE_OFF}
    assert child["GROK_HOME"] == "/state/a4sx/grok/c" and child[amdx.GROK_AUTH_ENV].endswith("auth.json")   # paths
    named = amdx._grok_child_env(env, "/h", "/a", extra=("MY_TOOL_HOME", "GITHUB_TOKEN"))   # --grok-env: the person's
    assert named["MY_TOOL_HOME"] == "/opt/tool" and named["GITHUB_TOKEN"] == secret            # own choice
    src = pathlib.Path(amdx.__file__).read_text()   # the launch adds only these two to it
    assert 'child_env.update({"XDG_RUNTIME_DIR": hrun, "A4SX_HARNESS": "1"})' in src
    toml = amdx._grok_config_toml(MCP)
    assert 'exclude = ["' + amdx.GROK_AUTH_ENV + '"]' in toml   # auth path excluded; in-cell markers stay visible (#2932)


@pytest.mark.parametrize("name", ["ANTHROPIC_API_KEY", "A4SX_TOKEN", "AMDX_DEFAULT_HEADERS", "XAI_API_KEY", "GROK_X",
                                  "CLAUDE_CODE_OAUTH_TOKEN", "EMIT_TOKEN_FILE", "bad name", "A=B"])
def test_grok_env_never_passes_a_sign_in(env, outside, name, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_grok_preflight", lambda: (_ for _ in ()).throw(AssertionError("started")))
    with pytest.raises(SystemExit) as e:
        amdx._launch_grok(_args(mesh_cell=CELL, grok_env=[name]), None, {"name": "grok-m1"})
    assert "--grok-env can't pass" in str(e.value) and "Nothing was started." in str(e.value)


def test_the_dropped_variables_are_counted_at_start(env, outside, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(amdx, "_grok_preflight", lambda: "/opt/grok/bin/grok")
    monkeypatch.setattr(amdx, "_grok_auth_path", lambda cfg: str(tmp_path / "auth.json"))
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: None)
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, *x, **k: 0)
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    monkeypatch.setenv("MY_TOOL_HOME", "/opt")
    _answer(monkeypatch, "")
    n = sum(1 for k in os.environ if not amdx._grok_env_ok(k, ("MY_TOOL_HOME",)))
    pre = {"name": "grok-m1"}
    amdx._launch_grok(_args(mesh_cell=CELL, grok_env=["MY_TOOL_HOME"]), None, pre)
    assert amdx.GROK_TEXT_ENV_DROPPED.format(n=n) in capsys.readouterr().err and pre["grok_env"] == ("MY_TOOL_HOME",)
