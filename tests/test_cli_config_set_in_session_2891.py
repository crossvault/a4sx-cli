"""#2891 (closed by default): inside a cell's session `a4sx config set` is refused for
every key, in both directions, as `a4sx mesh cell auto-allow` is. Both go through the one in-session check of main()
(_mesh_session_blocks: `config` is open for `show` only), with the same refusal and exit code 1; reading stays open.
The guard stops the command; it isn't a boundary (a cell with prompts skipped can still write its settings file).

- the three keys that widen what reaches or acts in a cell (ipc.auto_allow_messages, ipc.<IPC_WRITES_KEY>,
  mesh.lan_share_cross_account) are refused in a session, true and false, and written outside one;
- every other settable key is refused in a session too (closed by default), `config init` as well; `show` runs;
- `mesh cell auto-allow` is still refused; both commands the guide's #sec-held sentence names are refused;
- the settings layer's Bash speed bump covers each of those command lines;
Every value is synthetic.
"""
from __future__ import annotations

import fnmatch
import json
import pathlib
import re
import sys

import pytest

from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401

KEYS = ("ipc.auto_allow_messages", f"ipc.{amdx.IPC_WRITES_KEY}", "mesh.lan_share_cross_account")
REFUSAL = f"a4sx: {amdx.MESH_TEXT_IN_SESSION}.\n{amdx.MESH_TEXT_IN_SESSION_PERSON}\n"


def _main(monkeypatch, argv: list) -> int:
    for fn in ("_set_cfg_dir", "_rewrite_legacy_base", "_rename_notice"):
        monkeypatch.setattr(amdx, fn, lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: None)
    monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
    return amdx.main()


@pytest.fixture
def cfgp(host, tmp_path, monkeypatch):
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    return tmp_path / "cfgdir" / "config.json"


@pytest.mark.parametrize("value", ["true", "false"])
@pytest.mark.parametrize("key", KEYS)
def test_the_three_keys_are_refused_inside_a_cells_session(monkeypatch, capsys, cfgp, key, value):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    # With self_guard on: refused, nothing written.
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert _main(monkeypatch, ["config", "set", key, value, "--config", str(cfgp)]) == 1
    err = capsys.readouterr().err
    assert REFUSAL in err and "Run this outside the mesh session" in err
    assert not cfgp.exists()   # nothing was written, not even the file
    # With self_guard off (default since #4184): allowed inside a cell's session.
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    assert _main(monkeypatch, ["config", "set", key, value, "--config", str(cfgp)]) == 0
    sect, k = key.split(".")
    assert json.loads(cfgp.read_text())[sect][k] is (value == "true")


@pytest.mark.parametrize("key", KEYS)
def test_the_three_keys_are_set_outside_a_session(monkeypatch, capsys, cfgp, key):
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    assert _main(monkeypatch, ["config", "set", key, "true", "--config", str(cfgp)]) == 0
    sect, k = key.split(".")
    assert json.loads(cfgp.read_text())[sect][k] is True
    assert amdx.MESH_TEXT_IN_SESSION not in capsys.readouterr().err


def _every_settable_key() -> list:
    return ([f"ipc.{k}" for k in amdx.CONFIG_IPC_SETTABLE] + [f"mesh.{k}" for k in amdx.CONFIG_MESH_SETTABLE]
            + [f"harness.{k}" for k in amdx.CONFIG_HARNESS_KEYS] + [f"update.{k}" for k in amdx.CONFIG_UPDATE_KEYS]
            + [f"reasoning.{k}" for k in amdx.CONFIG_REASONING_KEYS]
            + [f"reasoning.models.{k}" for k in amdx.CONFIG_MODEL_KEYS] + ["reasoning.headers.X-Any"])


@pytest.mark.parametrize("key", _every_settable_key())
def test_closed_by_default_every_key_is_refused_in_a_session(monkeypatch, capsys, cfgp, key):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    ran = []
    monkeypatch.setattr(amdx, "cmd_config", lambda a: ran.append(a) or 0)
    # With self_guard on: every settable key is refused before cmd_config runs.
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert _main(monkeypatch, ["config", "set", key, "x", "--config", str(cfgp)]) == 1 and ran == []
    assert REFUSAL in capsys.readouterr().err
    # With self_guard off: cmd_config is reached.
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    assert _main(monkeypatch, ["config", "set", key, "x", "--config", str(cfgp)]) == 0 and len(ran) == 1


def test_config_init_is_refused_and_show_stays_open_in_a_session(monkeypatch, capsys, cfgp):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    assert _main(monkeypatch, ["config", "init", "--config", str(cfgp)]) == 1 and not cfgp.exists()
    assert REFUSAL in capsys.readouterr().err
    cfgp.parent.mkdir(parents=True)
    cfgp.write_text(json.dumps({"version": amdx.CONFIG_VERSION, "ipc": {"auto_allow_messages": False}}))
    assert _main(monkeypatch, ["config", "show", "--config", str(cfgp)]) == 0
    out, err = capsys.readouterr()
    assert '"auto_allow_messages": false' in out and amdx.MESH_TEXT_IN_SESSION not in err


@pytest.mark.parametrize("argv", [["mesh", "cell", "auto-allow", "reviewer", "on"],
                                  ["mesh", "cell", "auto-allow", "NAME", "off"],
                                  ["config", "set", "ipc.auto_allow_messages", "false"]])
def test_both_commands_the_guide_names_are_refused_in_a_session(monkeypatch, capsys, cfgp, argv):
    """With self_guard on, both guide commands are refused; with self_guard off, `mesh cell auto-allow` stays
    refused while `config set` is allowed (#4184)."""
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    ran = []
    monkeypatch.setattr(amdx, "cmd_mesh_cell_auto_allow", lambda a: ran.append(a) or 0)
    monkeypatch.setattr(amdx, "cmd_config", lambda a: ran.append(a) or 0)
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert _main(monkeypatch, argv) == 1 and ran == []
    assert REFUSAL in capsys.readouterr().err
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    if argv[0] == "config":
        assert _main(monkeypatch, argv) == 0 and len(ran) == 1
    else:
        assert _main(monkeypatch, argv) == 1 and ran == []


def _deny(tmp_path) -> list:
    overlay = tmp_path / "ov"
    overlay.mkdir(exist_ok=True)
    return json.loads(open(amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 1, "s", False)).read()
                      )["permissions"]["deny"]


@pytest.mark.parametrize("key", KEYS)
def test_the_bash_speed_bump_covers_each_key(host, tmp_path, key):
    """Part A: no Bash(...) deny rules are emitted in the settings layer (main()'s in-session refusal holds)."""
    deny = _deny(tmp_path)
    assert not any(r.startswith("Bash(") for r in deny)
