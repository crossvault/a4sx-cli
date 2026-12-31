"""After trying a newer build and going back a version, `launch --cell` named the key that build wrote
("ignoring unknown key harness.grok_auth_path") twice: cmd_launch and _launch_cell both read the config. Now each
unknown key is named once per config, in every section; an edited config is named afresh (a long-lived agent host
reads it for hours, #2530 review), and the known keys are unaffected."""
from __future__ import annotations

import json

import pytest

from tests.test_cli_mesh_registry import _run, amdx


CFG = {"version": 1, "harness": {"from_a_newer_build": "x", "claude_path": "/usr/bin/claude"},
       "mesh": {"later_key": 1}, "update": {"other": True}}


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(amdx, "_CONFIG_WARNED", set())
    monkeypatch.setattr(amdx, "_CONFIG_WARNED_OF", [""])


def _lines(err, key):
    return err.count(f"config: ignoring unknown key {key}\n")


def test_each_unknown_key_is_named_once_however_often_the_config_is_read(capsys):
    for _ in range(3):
        out = amdx._validate_config(json.loads(json.dumps(CFG)))
    err = capsys.readouterr().err
    for key in ("harness.from_a_newer_build", "mesh.later_key", "update.other"):
        assert _lines(err, key) == 1, err
    assert out["harness"] == {"claude_path": "/usr/bin/claude"}


def test_the_two_reads_of_launch_cell_name_it_once(tmp_path, monkeypatch, capsys):
    """The real path: the file read through _load_config twice, as cmd_launch and then _launch_cell do."""
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "harness": {"grok_auth_path_from_later": "/x"}}))
    monkeypatch.setenv("A4SX_CONFIG", str(cfg))
    amdx._load_config()
    amdx._load_config()
    assert _lines(capsys.readouterr().err, "harness.grok_auth_path_from_later") == 1


def test_an_edited_config_is_named_afresh(tmp_path, monkeypatch, capsys):
    """#2530 review: the key taken out and put back while the agent host runs is named again."""
    cfg = tmp_path / "config.json"
    monkeypatch.setenv("A4SX_CONFIG", str(cfg))
    with_typo = {"version": 1, "harness": {"claude_pth": "/x"}}
    for doc in (with_typo, {"version": 1}, with_typo):
        cfg.write_text(json.dumps(doc))
        amdx._load_config()
    assert _lines(capsys.readouterr().err, "harness.claude_pth") == 2


def test_a_real_command_still_names_it(tmp_path):
    """Once, not never (in a fresh process)."""
    home = tmp_path / "h"
    home.mkdir()
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "harness": {"from_a_newer_build": "x"}}))
    p = _run(home, "config", "show", A4SX_CONFIG=str(cfg))
    assert p.stderr.count("ignoring unknown key harness.from_a_newer_build") == 1, p.stderr
