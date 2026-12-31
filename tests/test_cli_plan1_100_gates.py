"""CLI 1.0.0 Plan 1 Gates 2, 3, 4, and 7 unit tests."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest
from tests._builders import load_python_module

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI = REPO / "cli" / "amdx.py"
amdx = load_python_module(CLI, "amdx_plan1_100_gates", cache=False)


def _run_cli(tmp_path: pathlib.Path, *args: str, prog: str = "a4sx.py", extra_env: dict[str, str] | None = None):
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    target = d / prog
    if not target.exists():
        target.write_bytes(CLI.read_bytes())
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX_", "AGENT_MDX_", "AMDX_"))}
    env.update({
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / "c"),
        "XDG_STATE_HOME": str(home / "s"),
        "LOCALAPPDATA": str(home / "s"),
        "APPDATA": str(home / "a"),
    })
    if extra_env:
        env.update(extra_env)
    return subprocess.run([sys.executable, str(target), *args], env=env, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("args", [
    ("mesh", "list", "--island"),
    ("mesh", "list", "--island", "isl-1"),
    ("mesh", "peers"),
    ("mesh", "peers", "msh_abc", "--island", "isl-1"),
    ("mesh", "peers", "msh_abc", "--registry", "/tmp/r"),
    ("mesh", "pair", "--base", "https://example.org"),
    ("push", "--tag", "t1"),
    ("push", "--id", "id1"),
    ("push", "--desc", "d1"),
])
def test_gate2_removed_flags_exit_2(tmp_path, args):
    r = _run_cli(tmp_path, *args)
    assert r.returncode == 2, (args, r.returncode, r.stderr)


def test_gate3_agent_mdx_env_warns_once_and_respects_suppression(monkeypatch, capsys):
    for k in ("A4SX_BASE", "AGENT_MDX_BASE", "A4SX_HINTS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(sys, "argv", ["a4sx", "version"])
    amdx._LEGACY_ENV_WARNED.clear()
    monkeypatch.setenv("AGENT_MDX_BASE", "staging.example")

    # First read emits exact stamped warning once; second read does not repeat.
    assert amdx._env_src("BASE") == ("AGENT_MDX_BASE", "staging.example")
    assert amdx._env_src("BASE") == ("AGENT_MDX_BASE", "staging.example")
    err = capsys.readouterr().err.splitlines()
    assert err == ["a4sx: note: AGENT_MDX_BASE is deprecated; use A4SX_BASE instead."]

    # Suppressed with A4SX_HINTS=0.
    amdx._LEGACY_ENV_WARNED.clear()
    monkeypatch.setenv("A4SX_HINTS", "0")
    assert amdx._env_src("BASE") == ("AGENT_MDX_BASE", "staging.example")
    assert capsys.readouterr().err == ""

    # Suppressed with --json.
    monkeypatch.delenv("A4SX_HINTS", raising=False)
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "list", "--json"])
    assert amdx._env_src("BASE") == ("AGENT_MDX_BASE", "staging.example")
    assert capsys.readouterr().err == ""

    # Not emitted when A4SX_BASE is set.
    monkeypatch.setattr(sys, "argv", ["a4sx", "version"])
    monkeypatch.setenv("A4SX_BASE", "primary.example")
    assert amdx._env_src("BASE") == ("A4SX_BASE", "primary.example")
    assert capsys.readouterr().err == ""


def test_gate3_login_help_omits_agent_mdx_base(tmp_path):
    r = _run_cli(tmp_path, "login", "--help")
    assert r.returncode == 0
    assert "$A4SX_BASE" in r.stdout
    assert "AGENT_MDX_BASE" not in r.stdout


def test_gate4_and_gate7_top_level_help(tmp_path):
    r = _run_cli(tmp_path, "--help", prog="a4sx.py")
    assert r.returncode == 0
    assert "formerly agent-mdx" not in r.stdout
    assert "`amdx` is the same command" not in r.stdout
    assert "history and teamwork for your AI agent sessions" in r.stdout
    assert "browser cells (experimental, outside 1.x SemVer)" in r.stdout
    assert "(experimental, outside 1.x SemVer) serve this host's cells" in r.stdout
    assert "(experimental/internal, outside 1.x SemVer) settings of this host" in r.stdout

    # Legacy amdx wrapper still works and shows its migration alias note.
    r_amdx = _run_cli(tmp_path, "--help", prog="amdx.py")
    assert r_amdx.returncode == 0
    assert "`amdx` is now `a4sx`; both names work" in r_amdx.stdout
