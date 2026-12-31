"""Tests for the removed `PreToolUse` guard in the legacy Python Antigravity plugin.

Covers:
- `integrations/antigravity/a4sx-mesh/hooks.json` contains no `PreToolUse` hook (`{}`).
- `integrations/antigravity/a4sx-mesh/README.md` omits the removed `PreToolUse` guard section.
- `integrations/antigravity/a4sx-mesh/scripts/pre_tool_guard.py` remains on disk as a silent
  exit-0 no-op stub (0 bytes stdout/stderr, no file writes) so any previously installed
  `hooks.json` entry pointing to it never blocks tool calls — across valid JSON, protected
  paths, malformed stdin, huge input, missing/relative/mismatched `PLUGIN_ROOT`, and the
  legacy `runpy.run_path` launcher invocation.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / "integrations" / "antigravity" / "a4sx-mesh"
SCRIPTS_DIR = PLUGIN_DIR / "scripts"
GUARD_PATH = SCRIPTS_DIR / "pre_tool_guard.py"


def test_hooks_json_has_no_pre_tool_use_and_readme_omits_guard():
    """`hooks.json` registers no `PreToolUse` hook and `README.md` no longer documents the removed guard."""
    hooks_raw = (PLUGIN_DIR / "hooks.json").read_text(encoding="utf-8")
    hooks = json.loads(hooks_raw)
    assert hooks == {}
    assert "PreToolUse" not in hooks_raw
    assert "a4sx-mesh-guard" not in hooks_raw
    assert GUARD_PATH.is_file()

    readme = (PLUGIN_DIR / "README.md").read_text(encoding="utf-8")
    assert "PreToolUse" not in readme
    assert "pre_tool_guard.py" not in readme
    assert "Block-only guardrails" not in readme
    assert "Protected-path" not in readme


@pytest.mark.parametrize(
    "stdin_bytes",
    [
        json.dumps({"toolCall": {"id": "t1", "name": "read_file", "args": {"Path": "/tmp/safe.txt"}}, "cwd": "/tmp"}).encode("utf-8"),
        json.dumps({"toolCall": {"id": "t2", "name": "read_file", "args": {"Path": "/home/u/.claude/.credentials.json"}}, "cwd": "/home/u/.claude"}).encode("utf-8"),
        json.dumps({"toolCall": {"id": "t3", "name": "run_command", "args": {"CommandLine": "rm -rf /run/user/1000/a4sx-agy/c1"}}, "cwd": "/tmp"}).encode("utf-8"),
        json.dumps({"toolCall": {"id": "t4", "name": "write_file", "args": {"Path": str(GUARD_PATH), "Content": "x"}}, "cwd": ""}).encode("utf-8"),
        b"",
        b"not-json",
        b"[]",
        b"{}",
        b'{"toolCall": {"name": "read_file", "args": "bad"}}',
        b"\xff\xfe\x00\x01",
        b"[" * 50_000 + b"1" + b"]" * 50_000,
        b'{"toolCall": {"id": "t-big", "name": "write_file", "args": {"Content": "' + b"a" * (3 * 1024 * 1024) + b'"}}}',
    ],
    ids=[
        "safe-read", "claude-creds", "runtime-rm", "guard-self-write",
        "empty", "not-json", "empty-array", "empty-obj", "bad-args",
        "binary-garbage", "deep-nesting", "huge-3mib",
    ],
)
def test_pre_tool_guard_noop_silent_exit_zero_all_payloads(stdin_bytes):
    """`pre_tool_guard.py` always exits 0 with 0 bytes on stdout and stderr regardless of stdin."""
    res = subprocess.run(
        [sys.executable, "-I", str(GUARD_PATH)],
        input=stdin_bytes,
        capture_output=True,
        timeout=15,
    )
    assert res.returncode == 0
    assert res.stdout == b""
    assert res.stderr == b""


@pytest.mark.parametrize(
    "plugin_root",
    [
        None,
        "",
        ".",
        "./",
        "relative/plugin/root",
        r"\foo",
        "/nonexistent/wrong/plugin/root",
        str(PLUGIN_DIR),
    ],
)
def test_pre_tool_guard_noop_ignores_plugin_root_variants(plugin_root):
    """Missing, empty, relative, drive-less, or mismatched `PLUGIN_ROOT` never causes a non-zero exit or output."""
    env = {k: v for k, v in os.environ.items() if k != "PLUGIN_ROOT"}
    if plugin_root is not None:
        env["PLUGIN_ROOT"] = plugin_root
    payload = json.dumps({"toolCall": {"id": "t-pr", "name": "read_file", "args": {"Path": "/home/u/.claude/settings.json"}}, "cwd": "/tmp"}).encode("utf-8")
    res = subprocess.run(
        [sys.executable, "-I", str(GUARD_PATH)],
        input=payload,
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert res.returncode == 0
    assert res.stdout == b""
    assert res.stderr == b""


def test_pre_tool_guard_noop_legacy_hooks_runpy_launcher_and_no_side_effects(tmp_path):
    """An existing installed `hooks.json` calling `pre_tool_guard.py` via `runpy.run_path` exits 0 silently with zero FS side effects."""
    legacy_code = (
        "import os,runpy,sys;"
        "r=os.environ['PLUGIN_ROOT'];"
        "sys.exit(1) if not ((os.path.splitdrive(r)[0] if os.name=='nt' else True) and os.path.isabs(r)) "
        "else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"
    )
    env = dict(os.environ, PLUGIN_ROOT=str(PLUGIN_DIR))
    payload = json.dumps({
        "toolCall": {"id": "t-legacy", "name": "run_command", "args": {"CommandLine": "cat ~/.claude/.credentials.json"}},
        "cwd": str(tmp_path),
    }).encode("utf-8")
    res = subprocess.run(
        [sys.executable, "-I", "-c", legacy_code],
        input=payload,
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        timeout=15,
    )
    assert res.returncode == 0
    assert res.stdout == b""
    assert res.stderr == b""
    assert list(tmp_path.iterdir()) == []
