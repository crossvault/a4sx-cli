"""amdx 0.8.0: loopback-only http, profile calls honour the configured base, CLAUDE_CONFIG_DIR,
and Claude Code's exact project-folder encoding."""
from __future__ import annotations

import os
import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli", cache=False)


@pytest.mark.parametrize("host,scheme", [
    ("localhost:18080", "http"), ("127.0.0.1:18080", "http"), ("[::1]:8080", "http"), ("::1", "http"),
    ("agent-mdx.uleak.de", "https"), ("localhost.evil.com", "https"), ("10.0.0.5:8080", "https"),
])
def test_plain_http_only_for_loopback(host, scheme):
    assert amdx._scheme_for(host) == scheme


def test_project_dir_name_matches_claude_code():
    # every non-alphanumeric character becomes '-', exactly like Claude Code's own folder names
    assert amdx._project_dir_name("/root/projects/shop-site/.claude/worktrees/x") == \
        "-root-projects-shop-site--claude-worktrees-x"
    assert amdx._project_dir_name("/a/b.c_d e") == "-a-b-c-d-e"


def test_projects_dir_honours_claude_config_dir(monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/srv/x")
    assert amdx._claude_projects_dir().replace(os.sep, "/") == "/srv/x/projects"
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    assert amdx._claude_projects_dir().replace(os.sep, "/").endswith("/.claude/projects")


def test_profile_commands_use_the_configured_base(monkeypatch):
    seen = []

    def fake_http(method, host, path, token=None, body=None, **kw):
        seen.append(host)
        return 200, {"profile": {}, "profiles": {}, "default": None}

    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:18090"})
    amdx._effective_profile()
    amdx.cmd_profiles(types.SimpleNamespace())
    amdx.cmd_profile(types.SimpleNamespace(name=None, set_default=None, delete=None, set=None,
                                           header=None, flag=None, exports=False, effective=False))
    assert seen and all(h == "localhost:18090" for h in seen), seen      # never the prod default
