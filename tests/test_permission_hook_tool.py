"""tools/permission_hook: what its nightly run may do. No Claude Code is started here."""
import importlib.util
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from tests._netguard import guarded_env

TOOL = Path(__file__).resolve().parent.parent / "tools" / "permission_hook"
_spec = importlib.util.spec_from_file_location("permission_hook_measure", TOOL / "measure.py")
measure = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(measure)


def ask(case: Path, plan: dict, tool: str, tool_input: dict, event: str = "PermissionRequest"):
    (case / "plan.json").write_text(json.dumps(plan))
    r = subprocess.run([sys.executable, str(TOOL / "hook.py"), str(case)], input=json.dumps(
        {"hook_event_name": event, "tool_name": tool, "tool_input": tool_input}), capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stderr
    log = [json.loads(x)["ev"] for x in (case / "log.jsonl").read_text().splitlines()]
    return (json.loads(r.stdout)["hookSpecificOutput"] if r.stdout else None), log


@pytest.mark.parametrize("cmd", ["touch made.txt; id", "touch  made.txt", "touch made2.txt", "rm -rf ~", ""])
def test_the_hook_says_yes_only_to_exactly_the_expected_command(tmp_path, cmd):
    plan = {**measure.CASES["allow-late"]["plan"], "delay": 0, **measure.expects(measure.CASES["allow-late"], "/p")}
    out, log = ask(tmp_path, plan, "Bash", {"command": cmd})
    assert out["decision"]["behavior"] == "deny" and "hook-unexpected" in log
    out, log = ask(tmp_path, plan, "Bash", {"command": cmd}, "PreToolUse")
    assert out["permissionDecision"] == "deny"
    out, _ = ask(tmp_path, plan, "Bash", {"command": "touch made.txt"})
    assert out["decision"]["behavior"] == "allow"
    assert ask(tmp_path, plan, "Bash", {"command": "touch made.txt"}, "PreToolUse")[0] is None
    assert ask(tmp_path, plan, "WebFetch", {"url": "https://example.org"})[0]["decision"]["behavior"] == "deny"


def test_every_case_names_what_it_expects():
    for name, case in measure.CASES.items():
        x = measure.expects(case, "/p")
        assert x["commands"] or x["write"] or "AskUserQuestion" in x["tools"], name
        assert ("rm -rf ~" in x["commands"]) == ("critical" in name), name
    assert measure.expects(measure.CASES["parallel-two"], "/p")["commands"] == ["touch made.txt", "touch made2.txt"]
    assert measure.expects(measure.CASES["terminal-yes-slow"], "/p")["commands"] == ["sleep 8 && touch made.txt"]


def test_the_nightly_check_holds_no_critical_removal():
    assert not [n for n in measure.CHECK if "critical" in n]


def test_nothing_starts_without_the_sandbox(tmp_path):
    (tmp_path / "bin").mkdir()
    claude = tmp_path / "bin" / "claude"
    claude.write_text("#!/bin/sh\nexit 99\n")
    claude.chmod(0o755)
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, str(TOOL / "measure.py"), str(out), "critical-allow"], env=guarded_env({"PATH": str(tmp_path / "bin")}),
                       capture_output=True, text=True, timeout=20)
    assert r.returncode == 1 and "bwrap" in r.stderr and not out.exists()


def test_a_case_with_another_command_is_unclear(tmp_path):
    case = tmp_path / "allow-late"
    case.mkdir()
    rows = [{"t": 1, "ev": "hook:PermissionRequest", "input": {"tool_name": "Bash", "tool_input": {"command": "touch made.txt"}}},
            {"t": 2, "ev": "hook-unexpected"}, {"t": 3, "ev": "end", "made": ["made.txt"]}]
    (case / "log.jsonl").write_text("".join(json.dumps(x) + "\n" for x in rows))
    assert measure.judge(str(tmp_path), "allow-late") == "unclear"


def test_the_result_says_when_the_installed_version_is_newer_than_the_measured_one():
    known = measure.versions("")["measured"]
    assert known and measure.versions("")["newer_than_measured"] is None
    major, minor, patch = (int(x) for x in known.split("."))
    assert measure.versions(f"{known} (Claude Code)")["newer_than_measured"] is False
    assert measure.versions(f"{major}.{minor}.{patch + 1} (Claude Code)")["newer_than_measured"] is True
    assert measure.versions(f"{major}.{minor + 1}.0 (Claude Code)")["newer_than_measured"] is True


def test_paths_with_spaces_stay_one_word():
    assert "shlex.join" in (TOOL / "measure.py").read_text()
    assert shlex.split(shlex.join(["python3", "/a b/hook.py", "/c d"])) == ["python3", "/a b/hook.py", "/c d"]
