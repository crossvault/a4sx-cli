"""CLI 0.30.2 (#2036): after a cell's Claude Code exits, `a4sx launch` prints the command that resumes the cell IN
the mesh, as the last line on screen (Claude Code's own "Resume this session with: claude --settings … --resume
<id>" starts it without the launcher, the proxy and the mesh).

- the line repeats exactly the person's flags, its `--cell` as `--cell NAME`, then `-- <harness args> --resume <id>`;
- it never adds a flag that wasn't typed (--auto-allow-ipc-messages from the config included);
- secret values are masked, abbreviated options (`--en K=V`) and any KEY=VALUE included;
- the session id is only one provably this launch's: Claude Code's sessions/<harness pid>.json in the cell's overlay,
  else an overlay lastSessionId that changed during the launch, with its transcript there. Never the person's own
  (private) session: the overlay starts with a copy of their project entry and shares their projects folder;
- without an id the command has no --resume and one more line says how to pick the session;
- printing it never changes the harness's exit code.
Every test runs with a temp HOME and a temp CLAUDE_CONFIG_DIR: never the real ~/.claude.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import re
import sys
import time

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CODE, _launch, _launch_ns, _redeem_ok, launcher  # noqa: F401
from tests.test_cli_mesh_cell_first import CARD, REDEEM  # noqa: F401

SID = "0b6f9c1e-4d2a-4c8e-9f00-123456789abc"
PRIVATE = "9a9a9a9a-1111-4222-8333-444455556666"
PID = 4242
PREFIX = "To resume this cell in the mesh: "


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch, tmp_path):
    """A temp HOME and Claude config dir for every test (the `reg` fixture moves HOME again, inside tmp_path)."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    cc = tmp_path / "real-claude"
    (cc / "projects").mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(cc))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_CLI_OPTIONS", [])
    monkeypatch.setattr(amdx, "_LAUNCH_OPTIONS", [])
    monkeypatch.setattr(amdx, "_LAUNCH_VALUE_OPTIONS", set())
    _fill_options_through_main(monkeypatch)   # the real path: main() fills the list after parsing


def _fill_options_through_main(monkeypatch):
    """main() fills the option list right after parsing, on every path (here: `completion bash`); its config-dir
    steps are skipped, so it leaves no global state behind for other tests."""
    with monkeypatch.context() as m:   # undone right after main(): the fixtures' own config-dir set-up stays
        for fn in ("_set_cfg_dir", "_rewrite_legacy_base", "_rename_notice"):
            m.setattr(amdx, fn, lambda *a, **k: None)
        m.setattr(amdx, "_migrate_config", lambda: None)
        m.setattr(sys, "argv", ["a4sx", "completion", "bash"])
        m.setattr(sys, "stdout", io.StringIO())
        assert amdx.main() == 0
    assert {"--env", "--set-api-key", "--cell"} <= set(amdx._CLI_OPTIONS)
    assert "--model" in amdx._LAUNCH_VALUE_OPTIONS and "--local-login" not in amdx._LAUNCH_VALUE_OPTIONS
    assert "--explain" in amdx._LAUNCH_OPTIONS and "--explain" not in amdx._LAUNCH_VALUE_OPTIONS


def _line(argv, sid=SID, name="reviewer"):
    lines = amdx._cell_resume_lines(name, argv, sid)
    assert lines[0].startswith(PREFIX)
    return lines[0][len(PREFIX):], lines[1:]


def test_version_is_hotfix_bumped():
    assert amdx.__version__ == "1.1.1"


# ---- the line -------------------------------------------------------------------------------------------------
def test_the_line_repeats_exactly_the_flags_given_and_adds_the_resume():
    cmd, more = _line(["launch", "--cell", "reviewer", "--mesh-reduced-isolation", "--local-login", "--",
                       "--dangerously-skip-permissions", "--model", "opus"])
    assert cmd == (f"a4sx launch --cell reviewer --mesh-reduced-isolation --local-login -- --resume {SID} "
                   f"--dangerously-skip-permissions --model opus")
    assert more == []


def test_without_harness_args_the_resume_goes_after_a_double_dash():
    cmd, _ = _line(["launch", "--cell", "reviewer"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID}"


@pytest.mark.parametrize("given", [
    ["--cell", amdx.MESH_CELL_ARGV_MASK], ["--cell", "-"], ["--cell"], ["--cell=-"], ["--cel", "-"],
    ["--new-cell"], ["--new-cell", "--as", "proposed"], ["--ne", "--as=proposed"],
])
def test_a_code_a_dash_a_bare_cell_or_a_claim_becomes_cell_name(given):
    cmd, _ = _line(["launch"] + given + ["--mesh-reduced-isolation", "--", "--verbose"])
    assert cmd == f"a4sx launch --cell reviewer --mesh-reduced-isolation -- --resume {SID} --verbose"
    assert amdx.MESH_CELL_ARGV_MASK not in cmd and "proposed" not in cmd


def test_a_matching_as_and_a_mesh_are_kept_as_typed():
    cmd, _ = _line(["launch", "--mesh", MESH, "--cell", "reviewer", "--as", "reviewer"])
    assert cmd == f"a4sx launch --mesh {MESH} --cell reviewer --as reviewer -- --resume {SID}"


def test_auto_allow_only_when_typed():
    cmd, _ = _line(["launch", "--cell", "reviewer"])
    assert "auto-allow" not in cmd
    cmd, _ = _line(["launch", "--cell", "reviewer", "--auto-allow-ipc-messages"])
    assert cmd == f"a4sx launch --cell reviewer --auto-allow-ipc-messages -- --resume {SID}"


@pytest.mark.parametrize("harness", [
    ["--resume", "old-id"], ["-r", "old-id"], ["--resume=old-id"], ["--resume"], ["-c"], ["--continue"],
    ["--session-id", "old-id"], ["--session-id=old-id"], ["--fork-session", "--resume", "old-id"],
    ["--from-pr", "123"], ["--from-pr=123"], ["--from-pr"],
])
def test_claude_codes_own_session_flags_give_way_to_the_resume(harness):
    cmd, _ = _line(["launch", "--cell", "reviewer", "--"] + harness + ["--verbose"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --verbose"


@pytest.mark.parametrize("flag", ["-c", "--continue", "--fork-session"])
def test_a_flag_without_a_value_never_takes_the_next_argument_with_it(flag):
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", flag, "keep-me"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} keep-me"


@pytest.mark.parametrize("seed", [["--a4sx-session", "base"], ["--a4sx-session"], ["--agent-mdx-session=base"],
                                  ["--a4sx-session", "base", "--from-compact"]])
def test_a_seeding_flag_is_dropped_so_no_other_session_starts(seed):
    cmd, _ = _line(["launch", "--cell", "reviewer"] + seed + ["--local-login"])
    assert cmd == f"a4sx launch --cell reviewer --local-login -- --resume {SID}"


# ---- secrets (review B1, delta D1): whole lines, the option list filled as main() fills it ----------------------
@pytest.mark.parametrize("form,shown", [
    (["--env", "TOKEN=hunter2"], "--env 'TOKEN=<…>'"), (["--env=TOKEN=hunter2"], "'--env=TOKEN=<…>'"),
    (["--en", "TOKEN=hunter2"], "--en 'TOKEN=<…>'"), (["--en=TOKEN=hunter2"], "'--en=TOKEN=<…>'"),
])
def test_every_env_spelling_is_masked_on_the_whole_line(form, shown):
    assert "--env" in amdx._CLI_OPTIONS
    cmd, more = _line(["launch", "--cell", "reviewer"] + form)
    assert cmd == f"a4sx launch --cell reviewer {shown} -- --resume {SID}" and more == []


def test_a_plain_harness_arg_and_the_resume_survive_the_separator():
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--model", "x"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --model x"
    cmd, _ = _line(["launch", "--cell", "reviewer", "--en", "K=v", "--", "--resume"])
    assert cmd == f"a4sx launch --cell reviewer --en 'K=<…>' -- --resume {SID}"


def test_a_json_harness_arg_keeps_its_flag_and_masks_its_secrets():
    cfg = json.dumps({"mcpServers": {"gh": {"command": "gh-mcp", "env": {"GITHUB_TOKEN": "ghp_hunter2"},
                                            "headers": {"Authorization": "Bearer hunter2"}}}})
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--mcp-config", cfg, "--model", "x"])
    masked = ('{"mcpServers":{"gh":{"command":"gh-mcp","env":{"GITHUB_TOKEN":"<…>"},'
              '"headers":{"Authorization":"<…>"}}}}')
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --mcp-config '{masked}' --model x"
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--mcp-config", '{"token": "hunter2"', "--model", "x"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --mcp-config '<…>' --model x"   # broken JSON
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--mcp-config", '{"command": "x"}'])
    assert cmd == f"""a4sx launch --cell reviewer -- --resume {SID} --mcp-config '{{"command": "x"}}'"""


@pytest.mark.parametrize("harness,shown", [
    (["--x-token", "hunter2"], "--x-token '<…>'"), (["--x-token=hunter2"], "'--x-token=<…>'"),
    (["--api-key", "hunter2"], "--api-key '<…>'"),
])
def test_a_secret_named_harness_flag_is_masked_by_its_full_name(harness, shown):
    cmd, _ = _line(["launch", "--cell", "reviewer", "--"] + harness + ["--model", "x"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} {shown} --model x"


# ---- review N1: whole values under secret keys, flags inside lists ---------------------------------------------
@pytest.mark.parametrize("obj,masked", [
    ({"apiKeys": ["V1", "V2"]}, {"apiKeys": "<…>"}),
    ({"password": {"v": "V1"}}, {"password": "<…>"}),
    ({"servers": [{"credentials": {"user": "u", "pw": "V1"}}]}, {"servers": [{"credentials": "<…>"}]}),
    ({"mcpServers": {"gh": {"command": "npx", "args": ["-y", "server", "--token", "V1", "--port", "8080"]}}},
     {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "server", "--token", "<…>", "--port", "8080"]}}}),
    ({"args": ["--api-key=V1", "--my-pat", "V2", "-x", "--verbose"]},
     {"args": ["--api-key=<…>", "--my-pat", "<…>", "-x", "--verbose"]}),
    ({"args": [["--secret", "V1"], "--name", "n"]}, {"args": [["--secret", "<…>"], "--name", "n"]}),
])
def test_json_masks_whole_values_and_the_item_after_a_secret_flag(obj, masked):
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--mcp-config", json.dumps(obj)])
    shown = json.dumps(masked, ensure_ascii=False, separators=(",", ":"))
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --mcp-config '{shown}'"
    assert "V1" not in cmd and "V2" not in cmd


# ---- review N2: secret names, matched on name parts, any case --------------------------------------------------
@pytest.mark.parametrize("name", [
    "pat", "GITHUB_PAT", "github_pat", "githubPat", "my-pat", "apikey", "ApiKey", "API_KEY", "api_key", "x-api-key",
    "auth", "AUTH", "Authorization", "bearer", "Bearer", "credential", "credentials", "AWS_CREDENTIALS",
    "private_key", "privateKey", "PRIVATEKEY", "client_secret", "clientSecret", "session", "SESSION", "sessionId",
    "cookie", "Set-Cookie", "accessToken", "refresh_token", "passwd", "signature",
])
def test_secret_names_match_on_their_parts_in_any_case(name):
    assert amdx._secret_name(name)
    obj = {name: "V1", "keep": "plain"}
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--mcp-config", json.dumps(obj),
                    "--" + re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", name).lower().replace("_", "-"), "V2", f"--x=https://h.example/a?{name}=V3&page=2"])
    for v in ("V1", "V2", "V3"):
        assert v not in cmd
    assert '"keep":"plain"' in cmd and "page=2" in cmd


@pytest.mark.parametrize("name", ["model", "command", "args", "page", "compat", "patch", "path", "spatial",
                                  "githubpath",
                                  "mode", "add-dir", "mcp-config", "verbose"])
def test_plain_names_stay(name):
    assert not amdx._secret_name(name)
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", f"--{name}", "v1"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --{name} v1"


def test_the_in_session_rerun_line_keeps_the_separator_too():
    assert amdx._opt_full("--") == "--"
    assert amdx._rerun_command(["push", "--label", "a", "--", "--model", "y", "--x-token", "s3"]) == \
        "a4sx push --label a -- --model y --x-token '<…>'"
    assert amdx._rerun_command(["push", "--en", "K=v", "--"]) == "a4sx push --en 'K=<…>' --"


@pytest.mark.parametrize("form", [["--env", "TOKEN=hunter2"], ["--en", "TOKEN=hunter2"], ["--en=TOKEN=hunter2"],
                                  ["--e", "TOKEN=hunter2"], ["--whatever=TOKEN=hunter2"]])
def test_any_key_value_is_masked_even_without_the_option_list(form, monkeypatch):
    monkeypatch.setattr(amdx, "_CLI_OPTIONS", [])
    cmd, _ = _line(["launch", "--cell", "reviewer"] + form)
    assert "hunter2" not in cmd and "TOKEN=<…>" in cmd and cmd.endswith(f" -- --resume {SID}")


@pytest.mark.parametrize("form,shown", [(["--set-api", "sk-ant-secret"], "--set-api '<…>'"),
                                        (["--set-api=sk-ant-secret"], "'--set-api=<…>'"),
                                        (["--set-api-key", "sk-ant-secret"], "--set-api-key '<…>'")])
def test_an_abbreviated_secret_option_is_masked(form, shown):
    cmd, _ = _line(["launch", "--cell", "reviewer"] + form)
    assert cmd == f"a4sx launch --cell reviewer {shown} -- --resume {SID}"


def test_url_passwords_and_key_like_query_parameters_are_masked():
    cmd, _ = _line(["launch", "--cell", "reviewer", "--upstream",
                    "https://u:pw123@up.example/v1?key=k1&model=m&sig=s2", "--model", "opus",
                    "--", "--x", "https://h.example/a?access_token=t3&page=2"])
    for secret in ("pw123", "k1", "s2", "t3"):
        assert secret not in cmd
    assert "up.example/v1?key=<…>&model=m&sig=<…>" in cmd and "--model opus" in cmd
    assert "https://h.example/a?access_token=<…>&page=2" in cmd and f" -- --resume {SID} --x " in cmd


# ---- no session id --------------------------------------------------------------------------------------------
def test_no_session_id_prints_the_command_without_resume_and_how_to_pick():
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer"], None)
    assert lines == [f"{PREFIX}a4sx launch --cell reviewer",
                     "this cell's session id wasn't found, so that command has no --resume: add `-- --resume` at "
                     "its end to pick the session from Claude Code's list"]
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--", "--verbose", "-c"], None)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer -- --verbose"
    assert "add `--resume` at its end" in lines[1]


def test_outside_a_launch_argv_the_line_has_the_cell_only():
    cmd, _ = _line(["-m", "pytest", "tests"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID}"


# ---- Windows (review N2, delta): written for PowerShell -------------------------------------------------------
def test_windows_writes_the_line_for_powershell(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--", "--model", "x"], SID) == \
        [f"{PREFIX}a4sx launch --cell reviewer -- --resume {SID} --model x"]   # nothing quoted: no note
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--en", "K=v", "--",
                                                 "--append-system-prompt", "it's 50% $HOME", "--add-dir", "a,b",
                                                 "--x", "@file"], SID)
    assert lines == [f"{PREFIX}a4sx launch --cell reviewer --en 'K=<…>' -- --resume {SID} --append-system-prompt "
                     f"'it''s 50% $HOME' --add-dir 'a,b' --x '@file'",
                     "that line is for PowerShell; in cmd, use double quotes instead of the single ones "
                     "(cmd expands % inside them)"]
    assert "7.3" not in " ".join(lines) and "5.1" not in " ".join(lines)


def test_windows_leaves_out_every_argument_with_a_double_quote(monkeypatch):
    """Measured on Windows: PowerShell hands a4sx.cmd an inner `"` unescaped ('d"e' arrives as d"e), so the line
    never carries one; the argument (with its option, which would otherwise take --resume as its value) is left out
    and named. A space alone is fine: PowerShell re-quotes it."""
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--model", 'a"b', "--",
                                                 "--mcp-config", '{"command": "x"}', "--x=d\"e", 'say "hi"',
                                                 "--add-dir", "my dir"], SID)
    assert lines == [f"{PREFIX}a4sx launch --cell reviewer -- --resume {SID} --add-dir 'my dir'",
                     "that line is for PowerShell; in cmd, use double quotes instead of the single ones "
                     "(cmd expands % inside them)",
                     "left out of that line: --model <value>, --mcp-config <value>, --x=<value>, an argument, as "
                     "PowerShell can't pass a \" to a4sx.cmd; add it back in cmd, each inner \" doubled"]
    assert '"' not in lines[0]
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--", "--mcp-config",
                                                 '{"command": "x"}'], SID)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer -- --resume {SID}" and len(lines) == 2
    monkeypatch.setattr(amdx, "pf_win", lambda: False)   # POSIX shells pass a " inside single quotes as it is
    cmd, more = _line(["launch", "--cell", "reviewer", "--", "--mcp-config", '{"command": "x"}'])
    assert cmd == f"""a4sx launch --cell reviewer -- --resume {SID} --mcp-config '{{"command": "x"}}'""" and not more


# ---- the session id (review B2) -------------------------------------------------------------------------------
def _overlay(tmp_path, cwd, last=None, transcripts=(), age=0.0, registry=None):
    ov = tmp_path / "overlay"
    proj = ov / "projects" / amdx._project_dir_name(cwd)
    proj.mkdir(parents=True, exist_ok=True)
    for sid in transcripts:
        p = proj / f"{sid}.jsonl"
        p.write_text(json.dumps({"sessionId": sid}) + "\n")
        if age:
            t = time.time() - age
            os.utime(p, (t, t))
    if last is not None:
        _set_last(ov, cwd, last)
    if registry is not None:
        _registry(ov, registry, cwd)
    return str(ov)


def _set_last(ov, cwd, sid):
    (pathlib.Path(ov) / ".claude.json").write_text(json.dumps({"projects": {cwd: {"lastSessionId": sid}}}))


def _registry(ov, sid, cwd, pid=PID):
    d = pathlib.Path(ov) / "sessions"
    d.mkdir(exist_ok=True)
    (d / f"{pid}.json").write_text(json.dumps({"pid": pid, "sessionId": sid, "cwd": cwd, "kind": "interactive"}))


def _watch(ov, pid=PID, since=None):
    holder = {"harness_pid": pid}
    return amdx._cell_session_watch(ov, holder, since=time.time() - 5 if since is None else since)


def test_the_harness_pids_registry_names_the_session(tmp_path):
    ov = _overlay(tmp_path, "/w/x", transcripts=(SID, PRIVATE))
    st, tick = _watch(ov)
    _registry(ov, SID, "/w/x")
    tick()
    (pathlib.Path(ov) / "sessions" / f"{PID}.json").unlink()   # a clean exit removes it
    assert amdx._cell_resume_sid(ov, st, time.time() - 5) == SID


def test_another_pids_registry_is_not_the_cells(tmp_path):
    ov = _overlay(tmp_path, "/w/x", transcripts=(PRIVATE,))
    st, tick = _watch(ov)
    _registry(ov, PRIVATE, "/w/x", pid=PID + 1)
    tick()
    assert amdx._cell_resume_sid(ov, st, time.time() - 5) is None


def test_a_crashed_harnesss_leftover_registry_still_names_its_session(tmp_path):
    ov = _overlay(tmp_path, "/w/x", transcripts=(SID,))
    st, _tick = _watch(ov)
    _registry(ov, SID, "/w/x")   # never ticked: read once more after the exit
    assert amdx._cell_resume_sid(ov, st, time.time() - 5) == SID


def test_a_registry_file_older_than_the_launch_is_an_earlier_runs(tmp_path):
    """A crashed earlier run left sessions/<pid>.json under the same pid number; this one died before writing."""
    ov = _overlay(tmp_path, "/w/x", transcripts=(PRIVATE,))
    _registry(ov, PRIVATE, "/w/x")
    old = time.time() - 3600
    os.utime(pathlib.Path(ov) / "sessions" / f"{PID}.json", (old, old))
    st, tick = _watch(ov, since=time.time())
    tick()
    assert st["sid"] is None and amdx._cell_resume_sid(ov, st, time.time() - 5) is None


def test_a_half_written_registry_is_read_again_with_the_same_mtime(tmp_path):
    ov = _overlay(tmp_path, "/w/x", transcripts=(SID,))
    st, tick = _watch(ov)
    (pathlib.Path(ov) / "sessions").mkdir()
    f = pathlib.Path(ov) / "sessions" / f"{PID}.json"
    f.write_text('{"pid": 4242, "sessionId": "0b6f')   # a partial, non-atomic write
    t = time.time_ns()
    os.utime(f, ns=(t, t))
    tick()
    assert st["sid"] is None
    f.write_text(json.dumps({"pid": PID, "sessionId": SID, "cwd": "/w/x"}))
    os.utime(f, ns=(t, t))   # as on a 1 s mtime filesystem: the same mtime
    tick()
    assert st["sid"] == SID


def test_the_registrys_session_needs_its_transcript(tmp_path):
    ov = _overlay(tmp_path, "/w/x")
    st, tick = _watch(ov)
    _registry(ov, SID, "/w/x")
    tick()
    assert amdx._cell_resume_sid(ov, st, time.time() - 5) is None   # nothing was said: nothing to resume


def test_the_transcript_is_found_from_a_subdirectory_and_under_a_shortened_folder(tmp_path):
    ov = _overlay(tmp_path, "/w/repo/sub/dir", transcripts=(SID,))
    st, tick = _watch(ov)
    _registry(ov, SID, "/w/repo/sub/dir")
    tick()
    assert amdx._cell_resume_sid(ov, st, 0) == SID
    other = tmp_path / "o2"
    (other / "projects" / "-very-long-shortened-12ab").mkdir(parents=True)
    (other / "projects" / "-very-long-shortened-12ab" / f"{SID}.jsonl").write_text("{}\n")
    st2, tick2 = _watch(str(other))
    _registry(str(other), SID, "/" + "x" * 300)
    tick2()
    assert amdx._cell_resume_sid(str(other), st2, 0) == SID


def test_a_last_session_id_that_changed_during_the_launch_is_taken(tmp_path):
    ov = _overlay(tmp_path, "/w/x", last=PRIVATE, transcripts=(PRIVATE,))
    st, _ = _watch(ov)
    _set_last(ov, "/w/x", SID)
    (pathlib.Path(ov) / "projects" / amdx._project_dir_name("/w/x") / f"{SID}.jsonl").write_text("{}\n")
    assert amdx._cell_resume_sid(ov, st, time.time() - 5) == SID


def test_the_persons_copied_private_id_is_never_taken(tmp_path):
    """The overlay's entry is a copy of the person's own; their session PRIVATE runs meanwhile in the same folder
    (its transcript is fresh); the cell crashes before Claude Code wrote anything of its own."""
    ov = _overlay(tmp_path, "/w/x", last=PRIVATE, transcripts=(PRIVATE,))
    st, tick = _watch(ov)
    tick()
    assert amdx._cell_resume_sid(ov, st, time.time() - 5) is None


def test_no_overlay_entry_and_one_fresh_transcript_is_no_guess(tmp_path):
    ov = _overlay(tmp_path, "/w/x", transcripts=(PRIVATE,))
    st, _ = _watch(ov)
    assert amdx._cell_resume_sid(ov, st, time.time() - 5) is None


def test_odd_files_give_no_id(tmp_path):
    ov = _overlay(tmp_path, "/w/x", transcripts=(SID,))
    st, tick = _watch(ov)
    (pathlib.Path(ov) / "sessions").mkdir()
    for body in ("[1, 2]", "{not json", json.dumps({"pid": PID, "sessionId": "../../etc/passwd"})):
        (pathlib.Path(ov) / "sessions" / f"{PID}.json").write_text(body)
        os.utime(pathlib.Path(ov) / "sessions" / f"{PID}.json", ns=(time.time_ns(), time.time_ns() + len(body)))
        tick()
    pathlib.Path(ov, ".claude.json").write_text("[1, 2]")
    assert amdx._cell_resume_sid(ov, st, 0) is None
    assert amdx._cell_resume_sid(str(tmp_path / "none"), amdx._cell_session_watch(str(tmp_path / "none"), {})[0],
                                 0) is None


# ---- through _ipc_launch --------------------------------------------------------------------------------------
def _drive(launcher, tmp_path, monkeypatch, argv, harness, auto_allow=None, private=False, hargs=()):
    """`harness(overlay, holder, tick)` plays Claude Code; returns the exit code. With `private`, the person's own
    Claude config has a session PRIVATE in this folder (its entry is copied into the overlay on the first run)."""
    reg = launcher
    cc = pathlib.Path(os.environ["CLAUDE_CONFIG_DIR"])
    assert str(cc).startswith(str(tmp_path))
    cwd = os.getcwd()
    if private:
        (cc / ".claude.json").write_text(json.dumps({"projects": {cwd: {"lastSessionId": PRIVATE}}}))
        proj = cc / "projects" / amdx._project_dir_name(cwd)
        proj.mkdir(parents=True, exist_ok=True)
        (proj / f"{PRIVATE}.jsonl").write_text(json.dumps({"sessionId": PRIVATE}) + "\n")
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert str(_launch(_launch_ns(tmp_path, cell="-"))) == "stop-at-ipc-preflight"

    def supervise(hargv, env, proxy_argv, proxy_env, **kw):
        kw["holder"]["harness_pid"] = PID
        return harness(env["CLAUDE_CONFIG_DIR"], cwd, kw["extra_tick"])
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_mesh_launch_parts", lambda pre, pa, sp, h: (pa, (), None))
    monkeypatch.setattr(sys, "argv", ["a4sx"] + argv)
    sel = dict(reg.seen["sel"], mesh_id=MESH, registry="https://r.example")
    assert isinstance(sel.get("cell"), dict)
    pre = {"name": "reviewer", "island": "isl", "mesh": sel, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": auto_allow}
    return amdx._ipc_launch(pre, ["claude", *hargs], dict(os.environ), 4242, "s3cret", "")


def _clean_exit(ov, cwd, tick):
    proj = pathlib.Path(ov, "projects", amdx._project_dir_name(cwd))
    proj.mkdir(parents=True, exist_ok=True)
    (proj / f"{SID}.jsonl").write_text(json.dumps({"sessionId": SID}) + "\n")
    _registry(ov, SID, cwd)
    tick()
    (pathlib.Path(ov) / "sessions" / f"{PID}.json").unlink()
    print(f"Resume this session with:\nclaude --settings {ov}/a4sx-settings.json --resume {SID}", file=sys.stderr)
    return 3


def test_the_resume_line_is_the_last_thing_on_screen(launcher, tmp_path, monkeypatch, capsys):
    rc = _drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", amdx.MESH_CELL_ARGV_MASK,
                                                   "--mesh-reduced-isolation", "--", "--verbose"], _clean_exit,
                auto_allow="config")
    assert rc == 3   # the harness's exit code is still passed through
    cc = pathlib.Path(os.environ["CLAUDE_CONFIG_DIR"])
    assert (cc / "projects" / amdx._project_dir_name(os.getcwd()) / f"{SID}.jsonl").exists()   # the temp one
    err = capsys.readouterr().err.rstrip("\n").splitlines()
    assert err[-1] == (f"a4sx: {PREFIX}a4sx launch --cell reviewer --mesh-reduced-isolation -- --resume {SID} "
                       f"--verbose")
    assert "auto-allow" not in err[-1]   # on from the config: the person didn't type it


def test_a_crashed_harness_with_the_persons_private_session_prints_no_resume(launcher, tmp_path, monkeypatch,
                                                                            capsys):
    def crash(ov, cwd, tick):
        tick()
        assert amdx._cell_last_ids(ov).get(cwd) == PRIVATE   # the overlay copied the person's entry
        return 137
    rc = _drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", "-"], crash, private=True)
    assert rc == 137
    err = capsys.readouterr().err
    assert PRIVATE not in err
    lines = err.rstrip("\n").splitlines()
    assert lines[-2] == f"a4sx: {PREFIX}a4sx launch --cell reviewer"
    assert lines[-1].startswith("a4sx: this cell's session id wasn't found") and "`-- --resume`" in lines[-1]


def test_printing_never_changes_the_exit_code(launcher, tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise OSError(5, "Input/output error")   # a hung-up terminal
    monkeypatch.setattr(amdx, "_cell_resume_lines", boom)
    assert _drive(launcher, tmp_path, monkeypatch, ["launch", "--cell", "-"], lambda ov, cwd, tick: 7) == 7


# ---- W1/W2: on Windows only a value-taking option goes with its `"`-value; the note names flags only ----------------
def test_windows_keeps_a_flag_without_a_value_before_a_dquote_argument(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--local-login", 'p"x', "--",
                                                 "--dangerously-skip-permissions", 'fix "it"', "--verbose"], SID)
    assert lines[0] == (f"{PREFIX}a4sx launch --cell reviewer --local-login -- --resume {SID} "
                        f"--dangerously-skip-permissions --verbose")
    assert lines[-1] == ("left out of that line: an argument, an argument, as PowerShell can't pass a \" to "
                         "a4sx.cmd; add it back in cmd, each inner \" doubled")


def test_windows_drops_a_value_taking_option_with_its_dquote_value(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--mod", 'a"b', "--",
                                                 "--mcp-config", '{"a":1}', "--verbose"], SID)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer -- --resume {SID} --verbose"
    assert lines[-1].startswith("left out of that line: --mod <value>, --mcp-config <value>, as PowerShell")


def test_the_note_names_only_flag_shaped_prefixes(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--", "- fix \"this\" now",
                                                 "-x=\"y\"", '--weird"flag'], SID)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer -- --resume {SID}"
    assert lines[-1].startswith("left out of that line: an argument, -x=<value>, an argument, as PowerShell")
    assert "this" not in lines[-1] and "weird" not in lines[-1]


# ---- M1: no masking after --no-* flags or of *-tokens counts ----------------------------------------------------
def test_no_flags_and_token_counts_stay_visible():
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--no-session-persistence", "--verbose",
                    "--max-thinking-tokens", "8000", "--no-auth-check", "x",
                    "--mcp-config", json.dumps({"maxTokens": 4096, "max_tokens": 10})])
    assert cmd == (f"a4sx launch --cell reviewer -- --resume {SID} --no-session-persistence --verbose "
                   f"--max-thinking-tokens 8000 --no-auth-check x --mcp-config "
                   f"'{{\"maxTokens\": 4096, \"max_tokens\": 10}}'")


@pytest.mark.parametrize("flag", ["--token", "--x-token", "--github-pat", "--api-key", "--client-secret",
                                  "--session-token"])
def test_secret_named_flags_are_still_masked(flag):
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", flag, "V1", "--verbose"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} {flag} '<…>' --verbose"


# ---- round 6: the resume first, the full Claude Code value flags, launch-only abbreviations, plural tokens --------
def test_the_resume_comes_first_after_the_separator_on_posix():
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--model", "x", "--add-dir", "a", "b", "fix it"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --model x --add-dir a b 'fix it'"
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--", "--model", "x"], None)
    assert lines == [f"{PREFIX}a4sx launch --cell reviewer -- --model x",
                     "this cell's session id wasn't found, so that command has no --resume: add `--resume` at its "
                     "end to pick the session from Claude Code's list"]


@pytest.mark.parametrize("flag,value", [("-n", 'my "n"'), ("--effort", 'h"i'), ("--cloud", 'fix "x"'),
                                        ("--worktree", 'w"t'), ("-d", 'a"pi'), ("--permission-prompts", 'x"y'),
                                        ("--system-prompt-snapshot", 'o"n')])
def test_windows_drops_claude_codes_value_flags_with_their_dquote_value(flag, value, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--", flag, value, "--verbose"],
                                    SID)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer -- --resume {SID} --verbose"
    assert lines[-1].startswith(f"left out of that line: {flag} <value>, as PowerShell")


def test_abbreviations_resolve_against_launchs_own_options(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._launch_opt("--t") == "--trust-base" and "--trust-base" not in amdx._LAUNCH_VALUE_OPTIONS
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "rev", "--t", "--local-login", 'p"x'], SID,)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer --t --local-login -- --resume {SID}"
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "rev", "--explain", 'p"x'], SID)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer --explain -- --resume {SID}"
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "rev", "--mode", 'o"pus'], SID)
    assert lines[0] == f"{PREFIX}a4sx launch --cell reviewer -- --resume {SID}"   # --mode = launch's --model
    assert lines[-1].startswith("left out of that line: --mode <value>, as PowerShell")


@pytest.mark.parametrize("harness,shown", [(["--api-tokens=V1"], "'--api-tokens=<…>'"),
                                           (["--access-tokens", "V1"], "--access-tokens '<…>'")])
def test_plural_token_flags_are_secret(harness, shown):
    cmd, _ = _line(["launch", "--cell", "reviewer", "--"] + harness)
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} {shown}"


@pytest.mark.parametrize("key", ["refreshTokens", "apiTokens", "accessTokens", "ID_TOKENS", "tokens"])
def test_plural_token_keys_are_secret(key):
    assert amdx._secret_name(key)
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--mcp-config", json.dumps({key: ["V1"], "n": 1})])
    assert "V1" not in cmd and f'"{key}":"<…>"' in cmd


@pytest.mark.parametrize("name", ["--max-thinking-tokens", "max_tokens", "maxTokens", "maxOutputTokens",
                                  "num_tokens", "input_tokens", "budget_tokens",
                                  "limit-tokens", "counttokens"])
def test_token_counts_stay_visible(name):
    assert not amdx._secret_name(name)


def test_an_a4sx_option_after_a_secret_flag_is_never_taken_as_its_value():
    cmd, _ = _line(["launch", "--cell", "reviewer", "--en", "--local-login"])
    assert cmd == f"a4sx launch --cell reviewer --en --local-login -- --resume {SID}"


@pytest.mark.parametrize("value", ["-abc", "--verbose", "-1"])
def test_after_a_secret_named_harness_flag_the_next_argument_is_masked_whatever_it_looks_like(value):
    cmd, _ = _line(["launch", "--cell", "reviewer", "--", "--x-token", value, "--model", "x"])
    assert cmd == f"a4sx launch --cell reviewer -- --resume {SID} --x-token '<…>' --model x"


def test_the_no_id_hint_puts_the_resume_at_the_end_after_a_prompt():
    """--resume takes an optional value: right after `--` it would take the prompt as the picker's search term."""
    lines = amdx._cell_resume_lines("reviewer", ["launch", "--cell", "reviewer", "--", "fix the build", "--verbose"],
                                    None)
    assert lines == [f"{PREFIX}a4sx launch --cell reviewer -- 'fix the build' --verbose",
                     "this cell's session id wasn't found, so that command has no --resume: add `--resume` at its "
                     "end to pick the session from Claude Code's list"]
    assert "right after" not in " ".join(lines)

