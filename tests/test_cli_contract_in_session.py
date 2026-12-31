"""What the a4sx program refuses inside a mesh session (A4SX_MESH_SESSION=1), black box, for the CLI under test
(`A4SX_CLI_BIN` + `A4SX_CLI_IMPL`: the Python or the Go program): the same commands with the same words, exit 1,
before anything is read, asked, sent or changed. `launch` isn't started here: cmd/a4sx/insession_test.go has it.
"""
from __future__ import annotations

import json

import pytest

from tests.cli_contract import OutsideHost, cli_impl, expected_prog, load_golden_texts

TEXTS = load_golden_texts()
IN, MESH = {"A4SX_MESH_SESSION": "1"}, "msh_" + "0" * 31 + "1"
PERSON = ["login", "logout", "uninstall", "cell attach", "cell attach --json",
          "mesh me --json", "mesh usage --json", "mesh create ring --protocol review --protocol-version 1",
          f"mesh settings {MESH}",
          f"mesh policy {MESH}", f"mesh permit {MESH} erin mia --both", f"mesh invite {MESH}",
          f"mesh approve {MESH} mrq_1", f"mesh cell create {MESH} mia", "mesh cell rename mia mio",
          f"mesh cell approve {MESH} mia", f"mesh cell deny {MESH} mia", f"mesh cell revoke {MESH} mia"]
PY_ONLY = ["update", "plugin install claude-code", "mesh cell stop mia", "mesh cell forget mia"]   # the Go program runs them
GO_ONLY = ["agy-plugin attach"]
# neither the person's sign-in nor a new identity: each stops by itself here (no such cell or harness, a missing value)
GO_RUNS = ["update --version", "install --dir", "orchestrate --config", "plugin install no-such-harness",
           "plugin uninstall no-such-harness", "cell detach", "cell autostart off", "mesh cell stop mia", "mesh cell forget mia"]
READS = ["mesh list", "mesh list --json", f"mesh show {MESH} --json", "mesh cells", "mesh cells --json",
         f"mesh requests {MESH}"]


def _files(env):
    return {str(p): p.read_bytes() for r in (env.xdg_config, env.xdg_state, env.claude_cfg) for p in r.rglob("*") if p.is_file()}


def _refused(env, argv, fix):
    before = _files(env)
    with OutsideHost(env, "insession") as host:
        r = host.run(argv, env=IN)
    assert r.returncode == 1, (argv, r.stdout, r.stderr)
    said = TEXTS["MESH_TEXT_IN_SESSION"]
    lines = r.stderr.splitlines()[-3:]   # Python may print its note about an old variable name before
    assert lines[:2] == [f"{expected_prog()}: {said}.", fix], r.stderr
    assert lines[2].startswith("Docs: https://") and lines[2].endswith("/guide/meshes (`%s docs mesh`)" % expected_prog())
    assert r.stderr.count(said) == 1
    if "--json" in argv:
        assert json.loads(r.stdout) == {"v": 1, "error": {"code": "in_mesh_session", "message": f"{said}. {fix}"}}
    else:
        assert r.stdout == ""
    assert _files(env) == before


@pytest.mark.parametrize("line", PERSON + PY_ONLY + GO_ONLY)
def test_a_command_for_the_person_is_refused(cli_env, line):
    if line in GO_ONLY and cli_impl() != "go":
        pytest.skip("only the Go program has this command")
    if line in PY_ONLY and cli_impl() == "go":
        pytest.skip("the Go program runs it")
    _refused(cli_env, line.split(), TEXTS["MESH_TEXT_IN_SESSION_PERSON"])


@pytest.mark.parametrize("argv", [x.split() for x in READS] + [["mesh", "show", "my ring"]], ids=" ".join)
def test_a_reading_command_is_refused_with_the_line_to_run_elsewhere(cli_env, argv):
    cmd = " ".join([expected_prog(), *(f"'{a}'" if " " in a else a for a in argv)])
    _refused(cli_env, argv, TEXTS["MESH_TEXT_IN_SESSION_FIX"].format(cmd=cmd))


@pytest.mark.parametrize("line", GO_RUNS)
def test_what_needs_no_sign_in_runs_in_the_go_program(cli_env, line):
    if cli_impl() != "go":
        pytest.skip("the Python program's rule is wider")
    with OutsideHost(cli_env, "insession") as host:
        r = host.run(line.split(), env=IN)
    assert r.returncode != 0 and TEXTS["MESH_TEXT_IN_SESSION"] not in r.stderr, (r.stdout, r.stderr)


@pytest.mark.parametrize("line", ["login", "launch", "uninstall", "update", "cell attach", "mesh list", "mesh cell create",
                                  "plugin uninstall", "plugin uninstall claude-code"])
def test_help_is_shown_in_a_session(cli_env, line):
    if line.startswith("plugin uninstall") and cli_impl() != "go":
        pytest.skip("only the Go program has this command")
    before = _files(cli_env)
    with OutsideHost(cli_env, "insession") as host:
        r = host.run([*line.split(), "--help"], env=IN)
    # Python may print its note about the old program name
    assert r.returncode == 0 and r.stdout.startswith("usage: ") and TEXTS["MESH_TEXT_IN_SESSION"] not in r.stderr, (r.stdout, r.stderr)
    assert _files(cli_env) == before


def test_what_a_session_needs_keeps_working(cli_env):
    said = TEXTS["MESH_TEXT_IN_SESSION"]
    with OutsideHost(cli_env, "insession") as host:
        for argv in (["cc-plugin", "hook", "session-start"], ["cc-plugin", "hook", "session-end"],
                     ["cc-plugin", "hook", "mode"], ["cc-plugin", "mcp"], ["--help"],
                     ["mesh", "list", "--help"], ["cell", "attach", "--help"], ["plugin", "install", "--help"]):
            r = host.run(argv, stdin=b"{}", env=IN)
            assert r.returncode == 0 and said not in r.stderr, (argv, r.stdout, r.stderr)
        r = host.run(["cell", "diagnose"], env=IN)   # it says that this isn't a cell
        assert r.stderr + r.stdout and said not in r.stderr + r.stdout


def test_host_status_only_reads(cli_env):
    if cli_impl() != "go":
        pytest.skip("only the Go program has this command")
    before = _files(cli_env)
    with OutsideHost(cli_env, "insession") as host:
        r = host.run(["host-status", "--json"], env=IN)
    assert json.loads(r.stdout).get("ok") is True, (r.stdout, r.stderr)
    assert _files(cli_env) == before


def test_outside_a_session_nothing_is_refused(cli_env):
    with OutsideHost(cli_env, "insession") as host:
        r = host.run(["mesh", "cells", "--json"])
    assert r.returncode == 0 and "error" not in json.loads(r.stdout), (r.stdout, r.stderr)
