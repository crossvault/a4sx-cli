"""M2b-1b: `cell attach --json` of the Go a4sx CLI against cli/amdx.py, byte for byte, where the two must say the same
(the refusals before anything is sent or started). The full flows (the claim and its detached poller, --as with a
running proxy) are the W2-0 contract's (tests/test_cli_contract_attach_and_queries.py), run against the Go binary
with A4SX_CLI_IMPL=go.

The CLIs run under a real ClaudeHost (a process whose argv names @anthropic-ai/claude-code), so the session walk is
the real one. The Python CLI runs through a link named a4sx.py, so both say the program name `a4sx`.
"""
from __future__ import annotations

import os
import pathlib
import shlex
import shutil
import subprocess
import sys

import pytest

from tests.cli_contract import ClaudeHost, IsolatedCliEnv, OutsideHost, StubRegistryServer, reap_claim_pollers

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"
MESH_1 = "msh_" + "0" * 31 + "1"
IID_1 = "ins_" + "7" * 32
CELL_KEY = "ge_read_" + "c" * 52


def _go():
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None


@pytest.fixture(scope="module")
def go_bin():
    from tests._builders import build_go_binary

    if _go() is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    return str(build_go_binary("./cmd/a4sx", go_bin=_go(), mod_dir=MOD, timeout=600))


@pytest.fixture(scope="module")
def py_bin(tmp_path_factory):
    d = tmp_path_factory.mktemp("py-a4sx")
    link = d / "a4sx.py"
    try:
        link.symlink_to(ROOT / "cli" / "amdx.py")
    except OSError:
        pytest.skip("this system can't make the a4sx.py link")
    return " ".join(shlex.quote(x) for x in (sys.executable, "-I", str(link)))


@pytest.fixture
def env(tmp_path):
    with IsolatedCliEnv(tmp_path) as e:
        yield e


def _both(monkeypatch, py_bin, go_bin, run):
    """run() once with the Python CLI and once with the Go one (cli_argv reads A4SX_CLI_BIN per call)."""
    monkeypatch.setenv("A4SX_CLI_IMPL", "python")
    monkeypatch.setenv("A4SX_CLI_BIN", py_bin)
    p = run()
    monkeypatch.setenv("A4SX_CLI_IMPL", "go")
    monkeypatch.setenv("A4SX_CLI_BIN", go_bin)
    g = run()
    assert (g.returncode, g.stdout, g.stderr) == (p.returncode, p.stdout, p.stderr)
    return p


@pytest.mark.parametrize("args", [
    ["cell", "attach", "--mesh", "not-a-mesh-id", "--json"],
    ["cell", "attach", "--join", "a4sx_minv_notdash", "--json"],
    ["cell", "attach", "--join", "-", "--mesh", MESH_1, "--json"],
    ["cell", "attach", "--as", "BAD_NAME!", "--json"],
    ["cell", "attach", "--as", "it's", "--json"],
    ["cell", "attach", "--mesh", "not-a-mesh-id"],
])
def test_refusals_before_anything_is_sent(env, monkeypatch, py_bin, go_bin, args):
    with StubRegistryServer() as reg, ClaudeHost(env, "parity-badargs") as host:
        try:
            _both(monkeypatch, py_bin, go_bin, lambda: host.run(args, env={"A4SX_BASE": reg.base}))
            assert reg.snapshot_calls() == []
        finally:
            reap_claim_pollers(env.attach_dir)


@pytest.mark.skipif(os.name == "nt", reason="OutsideHost double-fork isolation requires POSIX")
@pytest.mark.parametrize("args", [["cell", "attach", "--mesh", MESH_1, "--json"], ["cell", "attach", "--json"],
                                  ["cell", "attach", "--as", "reviewer", "--json"]])
def test_outside_claude(env, monkeypatch, py_bin, go_bin, args):
    with OutsideHost(env, "parity-outside") as outside:
        _both(monkeypatch, py_bin, go_bin, lambda: outside.run(args))


def test_as_a_standalone_cell_says_add_it_to_a_mesh(env, monkeypatch, py_bin, go_bin):
    # a standalone cell's key: keys/cells/standalone/<name>.key with its sidecar (no mesh)
    import json
    from tests.cli_contract.env import mkdir_private, write_private_text
    d = mkdir_private(env.state_a4sx / "keys" / "cells" / "standalone")
    write_private_text(d / "solo.key", CELL_KEY + "\n")
    write_private_text(d / "solo.json", json.dumps({"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID_1],
                                                    "name": "solo", "instance_id": IID_1, "standalone": True}) + "\n")
    with StubRegistryServer() as reg, ClaudeHost(env, "parity-standalone") as host:
        def run():
            # each CLI's first run registers its own day0 session: start both from the same empty attach store
            shutil.rmtree(env.attach_dir, ignore_errors=True)
            return host.run(["cell", "attach", "--as", "solo", "--json"], env={"A4SX_BASE": reg.base})
        try:
            _both(monkeypatch, py_bin, go_bin, run)
        finally:
            reap_claim_pollers(env.attach_dir)


def test_as_with_no_session_bound_from_outside_says_no_session(env, monkeypatch, py_bin, go_bin):
    env.store_cell(name="reviewer", mesh_id=MESH_1, instance_id=IID_1, key=CELL_KEY, mesh_name="review-ring")
    if os.name == "nt":
        pytest.skip("OutsideHost double-fork isolation requires POSIX")
    with OutsideHost(env, "parity-restart") as outside:
        _both(monkeypatch, py_bin, go_bin, lambda: outside.run(["cell", "attach", "--as", "reviewer", "--json"]))
