"""Package A5 (1/5): Go-vs-Python CLI parity test suite for the `cells` command group.

Runs the SAME parametrized test list against BOTH:
  - Go `a4sx` binary (`ipcproxy-go/cmd/a4sx`)
  - Python `cli/amdx.py` (invoked via a staged `a4sx.py` entry)

Covers every `cell` / `mesh cells` / `mesh cell` command, flag, `--json` output shape,
persisted `cells.json` state, and exit code, plus documented intentional boundaries.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any

import pytest

from tests.cli_contract import IsolatedCliEnv
from tests.cli_contract.env import mkdir_private, write_private_text
import importlib.util

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"

CELL_KEY = "ge_read_" + "c" * 52
MESH_1 = "msh_" + "0" * 31 + "1"
MESH_2 = "msh_" + "0" * 31 + "2"
IID_1 = "ins_" + "7" * 32
IID_2 = "ins_" + "8" * 32
IID_PEER = "ins_" + "a" * 32
AID_PEER = "I" + "A" * 43
SHORT_PEER = "a" * 8
SESSION_TOK = "ge_sess_" + "s" * 40
OLD_TS = "2026-01-02T03:04:05Z"


def _go() -> str | None:
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None


@pytest.fixture(scope="module")
def go_cli(tmp_path_factory) -> list[str]:
    go_bin = _go()
    if go_bin is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    ver_m = re.search(
        r'^__version__ = "([^"]+)"',
        (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8"),
        re.M,
    )
    assert ver_m is not None
    ver = ver_m.group(1)
    out = tmp_path_factory.mktemp("go-a4sx-a5-cells") / ("a4sx.exe" if os.name == "nt" else "a4sx")
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}
    r = subprocess.run(
        [
            go_bin,
            "build",
            "-ldflags",
            f"-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli.Version={ver}",
            "-o",
            str(out),
            "./cmd/a4sx",
        ],
        cwd=str(MOD),
        capture_output=True,
        text=True,
        timeout=600,
        env=env,
    )
    assert r.returncode == 0, r.stderr[-4000:]
    return [str(out)]


@pytest.fixture(scope="module")
def py_cli(tmp_path_factory) -> list[str]:
    d = tmp_path_factory.mktemp("py-a4sx-a5-cells")
    target = d / "a4sx.py"
    try:
        target.symlink_to(ROOT / "cli" / "amdx.py")
    except OSError:
        shutil.copyfile(ROOT / "cli" / "amdx.py", target)
    return [sys.executable, "-I", str(target)]


@pytest.fixture(scope="module")
def stub_registry():
    spec = importlib.util.spec_from_file_location("cli_go_py_parity_100", ROOT / "tools" / "cli_go_py_parity_100.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    srv = mod.StubRegistry()
    try:
        yield srv
    finally:
        srv.close()


def _seed_cell(
    env: IsolatedCliEnv,
    *,
    name: str = "alpha",
    mesh_id: str = MESH_1,
    mesh_name: str = "review-ring",
    iid: str = IID_1,
    base: str = "http://127.0.0.1:9",
) -> None:
    env.store_cell(
        name=name,
        mesh_id=mesh_id,
        instance_id=iid,
        key=CELL_KEY,
        mesh_name=mesh_name,
        base=base,
        make_default=False,
    )


def _seed_diagnose_snapshot(env: IsolatedCliEnv, *, cell_name: str = "alpha") -> pathlib.Path:
    """Seed an in-cell diagnose snapshot so `cell diagnose` and `cell who` work deterministically."""
    diag_dir = env.state_a4sx / "harness" / cell_name / "claude"
    mkdir_private(diag_dir)
    doc = {
        "v": 1,
        "at": OLD_TS,
        "cli": "1.0.6",
        "agent": cell_name,
        "launch": {"mesh_id": MESH_1, "mesh_name": "review-ring"},
        "meshes": [
            {
                "mesh_id": MESH_1,
                "peers": [
                    {
                        "instance_id": IID_PEER,
                        "name": "beta",
                        "aid": AID_PEER,
                        "may_in": True,
                        "may_out": True,
                        "link": "relay",
                        "lan": False,
                    }
                ],
            }
        ],
    }
    write_private_text(diag_dir / "a4sx-diagnose.json", json.dumps(doc, indent=2) + "\n")
    return diag_dir


def _run_cli(
    argv: list[str],
    args: list[str],
    env: IsolatedCliEnv,
    *,
    base: str,
    signed_in: bool = True,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    extra = {"A4SX_BASE": base}
    if signed_in:
        extra["A4SX_SESSION"] = SESSION_TOK
    if extra_env:
        extra.update(extra_env)
    return subprocess.run(
        argv + args,
        cwd=str(env.workdir),
        env=env.build_env(extra),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )


@dataclass(frozen=True)
class ParityCase:
    id: str
    args: list[str]
    seeded: bool = False
    seed_snapshot: bool = False
    signed_in: bool = True
    extra_env: dict[str, str] = field(default_factory=dict)
    check_json: bool = False
    check_cells_json: bool = False
    pre_args: list[list[str]] = field(default_factory=list)


PARITY_CASES: list[ParityCase] = [
    # --- Help & bare invocations ---
    ParityCase("cell_bare", ["cell"]),
    ParityCase("cell_help", ["cell", "--help"]),
    ParityCase("mesh_cell_bare", ["mesh", "cell"]),
    ParityCase("mesh_cell_help", ["mesh", "cell", "--help"]),
    ParityCase("mesh_cells_help", ["mesh", "cells", "--help"]),
    ParityCase("mesh_cell_create_help", ["mesh", "cell", "create", "--help"]),
    ParityCase("mesh_cell_rename_help", ["mesh", "cell", "rename", "--help"]),
    ParityCase("mesh_cell_approve_help", ["mesh", "cell", "approve", "--help"]),
    ParityCase("mesh_cell_deny_help", ["mesh", "cell", "deny", "--help"]),
    ParityCase("mesh_cell_revoke_help", ["mesh", "cell", "revoke", "--help"]),
    ParityCase("mesh_cell_stop_help", ["mesh", "cell", "stop", "--help"]),
    ParityCase("mesh_cell_forget_help", ["mesh", "cell", "forget", "--help"]),
    ParityCase("mesh_cell_default_help", ["mesh", "cell", "default", "--help"]),
    ParityCase("mesh_cell_pin_help", ["mesh", "cell", "pin", "--help"]),
    ParityCase("mesh_cell_unpin_help", ["mesh", "cell", "unpin", "--help"]),
    ParityCase("mesh_cell_local_login_help", ["mesh", "cell", "local-login", "--help"]),
    ParityCase("mesh_cell_auto_allow_help", ["mesh", "cell", "auto-allow", "--help"]),
    ParityCase("mesh_cell_self_guard_help", ["mesh", "cell", "self-guard", "--help"]),
    ParityCase("mesh_cell_follow_help", ["mesh", "cell", "follow", "--help"]),
    ParityCase("cell_diagnose_help", ["cell", "diagnose", "--help"]),
    ParityCase("cell_who_help", ["cell", "who", "--help"]),
    ParityCase("cell_attach_help", ["cell", "attach", "--help"]),

    # --- mesh cells ---
    ParityCase("mesh_cells_json_empty", ["mesh", "cells", "--json"], check_json=True),
    ParityCase("mesh_cells_json_seeded", ["mesh", "cells", "--json"], seeded=True, check_json=True),
    ParityCase("mesh_cells_json_refresh_seeded", ["mesh", "cells", "--json", "--refresh"], seeded=True, check_json=True),
    ParityCase("mesh_cells_bogus_flag", ["mesh", "cells", "--bogus"]),

    # --- mesh cell create / rename / approve / deny / revoke ---
    ParityCase("mesh_cell_create_missing_args", ["mesh", "cell", "create"]),
    ParityCase("mesh_cell_create_bad_name", ["mesh", "cell", "create", MESH_1, "Bad Name!"]),
    ParityCase("mesh_cell_create_bad_ttl_low", ["mesh", "cell", "create", MESH_1, "gamma", "--ttl", "1"]),
    ParityCase("mesh_cell_create_bad_ttl_nonint", ["mesh", "cell", "create", MESH_1, "gamma", "--ttl", "abc"]),
    ParityCase("mesh_cell_rename_missing_args", ["mesh", "cell", "rename"], seeded=True),
    ParityCase("mesh_cell_rename_bad_new", ["mesh", "cell", "rename", "alpha", "Bad Name!"], seeded=True),
    ParityCase("mesh_cell_rename_same", ["mesh", "cell", "rename", "alpha", "alpha"], seeded=True),
    ParityCase("mesh_cell_rename_nonexistent", ["mesh", "cell", "rename", "nope", "beta"], seeded=True),
    ParityCase("mesh_cell_deny_missing_args", ["mesh", "cell", "deny"]),
    ParityCase("mesh_cell_revoke_missing_args", ["mesh", "cell", "revoke"]),
    ParityCase("mesh_cell_approve_missing_args", ["mesh", "cell", "approve"]),

    # --- mesh cell stop & forget ---
    ParityCase("mesh_cell_stop_missing_arg", ["mesh", "cell", "stop"], seeded=True),
    ParityCase("mesh_cell_stop_nonexistent", ["mesh", "cell", "stop", "nope"], seeded=True),
    ParityCase("mesh_cell_stop_seeded_not_running", ["mesh", "cell", "stop", "alpha"], seeded=True),
    ParityCase("mesh_cell_stop_mesh_flag", ["mesh", "cell", "stop", "alpha", "--mesh", MESH_1], seeded=True),
    ParityCase("mesh_cell_stop_bogus", ["mesh", "cell", "stop", "alpha", "--bogus"], seeded=True),
    ParityCase("mesh_cell_forget_missing_arg", ["mesh", "cell", "forget"], seeded=True),
    ParityCase("mesh_cell_forget_nonexistent", ["mesh", "cell", "forget", "nope"], seeded=True),
    ParityCase("mesh_cell_forget_seeded", ["mesh", "cell", "forget", "alpha"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_forget_mesh_flag", ["mesh", "cell", "forget", "alpha", "--mesh", MESH_1], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_forget_bogus", ["mesh", "cell", "forget", "alpha", "--bogus"], seeded=True),

    # --- NEW PARITY CLOSURES: local mesh cell settings ---
    ParityCase("mesh_cell_default_missing_arg", ["mesh", "cell", "default"], seeded=True),
    ParityCase("mesh_cell_default_nonexistent", ["mesh", "cell", "default", "nope"], seeded=True),
    ParityCase("mesh_cell_default_seeded", ["mesh", "cell", "default", "alpha"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_default_mesh_flag", ["mesh", "cell", "default", "alpha", "--mesh", MESH_1], seeded=True, check_cells_json=True),

    ParityCase("mesh_cell_pin_missing_arg", ["mesh", "cell", "pin", "alpha"], seeded=True),
    ParityCase("mesh_cell_pin_bad_peer", ["mesh", "cell", "pin", "alpha", "Bad Peer!"], seeded=True),
    ParityCase("mesh_cell_pin_self", ["mesh", "cell", "pin", "alpha", "alpha"], seeded=True),
    ParityCase("mesh_cell_pin_add", ["mesh", "cell", "pin", "alpha", "beta"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_pin_idempotent", ["mesh", "cell", "pin", "alpha", "beta"], seeded=True, pre_args=[["mesh", "cell", "pin", "alpha", "beta"]], check_cells_json=True),
    ParityCase("mesh_cell_unpin_not_pinned", ["mesh", "cell", "unpin", "alpha", "beta"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_unpin_existing", ["mesh", "cell", "unpin", "alpha", "beta"], seeded=True, pre_args=[["mesh", "cell", "pin", "alpha", "beta"]], check_cells_json=True),

    ParityCase("mesh_cell_local_login_missing_state", ["mesh", "cell", "local-login", "alpha"], seeded=True),
    ParityCase("mesh_cell_local_login_bad_state", ["mesh", "cell", "local-login", "alpha", "maybe"], seeded=True),
    ParityCase("mesh_cell_local_login_on", ["mesh", "cell", "local-login", "alpha", "on"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_local_login_off", ["mesh", "cell", "local-login", "alpha", "off"], seeded=True, check_cells_json=True),

    ParityCase("mesh_cell_auto_allow_bad_state", ["mesh", "cell", "auto-allow", "alpha", "maybe"], seeded=True),
    ParityCase("mesh_cell_auto_allow_show_unset", ["mesh", "cell", "auto-allow", "alpha"], seeded=True),
    ParityCase("mesh_cell_auto_allow_on", ["mesh", "cell", "auto-allow", "alpha", "on"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_auto_allow_off", ["mesh", "cell", "auto-allow", "alpha", "off"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_auto_allow_unset", ["mesh", "cell", "auto-allow", "alpha", "unset"], seeded=True, pre_args=[["mesh", "cell", "auto-allow", "alpha", "on"]], check_cells_json=True),
    ParityCase("mesh_cell_auto_allow_show_on", ["mesh", "cell", "auto-allow", "alpha"], seeded=True, pre_args=[["mesh", "cell", "auto-allow", "alpha", "on"]]),

    ParityCase("mesh_cell_self_guard_bad_state", ["mesh", "cell", "self-guard", "alpha", "maybe"], seeded=True),
    ParityCase("mesh_cell_self_guard_show_unset", ["mesh", "cell", "self-guard", "alpha"], seeded=True),
    ParityCase("mesh_cell_self_guard_on", ["mesh", "cell", "self-guard", "alpha", "on"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_self_guard_off", ["mesh", "cell", "self-guard", "alpha", "off"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_self_guard_unset", ["mesh", "cell", "self-guard", "alpha", "unset"], seeded=True, pre_args=[["mesh", "cell", "self-guard", "alpha", "on"]], check_cells_json=True),

    ParityCase("mesh_cell_follow_missing_state", ["mesh", "cell", "follow", "alpha"], seeded=True),
    ParityCase("mesh_cell_follow_bad_state", ["mesh", "cell", "follow", "alpha", "maybe"], seeded=True),
    ParityCase("mesh_cell_follow_on", ["mesh", "cell", "follow", "alpha", "on"], seeded=True, check_cells_json=True),
    ParityCase("mesh_cell_follow_off", ["mesh", "cell", "follow", "alpha", "off"], seeded=True, check_cells_json=True),

    # --- cell diagnose ---
    ParityCase("cell_diagnose_empty", ["cell", "diagnose"]),
    ParityCase("cell_diagnose_json_empty", ["cell", "diagnose", "--json"]),
    ParityCase("cell_diagnose_seeded_json", ["cell", "diagnose", "--cell", "alpha", "--json"], seeded=True, check_json=True),
    ParityCase("cell_diagnose_seeded_human", ["cell", "diagnose", "--cell", "alpha"], seeded=True),
    ParityCase("cell_diagnose_peer_json", ["cell", "diagnose", "beta", "--cell", "alpha", "--json"], seeded=True, check_json=True),
    ParityCase("cell_diagnose_bogus", ["cell", "diagnose", "--bogus"]),

    # --- NEW PARITY CLOSURE: cell who ---
    ParityCase("cell_who_missing_arg", ["cell", "who"]),
    ParityCase("cell_who_bad_id_human", ["cell", "who", "not-an-id"]),
    ParityCase("cell_who_bad_id_json", ["cell", "who", "not-an-id", "--json"], check_json=True),
    ParityCase(
        "cell_who_found_iid_json",
        ["cell", "who", IID_PEER, "--json"],
        seeded=True,
        seed_snapshot=True,
        extra_env={"A4SX_MESH_SESSION": "1", "A4SX_AGENT": "alpha"},
        check_json=True,
    ),
    ParityCase(
        "cell_who_found_short_human",
        ["cell", "who", SHORT_PEER],
        seeded=True,
        seed_snapshot=True,
        extra_env={"A4SX_MESH_SESSION": "1", "A4SX_AGENT": "alpha"},
    ),
    ParityCase(
        "cell_who_found_aid_json",
        ["cell", "who", AID_PEER, "--json"],
        seeded=True,
        seed_snapshot=True,
        extra_env={"A4SX_MESH_SESSION": "1", "A4SX_AGENT": "alpha"},
        check_json=True,
    ),
    ParityCase(
        "cell_who_unknown_json",
        ["cell", "who", "ins_" + "f" * 32, "--json"],
        seeded=True,
        seed_snapshot=True,
        extra_env={"A4SX_MESH_SESSION": "1", "A4SX_AGENT": "alpha"},
        check_json=True,
    ),
    ParityCase(
        "cell_who_unknown_human",
        ["cell", "who", "ins_" + "f" * 32],
        seeded=True,
        seed_snapshot=True,
        extra_env={"A4SX_MESH_SESSION": "1", "A4SX_AGENT": "alpha"},
    ),

    # --- cell attach ---
    ParityCase("cell_attach_bogus", ["cell", "attach", "--bogus"]),
    ParityCase("cell_attach_as_empty_json", ["cell", "attach", "--as", "", "--json"], check_json=True),
    ParityCase("cell_attach_harness_bogus_json", ["cell", "attach", "--harness", "bogus", "--json"], check_json=True),
    ParityCase("cell_attach_target_pid_bad_json", ["cell", "attach", "--target-pid", "notanumber", "--json"], check_json=True),
    ParityCase("cell_attach_signed_out_json", ["cell", "attach", "--json"], signed_in=False, check_json=True),
]


@pytest.mark.parametrize("case", PARITY_CASES, ids=[c.id for c in PARITY_CASES])
def test_cells_group_go_vs_python_parity(case: ParityCase, go_cli, py_cli, stub_registry, tmp_path):
    """Run the exact same command against Go and Python in twin isolated homes and assert parity."""
    results: dict[str, tuple[subprocess.CompletedProcess[str], dict[str, Any] | None]] = {}
    for kind, cli_argv in (("go", go_cli), ("py", py_cli)):
        with IsolatedCliEnv(tmp_path / kind) as env:
            if case.seeded:
                _seed_cell(env, base=stub_registry.base)
            extra = dict(case.extra_env)
            if case.seed_snapshot:
                diag_dir = _seed_diagnose_snapshot(env)
                extra["CLAUDE_CONFIG_DIR"] = str(diag_dir)
            for pre in case.pre_args:
                pr = _run_cli(cli_argv, pre, env, base=stub_registry.base, signed_in=case.signed_in)
                assert pr.returncode == 0, f"{kind} pre-step {pre} failed: {pr.stderr}"
            res = _run_cli(
                cli_argv,
                case.args,
                env,
                base=stub_registry.base,
                signed_in=case.signed_in,
                extra_env=extra,
            )
            cj = None
            cj_path = env.state_a4sx / "cells.json"
            if case.check_cells_json and cj_path.exists():
                cj = json.loads(cj_path.read_text(encoding="utf-8"))
            results[kind] = (res, cj)

    go_res, go_cj = results["go"]
    py_res, py_cj = results["py"]

    # Never crash with a Go panic or Python traceback
    for kind, res in (("go", go_res), ("py", py_res)):
        assert "Traceback (most recent call last)" not in res.stderr, f"{kind} traceback: {res.stderr}"
        assert "panic:" not in res.stderr, f"{kind} panic: {res.stderr}"

    # Exact exit code parity
    assert go_res.returncode == py_res.returncode, (
        f"exit code mismatch for {case.args}: go={go_res.returncode} py={py_res.returncode}\n"
        f"go stdout={go_res.stdout!r}\ngo stderr={go_res.stderr!r}\n"
        f"py stdout={py_res.stdout!r}\npy stderr={py_res.stderr!r}"
    )

    # JSON output shape parity
    if case.check_json:
        gj = json.loads(go_res.stdout)
        pj = json.loads(py_res.stdout)
        assert set(gj.keys()) == set(pj.keys()), f"top-level JSON key mismatch: go={sorted(gj)} py={sorted(pj)}"
        if "cells" in gj and gj["cells"] and pj["cells"]:
            assert set(gj["cells"][0].keys()) == set(pj["cells"][0].keys()), (
                f"cells[0] key mismatch: go={sorted(gj['cells'][0])} py={sorted(pj['cells'][0])}"
            )
        if "found" in gj:
            assert gj == pj, f"JSON value mismatch: go={gj} py={pj}"

    # Persisted cells.json parity
    if case.check_cells_json:
        assert go_cj == py_cj, f"cells.json mismatch:\ngo={go_cj}\npy={py_cj}"


def test_cells_group_documented_intentional_boundaries(go_cli, py_cli, stub_registry, tmp_path):
    """Verify intentional Go-only / Python-only boundaries stay clean and crash-free."""
    # 1. `mesh cells` without --json: both Python and Go print human table (0, #4790)
    with IsolatedCliEnv(tmp_path / "go_human") as env_g, IsolatedCliEnv(tmp_path / "py_human") as env_p:
        rg = _run_cli(go_cli, ["mesh", "cells"], env_g, base=stub_registry.base)
        rp = _run_cli(py_cli, ["mesh", "cells"], env_p, base=stub_registry.base)
        assert rg.returncode == 0
        assert rp.returncode == 0

    # 2. `cell detach --help` and `cell autostart --help`: Go-only commands (0 in Go, 2 in Python)
    for sub in ("detach", "autostart"):
        with IsolatedCliEnv(tmp_path / f"go_{sub}") as env_g, IsolatedCliEnv(tmp_path / f"py_{sub}") as env_p:
            rg = _run_cli(go_cli, ["cell", sub, "--help"], env_g, base=stub_registry.base)
            rp = _run_cli(py_cli, ["cell", sub, "--help"], env_p, base=stub_registry.base)
            assert rg.returncode == 0
            assert rp.returncode == 2
