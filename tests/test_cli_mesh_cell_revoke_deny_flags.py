"""Targeted unit tests for --wait and --no-browser on `a4sx mesh cell revoke` and `a4sx mesh cell deny`."""

import argparse
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_amdx():
    spec = importlib.util.spec_from_file_location("amdx_revoke_deny_test", ROOT / "cli" / "amdx.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mesh_cell_revoke_and_deny_accept_wait_and_no_browser():
    amdx = _load_amdx()
    parser = argparse.ArgumentParser(prog="a4sx")
    sub = parser.add_subparsers(dest="cmd")
    amdx._mesh_add_parser(sub)
    for verb in ("revoke", "deny"):
        a_default = parser.parse_args(["mesh", "cell", verb, "msh_0123456789abcdef", "ins_0123456789abcdef"])
        assert a_default.fn is amdx.cmd_mesh_cell_admin
        assert a_default.cell_cmd == verb
        assert a_default.wait is False
        assert a_default.no_browser is False

        a_flags = parser.parse_args(
            ["mesh", "cell", verb, "msh_0123456789abcdef", "ins_0123456789abcdef", "--yes", "--wait", "--no-browser"]
        )
        assert a_flags.fn is amdx.cmd_mesh_cell_admin
        assert a_flags.cell_cmd == verb
        assert a_flags.yes is True
        assert a_flags.wait is True
        assert a_flags.no_browser is True
