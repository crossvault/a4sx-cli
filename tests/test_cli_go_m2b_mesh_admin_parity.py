"""M2b mesh admin parity: the Go a4sx CLI (ipcproxy-go/cmd/a4sx) against cli/amdx.py across all 11 ported
mesh admin commands:

  1. mesh create
  2. mesh cell rename
  3. mesh cell approve
  4. mesh cell deny
  5. mesh cell revoke
  6. mesh settings
  7. mesh policy
  8. mesh permit
  9. mesh invite
 10. mesh requests
 11. mesh approve

Each case runs Python `amdx.py` (via a symlink named `a4sx.py`, matching `test_cli_go_m2b_parity.py`) and the
built Go `a4sx` binary in an isolated `IsolatedCliEnv` against the same `StubRegistryServer`, comparing:
  - HTTP calls (method, path + query params, authorization header, and parsed JSON request body fields)
  - `--json` output shape parity (parsed JSON equivalence)
  - exit code parity on success, server error, and `409 needs_signin` (`--no-browser`) cases.

The Go binary is built from this checkout with $A4SX_GO (else `go` on PATH); without a toolchain the module is
skipped, matching tests/test_cli_go_m2b_parity.py.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from tests._netguard import guarded_env
from tests.cli_contract import IsolatedCliEnv, StubRegistryServer
from tests.cli_contract.env import CliResult

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"

SESSION_TOK = "ge_sess_" + "s" * 40
CELL_KEY = "ge_read_" + "c" * 52
MESH_1 = "msh_" + "0" * 31 + "1"
IID_1 = "ins_" + "7" * 32
IID_2 = "ins_" + "8" * 32
IID_PEND = "ins_" + "9" * 32
IID_RES = "ins_" + "a" * 32
INV_1 = "inv_" + "b" * 24
JRQ_1 = "jrq_" + "c" * 24
INTENT_1 = "cfi_parity0123456789"


def _go():
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None


@pytest.fixture(scope="module")
def go_cli():
    from tests._builders import build_go_binary

    if _go() is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    return [str(build_go_binary("./cmd/a4sx", go_bin=_go(), mod_dir=MOD, extra_env=guarded_env(dict(os.environ)), timeout=600))]


class _InProcessPyCli:
    """In-process wrapper for cli/amdx.py that avoids ~100 fresh Python interpreter startups.

    The very first invocation runs the real `python -I a4sx.py` subprocess as a smoke check;
    subsequent calls run `amdx.main()` in-process with isolated env, cwd, argv, stdio, and
    reset module globals (`_HTTP_OPENER`, `_MESH_ENV_NOTE_SHOWN`, `CFG_DIR`, etc.).
    """

    def __init__(self, argv: list[str], link: pathlib.Path, mod):
        self.argv = argv
        self.link = link
        self.mod = mod
        self.subprocess_smoked = False

    def run(self, e: IsolatedCliEnv, args: list[str], extra: dict | None = None) -> CliResult:
        if not self.subprocess_smoked:
            self.subprocess_smoked = True
            t0 = time.monotonic()
            r = subprocess.run(
                self.argv + args,
                capture_output=True,
                env=guarded_env(e.build_env(extra)),
                cwd=str(e.workdir),
                timeout=60,
            )
            return CliResult(
                r.returncode,
                r.stdout.decode("utf-8", "replace"),
                r.stderr.decode("utf-8", "replace"),
                self.argv + args,
                time.monotonic() - t0,
            )
        t0 = time.monotonic()
        mod = self.mod
        old_env = dict(os.environ)
        old_cwd = os.getcwd()
        old_argv = sys.argv
        old_out, old_err = sys.stdout, sys.stderr
        buf_out, buf_err = io.StringIO(), io.StringIO()
        rc = 0
        try:
            os.environ.clear()
            os.environ.update(guarded_env(e.build_env(extra)))
            os.chdir(str(e.workdir))
            sys.argv = [str(self.link)] + list(args)
            sys.stdout, sys.stderr = buf_out, buf_err
            mod._set_prog("a4sx")
            mod.NEW_CFG_DIR, mod.OLD_CFG_DIR = mod._cfg_dirs()
            mod._set_cfg_dir(mod._pick_cfg_dir(mod.NEW_CFG_DIR, mod.OLD_CFG_DIR))
            if hasattr(mod, "_HTTP_OPENER") and hasattr(mod._HTTP_OPENER, "_opener"):
                mod._HTTP_OPENER._opener = None
            if hasattr(mod, "_MESH_ENV_NOTE_SHOWN"):
                if isinstance(mod._MESH_ENV_NOTE_SHOWN, list):
                    mod._MESH_ENV_NOTE_SHOWN.clear()
                else:
                    mod._MESH_ENV_NOTE_SHOWN = False
            try:
                res = mod.main()
                rc = 0 if res is None else int(res)
            except SystemExit as exc:
                if exc.code is None:
                    rc = 0
                elif isinstance(exc.code, int):
                    rc = exc.code
                else:
                    buf_err.write(str(exc.code) + "\n")
                    rc = 1
        finally:
            sys.stdout, sys.stderr = old_out, old_err
            sys.argv = old_argv
            os.chdir(old_cwd)
            os.environ.clear()
            os.environ.update(old_env)
        return CliResult(rc, buf_out.getvalue(), buf_err.getvalue(), self.argv + args, time.monotonic() - t0)


@pytest.fixture(scope="module")
def py_cli(tmp_path_factory):
    from tests._builders import load_python_module

    d = tmp_path_factory.mktemp("py-a4sx-admin")
    link = d / "a4sx.py"
    try:
        link.symlink_to(ROOT / "cli" / "amdx.py")
    except OSError:
        pytest.skip("this system can't make the a4sx.py link (Windows without the symlink right)")
    mod = load_python_module(ROOT / "cli" / "amdx.py", "amdx_go_m2b_mesh_admin", cache=True)
    return _InProcessPyCli([sys.executable, "-I", str(link)], link, mod)


@pytest.fixture
def env(tmp_path):
    with IsolatedCliEnv(tmp_path) as e:
        yield e


def _signed_in(reg: StubRegistryServer) -> dict[str, str]:
    return {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}


def _needs_signin_body(reg: StubRegistryServer, intent: str = INTENT_1) -> dict:
    return {
        "error": {
            "code": "needs_signin",
            "details": {"confirm_url": f"http://{reg.base}/meshes/confirm/{intent}"},
        }
    }


def _run(e: IsolatedCliEnv, argv: list[str] | _InProcessPyCli, args: list[str], extra: dict | None = None) -> CliResult:
    if isinstance(argv, _InProcessPyCli):
        return argv.run(e, args, extra)
    t0 = time.monotonic()
    r = subprocess.run(
        argv + args,
        capture_output=True,
        env=guarded_env(e.build_env(extra)),
        cwd=str(e.workdir),
        timeout=60,
    )
    return CliResult(
        r.returncode,
        r.stdout.decode("utf-8", "replace"),
        r.stderr.decode("utf-8", "replace"),
        argv + args,
        time.monotonic() - t0,
    )


def _call_sig(c) -> tuple[str, str, dict[str, list[str]], str | None, object]:
    parts = urlsplit(c.path)
    return (c.method, parts.path, parse_qs(parts.query, keep_blank_values=True), c.auth, c.body)


def _compare_pair(
    e: IsolatedCliEnv,
    py_cli: list[str],
    go_cli: list[str],
    reg: StubRegistryServer,
    args: list[str],
    extra: dict | None = None,
    *,
    setup=None,
    expect_json: bool = False,
    exact_text: bool = False,
) -> tuple[CliResult, CliResult, list]:
    """Run `args` with Python `amdx.py` and Go `a4sx` against `reg` and verify HTTP + exit + output parity."""
    n0 = len(reg.snapshot_calls())
    if setup:
        setup()
    p = _run(e, py_cli, args, extra)
    n1 = len(reg.snapshot_calls())
    if setup:
        setup()
    g = _run(e, go_cli, args, extra)
    calls = reg.snapshot_calls()
    pc = [_call_sig(c) for c in calls[n0:n1]]
    gc = [_call_sig(c) for c in calls[n1:]]

    assert gc == pc, f"HTTP mismatch for {args}:\n  go={gc!r}\n  py={pc!r}"
    assert g.returncode == p.returncode, (
        f"exit code mismatch for {args}: go={g.returncode} py={p.returncode}\n"
        f"  go stdout={g.stdout!r} stderr={g.stderr!r}\n"
        f"  py stdout={p.stdout!r} stderr={p.stderr!r}"
    )
    if expect_json and p.returncode == 0:
        assert g.json() == p.json(), f"JSON output mismatch for {args}:\n  go={g.stdout!r}\n  py={p.stdout!r}"
    if exact_text:
        assert (g.stdout, g.stderr) == (p.stdout, p.stderr), (
            f"text mismatch for {args}:\n  go=({g.stdout!r}, {g.stderr!r})\n  py=({p.stdout!r}, {p.stderr!r})"
        )
    return p, g, gc


# --- 1. mesh create ---------------------------------------------------------------------------------------------------


def test_mesh_create_parity_explicit_and_desktop_defaults(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on(
            "POST",
            r"/meshes",
            (201, {"mesh_id": MESH_1, "name": "team-dev", "traffic_policy": "own", "protocol": "review",
                   "protocol_version": "1.2"}),
        )
        args = [
            "mesh", "create", "team-dev",
            "--protocol", "review",
            "--protocol-version", "1.2",
            "--description", "Dev mesh",
            "--visibility", "private",
            "--join-policy", "request",
            "--policy", "own",
            "--json",
        ]
        p, _g, calls = _compare_pair(env, py_cli, go_cli, reg, args, _signed_in(reg), expect_json=True)
        assert p.returncode == 0
        assert calls == [(
            "POST",
            "/meshes",
            {},
            f"Bearer {SESSION_TOK}",
            {
                "name": "team-dev",
                "protocol": "review",
                "protocol_version": "1.2",
                "description": "Dev mesh",
                "visibility": "private",
                "join_policy": "request",
                "traffic_policy": "own",
            },
        )]

        # Both Python and Go provide the same defaults (--protocol a4sx.cells --protocol-version 0.1) when omitted.
        p_bare, _g_bare, bare_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "create", "my-mesh"], _signed_in(reg), exact_text=True,
        )
        assert p_bare.returncode == 0
        assert bare_calls == [(
            "POST",
            "/meshes",
            {},
            f"Bearer {SESSION_TOK}",
            {
                "name": "my-mesh",
                "protocol": "a4sx.cells",
                "protocol_version": "0.1",
            },
        )]

        p_def, _g_def, def_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "create", "team-dev", "--policy", "own", "--json"],
            _signed_in(reg), expect_json=True,
        )
        assert p_def.returncode == 0
        assert def_calls == [(
            "POST",
            "/meshes",
            {},
            f"Bearer {SESSION_TOK}",
            {
                "name": "team-dev",
                "protocol": "a4sx.cells",
                "protocol_version": "0.1",
                "traffic_policy": "own",
            },
        )]
        assert p_def.json()["mesh_id"] == MESH_1

        # Error case (400)
        reg.on("POST", r"/meshes", (400, {"error": {"code": "name_taken", "message": "already exists"}}))
        p_err, _g_err, _ = _compare_pair(env, py_cli, go_cli, reg, args, _signed_in(reg))
        assert p_err.returncode == 1

        # 409 needs_signin (--no-browser): both exit 3 and emit confirm URL
        reg.on("POST", r"/meshes", (409, _needs_signin_body(reg)))
        nb_args = [
            "mesh", "create", "team-dev",
            "--protocol", "review",
            "--protocol-version", "1.2",
            "--no-browser",
        ]
        p_ns, g_ns, _ = _compare_pair(env, py_cli, go_cli, reg, nb_args, _signed_in(reg))
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in p_ns.stdout
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout

        # 409 needs_signin with --json --no-browser: both exit 3; Go keeps stdout clean (routes prompt to stderr)
        p_nsj, g_nsj, _ = _compare_pair(env, py_cli, go_cli, reg, args + ["--no-browser"], _signed_in(reg))
        assert p_nsj.returncode == 3 and g_nsj.stdout == ""
        assert f"/meshes/confirm/{INTENT_1}" in g_nsj.stderr


# --- 2. mesh cell rename ----------------------------------------------------------------------------------------------


def test_mesh_cell_rename_parity_success_errors_and_needs_signin(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        def reset_cell():
            cells_dir = env.state_a4sx / "keys" / "cells" / MESH_1
            if cells_dir.exists():
                shutil.rmtree(cells_dir)
            agents_dir = env.state_a4sx / "agents"
            if agents_dir.exists():
                shutil.rmtree(agents_dir)
            cells_json = env.state_a4sx / "cells.json"
            if cells_json.exists():
                cells_json.unlink()
            env.store_cell(
                name="alpha",
                mesh_id=MESH_1,
                instance_id=IID_1,
                key=CELL_KEY,
                mesh_name="review-ring",
                base=reg.base,
                make_default=True,
            )

        # Success
        reg.on(
            "PATCH",
            rf"/meshes/{MESH_1}/instances/{IID_1}",
            (200, {"instance": {"instance_id": IID_1, "name": "beta"}}),
        )
        p, _g, calls = _compare_pair(
            env,
            py_cli,
            go_cli,
            reg,
            ["mesh", "cell", "rename", "alpha", "beta", "--mesh", MESH_1],
            _signed_in(reg),
            setup=reset_cell,
            exact_text=True,
        )
        assert p.returncode == 0
        assert calls == [("PATCH", f"/meshes/{MESH_1}/instances/{IID_1}", {}, f"Bearer {SESSION_TOK}", {"name": "beta"})]
        assert (env.state_a4sx / "keys" / "cells" / MESH_1 / "beta.key").exists()
        assert not (env.state_a4sx / "keys" / "cells" / MESH_1 / "alpha.key").exists()

        # Server error cases: 409 cell_name_taken, 404 instance_not_found, 403 mesh_role_required
        for st, body in (
            (409, {"error": {"code": "cell_name_taken", "message": "taken"}}),
            (404, {"error": {"code": "instance_not_found", "message": "gone"}}),
            (403, {"error": {"code": "mesh_role_required", "message": "nope"}}),
        ):
            reg.on("PATCH", rf"/meshes/{MESH_1}/instances/{IID_1}", (st, body))
            p_err, _g_err, _ = _compare_pair(
                env,
                py_cli,
                go_cli,
                reg,
                ["mesh", "cell", "rename", "alpha", "beta", "--mesh", MESH_1],
                _signed_in(reg),
                setup=reset_cell,
                exact_text=True,
            )
            assert p_err.returncode == 1
            assert (env.state_a4sx / "keys" / "cells" / MESH_1 / "alpha.key").exists()

        # Go supports 409 needs_signin (--no-browser -> exit 3 + confirm URL, leaving alpha.key intact)
        reg.on("PATCH", rf"/meshes/{MESH_1}/instances/{IID_1}", (409, _needs_signin_body(reg)))
        reset_cell()
        g_ns = _run(
            env,
            go_cli,
            ["mesh", "cell", "rename", "alpha", "beta", "--mesh", MESH_1, "--no-browser"],
            _signed_in(reg),
        )
        assert g_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout
        assert (env.state_a4sx / "keys" / "cells" / MESH_1 / "alpha.key").exists()


# --- 3, 4, 5. mesh cell approve / deny / revoke -----------------------------------------------------------------------


def _register_cell_admin_reads(reg: StubRegistryServer) -> None:
    reg.on("GET", rf"/meshes/{MESH_1}", (200, {"mesh_id": MESH_1, "name": "review-ring"}))
    reg.on(
        "GET",
        rf"/meshes/{MESH_1}/instances",
        (
            200,
            {
                "instances": [
                    {"instance_id": IID_PEND, "name": "pend-cell", "status": "pending", "member_id": "mbr_1"},
                    {"instance_id": IID_RES, "name": "res-cell", "status": "reserved", "member_id": "mbr_1"},
                    {"instance_id": IID_1, "name": "act-cell", "status": "active", "member_id": "mbr_1"},
                ]
            },
        ),
    )
    reg.on("GET", rf"/meshes/{MESH_1}/members(?:\?.*)?", (200, {"members": [{"member_id": "mbr_1", "display_name": "Alice"}]}))


def test_mesh_cell_approve_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _register_cell_admin_reads(reg)

        # 202 confirm_url (--no-browser) -> exit 3
        reg.on(
            "POST",
            rf"/meshes/{MESH_1}/instances/{IID_PEND}/approve",
            (202, {"confirm_url": f"http://{reg.base}/meshes/confirm/{INTENT_1}"}),
        )
        p, _g, calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "approve", MESH_1, "pend-cell", "--no-browser"],
            _signed_in(reg), exact_text=True,
        )
        assert p.returncode == 3
        assert calls[-1] == ("POST", f"/meshes/{MESH_1}/instances/{IID_PEND}/approve", {}, f"Bearer {SESSION_TOK}", None)
        assert f"/meshes/confirm/{INTENT_1}" in p.stdout

        # 409 needs_signin (--no-browser) -> exit 3
        reg.on("POST", rf"/meshes/{MESH_1}/instances/{IID_PEND}/approve", (409, _needs_signin_body(reg)))
        p_ns, _g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "approve", MESH_1, IID_PEND, "--no-browser"],
            _signed_in(reg), exact_text=True,
        )
        assert p_ns.returncode == 3

        # Error: 403 mesh_role_required -> exit 1
        reg.on(
            "POST",
            rf"/meshes/{MESH_1}/instances/{IID_PEND}/approve",
            (403, {"error": {"code": "mesh_role_required", "message": "admin required"}}),
        )
        p_err, _g_err, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "approve", MESH_1, "pend-cell", "--no-browser"],
            _signed_in(reg), exact_text=True,
        )
        assert p_err.returncode == 1

        # Pre-flight refusal on reserved/active cell (no POST sent)
        for bad_cell in ("res-cell", "act-cell"):
            p_bad, _g_bad, bad_calls = _compare_pair(
                env, py_cli, go_cli, reg, ["mesh", "cell", "approve", MESH_1, bad_cell, "--no-browser"],
                _signed_in(reg), exact_text=True,
            )
            assert p_bad.returncode == 1
            assert all(m != "POST" for m, *_ in bad_calls)


def test_mesh_cell_deny_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _register_cell_admin_reads(reg)
        reg.on("POST", rf"/meshes/{MESH_1}/instances/{IID_PEND}/deny", (204, {}))

        # Success
        p, _g, calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "deny", MESH_1, "pend-cell", "--yes"],
            _signed_in(reg), exact_text=True,
        )
        assert p.returncode == 0
        assert calls[-1] == ("POST", f"/meshes/{MESH_1}/instances/{IID_PEND}/deny", {}, f"Bearer {SESSION_TOK}", None)

        # Error: 403
        reg.on("POST", rf"/meshes/{MESH_1}/instances/{IID_PEND}/deny", (403, {"error": {"code": "forbidden", "message": "no"}}))
        p_err, _g_err, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "deny", MESH_1, "pend-cell", "--yes"],
            _signed_in(reg), exact_text=True,
        )
        assert p_err.returncode == 1

        # 409 needs_signin (A4SX_NO_BROWSER=1 in IsolatedCliEnv) -> exit 3
        reg.on("POST", rf"/meshes/{MESH_1}/instances/{IID_PEND}/deny", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "deny", MESH_1, "pend-cell", "--yes"],
            _signed_in(reg), exact_text=True,
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout


def test_mesh_cell_revoke_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _register_cell_admin_reads(reg)
        reg.on("DELETE", rf"/meshes/{MESH_1}/instances/{IID_1}", (204, {}))

        # Success
        p, _g, calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "revoke", MESH_1, "act-cell", "--yes"],
            _signed_in(reg), exact_text=True,
        )
        assert p.returncode == 0
        assert calls[-1] == ("DELETE", f"/meshes/{MESH_1}/instances/{IID_1}", {}, f"Bearer {SESSION_TOK}", None)

        # Error: 404
        reg.on("DELETE", rf"/meshes/{MESH_1}/instances/{IID_1}", (404, {"error": {"code": "instance_not_found", "message": "gone"}}))
        p_err, _g_err, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "revoke", MESH_1, IID_1, "--yes"],
            _signed_in(reg), exact_text=True,
        )
        assert p_err.returncode == 1

        # 409 needs_signin (A4SX_NO_BROWSER=1 in IsolatedCliEnv) -> exit 3
        reg.on("DELETE", rf"/meshes/{MESH_1}/instances/{IID_1}", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "cell", "revoke", MESH_1, IID_1, "--yes"],
            _signed_in(reg), exact_text=True,
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout


# --- 6. mesh settings -------------------------------------------------------------------------------------------------


def test_mesh_settings_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}",
            (200, {"mesh_id": MESH_1, "name": "review-ring", "role": "owner", "delivery": {"ttl_s": 900, "offline": "drop"}}),
        )
        reg.on(
            "PUT",
            rf"/meshes/{MESH_1}/delivery",
            (200, {"delivery": {"ttl_s": 1800, "offline": "queue", "queue_max": 50, "overflow": "drop_oldest"}}),
        )

        # Show --json
        p_show, _g_show, show_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "settings", MESH_1, "--json"], _signed_in(reg), expect_json=True
        )
        assert p_show.returncode == 0
        assert show_calls == [("GET", f"/meshes/{MESH_1}", {}, f"Bearer {SESSION_TOK}", None)]

        # Update --json
        upd_args = [
            "mesh", "settings", MESH_1,
            "--delivery-ttl", "30m",
            "--offline", "queue",
            "--queue-max", "50",
            "--overflow", "drop_oldest",
            "--json",
        ]
        p_upd, _g_upd, upd_calls = _compare_pair(env, py_cli, go_cli, reg, upd_args, _signed_in(reg), expect_json=True)
        assert p_upd.returncode == 0
        assert upd_calls[-1] == (
            "PUT",
            f"/meshes/{MESH_1}/delivery",
            {},
            f"Bearer {SESSION_TOK}",
            {"ttl_s": 1800, "offline": "queue", "queue_max": 50, "overflow": "drop_oldest"},
        )

        # Error (403)
        reg.on("PUT", rf"/meshes/{MESH_1}/delivery", (403, {"error": {"code": "mesh_role_required", "message": "admin only"}}))
        p_err, _g_err, _ = _compare_pair(env, py_cli, go_cli, reg, upd_args, _signed_in(reg))
        assert p_err.returncode == 1

        # 409 needs_signin (--no-browser) -> exit 3
        reg.on("PUT", rf"/meshes/{MESH_1}/delivery", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "settings", MESH_1, "--delivery-ttl", "2h", "--no-browser"],
            _signed_in(reg), exact_text=True,
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout

        # 409 needs_signin with --json --no-browser: both exit 3, Go keeps stdout clean
        p_nsj, g_nsj, _ = _compare_pair(env, py_cli, go_cli, reg, upd_args + ["--no-browser"], _signed_in(reg))
        assert p_nsj.returncode == 3 and g_nsj.stdout == ""
        assert f"/meshes/confirm/{INTENT_1}" in g_nsj.stderr


# --- 7. mesh policy ---------------------------------------------------------------------------------------------------


def test_mesh_policy_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}",
            (200, {"mesh_id": MESH_1, "name": "review-ring", "traffic_policy": "own", "my_member_id": "mbr_1", "role": "owner"}),
        )
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/policy",
            (
                200,
                {
                    "policy_mode": "grants",
                    "preset": "own",
                    "version": 3,
                    "document": {
                        "grants": [{"src": f"cell:{IID_1}", "dst": f"cell:{IID_2}", "cap": ["message", "reply"]}],
                        "deny": [],
                        "groups": {},
                        "tests": [],
                    },
                },
            ),
        )
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/policy/effective(?:\?.*)?",
            (200, {"policy": "own", "policy_rev": 3, "cells": [{"instance_id": IID_1, "name": "alpha", "status": "active", "can_talk_to": 1, "reachable_from": 1}]}),
        )
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/instances",
            (
                200,
                {
                    "instances": [
                        {"instance_id": IID_1, "name": "alpha", "aid": "Iaaaaaaaaaaaaaaaa", "status": "active", "member_id": "mbr_1"},
                        {"instance_id": IID_2, "name": "beta", "aid": "Ibbbbbbbbbbbbbbbb", "status": "active", "member_id": "mbr_2"},
                    ]
                },
            ),
        )
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/members(?:\?.*)?",
            (200, {"members": [{"member_id": "mbr_1", "display_name": "Alice"}, {"member_id": "mbr_2", "display_name": "Bob"}]}),
        )
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/policy/explain\?.*",
            (200, {"decision": "allowed", "by": "grant", "rules": [{"ref": "grant:0", "src": f"cell:{IID_1}", "dst": f"cell:{IID_2}"}]}),
        )
        reg.on("PUT", rf"/meshes/{MESH_1}/traffic-policy", (200, {"traffic_policy": "closed"}))

        # 1) --export --json
        p_exp, _, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "--export", "--json"], _signed_in(reg), expect_json=True)
        assert p_exp.returncode == 0

        # 2) --effective --json
        p_eff, _, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "--effective", "--json"], _signed_in(reg), expect_json=True)
        assert p_eff.returncode == 0

        # 3) --explain alpha beta --cap message --json (verifies query params src, dst, cap)
        p_ex, _, ex_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "--explain", "alpha", "beta", "--cap", "message", "--json"],
            _signed_in(reg), expect_json=True,
        )
        assert p_ex.returncode == 0
        assert ex_calls[-1] == (
            "GET",
            f"/meshes/{MESH_1}/policy/explain",
            {"src": [IID_1], "dst": [IID_2], "cap": ["message"]},
            f"Bearer {SESSION_TOK}",
            None,
        )

        # 4) Set preset positional --json
        p_set, _, set_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "closed", "--json"], _signed_in(reg), expect_json=True
        )
        assert p_set.returncode == 0
        assert set_calls == [("PUT", f"/meshes/{MESH_1}/traffic-policy", {}, f"Bearer {SESSION_TOK}", {"traffic_policy": "closed"})]

        # 5) Preset-only server fallback (/policy -> 404)
        reg.on("GET", rf"/meshes/{MESH_1}/policy", (404, {"error": {"code": "not_found"}}))
        p_fb, _, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "--json"], _signed_in(reg), expect_json=True)
        assert p_fb.returncode == 0

        # 6) Error (403)
        reg.on("PUT", rf"/meshes/{MESH_1}/traffic-policy", (403, {"error": {"code": "mesh_role_required", "message": "admin only"}}))
        p_err, _, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "closed", "--json"], _signed_in(reg))
        assert p_err.returncode == 1

        # 7) 409 needs_signin (--no-browser) -> exit 3
        reg.on("PUT", rf"/meshes/{MESH_1}/traffic-policy", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "--preset", "open", "--no-browser"],
            _signed_in(reg), exact_text=True,
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout


# --- 8. mesh permit ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "permit_args",
    [
        ["alpha", "beta", "--both", "--json"],
        ["alpha", "beta", "--one-way", "--json"],
        ["alpha", "beta", "--none", "--json"],
        ["alpha", "beta", "--default", "--json"],
        ["tag:prod", "*", "--both", "--no-replies", "--json"],
        ["tag:prod", "*", "--block", "--json"],
        ["tag:prod", "*", "--unblock", "--json"],
        ["tag:prod", "*", "--remove", "--json"],
    ],
    ids=["both", "one-way", "none", "default", "tag-no-replies", "block", "unblock", "remove"],
)
def test_mesh_permit_modes_parity(env, py_cli, go_cli, permit_args):
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on("GET", rf"/meshes/{MESH_1}", (200, {"mesh_id": MESH_1, "name": "review-ring", "traffic_policy": "own"}))
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/instances",
            (200, {"instances": [{"instance_id": IID_1, "name": "alpha", "status": "active"},
                                 {"instance_id": IID_2, "name": "beta", "status": "active"}]}),
        )
        reg.on("GET", rf"/meshes/{MESH_1}/members(?:\?.*)?", (200, {"members": []}))
        # Seed one grant and one deny so --default, --unblock, --remove all issue a real PUT
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/policy",
            (
                200,
                {
                    "mesh_id": MESH_1,
                    "policy_mode": "grants",
                    "preset": "own",
                    "version": 4,
                    "document": {
                        "grants": [
                            {"src": f"cell:{IID_1}", "dst": f"cell:{IID_2}", "cap": ["message", "reply"]},
                            {"src": "tag:prod", "dst": "*", "cap": ["message", "reply"]},
                        ],
                        "deny": [{"src": "tag:prod", "dst": "*"}],
                        "groups": {},
                        "tests": [],
                    },
                },
            ),
        )
        reg.on("PUT", rf"/meshes/{MESH_1}/policy", (200, {"version": 5, "diff": {"gained": 1, "lost": 0}}))

        p, _g, calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "permit", MESH_1] + permit_args, _signed_in(reg), expect_json=True
        )
        assert p.returncode == 0
        put_calls = [c for c in calls if c[0] == "PUT"]
        assert len(put_calls) == 1
        assert put_calls[0][1] == f"/meshes/{MESH_1}/policy"
        assert put_calls[0][4]["if_version"] == 4


def test_mesh_permit_error_and_needs_signin_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on("GET", rf"/meshes/{MESH_1}", (200, {"mesh_id": MESH_1, "name": "review-ring", "traffic_policy": "own"}))
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/instances",
            (200, {"instances": [{"instance_id": IID_1, "name": "alpha", "status": "active"},
                                 {"instance_id": IID_2, "name": "beta", "status": "active"}]}),
        )
        reg.on("GET", rf"/meshes/{MESH_1}/members(?:\?.*)?", (200, {"members": []}))
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/policy",
            (200, {"mesh_id": MESH_1, "policy_mode": "grants", "preset": "own", "version": 4,
                   "document": {"grants": [], "deny": [], "groups": {}, "tests": []}}),
        )

        # Error (403) -> exit 1
        reg.on("PUT", rf"/meshes/{MESH_1}/policy", (403, {"error": {"code": "mesh_role_required", "message": "admin only"}}))
        p_err, _, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "permit", MESH_1, "alpha", "beta", "--both", "--json"], _signed_in(reg)
        )
        assert p_err.returncode == 1

        # 409 needs_signin (--no-browser) -> exit 3
        reg.on("PUT", rf"/meshes/{MESH_1}/policy", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "permit", MESH_1, "alpha", "beta", "--both", "--no-browser"],
            _signed_in(reg), exact_text=True,
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout


# --- 9. mesh invite ---------------------------------------------------------------------------------------------------


def test_mesh_invite_parity(env, py_cli, go_cli):
    secret = "a4sx_minv_PARITYSECRETDO_NOT_LEAK"
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/invites",
            (200, {"invites": [{"invite_id": INV_1, "status": "active", "role": "member", "uses": 0, "max_uses": 5, "expires_at": "2026-12-28T00:00:00Z"}]}),
        )
        reg.on("DELETE", rf"/meshes/{MESH_1}/invites/{INV_1}", (204, {}))
        reg.on("POST", rf"/meshes/{MESH_1}/invites", (201, {"invite": {"invite_id": INV_1}, "secret": secret}))

        # List --json
        p_lst, _, lst_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--list", "--json"], _signed_in(reg), expect_json=True
        )
        assert p_lst.returncode == 0
        assert lst_calls == [("GET", f"/meshes/{MESH_1}/invites", {}, f"Bearer {SESSION_TOK}", None)]

        # Revoke
        p_rev, _, rev_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--revoke", INV_1], _signed_in(reg), exact_text=True
        )
        assert p_rev.returncode == 0
        assert rev_calls == [("DELETE", f"/meshes/{MESH_1}/invites/{INV_1}", {}, f"Bearer {SESSION_TOK}", None)]

        # Create (verifies body fields + secret is NEVER printed)
        create_args = [
            "mesh", "invite", MESH_1,
            "--role", "member",
            "--email", "alice@example.com",
            "--max-uses", "5",
            "--expires", "24h",
            "--note", "welcome",
        ]
        p_cr, g_cr, cr_calls = _compare_pair(env, py_cli, go_cli, reg, create_args, _signed_in(reg), exact_text=True)
        assert p_cr.returncode == 0
        assert secret not in (p_cr.stdout + p_cr.stderr + g_cr.stdout + g_cr.stderr)
        assert cr_calls == [(
            "POST",
            f"/meshes/{MESH_1}/invites",
            {},
            f"Bearer {SESSION_TOK}",
            {"max_uses": 5, "expires_in_s": 86400, "bound_email": "alice@example.com", "role": "member", "note": "welcome"},
        )]

        # Error: public invite with no_hub (400) -> exit 1
        reg.on("POST", rf"/meshes/{MESH_1}/invites", (400, {"error": {"code": "bad_field", "details": {"field": "public", "reason": "no_hub"}}}))
        p_err, _, err_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--public"], _signed_in(reg), exact_text=True
        )
        assert p_err.returncode == 1
        assert err_calls == [("POST", f"/meshes/{MESH_1}/invites", {}, f"Bearer {SESSION_TOK}", {"public": True})]

        # 409 needs_signin (--no-browser) -> exit 3
        reg.on("POST", rf"/meshes/{MESH_1}/invites", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, create_args + ["--no-browser"], _signed_in(reg), exact_text=True
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout

        # 409 needs_signin on --list --json --no-browser: both exit 3; Go keeps stdout clean
        reg.on("GET", rf"/meshes/{MESH_1}/invites", (409, _needs_signin_body(reg)))
        p_lns, g_lns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--list", "--json", "--no-browser"], _signed_in(reg)
        )
        assert p_lns.returncode == 3 and g_lns.stdout == ""
        assert f"/meshes/confirm/{INTENT_1}" in g_lns.stderr


# --- 10. mesh requests ------------------------------------------------------------------------------------------------


def test_mesh_requests_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on(
            "GET",
            rf"/meshes/{MESH_1}/requests\?.*",
            (200, {"requests": [{"request_id": JRQ_1, "display_name": "Bob", "status": "pending",
                                 "created_at": "2026-12-21T10:00:00Z", "message": "please let me in"}]}),
        )
        reg.on("DELETE", rf"/meshes/{MESH_1}/requests/{JRQ_1}", (204, {}))

        # List --status pending --json (verifies query params)
        p_lst, _, lst_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--status", "pending", "--json"],
            _signed_in(reg), expect_json=True,
        )
        assert p_lst.returncode == 0
        assert lst_calls == [("GET", f"/meshes/{MESH_1}/requests", {"status": ["pending"]}, f"Bearer {SESSION_TOK}", None)]

        # List --status approved --json
        p_app, _, app_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--status", "approved", "--json"],
            _signed_in(reg), expect_json=True,
        )
        assert p_app.returncode == 0
        assert app_calls == [("GET", f"/meshes/{MESH_1}/requests", {"status": ["approved"]}, f"Bearer {SESSION_TOK}", None)]

        # Withdraw
        p_wd, _, wd_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--withdraw", JRQ_1],
            _signed_in(reg), exact_text=True,
        )
        assert p_wd.returncode == 0
        assert wd_calls == [("DELETE", f"/meshes/{MESH_1}/requests/{JRQ_1}", {}, f"Bearer {SESSION_TOK}", None)]

        # Error (403)
        reg.on("GET", rf"/meshes/{MESH_1}/requests\?.*", (403, {"error": {"code": "mesh_role_required", "message": "admin only"}}))
        p_err, _, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--json"], _signed_in(reg), exact_text=True
        )
        assert p_err.returncode == 1

        # 409 needs_signin (--no-browser) -> exit 3
        reg.on("GET", rf"/meshes/{MESH_1}/requests\?.*", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--no-browser"], _signed_in(reg), exact_text=True
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout

        # 409 needs_signin with --json --no-browser: both exit 3; Go keeps stdout clean
        p_nsj, g_nsj, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--json", "--no-browser"], _signed_in(reg)
        )
        assert p_nsj.returncode == 3 and g_nsj.stdout == ""
        assert f"/meshes/confirm/{INTENT_1}" in g_nsj.stderr


# --- 11. mesh approve -------------------------------------------------------------------------------------------------


def test_mesh_approve_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on("POST", rf"/meshes/{MESH_1}/requests/{JRQ_1}/approve", (200, {"status": "approved"}))
        reg.on("POST", rf"/meshes/{MESH_1}/requests/{JRQ_1}/deny", (200, {"status": "denied"}))

        # Approve
        p_ok, _, ok_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "approve", MESH_1, JRQ_1], _signed_in(reg), exact_text=True
        )
        assert p_ok.returncode == 0
        assert ok_calls == [("POST", f"/meshes/{MESH_1}/requests/{JRQ_1}/approve", {}, f"Bearer {SESSION_TOK}", {"role": "member"})]

        # Deny with --reason
        p_deny, _, deny_calls = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "approve", MESH_1, JRQ_1, "--deny", "--reason", "not on team"],
            _signed_in(reg), exact_text=True,
        )
        assert p_deny.returncode == 0
        assert deny_calls == [("POST", f"/meshes/{MESH_1}/requests/{JRQ_1}/deny", {}, f"Bearer {SESSION_TOK}", {"reason": "not on team"})]

        # Error (404)
        reg.on("POST", rf"/meshes/{MESH_1}/requests/{JRQ_1}/approve", (404, {"error": {"code": "request_not_found", "message": "gone"}}))
        p_err, _, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "approve", MESH_1, JRQ_1], _signed_in(reg), exact_text=True
        )
        assert p_err.returncode == 1

        # 409 needs_signin (--no-browser) -> exit 3
        reg.on("POST", rf"/meshes/{MESH_1}/requests/{JRQ_1}/approve", (409, _needs_signin_body(reg)))
        p_ns, g_ns, _ = _compare_pair(
            env, py_cli, go_cli, reg, ["mesh", "approve", MESH_1, JRQ_1, "--no-browser"],
            _signed_in(reg), exact_text=True,
        )
        assert p_ns.returncode == 3
        assert f"/meshes/confirm/{INTENT_1}" in g_ns.stdout


def test_inprocess_py_cli_moves_all_cfg_paths_into_test_config_dir(tmp_path, py_cli):
    """After an in-process run, every path in cli/amdx.py's _CFG_PATHS must sit under the test config dir."""
    env = IsolatedCliEnv(tmp_path)
    try:
        py_cli.run(env, ["--version"])
        py_cli.run(env, ["--version"])  # guarantees the in-process branch ran even if first test
        mod = py_cli.mod
        cfg_root = pathlib.Path(mod.CFG_DIR).resolve()
        expected_base = (env.home / ".config").resolve()
        assert cfg_root == expected_base / "a4sx" or expected_base in cfg_root.parents
        assert mod._CFG_PATHS, "expected non-empty _CFG_PATHS"
        for name in mod._CFG_PATHS:
            val = pathlib.Path(getattr(mod, name)).resolve()
            assert val == cfg_root or cfg_root in val.parents, (
                f"amdx.{name}={val} escaped test config root {cfg_root}"
            )
    finally:
        env.close()
