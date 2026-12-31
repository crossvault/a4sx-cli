"""M2b: the Go a4sx CLI (ipcproxy-go/cmd/a4sx) against cli/amdx.py on the same inputs, byte for byte.

Each case runs the Python CLI (as `a4sx`, through a link named a4sx.py, so both say the same program name) and the
Go binary in one isolated environment (tests/cli_contract: temp home, XDG, Claude config, a closed default base),
against the same stub registry, and compares the exit status, stdout, stderr and the HTTP calls each made (method,
path, sign-in). The W2-0 contract (tests/test_cli_contract_*.py) says what the documents must hold; this says the
Go build says it exactly as Python does, error lines included.

The Go binary is built from this checkout with $A4SX_GO (else `go` on PATH); without a toolchain the module is
skipped.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
import traceback

import pytest

from tests.cli_contract import IsolatedCliEnv, StubRegistryServer
from tests.cli_contract.env import CliResult

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"

SESSION_TOK = "ge_sess_" + "s" * 40
CELL_KEY = "ge_read_" + "c" * 52
MESH_1 = "msh_" + "0" * 31 + "1"
MESH_2 = "msh_" + "0" * 31 + "2"
IID_1 = "ins_" + "7" * 32
IID_2 = "ins_" + "8" * 32


def _go():
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None




@pytest.fixture(scope="module")
def go_cli():
    from tests._builders import build_go_binary

    if _go() is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    return [str(build_go_binary("./cmd/a4sx", go_bin=_go(), mod_dir=MOD, timeout=600))]


class _InProcessPyCli:
    """In-process wrapper for cli/amdx.py that avoids ~180 fresh Python interpreter startups.

    The very first invocation runs the real `python -I a4sx.py` subprocess as a smoke check;
    subsequent calls run `amdx.main()` in-process with isolated env, cwd, argv, and stdio.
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
            r = subprocess.run(self.argv + args, capture_output=True, env=e.build_env(extra),
                               cwd=str(e.workdir), timeout=60)
            return CliResult(r.returncode, r.stdout.decode("utf-8", "replace"),
                             r.stderr.decode("utf-8", "replace"), self.argv + args, time.monotonic() - t0)
        t0 = time.monotonic()
        mod = self.mod
        old_env = dict(os.environ)
        old_cwd = os.getcwd()
        old_argv = sys.argv
        old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr
        buf_out, buf_err = io.StringIO(), io.StringIO()
        rc = 0
        try:
            os.environ.clear()
            os.environ.update(e.build_env(extra))
            os.chdir(str(e.workdir))
            sys.argv = [str(self.link)] + list(args)
            sys.stdin, sys.stdout, sys.stderr = io.StringIO(""), buf_out, buf_err
            mod._set_prog("a4sx")
            mod.NEW_CFG_DIR, mod.OLD_CFG_DIR = mod._cfg_dirs()
            mod._set_cfg_dir(mod._pick_cfg_dir(mod.NEW_CFG_DIR, mod.OLD_CFG_DIR))
            if hasattr(mod, "_HTTP_OPENER"):
                mod._HTTP_OPENER._opener = None
            if hasattr(mod, "_MESH_ENV_NOTE_SHOWN"):
                mod._MESH_ENV_NOTE_SHOWN.clear()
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
            except Exception:
                traceback.print_exc(file=buf_err)
                rc = 1
        finally:
            sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err
            sys.argv = old_argv
            os.chdir(old_cwd)
            os.environ.clear()
            os.environ.update(old_env)
        return CliResult(rc, buf_out.getvalue(), buf_err.getvalue(), self.argv + args, time.monotonic() - t0)


@pytest.fixture(scope="module")
def py_cli(tmp_path_factory):
    from tests._builders import load_python_module

    d = tmp_path_factory.mktemp("py-a4sx")
    link = d / "a4sx.py"
    try:
        link.symlink_to(ROOT / "cli" / "amdx.py")
    except OSError:
        pytest.skip("this system can't make the a4sx.py link (Windows without the symlink right)")
    mod = load_python_module(ROOT / "cli" / "amdx.py", "amdx_go_m2b_parity", cache=True)
    return _InProcessPyCli([sys.executable, "-I", str(link)], link, mod)


@pytest.fixture
def env(tmp_path):
    with IsolatedCliEnv(tmp_path) as e:
        yield e


def _run(e: IsolatedCliEnv, argv, args: list[str], extra: dict | None = None) -> CliResult:
    if isinstance(argv, _InProcessPyCli):
        return argv.run(e, args, extra)
    t0 = time.monotonic()
    r = subprocess.run(argv + args, capture_output=True, env=e.build_env(extra), cwd=str(e.workdir), timeout=60)
    return CliResult(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"),
                     argv + args, time.monotonic() - t0)


def _same(e, py_cli, go_cli, reg, args, extra=None, setup=None):
    """Run args with both CLIs; the HTTP calls each made are compared too. `setup` runs before each of them (the
    state one run changes is made again for the other)."""
    n0 = len(reg.snapshot_calls()) if reg else 0
    if setup:
        setup()
    p = _run(e, py_cli, args, extra)
    n1 = len(reg.snapshot_calls()) if reg else 0
    if setup:
        setup()
    g = _run(e, go_cli, args, extra)
    calls = reg.snapshot_calls() if reg else []
    pc = [(c.method, c.path, c.auth) for c in calls[n0:n1]]
    gc = [(c.method, c.path, c.auth) for c in calls[n1:]]
    assert (g.returncode, g.stdout, g.stderr) == (p.returncode, p.stdout, p.stderr), args
    assert gc == pc, args
    return p


CARD_1 = {"mesh_id": MESH_1, "name": "review-ring", "protocol": "review", "visibility": "private", "role": "owner",
          "status": "active", "member_count": 3, "traffic_policy": "open", "policy_rev": 4, "my_member_id": "mem_1"}
CARD_2 = {"mesh_id": MESH_2, "name": "build-ring", "protocol": "review", "role": "member", "status": "active",
          "description": "ünïcode ✓ \u202e hidden"}
USAGE = {"v": 1, "at": "2026-12-18T12:00:00Z", "plan": "free", "links": {"open": 4, "limit": 16},
         "ratio": 0.5, "big": 12345678901234567890, "neg": -1.5e-7}


def _cfg_dir(e: IsolatedCliEnv) -> pathlib.Path:
    """The CLI's config folder in `e`: home/.config/a4sx, wherever XDG_CONFIG_HOME points."""
    return e.home / ".config" / "a4sx"


def _signed_in(reg):
    return {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}


@pytest.mark.parametrize("args", [
    ["mesh", "list", "--json"],
    ["mesh", "list", "re v", "--protocol", "review", "--mine", "--joinable", "--workspace", "w s", "--json"],
    ["mesh", "list", "--jso"],
    ["mesh", "show", MESH_1, "--json"],
    ["mesh", "show", "review-ring", "--json"],
    ["mesh", "show", "nope-ring", "--json"],
    ["mesh", "show", "Bad Name!", "--json"],
    ["mesh", "show", "a\\b", "--json"],
    ["mesh", "show", "a\\'b", "--json"],
    ["mesh", "me", "--json"],
    ["mesh", "usage", "--json"],
])
def test_reads_signed_in(env, py_cli, go_cli, args):
    with StubRegistryServer(strict_routes=False) as reg:
        def lst(req):
            if "cursor=c2" in req.path:
                return 200, {"meshes": [CARD_2, "junk"], "next_cursor": None}
            if "q=review-ring" in req.path:
                return 200, {"meshes": [CARD_1]}
            return 200, {"meshes": [CARD_1], "next_cursor": "c2"}
        reg.on("GET", r"/meshes\?.*", lst)
        reg.on("GET", rf"/meshes/{MESH_1}", (200, CARD_1))
        reg.on("GET", r"/me/mesh/overview", (200, {"v": 1, "cells": [], "x": [1, 2.0, None, True]}))
        reg.on("GET", r"/me/mesh/usage", (200, USAGE))
        _same(env, py_cli, go_cli, reg, args, _signed_in(reg))


@pytest.mark.parametrize("cmd", [["mesh", "list", "--json"], ["mesh", "show", MESH_1, "--json"],
                                 ["mesh", "me", "--json"], ["mesh", "usage", "--json"]])
@pytest.mark.parametrize("answer", [
    (401, {"error": {"code": "auth_invalid", "message": "Token expired."}}),
    (404, {"error": {"code": "mesh_not_found", "message": "Not found."}}),
    (404, {"error": {"code": "not_found", "message": "No such route"}}),
    (403, {"error": {"code": "key_not_instance_capable", "message": "no", "details": {"reason": "cell_first"}}}),
    (429, {"error": {"code": "rate_limited", "message": "slow down ge_sess_abcdefgh"}}),
    (429, {"error": {"code": "rate_limited", "message": "x " * 93 + CELL_KEY}}),       # a longer text
    (500, {"oops": True}),
    (302, {}),
    (409, {"error": "legacy_code", "reason": "flat"}),
])
def test_read_errors(env, py_cli, go_cli, cmd, answer):
    with StubRegistryServer(strict_routes=False) as reg:
        st, body = answer
        extra = {"Location": "https://elsewhere.example/x?secret=1"} if st == 302 else {}
        reg.on("GET", r"/accounts/me", (401, {"error": {"code": "auth_invalid"}}))
        reg.on("GET", r"/meshes", (401, {"error": {"code": "auth_missing"}}))
        reg.on("GET", r"/(?!accounts/me$)(?!meshes$).*", (st, body, extra))
        _same(env, py_cli, go_cli, reg, cmd, _signed_in(reg))


@pytest.mark.parametrize("cmd", [["mesh", "list", "--json"], ["mesh", "me", "--json"], ["mesh", "usage", "--json"],
                                 ["mesh", "cells", "--json"]])
def test_offline_signed_out_and_elsewhere(env, py_cli, go_cli, cmd):
    _same(env, py_cli, go_cli, None, cmd, {"A4SX_BASE": env.closed_port.host_port, "A4SX_SESSION": SESSION_TOK})
    _same(env, py_cli, go_cli, None, cmd, {"A4SX_BASE": env.closed_port.host_port})
    # a stored sign-in for another server
    cfg = _cfg_dir(env)
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "session").write_text(SESSION_TOK + "\n", encoding="utf-8")
    (cfg / "amdx.json").write_text(json.dumps({"base": "elsewhere.example"}), encoding="utf-8")
    if os.name != "nt":
        os.chmod(cfg / "session", 0o600)
    _same(env, py_cli, go_cli, None, cmd, {"A4SX_BASE": env.closed_port.host_port})
    _same(env, py_cli, go_cli, None, cmd, {"A4SX_BASE": env.closed_port.host_port, "A4SX_SESSION": SESSION_TOK})


@pytest.mark.parametrize("base", ["user@host", "http://", "h:99999", "ftp://x", "a..b", "[::1", "[fe80::1]:0", "x y"])
def test_bad_bases(env, py_cli, go_cli, base):
    _same(env, py_cli, go_cli, None, ["mesh", "usage", "--json"], {"A4SX_BASE": base, "A4SX_SESSION": SESSION_TOK})
    _same(env, py_cli, go_cli, None, ["mesh", "list", "--json"], {"A4SX_BASE": base, "A4SX_SESSION": SESSION_TOK})


def _store(env, reg):
    env.store_cell(name="reviewer", mesh_id=MESH_1, instance_id=IID_1, key=CELL_KEY, mesh_name="review-ring",
                   base=reg.base, make_default=True)
    env.store_cell(name="builder", mesh_id=MESH_2, instance_id=IID_2, key=CELL_KEY, mesh_name="build-ring")


def test_cells(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _store(env, reg)
        _same(env, py_cli, go_cli, reg, ["mesh", "cells", "--json"], {"A4SX_BASE": reg.base})
        reg.on("GET", r"/me/mesh/cells", (200, {"cells": [
            {"instance_id": IID_1, "name": "reviewer", "mesh_id": MESH_1, "mesh_name": "review-ring", "status": "active",
             "launch_profile": {"id": "prof-1", "name": "default\u0007-profile"}, "tags": ["tag:a", "bad tag", 3],
             "operator": "op-1", "router": "https://user:pw@router.example:443/path?q", "profile_source": "assigned",
             "route": {"operator": "op-1", "model": "claude-opus", "effort": "high"}}]}))
        reg.on("GET", rf"/meshes/{MESH_1}", (200, CARD_1))
        reg.on("GET", rf"/meshes/{MESH_2}", (404, {"error": {"code": "mesh_not_found"}}))
        reg.on("GET", rf"/meshes/{MESH_1}/policy/effective.*",
               (200, {"cells": [{"instance_id": IID_1, "can_talk_to": 2, "reachable_from": True}]}))
        reg.on("GET", r"/me/mesh/usage", (200, USAGE))
        _same(env, py_cli, go_cli, reg, ["mesh", "cells", "--json"], _signed_in(reg))


def test_cells_last_session_matches_python(env, py_cli, go_cli):
    """`mesh cells --json` emits `last_session` in Go matching Python's `_cell_last_get` for valid, invalid, and absent records."""
    with StubRegistryServer(strict_routes=False) as reg:
        _store(env, reg)
        good_dir = env.state_a4sx / "agents" / "reviewer" / "state"
        good_dir.mkdir(parents=True, exist_ok=True)
        abs_cwd = str(env.tmp_path / "work")
        (good_dir / "cell-last-session.json").write_text(
            json.dumps({"v": 1, "cells": {IID_1: {"sid": "11111111-2222-3333-4444-555555555555", "cwd": abs_cwd, "at": 1700000000}}}),
            encoding="utf-8",
        )
        bad_dir = env.state_a4sx / "agents" / "builder" / "state"
        bad_dir.mkdir(parents=True, exist_ok=True)
        (bad_dir / "cell-last-session.json").write_text(
            json.dumps({"v": 1, "cells": {IID_2: {"sid": "22222222-2222-3333-4444-555555555555", "cwd": "relative/path"}}}),
            encoding="utf-8",
        )
        p = _same(env, py_cli, go_cli, reg, ["mesh", "cells", "--json"], {"A4SX_BASE": reg.base})
    by_name = {c["name"]: c for c in json.loads(p.stdout)["cells"]}
    assert by_name["reviewer"]["last_session"] == {"id": "11111111-2222-3333-4444-555555555555", "cwd": abs_cwd}
    assert by_name["builder"]["last_session"] is None


def test_cells_secret_labels_and_rows_without_iid(env, py_cli, go_cli):
    """#3347 S1: the credential-label check is case-insensitive all through (GE_READ_abc is suppressed); S3: a
    server row with no instance_id is no verdict for its mesh (`unknown`, never `revoked`)."""
    with StubRegistryServer(strict_routes=False) as reg:
        _store(env, reg)
        reg.on("GET", r"/me/mesh/cells", (200, {"cells": [
            {"instance_id": IID_1, "name": "reviewer", "mesh_id": MESH_1, "status": "active",
             "operator": "GE_READ_abc", "route": {"operator": "op-1", "model": "GE_READ_abc", "effort": "high"}},
            {"mesh_id": MESH_2, "name": "x"}]}))
        reg.on("GET", rf"/meshes/{MESH_1}", (200, CARD_1))
        reg.on("GET", rf"/meshes/{MESH_2}", (404, {"error": {"code": "mesh_not_found"}}))
        reg.on("GET", r"/me/mesh/usage", (200, USAGE))
        p = _same(env, py_cli, go_cli, reg, ["mesh", "cells", "--json"], _signed_in(reg))
    assert "GE_READ_abc" not in p.stdout
    builder = [c for c in json.loads(p.stdout)["cells"] if c["name"] == "builder"][0]
    assert builder["registry"]["state"] == "unknown"


@pytest.mark.skipif(os.name == "nt", reason="a symlink needs a right Windows test runs don't have")
def test_cells_state_dir_link_is_refused(env, py_cli, go_cli):
    """#3347 S2: <state>/a4sx that is a link stops `mesh cells --json` (the cells lock's _ipc_secure_dir), never an
    unlocked read through the link. Python: a traceback, exit 1; Go: the refusal document, exit 1."""
    real = env.tmp_path / "real-a4sx"
    real.mkdir(mode=0o700)
    if env.state_a4sx.exists():
        shutil.rmtree(env.state_a4sx)
    env.state_a4sx.symlink_to(real)
    for cli in (py_cli, go_cli):
        r = _run(env, cli, ["mesh", "cells", "--json"])
        assert r.returncode == 1 and "not a real directory" in r.stdout + r.stderr, (cli, r.stdout, r.stderr[-300:])
    assert '"cells"' not in r.stdout


def test_cells_broken_list_and_no_cells(env, py_cli, go_cli):
    _same(env, py_cli, go_cli, None, ["mesh", "cells", "--json"])
    env.store_cell(name="builder", mesh_id=MESH_2, instance_id=IID_2, key=CELL_KEY, mesh_name="build-ring")
    lst = env.state_a4sx / "cells.json"
    after = {}

    def broken():
        if "py" not in after and lst.exists():
            pass
        lst.write_text("{not json", encoding="utf-8")
        if os.name != "nt":
            os.chmod(lst, 0o600)
    _same(env, py_cli, go_cli, None, ["mesh", "cells", "--json"], setup=broken)
    # the list each rewrote is the same file
    broken()
    _run(env, py_cli, ["mesh", "cells", "--json"])
    py_text = lst.read_text(encoding="utf-8")
    broken()
    _run(env, go_cli, ["mesh", "cells", "--json"])
    assert lst.read_text(encoding="utf-8") == py_text
    if os.name != "nt":
        assert (lst.stat().st_mode & 0o777) == 0o600


def _quoted_choices(line):
    """argparse's `(choose from ...)` with each choice in quotes: some Python versions leave them out, Go never does."""
    return re.sub(r"\(choose from ([^()]*)\)", lambda m: "(choose from " + ", ".join(
        c if c.startswith("'") else f"'{c}'" for c in m[1].split(", ")) + ")", line)


@pytest.mark.parametrize("args", [["mesh", "list", "--bogus", "--json"], ["mesh", "show", "--json"],
                                  ["mesh", "me", "nope", "--json"], ["mesh", "list", "--protocol"],
                                  ["mesh", "usage", "--json=1"], ["mesh", "list", "--json", "a", "b"]])
def test_usage_errors_exit_2(env, py_cli, go_cli, args):
    """argparse's refusals: exit 2 and Python's own `error:` line, prog included (Python adds the usage lines above
    it, which this build leaves out)."""
    p = _run(env, py_cli, args)
    g = _run(env, go_cli, args)
    assert (g.returncode, g.stdout) == (p.returncode, p.stdout) == (2, "")
    assert g.stderr.splitlines()[-1] == _quoted_choices(p.stderr.splitlines()[-1])


@pytest.mark.parametrize("args", [["mesh", "me", "pin", "--json"],
                                  ["mesh", "me", "cells", "--json"],
                                  ["mesh", "me", "connect", MESH_1], ["mesh", "me", "connect", MESH_1, "--check", "a4sx-hc1-x"],
                                  ["mesh", "me", "key-origin", "keys.example.test"], ["mesh", "me", "key-origin", "--clear"]])
def test_not_in_this_build(env, go_cli, args):
    """Forms Go doesn't have (the pin family, connecting a cell to its person): exit 2 with GoNotInBuildText, never "add --json"."""
    g = _run(env, go_cli, args)
    assert g.returncode == 2 and g.stdout == "" and "isn't in this a4sx build yet (it has: " in g.stderr
    assert "add --json" not in g.stderr


@pytest.mark.parametrize("args", [["mesh", "list", "--island"], ["mesh", "list", "--json", "--island"],
                                  ["mesh", "list", "--island", "isl_1", "--json"]])
def test_removed_mesh_list_island_exits_2(env, go_cli, args):
    """CLI 1.0.0 Plan 1 Gate 2: deprecated `mesh list --island` is removed and rejected by argument parsing."""
    g = _run(env, go_cli, args)
    assert g.returncode == 2 and g.stdout == "" and "unrecognized arguments: --island" in g.stderr


@pytest.mark.parametrize("body", [b"", b"{not json", b"[1, 2]", b'{"base": 5}', b'\xef\xbb\xbf{not json',
                                  b'{"base": "x\xff"}'])
@pytest.mark.parametrize("cmd", [["mesh", "usage", "--json"], ["mesh", "list", "--json"], ["mesh", "me", "--json"],
                                 ["logout"], ["mesh", "cells", "--json"], ["mesh", "cells", "--refresh", "--json"]])
def test_broken_saved_base_sends_nothing(env, py_cli, go_cli, body, cmd):
    """#3346 B1 / #3357: an amdx.json that is there but broken never sends anything, with no A4SX_BASE. For
    `mesh cells [--refresh] --json`, #3357 makes _load_lib raise SystemExit which _mesh_cells_server treats as "no
    answer", so both CLIs list local cells and exit 0; every other command refuses with exit 1."""
    cfg = _cfg_dir(env)
    cfg.mkdir(parents=True, exist_ok=True)
    is_cells = cmd[:2] == ["mesh", "cells"]
    for cli in (py_cli, go_cli):
        (cfg / "session").write_text(SESSION_TOK + "\n")
        os.chmod(cfg / "session", 0o600)
        (cfg / "amdx.json").write_bytes(body)
        env.base_sentinel.clear()
        r = _run(env, cli, cmd, {"A4SX_BASE": None, "AGENT_MDX_BASE": None})
        assert r.returncode == (0 if is_cells else 1), (cli, r.stdout, r.stderr[-400:])
        assert env.base_sentinel.hits() == [], cli
    if is_cells:
        assert '"cells": []' in r.stdout
    else:
        assert "Nothing was sent" in r.stdout + r.stderr
        if r.stdout:
            assert json.loads(r.stdout)["error"]["code"] == "refused"



@pytest.mark.parametrize("body", [b"{not json", b"[1, 2]", b'{"base": 5}'])
def test_cells_with_a_broken_saved_base_signed_out_lists(env, py_cli, go_cli, body):
    """Batch 1 nit (b): signed out, `mesh cells --json` never reads the saved base (no server call), so a broken
    amdx.json doesn't stop it: both list the cells, byte for byte. Signed in it stops (the test above)."""
    cfg = _cfg_dir(env)
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "amdx.json").write_bytes(body)
    env.base_sentinel.clear()
    p = _same(env, py_cli, go_cli, None, ["mesh", "cells", "--json"], {"A4SX_BASE": None, "AGENT_MDX_BASE": None})
    assert p.returncode == 0 and '"cells": []' in p.stdout
    assert env.base_sentinel.hits() == []


@pytest.mark.parametrize("cmd", [["mesh", "usage", "--json"], ["mesh", "list", "--json"], ["mesh", "me", "--json"],
                                 ["mesh", "cells", "--json"]])
@pytest.mark.parametrize("legacy", ["agent-mdx.uleak.de", "https://agent-mdx.uleak.de/"])
def test_legacy_base_is_rewritten_before_any_command(env, py_cli, go_cli, cmd, legacy):
    """#3351 N3: main migrates before EVERY command (amdx: _migrate_config, _rewrite_legacy_base): a mesh read with
    a saved legacy base and no migration marker sends the sign-in to PUBLIC_DOMAIN, never to the old apex. The
    loopback sentinel is the HTTPS proxy: it records each CONNECT and closes, so nothing leaves."""
    cfg = _cfg_dir(env)
    for cli in (py_cli, go_cli):
        cfg.mkdir(parents=True, exist_ok=True)
        (cfg / "session").write_text(SESSION_TOK + "\n")
        os.chmod(cfg / "session", 0o600)
        (cfg / "amdx.json").write_text(json.dumps({"base": legacy}))
        env.base_sentinel.clear()
        _run(env, cli, cmd, {"A4SX_BASE": None, "AGENT_MDX_BASE": None})
        hosts = []
        for h in env.base_sentinel.hits():
            line = h.preview.split(b"\r\n", 1)[0].decode("latin-1")
            hosts.append(line.split()[1].rsplit(":", 1)[0].lower() if line.startswith("CONNECT ") else line)
        env.base_sentinel.clear()
        assert hosts and set(hosts) == {"session-exchange.com"}, (cli, hosts)
        assert json.loads((cfg / "amdx.json").read_text())["base"] == "session-exchange.com", cli


@pytest.mark.parametrize("body", [b'{"base": false}', b'{"base": 0}', b'{"base": []}', b'{"base": {}}', b"{not json",
                                  b"[1, 2]"])
@pytest.mark.parametrize("override", [None, "session-exchange.com"])
@pytest.mark.parametrize("cmd", [["mesh", "usage", "--json"], ["mesh", "me", "--json"]])
def test_broken_or_falsy_saved_base_sends_nothing_with_any_override(env, py_cli, go_cli, body, override, cmd):
    """#3357: a falsy base that isn't text (false, 0, [], {}) is broken, and a broken amdx.json is refused whatever
    A4SX_BASE says, also when it names the apex. Go sends nothing; Python is held to the same once #3357 is in its
    tree (before, it took a falsy base as the default and an apex override as the sign-in's server)."""
    cfg = _cfg_dir(env)
    cfg.mkdir(parents=True, exist_ok=True)
    extra = {"A4SX_BASE": override, "AGENT_MDX_BASE": None}
    for cli in (go_cli, py_cli):
        (cfg / "session").write_text(SESSION_TOK + "\n")
        os.chmod(cfg / "session", 0o600)
        (cfg / "amdx.json").write_bytes(body)
        env.base_sentinel.clear()
        r = _run(env, cli, cmd, extra)
        hits = env.base_sentinel.hits()
        env.base_sentinel.clear()
        if cli is py_cli and not _py_has_3357():
            continue
        assert r.returncode == 1 and hits == [], (cli, r.returncode, len(hits), r.stderr[-300:])


def _py_has_3357() -> bool:
    """cli/amdx.py refuses a falsy saved base (#3357) when its _signin_base mentions it; the Python half of the test
    above runs from then on."""
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    i = src.find("def _signin_base(")
    return i >= 0 and "3357" in src[i:i + 3000]

def test_cli_texts_are_generated_from_amdx():
    """internal/cli/texts_gen.go is what gen/gen_cli_texts.py makes from cli/amdx.py now (no Go needed)."""
    r = subprocess.run([sys.executable, "-X", "utf8", str(MOD / "gen" / "gen_cli_texts.py"), "--check"],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(os.name == "nt", reason="a symlink needs a right Windows test runs don't have")
def test_dangling_session_link_is_no_signin(env, py_cli, go_cli):
    """#3346 S6: _have_token is os.path.exists, which follows the link: a dangling `session` is signin_required."""
    cfg = _cfg_dir(env)
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "session").symlink_to(cfg / "gone")
    p = _same(env, py_cli, go_cli, None, ["mesh", "usage", "--json"])
    assert '"signin_required"' in p.stdout


def test_saved_base_not_a_file_is_a_note(env, py_cli, go_cli):
    """LIB_TEXT_NOT_FILE: an amdx.json that is a folder is read as none, said once, before the (refused) call."""
    cfg = _cfg_dir(env)
    (cfg / "amdx.json").mkdir(parents=True)
    out = []
    for cli in (py_cli, go_cli):
        r = _run(env, cli, ["mesh", "usage", "--json"], {"A4SX_BASE": None, "AGENT_MDX_BASE": None,
                                                         "A4SX_SESSION": SESSION_TOK})
        out.append(r.stderr.splitlines()[0] if r.stderr else "")
    assert out[0] == out[1] and "isn't a regular file" in out[0], out
    env.base_sentinel.clear()   # both then call the apex with the env sign-in (Python's documented fallback)


def _py_reads_bom() -> bool:
    """#3354: cli/amdx.py reads amdx.json as utf-8-sig (before it, a BOM was a traceback)."""
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    i = src.find("def _load_lib(")
    return i >= 0 and "utf-8-sig" in src[i:src.find("\ndef ", i + 1)]


def test_saved_base_with_a_bom_is_read(env, py_cli, go_cli):
    """A BOM'd amdx.json with a valid object is read as utf-8-sig (Go now; Python from #3354): the call goes to the
    saved server with the stored sign-in. Compared with Python once #3354 is in this tree."""
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on("GET", r"/me/mesh/usage", (200, USAGE))
        cfg = _cfg_dir(env)
        cfg.mkdir(parents=True, exist_ok=True)
        (cfg / "session").write_text(SESSION_TOK + "\n")
        os.chmod(cfg / "session", 0o600)
        (cfg / "amdx.json").write_bytes(b"\xef\xbb\xbf" + json.dumps({"base": reg.base}).encode())
        extra = {"A4SX_BASE": None, "AGENT_MDX_BASE": None}
        if _py_reads_bom():
            _same(env, py_cli, go_cli, reg, ["mesh", "usage", "--json"], extra)
        else:   # until #3354: Go alone
            g = _run(env, go_cli, ["mesh", "usage", "--json"], extra)
            assert g.returncode == 0 and json.loads(g.stdout) == USAGE, g.stderr[-300:]
            assert [c.path for c in reg.snapshot_calls()] == ["/me/mesh/usage"]


_OUR_HOSTS = ("session-exchange.com",)   # PUBLIC_DOMAIN: a saved legacy base is rewritten first (#3351 N3)


@pytest.mark.parametrize("lib", [None, b'{"base": "agent-mdx.uleak.de"}'])
@pytest.mark.parametrize("cmd", [["mesh", "usage", "--json"], ["mesh", "list", "--json"], ["mesh", "me", "--json"],
                                 ["mesh", "show", MESH_1, "--json"], ["mesh", "cells", "--json"], ["logout"],
                                 ["login", "--json"], ["cell", "diagnose", "--json"],
                                 ["mesh", "cell", "stop", "bob", "--json"],
                                 ["cell", "attach", "--mesh", MESH_1, "--json"]])
def test_requests_go_only_to_our_domains(env, go_cli, lib, cmd):
    """#3342 B2: with no A4SX_BASE, every request the Go a4sx makes goes to PUBLIC_DOMAIN, also with a saved base of
    LEGACY_PUBLIC_DOMAIN (main rewrites it before the command, #3351 N3). The loopback sentinel is the HTTPS proxy: it records each CONNECT and closes,
    so nothing leaves this machine."""
    cfg = _cfg_dir(env)
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "session").write_text(SESSION_TOK + "\n")
    os.chmod(cfg / "session", 0o600)
    if lib is not None:
        (cfg / "amdx.json").write_bytes(lib)
    env.base_sentinel.clear()
    try:
        _run(env, go_cli, cmd, {"A4SX_BASE": None, "AGENT_MDX_BASE": None})
    except subprocess.TimeoutExpired:
        pass
    hits = env.base_sentinel.hits()
    env.base_sentinel.clear()   # each hit is checked below: the env's teardown counts un-cleared hits as unexpected
    for h in hits:
        line = h.preview.split(b"\r\n", 1)[0].decode("latin-1")
        assert line.startswith("CONNECT "), (cmd, line)
        host = line.split()[1].rsplit(":", 1)[0].lower()
        assert host in _OUR_HOSTS, (cmd, line)


def test_requests_go_only_to_our_domains_is_not_vacuous(env, go_cli):
    """The control: `mesh usage` signed in does send, through the sentinel, to PUBLIC_DOMAIN."""
    cfg = _cfg_dir(env)
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "session").write_text(SESSION_TOK + "\n")
    os.chmod(cfg / "session", 0o600)
    env.base_sentinel.clear()
    _run(env, go_cli, ["mesh", "usage", "--json"], {"A4SX_BASE": None, "AGENT_MDX_BASE": None})
    hits = env.base_sentinel.hits()
    env.base_sentinel.clear()
    assert any(h.preview.startswith(b"CONNECT session-exchange.com:443 ") for h in hits), hits


def _go_login_page_html() -> str:
    """Go's generated LoginPageHTML (internal/cli/texts_gen.go), its Go string literal decoded."""
    import ast
    src = (MOD / "internal" / "cli" / "texts_gen.go").read_text(encoding="utf-8")
    for line in src.splitlines():
        if line.startswith("const LoginPageHTML = "):
            return ast.literal_eval(line.split(" = ", 1)[1])   # only \n and \" escapes: a Python literal too
    raise AssertionError("no LoginPageHTML in texts_gen.go")


def test_login_page_matches_the_python_twin():
    """#3353: the login page is byte for byte the Python twin's LOGIN_REDIRECT_HTML ({url} = html.escape(url,
    quote=True) on both sides), texts-3353-1. Skipped until cli/amdx.py has the twin."""
    from tests._builders import load_python_module
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    if "LOGIN_REDIRECT_HTML" not in src:
        pytest.skip("the Python twin (LOGIN_REDIRECT_HTML) isn't in cli/amdx.py yet")
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_go_m2b_parity", cache=True)
    assert amdx.LOGIN_REDIRECT_HTML == _go_login_page_html()
    assert amdx.LOGIN_REDIRECT_HTML.endswith("</html>\n") and not amdx.LOGIN_REDIRECT_HTML.endswith("\n\n")


def test_login_page_folder_shape_matches_the_python_twin():
    """#3353: the sweep touches only folders of the twin's exact shape, a4sx-login- + 16 lowercase hex
    (LOGIN_REDIRECT_NAME_RE, fullmatch) — the same pattern as Go's loginPageNameRE. Skipped until the twin lands."""
    from tests._builders import load_python_module
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    if "LOGIN_REDIRECT_NAME_RE" not in src:
        pytest.skip("the Python twin (LOGIN_REDIRECT_NAME_RE) isn't in cli/amdx.py yet")
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_go_m2b_parity", cache=True)
    go = (MOD / "internal" / "logincmd" / "loginpage.go").read_text(encoding="utf-8")
    m = re.search(r"loginPageNameRE = regexp\.MustCompile\(`\^(.*)\$`\)", go)
    assert m, "no loginPageNameRE in loginpage.go"
    assert m.group(1) == amdx.LOGIN_REDIRECT_NAME_RE.pattern
    for name, ok in (("a4sx-login-0123456789abcdef", True), ("a4sx-login-0123456789ABCDEF", False),
                     ("a4sx-login-old", False), ("a4sx-login-0123456789abcdef0", False), ("x-a4sx-login-0123456789abcdef", False)):
        assert bool(amdx.LOGIN_REDIRECT_NAME_RE.fullmatch(name)) is ok, name
        assert bool(re.fullmatch(m.group(1), name)) is ok, name


@pytest.fixture(scope="module")
def go_cli_stamped():
    """The Go a4sx stamped with cli/amdx.py's __version__, as the release build stamps it, so
    --version compares the format, not which amdx.py is in the tree."""
    from tests._builders import build_go_binary

    if _go() is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    ver = re.search(r'^__version__ = "([^"]+)"', (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8"), re.M).group(1)
    ldflags = f"-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli.Version={ver}"
    return [str(build_go_binary("./cmd/a4sx", go_bin=_go(), mod_dir=MOD, ldflags=ldflags, timeout=600))]


def _expected_go_help_from_python(py_help: str) -> str:
    """Apply the explicitly named Go-only help-line differences (ipcproxy-go/internal/cli/help.go) to Python's
    `a4sx --help` output so any unintended drift (missing, extra, or duplicate lines) still fails parity."""
    py_plugin = (
        "    plugin                install the a4sx plugin for a harness (claude-code): hooks, a message monitor "
        "and the a4sx_mesh tools, built from this signed a4sx\n"
    )
    go_plugin = (
        "    plugin                install, uninstall, or inspect the a4sx plugin for a harness "
        "(claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, chatgpt)\n"
    )
    py_host = (
        "    host                  (experimental/internal, outside 1.x SemVer) settings of this host for a4sx: "
        "a time-limited test pass for unattended test runs\n"
    )
    go_host_add = (
        "    orchestrate           run the background host orchestrator (internal, outside 1.x SemVer)\n"
        "    host-status           show read-only status of the background host orchestrator (internal, outside 1.x SemVer)\n"
    )
    py_update = "    update                self-update: re-pull the a4sx CLI from the server\n"
    go_bugreport = "    bugreport             build a privacy-verified, redacted support bundle (preview or zip)\n"
    go_install = (
        "    install               install this a4sx binary for your user account "
        "(or turn autostart off with --no-autostart)\n"
    )
    go_update = (
        "    update                on Windows, update through the desktop app (Settings \u2192 Host & Updates \u2192 Check for updates)\n"
        if sys.platform == "win32"
        else "    update                update this a4sx binary from a signed release\n"
    )
    out = py_help
    for old, new in (
        (py_plugin, go_plugin),
        (py_host, py_host + go_host_add),
        (py_update, go_bugreport + go_install + go_update),
    ):
        assert old in out, f"expected Python help anchor missing: {old!r}"
        out = out.replace(old, new, 1)
    if sys.platform == "win32":
        py_comp = '    completion            print the shell completion script: eval "$(a4sx completion bash)"\n'
        go_comp = "    completion            print the shell completion script for Unix shells (bash/zsh)\n"
        assert py_comp in out, f"expected Python completion anchor missing: {py_comp!r}"
        out = out.replace(py_comp, go_comp, 1)
    return out


@pytest.mark.parametrize("args", [["--version"], ["--help"], ["-h"], [], ["--version", "--help"], ["-h", "--version"],
                                  ["--version", "--version"], ["--version", "-x"], ["--version", "login"],
                                  ["--help", "extra"]],
                         ids=["version", "help", "h", "bare", "version-help", "h-version", "version-twice",
                              "version-unknown-option", "version-command", "help-extra"])
def test_version_help_and_bare_a4sx_match_python(env, py_cli, go_cli_stamped, args):
    """`a4sx --version` (with the server's /healthz version), `--help`, `-h` and a bare `a4sx`
    print what cli/amdx.py prints (modulo Go's explicitly named help-only lines), on stdout, with its exit code
    (bare: 2, argparse's print_help; return 2)."""
    with StubRegistryServer(strict_routes=False) as reg:
        reg.on("GET", r"/healthz", (200, {"status": "ok", "version": "0.852.0"}))
        extra = {"A4SX_BASE": reg.base}
        p = _run(env, py_cli, args, extra)
        g = _run(env, go_cli_stamped, args, extra)
    is_help = (not args) or ("--help" in args) or ("-h" in args)
    expected_stdout = _expected_go_help_from_python(p.stdout) if is_help else p.stdout
    assert (g.returncode, g.stdout) == (p.returncode, expected_stdout), args
    if args == ["--version", "-x"]:   # argparse's usage and error, on stderr
        assert p.returncode == 2 and g.stderr.replace("\r\n", "\n") == p.stderr.replace("\r\n", "\n"), (p.stderr, g.stderr)
        return
    assert p.returncode == (2 if not args else 0)
    if args == ["--version"]:
        assert p.stdout.endswith("  (server 0.852.0)\n"), p.stdout


@pytest.mark.parametrize("issued", [True, False], ids=["new-server", "old-server"])
def test_login_poll_token_matches_python(env, py_cli, go_cli, issued):
    """#3353 fix 2 (cli/amdx.py #3383): both CLIs ask for a poll token, poll with POST and X-CLI-Poll-Token when the
    server issued one (the legacy GET ?code= otherwise), and print it nowhere. Skipped until #3383 is in the tree."""
    if "_login_poll_token" not in (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8"):
        pytest.skip("the Python side (#3383, _login_poll_token) isn't in cli/amdx.py yet")
    tok = "PT-parity-secret"
    start = {"code": "c1", "user_code": "AB-CD", "expires_in": 600, "login_url": "https://x.test/l?code=c1"}
    if issued:
        start["poll_token"] = tok
    seen, outs = {}, {}
    for name, cli in (("py", py_cli), ("go", go_cli)):
        with StubRegistryServer(strict_routes=False) as reg:
            reg.on("POST", r"/auth/cli/start", (200, start))
            reg.on("POST", r"/auth/cli/poll", (200, {"session": SESSION_TOK}))
            reg.on("GET", r"/auth/cli/poll\?code=c1", (200, {"session": SESSION_TOK}))
            reg.on("GET", r"/accounts/me", (200, {}))
            reg.on("POST", r"/library/ensure", (200, {}))
            r = _run(env, cli, ["login", "--no-browser", "--yes"], {"A4SX_BASE": reg.base, "A4SX_SESSION": None})
            calls = [c for c in reg.snapshot_calls() if c.path.startswith("/auth/cli/")]
        hdr = lambda c: {k.lower(): v for k, v in (c.headers or {}).items()}.get("x-cli-poll-token")  # noqa: E731
        seen[name] = [(c.method, c.path, hdr(c), c.body) for c in calls]
        outs[name] = r.stdout + r.stderr
        assert r.returncode == 0, (name, r.stderr[-400:])
    assert seen["go"] == seen["py"], seen
    assert seen["py"][0][3].get("poll_token") is True
    poll = seen["py"][-1]
    assert (poll[0], poll[2]) == (("POST", tok) if issued else ("GET", None)), poll
    assert tok not in outs["py"] and tok not in outs["go"]


def test_login_page_sweep_age_matches_the_python_twin():
    """#3353: a login folder is swept only when older than the twin's LOGIN_REDIRECT_STALE_S (2 h: a login lives at
    most 1 + _LOGIN_MAX_RESTARTS pairings of ~10 min), pinned here against Go's loginPageStale."""
    import re
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    py = re.search(r"^LOGIN_REDIRECT_STALE_S = (.+)$", src, re.M)
    if not py:
        pytest.skip("the Python twin (LOGIN_REDIRECT_STALE_S) isn't in cli/amdx.py yet")
    go = (MOD / "internal" / "logincmd" / "loginpage.go").read_text(encoding="utf-8")
    m = re.search(r"loginPageStale = (\d+) \* time\.(Hour|Minute)\b", go)
    assert m, "no loginPageStale in loginpage.go"
    go_s = int(m.group(1)) * (3600 if m.group(2) == "Hour" else 60)
    assert go_s == eval(py.group(1).split("#")[0], {}) == 2 * 60 * 60


def test_login_url_shortcut_matches_the_python_twin():
    """#3353 (Windows): the Internet Shortcut is byte for byte the twin's LOGIN_REDIRECT_URL_SHORTCUT ({url} a plain
    replace), under the same name (LOGIN_REDIRECT_URL_FILE). Skipped until cli/amdx.py has the twin."""
    import ast
    import re
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    py_tmpl = re.search(r'^LOGIN_REDIRECT_URL_SHORTCUT = (".*")$', src, re.M)
    py_name = re.search(r'^LOGIN_REDIRECT_URL_FILE = (".*")$', src, re.M)
    if not py_tmpl or not py_name:
        pytest.skip("the Python twin (LOGIN_REDIRECT_URL_SHORTCUT) isn't in cli/amdx.py yet")
    go = (MOD / "internal" / "logincmd" / "loginpage.go").read_text(encoding="utf-8")
    m = re.search(r'return \[\]byte\(("[^"]*") \+ url \+ ("[^"]*")\) \}', go)
    n = re.search(r'loginPageURLName = ("[^"]*")', go)
    assert m and n, "no shortcutBytes / loginPageURLName in loginpage.go"
    go_tmpl = ast.literal_eval(m.group(1)) + "{url}" + ast.literal_eval(m.group(2))   # only \r \n escapes
    assert go_tmpl == ast.literal_eval(py_tmpl.group(1)) == "[InternetShortcut]\r\nURL={url}\r\n"
    assert ast.literal_eval(n.group(1)) == ast.literal_eval(py_name.group(1)) == "a4sx-login.url"


def test_windows_browser_command_lines_match_the_python_twin(monkeypatch):
    """#3353 (Windows): the twin's _win_browser_cmdline gives, for each template and page path of the shared table
    (ipcproxy-go/internal/logincmd/testdata/win_browser_cmdlines.json), exactly the command line Go's browserLine
    is tested against (TestBrowserLineMatchesThePythonTwin, Windows). Skipped until cli/amdx.py has the twin."""
    from tests._builders import load_python_module
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    if "def _win_browser_cmdline" not in src:
        pytest.skip("the Python twin (_win_browser_cmdline) isn't in cli/amdx.py yet")
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_go_m2b_parity", cache=True)
    monkeypatch.setattr(amdx, "_win_regular_file", lambda p: True)   # the table's programs don't exist here
    table = json.loads((MOD / "internal" / "logincmd" / "testdata" / "win_browser_cmdlines.json").read_text("utf-8"))
    assert len(table["rows"]) >= 15
    for r in table["rows"]:
        got = amdx._win_browser_cmdline(r["template"], r["page"])
        if r["line"] == "refused":
            assert got is None, (r, got)
        else:
            assert got is not None and got[1] == r["line"], (r, got)


def test_inprocess_py_cli_isolates_all_cfg_paths(env, py_cli, monkeypatch):
    monkeypatch.setattr(py_cli, "subprocess_smoked", True)
    res = py_cli.run(env, ["--help"])
    assert res.returncode == 0, res
    mod = py_cli.mod
    cfg_root = (env.home / ".config").resolve()
    cfg_dir = pathlib.Path(mod.CFG_DIR).resolve()
    assert cfg_root in cfg_dir.parents, (cfg_dir, cfg_root)
    assert mod._CFG_PATHS
    for name, leaf in mod._CFG_PATHS.items():
        got = pathlib.Path(getattr(mod, name)).resolve()
        assert got == (cfg_dir / leaf).resolve(), f"{name}={got} expected under {cfg_dir}"
        assert cfg_root in got.parents, f"{name}={got} escaped isolated config root {cfg_root}"
