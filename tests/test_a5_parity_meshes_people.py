"""Package A5 (2/5) Go-vs-Python CLI parity suite for the `meshes & people` command group.

Runs the EXACT SAME test cases against BOTH Python (`cli/amdx.py` via an `a4sx.py` symlink) and the
built Go `a4sx` binary against a local mock `StubRegistryServer`, comparing:
  - HTTP calls (method, path + query params, authorization header, parsed JSON request body)
  - `--json` output shape parity (parsed JSON equivalence)
  - human stdout/stderr parity where both implementations emit human output
  - exit code parity across success, usage/validation errors (exit 2), refusal/server errors (exit 1),
    and `409 needs_signin` (`--no-browser`, exit 3).

Commands covered (all 20 implemented `meshes & people` commands):
  mesh list, mesh show, mesh create, mesh me, mesh usage, mesh members, mesh peers,
  mesh invite, mesh join, mesh requests, mesh approve, mesh settings, mesh policy, mesh permit,
  mesh leave, mesh archive, mesh restore, mesh transfer, mesh member, mesh group.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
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
MESH_1 = "msh_" + "0" * 31 + "1"
IID_1 = "ins_" + "7" * 32
IID_2 = "ins_" + "8" * 32
MBR_OWNER = "mbr_" + "1" * 24
MBR_BOB = "mbr_" + "2" * 24
MBR_BOB2 = "mbr_" + "3" * 24
INV_1 = "inv_" + "b" * 24
INV_SECRET = "a4sx_minv_" + "x" * 24
JRQ_1 = "jrq_" + "c" * 24
INTENT_1 = "cfi_a5parity0123456789"


def _go():
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None


@pytest.fixture(scope="module")
def go_cli(tmp_path_factory):
    if _go() is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    out = tmp_path_factory.mktemp("go-a4sx-a5") / ("a4sx.exe" if os.name == "nt" else "a4sx")
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}
    r = subprocess.run(
        [_go(), "build", "-o", str(out), "./cmd/a4sx"],
        cwd=MOD,
        capture_output=True,
        text=True,
        timeout=600,
        env=guarded_env(env),
    )
    assert r.returncode == 0, r.stderr[-4000:]
    return [str(out)]


@pytest.fixture(scope="module")
def py_cli(tmp_path_factory):
    d = tmp_path_factory.mktemp("py-a4sx-a5")
    link = d / "a4sx.py"
    try:
        link.symlink_to(ROOT / "cli" / "amdx.py")
    except OSError:
        pytest.skip("this system can't make the a4sx.py link (Windows without the symlink right)")
    return [sys.executable, "-I", str(link)]


@pytest.fixture
def env(tmp_path):
    with IsolatedCliEnv(tmp_path) as e:
        yield e



def _when(reg: StubRegistryServer, method: str, path: str, status: int, body) -> None:
    pat = f"^{re.escape(path)}(?:\\?.*)?$"
    reg._routes = [r for r in reg._routes if not (r[0] == method and r[1] == pat)]
    reg.on(method, pat, (status, body))

def _signed_in(reg: StubRegistryServer) -> dict[str, str]:
    return {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}


def _needs_signin_body(reg: StubRegistryServer, intent: str = INTENT_1) -> dict:
    return {
        "error": {
            "code": "needs_signin",
            "details": {"confirm_url": f"http://{reg.base}/meshes/confirm/{intent}"},
        }
    }


def _run(e: IsolatedCliEnv, argv: list[str], args: list[str], extra: dict | None = None) -> CliResult:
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
    n0 = len(reg.snapshot_calls())
    if setup:
        setup()
    p = _run(e, py_cli, args, extra)
    n1 = len(reg.snapshot_calls())
    if setup:
        setup()
    g = _run(e, go_cli, args, extra)
    n2 = len(reg.snapshot_calls())

    py_calls = [_call_sig(c) for c in reg.snapshot_calls()[n0:n1]]
    go_calls = [_call_sig(c) for c in reg.snapshot_calls()[n1:n2]]
    assert go_calls == py_calls, (
        f"HTTP call mismatch for {args}:\n"
        f"  py={py_calls}\n"
        f"  go={go_calls}\n"
        f"  py_rc={p.returncode} py_out={p.stdout!r} py_err={p.stderr!r}\n"
        f"  go_rc={g.returncode} go_out={g.stdout!r} go_err={g.stderr!r}"
    )
    assert g.returncode == p.returncode, (
        f"exit code mismatch for {args}: go={g.returncode} py={p.returncode}\n"
        f"  py_out={p.stdout!r} py_err={p.stderr!r}\n"
        f"  go_out={g.stdout!r} go_err={g.stderr!r}"
    )
    if expect_json:
        assert json.loads(g.stdout) == json.loads(p.stdout), (
            f"JSON output mismatch for {args}:\n  py={p.stdout!r}\n  go={g.stdout!r}"
        )
    if exact_text:
        assert g.stdout == p.stdout, (
            f"stdout mismatch for {args}:\n  py={p.stdout!r}\n  go={g.stdout!r}"
        )
    return p, g, go_calls


# --- 1. Core reads: mesh list, show, me, usage, members, peers ---

def test_a5_mesh_list_and_show_parity(env, py_cli, go_cli):
    card = {
        "mesh_id": MESH_1,
        "name": "review-ring",
        "protocol": "review",
        "protocol_version": "1.0",
        "traffic_policy": "own",
    }
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", "/meshes", 200, {"meshes": [card], "next_cursor": None})
        _when(reg, "GET", f"/meshes/{MESH_1}", 200, card)

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "list", "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(
            env, py_cli, go_cli, reg,
            ["mesh", "list", "review", "--mine", "--joinable", "--protocol", "review", "--protocol-version", "1.0", "--json"],
            _signed_in(reg),
            expect_json=True,
        )
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "show", MESH_1, "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "show", "review-ring", "--json"], _signed_in(reg), expect_json=True)


def test_a5_mesh_me_and_usage_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", "/me/mesh/overview", 200, {"user_id": "usr_1", "display_name": "Alice", "meshes": []})
        _when(reg, "GET", "/me/mesh/usage", 200, {"plan": "free", "meshes": {"used": 1, "limit": 3}})

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "me", "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "usage", "--json"], _signed_in(reg), expect_json=True)

        # Signed-out error shape parity
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "me", "--json"], {"A4SX_BASE": reg.base}, expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "usage", "--json"], {"A4SX_BASE": reg.base}, expect_json=True)


def test_a5_mesh_members_status_and_validation_parity(env, py_cli, go_cli):
    members_doc = {
        "members": [
            {"member_id": MBR_OWNER, "display_name": "Alice", "role": "owner", "status": "active", "instances": []},
            {"member_id": MBR_BOB, "display_name": "Bob", "role": "member", "status": "active", "instances": []},
        ],
        "next_cursor": None,
    }
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", f"/meshes/{MESH_1}/members", 200, members_doc)

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "members", MESH_1, "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(
            env, py_cli, go_cli, reg,
            ["mesh", "members", MESH_1, "--status", "active", "--json"],
            _signed_in(reg),
            expect_json=True,
        )
        # Closed Gap #1: invalid --status must exit 2 with invalid choice and make 0 HTTP calls
        p, g, calls = _compare_pair(
            env, py_cli, go_cli, reg,
            ["mesh", "members", MESH_1, "--status", "bogus", "--json"],
            _signed_in(reg),
        )
        assert g.returncode == 2 and calls == []
        assert "invalid choice" in g.stderr and "invalid choice" in p.stderr


def test_a5_mesh_peers_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", f"/meshes/{MESH_1}", 200, {"mesh_id": MESH_1, "name": "review-ring", "my_member_id": MBR_OWNER})
        _when(reg, "GET", f"/meshes/{MESH_1}/instances", 200, {
            "instances": [
                {"instance_id": IID_1, "name": "alpha", "status": "active", "member_id": MBR_OWNER},
                {"instance_id": IID_2, "name": "beta", "status": "active", "member_id": MBR_BOB},
            ]
        })
        _when(reg, "GET", f"/meshes/{MESH_1}/members", 200, {
            "members": [
                {"member_id": MBR_OWNER, "display_name": "Alice", "role": "owner", "status": "active"},
                {"member_id": MBR_BOB, "display_name": "Bob", "role": "member", "status": "active"},
            ]
        })
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "peers", MESH_1, "--json"], _signed_in(reg), expect_json=True)
        # Signed-out returns empty peers list with exit 0
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "peers", MESH_1, "--json"], {"A4SX_BASE": reg.base}, expect_json=True)


# --- 2. mesh create, invite, join, requests, approve ---

def test_a5_mesh_create_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "POST", "/meshes", 201, {
            "mesh_id": MESH_1,
            "name": "team-dev",
            "protocol": "review",
            "protocol_version": "1.0",
            "traffic_policy": "own",
        })
        _compare_pair(
            env, py_cli, go_cli, reg,
            ["mesh", "create", "team-dev", "--protocol", "review", "--protocol-version", "1.0",
             "--description", "Dev", "--visibility", "private", "--join-policy", "request", "--policy", "own", "--json"],
            _signed_in(reg),
            expect_json=True,
        )
        # unlisted refused before network
        p, g, calls = _compare_pair(
            env, py_cli, go_cli, reg,
            ["mesh", "create", "team-dev", "--protocol", "review", "--protocol-version", "1.0", "--visibility", "unlisted"],
            _signed_in(reg),
        )
        assert g.returncode == 1 and calls == []


def test_a5_mesh_invite_requests_approve_join_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", f"/meshes/{MESH_1}", 200, {"mesh_id": MESH_1, "name": "team-dev"})
        _when(reg, "GET", f"/meshes/{MESH_1}/invites", 200, {
            "invites": [{"invite_id": INV_1, "status": "active", "role": "member", "uses": 0, "max_uses": 5, "expires_at": "2027-01-01T00:00:00Z"}]
        })
        _when(reg, "POST", f"/meshes/{MESH_1}/invites", 201, {"invite": {"invite_id": INV_1}})
        _when(reg, "DELETE", f"/meshes/{MESH_1}/invites/{INV_1}", 204, {})
        _when(reg, "GET", f"/meshes/{MESH_1}/requests", 200, {
            "requests": [{"request_id": JRQ_1, "display_name": "Bob", "status": "pending", "created_at": "2026-12-25T00:00:00Z", "message": "hi"}]
        })
        _when(reg, "POST", f"/meshes/{MESH_1}/requests", 201, {"request_id": JRQ_1})
        _when(reg, "DELETE", f"/meshes/{MESH_1}/requests/{JRQ_1}", 204, {})
        _when(reg, "POST", f"/meshes/{MESH_1}/requests/{JRQ_1}/approve", 200, {"ok": True})
        _when(reg, "POST", f"/meshes/{MESH_1}/requests/{JRQ_1}/deny", 200, {"ok": True})
        _when(reg, "POST", "/meshes/invite-preview", 200, {
            "card": {"mesh_id": MESH_1, "name": "team-dev"},
            "role": "member",
            "expires_at": "2027-01-01T00:00:00Z",
        })
        _when(reg, "POST", "/meshes/join", 200, {"mesh_id": MESH_1, "name": "team-dev", "role": "member"})

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--list", "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--list"], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--role", "member", "--max-uses", "5", "--expires", "24h"], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "invite", MESH_1, "--revoke", INV_1], _signed_in(reg), exact_text=True)

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--status", "pending"], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--withdraw", JRQ_1], _signed_in(reg), exact_text=True)
        # invalid --status on requests -> exit 2
        _, g, calls = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "requests", MESH_1, "--status", "bogus"], _signed_in(reg))
        assert g.returncode == 2 and calls == []

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "approve", MESH_1, JRQ_1], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "approve", MESH_1, JRQ_1, "--deny", "--reason", "full"], _signed_in(reg), exact_text=True)

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "join", MESH_1, "--request", "--message", "hi", "--yes"], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "join", INV_SECRET, "--yes"], _signed_in(reg), exact_text=True)


# --- 3. mesh settings, policy, permit ---

def test_a5_mesh_settings_policy_permit_parity(env, py_cli, go_cli):
    pol_doc = {
        "mesh_id": MESH_1,
        "policy_mode": "grants",
        "preset": "closed",
        "version": 2,
        "document": {"v": 1, "groups": {}, "grants": [], "deny": [], "tests": []},
    }
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", f"/meshes/{MESH_1}", 200, {
            "mesh_id": MESH_1,
            "name": "team-dev",
            "traffic_policy": "closed",
            "delivery": {"ttl_s": 900, "offline": "drop"},
        })
        _when(reg, "PUT", f"/meshes/{MESH_1}/delivery", 200, {
            "mesh_id": MESH_1,
            "name": "team-dev",
            "delivery": {"ttl_s": 1800, "offline": "queue", "queue_max": 50, "overflow": "drop_oldest"},
        })
        _when(reg, "GET", f"/meshes/{MESH_1}/policy", 200, pol_doc)
        _when(reg, "GET", f"/meshes/{MESH_1}/instances", 200, {
            "instances": [
                {"instance_id": IID_1, "name": "alpha", "status": "active", "member_id": MBR_OWNER},
                {"instance_id": IID_2, "name": "beta", "status": "active", "member_id": MBR_BOB},
            ]
        })
        _when(reg, "GET", f"/meshes/{MESH_1}/members", 200, {
            "members": [
                {"member_id": MBR_OWNER, "display_name": "Alice", "role": "owner", "status": "active"},
                {"member_id": MBR_BOB, "display_name": "Bob", "role": "member", "status": "active"},
            ]
        })
        _when(reg, "PUT", f"/meshes/{MESH_1}/policy", 200, {"version": 3})

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "settings", MESH_1, "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(
            env, py_cli, go_cli, reg,
            ["mesh", "settings", MESH_1, "--delivery-ttl", "30m", "--offline", "queue", "--queue-max", "50", "--overflow", "drop_oldest", "--json"],
            _signed_in(reg),
            expect_json=True,
        )
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "policy", MESH_1, "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "permit", MESH_1, "alpha", "beta", "--both", "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "permit", MESH_1, "alpha", "beta", "--one-way", "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "permit", MESH_1, "alpha", "beta", "--block", "--json"], _signed_in(reg), expect_json=True)


# --- 4. Newly closed gaps: mesh leave, archive, restore, transfer ---

def test_a5_mesh_leave_archive_restore_transfer_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", f"/meshes/{MESH_1}", 200, {"mesh_id": MESH_1, "name": "team-dev"})
        _when(reg, "POST", f"/meshes/{MESH_1}/leave", 200, {"ok": True})
        _when(reg, "POST", f"/meshes/{MESH_1}/archive", 200, {"ok": True})
        _when(reg, "POST", f"/meshes/{MESH_1}/restore", 200, {"mesh_id": MESH_1, "name": "team-dev"})
        _when(reg, "GET", f"/meshes/{MESH_1}/members", 200, {
            "members": [
                {"member_id": MBR_OWNER, "display_name": "Alice", "role": "owner", "status": "active"},
                {"member_id": MBR_BOB, "display_name": "Bob", "role": "admin", "status": "active"},
            ]
        })
        _when(reg, "POST", f"/meshes/{MESH_1}/transfer", 200, {"ok": True})

        # mesh leave --yes
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "leave", MESH_1, "--yes"], _signed_in(reg), exact_text=True)
        # mesh leave without --yes on non-TTY -> exit 1
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "leave", MESH_1], _signed_in(reg))
        assert g.returncode == 1

        # mesh archive --yes
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "archive", MESH_1, "--yes"], _signed_in(reg), exact_text=True)
        # mesh archive without --yes on non-TTY -> exit 1
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "archive", MESH_1], _signed_in(reg))
        assert g.returncode == 1

        # mesh restore
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "restore", MESH_1], _signed_in(reg), exact_text=True)

        # mesh transfer by display name & by mbr_ ID
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "transfer", MESH_1, "--to", "Bob"], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "transfer", MESH_1, "--to", MBR_BOB], _signed_in(reg), exact_text=True)
        # mesh transfer unknown display name -> exit 1
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "transfer", MESH_1, "--to", "Ghost"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr
        # mesh transfer missing --to -> exit 2
        _, g, calls = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "transfer", MESH_1], _signed_in(reg))
        assert g.returncode == 2 and calls == []

        # 409 needs_signin on restore & transfer -> exit 3
        _when(reg, "POST", f"/meshes/{MESH_1}/restore", 409, _needs_signin_body(reg))
        _, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "restore", MESH_1, "--no-browser"], _signed_in(reg))
        assert g.returncode == 3

        _when(reg, "POST", f"/meshes/{MESH_1}/transfer", 409, _needs_signin_body(reg))
        _, g, _ = _compare_pair(
            env, py_cli, go_cli, reg,
            ["mesh", "transfer", MESH_1, "--to", MBR_BOB, "--no-browser"],
            _signed_in(reg),
        )
        assert g.returncode == 3


# --- 5. Newly closed gap: mesh member suspend|remove ---

def test_a5_mesh_member_suspend_remove_parity(env, py_cli, go_cli):
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", f"/meshes/{MESH_1}", 200, {"mesh_id": MESH_1, "name": "team-dev"})
        _when(reg, "GET", f"/meshes/{MESH_1}/members", 200, {
            "members": [
                {"member_id": MBR_OWNER, "display_name": "Alice", "role": "owner", "status": "active"},
                {"member_id": MBR_BOB, "display_name": "Bob", "role": "member", "status": "active"},
            ]
        })
        _when(reg, "PATCH", f"/meshes/{MESH_1}/members/{MBR_BOB}", 200, {"ok": True})
        _when(reg, "DELETE", f"/meshes/{MESH_1}/members/{MBR_BOB}", 204, {})

        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "member", MESH_1, "suspend", "Bob", "--yes"], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "member", MESH_1, "remove", MBR_BOB, "--yes"], _signed_in(reg), exact_text=True)

        # Owner refusal
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "member", MESH_1, "suspend", MBR_OWNER, "--yes"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # Unknown member
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "member", MESH_1, "remove", "Nobody", "--yes"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # 403 owner_required
        _when(reg, "PATCH", f"/meshes/{MESH_1}/members/{MBR_BOB}", 403, {"error": {"code": "owner_required"}})
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "member", MESH_1, "suspend", MBR_BOB, "--yes"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # Ambiguous display name
        _when(reg, "GET", f"/meshes/{MESH_1}/members", 200, {
            "members": [
                {"member_id": MBR_BOB, "display_name": "Bob", "role": "member", "status": "active"},
                {"member_id": MBR_BOB2, "display_name": "Bob", "role": "member", "status": "active"},
            ]
        })
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "member", MESH_1, "suspend", "Bob", "--yes"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # Invalid action -> exit 2
        _, g, calls = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "member", MESH_1, "promote", MBR_BOB], _signed_in(reg))
        assert g.returncode == 2 and calls == []


# --- 6. Newly closed gap: mesh group list|show|create|add|remove|delete ---

def test_a5_mesh_group_parity(env, py_cli, go_cli):
    pol_doc = {
        "mesh_id": MESH_1,
        "policy_mode": "grants",
        "preset": "closed",
        "version": 5,
        "document": {
            "v": 1,
            "groups": {"devs": [f"cell:{IID_1}"]},
            "grants": [{"src": "group:devs", "dst": f"cell:{IID_2}", "cap": ["message", "reply"]}],
            "deny": [],
            "tests": [],
        },
    }
    with StubRegistryServer(strict_routes=False) as reg:
        _when(reg, "GET", f"/meshes/{MESH_1}", 200, {"mesh_id": MESH_1, "name": "team-dev"})
        _when(reg, "GET", f"/meshes/{MESH_1}/policy", 200, pol_doc)
        _when(reg, "GET", f"/meshes/{MESH_1}/instances", 200, {
            "instances": [
                {"instance_id": IID_1, "name": "alpha", "status": "active", "member_id": MBR_OWNER},
                {"instance_id": IID_2, "name": "beta", "status": "active", "member_id": MBR_BOB},
            ]
        })
        _when(reg, "GET", f"/meshes/{MESH_1}/members", 200, {
            "members": [
                {"member_id": MBR_OWNER, "display_name": "Alice", "role": "owner", "status": "active"},
                {"member_id": MBR_BOB, "display_name": "Bob", "role": "member", "status": "active"},
            ]
        })
        _when(reg, "PUT", f"/meshes/{MESH_1}/policy", 200, {"version": 6})

        # list (human & JSON)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "list", "--json"], _signed_in(reg), expect_json=True)

        # show found & missing (human & JSON)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "show", "devs"], _signed_in(reg), exact_text=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "show", "devs", "--json"], _signed_in(reg), expect_json=True)
        _, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "show", "nope", "--json"], _signed_in(reg), expect_json=True)
        assert g.returncode == 1
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "show", "nope"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # create, add, remove
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "create", "ops", "alpha", "beta", "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "add", "devs", "beta", "--json"], _signed_in(reg), expect_json=True)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "remove", "devs", "alpha", "--json"], _signed_in(reg), expect_json=True)

        # delete in-use refused
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "delete", "devs"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # create duplicate refused
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "create", "devs"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # bad group name refused
        p, g, _ = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "create", "Bad Name!"], _signed_in(reg))
        assert g.returncode == 1 and g.stderr == p.stderr

        # invalid action -> exit 2
        _, g, calls = _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "explode"], _signed_in(reg))
        assert g.returncode == 2 and calls == []

        # delete unused group succeeds
        pol_unused = {
            "mesh_id": MESH_1,
            "policy_mode": "grants",
            "preset": "closed",
            "version": 5,
            "document": {"v": 1, "groups": {"spare": []}, "grants": [], "deny": [], "tests": []},
        }
        _when(reg, "GET", f"/meshes/{MESH_1}/policy", 200, pol_unused)
        _compare_pair(env, py_cli, go_cli, reg, ["mesh", "group", MESH_1, "delete", "spare", "--json"], _signed_in(reg), expect_json=True)
