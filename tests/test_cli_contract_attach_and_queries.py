"""W2-0 black-box CLI contract tests for `cell attach --json` and `mesh` `--json` queries.

Covers:
- `a4sx cell attach --json` (non-blocking §20 claim, idempotent pending, `--as <stored>`, refusals)
- `a4sx mesh cells --json` (offline local stored cells, online registry enrichment, `--refresh` usage)
- `a4sx mesh list --json` (cursor pagination & filters)
- `a4sx mesh show <mesh> --json` (by mesh id & by mesh name)
- `a4sx mesh me --json`
- `a4sx mesh usage --json`
- Exact exit-code and error-code contracts on HTTP 401, HTTP 404, unreachable endpoint, and missing sign-in.
"""
from __future__ import annotations

import json
import os
import re
import threading

import pytest

from tests.cli_contract import (
    ClaudeHost,
    OutsideHost,
    StubAttachServer,
    StubRegistryServer,
    assert_private_path,
    expected_prog,
    expected_watch_command,
    load_golden_texts,
    reap_claim_pollers,
    wait_until,
)

TEXTS = load_golden_texts()

SESSION_TOK = "ge_sess_" + "s" * 40
CELL_KEY = "ge_read_" + "c" * 52
MESH_1 = "msh_" + "0" * 31 + "1"
MESH_2 = "msh_" + "0" * 31 + "2"
IID_1 = "ins_" + "7" * 32
CLM_ID = "clm_" + "a" * 32
POLL_SECRET = "a4sx_mcl_" + "S3cr-t_x" * 2 + "abcdef"
USER_CODE = "WXYZ-2345"
ATTACH_TOKEN = "e" * 64

APPROVE_KEYS = {
    "v",
    "state",
    "session_id",
    "verification_url",
    "user_code",
    "expires_in",
    "mesh_id",
    "say",
    "next",
    "day0_watch_command",
    "plugin",
}
ATTACHED_WATCHING_KEYS = {
    "v",
    "state",
    "session_id",
    "cell",
    "mesh_id",
    "mesh_name",
    "proxy",
    "say",
    "plugin",
    "next",
}
TERMINAL_FAIL_KEYS = {"v", "state", "say"}

CARD_1 = {
    "mesh_id": MESH_1,
    "name": "review-ring",
    "protocol": "review",
    "protocol_version": "1",
    "visibility": "private",
    "role": "owner",
    "status": "active",
    "member_count": 3,
    "join_policy": "invite",
    "traffic_policy": "open",
}
CARD_2 = {
    "mesh_id": MESH_2,
    "name": "build-ring",
    "protocol": "review",
    "protocol_version": "1",
    "visibility": "private",
    "role": "member",
    "status": "active",
    "member_count": 2,
    "join_policy": "invite",
}
OVERVIEW_FIXTURE = {
    "v": 1,
    "at": "2026-12-18T12:00:00Z",
    "needs_you": {
        "confirmations": [],
        "requests": [{"mesh_id": MESH_1, "mesh_name": "review-ring", "count": 1}],
        "cells_waiting": [],
        "claims": 0,
        "wake_off": [],
    },
    "cells": [
        {
            "instance_id": IID_1,
            "name": "reviewer",
            "mesh_id": MESH_1,
            "mesh_name": "review-ring",
            "kind": "claude",
            "state": "online",
            "held": {"n": 2, "oldest_at": "2026-12-18T11:55:00Z"},
        }
    ],
    "activity": [
        {
            "at": "2026-12-18T11:50:00Z",
            "kind": "cell_created",
            "mesh_id": MESH_1,
            "mesh_name": "review-ring",
            "instance_id": IID_1,
            "actor": "you",
        }
    ],
    "warnings": [],
    "truncated": False,
}
USAGE_FIXTURE = {
    "v": 1,
    "at": "2026-12-18T12:00:00Z",
    "plan": "free",
    "more_on_paid": True,
    "links": {"open": 4, "limit": 16},
    "bytes_today": {"used": 1048576, "limit": 1073741824},
    "day_resets_at": "2026-12-19T00:00:00Z",
    "meshes": {MESH_1: {"links": {"open": 4, "limit": 64}}},
    "cells": {"live": 1},
    "warnings": [],
}


# Shared session survivor check and `cli_env` fixture live in tests/conftest.py.


# ---- 5. cell attach --json ------------------------------------------------------------------------------------------
def test_cell_attach_claim_nonblocking_approve_in_browser_idempotent_and_denied(cli_env):
    release_poll = threading.Event()
    poll_state = {"status": "pending"}
    fake_claude_bin, _ = cli_env.install_fake_claude(rc=0)

    with StubRegistryServer() as reg, ClaudeHost(cli_env, "attach-claim") as host:
        reg.on(
            "POST",
            r"/meshes/cells/claim",
            (
                201,
                {
                    "claim_id": CLM_ID,
                    "user_code": USER_CODE,
                    "verification_url": f"http://{reg.base}/meshes/claim#{CLM_ID}",
                    "poll_secret": POLL_SECRET,
                    "expires_in": 600,
                    "expires_at": "2026-12-18T23:59:59Z",
                },
            ),
        )

        def _poll_handler(_req):
            release_poll.wait(timeout=5.0)
            return 200, {"status": poll_state["status"]}

        reg.on("GET", rf"/meshes/cells/claim/{CLM_ID}", _poll_handler)

        try:
            env = {"A4SX_BASE": reg.base, "PATH": str(fake_claude_bin)}
            r1 = host.run(["cell", "attach", "--mesh", MESH_1, "--json"], env=env)
            assert r1.returncode == 0
            assert r1.elapsed_s < 10.0  # non-blocking §20 claim
            doc1 = r1.json()
            assert set(doc1.keys()) == APPROVE_KEYS
            assert doc1["v"] == 1
            assert doc1["state"] == "approve_in_browser"
            assert doc1["mesh_id"] == MESH_1
            assert doc1["user_code"] == USER_CODE
            assert doc1["verification_url"] == f"http://{reg.base}/meshes/claim#{CLM_ID}&from=claude-code"
            assert isinstance(doc1["session_id"], str) and doc1["session_id"]
            assert isinstance(doc1["expires_in"], int) and 0 < doc1["expires_in"] <= 600
            assert doc1["next"] == TEXTS["CCA_TEXT_NEXT_APPROVE_CHAT"].format(
                cmd=re.sub(r'"([A-Za-z0-9_./:+-]+)"', r"\1", expected_watch_command().removesuffix(" cc-plugin watch"))
                + " cell attach --json")
            assert doc1["day0_watch_command"] == expected_watch_command()
            assert doc1["plugin"] == "installed"

            claim_posts = [c for c in reg.snapshot_calls() if c.method == "POST" and c.path == "/meshes/cells/claim"]
            assert len(claim_posts) == 1
            assert claim_posts[0].body["mesh_id"] == MESH_1
            posted_host = claim_posts[0].body.get("host")
            machine_line = (
                TEXTS["MESH_TEXT_CLAIM_CHECK_MACHINE"].format(host=posted_host)
                if posted_host
                else TEXTS["MESH_TEXT_CLAIM_CHECK_MACHINE_NO_HOST"]
            )
            assert doc1["say"] == [
                TEXTS["CCA_TEXT_APPROVE_LEAD"],
                doc1["verification_url"],
                TEXTS["MESH_TEXT_CLAIM_CODE"].format(code=USER_CODE),
                TEXTS["CELL_ATTACH_TEXT_KEEP_PRIVATE"],
                machine_line,
                TEXTS["CCA_TEXT_BOUNDARY_SHORT"],
            ]

            # Poll secret must NEVER leak to stdout, stderr, or any file under the isolated temp tree
            assert POLL_SECRET not in r1.stdout and POLL_SECRET not in r1.stderr
            for p in cli_env.tmp_path.rglob("*"):
                if p.is_file():
                    assert POLL_SECRET not in p.read_text(encoding="utf-8", errors="replace"), p

            # Verify claim status file is private and records poller_pid + poller_start (never poll_secret)
            claim_files = list((cli_env.attach_dir / "claims").glob("*.json"))
            assert len(claim_files) == 1
            assert_private_path(claim_files[0])
            claim_rec = json.loads(claim_files[0].read_text(encoding="utf-8"))
            assert claim_rec["state"] == "approve_in_browser"
            assert isinstance(claim_rec["poller_pid"], int)
            assert isinstance(claim_rec.get("poller_start"), str) and claim_rec["poller_start"]
            assert "poll_secret" not in claim_rec
            assert claim_rec["verification_url"].endswith(f"#{CLM_ID}")   # shown with an ending, kept without

            # Second call while poller is still live returns the same pending claim without a second POST
            r2 = host.run(["cell", "attach", "--json"], env=env)
            assert r2.returncode == 0
            doc2 = r2.json()
            assert set(doc2.keys()) == APPROVE_KEYS
            assert doc2["state"] == "approve_in_browser"
            assert doc2["session_id"] == doc1["session_id"] and doc2["verification_url"] == doc1["verification_url"]
            assert doc2["user_code"] == USER_CODE
            assert len([c for c in reg.snapshot_calls() if c.method == "POST" and c.path == "/meshes/cells/claim"]) == 1

            # Release poller with `denied` -> poller uses header (never query), records denied state, and exits
            poll_state["status"] = "denied"
            release_poll.set()
            poll_call = reg.wait_for_call(
                lambda c: c.method == "GET" and c.path == f"/meshes/cells/claim/{CLM_ID}",
                timeout=5.0,
            )
            assert poll_call.headers.get("x-a4sx-claim-secret") == POLL_SECRET
            assert "?" not in poll_call.path

            assert wait_until(
                lambda: json.loads(claim_files[0].read_text(encoding="utf-8")).get("state") == "denied",
                timeout=5.0,
            )

            # Next attach reports the exact denied state once with exit code 1
            r3 = host.run(["cell", "attach", "--json"], env=env)
            assert r3.returncode == 1
            doc3 = r3.json()
            assert set(doc3.keys()) == TERMINAL_FAIL_KEYS
            assert doc3 == {"v": 1, "state": "denied", "say": [TEXTS["MESH_TEXT_CLAIM_DENIED"]]}
        finally:
            poll_state["status"] = "denied"
            release_poll.set()
            reap_claim_pollers(cli_env.attach_dir)


def test_cell_attach_as_stored_cell_binds_and_reports_attached_running(cli_env):
    fake_claude_bin, _ = cli_env.install_fake_claude(rc=0)
    with StubAttachServer(token=ATTACH_TOKEN) as attach, ClaudeHost(cli_env, "attach-stored") as host:
        try:
            cli_env.store_cell(
                name="reviewer",
                mesh_id=MESH_1,
                instance_id=IID_1,
                key=CELL_KEY,
                mesh_name="review-ring",
            )
            cli_env.write_proxy_state(
                instance_id=IID_1,
                port=attach.port,
                token=ATTACH_TOKEN,
                cell="reviewer",
                mesh_id=MESH_1,
            )
            attach.status_handler = lambda _req: (200, {"bound": True, "watching": True, "mesh": "up"})

            env = {"PATH": str(fake_claude_bin)}
            r1 = host.run(["cell", "attach", "--as", "reviewer", "--json"], env=env)
            assert r1.returncode == 0
            doc1 = r1.json()
            assert set(doc1.keys()) == ATTACHED_WATCHING_KEYS
            assert doc1["v"] == 1
            assert doc1["state"] == "attached"
            assert doc1["cell"] == "reviewer"
            assert doc1["mesh_id"] == MESH_1
            assert doc1["mesh_name"] == "review-ring"
            assert doc1["proxy"] == "running"
            assert doc1["plugin"] == "installed"
            assert doc1["say"] == [TEXTS["CELL_ATTACH_TEXT_DONE"].format(cell="reviewer", mesh="review-ring")]
            assert doc1["next"] == TEXTS["CCA_TEXT_NEXT_DONE"]

            binds_path = cli_env.attach_dir / "bindings.json"
            assert_private_path(binds_path)
            binds = json.loads(binds_path.read_text(encoding="utf-8"))["sessions"]
            assert binds[doc1["session_id"]]["instance_id"] == IID_1
            assert binds[doc1["session_id"]]["cell"] == "reviewer"

            r2 = host.run(["cell", "attach", "--json"], env=env)
            assert r2.returncode == 0
            doc2 = r2.json()
            assert set(doc2.keys()) == ATTACHED_WATCHING_KEYS
            assert doc2["state"] == "attached" and doc2["proxy"] == "running"
            assert doc2["session_id"] == doc1["session_id"]
            # this chat was connected before that run: it also says how to connect another one
            assert doc2["say"] == [*doc1["say"], TEXTS["CELL_ATTACH_TEXT_SECOND_CHAT"]]
        finally:
            reap_claim_pollers(cli_env.attach_dir)


@pytest.mark.parametrize(
    "args,expected_say",
    [
        (["cell", "attach", "--mesh", "not-a-mesh-id", "--json"], TEXTS["INLINE_ATTACH_BAD_MESH"]),
        (["cell", "attach", "--join", "a4sx_minv_notdash", "--json"], TEXTS["CELL_ATTACH_TEXT_JOIN_ARGV"]),
        (["cell", "attach", "--join", "-", "--mesh", MESH_1, "--json"], TEXTS["JOIN_TEXT_WITH"].format(flag="--mesh")),
        (
            ["cell", "attach", "--as", "BAD_NAME!", "--json"],
            TEXTS["INLINE_ATTACH_BAD_AS"].format(name="BAD_NAME!"),
        ),
    ],
)
def test_cell_attach_refuses_invalid_args_before_network(cli_env, args, expected_say):
    with StubRegistryServer() as reg, ClaudeHost(cli_env, "attach-badargs") as host:
        try:
            r = host.run(args, env={"A4SX_BASE": reg.base})
            assert r.returncode == 1
            doc = r.json()
            assert set(doc.keys()) == TERMINAL_FAIL_KEYS
            assert doc == {"v": 1, "state": "failed", "say": [expected_say]}
            assert reg.snapshot_calls() == []
        finally:
            reap_claim_pollers(cli_env.attach_dir)


@pytest.mark.skipif(os.name == "nt", reason="OutsideHost double-fork isolation requires POSIX")
def test_cell_attach_outside_claude_returns_failed_json(cli_env):
    with OutsideHost(cli_env, "attach-outside") as outside:
        try:
            r = outside.run(["cell", "attach", "--mesh", MESH_1, "--json"])
            assert r.returncode == 1
            doc = r.json()
            assert set(doc.keys()) == TERMINAL_FAIL_KEYS
            assert doc == {"v": 1, "state": "failed", "say": [TEXTS["CELL_ATTACH_TEXT_NO_SESSION"]]}
        finally:
            reap_claim_pollers(cli_env.attach_dir)


# ---- 6. mesh query commands with --json -----------------------------------------------------------------------------
def test_mesh_cells_json_local_stored_cells_offline_online_and_refresh(cli_env):
    with StubRegistryServer() as reg:
        cli_env.store_cell(
            name="reviewer",
            mesh_id=MESH_1,
            instance_id=IID_1,
            key=CELL_KEY,
            mesh_name="review-ring",
            base=reg.base,
            make_default=True,
        )

        # 1. Offline / signed-out: returns local stored cells cleanly with exit 0
        r_off = cli_env.run(["mesh", "cells", "--json"], env={"A4SX_BASE": reg.base})
        assert r_off.returncode == 0
        doc_off = r_off.json()
        assert set(doc_off.keys()) == {"v", "default", "cells", "elsewhere", "usage"}
        assert doc_off["v"] == 1
        assert doc_off["default"] == "reviewer"
        assert doc_off["usage"] is None
        assert len(doc_off["cells"]) == 1
        row_off = doc_off["cells"][0]
        assert row_off["name"] == "reviewer"
        assert row_off["instance_id"] == IID_1
        assert row_off["mesh_id"] == MESH_1
        assert row_off["mesh_name"] == "review-ring"
        assert row_off["default"] is True
        assert row_off["standalone"] is False
        assert row_off["local"]["state"] == "stored"
        assert row_off["registry"]["state"] == "unknown"
        assert CELL_KEY not in r_off.stdout

        # 2. Signed-in with stub registry: enriches registry state & mesh_policy without hitting /me/mesh/usage
        reg.on(
            "GET",
            r"/me/mesh/cells",
            (
                200,
                {
                    "cells": [
                        {
                            "instance_id": IID_1,
                            "name": "reviewer",
                            "mesh_id": MESH_1,
                            "mesh_name": "review-ring",
                            "status": "active",
                            "launch_profile": {"id": "prof-1", "name": "default-profile"},
                        }
                    ],
                    "machines": [],
                },
            ),
        )
        reg.on("GET", rf"/meshes/{MESH_1}", (200, CARD_1))
        reg.on("GET", r"/me/mesh/usage", (200, USAGE_FIXTURE))

        env = {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}
        r_on = cli_env.run(["mesh", "cells", "--json"], env=env)
        assert r_on.returncode == 0
        doc_on = r_on.json()
        assert doc_on["usage"] is None
        assert "/me/mesh/usage" not in reg.paths("GET")
        row_on = doc_on["cells"][0]
        assert row_on["registry"]["state"] == "active"
        assert row_on["mesh_policy"] == "open"
        assert row_on["profile"] == "prof-1"
        assert row_on["launch_profile"] == "default-profile"

        # 3. With --refresh: also fetches /me/mesh/usage
        r_ref = cli_env.run(["mesh", "cells", "--json", "--refresh"], env=env)
        assert r_ref.returncode == 0
        doc_ref = r_ref.json()
        assert doc_ref["usage"] == USAGE_FIXTURE
        assert "/me/mesh/usage" in reg.paths("GET")


def test_mesh_list_json_follows_cursor_and_passes_filters_and_auth(cli_env):
    with StubRegistryServer() as reg:
        def _list_handler(req):
            if "cursor=c2" in req.path:
                return 200, {"meshes": [CARD_2], "next_cursor": None}
            return 200, {"meshes": [CARD_1], "next_cursor": "c2"}

        reg.on("GET", r"/meshes\?.*", _list_handler)
        env = {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}
        r = cli_env.run(
            ["mesh", "list", "rev", "--protocol", "review", "--mine", "--joinable", "--json"],
            env=env,
        )
        assert r.returncode == 0
        doc = r.json()
        assert set(doc.keys()) == {"meshes"}
        assert [m["mesh_id"] for m in doc["meshes"]] == [MESH_1, MESH_2]
        calls = reg.snapshot_calls()
        assert len(calls) == 2
        assert calls[0].auth == f"Bearer {SESSION_TOK}"
        assert "q=rev" in calls[0].path
        assert "protocol=review" in calls[0].path
        assert "owner=me" in calls[0].path
        assert "joinable=1" in calls[0].path
        assert "cursor=c2" in calls[1].path


def test_mesh_show_json_by_id_and_by_name(cli_env):
    with StubRegistryServer() as reg:
        full_card = {**CARD_1, "description": "contract review mesh", "rev": 5}
        reg.on("GET", rf"/meshes/{MESH_1}", (200, full_card))
        reg.on("GET", r"/meshes\?q=review-ring.*", (200, {"meshes": [CARD_1]}))
        env = {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}

        r_id = cli_env.run(["mesh", "show", MESH_1, "--json"], env=env)
        assert r_id.returncode == 0
        assert r_id.json() == full_card

        r_name = cli_env.run(["mesh", "show", "review-ring", "--json"], env=env)
        assert r_name.returncode == 0
        assert r_name.json() == full_card
        assert all(c.auth == f"Bearer {SESSION_TOK}" for c in reg.snapshot_calls())


def test_mesh_me_json_returns_overview_payload(cli_env):
    with StubRegistryServer() as reg:
        reg.on("GET", r"/me/mesh/overview", (200, OVERVIEW_FIXTURE))
        env = {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}
        r = cli_env.run(["mesh", "me", "--json"], env=env)
        assert r.returncode == 0
        doc = r.json()
        assert doc == OVERVIEW_FIXTURE
        assert set(doc.keys()) == {"v", "at", "needs_you", "cells", "activity", "warnings", "truncated"}
        calls = reg.snapshot_calls()
        assert calls[-1].path == "/me/mesh/overview"
        assert calls[-1].auth == f"Bearer {SESSION_TOK}"


def test_mesh_usage_json_returns_usage_payload(cli_env):
    with StubRegistryServer() as reg:
        reg.on("GET", r"/me/mesh/usage", (200, USAGE_FIXTURE))
        env = {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}
        r = cli_env.run(["mesh", "usage", "--json"], env=env)
        assert r.returncode == 0
        doc = r.json()
        assert doc == USAGE_FIXTURE
        assert set(doc.keys()) == {"v", "at", "plan", "more_on_paid", "links", "bytes_today", "day_resets_at", "meshes", "cells", "warnings"}
        calls = reg.snapshot_calls()
        assert calls[-1].path == "/me/mesh/usage"
        assert calls[-1].auth == f"Bearer {SESSION_TOK}"


@pytest.mark.parametrize(
    "cmd,json_error_stdout,what_label",
    [
        (["mesh", "list", "--json"], False, "list meshes"),
        (["mesh", "show", MESH_1, "--json"], False, "show the mesh"),
        (["mesh", "me", "--json"], True, "your overview"),
        (["mesh", "usage", "--json"], True, "relay usage"),
    ],
)
@pytest.mark.parametrize(
    "failure_mode,expected_json_code,expected_stderr_token",
    [
        ("401", "auth_invalid", "auth_invalid"),
        ("404", "mesh_not_found", "mesh_not_found"),
        ("network", "offline", None),
        ("signed_out", "signin_required", "sign-in"),
    ],
)
def test_mesh_queries_error_contracts(
    cli_env, cmd, json_error_stdout, what_label, failure_mode, expected_json_code, expected_stderr_token
):
    prog = expected_prog()
    with StubRegistryServer() as reg:
        if failure_mode == "401":
            reg.on("GET", r".*", (401, {"error": {"code": "auth_invalid", "message": "Token expired."}}))
            env = {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}
        elif failure_mode == "404":
            reg.on("GET", r".*", (404, {"error": {"code": "mesh_not_found", "message": "Not found."}}))
            env = {"A4SX_BASE": reg.base, "A4SX_SESSION": SESSION_TOK}
        elif failure_mode == "network":
            # Uses the fixture's reserved closed loopback port directly (guaranteed ECONNREFUSED)
            env = {"A4SX_BASE": cli_env.closed_port.host_port, "A4SX_SESSION": SESSION_TOK}
        else:
            env = {"A4SX_BASE": reg.base}

        r = cli_env.run(cmd, env=env)
        assert r.returncode == 1
        assert "Traceback" not in r.stderr and "Traceback" not in r.stdout
        assert r.stderr.strip() != ""

        if json_error_stdout:
            err_doc = r.json()
            assert set(err_doc.keys()) == {"v", "error"}
            assert err_doc["v"] == 1
            assert set(err_doc["error"].keys()) == {"code", "message"}
            assert err_doc["error"]["code"] == expected_json_code
            if failure_mode == "signed_out":
                assert err_doc["error"]["message"] == TEXTS["MESH_TEXT_JSON_SIGNIN"].format(
                    prog=prog, what=what_label
                )
            else:
                assert isinstance(err_doc["error"]["message"], str) and err_doc["error"]["message"]
        else:
            assert r.stdout == ""
            if failure_mode == "network":
                assert f"couldn't {what_label}:" in r.stderr
            else:
                assert expected_stderr_token in r.stderr
