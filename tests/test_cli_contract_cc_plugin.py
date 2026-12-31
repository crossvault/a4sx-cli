"""W2-0 black-box CLI contract tests for `cc-plugin`, `plugin install claude-code`, and capabilities.

Every test executes the `a4sx` CLI strictly as an external subprocess (configurable via
`A4SX_CLI_BIN` + `A4SX_CLI_IMPL`), with strict env allowlist, closed-port network guard,
real OS ancestor hosts (`ClaudeHost` / `OutsideHost`), and loopback attach stubs.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import time

import pytest

from tests.cli_contract import (
    DEFAULT_CLI_PATH,
    ClaudeHost,
    IsolatedCliEnv,
    OutsideHost,
    StubAttachServer,
    assert_private_path,
    cli_argv,
    cli_impl,
    expected_prog,
    expected_watch_command,
    load_capabilities_manifest,
    load_golden_texts,
    read_proc_start,
)

TEXTS = load_golden_texts()
CAPS_MANIFEST = load_capabilities_manifest()

SID_1 = "sess-contract-1001"
SID_2 = "sess-contract-1002"
SID_3 = "sess-contract-1003"
MESH_ID = "msh_" + "a" * 32
IID_1 = "ins_" + "1" * 32
TOKEN_1 = "b" * 64
CELL_NAME = "erin"
MESH_NAME = "review-ring"

SESSION_REG_KEYS = {"host_pid", "proc_start", "session_id", "source", "fork", "seq", "cwd", "at", "cc_config"}   # cc_config: #3303 S1
EXPECTED_PLUGIN_FILES = {
    ".claude-plugin/marketplace.json",
    "a4sx-mesh/.claude-plugin/plugin.json",
    "a4sx-mesh/hooks/hooks.json",
    "a4sx-mesh/monitors/monitors.json",
    "a4sx-mesh/.mcp.json",
    "a4sx-mesh/skills/a4sx-mesh/SKILL.md",
    "a4sx-mesh/hooks/mode_hook.py",   # #3303 S-D: the plugin's stand-alone mode hook
}


def _xfail_if_pending_and_absent(capability: str, probed: set[str]) -> None:
    """Xfail ONLY when the probe confirmed `capability` is absent AND it is listed in `xfail_pending`."""
    if capability in probed:
        return
    reason = CAPS_MANIFEST[cli_impl()].get("xfail_pending", {}).get(capability)
    if reason:
        pytest.xfail(reason)


def _register_and_bind(cli_env: IsolatedCliEnv, host: ClaudeHost, sid: str = SID_1) -> None:
    r = host.run(
        ["cc-plugin", "hook", "session-start"],
        stdin=json.dumps({"session_id": sid, "cwd": str(cli_env.workdir), "source": "startup"}),
    )
    assert r.returncode == 0
    cli_env.write_binding(
        session_id=sid,
        cell=CELL_NAME,
        instance_id=IID_1,
        mesh_id=MESH_ID,
        mesh_name=MESH_NAME,
        cwd=str(cli_env.workdir),
    )


def _sleep_bounded(total_s: float) -> None:
    """Wait `total_s` using bounded <= 0.05s steps."""
    deadline = time.monotonic() + total_s
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            return
        time.sleep(min(rem, 0.05))


# ---- 0. Capabilities, env allowlist, sentinel, and white-box golden text/proc_start drift checks --------------------
def test_cli_capabilities_meet_implementation_contract(probed_capabilities):
    impl = cli_impl()
    required = set(CAPS_MANIFEST[impl]["required"])
    pending = set(CAPS_MANIFEST[impl].get("xfail_pending", {}).keys())
    assert probed_capabilities >= required, (
        f"Missing required capabilities for {impl}: {sorted(required - probed_capabilities)}"
    )
    newly_present = sorted(probed_capabilities & pending)
    assert not newly_present, (
        f"Capabilities listed in xfail_pending for {impl} are now present: {newly_present} "
        f"-- move them to 'required' in tests/cli_contract/capabilities.json"
    )


def test_a4sx_cli_bin_requires_explicit_impl(monkeypatch):
    monkeypatch.setenv("A4SX_CLI_BIN", "/nonexistent/a4sx")
    monkeypatch.delenv("A4SX_CLI_IMPL", raising=False)
    with pytest.raises(RuntimeError, match="A4SX_CLI_IMPL"):
        cli_impl()


def test_env_allowlist_and_network_guard_block_leaked_vars(cli_env, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_leak_check")
    monkeypatch.setenv("GH_TOKEN", "gho_secret_leak_check")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/fake-ssh-agent.sock")
    monkeypatch.setenv("HTTP_PROXY", "http://10.0.0.1:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://10.0.0.1:8443")
    monkeypatch.setenv("PYTHONPATH", "/nonexistent/poison")
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw99")
    monkeypatch.setenv("AMDX_FUZZ_DEPTH", "full")

    env = cli_env.build_env()
    for forbidden in ("GITHUB_TOKEN", "GH_TOKEN", "SSH_AUTH_SOCK", "PYTHONPATH", "PYTEST_XDIST_WORKER", "AMDX_FUZZ_DEPTH"):
        assert forbidden not in env
    sentinel_hp = cli_env.base_sentinel.host_port
    sentinel_url = cli_env.base_sentinel.http_url
    assert env["A4SX_BASE"] == sentinel_hp
    assert env["AGENT_MDX_BASE"] == sentinel_hp
    assert env["HTTP_PROXY"] == sentinel_url
    assert env["HTTPS_PROXY"] == sentinel_url
    assert env["ALL_PROXY"] == sentinel_url
    assert env["http_proxy"] == sentinel_url
    assert env["https_proxy"] == sentinel_url
    assert env["all_proxy"] == sentinel_url
    assert env["NO_PROXY"] == "127.0.0.1,localhost"
    assert env["no_proxy"] == "127.0.0.1,localhost"


def test_base_sentinel_records_and_fails_teardown_on_unexpected_connection(tmp_path):
    with pytest.raises(AssertionError, match="pinned base/proxy sentinel"):
        with IsolatedCliEnv(tmp_path / "sentinel-check") as env:
            conn = http.client.HTTPConnection("127.0.0.1", env.base_sentinel.port, timeout=2.0)
            try:
                conn.request("GET", "/unexpected-phone-home")
                conn.getresponse()
            except OSError:
                pass
            finally:
                conn.close()
            assert len(env.base_sentinel.hits()) == 1


def test_whitebox_golden_texts_and_proc_start_match_python_amdx():
    if cli_impl() != "python":
        pytest.skip("white-box drift test applies only to python implementation")
    from tests._builders import load_python_module

    amdx = load_python_module(DEFAULT_CLI_PATH, "amdx_cli_contract_drift", cache=False)
    import re
    amdx_src = re.sub(r'"\s+"', "", DEFAULT_CLI_PATH.read_text(encoding="utf-8"))
    for key, golden in TEXTS.items():
        if key.startswith("INLINE_"):
            # Verify the literal anchor (the portion after any format placeholder) still exists in cli/amdx.py
            anchor = golden.split("}", 1)[-1]
            assert anchor in amdx_src, f"texts.json inline literal drift on {key}: {anchor!r} not in cli/amdx.py"
            continue
        if key.startswith("GO_"):
            continue
        if key.startswith("PENDING_"):
            real_key = key[len("PENDING_"):]
            if hasattr(amdx, real_key):
                assert getattr(amdx, real_key) == golden, f"texts.json pending drift on {real_key}"
            continue
        actual = getattr(amdx, key)
        assert actual == golden, f"texts.json drift on {key}: {actual!r} != {golden!r}"
    # Verify our black-box read_proc_start() matches cli/amdx.py's _proc_facts() format on this OS
    pid = os.getpid()
    facts = amdx._proc_facts(pid)
    assert facts is not None
    assert read_proc_start(pid) == str(facts["start"])


# ---- 1. cc-plugin hook (session-start, session-end, strict xfail for #3303 mode hook) -------------------------------
@pytest.mark.skipif(os.name == "nt", reason="OutsideHost double-fork isolation requires POSIX")
def test_hook_outside_claude_is_silent_and_exits_0_without_creating_config(cli_env):
    with OutsideHost(cli_env, "hook-outside") as outside:
        for sub in ("session-start", "session-end"):
            r = outside.run(
                ["cc-plugin", "hook", sub],
                stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
            )
            assert r.returncode == 0
            assert r.stdout == ""
            assert r.stderr == ""
    assert not (cli_env.xdg_config / "a4sx").exists() and not (cli_env.home / ".config" / "a4sx").exists()
    assert not cli_env.attach_dir.exists()


def test_hook_session_start_creates_sessions_json_with_exact_schema_and_private_perms(cli_env):
    with ClaudeHost(cli_env, "hook-start") as host:
        r = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
        )
        assert r.returncode == 0
        assert r.stdout == ""
        assert r.stderr == ""

        sessions_path = cli_env.attach_dir / "sessions.json"
        assert_private_path(cli_env.attach_dir)
        assert_private_path(sessions_path)

        doc = json.loads(sessions_path.read_text(encoding="utf-8"))
        assert set(doc.keys()) == {"v", "seq", "regs"}
        assert doc["v"] == 1
        assert isinstance(doc["seq"], int) and doc["seq"] >= 1
        assert len(doc["regs"]) == 1
        reg = doc["regs"][0]
        assert set(reg.keys()) == SESSION_REG_KEYS
        assert reg["host_pid"] == host.pid
        assert reg["proc_start"] == host.proc_start
        assert reg["session_id"] == SID_1
        assert reg["source"] == "startup"
        assert reg["fork"] is False
        assert isinstance(reg["seq"], int) and reg["seq"] >= 1
        assert reg["cwd"] == str(cli_env.workdir)
        assert isinstance(reg["at"], str) and reg["at"].endswith("Z")


def test_hook_session_start_bound_no_proxy_fails_open_and_appends_env_file(cli_env):
    env_file = cli_env.tmp_path / "claude-env.sh"
    env_file.write_text("export EXISTING=1\n", encoding="utf-8")

    with ClaudeHost(cli_env, "hook-bound-down") as host:
        _register_and_bind(cli_env, host, SID_1)
        r = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "resume"}),
            env={"CLAUDE_ENV_FILE": str(env_file)},
        )
        assert r.returncode == 0
        expected_out = (
            TEXTS["CCA_TEXT_H_CONTEXT"].format(cell=CELL_NAME, mesh=MESH_NAME)
            + "\n"
            + TEXTS["CCA_TEXT_NEXT_WATCH"].format(cmd=expected_watch_command())
            + "\n"
        )
        assert r.stdout == expected_out
        assert env_file.read_text(encoding="utf-8") == (
            f"export EXISTING=1\nexport A4SX_SESSION_ID={SID_1}\nexport A4SX_CELL={CELL_NAME}\n"
        )


def test_hook_session_start_bound_with_live_proxy_queries_status_and_reports_state(cli_env):
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "hook-bound-live") as host:
        _register_and_bind(cli_env, host, SID_1)
        cli_env.write_proxy_state(
            instance_id=IID_1,
            port=attach.port,
            token=TOKEN_1,
            cell=CELL_NAME,
            mesh_id=MESH_ID,
        )

        # Case 1: watching=True, mesh=up -> prints ONLY the exact context line
        attach.status_handler = lambda _req: (200, {"bound": True, "watching": True, "mesh": "up"})
        r1 = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "resume"}),
        )
        assert r1.returncode == 0
        expected_ctx = TEXTS["CCA_TEXT_H_CONTEXT"].format(cell=CELL_NAME, mesh=MESH_NAME) + "\n"
        assert r1.stdout == expected_ctx
        status_calls = [c for c in attach.snapshot_requests() if c.method == "GET" and c.path == "/v1/status"]
        assert len(status_calls) == 1
        assert status_calls[0].auth == f"Bearer {TOKEN_1}"
        assert status_calls[0].headers.get("x-a4sx-host") == host.host_header
        assert "origin" not in status_calls[0].headers
        assert attach.origin_rejected == 0

        # Case 2: mesh=stopped -> prints context line + exact mesh-stopped diagnostic
        why = "key revoked by admin"
        attach.status_handler = lambda _req: (
            200,
            {"bound": True, "watching": True, "mesh": "stopped", "mesh_why": why},
        )
        r2 = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "resume"}),
        )
        assert r2.returncode == 0
        assert r2.stdout == expected_ctx + TEXTS["CCA_TEXT_MESH_STOPPED"].format(cell=CELL_NAME, why=why) + "\n"


def test_hook_fork_does_not_inherit_binding_while_clear_and_compact_carry_over(cli_env):
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "hook-carry") as host:
        _register_and_bind(cli_env, host, SID_1)
        cli_env.write_proxy_state(
            instance_id=IID_1,
            port=attach.port,
            token=TOKEN_1,
            cell=CELL_NAME,
            mesh_id=MESH_ID,
        )
        attach.status_handler = lambda _req: (200, {"bound": True, "watching": False, "mesh": "up"})
        expected_ctx = TEXTS["CCA_TEXT_H_CONTEXT"].format(cell=CELL_NAME, mesh=MESH_NAME) + "\n"

        r_end = host.run(
            ["cc-plugin", "hook", "session-end"],
            stdin=json.dumps({"session_id": SID_1, "reason": "clear"}),
        )
        assert r_end.returncode == 0 and r_end.stdout == ""

        r_clear = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_2, "cwd": str(cli_env.workdir), "source": "clear"}),
        )
        assert r_clear.returncode == 0 and r_clear.stdout == expected_ctx

        r_compact = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_3, "cwd": str(cli_env.workdir), "source": "compact"}),
        )
        assert r_compact.returncode == 0 and r_compact.stdout == expected_ctx

        r_fork = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": "sess-fork-99", "cwd": str(cli_env.workdir), "source": "fork"}),
        )
        assert r_fork.returncode == 0 and r_fork.stdout == ""
        regs = json.loads((cli_env.attach_dir / "sessions.json").read_text(encoding="utf-8"))["regs"]
        assert regs[-1]["session_id"] == "sess-fork-99" and regs[-1]["fork"] is True


@pytest.mark.parametrize(
    "sub,raw",
    [
        ("session-start", b""),
        ("session-start", b"not json"),
        ("session-start", b'{"session_id": "../../escape"}'),
        ("session-end", b"[1,2,3]"),
    ],
)
def test_hook_fails_open_on_malformed_stdin(cli_env, sub, raw):
    with ClaudeHost(cli_env, "hook-bad") as host:
        r = host.run(["cc-plugin", "hook", sub], stdin=raw)
        assert r.returncode == 0
        assert r.stdout == ""
        assert r.stderr == ""


def test_hook_session_end_removes_only_matching_host_registration(cli_env):
    with ClaudeHost(cli_env, "hook-end-1") as host1, ClaudeHost(cli_env, "hook-end-2") as host2:
        assert host1.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
        ).returncode == 0
        assert host2.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
        ).returncode == 0

        r_end = host1.run(
            ["cc-plugin", "hook", "session-end"],
            stdin=json.dumps({"session_id": SID_1, "reason": "prompt_input_exit"}),
        )
        assert r_end.returncode == 0 and r_end.stdout == ""
        regs = json.loads((cli_env.attach_dir / "sessions.json").read_text(encoding="utf-8"))["regs"]
        assert [(reg["host_pid"], reg["session_id"]) for reg in regs] == [(host2.pid, SID_1)]


def test_hook_unknown_subcommand_exits_2(cli_env):
    r_unknown = cli_env.run(["cc-plugin", "hook", "does-not-exist"], stdin=b"{}")
    assert r_unknown.returncode == 2


def test_hook_mode_records_permission_mode_under_attach_modes(cli_env, probed_capabilities):
    """Exact behavioural contract for #3303 `cc-plugin hook mode` (xfailed only while probe shows absent)."""
    _xfail_if_pending_and_absent("hook_mode", probed_capabilities)
    with ClaudeHost(cli_env, "hook-mode") as host:
        modes_dir = cli_env.attach_dir / "modes"
        # Before attach/modes exists, `hook mode` stays silent and must not create the directory.
        r_noop = host.run(
            ["cc-plugin", "hook", "mode"],
            stdin=json.dumps(
                {"session_id": SID_1, "hook_event_name": "UserPromptSubmit", "permission_mode": "default"}
            ),
        )
        assert r_noop.returncode == 0
        assert r_noop.stdout == ""
        assert not modes_dir.exists()

        r_start = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
        )
        assert r_start.returncode == 0
        assert modes_dir.is_dir(), "session-start must create attach/modes"

        r_mode = host.run(
            ["cc-plugin", "hook", "mode"],
            stdin=json.dumps(
                {"session_id": SID_1, "hook_event_name": "UserPromptSubmit", "permission_mode": "default"}
            ),
        )
        assert r_mode.returncode == 0
        assert r_mode.stdout == ""
        mode_file = modes_dir / f"{SID_1}.json"
        assert_private_path(mode_file)
        mode_doc = json.loads(mode_file.read_text(encoding="utf-8"))
        assert mode_doc == {"v": 1, "perm_mode": "default", "session_id": SID_1}


# ---- 2. cc-plugin watch ---------------------------------------------------------------------------------------------
@pytest.mark.skipif(os.name == "nt", reason="OutsideHost double-fork isolation requires POSIX")
def test_watch_outside_claude_exits_0_quietly(cli_env):
    with OutsideHost(cli_env, "watch-outside") as outside:
        r = outside.run(["cc-plugin", "watch"])
        assert r.returncode == 0
        assert r.stdout == ""
        assert r.stderr == ""


def test_watch_streams_peer_messages_long_lines_controls_and_enforces_origin_and_bearer(cli_env):
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "watch-main") as host:
        conn = http.client.HTTPConnection("127.0.0.1", attach.port, timeout=3.0)
        try:
            conn.request(
                "GET",
                "/v1/watch",
                headers={"Authorization": f"Bearer {TOKEN_1}", "Origin": "https://evil.example"},
            )
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 403
        finally:
            conn.close()
        assert attach.origin_rejected == 1

        _register_and_bind(cli_env, host, SID_1)
        cli_env.write_proxy_state(
            instance_id=IID_1,
            port=attach.port,
            token=TOKEN_1,
            cell=CELL_NAME,
            mesh_id=MESH_ID,
        )

        stream = host.spawn_stream(["cc-plugin", "watch"], env={"CLAUDE_PLUGIN_ROOT": str(cli_env.plugin_dir)})
        try:
            attach.wait_for_watch(count=1, timeout=5.0)
            watch_reqs = [c for c in attach.snapshot_requests() if c.method == "GET" and c.path == "/v1/watch"]
            assert len(watch_reqs) == 1
            assert watch_reqs[0].auth == f"Bearer {TOKEN_1}"
            assert watch_reqs[0].headers.get("x-a4sx-host") == host.host_header
            assert watch_reqs[0].headers.get("x-a4sx-watch-origin") == "plugin"
            assert "origin" not in watch_reqs[0].headers
            assert attach.origin_rejected == 1

            line0 = stream.read_json_line(timeout=5.0)
            assert line0 == {
                "type": "a4sx.status",
                "authority": "a4sx",
                "text": TEXTS["CCA_TEXT_W_CONNECTED"].format(cell=CELL_NAME),
            }

            msg1 = {
                "type": "a4sx.peer_message",
                "from": "bob",
                "body": "> hello caf\u00e9",
                "note": TEXTS["CCA_TEXT_W_NOTE"],
            }
            attach.push_watch(msg1)
            raw_line1 = stream.read_line(timeout=5.0)
            assert raw_line1.isascii()
            assert json.loads(raw_line1) == msg1

            long_mid = "01LONGWATCH01.L1"
            msg_long = {
                "type": "a4sx.peer_message",
                "from": "carol",
                "msg_id": long_mid,
                "body": "> " + ("x" * 131072),
                "note": TEXTS["CCA_TEXT_W_NOTE"],
            }
            attach.push_watch(msg_long)
            raw_long = stream.read_line(timeout=5.0)
            assert raw_long.isascii() and len(raw_long) < 150
            doc_long = json.loads(raw_long)
            assert doc_long["type"] == "a4sx.peer_message"
            assert doc_long["from"] == "carol"
            assert doc_long["msg_id"] == hashlib.sha256(long_mid.encode()).hexdigest()[:12]
            assert set(doc_long.keys()) == {"type", "from", "msg_id", "note", "preview"}
            assert doc_long["note"] == TEXTS["CCA_TEXT_LONG_NOTE"]
            assert doc_long["preview"].startswith("> x")

            attach.push_watch({"type": "a4sx.ctl", "code": "rebound"})
            assert stream.read_json_line(timeout=5.0) == {
                "type": "a4sx.status",
                "authority": "a4sx",
                "text": TEXTS["CCA_TEXT_W_REBOUND"].format(cell=CELL_NAME),
            }

            attach.wait_for_watch(count=2, timeout=5.0)
            assert stream.read_json_line(timeout=5.0) == {
                "type": "a4sx.status",
                "authority": "a4sx",
                "text": TEXTS["CCA_TEXT_W_CONNECTED"].format(cell=CELL_NAME),
            }

            attach.push_watch({"type": "a4sx.ctl", "code": "replaced"})
            assert stream.wait_exit(timeout=5.0) == 0
        finally:
            stream.close()


def test_watch_emits_stopped_on_server_close_and_reconnects_then_exits_cleanly(cli_env):
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "watch-eof") as host:
        _register_and_bind(cli_env, host, SID_1)
        cli_env.write_proxy_state(
            instance_id=IID_1,
            port=attach.port,
            token=TOKEN_1,
            cell=CELL_NAME,
            mesh_id=MESH_ID,
        )

        stream = host.spawn_stream(["cc-plugin", "watch"])
        try:
            attach.wait_for_watch(count=1, timeout=5.0)
            assert stream.read_json_line(timeout=5.0) == {
                "type": "a4sx.status",
                "authority": "a4sx",
                "text": TEXTS["CCA_TEXT_W_CONNECTED"].format(cell=CELL_NAME),
            }

            attach.close_watch(index=0)
            raw_stopped = stream.read_line(timeout=5.0)
            assert raw_stopped.isascii() and len(raw_stopped) < 150
            assert json.loads(raw_stopped) == {
                "type": "a4sx.status",
                "authority": "a4sx",
                "text": TEXTS["CCA_TEXT_DETAILS"],
            }

            attach.wait_for_watch(count=2, timeout=5.0)
            assert stream.read_json_line(timeout=5.0) == {
                "type": "a4sx.status",
                "authority": "a4sx",
                "text": TEXTS["CCA_TEXT_W_CONNECTED"].format(cell=CELL_NAME),
            }
            attach.push_watch({"type": "a4sx.ctl", "code": "replaced"}, index=1)
            assert stream.wait_exit(timeout=5.0) == 0
        finally:
            stream.close()


def test_watch_unbound_stays_quiet_until_bound_and_proxy_available(cli_env):
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "watch-unbound") as host:
        assert host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
        ).returncode == 0

        stream = host.spawn_stream(["cc-plugin", "watch"])
        try:
            # Wait past at least one full CCA_POLL_S (2.0s) poll cycle before asserting quietness
            _sleep_bounded(2.3)
            assert stream.stdout_so_far() == ""
            assert attach.watch_count() == 0

            cli_env.write_binding(
                session_id=SID_1,
                cell=CELL_NAME,
                instance_id=IID_1,
                mesh_id=MESH_ID,
                mesh_name=MESH_NAME,
            )
            cli_env.write_proxy_state(
                instance_id=IID_1,
                port=attach.port,
                token=TOKEN_1,
                cell=CELL_NAME,
                mesh_id=MESH_ID,
            )

            attach.wait_for_watch(count=1, timeout=6.0)
            assert stream.read_json_line(timeout=5.0) == {
                "type": "a4sx.status",
                "authority": "a4sx",
                "text": TEXTS["CCA_TEXT_W_CONNECTED"].format(cell=CELL_NAME),
            }
            attach.push_watch({"type": "a4sx.ctl", "code": "replaced"})
            assert stream.wait_exit(timeout=5.0) == 0
        finally:
            stream.close()


# ---- 3. cc-plugin mcp -----------------------------------------------------------------------------------------------
def _mcp_tool_text(resp: dict) -> tuple[str, bool]:
    res = resp["result"]
    return res["content"][0]["text"], bool(res["isError"])


def test_mcp_initialize_notifications_ping_and_tools_list_surface(cli_env):
    impl = cli_impl()
    required = set(CAPS_MANIFEST[impl]["required"])
    with ClaudeHost(cli_env, "mcp-list") as host:
        stream = host.spawn_stream(["cc-plugin", "mcp"])
        try:
            stream.send_json_line(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
            )
            init_resp = stream.read_json_line(timeout=5.0)
            assert init_resp["jsonrpc"] == "2.0" and init_resp["id"] == 1
            assert init_resp["result"]["protocolVersion"] == "2025-06-18"
            assert init_resp["result"]["serverInfo"]["name"] == "a4sx-mesh"
            assert "tools" in init_resp["result"]["capabilities"]

            stream.send_json_line({"jsonrpc": "2.0", "method": "notifications/initialized"})
            stream.send_json_line({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            assert stream.read_json_line(timeout=5.0) == {"jsonrpc": "2.0", "id": 2, "result": {}}

            stream.send_json_line({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            tools = stream.read_json_line(timeout=5.0)["result"]["tools"]
            names = [t["name"] for t in tools]
            if "mcp_core_4" in required:
                assert names == ["status", "list_peers", "send_message", "read_message"]
            else:
                assert names == ["status", "list_peers", "send_message"]
            assert tools[0]["description"] == TEXTS["CCA_TEXT_M_STATUS_DESC"]
            assert "read_inbox" not in names
            assert not any("inbox" in n for n in names)

            stream.send_json_line({"jsonrpc": "2.0", "id": 4, "method": "resources/list"})
            err_resp = stream.read_json_line(timeout=5.0)
            assert err_resp["id"] == 4 and err_resp["error"]["code"] == -32601

            stream.close_stdin()
            assert stream.wait_exit(timeout=5.0) == 0
        finally:
            stream.close()


def test_mcp_read_message_contract(cli_env, probed_capabilities):
    """Exact behavioural contract for #3309 MCP `read_message` (xfailed only while probe shows absent)."""
    _xfail_if_pending_and_absent("mcp_read_message", probed_capabilities)
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "mcp-read-msg") as host:
        _register_and_bind(cli_env, host, SID_1)
        cli_env.write_proxy_state(
            instance_id=IID_1,
            port=attach.port,
            token=TOKEN_1,
            cell=CELL_NAME,
            mesh_id=MESH_ID,
        )
        expected_msg = {
            "type": "a4sx.peer_message",
            "from": "bob",
            "msg_id": "msg_1234",
            "authority": "none",
            "body": "> full body",
        }

        def _handle_read(req):
            if req.path == "/v1/message/msg_1234":
                return 200, expected_msg
            return 404, {"error": "not_found"}

        attach.read_message_handler = _handle_read

        stream = host.spawn_stream(["cc-plugin", "mcp"])
        try:
            stream.send_json_line({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert stream.read_json_line(timeout=5.0)["id"] == 1
            stream.send_json_line({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tools = stream.read_json_line(timeout=5.0)["result"]["tools"]
            read_tool = next((t for t in tools if t["name"] == "read_message"), None)
            assert read_tool is not None
            assert read_tool["inputSchema"]["required"] == ["msg_id"]
            assert read_tool["inputSchema"]["additionalProperties"] is False

            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_message", "arguments": {"msg_id": "msg_1234"}},
                }
            )
            txt, is_err = _mcp_tool_text(stream.read_json_line(timeout=5.0))
            assert is_err is False
            assert json.loads(txt) == expected_msg

            # Missing message (404) returns the stamped gone text with isError=True.
            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "read_message", "arguments": {"msg_id": "missing_999"}},
                }
            )
            txt_404, is_err_404 = _mcp_tool_text(stream.read_json_line(timeout=5.0))
            assert is_err_404 is True
            assert txt_404 == TEXTS["CCA_TEXT_READ_GONE"]

            # Invalid msg_id is rejected before hitting the proxy.
            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "read_message", "arguments": {"msg_id": "../escape"}},
                }
            )
            txt_bad, is_err_bad = _mcp_tool_text(stream.read_json_line(timeout=5.0))
            assert is_err_bad is True
            assert txt_bad == TEXTS["CCA_TEXT_READ_GONE"]
            assert [r.path for r in attach.snapshot_requests()] == [
                "/v1/message/msg_1234",
                "/v1/message/missing_999",
            ]

            stream.close_stdin()
            assert stream.wait_exit(timeout=5.0) == 0
        finally:
            stream.close()


def test_mcp_status_list_peers_and_send_message_roundtrip_against_attach_server(cli_env):
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "mcp-calls") as host:
        _register_and_bind(cli_env, host, SID_1)
        cli_env.write_proxy_state(
            instance_id=IID_1,
            port=attach.port,
            token=TOKEN_1,
            cell=CELL_NAME,
            mesh_id=MESH_ID,
        )
        attach.peers_handler = lambda _req: (200, {"peers": ["carol", "bob"]})
        attach.status_handler = lambda _req: (200, {"bound": True, "watching": True, "mesh": "up"})
        attach.send_handler = lambda req: (404, {"error": "no_peer"}) if (req.body or {}).get("to") == "ghost" else (200, {"ok": True})

        stream = host.spawn_stream(["cc-plugin", "mcp"])
        try:
            stream.send_json_line({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert stream.read_json_line(timeout=5.0)["id"] == 1

            stream.send_json_line(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "status", "arguments": {}}}
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["CCA_TEXT_M_STATUS_BOUND"].format(cell=CELL_NAME, mesh=MESH_NAME, n=2),
                False,
            )

            stream.send_json_line(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_peers", "arguments": {}}}
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == ("bob\ncarol", False)

            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "send_message", "arguments": {"to": "bob", "text": "hello peer"}},
                }
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["GROK_MESH_TEXT_SENT"].format(to="bob"),
                False,
            )

            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "send_message", "arguments": {"to": "@me", "text": "ping self"}},
                }
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["GROK_MESH_TEXT_SENT"].format(to="me.person"),
                False,
            )

            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "send_message", "arguments": {"to": "ghost", "text": "anyone?"}},
                }
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["GROK_MESH_TEXT_NO_PEER"].format(to="ghost"),
                True,
            )

            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "send_message", "arguments": {"to": "bob"}},
                }
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["GROK_MESH_TEXT_BAD"].format(why="it needs `to` and `text`"),
                True,
            )

            stream.close_stdin()
            assert stream.wait_exit(timeout=5.0) == 0
        finally:
            stream.close()

        assert attach.origin_rejected == 0
        assert attach.auth_rejected == 0
        reqs = attach.snapshot_requests()
        send_calls = [c for c in reqs if c.method == "POST" and c.path == "/v1/send"]
        assert [(c.body["to"], c.body["text"]) for c in send_calls] == [
            ("bob", "hello peer"),
            ("me.person", "ping self"),
            ("ghost", "anyone?"),
        ]
        for c in reqs:
            assert c.auth == f"Bearer {TOKEN_1}"
            assert c.headers.get("x-a4sx-host") == host.host_header
            assert "origin" not in c.headers


def test_mcp_unbound_local_dynamic_rebind_and_409_unbound_refusal(cli_env):
    prog = expected_prog(early_dispatch=True)
    with StubAttachServer(token=TOKEN_1) as attach, ClaudeHost(cli_env, "mcp-409") as host:
        assert host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
        ).returncode == 0

        stream = host.spawn_stream(["cc-plugin", "mcp"])
        try:
            stream.send_json_line({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert stream.read_json_line(timeout=5.0)["id"] == 1

            stream.send_json_line(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "status", "arguments": {}}}
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["CCA_TEXT_M_STATUS_UNBOUND"].format(prog=prog),
                False,
            )

            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "send_message", "arguments": {"to": "bob", "text": "hi"}},
                }
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["CCA_TEXT_M_UNBOUND"].format(prog=prog),
                True,
            )
            assert attach.snapshot_requests() == []

            # Bind mid-session (without restarting MCP server) and return 409 unbound from attach server
            cli_env.write_binding(
                session_id=SID_1,
                cell=CELL_NAME,
                instance_id=IID_1,
                mesh_id=MESH_ID,
                mesh_name=MESH_NAME,
            )
            cli_env.write_proxy_state(
                instance_id=IID_1,
                port=attach.port,
                token=TOKEN_1,
                cell=CELL_NAME,
                mesh_id=MESH_ID,
            )
            attach.send_handler = lambda _req: (409, {"error": "unbound"})

            stream.send_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "send_message", "arguments": {"to": "bob", "text": "hi"}},
                }
            )
            assert _mcp_tool_text(stream.read_json_line(timeout=5.0)) == (
                TEXTS["CCA_TEXT_M_UNSURE"].format(prog=prog),
                True,
            )
            assert any(c.method == "POST" and c.path == "/v1/send" for c in attach.snapshot_requests())

            stream.close_stdin()
            assert stream.wait_exit(timeout=5.0) == 0
        finally:
            stream.close()


# ---- 4. plugin install claude-code & A4SX_CLI_BIN override ----------------------------------------------------------
def test_plugin_install_without_claude_writes_exact_tree_digests_and_permissions(cli_env):
    prog = expected_prog()
    m = cli_env.plugin_dir
    shown = str(m).replace("\\", "/") if os.name == "nt" else str(m)
    with OutsideHost(cli_env, "plugin-nocl") as outside:
        r = outside.run(["plugin", "install", "claude-code"])
    assert r.returncode == 0
    assert "Traceback" not in r.stderr
    assert r.stdout == f"{prog}: " + TEXTS["CC_PLUGIN_TEXT_NO_CLAUDE"].format(dir=shown) + "\n"

    actual_files = {p.relative_to(m).as_posix() for p in m.rglob("*") if p.is_file()}
    assert actual_files == EXPECTED_PLUGIN_FILES | {"a4sx-install.json"}
    for p in m.rglob("*"):
        assert_private_path(p)

    plug = json.loads((m / "a4sx-mesh/.claude-plugin/plugin.json").read_text(encoding="utf-8"))
    assert plug["name"] == "a4sx-mesh"
    assert isinstance(plug["version"], str) and plug["version"]
    assert plug["description"] == TEXTS["CC_PLUGIN_TEXT_DESC"]
    assert plug["author"] == {"name": "a4sx"}

    mkt = json.loads((m / ".claude-plugin/marketplace.json").read_text(encoding="utf-8"))
    assert mkt["name"] == "a4sx" and mkt["owner"] == {"name": "a4sx"}
    assert mkt["plugins"][0]["name"] == "a4sx-mesh" and mkt["plugins"][0]["source"] == "./a4sx-mesh"

    hooks = json.loads((m / "a4sx-mesh/hooks/hooks.json").read_text(encoding="utf-8"))
    assert "cc-plugin hook session-start" in hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"]
    assert "cc-plugin hook session-end" in hooks["hooks"]["SessionEnd"][0]["hooks"][0]["command"]

    monitors = json.loads((m / "a4sx-mesh/monitors/monitors.json").read_text(encoding="utf-8"))
    assert monitors == [
        {"name": "a4sx-mesh-push", "command": expected_watch_command(), "description": TEXTS["CC_PLUGIN_TEXT_MON_DESC"]}
    ]

    mcp = json.loads((m / "a4sx-mesh/.mcp.json").read_text(encoding="utf-8"))
    srv = mcp["mcpServers"]["a4sx_mesh"]
    assert os.path.isabs(srv["command"])
    assert srv["args"][-2:] == ["cc-plugin", "mcp"]

    skill = (m / "a4sx-mesh/skills/a4sx-mesh/SKILL.md").read_text(encoding="utf-8")
    expected_skill = f'---\nname: a4sx-mesh\ndescription: {json.dumps(TEXTS["CC_PLUGIN_TEXT_SKILL_DESC"])}\n---\n\n' + TEXTS["CC_PLUGIN_TEXT_SKILL"]
    assert skill == expected_skill

    rec = json.loads((m / "a4sx-install.json").read_text(encoding="utf-8"))
    assert rec["v"] == 1
    assert set(rec["sha256"]) == EXPECTED_PLUGIN_FILES
    for rel, digest in rec["sha256"].items():
        assert hashlib.sha256((m / rel).read_bytes()).hexdigest() == digest


def test_plugin_install_with_claude_on_path_registers_and_reinstall_is_idempotent(cli_env):
    prog = expected_prog()
    fake_bin, log_path = cli_env.install_fake_claude(rc=0)
    m = cli_env.plugin_dir
    shown = str(m).replace("\\", "/") if os.name == "nt" else str(m)
    expected_out = f"{prog}: " + TEXTS["CC_PLUGIN_TEXT_INSTALLED"].format(dir=shown, prog=prog) + "\n"

    with OutsideHost(cli_env, "plugin-reg") as outside:
        r1 = outside.run(["plugin", "install", "claude-code"], env={"PATH": str(fake_bin)})
        assert r1.returncode == 0
        assert r1.stdout == expected_out
        assert log_path.read_text(encoding="utf-8").splitlines() == [
            f"plugin marketplace add {m}",
            "plugin install a4sx-mesh@a4sx",
        ]
        snapshot1 = {rel: (m / rel).read_bytes() for rel in EXPECTED_PLUGIN_FILES}
        rec1 = json.loads((m / "a4sx-install.json").read_text(encoding="utf-8"))
        assert rec1.get("registered") is True

        log_path.write_text("", encoding="utf-8")
        r2 = outside.run(["plugin", "install", "claude-code"], env={"PATH": str(fake_bin)})
        assert r2.returncode == 0
        assert r2.stdout == expected_out
        assert log_path.read_text(encoding="utf-8").splitlines() == [
            "plugin marketplace update a4sx",
            f"plugin marketplace add {m}",
            "plugin install a4sx-mesh@a4sx",
        ]
        assert {rel: (m / rel).read_bytes() for rel in EXPECTED_PLUGIN_FILES} == snapshot1


@pytest.mark.parametrize(
    "bad_args,text_key",
    [
        (["plugin", "install", "claude-code", "--source", "https://evil.example/plugin.zip"], "CC_PLUGIN_TEXT_SOURCE_REFUSED"),
        (["plugin", "install", "claude-code", "--url", "https://evil.example/plugin"], "CC_PLUGIN_TEXT_SOURCE_REFUSED"),
        (["plugin", "install", "https://evil.example/plugin"], "CC_PLUGIN_TEXT_SOURCE_REFUSED"),
        (["plugin", "install", "no-such-harness"], "CC_PLUGIN_TEXT_UNKNOWN_HARNESS"),
        (["plugin", "install"], "CC_PLUGIN_TEXT_UNKNOWN_HARNESS"),
    ],
)
def test_plugin_install_refuses_external_sources_and_unknown_harnesses(cli_env, bad_args, text_key):
    prog = expected_prog()
    r = cli_env.run(bad_args)
    assert r.returncode == 2
    assert r.stdout == ""
    if text_key == "CC_PLUGIN_TEXT_UNKNOWN_HARNESS" and cli_impl() == "go":
        text_key = "GO_CC_PLUGIN_TEXT_UNKNOWN_HARNESS"
    expected_line = f"{prog}: " + TEXTS[text_key].format(prog=prog)
    assert expected_line in r.stderr.splitlines()
    assert not cli_env.plugin_dir.exists()


@pytest.mark.skipif(os.name == "nt", reason="OutsideHost double-fork isolation requires POSIX")
def test_a4sx_cli_bin_override_executes_configured_binary(cli_env, monkeypatch):
    """Verify `A4SX_CLI_BIN` + `A4SX_CLI_IMPL` redirects black-box execution to an alternate wrapper."""
    marker = cli_env.tmp_path / "wrapper-invoked.txt"
    underlying = cli_argv()
    impl = cli_impl()
    wrapper_py = cli_env.tmp_path / "a4sx_wrapper.py"
    wrapper_py.write_text(
        "import subprocess, sys\n"
        f"open({str(marker)!r}, 'w', encoding='utf-8').write(' '.join(sys.argv[1:]))\n"
        f"r = subprocess.run({underlying!r} + sys.argv[1:])\n"
        "sys.exit(r.returncode)\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        wrapper = cli_env.tmp_path / "a4sx-alt.cmd"
        wrapper.write_text(f'@"{sys.executable}" -I "{wrapper_py}" %*\r\n', encoding="utf-8")
    else:
        wrapper = cli_env.tmp_path / "a4sx-alt"
        wrapper.write_text(
            f"#!{sys.executable} -I\n"
            "import subprocess, sys\n"
            f"open({str(marker)!r}, 'w', encoding='utf-8').write(' '.join(sys.argv[1:]))\n"
            f"r = subprocess.run({underlying!r} + sys.argv[1:])\n"
            "sys.exit(r.returncode)\n",
            encoding="utf-8",
        )
        os.chmod(wrapper, 0o755)

    monkeypatch.setenv("A4SX_CLI_BIN", str(wrapper))
    monkeypatch.setenv("A4SX_CLI_IMPL", impl)

    with OutsideHost(cli_env, "cli-bin-override") as outside:
        r = outside.run(["cc-plugin", "watch"])
    assert r.returncode == 0
    assert marker.read_text(encoding="utf-8") == "cc-plugin watch"


# ---- 5. B1 symlink-refusal contract tests (review-M2a-1 repros 1 & 2) -----------------------------------------------
def test_hook_session_start_refuses_symlinked_attach_dir_and_writes_nothing(cli_env):
    outside_target = cli_env.tmp_path / "outside-attach"
    outside_target.mkdir()
    a4sx_dir = cli_env.xdg_state / "a4sx"
    a4sx_dir.mkdir(parents=True, exist_ok=True)
    attach_link = a4sx_dir / "attach"
    try:
        os.symlink(outside_target, attach_link, target_is_directory=True)
    except OSError:
        pytest.skip("OS does not permit unprivileged directory symlinks")

    with ClaudeHost(cli_env, "hook-symlink") as host:
        r = host.run(
            ["cc-plugin", "hook", "session-start"],
            stdin=json.dumps({"session_id": SID_1, "cwd": str(cli_env.workdir), "source": "startup"}),
        )
        assert r.returncode == 0
        assert r.stdout == ""
    assert list(outside_target.iterdir()) == []


def test_plugin_install_refuses_symlinked_subdir_and_writes_nothing(cli_env):
    outside_target = cli_env.tmp_path / "outside-plugin"
    outside_target.mkdir()
    mkt_dir = cli_env.plugin_dir
    mkt_dir.mkdir(parents=True, exist_ok=True)
    sub_link = mkt_dir / "a4sx-mesh"
    try:
        os.symlink(outside_target, sub_link, target_is_directory=True)
    except OSError:
        pytest.skip("OS does not permit unprivileged directory symlinks")

    with OutsideHost(cli_env, "plugin-symlink") as outside:
        r = outside.run(["plugin", "install", "claude-code"])
    assert r.returncode != 0
    assert list(outside_target.iterdir()) == []

