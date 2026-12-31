"""Thin compatibility facade re-exporting the split `cli_contract` harness modules."""
from __future__ import annotations

import json

from tests.cli_contract.env import (
    CAPABILITIES_PATH,
    DEFAULT_CLI_PATH,
    ROOT,
    TEXTS_PATH,
    CliResult,
    IsolatedCliEnv,
    LoopbackSentinel,
    ReservedClosedPort,
    SentinelHit,
    assert_private_path,
    cli_argv,
    cli_impl,
    expected_prog,
    expected_watch_command,
    find_surviving_tmp_processes,
    kill_exact_process,
    load_capabilities_manifest,
    load_golden_texts,
    mkdir_private,
    read_proc_cmdline,
    read_proc_start,
    reap_claim_pollers,
    register_tracked_root,
    wait_until,
)
from tests.cli_contract.host import ClaudeHost, HostedStream, OutsideHost
from tests.cli_contract.stubs import StubAttachServer, StubHttpCall, StubRegistryServer


def probe_capabilities(cli_env: IsolatedCliEnv) -> set[str]:
    """Actively probe CLI capabilities under `OutsideHost` (immune to outer `claude` ancestors)."""
    caps: set[str] = set()
    with OutsideHost(cli_env, "cap-probe") as outside:
        if outside.run(["cc-plugin", "hook", "session-start"], stdin=b"{}").returncode == 0:
            caps.add("hook_session_start")
        if outside.run(["cc-plugin", "hook", "session-end"], stdin=b"{}").returncode == 0:
            caps.add("hook_session_end")
        if outside.run(["cc-plugin", "hook", "mode"], stdin=b"{}").returncode == 0:
            caps.add("hook_mode")
        if outside.run(["cc-plugin", "watch"]).returncode == 0:
            caps.add("watch")

        mcp_req = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            + "\n"
        )
        mcp_res = outside.run(["cc-plugin", "mcp"], stdin=mcp_req)
        tool_names: set[str] = set()
        if mcp_res.returncode == 0:
            for line in mcp_res.stdout.splitlines():
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("id") == 2 and isinstance(msg.get("result"), dict):
                    for t in msg["result"].get("tools") or []:
                        if isinstance(t, dict) and isinstance(t.get("name"), str):
                            tool_names.add(t["name"])
        if {"status", "list_peers", "send_message"}.issubset(tool_names):
            caps.add("mcp_core_3")
        if "read_message" in tool_names:
            caps.add("mcp_read_message")
            if {"status", "list_peers", "send_message", "read_message"}.issubset(tool_names):
                caps.add("mcp_core_4")

        r_pi = outside.run(["plugin", "install", "not-a-real-harness"])
        if r_pi.returncode in (1, 2) and "not installed:" in (r_pi.stderr + r_pi.stdout):
            caps.add("plugin_install")
        r_att = outside.run(["cell", "attach", "--json"])
        if r_att.returncode == 1:
            try:
                att_doc = json.loads(r_att.stdout)
            except ValueError:
                att_doc = None
            if isinstance(att_doc, dict) and att_doc.get("state") == "failed":
                caps.add("cell_attach_json")
        if outside.run(["mesh", "cells", "--json"]).returncode == 0:
            caps.add("mesh_queries_json")
    return caps


__all__ = [
    "CAPABILITIES_PATH",
    "ClaudeHost",
    "CliResult",
    "DEFAULT_CLI_PATH",
    "HostedStream",
    "IsolatedCliEnv",
    "LoopbackSentinel",
    "OutsideHost",
    "ROOT",
    "ReservedClosedPort",
    "SentinelHit",
    "StubAttachServer",
    "StubHttpCall",
    "StubRegistryServer",
    "TEXTS_PATH",
    "assert_private_path",
    "cli_argv",
    "cli_impl",
    "expected_prog",
    "expected_watch_command",
    "find_surviving_tmp_processes",
    "kill_exact_process",
    "load_capabilities_manifest",
    "load_golden_texts",
    "mkdir_private",
    "probe_capabilities",
    "read_proc_cmdline",
    "read_proc_start",
    "reap_claim_pollers",
    "register_tracked_root",
    "wait_until",
]
