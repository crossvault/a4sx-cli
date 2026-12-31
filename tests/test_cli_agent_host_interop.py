"""AHP MVP phase 2 (#2129): `a4sx agent-host` against the official TypeScript client.

`@microsoft/agent-host-protocol` 1.1.0 is a dev-only dependency (tests/ahp_interop/package.json, never shipped):
`cd tests/ahp_interop && npm ci --ignore-scripts`. With Node 22+ and that install, tests/ahp_interop/interop.mjs
drives the host (tests/ahp_host_runner.py, fake cell) with AhpClient + WebSocketTransport and checks that the official
chat/session reducers, applied to the host's envelopes, give exactly the host's snapshots: after a streamed turn, a
tool approval, a held message and its delivery, and a reconnect replay; plus the token, -32005 and creationFailed.
Without Node or the install it skips (the wire-fixture tests in test_cli_agent_host_p2.py still run).
"""
from __future__ import annotations

import json
import pathlib
import secrets
import shutil
import subprocess
import sys

import pytest
from tests._netguard import guarded_env

ROOT = pathlib.Path(__file__).resolve().parents[1]
DIR = ROOT / "tests" / "ahp_interop"
PKG = DIR / "node_modules" / "@microsoft" / "agent-host-protocol" / "package.json"


def _node_ok() -> str | None:
    node = shutil.which("node")
    if not node:
        return None
    try:
        v = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    return node if v.startswith("v") and int(v[1:].split(".")[0]) >= 22 else None


@pytest.mark.skipif(not _node_ok() or not PKG.exists(),
                    reason="needs Node 22+ and `npm ci --ignore-scripts` in tests/ahp_interop")
def test_the_official_client_interoperates(tmp_path):
    assert json.loads(PKG.read_text())["version"] == "1.1.0"
    tok = secrets.token_urlsafe(32)   # a throwaway token for this test host; never printed
    env = guarded_env({"PATH": "/usr/bin:/bin", "AHP_FAKE_DIR": str(tmp_path), "HOME": str(tmp_path)})
    host = subprocess.Popen([sys.executable, str(ROOT / "tests" / "ahp_host_runner.py")], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(tmp_path))
    try:
        host.stdin.write(tok + "\n")
        host.stdin.flush()
        port = json.loads(host.stdout.readline())["port"]
        r = subprocess.run([_node_ok(), str(DIR / "interop.mjs"), str(port)], input=tok + "\n", capture_output=True,
                           text=True, timeout=180, cwd=str(DIR))
        lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
        res = json.loads(lines[-1]) if lines else {"ok": False, "error": r.stderr[-2000:]}
        assert res["ok"], res
        assert len(res["checks"]) >= 20
        for f in tmp_path.glob("stdin-*.jsonl"):
            assert "apply_flag_settings" not in f.read_text()
    finally:
        host.stdin.close()
        try:
            host.wait(timeout=30)
        except subprocess.TimeoutExpired:
            host.kill()
