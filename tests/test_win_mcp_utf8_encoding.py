"""Regression tests for Windows UTF-8 / cp1252 mojibake on MCP stdio paths.

Reproduces the Windows 11 (Python 3.12, PYTHONUTF8=0 / `-I` isolated mode) bug where
UTF-8 JSON-RPC frames written by a host (Claude Code, Antigravity, Grok/Codex) to the
MCP server's stdin pipe were decoded as Latin-1/cp1252 (e.g. ``«»`` -> ``Â«Â»``) before
reaching ``send_message``.
"""
from __future__ import annotations

import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import threading

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
AMDX_PATH = ROOT / "cli" / "amdx.py"
IPC_PROXY_PATH = ROOT / "cli" / "ipc_proxy.py"

SAMPLE_TEXT = "«hello» — äöüß €"
MOJIBAKE_MARKER = "Â«"

amdx = load_python_module(AMDX_PATH, "amdx_win_mcp_utf8_t", cache=False)
ipc_proxy = load_python_module(IPC_PROXY_PATH, "ipc_proxy_win_mcp_utf8_t", cache=False)


def _utf8_jsonrpc_bytes(*messages: dict) -> bytes:
    """Encode JSON-RPC frames as raw UTF-8 bytes (ensure_ascii=False, matching Node.js / Claude Code)."""
    return "".join(json.dumps(m, ensure_ascii=False) + "\n" for m in messages).encode("utf-8")


def _clean_utf8_off_env() -> dict[str, str]:
    """Environment forcing PYTHONUTF8=0 and stripping PYTHONIOENCODING (Windows cp1252 default)."""
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONUTF8"] = "0"
    return env


def test_real_cca_mcp_subprocess_send_message_utf8_under_pythonutf8_0():
    """Real OS pipe + `-I` + PYTHONUTF8=0 through `_cca_mcp_main` -> `_cca_tool` -> `_cca_http` -> HTTP `/v1/send`."""
    received: list[dict] = []
    token = "test-bearer-token-utf8"

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(n)
            body = json.loads(raw.decode("utf-8"))
            received.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
            resp = json.dumps({"ok": True, "msg_id": "msg-utf8-1"}).encode("ascii")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        driver = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('amdx_sub', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "mod.pf_win_utf8_stdio()\n"
            "mod._cca_host = lambda: (1234, '1000')\n"
            "mod._cca_binding = lambda host: {'cell': 'sender-cell', 'instance_id': 'ins_' + 'a' * 32, 'mesh_id': 'msh_t1'}\n"
            "mod._cca_proxy_state = lambda iid: {'port': int(sys.argv[2]), 'token': sys.argv[3]}\n"
            "raise SystemExit(mod._cca_mcp_main())\n"
        )
        payload = _utf8_jsonrpc_bytes(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "send_message", "arguments": {"to": "peer-cell", "text": SAMPLE_TEXT}},
            },
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", driver, str(AMDX_PATH), str(port), token],
            input=payload,
            capture_output=True,
            env=_clean_utf8_off_env(),
            timeout=30,
        )
        assert proc.returncode == 0, f"stderr={proc.stderr.decode('utf-8', 'replace')}"
        lines = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
        assert len(lines) == 2
        res = lines[1]["result"]
        assert res["isError"] is False
        assert "a4sx has your message for «peer-cell»" in res["content"][0]["text"]
        assert len(received) == 1
        got_text = received[0]["body"]["text"]
        assert MOJIBAKE_MARKER not in got_text
        assert got_text == SAMPLE_TEXT
        assert received[0]["body"]["to"] == "peer-cell"
    finally:
        srv.shutdown()
        srv.server_close()


def test_cca_mcp_main_in_process_cp1252_stdio_no_mojibake(monkeypatch):
    """Simulate Windows cp1252 TextIOWrapper directly (reproduces the bug on POSIX/WSL too)."""
    sent: list[tuple[str, str]] = []

    def _fake_http(state, method, path, body=None, host=None, timeout=5.0, info=None):
        assert method == "POST" and path == "/v1/send"
        sent.append((body["to"], body["text"]))
        return 200, {"ok": True, "msg_id": "msg-cp1252-1"}

    monkeypatch.setattr(amdx, "_cca_host", lambda: (1234, "1000"))
    monkeypatch.setattr(
        amdx,
        "_cca_binding",
        lambda host: {"cell": "sender-cell", "instance_id": "ins_" + "a" * 32, "mesh_id": "msh_t1"},
    )
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": 9999, "token": "tok"})
    monkeypatch.setattr(amdx, "_cca_http", _fake_http)

    raw_in = _utf8_jsonrpc_bytes(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "send_message", "arguments": {"to": "peer-cell", "text": SAMPLE_TEXT}},
        }
    )
    out_bytes = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw_in), encoding="cp1252"))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_bytes, encoding="cp1252"))

    assert amdx._cca_mcp_main() == 0
    assert sent == [("peer-cell", SAMPLE_TEXT)]
    assert MOJIBAKE_MARKER not in sent[0][1]
    reply = json.loads(out_bytes.getvalue().decode("utf-8").strip())
    assert reply["result"]["isError"] is False


def test_grok_mesh_mcp_main_cp1252_stdio_no_mojibake(monkeypatch):
    """`_grok_mesh_mcp_main` also decodes UTF-8 from `stdin.buffer` even under cp1252 TextIOWrapper."""
    sent: list[tuple[str, str]] = []

    monkeypatch.setattr(amdx, "_grok_mesh_dirs", lambda: ("/fake/cfg", "/fake/run", "sender-cell"))
    monkeypatch.setattr(amdx, "_grok_mesh_notices_dir", lambda: None)
    monkeypatch.setattr(amdx, "_grok_mesh_own_socket", lambda run: "/fake/own.sock")

    def _fake_send(cfg, run, me, to, text, own_sock, notices=None, max_bytes=amdx.GROK_MESH_TEXT_MAX):
        sent.append((to, text))
        return amdx.MeshTook(f"sent to {to}.")

    monkeypatch.setattr(amdx, "_grok_mesh_send", _fake_send)

    raw_in = _utf8_jsonrpc_bytes(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "send_message", "arguments": {"to": "peer-cell", "text": SAMPLE_TEXT}},
        }
    )
    out_bytes = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw_in), encoding="cp1252"))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_bytes, encoding="cp1252"))

    assert amdx._grok_mesh_mcp_main() == 0
    assert sent == [("peer-cell", SAMPLE_TEXT)]
    assert MOJIBAKE_MARKER not in sent[0][1]
    reply = json.loads(out_bytes.getvalue().decode("utf-8").strip())
    assert reply["result"]["isError"] is False
