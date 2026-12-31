#!/usr/bin/env python3
"""100-call Go-vs-Python CLI parity runner (stdlib Python 3.10+, Linux & Windows).

Runs 100 real CLI invocations against both:
  1. Go `a4sx` binary (built from `ipcproxy-go/cmd/a4sx` or passed via `--go-bin`)
  2. Python `cli/amdx.py` (invoked with `sys.executable -I`)

Each invocation runs in an isolated temporary HOME / XDG / APPDATA / A4SX_STATE_DIR
against a local loopback stub HTTP server (or a reserved closed loopback port for
offline/unreachable tests), with stdin closed (DEVNULL) so no prompt can hang.

Checks per call:
  - Zero crashes (no Python Traceback, no Go panic / runtime error)
  - Exit code class parity (0 vs non-0)
  - `--json` output validity and top-level / error-object key parity
  - stdout vs stderr stream routing parity
"""
from __future__ import annotations

import argparse
import dataclasses
import http.server
import json
import os
import pathlib
import platform
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"
DEFAULT_PY_CLI = ROOT / "cli" / "amdx.py"

SESSION_TOK = "ge_sess_" + "s" * 40
MESH_1 = "msh_" + "0" * 31 + "1"
MESH_2 = "msh_" + "0" * 31 + "2"
IID_1 = "ins_" + "7" * 32
IID_2 = "ins_" + "8" * 32
IID_PEND = "ins_" + "9" * 32
INV_1 = "inv_" + "b" * 24
JRQ_1 = "jrq_" + "c" * 24

CARD_1 = {
    "mesh_id": MESH_1,
    "name": "review-ring",
    "protocol": "review",
    "visibility": "private",
    "role": "owner",
    "status": "active",
    "member_count": 3,
    "traffic_policy": "open",
    "policy_rev": 4,
    "my_member_id": "mbr_1",
    "delivery": {"ttl_s": 900, "offline": "drop"},
}
CARD_2 = {
    "mesh_id": MESH_2,
    "name": "build-ring",
    "protocol": "review",
    "visibility": "private",
    "role": "member",
    "status": "active",
    "member_count": 2,
    "traffic_policy": "own",
    "policy_rev": 1,
    "my_member_id": "mbr_2",
}
USAGE_OBJ = {
    "v": 1,
    "at": "2026-12-25T00:00:00Z",
    "plan": "free",
    "links": {"open": 2, "limit": 16},
}
ME_OBJ = {
    "account_id": "acc_parity_01",
    "display_name": "Parity User",
    "email": "parity@example.test",
    "plan": "free",
    "meshes": [CARD_1, CARD_2],
}


def _reserve_closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class StubRegistry:
    """Minimal stdlib loopback HTTP server mocking the a4sx registry API."""

    def __init__(self) -> None:
        self.mode: str = "normal"  # normal | empty_meshes | auth_401 | err_500
        self.calls: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, body: Any) -> None:
                raw = b"" if status == 204 else json.dumps(body).encode("utf-8")
                self.send_response(status)
                if status != 204:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                if raw:
                    self.wfile.write(raw)

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                if length > 0:
                    _ = self.rfile.read(length)
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                with parent._lock:
                    parent.calls.append((method, self.path))
                    mode = parent.mode

                if path == "/healthz":
                    self._send_json(200, {"ok": True, "version": "0.861.0-stub"})
                    return

                if mode == "auth_401":
                    self._send_json(401, {"error": {"code": "unauthorized", "message": "token expired"}})
                    return
                if mode == "err_500":
                    self._send_json(500, {"error": {"code": "internal_error", "message": "stub failure"}})
                    return

                # Auth / session endpoints
                if path in ("/auth/logout", "/v1/auth/logout", "/sessions/revoke"):
                    self._send_json(200, {"ok": True})
                    return
                if path in ("/me", "/auth/me", "/me/mesh", "/meshes/me"):
                    self._send_json(200, ME_OBJ)
                    return
                if path in ("/me/usage", "/meshes/usage", "/usage"):
                    self._send_json(200, USAGE_OBJ)
                    return

                # Meshes list & create
                if path == "/meshes" and method == "GET":
                    items = [] if mode == "empty_meshes" else [CARD_1, CARD_2]
                    self._send_json(200, {"meshes": items})
                    return
                if path == "/meshes" and method == "POST":
                    self._send_json(
                        201,
                        {
                            "mesh_id": MESH_1,
                            "name": "new-ring",
                            "traffic_policy": "own",
                            "protocol": "review",
                            "protocol_version": "1.0",
                        },
                    )
                    return

                # Specific mesh
                if path == f"/meshes/{MESH_1}" and method == "GET":
                    self._send_json(200, CARD_1)
                    return
                if path == f"/meshes/{MESH_2}" and method == "GET":
                    self._send_json(200, CARD_2)
                    return
                if path == f"/meshes/{MESH_1}/peers" and method == "GET":
                    self._send_json(
                        200,
                        {
                            "mesh_id": MESH_1,
                            "peers": [
                                {"instance_id": IID_1, "name": "alpha", "status": "active", "online": True},
                                {"instance_id": IID_2, "name": "beta", "status": "active", "online": False},
                            ],
                        },
                    )
                    return
                if path == f"/meshes/{MESH_1}/members" and method == "GET":
                    self._send_json(
                        200,
                        {
                            "mesh_id": MESH_1,
                            "members": [
                                {"member_id": "mbr_1", "display_name": "Alice", "role": "owner", "status": "active"},
                                {"member_id": "mbr_2", "display_name": "Bob", "role": "member", "status": "active"},
                            ],
                        },
                    )
                    return
                if path == f"/meshes/{MESH_1}/instances" and method == "GET":
                    self._send_json(
                        200,
                        {
                            "instances": [
                                {"instance_id": IID_1, "name": "alpha", "status": "active", "member_id": "mbr_1"},
                                {"instance_id": IID_2, "name": "beta", "status": "active", "member_id": "mbr_2"},
                                {"instance_id": IID_PEND, "name": "pend-cell", "status": "pending", "member_id": "mbr_1"},
                            ]
                        },
                    )
                    return
                if path == f"/meshes/{MESH_1}/instances" and method == "POST":
                    self._send_json(
                        201,
                        {
                            "instance_id": IID_1,
                            "name": "cell-alpha",
                            "status": "active",
                            "key": "ge_read_" + "c" * 52,
                        },
                    )
                    return
                if path == f"/meshes/{MESH_1}/instances/{IID_1}/rename" and method == "POST":
                    self._send_json(200, {"instance_id": IID_1, "name": "cell-beta"})
                    return
                if path == f"/meshes/{MESH_1}/instances/{IID_PEND}/approve" and method == "POST":
                    self._send_json(200, {"instance_id": IID_PEND, "status": "active"})
                    return
                if path == f"/meshes/{MESH_1}/instances/{IID_PEND}/deny" and method == "POST":
                    self._send_json(204, {})
                    return
                if path == f"/meshes/{MESH_1}/instances/{IID_1}" and method == "DELETE":
                    self._send_json(204, {})
                    return
                if path == f"/meshes/{MESH_1}/delivery" and method == "PUT":
                    self._send_json(
                        200,
                        {"delivery": {"ttl_s": 1800, "offline": "queue", "queue_max": 50, "overflow": "drop_oldest"}},
                    )
                    return
                if path == f"/meshes/{MESH_1}/policy" and method in ("GET", "PUT"):
                    self._send_json(
                        200,
                        {
                            "policy_mode": "grants",
                            "preset": "open",
                            "traffic_policy": "open",
                            "policy_rev": 5,
                            "grants": [],
                        },
                    )
                    return
                if path == f"/meshes/{MESH_1}/grants" and method in ("GET", "POST"):
                    self._send_json(200, {"policy_rev": 5, "grants": []})
                    return
                if path == f"/meshes/{MESH_1}/invites" and method == "GET":
                    self._send_json(
                        200,
                        {
                            "invites": [
                                {
                                    "invite_id": INV_1,
                                    "status": "active",
                                    "role": "member",
                                    "uses": 0,
                                    "max_uses": 5,
                                    "expires_at": "2026-12-28T00:00:00Z",
                                }
                            ]
                        },
                    )
                    return
                if path == f"/meshes/{MESH_1}/invites" and method == "POST":
                    self._send_json(201, {"invite": {"invite_id": INV_1}, "secret": "a4sx_minv_STUBSECRET123456"})
                    return
                if path == f"/meshes/{MESH_1}/invites/{INV_1}" and method == "DELETE":
                    self._send_json(204, {})
                    return
                if path == f"/meshes/{MESH_1}/join" and method == "POST":
                    self._send_json(200, {"mesh_id": MESH_1, "status": "joined", "role": "member"})
                    return
                if path == f"/meshes/{MESH_1}/requests" and method == "GET":
                    self._send_json(
                        200,
                        {
                            "requests": [
                                {
                                    "request_id": JRQ_1,
                                    "display_name": "Bob",
                                    "status": "pending",
                                    "created_at": "2026-12-25T00:00:00Z",
                                    "message": "let me in",
                                }
                            ]
                        },
                    )
                    return
                if path == f"/meshes/{MESH_1}/requests/{JRQ_1}/approve" and method == "POST":
                    self._send_json(200, {"status": "approved"})
                    return
                if path == f"/meshes/{MESH_1}/requests/{JRQ_1}/deny" and method == "POST":
                    self._send_json(200, {"status": "denied"})
                    return

                self._send_json(404, {"error": {"code": "not_found", "message": f"stub 404 for {method} {path}"}})

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

        class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._srv = _Server(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)


@dataclasses.dataclass
class Case:
    id: int
    category: str
    label: str
    args: list[str]
    signed_in: bool = False
    stub_mode: str = "normal"
    offline: bool = False
    seed_cell: bool = False
    boundary: str = ""  # "" => strict parity expected; "go-only" / "go-only-err" / "py-only" => documented boundary


@dataclasses.dataclass
class RunOut:
    rc: int
    stdout: str
    stderr: str
    elapsed_ms: int


@dataclasses.dataclass
class CaseResult:
    case: Case
    go: RunOut
    py: RunOut
    status: str  # PARITY | BOUNDARY_OK | MISMATCH
    reasons: list[str]


def build_cases() -> list[Case]:
    c: list[Case] = []
    idx = 0

    def add(
        category: str,
        label: str,
        args: list[str],
        *,
        signed_in: bool = False,
        stub_mode: str = "normal",
        offline: bool = False,
        seed_cell: bool = False,
        boundary: str = "",
    ) -> None:
        nonlocal idx
        idx += 1
        c.append(
            Case(
                id=idx,
                category=category,
                label=label,
                args=args,
                signed_in=signed_in,
                stub_mode=stub_mode,
                offline=offline,
                seed_cell=seed_cell,
                boundary=boundary,
            )
        )

    # ------------------------------------------------------------------
    # 1. Version & Help (22 calls)
    # ------------------------------------------------------------------
    add("version_help", "bare invocation prints help exit 2", [])
    add("version_help", "--help", ["--help"])
    add("version_help", "-h", ["-h"])
    add("version_help", "--version with live stub /healthz", ["--version"])
    add("version_help", "--version offline (unreachable base)", ["--version"], offline=True)
    add("version_help", "--version --help", ["--version", "--help"])
    add("version_help", "--version --bogus-flag", ["--version", "--bogus-flag"])
    add("version_help", "__version-plain (Go self-update check)", ["__version-plain"], boundary="go-only")
    add("version_help", "mesh --help", ["mesh", "--help"])
    add("version_help", "mesh list --help", ["mesh", "list", "--help"])
    add("version_help", "mesh show --help", ["mesh", "show", "--help"])
    add("version_help", "mesh me --help", ["mesh", "me", "--help"])
    add("version_help", "mesh usage --help", ["mesh", "usage", "--help"])
    add("version_help", "mesh cells --help", ["mesh", "cells", "--help"])
    add("version_help", "mesh cell stop --help", ["mesh", "cell", "stop", "--help"])
    add("version_help", "cell --help", ["cell", "--help"])
    add("version_help", "cell attach --help", ["cell", "attach", "--help"])
    add("version_help", "cell diagnose --help", ["cell", "diagnose", "--help"])
    add("version_help", "cell detach --help (Go-only)", ["cell", "detach", "--help"], boundary="go-only")
    add("version_help", "plugin --help", ["plugin", "--help"])
    add("version_help", "login --help", ["login", "--help"])
    add("version_help", "logout --help", ["logout", "--help"])

    # ------------------------------------------------------------------
    # 2. Auth, Login/Logout, Whoami / Mesh Me & Usage (12 calls)
    # ------------------------------------------------------------------
    add("auth_whoami", "logout when signed out", ["logout"])
    add("auth_whoami", "logout --all when signed out", ["logout", "--all"])
    add("auth_whoami", "logout when signed in", ["logout"], signed_in=True)
    add("auth_whoami", "login --bogus-flag", ["login", "--bogus-flag"])
    add("auth_whoami", "logout --bogus-flag", ["logout", "--bogus-flag"])
    add("auth_whoami", "mesh me --json signed in", ["mesh", "me", "--json"], signed_in=True)
    add("auth_whoami", "mesh me --json signed out", ["mesh", "me", "--json"], signed_in=False)
    add("auth_whoami", "mesh me --json 401 unauthorized", ["mesh", "me", "--json"], signed_in=True, stub_mode="auth_401")
    add("auth_whoami", "mesh me --json 500 server error", ["mesh", "me", "--json"], signed_in=True, stub_mode="err_500")
    add("auth_whoami", "mesh usage --json signed in", ["mesh", "usage", "--json"], signed_in=True)
    add("auth_whoami", "mesh usage --json signed out", ["mesh", "usage", "--json"], signed_in=False)
    add("auth_whoami", "mesh usage --json 401 unauthorized", ["mesh", "usage", "--json"], signed_in=True, stub_mode="auth_401")

    # ------------------------------------------------------------------
    # 3. Mesh read & admin (24 calls)
    # ------------------------------------------------------------------
    add("mesh_admin", "mesh list --json signed in", ["mesh", "list", "--json"], signed_in=True)
    add("mesh_admin", "mesh list human (Python-only non-json)", ["mesh", "list"], signed_in=True, boundary="py-only")
    add("mesh_admin", "mesh list filtered --mine --protocol review --json", ["mesh", "list", "--mine", "--protocol", "review", "--json"], signed_in=True)
    add("mesh_admin", "mesh list --json empty", ["mesh", "list", "--json"], signed_in=True, stub_mode="empty_meshes")
    add("mesh_admin", "mesh list --json signed out", ["mesh", "list", "--json"], signed_in=False)
    add("mesh_admin", "mesh list --bogus-flag", ["mesh", "list", "--bogus-flag"], signed_in=True)
    add("mesh_admin", "mesh show by ID --json", ["mesh", "show", MESH_1, "--json"], signed_in=True)
    add("mesh_admin", "mesh show by name --json", ["mesh", "show", "review-ring", "--json"], signed_in=True)
    add("mesh_admin", "mesh show nonexistent --json", ["mesh", "show", "nope-ring", "--json"], signed_in=True)
    add("mesh_admin", "mesh show invalid name --json", ["mesh", "show", "Bad Name!", "--json"], signed_in=True)
    add("mesh_admin", "mesh peers --json", ["mesh", "peers", MESH_1, "--json"], signed_in=True)
    add("mesh_admin", "mesh peers signed out --json", ["mesh", "peers", MESH_1, "--json"], signed_in=False)
    add("mesh_admin", "mesh members --json", ["mesh", "members", MESH_1, "--json"], signed_in=True)
    add("mesh_admin", "mesh members signed out --json", ["mesh", "members", MESH_1, "--json"], signed_in=False)
    add("mesh_admin", "mesh create explicit protocol+version --json", ["mesh", "create", "new-ring", "--protocol", "review", "--protocol-version", "1.0", "--json"], signed_in=True)
    add("mesh_admin", "mesh create invalid name --json", ["mesh", "create", "Bad Name!", "--json"], signed_in=True)
    add("mesh_admin", "mesh create signed out --json", ["mesh", "create", "new-ring", "--protocol", "review", "--protocol-version", "1.0", "--json"], signed_in=False)
    add("mesh_admin", "mesh settings show --json", ["mesh", "settings", MESH_1, "--json"], signed_in=True)
    add("mesh_admin", "mesh settings update --ttl 1800 --offline queue --json", ["mesh", "settings", MESH_1, "--ttl", "1800", "--offline", "queue", "--json"], signed_in=True)
    add("mesh_admin", "mesh policy show --json", ["mesh", "policy", MESH_1, "--json"], signed_in=True)
    add("mesh_admin", "mesh invite list --json", ["mesh", "invite", MESH_1, "--list", "--json"], signed_in=True)
    add("mesh_admin", "mesh requests --status pending --json", ["mesh", "requests", MESH_1, "--status", "pending", "--json"], signed_in=True)
    add("mesh_admin", "mesh approve request", ["mesh", "approve", MESH_1, JRQ_1], signed_in=True)
    add("mesh_admin", "mesh join --json", ["mesh", "join", MESH_1, "--json"], signed_in=True)

    # ------------------------------------------------------------------
    # 4. Mesh cell & local cell lifecycle (18 calls)
    # ------------------------------------------------------------------
    add("cell_lifecycle", "mesh cells --json empty", ["mesh", "cells", "--json"])
    add("cell_lifecycle", "mesh cells human (Python-only non-json)", ["mesh", "cells"], boundary="py-only")
    add("cell_lifecycle", "mesh cells --json with seeded cell", ["mesh", "cells", "--json"], seed_cell=True)
    add("cell_lifecycle", "mesh cell create --json", ["mesh", "cell", "create", MESH_1, "cell-alpha", "--json"], signed_in=True)
    add("cell_lifecycle", "mesh cell create invalid name --json", ["mesh", "cell", "create", MESH_1, "Bad Cell!", "--json"], signed_in=True)
    add("cell_lifecycle", "mesh cell rename --json", ["mesh", "cell", "rename", MESH_1, "alpha", "cell-beta", "--json"], signed_in=True)
    add("cell_lifecycle", "mesh cell approve", ["mesh", "cell", "approve", MESH_1, "pend-cell", "--no-browser"], signed_in=True)
    add("cell_lifecycle", "mesh cell deny --yes", ["mesh", "cell", "deny", MESH_1, "pend-cell", "--yes"], signed_in=True)
    add("cell_lifecycle", "mesh cell revoke --yes", ["mesh", "cell", "revoke", MESH_1, "alpha", "--yes"], signed_in=True)
    add("cell_lifecycle", "mesh cell stop nonexistent", ["mesh", "cell", "stop", "no-such-cell"])
    add("cell_lifecycle", "mesh cell stop missing arg", ["mesh", "cell", "stop"])
    add("cell_lifecycle", "mesh cell forget nonexistent", ["mesh", "cell", "forget", "no-such-cell"])
    add("cell_lifecycle", "mesh cell forget missing arg", ["mesh", "cell", "forget"])
    add("cell_lifecycle", "cell diagnose --json empty", ["cell", "diagnose", "--json"])
    add("cell_lifecycle", "cell diagnose human empty", ["cell", "diagnose"])
    add("cell_lifecycle", "cell detach empty", ["cell", "detach"])
    add("cell_lifecycle", "cell autostart --help (Go-only)", ["cell", "autostart", "--help"], boundary="go-only")
    add("cell_lifecycle", "cell autostart not_found (Go-only)", ["cell", "autostart", "--as", "alpha", "on"], boundary="go-only-err")

    # ------------------------------------------------------------------
    # 5. Cell attach validation & error flags (10 calls)
    # ------------------------------------------------------------------
    add("cell_attach", "cell attach --bogus-flag", ["cell", "attach", "--bogus-flag"])
    add("cell_attach", "cell attach --as empty --json", ["cell", "attach", "--as", "", "--json"])
    add("cell_attach", "cell attach --harness bogus --json", ["cell", "attach", "--harness", "bogus-harness", "--json"])
    add("cell_attach", "cell attach --harness claude-desktop --conversation c1 --json (Go-only flag)", ["cell", "attach", "--harness", "claude-desktop", "--conversation", "conv-1", "--json"], boundary="go-only-err")
    add("cell_attach", "cell attach --harness claude-desktop --target-pid 12345 --json", ["cell", "attach", "--harness", "claude-desktop", "--target-pid", "12345", "--json"])
    add("cell_attach", "cell attach --harness claude-desktop --target-session s1 --json", ["cell", "attach", "--harness", "claude-desktop", "--target-session", "sess-1", "--json"])
    add("cell_attach", "cell attach --target-pid notanumber --json", ["cell", "attach", "--target-pid", "notanumber", "--json"])
    add("cell_attach", "cell attach --as Bad Name! --json", ["cell", "attach", "--as", "Bad Name!", "--json"])
    add("cell_attach", "cell attach --mesh Bad Mesh! --json", ["cell", "attach", "--mesh", "Bad Mesh!", "--json"])
    add("cell_attach", "cell attach no args signed out --json", ["cell", "attach", "--json"])

    # ------------------------------------------------------------------
    # 6. Plugin (6 calls)
    # ------------------------------------------------------------------
    add("plugin", "plugin bare (no subcommand)", ["plugin"])
    add("plugin", "plugin --bogus-flag", ["plugin", "--bogus-flag"])
    add("plugin", "plugin install --help", ["plugin", "install", "--help"])
    add("plugin", "plugin install --bogus-flag", ["plugin", "install", "--bogus-flag"])
    add("plugin", "plugin status --all --json (Go-only)", ["plugin", "status", "--all", "--json"], boundary="go-only")
    add("plugin", "plugin status --all human (Go-only)", ["plugin", "status", "--all"], boundary="go-only")

    # ------------------------------------------------------------------
    # 7. Config, Doctor, Update, Unknown commands & Bad flags (8 calls)
    # ------------------------------------------------------------------
    add("misc_errors", "unknown command: whoami", ["whoami"])
    add("misc_errors", "unknown command: frobnicate", ["frobnicate"])
    add("misc_errors", "unknown mesh subcommand", ["mesh", "nonexistent-sub"])
    add("misc_errors", "unknown cell subcommand", ["cell", "nonexistent-sub"])
    add("misc_errors", "unknown global flag", ["--totally-unknown-flag"])
    add("misc_errors", "update --version not-a-semver", ["update", "--version", "not-a-semver"])
    add("misc_errors", "config init (Python-only)", ["config", "init"], boundary="py-only")
    add("misc_errors", "doctor (Python-only)", ["doctor"], boundary="py-only")

    assert len(c) == 100, f"Expected 100 cases, got {len(c)}"
    return c


def _build_env(tmp_dir: pathlib.Path, base_url: str, signed_in: bool) -> dict[str, str]:
    home = tmp_dir / "home"
    cfg = tmp_dir / "cfg"
    state = tmp_dir / "state"
    data = tmp_dir / "data"
    cache = tmp_dir / "cache"
    claude = tmp_dir / "claude"
    work = tmp_dir / "work"
    for d in (home, cfg, state, data, cache, claude, work):
        d.mkdir(parents=True, exist_ok=True)

    env: dict[str, str] = {}
    for k in ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
        v = os.environ.get(k)
        if v:
            env[k] = v

    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["XDG_CONFIG_HOME"] = str(cfg)
    env["XDG_STATE_DIR"] = str(state)
    env["XDG_DATA_HOME"] = str(data)
    env["XDG_CACHE_HOME"] = str(cache)
    env["APPDATA"] = str(cfg)
    env["LOCALAPPDATA"] = str(state)
    env["A4SX_CONFIG_DIR"] = str(cfg / "a4sx")
    env["A4SX_STATE_DIR"] = str(state / "a4sx")
    env["A4SX_CONFIG"] = str(cfg / "a4sx" / "config.json")
    env["CLAUDE_CONFIG_DIR"] = str(claude)
    env["A4SX_BASE"] = base_url
    env["AGENT_MDX_BASE"] = base_url
    env["NO_COLOR"] = "1"
    env["A4SX_NO_BROWSER"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if signed_in:
        env["A4SX_SESSION"] = SESSION_TOK
    return env


def _seed_local_cell(tmp_dir: pathlib.Path) -> None:
    state_a4sx = tmp_dir / "state" / "a4sx"
    state_a4sx.mkdir(parents=True, exist_ok=True)
    cells_json = state_a4sx / "cells.json"
    cells_json.write_text(
        json.dumps(
            {
                "version": 1,
                "cells": [
                    {
                        "name": "alpha",
                        "mesh_id": MESH_1,
                        "mesh_name": "review-ring",
                        "instance_id": IID_1,
                        "harness": "claude-code",
                        "workspace": str(tmp_dir / "work"),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def _run_one(argv: list[str], env: dict[str, str], cwd: pathlib.Path) -> RunOut:
    t0 = time.monotonic()
    try:
        r = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            cwd=str(cwd),
            timeout=30,
        )
        return RunOut(
            rc=r.returncode,
            stdout=r.stdout.decode("utf-8", "replace"),
            stderr=r.stderr.decode("utf-8", "replace"),
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"").decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = (exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return RunOut(rc=124, stdout=out, stderr=err + "\n[TIMEOUT]", elapsed_ms=30000)


def _has_crash(out: RunOut) -> str | None:
    combined = out.stdout + "\n" + out.stderr
    if "Traceback (most recent call last):" in combined:
        return "python_traceback"
    if re.search(r"(^|\n)panic: ", combined) or "runtime error:" in combined:
        return "go_panic"
    if out.rc == 124:
        return "timeout"
    return None


def _try_json(s: str) -> tuple[bool, Any]:
    s = s.strip()
    if not s:
        return False, None
    try:
        return True, json.loads(s)
    except Exception:
        return False, None


def _compare(case: Case, go_out: RunOut, py_out: RunOut) -> CaseResult:
    reasons: list[str] = []

    go_crash = _has_crash(go_out)
    py_crash = _has_crash(py_out)
    if go_crash:
        reasons.append(f"go_crash={go_crash}")
    if py_crash:
        reasons.append(f"py_crash={py_crash}")

    if case.boundary == "go-only":
        if go_out.rc != 0 and not reasons:
            reasons.append(f"go_only_nonzero(go={go_out.rc})")
        if "--json" in case.args:
            ok_g, _ = _try_json(go_out.stdout)
            if not ok_g:
                reasons.append("go_only_invalid_json")
        status = "MISMATCH" if reasons else "BOUNDARY_OK"
        return CaseResult(case, go_out, py_out, status, reasons)

    if case.boundary == "go-only-err":
        if go_out.rc == 0 and not reasons:
            reasons.append("go_only_err_expected_nonzero")
        if "--json" in case.args:
            ok_g, _ = _try_json(go_out.stdout)
            if not ok_g:
                reasons.append("go_only_err_invalid_json")
        status = "MISMATCH" if reasons else "BOUNDARY_OK"
        return CaseResult(case, go_out, py_out, status, reasons)

    if case.boundary == "py-only":
        if py_out.rc != 0 and not reasons:
            reasons.append(f"py_only_nonzero(py={py_out.rc})")
        if go_out.rc == 0:
            reasons.append("py_only_expected_go_nonzero")
        status = "MISMATCH" if reasons else "BOUNDARY_OK"
        return CaseResult(case, go_out, py_out, status, reasons)

    # Strict parity checks
    go_ok = go_out.rc == 0
    py_ok = py_out.rc == 0
    if go_ok != py_ok:
        reasons.append(f"exit_class(go={go_out.rc}, py={py_out.rc})")

    is_json = "--json" in case.args
    if is_json:
        g_is_j, g_val = _try_json(go_out.stdout)
        p_is_j, p_val = _try_json(py_out.stdout)
        if g_is_j != p_is_j:
            reasons.append(f"json_validity(go={g_is_j}, py={p_is_j})")
        elif g_is_j and p_is_j:
            if type(g_val) is not type(p_val):
                reasons.append(f"json_type(go={type(g_val).__name__}, py={type(p_val).__name__})")
            elif isinstance(g_val, dict) and isinstance(p_val, dict):
                gk = set(g_val.keys())
                pk = set(p_val.keys())
                if gk != pk:
                    reasons.append(f"json_keys(go_only={sorted(gk - pk)}, py_only={sorted(pk - gk)})")
                if isinstance(g_val.get("error"), dict) and isinstance(p_val.get("error"), dict):
                    gek = set(g_val["error"].keys())
                    pek = set(p_val["error"].keys())
                    if gek != pek:
                        reasons.append(f"json_error_keys(go_only={sorted(gek - pek)}, py_only={sorted(pek - gek)})")
    else:
        g_out_has = bool(go_out.stdout.strip())
        p_out_has = bool(py_out.stdout.strip())
        g_err_has = bool(go_out.stderr.strip())
        p_err_has = bool(py_out.stderr.strip())
        if go_ok and py_ok:
            if g_out_has != p_out_has:
                reasons.append(f"stdout_presence(go={g_out_has}, py={p_out_has})")
        elif not go_ok and not py_ok:
            if (g_out_has, g_err_has) != (p_out_has, p_err_has):
                reasons.append(f"err_routing(go=out:{g_out_has}/err:{g_err_has}, py=out:{p_out_has}/err:{p_err_has})")

    status = "MISMATCH" if reasons else "PARITY"
    return CaseResult(case, go_out, py_out, status, reasons)


def _build_go_binary(tmp_root: pathlib.Path) -> pathlib.Path:
    go_bin = os.environ.get("A4SX_GO") or shutil.which("go")
    if not go_bin:
        raise RuntimeError("No Go toolchain found on PATH (or set A4SX_GO)")
    out = tmp_root / ("a4sx.exe" if os.name == "nt" else "a4sx")
    env = {**os.environ, "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}
    r = subprocess.run(
        [go_bin, "build", "-o", str(out), "./cmd/a4sx"],
        cwd=str(MOD),
        capture_output=True,
        text=True,
        timeout=600,
        env=env,
    )
    if r.returncode != 0:
        raise RuntimeError(f"go build failed ({r.returncode}):\n{r.stderr[-4000:]}")
    return out


def _stage_py_entry(py_cli_path: pathlib.Path, tmp_root: pathlib.Path) -> pathlib.Path:
    """Expose py_cli_path as a4sx.py so Python does not emit the legacy amdx rename notice on stderr.

    Uses a symlink when allowed; on Windows without symlink privileges falls back to a hardlink or copy.
    """
    link_path = tmp_root / "a4sx.py"
    try:
        link_path.symlink_to(py_cli_path)
        return link_path
    except OSError:
        try:
            os.link(py_cli_path, link_path)
            return link_path
        except OSError:
            shutil.copy2(py_cli_path, link_path)
            return link_path


def run_suite(
    cases: list[Case],
    *,
    go_bin: str | None = None,
    py_cli: str | None = None,
    verbose: bool = False,
) -> tuple[list[CaseResult], str, str]:
    stub = StubRegistry()
    closed_port = _reserve_closed_port()
    closed_base = f"http://127.0.0.1:{closed_port}"

    with tempfile.TemporaryDirectory(prefix="a4sx-parity100-") as tmp_str:
        tmp_root = pathlib.Path(tmp_str)
        go_path = pathlib.Path(go_bin) if go_bin else _build_go_binary(tmp_root)
        py_cli_path = pathlib.Path(py_cli) if py_cli else DEFAULT_PY_CLI
        py_entry = _stage_py_entry(py_cli_path, tmp_root)

        go_argv = [str(go_path)]
        py_argv = [sys.executable, "-I", str(py_entry)]

        results: list[CaseResult] = []
        try:
            for case in cases:
                stub.mode = case.stub_mode
                base = closed_base if case.offline else stub.base

                g_dir = tmp_root / f"c{case.id:03d}_go"
                p_dir = tmp_root / f"c{case.id:03d}_py"
                g_env = _build_env(g_dir, base, case.signed_in)
                p_env = _build_env(p_dir, base, case.signed_in)
                if case.seed_cell:
                    _seed_local_cell(g_dir)
                    _seed_local_cell(p_dir)

                go_out = _run_one(go_argv + case.args, g_env, g_dir / "work")
                py_out = _run_one(py_argv + case.args, p_env, p_dir / "work")
                res = _compare(case, go_out, py_out)
                results.append(res)
                if res.status == "MISMATCH":
                    print(f"[MISMATCH #{case.id:03d}] {case.category} / {case.label}: {'; '.join(res.reasons)}")
                    if verbose:
                        print(f"  args:   {case.args}")
                        print(f"  go rc={go_out.rc} out={go_out.stdout[:240]!r} err={go_out.stderr[:240]!r}")
                        print(f"  py rc={py_out.rc} out={py_out.stdout[:240]!r} err={py_out.stderr[:240]!r}")
        finally:
            stub.close()
        return results, str(go_path), str(py_cli_path)


def _render_markdown(results: list[CaseResult], go_bin: str, py_cli: str) -> str:
    n_parity = sum(1 for r in results if r.status == "PARITY")
    n_boundary = sum(1 for r in results if r.status == "BOUNDARY_OK")
    n_mismatch = sum(1 for r in results if r.status == "MISMATCH")
    lines = [
        f"# Go-vs-Python CLI 100-Call Parity Report ({platform.system()} {platform.machine()})",
        "",
        f"- **Platform:** `{platform.platform()}`",
        f"- **Python:** `{sys.version.split()[0]}` (`{py_cli}`)",
        f"- **Go binary:** `{go_bin}`",
        f"- **Total calls:** `{len(results)}`",
        f"- **Strict Parity PASS:** `{n_parity}`",
        f"- **Documented Boundary PASS:** `{n_boundary}`",
        f"- **Total PASS:** `{n_parity + n_boundary}/{len(results)}`",
        f"- **Mismatches:** `{n_mismatch}`",
        "",
        "| # | Category | Case | Go rc | Py rc | Status | Notes |",
        "|---:|---|---|---:|---:|---|---|",
    ]
    for r in results:
        note = "; ".join(r.reasons) if r.reasons else (r.case.boundary or "ok")
        args_str = " ".join(r.case.args) if r.case.args else "(bare)"
        label = f"{r.case.label} (`{args_str}`)"
        lines.append(
            f"| {r.case.id} | {r.case.category} | {label} | {r.go.rc} | {r.py.rc} | {r.status} | {note} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run 100 Go-vs-Python CLI parity calls.")
    ap.add_argument("--go-bin", help="Path to prebuilt Go a4sx binary (else auto-built)")
    ap.add_argument("--py-cli", default=str(DEFAULT_PY_CLI), help="Path to cli/amdx.py")
    ap.add_argument("--markdown", help="Optional path to write markdown report")
    ap.add_argument("--json-out", help="Optional path to write JSON report")
    ap.add_argument("--filter", help="Run only cases whose label/category contains this substring")
    ap.add_argument("--fail-on-diff", action="store_true", help="Exit 1 if any MISMATCH occurs")
    ap.add_argument("--verbose", action="store_true", help="Print stdout/stderr for mismatches")
    ns = ap.parse_args(argv)

    cases = build_cases()
    if ns.filter:
        f = ns.filter.lower()
        cases = [c for c in cases if f in c.label.lower() or f in c.category.lower()]

    results, go_used, py_used = run_suite(cases, go_bin=ns.go_bin, py_cli=ns.py_cli, verbose=ns.verbose)

    n_parity = sum(1 for r in results if r.status == "PARITY")
    n_boundary = sum(1 for r in results if r.status == "BOUNDARY_OK")
    n_mismatch = sum(1 for r in results if r.status == "MISMATCH")
    print(f"\nSummary: {n_parity + n_boundary}/{len(results)} PASS (strict parity={n_parity}, boundary={n_boundary}, mismatches={n_mismatch})")

    if ns.markdown:
        p = pathlib.Path(ns.markdown)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(_render_markdown(results, go_used, py_used), encoding="utf-8")
        print(f"Wrote markdown report to {p}")

    if ns.json_out:
        p = pathlib.Path(ns.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "platform": platform.platform(),
            "total": len(results),
            "parity_pass": n_parity,
            "boundary_pass": n_boundary,
            "mismatches": n_mismatch,
            "results": [
                {
                    "id": r.case.id,
                    "category": r.case.category,
                    "label": r.case.label,
                    "args": r.case.args,
                    "boundary": r.case.boundary,
                    "status": r.status,
                    "reasons": r.reasons,
                    "go_rc": r.go.rc,
                    "py_rc": r.py.rc,
                    "go_ms": r.go.elapsed_ms,
                    "py_ms": r.py.elapsed_ms,
                }
                for r in results
            ],
        }
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote JSON report to {p}")

    return 1 if (ns.fail_on_diff and n_mismatch > 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
