#!/usr/bin/env python3
"""One-command launcher: program + stand-in model server + local a4sx cell/relay.

Runs REAL Claude Code, Codex, OpenCode, or Grok Build in an isolated throwaway
home directory, pointed strictly at the local 127.0.0.1 stand-in model server
using each program's official documented environment variables and config files.
No modified binaries, no hooks into real user homes, no external dependencies.

Cross-platform (Linux and Windows, Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Allow running either as `python -m tools.fake_model_server.run_with_cell`
# or directly as `python tools/fake_model_server/run_with_cell.py`.
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

try:
    from .server import FakeModelServer, start_server  # type: ignore[no-redef]
except ImportError:
    from server import FakeModelServer, start_server  # type: ignore[no-redef]


MAX_BODY_BYTES = 16 * 1024 * 1024
SUPPORTED_PROGRAMS = ("claude-code", "codex", "opencode", "grok")

DEFAULT_BINARIES: dict[str, str] = {
    "claude-code": "claude",
    "codex": "codex",
    "opencode": "opencode",
    "grok": "grok",
}


# ---------------------------------------------------------------------------
# Lightweight built-in local mock a4sx cell / relay (loopback 127.0.0.1 only)
# ---------------------------------------------------------------------------

class MockCellRelay(http.server.ThreadingHTTPServer):
    """Minimal loopback HTTP mock cell/relay for offline stand-in runs."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int = 0, cell_name: str = "standin-cell", mesh_name: str = "standin-mesh") -> None:
        self.cell_name = cell_name
        self.mesh_name = mesh_name
        self._lock = threading.Lock()
        self.peers: list[str] = ["peer-alpha", "peer-beta"]
        self.inbox: list[dict[str, Any]] = []
        self.outbox: list[dict[str, Any]] = []
        super().__init__(("127.0.0.1", port), _MockCellRelayHandler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


class _MockCellRelayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def _read_json(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or raw_len == "":
            length = 0
        else:
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length header"})
                return None
            if length < 0:
                self._send_json(400, {"error": "Negative Content-Length header"})
                return None
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"error": f"Request body exceeds {MAX_BODY_BYTES} bytes"})
                return None
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def do_GET(self) -> None:
        srv: MockCellRelay = self.server  # type: ignore[assignment]
        path = urlparse(self.path).path.rstrip("/") or "/"
        with srv._lock:
            if path in ("/", "/health", "/status"):
                self._send_json(200, {
                    "ok": True,
                    "cell": srv.cell_name,
                    "mesh": srv.mesh_name,
                    "peers": list(srv.peers),
                    "inbox_count": len(srv.inbox),
                    "outbox_count": len(srv.outbox),
                })
                return
            if path == "/peers":
                self._send_json(200, {"peers": list(srv.peers)})
                return
            if path == "/inbox":
                self._send_json(200, {"messages": list(srv.inbox)})
                return
            if path == "/outbox":
                self._send_json(200, {"messages": list(srv.outbox)})
                return
        self._send_json(404, {"error": f"Unknown path: {path}"})

    def do_POST(self) -> None:
        srv: MockCellRelay = self.server  # type: ignore[assignment]
        path = urlparse(self.path).path.rstrip("/")
        body = self._read_json()
        if body is None:
            return
        with srv._lock:
            if path == "/inbox":
                msg = {
                    "msg_id": body.get("msg_id") or f"m_{len(srv.inbox) + 1}",
                    "from": str(body.get("from") or "peer-alpha"),
                    "text": str(body.get("text") or ""),
                    "ts": int(time.time()),
                }
                srv.inbox.append(msg)
                self._send_json(200, {"ok": True, "message": msg})
                return
            if path == "/send":
                msg = {
                    "msg_id": f"out_{len(srv.outbox) + 1}",
                    "from": srv.cell_name,
                    "to": str(body.get("to") or ""),
                    "text": str(body.get("text") or ""),
                    "ts": int(time.time()),
                }
                srv.outbox.append(msg)
                self._send_json(200, {"ok": True, "sent": msg})
                return
        self._send_json(404, {"error": f"Unknown path: {path}"})


def start_mock_cell_relay(
    port: int = 0,
    cell_name: str = "standin-cell",
    mesh_name: str = "standin-mesh",
) -> tuple[MockCellRelay, threading.Thread]:
    srv = MockCellRelay(port=port, cell_name=cell_name, mesh_name=mesh_name)
    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    th.start()
    return srv, th


# ---------------------------------------------------------------------------
# Isolated throwaway home + official per-program configuration
# ---------------------------------------------------------------------------

@dataclass
class LaunchPlan:
    program: str
    throwaway_home: Path
    model_server_url: str
    cell_relay_url: str
    config_files: list[str]
    env_overrides: dict[str, str]
    command: list[str]
    binary_path: str | None
    stdin_devnull: bool = False


def _toml_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _is_within_dir(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _is_windows() -> bool:
    return os.name == "nt"


def _default_throwaway_home(program: str) -> tuple[Path, Path | None]:
    """Create a throwaway home dir; on Windows keep Codex out of %TEMP% when possible."""
    if _is_windows() and program == "codex":
        localappdata = os.environ.get("LOCALAPPDATA")
        temp_root = Path(tempfile.gettempdir())
        if localappdata:
            candidate_base = Path(localappdata) / "a4sx-b1-homes"
            if not _is_within_dir(candidate_base, temp_root):
                existed = candidate_base.exists()
                try:
                    candidate_base.mkdir(parents=True, exist_ok=True)
                    created = Path(
                        tempfile.mkdtemp(prefix=f"a4sx-b1-{program}-", dir=str(candidate_base))
                    )
                    return created, None if existed else candidate_base
                except OSError:
                    pass
    return Path(tempfile.mkdtemp(prefix=f"a4sx-b1-{program}-")), None


def should_use_devnull_stdin(program: str, command: list[str]) -> bool:
    """Return True when the spawned CLI would block waiting on an open non-TTY stdin."""
    if program != "codex":
        return False
    return len(command) > 1 and command[1] == "exec" and "-" not in command[2:]


def _write_json(path: Path, data: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(path)


def _write_text(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def prepare_isolated_environment(
    program: str,
    throwaway_home: Path,
    model_server_url: str,
    cell_relay_url: str,
    cell_name: str = "standin-cell",
    mesh_name: str = "standin-mesh",
    program_bin: str | None = None,
    a4sx_bin: str | None = None,
    prompt: str | None = None,
    extra_args: list[str] | None = None,
) -> LaunchPlan:
    """Create official config files & env vars in throwaway_home for `program`."""
    if program not in SUPPORTED_PROGRAMS:
        raise ValueError(f"Unsupported program {program!r}; choose from {', '.join(SUPPORTED_PROGRAMS)}")

    throwaway_home = throwaway_home.resolve()
    real_home = Path.home().resolve()
    if throwaway_home == real_home or throwaway_home == throwaway_home.parent:
        raise ValueError(f"Refusing to use real user home or filesystem root as throwaway_home: {throwaway_home}")
    throwaway_home.mkdir(parents=True, exist_ok=True)

    xdg_config = throwaway_home / ".config"
    xdg_data = throwaway_home / ".local" / "share"
    xdg_cache = throwaway_home / ".cache"
    a4sx_state = throwaway_home / ".a4sx"
    for d in (xdg_config, xdg_data, xdg_cache, a4sx_state):
        d.mkdir(parents=True, exist_ok=True)

    config_files: list[str] = []

    # Write throwaway cell metadata (never touches real user ~/.agent-mdx).
    config_files.append(
        _write_json(
            a4sx_state / "standin-cell.json",
            {
                "cell": cell_name,
                "mesh": mesh_name,
                "relay_url": cell_relay_url,
                "model_server_url": model_server_url,
            },
        )
    )

    env_overrides: dict[str, str] = {
        "HOME": str(throwaway_home),
        "USERPROFILE": str(throwaway_home),
        "XDG_CONFIG_HOME": str(xdg_config),
        "XDG_DATA_HOME": str(xdg_data),
        "XDG_CACHE_HOME": str(xdg_cache),
        "A4SX_STATE_DIR": str(a4sx_state),
        "A4SX_HOME": str(a4sx_state),
        "A4SX_CELL_NAME": cell_name,
        "A4SX_MESH_NAME": mesh_name,
        "A4SX_MOCK_CELL_URL": cell_relay_url,
    }

    if os.name == "nt":
        appdata = throwaway_home / "AppData" / "Roaming"
        localappdata = throwaway_home / "AppData" / "Local"
        appdata.mkdir(parents=True, exist_ok=True)
        localappdata.mkdir(parents=True, exist_ok=True)
        env_overrides["APPDATA"] = str(appdata)
        env_overrides["LOCALAPPDATA"] = str(localappdata)

    # Optional MCP server entry if a real a4sx binary was provided.
    mcp_servers: dict[str, Any] = {}
    if a4sx_bin:
        mcp_servers["a4sx-mesh"] = {
            "command": a4sx_bin,
            "args": ["cc-plugin", "mcp"],
            "env": {"A4SX_STATE_DIR": str(a4sx_state)},
        }

    default_bin = DEFAULT_BINARIES[program]
    resolved_bin = program_bin or shutil.which(default_bin)
    cmd_exe = resolved_bin or default_bin
    command: list[str] = [cmd_exe]

    if program == "claude-code":
        # Official Anthropic base URL + dummy key + disable non-essential telemetry.
        # Set CLAUDE_CONFIG_DIR explicitly (especially important on Windows) and
        # ENABLE_TOOL_SEARCH=false so Claude Code 2.1.358+ declares MCP tools directly.
        claude_config_dir = throwaway_home / ".claude"
        claude_config_dir.mkdir(parents=True, exist_ok=True)
        env_overrides["CLAUDE_CONFIG_DIR"] = str(claude_config_dir)
        env_overrides["ANTHROPIC_BASE_URL"] = model_server_url
        env_overrides["ANTHROPIC_API_KEY"] = "sk-ant-fake-local-standin"
        env_overrides["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        env_overrides["ENABLE_TOOL_SEARCH"] = "false"

        config_files.append(
            _write_json(
                claude_config_dir / "settings.json",
                {
                    "env": {
                        "ANTHROPIC_BASE_URL": model_server_url,
                        "ANTHROPIC_API_KEY": "sk-ant-fake-local-standin",
                        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                        "ENABLE_TOOL_SEARCH": "false",
                    }
                },
            )
        )
        claude_json: dict[str, Any] = {"hasCompletedOnboarding": True}
        if mcp_servers:
            claude_json["mcpServers"] = mcp_servers
        # Claude Code reads .claude.json from CLAUDE_CONFIG_DIR when that env var is set.
        config_files.append(_write_json(claude_config_dir / ".claude.json", claude_json))

        if prompt:
            command.extend(["-p", prompt])

    elif program == "codex":
        # Official OpenAI base URL + CODEX_HOME + config.toml model_provider.
        codex_home = throwaway_home / ".codex"
        codex_home.mkdir(parents=True, exist_ok=True)
        openai_base = f"{model_server_url}/v1"

        env_overrides["OPENAI_BASE_URL"] = openai_base
        env_overrides["OPENAI_API_KEY"] = "sk-fake-local-standin"
        env_overrides["CODEX_HOME"] = str(codex_home)

        toml_lines = [
            'model = "gpt-5-codex"',
            'model_provider = "local_standin"',
            "",
            "[model_providers.local_standin]",
            'name = "Local Stand-in"',
            f"base_url = {json.dumps(openai_base)}",
            'env_key = "OPENAI_API_KEY"',
            'wire_api = "responses"',
            "",
        ]
        if a4sx_bin:
            escaped_bin = _toml_escape(a4sx_bin)
            toml_lines.extend([
                "[mcp_servers.a4sx_mesh]",
                f'command = "{escaped_bin}"',
                'args = ["cc-plugin", "mcp"]',
                "",
            ])
        config_files.append(_write_text(codex_home / "config.toml", "\n".join(toml_lines)))

        if prompt:
            command.extend(["exec", "--skip-git-repo-check", prompt])

    elif program == "opencode":
        # Official opencode.json custom provider baseURL + OPENCODE_CONFIG.
        openai_base = f"{model_server_url}/v1"
        opencode_cfg_path = xdg_config / "opencode" / "opencode.json"

        env_overrides["OPENAI_BASE_URL"] = openai_base
        env_overrides["OPENAI_API_KEY"] = "sk-fake-local-standin"
        env_overrides["OPENCODE_CONFIG"] = str(opencode_cfg_path)

        opencode_cfg: dict[str, Any] = {
            "$schema": "https://opencode.ai/config.json",
            "provider": {
                "local_standin": {
                    "npm": "@ai-sdk/openai-compatible",
                    "name": "Local Stand-in",
                    "options": {
                        "baseURL": openai_base,
                        "apiKey": "sk-fake-local-standin",
                    },
                    "models": {
                        "fake-model": {
                            "name": "Fake Stand-in Model",
                        }
                    },
                }
            },
            "model": "local_standin/fake-model",
        }
        if a4sx_bin:
            opencode_cfg["mcp"] = {
                "a4sx-mesh": {
                    "type": "local",
                    "command": [a4sx_bin, "cc-plugin", "mcp"],
                    "enabled": True,
                }
            }
        config_files.append(_write_json(opencode_cfg_path, opencode_cfg))

        if prompt:
            command.extend(["run", prompt])

    elif program == "grok":
        # Grok Build 1.0.104 ignores XAI_BASE_URL, GROK_BASE_URL, and user-settings.json,
        # and setting XAI_API_KEY triggers a failing first-party API key probe.
        # Configure a custom [model.<id>] table in $GROK_HOME/config.toml instead.
        grok_home = throwaway_home / ".grok"
        grok_home.mkdir(parents=True, exist_ok=True)
        xai_base = f"{model_server_url}/xai/v1"
        env_overrides["GROK_HOME"] = str(grok_home)

        toml_lines = [
            "[cli]",
            "auto_update = false",
            "",
            "[features]",
            "telemetry = false",
            "",
            "[telemetry]",
            "trace_upload = false",
            "",
            "[diagnostics]",
            "error_reporting = false",
            "",
            "[models]",
            'default = "fake-model"',
            "",
            "[model.fake-model]",
            'model = "fake-model"',
            f'base_url = "{xai_base}"',
            'api_key = "xai-fake-local-standin"',
            'api_backend = "chat_completions"',
            "context_window = 128000",
            "",
        ]
        if a4sx_bin:
            escaped_bin = _toml_escape(a4sx_bin)
            toml_lines.extend([
                "[mcp_servers.a4sx_mesh]",
                f'command = "{escaped_bin}"',
                'args = ["mcp-plugin", "mcp", "--harness", "grok"]',
                "enabled = true",
                "startup_timeout_sec = 15",
                "tool_timeout_sec = 15",
                "",
            ])
        config_files.append(_write_text(grok_home / "config.toml", "\n".join(toml_lines)))

        if prompt:
            command.extend(["-m", "fake-model", "-p", prompt])

    if extra_args:
        command.extend(extra_args)

    return LaunchPlan(
        program=program,
        throwaway_home=throwaway_home,
        model_server_url=model_server_url,
        cell_relay_url=cell_relay_url,
        config_files=config_files,
        env_overrides=env_overrides,
        command=command,
        binary_path=resolved_bin,
        stdin_devnull=should_use_devnull_stdin(program, command),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Start program + local stand-in model server + local a4sx cell/relay in a throwaway home."
    )
    parser.add_argument("--program", required=True, choices=SUPPORTED_PROGRAMS, help="Target CLI program to launch.")
    parser.add_argument("--port", type=int, default=0, help="Stand-in model server port (default: 0 ephemeral).")
    parser.add_argument("--cell-port", type=int, default=0, help="Local mock cell relay port (default: 0 ephemeral).")
    parser.add_argument("--cell-name", type=str, default="standin-cell", help="Local cell name.")
    parser.add_argument("--mesh-name", type=str, default="standin-mesh", help="Local mesh name.")
    parser.add_argument("--script", type=str, default=None, help="Optional JSON script for fake_model_server.")
    parser.add_argument("--default-text", type=str, default="Done.", help="Fallback assistant text.")
    parser.add_argument("--home-dir", type=str, default=None, help="Explicit throwaway home dir (default: temp dir).")
    parser.add_argument("--keep-home", action="store_true", help="Do not delete throwaway home on exit.")
    parser.add_argument("--program-bin", type=str, default=None, help="Explicit path to program binary.")
    parser.add_argument("--a4sx-bin", type=str, default=None, help="Optional path to real a4sx binary for MCP config.")
    parser.add_argument("--prompt", type=str, default=None, help="Optional one-shot prompt to pass to the program.")
    parser.add_argument("--dry-run", action="store_true", help="Start servers, write throwaway config, print JSON plan, and exit.")
    parser.add_argument("--verbose", action="store_true", help="Log model server HTTP requests to stderr.")
    parser.add_argument("extra_args", nargs="*", help="Extra arguments forwarded to the program.")
    args = parser.parse_args(argv)

    script_data = None
    if args.script:
        script_data = json.loads(Path(args.script).read_text(encoding="utf-8"))

    owned_temp = args.home_dir is None
    owned_parent: Path | None = None
    if args.home_dir:
        throwaway_home = Path(args.home_dir)
    else:
        throwaway_home, owned_parent = _default_throwaway_home(args.program)

    if args.program == "codex" and os.name == "nt" and _is_within_dir(throwaway_home, Path(tempfile.gettempdir())):
        sys.stderr.write(
            "WARNING: Codex helper-binary aliases cannot be created when CODEX_HOME is under %TEMP%. "
            "Pass --home-dir <dir-outside-temp> to avoid this warning.\n"
        )

    model_srv, _ = start_server(
        port=args.port,
        script=script_data,
        default_text=args.default_text,
        quiet=not args.verbose,
    )
    cell_srv, _ = start_mock_cell_relay(
        port=args.cell_port,
        cell_name=args.cell_name,
        mesh_name=args.mesh_name,
    )

    try:
        plan = prepare_isolated_environment(
            program=args.program,
            throwaway_home=throwaway_home,
            model_server_url=model_srv.url,
            cell_relay_url=cell_srv.url,
            cell_name=args.cell_name,
            mesh_name=args.mesh_name,
            program_bin=args.program_bin,
            a4sx_bin=args.a4sx_bin,
            prompt=args.prompt,
            extra_args=args.extra_args,
        )

        plan_dict = {
            "program": plan.program,
            "model_server_url": plan.model_server_url,
            "cell_relay_url": plan.cell_relay_url,
            "throwaway_home": str(plan.throwaway_home),
            "config_files": plan.config_files,
            "env_overrides": plan.env_overrides,
            "command": plan.command,
            "binary_found": plan.binary_path is not None,
            "binary_path": plan.binary_path,
            "stdin_devnull": plan.stdin_devnull,
        }

        if args.dry_run:
            print(json.dumps(plan_dict, indent=2), flush=True)
            return 0

        if plan.binary_path is None:
            sys.stderr.write(
                f"ERROR: Program binary for '{plan.program}' not found on PATH. "
                f"Install it or pass --program-bin <path> (or use --dry-run).\n"
            )
            return 127

        child_env = os.environ.copy()
        child_env.update(plan.env_overrides)

        run_kwargs: dict[str, Any] = {"env": child_env, "cwd": str(plan.throwaway_home)}
        if plan.stdin_devnull:
            run_kwargs["stdin"] = subprocess.DEVNULL
        proc = subprocess.run(plan.command, **run_kwargs)
        return int(proc.returncode)
    finally:
        model_srv.shutdown()
        model_srv.server_close()
        cell_srv.shutdown()
        cell_srv.server_close()
        if owned_temp and not args.keep_home:
            shutil.rmtree(throwaway_home, ignore_errors=True)
            if owned_parent is not None:
                try:
                    owned_parent.rmdir()
                except OSError:
                    pass


if __name__ == "__main__":
    raise SystemExit(main())
