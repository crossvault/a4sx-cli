"""A5 Go-vs-Python CLI Parity Suite — sessions / auth / launch / config / version group.

Runs the EXACT same CLI invocations against BOTH Python (`cli/amdx.py`) and the
compiled Go binary (`ipcproxy-go/cmd/a4sx`) in isolated temporary HOME directories
backed by a local stdlib HTTP stub (no real network, no host state touched).
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from tests._netguard import guarded_env

REPO_ROOT = Path(__file__).resolve().parent.parent
AMDX_PY = REPO_ROOT / "cli" / "amdx.py"
GO_DIR = REPO_ROOT / "ipcproxy-go"

def _find_go() -> str | None:
    from tests._go import go_tool

    return go_tool()


@pytest.fixture(scope="module")
def go_bin(tmp_path_factory: pytest.TempPathFactory) -> Path:
    go = _find_go()
    if not go:
        pytest.skip("go toolchain not available")
    out_dir = tmp_path_factory.mktemp("a5_go_bin")
    exe = out_dir / ("a4sx.exe" if os.name == "nt" else "a4sx")
    env = dict(os.environ)
    env["GOMAXPROCS"] = "1"
    proc = subprocess.run(
        [go, "build", "-o", str(exe), "./cmd/a4sx"],
        cwd=str(GO_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, f"go build failed:\n{proc.stdout}\n{proc.stderr}"
    return exe


class _StubHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(200, {"status": "ok", "version": "0.999.0"})
            return
        if self.path == "/accounts/me":
            auth = self.headers.get("Authorization", "")
            if "valid-tok" in auth:
                self._send(200, {"id": "acc_a5", "email": "a5@example.test"})
            else:
                self._send(401, {"error": "unauthorized"})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path in ("/auth/logout", "/library/keys/self/revoke"):
            auth = self.headers.get("Authorization", "")
            if "expired-tok" in auth:
                self._send(401, {"error": "unauthorized"})
            elif "err-tok" in auth:
                self._send(500, {"error": "server_error"})
            else:
                self._send(200, {"ok": True})
            return
        self._send(404, {"error": "not_found"})


@pytest.fixture(scope="module")
def stub_base() -> str:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


def _seed_home(home: Path, seed: dict[str, str] | None) -> None:
    if not seed:
        return
    for rel, content in seed.items():
        target = home / rel
        if content == "__DIR__":
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            if os.name != "nt":
                os.chmod(target, 0o600)
    # Ensure private dirs under .local/state/a4sx and .config/a4sx have 0700 on POSIX
    if os.name != "nt":
        for root_rel in (".local/state/a4sx", ".config/a4sx"):
            root = home / root_rel
            if root.exists():
                for dirpath, _, _ in os.walk(root):
                    os.chmod(dirpath, 0o700)


def _standalone_cell_seed(base: str, name: str = "alpha") -> dict[str, str]:
    iid = f"ins_a5{name}0001"
    meta = json.dumps(
        {
            "scopes": ["mesh:join"],
            "meshes": [],
            "standalone": True,
            "name": name,
            "instance_id": iid,
            "cells": [iid],
            "base": base,
        }
    )
    return {
        f".local/state/a4sx/keys/cells/standalone/{name}.key": "a4sx_cellkey_alpha_1234567890\n",
        f".local/state/a4sx/keys/cells/standalone/{name}.json": meta,
    }


def _run_cli(
    kind: str,
    go_bin: Path,
    home: Path,
    argv: list[str],
    base: str | None,
    seed: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    _seed_home(home, seed)
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "APPDATA": str(home / ".config"),
        "LOCALAPPDATA": str(home / ".local" / "state"),
        "A4SX_NO_UPDATE_CHECK": "1",
    }
    for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    if base is not None:
        env["A4SX_BASE"] = base
    if extra_env:
        env.update(extra_env)
    cmd = [str(go_bin), *argv] if kind == "go" else [sys.executable, str(AMDX_PY), *argv]
    # Close stdin (DEVNULL) so Windows ConPTY / interactive terminals never make
    # sys.stdin.isatty() True in child CLIs (which triggers interactive login).
    return subprocess.run(
        cmd,
        env=guarded_env(env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _run_both(
    go_bin: Path,
    tmp_path: Path,
    argv: list[str],
    base: str | None,
    seed: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> tuple[
    subprocess.CompletedProcess[str],
    subprocess.CompletedProcess[str],
    Path,
    Path,
]:
    go_home = tmp_path / "go_home"
    py_home = tmp_path / "py_home"
    go_home.mkdir()
    py_home.mkdir()
    go_res = _run_cli("go", go_bin, go_home, argv, base, seed=seed, extra_env=extra_env)
    py_res = _run_cli("py", go_bin, py_home, argv, base, seed=seed, extra_env=extra_env)
    return go_res, py_res, go_home, py_home


# ---------------------------------------------------------------------------
# 1. Version & Help parity (`version`, `--version`, `--help`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv,online,expected_rc",
    [
        (["version"], True, 0),
        (["version"], False, 0),
        (["version", "--help"], False, 0),
        (["version", "-h"], False, 0),
        (["version", "--bogus"], False, 2),
        (["--version"], True, 0),
        (["--version"], False, 0),
        (["--version", "--help"], False, 0),
        (["--version", "--bogus"], False, 2),
        (["--version", "version"], False, 0),
    ],
)
def test_version_parity(
    go_bin: Path,
    stub_base: str,
    tmp_path: Path,
    argv: list[str],
    online: bool,
    expected_rc: int,
) -> None:
    base = stub_base if online else "127.0.0.1:1"
    go_res, py_res, go_home, _ = _run_both(go_bin, tmp_path, argv, base)
    assert go_res.returncode == expected_rc, go_res.stderr
    assert py_res.returncode == expected_rc, py_res.stderr
    if expected_rc == 0 and "--help" not in argv and "-h" not in argv:
        if online:
            assert "(server 0.999.0)" in go_res.stdout
            assert "(server 0.999.0)" in py_res.stdout
        else:
            assert "(server " not in go_res.stdout
            assert "(server " not in py_res.stdout
    if "--help" in argv or "-h" in argv:
        assert go_res.stdout.startswith("usage: ")
        assert py_res.stdout.startswith("usage: ")
        # Go help must never create config files
        assert not (go_home / ".config" / "a4sx").exists()


# ---------------------------------------------------------------------------
# 2. Login parity (`login`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv,expected_rc",
    [
        (["login", "--help"], 0),
        (["login", "-h"], 0),
        (["login", "--bogus"], 2),
        (["login", "--token"], 2),
        (["login", "--base"], 2),
        (["login", "--provider"], 2),
        (["login", "--base", "http://bad host!"], 1),
    ],
)
def test_login_flags_and_errors_parity(
    go_bin: Path, stub_base: str, tmp_path: Path, argv: list[str], expected_rc: int
) -> None:
    go_res, py_res, _, _ = _run_both(go_bin, tmp_path, argv, stub_base)
    assert go_res.returncode == expected_rc, go_res.stderr
    assert py_res.returncode == expected_rc, py_res.stderr


@pytest.mark.parametrize("extra", [[], ["--yes"], ["-y"]])
def test_login_token_valid_parity(
    go_bin: Path, stub_base: str, tmp_path: Path, extra: list[str]
) -> None:
    argv = ["login", *extra, "--token", "valid-tok", "--base", stub_base]
    go_res, py_res, go_home, py_home = _run_both(go_bin, tmp_path, argv, stub_base)
    assert go_res.returncode == 0, go_res.stderr
    assert py_res.returncode == 0, py_res.stderr
    assert "no browser needed" in go_res.stdout
    assert "no browser needed" in py_res.stdout
    assert (go_home / ".config" / "a4sx" / "session").read_text().strip() == "valid-tok"
    assert (py_home / ".config" / "a4sx" / "session").read_text().strip() == "valid-tok"
    go_lib = json.loads((go_home / ".config" / "a4sx" / "amdx.json").read_text())
    py_lib = json.loads((py_home / ".config" / "a4sx" / "amdx.json").read_text())
    assert go_lib["base"] == stub_base
    assert py_lib["base"] == stub_base


def test_login_token_invalid_parity(
    go_bin: Path, stub_base: str, tmp_path: Path
) -> None:
    argv = ["login", "--token", "bad-tok", "--base", stub_base]
    go_res, py_res, go_home, py_home = _run_both(go_bin, tmp_path, argv, stub_base)
    assert go_res.returncode == 1
    assert py_res.returncode == 1
    assert "401" in go_res.stderr
    assert "401" in py_res.stderr
    assert not (go_home / ".config" / "a4sx" / "session").exists()
    assert not (py_home / ".config" / "a4sx" / "session").exists()


# ---------------------------------------------------------------------------
# 3. Logout parity (`logout`, `logout --all`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv,expected_rc",
    [
        (["logout", "--help"], 0),
        (["logout", "-h"], 0),
        (["logout", "--bogus"], 2),
    ],
)
def test_logout_flags_parity(
    go_bin: Path, stub_base: str, tmp_path: Path, argv: list[str], expected_rc: int
) -> None:
    go_res, py_res, _, _ = _run_both(go_bin, tmp_path, argv, stub_base)
    assert go_res.returncode == expected_rc, go_res.stderr
    assert py_res.returncode == expected_rc, py_res.stderr


@pytest.mark.parametrize(
    "label,seed,want_stdout_sub,want_stderr_sub",
    [
        ("signed_out", None, "not signed in here", ""),
        ("session_200", {".config/a4sx/session": "valid-tok\n"}, "signed out on ", ""),
        ("libkey_200", {".config/a4sx/session": "ge_read_valid-tok\n"}, "revoked on ", ""),
        ("session_401", {".config/a4sx/session": "expired-tok\n"}, "already no longer valid", ""),
        ("session_500", {".config/a4sx/session": "err-tok\n"}, "credential is removed", "didn't confirm"),
        ("session_empty", {".config/a4sx/session": "\n"}, "credential is removed", ""),
    ],
)
def test_logout_states_parity(
    go_bin: Path,
    stub_base: str,
    tmp_path: Path,
    label: str,
    seed: dict[str, str] | None,
    want_stdout_sub: str,
    want_stderr_sub: str,
) -> None:
    go_res, py_res, go_home, py_home = _run_both(
        go_bin, tmp_path, ["logout"], stub_base, seed=seed
    )
    assert go_res.returncode == 0, f"{label} go: {go_res.stderr}"
    assert py_res.returncode == 0, f"{label} py: {py_res.stderr}"
    assert want_stdout_sub in go_res.stdout
    assert want_stdout_sub in py_res.stdout
    if want_stderr_sub:
        assert want_stderr_sub in go_res.stderr
        assert want_stderr_sub in py_res.stderr
    assert not (go_home / ".config" / "a4sx" / "session").exists()
    assert not (py_home / ".config" / "a4sx" / "session").exists()


def test_logout_all_parity(go_bin: Path, stub_base: str, tmp_path: Path) -> None:
    seed = {
        ".config/a4sx/session": "valid-tok\n",
        ".config/a4sx/apikey": "ge_tok_123456\n",
        ".config/agent-mdx/session": "valid-tok\n",
    }
    go_res, py_res, go_home, py_home = _run_both(
        go_bin, tmp_path, ["logout", "--all"], stub_base, seed=seed
    )
    assert go_res.returncode == 0, go_res.stderr
    assert py_res.returncode == 0, py_res.stderr
    for rel in seed:
        assert not (go_home / rel).exists(), f"go left {rel}"
        assert not (py_home / rel).exists(), f"py left {rel}"


def test_logout_env_note_parity(go_bin: Path, stub_base: str, tmp_path: Path) -> None:
    go_res, py_res, _, _ = _run_both(
        go_bin, tmp_path, ["logout"], stub_base, extra_env={"A4SX_SESSION": "env-tok"}
    )
    assert go_res.returncode == 0
    assert py_res.returncode == 0
    assert "A4SX_SESSION" in go_res.stderr
    assert "A4SX_SESSION" in py_res.stderr


def test_logout_session_is_dir_parity(
    go_bin: Path, stub_base: str, tmp_path: Path
) -> None:
    seed = {".config/a4sx/session": "__DIR__"}
    go_res, py_res, go_home, py_home = _run_both(
        go_bin, tmp_path, ["logout"], stub_base, seed=seed
    )
    assert go_res.returncode == 1
    assert py_res.returncode == 1
    assert (go_home / ".config" / "a4sx" / "session").is_dir()
    assert (py_home / ".config" / "a4sx" / "session").is_dir()


# ---------------------------------------------------------------------------
# 4. Launch flag & refusal parity (`launch`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv,expected_rc",
    [
        (["launch", "--help"], 0),
        (["launch", "-h"], 0),
        (["launch", "--bogus"], 2),
        (["launch", "--model"], 2),
        (["launch", "--provider"], 2),
        (["launch", "--no-presets=1"], 2),
        (["launch", "--no-browser=1"], 2),
        (["launch", "--yes=1"], 2),
        (["launch", "--trust-base=1"], 2),
        (["launch", "--ipc-proxy=bogus"], 2),
        (["launch", "--ipc-proxy=off", "--cell", "foo"], 1),
        (["launch", "--ipc-proxy=off", "--mesh", "m1"], 1),
        (["launch", "--auto-allow-ipc-messages", "--no-auto-allow-ipc-messages"], 2),
        (["launch", "--no-sandbox", "--cell", "foo"], 1),
        (["launch", "--new-cell"], 1),
        (["launch", "--join", "x"], 1),
        (["launch", "--preflight", "--json"], 1),
    ],
)
def test_launch_flags_and_refusals_parity(
    go_bin: Path, stub_base: str, tmp_path: Path, argv: list[str], expected_rc: int
) -> None:
    go_res, py_res, _, _ = _run_both(go_bin, tmp_path, argv, stub_base)
    assert go_res.returncode == expected_rc, f"go {argv}: {go_res.stderr}"
    assert py_res.returncode == expected_rc, f"py {argv}: {py_res.stderr}"


@pytest.mark.parametrize(
    "passthrough",
    [
        ["--settings", "/tmp/s.json"],
        ["--setting-sources", "user"],
    ],
)
def test_launch_cell_settings_override_refusal_parity(
    go_bin: Path, stub_base: str, tmp_path: Path, passthrough: list[str]
) -> None:
    seed = _standalone_cell_seed(stub_base, "alpha")
    argv = ["launch", "--cell", "alpha", "--", *passthrough]
    go_res, py_res, _, _ = _run_both(go_bin, tmp_path, argv, stub_base, seed=seed)
    assert go_res.returncode == 1, f"go: {go_res.stderr}"
    assert py_res.returncode == 1, f"py: {py_res.stderr}"


def test_launch_explain_with_seeded_cell_and_parity_flags(
    go_bin: Path, stub_base: str, tmp_path: Path
) -> None:
    # Seed a standalone stored cell so both Go and Python resolve `--cell alpha`
    # and accept `--no-browser`, `--yes`, `--trust-base`, `--provider`, `--explain`.
    seed = _standalone_cell_seed(stub_base, "alpha")
    argv = [
        "launch",
        "--cell",
        "alpha",
        "--no-browser",
        "--yes",
        "--trust-base",
        "--provider",
        "anthropic",
        "--mesh-reduced-isolation",
        "--explain",
    ]
    go_res, py_res, _, _ = _run_both(go_bin, tmp_path, argv, stub_base, seed=seed)
    assert go_res.returncode == 0, f"go explain failed: {go_res.stderr}"
    assert "alpha" in go_res.stdout
    # Python probes the standalone cell on the server before explaining, so with
    # our minimal stub it returns exit 1 (server probe) rather than exit 2 (flag error).
    assert py_res.returncode != 2, f"py rejected parity flags: {py_res.stderr}"
    assert "unrecognized arguments" not in py_res.stderr
    # And without --cell, Python explains cleanly with all 4 parity flags (exit 0).
    py_plain = _run_cli(
        "py",
        go_bin,
        tmp_path / "py_plain",
        ["launch", "--no-browser", "--yes", "--trust-base", "--provider", "anthropic", "--explain"],
        stub_base,
    )
    assert py_plain.returncode == 0, f"py plain explain failed: {py_plain.stderr}"
    assert py_plain.stdout.strip() != ""


# ---------------------------------------------------------------------------
# 5. Non-existent command parity (`session`, `sessions`, `whoami`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cmd", [["session"], ["sessions"], ["whoami"]])
def test_absent_commands_parity(
    go_bin: Path, stub_base: str, tmp_path: Path, cmd: list[str]
) -> None:
    go_res, py_res, _, _ = _run_both(go_bin, tmp_path, cmd, stub_base)
    assert go_res.returncode == 2
    assert py_res.returncode == 2


# ---------------------------------------------------------------------------
# 6. Documented intentional Go/Python boundaries (crash-free, exact rc)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv,go_rc,py_rc",
    [
        (["config", "init"], 2, 0),
        (["config", "show"], 2, 1),
        (["config", "set", "update.notice", "false"], 2, 0),
        (["list"], 2, 1),
        (["profiles"], 2, 0),
        (["launch", "--explain"], 1, 0),
        (["launch", "--harness", "codex"], 1, 2),
        (["launch", "--seed-only"], 1, 2),
    ],
)
def test_documented_boundaries(
    go_bin: Path,
    stub_base: str,
    tmp_path: Path,
    argv: list[str],
    go_rc: int,
    py_rc: int,
) -> None:
    go_res, py_res, _, _ = _run_both(go_bin, tmp_path, argv, stub_base)
    assert go_res.returncode == go_rc, f"go {argv}: {go_res.stderr}"
    assert py_res.returncode == py_rc, f"py {argv}: {py_res.stderr}"
    assert "Traceback" not in py_res.stderr
    assert "panic:" not in go_res.stderr
