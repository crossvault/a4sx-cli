"""Package A5 (4/5) Go-vs-Python CLI parity tests for the install lifecycle group:
`--version`, `version`, `update`, `uninstall`, `install`, and `doctor`.

Runs the SAME test cases against BOTH Python (`cli/amdx.py` staged outside the
source checkout) and the freshly built Go `a4sx` binary in isolated temp homes.
"""
from __future__ import annotations

import http.server
import json
import os
import pathlib
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass

import pytest

from tests._netguard import guarded_env
from tests.conftest import real_folders

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"
AMDX_SRC = ROOT / "cli" / "amdx.py"
_REAL_HOME = os.path.realpath(os.environ.get("PYTEST_A4SX_REAL_HOME") or os.path.expanduser("~"))


@dataclass(frozen=True)
class RunResult:
    rc: int
    stdout: str
    stderr: str


def _go() -> str | None:
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None


@pytest.fixture(scope="module")
def built_go_bin(tmp_path_factory) -> str:
    go_bin = _go()
    if go_bin is None:
        pytest.skip("no Go toolchain (set A4SX_GO or put go on PATH)")
    out = tmp_path_factory.mktemp("go-a4sx-a5") / ("a4sx.exe" if os.name == "nt" else "a4sx")
    env = {**os.environ, "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly", "GOMAXPROCS": "1"}
    r = subprocess.run(
        [go_bin, "build", "-o", str(out), "./cmd/a4sx"],
        cwd=str(MOD),
        capture_output=True,
        text=True,
        timeout=600,
        env=env,
    )
    assert r.returncode == 0, r.stderr[-4000:]
    return str(out)


@pytest.fixture(scope="module")
def staged_py_cli(tmp_path_factory) -> str:
    """Copy cli/amdx.py outside the git checkout so `update` runs its real gates
    instead of hitting `_cli_in_source_checkout()`."""
    d = tmp_path_factory.mktemp("py-a4sx-a5")
    dst = d / "a4sx.py"
    shutil.copy2(AMDX_SRC, dst)
    return str(dst)


@pytest.fixture
def py_cli_own_folders(tmp_path) -> str:
    """A copy of cli/amdx.py whose fixed folders (/tmp/a4sx-*, /run/user, /usr/local/bin) lie below tmp_path: the only one
    that may run `uninstall --yes`. HOME doesn't move them, and a real run deletes them (25 December 2026)."""
    dst = tmp_path / "own" / "a4sx.py"
    dst.parent.mkdir()
    dst.write_text(real_folders.own_folders(AMDX_SRC.read_text(encoding="utf-8"), tmp_path / "own"), encoding="utf-8")
    return str(dst)


@pytest.fixture(scope="module")
def healthz_server():
    """Minimal local HTTP server answering GET /healthz with a known server version."""
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/healthz":
                body = json.dumps({"status": "ok", "version": "9.8.7"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            pass

    with socketserver.TCPServer(("127.0.0.1", 0), _Handler) as httpd:
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            httpd.shutdown()


def _assert_isolated_env(home: pathlib.Path, env: dict[str, str]) -> None:
    """Refuse to run any parity test if HOME or runtime dirs could reach the real host."""
    real_tmp = os.path.realpath(tempfile.gettempdir())
    home_real = os.path.realpath(str(home))
    if not home_real.startswith(real_tmp + os.sep):
        raise RuntimeError(f"Refusing non-temp home {home_real!r} (must be under {real_tmp!r})")
    if not _REAL_HOME.startswith(real_tmp + os.sep) and (
        home_real == _REAL_HOME or _REAL_HOME.startswith(home_real + os.sep)
    ):
        raise RuntimeError(f"Refusing home {home_real!r}: reaches real HOME {_REAL_HOME!r}")
    eff_home = os.path.realpath(env.get("HOME", ""))
    if eff_home != home_real:
        raise RuntimeError(f"Refusing env HOME={eff_home!r} != isolated home {home_real!r}")
    rt = env.get("XDG_RUNTIME_DIR", "")
    if not rt or rt.startswith("/run/user/") or rt.startswith("/tmp/a4sx-"):
        raise RuntimeError(f"Refusing unisolated XDG_RUNTIME_DIR={rt!r}")
    claude_dir = os.path.realpath(env.get("CLAUDE_CONFIG_DIR", ""))
    if not claude_dir.startswith(home_real + os.sep):
        raise RuntimeError(f"Refusing unisolated CLAUDE_CONFIG_DIR={claude_dir!r}")
    tmp_dir = os.path.realpath(env.get("TMPDIR", ""))
    if not tmp_dir.startswith(real_tmp + os.sep):
        raise RuntimeError(f"Refusing unisolated TMPDIR={tmp_dir!r}")


def _isolated_env(home: pathlib.Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    run_dir = home.parent / f"{home.name}.run"
    tmp_dir = home.parent / f"{home.name}.tmp"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_RUNTIME_DIR": str(run_dir),             # else a4sx uses /tmp/a4sx-*-<uid>, which belongs to a running one
        "CLAUDE_CONFIG_DIR": str(home / ".claude"),
        "TMPDIR": str(tmp_dir),
        "TEMP": str(tmp_dir),
        "TMP": str(tmp_dir),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "APPDATA": str(home / "AppData" / "Roaming"),
        # Point default base at an unroutable localhost port unless overridden,
        # so offline tests fail fast instead of reaching the public internet.
        "A4SX_BASE": "http://127.0.0.1:1",
    }
    if os.name == "nt" and "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    if extra:
        env.update(extra)
    _assert_isolated_env(home, env)
    return env


def _run_py(staged_py: str, argv: list[str], home: pathlib.Path, extra_env: dict[str, str] | None = None) -> RunResult:
    r = subprocess.run(
        [sys.executable, staged_py, *argv],
        cwd=str(home),
        env=guarded_env(_isolated_env(home, extra_env)),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return RunResult(r.returncode, r.stdout, r.stderr)


def _run_go(go_bin: str, argv: list[str], home: pathlib.Path, extra_env: dict[str, str] | None = None) -> RunResult:
    r = subprocess.run(
        [go_bin, *argv],
        cwd=str(home),
        env=_isolated_env(home, extra_env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return RunResult(r.returncode, r.stdout, r.stderr)


def _run_both(
    staged_py: str,
    go_bin: str,
    tmp_path: pathlib.Path,
    argv: list[str],
    extra_env: dict[str, str] | None = None,
) -> tuple[RunResult, RunResult]:
    py_home = tmp_path / "py_home"
    go_home = tmp_path / "go_home"
    py_home.mkdir(exist_ok=True)
    go_home.mkdir(exist_ok=True)
    return (
        _run_py(staged_py, argv, py_home, extra_env),
        _run_go(go_bin, argv, go_home, extra_env),
    )


# ---------------------------------------------------------------------------
# 1. `a4sx --version` and `a4sx version` (exact dual parity)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    ["--version"],
    ["version"],
    ["--version", "--version"],
    ["--version", "version"],
    ["--version", "login"],
])
def test_version_offline_exact_parity(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 0, py
    assert go.rc == 0, go
    assert go.stdout == py.stdout, f"stdout mismatch: go={go.stdout!r} py={py.stdout!r}"
    assert go.stderr == "" and py.stderr == ""
    assert go.stdout.startswith("a4sx ") and go.stdout.endswith("\n")


@pytest.mark.parametrize("argv", [["--version"], ["version"]])
def test_version_with_healthz_server_exact_parity(staged_py_cli, built_go_bin, tmp_path, healthz_server, argv):
    py, go = _run_both(
        staged_py_cli, built_go_bin, tmp_path, argv,
        extra_env={"A4SX_BASE": healthz_server},
    )
    assert py.rc == 0 and go.rc == 0
    assert go.stdout == py.stdout, f"stdout mismatch: go={go.stdout!r} py={py.stdout!r}"
    assert "(server 9.8.7)" in go.stdout
    assert go.stderr == "" and py.stderr == ""


@pytest.mark.parametrize("argv", [["--version"], ["version"]])
def test_version_allowed_in_mesh_session_parity(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(
        staged_py_cli, built_go_bin, tmp_path, argv,
        extra_env={"A4SX_MESH_SESSION": "1"},
    )
    assert py.rc == 0, py
    assert go.rc == 0, go
    assert go.stdout == py.stdout
    assert go.stderr == "" and py.stderr == ""


@pytest.mark.parametrize("argv", [
    ["--version", "--help"],
    ["--version", "-h"],
    ["version", "--help"],
    ["version", "-h"],
])
def test_version_help_parity(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 0, py
    assert go.rc == 0, go
    assert py.stdout.startswith("usage: ")
    assert go.stdout.startswith("usage: ")
    assert py.stderr == "" and go.stderr == ""


@pytest.mark.parametrize("argv", [
    ["--version", "--bogus"],
    ["version", "--bogus"],
    ["version", "extra-arg"],
    ["-V"],
])
def test_version_usage_errors_parity(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 2, py
    assert go.rc == 2, go
    assert py.stderr.strip() != ""
    assert go.stderr.strip() != ""


# ---------------------------------------------------------------------------
# 2. `a4sx update` (shared CLI flags, validation, exit codes + Go JSON)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [["update", "--help"], ["update", "-h"]])
def test_update_help_parity_and_no_side_effects(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 0 and go.rc == 0
    assert py.stdout.startswith("usage: a4sx update")
    assert go.stdout.startswith("usage: a4sx update")
    assert py.stderr == "" and go.stderr == ""
    assert list((tmp_path / "go_home").iterdir()) == []


@pytest.mark.parametrize("argv", [
    ["update", "--bogus"],
    ["update", "extra-pos"],
    ["update", "--version"],
    ["update", "--base"],
])
def test_update_usage_errors_parity(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 2, py
    assert go.rc == 2, go
    assert py.stderr.strip() != "" and go.stderr.strip() != ""


@pytest.mark.parametrize("argv,expected_substr", [
    (["update", "--version", "not-a-version"], "1.2.3"),
    (["update", "--version", "0.1.0"], "0.59.158"),
    (["update", "--version", "0.1.0", "--allow-downgrade"], "0.59.158"),
    (["update", "--version", "0.60.0"], "--allow-downgrade"),
    (["update", "--base", "://bad-url"], ""),
])
def test_update_refusal_parity(staged_py_cli, built_go_bin, tmp_path, argv, expected_substr):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 1, f"py={py}"
    assert go.rc == 1, f"go={go}"
    assert py.stderr.strip() != "" and go.stderr.strip() != ""
    if expected_substr:
        assert expected_substr in py.stderr, py.stderr
        assert expected_substr in go.stderr, go.stderr


@pytest.mark.parametrize("argv,expected_code", [
    (["update", "--version", "not-a-version", "--json"], "invalid_version"),
    (["update", "--version", "0.1.0", "--json"], "below_floor"),
    (["update", "--version", "0.1.0", "--allow-downgrade", "--json"], "below_floor"),
    (["update", "--version", "0.60.0", "--json"], "downgrade"),
    (["update", "--base", "http://example.com", "--json"], "insecure_url"),
    (["update", "--base", "://bad-url", "--json"], "invalid_base_url"),
])
def test_update_go_json_error_envelope(built_go_bin, tmp_path, argv, expected_code):
    home = tmp_path / "go_home"
    home.mkdir()
    go = _run_go(built_go_bin, argv, home)
    assert go.rc == 1, go
    doc = json.loads(go.stdout)
    assert doc["v"] == 1
    assert doc["error"]["code"] == expected_code
    assert isinstance(doc["error"]["message"], str) and doc["error"]["message"]


# ---------------------------------------------------------------------------
# 3. `a4sx uninstall` (help, usage errors, in-session refusal, --yes parity)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [["uninstall", "--help"], ["uninstall", "-h"]])
def test_uninstall_help_parity(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 0 and go.rc == 0
    assert py.stdout.startswith("usage: ")
    assert go.stdout.startswith("usage: ")
    assert py.stderr == "" and go.stderr == ""


@pytest.mark.parametrize("argv", [
    ["uninstall", "--bogus"],
    ["uninstall", "extra-pos"],
])
def test_uninstall_usage_errors_parity(staged_py_cli, built_go_bin, tmp_path, argv):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, argv)
    assert py.rc == 2, py
    assert go.rc == 2, go
    assert py.stderr.strip() != "" and go.stderr.strip() != ""


def test_uninstall_refused_in_mesh_session_parity(staged_py_cli, built_go_bin, tmp_path):
    py, go = _run_both(
        staged_py_cli, built_go_bin, tmp_path, ["uninstall"],
        extra_env={"A4SX_MESH_SESSION": "1"},
    )
    assert py.rc == 1, py
    assert go.rc == 1, go
    assert "mesh session" in py.stderr.lower()
    assert "mesh session" in go.stderr.lower()


def test_uninstall_yes_flag_accepted_in_both(py_cli_own_folders, built_go_bin, tmp_path):
    py_home = tmp_path / "py_home"
    go_home = tmp_path / "go_home"
    py_home.mkdir()
    go_home.mkdir()
    install_dir = go_home / "a4sx-bin"
    install_dir.mkdir()

    run = None
    if hasattr(os, "getuid"):
        run = tmp_path / "own" / "tmp" / f"a4sx-h-{os.getuid()}" / "cell"
        run.mkdir(parents=True)
    py = _run_py(py_cli_own_folders, ["uninstall", "--yes"], py_home)
    if run is not None:
        assert not run.parent.exists()               # it did delete the folder, the made-up one
    go = _run_go(
        built_go_bin,
        ["uninstall", "--yes", "--dir", str(install_dir), "--skip-stop-proxies", "--keep-plugin", "--json"],
        go_home,
    )
    assert py.rc == 0, py
    # Go accepts --yes (never exit 2 / unrecognized arguments) and refuses an
    # untracked empty dir with manifest_missing rather than deleting arbitrary files.
    assert go.rc == 1, go
    doc = json.loads(go.stdout)
    assert doc["v"] == 1
    assert doc["error"]["code"] == "manifest_missing"


def test_uninstall_yes_never_bypasses_delete_keys_safety(built_go_bin, tmp_path):
    home = tmp_path / "go_home"
    home.mkdir()
    install_dir = home / "a4sx-bin"
    install_dir.mkdir()
    go = _run_go(
        built_go_bin,
        ["uninstall", "--yes", "--delete-keys", "--dir", str(install_dir), "--skip-stop-proxies", "--json"],
        home,
    )
    assert go.rc == 1, go
    doc = json.loads(go.stdout)
    assert doc["v"] == 1
    assert doc["error"]["code"] == "key_delete_denied"


# ---------------------------------------------------------------------------
# 4. Documented intentional differences: `install` (Go-only) and `doctor` (Python-only)
# ---------------------------------------------------------------------------

def test_install_go_only_contract_and_py_rejection(staged_py_cli, built_go_bin, tmp_path):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, ["install", "--help"])
    assert go.rc == 0 and go.stdout.startswith("usage: a4sx install")
    assert py.rc == 2  # Python has no top-level `install` subcommand

    go_home = tmp_path / "go_home2"
    go_home.mkdir()
    bad_plugin = _run_go(built_go_bin, ["install", "--plugin", "bogus"], go_home)
    assert bad_plugin.rc == 2
    agy_refuse = _run_go(built_go_bin, ["install", "--plugin", "antigravity", "--json"], go_home)
    assert agy_refuse.rc == 1
    doc = json.loads(agy_refuse.stdout)
    assert doc["v"] == 1
    assert doc["error"]["code"] == "plugin_unsupported"


def test_doctor_py_only_contract_and_go_not_in_build(staged_py_cli, built_go_bin, tmp_path):
    py, go = _run_both(staged_py_cli, built_go_bin, tmp_path, ["doctor", "--help"])
    assert py.rc == 0 and py.stdout.startswith("usage: a4sx doctor")
    assert go.rc == 0 and go.stdout.startswith("usage: a4sx doctor")

    py_home = tmp_path / "py_home2"
    py_home.mkdir()
    outside = _run_py(staged_py_cli, ["doctor", str(tmp_path)], py_home)
    assert outside.rc == 2
    assert "refusing" in outside.stderr.lower()

    in_sess = _run_py(staged_py_cli, ["doctor"], py_home, extra_env={"A4SX_MESH_SESSION": "1"})
    assert in_sess.rc == 1
    assert "mesh session" in in_sess.stderr.lower()
