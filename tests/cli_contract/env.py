"""Isolated black-box CLI environment, capabilities, golden texts, and process-hygiene helpers."""
from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import shlex
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable
from tests import _short_tmp
from tests._netguard import guarded_env

PKG_DIR = pathlib.Path(__file__).resolve().parent
ROOT = PKG_DIR.parents[1]
DEFAULT_CLI_PATH = ROOT / "cli" / "amdx.py"
CAPABILITIES_PATH = PKG_DIR / "capabilities.json"
TEXTS_PATH = PKG_DIR / "texts.json"

_POLL_STEP_MAX_S = 0.05

# Strict allowlist of inherited outer environment variables (never inherit tokens, proxies, PYTHONPATH, PYTEST_*, etc.)
_POSIX_ALLOW_ENV = ("LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM")
_WIN_ALLOW_ENV = ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")

# Registry of tmp_path directories and host/subreaper root PIDs used in this pytest session
_TRACKED_TMP_LOCK = threading.Lock()
_TRACKED_TMP_DIRS: set[str] = set()
_TRACKED_ROOTS: dict[int, str] = {}


def register_tracked_root(pid: int, proc_start: str) -> None:
    """Record a spawned host/subreaper/sleeper PID+start for session-end leak checks."""
    if isinstance(pid, int) and pid > 1 and proc_start:
        with _TRACKED_TMP_LOCK:
            _TRACKED_ROOTS[pid] = proc_start


def load_capabilities_manifest() -> dict[str, dict[str, Any]]:
    return json.loads(CAPABILITIES_PATH.read_text(encoding="utf-8"))


def load_golden_texts() -> dict[str, str]:
    return json.loads(TEXTS_PATH.read_text(encoding="utf-8"))


def cli_impl() -> str:
    """Return the active CLI implementation profile (`python` or `go`).

    Defaults to `python` only when `A4SX_CLI_BIN` is unset. When `A4SX_CLI_BIN` is set,
    `A4SX_CLI_IMPL` must be set explicitly so contract capabilities are never guessed.
    """
    manifest = load_capabilities_manifest()
    raw_impl = (os.environ.get("A4SX_CLI_IMPL") or "").strip().lower()
    raw_bin = (os.environ.get("A4SX_CLI_BIN") or "").strip()
    if not raw_impl:
        if raw_bin:
            raise RuntimeError(
                "A4SX_CLI_IMPL must be set explicitly (e.g. 'python' or 'go') when A4SX_CLI_BIN is set"
            )
        return "python"
    if raw_impl not in manifest:
        raise ValueError(f"Unknown A4SX_CLI_IMPL={raw_impl!r}; expected one of {sorted(manifest)}")
    return raw_impl


def cli_argv() -> list[str]:
    """Return the argv prefix used to launch the `a4sx` CLI under test."""
    raw = (os.environ.get("A4SX_CLI_BIN") or "").strip()
    if not raw:
        return [sys.executable, "-I", str(DEFAULT_CLI_PATH)]
    if os.path.exists(raw):
        return [raw]
    parts = shlex.split(raw, posix=(os.name != "nt"))
    if not parts:
        return [sys.executable, "-I", str(DEFAULT_CLI_PATH)]
    return parts


def expected_prog(early_dispatch: bool = False) -> str:
    """Return the CLI program name used in user-facing messages (`a4sx` vs `amdx`)."""
    if early_dispatch:
        return "a4sx"
    argv = cli_argv()
    cand = os.path.basename(argv[-1].replace("\\", "/")).lower()
    for ext in (".py", ".exe", ".cmd", ".bat"):
        if cand.endswith(ext):
            cand = cand[: -len(ext)]
    return "amdx" if cand == "amdx" else "a4sx"


def expected_watch_command() -> str:
    """Return the exact `watch` command string rendered by the CLI under test."""
    argv = cli_argv()
    if len(argv) >= 2 and argv[-1].lower().endswith(".py"):
        py = argv[0]
        cli = os.path.realpath(argv[-1])
        if sys.platform == "win32":
            py, cli = py.replace("\\", "/"), cli.replace("\\", "/")
        return f'"{py}" -I "{cli}" cc-plugin watch'
    exe = os.path.realpath(argv[0]) if os.path.exists(argv[0]) else argv[0]
    if sys.platform == "win32":
        exe = exe.replace("\\", "/")
    return f'"{exe}" cc-plugin watch'


def wait_until(predicate: Callable[[], Any], timeout: float = 5.0, interval: float = 0.02) -> Any:
    """Poll `predicate` with bounded short sleeps (<= 0.05s) until truthy or `timeout` elapses."""
    step = min(max(interval, 0.005), _POLL_STEP_MAX_S)
    deadline = time.monotonic() + timeout
    while True:
        val = predicate()
        if val:
            return val
        if time.monotonic() >= deadline:
            return val
        time.sleep(step)


class ReservedClosedPort:
    """Loopback TCP port bound WITHOUT listen(), held for fixture lifetime.

    Connections to `127.0.0.1:<port>` fail fast with ECONNREFUSED, and keeping the socket
    bound prevents parallel xdist workers from reusing the port while the test runs.
    """

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port: int = int(self._sock.getsockname()[1])

    @property
    def host_port(self) -> str:
        return f"127.0.0.1:{self.port}"

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> ReservedClosedPort:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


@dataclasses.dataclass(frozen=True)
class SentinelHit:
    """Recorded unexpected connection against the pinned loopback base/proxy sentinel."""

    at: float
    peer: str
    preview: bytes


class LoopbackSentinel:
    """Listening loopback TCP sentinel that records any connection and closes immediately.

    Pinned as the default `A4SX_BASE` / `AGENT_MDX_BASE` / proxy target in `IsolatedCliEnv`:
    any CLI attempt to phone home connects here, fails fast, is recorded, and fails teardown.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: list[SentinelHit] = []
        self._closed = False
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(32)
        self._srv.settimeout(0.05)
        self.port: int = int(self._srv.getsockname()[1])
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    @property
    def host_port(self) -> str:
        return f"127.0.0.1:{self.port}"

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _accept_loop(self) -> None:
        while not self._closed:
            try:
                conn, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            preview = b""
            try:
                conn.settimeout(0.05)
                preview = conn.recv(256)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
            with self._lock:
                self._hits.append(SentinelHit(at=time.monotonic(), peer=f"{addr[0]}:{addr[1]}", preview=preview))

    def hits(self) -> list[SentinelHit]:
        with self._lock:
            return list(self._hits)

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)

    def __enter__(self) -> LoopbackSentinel:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def read_proc_start(pid: int) -> str | None:
    """Read the OS process start identifier matching `a4sx`'s process-table contract, or None if gone."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
                s = f.read()
            fields = s[s.rindex(")") + 2:].split(" ")
            if fields[0] in ("Z", "X"):
                return None
            return fields[19]
        except (OSError, ValueError, IndexError):
            return None
    if sys.platform == "darwin":
        try:
            env = guarded_env({"LC_ALL": "C", "TZ": "UTC", "PATH": "/bin:/usr/bin"})
            r = subprocess.run(
                ["ps", "-p", str(pid), "-o", "lstart="],
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
                check=False,
            )
            out = r.stdout.strip()
            return out if r.returncode == 0 and out else None
        except OSError:
            return None
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        h = k32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return None
        try:
            c_ft, e_ft, k_ft, u_ft = FILETIME(), FILETIME(), FILETIME(), FILETIME()
            if not k32.GetProcessTimes(h, ctypes.byref(c_ft), ctypes.byref(e_ft), ctypes.byref(k_ft), ctypes.byref(u_ft)):
                return None
            return str((c_ft.dwHighDateTime << 32) | c_ft.dwLowDateTime)
        finally:
            k32.CloseHandle(h)
    return None


def read_proc_cmdline(pid: int) -> list[str] | None:
    """Read argv of `pid` on Linux (or None if unavailable / gone)."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read(1 << 16)
        return [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
    except OSError:
        return None


def kill_exact_process(pid: int, proc_start: str, *, timeout: float = 2.0) -> None:
    """Terminate `pid` ONLY if its current OS start token matches `proc_start`."""
    if not proc_start or read_proc_start(pid) != proc_start:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    if wait_until(lambda: read_proc_start(pid) != proc_start, timeout=timeout, interval=0.02):
        return
    if read_proc_start(pid) == proc_start:
        try:
            sig = getattr(signal, "SIGKILL", signal.SIGTERM)
            os.kill(pid, sig)
        except OSError:
            return
        wait_until(lambda: read_proc_start(pid) != proc_start, timeout=1.0, interval=0.02)


def assert_private_path(path: pathlib.Path) -> None:
    """Assert `path` exists with private permissions (`0700` dir / `0600` file on POSIX)."""
    assert path.exists(), f"expected path to exist: {path}"
    assert not path.is_symlink(), f"expected non-symlink path: {path}"
    if os.name != "nt":
        expected = 0o700 if path.is_dir() else 0o600
        assert stat.S_IMODE(path.stat().st_mode) == expected, f"wrong mode on {path}"


def _chmod_private(path: pathlib.Path, is_dir: bool) -> None:
    if os.name != "nt":
        os.chmod(path, 0o700 if is_dir else 0o600)


def mkdir_private(path: pathlib.Path) -> pathlib.Path:
    parts_to_create: list[pathlib.Path] = []
    cur = path
    while not cur.exists():
        parts_to_create.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    path.mkdir(parents=True, exist_ok=True)
    for created in reversed(parts_to_create):
        _chmod_private(created, is_dir=True)
    _chmod_private(path, is_dir=True)
    return path


def write_private_text(path: pathlib.Path, text: str) -> pathlib.Path:
    mkdir_private(path.parent)
    path.write_text(text, encoding="utf-8")
    _chmod_private(path, is_dir=False)
    return path


@dataclasses.dataclass
class CliResult:
    returncode: int
    stdout: str
    stderr: str
    argv: list[str]
    elapsed_s: float

    def json(self) -> Any:
        try:
            return json.loads(self.stdout)
        except ValueError as e:
            raise AssertionError(
                f"Expected valid JSON on stdout (rc={self.returncode}): {e}\n"
                f"stdout={self.stdout!r}\nstderr={self.stderr!r}"
            ) from e


class IsolatedCliEnv:
    """Isolated temp home/XDG/Claude environment with strict allowlist & closed-port network guard."""

    def __init__(self, tmp_path: pathlib.Path):
        if len(os.fsencode(os.path.realpath(tmp_path / "xdg-state"))) > 46:   # `cell attach`: too long for sockets
            tmp_path = _short_tmp.short_tmp_path()
        self.tmp_path = tmp_path
        with _TRACKED_TMP_LOCK:
            _TRACKED_TMP_DIRS.add(os.path.realpath(str(tmp_path)))
        self.closed_port = ReservedClosedPort()
        self.base_sentinel = LoopbackSentinel()
        self.home = mkdir_private(tmp_path / "home")
        self.xdg_config = mkdir_private(tmp_path / "xdg-config")
        self.xdg_state = mkdir_private(tmp_path / "xdg-state")
        self.xdg_data = mkdir_private(tmp_path / "xdg-data")
        self.claude_cfg = mkdir_private(tmp_path / "claude-cfg")
        self.tmpdir = mkdir_private(tmp_path / "tmp")
        self.appdata = mkdir_private(tmp_path / "appdata")
        self.localappdata = mkdir_private(tmp_path / "localappdata")
        self.empty_bin = mkdir_private(tmp_path / "empty-bin")
        self.workdir = mkdir_private(tmp_path / "work")
        self._sleepers: list[tuple[subprocess.Popen[bytes], int, str]] = []
        self._closed = False

    @property
    def state_a4sx(self) -> pathlib.Path:
        return self.xdg_state / "a4sx"

    @property
    def attach_dir(self) -> pathlib.Path:
        return self.state_a4sx / "attach"

    @property
    def plugin_dir(self) -> pathlib.Path:
        return self.state_a4sx / "claude-code-plugin"

    def build_env(self, extra: dict[str, str | None] | None = None) -> dict[str, str]:
        """Build a strict allowlist subprocess environment with network guard pinned to closed loopback port."""
        env: dict[str, str] = {}
        allow = _WIN_ALLOW_ENV if os.name == "nt" else _POSIX_ALLOW_ENV
        for key in allow:
            if os.name == "nt":
                for k, v in os.environ.items():
                    if k.upper() == key:
                        env[k] = v
            elif key in os.environ:
                env[key] = os.environ[key]

        sentinel_hp = self.base_sentinel.host_port
        sentinel_url = self.base_sentinel.http_url
        env.update(
            {
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "XDG_CONFIG_HOME": str(self.xdg_config),
                "XDG_STATE_HOME": str(self.xdg_state),
                "XDG_DATA_HOME": str(self.xdg_data),
                "CLAUDE_CONFIG_DIR": str(self.claude_cfg),
                "PYTEST_CLAUDE_ISOLATED": "1",
                "A4SX_TEST_NO_ANCESTOR_CLAUDE": "1",
                "TMPDIR": str(self.tmpdir),
                "TMP": str(self.tmpdir),
                "TEMP": str(self.tmpdir),
                "APPDATA": str(self.appdata),
                "LOCALAPPDATA": str(self.localappdata),
                "PATH": str(self.empty_bin),
                "A4SX_NO_BROWSER": "1",
                "A4SX_BASE": sentinel_hp,
                "AGENT_MDX_BASE": sentinel_hp,
                "HTTP_PROXY": sentinel_url,
                "HTTPS_PROXY": sentinel_url,
                "ALL_PROXY": sentinel_url,
                "http_proxy": sentinel_url,
                "https_proxy": sentinel_url,
                "all_proxy": sentinel_url,
                "NO_PROXY": "127.0.0.1,localhost",
                "no_proxy": "127.0.0.1,localhost",
            }
        )
        if extra:
            for k, v in extra.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        return env

    def run(
        self,
        args: list[str],
        *,
        stdin: bytes | str | None = None,
        env: dict[str, str | None] | None = None,
        cwd: pathlib.Path | str | None = None,
        timeout: float = 20.0,
    ) -> CliResult:
        """Execute the CLI directly in its own process group, killing the entire group on timeout."""
        argv = cli_argv() + list(args)
        inp = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
        t0 = time.monotonic()
        popen_kw: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": self.build_env(env),
            "cwd": str(cwd or self.workdir),
        }
        if os.name == "nt":
            popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kw["start_new_session"] = True
        proc = subprocess.Popen(argv, **popen_kw)
        pstart = read_proc_start(proc.pid) or ""
        try:
            out, err = proc.communicate(input=inp, timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    pass
                wait_until(lambda: proc.poll() is not None, timeout=1.0, interval=0.02)
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
            if proc.poll() is None:
                kill_exact_process(proc.pid, pstart, timeout=1.0)
            proc.communicate()
            raise
        return CliResult(
            returncode=proc.returncode,
            stdout=out.decode("utf-8", errors="replace"),
            stderr=err.decode("utf-8", errors="replace"),
            argv=argv,
            elapsed_s=time.monotonic() - t0,
        )

    def spawn_fake_proxy_sleeper(self) -> tuple[int, str]:
        """Spawn a dedicated sleeper process owned by this fixture (never reuse pytest's own PID)."""
        popen_kw: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "env": self.build_env(),
            "cwd": str(self.workdir),
        }
        if os.name == "nt":
            popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kw["start_new_session"] = True
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", "import time; time.sleep(300)"],
            **popen_kw,
        )
        pstart = read_proc_start(proc.pid)
        if not pstart:
            proc.terminate()
            proc.wait(timeout=2.0)
            raise RuntimeError(f"failed to read proc_start for sleeper pid {proc.pid}")
        register_tracked_root(proc.pid, pstart)
        self._sleepers.append((proc, proc.pid, pstart))
        return proc.pid, pstart

    def store_cell(
        self,
        *,
        name: str,
        mesh_id: str,
        instance_id: str,
        key: str,
        mesh_name: str,
        base: str | None = None,
        make_default: bool = False,
    ) -> pathlib.Path:
        """Create a valid stored cell key + sidecar (and optional cells.json default) on disk."""
        cell_dir = mkdir_private(self.state_a4sx / "keys" / "cells" / mesh_id)
        key_path = write_private_text(cell_dir / f"{name}.key", key + "\n")
        meta: dict[str, Any] = {
            "v": 1,
            "scopes": ["mesh:join"],
            "meshes": [mesh_id],
            "cells": [instance_id],
            "name": name,
            "instance_id": instance_id,
            "mesh_name": mesh_name,
            "created": "2026-12-18T00:00:00Z",
        }
        if base is not None:
            meta["base"] = base
        write_private_text(cell_dir / f"{name}.json", json.dumps(meta, indent=2) + "\n")
        if make_default:
            cells_json = self.state_a4sx / "cells.json"
            existing = json.loads(cells_json.read_text(encoding="utf-8")) if cells_json.exists() else {"v": 1, "cells": []}
            entry = {
                "name": name,
                "instance_id": instance_id,
                "mesh_id": mesh_id,
                "mesh_name": mesh_name,
                "base": base,
                "key": f"{mesh_id}/{name}",
                "created": "2026-12-18T00:00:00Z",
                "needs_approval": False,
            }
            existing["cells"] = [c for c in existing.get("cells", []) if c.get("instance_id") != instance_id] + [entry]
            existing["default"] = {
                "base": base,
                "mesh_id": mesh_id,
                "name": name,
                "instance_id": instance_id,
            }
            write_private_text(cells_json, json.dumps(existing, indent=2) + "\n")
        return key_path

    def write_proxy_state(
        self,
        *,
        instance_id: str,
        port: int,
        token: str,
        cell: str,
        mesh_id: str,
        pid: int | None = None,
        proc_start: str | None = None,
    ) -> pathlib.Path:
        """Write `<state>/a4sx/attach/cells/<iid>.json` backed by a dedicated sleeper PID."""
        if pid is None:
            use_pid, use_start = self.spawn_fake_proxy_sleeper()
        else:
            use_pid = pid
            use_start = read_proc_start(use_pid) if proc_start is None else proc_start
            if not use_start:
                raise RuntimeError(f"could not read proc_start for pid {use_pid}")
        st = {
            "v": 1,
            "pid": use_pid,
            "proc_start": use_start,
            "port": int(port),
            "token": token,
            "cell": cell,
            "mesh_id": mesh_id,
            "instance_id": instance_id,
            "started_at": "2026-12-18T00:00:00Z",
            "day0_ws": False,
        }
        return write_private_text(self.attach_dir / "cells" / f"{instance_id}.json", json.dumps(st) + "\n")

    def write_binding(
        self,
        *,
        session_id: str,
        cell: str,
        instance_id: str,
        mesh_id: str,
        mesh_name: str,
        cwd: str | None = None,
        seq: int = 10,
    ) -> pathlib.Path:
        """Write or update `<state>/a4sx/attach/bindings.json` for `session_id`."""
        path = self.attach_dir / "bindings.json"
        doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"v": 1, "sessions": {}}
        doc.setdefault("sessions", {})[session_id] = {
            "cell": cell,
            "mesh_id": mesh_id,
            "mesh_name": mesh_name,
            "instance_id": instance_id,
            "cwd": cwd if cwd is not None else str(self.workdir),
            "seq": seq,
            "bound_at": "2026-12-18T00:00:00Z",
        }
        return write_private_text(path, json.dumps(doc) + "\n")

    def install_fake_claude(
        self,
        *,
        rc: int = 0,
        stdout: str = "",
        stderr: str = "",
    ) -> tuple[pathlib.Path, pathlib.Path]:
        """Install a fake `claude` CLI in a private temp bin dir that logs its arguments."""
        bin_dir = mkdir_private(self.tmp_path / "fake-claude-bin")
        log_path = self.tmp_path / "fake-claude.log"
        exe = bin_dir / ("claude.cmd" if os.name == "nt" else "claude")
        if os.name == "nt":
            py_helper = bin_dir / "fake_claude_impl.py"
            py_helper.write_text(
                "import sys\n"
                f"open({str(log_path)!r}, 'a', encoding='utf-8').write(' '.join(sys.argv[1:]) + '\\n')\n"
                f"sys.stdout.write({stdout!r})\n"
                f"sys.stderr.write({stderr!r})\n"
                f"sys.exit({rc})\n",
                encoding="utf-8",
            )
            exe.write_text(f'@"{sys.executable}" -I "{py_helper}" %*\r\n', encoding="utf-8")
        else:
            exe.write_text(
                f"#!{sys.executable} -I\n"
                "import sys\n"
                f"open({str(log_path)!r}, 'a', encoding='utf-8').write(' '.join(sys.argv[1:]) + '\\n')\n"
                f"sys.stdout.write({stdout!r})\n"
                f"sys.stderr.write({stderr!r})\n"
                f"sys.exit({rc})\n",
                encoding="utf-8",
            )
            os.chmod(exe, 0o755)
        return bin_dir, log_path

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            reap_claim_pollers(self.attach_dir)
        finally:
            for proc, pid, pstart in self._sleepers:
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1.0)
                    except (OSError, subprocess.TimeoutExpired):
                        try:
                            proc.kill()
                            proc.wait(timeout=1.0)
                        except (OSError, subprocess.TimeoutExpired):
                            kill_exact_process(pid, pstart, timeout=1.0)
            self._sleepers.clear()
            self.closed_port.close()
            self.base_sentinel.close()

    def __enter__(self) -> IsolatedCliEnv:
        return self

    def __exit__(self, exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()
        if exc_type is None:
            hits = self.base_sentinel.hits()
            assert hits == [], f"Unexpected connection(s) to pinned base/proxy sentinel: {hits}"


def reap_claim_pollers(attach_dir: pathlib.Path) -> None:
    """Safely terminate any detached claim poller recorded in `attach/claims/*.json`.

    Verifies exact `(poller_pid, poller_start)` AND (on Linux) `--_poll` in `/proc/<pid>/cmdline`
    before sending any signal so a reused PID is never signalled.
    """
    claims_dir = attach_dir / "claims"
    if not claims_dir.is_dir():
        return
    targets: list[tuple[int, str]] = []
    for path in claims_dir.glob("*.json"):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        pid = doc.get("poller_pid")
        pstart = doc.get("poller_start")
        if not (isinstance(pid, int) and not isinstance(pid, bool) and pid > 1 and pid != os.getpid()):
            continue
        if not (isinstance(pstart, str) and pstart):
            continue
        if read_proc_start(pid) != pstart:
            continue
        if sys.platform.startswith("linux"):
            argv = read_proc_cmdline(pid)
            if not argv or "--_poll" not in argv:
                continue
        targets.append((pid, pstart))
    for pid, pstart in targets:
        kill_exact_process(pid, pstart, timeout=2.0)


def _own_ancestor_pids() -> set[int]:
    anc: set[int] = {os.getpid()}
    if not sys.platform.startswith("linux"):
        return anc
    pid = os.getpid()
    for _ in range(64):
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
                s = f.read()
            ppid = int(s[s.rindex(")") + 2:].split(" ")[1])
        except (OSError, ValueError, IndexError):
            break
        if ppid <= 1 or ppid in anc:
            break
        anc.add(ppid)
        pid = ppid
    return anc


def _read_linux_ppid_start(pid: int) -> tuple[int | None, str | None]:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            s = f.read()
        fields = s[s.rindex(")") + 2:].split(" ")
        return int(fields[1]), fields[19]
    except (OSError, ValueError, IndexError):
        return None, None


def has_tracked_contract_state() -> bool:
    with _TRACKED_TMP_LOCK:
        return bool(_TRACKED_TMP_DIRS or _TRACKED_ROOTS)


def find_surviving_tmp_processes(tmp_dirs: set[str] | None = None) -> list[dict[str, Any]]:
    """Scan `/proc` on Linux for live survivors via argv, cwd, and subreaper/pytest descendants.

    Never reads other processes' `/proc/*/environ` (which can hold secrets on a shared host).
    """
    if not sys.platform.startswith("linux"):
        return []
    with _TRACKED_TMP_LOCK:
        needles = sorted(tmp_dirs if tmp_dirs is not None else _TRACKED_TMP_DIRS)
        tracked_roots = dict(_TRACKED_ROOTS)
    if not needles and not tracked_roots:
        return []
    my_uid = os.getuid()
    ignore = _own_ancestor_pids()
    survivors: list[dict[str, Any]] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return []

    parents: dict[int, int] = {}
    starts: dict[int, str] = {}
    same_uid_pids: list[int] = []
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        pdir = f"/proc/{pid}"
        try:
            if os.stat(pdir).st_uid != my_uid:
                continue
        except OSError:
            continue
        ppid, pstart = _read_linux_ppid_start(pid)
        if ppid is not None and pstart is not None:
            parents[pid] = ppid
            starts[pid] = pstart
            same_uid_pids.append(pid)

    live_tracked_roots = {pid for pid, pstart in tracked_roots.items() if starts.get(pid) == pstart}
    descendant_roots = set(live_tracked_roots)

    for pid in same_uid_pids:
        if pid in ignore:
            continue
        matched_in: list[str] = []
        if pid in live_tracked_roots:
            matched_in.append(f"tracked_root:{pid}")
        else:
            cur = pid
            seen: set[int] = set()
            while cur in parents and cur not in seen:
                seen.add(cur)
                nxt = parents[cur]
                if nxt in descendant_roots:
                    matched_in.append(f"descendant_of:{nxt}")
                    break
                if nxt <= 1:
                    break
                cur = nxt

        cmdline = read_proc_cmdline(pid) or []
        cmd_str = " ".join(cmdline)
        cwd = ""
        try:
            cwd = os.path.realpath(os.readlink(f"/proc/{pid}/cwd"))
        except OSError:
            pass
        for needle in needles:
            if needle in cmd_str:
                matched_in.append(f"cmdline:{needle}")
            elif cwd and (cwd == needle or cwd.startswith(needle + os.sep)):
                matched_in.append(f"cwd:{needle}")
        if matched_in:
            survivors.append({"pid": pid, "cmdline": cmdline, "cwd": cwd, "matched": matched_in})
    return survivors
