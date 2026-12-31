"""Real OS ancestor host processes (`ClaudeHost` and `OutsideHost`) with subreaper & full descendant cleanup."""
from __future__ import annotations

import base64
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time
from typing import Any

from tests.cli_contract.env import (
    CliResult,
    IsolatedCliEnv,
    cli_argv,
    kill_exact_process,
    mkdir_private,
    read_proc_start,
    register_tracked_root,
    wait_until,
)

_POLL_STEP_MAX_S = 0.05

# Shared host daemon script used by both `ClaudeHost` (argv contains `@anthropic-ai/claude-code`)
# and `OutsideHost` (double-forked on POSIX so its parent chain has zero `claude` ancestors).
_HOST_DAEMON_SCRIPT = r'''
import base64
import ctypes
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

active_procs = []
active_lock = threading.Lock()
shutdown_ev = threading.Event()
_srv_ref = [None]


def enable_subreaper():
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None)
            libc.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
        except Exception:
            pass


def _read_linux_stat(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            s = f.read()
        fields = s[s.rindex(")") + 2:].split(" ")
        return int(fields[1]), fields[19]
    except (OSError, ValueError, IndexError):
        return None, None


def _kill_proc_group(proc):
    if os.name != "nt":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
    try:
        proc.terminate()
    except OSError:
        pass


def _hard_kill_proc_group(proc):
    if os.name != "nt":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _reap_all_linux_descendants():
    if not sys.platform.startswith("linux"):
        return
    me = os.getpid()
    my_uid = os.getuid()
    for sig_name in ("SIGTERM", "SIGKILL"):
        sig = getattr(signal, sig_name, signal.SIGTERM)
        parents = {}
        starts = {}
        try:
            names = os.listdir("/proc")
        except OSError:
            return
        for n in names:
            if not n.isdigit():
                continue
            pid = int(n)
            if pid == me:
                continue
            try:
                if os.stat(f"/proc/{pid}").st_uid != my_uid:
                    continue
            except OSError:
                continue
            ppid, start = _read_linux_stat(pid)
            if ppid is not None and start is not None:
                parents[pid] = ppid
                starts[pid] = start
        descendants = []
        for pid in list(parents):
            cur = pid
            seen = set()
            while cur in parents and cur not in seen:
                seen.add(cur)
                nxt = parents[cur]
                if nxt == me:
                    descendants.append((pid, starts[pid]))
                    break
                if nxt <= 1:
                    break
                cur = nxt
        if not descendants:
            return
        for pid, start in descendants:
            _, cur_start = _read_linux_stat(pid)
            if cur_start == start:
                try:
                    os.kill(pid, sig)
                except OSError:
                    pass
        deadline = time.monotonic() + (1.0 if sig_name == "SIGTERM" else 0.5)
        while time.monotonic() < deadline:
            alive = False
            for pid, start in descendants:
                try:
                    os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    pass
                _, cur_start = _read_linux_stat(pid)
                if cur_start == start:
                    alive = True
            if not alive:
                return
            time.sleep(0.02)


def _request_shutdown(*_args):
    shutdown_ev.set()
    srv = _srv_ref[0]
    if srv is not None:
        try:
            srv.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            srv.close()
        except OSError:
            pass


def _popen_kwargs(env, cwd):
    kw = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
        "cwd": cwd,
    }
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kw["start_new_session"] = True
    return kw


def send_json(conn, obj, send_lock):
    raw = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
    with send_lock:
        try:
            conn.sendall(raw)
        except OSError:
            pass


def handle_stream(conn, rfile, req):
    send_lock = threading.Lock()
    proc = subprocess.Popen(req["argv"], **_popen_kwargs(req["env"], req["cwd"]))
    with active_lock:
        active_procs.append(proc)
    send_json(conn, {"op": "started", "pid": proc.pid}, send_lock)

    def pump(pipe, op_name):
        try:
            while True:
                chunk = pipe.read1(65536) if hasattr(pipe, "read1") else pipe.read(4096)
                if not chunk:
                    break
                send_json(conn, {"op": op_name, "b64": base64.b64encode(chunk).decode("ascii")}, send_lock)
        except OSError:
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    t_out = threading.Thread(target=pump, args=(proc.stdout, "stdout"), daemon=True)
    t_err = threading.Thread(target=pump, args=(proc.stderr, "stderr"), daemon=True)
    t_out.start()
    t_err.start()

    def wait_proc():
        rc = proc.wait()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        with active_lock:
            if proc in active_procs:
                active_procs.remove(proc)
        send_json(conn, {"op": "exit", "rc": rc}, send_lock)

    t_wait = threading.Thread(target=wait_proc, daemon=True)
    t_wait.start()

    try:
        while True:
            line = rfile.readline()
            if not line:
                break
            cmd = json.loads(line.decode("utf-8"))
            op = cmd.get("op")
            if op == "stdin" and proc.stdin is not None:
                try:
                    proc.stdin.write(base64.b64decode(cmd["b64"]))
                    proc.stdin.flush()
                except OSError:
                    pass
            elif op == "eof" and proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
                proc.stdin = None
            elif op == "terminate":
                _kill_proc_group(proc)
    except (OSError, ValueError):
        pass
    finally:
        t_wait.join(timeout=5.0)
        if proc.poll() is None:
            _kill_proc_group(proc)
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                _hard_kill_proc_group(proc)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass


def handle_conn(conn, srv):
    try:
        rfile = conn.makefile("rb")
        first = rfile.readline()
        if not first:
            return
        req = json.loads(first.decode("utf-8"))
        mode = req.get("mode")
        if mode == "shutdown":
            try:
                conn.sendall(b'{"ok":true}\n')
            except OSError:
                pass
            _request_shutdown()
            return
        if mode == "run":
            stdin_b64 = req.get("stdin_b64")
            inp = base64.b64decode(stdin_b64) if stdin_b64 is not None else None
            proc = subprocess.Popen(req["argv"], **_popen_kwargs(req["env"], req["cwd"]))
            with active_lock:
                active_procs.append(proc)
            try:
                out, err = proc.communicate(input=inp, timeout=float(req.get("timeout", 20.0)))
            except subprocess.TimeoutExpired:
                _kill_proc_group(proc)
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    _hard_kill_proc_group(proc)
                out, err = proc.communicate()
                conn.sendall((json.dumps({"op": "error", "error": "TimeoutExpired"}) + "\n").encode("utf-8"))
                return
            finally:
                with active_lock:
                    if proc in active_procs:
                        active_procs.remove(proc)
            ans = {
                "rc": proc.returncode,
                "stdout_b64": base64.b64encode(out).decode("ascii"),
                "stderr_b64": base64.b64encode(err).decode("ascii"),
            }
            conn.sendall((json.dumps(ans, separators=(",", ":")) + "\n").encode("utf-8"))
            return
        if mode == "stream":
            handle_stream(conn, rfile, req)
    except Exception as e:
        try:
            conn.sendall((json.dumps({"op": "error", "error": repr(e)}) + "\n").encode("utf-8"))
        except OSError:
            pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    enable_subreaper()
    signal.signal(signal.SIGTERM, _request_shutdown)
    signal.signal(signal.SIGINT, _request_shutdown)
    ready_file = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] != "-" else None
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    srv.settimeout(0.05)
    _srv_ref[0] = srv
    port = srv.getsockname()[1]
    info = json.dumps({"pid": os.getpid(), "port": port}) + "\n"
    if ready_file:
        tmp_path = ready_file + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(info)
        os.replace(tmp_path, ready_file)
    else:
        sys.stdout.write(info)
        sys.stdout.flush()

    try:
        while not shutdown_ev.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_conn, args=(conn, srv), daemon=True).start()
    finally:
        with active_lock:
            procs = list(active_procs)
        for p in procs:
            if p.poll() is None:
                _kill_proc_group(p)
        deadline = time.monotonic() + 1.5
        for p in procs:
            if p.poll() is None:
                rem = max(0.05, deadline - time.monotonic())
                try:
                    p.wait(timeout=rem)
                except subprocess.TimeoutExpired:
                    _hard_kill_proc_group(p)
                    try:
                        p.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        pass
        _reap_all_linux_descendants()


if __name__ == "__main__":
    main()
'''

_DOUBLE_FORK_LAUNCHER = r'''
import os
import sys

script = sys.argv[1]
ready = sys.argv[2]

pid = os.fork()
if pid > 0:
    os._exit(0)
os.setsid()
pid2 = os.fork()
if pid2 > 0:
    os._exit(0)

devnull = os.open(os.devnull, os.O_RDWR)
os.dup2(devnull, 0)
os.dup2(devnull, 1)
os.dup2(devnull, 2)
if devnull > 2:
    os.close(devnull)

os.execv(sys.executable, [sys.executable, "-I", script, ready])
'''


class HostedStream:
    """Interactive stdio stream for a CLI subprocess running under `ClaudeHost` or `OutsideHost`."""

    def __init__(self, conn: socket.socket):
        self._conn = conn
        self._send_lock = threading.Lock()
        self._cond = threading.Condition()
        self._stdout_buf = bytearray()
        self._stderr_buf = bytearray()
        self._child_pid: int | None = None
        self._exit_rc: int | None = None
        self._closed = False
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        try:
            rfile = self._conn.makefile("rb")
            while True:
                line = rfile.readline()
                if not line:
                    break
                msg = json.loads(line.decode("utf-8"))
                op = msg.get("op")
                with self._cond:
                    if op == "started":
                        self._child_pid = int(msg["pid"])
                    elif op == "stdout":
                        self._stdout_buf.extend(base64.b64decode(msg["b64"]))
                    elif op == "stderr":
                        self._stderr_buf.extend(base64.b64decode(msg["b64"]))
                    elif op == "exit":
                        self._exit_rc = int(msg["rc"])
                        self._cond.notify_all()
                        break
                    self._cond.notify_all()
        except (OSError, ValueError):
            pass
        finally:
            with self._cond:
                self._closed = True
                self._cond.notify_all()

    def _send(self, obj: dict[str, Any]) -> None:
        raw = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        with self._send_lock:
            try:
                self._conn.sendall(raw)
            except OSError:
                pass

    def wait_started(self, timeout: float = 5.0) -> int:
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._child_pid is None and not self._closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("HostedStream child did not start in time")
                self._cond.wait(min(rem, _POLL_STEP_MAX_S))
            if self._child_pid is None:
                raise RuntimeError("HostedStream closed before child started")
            return self._child_pid

    def send_bytes(self, data: bytes) -> None:
        self._send({"op": "stdin", "b64": base64.b64encode(data).decode("ascii")})

    def send_json_line(self, obj: dict[str, Any]) -> None:
        self.send_bytes((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))

    def close_stdin(self) -> None:
        self._send({"op": "eof"})

    def terminate(self) -> None:
        self._send({"op": "terminate"})

    def stdout_so_far(self) -> str:
        with self._cond:
            return self._stdout_buf.decode("utf-8", errors="replace")

    def stderr_so_far(self) -> str:
        with self._cond:
            return self._stderr_buf.decode("utf-8", errors="replace")

    def read_line(self, timeout: float = 5.0) -> str:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                idx = self._stdout_buf.find(b"\n")
                if idx != -1:
                    raw = bytes(self._stdout_buf[:idx])
                    del self._stdout_buf[: idx + 1]
                    return raw.decode("utf-8", errors="replace")
                if self._exit_rc is not None or self._closed:
                    raise EOFError(
                        f"stream ended before newline (rc={self._exit_rc}, "
                        f"remaining_stdout={bytes(self._stdout_buf)!r}, stderr={bytes(self._stderr_buf)!r})"
                    )
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(
                        f"timed out waiting for stdout line (remaining_stdout={bytes(self._stdout_buf)!r}, "
                        f"stderr={bytes(self._stderr_buf)!r})"
                    )
                self._cond.wait(min(rem, _POLL_STEP_MAX_S))

    def read_json_line(self, timeout: float = 5.0) -> dict[str, Any]:
        line = self.read_line(timeout=timeout)
        try:
            obj = json.loads(line)
        except ValueError as e:
            raise AssertionError(f"Expected JSON line, got {line!r}: {e}") from e
        if not isinstance(obj, dict):
            raise AssertionError(f"Expected JSON object line, got {obj!r}")
        return obj

    def wait_exit(self, timeout: float = 5.0) -> int:
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._exit_rc is None and not self._closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(
                        f"timed out waiting for child exit (stdout={bytes(self._stdout_buf)!r}, "
                        f"stderr={bytes(self._stderr_buf)!r})"
                    )
                self._cond.wait(min(rem, _POLL_STEP_MAX_S))
            if self._exit_rc is None:
                raise RuntimeError("stream closed without exit status")
            return self._exit_rc

    def close(self) -> None:
        try:
            self.terminate()
        finally:
            try:
                self._conn.close()
            except OSError:
                pass


class _BaseHost:
    """Common RPC client for `ClaudeHost` and `OutsideHost`."""

    cli_env: IsolatedCliEnv
    pid: int
    port: int
    proc_start: str
    _streams: list[HostedStream]
    _closed: bool

    @property
    def host_header(self) -> str:
        return f"{self.pid}:{self.proc_start}"

    def run(
        self,
        args: list[str],
        *,
        stdin: bytes | str | None = None,
        env: dict[str, str | None] | None = None,
        cwd: pathlib.Path | str | None = None,
        timeout: float = 20.0,
    ) -> CliResult:
        argv = cli_argv() + list(args)
        inp = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
        payload = {
            "mode": "run",
            "argv": argv,
            "env": self.cli_env.build_env(env),
            "cwd": str(cwd or self.cli_env.workdir),
            "stdin_b64": base64.b64encode(inp).decode("ascii") if inp is not None else None,
            "timeout": timeout,
        }
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout + 5.0) as conn:
            conn.settimeout(timeout + 5.0)
            conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
            rfile = conn.makefile("rb")
            line = rfile.readline()
        if not line:
            raise RuntimeError(f"{type(self).__name__} returned empty response")
        ans = json.loads(line.decode("utf-8"))
        if "error" in ans:
            raise RuntimeError(f"{type(self).__name__} run error: {ans['error']}")
        return CliResult(
            returncode=int(ans["rc"]),
            stdout=base64.b64decode(ans["stdout_b64"]).decode("utf-8", errors="replace"),
            stderr=base64.b64decode(ans["stderr_b64"]).decode("utf-8", errors="replace"),
            argv=argv,
            elapsed_s=time.monotonic() - t0,
        )

    def spawn_stream(
        self,
        args: list[str],
        *,
        env: dict[str, str | None] | None = None,
        cwd: pathlib.Path | str | None = None,
    ) -> HostedStream:
        argv = cli_argv() + list(args)
        payload = {
            "mode": "stream",
            "argv": argv,
            "env": self.cli_env.build_env(env),
            "cwd": str(cwd or self.cli_env.workdir),
        }
        conn = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
        conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
        conn.settimeout(None)   # the reader waits as long as the child is quiet
        stream = HostedStream(conn)
        stream.wait_started(timeout=5.0)
        self._streams.append(stream)
        return stream

    def _send_shutdown(self) -> None:
        for s in self._streams:
            s.close()
        self._streams.clear()
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as conn:
                conn.sendall(b'{"mode":"shutdown"}\n')
                conn.recv(256)
        except OSError:
            pass


class ClaudeHost(_BaseHost):
    """Real OS process whose argv contains `@anthropic-ai/claude-code` and sets Linux subreaper."""

    def __init__(self, cli_env: IsolatedCliEnv, name: str = "host1"):
        self.cli_env = cli_env
        pkg_dir = mkdir_private(cli_env.tmp_path / f"cc-{name}" / "@anthropic-ai" / "claude-code")
        self._script = pkg_dir / "host.py"
        self._script.write_text(_HOST_DAEMON_SCRIPT, encoding="utf-8")
        popen_kw: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": cli_env.build_env(),
        }
        if os.name == "nt":
            popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kw["start_new_session"] = True
        self._proc = subprocess.Popen([sys.executable, "-I", str(self._script)], **popen_kw)
        assert self._proc.stdout is not None
        ready_line = self._proc.stdout.readline()
        if not ready_line:
            err = self._proc.stderr.read().decode("utf-8", errors="replace") if self._proc.stderr else ""
            raise RuntimeError(f"ClaudeHost failed to start: {err}")
        info = json.loads(ready_line.decode("utf-8"))
        self.pid = int(info["pid"])
        self.port = int(info["port"])
        pstart = read_proc_start(self.pid)
        if not pstart:
            raise RuntimeError(f"ClaudeHost could not read proc_start for pid {self.pid}")
        self.proc_start = pstart
        register_tracked_root(self.pid, self.proc_start)
        self._streams = []
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._send_shutdown()
        try:
            self._proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            kill_exact_process(self.pid, self.proc_start, timeout=2.0)
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=1.0)

    def __enter__(self) -> ClaudeHost:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class OutsideHost(_BaseHost):
    """Host process detached from pytest's ancestor chain (double-forked on POSIX).

    Guarantees ZERO `claude` ancestors above spawned CLI processes even when `pytest`
    itself runs inside a Claude Code session.
    """

    def __init__(self, cli_env: IsolatedCliEnv, name: str = "outside"):
        self.cli_env = cli_env
        host_dir = mkdir_private(cli_env.tmp_path / f"outside-{name}")
        self._script = host_dir / "outside_host.py"
        self._script.write_text(_HOST_DAEMON_SCRIPT, encoding="utf-8")
        self._ready = host_dir / "ready.json"
        self._proc: subprocess.Popen[bytes] | None = None

        if os.name != "nt":
            launcher = host_dir / "double_fork.py"
            launcher.write_text(_DOUBLE_FORK_LAUNCHER, encoding="utf-8")
            subprocess.run(
                [sys.executable, "-I", str(launcher), str(self._script), str(self._ready)],
                env=cli_env.build_env(),
                cwd=str(cli_env.workdir),
                timeout=10.0,
                check=True,
            )
            if not wait_until(lambda: self._ready.is_file(), timeout=5.0, interval=0.01):
                raise RuntimeError("OutsideHost daemon did not write ready file in time")
            info = json.loads(self._ready.read_text(encoding="utf-8"))
        else:
            popen_kw: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "env": cli_env.build_env(),
                "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
            }
            self._proc = subprocess.Popen(
                [sys.executable, "-I", str(self._script), str(self._ready)],
                **popen_kw,
            )
            if not wait_until(lambda: self._ready.is_file(), timeout=5.0, interval=0.01):
                raise RuntimeError("OutsideHost daemon did not write ready file in time")
            info = json.loads(self._ready.read_text(encoding="utf-8"))

        self.pid = int(info["pid"])
        self.port = int(info["port"])
        pstart = read_proc_start(self.pid)
        if not pstart:
            raise RuntimeError(f"OutsideHost could not read proc_start for pid {self.pid}")
        self.proc_start = pstart
        register_tracked_root(self.pid, self.proc_start)
        self._streams = []
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._send_shutdown()
        if not wait_until(lambda: read_proc_start(self.pid) != self.proc_start, timeout=3.0, interval=0.02):
            kill_exact_process(self.pid, self.proc_start, timeout=2.0)
        if self._proc is not None:
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=1.0)

    def __enter__(self) -> OutsideHost:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
