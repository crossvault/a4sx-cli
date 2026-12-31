"""Which ipc-proxy implementation a conformance scenario runs (Go ipc-proxy M0, conformance plan §2.1).

`A4SX_IPC_PROXY_IMPL` = `py` (default) | `go` | `both`. `go` needs `A4SX_IPC_PROXY_BIN`, the path of an executable
Go build; without one every `go` case is skipped with the reason, never failed. `A4SX_IPC_PROXY_PY` points `py` at
another copy of ipc_proxy.py (an in-flight branch's, say); the default is this checkout's. A path there that doesn't
end in .py is an a4sx BINARY (the binary route, CLI 0.59.192: tools/build_binary.py), whose Python proxy is its hidden
`__ipc-proxy` subcommand: `py` then runs the frozen proxy. Nothing here imports
`cli/ipc_proxy.py`: a scenario sees only the process boundary, so the same scenario can run against either binary.

Pure data and argv building, no pytest import, so the selector and the self-tests can use it as is.
"""
from __future__ import annotations

import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PY_PROXY = ROOT / "cli" / "ipc_proxy.py"
IMPL_ENV = "A4SX_IPC_PROXY_IMPL"
BIN_ENV = "A4SX_IPC_PROXY_BIN"
PY_ENV = "A4SX_IPC_PROXY_PY"
IMPLS = ("py", "go")


def selected(env=None):
    """The implementations this run covers, in a stable order. An unknown value is a usage error (ValueError), so
    a typo never silently runs nothing."""
    env = os.environ if env is None else env
    v = (env.get(IMPL_ENV) or "py").strip()
    if v == "both":
        return IMPLS
    if v in IMPLS:
        return (v,)
    raise ValueError(f"{IMPL_ENV}={v!r}: use py, go or both")


def go_binary(env=None):
    """The Go binary's path when it is a usable executable file, else None."""
    env = os.environ if env is None else env
    p = env.get(BIN_ENV)
    if not p:
        return None
    p = os.path.abspath(p)
    return p if os.path.isfile(p) and os.access(p, os.X_OK) else None


def py_proxy(env=None):
    env = os.environ if env is None else env
    return pathlib.Path(os.path.abspath(env[PY_ENV])) if env.get(PY_ENV) else PY_PROXY


def unavailable(impl, env=None):
    """None when `impl` can run here, else the skip reason (one line)."""
    if impl == "py":
        p = py_proxy(env)
        return None if p.is_file() else f"{p} is missing"
    if impl == "go":
        return None if go_binary(env) else f"no Go ipc-proxy: set {BIN_ENV} to an executable build"
    return f"unknown ipc-proxy implementation {impl!r}"


def proxy_cmd(impl, env=None):
    """argv prefix that starts implementation `impl`: the subcommand and its flags follow."""
    if impl == "py":
        p = py_proxy(env)
        return [str(p), "__ipc-proxy"] if p.suffix != ".py" else [sys.executable, str(p)]
    if impl == "go":
        b = go_binary(env)
        if b is None:
            raise RuntimeError(unavailable("go", env))
        return [b]
    raise ValueError(f"unknown ipc-proxy implementation {impl!r}")


_MESH = {}


def speaks_mesh(impl, env=None):
    """Does implementation `impl` speak a mesh protocol (`mesh-capabilities` lists one)? Asked once per binary; an
    implementation that can't run here counts as speaking it (its own skip reason applies instead)."""
    if unavailable(impl, env):
        return True
    cmd = tuple(proxy_cmd(impl, env))
    if cmd not in _MESH:
        import json
        import subprocess
        try:
            r = subprocess.run(list(cmd) + ["mesh-capabilities"], capture_output=True, text=True, timeout=30)
            _MESH[cmd] = bool(json.loads(r.stdout).get("mesh"))
        except (OSError, ValueError, subprocess.SubprocessError, AttributeError):
            _MESH[cmd] = True   # unknown: let the scenario run and say what is wrong
    return _MESH[cmd]


def pairs(impls):
    """Every (a, b) combination of the selected implementations: (py, py) today; under `both` also the two mixed
    pairs (py, go) and (go, py), which check the wire (coexistence.md §4), and (go, go)."""
    return tuple((a, b) for a in impls for b in impls)
