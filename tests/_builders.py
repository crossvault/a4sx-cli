"""Shared, opt-in test builder helpers for collector and CLI suites.

Foundation for deduplicating repeated test scaffolding (create_app/Settings setup,
httpx Stripe HTTP error stubs, and importlib CLI module loading) across tests/ without
introducing autouse side effects or dropping assertions.
"""
from __future__ import annotations

import dataclasses
import importlib.util
import pathlib
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


_CODE: dict[tuple, object] = {}


def _exec_module(spec, mod, path: pathlib.Path) -> None:
    """Run a file of this checkout with one compiled code for all copies of it. Every copy keeps its own globals, functions
    and classes; only the unchangeable code is shared. A further copy of cli/amdx.py costs 2 MB that way instead of 11, and
    an xdist worker holds about a hundred of them."""
    if not path.is_relative_to(REPO_ROOT) or not hasattr(spec.loader, "get_code"):
        spec.loader.exec_module(mod)
        return
    st = path.stat()
    key = (str(path), st.st_mtime_ns, st.st_size, st.st_ino)
    if key not in _CODE:
        _CODE[key] = spec.loader.get_code(spec.name)
    exec(_CODE[key], mod.__dict__)


def load_python_module(
    rel_path: str | pathlib.Path,
    module_name: str,
    *,
    cache: bool = True,
    register: bool | None = None,
):
    """Load a standalone Python script (e.g. `cli/amdx.py`, `cli/ipc_proxy.py`) cleanly via
    `importlib.util.spec_from_file_location`, optionally reusing or registering in `sys.modules`."""
    if cache and module_name in sys.modules:
        return sys.modules[module_name]
    p = pathlib.Path(rel_path)
    path = p if p.is_absolute() else REPO_ROOT / p
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {module_name!r} from {path}")
    mod = importlib.util.module_from_spec(spec)
    should_register = cache if register is None else register
    if should_register:
        sys.modules[module_name] = mod
    try:
        _exec_module(spec, mod, path)
    except BaseException:
        if should_register and sys.modules.get(module_name) is mod:
            sys.modules.pop(module_name, None)
        raise
    return mod


def _go_source_fingerprint(mod_dir: pathlib.Path) -> str:
    """Fast deterministic fingerprint of Go module sources for test binary caching."""
    import hashlib
    h = hashlib.sha256()
    for name in ("go.mod", "go.sum"):
        p = mod_dir / name
        if p.is_file():
            st = p.stat()
            h.update(f"{name}:{st.st_size}:{st.st_mtime_ns}\n".encode())
    for p in sorted(mod_dir.rglob("*.go")):
        if p.name.endswith("_test.go"):
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        rel = p.relative_to(mod_dir).as_posix()
        h.update(f"{rel}:{st.st_size}:{st.st_mtime_ns}\n".encode())
    return h.hexdigest()[:16]


def build_go_binary(
    pkg: str,
    *,
    go_bin: str | None = None,
    bin_name: str | None = None,
    mod_dir: pathlib.Path | None = None,
    ldflags: str | None = None,
    extra_env: dict[str, str] | None = None,
    timeout: int = 600,
) -> pathlib.Path:
    """Build (or reuse from cross-process cache) a Go binary from ipcproxy-go.

    Avoids recompiling ./cmd/a4sx and ./cmd/a4sx-ipc-proxy across every Go-CLI test module
    and xdist/shard worker. Cache key includes source file mtimes/sizes, go binary path,
    package path, ldflags, and CGO_ENABLED.
    """
    import hashlib
    import os
    import shutil
    import subprocess
    import tempfile

    go_exe = go_bin or os.environ.get("A4SX_GO") or shutil.which("go")
    if not go_exe or not os.path.isfile(go_exe):
        raise FileNotFoundError("no Go toolchain (set A4SX_GO to a go binary)")

    mod = mod_dir or (REPO_ROOT / "ipcproxy-go")
    stem = bin_name or pkg.rstrip("/").rsplit("/", 1)[-1]
    if os.name == "nt" and not stem.endswith(".exe"):
        stem += ".exe"

    env = dict(os.environ)
    env.setdefault("GOTOOLCHAIN", "local")
    env.setdefault("CGO_ENABLED", "0")
    env.setdefault("GOFLAGS", "-mod=readonly")
    if extra_env:
        env.update(extra_env)

    fp = _go_source_fingerprint(mod)
    key_material = "|".join([
        fp,
        os.path.realpath(go_exe),
        pkg,
        ldflags or "",
        env.get("CGO_ENABLED", ""),
        env.get("GOOS", ""),
        env.get("GOARCH", ""),
    ])
    key = hashlib.sha256(key_material.encode("utf-8")).hexdigest()[:16]

    uid = getattr(os, "getuid", lambda: 0)()
    cache_root = pathlib.Path(
        os.environ.get("A4SX_TEST_GO_BIN_CACHE")
        or (pathlib.Path(tempfile.gettempdir()) / f"a4sx-pytest-gobin-{uid}")
    )
    cache_root.mkdir(parents=True, exist_ok=True)
    target = cache_root / f"{stem}-{key}"
    if target.is_file() and target.stat().st_size > 0:
        return target

    lock_path = cache_root / f"{stem}-{key}.lock"
    lock_fh = open(lock_path, "a+", encoding="utf-8")
    try:
        try:
            import fcntl
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass
        if target.is_file() and target.stat().st_size > 0:
            return target
        tmp_out = cache_root / f".{stem}-{key}-{os.getpid()}.tmp"
        cmd = [go_exe, "build"]
        if ldflags:
            cmd.extend(["-ldflags", ldflags])
        cmd.extend(["-o", str(tmp_out), pkg])
        r = subprocess.run(cmd, cwd=str(mod), capture_output=True, text=True, timeout=timeout, env=env)
        if r.returncode != 0:
            tmp_out.unlink(missing_ok=True)
            raise RuntimeError(f"go build {pkg} failed (rc={r.returncode}):\n{r.stderr[-4000:]}")
        os.replace(tmp_out, target)
        return target
    finally:
        try:
            import fcntl
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        except (ImportError, OSError):
            pass
        lock_fh.close()
