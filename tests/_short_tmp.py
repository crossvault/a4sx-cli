"""One shared, self-removing short temp dir for the tests (the suite left ~75k /tmp entries a day behind).

AF_UNIX socket paths are capped at ~104-108 bytes, and pytest's `tmp_path` is often too long for a socket a few levels
down, so many tests made their own `tempfile.mkdtemp(prefix=..., dir="/tmp")` and never removed it. Use this instead:

* the `short_tmp_dir` fixture (tests/conftest.py): a fresh short dir, removed at the test's teardown, pass or fail;
* `short_tmp()` from a helper that has no fixture at hand: made the same way and removed at the end of the test that
  is running (an autouse fixture in tests/conftest.py), or at the end of the session when no test is running (import
  time, a module/session-scoped fixture) or when `scope="session"` is asked for.

Every dir is `<base>/a4t-<random>`, made with `tempfile.mkdtemp` (0700, a fresh name), and removed with
`shutil.rmtree(path, ignore_errors=True)` on that exact path only: nothing else is ever swept. `<base>` is the
`tempfile` temp dir (it honours TMPDIR) while that stays short, else `/tmp`.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import tempfile
import threading

PREFIX = "a4t-"
_MAX_BASE = 40          # a longer TMPDIR (macOS /var/folders/...) would eat the socket path budget: use /tmp then

_lock = threading.Lock()
_test_dirs: list[str] = []      # removed at the end of the running test
_session_dirs: list[str] = []   # removed at the end of the session (pytest_unconfigure, then atexit)
_in_test = [False]


def base_dir() -> str:
    base = tempfile.gettempdir()
    if len(base) > _MAX_BASE and os.path.isdir("/tmp"):
        return "/tmp"
    return base


def make() -> str:
    """A new short dir, NOT registered: the caller removes it (see `remove`)."""
    return tempfile.mkdtemp(prefix=PREFIX, dir=base_dir())


def remove(path) -> None:
    """Remove exactly `path` (a dir this module made), whatever is left in it."""
    if path:
        shutil.rmtree(os.fspath(path), ignore_errors=True)


def short_tmp(scope: str = "auto") -> str:
    """A new short dir (a str path), removed at the end of the running test (`scope="auto"` inside a test,
    `"test"`), or at the end of the session (`"auto"` outside a test, `"session"`)."""
    if scope not in ("auto", "test", "session"):
        raise ValueError(f"short_tmp: unknown scope {scope!r}")
    d = make()
    with _lock:
        if scope == "test" or (scope == "auto" and _in_test[0]):
            _test_dirs.append(d)
        else:
            _session_dirs.append(d)
    return d


def short_tmp_path(scope: str = "auto") -> pathlib.Path:
    return pathlib.Path(short_tmp(scope))


def _begin_test() -> None:
    _in_test[0] = True


def _end_test() -> None:
    _in_test[0] = False
    with _lock:
        dirs, _test_dirs[:] = list(_test_dirs), []
    for d in reversed(dirs):
        remove(d)


def _end_session() -> None:
    _end_test()
    with _lock:
        dirs, _session_dirs[:] = list(_session_dirs), []
    for d in reversed(dirs):
        remove(d)


# A helper imported as `_short_tmp` (tests/ on sys.path) and as `tests._short_tmp` is two module objects: they share
# one registry, so the conftest teardown removes what either made.
def _share_state() -> None:
    import sys
    twin = sys.modules.get("_short_tmp" if __name__ != "_short_tmp" else "tests._short_tmp")
    if twin is not None and twin is not sys.modules.get(__name__) and hasattr(twin, "_session_dirs"):
        g = globals()
        for k in ("_lock", "_test_dirs", "_session_dirs", "_in_test"):
            g[k] = getattr(twin, k)


_share_state()
