"""The suite must not leave temp dirs behind (it left ~75k /tmp entries a day: a4t*, a4p*, b2r*, g2*, ipcscale*,
fake-echo-*, a4sx-pytest-claude-*, ...).

1. A lint: every `tempfile.mkdtemp(` / bare `TemporaryDirectory(` in tests/ is the shared helper (tests/_short_tmp.py:
   the `short_tmp_dir` fixture, `short_tmp()`), a `with` block, or sits in a function that removes it in a `finally:`
   (or after a fixture's `yield`). Anything else needs a line in tests/tmp_leak_allowlist.txt saying why.
2. A guard: a few former leakers run in a child pytest with a private TMPDIR; nothing new may remain in that TMPDIR,
   nor in /tmp under the names those files used to leak (a /tmp-hardcoded path never honours TMPDIR).
"""
from __future__ import annotations

import ast
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
ALLOWLIST = TESTS / "tmp_leak_allowlist.txt"
_HELPER = TESTS / "_short_tmp.py"
_CLEANUP_CALLS = {"rmtree", "cleanup", "rmdir"}


def _call_name(node: ast.AST) -> str:
    f = getattr(node, "func", None)
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ""


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | \
        {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}


def _cleans_up(nodes, var: str | None) -> bool:
    """A rmtree/cleanup/rmdir call (or tests._short_tmp's remove) on `var` (any, when the dir has no name)."""
    for top in nodes:
        for n in ast.walk(top):
            if not isinstance(n, ast.Call):
                continue
            name = _call_name(n)
            if name == "remove" and isinstance(n.func, ast.Attribute) and "_short_tmp" in _names_in(n.func.value):
                pass
            elif name not in _CLEANUP_CALLS:
                continue
            if var is None or var in _names_in(n):
                return True
    return False


def _func_cleans_up(fn: ast.AST, var: str | None) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, ast.Try) and n.finalbody and _cleans_up(n.finalbody, var):
            return True
    body = getattr(fn, "body", [])
    for i, stmt in enumerate(body):   # a fixture: the code after its `yield` runs at teardown, pass or fail
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, (ast.Yield, ast.YieldFrom)) \
                and _cleans_up(body[i + 1:], var):
            return True
    return False


def _target(call: ast.AST, parents: dict) -> str | None:
    """The name the dir is bound to (`d = mkdtemp()`, `self.d = Path(mkdtemp())`), else None."""
    n = parents.get(call)
    while isinstance(n, ast.Call):
        n = parents.get(n)
    if isinstance(n, ast.Assign) and len(n.targets) == 1:
        t = n.targets[0]
        if isinstance(t, ast.Name):
            return t.id
        if isinstance(t, ast.Attribute):
            return t.attr
    return None


def bare_temp_dirs(path: pathlib.Path) -> list[str]:
    """`<relpath>::<function>` for every mkdtemp / bare TemporaryDirectory with no cleanup in sight."""
    tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    parents: dict[ast.AST, ast.AST] = {}
    for p in ast.walk(tree):
        for c in ast.iter_child_nodes(p):
            parents[c] = p
    out = []
    rel = path.relative_to(ROOT).as_posix()
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and _call_name(n) in ("mkdtemp", "TemporaryDirectory")):
            continue
        up = parents.get(n)
        if isinstance(up, ast.withitem):
            continue
        fn = n
        while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = parents.get(fn)
        if fn is not None and _func_cleans_up(fn, _target(n, parents)):
            continue
        out.append(f"{rel}::{fn.name if fn is not None else '<module>'}")
    return out


def _allowlist() -> set[str]:
    if not ALLOWLIST.exists():
        return set()
    return {ln.split("#", 1)[0].strip() for ln in ALLOWLIST.read_text(encoding="utf-8").splitlines()} - {""}


def test_no_bare_mkdtemp_in_tests():
    allowed = _allowlist()
    found = []
    for p in sorted(TESTS.rglob("*.py")):
        if p == _HELPER or "node_modules" in p.parts:
            continue
        found += [k for k in bare_temp_dirs(p) if k not in allowed]
    assert not found, (
        "a temp dir nobody removes (use the `short_tmp_dir` fixture / tests._short_tmp.short_tmp(), tmp_path, a `with`"
        " block or a try/finally rmtree; else add it to tests/tmp_leak_allowlist.txt with the reason):\n  "
        + "\n  ".join(found))


def test_the_allowlist_names_only_real_sites():
    real = set()
    for p in sorted(TESTS.rglob("*.py")):
        if p != _HELPER and "node_modules" not in p.parts:
            tree = ast.parse(p.read_text(encoding="utf-8"), str(p))
            rel = p.relative_to(ROOT).as_posix()
            real |= {f"{rel}::{f.name}" for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))}
            real.add(f"{rel}::<module>")
    stale = sorted(_allowlist() - real)
    assert not stale, f"tests/tmp_leak_allowlist.txt names sites that no longer exist: {stale}"


def test_the_lint_sees_a_bare_mkdtemp_and_passes_the_cleaned_up_ones(tmp_path):
    probe = TESTS / "_tmp_lint_probe_unused.py"   # parsed only, never written: build the source in memory instead
    src = (
        "import tempfile, shutil\n"
        "def leaks():\n    d = tempfile.mkdtemp(prefix='x', dir='/tmp')\n    return d\n"
        "def held():\n    h = tempfile.TemporaryDirectory()\n    return h\n"
        "def cleaned():\n    d = tempfile.mkdtemp()\n    try:\n        pass\n    finally:\n        shutil.rmtree(d)\n"
        "def fixture_like():\n    d = tempfile.mkdtemp()\n    yield d\n    shutil.rmtree(d, ignore_errors=True)\n"
        "def in_with():\n    with tempfile.TemporaryDirectory() as d:\n        return d\n"
    )
    f = tmp_path / "tests" / "probe.py"
    f.parent.mkdir()
    f.write_text(src)
    global ROOT
    saved = ROOT
    ROOT = tmp_path
    try:
        got = bare_temp_dirs(f)
    finally:
        ROOT = saved
    assert not probe.exists()
    assert got == ["tests/probe.py::leaks", "tests/probe.py::held"]


# -- the guard: former leakers run in a child pytest with a private TMPDIR -------------------------------------------
# They used to leave a4t*, a4d*, ptg*, g2* (and every run a4sx-pytest-claude-* / pytest-docker-shim-*) behind.
_FORMER_LEAKERS = [
    "tests/test_cli_cell_settings_link_2057.py",
    "tests/test_cli_overlay_dangling_2295.py",
    "tests/test_ipc_proxy_thread_guard.py",
    "tests/test_cli_grok_g2_mesh_tools.py",
]


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX short-path tests are POSIX-only")
def test_former_leakers_leave_nothing_in_tmpdir_or_slash_tmp():
    """Python's tempfile honours TMPDIR, a /tmp-hardcoded path does not: the child's private TMPDIR must be empty
    afterwards, and every dir the child made under /tmp itself (tests/_tmp_watch_plugin.py logs each one, so another
    run on this host never counts) must be gone too."""
    if os.environ.get("A4SX_TMP_WATCH_LOG"):
        pytest.skip("already the child run")
    priv = tempfile.mkdtemp(prefix="a4t-guard-", dir="/tmp" if os.path.isdir("/tmp") else None)
    try:
        tmpdir = os.path.join(priv, "t")
        os.mkdir(tmpdir, 0o700)
        log = os.path.join(priv, "made.log")
        env = dict(os.environ, TMPDIR=tmpdir, A4SX_TMP_WATCH_LOG=log)
        for k in ("PYTEST_XDIST_WORKER", "PYTEST_XDIST_WORKER_COUNT", "PYTEST_ADDOPTS", "PYTEST_CURRENT_TEST"):
            env.pop(k, None)
        cp = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests._tmp_watch_plugin",
             "-o", "addopts=", "--basetemp", os.path.join(priv, "base"), *_FORMER_LEAKERS],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
        assert cp.returncode == 0, cp.stdout[-4000:] + cp.stderr[-4000:]
        left = sorted(os.listdir(tmpdir))
        assert left == [], f"left behind in the private TMPDIR: {left}"
        made = []
        if os.path.exists(log):
            with open(log, encoding="utf-8") as f:
                made = [ln.rstrip("\n") for ln in f if ln.strip()]
        assert made, "the watch plugin logged nothing: the guard would be blind to /tmp-hardcoded paths"
        tmp_roots = tuple({os.path.join(r, "") for r in ("/tmp", tempfile.gettempdir(), os.path.realpath("/tmp"))})
        outside = [m for m in made if m.startswith(tmp_roots) and not m.startswith(priv + os.sep)]
        still = sorted(m for m in outside if os.path.lexists(m))
        assert still == [], f"left behind outside the private TMPDIR: {still}"
    finally:
        shutil.rmtree(priv, ignore_errors=True)
