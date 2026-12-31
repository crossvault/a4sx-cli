"""CLI 0.59.185: the proxy and the CLI run on Python 3.9, the python3 that macOS's developer tools
(`xcode-select --install`) have long shipped. ipc_proxy.py failed at import there: a PEP 604 return annotation
(`-> float | None`) was evaluated at def time. Both files now take `from __future__ import annotations`.

Runs only where a 3.9 interpreter is found (A4SX_PY39, `python3.9` on PATH, or a uv-managed CPython 3.9);
skipped elsewhere. Each run is isolated (-I) with HOME and the XDG dirs in tmp_path."""
from __future__ import annotations

import os
import subprocess

import pytest

from tests._py39 import find_py39

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IPC = os.path.join(ROOT, "cli", "ipc_proxy.py")
AMDX = os.path.join(ROOT, "cli", "amdx.py")


PY39 = find_py39()
pytestmark = pytest.mark.skipif(PY39 is None, reason="no Python 3.9 interpreter here")


def _run(tmp_path, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX_", "AMDX_", "PYTHON"))}
    env.update(HOME=str(tmp_path), XDG_STATE_HOME=str(tmp_path / "state"), XDG_CONFIG_HOME=str(tmp_path / "cfg"),
               XDG_CACHE_HOME=str(tmp_path / "cache"), PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([PY39, "-I", *args], capture_output=True, text=True, timeout=120, env=env, cwd=str(tmp_path))


@pytest.mark.parametrize("path", [IPC, AMDX])
def test_compiles_on_py39(path, tmp_path):
    r = _run(tmp_path, "-c", "import sys; compile(open(sys.argv[1], encoding='utf-8').read(), sys.argv[1], 'exec')",
             path)
    assert r.returncode == 0, r.stderr


def test_ipc_proxy_imports_and_answers_on_py39(tmp_path):
    # `--help` prints the module doc through die(EXIT_CONFIG, __doc__): exit 2 by design, but no traceback
    r = _run(tmp_path, IPC, "--help")
    assert r.returncode == 2 and "Traceback" not in r.stderr, r.stderr
    assert "ipc-proxy" in r.stderr + r.stdout
    r = _run(tmp_path, IPC, "run", "--help")
    assert r.returncode == 0, r.stderr
    r = _run(tmp_path, IPC, "mesh-capabilities")
    assert r.returncode == 0 and '"mesh"' in r.stdout, r.stderr


def test_amdx_runs_on_py39(tmp_path):
    r = _run(tmp_path, AMDX, "--help")
    assert r.returncode == 0, r.stderr
    r = _run(tmp_path, AMDX, "--version")
    assert r.returncode == 0 and "1.1.1" in r.stdout, r.stderr
