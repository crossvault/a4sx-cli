"""The temp folder of a passed test goes at once, that of a failed one stays (pyproject.toml), also when a test replaces os functions."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from tests._netguard import guarded_env

REPO = Path(__file__).resolve().parents[1]
CASES = '''
import os

def test_passes(tmp_path):
    (tmp_path / "f").write_text("x")

def test_fails(tmp_path):
    (tmp_path / "why").write_text("needed")
    assert False

def test_replaces_what_deletes(monkeypatch, tmp_path):
    (tmp_path / "d").mkdir()
    for name in ("rmdir", "unlink", "scandir", "open"):
        monkeypatch.setattr(os, name, lambda *a: 1 / 0)
'''


def test_only_the_folder_of_the_failed_test_stays(tmp_path):
    """The cases lie in this test's own folder, never in tests/: other tests read that one at the same time. The real settings
    (`-c`) and the real conftest (`-p tests.conftest`) are what is tested. `--confcutdir`: else pytest looks through all of /tmp."""
    case, root = tmp_path / "case", tmp_path / "root"
    case.mkdir()
    root.mkdir()
    (case / "test_cases.py").write_text(CASES, encoding="utf-8")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests.conftest", "-c", str(REPO / "pyproject.toml"),
                        "--rootdir", str(case), "--confcutdir", str(case), str(case / "test_cases.py")], cwd=case, capture_output=True, text=True, timeout=120,
                       env=guarded_env({**os.environ, "PYTHONPATH": str(REPO), "PYTEST_DEBUG_TEMPROOT": str(root), "PYTEST_ADDOPTS": ""}))
    assert "1 failed, 2 passed" in r.stdout and "error" not in r.stdout.splitlines()[-1], r.stdout[-3000:] + r.stderr[-2000:]
    left = sorted(p.name for p in root.glob("pytest-of-*/pytest-[0-9]*/*") if p.is_dir() and not p.is_symlink())
    assert left == ["test_fails0"]
