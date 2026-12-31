"""Fast unit test backing tools/cli_go_py_parity_100.py (Goal 2 Go-vs-Python CLI parity).

Validates the 100-case catalog structure and runs a fast representative subset across
all 7 categories against the built Go `a4sx` binary and `cli/amdx.py`.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"
RUNNER_PATH = ROOT / "tools" / "cli_go_py_parity_100.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("cli_go_py_parity_100", RUNNER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _go() -> str | None:
    from tests._go import go_tool

    g = go_tool()
    return g if g and os.path.isfile(g) else None


def test_parity_100_catalog_has_100_cases_and_all_categories():
    mod = _load_runner()
    cases = mod.build_cases()
    assert len(cases) == 100
    assert [c.id for c in cases] == list(range(1, 101))
    cats = {c.category for c in cases}
    assert cats == {
        "version_help",
        "auth_whoami",
        "mesh_admin",
        "cell_lifecycle",
        "cell_attach",
        "plugin",
        "misc_errors",
    }


@pytest.fixture(scope="module")
def built_go_bin():
    from tests._builders import build_go_binary

    go_bin = _go()
    if go_bin is None:
        pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")
    return str(build_go_binary("./cmd/a4sx", go_bin=go_bin, mod_dir=MOD, timeout=600))


def test_stage_py_entry_falls_back_when_symlink_denied(tmp_path, monkeypatch):
    mod = _load_runner()
    src = tmp_path / "amdx.py"
    src.write_text("# stub\n", encoding="utf-8")
    out_dir = tmp_path / "stage"
    out_dir.mkdir()

    real_symlink = pathlib.Path.symlink_to

    def _deny_symlink(self, target, target_is_directory=False):
        if self.parent == out_dir:
            raise OSError(1314, "A required privilege is not held by the client")
        return real_symlink(self, target, target_is_directory=target_is_directory)

    monkeypatch.setattr(pathlib.Path, "symlink_to", _deny_symlink)
    staged = mod._stage_py_entry(src, out_dir)
    assert staged.name == "a4sx.py"
    assert staged.parent == out_dir
    assert staged.read_text(encoding="utf-8") == "# stub\n"


def test_parity_100_representative_subset(built_go_bin):
    mod = _load_runner()
    all_cases = mod.build_cases()
    # Pick 14 fast representative calls spanning all 7 categories (incl. plugin usage-error parity).
    selected_ids = {1, 2, 4, 8, 23, 28, 35, 49, 59, 73, 77, 87, 88, 93}
    subset = [c for c in all_cases if c.id in selected_ids]
    assert len(subset) == len(selected_ids)

    results, _, _ = mod.run_suite(subset, go_bin=built_go_bin, verbose=True)
    mismatches = [r for r in results if r.status == "MISMATCH"]
    assert not mismatches, "\n".join(
        f"#{r.case.id} {r.case.label}: {r.reasons} (go={r.go.rc}, py={r.py.rc})" for r in mismatches
    )
