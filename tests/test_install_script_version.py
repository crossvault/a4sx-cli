"""Parity test for go-back hint text and CLI update flags across docs, Go, and Python."""
from __future__ import annotations

import pathlib
import subprocess
import sys

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_t4_boundary4_go_back_doc_hint_and_cli_flags_parity():
    doc = (ROOT / "docs" / "go-back.md").read_text(encoding="utf-8")
    go_texts = (ROOT / "ipcproxy-go" / "internal" / "cli" / "texts_gen.go").read_text(encoding="utf-8")
    go_update = (ROOT / "ipcproxy-go" / "cmd" / "a4sx" / "update.go").read_text(encoding="utf-8")
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_t4_parity", cache=False)

    want_hint = "To go back: a4sx update --version {prev} --allow-downgrade"
    assert f'const UpdateTextGoBackHint = "{want_hint}"' in go_texts
    assert amdx.UPDATE_TEXT_GOBACK_HINT == want_hint
    assert "a4sx update --version <version> --allow-downgrade" in doc
    assert "a4sx update --version 1.0.7 --allow-downgrade" in doc
    assert '"--allow-downgrade"' in go_update and '"--version"' in go_update

    help_run = subprocess.run(
        [sys.executable, str(ROOT / "cli" / "amdx.py"), "update", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert help_run.returncode == 0, help_run.stderr
    assert "--version X.Y.Z" in help_run.stdout
    assert "--allow-downgrade" in help_run.stdout
