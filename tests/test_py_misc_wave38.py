"""Focused regression test for non-ASCII digit rejection in HAP isolation check."""
from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_hap_parse_version_tuple_rejects_non_ascii_digits():
    mod = _load_module(
        "hap_isolation_check_w38",
        "integrations/antigravity/option-a-isolation/hap_isolation_check.py",
    )
    assert mod._parse_version_tuple("2.38.0.0") == (2, 38, 0, 0)
    assert mod._parse_version_tuple("2.\u00b2") is None
    assert mod._parse_version_tuple("\u0662.\u0663\u0668") is None
