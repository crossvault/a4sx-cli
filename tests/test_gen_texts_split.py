"""Tests for per-package split of ipcproxy-go/gen/gen_texts.py into texts_*.py modules."""
from __future__ import annotations

import importlib.util
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
GEN_DIR = REPO / "ipcproxy-go" / "gen"


def _write_lf(path: pathlib.Path, content: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode("utf-8"))
    return path


def _load_gen_texts():
    spec = importlib.util.spec_from_file_location("gen_texts_split_test", GEN_DIR / "gen_texts.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_gen_texts_discovers_all_repo_split_modules():
    gen = _load_gen_texts()
    split_files = sorted(GEN_DIR.glob("texts_*.py"))
    assert len(split_files) >= 10
    expected_pkgs = {p.stem[len("texts_"):] for p in split_files}
    assert set(gen.GO_TEXTS.keys()) == expected_pkgs
    for pkg, entries in gen.GO_TEXTS.items():
        assert len(entries) > 0, f"empty GO_TEXTS for {pkg}"


def test_gen_texts_collect_auto_discovers_sorted_modules(tmp_path: pathlib.Path):
    gen = _load_gen_texts()
    _write_lf(
        tmp_path / "texts_beta.py",
        'PACKAGE = "beta"\nTEXTS = [("BetaMsg", "hello beta", "go")]\n',
    )
    _write_lf(
        tmp_path / "texts_alpha.py",
        'PACKAGE = "alpha"\nTEXTS = [("AlphaMsg", "hello alpha", "go")]\n',
    )
    _write_lf(
        tmp_path / "ignored.py",
        'PACKAGE = "ignored"\nTEXTS = [("Ignored", "x", "go")]\n',
    )
    collected = gen._collect(tmp_path)
    assert list(collected.keys()) == ["alpha", "beta"]
    assert collected["alpha"] == [("AlphaMsg", "hello alpha", "go")]
    assert collected["beta"] == [("BetaMsg", "hello beta", "go")]


def test_gen_texts_rejects_duplicate_package_across_split_modules(tmp_path: pathlib.Path):
    gen = _load_gen_texts()
    _write_lf(
        tmp_path / "texts_alpha.py",
        'PACKAGE = "alpha"\nTEXTS = [("FirstMsg", "first", "go")]\n',
    )
    _write_lf(
        tmp_path / "texts_alpha_extra.py",
        'PACKAGE = "alpha"\nTEXTS = [("SecondMsg", "second", "go")]\n',
    )
    with pytest.raises(SystemExit) as excinfo:
        gen._collect(tmp_path)
    assert "alpha" in str(excinfo.value)
    assert "defined twice" in str(excinfo.value)


def test_gen_texts_rejects_duplicate_constant_within_package(tmp_path: pathlib.Path):
    gen = _load_gen_texts()
    _write_lf(
        tmp_path / "texts_demo.py",
        'PACKAGE = "demo"\n'
        'TEXTS = [\n'
        '    ("DupConst", "one", "go"),\n'
        '    ("DupConst", "two", "go"),\n'
        ']\n',
    )
    with pytest.raises(SystemExit) as excinfo:
        gen._collect(tmp_path)
    assert "DupConst" in str(excinfo.value)
    assert "defined twice" in str(excinfo.value)


def test_gen_texts_rejects_invalid_package_name(tmp_path: pathlib.Path):
    gen = _load_gen_texts()
    _write_lf(
        tmp_path / "texts_bad.py",
        'PACKAGE = "../escape"\nTEXTS = []\n',
    )
    with pytest.raises(SystemExit) as excinfo:
        gen._collect(tmp_path)
    assert "PACKAGE" in str(excinfo.value)
