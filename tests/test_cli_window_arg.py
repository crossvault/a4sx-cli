"""`amdx tokens --window` takes a SIZE, and must say so when it doesn't get one.

A real user typed `--window opus4-8` — the model is the thing they know, the token count
is not. argparse answered with a bare "invalid int value", which does not tell them what
to type instead. The CLI deliberately refuses to map model names to sizes (they change,
and a stale table silently reports a wrong percentage), so the error has to do the work.
"""
from __future__ import annotations

import argparse
import pathlib

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli", cache=False)


@pytest.mark.parametrize("given,expected", [
    ("200000", 200_000),
    ("200k", 200_000), ("200K", 200_000),
    ("1m", 1_000_000), ("1M", 1_000_000),
    ("200_000", 200_000), ("200,000", 200_000),
    (" 200k ", 200_000),
])
def test_accepts_the_forms_people_actually_type(given, expected):
    assert amdx._window_arg(given) == expected


def test_model_name_says_what_to_type_instead():
    with pytest.raises(argparse.ArgumentTypeError) as e:
        amdx._window_arg("opus4-8")
    msg = str(e.value)
    assert "NUMBER OF TOKENS" in msg          # says what it wants
    assert "not a model name" in msg          # names the actual mistake
    assert "200k" in msg and "1m" in msg      # shows valid input
    assert "Omit it" in msg                   # offers the zero-effort way out


@pytest.mark.parametrize("bad", ["0", "-5", "-1m"])
def test_non_positive_is_rejected(bad):
    with pytest.raises(argparse.ArgumentTypeError):
        amdx._window_arg(bad)


def test_usage_line_names_the_unit():
    """`--window TOKENS` in the usage line answers the question before the error does."""
    p = argparse.ArgumentParser(prog="amdx tokens")
    p.add_argument("--window", type=amdx._window_arg, default=200000, metavar="TOKENS")
    assert "--window TOKENS" in p.format_usage()
