"""go_tool(): the Go program for tests that build ipcproxy-go, or a skip that says what is missing.

Tests have no network (tests/conftest.py), so Go can't fetch anything while they run. Once, before the first run:

    cd ipcproxy-go && go mod download

A4SX_GO names another Go than the one on PATH.
"""
from __future__ import annotations

import functools
import json
import os
import pathlib
import shutil
import subprocess

import pytest

MODULE = pathlib.Path(__file__).resolve().parents[1] / "ipcproxy-go"


@functools.lru_cache(maxsize=None)
def _check(go: str) -> tuple[str, dict]:
    """(why this Go can't build the module, or "", its folders)"""
    # the command-line tests have a home folder of their own; what Go has downloaded lies in the real one
    env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOFLAGS="-mod=readonly")
    env["HOME"] = os.environ.get("PYTEST_A4SX_REAL_HOME") or env.get("HOME", "")
    r = subprocess.run([go, "env", "-json", "GOMODCACHE", "GOCACHE"], cwd=MODULE, env=env, capture_output=True, text=True, timeout=60)
    if r.returncode:
        return (r.stderr.strip() or "it doesn't start").split("\n")[0], {}
    folders = json.loads(r.stdout)
    r = subprocess.run([go, "list", "-deps", "-f", "{{.Name}}", "./cmd/..."], cwd=MODULE, env={**env, **folders}, capture_output=True,
                       text=True, timeout=120)
    if r.returncode:
        return (r.stderr.strip() or "go list failed").split("\n")[0], {}
    return "", folders


def go_tool() -> str | None:
    """The path of a Go that can build ipcproxy-go. None when there is no Go; a skip with the reason when it can't build here."""
    go = os.environ.get("A4SX_GO") or shutil.which("go")
    if not go or not os.path.isfile(go):
        return None
    why, folders = _check(go)
    if why:
        pytest.skip(f"{go} can't build ipcproxy-go here (`go mod download` in ipcproxy-go once, see tests/_go.py): {why}")
    for name, folder in folders.items():        # also for a test with a home folder of its own
        os.environ.setdefault(name, folder)
    return go
