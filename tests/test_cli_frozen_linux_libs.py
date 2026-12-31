"""The frozen Linux a4sx keeps its bundled libraries to itself.

PyInstaller's start code puts the bundle's folder first in LD_LIBRARY_PATH and a4sx passed that on, so the system's
openssl, curl and systemctl loaded the bundle's OpenSSL 3.0 and failed wherever the system's is newer (Ubuntu 26.04,
Debian 13, Fedora 43): no mesh, and a cell's shell with broken programs. At import (the PLATFORM block that amdx and
ipc_proxy share), pf_frozen_linux_libs puts the person's own value back and lets an a4sx started by a4sx set up its own
library path again. Script installs, macOS and Windows are never touched. The built program itself:
tests/test_cli_binary_smoke.py.
"""
import ast
import os
import pathlib
import subprocess
import sys

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_frozen_linux_libs", cache=False)
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_frozen_linux_libs", cache=False)
BUNDLE = "/home/p/.local/share/a4sx/app/1.0.0-0123abcd/_a4sx-1.0.0-0123abcd"
VARS = ("LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG", "PYINSTALLER_RESET_ENVIRONMENT")


@pytest.fixture(params=["amdx", "ipc_proxy"])
def mod(request, monkeypatch):
    for k in VARS:   # set, then removed: the test's end restores the real value (or none)
        monkeypatch.setenv(k, "x")
        monkeypatch.delenv(k)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    return amdx if request.param == "amdx" else ipc


def _vars() -> dict:
    return {k: os.environ[k] for k in VARS if k in os.environ}


def test_no_value_of_the_persons_own_the_variable_goes(mod):
    os.environ["LD_LIBRARY_PATH"] = BUNDLE
    mod.pf_frozen_linux_libs()
    assert _vars() == {"PYINSTALLER_RESET_ENVIRONMENT": "1"}


@pytest.mark.parametrize("own", ["/opt/mine/lib", "/a:/b", ""])
def test_the_persons_own_value_comes_back(mod, own):
    os.environ.update(LD_LIBRARY_PATH=f"{BUNDLE}:{own}", LD_LIBRARY_PATH_ORIG=own)
    mod.pf_frozen_linux_libs()
    assert _vars() == {"LD_LIBRARY_PATH": own, "PYINSTALLER_RESET_ENVIRONMENT": "1"}


@pytest.mark.parametrize("own", ["/opt/mine/lib", None])
def test_both_cli_files_in_one_process_keep_the_persons_own_value(mod, own):
    """amdx loads ipc_proxy into its own process for some commands: the second run must not drop the value."""
    os.environ.update(LD_LIBRARY_PATH=f"{BUNDLE}:{own or ''}", **({"LD_LIBRARY_PATH_ORIG": own} if own else {}))
    mod.pf_frozen_linux_libs()
    (ipc if mod is amdx else amdx).pf_frozen_linux_libs()
    assert _vars() == {"PYINSTALLER_RESET_ENVIRONMENT": "1", **({"LD_LIBRARY_PATH": own} if own else {})}


def test_a_child_gets_the_restored_environment(mod):
    os.environ["LD_LIBRARY_PATH"] = BUNDLE
    mod.pf_frozen_linux_libs()
    r = subprocess.run(["/bin/sh", "-c", 'echo "${LD_LIBRARY_PATH-unset}"'], capture_output=True, text=True, timeout=30)
    assert r.stdout.strip() == "unset"


@pytest.mark.parametrize("frozen,platform", [(False, "linux"), (True, "darwin"), (True, "win32")])
def test_not_the_frozen_linux_binary_nothing_happens(mod, monkeypatch, frozen, platform):
    if not frozen:
        monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(sys, "platform", platform)
    before = {"LD_LIBRARY_PATH": "/x", "LD_LIBRARY_PATH_ORIG": "/y"}
    os.environ.update(before)
    mod.pf_frozen_linux_libs()
    assert _vars() == before


@pytest.mark.parametrize("rel", ["cli/amdx.py", "cli/ipc_proxy.py"])
def test_it_runs_at_import_right_after_the_certificates(rel):
    """Before any module-level code that could start a program."""
    body = [ast.unparse(n) for n in ast.parse((ROOT / rel).read_text("utf-8")).body]
    i = body.index("PF_CA_SET = pf_frozen_linux_ca()")
    assert body[i + 1].startswith("def pf_frozen_linux_libs():") and body[i + 2] == "pf_frozen_linux_libs()"
