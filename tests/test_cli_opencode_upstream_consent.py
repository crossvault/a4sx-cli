"""An OpenCode cell's own endpoint (--upstream): a yes given in one start counts in the next one, each start its own process.

Before: the stored yes was looked at before a4sx had the name of the endpoint's key, which the question names, and was
stored after it. So it never counted: a terminal asked at every start, a start without one was always refused."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import pytest

from tests.test_cli_isolation_consent_2118 import _not_under_a_harness, cell  # noqa: F401
from tests.test_cli_cell_launch_profile import run  # noqa: F401
from tests.test_cli_mesh_registry import ROOT, amdx, host, out_of, reg  # noqa: F401

#: one start, up to the ipc-proxy preflight: argv = amdx.py, "tty" or "no", then the launch's own arguments
START = '''
import builtins, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("amdx", sys.argv[1])
m = importlib.util.module_from_spec(spec)
sys.modules["amdx"] = m
spec.loader.exec_module(m)
tty, asked, out = sys.argv[2] == "tty", [], {}
m._cell_consent_tty = lambda: tty
m._in_a4sx_harness = lambda: False
m._mesh_set_nondumpable = lambda: True
m._bwrap_ok = lambda: False
m._opencode_platform_ok = lambda: True
m._opencode_preflight = lambda a=None: {}
m._cell_router_probe = lambda c: ("known", "Acme")   # what the same cell's mint names
m._deploy_sock_path_max = lambda: 4096
def ask(p=""):
    asked.append(p)
    return "y"
builtins.input = ask
def stop(*a, **k):
    raise SystemExit("PREFLIGHT")
m._ipc_preflight = stop
sys.argv = ["a4sx", "launch", "--cell", "reviewer", *sys.argv[3:]]
try:
    m.main()
except SystemExit as e:
    out["end"] = str(e.code)
print("\\nRESULT" + json.dumps({**out, "asked": len(asked)}))
'''
UP = ["--harness", "opencode", "--model", "claude-x", "--upstream", "https://llm.example"]


@pytest.fixture
def start(cell, tmp_path):
    script = tmp_path / "start.py"
    script.write_text(START)

    def go(tty, *argv, key="env:MY_KEY"):
        env = {**os.environ, "A4SX_OPENCODE_KEY_REF": key}
        r = subprocess.run([sys.executable, str(script), str(ROOT / "cli" / "amdx.py"), tty, *argv], env=env,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
        line = [x for x in r.stdout.splitlines() if x.startswith("RESULT")]
        assert line, r.stdout[-1500:] + r.stderr[-1500:]
        d = json.loads(line[0][len("RESULT"):])
        return d["asked"], d["end"]
    return go


def _refused(end):
    return "nobody has accepted that for this cell" in end and "earlier version of the question" in end


def test_a_yes_with_upstream_counts_in_the_next_process(start):
    assert start("tty", *UP) == (1, "PREFLIGHT")
    assert start("tty", *UP) == (0, "PREFLIGHT")      # not asked again
    assert start("no", *UP) == (0, "PREFLIGHT")


def test_another_key_or_none_is_a_new_question(start):
    assert start("tty", *UP) == (1, "PREFLIGHT")
    asked, end = start("no", *UP, key="env:ANOTHER_KEY")
    assert asked == 0 and _refused(end)
    asked, end = start("no", *UP[:4])                 # the same cell without --upstream (its router)
    assert asked == 0 and _refused(end)
    assert start("tty", *UP, key="env:ANOTHER_KEY") == (1, "PREFLIGHT")


def test_a_start_without_upstream_is_as_before(start):
    assert start("tty", *UP[:4]) == (1, "PREFLIGHT")
    assert start("no", *UP[:4]) == (0, "PREFLIGHT")
    asked, end = start("no", *UP)                     # a yes for another question doesn't count
    assert asked == 0 and _refused(end)


def _launch(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["a4sx", "launch", "--cell", "reviewer", *argv])
    with pytest.raises(SystemExit) as e:
        amdx.main()
    return str(e.value)


@pytest.fixture
def here(cell, monkeypatch):
    """Starts in this process, with the key's name in the config; the returned list holds the name to read next."""
    conf = ["env:FROM_CONFIG"]
    monkeypatch.setattr(amdx, "_load_config", lambda a=None: {"version": 1, "harness": {"opencode_key_ref": conf[0]},
                                                              "reasoning": {}})
    monkeypatch.delenv("A4SX_OPENCODE_KEY_REF", raising=False)
    for name, v in (("_opencode_platform_ok", lambda: True), ("_opencode_preflight", lambda a=None: {}),
                    ("_mesh_set_nondumpable", lambda: True), ("_cell_consent_tty", lambda: True),
                    ("_in_a4sx_harness", lambda: False), ("_START_KEPT", [""]), ("_OPENCODE_CELL", [False]),
                    ("_OPENCODE_UPSTREAM_REF", ["env:FROM_AN_EARLIER_START"])):
        monkeypatch.setattr(amdx, name, v)
    return conf


def test_the_question_is_the_same_from_the_first_step_to_the_last(here, monkeypatch):
    """Every look at a stored yes (the cell's own, a start here again, the test pass) is inside _launch_cell."""
    seen, real = [], amdx._launch_cell

    def first(a):
        seen.append((amdx._OPENCODE_UPSTREAM_REF[0], amdx._cell_consent_text_id()))
        real(a)
        here[0] = "env:CHANGED"   # the config changes meanwhile: this start goes on with what it read

    def last(a, cfg, *x, **k):
        seen.append((amdx._opencode_key_ref(cfg)[0], amdx._cell_consent_text_id()))
        raise SystemExit("PREFLIGHT")
    monkeypatch.setattr(amdx, "_launch_cell", first)
    monkeypatch.setattr(amdx, "_ipc_preflight", last)
    monkeypatch.setattr("builtins.input", lambda p="": "y")
    assert _launch(monkeypatch, *UP) == "PREFLIGHT"
    assert seen[0] == seen[1] and seen[0][0] == "env:FROM_CONFIG"


def test_nothing_is_left_from_an_earlier_start(here, monkeypatch):
    seen = []

    def first(a):
        seen.append(amdx._OPENCODE_UPSTREAM_REF[0])
        raise SystemExit("LAUNCH_CELL")
    monkeypatch.setattr(amdx, "_launch_cell", first)
    for argv in (UP[:4], UP, UP[:4], []):
        assert _launch(monkeypatch, *argv) == "LAUNCH_CELL"
    assert seen == [None, "env:FROM_CONFIG", None, None]


def test_a_start_here_again_asks_the_whole_question(here, monkeypatch, capsys):
    """The question before the cell's new key names the endpoint's key too."""
    def again(a):
        a.mesh_consent = "ask"
        amdx._cell_consent_before_rekey(a, "reviewer")
        raise SystemExit("ASKED")
    monkeypatch.setattr(amdx, "_launch_cell", again)
    monkeypatch.setattr("builtins.input", lambda p="": "y")
    assert _launch(monkeypatch, *UP) == "ASKED"
    assert re.search(r"your endpoint's key, where env:FROM_CONFIG names it", out_of(capsys))


def test_the_test_pass_compares_the_whole_question(here, monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_host_test_pass_answers",
                        lambda ref, creds, remove=False: seen.append(amdx._cell_consent_text_id()) or (None, None, None))

    def passed(a):
        amdx._host_test_pass_pre(a, None, [])
        raise SystemExit("LOOKED")
    monkeypatch.setattr(amdx, "_launch_cell", passed)
    assert _launch(monkeypatch, *UP) == "LOOKED" and _launch(monkeypatch, *UP[:4]) == "LOOKED"
    assert seen[0] != seen[1]
