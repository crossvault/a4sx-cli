"""A compaction keeps the recorded permission mode of its own session (#3303 S-2): the same process goes on with the
same session. Every start, another process and another session forget it. The Go twin: ccplugin/compact_mode_test.go."""
from __future__ import annotations

import json
import os
import pathlib

import pytest

from tests.test_cli_mesh_registry import amdx  # noqa: F401
from tests.test_cc_plugin_install import st  # noqa: F401


@pytest.fixture
def session(st, monkeypatch):  # noqa: F811
    start = "s1"
    monkeypatch.setattr(amdx, "_cca_prune", lambda sess: None)   # the stand-in processes aren't there
    monkeypatch.setattr(amdx, "_cca_start_proxy", lambda iid: None)
    who = {"host": (os.getpid(), start)}
    monkeypatch.setattr(amdx, "_cca_host", lambda: who["host"])
    monkeypatch.setattr(amdx, "_cca_out", lambda s: None)
    f = pathlib.Path(amdx._cca_dir()) / amdx.CCA_MODES_DIR / "s-1.json"

    def begin(source, sid="s-1"):
        amdx._cca_hook_start({"session_id": sid, "cwd": "/w", "source": source})

    def prompt(mode="default"):
        amdx._cca_hook_mode({"session_id": "s-1", "permission_mode": mode, "hook_event_name": "UserPromptSubmit"})
        assert json.loads(f.read_text())["perm_mode"] == mode
    return who, f, begin, prompt


def test_a_compaction_keeps_the_mode_of_its_own_session(session):
    who, f, begin, prompt = session
    begin("startup")
    prompt("acceptEdits")
    begin("compact")
    assert json.loads(f.read_text())["perm_mode"] == "acceptEdits"
    prompt("plan")   # changed after it: recorded as ever


@pytest.mark.parametrize("source", ["startup", "resume", "clear", "fork"])
def test_a_start_forgets_the_mode(session, source):
    who, f, begin, prompt = session
    begin("startup")
    prompt()
    begin(source)
    assert not f.exists()


@pytest.mark.parametrize("what", ["never seen", "another process", "another session came between"])
def test_a_compaction_that_isnt_known_to_go_on_forgets_the_mode(session, what):
    who, f, begin, prompt = session
    if what != "never seen":
        begin("startup")
    if what == "another session came between":
        begin("startup", "s-2")
    prompt()
    if what == "another process":   # the same number, another start
        who["host"] = (who["host"][0], who["host"][1] + "0")
    begin("compact")
    assert not f.exists()
