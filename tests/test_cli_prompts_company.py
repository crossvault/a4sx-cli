"""The permission questions stay at the computer where a company's settings for Claude Code fix its rules or hooks: only these
questions, never the start."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.test_local_mode_p2_launch import amdx

ROOT = Path(__file__).resolve().parents[1]
SAID, UNREAD = amdx.IPC_PROMPT_TEXT_COMPANY, amdx.IPC_PROMPT_TEXT_COMPANY_UNREAD


@pytest.fixture
def co(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_managed_settings_dirs", lambda: [str(tmp_path / "co")])
    (tmp_path / "co" / "managed-settings.d").mkdir(parents=True)
    return tmp_path / "co"


@pytest.mark.parametrize("name", ["managed-settings.json", "managed-settings.d/50-x.json"])
@pytest.mark.parametrize("key", ["allowManagedHooksOnly", "disableAllHooks", "allowManagedPermissionRulesOnly"])
def test_a_company_that_fixes_rules_or_hooks(co, name, key):
    (co / name).write_text(json.dumps({key: True, "model": "x"}))
    assert amdx._ipc_prompts_company() == SAID
    (co / name).write_text("\ufeff" + json.dumps({key: "true"}))              # not a plain true: counted as one
    assert amdx._ipc_prompts_company() == SAID
    (co / name).write_text(json.dumps({key: False}))
    assert amdx._ipc_prompts_company() is None


def test_nothing_there_or_nothing_about_it(co):
    assert amdx._ipc_prompts_company() is None
    (co / "managed-settings.json").write_text(json.dumps({"permissions": {"deny": ["Read(//x)"]}}))
    (co / "managed-settings.d" / "a.json").write_text("")
    assert amdx._ipc_prompts_company() is None


@pytest.mark.parametrize("bad", ["{", "[]", "folder", "pipe", "too big", "no right"])
def test_a_file_that_cant_be_read_counts_as_one(co, bad):
    f = co / "managed-settings.json"
    if bad == "folder":
        f.mkdir()
    elif bad == "pipe":
        os.mkfifo(f)
    else:
        f.write_text({"too big": " " * ((1 << 20) + 1), "no right": "{}"}.get(bad, bad))
    if bad == "no right":
        if os.geteuid() == 0:
            pytest.skip("root reads it anyway")
        f.chmod(0)
    assert amdx._ipc_prompts_company() == UNREAD
    (co / "managed-settings.d" / "a.json").write_text('{"disableAllHooks": true}')
    assert amdx._ipc_prompts_company() == SAID                                # what is known goes first
