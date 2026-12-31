"""#2822: the settings folder is fixed at ~/.config/a4sx, whatever XDG_CONFIG_HOME says; reduced-isolation path,
explicit notice when replacing an existing sign-in, and accurate command name on no-TTY refusal.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import types

import pytest
from tests._builders import load_python_module
from tests._netguard import guarded_env

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_2822_xdg_login_no_tty", cache=False)

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="XDG_CONFIG_HOME is POSIX-only")
LINUX_ONLY = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux-only mesh me commands")


@POSIX_ONLY
@pytest.mark.parametrize("xdg", ["{t}/else", "{t}/h/.config", "relative/cfg", "", None])
def test_the_settings_folder_is_fixed_whatever_xdg_config_home_says(monkeypatch, tmp_path, xdg):
    home = tmp_path / "h"
    monkeypatch.setenv("HOME", str(home))
    if xdg is None:
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", xdg.format(t=tmp_path))
    assert amdx._cfg_dirs() == (str(home / ".config" / amdx.BRAND_SLUG), str(home / ".config" / amdx.LEGACY_SLUG))


# What `a4sx` 1.0.3 and 1.0.7 keep in ~/.config/a4sx, whatever $XDG_CONFIG_HOME says.
CELL = {"name": "alice", "instance_id": "i-1", "harness": "claude-code"}
KEPT = {"session": "tok-kept\n", "apikey": "key-kept\n", "amdx.json": json.dumps({"base": "kept.example"}),
        "config.json": json.dumps({"self_guard": True}), "cells.json": json.dumps({"version": 1, "cells": [CELL]}),
        "mesh/default-island": "isl-kept\n",
        "mesh/isl-kept/flows.json": json.dumps({
            "version": 1, "rev": 1, "flows": [{"id": "f-1", "from_aid": "I" + "A" * 43, "to_aid": "I" + "B" * 43}],
            "denies": [{"id": "d-1", "from_aid": "I" + "C" * 43, "to_aid": "I" + "A" * 43}]})}
LOOK = """
import json, os, sys
sys.path.insert(0, sys.argv.pop(1))
import amdx, ipc_proxy
sys.argv[1:] = ["--version"]
try:
    amdx.main()
except SystemExit:
    pass
isl = amdx._mesh_island(None, create=False)
print(json.dumps({"dir": amdx.CFG_DIR, "signin": amdx._have_token(), "session": open(amdx.SESSION_FILE).read(),
                  "apikey": open(amdx.APIKEY_FILE).read(), "base": amdx._load_lib()["base"], "island": isl,
                  "settings": json.load(open(os.path.join(amdx.CFG_DIR, "config.json"))),
                  "cells": open(os.path.join(amdx.CFG_DIR, "cells.json")).read(),
                  "rules": amdx._mesh_flows_paths(isl)[0], "proxy": ipc_proxy.default_flows(isl)}))
"""


@POSIX_ONLY
@pytest.mark.parametrize("folder", ["a4sx", "agent-mdx"])
@pytest.mark.parametrize("xdg", [None, "else"])
def test_what_an_earlier_version_stored_is_all_found_with_xdg_config_home_set(tmp_path, xdg, folder):
    """Sign-in, API key, server, settings, cells, mesh id, blocks and permissions; also from the folder before the rename."""
    home = tmp_path / "home"
    for name, text in KEPT.items():
        p = home / ".config" / folder / name
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        p.write_text(text, encoding="utf-8")
        p.chmod(0o600)
    for d in (home / ".config" / folder).rglob("*"):
        if d.is_dir():
            d.chmod(0o700)
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "A4SX_NO_UPDATE_NOTICE": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    if xdg:
        env["XDG_CONFIG_HOME"] = str(tmp_path / xdg)
    r = subprocess.run([sys.executable, "-c", LOOK, str(ROOT / "cli")], env=guarded_env(env), cwd=tmp_path, capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout.splitlines()[-1])
    ours = home / ".config" / "a4sx"
    assert got == {"dir": str(ours), "signin": True, "session": KEPT["session"], "apikey": KEPT["apikey"], "base": "kept.example",
                   "island": "isl-kept", "settings": {"self_guard": True}, "cells": KEPT["cells.json"],
                   "rules": str(ours / "mesh/isl-kept/flows.json"), "proxy": str(ours / "mesh/isl-kept/flows.json")}
    assert (ours / "mesh/isl-kept/flows.json").read_text() == KEPT["mesh/isl-kept/flows.json"]
    assert not (tmp_path / "else").exists()


@POSIX_ONLY
def test_login_replacing_existing_signin_prints_notice_with_previous_base(monkeypatch, tmp_path, capsys):
    cfg = tmp_path / "cfg" / amdx.BRAND_SLUG
    cfg.mkdir(parents=True, mode=0o700)
    (cfg / "session").write_text("old_prod_tok", encoding="utf-8")
    (cfg / "amdx.json").write_text(json.dumps({"base": "session-exchange.com"}), encoding="utf-8")

    amdx._set_cfg_dir(str(cfg))
    monkeypatch.setattr(amdx, "_http", lambda *a, **kw: (200, {"id": "u1"}))
    monkeypatch.setattr(amdx, "_login_ask_cells", lambda a: None)
    monkeypatch.setattr(amdx, "_login_mesh_stop_warning", lambda asked: None)

    rc = amdx.cmd_login(types.SimpleNamespace(base="staging.session-exchange.com", token="new_stg_tok", provider=None))
    assert rc == 0
    out = capsys.readouterr().out
    assert "replace your existing sign-in for session-exchange.com" in out


@POSIX_ONLY
def test_reduced_isolation_cred_list_shows_the_session_that_is_used(monkeypatch, tmp_path):
    """The session file in use is named wherever it lies, not a fixed text."""
    cfg = tmp_path / "custom" / amdx.BRAND_SLUG
    cfg.mkdir(parents=True, mode=0o700)
    (cfg / "session").write_text("tok", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    amdx._set_cfg_dir(str(cfg))
    monkeypatch.setattr(amdx, "_mesh_cell_keys_on_disk", lambda: [])
    joined = "\n".join(amdx._mesh_stored_credentials(None))
    assert str(cfg / "session") in joined
    assert "~/.config/a4sx/session" not in joined


@LINUX_ONLY
@pytest.mark.parametrize("action", ["fingerprint", "pin", "forget-pin"])
def test_mesh_me_pin_no_tty_names_actual_command(monkeypatch, action):
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: False)
    monkeypatch.setattr(amdx, "_connect_forget", lambda a: None)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me_pin(types.SimpleNamespace(action=action, cell=None, allow_legacy_suite=False, full=False))
    msg = str(ei.value)
    assert f"`{amdx.PROG} mesh me {action}`" in msg
    assert "mesh held" not in msg


@LINUX_ONLY
def test_mesh_me_cells_no_tty_names_actual_command(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: False)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me_cells(types.SimpleNamespace(cell=None, mesh=None, json=False, allow_legacy_suite=False, full=False))
    msg = str(ei.value)
    assert f"`{amdx.PROG} mesh me cells`" in msg
    assert "mesh held" not in msg


@LINUX_ONLY
def test_mesh_me_fingerprint_proxy_no_terminal_names_actual_command(monkeypatch, tmp_path):
    kd = tmp_path / "k"
    kd.mkdir(mode=0o700)
    (kd / "hold.json").write_text(json.dumps({"v": 1, "pid": 4242, "sock": str(tmp_path / "h.sock")}))
    monkeypatch.setattr(amdx, "_cell_cmd_target", lambda name: {"label": "shop", "key_dir": str(kd), "proxy_pid": 4242})
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: True)
    monkeypatch.setattr(amdx, "_hold_ask", lambda sock, req, pid=None: {"ok": False, "err": "no_terminal"})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me_pin(types.SimpleNamespace(action="fingerprint", cell=None, allow_legacy_suite=False, full=False))
    msg = str(ei.value)
    assert f"`{amdx.PROG} mesh me fingerprint`" in msg
    assert "mesh held" not in msg


@LINUX_ONLY
def test_mesh_held_no_tty_still_names_mesh_held(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: False)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_held(types.SimpleNamespace(action="list", n=None, cell=None))
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.HOLD_TEXT_NO_TTY.format(prog=amdx.PROG)
