"""AHP phase 3 (easy setup): `a4sx agent-host setup-vscode`, the token refresh at every start, `agent-host status`.

- the JSONC edit of VS Code's settings.json keeps comments, layout and every other key; it updates an existing entry,
  adds a missing one, and refuses a malformed file (or one it can't merge into) without changing it;
- the file is backed up first, written 0600 and atomically, never through a link, never when it changed meanwhile;
- every start of an opted-in host puts its new token into the entry (and says to reload the VS Code window), and
  the token appears in no output and no status;
- VS Code's settings folders on Linux ($XDG_CONFIG_HOME or ~/.config) and macOS (~/Library/Application Support);
- Windows: test_cli_agent_host_windows.py.
"""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import stat
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_p3", cache=False)

ADDR = "ws://127.0.0.1:8765"
TOK = "tok_" + "a" * 40
TOK2 = "tok_" + "b" * 40


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    """Own home, state and config dirs; Linux paths unless a test says otherwise."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    (tmp_path / "home").mkdir()
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])
    monkeypatch.setattr(amdx, "_agent_host_port_free", lambda a, p: True)   # 0.40.1: this box's ports aren't the point
    # #2975: the late registry-check guard (A4SX_BASE pinned, the check only while this env is in place) is
    # tests/conftest.py's _agent_host_registry_check_in_test_only, for every test_cli_agent_host*.py file.
    return tmp_path


def _user(tmp_path, folder="Code") -> pathlib.Path:
    d = tmp_path / "cfg" / folder / "User"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _plan(text, token=TOK, ensure=True):
    return amdx._vscode_plan(text, ADDR, token, ensure)


def _val(text):
    return amdx._jsonc_parse(text.lstrip("\ufeff")).v


# ---- the JSONC edit ---------------------------------------------------------------------------------------------
COMMENTED = """{
    // Editor
    "editor.fontSize": 14, /* keep me */
    "files.exclude": { "**/.git": true }, // trailing note
    /* a block
       comment */
    "workbench.colorTheme": "Default Dark+"
}
"""


def test_comments_and_other_keys_are_kept_and_the_entry_is_added():
    new, what = _plan(COMMENTED)
    assert what == "added"
    for line in COMMENTED.splitlines()[:-2]:   # every line before the last member is there unchanged
        assert line in new
    assert "// trailing note" in new and "/* a block\n       comment */" in new and "/* keep me */" in new
    v = _val(new)
    old = _val(COMMENTED)
    assert {k: v[k] for k in old} == old
    assert v[amdx.VSCODE_KEY_ENABLED] is True
    assert v[amdx.VSCODE_KEY_HOSTS] == [{"address": ADDR, "name": "a4sx cells", "connectionToken": TOK}]
    assert new.index('"workbench.colorTheme"') < new.index(amdx.VSCODE_KEY_HOSTS)   # added at the end
    assert '\n    "chat.remoteAgentHosts": [\n        {\n            "address"' in new   # its indent


def test_an_existing_entry_gets_only_its_token_replaced():
    old = ('{\n\t"a": 1,\n\t"chat.remoteAgentHostsEnabled": true,\n\t"chat.remoteAgentHosts": [\n'
           '\t\t{ "address": "ws://10.0.0.9:1", "name": "other", "connectionToken": "keep" }, // theirs\n'
           '\t\t{ "address": "127.0.0.1:8765", "name": "my name", "connectionToken": "' + TOK + '" }\n\t]\n}\n')
    new, what = _plan(old, TOK2)
    assert what == "updated" and new == old.replace(TOK, TOK2)   # nothing else moved, the name stays the user's
    assert _plan(new, TOK2) == (new, "same")


def test_a_pasted_address_with_an_old_tkn_is_cleaned_when_the_token_is_refreshed():
    # #2159 review: the documented paste of ws://…/?tkn=… leaves the old token in the address; a refresh must not
    # leave it there to shadow the new connectionToken
    old = ('{\n  "chat.remoteAgentHostsEnabled": true,\n  "chat.remoteAgentHosts": [\n'
           '    { "address": "ws://localhost:8765/?tkn=old", "name": "mine", "connectionToken": "' + TOK + '" }\n'
           '  ]\n}\n')
    new, what = _plan(old, TOK2)
    assert what == "updated"
    assert _val(new)[amdx.VSCODE_KEY_HOSTS] == [{"address": ADDR, "name": "mine", "connectionToken": TOK2}]
    assert "tkn=" not in new
    assert _plan(new, TOK2) == (new, "same")
    # without a token to put in (setup --no-start), the address is left as the user pasted it
    assert _plan(old, None) == (old, "same")


def test_an_entry_without_a_token_gets_one_and_a_missing_entry_is_appended():
    old = ('{\n  "chat.remoteAgentHosts": [\n    {\n      "address": "ws://127.0.0.1:8765",\n'
           '      "name": "a4sx cells" // mine\n    }\n  ],\n  "chat.remoteAgentHostsEnabled": true\n}')
    new, what = _plan(old)
    assert what == "updated" and "// mine" in new
    assert _val(new)[amdx.VSCODE_KEY_HOSTS][0]["connectionToken"] == TOK
    other = old.replace("127.0.0.1:8765", "127.0.0.1:9999").replace('"a4sx cells"', '"my other host"')
    new, what = _plan(other)
    hosts = _val(new)[amdx.VSCODE_KEY_HOSTS]
    assert what == "added" and len(hosts) == 2 and hosts[0]["address"] == "ws://127.0.0.1:9999"
    assert hosts[1] == {"address": ADDR, "name": "a4sx cells", "connectionToken": TOK}
    # #2178: this host's own "a4sx cells" entry on another port is moved, not left behind next to a second one
    new, what = _plan(old.replace("127.0.0.1:8765", "127.0.0.1:9999"))
    assert what == "replaced" and _val(new)[amdx.VSCODE_KEY_HOSTS] == [
        {"address": ADDR, "name": "a4sx cells", "connectionToken": TOK}] and "// mine" in new


@pytest.mark.parametrize("text", ["", "   \n", "// only a comment\n", "{}", "{\n}\n", "{ // c\n}",
                                  '{"a": [1, 2,],}', '{"a": 1 /* c */}', '{\r\n  "a": 1\r\n}\r\n',
                                  '\ufeff{\n  "a": 1\n}\n', '{"chat.remoteAgentHostsEnabled": false}',
                                  '{"chat.remoteAgentHosts": []}', '{"chat.remoteAgentHosts": [ // none\n]}'])
def test_odd_but_valid_files_come_out_valid_with_the_entry(text):
    new, what = _plan(text)
    v = _val(new)
    assert v[amdx.VSCODE_KEY_ENABLED] is True
    assert {"address": ADDR, "name": "a4sx cells", "connectionToken": TOK} in v[amdx.VSCODE_KEY_HOSTS]
    if "\r\n" in text:
        assert "\n" not in new.replace("\r\n", "")   # Windows line ends stay
    assert new.startswith("\ufeff") == text.startswith("\ufeff")
    if "// only a comment" in text or "// c" in text or "// none" in text:
        assert "//" in new


def test_no_entry_is_added_on_a_plain_restart():
    assert _plan(COMMENTED, ensure=False) == (COMMENTED, "gone")
    assert _plan("", ensure=False) == ("", "gone")


@pytest.mark.parametrize("text,why", [
    ('{"a": 1 "b": 2}', "a ',' is missing"),
    ('{"a": 1 /* never closed', "never ends"),
    ('{"a": 1}\n{"b": 2}', "more after"),
    ("{'a': 1}", "double quotes"),
    ('{"a": tru}', "unexpected"),
    ('{"a": [1, 2}', "a ',' is missing"),
    ('{"a": "x\ny"}', "string isn't closed"),
    ('{"a": 1', "never closed"),
])
def test_a_malformed_file_is_refused(text, why):
    with pytest.raises(amdx._VscodeRefusal) as e:
        _plan(text)
    assert e.value.kind == "malformed" and why in e.value.why and e.value.line >= 1


@pytest.mark.parametrize("text,why", [
    ("[]", "aren't a { … } object"),
    ('{"chat.remoteAgentHosts": {"address": "x"}}', "isn't a list of hosts"),
    ('{"chat.remoteAgentHosts": [], "chat.remoteAgentHosts": []}', "more than once"),
    ('{"chat.remoteAgentHosts": [{"address": "ws://127.0.0.1:8765", "name": "x", "connectionToken": "1",'
     ' "connectionToken": "2"}]}', "connectionToken more than once"),
])
def test_a_file_it_cannot_merge_into_is_refused(text, why):
    with pytest.raises(amdx._VscodeRefusal) as e:
        _plan(text)
    assert e.value.kind == "shape" and why in e.value.why


def test_an_edit_that_does_not_read_back_as_planned_is_never_written(monkeypatch):
    monkeypatch.setattr(amdx, "_jsonc_apply", lambda text, edits: text)   # a broken edit
    with pytest.raises(amdx._VscodeRefusal) as e:
        _plan(COMMENTED)
    assert "didn't come out as planned" in e.value.why


# ---- the file: paths, backup, mode, links, races -----------------------------------------------------------------
def test_linux_paths_follow_xdg_config_home_and_default_to_dot_config(_env, monkeypatch):
    assert amdx._vscode_settings_path("stable") == str(_env / "cfg" / "Code" / "User" / "settings.json")
    assert amdx._vscode_settings_path("insiders").endswith("/Code - Insiders/User/settings.json")
    assert amdx._vscode_settings_path("vscodium").endswith("/VSCodium/User/settings.json")
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert amdx._vscode_settings_path("stable") == str(_env / "home" / ".config" / "Code" / "User" / "settings.json")
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/dir")   # not absolute: ignored, as the XDG spec says
    assert amdx._vscode_settings_path("stable").startswith(str(_env / "home" / ".config"))


def test_macos_paths_are_in_application_support(_env, monkeypatch):
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    base = _env / "home" / "Library" / "Application Support"
    assert amdx._vscode_settings_path("stable") == str(base / "Code" / "User" / "settings.json")
    assert amdx._vscode_settings_path("insiders") == str(base / "Code - Insiders" / "User" / "settings.json")
    (base / "VSCodium" / "User").mkdir(parents=True)
    assert amdx._vscode_found() == ["vscodium"]


def test_found_lists_only_the_flavors_whose_user_folder_exists(_env):
    assert amdx._vscode_found() == []
    _user(_env, "Code - Insiders")
    _user(_env, "Code")
    (_env / "cfg" / "VSCodium").mkdir()   # no User folder yet: VS Code never started
    assert amdx._vscode_found() == ["stable", "insiders"]


def test_apply_backs_up_first_and_writes_0600(_env):
    u = _user(_env)
    (u / "settings.json").write_text(COMMENTED)
    os.chmod(u / "settings.json", 0o644)
    what, path, bak = amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=True, fix="F")
    assert what == "added" and bak == str(u / "settings.json.a4sx-backup")
    assert (u / "settings.json.a4sx-backup").read_text() == COMMENTED
    assert stat.S_IMODE(os.stat(u / "settings.json").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(u / "settings.json.a4sx-backup").st_mode) == 0o600
    assert _val((u / "settings.json").read_text())[amdx.VSCODE_KEY_HOSTS][0]["connectionToken"] == TOK
    assert sorted(p.name for p in u.iterdir()) == ["settings.json", "settings.json.a4sx-backup"]   # no temp left


def test_apply_creates_a_missing_settings_file(_env):
    u = _user(_env)
    what, _, bak = amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=True, fix="F")
    assert what == "added" and bak is None
    assert _val((u / "settings.json").read_text())[amdx.VSCODE_KEY_ENABLED] is True


def test_a_malformed_file_is_left_alone_with_a_text_and_the_snippet(_env):
    u = _user(_env)
    bad = '{\n  "a": 1\n  "b": 2\n}\n'
    (u / "settings.json").write_text(bad)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=True, fix="F")
    msg = str(e.value)
    assert "line 3, column 3" in msg and "nothing was changed" in msg and '"chat.remoteAgentHosts": [' in msg
    assert TOK not in msg and "<the token after ?tkn=" in msg
    assert (u / "settings.json").read_text() == bad and not (u / "settings.json.a4sx-backup").exists()


def test_a_link_is_never_written_through(_env):
    u = _user(_env)
    real = _env / "dotfiles-settings.json"
    real.write_text("{}")
    (u / "settings.json").symlink_to(real)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=True, fix="F")
    assert "symbolic link" in str(e.value) and real.read_text() == "{}"
    # a linked User folder neither
    (u / "settings.json").unlink()
    _user(_env, "realdir")
    (_env / "cfg" / "Code - Insiders").mkdir()
    (_env / "cfg" / "Code - Insiders" / "User").symlink_to(_env / "cfg" / "realdir" / "User")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("insiders", ADDR, TOK, ensure=True, backup=True, fix="F")
    assert "symbolic link" in str(e.value) and not any((_env / "cfg" / "realdir" / "User").iterdir())


def test_a_hard_linked_file_is_refused(_env):
    u = _user(_env)
    (u / "settings.json").write_text("{}")
    os.link(u / "settings.json", _env / "elsewhere.json")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=True, fix="F")
    assert "hard link" in str(e.value) and (_env / "elsewhere.json").read_text() == "{}"


def test_a_file_that_changes_meanwhile_is_left_as_the_other_writer_made_it(_env, monkeypatch):
    u = _user(_env)
    (u / "settings.json").write_text(COMMENTED)
    real = amdx._vscode_plan

    def plan_and_vscode_saves(*a, **kw):
        out = real(*a, **kw)
        (u / "settings.json").write_text('{"vscode": "saved this"}')
        return out
    monkeypatch.setattr(amdx, "_vscode_plan", plan_and_vscode_saves)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=False, fix="FIX-IT")
    assert "changed while a4sx was editing it" in str(e.value) and "FIX-IT" in str(e.value)
    assert (u / "settings.json").read_text() == '{"vscode": "saved this"}'
    assert [p.name for p in u.iterdir()] == ["settings.json"]


# ---- the commands -------------------------------------------------------------------------------------------------
def _ns(**kw):
    d = dict(host="127.0.0.1", port=None, local_login=False, mesh_reduced_isolation=False, mesh_isolated=False,
             profile=None, editor=None, no_start=False, off=False, json=False)
    d.update(kw)
    return types.SimpleNamespace(**d)


def _run_host(monkeypatch, a, on_wait=None):
    """cmd_agent_host (or setup-vscode) up to a clean stop: Ctrl-C is the Event's first wait."""
    import signal as _signal
    monkeypatch.setattr(_signal, "signal", lambda *x: None)
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    def _wait(stopped, asked=None):   # the first Ctrl-C: cmd_agent_host's wait returns
        if on_wait:
            on_wait()
    monkeypatch.setattr(amdx, "_agent_host_wait_for_stop", _wait)
    fn = amdx.cmd_agent_host_setup_vscode if getattr(a, "setup", False) else amdx.cmd_agent_host
    return fn(a)


def _token_now(_env):
    return (_env / "state" / "a4sx" / "agent-host" / "connection-token").read_text().strip()


def _settings_token(u):
    hosts = _val((u / "settings.json").read_text())[amdx.VSCODE_KEY_HOSTS]
    return [h.get("connectionToken") for h in hosts if amdx._vscode_addr_key(h["address"]) ==
            amdx._vscode_addr_key(_live["addr"])]


_live = {}


def test_setup_then_every_restart_puts_the_new_token_into_vscode_and_never_prints_it(_env, monkeypatch, capsys):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    _live["addr"] = f"ws://127.0.0.1:{port}"
    u = _user(_env)
    (u / "settings.json").write_text(COMMENTED)
    seen = []

    def during():
        seen.append((_token_now(_env), _settings_token(u)))
    assert _run_host(monkeypatch, _ns(setup=True, port=port), during) == 0
    out = capsys.readouterr()
    t1, in_settings = seen[0]
    assert in_settings == [t1]
    assert t1 not in out.out + out.err
    assert "?tkn=" not in out.out
    assert amdx.AGENT_HOST_TEXT_VSCODE_ADDED.format(editor="VS Code", addr=f"127.0.0.1:{port}",
                                                    path=amdx._tilde(str(u / "settings.json")),
                                                    backup=amdx.AGENT_HOST_TEXT_VSCODE_BACKUP.format(
                                                        backup=amdx._tilde(str(u / "settings.json.a4sx-backup"))))\
        in out.err
    assert amdx.AGENT_HOST_TEXT_VSCODE_CONNECTS.format(editors="VS Code") in out.out   # a new entry: no reload
    assert amdx.AGENT_HOST_TEXT_VSCODE_REFRESHED.format(editors="VS Code") not in out.out
    assert amdx.AGENT_HOST_TEXT_VSCODE_TOKEN_NOTE in out.out
    assert (u / "settings.json.a4sx-backup").read_text() == COMMENTED
    # a plain restart, without --port: the port set up, a new token in the same entry, no new backup
    (u / "settings.json.a4sx-backup").write_text("marker")
    assert _run_host(monkeypatch, _ns(), during) == 0
    out = capsys.readouterr()
    t2, in_settings = seen[1]
    assert t2 == t1 and in_settings == [t2]   # #2219: plain restart keeps the token so VS Code reconnects
    assert t2 not in out.out + out.err and t1 not in out.out + out.err
    assert amdx.AGENT_HOST_TEXT_VSCODE_REFRESHED.format(editors="VS Code") in out.out
    # 0.51.0 (owner's test): Developer: Reload Window didn't reconnect the Agents window; closing and opening it did.
    # Close and open first (it always works), the session's Connect button as the shortcut
    assert ("VS Code: this start's token is in VS Code's settings. To reconnect VS Code's Agents window, close it and "
            "open it again (Chat: Open Agents Window); if the session shows \"Cannot reach a4sx cells\" with a Connect "
            "button, clicking Connect also works") in out.out
    assert "added" not in out.err and (u / "settings.json.a4sx-backup").read_text() == "marker"
    for line in COMMENTED.splitlines()[:3]:
        assert line in (u / "settings.json").read_text()


def test_a_restart_on_another_port_leaves_vscode_alone_and_says_so(_env, monkeypatch, capsys):
    u = _user(_env)
    amdx._agent_host_private_write(amdx.AGENT_HOST_VSCODE_FILE, {"host": "127.0.0.1", "port": 1, "editors":
                                                                 ["stable"], "pending": False})
    (u / "settings.json").write_text('{"chat.remoteAgentHosts": [{"address": "ws://127.0.0.1:1", "name": "a4sx '
                                     'cells", "connectionToken": "old"}]}')
    assert _run_host(monkeypatch, _ns(port=0)) == 0
    out = capsys.readouterr()
    assert "VS Code is set up for ws://127.0.0.1:1, but this host listens on ws://127.0.0.1:" in out.err
    assert "?tkn=" in out.out   # VS Code doesn't have it, so the address with the token is shown as before
    assert '"connectionToken": "old"' in (u / "settings.json").read_text()


def test_a_restart_after_the_entry_was_removed_does_not_add_it_back(_env, monkeypatch, capsys):
    u = _user(_env)
    amdx._agent_host_private_write(amdx.AGENT_HOST_VSCODE_FILE, {"host": "127.0.0.1", "port": 1, "editors":
                                                                 ["stable"], "pending": False})
    (u / "settings.json").write_text('{"a": 1}')
    monkeypatch.setattr(amdx._AhpHost, "listen", lambda self, h, p: ("127.0.0.1", 1))
    monkeypatch.setattr(amdx._AhpHost, "stop", lambda self: 0)
    assert _run_host(monkeypatch, _ns()) == 0
    out = capsys.readouterr()
    assert amdx.AGENT_HOST_TEXT_VSCODE_GONE.format(editor="VS Code", path=amdx._tilde(str(u / "settings.json")),
                                                   addr="127.0.0.1:1") in out.err
    assert (u / "settings.json").read_text() == '{"a": 1}'


def test_an_editor_refused_at_the_first_start_is_not_kept_recorded(_env, monkeypatch):
    # #2159 review: stable got its entry, insiders was refused; only stable stays, so no later "isn't there any more"
    def apply(fl, address, token, ensure, backup, fix, **_k):   # _k: info (#2178)
        if fl == "insiders":
            raise amdx.ConfigError("refused")
        return "added", f"/x/{fl}/settings.json", None
    monkeypatch.setattr(amdx, "_vscode_apply", apply)
    said = []
    vs = {"host": "127.0.0.1", "port": 8765, "editors": ["stable", "insiders"], "pending": True}
    done, fresh = amdx._agent_host_vscode_refresh(vs, "127.0.0.1", 8765, TOK, said.append)
    assert done == ["VS Code"] and fresh is True and said[-1] == "refused" and said[0].startswith("VS Code: added")
    saved = amdx._agent_host_private_read(amdx.AGENT_HOST_VSCODE_FILE)
    assert saved == {"host": "127.0.0.1", "port": 8765, "editors": ["stable"], "pending": False}


def test_status_shows_the_running_host_and_never_the_token(_env, monkeypatch, capsys):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    _live["addr"] = f"ws://127.0.0.1:{port}"
    u = _user(_env)
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [{"name": "alpha", "instance_id": "ins_a",
                                                             "mesh_name": "testmesh"}])
    got = {}

    def during():
        tok = _token_now(_env)
        capsys.readouterr()
        amdx.cmd_agent_host_status(_ns())
        amdx.cmd_agent_host_status(_ns(json=True))
        got.update(out=capsys.readouterr().out, tok=tok,
                   files={p.name: p.read_text() for p in (_env / "state" / "a4sx" / "agent-host").iterdir()
                          if p.name != "connection-token"})
    assert _run_host(monkeypatch, _ns(setup=True, port=port), during) == 0
    out = got["out"]
    assert got["tok"] not in out and "tkn" not in out
    assert all(got["tok"] not in t for t in got["files"].values())   # status.json and vscode.json
    assert f"running on ws://127.0.0.1:{port}/" in out and f"pid {os.getpid()}" in out
    assert "cells it serves: alpha (testmesh)" in out
    assert f"VS Code: set up for ws://127.0.0.1:{port} in VS Code" in out
    assert "last error: none" in out
    j = json.loads(out[out.index("{"):])
    assert j["running"] is True and j["vscode"]["editors"] == {"stable": "ok"} and j["last_error"] is None
    capsys.readouterr()
    amdx.cmd_agent_host_status(_ns())   # after the stop
    out = capsys.readouterr().out
    assert "not running (it stopped " in out


def test_status_shows_the_last_error_of_a_start_that_could_not_listen(_env, monkeypatch, capsys):
    def fail(self, h, p):
        raise amdx.ConfigError(amdx.AGENT_HOST_TEXT_LISTEN.format(addr="127.0.0.1:1", why="Address in use"))
    monkeypatch.setattr(amdx._AhpHost, "listen", fail)
    with pytest.raises(SystemExit):
        _run_host(monkeypatch, _ns(port=1))
    capsys.readouterr()
    amdx.cmd_agent_host_status(_ns())
    out = capsys.readouterr().out
    assert "not running (it stopped" in out and "couldn't listen on 127.0.0.1:1: Address in use" in out
    assert "VS Code: not set up" in out


def test_a_busy_port_with_vscode_set_up_points_to_setup_vscode(_env, monkeypatch, capsys):
    # #2159 review: "pick another --port" would leave VS Code's entry on the old port
    s = __import__("socket").socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        amdx._agent_host_private_write(amdx.AGENT_HOST_VSCODE_FILE, {"host": "127.0.0.1", "port": port,
                                                                     "editors": ["stable"], "pending": False})
        monkeypatch.setattr(amdx._ah_socket.socket, "setsockopt", lambda *a: None)   # no SO_REUSEADDR: it's busy
        with pytest.raises(SystemExit) as e:
            _run_host(monkeypatch, _ns())
    finally:
        s.close()
    msg = str(e.value.code)
    assert f"couldn't listen on 127.0.0.1:{port}: " in msg
    assert "agent-host setup-vscode --port N" in msg and "Pick another --port" not in msg
    assert "remove the old \"a4sx cells\" entry" in msg


@pytest.mark.parametrize("pending,other_port", [(True, False), (False, True)])
def test_a_busy_port_vscode_isnt_set_up_for_gets_the_plain_text(_env, monkeypatch, capsys, pending, other_port):
    s = __import__("socket").socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        amdx._agent_host_private_write(amdx.AGENT_HOST_VSCODE_FILE, {"host": "127.0.0.1",
                                                                     "port": port + 1 if other_port else port,
                                                                     "editors": ["stable"], "pending": pending})
        monkeypatch.setattr(amdx._ah_socket.socket, "setsockopt", lambda *a: None)
        with pytest.raises(SystemExit) as e:
            _run_host(monkeypatch, _ns(port=port))
    finally:
        s.close()
    msg = str(e.value.code)
    assert f"couldn't listen on 127.0.0.1:{port}: " in msg and "Pick another --port" in msg
    assert "setup-vscode --port N" not in msg


def test_a_refusal_at_the_first_start_says_to_run_setup_vscode_again(_env, monkeypatch):
    # #2159 review: the refused editor isn't kept recorded, so "start the host again" wouldn't retry it
    fixes = []

    def apply(fl, address, token, ensure, backup, fix, **_k):   # _k: info (#2178)
        fixes.append(fix)
        return "same", f"/x/{fl}/settings.json", None
    monkeypatch.setattr(amdx, "_vscode_apply", apply)
    for pending in (True, False):
        vs = {"host": "127.0.0.1", "port": 8765, "editors": ["stable"], "pending": pending}
        amdx._agent_host_vscode_refresh(vs, "127.0.0.1", 8765, TOK, lambda t: None)
    assert fixes == [amdx.AGENT_HOST_TEXT_VSCODE_FIX_SETUP, amdx.AGENT_HOST_TEXT_VSCODE_FIX_START]


def test_the_host_records_errors_but_never_a_token(_env):
    st = amdx._AgentHostStatus("127.0.0.1", 1)
    h = amdx._AhpHost(amdx._AgentHostTokenMemory(), say=lambda t: None, cells=lambda: [])
    h.status = st
    h.error("«alpha»: a4sx launch didn't start «alpha»: no")
    rec = amdx._agent_host_private_read(amdx.AGENT_HOST_STATUS_FILE)
    assert rec["last_error"]["text"].startswith("«alpha»: a4sx launch didn't start")
    assert h.tok.token() not in json.dumps(rec)
    p = _env / "state" / "a4sx" / "agent-host" / "status.json"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600


def test_setup_while_the_host_runs_gives_vscode_that_hosts_token(_env, monkeypatch, capsys):
    u = _user(_env)
    store = amdx._AgentHostTokenFile()
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"pid": os.getpid(), "addr": "127.0.0.1",
                                                                 "port": 4321, "stopped_at": None,
                                                                 "token_fp": amdx._agent_host_token_fp(store.token())})
    # 0.40.1: the running host is proved with the token (its probe answer), not by an open port
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: pytest.fail("identity by an open port"))
    monkeypatch.setattr(amdx, "_agent_host_probe",
                        lambda a, p, t: "proved" if (a, p, t) == ("127.0.0.1", 4321, store.token()) else None)
    assert amdx.cmd_agent_host_setup_vscode(_ns()) == 0
    out = capsys.readouterr()
    v = _val((u / "settings.json").read_text())
    assert v[amdx.VSCODE_KEY_HOSTS] == [{"address": "ws://127.0.0.1:4321", "name": "a4sx cells",
                                         "connectionToken": store.token()}]
    assert store.token() not in out.out + out.err
    assert amdx.AGENT_HOST_TEXT_VSCODE_RUNNING.format(addr="127.0.0.1:4321") in out.out
    assert amdx._agent_host_vscode_load() == {"host": "127.0.0.1", "port": 4321, "editors": ["stable"],
                                              "pending": False}
    with pytest.raises(SystemExit) as e:   # another port while it runs: refused, nothing changed
        amdx.cmd_agent_host_setup_vscode(_ns(port=9999))
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_VSCODE_RUNNING_PORT.format(addr="127.0.0.1:4321", port=9999)
    store.remove()


def test_setup_no_start_adds_the_entry_without_a_token(_env, capsys):
    u = _user(_env)
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True, port=8800)) == 0
    v = _val((u / "settings.json").read_text())
    assert v[amdx.VSCODE_KEY_HOSTS] == [{"address": "ws://127.0.0.1:8800", "name": "a4sx cells"}]
    assert amdx.AGENT_HOST_TEXT_VSCODE_NO_START.format(addr="127.0.0.1:8800") in capsys.readouterr().out
    assert amdx._agent_host_vscode_load()["pending"] is False


def test_setup_without_vscode_is_refused_with_the_snippet(_env):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_ns())
    msg = e.value.code
    assert msg.startswith("a4sx: found no VS Code settings folder (") and "Nothing was changed" in msg
    assert '"address": "ws://127.0.0.1:8765"' in msg
    assert amdx._agent_host_vscode_load() is None
    with pytest.raises(SystemExit) as e:
        _user(_env)
        amdx.cmd_agent_host_setup_vscode(_ns(editor="vscodium"))
    assert "--editor vscodium: no settings folder for it" in e.value.code and "(stable)" in e.value.code


def test_setup_with_only_malformed_settings_starts_nothing(_env, monkeypatch, capsys):
    u = _user(_env)
    (u / "settings.json").write_text("{,}")
    monkeypatch.setattr(amdx, "cmd_agent_host", lambda a: pytest.fail("the host must not start"))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_ns())
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_VSCODE_ALL_FAILED
    assert "couldn't read" in capsys.readouterr().err
    assert (u / "settings.json").read_text() == "{,}" and amdx._agent_host_vscode_load() is None


def test_setup_off_stops_the_updates(_env, capsys):
    _user(_env)
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    assert amdx.cmd_agent_host_setup_vscode(_ns(off=True)) == 0
    assert amdx._agent_host_vscode_load() is None
    assert amdx.cmd_agent_host_setup_vscode(_ns(off=True)) == 0
    assert capsys.readouterr().out.endswith(amdx.AGENT_HOST_TEXT_VSCODE_OFF + "\n"
                                            + amdx.AGENT_HOST_TEXT_VSCODE_OFF_NONE + "\n")


def test_the_cli_routes_the_subcommands(monkeypatch):
    seen = {}
    monkeypatch.setattr(amdx, "cmd_agent_host_setup_vscode", lambda a: seen.update(s=a) or 0)
    monkeypatch.setattr(amdx, "cmd_agent_host_status", lambda a: seen.update(t=a) or 0)
    monkeypatch.setattr(amdx, "cmd_agent_host", lambda a: seen.update(h=a) or 0)
    for argv in (["agent-host", "--local-login", "setup-vscode", "--port", "9000"], ["agent-host", "status"],
                 ["agent-host", "--port", "5"]):
        monkeypatch.setattr(amdx.sys, "argv", ["a4sx"] + argv)
        monkeypatch.delenv("A4SX_MESH_SESSION", raising=False)
        monkeypatch.delenv("A4SX_HARNESS", raising=False)
        try:
            amdx.main()
        except SystemExit as e:
            assert not e.code
    assert seen["s"].local_login is True and seen["s"].port == 9000   # given before the subcommand: kept
    assert seen["t"].agent_host_cmd == "status" and seen["h"].port == 5


def test_the_settings_dir_files_are_in_the_dir_the_cells_are_denied():
    for name in (amdx.AGENT_HOST_VSCODE_FILE, amdx.AGENT_HOST_STATUS_FILE):
        assert os.path.dirname(amdx._agent_host_private_path(name)) == os.path.dirname(amdx._agent_host_token_path())


def test_setup_never_pairs_a_running_hosts_address_with_another_starts_token(_env, monkeypatch):
    u = _user(_env)
    store = amdx._AgentHostTokenFile()   # a second start replaced the file; status.json is still the first host's
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"pid": os.getpid(), "addr": "127.0.0.1",
                                                                 "port": 4321, "stopped_at": None,
                                                                 "token_fp": "0123456789abcdef"})
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: True)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_ns())
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_VSCODE_RUNNING_TOKEN.format(
        addr="127.0.0.1:4321", why="it holds the token of another start of the host")
    assert not (u / "settings.json").exists() and store.token() not in e.value.code
    store.remove()


def test_a_short_write_never_replaces_the_settings(_env, monkeypatch):
    u = _user(_env)
    (u / "settings.json").write_text(COMMENTED)
    real = os.write
    monkeypatch.setattr(amdx.os, "write", lambda fd, b: real(fd, bytes(b)[:10]) and 0)   # the disk is full
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=False, fix="F")
    assert "couldn't write" in str(e.value) and TOK not in str(e.value)
    assert (u / "settings.json").read_text() == COMMENTED and [p.name for p in u.iterdir()] == ["settings.json"]


def test_short_writes_are_continued(tmp_path, monkeypatch):
    real = os.write
    monkeypatch.setattr(amdx.os, "write", lambda fd, b: real(fd, bytes(b)[:3]))
    fd = os.open(tmp_path / "f", os.O_WRONLY | os.O_CREAT, 0o600)
    amdx._ah_write_all(fd, b"0123456789")
    os.close(fd)
    assert (tmp_path / "f").read_bytes() == b"0123456789"


def test_a_name_with_a_bad_escape_is_refused_not_a_crash(_env):
    with pytest.raises(amdx._VscodeRefusal) as e:
        _plan('{"\\q": 1}')
    assert e.value.kind == "malformed" and "escape" in e.value.why
    u = _user(_env)
    (u / "settings.json").write_text('{"\\q": 1}')
    assert amdx._agent_host_vscode_entry_state("stable", ADDR) == "unreadable"


def test_the_first_backup_is_kept(_env):
    u = _user(_env)
    (u / "settings.json").write_text(COMMENTED)
    amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=True, fix="F")
    amdx._vscode_apply("stable", ADDR, TOK2, ensure=True, backup=True, fix="F")
    assert (u / "settings.json.a4sx-backup").read_text() == COMMENTED


def test_a_settings_folder_reached_through_a_link_is_refused(_env):
    real = _env / "dotfiles" / "Code"
    (real / "User").mkdir(parents=True)
    (_env / "cfg").mkdir(exist_ok=True)
    (_env / "cfg" / "Code").symlink_to(real)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=True, fix="F")
    assert "symbolic link" in str(e.value) and not any((real / "User").iterdir())


def test_bool_and_number_are_not_confused_by_the_read_back(monkeypatch):
    real = amdx._jsonc_apply
    monkeypatch.setattr(amdx, "_jsonc_apply", lambda text, edits: real(text, edits).replace(": true", ": 1"))
    with pytest.raises(amdx._VscodeRefusal):
        _plan("{}")


def test_a_second_start_is_refused_before_it_touches_the_running_hosts_token(_env, monkeypatch, capsys):
    store = amdx._AgentHostTokenFile()
    amdx._agent_host_private_write(amdx.AGENT_HOST_STATUS_FILE, {"pid": os.getpid(), "addr": "127.0.0.1",
                                                                 "port": 4321, "stopped_at": None})
    monkeypatch.setattr(amdx, "_agent_host_port_open", lambda a, p: True)
    monkeypatch.setattr(amdx, "_agent_host_token_store", lambda: pytest.fail("no new token"))
    with pytest.raises(SystemExit) as e:
        _run_host(monkeypatch, _ns())
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_ALREADY.format(addr="127.0.0.1:4321", pid=os.getpid())
    assert _token_now(_env) == store.token()
    store.remove()


def test_a_swapped_settings_folder_is_never_written(_env, monkeypatch):
    u = _user(_env)
    (u / "settings.json").write_text(COMMENTED)
    other = _env / "cfg" / "Code" / "Other"
    other.mkdir()
    (other / "settings.json").write_text(COMMENTED)
    real = amdx._vscode_read

    def read_then_swap(path, *a, **kw):
        out = real(path, *a, **kw)
        os.rename(u, _env / "cfg" / "Code" / "Moved")   # the checked folder goes away ...
        os.rename(other, u)                              # ... and another one takes its name
        return out
    monkeypatch.setattr(amdx, "_vscode_read", read_then_swap)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._vscode_apply("stable", ADDR, TOK, ensure=True, backup=False, fix="F")
    assert "changed while a4sx was editing it" in str(e.value)
    assert (u / "settings.json").read_text() == COMMENTED


def test_setup_needs_a_fixed_port(_env):
    _user(_env)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_ns(port=0))
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_SETUP_PORT.format(port=0)
    assert "(0 takes any free one)" not in e.value.code


def test_a_no_start_setup_that_writes_nothing_leaves_no_opt_in(_env, monkeypatch, capsys):
    _user(_env)
    real = amdx._vscode_apply

    def fail_on_write(*a, **kw):
        if kw.get("dry"):
            return real(*a, **kw)
        raise amdx.ConfigError("disk says no")
    monkeypatch.setattr(amdx, "_vscode_apply", fail_on_write)
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    assert amdx._agent_host_vscode_load() is None


def test_a_localhost_entry_is_the_same_host():
    old = '{"chat.remoteAgentHosts": [{"address": "localhost:8765", "name": "mine", "connectionToken": "old"}]}'
    new, what = _plan(old, ensure=False)
    assert what == "updated" and _val(new)[amdx.VSCODE_KEY_HOSTS] == [
        {"address": "localhost:8765", "name": "mine", "connectionToken": TOK}]


def test_0472_status_shows_the_claude_version_each_cell_runs(_env, monkeypatch, capsys):
    import threading
    import time as _t
    st = amdx._AgentHostStatus("127.0.0.1", 8765)
    h = object.__new__(amdx._AhpHost)
    h.status = st
    paths = {"alpha": "/x/ext/anthropic.claude-code-2.1.328-win32-x64/claude", "beta": "/x/bin/claude"}
    want = {"alpha": None, "beta": None}
    monkeypatch.setattr(amdx, "_load_config", lambda a=None: None)
    monkeypatch.setattr(amdx, "_claude_host_version", lambda p: "2.1.328" if "2.1.328" in p else "2.1.329")
    for name in ("alpha", "beta"):
        monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg, n=name: (paths[n], None))
        h.claude_seen(name)
        want[name] = st.d["claude_cells"][name]["at"]
    for _ in range(100):   # the version thread
        cells = st.d.get("claude_cells") or {}
        if all((cells.get(n) or {}).get("version") for n in paths):
            break
        _t.sleep(0.02)
    with st.lock:   # its last write is done
        pass
    assert st.d["claude_cells"]["alpha"]["version"] == "2.1.328" and st.d["claude_cells"]["beta"]["version"] == "2.1.329"
    assert st.d["claude"]["path"] == "/x/bin/claude" and st.d["claude"]["version"] == "2.1.329"
    capsys.readouterr()
    amdx.cmd_agent_host_status(_ns())
    out = capsys.readouterr().out
    assert "Claude Code version each cell runs (at its last start): alpha 2.1.328, beta 2.1.329" in out
    amdx.cmd_agent_host_status(_ns(json=True))
    j = json.loads(capsys.readouterr().out)
    assert j["claude_cells"]["alpha"]["version"] == "2.1.328"
    for t in threading.enumerate():
        if t.name == "ahp-claude-version":
            t.join(2)
    assert not [t for t in threading.enumerate() if t.name == "ahp-claude-version" and t.is_alive()]


def test_0472_the_version_is_asked_once_per_program_file(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_claude_version", lambda p, quiet=False: calls.append((p, quiet)) or (2, 1, 329))
    monkeypatch.setattr(amdx, "_CLAUDE_HOST_VERSIONS", {})
    exe = tmp_path / "claude"
    exe.write_text("#!/bin/sh\n")
    assert amdx._claude_host_version(str(exe)) == "2.1.329" == amdx._claude_host_version(str(exe))
    assert len(calls) == 1
    exe.write_text("#!/bin/sh\n# updated in place\n")   # another size: asked again
    amdx._claude_host_version(str(exe))
    assert len(calls) == 2
    assert amdx._claude_host_version(str(tmp_path / "gone")) is None


def test_setup_turning_a_false_on_says_so():
    """0.59.0: setup-vscode may turn chat.remoteAgentHostsEnabled false into true, and says so."""
    info: dict = {}
    new, what = amdx._vscode_plan('{"chat.remoteAgentHostsEnabled": false}', ADDR, TOK, True, info)
    assert _val(new)[amdx.VSCODE_KEY_ENABLED] is True and info.get("enabled_on") is True
    lines = amdx._vscode_result_lines(what, "VS Code", "127.0.0.1:8765", "/x/settings.json", None, info)
    want = amdx.AGENT_HOST_TEXT_VSCODE_ENABLED_ON.format(editor="VS Code", path="/x/settings.json")
    assert want in lines
    assert want == ('VS Code: "chat.remoteAgentHostsEnabled" was not true in /x/settings.json; a4sx set it to true so '
                    'the Agents window can see this host. Set it to false to turn this off')
    info2: dict = {}
    amdx._vscode_plan('{"chat.remoteAgentHostsEnabled": true}', ADDR, TOK, True, info2)
    assert "enabled_on" not in info2   # only when it wasn't true
    info3: dict = {}   # review: any other value than true (here a string) is said the same, neutrally
    assert _val(amdx._vscode_plan('{"chat.remoteAgentHostsEnabled": "yes"}', ADDR, TOK, True, info3)[0])[
        amdx.VSCODE_KEY_ENABLED] is True and info3.get("enabled_on") is True


def test_the_start_texts_lead_with_close_and_open_and_name_connect_as_the_shortcut():
    """VS Code 1.147.0: the session can sit at "Reconnecting … Try Now" with no
    Connect button; closing and opening the Agents window always reconnects, so it leads; Connect is the shortcut."""
    advice = ("close the Agents window and open it again (Chat: Open Agents Window); if the session shows \"Cannot "
              "reach a4sx cells\" with a Connect button, clicking Connect also works")
    sentence = ("To reconnect VS Code's Agents window, close it and open it again (Chat: Open Agents Window); if the "
                "session shows \"Cannot reach a4sx cells\" with a Connect button, clicking Connect also works")
    assert amdx.AGENT_HOST_TEXT_VSCODE_RELOAD == sentence == amdx.AGENT_HOST_TEXT_RECONNECT_SENTENCE
    for t in (amdx.AGENT_HOST_TEXT_VSCODE_REFRESHED, amdx.AGENT_HOST_TEXT_VSCODE_RUNNING):
        assert t.endswith(amdx.AGENT_HOST_TEXT_VSCODE_RELOAD), t
    assert amdx.AGENT_HOST_TEXT_VSCODE_CONNECTS.format(editors="VS Code") == (
        "VS Code: the host and this start's token are in VS Code's settings; VS Code connects by itself (open the "
        "Agents window). After later restarts of the host, " + advice)
    # Every reconnect text of the host agrees, the old-token line in its terminal and the refusal too
    assert amdx.AGENT_HOST_TEXT_RECONNECT_ADVICE == advice and f'"Cannot reach {amdx.AGENT_HOST_VSCODE_NAME}"' in advice
    assert amdx.AGENT_HOST_TEXT_OLD_TOKEN == (
        "a VS Code window still connects with the token of an earlier start of this host (expected after a restart, "
        "not a fault); it was refused. To reconnect it with this start's token, " + advice)
    assert ("doesn't reach the Agents window). " + sentence + ". If you didn't "
            "just restart the host") in amdx.AGENT_HOST_TEXT_REFUSED_TOKEN_VSCODE


def test_a_setup_that_changes_nothing_doesnt_repeat_the_token_paragraph(_env, capsys):
    """#2309 F13: `setup-vscode --no-start` on an editor already set up printed the
    five-line token paragraph again. It comes only when the run wrote the entry or a token."""
    _user(_env)
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    first = capsys.readouterr().out
    assert amdx._vscode_token_note() in first                                    # written: said once
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    again = capsys.readouterr().out
    assert "already has the \"a4sx cells\" entry (ws://127.0.0.1:8765)" in again
    assert "The connection token is in VS Code's settings.json in plain text" not in again
    assert amdx.AGENT_HOST_TEXT_VSCODE_NO_START.format(addr="127.0.0.1:8765") in again   # the line one acts on stays
