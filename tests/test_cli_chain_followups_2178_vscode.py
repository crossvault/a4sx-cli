"""#2178 item 5 (#2159 follow-ups): `agent-host setup-vscode --port N` moves this host's old "a4sx cells" entry
instead of leaving it behind, and `agent-host status` says "not found" for a VS Code folder that is gone."""
from __future__ import annotations

import json

from tests.test_cli_agent_host_p3 import TOK, _env, _ns, _user, _val, amdx  # noqa: F401


def test_setup_on_another_port_moves_the_entry(_env, capsys):
    u = _user(_env)
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True, port=8800)) == 0
    capsys.readouterr()
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True, port=8811)) == 0
    v = _val((u / "settings.json").read_text())
    assert v[amdx.VSCODE_KEY_HOSTS] == [{"address": "ws://127.0.0.1:8811", "name": "a4sx cells"}]
    out = capsys.readouterr().out
    assert ('VS Code: moved the "a4sx cells" entry from ws://127.0.0.1:8800 to ws://127.0.0.1:8811 in '
            f'{amdx._tilde(str(u / "settings.json"))}, so VS Code doesn\'t keep trying the old port (the file as it was '
            'is in') in out


def test_a_moved_entry_keeps_its_comments_and_other_hosts(_env, capsys):
    u = _user(_env)
    text = """{
    // mine
    "chat.remoteAgentHosts": [
        { "address": "ws://10.0.0.5:9000", "name": "a4sx cells" }, // another machine: never touched
        { "address": "ws://localhost:8765/?tkn=old", "name": "a4sx cells", "connectionToken": "old" },
        { "address": "ws://127.0.0.1:7000", "name": "my other host" }
    ],
    "chat.remoteAgentHostsEnabled": true
}
"""
    (u / "settings.json").write_text(text)
    new, what = amdx._vscode_plan(text, "ws://127.0.0.1:8811", TOK, True, info := {})
    assert what == "replaced" and info == {"old": "ws://127.0.0.1:8765", "more": 0}
    v = _val(new)
    assert v[amdx.VSCODE_KEY_HOSTS] == [
        {"address": "ws://10.0.0.5:9000", "name": "a4sx cells"},
        {"address": "ws://127.0.0.1:8811", "name": "a4sx cells", "connectionToken": TOK},
        {"address": "ws://127.0.0.1:7000", "name": "my other host"}]
    assert "// mine" in new and "// another machine: never touched" in new


def test_several_old_entries_one_is_moved_the_others_are_named(_env):
    text = json.dumps({"chat.remoteAgentHosts": [{"address": "ws://127.0.0.1:1111", "name": "a4sx cells"},
                                                 {"address": "ws://[::1]:2222", "name": "a4sx cells"}]})
    new, what = amdx._vscode_plan(text, "ws://127.0.0.1:8811", None, True, info := {})
    assert what == "replaced" and info["more"] == 1
    lines = amdx._vscode_result_lines(what, "VS Code", "127.0.0.1:8811", "/s.json", None, info)
    assert lines[1] == ('VS Code: /s.json has 1 more "a4sx cells" entries for this host on other ports; a4sx left them '
                        "as they are. VS Code tries each one: remove those you don't use in that file (Preferences: "
                        "Open User Settings (JSON)).")


def test_a_start_never_moves_an_entry_only_a_setup_does(_env):
    text = json.dumps({"chat.remoteAgentHosts": [{"address": "ws://127.0.0.1:1111", "name": "a4sx cells"}]})
    assert amdx._vscode_plan(text, "ws://127.0.0.1:8811", TOK, False) == (text, "gone")


def test_status_says_not_found_for_a_missing_vscode_folder(_env, capsys):
    u = _user(_env)
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True, port=8800)) == 0
    (u / "settings.json").unlink()
    u.rmdir()
    capsys.readouterr()
    amdx.cmd_agent_host_status(_ns())
    out = capsys.readouterr().out
    assert (f"VS Code: set up, but VS Code's settings folder {amdx._tilde(str(u))} was not found (uninstalled, or "
            "moved): run `a4sx agent-host setup-vscode`") in out
    assert "can not be read" not in out
