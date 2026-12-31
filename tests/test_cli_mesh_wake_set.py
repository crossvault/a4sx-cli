"""`a4sx mesh cell wake set|show|off|test` (the cell wake hook, the owner's side).

The secret comes only from a private file of this user, goes only into the PUT body, and is never printed, put in a
subprocess's argv or shown again. A set is always a confirm intent: the CLI prints the link and says nothing changes
until the person types the cell's name there. Inside a cell every change is refused. The registry is the fake HTTP
server of test_cli_mesh_registry.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from tests.test_cli_mesh_registry import CFI, MESH, amdx, ns, out_of, reg  # noqa: F401

SECRET = "wk-S3cr3t-value-0123456789"
INS = "ins_" + "a" * 32
INS2 = "ins_" + "b" * 32
OTHER_MESH = "msh_" + "0" * 31 + "2"
URL = "https://bot.example.com/hooks/wake"
VIEW = {"enabled": True, "host": "bot.example.com", "fp": "ab12cd34", "set_at": "2026-12-01T10:00:00Z",
        "min_gap_min": 5, "daily_cap": 20, "used_today": 3, "last_at": "2026-12-02T08:00:00Z", "last_result": "2xx",
        "last_latency_ms": 120, "paused_until": None, "disabled_reason": None, "mark": None, "banner": None}


def row(name="grok-bot", iid=INS, mesh=MESH, mesh_name="review-ring", wake=VIEW, wakeable=True):
    r = {"mesh_id": mesh, "mesh_name": mesh_name, "instance_id": iid, "name": name, "status": "active"}
    if wake is not ...:
        r.update(wake=wake, wakeable=wakeable)
    return r


@pytest.fixture
def cells(reg):
    reg.on("GET", "/me/mesh/cells", (200, {"machines": [], "cells": [row()]}))
    return reg


@pytest.fixture
def secret_file(tmp_path):
    p = tmp_path / "wake.secret"
    p.write_text(SECRET + "\n")
    os.chmod(p, 0o600)
    return p


@pytest.fixture(autouse=True)
def _not_in_cell(monkeypatch):
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)


@pytest.fixture
def spawned(monkeypatch):
    """Every subprocess started while the command runs (none should carry the secret)."""
    seen: list = []
    real = subprocess.Popen.__init__

    def rec(self, args, *a, **k):
        seen.append(args)
        return real(self, args, *a, **k)
    monkeypatch.setattr(subprocess.Popen, "__init__", rec)
    return seen


def W(**kw):
    base = dict(cell="grok-bot", mesh=None, url=URL, secret_file=None, min_gap=None, daily_cap=None)
    base.update(kw)
    return ns(**base)


def wake_path(iid=INS, tail=""):
    return f"/me/mesh/cells/{iid}/wake{tail}"


# ---- set ------------------------------------------------------------------------------------------------------------
def test_set_sends_the_contract_body_prints_the_confirm_link_and_claims_nothing(cells, secret_file, capsys, spawned):
    cells.on("PUT", wake_path(), cells.needs_signin())
    rc = amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file), min_gap=10, daily_cap=50))
    assert rc == amdx.MESH_EXIT_NEEDS_BROWSER
    put = [c for c in cells.calls if c.method == "PUT"]
    assert len(put) == 1 and put[0].path == wake_path()
    assert put[0].body == {"url": URL, "secret": SECRET, "min_gap_min": 10, "daily_cap": 50}   # one "\n" stripped
    url = f"http://{cells.base}/meshes/confirm/{CFI}"
    text = out_of(capsys)
    assert url in text and amdx.MESH_TEXT_NEEDS_BROWSER in text
    assert "Nothing changes until you open this link and type «grok-bot» on the page." in text
    assert text.rstrip().endswith("Nothing changes until you open this link and type «grok-bot» on the page.")
    assert "When you have confirmed it" not in text                     # one closing line, ours
    for word in ("is set", "was set", "done"):
        assert word not in text.lower()
    assert SECRET not in text
    assert all(SECRET not in json.dumps(a, default=str) for a in spawned)
    for c in cells.calls:                                   # only the PUT body carries it: no path, no header
        assert SECRET not in c.path and SECRET not in (c.auth or "")
        if c.method != "PUT":
            assert SECRET not in json.dumps(c.body)


def test_set_leaves_out_the_limits_not_given_and_the_server_defaults_them(cells, secret_file, capsys):
    cells.on("PUT", wake_path(), cells.needs_signin())
    amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert [c.body for c in cells.calls if c.method == "PUT"] == [{"url": URL, "secret": SECRET}]


def test_a_202_confirm_answer_is_the_same_browser_step(cells, secret_file, capsys):
    cells.on("PUT", wake_path(), (202, {"intent_id": CFI, "confirm_url": f"http://{cells.base}/meshes/confirm/{CFI}",
                                        "expires_at": "2026-12-02T12:00:00Z"}))
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == amdx.MESH_EXIT_NEEDS_BROWSER
    text = out_of(capsys)
    assert f"/meshes/confirm/{CFI}" in text and "type «grok-bot» on the page" in text


def test_a_foreign_confirm_link_is_not_shown_and_no_typed_name_line(cells, secret_file, capsys):
    cells.on("PUT", wake_path(), cells.needs_signin("https://evil.example/meshes/confirm/" + CFI))
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == amdx.MESH_EXIT_NEEDS_BROWSER
    text = out_of(capsys)
    assert "evil.example" not in text and "gave no confirmation link" in text
    assert "type «grok-bot»" not in text and cells.opened == []


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o620, 0o602, 0o660])
def test_a_secret_file_others_can_access_is_refused_with_the_chmod_fix(cells, secret_file, capsys, mode):
    os.chmod(secret_file, mode)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert str(e.value) == (f"a4sx: --secret-file: other users can access {secret_file}. Fix it with "
                            f"`chmod 600 {secret_file}`, then run this again. Nothing was sent.")
    assert cells.calls == [] and SECRET not in str(e.value) + out_of(capsys)


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_0600_or_stricter_is_accepted(cells, secret_file, capsys, mode):
    os.chmod(secret_file, mode)
    cells.on("PUT", wake_path(), cells.needs_signin())
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == amdx.MESH_EXIT_NEEDS_BROWSER


def test_a_secret_file_of_another_user_is_refused(cells, secret_file, monkeypatch):
    other = os.getuid() + 1                      # amdx.os IS os: taken before the patch
    monkeypatch.setattr(amdx.os, "getuid", lambda: other)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert str(e.value) == (f"a4sx: --secret-file: {secret_file} belongs to another user; use a file of your own. "
                            "Nothing was sent.")
    assert cells.calls == []


def test_a_missing_file_a_directory_and_a_fifo_are_refused(cells, tmp_path):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(tmp_path / "nope")))
    assert str(e.value).startswith(f"a4sx: --secret-file: can't read {tmp_path / 'nope'} (")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(tmp_path)))
    assert str(e.value) == f"a4sx: --secret-file: {tmp_path} is not a regular file. Nothing was sent."
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(SystemExit) as e:                     # O_NONBLOCK: refused, never a hang
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(fifo)))
    assert "is not a regular file" in str(e.value)
    assert cells.calls == []


@pytest.mark.parametrize("content", ["short\n", "has a space inside\n", "two\nlines-of-secret\n", "x" * 1025,
                                     "tab\tinside-secret", "ünicode-secret-value", "", "\n", SECRET + "\n\n"])
def test_a_secret_outside_the_servers_rule_is_refused_without_echoing_it(cells, secret_file, content, capsys):
    secret_file.write_text(content)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert str(e.value) == ("a4sx: --secret-file: the secret must be one line of 8 to 1024 printable ASCII "
                            "characters, without spaces. Nothing was sent.")
    assert cells.calls == []
    if content.strip():
        assert content.strip() not in str(e.value) + out_of(capsys)


@pytest.mark.parametrize("content", [SECRET, SECRET + "\n", SECRET + "\r\n", "x" * 1024, "x" * 1024 + "\n"])
def test_exactly_one_trailing_newline_is_stripped(cells, secret_file, content, capsys):
    secret_file.write_text(content, newline="")
    cells.on("PUT", wake_path(), cells.needs_signin())
    amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert [c.body["secret"] for c in cells.calls if c.method == "PUT"] == [content.rstrip("\r\n")]


@pytest.mark.parametrize("flag,val,text", [
    ("min_gap", 0, "a4sx: --min-gap: use 1 to 60 minutes. Nothing was sent."),
    ("min_gap", 61, "a4sx: --min-gap: use 1 to 60 minutes. Nothing was sent."),
    ("daily_cap", 0, "a4sx: --daily-cap: use 1 to 200 wakes a day. Nothing was sent."),
    ("daily_cap", 201, "a4sx: --daily-cap: use 1 to 200 wakes a day. Nothing was sent."),
])
def test_the_bounds_are_refused_before_anything_is_sent(cells, secret_file, flag, val, text):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file), **{flag: val}))
    assert str(e.value) == text and cells.calls == []


@pytest.mark.parametrize("gap,cap", [(1, 1), (60, 200)])
def test_the_bounds_themselves_are_accepted(cells, secret_file, capsys, gap, cap):
    cells.on("PUT", wake_path(), cells.needs_signin())
    amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file), min_gap=gap, daily_cap=cap))
    assert [c.body for c in cells.calls if c.method == "PUT"][0]["min_gap_min"] == gap


@pytest.mark.parametrize("url,why", [
    ("http://bot.example.com/w", "must start with https://"),
    ("https://user:pw@bot.example.com/w", "must not carry a user name or password (put the secret in the secret file)"),
    ("https://bot.example.com/w?token=abc", "must not carry a query string or fragment (put the secret in the secret "
                                            "file)"),
    ("https://bot.example.com:8443/w", "must use port 443"),
    ("https://bot.example.com/a b", "must be plain ASCII without spaces"),
    ("https://" + "a" * 2050, "is empty or longer than 2048 characters"),
    ("", "is empty or longer than 2048 characters"),
])
def test_a_wake_address_the_server_would_refuse_is_refused_here_without_echoing_it(cells, secret_file, url, why):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file), url=url))
    assert str(e.value) == f"a4sx: --url: the wake address {why}. Nothing was sent."
    assert cells.calls == []
    if url:
        assert url not in str(e.value)


def test_the_servers_url_refusal_is_one_line(cells, secret_file, capsys):
    cells.on("PUT", wake_path(), (400, {"error": {"code": "wake_url_refused", "message": "That wake address is "
                                                  "refused: its host 'bot.example.com' resolves to a non-public "
                                                  "address. Nothing was saved.", "details": {"field": "url"}}}))
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == 1
    text = out_of(capsys)
    assert "set the wake hook failed: wake_url_refused: That wake address is refused" in text
    assert SECRET not in text


def test_an_inactive_cell_is_said_plainly(cells, secret_file, capsys):
    cells.on("PUT", wake_path(), (409, {"error": {"code": "wake_unavailable", "message": "x",
                                                  "details": {"reason": "cell_not_active"}}}))
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == 1
    assert "a4sx: «grok-bot» isn't active yet: start it once first. Nothing was changed." in out_of(capsys)


# ---- the cell -------------------------------------------------------------------------------------------------------
def test_the_cell_is_found_by_id_and_by_name_in_the_named_mesh(reg, secret_file, capsys):
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(), row(iid=INS2, mesh=OTHER_MESH, mesh_name="lab")]}))
    reg.on("PUT", r"/me/mesh/cells/ins_\w+/wake", reg.needs_signin())
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert str(e.value) == (f"a4sx: several of your cells are named «grok-bot» (in {MESH}, {OTHER_MESH}): add "
                            "--mesh MESH_ID. Nothing was changed.")
    amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file), mesh="lab"))
    amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file), cell=INS))
    assert [c.path for c in reg.calls if c.method == "PUT"] == [wake_path(INS2), wake_path(INS)]


def test_an_unknown_or_malformed_cell_is_refused(cells, secret_file):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_show(W(cell="nobody"))
    assert str(e.value) == "a4sx: you have no cell named «nobody». Nothing was changed."
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_show(W(cell="Bad Name"))
    assert str(e.value) == ("a4sx: 'Bad Name' is neither a cell name (1-48 lowercase letters, digits and dashes) nor "
                            "a cell id (ins_…).")


def test_not_signed_in_is_the_existing_hint(reg, secret_file, monkeypatch):
    monkeypatch.delenv("A4SX_SESSION", raising=False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert str(e.value) == "a4sx: " + amdx.MESH_TEXT_NOT_SIGNED_IN.format(prog="a4sx")
    assert reg.calls == []


# ---- in a cell ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("env", [("A4SX_HARNESS", "claude"), ("A4SX_MESH_SESSION", "1")])
@pytest.mark.parametrize("verb", ["set", "off", "test"])
def test_inside_a_cell_every_change_is_refused(cells, secret_file, monkeypatch, env, verb):
    monkeypatch.setenv(*env)
    fn = {"set": amdx.cmd_mesh_cell_wake_set, "off": amdx.cmd_mesh_cell_wake_off,
          "test": amdx.cmd_mesh_cell_wake_test}[verb]
    with pytest.raises(SystemExit) as e:
        fn(W(secret_file=str(secret_file)))
    assert str(e.value) == (f"a4sx: a cell can't change its own wake hook: run `a4sx mesh cell wake {verb}` in a "
                            "normal terminal, outside any cell. Nothing was changed.")
    assert cells.calls == []


# ---- show -----------------------------------------------------------------------------------------------------------
def test_show_says_the_host_the_limits_and_the_last_result(cells, capsys):
    assert amdx.cmd_mesh_cell_wake_show(W()) == 0
    assert out_of(capsys).splitlines() == [
        "«grok-bot» wake hook: on",
        "  address: https://bot.example.com/… (only the host is shown)",
        "  at most once every 5 minutes, 20 times a day (3 used today)",
        "  last wake: 2026-12-02T08:00:00Z, the address accepted it",
    ]
    assert [c.method for c in cells.calls] == ["GET"]


def test_show_an_auto_disabled_hook_with_its_banner(reg, capsys):
    v = {**VIEW, "enabled": False, "disabled_reason": "auth", "last_result": "auth", "min_gap_min": 1,
         "banner": "Waking «grok-bot» is off: the wake address answered that the secret isn't right."}
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(wake=v, wakeable=False)]}))
    assert amdx.cmd_mesh_cell_wake_show(W()) == 0
    text = out_of(capsys)
    assert "«grok-bot» wake hook: off (the address refused the secret)" in text
    assert "at most once every 1 minute," in text and "the address refused the secret" in text
    assert "Waking «grok-bot» is off: the wake address answered" in text


def test_show_without_a_hook_and_on_a_server_without_wake_hooks(reg, capsys):
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(wake=None, wakeable=False)]}))
    assert amdx.cmd_mesh_cell_wake_show(W()) == 0
    assert out_of(capsys).strip() == "«grok-bot» has no wake hook."
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(wake=...)]}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_show(W())
    assert str(e.value) == f"a4sx: {reg.base} doesn't offer wake hooks. Nothing was changed."


def test_show_json_keeps_only_the_owner_view_and_never_a_secret_or_address(reg, capsys):
    v = {**VIEW, "secret": SECRET, "url": URL, "vt": "tenant-x"}     # a server that leaked them: still never shown
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(wake=v)]}))
    assert amdx.cmd_mesh_cell_wake_show(W(json=True)) == 0
    raw = out_of(capsys)
    doc = json.loads(raw)
    assert doc == {"cell": "grok-bot", "instance_id": INS, "mesh_id": MESH, "mesh_name": "review-ring",
                   "wakeable": True, "wake": VIEW}
    assert SECRET not in raw and URL not in raw and "tenant-x" not in raw


# ---- off / test -----------------------------------------------------------------------------------------------------
def test_off_deletes_and_says_so(cells, capsys):
    cells.on("DELETE", wake_path(), (200, {"instance_id": INS, "wake": None}))
    assert amdx.cmd_mesh_cell_wake_off(W()) == 0
    assert [(c.method, c.path) for c in cells.calls] == [("GET", "/me/mesh/cells"), ("DELETE", wake_path())]
    assert out_of(capsys).strip() == ("«grok-bot»'s wake hook is off; its address and secret are deleted (or will be "
                                      "shortly).")


def test_test_wake_reports_the_result_class_and_the_count(cells, capsys):
    cells.on("POST", wake_path(tail="/test"), (200, {"instance_id": INS, "result": "2xx",
                                                     "wake": {**VIEW, "used_today": 4}}))
    assert amdx.cmd_mesh_cell_wake_test(W()) == 0
    assert out_of(capsys).strip() == ("test wake for «grok-bot» sent: the address accepted it. It counts toward "
                                      "today's limit (4 of 20).")
    post = [c for c in cells.calls if c.method == "POST"]
    assert post[0].body is None


@pytest.mark.parametrize("st,body,text", [
    (404, {"error": {"code": "wake_not_set", "message": "x"}},
     "a4sx: «grok-bot» has no wake hook. Set one with `a4sx mesh cell wake set grok-bot --url URL --secret-file "
     "PATH`."),
    (409, {"error": {"code": "wake_unavailable", "message": "x", "details": {"reason": "daily_cap"}}},
     "a4sx: «grok-bot»'s wakes for today are used up."),
    (409, {"error": {"code": "wake_unavailable", "message": "x", "details": {"reason": "off"}}},
     "a4sx: waking «grok-bot» is off (waking is off for this mesh)."),       # the hook is on: the mesh's switch
    (409, {"error": {"code": "wake_unavailable", "message": "x", "details": {"reason": "mesh_off"}}},
     "a4sx: waking «grok-bot» is off (waking is off for this mesh)."),
])
def test_test_wake_refusals(cells, capsys, st, body, text):
    cells.on("POST", wake_path(tail="/test"), (st, body))
    assert amdx.cmd_mesh_cell_wake_test(W()) == 1
    assert text in out_of(capsys)


# ---- the command line -----------------------------------------------------------------------------------------------
def test_the_parser_wires_the_commands_and_requires_the_secret_file(cells, secret_file, monkeypatch, capsys):
    cells.on("PUT", wake_path(), cells.needs_signin())
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "cell", "wake", "set", "grok-bot", "--url", URL,
                                      "--secret-file", str(secret_file), "--min-gap", "7", "--daily-cap", "9",
                                      "--no-browser"])
    assert amdx.main() == amdx.MESH_EXIT_NEEDS_BROWSER
    assert [c.body for c in cells.calls if c.method == "PUT"] == [
        {"url": URL, "secret": SECRET, "min_gap_min": 7, "daily_cap": 9}]
    assert SECRET not in out_of(capsys)
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "cell", "wake", "set", "grok-bot", "--url", URL])
    with pytest.raises(SystemExit):
        amdx.main()
    assert "--secret-file" in out_of(capsys)
    for verb, fn in (("show", amdx.cmd_mesh_cell_wake_show), ("off", amdx.cmd_mesh_cell_wake_off),
                     ("test", amdx.cmd_mesh_cell_wake_test)):
        seen = {}
        monkeypatch.setattr(amdx, fn.__name__, lambda a, _v=verb: seen.setdefault("v", _v) and 0)
        monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "cell", "wake", verb, "grok-bot"])
        amdx.main()
        assert seen == {"v": verb}


# ---- review round 1 (#2597) -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("reason,why", [("auth", " (the address refused the secret)"),
                                        ("failures", " (too many failed calls)"),
                                        ("off_by_owner", " (you turned waking off)"),
                                        ("owner", " (you turned waking off)"), (None, "")])
def test_test_on_a_disabled_hook_says_why_and_never_blames_the_admins(reg, capsys, reason, why):
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(wake={**VIEW, "enabled": False, "disabled_reason": reason},
                                                         wakeable=False)]}))
    reg.on("POST", wake_path(tail="/test"), (409, {"error": {"code": "wake_unavailable", "message": "x",
                                                             "details": {"reason": "off"}}}))
    assert amdx.cmd_mesh_cell_wake_test(W()) == 1
    text = out_of(capsys)
    assert f"a4sx: waking «grok-bot» is off{why}." in text
    assert "admin" not in text


@pytest.mark.parametrize("reason,why", [("off_by_owner", "you turned waking off"), ("owner", "you turned waking off"),
                                        ("mesh_off", "waking is off for this mesh")])
def test_show_words_the_2586_reasons(reg, capsys, reason, why):
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(wake={**VIEW, "enabled": False, "disabled_reason": reason},
                                                         wakeable=False)]}))
    assert amdx.cmd_mesh_cell_wake_show(W()) == 0
    assert f"«grok-bot» wake hook: off ({why})" in out_of(capsys)


def test_show_with_wakeable_but_no_wake_view_is_not_no_hook(reg, capsys):
    r = row()
    del r["wake"]                                              # a key's view: `wakeable` only
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [r]}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_show(W())
    assert str(e.value) == ("a4sx: «grok-bot»'s wake hook can be seen only with your own sign-in (`a4sx login`), not "
                            "with a key.")
    assert amdx.cmd_mesh_cell_wake_show(W(json=True)) == 0
    doc = json.loads(out_of(capsys))
    assert "wake" not in doc and doc["wakeable"] is True


@pytest.mark.parametrize("verb", ["set", "off", "test"])
@pytest.mark.parametrize("cells_doc", [{"cells": [row(wake=...)]}, {"machines": []}])
def test_nothing_is_sent_to_a_server_without_wake_hooks(reg, secret_file, capsys, verb, cells_doc):
    reg.on("GET", "/me/mesh/cells", (200, cells_doc))
    fn = {"set": amdx.cmd_mesh_cell_wake_set, "off": amdx.cmd_mesh_cell_wake_off,
          "test": amdx.cmd_mesh_cell_wake_test}[verb]
    with pytest.raises(SystemExit) as e:
        fn(W(secret_file=str(secret_file)))
    assert str(e.value) == f"a4sx: {reg.base} doesn't offer wake hooks. Nothing was changed."
    assert [c.method for c in reg.calls] == ["GET"]
    assert all(SECRET not in json.dumps(c.body) for c in reg.calls)


def test_a_standalone_cell_is_refused_and_never_offered_as_a_mesh(reg, secret_file):
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(mesh=None, mesh_name=None, wake=...)]}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert str(e.value) == "a4sx: «grok-bot» isn't in a mesh, and only a mesh's cells can be woken. Nothing was changed."
    # one standalone and one mesh cell of that name: the mesh cell, with no --mesh needed and no "standalone" offered
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(iid=INS2, mesh=None, mesh_name=None, wake=...), row()]}))
    reg.on("PUT", wake_path(), reg.needs_signin())
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert [c.path for c in reg.calls if c.method == "PUT"] == [wake_path()]


def test_mesh_by_id(reg, secret_file, capsys):
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(), row(iid=INS2, mesh=OTHER_MESH, mesh_name="lab")]}))
    reg.on("DELETE", r"/me/mesh/cells/ins_\w+/wake", (200, {"wake": None}))
    assert amdx.cmd_mesh_cell_wake_off(W(mesh=OTHER_MESH)) == 0
    assert [c.path for c in reg.calls if c.method == "DELETE"] == [wake_path(INS2)]
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_off(W())
    assert "standalone" not in str(e.value)


def test_off_says_deleted_only_when_there_was_a_hook(reg, capsys):
    reg.on("DELETE", wake_path(), (200, {"instance_id": INS, "wake": None}))
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [row(wake=None, wakeable=False)]}))
    assert amdx.cmd_mesh_cell_wake_off(W()) == 0
    assert out_of(capsys).strip() == "«grok-bot» has no wake hook."
    r = row()
    del r["wake"]
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [r]}))
    assert amdx.cmd_mesh_cell_wake_off(W()) == 0
    assert out_of(capsys).strip() == "«grok-bot» has no wake hook now."


@pytest.mark.parametrize("st,body,text", [
    (404, {"error": {"code": "instance_not_found", "message": "No such cell."}},
     "turn the wake hook off failed: instance_not_found: No such cell."),
    (409, {"error": {"code": "wake_unavailable", "message": "x", "details": {"reason": "cell_not_active"}}},
     "a4sx: «grok-bot» isn't active yet: start it once first. Nothing was changed."),
    (403, {"error": {"code": "scope_denied", "message": "Not allowed."}},
     "turn the wake hook off failed: scope_denied: Not allowed."),
])
def test_off_errors(cells, capsys, st, body, text):
    cells.on("DELETE", wake_path(), (st, body))
    assert amdx.cmd_mesh_cell_wake_off(W()) == 1
    out = out_of(capsys)
    assert text in out and "deleted" not in out


@pytest.mark.parametrize("st,body", [
    (400, {"error": {"code": "bad_field", "message": "Bad field.", "details": {"field": "daily_cap", "min": 1,
                                                                             "max": 200}}}),
    (400, {"error": {"code": "wake_secret_invalid", "message": "The secret is invalid.", "details": {"field": "secret"}}}),
    (403, {"error": {"code": "scope_denied", "message": "Not allowed."}}),
    (429, {"error": {"code": "rate_limited", "message": "Slow down.", "details": {"retry_after_s": 5}}}),
    (500, {"error": {"code": "internal", "message": "Oops."}}),
])
def test_no_leak_on_any_put_error(cells, secret_file, capsys, spawned, st, body):
    cells.on("PUT", wake_path(), (st, body))
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == 1
    text = out_of(capsys)
    assert body["error"]["code"] in text
    assert SECRET not in text and URL not in text and "type «grok-bot»" not in text
    assert all(SECRET not in json.dumps(a, default=str) for a in spawned)


def test_a_link_to_your_own_private_file_is_followed(cells, secret_file, tmp_path, capsys):
    link = tmp_path / "link.secret"
    link.symlink_to(secret_file)
    cells.on("PUT", wake_path(), cells.needs_signin())
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(link))) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert [c.body["secret"] for c in cells.calls if c.method == "PUT"] == [SECRET]


def test_a_link_to_an_open_file_or_another_users_file_is_refused(cells, secret_file, tmp_path, monkeypatch):
    link = tmp_path / "link.secret"
    link.symlink_to(secret_file)
    os.chmod(secret_file, 0o644)                             # the target's mode counts, not the link's
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(link)))
    assert "other users can access" in str(e.value) and "chmod 600" in str(e.value)
    os.chmod(secret_file, 0o600)
    other = os.getuid() + 1
    monkeypatch.setattr(amdx.os, "getuid", lambda: other)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(link)))
    assert "belongs to another user" in str(e.value)
    assert cells.calls == []


def test_windows_checks_the_open_handles_acl_and_never_says_chmod(cells, secret_file, monkeypatch, capsys):
    import types as _t
    handles = []
    monkeypatch.setitem(sys.modules, "msvcrt", _t.SimpleNamespace(get_osfhandle=lambda fd: handles.append(fd) or 77))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p: pytest.fail("the path's ACL was read, not the handle's"))
    seen = []
    acl = {"v": ("S-1-5-21-me", [(0, 0, 0x1F01FF, "S-1-5-21-me"), (0, 0, 0x120089, "S-1-1-0")])}
    monkeypatch.setattr(amdx, "_pf_win_handle_acl", lambda h: seen.append(h) or acl["v"])
    monkeypatch.setattr(amdx, "pf_uid", lambda: "S-1-5-21-me")
    monkeypatch.setattr(amdx, "_pf_win_admin_member", lambda sid: False)
    with pytest.raises(SystemExit) as e:                      # Everyone may read: refused
        amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file)))
    assert str(e.value) == (f"a4sx: --secret-file: only your user may read {secret_file}: remove the other users' "
                            "access to it, then run this again. Nothing was sent.")
    assert "chmod" not in str(e.value) and seen == [77] and len(handles) == 1
    acl["v"] = ("S-1-5-21-me", [(0, 0, 0x1F01FF, "S-1-5-21-me")])
    cells.on("PUT", wake_path(), cells.needs_signin())
    assert amdx.cmd_mesh_cell_wake_set(W(secret_file=str(secret_file))) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert [c.body["secret"] for c in cells.calls if c.method == "PUT"] == [SECRET]
