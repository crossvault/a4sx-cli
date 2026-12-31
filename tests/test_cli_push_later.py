"""An upload that failed is kept for later: a small private note, sent again by a running `a4sx launch`, only to the
server and account it was meant for, never a copy of the session, a key or a token.

The server is a throwaway one on 127.0.0.1 with a tiny library: entries by session id, idempotency keys, accounts."""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
import types
import urllib.parse
from pathlib import Path

import pytest

from tests._builders import load_python_module

CLI = Path(__file__).resolve().parent.parent / "cli" / "amdx.py"
amdx = load_python_module(CLI, "amdx_cli_push_later", cache=False)

SID = "0f6b2c1e-1111-4222-8333-944455556666"
IID = "ins_" + "a" * 32
ENTRY = "col-lib-0f6b2c1e1111"
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX modes, links, signals")


def _line(text="hi", sid=SID):
    return (json.dumps({"type": "user", "sessionId": sid, "message": {"role": "user", "content": text}}) + "\n").encode()


class Library:
    """`mode`: ok | drop (no answer) | lost (stored, then no answer) | hang | an HTTP status."""

    def __init__(self):
        self.mode, self.headers, self.body = "ok", {}, b"<html>busy</html>"
        self.accounts = {"tok-a": "acct-a", "tok-b": "acct-b"}
        self.stored, self.keys, self.posts, self.asked = [], {}, [], 0
        self.rows: dict = {}
        self.list_down = False     # True: no answer | an HTTP status | "no list"
        self.down_after_post = None
        lib = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _answer(self, st, doc, hdrs=None):
                b = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
                self.send_response(st)
                for k, v in (hdrs or {}).items():
                    self.send_header(k, v)
                self.send_header("content-length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                lib.asked += 1
                who = lib.accounts.get((self.headers.get("authorization") or "")[7:])
                if lib.list_down is True or lib.mode == "drop":
                    self.connection.close()
                elif lib.list_down == "no list":
                    self._answer(200, {"personal_tenant": who})
                elif lib.list_down:
                    self._answer(lib.list_down, {"error": {"code": "x", "message": "x"}})
                elif who is None:
                    self._answer(401, {"error": {"code": "not_logged_in", "message": "x"}})
                else:
                    self._answer(200, {"personal_tenant": who, "sessions": list(lib.rows.get(who, {}).values())})

            def do_POST(self):
                body = self.rfile.read(int(self.headers["content-length"]))
                who = lib.accounts.get((self.headers.get("authorization") or "")[7:])
                key = self.headers["Idempotency-Key"]
                q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
                lib.posts.append(types.SimpleNamespace(who=who, key=key, body=body, q=q))
                if lib.down_after_post:
                    lib.list_down = lib.down_after_post
                if lib.mode == "hang":
                    time.sleep(30)
                if lib.mode == "drop":
                    return self.connection.close()
                if isinstance(lib.mode, int):
                    return self._answer(lib.mode, lib.body, lib.headers)
                if who is None:
                    return self._answer(401, {"error": {"code": "auth_invalid", "message": "x"}})
                if key not in lib.keys:
                    lib.keys[key] = lib.save(who, body, q)
                if lib.mode == "lost":
                    return self.connection.close()
                self._answer(200, lib.keys[key])
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.host = f"127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def save(self, who, body, q, at=None):
        cid = q.get("into") or ENTRY + ("-asis" if q.get("store") else "")
        self.stored.append((who, cid, body))
        n = len(self.stored)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at)) + f".{n:06d}+00:00"
        self.rows.setdefault(who, {})[cid] = {"id": cid, "updated_at": stamp, "version": f"v{n}"}
        out = {"collection": cid, "version": f"v0.0.{n}", "collection_version": f"v0.0.{n}"}
        if q.get("store"):
            out.update(as_is=True, sha256=hashlib.sha256(body).hexdigest())
        return out


@pytest.fixture
def lib(tmp_path, monkeypatch):
    srv = Library()
    for k in ("A4SX_SESSION", "AGENT_MDX_SESSION", "A4SX_BASE", "AGENT_MDX_BASE", "CODEX_HOME", "GROK_HOME"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    amdx._set_cfg_dir(str(tmp_path / "home" / ".config" / "a4sx"))
    amdx._save_session("tok-a")
    amdx._save_lib({"base": srv.host})
    monkeypatch.setattr(amdx, "PUSH_RETRY_WAITS_S", (0, 0))
    monkeypatch.setattr(amdx, "PUSH_EXIT_WAIT_MAX_S", 0.0)
    monkeypatch.setattr(amdx, "PUSH_RETRY_WAIT_CAP_S", 0)
    srv.file = tmp_path / "claude" / "projects" / "-w" / f"{SID}.jsonl"
    srv.file.parent.mkdir(parents=True)
    srv.file.write_bytes(_line())
    srv.tmp, srv.said, srv.follow = tmp_path, [], True
    monkeypatch.setattr(amdx, "_mesh_cells_list",
                        lambda write=True: {"cells": [{"instance_id": IID, "follow": srv.follow}]})
    yield srv
    srv.srv.shutdown()
    srv.srv.server_close()


def _push(lib, path=None, **kw):
    a = types.SimpleNamespace(**{"jsonl": str(path or lib.file), "latest": False, "label": None, "title": None, **kw})
    try:
        return amdx.cmd_push(a)
    except SystemExit as e:
        return e.code


def _exit_save(lib):
    amdx._cell_handoff_save("alpha", IID, SID, str(lib.file))


def _notes(lib):
    d = lib.tmp / "state" / "a4sx" / "push-later"
    return sorted(d.glob("*.json")) if d.is_dir() else []


def _note(lib):
    (p,) = _notes(lib)
    return json.loads(p.read_text())


def _edit(lib, **kw):
    (p,) = _notes(lib)
    p.write_text(json.dumps({**json.loads(p.read_text()), **kw}))


def _pass(lib, first=True):
    amdx._later_pass(lib.said.append, first)


def _kept(lib, mode=429, **kw):
    """A push that failed with `mode`; the server works again afterwards."""
    lib.mode = mode
    out = _push(lib, **kw)
    lib.mode = "ok"
    assert len(_notes(lib)) == 1, out
    return out


# ---- kept, and sent later -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", [429, 500, 502, 503, 504, 408, "drop"])
def test_a_push_that_fails_for_now_is_kept_and_sent_later(lib, capsys, mode):
    out = _kept(lib, mode)
    assert out == f"{amdx.PROG} push: {lib.file} is not saved yet. a4sx will try again."
    assert "saved now" not in capsys.readouterr().err and lib.stored == []
    _pass(lib)
    assert lib.stored == [("acct-a", ENTRY, _line())] and _notes(lib) == []
    assert lib.said == [f"{lib.file} is saved now."]
    _pass(lib)
    assert len(lib.stored) == 1 and len(lib.said) == 1


def test_a_push_that_works_leaves_no_note_and_asks_nothing(lib):
    assert _push(lib) == 0
    assert _notes(lib) == [] and lib.asked == 0


def test_the_save_at_the_end_of_a_cell_is_kept_too(lib, capsys):
    lib.mode = 503
    _exit_save(lib)
    err = capsys.readouterr().err
    assert "«alpha»'s conversation is not saved yet. a4sx will try again." in err and "wasn't saved" not in err
    lib.mode = "ok"
    _pass(lib)
    assert lib.stored == [("acct-a", ENTRY + "-asis", _line())] and lib.posts[-1].q["cell"] == IID
    assert lib.said == ["«alpha»'s conversation is saved now."]
    assert amdx._cell_handoff_seen("alpha", IID) == f"{ENTRY}-asis@v0.0.1"


def test_as_is_by_hand_is_kept_byte_for_byte(lib):
    _kept(lib, as_is=True)
    _pass(lib)
    assert lib.stored == [("acct-a", ENTRY + "-asis", _line())] and lib.posts[-1].q["store"] == "as_is"


def test_the_options_of_the_push_are_kept(lib):
    _kept(lib, label="mine", title="My title", into="col-x")
    _pass(lib)
    assert {k: lib.posts[-1].q.get(k) for k in ("label", "title", "into", "client_scrub")} == {
        "label": "mine", "title": "My title", "into": "col-x", "client_scrub": "full"}


@pytest.mark.parametrize("mode", [400, 401, 403, 404, 409, 413])
def test_a_refusal_that_will_not_get_better_is_not_kept(lib, mode):
    lib.mode = mode
    out = _push(lib)
    assert f"({mode})" in out and "will try again" not in out
    assert _notes(lib) == [] and len(lib.posts) == 1


def test_an_error_the_server_calls_final_is_not_kept(lib):
    lib.mode, lib.body = 503, json.dumps({"error": {"code": "as_is_unavailable", "message": "sealed"}}).encode()
    assert "sealed" in _push(lib, as_is=True) and _notes(lib) == []


# ---- the note -------------------------------------------------------------------------------------------------------
@posix
def test_the_note_is_private_and_holds_no_session_text_and_no_token(lib):
    lib.file.write_bytes(_line("a very private sentence"))
    _kept(lib)
    (p,) = _notes(lib)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(p.parent.stat().st_mode) == 0o700
    raw = p.read_text()
    assert "private sentence" not in raw and "tok-a" not in raw and hashlib.sha256(b"tok-a").hexdigest() not in raw
    assert p.stat().st_size < 2000


def test_the_note_is_there_before_the_upload_so_a_kill_loses_nothing(lib):
    lib.mode = "hang"
    code = ("import sys, types; sys.path[:0] = [%r]\nimport amdx\n"
            "amdx.cmd_push(types.SimpleNamespace(jsonl=%r, latest=False, label=None, title=None))"
            % (str(CLI.parent), str(lib.file)))
    p = subprocess.Popen([sys.executable, "-c", code], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    for _ in range(300):
        if lib.posts:
            break
        time.sleep(0.05)
    p.kill()
    p.wait()
    assert _note(lib)["key"] == lib.posts[0].key
    lib.mode = "ok"
    _pass(lib)
    assert lib.stored == [("acct-a", ENTRY, _line())] and {x.key for x in lib.posts} == {lib.posts[0].key}


def test_stopped_by_hand_is_not_kept(lib, monkeypatch):
    def stop(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(amdx, "_push_upload", stop)
    with pytest.raises(KeyboardInterrupt):
        _push(lib)
    assert _notes(lib) == []
    _exit_save(lib)
    assert _notes(lib) == []


def test_a_full_disk_leaves_the_push_as_it_was(lib, monkeypatch):
    def full(path, data):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "pf_write_private", full)
    lib.mode = 429
    assert "Could not complete a4sx push" in _push(lib)
    lib.mode = "ok"
    assert _push(lib) == 0 and len(lib.stored) == 1


def test_a_disk_that_fills_up_later_sends_nothing_without_its_key_on_disk(lib, monkeypatch):
    _kept(lib)
    lib.file.write_bytes(_line() + _line("more"))
    monkeypatch.setattr(amdx, "pf_write_private", lambda *a: (_ for _ in ()).throw(OSError(28, "full")))
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and len(_notes(lib)) == 1


@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b'{"v": 1}', b"\xff\xfe", b"[" * 5000, b"x" * 20000])
def test_a_damaged_note_is_said_once_and_removed(lib, raw):
    _kept(lib)
    _notes(lib)[0].write_bytes(raw)
    _pass(lib)
    _pass(lib)
    assert lib.said == ["A note about an upload that is not saved yet was damaged, so a4sx can't try it again. Your "
                        f"session files are unchanged. To save a session yourself: `{amdx.PROG} push <file>`"]
    assert _notes(lib) == [] and lib.stored == []


def test_a_damaged_note_names_the_file_when_it_can_still_be_read(lib):
    _kept(lib)
    p = _notes(lib)[0]
    raw = p.read_bytes()
    p.write_bytes(raw[:raw.index(b'"sid"')])
    _pass(lib)
    assert lib.said[0].endswith(f"`{amdx.PROG} push {amdx._copy_arg(str(lib.file))}`")


@pytest.mark.parametrize("windows,path,shown", [
    (True, r"C:\Users\ann\.claude\projects\C--w_1\a-b.jsonl", r"C:\Users\ann\.claude\projects\C--w_1\a-b.jsonl"),
    (True, r"C:\Users\Ann Lee\a.jsonl", r'"C:\Users\Ann Lee\a.jsonl"'),
    (True, r"C:\Users\Jörg\a.jsonl", r'"C:\Users\Jörg\a.jsonl"'),
    (True, r"C:\Users\O'Neil\a.jsonl", "\"C:\\Users\\O'Neil\\a.jsonl\""),
    (True, r"C:\a&b (1)\a.jsonl", r'"C:\a&b (1)\a.jsonl"'),
    (True, "C:\\a b\\", r'"C:\a b\\"'),
    (True, r"C:\$x\a.jsonl", r"'C:\$x\a.jsonl' PS"),
    (True, r"C:\a`b\a.jsonl", r"'C:\a`b\a.jsonl' PS"),
    (True, r"C:\%TEMP%\a.jsonl", r"'C:\%TEMP%\a.jsonl' PS"),
    (True, "C:\\a\u201db\\a.jsonl", "'C:\\a\u201db\\a.jsonl' PS"),
    (True, r"C:\$x\O'Neil.jsonl", r"'C:\$x\O''Neil.jsonl' PS"),
    (False, "/home/ann/a-b.jsonl", "/home/ann/a-b.jsonl"),
    (False, "/home/Ann Lee/a.jsonl", "'/home/Ann Lee/a.jsonl'"),
    (False, "/home/Jörg/a.jsonl", "'/home/Jörg/a.jsonl'"),
    (False, "/home/$x/a.jsonl", "'/home/$x/a.jsonl'"),
    (False, "/home/%x%/a.jsonl", "/home/%x%/a.jsonl"),
])
def test_the_command_to_copy_names_the_same_file_in_each_shell(monkeypatch, windows, path, shown):
    """cmd.exe takes single quotes as part of a name; PowerShell expands $ and ` in double quotes, cmd.exe expands %."""
    monkeypatch.setattr(amdx, "pf_win", lambda: windows)
    want, ps, _ = shown.partition(" PS")
    end = " (in PowerShell)" if ps else ""
    say = amdx._later_say(amdx.LATER_TEXT_TOO_OLD, [path], file="F")
    assert say == ("F could not be saved for 14 days, so a4sx stopped trying. To try it yourself: "
                   f"`{amdx.PROG} push {want}`{end}")
    assert amdx._later_say(amdx.LATER_TEXT_GONE, [path], file="F").endswith("another session now.")   # no command


@pytest.mark.parametrize("windows,cmd", [
    (True, """--as-is --cell ins_1 --label "a b" --title '100% $x' --compact` (in PowerShell)"""),
    (False, "--as-is --cell ins_1 --label 'a b' --title '100% $x' --compact`"),
])
def test_the_command_to_copy_quotes_its_other_values_too(monkeypatch, windows, cmd):
    monkeypatch.setattr(amdx, "pf_win", lambda: windows)
    n = {"path": "x", "kind": "cell", "mode": "none", "q": {"cell": "ins_1", "label": "a b", "title": "100% $x", "compact": "1"}}
    args = amdx._later_args(n)
    flag = [amdx.ASIS_FLAG, amdx.ASIS_CELL_FLAG]
    assert amdx._later_say("`{cmd}`", args) == f"`{amdx.PROG} push x " + cmd.replace("--as-is", flag[0]).replace("--cell", flag[1])


def test_a_note_of_a_newer_a4sx_is_left_alone(lib):
    _kept(lib)
    _edit(lib, v=2)
    n = len(lib.posts)
    _pass(lib)
    assert len(_notes(lib)) == 1 and len(lib.posts) == n and lib.said == []


def test_no_more_notes_than_the_limit(lib, monkeypatch):
    monkeypatch.setattr(amdx, "LATER_MAX_NOTES", 1)
    _kept(lib)
    other = lib.file.with_name("other.jsonl")
    other.write_bytes(_line(sid="other-session"))
    lib.mode = 429
    assert "Could not complete a4sx push" in _push(lib, other)
    assert "will try again" in _push(lib)          # the same session replaces its own note
    assert len(_notes(lib)) == 1


def test_too_old_is_given_up_and_said(lib):
    _kept(lib)
    _edit(lib, created=time.time() - 15 * 86400)
    n = len(lib.posts)
    _pass(lib)
    assert lib.said == [f"{lib.file} could not be saved for 14 days, so a4sx stopped trying. To try it yourself: "
                        f"`{amdx.PROG} push {amdx._copy_arg(str(lib.file))}`"]
    assert _notes(lib) == [] and len(lib.posts) == n


# ---- the pauses -----------------------------------------------------------------------------------------------------
def test_the_pauses_grow_and_are_spread_at_random(lib):
    _kept(lib)
    waits = []
    for _ in range(8):
        n = _note(lib)
        n["tries"] = len(waits)
        amdx._later_plan(n)
        waits.append(n["next"] - time.time())
    for got, base in zip(waits, (60, 120, 300, 900, 1800, 3600, 3600, 3600)):
        assert base - 1 <= got <= base * 1.5
    n = _note(lib)
    seen = set()
    for _ in range(5):
        n["tries"] = 0
        amdx._later_plan(n)
        seen.add(round(n["next"] - time.time(), 3))
    assert len(seen) == 5


def test_nothing_is_sent_before_its_time_and_a_start_skips_only_the_growing_pause(lib):
    _kept(lib)
    n = len(lib.posts)
    _pass(lib, first=False)
    assert len(lib.posts) == n
    _pass(lib, first=True)
    assert len(lib.stored) == 1


def test_a_retry_after_holds_for_a_start_too_but_only_up_to_the_limit(lib):
    lib.headers = {"Retry-After": "1800"}
    _kept(lib)
    n = len(lib.posts)
    assert 1700 < _note(lib)["not_before"] - time.time() <= 1800
    _pass(lib, first=True)
    assert len(lib.posts) == n
    lib.headers = {"Retry-After": "999999999"}
    _kept(lib)
    assert _note(lib)["not_before"] - time.time() <= amdx.LATER_HINT_CAP_S


def test_a_changed_clock_does_not_hold_a_note_for_ever(lib):
    _kept(lib)
    _edit(lib, next=time.time() + 9e8, not_before=time.time() + 9e8)
    _pass(lib, first=False)
    assert len(lib.stored) == 1


def test_a_later_try_that_fails_is_silent_and_waits_longer(lib):
    _kept(lib)
    lib.mode = 503
    _pass(lib)
    assert lib.said == [] and _note(lib)["tries"] == 2


# ---- the file -------------------------------------------------------------------------------------------------------
def test_a_cell_follow_file_that_grew_is_sent_as_it_is_now(lib):
    lib.mode = 429
    _exit_save(lib)
    lib.mode = "ok"
    lib.file.write_bytes(_line() + _line("more"))
    _pass(lib)
    assert lib.stored == [("acct-a", ENTRY + "-asis", _line() + _line("more"))]
    assert lib.posts[-1].key != lib.posts[0].key


def test_a_line_still_being_written_is_left_out_for_cell_follow(lib):
    lib.mode = 503
    _exit_save(lib)
    lib.mode = "ok"
    lib.file.write_bytes(_line() + b'{"type": "assist')
    _pass(lib)
    assert lib.stored[0][2] == _line()


def test_a_kept_push_is_scrubbed_again_on_retry(lib):
    lib.file.write_bytes(_line("mail bob.smith@corp-internal.example now"))
    _kept(lib)
    _pass(lib)
    assert b"bob.smith@" not in lib.stored[0][2]


def test_fail_on_scrub_still_holds_later(lib):
    lib.file.write_bytes(_line("mail bob.smith@corp-internal.example now"))
    _kept(lib)
    _edit(lib, fail_on_scrub=True)
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n
    assert "refused it (the secrets check found something (--fail-on-scrub)). a4sx won't" in lib.said[0]


@pytest.mark.parametrize("what", ["gone", "moved", "empty", "other"])
def test_a_file_that_is_gone_empty_or_another_session_is_said(lib, what):
    _kept(lib)
    if what == "gone":
        lib.file.unlink()
    elif what == "moved":
        lib.file.rename(lib.file.with_name("elsewhere.jsonl"))
    else:
        lib.file.write_bytes(b"" if what == "empty" else _line(sid="another"))
    n = len(lib.posts)
    _pass(lib)
    assert lib.said == [f"{lib.file} was not saved: the file is gone, empty or holds another session now."]
    assert _notes(lib) == [] and len(lib.posts) == n


# ---- a note somebody else wrote -------------------------------------------------------------------------------------
@posix
def test_a_note_never_makes_a4sx_read_anything_but_a_session_in_its_place(lib):
    _kept(lib)
    good = _note(lib)
    secret = lib.tmp / "home" / "secret.jsonl"
    secret.write_bytes(_line("SECRET"))
    key = lib.tmp / "home" / ".config" / "a4sx" / "session"
    link = lib.file.with_name("link.jsonl")
    link.symlink_to(secret)
    folder = lib.file.parent.parent / "-linked"
    folder.symlink_to(secret.parent)
    fifo = lib.file.with_name("fifo.jsonl")
    os.mkfifo(fifo)
    n = len(lib.posts)
    for path in (secret, key, link, folder / "secret.jsonl", fifo, lib.file.parent / ".." / "-w" / lib.file.name,
                 lib.file.parent, lib.file.parent / "sub" / "x.jsonl", "relative.jsonl", "/etc/passwd"):
        _edit(lib, **{**good, "path": str(path)})
        _pass(lib)
        assert len(lib.posts) == n, path
        if not _notes(lib):       # given up: put a good one back for the next path
            _notes_dir = lib.tmp / "state" / "a4sx" / "push-later"
            (_notes_dir / f"{good['id']}.json").write_text(json.dumps(good))
    assert lib.stored == []


@posix
def test_notes_in_a_folder_others_can_write_or_a_linked_one_are_ignored(lib):
    _kept(lib)
    d = _notes(lib)[0].parent
    n = len(lib.posts)
    d.chmod(0o777)
    _pass(lib)
    assert len(lib.posts) == n
    d.chmod(0o700)
    real = d.with_name("elsewhere")
    d.rename(real)
    d.symlink_to(real)
    _pass(lib)
    assert len(lib.posts) == n


def test_a_note_can_not_add_options_a_push_does_not_have(lib):
    _kept(lib)
    _edit(lib, q={"client_scrub": "full", "publish": "1"})
    _pass(lib)
    assert lib.stored == [] and "was damaged" in lib.said[0]


@pytest.mark.parametrize("var,rel,first", [
    ("CODEX_HOME", "sessions/2026/12/22/rollout-1.jsonl", {"type": "session_meta", "payload": {"id": "cx-1"}}),
    ("GROK_HOME", "sessions/%2Fw/grok-1/updates.jsonl", {"type": "x"})])
def test_codex_and_grok_sessions_are_kept_too(lib, monkeypatch, var, rel, first):
    home = lib.tmp / "harness"
    monkeypatch.setenv(var, str(home))
    f = home / rel
    f.parent.mkdir(parents=True)
    f.write_text(json.dumps(first) + "\n")
    _kept(lib, path=f)
    _pass(lib)
    assert len(lib.stored) == 1 and lib.said == [f"{f} is saved now."]


def test_a_file_elsewhere_is_pushed_as_always_but_not_kept(lib):
    f = lib.tmp / "copy.jsonl"
    f.write_bytes(_line())
    lib.mode = 429
    assert "Could not complete a4sx push" in _push(lib, f) and _notes(lib) == []


# ---- only to where it was meant for ---------------------------------------------------------------------------------
@pytest.mark.parametrize("mode", [429, "drop"])      # drop: the account couldn't even be asked for
def test_another_account_never_gets_it_and_the_note_waits(lib, mode):
    _kept(lib, mode)
    assert _note(lib)["account"] == (None if mode == "drop" else "acct-a")
    amdx._save_session("tok-b")
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and len(_notes(lib)) == 1 and lib.said == []
    if mode == 429:
        lib.accounts["tok-a2"] = "acct-a"          # the first account signs in again, with a new token
        amdx._save_session("tok-a2")
        _pass(lib)
        assert lib.stored == [("acct-a", ENTRY, _line())]


def test_a_sign_in_that_changes_during_the_push_keeps_nothing(lib, monkeypatch):
    real = amdx._push_upload

    def up(*a, **k):
        out = real(*a, **k)
        os.utime(amdx.SESSION_FILE, (1, 1))
        return out
    monkeypatch.setattr(amdx, "_push_upload", up)
    lib.mode = 429
    assert "Could not complete a4sx push" in _push(lib) and _notes(lib) == []


def test_a_token_from_the_environment_needs_the_account(lib, monkeypatch):
    monkeypatch.setenv("A4SX_SESSION", "tok-a")
    lib.mode = "drop"
    assert "Could not complete a4sx push" in _push(lib) and _notes(lib) == []
    _kept(lib, 429)
    _pass(lib)
    assert len(lib.stored) == 1


def test_a_key_that_can_not_tell_its_account_keeps_nothing(lib):
    lib.accounts.clear()
    lib.mode = 429
    assert "Could not complete a4sx push" in _push(lib) and _notes(lib) == []


def test_another_server_never_gets_it(lib):
    _kept(lib)
    other = Library()
    try:
        amdx._save_lib({"base": other.host})
        _pass(lib)
        assert other.posts == [] and other.asked == 0 and len(_notes(lib)) == 1
    finally:
        other.srv.shutdown()
        other.srv.server_close()


def test_a_sign_in_that_ended_is_said_once_and_the_note_waits(lib):
    _kept(lib)
    del lib.accounts["tok-a"]
    n = len(lib.posts)
    _pass(lib)
    _pass(lib)
    assert lib.said == [f"{lib.file} could not be saved: you are signed out or your sign-in has ended. Sign in with "
                        "`a4sx login`, then a4sx tries again."]
    assert len(lib.posts) == n and len(_notes(lib)) == 1


def test_signing_out_removes_every_note(lib):
    _kept(lib)
    (_notes(lib)[0].parent / ("f" * 32 + ".json")).write_text("damaged")
    amdx.cmd_logout(types.SimpleNamespace(all=False))
    assert _notes(lib) == []


def test_a_sign_out_during_a_later_try_is_not_undone(lib, monkeypatch):
    _kept(lib)
    real = amdx._push_upload

    def up(*a, **k):
        amdx._later_forget()
        lib.mode = 503
        return real(*a, **k)
    monkeypatch.setattr(amdx, "_push_upload", up)
    _pass(lib)
    assert _notes(lib) == []


def test_follow_turned_off_means_not_sent(lib):
    lib.mode = 503
    _exit_save(lib)
    lib.mode, lib.follow = "ok", False
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and _notes(lib) == [] and lib.said == []


def test_follow_off_and_delete_remove_only_their_own_notes(lib, monkeypatch):
    _kept(lib)
    lib.mode = 503
    _exit_save(lib)
    assert len(_notes(lib)) == 2
    monkeypatch.setattr(amdx, "_mesh_cell_pick", lambda *a: {"instance_id": IID, "name": "alpha"})
    monkeypatch.setattr(amdx, "_mesh_cell_where", lambda c: "here")
    monkeypatch.setattr(amdx, "_cell_follow_set", lambda *a: None)
    amdx.cmd_mesh_cell_follow(types.SimpleNamespace(name="alpha", state="off"))
    assert _note(lib)["kind"] == "push"
    monkeypatch.setattr(amdx, "_list_sessions", lambda *a: [])
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {}))
    monkeypatch.setattr(amdx, "_resolve", lambda *a: {"id": "col-lib-somethingelse"})
    amdx.cmd_delete(types.SimpleNamespace(name="x"))
    assert len(_notes(lib)) == 1
    monkeypatch.setattr(amdx, "_resolve", lambda *a: {"id": ENTRY})
    amdx.cmd_delete(types.SimpleNamespace(name="x"))
    assert _notes(lib) == []


def test_deleted_from_the_library_meanwhile_is_not_stored_again(lib):
    lib.save("acct-a", _line("old"), {}, at=time.time() - 1000)
    _kept(lib)
    lib.rows["acct-a"].clear()
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and _notes(lib) == []


# ---- what the library already holds ---------------------------------------------------------------------------------
def test_a_lost_answer_makes_no_second_copy(lib):
    out = _kept(lib, "lost")
    assert "not saved yet" in out and len(lib.stored) == 1
    _pass(lib)
    assert len(lib.stored) == 1 and lib.said == [f"{lib.file} is saved now."] and _notes(lib) == []


@pytest.mark.parametrize("when", ["after", "during", "offline"])
def test_a_newer_version_of_another_computer_is_not_covered_up(lib, when):
    lib.save("acct-a", _line("old"), {}, at=time.time() - 1000)
    if when == "during":      # saved there while our tries were refused
        lib.save("acct-a", _line("theirs"), {}, at=time.time() + 2)
    _kept(lib, "drop" if when == "offline" else 429)
    if when != "during":
        lib.save("acct-a", _line("theirs"), {}, at=time.time() + 2)
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and _notes(lib) == []
    assert lib.said == [f"{lib.file} was not saved: your library already has a different version, saved after this one "
                        "failed. If you save this one too, it becomes the newest and the other one stays as an older "
                        f"version: `{amdx.PROG} push {amdx._copy_arg(str(lib.file))}`"]


@pytest.mark.parametrize("mode", [429, "drop"])
def test_an_older_version_in_the_library_does_not_stop_it(lib, mode):
    lib.save("acct-a", _line("old"), {}, at=time.time() - 1000)
    _kept(lib, mode)
    _pass(lib)
    assert lib.stored[-1] == ("acct-a", ENTRY, _line()) and _notes(lib) == []


@pytest.mark.parametrize("mode,want", [(413, "it is too large for the server. a4sx won't try again."),
                                       (400, "the server refused it (HTTP 400). a4sx won't try again. To try it")])
def test_a_refusal_later_is_said_and_ends_it(lib, mode, want):
    _kept(lib)
    lib.mode = mode
    _pass(lib)
    _pass(lib)
    assert len(lib.said) == 1 and want in lib.said[0] and _notes(lib) == []


# ---- an earlier try whose outcome is unknown, and an entry that isn't there -------------------------------------------
def _unsure_text(lib):
    return (f"{lib.file} was not saved again: an earlier try may have worked, but it isn't in your library now, so it "
            f"may have been deleted there. If you still want it in your library: `{amdx.PROG} push {amdx._copy_arg(str(lib.file))}`")


NOT_LOOKED = pytest.mark.parametrize("answer", [True, 500, 503, 401, 403, "no list"],
                                     ids=["unreachable", "error", "busy", "sign-in refused", "forbidden", "no list"])


@NOT_LOOKED
def test_without_a_look_into_the_library_the_note_stays_and_nothing_is_claimed(lib, answer):
    _kept(lib, "drop")                       # it may have worked
    assert _note(lib)["unsure"] is not None
    _edit(lib, unsure=time.time() - 23 * 3600)
    n, lib.list_down = len(lib.posts), answer
    _pass(lib)
    _pass(lib)
    assert len(_notes(lib)) == 1 and len(lib.posts) == n
    assert lib.said == ([amdx.LATER_TEXT_SIGNED_OUT.format(file=lib.file)] if answer == 401 else [])
    lib.said.clear()
    lib.list_down = False                    # now a4sx really looks, and it isn't there
    _pass(lib)
    assert lib.said == [_unsure_text(lib)] and _notes(lib) == [] and len(lib.posts) == n


@NOT_LOOKED
def test_without_a_second_look_after_the_upload_the_note_stays_too(lib, answer):
    lib.list_down = True
    _kept(lib, "lost")
    lib.rows["acct-a"].clear()               # deleted on the website: the server only replays its old answer
    lib.list_down, lib.down_after_post = False, answer
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n + 1 and lib.list_down == answer
    assert len(_notes(lib)) == 1 and lib.said == []
    lib.list_down, lib.down_after_post = False, None
    _pass(lib)
    assert lib.said == [_unsure_text(lib)] and _notes(lib) == [] and len(lib.stored) == 1


def test_a_session_without_an_id_is_not_kept(lib):
    lib.file.write_text('{"type": "user"}\n')
    lib.mode = 503                           # its entry could never be looked up
    out = _push(lib)
    assert "(503)" in out and "will try again" not in out and _notes(lib) == []


@pytest.mark.parametrize("how", ["same", "changed", "a day later", "clock set back"])
def test_a_session_deleted_after_a_lost_answer_is_never_brought_back(lib, how):
    lib.list_down = True                     # nothing is known about what the library holds
    if how == "changed":
        lib.mode = "lost"
        _exit_save(lib)
        lib.mode = "ok"
    else:
        _kept(lib, "lost")
    lib.list_down = False
    assert len(lib.stored) == 1
    lib.rows["acct-a"].clear()               # deleted on the website
    if how == "changed":
        lib.file.write_bytes(_line() + _line("more"))
    elif how == "a day later":
        _edit(lib, unsure=time.time() - 23 * 3600)
    elif how == "clock set back":
        _edit(lib, unsure=time.time() + 9999)
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.stored) == 1 and _notes(lib) == []
    assert len(lib.said) == 1 and "was not saved again: an earlier try may have worked" in lib.said[0]
    if how != "same":
        assert len(lib.posts) == n


@pytest.mark.parametrize("mode", ["drop", 500, 502, 503, 504, 408])
def test_a_try_that_may_have_worked_counts_as_unknown(lib, mode):
    _kept(lib, mode)
    assert _note(lib)["unsure"] is not None
    _edit(lib, unsure=time.time() - 23 * 3600)
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and lib.said == [_unsure_text(lib)]


def test_a_kill_during_the_upload_counts_as_unknown(lib):
    later = amdx._later_begin("push", str(lib.file), lib.host, amdx._later_signin(), {}, _line(), _line(), "full")
    later["lock"].close()                    # what a kill leaves
    assert _note(lib)["unsure"] is not None
    _edit(lib, unsure=time.time() - 23 * 3600)
    _pass(lib)
    assert lib.posts == [] and lib.said == [_unsure_text(lib)]


def test_a_later_try_that_may_have_worked_counts_too(lib):
    _kept(lib)
    assert _note(lib)["unsure"] is None
    lib.mode = 500
    _pass(lib)
    first = _note(lib)["unsure"]
    assert first is not None
    lib.mode = 429                           # a clear no afterwards doesn't undo it
    _pass(lib)
    assert _note(lib)["unsure"] == first


@pytest.mark.parametrize("no", ["429", "busy", "refused", "no address"])
def test_a_clear_no_does_not_count(lib, monkeypatch, no):
    import socket
    import urllib.error
    if no in ("refused", "no address"):
        why = ConnectionRefusedError(111, "refused") if no == "refused" else socket.gaierror(-2, "unknown")
        with monkeypatch.context() as m:
            m.setattr(amdx, "_http_open", lambda *a: (_ for _ in ()).throw(urllib.error.URLError(why)))
            assert "will try again" in _push(lib)
    elif no == "busy":
        monkeypatch.setattr(amdx, "PUSH_BUSY_MAX_ATTEMPTS", 2)
        lib.body = json.dumps({"error": {"code": "scrub_pool_busy", "message": "x"}}).encode()
        _kept(lib, 503)
    else:
        _kept(lib, 429)
    assert _note(lib)["unsure"] is None
    lib.file.write_bytes(_line() + _line("more"))
    _edit(lib, created=time.time() - 3 * 86400)
    _pass(lib)
    assert lib.stored == [("acct-a", ENTRY, _line())]


def test_an_accepted_upload_whose_result_never_came_counts_as_unknown(monkeypatch):
    answers = [(202, {"job": "pj_1", "status": "queued"}), (404, {})]
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: answers.pop(0))
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    info: dict = {}
    assert amdx._push_upload("h", "t", "", b"x", 1, info=info)[0] == 404 and info["unsure"] is True


# ---- processes ------------------------------------------------------------------------------------------------------
def test_two_processes_never_send_the_same_note_twice(lib):
    _kept(lib)
    code = ("import sys, time; sys.path[:0] = [%r]\nimport amdx\n"
            "l = amdx._later_note_lock(%r); print('held', flush=True); time.sleep(60)"
            % (str(CLI.parent), _note(lib)["id"]))
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline() == "held\n"
        n = len(lib.posts)
        _pass(lib)
        assert len(lib.posts) == n
        assert _push(lib) == 0          # a push by hand isn't held up by it
    finally:
        p.kill()
        p.wait()
        p.stdout.close()
    _pass(lib)                           # a killed holder lets go
    assert lib.said


def test_a_launch_sends_it_from_its_own_thread_without_waiting(lib, monkeypatch, capsys):
    _kept(lib)
    capsys.readouterr()
    monkeypatch.setattr(amdx, "LATER_START_S", (0.0, 0.1))
    monkeypatch.setattr(amdx, "LATER_TICK_S", 0.05)
    t0 = time.monotonic()
    stop = amdx._later_start(lib.said.append)
    assert time.monotonic() - t0 < 0.5
    for _ in range(200):
        if lib.said:
            break
        time.sleep(0.05)
    stop.set()
    assert lib.said == [f"{lib.file} is saved now."]
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""          # nothing over the harness's screen


def test_the_launch_itself_never_scrubs_or_uploads(lib, monkeypatch):
    """Scrubbing 26 MB holds Python's lock for up to 13 s (measured): the launch and its proxy would stand still."""
    _kept(lib)
    monkeypatch.setattr(amdx, "LATER_START_S", (0.0, 0.1))
    for name in ("scrub_detail", "_push_upload", "_later_send"):
        monkeypatch.setattr(amdx, name, lambda *a, **k: pytest.fail("in the launch"))
    stop = amdx._later_start(lib.said.append)
    for _ in range(200):
        if lib.said:
            break
        time.sleep(0.05)
    stop.set()
    assert lib.said == [f"{lib.file} is saved now."] and len(lib.stored) == 1


@posix
def test_the_helper_ends_with_the_launch(lib):
    _kept(lib)
    n, lib.mode = len(lib.posts), "hang"
    code = ("import sys, time; sys.path[:0] = [%r]\nimport amdx\namdx.LATER_START_S = (0, 0)\n"
            "amdx._later_start(print); time.sleep(60)" % str(CLI.parent))
    p = subprocess.Popen([sys.executable, "-c", code])
    try:
        for _ in range(300):
            if len(lib.posts) > n:
                break
            time.sleep(0.05)
        assert len(lib.posts) == n + 1

        def helpers():
            return subprocess.run(["pgrep", "-f", f"{amdx.LATER_ONE_CMD} {nid}"], capture_output=True).stdout.split()
        nid = _note(lib)["id"]
        assert len(helpers()) == 1
    finally:
        if p.poll() is None:
            p.kill()
        p.wait()
    for _ in range(100):
        if not helpers():
            break
        time.sleep(0.05)
    assert helpers() == [] and len(_notes(lib)) == 1


def test_a_start_does_not_look_at_once(lib):
    assert amdx.LATER_START_S[0] >= 5 and amdx.LATER_START_S[1] > amdx.LATER_START_S[0]


def test_a_large_upload_prints_nothing_over_the_screen(lib, monkeypatch, capsys):
    _kept(lib)
    monkeypatch.setattr(amdx, "PUSH_PROGRESS_MIN_BYTES", 1)
    capsys.readouterr()
    _pass(lib)
    assert capsys.readouterr().err == "" and len(lib.stored) == 1


def test_both_ways_a_launch_supervises_start_the_sender():
    src = CLI.read_text(encoding="utf-8")
    assert len(re.findall(r"later = _later_start\(", src)) == 2


# ---- snapshot pinning for kept push / push --as-is / --into ---------------------------------------------------------
@pytest.mark.parametrize("kind,kw", [
    ("push", {}),
    ("as_is", {"as_is": True}),
    ("into", {"into": "col-x"}),
])
def test_a_kept_push_sends_only_the_original_bytes_when_the_file_grew(lib, monkeypatch, kind, kw):
    orig = _line("first turn")
    lib.file.write_bytes(orig)
    _kept(lib, **kw)
    n = _note(lib)
    assert n.get("byte_len") == len(orig)
    assert n.get("byte_sha") == hashlib.sha256(orig).hexdigest()
    # Two more lines written after the failed push, including a secret-looking email:
    # neither line may be uploaded or even passed to scrub_detail.
    extra = _line("second turn secret bob.smith@corp-internal.example") + _line("third turn")
    lib.file.write_bytes(orig + extra)
    seen_scrub: list[str] = []
    real_scrub = amdx.scrub_detail
    def spy_scrub(text, mode="full"):
        seen_scrub.append(text)
        return real_scrub(text, mode)
    monkeypatch.setattr(amdx, "scrub_detail", spy_scrub)
    _pass(lib)
    want_cid = "col-x" if kind == "into" else ENTRY + ("-asis" if kind == "as_is" else "")
    assert lib.stored == [("acct-a", want_cid, orig)]
    assert lib.posts[-1].key == lib.posts[0].key
    assert _notes(lib) == []
    assert all("second turn" not in s and "third turn" not in s for s in seen_scrub)


@pytest.mark.parametrize("kind,kw", [
    ("push", {}),
    ("as_is", {"as_is": True}),
    ("into", {"into": "col-x"}),
])
@pytest.mark.parametrize("mutation", ["changed_start", "shorter"])
def test_a_kept_push_gives_up_when_prefix_changed_or_file_shrank(lib, kind, kw, mutation):
    orig = _line("hello world")
    lib.file.write_bytes(orig)
    _kept(lib, **kw)
    if mutation == "changed_start":
        lib.file.write_bytes(_line("HELLO world"))
    else:
        lib.file.write_bytes(orig[:-5])
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and lib.stored == [] and _notes(lib) == []
    assert lib.said == [f"{lib.file} was not saved: the file is gone, empty or holds another session now."]


@pytest.mark.parametrize("kind,kw", [
    ("push", {}),
    ("as_is", {"as_is": True}),
    ("into", {"into": "col-x"}),
])
@pytest.mark.parametrize("drop_fields", [("byte_len", "byte_sha"), ("byte_len",), ("byte_sha",)])
def test_an_old_note_without_snapshot_fields_gives_up_and_sends_nothing(lib, kind, kw, drop_fields):
    _kept(lib, **kw)
    (p,) = _notes(lib)
    doc = json.loads(p.read_text())
    for k in drop_fields:
        doc.pop(k, None)
    p.write_text(json.dumps(doc))
    lib.file.write_bytes(_line() + _line("appended after old note"))
    n = len(lib.posts)
    _pass(lib)
    assert len(lib.posts) == n and lib.stored == [] and _notes(lib) == []
    assert len(lib.said) == 1


@pytest.mark.parametrize("kind,kw", [
    ("push", {}),
    ("as_is", {"as_is": True}),
    ("into", {"into": "col-x"}),
])
def test_a_kept_push_ending_mid_line_sends_exact_snapshot(lib, kind, kw):
    orig = _line("first") + b'{"type": "assist'
    lib.file.write_bytes(orig)
    _kept(lib, **kw)
    # Later the line finishes and another line is appended: retry must still send ONLY `orig`.
    lib.file.write_bytes(orig + b'ant", "sessionId": "' + SID.encode() + b'"}\n' + _line("later"))
    _pass(lib)
    want_cid = "col-x" if kind == "into" else ENTRY + ("-asis" if kind == "as_is" else "")
    assert lib.stored == [("acct-a", want_cid, orig)]
    assert _notes(lib) == []
