"""claude-attach inbox delivery (Windows, #3303): a message goes into the bound Claude Code session's own inbox pipe, the
one cross-session messaging uses, instead of needing a `cc-plugin watch` watcher, but only when Claude Code would
deliver it rather than hold it (B1), with the session's own Claude config dir (S1) and its inbox key (S2). The OS pipe
is Windows only: here a regular file stands in for it (pf_is_pipe_path, pf_win_pipe_server), so the real
_deliver_pipe runs (S5); a few tests replace _deliver_pipe to force its failure modes."""
from __future__ import annotations

import json
import os
import pathlib
import sys

import pytest

from tests.test_cc_attach_proxy import (IID, OTHER_IID, SID, SID2, attach, binds, me, open_watch,  # noqa: F401
                                        read_line, regs, relayed, start, wait)
from tests.test_cc_attach_proxy import ipc

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the start check reads /proc")

TOKEN = "c" * 32


@pytest.fixture
def win(attach, tmp_path, monkeypatch):
    """The attach proxy as on Windows. The session's Claude config dir (`cc`) is NOT the proxy's CLAUDE_CONFIG_DIR
    (S1: the reg names the session's own); the inbox "pipe" is a regular file in tmp_path."""
    cc = tmp_path / "claude-of-the-session"
    (cc / "sessions").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-of-the-proxy"))
    work = tmp_path / "work"
    work.mkdir()
    pipe = tmp_path / "inbox-pipe"
    pipe.write_bytes(b"")
    monkeypatch.setattr(ipc, "attach_pipe_on", lambda: True)
    monkeypatch.setattr(ipc, "pf_start_matches", lambda a, b: str(a) == str(b))
    monkeypatch.setattr(ipc, "ATTACH_PIPE_CACHE_S", 0.0)
    managed = tmp_path / "managed"
    managed.mkdir()
    monkeypatch.setattr(ipc, "attach_cc_managed_settings", lambda: [str(managed / "managed-settings.json")])
    monkeypatch.setattr(ipc, "pf_is_pipe_path", lambda p: isinstance(p, str) and p == str(pipe))
    server = {"pid": me()[0], "uid": ipc.pf_uid()}
    monkeypatch.setattr(ipc, "pf_win_pipe_server", lambda f: (server["pid"], server["uid"]))
    attach.cc, attach.cfg, attach.work, attach.pipe, attach.server = cc / "sessions", cc, work, pipe, server
    attach.managed = managed
    return attach


def bound(a, perm="default", iid=IID, sid=SID, host=None, cfg=True, record=True, key=True, **rec):
    """A reg (with the permission mode `hook mode` records and the session's config dir), its binding, Claude
    Code's own session record and its inbox key."""
    host = host or me()
    reg = {"host_pid": host[0], "proc_start": host[1], "session_id": sid, "seq": 1, "cwd": str(a.work)}
    modes = pathlib.Path(a.d) / "modes"
    modes.mkdir(exist_ok=True)
    if perm is not None:   # what the session's mode hook wrote (#3303 S-A)
        (modes / f"{sid}.json").write_text(json.dumps({"v": 1, "perm_mode": perm}))
    elif (modes / f"{sid}.json").exists():
        (modes / f"{sid}.json").unlink()
    if cfg:
        reg["cc_config"] = str(a.cfg)
    regs(a.d, reg)
    binds(a.d, {sid: {"instance_id": iid, "seq": 2}})
    if record:
        r = {"pid": host[0], "sessionId": sid, "cwd": str(a.work), "procStart": host[1], "kind": "interactive",
             "entrypoint": "claude-desktop", "messagingSocketPath": str(a.pipe), "peerProtocol": 1, **rec}
        (a.cc / f"{host[0]}.json").write_text(json.dumps(r))
    if key:
        (a.cc / f"{host[0]}.{ipc.cc_socket_key_hash(str(a.pipe))}.key").write_text(
            json.dumps({"peerToken": TOKEN, "procStart": host[1]}))


def settings(a, value, where="project"):
    p = {"project": a.work / ".claude" / "settings.json", "local": a.work / ".claude" / "settings.local.json",
         "user": a.cfg / "settings.json", "managed": a.managed / "managed-settings.json",
         "dropin": a.managed / "managed-settings.d" / "10-a.json"}[where]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"crossSessionInbound": value}))


def written(a):
    """The lines the proxy wrote into the stand-in pipe."""
    return [json.loads(x) for x in a.pipe.read_bytes().splitlines() if x.strip()]


def peer_line(s, buf):
    line, rest = read_line(s, buf)
    while line and line.get("type") != "a4sx.peer_message":
        line, rest = read_line(s, rest)
    return line


# ---- the pipe record ---------------------------------------------------------------------------------------------------
def test_a_bound_session_with_an_inbox_pipe_is_the_harness_without_a_watcher(win):
    start(win)
    bound(win)
    h = win.p.harness()
    assert h is not None and h["messagingSocketPath"] == str(win.pipe) and h["sessionId"] == SID
    assert h["ccSessions"] == str(win.cc) and h["permClass"] == "prompting"


def test_s1_the_sessions_own_config_dir_from_its_reg_not_the_proxys(win, tmp_path):
    start(win)
    bound(win)
    assert win.p.harness()["ccSessions"] == str(win.cc)
    assert not str(win.cc).startswith(os.environ["CLAUDE_CONFIG_DIR"])


def test_s1_a_reg_from_an_older_cli_falls_back_to_the_proxys_config_dir(win, tmp_path, monkeypatch):
    start(win)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(win.cfg))
    bound(win, cfg=False)
    assert win.p.harness()["ccSessions"] == str(win.cc)


@pytest.mark.parametrize("proto", [None, 2, "1"])
def test_an_unknown_inbox_protocol_means_the_watcher_path(win, proto):
    start(win)
    bound(win, peerProtocol=proto)
    assert win.p.harness() is None


def test_without_a_pipe_in_the_record_the_watcher_path_applies(win):
    start(win)
    bound(win, messagingSocketPath="/tmp/cc.sock")
    assert win.p.harness() is None   # no watcher, no pipe: offline as before


@pytest.mark.parametrize("change", ["other_cell", "other_session", "record_of_another_session", "wrong_start",
                                    "dead_process", "no_record"])
def test_only_this_cells_own_live_session_gets_the_pipe(win, monkeypatch, change):
    start(win)
    host = me()
    if change == "other_cell":
        bound(win, iid=OTHER_IID)
    elif change == "record_of_another_session":
        bound(win, sessionId=SID2)
    elif change == "wrong_start":
        bound(win)
        r = json.loads((win.cc / f"{host[0]}.json").read_text())
        r["procStart"] = host[1] + "1"
        (win.cc / f"{host[0]}.json").write_text(json.dumps(r))
    elif change == "no_record":
        bound(win, record=False)
    else:
        bound(win)
    if change == "other_session":
        binds(win.d, {SID2: {"instance_id": IID, "seq": 2}})
    if change == "dead_process":
        monkeypatch.setattr(ipc, "attach_live", lambda pid, st: False)
    assert win.p.harness() is None


def test_off_means_the_watcher_path_only(win, monkeypatch):
    start(win)
    bound(win)
    monkeypatch.setattr(ipc, "attach_pipe_on", lambda: False)
    assert win.p.harness() is None


@pytest.mark.parametrize("windows,env,on", [(True, None, True), (True, "1", True), (True, "0", False),
                                            (False, None, False)])
def test_inbox_delivery_is_on_for_windows_unless_switched_off(monkeypatch, windows, env, on):
    monkeypatch.setattr(ipc, "pf_win", lambda: windows)
    if env is None:
        monkeypatch.delenv(ipc.ATTACH_PIPE_ENV, raising=False)
    else:
        monkeypatch.setenv(ipc.ATTACH_PIPE_ENV, env)
    assert ipc.attach_pipe_on() is on


# ---- B1: never `inbox` for a message Claude Code would hold ----------------------------------------------------------
@pytest.mark.parametrize("perm", [None, "plan", "manual"])
def test_b1_an_unknown_or_unrecorded_mode_means_the_watcher_path(win, perm):
    start(win)
    bound(win, perm=perm)
    assert win.p.harness() is None


@pytest.mark.parametrize("value,where,why", [
    ("refuse", "project", "refused_by_host"), ("refuse", "user", "refused_by_host"),
    ("refuse", "dropin", "refused_by_host"), ("hold", "local", "held_by_host"), ("hold", "managed", "held_by_host"),
    ("something-new", "project", "held_by_host"), (" Accept ", "user", "held_by_host"), (1, "user", "held_by_host"),
    (None, "user", "held_by_host")])
@pytest.mark.parametrize("watcher", [False, True])
def test_db_a_hold_or_refuse_setting_refuses_with_its_reason_never_the_watcher(win, value, where, why, watcher):
    """D-B: never around the session's own crossSessionInbound."""
    ep = start(win)
    bound(win)
    settings(win, value, where)
    s = None
    if watcher:
        _code, s, buf = open_watch(ep)
        assert wait(lambda: ep.newest() is not None)
    info = {}
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m1", info=info) is False
    assert info.get("nack") == why and written(win) == []
    assert ("attach_host_setting", {"reason": why, "msg_id": "m1"}) in win.ev
    if s is not None:
        s.settimeout(0.3)
        try:
            got = buf + s.recv(65536)
        except OSError:
            got = buf
        assert b"a4sx.peer_message" not in got
        s.close()


def test_db_an_unreadable_settings_file_is_held(win):
    start(win)
    bound(win)
    p = win.work / ".claude" / "settings.json"
    p.parent.mkdir(parents=True)
    p.write_text("{not json")
    info = {}
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m2", info=info) is False
    assert info["nack"] == "held_by_host"


def test_db_unset_everywhere_is_the_hosts_default_and_delivers(win):
    start(win)
    bound(win)
    (win.work / ".claude").mkdir()
    (win.work / ".claude" / "settings.json").write_text(json.dumps({"permissions": {}}))
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m3") is True
    assert len(written(win)) == 2


def test_db_the_same_rule_on_the_watcher_path(win, monkeypatch):
    ep = start(win)
    monkeypatch.setattr(ipc, "attach_pipe_on", lambda: False)   # Linux / macOS: the watcher only
    bound(win)
    settings(win, "refuse", "project")
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)
    info = {}
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m4", info=info) is False
    assert info["nack"] == "refused_by_host"
    s.close()


def test_db_a4sx_notices_still_reach_the_watcher(win):
    ep = start(win)
    bound(win)
    settings(win, "refuse", "project")
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)
    assert win.p.deliver("a4sx", None, "prompting", "[a4sx notice] link down", "n1") is True
    line, _ = read_line(s, buf)
    while line and line.get("type") != "a4sx.notice":
        line, _ = read_line(s)
    assert "link down" in line["text"] and written(win) == []
    s.close()


def test_db_the_texts_are_pinned():
    assert ipc.NOTICE_REASONS["refused_by_host"] == ("the receiving session doesn't accept messages from other "
                                                     "sessions (a setting of its own), so it wasn't delivered")
    assert ipc.NOTICE_REASONS["held_by_host"] == (
        "the receiving session is set to hold messages from other sessions (or its setting couldn't be read), and "
        "a4sx can't hold it there yet, so it wasn't delivered. Ask that cell's person.")
    assert ipc.peer_reason("held_by_host", "x") == "held_by_host"


def test_sc_a_project_scope_accept_doesnt_count(win):
    ep = start(win)
    bound(win, perm="bypassPermissions")
    settings(win, "accept", "project")
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m5") is True
    assert written(win) == [] and "hi" in peer_line(s, buf)["body"]   # class mismatch: the watcher
    s.close()


@pytest.mark.parametrize("where", ["user", "managed"])
def test_sc_an_accept_from_a_user_or_managed_layer_delivers_whatever_the_stamp(win, where):
    start(win)
    bound(win, perm="bypassPermissions")
    settings(win, "accept", where)
    assert win.p.harness()["permClass"] == "accept"
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m6") is True
    assert len(written(win)) == 2


@pytest.mark.parametrize("perm,stamp,holds", [("default", "prompting", False), ("auto", "prompting", False),
                                              ("default", "bypass", True), ("bypassPermissions", "prompting", True),
                                              ("bypassPermissions", "bypass", False)])
def test_b1_a_message_claude_code_would_hold_goes_to_the_watcher(win, perm, stamp, holds):
    ep = start(win)
    bound(win, perm=perm)
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)
    assert win.p.deliver("alice (a cell)", None, stamp, relayed("hi"), "m1") is True
    if holds:
        assert written(win) == [] and "hi" in peer_line(s, buf)["body"]
        assert ("attach_pipe_skip", {"reason": "would_hold", "msg_id": "m1"}) in win.ev
    else:
        assert len(written(win)) == 2
    s.close()


def test_b1_a_held_message_without_a_watcher_is_not_ready_not_inbox(win):
    start(win)
    bound(win, perm="bypassPermissions")
    assert win.p.harness() is not None   # present: a `bypass`-stamped message would go in
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m2") is False
    assert written(win) == [] and ("drop", {"reason": "attach_no_watcher", "msg_id": "m2"}) in win.ev


def test_b1_the_classes_follow_claude_codes_rule():
    assert ipc.attach_pipe_class("bypassPermissions", set()) == "bypass"
    assert {ipc.attach_pipe_class(m, set()) for m in ("default", "acceptEdits", "auto", "dontAsk")} == {"prompting"}
    assert ipc.attach_pipe_class("plan", set()) is None and ipc.attach_pipe_class(None, set()) is None
    assert ipc.attach_pipe_class("default", {"accept", "hold"}) is None
    assert ipc.attach_inbound_verdict({"accept", "refuse", "hold"}) == "refuse"
    assert ipc.attach_inbound_verdict({"hold"}) == "hold" and ipc.attach_inbound_verdict({"accept"}) is None
    assert ipc.attach_pipe_class(None, {"accept"}) == "accept"
    assert not ipc.attach_pipe_holds("accept", "bypass")


# ---- S5: the real _deliver_pipe on the attach record -----------------------------------------------------------------
def test_s5_the_auth_line_then_the_frame_go_into_the_pipe_and_nothing_to_a_watcher(win):
    ep = start(win)
    bound(win)
    _code, s, buf = open_watch(ep)   # a watcher too: the pipe still wins
    assert wait(lambda: ep.newest() is not None)
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m4", native_id="n4") is True
    auth, frame = written(win)
    assert auth == {"type": "auth", "token": TOKEN}
    assert frame["msg_id"] == "n4" and frame["type"] == "user" and "hi" in json.dumps(frame["message"])
    assert ("delivered", {"msg_id": "m4", "from_name": "alice (a cell)", "mode": "prompting"}) in win.ev
    s.settimeout(0.3)
    try:
        got = buf + s.recv(65536)
    except OSError:
        got = buf
    assert b"a4sx.peer_message" not in got
    s.close()


def test_s5_a_control_frame_goes_into_the_pipe_too(win):
    start(win)
    bound(win)
    assert win.p.deliver("bob (receipt)", None, "prompting", None, "c1", ctl={"type": "control"}) is True
    assert written(win)[1] == {"type": "control"}


@pytest.mark.parametrize("who", ["pid", "uid"])
def test_s5_a_pipe_served_by_another_process_or_user_gets_nothing_and_the_watcher_takes_it(win, who):
    ep = start(win)
    bound(win)
    win.server[who] = win.server[who] + 99991
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m5") is True
    assert written(win) == [] and "hi" in peer_line(s, buf)["body"]
    s.close()


def test_s5_a_pipe_failure_with_no_watcher_is_not_ready(win):
    start(win)
    bound(win)
    win.pipe.unlink()   # the pipe is gone: nothing went out
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m6") is False
    assert any(k == "drop" and kw.get("reason", "").startswith("harness_unreachable") for k, kw in win.ev)


def test_s5_a_write_that_may_have_gone_out_is_never_sent_again(win):
    ep = start(win)
    bound(win)
    _code, s, _buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)

    def maybe(path, *a, info=None, **k):
        info["uncertain"] = True
        return False
    win.p._deliver_pipe = maybe
    info = {}
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m7", info=info) is False
    assert info.get("uncertain") is True
    s.close()


def test_n1_a_notice_whose_write_may_have_gone_out_is_not_sent_to_the_watcher_again(win):
    ep = start(win)
    bound(win)
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)

    def maybe(path, *a, info=None, **k):
        info["uncertain"] = True
        return False
    win.p._deliver_pipe = maybe
    assert win.p.deliver("a4sx", None, "prompting", "[a4sx notice] link down", "n1") is False
    s.settimeout(0.3)
    try:
        got = buf + s.recv(65536)
    except OSError:
        got = buf
    assert b"link down" not in got
    s.close()


def test_a_body_over_32_kib_is_dropped_before_the_pipe(win):
    start(win)
    bound(win)
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("x" * (ipc.ATTACH_TEXT_MAX + 1)), "m10") is False
    assert written(win) == [] and ("drop", {"reason": "too_large_after_normalise", "msg_id": "m10"}) in win.ev


# ---- S2: no inbox key, nothing into the pipe -------------------------------------------------------------------------
def test_s2_without_the_sessions_key_the_watcher_takes_it(win):
    ep = start(win)
    bound(win, key=False)
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m8") is True
    assert written(win) == [] and "hi" in peer_line(s, buf)["body"]
    assert ("harness_no_key", {"pid": me()[0]}) in win.ev
    s.close()


def test_s2_without_the_key_and_without_a_watcher_it_is_not_ready(win):
    start(win)
    bound(win, key=False)
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m9") is False
    assert written(win) == []


def test_the_inbox_token_is_read_from_the_sessions_claude_folder_only(win):
    start(win)
    bound(win)
    h = win.p.harness()
    assert win.p._win_harness_token(h) == TOKEN
    assert not os.path.isdir(win.p.sessions) or all(not n.endswith(".key") for n in os.listdir(win.p.sessions))


# ---- S4: /v1/status says whether the pipe path is in use (data only) -------------------------------------------------
def test_s4_status_says_inbox_while_the_pipe_path_is_in_use(win):
    ep = start(win)
    assert ep.status(bound=False)["inbox"] is False
    bound(win)
    assert ep.status(bound=True)["inbox"] is True
    bound(win, perm="plan")
    assert ep.status(bound=True)["inbox"] is False


# ---- S-B: the pipe write uses the record the caller checked, and never writes without its key -----------------------
def test_sb_no_key_at_write_time_means_nothing_written(win):
    start(win)
    bound(win)
    rec = win.p.harness()
    for k in win.cc.glob("*.key"):
        k.unlink()
    assert win.p._deliver_pipe(str(win.pipe), "alice", None, "prompting", "hi", "m7", rec=rec) is False
    assert written(win) == [] and ("harness_no_key", {"pid": rec["pid"]}) in win.ev


def test_sc_a_key_without_its_start_is_no_key(win):
    start(win)
    bound(win, key=False)
    pid = me()[0]
    (win.cc / f"{pid}.{ipc.cc_socket_key_hash(str(win.pipe))}.key").write_text(json.dumps({"peerToken": TOKEN}))
    h = dict(win.p._attach_pipe_record() or {}, ccSessions=str(win.cc))
    assert win.p._win_harness_token(h) is None


# ---- N-A: the newest bound live session decides --------------------------------------------------------------------
def test_na_an_older_process_of_the_same_session_never_gets_the_pipe(win, monkeypatch):
    start(win)
    monkeypatch.setattr(ipc, "attach_live", lambda pid, st: True)
    old = (99991, "1")
    bound(win, host=old)                      # an older process of the same session, with a usable pipe record
    new = me()
    regs(win.d, {"host_pid": old[0], "proc_start": old[1], "session_id": SID, "seq": 1, "cwd": str(win.work),
                 "cc_config": str(win.cfg)},
         {"host_pid": new[0], "proc_start": new[1], "session_id": SID, "seq": 3, "cwd": str(win.work),
          "cc_config": str(win.cfg)})         # the newest has no record of its own
    assert win.p.harness() is None


# ---- S-A: the mode comes from the session's own mode file -----------------------------------------------------------
def test_sa_the_mode_file_decides_and_a_missing_one_is_unknown(win):
    start(win)
    bound(win, perm="default")
    assert win.p.harness()["permClass"] == "prompting"
    (pathlib.Path(win.d) / "modes" / f"{SID}.json").write_text(json.dumps({"v": 1, "perm_mode": "bypassPermissions"}))
    assert win.p.harness()["permClass"] == "bypass"
    (pathlib.Path(win.d) / "modes" / f"{SID}.json").unlink()
    assert win.p.harness() is None


# ---- re-review BLOCK 2: no reg still decides by the readable layers ------------------------------------------------
def test_no_reg_still_reads_the_managed_layers(win, monkeypatch):
    start(win)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(win.cfg))
    settings(win, "refuse", "managed")
    assert win.p._attach_verdict_for({"pid": 1, "procStart": "1", "sessionId": "no-reg"}) == "refuse"
    (win.managed / "managed-settings.json").unlink()
    settings(win, "hold", "user")   # the fallback config dir's user layer
    assert win.p._attach_verdict_for({"pid": 1, "procStart": "1", "sessionId": "no-reg"}) == "hold"


# ---- VM finding: a settings file with a UTF-8 BOM is read, not taken for unreadable ------------------------
@pytest.mark.parametrize("value,why", [("refuse", "refused_by_host"), ("hold", "held_by_host"), ("accept", None)])
def test_a_settings_file_with_a_bom_is_read_as_written(win, value, why):
    start(win)
    bound(win, perm="bypassPermissions")
    p = win.cfg / "settings.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps({"crossSessionInbound": value}).encode("utf-8"))
    info = {}
    ok = win.p.deliver("alice (a cell)", None, "prompting", relayed("hi"), "m-bom", info=info)
    if why:
        assert ok is False and info["nack"] == why
    else:
        assert ok is True and len(written(win)) == 2   # a user-layer accept, BOM or not


# ---- Windows named-pipe stale lookup repair -------------------------------------------------------------
def test_stale_pipe_cache_retries_fresh_pipe_once(win, tmp_path, monkeypatch):
    start(win)
    monkeypatch.setattr(ipc, "ATTACH_PIPE_CACHE_S", 60.0)
    old_pipe = win.pipe
    new_pipe = tmp_path / "inbox-pipe-restarted"
    new_pipe.write_bytes(b"")
    monkeypatch.setattr(ipc, "pf_is_pipe_path", lambda p: isinstance(p, str) and p in (str(old_pipe), str(new_pipe)))
    bound(win, perm="default")
    # Warm the cache with an initial delivery to old_pipe.
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("first"), "m-stale-1") is True
    assert len(written(win)) == 2
    # Receiver restarts: old_pipe disappears (FileNotFoundError), new_pipe + record + key appear.
    old_pipe.unlink()
    win.pipe = new_pipe
    bound(win, perm="default")
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("after-restart"), "m-stale-2") is True
    lines = [json.loads(x) for x in new_pipe.read_bytes().splitlines() if x.strip()]
    assert len(lines) == 2 and "after-restart" in lines[1]["message"]["content"]


def test_stale_pipe_never_retries_after_uncertain_write(win, tmp_path, monkeypatch):
    start(win)
    monkeypatch.setattr(ipc, "ATTACH_PIPE_CACHE_S", 60.0)
    old_pipe = win.pipe
    new_pipe = tmp_path / "inbox-pipe-restarted-2"
    new_pipe.write_bytes(b"")
    monkeypatch.setattr(ipc, "pf_is_pipe_path", lambda p: isinstance(p, str) and p in (str(old_pipe), str(new_pipe)))
    bound(win, perm="default")
    assert win.p.harness() is not None  # warm cache
    win.pipe = new_pipe
    bound(win, perm="default")
    calls = []

    def fail_uncertain(path, *a, info=None, **kw):
        calls.append(path)
        if info is not None:
            info["uncertain"] = True
        return False

    monkeypatch.setattr(win.p, "_deliver_pipe", fail_uncertain)
    info = {}
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("once"), "m-unc-1", info=info) is False
    assert info.get("uncertain") is True
    assert calls == [str(old_pipe)]


def test_stale_pipe_fails_cleanly_when_fresh_still_missing(win, monkeypatch):
    start(win)
    monkeypatch.setattr(ipc, "ATTACH_PIPE_CACHE_S", 60.0)
    monkeypatch.setattr(ipc, "_pipe_retry_sleep", lambda d: None)
    bound(win, perm="default")
    assert win.p.harness() is not None  # warm cache
    win.pipe.unlink()
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("missing"), "m-miss-1") is False
    assert ("drop", {"reason": "harness_unreachable:FileNotFoundError", "msg_id": "m-miss-1"}) in win.ev


# ---- Windows named-pipe bounded transient retry ----------------------------------------------------------
@pytest.mark.parametrize('missing_s', [0.5, 3.0])
def test_transient_same_pipe_missing_recovers_once(win, monkeypatch, missing_s):
    start(win)
    monkeypatch.setattr(ipc, 'ATTACH_PIPE_CACHE_S', 60.0)
    bound(win, perm='default')
    assert win.p.harness() is not None  # warm cache
    win.pipe.unlink()
    elapsed = [0.0]

    def fake_sleep(d):
        elapsed[0] += d
        if elapsed[0] >= missing_s and not win.pipe.exists():
            win.pipe.write_bytes(b'')

    monkeypatch.setattr(ipc, '_pipe_retry_sleep', fake_sleep, raising=False)
    ok = win.p.deliver('alice (a cell)', None, 'prompting', relayed(f'after-{missing_s}s'), f'm-trans-{missing_s}')
    assert ok is True
    assert missing_s <= elapsed[0] <= 4.0
    lines = written(win)
    assert len(lines) == 2 and f'after-{missing_s}s' in lines[1]['message']['content']


def test_transient_same_pipe_gone_for_good_fails_cleanly_bounded(win, monkeypatch):
    start(win)
    monkeypatch.setattr(ipc, 'ATTACH_PIPE_CACHE_S', 60.0)
    bound(win, perm='default')
    assert win.p.harness() is not None  # warm cache
    win.pipe.unlink()
    sleeps = []
    monkeypatch.setattr(ipc, '_pipe_retry_sleep', lambda d: sleeps.append(d), raising=False)
    ok = win.p.deliver('alice (a cell)', None, 'prompting', relayed('gone'), 'm-gone-1')
    assert ok is False
    assert 3.0 <= sum(sleeps) <= 4.0
    assert ('drop', {'reason': 'harness_unreachable:FileNotFoundError', 'msg_id': 'm-gone-1'}) in win.ev


# ---- client-111-v4 Fix #1: retry verdict refuse never falls through to watcher -------------------------------------
def test_retry_verdict_becomes_refuse_nacks_never_watcher(win, monkeypatch):
    ep = start(win)
    monkeypatch.setattr(ipc, "ATTACH_PIPE_CACHE_S", 60.0)
    monkeypatch.setattr(ipc, "_pipe_retry_sleep", lambda d: None)
    bound(win, perm="default")
    _code, s, buf = open_watch(ep)
    assert wait(lambda: ep.newest() is not None)
    assert win.p.harness() is not None  # warm cache with open pipe

    # First pipe open fails (missing pipe), then host setting switches to refuse before retry re-reads record.
    win.pipe.unlink()
    orig_deliver_pipe = win.p._deliver_pipe
    switched = [False]

    def fail_then_refuse(*a, **kw):
        if not switched[0]:
            switched[0] = True
            settings(win, "refuse", "project")
        return orig_deliver_pipe(*a, **kw)

    monkeypatch.setattr(win.p, "_deliver_pipe", fail_then_refuse)
    info = {}
    ok = win.p.deliver("alice (a cell)", None, "prompting", relayed("hi-during-refuse"), "m-refuse-retry", info=info)
    assert ok is False
    assert info.get("nack") == "refused_by_host"
    assert ("attach_host_setting", {"reason": "refused_by_host", "msg_id": "m-refuse-retry"}) in win.ev
    s.settimeout(0.3)
    try:
        got = buf + s.recv(65536)
    except OSError:
        got = buf
    assert b"a4sx.peer_message" not in got
    assert b"hi-during-refuse" not in got
    s.close()


# ---- client-111-v4 Fix #2: 30s missing-pipe retry cooldown ---------------------------------------------------------
def test_missing_pipe_30s_cooldown_skips_retry_for_subsequent_messages(win, monkeypatch):
    import time
    start(win)
    monkeypatch.setattr(ipc, "ATTACH_PIPE_CACHE_S", 60.0)
    bound(win, perm="default")
    assert win.p.harness() is not None  # warm cache
    win.pipe.unlink()

    # Use real PIPE_OPEN_RETRY_DELAYS_S (~3.35s) and real sleep: 3 messages in a row must finish in < 5.0s
    # (1st does the bounded retry; 2nd and 3rd skip retry immediately via the 30s cooldown).
    t0 = time.monotonic()
    for i in range(3):
        mid = f"m-cool-{i}"
        assert win.p.deliver("alice (a cell)", None, "prompting", relayed(f"msg-{i}"), mid) is False
        assert ("drop", {"reason": "harness_unreachable:FileNotFoundError", "msg_id": mid}) in win.ev
    elapsed = time.monotonic() - t0
    assert elapsed < 5.0, f"3 missing-pipe messages took {elapsed:.2f}s (expected < 5.0s with 30s cooldown)"

    # Once the pipe returns, a successful open clears cooldown and delivers immediately.
    win.pipe.write_bytes(b"")
    assert win.p.deliver("alice (a cell)", None, "prompting", relayed("back-again"), "m-cool-ok") is True
    assert not getattr(win.p, "_pipe_dead_until", None)
