"""#2178: follow-ups from the 0.748.0 chain reviews (CLI 0.38.1).

1. (#2160) the launcher never waits on a FIFO a cell planted in the a4sx state it reads (proxy.log, the key dirs,
   the overlay's session files, the notice log, the update cache): every such read is a regular file only, opened
   with O_NONBLOCK.
"""
from __future__ import annotations

import json
import os
import pathlib
import threading
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "cli" / "amdx.py"
MESH = "msh_fifo00001"
ME = "ins_" + "a" * 32


def _load():
    return load_python_module(CLI, "amdx_followups_2178", cache=False)


@pytest.fixture(scope="module")
def amdx():
    return _load()


def _bounded(fn, *a, limit=5.0):
    """Run `fn` in a thread; fail (instead of hanging the suite) when it doesn't return within `limit` seconds."""
    box = {}

    def run():
        try:
            box["r"] = fn(*a)
        except BaseException as e:   # noqa: BLE001 - handed to the test
            box["e"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(limit)
    assert not t.is_alive(), f"{getattr(fn, '__name__', fn)} waited on a FIFO"
    if "e" in box:
        raise box["e"]
    return box.get("r")


def _fifo(p: pathlib.Path):
    if p.exists() or p.is_symlink():
        p.unlink()
    os.mkfifo(p, 0o600)


@pytest.fixture
def host(tmp_path, monkeypatch, amdx):
    if not hasattr(os, "mkfifo"):
        pytest.skip("no FIFOs here")
    state = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    keys = state / "a4sx" / "keys"
    d = keys / "cell01" / "mesh" / MESH
    d.mkdir(parents=True)
    for p in (state / "a4sx", keys, keys / "cell01", keys / "cell01" / "mesh", d):
        os.chmod(p, 0o700)
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (d / "peers.json").write_text(json.dumps({"v": 1, "mesh_id": MESH, "instance_id": ME, "at": ts, "peers": []}))
    (d / "deliveries.json").write_text(json.dumps({"v": 1, "mesh_id": MESH, "instance_id": ME, "at": ts,
                                                   "rows": []}))
    st = state / "a4sx" / "agents" / "cell01" / "state"
    st.mkdir(parents=True)
    (st / "proxy.log").write_text("")
    ov = state / "a4sx" / "harness" / "cell01" / "claude"
    (ov / "sessions").mkdir(parents=True)
    return types.SimpleNamespace(state=state, kd=d, st=st, log=st / "proxy.log", ov=ov)


LAUNCH = {"cell": "cell01", "mesh_id": MESH, "tier": "reduced"}


# ---- 1. FIFOs planted where the launcher reads ---------------------------------------------------------------------
def test_pf_open_regular_refuses_a_fifo_and_a_link(amdx, host, tmp_path):
    f = tmp_path / "f"
    _fifo(f)
    with pytest.raises(OSError):
        _bounded(amdx.pf_open_regular, str(f))
    with pytest.raises(OSError):   # a log append with no reader: ENXIO, never a wait
        _bounded(amdx.pf_open_regular, str(f), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    r = os.open(str(f), os.O_RDONLY | os.O_NONBLOCK)   # a reader holds it open: still refused
    try:
        with pytest.raises(OSError):
            _bounded(amdx.pf_open_regular, str(f), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    finally:
        os.close(r)
    reg = tmp_path / "reg"
    reg.write_text("x")
    os.symlink(reg, tmp_path / "link")
    with pytest.raises(OSError):
        amdx.pf_open_regular(str(tmp_path / "link"))
    fd = amdx.pf_open_regular(str(reg))
    os.close(fd)


def test_a_fifo_at_proxy_log_never_stalls_the_snapshot_tick(amdx, host):
    tick = amdx._cell_diag_tick(str(host.ov), "cell01", dict(LAUNCH), {})
    _fifo(host.log)
    _bounded(tick)
    doc = json.loads((host.ov / amdx.CELL_DIAG_FILE).read_text())
    assert doc["agent"] == "cell01" and doc["errors"] == []
    assert _bounded(amdx._cell_diag_log_tail, str(host.log)) == {}


@pytest.mark.parametrize("fn", ["peers.json", "deliveries.json"])
def test_a_fifo_in_the_key_dir_is_read_as_missing(amdx, host, fn):
    _fifo(host.kd / fn)
    docs = _bounded(amdx._cell_diag_key_docs, "cell01")
    assert len(docs) == 1 and docs[0][0] == MESH
    assert (docs[0][1] if fn == "peers.json" else docs[0][2]) is None
    assert (docs[0][2] if fn == "peers.json" else docs[0][1]) is not None
    with pytest.raises(ValueError):
        _bounded(amdx._mesh_read_small, str(host.kd / fn), False)


def test_a_fifo_at_the_proxy_stderr_log_never_stalls_the_mesh_off_watch(amdx, host):
    log = host.st / "proxy.stderr.log"
    log.write_text("")
    holder = {"notices": amdx._LaunchNotices(None)}
    tick = amdx._mesh_off_watch(str(log), holder, "cell")
    _fifo(log)
    _bounded(tick)


def test_a_fifo_at_the_notice_log_never_blocks_a_notice(amdx, host):
    log = host.st / amdx.LAUNCH_NOTICES_LOG
    _fifo(log)
    n = amdx._LaunchNotices(str(log))
    _bounded(n.say, "k", "a headline")
    r = os.open(str(log), os.O_RDONLY | os.O_NONBLOCK)   # with a reader: nothing is written into the FIFO
    try:
        _bounded(n.say, "k", "another headline")
        try:
            got = os.read(r, 100)
        except BlockingIOError:
            got = b""
        assert got == b""
    finally:
        os.close(r)
    assert n.blocks and n.blocks[-1][0] == "another headline"   # still printed after Claude Code exits


def test_a_fifo_in_the_overlay_never_stalls_the_session_watch(amdx, host):
    _fifo(host.ov / ".claude.json")
    holder = {"harness_pid": 4242}
    watch, tick = _bounded(amdx._cell_session_watch, str(host.ov), holder, None, 0)
    assert watch["before"] == {}
    _fifo(host.ov / "sessions" / "4242.json")
    _bounded(tick)
    assert watch["sid"] is None


def test_a_fifo_at_the_cells_last_session_record_is_read_as_empty(amdx, host):
    _fifo(pathlib.Path(amdx._cell_last_file("cell01")))
    assert _bounded(amdx._cell_last_all, "cell01") == {}


def test_a_fifo_at_the_update_cache_is_read_as_no_answer(amdx, host):
    p = pathlib.Path(amdx._update_cache_path())
    p.parent.mkdir(parents=True, exist_ok=True)
    _fifo(p)
    assert _bounded(amdx._update_cache_read, "example.test", time.time()) is None


def test_a_fifo_at_proxy_log_means_the_proxy_does_not_start_instead_of_a_hang(amdx, host, capsys):
    import signal
    log = host.st / "proxy.stderr.log"
    _fifo(log)
    holder = {"notices": amdx._LaunchNotices(None)}
    saved = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP,
                                              signal.SIGALRM)}

    def late(*_a):
        raise TimeoutError("the supervisor waited on a FIFO")
    signal.signal(signal.SIGALRM, late)   # the supervisor installs signal handlers: it must run in the main thread
    signal.alarm(20)
    try:
        rc = amdx._ipc_supervise(["true"], dict(os.environ), ["true"], dict(os.environ), str(log), (), None, holder)
    finally:
        signal.alarm(0)
        for k, v in saved.items():
            signal.signal(k, v)
    assert rc == 0 and holder["proxy"] is None
    err = capsys.readouterr().err
    assert amdx.IPC_TEXT_PROXY_LOG_NOT_FILE.format(log=str(log)) in err
    assert amdx.IPC_TEXT_PROXY_LOG_NOT_FILE_FIX.format(qlog=str(log)) in err


# ---- 2. presence notices kept for an older peer with an unconfirmed message (#2152) ---------------------------------
def _ipc():
    return load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_followups_2178", cache=False)


@pytest.fixture(scope="module")
def ipc():
    return _ipc()


PEER = "ins_" + "e" * 32


def _phost(ipc, **kw):
    notes, events = [], []
    host = types.SimpleNamespace(mesh=None, mirrors={}, links={}, routes={}, lock=threading.RLock(), outbox={},
                                 dstate=__import__("collections").OrderedDict(),
                                 event=lambda kind, **k: events.append((kind, k)), **kw)
    host.mesh_local_notice = lambda key, text, *a, **k: notes.append(text)
    host.outcome = lambda *a, **k: None
    host.swept_add = lambda *a, **k: None
    host._say_from = lambda *a, **k: True
    return host, notes, events, types.MethodType(ipc.Proxy.mesh_link_notice, host)


def _link(name="bob"):
    return types.SimpleNamespace(peer=PEER, entry={"name": name}, alive=False)


@pytest.mark.parametrize("code", ["leaving", "keepalive_timeout"])
def test_a_muted_presence_notice_is_said_while_an_older_peer_has_an_unconfirmed_message(ipc, code):
    host, notes, events, notice = _phost(ipc)
    host.dstate["m1"] = {"to": "bob", "peer": PEER, "link": None, "t": time.monotonic(), "state": "sent",
                         "caps": False}
    notice(_link(), code)
    assert notes == [f"«bob» ({PEER[4:12]}): {ipc.MESH_NOTICES[code]} {ipc.MESH_TEXT_PRESENCE_UNCONFIRMED}"]
    assert ("mesh_notice_presence_kept", {"peer": PEER, "code": code, "why": "unconfirmed"}) in events


def test_a_peer_that_confirms_deliveries_stays_muted(ipc):
    host, notes, events, notice = _phost(ipc)
    host.dstate["m1"] = {"to": "bob", "peer": PEER, "link": None, "t": time.monotonic(), "state": "sent",
                         "caps": True}   # it confirms: its receipt (or "lost with the connection") says it
    notice(_link(), "leaving")
    assert notes == [] and ("mesh_notice_presence_muted", {"peer": PEER, "code": "leaving"}) in events


def test_the_link_sweep_first_still_keeps_the_notice_then_it_ages_out(ipc, monkeypatch):
    host, notes, events, notice = _phost(ipc)
    link = _link()
    host.dstate["m1"] = {"to": "bob", "peer": PEER, "link": link, "t": time.monotonic(), "state": "sent",
                         "caps": False}
    types.MethodType(ipc.Proxy.sweep_link, host)(link)   # the reader thread's _link_gone may run before the notice
    assert host.dstate == {}
    notice(link, "keepalive_timeout")
    assert len(notes) == 1 and ipc.MESH_TEXT_PRESENCE_UNCONFIRMED in notes[0]
    later = time.monotonic() + ipc.RCPT_WAIT_S + 1
    monkeypatch.setattr(ipc.time, "monotonic", lambda: later)
    notice(link, "keepalive_timeout")
    assert len(notes) == 1   # nothing outstanding any more: muted again


def test_an_old_unconfirmed_message_or_an_opt_in_changes_nothing(ipc):
    host, notes, events, notice = _phost(ipc)
    link = _link()
    host.dstate["m1"] = {"to": "bob", "peer": PEER, "link": link, "t": time.monotonic() - ipc.RCPT_WAIT_S - 5,
                         "state": "sent", "caps": False}
    types.MethodType(ipc.Proxy.sweep_link, host)(link)
    notice(link, "leaving")
    assert notes == []
    host, notes, events, notice = _phost(ipc, presence_notices=True)
    host.dstate["m1"] = {"to": "bob", "peer": PEER, "link": None, "t": time.monotonic(), "state": "sent",
                         "caps": False}
    notice(_link(), "leaving")
    assert notes == [f"«bob» ({PEER[4:12]}): " + ipc.MESH_NOTICES["leaving"]]   # opted in: the plain notice, as before


def test_the_added_sentence_matches_the_wait(ipc):
    assert ipc.RCPT_WAIT_S == 120.0 and "the last 2 minutes" in ipc.MESH_TEXT_PRESENCE_UNCONFIRMED


def test_agent_host_passes_the_presence_flag_on(amdx, monkeypatch):
    a = types.SimpleNamespace(local_login=False, mesh_reduced_isolation=True, mesh_isolated=False,
                              mesh_presence_notices=True)
    flags = amdx._agent_host_launch_flags(a)
    assert flags == ["--mesh-reduced-isolation", "--mesh-presence-notices"]
    argv = amdx._agent_host_launch_argv({"name": "c1"}, 7, {"launch_flags": flags})
    assert "--mesh-presence-notices" in argv[:argv.index("--")]
    seen = {}
    monkeypatch.setattr(amdx, "cmd_agent_host", lambda ns: seen.update(h=ns) or 0)
    monkeypatch.setattr(amdx, "cmd_agent_host_setup_vscode", lambda ns: seen.update(s=ns) or 0)
    monkeypatch.delenv("A4SX_MESH_SESSION", raising=False)
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    for argv in (["agent-host", "--mesh-presence-notices"], ["agent-host", "setup-vscode", "--mesh-presence-notices"]):
        monkeypatch.setattr(amdx.sys, "argv", ["a4sx"] + argv)
        try:
            amdx.main()
        except SystemExit as e:
            assert not e.code
    assert seen["h"].mesh_presence_notices is True and seen["s"].mesh_presence_notices is True
    assert amdx._agent_host_launch_flags(types.SimpleNamespace()) == []


# ---- 3. a failed version check is cached for 10 min (#2151) ---------------------------------------------------------
class _Hang:
    def __init__(self, gate):
        self.gate, self.calls = gate, 0

    def __call__(self, req, timeout):
        self.calls += 1
        self.gate.wait(10)
        raise OSError("timed out")


@pytest.fixture
def un(amdx, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv(amdx.UPDATE_NOTICE_ENV, raising=False)
    monkeypatch.delenv("A4SX_BASE", raising=False)
    monkeypatch.delenv("AGENT_MDX_BASE", raising=False)
    clock = [5_000_000.0]
    monkeypatch.setattr(amdx, "_un_clock", lambda: clock[0])
    amdx._UPDATE_NOTICE.clear()
    yield clock
    amdx._UPDATE_NOTICE.clear()


def _ua():
    return types.SimpleNamespace(no_update_notice=False, agent_host_fd=None)


def test_a_hanging_server_holds_only_the_first_exec_start_for_10_min(amdx, un, monkeypatch):
    gate = threading.Event()
    srv = _Hang(gate)
    monkeypatch.setattr(amdx, "_http_open", srv)
    monkeypatch.setattr(amdx, "UPDATE_NOTICE_TIMEOUT_S", 0.3)
    try:
        amdx._update_notice_begin(_ua(), {})
        t0 = time.monotonic()
        amdx._update_notice_settle()                    # the first start waits the budget, then caches the failure
        assert time.monotonic() - t0 >= 0.25 and srv.calls == 1
        d = json.loads(pathlib.Path(amdx._update_cache_path()).read_text())
        assert d["failed"] == int(un[0]) and "cli" not in d
        un[0] += amdx.UPDATE_NOTICE_FAIL_TTL_S - 5     # the next starts within 10 min: no request, no wait
        amdx._update_notice_begin(_ua(), {})
        t0 = time.monotonic()
        amdx._update_notice_settle()
        assert time.monotonic() - t0 < 0.1 and srv.calls == 1
        un[0] += 10                                     # after 10 min: asked again
        amdx._update_notice_begin(_ua(), {})
        assert srv.calls == 2 or amdx._UPDATE_NOTICE.get("thread") is not None
    finally:
        gate.set()
        t = amdx._UPDATE_NOTICE.get("thread")     # #2409: it ends here, while the fake is still installed
        if t is not None:
            t.join(10)


def test_a_success_replaces_the_failure_and_an_old_answer_survives_a_failure(amdx, un, monkeypatch):
    base = amdx._update_notice_base()
    amdx._update_cache_write(base, "9.9.9", un[0] - amdx.UPDATE_NOTICE_TTL_S - 1)   # stale answer
    amdx._update_cache_write_failed(base, un[0])
    d = json.loads(pathlib.Path(amdx._update_cache_path()).read_text())
    assert d["cli"] == "9.9.9" and d["failed"] == int(un[0])
    assert amdx._update_cache_read(base, un[0]) is None and amdx._update_cache_failed_at(base, un[0]) == un[0]
    assert amdx._update_cache_failed_at("other.example", un[0]) is None   # another server's failure: not ours
    amdx._update_cache_write(base, "9.9.9", un[0])
    assert amdx._update_cache_failed_at(base, un[0]) is None and amdx._update_cache_read(base, un[0]) == "9.9.9"


def test_a_cell_after_a_cached_failure_retries_hourly_from_that_failure(amdx, un, monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_update_notice_fetch", lambda base: calls.append(base))
    amdx._update_cache_write_failed(amdx._update_notice_base(), un[0] - 60)
    amdx._update_notice_begin(_ua(), {})
    assert calls == [] and amdx._UPDATE_NOTICE["asked_at"] == un[0] - 60

    class _N:
        def say_session(self, *a):
            pass
    amdx._update_notice_session_step(_N())
    assert calls == []
    un[0] += amdx.UPDATE_NOTICE_RETRY_S
    amdx._update_notice_session_step(_N())
    amdx._UPDATE_NOTICE["thread"].join(5)
    assert len(calls) == 1


# ---- review 1: more launcher reads -----------------------------------------------------------------------------------
def test_first_run_check_and_the_no_content_check_never_wait_on_a_fifo(amdx, host, tmp_path):
    cj = tmp_path / "cfgdir"
    cj.mkdir()
    _fifo(cj / ".claude.json")
    assert _bounded(amdx._claude_first_run, {"CLAUDE_CONFIG_DIR": str(cj)}) in (True, False)
    assert _bounded(amdx._ipc_no_content, str(cj / ".claude.json"), str(tmp_path / "src")) is False


def test_a_fifo_at_the_launch_lock_info_never_hangs_a_second_start(amdx, host):
    import fcntl
    pre = {"name": "cell01", "island": "default", "mesh": None}
    lock, info = amdx._ipc_launch_lock_paths("cell01", "default")
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    held = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(held, fcntl.LOCK_EX)   # "another launch" holds it (its own open file description)
    _fifo(pathlib.Path(info))
    try:
        with pytest.raises(amdx.ConfigError) as e:
            _bounded(amdx._ipc_launch_lock, pre)
        assert str(e.value) == amdx.CELL_TEXT_ALREADY_RUNNING_NO_PID.format(what="the agent cell01")
    finally:
        os.close(held)


def test_an_old_unconfirmed_message_still_tracked_doesnt_keep_the_notice(ipc):
    host, notes, events, notice = _phost(ipc)
    host.dstate["m1"] = {"to": "bob", "peer": PEER, "link": None, "t": time.monotonic() - ipc.RCPT_WAIT_S - 1,
                         "state": "sent", "caps": False}   # not swept yet, but past the wait
    notice(_link(), "leaving")
    assert notes == []


def test_the_resume_flow_reads_never_wait_on_a_fifo(amdx, host, tmp_path):
    _fifo(host.ov / "history.jsonl")
    with pytest.raises(OSError):
        _bounded(lambda: list(amdx._cell_history_rows(str(host.ov / "history.jsonl"))))
    _fifo(host.ov / "settings.json")
    assert _bounded(amdx._cell_overlay_file, str(host.ov), "settings.json") is None
    t = tmp_path / "t.jsonl"
    _fifo(t)
    assert _bounded(amdx._cell_session_title, str(t)) is None


def test_the_in_cell_hint_without_a_mesh_name_names_no_placeholder(amdx, host, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(amdx, "_cell_diag_snapshot", lambda: ({"v": 1, "agent": "cell01", "meshes": [],
                                                                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                    time.gmtime()),
                                                                "launch": {}}, "cell01", str(host.ov)))
    a = types.SimpleNamespace(peer="bob", mesh="other", last=None, json=False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_deliveries(a)
    assert e.value.code == ("a4sx: no mesh named 'other' here, so nothing was looked up. Leave out the mesh (`--mesh` "
                            "or `@MESH`): `a4sx mesh deliveries bob`, or run `a4sx cell diagnose` to see this cell's "
                            "mesh and peers.")
    monkeypatch.setattr(amdx, "_cell_diag_snapshot", lambda: ({"v": 1, "agent": "cell01", "meshes": [],
                                                                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                    time.gmtime()),
                                                                "launch": {"mesh_id": MESH}}, "cell01", str(host.ov)))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_deliveries(a)
    assert f"this cell is only in the mesh «{MESH}», so" in e.value.code


# ---- review 3 --------------------------------------------------------------------------------------------------------
def test_the_herdr_file_and_the_reasoning_proxy_log_never_wait_on_a_fifo(amdx, host, tmp_path, monkeypatch):
    p = pathlib.Path(amdx._herdr_no_restore_file())
    p.parent.mkdir(parents=True, exist_ok=True)
    _fifo(p)
    monkeypatch.setattr(amdx, "_herdr_bin_id", lambda b: ["herdr", 1, 2])
    assert _bounded(amdx._herdr_no_restore_known, "/x/herdr") is False
    _bounded(amdx._herdr_no_restore_remember, "/x/herdr")   # never waits; writes a regular file instead
    rlog = tmp_path / "reasoning-proxy.log"
    _fifo(rlog)
    _bounded(amdx._rproxy_file_log(str(rlog)), "GET /v1/messages 200")   # dropped, never a wait


def test_a_fifo_at_the_launch_profiles_lock_is_refused_with_the_fix(amdx, host, tmp_path):
    path = tmp_path / amdx.LOCAL_PROFILES_FILE
    _fifo(pathlib.Path(str(path) + ".lock"))
    with pytest.raises(amdx.ConfigError) as e:
        _bounded(amdx._local_profiles_update, str(path), lambda raw: None)
    assert "its lock file" in str(e.value) and ".lock.bad`) and run the command again" in str(e.value)


def test_a_large_non_ascii_launch_profiles_file_is_too_large_not_bad_utf8(amdx, host, tmp_path):
    path = tmp_path / amdx.LOCAL_PROFILES_FILE
    path.write_bytes(b'{"version": 1, "x": "' + "é".encode() * (amdx.LOCAL_PROFILES_MAX // 2 + 10) + b'"}')
    with pytest.raises(amdx.ConfigError) as e:
        amdx._local_profiles_read_for_update(str(path))
    assert "larger than 64 KiB" in str(e.value)


def test_fix_commands_keep_the_config_the_command_was_given(amdx, monkeypatch):
    monkeypatch.delenv(amdx.ENV_PREFIX + "CONFIG", raising=False)
    a = types.SimpleNamespace(config="/x/my cfg.json")
    assert amdx._ll_name_opt("work", a) == " --name work --config '/x/my cfg.json'"
    assert amdx._ll_name_opt("default", types.SimpleNamespace(config=None)) == ""
    monkeypatch.setenv(amdx.ENV_PREFIX + "CONFIG", "/x/my cfg.json")   # `profile` reads that one anyway
    assert amdx._ll_name_opt("work", a) == " --name work"


# ---- review 4 --------------------------------------------------------------------------------------------------------
def test_the_config_set_lock_refusal_has_a_fix_that_works_under_home(amdx, host, tmp_path, monkeypatch, capsys):
    import shlex
    home = tmp_path / "home"
    (home / ".config" / "a4sx").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    cfg = home / ".config" / "a4sx" / "config.json"
    cfg.write_text('{"version": 1}')
    _fifo(pathlib.Path(str(cfg) + ".lock"))
    a = types.SimpleNamespace(action="set", key="ipc.presence_notices", value="true", config=str(cfg))
    assert _bounded(amdx.cmd_config, a) == 1
    err = capsys.readouterr().err
    q = shlex.quote(str(cfg) + ".lock")
    assert f"its lock file ~/.config/a4sx/config.json.lock can't be used (" in err
    assert f"so nothing was saved: move it aside (`mv -- {q} {q}.bad`) and run the command again" in err
    assert "'~" not in err and json.loads(cfg.read_text()) == {"version": 1}


def test_a_combined_set_checks_the_lock_file_before_the_server_part(amdx, host, tmp_path, monkeypatch):
    path = tmp_path / amdx.LOCAL_PROFILES_FILE
    _fifo(pathlib.Path(str(path) + ".lock"))
    with pytest.raises(amdx.ConfigError) as e:
        _bounded(amdx._local_profiles_lock_check, str(path))
    assert "its lock file" in str(e.value) and f"`mv -- {path}.lock {path}.lock.bad`" in str(e.value)
    assert amdx._local_profiles_lock_check(str(tmp_path / "none.json")) is None   # no lock file yet: fine


# ---- review 5 --------------------------------------------------------------------------------------------------------
def test_launch_profiles_fix_texts_quote_the_path_and_keep_the_config(amdx, host, tmp_path, monkeypatch, capsys):
    import shlex
    monkeypatch.delenv(amdx.ENV_PREFIX + "CONFIG", raising=False)
    d = tmp_path / "cfg dir"
    d.mkdir()
    cfg = d / "config.json"
    cfg.write_text('{"version": 1}')
    lpp = d / amdx.LOCAL_PROFILES_FILE
    lpp.write_text("{not json")
    amdx._LOCAL_PROFILES_SAID.clear()
    a = types.SimpleNamespace(config=str(cfg))
    assert amdx._local_profiles(a) == {}
    err = capsys.readouterr().err
    q = shlex.quote(str(lpp))
    assert f"move it aside (`mv -- {q} {q}.bad`) and set local_login again with `a4sx profile --config " \
           f"{shlex.quote(str(cfg))} --set local_login=true|false`." in err
    with pytest.raises(amdx.ConfigError) as e:
        amdx._local_profiles_read_for_update(str(lpp))
    assert f"(`mv -- {q} {q}.bad`) and set it again" in str(e.value)


def test_a_fifo_at_config_session_or_lib_never_hangs(amdx, host, tmp_path, monkeypatch):
    cfg = tmp_path / "c.json"
    _fifo(cfg)
    with pytest.raises(amdx.ConfigError) as e:
        _bounded(amdx._load_config, types.SimpleNamespace(config=str(cfg)))
    assert "isn't a regular file (a folder, a FIFO or a device), so it wasn't read and nothing was done" in str(e.value)
    sess = tmp_path / "session"
    _fifo(sess)
    monkeypatch.setattr(amdx, "SESSION_FILE", str(sess))
    for k in ("A4SX_SESSION", "AGENT_MDX_SESSION"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit) as e:
        _bounded(amdx._load_session)
    assert "your sign-in file" in str(e.value.code) and "`a4sx login`" in str(e.value.code)
    lib = tmp_path / "amdx.json"
    _fifo(lib)
    monkeypatch.setattr(amdx, "LIB_FILE", str(lib))
    assert "base" in _bounded(amdx._load_lib)


# ---- review 6 --------------------------------------------------------------------------------------------------------
def test_a_folder_that_cant_take_the_lock_says_make_it_writable_not_move_a_lock(amdx, host, tmp_path, monkeypatch):
    import shlex
    d = tmp_path / "ro dir"
    d.mkdir()

    def deny(path, *a, **k):
        raise PermissionError(13, "Permission denied", path)
    monkeypatch.setattr(amdx, "pf_open_regular", deny)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._a4sx_lock_open(str(d / "launch-profiles.json.lock"))
    assert str(e.value) == amdx.LOCAL_PROFILES_TEXT_DIR.format(dir=amdx._tilde(str(d)), qdir=shlex.quote(str(d)),
                                                               why="Permission denied")
    assert "`chmod u+w -- " in str(e.value) and "mv --" not in str(e.value)
    monkeypatch.setattr(amdx.os, "access", lambda p, m: False)   # a lock is there, but the folder is read-only
    monkeypatch.undo()
    (d / "launch-profiles.json.lock").write_text("")
    monkeypatch.setattr(amdx.os, "access", lambda p, m: False)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._local_profiles_lock_check(str(d / "launch-profiles.json"))
    assert "can't be written to (no write permission)" in str(e.value)


def test_amdx_json_and_the_session_and_config_set_never_wait_on_a_fifo(amdx, host, tmp_path, monkeypatch, capsys):
    lib = tmp_path / "amdx.json"
    _fifo(lib)
    monkeypatch.setattr(amdx, "LIB_FILE", str(lib))
    assert _bounded(amdx._signin_base) == amdx._norm_base(amdx.DEFAULT_BASE)
    sess = tmp_path / "session"
    _fifo(sess)
    monkeypatch.setattr(amdx, "SESSION_FILE", str(sess))
    for k in ("A4SX_SESSION", "AGENT_MDX_SESSION"):
        monkeypatch.delenv(k, raising=False)
    assert _bounded(amdx._optional_session) is None
    cfg = tmp_path / "c.json"
    _fifo(cfg)
    a = types.SimpleNamespace(action="set", key="update.notice", value="false", config=str(cfg))
    assert _bounded(amdx.cmd_config, a) == 1
    assert "isn't a regular file (a folder, a FIFO or a device), so it wasn't read and nothing was done" in \
        capsys.readouterr().err
    amdx._LIB_NOT_FILE_SAID.clear()
    amdx._load_lib()
    assert "the server your sign-in saved there wasn't read" in capsys.readouterr().err


def test_a_config_that_isnt_utf8_is_refused_not_a_traceback(amdx, tmp_path):
    cfg = tmp_path / "c.json"
    cfg.write_bytes(b'{"version": 1, "x": "\xff"}')
    with pytest.raises(amdx.ConfigError, match="is not valid JSON"):
        amdx._load_config(types.SimpleNamespace(config=str(cfg)))


# ---- review 7 --------------------------------------------------------------------------------------------------------
def test_a_file_in_the_way_of_the_config_folder_says_move_it(amdx, host, tmp_path):
    import shlex
    f = tmp_path / "afile"
    f.write_text("x")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._a4sx_lock_open(str(f / "sub" / "launch-profiles.json.lock"))
    assert str(e.value) == amdx.LOCAL_PROFILES_TEXT_NOT_DIR.format(path=amdx._tilde(str(f)), qpath=shlex.quote(str(f)))


def test_a_read_only_folder_with_a_lock_already_there_says_the_fix(amdx, host, tmp_path, monkeypatch, capsys):
    d = tmp_path / "ro"
    d.mkdir()
    (d / (amdx.LOCAL_PROFILES_FILE + ".lock")).write_text("")
    real = amdx._write_config_atomic

    def ro(path, doc):
        raise PermissionError(13, "Permission denied", path)
    monkeypatch.setattr(amdx, "_write_config_atomic", ro)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._local_profiles_update(str(d / amdx.LOCAL_PROFILES_FILE), lambda raw: None)
    assert "can't be written to (Permission denied)" in str(e.value) and "`chmod u+w -- " in str(e.value)
    cfg = d / "config.json"
    cfg.write_text('{"version": 1}')
    a = types.SimpleNamespace(action="set", key="update.notice", value="false", config=str(cfg))
    assert amdx.cmd_config(a) == 1
    assert "can't be written to (Permission denied)" in capsys.readouterr().err
    monkeypatch.setattr(amdx, "_write_config_atomic", real)


def test_logout_with_a_folder_at_the_sign_in_file_says_what_to_do(amdx, host, tmp_path, monkeypatch, capsys):
    sess = tmp_path / "session"
    sess.mkdir()
    monkeypatch.setattr(amdx, "SESSION_FILE", str(sess))
    assert amdx.cmd_logout(types.SimpleNamespace(all=False)) == 1
    assert "your sign-in file" in capsys.readouterr().err and sess.is_dir()


# ---- review 8 --------------------------------------------------------------------------------------------------------
def test_a_file_where_the_config_folder_should_be_is_named_on_every_path(amdx, host, tmp_path):
    import shlex
    f = tmp_path / "cfgdir"
    f.write_text("x")
    path = str(f / amdx.LOCAL_PROFILES_FILE)
    want = amdx.LOCAL_PROFILES_TEXT_NOT_DIR.format(path=amdx._tilde(str(f)), qpath=shlex.quote(str(f)))
    for fn in (amdx._local_profiles_read_for_update, amdx._local_profiles_lock_check):
        with pytest.raises(amdx.ConfigError) as e:
            fn(path)
        assert str(e.value) == want, fn.__name__
    assert amdx._local_profiles(types.SimpleNamespace(config=str(f / "config.json"))) == {}   # nothing there to read
