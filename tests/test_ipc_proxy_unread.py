"""CLI 1.0.3: a registry entry or a session record that is there but can't be read just now.

That is neither "missing" nor "broken": it isn't remembered (the next look reads again, also when the file didn't change),
a linked peer doesn't count as gone for it, and it never makes one session look like the only one. The Go proxy has the
same tests (ipcproxy-go/internal/proxy/unread_test.go).
"""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from tests._builders import load_python_module

ROOT = Path(__file__).resolve().parents[1]
P = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_unread_t", cache=False)

S = 1_000_000_000
AID = "I" + "C" * 43
PEER = P.proxy_id_of(AID)
UNREAD = "unread"


def put(path, body, age=10 * S):
    Path(path).write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    at = time.time_ns() - age
    os.utime(path, ns=(at, at))


@contextlib.contextmanager
def held(path):
    """The real thing: nobody can read `path` meanwhile, and the file itself doesn't change. Windows: an open handle that
    shares nothing (a sharing violation); elsewhere: no read permission."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.HANDLE]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)   # GENERIC_READ, no sharing, OPEN_EXISTING
        assert h != wintypes.HANDLE(-1).value, ctypes.get_last_error()
        try:
            with pytest.raises(PermissionError) as e:
                open(path, "rb")
            assert e.value.winerror in (None, 32)
            yield
        finally:
            k.CloseHandle(h)
    else:
        if os.geteuid() == 0:
            pytest.skip("root reads every file")
        os.chmod(path, 0)
        try:
            yield
        finally:
            os.chmod(path, 0o600)


@contextlib.contextmanager
def failing(monkeypatch, path):
    """Every open() of `path` in the proxy fails."""
    def no(p, *a, **kw):
        if os.path.normcase(os.fspath(p)) == os.path.normcase(str(path)):
            raise PermissionError(13, "in use")
        return open(p, *a, **kw)
    monkeypatch.setattr(P, "open", no, raising=False)
    try:
        yield
    finally:
        monkeypatch.delattr(P, "open")


def host(tmp):
    p = object.__new__(P.Proxy)
    p.id, p.aid, p.agent, p.island = "p-test", "I" + "Z" * 43, "me", "isl"
    p.conf, p.sessions, p._rec_cache = {}, str(tmp), {}
    p.harness_pid, p._pinned, p._ambiguous, p.attached = None, None, False, {}
    p.lock, p.links, p.dialing, p.events = threading.RLock(), {}, set(), []
    p.event = lambda kind, **kw: p.events.append((kind, kw))
    p.reg = P.Registry(p, str(tmp), str(tmp))
    return p


def entry(p, pid=None, **over):
    pid = pid or os.getpid()
    return {"v": 1, "proxy_id": PEER, "aid": AID, "name": "bob", "island": "isl", "pid": pid,
            "proc_start": P.proc_start(pid), "sock": os.path.join(p.reg.path, f"{PEER}.sock"), **over}


def record(name="me", pid=None):
    pid = pid or os.getpid()
    start = P.proc_start(pid)
    return {"pid": pid, "cwd": "/x", "name": name, "procStart": start, "procStartFt": start}


@pytest.fixture(params=["registry", "record"])
def reader(request, tmp_path):
    p = host(tmp_path)
    if request.param == "registry":
        path, body, ask = tmp_path / f"{PEER}.json", entry(p), lambda: p.reg.read(PEER)
    else:
        path, body, ask = tmp_path / "1.json", record("bob"), lambda: p._record_read(str(path))

    def read():
        try:
            return (ask() or {}).get("name")
        except Exception as e:
            assert type(e).__name__ == "FileUnread", repr(e)
            return UNREAD
    return path, body, read


@pytest.mark.parametrize("how", ["injected", "real"])
@pytest.mark.parametrize("age", [0, 10 * S], ids=["fresh", "settled"])
def test_a_failed_read_is_not_remembered(reader, monkeypatch, how, age):
    path, body, read = reader
    put(path, body, age)
    before = os.stat(path)
    with failing(monkeypatch, path) if how == "injected" else held(path):
        assert read() == UNREAD
        assert read() == UNREAD
    after = os.stat(path)
    assert (before.st_ino, before.st_mtime_ns, before.st_size) == (after.st_ino, after.st_mtime_ns, after.st_size)
    assert read() == "bob"


def test_a_stat_that_fails_is_unread_not_missing(reader, monkeypatch):
    path, body, read = reader
    put(path, body)
    real = os.stat

    def no(p, *a, **kw):
        if os.path.normcase(os.fspath(p)) == os.path.normcase(str(path)):
            raise PermissionError(13, "in use")
        return real(p, *a, **kw)
    with monkeypatch.context() as m:
        m.setattr(P.os, "stat", no)
        assert read() == UNREAD
    assert read() == "bob"


def test_a_missing_file_is_missing_not_unread(reader):
    path, body, read = reader
    assert read() is None
    put(path, body)
    assert read() == "bob"
    path.unlink()
    assert read() is None


def test_a_file_that_goes_between_the_stat_and_the_read_is_missing(reader, monkeypatch):
    path, body, read = reader
    put(path, body)

    def gone(p, *a, **kw):
        raise FileNotFoundError(2, "gone")
    monkeypatch.setattr(P, "open", gone, raising=False)
    assert read() is None
    monkeypatch.delattr(P, "open")                 # back, with the stat it had: that it was gone isn't remembered
    assert read() == "bob"


def test_an_older_value_never_comes_back_after_a_failed_read(reader):
    """A settled value, then a changed file that can't be read, then other content behind the first stat."""
    path, body, read = reader
    put(path, body)
    at = os.stat(path)
    assert read() == "bob"
    put(path, {**body, "name": "bobby"})
    with held(path):
        assert read() == UNREAD
    put(path, {**body, "name": "rob"})
    os.utime(path, ns=(at.st_mtime_ns, at.st_mtime_ns))
    again = os.stat(path)
    assert (again.st_ino, again.st_mtime_ns, again.st_size) == (at.st_ino, at.st_mtime_ns, at.st_size)
    assert read() == "rob"


def test_a_known_entry_counts_only_while_its_process_runs(tmp_path):
    p = host(tmp_path)
    c = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
    try:
        put(Path(p.reg.path) / f"{PEER}.json", entry(p, c.pid))
        assert p.reg.read(PEER)["pid"] == c.pid and PEER in p.reg._cache
    finally:
        c.stdin.close()
        c.wait(10)
    assert p.reg.read(PEER) is None and p.reg.scan() == {}


def test_a_scan_forgets_the_entries_that_are_gone(tmp_path):
    p = host(tmp_path)
    path = Path(p.reg.path) / f"{PEER}.json"
    put(path, entry(p))
    at = os.stat(path).st_mtime_ns
    assert p.reg.scan()[PEER]["name"] == "bob"
    path.rename(tmp_path / "kept")
    assert p.reg.scan() == {} and p.reg._cache == {}
    (tmp_path / "kept").rename(path)
    put(path, entry(p, name="rob"))
    os.utime(path, ns=(at, at))
    assert p.reg.scan()[PEER]["name"] == "rob"


@pytest.mark.parametrize("bad", ["{", "[]", '"\\ud800', "{}"])
def test_broken_content_is_kept_as_none_until_the_file_changes(reader, bad):
    """As before: a file that reads fine but is broken counts as no entry, once it has settled without reading it again."""
    path, body, read = reader
    put(path, bad)
    assert read() is None
    st = os.stat(path)
    put(path, body)
    assert os.stat(path).st_size != st.st_size and read() == "bob"


# ---- the person's own shorter time limit (delivery-local.json)

def limit(tmp_path):
    m = object.__new__(P.MeshMode)
    m.ident, m.events = types.SimpleNamespace(dir=str(tmp_path)), []
    m.event = lambda kind, **kw: m.events.append((kind, kw))
    return m, tmp_path / P.DELIVERY_LOCAL_FILE


@pytest.mark.parametrize("age", [0, 10 * S], ids=["fresh", "settled"])
def test_a_time_limit_that_couldnt_be_read_applies_once_it_can(tmp_path, age):
    m, path = limit(tmp_path)
    put(path, {"v": 1, "ttl_s": 60}, age)
    with held(path):
        assert m.delivery_local() is None and m.delivery_local() is None
    assert m.delivery_local() == 60                # the file itself didn't change
    assert m.events == [("delivery_local", {"ttl_s": 60})]


def test_a_known_time_limit_stays_while_the_file_cant_be_read(tmp_path):
    m, path = limit(tmp_path)
    put(path, {"v": 1, "ttl_s": 60})
    assert m.delivery_local() == 60
    old = os.stat(path)
    put(path, {"v": 1, "ttl_s": 90}, 20 * S)
    with held(path):
        assert m.delivery_local() == 60 and m.delivery_local() == 60
    os.utime(path, ns=(old.st_mtime_ns, old.st_mtime_ns))   # the stat the 60 was read under: it never comes back
    assert m.delivery_local() == 90
    path.unlink()                                  # really gone still means: no limit of its own
    assert m.delivery_local() is None
    put(path, "{")
    assert m.delivery_local() is None


def test_a_limit_kept_for_an_unreadable_file_ends_when_the_file_is_gone(tmp_path):
    """Kept for the moment only, never as settled: the next look asks the file again, also when it finds none."""
    m, path = limit(tmp_path)
    put(path, {"v": 1, "ttl_s": 60})
    assert m.delivery_local() == 60
    put(path, {"v": 1, "ttl_s": 90}, 20 * S)
    with held(path):
        assert m.delivery_local() == 60
    path.unlink()
    assert m.delivery_local() is None


# ---- links between the cells of this computer

class Link:
    mesh_link = False

    def __init__(self, e):
        self.entry, self.alive, self.unwanted_since = e, True, None

    def close(self):
        self.alive = False


def linked(tmp_path, wanted=True, e=None):
    p = host(tmp_path)
    path = tmp_path / f"{PEER}.json"
    put(path, entry(p))
    p.want_link = lambda aid: wanted
    link = p.links[PEER] = Link(e or p.reg.read(PEER))
    p.reg._cache.clear()
    return p, path, link


def gone(p):
    return [k for k, _ in p.events if k == "peer_gone"]


def test_a_linked_peer_whose_entry_cant_be_read_keeps_its_link(tmp_path):
    p, path, link = linked(tmp_path)
    with held(path):
        live = p.reg.scan()
        assert live == {}
        p.reconcile_links(live)
        assert link.alive and not gone(p)
    path.unlink()                                  # really gone still counts as gone
    p.reconcile_links(p.reg.scan())
    assert not link.alive and gone(p)


def test_a_linked_peer_whose_process_ended_is_gone_even_with_an_unreadable_entry(tmp_path):
    p, path, link = linked(tmp_path)
    link.entry = dict(link.entry, proc_start="1")  # another process has the pid now
    with held(path):
        p.reconcile_links(p.reg.scan())
    assert not link.alive and gone(p)


def test_a_block_still_closes_the_link_while_the_entry_cant_be_read(tmp_path):
    p, path, link = linked(tmp_path, wanted=False)
    with held(path):
        p.reconcile_links(p.reg.scan())
        assert link.alive and link.unwanted_since is not None
        link.unwanted_since -= P.LINK_LINGER_S + 1
        p.reconcile_links(p.reg.scan())
    assert not link.alive and [k for k, _ in p.events if k == "link_unneeded"]


def test_a_dialer_whose_entry_cant_be_read_is_refused(tmp_path, monkeypatch):
    p, path, _ = linked(tmp_path)
    added = []
    p.add_link = lambda *a: added.append(a)
    monkeypatch.setattr(P, "peer_cred", lambda c: (os.getpid(), P.pf_uid()))
    monkeypatch.setattr(P, "read_line", lambda *a, **k: json.dumps({"op": "hello", "proxy": PEER}).encode())
    c = types.SimpleNamespace(close=lambda: None, settimeout=lambda s: None, sendall=lambda b: None)
    with held(path):
        p._handshake(c, {})
    assert not added and [kw["reason"] for k, kw in p.events if k == "link_refused"] == ["entry_unread"]
    p._handshake(c, {})
    assert len(added) == 1
    path.unlink()
    p._handshake(c, {})
    assert len(added) == 1 and p.events[-1][1]["reason"] == "not_registered"


# ---- which session is the harness

@pytest.fixture
def other():
    """A second live process, below this one."""
    c = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
    yield c.pid
    c.stdin.close()
    c.wait(10)


def test_no_session_is_picked_while_another_ones_record_cant_be_read(tmp_path, other):
    p = host(tmp_path)
    put(tmp_path / f"{os.getpid()}.json", record())
    second = tmp_path / f"{other}.json"
    put(second, record(pid=other))
    with held(second):
        assert p._harness_main() is None and p._pinned is None and not p.events
    assert p._harness_main() is None and [k for k, _ in p.events] == ["harness_ambiguous"]
    second.unlink()
    assert p._harness_main()["pid"] == os.getpid()
    put(second, record(pid=other))
    with held(second):                             # already pinned: another record changes nothing
        assert p._harness_main()["pid"] == os.getpid()


def test_an_unreadable_record_of_a_process_that_is_gone_stops_nothing(tmp_path):
    p = host(tmp_path)
    put(tmp_path / f"{os.getpid()}.json", record())
    left = tmp_path / "999999999.json"
    put(left, record())
    with held(left):
        assert p._harness_main()["pid"] == os.getpid()


@pytest.mark.skipif(sys.platform != "win32", reason="the harness as a shim's child is Windows only")
def test_a_session_below_the_harness_is_not_taken_for_it_while_its_record_cant_be_read(tmp_path, other):
    p = host(tmp_path)
    p.harness_pid = os.getpid()
    own = tmp_path / f"{os.getpid()}.json"
    put(own, record())
    put(tmp_path / f"{other}.json", record("another", other))
    assert p._harness_main()["pid"] == os.getpid()
    p._rec_cache.clear()
    with held(own):
        assert p._harness_main() is None and getattr(p, "_win_alias", None) is None
    assert p._harness_main()["pid"] == os.getpid()


@pytest.mark.skipif(sys.platform != "win32", reason="the harness as a shim's child is Windows only")
def test_an_attached_session_is_not_replaced_by_one_below_it(tmp_path, other):
    p = host(tmp_path)
    p.harness_pid, p.attached = 4, {os.getpid(): P.proc_start(os.getpid())}
    own = tmp_path / f"{os.getpid()}.json"
    put(own, record())
    put(tmp_path / f"{other}.json", record("another", other))
    with held(own):
        assert p._harness_of(os.getpid()) is None
    assert p._harness_of(os.getpid())["pid"] == os.getpid()


def clocked(p):
    """`p` with a clock of its own for how long a record couldn't be read; set now[0]."""
    now = [100.0]
    p._rec_clock = lambda: now[0]
    return now


def test_a_record_that_cant_be_read_for_long_is_logged_once_until_it_can_be(tmp_path, other):
    p = host(tmp_path)
    now = clocked(p)
    put(tmp_path / f"{os.getpid()}.json", record())
    second = tmp_path / f"{other}.json"
    line = ("session_record_unread", {"path": str(second), "error": "PermissionError"})

    def look(at, lines):
        now[0] = at
        for _ in range(3):
            assert p._harness_main() is None
            assert p._record(str(second)) is None
        assert p.events == [line] * lines

    put(second, record("another", other))
    with held(second):
        look(100, 0)
        look(115, 0)                               # 15 s: not longer than that
        look(115.1, 1)
        look(900, 1)
    assert p._harness_main()["pid"] == os.getpid() and p.events == [line]
    p._pinned = None
    put(second, record("another one", other))      # (its content was known: only a changed file is read again)
    with held(second):                             # it could be read in between: counted from the start
        look(1000, 1)
        look(1015, 1)
        look(1016, 2)
    second.unlink()
    assert p._harness_main()["pid"] == os.getpid()
    p._pinned = None
    put(second, record("another", other))
    with held(second):                             # it was gone: this is another file
        look(1020, 2)
        look(1036, 3)


def test_a_record_that_is_busy_for_a_moment_logs_nothing(tmp_path):
    p = host(tmp_path)
    now = clocked(p)
    path = tmp_path / "1.json"
    for i in range(5):
        put(path, record("n" * (i + 1)))
        with held(path):
            assert p._record(str(path)) is None
            now[0] += 10
            assert p._record(str(path)) is None
        assert p._record(str(path)) is not None
    assert p.events == []


def test_two_threads_log_an_unreadable_record_once(tmp_path):
    p = host(tmp_path)
    now = clocked(p)
    path = tmp_path / "1.json"
    put(path, record())
    with held(path):
        assert p._record(str(path)) is None
        now[0] += 16
        ts = [threading.Thread(daemon=True, target=lambda: [p._record(str(path)) for _ in range(50)]) for _ in range(6)]
        [t.start() for t in ts]
        [t.join(10) for t in ts]
        assert not any(t.is_alive() for t in ts)
    assert [k for k, _ in p.events] == ["session_record_unread"]


def folder(path):
    path.mkdir()


def junction(path):
    if sys.platform != "win32":
        pytest.skip("junctions are Windows only")
    import _winapi
    target = path.with_name("target")
    target.mkdir()
    _winapi.CreateJunction(str(target), str(path))
    assert os.path.isdir(path)


def loop(path):
    """Links that lead back to themselves. Windows: junctions, which need no rights."""
    back = path.with_name("back")
    if sys.platform == "win32":
        import _winapi
        back.mkdir()
        _winapi.CreateJunction(str(back), str(path))
        back.rmdir()
        _winapi.CreateJunction(str(path), str(back))
    else:
        path.symlink_to(back)
        back.symlink_to(path)
    with pytest.raises(OSError) as e:
        os.stat(path)
    assert not isinstance(e.value, FileNotFoundError), e.value


@pytest.mark.parametrize("make", [folder, junction, loop])
def test_a_folder_or_a_loop_of_links_in_a_records_place_is_broken_not_unread(tmp_path, other, make):
    p = host(tmp_path)
    now = clocked(p)
    put(tmp_path / f"{os.getpid()}.json", record())
    second = tmp_path / f"{other}.json"
    put(second, record("another", other))
    assert p._record(str(second)) is not None
    second.unlink()
    make(second)
    for now[0] in (100, 200):
        assert p._record_read(str(second)) is None and str(second) not in p._rec_cache
        assert p._harness_main()["pid"] == os.getpid()
    assert p.events == []


@pytest.mark.skipif(sys.platform != "win32", reason="claude.cmd is Windows only")
@pytest.mark.parametrize("chosen", [False, True], ids=["none_chosen_yet", "one_chosen"])
def test_behind_claude_cmd_an_unreadable_record_below_it_is_said_in_the_log(tmp_path, chosen):
    """The real chain: a .cmd, the session it starts, and one more live process below that with an unreadable record.
    Before a session was chosen nothing is delivered for as long as that lasts; the log says why."""
    child = "import sys; sys.stdin.read()"
    (tmp_path / "s.py").write_text(
        "import os, subprocess, sys\n"
        f"c = subprocess.Popen([sys.executable, '-c', {child!r}], stdin=subprocess.PIPE)\n"
        "print(os.getpid(), c.pid, flush=True)\nsys.stdin.read()\nc.stdin.close()\nc.wait(10)\n", encoding="utf-8")
    shim = tmp_path / "claude.cmd"
    shim.write_text(f'@"{sys.executable}" "%~dp0s.py"\r\n', encoding="utf-8")
    c = subprocess.Popen([os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", str(shim)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    try:
        session, below = map(int, c.stdout.readline().split())
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        p = host(sessions)
        now, p.harness_pid = clocked(p), c.pid
        put(sessions / f"{session}.json", record("any", session))
        if chosen:
            assert p._harness_main()["pid"] == session
        bad = sessions / f"{below}.json"
        put(bad, record("other", below))
        with held(bad):
            for now[0] in (100, 110, 116, 3600):
                got = p._harness_main()
                assert (got["pid"] == session) if chosen else got is None
        said = [] if chosen else [("session_record_unread", {"path": str(bad), "error": "PermissionError"})]
        assert p.events == said
        bad.unlink()
        assert p._harness_main()["pid"] == session
    finally:
        c.stdin.close()
        c.wait(20)
        c.stdout.close()


def test_an_inbox_lookup_that_couldnt_read_the_record_is_not_kept(tmp_path, monkeypatch):
    p = host(tmp_path)
    me, start = os.getpid(), P.proc_start(os.getpid())
    path = tmp_path / f"{me}.json"
    put(path, {**record(), "sessionId": "s1", "messagingSocketPath": "pipe", "peerProtocol": P.ATTACH_PIPE_PEER_PROTOCOLS[0]
               if isinstance(P.ATTACH_PIPE_PEER_PROTOCOLS, (list, tuple)) else next(iter(P.ATTACH_PIPE_PEER_PROTOCOLS))})
    p.attach_ep = types.SimpleNamespace(dir=str(tmp_path), iid="i1")
    for name, f in {"attach_pipe_on": lambda: True, "attach_live": lambda *k: True, "pf_is_pipe_path": lambda x: x == "pipe",
                    "_attach_regs": lambda d: (None, [{"host_pid": me, "proc_start": start, "seq": 1}]),
                    "attach_resolve": lambda d, *k: ("s1", {"instance_id": "i1"}), "pf_start_matches": lambda a, b: a == b,
                    "attach_cc_sessions_dir": lambda c: str(tmp_path), "attach_cc_inbound": lambda *a: None,
                    "attach_inbound_verdict": lambda i: None, "attach_read_mode": lambda *a: None,
                    "attach_pipe_class": lambda *a: "prompting"}.items():
        monkeypatch.setattr(P, name, f)
    monkeypatch.setattr(P, "ATTACH_PIPE_CACHE_S", 3600.0)
    with held(path):
        assert p._attach_pipe_record() is None
    assert (p._attach_pipe_record() or {}).get("messagingSocketPath") == "pipe"
