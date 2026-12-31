"""#2997: proxy.log's rotation renamed over the file while the proxy's own append handle was still open. Windows refuses
that (a file opened without FILE_SHARE_DELETE, as every Python open is, can't be renamed), the error was swallowed,
and proxy.log never rotated. Now our handle is closed before the rename; event() makes one quick try (it runs under
the proxy's lock on delivery paths); when another process holds the file, the further tries and then a
copy-and-empty run in the background; when that fails too, the next rotation waits PROXY_LOG_RETRY_S.

Windows' sharing rule is simulated on the module's own `_log_replace` (never on `os`: #3000 review, patching
os.replace / time.sleep process-wide made leaked proxy loops of earlier test files spin and starve this one)."""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import threading

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_log_rotate_t", cache=False)

MAX = 4096
LINE = 154   # one _fill line, in bytes
REFUSED = "The process cannot access the file because it is being used by another process"


def _proxy(tmp_path):
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.state, p.id = str(tmp_path), "p-AAAAAAAAAA"
    p.log_lock, p.log_fh, p.log_size, p.log_rotate_at, p.log_rotor = threading.Lock(), None, 0, 0.0, None
    return p


class Win:
    """_log_replace with Windows' rules: refused while the proxy's own handle on proxy.log is open, refused for the
    first `fails` renames of proxy.log (another process holds it; `fails=None`: always), and, with `dot1_held`,
    refused onto proxy.log.1 too. Every replace onto proxy.log.1 that goes through is archived (the generation a
    later rotation overwrites), so no line can go missing unseen. `during`: called before the copy's replace."""

    def __init__(self, monkeypatch, p, fails=0, dot1_held=False):
        self.p, self.fails, self.dot1_held = p, fails, dot1_held
        self.tries = []        # (src basename, dst basename, thread) of every call
        self.archive = []      # the bytes each successful replace put at proxy.log.1
        self.own_open = 0      # renames tried with our own handle open (the #2997 bug)
        self.during = None
        monkeypatch.setattr(ipc, "_log_replace", self)
        monkeypatch.setattr(ipc, "_log_sleep", lambda s: None)

    def __call__(self, src, dst):
        s, d = os.path.basename(src), os.path.basename(dst)
        self.tries.append((s, d, threading.current_thread()))
        if s == "proxy.log":
            if self.p.log_fh is not None and not self.p.log_fh.closed:
                self.own_open += 1
                raise PermissionError(13, REFUSED)
            if self.fails is None or self.renames() <= self.fails:
                raise PermissionError(13, REFUSED)
        if d == "proxy.log.1" and self.dot1_held:
            raise PermissionError(13, REFUSED)
        if s != "proxy.log" and self.during:
            self.during()
        if d == "proxy.log.1":
            with open(src, "rb") as f:
                self.archive.append(f.read())
        return os.replace(src, dst)

    def renames(self):
        return sum(1 for s, _, _ in self.tries if s == "proxy.log")

    def copies(self):
        return sum(1 for s, _, _ in self.tries if s != "proxy.log")


def _settle(p):
    """The background rotation, if one runs, done."""
    for _ in range(1000):
        t = p.log_rotor
        if t is None:
            return
        t.join(5)
    raise AssertionError("the background rotation never ended")


def _lines(p, w):
    """Every event line ever written, in order: the archived generations, then proxy.log as it is now."""
    _settle(p)
    data = b"".join(w.archive) + pathlib.Path(p.state, "proxy.log").read_bytes()
    return [json.loads(x) for x in data.decode("utf-8").splitlines()]


def _fill(p, n, tag="x", settle=False):
    for i in range(n):
        p.event("t", tag=tag, i=i, pad="." * 60)
        if settle:
            _settle(p)


def _no_tmp(tmp_path):
    return not [x for x in os.listdir(tmp_path) if x.endswith(".tmp")]


def _size(tmp_path):
    return (tmp_path / "proxy.log").stat().st_size


def test_our_own_handle_is_closed_before_the_rename(tmp_path, monkeypatch):
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    w = Win(monkeypatch, p)
    _fill(p, 200)
    assert w.own_open == 0 and w.renames() >= 2 and w.copies() == 0
    assert p.log_rotor is None                                       # every rotation done inline, at once
    assert _size(tmp_path) < MAX + LINE and (tmp_path / "proxy.log.1").stat().st_size >= MAX
    assert [r["i"] for r in _lines(p, w)] == list(range(200))
    assert p.log_rotate_at == 0.0 and _no_tmp(tmp_path)


@pytest.mark.parametrize("fails", [1, 3])
def test_a_rename_refused_a_few_times_is_retried_in_the_background(tmp_path, monkeypatch, fails):
    """Another process holds proxy.log for a moment: one try inline, the next ones in the background rotate it."""
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    w = Win(monkeypatch, p, fails=fails)
    _fill(p, 40)
    rows = _lines(p, w)
    assert w.renames() == fails + 1 and w.own_open == 0 and w.copies() == 0
    assert _size(tmp_path) < MAX and len(w.archive) == 1
    assert [r["i"] for r in rows] == list(range(40))
    assert p.log_rotate_at == 0.0 and _no_tmp(tmp_path)


def test_the_caller_makes_one_quick_try_only(tmp_path, monkeypatch):
    """#3000 review: event() runs under the proxy's lock on delivery paths, so the caller's thread tries the
    rename once; the other tries and the copy are the background's."""
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    w = Win(monkeypatch, p, fails=None)
    me = threading.current_thread()
    _fill(p, 40)
    _settle(p)
    assert [t for _, _, t in w.tries if t is me] == [me]
    assert w.renames() == ipc.PROXY_LOG_TRIES and w.copies() == 1


def test_a_rename_refused_every_time_rotates_by_copy_and_stays_bounded(tmp_path, monkeypatch):
    """Another process holds proxy.log for good: all PROXY_LOG_TRIES renames fail, then proxy.log is copied to
    proxy.log.1 and emptied. The size stays bounded and every line is kept, once."""
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    w = Win(monkeypatch, p, fails=None)
    _fill(p, 40, settle=True)
    assert w.renames() == ipc.PROXY_LOG_TRIES and w.copies() == 1 and w.own_open == 0
    sizes = []
    for i in range(1000):
        p.event("t", tag="y", i=i, pad="." * 60)
        _settle(p)
        sizes.append(_size(tmp_path))
    assert max(sizes) < MAX + LINE                                   # bounded: never a line past the max
    rows = _lines(p, w)
    assert [r["i"] for r in rows] == list(range(40)) + list(range(1000))
    assert p.log_rotate_at == 0.0 and _no_tmp(tmp_path)


def test_lines_written_during_the_copy_stay_in_proxy_log(tmp_path, monkeypatch):
    """The copy runs outside log_lock: what is logged meanwhile is written back after the emptying, never lost and
    never in both files."""
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    w = Win(monkeypatch, p, fails=None)
    w.during = lambda: _fill(p, 3, "during")
    _fill(p, 27)
    _settle(p)
    rows = _lines(p, w)
    assert [(r["tag"], r["i"]) for r in rows] == [("x", i) for i in range(27)] + [("during", i) for i in range(3)]
    now = pathlib.Path(p.state, "proxy.log").read_text(encoding="utf-8")
    assert now.count('"during"') == 3 and b'"during"' not in b"".join(w.archive)
    assert p.log_size == _size(tmp_path) and _no_tmp(tmp_path)


def test_everything_refused_backs_off_and_keeps_every_line(tmp_path, monkeypatch):
    """proxy.log AND proxy.log.1 held for good: nothing can rotate it without dropping lines, so it isn't bounded
    then (it grows as before #2997), but no line is lost and a new try waits PROXY_LOG_RETRY_S, not every line."""
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    w = Win(monkeypatch, p, fails=None, dot1_held=True)
    now = [1000.0]
    monkeypatch.setattr(ipc, "_log_clock", lambda: now[0])
    _fill(p, 300, settle=True)
    first = len(w.tries)
    assert first == 2 * ipc.PROXY_LOG_TRIES                          # the renames, then the copy's tries
    assert p.log_rotate_at == now[0] + ipc.PROXY_LOG_RETRY_S and _no_tmp(tmp_path)
    now[0] += ipc.PROXY_LOG_RETRY_S - 1
    _fill(p, 50, "z", settle=True)
    assert len(w.tries) == first                                    # no new try inside the back-off
    now[0] += 2
    _fill(p, 1, "z2", settle=True)
    assert len(w.tries) == 2 * first
    w.fails, w.dot1_held = 0, False                                 # the holder lets go
    now[0] += ipc.PROXY_LOG_RETRY_S
    _fill(p, 1, "after", settle=True)
    assert _size(tmp_path) == 0
    assert [(r["tag"], r["i"]) for r in _lines(p, w)] == (
        [("x", i) for i in range(300)] + [("z", i) for i in range(50)] + [("z2", 0), ("after", 0)])


def test_a_reopen_that_fails_never_reaches_the_caller(tmp_path, monkeypatch):
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    Win(monkeypatch, p)
    real = p._open_log
    broken = [True]

    def open_log():
        if broken[0] and p.log_size >= MAX:   # the reopen after the rename
            raise PermissionError(13, REFUSED)
        return real()
    p._open_log = open_log
    _fill(p, 27)                                 # rotates; the reopen fails; no exception
    assert p.log_fh is None
    p.event("t", tag="lost")                     # can't be written (nothing open): dropped, not raised
    broken[0] = False
    p.event("t", tag="next")
    assert '"next"' in (tmp_path / "proxy.log").read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", ["rename", "retried", "copy"])
def test_no_line_is_lost_across_rotations_under_load(tmp_path, monkeypatch, mode):
    """Four threads log at once while proxy.log rotates many times: every line is in exactly one generation, in
    each thread's order."""
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", MAX)
    p = _proxy(tmp_path)
    w = Win(monkeypatch, p, fails={"rename": 0, "retried": 0, "copy": None}[mode])
    if mode == "retried":   # every rename refused 3 times, not only the first one
        n = {"k": 0}

        def again(src, dst):
            if os.path.basename(src) == "proxy.log" and not (w.p.log_fh and not w.p.log_fh.closed):
                n["k"] += 1
                if n["k"] % 4:
                    w.tries.append(("proxy.log", "proxy.log.1", threading.current_thread()))
                    raise PermissionError(13, REFUSED)
            return w(src, dst)
        monkeypatch.setattr(ipc, "_log_replace", again)
    per, threads, wrote = 400, [], {}

    def fill(tag):
        """#3112: at least `per` lines, and on until 5 rotations are done. How many rotations `per` lines alone
        give depends on when the background rotation runs (each one ends before the next can start), so under
        load it was 4: never a count of the scheduler's, nor a time window."""
        i = 0
        while (i < per or len(w.archive) < 5) and i < 100 * per:
            p.event("t", tag=tag, i=i, pad="." * 60)
            i += 1
        wrote[tag] = i
    for t in range(4):
        threads.append(threading.Thread(daemon=True, target=fill, args=(f"t{t}",)))
    for th in threads:
        th.start()
    for th in threads:
        th.join(60)
        assert not th.is_alive()
    rows = _lines(p, w)
    assert len(w.archive) >= 5 and w.own_open == 0
    assert len(rows) == sum(wrote.values()) and min(wrote.values()) >= per
    for t in range(4):
        assert [r["i"] for r in rows if r["tag"] == f"t{t}"] == list(range(wrote[f"t{t}"]))
    assert _no_tmp(tmp_path)
