"""proxy.log can't be written: an error of Windows or the disk, or a full disk. It never gets out of event(), which ended a
cell's whole mesh mode on 1 January 2027, and the log goes on by itself as soon as it can be written again."""
import errno
import io
import json
import os
import pathlib
import threading

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_log_unwritable_t", cache=False)


class Raw(io.FileIO):
    """The file itself, with `fails` more writes refused (None: every one), after `part` bytes of the first."""

    def __init__(self, fd, fails, part=0):
        super().__init__(fd, "a")
        self.fails, self.part, self.refused = fails, part, 0

    def write(self, b):
        if self.part:
            n, self.part = super().write(bytes(b)[:self.part]), 0
            return n
        if self.fails is None or self.refused < self.fails:
            self.refused += 1
            raise OSError(errno.EINVAL, "Invalid argument")
        return super().write(b)


@pytest.fixture
def p(tmp_path, monkeypatch):
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.state, p.id = str(tmp_path), "p-AAAAAAAAAA"
    p.log_lock, p.log_fh, p.log_size, p.log_rotate_at, p.log_rotor = threading.Lock(), None, 0, 0.0, None
    p.now = 1000.0
    monkeypatch.setattr(ipc, "_log_clock", lambda: p.now)
    yield p
    if p.log_fh is not None:
        try:
            p.log_fh.close()
        except (OSError, ValueError):
            pass


def refuse(p, fails, part=0):
    """The open proxy.log refuses writes from now on."""
    path = os.path.join(p.state, "proxy.log")
    p.log_fh.close()
    raw = Raw(os.open(path, os.O_WRONLY | os.O_APPEND), fails, part)
    p.log_fh = raw
    return raw


def kinds(p):
    with open(os.path.join(p.state, "proxy.log"), encoding="utf-8") as f:
        return [json.loads(ln)["ev"] for ln in f if ln.strip()]


@pytest.mark.parametrize("fails", [1, 2, None])
def test_a_handle_that_refuses_writes_costs_no_line(p, fails):
    p.event("one")
    raw = refuse(p, fails)
    p.event("two")
    p.event("three")
    assert raw.refused and kinds(p) == ["one", "two", "three"]


def test_half_a_line_never_swallows_the_next_one(p):
    p.event("one")
    refuse(p, None, part=10)
    p.event("two")
    with open(os.path.join(p.state, "proxy.log"), encoding="utf-8") as f:
        lines = f.read().split("\n")
    assert len(lines[1]) == 10 and [json.loads(x)["ev"] for x in (lines[0], lines[2])] == ["one", "two"]


def test_a_closed_file_is_opened_again(p):
    p.event("one")
    p.log_fh.close()
    p.event("two")
    assert kinds(p) == ["one", "two"]


def fails_to_open(p, path_or_error):
    real, calls = p._open_log, []

    def open_log():
        calls.append(p.now)
        if isinstance(path_or_error, OSError):
            raise path_or_error
        p.log_fh, p.log_size = open(path_or_error, "ab", buffering=0), 0
    p._open_log = open_log
    return real, calls


@pytest.mark.parametrize("how", ["full", "refused"])
def test_a_log_that_always_fails_is_tried_every_few_seconds_and_goes_on_by_itself(p, how):
    """`full`: a real full disk (/dev/full)."""
    if how == "full" and not os.path.exists("/dev/full"):
        pytest.skip("no /dev/full on this system")
    real, calls = fails_to_open(p, "/dev/full" if how == "full" else PermissionError(13, "Access is denied"))
    p.event("lost")
    p.event("lost")          # one failure alone costs no time: tried again at once
    tried = len(calls)
    for _ in range(50):
        p.event("lost")
    assert len(calls) == tried and p.log_fh is None, "not at every event"
    p.now += ipc.PROXY_LOG_REOPEN_S + 0.1
    p.event("lost")
    assert len(calls) > tried
    p._open_log = real       # there is room again
    p.event("still waiting")
    p.now += ipc.PROXY_LOG_REOPEN_S + 0.1
    p.event("back")
    p.event("and on")
    assert kinds(p) == ["back", "and on"] and p.log_bad == 0


def test_a_rotation_that_fails_everywhere_never_gets_out(p, monkeypatch):
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", 200)

    def refused(src, dst):
        raise PermissionError(13, "in use")

    def no_thread(self):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(ipc, "_log_replace", refused)
    monkeypatch.setattr(ipc.threading.Thread, "start", no_thread)
    for i in range(8):
        p.event(f"e{i}", text="x" * 60)
    assert kinds(p) == [f"e{i}" for i in range(8)] and p.log_rotor is None


def test_an_open_that_stops_half_way_leaves_no_handle(p, monkeypatch):
    opened, real = [], ipc.os.open

    def chmod(fd, mode):
        opened.append(fd)
        raise OSError(errno.EIO, "Input/output error")
    monkeypatch.setattr(ipc, "pf_fchmod", chmod)
    p.event("lost")
    assert opened and p.log_fh is None
    for fd in set(opened):
        with pytest.raises(OSError):
            os.fstat(fd)
    assert ipc.os.open is real


def test_mesh_mode_goes_on_when_the_log_cannot_be_written(p):
    """What happened: a mesh thread wrote an event, the write failed, and the guard around the thread ended mesh mode."""
    m = ipc.MeshMode.__new__(ipc.MeshMode)
    m.host, m.stopped, ended = p, False, []
    m.fail_mode = ended.append
    p.event("one")
    refuse(p, None)
    m._guarded(lambda: m.event("mesh_up"))()
    assert ended == [] and kinds(p) == ["one", "mesh_up"]
