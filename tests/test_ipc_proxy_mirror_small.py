"""One small process for every peer: on Windows (no fork) a mirror gets the proxy's compiled code, not its file."""
import ctypes, glob, json, os, runpy, sys, threading, time, types
from ctypes import wintypes as w
import pytest

from cli import ipc_proxy as ipc

PROXY = ipc.__file__


def _private_mb(handle):
    class C(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("faults", w.DWORD)] + [(n, ctypes.c_size_t) for n in "abcdefghi"]
    c = C(); c.cb = ctypes.sizeof(c)
    f = ctypes.WinDLL("kernel32").K32GetProcessMemoryInfo; f.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD]
    assert f(int(handle), ctypes.byref(c), c.cb)
    return c.i / 1048576


@pytest.mark.skipif(os.name != "nt", reason="Windows has no fork: one process per peer")
def test_a_mirror_is_small_and_still_takes_a_message(monkeypatch, tmp_path):
    monkeypatch.setattr(ipc, "MIRROR_CODE", [compile(open(PROXY, "rb").read(), PROXY, "exec")])
    s = tmp_path / "s"; s.mkdir(); ev, got = [], []
    own = types.SimpleNamespace(sessions=str(s), sockdir=str(tmp_path / "k"), mirror_fails={}, lock=threading.Lock(), mirrors={},
                                event=lambda kind, **kw: ev.append((kind, kw)), _mirror_backoff=lambda n, why: ev.append(("backoff", why)),
                                retry_sync_at=lambda d: None, _mirror_reader=lambda name, m: got.append(m["proc"].rfile.readline()))
    m = ipc.Proxy._ensure_mirror_win(own, "bob", aid="A")
    assert m is not None, ev
    p = m["proc"].p
    try:
        mb = _private_mb(p._handle)
        tok = json.loads(open(glob.glob(str(s / f"{m['pid']}.*.key"))[0], encoding="utf-8").read())["peerToken"]
        with open(m["sock"], "r+b", buffering=0) as c:
            c.write((json.dumps({"type": "auth", "token": tok}) + '\n{"hi": 1}\n').encode())
        end = time.monotonic() + 5
        while not got and time.monotonic() < end:
            time.sleep(0.02)
        assert json.loads(got[0]) == {"peer_pid": os.getpid(), "data": '{"hi": 1}'}
    finally:
        m["proc"].stop(); p.wait(10)
    assert p.returncode == 0 and not list(s.glob(f"{m['pid']}.*"))
    assert mb < 40, f"one mirror holds {mb:.0f} MB; there is one for every peer"


def test_the_started_file_keeps_its_code_for_the_mirrors(monkeypatch):
    """Without it every mirror would start the big file again, and nobody would notice."""
    monkeypatch.setattr(sys, "argv", [PROXY, "no-such-command"])
    seen = {}
    real = sys.exit

    def leave(code=0):
        seen.update(sys._getframe(1).f_globals)
        real(code)
    monkeypatch.setattr(sys, "exit", leave)
    try:
        seen.update(runpy.run_path(PROXY, run_name="__main__"))
    except SystemExit:
        pass
    assert len(seen["MIRROR_CODE"]) == 1 and seen["MIRROR_CODE"][0].co_name == "<module>"
