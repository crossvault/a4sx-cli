"""Windows: the functions of a loaded library are shared by all threads. A look that gave them a pointer to a class of
its own made the look of another thread fail (ArgumentError, which nobody expects), and every look left memory behind."""
import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cli"))
import amdx  # noqa: E402
import ipc_proxy as ipc  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows only")


def _file_info():
    import msvcrt
    with open(__file__, "rb") as fh:
        return amdx._pf_win_handle_info(msvcrt.get_osfhandle(fh.fileno()))[1]


LOOKS = {
    "ipc.pf_win_ppid": (lambda: ipc.pf_win_ppid(os.getpid()), os.getppid),
    "amdx.pf_win_ppid": (lambda: amdx.pf_win_ppid(os.getpid()), os.getppid),
    "amdx._pf_win_proc_names": (lambda: amdx._pf_win_proc_names()[os.getpid()][0], os.getppid),
    "amdx._pf_win_handle_info": (_file_info, lambda: os.stat(__file__).st_nlink),
}


@pytest.mark.parametrize("name", LOOKS)
def test_eight_threads_look_at_once(name):
    look, want = LOOKS[name]
    want, wrong, gate = want(), [], threading.Barrier(8)

    def run():
        gate.wait()
        for _ in range(40):
            try:
                got = look()
                if got != want:
                    wrong.append(got)
            except Exception as e:  # noqa: BLE001 - any failure of a look counts
                wrong.append(type(e).__name__)
    threads = [threading.Thread(target=run) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not wrong, f"{len(wrong)} of 320 looks failed: {sorted(set(map(str, wrong)))}"


@pytest.mark.parametrize("name", LOOKS)
def test_a_look_leaves_no_type_behind(name):
    import ctypes
    import gc
    look, _ = LOOKS[name]
    kinds = getattr(ctypes, "_pointer_type_cache", None)
    if kinds is None:
        pytest.skip("this Python keeps pointer types elsewhere")
    look()
    gc.collect()
    before = len(kinds)
    for _ in range(20):
        look()
    gc.collect()
    assert len(kinds) == before
