"""A second program that has a file open on Windows, for the live tests."""
import contextlib
import subprocess
import sys

HOLD = """
import ctypes, msvcrt, os, sys
from ctypes import wintypes as w
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
how, path = sys.argv[1:]
if how == "bytes":
    fd = os.open(path, os.O_RDWR | os.O_BINARY)
    msvcrt.locking(fd, msvcrt.LK_NBLCK, max(1, os.path.getsize(path)))
else:   # no sharing; or: deleted while a handle that shares everything is still open
    share, flags = {"alone": 0, "kept": 1, "replaceable": 4}.get(how, 7), 0x80
    h = k.CreateFileW(path, 0x80000000 | (0x10000 if how == "deleted" else 0), share, None, 3, flags, None)
    assert h != ctypes.c_void_p(-1).value
    if how == "deleted":
        info = ctypes.c_int(1)   # FileDispositionInfo, not the POSIX kind: the name stays until the last handle closes
        k.SetFileInformationByHandle.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
        assert k.SetFileInformationByHandle(h, 4, ctypes.byref(info), 4)
print("HELD", flush=True)
sys.stdin.readline()
"""


@contextlib.contextmanager
def held(path, how):
    """`path` is held by another process: "alone" (it shares nothing), "kept" (others may read it, but not
    replace or remove it), "replaceable" (nobody may read it, but its
    name can be given to another file), "bytes" (its bytes are locked) or "deleted" (about to be deleted: gone after
    this)."""
    p = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), "-c", HOLD, how, str(path)],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "HELD"
        yield
    finally:
        p.stdin.close()
        p.wait(timeout=20)
        p.stdout.close()


@contextlib.contextmanager
def unreadable(path, how="alone"):
    """`path` can't be read: held (`how`) by another process on Windows, else without permissions (not as root)."""
    import os
    import pytest
    if sys.platform == "win32":
        with held(path, how):
            yield "another program has the file open or locked"
        return
    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    os.chmod(path, 0)
    try:
        yield "wrong permissions"
    finally:
        os.chmod(path, 0o600)
