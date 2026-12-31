"""`update` and a start never delete a build that a running process still uses, and delete it once none does
(_bin_unused). Linux: real processes, each in a folder of its own, whose program is a copy of this Python named a4sx.
macOS: the same decisions with the process list stood in for."""
from __future__ import annotations

import errno
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time
import types

import pytest

from tests._builders import load_python_module
from tests._netguard import guarded_env
from tests.test_cli_binary_frozen import _tgz

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_keeps_used_builds", cache=False)
linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc, real processes")

B = ["0.59.19%d-%s" % (i, str(i) * 8) for i in range(6)]
ENV = {"PATH": "/usr/bin:/bin", "PYTHONHOME": sys.base_prefix, "LD_LIBRARY_PATH": os.path.join(sys.base_prefix, "lib")}
CELL = """
import ctypes, mmap, sys
keep = []
for p in sys.argv[2:]:
    with open(p, "rb") as f:
        keep.append(mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ))
if sys.argv[1] == "hidden":
    assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0
print("up", flush=True)
sys.stdin.read()
"""


@pytest.fixture
def no_other_a4sx(monkeypatch):
    monkeypatch.setattr(amdx, "_bin_pids", lambda: [1, os.getpid()])


def _program(path):
    """A real program at `path`: this Python."""
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(os.path.realpath(sys.executable if not getattr(sys, "frozen", False) else sys._base_executable), path)
    path.chmod(0o755)


def _build(app, build):
    _program(app / build / "a4sx")
    lib = app / build / f"_a4sx-{build}" / "lib.so"
    lib.parent.mkdir()
    lib.write_bytes(b"lib" * 100)
    return app / build


def _until_free(exe):
    """The kernel lets go of a program a moment after its process has ended."""
    end = time.monotonic() + 20
    while amdx._bin_exe_busy(exe) and time.monotonic() < end:
        time.sleep(0.01)


@pytest.fixture
def procs(monkeypatch):
    """start(exe, *files, hidden=…) runs a cell from `exe`. The look sees only these, this process and process 1, so
    what else runs on this computer changes nothing (the look itself stays the real one)."""
    ours = {}
    real = amdx._bin_pids

    def start(exe, *files, hidden=False, code=CELL):
        p = subprocess.Popen([str(exe), "-c", code, "hidden" if hidden else "open", *map(str, files)],
                             env=guarded_env(ENV), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert p.stdout.readline() == b"up\n"
        ours[p.pid] = p
        if hidden:
            with pytest.raises(PermissionError):
                os.readlink(f"/proc/{p.pid}/exe")
        return p

    def end(p):
        p.stdin.close()
        assert p.wait(20) == 0
        p.stdout.close()
        _until_free(p.args[0])
        del ours[p.pid]
    monkeypatch.setattr(amdx, "_bin_pids", lambda: [n for n in real() if n in ours or n in (1, os.getpid())])
    monkeypatch.setattr(amdx, "BIN_LOOK_S", 30.0)   # a busy test computer; the limit has its own test
    yield types.SimpleNamespace(start=start, end=end)
    for p in list(ours.values()):
        p.kill()
        p.wait()


@pytest.fixture
def app(tmp_path, monkeypatch):
    """The installed layout with the real program B[0]; the update runs from whatever `current` names."""
    a = tmp_path / "app"
    _build(a, B[0])
    (a / "current").symlink_to(B[0])
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    return a


def _update(app, monkeypatch, build):
    monkeypatch.setattr(sys, "executable", os.path.realpath(app / "current" / "a4sx"))
    amdx._bin_swap_tar(amdx._self_path(), _tgz(build))
    assert os.readlink(app / "current") == build


def _age(p, s=7200):
    os.utime(p, (time.time() - s,) * 2)


def _names(d):
    return sorted(os.listdir(d))


@linux
@pytest.mark.parametrize("hidden", [False, True])
def test_a_build_a_cell_runs_from_outlives_every_update_and_goes_after_it(app, monkeypatch, procs, capfd, hidden):
    cell = procs.start(app / B[0] / "a4sx", hidden=hidden)
    for b in B[1:4]:
        _update(app, monkeypatch, b)
        assert (app / B[0] / f"_a4sx-{B[0]}" / "lib.so").is_file()
    if not hidden:   # the builds nobody uses went all the same
        assert _names(app) == sorted([B[0], B[2], B[3], "current"])
    procs.end(cell)
    _update(app, monkeypatch, B[4])
    assert _names(app) == sorted([B[3], B[4], "current"])
    assert capfd.readouterr() == ("", "")


@linux
def test_a_build_set_aside_while_a_cell_runs_from_it(app, monkeypatch, procs):
    """The same build installed again: the cell's folder is now .old.<build>.<hex>, and an hour changes nothing."""
    cell = procs.start(app / B[0] / "a4sx")
    _update(app, monkeypatch, B[0])
    old = next(n for n in _names(app) if n.startswith(".old."))
    _age(app / old)
    _update(app, monkeypatch, B[1])
    assert (app / old / "a4sx").is_file()
    procs.end(cell)
    _update(app, monkeypatch, B[2])
    assert _names(app) == sorted([B[1], B[2], "current"])


@pytest.fixture
def by_hand(tmp_path, monkeypatch):
    """A folder unpacked by hand: the program, and the contents folders of B[0] (oldest) to B[3] (this start's)."""
    d = tmp_path / "hand"
    _program(d / "a4sx")
    for i, b in enumerate(B[:4]):
        (d / f"_a4sx-{b}").mkdir()
        (d / f"_a4sx-{b}" / "lib.so").write_bytes(b"lib" * 100)
        _age(d / f"_a4sx-{b}", 9000 - 100 * i)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(d / "a4sx"))
    monkeypatch.setattr(amdx, "BIN_LEFTOVER_AGE_S", -1)   # these folders are new, an hour's wait has its own test
    monkeypatch.setattr(sys, "_MEIPASS", str(d / f"_a4sx-{B[3]}"), raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    return d


@linux
def test_a_start_leaves_folders_that_are_not_its_own(by_hand, procs):
    """The program may lie in a folder of the person's: only names an update gives its folders are touched."""
    theirs = [".old.photos", ".old.1.2.3", "_a4sx-notes", f".old.{B[0]}.backup", f"{B[0]}"]
    own = [f".old.{B[0]}.12345678", f".old._a4sx-{B[0]}.0a1b2c3d", f".old.{B[0]}.4711"]   # the last: install.sh's
    for n in theirs + own:
        (by_hand / n).mkdir()
        _age(by_hand / n, 10**6)
    amdx._bin_cleanup()
    assert _names(by_hand) == sorted(["a4sx", f"_a4sx-{B[2]}", f"_a4sx-{B[3]}", *theirs])


def _contents(d):
    return [n for n in _names(d) if "_a4sx-" in n]


@linux
def test_a_start_keeps_the_contents_a_replaced_program_still_uses(by_hand, procs):
    """The program itself is replaced (its process shows "a4sx (deleted)"): the files it has open name the folder."""
    os.rename(by_hand / f"_a4sx-{B[1]}", by_hand / f".old._a4sx-{B[1]}.12345678")
    _age(by_hand / f".old._a4sx-{B[1]}.12345678")
    cells = [procs.start(by_hand / "a4sx", by_hand / n / "lib.so")
             for n in (f"_a4sx-{B[0]}", f".old._a4sx-{B[1]}.12345678")]
    os.unlink(by_hand / "a4sx")
    _program(by_hand / "a4sx")
    amdx._bin_cleanup()
    assert _contents(by_hand) == sorted([f".old._a4sx-{B[1]}.12345678"] + [f"_a4sx-{B[i]}" for i in (0, 2, 3)])
    for c in cells:
        procs.end(c)
    amdx._bin_cleanup()
    assert _contents(by_hand) == [f"_a4sx-{B[2]}", f"_a4sx-{B[3]}"]


@linux
def test_a_file_known_only_by_its_number(tmp_path, procs):
    """A process in a container names another path for the same file."""
    (tmp_path / "old").mkdir()
    (tmp_path / "old" / "lib.so").write_bytes(b"x" * 100)
    (tmp_path / "seen").mkdir()
    os.link(tmp_path / "old" / "lib.so", tmp_path / "seen" / "lib.so")
    _program(tmp_path / "bin" / "a4sx")
    cell = procs.start(tmp_path / "bin" / "a4sx", tmp_path / "seen" / "lib.so")
    assert amdx._bin_unused([str(tmp_path / "old")]) == []
    procs.end(cell)
    assert amdx._bin_unused([str(tmp_path / "old")]) == [str(tmp_path / "old")]


@linux
def test_a_cell_that_went_on_in_a_newer_build_under_its_own_process_id(tmp_path, procs):
    """A cell that updates itself runs the new build with exec: same process id, same start time. So a folder made
    after a protected cell started may well be the one it uses."""
    exe, new = tmp_path / "a4sx", tmp_path / f"_a4sx-{B[1]}"
    _program(exe)
    go_on = "import os, sys\nprint('up', flush=True)\nsys.stdin.readline()\nos.execv(sys.argv[2], sys.argv[2:])"
    cell = procs.start(exe, exe, "-c", CELL, "hidden", new / "lib.so", code=go_on)
    new.mkdir()
    (new / "lib.so").write_bytes(b"lib" * 100)
    cell.stdin.write(b"\n")
    cell.stdin.flush()
    assert cell.stdout.readline() == b"up\n"
    with pytest.raises(PermissionError):
        os.readlink(f"/proc/{cell.pid}/exe")
    assert amdx._bin_unused([str(new)]) == []
    procs.end(cell)
    assert amdx._bin_unused([str(new)]) == [str(new)]


@linux
def test_a_program_nobody_runs_goes_though_a_protected_cell_started_later(tmp_path):
    """Every mesh cell is protected, so without this an old build would stay as long as any cell runs. It counts only
    where the updater's own program shows as busy (some kernels don't say)."""
    for b in B[:3]:
        _build(tmp_path, b)
    code = (f"import sys; sys.path.insert(0, {str(ROOT / 'cli')!r}); import os, amdx\n"
            "real, pids = amdx._bin_pids, {1, os.getpid(), int(sys.argv[1])}\n"
            "amdx._bin_pids = lambda: [n for n in real() if n in pids]\n"
            "amdx.BIN_LOOK_S = 30.0\n"
            "if sys.argv[2] == 'mute':\n"
            "    busy = amdx._bin_exe_busy\n"
            "    amdx._bin_exe_busy = lambda p: False if busy(p) else busy(p)\n"
            "print([os.path.basename(p) for p in amdx._bin_unused(sys.argv[3:])])")
    cell = subprocess.Popen([str(tmp_path / B[1] / "a4sx"), "-c", CELL, "hidden"], env=guarded_env(ENV),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert cell.stdout.readline() == b"up\n"
        for how, want in (("asis", [B[0]]), ("mute", [])):
            r = subprocess.run([str(tmp_path / B[2] / "a4sx"), "-c", code, str(cell.pid), how,
                                str(tmp_path / B[0]), str(tmp_path / B[1])], env=guarded_env(ENV),
                               capture_output=True, text=True)
            assert (r.stdout.strip(), r.stderr) == (repr(want), ""), how
    finally:
        cell.kill()
        cell.communicate()


@linux
def test_a_program_that_cannot_be_opened_stays_while_a_protected_cell_runs(tmp_path, monkeypatch, procs):
    _program(tmp_path / "old" / "a4sx")
    _program(tmp_path / "bin" / "a4sx")
    busy, stat, me = amdx._bin_exe_busy, os.stat, "/proc/self/exe"   # this process as an updater on the same disk
    monkeypatch.setattr(amdx, "_bin_exe_busy", lambda p: True if p == os.readlink(me) else busy(p))
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: stat(tmp_path if p == me else p, *a, **k))
    procs.start(tmp_path / "bin" / "a4sx", hidden=True)
    old = str(tmp_path / "old")
    assert amdx._bin_unused([old]) == [old]
    (tmp_path / "old" / "a4sx").chmod(0o555)
    assert amdx._bin_unused([old]) == []


@linux
@pytest.mark.parametrize("pids", [lambda: [], lambda: [1], lambda: [os.getpid()]])
def test_an_incomplete_process_list_deletes_nothing(tmp_path, monkeypatch, pids):
    monkeypatch.setattr(amdx, "_bin_pids", pids)
    assert amdx._bin_unused([str(tmp_path)]) == []


def _raise(e):
    raise e


@pytest.mark.parametrize("error", [PermissionError(13, "no"), OSError(5, "I/O error"), ValueError("x"), MemoryError()])
def test_a_look_that_fails_deletes_nothing_and_says_nothing(tmp_path, monkeypatch, capfd, error):
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(amdx, "_bin_pids", lambda: _raise(error))
    assert amdx._bin_unused([str(tmp_path)]) == [] and capfd.readouterr() == ("", "")


@linux
@pytest.mark.parametrize("name,error", [("exe", OSError(5, "I/O error")), ("comm", PermissionError(13, "hidepid=1")),
                                        ("cmdline", PermissionError(13, "hidepid=1"))])
def test_one_process_that_cannot_be_read_right_deletes_nothing(tmp_path, monkeypatch, procs, name, error):
    _program(tmp_path / "bin" / "other")
    (tmp_path / "old").mkdir()
    cell = procs.start(tmp_path / "bin" / "other", hidden=name != "exe")
    assert amdx._bin_unused([str(tmp_path / "old")]) == [str(tmp_path / "old")]
    link, op = os.readlink, open
    bad = f"/proc/{cell.pid}/{name}"
    monkeypatch.setattr(os, "readlink", lambda p, *a, **k: _raise(error) if str(p) == bad else link(p, *a, **k))
    monkeypatch.setattr(amdx, "open", lambda p, *a, **k: _raise(error) if str(p) == bad else op(p, *a, **k),
                        raising=False)
    assert amdx._bin_unused([str(tmp_path / "old")]) == []


def test_a_look_that_hangs_ends_in_time_and_deletes_nothing(tmp_path, monkeypatch, capfd):
    free = threading.Event()
    monkeypatch.setattr(amdx, "BIN_LOOK_S", 0.2)
    for n in ("_bin_unused_linux", "_bin_unused_mac"):
        monkeypatch.setattr(amdx, n, lambda paths, names, end: free.wait(60) and paths)
    monkeypatch.setattr(sys, "platform", "linux")
    t = time.monotonic()
    try:
        assert amdx._bin_unused([str(tmp_path)]) == [] and time.monotonic() - t < 20
    finally:
        free.set()
    assert capfd.readouterr() == ("", "")


@linux
def test_a_look_over_its_time_deletes_nothing(tmp_path, monkeypatch, no_other_a4sx):
    monkeypatch.setattr(amdx, "_bin_holds", lambda *a: False)   # it has the same limit: here only the list's own
    assert amdx._bin_unused_linux([str(tmp_path)], ("a4sx",), time.monotonic() + 60) == [str(tmp_path)]
    assert amdx._bin_unused_linux([str(tmp_path)], ("a4sx",), time.monotonic() - 1) == []


# ---- macOS, the process list stood in for ------------------------------------------------------------------------
@pytest.fixture
def mac(monkeypatch):
    """mac(rows, rc=…): `ps` answers with rows {pid: (what ps calls it, the program's path or an OSError)}."""
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)

    def put(rows, rc=0, me=True):
        rows = rows | ({os.getpid(): ("a4sx", "/nowhere/a4sx")} if me else {})
        out = "".join(f"{pid:5d} {comm}\n" for pid, (comm, _e) in rows.items()).encode()
        monkeypatch.setattr(subprocess, "run", lambda argv, **k: types.SimpleNamespace(returncode=rc, stdout=out))
        monkeypatch.setattr(amdx, "pf_mac_exe", lambda pid: _raise(rows[pid][1]) if isinstance(rows[pid][1], OSError)
                            else rows[pid][1])
    return put


def test_mac_installed_layout(tmp_path, mac):
    old = [str(tmp_path / b) for b in B[:2]]
    for p in old:
        os.mkdir(p)
    mac({71: ("a4sx", old[0] + "/a4sx"), 72: ("/sbin/launchd", OSError(errno.EPERM, "no")),
         73: ("a4sx", OSError(errno.ESRCH, "gone"))})
    assert amdx._bin_unused(old) == [old[1]]
    mac({72: ("/sbin/launchd", "/sbin/launchd")})
    assert amdx._bin_unused(old) == old
    for broken in (dict(rows={}, rc=1), dict(rows={}, me=False),
                   dict(rows={71: ("/x/a4sx", OSError(errno.EPERM, "no"))}),
                   dict(rows={71: ("a4sx", OSError(errno.ENOENT, "deleted"))})):
        mac(**broken)
        assert amdx._bin_unused(old) == [], broken


def test_mac_unpacked_by_hand_keeps_all_while_another_a4sx_runs_there(by_hand, mac):
    mac({71: ("a4sx", os.path.realpath(by_hand / "a4sx"))})
    amdx._bin_cleanup()
    assert len(_contents(by_hand)) == 4
    mac({71: ("a4sx", "/elsewhere/a4sx")})
    amdx._bin_cleanup()
    assert _contents(by_hand) == [f"_a4sx-{B[2]}", f"_a4sx-{B[3]}"]


@pytest.mark.skipif(os.name == "nt", reason="the Mac's own way, needs os.getuid")
def test_mac_runtime_versions_in_use_stay(tmp_path, mac):
    for v in ("3.12.1+20250101", "3.12.2+20250101", "3.12.3+20250101"):
        (tmp_path / v).mkdir()
    a, b, c = _names(tmp_path)
    mac({71: ("python3", f"{os.path.realpath(tmp_path)}/{a}/bin/python3")})
    assert amdx._runtime_prune(str(tmp_path), {c}) == [str(tmp_path / b)]
    assert _names(tmp_path) == [a, c]
