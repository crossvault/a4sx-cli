"""The isolation guard and the notice socket's name in cc-socks. Every start needs room for a mirror's <pid>.sock. The
notice socket's own name, <pid>-<8 hex>.sock (_bind_note_sock), is 9 bytes longer: where it doesn't fit, the socket gets
the short name. A guard that asked for the long one (#2509) refused cells that had always run: an attached cell's folder
lies below the home folder, so on macOS every user name of 18 to 26 characters was too long, on Linux 23 to 31."""
from __future__ import annotations

import os
import pathlib
import shutil
import socket
import tempfile

import pytest
from tests._builders import load_python_module
from tests._ipc_proxy_threads import stop_proxy_threads

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli/ipc_proxy.py", "ipc_proxy_guard_longest_sock_2509", cache=False)
amdx = load_python_module(ROOT / "cli/amdx.py", "amdx_guard_longest_sock_2509", cache=False)
AID = "I" + "a" * 20
SHORT = "4194304.sock"            # a mirror's name at its longest (a pid is at most 4194304)
LONG = "4194304-ffffffff.sock"    # the notice socket's
MAC = os.uname().sysname == "Darwin" if hasattr(os, "uname") else False

pytestmark = pytest.mark.skipif(os.name == "nt", reason="Windows binds no unix socket in cc-socks (named pipes)")


@pytest.fixture
def base(monkeypatch, tmp_path):
    for k in ("CLAUDE_CONFIG_DIR", "XDG_RUNTIME_DIR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    d = os.path.realpath(tempfile.mkdtemp(prefix="g", dir="/tmp"))   # short: the lengths are set below
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


def _marked(base, rt):
    """cfg, rt and state as the guard wants them."""
    for p in (base / "cfg", rt, base / "state"):
        p.mkdir(parents=True)
    (base / "cfg" / ipc.OVERLAY_MARKER).write_text(AID)
    (rt / ipc.HRUN_MARKER).write_text("")
    return str(base / "cfg"), str(rt), str(base / "state")


def _with_room_for(base, sock_len):
    """rt so long that rt/cc-socks/<a name of sock_len bytes> is exactly sock_path_max() bytes."""
    n = ipc.sock_path_max() - len(str(base)) - len("//cc-socks/") - sock_len   # base/<n>/cc-socks/<name>
    assert n > 0
    rt = base / ("r" * n)
    assert len(os.path.join(str(rt), "cc-socks", "x" * sock_len)) == ipc.sock_path_max()
    return rt


def _note_sock(rt):
    """The notice socket a proxy makes in rt; it must answer. Its thread is ended again."""
    p = object.__new__(ipc.Proxy)
    p.sockdir, p.note_sock, p.note_ino = os.path.join(rt, "cc-socks"), None, None
    os.makedirs(p.sockdir, mode=0o700)
    p._bind_note_sock()
    assert p.note_sock and len(os.fsencode(p.note_sock)) <= ipc.sock_path_max()
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(5)
        c.connect(p.note_sock)
    name = os.path.basename(p.note_sock)
    assert stop_proxy_threads(p) == []
    return name


def test_room_for_a_mirrors_name_is_enough_and_the_notice_socket_gets_the_short_one(base):
    cfg, rt, state = _marked(base, _with_room_for(base, len(SHORT)))
    assert ipc.guard_isolation(cfg, rt, state, AID) == (cfg, rt)
    assert _note_sock(rt) == f"{os.getpid()}.sock"


def test_one_byte_less_is_refused(base, capsys):
    cfg, rt, state = _marked(base, _with_room_for(base, len(SHORT) - 1))
    with pytest.raises(SystemExit) as e:
        ipc.guard_isolation(cfg, rt, state, AID)
    assert e.value.code == ipc.EXIT_GUARD
    assert "is longer than" in capsys.readouterr().err


def test_with_room_the_notice_socket_keeps_its_own_name(base):
    cfg, rt, state = _marked(base, _with_room_for(base, len(LONG)))
    assert ipc.guard_isolation(cfg, rt, state, AID) == (cfg, rt)
    assert _note_sock(rt).startswith(f"{os.getpid()}-")


@pytest.mark.parametrize("name", range(17, 33))
@pytest.mark.parametrize("kind", ["attach", "deploy"])
def test_a_cell_that_may_be_added_also_starts_whatever_the_user_names_length(base, capsys, kind, name):
    """amdx checks the length before a cell is added, the guard at every start: the two must agree."""
    home = str(base) + "/"
    home += "h" * (len("/Users/" if MAC else "/home/") + name - len(home))
    d = pathlib.Path(home) / ".local/state/a4sx" / ("attach/p/" + "0" * 16 if kind == "attach" else "deploy/work-cell")
    cfg, rt, state = _marked(base, d / "run")
    fits = len(str(d)) + len("/run/cc-socks/" + SHORT) <= ipc.sock_path_max()
    assert (amdx._proxy_dir_too_long(str(d)) is None) == fits
    if kind == "attach":
        assert fits == (name <= (26 if MAC else 31))
    if fits:
        assert ipc.guard_isolation(cfg, rt, state, AID) == (cfg, rt)
        _note_sock(rt)
    else:
        with pytest.raises(SystemExit):
            ipc.guard_isolation(cfg, rt, state, AID)
        assert "is longer than" in capsys.readouterr().err
