"""0.59.188: the attached cell's ipc-proxy in the Claude desktop app's restricted tool shell (Windows 11, field report).

There os.stat, os.lstat and os.unlink of an a4sx AF_UNIX socket file fail with ERROR_CANT_ACCESS_FILE (winerror
1920) while bind, listen and connect work. Simulated here on the Windows code path (pf_win stubbed True, POSIX sockets
standing in for Windows' AF_UNIX), with those calls raising OSError(winerror=1920) for the registry's socket files:

- the proxy binds and runs: its socket's inode is unknown (listen_ino None), the registry entry is published anyway;
- a leftover of its own it can't stat is removed when nobody listens; one it can't remove either doesn't block the
  start: a fallback `<proxy_id>.<8 hex>.sock` is bound, the registry entry names it and peers accept it; the next
  start in an ordinary terminal removes the dead fallback (and the leftover);
- a live listener still refuses ("a live process already listens"), with or without a stat that fails;
- shutdown cleanup and a start that fails after bind never crash, and remove what they can;
- POSIX: winerror 1920 is not special there (it still raises);
- `cell attach --as NAME` from the person's own terminal (no Claude Code above) for a bound cell restarts only its proxy
  and answers `attached`; the binding is unchanged.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import socket
import tempfile
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_cca_rs", cache=False)

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="POSIX sockets stand in for Windows' AF_UNIX")


@pytest.fixture
def tmp_path():
    """A short base dir instead of pytest's: the fallback socket `<dir>/r/isl/p-AAAAAAAAAA.<8 hex>.sock` must stay under
    the AF_UNIX limit (SOCK_PATH_MAX 107), and pytest's own path grows with the run counter and the xdist worker id
    (`/tmp/pytest-of-root/pytest-58877/popen-gw31/test_…0` gave 108: bind_listener then rightly refused)."""
    d = tempfile.mkdtemp(prefix="cca-rs-", dir="/tmp")
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


def _blocked(path):
    e = OSError(22, "The file cannot be accessed by the system", path)
    e.winerror = 1920
    return e


class Restricted:
    """os.stat / os.lstat / os.unlink raise winerror 1920 for the existing .sock files under `root` (unlink only
    when `unlink` is set); everything else is the real call."""

    def __init__(self, monkeypatch, root, unlink=True):
        self.root, self.unlink_blocked = str(root), unlink
        real_stat, real_lstat, real_unlink = os.stat, os.lstat, os.unlink

        def hit(p):
            p = os.fspath(p) if not isinstance(p, int) else ""
            if not (isinstance(p, str) and p.startswith(self.root) and p.endswith(".sock")):
                return False
            try:   # a missing file is FileNotFoundError there too
                real_lstat(p)
                return True
            except FileNotFoundError:
                return False

        def stat(p, *a, **k):
            if hit(p):
                raise _blocked(p)
            return real_stat(p, *a, **k)

        def lstat(p, *a, **k):
            if hit(p):
                raise _blocked(p)
            return real_lstat(p, *a, **k)

        def unlink(p, *a, **k):
            if self.unlink_blocked and hit(p):
                raise _blocked(p)
            return real_unlink(p, *a, **k)
        monkeypatch.setattr(os, "stat", stat)
        monkeypatch.setattr(os, "lstat", lstat)
        monkeypatch.setattr(os, "unlink", unlink)


@pytest.fixture
def win(monkeypatch):
    """The Windows code path of ipc_proxy, with POSIX sockets and files underneath."""
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc, "pf_unix_socket", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
    monkeypatch.setattr(ipc, "pf_replace", os.replace)
    monkeypatch.setattr(ipc, "proc_start", lambda pid: "133500000000000000")


def _proxy(tmp_path, pid="p-AAAAAAAAAA"):
    """A stand-in proxy with the island registry, as Proxy.bind_listener / run use it."""
    regdir = tmp_path / "r" / "isl"
    regdir.mkdir(parents=True, exist_ok=True)
    os.chmod(regdir, 0o700)
    ev = []
    p = types.SimpleNamespace(id=pid, aid="I" + "A" * 43, agent="erin", island="isl", conf={}, listen_path=None,
                              listen_ino=None, pidfile_ino=None, event=lambda kind, **kw: ev.append((kind, kw)))
    p.reg = ipc.Registry(p, str(regdir), str(tmp_path / "r"))
    p.reg.ensure_dir = lambda: None   # secure_dirs' Windows DACL check isn't what this tests
    p.drop_listen_sock = lambda srv=None: ipc.Proxy.drop_listen_sock(p, srv)
    p.ev, p.dir = ev, regdir
    return p


def _bind(p):
    return ipc.Proxy.bind_listener(p)


def _talks(path):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        c.connect(path)
        return True
    except OSError:
        return False
    finally:
        c.close()


def _dead_sock(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(path))
    s.close()


# ---- (a) the proxy binds and runs where its own socket can't be stat'ed --------------------------------------------
def test_binds_and_runs_when_its_own_socket_cant_be_statted(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    Restricted(monkeypatch, p.dir)
    srv = _bind(p)
    try:
        assert p.listen_path == p.reg.sock_path == str(p.dir / "p-AAAAAAAAAA.sock")
        assert p.listen_ino is None and p.listen_unverified is True
        p.reg.publish(p.listen_ino)   # run(): the entry is published without an inode
        entry = json.loads((p.dir / "p-AAAAAAAAAA.json").read_text())
        assert entry["sock"] == p.listen_path and entry["sock_ino"] is None
        assert _talks(p.listen_path)   # it listens
    finally:
        srv.close()


def test_a_second_start_refuses_while_the_first_listens_even_unstattable(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    Restricted(monkeypatch, p.dir)
    srv = _bind(p)
    try:
        with pytest.raises(SystemExit):
            _bind(_proxy(tmp_path))
    finally:
        srv.close()


def test_a_live_listener_refuses_with_its_text(win, tmp_path, capsys):
    p = _proxy(tmp_path)
    live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    live.bind(p.reg.sock_path)
    live.listen(1)
    try:
        with pytest.raises(SystemExit) as ex:
            _bind(p)
        assert ex.value.code == ipc.EXIT_CONFIG
        assert f"a live process already listens on {p.reg.sock_path}" in capsys.readouterr().err
        assert _talks(p.reg.sock_path)   # left alone
    finally:
        live.close()


# ---- (b) a leftover it can't stat (or remove) never blocks the next start ------------------------------------------
def test_an_unstattable_dead_leftover_is_removed_and_the_usual_name_bound(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    _dead_sock(p.reg.sock_path)
    Restricted(monkeypatch, p.dir, unlink=False)
    srv = _bind(p)
    try:
        assert p.listen_path == str(p.dir / "p-AAAAAAAAAA.sock") and _talks(p.listen_path)
        assert ("link_sock_leftover_removed", {"unverified": True}) in p.ev
    finally:
        srv.close()


def test_a_leftover_it_can_neither_stat_nor_remove_gets_a_fallback_name(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    _dead_sock(p.reg.sock_path)
    Restricted(monkeypatch, p.dir, unlink=True)
    srv = _bind(p)
    try:
        assert re.fullmatch(r"p-AAAAAAAAAA\.[0-9a-f]{8}\.sock", os.path.basename(p.listen_path))
        assert os.path.dirname(p.listen_path) == str(p.dir) and _talks(p.listen_path)
        assert p.reg.sock_path == p.listen_path and ("link_sock_fallback", {"leftover": "unremovable"}) in p.ev
        p.reg.publish(p.listen_ino)
        assert json.loads((p.dir / "p-AAAAAAAAAA.json").read_text())["sock"] == p.listen_path
    finally:
        srv.close()


def test_peers_accept_a_fallback_name_and_nothing_else():
    reg = types.SimpleNamespace(path="/r/isl")
    ok = ipc.Registry.sock_ok
    assert ok(reg, "/r/isl/p-AAAAAAAAAA.sock", "p-AAAAAAAAAA")
    assert ok(reg, "/r/isl/p-AAAAAAAAAA.0123abcd.sock", "p-AAAAAAAAAA")
    for bad in ("/r/isl/p-BBBBBBBBBB.0123abcd.sock", "/r/other/p-AAAAAAAAAA.0123abcd.sock",
                "/r/isl/p-AAAAAAAAAA.0123ABCD.sock", "/r/isl/p-AAAAAAAAAA.0123abc.sock",
                "/r/isl/p-AAAAAAAAAA.0123abcd.sock.x", "/r/isl/x/p-AAAAAAAAAA.0123abcd.sock",
                "/r/isl/p-AAAAAAAAAAx0123abcd.sock"):
        assert not ok(reg, bad, "p-AAAAAAAAAA"), bad


def test_the_next_ordinary_start_sweeps_dead_fallbacks_and_the_leftover(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    _dead_sock(p.reg.sock_path)
    mp = pytest.MonkeyPatch()
    Restricted(mp, p.dir, unlink=True)
    srv = _bind(p)                 # restricted: a fallback name
    fallback = p.listen_path
    srv.close()                    # ended without its cleanup (TerminateProcess): the fallback stays
    other = p.dir / "p-BBBBBBBBBB.0123abcd.sock"   # another proxy's: never touched
    _dead_sock(other)
    mp.undo()                      # an ordinary terminal
    p2 = _proxy(tmp_path)
    srv2 = _bind(p2)
    try:
        assert p2.listen_path == str(p.dir / "p-AAAAAAAAAA.sock") and _talks(p2.listen_path)
        assert not os.path.lexists(fallback)
        assert ("link_sock_swept", {"name": os.path.basename(fallback)}) in p2.ev
        assert os.path.lexists(other)
    finally:
        srv2.close()


def test_a_live_fallback_is_never_swept(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    live.bind(str(d / "update.0123abcd.sock"))
    live.listen(1)
    _dead_sock(d / "update.89abcdef.sock")
    _dead_sock(d / "update.sock")
    try:
        assert ipc.sweep_alt_socks(str(d), "update", str(d / "update.sock")) == ["update.89abcdef.sock"]
        assert os.path.lexists(d / "update.0123abcd.sock") and os.path.lexists(d / "update.sock")
    finally:
        live.close()


def test_the_current_socket_is_never_swept(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    _dead_sock(d / "p-AAAAAAAAAA.0123abcd.sock")
    assert ipc.sweep_alt_socks(str(d), "p-AAAAAAAAAA", str(d / "p-AAAAAAAAAA.0123abcd.sock")) == []
    assert os.path.lexists(d / "p-AAAAAAAAAA.0123abcd.sock")


def test_a_start_that_fails_after_bind_removes_its_socket(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    _bind(p)
    path = p.listen_path
    assert os.path.lexists(path)
    p.drop_listen_sock()
    assert not os.path.lexists(path) and p.listen_path is None
    p.drop_listen_sock()           # twice: nothing left to do, no error


def test_run_removes_the_socket_when_a_later_step_fails(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    p.reg.lock_name = lambda: None

    def boom(_ino):
        raise SystemExit(2)
    p.reg.publish = boom
    p.bind_listener = lambda: ipc.Proxy.bind_listener(p)
    monkeypatch.setattr(ipc, "_init_prctl", lambda: None)
    with pytest.raises(SystemExit):
        ipc.Proxy.run(p)
    assert not os.path.lexists(p.dir / "p-AAAAAAAAAA.sock")


def test_the_pidfile_path_also_tolerates_it(win, monkeypatch, tmp_path):
    """--link-listen (no registry): its own socket's inode unreadable is fine; a leftover there it can't stat is still
    refused (a path of the config's choosing, not our private registry dir)."""
    p = _proxy(tmp_path)
    p.reg = None
    path = str(tmp_path / "r" / "isl" / "link.sock")
    p.conf = {"link_listen": path}
    Restricted(monkeypatch, tmp_path / "r")
    srv = _bind(p)
    srv.close()
    assert p.listen_ino is None and json.loads(open(path + ".pid").read())["sock_ino"] is None
    with pytest.raises(SystemExit):
        _bind(p)


# ---- shutdown cleanup ------------------------------------------------------------------------------------------------
def test_shutdown_cleanup_never_crashes_where_stat_and_unlink_fail(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    srv = _bind(p)
    srv.close()
    Restricted(monkeypatch, p.dir, unlink=True)
    ipc.unlink_if_ino(p.listen_path, 12345)                   # can't stat: left, no error
    ipc.unlink_own_sock(p.listen_path, None, True)            # can't remove: no error
    ipc.unlink_own_sock(p.listen_path, 12345, False)
    p.drop_listen_sock()


def test_shutdown_removes_an_unverified_socket_where_it_can(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    Restricted(monkeypatch, p.dir, unlink=False)
    srv = _bind(p)
    srv.close()
    assert p.listen_unverified
    ipc.unlink_own_sock(p.listen_path, p.listen_ino, p.listen_unverified)
    assert not os.path.lexists(p.listen_path)


def test_posix_winerror_1920_is_not_special(monkeypatch, tmp_path):
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    assert not ipc.stat_blocked(_blocked("x"))
    s = tmp_path / "a.sock"
    _dead_sock(s)
    Restricted(monkeypatch, tmp_path)
    with pytest.raises(OSError):
        ipc.sock_ino(str(s))
    with pytest.raises(OSError):
        ipc.unlink_if_ino(str(s), 1)


def test_only_winerror_1920_is_tolerated(win, monkeypatch, tmp_path):
    e = OSError(13, "denied")
    e.winerror = 5
    assert not ipc.stat_blocked(e) and not ipc.stat_blocked(OSError(13, "denied"))
    assert ipc.stat_blocked(_blocked("x"))


# ---- the update hook's socket ----------------------------------------------------------------------------------------
def test_the_update_hook_binds_a_fallback_when_its_leftover_cant_go(win, monkeypatch, tmp_path):
    rt = tmp_path / "rt"
    rt.mkdir(mode=0o700)
    st = tmp_path / "st"
    st.mkdir(mode=0o700)
    _dead_sock(rt / ipc.SU_HOOK_SOCK)
    monkeypatch.setattr(ipc, "pf_owned_private", lambda *a, **k: True)
    Restricted(monkeypatch, rt, unlink=True)
    ev = []
    h = ipc.UpdateHook(types.SimpleNamespace(event=lambda k, **kw: ev.append(k)), str(rt / ipc.SU_HOOK_SOCK), str(st))
    try:
        assert re.fullmatch(r"update\.[0-9a-f]{8}\.sock", os.path.basename(h.sock_path)) and _talks(h.sock_path)
        assert ev == ["update_hook_sock_fallback"]
    finally:
        h.sock.close()


# ---- (c) recovery from the person's own terminal ---------------------------------------------------------------------
from tests.test_cc_attach_cli import cca, _attach, _attach_dir, MESH, IID, _store_cell  # noqa: E402,F401
from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: E402,F401


def test_attach_as_from_an_ordinary_terminal_restarts_only_the_proxy(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    amdx._cca_bind("the-session", {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}, "/w")
    before = (_attach_dir(cca.reg) / "bindings.json").read_bytes()
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)   # no Claude Code above: the person's own terminal
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["state"] == "attached" and doc["session_id"] == "the-session"
    assert doc["cell"] == "reviewer" and doc["mesh_id"] == MESH and doc["proxy"] == "starting"
    assert doc["say"] == [amdx.CELL_ATTACH_TEXT_AGAIN.format(cell="reviewer", mesh=doc["mesh_name"] or MESH)]
    assert "day0_watch_command" not in doc and not any("Monitor" in s for s in doc["say"])
    assert [e["instance_id"] for e in cca.started] == [IID]
    assert (_attach_dir(cca.reg) / "bindings.json").read_bytes() == before   # the binding is unchanged
    assert not (_attach_dir(cca.reg) / "sessions.json").exists()               # no session registered
    cca.live[IID] = {"port": 1, "token": "0" * 64}
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        (200, {"mesh": "up"}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["proxy"] == "running" and len(cca.started) == 1    # running: not started twice


def test_attach_as_from_an_ordinary_terminal_without_a_binding_is_no_session(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc == {"v": 1, "state": "failed", "say": [amdx.CELL_ATTACH_TEXT_NO_SESSION]}
    rc, doc, *_ = _attach(capsys, agent_as="nobody")
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_NO_SESSION]
    assert cca.started == []


def test_attach_as_from_an_ordinary_terminal_for_another_cells_binding_is_no_session(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    amdx._cca_bind("the-session", {"name": "other", "instance_id": "ins_" + "9" * 32, "mesh_id": MESH}, "/w")
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_NO_SESSION] and cca.started == []


def test_attach_as_from_an_ordinary_terminal_still_refuses_a_launched_cell(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    amdx._cca_bind("the-session", {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}, "/w")
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda c=None: [{"instance_id": IID, "attached": False}])
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_RUNNING_ELSEWHERE.format(name="reviewer", prog=amdx.PROG)]
    assert cca.started == []


def test_mesh_without_as_from_an_ordinary_terminal_is_still_no_session(cca, capsys, monkeypatch):
    amdx._cca_bind("the-session", {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}, "/w")
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert rc == 1 and doc["say"] == [amdx.CELL_ATTACH_TEXT_NO_SESSION]


def test_the_attach_state_file_not_the_socket_is_what_watch_and_mcp_read():
    """A fallback socket name changes nothing for the watch and the MCP: they find the proxy by
    A/cells/<iid>.json (loopback port + token), never by a socket path."""
    import inspect
    for fn in (amdx._cca_proxy_state, amdx._cca_watch_main, amdx._cca_mcp_main, amdx._cca_http):
        src = inspect.getsource(fn)
        assert ".sock" not in src and "sock_path" not in src, fn.__name__
    src = inspect.getsource(amdx._mesh_running_cells)
    assert '.endswith(".json")' in src and ".sock" not in src   # reads the registry's entries, not the sockets


def test_a_failure_right_after_bind_removes_the_socket(win, monkeypatch, tmp_path):
    p = _proxy(tmp_path)
    p.reg = None
    path = str(tmp_path / "r" / "isl" / "link.sock")
    p.conf = {"link_listen": path}

    def boom(*a, **k):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(ipc, "atomic_json", boom)
    with pytest.raises(PermissionError):
        _bind(p)
    assert not os.path.lexists(path)


def test_outside_a_session_says_attached_again_inside_says_done(cca, capsys, monkeypatch):
    """The recovery path says its own line (JSON and human form); a session still says T-ATTACH-DONE."""
    assert amdx.CELL_ATTACH_TEXT_AGAIN == ("Cell «{cell}» is attached to «{mesh}» again. Its Claude Code session "
                                           "receives messages once its message watch runs.")
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    i = next(k for k, ln in enumerate(src) if ln.startswith("CELL_ATTACH_TEXT_AGAIN = "))
    assert src[i - 1] == "# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 37499e71"
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")           # inside a session (cca's host): binds it
    mesh = doc["mesh_name"] or MESH
    done = amdx.CELL_ATTACH_TEXT_DONE.format(cell="reviewer", mesh=mesh)
    again = amdx.CELL_ATTACH_TEXT_AGAIN.format(cell="reviewer", mesh=mesh)
    assert rc == 0 and done in doc["say"] and again not in doc["say"]
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)          # the person's own terminal
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["say"] == [again]
    rc, _d, out, err = _attach(capsys, agent_as="reviewer", json=False)
    assert rc == 0 and out == "" and f"{amdx.PROG}: {again}\n" in err and done not in err


def test_unlink_if_ino_never_removes_without_an_inode(tmp_path):
    """Review S2: no inode is never "the same file"."""
    f = tmp_path / "a.sock"
    _dead_sock(f)
    ipc.unlink_if_ino(str(f), None)
    assert os.path.lexists(f)
    ipc.unlink_if_ino(str(f), os.stat(f).st_ino + 1)
    assert os.path.lexists(f)
    ipc.unlink_if_ino(str(f), os.stat(f).st_ino)
    assert not os.path.lexists(f)


def test_bound_but_not_listening_removes_the_socket_it_made(win, monkeypatch, tmp_path, capsys):
    """Review NIT3: bind() made the file, listen() failed: the file goes again, and the start says why."""
    p = _proxy(tmp_path)

    class NoListen(socket.socket):
        def listen(self, *a):
            raise OSError(98, "simulated")
    monkeypatch.setattr(ipc, "pf_unix_socket", lambda: NoListen(socket.AF_UNIX, socket.SOCK_STREAM))
    with pytest.raises(SystemExit):
        _bind(p)
    assert not os.path.lexists(p.dir / "p-AAAAAAAAAA.sock")
    assert "cannot listen on" in capsys.readouterr().err



# ---- 0.59.188 (f): a running proxy whose mesh mode stopped is no "attached" ------------------------------------------
WHY = "openssl can't make Ed25519 signatures (LibreSSL 3.3.6); install openssl@3"


def _fake_status(monkeypatch, cca, answer):
    cca.live[IID] = {"port": 1, "token": "0" * 64}
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        answer if path == "/v1/status" else (404, None))


@pytest.mark.parametrize("terminal", [False, True])
def test_attach_with_a_stopped_mesh_answers_failed(cca, capsys, monkeypatch, terminal):
    _store_cell("reviewer", iid=IID)
    if terminal:
        amdx._cca_bind("the-session", {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}, "/w")
        monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    _fake_status(monkeypatch, cca, (200, {"mesh": "stopped", "mesh_why": WHY, "watching": False}))
    line = amdx.CCA_TEXT_MESH_STOPPED.format(cell="reviewer", why=WHY)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc["state"] == "failed" and doc["say"] == [line] and doc["mesh"] == "stopped"
    rc, _d, out, err = _attach(capsys, agent_as="reviewer", json=False)
    assert rc == 1 and err == f"{amdx.PROG}: {line}\n"


def test_attach_with_a_healthy_mesh_is_unchanged(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    _fake_status(monkeypatch, cca, (200, {"mesh": "up", "mesh_why": None, "watching": True}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["state"] == "attached" and doc["proxy"] == "running"


def test_the_endpoint_reports_the_mesh_state():
    ep = types.SimpleNamespace()
    st = lambda p: ipc.AttachEndpoint.mesh_state(types.SimpleNamespace(proxy=p))  # noqa: E731
    assert st(types.SimpleNamespace(conf={})) == ("off", None)
    assert st(types.SimpleNamespace(conf={"mesh": {"mesh_id": "m"}}, mesh=None, mesh_off_why=WHY)) == ("stopped", WHY)
    assert st(types.SimpleNamespace(conf={"mesh": {"mesh_id": "m"}}, mesh=None)) == ("connecting", None)
    up = types.SimpleNamespace(stopped=False)
    assert st(types.SimpleNamespace(conf={"mesh": {"mesh_id": "m"}}, mesh=up)) == ("up", None)
    down = types.SimpleNamespace(stopped=True, stopped_code="auth_invalid", stopped_why="the key was revoked")
    assert st(types.SimpleNamespace(conf={"mesh": {"mesh_id": "m"}}, mesh=down)) == ("stopped", "the key was revoked")
    del ep
