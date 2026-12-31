"""`a4sx update` leaves the installer's own folders and files writable by their owner only, whatever umask it runs with:
the new files, and those that are there already. The person's own folders, links and other users' files stay as they
are. Runs in scratch homes with the stand-in servers of the neighbouring update tests."""
from __future__ import annotations

import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import types

import pytest

from tests import test_cli_binary_frozen as frz
from tests import test_cli_update_versioned_fetch as ver
from tests._netguard import guarded_env
from tests.test_cli_binary_frozen import app, upd  # noqa: F401 — fixtures
from tests.test_cli_update_versioned_fetch import key  # noqa: F401 — fixture

pytestmark = pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX modes")
CLI_FILE = pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
UMASKS = [0o000, 0o002, 0o022, 0o077]
B1, B2 = frz.B1, frz.B2


@pytest.fixture(params=UMASKS, ids=oct)
def umask(request):
    old = os.umask(request.param)
    yield request.param
    os.umask(old)


def _mode(p) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def _writable(*tops) -> list:
    out = []
    for top in tops:
        assert os.path.lexists(top), top
        found = [str(top)]
        for d, dirs, files in os.walk(top):
            found += [os.path.join(d, n) for n in dirs + files]
        out += [p for p in found if not os.path.islink(p) and _mode(p) & 0o022]
    return out


def _put(p: pathlib.Path, body="x", mode=0o666) -> pathlib.Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)
    p.chmod(mode)
    return p


def _old_home(home: pathlib.Path) -> types.SimpleNamespace:
    """An installation as an umask of 000 leaves it, next to things of the person's own and a link out of it."""
    cli = home / ".agent-mdx" / "cli"
    data = home / ".local" / "share" / "a4sx"
    bins, comp = home / ".local" / "bin", home / ".local" / "share" / "bash-completion" / "completions"
    _put(cli / "a4sx.py", ver.OLD_BYTES.decode())
    (cli / "amdx.py").symlink_to("a4sx.py")
    for n in ("a4sx.bash", "amdx.bash", "ipc_proxy.py", "__pycache__/ipc_proxy.cpython-312.pyc", "old/deep/older.py"):
        _put(cli / n)
    _put(data / "app" / B1 / f"_a4sx-{B1}" / "lib" / "f")
    _put(data / "app" / B1 / "a4sx", "#!/bin/sh\necho old\n", 0o777)
    _put(data / "app" / B1 / "NOTICE")
    if not (data / "app" / "current").is_symlink():
        (data / "app" / "current").symlink_to(B1)
    _put(data / "python" / "3.12.0" / "bin" / "python3")
    for n in ("a4sx", "amdx"):
        _put(bins / n, f'#!/usr/bin/env bash\nexec python3 "{cli}/{n}.py" "$@"\n', 0o777)
        _put(comp / n)
    mine = [_put(bins / "my-tool"), _put(comp / "my-tool"), _put(home / "away" / "f")]
    for d in (cli, data):
        (d / "folder-link").symlink_to(home / "away")
        (d / "file-link").symlink_to(home / "away" / "f")
    folders = [home / ".local", home / ".local" / "share", bins, comp, home / "away"]
    for top in (home / ".agent-mdx", home / ".local", home / "away"):
        for d, _dirs, _files in os.walk(top):
            os.chmod(d, 0o777)
    return types.SimpleNamespace(cli=cli, data=data, bins=bins, comp=comp, kept={p: _mode(p) for p in folders + mine})


def _check(h):
    assert _writable(h.cli.parent, h.data) == []
    assert [p for d in (h.bins, h.comp) for n in ("a4sx", "amdx") for p in [d / n]
            if not p.is_symlink() and _mode(p) & 0o022] == []
    assert {p: _mode(p) for p in h.kept} == h.kept
    assert _mode(h.cli) == _mode(h.cli / "old" / "deep") == _mode(h.data / "python") == 0o755   # only the write went


def _home_env(monkeypatch, mod, home):
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setattr(mod, "_uninstall_bin_dirs", lambda: [str(home / ".local" / "bin")])


def _update_script(tmp_path, monkeypatch, key, file=None):  # noqa: F811
    home = tmp_path / "home"
    h = _old_home(home)
    m = ver.amdx
    _home_env(monkeypatch, m, home)
    monkeypatch.setattr(m, "__file__", str(file or h.cli / "a4sx.py"))
    monkeypatch.setattr(m, "__version__", ver.INSTALLED)
    monkeypatch.setattr(m, "TRUSTED_RELEASE_KEYS", {ver.KID: ver._jwk(key)})
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for p in m.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    monkeypatch.setattr(m, "_load_lib", lambda: {"base": "collector.test"})
    ver._serve(monkeypatch, ver.Server("0.59.171").add("0.59.171", key=key))
    return h


def test_the_script_version(tmp_path, monkeypatch, key, umask):  # noqa: F811
    h = _update_script(tmp_path, monkeypatch, key)
    assert ver.amdx.cmd_update(ver._args()) == 0
    assert (h.cli / "a4sx.py").read_bytes() == ver._cli("0.59.171")
    assert (h.cli / "ipc_proxy.py").read_bytes() == ver.SIB
    _check(h)


def test_a_program_file_elsewhere_loses_the_write_permission_and_its_folder_stays(tmp_path, monkeypatch, key):  # noqa: F811
    f = _put(tmp_path / "tools" / "a4sx.py", ver.OLD_BYTES.decode(), 0o775)
    other = _put(tmp_path / "tools" / "mine")
    f.parent.chmod(0o777)
    _update_script(tmp_path, monkeypatch, key, file=f)
    assert ver.amdx.cmd_update(ver._args()) == 0
    assert f.read_bytes() == ver._cli("0.59.171") and _mode(f) == 0o755
    assert (_mode(f.parent), _mode(other)) == (0o777, 0o666)


def test_the_new_program_file_never_gets_the_write_permission(tmp_path, monkeypatch, key):  # noqa: F811
    """Not only at the end of the update: the file is put in place without it."""
    h = _update_script(tmp_path, monkeypatch, key)
    (h.cli / "a4sx.py").chmod(0o777)
    monkeypatch.setattr(ver.amdx, "_own_rights_update", lambda: None)
    assert ver.amdx.cmd_update(ver._args()) == 0
    assert (h.cli / "a4sx.py").read_bytes() == ver._cli("0.59.171") and _mode(h.cli / "a4sx.py") == 0o755


def test_the_ready_made_program(tmp_path, monkeypatch, upd, app, umask):  # noqa: F811
    home = tmp_path / "home"
    (home / ".local" / "share").mkdir(parents=True)
    os.rename(app.parent, home / ".local" / "share" / "a4sx")      # the fixture's install, at the place it has in a home
    h = _old_home(home)
    for n in ("a4sx", "amdx"):
        (h.bins / n).unlink()
    (h.bins / "a4sx").symlink_to(h.data / "app" / "current" / "a4sx")
    (h.bins / "amdx").symlink_to("a4sx")
    _home_env(monkeypatch, frz.amdx, home)
    monkeypatch.setattr(sys, "executable", str(h.data / "app" / B1 / "a4sx"))
    upd()
    assert frz.amdx.cmd_update(frz._args()) == 0
    assert os.readlink(h.data / "app" / "current") == B2
    _check(h)
    assert subprocess.run([str(h.bins / "amdx")], capture_output=True, text=True, timeout=60).stdout == "new\n"


def test_a_refused_update_changes_no_rights(tmp_path, monkeypatch, key):  # noqa: F811
    h = _update_script(tmp_path, monkeypatch, key)
    ver._serve(monkeypatch, ver.Server("0.59.171").add("0.59.171", signed=False))
    with pytest.raises(SystemExit):
        ver.amdx.cmd_update(ver._args())
    assert _mode(h.cli) == 0o777 and _mode(h.cli / "a4sx.py") == 0o666


def test_another_users_files_a_link_and_a_failure(tmp_path, monkeypatch, capsys):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")
    uid = os.getuid()
    with monkeypatch.context() as c:
        c.setattr(m.os, "getuid", lambda: uid + 1)                 # to this user every file here is somebody else's
        m._own_rights_update()
        assert not m._own_go_w(str(h.cli))
    assert len(_writable(h.cli.parent)) > 5
    with monkeypatch.context() as c:
        c.setattr(m.os, "fchmod", lambda *a: (_ for _ in ()).throw(PermissionError(1, "no")))
        m._own_rights_update()
    assert _mode(h.cli) == 0o777
    with monkeypatch.context() as c:
        c.setattr(m, "pf_win", lambda: True)
        m._own_rights_update()
    assert _mode(h.cli) == 0o777
    assert not m._own_go_w(str(h.cli / "folder-link")) and not m._own_go_w(str(h.cli / "file-link"))
    m._own_rights_update()
    _check(h)
    # the program folder itself is a link: nothing behind it changes
    away = tmp_path / "elsewhere"
    os.rename(h.cli.parent, away)
    h.cli.parent.symlink_to(away)
    (away / "cli").chmod(0o777)
    m._own_rights_update()
    assert _mode(away / "cli") == 0o777
    assert capsys.readouterr() == ("", "")


def test_a_name_that_became_a_link_or_another_users_is_not_changed(tmp_path, monkeypatch):
    """The check and the change are about the same file: what is opened is looked at again."""
    m = ver.amdx
    f = _put(tmp_path / "f")
    link = tmp_path / "link"
    link.symlink_to(f)
    was = os.lstat(f)
    with monkeypatch.context() as c:
        c.setattr(m.os, "lstat", lambda p, **k: was)                # it was a plain file of ours a moment ago
        assert not m._own_go_w(str(link))
        other = types.SimpleNamespace(st_mode=was.st_mode, st_uid=was.st_uid + 1)
        c.setattr(m.os, "fstat", lambda fd: other)
        assert not m._own_go_w(str(f))
    with monkeypatch.context() as c:
        uid = os.getuid()
        c.setattr(m.os, "getuid", lambda: uid + 1)
        c.setattr(m.os, "open", lambda *a, **k: pytest.fail("another user's file isn't opened"))
        assert not m._own_go_w(str(f))
    assert _mode(f) == 0o666
    assert m._own_go_w(str(f)) and _mode(f) == 0o644


def test_one_folder_that_cant_be_read_ends_nothing_else(tmp_path, monkeypatch):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")
    bad, real = {str(h.cli.parent / "a-bad"), str(h.data / "a-bad")}, os.listdir
    for b in bad:
        os.mkdir(b)

    def listdir(p="."):
        if str(p) in bad:
            raise PermissionError(13, "no")
        return real(p)
    monkeypatch.setattr(m.os, "listdir", listdir)
    m._own_rights_update()
    _check(h)


def test_very_deep_folders_end_nothing(tmp_path, monkeypatch):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")
    deep = h.cli / "a"
    for _ in range(300):
        deep = deep / "a"
    deep.mkdir(parents=True)
    deep.chmod(0o777)
    frames, f = 0, sys._getframe()
    while f:
        frames, f = frames + 1, f.f_back
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(frames + 150)
    try:
        m._own_go_w_tree(str(h.cli))
    finally:
        sys.setrecursionlimit(old)
    assert _mode(deep) == 0o755 and _writable(h.cli) == []


def test_the_fixed_places_come_before_the_walk(tmp_path, monkeypatch):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")

    def broken(_top):
        raise RuntimeError("the walk fails")
    monkeypatch.setattr(m, "_own_go_w_tree", broken)
    m._own_rights_update()                                          # and it never raises
    assert [p for p in _fixed_places(h) if _mode(p) & 0o022] == []


@pytest.mark.parametrize("fn", ["_own_rights_update", "_own_rights_start"])
def test_a_file_of_the_persons_own_under_the_launchers_name_stays(tmp_path, monkeypatch, fn):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")
    own = _put(h.bins / "a4sx", "#!/bin/sh\necho my own\n", 0o777)
    getattr(m, fn)()
    assert _mode(own) == 0o777 and _mode(h.bins / "amdx") == 0o755


def test_a_folder_that_is_no_build_stays_at_a_start(tmp_path, monkeypatch):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")
    other = h.data / "app" / "notes"
    other.mkdir()
    other.chmod(0o777)
    m._own_rights_start()
    assert _mode(other) == 0o777 and _mode(h.data / "app" / B1) == 0o755


def test_the_data_folder_from_the_environment_and_the_usual_one(tmp_path, monkeypatch):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")
    xdg = tmp_path / "xdg"
    build = xdg / "a4sx" / "app" / B1
    build.mkdir(parents=True)
    build.chmod(0o777)
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))
    m._own_rights_start()
    assert _mode(build) == 0o755
    build.chmod(0o777)
    m._own_rights_update()
    assert _mode(build) == 0o755
    _check(h)


def test_a_pipe_in_the_files_place_never_blocks(tmp_path, monkeypatch):
    """A pipe that takes the file's place after the check: opening it doesn't wait for a writer, and it stays as is."""
    m = ver.amdx
    was = os.lstat(_put(tmp_path / "f"))
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    pipe.chmod(0o666)
    monkeypatch.setattr(m.os, "lstat", lambda p, **k: was)

    def late(*_a):
        pytest.fail("the open waits for a writer")                  # no OSError: _own_go_w would take it for a refusal
    old = signal.signal(signal.SIGALRM, late)
    signal.setitimer(signal.ITIMER_REAL, 10)
    try:
        assert not m._own_go_w(str(pipe))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    assert stat.S_IMODE(os.stat(pipe).st_mode) == 0o666


def test_a_program_in_a_folder_unpacked_by_hand(tmp_path):
    exe = _put(tmp_path / "a4sx", mode=0o775)
    ver.amdx._bin_swap(str(exe), b"new", win=False)
    assert exe.read_bytes() == b"new" and _mode(exe) == 0o755


# ---- a start sets the rights of the installed files too ----------------------------------------------------------------

def _start(f: pathlib.Path, home: pathlib.Path, *args) -> subprocess.CompletedProcess:
    """One start of the program file `f` in the scratch home."""
    r = subprocess.run([sys.executable, str(f), *args], capture_output=True, text=True, timeout=180,
                       env=guarded_env({"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}))
    assert r.returncode == 0, r.stderr
    return r


def _fixed_places(h) -> list:
    b = h.data / "app" / B1
    return [h.cli.parent, h.cli, *(h.cli / n for n in ("a4sx.py", "ipc_proxy.py", "a4sx.bash", "amdx.bash", "__pycache__",
                                                   "__pycache__/ipc_proxy.cpython-312.pyc")), h.data,
            h.data / "app", b, b / "a4sx", b / "NOTICE", b / f"_a4sx-{B1}", h.bins / "a4sx", h.bins / "amdx"]


def test_one_start_sets_the_rights_of_an_installation(tmp_path):
    home = tmp_path / "home"
    h = _old_home(home)
    shutil.copyfile(CLI_FILE, h.cli / "a4sx.py")
    places = _fixed_places(h)
    assert [p for p in places if not _mode(p) & 0o022] == []
    r = _start(h.cli / "a4sx.py", home, "completion", "bash")
    assert "a4sx" in r.stdout and r.stderr == ""
    assert [p for p in places if _mode(p) & 0o022] == []
    assert {p: _mode(p) for p in h.kept} == h.kept
    # no walk: what lies deeper waits for the next update or install
    assert _mode(h.cli / "old" / "deep") == 0o777 and _mode(h.data / "python" / "3.12.0") == 0o777


@pytest.mark.parametrize("where", ["checkout", "system"])
def test_a_start_from_a_checkout_or_a_system_folder_leaves_that_folder(tmp_path, where):
    home, top = tmp_path / "home", tmp_path / where
    home.mkdir()
    f = _put(top / "cli" / "amdx.py", CLI_FILE.read_text("utf-8"), 0o775)
    others = [_put(top / "cli" / "ipc_proxy.py", mode=0o664), _put(top / "tools" / "stamp_ipc_proxy_sha.py", mode=0o664)]
    if where == "checkout":
        _put(top / ".git")
    for d in (top, top / "cli", top / "tools"):
        d.chmod(0o775)
    ps = [top, top / "cli", top / "tools", f, *others]
    before = [_mode(p) for p in ps]
    _start(f, home, "completion", "bash")
    assert [_mode(p) for p in ps] == before


def test_uninstall_changes_no_rights(tmp_path):
    home = tmp_path / "home"
    h = _old_home(home)
    shutil.copyfile(CLI_FILE, h.cli / "a4sx.py")
    # in this process chain's place: uninstall refuses inside a cell, and the tests may run in one
    code = ("import importlib.util as u, sys; s = u.spec_from_file_location('m', sys.argv[1]); "
            "m = u.module_from_spec(s); s.loader.exec_module(m); m._in_a4sx_harness = lambda: False; "
            "sys.argv = ['a4sx', 'uninstall', '--dry-run']; sys.exit(m.main())")
    r = subprocess.run([sys.executable, "-B", "-c", code, str(h.cli / "a4sx.py")], capture_output=True, text=True,
                       timeout=180, env=guarded_env({"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}))
    assert r.returncode == 0 and ".agent-mdx" in r.stdout, r.stderr
    assert [p for p in _fixed_places(h) if not _mode(p) & 0o022] == []


def test_the_paths_that_return_first_never_come_to_it(monkeypatch):
    m = ver.amdx
    monkeypatch.setattr(m, "_own_rights_start", lambda: pytest.fail("not on this path"))
    for cmd, fn in ((m.CCA_CMD, "_cca_main"), (m.BROWSER_HOST_CMD, "_browser_host_main"),
                    (m.GROK_MESH_MCP_CMD, "_grok_mesh_mcp_main"), (m.SELF_PYC_CMD, "_self_pyc_main")):
        monkeypatch.setattr(m, fn, lambda *a: 7)
        monkeypatch.setattr(sys, "argv", ["a4sx", cmd, "x"])
        assert m.main() == 7


def test_a_start_with_nothing_to_correct_is_a_few_stat_calls(tmp_path, monkeypatch, capsys):
    m = ver.amdx
    h = _old_home(tmp_path / "home")
    _home_env(monkeypatch, m, tmp_path / "home")
    m._own_rights_update()
    stats, lists, real_lstat, real_listdir = [], [], os.lstat, os.listdir
    with monkeypatch.context() as c:
        c.setattr(m.os, "lstat", lambda p, **k: (stats.append(p), real_lstat(p, **k))[1])
        c.setattr(m.os, "listdir", lambda p=".": (lists.append(str(p)), real_listdir(p))[1])
        c.setattr(m.os, "fchmod", lambda *a: pytest.fail("nothing to correct"))
        m._own_rights_start()
    assert lists == [str(h.cli / "__pycache__"), str(h.data / "app")] and len(stats) <= 22
    # never raises, prints nothing, does nothing on Windows
    h.cli.chmod(0o777)
    with monkeypatch.context() as c:
        c.setattr(m, "pf_win", lambda: True)
        m._own_rights_start()
    with monkeypatch.context() as c:
        c.setattr(m, "_own_data_dirs", lambda: (_ for _ in ()).throw(RuntimeError("no")))
        c.setattr(m.os, "fchmod", lambda *a: (_ for _ in ()).throw(PermissionError(1, "no")))
        m._own_rights_start()
    assert _mode(h.cli) == 0o777
    assert capsys.readouterr() == ("", "")


def test_a_start_leaves_links_and_other_users_files(tmp_path, monkeypatch):
    m = ver.amdx
    home = tmp_path / "home"
    h = _old_home(home)
    _home_env(monkeypatch, m, home)
    uid = os.getuid()
    with monkeypatch.context() as c:
        c.setattr(m.os, "getuid", lambda: uid + 1)
        m._own_rights_start()
    assert [p for p in _fixed_places(h) if not _mode(p) & 0o022] == []
    away = tmp_path / "elsewhere"
    os.rename(h.cli.parent, away)
    h.cli.parent.symlink_to(away)
    m._own_rights_start()
    assert _mode(away) == _mode(away / "cli") == 0o777 and _mode(away / "cli" / "a4sx.py") == 0o666


# ---- a program folder you chose (A4SX_CLI_DIR at the install) -------------------------------------------------------

def _chosen(d: pathlib.Path) -> types.SimpleNamespace:
    """A program folder of the person's choice, open for everybody, with files of their own next to a4sx's."""
    ours = [_put(d / n) for n in ("a4sx.py", "ipc_proxy.py", "a4sx.bash", "amdx.bash", "a4sx.bash.part",
                                  "__pycache__/ipc_proxy.cpython-312.pyc")]
    (d / "amdx.py").symlink_to("a4sx.py")
    mine = [_put(d / "mine.py"), _put(d / "sub" / "a4sx.py"), d / "sub", d]
    for p in (d, d / "sub", d / "__pycache__"):
        p.chmod(0o777)
    return types.SimpleNamespace(d=d, ours=ours, pyc=d / "__pycache__", kept={p: _mode(p) for p in mine})


def _check_chosen(c, corrected=True):
    want = [0o644 if corrected else 0o666] * len(c.ours)
    assert [_mode(p) for p in c.ours if p.name != "a4sx.py"] == want[1:]
    assert bool(_mode(c.ours[0]) & 0o022) != corrected
    assert _mode(c.pyc) == (0o755 if corrected else 0o777)
    assert {p: _mode(p) for p in c.kept} == c.kept


@pytest.mark.parametrize("fn", ["_own_rights_update", "_own_rights_start"])
@pytest.mark.parametrize("by", ["A4SX_CLI_DIR", "AGENT_MDX_CLI_DIR", "a4sx.py", "amdx.py"])
def test_a_folder_you_chose_stays_and_our_files_in_it_are_corrected(tmp_path, monkeypatch, capsys, fn, by):
    m = ver.amdx
    c = _chosen(tmp_path / "tools")
    _home_env(monkeypatch, m, tmp_path / "home")
    getattr(m, fn)()
    _check_chosen(c, corrected=False)                               # nothing names it
    if by.endswith("_DIR"):
        monkeypatch.setenv(by, str(c.d))
    else:
        monkeypatch.setattr(m, "__file__", str(c.d / by))
    getattr(m, fn)()
    _check_chosen(c)
    assert capsys.readouterr() == ("", "")


def test_an_update_and_a_start_from_a_folder_you_chose(tmp_path, monkeypatch, key):  # noqa: F811
    c = _chosen(tmp_path / "tools")
    _update_script(tmp_path, monkeypatch, key, file=c.d / "a4sx.py")
    assert ver.amdx.cmd_update(ver._args()) == 0
    assert (c.d / "a4sx.py").read_bytes() == ver._cli("0.59.171")
    _check_chosen(c)
    c = _chosen(tmp_path / "tools2")
    shutil.copyfile(CLI_FILE, c.d / "a4sx.py")
    r = _start(c.d / "a4sx.py", tmp_path / "home2", "completion", "bash")
    assert r.stderr == ""
    _check_chosen(c)


def test_a_chosen_folders_compiled_copies(tmp_path, monkeypatch):
    m = ver.amdx
    _home_env(monkeypatch, m, tmp_path / "home")
    c = _chosen(tmp_path / "tools")
    other = _put(c.pyc / "mine.cpython-312.pyc")                    # yours are in it too: the folder stays
    monkeypatch.setenv("A4SX_CLI_DIR", str(c.d))
    m._own_rights_start()
    assert (_mode(c.pyc), _mode(other), _mode(c.ours[-1])) == (0o777, 0o666, 0o644)
    away = tmp_path / "away"
    os.rename(c.pyc, away)
    c.pyc.symlink_to(away)                                          # a link: nothing behind it changes
    for p in away.iterdir():
        p.chmod(0o666)
    m._own_rights_start()
    assert {_mode(p) for p in away.iterdir()} == {0o666}


def test_a_chosen_folder_that_cant_be_read_and_a_relative_one(tmp_path, monkeypatch):
    m = ver.amdx
    _home_env(monkeypatch, m, tmp_path / "home")
    a, b = _chosen(tmp_path / "a"), _chosen(tmp_path / "b")
    monkeypatch.setenv("A4SX_CLI_DIR", str(a.d))
    monkeypatch.setattr(m, "__file__", str(b.d / "a4sx.py"))
    real = os.listdir
    with monkeypatch.context() as c:
        c.setattr(m.os, "listdir", lambda p=".": (_ for _ in ()).throw(PermissionError(13, "no"))
                  if str(p) == str(a.pyc) else real(p))
        m._own_rights_start()
    assert _mode(a.ours[1]) == 0o644 and _mode(a.pyc) == 0o777
    _check_chosen(b)                                                # the other folder is corrected all the same
    rel = _chosen(tmp_path / "rel")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("A4SX_CLI_DIR", "rel")
    m._own_rights_start()
    _check_chosen(rel, corrected=False)


def test_the_usual_folder_behind_a_link_is_not_a_chosen_one(tmp_path, monkeypatch):
    m = ver.amdx
    home = tmp_path / "home"
    c = _chosen(tmp_path / "away" / "cli")
    home.mkdir()
    (home / ".agent-mdx").symlink_to(tmp_path / "away")
    _home_env(monkeypatch, m, home)
    monkeypatch.setenv("A4SX_CLI_DIR", str(home / ".agent-mdx" / "cli"))
    monkeypatch.setattr(m, "__file__", str(home / ".agent-mdx" / "cli" / "a4sx.py"))
    m._own_rights_update()
    _check_chosen(c, corrected=False)


def test_a_checkout_and_the_ready_made_program_have_no_chosen_folder(tmp_path, monkeypatch):
    m = ver.amdx
    _home_env(monkeypatch, m, tmp_path / "home")
    f = _put(tmp_path / "src" / "cli" / "amdx.py")
    monkeypatch.setattr(m, "__file__", str(f))
    assert m._own_chosen_dirs() == []
    _put(f.parent / "a4sx.py")
    assert m._own_chosen_dirs() == [str(f.parent)]
    monkeypatch.setattr(m, "_frozen", lambda: True)
    assert m._own_chosen_dirs() == []
