"""Windows: whether the path of the ipc-proxy's own unix socket fits is checked before anything is made or started, and
the refusal is one plain sentence. CI has no Windows runner, so the paths are Windows' (ntpath) and pf_win is switched on;
on Windows itself the same tests run unchanged."""
from __future__ import annotations

import json
import ntpath
import os
import pathlib
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli/amdx.py", "amdx_win_sock_path", cache=False)
ipc = load_python_module(ROOT / "cli/ipc_proxy.py", "ipc_win_sock_path", cache=False)

ISLAND = "isl-abc123"
TEXT = ("The path of your profile folder is too long for a4sx on Windows: it has {} bytes, and at most {} are possible.")
RUN = "The path of the folder {} is too long for a4sx on Windows: it has {} bytes, and at most {} are possible."
IID = "ins_" + "0" * 32


def _home(size, start="C:\\Users\\"):
    """A profile path of exactly `size` bytes."""
    return start + "u" * (size - len(start.encode()))


def _sock(home, island=ISLAND):
    return f"{home}\\AppData\\Local\\a4sx-run\\a4sx-mesh\\{island}\\p-0123456789.sock"


#: the largest profile path for an island of the default's length, from the path itself
MAX = 107 - len(_sock("", ISLAND))


@pytest.fixture
def win(monkeypatch, tmp_path):
    """Set the profile's path; the config folder stays a real, empty one."""
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_load_config", lambda a=None: {"ipc": {"island": ISLAND}})

    def profile(home, local=None):
        monkeypatch.setenv("USERPROFILE", home)
        monkeypatch.setenv("LOCALAPPDATA", local or home + "\\AppData\\Local")
        monkeypatch.setattr(os, "path", ntpath)
    return profile


def _refusal(cfg):
    try:
        amdx._win_sock_path_check(cfg)
    except amdx.ConfigError as e:
        return str(e)
    return None


def test_the_limit_is_the_sockets_not_a_number_of_its_own():
    assert MAX == 45   # measured on Windows 11: 45 starts, 46 is "socket path too long"
    assert len(_sock(_home(MAX)).encode()) == 107 == ipc.SOCK_PATH_MAX


@pytest.mark.parametrize("home, want", [
    (_home(MAX), None),
    (_home(MAX + 1), TEXT.format(MAX + 1, MAX)),
    (_home(MAX - 1, "C:\\Users\\J\u00fcrg"), None),                             # the umlaut has two bytes: fits
    (_home(MAX + 1, "C:\\Users\\J\u00fcrg"), TEXT.format(MAX + 1, MAX)),         # 45 characters, 46 bytes
])
def test_bytes_count_not_characters(win, home, want):
    if "\u00fc" in home and want:
        assert len(home) == MAX and len(home.encode()) == MAX + 1
    win(home)
    assert _refusal({"ipc": {"island": ISLAND}}) == want


@pytest.mark.parametrize("island, most", [("isl-abc123", MAX), ("x", MAX + 9), ("i" * 20, MAX - 10)])
def test_the_maximum_follows_the_island(win, island, most):
    cfg = {"ipc": {"island": island}}
    win(_home(most))
    assert _refusal(cfg) is None
    win(_home(most + 1))
    assert _refusal(cfg) == TEXT.format(most + 1, most)


def test_an_island_not_made_yet_counts_with_the_defaults_length_and_isnt_made(win, tmp_path):
    win(_home(MAX))
    assert _refusal(None) is None
    win(_home(MAX + 1))
    assert _refusal(None) == TEXT.format(MAX + 1, MAX) and not list(tmp_path.iterdir())


def test_an_island_that_cant_be_read_is_left_to_the_launchs_own_report(win, monkeypatch):
    """The check comes before the tree check, so it neither says nor offers to repair anything about that file."""
    os.makedirs(os.path.join(amdx.CFG_DIR, "mesh"))
    path = ntpath.join(amdx.CFG_DIR, "mesh", "default-island")
    pathlib.Path(path).write_text("x\n")
    monkeypatch.setattr(amdx, "_a4sx_state_io", lambda *a, **k: pytest.fail("reported or repaired"))
    win(_home(MAX + 9))
    assert _refusal(None) is None                    # read: the short island leaves more room

    def denied(*a, **k):
        raise PermissionError(13, "Permission denied", path)
    monkeypatch.setattr(amdx, "pf_open_regular", denied)
    win(_home(MAX))
    assert _refusal(None) is None
    win(_home(MAX + 1))
    assert _refusal(None) == TEXT.format(MAX + 1, MAX)


def test_a_runtime_folder_outside_the_profile_never_blames_the_profile(win):
    far = "D:\\" + "l" * 80
    win("C:\\Users\\me", far)
    assert _refusal({"ipc": {"island": ISLAND}}) == RUN.format(far + "\\a4sx-run", 92, 68)
    for start in ("D:\\", "D:\\\u00fc"):   # the numbers are the named folder's: at most 68 fits, 69 doesn't, in bytes
        for over in (0, 1):
            for end in ("", "\\"):
                near = _home(59 + over, start)
                win("C:\\Users\\me", near + end)
                assert _refusal({"ipc": {"island": ISLAND}}) == (RUN.format(near + "\\a4sx-run", 69, 68) if over else None)
    win(_home(80), "D:\\l")   # a long profile that isn't used is no reason to refuse
    assert _refusal({"ipc": {"island": ISLAND}}) is None


def test_the_profile_is_found_in_other_letters_and_only_as_a_whole_folder():
    long = _home(60)
    for home in (long.upper(), long + "\\"):
        assert amdx._win_sock_path_why(home, "R", _sock(long)) == TEXT.format(60, MAX)
    run = long + "\\AppData\\Local\\a4sx-run"
    assert amdx._win_sock_path_why(long[:-3], run, _sock(long)) == RUN.format(run, 83, 68)


def test_nothing_is_checked_off_windows(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setenv("LOCALAPPDATA", "/" + "x" * 300)
    monkeypatch.setattr(amdx, "_win_sock_island", lambda cfg: pytest.fail("looked"))
    amdx._win_sock_path_check({})


# --- where it is asked: before anything is made or started -------------------------------------------------------------
class _Reached(Exception):
    pass


def _reached(*a, **k):
    raise _Reached


@pytest.mark.parametrize("flags, checked", [
    ({"cell": "bob"}, True), ({"new_cell": True}, True), ({"mesh": "msh_1"}, True), ({"join": "-"}, True),
    ({"ipc_proxy": "on"}, True), ({}, False), ({"cell": "bob", "explain": True}, False),
    ({"mesh": "msh_1", "preflight": True}, False)])
def test_a_launch_asks_first(win, flags, checked):
    win(_home(MAX))
    amdx._launch_sock_path_check(types.SimpleNamespace(**flags))
    win(_home(MAX + 1))
    if checked:
        with pytest.raises(SystemExit) as e:
            amdx._launch_sock_path_check(types.SimpleNamespace(**flags))
        assert e.value.code == "a4sx: " + TEXT.format(MAX + 1, MAX)
    else:
        amdx._launch_sock_path_check(types.SimpleNamespace(**flags))


def test_a_cells_launch_is_refused_before_its_code_is_read(win, monkeypatch):
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "127.0.0.1:9"})
    monkeypatch.setattr(amdx, "_pf_win_store_refusal", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", _reached)   # the next step of a cell's launch
    a = types.SimpleNamespace(cell="-", harness=None)
    win(_home(MAX))
    with pytest.raises(_Reached):
        amdx._cmd_launch(a)
    win(_home(MAX + 1))
    with pytest.raises(SystemExit) as e:
        amdx._cmd_launch(a)
    assert e.value.code == "a4sx: " + TEXT.format(MAX + 1, MAX)


def test_the_preflight_asks_before_it_looks_for_the_proxy(win, monkeypatch):
    monkeypatch.setattr(amdx, "_ipc_check_cwd", lambda *a: None)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", _reached)
    a, cfg = types.SimpleNamespace(agent_as="bob"), {"ipc": {"island": ISLAND}}
    win(_home(MAX))
    with pytest.raises(_Reached):
        amdx._ipc_preflight(a, cfg, "on", harness="grok")
    win(_home(MAX + 1))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_preflight(a, cfg, "on", harness="grok")
    assert str(e.value) == TEXT.format(MAX + 1, MAX)


def test_an_attached_cells_proxy_isnt_prepared_or_started(win, monkeypatch):
    """A start by the hook or the watch, which didn't come through `cell attach`."""
    monkeypatch.setattr(amdx, "_cell_attach_proxy_pre", lambda e: {"name": "bob", "proxy_path": "proxy"})
    monkeypatch.setattr(amdx, "_deploy_proxy_prepare", _reached)
    monkeypatch.setattr(amdx, "_cca_dir", amdx._cca_root)   # made nowhere: this profile doesn't exist
    win(_home(MAX))
    with pytest.raises(_Reached):
        amdx._cell_attach_proxy_argv({"instance_id": IID})
    win(_home(MAX + 1))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._cell_attach_proxy_argv({"instance_id": IID})
    assert str(e.value) == TEXT.format(MAX + 1, MAX)


def test_cell_attach_is_refused_before_anything_is_made(win, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_cca_host", lambda: (4242, "1"))
    monkeypatch.setattr(os, "makedirs", _reached)   # the next step: the state folder
    a = types.SimpleNamespace(json=True)
    win(_home(MAX))
    with pytest.raises(_Reached):
        amdx._cell_attach_run(a)
    win(_home(MAX + 1))
    assert amdx._cell_attach_run(a) != 0
    assert json.loads(capsys.readouterr().out)["say"] == [TEXT.format(MAX + 1, MAX)]


@pytest.mark.parametrize("state", ["", "D:\\" + "s" * 120])
def test_the_state_folders_length_refuses_no_attach(win, monkeypatch, state):
    """No socket lies below the state folder on Windows. The same folders are too long elsewhere (#3842)."""
    monkeypatch.setenv("XDG_STATE_HOME", state)
    monkeypatch.setattr(amdx, "_cca_dir", amdx._cca_root)   # made nowhere: these folders don't exist
    win(_home(MAX))
    assert amdx._cell_attach_too_long() is None
    monkeypatch.setattr(amdx, "_deploy_identity", _reached)
    with pytest.raises(_Reached):   # past the check at the proxy's start
        amdx._deploy_proxy_prepare(amdx._cell_attach_proxy_dir(IID), "bob", "proxy")
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setenv("XDG_STATE_HOME", state or _home(MAX) + "\\AppData\\Local")
    assert "XDG_STATE_HOME" in amdx._cell_attach_too_long()


def test_a_deployed_cell_asks_for_the_proxys_socket_and_its_own_folders(win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_identity", _reached)
    local = _home(MAX) + "\\AppData\\Local"
    fits = 107 - len(f"{local}\\a4sx\\deploy\\\\run\\update.sock")
    win(_home(MAX))
    for d in (f"{local}\\a4sx\\deploy\\" + "n" * fits, f"{local}\\a4sx\\attach\\p\\" + "0" * 16):
        with pytest.raises(_Reached):   # past the check
            amdx._deploy_proxy_prepare(d, "bob", "proxy")
    with pytest.raises(amdx.ConfigError, match=r"the cell's folder is too long for its sockets \(108 bytes, at most 107\)"):
        amdx._deploy_proxy_prepare(f"{local}\\a4sx\\deploy\\" + "n" * (fits + 1), "bob", "proxy")
    win(_home(MAX + 1))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._deploy_proxy_prepare("C:\\d", "bob", "proxy")
    assert str(e.value) == TEXT.format(MAX + 1, MAX)


def test_a_deployed_cells_proxy_opens_its_socket_below_this_profile(win, monkeypatch, tmp_path):
    """Why deploy asks at all: the cell runs on this computer as this account, and its proxy gets no --registry, so its
    socket is the default registry's below LOCALAPPDATA, the very one the check looks at."""
    monkeypatch.setattr(amdx, "_deploy_proxy_pre", lambda cell: {"name": "bob", "cfg": {"ipc": {"island": ISLAND}},
                                                                 "proxy_path": "proxy"})
    for name in ("_deploy_proxy_prepare", "_ipc_recheck"):
        monkeypatch.setattr(amdx, name, lambda *a: None)
    monkeypatch.setattr(amdx, "_ipc_proxy_argv", lambda p: [p])
    monkeypatch.setattr(amdx, "_mesh_launch_parts", lambda pre, base, *a: (base, (), None))
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc, "win_runtime_base", lambda: ipc._win_local() + "\\a4sx-run")
    win(_home(MAX))
    argv, _ = amdx._deploy_proxy_argv("C:\\d", {}, "e", "k")
    assert "--registry" not in argv
    reg = ipc.default_registry(argv[argv.index("--island") + 1])[0]
    assert f"{reg}\\p-0123456789.sock" == _sock(_home(MAX))


# --- the proxy's own guard ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("windows", [True, False])
def test_the_guard_counts_cc_socks_only_where_sockets_are_made_there(monkeypatch, tmp_path, capsys, windows):
    monkeypatch.setattr(ipc, "pf_win", lambda: windows)
    monkeypatch.setattr(ipc, "pf_mac", lambda: False)
    monkeypatch.setattr(ipc, "pf_uid", lambda: 1000)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "own"))
    cfg, state = tmp_path / "cfg", tmp_path / "state"
    rt = tmp_path / ("r" * max(1, 100 - len(str(tmp_path))))
    for d in (cfg, rt):
        d.mkdir()
    (cfg / ipc.OVERLAY_MARKER).write_text("Iaid\n")
    (rt / ipc.HRUN_MARKER).write_text("Iaid\n")
    if windows:
        assert ipc.guard_isolation(str(cfg), str(rt), str(state), "Iaid", ["s" * 107])[1] == os.path.realpath(rt)
        with pytest.raises(SystemExit):   # the socket it does make still counts
            ipc.guard_isolation(str(cfg), str(rt), str(state), "Iaid", ["s" * 108])
    else:
        with pytest.raises(SystemExit):
            ipc.guard_isolation(str(cfg), str(rt), str(state), "Iaid", ["s" * 107])
    assert "is longer than 107 bytes" in capsys.readouterr().err


def _mesh_side(monkeypatch, home, island):
    """What a cell's proxy with this profile hands its mesh, and the mesh's own way to a socket's path."""
    base = home + "\\AppData\\Local\\a4sx-run"
    got = {}
    monkeypatch.setattr(ipc, "MeshMode", lambda host, mc: got.update(mc) or types.SimpleNamespace(
        start=lambda: None, iid="", ident=types.SimpleNamespace(dir=home)))
    monkeypatch.setattr(ipc, "Unsent", lambda *a: None)
    p = types.SimpleNamespace(conf={"mesh": {}}, agent="cella", island=island,
                              reg=types.SimpleNamespace(path=f"{base}\\a4sx-mesh\\{island}", base=base))
    ipc.Proxy.start_mesh(p)
    m = types.SimpleNamespace(island=island, island_dir=got["island_dir"], island_short=got.get("island_short"))
    return base, lambda mesh, iid: ipc.MeshMode_real.island_sock_path(m, mesh, iid)


@pytest.fixture
def real_mesh(monkeypatch):
    monkeypatch.setattr(ipc, "MeshMode_real", ipc.MeshMode, raising=False)
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc, "pf_mac", lambda: False)


@pytest.mark.parametrize("island", ["x", "xy", ISLAND, "i" * 48])
def test_whoever_passes_the_check_can_open_the_meshs_socket_too(win, monkeypatch, real_mesh, island):
    """The check measures the proxy's own socket. The one for cells of a mesh on this computer had a longer path and no
    check: with a profile path of 32 characters it couldn't be opened, and only the log said so."""
    most = 107 - len(_sock("", island))
    for size in range(9, most + 1):
        home = _home(size)
        win(home)
        assert _refusal({"ipc": {"island": island}}) is None
        base, path = _mesh_side(monkeypatch, home, island)
        a = path("msh_a", IID)
        assert len(a.encode()) <= 107 and a.startswith(base + "\\") and a == path("msh_a", IID)
        assert len({a, path("msh_b", IID), path("msh_a", "ins_" + "1" * 32)}) == 3
    win(_home(most + 1))
    assert _refusal({"ipc": {"island": island}})


def test_a_path_that_fits_stays_where_older_versions_look_for_it(win, monkeypatch, real_mesh):
    for size, short in ((31, False), (32, True)):
        base, path = _mesh_side(monkeypatch, _home(size), ISLAND)
        assert path("msh_a", IID).replace("/", "\\").startswith(base + ("\\m\\" if short else f"\\a4sx-mesh\\{ISLAND}\\m\\"))


def test_two_islands_never_share_a_socket_in_the_shorter_place(win, monkeypatch, real_mesh):
    paths = {_mesh_side(monkeypatch, _home(40), i)[1]("msh_a", IID) for i in ("isl-abc123", "isl-abc124")}
    assert len(paths) == 2


def test_off_windows_nothing_changes(monkeypatch, real_mesh):
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    base, path = _mesh_side(monkeypatch, "/" + "u" * 45, ISLAND)
    assert len(path("msh_a", IID)) > 107 and "a4sx-mesh" in path("msh_a", IID)
