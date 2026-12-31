"""Cell self-update S1a (a4sx-protocol §43, v0.12.16): the versioned
install layout, the start entry (design D9), the per-cell pin and the migration of today's single-file install.

The start entry is tested in process: its source (amdx.SU_START_ENTRY_PY) is loaded as a module and its main() runs
with a stub child runner, never a real child with a fake session env."""
from __future__ import annotations

import ast
import re
import hashlib
import json
import os
import pathlib
import stat
import sys
import types

import pytest
from tests._builders import load_python_module

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_selfupdate_s1a", cache=False)

SIB = b"#!/usr/bin/env python3\nprint('ipc proxy')\n"
SIB_SHA = hashlib.sha256(SIB).hexdigest()


def _cli(version: str, sib_sha: str = SIB_SHA) -> bytes:
    return f'#!/usr/bin/env python3\n__version__ = "{version}"\nIPC_PROXY_SHA = "{sib_sha}"\n'.encode()


@pytest.fixture
def home(monkeypatch, tmp_path):
    """A temp home: data, state and cache roots all inside tmp_path; Linux."""
    monkeypatch.setattr(sys, "platform", "linux")
    for var, sub in (("XDG_DATA_HOME", "data"), ("XDG_STATE_HOME", "state"), ("XDG_CACHE_HOME", "cache")):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(var, str(tmp_path / sub))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return types.SimpleNamespace(root=tmp_path / "data" / "a4sx", state=tmp_path / "state", tmp=tmp_path)


@pytest.fixture
def entry():
    return amdx._su_entry()


@pytest.fixture
def install(home):
    """Today's single-file install: ~/.agent-mdx/cli/a4sx.py and its ipc_proxy.py sibling."""
    d = home.tmp / "install"
    d.mkdir()
    (d / "a4sx.py").write_bytes(_cli("0.59.166"))
    (d / "ipc_proxy.py").write_bytes(SIB)
    return d


def _copy(home, version="0.59.166", cli=None):
    return amdx._su_new_copy(str(home.root), version, {"a4sx.py": cli or _cli(version), "ipc_proxy.py": SIB},
                             "staged")


# --- the layout per OS ------------------------------------------------------------------------------------------

def test_root_on_linux_and_macos_is_the_xdg_data_dir(home, monkeypatch):
    assert amdx._su_root() == str(home.root)
    monkeypatch.setattr(sys, "platform", "darwin")
    assert amdx._su_root() == str(home.root)
    monkeypatch.delenv("XDG_DATA_HOME")
    assert amdx._su_root() == os.path.join(str(home.tmp / "home"), ".local", "share", "a4sx")
    monkeypatch.setenv("XDG_DATA_HOME", "relative/dir")            # a relative XDG value is ignored, as the spec says
    assert amdx._su_root() == os.path.join(str(home.tmp / "home"), ".local", "share", "a4sx")


def test_root_on_windows_is_the_deploy_root_with_its_own_copies_folder(home, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(home.tmp / "lad"))
    assert amdx._su_root() == amdx._deploy_a4sx_root() == os.path.join(str(home.tmp / "lad"), "a4sx")
    assert amdx.SU_COPIES_DIR == "copies" and amdx.SU_COPIES_DIR not in ("versions", amdx.DEPLOY_CURRENT_FILE)


@pytest.mark.parametrize("plat", ["linux", "darwin", "win32"])
def test_the_start_entry_finds_the_pin_where_the_cli_writes_it(home, entry, monkeypatch, plat):
    monkeypatch.setattr(sys, "platform", plat)
    monkeypatch.setenv("LOCALAPPDATA", str(home.tmp / "lad"))
    assert entry.pin_path("cell01") == amdx._su_pin_path("cell01") == os.path.join(
        amdx._ipc_state_dir("cell01"), "self-update.json")
    monkeypatch.delenv("XDG_STATE_HOME")
    assert entry.pin_path("cell01") == amdx._su_pin_path("cell01")


@pytest.mark.parametrize("bad", ["", "Cell", "../x", "a/b", "-x", "x" * 49, None])
def test_a_bad_cell_name_names_no_pin(entry, bad):
    with pytest.raises(ValueError):
        entry.pin_path(bad)
    with pytest.raises(ValueError):
        amdx._su_pin_path(bad)


# --- versions (§43.1) -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("v,ok", [("0.59.166", True), ("1.2.3-rc.1+b.5", True), ("1.2.3-0a", True), ("10.0.0", True),
                                  ("01.2.3", False), ("1.2", False), ("1.2.3-", False), ("1.2.3-01", False),
                                  ("1.2.3-RC1", False), ("v1.2.3", False), ("1.2.3 ", False), ("1.2.3\n", False),
                                  ("1.2.3-" + "a" * 27, False), ("latest", False), (None, False)])
def test_versions_follow_the_section_43_1_grammar(entry, v, ok):
    assert entry.version_ok(v) is ok


# --- copies -----------------------------------------------------------------------------------------------------

def test_a_copy_is_a_new_private_folder_with_its_hashes(home, entry):
    a = _copy(home)
    b = _copy(home)
    assert a["id"] != b["id"] and a["id"].startswith("0.59.166_") and entry.ID_RE.match(a["id"])
    assert a["files"] == {"a4sx.py": hashlib.sha256(_cli("0.59.166")).hexdigest(), "ipc_proxy.py": SIB_SHA}
    d = home.root / "copies" / a["id"]
    assert sorted(p.name for p in d.iterdir()) == ["a4sx.py", "copy.json", "ipc_proxy.py"]
    assert json.loads((d / "copy.json").read_text()) == {"format": 1, "version": "0.59.166", "source": "staged",
                                                         "files": a["files"]}
    for p in (home.root, home.root / "copies", d):
        assert stat.S_IMODE(p.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "a4sx.py").stat().st_mode) == 0o600
    assert entry.copy_path(str(home.root), a) == str(d / "a4sx.py")
    assert not [p for p in (home.root / "copies").iterdir() if p.name.startswith(".tmp-")]


def test_a_failed_write_leaves_no_copy_behind(home, monkeypatch):
    real = amdx.pf_create_private
    calls = []

    def flaky(p):
        calls.append(p)
        if len(calls) == 2:
            raise OSError(28, "No space left on device")
        return real(p)
    monkeypatch.setattr(amdx, "pf_create_private", flaky)
    with pytest.raises(amdx.SuError) as ei:
        _copy(home)
    assert ei.value.args == ("stage_failed",) and list((home.root / "copies").iterdir()) == []


def test_a_failed_rename_leaves_no_copy_behind(home, monkeypatch):
    def no_rename(a, b):
        raise OSError(13, "Permission denied")
    monkeypatch.setattr(amdx.os, "rename", no_rename)
    with pytest.raises(amdx.SuError):
        _copy(home)
    assert list((home.root / "copies").iterdir()) == []


@pytest.mark.parametrize("files", [{"a4sx.py": b"x"}, {"a4sx.py": b"x", "ipc_proxy.py": b"y", "evil.py": b"z"}])
def test_a_copy_has_exactly_the_two_files(home, files):
    with pytest.raises(ValueError):
        amdx._su_new_copy(str(home.root), "0.59.166", files, "staged")


def test_a_copy_with_a_bad_version_or_source_is_refused(home):
    for v, src in (("../0.1.0", "staged"), ("latest", "staged"), ("0.59.166", "peer")):
        with pytest.raises(ValueError):
            amdx._su_new_copy(str(home.root), v, {"a4sx.py": b"x", "ipc_proxy.py": b"y"}, src)


def test_copies_that_changed_or_are_links_are_never_started(home, entry, tmp_path):
    c = _copy(home)
    d = home.root / "copies" / c["id"]
    root = str(home.root)
    assert entry.copy_path(root, c)
    (d / "ipc_proxy.py").write_bytes(SIB + b"#")
    assert entry.copy_path(root, c) is None
    (d / "ipc_proxy.py").write_bytes(SIB)
    os.link(d / "a4sx.py", tmp_path / "elsewhere.py")             # a hard link: another name for the file
    assert entry.copy_path(root, c) is None
    os.unlink(tmp_path / "elsewhere.py")
    assert entry.copy_path(root, c)
    other = _copy(home, "0.59.167")
    os.rename(d, tmp_path / "moved")
    os.symlink(tmp_path / "moved", d)                               # the copy folder as a link
    assert entry.copy_path(root, c) is None
    assert entry.copy_path(root, other)
    forged = dict(c, id="0.59.170_" + c["id"].split("_")[1])        # the id must name the version
    assert entry.copy_path(root, forged) is None


def test_a_reparse_point_is_not_plain(entry, monkeypatch, tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"x")
    assert entry.plain(str(f))
    real = os.lstat

    def lstat(p, *a, **k):
        st = real(p, *a, **k)
        return types.SimpleNamespace(st_mode=st.st_mode, st_nlink=1, st_file_attributes=0x400)
    monkeypatch.setattr(entry.os, "lstat", lstat)
    assert not entry.plain(str(f)) and not entry.plain(str(tmp_path), True)


def test_the_install_lock_is_held_around_writes(home, monkeypatch):
    held = []
    real = amdx.pf_lock
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True: (held.append(fd), real(fd, blocking)))
    with amdx._SuInstallLock(str(home.root)):
        fd = os.open(home.root / "install.lock", os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                real(fd, blocking=False)                            # another cell's write waits here
        finally:
            os.close(fd)
    assert len(held) == 1
    assert stat.S_IMODE((home.root / "install.lock").stat().st_mode) == 0o600
    amdx._su_start_entry_ensure(str(home.root))
    assert len(held) == 2


def test_a_root_that_others_can_open_is_refused(home):
    home.root.mkdir(mode=0o755)
    os.chmod(home.root, 0o755)
    with pytest.raises(amdx.SuError) as ei:
        _copy(home)
    assert ei.value.args == ("not_private",)
    with pytest.raises(amdx.SuError) as ei:
        amdx._su_start_entry_ensure(str(home.root))
    assert ei.value.args == ("not_private",)


# --- the start entry file (D9) ----------------------------------------------------------------------------------

def test_the_start_entry_is_written_once_and_never_rewritten(home):
    p = home.root / "start-entry.py"
    assert amdx._su_start_entry_ensure(str(home.root)) == "written"
    assert p.read_bytes() == amdx.SU_START_ENTRY_PY.encode() and stat.S_IMODE(p.stat().st_mode) == 0o600
    assert amdx._su_start_entry_ensure(str(home.root)) == "current"
    p.write_bytes(b"# an older start entry\n")
    assert amdx._su_start_entry_ensure(str(home.root)) == "differs"
    assert p.read_bytes() == b"# an older start entry\n"           # never rewritten


def test_the_start_entry_is_small_stdlib_only_and_ascii():
    src = amdx.SU_START_ENTRY_PY
    assert "PENDING" not in src                                     # no pending text ships
    stamp = "# tester-approved (cell01, 2026-12-16), verbatim — a4sx msg 9d3d868e\nTEXT_BOTH_FAILED = "
    assert stamp in src                                             # the house stamp of text 6
    assert all(ln.isascii() for ln in src.splitlines() if not ln.startswith("# tester-approved"))
    assert len(src.encode()) < 32 * 1024                            # S1d-2a: + the commit watch, TokenElevation
    tree = ast.parse(src)
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert mods <= {"hashlib", "json", "os", "re", "signal", "stat", "subprocess", "sys", "time", "fcntl", "msvcrt",
                    "ctypes", "threading"}                          # stdlib only
    assert "current" not in src                                    # D9: it never resolves a `current` pointer


def test_the_start_entry_compiles_as_its_own_file(home, entry):
    amdx._su_start_entry_ensure(str(home.root))
    code = (home.root / "start-entry.py").read_text()
    m = types.ModuleType("se")
    m.__file__ = str(home.root / "start-entry.py")
    exec(compile(code, m.__file__, "exec"), m.__dict__)
    assert m.FORMAT == entry.FORMAT == 1 and m.PIN_FILE == entry.PIN_FILE


def test_neither_update_path_writes_the_start_entry():
    src = CLI_FILE.read_text(encoding="utf-8")
    body = src[src.index("\ndef cmd_update("):src.index("\nA4SX_DOCTOR_OUTSIDE = ")]
    upd = body[:body.index("# --- cell self-update")]
    assert "_su_" not in upd and "SU_START_ENTRY" not in upd


# --- the pin ----------------------------------------------------------------------------------------------------

def _nogen(pin):
    """A pin without the generation S1d gives every CLI write (compared by content here)."""
    return {k: v for k, v in pin.items() if k != "gen"} if isinstance(pin, dict) else pin


def _pin(run, nxt=None, tries=0, rb=()):
    return {"format": 1, "run": run, "next": nxt, "tries_left": tries, "previous": None, "rolled_back": list(rb)}


def test_pin_round_trip_and_init(home):
    c = _copy(home)
    assert amdx._su_pin_read("cell01") == ("none", None)
    pin = amdx._su_pin_init("cell01", c)
    assert _nogen(pin) == _pin(c) and re.fullmatch("[0-9a-f]{16}", pin["gen"])   # S1d: every write's generation
    p = pathlib.Path(amdx._su_pin_path("cell01"))
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(p.parent.stat().st_mode) == 0o700
    assert amdx._su_pin_read("cell01") == ("ok", pin)
    other = _copy(home, "0.59.167")
    assert amdx._su_pin_init("cell01", other) == pin                # an existing pin is kept
    assert amdx._su_pin_read("cell02") == ("none", None)            # per cell


def test_a_pin_that_cant_be_read_is_never_overwritten_by_init(home):
    c = _copy(home)
    p = pathlib.Path(amdx._su_pin_path("cell01"))
    p.parent.mkdir(parents=True, mode=0o700)
    p.write_bytes(b"{not json")
    assert amdx._su_pin_read("cell01") == ("unsafe", None)          # 0644: not private
    p.chmod(0o600)
    assert amdx._su_pin_read("cell01") == ("bad", None)
    with pytest.raises(amdx.SuError):
        amdx._su_pin_init("cell01", c)
    assert p.read_bytes() == b"{not json"


def _good(home):
    return _copy(home)


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(format=2),
    lambda p: p.update(run=None),
    lambda p: p.update(tries_left=2),
    lambda p: p.update(tries_left=1),                               # tries left without a copy to try
    lambda p: p.update(rolled_back="0.1.0"),
    lambda p: p.update(rolled_back=["latest"]),
    lambda p: p.update(rolled_back=["0.1.0"] * 65),
    lambda p: p["run"].update(version="0.59.170"),                  # the id names another version
    lambda p: p["run"].update(id="../x_0123456789ab"),
    lambda p: p["run"]["files"].update({"evil.py": "0" * 64}),
    lambda p: p["run"]["files"].pop("ipc_proxy.py"),
    lambda p: p["run"]["files"].update({"a4sx.py": "ABC"}),
    lambda p: p.update(next={"id": "x"}),
])
def test_malformed_pins_are_refused(home, entry, mutate):
    pin = json.loads(json.dumps(_pin(_good(home))))
    mutate(pin)
    assert entry.pin_parse(json.dumps(pin).encode()) is None
    with pytest.raises(ValueError):
        amdx._su_pin_write("cell01", pin)


def test_unknown_pin_keys_are_kept(home, entry):
    pin = dict(_pin(_good(home)), later={"x": 1})
    assert entry.pin_parse(json.dumps(pin).encode()) == pin


def test_a_pin_that_is_a_link_is_bad(home, entry, tmp_path):
    amdx._su_pin_init("cell01", _good(home))
    p = pathlib.Path(amdx._su_pin_path("cell01"))
    os.rename(p, tmp_path / "real.json")
    os.symlink(tmp_path / "real.json", p)
    assert entry.pin_load(str(p)) == ("bad", None)


# --- the start entry's decision and the one-try rule (§43.7 step 5, F1, D1) ---------------------------------------

def test_decision_table(home, entry):
    a, b = _good(home), _copy(home, "0.59.167")
    assert entry.decide(None) == ("default", None)
    assert entry.decide(_pin(a)) == ("run", a)
    assert entry.decide(_pin(a, b, 1)) == ("try", b)
    assert entry.decide(_pin(a, b, 0)) == ("rollback", b)


class Runner:
    """Stands in for run_child: records what was started, and can play the started copy (commit, crash)."""

    def __init__(self, on=None, rc=0):
        self.started, self.on, self.rc = [], on or {}, rc

    def __call__(self, path, args, stops=None):
        self.started.append((path, list(args)))
        self.stops = stops
        act = self.on.get(path)
        if act:
            return act()
        return self.rc


def _main(home, entry, runner, args=("launch", "--cell", "cell01")):
    return entry.main(["--cell", "cell01", "--default", "/inst/a4sx.py", "--"] + list(args), root=str(home.root),
                      runner=runner, home=str(home.state))


def test_no_pin_runs_todays_install_unchanged(home, entry):
    r = Runner(rc=75)
    assert _main(home, entry, r) == 75
    assert r.started == [("/inst/a4sx.py", ["launch", "--cell", "cell01"])]
    assert not os.path.exists(amdx._su_pin_path("cell01"))


def test_an_unreadable_pin_runs_the_default(home, entry):
    p = pathlib.Path(amdx._su_pin_path("cell01"))
    p.parent.mkdir(parents=True, mode=0o700)
    p.write_bytes(b"[]")
    p.chmod(0o600)
    r = Runner()
    assert _main(home, entry, r) == 0 and r.started[0][0] == "/inst/a4sx.py"


def test_a_pinned_cell_runs_its_own_copy(home, entry):
    a = _good(home)
    amdx._su_pin_init("cell01", a)
    r = Runner(rc=3)
    assert _main(home, entry, r) == 3
    assert r.started == [(entry.copy_path(str(home.root), a), ["launch", "--cell", "cell01"])]


def test_a_copy_that_crashes_before_its_commit_is_started_once_then_the_previous(home, entry):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 1))
    pa, pb = entry.copy_path(str(home.root), a), entry.copy_path(str(home.root), b)
    seen = []

    def crash():
        seen.append(_nogen(amdx._su_pin_read("cell01")[1])["tries_left"])   # the try was used up before the start
        return 1
    r = Runner(on={pb: crash}, rc=0)
    assert _main(home, entry, r) == 0
    assert [p for p, _ in r.started] == [pb, pa] and seen == [0]
    after = _nogen(amdx._su_pin_read("cell01")[1])
    assert after["next"] is None and after["tries_left"] == 0 and after["run"] == a
    assert after["rolled_back"] == ["0.59.167"]
    r2 = Runner()                                                   # the next start: never the failed copy again
    _main(home, entry, r2)
    assert [p for p, _ in r2.started] == [pa]


def test_a_try_started_a_second_time_without_a_commit_rolls_back_without_starting_it(home, entry):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 0))                     # e.g. the supervisor restarted after a crash
    r = Runner()
    _main(home, entry, r)
    assert [p for p, _ in r.started] == [entry.copy_path(str(home.root), a)]
    assert _nogen(amdx._su_pin_read("cell01")[1])["rolled_back"] == ["0.59.167"]


def test_a_committed_try_is_not_rolled_back(home, entry):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 1))
    pb = entry.copy_path(str(home.root), b)

    def commit():                                                   # what the new copy does after its start checks
        amdx._su_pin_write("cell01", dict(_pin(b), previous=a))
        return 75
    r = Runner(on={pb: commit})
    assert _main(home, entry, r) == 75
    assert [p for p, _ in r.started] == [pb]
    assert _nogen(amdx._su_pin_read("cell01")[1]) == dict(_pin(b), previous=a)


def test_a_try_whose_files_changed_is_never_started(home, entry):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 1))
    (home.root / "copies" / b["id"] / "a4sx.py").write_bytes(b"tampered")
    r = Runner()
    _main(home, entry, r)
    assert [p for p, _ in r.started] == [entry.copy_path(str(home.root), a)]
    assert _nogen(amdx._su_pin_read("cell01")[1])["next"] is None


def test_a_run_copy_whose_files_changed_is_never_started(home, entry, capsys):
    a = _good(home)
    amdx._su_pin_init("cell01", a)
    (home.root / "copies" / a["id"] / "ipc_proxy.py").write_bytes(b"tampered")
    r = Runner()
    assert _main(home, entry, r) == entry.RC_RUN_CHANGED == 3 and r.started == []
    assert capsys.readouterr().err == (                             # its text
        "The files of the a4sx version this cell runs were changed after they were installed, so a4sx didn't start "
        "them. Install a4sx again with `a4sx update` in a normal terminal, then start the cell.\n")


def test_when_both_copies_fail_text_6_is_shown(home, entry, capsys):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 1))
    (home.root / "copies" / a["id"] / "a4sx.py").write_bytes(b"tampered")
    pb = entry.copy_path(str(home.root), b)
    r = Runner(on={pb: lambda: 1})
    assert _main(home, entry, r) == 1 and [p for p, _ in r.started] == [pb]
    assert capsys.readouterr().err == ("a4sx couldn't start the new version or the previous one. Start the cell by "
                                       "hand with `a4sx launch --cell cell01`.\n")


@pytest.mark.parametrize("argv", [[], ["--cell", "cell01"], ["--cell", "Bad", "--default", "/x", "--"],
                                  ["--cell", "cell01", "--default", "", "--"],
                                  ["--default", "/x", "--cell", "cell01", "--"],
                                  ["--cell", "cell01", "--default", "/x", "launch"]])
def test_bad_arguments_start_nothing(home, entry, argv, capsys):
    r = Runner()
    assert entry.main(argv, root=str(home.root), runner=r, home=str(home.state)) == entry.RC_USAGE == 2
    # S1d-1: its text where the cell's name can be told, else none
    said = entry.TEXT_USAGE.format(name="cell01") + "\n" if argv[:1] == ["--cell"] and argv[1] == "cell01" else ""
    assert r.started == [] and capsys.readouterr().err == said


def test_run_child_runs_the_copy_isolated_with_the_same_python(entry, monkeypatch):
    got = {}

    class P:
        def __init__(self, cmd, close_fds=False):
            got["cmd"], got["close_fds"] = cmd, close_fds

        def wait(self):
            return 7
    monkeypatch.setattr(entry.subprocess, "Popen", P)
    assert entry.run_child("/r/copies/x/a4sx.py", ["launch", "--cell", "c"], entry.Stops()) == 7
    assert got == {"cmd": [sys.executable, "-I", "/r/copies/x/a4sx.py", "launch", "--cell", "c"], "close_fds": True}


# --- migration of today's single-file install (D8) --------------------------------------------------------------

def test_migration_records_todays_install_as_a_manual_copy(home, install, entry):
    before = {p.name: p.read_bytes() for p in install.iterdir()}
    c = amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py"))
    assert c["version"] == "0.59.166" and c["files"] == {"a4sx.py": hashlib.sha256(_cli("0.59.166")).hexdigest(),
                                                          "ipc_proxy.py": SIB_SHA}
    meta = json.loads((home.root / "copies" / c["id"] / "copy.json").read_text())
    assert meta["source"] == "manual"
    assert {p.name: p.read_bytes() for p in install.iterdir()} == before    # the install itself is untouched
    assert amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py")) == c   # reused, not copied again
    (install / "a4sx.py").write_bytes(_cli("0.59.167"))                    # `a4sx update` ran meanwhile
    d = amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py"))
    assert d["id"] != c["id"] and d["version"] == "0.59.167"


def test_migration_never_reuses_a_staged_copy_or_a_changed_one(home, install):
    s = _copy(home)                                                 # staged, same bytes
    c = amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py"))
    assert c["id"] != s["id"]
    (home.root / "copies" / c["id"] / "ipc_proxy.py").write_bytes(b"tampered")
    d = amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py"))
    assert d["id"] not in (c["id"], s["id"])


def test_migration_takes_the_sibling_from_the_cache_when_not_beside_the_cli(home, install):
    os.unlink(install / "ipc_proxy.py")
    cache = home.tmp / "cache" / "a4sx"
    cache.mkdir(parents=True)
    (cache / f"ipc_proxy-{SIB_SHA}.py").write_bytes(SIB)
    assert amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py"))["files"]["ipc_proxy.py"] == SIB_SHA


@pytest.mark.parametrize("why", ["no_sibling", "wrong_sibling", "no_version", "no_pin_line"])
def test_migration_refusals(home, install, why):
    if why == "no_sibling":
        os.unlink(install / "ipc_proxy.py")
    elif why == "wrong_sibling":
        (install / "ipc_proxy.py").write_bytes(SIB + b"#")
    elif why == "no_version":
        (install / "a4sx.py").write_bytes(b'IPC_PROXY_SHA = "%s"\n' % SIB_SHA.encode())
    else:
        (install / "a4sx.py").write_bytes(b'__version__ = "0.59.166"\n')
    with pytest.raises(amdx.SuError) as ei:
        amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py"))
    assert ei.value.args[0] == ("no_version" if why == "no_version" else "no_sibling")
    assert not (home.root / "copies").exists() or list((home.root / "copies").iterdir()) == []


def test_migration_is_refused_in_a_source_checkout(home):
    assert amdx._cli_in_source_checkout()                           # these tests run from the repo
    with pytest.raises(amdx.SuError) as ei:
        amdx._su_migrate_manual(str(home.root))
    assert ei.value.args == ("checkout",)


def test_migrate_then_pin_then_start(home, install, entry):
    c = amdx._su_migrate_manual(str(home.root), str(install / "a4sx.py"))
    amdx._su_pin_init("cell01", c)
    r = Runner()
    _main(home, entry, r)
    assert r.started[0][0] == str(home.root / "copies" / c["id"] / "a4sx.py")
    assert (home.root / "copies" / c["id"] / "a4sx.py").read_bytes() == (install / "a4sx.py").read_bytes()


def test_two_cells_keep_their_own_copies(home, entry):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_init("cell01", a)
    amdx._su_pin_init("cell02", a)
    amdx._su_pin_write("cell02", dict(_pin(b), previous=a))         # the review committed 0.59.167
    r = Runner()
    _main(home, entry, r)
    assert r.started[0][0] == entry.copy_path(str(home.root), a)    # the review still runs its own copy


# --- Windows and macOS ------------------------------------------------------------------------------------------

def test_windows_layout_pin_and_copies(monkeypatch, tmp_path):
    from tests.test_windows_native import amdx as wamdx, FakeAcl, ME  # noqa: F401
    acl = FakeAcl()
    monkeypatch.setattr(sys, "platform", "win32")
    for name, fn in (("_pf_win_user_sid", lambda: ME), ("_pf_win_read_acl", acl.read),
                     ("_pf_win_set_dacl", acl.set_dacl), ("_pf_win_create_dir", acl.create_dir),
                     ("_pf_win_create_file", acl.create_file), ("_pf_win_account_info", acl.account),
                     ("_PF_ADMIN_MEMBER", {}), ("pf_lock", lambda fd, blocking=True: None)):
        monkeypatch.setattr(wamdx, name, fn)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    (tmp_path / "lad").mkdir()
    monkeypatch.setattr(wamdx._su_entry().FileLock, "_try", lambda self: True)   # msvcrt.locking on the real thing
    monkeypatch.setattr(wamdx._su_entry(), "elevated", lambda: False)   # S1d-2: the token check (shell32) as a user's
    root = wamdx._su_root()
    assert root == str(tmp_path / "lad" / "a4sx")
    c = wamdx._su_new_copy(root, "0.59.166", {"a4sx.py": _cli("0.59.166"), "ipc_proxy.py": SIB}, "staged")
    made = {p for p, _ in acl.made}
    d = os.path.join(root, "copies", c["id"])
    assert {root, os.path.join(root, "copies")} <= made                       # private from the moment they exist
    assert os.path.join(os.path.dirname(d), ".tmp-" + c["id"]) in made         # the folder renamed into place
    assert os.path.join(os.path.dirname(d), ".tmp-" + c["id"], "a4sx.py") in made
    wamdx._su_pin_init("cell01", c)
    pin = wamdx._su_pin_path("cell01")
    assert pin == os.path.join(str(tmp_path / "lad"), "a4sx", "agents", "cell01", "state", "self-update.json")
    e = wamdx._su_entry()
    assert e.pin_path("cell01") == pin
    assert wamdx._su_start_entry_ensure(root) == "written"
    r = Runner()
    e.main(["--cell", "cell01", "--default", "x", "--", "cell", "run"], root=root, runner=r, stops=e.Stops())
    assert r.started == [(os.path.join(d, "a4sx.py"), ["cell", "run"])]
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "someone-else"))      # nit 4: outside this user's profile
    r = Runner()
    assert e.main(["--cell", "cell01", "--default", "x", "--", "cell", "run"], root=root, runner=r,
                  stops=e.Stops()) == e.RC_NOT_PRIVATE and r.started == []


def test_macos_layout_and_pin(home, entry, monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    c = _good(home)
    amdx._su_pin_init("cell01", c)
    assert amdx._su_pin_path("cell01") == entry.pin_path("cell01")
    r = Runner()
    _main(home, entry, r)
    assert r.started[0][0] == str(home.root / "copies" / c["id"] / "a4sx.py")


# --- inert: nothing a person runs reaches this block yet ----------------------------------------------------------

SU_NAMES = {"_su_entry", "_su_root", "_su_pin_path", "_su_private_dir", "_su_copies_dir", "_SuInstallLock",
            "_su_fsync_dir", "_su_new_copy", "_su_copies", "_su_migrate_manual", "_su_pin_read", "_su_pin_write",
            "_su_pin_init", "_su_start_entry_ensure", "SU_START_ENTRY_PY", "SuError", "_su_clean_stale",
            "_su_in_checkout", "_su_pin_put", "_su_place_new",
            # S1b (fetch, verify, stage): the same inert block, its own inertness checked in test_cli_selfupdate_s1b
            "_su_semver", "_su_semver_cmp", "_SuDeadline", "_su_fetch", "_su_sock_timeout", "_su_copy_referenced",
            "_su_remove_copy", "_su_unpin_new", "_su_stage"}


def test_the_block_is_inert():
    tree = ast.parse(CLI_FILE.read_text(encoding="utf-8"))
    top = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    assert SU_NAMES - {"SU_START_ENTRY_PY"} <= top
    users = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name not in SU_NAMES:
            for x in ast.walk(n):
                if isinstance(x, ast.Name) and x.id in SU_NAMES:
                    users.add(n.name)
    # S1b: _update_resolve only with a deadline, which only _su_stage passes. S1c: the launcher's update job
    # (_SuJobs, run only for an accepted hook request) and the audit record's version check
    # S1d: the launch path reaches it, only through the launch gate (and the launcher's own S1d steps). S1d-2a: deploy
    # never writes the start entry (#3193 M3: its launcher calls it from S1d-2b on). #3193 M1: a launch's restart
    # refusal looks at the try lock (_SuLaunch)
    assert users <= {"_update_resolve", "_SuJobs", "_su_audit_record", "_su_sweep_staged", "_su_text", "_su_undo",
                     "_SuJobsS1d", "_su_commit", "_su_entry_argv", "_su_entry_usable", "_su_follow_manual",
                     "_su_launch_gate", "_su_running_copy", "_su_say", "_su_runs_pinned", "_su_copy_pinned",
                     "_su_try_begin", "_ipc_protected_paths", "_SuLaunch"}


def test_update_still_writes_the_installed_file_and_nothing_under_the_root(home, install, monkeypatch, capsys):
    """`a4sx update` is unchanged: it replaces the installed CLI file in place and makes no copy, pin or entry."""
    import base64
    import hashlib
    import time
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    new = _cli("0.59.170")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    ib64u = lambda i: b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))
    kid = "a4sx-cli-release-unit"
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {
        kid: {"kty": "RSA", "alg": "RS256", "n": ib64u(pub.n), "e": ib64u(pub.e), "test": False}
    })
    manifest = amdx.release_manifest_canonical({
        "version": "0.59.170",
        "files": {"amdx.py": hashlib.sha256(new).hexdigest(), "ipc_proxy.py": SIB_SHA},
        "ipc_proxy_sha": SIB_SHA,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "key_id": kid,
        "alg": "RS256",
    })
    sig = (b64u(key.sign(amdx.release_signing_input(manifest), padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()
    monkeypatch.setattr(amdx, "__file__", str(install / "a4sx.py"))
    monkeypatch.setattr(amdx, "_cli_in_source_checkout", lambda: False)
    monkeypatch.setattr(amdx, "_update_resolve", lambda base: "0.59.170")
    monkeypatch.setattr(amdx, "_release_fetch", lambda base, path: manifest if path.endswith("release.json")
                        else (sig if path.endswith("release.json.sig") else None))
    monkeypatch.setattr(amdx, "RELEASE_FLOOR", "0.0.1")
    monkeypatch.setattr(amdx, "__version__", "0.59.166")
    monkeypatch.setattr(amdx, "_http", lambda m, b, p, raw=False, **k: (200, new) if p == "/cli/0.59.170/a4sx.py"
                        else (404, b""))
    monkeypatch.setattr(amdx, "_update_ipc_sibling", lambda *a, **k: "current")
    monkeypatch.setattr(amdx, "_win_launcher_fix", lambda: None)
    monkeypatch.setattr(amdx, "_win_sh_launchers_ensure", lambda: False)
    a = types.SimpleNamespace(base=None, pin_version=None, allow_downgrade=False)
    assert amdx.cmd_update(a) == 0
    assert (install / "a4sx.py").read_bytes() == new
    assert not home.root.exists()
    assert "updated: 0.59.166 -> 0.59.170" in capsys.readouterr().out


# --- review fixes: M1-M3 and nits 1, 3, 4, 6-9 ---------------------------------------------------

import signal  # noqa: E402

FORWARDED_SIGS = [signal.SIGTERM] if sys.platform == "win32" else [signal.SIGTERM, signal.SIGHUP]
SIGS = [signal.SIGINT, *FORWARDED_SIGS]


def _armed(home):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 1))
    return a, b


@pytest.mark.parametrize("sig", SIGS)
def test_m1_a_stop_during_a_try_rolls_back_and_starts_nothing_else(home, entry, sig):
    a, b = _armed(home)
    pb = entry.copy_path(str(home.root), b)
    r = Runner()

    def stopped():
        r.stops.hit(sig)                                            # the entry itself got the signal
        return -sig                                                 # and the child ended by it
    r.on[pb] = stopped
    assert _main_s(home, entry, r, entry.Stops()) == 128 + sig
    assert [p for p, _ in r.started] == [pb]                        # the previous copy is NOT started
    after = _nogen(amdx._su_pin_read("cell01")[1])
    assert after["next"] is None and after["rolled_back"] == ["0.59.167"] and after["run"] == a
    r2 = Runner()                                                   # the next start runs the previous copy
    _main(home, entry, r2)
    assert [p for p, _ in r2.started] == [entry.copy_path(str(home.root), a)]


@pytest.mark.parametrize("sig", FORWARDED_SIGS)
def test_m1_a_stop_during_a_try_counts_whatever_the_child_returns(home, entry, sig):
    a, b = _armed(home)
    pb = entry.copy_path(str(home.root), b)
    r = Runner(on={pb: lambda: (r.stops.hit(sig), 0)[1]})           # the child exits 0 in its grace period
    assert _main_s(home, entry, r, entry.Stops()) == 128 + sig and [p for p, _ in r.started] == [pb]
    assert _nogen(amdx._su_pin_read("cell01")[1])["next"] is None


def test_m1_ctrl_c_is_a_stop_only_when_the_child_ended_by_it(home, entry):
    a, b = _armed(home)
    pa, pb = entry.copy_path(str(home.root), a), entry.copy_path(str(home.root), b)
    r = Runner(on={pb: lambda: (r.stops.hit(signal.SIGINT), 1)[1]})  # Ctrl+C seen, the child crashed on its own
    assert _main_s(home, entry, r, entry.Stops()) == 0
    assert [p for p, _ in r.started] == [pb, pa]                    # a normal failed try: rolled back, previous runs
    amdx._su_pin_write("cell01", _pin(a, b, 1))
    r = Runner(on={pb: lambda: (r.stops.hit(signal.SIGINT), -signal.SIGINT)[1]})
    assert _main_s(home, entry, r, entry.Stops()) == 130 and [p for p, _ in r.started] == [pb]


@pytest.mark.parametrize("sig", SIGS)
def test_m1_a_stop_during_a_plain_run_or_the_default_ends_with_128_plus_signal(home, entry, sig):
    r = Runner(on={"/inst/a4sx.py": lambda: (r.stops.hit(sig), -sig)[1]})
    assert _main_s(home, entry, r, entry.Stops()) == 128 + sig and len(r.started) == 1
    a = _good(home)
    amdx._su_pin_init("cell01", a)
    pa = entry.copy_path(str(home.root), a)
    r = Runner(on={pa: lambda: (r.stops.hit(sig), -sig)[1]})
    assert _main_s(home, entry, r, entry.Stops()) == 128 + sig and [p for p, _ in r.started] == [pa]
    assert _nogen(amdx._su_pin_read("cell01")[1]) == _pin(a)
    r = Runner(on={pa: lambda: (r.stops.hit(signal.SIGINT), 0)[1]})  # Ctrl+C the child outlived: its own exit
    assert _main_s(home, entry, r, entry.Stops()) == 0


def test_m1_a_child_killed_by_a_signal_maps_to_128_plus_n(home, entry):
    r = Runner(rc=-9)
    assert _main_s(home, entry, r, entry.Stops()) == 137
    assert entry.exit_code(-15) == 143 and entry.exit_code(75) == 75


@pytest.mark.parametrize("sig", SIGS)
def test_m1_a_stop_before_the_start_starts_nothing(home, entry, sig):
    _armed(home)
    stops = entry.Stops()
    stops.hit(sig)
    r = Runner()
    assert _main_s(home, entry, r, stops) == 128 + sig and r.started == []
    assert _nogen(amdx._su_pin_read("cell01")[1])["tries_left"] == 1        # the try wasn't used


def _main_s(home, entry, runner, stops):
    return entry.main(["--cell", "cell01", "--default", "/inst/a4sx.py", "--", "launch"], root=str(home.root),
                      runner=runner, home=str(home.state), stops=stops)


class FakeProc:
    def __init__(self, cmd, rc=0, on_start=None):
        self.cmd, self.rc, self.sent = cmd, rc, []
        if on_start:
            on_start()

    def send_signal(self, sig):
        self.sent.append(sig)

    def wait(self):
        return self.rc


def test_m1_run_child_maps_a_killed_child_and_never_starts_after_a_stop(entry, monkeypatch):
    made = []
    monkeypatch.setattr(entry.subprocess, "Popen", lambda cmd, **k: made.append(FakeProc(cmd, rc=-9)) or made[-1])
    assert entry.run_child("/c/a4sx.py", [], entry.Stops()) == -9  # its own code; main maps it (137)
    stops = entry.Stops()
    stops.hit(signal.SIGTERM)
    made.clear()
    assert entry.run_child("/c/a4sx.py", [], stops) is None and made == []


def test_m1_a_stop_between_the_check_and_the_start_reaches_the_child(entry, monkeypatch):
    stops = entry.Stops()
    made = []
    monkeypatch.setattr(entry.subprocess, "Popen",
                        lambda cmd, **k: made.append(FakeProc(cmd, on_start=lambda: stops.hit(signal.SIGTERM)))
                        or made[-1])
    entry.run_child("/c/a4sx.py", [], stops)
    assert made[0].sent == [signal.SIGTERM] and stops.asked() == signal.SIGTERM


def test_m1_signals_are_forwarded_but_ctrl_c_comes_from_the_terminal(entry):
    stops = entry.Stops()
    stops.proc = FakeProc([])
    for s in SIGS:
        stops.hit(s)
    assert stops.proc.sent == FORWARDED_SIGS and stops.asked() == signal.SIGTERM


@pytest.mark.skipif(sys.platform == "win32", reason="os.kill(pid, SIGINT/SIGTERM) terminates the process on Windows")
@pytest.mark.parametrize("sig", SIGS)
def test_m1_the_real_handlers_record_the_signal(entry, sig):
    stops = entry.Stops()
    old = signal.getsignal(sig)
    stops.install()
    try:
        os.kill(os.getpid(), sig)
    finally:
        stops.restore()
    assert stops.got == [sig] and signal.getsignal(sig) is old


def test_m1_windows_console_close_and_shutdown_are_a_stop_not_passed_on_logoff_ignored(entry):
    stops = entry.Stops()
    stops.proc = FakeProc([])
    assert stops.console_event(0) == 0 and stops.console_event(1) == 0 and stops.got == []   # Ctrl+C / Ctrl+Break
    assert stops.console_event(5) == 0 and stops.got == []         # any user's logoff: never a stop
    for ev in (2, 6):
        assert stops.console_event(ev) == 1
    assert stops.got == [signal.SIGTERM] * 2 and stops.asked() == signal.SIGTERM
    assert stops.proc.sent == []                                    # the child gets the console event itself


def test_m1_windows_install_without_a_console_api_is_harmless(entry, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    stops = entry.Stops()
    stops.install()   # noqa                                                 # ctypes.WINFUNCTYPE doesn't exist here
    stops.restore()
    assert stops._ctrl is None


def test_m2_a_crash_mid_write_leaves_no_start_entry(home, monkeypatch):
    real = amdx.os.fsync

    def boom(fd):
        raise OSError(5, "I/O error")
    monkeypatch.setattr(amdx.os, "fsync", boom)
    with pytest.raises(amdx.SuError):
        amdx._su_start_entry_ensure(str(home.root))
    monkeypatch.setattr(amdx.os, "fsync", real)
    assert sorted(p.name for p in home.root.iterdir()) == ["install.lock"]   # no entry, no temp file


def test_m2_a_leftover_temp_from_a_killed_write_goes_and_the_entry_is_whole(home):
    home.root.mkdir(mode=0o700)
    (home.root / ".start-entry.py.0123456789abcdef.tmp").write_bytes(b"#!/usr/bin/env python3\nimport sy")
    assert amdx._su_start_entry_ensure(str(home.root)) == "written"
    assert sorted(p.name for p in home.root.iterdir()) == ["install.lock", "start-entry.py"]
    p = home.root / "start-entry.py"
    assert p.read_bytes() == amdx.SU_START_ENTRY_PY.encode() and p.stat().st_nlink == 1


def test_m2_the_entry_is_linked_into_place_and_the_folder_flushed(home, monkeypatch):
    calls = []
    real_link = amdx.os.link
    monkeypatch.setattr(amdx.os, "link", lambda a, b: (calls.append(("link", b)), real_link(a, b))[1])
    e = amdx._su_entry()
    real_fs = e.fsync_dir
    monkeypatch.setattr(e, "fsync_dir", lambda d: (calls.append(("fsync_dir", d)), real_fs(d))[1])
    amdx._su_start_entry_ensure(str(home.root))
    assert calls == [("link", str(home.root / "start-entry.py")), ("fsync_dir", str(home.root))]


def test_m3_the_pin_folder_is_flushed_after_the_rename(home, entry, monkeypatch):
    a, b = _good(home), _copy(home, "0.59.167")
    seen = []
    real = entry.fsync_dir
    monkeypatch.setattr(entry, "fsync_dir", lambda d: (seen.append(d), real(d))[1])
    path = amdx._su_pin_path("cell01")
    amdx._su_pin_write("cell01", _pin(a, b, 1))                     # the CLI's write
    assert seen == [os.path.dirname(path)]
    seen.clear()
    r = Runner(on={entry.copy_path(str(home.root), b): lambda: (seen.append("child"), 0)[1]})
    _main(home, entry, r)
    assert seen[:2] == [os.path.dirname(path), "child"]             # tries_left = 0 is durable before the start


@pytest.mark.parametrize("field,value", [("format", True), ("format", 1.0), ("tries_left", True),
                                         ("tries_left", 1.0), ("tries_left", False), ("rolled_back", {"0.1.0": 1})])
def test_nit1_pin_types_are_strict(home, entry, field, value):
    a, b = _good(home), _copy(home, "0.59.167")
    pin = _pin(a, b, 1)
    raw = json.dumps(dict(pin, **{field: value})).encode()
    assert entry.pin_parse(raw) is None


@pytest.mark.parametrize("what", ["gone", "folder_gone", "garbage", "replaced"])
def test_nit3_after_the_child_a_changed_pin_is_never_written_back(home, entry, what):
    a, b = _armed(home)
    c = _copy(home, "0.59.169")
    path = pathlib.Path(amdx._su_pin_path("cell01"))
    pb = entry.copy_path(str(home.root), b)

    def child():
        if what in ("gone", "folder_gone"):
            os.unlink(path)
            if what == "folder_gone":
                for f in path.parent.iterdir():                      # the pin lock and the held try lock too
                    os.unlink(f)
                os.rmdir(path.parent)
        elif what == "garbage":
            path.write_bytes(b"{")
        else:
            amdx._su_pin_write("cell01", _pin(a, c, 1))
        return 9
    r = Runner(on={pb: child})
    assert _main(home, entry, r) == 9 and [p for p, _ in r.started] == [pb]
    if what in ("gone", "folder_gone"):
        assert not path.exists()
    elif what == "garbage":
        assert path.read_bytes() == b"{"
    else:
        assert _nogen(amdx._su_pin_read("cell01")[1]) == _pin(a, c, 1)


def test_nit3_a_same_try_with_another_run_is_not_rolled_back(home, entry):
    a, b = _armed(home)
    other = _copy(home)
    pb = entry.copy_path(str(home.root), b)

    def child():
        amdx._su_pin_write("cell01", _pin(other, b, 0))
        return 0
    r = Runner(on={pb: child})
    _main(home, entry, r)
    assert _nogen(amdx._su_pin_read("cell01")[1]) == _pin(other, b, 0) and len(r.started) == 1


@pytest.mark.parametrize("what", ["root", "copies", "copy", "pin", "pin_owner"])
def test_nit4_nothing_runs_from_a_folder_or_pin_that_isnt_private(home, entry, monkeypatch, what):
    a = _good(home)
    amdx._su_pin_init("cell01", a)
    path = pathlib.Path(amdx._su_pin_path("cell01"))
    if what == "root":
        home.root.chmod(0o755)
    elif what == "copies":
        (home.root / "copies").chmod(0o750)
    elif what == "copy":
        (home.root / "copies" / a["id"]).chmod(0o705)
    elif what == "pin":
        path.chmod(0o644)
    else:
        uid = os.getuid()
        monkeypatch.setattr(entry.os, "getuid", lambda: uid + 1)
    r = Runner()
    rc = _main(home, entry, r)
    assert r.started == [] and rc in (entry.RC_NOT_PRIVATE, entry.RC_RUN_CHANGED)
    assert rc == (entry.RC_RUN_CHANGED if what == "copy" else entry.RC_NOT_PRIVATE)


def test_nit6_a_second_start_waits_for_the_pin_lock_and_gives_up(home, entry, monkeypatch):
    _armed(home)
    monkeypatch.setattr(entry, "LOCK_WAIT_S", 0.2)
    path = amdx._su_pin_path("cell01")
    r = Runner()
    with entry.PinLock(path):                                       # another start holds it
        assert _main(home, entry, r) == entry.RC_BUSY
        with pytest.raises(OSError):
            amdx._su_pin_write("cell01", _nogen(amdx._su_pin_read("cell01")[1]))
    assert r.started == [] and _nogen(amdx._su_pin_read("cell01")[1])["tries_left"] == 1


def test_a_second_start_during_a_live_try_changes_nothing_and_starts_nothing(home, entry):
    a, b = _armed(home)
    pa, pb = entry.copy_path(str(home.root), a), entry.copy_path(str(home.root), b)
    inner, seen = Runner(), {}

    def first_child():                                              # a duplicate start while the try runs
        before = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()
        seen["rc"] = _main(home, entry, inner)
        seen["same"] = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes() == before
        return 0
    outer = Runner(on={pb: first_child})
    _main(home, entry, outer)
    assert seen == {"rc": entry.RC_TRY_RUNNING, "same": True} and inner.started == []
    assert [p for p, _ in outer.started] == [pb, pa]                # the try's own end decides (no commit here)


def test_a_try_whose_entry_crashed_is_rolled_back_at_the_next_start(home, entry):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 0))
    path = amdx._su_pin_path("cell01")
    lock = entry.TryLock(path).acquire()                            # the trying entry ...
    r = Runner()
    assert _main(home, entry, r) == entry.RC_TRY_RUNNING == 7 and r.started == []
    lock.release()                                                  # ... dies: its fd closes, the lock is free
    assert _main(home, entry, r) == 0 and [p for p, _ in r.started] == [entry.copy_path(str(home.root), a)]
    assert _nogen(amdx._su_pin_read("cell01")[1])["rolled_back"] == ["0.59.167"]


def test_a_grandchild_left_running_does_not_keep_the_try_lock(home, entry):
    import subprocess
    a, b = _armed(home)
    pb = entry.copy_path(str(home.root), b)
    kids = []

    def child():                                                    # the copy leaves a process behind
        kids.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"]))
        amdx._su_pin_write("cell01", dict(_pin(b), previous=a))      # and commits
        return 0
    try:
        _main(home, entry, Runner(on={pb: child}))
        assert kids[0].poll() is None                               # still running
        lock = entry.TryLock(amdx._su_pin_path("cell01")).acquire()  # free all the same
        lock.release()
    finally:
        for k in kids:
            k.kill()
            k.wait()


def test_the_lock_fds_are_never_inherited_and_refuse_a_fifo(home, entry, tmp_path):
    lk = entry.FileLock(str(tmp_path / "x.lock"), 0).acquire()
    assert os.get_inheritable(lk.fd) is False
    lk.release()
    os.mkfifo(tmp_path / "f.lock")
    with pytest.raises(OSError) as ei:
        entry.FileLock(str(tmp_path / "f.lock"), 0).acquire()
    assert not isinstance(ei.value, entry.LockBusy)


def test_a_pin_write_failure_is_its_own_exit_code(home, entry, monkeypatch):
    _armed(home)

    def full(path, pin):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(entry, "pin_save", full)
    r = Runner()
    assert _main(home, entry, r) == entry.RC_STATE == 6 and r.started == []
    assert entry.TryLock(amdx._su_pin_path("cell01")).acquire().release() is None   # not left held


def test_cli_refuses_to_write_where_the_start_entry_would_refuse(monkeypatch, tmp_path):
    from tests.test_windows_native import amdx as wamdx, FakeAcl, ME  # noqa: F401
    acl = FakeAcl()
    monkeypatch.setattr(sys, "platform", "win32")
    for name, fn in (("_pf_win_user_sid", lambda: ME), ("_pf_win_read_acl", acl.read),
                     ("_pf_win_set_dacl", acl.set_dacl), ("_pf_win_create_dir", acl.create_dir),
                     ("_pf_win_create_file", acl.create_file), ("_pf_win_account_info", acl.account),
                     ("_PF_ADMIN_MEMBER", {}), ("pf_lock", lambda fd, blocking=True: None)):
        monkeypatch.setattr(wamdx, name, fn)
    monkeypatch.setattr(wamdx._su_entry().FileLock, "_try", lambda self: True)
    (tmp_path / "lad").mkdir()
    (tmp_path / "profile").mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))       # a relocated LOCALAPPDATA, outside the profile
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "profile"))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    with pytest.raises(wamdx.SuError) as ei:
        wamdx._su_new_copy(wamdx._su_root(), "0.59.166", {"a4sx.py": b"x", "ipc_proxy.py": b"y"}, "staged")
    assert ei.value.args == ("not_private",)
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    c = wamdx._su_new_copy(wamdx._su_root(), "0.59.166", {"a4sx.py": _cli("0.59.166"), "ipc_proxy.py": SIB}, "staged")
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "lad"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))   # cell state outside the profile
    with pytest.raises(wamdx.SuError) as ei:
        wamdx._su_pin_init("cell01", c)
    assert ei.value.args == ("not_private",)


def test_without_hard_links_the_entry_is_renamed_into_place_never_replacing(home, monkeypatch):
    def no_link(a, b):
        raise OSError(1, "Operation not permitted")
    monkeypatch.setattr(amdx.os, "link", no_link)
    assert amdx._su_start_entry_ensure(str(home.root)) == "written"
    assert (home.root / "start-entry.py").read_bytes() == amdx.SU_START_ENTRY_PY.encode()
    assert sorted(p.name for p in home.root.iterdir()) == ["install.lock", "start-entry.py"]


def test_the_entry_is_never_replaced_by_a_racing_writer(home, monkeypatch):
    home.root.mkdir(mode=0o700)
    real_lexists = amdx.os.path.lexists
    calls = []

    def racing(p):                                                  # someone else makes it after the first check
        calls.append(p)
        if str(p).endswith("start-entry.py") and len(calls) == 1:
            pathlib.Path(p).write_bytes(b"# theirs\n")
            return False
        return real_lexists(p)
    monkeypatch.setattr(amdx.os.path, "lexists", racing)
    assert amdx._su_start_entry_ensure(str(home.root)) == "differs"
    assert (home.root / "start-entry.py").read_bytes() == b"# theirs\n"


def test_stage_failed_only_when_neither_link_nor_rename_works(home, monkeypatch):
    def no(a, b):
        raise OSError(1, "Operation not permitted")
    monkeypatch.setattr(amdx.os, "link", no)
    monkeypatch.setattr(amdx.os, "rename", no)
    with pytest.raises(amdx.SuError) as ei:
        amdx._su_start_entry_ensure(str(home.root))
    assert ei.value.args == ("stage_failed",)
    assert sorted(p.name for p in home.root.iterdir()) == ["install.lock"]


def test_nit7_the_install_lock_wait_is_bounded(home, monkeypatch):
    monkeypatch.setattr(amdx, "SU_LOCK_WAIT_S", 0.3)
    with amdx._SuInstallLock(str(home.root)):
        with pytest.raises(amdx.SuError) as ei:
            _lock_and_copy(home)
        assert ei.value.args == ("lock_timeout",)
        with pytest.raises(amdx.SuError):
            amdx._su_start_entry_ensure(str(home.root))
    assert _lock_and_copy(home)["version"] == "0.59.166"


def _lock_and_copy(home):
    with amdx._SuInstallLock(str(home.root)):
        return _copy(home)


def test_nit8_stale_temp_folders_go_under_the_lock(home, tmp_path):
    first = _copy(home)
    top = home.root / "copies"
    stale = top / ".tmp-0.59.166_aaaaaaaaaaaa"
    stale.mkdir(mode=0o700)
    (stale / "a4sx.py").write_bytes(b"half")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.py").write_bytes(b"keep")
    os.symlink(outside, top / ".tmp-0.59.166_bbbbbbbbbbbb")          # a link is never followed
    _copy(home)
    names = sorted(p.name for p in top.iterdir())
    assert ".tmp-0.59.166_aaaaaaaaaaaa" not in names and first["id"] in names
    assert (outside / "keep.py").read_bytes() == b"keep"


def test_nit9_a_named_cli_file_in_a_source_checkout_is_refused(home, tmp_path):
    co = tmp_path / "co"
    (co / "cli").mkdir(parents=True)
    (co / "tools").mkdir()
    (co / ".git").mkdir()
    (co / "tools" / "stamp_ipc_proxy_sha.py").write_text("")
    (co / "cli" / "a4sx.py").write_bytes(_cli("0.59.166"))
    (co / "cli" / "ipc_proxy.py").write_bytes(SIB)
    with pytest.raises(amdx.SuError) as ei:
        amdx._su_migrate_manual(str(home.root), str(co / "cli" / "a4sx.py"))
    assert ei.value.args == ("checkout",)
    assert amdx._su_in_checkout(str(CLI_FILE))


def _toy(tag: str) -> bytes:
    """A stand-in copy: logs its start, waits for the stop file, exits 0 (no commit). Not the CLI."""
    return (f'__version__ = "0.0.0"\nimport os, sys, time\nd = os.environ["TOY_DIR"]\n'
            f'open(os.path.join(d, "log"), "a").write("{tag}\\n")\n'
            f'while not os.path.exists(os.path.join(d, "stop")):\n    time.sleep(0.05)\n').encode()


def test_two_real_entries_a_duplicate_start_of_a_live_try_starts_nothing(home, tmp_path):
    """The delta review's case with real processes: A runs the try; B (a duplicate start) must neither roll the
    live try back nor start the old copy beside it."""
    import subprocess
    import time as _t
    root = str(home.root)
    a = amdx._su_new_copy(root, "0.59.166", {"a4sx.py": _toy("old"), "ipc_proxy.py": SIB}, "staged")
    b = amdx._su_new_copy(root, "0.59.167", {"a4sx.py": _toy("new"), "ipc_proxy.py": SIB}, "staged")
    amdx._su_pin_write("cell01", _pin(a, b, 1))
    assert amdx._su_start_entry_ensure(root) == "written"
    toy = tmp_path / "toy"
    toy.mkdir()
    env = dict(os.environ, TOY_DIR=str(toy))
    env.pop("A4SX_MESH_SESSION", None)
    cmd = [sys.executable, "-I", str(home.root / "start-entry.py"), "--cell", "cell01", "--default", "/nonexistent",
           "--"]
    log = toy / "log"
    pa = subprocess.Popen(cmd, env=env)
    try:
        end = _t.monotonic() + 20
        while not (log.exists() and "new" in log.read_text()):
            assert _t.monotonic() < end and pa.poll() is None
            _t.sleep(0.05)
        pin_before = pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()
        pb = subprocess.run(cmd, env=env, timeout=20)
        assert pb.returncode == 7                                   # a try runs: nothing changed, nothing started
        assert log.read_text() == "new\n"
        assert pathlib.Path(amdx._su_pin_path("cell01")).read_bytes() == pin_before
        (toy / "stop").write_text("")
        assert pa.wait(timeout=20) == 0
        assert log.read_text() == "new\nold\n"                      # A's own failed try: rolled back, then old
        assert _nogen(amdx._su_pin_read("cell01")[1])["rolled_back"] == ["0.59.167"]
    finally:
        if pa.poll() is None:
            pa.kill()
            pa.wait()


@pytest.mark.parametrize("rc,plat", [(130, "linux"), (-2, "linux"), (0xC000013A, "win32"),
                                     (0xC000013A - (1 << 32), "win32")])
def test_ctrl_c_during_a_try_ends_with_the_child_and_never_starts_the_previous_copy(home, entry, monkeypatch, rc, plat):
    """a4sx catches Ctrl+C and exits 130; a Windows Python child killed by Ctrl+C exits 0xC000013A."""
    a, b = _armed(home)
    pb = entry.copy_path(str(home.root), b)
    r = Runner(on={pb: lambda: (r.stops.hit(signal.SIGINT), rc)[1]})
    stops = entry.Stops()
    monkeypatch.setattr(entry.FileLock, "_try", lambda self: True)    # msvcrt.locking on the real thing
    monkeypatch.setenv("USERPROFILE", str(home.tmp))                 # Windows' privacy check: inside the profile
    monkeypatch.setattr(sys, "platform", plat)
    try:
        got = entry._main(("cell01", "/inst/a4sx.py", ["launch"]), str(home.root), r, str(home.state), stops)
    finally:
        monkeypatch.setattr(sys, "platform", "linux")
    assert got == 130 and [p for p, _ in r.started] == [pb]
    assert _nogen(amdx._su_pin_read("cell01")[1])["next"] is None             # the try is over, rolled back


def test_0xc000013a_is_ctrl_c_only_on_windows(entry, monkeypatch):
    stops = entry.Stops()
    stops.hit(signal.SIGINT)
    monkeypatch.setattr(sys, "platform", "linux")
    assert stops.asked(0xC000013A) is None and stops.asked(130) == signal.SIGINT and stops.asked(1) is None
    monkeypatch.setattr(sys, "platform", "win32")
    assert stops.asked(0xC000013A) == signal.SIGINT


def test_a_stuck_pin_holder_is_5_and_a_live_try_is_7(home, entry, monkeypatch):
    a, b = _good(home), _copy(home, "0.59.167")
    amdx._su_pin_write("cell01", _pin(a, b, 0))
    path = amdx._su_pin_path("cell01")
    monkeypatch.setattr(entry, "LOCK_WAIT_S", 0.2)
    with entry.PinLock(path):
        assert _main(home, entry, Runner()) == entry.RC_BUSY == 5
    with entry.TryLock(path):
        assert _main(home, entry, Runner()) == entry.RC_TRY_RUNNING == 7


def test_release_unlocks_before_it_closes(entry, monkeypatch, tmp_path):
    import fcntl
    calls = []
    real = fcntl.flock
    monkeypatch.setattr(fcntl, "flock", lambda fd, op: (calls.append(op), real(fd, op))[1])
    lk = entry.FileLock(str(tmp_path / "x.lock"), 0).acquire()
    lk.release()
    assert calls == [fcntl.LOCK_EX | fcntl.LOCK_NB, fcntl.LOCK_UN] and lk.fd is None
    lk.release()                                                      # twice: nothing happens
