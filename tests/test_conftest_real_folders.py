"""The guard for the folders of an a4sx that runs on this computer (tests/_netguard_site/a4sx_real_folders.py). Every folder
here is made up, below tmp_path, and the program is a dummy that would only leave a mark: nothing real is ever at stake."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

import pytest

from tests._netguard import guarded_env
from tests.conftest import real_folders as rf

ROOT = pathlib.Path(__file__).resolve().parents[1]
posix_only = pytest.mark.skipif(os.name == "nt", reason="the folders are POSIX ones")


@pytest.fixture(autouse=True)
def _isolated_test_home(monkeypatch, tmp_path):
    import site
    user_base = site.getuserbase()
    if user_base and "PYTHONUSERBASE" not in os.environ:
        monkeypatch.setenv("PYTHONUSERBASE", user_base)
    h = tmp_path / "_iso_home"
    h.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(h / ".run"))


@pytest.fixture
def made_up(tmp_path):
    """A folder with a cell in it from before, and what a child process gets that must leave it alone."""
    top = tmp_path / "a4sx-h-0"
    (top / "cell").mkdir(parents=True)
    (top / "cell" / "mark").write_text("x")
    keep = rf.what_is_there([str(top), str(tmp_path / "not-there")], files=())
    assert keep == {"folders": [str(top)], "entries": [str(top / "cell")]}
    log = tmp_path / "said.log"
    env = {**guarded_env({"PATH": os.environ["PATH"], "HOME": str(tmp_path)}), rf.KEEP_ENV: json.dumps(keep), rf.LOG_ENV: str(log)}
    return top, env, log


def _child(env, code, *args):
    return subprocess.run([sys.executable, "-c", code, *map(str, args)], env=guarded_env(env), capture_output=True, text=True, timeout=30)


@posix_only
@pytest.mark.parametrize("code", [
    "import shutil; shutil.rmtree(sys.argv[1])", "import shutil; shutil.rmtree(sys.argv[1], ignore_errors=True)",
    "os.rename(sys.argv[1], sys.argv[1] + '-old')", "os.replace(sys.argv[1] + '/cell', sys.argv[1] + '/x')",
    "os.unlink(sys.argv[1] + '/cell/mark')", "os.chown(sys.argv[1], os.getuid(), os.getgid())",
    "fd = os.open(sys.argv[1] + '/cell', os.O_RDONLY); os.unlink('mark', dir_fd=fd)",
    "os.symlink(sys.argv[1], sys.argv[1] + '-link'); os.unlink(sys.argv[1] + '-link/cell/mark')",
    "os.chdir(sys.argv[1]); import shutil; shutil.rmtree('cell')"])
def test_a_child_can_not_touch_what_was_there(made_up, code):
    top, env, log = made_up
    r = _child(env, "import os, sys\ntry:\n    " + code + "\nexcept OSError: pass", top)      # catching OSError doesn't help
    assert r.returncode != 0 and "RealFolderBlocked" in r.stderr and "belongs to an a4sx on this computer" in log.read_text(), r.stderr
    assert (top / "cell" / "mark").read_text() == "x"


@posix_only
def test_what_a_test_makes_there_is_its_own(made_up):
    top, env, log = made_up
    r = _child(env, "import os, shutil, sys; os.makedirs(sys.argv[1] + '/mine/a'); shutil.rmtree(sys.argv[1] + '/mine')", top)
    assert r.returncode == 0 and not log.exists() and [p.name for p in top.iterdir()] == ["cell"], r.stderr


def test_the_folders_are_the_ones_the_program_uses():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    for a, _b in rf.FIXED:
        assert a in src
    assert rf.real_folders(7, "/run/x") == ["/tmp/a4sx-h-7", "/tmp/a4sx-mesh-7", "/run/user/7/a4sx", "/run/user/7/a4sx-mesh",
                                            "/run/x/a4sx", "/run/x/a4sx-mesh"]


@pytest.fixture
def dummy(tmp_path):
    """A program that names the real folders but would only leave a mark."""
    p = tmp_path / "bin" / "a4sx.py"
    p.parent.mkdir()
    p.write_text('import pathlib, sys\nx = ("/tmp/a4sx-", "/run/user/", "/usr/local/bin")\npathlib.Path(__file__ + ".ran").write_text(" ".join(sys.argv[1:]))\n')
    return p


def _ran(p):
    return pathlib.Path(str(p) + ".ran").exists()


@pytest.mark.parametrize("args", [["uninstall", "--yes"], ["uninstall", "--ye"], ["uninstall", "--dir", "x", "--yes"], ["--base", "http://x", "uninstall", "--yes"]])
@pytest.mark.parametrize("how", ["list", "shell", "sh -c", "bytes"])
def test_a_real_uninstall_is_not_even_started(dummy, monkeypatch, tmp_path, args, how):
    monkeypatch.setenv(rf.LOG_ENV, str(tmp_path / "said.log"))          # not this test's own
    argv = [sys.executable, str(dummy), *args]
    line = " ".join(argv)
    argv, shell = {"list": (argv, False), "shell": (line, True), "sh -c": (["sh", "-c", line], False), "bytes": ([os.fsencode(a) for a in argv], False)}[how]
    if os.name == "nt" and how != "list":
        pytest.skip("POSIX shells")
    with pytest.raises(rf.RealFolderBlocked, match="uninstall --yes"):
        subprocess.run(argv, shell=shell, timeout=30)
    assert not _ran(dummy) and "uninstall --yes" in (tmp_path / "said.log").read_text()


@posix_only
def test_a_child_can_not_start_one_either(made_up, dummy):
    _top, env, log = made_up
    r = _child(env, "import subprocess, sys; subprocess.run([sys.executable, sys.argv[1], 'uninstall', '--yes'])", dummy)
    assert r.returncode != 0 and "RealFolderBlocked" in r.stderr and not _ran(dummy) and log.exists()
    for call in ("os.execv(sys.executable, a)", "os.system(' '.join(a))", "os.posix_spawn(sys.executable, a, os.environ)"):
        _child(env, f"import os, sys; a = [sys.executable, sys.argv[1], 'uninstall', '--yes']; {call}", dummy)
        assert not _ran(dummy), call


@pytest.mark.parametrize("args", [["uninstall", "--help"], ["uninstall", "--yes", "-h"], ["uninstall"], ["uninstall", "--dry-run"], ["plugin", "uninstall", "x", "--yes"], ["login"]])
def test_what_deletes_nothing_there_runs(dummy, args):
    assert subprocess.run([sys.executable, str(dummy), *args], timeout=30).returncode == 0 and _ran(dummy)


def test_the_command_of_25_december_is_refused(tmp_path):
    """Asked only, not started: a plain copy of the program below a temporary HOME."""
    copy = tmp_path / "a4sx.py"
    copy.write_bytes((ROOT / "cli" / "amdx.py").read_bytes())
    assert "whatever HOME says" in rf.uninstall_refusal([sys.executable, str(copy), "uninstall", "--yes"])
    assert "whatever HOME says" in rf.uninstall_refusal([sys.executable, str(ROOT / "cli" / "amdx.py"), "uninstall", "--yes"])


def test_a_copy_with_its_own_folders_may_run(dummy, tmp_path):
    dummy.write_text(rf.own_folders(dummy.read_text(), tmp_path / "own"))
    assert subprocess.run([sys.executable, str(dummy), "uninstall", "--yes"], timeout=30).returncode == 0 and _ran(dummy)
    with pytest.raises(ValueError, match="any more"):
        rf.own_folders("no such folder", tmp_path)


def test_the_go_program_needs_its_own_folder_and_must_not_stop_proxies(tmp_path):
    go = "/x/a4sx"
    assert rf.uninstall_refusal([go, "uninstall", "--yes", "--dir", str(tmp_path / "b"), "--skip-stop-proxies"]) is None
    for bad in (["--yes"], ["--yes", "--dir", str(tmp_path)], ["--yes", "--skip-stop-proxies"], ["--yes", "--dir", "/usr/local/bin", "--skip-stop-proxies"]):
        assert rf.uninstall_refusal([go, "uninstall", *bad])


@posix_only
def test_the_real_program_in_such_a_copy_names_only_its_own_folders(tmp_path):
    """--dry-run: it lists what it would delete, and deletes nothing."""
    own = tmp_path / "own"
    for d in (f"tmp/a4sx-h-{os.getuid()}/c", f"tmp/a4sx-mesh-{os.getuid()}/i"):
        (own / d).mkdir(parents=True)
    prog = own / "a4sx.py"
    prog.write_text(rf.own_folders((ROOT / "cli" / "amdx.py").read_text(encoding="utf-8"), own), encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    # inside an a4sx session the program refuses before it lists anything
    run = ("import importlib.util as u, sys; s = u.spec_from_file_location('own_a4sx', sys.argv[1]); m = u.module_from_spec(s); sys.modules['own_a4sx'] = m; "
           "s.loader.exec_module(m); m._in_a4sx_harness = lambda: False; sys.argv = ['a4sx', 'uninstall', '--dry-run']; sys.exit(m.main())")
    r = subprocess.run([sys.executable, "-c", run, str(prog)], capture_output=True, text=True, timeout=60, cwd=home, stdin=subprocess.DEVNULL,
                       env=guarded_env({"PATH": os.environ["PATH"], "HOME": str(home), "XDG_RUNTIME_DIR": str(home / ".run"), "XDG_CONFIG_HOME": str(home / ".config"),
                                        "XDG_STATE_HOME": str(home / ".local/state"), "XDG_CACHE_HOME": str(home / ".cache")}))
    listed = [ln.strip() for ln in r.stdout.splitlines() if ln.startswith("  ") and not ln.startswith("      ")]
    assert r.returncode == 0 and len(listed) >= 2 and all(ln.startswith((str(tmp_path), "~")) for ln in listed), r.stdout + r.stderr


def test_a_test_that_reached_for_them_fails_even_if_the_program_caught_it(tmp_path):
    """The whole way: pytest, its conftest, a child that catches everything, the failed test."""
    top = tmp_path / "a4sx-h-0"
    (top / "cell").mkdir(parents=True)
    child = f"import shutil\ntry: shutil.rmtree({str(top)!r})\nexcept Exception: pass"
    inner = tmp_path / "inner" / "test_inner.py"
    inner.parent.mkdir()
    inner.write_text(f"import sys, subprocess\nsys.path.insert(0, {str(ROOT)!r})\nfrom tests.conftest import _real_folders_stay  # noqa\n"
                     f"def test_x():\n    assert subprocess.run([sys.executable, '-c', {child!r}]).returncode == 0\n")
    env = {**{k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}, rf.KEEP_ENV: json.dumps(rf.what_is_there([str(top)], files=()))}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:xdist", str(inner), "--rootdir", str(inner.parent), "--basetemp", str(tmp_path / "bt")],
                       env=guarded_env(env), cwd=inner.parent, capture_output=True, text=True, timeout=120)
    assert "reached for the folders of an a4sx" in r.stdout and (top / "cell").is_dir(), r.stdout + r.stderr


@pytest.mark.parametrize("sub", ["uninstall", "install", "update", "login", "logout", "autostart", "launch"])
def test_lifecycle_commands_refused_against_real_home(tmp_path, sub):
    fake_real_home = "/home/real-person-example"
    isolated_home = str(tmp_path / "iso_home")
    assert rf.uninstall_refusal(["/x/a4sx", sub], env={"HOME": fake_real_home}, real_home=fake_real_home)
    assert rf.uninstall_refusal(["/x/a4sx", sub, "--help"], env={"HOME": fake_real_home}, real_home=fake_real_home) is None
    if sub != "uninstall":
        assert rf.uninstall_refusal(["/x/a4sx", sub], env={"HOME": isolated_home}, real_home=fake_real_home) is None


@posix_only
def test_uninstall_refused_against_real_runtime_dir(tmp_path):
    isolated_home = str(tmp_path / "iso_home")
    for bad_rt in ("/run/user/1000", "/tmp/a4sx-h-1000", "/tmp/a4sx-mesh-0"):
        why = rf.uninstall_refusal(
            ["/x/a4sx", "uninstall", "--yes", "--dir", str(tmp_path / "b"), "--skip-stop-proxies"],
            env={"HOME": isolated_home, "XDG_RUNTIME_DIR": bad_rt},
            real_home="/home/real-person-example",
        )
        assert why and "XDG_RUNTIME_DIR" in why
    assert rf.uninstall_refusal(
        ["/x/a4sx", "uninstall", "--yes", "--dir", str(tmp_path / "b"), "--skip-stop-proxies"],
        env={"HOME": isolated_home, "XDG_RUNTIME_DIR": str(tmp_path / "run")},
        real_home="/home/real-person-example",
    ) is None
