"""a4sx's own config dir belongs to one account: made 0700, and an existing one loses group's and others' rights at the
next start. Cached sessions and lineage files are made 0600. The Go twin: internal/logincmd/cfgdir_unix_test.go."""
from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import stat
import subprocess
import sys

import pytest

from tests._builders import load_python_module
from tests._netguard import guarded_env

CLI = pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
amdx = load_python_module(CLI, "amdx_cli_cfg_dir_private", cache=False)
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX modes; Windows has test_win_private_dirs_w1.py")
SID = "0a1b2c3d-0000-4000-8000-00000000c0de"
ROW = json.dumps({"type": "user", "sessionId": SID, "cwd": "/w", "uuid": "u1",
                  "message": {"role": "user", "content": "private words"}}) + "\n"


def _mode(p) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A fresh home with the module's paths in it; the umask is put back afterwards."""
    monkeypatch.setenv("HOME", str(tmp_path))
    before = amdx.CFG_DIR
    amdx._set_cfg_dir(str(tmp_path / ".config" / "a4sx"))
    um = os.umask(0o022)
    yield tmp_path
    os.umask(um)
    amdx._set_cfg_dir(before)


def _start(home: pathlib.Path) -> subprocess.CompletedProcess:
    """A real start that needs no sign-in and no network."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX_", "AGENT_MDX_", "XDG_"))}
    r = subprocess.run([sys.executable, str(CLI), "--version"], env=guarded_env({**env, "HOME": str(home)}), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    return r


def _start_tty(home: pathlib.Path) -> str:
    """A real start with stderr attached to a PTY (human terminal)."""
    import pty
    import select
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX_", "AGENT_MDX_", "XDG_"))}
    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.Popen(
            [sys.executable, str(CLI), "--version"],
            env=guarded_env({**env, "HOME": str(home)}),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=slave_fd,
        )
        os.close(slave_fd)
        slave_fd = -1
        chunks: list[bytes] = []
        while True:
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
            elif proc.poll() is not None:
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        data = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    chunks.append(data)
                break
        rc = proc.wait(timeout=120)
        assert rc == 0
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        if slave_fd >= 0:
            os.close(slave_fd)
        os.close(master_fd)


@posix
@pytest.mark.parametrize("um", [0o000, 0o002, 0o022, 0o077])
def test_dirs_are_made_private_with_every_umask(home, um):
    os.umask(um)
    amdx._a4sx_makedirs(amdx.CACHE_DIR)
    amdx._a4sx_makedirs(amdx.LINEAGE_DIR)
    for d in (amdx.CFG_DIR, amdx.CACHE_DIR, amdx.LINEAGE_DIR):
        assert _mode(d) == 0o700, d
    assert _mode(home / ".config") == 0o777 & ~um   # the person's own dir, not ours


@posix
def test_dirs_outside_the_config_dir_are_made_as_before(home):
    amdx._a4sx_makedirs(str(home / "elsewhere" / "x"))
    assert _mode(home / "elsewhere") == _mode(home / "elsewhere" / "x") == 0o755


@posix
@pytest.mark.parametrize("mode", [0o777, 0o775, 0o755, 0o750, 0o711])
def test_an_existing_dir_is_private_after_the_next_start(tmp_path, mode):
    cfg = tmp_path / ".config" / "a4sx"
    (cfg / "cache").mkdir(parents=True)
    old = cfg / "cache" / "s.jsonl"
    old.write_text("x")
    for p, m in ((old, 0o644), (cfg / "cache", 0o755), (cfg, mode), (tmp_path / ".config", 0o755)):
        p.chmod(m)
    # Non-TTY start closes silently and leaves notice pending until a human TTY run.
    r = _start(tmp_path)
    assert _mode(cfg) == 0o700
    assert "closed permissions" not in r.stderr and "could not tighten" not in r.stderr, r.stderr
    tty_err = _start_tty(tmp_path)
    if mode == 0o777:
        assert f"closed permissions on {cfg} to 0700" in tty_err and "could change files" in tty_err, tty_err
    elif mode in (0o755, 0o711):
        assert f"closed permissions on {cfg} to 0700" in tty_err and "could read it" in tty_err, tty_err
    # Second TTY start on now-private dir is silent.
    tty_err2 = _start_tty(tmp_path)
    assert "closed permissions" not in tty_err2 and "could not tighten" not in tty_err2, tty_err2
    # only the dir itself: neither its parent nor what lies in it
    assert (_mode(tmp_path / ".config"), _mode(cfg / "cache"), _mode(old)) == (0o755, 0o755, 0o644)


@posix
@pytest.mark.parametrize("migrated", [False, True])
def test_the_old_dir_is_private_too_and_nothing_in_it_changes(tmp_path, migrated):
    old = tmp_path / ".config" / "agent-mdx"
    (old / "cache").mkdir(parents=True)
    (old / "cache" / "s.jsonl").write_text("x")
    for p, m in ((old / "cache" / "s.jsonl", 0o644), (old / "cache", 0o755), (old, 0o755)):
        p.chmod(m)
    if migrated:   # an earlier start copied it already
        new = tmp_path / ".config" / "a4sx"
        new.mkdir()
        (new / amdx.MIGRATION_MARKER).write_text("done")
    _start(tmp_path)
    assert _mode(old) == _mode(tmp_path / ".config" / "a4sx") == 0o700
    assert (_mode(old / "cache"), _mode(old / "cache" / "s.jsonl")) == (0o755, 0o644)
    assert [p.name for p in old.iterdir()] == ["cache"] and (old / "cache" / "s.jsonl").read_text() == "x"


@posix
def test_a_first_start_without_a_sign_in_leaves_a_private_dir(tmp_path):
    um = os.umask(0)
    try:
        _start(tmp_path)   # run as amdx(.py) it writes its once-a-day notice stamp there
    finally:
        os.umask(um)
    assert _mode(tmp_path / ".config" / "a4sx") == 0o700


@posix
def test_a_mesh_command_that_makes_the_dir_makes_it_private(home):
    os.umask(0)
    amdx._mesh_secure_tree(amdx.CFG_DIR, "mesh")   # `mesh island new` as the first command of a new account
    assert _mode(amdx.CFG_DIR) == _mode(home / ".config" / "a4sx" / "mesh") == 0o700


@posix
def test_a_linked_dir_and_its_target_stay_as_they_are(tmp_path):
    real = tmp_path / "dotfiles"
    real.mkdir()
    real.chmod(0o755)
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "a4sx").symlink_to(real)
    _start(tmp_path)
    assert _mode(real) == 0o755


@posix
def test_a_dir_of_another_account_is_left_alone(home, monkeypatch):
    d = home / "theirs"
    d.mkdir(mode=0o755)
    monkeypatch.setattr(amdx.os, "geteuid", lambda: os.getuid() + 1)
    monkeypatch.setattr(amdx.os, "fchmod", lambda *a: pytest.fail("changed a dir of another account"))
    amdx._cfg_dir_private(str(d))
    assert _mode(d) == 0o755


@posix
def test_a_failing_change_never_stops_a4sx(home, monkeypatch):
    d = home / "ro"
    d.mkdir(mode=0o755)

    def refuse(*a):
        raise OSError(30, "Read-only file system")
    monkeypatch.setattr(amdx.os, "fchmod", refuse)
    amdx._cfg_dir_private(str(d))
    amdx._cfg_dir_private(str(home / "missing"))
    assert _mode(d) == 0o755


def test_windows_is_unchanged(home, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx.os, "open", lambda *a, **k: pytest.fail("touched the dir on Windows"))
    amdx._cfg_dir_private(amdx.CFG_DIR)


@posix
@pytest.mark.parametrize("um", [0o000, 0o022])
def test_fetch_writes_the_session_private(home, monkeypatch, capsys, um):
    reply = {"members": [{"kind": "session", "id": "m1", "files": [
        {"path": "transcript.jsonl", "content_b64": base64.b64encode(ROW.encode()).decode()}]}]}
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "x.test"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "t")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, reply))
    monkeypatch.setattr(amdx, "_resolve", lambda *a, **k: {"id": "c1"})
    monkeypatch.setattr(amdx, "_list_sessions", lambda *a, **k: [])
    monkeypatch.setattr(amdx, "_verify_as_is", lambda *a, **k: None)
    leaf = pathlib.Path(amdx.CACHE_DIR) / f"{SID}.jsonl"
    leaf.parent.mkdir(parents=True)   # a copy that is there already, readable for all
    leaf.write_text("old")
    leaf.chmod(0o644)
    os.umask(um)
    assert amdx.cmd_fetch(argparse.Namespace(name="n", cid="c1", session=None)) == 0
    assert leaf.read_text() == ROW and _mode(leaf) == 0o600
    assert sorted(p.name for p in leaf.parent.iterdir()) == [leaf.name]   # no temp file left


def test_no_session_or_lineage_file_is_written_with_the_umask():
    """Every write into cache/ and lineage/ goes through pf_write_private."""
    text = CLI.read_text(encoding="utf-8")
    src = text.splitlines()
    for i, ln in enumerate(src):
        if "os.path.join(CACHE_DIR," in ln:
            near = "\n".join(src[i:i + 4])
            assert "pf_write_private(" in near and "open(" not in near, f"line {i + 1}: {near}"
        assert not ("os.path.join(LINEAGE_DIR," in ln and "open(" in ln), f"line {i + 1}: {ln}"
    assert "pf_write_private(os.path.join(LINEAGE_DIR," in text
