"""#3258: proxy.stderr.log grew without bound across launches. At launch (_ipc_proxy_log, before the proxy starts) a
log of PROXY_STDERR_LOG_MAX bytes or more becomes proxy.stderr.log.1, the one old copy; a smaller one is appended to.
The tick that follows the log by offset (_mesh_off_watch, set up before the proxy starts) reads the new file from
its top."""
from __future__ import annotations

import os
import pathlib

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli/amdx.py", "amdx_cli_proxy_stderr_log_rotate_3258", cache=False)


@pytest.fixture
def log(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    p = pathlib.Path(amdx._ipc_state_dir("rot3258")) / "proxy.stderr.log"
    p.parent.mkdir(parents=True, mode=0o700)
    return p


def _open(log):
    out = amdx._ipc_proxy_log(str(log))
    out.write(b"new launch\n")
    out.close()


def test_a_log_over_the_cap_is_rotated_at_launch(log):
    old = b"x" * amdx.PROXY_STDERR_LOG_MAX
    log.write_bytes(old)
    (log.parent / "proxy.stderr.log.1").write_bytes(b"older\n")
    _open(log)
    assert log.read_bytes() == b"new launch\n"
    assert (log.parent / "proxy.stderr.log.1").read_bytes() == old


def test_a_log_under_the_cap_is_appended_to(log):
    log.write_bytes(b"x" * (amdx.PROXY_STDERR_LOG_MAX - 1))
    _open(log)
    assert log.stat().st_size == amdx.PROXY_STDERR_LOG_MAX - 1 + len(b"new launch\n")
    assert not (log.parent / "proxy.stderr.log.1").exists()


def test_the_cap_is_the_reasoning_proxys_one_mib():
    assert amdx.PROXY_STDERR_LOG_MAX == amdx.RPROXY_LOG_MAX == 1 << 20


def test_a_tick_set_up_before_the_rotation_reads_the_new_file_from_its_top(log):
    log.write_bytes(b"x" * amdx.PROXY_STDERR_LOG_MAX)
    st = amdx._log_follow_start(str(log))   # _mesh_off_watch: before _ipc_supervise opens the log
    _open(log)
    fd = os.open(str(log), os.O_RDONLY)
    try:
        amdx._log_follow_check(st, fd)
        os.lseek(fd, st["pos"], os.SEEK_SET)
        assert os.read(fd, 4096) == b"new launch\n"
    finally:
        os.close(fd)


def test_a_failed_rename_keeps_appending_to_the_old_log(log, monkeypatch):
    """Windows refuses to rename a file another process (an old proxy) still holds open: the launch goes on."""
    def refused(*a, **k):
        raise PermissionError(13, "the file is in use")
    monkeypatch.setattr(amdx.os, "replace", refused)
    log.write_bytes(b"x" * amdx.PROXY_STDERR_LOG_MAX)
    _open(log)
    assert log.stat().st_size == amdx.PROXY_STDERR_LOG_MAX + len(b"new launch\n")
    assert log.read_bytes().endswith(b"new launch\n")
    assert not (log.parent / "proxy.stderr.log.1").exists()


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_a_planted_link_is_never_rotated(log, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_bytes(b"x" * amdx.PROXY_STDERR_LOG_MAX)
    log.symlink_to(target)
    with pytest.raises(OSError):
        amdx._ipc_proxy_log(str(log))
    assert not (log.parent / "proxy.stderr.log.1").exists()
    assert target.stat().st_size == amdx.PROXY_STDERR_LOG_MAX
