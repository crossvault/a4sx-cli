"""B7 F6 layer 2: a browser cell's Chrome runs in a network namespace whose only way out is the filter (Linux).

Unit tests with fakes: the decision (kernel switches, display, a real try in a child, the opt-out that never weakens a
host with namespaces), the display rule (an X display only through its socket file, else Wayland only, else refused),
the runner's command line and Chrome's env, the filter on a unix socket, the launch's and the host's texts. The
runner itself is run for real with its namespace step replaced (fd passing, the pipe's EOF, the exit status, the
relay). Where this host allows unprivileged user namespaces, an integration test proves that inside the namespace UDP
and a TCP connect to anything but the filter fail, and the filter's path works; it is skipped where they aren't
available (e.g. a Docker container with the default seccomp profile)."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import textwrap
import time

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

bh = amdx._browser_mod()
HOST_FILE = os.path.realpath(bh.__file__)


def _sockets(*paths):
    return lambda p: p in paths


# --- the display ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("env_,socks,want", [
    ({"DISPLAY": ":0"}, ("/tmp/.X11-unix/X0",), (None, False)),
    ({"DISPLAY": "unix:1.0"}, ("/tmp/.X11-unix/X1",), (None, False)),
    ({"DISPLAY": ":0"}, (), (bh.WHY_NETNS_DISPLAY_NO_FILE.format(display=":0"), False)),
    ({"DISPLAY": "localhost:10.0"}, (), (bh.WHY_NETNS_DISPLAY_TCP.format(display="localhost:10.0"), False)),
    ({"DISPLAY": "host:0"}, ("/tmp/.X11-unix/X0",), (bh.WHY_NETNS_DISPLAY_TCP.format(display="host:0"), False)),
    ({"DISPLAY": "localhost:10.0", "WAYLAND_DISPLAY": "wayland-1", "XDG_RUNTIME_DIR": "/run/user/1"},
     ("/run/user/1/wayland-1",), (None, True)),
    ({"DISPLAY": ":0", "WAYLAND_DISPLAY": "/run/user/1/wayland-1"}, ("/run/user/1/wayland-1", "/tmp/.X11-unix/X0"),
     (None, False)),
    ({"WAYLAND_DISPLAY": "wayland-1", "XDG_RUNTIME_DIR": "/run/user/1"}, ("/run/user/1/wayland-1",), (None, False)),
    ({"WAYLAND_DISPLAY": "wayland-1"}, ("wayland-1",), (bh.WHY_NETNS_NO_DISPLAY, False)),   # relative, no runtime dir
    ({"WAYLAND_DISPLAY": "wayland-1", "XDG_RUNTIME_DIR": "/run/user/1"}, (), (bh.WHY_NETNS_NO_DISPLAY, False)),
    ({}, (), (bh.WHY_NETNS_NO_DISPLAY, False)),
])
def test_the_display_is_reached_only_through_a_socket_file(env_, socks, want):
    assert bh.netns_display(env_, is_socket=_sockets(*socks)) == want


def test_a_tcp_display_next_to_wayland_becomes_wayland_only(monkeypatch):
    monkeypatch.setattr(bh, "_is_socket", _sockets("/run/user/1/wayland-1"))
    env_ = {"DISPLAY": "localhost:10.0", "XAUTHORITY": "/h/.Xauthority", "WAYLAND_DISPLAY": "/run/user/1/wayland-1",
            "PATH": "/bin"}
    out, extra = bh.netns_env(env_)
    assert "DISPLAY" not in out and "XAUTHORITY" not in out and out["WAYLAND_DISPLAY"] == "/run/user/1/wayland-1"
    assert extra == ["--ozone-platform=wayland"] and env_["DISPLAY"] == "localhost:10.0"   # the caller's untouched
    monkeypatch.setattr(bh, "_is_socket", _sockets("/tmp/.X11-unix/X0"))
    assert bh.netns_env({"DISPLAY": ":0"}) == ({"DISPLAY": ":0"}, [])


# --- the decision ---------------------------------------------------------------------------------------------------
def _read(**vals):
    files = {"unprivileged_userns_clone": "/proc/sys/kernel/unprivileged_userns_clone",
             "max_user_namespaces": "/proc/sys/user/max_user_namespaces",
             "apparmor": "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"}
    got = {files[k]: v for k, v in vals.items()}
    return lambda p: got.get(p)


X0 = {"DISPLAY": ":0"}


def test_the_kernel_switches_then_the_display_then_a_real_try(monkeypatch):
    monkeypatch.setattr(bh, "_is_socket", _sockets("/tmp/.X11-unix/X0"))
    tried = []

    def probe():
        tried.append(1)
        return None
    assert bh.netns_why(X0, read=_read(unprivileged_userns_clone="0"), probe=probe) == bh.WHY_NETNS_USERNS_OFF
    assert bh.netns_why(X0, read=_read(max_user_namespaces="0"), probe=probe) == bh.WHY_NETNS_USERNS_OFF
    assert bh.netns_why(X0, read=_read(apparmor="1"), probe=probe) == bh.WHY_NETNS_APPARMOR
    assert bh.netns_why({"DISPLAY": "h:0"}, read=_read(), probe=probe) == bh.WHY_NETNS_DISPLAY_TCP.format(display="h:0")
    assert tried == []                                               # nothing tried before the cheap checks pass
    assert bh.netns_why(X0, read=_read(unprivileged_userns_clone="1", apparmor="0"), probe=probe) is None
    assert tried == [1]
    denied = bh.WHY_NETNS_DENIED.format(err="Operation not permitted")
    assert bh.netns_why(X0, read=_read(), probe=lambda: denied) == denied


def test_the_plan_fails_closed_and_the_opt_out_never_weakens(monkeypatch):
    monkeypatch.setattr(bh, "netns_why", lambda env, *a: env.get("WHY"))
    assert bh.netns_plan({}, platform="darwin") == ("layer1", None)          # layer 2 isn't there: said at the start
    assert bh.netns_plan({}, platform="freebsd13") == ("layer1", None)
    assert bh.netns_plan({}, platform="linux") == ("netns", None)
    assert bh.netns_plan({"WHY": "w"}, platform="linux") == ("refused", "w")
    assert bh.netns_plan({"WHY": "w", bh.NETNS_OPT_OUT_ENV: "yes"}, platform="linux") == ("refused", "w")
    assert bh.netns_plan({"WHY": "w", bh.NETNS_OPT_OUT_ENV: "1"}, platform="linux") == ("layer1", "w")
    assert bh.netns_plan({bh.NETNS_OPT_OUT_ENV: "1"}, platform="linux") == ("netns", None)


def test_the_probe_runs_in_a_child_and_says_why(monkeypatch):
    calls = []

    class R:
        returncode, stdout = 1, "Operation not permitted\n"
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: calls.append(argv) or R())
    assert bh._netns_probe() == bh.WHY_NETNS_DENIED.format(err="Operation not permitted")
    assert calls[0][1:] == ["-I", HOST_FILE, "netns-probe"]
    R.returncode, R.stdout = 0, ""
    assert bh._netns_probe() is None

    def boom(*a, **k):
        raise subprocess.TimeoutExpired("x", 1)
    monkeypatch.setattr(subprocess, "run", boom)
    assert bh._netns_probe() == bh.WHY_NETNS_DENIED.format(err="TimeoutExpired")


def test_the_real_probe_agrees_with_the_host():
    """Whatever this host allows: the probe's answer is the namespace's real availability, never a crash."""
    why = bh._netns_probe()
    assert why is None or why.startswith("the system refused a new network namespace: ")


# --- the runner's command line, Chrome's argv ------------------------------------------------------------------------
def test_the_runner_wraps_chromes_own_argv():
    cargv = bh.chrome_argv("/opt/chrome", "/p", bh.NETNS_PROXY_PORT)
    assert f"--proxy-server=http://127.0.0.1:{bh.NETNS_PROXY_PORT}" in cargv
    argv = bh.netns_argv(cargv, "/run/x/browser-proxy.sock", (12, 15), python="/usr/bin/python3")
    assert argv[:11] == ["/usr/bin/python3", "-I", HOST_FILE, "netns-run", "--sock", "/run/x/browser-proxy.sock",
                         "--port", str(bh.NETNS_PROXY_PORT), "--fds", "12,15", "--"]
    assert argv[11:] == cargv and "--no-sandbox" not in argv


def test_the_runner_refuses_bad_arguments(capsys):
    assert bh.netns_run(["--sock", "/s", "--port", "1"]) == 2               # no "--", no Chrome
    assert bh.netns_run(["--sock", "/s", "--port", "1", "--fds", "1,2", "--", "c"]) == 2   # never stdout/stderr
    assert bh.NETNS_FAILED_MARK in capsys.readouterr().err


# --- the filter on a unix socket -------------------------------------------------------------------------------------
def test_the_filter_listens_on_a_0600_unix_socket_and_asks_for_the_secret(tmp_path):
    import tempfile
    d = tempfile.mkdtemp(prefix="f6u", dir="/tmp")
    path = os.path.join(d, bh.NETNS_SOCK)
    p = bh.FilterProxy(secret="s")
    p.start_unix(path)
    try:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(5)
        c.connect(path)
        c.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        assert c.recv(64).startswith(b"HTTP/1.1 407")
        c.close()
    finally:
        p.stop()
        assert not os.path.exists(path)
        os.rmdir(d)


# --- the runner for real, its namespace step replaced ----------------------------------------------------------------
RUNNER = textwrap.dedent("""
    import importlib.util, os, sys
    spec = importlib.util.spec_from_file_location("bh", sys.argv[1])
    bh = importlib.util.module_from_spec(spec); spec.loader.exec_module(bh)
    bh.netns_enter = lambda **k: None      # the test host: no namespace, everything else as in a browser cell
    sys.exit(bh.netns_run(sys.argv[2:]))
""")

FAKE_CHROME = textwrap.dedent("""
    import os, socket, sys, time
    port, mode = int(sys.argv[1]), sys.argv[2]
    got = os.read(3, 100)                                   # the CDP pipe: fd 3 in, fd 4 out
    s = socket.create_connection(("127.0.0.1", port), 5)    # --proxy-server: the runner's loopback port
    s.sendall(b"CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n")
    reply = s.recv(64)
    os.write(4, got + b"|" + reply.split(b"\\r\\n")[0])
    os.close(4)
    if mode == "signal":
        os.kill(os.getpid(), 15)
    time.sleep(0.5)
    sys.exit(int(mode))
""")


@pytest.mark.parametrize("mode,want", [("0", 0), ("3", 3), ("signal", -15)])
def test_the_runner_passes_the_pipe_relays_to_the_filter_and_exits_as_chrome(tmp_path, mode, want):
    import tempfile
    d = tempfile.mkdtemp(prefix="f6r", dir="/tmp")
    sock = os.path.join(d, bh.NETNS_SOCK)
    proxy = bh.FilterProxy(secret="s")
    proxy.start_unix(sock)
    (tmp_path / "runner.py").write_text(RUNNER)
    (tmp_path / "chrome.py").write_text(FAKE_CHROME)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    to_r, to_w = os.pipe()
    from_r, from_w = os.pipe()
    proc = subprocess.Popen([sys.executable, "-I", str(tmp_path / "runner.py"), HOST_FILE, "--sock", sock, "--port",
                             str(port), "--fds", f"{to_r},{from_w}", "--", sys.executable, "-I",
                             str(tmp_path / "chrome.py"), str(port), mode], pass_fds=(to_r, from_w))
    os.close(to_r)
    os.close(from_w)
    try:
        os.write(to_w, b"hello")
        out = b""
        while True:
            b = os.read(from_r, 4096)
            if not b:
                break
            out += b
        eof_at = time.monotonic()
        rc = proc.wait(15)
        assert out == b"hello|HTTP/1.1 407 Proxy Authentication Required"   # the pipe through, the filter reached
        if mode != "signal":   # the runner's own copies are closed: EOF came when Chrome closed fd 4, before it ended
            assert time.monotonic() - eof_at > 0.3
        assert rc == want                                    # a close stays a close, a crash a crash
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(to_w)
        os.close(from_r)
        proxy.stop()
        os.rmdir(d)


def test_the_runner_without_a_namespace_starts_no_chrome(tmp_path):
    """Where the namespace can't be made, the runner says so in the log and Chrome never runs (fail closed)."""
    if bh._netns_probe() is None:
        pytest.skip("this host allows unprivileged user namespaces")
    marker = tmp_path / "chrome-ran"
    r_, w_ = os.pipe()
    try:
        r = subprocess.run([sys.executable, "-I", HOST_FILE, "netns-run", "--sock", "/nonexistent", "--port", "3128",
                            "--fds", f"{r_},{w_}", "--", "/bin/sh", "-c", f"touch {marker}"], capture_output=True,
                           text=True, timeout=30, pass_fds=(r_, w_), stdin=subprocess.DEVNULL)
    finally:
        os.close(r_)
        os.close(w_)
    assert r.returncode == bh.NETNS_FAILED_RC and bh.NETNS_FAILED_MARK in r.stderr and not marker.exists()


# --- the launch and the host -----------------------------------------------------------------------------------------
def _launchable(monkeypatch, tmp_path, plan):
    chrome = tmp_path / "chrome"
    chrome.write_text("#!/bin/sh\n")
    chrome.chmod(0o755)
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "browser")
    monkeypatch.setattr(amdx, "_browser_chrome_path", lambda: str(chrome))
    monkeypatch.setattr(bh, "display_missing", lambda *a, **k: False)
    monkeypatch.setattr(bh, "sandbox_why", lambda *a, **k: None)
    monkeypatch.setattr(bh, "netns_plan", lambda *a, **k: plan)
    key = tmp_path / "cell.key"
    key.write_text("k")
    key.chmod(0o600)
    cell = {"name": "shop-browser", "mesh_id": "msh_" + "a" * 20, "instance_id": "ins_1", "key": str(key)}
    return argparse.Namespace(mesh_cell=cell, harness="browser", mesh_cell_kind="browser")


def _pre():
    return {"name": "shop-browser", "island": "isl", "mesh": {"cell": {}}}


def test_the_launch_refuses_without_a_namespace_before_anything_starts(env, monkeypatch, tmp_path, capsys):
    a = _launchable(monkeypatch, tmp_path, ("refused", "user namespaces are off"))
    started = []
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *x, **k: started.append(x) or 0)
    with pytest.raises(SystemExit) as e:
        amdx._launch_browser(a, None, _pre())
    assert str(e.value) == ("a4sx: not started: a browser cell's browser runs without a network of its own, and this "
                            "system can't give it one (user namespaces are off). Nothing was started. To run it anyway, "
                            "with UDP only turned off and not prevented, set A4SX_BROWSER_WITHOUT_NETNS=1.")
    assert started == [] and "Chrome for Testing" not in capsys.readouterr().err


def test_the_launch_with_layer_2_says_so_and_tells_the_host(env, monkeypatch, tmp_path, capsys):
    a = _launchable(monkeypatch, tmp_path, ("netns", None))
    got = {}
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, *x: got.update(argv=argv) or 0)
    assert amdx._launch_browser(a, None, _pre()) == 0
    assert got["argv"][got["argv"].index("--netns") + 1] == "on"
    err = capsys.readouterr().err
    assert bh.TEXT_START_NETNS in err and bh.TEXT_START_UDP_LIMIT not in err


def test_the_launch_opted_out_says_why_and_the_udp_limit(env, monkeypatch, tmp_path, capsys):
    a = _launchable(monkeypatch, tmp_path, ("layer1", "AppArmor blocks user namespaces for programs without a profile"))
    got = {}
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, *x: got.update(argv=argv) or 0)
    assert amdx._launch_browser(a, None, _pre()) == 0
    assert got["argv"][got["argv"].index("--netns") + 1] == "off"
    err = capsys.readouterr().err
    assert ("A4SX_BROWSER_WITHOUT_NETNS=1: this browser cell runs without a network of its own (AppArmor blocks user "
            "namespaces for programs without a profile).") in err
    assert bh.TEXT_START_UDP_LIMIT in err and bh.TEXT_START_NETNS not in err


def test_the_launch_on_macos_keeps_layer_1_and_says_so(env, monkeypatch, tmp_path, capsys):
    a = _launchable(monkeypatch, tmp_path, ("layer1", None))
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *x: 0)
    assert amdx._launch_browser(a, None, _pre()) == 0
    err = capsys.readouterr().err
    assert bh.TEXT_START_UDP_LIMIT in err and "A4SX_BROWSER_WITHOUT_NETNS" not in err and bh.TEXT_START_NETNS not in err


@pytest.mark.parametrize("flag,opt_out", [("on", ""), ("off", "1"), (None, "")])
def test_the_host_checks_again_and_honours_off_only_where_no_namespace_can_be_made(env, monkeypatch, tmp_path, flag,
                                                                                   opt_out):
    cfg, run = tmp_path / "cfgd", tmp_path / "rund"
    for d in (cfg, run):
        d.mkdir(mode=0o700)
    for k, v in (("A4SX_MESH_CFG", str(cfg)), ("A4SX_MESH_RUN", str(run)), ("A4SX_MESH_CELL", "shop-browser"),
                 ("A4SX_HARNESS", "1")):
        monkeypatch.setenv(k, v)
    mid = "msh_" + "a" * 20
    profile = amdx._browser_profile_dir(mid, "shop-browser")
    monkeypatch.setattr(bh, "display_missing", lambda *a, **k: False)
    monkeypatch.setattr(bh, "sandbox_why", lambda *a, **k: None)
    seen = []
    monkeypatch.setattr(bh, "netns_plan", lambda env=None, **k: seen.append(env[bh.NETNS_OPT_OUT_ENV])
                        or ("refused", "user namespaces are off"))
    argv = ["--chrome", "/c", "--profile", profile, "--allow", "/a", "--log", "/l", "--mesh-id", mid, "--kind",
            "browser"] + (["--netns", flag] if flag else [])
    with pytest.raises(SystemExit) as e:
        amdx._browser_host_main(argv)
    assert seen == [opt_out] and "can't give it one (user namespaces are off)" in str(e.value)


# --- the mount namespace's plan, the network check, the runner's end (fakes) ------------------------------------------
def test_the_masks_are_run_and_tmp_and_var_run_only_when_its_own_dir():
    dirs = {"/run", "/tmp", "/var/run"}
    assert bh.netns_masks(exists=dirs.__contains__, islink=lambda p: p == "/var/run",
                          realpath=lambda p: "/run" if p == "/var/run" else p) == ["/run", "/tmp"]
    assert bh.netns_masks(exists=dirs.__contains__, islink=lambda p: False, realpath=lambda p: p) == [
        "/run", "/tmp", "/var/run"]


def test_only_what_chrome_needs_is_kept_and_never_a_mask_whole():
    env_ = {"WAYLAND_DISPLAY": "/run/user/1000/wayland-1", "DISPLAY": ":0", "XAUTHORITY": "/run/user/1000/xauth_x",
            "HOME": "/st/cell/home", "XDG_RUNTIME_DIR": "/st/cell/xdg/run", "DBUS_SESSION_BUS_ADDRESS": "disabled:"}
    chrome = ["/opt/cft/chrome", "--user-data-dir=/st/cell/profile", "about:blank"]
    kept = bh.netns_keep(env_, "/run/user/1000/a4sx/r/browser-proxy.sock", chrome, realpath=lambda p: p)
    assert kept[:4] == [("/run/user/1000/a4sx/r/browser-proxy.sock", "socket"), ("/run/user/1000/wayland-1", "socket"),
                        ("/tmp/.X11-unix/X0", "socket"), ("/run/user/1000/xauth_x", "file")]
    assert ("/st/cell/profile", "dir") in kept and ("/opt/cft", "chrome_dir") in kept and ("/st/cell/home", "dir") in kept
    keep = [p for p, _k in kept]
    assert not any("bus" in k for k in keep)                     # the session bus is never bound back
    plan = bh.netns_mount_plan(keep, ["/run", "/tmp"], realpath=lambda p: p)
    assert plan == ["/tmp/.X11-unix/X0", "/run/user/1000/xauth_x", "/run/user/1000/wayland-1",
                    "/run/user/1000/a4sx/r/browser-proxy.sock"]   # files one by one, nothing outside the masks
    assert bh.netns_mount_plan(["/tmp/cell", "/tmp/cell/profile"], ["/tmp"], realpath=lambda p: p) == ["/tmp/cell"]
    never = bh.netns_runtime_dirs({"WAYLAND_DISPLAY": "/run/user/1000/wayland-1"}, uid=1000)
    for whole in ("/run/user/1000", "/run/user"):                 # the person's runtime dir (the session bus …)
        with pytest.raises(ValueError):
            bh.netns_mount_plan([whole], ["/run", "/tmp"], realpath=lambda p: p, whole_never=never)
    assert bh.netns_mount_plan(["/run/user/1000/wayland-1"], ["/run"], realpath=lambda p: p, whole_never=never) == [
        "/run/user/1000/wayland-1"]
    for whole in ("/run", "/tmp", "/tmp/"):
        with pytest.raises(ValueError):
            bh.netns_mount_plan(["/tmp/x", whole], ["/run", "/tmp"], realpath=lambda p: p.rstrip("/") or "/")


@pytest.fixture
def mask(tmp_path):
    """A stand-in for /run: real files of each kind under it."""
    m = tmp_path / "run"
    m.mkdir()
    sk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sk.bind(str(m / "proxy.sock"))
    (m / "xauth").write_text("x")
    (m / "cell").mkdir()
    (m / "cell" / "profile").mkdir()
    (m / "bus").mkdir()
    (m / "link").symlink_to(m / "bus")
    yield m
    sk.close()


def _hold(entries, mask, uid=None, required=()):
    held = bh.netns_hold(entries, [str(mask)], uid=os.getuid() if uid is None else uid, required=required)
    for _rp, fd, _d in held:
        os.close(fd)
    return [(rp, d) for rp, _fd, d in held]


def test_kept_paths_of_the_right_kind_are_held_once(mask):
    m = str(mask)
    got = _hold([(f"{m}/proxy.sock", "socket"), (f"{m}/xauth", "file"), (f"{m}/cell", "dir"),
                 (f"{m}/cell/profile", "dir"), ("/usr", "chrome_dir"), (f"{m}/gone", "file")], mask,
                required=[f"{m}/proxy.sock"])
    assert got == [(f"{m}/proxy.sock", False), (f"{m}/xauth", False), (f"{m}/cell", True)]   # /usr: not under a mask


@pytest.mark.parametrize("entry", [("link", "dir"), ("link", "chrome_dir"), ("xauth", "socket"), ("proxy.sock", "file"),
                                   ("cell", "file"), ("xauth", "dir")])
def test_a_kept_path_that_isnt_what_it_should_be_is_refused(mask, entry):
    path = f"{mask}/{entry[0]}"
    with pytest.raises(OSError) as e:
        _hold([(path, entry[1])], mask)
    assert str(e.value) == f"a path the browser needs isn't what it should be ({path})"


def test_kept_paths_must_be_the_persons_own(mask):
    if os.getuid() != 0:
        pytest.skip("needs to give a file to another owner")
    m = str(mask)
    for name in ("xauth", "cell"):
        os.chown(f"{m}/{name}", 12345, 12345)
        with pytest.raises(OSError, match="isn't what it should be"):
            _hold([(f"{m}/{name}", "file" if name == "xauth" else "dir")], mask)
    os.chown(f"{m}/cell", 0, 0)
    assert _hold([(f"{m}/cell", "chrome_dir")], mask, uid=12345) == [(f"{m}/cell", True)]   # root's: Chrome's dir ok
    with pytest.raises(OSError):
        _hold([(f"{m}/cell", "dir")], mask, uid=12345)


def test_a_required_path_missing_is_named(mask):
    path = f"{mask}/gone.sock"
    with pytest.raises(OSError) as e:
        _hold([(path, "socket")], mask, required=[path])
    assert str(e.value) == f"a path the browser needs is missing ({path})"
    assert bh.TEXT_NETNS_ERR_MISSING.format(path="\x1b[2Jx") == "a path the browser needs is missing (\x1b[2Jx)"


def test_unreadable_routes_fail_closed():
    with pytest.raises(OSError, match="can't be read"):
        bh.netns_check(["lo"], flags_of=lambda n: 0x49, read=lambda p: None)


def test_the_resolver_rules_are_in_chromes_argv():
    argv = bh.chrome_argv("/c", "/p", 1)
    assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in argv and argv[-1] == "about:blank"


def test_down_fallback_tunnels_pass_and_anything_up_or_routed_fails():
    up = {"lo": 0x49, "sit0": 0x80, "tunl0": 0x80, "ip6tnl0": 0x80}
    v6_lo = "00000000000000000000000000000001 80 00000000000000000000000000000000 00 0 0 1 00200001 lo\n"
    files = {"/proc/net/route": "Iface\tDestination\n", "/proc/net/ipv6_route": v6_lo}
    bh.netns_check(list(up), flags_of=up.__getitem__, read=files.get)
    with pytest.raises(OSError, match="sit0"):
        bh.netns_check(list(up), flags_of={**up, "sit0": 0x81}.__getitem__, read=files.get)
    with pytest.raises(OSError, match="route"):
        bh.netns_check(["lo"], flags_of=up.__getitem__,
                       read={**files, "/proc/net/route": "Iface\tDestination\neth0\t00000000\n"}.get)
    with pytest.raises(OSError, match="route"):
        bh.netns_check(["lo"], flags_of=up.__getitem__,
                       read={**files, "/proc/net/ipv6_route": v6_lo + v6_lo.replace(" lo", " eth0")}.get)
    bh.netns_check(["lo"], flags_of=up.__getitem__, read={"/proc/net/route": "Iface\n"}.get)   # no IPv6 at all: fine


@pytest.mark.parametrize("rc,want", [(0, 0), (3, 3), (-15, -15), (-9, 137), (-17, 128 + 17)])
def test_the_runner_ends_as_chrome_did(rc, want):
    code = (f"import importlib.util, sys; s = importlib.util.spec_from_file_location('bh', {HOST_FILE!r}); "
            f"bh = importlib.util.module_from_spec(s); s.loader.exec_module(bh); sys.exit(bh._exit_as({rc}))")
    assert subprocess.run([sys.executable, "-I", "-c", code], timeout=30).returncode == want


def test_layer_1_runs_chrome_through_the_same_runner_with_no_shell(monkeypatch, tmp_path):
    got = {}

    class P:
        def __init__(self, cmd, **k):
            got.update(cmd=cmd, k=k)
    monkeypatch.setattr(subprocess, "Popen", P)
    _proc, w, r = bh.start_chrome(["/c", "about:blank"], {}, str(tmp_path / "log"))
    os.close(w)
    os.close(r)
    assert got["cmd"][1:4] == ["-I", HOST_FILE, "fds-run"] and "/bin/sh" not in got["cmd"]
    assert got["cmd"][4] == "--fds" and got["cmd"][-3:] == ["--", "/c", "about:blank"]
    _proc, w, r = bh.start_chrome(["/c"], {}, str(tmp_path / "log"), netns_sock="/r/s")
    os.close(w)
    os.close(r)
    assert got["cmd"][3:7] == ["netns-run", "--sock", "/r/s", "--port"]


CWD_CHROME = textwrap.dedent("""
    import os
    os.write(4, os.getcwd().encode()); os.close(4)
""")


def _run_runner(tmp_path, runner_src, chrome_src, cwd, env_=None):
    import tempfile
    d = tempfile.mkdtemp(prefix="f6c", dir="/tmp")
    sock = os.path.join(d, bh.NETNS_SOCK)
    proxy = bh.FilterProxy(secret="s")
    proxy.start_unix(sock)
    (tmp_path / "runner.py").write_text(runner_src)
    (tmp_path / "chrome.py").write_text(chrome_src)
    to_r, to_w = os.pipe()
    from_r, from_w = os.pipe()
    proc = subprocess.Popen([sys.executable, "-I", str(tmp_path / "runner.py"), HOST_FILE, "--sock", sock, "--port",
                             "0", "--fds", f"{to_r},{from_w}", "--", sys.executable, "-I", str(tmp_path / "chrome.py")],
                            pass_fds=(to_r, from_w), cwd=cwd, env=env_)
    os.close(to_r)
    os.close(from_w)
    try:
        out = _read_all(from_r)
        return out, proc.wait(15)
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(to_w)
        os.close(from_r)
        proxy.stop()
        os.rmdir(d)


def test_chrome_starts_in_its_own_home_never_in_the_launch_dir(tmp_path):
    import tempfile
    launch = tempfile.mkdtemp(prefix="f6cwd", dir="/tmp")   # the person started the cell from a dir under /tmp
    home = tmp_path / "home"
    home.mkdir()
    try:
        out, rc = _run_runner(tmp_path, RUNNER, CWD_CHROME, launch, {**os.environ, "HOME": str(home)})
        assert rc == 0 and out.decode() == str(home)
        out, rc = _run_runner(tmp_path, RUNNER, CWD_CHROME, launch, {**os.environ, "HOME": str(tmp_path / "gone")})
        assert rc == 0 and out.decode() == "/"
    finally:
        os.rmdir(launch)


def test_a_stop_before_chrome_starts_means_no_chrome(tmp_path):
    early = RUNNER.replace("bh.netns_enter = lambda **k: None", "bh.netns_enter = lambda **k: os.kill(os.getpid(), 15)")
    marker = tmp_path / "chrome-ran"
    chrome = f"open({str(marker)!r}, 'w').close()\n"
    out, rc = _run_runner(tmp_path, early, chrome, str(tmp_path))
    assert rc == 128 + 15 and out == b"" and not marker.exists()


LAYER1_CHROME = textwrap.dedent("""
    import os, sys, time
    os.write(4, os.read(3, 100) + b"|" + str(os.getpid()).encode())
    os.close(4)
    time.sleep(float(sys.argv[1]))
""")


def _pipes_above_9():
    hold = [os.open("/dev/null", os.O_RDONLY) for _ in range(10)]   # so the pipe ends get numbers above 9 (dash)
    to_r, to_w = os.pipe()
    from_r, from_w = os.pipe()
    for fd in hold:
        os.close(fd)
    assert min(to_r, from_w) > 9
    return to_r, to_w, from_r, from_w


def _read_all(fd):
    out = b""
    while True:
        b = os.read(fd, 4096)
        if not b:
            return out
        out += b


def test_layer_1_runner_takes_fds_above_9_and_chrome_dies_with_it(tmp_path):
    (tmp_path / "chrome.py").write_text(LAYER1_CHROME)
    to_r, to_w, from_r, from_w = _pipes_above_9()
    argv = bh.runner_argv([sys.executable, "-I", str(tmp_path / "chrome.py"), "30"], (to_r, from_w))
    proc = subprocess.Popen(argv, pass_fds=(to_r, from_w))
    os.close(to_r)
    os.close(from_w)
    try:
        os.write(to_w, b"hi")
        got = _read_all(from_r)
        assert got.startswith(b"hi|")
        chrome = int(got.split(b"|")[1])
        proc.kill()                                            # the runner killed outright: Chrome goes with it
        proc.wait(10)
        for _ in range(100):
            try:
                os.kill(chrome, 0)
            except ProcessLookupError:
                break
            try:
                with open(f"/proc/{chrome}/stat") as f:
                    if f.read().split(") ")[1].startswith("Z"):   # a zombie waiting for init is gone too
                        break
            except (ProcessLookupError, FileNotFoundError):   # reaped between the two checks: gone
                break
            time.sleep(0.05)
        else:
            pytest.fail("Chrome outlived its runner")
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(to_w)
        os.close(from_r)


# --- the filter: names it refuses never reach a resolver ---------------------------------------------------------------
@pytest.mark.parametrize("host", ["printer.local", "localhost", "a.localhost", "intranet", "x.internal", "nas.lan",
                                  "r.home.arpa", "www.google.com", "update.googleapis.com"])
def test_refused_names_never_reach_the_resolver(host):
    asked = []

    def resolve(*a, **k):
        asked.append(a[0])
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))]
    events = []
    p = bh.FilterProxy(secret="s", resolve=resolve, on_event=lambda kind, **kw: events.append(kind))
    port = p.start()
    try:
        c = socket.create_connection(("127.0.0.1", port), 5)
        c.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: {p.auth_header}\r\n\r\n"
                  .encode())
        assert c.recv(64).startswith(b"HTTP/1.1 403")
        c.close()
    finally:
        p.stop()
    assert asked == [] and events == ["refused"]


def test_the_new_texts_are_as_listed():
    assert bh.TEXT_START_NETNS == ("This browser cell's browser has no network of its own: its only way out to the "
                                   "internet and your local network is a4sx's filter, so web pages can't send UDP or "
                                   "reach those past it.")                      # approved, verbatim
    assert bh.TEXT_NETNS_FAILED.format(why="x") == ("not started: the browser's own network couldn't be set up (x), "
                                                    "and a browser cell never runs without it here. Nothing was "
                                                    "started.")


# --- for real: a namespace on this host (skipped where unprivileged user namespaces aren't available) ----------------
INSIDE = textwrap.dedent("""
    import fcntl, json, os, socket, struct, sys
    port, displays = int(sys.argv[1]), [d for d in sys.argv[2:] if d]
    out = {}
    def tri(name, f):
        try:
            f(); out[name] = "ok"
        except OSError as e:
            out[name] = e.__class__.__name__ + ":" + str(e.errno)
    def udp(addr):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", addr); s.close()
    def tcp(addr):
        socket.create_connection(addr, 3).close()
    def unix(path):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(3); s.connect(path); s.close()
    tri("udp_dns", lambda: udp(("8.8.8.8", 53)))
    tri("udp_mdns", lambda: udp(("224.0.0.251", 5353)))
    tri("udp_lan", lambda: udp(("192.168.1.1", 3478)))
    tri("tcp_web", lambda: tcp(("1.1.1.1", 443)))
    tri("tcp_lan", lambda: tcp(("10.0.0.1", 80)))
    tri("tcp_v6", lambda: tcp(("2606:4700:4700::1111", 443)))
    tri("dns_name", lambda: socket.getaddrinfo("example.com", 443))
    tri("dns_local", lambda: socket.getaddrinfo("printer.local", 443))
    for p in ("/run/dbus/system_bus_socket", "/run/systemd/resolve/io.systemd.Resolve", "/run/nscd/socket",
              "/run/avahi-daemon/socket", "/run/docker.sock", "/run/user/%d/bus" % os.getuid()):
        tri("unix:" + p, lambda p=p: unix(p))
    for d in displays:
        tri("display:" + d, lambda d=d: unix(d))
    up = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _i, n in socket.if_nameindex():
        fl = struct.unpack("16sH14x", fcntl.ioctl(s, 0x8913, struct.pack("16sH14x", n.encode(), 0)))[1]
        if fl & 1:
            up.append(n)
    out["up"] = up
    out["routes4"] = [l.split()[0] for l in open("/proc/net/route").read().splitlines()[1:] if l.split()]
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(b"CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n")
    out["proxy"] = s.recv(64).split(b"\\r\\n")[0].decode()
    os.write(4, json.dumps(out).encode()); os.close(4)
""")


def _host_displays():
    """The display sockets reachable here (outside), each to be checked inside too."""
    out = []
    for d in [os.path.join("/tmp/.X11-unix", n) for n in sorted(os.listdir("/tmp/.X11-unix"))
              if n.startswith("X") and n[1:].isdigit()] if os.path.isdir("/tmp/.X11-unix") else []:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(d)
            s.close()
            out.append(d)
        except OSError:
            pass
    wl = os.environ.get("WAYLAND_DISPLAY") or ""
    run = os.environ.get("XDG_RUNTIME_DIR") or ""
    path = wl if os.path.isabs(wl) else (os.path.join(run, wl) if wl and run else "")
    if path and bh._is_socket(path):
        out.append(path)
    return out


def test_inside_the_namespace_only_the_filter_is_reachable(tmp_path):
    why = bh._netns_probe()
    if why is not None:
        pytest.skip(f"no unprivileged user namespaces here: {why}")
    import tempfile
    d = tempfile.mkdtemp(prefix="f6i", dir="/tmp")
    sock = os.path.join(d, bh.NETNS_SOCK)
    proxy = bh.FilterProxy(secret="s")
    proxy.start_unix(sock)
    (tmp_path / "inside.py").write_text(INSIDE)
    displays = _host_displays()
    to_r, to_w = os.pipe()
    from_r, from_w = os.pipe()
    argv = bh.runner_argv([sys.executable, "-I", str(tmp_path / "inside.py"), str(bh.NETNS_PROXY_PORT), *displays],
                          (to_r, from_w), sock=sock, keep=[str(tmp_path)])
    env_ = {**os.environ, "DISPLAY": "", "WAYLAND_DISPLAY": ""}
    env_.pop("XDG_RUNTIME_DIR", None)   # as in a browser cell (chrome_env gives Chrome a private one)
    for p in displays:   # each display socket kept the way a browser cell keeps its own
        if "/.X11-unix/X" in p:
            env_["DISPLAY"] = ":" + p.rsplit("X", 1)[1]
        else:
            env_["WAYLAND_DISPLAY"] = p
    proc = subprocess.Popen(argv, pass_fds=(to_r, from_w), env=env_)
    os.close(to_r)
    os.close(from_w)
    try:
        out = _read_all(from_r)
        assert proc.wait(30) == 0
        got = json.loads(out)
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(to_w)
        os.close(from_r)
        proxy.stop()
        os.rmdir(d)
    assert got["up"] == ["lo"] and got["routes4"] == []
    for k in ("udp_dns", "udp_mdns", "udp_lan", "tcp_web", "tcp_lan", "tcp_v6"):
        assert got[k] != "ok", (k, got[k])                    # ENETUNREACH: no route at all
    assert got["dns_name"] != "ok" and got["dns_local"] != "ok"   # no resolver reachable (gaierror is an OSError)
    for k, v in got.items():
        if k.startswith("unix:"):
            assert v.startswith("FileNotFoundError"), (k, v)  # /run is an empty tmpfs: the service sockets are gone
    for d_ in displays:
        assert got["display:" + d_] == "ok", d_                # the display's socket file still works
    assert got["proxy"].startswith("HTTP/1.1 407")            # the filter's path works (and still wants the secret)
