"""The suite's network guard (tests/conftest.py): no test reaches a real host, in-process
or from a subprocess, unless it is marked @pytest.mark.live_probe. Nothing here touches the network: the refused
connects go to documentation addresses (TEST-NET-1, RFC 5737) and are stopped before any packet leaves."""
import os
import socket
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

import pytest

from tests import conftest as guard

DOC_ADDR = ("192.0.2.1", 443)          # TEST-NET-1: never routed

# The guard's port is bound and never listens. Linux and Windows refuse a connect to it at once; macOS lets it time out.
# Nothing gets through either way, so a child waits only briefly there, and the time-out counts as stopped.
WAIT = 3 if sys.platform == "darwin" else 20
STOPPED = ("refused", "timed out") if sys.platform == "darwin" else ("refused",)


@pytest.fixture
def short_dir():
    """A folder with a short path: a unix socket's path may have 104 characters on macOS, and tmp_path is longer there."""
    d = tempfile.mkdtemp(prefix="ng", dir="/tmp" if os.path.isdir("/tmp") else None)
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _drop_hits(before):
    del guard._LIVE_CALLS[before:]      # the refusal was the point: don't fail this test at teardown


def test_non_loopback_connect_is_refused():
    before = len(guard._LIVE_CALLS)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(guard.LiveHostCallBlocked, match="live_probe"):
            s.connect(DOC_ADDR)
        with pytest.raises(guard.LiveHostCallBlocked):
            s.connect_ex(DOC_ADDR)
        with pytest.raises(guard.LiveHostCallBlocked):
            socket.create_connection(DOC_ADDR, timeout=1)
        assert len(guard._LIVE_CALLS) - before == 3
    finally:
        s.close()
        _drop_hits(before)


def test_loopback_connect_works():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    try:
        c = socket.create_connection(srv.getsockname(), timeout=5)
        c.close()
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        assert c.connect_ex(srv.getsockname()) == 0
        c.close()
    finally:
        srv.close()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform == "win32", reason="AF_UNIX is POSIX-only")
def test_unix_socket_is_allowed(short_dir):
    path = os.path.join(short_dir, "s")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(path)
        c.close()
    finally:
        srv.close()


def test_guard_env_is_set_and_port_is_closed():
    for k in guard.NET_GUARD_PROXY_VARS:
        assert os.environ[k] == guard.NET_GUARD_URL
    for k in guard.NET_GUARD_NO_PROXY_VARS:
        assert os.environ[k] == "127.0.0.1,localhost,::1,127.0.0.0/8"
    assert os.environ["PYTEST_NET_GUARD"] == "1"
    assert os.environ["PYTHONPATH"].split(os.pathsep)[0] == guard.NET_GUARD_SITE_DIR
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        assert s.connect_ex(("127.0.0.1", guard.NET_GUARD_PORT)) != 0     # bound, never listening
    finally:
        s.close()


def test_base_default_points_at_the_closed_port_when_unset():
    if any((guard._NET_GUARD_ORIGINALS.get(k) or "").strip() for k in guard.NET_GUARD_BASE_VARS):
        pytest.skip("the run itself sets a base; the guard leaves it alone")
    assert os.environ.get("A4SX_BASE") == guard.NET_GUARD_URL


def test_subprocess_to_a_real_host_fails_fast_via_the_proxy_env():
    code = ("import urllib.request, sys\n"
            "print(urllib.request.getproxies().get('https'))\n"
            "try:\n"
            f"    urllib.request.urlopen('https://example.com', timeout={WAIT})\n"
            "except Exception as e:\n"
            "    print(type(e).__name__, e); sys.exit(3)\n"
            "sys.exit(0)\n")
    t0 = time.monotonic()
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    took = time.monotonic() - t0
    assert r.returncode == 3, (r.stdout, r.stderr)
    assert r.stdout.split()[0] == guard.NET_GUARD_URL       # the guard's own port was asked, not the network
    assert any(w in r.stdout.lower() for w in STOPPED), r.stdout          # the closed proxy port, not a DNS or TLS error
    assert took < 15


class _Stub:
    """A one-route HTTP stub on a loopback address (IPv4 or IPv6), in a thread."""

    def __init__(self, host):
        import http.server
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.end_headers()
                self.wfile.write(b"stub")

            def log_message(self, *a):
                pass

        class S(http.server.HTTPServer):
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

        self.srv = S((host, 0), H)
        self.port = self.srv.server_address[1]
        self.url = f"http://[{host}]:{self.port}/" if ":" in host else f"http://{host}:{self.port}/"
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "::1"])
def test_a_child_reaches_a_loopback_stub_directly(host):
    """Review M1: [::1] and all of 127/8 stay direct for a child's urllib (NO_PROXY can't say so to Python: the child
    guard on PYTHONPATH does), and in-process too."""
    try:
        stub = _Stub(host)
    except OSError as e:
        pytest.skip(f"no {host} here: {e}")
    try:
        code = "import urllib.request, sys; print(urllib.request.urlopen(sys.argv[1], timeout=20).read().decode())"
        r = subprocess.run([sys.executable, "-c", code, stub.url], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and r.stdout.strip() == "stub", (r.stdout, r.stderr[-2000:])
        assert urllib.request.urlopen(stub.url, timeout=20).read() == b"stub"   # in-process
    finally:
        stub.close()


def test_a_python_childs_raw_socket_is_refused_too():
    """Proxies only cover HTTP clients; the child guard (tests/_netguard_site) refuses a raw connect and a UDP send."""
    code = ("import socket\n"
            "for f in (lambda: socket.socket().connect(('192.0.2.1', 9)),\n"
            "          lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('192.0.2.1', 9))):\n"
            "    try:\n"
            "        f(); print('through')\n"
            "    except ConnectionRefusedError as e:\n"
            "        print('refused', 'network guard' in str(e))\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.stdout.split() == ["refused", "True", "refused", "True"], (r.stdout, r.stderr[-2000:])


def test_the_child_guard_keeps_loopback_and_unix_open(short_dir):
    code = ("import socket, sys\n"
            "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(5)\n"
            "c = socket.socket(); c.connect(s.getsockname()); c.close()\n"
            "if hasattr(socket, 'AF_UNIX') and sys.platform != 'win32':\n"
            "    u = socket.socket(socket.AF_UNIX); u.bind(sys.argv[1]); u.listen(1)\n"
            "    v = socket.socket(socket.AF_UNIX); v.connect(sys.argv[1])\n"
            "print('ok')\n")
    r = subprocess.run([sys.executable, "-c", code, os.path.join(short_dir, "s")], capture_output=True, text=True, timeout=60)
    assert r.stdout.strip() == "ok", r.stderr[-2000:]


def test_in_process_udp_to_a_real_host_is_refused():
    before = len(guard._LIVE_CALLS)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(guard.LiveHostCallBlocked):
            s.sendto(b"x", DOC_ADDR)
        with pytest.raises(guard.LiveHostCallBlocked):
            s.sendto(b"x", 0, DOC_ADDR)
        lo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        lo.bind(("127.0.0.1", 0))
        s.sendto(b"x", lo.getsockname())                 # loopback: allowed
        lo.close()
    finally:
        s.close()
        _drop_hits(before)


@pytest.mark.skipif(not hasattr(socket.socket, "sendmsg"), reason="socket.sendmsg is POSIX-only")
def test_in_process_udp_sendmsg_to_a_real_host_is_refused():
    before = len(guard._LIVE_CALLS)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(guard.LiveHostCallBlocked):
            s.sendmsg([b"x"], [], 0, DOC_ADDR)
    finally:
        s.close()
        _drop_hits(before)


def test_the_docker_guard_path_runs_the_net_check_first():
    """Review L1: the docker guard wraps the live-host guard (its `_socket` is the socket module), so a connect through
    it is checked for non-loopback too."""
    assert guard._PRE_DOCKER_CONNECT is guard._guarded_connect
    assert socket.socket.connect is guard._docker_guarded_connect


def test_no_proxy_is_one_httpx_can_read():
    """httpx builds its proxy mounts from NO_PROXY for every client: an entry it can't parse ("[::1]") broke them all."""
    httpx = pytest.importorskip("httpx")
    with httpx.Client() as c:                       # raised httpx.InvalidURL with "[::1]" in NO_PROXY
        assert c is not None


def test_guarded_env_merges_the_guard_into_a_hand_built_env():
    from tests._netguard import guarded_env
    e = guarded_env({"PATH": "/usr/bin", "HOME": "/h", "PYTHONPATH": "/x"})
    assert e["PATH"] == guard.CLAUDE_ISOLATION_BIN_DIR + os.pathsep + "/usr/bin" and e["HOME"] == "/h"
    assert e["HTTPS_PROXY"] == guard.NET_GUARD_URL and e["NO_PROXY"] == guard.NET_GUARD_NO_PROXY
    assert e["PYTHONPATH"] == guard.NET_GUARD_SITE_DIR + os.pathsep + "/x" and e["PYTEST_NET_GUARD"] == "1"
    assert e["A4SX_BASE"] == guard.NET_GUARD_URL
    assert "A4SX_BASE" not in guarded_env({"PATH": "/usr/bin"}, base=False)
    assert guarded_env({"AGENT_MDX_BASE": "mine.example"}).get("A4SX_BASE") is None   # its own base wins
    code = f"import urllib.request; urllib.request.urlopen('https://example.com', timeout={WAIT})"
    child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if sys.platform == "win32" and "SYSTEMROOT" in os.environ:
        child_env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                       env=guarded_env(child_env))
    assert r.returncode != 0 and any(w in r.stderr.lower() for w in STOPPED), r.stderr[-2000:]


def test_the_guard_is_applied_again_at_the_start_of_each_test_part_1():
    """Review L3: a test that changes os.environ without monkeypatch (and never restores it) can't leave the next test
    unguarded. Part 1 drops the variables, part 2 finds them back (on the same worker or another: it holds either
    way, and a single-process run checks the re-apply itself)."""
    assert guard.NET_GUARD_PROXY_VARS
    for k in guard.NET_GUARD_PROXY_VARS:
        assert os.environ.get(k) == guard.NET_GUARD_URL
    for k in guard.NET_GUARD_PROXY_VARS:              # a loop of its own: on Windows http_proxy and HTTP_PROXY are one variable
        os.environ.pop(k, None)
        assert k not in os.environ


def test_the_guard_is_applied_again_at_the_start_of_each_test_part_2():
    for k in guard.NET_GUARD_PROXY_VARS:
        assert os.environ.get(k) == guard.NET_GUARD_URL


@pytest.mark.live_probe
def test_live_probe_is_exempt():
    # simulated: no real host is contacted, only the lifted guard is checked
    assert guard._NET_GUARD_LIFTED[0] is True
    for k in guard.NET_GUARD_NAMES:
        assert os.environ.get(k) == guard._NET_GUARD_ORIGINALS.get(k)
    assert os.environ.get("A4SX_BASE") == guard._NET_GUARD_ORIGINALS.get("A4SX_BASE")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        guard._check(s, DOC_ADDR)                       # no LiveHostCallBlocked
    finally:
        s.close()


def test_guard_is_back_after_a_live_probe():
    assert guard._NET_GUARD_LIFTED[0] is False
    assert os.environ["HTTPS_PROXY"] == guard.NET_GUARD_URL


def test_live_probe_marker_is_registered(pytestconfig):
    assert any(m.startswith("live_probe:") for m in pytestconfig.getini("markers"))


def test_cli_scratch_home_isolates_windows_profile_env_vars(monkeypatch, tmp_path):
    """On win32, _cli_tests_use_a_scratch_home must isolate USERPROFILE, APPDATA,
    LOCALAPPDATA, and XDG_CONFIG_HOME into created subdirs under the scratch home."""
    import pathlib
    import types

    scratch_root = tmp_path / "scratch_home"
    scratch_root.mkdir()
    fake_request = types.SimpleNamespace(
        node=types.SimpleNamespace(path=pathlib.Path("tests/test_cli_dummy.py"))
    )
    fake_factory = types.SimpleNamespace(mktemp=lambda name: scratch_root)

    monkeypatch.setattr(guard.sys, "platform", "win32")
    for var in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(var, f"real-{var}")

    fn = (guard._cli_tests_use_a_scratch_home._get_wrapped_function()
          if hasattr(guard._cli_tests_use_a_scratch_home, "_get_wrapped_function")
          else guard._cli_tests_use_a_scratch_home.__wrapped__)
    gen = fn(fake_request, monkeypatch, fake_factory, None)
    next(gen)
    try:
        assert os.environ["HOME"] == str(scratch_root)
        assert os.environ["USERPROFILE"] == str(scratch_root)
        assert os.environ["APPDATA"] == str(scratch_root / "AppData" / "Roaming")
        assert os.environ["LOCALAPPDATA"] == str(scratch_root / "AppData" / "Local")
        assert os.environ["XDG_CONFIG_HOME"] == str(scratch_root / ".config")
        for var in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME"):
            assert pathlib.Path(os.environ[var]).is_dir(), f"{var} directory was not created"
    finally:
        gen.close()


def test_can_symlink_is_unconditionally_true_on_posix_and_probes_on_win32(monkeypatch):
    """can_symlink() must return True unconditionally on non-win32 without probing,
    and return False on win32 when os.symlink raises WinError 1314."""
    def _deny_symlink(src, dst):
        err = OSError("A required privilege is not held by the client")
        err.winerror = 1314
        raise err

    monkeypatch.setattr(guard, "_WIN_CAN_SYMLINK", None)
    monkeypatch.setattr(guard._os, "symlink", _deny_symlink)

    # Non-win32: unconditionally True, never probes or weakens POSIX.
    monkeypatch.setattr(guard.sys, "platform", "linux")
    assert guard.can_symlink() is True

    # win32 with unprivileged symlink error: False (and cached).
    monkeypatch.setattr(guard.sys, "platform", "win32")
    monkeypatch.setattr(guard, "_WIN_CAN_SYMLINK", None)
    assert guard.can_symlink() is False

    # win32 when symlink succeeds: True.
    monkeypatch.setattr(guard, "_WIN_CAN_SYMLINK", None)
    monkeypatch.setattr(guard._os, "symlink", lambda src, dst: None)
    assert guard.can_symlink() is True
