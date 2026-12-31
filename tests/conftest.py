"""What every test of this repository gets: guards for the computer the tests run on.

Tests start programs, open sockets and write folders. On a developer's computer there may be a real a4sx, a real Claude Code, a
browser and a docker daemon. So, for every test and for the programs it starts:

* no connection to another host, only to this computer (@pytest.mark.live_probe lifts it);
* no docker daemon (@pytest.mark.real_docker and PYTEST_REAL_DOCKER=1 lift it);
* no real `claude`, no browser and no other opener: stubs take their place;
* a home folder of its own; the folders of an a4sx that runs here are never changed;
* what a test leaves in the temp folder, or still running, goes at its end, or the test fails.

A test that reaches for one of these fails, even when the code under test caught the error. No package but pytest is needed for it;
tests/requirements.txt has what single tests import.
"""
import importlib.util
import ipaddress
import json as _json
import os
import socket
import sys

import pytest


# ---------------------------------------------------------------------------------------------
# Never call a live host from the test suite: a default address in the code under test may be a real server.
# Under test, every outbound socket connect to a non-loopback address raises, and the test that
# made it fails at teardown even if the code under test swallowed the error. In-process
# transports (TestClient, httpx.ASGITransport) open no socket and are unaffected; loopback
# servers a test starts itself, and AF_UNIX sockets other
# than the docker daemon's, are allowed.
# ---------------------------------------------------------------------------------------------
class LiveHostCallBlocked(RuntimeError):
    """A test tried to open a network connection to a non-loopback host."""


_LIVE_CALLS: list[str] = []
# An xdist worker (or a pytest a test starts) inherits PYTHONPATH and with it the child guard (tests/_netguard_site,
# below): this process has its own guard, which a live_probe test can lift, so the child one goes first.
_sc = __import__("sys").modules.get("sitecustomize")
if getattr(_sc, "PYTEST_NET_GUARD_CHILD", False):
    _sc.uninstall_socket_guard()
_REAL_CONNECT = socket.socket.connect
_REAL_CONNECT_EX = socket.socket.connect_ex


def _is_local(address) -> bool:
    host = address[0] if isinstance(address, tuple) else None
    if host is None:                                   # AF_UNIX path / abstract socket
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if host in ("localhost", ""):
        return True
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False                                   # an unresolved hostname: not provably local
    mapped = getattr(ip, "ipv4_mapped", None)
    ip = mapped or ip
    return ip.is_loopback or ip.is_unspecified


#: [True] while a @pytest.mark.live_probe test runs: the in-process guard is lifted (see below)
_NET_GUARD_LIFTED = [False]


def _check(sock, address) -> None:
    if _NET_GUARD_LIFTED[0]:
        return
    if sock.family in (socket.AF_INET, socket.AF_INET6) and not _is_local(address):
        _LIVE_CALLS.append(repr(address))
        raise LiveHostCallBlocked(f"test suite tried to connect to non-loopback {address!r}; a test that must "
                                  f"reach a real host is marked @pytest.mark.{LIVE_PROBE_MARKER}")


def _guarded_connect(self, address):
    _check(self, address)
    return _REAL_CONNECT(self, address)


def _guarded_connect_ex(self, address):
    _check(self, address)
    return _REAL_CONNECT_EX(self, address)


_REAL_CREATE_CONNECTION = socket.create_connection


def _guarded_create_connection(address, *args, **kwargs):
    """socket.create_connection: a literal non-loopback address is refused before anything is sent; a host name is
    resolved first and refused when any of its addresses is non-loopback (the connect guard is the backstop)."""
    if not _NET_GUARD_LIFTED[0] and isinstance(address, tuple) and address:
        host = address[0]
        if not _is_local((host,)):
            try:
                infos = socket.getaddrinfo(host, address[1] if len(address) > 1 else None, 0, socket.SOCK_STREAM)
            except (OSError, UnicodeError):
                infos = None                          # unresolvable: the real call raises its own error
            if infos is None or any(not _is_local((ai[4][0],)) for ai in infos):
                if infos is not None:
                    _LIVE_CALLS.append(repr(address))
                    raise LiveHostCallBlocked(f"test suite tried to connect to non-loopback {address!r}; a test that "
                                              f"must reach a real host is marked @pytest.mark.{LIVE_PROBE_MARKER}")
    return _REAL_CREATE_CONNECTION(address, *args, **kwargs)


_REAL_SENDTO = socket.socket.sendto
_REAL_SENDMSG = getattr(socket.socket, "sendmsg", None)


def _guarded_sendto(self, data, *args):
    """UDP too: sendto(data, address) / sendto(data, flags, address) to a non-loopback address."""
    if args:
        _check(self, args[-1])
    return _REAL_SENDTO(self, data, *args)


def _guarded_sendmsg(self, buffers, *args, **kwargs):
    address = kwargs.get("address", args[2] if len(args) > 2 else None)
    if address is not None:
        _check(self, address)
    return _REAL_SENDMSG(self, buffers, *args, **kwargs)


# create_connection resolves a host name itself and the real call resolves it again: a second answer
# that is non-loopback is still caught, by the connect guard. Code that uses the C type _socket.socket directly
# (immutable, can't be patched) is out of reach, as before.
socket.socket.connect = _guarded_connect
socket.socket.connect_ex = _guarded_connect_ex
socket.socket.sendto = _guarded_sendto
if hasattr(socket.socket, "sendmsg"):
    socket.socket.sendmsg = _guarded_sendmsg
socket.create_connection = _guarded_create_connection


# ---------------------------------------------------------------------------------------------
# Subprocesses too: a command line that a test starts without an address of its own would talk to the real server.
# The in-process guard above can't see a child, so before any test runs (and again at the start of
# each test) the suite's environment, which every child inherits unless a test hands it a fresh env:
#
#   * points every proxy variable at a loopback port that is bound and never listens (held for the whole session, so
#     nothing else gets it): a CLI/Python/Go/curl child that tries a real host is refused at once;
#   * keeps loopback direct with NO_PROXY = NET_GUARD_NO_PROXY, so a test's own stub servers still work. Go and curl
#     (7.86+) take the 127.0.0.0/8 CIDR; Python's urllib matches names only (127.0.0.1, localhost), so the child
#     guard below (and the same patch in this process) makes every loopback host, [::1] included, direct for it;
#   * gives A4SX_BASE (the CLI's server; its default is the production apex) the same closed port, only where neither
#     A4SX_BASE nor AGENT_MDX_BASE is set already; a test that sets its own base still wins. The env var beats a base
#     stored in amdx.json (_mesh_reg_base, _load_lib), so a test that relies on a stored base deletes A4SX_BASE;
#   * puts tests/_netguard_site first on PYTHONPATH with PYTEST_NET_GUARD=1: its sitecustomize refuses a Python
#     child's own non-loopback connects and UDP sends (proxies only cover HTTP clients), unless the child runs with
#     -I/-E or drops PYTHONPATH.
#
# A test that hands a child a hand-built env merges the guard in with tests/_netguard.guarded_env(env). Not covered,
# by design: a child under `env -i` inside a shell string, and the agy cells' children: the CLI strips every proxy
# variable for them (AGY_ENV_DROP in cli/amdx.py).
#
# Opt-out: @pytest.mark.live_probe. While such a test runs, the in-process guard is lifted and the variables are
# back to what the run started with. Nothing in the suite is a live probe today.
# ---------------------------------------------------------------------------------------------
LIVE_PROBE_MARKER = "live_probe"
NET_GUARD_PROXY_VARS = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
NET_GUARD_NO_PROXY_VARS = ("NO_PROXY", "no_proxy")
# no "[::1]" entry: httpx reads one as host ":" port and raises InvalidURL ("Invalid port: ':1]'") for every client
# it makes from the env; Python children get [::1] (and all of 127/8) direct from the child guard instead. httpx
# (0.28) also ignores the 127.0.0.0/8 entry: an httpx client to a stub on 127.0.0.2 goes to the closed proxy port, so a
# stub that httpx talks to listens on 127.0.0.1 (or [::1]), or the client is built with trust_env=False
NET_GUARD_NO_PROXY = "127.0.0.1,localhost,::1,127.0.0.0/8"
NET_GUARD_BASE_VAR = "A4SX_BASE"
NET_GUARD_BASE_VARS = ("A4SX_BASE", "AGENT_MDX_BASE")
NET_GUARD_FLAG_VAR = "PYTEST_NET_GUARD"           # read by tests/_netguard_site/sitecustomize.py
NET_GUARD_SITE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_netguard_site")
NET_GUARD_NAMES = NET_GUARD_PROXY_VARS + NET_GUARD_NO_PROXY_VARS + NET_GUARD_BASE_VARS + ("PYTHONPATH",
                                                                                          NET_GUARD_FLAG_VAR)
#: the run's own values of every variable the guard sets (JSON; None = unset), so an xdist worker, which inherits
#: the controller's guarded env, still knows the originals a live probe gets back
NET_GUARD_SAVED_ENV = "PYTEST_NET_GUARD_SAVED"

_NET_GUARD_SOCK = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
_NET_GUARD_SOCK.bind(("127.0.0.1", 0))               # bound, never listen(): a connect is refused at once
NET_GUARD_PORT = _NET_GUARD_SOCK.getsockname()[1]
NET_GUARD_URL = f"http://127.0.0.1:{NET_GUARD_PORT}"


def _load_netguard_site():
    """The child guard's module, loaded under its own name for its helpers (it installs nothing then)."""
    spec = importlib.util.spec_from_file_location("_pytest_netguard_site",
                                                  os.path.join(NET_GUARD_SITE_DIR, "sitecustomize.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


netguard_site = _load_netguard_site()
real_folders = netguard_site.load_real_folders()     # nothing of an a4sx that runs on this computer goes (25 Dec 2026)
if real_folders.KEEP_ENV not in os.environ:          # an xdist worker takes what the controller saw at the start
    os.environ[real_folders.KEEP_ENV] = _json.dumps(real_folders.what_is_there(real_folders.real_folders()))
if real_folders.REAL_HOME_ENV not in os.environ:
    _rh = os.path.expanduser("~")
    if _rh and os.path.isabs(_rh):
        os.environ[real_folders.REAL_HOME_ENV] = os.path.realpath(_rh)

# A home folder for the whole run, from here on: some programs under test look for their settings when they are loaded, before any
# test begins. The command-line tests get a fresh one each (_cli_tests_use_a_scratch_home). The real one is in PYTEST_A4SX_REAL_HOME.
import site as _site  # noqa: E402

if _site.ENABLE_USER_SITE and not os.environ.get("PYTHONUSERBASE"):
    os.environ["PYTHONUSERBASE"] = _site.getuserbase()    # programs a test starts still find the packages of `pip install --user`
RUN_HOME = os.path.realpath(__import__("tempfile").mkdtemp(prefix="pytest-a4sx-home-"))
for _name in ("XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
    os.environ.pop(_name, None)
os.environ["HOME"] = RUN_HOME
if sys.platform == "win32":
    for _name, _sub in (("USERPROFILE", ""), ("APPDATA", "AppData/Roaming"), ("LOCALAPPDATA", "AppData/Local")):
        os.environ[_name] = os.path.normpath(os.path.join(RUN_HOME, _sub))
        os.makedirs(os.environ[_name], exist_ok=True)


def _cleanup_run_home(pid=os.getpid()):
    if os.getpid() == pid:
        __import__("shutil").rmtree(RUN_HOME, ignore_errors=True)


__import__("atexit").register(_cleanup_run_home)
_REAL_FOLDERS_LOG = os.path.join(__import__("tempfile").mkdtemp(prefix="pytest-a4sx-keep-"), "refused.log")


def _cleanup_real_folders_log(pid=os.getpid()):
    """At the end of the session, and at the exit of a program that only imports this file (not of a fork)."""
    if os.getpid() == pid:
        __import__("shutil").rmtree(os.path.dirname(_REAL_FOLDERS_LOG), ignore_errors=True)


__import__("atexit").register(_cleanup_real_folders_log)
os.environ[real_folders.LOG_ENV] = _REAL_FOLDERS_LOG  # one per process: the running test fails with what is in it
real_folders.install_from_env()                      # in this process; a Python child gets it from sitecustomize
import urllib.request as _urllib_request  # noqa: E402

netguard_site.patch_urllib(_urllib_request)          # in-process urllib: every loopback host direct


def _net_guard_originals() -> dict:
    saved = os.environ.get(NET_GUARD_SAVED_ENV)
    if saved:
        try:
            got = _json.loads(saved)
            if isinstance(got, dict):
                return got
        except ValueError:
            pass
    return {k: os.environ.get(k) for k in NET_GUARD_NAMES}


def net_guard_env(env=None) -> dict:
    """The variables the guard sets over `env` (os.environ by default), name -> value: the proxies, NO_PROXY, the
    child guard on PYTHONPATH, and A4SX_BASE only when `env` names no base itself. For os.environ that is decided
    on the run's ORIGINAL values: an xdist worker inherits the controller's guard base and puts its own in."""
    own = env is None
    env = os.environ if own else env
    out = {k: NET_GUARD_URL for k in NET_GUARD_PROXY_VARS}
    out.update({k: NET_GUARD_NO_PROXY for k in NET_GUARD_NO_PROXY_VARS})
    out[NET_GUARD_FLAG_VAR] = "1"
    parts = [p for p in (env.get("PYTHONPATH") or "").split(os.pathsep) if p]
    if parts[:1] != [NET_GUARD_SITE_DIR]:
        out["PYTHONPATH"] = os.pathsep.join([NET_GUARD_SITE_DIR] + [p for p in parts if p != NET_GUARD_SITE_DIR])
    if not own:                                      # a hand-built env: the folders of an a4sx on this computer stay kept
        out.update({k: os.environ[k] for k in (real_folders.KEEP_ENV, real_folders.LOG_ENV, real_folders.REAL_HOME_ENV)
                    if k in os.environ and k not in env})
    named = _NET_GUARD_ORIGINALS if own else env
    if not any((named.get(k) or "").strip() for k in NET_GUARD_BASE_VARS):
        out[NET_GUARD_BASE_VAR] = NET_GUARD_URL
    return out


def _net_guard_apply() -> None:
    os.environ.update(net_guard_env())


def _net_guard_restore() -> None:
    for k in NET_GUARD_NAMES:
        v = _NET_GUARD_ORIGINALS.get(k)
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


_NET_GUARD_ORIGINALS = _net_guard_originals()
os.environ[NET_GUARD_SAVED_ENV] = _json.dumps(_NET_GUARD_ORIGINALS)
_net_guard_apply()


@pytest.fixture
def monkeypatch(request):
    """pytest's own `monkeypatch`, but undone BEFORE the test's `tmp_path` is removed. A passed test's folder goes at once
    (pyproject.toml, tmp_path_retention_policy), and a test that replaces os.rmdir and the like must not break that."""
    if "tmp_path" in request.fixturenames:
        request.getfixturevalue("tmp_path")          # set up first, so torn down last
    with pytest.MonkeyPatch.context() as mp:
        yield mp


def _real_folders_said() -> list:
    try:
        with open(_REAL_FOLDERS_LOG, encoding="utf-8") as fh:
            said = fh.read().splitlines()
        os.truncate(_REAL_FOLDERS_LOG, 0)
        return said
    except OSError:
        return []


@pytest.fixture(autouse=True)
def _real_folders_stay():
    """Fail a test that reached for the folders of an a4sx on this computer, even if the code under test caught it."""
    yield
    said = _real_folders_said()
    if said:
        pytest.fail(f"the test reached for the folders of an a4sx on this computer: {said}", pytrace=False)


@pytest.fixture(autouse=True)
def _no_live_hosts(request):
    """Fail loudly on any attempted non-loopback connect, even one the code under test caught. A test marked
    @pytest.mark.live_probe runs with the guard lifted (in-process and the proxy/base variables)."""
    live = request.node.get_closest_marker(LIVE_PROBE_MARKER) is not None
    if live:
        _NET_GUARD_LIFTED[0] = True
        _net_guard_restore()
        try:
            yield
        finally:
            _NET_GUARD_LIFTED[0] = False
            _net_guard_apply()
        return
    _net_guard_apply()                                # whatever an earlier test left in os.environ
    before = len(_LIVE_CALLS)
    yield
    hits = _LIVE_CALLS[before:]
    if hits:
        pytest.fail(f"test attempted outbound connection(s) to non-loopback host(s): {hits}",
                    pytrace=False)


# ---------------------------------------------------------------------------------------------
# Never drive the real docker daemon from the test suite. The live-host guard
# above lets AF_UNIX and loopback through, so a test could still reach the local daemon and create,
# stop or remove real containers on a dev or ops host. Under pytest:
#
#   * a socket connect to a docker daemon endpoint raises DockerSocketBlocked: /var/run/docker.sock,
#     /run/docker.sock, rootless $XDG_RUNTIME_DIR/docker.sock and /run/user/<uid>/docker.sock, the
#     Docker Desktop / colima / Rancher Desktop / podman default sockets, and whatever DOCKER_HOST
#     points to (unix:// path, or tcp:// host:port). A path is caught after os.path.realpath (symlinks)
#     AND by (st_dev, st_ino), so a hard link or a bind mount of a known socket is caught too; a fake
#     socket a test creates under tmp_path is not. Covers socket.socket.connect/connect_ex (so stdlib
#     asyncio and the docker SDK) and, when uvloop is importable, uvloop.Loop.create_unix_connection
#     and sock_connect (libuv connects without socket.socket.connect).
#   * the `docker` CLI is shadowed by a shim on PATH that refuses (exit 125) and records the
#     subcommand (never the arguments).
#   * spawning a REAL docker/docker-compose binary is refused in-process, whatever PATH the child
#     gets (an env without PATH falls back to os.defpath = the real CLI): subprocess.Popen (so
#     subprocess.run, os.popen, asyncio subprocesses), os.exec*, os.spawn*, os.posix_spawn[p] and
#     os.system. argv[0] (or the shell command's words) is resolved like exec would and compared with
#     the real binaries by path and inode; a test's own fake `docker` script still runs.
#   * a command that picks the child's PATH itself is refused by NAME, whatever `docker` would resolve
#     to: a shell string (shell=True, os.system, os.popen, an argv `sh -c` script) or an argv list is
#     shlex-tokenized, leading VAR=value assignments and an `env` / `env -i` (any env options),
#     `sudo` or `command` prefix are skipped, and a docker / docker-compose command word behind such a
#     prefix is refused (`PATH=/usr/bin docker ps`, `env -i docker ps`, ["env", "-i", "docker"]). In
#     a shell string, a PATH assignment or `unset PATH` anywhere also makes every docker word refused.
#
# Any refusal fails the test at teardown, even if the code under test caught the error. Refusals
# outside any test window (collection, a straggling thread) are reported by the next test.
#
# Opt-in: a test that genuinely needs docker is marked @pytest.mark.real_docker; it is SKIPPED unless
# the run sets PYTEST_REAL_DOCKER=1 (or a repo opt-in env below: 1/true/yes, case-insensitive). The
# grant covers the marked test's own setup, call and teardown, and the teardown of every fixture it
# used, whenever that runs (a module/session-scoped fixture is torn down after a later test). Other
# tests in the same module, and fixtures only they use, stay refused, including during the module-end
# teardown that follows an unmarked last test. The grant is PROCESS-WIDE for those windows: any other
# thread, or any subprocess spawned then, also reaches the daemon. With the opt-in on,
# collection-time probes are allowed too.
#
# Out of scope (documented, not enforced): a Python or other child process that opens the socket
# itself (curl --unix-socket, a helper script, the SDK in a child), a shell or script child run with
# an env that has no PATH and then calling `docker` (its shell falls back to its own default PATH),
# PATH changes hidden from the tokenizer (a sourced file, eval, variable expansion), uvloop
# subprocesses, a daemon listening on a socket path nobody names (we do not probe a peer for the
# docker API: peer probing stays documented-only), and code that uses the C-level _socket.socket
# directly.
# ---------------------------------------------------------------------------------------------
import os as _os
import re as _re
import shlex as _shlex
import shutil as _shutil
import socket as _socket
import stat as _stat
import subprocess as _subprocess
import tempfile as _tempfile
import threading as _threading
import urllib.parse as _urlparse

import pytest


class DockerSocketBlocked(PermissionError):
    """A test tried to reach the docker daemon without @pytest.mark.real_docker + the run opt-in."""


REAL_DOCKER_MARKER = "real_docker"
REAL_DOCKER_ENV = "PYTEST_REAL_DOCKER"
LEGACY_REAL_DOCKER_OPT_INS = ()
_TRUTHY = ("1", "true", "yes")


def real_docker_opted_in(environ=None, legacy=None):
    env = _os.environ if environ is None else environ
    if env.get(REAL_DOCKER_ENV, "") == "1":
        return True
    names = LEGACY_REAL_DOCKER_OPT_INS if legacy is None else legacy
    return any(env.get(k, "").strip().lower() in _TRUTHY for k in names)


REAL_DOCKER_OPTED_IN = real_docker_opted_in()
_DOCKER_HOST_AT_START = _os.environ.get("DOCKER_HOST", "")
_XDG_AT_START = _os.environ.get("XDG_RUNTIME_DIR", "")
_ROOTLESS_SOCK = _re.compile(r"^(/var)?/run/user/[^/]+/(docker\.sock|podman/podman\.sock)$")
_DOCKER_LOCK = _threading.Lock()
_DOCKER_HITS = []                   # in-process refusals (socket, uvloop, exec)
_DOCKER_SEEN = [0, 0]               # [in-process hits, shim refusals] already reported
_DOCKER_ALLOWED = [REAL_DOCKER_OPTED_IN]   # open during collection only if opted in, then per test


def _docker_hosts():
    return [h for h in {_DOCKER_HOST_AT_START, _os.environ.get("DOCKER_HOST", "")} if h]


def docker_socket_paths():
    """Every docker daemon socket path we refuse, literal and resolved."""
    paths = {"/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock"}
    for xdg in {_XDG_AT_START, _os.environ.get("XDG_RUNTIME_DIR", "")}:
        if xdg:
            paths.add(_os.path.join(xdg, "docker.sock"))
            paths.add(_os.path.join(xdg, "podman", "podman.sock"))
    home = _os.path.expanduser("~")
    for rel in (".docker/run/docker.sock", ".docker/desktop/docker.sock", ".colima/docker.sock",
                ".colima/default/docker.sock", ".rd/docker.sock"):
        paths.add(_os.path.join(home, rel))
    for h in _docker_hosts():
        if h.startswith("unix://"):
            paths.add(h[len("unix://"):])
    out = set()
    for p in paths:
        out.add(_os.path.normpath(p))
        out.add(_os.path.realpath(p))
    return out


def _inode(path):
    try:
        st = _os.stat(path)
    except (OSError, ValueError):
        return None
    return (st.st_dev, st.st_ino)


def _is_docker_unix_target(address):
    if isinstance(address, (bytes, bytearray, memoryview)):
        address = bytes(address)
        if address[:1] == b"\0":
            return False                                   # abstract socket (dockerd never uses one)
        address = _os.fsdecode(address)
    if isinstance(address, _os.PathLike):
        address = _os.fspath(address)
    if not isinstance(address, str) or not address or address[0] == "\0":
        return False
    targets = docker_socket_paths()
    for c in (_os.path.normpath(_os.path.abspath(address)), _os.path.realpath(address)):
        if c in targets or _ROOTLESS_SOCK.match(c):
            return True
    ino = _inode(address)                                  # a hard link / bind mount of a known socket
    return ino is not None and any(_inode(t) == ino for t in targets)


def _loopbackish(host):
    h = str(host).strip("[]").split("%", 1)[0].lower()
    if h in ("localhost", "", "0.0.0.0", "::"):
        return True
    try:
        import ipaddress
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or ip.is_unspecified


def _is_docker_tcp_target(address):
    if not (isinstance(address, tuple) and len(address) >= 2):
        return False
    host, port = address[0], address[1]
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    for h in _docker_hosts():
        u = _urlparse.urlsplit(h)
        if u.scheme not in ("tcp", "http", "https") or not u.hostname:
            continue
        try:
            ports = (u.port,) if u.port else (2375, 2376)
        except ValueError:
            continue
        if port in ports and (str(host).lower() == u.hostname.lower()
                              or (_loopbackish(host) and _loopbackish(u.hostname))):
            return True
    return False


def _refuse(hit, what="reach the docker daemon at"):
    with _DOCKER_LOCK:
        _DOCKER_HITS.append(hit)
    raise DockerSocketBlocked("test suite tried to %s %s; mark the test @pytest.mark.real_docker and run "
                              "with %s=1" % (what, hit, REAL_DOCKER_ENV))


def _docker_check(sock, address):
    if _DOCKER_ALLOWED[0]:
        return
    fam = getattr(sock, "family", None)
    if fam == getattr(_socket, "AF_UNIX", object()) and _is_docker_unix_target(address):
        _refuse("unix:%s" % (_os.fsdecode(bytes(address)) if isinstance(address, (bytes, bytearray, memoryview))
                             else _os.fspath(address)))
    elif fam in (_socket.AF_INET, _socket.AF_INET6) and _is_docker_tcp_target(address):
        _refuse("tcp:%s:%s" % (address[0], address[1]))


# `_socket` here is the socket module, so these wrap the live-host guard: the net check runs first on this path too
# (the C type _socket.socket itself is immutable and can't be patched).
_PRE_DOCKER_CONNECT = _socket.socket.connect           # the live-host guard installed above
_PRE_DOCKER_CONNECT_EX = _socket.socket.connect_ex


def _docker_guarded_connect(self, address):
    _docker_check(self, address)
    return _PRE_DOCKER_CONNECT(self, address)


def _docker_guarded_connect_ex(self, address):
    _docker_check(self, address)
    return _PRE_DOCKER_CONNECT_EX(self, address)


_socket.socket.connect = _docker_guarded_connect
_socket.socket.connect_ex = _docker_guarded_connect_ex


# --- uvloop: libuv opens unix connections without socket.socket.connect -------------------------
try:
    import uvloop as _uvloop
except Exception:                                      # not installed: nothing to patch
    _uvloop = None
if _uvloop is not None:
    _UV_CREATE_UNIX = _uvloop.Loop.create_unix_connection
    _UV_SOCK_CONNECT = _uvloop.Loop.sock_connect

    async def _uv_create_unix_connection(self, protocol_factory, path=None, *args, **kwargs):
        if path is not None and not _DOCKER_ALLOWED[0] and _is_docker_unix_target(path):
            _refuse("unix:%s (uvloop)" % _os.fspath(path))
        return await _UV_CREATE_UNIX(self, protocol_factory, path, *args, **kwargs)

    async def _uv_sock_connect(self, sock, address):
        _docker_check(sock, address)
        return await _UV_SOCK_CONNECT(self, sock, address)

    _uvloop.Loop.create_unix_connection = _uv_create_unix_connection
    _uvloop.Loop.sock_connect = _uv_sock_connect


# --- the docker CLI shim (one per pytest process; xdist workers each prepend their own) ---------
DOCKER_SHIM_PREFIX = "pytest-docker-shim-"
_DOCKER_BIN_NAMES = ("docker", "docker-compose")


def _path_without_shims(path=None):
    path = _os.environ.get("PATH", "") if path is None else path
    return _os.pathsep.join(d for d in path.split(_os.pathsep)
                            if not _os.path.basename(d.rstrip("/")).startswith(DOCKER_SHIM_PREFIX))


def _real_docker_bin():
    return _shutil.which("docker", path=_path_without_shims()) or ""


REAL_DOCKER_BIN = _real_docker_bin()


def _real_docker_binaries():
    """(dev, ino) of every real docker / docker-compose binary we can find (PATH, os.defpath, the usual
    install dirs). Computed once; a test's own fake script is never one of these."""
    cands = set()
    for name in _DOCKER_BIN_NAMES:
        for path in (_path_without_shims(), _os.defpath):
            hit = _shutil.which(name, path=path)
            if hit:
                cands.add(hit)
        for d in ("/usr/bin", "/usr/local/bin", "/bin", "/snap/bin", "/opt/homebrew/bin",
                  "/usr/libexec/docker/cli-plugins", "/usr/local/lib/docker/cli-plugins"):
            cands.add(_os.path.join(d, name))
    return {i for i in (_inode(c) for c in cands) if i is not None}


REAL_DOCKER_INODES = _real_docker_binaries()


def is_real_docker_binary(path):
    if not path:
        return False
    ino = _inode(path)
    return ino is not None and ino in REAL_DOCKER_INODES


def _resolve_exec(prog, env_path):
    """Where exec would find `prog` (PATH from the child's env, os.defpath if it has none)."""
    if isinstance(prog, bytes):
        prog = _os.fsdecode(prog)
    prog = _os.fspath(prog)
    if _os.sep in prog:
        return prog
    return _shutil.which(prog, path=_os.defpath if env_path is None else env_path)


def _env_path(env):
    if env is None:
        return _os.environ.get("PATH")
    for k in ("PATH", b"PATH"):
        if k in env:
            v = env[k]
            return _os.fsdecode(v) if isinstance(v, bytes) else v
    return None


_SHELL_WORD = _re.compile(r"(?:^|[\s;&|()`])((?:[^\s;&|()`'\"]*/)?docker(?:-compose)?)(?=$|[\s;&|()`])")


def _check_exec(prog, env_path, label=None, search=True):
    if _DOCKER_ALLOWED[0] or prog is None:
        return
    try:
        resolved = _resolve_exec(prog, env_path) if search else _os.fsdecode(_os.fspath(prog))
    except (TypeError, ValueError):
        return
    if resolved and is_real_docker_binary(resolved):
        _refuse("exec:%s" % (label or _os.path.basename(str(resolved))), "run the real docker CLI")


# Prefixes that decide the child's PATH themselves, so resolving `docker` with our PATH proves nothing.
_ASSIGNMENT = _re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "mksh", "ash")
_SHELL_SPLIT = _re.compile(r"\|\||&&|\$\(|[;&|()`\n]")
_PATH_CHANGE = _re.compile(r"\bPATH\+?=|\bunset\b[^;&|\n]*\bPATH\b")
_ENV_ARG_OPTS = ("-u", "--unset", "-C", "--chdir")
_PATH_PREFIXES = ("sudo", "command")                  # sudo resets PATH; `command -p` uses a default one
_PASS_WORDS = _PATH_PREFIXES + ("exec", "nohup", "time", "!", "{", "then", "do", "else", "if", "while",
                                "until")


def _words(text):
    try:
        return _shlex.split(text, comments=True)
    except ValueError:                                # unbalanced quotes: fall back to whitespace
        return text.split()


def _word(w):
    if isinstance(w, _os.PathLike):
        w = _os.fspath(w)
    return _os.fsdecode(w) if isinstance(w, (bytes, bytearray)) else str(w)


def _prefixed_docker(argv, path_changed=False, depth=0):
    """The docker CLI name `argv` runs behind a PATH-deciding prefix (VAR=value, env [-i] ..., sudo,
    command), or anywhere if `path_changed`; for a `sh -c` argv, the same check on its script."""
    words = [_word(w) for w in argv]
    prefixed, i = path_changed, 0
    while i < len(words):
        w = words[i]
        base = _os.path.basename(w)
        if _ASSIGNMENT.match(w):
            prefixed, i = True, i + 1
        elif base == "env":
            prefixed, i = True, i + 1
            while i < len(words):
                a = words[i]
                if a == "--":
                    i += 1
                    break
                if a in ("-S", "--split-string"):
                    words[i:i + 2] = _words(words[i + 1]) if i + 1 < len(words) else []
                elif a.startswith("--split-string="):
                    words[i:i + 1] = _words(a.split("=", 1)[1])
                elif a.startswith("-S"):
                    words[i:i + 1] = _words(a[2:])
                elif a in _ENV_ARG_OPTS:
                    i += 2
                elif a.startswith("-") or _ASSIGNMENT.match(a):
                    i += 1
                else:
                    break
        elif base in _PASS_WORDS:
            prefixed, i = prefixed or base in _PATH_PREFIXES, i + 1
            while i < len(words) and words[i].startswith("-") and words[i] != "-":
                i += 1
        else:
            break
    if i >= len(words):
        return None
    base = _os.path.basename(words[i])
    if base in _DOCKER_BIN_NAMES:
        return base if prefixed else None
    if base in _SHELLS and depth < 4:
        for j in range(i + 1, len(words)):
            a = words[j]
            if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                return _shell_docker(words[j + 1], depth + 1) if j + 1 < len(words) else None
            if not a.startswith(("-", "+")):
                break
    return None


def _shell_docker(cmd, depth=0):
    """The docker CLI name a shell string runs behind a PATH-deciding prefix or PATH change, else None."""
    changed = bool(_PATH_CHANGE.search(cmd))
    for seg in _SHELL_SPLIT.split(cmd):
        hit = _prefixed_docker(_words(seg), changed, depth)
        if hit:
            return hit
    return None


def _check_argv(argv):
    if _DOCKER_ALLOWED[0]:
        return
    try:
        argv = list(argv)
        hit = _prefixed_docker(argv) if argv else None
    except (TypeError, ValueError):
        return
    if hit:
        _refuse("exec:%s>%s" % (_os.path.basename(_word(argv[0])), hit), "run the real docker CLI")


def _check_shell(cmd, env_path):
    if _DOCKER_ALLOWED[0] or not isinstance(cmd, (str, bytes)):
        return
    if isinstance(cmd, bytes):
        cmd = _os.fsdecode(cmd)
    hit = _shell_docker(cmd)
    if hit:
        _refuse("exec:sh:%s (PATH set by the command)" % hit, "run the real docker CLI")
    for m in _SHELL_WORD.finditer(cmd):
        _check_exec(m.group(1), env_path, "sh:" + _os.path.basename(m.group(1)))


_REAL_POPEN_INIT = _subprocess.Popen.__init__


def _guarded_popen_init(self, args, *a, **kw):
    if not _DOCKER_ALLOWED[0]:
        env_path = _env_path(kw.get("env"))
        if kw.get("shell"):
            _check_shell(args if isinstance(args, (str, bytes)) else " ".join(map(str, args)), env_path)
        else:
            prog = kw.get("executable")
            if not isinstance(args, (str, bytes, _os.PathLike)):
                argv = list(args)
                _check_argv(([prog] + argv[1:]) if prog is not None else argv)
                args = argv
            if prog is None:
                prog = args if isinstance(args, (str, bytes, _os.PathLike)) else (list(args) or [None])[0]
            _check_exec(prog, env_path)
    hook = globals().get("_CLAUDE_POPEN_HOOK")
    if hook is not None:
        args, a, kw = hook(args, a, kw)
    return _REAL_POPEN_INIT(self, args, *a, **kw)


_subprocess.Popen.__init__ = _guarded_popen_init


def _wrap_exec(name, path_arg, env_arg=None, search=False):
    real = getattr(_os, name, None)
    if real is None:
        return

    def guarded(*args, **kw):
        env = args[env_arg] if env_arg is not None and len(args) > env_arg else kw.get("env")
        _check_exec(args[path_arg], _env_path(env), search=search)
        if len(args) > path_arg + 1 and not isinstance(args[path_arg + 1], (str, bytes)):
            try:
                _check_argv([args[path_arg]] + list(args[path_arg + 1])[1:])
            except TypeError:
                pass
        hook = globals().get("_CLAUDE_EXEC_HOOK")
        restore_path = None
        if hook is not None:
            args, kw, restore_path = hook(name, path_arg, env_arg, search, args, kw)
        try:
            return real(*args, **kw)
        finally:
            if restore_path is not None:
                had_path, old_path = restore_path
                if had_path:
                    _os.environ["PATH"] = old_path
                else:
                    _os.environ.pop("PATH", None)
    guarded.__name__ = name
    setattr(_os, name, guarded)


# os.execl*/execvp* and os.spawnl*/spawnvp* call these through the os module globals.
_wrap_exec("execv", 0)
_wrap_exec("execve", 0, 2)
_wrap_exec("spawnv", 1)
_wrap_exec("spawnve", 1, 3)
_wrap_exec("spawnvp", 1, None, search=True)
_wrap_exec("spawnvpe", 1, 3, search=True)
_wrap_exec("posix_spawn", 0, 2)
_wrap_exec("posix_spawnp", 0, 2, search=True)
_REAL_OS_SYSTEM = _os.system


def _guarded_os_system(command):
    _check_shell(command, _os.environ.get("PATH"))
    hook = globals().get("_CLAUDE_SYSTEM_HOOK")
    restore_path = None
    if hook is not None:
        restore_path = hook(command)
    try:
        return _REAL_OS_SYSTEM(command)
    finally:
        if restore_path is not None:
            had_path, old_path = restore_path
            if had_path:
                _os.environ["PATH"] = old_path
            else:
                _os.environ.pop("PATH", None)


_os.system = _guarded_os_system

DOCKER_SHIM_DIR = _tempfile.mkdtemp(prefix=DOCKER_SHIM_PREFIX)
DOCKER_SHIM = _os.path.join(DOCKER_SHIM_DIR, "docker")
DOCKER_SHIM_LOG = _os.path.join(DOCKER_SHIM_DIR, "refused.log")
with open(DOCKER_SHIM, "w") as _f:
    _f.write(
        "#!/bin/sh\n"
        "# pytest docker shim: refuses unless the running test opted in.\n"
        "if [ \"${PYTEST_REAL_DOCKER_ALLOWED:-0}\" = 1 ] && [ -x %(real)s ]; then exec %(real)s \"$@\"; fi\n"
        "printf '%%s\\n' \"${1:-}\" >> %(log)s 2>/dev/null\n"
        "echo 'docker: refused under pytest; mark the test @pytest.mark.real_docker "
        "and run with %(env)s=1' >&2\n"
        "exit 125\n" % {"real": _shlex.quote(REAL_DOCKER_BIN or "/nonexistent"),
                        "log": _shlex.quote(DOCKER_SHIM_LOG), "env": REAL_DOCKER_ENV})
_os.chmod(DOCKER_SHIM, _stat.S_IRWXU)
_os.environ["PATH"] = DOCKER_SHIM_DIR + _os.pathsep + _os.environ.get("PATH", "")


def _set_docker_allowed(on):
    _DOCKER_ALLOWED[0] = bool(on)
    _os.environ["PYTEST_REAL_DOCKER_ALLOWED"] = "1" if on else "0"


_set_docker_allowed(REAL_DOCKER_OPTED_IN)


def docker_shim_refusals():
    try:
        with open(DOCKER_SHIM_LOG) as f:
            return ["docker %s (CLI)" % ln.strip() for ln in f if ln.strip()]
    except OSError:
        return []


def _cleanup_docker_shim():
    for p in (DOCKER_SHIM, DOCKER_SHIM_LOG):           # our own files, by name
        try:
            _os.unlink(p)
        except OSError:
            pass
    try:
        _os.rmdir(DOCKER_SHIM_DIR)
    except OSError:
        pass


import atexit as _atexit  # noqa: E402

_atexit.register(_cleanup_docker_shim)


# ---------------------------------------------------------------------------------------------
# Never touch the real host Claude Code config or binary from the test suite.
# Under pytest, every test and spawned subprocess gets:
#   * CLAUDE_CONFIG_DIR pointed at a session-scoped temp dir (cleaned up on exit), so no child
#     can read or mutate the developer's real Claude Code config directory;
#   * A4SX_TEST_NO_ANCESTOR_CLAUDE=1 so cli/amdx.py:_cc_plugin_ancestor_claude() never walks up to
#     a real parent `claude` process when pytest runs inside a Claude Code session;
#   * CLAUDECODE and CLAUDE_CODE_ENTRYPOINT unset so tests don't inherit an active Claude session;
#   * a non-mutating fail-loud fake `claude` stub (exit 97) in a session temp bin/ prepended to
#     PATH and set in A4SX_CLAUDE so `_claude_resolve()` and PATH lookups never reach a real host
#     `claude` binary (including `~/.local/bin/claude`). Tests that set their own fake `claude`
#     via A4SX_CLAUDE or monkeypatch/delenv(A4SX_CLAUDE) + PATH still work as intended.
# ---------------------------------------------------------------------------------------------
CLAUDE_ISOLATION_STUB_EXIT = 97
CLAUDE_ISOLATION_TEMP_ROOT = _os.path.realpath(_tempfile.gettempdir())
CLAUDE_ISOLATION_DIR = _os.path.realpath(_tempfile.mkdtemp(prefix="a4sx-pytest-claude-"))
CLAUDE_ISOLATION_CONFIG_DIR = _os.path.join(CLAUDE_ISOLATION_DIR, "config")
CLAUDE_ISOLATION_BIN_DIR = _os.path.join(CLAUDE_ISOLATION_DIR, "bin")
CLAUDE_ISOLATION_OPENER_LOG = _os.path.join(CLAUDE_ISOLATION_DIR, "opener-refused.log")
CLAUDE_ISOLATION_STUB = _os.path.join(CLAUDE_ISOLATION_BIN_DIR, "claude")
CLAUDE_ISOLATION_STUB_CMD = _os.path.join(CLAUDE_ISOLATION_BIN_DIR, "claude.cmd")
CLAUDE_ISOLATION_BROWSER_STUB = _os.path.join(CLAUDE_ISOLATION_BIN_DIR, "a4sx-blocked-browser")
CLAUDE_ISOLATION_BROWSER_STUB_CMD = _os.path.join(CLAUDE_ISOLATION_BIN_DIR, "a4sx-blocked-browser.cmd")
EXACT_CHILD_PATH_MARKER = "exact_child_path"
_EXACT_CHILD_PATH = [False]
CLAUDE_ISOLATION_OPENER_STUBS = (
    # Desktop openers / shells / launchers matching sitecustomize.py backstop
    "xdg-open",
    "gio",
    "wslview",
    "wsl-open",
    "explorer",
    "explorer.exe",
    "rundll32",
    "rundll32.exe",
    "cmd",
    "cmd.exe",
    "start",
    "open",
    "osascript",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "sensible-browser",
    "x-www-browser",
    "gnome-open",
    "gvfs-open",
    "kde-open",
    "kde-open5",
    # Python webbrowser X11 and console browser candidates
    "firefox",
    "iceweasel",
    "seamonkey",
    "mozilla-firefox",
    "mozilla",
    "google-chrome",
    "chrome",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "opera",
    "epiphany",
    "konqueror",
    "kfm",
    "kfmclient",
    "www-browser",
    "links",
    "elinks",
    "lynx",
    "w3m",
)
_os.makedirs(CLAUDE_ISOLATION_CONFIG_DIR, mode=0o700, exist_ok=True)
_os.makedirs(CLAUDE_ISOLATION_BIN_DIR, mode=0o755, exist_ok=True)


def _write_isolation_stub(
    name: str,
    label: str,
    write_cmd: bool = False,
    exit_code: int = CLAUDE_ISOLATION_STUB_EXIT,
    log_opener: bool = False,
) -> str:
    sh_path = _os.path.join(CLAUDE_ISOLATION_BIN_DIR, name)
    log_line = ""
    if log_opener:
        baked_log = _shlex.quote(CLAUDE_ISOLATION_OPENER_LOG)
        log_line = "printf '%s %s\n' " + _shlex.quote(label) + ' "$*" >> "${CLAUDE_ISOLATION_OPENER_LOG:-' + baked_log + '}" 2>/dev/null\n'
    with open(sh_path, "w", encoding="utf-8") as _f:
        _f.write(
            "#!/bin/sh\n"
            f"# pytest isolation stub: refuses to run real host {label}.\n"
            + log_line
            + f"echo '{label}: refused under pytest (blocked by tests/conftest.py)' >&2\n"
            + f"exit {exit_code}\n"
        )
    _os.chmod(sh_path, _stat.S_IRWXU | _stat.S_IRGRP | _stat.S_IXGRP | _stat.S_IROTH | _stat.S_IXOTH)
    if write_cmd or _os.name == "nt":
        cmd_name = name[:-4] + ".cmd" if name.lower().endswith(".exe") else name + ".cmd"
        cmd_path = _os.path.join(CLAUDE_ISOLATION_BIN_DIR, cmd_name)
        cmd_log = ""
        if log_opener:
            cmd_log = (
                'set "_A4SX_LOG=%CLAUDE_ISOLATION_OPENER_LOG%"\n'
                f'if "%_A4SX_LOG%"=="" set "_A4SX_LOG={CLAUDE_ISOLATION_OPENER_LOG}"\n'
                f'>> "%_A4SX_LOG%" echo {label} %*\n'
            )
        with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as _f:
            _f.write(
                "@echo off\n"
                + cmd_log
                + f"echo {label}: refused under pytest (blocked by tests/conftest.py) 1>&2\n"
                + f"exit /b {exit_code}\n"
            )
    return sh_path


_write_isolation_stub("claude", "claude", write_cmd=True, exit_code=CLAUDE_ISOLATION_STUB_EXIT, log_opener=False)
if _os.name != "nt":
    _write_isolation_stub("claude.exe", "claude", write_cmd=False, exit_code=CLAUDE_ISOLATION_STUB_EXIT, log_opener=False)
# BROWSER stub exits 0 after logging so Python's webbrowser stops immediately instead of falling through
# to google-chrome/chromium/www-browser; teardown fails loudly on any non-empty CLAUDE_ISOLATION_OPENER_LOG.
_write_isolation_stub("a4sx-blocked-browser", "browser", write_cmd=True, exit_code=0, log_opener=True)
for _opener_name in CLAUDE_ISOLATION_OPENER_STUBS:
    _write_isolation_stub(_opener_name, _opener_name, exit_code=CLAUDE_ISOLATION_STUB_EXIT, log_opener=True)
CLAUDE_ISOLATION_ALL_STUB_NAMES = (
    ("claude", "claude.cmd")
    + (("claude.exe",) if _os.name != "nt" else ())
    + CLAUDE_ISOLATION_OPENER_STUBS
)


def read_opener_refusal_log() -> list[str]:
    """Return non-empty entries recorded in this worker's CLAUDE_ISOLATION_OPENER_LOG."""
    try:
        with open(CLAUDE_ISOLATION_OPENER_LOG, encoding="utf-8", errors="replace") as _f:
            return [ln.strip() for ln in _f if ln.strip()]
    except OSError:
        return []


def consume_opener_refusal_log() -> list[str]:
    """Return and clear all entries in this worker's CLAUDE_ISOLATION_OPENER_LOG.
    Isolation self-tests call this to assert a stub fired and clear the log before teardown."""
    lines = read_opener_refusal_log()
    try:
        with open(CLAUDE_ISOLATION_OPENER_LOG, "w", encoding="utf-8") as _f:
            _f.truncate(0)
    except OSError:
        pass
    return lines


def _is_under_claude_temp(path_str: str) -> bool:
    if not path_str:
        return False
    try:
        return _os.path.commonpath([CLAUDE_ISOLATION_TEMP_ROOT, _os.path.realpath(path_str)]) == CLAUDE_ISOLATION_TEMP_ROOT
    except ValueError:
        return False


def _which_in_path_safe(prog: str, path_str: str):
    """Platform-independent PATH lookup (avoids shutil.which so monkeypatching sys.platform='win32'
    on Linux cannot crash)."""
    if not prog or not path_str:
        return None
    check_exec = _os.name != "nt"
    names = [prog]
    if _os.name == "nt" and "." not in _os.path.basename(prog):
        pathext = _os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD"
        names.extend(prog + ext.lower() for ext in pathext.split(";") if ext.startswith("."))
    for d in path_str.split(_os.pathsep):
        if not d:
            continue
        for n in names:
            cand = _os.path.join(d, n)
            try:
                if _os.path.isfile(cand) and (not check_exec or _os.access(cand, _os.X_OK)):
                    return cand
            except OSError:
                continue
    return None


def _is_isolation_stub_dir(path_str: str) -> bool:
    if not path_str:
        return False
    real = _os.path.realpath(path_str)
    if real == CLAUDE_ISOLATION_BIN_DIR:
        return True
    return _os.path.basename(real) == "bin" and _os.path.basename(_os.path.dirname(real)).startswith("a4sx-pytest-claude-")


def real_host_bin(name: str):
    """Resolve a real host executable skipping any pytest Claude/opener isolation stub bin/ (controller or worker)."""
    parts = [p for p in (_os.environ.get("PATH") or "").split(_os.pathsep) if p and not _is_isolation_stub_dir(p)]
    return _which_in_path_safe(name, _os.pathsep.join(parts))


def _path_has_non_temp_dir(path_str: str) -> bool:
    """True iff path_str contains any non-empty directory outside CLAUDE_ISOLATION_TEMP_ROOT."""
    if not path_str:
        return False
    return any(not _is_under_claude_temp(p) for p in path_str.split(_os.pathsep) if p)


def _check_exact_child_path_safe(path_str: str) -> None:
    """Under @pytest.mark.exact_child_path, keep child PATH verbatim ONLY if it does not resolve
    `claude` or any stubbed opener/browser/shell outside CLAUDE_ISOLATION_TEMP_ROOT."""
    if not path_str:
        return
    for name in CLAUDE_ISOLATION_ALL_STUB_NAMES:
        found = _which_in_path_safe(name, path_str)
        if found and not _is_under_claude_temp(found):
            raise PermissionError(
                f"refused by pytest Claude/opener isolation guard under @pytest.mark.{EXACT_CHILD_PATH_MARKER}: "
                f"child PATH={path_str!r} resolves {name!r} to {found!r} outside {CLAUDE_ISOLATION_TEMP_ROOT!r}; "
                "use a temp dir or non-existent dir (e.g. '/person/bin') instead of host bin dirs"
            )


def _insert_stub_bin_on_path(path_str: str) -> str:
    """Place CLAUDE_ISOLATION_BIN_DIR after any leading temp dirs (so test-owned temp fakes still win)
    and before all non-temp dirs (so host claude, openers, and browsers are shadowed even in python -I children)."""
    parts = [p for p in path_str.split(_os.pathsep) if p]
    idx = 0
    while idx < len(parts) and _is_under_claude_temp(parts[idx]) and parts[idx] != CLAUDE_ISOLATION_BIN_DIR:
        idx += 1
    if idx < len(parts) and parts[idx] == CLAUDE_ISOLATION_BIN_DIR:
        return path_str
    parts = [p for p in parts if p != CLAUDE_ISOLATION_BIN_DIR]
    idx = 0
    while idx < len(parts) and _is_under_claude_temp(parts[idx]):
        idx += 1
    parts.insert(idx, CLAUDE_ISOLATION_BIN_DIR)
    return _os.pathsep.join(parts)


def claude_isolation_env(env=None) -> dict:
    """Claude + desktop-opener isolation variables to merge into a hand-built child env (used by guarded_env)."""
    src_env = _os.environ if env is None else env
    out = {
        "PYTEST_CLAUDE_ISOLATED": "1",
        "A4SX_TEST_NO_ANCESTOR_CLAUDE": "1",
        "PYTEST_CLAUDE_TEMP_ROOT": CLAUDE_ISOLATION_TEMP_ROOT,
        "PYTEST_CLAUDE_STUB_BIN": CLAUDE_ISOLATION_BIN_DIR,
        "CLAUDE_ISOLATION_OPENER_LOG": CLAUDE_ISOLATION_OPENER_LOG,
    }
    if not (src_env.get("BROWSER") or "").strip():
        out["BROWSER"] = CLAUDE_ISOLATION_BROWSER_STUB
    cfg = src_env.get("CLAUDE_CONFIG_DIR") or ""
    home = src_env.get("HOME") or ""
    if not cfg and not _is_under_claude_temp(home):
        out["CLAUDE_CONFIG_DIR"] = CLAUDE_ISOLATION_CONFIG_DIR
    elif cfg and not _is_under_claude_temp(cfg):
        out["CLAUDE_CONFIG_DIR"] = CLAUDE_ISOLATION_CONFIG_DIR
    explicit_claude = src_env.get("A4SX_CLAUDE") or ""
    raw_path = src_env.get("PATH")
    path_str = _os.defpath if raw_path is None else raw_path
    path_claude = _which_in_path_safe("claude", path_str) if path_str else None
    has_temp_claude = _is_under_claude_temp(explicit_claude) or _is_under_claude_temp(path_claude or "")
    if not has_temp_claude and not explicit_claude:
        out["A4SX_CLAUDE"] = CLAUDE_ISOLATION_STUB
    if _EXACT_CHILD_PATH[0]:
        _check_exact_child_path_safe(path_str)
    elif _path_has_non_temp_dir(path_str):
        new_path = _insert_stub_bin_on_path(path_str)
        if new_path != raw_path:
            out["PATH"] = new_path
    return out


def _isolate_inherited_path_env():
    """When a child inherits os.environ (env=None), re-insert CLAUDE_ISOLATION_BIN_DIR before all non-temp
    dirs if a test mutated os.environ['PATH']; under @pytest.mark.exact_child_path, keep PATH verbatim but
    verify it resolves no stubbed claude/opener/browser/shell outside CLAUDE_ISOLATION_TEMP_ROOT."""
    raw_path = _os.environ.get("PATH")
    path_str = _os.defpath if raw_path is None else raw_path
    if _EXACT_CHILD_PATH[0]:
        _check_exact_child_path_safe(path_str)
        return None
    if not _path_has_non_temp_dir(path_str):
        return None
    new_path = _insert_stub_bin_on_path(path_str)
    if new_path == raw_path:
        return None
    out = dict(_os.environ)
    out["PATH"] = new_path
    out.setdefault("PYTEST_CLAUDE_STUB_BIN", CLAUDE_ISOLATION_BIN_DIR)
    out.setdefault("CLAUDE_ISOLATION_OPENER_LOG", CLAUDE_ISOLATION_OPENER_LOG)
    return out


def _apply_temp_inherited_path():
    """For env-less exec/spawn/system calls, temporarily fix os.environ['PATH'] if mutated; returns restore token."""
    eff = _isolate_inherited_path_env()
    if eff is None:
        return None
    had_path = "PATH" in _os.environ
    old_path = _os.environ.get("PATH")
    _os.environ["PATH"] = eff["PATH"]
    return (had_path, old_path)


def _isolate_claude_child_env(env):
    """Add-only Claude + desktop-opener isolation for explicit env= AND mutated inherited PATH.
    NEVER strips CLAUDECODE/CLAUDE_CODE_* and NEVER overwrites an explicit CLAUDE_CONFIG_DIR, A4SX_CLAUDE, or BROWSER."""
    if env is None:
        return _isolate_inherited_path_env()
    items = list(env.items())
    bytes_mode = bool(items) and all(isinstance(k, (bytes, bytearray)) for k, _ in items)
    str_env = {}
    out_env = {}
    for k, v in items:
        ks = _os.fsdecode(k) if isinstance(k, (bytes, bytearray)) else str(k)
        out_env[k] = v
        str_env[ks] = _os.fsdecode(v) if isinstance(v, (bytes, bytearray)) else str(v)

    add = {}
    if "PYTEST_CLAUDE_ISOLATED" not in str_env:
        add["PYTEST_CLAUDE_ISOLATED"] = "1"
    if "A4SX_TEST_NO_ANCESTOR_CLAUDE" not in str_env:
        add["A4SX_TEST_NO_ANCESTOR_CLAUDE"] = "1"
    if "PYTEST_CLAUDE_TEMP_ROOT" not in str_env:
        add["PYTEST_CLAUDE_TEMP_ROOT"] = CLAUDE_ISOLATION_TEMP_ROOT
    if "PYTEST_CLAUDE_STUB_BIN" not in str_env:
        add["PYTEST_CLAUDE_STUB_BIN"] = CLAUDE_ISOLATION_BIN_DIR
    if "CLAUDE_ISOLATION_OPENER_LOG" not in str_env:
        add["CLAUDE_ISOLATION_OPENER_LOG"] = CLAUDE_ISOLATION_OPENER_LOG
    if "BROWSER" not in str_env:
        add["BROWSER"] = CLAUDE_ISOLATION_BROWSER_STUB
    if "CLAUDE_CONFIG_DIR" not in str_env:
        home = str_env.get("HOME") or ""
        if not _is_under_claude_temp(home):
            add["CLAUDE_CONFIG_DIR"] = CLAUDE_ISOLATION_CONFIG_DIR

    raw_path = str_env.get("PATH")
    path_str = _os.defpath if raw_path is None else raw_path
    if "A4SX_CLAUDE" not in str_env:
        path_claude = _which_in_path_safe("claude", path_str) if path_str else None
        if not _is_under_claude_temp(path_claude or ""):
            add["A4SX_CLAUDE"] = CLAUDE_ISOLATION_STUB
    if _EXACT_CHILD_PATH[0]:
        _check_exact_child_path_safe(path_str)
    elif _path_has_non_temp_dir(path_str):
        new_path = _insert_stub_bin_on_path(path_str)
        if new_path != raw_path:
            add["PATH"] = new_path

    if bytes_mode:
        for k, v in add.items():
            out_env[_os.fsencode(k)] = _os.fsencode(v)
    else:
        out_env.update(add)
    return out_env


def _CLAUDE_POPEN_HOOK(args, a, kw):
    env_pos = len(a) > 9 and "env" not in kw
    raw_env = a[9] if env_pos else kw.get("env")
    eff_env = _isolate_claude_child_env(raw_env)
    if eff_env is not None:
        if env_pos:
            a = a[:9] + (eff_env,) + a[10:]
        else:
            kw = dict(kw, env=eff_env)
    executable = kw.get("executable", a[1] if len(a) > 1 else None)
    shell = kw.get("shell", a[7] if len(a) > 7 else False)
    _ngs = globals().get("netguard_site")
    if _ngs is not None:
        _ngs.check_claude_popen(args, executable=executable, shell=bool(shell), env=eff_env)
    return args, a, kw


def _CLAUDE_EXEC_HOOK(name, path_arg, env_arg, search, args, kw):
    env_pos = env_arg is not None and len(args) > env_arg
    raw_env = args[env_arg] if env_pos else kw.get("env")
    restore_path = None
    if raw_env is not None:
        eff_env = _isolate_claude_child_env(raw_env)
        if eff_env is not None:
            if env_pos:
                args = args[:env_arg] + (eff_env,) + args[env_arg + 1:]
            else:
                kw = dict(kw, env=eff_env)
    else:
        eff_env = None
        if env_arg is None:
            restore_path = _apply_temp_inherited_path()
    argv = args[path_arg + 1] if len(args) > path_arg + 1 else None
    _ngs = globals().get("netguard_site")
    if _ngs is not None:
        try:
            _ngs.check_claude_exec(args[path_arg], argv=argv, env=eff_env, search=search)
        except Exception:
            if restore_path is not None:
                had_path, old_path = restore_path
                if had_path:
                    _os.environ["PATH"] = old_path
                else:
                    _os.environ.pop("PATH", None)
            raise
    return args, kw, restore_path


def _CLAUDE_SYSTEM_HOOK(command):
    _ngs = globals().get("netguard_site")
    if _ngs is not None:
        _ngs.check_claude_shell(command)
    return _apply_temp_inherited_path()


import webbrowser as _webbrowser  # noqa: E402


def _claude_isolation_apply() -> None:
    _ngs = globals().get("netguard_site")
    if _ngs is not None:
        _ngs.patch_os_startfile()
        _ngs.patch_webbrowser(_webbrowser)
    _os.environ.pop("CLAUDE_CONFIG_DIR", None)
    _os.environ.pop("CLAUDECODE", None)
    for _k in [k for k in _os.environ if k.startswith("CLAUDE_CODE_")]:
        _os.environ.pop(_k, None)
    _os.environ["CLAUDE_CONFIG_DIR"] = CLAUDE_ISOLATION_CONFIG_DIR
    _os.environ["PYTEST_CLAUDE_ISOLATED"] = "1"
    _os.environ["A4SX_TEST_NO_ANCESTOR_CLAUDE"] = "1"
    _os.environ["PYTEST_CLAUDE_TEMP_ROOT"] = CLAUDE_ISOLATION_TEMP_ROOT
    _os.environ["PYTEST_CLAUDE_STUB_BIN"] = CLAUDE_ISOLATION_BIN_DIR
    _os.environ["CLAUDE_ISOLATION_OPENER_LOG"] = CLAUDE_ISOLATION_OPENER_LOG
    _os.environ["A4SX_CLAUDE"] = CLAUDE_ISOLATION_STUB
    _os.environ["BROWSER"] = CLAUDE_ISOLATION_BROWSER_STUB
    parts = [p for p in (_os.environ.get("PATH") or "").split(_os.pathsep) if p]
    if parts[:1] != [CLAUDE_ISOLATION_BIN_DIR] or any(_is_isolation_stub_dir(p) for p in parts[1:]):
        _os.environ["PATH"] = _os.pathsep.join(
            [CLAUDE_ISOLATION_BIN_DIR] + [p for p in parts if not _is_isolation_stub_dir(p)]
        )


def _cleanup_claude_isolation() -> None:
    _shutil.rmtree(CLAUDE_ISOLATION_DIR, ignore_errors=True)


_atexit.register(_cleanup_claude_isolation)
_claude_isolation_apply()


# ---------------------------------------------------------------------------------------------
# One shared, self-removing short temp dir (tests/_short_tmp.py).
# `short_tmp_dir` is a fresh short dir (AF_UNIX paths stay under ~104 bytes), removed at the test's teardown even when
# the test fails; `short_tmp()` in a helper is removed at the end of the running test (or of the session). The autouse
# fixture is set up before, so torn down after, the test's own fixtures: the servers they own are stopped by then.
# ---------------------------------------------------------------------------------------------
from tests import _servers, _short_tmp as _short_tmp_mod  # noqa: E402

_servers.limit_shutdown()   # a stuck test server fails its own test, never holds the run


@pytest.fixture(autouse=True)
def _short_tmp_test_scope():
    _short_tmp_mod._begin_test()
    try:
        yield
    finally:
        _short_tmp_mod._end_test()


@pytest.fixture
def short_tmp_dir():
    """A fresh short dir `/tmp/a4t-<random>` (a pathlib.Path), removed with everything in it at teardown."""
    import pathlib as _pathlib
    d = _short_tmp_mod.make()
    try:
        yield _pathlib.Path(d)
    finally:
        _short_tmp_mod.remove(d)


def pytest_unconfigure(config):
    """The session's own dirs go at the end of the session, not only at interpreter exit: an xdist worker, or a run
    that ends in os._exit, never runs atexit, and each one left its a4sx-pytest-claude-* and pytest-docker-shim-*."""
    _short_tmp_mod._end_session()
    _cleanup_claude_isolation()
    _cleanup_docker_shim()
    if "_cleanup_real_folders_log" in globals():
        _cleanup_real_folders_log()
        _cleanup_run_home()


_atexit.register(_short_tmp_mod._end_session)


@pytest.fixture(autouse=True)
def _claude_isolation_guard(request):
    """Re-apply Claude + desktop-opener isolation env vars before each test, honor @pytest.mark.exact_child_path,
    and fail teardown loudly if any blocked opener or BROWSER stub was invoked."""
    _claude_isolation_apply()
    earlier = consume_opener_refusal_log()
    exact_path = request.node.get_closest_marker(EXACT_CHILD_PATH_MARKER) is not None
    prev_exact = _EXACT_CHILD_PATH[0]
    _EXACT_CHILD_PATH[0] = exact_path
    try:
        yield
    finally:
        _EXACT_CHILD_PATH[0] = prev_exact
    if earlier:
        pytest.fail(
            "desktop opener / BROWSER stub was invoked outside a test (collection or an earlier test's straggler): "
            f"{earlier!r}",
            pytrace=False,
        )
    hits = consume_opener_refusal_log()
    if hits:
        pytest.fail(
            "test invoked a blocked desktop opener or BROWSER stub (CLAUDE_ISOLATION_OPENER_LOG): "
            f"{hits!r}; stub webbrowser/opener in the test or use a fake under tmp_path",
            pytrace=False,
        )


# ---------------------------------------------------------------------------------------------
# os.fsync is a no-op under test: many tests at once on one disk queue behind each other. A test process never loses power, so
# what a test can observe (a restarted program reading the file again) is identical
# without the flush: the bytes are in the page cache either way. The no-op still checks its
# argument (a bad or closed fd raises EBADF as the real call would), so error paths are unchanged.
# Patched at import time, so module- and session-scoped fixtures get it too. Tests about on-disk
# durability itself keep the real call: mark them @pytest.mark.real_fsync. AMDX_TEST_REAL_FSYNC=1
# turns the no-op off for a whole run.
# ---------------------------------------------------------------------------------------------
REAL_FSYNC_MARKER = "real_fsync"
_REAL_FSYNC = _os.fsync


def _noop_fsync(fd):
    _os.fstat(fd if isinstance(fd, int) else fd.fileno())


if _os.environ.get("AMDX_TEST_REAL_FSYNC") != "1":
    _os.fsync = _noop_fsync


@pytest.fixture(autouse=True)
def _real_fsync_when_marked(request):
    if request.node.get_closest_marker(REAL_FSYNC_MARKER) is None:
        yield
        return
    noop = _os.fsync
    _os.fsync = _REAL_FSYNC
    try:
        yield
    finally:
        _os.fsync = noop


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "%s: the test drives the real docker daemon; skipped unless %s=1"
        % (REAL_DOCKER_MARKER, REAL_DOCKER_ENV))
    config.addinivalue_line(
        "markers", "%s: the test keeps the REAL os.fsync (the suite makes it a no-op)"
        % REAL_FSYNC_MARKER)
    config.addinivalue_line(
        "markers", "%s: test pins child PATH verbatim; skips Claude/opener stub bin/ PATH insertion while keeping "
        "BROWSER/A4SX_CLAUDE/CLAUDE_CONFIG_DIR and spawn guards active"
        % EXACT_CHILD_PATH_MARKER)


def _granted(item):
    return REAL_DOCKER_OPTED_IN and item.get_closest_marker(REAL_DOCKER_MARKER) is not None


def pytest_collection_modifyitems(config, items):
    _set_docker_allowed(False)                        # collection is over: closed until a marked test
    if REAL_DOCKER_OPTED_IN:
        return
    skip = pytest.mark.skip(reason="needs the real docker daemon: run with %s=1"
                            % REAL_DOCKER_ENV)
    for item in items:
        if item.get_closest_marker(REAL_DOCKER_MARKER) is not None:
            item.add_marker(skip)


# A fixture a marked test used keeps the grant for its own teardown only, whenever that runs (a
# module/session-scoped one finishes during a later, possibly unmarked, test's teardown). The tag
# lives on the FixtureDef and is consumed by the finish that tears that instance down.
_GRANT_TAG = "_pytest_real_docker_grant"
try:
    from _pytest.fixtures import FixtureDef as _FixtureDef
except Exception:                                      # no such pytest internals: marked-test windows only
    _FixtureDef = None


def _grant_fixtures(item):
    if _FixtureDef is None:
        return
    defs = getattr(getattr(item, "_request", None), "_fixture_defs", None)
    if not isinstance(defs, dict):
        info = getattr(item, "_fixtureinfo", None)
        defs = {n: d[-1] for n, d in (getattr(info, "name2fixturedefs", None) or {}).items() if d}
    for fd in list(defs.values()):
        if isinstance(fd, _FixtureDef) and getattr(fd, "cached_result", None) is not None:
            fd.__dict__[_GRANT_TAG] = True


if REAL_DOCKER_OPTED_IN and _FixtureDef is not None and hasattr(_FixtureDef, "finish"):
    _REAL_FIXTURE_FINISH = _FixtureDef.finish

    def _fixture_finish_with_grant(self, *args, **kwargs):
        grant = self.__dict__.pop(_GRANT_TAG, False) if getattr(self, "cached_result", None) is not None else False
        prior = _DOCKER_ALLOWED[0]
        _set_docker_allowed(grant)
        try:
            return _REAL_FIXTURE_FINISH(self, *args, **kwargs)
        finally:
            _set_docker_allowed(prior)

    _FixtureDef.finish = _fixture_finish_with_grant


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_setup(item):
    # before any fixture: fixtures a marked test sets up get the grant; afterwards tag what it uses
    _set_docker_allowed(_granted(item))
    yield
    if _granted(item):
        _grant_fixtures(item)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_teardown(item, nextitem):
    # only a marked test's own teardown; fixtures it used get the grant as they finish (above)
    if _granted(item):
        _grant_fixtures(item)                         # also covers request.getfixturevalue() during the call
    _set_docker_allowed(_granted(item))


@pytest.hookimpl(trylast=True)
def pytest_runtest_logfinish(nodeid, location):
    _set_docker_allowed(False)


def _new_docker_refusals():
    with _DOCKER_LOCK:
        hits = _DOCKER_HITS[_DOCKER_SEEN[0]:]
        _DOCKER_SEEN[0] = len(_DOCKER_HITS)
    cli = docker_shim_refusals()
    new_cli = cli[_DOCKER_SEEN[1]:]
    _DOCKER_SEEN[1] = len(cli)
    return hits + new_cli


@pytest.fixture(autouse=True)
def _no_real_docker(request):
    """Fail loudly on any docker daemon access, unless this test is marked real_docker and the run opted in."""
    earlier = _new_docker_refusals()
    yield
    if earlier:
        pytest.fail("docker daemon access was refused outside a test (collection or an earlier test's "
                    "straggler): %s" % earlier, pytrace=False)
    hits = _new_docker_refusals()
    if hits:
        pytest.fail("test attempted to reach the docker daemon: %s; mark it @pytest.mark.real_docker "
                    "or use a fake" % hits, pytrace=False)
# --- end of the docker guard ---


@pytest.fixture(autouse=True)
def _no_outer_ipc_proxy_impl(request, monkeypatch):
    """Go ipc-proxy M1: `a4sx launch` reads A4SX_IPC_PROXY_IMPL, which a conformance run sets (py|go|both) for
    tests/conformance only. Every other test starts from the default (Python), whatever the outer shell set."""
    if "conformance" not in _os.path.normpath(str(request.node.fspath)).split(_os.sep):
        monkeypatch.delenv("A4SX_IPC_PROXY_IMPL", raising=False)


@pytest.fixture(autouse=True)
def _no_live_update_check(monkeypatch):
    """CLI 0.36.0: a test's `a4sx launch` never asks a real server for the CLI version in the background
    (a test of that check clears it)."""
    monkeypatch.setenv("A4SX_NO_UPDATE_NOTICE", "1")


#: the caller's environment that changes what the code under test does: inside an a4sx cell
#: A4SX_HARNESS / A4SX_MESH_SESSION / IS_SANDBOX are set, and _state_home() & co. prefer XDG_* over HOME.
CALLER_ENV_CLEARED = ("A4SX_HARNESS", "A4SX_MESH_SESSION", "IS_SANDBOX",
                      "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")


@pytest.fixture(autouse=True)
def _no_caller_cell_or_xdg_env(monkeypatch):
    """Every test starts without the caller's a4sx cell and XDG state env, so a run inside a cell
    (or with XDG_STATE_HOME set) gives the same results as a plain shell. A test that needs one sets it itself."""
    for name in CALLER_ENV_CLEARED:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("CLAUDECODE", raising=False)
    for name in [k for k in _os.environ if k.startswith("CLAUDE_CODE_")]:
        monkeypatch.delenv(name, raising=False)
    yield


@pytest.fixture(autouse=True)
def _cli_tests_use_a_scratch_home(request, monkeypatch, tmp_path_factory, _no_caller_cell_or_xdg_env):
    """`amdx.main()` migrates ~/.config/agent-mdx -> ~/.config/a4sx and keeps a once-a-day notice
    stamp there (cli/amdx.py). A CLI test that runs main() must never touch the
    developer's real config dir, so every tests/test_cli_*.py test gets a scratch HOME (and on
    Windows, scratch USERPROFILE / APPDATA / LOCALAPPDATA / XDG_CONFIG_HOME)."""
    if request.node.path.name.startswith("test_cli_"):
        home = tmp_path_factory.mktemp("home")
        monkeypatch.setenv("HOME", str(home))
        if sys.platform == "win32":
            appdata = home / "AppData" / "Roaming"
            localappdata = home / "AppData" / "Local"
            xdg_config = home / ".config"
            for subdir in (appdata, localappdata, xdg_config):
                subdir.mkdir(parents=True, exist_ok=True)
            monkeypatch.setenv("USERPROFILE", str(home))
            monkeypatch.setenv("APPDATA", str(appdata))
            monkeypatch.setenv("LOCALAPPDATA", str(localappdata))
            monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_config))
    yield


SYMLINK_SKIP_REASON = (
    "symlink creation requires SeCreateSymbolicLinkPrivilege or Developer Mode on Windows"
)
_WIN_CAN_SYMLINK: bool | None = None


def can_symlink() -> bool:
    """Return True when the process can create symlinks.

    Always returns True unconditionally on non-win32 platforms so POSIX test runs
    never probe, weaken, or skip symlink assertions.
    """
    global _WIN_CAN_SYMLINK
    if sys.platform != "win32":
        return True
    if _WIN_CAN_SYMLINK is not None:
        return _WIN_CAN_SYMLINK
    import tempfile
    try:
        with tempfile.TemporaryDirectory(prefix="amdx_symlink_probe_") as td:
            src = _os.path.join(td, "target")
            dst = _os.path.join(td, "link")
            with open(src, "wb"):
                pass
            _os.symlink(src, dst)
        _WIN_CAN_SYMLINK = True
    except OSError:
        _WIN_CAN_SYMLINK = False
    return _WIN_CAN_SYMLINK


requires_symlink = pytest.mark.skipif(not can_symlink(), reason=SYMLINK_SKIP_REASON)


#: how long a test's teardown waits for an agent-host registry check that still runs
AGENT_HOST_REGISTRY_CHECK_WAIT_S = 30


@pytest.fixture(autouse=True)
def _agent_host_registry_check_in_test_only(request, monkeypatch):
    """`cmd_agent_host` starts
    `_agent_host_registry_check` on a daemon thread ("ahp-registry"). Under load that thread could run after
    monkeypatch's undo, read the real state home's cells.json and ask _cell_registry_status ->
    _mesh_cell_base_check -> _mesh_reg_base, which with no A4SX_BASE falls back to the public apex (port 443).
    For every tests/test_cli_agent_host*.py test: pin the base to a closed loopback port (a test or fixture that
    sets its own A4SX_BASE later still wins), and let the check run only while the test's env is in place, in
    every CLI module the test file holds: the teardown waits (bounded) for a running check and turns later ones
    into no-ops."""
    if not request.node.path.name.startswith("test_cli_agent_host"):
        yield
        return
    monkeypatch.setenv("A4SX_BASE", "127.0.0.1:9")
    monkeypatch.delenv("AGENT_MDX_BASE", raising=False)
    lock, closed, seen = _threading.Lock(), [False], set()
    for mod in list(vars(request.module).values()):
        real = getattr(mod, "_agent_host_registry_check", None)
        if not isinstance(mod, type(_os)) or not callable(real) or id(mod) in seen:
            continue
        seen.add(id(mod))

        def _check(host, _real=real):
            with lock:
                if not closed[0]:
                    _real(host)
        monkeypatch.setattr(mod, "_agent_host_registry_check", _check)
    yield
    assert lock.acquire(timeout=AGENT_HOST_REGISTRY_CHECK_WAIT_S), \
        f"an agent-host registry check still runs {AGENT_HOST_REGISTRY_CHECK_WAIT_S} s after the test"
    closed[0] = True
    lock.release()


# ---------------------------------------------------------------------------------------------
# Tests that measure time carry the marker `timing` (tests/_timing.py): `-m "not timing"` leaves them out on a busy computer.
# ---------------------------------------------------------------------------------------------
from tests import _timing  # noqa: E402

_TIMING_CACHE: dict = {}


def pytest_itemcollected(item):
    fn = getattr(item, "function", None)
    if fn not in _TIMING_CACHE:
        _TIMING_CACHE[fn] = _timing.measures_time(fn)
    if _TIMING_CACHE[fn]:
        item.add_marker("timing")


# ---------------------------------------------------------------------------------------------
# Per-test timeout: a hang fails fast with a traceback instead of holding a whole run until an outer timeout with no output. pyproject.toml sets `timeout = 300`; a test that needs
# longer carries @pytest.mark.timeout(N) (0 = none); `--timeout N` / PYTEST_TIMEOUT override the ini.
# With pytest-timeout installed (a dev dependency) it does the work: the test FAILS with the stack of
# every thread. Without it, this fallback arms faulthandler.dump_traceback_later(exit=True) around
# each test: on a hang it writes every thread's stack to stderr and ends the process (exit code 1),
# which xdist reports as a crashed worker. Not armed while the built-in faulthandler_timeout is set
# (they share one timer).
# ---------------------------------------------------------------------------------------------
import faulthandler as _faulthandler  # noqa: E402
import importlib.util as _importlib_util  # noqa: E402
import sys as _sys  # noqa: E402

_HAVE_PYTEST_TIMEOUT = _importlib_util.find_spec("pytest_timeout") is not None


def pytest_addoption(parser):
    if _HAVE_PYTEST_TIMEOUT:
        return
    parser.addini("timeout", "per-test timeout in seconds, 0 = none (used without pytest-timeout)",
                  default="0")
    parser.addoption("--timeout", action="store", default=None, type=float,
                     help="per-test timeout in seconds, 0 = none (used without pytest-timeout)")


def _fallback_timeout_s(item) -> float:
    marker = item.get_closest_marker("timeout")
    if marker is not None:
        value = marker.args[0] if marker.args else marker.kwargs.get("timeout", 0)
    else:
        value = item.config.getoption("--timeout", None)
        if value is None:
            value = _os.environ.get("PYTEST_TIMEOUT") or item.config.getini("timeout")
    try:
        return max(0.0, float(value or 0))
    except (TypeError, ValueError):
        return 0.0


def _fallback_timeout_file(config):
    try:     # the dup of the real stderr that pytest's faulthandler plugin keeps (capture-proof)
        from _pytest.faulthandler import fault_handler_stderr_fd_key
        return config.stash[fault_handler_stderr_fd_key]
    except Exception:  # noqa: BLE001 — older/newer pytest: the original stderr
        return _sys.__stderr__


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_protocol(item, nextitem):
    armed = False
    if not _HAVE_PYTEST_TIMEOUT and not float(item.config.getini("faulthandler_timeout") or 0):
        t = _fallback_timeout_s(item)
        if t > 0:
            _faulthandler.dump_traceback_later(t, exit=True, file=_fallback_timeout_file(item.config))
            armed = True
    try:
        yield
    finally:
        if armed:
            _faulthandler.cancel_dump_traceback_later()


@pytest.fixture(autouse=True)
def _ahp_quick_stop(request, monkeypatch):
    """CLI 0.58.0: a stopping agent host waits up to AHP_STOP_ACK_S for each client's pong and AHP_STOP_LINGER_S more.
    The tests' clients (tests/ahp_ws_client.py) answer a ping only while they read, and most don't read during
    host.stop(): short waits here, so a test doesn't sit out 3 s per stop. The tests of that wait set their own."""
    amdx = getattr(request.module, "amdx", None)
    if amdx is not None and hasattr(amdx, "AHP_STOP_ACK_S"):
        monkeypatch.setattr(amdx, "AHP_STOP_ACK_S", 0.2)
        monkeypatch.setattr(amdx, "AHP_STOP_LINGER_S", 0.0)


def _dist_given(config):
    args = list(config.invocation_params.args) + _os.environ.get("PYTEST_ADDOPTS", "").split()
    return any(a == "--dist" or a.startswith("--dist=") or a == "-d" for a in map(str, args))


def pytest_sessionstart(session):
    # xdist: `-n N` alone means `--dist load`, which hands each worker big batches up front, so a few slow tests leave the others
    # idle at the end. worksteal gives them out again. An explicit --dist wins.
    opt = session.config.option
    if getattr(opt, "dist", "no") == "load" and not _dist_given(session.config):
        opt.dist = "worksteal"


def pytest_terminal_summary(terminalreporter):
    for path in getattr(terminalreporter.config, "_cli_src_changed", ()):
        terminalreporter.write_line(f"{path} changed during this run (a test rewrote the CLI's source, or it "
                                    "was edited meanwhile): the run fails; check `git diff`.", red=True, bold=True)


# ---- the suite never rewrites the CLI's own source -------------------------------------------------------
import hashlib as _hashlib  # noqa: E402

_CLI_SRC = [_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "cli", n)
            for n in ("amdx.py", "ipc_proxy.py")]


def _cli_src_sha(path):
    try:
        with open(path, "rb") as f:
            return _hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


_CLI_SRC_AT_START = {p: _cli_src_sha(p) for p in _CLI_SRC}   # at import: before any test ran


def pytest_sessionfinish(session, exitstatus):
    if hasattr(session.config, "workerinput"):   # xdist: the controller checks once, after every worker
        return
    changed = [p for p, h in _CLI_SRC_AT_START.items() if _cli_src_sha(p) != h]
    if changed:
        session.config._cli_src_changed = changed
        session.exitstatus = max(int(session.exitstatus), 1)   # never hides a worse one (2: interrupted…)


@pytest.fixture(autouse=True)
def _cli_launch_flags_reset():
    """The CLI's per-launch flags (`_GROK_LAUNCH`, `_CODEX_CELL`, `_BROWSER_LAUNCH`: one-item lists cmd_launch sets
    for the process) start every test off, in every copy of the CLI module a test file loaded (a Codex
    test left `_CODEX_CELL` set, and a later Grok test in the same worker got the wrong tier)."""
    import sys as _sys
    import types as _types
    clis = {}
    for name, mod in list(_sys.modules.items()):   # the test modules hold their copies (often not in sys.modules)
        if not (name.startswith(("tests.", "test_")) or "_GROK_LAUNCH" in (getattr(mod, "__dict__", None) or {})):
            continue
        for v in list((getattr(mod, "__dict__", None) or {}).values()) + [mod]:
            if isinstance(v, _types.ModuleType) and "_GROK_LAUNCH" in v.__dict__:
                clis[id(v)] = v.__dict__
    for d in clis.values():
        for flag in ("_GROK_LAUNCH", "_CODEX_CELL", "_BROWSER_LAUNCH"):
            v = d.get(flag)
            if isinstance(v, list) and len(v) == 1 and isinstance(v[0], bool):
                v[0] = False
    yield


@pytest.fixture(autouse=True)
def _restore_stop_signals():
    """A test that runs a supervisor or a guard in-process (they ignore SIGINT/SIGQUIT on purpose while a child runs,
    or on their way out) must not leave the xdist worker ignoring them: an ignored signal is inherited by every later
    child, and a shell can't trap a signal ignored at its start (the INT tests then fail on that worker).
    The handlers are put back after every test, at the OS level too."""
    import signal as _signal
    sigs = [s for s in (getattr(_signal, n, None) for n in ("SIGINT", "SIGQUIT", "SIGTERM", "SIGHUP")) if s is not None]
    before = {s: _signal.getsignal(s) for s in sigs}
    yield
    for s, h in before.items():
        try:
            if _signal.getsignal(s) is not h:
                _signal.signal(s, h if h is not None else _signal.SIG_DFL)
        except (ValueError, OSError, TypeError):   # not the main thread, or a handler Python can't set back
            pass


from time import monotonic as _guard_monotonic  # noqa: E402  (bound now: a test may patch time.monotonic)


@pytest.fixture(autouse=True)
def _ipc_proxy_thread_guard(request):
    """tests/test_ipc_proxy*.py: a test must stop every Proxy loop it starts (tests/_ipc_proxy_threads.py,
    `stop_proxy_threads`). The product's loops (_supervisor, _syncer, watch_harness with delivery_tick and
    sweep_deliveries, listen, the notice socket's drain in accept, ...) never end by themselves, so a leaked one runs
    for the rest of the xdist worker and slows every later test. A loop that is still alive after the test's teardown and a
    short grace join fails the test by name; loops that were already running before the test are not its own."""
    if not _os.path.basename(str(request.node.fspath)).startswith("test_ipc_proxy"):
        yield
        return
    from tests._ipc_proxy_threads import proxy_loop_threads
    before = set(_threading.enumerate())
    yield
    leaked = proxy_loop_threads(exclude=before)
    end = _guard_monotonic() + 2.0
    for t, _ in leaked:
        t.join(max(0.0, end - _guard_monotonic()))
    leaked = [(t, d) for t, d in leaked if t.is_alive()]
    if leaked:
        pytest.fail(f"{request.node.nodeid} left {len(leaked)} ipc_proxy thread(s) running after teardown: "
                    + "; ".join(d for _, d in leaked)
                    + " (stop each Proxy it starts: tests/_ipc_proxy_threads.py stop_proxy_threads)", pytrace=False)


@pytest.fixture(scope="session", autouse=True)
def _cli_contract_no_surviving_tmp_processes():
    """Shared session-end survivor guard for `tests/test_cli_contract_*.py` (zero cost when unused)."""
    yield
    import sys as _sys
    env_mod = _sys.modules.get("tests.cli_contract.env")
    if env_mod is None or not env_mod.has_tracked_contract_state():
        return
    survivors = env_mod.find_surviving_tmp_processes()
    assert survivors == [], f"Leaked subprocesses from CLI contract harness: {survivors}"


@pytest.fixture
def cli_env(tmp_path):
    """Isolated black-box CLI environment shared by `tests/test_cli_contract_*.py`."""
    from tests.cli_contract import IsolatedCliEnv
    with IsolatedCliEnv(tmp_path) as env:
        yield env


@pytest.fixture(scope="session")
def probed_capabilities(tmp_path_factory):
    """Session-cached active capability probe for the configured CLI under test."""
    from tests.cli_contract import IsolatedCliEnv, probe_capabilities
    with IsolatedCliEnv(tmp_path_factory.mktemp("cli_contract_probe")) as env:
        return probe_capabilities(env)


# --- no test ever starts a real browser or opener ---------------------------------------------
# A login test that forgot to stub one branch (the WSL opener) opened a real page on a person's desktop. So, in every
# test: webbrowser.open* and os.startfile never run for real, and no real process (subprocess.Popen, and so run/call/
# os.popen; os.system, os.exec*, os.spawn*, os.posix_spawn*) starts while sign-in or browser code is on the call stack.
# A test that wants those starts recorded installs its own fake (a monkeypatch after this fixture wins).
import subprocess as _lg_subprocess
import sys as _lg_sys

_LOGIN_GUARD_FUNCS = frozenset({
    "cmd_login", "_login_browser_and_poll", "_browser_open", "_browser_open_win", "_browser_osascript",
    "_browser_spawn_detached", "_mesh_device_login", "_mesh_open_url", "_qr_lines"})


def _login_guard_check(what, args):
    f = _lg_sys._getframe(2)
    while f is not None:
        if f.f_code.co_name in _LOGIN_GUARD_FUNCS:
            pytest.fail(f"a test started a real process from sign-in/browser code ({f.f_code.co_name} -> {what}: "
                        f"{str(args[:1])[:80]}); install a fake", pytrace=False)
        f = f.f_back


class _LoginGuardedPopen(_lg_subprocess.Popen):
    def __init__(self, *a, **k):
        argv = a[0] if a else k.get("args")
        if isinstance(argv, (list, tuple)) and argv and os.path.basename(str(argv[0])) == "xdg-settings":
            # webbrowser asks it for the default browser on a desktop (DISPLAY set): never the real one in a test
            raise FileNotFoundError(2, "xdg-settings is stubbed in tests", str(argv[0]))
        _login_guard_check("subprocess.Popen", a or (k.get("args"),))
        super().__init__(*a, **k)


@pytest.fixture(autouse=True)
def _no_real_browser_or_sign_in_process(monkeypatch):
    import webbrowser

    def refuse(what):
        def f(*a, **k):
            pytest.fail(f"a test tried to start a real browser ({what}); install a fake",
                        pytrace=False)
        return f

    def guarded(what, real):
        def f(*a, **k):
            _login_guard_check(what, a)
            return real(*a, **k)
        return f
    if _lg_subprocess.Popen is not _LoginGuardedPopen:
        monkeypatch.setattr(_lg_subprocess, "Popen", _LoginGuardedPopen)
    monkeypatch.setattr(os, "startfile", refuse("os.startfile"), raising=False)
    for name in ("open", "open_new", "open_new_tab"):
        monkeypatch.setattr(webbrowser, name, refuse("webbrowser." + name))
    for name in dir(os):
        if name == "system" or name.startswith(("exec", "spawn", "posix_spawn")):
            real = getattr(os, name)
            if callable(real):
                monkeypatch.setattr(os, name, guarded("os." + name, real))
    yield


@pytest.fixture(autouse=True)
def _not_wsl_by_default(request, monkeypatch):
    """Every a4sx CLI module a test can reach (sys.modules, and the test module's own globals, where a
    `load_python_module(..., cache=False)` copy lives) says "not WSL", so no test takes the WSL opener because the
    host happens to be WSL. A copy a test loads later is covered too: the CLI's WSL source, /proc/sys/kernel/osrelease,
    reads as a non-WSL kernel. A test that wants WSL patches `_browser_wsl` itself (after this fixture: it wins)."""
    import builtins
    import io
    import types as _types
    real_open = builtins.open

    def _open(file, *a, **k):
        if file == "/proc/sys/kernel/osrelease":
            return io.StringIO("6.8.0-test\n")
        return real_open(file, *a, **k)
    monkeypatch.setattr(builtins, "open", _open)
    seen = set()
    mods = list(_lg_sys.modules.values())
    if request.module is not None:
        mods += list(vars(request.module).values())
    for m in mods:
        if (isinstance(m, _types.ModuleType) and id(m) not in seen and callable(getattr(m, "_browser_wsl", None))
                and hasattr(m, "_browser_open")):
            seen.add(id(m))
            monkeypatch.setattr(m, "_browser_wsl", lambda: False)
    yield


@pytest.fixture(autouse=True)
def _no_login_page_kept_for_exit(request):
    """A mesh confirm link's page goes at exit (atexit, signal handlers raising SystemExit). In a
    test that would outlive the test in the worker: so after each test, every CLI copy it can reach runs its exit
    cleanup now (its grace skipped) and forgets it."""
    yield
    import atexit
    import types as _types
    mods = list(_lg_sys.modules.values()) + (list(vars(request.module).values()) if request.module else [])
    seen = set()
    for m in mods:
        if not isinstance(m, _types.ModuleType) or id(m) in seen or not getattr(m, "_LOGIN_REDIRECT_LATER", None):
            continue
        seen.add(id(m))
        atexit.unregister(m._login_redirect_at_exit)
        m._LOGIN_REDIRECT_LATER[0] = 0.0            # the grace is over
        m._login_redirect_at_exit()


# ---------------------------------------------------------------------------------------------
# Close in-process ipc_proxy Proxy / MeshMode resources at test teardown so xdist workers
# do not accumulate open sockets/pipes/log handles across proxy test files.
# ---------------------------------------------------------------------------------------------
def stop_test_proxy(p) -> None:
    """Best-effort teardown of an in-process cli/ipc_proxy.py Proxy (modeled on Cell.stop)."""
    try:
        p.harness = lambda: None
        p.want_mirror = lambda name: False
        p._ensure_mirror = lambda name: None
        p._start_zygote = lambda: None
    except Exception:
        pass
    mesh = getattr(p, "mesh", None)
    if mesh is not None and callable(getattr(mesh, "stop", None)):
        try:
            mesh.stop()
        except Exception:
            pass
    for n in list(getattr(p, "mirrors", ()) or ()):
        try:
            p._drop_mirror(n)
        except Exception:
            pass
    for attr in ("links",):
        links = getattr(p, attr, None)
        if isinstance(links, dict):
            for lk in list(links.values()):
                if callable(getattr(lk, "close", None)):
                    try:
                        lk.close()
                    except Exception:
                        pass
    for attr in ("note_sock", "ctl_sock", "link_sock"):
        sock = getattr(p, attr, None)
        if sock is not None and callable(getattr(sock, "close", None)):
            try:
                sock.close()
            except Exception:
                pass
    z = getattr(p, "zygote", None)
    if z:
        try:
            z[0].kill()
            z[0].wait(timeout=2)
        except Exception:
            pass
        try:
            z[1].close()
        except Exception:
            pass


@pytest.fixture(autouse=True)
def _cleanup_inprocess_ipc_proxies_2408():
    """Track any cli.ipc_proxy Proxy / MeshMode created during a test and stop it on teardown."""
    import weakref
    created_proxies: list = []
    created_meshes: list = []
    patched = []
    for mod_name in ("cli.ipc_proxy", "ipc_proxy"):
        mod = sys.modules.get(mod_name)
        if mod is None:
            continue
        Proxy = getattr(mod, "Proxy", None)
        MeshMode = getattr(mod, "MeshMode", None)
        if Proxy is not None and not getattr(Proxy.__init__, "_amdx_2408_wrapped", False):
            orig_p_init = Proxy.__init__
            def _wrap_p(self, *a, _orig=orig_p_init, **kw):
                created_proxies.append(weakref.ref(self))
                return _orig(self, *a, **kw)
            _wrap_p._amdx_2408_wrapped = True
            Proxy.__init__ = _wrap_p
            patched.append((Proxy, orig_p_init))
        if MeshMode is not None and not getattr(MeshMode.__init__, "_amdx_2408_wrapped", False):
            orig_m_init = MeshMode.__init__
            def _wrap_m(self, *a, _orig=orig_m_init, **kw):
                created_meshes.append(weakref.ref(self))
                return _orig(self, *a, **kw)
            _wrap_m._amdx_2408_wrapped = True
            MeshMode.__init__ = _wrap_m
            patched.append((MeshMode, orig_m_init))
    try:
        yield
    finally:
        for cls, orig in patched:
            cls.__init__ = orig
        for ref in created_proxies:
            obj = ref()
            if obj is not None:
                stop_test_proxy(obj)
        for ref in created_meshes:
            obj = ref()
            if obj is not None and callable(getattr(obj, "stop", None)):
                try:
                    obj.stop()
                except Exception:
                    pass
