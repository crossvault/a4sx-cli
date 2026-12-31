"""#1933 mesh cells on macOS (CLI 0.30.0): reduced isolation (§8.8 (c)) as on Windows, with the POSIX mechanisms of
Linux where they apply. The macOS branches run here on Linux with sys.platform switched
to "darwin" and the few macOS calls (sysctl KERN_PROCARGS2, LOCAL_PEERCRED, F_GETPATH, PT_DENY_ATTACH, `security`)
replaced by fakes. `ps -o lstart=` really runs: procps prints the same format as BSD ps. What only a real Mac can
show has to be tried there."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


amdx = _load("amdx_cli_macos", "cli/amdx.py")
ipc = _load("ipc_proxy_macos", "cli/ipc_proxy.py")

MESH = "msh_" + "a" * 32
PINNED_KEY = "lib_" + "k" * 40
HAVE_PS = os.path.exists("/bin/ps")


def _cc_lstart(pid):
    """What Claude Code on macOS records as procStart: `LC_ALL=C TZ=UTC ps -o lstart= -p PID`, trimmed."""
    r = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True,
                       env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})
    return r.stdout.strip()


@pytest.fixture
def mac(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [False])


@pytest.fixture
def machost(mac, monkeypatch, tmp_path):
    home = tmp_path / "home"
    (home / "cfg").mkdir(parents=True)
    for p in amdx.ENV_PREFIXES:
        for k in ("SESSION", "BASE", "API_KEY", "UPSTREAM_KEY"):
            monkeypatch.delenv(p + k, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    amdx._set_cfg_dir(str(home / "cfg"))
    monkeypatch.setattr(amdx, "OLD_CFG_DIR", str(home / "old-cfg"))
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)              # even then: no sandbox tier on macOS
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", (2, 1, 302))
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "collector.test")
    yield home
    amdx._set_cfg_dir(amdx._pick_cfg_dir(*amdx._cfg_dirs()))


def la(**kw):
    return types.SimpleNamespace(**{"mesh": MESH, "mesh_reduced_isolation": False, "no_sandbox": False,
                                    "json": False, **kw})


def _store_pinned():
    p = amdx._mesh_pairing_key_path("reduced", MESH)
    amdx._mesh_store_key(p, PINNED_KEY, {"v": 1, "scopes": ["mesh:join"], "meshes": [MESH], "mesh_name": "ring"},
                         amdx._state_home())
    return p


# --- the platform layer -----------------------------------------------------------------------------------------

def test_pf_mac_is_darwin_only(monkeypatch):
    assert not amdx.pf_mac() and not ipc.pf_mac()                    # this Linux host takes no macOS branch
    monkeypatch.setattr(sys, "platform", "darwin")
    assert amdx.pf_mac() and ipc.pf_mac() and not amdx.pf_win()


class FakeLocalConn:
    """getsockopt as macOS answers it on an AF_UNIX socket: SOL_LOCAL (0) LOCAL_PEERPID (2) and LOCAL_PEERCRED (1)."""

    def __init__(self, pid, uid):
        self.pid, self.uid, self.asked = pid, uid, []

    def getsockopt(self, level, opt, buflen=0):
        self.asked.append((level, opt, buflen))
        assert level == 0 and buflen
        if opt == 2:
            return self.pid.to_bytes(4, "little")
        assert opt == 1 and buflen == 76
        return (0).to_bytes(4, "little") + self.uid.to_bytes(4, "little") + (1).to_bytes(2, "little") + bytes(66)


def test_peer_credentials_are_local_peerpid_and_the_uid_of_local_peercred(mac):
    conn = FakeLocalConn(4321, 501)
    assert ipc.pf_peer_cred(conn) == (4321, 501) == amdx.pf_peer_cred(conn)
    assert ipc.peer_cred(conn) == (4321, 501) and ipc.peer_pid(conn) == 4321
    assert all(level == 0 for level, _o, _b in conn.asked)          # never SOL_SOCKET/SO_PEERCRED there


def test_short_peer_credentials_are_an_error_not_a_guess(mac):
    class Short(FakeLocalConn):
        def getsockopt(self, level, opt, buflen=0):
            return b"\0\0"
    with pytest.raises(OSError):
        ipc.pf_peer_cred(Short(1, 1))


@pytest.mark.skipif(not HAVE_PS, reason="needs /bin/ps")
def test_proc_start_is_exactly_what_claude_code_records_on_macos(mac):
    """Claude Code 2.1.322's macOS build records procStart as `LC_ALL=C TZ=UTC ps -o lstart= -p PID` (trimmed); a
    mirror's record and the harness check (`_live`) must use the very same string."""
    me = os.getpid()
    assert ipc.proc_start(me) == _cc_lstart(me) == amdx._mesh_proc_start(me) == ipc.pf_mac_proc_start(me)
    assert ipc.ppid_of(me) == os.getppid()
    with pytest.raises(ProcessLookupError):
        ipc.proc_start(0)
    assert amdx._mesh_proc_start(2 ** 22 + 12345) is None              # no such pid


@pytest.mark.skipif(not HAVE_PS, reason="needs /bin/ps")
def test_a_record_written_on_macos_is_live_and_a_reused_pid_is_not(mac):
    p = types.SimpleNamespace()
    rec = {"pid": os.getpid(), "procStart": ipc.proc_start(os.getpid())}
    assert ipc.Proxy._live(p, rec)
    assert not ipc.Proxy._live(p, {**rec, "procStart": "Thu Jan  1 00:00:00 1970"})


@pytest.mark.skipif(not HAVE_PS, reason="needs /bin/ps")
def test_descendant_walk_uses_ps_parents_on_macos(mac):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert ipc.is_self_or_descendant(child.pid, os.getpid())
        assert not ipc.is_self_or_descendant(os.getpid(), child.pid)
    finally:
        child.kill()
        child.wait()


@pytest.mark.parametrize("s,secs", [("Thu Nov 12 16:21:47 2026", 1794500507),
                                    ("Mon Nov  2 01:02:03 2026", 1793581323),
                                    ("  Mon Nov  2 01:02:03 2026\n", 1793581323),
                                    ("Xyz Nov 12 16:21:47 2026", 1794500507),   # the day name isn't checked
                                    ("Thu Foo 12 16:21:47 2026", None), ("123456", None), ("", None), (None, None)])
def test_start_strings_parse_as_utc_seconds(s, secs):
    assert ipc.pf_mac_start_seconds(s) == secs


def test_started_after_compares_lstart_strings_on_macos(mac):
    a, b = "Thu Nov 12 16:21:46 2026", "Thu Nov 12 16:21:47 2026"
    assert amdx._started_after(b, a) and amdx._started_after(a, a) and not amdx._started_after(a, b)
    # 0.52.0: the agent host's kill tree asks strictly (the same whole second is left alone there)
    assert amdx._started_after(b, a, strict=True) and not amdx._started_after(a, a, strict=True)
    assert not amdx._started_after("junk", a) and not amdx._started_after(b, "12345")


def _procargs(argv, exe="/usr/local/bin/python3", env=("HOME=/Users/bob", "SECRET=x")):
    return (len(argv).to_bytes(4, "little") + exe.encode() + b"\0" * 7 + b"\0".join(a.encode() for a in argv)
            + b"\0" + b"\0".join(e.encode() for e in env) + b"\0")


def test_procargs_parse_takes_exactly_argc_args_and_never_the_environment():
    argv = ["/usr/local/bin/python3", "/Users/bob/.local/bin/a4sx", "launch", "--cell", "lab one"]
    assert ipc.pf_mac_parse_procargs(_procargs(argv)) == argv
    assert ipc.pf_mac_parse_procargs(_procargs([])) == []
    for bad in (b"", b"\x01\0\0", (5).to_bytes(4, "little") + b"/exe\0\0a\0b\0", (1).to_bytes(4, "little") + b"/x"):
        with pytest.raises(OSError):
            ipc.pf_mac_parse_procargs(bad)


class FakeSysctl:
    """libc.sysctl for KERN_ARGMAX and KERN_PROCARGS2, writing through the ctypes objects it is handed."""

    def __init__(self, raw, errno_=0):
        self.raw, self.errno_, self.mibs = raw, errno_, []

    def __call__(self, mib, n, buf, nptr, newp, newlen):
        m = [mib[i] for i in range(n)]
        self.mibs.append(m)
        if m == [1, 8]:                                   # CTL_KERN, KERN_ARGMAX
            buf._obj.value = 1 << 20
            return 0
        assert m[:2] == [1, 49] and newp is None and newlen == 0
        if self.errno_:
            ctypes.set_errno(self.errno_)
            return -1
        ctypes.memmove(buf, self.raw, len(self.raw))
        nptr._obj.value = len(self.raw)
        return 0


def test_argv_comes_from_sysctl_kern_procargs2(mac, monkeypatch):
    argv = ["python3", "/x/a4sx", "launch", "--cell", "lab"]
    fake = FakeSysctl(_procargs(argv, exe="/usr/libexec/sshd-session"))
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: types.SimpleNamespace(sysctl=fake))
    assert ipc.pf_mac_argv(4242) == argv and fake.mibs[-1] == [1, 49, 4242]
    assert ipc.proc_argv(4242) == argv
    assert ipc.pf_mac_exe(4242) == "/usr/libexec/sshd-session"     # no proc_pidpath: the KERN_PROCARGS2 path
    fake.errno_ = 22                                       # EINVAL: another user's process, or gone
    with pytest.raises(OSError):
        ipc.pf_mac_argv(4242)


def test_the_executable_comes_from_proc_pidpath_not_the_forgeable_procargs(mac, monkeypatch):
    """#1937 review N2: proc_pidpath answers from the kernel's executable vnode (as /proc/<pid>/exe); the exec path in
    KERN_PROCARGS2 lives in the process's own memory. Where proc_pidpath exists, it is the one used."""
    seen = []

    def proc_pidpath(pid, buf, size):
        seen.append((pid, size))
        path = b"/usr/sbin/sshd"
        ctypes.memmove(buf, path, len(path))
        return len(path)
    sysctl = FakeSysctl(_procargs(["x"], exe="/forged/by/the/process"))
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: types.SimpleNamespace(proc_pidpath=proc_pidpath,
                                                                               sysctl=sysctl))
    assert ipc.pf_mac_exe(4242) == "/usr/sbin/sshd" == amdx.pf_mac_exe(4242)
    assert seen[0] == (4242, 4096) and sysctl.mibs == []
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: types.SimpleNamespace(
        proc_pidpath=lambda pid, buf, size: 0, sysctl=sysctl))
    with pytest.raises(OSError):                                       # gone, or not ours: no guess
        ipc.pf_mac_exe(4242)


def test_peer_pid_on_macos_is_documented_as_a_hint_not_authentication():
    """#1937 review N1: XNU's LOCAL_PEERPID is the last process that used the peer's socket; only the uid is fixed."""
    for doc in (ipc.pf_peer_cred.__doc__, amdx.pf_peer_cred.__doc__, ipc.peer_cred.__doc__):
        assert "never authentication" in doc and "fixed at connect" in doc
    assert "both fixed at connect" not in ipc.pf_peer_cred.__doc__


@pytest.mark.parametrize("plat,refused", [("linux", False), ("darwin", True)])
def test_a_link_at_tmp_cc_socks_counts_only_on_macos(monkeypatch, tmp_path, capsys, plat, refused):
    """#1937 review N3 + #1967: on macOS /tmp is a symlink to /private/tmp, so realpath('/tmp') + '/cc-socks' counts as
    a live socket dir there (not on Linux), while a link planted at /tmp/cc-socks never counts on either OS."""
    monkeypatch.setattr(sys, "platform", plat)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path / "elsewhere"))
    rt = tmp_path / "rt"
    (rt / "cc-socks").mkdir(parents=True)
    real = os.path.realpath
    monkeypatch.setattr(os.path, "realpath",
                        lambda p, *a, **k: real(str(rt)) if p == "/tmp" else real(p, *a, **k))
    with pytest.raises(SystemExit) as e:
        ipc.guard_isolation(str(tmp_path / "ov"), str(rt), str(tmp_path / "st"), "I" + "a" * 43)
    err = capsys.readouterr().err
    assert e.value.code == ipc.EXIT_GUARD
    assert ("resolves to a live Claude Code socket dir" in err) is refused
    if not refused:
        assert "marker" in err                                         # it went on to the next check, as on develop


@pytest.mark.skipif(not HAVE_PS, reason="needs /bin/ps")
def test_proc_facts_on_macos_read_argv_parent_start_and_owner(mac, monkeypatch):
    monkeypatch.setattr(amdx, "pf_mac_argv", lambda pid: ["python3", "a4sx", "launch", "--cell", "x"])
    f = amdx._proc_facts(os.getpid())
    assert f == {"argv": ["python3", "a4sx", "launch", "--cell", "x"], "ppid": os.getppid(),
                 "start": _cc_lstart(os.getpid()), "mine": True}
    monkeypatch.setattr(amdx, "pf_mac_argv", lambda pid: (_ for _ in ()).throw(OSError(22, "EINVAL")))
    assert amdx._proc_facts(os.getpid()) is None
    assert amdx._proc_facts(0) is None


def test_fd_path_is_fcntl_f_getpath(mac, monkeypatch):
    import fcntl
    seen = []

    def fake(fd, cmd, arg):
        seen.append((fd, cmd, len(arg)))
        return b"/Users/bob/.local/state/a4sx/keys/pinned/x.key" + b"\0" * 900
    monkeypatch.setattr(fcntl, "fcntl", fake)
    assert ipc.pf_mac_fd_path(7) == "/Users/bob/.local/state/a4sx/keys/pinned/x.key"
    assert seen == [(7, getattr(fcntl, "F_GETPATH", 50), 1024)]


def test_hardening_is_no_core_dump_and_no_debugger_attach(mac, monkeypatch):
    import resource
    calls = []
    monkeypatch.setattr(resource, "setrlimit", lambda what, lim: calls.append(("rlimit", what, lim)))
    lib = types.SimpleNamespace(ptrace=lambda *a: calls.append(("ptrace",) + a) or 0)
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: lib)
    assert ipc.pf_mac_harden_process() is True
    hard = resource.getrlimit(resource.RLIMIT_CORE)[1]     # kept: what the launch starts may raise its soft limit
    assert calls == [("rlimit", resource.RLIMIT_CORE, (0, hard)), ("ptrace", 31, 0, None, 0)]   # PT_DENY_ATTACH
    calls.clear()
    assert ipc.mesh_set_nondumpable() is True and amdx._mesh_set_nondumpable() is True and len(calls) == 4
    lib.ptrace = lambda *a: -1
    assert ipc.pf_mac_harden_process() is False and amdx._mesh_set_nondumpable() is False


def test_the_proxy_refuses_mesh_mode_without_the_hardening(mac, monkeypatch, capsys):
    monkeypatch.setattr(ipc, "mesh_set_nondumpable", lambda: False)
    a = types.SimpleNamespace(mesh_tier="reduced", mesh_registry="https://r", mesh_key_root="/k", mesh_key_fd=3,
                              mesh_key_handle=None)
    with pytest.raises(SystemExit) as e:
        ipc.mesh_conf_from_args(a)
    assert e.value.code == ipc.EXIT_GUARD and "RLIMIT_CORE, PT_DENY_ATTACH" in capsys.readouterr().err


# --- the proxy on macOS -------------------------------------------------------------------------------------------

def test_the_proxy_runs_only_the_reduced_tier_on_macos(mac, monkeypatch, capsys):
    monkeypatch.setattr(ipc, "mesh_set_nondumpable", lambda: True)
    for tier in ("sandbox", "uid"):
        a = types.SimpleNamespace(mesh_tier=tier, mesh_registry="https://r", mesh_key_root="/k", mesh_key_fd=None,
                                  mesh_key_handle=None)
        with pytest.raises(SystemExit) as e:
            ipc.mesh_conf_from_args(a)
        assert e.value.code == ipc.EXIT_GUARD
        assert f"--mesh-tier {tier}: on macOS only reduced isolation runs" in capsys.readouterr().err
    assert ipc.mesh_capabilities()["tiers"] == ["reduced"]


def test_the_proxy_reads_the_key_fd_through_f_getpath(mac, monkeypatch, tmp_path):
    p = tmp_path / "k.key"
    p.write_text(PINNED_KEY + "\n")
    p.chmod(0o600)
    monkeypatch.setattr(ipc, "pf_mac_fd_path", lambda fd: "/mac/" + str(p))
    assert ipc.mesh_read_key_fd(os.open(str(p), os.O_RDONLY)) == (PINNED_KEY, "/mac/" + str(p))
    p.chmod(0o640)
    with pytest.raises(ipc.MeshError, match="not a regular 0600 file"):
        ipc.mesh_read_key_fd(os.open(str(p), os.O_RDONLY))


def test_mirrors_are_their_own_processes_on_macos_no_seqpacket_zygote(mac):
    """macOS has no AF_UNIX SOCK_SEQPACKET, the zygote's channel: each mirror is an `ipc_proxy.py mirror` process."""
    def no_zygote(*_a):
        raise AssertionError("the zygote path ran")
    fake = types.SimpleNamespace(lock=threading.Lock(), mirrors={}, mirror_fails={}, _drain_zygote=no_zygote, by_name={},
                                 _start_zygote=no_zygote, _ensure_mirror_win=lambda name, aid=None: ("popen", name),
                                 cell_aid=lambda name: None)
    assert ipc.Proxy._ensure_mirror_once(fake, "bob") == ("popen", "bob")


def test_socket_paths_are_capped_at_macos_sun_path(mac):
    assert ipc.sock_path_max() == 103


def test_linux_socket_cap_is_unchanged():
    assert ipc.sock_path_max() == ipc.SOCK_PATH_MAX == 107


def test_the_harness_may_not_use_the_macos_default_tmpdir(mac, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    tmpdir = tmp_path / "T"
    tmpdir.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmpdir))   # $TMPDIR, where Claude Code puts cc-socks
    with pytest.raises(SystemExit) as e:
        ipc.guard_isolation(str(tmp_path / "ov"), str(tmpdir), str(tmp_path / "st"), "I" + "a" * 43)
    assert e.value.code == ipc.EXIT_GUARD and "default runtime dir" in capsys.readouterr().err


def test_no_lan_prefixes_on_macos_yet(mac, monkeypatch):
    monkeypatch.setattr(ipc.fcntl, "ioctl", lambda *a: (_ for _ in ()).throw(AssertionError("a Linux ioctl ran")))
    assert ipc.mesh_own_prefixes() == [] and ipc.mesh_site_prefixes() == []
    assert not ipc.mesh_punch_supported() and ipc.mesh_host_os() is None   # `macos` is reserved at the registry


# --- openssl on macOS ----------------------------------------------------------------------------------------------

def _fake_openssl(path, version_line):
    path.write_text(f"#!/bin/sh\necho '{version_line}'\n")
    path.chmod(0o755)
    return str(path)


def test_openssl_on_macos_skips_the_system_libressl_for_openssl_3(mac, monkeypatch, tmp_path):
    import shutil
    brew = _fake_openssl(tmp_path / "brew-openssl", "OpenSSL 3.3.2 3 Sep 2024 (Library: OpenSSL 3.3.2 3 Sep 2024)")
    mine3 = _fake_openssl(tmp_path / "mine3", "OpenSSL 3.0.13 30 Jan 2024")
    conda = _fake_openssl(tmp_path / "conda", "OpenSSL 1.1.1w  11 Sep 2023")
    monkeypatch.setattr(ipc, "_OPENSSL_VERSIONS", {})
    monkeypatch.setattr(ipc, "MAC_OPENSSL_PATHS", ("/nonexistent/openssl", brew))
    monkeypatch.delenv("A4SX_OPENSSL", raising=False)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/openssl")
    assert ipc.openssl_exe() == brew                                         # /usr/bin/openssl is LibreSSL
    monkeypatch.setattr(shutil, "which", lambda n: mine3)
    assert ipc.openssl_exe() == mine3                                        # an OpenSSL 3 put first on PATH
    monkeypatch.setattr(shutil, "which", lambda n: conda)
    assert ipc.openssl_exe() == brew                                         # an old one doesn't hide Homebrew's
    monkeypatch.setenv("A4SX_OPENSSL", "/x/openssl")
    assert ipc.openssl_exe() == "/x/openssl"                                 # named explicitly: always that one
    monkeypatch.delenv("A4SX_OPENSSL")
    monkeypatch.setattr(ipc, "MAC_OPENSSL_PATHS", ())
    assert ipc.openssl_exe() == conda                                        # nothing better: the check names the fix
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/openssl")
    assert ipc.openssl_exe() == "/usr/bin/openssl"
    monkeypatch.setattr(shutil, "which", lambda n: None)
    assert ipc.openssl_exe() == "openssl"


def test_libressl_is_refused_with_the_brew_fix(mac, monkeypatch):
    monkeypatch.setattr(ipc, "openssl_version", lambda: ("/usr/bin/openssl", "LibreSSL 3.3.6", ("LibreSSL", (3, 3, 6))))
    monkeypatch.setattr(ipc, "openssl_has_rawin", lambda exe: False)
    with pytest.raises(ipc.MeshError) as e:
        ipc.openssl_check_signing()
    assert "LibreSSL 3.3.6 at /usr/bin/openssl is too old" in str(e.value) and str(e.value).endswith(
        "(that needs OpenSSL 3.0 or newer). " + ipc.MAC_OPENSSL_FIX)
    assert ipc.MAC_OPENSSL_FIX == (   # the review, verbatim
        "This Mac's Python can't make mesh connections (it needs OpenSSL 3). Install Homebrew's Python and OpenSSL 3 "
        "(`brew install python openssl@3`), then run `a4sx plugin install claude-code` again from a terminal where "
        "`python3 --version` shows Homebrew's Python.")
    assert amdx._mesh_off_fix("openssl: " + str(e.value)) is None   # the reason gives the fix: none added
    assert amdx._mesh_off_fix("openssl: something else") == "install OpenSSL 3 (`brew install openssl@3`), then start it again"


def _rawin_openssl(tmp_path):
    log = tmp_path / "openssl-calls.json"
    exe = tmp_path / "fake-openssl"
    exe.write_text(f"""#!{sys.executable} -I
import json, os, stat, sys
a = sys.argv[1:]
src = a[a.index("-in") + 1]
if "-rawin" in a and (src == "-" or src.startswith("/proc/")):
    sys.stderr.write("Error: unable to determine file size for oneshot operation\\n"); sys.exit(1)
st = os.lstat(src)
json.dump({{"path": src, "data": open(src, "rb").read().decode(), "regular": stat.S_ISREG(st.st_mode),
           "mode": stat.S_IMODE(st.st_mode)}}, open({str(log)!r}, "w"))
sys.stdout.buffer.write(b"s" * 64)
""")
    exe.chmod(0o755)
    return exe, log


def test_openssl_input_on_macos_is_a_private_file_gone_afterwards_no_memfd(mac, monkeypatch, tmp_path):
    exe, log = _rawin_openssl(tmp_path)
    monkeypatch.setenv("A4SX_OPENSSL", str(exe))
    monkeypatch.delattr(os, "memfd_create", raising=False)                 # macOS has none
    kd = tmp_path / "keydir"
    kd.mkdir(mode=0o700)
    sig = ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg", in_dir=str(kd))
    assert sig == b"s" * 64
    seen = json.loads(log.read_text())
    assert os.path.dirname(seen["path"]) == str(kd) and seen["data"] == "msg"
    assert seen["regular"] and seen["mode"] == 0o600 and list(kd.iterdir()) == []
    with pytest.raises(ipc.MeshError, match="needs a private dir"):
        ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg")


# --- the CLI: tiers, pairing, the key ---------------------------------------------------------------------------

def test_macos_offers_reduced_isolation_never_none_and_never_a_or_b(machost):
    sel = amdx._mesh_select_tier(la(), None)
    assert sel["tier"] == "reduced" and not sel["ready"] and "needs a key that works only for" in sel["reason"]
    _store_pinned()
    sel = amdx._mesh_select_tier(la(), None)
    assert sel["tier"] == "reduced" and not sel["ready"] and sel["reason"] == amdx.MESH_TEXT_NO_TIER
    sel = amdx._mesh_select_tier(la(mesh_reduced_isolation=True), None)
    assert sel["tier"] == "reduced" and sel["ready"]
    assert sel["reason"] == amdx.MESH_TEXT_REDUCED_WARNING.format(a="ring")   # the same honest warning
    sel = amdx._mesh_select_tier(la(mesh_reduced_isolation=True), {"mesh": {"proxy_user": "a4sx-proxy"}})
    assert sel["tier"] == "reduced" and sel["uid_problems"] == ["a separate proxy user is supported on Linux only"]


def test_macos_reduced_still_refuses_any_other_stored_sign_in(machost):
    _store_pinned()
    pathlib.Path(amdx.SESSION_FILE).write_text("ge_sess_x")
    with pytest.raises(amdx.ConfigError, match="no other a4sx sign-in"):
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)


def test_macos_preflight_json_is_what_the_vscode_extension_reads(machost, capsys):
    _store_pinned()
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tier"] == "reduced" and out["ready"] is True and out["needs_flag"] is True
    assert out["reason"].startswith("Reduced isolation for «ring»")


def test_other_platforms_still_get_no_tier(machost, monkeypatch):
    monkeypatch.setattr(sys, "platform", "freebsd14")
    sel = amdx._mesh_select_tier(la(), None)
    assert sel["tier"] == "none" and sel["reason"] == amdx.MESH_TEXT_PLATFORMS
    assert "Linux, macOS and Windows" in amdx.MESH_TEXT_PLATFORMS


def test_macos_mesh_pair_takes_only_a_pinned_key(machost):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_pair(types.SimpleNamespace(base=None, pinned=None, tier=None, rotate=False, no_browser=True))
    assert str(e.value) == "a4sx: " + amdx.MESH_TEXT_MAC_PAIR_PINNED.format(prog="a4sx")
    with pytest.raises(SystemExit, match="mesh pair --pinned <mesh id>"):
        amdx.cmd_mesh_pair(types.SimpleNamespace(base=None, pinned=None, tier="sandbox", rotate=False,
                                                 no_browser=True))


def test_macos_mesh_key_reaches_the_proxy_as_an_inherited_fd(machost):
    key = _store_pinned()
    pre = {"mesh": {"tier": "reduced", "key": key, "mesh_id": MESH, "registry": "https://collector.test",
                    "mesh_name": "ring"}, "cfg": None, "name": "bob"}
    argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], "/s.json", {})
    try:
        assert "--mesh-key-fd" in argv and "--mesh-key-handle" not in argv and len(fds) == 1
        assert argv[argv.index("--mesh-key-fd") + 1] == str(fds[0]) and argv[argv.index("--mesh-tier") + 1] == "reduced"
    finally:
        for f in fds:
            os.close(f)


def test_a_proxy_user_setting_is_no_reason_to_refuse_a_cell_on_macos(machost):
    assert amdx._mesh_cell_uid_host({"mesh": {"proxy_user": "a4sx-proxy"}}) is False
    assert amdx._cell_reduced_why() == amdx.MESH_TEXT_CELL_REDUCED_WHY_MAC


def test_a_cell_start_passes_the_platform_check_on_macos(machost, monkeypatch):
    """Before #1933 a cell on macOS stopped at "mesh sessions run on Linux and Windows only"."""
    monkeypatch.setattr(amdx, "_load_config", lambda a: None)
    monkeypatch.setattr(amdx, "_launch_cell_proxy_ok", lambda: "STOP-HERE")
    a = types.SimpleNamespace(cell="-", new_cell=False, config=None, mesh=None, agent_as=None, preflight=False,
                              no_sandbox=False, ipc_proxy=None, mesh_reduced_isolation=True)
    with pytest.raises(SystemExit, match="STOP-HERE; nothing was sent"):
        amdx._launch_cell(a)
    monkeypatch.setattr(sys, "platform", "freebsd14")
    with pytest.raises(SystemExit, match="Linux, macOS and Windows only .*; nothing was sent"):
        amdx._launch_cell(a)


@pytest.mark.parametrize("ver,info,tls13,ok", [
    ("OpenSSL 3.3.2 3 Sep 2024", (3, 3, 2, 0, 15), True, True),
    ("OpenSSL 1.1.1w  11 Sep 2023", (1, 1, 1, 23, 15), True, True),
    ("LibreSSL 2.8.3", (2, 8, 3, 0, 0), False, False),                    # Apple's /usr/bin/python3
    ("LibreSSL 3.3.6", (3, 3, 6, 0, 0), True, False),
    ("OpenSSL 1.1.0l  10 Sep 2019", (1, 1, 0, 12, 15), False, False)])
def test_a_mesh_on_macos_needs_a_python_ssl_that_does_tls13_with_ed25519(mac, monkeypatch, ver, info, tls13, ok):
    import ssl
    monkeypatch.setattr(ssl, "OPENSSL_VERSION", ver)
    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", info)
    monkeypatch.setattr(ssl, "HAS_TLSv1_3", tls13)
    why = amdx._mesh_python_tls_problem()
    assert (why is None) == ok
    if not ok and not tls13:   # 0.59.190: no TLS 1.3, no a4sx runtime: the installer text
        monkeypatch.setattr(amdx, "_runtime_usable", lambda *a, **k: None)
        assert amdx._mesh_python_tls_problem() == amdx.MESH_TEXT_MAC_PYTHON_TLS
        monkeypatch.setattr(amdx, "_runtime_usable", lambda *a, **k: "/rt/bin/python3")   # one there: as before
        why = amdx._mesh_python_tls_problem()
    if not ok:
        assert why == amdx.MESH_TEXT_PYTHON_TLS.format(exe=sys.executable, ssl=ver)
        assert "brew install python@3.12" in why and why.endswith("open a new terminal and start again")


def test_the_cell_proxy_check_names_the_python_problem_on_macos_only(mac, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: str(tmp_path / "ipc_proxy.py"))
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: True)
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, str(tmp_path / "ipc_proxy.py"), {"cell": True})
    monkeypatch.setattr(amdx, "_mesh_python_tls_problem", lambda: "PYTHON")
    assert amdx._launch_cell_proxy_ok() == "PYTHON"
    monkeypatch.setattr(sys, "platform", "linux")
    assert amdx._launch_cell_proxy_ok() is None


# --- the Claude Code login in the keychain ------------------------------------------------------------------------

def _svc(scope):
    return "Claude Code-credentials-" + hashlib.sha256(scope.encode()).hexdigest()[:8]


@pytest.mark.parametrize("env,scope", [
    ({}, ""),                                                                  # the default item
    ({"CLAUDE_CONFIG_DIR": "/Users/bob/claude-work"}, "/Users/bob/claude-work"),
    ({"CLAUDE_CONFIG_DIR": ""}, ""),
    ({"CLAUDE_CONFIG_DIR": "/a", "CLAUDE_SECURESTORAGE_CONFIG_DIR": "/b"}, "/b"),
    ({"CLAUDE_CONFIG_DIR": "/a", "CLAUDE_SECURESTORAGE_CONFIG_DIR": ""}, "")])
def test_the_overlay_gets_the_scope_of_the_keychain_item_a_plain_claude_uses(mac, monkeypatch, env, scope):
    """Claude Code 2.1.322 (macOS) names the item "Claude Code-credentials" plus "-" + sha256(dir)[:8] unless the dir
    is the default: CLAUDE_SECURESTORAGE_CONFIG_DIR decides when set (empty: the default), else CLAUDE_CONFIG_DIR.
    The overlay sets its own CLAUDE_CONFIG_DIR, so the launch must hand over the person's scope; ~/.claude there
    would name another item."""
    for k in ("CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert amdx._local_login_mac_scope() == scope == amdx._local_login_store_value()
    want = "Claude Code-credentials" if not scope else _svc(scope)
    assert amdx._claude_keychain_service(scope) == want


def test_the_keychain_service_hashes_the_nfc_form():
    assert amdx._claude_keychain_service("/Users/báb") == _svc("/Users/báb")
    assert amdx._claude_keychain_service("/x", "") == "Claude Code-" + hashlib.sha256(b"/x").hexdigest()[:8]
    assert amdx._claude_keychain_service("", "") == "Claude Code"


def test_off_macos_the_login_store_is_still_the_login_files_dir(monkeypatch, tmp_path):
    monkeypatch.delenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "c"))
    assert amdx._local_login_store_value() == str(tmp_path / "c") == amdx._local_login_store_dir()


@pytest.mark.parametrize("rc,want", [(0, True), (44, False), (36, None), (51, None)])
def test_the_keychain_probe_reads_attributes_only_never_the_secret(monkeypatch, rc, want):
    seen = []

    def run(argv, **kw):
        seen.append(argv)
        return types.SimpleNamespace(returncode=rc, stdout=b'keychain: "login.keychain-db"\n"acct"<blob>="bob"\n',
                                     stderr=b"")
    monkeypatch.setattr(subprocess, "run", run)
    assert amdx._claude_keychain_has("Claude Code-credentials") is want
    assert seen == [["/usr/bin/security", "find-generic-password", "-s", "Claude Code-credentials"]]
    assert not {"-w", "-g"} & set(seen[0])


def test_the_keychain_probe_says_unknown_when_security_cant_run(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("security")))
    assert amdx._claude_keychain_has("x") is None


@pytest.fixture
def overlay_check(mac, monkeypatch, tmp_path):
    for k in ("CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(amdx, "_claude_login_state", lambda claude, env: False)
    monkeypatch.setattr(amdx, "_claude_version", lambda claude: (2, 1, 322))
    monkeypatch.setattr(amdx, "_claude_console_key", lambda: False)
    items = {}
    asked = []

    def has(service):
        asked.append(service)
        return items.get(service, False)
    monkeypatch.setattr(amdx, "_claude_keychain_has", has)
    return types.SimpleNamespace(items=items, asked=asked, env={amdx.CLAUDE_SECURESTORAGE_ENV: ""}, home=tmp_path)


def test_a_keychain_login_the_overlay_cant_use_is_refused_with_update_and_login(overlay_check):
    overlay_check.items["Claude Code-credentials"] = True
    out = amdx._local_login_overlay_check("claude", overlay_check.env)
    assert out == amdx.LOCAL_LOGIN_TEXT_OLD_CLAUDE.format(version="2.1.322", prog="a4sx")
    assert overlay_check.asked[0] == "Claude Code-credentials"


def test_no_login_in_the_keychain_starts_and_names_the_item_for_login(overlay_check, capsys):
    (overlay_check.home / ".claude.json").write_text('{"hasCompletedOnboarding": true}')   # set up (#1999 item 6)
    assert amdx._local_login_overlay_check("claude", overlay_check.env) is None
    err = capsys.readouterr().err
    assert err.strip() == "a4sx: " + amdx.LOCAL_LOGIN_TEXT_LOGIN_IN_SESSION.format(
        path="your login keychain (item «Claude Code-credentials»)")


def test_a_console_key_in_the_keychain_is_refused(overlay_check):
    overlay_check.items["Claude Code"] = True
    assert amdx._local_login_overlay_check("claude", overlay_check.env) == \
        amdx.LOCAL_LOGIN_TEXT_CONSOLE_KEY.format(prog="a4sx")


def test_the_plaintext_fallback_file_counts_as_a_stored_login_too(overlay_check):
    d = overlay_check.home / ".claude"
    d.mkdir()
    (d / ".credentials.json").write_text('{"claudeAiOauth": {"accessToken": "x"}}')
    assert amdx._local_login_overlay_check("claude", overlay_check.env).startswith("Claude Code (2.1.322) couldn't")


def test_a_keychain_that_doesnt_answer_is_no_claim_of_not_signed_in(overlay_check, monkeypatch, capsys):
    """Locked (often over SSH): `security` answers neither found nor not found; the start says so honestly."""
    monkeypatch.setattr(amdx, "_claude_keychain_has", lambda service: None)
    assert amdx._local_login_overlay_check("claude", overlay_check.env) is None
    err = capsys.readouterr().err.strip()
    assert err == "a4sx: " + amdx.LOCAL_LOGIN_TEXT_KEYCHAIN_UNKNOWN.format(prog="a4sx", item="Claude Code-credentials")
    assert "security unlock-keychain" in err and "isn't signed in on this host yet" not in err


def test_a_signed_in_overlay_asks_the_keychain_nothing(overlay_check, monkeypatch):
    monkeypatch.setattr(amdx, "_claude_login_state", lambda claude, env: True)
    assert amdx._local_login_overlay_check("claude", overlay_check.env) is None and overlay_check.asked == []


def test_the_macos_login_warnings_say_the_shell_can_read_it_from_the_keychain():
    """SECURITY texts (approved): no Read rule covers a keychain item; Claude Code itself reads it with `security`."""
    w = amdx.LOCAL_LOGIN_TEXT_SHELL_READS_MAC.format(item="Claude Code-credentials")
    assert "login keychain (item «Claude Code-credentials»)" in w and "refresh token" in w
    assert "`security find-generic-password`" in w and "can read it" in w and w.startswith("warning: ")
    c = amdx.MESH_TEXT_CELL_REDUCED_LOGIN_MAC.format(item="Claude Code-credentials")
    assert "can read it there with `security find-generic-password`, including its refresh token" in c


# --- no PR_SET_PDEATHSIG and a `ps` per start on macOS ---------------------------------------------------------------

def test_mac_starts_are_kept_briefly_and_a_gone_process_is_never_kept(mac, monkeypatch):
    calls = []

    def fake(pid):
        calls.append(pid)
        if pid == 99:
            raise ProcessLookupError(3, "no process 99")
        return f"start-{len(calls)}"
    monkeypatch.setattr(ipc, "pf_mac_proc_start", fake)
    monkeypatch.setattr(ipc, "_MAC_STARTS", {})
    monkeypatch.setattr(ipc, "MAC_START_CACHE_S", 60.0)
    assert ipc.proc_start(7) == ipc.proc_start(7) == "start-1" and calls == [7]
    monkeypatch.setattr(ipc, "MAC_START_CACHE_S", 0.0)
    assert ipc.proc_start(7) == "start-2"
    for _ in range(2):
        with pytest.raises(ProcessLookupError):
            ipc.proc_start(99)
    assert 99 not in ipc._MAC_STARTS and calls == [7, 7, 99, 99]


class _Stop(Exception):
    pass


def test_a_launcher_that_died_before_the_proxy_looked_counts_as_gone(mac):
    fake = types.SimpleNamespace(mac_parent=1, event=lambda n, **kw: None,
                                 shutdown=lambda: (_ for _ in ()).throw(_Stop()),
                                 harness=lambda: (_ for _ in ()).throw(AssertionError("went on")))
    with pytest.raises(_Stop):
        ipc.Proxy.watch_harness(fake)


def test_exited_mirror_processes_are_reaped(mac):
    """macOS: a mirror is a child process of the proxy; once it ends it is waited for, or its zombie pid would still
    answer `ps` (and so look like a live peer)."""
    p = subprocess.Popen([sys.executable, "-c", "pass"], stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True)
    m = {"proc": ipc.PopenMirror(p), "pid": p.pid}
    fake = types.SimpleNamespace(lock=threading.Lock(), mirrors={"bob": m}, event=lambda *a, **k: None,
                                 request_sync=lambda: None, from_harness=lambda *a: None, _mirror_gone=lambda m: None)
    ipc.Proxy._mirror_reader(fake, "bob", m)
    assert p.returncode == 0 and m["proc"].dead.is_set() and "bob" not in fake.mirrors
    p.stdin.close()
    p.stdout.close()


def test_the_ssh_link_parent_is_checked_through_sysctl_on_macos(mac, monkeypatch):
    monkeypatch.setattr(ipc, "proc_argv", lambda pid: ["python3", "ipc_proxy.py", "--stdio", "--link-peer", "bob"])
    monkeypatch.setattr(ipc, "ppid_of", lambda pid: 4242)
    monkeypatch.setattr(ipc, "pf_mac_exe", lambda pid: "/usr/sbin/sshd")
    assert ipc.Proxy._link_identity_ok(types.SimpleNamespace(), {"stdio": True}, "bob", 77) == (True, "")
    monkeypatch.setattr(ipc, "pf_mac_exe", lambda pid: "/bin/zsh")
    assert ipc.Proxy._link_identity_ok(types.SimpleNamespace(), {"stdio": True}, "bob", 77) == \
        (False, "stdio_wrong_parent")


def test_a_launched_proxy_stops_once_its_launcher_is_gone_on_macos(mac):
    events = []
    fake = types.SimpleNamespace(mac_parent=os.getppid() + 100000, event=lambda n, **kw: events.append((n, kw)),
                                 shutdown=lambda: (_ for _ in ()).throw(_Stop()),
                                 harness=lambda: (_ for _ in ()).throw(AssertionError("went on")),
                                 presence_tick=lambda h: None)
    with pytest.raises(_Stop):
        ipc.Proxy.watch_harness(fake)
    assert events == [("launcher_gone", {"pid": os.getppid() + 100000})]
    fake.mac_parent = os.getppid()                         # the launcher is still there: the loop goes on
    fake.harness = lambda: (_ for _ in ()).throw(_Stop())
    fake.shutdown = lambda: (_ for _ in ()).throw(AssertionError("stopped"))
    with pytest.raises(_Stop):
        ipc.Proxy.watch_harness(fake)
