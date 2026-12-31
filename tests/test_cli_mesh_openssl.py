"""Mesh mode with an old openssl (the OpenSSL 1.1.1a Git for Windows ships): the version probe, the `req` config
picked for it, the refusal when it can't sign, the Windows lookup order, and the terminal notice the launcher
shows when the ipc-proxy turns mesh mode off. A fake `openssl` on PATH plays 1.1.1 (it rejects `= none` in the
config like 1.1.1 does and has no `pkeyutl -rawin`); a variant that does have -rawin hands the real work to the
system openssl, so the certificate it makes is checked against the registry's own §2.5 rules."""
from __future__ import annotations

import os
import pathlib
import shutil
import stat
import sys
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
MESH = "m_" + "a" * 26


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


amdx = _load("amdx_cli_mesh_openssl", "cli/amdx.py")
ipc = _load("ipc_proxy_mesh_openssl", "cli/ipc_proxy.py")
REAL_OPENSSL = shutil.which("openssl")


@pytest.fixture(autouse=True)
def _scratch(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("A4SX_CONFIG", str(tmp_path / "home" / "cfg.json"))
    monkeypatch.delenv("A4SX_OPENSSL", raising=False)
    monkeypatch.setattr(ipc, "_OPENSSL_VERSIONS", {})


def _fake_openssl(tmp_path, monkeypatch, version="OpenSSL 1.1.1a  20 Nov 2018", rawin=False):
    """An `openssl` first on PATH that behaves like 1.1.1 where it matters: answers `version`, lists -rawin only if
    asked to, fails `req` on a config with `= none` (1.1.1 reads it as hex), and otherwise adds only the
    extensions listed (it hands `req` to the real openssl 3 with the `none` lines added, which is what 3.0 needs
    for the same result). Everything else goes to the real openssl."""
    d = tmp_path / "fakebin"
    d.mkdir()
    log = tmp_path / "fake-openssl.log"
    body = f"""import os, subprocess, sys
a = sys.argv[1:]
open({str(log)!r}, "a").write(" ".join(a) + "\\n")
if a[:1] == ["version"]:
    print({version!r}); sys.exit(0)
if a[:2] == ["pkeyutl", "-help"]:
    sys.stderr.write("Usage: pkeyutl [options]\\n" + (" -rawin\\n" if {rawin!r} else "")); sys.exit(0)
if a[:1] == ["req"] and "-config" in a:
    i = a.index("-config") + 1
    cnf = open(a[i]).read()
    if "= none" in cnf:
        sys.stderr.write("Error Loading extension section ext\\nerror:0F076066:common libcrypto routines:"
                         "OPENSSL_hexstr2buf:illegal hex digit:o_str.c:175:\\n")
        sys.exit(1)
    a[i] = a[i] + ".as3"
    open(a[i], "w").write(cnf + "subjectKeyIdentifier = none\\nauthorityKeyIdentifier = none\\n")
if sys.platform == "win32":
    sys.exit(subprocess.call([{REAL_OPENSSL!r}] + a))
os.execv({REAL_OPENSSL!r}, [{REAL_OPENSSL!r}] + a)
"""
    if sys.platform == "win32":
        py_script = d / "fake_openssl.py"
        py_script.write_text(body)
        cmd = d / "openssl.cmd"
        cmd.write_text(f'@echo off\r\n"{sys.executable}" -I "{py_script}" %*\r\n')
    else:
        p = d / "openssl"
        p.write_text(f"#!{sys.executable} -I\n" + body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{d}{os.pathsep}{os.environ.get('PATH', '')}")
    return log


# --- the version ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("line,want", [
    ("OpenSSL 1.1.1a  20 Nov 2018", ("OpenSSL", (1, 1, 1))),
    ("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)", ("OpenSSL", (3, 0, 13))),
    ("OpenSSL 1.0.2k-fips  26 Jan 2017", ("OpenSSL", (1, 0, 2))),
    ("LibreSSL 3.3.6", ("LibreSSL", (3, 3, 6))),
    ("OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)", ("OpenSSL", (3, 5, 0))),
    ("", None), ("garbage", None), ("OpenSSL", None),
])
def test_version_parsing(line, want):
    assert ipc.openssl_parse_version(line) == want


def test_version_is_asked_once_per_executable(tmp_path, monkeypatch):
    log = _fake_openssl(tmp_path, monkeypatch)
    want_exe = ipc.openssl_exe()
    if sys.platform == "win32":
        assert pathlib.Path(want_exe).parent == tmp_path / "fakebin"
    else:
        assert want_exe == "openssl"
    assert ipc.openssl_version() == (want_exe, "OpenSSL 1.1.1a  20 Nov 2018", ("OpenSSL", (1, 1, 1)))
    assert ipc.openssl_version()[2] == ("OpenSSL", (1, 1, 1))
    assert log.read_text().count("version") == 1


def test_an_openssl_that_does_not_run_gives_no_version(monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    for var in ("A4SX_OPENSSL", "ProgramFiles", "ProgramW6432", "LOCALAPPDATA"):
        monkeypatch.delenv(var, raising=False)
    assert ipc.openssl_version() is None
    ipc.openssl_check_signing()     # can't ask: goes ahead, the real call then says why


# --- the req config ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("parsed,legacy", [
    (("OpenSSL", (1, 1, 1)), True), (("LibreSSL", (3, 9, 0)), True),
    (("OpenSSL", (3, 0, 0)), False), (("OpenSSL", (3, 0, 13)), False), (None, False),
])
def test_cnf_choice(monkeypatch, parsed, legacy):
    monkeypatch.setattr(ipc, "openssl_version", lambda: ("openssl", "x", parsed))
    cnf = ipc.cert_cnf()
    assert (cnf == ipc._CERT_CNF_LEGACY) is legacy
    assert "basicConstraints = critical,CA:FALSE" in cnf and "keyUsage = critical,digitalSignature" in cnf
    assert ("= none" in cnf) is (not legacy)


def test_legacy_cnf_is_the_modern_one_without_the_none_lines():
    assert ipc._CERT_CNF_LEGACY.splitlines() == [
        line for line in ipc._CERT_CNF.splitlines() if not line.endswith("= none")]


# --- an openssl that can't sign ---------------------------------------------------------------------------------
@pytest.mark.skipif(REAL_OPENSSL is None, reason="no system openssl")
def test_openssl_111_with_an_ssl_that_takes_ed25519_goes_pure_and_never_asks_it_to_sign(tmp_path, monkeypatch):
    log = _fake_openssl(tmp_path, monkeypatch)
    monkeypatch.setattr(ipc, "mesh_ssl_takes_ed25519", lambda mod=None: True)
    ident = ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH))
    assert ident.pure and ipc.ed25519_verify_spki(ident.spki, b"m", ident.sign(b"m"))
    assert sorted(log.read_text().split()) == ["-help", "pkeyutl", "version"]


@pytest.mark.skipif(REAL_OPENSSL is None, reason="no system openssl")
def test_openssl_111_is_refused_with_the_fix_before_any_key_is_made(tmp_path, monkeypatch):
    """Only where this Python's ssl can't take the pure-Python certificate either (plan A: otherwise the mesh
    identity is made in pure Python, tests/test_mesh_pure_ed25519.py)."""
    _fake_openssl(tmp_path, monkeypatch)
    monkeypatch.setattr(ipc, "mesh_ssl_takes_ed25519", lambda mod=None: False)
    kd = ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH)
    with pytest.raises(ipc.MeshError) as ei:
        ipc.MeshIdentity(kd)
    msg = str(ei.value)
    assert ei.value.code == "openssl"
    assert msg.startswith(f"OpenSSL 1.1.1a at {tmp_path / 'fakebin' / 'openssl'} is too old for the mesh: it can't "
                          "make Ed25519 signatures (that needs OpenSSL 3.0 or newer). ")
    assert msg.endswith("Install OpenSSL 3, put its openssl first on PATH and start again")
    assert os.listdir(kd) == []


def test_the_windows_refusal_names_winget_and_a4sx_openssl(monkeypatch):
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    exe = "C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe"
    monkeypatch.setattr(ipc, "openssl_version", lambda: (exe, "OpenSSL 1.1.1a  20 Nov 2018", ("OpenSSL", (1, 1, 1))))
    monkeypatch.setattr(ipc, "openssl_has_rawin", lambda e: False)
    monkeypatch.setattr(ipc.os.path, "isabs", lambda p: True)
    with pytest.raises(ipc.MeshError) as ei:
        ipc.openssl_check_signing()
    assert str(ei.value) == (
        f"OpenSSL 1.1.1a at {exe} is too old for the mesh: it can't make Ed25519 signatures (that needs OpenSSL "
        "3.0 or newer). Install OpenSSL 3 (`winget install -e --id ShiningLight.OpenSSL.Light`), then set "
        "A4SX_OPENSSL to its openssl.exe (usually C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe) and start again")


def test_openssl_3_is_not_probed_further(monkeypatch):
    monkeypatch.setattr(ipc, "openssl_version", lambda: ("openssl", "OpenSSL 3.0.13", ("OpenSSL", (3, 0, 13))))
    monkeypatch.setattr(ipc, "openssl_has_rawin", lambda e: pytest.fail("probed"))
    ipc.openssl_check_signing()


@pytest.mark.skipif(REAL_OPENSSL is None, reason="no system openssl")
def test_the_modern_cnf_fails_on_the_fake_111_like_the_owner_saw(tmp_path, monkeypatch):
    """The fake really behaves like 1.1.1 (so the test above proves the cnf choice, not a lenient fake)."""
    monkeypatch.setattr(ipc, "cert_cnf", lambda: ipc._CERT_CNF)
    _fake_openssl(tmp_path, monkeypatch, version="LibreSSL 3.9.2", rawin=True)
    with pytest.raises(ipc.MeshError, match="Error Loading extension section ext"):
        ipc.MeshIdentity(ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH))


# --- the Windows lookup ------------------------------------------------------------------------------------------
def _exe(root, *rel):
    p = pathlib.Path(root, *rel, "openssl.exe")
    p.parent.mkdir(parents=True)
    p.write_text("")
    return str(p)


def test_windows_prefers_an_openssl_3_install_over_gits_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(shutil, "which", lambda n: None)
    pf = tmp_path / "pf"
    git = _exe(pf, "Git", "mingw64", "bin")
    monkeypatch.setenv("ProgramFiles", str(pf))
    monkeypatch.delenv("ProgramW6432", raising=False)
    monkeypatch.delenv("A4SX_OPENSSL", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    assert ipc.openssl_exe() == git
    ossl = _exe(pf, "OpenSSL-Win64", "bin")
    assert ipc.openssl_exe() == ossl
    monkeypatch.setattr(shutil, "which", lambda n: "C:\\on\\path\\openssl.exe")
    assert ipc.openssl_exe() == "C:\\on\\path\\openssl.exe"
    monkeypatch.setenv("A4SX_OPENSSL", "C:\\mine\\openssl.exe")
    assert ipc.openssl_exe() == "C:\\mine\\openssl.exe"


# --- the launcher's mesh-off notice -------------------------------------------------------------------------------
class _Proxy:
    def __init__(self):
        self.rc = None

    def poll(self):
        return self.rc


def _watch(tmp_path, what="cell"):
    log = tmp_path / "state" / "proxy.stderr.log"
    log.parent.mkdir(parents=True)
    log.write_text("ipc-proxy: mesh: openssl: an old run; mesh mode is off (local peers keep working)\n")
    holder = {"proxy": _Proxy()}
    calls = []
    tick = amdx._mesh_off_watch(str(log), holder, what, then=lambda: calls.append(1))
    tick.holder = holder
    return log, holder, tick, calls


def _shown(tick, capsys):
    """#2080: nothing reaches the terminal while Claude Code runs; what the watch said is printed once it exits
    (_LaunchNotices.print_after), and that is returned."""
    assert capsys.readouterr().err == ""
    tick.holder["notices"].print_after()
    return capsys.readouterr().err


def _append(log, text):
    with open(log, "a") as f:
        f.write(text)


def test_mesh_off_is_shown_in_the_terminal_with_reason_log_and_fix(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    log, holder, tick, calls = _watch(tmp_path)
    tick()
    assert _shown(tick, capsys) == "" and calls == [1]        # what an earlier launch wrote is not news
    reason = ("openssl: openssl failed: Error Loading extension section ext error:0F076066:common libcrypto "
              "routines:OPENSSL_hexstr2buf:illegal hex digit")
    _append(log, "ipc-proxy: listening\nipc-proxy: mesh: " + reason[:40])
    tick()
    assert _shown(tick, capsys) == ""                           # half a line: wait for the rest
    _append(log, reason[40:] + "; mesh mode is off (local peers keep working)\n")
    tick()
    err = _shown(tick, capsys)
    assert err == (
        "a4sx: this cell is running WITHOUT the mesh: other cells can't reach it (local peers keep working).\n"
        f"  reason: {reason}\n"
        f"  full log: {log}\n"
        "  fix: install OpenSSL 3 (`winget install -e --id ShiningLight.OpenSSL.Light`), set A4SX_OPENSSL to its "
        "openssl.exe (usually C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe), then start it again\n")
    _append(log, "ipc-proxy: mesh: x: y; mesh mode is off for this session\n")
    holder["proxy"].rc = 1
    tick()
    assert _shown(tick, capsys) == "" and calls == [1, 1, 1, 1]   # said once; the harness is never touched


def test_mesh_off_from_the_proxys_own_refusal_has_no_second_fix(tmp_path, capsys):
    log, _holder, tick, _ = _watch(tmp_path, what="session")
    msg = ("openssl: OpenSSL 1.1.1a at C:\\Git\\mingw64\\bin\\openssl.exe is too old for the mesh: it can't make "
           "Ed25519 signatures (that needs OpenSSL 3.0 or newer). Install OpenSSL 3 (`winget install -e --id "
           "ShiningLight.OpenSSL.Light`), then set A4SX_OPENSSL to its openssl.exe (usually "
           "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe) and start again")
    _append(log, f"ipc-proxy: mesh: {msg}; mesh mode is off (local peers keep working)\n")
    tick()
    err = _shown(tick, capsys)
    assert "a4sx: this session is running WITHOUT the mesh" in err and f"  reason: {msg}\n" in err
    assert "  fix:" not in err and f"  full log: {log}\n" in err


def test_registry_mesh_off_lines_are_shown_too(tmp_path, capsys):
    log, _holder, tick, _ = _watch(tmp_path)
    _append(log, "ipc-proxy: mesh: cell_in_use: the cell is in use; mesh mode is off for this session (local peers "
                 "keep working)\n")
    tick()
    err = _shown(tick, capsys)
    assert "  reason: cell_in_use: the cell is in use\n" in err and "  fix:" not in err


def test_a_proxy_that_exits_without_a_mesh_off_line_points_at_its_log(tmp_path, capsys):
    log, holder, tick, _ = _watch(tmp_path)
    holder["proxy"].rc = 2
    tick()
    tick()
    assert _shown(tick, capsys) == f"a4sx: the ipc-proxy's full log: {log}\n"
    assert not tick.holder["notices"].sent   # only the log and the after-exit lines: the session has it already


def test_the_watch_matches_what_the_proxy_writes(tmp_path, monkeypatch, capsys):
    """The proxy's own mesh-off lines (start_mesh and MeshMode.say), written to the real stderr format."""
    log, _holder, tick, _ = _watch(tmp_path)
    e = ipc.MeshError("openssl", "openssl failed: boom")
    host = types.SimpleNamespace(conf={"mesh": {}}, agent="a", island="i", reg=None,
                                 event=lambda *a, **k: None)
    monkeypatch.setattr(ipc, "MeshMode", lambda h, mc: (_ for _ in ()).throw(e))
    with open(log, "a") as f:
        monkeypatch.setattr(sys, "stderr", f)
        ipc.ProxyHost.start_mesh(host) if hasattr(ipc, "ProxyHost") else _start_mesh(host)
        monkeypatch.undo()
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    tick()
    err = _shown(tick, capsys)
    assert "  reason: openssl: openssl failed: boom\n" in err
    assert "  fix: install OpenSSL 3, put its openssl first on PATH, then start it again\n" in err


def _start_mesh(host):
    cls = next(c for c in vars(ipc).values() if isinstance(c, type) and "start_mesh" in vars(c))
    cls.start_mesh(host)


def test_mesh_off_reason_cannot_carry_terminal_escapes(tmp_path, capsys):
    log, _holder, tick, _ = _watch(tmp_path)
    _append(log, "ipc-proxy: mesh: x: bad\x1b]0;owned\x07 \x1b[2Jthing; mesh mode is off (local peers keep working)\n")
    tick()
    err = _shown(tick, capsys)
    assert "\x1b" not in err and "\x07" not in err
    assert "  reason: x: bad�]0;owned� �[2Jthing\n" in err


# --- 0.22.2: a bootstrap that keeps failing is said, once, and the launcher shows it -------------------------------
sys.path.insert(0, str(ROOT / "tests"))
from _mesh_fake_registry import FakeRegistry  # noqa: E402
from test_ipc_proxy_mesh import FAST, StubHost  # noqa: E402
from test_ipc_proxy_mesh import ipc as pipc  # noqa: E402

PMESH = "msh_" + "a" * 32


@pytest.fixture
def freg():
    r = FakeRegistry()
    yield r
    r.close()


def _bootstrap_with(freg, tmp_path, monkeypatch, fails, then_ok=False):
    """Run MeshMode._bootstrap with `register` raising the MeshErrors in `fails` first, its stderr going to the
    proxy log the launcher watches. Without `then_ok` the attempt after them ends the session (as a stop would)."""
    host = StubHost("alice")
    m = pipc.MeshMode(host, {"mesh_id": PMESH, "tier": "reduced", "registry": freg.origin, "key": "a4sx_lib_" + "t" * 32,
                             "key_root": str(tmp_path / "keys"), "agent": "alice", "listen": None,
                             "allow_loopback": True, "timing": dict(FAST, backoff_start_s=0.01, backoff_max_s=0.02)})
    host.mesh = m
    real, calls = m.register, []

    def register():
        calls.append(1)
        if len(calls) <= len(fails):
            raise fails[len(calls) - 1]
        if not then_ok:
            m.stopped = True
            raise pipc.MeshError("registry_unreachable", "gone")
        return real()
    monkeypatch.setattr(m, "register", register)
    log, holder, tick, _ = _watch(tmp_path)
    saved = sys.stderr
    with open(log, "a") as f:
        sys.stderr = f
        try:
            m._bootstrap()
        finally:
            sys.stderr = saved
    if then_ok:
        m.stop()
    mesh_lines = [ln for ln in log.read_text().splitlines()[1:] if ln.startswith("ipc-proxy: mesh: ")]
    return m, host, calls, mesh_lines, tick


def test_a_registry_that_keeps_failing_is_said_once_and_shown_in_the_terminal(freg, tmp_path, monkeypatch, capsys):
    e = pipc.MeshError("registry_unreachable", "the registry did not answer (ConnectionRefusedError)")
    m, host, calls, lines, tick = _bootstrap_with(freg, tmp_path, monkeypatch, [e] * 5)
    assert len(calls) == 6 and len(host.ev("mesh_bootstrap_retry")) == 6
    assert lines == ["ipc-proxy: mesh: registry_unreachable: the registry did not answer (ConnectionRefusedError); "
                     "mesh mode is off until it registers (still trying; local peers keep working)"]
    tick()
    err = _shown(tick, capsys)
    assert err.startswith("a4sx: this cell is running WITHOUT the mesh for now: it can't register yet and keeps "
                          "trying (local peers keep working).\n")
    assert "  reason: registry_unreachable: the registry did not answer (ConnectionRefusedError)\n" in err
    assert "  fix:" not in err
    tick()
    assert _shown(tick, capsys) == ""


def test_openssl_failing_three_times_ends_mesh_mode_with_its_reason(freg, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    e = pipc.MeshError("openssl", "openssl failed: Error: unable to determine file size for oneshot operation")
    m, host, calls, lines, tick = _bootstrap_with(freg, tmp_path, monkeypatch, [e] * 10)
    assert len(calls) == pipc.MESH_OPENSSL_TRIES == 3 and m.stopped
    assert host.ev("mesh_stopped") == [{"code": "openssl", "source": "proxy"}] and m.publish_error["code"] == "openssl"
    reason = "openssl: openssl failed: Error: unable to determine file size for oneshot operation"
    assert lines == [f"ipc-proxy: mesh: {reason}; mesh mode is off until it registers (still trying; local peers "
                     "keep working)",
                     f"ipc-proxy: mesh: {reason}; mesh mode is off for this session (local peers keep working)"]
    tick()                                   # both lines arrive in one tick: the end is what counts, said after
    err = _shown(tick, capsys)
    assert "a4sx: this cell is running WITHOUT the mesh for now: it can't register yet and keeps trying" in err
    assert ("a4sx: this cell stopped trying and runs WITHOUT the mesh for this session: other cells can't reach "
            "it (local peers keep working).\n") in err
    assert err.count(f"  reason: {reason}\n") == 2
    tick()
    assert _shown(tick, capsys) == ""


def test_a_late_registration_is_said_and_shown_and_openssl_counts_only_in_a_row(freg, tmp_path, monkeypatch, capsys):
    o = pipc.MeshError("openssl", "openssl did not run (TimeoutExpired)")
    n = pipc.MeshError("registry_unreachable", "the registry did not answer")
    m, host, calls, lines, tick = _bootstrap_with(freg, tmp_path, monkeypatch, [o, o, n, o, o], then_ok=True)
    assert len(calls) == 6 and not host.ev("mesh_stopped") and host.ev("mesh_up")
    assert lines == ["ipc-proxy: mesh: openssl: openssl did not run (TimeoutExpired); mesh mode is off until it "
                     "registers (still trying; local peers keep working)",
                     "ipc-proxy: mesh: mesh mode is on: registered after all"]
    tick()
    err = _shown(tick, capsys)
    assert "WITHOUT the mesh for now" in err and err.endswith("a4sx: this cell is on the mesh now: it registered "
                                                              "after all.\n")


def test_an_up_line_without_a_retry_before_it_says_nothing(tmp_path, capsys):
    log, _holder, tick, _ = _watch(tmp_path)
    _append(log, "ipc-proxy: mesh: mesh mode is on: registered after all\n")
    tick()
    assert _shown(tick, capsys) == ""


def test_a_proxy_that_exits_while_retrying_is_not_said_twice(tmp_path, capsys):
    log, holder, tick, _ = _watch(tmp_path)
    _append(log, "ipc-proxy: mesh: x: y; mesh mode is off until it registers (still trying; local peers keep working)\n")
    tick()
    assert f"  full log: {log}\n" in _shown(tick, capsys)
    holder["proxy"].rc = 1
    tick()
    tick()
    assert _shown(tick, capsys) == ""


def test_the_supervisor_texts_are_the_proxys():
    assert amdx._MESH_RETRY_TAIL.lstrip("; ") in pipc.MESH_TEXT_RETRYING
    assert amdx._MESH_UP_RE.match("ipc-proxy: mesh: " + pipc.MESH_TEXT_UP_AFTER_RETRY)
    assert amdx._MESH_OFF_RE.match("ipc-proxy: mesh: x: y; " + pipc.MESH_TEXT_RETRYING)


# ---- the review: a reason that ends in a full stop gets the tail as a sentence of its own -----------
CHALLENGE_LINE = ("ipc-proxy: mesh: challenge_invalid: The session's registration challenge wasn't valid (malformed, "
                  "expired, already used, or not for this mesh and key). The proxy will fetch a new one. Mesh mode is "
                  "off until it registers (still trying; local peers keep working).")


def test_a_reason_with_a_full_stop_is_never_joined_with_a_semicolon_and_the_launcher_reads_it(freg, tmp_path,
                                                                                               monkeypatch, capsys):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    c = pipc.MeshError("challenge_invalid", pipc.MESH_TEXT_CHALLENGE_INVALID)
    c.status = 401
    k = pipc.MeshError("bad_pop_key", "The session's key wasn't accepted.")
    k.status = 400
    m, host, calls, lines, tick = _bootstrap_with(freg, tmp_path, monkeypatch, [c, k])
    assert m.stopped and lines == [
        CHALLENGE_LINE,
        "ipc-proxy: mesh: bad_pop_key: The session's key wasn't accepted. Mesh mode is off for this session (local "
        "peers keep working)."]
    assert not any(".;" in ln for ln in lines)
    tick()
    err = _shown(tick, capsys)
    assert "a4sx: this cell is running WITHOUT the mesh for now: it can't register yet and keeps trying" in err
    assert ("a4sx: this cell stopped trying and runs WITHOUT the mesh for this session: other cells can't reach "
            "it (local peers keep working).\n") in err
    assert f"  reason: challenge_invalid: {pipc.MESH_TEXT_CHALLENGE_INVALID}\n" in err
    assert "  reason: bad_pop_key: The session's key wasn't accepted.\n" in err


def test_the_sentence_tails_are_the_proxys():
    assert amdx._MESH_RETRY_TAIL_SENTENCE.lstrip(" ") in pipc.MESH_TEXT_RETRYING_SENTENCE
    assert amdx._MESH_OFF_RE.match("ipc-proxy: mesh: x: y. " + pipc.MESH_TEXT_RETRYING_SENTENCE)
    assert amdx._MESH_OFF_RE.match("ipc-proxy: mesh: x: y. " + pipc.MESH_TEXT_OFF_SESSION_SENTENCE)
    assert amdx._MESH_OFF_RE.match("ipc-proxy: mesh: x: y. " + pipc.MESH_TEXT_OFF_SESSION_SHORT_SENTENCE)
    for t in (pipc.MESH_TEXT_RETRYING_SENTENCE, pipc.MESH_TEXT_OFF_SESSION_SENTENCE,
              pipc.MESH_TEXT_OFF_SESSION_SHORT_SENTENCE):
        assert t[0].isupper() and t.endswith(".")


def test_a_truncated_proxy_log_is_read_from_the_top_again(tmp_path, capsys):
    """The watch keeps its offset in proxy.stderr.log; when the log SHRANK (truncated) it used to read nothing until
    the file grew past the old offset, so the session's mesh notices went silent. Now it starts again at 0."""
    log, _holder, tick, _ = _watch(tmp_path)
    _append(log, "ipc-proxy: listening\n" * 50 + "ipc-proxy: mesh: half a li")
    tick()
    assert _shown(tick, capsys) == ""
    with open(log, "w"):                                         # truncated (a log rotation, a fresh proxy)
        pass
    _append(log, "ipc-proxy: mesh: cell_in_use: the cell is in use; mesh mode is off for this session (local peers "
                 "keep working)\n")
    tick()
    err = _shown(tick, capsys)
    assert "a4sx: this cell is running WITHOUT the mesh" in err
    assert "  reason: cell_in_use: the cell is in use\n" in err   # no leftover of the half line before the cut


def test_a_replaced_proxy_log_is_read_from_the_top_even_when_larger(tmp_path, capsys):
    """Review L7: a NEW file in its place (another inode), already larger than the old offset, is read from 0 too;
    the watch knows the file by (st_dev, st_ino), not by its size only."""
    log, _holder, tick, _ = _watch(tmp_path)
    _append(log, "ipc-proxy: listening\n" * 20)
    tick()
    assert _shown(tick, capsys) == ""
    new = tmp_path / "state" / "proxy.stderr.log.new"
    new.write_text("ipc-proxy: mesh: cell_in_use: the cell is in use; mesh mode is off for this session (local peers "
                   "keep working)\n" + "ipc-proxy: listening\n" * 200)
    os.replace(new, log)
    tick()
    err = _shown(tick, capsys)
    assert "  reason: cell_in_use: the cell is in use\n" in err


def test_the_three_log_watchers_follow_the_file_identity():
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    assert src.count("_log_follow_check(st, f.fileno())") == 3 and src.count("**_log_follow_start(") == 3
