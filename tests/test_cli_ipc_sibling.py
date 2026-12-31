"""The ipc-proxy sibling ships next to the CLI: served at /cli/ipc_proxy.py, pinned by IPC_PROXY_SHA,
fetched lazily (old clients updated only amdx.py), refreshed by `update`, refused on a sha mismatch."""
from __future__ import annotations

import asyncio
import hashlib
from tests._builders import load_python_module
import pathlib
import os
import subprocess
import sys
import threading

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"
SIB_FILE = REPO / "cli" / "ipc_proxy.py"

amdx = load_python_module(CLI_FILE, "amdx_cli_ipc_sibling", cache=False)

SIB = b"#!/usr/bin/env python3\nprint('ipc proxy v2')\n"
SIB_SHA = hashlib.sha256(SIB).hexdigest()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def install(tmp_path, monkeypatch):
    """A fake install dir: <tmp>/a4sx.py is the CLI (module __file__ points there)."""
    d = tmp_path / "cli"
    d.mkdir()
    cli = d / "a4sx.py"
    cli.write_bytes(b"# old cli\n__version__ = \"0.0.1\"\n")
    monkeypatch.setattr(amdx, "__file__", str(cli))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "collector.test"})
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    return d


def _cache_path(tmp_path, sha=SIB_SHA):
    return tmp_path / "cache" / amdx.CLI_NAME / f"ipc_proxy-{sha}.py"


def _no_tmp_left(*dirs):
    for d in dirs:
        if d.is_dir():
            assert not [n for n in os.listdir(d) if n.endswith(".tmp")], os.listdir(d)


def _sign_release(monkeypatch, cli_body: bytes, sib_sha: str = SIB_SHA) -> tuple[bytes, bytes]:
    import base64
    import time
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()

    def _b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    def _ib64u(i: int) -> str:
        return _b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))

    kid = "a4sx-cli-release-unit"
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {
        kid: {"kty": "RSA", "alg": "RS256", "n": _ib64u(pub.n), "e": _ib64u(pub.e), "test": False}
    })
    m = amdx.release_manifest_canonical({
        "version": "9.9.9",
        "files": {"amdx.py": _sha(cli_body), "ipc_proxy.py": sib_sha},
        "ipc_proxy_sha": sib_sha,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "key_id": kid,
        "alg": "RS256",
    })
    sig = (_b64u(key.sign(amdx.release_signing_input(m), padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()
    return m, sig


def _server(monkeypatch, files: dict):
    calls = []
    served = dict(files)
    cli_path = f"/cli/{amdx.CLI_NAME}.py"
    if cli_path in served and "/cli/release.json" not in served:
        pm = amdx.re.search(amdx.IPC_PROXY_PIN_RX.encode(), served[cli_path], amdx.re.M)
        if pm:
            m, sig = _sign_release(monkeypatch, served[cli_path], pm.group(1).decode())
            served["/cli/release.json"] = m
            served["/cli/release.json.sig"] = sig

    def fake_http(method, host, path, raw=False, **kw):
        calls.append(path)
        if path in served:
            return 200, served[path]
        return 404, b'{"error":"not_found"}'
    monkeypatch.setattr(amdx, "_http", fake_http)
    return calls


# ---- the pin matches the tree ---------------------------------------------------------------------

def test_pin_matches_the_sibling_in_this_tree():
    want = _sha(SIB_FILE.read_bytes()) if SIB_FILE.is_file() else ""
    assert amdx.IPC_PROXY_SHA == want, "run: python3 tools/stamp_ipc_proxy_sha.py (and bump __version__)"


def test_stamp_tool_check_mode_agrees():
    r = subprocess.run([sys.executable, str(REPO / "tools" / "stamp_ipc_proxy_sha.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("ends", ["LF", "CRLF", "mixed"])
def test_the_stamp_tool_changes_the_pin_and_nothing_else(tmp_path, capsys, ends):
    """Also no line end, whatever the file has: it used to write all of amdx.py with one kind."""
    tool = load_python_module(REPO / "tools" / "stamp_ipc_proxy_sha.py", "stamp_tool_lf", cache=False)
    (tmp_path / "cli").mkdir()
    (tmp_path / "cli" / "ipc_proxy.py").write_bytes(b"x = 1\n")
    before = (REPO / "cli" / "amdx.py").read_bytes().replace(b"\r\n", b"\n")
    if ends == "CRLF":
        before = before.replace(b"\n", b"\r\n")
    elif ends == "mixed":   # the pin's own line LF, the ones after it CRLF
        head, line, rest = before.partition(b'IPC_PROXY_SHA = "' + amdx.IPC_PROXY_SHA.encode() + b'"\n')
        before = head + line + rest.replace(b"\n", b"\r\n")
    (tmp_path / "cli" / "amdx.py").write_bytes(before)
    assert tool.main(["--repo", str(tmp_path)]) == 0
    want = _sha(b"x = 1\n")
    assert (tmp_path / "cli" / "amdx.py").read_bytes() == before.replace(amdx.IPC_PROXY_SHA.encode(), want.encode())
    assert want in capsys.readouterr().out and tool.main(["--repo", str(tmp_path), "--check"]) == 0


# ---- server ------------------------------------------------------------------------------------------


# ---- lazy fetch ----------------------------------------------------------------------------------

def test_lazy_fetch_writes_the_sibling_when_the_sha_matches(install, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    p = amdx._ensure_ipc_proxy()
    assert pathlib.Path(p) == install / "ipc_proxy.py"
    assert (install / "ipc_proxy.py").read_bytes() == SIB
    assert not (install / "ipc_proxy.py.tmp").exists()


def test_a_current_sibling_is_not_fetched_again(install, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    (install / "ipc_proxy.py").write_bytes(SIB)
    calls = _server(monkeypatch, {})
    assert amdx._ensure_ipc_proxy() == str(install / "ipc_proxy.py")
    assert calls == []


def test_a_bad_sha_is_refused_and_nothing_is_written(install, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB + b"# tampered\n"})
    with pytest.raises(SystemExit) as e:
        amdx._ensure_ipc_proxy()
    assert "update" in str(e.value)
    assert not (install / "ipc_proxy.py").exists()


def test_a_stale_local_sibling_is_replaced(install, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    (install / "ipc_proxy.py").write_bytes(b"old\n")
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    amdx._ensure_ipc_proxy()
    assert (install / "ipc_proxy.py").read_bytes() == SIB


def test_a_build_without_a_sibling_refuses(install, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", "")
    calls = _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    with pytest.raises(SystemExit) as e:
        amdx._ensure_ipc_proxy()
    assert "update" in str(e.value)
    assert calls == []


# ---- update ----------------------------------------------------------------------------------------

def _new_cli(pin: str) -> bytes:
    return f'__version__ = "9.9.9"\nIPC_PROXY_SHA = "{pin}"\n'.encode()


def test_update_replaces_both_files(install, monkeypatch, capsys):
    new = _new_cli(SIB_SHA)
    _server(monkeypatch, {f"/cli/{amdx.CLI_NAME}.py": new, "/cli/ipc_proxy.py": SIB})
    assert amdx.cmd_update(None) == 0
    assert (install / "a4sx.py").read_bytes() == new
    assert (install / "ipc_proxy.py").read_bytes() == SIB


def test_update_without_a_served_sibling_still_updates_the_cli(install, monkeypatch, capsys):
    """Old server / sibling not shipped yet: the CLI updates, the sibling is fetched lazily later."""
    new = _new_cli(SIB_SHA)
    _server(monkeypatch, {f"/cli/{amdx.CLI_NAME}.py": new})
    assert amdx.cmd_update(None) == 0
    assert (install / "a4sx.py").read_bytes() == new
    assert not (install / "ipc_proxy.py").exists()
    err = capsys.readouterr().err
    assert "fetched on first use" in err and "--ipc-proxy" not in err


def test_update_never_writes_a_sibling_that_does_not_match_the_new_pin(install, monkeypatch, capsys):
    new = _new_cli(SIB_SHA)
    _server(monkeypatch, {f"/cli/{amdx.CLI_NAME}.py": new, "/cli/ipc_proxy.py": b"other\n"})
    assert amdx.cmd_update(None) == 0
    assert not (install / "ipc_proxy.py").exists()


def test_update_to_a_build_without_a_sibling_leaves_it_alone(install, monkeypatch):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)  # v1 signed manifest requires a 64-hex ipc_proxy_sha
    (install / "ipc_proxy.py").write_bytes(b"kept\n")
    calls = _server(monkeypatch, {f"/cli/{amdx.CLI_NAME}.py": _new_cli("")})
    assert amdx.cmd_update(None) == 0
    assert (install / "ipc_proxy.py").read_bytes() == b"kept\n"
    assert "/cli/ipc_proxy.py" not in calls


def test_old_client_path_cli_updated_alone_then_lazy_fetch(install, monkeypatch):
    """An old CLI's `update` replaced amdx.py only (no sibling logic). The new CLI then finds no
    sibling and fetches the one matching its own pin on first use."""
    (install / "a4sx.py").write_bytes(_new_cli(SIB_SHA))      # what the old update left behind
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)        # the running (new) CLI's pin
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    assert pathlib.Path(amdx._ensure_ipc_proxy()).read_bytes() == SIB


# ---- review round: races, fallbacks, symlinks, failures --------------------------------------------

def test_pin_regex_is_shared_with_the_stamp_tool():
    tool = load_python_module(REPO / "tools" / "stamp_ipc_proxy_sha.py", "stamp_tool", cache=False)
    assert tool.RX.pattern == amdx.IPC_PROXY_PIN_RX
    line = f'IPC_PROXY_SHA = "{SIB_SHA}"'
    assert tool.RX.search(line).group(1) == SIB_SHA
    assert amdx.re.search(amdx.IPC_PROXY_PIN_RX.encode(), line.encode(), amdx.re.M).group(1).decode() == SIB_SHA
    assert tool.RX.search(CLI_FILE.read_text("utf-8")), "the CLI's own pin line must match its regex"


def test_concurrent_ensure_calls_all_get_the_verified_file(install, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    out, errs = [], []

    def run():
        try:
            out.append(amdx._ensure_ipc_proxy())
        except BaseException as e:      # SystemExit included
            errs.append(e)
    ts = [threading.Thread(daemon=True, target=run) for _ in range(12)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert not errs and len(out) == 12
    assert set(out) == {str(install / "ipc_proxy.py")}
    assert (install / "ipc_proxy.py").read_bytes() == SIB
    _no_tmp_left(install)


def test_unwritable_install_dir_falls_back_to_the_user_cache(install, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    real = amdx._atomic_write

    def guarded(target, body, mode):
        if os.path.dirname(target) == str(install):
            raise PermissionError(13, "Permission denied")   # root ignores chmod, so simulate a read-only dir
        return real(target, body, mode)
    monkeypatch.setattr(amdx, "_atomic_write", guarded)
    p = amdx._ensure_ipc_proxy()
    assert pathlib.Path(p) == _cache_path(tmp_path)
    assert _cache_path(tmp_path).read_bytes() == SIB
    assert not (install / "ipc_proxy.py").exists()
    # a second call finds the cached copy without fetching
    calls = _server(monkeypatch, {})
    assert amdx._ensure_ipc_proxy() == p and calls == []


def test_a_tampered_cache_copy_is_not_used(install, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    c = _cache_path(tmp_path)
    c.parent.mkdir(parents=True)
    c.write_bytes(b"evil\n")
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    assert amdx._ensure_ipc_proxy() == str(install / "ipc_proxy.py")


def test_nowhere_writable_refuses(install, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})

    def nope(*a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(amdx, "_atomic_write", nope)
    with pytest.raises(SystemExit) as e:
        amdx._ensure_ipc_proxy()
    assert "could not write" in str(e.value)


def test_symlinked_install_puts_the_sibling_next_to_the_real_file(tmp_path, monkeypatch):
    real_dir, link_dir = tmp_path / "real", tmp_path / "bin"
    real_dir.mkdir(); link_dir.mkdir()
    (real_dir / "a4sx.py").write_bytes(b"cli\n")
    (link_dir / "amdx.py").symlink_to(real_dir / "a4sx.py")
    monkeypatch.setattr(amdx, "__file__", str(link_dir / "amdx.py"))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "collector.test"})
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB, f"/cli/{amdx.CLI_NAME}.py": _new_cli(SIB_SHA)})
    assert amdx._ensure_ipc_proxy() == str(real_dir / "ipc_proxy.py")
    assert not (link_dir / "ipc_proxy.py").exists()
    assert amdx.cmd_update(None) == 0
    assert (link_dir / "amdx.py").is_symlink()                # update writes through the link
    assert (real_dir / "a4sx.py").read_bytes() == _new_cli(SIB_SHA)


def test_a_failed_cli_write_in_update_leaves_everything_as_it_was(install, monkeypatch):
    (install / "ipc_proxy.py").write_bytes(b"kept\n")
    before = (install / "a4sx.py").read_bytes()
    calls = _server(monkeypatch, {f"/cli/{amdx.CLI_NAME}.py": _new_cli(SIB_SHA), "/cli/ipc_proxy.py": SIB})
    real = amdx._atomic_write

    def fail_cli(target, body, mode):
        if target.endswith("a4sx.py"):
            raise OSError(28, "No space left on device")
        return real(target, body, mode)
    monkeypatch.setattr(amdx, "_atomic_write", fail_cli)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(None)
    assert "cannot write" in str(e.value)
    assert (install / "a4sx.py").read_bytes() == before
    assert (install / "ipc_proxy.py").read_bytes() == b"kept\n"      # the CLI is written first
    assert "/cli/ipc_proxy.py" not in calls
    _no_tmp_left(install)


def test_atomic_write_cleans_up_its_temp_file_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "x.py"

    def boom(src, dst):
        raise OSError(5, "I/O error")
    monkeypatch.setattr(amdx.os, "replace", boom)
    with pytest.raises(OSError):
        amdx._atomic_write(str(target), b"data", 0o644)
    assert os.listdir(tmp_path) == []


def _checkout(tmp_path, git="dir", tools=True):
    if git == "dir":
        (tmp_path / ".git").mkdir()
    else:
        (tmp_path / ".git").write_text("gitdir: /elsewhere/.git/worktrees/x\n")
    if tools:
        (tmp_path / "tools").mkdir()
        (tmp_path / "tools" / "stamp_ipc_proxy_sha.py").write_text("# stamp\n")


@pytest.mark.parametrize("git", ["dir", "file"])   # a clone has a .git dir, a worktree a .git file
def test_in_a_source_checkout_a_stale_pin_refuses_and_fetches_nothing(install, tmp_path, monkeypatch, capsys, git):
    """#2512 / #2526 review S3: an edited cli/ipc_proxy.py and a pin not yet stamped: no download at all (it used to
    put the released file over the developer's edit), the edit stays, and the message says to stamp."""
    _checkout(tmp_path, git)
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    (install / "ipc_proxy.py").write_bytes(b"my unstamped edit\n")
    calls = _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    with pytest.raises(SystemExit, match="Run `python3 tools/stamp_ipc_proxy_sha.py`, then try again. Nothing was fetched."):
        amdx._ensure_ipc_proxy()
    assert calls == [] and (install / "ipc_proxy.py").read_bytes() == b"my unstamped edit\n"
    assert not _cache_path(tmp_path).exists()


def test_a_stamped_checkout_runs_its_own_sibling(install, tmp_path, monkeypatch):
    _checkout(tmp_path)
    (install / "ipc_proxy.py").write_bytes(SIB)
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    calls = _server(monkeypatch, {})
    assert amdx._ensure_ipc_proxy() == str(install / "ipc_proxy.py") and calls == []


def test_a_git_home_with_an_installed_cli_is_no_checkout(install, tmp_path, monkeypatch):
    """#2526 review S1: .git alone (a home dir kept in git, the CLI in ~/a4sx) isn't a checkout: it updates as before."""
    _checkout(tmp_path, tools=False)
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    (install / "ipc_proxy.py").write_bytes(b"old\n")
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    amdx._ensure_ipc_proxy()
    assert (install / "ipc_proxy.py").read_bytes() == SIB


def test_update_refuses_in_a_source_checkout(install, tmp_path, monkeypatch):
    """#2526 review S2: `update` would put the released amdx.py over the checkout's: refused before any download."""
    _checkout(tmp_path, "file")
    calls = _server(monkeypatch, {"/cli/amdx.py": b"x"})
    before = (install / "a4sx.py").read_bytes()
    with pytest.raises(SystemExit, match="runs from a source checkout .*Update it with git instead. Nothing was changed."):
        amdx.cmd_update(None)
    assert calls == [] and (install / "a4sx.py").read_bytes() == before


def test_the_cli_subprocess_helper_never_reaches_the_live_site(tmp_path, monkeypatch):
    """#2512: the tests' CLI subprocess gets an address nothing listens on, unless a test names its own."""
    from tests.test_cli_mesh_registry import _run
    import tests.test_cli_mesh_registry as reg
    seen = []
    monkeypatch.setattr(reg.subprocess, "run", lambda cmd, env, **kw: seen.append(env))
    _run(tmp_path, "version")
    _run(tmp_path, "version", A4SX_BASE="http://127.0.0.1:1")
    assert [e["A4SX_BASE"] for e in seen] == ["http://127.0.0.1:9", "http://127.0.0.1:1"]


def test_the_checkout_this_suite_runs_in_is_one():
    """The real tree: so a stale pin here refuses (S3) instead of fetching."""
    assert amdx._cli_in_source_checkout() is ((REPO / ".git").exists() and (REPO / "tools" / "stamp_ipc_proxy_sha.py").is_file())


def test_a_checkout_never_runs_a_released_copy_from_the_cache(install, tmp_path, monkeypatch):
    """#2526 review 2: an unstamped edit, and the released file of that pin already in the user cache (an installed
    CLI put it there): the checkout still refuses, and never runs the cached copy instead of the edit."""
    _checkout(tmp_path)
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    (install / "ipc_proxy.py").write_bytes(b"my unstamped edit\n")
    cached = _cache_path(tmp_path)
    cached.parent.mkdir(parents=True, mode=0o700)
    cached.write_bytes(SIB)
    calls = _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    with pytest.raises(SystemExit, match="Nothing was fetched."):
        amdx._ensure_ipc_proxy()
    assert calls == []


# ---- several a4sx starting at the same moment on Windows ---------------------------------------------
# There a file can't be replaced while somebody reads it, and one that is being written with pf_create_private can't be
# opened: both come as PermissionError and are over in milliseconds.

ON_WINDOWS = pytest.mark.skipif(sys.platform != "win32", reason="real Windows file sharing")


def _held(f, seconds=0.3):
    """Close `f` (a file or an fd) in a moment, as the other process would."""
    t = threading.Timer(seconds, f.close if hasattr(f, "close") else lambda: os.close(f))
    t.start()
    return t


def _private_copy_env(monkeypatch, tmp_path, install):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    (install / "ipc_proxy.py").write_bytes(SIB)
    (tmp_path / "state").mkdir()
    return pathlib.Path(amdx._ipc_secure_dir(str(tmp_path / "state" / "a4sx" / "bin"), str(tmp_path / "state")))


def test_a_file_in_use_for_a_moment_is_tried_again_on_windows_only(monkeypatch):
    calls = []

    def busy_twice():
        calls.append(1)
        if len(calls) < 3:
            raise PermissionError(13, "Permission denied")
        return "read"
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._pf_win_wait_read(busy_twice) == "read" and len(calls) == 3
    calls.clear()
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    with pytest.raises(PermissionError):
        amdx._pf_win_wait_read(busy_twice)
    assert len(calls) == 1


@ON_WINDOWS
def test_the_sibling_is_replaced_although_another_a4sx_reads_the_old_one(install, monkeypatch):
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", SIB_SHA)
    _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    (install / "ipc_proxy.py").write_bytes(b"# an older one\n")
    t = _held(open(install / "ipc_proxy.py", "rb"))
    assert amdx._ensure_ipc_proxy() == str(install / "ipc_proxy.py")
    t.join()
    assert (install / "ipc_proxy.py").read_bytes() == SIB
    _no_tmp_left(install)


@ON_WINDOWS
def test_the_private_copy_is_made_although_another_a4sx_is_writing_its_own(install, monkeypatch, tmp_path):
    d = _private_copy_env(monkeypatch, tmp_path, install)
    fd = amdx.pf_create_private(str(d / ".ipc_proxy.0.tmp"))
    t = _held(fd)
    p = amdx._ipc_proxy_path()
    t.join()
    assert pathlib.Path(p).parent == d and pathlib.Path(p).read_bytes() == SIB


@ON_WINDOWS
def test_the_private_copy_is_replaced_although_another_a4sx_reads_the_old_one(install, monkeypatch, tmp_path):
    d = _private_copy_env(monkeypatch, tmp_path, install)
    dest = d / f"ipc_proxy-{SIB_SHA[:16]}.py"
    dest.write_bytes(b"# damaged\n")
    t = _held(open(dest, "rb"))
    assert amdx._ipc_proxy_path() == str(dest) and dest.read_bytes() == SIB
    t.join()


@ON_WINDOWS
def test_the_check_of_the_folders_waits_for_a_file_that_is_being_written(install, monkeypatch, tmp_path):
    d = _private_copy_env(monkeypatch, tmp_path, install)
    t = _held(amdx.pf_create_private(str(d / ".ipc_proxy.0.tmp")))
    assert amdx._a4sx_tree_problems(str(d)) == []
    t.join()


@ON_WINDOWS
def test_the_shared_file_is_read_although_another_a4sx_is_putting_it_there(install, monkeypatch, tmp_path):
    d = _private_copy_env(monkeypatch, tmp_path, install)
    src = install / "ipc_proxy.py"
    src.unlink()
    fd = amdx.pf_create_private(str(src))
    os.write(fd, SIB)
    monkeypatch.setattr(amdx, "_ensure_ipc_proxy", lambda *a: str(src))   # checked just before the other one came
    t = _held(fd)
    p = amdx._ipc_proxy_path()
    t.join()
    assert pathlib.Path(p).parent == d and pathlib.Path(p).read_bytes() == SIB


@ON_WINDOWS
def test_the_check_of_the_folders_does_not_wait_for_somebody_elses_file(install, monkeypatch, tmp_path):
    d = _private_copy_env(monkeypatch, tmp_path, install)
    (d / "x.py").write_bytes(b"x")
    foreign = ("it belongs to somebody else", ("S-1-5-21-1", []), True, False)
    monkeypatch.setattr(amdx, "_a4sx_entry_problem", lambda p, st, is_dir: None if is_dir else foreign)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: pytest.fail("waited"))
    assert [p for p, *_ in amdx._a4sx_tree_problems(str(d))] == [str(d / "x.py")]


@ON_WINDOWS
def test_a_file_that_stays_closed_is_still_refused(install, monkeypatch, tmp_path):
    d = _private_copy_env(monkeypatch, tmp_path, install)
    fd = amdx.pf_create_private(str(d / "x.py"))
    monkeypatch.setattr(amdx, "_a4sx_fix_offer", lambda *a: None)
    try:
        with pytest.raises(amdx.A4sxStateError):
            amdx._ipc_proxy_path()
        assert [(p, w) for p, w, *_ in amdx._a4sx_tree_problems(str(d))] == [(str(d / "x.py"), "you can't open it")]
    finally:
        os.close(fd)
