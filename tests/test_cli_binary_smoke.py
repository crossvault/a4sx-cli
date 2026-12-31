"""The binary route against a REAL built a4sx (CLI 0.59.191): set A4SX_TEST_BINARY to a packed onedir build made by
tools/build_binary.py (dist/a4sx-<os>-<arch>.tar.gz; macOS or Linux), else every test is skipped. The suite never
builds one. Each test installs it the way install.sh does: <app>/<build>/, <app>/current -> <build>, bin/a4sx ->
<app>/current/a4sx.

Each run has a throwaway HOME / XDG / CLAUDE_CONFIG_DIR and a PATH without `claude`, and A4SX_BASE points at a closed
loopback port or at a server this file starts on 127.0.0.1: nothing reaches a real server or the real Claude config.
Every process a test starts is ended by its exact PID in the test's own teardown, even when the test fails. The mesh
smoke is the conformance suite itself: `A4SX_IPC_PROXY_PY=<app>/current/a4sx pytest tests/conformance` runs every py
scenario (the attach proxy C18/C19 included) on the binary's `__ipc-proxy` (tests/conformance/_impl.py)."""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import pathlib
import re
import subprocess
import tarfile
import threading
import time

import pytest

from tests._builders import load_python_module
from tests._netguard import guarded_env

ROOT = pathlib.Path(__file__).resolve().parents[1]
TGZ = os.environ.get("A4SX_TEST_BINARY") or ""
pytestmark = pytest.mark.skipif(not (TGZ.endswith(".tar.gz") and os.path.isfile(TGZ)),
                                reason="A4SX_TEST_BINARY names no packed a4sx build (a4sx-<os>-<arch>.tar.gz)")
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_binary_smoke", cache=False)


@pytest.fixture
def env(tmp_path):
    e = {k: v for k, v in os.environ.items()
         if not k.startswith(("A4SX", "AGENT_MDX", "XDG_", "CLAUDE")) and k not in ("IS_SANDBOX",)}
    h = tmp_path / "home"
    (h / "tmp").mkdir(parents=True)
    e.update(HOME=str(h), TMPDIR=str(h / "tmp"), XDG_CONFIG_HOME=str(h / ".config"),
             XDG_STATE_HOME=str(h / ".local/state"), XDG_CACHE_HOME=str(h / ".cache"),
             XDG_DATA_HOME=str(h / ".local/share"), CLAUDE_CONFIG_DIR=str(h / ".claude"), PATH="/nonexistent",
             A4SX_BASE="127.0.0.1:9")
    return e


@pytest.fixture
def app(env):
    """The packed build installed as install.sh installs it; returns <app>."""
    a = pathlib.Path(env["XDG_DATA_HOME"]) / "a4sx" / "app"
    a.mkdir(parents=True)
    with tarfile.open(TGZ) as t:
        build = next(m.name[len("_a4sx-"):] for m in t.getmembers() if re.fullmatch(r"_a4sx-[^/]+", m.name))
        t.extractall(a / build, filter="data")
    (a / "current").symlink_to(build)
    b = pathlib.Path(env["HOME"]) / "bin"
    b.mkdir()
    (b / "a4sx").symlink_to(a / "current" / "a4sx")
    return a


@pytest.fixture
def exe(app, env):
    return pathlib.Path(env["HOME"]) / "bin" / "a4sx"


@pytest.fixture
def procs():
    """Processes a test starts: each ended by its exact PID at teardown (SIGTERM, then SIGKILL), even on a failure."""
    started: list = []
    yield started
    for p in started:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=10)


def run(argv, env, **kw):
    return subprocess.run([str(a) for a in argv], env=env, capture_output=True, text=True, timeout=120, **kw)


def test_the_packed_build_has_its_notice_and_one_contents_folder():
    with tarfile.open(TGZ) as t:
        tops = sorted({m.name.split("/")[0] for m in t.getmembers()})
        assert all(m.uid == 0 and m.gid == 0 and not m.uname and not m.gname for m in t.getmembers())
        assert len({m.mtime for m in t.getmembers()}) == 1
        notice = t.extractfile("NOTICE").read().decode()
    assert len(tops) == 3 and tops[0] == "NOTICE" and re.fullmatch(r"_a4sx-[0-9.]+-[0-9a-f]{8}", tops[1]) \
        and tops[2] == "a4sx"
    assert "PSF" in notice and "PyInstaller" in notice and "OpenSSL" in notice


def test_version_and_help(exe, env):
    r = run([exe, "--version"], env)
    assert amdx.__version__ in r.stdout + r.stderr
    r = run([exe, "--help"], env)
    assert r.returncode == 0 and r.stdout.startswith("usage: a4sx ")
    assert "__ipc-proxy" not in r.stdout and "__py-c" not in r.stdout


def test_the_proxy_inside_answers_its_capabilities(exe, env):
    r = run([exe, "__ipc-proxy", "mesh-capabilities"], env)
    caps = json.loads(r.stdout)
    assert r.returncode == 0 and caps.get(amdx.CELL_ATTACH_CAP) is True and caps.get("mesh")


def test_a_hook_by_name(exe, env, tmp_path):
    d = tmp_path / "sender"
    d.mkdir()
    r = run([exe, "__py-c", "ipc-info-hook", d], env, input="{}")
    assert (r.returncode, r.stdout) == (0, "")


def test_the_plugin_hooks_are_silent_outside_claude(exe, env):
    for which in ("session-start", "session-end"):
        r = run([exe, "cc-plugin", "hook", which], env, input=json.dumps({"session_id": "s1", "source": "startup"}))
        assert (r.returncode, r.stdout, r.stderr) == (0, "", "")


def test_the_plugin_mcp_lists_its_tools(exe, env):
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
             {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
             {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "status", "arguments": {}}}]
    r = run([exe, "cc-plugin", "mcp"], env, input="".join(json.dumps(x) + "\n" for x in lines))
    out = [json.loads(x) for x in r.stdout.splitlines()]
    assert r.returncode == 0
    assert sorted(t["name"] for t in out[1]["result"]["tools"]) == ["list_peers", "read_message", "send_message",
                                                                      "status"]
    assert out[2]["result"]["content"][0]["text"]   # unbound: says so, never fails


def test_the_plugin_watch_ends_cleanly_when_unbound(exe, env, procs):
    """Unbound, the monitor waits (this test runs under some claude process, which it takes as its host); a SIGTERM to
    its exact PID ends it at once, and nothing of it stays (onedir: one process, no unpack folder). The `procs`
    teardown ends it by that PID even when an assertion here fails."""
    p = subprocess.Popen([str(exe), "cc-plugin", "watch"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         stdin=subprocess.DEVNULL)
    procs.append(p)
    time.sleep(3)
    alive = p.poll() is None
    p.terminate()
    out, err = p.communicate(timeout=30)
    assert "Traceback" not in err.decode() and (alive or p.returncode == 0)
    assert not os.listdir(env["TMPDIR"])


def test_plugin_install_bakes_the_stable_path(exe, env, app):
    r = run([exe, "plugin", "install", "claude-code"], env)
    assert "Traceback" not in r.stderr, r.stderr
    found = list(pathlib.Path(env["XDG_STATE_HOME"]).rglob("hooks.json"))
    assert found, r.stdout + r.stderr
    hooks = found[0].read_text()
    assert f'\\"{app / "current" / "a4sx"}\\" cc-plugin hook session-start' in hooks and " -I " not in hooks
    assert not pathlib.Path(env["CLAUDE_CONFIG_DIR"], "plugins").exists()   # no `claude` here: never registered


class _Srv(http.server.BaseHTTPRequestHandler):
    files: dict = {}

    def do_GET(self):   # noqa: N802
        body = self.files.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.send_header("x-a4sx-sha256", hashlib.sha256(body).hexdigest())
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Srv)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


NEWV = "99.0.0"   # newer than any build under test: an older one is refused as a downgrade before its signature is read
NEWB = f"{NEWV}-0123abcd"


def _new_tgz() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data, mode, kind in (("a4sx", b"#!/bin/sh\necho a4sx-new\n", 0o755, tarfile.REGTYPE),
                                       ("NOTICE", b"n\n", 0o644, tarfile.REGTYPE),
                                       (f"_a4sx-{NEWB}", b"", 0o755, tarfile.DIRTYPE),
                                       (f"_a4sx-{NEWB}/x", b"x", 0o644, tarfile.REGTYPE)):
            i = tarfile.TarInfo(name)
            i.type, i.mode, i.size = kind, mode, len(data)
            t.addfile(i, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
    return buf.getvalue()


def _serve(v, new, signed_by=None):
    """A release (NEWV) with a binaries file bound to its manifest; signed by `signed_by` (a TEST key this binary
    doesn't pin) or not at all. The real release keys never sign anything here, so the binary must refuse both: the
    success path (a pinned key) is tests/test_cli_binary_frozen.py's."""
    rel = amdx.release_manifest_canonical({
        "version": v, "files": {"amdx.py": "1" * 64, "ipc_proxy.py": "2" * 64}, "ipc_proxy_sha": "2" * 64,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "key_id": "unpinned-test-key", "alg": "RS256"})
    k = amdx._bin_key()
    url = f"/cli/{v}/{amdx.bin_name(k)}"
    bins = amdx.release_manifest_canonical({
        "alg": "RS256", "key_id": "unpinned-test-key", "version": v,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "release_manifest_sha256": hashlib.sha256(rel).hexdigest(),
        "binaries": {k: {"sha256": hashlib.sha256(new).hexdigest(), "size": len(new), "url_path": url}}})
    _Srv.files = {"/cli/version": json.dumps({"cli": v}).encode(), f"/cli/{v}/release.json": rel,
                  f"/cli/{v}/binaries.json": bins, url: new}
    if signed_by is not None:
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        for path, prefix, raw in ((f"/cli/{v}/release.json.sig", amdx.RELEASE_SIG_DOMAIN, rel),
                                  (f"/cli/{v}/binaries.json.sig", amdx.BINARIES_SIG_DOMAIN, bins)):
            sig = signed_by.sign(prefix + raw, padding.PKCS1v15(), hashes.SHA256())
            _Srv.files[path] = base64.urlsafe_b64encode(sig).rstrip(b"=") + b"\n"


@pytest.mark.parametrize("signed,why", [
    (False, "no signed release manifest was served for it"),
    (True, "its release manifest is signed with the key unpinned-test-key, which this a4sx doesn't know")])
def test_update_never_installs_an_unverified_binary(exe, env, app, server, signed, why):
    """Never an unverified binary. The binary itself refuses an unsigned release and one signed with
    a key it doesn't pin, says why, and the install (<app>/current and its builds) stays exactly as it was."""
    key = None
    if signed:
        pytest.importorskip("cryptography")
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _serve(NEWV, _new_tgz(), key)
    old = os.readlink(app / "current")
    r = run([exe, "update"], dict(env, A4SX_BASE=f"127.0.0.1:{server.server_address[1]}"))
    assert r.returncode != 0
    assert r.stderr.strip() == (f"a4sx: update refused ({why}). Nothing was changed: a4sx {amdx.__version__} stays "
                                "installed.")
    assert os.readlink(app / "current") == old and sorted(os.listdir(app)) == sorted([old, "current"])


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="LD_LIBRARY_PATH: Linux only")
@pytest.mark.parametrize("own", [None, "/opt/mine/lib"])
def test_the_agent_gets_no_bundled_libraries_and_can_start_a4sx(exe, env, own):
    """The agent `launch` starts sees the person's own LD_LIBRARY_PATH (or none), the system's openssl runs in it, and
    an a4sx started from there still finds its own libraries."""
    h = pathlib.Path(env["HOME"])
    out, bin_ = h / "seen", h / "agentbin"
    bin_.mkdir()
    (bin_ / "claude").write_text(
        '#!/bin/sh\n[ "$1" = --version ] && { echo "2.1.340 (Claude Code)"; exit 0; }\n'
        f'{{ echo "path=${{LD_LIBRARY_PATH-unset}}"; openssl version >/dev/null 2>&1; echo "openssl=$?"; '
        f'"{exe}" --version; }} > "{out}" 2>&1\n')
    (bin_ / "claude").chmod(0o755)
    (h / "work").mkdir()
    e = dict(env, PATH=f"{bin_}:/usr/bin:/bin", **({"LD_LIBRARY_PATH": own} if own else {}))
    r = subprocess.run([str(exe), "launch"], cwd=h / "work", env=guarded_env(e), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=60)
    assert out.is_file(), r.stdout + r.stderr
    seen = out.read_text().splitlines()
    assert seen[:2] == [f"path={own or 'unset'}", "openssl=0"] and seen[2].startswith("a4sx "), seen


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="LD_LIBRARY_PATH: Linux only")
@pytest.mark.parametrize("own", [None, "/opt/mine/lib"])
def test_three_a4sx_deep_every_level_starts_the_systems_openssl(exe, env, own):
    """a4sx starts the agent, the agent starts a4sx, and so on. Each a4sx inherits PYINSTALLER_RESET_ENVIRONMENT=1 from
    the one above: were it still set when a4sx's own code runs, that a4sx would take its library path for the person's
    and hand the bundle's folder down."""
    h = pathlib.Path(env["HOME"])
    out, bin_ = h / "seen", h / "agentbin"
    bin_.mkdir()
    (bin_ / "claude").write_text(
        '#!/bin/sh\n[ "$1" = --version ] && { echo "2.1.340 (Claude Code)"; exit 0; }\n'
        'n=$((${SMOKE_LEVEL:-0} + 1))\n'
        '{ echo "$n reset=$PYINSTALLER_RESET_ENVIRONMENT path=${LD_LIBRARY_PATH-unset}"; '
        f'openssl version >/dev/null 2>&1; echo "$n openssl=$?"; }} >> "{out}"\n'
        '[ $n -ge 3 ] && exit 0\n'
        f'cd "{h}/work$n" && exec env -i HOME="{h}/home$n" PATH="$PATH" '
        '${LD_LIBRARY_PATH+LD_LIBRARY_PATH="$LD_LIBRARY_PATH"} '
        'PYINSTALLER_RESET_ENVIRONMENT="$PYINSTALLER_RESET_ENVIRONMENT" SMOKE_LEVEL=$n TMPDIR="$TMPDIR" '
        f'HTTPS_PROXY="$HTTPS_PROXY" HTTP_PROXY="$HTTP_PROXY" A4SX_BASE="$A4SX_BASE" "{exe}" launch\n')
    (bin_ / "claude").chmod(0o755)
    for d in ("work", "work1", "work2", "home1", "home2"):
        (h / d).mkdir()
    e = dict(env, PATH=f"{bin_}:/usr/bin:/bin", **({"LD_LIBRARY_PATH": own} if own else {}))
    r = subprocess.run([str(exe), "launch"], cwd=h / "work", env=guarded_env(e), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=120)
    assert out.is_file(), r.stdout + r.stderr
    want = [x for n in (1, 2, 3) for x in (f"{n} reset=1 path={own or 'unset'}", f"{n} openssl=0")]
    assert out.read_text().splitlines() == want, r.stdout + r.stderr
