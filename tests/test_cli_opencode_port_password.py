"""OpenCode per-launch port password (OPENCODE_SERVER_PASSWORD, Option A without scrub plugin):
- Fresh `secrets.token_urlsafe(32)` per start, handed ONLY to the `opencode` child process at Popen time.
- a4sx's ACP client talks over stdio only and never needs or sends the password.
- Never written anywhere: not in stdout/stderr, a4sx logs, status.json, diagnose output, crash text, or env dumps.
- Runner env-printing, diagnose, and crash paths redact it; MCP server drops any inherited copy on entry.
- Non-root bounded-subprocess check (uid 65534, `realpath(sys.executable) -I`, timeout 60s).
Real-OpenCode 1.17.20 401 checks (second uid, wrong password) live in the VM-only probe script for Omarchy."""
from __future__ import annotations

import base64
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import types

import pytest

from tests._netguard import guarded_env
from tests.test_cli_opencode_cells import (
    _clean,
    _fake_rg,
    _host,
    _lines,
    _on_path,
    _runner_env,
    _stop,
    fake_oc,  # noqa: F401
)
from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
PW_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
NOBODY = 65534


def _grep_tree(roots: list[pathlib.Path], needles: list[str], skip_paths: set[pathlib.Path] = frozenset()) -> list[str]:
    """Walk every file under `roots` (excluding `skip_paths` and symlinks) and return hits for any needle."""
    hits: list[str] = []
    seen_real: set[str] = set()
    for root in roots:
        if not root or not root.exists():
            continue
        for dirpath, _dirs, files in os.walk(root, followlinks=False):
            for fname in files:
                p = pathlib.Path(dirpath) / fname
                if p.is_symlink() or p in skip_paths:
                    continue
                rp = os.path.realpath(p)
                if rp in seen_real:
                    continue
                seen_real.add(rp)
                try:
                    raw = p.read_bytes()
                except OSError:
                    continue
                for needle in needles:
                    nb = needle.encode("utf-8")
                    if nb in raw:
                        hits.append(f"{p} matched {needle[:12]}...")
    return hits


def test_port_password_is_token_urlsafe_32_and_fresh_every_call():
    seen = {amdx._opencode_port_password() for _ in range(25)}
    assert len(seen) == 25
    for pw in seen:
        assert PW_RE.fullmatch(pw), pw


def test_acp_stdio_client_completes_handshake_and_turn_without_password(fake_oc, tmp_path):  # noqa: F811
    """a4sx's ACP client talks over stdio only (_AcpHost) and never needs or transmits OPENCODE_SERVER_PASSWORD."""
    host, sdir, seen = _host(fake_oc, tmp_path)
    try:
        amdx._opencode_start_host(host, None)
        assert amdx.OPENCODE_SERVER_PASSWORD_ENV not in host.env
        assert amdx._opencode_open(host, seen, str(tmp_path)) == "ses_0001"
        assert host.send_turn("hello over stdio") == "turn"
        st = _lines(fake_oc[1] / "start.jsonl")[0]
        pw = st["env"].get(amdx.OPENCODE_SERVER_PASSWORD_ENV)
        assert pw and PW_RE.fullmatch(pw)
        acp_in = (fake_oc[1] / "in.jsonl").read_text(encoding="utf-8")
        assert pw not in acp_in
        assert "OPENCODE_SERVER_PASSWORD" not in acp_in
    finally:
        _stop(host, sdir)


def test_password_handed_only_to_opencode_never_launcher_runner_proxy_version_or_mcp(
    env, fake_oc, tmp_path, monkeypatch, capsys  # noqa: F811
):
    """Caller's OPENCODE_SERVER_PASSWORD / OPENCODE_SERVER_USERNAME are dropped everywhere; neither `--version`,
    launcher `child_env`, `ipc-proxy`'s `proxy_env`, nor `mcpServers` gets a password; ONLY the `opencode acp` child
    gets a fresh generated OPENCODE_SERVER_PASSWORD."""
    hostile_pw = "hostile-caller-server-pw-1234567890"
    hostile_user = "hostile-caller-user"
    monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", hostile_pw)
    monkeypatch.setenv("OPENCODE_SERVER_USERNAME", hostile_user)

    # 1. `opencode --version` preflight never gets OPENCODE_SERVER_PASSWORD
    _on_path(monkeypatch, fake_oc, "2.6.1")   # a 1.x on PATH is refused now
    pf = amdx._opencode_preflight()
    assert pf["version"] == "2.6.1"
    ver_run = _lines(fake_oc[1] / "start.jsonl")[0]
    assert ver_run["argv"] == ["--version"]
    assert "OPENCODE_SERVER_PASSWORD" not in ver_run["env"]
    assert "OPENCODE_SERVER_USERNAME" not in ver_run["env"]
    _on_path(monkeypatch, fake_oc, "1.17.20")   # the 1.x runner below (a cell set up for 1.x) talks to a 1.x

    # 2. Launcher -> runner (`child_env`) and `ipc-proxy` (`proxy_env`) never get OPENCODE_SERVER_PASSWORD
    captured = {}

    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        captured.update(hargv=list(hargv), cenv=dict(cenv), proxy_argv=list(proxy_argv), proxy_env=dict(proxy_env))
        return 0

    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    pre = {
        "name": "oc-pw", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
        "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
        "harness": "opencode", "opencode_bin": str(fake_oc[0]), "opencode_model": "claude-opus-5-5",
        "opencode_route": "router", "opencode_upstream": "https://router.example",
        "opencode_version": "1.17.20", "opencode_any": False,
    }
    runner_argv = [sys.executable, "-I", str(ROOT / "cli" / "amdx.py"), amdx.OPENCODE_CELL_RUN_CMD]
    assert amdx._ipc_launch(pre, runner_argv, dict(os.environ), 4242, "a4sx-test-proxy-secret-" + "p" * 20, "routerkey") == 0
    for which in ("cenv", "proxy_env"):
        assert "OPENCODE_SERVER_PASSWORD" not in captured[which], which
        assert "OPENCODE_SERVER_USERNAME" not in captured[which], which
        assert not any(hostile_pw in v or hostile_user in v for v in captured[which].values()), which
    assert "OPENCODE_SERVER_PASSWORD" not in captured["cenv"][amdx.OPENCODE_CELL_ENV_MCP]

    # 3. Runner with hostile OPENCODE_SERVER_PASSWORD / USERNAME still drops both and hands a fresh one ONLY to opencode
    (fake_oc[1] / "start.jsonl").unlink()
    sdir = _runner_env(
        monkeypatch, fake_oc, tmp_path,
        {"FAKE_EXIT_AFTER": "2", "OPENCODE_SERVER_PASSWORD": "runner-hostile-pw",
         "OPENCODE_SERVER_USERNAME": "runner-hostile-user"},
    )
    try:
        assert amdx._opencode_cell_run() in (0, 1)
        st = _lines(fake_oc[1] / "start.jsonl")[0]
        pw = st["env"].get("OPENCODE_SERVER_PASSWORD")
        assert pw and PW_RE.fullmatch(pw)
        assert pw not in (hostile_pw, "runner-hostile-pw")
        assert "OPENCODE_SERVER_USERNAME" not in st["env"]
        new_msg = [m for m in _lines(fake_oc[1] / "in.jsonl") if m.get("method") == "session/new"][0]
        assert pw not in json.dumps(new_msg)
    finally:
        _clean(sdir)


def test_full_fake_launch_never_writes_password_to_any_output_or_file(
    env, fake_oc, tmp_path, monkeypatch, capsys  # noqa: F811
):
    """Run a full fake launch (launcher -> runner -> fake opencode + diagnose + logs + status.json) and grep EVERY
    stdout/stderr byte and EVERY file a4sx writes for the password (and its Basic Auth base64 encoding)."""
    captured = {}

    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        captured.update(cenv=dict(cenv), proxy_env=dict(proxy_env), proxy_log=kw.get("proxy_log"))
        return 0

    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    rg_dir = _fake_rg(tmp_path)
    monkeypatch.setenv("PATH", f"{fake_oc[0].parent}{os.pathsep}{rg_dir}{os.pathsep}{os.environ['PATH']}")
    (fake_oc[0].parent / "fake_env.json").write_text(json.dumps({"FAKE_OUT": str(fake_oc[1]), "FAKE_VER": "1.17.20"}))

    pre = {
        "name": "oc-grep", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
        "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
        "harness": "opencode", "opencode_bin": str(fake_oc[0]), "opencode_model": "claude-opus-5-5",
        "opencode_route": "router", "opencode_upstream": "https://router.example",
        "opencode_version": "1.17.20", "opencode_any": False,
    }
    runner_argv = [sys.executable, "-I", str(ROOT / "cli" / "amdx.py"), amdx.OPENCODE_CELL_RUN_CMD]
    assert amdx._ipc_launch(pre, runner_argv, dict(os.environ), 4242, "a4sx-test-proxy-secret-" + "p" * 20, "routerkey") == 0

    # Write a reasoning-proxy log entry and an agent-host status.json to ensure those paths stay clean too
    rlog = amdx._rproxy_file_log(str(tmp_path / "reasoning-proxy.log"))
    rlog("POST /v1/messages 200 10ms op")
    st_obj = amdx._AgentHostStatus(addr="127.0.0.1", port=4242, token_fp="0123456789abcdef")
    st_obj.save()

    # Now run the runner in-process using the launcher's exact cenv (plus FAKE_OUT / FAKE_EXIT_AFTER)
    for k in list(os.environ):
        if k.startswith(("OPENCODE_", "A4SX_OPENCODE_", "FAKE_")):
            monkeypatch.delenv(k)
    for k, v in captured["cenv"].items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("FAKE_OUT", str(fake_oc[1]))
    monkeypatch.setenv("FAKE_EXIT_AFTER", "2")
    monkeypatch.setattr(amdx.sys, "stdin", open(os.devnull))
    monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)
    monkeypatch.setattr(amdx, "_agy_descendants", lambda *a, **k: [])

    assert amdx._opencode_cell_run() in (0, 1)
    # R2: the password must never be copied into the runner's own os.environ
    assert amdx.OPENCODE_SERVER_PASSWORD_ENV not in os.environ

    # Also run `cell diagnose` (text and --json)
    for as_json in (False, True):
        monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: False)
        amdx.cmd_cell_diagnose(types.SimpleNamespace(peer=None, cell="oc-grep", json=as_json))

    out_cap = capsys.readouterr()
    st_rows = _lines(fake_oc[1] / "start.jsonl")
    assert st_rows, "fake opencode never started"
    pw = st_rows[-1]["env"]["OPENCODE_SERVER_PASSWORD"]
    assert PW_RE.fullmatch(pw)
    # R1: the password must never appear in opencode's argv
    assert all(pw not in arg for arg in st_rows[-1]["argv"])
    assert all("OPENCODE_SERVER_PASSWORD" not in arg for arg in st_rows[-1]["argv"])
    basic_b64 = base64.b64encode(f"opencode:{pw}".encode("utf-8")).decode("ascii")
    needles = [pw, basic_b64]

    # 1. Zero leak in stdout or stderr
    for n in needles:
        assert n not in out_cap.out, "password leaked to stdout"
        assert n not in out_cap.err, "password leaked to stderr"

    # 2. Zero leak in ANY file written by a4sx anywhere under tmp_path / cfg / state / home / runtime dir
    skip = {fake_oc[1] / "start.jsonl"}
    roots = [tmp_path, pathlib.Path(pre["opencode_sock"]).parent, pathlib.Path(amdx.CFG_DIR)] + [
        pathlib.Path(v) for v in env.values() if isinstance(v, (str, pathlib.Path))
    ]
    hits = _grep_tree(roots, needles, skip_paths=skip)
    assert hits == [], f"password leaked to disk: {hits}"
    # Sanity: acp.stderr.log WAS actually created by a4sx and scanned
    assert (pathlib.Path(pre["opencode_home"]) / "acp.stderr.log").exists()


def test_fresh_password_every_start_and_never_written_to_disk(fake_oc, tmp_path, monkeypatch, capsys):  # noqa: F811
    sdir = _runner_env(monkeypatch, fake_oc, tmp_path, {"FAKE_EXIT_AFTER": "2"})
    passwords = []
    try:
        for _ in range(2):
            (fake_oc[1] / "start.jsonl").unlink(missing_ok=True)
            assert amdx._opencode_cell_run() in (0, 1)
            assert amdx.OPENCODE_SERVER_PASSWORD_ENV not in os.environ
            st = _lines(fake_oc[1] / "start.jsonl")[0]
            pw = st["env"].get("OPENCODE_SERVER_PASSWORD")
            assert pw and PW_RE.fullmatch(pw)
            assert all(pw not in arg for arg in st["argv"])
            passwords.append(pw)
        assert passwords[0] != passwords[1]
        assert os.listdir(tmp_path / "starts") == []
        out_cap = capsys.readouterr()
        for pw in passwords:
            assert pw not in out_cap.out and pw not in out_cap.err
        hits = _grep_tree([tmp_path, pathlib.Path(sdir)], passwords, skip_paths={fake_oc[1] / "start.jsonl"})
        assert hits == [], hits
    finally:
        _clean(sdir)


def test_start_host_clears_password_from_host_env_on_success_and_error():
    seen = []

    class _FakeHost:
        def __init__(self, fail=False):
            self.env = {"PATH": "/usr/bin"}
            self.fail = fail

        def start(self, log_fd=None):
            seen.append(self.env.get(amdx.OPENCODE_SERVER_PASSWORD_ENV))
            if self.fail:
                raise OSError("spawn failed")

    h_ok = _FakeHost(fail=False)
    amdx._opencode_start_host(h_ok, None)
    assert seen[0] and PW_RE.fullmatch(seen[0])
    assert amdx.OPENCODE_SERVER_PASSWORD_ENV not in h_ok.env

    h_err = _FakeHost(fail=True)
    with pytest.raises(OSError):
        amdx._opencode_start_host(h_err, None)
    assert seen[1] and PW_RE.fullmatch(seen[1]) and seen[1] != seen[0]
    assert amdx.OPENCODE_SERVER_PASSWORD_ENV not in h_err.env


def test_runner_env_printing_diagnose_and_crash_paths_redact_password(
    env, fake_oc, tmp_path, monkeypatch, capsys  # noqa: F811
):
    pw = "SuperSecretPortPassword_0123456789abcdefghijk"

    # 1. _explain_harness_env redacts OPENCODE_SERVER_PASSWORD if ever handed one
    lines = amdx._explain_harness_env(
        {"env": {"OPENCODE_SERVER_PASSWORD": {"value": pw, "source": "test", "over": []}}}
    )
    assert all(pw not in ln for ln in lines) and any("[REDACTED]" in ln for ln in lines)

    # 2. _cell_diag_value drops a 43-char token_urlsafe(32) password and OPENCODE_SERVER_PASSWORD (any case),
    #    without widening sk-/eyJ to match normal uppercase codes like DISK-1 or EYJ_ok
    assert amdx._cell_diag_value("code", amdx._opencode_port_password()) is None
    assert amdx._cell_diag_value("code", "OPENCODE_SERVER_PASSWORD=short") is None
    assert amdx._cell_diag_value("code", "opencode_server_password=short") is None
    assert amdx._cell_diag_value("id", "OPENCODE_SERVER_PASSWORD") is None
    assert amdx._cell_diag_value("code", "DISK-1") == "DISK-1"
    assert amdx._cell_diag_value("code", "EYJ_ok") == "EYJ_ok"

    # 3. cmd_cell_diagnose never leaks OPENCODE_SERVER_PASSWORD even if proxy.log contained a rogue line
    pdir = pathlib.Path(amdx._ipc_state_dir("oc-diag"))
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "proxy.log").write_text(
        json.dumps({"t": 1700000000, "ev": "publish_error", "error": f"OPENCODE_SERVER_PASSWORD={pw}"}) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: False)
    amdx.cmd_cell_diagnose(types.SimpleNamespace(peer=None, cell="oc-diag", json=True))
    amdx.cmd_cell_diagnose(types.SimpleNamespace(peer=None, cell="oc-diag", json=False))
    d_out = capsys.readouterr()
    assert pw not in d_out.out and pw not in d_out.err

    # 4. Runner crash on host.start OSError: clean return 1, zero password in stderr or os.environ
    with monkeypatch.context() as mp:
        sdir = _runner_env(mp, fake_oc, tmp_path, {"FAKE_EXIT_AFTER": "2"})
        try:
            mp.setattr(amdx, "_opencode_port_password", lambda: pw)
            mp.setattr(amdx._AcpHost, "start", lambda self, log_fd=None: (_ for _ in ()).throw(
                OSError(f"cannot exec with OPENCODE_SERVER_PASSWORD={pw}")))
            assert amdx._opencode_cell_run() == 1
            err = capsys.readouterr().err
            assert pw not in err and "OpenCode didn't start its ACP session" in err
            assert amdx.OPENCODE_SERVER_PASSWORD_ENV not in os.environ
        finally:
            _clean(sdir)


def test_grok_mesh_mcp_strips_inherited_port_password(monkeypatch):
    monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", "inherited-port-pw")
    monkeypatch.setattr(amdx.sys, "stdin", io.StringIO(""))
    assert amdx._grok_mesh_mcp_main() == 0
    assert "OPENCODE_SERVER_PASSWORD" not in os.environ


NOBODY_PW_SCRIPT = r"""
import importlib.util, json, os, re, sys
base = sys.argv[1]
spec = importlib.util.spec_from_file_location("amdx_nobody_pw", os.path.join(base, "amdx.py"))
amdx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(amdx)
work = os.path.join(base, "work")
starts = os.path.join(work, "starts")
os.makedirs(starts, mode=0o700)
fake = os.path.join(base, "fake_oc.py")
cap = os.path.join(work, "captured_env.jsonl")

class _MinimalHost:
    def __init__(self, env):
        self.env = env
    def start(self, log_fd=None):
        import subprocess
        r = subprocess.run([sys.executable, "-I", fake, cap], env=self.env, timeout=15, check=True)
        assert r.returncode == 0

pws = []
for _ in range(2):
    fresh, fresh_env = amdx._opencode_fresh_dirs(starts)
    e = amdx._opencode_pin_env({"PATH": "/usr/bin:/bin", "OPENCODE_SERVER_PASSWORD": "hostile",
                                "OPENCODE_SERVER_USERNAME": "hostile"})
    e.update(fresh_env)
    h = _MinimalHost(e)
    amdx._opencode_start_host(h, None)
    assert "OPENCODE_SERVER_PASSWORD" not in h.env
    amdx._opencode_rmtree(fresh)

rows = [json.loads(ln) for ln in open(cap).read().splitlines()]
pws = [r.get("OPENCODE_SERVER_PASSWORD") for r in rows]
pat = re.compile(r"^[A-Za-z0-9_-]{43}$")
ok_pws = len(pws) == 2 and all(isinstance(x, str) and pat.fullmatch(x) for x in pws) and pws[0] != pws[1]
no_user = all("OPENCODE_SERVER_USERNAME" not in r for r in rows)
leaks = []
for d, _ds, fs in os.walk(work):
    for f in fs:
        fp = os.path.join(d, f)
        if fp == cap:
            continue
        data = open(fp, "rb").read()
        for pw in pws:
            if pw.encode() in data:
                leaks.append(fp)
print("RESULT", f"uid={os.getuid()}", f"ok_pws={ok_pws}", f"no_user={no_user}",
      f"leaks={len(leaks)}", f"starts_empty={os.listdir(starts) == []}")
"""

FAKE_CHILD_SCRIPT = r"""
import json, os, sys
with open(sys.argv[1], "a") as f:
    f.write(json.dumps({k: v for k, v in os.environ.items() if k.startswith("OPENCODE_")}) + "\n")
"""


def test_nonroot_uid_65534_port_password_fresh_and_never_on_disk():
    """Bounded subprocess as uid 65534 (`realpath(sys.executable) -I`, timeout 60s): verifies fresh per-start
    OPENCODE_SERVER_PASSWORD, immediate clearing from host.env, hostile caller drop, and zero leaks on disk."""
    if os.getuid() != 0:
        pytest.skip("needs root to run as an unprivileged account (uid 65534)")
    py = os.path.realpath(sys.executable)
    parts = pathlib.Path(py).parents
    if not (os.stat(py).st_mode & 0o001 and all(os.stat(d).st_mode & 0o001 for d in parts)):
        pytest.skip(f"{py} can't be run by uid 65534 here")
    base = tempfile.mkdtemp(prefix="zzz-oc-pw-nobody-", dir="/tmp")
    try:
        shutil.copyfile(ROOT / "cli" / "amdx.py", os.path.join(base, "amdx.py"))
        os.chmod(os.path.join(base, "amdx.py"), 0o644)
        for name, body in (("run.py", NOBODY_PW_SCRIPT), ("fake_oc.py", FAKE_CHILD_SCRIPT)):
            p = os.path.join(base, name)
            with open(p, "w", encoding="utf-8") as f:
                f.write(body)
            os.chmod(p, 0o644)
        os.chmod(base, 0o755)
        work = os.path.join(base, "work")
        os.mkdir(work)
        os.chown(work, NOBODY, NOBODY)
        os.chmod(work, 0o700)
        try:
            r = subprocess.run(
                [py, "-I", os.path.join(base, "run.py"), base],
                user=NOBODY, group=NOBODY, extra_groups=[], timeout=60,
                capture_output=True, text=True, cwd=base,
                env=guarded_env({"PATH": "/usr/bin:/bin", "HOME": work, "PYTHONDONTWRITEBYTECODE": "1"}),
            )
        except subprocess.TimeoutExpired:
            pytest.fail("uid 65534 port-password check didn't finish within 60 seconds")
        assert r.returncode == 0, (r.returncode, r.stderr[-2000:])
        line = next((ln for ln in r.stdout.splitlines() if ln.startswith("RESULT ")), "")
        assert line == "RESULT uid=65534 ok_pws=True no_user=True leaks=0 starts_empty=True", (
            r.stdout[-2000:], r.stderr[-2000:],
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)
    assert not os.path.lexists(base)


def test_source_citations_and_coordinator_wording():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    for cite in (
        "packages/core/src/flag/flag.ts:32-33",
        "packages/opencode/src/server/auth.ts:17-20,36-47",
        "packages/opencode/src/server/server.ts:108-114",
        "packages/opencode/src/server/routes/instance/httpapi/middleware/authorization.ts:40-149",
        "packages/opencode/src/cli/cmd/acp.ts:25-30",
        "?auth_token=<base64(user:pass)>",
    ):
        assert cite in src, cite
    start_low = amdx.OPENCODE_TEXT_START.lower()
    assert "other accounts" in start_low and "web pages open in a browser on this computer" in start_low
    assert "the cell's own commands, and any other program running as you, can still read the password" in start_low
    assert "container" in start_low and "separate account" in start_low
    for bad in ("protect", "safe from", "keeps you safe", "secure", "agy", "antigravity"):
        assert bad not in start_low, bad
    ki = (ROOT / "docs" / "KNOWN-ISSUES.md").read_text(encoding="utf-8").lower()
    for bad in ("protect", "safe from", "keeps you safe", "secure", "agy", "antigravity"):
        assert bad not in ki, bad
