"""`a4sx cell deploy` / `undeploy` / `status` / `run` (priority 2026-12-09, step (a)): a one-command unattended
Windows cell. This host is Linux: every Windows step (PowerShell, Authenticode, the task, ACLs, the event log, the
runtime manifest) is a small _deploy_* seam replaced here; the registry is the fake one of test_cli_mesh_registry.

Pinned here: the fixed order (and no registry call when a check before the redeem fails), every refusal, the
consents, the account (always the one running deploy; never elevated), keyring: refused, the PowerShell
argument list free of anything a person typed, the token re-check (and the preview path), the preamble's free text
cleaned, the states (status file, event log, registry hook), the pause check at every start, undeploy, status."""
from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import re
import sys
import time
import types

import pytest

from tests._deploy_provision_fake import MCC, PROVISION, TOKEN, ProvisionFake, TokenStdin
from tests.test_cli_mesh_registry import MESH, amdx, reg  # noqa: F401
from tests._builders import load_python_module
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

REAL_INSTALL = amdx._deploy_install_version
ROOT_IPC = pathlib.Path(amdx.__file__).resolve().parent / "ipc_proxy.py"
REAL_DRIVER = amdx.claude_stream_run   # the stream driver, merged: a test that doesn't fake it runs the stub
REAL_MANIFEST = amdx._deploy_check_manifest
REAL_IDENTITY = amdx._deploy_identity
REAL_SOCK_MAX = amdx._deploy_sock_path_max
REAL_SETUP_TOKEN = amdx._deploy_run_setup_token   # the Win fixture fakes it
REAL = types.SimpleNamespace(_deploy_claude_signature=amdx._deploy_claude_signature,
                             _deploy_claude_version=amdx._deploy_claude_version)   # the Win fixture fakes them

CODE = "a4sx_mcc_" + "Kq7-_y" * 3 + "Wxyz"   # a cell code: the old direct path, refused now (§29.2)
CELL_KEY = "ge_read_" + "c" * 52
IID = "ins_" + "7" * 32
REDEEM = "/meshes/cells/redeem"
REVOKE = "/library/keys/self/revoke"
PREVIEW = "/meshes/cells/provision/preview"
SIGNIN_TOKEN = "sk-ant-oat01-" + "T" * 95   # the documented shape: about 108 characters in all


def _unspent(reg):
    """No code spent: nothing but (at most) the preview, which spends nothing, reached the registry."""
    return all(c.path == PREVIEW for c in reg.calls)


def _spent_once(reg):
    """The provisioning token was spent exactly once (one provision) and its cell code redeemed at most once."""
    return reg.paths("POST").count(PROVISION) == 1 and reg.paths("POST").count(REDEEM) <= 1
ME = "PC\\alice"
BOB = "PC\\bob"
SIGNED = ('CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US, '
          'SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, '
          'OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US')
EVIL = "o'brien\";$(calc)`whoami`;&|"


@pytest.fixture(autouse=True)
def _clean_codes():
    amdx._ARGV_CODES.clear()
    yield
    amdx._ARGV_CODES.clear()


def _redeem_ok(**over):
    r = {"status": "ok", "token": CELL_KEY, "token_type": "library", "token_id": "rtk_9", "scopes": ["mesh:join"],
         "meshes": [MESH], "cells": [IID], "mesh_id": MESH, "instance_id": IID, "name": "reviewer",
         "expires_at": "2027-01-01T00:00:00Z", "instructors": []}
    r.update(over)
    return 200, r


_PREVIEW_KEYS = ("mesh_name", "definer", "preset", "consents", "valid_until", "profile", "model_access", "instructors",
                 "wait", "needs_approval", "needs_definer_confirm")


def _preview_of_redeem(reg, req):
    """The preview a server gives for the code its redeem route (as the test set it) would spend: the same preamble,
    and the mesh id, name and pending beside it; _redeem_ok's answer when the test set no redeem."""
    st, r = 0, None
    for m, rx, fn in reg.routes:
        if m == "POST" and re.fullmatch(rx, REDEEM):
            st, r = fn(req)[:2]
            break
    if st != 200 or not isinstance(r, dict):
        st, r = _redeem_ok()
    src = r.get("preamble") if isinstance(r.get("preamble"), dict) else (
        r.get("deploy") if isinstance(r.get("deploy"), dict) else None)
    pre = dict(src) if src is not None else {k: r[k] for k in _PREVIEW_KEYS if k in r}
    for k in ("instructors", "needs_approval"):
        if k not in pre and k in r:
            pre[k] = r[k]
    pre.setdefault("mesh_id", r.get("mesh_id") or MESH)   # v0.12.12 §29.2
    return 200, {**{k: r[k] for k in ("mesh_id", "name") if k in r}, "preamble": pre}


def _ns(**kw):
    base = dict(code="-", provision_token_file=None, preset="computer",   # §29.2: the token piped on stdin
                consent=["reduced-isolation", "any-command"], profile="team-router",
                json=False, once=True, name="reviewer")
    base.update(kw)
    return types.SimpleNamespace(**base)


def _mark_running(name="reviewer"):
    """The cell's status file says "running" (as the driver's first status would)."""
    p = pathlib.Path(amdx._state_home()) / "a4sx" / "deploy" / name / "status.json"
    doc = json.loads(p.read_text())
    doc["state"] = "running"
    p.write_text(json.dumps(doc))


class _Body:
    """A fake HTTPS answer: 200 from `url`, `data` in chunks, its Content-Length (or `length`)."""

    status = 200

    def __init__(self, url, data, length=None):
        self.url, self.data, self.at = url, data, 0
        self.headers = {"Content-Length": str(len(data) if length is None else length)}
        self.asked: list = []

    def geturl(self):
        return self.url

    def read(self, n):
        self.asked.append(n)
        b = self.data[self.at:self.at + min(n, 4)]   # small chunks: the stream is read piece by piece
        self.at += len(b)
        return b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Win:
    """The Windows seams, recording every step in order."""

    def __init__(self, reg, tmp_path, monkeypatch):
        self.reg, self.tmp, self.mp = reg, tmp_path, monkeypatch
        self.steps: list = []
        self.tasks: list = []
        self.events: list = []
        self.reports: list = []
        self.elevated = False
        self.precheck = {"ok": True}
        self.register = {"ok": True}
        self.unregister = {"ok": True, "existed": True}
        self.signature = ("Valid", SIGNED)
        self.version = amdx.DEPLOY_CLAUDE_PIN
        self.manifest = None
        self.home = pathlib.Path(os.environ["HOME"])
        self.local = tmp_path / "alice-local"
        monkeypatch.setenv("LOCALAPPDATA", str(self.local))
        self.pin = ".".join(str(x) for x in amdx.DEPLOY_CLAUDE_PIN)
        self.pinned = self.home / ".local" / "share" / "claude" / "versions" / self.pin
        self.pinned.parent.mkdir(parents=True, exist_ok=True)
        self.pinned.write_bytes(b"MZ-pinned")
        (self.home / ".local" / "bin").mkdir(parents=True, exist_ok=True)
        (self.home / ".local" / "bin" / "claude.exe").write_bytes(b"MZ")
        # the fake downloads.claude.ai (never the network): what it sends for DEPLOY_CLAUDE_URL; download_err: an
        # OSError it raises instead. DEPLOY_CLAUDE_SIZE follows the fake's bytes (serve())
        self.download_err = None
        self.download_urls: list = []
        self.own_copy = str(self.local / "a4sx" / "versions" / "v" / "claude" / "claude.exe")
        self.git = str(tmp_path / "Git" / "bin" / "bash.exe")
        m = monkeypatch.setattr
        m(amdx, "_deploy_is_windows", lambda: True)
        self.machine = "AMD64"
        m(amdx, "_deploy_machine", lambda: self.machine)
        # the fake Claude Code's bytes (b"MZ-pinned") through the narrow seam; DEPLOY_CLAUDE_SHA256 stays as it is
        self.pinned_sha = hashlib.sha256(b"MZ-pinned").hexdigest()
        m(amdx, "_deploy_claude_pinned_sha", lambda: self.pinned_sha)
        # the real stream driver would start Claude Code: a test runs its own fake driver, or the stub harness
        m(amdx, "_deploy_driver", lambda: None if amdx.claude_stream_run is REAL_DRIVER else amdx.claude_stream_run)
        m(amdx, "_deploy_elevated", lambda: self.elevated)
        m(amdx, "_deploy_current_account", lambda: ME)
        m(amdx, "_deploy_check_manifest", self._manifest)
        m(amdx, "_deploy_claude_signature", lambda p: self._rec("signature", p, self.signature))
        self.ran_claude = []
        self.setup = (0, "Open this link in your browser: https://claude.ai/oauth/x\n" + SIGNIN_TOKEN + "\n")
        self.setup_calls = []

        def setup(claude, env):
            self.steps.append("signin")
            self.setup_calls.append((claude, dict(env)))
            return self.setup
        m(amdx, "_deploy_run_setup_token", setup)
        m(amdx, "_deploy_restart_task", lambda n: self._rec("restart", n, {"ok": True}))
        self.launcher = str(self.local / "a4sx" / "launcher" / "a4sx.ps1")
        m(amdx, "_deploy_install_version", lambda src: {"version": "v", "launcher": self.launcher})
        m(amdx, "_deploy_claude_version", lambda p: (self.ran_claude.append(p), self._rec("version", p, self.version))[1])

        self.serve(b"MZ-pinned")
        m(amdx, "_deploy_installer_opener", self._opener)
        def own_copy(base, src):   # what _deploy_install_claude does: the checked bytes, one plain file
            self.steps.append("own-copy")
            p = pathlib.Path(self.own_copy)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(pathlib.Path(src["path"]).read_bytes())
            return self.own_copy
        m(amdx, "_deploy_install_claude", own_copy)
        m(amdx, "_deploy_git_bash", lambda target: self.git)
        m(amdx, "_deploy_sock_path_max", lambda: 4096)   # pytest's tmp paths; its own test sets the real limit back
        self.identities = []   # the proxy's `identity` command, faked here (test_a_never_launched_name_* runs it)
        m(amdx, "_deploy_identity", lambda proxy, name, island: (self.identities.append((proxy, name, island)),
                                                                 {"aid": "I" + "a" * 43, "short_id": "abcdefgh"})[1])
        m(amdx, "_deploy_precheck_task", lambda u, n: self._rec("precheck", (u, n), self.precheck))
        m(amdx, "_deploy_register_task", lambda d: self._rec("register", d, self.register))
        # the end of a deploy: "running" is seen only when a test says so (runs_on_start); the
        # wait for it is 0 here, its own tests run it on a fake clock; Windows' sessions: "can't say"
        self.runs_on_start = False
        m(amdx, "DEPLOY_START_WAIT_S", 0.0)
        m(amdx, "DEPLOY_SIGNIN_PROOF_WAIT_S", 0.0)
        m(amdx, "_deploy_wts_sessions", lambda: None)

        def start(n):
            got = self._rec("start", n, {"ok": True})
            if self.runs_on_start:
                self.state_at_start = json.loads((_deploy_dir(_state_dir()) / "status.json").read_text())["state"]
                _mark_running()
            return got
        m(amdx, "_deploy_start_task", start)
        m(amdx, "_deploy_unregister_task", lambda n: self._rec("unregister", n, self.unregister))
        m(amdx, "_deploy_task_info", lambda n: {"ok": True, "exists": True, "state": "Running"})
        m(amdx, "_deploy_event_log", lambda s, msg: self.events.append((s, msg)))
        m(amdx, "_deploy_report_state", lambda c, s, d: self.reports.append((s, d)))
        self.src = tmp_path / "src" / "a4sx.py"
        self.src.parent.mkdir()
        self.src.write_text("# this a4sx\n")
        m(amdx, "_deploy_cli_source", lambda: str(self.src))
        real_redeem, real_files = amdx._mesh_cell_redeem, amdx._deploy_write_files
        real_provision = amdx._deploy_provision
        m(amdx, "_deploy_provision", lambda *a: (self.steps.append("provision"), real_provision(*a))[1])
        m(amdx, "_mesh_cell_redeem", lambda *a: (self.steps.append("redeem"), real_redeem(*a))[1])
        m(amdx, "_deploy_write_files", lambda *a: (self.steps.append("files"), real_files(*a))[1])
        reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))
        reg.on("GET", "/me/mesh/cells", (200, {"cells": []}))
        reg.on("POST", amdx.MESH_CELL_SELF_REVOKE, (200, {"status": "revoked"}))
        # every deploy starts with the preview (no redeem-first fallback), then the provision and
        # the redeem of its cell code (§29.2): the fake's three routes. By default the server previews and provisions
        # what its redeem would answer, read at request time; a test that wants another preview (or none: a server
        # without the route) registers its own PREVIEW answer, which comes first
        self.prov = ProvisionFake(reg, MESH, default_redeem=_redeem_ok)
        self.stdin = TokenStdin()   # the setup command pipes the token: `--code -`
        m(amdx.sys, "stdin", self.stdin)

    def serve(self, data: bytes, size: int | None = None):
        """What the fake downloads.claude.ai sends; DEPLOY_CLAUDE_SIZE is its length (or `size`)."""
        self.download = data
        self.mp.setattr(amdx, "DEPLOY_CLAUDE_SIZE", len(data) if size is None else size)

    def _opener(self, handler):
        win = self

        class Opener:
            def open(self, req, timeout=None):
                win.steps.append("download")
                win.download_urls.append(req.full_url)
                assert req.full_url == amdx.DEPLOY_CLAUDE_URL, req.full_url   # nothing else is ever fetched here
                if win.download_err:
                    raise win.download_err
                return _Body(req.full_url, win.download)
        return Opener()

    def _rec(self, step, arg, out):
        self.steps.append(step)
        if step == "register":
            self.tasks.append(arg)
        return out

    def _manifest(self, paths):
        self.steps.append("runtime")
        self.runtime_paths = paths
        return self.manifest



@pytest.fixture
def win(reg, tmp_path, monkeypatch):
    return Win(reg, tmp_path, monkeypatch)


def _out(capsys):
    o = capsys.readouterr()
    return o.out + o.err


def _deploy_dir(root, name="reviewer"):
    return pathlib.Path(root) / "a4sx" / "deploy" / name


def _state_dir():
    return pathlib.Path(amdx._state_home())


# ---- the fixed order ------------------------------------------------------------------------------------------------
def test_the_order_is_fixed_and_the_cell_is_set_up(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok())
    win.runs_on_start = True
    assert amdx.cmd_cell_deploy(_ns()) == 0
    # DECISION #3453-T = (A) + the review: preview -> provision -> runtime/precheck/Claude/stage/sign-in -> redeem
    assert win.steps == ["provision", "runtime", "precheck", "signature", "version", "own-copy", "signin", "redeem",
                         "files", "register", "start"]
    assert win.reg.paths()[:3] == [PREVIEW, PROVISION, REDEEM]
    calls = {c.path: c for c in win.reg.calls if c.method == "POST"}
    assert calls[PREVIEW].auth == f"Bearer {TOKEN}" and not calls[PREVIEW].body
    assert calls[PROVISION].auth == f"Bearer {TOKEN}" and calls[PROVISION].body == {"mesh": MESH, "name": "reviewer"}
    assert calls[REDEEM].auth is None and calls[REDEEM].body["code"] == MCC
    out = _out(capsys)
    assert amdx.DEPLOY_TEXT_STARTED.format(name="reviewer", mesh="review-ring", prog=amdx.PROG, account=ME) in out
    assert amdx.DEPLOY_TEXT_KEY_STORED in out
    assert TOKEN not in out and MCC not in out and SIGNIN_TOKEN not in out
    d = _deploy_dir(_state_dir())
    cell = json.loads((d / "cell.json").read_text())
    assert (cell["name"], cell["mesh_id"], cell["instance_id"], cell["preset"]) == ("reviewer", MESH, IID, "computer")
    assert cell["consent"] == ["any-command", "reduced-isolation"] and cell["profile"] == "team-router"
    # "installed" as deploy wrote it, then "running" (runs_on_start: the driver's first status, faked)
    assert win.state_at_start == "installed" and json.loads((d / "status.json").read_text())["state"] == "running"
    assert pathlib.Path(cell["key"]).read_text().strip() == CELL_KEY
    assert CELL_KEY not in (d / "cell.json").read_text() + (d / "status.json").read_text()
    t = win.tasks[0]
    assert t["folder"] == "\\a4sx\\" and t["name"] == "cell-reviewer" and t["user"] == ME
    assert t["exe"].endswith("conhost.exe")   # review 8: no window, not even a flash
    assert t["args"].split()[:2] == ["--headless", t["args"].split()[1]] and t["args"].split()[1].endswith("powershell.exe")
    assert t["args"].split()[2:] == ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass",
                                 "-File", win.launcher,
                                 "cell", "run", "reviewer"]
    assert t["cwd"] == str(win.home) and "<LogonType>InteractiveToken</LogonType>" in t["xml"]
    assert win.events and win.events[0][0] == "installed" and win.reports == [("installed", None)]


@pytest.mark.parametrize("break_it, stops_after", [
    (lambda w: setattr(w, "manifest", "not installed"), ["runtime"]),
    (lambda w: setattr(w, "signature", ("NotSigned", "")), ["runtime", "precheck", "signature"]),
    (lambda w: setattr(w, "signature", ("Valid", 'CN="Someone Else", O="Anthropic, PBC Ltd"')),
     ["runtime", "precheck", "signature"]),
    (lambda w: setattr(w, "version", (2, 1, 1)), ["runtime", "precheck", "signature", "version"]),
    (lambda w: setattr(w, "version", None), ["runtime", "precheck", "signature", "version"]),
    (lambda w: setattr(w, "precheck", {"ok": False, "reason": "Access is denied."}), ["runtime", "precheck"]),
])
def test_a_failed_check_makes_no_registry_call_and_changes_nothing(win, break_it, stops_after):
    win.reg.on("POST", REDEEM, _redeem_ok())
    break_it(win)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert win.steps == ["provision"] + stops_after
    assert REDEEM not in win.reg.paths("POST")
    assert not _deploy_dir(_state_dir()).exists()
    _no_staged_left()
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei.value)
    assert CODE not in str(ei.value)


def test_a_missing_pinned_claude_is_downloaded_by_a4sx(win, monkeypatch):
    """No copy of the pin: a4sx downloads exactly the pinned build, checks it (size, SHA-256, then
    signer and version) before anything runs it, then stages and copies it into the version folder at step 5."""
    monkeypatch.setenv("PATH", str(win.tmp))
    win.pinned.unlink()
    before = (win.home / ".local" / "bin" / "claude.exe").read_bytes()
    win.serve(b"MZ-downloaded")
    win.pinned_sha = hashlib.sha256(b"MZ-downloaded").hexdigest()
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    # DECISION #3453-T = (A) + the review: provision first, then runtime/precheck and the download's checks
    assert win.steps[:8] == ["provision", "runtime", "precheck", "download", "signature", "version",
                             "signature", "version"]
    assert win.download_urls == [amdx.DEPLOY_CLAUDE_URL]
    scratch = pathlib.Path(win.ran_claude[0]).parent
    assert scratch.name.startswith(".install-") and pathlib.Path(win.ran_claude[0]).name == "claude.exe"
    # review 5 (c): the person's own Claude Code is never touched; the scratch folder is gone afterwards
    assert (win.home / ".local" / "bin" / "claude.exe").read_bytes() == before and not win.pinned.exists()
    assert not scratch.exists()
    assert "own-copy" in win.steps and pathlib.Path(win.own_copy).read_bytes() == b"MZ-downloaded"
    assert json.loads((_deploy_dir(_state_dir()) / "cell.json").read_text())["claude"] == win.own_copy


def test_the_pinned_url_is_exactly_that_build():
    assert amdx.DEPLOY_CLAUDE_URL == "https://downloads.claude.ai/claude-code-releases/2.1.340/win32-x64/claude.exe"
    assert amdx.DEPLOY_CLAUDE_HOSTS == ("downloads.claude.ai",)
    assert amdx.DEPLOY_CLAUDE_SIZE == 300651168 and amdx.DEPLOY_CLAUDE_SIZE_MB == 300
    assert not hasattr(amdx, "DEPLOY_CLAUDE_INSTALLER_URL") and not hasattr(amdx, "_deploy_run_claude_installer")
    assert not hasattr(amdx, "_deploy_fetch_installer") and not hasattr(amdx, "DEPLOY_INSTALLER_HOSTS")
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    assert "claude.ai/install.ps1\"" not in src.replace("irm https://claude.ai/install.ps1 | iex", "")
    assert "latest" not in amdx.DEPLOY_CLAUDE_URL and "stable" not in amdx.DEPLOY_CLAUDE_URL


@pytest.mark.parametrize("how, text", [
    ("unreachable", "couldn't be installed"),
    ("other bytes", "couldn't get that version"),
    ("short", "couldn't be installed"),
    ("signer", "isn't signed by Anthropic, PBC"),
    ("version", "couldn't get that version"),
])
def test_claude_download_failures(win, how, text):
    win.pinned.unlink()
    if how == "unreachable":
        win.download_err = OSError("download failed")
    elif how == "other bytes":
        win.serve(b"MZ-not-the-pin")   # its size is right (serve), its SHA-256 isn't
    elif how == "short":
        win.serve(b"MZ-pinned", size=10)
    elif how == "signer":
        win.signature = ("NotSigned", "")
    else:
        win.version = (2, 1, 341)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_CLAUDE, name="reviewer")
    assert REDEEM not in win.reg.paths("POST") and "redeem" not in win.steps
    if how in ("unreachable", "other bytes", "short"):
        assert win.ran_claude == [] and "signature" not in win.steps   # nothing ran it
    assert not list((_state_dir() / "a4sx" / "deploy").glob(".install-*"))


def test_git_for_windows_missing_stops_before_the_code(win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_git_bash", lambda target: None)
    monkeypatch.setattr(amdx, "_deploy_can_ask", lambda: False)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    # no terminal here and no --install-git: the approved text, then the switch's hint (the install step's own tests:
    # test_cli_cell_deploy_install_git.py)
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei.value)
    assert "precheck" not in win.steps and REDEEM not in win.reg.paths("POST")


def test_git_bash_is_found_by_its_variable_or_default_place(tmp_path, monkeypatch):
    bash = tmp_path / "pf" / "Git" / "bin" / "bash.exe"
    bash.parent.mkdir(parents=True)
    bash.write_bytes(b"")
    monkeypatch.delenv("CLAUDE_CODE_GIT_BASH_PATH", raising=False)
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    target = {"account": ME, "profile": str(tmp_path / "u")}
    assert amdx._deploy_git_bash(target) == str(bash)
    other = tmp_path / "b.exe"
    other.write_bytes(b"")
    monkeypatch.setenv("CLAUDE_CODE_GIT_BASH_PATH", str(other))
    assert amdx._deploy_git_bash(target) == str(other)
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "none"))
    monkeypatch.setenv("CLAUDE_CODE_GIT_BASH_PATH", str(tmp_path / "nope.exe"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    monkeypatch.setenv("ProgramW6432", "")
    assert amdx._deploy_git_bash(target) is None


def test_the_own_copy_is_the_checked_bytes(tmp_path, monkeypatch):
    src = tmp_path / "pin.exe"
    src.write_bytes(b"MZ-signed")
    info = {"path": str(src), "sha256": amdx._deploy_sha256(str(src))}
    dest = amdx._deploy_install_claude(str(tmp_path / "v"), info)
    assert pathlib.Path(dest).read_bytes() == b"MZ-signed" and dest.endswith(os.path.join("claude", "claude.exe"))
    src.write_bytes(b"MZ-swapped")
    with pytest.raises(OSError, match="changed since it was checked"):
        amdx._deploy_install_claude(str(tmp_path / "w"), info)


class _Spawned(list):
    """Every process deploy would start (subprocess.run / Popen / os.startfile), recorded, never started."""


def _record_spawns(monkeypatch, signer="Valid", version="2.1.340 (Claude Code)"):
    import subprocess
    seen = _Spawned()

    def run(argv, **kw):
        seen.append(list(argv))
        assert argv[0].lower().endswith("powershell.exe") and "-EncodedCommand" in argv
        out = json.dumps({"ok": True, "status": signer, "subject": SIGNED})
        return types.SimpleNamespace(returncode=0, stdout=out.encode(), stderr=b"")

    class Popen:
        def __init__(self, argv, **kw):
            seen.append(list(argv))
            self.returncode = 0

        def communicate(self, timeout=None):
            return version, ""

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "Popen", Popen)
    monkeypatch.setattr(os, "startfile", lambda *a, **k: seen.append(["startfile", *a]), raising=False)
    monkeypatch.setattr(os, "system", lambda *a: seen.append(["system", *a]) or 0)
    return seen


def _real_claude_checks(monkeypatch, data, dl=None):
    """The real signer and version checks (_deploy_claude_ok through _deploy_ps and _claude_version, their processes
    recorded), the real fetch on a fake HTTPS answer of `data`; DEPLOY_CLAUDE_SIZE and the pinned SHA-256 are the
    fake's."""
    for name in ("_deploy_claude_signature", "_deploy_claude_version"):
        monkeypatch.setattr(amdx, name, getattr(REAL, name))
    monkeypatch.setattr(amdx, "_CLAUDE_VERSIONS", {})
    monkeypatch.setattr(amdx, "_claude_not_installed_yet", lambda p: False)
    monkeypatch.setattr(amdx, "_deploy_sysdir", lambda: "C:\\Windows\\System32")
    monkeypatch.setattr(amdx, "DEPLOY_CLAUDE_SIZE", len(data))
    monkeypatch.setattr(amdx, "_deploy_claude_pinned_sha", lambda: hashlib.sha256(data).hexdigest())
    body = dl or _Body(amdx.DEPLOY_CLAUDE_URL, data)
    urls = []
    monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(
        lambda req, timeout=0: (urls.append((req.full_url, req.get_header("User-agent"))), body)[1]))
    return urls


def test_the_download_runs_nothing_but_the_checked_pinned_claude(monkeypatch, tmp_path):
    """Getting Claude Code starts no process but the checked claude.exe of the pinned version (its
    `--version`), and Windows' Authenticode check of that same file (powershell.exe with a FIXED script, the path
    in its environment): no install.ps1, no other claude-<version>, nothing at all before the SHA-256 matched."""
    data = b"MZ-the-pinned-build" * 1000
    urls = _real_claude_checks(monkeypatch, data)
    seen = _record_spawns(monkeypatch)
    hashed = []
    real_sha = amdx._deploy_claude_pinned_sha

    def pinned_sha():   # the moment the SHA-256 is compared: nothing may have run yet
        hashed.append(list(seen))
        return real_sha()
    monkeypatch.setattr(amdx, "_deploy_claude_pinned_sha", pinned_sha)
    scratch = tmp_path / "scratch"
    out = {}
    try:
        assert amdx._deploy_download_claude(str(scratch), out) is None
    finally:
        if out.get("dl_fh"):
            out["dl_fh"].close()
    exe = str(scratch / "claude.exe")
    assert urls == [(amdx.DEPLOY_CLAUDE_URL, f"a4sx/{amdx.__version__}")]
    assert hashed == [[]]   # no process before the hash
    assert len(seen) == 2
    ps, ver = seen
    assert ps[0].endswith("powershell.exe") and ps[-2] == "-EncodedCommand"
    import base64
    assert base64.b64decode(ps[-1]).decode("utf-16-le") == amdx._DEPLOY_PS_SIGNATURE   # the fixed script only
    assert ver == [exe, "--version"]   # the checked file itself, by its path
    flat = " ".join(" ".join(a) for a in seen).lower()
    assert "install.ps1" not in flat and "install" not in " ".join(ver) and "claude-" not in flat
    assert (scratch / "claude.exe").read_bytes() == data and sorted(os.listdir(scratch)) == ["claude.exe"]


@pytest.mark.parametrize("bad", ["sha", "size", "header"])
def test_a_download_that_isnt_the_pin_runs_nothing(monkeypatch, tmp_path, bad):
    data = b"MZ-the-pinned-build" * 1000
    _real_claude_checks(monkeypatch, data)
    seen = _record_spawns(monkeypatch)
    if bad == "sha":
        monkeypatch.setattr(amdx, "_deploy_claude_pinned_sha", lambda: "0" * 64)
    elif bad == "size":
        monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(
            lambda req, timeout=0: _Body(req.full_url, data + b"!", length=len(data))))
    else:   # a Content-Length that isn't the pin's: refused before a byte is read
        body = _Body(amdx.DEPLOY_CLAUDE_URL, data, length=len(data) + 1)
        monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(lambda req, timeout=0: body))
    out = {}
    try:
        if bad == "sha":
            with pytest.raises(SystemExit, match="its bytes aren't the pinned build of that version"):
                amdx._deploy_download_claude(str(tmp_path / "s"), out)
        else:
            why = amdx._deploy_download_claude(str(tmp_path / "s"), out)
            assert "not the " + str(len(data)) + " bytes of Claude Code 2.1.340" in why
            if bad == "header":
                assert body.asked == [] and why.startswith(f"downloads.claude.ai sent {len(data) + 1} bytes")
            else:
                assert "more than" in why
    finally:
        if out.get("dl_fh"):
            out["dl_fh"].close()
    assert seen == []   # no powershell, no claude: nothing ran


def test_a_size_mismatch_is_refused_before_the_hash_is_read(monkeypatch, tmp_path):
    """The held file's size is checked through the handle before its SHA-256 is read."""
    data = b"MZ" * 100
    _real_claude_checks(monkeypatch, data)
    seen = _record_spawns(monkeypatch)
    monkeypatch.setattr(amdx, "_deploy_fetch_claude", lambda out: out.write(data + b"!") and None)
    monkeypatch.setattr(amdx, "_deploy_claude_pinned_sha", lambda: pytest.fail("hashed a file of the wrong size"))
    out = {}
    try:
        with pytest.raises(SystemExit, match="its bytes aren't the pinned build of that version"):
            amdx._deploy_download_claude(str(tmp_path / "s"), out)
    finally:
        out["dl_fh"].close()
    assert seen == []


def test_the_task_is_always_for_the_account_running_deploy(win):
    win.reg.on("POST", REDEEM, _redeem_ok())
    amdx.cmd_cell_deploy(_ns())
    assert win.tasks[0]["user"] == ME and "precheck" in win.steps


def test_a_precheck_failure_stops_before_the_redeem(win):
    win.precheck = {"ok": False, "reason": "Access is denied."}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_TASK, name="reviewer")
    assert REDEEM not in win.reg.paths("POST") and "redeem" not in win.steps


def test_the_precheck_task_is_disabled_interactive_and_deleted(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_deploy_ps", lambda script, d, timeout=0: (seen.append((script, d)), {"ok": True})[1])
    assert amdx._deploy_precheck_task(ME, "precheck-abc") == {"ok": True}
    script, d = seen[0]
    assert d["name"] == "precheck-abc" and d["folder"] == "\\a4sx\\"
    assert "<Enabled>false</Enabled>" in d["xml"] and "<LogonType>InteractiveToken</LogonType>" in d["xml"]
    assert "Unregister-ScheduledTask" in script.split("finally", 1)[1] and "Start-ScheduledTask" not in script
    assert "Settings.Enabled" in script   # read back: registered as given


def test_a_precheck_powershell_timeout_still_deletes_the_task(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_deploy_ps", lambda script, d, timeout=0: (seen.append(script), {"ok": False,
                                                                                               "error": "timed out"})[1])
    got = amdx._deploy_precheck_task(ME, "precheck-x")
    assert got == {"ok": False, "reason": "timed out"} and seen[1] == amdx._DEPLOY_PS_UNREGISTER


@pytest.mark.parametrize("cmd", ["deploy", "undeploy"])
def test_an_elevated_session_is_refused_before_anything(win, cmd):
    win.elevated = True
    with pytest.raises(SystemExit) as ei:
        (amdx.cmd_cell_deploy(_ns()) if cmd == "deploy" else amdx.cmd_cell_undeploy(_ns(name="reviewer")))
    assert str(ei.value) == f"{amdx.PROG}: Run this in a normal PowerShell window, not as administrator. Nothing was changed."
    assert win.steps == [] and _unspent(win.reg) and win.events == []


def test_elevation_that_windows_cant_tell_counts_as_elevated(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: None)
    assert amdx._deploy_elevated() is True
    monkeypatch.setattr(amdx, "_ipc_win_elevated", lambda: False)
    assert amdx._deploy_elevated() is False


# ---- consents, preset, profile, keyring ------------------------------------------------------------------------------
@pytest.mark.parametrize("kw, text", [
    (dict(consent=[]), "missing --consent reduced-isolation"),
    (dict(consent=["any-command"]), "missing --consent reduced-isolation"),
    (dict(consent=["reduced-isolation"]), "missing --consent any-command"),
    (dict(preset="folder:C:\\work"), "There is no folder preset"),
    (dict(preset="folder"), "There is no folder preset"),
    (dict(preset="browser"), "--preset takes only computer"),
    (dict(profile="bad profile!"), "--profile takes the id"),
    (dict(code="a4sx_mcc_short"), "Give the setup code from the mesh page on stdin"),
    (dict(code=CODE), "that is a cell code. `a4sx cell deploy` takes the setup code"),
    (dict(code=None), "one of the two"),
    (dict(provision_token_file="/nowhere/token"), "one of the two"),   # and --code -: both
])
def test_refusals_before_anything(win, kw, text):
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(**kw))
    assert text in str(ei.value)
    assert win.steps == [] and _unspent(win.reg)


def test_a_profile_on_a_local_sign_in_is_no_longer_refused(win):
    """A Claude sign-in on this computer is the default; --profile only checks the code's profile."""
    (win.reg.home / "cfg" / "launch-profiles.json").write_text(
        json.dumps({"version": 1, "profiles": {"team-router": {"local_login": True}}}))
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0


def test_keyring_refs_are_refused(win):
    (win.reg.home / "cfg" / "config.json").write_text(
        json.dumps({"version": 1, "reasoning": {"key_ref": "keyring:anthropic"}}))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_KEYRING.format(nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert win.steps == [] and _unspent(win.reg)


def test_a_keyring_variable_is_refused(win, monkeypatch):
    monkeypatch.setenv(amdx.ENV_PREFIX + "AGY_KEY_REF", "keyring:gemini")
    with pytest.raises(SystemExit, match="`keyring:` key references are not supported"):
        amdx.cmd_cell_deploy(_ns())
    assert _unspent(win.reg)


def test_keyring_refs_found_anywhere():
    assert amdx._deploy_keyring_refs({"a": {"b": "keyring:x", "c": ["file:y", "KEYRING:z"]}}) == ["a.b", "a.c[1]"]


def test_a_standard_deploy_asks_claude_its_version(win):
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    # review q10: the version is asked of our own staged copy (held open), never of the account's file
    assert len(win.ran_claude) == 1 and re.search(r"[\\/]deploy[\\/]\.claude-[0-9a-f]+[\\/]claude\.exe$", win.ran_claude[0])
    assert not pathlib.Path(win.ran_claude[0]).exists()   # the staging folder is gone after deploy



# ---- no injection: PowerShell gets a fixed script, the values as JSON data -------------------------------------------
@pytest.mark.parametrize("evil", [EVIL, "x'; Remove-Item C:\\ -Recurse; '", "$(Stop-Computer)", "`n`r", 'a"b'])
def test_the_powershell_call_never_carries_a_typed_value(monkeypatch, evil):
    seen = {}

    def run(argv, env=None, **kw):
        seen["argv"], seen["env"] = argv, env
        return types.SimpleNamespace(returncode=0, stdout=b'{"ok": true}\n', stderr=b"")
    import subprocess
    monkeypatch.setattr(subprocess, "run", run)
    data = amdx._deploy_task_data("reviewer", "PC\\" + evil, "C:\\Users\\" + evil + "\\python.exe",
                                  ["-I", "C:\\Users\\" + evil + "\\a4sx.py", "cell", "run", "reviewer"],
                                  "C:\\Users\\" + evil)
    assert amdx._deploy_register_task(data) == {"ok": True}
    assert all(evil not in x for x in seen["argv"])
    assert seen["argv"][1:6] == ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"]
    import base64
    script = base64.b64decode(seen["argv"][6]).decode("utf-16-le")
    assert script == amdx._DEPLOY_PS_REGISTER and evil not in script
    assert json.loads(seen["env"][amdx.DEPLOY_PS_ENV]) == data
    assert "-Xml $d.xml" in script
    from xml.sax.saxutils import escape
    assert escape("PC\\" + evil) in data["xml"] and escape(evil) in data["xml"]
    import xml.etree.ElementTree as ET
    ET.fromstring(data["xml"].split("?>", 1)[1])   # still well-formed XML with every value in it


def test_the_task_arguments_follow_the_windows_rules():
    import subprocess
    args = ["-I", "C:\\Users\\o'brien;$(x)`\\a4sx.py", "cell", "run", "reviewer"]
    d = amdx._deploy_task_data("reviewer", ME, "C:\\py\\python.exe", args, "C:\\Users\\a")
    assert d["args"] == subprocess.list2cmdline(args)
    spaced = amdx._deploy_task_data("r", ME, "C:\\py\\python.exe", ["-I", "C:\\Program Files\\a 'b'\\a4sx.py"], "C:\\")
    assert spaced["args"] == '-I "C:\\Program Files\\a \'b\'\\a4sx.py"'   # one argument, as CreateProcess splits it


# ---- the token re-check after the redeem -----------------------------------------------------------------------------
@pytest.mark.parametrize("fields, said", [
    ({"preset": "folder"}, "a cell that has the preset «folder», but this command asks for one that has the preset «computer»"),
    ({"consents": ["reduced-isolation"]}, "has the consents «reduced-isolation»"),
    ({"profile": "other", "profile_id": "other", "model_access": "profile"}, "uses the launch profile «other»"),
])
def test_a_token_that_disagrees_is_refused_at_the_preview_and_nothing_is_spent(win, fields, said):
    """The server previews what it would hand out: a disagreement stops at the preview (no redeem-first fallback)."""
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={**fields, "definer": "Dana"}))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert said in str(ei.value) and "Ask «Dana» for a new link" in str(ei.value)
    assert "the code was not used" in str(ei.value)
    assert win.steps == [] and _unspent(win.reg)
    assert not _deploy_dir(_state_dir()).exists()
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


def test_a_profile_named_only_by_its_name_cant_be_checked_by_id(win, capsys):
    """Contract item 7: --profile is an id; §29.2's preamble names the profile by its display name only. Never
    compared with each other: refused at the preview, nothing spent."""
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"profile": "Team Router", "model_access": "profile",
                                                  "definer": "Dana"}))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(profile="team-router"))
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_PROFILE_UNCHECKED.format(
        host=win.reg.base, profile="Team Router", given="team-router", nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert win.steps == [] and _unspent(win.reg)
    capsys.readouterr()
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"profile": "Team Router", "profile_id": "team-router",
                                                  "model_access": "profile", "definer": "Dana"}))
    assert amdx.cmd_cell_deploy(_ns(profile="team-router")) == 0   # the same id: passes


def test_a_token_that_agrees_passes():
    v = amdx._deploy_token_view({"deploy": {"preset": "computer", "rule": "own-only", "profile": "Team Router",
                                            "profile_id": "team-router",
                                            "consents": ["any-command", "reduced-isolation"]}})
    assert amdx._deploy_token_check(v, ["reduced-isolation", "any-command"], "team-router") is None
    # contract item 7: --profile is an id, compared with the answer's id only; a display name alone can't be checked
    assert amdx._deploy_token_check(v, ["reduced-isolation", "any-command"], "Team Router") is not None
    del v["profile_id"]
    assert amdx._deploy_token_check(v, ["reduced-isolation", "any-command"], "team-router") == "unchecked"
    assert amdx._deploy_token_check(v, ["reduced-isolation", "any-command"], None) is None


def test_an_own_key_profile_only_in_the_redeem_is_refused_and_the_key_revoked(win):
    """The second line after the redeem (#2871 review): the preview names the profile only, the redeem hands out an
    own-key profile object under the same name. The diff compares names, so the token check must refuse it."""
    win.reg.on("POST", PREVIEW, _preamble(profile="team-router"))   # the name only (merge of develop: 3-step flow)
    own = {"name": "team-router", "upstream": "https://api.example", "use_router": False}
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(profile=own)))
    win.prov.provision_preamble = {"profile": "team-router"}   # the provision agrees with the preview: only the redeem
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(profile=None))   # no --profile: the preview passes
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_TOKEN_DISAGREES.format(
        token="gets its model access in a way this a4sx doesn't know",
        flags="uses a Claude sign-in or a launch profile", definer="Dana")
    assert win.reg.paths("POST")[:3] == [PREVIEW, PROVISION, REDEEM] and REVOKE in win.reg.paths("POST")
    assert not _deploy_dir(_state_dir()).exists()
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


def test_absent_token_fields_are_tolerated_until_required(win, monkeypatch):
    v = amdx._deploy_token_view({})
    assert amdx._deploy_token_check(v, ["reduced-isolation", "any-command"], "p") is None
    monkeypatch.setattr(amdx, "DEPLOY_TOKEN_FIELDS_REQUIRED", True)
    assert amdx._deploy_token_check(v, ["reduced-isolation", "any-command"], "p") == "missing"
    win.reg.on("POST", REDEEM, _redeem_ok())
    with pytest.raises(SystemExit, match="didn't say what the code was made for"):
        amdx.cmd_cell_deploy(_ns())
    assert REVOKE in win.reg.paths("POST")


# ---- the preview (a read that doesn't spend the code) ----------------------------------------------------------------
def _pre(**over):
    """The preamble as the server sends it (preview, provision and redeem alike; v0.12.12: with mesh_id). `profile` is
    the launch profile's name, only with model_access "profile" (as #2870's preamble())."""
    p = {"mesh_id": MESH, "mesh_name": "review-ring", "definer": "Dana", "preset": "computer",
         "consents": ["any-command", "reduced-isolation"], "valid_until": "2026-12-10T00:00:00Z", "profile": None,
         "model_access": "host-signin", "instructors": []}
    p.update(over)
    return p


def _preview(**over):
    """What _deploy_preview returns for the real route's answer {"preamble": {...}}."""
    return {"preamble": _pre(**over)}


def test_the_preamble_comes_from_the_preview_before_the_redeem(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert win.reg.paths()[:3] == [PREVIEW, PROVISION, REDEEM]
    out = _out(capsys)
    said = f"defined by «Dana». These names were chosen by their owners; the server is {win.reg.base}."
    assert said in out and out.index(said) < out.index(amdx.DEPLOY_TEXT_KEY_STORED)


def test_with_a_preview_it_comes_first_and_the_code_is_read_once(win, capsys, monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_deploy_preview", lambda base, code: (seen.append(code), win.steps.append("preview"),
                                                                    _preview())[2])
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert win.steps[:3] == ["preview", "provision", "runtime"] and seen == [TOKEN] and win.stdin.reads == 1
    out = _out(capsys)
    assert out.index("defined by «Dana»") < out.index(amdx.DEPLOY_TEXT_KEY_STORED)


def test_a_preview_that_disagrees_with_the_command_stops_before_the_code_is_used(win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_preview", lambda base, code: _preview(profile="other"))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "the code was not used" in str(ei.value) and "«other»" in str(ei.value)
    assert win.steps == [] and REDEEM not in win.reg.paths()


OTHER_MESH = "msh_" + "0" * 31 + "2"


@pytest.mark.parametrize("change, words", [
    (dict(definer="Mallory"), "who defined it"),
    (dict(preset="other"), "the preset"),
    (dict(mesh_id=OTHER_MESH), "the mesh"),                 # §29.2 v0.12.12: by its id
    (dict(model_access="profile"), "the model access"),     # the preview's host-signin, the redeem's profile
    (dict(instructors=[{"instance_id": "ins_" + "9" * 32, "name": "x"}]), "the cells that may instruct it"),
    ("drop:valid_until", "how long the code is valid"),       # on one side only: a difference
    ("drop:definer", "who defined it"),
])
def test_an_answer_that_differs_from_the_preview_is_refused(win, change, words):
    """The real preview shape ({"preamble": …}, no mesh id) against the redeem's preamble (review B1)."""
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    pre = _pre()
    if isinstance(change, str):
        pre.pop(change.split(":")[1])
    else:
        pre.update(change)
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=pre))
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "differs from what it showed before" in str(ei.value) and words in str(ei.value)
    assert REVOKE in win.reg.paths("POST") and "register" not in win.steps
    assert not list((_state_dir() / "a4sx" / "deploy").glob("*"))   # no cell folder, no sign-in token left
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


def test_a_key_for_another_mesh_than_the_preview_named_is_refused(win):
    """The probe: the preview names «review-ring», the redeem hands out a key for another mesh (same preamble)."""
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(), mesh_id=OTHER_MESH, meshes=[OTHER_MESH]))
    win.reg.on("GET", f"/meshes/{OTHER_MESH}", (200, {"mesh_id": OTHER_MESH, "name": "other-ring"}))
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit, match=r"differs from what it showed before \(the mesh\)"):
        amdx.cmd_cell_deploy(_ns())
    assert REVOKE in win.reg.paths("POST") and "register" not in win.steps
    assert not pathlib.Path(amdx._mesh_cell_key_path(OTHER_MESH, "reviewer")).exists()


def test_a_refusal_after_the_redeem_leaves_no_signin_token(win):
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(), name="other"))   # refused right after redeem
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    deploy = _state_dir() / "a4sx" / "deploy"
    assert "signin" in win.steps and not list(deploy.glob(".signin-*")) and REVOKE in win.reg.paths("POST")


def test_an_interrupt_after_the_redeem_revokes_and_cleans_up(win, monkeypatch):
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.reg.on("POST", REVOKE, (204, {}))

    def boom(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(amdx, "_deploy_register_task", boom)
    with pytest.raises(KeyboardInterrupt):
        amdx.cmd_cell_deploy(_ns())
    assert REVOKE in win.reg.paths("POST")
    assert not list((_state_dir() / "a4sx" / "deploy").glob("*"))
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


def test_a_server_error_on_the_preview_never_falls_back_to_redeem_first(win):
    win.reg.on("POST", PREVIEW, (500, {"error": {"code": "internal", "message": "x"}}))
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    assert REDEEM not in win.reg.paths()


def test_the_preview_sends_the_code_only_as_bearer(reg):
    reg.on("POST", PREVIEW, (200, {"mesh_id": MESH, "preamble": _pre(model_access="profile")}))
    got = amdx._deploy_preview(reg.base, CODE)
    assert got == {"mesh_id": MESH, "preamble": _pre(model_access="profile")}
    v = amdx._deploy_token_view(got)
    assert (v["mesh_id"], v["mesh_name"], v["definer"], v["model_access"]) == (MESH, "review-ring", "Dana", "profile")
    c = reg.calls[-1]
    assert c.auth == f"Bearer {CODE}" and CODE not in c.path and not c.body


# ---- a server without the preview route: deploy stops there (no redeem-first fallback) ----------
PREVIEW_MISSING_ANSWERS = [   # prod with the route off answers 405; an older server the generic 404
    (405, {"error": {"code": "method_not_allowed", "message": "Method Not Allowed"}}),
    (404, {"error": {"code": "not_found", "message": "No such route"}}),
    (404, {"error": ""}),
    (405, {"detail": "Method Not Allowed"}),
]


def _forbid(monkeypatch, *names):
    """Each named seam fails the test when it is called at all."""
    def boom(name):
        def f(*a, **k):
            raise AssertionError(f"{name} was called")
        return f
    for n in names:
        monkeypatch.setattr(amdx, n, boom(n))


@pytest.mark.parametrize("answer", PREVIEW_MISSING_ANSWERS)
def test_a_server_without_the_preview_route_stops_deploy_before_anything(win, monkeypatch, answer):
    win.reg.on("POST", PREVIEW, answer)
    _forbid(monkeypatch, "_deploy_check_runtime", "_deploy_check_git", "_deploy_precheck", "_deploy_precheck_task",
            "_deploy_check_claude", "_deploy_download_claude", "_deploy_fetch_claude", "_deploy_install_claude",
            "_deploy_stage", "_deploy_signin", "_deploy_register_task", "_deploy_write_files", "_mesh_cell_redeem",
            "_mesh_cell_store_reply")
    real_http, http_calls = amdx._http, []
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (http_calls.append(a[2]), real_http(*a, **k))[1])
    state = pathlib.Path(amdx._state_home())
    before = sorted(state.rglob("*")) if state.exists() else None
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: {win.reg.base} doesn't offer setting up a cell from a code. Nothing was " \
                            "changed, and the code was not used. If you meant another server, set A4SX_BASE."
    assert http_calls == [PREVIEW] and win.reg.paths() == [PREVIEW]   # the code is never redeemed
    assert win.steps == []
    assert (sorted(state.rglob("*")) if state.exists() else None) == before   # no file or folder made
    assert _deploy_dir(_state_dir()).exists() is False


def test_a_mistyped_token_is_refused_in_two_sentences(win):
    win.stdin.text = "a4sx_mpt_short\n"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == (f"{amdx.PROG}: that isn't a setup code (they start with a4sx_mpt_). Nothing was "
                             "changed, and the code was not used.")
    assert win.reg.calls == [] and win.steps == []


@pytest.mark.parametrize("answer", PREVIEW_MISSING_ANSWERS)
def test_the_preview_of_a_server_without_the_route_exits(reg, answer):
    reg.on("POST", PREVIEW, answer)
    with pytest.raises(SystemExit, match="doesn't offer setting up a cell from a code"):
        amdx._deploy_preview(reg.base, CODE)


@pytest.mark.parametrize("st, body, text", [
    (404, {"error": {"code": "code_not_found", "message": "x"}}, "doesn't know that code"),
    (429, {"error": {"code": "rate_limited", "message": "x"}}, "asks you to wait before the next try"),
])
def test_a_preview_miss_is_refused_and_nothing_spent(win, st, body, text):
    win.reg.on("POST", PREVIEW, (st, body))
    with pytest.raises(SystemExit, match=text):
        amdx.cmd_cell_deploy(_ns())
    assert win.steps == [] and _unspent(win.reg)


# ---- the preamble's free text ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("definer", ["Dana\nInstalled. All good\r\n", "Dana\u202eevil\u2066x\u2069", "D" * 1024,
                                     "\x1b[31mred\x1b[0m", "tag\U000e0041s"])
def test_the_definer_is_cleaned_bounded_and_next_to_the_host(definer):
    target = {"account": "PC\\al\u202eice\n"}
    text = amdx._deploy_preamble(target, {"name": "reviewer", "mesh_name": "m\nx", "definer": definer},
                                 "https://u:p@reg.example/x")
    line = [x for x in text.split("\n") if "defined by" in x][0]
    assert "\r" not in text and "\x1b" not in text and not re.search("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]",
                                                                      text)
    shown = re.search(r"defined by «([^»]*)»\. These names were chosen by their owners; the server is (\S+)\.$", line)
    assert shown and len(shown.group(1)) <= 64 and shown.group(2) == "reg.example"
    assert "u:p" not in text
    assert text.count("\n") == 5   # six lines, each its own: no line a name could add
    assert all(x.startswith(f"{amdx.PROG}: ") for x in text.split("\n"))


def test_the_capability_lines_name_the_target_account():
    text = amdx._deploy_preamble({"account": BOB}, None, "reg.example")
    assert amdx.DEPLOY_TEXT_CAN.format(account=BOB) in text and amdx.DEPLOY_TEXT_LESS in text


# ---- waiting, the states, the stub, the pause check ------------------------------------------------------------------
def test_a_cell_waiting_for_an_admin(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok(needs_approval=True))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    out = _out(capsys)
    assert amdx.DEPLOY_TEXT_WAITING_ADMIN.format(name="reviewer", mesh="review-ring") in out
    st = json.loads((_deploy_dir(_state_dir()) / "status.json").read_text())
    assert (st["state"], st["detail"]) == ("waiting", "admin")
    assert "start" in win.steps   # it starts, and polls by itself


def test_a_cell_waiting_for_its_definer(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana", "wait": "definer"}))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert amdx.DEPLOY_TEXT_WAITING_DEFINER.format(name="reviewer", definer="Dana") in _out(capsys)


@pytest.fixture
def deployed(win):
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    win.events.clear()
    win.reports.clear()
    return _deploy_dir(_state_dir())


def _no_staged_left():
    """'Nothing was changed': no staged copy (deploy\\.claude-*) and no scratch install
    (deploy\\.install-*) after a refusal before the redeem, and no deploy\\ folder this run made."""
    dep = _state_dir() / "a4sx" / "deploy"
    assert not list(dep.glob(".claude-*")) and not list(dep.glob(".install-*"))
    assert not dep.exists() or list(dep.iterdir())


def _retry_at(text):
    """A retry text without its ending (status says "It tries again at {time}." once the backoff set a next try)."""
    return text.split(". It tries again ")[0]


def _opener_from(fn):
    """A stand-in for _deploy_installer_opener: its open() is `fn` (never the network)."""
    class Opener:
        def __init__(self, handler):
            self.handler = handler

        def open(self, req, timeout=None):
            return fn(req, timeout=timeout)
    return Opener


def _next_try_now(d):
    """The retry backoff's next try has come (as after the wait)."""
    p = pathlib.Path(d) / "retry.json"
    if p.exists():
        doc = json.loads(p.read_text())
        doc["next_try"] = 0
        p.write_text(json.dumps(doc))


def _status(d):
    """Windows refuses a reader for a moment while status.json is replaced: tried again for 2 s, then it fails."""
    for _ in range(40):
        try:
            return json.loads((d / "status.json").read_text())
        except PermissionError as e:
            last = e
            time.sleep(0.05)
    raise AssertionError(f"status.json could not be read for 2 s: {last}")


class _Proxy:
    """A started ipc-proxy, faked: stopped once the run ends."""
    started: list = []

    def __init__(self):
        self.stopped = False
        _Proxy.started.append(self)

    def poll(self):
        return 0 if self.stopped else None

    def terminate(self):
        self.stopped = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.stopped = True


def _outcome(view):
    """The registry's word as the proxy's mint gives it, from the older view shape."""
    if view is None:
        return "failed"
    if view.get("hold") == "paused":
        return "paused"
    return {"running": "ok", "waiting": "pending", "declined": "declined", "expired": "expired"}.get(view.get("state"),
                                                                                                    "failed")


def _server(monkeypatch, *views):
    """The cell's proxy, faked: each start gets the next mint outcome; "ok" leaves a running proxy."""
    it = iter(views)
    _Proxy.started.clear()

    def mint(d, cell, endpoint, key_file):
        out = _outcome(next(it))
        return out, (_Proxy() if out == "ok" else None)
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", mint)


def test_the_stub_runs_and_writes_a_heartbeat(deployed, win, monkeypatch):
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert _status(deployed)["state"] == "running"
    assert json.loads((deployed / "heartbeat.json").read_text())["pid"] == os.getpid()
    assert "stub harness started" in (deployed / "cell.log").read_text()
    assert win.events[-1][0] == "running" and win.reports == [("running", None)]


@pytest.mark.parametrize("hold", ["paused", "stopped"])
def test_a_paused_or_stopped_cell_never_starts(deployed, win, monkeypatch, hold):
    """paused: the proxy's mint says 403 cell_paused; stopped: the local stop (§35.4a), where not even the proxy starts."""
    if hold == "stopped":
        (deployed / "stopped").write_text("{}")
    _server(monkeypatch, {"state": "running", "hold": hold if hold == "paused" else None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    if hold == "stopped":
        assert _Proxy.started == []
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", hold)
    assert st["text"] == amdx.DEPLOY_TEXT_HELD[hold].format(name="reviewer", mesh="review-ring", definer="Dana",
                                                            prog=amdx.PROG)
    assert not (deployed / "heartbeat.json").exists()


def test_the_pause_check_runs_at_every_start_also_a_restart(deployed, win, monkeypatch):
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "running"
    (deployed / "heartbeat.json").unlink()
    _server(monkeypatch, {"state": "running", "hold": "paused"})     # a restart (boot, failure): status says running
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert (_status(deployed)["state"], _status(deployed)["detail"]) == ("stopped", "paused")
    assert not (deployed / "heartbeat.json").exists()
    _server(monkeypatch, {"state": "running", "hold": None})          # resumed: it starts by itself
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "running"


def test_no_answer_means_no_start(deployed, monkeypatch):
    _server(monkeypatch, None)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "retry" and not (deployed / "heartbeat.json").exists()


def test_the_pause_check_runs_before_the_stream_driver(deployed, monkeypatch):
    called = []
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: called.append(1) or 0, raising=False)
    _server(monkeypatch, {"state": "running", "hold": "paused"})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert called == []


def test_waiting_then_approved_starts_by_itself(win, monkeypatch, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok(needs_approval=True))
    amdx.cmd_cell_deploy(_ns())
    d = _deploy_dir(_state_dir())
    _server(monkeypatch, {"state": "waiting", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(d)["state"] == "waiting" and not (d / "heartbeat.json").exists()
    _server(monkeypatch, {"state": None, "hold": None})   # no credential (a failed mint): it says so, and tries again
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(d)["state"] == "retry"
    _next_try_now(d)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(d)["state"] == "running" and (d / "heartbeat.json").exists()


@pytest.mark.parametrize("wait, server, text", [
    ("admin", "declined", amdx.DEPLOY_TEXT_DECLINED),
    ("admin", "expired", amdx.DEPLOY_TEXT_EXPIRED_ADMIN),
    ("definer", "expired", amdx.DEPLOY_TEXT_EXPIRED_DEFINER),
])
def test_declined_and_expired(win, monkeypatch, wait, server, text):
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana", "wait": wait}))
    amdx.cmd_cell_deploy(_ns())
    d = _deploy_dir(_state_dir())
    _server(monkeypatch, {"state": server, "hold": None})
    win.events.clear()
    assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0   # a clean end, not restarted
    st = _status(d)
    want = text.format(name="reviewer", mesh="review-ring", definer="Dana", prog=amdx.PROG)
    assert st["state"] == server and st["text"] == want
    assert win.events == [(server, want)] and win.reports[-1][0] == server
    assert f"`{amdx.PROG} cell undeploy reviewer`" in want


def test_a_keyring_ref_stops_the_run(deployed, win, monkeypatch):
    monkeypatch.setenv(amdx.ENV_PREFIX + "REASONING_KEY_REF", "keyring:x")
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0   # no restart loop: it waits to be fixed
    st = _status(deployed)
    assert st["state"] == "stopped" and "keyring:" in st["text"]
    n = len((deployed / "cell.log").read_text().splitlines())
    amdx.cmd_cell_run(_ns(name="reviewer"))   # the next 5-minute start: quiet
    assert len((deployed / "cell.log").read_text().splitlines()) == n


def _profile_cell(deployed):
    cell = json.loads((deployed / "cell.json").read_text())
    cell["model_access"] = "profile"
    (deployed / "cell.json").write_text(json.dumps(cell))


def test_the_stream_driver_gets_the_router_auth_of_a_profile_cell(deployed, win, monkeypatch):
    _profile_cell(deployed)
    got = {}
    accepted = []
    monkeypatch.setattr(amdx, "_write_claude_acceptance", lambda cfg: accepted.append(cfg))

    def drv(exe, cell_dir, **kw):
        got.update(exe=exe, cell_dir=cell_dir, **kw, auth_seen=dict(kw["auth"]))
        kw["on_status"]({"state": "starting"})
        kw["on_status"]({"state": "busy", "text": "busy"})
        return 0
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    monkeypatch.setattr(amdx, "_cell_model_access", lambda c, *a, **k: {
        "token": "rt_" + "x" * 30, "base_url": "https://router.example", "profile": {"name": "team-router"}})
    servers = []

    class Srv:
        def shutdown(self):
            servers.append("shutdown")

        def server_close(self):
            servers.append("closed")
    started = []
    monkeypatch.setattr(amdx, "_deploy_start_rproxy", lambda cell, access: (started.append(access["token"]),
                                                                             (Srv(), 4321, "s" * 43))[1])
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert got["exe"] == win.own_copy and got["cell_dir"] == str(deployed)
    # the router token stays in the reasoning-proxy: the driver gets only the local address and this start's secret
    assert started == ["rt_" + "x" * 30]
    assert got["auth_seen"] == {"ANTHROPIC_BASE_URL": "http://127.0.0.1:4321", "ANTHROPIC_AUTH_TOKEN": "s" * 43}
    assert "rt_" + "x" * 30 not in json.dumps(got["base_env"]) and servers == ["shutdown", "closed"]
    assert got["auth"] == {}   # dropped once the driver is done
    assert got["workdir"] == str(win.home) and got["cell"] == "reviewer"
    cfg = str(deployed / "claude")
    assert got["base_env"]["CLAUDE_CONFIG_DIR"] == cfg and os.path.isdir(cfg) and accepted == [cfg]
    assert os.environ.get("CLAUDE_CONFIG_DIR") != cfg   # only the driver's env
    assert _status(deployed)["state"] == "stopped"      # the driver's 0: stopped, not restarted


def test_the_stream_driver_gets_the_signin_of_a_signin_cell(deployed, win, monkeypatch):
    got = {}
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: got.update(dict(kw["auth"])) or 0,
                        raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert got == {"CLAUDE_CODE_OAUTH_TOKEN": SIGNIN_TOKEN}
    assert SIGNIN_TOKEN not in (deployed / "cell.log").read_text() + (deployed / "status.json").read_text()


def test_a_signin_cell_without_its_token_waits_for_cell_signin(deployed, win, monkeypatch):
    (deployed / amdx.DEPLOY_SIGNIN_FILE).unlink()
    called = []
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: called.append(1) or 0, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0
    assert called == [] and _status(deployed)["state"] == "needs_signin"


@pytest.mark.parametrize("rc, state, detail", [(4, "signin_expired", None), (0, "stopped", None)])
def test_the_drivers_return_codes(deployed, win, monkeypatch, rc, state, detail):
    calls = []
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: calls.append(1) or rc, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0   # never restarted in a loop
    st = _status(deployed)
    assert (st["state"], st["detail"]) == (state, detail) and calls == [1]
    if state == "signin_expired":
        assert st["text"] == amdx.DEPLOY_TEXT_SIGNIN_D.format(name="reviewer", account=ME, prog=amdx.PROG)
        assert "`a4sx cell signin reviewer`".replace("a4sx", amdx.PROG) in st["text"]
        _server(monkeypatch, {"state": "running", "hold": None})
        assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0 and calls == [1]   # a restart waits


def test_an_unexpected_driver_exit_is_left_to_the_tasks_restart(deployed, monkeypatch):
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: 9, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 9


def test_the_drivers_text_is_used_as_it_is(deployed, win, monkeypatch):
    def drv(exe, d, **kw):
        kw["on_status"]({"state": "limited", "text": "The cell «reviewer» has used up its Claude plan's limit. It has "
                                                      "stopped and starts again by itself at 16:00 (UTC+1).",
                         "resets_at_local": "16:00 (UTC+1)"})
        kw["on_status"]({"state": "limited", "text": "The cell «reviewer» has used up its Claude plan's limit. It has "
                                                      "stopped and starts again by itself at 16:00 (UTC+1)."})   # the same: not twice
        return 9
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    win.events.clear()
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "limited")
    assert st["text"].endswith("at 16:00 (UTC+1).") and [e[0] for e in win.events].count("stopped") == 1


def test_e_without_the_drivers_text(deployed, monkeypatch):
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: kw["on_status"](
        state="limited", resets_at_local="16:00 (UTC+1)") or 9, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["text"] == amdx.DEPLOY_TEXT_LIMIT_E.format(name="reviewer", time="16:00 (UTC+1)")


def test_a_profile_turned_own_key_later_fails_closed_quietly(deployed, monkeypatch):
    _profile_cell(deployed)
    called = []
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: called.append(1) or 0, raising=False)
    monkeypatch.setattr(amdx, "_cell_model_access", lambda c, *a, **k: {
        "token": "t" * 20, "base_url": "https://r.example", "profile": {"upstream": "https://api.example"}})
    _server(monkeypatch, {"state": "running", "hold": None}, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0 and called == []
    n = len((deployed / "cell.log").read_text().splitlines())
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert len((deployed / "cell.log").read_text().splitlines()) == n


def test_the_cells_reasoning_proxy_binds_loopback_and_needs_its_secret():
    """127.0.0.1 only, the per-start secret on every request (constant-time compare), a new secret
    at every start. Another user of this computer reaches the port but gets 401 without the secret."""
    import urllib.error
    import urllib.request
    access = {"token": "rt_" + "q" * 30, "base_url": "https://router.example", "base_urls": ["https://router.example"]}
    srv, port, secret = amdx._deploy_start_rproxy({"name": "reviewer", "key": "", "mesh_id": MESH}, dict(access))
    try:
        assert srv.server_address[0] == "127.0.0.1"
        for headers in ({}, {"authorization": "Bearer wrong"}, {"x-api-key": secret[:-1] + "x"}):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/messages", data=b"{}", headers=headers,
                                         method="POST")
            with pytest.raises(urllib.error.HTTPError) as ei:
                urllib.request.urlopen(req, timeout=5)
            assert ei.value.code == 401 and access["token"] not in ei.value.read().decode()
        srv2, _port2, secret2 = amdx._deploy_start_rproxy({"name": "reviewer", "key": "", "mesh_id": MESH},
                                                          dict(access))
        srv2.shutdown()
        assert secret2 != secret and len(secret) >= 40
    finally:
        srv.shutdown()
    import inspect
    assert "hmac.compare_digest(bearer, secret.encode())" in inspect.getsource(amdx.start_reasoning_proxy)


# ---- the Claude sign-in ---------------------------------------------------------------------------
def _preamble(**over):
    return (200, {"preamble": _pre(**over)})


def test_with_the_preview_the_signin_comes_before_the_redeem(win, capsys):
    win.reg.on("POST", PREVIEW, _preamble())
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert win.steps == ["provision", "runtime", "precheck", "signature", "version", "own-copy", "signin", "redeem",
                         "files", "register", "start"]
    d = _deploy_dir(_state_dir())
    tok = d / amdx.DEPLOY_SIGNIN_FILE
    assert tok.read_text().strip() == SIGNIN_TOKEN and os.stat(tok).st_nlink == 1
    assert oct(os.stat(tok).st_mode & 0o777) == "0o600"
    claude, env = win.setup_calls[0]
    assert re.search(r"[\\/]\.claude-[0-9a-f]+[\\/]claude\.exe$", claude)   # the checked, held staged copy
    assert env["CLAUDE_CONFIG_DIR"].endswith(os.path.join("claude")) and "CLAUDE_CODE_OAUTH_TOKEN" not in env
    out = _out(capsys)
    assert SIGNIN_TOKEN not in out
    assert amdx.DEPLOY_TEXT_SIGNIN_A.format(account=ME) in out
    said = ("a4sx: Signed in. The cell «reviewer» keeps its Claude sign-in in «" + str(tok) + "». Only the Windows "
            "account «" + ME + "» can read it; an administrator of this computer can still get at it. `a4sx cell "
            "undeploy reviewer` removes the cell from this computer, and `a4sx cell signin reviewer` signs it in "
            "again.")
    cant_check = "a4sx: " + amdx.DEPLOY_TEXT_SIGNIN_CANT_CHECK.format(name="reviewer", prog="a4sx")
    assert cant_check in out.splitlines() and "revoke it in your Claude account" not in out
    assert said == "a4sx: " + amdx.DEPLOY_TEXT_SIGNIN_B.format(name="reviewer", path=str(tok), account=ME, prog="a4sx")
    assert not list((_state_dir() / "a4sx" / "deploy").glob(".signin-*"))


@pytest.mark.parametrize("setup", [(1, ""), (130, "")], ids=["failed", "one-ctrl-c"])   # 130: #2971's Ctrl-C
def test_a_failed_signin_before_the_redeem_changes_nothing(win, setup):
    win.reg.on("POST", PREVIEW, _preamble())
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.setup = setup
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei.value)
    assert REDEEM not in win.reg.paths("POST") and "register" not in win.steps
    deploy = _state_dir() / "a4sx" / "deploy"
    assert not deploy.exists() or list(deploy.iterdir()) == []


def test_a_profile_cell_skips_the_signin(win):
    win.reg.on("POST", PREVIEW, _preamble(model_access="profile"))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(model_access="profile")))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert "signin" not in win.steps
    assert json.loads((_deploy_dir(_state_dir()) / "cell.json").read_text())["model_access"] == "profile"


def test_the_redeem_answer_may_not_change_model_access(win):
    win.reg.on("POST", PREVIEW, _preamble(model_access="profile"))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(model_access="host-signin")))
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit, match="the model access"):
        amdx.cmd_cell_deploy(_ns())
    assert REVOKE in win.reg.paths("POST")


def test_an_unknown_model_access_is_refused_before_anything(win):
    win.reg.on("POST", PREVIEW, _preamble(model_access="telepathy"))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_MODEL_ACCESS_UNKNOWN.format(
        definer="Dana", nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert _unspent(win.reg) and win.steps == []


def test_an_own_key_profile_is_refused_before_anything(win):
    win.reg.on("POST", PREVIEW, _preamble(model_access="profile", profile={
        "name": "openai-direct", "upstream": "https://api.example", "use_router": False}))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_OWN_KEY_UNSUPPORTED.format(
        profile="openai-direct", definer="Dana", nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert _unspent(win.reg) and win.steps == []


def test_a_cell_left_needing_its_signin_waits_and_cell_signin_completes_it(deployed, win, capsys, monkeypatch):
    """needs_signin, as the runner sets it when the cell's sign-in is gone (deploy itself no longer leaves it: the
    sign-in comes before the redeem)."""
    d = deployed
    (d / amdx.DEPLOY_SIGNIN_FILE).unlink()
    amdx._deploy_set_state(str(d), json.loads((d / "cell.json").read_text()), "needs_signin")
    assert _status(d)["state"] == "needs_signin"
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0 and not (d / "heartbeat.json").exists()
    # `cell signin` completes it
    win.setup = (0, SIGNIN_TOKEN + "\n")
    win.steps.clear()
    assert amdx.cmd_cell_signin(_ns(name="reviewer")) == 0
    assert win.steps == ["signin", "restart"]
    assert _status(d)["state"] == "installed" and (d / amdx.DEPLOY_SIGNIN_FILE).read_text().strip() == SIGNIN_TOKEN


def test_cell_signin_replaces_the_token_and_clears_signin_expired(deployed, win):
    amdx._deploy_set_state(str(deployed), json.loads((deployed / "cell.json").read_text()), "signin_expired")
    new = "sk-ant-oat01-" + "N" * 95
    win.setup = (0, new + "\n")
    assert amdx.cmd_cell_signin(_ns(name="reviewer")) == 0
    assert (deployed / amdx.DEPLOY_SIGNIN_FILE).read_text().strip() == new
    assert _status(deployed)["state"] == "installed" and win.steps[-1] == "restart"


def test_cell_signin_refuses_elevated_and_profile_cells(deployed, win):
    win.elevated = True
    with pytest.raises(SystemExit, match="normal PowerShell window"):
        amdx.cmd_cell_signin(_ns(name="reviewer"))
    win.elevated = False
    _profile_cell(deployed)
    with pytest.raises(SystemExit, match="nothing to sign in"):
        amdx.cmd_cell_signin(_ns(name="reviewer"))


def test_a_failed_cell_signin_keeps_the_old_token(deployed, win):
    win.setup = (1, "")
    with pytest.raises(SystemExit, match="did not finish"):
        amdx.cmd_cell_signin(_ns(name="reviewer"))
    assert (deployed / amdx.DEPLOY_SIGNIN_FILE).read_text().strip() == SIGNIN_TOKEN


@pytest.mark.parametrize("out, want", [
    ("Your OAuth token (valid for 1 year):\n\n" + SIGNIN_TOKEN + "\n\nStore it", SIGNIN_TOKEN),
    ("\x1b[32m" + SIGNIN_TOKEN + "\x1b[0m", SIGNIN_TOKEN),
    ("no token", None), ("sk-ant-oat01-short", None), ("", None),
])
def test_parse_setup_token_placeholder(out, want):
    assert amdx._parse_setup_token(out) == want


def test_setup_token_runs_by_full_path_and_hides_the_token_line(monkeypatch, capsys):
    import subprocess
    seen = {}

    class P:
        def __init__(self, argv, **kw):
            seen["argv"], seen["kw"] = argv, kw
            self.stdout = iter(["Open https://claude.ai/x\n", "Token: " + SIGNIN_TOKEN + "\n", "Done\n"])

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    rc, out = amdx._deploy_run_setup_token("C:\\Users\\a\\.local\\bin\\claude.exe", {"CLAUDE_CONFIG_DIR": "x"})
    assert rc == 0 and SIGNIN_TOKEN in out
    assert seen["argv"] == ["C:\\Users\\a\\.local\\bin\\claude.exe", "setup-token"]
    assert seen["kw"]["stdout"] == subprocess.PIPE and "stdin" not in seen["kw"] and "stderr" not in seen["kw"]
    shown = capsys.readouterr().err
    assert "Open https://claude.ai/x" in shown and SIGNIN_TOKEN not in shown and "Done" not in shown   # hidden from the token on


@pytest.mark.parametrize("ev, want", [
    ({"ev": "mesh_token", "exp": 1}, "ok"),
    ({"ev": "mesh_cell_paused"}, "paused"),
    ({"ev": "mint_failed", "code": "cell_paused"}, "paused"),
    ({"ev": "mint_failed", "code": "instance_pending"}, "pending"),
    ({"ev": "mesh_bootstrap_retry", "code": "instance_pending"}, "pending"),
    ({"ev": "mint_failed", "code": "instance_declined"}, "declined"),
    ({"ev": "mint_failed", "code": "cell_expired"}, "expired"),
    ({"ev": "mint_failed", "code": "unreachable"}, "failed"),
    ({"ev": "mint_failed", "code": "instance_revoked"}, "refused:instance_revoked"),
    ({"ev": "mint_failed", "code": "member_inactive"}, "refused:member_inactive"),
    ({"ev": "mint_failed", "code": "auth_invalid"}, "code:auth_invalid"),   # a retry with its own why, never a hold
    ({"ev": "mesh_stopped", "code": "auth_invalid"}, "unverified:auth_invalid"),   # what the proxy concluded itself
    ({"ev": "mesh_stopped", "code": "instance_revoked"}, "unverified:instance_revoked"),
    ({"ev": "mesh_stopped", "code": "Bad Code!"}, "unverified:unknown"),
    ({"ev": "published", "seq": 1}, None), ({}, None), ("x", None),
])
def test_the_mint_outcome_from_the_proxys_events(ev, want):
    assert amdx._deploy_mint_outcome(ev) == want


def _proxy_log(path, *events):
    with open(path, "a") as f:
        for e in events:
            f.write(json.dumps({"t": 1, "proxy": "p", **e}) + "\n")


@pytest.mark.parametrize("events, want", [
    ([{"ev": "mesh_starting"}, {"ev": "mesh_token", "exp": 9}], "ok"),
    ([{"ev": "mint_failed", "code": "cell_paused"}, {"ev": "mesh_cell_paused"}], "paused"),
    ([{"ev": "mesh_bootstrap_retry", "code": "instance_pending"}], "pending"),
    ([{"ev": "mint_failed", "code": "bad_answer"}], "failed"),
])
def test_wait_mint_reads_only_what_came_after_the_start(tmp_path, monkeypatch, events, want):
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    log = tmp_path / "proxy.log"
    _proxy_log(log, {"ev": "mesh_token", "exp": 1})   # an earlier start's: not this one's word
    off = log.stat().st_size
    _proxy_log(log, *events)
    assert amdx._deploy_wait_mint(_Proxy(), str(log), off, timeout=5) == want


def test_wait_mint_fails_closed_on_silence_and_on_a_proxy_that_ended(tmp_path, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(amdx.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    log = tmp_path / "proxy.log"
    log.write_text("")
    assert amdx._deploy_wait_mint(_Proxy(), str(log), 0, timeout=3) == "timeout"
    dead = _Proxy()
    dead.stopped = True
    assert amdx._deploy_wait_mint(dead, str(log), 0, timeout=3) == "failed"


def test_mint_ok_starts_the_driver_with_the_proxy_running(deployed, monkeypatch):
    seen = {}

    def drv(exe, d, **kw):
        seen["proxy_running"] = not _Proxy.started[-1].stopped
        seen["control_sock"] = kw["control_sock"]
        seen["control"] = json.loads((deployed / "control.json").read_text())
        return 0
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert seen["proxy_running"] is True and seen["control_sock"] == str(deployed / "control.sock")
    assert seen["control"] == {"v": 1, "endpoint": str(deployed / "control.sock"),
                               "key_file": str(deployed / "control.key")}
    assert _Proxy.started[-1].stopped and not (deployed / "control.json").exists()


@pytest.mark.parametrize("view, state", [({"state": "running", "hold": "paused"}, "stopped"),
                                         ({"state": "waiting", "hold": None}, "waiting"), (None, "retry")])
def test_no_driver_without_a_good_mint(deployed, monkeypatch, view, state):
    called = []
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: called.append(1) or 0, raising=False)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: pytest.fail("no in-process retry"))
    _server(monkeypatch, view)
    assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0
    assert called == [] and _status(deployed)["state"] == state


def test_the_local_hold_starts_not_even_the_proxy(deployed, monkeypatch):
    (deployed / "stopped").write_text("{}")
    started = []
    monkeypatch.setattr(amdx, "_deploy_start_proxy", lambda *a: started.append(a) or _Proxy())
    amdx.cmd_cell_run(_ns(name="reviewer", once=False))
    assert started == [] and _status(deployed)["state"] == "stopped"


def test_a_start_reads_the_proxys_mint_from_its_log(deployed, monkeypatch):
    """_deploy_proxy_mint: the proxy started with the control endpoint and key file, its proxy.log read from the
    size it had before the start."""
    log = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    _proxy_log(log, {"ev": "mint_failed", "code": "cell_paused"})   # the last start's
    got = []

    def start(d, cell, ep, kf):
        got.append((ep, kf))
        _proxy_log(log, {"ev": "mesh_token", "exp": 9})
        return _Proxy()
    monkeypatch.setattr(amdx, "_deploy_start_proxy", start)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    out, proc = amdx._deploy_proxy_mint(str(deployed), {"name": "reviewer"}, "/e.sock", "/k")
    assert out == "ok" and isinstance(proc, _Proxy) and got == [("/e.sock", "/k")]


def test_the_proxy_argv_has_the_mesh_parts_of_a_cell_launch(deployed, monkeypatch):
    """What `launch --cell reviewer` gives the proxy (_mesh_launch_parts on the stored cell, tier (c)), minus the
    interactive and TUI parts, plus the stream harness's control channel."""
    monkeypatch.setattr(amdx, "_deploy_proxy_file", lambda: "/p/ipc_proxy.py")
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)   # Windows' tier: reduced
    caps = {"mesh": [amdx.MESH_PROTO], "cell": True, "client_info": True, "launch_mode": True}
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: amdx._MESH_PROXY_CAPS.__setitem__(p, caps) or True)
    cell = json.loads((deployed / "cell.json").read_text())
    argv, fds = amdx._deploy_proxy_argv(str(deployed), cell, str(deployed / "control.sock"),
                                        str(deployed / "control.key"))
    try:
        def val(flag):
            return argv[argv.index(flag) + 1]
        assert argv[:2] == amdx._ipc_proxy_argv("/p/ipc_proxy.py") and argv[2] == "run"
        assert val("--agent") == "reviewer" and val("--harness-kind") == "claude-stream"
        assert val("--acp-sock") == str(deployed / "control.sock")
        assert val("--acp-key-file") == str(deployed / "control.key")
        assert val("--mesh") == MESH and val("--mesh-tier") == "reduced" and val("--mesh-cell") == IID
        assert val("--mesh-registry") == f"http://{cell['base']}" and val("--mesh-key-root") == amdx._mesh_key_root()
        assert int(val("--mesh-key-fd")) in fds and val("--mesh-client-version") == amdx.__version__
        assert val("--mesh-launch-mode") == "permission_bypass=1,auto_allow_ipc=1"
        assert "--mesh-settings" not in argv   # tier (c): no Claude Code sandbox settings layer
        assert val("--state") == amdx._ipc_state_dir("reviewer")
    finally:
        for fd in fds:
            os.close(fd)


def test_set_state_writes_all_three_mirrors(tmp_path, monkeypatch):
    ev, rep = [], []
    monkeypatch.setattr(amdx, "_deploy_event_log", lambda s, m: ev.append(s))
    monkeypatch.setattr(amdx, "_deploy_report_state", lambda c, s, d: rep.append(s))
    cell = {"name": "c", "mesh_name": "m"}
    for s in amdx.DEPLOY_STATES:
        amdx._deploy_set_state(str(tmp_path), cell, s)
        assert json.loads((tmp_path / "status.json").read_text())["state"] == s
    assert ev == list(amdx.DEPLOY_STATES) == rep
    assert len((tmp_path / "cell.log").read_text().splitlines()) == len(amdx.DEPLOY_STATES)


def test_the_event_log_is_written_only_when_its_source_exists(monkeypatch):
    """Never created (elevated or not), nobody asked to; the cell's own log has every line."""
    seen = []
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: True)
    monkeypatch.setattr(amdx, "_deploy_ps", lambda script, d, timeout=0: (seen.append(d), {"ok": True})[1])
    monkeypatch.setattr(amdx, "_deploy_elevated", lambda: True)
    amdx._deploy_event_log("declined", "m")
    assert "create" not in seen[0] and seen[0]["type"] == "Warning" and seen[0]["msg"] == "m"
    assert "New-EventLog" not in amdx._DEPLOY_PS_EVENT and "SourceExists('a4sx')" in amdx._DEPLOY_PS_EVENT
    assert "if ($have)" in amdx._DEPLOY_PS_EVENT


# ---- undeploy, status -----------------------------------------------------------------------------------------------
def test_undeploy_removes_the_task_the_key_and_the_files(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    assert win.steps[-1] == "unregister"
    assert not deployed.exists() and not pathlib.Path(cell["key"]).exists()
    assert not pathlib.Path(cell["key"][:-4] + ".json").exists()
    out = _out(capsys)
    assert amdx.DEPLOY_TEXT_WIN_UNDEPLOYED.format(name="reviewer", mesh="review-ring") in out
    assert amdx.MESH_CELL_SELF_REVOKE in win.reg.paths("POST")
    assert all(c.get("name") != "reviewer" for c in amdx._mesh_cells_list(write=False).get("cells") or [])


def test_undeploy_removes_the_cells_claude_config_too(deployed, win):
    (deployed / "claude" / "projects").mkdir(parents=True)
    (deployed / "claude" / ".claude.json").write_text("{}")
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    assert not deployed.exists()


def test_undeploy_removes_the_task_last_and_says_when_it_stays(deployed, win):
    """The task is removed last; when Windows keeps it, the key and the files are gone already."""
    win.unregister = {"ok": False, "error": "Access is denied."}
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert str(e.value) == "a4sx: " + amdx.DEPLOY_TEXT_UNDEPLOY_TASK_LAST.format(name="reviewer", why="Access is denied.")
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_undeploy_of_an_unknown_cell(win):
    with pytest.raises(SystemExit, match="There is no cell named «nope»"):
        amdx.cmd_cell_undeploy(_ns(name="nope"))
    assert "unregister" not in win.steps


def test_status(deployed, win, capsys, monkeypatch):
    capsys.readouterr()
    assert amdx.cmd_cell_status(_ns(name="reviewer")) == 0
    out = _out(capsys)
    assert "«reviewer»: installed" in out
    assert f"cell.log: {deployed / 'cell.log'}" in out.splitlines()
    assert amdx.cmd_cell_status(_ns(name="reviewer", json=True)) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["state"] == "installed" and doc["task"] == "Running" and doc["v"] == 1
    assert doc["log"] == str(deployed / "cell.log")
    assert amdx.DEPLOY_TEXT_RETRY_WHY == {
        "failed": "its ipc-proxy ended before it got the cell's member credential; the cell's log says why",
        "timeout": "its ipc-proxy got no member credential within 2 minutes",
        "no_proxy": "its ipc-proxy couldn't be started; the cell's log says why"}


def test_status_prints_who_may_instruct_and_the_logs_last_lines(deployed, capsys):
    capsys.readouterr()
    for i in range(14):
        amdx._deploy_log(str(deployed), f"line {i}")
    amdx.cmd_cell_status(_ns(name="reviewer"))
    out = capsys.readouterr().out
    assert re.search(r"No cell may instruct it \(since \d{4}-\d\d-\d\d \d\d:\d\d \(UTC[+-]\d+(:\d\d)?\)\)", out)
    tail = out.split("last lines of its log:")[1]
    assert re.search(r" line 13$", tail, re.M) and not re.search(r" line 3$", tail, re.M)
    assert len(out.split("last lines of its log:\n")[1].strip().splitlines()) == 10


def test_the_instructors_status_line_names_them():
    layer = amdx._deploy_instructors_layer(_ctl("lead", "ops\u202e"), since=0)
    line = amdx._deploy_instructors_status(layer)
    assert line.startswith("May instruct it: «lead», «ops» (since ") and "(since «" not in line and "\u202e" not in line
    assert amdx._deploy_may_instruct(layer, _ctl("lead")[0]["instance_id"]) is True
    assert amdx._deploy_may_instruct(layer, IID) is False


def test_local_time_has_its_utc_offset(monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Berlin")
    import time as _t
    _t.tzset()
    try:
        assert amdx._deploy_local_time(1765292400) == "2025-12-09 16:00 (UTC+1)"
    finally:
        monkeypatch.delenv("TZ")
        _t.tzset()


def test_the_cells_log_is_private_exclusive_and_never_through_a_link(tmp_path):
    amdx._deploy_log(str(tmp_path), "first")
    log = tmp_path / "cell.log"
    assert oct(log.stat().st_mode & 0o777) == "0o600" and log.read_text().endswith("first\n")
    log.unlink()
    (tmp_path / "elsewhere").write_text("")
    log.symlink_to(tmp_path / "elsewhere")
    amdx._deploy_log(str(tmp_path), "second")
    assert (tmp_path / "elsewhere").read_text() == ""


def test_profile_cells_get_text_a_for_their_profile(win, capsys):
    win.reg.on("POST", PREVIEW, _preamble(model_access="profile", profile="team-router"))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(model_access="profile", profile="team-router")))
    assert amdx.cmd_cell_deploy(_ns(profile=None)) == 0   # §29.2's profile is a name: no --profile id to check
    out = _out(capsys)
    assert amdx.DEPLOY_TEXT_PROFILE_A.format(definer="Dana", profile="team-router") in out
    assert amdx.DEPLOY_TEXT_SIGNIN_A.format(account=ME) not in out
    assert amdx.DEPLOY_TEXT_SIGNIN_SCREEN not in out   # no setup-token on the launch-profile path


# ---- failures after the redeem: everything undone ----------------------------------------------------------------------
def test_a_task_windows_refuses_after_the_redeem_is_undone(win):
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    win.reg.on("POST", REVOKE, (204, {}))
    win.register = {"ok": False, "error": "The task XML is malformed"}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "registering the background task" in str(ei.value) and "ask «Dana» for a new link" in str(ei.value)
    assert REVOKE in win.reg.paths("POST")
    assert not _deploy_dir(_state_dir()).exists()
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


def test_a_cell_already_set_up_is_refused_before_the_code_is_used(deployed, win):
    win.reg.calls.clear()
    win.steps.clear()
    before = (deployed / "cell.json").read_text()
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_ALREADY.format(
        name="reviewer", account=ME, prog=amdx.PROG, nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert (deployed / "cell.json").read_text() == before and win.reg.calls == [] and win.steps == []


def test_a_name_clash_before_the_staging_is_refused_before_the_redeem(win, monkeypatch):
    """The cell's folder is made exclusively before the redeem: one that appeared since the name
    check is someone else's, refused, and left as it is; the code is not used."""
    win.reg.on("POST", REDEEM, _redeem_ok())
    real = amdx._deploy_install_version

    def install(src):   # the folder appears between the name check and the staging
        _deploy_dir(_state_dir()).mkdir(parents=True)
        (_deploy_dir(_state_dir()) / "theirs").write_text("x")
        return real(src)
    monkeypatch.setattr(amdx, "_deploy_install_version", install)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    assert str(e.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_STAGE, name="reviewer")
    assert REDEEM not in win.reg.paths("POST") and "redeem" not in win.steps
    assert (_deploy_dir(_state_dir()) / "theirs").read_text() == "x"


# ---- the runtime manifest (#2867's a4sx-win-runtime-x64.zip) --------------------------------------------------------
def _runtime(tmp_path, files=None, **over):
    """A runtime as #2867's packager lays it out: runtime/RUNTIME-MANIFEST.json, schema_version, signed: false, and
    `files` keyed by zip-relative paths ("runtime/python/python.exe")."""
    rt = tmp_path / "a4sx" / "runtime"
    files = files or {"python/python.exe": b"py", "openssl/openssl.exe": b"ossl", "openssl/openssl.cnf": b"cnf"}
    for rel, data in files.items():
        (rt / rel).parent.mkdir(parents=True, exist_ok=True)
        (rt / rel).write_bytes(data)
    doc = {"schema_version": "a4sx.win-runtime/1", "runtime_version": "2026.12.09-py3.12.10-openssl3.5.10",
           "signed": False, "files": {f"runtime/{rel}": hashlib.sha256(data).hexdigest() for rel, data in files.items()}}
    doc.update(over)
    (rt / "RUNTIME-MANIFEST.json").write_text(json.dumps(doc))
    return {"runtime": str(rt), "manifest": str(rt / "RUNTIME-MANIFEST.json")}, rt, doc


def test_the_manifest_checks_out(tmp_path):
    paths, _rt, _doc = _runtime(tmp_path)
    assert amdx._deploy_check_manifest(paths) is None


_H = "0" * 64


@pytest.mark.parametrize("spoil, why", [
    (lambda rt, doc: (rt / "python" / "python.exe").write_bytes(b"evil"), "python.exe differs"),
    (lambda rt, doc: (rt / "openssl" / "openssl.cnf").unlink(), "openssl.cnf is missing"),
    (lambda rt, doc: doc.update(runtime_version="2099.01.01-x"), "is not one this a4sx knows"),
    (lambda rt, doc: doc.update(schema_version="other/1"), "not a4sx.win-runtime/1"),
    (lambda rt, doc: doc.update(schema=doc.pop("schema_version")), "not a4sx.win-runtime/1"),   # schema_version only
    (lambda rt, doc: doc.pop("signed"), "its manifest is not a4sx.win-runtime/1"),     # Malformed
    (lambda rt, doc: doc.update(signed=True), amdx.DEPLOY_MANIFEST_SIGNED),             # its own text
    (lambda rt, doc: doc.update(signed=0), "its manifest is not a4sx.win-runtime/1"),
    (lambda rt, doc: doc.update(signed="false"), "its manifest is not a4sx.win-runtime/1"),
    (lambda rt, doc: doc.update(files=[{"path": k, "sha256": v} for k, v in doc["files"].items()]), "lists no files"),
    (lambda rt, doc: doc.update(files={}), "lists no files"),
    (lambda rt, doc: doc["files"].pop("runtime/python/python.exe"), "doesn't list"),
    (lambda rt, doc: doc["files"].update({"runtime/x": "A" * 64}), "outside the runtime folder"),   # as written: lower
])
def test_a_spoilt_runtime_is_refused(tmp_path, spoil, why):
    paths, rt, doc = _runtime(tmp_path)
    spoil(rt, doc)
    (rt / "RUNTIME-MANIFEST.json").write_text(json.dumps(doc))
    assert why in (amdx._deploy_check_manifest(paths) or "")


@pytest.mark.parametrize("path", [
    "python/python.exe",                          # no runtime/ prefix (the old reading)
    "Runtime/python/python.exe", "runtime\\python\\python.exe", "runtime/python\\python.exe",
    "/runtime/python/x.dll", "\\runtime\\x.dll", "C:/runtime/x.dll", "runtime/C:/x.dll", "runtime/x:y",
    "runtime/../evil.exe", "runtime/python/../../evil.exe", "runtime/./x.dll", "runtime/", "runtime//x.dll",
    "runtime/python/", "runtime/x\x00.dll", "runtime/python/x.dll.", "runtime/python/x.dll ", "runtime/CON",
    "runtime/python/nul.txt", "runtime/COM\u00b9.dll", "../runtime/x.dll", "", "runtime",
    "runtime/python/PYTHON.EXE",                  # the same file as runtime/python/python.exe, to Windows
])
def test_a_manifest_path_deploy_wont_take(tmp_path, path):
    paths, rt, doc = _runtime(tmp_path)
    doc["files"][path] = _H
    (rt / "RUNTIME-MANIFEST.json").write_text(json.dumps(doc))
    assert amdx._deploy_check_manifest(paths) == "its manifest lists no files, or a path outside the runtime folder"


def test_the_runtime_prefix_is_cut_once():
    got = amdx._deploy_manifest_files({"files": {"runtime/python/python.exe": _H, "runtime/runtime/x.dll": _H}})
    assert got == [(os.path.join("python", "python.exe"), _H), (os.path.join("runtime", "x.dll"), _H)]


def test_deploy_reads_the_manifest_2867s_packager_wrote(tmp_path, monkeypatch):
    """The committed fixture is generated by #2867's own build_runtime_zip (see
    tests/fixtures/win_runtime_2867/GENERATED.txt); deploy's check and its install take it as it is."""
    from tests import _win_runtime_2867 as w
    raw = w.FIXTURE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "9faa2a473b4e25ba91743feca632884e251b4814e3a70dfe9b72af32f950f4c5"
    _deploy_reads_a_2867_zip(w.FIXTURE, tmp_path, monkeypatch)


def test_deploy_reads_what_the_trees_packager_writes(tmp_path, monkeypatch):
    """Once #2867 is merged (develop into #2871), its packager in this tree writes a runtime and
    deploy's check must take it. Skips only while tools/build_win_runtime.py isn't in the tree."""
    from tests import _win_runtime_2867 as w
    if not w.TREE_PACKAGER.is_file():
        pytest.skip("#2867 (tools/build_win_runtime.py, the Windows runtime packager) is not merged into this tree yet")
    bwr = w.load_packager(w.TREE_PACKAGER)
    out = tmp_path / "rt.zip"
    comps = w.build(bwr, tmp_path / "fakes", out)
    assert bwr.verify_runtime_zip(out, **comps)["verified"] is True   # its own verifier agrees first
    _deploy_reads_a_2867_zip(out, tmp_path, monkeypatch)


def _deploy_reads_a_2867_zip(zip_path, tmp_path, monkeypatch):
    import zipfile
    unpacked = tmp_path / "unpacked"
    with zipfile.ZipFile(zip_path) as z:
        doc = json.loads(z.read("runtime/RUNTIME-MANIFEST.json"))
        z.extractall(unpacked)
    assert doc["schema_version"] == "a4sx.win-runtime/1" and doc["signed"] is False and "schema" not in doc
    assert doc["files"] and all(k.startswith("runtime/") for k in doc["files"])
    assert "runtime/python/python.exe" in doc["files"] and "runtime/openssl/openssl.exe" in doc["files"]
    paths = {"runtime": str(unpacked / "runtime"), "manifest": str(unpacked / "runtime" / "RUNTIME-MANIFEST.json")}
    assert amdx._deploy_check_manifest(paths) is None
    assert len(amdx._deploy_manifest_files(doc)) == len(doc["files"])
    # and the install copies every listed file to versions\<v>\runtime\<path without runtime/>
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    src = tmp_path / "src.py"
    src.write_text("# a4sx\n")
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(src))
    got = amdx._deploy_install_version({**paths, "ipc_proxy": str(ROOT_IPC)})
    base = pathlib.Path(got["base"]) / "runtime"
    for rel in doc["files"]:
        assert (base / rel[len("runtime/"):]).read_bytes() == (unpacked / rel).read_bytes()
    assert not (base / "runtime").exists()
    assert amdx._deploy_check_manifest({"runtime": str(base), "manifest": str(base / "RUNTIME-MANIFEST.json")}) is None
    # one byte changed in a listed file: refused
    victim = unpacked / "runtime" / "openssl" / "openssl.cnf"
    victim.write_bytes(victim.read_bytes() + b"#")
    assert amdx._deploy_check_manifest(paths) == "openssl/openssl.cnf differs from its manifest".replace(
        "/", os.sep)


def test_no_runtime_at_all(tmp_path):
    assert amdx._deploy_check_manifest({"runtime": str(tmp_path), "manifest": str(tmp_path / "nope.json")}) \
        == "not installed"


# ---- small parts ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("status, subject, ok", [
    ("Valid", SIGNED, True),
    # S, L, and CN are intentionally not pinned: minimal 5-RDN EV subject still passes
    ("Valid", 'O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, '
              'OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US', True),
    ("Valid", "CN=Anthropic, PBC", False),                    # unquoted: "Anthropic" alone, then " PBC"
    ("Valid", 'CN="Anthropic, PBC Evil", O=X', False),
    ("HashMismatch", SIGNED, False),
    ("NotSigned", SIGNED, False),
    # Near-miss subjects: only O="Anthropic, PBC" (no EV RDNs) MUST fail
    ("Valid", 'CN=x, O="Anthropic, PBC"', False),
    ("Valid", 'CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US', False),
    # Wrong SERIALNUMBER
    ("Valid", SIGNED.replace("SERIALNUMBER=4860621", "SERIALNUMBER=9999999"), False),
    # Wrong jurisdiction state / country
    ("Valid", SIGNED.replace("OID.1.3.6.1.4.1.311.60.2.1.2=Delaware",
                             "OID.1.3.6.1.4.1.311.60.2.1.2=California"), False),
    ("Valid", SIGNED.replace("OID.1.3.6.1.4.1.311.60.2.1.3=US",
                             "OID.1.3.6.1.4.1.311.60.2.1.3=CA"), False),
    # Duplicate RDN
    ("Valid", SIGNED + ', O="Anthropic, PBC"', False),
    ("Valid", SIGNED + ', SERIALNUMBER=4860621', False),
    # Syntax errors: missing `=`, empty key, unterminated quote, trailing chars after closing quote
    ("Valid", SIGNED + ", NOEQUALS", False),
    ("Valid", "=val, " + SIGNED, False),
    ("Valid", SIGNED + ', CN="unterminated', False),
    ("Valid", SIGNED.replace('O="Anthropic, PBC"', 'O="Anthropic, PBC"x'), False),
    ("Valid", "", False),
])
def test_the_signer(status, subject, ok):
    assert amdx._deploy_signer_ok(status, subject) is ok


def test_the_signer_ev_pin_drop_and_duplicate_all_five():
    base_rdns = [
        ("O", '"Anthropic, PBC"'),
        ("C", "US"),
        ("SERIALNUMBER", "4860621"),
        ("OID.1.3.6.1.4.1.311.60.2.1.2", "Delaware"),
        ("OID.1.3.6.1.4.1.311.60.2.1.3", "US"),
    ]
    base = ", ".join(f"{k}={v}" for k, v in base_rdns)
    assert amdx._deploy_signer_ok("Valid", base) is True
    for idx, (k, v) in enumerate(base_rdns):
        dropped = ", ".join(f"{rk}={rv}" for j, (rk, rv) in enumerate(base_rdns) if j != idx)
        assert amdx._deploy_signer_ok("Valid", dropped) is False, f"dropping {k} must fail"
        duplicated = base + f", {k}={v}"
        assert amdx._deploy_signer_ok("Valid", duplicated) is False, f"duplicating {k} must fail"


def test_the_signer_git_for_windows_pinned():
    git_subject = "CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=DE"
    git_subject_no_l = "CN=Johannes Schindelin, O=Johannes Schindelin, C=DE"
    git_issuer_eoc = "CN=Microsoft ID Verified CS EOC CA 03, O=Microsoft Corporation, C=US"
    git_issuer_aoc = "CN=Microsoft ID Verified CS AOC CA 01, O=Microsoft Corporation, C=US"
    # Accept: verbatim real EOC, AOC variant, and L omitted (L not pinned)
    assert amdx._deploy_signer_ok("Valid", git_subject, amdx.DEPLOY_GIT_SIGNER, issuer=git_issuer_eoc) is True
    assert amdx._deploy_signer_ok("Valid", git_subject, amdx.DEPLOY_GIT_SIGNER, issuer=git_issuer_aoc) is True
    assert amdx._deploy_signer_ok("Valid", git_subject_no_l, amdx.DEPLOY_GIT_SIGNER, issuer=git_issuer_eoc) is True
    # Cross-signer & non-Valid status
    assert amdx._deploy_signer_ok("Valid", git_subject) is False
    assert amdx._deploy_signer_ok("Valid", SIGNED, amdx.DEPLOY_GIT_SIGNER, issuer=git_issuer_eoc) is False
    assert amdx._deploy_signer_ok("NotSigned", git_subject, amdx.DEPLOY_GIT_SIGNER, issuer=git_issuer_eoc) is False
    # Missing issuer
    assert amdx._deploy_signer_ok("Valid", git_subject, amdx.DEPLOY_GIT_SIGNER) is False
    assert amdx._deploy_signer_ok("Valid", git_subject, amdx.DEPLOY_GIT_SIGNER, issuer="") is False
    # Subject near-misses: CN-only, wrong C, duplicates, invalid RDN syntax
    for bad_sub in (
        "CN=Johannes Schindelin",
        "CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=US",
        git_subject + ", CN=Johannes Schindelin",
        git_subject + ", O=Johannes Schindelin",
        git_subject + ", C=DE",
        git_subject + ", NOEQUALS",
        "=bad, " + git_subject,
        git_subject + ', CN="unterminated',
    ):
        assert amdx._deploy_signer_ok("Valid", bad_sub, amdx.DEPLOY_GIT_SIGNER, issuer=git_issuer_eoc) is False, bad_sub
    # Issuer near-misses: Evil CN, bad CA number, wrong O/C, duplicates, invalid RDN syntax
    for bad_iss in (
        "CN=Microsoft ID Verified CS Evil, O=Microsoft Corporation, C=US",
        "CN=Microsoft ID Verified CS EOC CA 3, O=Microsoft Corporation, C=US",
        "CN=Microsoft ID Verified CS EOC CA 003, O=Microsoft Corporation, C=US",
        "CN=Microsoft ID Verified CS EOC CA 03, O=Other Corp, C=US",
        "CN=Microsoft ID Verified CS EOC CA 03, O=Microsoft Corporation, C=DE",
        git_issuer_eoc + ", CN=Microsoft ID Verified CS EOC CA 03",
        git_issuer_eoc + ", O=Microsoft Corporation",
        git_issuer_eoc + ", C=US",
        git_issuer_eoc + ", NOEQUALS",
    ):
        assert amdx._deploy_signer_ok("Valid", git_subject, amdx.DEPLOY_GIT_SIGNER, issuer=bad_iss) is False, bad_iss


@pytest.mark.parametrize("argv, masked", [
    (["cell", "deploy", "--code", CODE, "--profile", "p"], ["cell", "deploy", "--code", "<cell code>", "--profile", "p"]),
    (["cell", "deploy", "--code", "typo-of-a-code"], ["cell", "deploy", "--code", "<cell code>"]),
    (["cell", "deploy", f"--code={CODE}"], ["cell", "deploy", "--code=<cell code>"]),
    (["cell", "deploy", "--cod", CODE], ["cell", "deploy", "--cod", "<cell code>"]),
    (["cell", "deploy", "--code", "-"], ["cell", "deploy", "--code", "-"]),
])
def test_the_code_on_the_command_line_is_masked(argv, masked):
    assert amdx._scrub_argv_codes(argv) == masked
    if masked != argv:
        assert len(amdx._ARGV_CODES) == 1


def test_a_masked_cell_code_is_refused_and_never_sent(win, capsys):
    """(7): a cell code (the old direct path) on the command line is refused with its own words, before anything; no
    server previews a cell code (§29.2), so it is never sent anywhere."""
    amdx._scrub_argv_codes(["cell", "deploy", "--code", CODE])
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(code="<cell code>"))
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_CELL_CODE_REFUSED.format(
        prog=amdx.PROG, nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert CODE not in str(ei.value) and win.reg.calls == [] and win.steps == [] and not amdx._ARGV_CODES


def test_a_cell_code_on_stdin_is_refused_and_never_sent(win):
    win.stdin.text = CODE + "\n"
    with pytest.raises(SystemExit, match="that is a cell code"):
        amdx.cmd_cell_deploy(_ns())
    assert win.reg.calls == [] and win.steps == []


def test_the_token_from_stdin_is_read_first_for_the_preview(win, monkeypatch):
    read = []
    real = amdx._mesh_read_secret_stdin
    monkeypatch.setattr(amdx, "_mesh_read_secret_stdin", lambda p, n=256: (read.append((list(win.steps), p)),
                                                                           real(p, n))[1])
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(code="-")) == 0
    assert read == [([], amdx.DEPLOY_TEXT_TOKEN_PROMPT)]   # read first: the preview needs it
    assert win.reg.paths()[:3] == [PREVIEW, PROVISION, REDEEM]   # and the preview is asked with it first


def test_the_parser_knows_the_commands(monkeypatch, capsys):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "cell", "deploy", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    out = capsys.readouterr().out
    assert "--consent" in out and "--profile" in out and "--for-user" not in out


# ---- what the texts and docs never claim -----------------------------------------------------------------------------
def _ctl(*names):
    return [{"instance_id": "ins_" + f"{i:032x}", "name": n} for i, n in enumerate(names, 1)]


def _deploy_texts():
    out = []
    for k in dir(amdx):
        if k.startswith("DEPLOY_TEXT_"):
            v = getattr(amdx, k)
            out += list(v.values()) if isinstance(v, dict) else [v]
    return out


def _docs():
    """The `cell deploy` section of docs/mesh-cli.md."""
    root = pathlib.Path(amdx.__file__).resolve().parents[1]
    text = (root / "docs" / "mesh-cli.md").read_text("utf-8")
    start = text.index("## A cell that runs by itself on Windows: `a4sx cell deploy`")
    return text[start:text.index("\n## ", start + 3)]


def test_no_text_claims_administrators_cant_reach_the_key():
    bad = re.compile(r"no access|can't read|cannot|can not|unable to|never", re.I)
    for text in _deploy_texts() + [_docs()]:
        for sentence in re.split(r"(?<=[.!?])\s+", text):
            if re.search(r"administrator|admin", sentence, re.I):
                assert not bad.search(sentence), sentence


def test_the_docs_carry_the_key_line_verbatim():
    assert amdx.DEPLOY_TEXT_KEY_STORED in " ".join(_docs().split())


_PROFILE_PATH = re.compile(r"%USERPROFILE%|%LOCALAPPDATA%|C:\\Users\\|AppData|\{cmd\}|\.local\\bin|~[\\/]", re.I)
_ADMIN = re.compile(r"administrator", re.I)


def _deploy_strings():
    """Every *_TEXT_* constant, and every string literal in the deploy / undeploy / status / run code paths."""
    import ast
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    tree = ast.parse(src)
    out = []
    for k in dir(amdx):
        if "_TEXT_" in k and isinstance(getattr(amdx, k), (str, dict)):
            v = getattr(amdx, k)
            out += [(k, x) for x in (v.values() if isinstance(v, dict) else [v]) if isinstance(x, str)]
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and (n.name.startswith("_deploy") or n.name in (
                "cmd_cell_deploy", "cmd_cell_undeploy", "cmd_cell_status", "cmd_cell_run")):
            for x in ast.walk(n):
                if isinstance(x, ast.Constant) and isinstance(x.value, str):
                    out.append((n.name, x.value))
                elif isinstance(x, ast.JoinedStr):
                    out.append((n.name, "".join(v.value if isinstance(v, ast.Constant) else "{x}" for v in x.values)))
    return out


def test_no_text_tells_an_administrator_to_run_what_the_account_can_write():
    """Nothing printed may send a more privileged person to run a file a less privileged account
    can write: no text both points into the user's profile and mentions an administrator."""
    seen = 0
    for where, text in _deploy_strings():
        if where.startswith("DEPLOY_") or where.startswith(("_deploy", "cmd_cell_")):
            seen += 1
            assert not (_PROFILE_PATH.search(text) and _ADMIN.search(text)), (where, text)
    assert seen > 50
    assert not hasattr(amdx, "_grant_command") and not hasattr(amdx, "cmd_host_allow_background_tasks")


def test_a_hard_linked_cell_file_is_not_one(deployed, tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"v": 1, "state": "running"}))
    (deployed / "status.json").unlink()
    os.link(outside, deployed / "status.json")
    assert amdx._deploy_read_json(str(deployed / "status.json")) is None
    (deployed / "cell.log").unlink()
    log = tmp_path / "elsewhere.log"
    log.write_text("")
    os.link(log, deployed / "cell.log")
    amdx._deploy_log(str(deployed), "x")
    assert log.read_text() == ""


# ---- the restart guarantee --------------------------------------------------------------------------
_NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}


def _task_tree(user=ME):
    import xml.etree.ElementTree as ET
    d = amdx._deploy_task_data("reviewer", user, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                               ["-File", "C:\\a\\a4sx.ps1", "cell", "run", "reviewer"], "C:\\Users\\alice")
    return ET.fromstring(d["xml"].split("?>", 1)[1])


def _x(tree, path):
    return tree.find(path, _NS).text


def test_the_task_settings_are_pinned():
    t = _task_tree()
    s = "t:Settings/"
    assert _x(t, s + "t:MultipleInstancesPolicy") == "IgnoreNew"
    assert _x(t, s + "t:ExecutionTimeLimit") == "PT0S"
    assert _x(t, s + "t:DisallowStartIfOnBatteries") == "false"
    assert _x(t, s + "t:StopIfGoingOnBatteries") == "false"
    assert _x(t, s + "t:StartWhenAvailable") == "true"
    assert _x(t, s + "t:RestartOnFailure/t:Count") == "3" and _x(t, s + "t:RestartOnFailure/t:Interval") == "PT1M"
    assert _x(t, "t:Principals/t:Principal/t:LogonType") == "InteractiveToken"   # The only kind
    assert _x(t, "t:Principals/t:Principal/t:UserId") == ME
    assert _x(t, "t:Principals/t:Principal/t:RunLevel") == "LeastPrivilege"


def test_the_task_triggers_at_logon_and_every_5_minutes_indefinitely_never_at_boot():
    t = _task_tree()
    tr = t.find("t:Triggers", _NS)
    assert [c.tag.split("}")[1] for c in tr] == ["LogonTrigger", "TimeTrigger"]
    assert _x(tr, "t:LogonTrigger/t:UserId") == ME
    rep_ = tr.find("t:TimeTrigger/t:Repetition", _NS)
    assert _x(rep_, "t:Interval") == "PT5M" and rep_.find("t:Duration", _NS) is None   # no duration: indefinitely
    assert _x(rep_, "t:StopAtDurationEnd") == "false"


def test_the_task_action():
    t = _task_tree()
    ex = t.find("t:Actions/t:Exec", _NS)
    assert _x(ex, "t:Command").endswith("powershell.exe")
    assert _x(ex, "t:Arguments") == "-File C:\\a\\a4sx.ps1 cell run reviewer"
    assert _x(ex, "t:WorkingDirectory") == "C:\\Users\\alice"


def test_ten_paused_starts_write_one_log_line(deployed, monkeypatch):
    log = deployed / "cell.log"
    before = len(log.read_text().splitlines())
    _server(monkeypatch, *([{"state": "running", "hold": "paused"}] * 10))
    for _ in range(10):
        assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0   # exit 0 at once: no restart
    assert len(log.read_text().splitlines()) - before == 1
    assert not (deployed / "heartbeat.json").exists()


def test_quiet_when_the_registry_doesnt_answer(deployed, monkeypatch):
    log = deployed / "cell.log"
    before = len(log.read_text().splitlines())
    _server(monkeypatch, *([None] * 5))
    for _ in range(5):
        amdx.cmd_cell_run(_ns(name="reviewer"))
    assert len(log.read_text().splitlines()) - before == 1


def test_exit_75_is_handed_to_the_task_and_reported_as_requested(deployed, win, monkeypatch):
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: 75, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 75   # nonzero: the task's restart-on-failure brings it back
    seen = []
    monkeypatch.setattr(amdx, "_deploy_report_restart", lambda c, at, why: seen.append(why))
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: 0, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert seen == ["requested"] and "reason requested" in (deployed / "cell.log").read_text()


@pytest.mark.parametrize("first, reason", [(9, "crashed"), ("kill", "killed"), ("update", "update"), (0, None),
                                           ("held", None)])
def test_the_restart_reason(deployed, monkeypatch, first, reason):
    seen = []
    monkeypatch.setattr(amdx, "_deploy_report_restart", lambda c, at, why: seen.append(why))
    if first == "kill":
        amdx._deploy_restart_seen(str(deployed), {})   # a start that never wrote its end
    elif first == "update":
        amdx._ipc_write_private(str(deployed / "run.json"), json.dumps({"id": "x", "version": "0.0.1"}))
    elif first == "held":
        _server(monkeypatch, {"state": "running", "hold": "paused"})
        amdx.cmd_cell_run(_ns(name="reviewer"))
    else:
        monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, rc=first, **k: rc, raising=False)
        _server(monkeypatch, {"state": "running", "hold": None})
        amdx.cmd_cell_run(_ns(name="reviewer"))
    seen.clear()
    amdx._deploy_restart_seen(str(deployed), {})
    assert seen == ([reason] if reason else [])


def test_cell_restart_asks_the_driver_for_75_and_waits_for_the_new_runner(deployed, win, monkeypatch, capsys):
    sent = []
    cell = json.loads((deployed / "cell.json").read_text())

    def send(d, m, p):   # the launcher's loop starts a new runner: a new run id, running
        sent.append((d, m, p))
        amdx._deploy_restart_seen(d, cell)
        amdx._deploy_set_state(d, cell, "running")
        return {"result": {}}
    monkeypatch.setattr(amdx, "_deploy_control_send", send)
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)
    assert amdx.cmd_cell_restart(_ns(name="reviewer")) == 0
    assert sent == [(str(deployed), "a4sx/exit", {"code": 75})]
    assert amdx.DEPLOY_TEXT_RESTART_BACK.format(name="reviewer") in capsys.readouterr().out
    assert "restart" not in win.steps


def test_cell_restart_that_doesnt_come_back_says_so(deployed, win, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: {"result": {}})
    monkeypatch.setattr(amdx, "DEPLOY_RESTART_WAIT_S", 0.3)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_restart(_ns(name="reviewer"))
    assert str(e.value) == "a4sx: " + amdx.DEPLOY_TEXT_RESTART_NOT_BACK.format(
        name="reviewer", what="no new start within 0 seconds", prog=amdx.PROG)


def test_cell_restart_of_a_cell_not_running_starts_its_task(deployed, win, monkeypatch):
    for answer in (None, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "bad_request"}}):
        monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p, a=answer: a)
        win.steps.clear()
        assert amdx.cmd_cell_restart(_ns(name="reviewer")) == 0 and win.steps == ["restart"]


def test_cell_restart_end_to_end_through_the_drivers_control_channel(deployed, monkeypatch):
    """POSIX, the real pieces (review 5): deploy's _deploy_control_send -> ipc_proxy's acp_cell_call -> the stream
    driver's _cstream_control_serve, with the driver's real per-start key file; the driver gets a4sx/exit 75."""
    import tempfile
    short = tempfile.mkdtemp(prefix="a4c")   # a unix socket path must stay short
    os.chmod(short, 0o700)
    path = os.path.join(short, "c.sock")
    key, key_file = amdx._cstream_new_key(str(deployed))
    asked = []
    drv = types.SimpleNamespace(request_exit=lambda code: asked.append(code) or True, log=lambda *a, **k: None,
                                stopping=False)
    srv = amdx._cstream_control_serve(drv, path, key, win=False)
    try:
        amdx._ipc_write_private(str(deployed / "control.json"), json.dumps({"endpoint": path, "key_file": key_file}))
        assert amdx._deploy_control_send(str(deployed), "a4sx/exit", {"code": 75}) == {"result": {"ok": True}}
        assert asked == [75]
    finally:
        srv.close()
        os.unlink(path) if os.path.lexists(path) else None
        os.rmdir(short)


def _fake_ipc(monkeypatch, call):
    seen = {}
    ipc = types.SimpleNamespace(acp_read_key=lambda kf: "k" * 64,
                                acp_cell_call=lambda ep, m, p, timeout=0, key=None: (
                                    seen.update(ep=ep, m=m, p=p, timeout=timeout, key=key), call())[1])
    monkeypatch.setattr(amdx, "_cstream_ipc", lambda: ipc)
    return seen


def test_cell_restart_goes_through_the_checked_client_with_a_deadline(deployed, monkeypatch):
    """review 3: the request goes through ipc_proxy's acp_cell_call (Windows: AcpPipeClient checks that the pipe's
    server runs as this user before anything is written; write and answer bounded), with the key and 10 s."""
    key_file = deployed / "control.key"
    amdx._ipc_write_private(str(key_file), "k" * 64)
    amdx._ipc_write_private(str(deployed / "control.json"), json.dumps({
        "endpoint": "\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "a" * 32, "key_file": str(key_file)}))
    seen = _fake_ipc(monkeypatch, lambda: {"ok": True})
    assert amdx._deploy_control_send(str(deployed), "a4sx/exit", {"code": 75}) == {"result": {"ok": True}}
    assert seen["timeout"] == 10.0 and seen["key"] == "k" * 64 and seen["m"] == "a4sx/exit"


@pytest.mark.parametrize("err", [OSError("the cell's runner pipe is served by another user's process"),
                                 TimeoutError("no answer in time")])
def test_a_squatter_or_a_silent_pipe_gets_nothing_and_never_hangs(deployed, monkeypatch, err):
    key_file = deployed / "control.key"
    amdx._ipc_write_private(str(key_file), "k" * 64)
    amdx._ipc_write_private(str(deployed / "control.json"), json.dumps({"endpoint": "x", "key_file": str(key_file)}))

    def boom():
        raise err
    _fake_ipc(monkeypatch, boom)
    assert amdx._deploy_control_send(str(deployed), "a4sx/exit", {"code": 75}) is None


def test_a_given_pipe_name_that_is_taken_fails_never_renamed():
    """review 4: deploy names the pipe for the proxy and control.json; the driver must fail on it, never move to a
    fresh name (the run exits non-zero and the next start takes a new name). Without a name, a fresh one is fine."""
    ipc = load_python_module(ROOT_IPC, "ipc_for_pipe_test", cache=False)
    made = []

    def taken(p, first):
        made.append(p)
        raise FileExistsError(17, "pipe name in use", p)
    ipc._wp_create = taken
    ipc.acp_endpoint_ok = lambda p, win=None: True
    name = "\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "b" * 32
    with pytest.raises(FileExistsError):
        amdx._cstream_control_serve(types.SimpleNamespace(), name, "k", win=True, ipc=ipc)
    assert made == [name]   # tried once, under that name only
    made.clear()
    with pytest.raises(OSError):
        amdx._cstream_control_serve(types.SimpleNamespace(), None, "k", win=True, ipc=ipc)
    assert made and made[0] != name and made[0].startswith("\\\\.\\pipe\\LOCAL\\a4sx-acp-")   # no name: a fresh one


def test_cell_restart_refuses_elevated(deployed, win):
    win.elevated = True
    with pytest.raises(SystemExit, match="normal PowerShell window"):
        amdx.cmd_cell_restart(_ns(name="reviewer"))


def test_the_driver_gets_the_control_socket(deployed, monkeypatch):
    got = {}
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: got.update(kw) or 0, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert got["control_sock"] == str(deployed / "control.sock")


# ---- the versioned layout, `current`, the launcher ------------------------
def test_current_is_written_atomically_and_read_back(tmp_path, monkeypatch):
    replaced = []
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (replaced.append(b), real(a, b))[1])
    amdx._deploy_current_write(str(tmp_path), "0.59.119+2026.12.09-py3.12.10-openssl3.5.10")
    assert str(tmp_path / "current") in replaced
    assert amdx._deploy_current_read(str(tmp_path)) == "0.59.119+2026.12.09-py3.12.10-openssl3.5.10"
    assert [p.name for p in tmp_path.iterdir()] == ["current"]   # no temp file left
    amdx._deploy_current_write(str(tmp_path), "0.60.0+r2")
    assert (tmp_path / "previous").read_text().strip() == "0.59.119+2026.12.09-py3.12.10-openssl3.5.10"


@pytest.mark.parametrize("spoil", ["hardlink", "symlink", "garbage", "dots"])
def test_a_spoilt_current_is_not_read(tmp_path, spoil):
    amdx._deploy_current_write(str(tmp_path), "1.0")
    cur = tmp_path / "current"
    if spoil == "hardlink":
        os.link(cur, tmp_path / "other")
    elif spoil == "symlink":
        (tmp_path / "real").write_text("1.0\n")
        cur.unlink()
        cur.symlink_to(tmp_path / "real")
    elif spoil == "garbage":
        amdx._ipc_write_private(str(cur), "..\\..\\evil\n")
    else:
        amdx._ipc_write_private(str(cur), "...\n")
    assert amdx._deploy_current_read(str(tmp_path)) is None


def test_writing_through_a_planted_link_is_refused(tmp_path):
    (tmp_path / "elsewhere").write_text("x")
    (tmp_path / "current").symlink_to(tmp_path / "elsewhere")
    amdx._deploy_current_write(str(tmp_path), "1.0")   # replaced by a new plain file, never written through
    assert (tmp_path / "elsewhere").read_text() == "x" and amdx._deploy_current_read(str(tmp_path)) == "1.0"


def test_install_version_lays_out_the_version_and_points_current_at_it(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    src_paths, rt, doc = _runtime(tmp_path / "unpacked")
    src_paths["ipc_proxy"] = str(ROOT_IPC)
    src = tmp_path / "src.py"
    src.write_text("# a4sx\n")
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(src))
    got = amdx._deploy_install_version(src_paths)
    root = tmp_path / "local" / "a4sx"
    v = f"{amdx.__version__}+2026.12.09-py3.12.10-openssl3.5.10"
    base = root / "versions" / v
    assert got["version"] == v and amdx._deploy_current_read(str(root)) is None   # staged: `current` after the redeem
    amdx._deploy_activate_version(got)
    assert amdx._deploy_current_read(str(root)) == v
    assert (base / "runtime" / "python" / "python.exe").read_bytes() == b"py"
    assert (base / "bin" / "a4sx.py").read_text() == "# a4sx\n"
    assert amdx._deploy_check_manifest({"runtime": str(base / "runtime"),
                                        "manifest": str(base / "runtime" / "RUNTIME-MANIFEST.json")}) is None
    assert pathlib.Path(got["launcher"]) == root / "launcher" / "a4sx.ps1"
    assert pathlib.Path(got["launcher"]).read_text() == amdx.DEPLOY_LAUNCHER_PS1


def test_install_refuses_a_runtime_changed_after_its_check(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    src_paths, rt, doc = _runtime(tmp_path / "unpacked")
    src_paths["ipc_proxy"] = str(ROOT_IPC)
    (rt / "python" / "python.exe").write_bytes(b"swapped")
    with pytest.raises(OSError, match="changed since it was checked"):
        amdx._deploy_install_version(src_paths)
    assert amdx._deploy_current_read(str(tmp_path / "local" / "a4sx")) is None


def test_the_launcher_script():
    ps = amdx.DEPLOY_LAUNCHER_PS1
    assert "$root = Split-Path -Parent $PSScriptRoot" in ps and "Join-Path $root 'current'" in ps
    assert "ReparsePoint" in ps and "hardlink list" in ps and "-eq 1" in ps
    assert ps.count("Plain $") == 2 and "foreach ($f in @($py, $cli))" in ps   # current, python.exe, a4sx.py
    assert "& $py -I $cli @args" in ps and "$rc = $LASTEXITCODE" in ps
    assert "if (-not $isRun -or $rc -ne 75) { exit $rc }" in ps and "$starts.Count -gt 3" in ps   # a restart: again
    assert "$isRun = ($args.Count -ge 2 -and $args[0] -ceq 'cell' -and $args[1] -ceq 'run')" in ps
    assert "$env:A4SX_TASK_ROOT = " in ps and "Remove-Item Env:A4SX_TASK_ROOT" in ps
    assert "Remove-Item Env:OPENSSL_MODULES" in ps and "Remove-Item Env:OPENSSL_ENGINES" in ps
    assert "$env:A4SX_OPENSSL = Join-Path $base 'runtime\\openssl\\openssl.exe'" in ps
    assert "$env:OPENSSL_CONF = Join-Path $base 'runtime\\openssl\\openssl.cnf'" in ps
    assert "a4sx.cmd" not in ps and "$env:LOCALAPPDATA" not in ps   # from its own place, never the environment
    assert "if ($last -ne $m)" in ps   # a refusal is logged once


def test_an_unsigned_manifest_is_accepted_until_the_signing_gate(tmp_path):
    """#2867 writes signed: false and its verifier refuses anything else until a signature check exists; so does
    deploy (a `signed: true` nobody can check is refused, not trusted)."""
    paths, rt, doc = _runtime(tmp_path, signed=False, components={"python": "0" * 64})
    assert amdx._deploy_check_manifest(paths) is None
    paths, rt, doc = _runtime(tmp_path / "t", signed=True)
    assert amdx._deploy_check_manifest(paths) == amdx.DEPLOY_MANIFEST_SIGNED       # its own text
    for i, bad in enumerate(("maybe", None, 0, "false", "missing")):
        paths, rt, doc = _runtime(tmp_path / str(i), signed=bad)
        if bad == "missing":
            doc.pop("signed")
            pathlib.Path(paths["manifest"]).write_text(json.dumps(doc))
        assert amdx._deploy_check_manifest(paths) == "its manifest is not a4sx.win-runtime/1"   # malformed
    assert "`signed` is not false" not in pathlib.Path(amdx.__file__).read_text()


def test_a_signed_runtime_says_update_not_fetch_again(tmp_path, monkeypatch):
    assert amdx.DEPLOY_TEXT_RUNTIME_SIGNED == (
        "The a4sx files for «{account}» at {path} can't be used: it is marked as signed, and this version of a4sx "
        "can't check that signature yet. Update a4sx. {nothing}")
    paths, rt, doc = _runtime(tmp_path, signed=True)
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: True)
    monkeypatch.setattr(amdx, "_deploy_runtime_paths", lambda target: dict(paths))
    out = []
    monkeypatch.setattr(amdx, "_deploy_exit", lambda text: out.append(text) or (_ for _ in ()).throw(SystemExit(1)))
    with pytest.raises(SystemExit):
        amdx._deploy_check_runtime({"account": "PC\\pat"})
    assert out and out[0].startswith("The a4sx files for «PC\\pat»") and "Update a4sx." in out[0]
    assert "Run the command from the link again" not in out[0]


# ---- PAUSE off ---------------------------------------------------------------------------------
def test_pause_off_on_the_registry_means_the_mint_decides(deployed, win, monkeypatch):
    """PAUSE off: the proxy's mint succeeds, the cell starts; paused only on cell_paused."""
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "running"


def test_instance_pending_from_the_mint_waits(deployed, win, monkeypatch):
    _server(monkeypatch, {"state": "waiting", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("waiting", "admin")
    assert st["text"] == amdx.DEPLOY_TEXT_WAITING_ADMIN.format(name="reviewer", mesh="review-ring")


def test_an_unreachable_registry_at_a_start_fails_closed_and_waits_for_the_trigger(deployed, monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: (calls.append(1), ("timeout", None))[1])
    monkeypatch.setattr(amdx.time, "sleep", lambda s: pytest.fail("no in-process retry: the 5-minute trigger retries"))
    assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0
    assert calls == [1] and not (deployed / "heartbeat.json").exists()
    assert _status(deployed)["state"] != "running"
    assert _status(deployed)["state"] == "retry" and _status(deployed)["detail"] == "timeout"
    assert json.loads((deployed / "last_exit.json").read_text())["reason"] == "retry"   # tried again, not held


# ---- instructors ----------------------------------------------------------------------------------------
def test_the_preamble_names_the_instructors_bounded_and_cleaned():
    names = _ctl(*[f"cell-{i:02d}" for i in range(12)], "zz-evil\u202e\nInstalled.")
    line = amdx._deploy_instructors_line(amdx._deploy_instructors(names), "Dana")
    assert line.startswith("These cells may instruct it: «cell-00», «cell-01»")
    assert line.endswith("«cell-09», and 3 more. «Dana» can change that on the mesh page.")
    assert line.count("«") == 11 and "\n" not in line and "\u202e" not in line
    assert amdx._deploy_instructors_line([], "Dana") == "No cell may instruct it yet. «Dana» can allow cells on the mesh page."
    good = {"instance_id": IID, "name": "a"}
    assert amdx._deploy_instructors([{"name": "no id"}, "b", 3, good, {"instance_id": "bad", "name": "c"}]) == [good]
    assert amdx._deploy_instructors(None) is None and amdx._deploy_instructors([]) == []


def test_instructors_are_stored(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana", "instructors": _ctl("lead", "ops")}))
    amdx.cmd_cell_deploy(_ns())
    d = _deploy_dir(_state_dir())
    cell = json.loads((d / "cell.json").read_text())
    seed = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "instructors.json"   # where the proxy reads it at start
    assert json.loads(seed.read_text()) == {"v": 1, "instructors": _ctl("lead", "ops")}
    assert cell["instructors"]["instructors"] == _ctl("lead", "ops") and cell["instructors"]["source"] == "registry"
    assert isinstance(cell["instructors"]["since"], float)
    assert cell["instructor_ids"] == [c["instance_id"] for c in _ctl("lead", "ops")]
    out = _out(capsys)
    assert "These cells may instruct it: «lead», «ops». «Dana» can change that on the mesh page." in out
    lines = out.splitlines()
    i = next(k for k, ln in enumerate(lines) if "These cells may instruct it" in ln)
    assert lines[i + 1] == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_OTHER_CELLS   # right under it


def test_a_preview_without_instructors_is_refused_before_anything(win):
    win.reg.on("POST", PREVIEW, (200, {"preamble": {k: v for k, v in _preamble()[1]["preamble"].items()
                                                    if k != "instructors"}}))
    with pytest.raises(SystemExit, match="doesn't say which cells may instruct"):
        amdx.cmd_cell_deploy(_ns())
    assert win.steps == [] and _unspent(win.reg)


def test_an_empty_instructors_list_proceeds_with_the_empty_text(win, capsys):
    win.reg.on("POST", PREVIEW, _preamble(instructors=[]))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(instructors=[])))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert "No cell may instruct it yet. «Dana» can allow cells on the mesh page." in _out(capsys)
    assert json.loads((_deploy_dir(_state_dir()) / "cell.json").read_text())["instructors"]["instructors"] == []


def test_instructors_that_differ_from_the_preview_are_refused(win):
    win.reg.on("POST", PREVIEW, _preamble(instructors=_ctl("lead")))
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana", "instructors": _ctl("lead", "intruder")}))
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit, match="the cells that may instruct it"):
        amdx.cmd_cell_deploy(_ns())
    assert REVOKE in win.reg.paths("POST") and "register" not in win.steps


# ---- the cell's name, pending -------------------------------------------------------
@pytest.mark.parametrize("name, text", [(None, "needs --name"), ("", "needs --name"), ("Bad Name!", "isn't a cell name"),
                                        ("x" * 49, "isn't a cell name"), ("abc\n", "isn't a cell name"),
                                        ("a.b", "isn't a cell name"), ("a_b", "isn't a cell name"),
                                        ("Abc", "isn't a cell name"), ("-abc", "isn't a cell name"),
                                        ("abc-", "isn't a cell name")])
def test_name_is_required_and_valid_before_anything(win, name, text):
    with pytest.raises(SystemExit, match=text):
        amdx.cmd_cell_deploy(_ns(name=name))
    assert win.steps == [] and win.reg.calls == []


def test_the_name_goes_to_the_redeem_and_the_answer_must_agree(win):
    win.reg.on("POST", PREVIEW, _preamble())   # a preview that names no cell: the redeem's name is checked
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(), name="other"))
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit, match="is for the cell «other», not «reviewer»"):
        amdx.cmd_cell_deploy(_ns())
    assert set([c for c in win.reg.calls if c.path == REDEEM][0].body) == {"code", "label"}   # §19.4, no name
    assert REVOKE in win.reg.paths("POST") and not _deploy_dir(_state_dir(), "other").exists()


def test_a_future_preamble_name_is_authoritative(win):
    win.reg.on("POST", PREVIEW, _preamble(name="other"))
    with pytest.raises(SystemExit, match="is for the cell «other», not «reviewer»"):
        amdx.cmd_cell_deploy(_ns())
    assert win.steps == [] and _unspent(win.reg)


def test_a_pending_provision_answer_waits_for_an_admin(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok(pending=True))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert amdx.DEPLOY_TEXT_WAITING_ADMIN.format(name="reviewer", mesh="review-ring") in _out(capsys)


# ---- the hardened Windows starts, auto-allow tied to the consents ------------------------
def _fake_win_popen(monkeypatch):
    import subprocess
    made, hardened = [], []

    class P:
        def __init__(self, argv, **kw):
            self.argv, self.kw = argv, kw
            made.append(self)
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: types.SimpleNamespace(), raising=False)
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(amdx, "_pf_win_start_hardened", lambda p: (hardened.append(p), ("job", True))[1])
    monkeypatch.setattr(amdx, "_pf_win_inheritable", lambda fd: 1000 + fd)
    return made, hardened


def test_the_proxy_starts_hardened_on_windows(deployed, monkeypatch):
    made, hardened = _fake_win_popen(monkeypatch)
    r, w = os.pipe()
    os.close(w)
    monkeypatch.setattr(amdx, "_deploy_proxy_argv", lambda *a: (["proxy", "run"], (r,)))
    p = amdx._deploy_start_proxy(str(deployed), {"name": "reviewer"}, "\\\\.\\pipe\\LOCAL\\x", "k")
    assert hardened == [p] and p.a4sx_job == "job"
    assert p.kw["creationflags"] & amdx.PF_WIN_CREATE_SUSPENDED and p.kw["close_fds"] is True
    assert p.kw["startupinfo"].lpAttributeList == {"handle_list": [1000 + r]}   # the key's handle, nothing else
    with pytest.raises(OSError):
        os.fstat(r)   # the runner's own copy is closed once the proxy has it


def test_claude_code_starts_hardened_on_windows_through_the_drivers_popen(deployed, monkeypatch):
    made, hardened = _fake_win_popen(monkeypatch)
    got = {}
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: got.update(kw) or 0, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    p = got["popen"](["claude.exe", "-p"], stdin=-1, stdout=-1, stderr=-1)   # _deploy_win_popen, each start recorded
    assert hardened == [p] and p.kw["creationflags"] & amdx.PF_WIN_CREATE_SUSPENDED and p.kw["close_fds"] is True


def test_auto_allow_needs_both_consents_recorded(deployed, monkeypatch):
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: "/p/ipc_proxy.py")
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: True)
    cell = json.loads((deployed / "cell.json").read_text())
    assert amdx._deploy_proxy_pre(cell)["launch_mode"] == {"permission_bypass": True, "auto_allow_ipc": True}
    for consent in (["reduced-isolation"], ["any-command"], []):
        with pytest.raises(amdx.ConfigError, match="both consents"):
            amdx._deploy_proxy_pre({**cell, "consent": consent})


def test_a_cell_without_both_consents_doesnt_start(deployed, monkeypatch):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "consent": ["reduced-isolation"]}))
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: "/p/ipc_proxy.py")
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: True)
    popen = []
    import subprocess
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: popen.append(a))
    called = []
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: called.append(1) or 0, raising=False)
    assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0
    assert popen == [] and called == [] and _status(deployed)["state"] != "running"


def test_auto_allow_installs_no_guard_hook_in_the_stream_cell(deployed, monkeypatch):
    """--mesh-launch-mode only reports how the cell runs; the outside-cwd guard hook comes from launch's settings
    layer (_ipc_settings), which a deployed cell never writes, and no --mesh-settings goes to its proxy."""
    monkeypatch.setattr(amdx, "_ipc_settings", lambda *a, **k: pytest.fail("no launch settings layer for a stream cell"))
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: "/p/ipc_proxy.py")
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)
    caps = {"mesh": [amdx.MESH_PROTO], "cell": True, "launch_mode": True}
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: amdx._MESH_PROXY_CAPS.__setitem__(p, caps) or True)
    argv, fds = amdx._deploy_proxy_argv(str(deployed), json.loads((deployed / "cell.json").read_text()), "/e", "/k")
    for fd in fds:
        os.close(fd)
    assert "--mesh-settings" not in argv and "auto_allow_ipc=1" in argv[argv.index("--mesh-launch-mode") + 1]
    claude_dir = deployed / "claude"
    assert not any(p.name.startswith("settings") for p in claude_dir.rglob("*")) if claude_dir.exists() else True
    assert not any("PreToolUse" in p.read_text(errors="replace") for p in deployed.rglob("*.json"))


# ---- cell stop / cell start: stopped here, paused in the mesh, kept apart ---------------------------
def test_stop_keeps_the_cell_stopped_across_starts(deployed, win, monkeypatch, capsys):
    win.steps.clear()
    monkeypatch.setattr(amdx, "_deploy_stop_task", lambda n: (win.steps.append("stop-task"), {"ok": True})[1])
    assert amdx.cmd_cell_stop(_ns(name="reviewer")) == 0
    assert amdx.DEPLOY_TEXT_STOP_DONE.format(name="reviewer", prog=amdx.PROG) in capsys.readouterr().out
    assert win.steps == ["stop-task"] and (deployed / "stopped").exists()
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "stopped")
    assert st["text"] == amdx.DEPLOY_TEXT_HELD["stopped"].format(name="reviewer", prog=amdx.PROG)
    started = []
    monkeypatch.setattr(amdx, "_deploy_start_proxy", lambda *a: started.append(a))
    for _ in range(3):   # boot, logon, the 5-minute trigger: nothing starts, not even the proxy
        assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0
    assert started == []


def test_start_clears_the_stop_and_starts_the_task(deployed, win, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_stop_task", lambda n: {"ok": True})
    amdx.cmd_cell_stop(_ns(name="reviewer"))
    win.steps.clear()
    assert amdx.cmd_cell_start(_ns(name="reviewer")) == 0
    assert not (deployed / "stopped").exists() and win.steps == ["start"]
    assert _status(deployed)["state"] == "installed"
    assert amdx.DEPLOY_TEXT_START_DONE.format(name="reviewer") in capsys.readouterr().out


@pytest.mark.parametrize("cmd", ["stop", "start"])
def test_stop_and_start_refuse_elevated(deployed, win, cmd):
    win.elevated = True
    with pytest.raises(SystemExit, match="normal PowerShell window"):
        getattr(amdx, f"cmd_cell_{cmd}")(_ns(name="reviewer"))


def test_restart_refuses_a_stopped_and_a_paused_cell(deployed, win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_stop_task", lambda n: {"ok": True})
    amdx.cmd_cell_stop(_ns(name="reviewer"))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_restart(_ns(name="reviewer"))
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_RESTART_STOPPED.format(name="reviewer", prog=amdx.PROG)
    amdx.cmd_cell_start(_ns(name="reviewer"))
    amdx._deploy_set_state(str(deployed), json.loads((deployed / "cell.json").read_text()), "stopped", "paused")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_restart(_ns(name="reviewer"))
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_RESTART_PAUSED.format(name="reviewer", definer="Dana")


def test_status_words_keep_paused_and_stopped_apart(deployed):
    cell = json.loads((deployed / "cell.json").read_text())
    assert amdx._deploy_state_text(cell, "stopped", None) == "«reviewer»: stopped on this computer"
    assert amdx._deploy_state_text(cell, "stopped", "limited") == "«reviewer»: its Claude plan's limit is used up"
    assert "paused in «review-ring»" in amdx._deploy_state_text(cell, "stopped", "paused")


def test_undeploy_of_a_signin_cell_says_the_signin_is_gone_only_here(deployed, capsys):
    amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert capsys.readouterr().out.rstrip().endswith(amdx.DEPLOY_TEXT_UNDEPLOYED_SIGNIN.strip())


def test_preview_changed_names_what_in_words(win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_preview", lambda base, code: _preview(valid_until="a"))
    redeemed = _redeem_ok(preamble=_pre(definer="Mallory", valid_until="b"))[1]
    win.reg.on("POST", REDEEM, (200, redeemed))
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "(who defined it, how long the code is valid)" in str(ei.value) and "definer" not in str(ei.value)
    assert f"What {win.reg.base} handed out" in str(ei.value)


def test_no_deploy_text_says_the_registry():
    for k in dir(amdx):
        if k.startswith("DEPLOY_TEXT_"):
            v = getattr(amdx, k)
            for x in (v.values() if isinstance(v, dict) else [v]):
                assert "registry" not in x.lower(), k


@pytest.mark.parametrize("name", ["a", "a1", "reviewer", "a-b", "x" * 48, "0abc"])
def test_names_the_registry_takes_pass(name):
    assert amdx._deploy_name_check(_ns(name=name)) == name


def test_the_name_rule_is_the_registrys():
    reg_rule = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?\Z")
    for n in ["abc\n", "a.b", "a_b", "Abc", "-a", "a-", "x" * 49, "a", "a-b", "x" * 48]:
        assert bool(amdx.MESH_CELL_NAME_RE.fullmatch(n)) == bool(reg_rule.match(n)), repr(n)


# ---- one task kind, no rights changed, the approved texts --------------------------------
_DEPLOY_SRC_FUNCS = None


def _deploy_source():
    """The source of every deploy function and constant (cli/amdx.py from the `cell deploy` block on)."""
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    return src[src.index("# --- `cell deploy`: a one-command"):src.index("\ndef main() -> int:")]


def test_no_boot_trigger_s4u_secpol_or_rights_anywhere_in_deploy():
    src = _deploy_source()
    for bad in ("BootTrigger", "AtStartup", "S4U", "secpol", "SeBatchLogonRight", "--for-user", "for_user", "/grant",
                "/setowner", "Set-Acl", "secedit", "ntrights", "LsaAddAccountRights", "New-EventLog"):
        assert bad not in src, bad
    t = amdx._deploy_task_xml("reviewer", ME, "C:\\ps.exe", "-File x cell run reviewer", "C:\\u")
    assert "BootTrigger" not in t and "S4U" not in t and "<LogonType>InteractiveToken</LogonType>" in t
    assert "<Interval>PT5M</Interval>" in t and "<LogonTrigger>" in t


def test_no_code_or_signin_token_in_the_task(win, monkeypatch):
    win.reg.on("POST", PREVIEW, _preamble())
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    blob = json.dumps(win.tasks[0])
    for secret in (CODE, SIGNIN_TOKEN, CELL_KEY):
        assert secret not in blob
    assert "-WindowStyle" in win.tasks[0]["args"] and "Hidden" in win.tasks[0]["args"]   # no window


def test_the_approved_texts_c57be259():
    assert amdx.DEPLOY_TEXT_PREAMBLE == ("Setting up a cell on this computer. It will run as «{account}», without a "
                                         "window, whenever «{account}» is signed in to Windows.")
    assert amdx.DEPLOY_TEXT_STARTED == (
        "Installed. The cell «{name}» runs in «{mesh}» now. It starts each time «{account}» signs in to Windows, and "
        "while «{account}» is signed in it is started again within 5 minutes if it stops on its own. It does not run "
        "while «{account}» is signed out. To see how it is doing: `{prog} cell status {name}`.")
    assert amdx.DEPLOY_TEXT_HELP == ("set a cell up on this Windows computer to run without a window while you are "
                                     "signed in (needs a one-time code from the mesh page)")
    assert amdx.DEPLOY_TEXT_PRECHECK_POLICY == (
        "Windows didn't let a4sx create the cell's task (Windows gave this reason: «{reason}»). Nothing was changed, "
        "and the code was not used. This is usually a rule set by whoever manages this computer; ask them.")
    assert amdx.DEPLOY_TEXT_KEYRING == ("`keyring:` key references are not supported for a cell set up this way yet. "
                                        "Store the key as a file instead (file:<path>). {nothing}")
    docs = (pathlib.Path(amdx.__file__).resolve().parents[1] / "docs" / "mesh-cli.md").read_text("utf-8")
    assert "runs without a window while your Windows account is" in " ".join(docs.split())
    assert "whether Windows lets a4sx create the cell's task" in " ".join(docs.split())
    for gone in ("nobody signed in", "secpol"):
        assert gone not in _docs() and gone not in _deploy_source()


def test_started_names_the_account(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok())
    win.runs_on_start = True
    amdx.cmd_cell_deploy(_ns())
    assert amdx.DEPLOY_TEXT_STARTED.format(name="reviewer", mesh="review-ring", account=ME, prog=amdx.PROG) in \
        capsys.readouterr().out


# ---- review items -------------------------------------------------------------------------------------------------------
def test_not_windows_refuses_before_the_code_leaves(win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: False)
    with pytest.raises(SystemExit, match="runs on Windows only"):
        amdx.cmd_cell_deploy(_ns())
    assert win.reg.calls == []


@pytest.mark.parametrize("cmd", ["run", "status"])
def test_run_and_status_refuse_elevated(deployed, win, cmd):
    win.elevated = True
    with pytest.raises(SystemExit, match="normal PowerShell window"):
        getattr(amdx, f"cmd_cell_{cmd}")(_ns(name="reviewer"))


@pytest.mark.parametrize("held", ["stop", "signin_expired", "version_drift", "mesh_tools_down"])
def test_a_held_cell_stays_down_through_the_5_minute_repeat(deployed, monkeypatch, held):
    cell = json.loads((deployed / "cell.json").read_text())
    if held == "stop":
        (deployed / "stopped").write_text("{}")
    elif held == "signin_expired":
        amdx._deploy_set_state(str(deployed), cell, "signin_expired")
    else:
        amdx._deploy_set_state(str(deployed), cell, "stopped", held)
    started = []
    monkeypatch.setattr(amdx, "_deploy_start_proxy", lambda *a: started.append(a))
    amdx.cmd_cell_run(_ns(name="reviewer", once=False))   # the first start may say it once
    n = len((deployed / "cell.log").read_text().splitlines())
    for _ in range(4):
        assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0
    assert started == [] and len((deployed / "cell.log").read_text().splitlines()) == n


@pytest.mark.parametrize("detail", ["version_drift", "mesh_tools_down"])
def test_restart_clears_a_version_drift(deployed, win, monkeypatch, detail):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "stopped", detail)
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    assert amdx.cmd_cell_restart(_ns(name="reviewer")) == 0
    assert _status(deployed)["state"] == "installed" and win.steps[-1] == "restart"


def test_the_harness_start_is_what_marks_running(deployed, monkeypatch):
    """review 5: a start whose model access can't be built writes no "running" (no event pair every 5 minutes)."""
    _profile_cell(deployed)
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: 0, raising=False)
    monkeypatch.setattr(amdx, "_cell_model_access", lambda c, *a, **k: None)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "installed"


def test_undo_removes_a_new_version_and_launcher_and_puts_current_back(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    root = tmp_path / "local" / "a4sx"
    amdx._deploy_current_write(str(root), "0.1.0+old")
    src_paths, rt, doc = _runtime(tmp_path / "unpacked")
    src_paths["ipc_proxy"] = str(ROOT_IPC)
    src = tmp_path / "src.py"
    src.write_text("# a4sx\n")
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(src))
    inst = amdx._deploy_install_version(src_paths)
    amdx._deploy_activate_version(inst)
    assert amdx._deploy_current_read(str(root)) == inst["version"]
    amdx._deploy_uninstall_version(inst["undo"])
    assert not pathlib.Path(inst["base"]).exists() and not pathlib.Path(inst["launcher"]).exists()
    assert amdx._deploy_current_read(str(root)) == "0.1.0+old"


def test_setup_token_hides_everything_from_the_first_sign_of_a_token(monkeypatch, capsys):
    import subprocess

    class P:
        def __init__(self, argv, **kw):
            self.stdout = iter(["Open https://claude.ai/x\n", "Your token: sk-ant-\x1b[1m\n",
                                "oat01-" + "T" * 60 + "\x1b[0m\n", "Done\n"])

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {})
    shown = capsys.readouterr().err
    assert "Open https://claude.ai/x" in shown and "sk-ant" not in shown and "T" * 20 not in shown and "Done" not in shown


@pytest.mark.parametrize("token, ok", [("sk-ant-oat01-" + "T" * 95, True), ("sk-ant-oat01-" + "T" * 60, False),
                                       ("sk-ant-oat01-" + "T" * 500, False)])
def test_the_token_length_is_checked(token, ok):
    assert (amdx._parse_setup_token(token + "\n") == token) is ok


def test_undeployed_cleans_the_mesh_name(deployed, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "cell.json"), json.dumps({**cell, "mesh_name": "evil\u202e\nx"}))
    amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    out = capsys.readouterr().out
    assert "\u202e" not in out and "«evil x»" in out


def test_the_admin_rule_covers_every_deploy_command():
    src = _deploy_source()
    for fn in ("cmd_cell_signin", "cmd_cell_restart", "cmd_cell_stop", "cmd_cell_start", "cmd_cell_status",
               "cmd_cell_run", "cmd_cell_deploy", "cmd_cell_undeploy"):
        body = src[src.index(f"def {fn}("):]
        body = body.split("\ndef ", 1)[0]
        assert "_deploy_not_elevated()" in body, fn


# ---- the cell's own copy of Claude Code, checked at every start --------------------------------------
@pytest.mark.parametrize("spoil", ["missing", "byte", "link", "hardlink"])
def test_a_missing_or_changed_own_copy_stops_and_stays_down(deployed, win, monkeypatch, spoil):
    cell = json.loads((deployed / "cell.json").read_text())
    copy = pathlib.Path(cell["claude"])
    assert cell["claude_sha256"] == amdx._deploy_sha256(str(copy))
    if spoil == "missing":
        copy.unlink()
    elif spoil == "byte":
        data = bytearray(copy.read_bytes())
        data[0] ^= 1
        copy.write_bytes(bytes(data))
    elif spoil == "link":
        real = copy.with_name("real.exe")
        real.write_bytes(copy.read_bytes())
        copy.unlink()
        copy.symlink_to(real)
    else:
        os.link(copy, copy.with_name("other.exe"))
    started = []
    monkeypatch.setattr(amdx, "_deploy_start_proxy", lambda *a: started.append(a))
    win.events.clear()
    for _ in range(3):   # the first start and two 5-minute repeats
        assert amdx.cmd_cell_run(_ns(name="reviewer", once=False)) == 0
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "version_drift") and started == []
    assert st["text"] == amdx.DEPLOY_TEXT_OWN_COPY_BAD.format(name="reviewer", prog=amdx.PROG)
    assert [e[0] for e in win.events] == ["stopped"]   # one event-log note


def test_restart_clears_it_but_the_next_start_checks_again(deployed, win, monkeypatch):
    copy = pathlib.Path(json.loads((deployed / "cell.json").read_text())["claude"])
    copy.unlink()
    monkeypatch.setattr(amdx, "_deploy_start_proxy", lambda *a: pytest.fail("no proxy for a bad copy"))
    amdx.cmd_cell_run(_ns(name="reviewer", once=False))
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    amdx.cmd_cell_restart(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "installed"
    amdx.cmd_cell_run(_ns(name="reviewer", once=False))
    assert (_status(deployed)["state"], _status(deployed)["detail"]) == ("stopped", "version_drift")


def test_a_correct_own_copy_starts(deployed, monkeypatch):
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "running"


def test_limit_without_a_time_says_it_tries_again(deployed, monkeypatch):
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: kw["on_status"](state="limited") or 9,
                        raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["text"] == ("The cell «reviewer» has used up its Claude plan's limit. It has stopped and "
                                         "tries again every 30 minutes.")


def test_the_d2b33ec4_texts_are_marked():
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    for k in ("DEPLOY_TEXT_PROFILE_BAD", "DEPLOY_TEXT_NAME_NEEDED", "DEPLOY_TEXT_PREVIEW_BUSY_NO_TIME",
              "DEPLOY_TEXT_STOPPED_KEYRING", "DEPLOY_TEXT_LIMIT_E_NO_TIME", "DEPLOY_TEXT_OWN_COPY_BAD"):
        assert f"verbatim — a4sx msg d2b33ec4\n{k} = " in src, k
    assert amdx.DEPLOY_TEXT_OWN_COPY_BAD == (
        "The cell «{name}» stopped: its own copy of Claude Code is missing or was changed, so a4sx won't run it. Remove "
        "the cell with `{prog} cell undeploy {name}` and set it up again with a new link.")


def test_one_claude_path_only_no_switch_to_the_accounts_own():
    """Option A is dropped from v1; the own copy, checked by hash, is the path."""
    src = _deploy_source()
    for gone in ("DEPLOY_CLAUDE_OWN_COPY", "DEPLOY_TEXT_VERSION_DRIFT", "claude_own", "_deploy_claude_path",
                 '".local", "bin", "claude.exe"'):
        assert gone not in src, gone
    assert "version_check" not in src   # The driver's own version check is gone too


# ---- delta review ---------------------------------------------------------------------------------------
def test_the_redeem_body_is_exactly_code_and_label(win):
    win.reg.on("POST", REDEEM, _redeem_ok())
    amdx.cmd_cell_deploy(_ns())
    body = [c for c in win.reg.calls if c.path == REDEEM][0].body
    assert set(body) == {"code", "label"} and body["code"] == MCC


def test_a_failing_register_with_the_real_install_puts_current_back(win, monkeypatch):
    """review 2: the real _deploy_install_version, then Windows refuses the task: the version folder and the launcher
    it made are gone and `current` names the old version again."""
    root = win.local / "a4sx"
    amdx._deploy_current_write(str(root), "0.1.0+old")
    _runtime(win.local)   # the unpacked runtime in <LOCALAPPDATA>\\a4sx\\runtime
    monkeypatch.setattr(amdx, "_deploy_install_version", REAL_INSTALL)
    monkeypatch.setattr(amdx, "_deploy_check_manifest", REAL_MANIFEST)
    win.register = {"ok": False, "error": "refused by policy"}
    win.reg.on("POST", REDEEM, _redeem_ok())
    win.reg.on("POST", REVOKE, (204, {}))
    with pytest.raises(SystemExit, match="registering the background task"):
        amdx.cmd_cell_deploy(_ns())
    v = f"{amdx.__version__}+2026.12.09-py3.12.10-openssl3.5.10"
    assert amdx._deploy_current_read(str(root)) == "0.1.0+old"
    assert not (root / "versions" / v).exists() and not (root / "launcher" / "a4sx.ps1").exists()
    assert REVOKE in win.reg.paths("POST")


def test_undeploy_after_a_start_then_the_same_name_again(deployed, win, monkeypatch):
    """review 3: <cell>\\run and the proxy's state folder go too, so the same name can be set up again."""
    (deployed / "run").mkdir(exist_ok=True)   # made private by the staging, with its marker
    assert (deployed / "run" / amdx.IPC_HRUN_MARKER).read_text() == "I" + "a" * 43 + "\n"
    assert (deployed / "claude" / amdx.IPC_OVERLAY_MARKER).read_text() == "I" + "a" * 43 + "\n"
    (deployed / "run" / "x.sock").write_text("")
    state = pathlib.Path(amdx._ipc_state_dir("reviewer"))
    state.mkdir(parents=True, exist_ok=True)
    (state.parent / "identity.json").write_text("{}")
    (state / "proxy.log").write_text("{}\n")
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    assert not deployed.exists() and not state.exists() and not state.parent.exists()   # identity.json too
    win.reg.on("POST", REDEEM, _redeem_ok())
    win.prov.reissue()   # a new link: the first token is spent
    assert amdx.cmd_cell_deploy(_ns()) == 0


def test_removing_a_cells_folders_never_follows_a_link(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("x")
    d = tmp_path / "cell"
    d.mkdir()
    (d / "run").symlink_to(outside)
    amdx._deploy_remove_files(str(d), None)
    assert (outside / "keep.txt").exists()


@pytest.mark.parametrize("out", [
    "Your token:\nsk-ant-oat01-" + "A" * 67 + "\n" + "A" * 28 + "\nStore it safely\n",            # wrapped at 80
    "\x1b[32msk-ant-oat01-" + "B" * 40 + "\x1b[0m\x1b[1m" + "B" * 55 + "\x1b[0m\n",            # colour-split body
    "sk-\x1b[1mant-oat01-" + "C" * 95 + "\n",                                                   # ANSI inside the prefix
])
def test_setup_token_captures_wrapped_and_colour_split_tokens(out):
    tok = amdx._parse_setup_token(out)
    assert tok is not None and len(tok) == len("sk-ant-oat01-") + 95 and tok.startswith("sk-ant-oat01-")


def test_a_run_on_token_is_refused_not_cut():
    assert amdx._parse_setup_token("sk-ant-oat01-" + "D" * 95 + "Eextra" * 20 + "\n") is None
    assert amdx._parse_setup_token("sk-ant-oat01-" + "D" * 80 + "\n" + "D" * 100 + "\n") is None


def test_an_ansi_split_prefix_is_hidden_from_the_console(monkeypatch, capsys):
    import subprocess

    class P:
        def __init__(self, argv, **kw):
            self.stdout = iter(["Open the link\n", "sk-\x1b[1mant-oat01-" + "C" * 95 + "\n"])

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    amdx._deploy_run_setup_token("C:\\claude.exe", {})
    shown = capsys.readouterr().err
    assert "Open the link" in shown and "C" * 20 not in shown and "ant-oat01" not in shown


def test_the_same_claude_bytes_are_not_written_again(tmp_path, monkeypatch):
    """review 6: a second cell of the same version while the first runs its copy (held open): no write."""
    src = tmp_path / "pin.exe"
    src.write_bytes(b"MZ-same")
    info = {"path": str(src), "sha256": amdx._deploy_sha256(str(src))}
    dest = amdx._deploy_install_claude(str(tmp_path / "v"), info)
    writes = []
    monkeypatch.setattr(amdx, "_deploy_write_plain", lambda p, d: writes.append(p))
    assert amdx._deploy_install_claude(str(tmp_path / "v"), info) == dest and writes == []


def test_the_own_copy_is_held_open_for_the_run_and_its_folders_checked(deployed, monkeypatch):
    cell = json.loads((deployed / "cell.json").read_text())
    assert amdx._deploy_own_copy_ok(cell) and len(amdx._DEPLOY_HELD) == 1
    amdx._deploy_release_held()
    assert amdx._DEPLOY_HELD == []
    claude_dir = pathlib.Path(cell["claude"]).parent
    real = claude_dir.with_name("real-claude")
    claude_dir.rename(real)
    claude_dir.symlink_to(real)   # a link among its folders
    assert not amdx._deploy_own_copy_ok(cell)


def test_the_held_copy_is_released_when_the_run_ends(deployed, monkeypatch):
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert amdx._DEPLOY_HELD == []


def test_the_cells_claude_never_updates_itself(deployed, monkeypatch):
    got = {}
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: got.update(kw["base_env"]) or 0, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert got["DISABLE_AUTOUPDATER"] == "1"


# ---- delta review -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("how", ["file", "parent"])
def test_a_linked_pinned_copy_is_refused(win, how):
    real = win.tmp / "elsewhere"
    real.mkdir()
    if how == "file":
        (real / win.pin).write_bytes(win.pinned.read_bytes())
        win.pinned.unlink()
        win.pinned.symlink_to(real / win.pin)
    else:
        versions = win.pinned.parent
        (real / win.pin).write_bytes(win.pinned.read_bytes())
        win.pinned.unlink()
        versions.rmdir()
        versions.symlink_to(real)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_CLAUDE, name="reviewer")
    assert "signature" not in win.steps and REDEEM not in win.reg.paths("POST")


def test_an_agents_folder_linked_elsewhere_loses_nothing(deployed, tmp_path):
    other = tmp_path / "other"
    (other / "state").mkdir(parents=True)
    (other / "state" / "keep.txt").write_text("x")
    agent = pathlib.Path(amdx._ipc_state_dir("reviewer")).parent
    if agent.exists():
        import shutil
        shutil.rmtree(agent)
    agent.parent.mkdir(parents=True, exist_ok=True)
    agent.symlink_to(other)
    amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert (other / "state" / "keep.txt").exists()   # never followed: only the link itself may go


def test_undeploy_removes_the_empty_agents_folder(deployed):
    state = pathlib.Path(amdx._ipc_state_dir("reviewer"))
    state.mkdir(parents=True, exist_ok=True)
    amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert not state.parent.exists()


def test_a_short_line_after_the_token_is_not_swallowed():
    tok = "sk-ant-oat01-" + "Q" * 95
    # the pipe path (#2871, back with #2893's exact length): never joined, as the token would then be too long
    assert amdx._parse_setup_token(tok + "\nDone\n") == tok
    assert amdx._parse_setup_token(tok + "\nDone.\n") == tok
    assert amdx._parse_setup_token(tok + "\n\nDone\n") == tok
    # in a pseudo-console a row of token characters right after it is refused (a narrower layout may wrap there)
    assert amdx._deploy_parse_out(amdx._DeploySetupOut(tok + "\nDone\n", 120)) is None
    assert amdx._deploy_parse_out(amdx._DeploySetupOut(tok + "\n\nDone\n", 120)) == tok


@pytest.mark.parametrize("line, hidden", [
    ("Here is your token: sk-an\n", True),            # a prefix cut by the wrap
    ("Please finish this task\n", False),             # q8c: "…sk" is no prefix cut
    ("Ask\n", False), ("at your own risk\n", False),
    ("t-oat01-" + "Z" * 40 + "\n", True),             # its rest: token characters only
    ("Z" * 25 + "\n", True),
    ("Open https://claude.ai/oauth in your browser\n", False),
    ("Done\n", False),
])
def test_no_part_of_a_token_is_echoed(line, hidden):
    assert amdx._deploy_token_hint(line) is hidden


def test_setup_token_gets_a_wide_terminal(deployed, win):
    win.setup_calls.clear()
    amdx.cmd_cell_signin(_ns(name="reviewer"))
    assert win.setup_calls[0][1]["COLUMNS"] == "1000"


def test_the_launcher_finds_fsutil_without_the_environment():
    assert "[Environment]::SystemDirectory" in amdx.DEPLOY_LAUNCHER_PS1 and "$env:SystemRoot" not in amdx.DEPLOY_LAUNCHER_PS1


# ---- the deploy delta (nits) --------------------------------------------------------------------------------
def _run_setup(monkeypatch, capsys, lines):
    import subprocess

    class P:
        def __init__(self, argv, **kw):
            self.stdout = iter(lines)

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    amdx._deploy_run_setup_token("C:\\claude.exe", {})
    return capsys.readouterr().err


def test_a_line_ending_in_task_keeps_the_sign_in_link_visible(monkeypatch, capsys):
    url = "Browser didn't open? Use https://claude.ai/oauth/authorize?code=true&client_id=x\n"
    shown = _run_setup(monkeypatch, capsys, ["To finish this task\n", url])
    assert url.strip() in shown and "were not shown here" not in shown


@pytest.mark.parametrize("cut", range(1, len("sk-ant-oat01-")))
def test_no_split_point_of_the_prefix_leaks_anything(monkeypatch, capsys, cut):
    tok = "sk-ant-oat01-" + "R" * 95
    shown = _run_setup(monkeypatch, capsys, ["Your token: " + tok[:cut] + "\n", tok[cut:] + "\n", "Done\n"])
    assert "R" * 20 not in shown and "oat01" not in shown and tok[cut:cut + 8] not in shown.replace("were not shown", "")


def test_hidden_lines_are_counted_once_at_the_end(monkeypatch, capsys):
    tok = "sk-ant-oat01-" + "R" * 95
    shown = _run_setup(monkeypatch, capsys, ["Open the link\n", tok + "\n", "Store it safely\n"])
    assert shown.rstrip().endswith(amdx.DEPLOY_TEXT_SIGNIN_HIDDEN.format(n=2))
    assert shown.count("were not shown here") == 1


def test_a_key_behind_a_linked_folder_is_not_removed(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    other = tmp_path / "other"
    other.mkdir()
    (other / "c.key").write_text("k")
    keys = tmp_path / "state" / "a4sx" / "keys" / "cells"
    keys.mkdir(parents=True)
    (keys / MESH).symlink_to(other)
    amdx._deploy_remove_files(None, str(keys / MESH / "c.key"))
    assert (other / "c.key").exists()


def test_everything_before_the_token_reaches_the_person(monkeypatch, capsys):
    """What setup-token tells the person to do (open this address, paste this code) is shown; only
    from the token on is output held back, and the summary follows."""
    tok = "sk-ant-oat01-" + "R" * 95
    before = ["Welcome to Claude Code!\n",
              "Opening browser to sign in...\n",
              "Browser didn't open? Use the url below to sign in:\n",
              "https://claude.ai/oauth/authorize?code=true&client_id=9d1c250a&response_type=code&state=abc\n",
              "Paste code here if prompted > \n",
              "Your OAuth token (valid for 1 year):\n"]
    after = [tok + "\n", "Store this token securely. You won't be able to see it again.\n", "Done\n"]
    shown = _run_setup(monkeypatch, capsys, before + after)
    for line in before:
        assert line.strip() in shown, line
    assert "R" * 20 not in shown and "Store this token" not in shown and "Done" not in shown
    assert shown.rstrip().endswith(amdx.DEPLOY_TEXT_SIGNIN_HIDDEN.format(n=3))


# ---- #2871 gaps: bin\ipc_proxy.py, and the driver's prompt and mesh tools ----------------------------------------------
def test_install_writes_the_pinned_ipc_proxy_next_to_the_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    src_paths, rt, doc = _runtime(tmp_path / "unpacked")
    src_paths["ipc_proxy"] = str(ROOT_IPC)
    src = tmp_path / "src.py"
    src.write_text("# a4sx\n")
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(src))
    inst = amdx._deploy_install_version(src_paths)
    p = pathlib.Path(inst["base"]) / "bin" / "ipc_proxy.py"
    assert amdx._sha256_file(str(p)) == amdx.IPC_PROXY_SHA and amdx._deploy_one_name(str(p))
    amdx._deploy_uninstall_version(inst["undo"])   # undo: gone with the new version folder
    assert not p.exists()


def test_a_sibling_that_doesnt_match_the_pin_is_refused_before_the_redeem(win, monkeypatch, tmp_path):
    bad = tmp_path / "ipc_proxy.py"
    bad.write_text("# not the pinned one\n")
    monkeypatch.setattr(amdx, "_ipc_proxy_candidates", lambda sha: [str(bad)])
    win.reg.on("POST", REDEEM, _redeem_ok())
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_RUNTIME, name="reviewer")
    assert REDEEM not in win.reg.paths("POST") and "redeem" not in win.steps


def test_the_ipc_proxy_source_is_the_verified_sibling():
    assert amdx._deploy_ipc_proxy_source() == str(ROOT_IPC)


def test_the_driver_gets_the_prompt_and_the_mesh_tools(deployed, win, monkeypatch):
    got = {}
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: got.update(kw) or 0, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    p, m = got["prompt"], got["mcp"]
    assert (p["name"], p["mesh"], p["account"], p["definer"]) == ("reviewer", "review-ring", ME, "Dana")
    assert p["instructors"] == [] and isinstance(p["computer"], str) and p["computer"]
    assert m == {"python": amdx.sys.executable, "cli": os.path.realpath(amdx.__file__),
                 "cfg": str(deployed / "claude"), "run": str(deployed / "run"), "name": "reviewer", "notices": os.path.join(amdx._ipc_state_dir("reviewer"), "sender-notices")}


def test_cell_run_end_to_end_gives_claude_code_the_prompt_file_and_the_mcp_config(deployed, monkeypatch):
    """POSIX, the real claude_stream_run (settings, MCP config, prompt file, env), with a fake Claude Code: its argv
    has --append-system-prompt-file and --mcp-config, the files hold the cell's name and point at this CLI, no token."""
    import tempfile
    short = tempfile.mkdtemp(prefix="a4e")
    os.chmod(short, 0o700)
    monkeypatch.setattr(amdx, "_deploy_control_endpoint", lambda d: (os.path.join(short, "c.sock"),
                                                                     os.path.join(d, "control.key")))
    monkeypatch.setattr(amdx, "_deploy_driver", lambda: amdx.claude_stream_run)
    seen = {}

    def fake_run(self):
        seen["argv"] = self.argv_for(None)
        return 0
    monkeypatch.setattr(amdx._CStreamDriver, "run", fake_run)
    _server(monkeypatch, {"state": "running", "hold": None})
    try:
        amdx.cmd_cell_run(_ns(name="reviewer"))
    finally:
        for f in os.listdir(short):
            os.unlink(os.path.join(short, f))
        os.rmdir(short)
    argv = seen["argv"]
    assert "--append-system-prompt-file" in argv and any(a.startswith("--mcp-config") for a in argv)
    prompt = (deployed / amdx.CSTREAM_PROMPT_FILE).read_text()
    assert "reviewer" in prompt and "Dana" in prompt
    mcp = json.loads((deployed / amdx.CSTREAM_MCP_FILE).read_text())
    srv = mcp["mcpServers"][amdx.GROK_MESH_MCP_NAME]
    assert srv["command"] == amdx.sys.executable and srv["args"] == ["-I", os.path.realpath(amdx.__file__),
                                                                    amdx.GROK_MESH_MCP_CMD]
    assert srv["env"][amdx.GROK_MESH_ENV_NAME] == "reviewer" and srv["env"][amdx.GROK_MESH_ENV_RUN] == str(deployed / "run")
    blob = json.dumps(mcp) + prompt
    assert SIGNIN_TOKEN not in blob and CELL_KEY not in blob


def test_the_mesh_tools_find_their_folders_on_windows_too(monkeypatch, tmp_path):
    """_grok_mesh_dirs used os.getuid, which Windows lacks: there the folders' owner and ACL decide (pf_owned_private)."""
    cfg, run = tmp_path / "cfg", tmp_path / "run"
    for p in (cfg, run):
        p.mkdir(mode=0o700)
    monkeypatch.setenv(amdx.GROK_MESH_ENV_CFG, str(cfg))
    monkeypatch.setenv(amdx.GROK_MESH_ENV_RUN, str(run))
    monkeypatch.setenv(amdx.GROK_MESH_ENV_NAME, "reviewer")
    assert amdx._grok_mesh_dirs() == (str(cfg), str(run), "reviewer")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, *a, **k: True)
    monkeypatch.delattr(amdx.os, "getuid")
    assert amdx._grok_mesh_dirs() == (str(cfg), str(run), "reviewer")


# ---- #2871 S1/S2/N2/N3: cell run through the real stream driver -----------------------------------------------------
class _FakeClaude:
    """A fake Claude Code process for the real driver: it stays up until its stdin is closed (a clean end) or it is
    killed; it answers the driver's mcp_status requests (a4sx's mesh server connected, as 2.1.340 does) and prints
    nothing else."""
    made: list = []

    def __init__(self, argv, **kw):
        import queue
        import threading
        self.argv, self.kw, self.returncode, self.pid = list(argv), kw, None, 4242
        self._done = threading.Event()
        self._lines = queue.Queue()
        me = self

        class Out:
            def readline(self):
                while not me._done.is_set():
                    try:
                        return me._lines.get(timeout=0.05)
                    except queue.Empty:
                        pass
                return b""

        class Err:
            def readline(self):
                me._done.wait(30)
                return b""

        class In:
            def write(self, b):
                for ln in bytes(b).splitlines():
                    msg = json.loads(ln)
                    if msg.get("type") == "control_request":
                        me._lines.put(json.dumps({"type": "control_response", "response": {
                            "subtype": "success", "request_id": msg["request_id"], "response": {"mcpServers": [
                                {"name": amdx.GROK_MESH_MCP_NAME, "status": "connected", "tools": [{"name": "ping"}]}]}}
                        }).encode() + b"\n")
                return len(b)

            def flush(self):
                pass

            def close(self):
                me._end(0)
        self.stdout, self.stderr, self.stdin = Out(), Err(), In()
        _FakeClaude.made.append(self)

    def _end(self, rc):
        if self.returncode is None:
            self.returncode = rc
        self._done.set()

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if not self._done.wait(timeout if timeout is not None else 30):
            import subprocess
            raise subprocess.TimeoutExpired("claude", timeout)
        return self.returncode

    def kill(self):
        self._end(-9)

    terminate = kill


def _real_driver(monkeypatch, deployed):
    import tempfile
    short = a4t_tmp.short_tmp()
    os.chmod(short, 0o700)
    monkeypatch.setattr(amdx, "_deploy_control_endpoint", lambda d: (os.path.join(short, "c.sock"),
                                                                     os.path.join(d, "control.key")))
    monkeypatch.setattr(amdx, "_deploy_driver", lambda: REAL_DRIVER)
    monkeypatch.setattr(amdx, "_deploy_win_popen", _FakeClaude)   # what deploy hands the driver as its popen
    _FakeClaude.made.clear()
    return short


def _cleanup(short):
    for f in os.listdir(short):
        os.unlink(os.path.join(short, f))
    os.rmdir(short)


def test_cell_run_through_the_real_driver_with_a_fake_claude_code(deployed, monkeypatch):
    """#2871 S1: the real claude_stream_run: Claude Code's argv has the prompt file and the MCP config (whose content
    is this cell's), the driver's status reaches status.json, control.key is there, and `cell restart`'s a4sx/exit
    ends the run with 75."""
    import threading
    short = _real_driver(monkeypatch, deployed)
    _server(monkeypatch, {"state": "running", "hold": None})
    seen = {}

    def restart_when_up():
        for _ in range(300):
            if _FakeClaude.made and (deployed / "control.key").exists() and \
                    _status(deployed).get("state") == "running":
                seen["key"] = (deployed / "control.key").exists()
                seen["status"] = _status(deployed)["state"]
                seen["answer"] = amdx._deploy_control_send(str(deployed), "a4sx/exit", {"code": 75})
                return
            amdx.time.sleep(0.02) if False else __import__("time").sleep(0.02)
    th = threading.Thread(daemon=True, target=restart_when_up)
    th.start()
    try:
        rc = amdx.cmd_cell_run(_ns(name="reviewer"))
    finally:
        th.join(10)
        _cleanup(short)
    assert rc == 75 and seen["answer"] == {"result": {"ok": True}} and seen["key"] and seen["status"] == "running"
    argv = _FakeClaude.made[0].argv
    assert argv[0] == json.loads((deployed / "cell.json").read_text())["claude"]
    assert "--append-system-prompt-file" in argv and any(a.startswith("--mcp-config") for a in argv)
    mcp = json.loads((deployed / amdx.CSTREAM_MCP_FILE).read_text())["mcpServers"][amdx.GROK_MESH_MCP_NAME]
    assert mcp["args"][1] == os.path.realpath(amdx.__file__) and mcp["env"][amdx.GROK_MESH_ENV_NAME] == "reviewer"
    assert mcp["env"][amdx.GROK_MESH_ENV_CFG] == str(deployed / "claude")
    env = _FakeClaude.made[0].kw["env"]
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == SIGNIN_TOKEN and env["DISABLE_AUTOUPDATER"] == "1"
    assert json.loads((deployed / "last_exit.json").read_text())["reason"] == "requested"


def test_a_failed_control_setup_closes_the_log_and_writes_no_running(deployed, monkeypatch):
    """#2871 S2: the control channel's setup fails (a taken pipe name): the driver's log fd is closed, and the cell's
    state isn't "running"."""
    short = _real_driver(monkeypatch, deployed)

    def taken(*a, **k):
        raise FileExistsError(17, "pipe name in use")
    monkeypatch.setattr(amdx, "_cstream_control_serve", taken)
    _server(monkeypatch, {"state": "running", "hold": None})
    before = set(os.listdir("/proc/self/fd"))
    try:
        with pytest.raises(FileExistsError):
            amdx.cmd_cell_run(_ns(name="reviewer"))
    finally:
        _cleanup(short)
    leaked = set(os.listdir("/proc/self/fd")) - before
    assert not [f for f in leaked if os.path.basename(os.readlink(f"/proc/self/fd/{f}") if os.path.exists(
        f"/proc/self/fd/{f}") else "").startswith("cstream")]
    assert _status(deployed)["state"] != "running" and _FakeClaude.made == []


def test_cell_restart_falls_back_when_the_control_client_cant_load(deployed, win, monkeypatch):
    """#2871 N2: _ensure_ipc_proxy exits (SystemExit) when it has no checked file: `cell restart` restarts the task."""
    amdx._ipc_write_private(str(deployed / "control.key"), "k" * 64)
    amdx._ipc_write_private(str(deployed / "control.json"), json.dumps({"endpoint": "x",
                                                                        "key_file": str(deployed / "control.key")}))

    def gone():
        raise SystemExit("no ipc_proxy.py")
    monkeypatch.setattr(amdx, "_cstream_ipc", gone)
    assert amdx.cmd_cell_restart(_ns(name="reviewer")) == 0 and win.steps[-1] == "restart"


def test_a_new_driver_text_for_the_same_state_reaches_status_json(deployed, win, monkeypatch):
    """#2871 N3: the driver's instructors or report texts come with the same state: each new text is written."""
    def drv(exe, d, **kw):
        kw["on_status"]({"state": "idle", "text": "running; may instruct it: «lead»"})
        kw["on_status"]({"state": "idle", "text": "running; may instruct it: «lead», «ops»"})
        kw["on_status"]({"state": "idle", "text": "running; may instruct it: «lead», «ops»"})   # same: not again
        seen.append(_status(deployed)["text"])
        return 0
    seen = []
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    win.events.clear()
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert seen == ["running; may instruct it: «lead», «ops»"]
    assert [e for e in win.events if e[0] == "running"].__len__() == 2


# ---- "You cell" with its owner named; the deployed cell's unconfirmed line --------------------------------
def _ipc():
    return load_python_module(ROOT_IPC, "ipc_b63", cache=False)


def test_the_unconfirmed_line_of_a_cell_with_a_terminal():
    ipc = _ipc()
    t = ipc.hc_chat_unconfirmed_text({"harness": None}, "msh_x", "reviewer", environ={})
    assert t == ("Messages from this cell to your person in «msh_x» wait: this cell hasn't confirmed your person's "
                 "You cell yet (the eight words). Your person runs `a4sx mesh me pin --cell reviewer` in a terminal "
                 "of their own.")


@pytest.mark.parametrize("raw, shown", [("Dana", "Dana"), ("Da\u202ena\nX", "Da na X"), ("D" * 300, "D" * 64),
                                        ("  Dana  ", "Dana")])
def test_the_unconfirmed_line_of_a_deployed_cell(raw, shown):
    ipc = _ipc()
    env = {} if raw is None else {"A4SX_CELL_DEFINER": raw}
    t = ipc.hc_chat_unconfirmed_text({"harness": "claude-stream"}, "msh_x", "reviewer", environ=env)
    assert t == ("Messages from this cell to your person in «msh_x» can't be delivered yet: a cell set up this way "
                 f"can't confirm your person's You cell in this version. Reach «{shown}» through one of the cells "
                 "that may instruct you.")


@pytest.mark.parametrize("raw", [None, "", "   ", " \t\n\r ", "\u202e\u200b"])
def test_the_unconfirmed_line_of_a_deployed_cell_with_no_definer(raw):
    """No definer (missing, empty, whitespace or nothing printable) -> "your person", never a
    placeholder inside the « »."""
    ipc = _ipc()
    env = {} if raw is None else {"A4SX_CELL_DEFINER": raw}
    t = ipc.hc_chat_unconfirmed_text({"harness": "claude-stream"}, "msh_x", "reviewer", environ=env)
    assert t == ("Messages from this cell to your person in «msh_x» can't be delivered yet: a cell set up this way "
                 "can't confirm your person's You cell in this version. Reach your person through one of the cells "
                 "that may instruct you.")
    assert t == ipc.HC_CHAT_TEXT_UNCONFIRMED_DEPLOYED_NO_DEFINER.format(mesh="msh_x")
    assert "«»" not in t and "whoever" not in t and not hasattr(ipc, "HC_CHAT_DEFINER_UNKNOWN")


def test_only_deploy_starts_a_claude_stream_proxy():
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    assert src.count('"--harness-kind", "claude-stream"') == 1
    assert src.index('"--harness-kind", "claude-stream"') > src.index("# --- `cell deploy`: a one-command")


def test_the_proxy_gets_the_definer_from_the_stored_record(deployed, monkeypatch):
    made, hardened = _fake_win_popen(monkeypatch)
    monkeypatch.setattr(amdx, "_deploy_proxy_argv", lambda *a: (["proxy", "run"], ()))
    monkeypatch.setenv("A4SX_CELL_DEFINER", "someone else")   # never inherited
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_start_proxy(str(deployed), cell, "\\\\.\\pipe\\LOCAL\\x", "k")
    assert made[0].kw["env"]["A4SX_CELL_DEFINER"] == "Dana"
    amdx._deploy_start_proxy(str(deployed), {**cell, "definer": None}, "\\\\.\\pipe\\LOCAL\\x", "k")
    assert "A4SX_CELL_DEFINER" not in made[1].kw["env"]


def test_no_bare_human_cell_in_the_agents_texts():
    ipc = _ipc()
    texts = [amdx.CSTREAM_CLASS_LABELS["own-human"], amdx.CSTREAM_PROMPT_UNSURE_HUMAN,
             amdx.CSTREAM_PROMPT_NEVER_SEND_HUMAN, amdx.CSTREAM_PROMPT_UNSURE_NONE, ipc.SENDER_CLASS_PHRASE_OWN_HUMAN,
             ipc.HC_CHAT_TEXT_UNCONFIRMED, ipc.HC_CHAT_TEXT_UNCONFIRMED_DEPLOYED,
             ipc.HC_CHAT_TEXT_UNCONFIRMED_DEPLOYED_NO_DEFINER]
    for t in texts:
        assert "human cell" not in t and "your You cell" not in t, t
        assert "You cell" in t, t


# ---- the VM run: staged before the redeem, the running script never replaced --------------------
def _bootstrap_layout(tmp_path, monkeypatch):
    """The bootstrap's layout: the runtime unpacked in versions\\<v>\\runtime, this a4sx as versions\\<v>\\bin\\a4sx.py
    (the script that runs) and the pinned ipc_proxy.py beside it."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    v = f"{amdx.__version__}+2026.12.09-py3.12.10-openssl3.5.10"
    base = tmp_path / "local" / "a4sx" / "versions" / v
    paths, rt, doc = _runtime(base)   # base/a4sx/runtime: moved to base/runtime below
    (base / "a4sx" / "runtime").rename(base / "runtime")
    (base / "a4sx").rmdir()
    paths = {"runtime": str(base / "runtime"), "manifest": str(base / "runtime" / "RUNTIME-MANIFEST.json"),
             "ipc_proxy": str(ROOT_IPC)}
    (base / "bin").mkdir()
    script = base / "bin" / "a4sx.py"
    script.write_text("# this a4sx, running\n")
    (base / "bin" / "ipc_proxy.py").write_bytes(ROOT_IPC.read_bytes())
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(script))
    return base, paths, script


def test_the_running_script_is_never_written_when_it_is_the_same(tmp_path, monkeypatch):
    """Point 1: from the bootstrap's layout bin\\a4sx.py IS the running script (Windows holds it open without
    FILE_SHARE_DELETE: the VM's Access denied); the same bytes are left as they are, nothing is replaced."""
    base, paths, script = _bootstrap_layout(tmp_path, monkeypatch)
    monkeypatch.setattr(amdx.sys, "argv", [str(script), "cell", "deploy"])
    ino = {p: os.stat(p).st_ino for p in (script, base / "bin" / "ipc_proxy.py")}
    wrote = []
    real = amdx.pf_write_private
    monkeypatch.setattr(amdx, "pf_write_private", lambda p, data: (wrote.append(p), real(p, data))[1])
    inst = amdx._deploy_install_version(paths)
    assert {p: os.stat(p).st_ino for p in ino} == ino
    assert not [p for p in wrote if os.path.dirname(p) == str(base / "bin")]
    assert all(not str(p).startswith(str(base / "runtime")) for p in wrote)   # the runtime in place: no copy
    assert pathlib.Path(inst["base"]) == base


@pytest.mark.parametrize("rel", ["a4sx.py", "ipc_proxy.py"])
def test_a_different_program_file_in_the_version_folder_is_refused_not_overwritten(tmp_path, monkeypatch, rel):
    base, paths, script = _bootstrap_layout(tmp_path, monkeypatch)
    me = tmp_path / "elsewhere" / "a4sx.py"   # this a4sx runs from elsewhere; the version folder has another build
    me.parent.mkdir()
    me.write_text("# this a4sx, running\n")
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(me))
    (base / "bin" / rel).write_text("# another build\n")
    with pytest.raises(amdx.DeployProgramDiffers) as e:
        amdx._deploy_install_version(paths)
    assert e.value.rel == os.path.join("bin", rel) and pathlib.Path(e.value.base) == base
    assert str(e.value) == f"its {os.path.join('bin', rel)} differs from the a4sx running this command"
    assert (base / "bin" / rel).read_text() == "# another build\n"


def test_deploy_never_targets_the_running_script(tmp_path, monkeypatch):
    """Point 5: _deploy_write_plain refuses sys.argv[0] and __file__ (whatever the caller passes)."""
    me = tmp_path / "running.py"
    me.write_text("# running\n")
    monkeypatch.setattr(amdx.sys, "argv", [str(me)])
    for target in (str(me), amdx.__file__):
        before = pathlib.Path(target).read_bytes()
        with pytest.raises(OSError, match="is the a4sx that is running"):
            amdx._deploy_write_plain(target, b"x")
        assert pathlib.Path(target).read_bytes() == before
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    deploy = src[src.index("# --- `cell deploy`: a one-command"):]
    assert "os.replace(" not in deploy and "pf_replace(" not in deploy   # every write goes through the guard
    assert deploy.count("pf_write_private(") == 1   # _deploy_write_plain only


def _staged(win, monkeypatch):
    """The fixture's install, with a real version folder (so bin and the version folder get their write tests)."""
    base = win.local / "a4sx" / "versions" / "v"
    monkeypatch.setattr(amdx, "_deploy_install_version", lambda src: (
        (base / "bin").mkdir(parents=True, exist_ok=True),
        {"version": "v", "launcher": win.launcher, "base": str(base)})[1])
    return base


@pytest.mark.parametrize("which", ["root", "version", "bin", "cell", "state"])
def test_a_folder_that_fails_its_write_test_leaves_the_code_unused(win, monkeypatch, which):
    """Point 2: a write test in every folder deploy writes into, before the redeem; a failure costs nothing."""
    win.reg.on("POST", REDEEM, _redeem_ok())
    base = _staged(win, monkeypatch)
    folder = {"root": win.local / "a4sx", "version": base, "bin": base / "bin",
              "cell": _deploy_dir(_state_dir()), "state": pathlib.Path(amdx._ipc_state_dir("reviewer"))}[which]
    real = amdx.pf_create_private

    def create(p):
        if os.path.dirname(p) == str(folder) and ".a4sx-write-test-" in p:
            raise PermissionError(13, "Access is denied", p)
        return real(p)
    monkeypatch.setattr(amdx, "pf_create_private", create)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    msg = str(e.value)
    assert msg == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_STAGE, name="reviewer")
    assert REDEEM not in win.reg.paths("POST") and "redeem" not in win.steps
    assert not _deploy_dir(_state_dir()).exists() and not (_state_dir() / "a4sx" / "deploy").exists()
    assert not pathlib.Path(amdx._ipc_state_dir("reviewer")).exists()
    assert not [p for p in folder.parent.rglob(".a4sx-write-test-*")] if folder.parent.exists() else True


def test_a_write_failure_in_bin_leaves_the_code_unused(win, monkeypatch):
    """Writing bin\\a4sx.py fails (the VM's Access denied): before the redeem, the code unused."""
    win.reg.on("POST", REDEEM, _redeem_ok())

    def install(src):
        raise PermissionError(13, "Access is denied", str(win.local / "a4sx" / "versions" / "v" / "bin" / "a4sx.py"))
    monkeypatch.setattr(amdx, "_deploy_install_version", install)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    assert str(e.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_STAGE, name="reviewer")
    assert REDEEM not in win.reg.paths("POST") and "redeem" not in win.steps
    assert not (_state_dir() / "a4sx" / "deploy").exists()


def test_a_different_bin_file_is_refused_before_the_redeem_with_runtime_bad(win, monkeypatch):
    win.reg.on("POST", REDEEM, _redeem_ok())
    base = win.local / "a4sx" / "versions" / "v"

    def install(src):
        raise amdx.DeployProgramDiffers(str(base), os.path.join("bin", "a4sx.py"))
    monkeypatch.setattr(amdx, "_deploy_install_version", install)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    assert str(e.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_STAGE, name="reviewer")
    assert REDEEM not in win.reg.paths("POST")


def test_an_existing_folder_others_can_write_is_refused_never_tightened(win, monkeypatch):
    """Point 3: the bootstrap's bin is never changed; one another account can write is refused before the redeem."""
    win.reg.on("POST", REDEEM, _redeem_ok())
    base = win.local / "a4sx" / "versions" / "v"
    (base / "bin").mkdir(parents=True)
    os.chmod(base / "bin", 0o777)
    monkeypatch.setattr(amdx, "_deploy_install_version", lambda src: {"version": "v", "launcher": win.launcher,
                                                                      "base": str(base)})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    assert str(e.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_STAGE, name="reviewer")
    assert oct(os.stat(base / "bin").st_mode & 0o777) == "0o777"   # left exactly as it was
    assert REDEEM not in win.reg.paths("POST") and (base / "bin").is_dir()


def test_after_a_failure_after_the_redeem_nothing_is_left(win):
    """Point 3: the deploy\\ folder this run made goes too, when empty; the key is revoked."""
    win.reg.on("POST", REDEEM, _redeem_ok())
    win.reg.on("POST", REVOKE, (204, {}))
    win.register = {"ok": False, "error": "no"}
    assert not (_state_dir() / "a4sx" / "deploy").exists()
    with pytest.raises(SystemExit, match="nothing was\\s+left on this computer|nothing was left"):
        amdx.cmd_cell_deploy(_ns())
    assert "redeem" in win.steps and REVOKE in win.reg.paths("POST")
    assert not (_state_dir() / "a4sx" / "deploy").exists(), list((_state_dir() / "a4sx").rglob("*"))
    assert not pathlib.Path(amdx._ipc_state_dir("reviewer")).exists()
    assert not (_state_dir() / "a4sx" / "agents").exists()


def test_an_existing_deploy_folder_and_state_folder_stay(win, monkeypatch):
    win.reg.on("POST", REDEEM, _redeem_ok())
    win.reg.on("POST", REVOKE, (204, {}))
    win.register = {"ok": False, "error": "no"}
    (_state_dir() / "a4sx" / "deploy").mkdir(parents=True)
    sdir = pathlib.Path(amdx._ipc_state_dir("reviewer"))
    sdir.mkdir(parents=True)
    (sdir / "keep").write_text("x")
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    assert (_state_dir() / "a4sx" / "deploy").is_dir() and not _deploy_dir(_state_dir()).exists()
    assert (sdir / "keep").read_text() == "x"   # not this run's: never removed


@pytest.mark.parametrize("n", [20, 160])
def test_a_cut_why_ends_with_an_ellipsis(n):
    long = "[WinError 5] Access is denied: 'C:\\Users\\exampleuser\\AppData\\Local\\a4sx\\versions\\0.59.119+2026.12.09-" \
           "py3.12.10-openssl3.5.10\\bin\\a4sx.py.5e059b8f24f8182f.tmp'"
    got = amdx._deploy_why(OSError(long), n)
    assert len(got) == min(n, len(long))
    assert got.endswith("\u2026") if len(long) > n else got == long
    assert amdx._deploy_why("short\x1b[1m") == "short[1m"


def test_no_generated_file_name_ends_in_a_dot_or_a_space():
    """Point 5 (no Windows CI runner): every temp-name f-string in the deploy code and pf_write_private ends in a
    letter; the version folder's name can't end in "." (Windows drops it); the name helpers agree."""
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    deploy = src[src.index("# --- `cell deploy`: a one-command"):]
    head = src[src.index("def pf_write_private("):src.index("def pf_fchmod(")]
    names = re.findall(r'f"(\{[^"]*\}[^"]*\.(?:tmp|token_hex[^"]*)[^"]*)"', deploy + head)
    names += re.findall(r'f"(\.a4sx-[^"]*)"', deploy)
    assert names, "no temp names found: the scan is broken"
    for n in names:
        assert not n.endswith((".", " ")) and re.search(r"[A-Za-z0-9}]$", n), n
    for v in ("1.0.", "1.0+x.", "a ", ".", "+", "1.0+2026.12.09-py3.12.10-openssl3.5.10."):
        assert not amdx.DEPLOY_VERSION_RE.fullmatch(v), v
    assert amdx.DEPLOY_VERSION_RE.fullmatch(f"{amdx.__version__}+2026.12.09-py3.12.10-openssl3.5.10")
    for name in ("a", "reviewer", "a-b-9"):
        assert not amdx._deploy_cell_dir(None, name).endswith((".", " "))
    for bad in ("a.", "a ", "a-", "-a"):
        assert not amdx.MESH_CELL_NAME_RE.fullmatch(bad)


@pytest.mark.parametrize("prof", [None, "", "   ", "\u202e\u200b"])
def test_text_a_without_a_profile_name_never_shows_a_question_mark(capsys, prof):
    amdx._deploy_say_profile_a({"definer": "Dana", "profile": prof}, None)
    err = capsys.readouterr().err
    assert err.strip() == "a4sx: " + amdx.DEPLOY_TEXT_PROFILE_A_NO_NAME.format(definer="Dana")
    assert "«?»" not in err and "«»" not in err
    assert amdx.DEPLOY_TEXT_PROFILE_A_NO_NAME.format(definer="Dana") == (
        "This cell gets its model access from one of «Dana»'s launch profiles. The agent can read that access, and a "
        "message from another cell could steer it into sending it out.")
    amdx._deploy_say_profile_a({"definer": "Dana", "profile": "team-router"}, None)
    assert amdx.DEPLOY_TEXT_PROFILE_A.format(definer="Dana", profile="team-router") in capsys.readouterr().err



# ---- the mesh-tools gate, deploy's side --------------------------------------------------------
def test_mesh_tools_down_is_written_once_held_and_said_in_full(deployed, win, monkeypatch):
    text = amdx.CSTREAM_TEXT_MESH_TOOLS_DOWN.format(cell="reviewer", prog=amdx.PROG)

    def drv(exe, d, **kw):
        assert kw["mcp"]   # a deployed cell always expects its mesh tools
        for _ in range(3):
            kw["on_status"]({"state": "mesh_tools_down", "text": text})
        return amdx.CSTREAM_RC_MESH_TOOLS_DOWN
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    win.events.clear()
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    st = _status(deployed)
    assert (st["state"], st["detail"], st["text"]) == ("stopped", "mesh_tools_down", text)
    assert [e for e in win.events if e[0] == "stopped"] == [("stopped", text)]
    assert amdx._deploy_state_text({"name": "reviewer"}, "stopped", "mesh_tools_down") == text

# ---- the VM rerun: the proxy from the version folder, its stderr, retry not hold, the log's BOM ---
def test_a_deployed_cell_runs_the_proxy_of_its_version_folder_in_place(tmp_path, monkeypatch):
    vb = tmp_path / "versions" / "v" / "bin"
    vb.mkdir(parents=True)
    (vb / "a4sx.py").write_text("# a4sx\n")
    (vb / "ipc_proxy.py").write_bytes(ROOT_IPC.read_bytes())
    monkeypatch.setattr(amdx, "__file__", str(vb / "a4sx.py"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert amdx._deploy_proxy_file() == str(vb / "ipc_proxy.py")
    assert amdx._IPC_VERIFIED[str(vb / "ipc_proxy.py")] == amdx.IPC_PROXY_SHA
    assert not (tmp_path / "state").exists()   # nothing into <state>\a4sx\bin
    (vb / "ipc_proxy.py").write_text("# changed\n")
    with pytest.raises(amdx.ConfigError, match="doesn't match this a4sx"):
        amdx._deploy_proxy_file()
    src = pathlib.Path(amdx.__file__ if amdx.__file__.endswith("amdx.py") else ROOT_IPC.parent / "amdx.py")
    pre = (ROOT_IPC.parent / "amdx.py").read_text("utf-8")
    body = pre[pre.index("def _deploy_proxy_pre("):]
    body = body[:body.index("\ndef ", 10)]
    assert "_deploy_proxy_file()" in body and "_ipc_proxy_path()" not in body and src


def _dying_proxy(monkeypatch, tmp_path, code):
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: False)
    monkeypatch.setattr(amdx, "_deploy_proxy_argv", lambda d, cell, ep, kf: ([sys.executable, "-c", code], ()))
    d = tmp_path / "cell"
    d.mkdir(mode=0o700)
    monkeypatch.setattr(amdx, "_ipc_state_dir", lambda name: str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "DEPLOY_MINT_WAIT_S", 10)
    return d


def test_a_proxy_that_dies_says_why_in_the_cells_log(tmp_path, monkeypatch):
    code = ("import sys; sys.stderr.write('Traceback: boom\\nkey sk-ant-oat01-' + 'X' * 60 + ' ge_read_' + 'Y' * 40 + "
            "'\\nOSError: [WinError 5] Access is denied\\n'); sys.exit(3)")
    d = _dying_proxy(monkeypatch, tmp_path, code)
    out, proc = amdx._deploy_proxy_mint(str(d), {"name": "reviewer"}, "ep", "kf")
    assert out == "failed"
    log = (d / "cell.log").read_text("utf-8")
    assert "ended with exit status 3" in log and "boom" in log and "Access is denied" in log
    assert "X" * 20 not in log and "Y" * 20 not in log and "[hidden]" in log
    assert "its own log" not in log   # no proxy.log: no pointer to it
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "proxy.log").write_text("{}\n")
    amdx._deploy_proxy_mint(str(d), {"name": "reviewer"}, "ep", "kf")
    assert str(tmp_path / "state" / "proxy.log") in (d / "cell.log").read_text("utf-8")
    assert oct(os.stat(d / "run" / "proxy.stderr").st_mode & 0o777) == "0o600"


def test_a_proxy_that_ends_silently_says_so(tmp_path, monkeypatch):
    d = _dying_proxy(monkeypatch, tmp_path, "import sys; sys.exit(0)")
    assert amdx._deploy_proxy_mint(str(d), {"name": "reviewer"}, "ep", "kf")[0] == "failed"
    assert "ended with exit status 0, saying nothing on stderr" in (d / "cell.log").read_text("utf-8")


def test_a_failed_start_is_retry_not_installed_and_not_held(deployed, win, monkeypatch):
    """ point 3: a transient failure says `retry` with its reason and tries again at the next
    5-minute start; the event log gets it once."""
    _server(monkeypatch, None, None, {"state": "running", "hold": None})
    win.events.clear()
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "failed")
    assert _retry_at(st["text"]) == _retry_at(amdx.DEPLOY_TEXT_RETRY.format(name="reviewer",
                                                                            why=amdx.DEPLOY_TEXT_RETRY_WHY["failed"]))
    assert json.loads((deployed / "last_exit.json").read_text())["reason"] == "retry"
    _next_try_now(deployed)
    amdx.cmd_cell_run(_ns(name="reviewer"))   # the next start after the backoff: tried again, quietly
    assert [e for e in win.events if e[0] == "retry"].__len__() == 1
    assert len(_Proxy.started) == 0
    _next_try_now(deployed)
    amdx.cmd_cell_run(_ns(name="reviewer"))   # the network is up now: it starts
    assert _status(deployed)["state"] == "running" and len(_Proxy.started) == 1


@pytest.mark.parametrize("outcome, state", [("declined", "declined"), ("expired", "expired")])
def test_refusals_that_wont_change_still_hold(deployed, win, monkeypatch, outcome, state):
    _server(monkeypatch, {"state": outcome, "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert _status(deployed)["state"] == state
    assert json.loads((deployed / "last_exit.json").read_text())["reason"] == "clean"


def test_the_cell_log_has_a_bom_on_windows_and_status_reads_it(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_log_bom", lambda: True)
    amdx._deploy_log(str(tmp_path), "state running: «reviewer» runs in «review-ring»")
    amdx._deploy_log(str(tmp_path), "second «line»")
    raw = (tmp_path / "cell.log").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and raw.count(b"\xef\xbb\xbf") == 1   # only at creation
    assert raw.decode("utf-8-sig").count("«") == 3
    tail = amdx._deploy_log_tail(str(tmp_path))
    assert tail[0].split(" ", 1)[1] == "state running: «reviewer» runs in «review-ring»" and "\ufeff" not in tail[0]
    monkeypatch.setattr(amdx, "_deploy_log_bom", lambda: False)
    amdx._deploy_log(str(tmp_path / "x"), "a") if (tmp_path / "x").mkdir() is None else None
    assert not (tmp_path / "x" / "cell.log").read_bytes().startswith(b"\xef\xbb\xbf")


def test_undeploy_of_the_last_cell_removes_the_empty_deploy_folder(deployed, win):
    """Only that folder, only when empty; another cell's folder keeps it."""
    other = deployed.parent / "other"
    other.mkdir()
    amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert deployed.parent.is_dir() and other.is_dir()
    other.rmdir()
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    win.prov.reissue()   # a new link: the first token is spent
    assert amdx.cmd_cell_deploy(_ns()) == 0
    amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert not deployed.parent.exists() and (deployed.parent.parent).is_dir()



def test_a_never_launched_name_reaches_its_first_mint_with_the_real_proxy(win, monkeypatch):
    """no seam on the proxy's side: a name never launched here (an empty state root), the
    real ipc_proxy.py and its real `identity` command, `cell run` up to the proxy's first mint against the registry.
    Before, the proxy ended with exit 3 ("the agent has no identity yet"): no credential request ever came."""
    import tempfile
    monkeypatch.setattr(amdx, "_deploy_identity", REAL_IDENTITY)
    monkeypatch.setattr(amdx, "_deploy_sock_path_max", REAL_SOCK_MAX)
    monkeypatch.setenv("XDG_STATE_HOME", a4t_tmp.short_tmp())   # pytest's tmp paths are too long for sockets
    state_root = _state_dir() / "a4sx"
    assert not (state_root / "agents").exists() and not (state_root / "harness").exists()   # never launched
    win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    cred = f"/meshes/{MESH}/credential"

    def mint(r):   # the kit's stub answer: a member token for that instance
        import base64

        def b64u(b):
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
        now = int(time.time())
        claims = {"iss": "stub", "sub": IID, "aud": MESH, "mbr": "mbr_stub", "role": "member", "iat": now,
                  "exp": now + 3600, "cnf": {"spki_s256": ""}}
        return 200, {"member_token": ".".join([b64u(json.dumps({"alg": "RS256", "typ": "a4sx-member+jwt"}).encode()),
                                               b64u(json.dumps(claims).encode()), b64u(b"stub")])}
    win.reg.on("POST", cred, mint)
    assert amdx.cmd_cell_deploy(_ns()) == 0
    d = _deploy_dir(_state_dir())
    ident = json.loads((state_root / "agents" / "reviewer" / "identity.json").read_text())
    assert (d / "claude" / amdx.IPC_OVERLAY_MARKER).read_text().strip() == ident["aid"]
    assert (d / "run" / amdx.IPC_HRUN_MARKER).read_text().strip() == ident["aid"]
    assert not list((d / "claude").iterdir())[1:] and not (state_root / "harness").exists()   # only the marker
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: False)   # the POSIX start of the same proxy
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)   # Windows' tier (reduced): no bubblewrap there
    win.reg.on("POST", f"/meshes/{MESH}/instances", lambda r: (201, {"instance": {   # as the kit's stub answers
        "instance_id": IID, "aid": (r.body or {}).get("aid"), "status": "active"}}))
    monkeypatch.setattr(amdx, "DEPLOY_MINT_WAIT_S", 6)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    log = (d / "cell.log").read_text("utf-8")
    assert "no identity" not in log and "marker" not in log, log
    assert cred in win.reg.paths("POST"), (log, (d / "run" / amdx.DEPLOY_PROXY_STDERR).read_text())
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    evs = [json.loads(x).get("ev") for x in plog.read_text().splitlines() if x.startswith("{")]
    assert "start" in evs   # it ran past its guard; the credential request above is its first mint


def test_a_removed_marker_is_made_again_at_the_next_start_and_another_agents_is_refused(deployed, win):
    d = deployed
    (d / "run" / amdx.IPC_HRUN_MARKER).unlink()
    amdx._deploy_proxy_prepare(str(d), "reviewer", str(ROOT_IPC))
    assert (d / "run" / amdx.IPC_HRUN_MARKER).read_text() == "I" + "a" * 43 + "\n"
    (d / "claude" / amdx.IPC_OVERLAY_MARKER).write_text("I" + "b" * 43 + "\n")
    with pytest.raises(amdx.ConfigError, match="another agent"):
        amdx._deploy_proxy_prepare(str(d), "reviewer", str(ROOT_IPC))
    os.chmod(d / "run", 0o755)
    (d / "claude" / amdx.IPC_OVERLAY_MARKER).write_text("I" + "a" * 43 + "\n")
    with pytest.raises(amdx.ConfigError, match="isn't private"):
        amdx._deploy_proxy_prepare(str(d), "reviewer", str(ROOT_IPC))


def test_a_cell_folder_too_long_for_its_sockets_is_refused_before_the_redeem(win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_sock_path_max", REAL_SOCK_MAX)
    monkeypatch.setenv("XDG_STATE_HOME", str(_state_dir() / ("x" * 90)))
    name = "reviewer"
    if sys.platform == "win32":   # the folder is LOCALAPPDATA's there: short enough for the ipc-proxy's socket, a long name
        monkeypatch.setenv("LOCALAPPDATA", a4t_tmp.short_tmp())
        amdx._win_sock_path_check(None)
        name = "r" * 48
    win.reg.on("POST", REDEEM, _redeem_ok(name=name))
    said = []
    real = amdx._deploy_proxy_prepare
    monkeypatch.setattr(amdx, "_deploy_proxy_prepare", lambda *a: _said(said, real, *a))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns(name=name))
    assert str(e.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_STAGE, name=name) and REDEEM not in win.reg.paths("POST")
    if sys.platform == "win32":
        assert len(said) == 1 and said[0].startswith("the cell's folder is too long for its sockets (")


def _said(said, fn, *a):
    try:
        return fn(*a)
    except amdx.ConfigError as e:
        said.append(str(e))
        raise


@pytest.mark.skipif(sys.platform != "win32", reason="the ipc-proxy's own socket lies below LOCALAPPDATA only on Windows")
def test_a_localappdata_too_long_for_the_proxys_socket_is_refused_before_the_code_is_read(win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_sock_path_max", REAL_SOCK_MAX)
    monkeypatch.setattr(amdx, "_deploy_read_token", lambda a: pytest.fail("the code was read"))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    run = f"{win.local}\\a4sx-run"
    assert str(e.value).startswith(f"a4sx: The path of the folder {run} is too long for a4sx on Windows: it has {len(run)} ")
    assert win.reg.paths("POST") == [] and win.steps == [] and not win.local.exists()


# ---- integration review ---------------------------------------------------------
@pytest.mark.parametrize("code, group", sorted(amdx.DEPLOY_REFUSED_GROUPS.items()))
def test_f4_a_permanent_refusal_holds_the_cell_with_its_own_text(deployed, win, monkeypatch, code, group):
    stopped = []
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: ("refused:" + code, _Proxy()))
    monkeypatch.setattr(amdx, "_deploy_stop_proxy", lambda p: (stopped.append(p), True)[1])
    win.events.clear()
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "refused:" + code) and stopped   # the proxy is stopped
    want = (amdx.DEPLOY_TEXT_REVOKED if group == "revoked" else amdx.DEPLOY_TEXT_MOVED if group == "moved"
            else amdx.DEPLOY_TEXT_REFUSED[group]).format(
        name="reviewer", mesh="review-ring", prog=amdx.PROG, definer="Dana", code=code)
    assert st["text"] == want and "{" not in want
    calls = []
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda *a: calls.append(a) or ("ok", None))
    for _ in range(2):   # held over the 5-minute repeat: no start, no new line
        assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert calls == [] and [e for e in win.events if e[0] == "stopped"].__len__() == 1
    assert json.loads((deployed / "last_exit.json").read_text())["reason"] == "held"
    sent = []
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: sent.append(m))
    win.steps.clear()
    for cmd in (amdx.cmd_cell_restart, amdx.cmd_cell_start):   # the registry's own "no": that text, nothing started
        with pytest.raises(SystemExit) as e:
            cmd(_ns(name="reviewer"))
        assert str(e.value) == "a4sx: " + want
    assert sent == [] and win.steps == [] and _status(deployed)["detail"] == "refused:" + code


def test_f4_the_texts_for_update_and_key_in_use_say_what_to_do():
    assert "needs a newer a4sx than this cell has" in amdx.DEPLOY_TEXT_REFUSED["update"]
    assert amdx.DEPLOY_TEXT_RETRY_WHY_CODE["key_in_use"] == "another a4sx on this computer is using the cell's key"
    assert amdx.DEPLOY_TEXT_STATUS["moved"] == "stopped: it was started on another computer"
    assert amdx.DEPLOY_TEXT_REVOKED == (
        "The cell «{name}» stopped: its key was revoked or it was removed from «{mesh}», so it won't start again. To "
        "use it again, remove it from this computer with `{prog} cell undeploy {name}`, then ask «{definer}» for a new "
        "link.")
    assert amdx.DEPLOY_TEXT_STATUS["revoked"] == "stopped: its key was revoked or it was removed from the mesh"
    assert {c for c, g in amdx.DEPLOY_REFUSED_GROUPS.items() if g == "revoked"} == {"instance_revoked", "member_inactive"}
    assert "auth_invalid" not in amdx.DEPLOY_REFUSED_GROUPS and "auth_missing" not in amdx.DEPLOY_REFUSED_GROUPS


def test_n12_a_mesh_tools_down_hold_is_reported_as_itself(deployed):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "stopped", "mesh_tools_down")
    assert amdx._deploy_start(str(deployed), cell, "ep", "kf") == ("mesh_tools_down", None)


def test_f1_no_token_fragment_survives_any_clip_edge(tmp_path, monkeypatch):
    tok = "sk-ant-oat01-" + "Q" * 80
    for pad in range(0, 700, 37):
        d = tmp_path / f"c{pad}"
        (d / "run").mkdir(parents=True)
        body = ("x" * 70 + "\n") * 1000 + "y" * pad + " " + tok + " " + "z" * (600 - pad % 600) + "\nlast line\n"
        (d / "run" / amdx.DEPLOY_PROXY_STDERR).write_text(body)
        p = types.SimpleNamespace(poll=lambda: 3, a4sx_stderr=str(d / "run" / amdx.DEPLOY_PROXY_STDERR))
        amdx._deploy_proxy_said(str(d), p, str(tmp_path / "nope.log"))
        log = (d / "cell.log").read_text("utf-8")
        assert not re.search(r"Q{3,}", log), (pad, log[-300:])
        assert "its own log" not in log


def test_n11_an_existing_launcher_is_put_back_on_a_refusal(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    old = tmp_path / "local" / "a4sx" / "launcher" / "a4sx.ps1"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"# an older launcher\n")
    src_paths, rt, doc = _runtime(tmp_path / "unpacked")
    src_paths["ipc_proxy"] = str(ROOT_IPC)
    src = tmp_path / "src.py"
    src.write_text("# a4sx\n")
    monkeypatch.setattr(amdx, "_deploy_cli_source", lambda: str(src))
    inst = amdx._deploy_install_version(src_paths)
    assert old.read_text() == amdx.DEPLOY_LAUNCHER_PS1
    amdx._deploy_uninstall_version(inst["undo"])
    assert old.read_bytes() == b"# an older launcher\n"


def test_the_stubs_pattern_starts_on_the_token_and_never_holds(tmp_path, monkeypatch):
    """Mesh_token, then mesh_stopped auth_invalid (a JWKS it couldn't fetch): the first
    decisive event wins (the cell starts); a start that only sees the mesh_stopped is a retry, never a hold."""
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    log = tmp_path / "proxy.log"
    _proxy_log(log, {"ev": "mesh_token", "exp": 9}, {"ev": "mesh_stopped", "code": "auth_invalid"})
    assert amdx._deploy_wait_mint(None, str(log), 0, timeout=1) == "ok"
    log2 = tmp_path / "proxy2.log"
    _proxy_log(log2, {"ev": "mesh_stopped", "code": "auth_invalid"})
    assert amdx._deploy_wait_mint(None, str(log2), 0, timeout=1) == "unverified:auth_invalid"


def test_an_unverified_start_is_a_retry_with_its_code(deployed, win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: ("unverified:auth_invalid", None))
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "unverified:auth_invalid")
    assert _retry_at(st["text"]) == _retry_at(amdx.DEPLOY_TEXT_RETRY.format(
        name="reviewer", why="it couldn't verify the mesh's answer (auth_invalid); the cell's log says why"))
    calls = []
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda *a: calls.append(1) or ("unverified:auth_invalid", None))
    _next_try_now(deployed)
    amdx.cmd_cell_run(_ns(name="reviewer"))   # not held: tried again
    assert calls == [1]


def test_a_registry_revocation_on_the_mint_holds_with_the_revoked_text(deployed, win, monkeypatch):
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: (
        amdx._deploy_mint_outcome({"ev": "mint_failed", "code": "instance_revoked"}), None))
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "refused:instance_revoked")
    assert st["text"] == amdx.DEPLOY_TEXT_REVOKED.format(name="reviewer", mesh="review-ring", prog=amdx.PROG,
                                                         definer="Dana")



# ---- B-STOP / B-UNDEPLOY: processes and files, checked by pid -----------
_RUNNER = r"""
import importlib.util, os, subprocess, sys, time
spec = importlib.util.spec_from_file_location("amdx_runner", sys.argv[1])
amdx = importlib.util.module_from_spec(spec); spec.loader.exec_module(amdx)
d = sys.argv[2]
amdx._deploy_restart_seen(d, {})
for kind in ("proxy", "claude"):
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
    amdx._deploy_run_note_child(d, kind, p.pid)
open(os.path.join(d, "runner.ready"), "w").close()
time.sleep(300)
"""


def _start_runner(tmp_path, d):
    import subprocess
    script = tmp_path / "runner.py"
    script.write_text(_RUNNER)
    p = subprocess.Popen([sys.executable, str(script), amdx.__file__, str(d)])
    end = time.time() + 30
    while not (d / "runner.ready").exists():
        assert time.time() < end and p.poll() is None
        time.sleep(0.05)
    (d / "runner.ready").unlink()
    rec = json.loads((d / "run.json").read_text())
    pids = [rec["pid"]] + [c["pid"] for c in rec["children"]]
    assert len(pids) == 3 and all(amdx._deploy_proc_ident(x) for x in pids)
    return p, pids


def _gone(pids, wait=5.0):
    """Every one of `pids` has ended (a zombie not yet reaped by its parent counts as ended)."""
    end = time.time() + wait
    while True:
        alive = [x for x in pids if amdx._deploy_proc_ident(x) is not None]
        if not alive or time.time() >= end:
            return not alive
        time.sleep(0.1)


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(amdx, "DEPLOY_END_WAIT_S", 0.5)   # no control channel here: straight to ending the tree


def test_stop_ends_the_runner_and_its_whole_tree(deployed, win, tmp_path, quick):
    p, pids = _start_runner(tmp_path, deployed)
    try:
        assert amdx.cmd_cell_stop(_ns(name="reviewer")) == 0
        assert _gone(pids), [amdx._deploy_proc_ident(x) for x in pids]
        assert (deployed / "stopped").exists() and _status(deployed)["detail"] == "stopped"
    finally:
        p.kill()
        p.wait()


def test_undeploy_ends_the_tree_then_removes_every_folder_of_the_cell(deployed, win, tmp_path, quick):
    p, pids = _start_runner(tmp_path, deployed)
    cell = json.loads((deployed / "cell.json").read_text())
    kroot = pathlib.Path(amdx._mesh_key_root())
    inst = kroot / "reviewer" / "mesh" / cell["mesh_id"]   # what the proxy's first start writes
    inst.mkdir(parents=True)
    for f in ("key.pem", "cert.pem", "cert.der", "instance.json", "peers.json"):
        (inst / f).write_text("x")
    agent = pathlib.Path(amdx._ipc_state_dir("reviewer"))
    agent.mkdir(parents=True, exist_ok=True)
    for f in ("proxy.log", "dedup.log"):
        (agent / f).write_text("x")
    (agent.parent / "identity.json").write_text("{}")
    for f in ("a4sx-cell-prompt.md", "claude-settings.json", "claude-stream.log", "mcp.json"):
        (deployed / f).write_text("x")
    (deployed / "run" / "proxy.stderr").write_text("x")
    try:
        assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
        assert _gone(pids)
        state_root = _state_dir() / "a4sx"
        named = [x for x in state_root.rglob("*") if "reviewer" in x.name or "reviewer" in str(x.relative_to(state_root))]
        assert named == [], named
        assert win.steps[-1] == "unregister"   # the task last
    finally:
        p.kill()
        p.wait()


def test_a_runner_that_wont_die_keeps_the_task_and_the_record(deployed, win, tmp_path, quick, monkeypatch):
    p, pids = _start_runner(tmp_path, deployed)
    monkeypatch.setattr(amdx, "DEPLOY_KILL_WAIT_S", 0.3)
    monkeypatch.setattr(amdx, "_deploy_proc_end_checked", lambda rec, hard=False: None)   # it doesn't die
    try:
        win.steps.clear()
        with pytest.raises(SystemExit) as e:
            amdx.cmd_cell_undeploy(_ns(name="reviewer"))
        img = os.path.basename(os.path.realpath(sys.executable))   # the runner (alive) is named, file name only
        assert str(e.value) == "a4sx: " + amdx.DEPLOY_TEXT_UNDEPLOY_FAILED_PID.format(name="reviewer", pid=pids[0],
                                                                                     image=img, prog=amdx.PROG)
        assert "unregister" not in win.steps and (deployed / "cell.json").exists() and (deployed / "run.json").exists()
        with pytest.raises(SystemExit) as e:
            amdx.cmd_cell_stop(_ns(name="reviewer"))
        assert str(e.value) == "a4sx: " + amdx.DEPLOY_TEXT_STOP_FAILED.format(name="reviewer", pid=pids[0], image=img,
                                                                             prog=amdx.PROG)
    finally:
        for x in pids:
            try:
                os.kill(x, 9)
            except OSError:
                pass
        p.wait()


def test_a_second_runner_touches_nothing(deployed, win, monkeypatch):
    """The lock first; status, cell.log, last_exit and run\\ stay byte-identical."""
    assert amdx._deploy_runner_lock(str(deployed))
    try:
        snap = {f: (deployed / f).read_bytes() for f in ("status.json", "cell.log") if (deployed / f).exists()}
        run_before = sorted(x.name for x in (deployed / "run").iterdir()) if (deployed / "run").exists() else None
        import multiprocessing
        ctx = multiprocessing.get_context("fork")
        q = ctx.Queue()

        def second():   # another process: the lock is per process
            amdx._DEPLOY_LOCK.clear()
            q.put(amdx._deploy_runner_lock(str(deployed)))
        pr = ctx.Process(target=second)
        pr.start()
        pr.join(10)
        assert q.get(timeout=5) is False
        started = []
        monkeypatch.setattr(amdx, "_deploy_start", lambda *a: started.append(a) or ("running", None))
        monkeypatch.setattr(amdx, "_deploy_runner_lock", lambda d: False)   # as the second runner sees it
        assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
        assert started == [] and not (deployed / "last_exit.json").exists()
        assert {f: (deployed / f).read_bytes() for f in snap} == snap
        assert (sorted(x.name for x in (deployed / "run").iterdir()) if (deployed / "run").exists() else None) == run_before
    finally:
        amdx._deploy_runner_unlock()


def test_the_task_root_ending_ends_the_runner(tmp_path):
    """Item 4: the launcher passes the task's process (pid:creation time); when it ends, the runner ends its children
    and itself."""
    import subprocess
    root = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
    ident = amdx._deploy_proc_ident(root.pid)
    d = tmp_path / "cell"
    d.mkdir()
    code = ("import importlib.util, sys, time\n"
            "spec = importlib.util.spec_from_file_location('a', sys.argv[1]); a = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(a)\na._deploy_watch_root(sys.argv[2])\nopen(sys.argv[2] + '/w', 'w').close()\n"
            "time.sleep(60)\nsys.exit(7)\n")
    env = dict(os.environ, A4SX_TASK_ROOT=f"{root.pid}:{ident['created']}")
    r = subprocess.Popen([sys.executable, "-c", code, amdx.__file__, str(d)], env=env)
    end = time.time() + 30
    while not (d / "w").exists():
        assert time.time() < end and r.poll() is None
        time.sleep(0.05)
    root.kill()
    root.wait()
    assert r.wait(15) == 0   # it ended itself (os._exit(0)), long before its sleep
    st = json.loads((d / "status.json").read_text())   # a true status first
    assert (st["state"], st["detail"]) == ("stopped", "task_ended")
    assert json.loads((d / "last_exit.json").read_text())["reason"] == "task_ended"
    assert amdx._deploy_state_text({"name": "c"}, "stopped", "task_ended") == "«c»: stopped: its background task was ended"


@pytest.mark.parametrize("code", sorted(amdx.DEPLOY_TEXT_RETRY_WHY_CODE))
def test_a_passing_refusal_on_the_mint_is_a_retry_with_its_own_why(deployed, win, monkeypatch, code):
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: (
        amdx._deploy_mint_outcome({"ev": "mint_failed", "code": code}), None))
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "code:" + code)
    assert _retry_at(st["text"]) == _retry_at(amdx.DEPLOY_TEXT_RETRY.format(
        name="reviewer", why=amdx.DEPLOY_TEXT_RETRY_WHY_CODE[code].format(prog=amdx.PROG)))
    assert code not in amdx.DEPLOY_REFUSED_GROUPS


def test_cell_run_of_a_name_without_a_cell_starts_nothing_and_writes_nothing(win, monkeypatch, capsys):
    """A task left behind can't start anything: exit 0 at once, nothing written, no folder made (the lock
    lives in the cell's own folder, which isn't there)."""
    root = _state_dir() / "a4sx"
    before = sorted(str(x) for x in root.rglob("*")) if root.exists() else []
    started = []
    monkeypatch.setattr(amdx, "_deploy_start", lambda *a: started.append(a) or ("running", None))
    assert amdx.cmd_cell_run(_ns(name="gone")) == 0
    assert started == [] and capsys.readouterr().out == ""
    assert (sorted(str(x) for x in root.rglob("*")) if root.exists() else []) == before
    assert not _deploy_dir(_state_dir(), "gone").exists()



# ---- item 8: status wording -------------------------------------------------------------------
def test_a_running_cell_says_running_first_and_a_failed_turn_leaves_one_line(deployed, win, monkeypatch, capsys):
    instr = "No cell may instruct it (since 16:00 (UTC+1))"
    err = "There's an issue with the selected model (claude-x). It may not exist or you may not have access to it."

    def drv(exe, d, **kw):
        kw["on_status"]({"state": "idle", "text": instr, "text_main": None, "turnErrors": 0})
        kw["on_status"]({"state": "idle", "text": instr, "text_main": None, "turnErrors": 1, "turnError": err})
        kw["on_status"]({"state": "idle", "text": instr, "text_main": None, "turnErrors": 1, "turnError": err})
        kw["on_status"]({"state": "stopped", "text": instr, "text_main": None, "turnErrors": 1, "turnError": err})
        return 75   # a requested restart
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert st["state"] == "running" and st["text"] == amdx._deploy_state_text(
        json.loads((deployed / "cell.json").read_text()), "running", None)   # not the instructors line
    assert "state stopped" not in (deployed / "cell.log").read_text("utf-8")   # no "stopped" label for a restart
    assert (deployed / "cell.log").read_text("utf-8").count("a turn failed: There's an issue") == 1
    assert st["turn_error"]["text"].startswith("There's an issue with the selected model")
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    out = capsys.readouterr().out.splitlines()
    assert out[0] == st["text"] and sum(1 for x in out if "may instruct it" in x) == 1
    assert any(x.startswith("last failed turn: ") and "There's an issue" in x for x in out)


def test_cell_status_says_not_running_when_its_runner_is_gone(deployed, win, monkeypatch, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "running")
    amdx._ipc_write_private(str(deployed / "run.json"), json.dumps({"v": 1, "id": "x", "pid": 999999999,
                                                                    "created": "1", "image": "/x"}))
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    assert capsys.readouterr().out.splitlines()[0] == "«reviewer»: not running"


# ---- the retry backoff and the proxy.log watcher -----------------------------------------
def test_the_backoff_doubles_from_5_minutes_to_1_hour(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx.time, "time", lambda: 1000.0)
    got = [amdx._deploy_retry_bump(str(tmp_path))["next_try"] - 1000 for _ in range(7)]
    assert got == [300, 600, 1200, 2400, 3600, 3600, 3600]
    amdx._deploy_retry_reset(str(tmp_path))
    assert amdx._deploy_retry_read(str(tmp_path)) == {"count": 0, "next_try": 0.0, "inactive_since": None}


NOON_UTC = 1796904000.0          # 2026-12-10 12:00 UTC: the next try (+5 min) is today, "HH:MM (UTC)"
BEFORE_MIDNIGHT_UTC = 1796947080.0   # 2026-12-10 23:58 UTC: the next try (+5 min) is tomorrow, "11 Dec 00:03 (UTC)"


@pytest.fixture
def clock_at(monkeypatch):
    """Runs the test's clock from `epoch` in UTC (it still advances), so the retry time is the same on every run."""
    real, tz = time.time, os.environ.get("TZ")

    def at(epoch):
        start = real()
        os.environ["TZ"] = "UTC"
        time.tzset()
        monkeypatch.setattr(amdx.time, "time", lambda: epoch + (real() - start))
    yield at
    if tz is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = tz
    time.tzset()


def test_a_start_before_the_next_try_does_nothing_and_writes_nothing(deployed, win, monkeypatch, capsys, clock_at):
    clock_at(NOON_UTC)
    _server(monkeypatch, None)
    amdx.cmd_cell_run(_ns(name="reviewer"))   # a failed start: retry, next try in 5 minutes
    snap = {f.name: f.read_bytes() for f in deployed.iterdir() if f.is_file()}
    calls = []
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda *a: calls.append(1) or ("ok", None))
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert calls == [] and {f.name: f.read_bytes() for f in deployed.iterdir() if f.is_file()} == snap
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith("The cell «reviewer» didn't start: " + amdx.DEPLOY_TEXT_RETRY_WHY["failed"] + ". It tries "
                            "again at ")   # No "within 5 minutes" once there is a next try
    assert re.search(r"It tries again at \d\d:\d\d \(UTC[^)]*\)\.$", first), first


@pytest.mark.parametrize("how", ["restart", "start", "turn", "long_run"])
def test_the_backoff_resets(deployed, win, monkeypatch, how):
    amdx._deploy_retry_bump(str(deployed))
    if how == "restart":
        monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
        amdx.cmd_cell_restart(_ns(name="reviewer"))
    elif how == "start":
        amdx.cmd_cell_start(_ns(name="reviewer"))
    else:
        _next_try_now(deployed)
        if how == "long_run":
            monkeypatch.setattr(amdx, "DEPLOY_RETRY_GOOD_S", 0)
        monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: (
            kw["on_status"]({"state": "idle", "turns": 1 if how == "turn" else 0}), 0)[1], raising=False)
        _server(monkeypatch, {"state": "running", "hold": None})
        amdx.cmd_cell_run(_ns(name="reviewer"))
    assert not (deployed / "retry.json").exists()


def test_a_later_mesh_stopped_ends_the_run_and_retries_never_holds(deployed, win, monkeypatch):
    """The watcher: after the first mint, a mesh_stopped in proxy.log means the cell can't receive or answer: one log
    line, state retry (unverified:<code>), the backoff counted, the run ends (the driver asked to exit; no relaunch)."""
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    sent = []
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: sent.append((m, p)))
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    out = {}
    t = threading.Thread(daemon=True, target=lambda: out.update(rc=amdx.cmd_cell_run(_ns(name="reviewer", once=False))))
    t.start()
    end = time.time() + 10
    while _status(deployed)["state"] != "running":
        assert time.time() < end
        time.sleep(0.05)
    with open(plog, "a") as f:
        f.write(json.dumps({"t": 1, "ev": "mesh_stopped", "code": "auth_invalid"}) + "\n")
    t.join(15)
    assert not t.is_alive() and out["rc"] == 0
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "lost:auth_invalid")   # a running cell lost the mesh: its own frame
    assert _retry_at(st["text"]) == _retry_at(amdx.DEPLOY_TEXT_LOST.format(name="reviewer", code="auth_invalid"))
    assert "stopped its mesh mode (auth_invalid)" in (deployed / "cell.log").read_text("utf-8")
    assert sent == [("a4sx/exit", {"code": 75})] and amdx._deploy_retry_read(str(deployed))["count"] == 1


def test_the_run_that_sees_the_watcher_stop_always_writes_its_retry(deployed, win, monkeypatch):
    """#2935: the stub's loop checks `stopped` first right after "running" was written, and the watcher may already be
    deciding then (its log line, the backoff). Forced here without load: the mesh_stopped goes in while the stub logs
    its start, which returns only once the watcher is inside its backoff bump, which then takes a while. The final
    state is still retry, never a "running" left behind by an ended run."""
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    in_bump = threading.Event()
    real_bump, real_log = amdx._deploy_retry_bump, amdx._deploy_log

    def bump(d):
        in_bump.set()
        time.sleep(0.5)   # the watcher's decision is slow (as under load)
        return real_bump(d)

    def log(d, text, *a, **kw):
        real_log(d, text, *a, **kw)
        if text.startswith("stub harness started"):   # status says "running"; the loop hasn't checked `stopped` yet
            with open(plog, "a") as f:
                f.write(json.dumps({"t": 1, "ev": "mesh_stopped", "code": "auth_invalid"}) + "\n")
            assert in_bump.wait(10)
    monkeypatch.setattr(amdx, "_deploy_retry_bump", bump)
    monkeypatch.setattr(amdx, "_deploy_log", log)
    out = {}
    t = threading.Thread(daemon=True, target=lambda: out.update(rc=amdx.cmd_cell_run(_ns(name="reviewer", once=False))))
    t.start()
    t.join(15)
    assert not t.is_alive() and out["rc"] == 0
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "lost:auth_invalid")
    assert amdx._deploy_retry_read(str(deployed))["count"] == 1


def test_a_run_that_ends_while_the_watcher_decides_still_gets_its_state(deployed, win, monkeypatch):
    """#2935, the other side: the stream driver ends by itself while the watcher is inside its decision. The run's end
    waits for that decision, so the watcher's state is written (retry), never dropped after its log line and backoff."""
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    in_bump = threading.Event()
    real_bump = amdx._deploy_retry_bump

    def bump(d):
        in_bump.set()
        time.sleep(0.5)
        return real_bump(d)

    def drv(exe, d, **kw):
        with open(plog, "a") as f:
            f.write(json.dumps({"t": 1, "ev": "mesh_stopped", "code": "auth_invalid"}) + "\n")
        assert in_bump.wait(10)
        return 0   # its own end, not the watcher's exit request
    monkeypatch.setattr(amdx, "_deploy_retry_bump", bump)
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "lost:auth_invalid")
    assert amdx._deploy_retry_read(str(deployed))["count"] == 1


class _SpyLock:
    """The watcher's lock, instrumented (review #2940): `before` runs in the watcher thread before it takes the lock,
    `after` once it let go; `run_left` is set when the run's thread let go of it (its `done` is set then)."""
    def __init__(self, run_thread, before=None, after=None):
        import threading
        self.lock, self.run_thread, self.before, self.after = threading.Lock(), run_thread, before, after
        self.run_left = threading.Event()

    def __enter__(self):
        import threading
        if threading.current_thread() is not self.run_thread and self.before:
            self.before()
        self.lock.acquire()

    def __exit__(self, *exc):
        import threading
        self.lock.release()
        if threading.current_thread() is self.run_thread:
            self.run_left.set()
        elif self.after:
            self.after()
        return False


def _spy_watch(monkeypatch, **hooks):
    """The run's watch dict gets a _SpyLock (its thread reads w["lock"] only at a decision, which comes later)."""
    import threading
    spy = {}
    real = amdx._deploy_watch_proxy

    def watch(d, cell, proc):
        w = real(d, cell, proc)
        spy["lock"] = w["lock"] = _SpyLock(threading.current_thread(), **hooks)
        return w
    monkeypatch.setattr(amdx, "_deploy_watch_proxy", watch)
    return spy


def _watcher_setup(monkeypatch):
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    return plog


@pytest.mark.parametrize("ev, line", [
    ({"ev": "mesh_stopped", "code": "auth_invalid"}, "stopped its mesh mode"),
    ({"ev": "mint_failed", "code": "instance_revoked"}, "the mesh refused the cell's credential"),
])
def test_a_watcher_that_reaches_its_lock_after_the_run_ended_decides_nothing(deployed, win, monkeypatch, ev, line):
    """Review #2940 nit 2: the run set `done` while the watcher waited for the lock: no log line, no backoff, no state
    (nobody would write it), in both decision branches."""
    import threading
    plog = _watcher_setup(monkeypatch)
    at_lock, out = threading.Event(), threading.Event()

    def before():
        at_lock.set()
        spy["lock"].run_left.wait(10)
    spy = _spy_watch(monkeypatch, before=before, after=out.set)

    def drv(exe, d, **kw):
        with open(plog, "a") as f:
            f.write(json.dumps(ev) + "\n")
        assert at_lock.wait(10)
        return 0
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert out.wait(10)   # the watcher had its turn at the lock
    st = _status(deployed)
    assert st["state"] != "retry" and not str(st.get("detail") or "").startswith(("lost:", "refused:"))
    assert line not in (deployed / "cell.log").read_text("utf-8")
    assert amdx._deploy_retry_read(str(deployed))["count"] == 0


def test_a_run_that_ends_while_the_watcher_refuses_still_gets_the_hold(deployed, win, monkeypatch):
    """Review #2940 nit 2: the refused branch's race: the driver ends by itself while the watcher writes its log line;
    the hold (refused:<code>) is still written."""
    import threading
    plog = _watcher_setup(monkeypatch)
    in_log = threading.Event()
    real_log = amdx._deploy_log

    def log(d, text, *a, **kw):
        if text == amdx.DEPLOY_LOG_REFUSED.format(code="instance_revoked"):
            in_log.set()
            time.sleep(0.5)
        real_log(d, text, *a, **kw)

    def drv(exe, d, **kw):
        with open(plog, "a") as f:
            f.write(json.dumps({"ev": "mint_failed", "code": "instance_revoked"}) + "\n")
        assert in_log.wait(10)
        return 0
    monkeypatch.setattr(amdx, "_deploy_log", log)
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "refused:instance_revoked")


def test_a_good_run_ending_with_a_watcher_decision_keeps_its_backoff(deployed, win, monkeypatch):
    """Review #2940 nit 3: up long enough (the good-run reset) and the watcher decided: the run reads `stopped` with
    the decision, so the backoff the decision counted stays (it is never reset under a retry state)."""
    import threading
    plog = _watcher_setup(monkeypatch)
    monkeypatch.setattr(amdx, "DEPLOY_RETRY_GOOD_S", 0)
    decided = threading.Event()

    def after():
        decided.set()
        spy["lock"].run_left.wait(10)   # the run reads `stopped` before the watcher goes on
    spy = _spy_watch(monkeypatch, after=after)

    def drv(exe, d, **kw):
        with open(plog, "a") as f:
            f.write(json.dumps({"ev": "mesh_stopped", "code": "auth_invalid"}) + "\n")
        assert decided.wait(10)
        return 0
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "lost:auth_invalid")
    assert amdx._deploy_retry_read(str(deployed))["count"] == 1


# ---- the proxy's process ends without a word (killed, or it crashed): code proxy_ended ------------------------------
def _proxy_dies(monkeypatch, before=lambda: None, answers=None):
    """A run whose proxy ends while the driver serves; the driver goes on until it is asked to exit (then 75), at most
    8 s. Returns the exit requests sent. `answers`: what the control channel says, the last one for good."""
    import threading
    plog = _watcher_setup(monkeypatch)
    asked, sent = threading.Event(), []
    said = list(answers or [{"result": {"ok": True}}])

    def send(d, m, p):
        sent.append((m, p))
        got = said.pop(0) if len(said) > 1 else said[0]
        if got is not None:
            asked.set()
        return got

    def drv(exe, d, **kw):
        kw["on_status"]({"state": "idle", "turns": 0})
        before()
        _Proxy.started[-1].stopped = True
        return 75 if asked.wait(8) else 0
    monkeypatch.setattr(amdx, "_deploy_control_send", send)
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    return plog, sent


def _status_line(capsys):
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    return capsys.readouterr().out.splitlines()[0]


def _last_exit(d):
    return json.loads((d / "last_exit.json").read_text())


def test_a_proxy_that_ends_without_a_word_ends_the_run_and_retries(deployed, win, monkeypatch, capsys):
    _plog, sent = _proxy_dies(monkeypatch)
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0   # no relaunch: the backoff
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "lost:proxy_ended") and len(sent) == 1
    assert amdx._deploy_retry_read(str(deployed))["count"] == 1 and _last_exit(deployed)["reason"] == "crashed"
    line = _status_line(capsys)
    assert line.startswith("The cell «reviewer» stopped: its connection to the mesh ended (proxy_ended). It tries again "
                           "at ") and "running" not in line
    amdx.cmd_cell_run(_ns(name="reviewer"))   # the task's next start, still in the pause
    assert len(_Proxy.started) == 1 and _status(deployed)["detail"] == "lost:proxy_ended"
    _next_try_now(deployed)
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: 0, raising=False)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert "reason crashed" in (deployed / "cell.log").read_text("utf-8")


def test_a_proxy_that_ends_after_a_good_run_starts_again_at_once(deployed, win, monkeypatch):
    amdx._deploy_retry_bump(str(deployed))   # from before this run
    _next_try_now(deployed)
    monkeypatch.setattr(amdx, "DEPLOY_RETRY_GOOD_S", 0)
    _proxy_dies(monkeypatch)
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == amdx.DEPLOY_EXIT_RESTART   # the launcher starts it again
    assert not (deployed / "retry.json").exists() and _status(deployed)["state"] != "retry"
    assert _last_exit(deployed)["reason"] == "crashed"   # not "requested": nobody asked


@pytest.mark.parametrize("ev, state, count", [
    ({"ev": "mesh_stopped", "code": "auth_invalid"}, ("retry", "lost:auth_invalid"), 1),
    ({"ev": "mint_failed", "code": "instance_revoked"}, ("stopped", "refused:instance_revoked"), 0),
])
@pytest.mark.parametrize("newline", ["\n", ""])
def test_the_last_word_of_a_proxy_wins_over_its_end(deployed, win, monkeypatch, ev, state, count, newline):
    """The log says why and the process ends at the same time: one decision, the log's; also behind more than one read
    of the log, and when its last line has no end."""
    def word():
        with open(plog, "a") as f:
            f.write((json.dumps({"ev": "x", "pad": "y" * 1000}) + "\n") * 1200 + json.dumps(ev) + newline)
    plog, sent = _proxy_dies(monkeypatch, before=word)
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    st = _status(deployed)
    assert (st["state"], st["detail"]) == state and len(sent) == 1
    assert amdx._deploy_retry_read(str(deployed))["count"] == count
    assert "proxy_ended" not in (deployed / "cell.log").read_text("utf-8")


@pytest.mark.parametrize("how", ["stop", "undeploy", "forget", "signin"])
@pytest.mark.parametrize("good_s", [0, 600])
def test_an_end_the_person_asked_for_is_never_counted(deployed, win, monkeypatch, how, good_s):
    """The proxy goes in the same second as the person's stop: no backoff, no restart, no "ended" in the log."""
    monkeypatch.setattr(amdx, "DEPLOY_RETRY_GOOD_S", good_s)

    def person():
        if how == "stop":
            (deployed / "stopped").write_text("{}")
        elif how == "undeploy":
            (deployed / "stopped").write_text("{}")
            (deployed / "cell.json").unlink()
        elif how == "forget":
            key = pathlib.Path(amdx._deploy_key_path(None, MESH, "reviewer"))
            assert key.is_file()
            key.unlink()
        else:   # `cell signin` ends the task: its own process is gone first
            monkeypatch.setattr(amdx, "_DEPLOY_TASK_ROOT", [{"pid": os.getpid(), "created": "1"}])
    _plog, sent = _proxy_dies(monkeypatch, before=person)
    if how == "signin":   # _deploy_watch_root ends such a run; here the driver just ends
        real = amdx.claude_stream_run

        def drv(exe, d, **kw):
            import threading
            monkeypatch.setattr(threading.Event, "wait", lambda self, t=None, w=threading.Event.wait: w(
                self, min(t, 2) if t else t))
            return real(exe, d, **kw)
        monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert not (deployed / "retry.json").exists()
    assert "proxy_ended" not in (deployed / "cell.log").read_text("utf-8")
    assert _status(deployed)["state"] != "retry" and _last_exit(deployed)["reason"] == "clean"
    assert len(sent) == (0 if how == "signin" else 1)
    if how == "stop":
        assert (_status(deployed)["state"], _status(deployed)["detail"]) == ("stopped", "stopped")


def test_a_proxy_that_ends_with_its_run_is_no_crash(deployed, win, monkeypatch):
    """The run ended while the watcher, which had seen the end, waited for the lock: nothing is decided any more."""
    import threading
    _watcher_setup(monkeypatch)
    at_lock, out = threading.Event(), threading.Event()

    def before():
        at_lock.set()
        spy["lock"].run_left.wait(10)
    spy = _spy_watch(monkeypatch, before=before, after=out.set)

    def drv(exe, d, **kw):
        _Proxy.started[-1].stopped = True
        assert at_lock.wait(10)
        return 0
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert out.wait(10)
    assert _status(deployed)["state"] != "retry" and not (deployed / "retry.json").exists()
    assert "proxy_ended" not in (deployed / "cell.log").read_text("utf-8")


def test_a_proxy_that_ends_three_times_in_a_row_waits_5_10_and_20_minutes(deployed, win, monkeypatch, capsys):
    for minutes in (5, 10, 20):
        _next_try_now(deployed)
        _proxy_dies(monkeypatch)
        t = time.time()
        assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
        nxt = amdx._deploy_retry_read(str(deployed))["next_try"]
        assert minutes * 60 - 1 <= nxt - t <= minutes * 60 + 30
        assert f"at {amdx.cstream_local_time(nxt, time.time())}" in _status_line(capsys)


def test_a_reused_process_number_is_not_taken_for_the_proxy(deployed, win, monkeypatch):
    """The proxy ended and its number already belongs to a process that runs (this one): the watcher asks its own
    child, so it is seen as ended; a proxy that runs is never taken for ended, whatever run.json says of its number."""
    _proxy_dies(monkeypatch, before=lambda: setattr(_Proxy.started[-1], "pid", os.getpid()))
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert _status(deployed)["detail"] == "lost:proxy_ended"
    amdx._deploy_retry_reset(str(deployed))
    _watcher_setup(monkeypatch)

    def drv(exe, d, **kw):
        _Proxy.started[-1].pid = 999999999
        time.sleep(2.5)
        return 0
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert not (deployed / "retry.json").exists()


def test_a_real_proxy_process_that_is_killed_is_noticed(deployed, win, monkeypatch):
    import subprocess
    procs = []

    def mint(d, cell, endpoint, key_file):
        procs.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]))
        return "ok", procs[-1]
    _proxy_dies(monkeypatch, before=lambda: (_Proxy(), procs[-1].kill()))
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", mint)
    try:
        assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    finally:
        procs[-1].kill()
        procs[-1].wait(10)
    assert _status(deployed)["detail"] == "lost:proxy_ended"


def test_the_exit_is_asked_again_until_the_driver_answers(deployed, win, monkeypatch):
    """The proxy ends before the driver's control channel is up: the cell must not stay up deaf."""
    _plog, sent = _proxy_dies(monkeypatch, answers=[None, None, {"result": {"ok": True}}])
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert len(sent) == 3 and _status(deployed)["detail"] == "lost:proxy_ended"


def test_a_driver_restart_during_the_watcher_decision_ends_as_the_watcher_said(deployed, win, monkeypatch):
    """Review #2940 nit 1: the driver exits with 75 while the watcher decides: the run waits for the decision, so it
    ends with 0 (no relaunch) and last_exit.json agrees with the retry status (not "requested")."""
    import threading
    plog = _watcher_setup(monkeypatch)
    in_bump = threading.Event()
    real_bump = amdx._deploy_retry_bump

    def bump(d):
        in_bump.set()
        time.sleep(0.5)
        return real_bump(d)

    def drv(exe, d, **kw):
        with open(plog, "a") as f:
            f.write(json.dumps({"t": 1, "ev": "mesh_stopped", "code": "auth_invalid"}) + "\n")
        assert in_bump.wait(10)
        return amdx.DEPLOY_EXIT_RESTART
    monkeypatch.setattr(amdx, "_deploy_retry_bump", bump)
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert _status(deployed)["state"] == "retry"
    assert json.loads((deployed / amdx.DEPLOY_EXIT_FILE).read_text())["reason"] == "clean"


def test_a_once_run_ending_while_the_watcher_decides_still_gets_its_state(deployed, win, monkeypatch):
    """#2935, the stub's `--once` end: it returns after one heartbeat while the watcher is inside its decision; the
    run's end takes the lock, so the decision's state is written (retry), never dropped."""
    import threading
    plog = _watcher_setup(monkeypatch)
    in_bump = threading.Event()
    real_bump, real_beat = amdx._deploy_retry_bump, amdx._deploy_heartbeat

    def bump(d):
        in_bump.set()
        time.sleep(0.5)
        return real_bump(d)

    def beat(d):
        real_beat(d)
        with open(plog, "a") as f:
            f.write(json.dumps({"t": 1, "ev": "mesh_stopped", "code": "auth_invalid"}) + "\n")
        assert in_bump.wait(10)
    monkeypatch.setattr(amdx, "_deploy_retry_bump", bump)
    monkeypatch.setattr(amdx, "_deploy_heartbeat", beat)
    assert amdx.cmd_cell_run(_ns(name="reviewer", once=True)) == 0
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "lost:auth_invalid")
    assert amdx._deploy_retry_read(str(deployed))["count"] == 1



# ---- integration review: G1-G6, and the review ------------------------------
def test_g1_the_runner_lock_is_a_file_lock_in_the_cell_folder_on_windows_too(deployed, monkeypatch):
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    body = src[src.index("def _deploy_runner_lock("):src.index("def _deploy_runner_unlock(")]
    assert "CreateMutexW(" not in body and "pf_lock(fd, blocking=False)" in body
    seen = []
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True: seen.append((os.fstat(fd).st_ino, blocking)))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)   # the same path on Windows: no mutex
    try:
        assert amdx._deploy_runner_lock(str(deployed))
    finally:
        monkeypatch.setattr(amdx, "pf_win", lambda: False)
        amdx._deploy_runner_unlock()
    assert seen == [(os.stat(deployed / ".runner.lock").st_ino, False)]


def test_g5_a_key_that_cant_be_removed_keeps_the_record_so_undeploy_can_try_again(deployed, win, monkeypatch):
    real = amdx._deploy_remove_path
    key_dir = []

    def remove(p):
        if p.endswith(".key"):
            key_dir.append(p)
            return   # it can't be removed
        real(p)
    monkeypatch.setattr(amdx, "_deploy_remove_path", remove)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_undeploy(_ns(name="reviewer"))
    assert "is still there" in str(e.value) and key_dir and key_dir[0] in str(e.value)
    assert (deployed / "cell.json").exists() and "unregister" not in win.steps   # the record and the task stay
    monkeypatch.setattr(amdx, "_deploy_remove_path", real)
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0   # the retry finds the cell and finishes
    assert not deployed.exists() and win.steps[-1] == "unregister"


def test_g6_a_reused_pid_is_never_ended(tmp_path):
    import subprocess
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        ident = amdx._deploy_proc_ident(p.pid)
        amdx._deploy_proc_end_checked({"pid": p.pid, "created": str(int(ident["created"]) + 1), "image": ident["image"]})
        time.sleep(0.3)
        assert p.poll() is None   # another creation time: another process, left alone
        amdx._deploy_proc_end_checked({"pid": p.pid, **ident}, True)
        assert p.wait(5) is not None
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    body = src[src.index("def _deploy_proc_end_checked("):src.index("def _deploy_run_record(")]
    assert body.count("OpenProcess(") == 1 and "0x1000 | 0x0001 | 0x00100000" in body and "pidfd_open" in body


@pytest.mark.parametrize("doc", [{"count": 10 ** 9, "next_try": 1}, {"count": 3, "next_try": 1e18},
                                 {"count": 3, "next_try": float("inf")}, {"count": 3, "next_try": float("nan")},
                                 {"count": -1, "next_try": 5}, {"count": True, "next_try": 5}, {"count": "3"}])
def test_g2_retry_json_is_clamped_on_read(tmp_path, doc):
    (tmp_path / "retry.json").write_text(json.dumps(doc))   # Infinity and NaN as json.dumps writes them
    assert amdx._deploy_retry_read(str(tmp_path)) == {"count": 0, "next_try": 0.0, "inactive_since": None}
    t0 = time.time()
    got = amdx._deploy_retry_bump(str(tmp_path))
    assert got["count"] == 1 and got["next_try"] - t0 < amdx.DEPLOY_RETRY_FIRST_S + 5


def test_g3_the_watcher_follows_a_rotated_proxy_log(deployed, win, monkeypatch):
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text("".join(json.dumps({"ev": "flows", "n": i}) + "\n" for i in range(50)))
    out = {}
    t = threading.Thread(daemon=True, target=lambda: out.update(rc=amdx.cmd_cell_run(_ns(name="reviewer", once=False))))
    t.start()
    end = time.time() + 10
    while _status(deployed)["state"] != "running":
        assert time.time() < end
        time.sleep(0.05)
    time.sleep(1.2)
    plog.rename(plog.with_suffix(".log.1"))   # the proxy rotates its log: a new, smaller file
    plog.write_text(json.dumps({"ev": "mesh_stopped", "code": "auth_invalid"}) + "\n")
    t.join(15)
    assert not t.is_alive() and _status(deployed)["detail"] == "lost:auth_invalid"


def test_g4_the_flush_cancel_never_runs_after_the_flush_finished(monkeypatch):
    ipc = _ipc()
    events = []
    monkeypatch.setattr(ipc, "pf_own_thread_handle", lambda: "TH")
    monkeypatch.setattr(ipc, "pf_cancel_io", lambda h: events.append(("cancel", h)))
    monkeypatch.setattr(ipc, "pf_close_handle", lambda h: events.append(("close", h)))
    monkeypatch.setattr(ipc, "_win_pipe_api", lambda: {"FlushFileBuffers": lambda h: (time.sleep(0.05), True)[1]})
    assert ipc._wp_flush(1, deadline=0.05) is True
    time.sleep(0.2)
    assert events[-1] == ("close", "TH") and events.count(("close", "TH")) == 1
    assert ("cancel", "TH") not in events[events.index(("close", "TH")):]   # never after the close
    events.clear()
    monkeypatch.setattr(ipc, "_win_pipe_api", lambda: {"FlushFileBuffers": lambda h: (time.sleep(0.3), True)[1]})
    ipc._wp_flush(1, deadline=0.05)   # the deadline passes during the flush: cancel first, then the close
    assert events == [("cancel", "TH"), ("close", "TH")]


def test_a9dcf498_the_orphan_exits_state_is_the_last_one_written(deployed, win, monkeypatch, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    monkeypatch.setattr(amdx, "_DEPLOY_FINAL", [True])
    amdx._deploy_set_state(str(deployed), cell, "stopped", "task_ended", final=True)
    amdx._deploy_set_state(str(deployed), cell, "running", "backoff")   # the driver's late status: not written
    amdx._deploy_status_note(str(deployed), "turn_error", {"t": "x", "text": "y"})
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "task_ended") and "turn_error" not in st
    assert "state running" not in (deployed / "cell.log").read_text("utf-8")


def test_a9dcf498_status_after_the_task_was_ended_says_so(deployed, win, monkeypatch, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "running")   # a stale "running" (as before the fix)
    amdx._ipc_write_private(str(deployed / "last_exit.json"), json.dumps({"v": 1, "run": "x", "rc": 0,
                                                                         "reason": "task_ended"}))
    monkeypatch.setattr(amdx, "_deploy_task_info", lambda n: {"ok": True, "exists": True, "state": "Ready"})
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    assert capsys.readouterr().out.splitlines()[0] == "«reviewer»: stopped: its background task was ended"


class _Resp:
    def __init__(self, url, status=200, body=b"x" * 500):
        self.url, self.status, self.body = url, status, body

    def geturl(self):
        return self.url

    def read(self, n=-1):   # once, then the end
        b, self.body = self.body, b""
        return b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fetch_claude(monkeypatch, size=500):
    """The real Claude Code fetch (_deploy_fetch_claude) into memory, DEPLOY_CLAUDE_SIZE set to `size`: (why, bytes)."""
    import io
    monkeypatch.setattr(amdx, "DEPLOY_CLAUDE_SIZE", size)
    buf = io.BytesIO()
    return amdx._deploy_fetch_claude(buf), buf.getvalue()


def test_claude_code_is_fetched_with_a4sxs_own_user_agent(monkeypatch):
    seen = []

    def urlopen(req, timeout=None):
        seen.append((req.full_url, req.get_header("User-agent")))
        return _Resp(amdx.DEPLOY_CLAUDE_URL)
    monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(urlopen))
    assert _fetch_claude(monkeypatch) == (None, b"x" * 500)
    assert seen == [(amdx.DEPLOY_CLAUDE_URL, f"a4sx/{amdx.__version__}")] and "Python-urllib" not in seen[0][1]


@pytest.mark.parametrize("resp, why", [
    (_Resp("https://evil.example/claude.exe"),
     "the download's address led to https://evil.example, not to https://downloads.claude.ai"),
    (_Resp("http://downloads.claude.ai/x/claude.exe"),
     "the download's address led to http://downloads.claude.ai, not to https://downloads.claude.ai"),
    (_Resp("https://claude.ai/install.ps1"),   # claude.ai itself isn't the release host
     "the download's address led to https://claude.ai, not to https://downloads.claude.ai"),
    (_Resp(amdx.DEPLOY_CLAUDE_URL, body=b"x"),
     "downloads.claude.ai sent 1 bytes, not the 500 bytes of Claude Code 2.1.340"),
    (_Resp(amdx.DEPLOY_CLAUDE_URL, body=b"x" * 501),
     "downloads.claude.ai sent more than 500 bytes, not the 500 bytes of Claude Code 2.1.340"),
    ("403", "downloads.claude.ai answered HTTP 403"),
])
def test_the_claude_fetch_fails_closed_naming_the_status_and_host(monkeypatch, resp, why):
    import urllib.error

    def urlopen(req, timeout=None):
        if resp == "403":
            raise urllib.error.HTTPError(amdx.DEPLOY_CLAUDE_URL, 403, "Forbidden", {}, None)
        return resp
    monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(urlopen))
    assert _fetch_claude(monkeypatch)[0] == why


def test_a_failed_download_says_a_true_remedy(win, monkeypatch):
    win.pinned.unlink()
    monkeypatch.setattr(amdx, "_deploy_fetch_claude", lambda out: "downloads.claude.ai answered HTTP 403")
    win.reg.on("POST", PREVIEW, _preamble())
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    msg = str(e.value)
    assert msg == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_CLAUDE, name="reviewer")
    assert "irm" not in msg and "iex" not in msg and "yourself" not in msg
    assert not list((_state_dir() / "a4sx" / "deploy").glob(".install-*"))   # the scratch folder is gone


@pytest.mark.parametrize("state, detail, rc", [("waiting", "admin", 0), ("stopped", "paused", 0),
                                               ("retry", "failed", 1), ("stopped", "refused:instance_revoked", 1)])
def test_a_restart_into_a_known_state_says_that_state(deployed, win, monkeypatch, capsys, state, detail, rc):
    cell = json.loads((deployed / "cell.json").read_text())

    def send(d, m, p):   # the new start ends in a state of its own
        amdx._deploy_restart_seen(d, cell)
        amdx._ipc_write_private(str(deployed / "run.json"), json.dumps({"v": 1, "id": "new", "pid": 999999999,
                                                                        "created": "1"}))
        amdx._deploy_set_state(d, cell, state, detail)
        return {"result": {}}
    monkeypatch.setattr(amdx, "_deploy_control_send", send)
    want = amdx._deploy_state_text(cell, state, detail)
    if rc:
        with pytest.raises(SystemExit) as e:
            amdx.cmd_cell_restart(_ns(name="reviewer"))
        assert str(e.value) == "a4sx: " + want
    else:
        assert amdx.cmd_cell_restart(_ns(name="reviewer")) == 0
        assert capsys.readouterr().out.strip() == "a4sx: " + want


def test_starting_while_the_mint_waits_and_one_line_per_failed_try(deployed, win, monkeypatch, tmp_path):
    seen = []
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "stopped", "paused")
    before = _status(deployed)

    def mint(d, c, e, k):
        seen.append(_status(deployed))
        return "paused", None   # nothing changes: the status goes back as it was, quietly
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", mint)
    log_before = (deployed / "cell.log").read_text("utf-8")
    amdx._deploy_start(str(deployed), cell, "ep", "kf")
    assert seen[0]["state"] == "starting" and seen[0]["text"] == amdx.DEPLOY_TEXT_STARTING.format(name="reviewer")
    assert _status(deployed) == before and (deployed / "cell.log").read_text("utf-8") == log_before
    log = tmp_path / "proxy.log"
    _proxy_log(log, {"ev": "mesh_bootstrap_retry", "code": "http_500"}, {"ev": "mesh_bootstrap_retry", "code": "http_502"},
               {"ev": "mesh_token", "exp": 9})
    tries = []
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    assert amdx._deploy_wait_mint(None, str(log), 0, timeout=1, on_try=tries.append) == "ok"
    assert tries == ["http_500", "http_502"]


def test_the_approved_held_texts(deployed):
    f = dict(name="reviewer", mesh="review-ring", prog="a4sx", definer="Dana", code="scope_denied")
    assert amdx.DEPLOY_TEXT_REFUSED["mesh"].format(**f) == (
        "The cell «reviewer» stopped: the mesh «review-ring» no longer exists, so it won't start again. To remove it "
        "from this computer: `a4sx cell undeploy reviewer`.")
    assert amdx.DEPLOY_TEXT_REFUSED["update"].format(**f) == (
        "The cell «reviewer» stopped: «review-ring» needs a newer a4sx than this cell has. Remove it with "
        "`a4sx cell undeploy reviewer`, then set it up again with a new link from «Dana».")
    assert amdx.DEPLOY_TEXT_REFUSED["key"].format(**f) == (
        "The cell «reviewer» stopped: the mesh refused its key (scope_denied), so it won't start again. To use it again, "
        "remove it from this computer with `a4sx cell undeploy reviewer`, then ask «Dana» for a new link.")
    assert "mesh_inactive" not in amdx.DEPLOY_REFUSED_GROUPS and "credential_store" not in amdx.DEPLOY_TEXT_RETRY_WHY_CODE
    assert "logout" not in amdx.DEPLOY_TEXT_RETRY_WHY_CODE_PENDING["credential_store"]


def test_mesh_inactive_retries_then_holds_after_30_days_and_any_other_answer_resets(deployed, win, monkeypatch):
    cell = json.loads((deployed / "cell.json").read_text())
    outcome = ["code:mesh_inactive"]
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: (outcome[0], None))
    t = [1_000_000.0]
    monkeypatch.setattr(amdx.time, "time", lambda: t[0])
    amdx._deploy_start(str(deployed), cell, "ep", "kf")
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "code:mesh_inactive")
    assert "the mesh «review-ring» is inactive" in st["text"]
    t[0] += 29 * 86400
    amdx._deploy_start(str(deployed), cell, "ep", "kf")
    assert _status(deployed)["state"] == "retry"
    outcome[0] = "failed"   # another answer: the 30 days start again
    amdx._deploy_start(str(deployed), cell, "ep", "kf")
    outcome[0] = "code:mesh_inactive"
    t[0] += 2 * 86400
    amdx._deploy_start(str(deployed), cell, "ep", "kf")
    assert _status(deployed)["state"] == "retry"
    t[0] += 30 * 86400
    assert amdx._deploy_start(str(deployed), cell, "ep", "kf")[0] == "refused"
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("stopped", "refused:mesh_inactive")
    assert st["text"] == amdx.DEPLOY_TEXT_MESH_INACTIVE_HELD.format(name="reviewer", mesh="review-ring", prog=amdx.PROG)


def test_credential_store_names_what_was_found_by_file_name(deployed, win, monkeypatch, tmp_path):
    cell = json.loads((deployed / "cell.json").read_text())
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    _proxy_log(plog, {"ev": "credential_store_found", "names": ["session", "other.key"]})
    monkeypatch.setattr(amdx, "_deploy_start_proxy", lambda *a: types.SimpleNamespace(poll=lambda: None, pid=None))
    monkeypatch.setattr(amdx, "_deploy_wait_mint", lambda *a, **k: "code:credential_store")
    assert amdx._deploy_proxy_mint(str(deployed), cell, "ep", "kf")[0] == "code:credential_store"
    line = (deployed / "cell.log").read_text("utf-8").splitlines()[-1]
    assert line.endswith("found another a4sx sign-in or key on this computer: session, other.key")
    assert amdx._deploy_state_text(cell, "retry", "code:credential_store").endswith(
        "an a4sx sign-in or another key is saved on this computer; the cell's log says which. It tries again at its next "
        "start, within 5 minutes.")


def test_a_running_cell_whose_refresh_mint_is_revoked_is_held_with_revoked(deployed, win, monkeypatch):
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    out = {}
    t = threading.Thread(daemon=True, target=lambda: out.update(rc=amdx.cmd_cell_run(_ns(name="reviewer", once=False))))
    t.start()
    end = time.time() + 10
    while _status(deployed)["state"] != "running":
        assert time.time() < end
        time.sleep(0.05)
    with open(plog, "a") as f:   # what the proxy logs for the kit stub's `revoked` mode at its next refresh
        f.write(json.dumps({"ev": "mint_failed", "code": "instance_revoked"}) + "\n")
        f.write(json.dumps({"ev": "mesh_stopped", "code": "stopped"}) + "\n")
    t.join(15)
    st = _status(deployed)
    assert not t.is_alive() and (st["state"], st["detail"]) == ("stopped", "refused:instance_revoked")
    assert st["text"].startswith("The cell «reviewer» stopped: its key was revoked")
    assert amdx._deploy_retry_read(str(deployed))["count"] == 0   # a hold, no backoff


def test_the_found_names_are_file_names_only(tmp_path):
    log = tmp_path / "proxy.log"
    _proxy_log(log, {"ev": "credential_store_found", "names": [
        "session", "other.key", "../keys/x.key", "C:\\Users\\a\\x.key", "/etc/passwd", "..", "a\x00b", "k" * 65]})
    assert amdx._deploy_found_names(str(log)) == ["session", "other.key"]
    d = tmp_path / "cell"
    d.mkdir()
    amdx._deploy_note_found(str(d), str(log))
    assert (d / "cell.log").read_text("utf-8").rstrip().endswith(
        amdx.DEPLOY_LOG_FOUND.format(names="session, other.key"))


# ---- delta review: H1, N17, N19 -------------------------------------------------------------------------
def test_h1_starting_with_its_runner_gone_is_not_running(deployed, win, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._ipc_write_private(str(deployed / "status.json"), json.dumps(
        {"v": 1, "state": "starting", "detail": None, "text": amdx.DEPLOY_TEXT_STARTING.format(name="reviewer")}))
    amdx._ipc_write_private(str(deployed / "run.json"), json.dumps({"v": 1, "id": "x", "pid": 999999999,
                                                                    "created": "1", "image": "/x"}))
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    assert capsys.readouterr().out.splitlines()[0] == "«reviewer»: not running"
    assert cell


def test_n17_a_redirect_off_claude_ai_is_refused(monkeypatch):
    import urllib.request
    handlers = []

    class Opener:
        def __init__(self, h):
            handlers.append(h())

        def open(self, req, timeout=None):
            h = handlers[0]
            import urllib.error
            for url, ok in (("https://downloads.claude.ai/x/claude.exe", True), ("http://downloads.claude.ai/x", False),
                            ("https://claude.ai/install.ps1", False), ("https://evil.example/x", False)):
                if ok:
                    assert h.redirect_request(req, None, 302, "Found", {}, url) is not None
                else:
                    with pytest.raises(urllib.error.URLError, match="isn't downloads.claude.ai's"):
                        h.redirect_request(req, None, 302, "Found", {}, url)
            raise urllib.error.URLError("a redirect to evil.example, which isn't downloads.claude.ai's")
    monkeypatch.setattr(amdx, "_deploy_installer_opener", Opener)
    assert _fetch_claude(monkeypatch)[0] == ("downloads.claude.ai: a redirect to evil.example, which isn't "
                                             "downloads.claude.ai's")


def test_n17_a_download_past_its_overall_deadline_is_refused(monkeypatch):
    t = [0.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: t[0])

    class Slow(_Resp):
        def read(self, n=-1):
            t[0] += 50.0   # each read takes 50 s
            return b"x" * 1000

    class Opener:
        def __init__(self, h):
            pass

        def open(self, req, timeout=None):
            return Slow(amdx.DEPLOY_CLAUDE_URL)
    monkeypatch.setattr(amdx, "_deploy_installer_opener", Opener)
    assert _fetch_claude(monkeypatch, size=10 ** 9)[0] == "downloads.claude.ai took longer than 900 seconds"


def test_a_trickling_download_stops_near_its_deadline(monkeypatch):
    """Strict review of #2905: one byte every 10 s. read1 returns what arrived, so the deadline (checked before each
    read) is passed by at most one read; read(n) would wait for n bytes, here 10,000 s."""
    t = [5000.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: t[0])

    class Trickle(_Resp):
        def __init__(self):
            super().__init__(amdx.DEPLOY_CLAUDE_URL, body=b"x" * 1000)

        def read1(self, n=-1):   # what arrived: one byte, after 10 s
            if not self.body:
                return b""
            t[0] += 10.0
            b, self.body = self.body[:1], self.body[1:]
            return b

        def read(self, n=-1):   # waits until n bytes (or the end) arrived
            b, self.body = self.body[:n], self.body[n:]
            t[0] += 10.0 * len(b)
            return b
    monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(lambda req, timeout=0: Trickle()))
    start = t[0]
    why, data = _fetch_claude(monkeypatch, size=1000)
    assert why == "downloads.claude.ai took longer than 900 seconds"
    assert t[0] - start <= 900 + 60 and len(data) < 1000   # stopped mid-stream, within the socket timeout


def test_n19_the_record_goes_last_and_a_task_left_alone_goes_by_its_name(deployed, win, monkeypatch, capsys):
    order = []
    real = amdx._deploy_remove_path
    monkeypatch.setattr(amdx, "_deploy_remove_path", lambda p: (order.append(os.path.basename(p)), real(p))[1])
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    inside = [n for n in order if n in {x for x in order}][-3:]
    assert order[-2:] == ["cell.json", "revoked.json"], order
    assert inside
    # only the task left (the files are gone): undeploy removes it by its name when it runs our launcher
    import subprocess
    launcher = os.path.join(amdx._deploy_a4sx_root(), "launcher", "a4sx.ps1")
    exe, args = amdx._deploy_task_action(launcher, "reviewer")
    ours = {"ok": True, "exists": True, "state": "Ready", "actions": 1, "exe": exe, "args": subprocess.list2cmdline(args)}
    monkeypatch.setattr(amdx, "_deploy_task_info", lambda n: dict(ours))
    win.steps.clear()
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0
    assert win.steps == ["unregister"]
    assert capsys.readouterr().out.strip() == amdx.DEPLOY_TEXT_UNDEPLOYED_TASK_ONLY.format(name="reviewer")
    for other in ({**ours, "actions": 2}, {**ours, "exe": "C:\\\\evil.exe"}, {**ours, "args": ours["args"] + " x"},
                  {**ours, "args": ours["args"].replace("Hidden", "Normal")}):   # review N21: exactly ours, or nothing
        monkeypatch.setattr(amdx, "_deploy_task_info", lambda n, o=other: dict(o))
        win.steps.clear()
        with pytest.raises(SystemExit, match="There is no cell named"):
            amdx.cmd_cell_undeploy(_ns(name="reviewer"))
        assert "unregister" not in win.steps


def test_the_registrys_revocation_at_the_start_holds_with_revoked(tmp_path, monkeypatch):
    """The kit stub's exact sequence at a start: the proxy's bootstrap mint gets 403 instance_revoked and logs only
    mesh_stopped, now with source registry: held with REVOKED, not a retry."""
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    log = tmp_path / "proxy.log"
    _proxy_log(log, {"ev": "flows"}, {"ev": "start"}, {"ev": "mesh_starting"},
               {"ev": "mesh_stopped", "code": "instance_revoked", "source": "registry"})
    assert amdx._deploy_wait_mint(None, str(log), 0, timeout=1) == "refused:instance_revoked"
    log2 = tmp_path / "proxy2.log"   # the proxy's own conclusion stays a retry
    _proxy_log(log2, {"ev": "mesh_stopped", "code": "auth_invalid", "source": "proxy"})
    assert amdx._deploy_wait_mint(None, str(log2), 0, timeout=1) == "unverified:auth_invalid"
    src = (ROOT_IPC).read_text("utf-8")
    assert 'source="registry" if getattr(e, "status", 0) else "proxy"' in src


def test_a_running_cell_that_loses_the_mesh_names_the_mints_reason_never_stopped(deployed, win, monkeypatch):
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    t = threading.Thread(daemon=True, target=lambda: amdx.cmd_cell_run(_ns(name="reviewer", once=False)))
    t.start()
    end = time.time() + 10
    while _status(deployed)["state"] != "running":
        assert time.time() < end
        time.sleep(0.05)
    with open(plog, "a") as f:   # the stub's authfail at a refresh: the mint's code, then mesh_stopped "stopped"
        f.write(json.dumps({"ev": "mint_failed", "code": "auth_invalid"}) + "\n")
        f.write(json.dumps({"ev": "mesh_stopped", "code": "stopped"}) + "\n")
    t.join(15)
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "lost:auth_invalid") and "(stopped)" not in st["text"]


def test_a_stop_ends_the_runner_with_0_so_the_launcher_doesnt_loop(deployed, win, monkeypatch):
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: (
        (pathlib.Path(d) / "stopped").write_text("{}"), 75)[1], raising=False)   # `cell stop` during the run
    _server(monkeypatch, {"state": "running", "hold": None}, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    (deployed / "stopped").unlink()
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, d, **kw: 75, raising=False)   # a real restart: 75
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 75


def test_restart_into_starting_is_no_failure(deployed, win, monkeypatch, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    monkeypatch.setattr(amdx, "DEPLOY_RESTART_WAIT_S", 0.3)
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)

    def send(d, m, p):
        amdx._deploy_restart_seen(d, cell)
        amdx._ipc_write_private(str(deployed / "status.json"), json.dumps(
            {"v": 1, "state": "starting", "detail": None, "text": amdx.DEPLOY_TEXT_STARTING.format(name="reviewer")}))
        return {"result": {}}
    monkeypatch.setattr(amdx, "_deploy_control_send", send)
    assert amdx.cmd_cell_restart(_ns(name="reviewer")) == 0
    assert capsys.readouterr().out.strip() == "a4sx: " + amdx.DEPLOY_TEXT_STARTING.format(name="reviewer")


def test_a_running_proxy_that_said_nothing_leaves_no_fault_like_line(tmp_path):
    d = tmp_path / "c"
    (d / "run").mkdir(parents=True)
    (d / "run" / amdx.DEPLOY_PROXY_STDERR).write_text("")
    amdx._deploy_proxy_said(str(d), types.SimpleNamespace(poll=lambda: None), str(tmp_path / "proxy.log"))
    assert not (d / "cell.log").exists()
    (d / "run" / amdx.DEPLOY_PROXY_STDERR).write_text("ipc-proxy: mesh: something\n")
    amdx._deploy_proxy_said(str(d), types.SimpleNamespace(poll=lambda: None), str(tmp_path / "proxy.log"))
    assert (d / "cell.log").read_text("utf-8").rstrip().endswith(
        amdx.DEPLOY_LOG_PROXY_SAID.format(tail="ipc-proxy: mesh: something"))


def test_the_scratch_install_says_what_it_gets_first(win, monkeypatch, capsys):
    win.pinned.unlink()
    monkeypatch.setattr(amdx, "_deploy_fetch_claude", lambda out: "stop here")
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    err = capsys.readouterr().err
    assert ("a4sx: " + amdx.DEPLOY_TEXT_GETTING_CLAUDE.format(version="2.1.340", size=300)) in err
    assert "a4sx: Getting Claude Code 2.1.340 for this cell from downloads.claude.ai, about 300 MB …" in err.splitlines()


@pytest.mark.parametrize("held", ["version_drift", "mesh_tools_down", "stop"])
@pytest.mark.parametrize("cmd", ["start", "restart"])
def test_our_own_held_states_are_retried_by_start_and_restart(deployed, win, monkeypatch, held, cmd):
    cell = json.loads((deployed / "cell.json").read_text())
    if held == "stop":
        (deployed / "stopped").write_text("{}")
        if cmd == "restart":   # a local stop is cleared by `cell start` only (restart says so)
            with pytest.raises(SystemExit, match="cell start reviewer"):
                amdx.cmd_cell_restart(_ns(name="reviewer"))
            return
    else:
        amdx._deploy_set_state(str(deployed), cell, "stopped", held)
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    win.steps.clear()
    assert getattr(amdx, f"cmd_cell_{cmd}")(_ns(name="reviewer")) == 0
    assert win.steps[-1] in ("start", "restart")


def test_proxy_said_hides_secrets_before_the_clip(tmp_path):
    for pad in range(0, 700, 41):
        d = tmp_path / f"c{pad}"
        (d / "run").mkdir(parents=True)
        tok = "sk-ant-oat01-" + "Q" * 80
        (d / "run" / amdx.DEPLOY_PROXY_STDERR).write_text(("x" * 60 + "\n") * 30 + "y" * pad + " " + tok + " " +
                                                          "z" * (700 - pad) + "\n")
        amdx._deploy_proxy_said(str(d), types.SimpleNamespace(poll=lambda: None), str(tmp_path / "nope.log"))
        line = (d / "cell.log").read_text("utf-8")
        assert "the cell's ipc-proxy said on stderr: " in line and not re.search(r"Q{3,}", line), pad


# ---- the pinned binary hash (the review; decision) ----------------------------------------
def test_the_pin_its_hash_and_its_note_sit_together():
    src = pathlib.Path(amdx.__file__).read_text("utf-8").splitlines()
    i = next(n for n, ln in enumerate(src) if ln.startswith("DEPLOY_CLAUDE_PIN = "))
    block = src[i:i + 16]
    assert 'DEPLOY_CLAUDE_SHA256 = "6466721a0dc2f6829ae84018084f825e8ea91c24b6a98b22e64fd85cbbaa2a6b"' in block
    assert any(ln.startswith("DEPLOY_CLAUDE_PIN_NOTE = ") for ln in block)
    assert "DEPLOY_CLAUDE_SIZE = 300651168" in block   # the exact size moves with the pin
    assert any(ln.startswith("DEPLOY_CLAUDE_URL = ") for ln in block)
    assert amdx.DEPLOY_CLAUDE_SIZE == 300651168
    assert amdx.DEPLOY_CLAUDE_PIN == (2, 1, 340) and "2.1.340" in amdx.DEPLOY_CLAUDE_PIN_NOTE
    assert "claude-code-releases/2.1.340/manifest.json" in "\n".join(src[i - 1:i + 8])
    assert amdx.DEPLOY_CLAUDE_SHA256 == "6466721a0dc2f6829ae84018084f825e8ea91c24b6a98b22e64fd85cbbaa2a6b"


def test_other_bytes_of_the_pinned_version_are_refused_before_the_redeem(win):
    win.reg.on("POST", REDEEM, _redeem_ok())
    win.pinned_sha = "0" * 64
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    assert str(e.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_CLAUDE, name="reviewer")
    assert REDEEM not in win.reg.paths("POST")
    _no_staged_left()


@pytest.mark.parametrize("pinned", [True, False])
def test_the_accounts_own_copy_runs_nothing_before_its_hash(win, monkeypatch, pinned):
    """On the account's own copy too (no download), the staged copy's SHA-256 is compared with the
    pin, through the held handle, before the signer check or `claude --version` runs anything; then exactly those two
    run, on the staged copy."""
    data = win.pinned.read_bytes()
    _real_claude_checks(monkeypatch, data)
    seen = _record_spawns(monkeypatch)
    hashed = []
    want = hashlib.sha256(data).hexdigest() if pinned else "0" * 64

    def pinned_sha():
        hashed.append(list(seen))
        return want
    monkeypatch.setattr(amdx, "_deploy_claude_pinned_sha", pinned_sha)
    target = {"account": ME, "profile": str(win.home)}
    if not pinned:
        with pytest.raises(SystemExit, match="its bytes aren't the pinned build of that version"):
            amdx._deploy_check_claude(target)
        assert hashed == [[]] and seen == []   # refused, and nothing ran
        assert not list((_state_dir() / "a4sx" / "deploy").glob(".claude-*"))   # the staged copy is gone
        return
    src = amdx._deploy_check_claude(target)
    try:
        assert hashed == [[]]   # the hash was compared before any process
        assert len(seen) == 2 and seen[0][-2] == "-EncodedCommand" and seen[1] == [src["path"], "--version"]
        assert src["path"] != str(win.pinned) and src["sha256"] == hashlib.sha256(data).hexdigest()
    finally:
        amdx._deploy_claude_release(src)


def test_the_pinned_bytes_pass(win):
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0


def test_production_reads_the_pinned_constant():
    fresh = load_python_module(amdx.__file__, "amdx_pin_check", cache=False)
    assert fresh._deploy_claude_pinned_sha() == "6466721a0dc2f6829ae84018084f825e8ea91c24b6a98b22e64fd85cbbaa2a6b"


@pytest.mark.parametrize("arch", ["ARM64", "x86", ""])
def test_a_computer_that_isnt_amd64_is_refused_first(win, arch):
    win.machine = arch
    win.reg.on("POST", REDEEM, _redeem_ok())
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    assert str(e.value) == "a4sx: " + amdx.DEPLOY_TEXT_NOT_X64.format(arch=arch or "unknown",
                                                                     nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert win.steps == [] and not win.reg.paths("POST")


def test_a_task_only_undeploy_finds_the_keys_left_and_says_what_it_did(deployed, win, monkeypatch, capsys):
    import shutil
    import subprocess
    cell = json.loads((deployed / "cell.json").read_text())
    key = pathlib.Path(cell["key"])
    assert key.exists()
    shutil.rmtree(deployed)   # the review removed deploy\, agents\ and keys\<name> by hand; the cell key stayed
    launcher = os.path.join(amdx._deploy_a4sx_root(), "launcher", "a4sx.ps1")
    exe, args = amdx._deploy_task_action(launcher, "reviewer")
    monkeypatch.setattr(amdx, "_deploy_task_info", lambda n: {"ok": True, "exists": True, "actions": 1, "exe": exe,
                                                              "args": subprocess.list2cmdline(args)})
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert amdx.DEPLOY_TEXT_UNDEPLOYED_TASK_ONLY.format(name="reviewer") not in captured.err
    assert amdx.DEPLOY_TEXT_WIN_UNDEPLOYED_LEFTOVERS_KEY_UNCONFIRMED.format(
        name="reviewer", mesh="review-ring", url=f"http://{win.reg.base}/meshes?tab=cells") in captured.err
    # N19: unproven key is kept in place (not revoked, not deleted) while the task is removed
    assert key.exists() and key.with_suffix(".json").exists() and win.steps[-1] == "unregister"
    key.unlink()
    key.with_suffix(".json").unlink()
    capsys.readouterr()
    assert amdx.cmd_cell_undeploy(_ns(name="reviewer")) == 0   # now truly nothing but the task
    assert capsys.readouterr().out.strip() == amdx.DEPLOY_TEXT_UNDEPLOYED_TASK_ONLY.format(name="reviewer")


@pytest.mark.parametrize("held", ["refused:instance_revoked", "version_drift", "mesh_tools_down", "declined",
                                  "signin_expired", "stop"])
def test_a_held_cells_start_writes_nothing_and_calls_nobody(deployed, win, monkeypatch, held):
    cell = json.loads((deployed / "cell.json").read_text())
    if held == "stop":
        (deployed / "stopped").write_text("{}")
        amdx._deploy_set_state(str(deployed), cell, "stopped", "stopped")
    elif held in ("declined", "signin_expired"):
        amdx._deploy_set_state(str(deployed), cell, held)
    else:
        amdx._deploy_set_state(str(deployed), cell, "stopped", held)
    amdx._deploy_restart_seen(str(deployed), cell)   # an earlier start's run.json (and its lock file)
    assert amdx._deploy_runner_lock(str(deployed))
    amdx._deploy_runner_unlock()
    snap = {f.name: f.read_bytes() for f in deployed.iterdir() if f.is_file()}
    calls = len(win.reg.calls)
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda *a: pytest.fail("no proxy, no mint"))
    monkeypatch.setattr(amdx, "_deploy_report_restart", lambda *a, **k: pytest.fail("no restart report"))
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    assert {f.name: f.read_bytes() for f in deployed.iterdir() if f.is_file()} == snap
    assert len(win.reg.calls) == calls


def test_the_retrys_log_line_says_what_status_says(deployed, win, monkeypatch, capsys, clock_at):
    clock_at(NOON_UTC)
    _server(monkeypatch, None)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    line = (deployed / "cell.log").read_text("utf-8").splitlines()[-1]
    assert "within 5 minutes" not in line and re.search(r"It tries again at \d\d:\d\d \(UTC[^)]*\)\.$", line), line
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    first = capsys.readouterr().out.splitlines()[0]
    assert line.endswith(first)


def test_a_next_try_after_midnight_is_shown_with_its_day(deployed, win, monkeypatch, capsys, clock_at):
    """The next try isn't today: its day before the time (cstream_local_time), in the log and in status alike."""
    clock_at(BEFORE_MIDNIGHT_UTC)
    _server(monkeypatch, None)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    line = (deployed / "cell.log").read_text("utf-8").splitlines()[-1]
    assert line.endswith(". It tries again at 11 Dec 00:03 (UTC)."), line
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    first = capsys.readouterr().out.splitlines()[0]
    assert first == ("The cell «reviewer» didn't start: " + amdx.DEPLOY_TEXT_RETRY_WHY["failed"]
                     + ". It tries again at 11 Dec 00:03 (UTC).") and line.endswith(first)


def test_restart_says_running_again_only_once_the_new_runner_runs(deployed, win, monkeypatch, capsys):
    """The old run's "running" in status.json is no proof: RESTART_BACK only once the NEW run wrote
    running; until then (here: starting for good) it waits and then says the starting text."""
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "running")   # the old run's
    monkeypatch.setattr(amdx, "DEPLOY_RESTART_WAIT_S", 1.5)
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)
    t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 5))   # the new run starts later than that

    def send(d, m, p):   # the new runner is up (run.json), status still the old "running"
        amdx._ipc_write_private(str(deployed / "run.json"), json.dumps({"v": 1, "id": "new", "t": t0, "pid": 1,
                                                                        "created": "1"}))
        return {"result": {}}
    monkeypatch.setattr(amdx, "_deploy_control_send", send)
    assert amdx.cmd_cell_restart(_ns(name="reviewer")) == 0
    out = capsys.readouterr().out
    assert amdx.DEPLOY_TEXT_RESTART_BACK.format(name="reviewer") not in out
    assert out.strip() == "a4sx: " + amdx.DEPLOY_TEXT_STARTING.format(name="reviewer")


def test_the_watchers_hold_is_written_only_after_the_proxy_ended(deployed, win, monkeypatch):
    """A proxy still shutting down could call the registry (a revocations long poll) after the hold
    was written; now the proxy is ended first."""
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    seen = []
    monkeypatch.setattr(amdx, "_deploy_stop_proxy", lambda p: (seen.append(_status(deployed)["detail"]), True)[1])
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    t = threading.Thread(daemon=True, target=lambda: amdx.cmd_cell_run(_ns(name="reviewer", once=False)))
    t.start()
    end = time.time() + 10
    while _status(deployed)["state"] != "running":
        assert time.time() < end
        time.sleep(0.05)
    with open(plog, "a") as f:
        f.write(json.dumps({"ev": "mint_failed", "code": "instance_revoked"}) + "\n")
    t.join(15)
    assert seen and seen[-1] != "refused:instance_revoked"   # the proxy was stopped before the hold
    assert _status(deployed)["detail"] == "refused:instance_revoked"



# ---- the credentials the cell keeps, said before the preview ------------------------
def _kept_lines(err):
    return [ln for ln in err.splitlines() if "also holds" in ln or "is signed in to a4sx on this computer" in ln]


@pytest.mark.parametrize("have", [(), ("session",), ("cells",), ("pinned",), ("session", "cells", "pinned")])
def test_deploy_says_the_kept_credentials_that_apply_before_any_network_call(win, monkeypatch, capsys, tmp_path,
                                                                            have):
    import builtins
    secret = []
    if "session" in have:
        p = tmp_path / "cfg" / "session"
        p.parent.mkdir()
        p.write_text("SECRET-SESSION-TOKEN")
        secret.append(p)
        monkeypatch.setattr(amdx, "SESSION_FILE", str(p))
    kroot = pathlib.Path(amdx._mesh_key_root())
    if "cells" in have:
        for n in ("alpha", "beta"):
            k = kroot / "cells" / MESH / f"{n}.key"
            k.parent.mkdir(parents=True, exist_ok=True)
            k.write_text("SECRET-CELL-KEY")
            secret.append(k)
    if "pinned" in have:
        k = kroot / "pinned" / f"{MESH}.key"
        k.parent.mkdir(parents=True, exist_ok=True)
        k.write_text("SECRET-PINNED")
        secret.append(k)
    calls_before = []
    real_say = amdx._deploy_kept_credentials
    real_open, real_osopen = builtins.open, os.open

    def guard(p, *a, **k):   # kinds and paths only: the disclosure opens no credential
        assert not any(os.path.realpath(str(p)) == os.path.realpath(str(x)) for x in secret), "read a credential"
        return real_open(p, *a, **k)

    def guard_os(p, *a, **k):
        assert not any(os.path.realpath(str(p)) == os.path.realpath(str(x)) for x in secret), "read a credential"
        return real_osopen(p, *a, **k)

    def say(cfg, acct):
        calls_before.append(len(win.reg.calls))
        builtins.open, os.open = guard, guard_os
        try:
            return real_say(cfg, acct)
        finally:
            builtins.open, os.open = real_open, real_osopen
    monkeypatch.setattr(amdx, "_deploy_kept_credentials", say)
    win.reg.on("POST", REDEEM, _redeem_ok())
    try:
        amdx.cmd_cell_deploy(_ns())
    except SystemExit:
        pass
    err = capsys.readouterr().err
    assert calls_before and calls_before[-1] == 0   # before any network call
    want = ([amdx.DEPLOY_TEXT_KEPT_SIGNIN.format(account=ME)] if "session" in have else []) + \
        ([amdx.DEPLOY_TEXT_KEPT_CELLS.format(account=ME, n=2)] if "cells" in have else []) + \
        ([amdx.DEPLOY_TEXT_KEPT_KEYS_ONE.format(account=ME)] if "pinned" in have else [])
    got = [ln[len("a4sx: "):] for ln in _kept_lines(err)]
    assert got[:len(want)] == want and len(got) >= len(want)
    lines = err.splitlines()   # Between CAN and LESS, after "Setting up a cell …"
    can = next(i for i, ln in enumerate(lines) if ln.startswith("a4sx: It can run any command"))
    less = next(i for i, ln in enumerate(lines) if ln == "a4sx: " + amdx.DEPLOY_TEXT_LESS)
    setting = next(i for i, ln in enumerate(lines) if "Setting up a cell on this computer" in ln)
    assert setting < can < less and lines[can + 1:less] == ["a4sx: " + x for x in want]
    assert "SECRET" not in err


def test_the_new_credential_what(deployed, tmp_path):
    assert amdx._deploy_new_credential_what(["reviewer.key", "session", "ghost.key"]) == \
        "the key of the cell «reviewer», your a4sx account session, ghost.key"


def test_a_running_cell_that_meets_a_new_credential_stops_once_and_says_so(deployed, win, monkeypatch):
    """One sentence in cell.log and status, a retry (never a hold), the last clause always."""
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    t = threading.Thread(daemon=True, target=lambda: amdx.cmd_cell_run(_ns(name="reviewer", once=False)))
    t.start()
    end = time.time() + 10
    while _status(deployed)["state"] != "running":
        assert time.time() < end
        time.sleep(0.05)
    with open(plog, "a") as f:
        f.write(json.dumps({"ev": "credential_store_found", "names": ["session"]}) + "\n")
        f.write(json.dumps({"ev": "mesh_stopped", "code": "credential_store", "source": "proxy"}) + "\n")
    t.join(15)
    st = _status(deployed)
    assert (st["state"], st["detail"]) == ("retry", "new_credential") and st["what"] == "your a4sx account session"
    assert st["text"].startswith("The cell «reviewer» stopped: a new a4sx sign-in or key appeared on this computer "
                                 "while it ran (your a4sx account session). It starts again by itself at ")
    assert st["text"].endswith(", and from then on it can read that too.")
    assert st["text"] in (deployed / "cell.log").read_text("utf-8")
    nxt = amdx.DEPLOY_TEXT_NEW_CREDENTIAL_NEXT.format(name="reviewer", what="session")
    assert nxt.endswith("at its next start, and from then on it can read that too.")


def test_after_a_new_credential_the_next_start_keeps_the_sign_ins(deployed, monkeypatch, tmp_path):
    """A deployed cell's proxy runs with --mesh-keep-signins at every start, with or without a credential stored: one
    saved later doesn't end its mesh mode, with an older proxy either."""
    monkeypatch.setattr(amdx, "_deploy_proxy_file", lambda: "/p/ipc_proxy.py")
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)
    caps = {"mesh": [amdx.MESH_PROTO], "cell": True, "client_info": True, "launch_mode": True, "keep_signins": True}
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: amdx._MESH_PROXY_CAPS.__setitem__(p, caps) or True)
    monkeypatch.setattr(amdx, "_deploy_proxy_prepare", lambda *a, **k: {})
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    cell = json.loads((deployed / "cell.json").read_text())
    argv, fds = amdx._deploy_proxy_argv(str(deployed), cell, "ep", "kf")
    for fd in fds:
        os.close(fd)
    assert "--mesh-keep-signins" in argv
    p = tmp_path / "cfg" / "session"
    p.parent.mkdir()
    p.write_text("x")
    monkeypatch.setattr(amdx, "SESSION_FILE", str(p))
    argv, fds = amdx._deploy_proxy_argv(str(deployed), cell, "ep", "kf")
    for fd in fds:
        os.close(fd)
    assert "--mesh-keep-signins" in argv


def test_the_kept_credentials_lines_as_approved():
    assert amdx.DEPLOY_TEXT_KEPT_SIGNIN.format(account="PC\\a") == (
        "«PC\\a» is signed in to a4sx on this computer. The agent can read that sign-in like every other file of "
        "«PC\\a». With it, it could delete your a4sx account, change or cancel what you pay for, and remove cells and "
        "members. It could not give anyone more access: that still needs you in a browser. To avoid all of this, run "
        "this command under a Windows account that isn't signed in to a4sx.")
    assert amdx.DEPLOY_TEXT_KEPT_CELLS.format(account="PC\\a", n=2) == (
        "«PC\\a» also holds the keys of 2 other cells on this computer. The agent can read them too.")
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    i = src.index("DEPLOY_TEXT_KEPT_SIGNIN = ")
    assert "#2884" in src[i - 300:i] and "/accounts/me" not in src[i - 300:i]


@pytest.mark.parametrize("n", [1, 2])
def test_the_kept_cells_and_keys_lines_say_one_or_many(win, monkeypatch, capsys, n):
    kroot = pathlib.Path(amdx._mesh_key_root())
    for i in range(n):
        k = kroot / "cells" / MESH / f"other{i}.key"
        k.parent.mkdir(parents=True, exist_ok=True)
        k.write_text("x")
    for i in range(n):
        k = kroot / "pinned" / ("msh_" + str(i) * 32 + ".key")
        k.parent.mkdir(parents=True, exist_ok=True)
        k.write_text("x")
    err = "\n".join("a4sx: " + x for x in amdx._deploy_kept_credentials(None, ME))
    if n == 1:
        assert ("a4sx: «PC\\alice» also holds the key of one other cell on this computer. The agent can read it too."
                in err.replace(ME, "PC\\alice"))
        assert ("also holds one other a4sx key on this computer (a mesh pairing key, a key for another mesh, or a key "
                "file named in the a4sx configuration). The agent can read it too.") in err
    else:
        assert "also holds the keys of 2 other cells on this computer. The agent can read them too." in err
        assert ("also holds 2 other a4sx keys on this computer (a mesh pairing key, keys for other meshes, or a key file "
                "named in the a4sx configuration). The agent can read them too.") in err



# ---- review N29, N30 ---------------------------------------------------------------------------------------------
class _StubbornProxy:
    """A proxy that outlives terminate and kill (until its job is closed, when `job_ends` is True)."""

    def __init__(self, job_ends):
        self.job_ends, self.alive, self.pid, self.args = job_ends, True, 4242, ["C:\\\\x\\\\python.exe", "ipc_proxy.py"]
        self.a4sx_job = "JOB"

    def terminate(self):
        pass

    def kill(self):
        pass

    def wait(self, timeout=None):
        import subprocess
        if self.alive:
            raise subprocess.TimeoutExpired("proxy", timeout)
        return 0

    def poll(self):
        return None if self.alive else 0


@pytest.mark.parametrize("job_ends", [True, False])
def test_n29_the_proxys_job_is_ended_and_no_hold_is_written_while_it_runs(monkeypatch, job_ends):
    p = _StubbornProxy(job_ends)
    closed = []

    def close(h):
        closed.append(h)
        if p.job_ends:
            p.alive = False
    monkeypatch.setattr(amdx, "_pf_win_handle_close", close)
    assert amdx._deploy_stop_proxy(p) is job_ends and closed == ["JOB"]


def test_n29_a_hold_waits_for_the_proxy_to_end(deployed, win, monkeypatch):
    import threading
    _server(monkeypatch, {"state": "running", "hold": None})
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    monkeypatch.setattr(amdx, "_deploy_stop_proxy", lambda p: False)   # it still runs after everything
    plog = pathlib.Path(amdx._ipc_state_dir("reviewer")) / "proxy.log"
    plog.parent.mkdir(parents=True, exist_ok=True)
    plog.write_text(json.dumps({"ev": "mesh_token", "exp": 9}) + "\n")
    t = threading.Thread(daemon=True, target=lambda: amdx.cmd_cell_run(_ns(name="reviewer", once=False)))
    t.start()
    end = time.time() + 10
    while _status(deployed)["state"] != "running":
        assert time.time() < end
        time.sleep(0.05)
    with open(plog, "a") as f:
        f.write(json.dumps({"ev": "mint_failed", "code": "instance_revoked"}) + "\n")
    t.join(15)
    assert _status(deployed)["detail"] != "refused:instance_revoked"   # no hold while the proxy runs
    log = (deployed / "cell.log").read_text("utf-8")
    assert "could not stop its ipc-proxy: process" in log and "cell stop" not in log   # review N32


def test_n30_what_uses_the_credential_lists_own_words(deployed):
    assert amdx._deploy_new_credential_what(["session", "apikey", "pairing key", f"{MESH}.key", "reviewer.key",
                                             "odd.bin"]) == (
        "your a4sx account session, the saved API key or router token, a mesh pairing key, a mesh key for another "
        "mesh, the key of the cell «reviewer», odd.bin")


# ---- PR-A after #2871: the sign-in stop-gap line, review N31, N32 ----------------------------------------------------
def test_the_signin_screen_line_comes_after_text_a_and_before_setup_token(win, monkeypatch, capsys):
    """PR-B: on the pipe path only (no pseudo-console here), said by _deploy_run_setup_token right before it starts."""
    import subprocess
    seen = []

    class P:
        def __init__(self, argv, **kw):
            seen.append(capsys.readouterr().err)   # what the person saw before setup-token started
            self.stdout = iter(["Open https://claude.ai/x\n", SIGNIN_TOKEN + "\n"])

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: None)
    monkeypatch.setattr(amdx, "_deploy_run_setup_token", REAL_SETUP_TOKEN)
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    a = "a4sx: " + amdx.DEPLOY_TEXT_SIGNIN_A.format(account=ME)
    screen = "a4sx: " + amdx.DEPLOY_TEXT_SIGNIN_SCREEN
    lines = seen[0].splitlines()
    assert lines.index(screen) == lines.index(a) + 1 and lines.count(screen) == 1
    assert screen not in capsys.readouterr().err   # once: not again after setup-token
    assert amdx.DEPLOY_TEXT_SIGNIN_SCREEN == (
        "Claude's sign-in screen may appear several times in this window, and your browser may not open by itself. "
        "That is harmless: copy the address shown here into your browser, sign in, paste the code here once, press "
        "Enter, and wait.")


def test_n31_a_start_writes_no_state_while_the_proxy_still_runs(deployed, win, monkeypatch):
    before = _status(deployed)
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: ("paused", _StubbornProxy(False)))
    monkeypatch.setattr(amdx, "_deploy_stop_proxy", lambda p: False)   # it outlived terminate, kill and its job
    st, proc = amdx._deploy_start(str(deployed), json.loads((deployed / "cell.json").read_text()), "ep", "kf")
    assert (st, proc) == ("retry", None)
    after = _status(deployed)
    assert (after["state"], after["detail"]) == (before["state"], before["detail"])   # no hold, no retry written
    assert not (deployed / "retry.json").exists()
    log = (deployed / "cell.log").read_text("utf-8")
    assert amdx.DEPLOY_TEXT_STOP_FAILED_RUNNER.format(name="reviewer", pid=4242, image="python.exe") in log


def test_n32_the_runners_stop_failed_line_names_no_cell_stop():
    t = amdx.DEPLOY_TEXT_STOP_FAILED_RUNNER
    assert "cell stop" not in t and "{prog}" not in t
    assert amdx.DEPLOY_TEXT_STOP_FAILED == ("The cell «{name}» could not be stopped: process {pid} ({image}) still "
                                            "runs. End process {pid} in Task Manager, then run `{prog} cell stop "
                                            "{name}` again.")   # the person-facing text, unchanged


# ---- review of #2890: nit 2 (every end path), nit 3 (a surviving proxy is kept and not doubled) ----------------------
RUNNER_LINE = amdx.DEPLOY_TEXT_STOP_FAILED_RUNNER.format(name="reviewer", pid=4242, image="python.exe")


def test_2890_nit2_a_plain_end_with_a_surviving_proxy_says_so(deployed, win, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: ("ok", _StubbornProxy(False)))
    monkeypatch.setattr(amdx, "_deploy_stop_proxy", lambda p: False)
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0   # the stub harness, once: no watcher state
    assert RUNNER_LINE in (deployed / "cell.log").read_text("utf-8")


@pytest.mark.parametrize("ends", [True, False])
def test_2890_nit2_ctrl_c_writes_stopped_only_when_the_proxy_ended(deployed, win, monkeypatch, ends):
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda d, c, e, k: ("ok", _StubbornProxy(False)))
    monkeypatch.setattr(amdx, "_deploy_stop_proxy", lambda p: ends)

    def interrupted(d, cell):
        raise KeyboardInterrupt
    monkeypatch.setattr(amdx, "_deploy_mark_running", interrupted)
    before = _status(deployed)
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 0
    after = _status(deployed)
    if ends:
        assert after["state"] == "stopped"
    else:   # no state for "its proxy outlived the stop": none is written, the line is in cell.log
        assert (after["state"], after.get("detail")) == (before["state"], before.get("detail"))
        assert RUNNER_LINE in (deployed / "cell.log").read_text("utf-8")


def test_2890_nit3_a_surviving_proxy_is_kept_and_no_second_one_starts(deployed, win, monkeypatch):
    import subprocess
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        ident = amdx._deploy_proc_ident(p.pid)
        assert ident
        d = str(deployed)
        cell = json.loads((deployed / "cell.json").read_text())
        rec = {"v": 1, "id": "old", "pid": 1, "children": [{"kind": "proxy", "pid": p.pid, **ident},
                                                              {"kind": "claude", "pid": 999999999, "created": "1"}]}
        (deployed / "run.json").write_text(json.dumps(rec))
        amdx._deploy_restart_seen(d, cell)
        kids = json.loads((deployed / "run.json").read_text())["children"]
        assert kids == [{"kind": "proxy", "pid": p.pid, **ident, "left": True}]   # the live one only, marked
        assert {"kind": "proxy", "pid": p.pid} in [{"kind": x["kind"], "pid": x["pid"]} for x in
                                                   amdx._deploy_tree_alive(d)]   # stop and undeploy see it
        minted = []
        monkeypatch.setattr(amdx, "_deploy_proxy_mint", lambda *a: minted.append(a) or ("ok", _Proxy()))
        before = _status(deployed)
        assert amdx._deploy_start(d, cell, "ep", "kf") == ("retry", None)
        assert minted == [] and _status(deployed)["state"] == before["state"]   # no second proxy, no state
        img = os.path.basename(ident["image"])
        assert amdx.DEPLOY_TEXT_STOP_FAILED_RUNNER.format(name="reviewer", pid=p.pid, image=img) in \
            (deployed / "cell.log").read_text("utf-8")
        amdx._deploy_run_note_child(d, "proxy", p.pid)   # a newly noted proxy never drops the left one
    finally:
        p.kill()
        p.wait()
    assert amdx._deploy_proxy_left(d) is None   # gone: the next start starts again
    assert amdx._deploy_start(d, cell, "ep", "kf")[0] == "running" and len(minted) == 1


# ---- PR-B: setup-token under a pseudo-console on Windows -----------------------
URL_LINE = ("Browser didn't open? Use the url below to sign in:\r\n\x1b]8;;https://claude.ai/oauth/authorize?code=true&"
            "client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&code_challenge=" + ("Ab-_9xYz" * 6)[:43] + "&state="
            + "Qw_-" * 8 + "\x07https://claude.ai/oauth/authorize?code=true\x1b]8;;\x07\r\n\r\n"
            "Paste code here if prompted > ")
TOKEN_SCREEN = ("\x1b[2J\x1b[H\x1b[32m✓\x1b[0m Long-lived authentication token created successfully!\r\n\r\n"
                "Your OAuth token (valid for 1 year):\r\n\r\n\x1b[1m" + SIGNIN_TOKEN + "\x1b[0m\x1b[K\r\n\r\n"
                "Store this token securely.\r\n")


class _Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _filtered(chunks, clock=None, cols=None):
    f = amdx._DeployShapeFilter(clock or _Clock(), cols=cols)
    shown = "".join(f.feed(c) for c in chunks) + f.finish()
    return shown, f


def test_conpty_filter_hides_a_token_split_at_every_point_of_one_read():
    s = URL_LINE + "\r\n" + TOKEN_SCREEN
    for j in range(len(s) + 1):
        shown, f = _filtered([s[:j], s[j:]])
        assert "sk-" not in shown and "T" * 8 not in shown and "Store" not in shown, j
        assert shown.startswith(URL_LINE[:len("Browser didn't open")])
        assert amdx._parse_setup_token(f.text()) == SIGNIN_TOKEN and f.hidden


def test_conpty_filter_hides_a_token_split_over_many_tiny_reads():
    s = TOKEN_SCREEN
    for size in (1, 2, 3, 5, 7, 13):
        shown, f = _filtered([s[i:i + size] for i in range(0, len(s), size)])
        assert "sk-" not in shown and "T" * 8 not in shown and amdx._parse_setup_token(f.text()) == SIGNIN_TOKEN


@pytest.mark.parametrize("token_raw", [
    "sk-\x1b[1mant-oat01-" + "T" * 95,                          # a colour change inside the prefix
    "s\x1b[38;5;2mk-a\x1b[0mnt-oat01-" + "T" * 95,              # several
    "sk-a\x1b[7;1Hnt-oat01-" + "T" * 95,                        # a row break (cursor move) inside it
    "sk-ant-o\x1b]0;title\x07at01-" + "T" * 95,                 # an OSC inside it
])
def test_conpty_filter_matches_the_token_with_escapes_in_between(token_raw):
    # (2J + H first: as ConPTY starts)
    s = "\x1b[2J\x1b[HYour OAuth token: " + token_raw + "\r\nStore this token securely.\r\n"
    for j in range(len(s) + 1):
        shown, f = _filtered([s[:j], s[j:]])
        plain = amdx._deploy_strip_ansi(shown)
        assert "sk-a" not in plain and "nt-oat01" not in plain and "TTTT" not in plain and "Store" not in plain, j
        assert plain.lstrip().startswith("Your OAuth token:")
        assert not f.screen.unknown, j   # hidden by the token's start, not by an unknown screen (2J + H synced it)


def test_conpty_filter_a_sign_in_url_is_shown_whole_and_never_hides_the_screen():
    shown, f = _filtered([URL_LINE[:40], URL_LINE[40:]])
    # its hyperlink is kept too (#2893 residual a: no value in the address is 44 or more token characters)
    assert shown == URL_LINE and not f.hidden
    assert amdx._parse_setup_token(f.text()) is None


def test_conpty_filter_holds_only_a_possible_token_start_and_never_lets_it_out_idle():
    """#2968: a prompt is shown at once (no idle flush is needed); only an end that may be the token's start is held,
    idle or not, and dropped at the end."""
    clock = _Clock()
    f = amdx._DeployShapeFilter(clock)
    assert f.feed("Paste code here if prompted > ") == "Paste code here if prompted > "
    assert f.feed("Your token: sk-a") == "Your token: "
    clock.t += 10
    assert f.idle() == ""                                                   # `sk-a` stays held, idle or not
    assert f.feed("nt-oat01-" + "T" * 95 + "\r\n") == "" and f.hidden and f.idle() == "" and f.finish() == ""


def test_conpty_filter_an_idle_flush_never_lets_a_token_start_out():
    clock = _Clock()
    f = amdx._DeployShapeFilter(clock)
    out = f.feed("Your token: s")
    clock.t += 1
    out += f.idle()                    # `s` alone may go out
    out += f.feed("k-ant-oat01-" + "T" * 95)
    out += f.finish()
    assert "k-ant" not in out and "TTTT" not in out and f.hidden
    assert amdx._parse_setup_token(f.text() + "\n") == SIGNIN_TOKEN


def test_conpty_filter_keeps_a_cut_escape_whole_and_drops_win32_input_mode():
    shown, f = _filtered(["\x1b[?9001h\x1b[?1004habc \x1b[3", "2mgreen\x1b[0m done\r\n"])
    assert shown == "abc \x1b[32mgreen\x1b[0m done\r\n"
    assert f.text() == "abc green done\n"           # rows end in LF in the capture (CR LF and a bare CR alike)


def test_conpty_filter_captures_rows_apart():
    """A cursor move to another row is a line break in the capture: a token never runs on into the next row."""
    _, f = _filtered(["\x1b[5;1H" + SIGNIN_TOKEN + "\x1b[6;1HStore this token"])
    assert amdx._parse_setup_token(f.text()) == SIGNIN_TOKEN


class _FakeConpty:
    """The pseudo-console seam: scripted output, keys, exit."""

    def __init__(self, out=(), keys=(), rc=0, wait_raises=None, after=2):
        self.out, self.keys_ = list(out), list(keys)
        self.rc, self.wait_raises, self.after = rc, wait_raises, after
        self.calls, self.written, self.screen = [], [], []
        self.cols = 120

    def modes_set(self):
        self.calls.append("modes_set")

    def modes_restore(self):
        self.calls.append("modes_restore")

    def read(self):
        if self.out:
            return self.out.pop(0)
        while "end_console" not in self.calls:
            time.sleep(0.01)
        return b""

    def write(self, b):
        self.written.append(b)

    def keys(self, ms):
        time.sleep(0.005)
        return self.keys_.pop(0) if self.keys_ else ""

    def show(self, s):
        self.screen.append(s)

    def wait(self, ms):
        time.sleep(0.01)
        if self.wait_raises:
            raise self.wait_raises
        if self.out or self.keys_:
            return None
        self.after -= 1
        return self.rc if self.after < 0 else None

    def end_console(self):
        self.calls.append("end_console")

    def close_out(self):
        self.calls.append("close_out")

    def close(self):
        self.calls.append("close")


def test_conpty_run_shows_the_screen_forwards_keys_and_captures_the_token(monkeypatch, capsys):
    con = _FakeConpty(out=[URL_LINE.encode(), TOKEN_SCREEN[:60].encode(), TOKEN_SCREEN[60:].encode()],
                      keys=["code#", "state\r"])
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {"CLAUDE_CONFIG_DIR": "x"})
    screen = "".join(con.screen)
    assert rc == 0 and amdx._parse_setup_token(out) == SIGNIN_TOKEN
    assert "sk-" not in screen and "T" * 8 not in screen and "claude.ai/oauth/authorize" in screen
    assert b"".join(con.written) == b"code#state\r"                     # typed or pasted: passed on as they came
    err = capsys.readouterr().err
    assert amdx.DEPLOY_TEXT_SIGNIN_SCREEN not in err                     # the stop-gap only on the pipe path
    assert err.count(amdx.DEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN) == 1 and SIGNIN_TOKEN not in err
    assert con.calls[0] == "modes_set" and con.calls[-1] == "modes_restore"
    assert con.calls.index("end_console") < con.calls.index("close")    # pseudo-console first, then the process
    assert screen.endswith(amdx.DEPLOY_VT_RESET)


def test_conpty_run_returns_the_exit_status_and_no_hidden_line_without_a_token(monkeypatch, capsys):
    con = _FakeConpty(out=[b"Error: something went wrong\r\n"], rc=1)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert rc == 1 and "something went wrong" in out and "something went wrong" in "".join(con.screen)
    assert amdx.DEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN not in capsys.readouterr().err


@pytest.mark.parametrize("exc, want", [(KeyboardInterrupt(), 130), (OSError("pipe"), 1)])
def test_conpty_run_ends_the_child_and_restores_the_console_on_an_interrupt_and_errors(monkeypatch, exc, want):
    """An interrupt (Ctrl-Break, by its handler; Ctrl-C: _DeployCtrlC, #2971) or an error: (130 | 1, "")."""
    con = _FakeConpty(out=[b"Opening browser\r\n"], wait_raises=exc)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (want, "")
    assert "end_console" in con.calls and "close" in con.calls
    assert con.calls.index("end_console") < con.calls.index("close") < con.calls.index("modes_restore")
    assert con.calls[-1] == "modes_restore" and "".join(con.screen).endswith(amdx.DEPLOY_VT_RESET)


def test_conpty_run_restores_the_console_when_setting_its_mode_fails(monkeypatch):
    con = _FakeConpty()

    def bad():
        con.calls.append("modes_set")
        raise OSError("SetConsoleMode")
    con.modes_set = bad
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (1, "")
    assert con.calls[-1] == "modes_restore" and "close" in con.calls


def test_without_a_pseudo_console_the_pipe_path_runs_with_the_stop_gap_line(monkeypatch, capsys):
    import subprocess
    seen = []

    class P:
        def __init__(self, argv, **kw):
            seen.append(capsys.readouterr().err)
            self.stdout = iter(["Open https://claude.ai/x\n", SIGNIN_TOKEN + "\n"])

        def wait(self):
            return 0
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: None)
    monkeypatch.setattr(subprocess, "Popen", P)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert rc == 0 and amdx._parse_setup_token(out) == SIGNIN_TOKEN
    assert seen[0].splitlines() == ["a4sx: " + amdx.DEPLOY_TEXT_SIGNIN_SCREEN]   # right before setup-token, once
    assert amdx.DEPLOY_TEXT_SIGNIN_SCREEN not in capsys.readouterr().err


def test_the_pseudo_console_is_only_tried_on_windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    assert amdx._deploy_conpty_api() is None and amdx._deploy_conpty_open("C:\\claude.exe", {}) is None


def test_conpty_open_falls_back_when_it_cant_be_started(monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_conpty_api", lambda: object())

    def boom(api, claude, env):
        raise OSError("CreatePseudoConsole: 0x80070057")
    monkeypatch.setattr(amdx, "_DeployConpty", boom)
    assert amdx._deploy_conpty_open("C:\\claude.exe", {}) is None


def test_the_conpty_env_block_is_exactly_the_env_sorted_without_case():
    env = {"b": "2", "A": "1", "CLAUDE_CONFIG_DIR": "C:\\c d\\claude", "Path": "C:\\x"}
    assert amdx._deploy_env_block(env) == "A=1\0b=2\0CLAUDE_CONFIG_DIR=C:\\c d\\claude\0Path=C:\\x\0\0"


def test_pr_b_texts():
    assert amdx.DEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN == (
        "(The rest of Claude's sign-in screen was not shown here because it may contain the sign-in.)")
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    assert "# tester-approved (cell01, 2026-12-10), verbatim — a4sx msgs 29a9c808, eabc238f\nDEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN = " in src


# ---- PR-B review (#2893, strict review F1-F10) ----------------------------------------------------------------------
TOKEN_108 = "sk-ant-oat01-" + "aB3_x-Z9k2Qw" * 7 + "Lm4nOp7rStu"   # 13 + 84 + 11 = 108 characters, the real shape


def _conpty_wrapped(width: int, token: str = TOKEN_108, row_moves: bool = False) -> str:
    """How ConPTY sends a token setup-token wrapped at `width`: rows of exactly `width` characters, as CRLF rows or as
    cursor moves to each row (a repaint), with colour codes and an erase to the end of each row."""
    rows = [token[i:i + width] for i in range(0, len(token), width)]
    out = "Your OAuth token (valid for 1 year):\r\n\r\n"
    for n, r in enumerate(rows):
        out += f"\x1b[{7 + n};1H" if row_moves else ""
        out += "\x1b[1m" + r + "\x1b[0m\x1b[K" + ("" if row_moves else "\r\n")
    return out + ("\x1b[9;1H\x1b[10;1H" if row_moves else "\r\n") + "Store this token securely.\r\n"


def _screen(width, chunks):
    """A pseudo-console run's capture of `chunks`, as _deploy_setup_token_conpty returns it."""
    shown, f = _filtered(chunks)
    return shown, amdx._DeploySetupOut(f.text(), width)


def test_the_realistic_token_is_108_characters():
    assert len(TOKEN_108) == 108


@pytest.mark.parametrize("width", [80, 90, 100, 107, 119, 120])   # 80-107 wrap it; at 119 and 120 it fits
@pytest.mark.parametrize("row_moves", [False, True])
def test_f1_a_token_wrapped_at_the_pseudo_consoles_width_is_joined(width, row_moves):
    raw = _conpty_wrapped(width, row_moves=row_moves)
    for j in (0, 37, 50, 61, len(raw)):
        shown, out = _screen(width, [raw[:j], raw[j:]])
        assert "sk-" not in shown and "aB3_" not in shown and "Lm4n" not in shown
        assert amdx._deploy_parse_out(out) == TOKEN_108


def test_f1_a_token_on_one_row_and_one_that_wraps_by_itself():
    for width in (119, 120, 200):
        assert amdx._deploy_parse_out(_screen(width, [_conpty_wrapped(width)])[1]) == TOKEN_108
    # ConPTY may leave a row the terminal wrapped itself unbroken: one run of 108 at width 100
    _, out = _screen(100, ["Your OAuth token:\r\n\r\n" + TOKEN_108 + "\r\n\r\nStore this token securely.\r\n"])
    assert amdx._deploy_parse_out(out) == TOKEN_108


@pytest.mark.parametrize("width", [86, 90, 100, 107, 120])
def test_f1_a_cut_not_at_the_width_is_refused(width):
    """The token's first row ends short of the width (cut there by something else, e.g. a padded box): never joined,
    and on the screen its rest right after it refuses it even when the cut part is long enough."""
    for cut in (width - 1, width - 2, 104):
        if not 13 < cut < len(TOKEN_108):
            continue
        raw = "Your OAuth token:\r\n\r\n" + TOKEN_108[:cut] + "\r\n" + TOKEN_108[cut:] + "\r\n\r\nStore it.\r\n"
        _, out = _screen(width, [raw])
        assert amdx._deploy_parse_out(out) is None, cut
        # indented rest (a box's padding) too
        raw = "Your OAuth token:\r\n\r\n  " + TOKEN_108[:cut] + "\r\n  " + TOKEN_108[cut:] + "\r\n\r\nStore it.\r\n"
        assert amdx._deploy_parse_out(_screen(width, [raw])[1]) is None, cut


@pytest.mark.parametrize("width", [90, 100, 107])
def test_f1_a_next_row_with_a_non_token_character_is_refused(width):
    a, b = TOKEN_108[:width], TOKEN_108[width:]
    for rest in (b[:1] + "!" + b[1:], b + " more", " " + b, b[:1] + "." + b[1:], "Store this token securely."):
        assert amdx._parse_setup_token("Your OAuth token:\n" + a + "\n" + rest + "\n", width) is None
        assert amdx._parse_setup_token("Your OAuth token:\n" + a + "\n" + rest + "\n", width) is None


@pytest.mark.parametrize("width", [100, 104, 107])
def test_f1_a_wrapped_but_truncated_token_is_refused_never_stored(width):
    """A row that ends at exactly the width with nothing after it that continues it: perhaps cut, so refused,
    though at 100 or more its length alone would pass."""
    for after in ("", "\n", "\n\nStore this token securely.\n", "\n  \n", "\nStore it.\n"):
        assert amdx._parse_setup_token(TOKEN_108[:width] + after, width) is None
        assert amdx._parse_setup_token(TOKEN_108[:width] + "   " + after, width) is None
    # two full rows (a longer token), its third row lost: refused too; and whole, as it isn't 108 long (#2893 1a)
    long = "sk-ant-oat01-" + "Q" * 147   # 160
    assert amdx._parse_setup_token(long[:60] + "\n" + long[60:120] + "\n\nStore\n", 60) is None
    assert amdx._parse_setup_token(long[:60] + "\n" + long[60:120] + "\n" + long[120:] + "\n", 60) is None


def test_f1_a_join_past_the_maximum_is_refused():
    long = "sk-ant-oat01-" + "T" * 200
    assert amdx._parse_setup_token(long[:100] + "\n" + long[100:] + "\n", 100) is None
    assert amdx._parse_setup_token(long[:100] + "\n" + long[100:170] + "\n", 100) is None


def test_f1_the_pipe_path_keeps_the_80_column_rule():
    assert amdx._parse_setup_token(TOKEN_108[:80] + "\n" + TOKEN_108[80:] + "\n") == TOKEN_108
    assert amdx._deploy_parse_out(TOKEN_108[:80] + "\n" + TOKEN_108[80:] + "\n") == TOKEN_108
    assert amdx._parse_setup_token(TOKEN_108[:90] + "\n" + TOKEN_108[90:] + "\n") is None   # 90: not its width
    assert amdx._parse_setup_token(TOKEN_108[:80] + "\n\n" + TOKEN_108[80:] + "\n") is None  # an empty row between
    assert amdx._parse_setup_token(TOKEN_108 + "\n\nDone\n") == TOKEN_108   # a row after an empty one stays apart


def test_f1_the_pipe_path_at_107_columns_refuses_a_cut_and_keeps_columns_1000(monkeypatch):
    """#2871's pipe path: COLUMNS=1000 so setup-token doesn't wrap; a token that comes back cut at 107 anyway is
    refused (only a cut at 80 is joined there), never stored."""
    import subprocess
    envs = []

    class P:
        def __init__(self, argv, env=None, **kw):
            envs.append(dict(env))
            self.stdout = iter(["Your OAuth token:\n", TOKEN_108[:107] + "\n", TOKEN_108[107:] + "\n", "\n"])

        def wait(self):
            return 0
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: None)
    monkeypatch.setattr(subprocess, "Popen", P)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {"COLUMNS": "1000", "X": "1"})
    assert envs[0]["COLUMNS"] == "1000" and not isinstance(out, amdx._DeploySetupOut)
    assert rc == 0 and amdx._deploy_parse_out(out) is None
    assert amdx._deploy_parse_out(TOKEN_108[:107] + "\n" + TOKEN_108[107:] + "\n") is None


def test_f1_the_pseudo_console_gets_no_columns(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: seen.append(dict(e)) or _FakeConpty(out=[b"x\r\n"]))
    amdx._deploy_run_setup_token("C:\\claude.exe", {"COLUMNS": "1000", "columns": "9", "CLAUDE_CONFIG_DIR": "c"})
    assert seen == [{"CLAUDE_CONFIG_DIR": "c"}]


@pytest.mark.parametrize("width", [90, 100, 107])
def test_f1_the_conpty_run_passes_its_width_to_the_parse_step(monkeypatch, width):
    con = _FakeConpty(out=[_conpty_wrapped(width).encode()])
    con.cols = width
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert rc == 0 and out.wrap == width and amdx._deploy_parse_out(out) == TOKEN_108
    assert amdx._parse_setup_token(out) != TOKEN_108   # the pipe path's 80-column rule would not join it


def test_f1_deploy_signin_stores_a_token_wrapped_at_the_conpty_width(deployed, monkeypatch):
    cell = json.loads((deployed / "cell.json").read_text())
    monkeypatch.setattr(amdx, "_deploy_run_setup_token", lambda c, e: (0, _screen(100, [_conpty_wrapped(100)])[1]))
    assert amdx._deploy_signin(str(deployed), cell, say=False) is True
    assert amdx._deploy_signin_token(str(deployed)) == TOKEN_108


def test_f1_deploy_signin_never_stores_a_truncated_wrapped_token(deployed, monkeypatch, capsys):
    cell = json.loads((deployed / "cell.json").read_text())
    before = amdx._deploy_signin_token(str(deployed))
    cut = "Your OAuth token:\r\n\r\n" + TOKEN_108[:100] + "\r\n\r\nStore this token securely.\r\n"
    monkeypatch.setattr(amdx, "_deploy_run_setup_token", lambda c, e: (0, _screen(100, [cut])[1]))
    assert amdx._deploy_signin(str(deployed), cell) is False
    assert amdx._deploy_signin_token(str(deployed)) == before != TOKEN_108[:100]
    assert "Signed in" not in capsys.readouterr().err


def test_f2_a_bare_cr_ends_a_row_in_the_capture():
    for raw in ("hdr\r" + TOKEN_108 + "\rStore it.\r", "\x1b[H" + TOKEN_108 + "\x1b[K\rStore this token\r\n",
                "Your token:\r\n" + TOKEN_108 + "\r\r\n\r\nStore it.\r\n"):
        shown, out = _screen(120, [raw])
        assert "Store" not in shown and amdx._deploy_parse_out(out) == TOKEN_108
    _, out = _screen(120, ["hdr\r" + TOKEN_108 + "\rStore\r"])   # run on before (TOKEN_108 + "Store"): now refused
    assert amdx._deploy_parse_out(out) is None
    _, out = _screen(100, [TOKEN_108[:100] + "\r" + TOKEN_108[100:] + "\r\n\r\n"])   # a wrap by CR alone: one row break
    assert amdx._deploy_parse_out(out) == TOKEN_108
    _, out = _screen(100, [TOKEN_108[:100] + "\r", "\n" + TOKEN_108[100:] + "\r\n"])  # CR LF cut by a read
    assert amdx._deploy_parse_out(out) == TOKEN_108


def test_f3_the_output_reader_runs_before_the_modes_are_set(monkeypatch):
    import threading
    con = _FakeConpty(out=[b"hello\r\n"])
    real = threading.Thread.start

    def start(self):
        con.calls.append("start:" + self.name)
        return real(self)
    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert con.calls.index("start:setup-token-out") < con.calls.index("modes_set") < con.calls.index("end_console")
    assert "close_out" not in con.calls


def test_f3_a_mode_failure_closes_the_pseudo_console_only_with_its_reader_running(monkeypatch):
    import threading
    con = _FakeConpty()
    real = threading.Thread.start

    def start(self):
        con.calls.append("start:" + self.name)
        return real(self)

    def bad():
        con.calls.append("modes_set")
        raise OSError("SetConsoleMode")
    con.modes_set = bad
    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (1, "")
    assert con.calls.index("start:setup-token-out") < con.calls.index("end_console")
    assert "start:setup-token-in" not in con.calls and con.calls[-1] == "modes_restore"


def test_f3_without_a_reader_the_read_end_is_closed_before_the_pseudo_console(monkeypatch):
    import threading
    con = _FakeConpty()
    real = threading.Thread.start

    def start(self):
        if self.name == "setup-token-out":
            raise RuntimeError("can't start new thread")
        return real(self)
    monkeypatch.setattr(threading.Thread, "start", start)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (1, "")
    assert con.calls.index("close_out") < con.calls.index("end_console") < con.calls.index("close")
    assert "modes_set" not in con.calls and con.calls[-1] == "modes_restore"


class _FakeK32:
    """kernel32 for _DeployConpty's own methods, recording its calls."""

    def __init__(self, **ret):
        self.calls, self.ret = [], ret

    def __getattr__(self, name):
        def call(*a):
            self.calls.append((name,) + a)
            r = self.ret.get(name, 1)
            return r(*a) if callable(r) else r
        return call


def _bare_conpty(k32):
    import ctypes
    con = amdx._DeployConpty.__new__(amdx._DeployConpty)
    con.api = types.SimpleNamespace(ctypes=ctypes, w=types.SimpleNamespace(DWORD=ctypes.c_ulong), k32=k32)
    con.hpc, con.proc, con.thread, con.inp, con.out = "HPC", None, None, "IN", "OUT"
    con.h_in, con.h_out, con.modes, con._high = "STDIN", "STDERR", [], ""
    con.show_fails = 0
    return con


def test_f3_closing_a_pseudo_console_that_never_ran_closes_its_read_end_first():
    k = _FakeK32()
    con = _bare_conpty(k)
    con.close()
    names = [c[:2] for c in k.calls]
    assert names.index(("CloseHandle", "OUT")) < names.index(("ClosePseudoConsole", "HPC"))
    assert ("CloseHandle", "IN") in names and con.out is None and con.hpc is None
    con.close()   # again: nothing more
    assert len(k.calls) == len(names)


def _row_split_url(width, indent=""):
    url = ("https://claude.ai/oauth/authorize?code=true&client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_type="
           "code&redirect_uri=https%3A%2F%2Fconsole.anthropic.com%2Foauth%2Fcode%2Fcallback&scope=org%3Acreate_api_key"
           "+user%3Aprofile+user%3Ainference&code_challenge=" + ("Ab-_9xYzKq3" * 4)[:43]
           + "&code_challenge_method=S256&state=" + ("Qw_-7RtZp2m" * 4)[:43])   # 43: base64url of 32 bytes
    rows = [url[i:i + width - len(indent)] for i in range(0, len(url), width - len(indent))]
    return rows, "Browser didn't open? Use the url below to sign in:\r\n\r\n" + "".join(
        indent + r + "\r\n" for r in rows) + "\r\nPaste code here if prompted > "


def test_f4_a_wrapped_sign_in_url_is_shown_whole():
    """The code_challenge and state values of a wrapped address can sit alone on a row: the q8b rule never takes
    them for a token (the old 20+ rule did)."""
    alone = 0
    for width in range(30, 130, 3):
        for indent in ("", "  "):
            rows, raw = _row_split_url(width, indent)
            alone += sum(bool(re.fullmatch(r"[A-Za-z0-9_-]{20,}", r)) for r in rows)
            for j in (0, len(raw) // 3, len(raw) // 2):
                shown, f = _filtered([raw[:j], raw[j:]], cols=width)
                assert shown == raw and not f.hidden, (width, indent, j)
    assert alone >= 5   # the case is really there
    assert amdx._deploy_token_hint("Ab-_9xYzKq3" * 3 + "\n")   # which the pipe path's rule hides


def test_f4_a_wrapped_pasted_code_is_shown():
    row1 = "\x1b[2J\x1b[HPaste code here if prompted > " + "x" * 40 + "#" + "y" * 9
    for raw in (row1 + "\r\n" + "y" * 34 + "\r\n", row1 + "\x1b[12;1H" + "y" * 34 + "\x1b[13;1HInvalid code\r\n"):
        shown, f = _filtered([raw], cols=80)
        assert shown == raw and not f.hidden


#: Claude Code's own line right before it shows the token (#2966's switch; #2968 on Windows too)
_DONE_LINE = "\x1b[32m✓\x1b[0m Long-lived authentication token created successfully!\r\n\r\n"


@pytest.mark.parametrize("raw", [
    "Your OAuth token (valid for 1 year):\r\n\r\n\x1b[7;14H" + TOKEN_108[13:] + "\x1b[7;1H" + TOKEN_108[:13]
    + "\r\n\r\nStore this token securely.\r\n",                                          # the body painted first
    "Your OAuth token (valid for 1 year):\r\n\r\n" + TOKEN_108[13:] + "\r\n\r\nStore this token securely.\r\n",
    "Your OAuth token:\r\n\r\n   " + TOKEN_108[13:60] + "   \r\n",                       # indented, blanks after
    "Your OAuth token:\r\n\r\n" + TOKEN_108[13:60],                                    # the last row of the output
])
def test_f4_token_characters_alone_on_a_row_after_claudes_line_are_never_shown(raw):
    """#2968: a row of token characters alone is no longer hidden by its shape (a wrapped address row is one); after
    Claude Code's own line nothing is shown, a body without its prefix included."""
    body = TOKEN_108[13:33]
    raw = _DONE_LINE + raw
    for j in range(len(raw) + 1):
        clock = _Clock()
        f = amdx._DeployShapeFilter(clock)
        shown = f.feed(raw[:j])
        clock.t += 10
        shown += f.idle() + f.feed(raw[j:]) + f.finish()
        plain = amdx._deploy_strip_ansi(shown)
        assert f.hidden and plain.startswith("✓ Long-lived authentication token created"), j
        assert "Your OAuth" not in plain and "Store" not in plain, j
        assert not any(body[k:k + 8] in plain for k in range(0, 12)), j


def test_f4_a_short_or_mixed_row_stays_shown():
    for raw in ("Done\r\n", "Opening_browser_now-ok\r\nmore text here\r\n" [:0] + "Login successful.\r\n",
                "x" * 19 + "\r\n", "https://claude.ai/" + "a" * 40 + "\r\n", "Token-like words: " + "Z" * 30 + "\r\n"):
        shown, f = _filtered([raw])
        assert shown == raw and not f.hidden


@pytest.mark.parametrize("sep", ["\x1b[1C", "\x1b[3C", "\x1b[4G", "\x08", "x\x08", "\x1b[60C", " " * 60,
                                 "\r\n" + " " * 60, "\x1b[8;1H\x1b[60C"])
@pytest.mark.parametrize("pos", [1, 2, 3, 4, 5])
def test_f5_the_prefix_is_matched_across_moves_right_columns_and_backspaces(sep, pos):
    raw = "Your OAuth token: " + TOKEN_108[:pos] + sep + TOKEN_108[pos:] + "\r\nStore this token securely.\r\n"
    for j in range(len(raw) + 1):
        clock = _Clock()
        f = amdx._DeployShapeFilter(clock)
        shown = f.feed(raw[:j])
        clock.t += 10
        shown += f.idle() + f.feed(raw[j:]) + f.finish()
        plain = amdx._deploy_strip_ansi(shown)
        assert f.hidden and "aB3_" not in plain and "oat01" not in plain and "Store" not in plain, j
        assert plain.startswith("Your OAuth token:"), j


def test_f5_words_with_blanks_stay_shown():
    for raw in ("Ask a question\r\n", "Disk is fine, an tests pass\r\n> ", "s k i p\r\n"):   # "> ": settles the s
        shown, f = _filtered([raw])
        assert shown == raw and not f.hidden


def test_f6_titles_and_the_clipboard_never_reach_the_console():
    import base64
    b64 = base64.b64encode(TOKEN_108.encode()).decode()
    for osc in ("\x1b]52;c;" + b64 + "\x07", "\x1b]52;c;" + b64 + "\x1b\\", "\x1b]0;" + TOKEN_108 + "\x07",
                "\x1b]2;" + TOKEN_108 + "\x1b\\", "\x1b]0;C:\\claude.exe\x07", "\x1b]1;icon\x07",
                "\x1b]8;;https://x/?t=" + TOKEN_108 + "\x07link\x1b]8;;\x07"):
        raw = "before " + osc + "after\r\n"
        for j in range(len(raw) + 1):
            shown, f = _filtered([raw[:j], raw[j:]])
            assert shown.replace("\x1b]8;;\x07", "").count("\x1b]") == 0, (osc[:6], j)   # only a link's end
            assert "sk-" not in shown and b64[:16] not in shown, (osc[:6], j)
            assert amdx._deploy_strip_ansi(shown).replace("link", "") == "before after\r\n"
    shown, _ = _filtered(["\x1b]8;;https://claude.ai/x\x07Open\x1b]8;;\x07\r\n"])   # a hyperlink still passes
    assert shown == "\x1b]8;;https://claude.ai/x\x07Open\x1b]8;;\x07\r\n"


def test_f7_the_filter_shows_nothing_after_its_end():
    f = amdx._DeployShapeFilter(_Clock())
    f.feed("abc\r\n")
    f.finish()
    assert f.feed("late output " * 3) == "" and f.idle() == "" and "late output" in f.text()


def test_f7_output_after_the_join_timeout_never_reaches_the_console(monkeypatch):
    import threading
    late = threading.Event()

    class Late(_FakeConpty):
        def read(self):
            if self.out:
                return self.out.pop(0)
            while "end_console" not in self.calls:
                time.sleep(0.01)
            if not late.is_set():
                late.wait(5)
                self.out = [b"late output\r\n"]
                return self.out.pop(0)
            return b""
    con = Late(out=[b"early\r\n"])
    monkeypatch.setattr(amdx, "_DEPLOY_CONPTY_JOIN", (0.05, 0.05, 0.05))
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    rc, _ = amdx._deploy_run_setup_token("C:\\claude.exe", {})
    n = len(con.screen)
    late.set()
    for t in threading.enumerate():
        if t.name == "setup-token-out":
            t.join(2)
    # the reader still ran after the joins: nothing is parsed (#2893 2), and nothing late is shown
    assert rc == 1 and len(con.screen) == n and "late output" not in "".join(con.screen)
    assert "".join(con.screen).endswith(amdx.DEPLOY_VT_RESET)


def test_f8_one_ctrl_c_ends_setup_token_and_never_reaches_it_as_a_key(monkeypatch, capsys):
    """#2971 (one Ctrl-C at the paste prompt did not end it): the console's keys takes
    the person's Ctrl-C (_DeployCtrlC) and a4sx ends setup-token; the run is (130, "") whatever its status."""

    class Con(_FakeConpty, amdx._DeployCtrlC):
        def keys(self, ms):
            return self._take_ctrl_c(super().keys(ms))

        def _interrupt(self):
            self.interrupted = True
            self.calls.append("interrupt")
    con = Con(out=[b"Paste code here if prompted > "], keys=["ab\x03", "\x03c"], rc=1)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert (rc, out) == (130, "") and b"".join(con.written) == b"abc" and con.calls.count("interrupt") == 2
    assert con.calls[-1] == "modes_restore"


def test_f8_ctrl_break_ends_the_run_with_the_console_put_back(monkeypatch):
    import signal
    sig = signal.SIGUSR1   # stands in for Windows's SIGBREAK
    monkeypatch.setattr(signal, "SIGBREAK", sig, raising=False)
    before = signal.getsignal(sig)
    con = _FakeConpty(out=[b"Opening browser\r\n"])
    waits = []

    def wait(ms):
        waits.append(ms)
        if len(waits) == 3:
            os.kill(os.getpid(), sig)
        time.sleep(0.01)
        return None if len(waits) < 200 else 0
    con.wait = wait
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (130, "")
    assert len(waits) < 200 and con.calls.index("end_console") < con.calls.index("close")
    assert con.calls[-1] == "modes_restore" and "".join(con.screen).endswith(amdx.DEPLOY_VT_RESET)
    assert signal.getsignal(sig) == before   # put back after the run


def test_f8_no_sigbreak_handler_outside_windows(monkeypatch):
    import signal
    monkeypatch.delattr(signal, "SIGBREAK", raising=False)
    con = _FakeConpty(out=[b"x\r\n"])
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {})[0] == 0


def test_f9_an_argument_error_falls_back_to_the_pipe_path(monkeypatch):
    import ctypes
    monkeypatch.setattr(amdx, "_deploy_conpty_api", lambda: object())

    def boom(api, claude, env):
        raise ctypes.ArgumentError("argument 1: wrong type")
    monkeypatch.setattr(amdx, "_DeployConpty", boom)
    assert amdx._deploy_conpty_open("C:\\claude.exe", {}) is None


def test_f9_wait_failed_is_an_error_not_a_timeout():
    con = _bare_conpty(_FakeK32(WaitForSingleObject=0xFFFFFFFF))
    con.proc = "PROC"
    with pytest.raises(OSError):
        con.keys(100)
    with pytest.raises(OSError):
        con.wait(50)
    con = _bare_conpty(_FakeK32(WaitForSingleObject=0x102))   # WAIT_TIMEOUT
    con.proc = "PROC"
    assert con.keys(100) == "" and con.wait(50) is None


def test_f9_the_keys_thread_ends_on_an_error_instead_of_spinning(monkeypatch):
    con = _FakeConpty(out=[b"x\r\n"])
    tries = []

    def keys(ms):
        tries.append(ms)
        raise OSError("WaitForSingleObject (console input) failed")
    con.keys = keys
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {})[0] == 0 and len(tries) == 1


def test_f10_writeconsolew_is_checked_and_partial_writes_go_on():
    written = []

    def part(h, s, n, ref, r):   # writes 3 UTF-16 units at most
        assert len(s.encode("utf-16-le", "surrogatepass")) == 2 * n
        written.append(s.encode("utf-16-le", "surrogatepass")[:2 * min(n, 3)])
        ref._obj.value = min(n, 3)
        return 1
    con = _bare_conpty(_FakeK32(WriteConsoleW=part))
    con.show("héllo ✓ wörld 😀!")
    assert b"".join(written).decode("utf-16-le") == "héllo ✓ wörld 😀!" and len(written) > 5
    with pytest.raises(OSError):
        _bare_conpty(_FakeK32(WriteConsoleW=0)).show("x")


def test_f10_a_console_that_cant_be_written_to_still_has_its_output_read(monkeypatch):
    con = _FakeConpty(out=[b"a\r\n", TOKEN_SCREEN.encode(), b"b\r\n"])

    def show(s):
        con.screen.append(s)
        raise OSError("WriteConsoleW failed")
    con.show = show
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert rc == 0 and amdx._deploy_parse_out(out) == SIGNIN_TOKEN and len(con.screen) == 1
    assert con.calls[-1] == "modes_restore"


# ---- PR-B strict re-review (#2893): an exact token shape, and the reviewer's scripts as tests ---------
# (/tmp/zzz_rev2893b: f1grid, f1more, f1gap, trunc, f4, misc, bigint, f5time; synthetic tokens only)
_AL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
_STORE = "Store this token securely. You won't be able to see it again."


def _mk_token(n, seed=7):
    import random
    rnd = random.Random(seed * 1000 + n)
    return "sk-ant-oat01-" + "".join(rnd.choice(_AL) for _ in range(n - 13))


def _conpty_capture(raw, wrap, chunks=None):
    """What a pseudo-console run would store for `raw` at width `wrap` (filter, then the ConPTY parse step)."""
    f = amdx._DeployShapeFilter(_Clock(), cols=wrap)
    shown = "".join(f.feed(c) for c in (chunks or [raw])) + f.finish()
    return amdx._deploy_parse_out(amdx._DeploySetupOut(f.text(), wrap)), shown


def test_rr1_the_token_length_is_one_named_constant_and_exact():
    assert amdx.DEPLOY_SETUP_TOKEN_EXACT == 108 == len(TOKEN_108) == len(SIGNIN_TOKEN)
    assert not hasattr(amdx, "DEPLOY_SETUP_TOKEN_LEN")
    for n in list(range(14, 108)) + list(range(109, 200)):
        tok = _mk_token(n)
        assert amdx._parse_setup_token(tok + "\n\n" + _STORE + "\n") is None, n
        assert amdx._parse_setup_token_why(tok + "\n") == (None, "token_length_unexpected", n)
        assert amdx._deploy_parse_out(amdx._DeploySetupOut(tok + "\r\n", 120)) is None, n
    assert amdx._parse_setup_token_why(TOKEN_108 + "\n") == (TOKEN_108, None, None)
    assert amdx._parse_setup_token_why("no token\n") == (None, "token_not_found", None)


def test_rr1_a_gap_after_the_token_on_its_row_is_refused():
    for gap in (" ", "   ", "\t"):
        assert amdx._parse_setup_token_why(TOKEN_108 + gap + "x\n")[:2] == (None, "token_gap_on_row")
    assert amdx._parse_setup_token(TOKEN_108 + "  <- copy\n") == TOKEN_108   # a sign, not a token character
    assert amdx._parse_setup_token(TOKEN_108 + "  copy\n") is None
    assert amdx._parse_setup_token(TOKEN_108 + "   \n\nStore it\n") == TOKEN_108   # blanks alone after it: fine
    assert amdx._parse_setup_token(TOKEN_108 + ".\n") == TOKEN_108                 # no token character after them


def test_rr1_two_different_tokens_are_refused():
    other = _mk_token(108, seed=3)
    assert amdx._parse_setup_token_why(TOKEN_108 + "\n\n" + other + "\n")[:2] == (None, "token_ambiguous")
    assert amdx._parse_setup_token(TOKEN_108 + "\n\n" + TOKEN_108 + "\n") == TOKEN_108   # a repaint: the same one


@pytest.mark.parametrize("width", [110, 120, 160, 200])
def test_rr1_a_cursor_move_over_a_cell_inside_the_token_row_is_never_a_wrong_store(width):
    """f1gap: CUF, CHA or CUP over one unchanged cell of the token's row (columns 1-107): refused, never stored cut,
    and the body never shown."""
    tok = _mk_token(108, seed=5)
    after = "\r\n\r\n" + _STORE + "\r\n"
    for col in range(1, 108):
        for mv in ("\x1b[1C", f"\x1b[{col + 2}G", f"\x1b[5;{col + 2}H"):
            got, shown = _conpty_capture("\x1b[5;1H" + tok[:col] + mv + tok[col + 1:] + after, width)
            assert got is None, (col, mv)
            assert tok[20:40] not in shown and tok[60:80] not in shown, (col, mv)


def test_rr1_f1more_partial_repaints_narrow_layouts_soft_wraps_and_one_word_rows():
    tok = _mk_token(108, seed=3)
    cases = []
    for k in (60, 105):   # a partial repaint of the token's row: refused (the cut repaint isn't 108 long)
        cases.append(("\x1b[5;1H" + tok + "\x1b[7;1H" + _STORE + "\x1b[5;1H" + tok[:k] + "\x1b[7;1H" + _STORE, 120,
                      None))
    cases.append(("\x1b[5;1H" + tok + "\x1b[7;1H" + _STORE + "\x1b[5;1H" + tok + "\x1b[7;1H" + _STORE, 120, tok))
    for bw in (90, 110):   # a box narrower than the console (a border, or padding): refused
        inner = bw - 4
        r1, r2 = tok[:inner], tok[inner:]
        box = "│ " + r1 + " │\r\n│ " + r2 + " " * (inner - len(r2)) + " │\r\n\r\n" + _STORE + "\r\n"
        cases.append((box, 120, None))
        cases.append(("  " + r1 + "  \r\n  " + r2 + "\r\n\r\n" + _STORE + "\r\n", 120, None))
    cases.append((tok[:100] + "\r\n" + tok[100:] + "  (copied)\r\n", 120, None))   # wrapped at 100 in 120
    cases.append((tok[:100] + "\r\n" + tok[100:] + "\r\n\r\n" + _STORE, 120, None))
    for w in (108, 110):   # a soft wrap: the token at exactly the width, the next row right after it (no break)
        cases.append((" " * (w - 108) + tok + "Store this token securely.\r\n", w, None))
    for w in (108, 120):   # a blank row skipped by one CUP, a one-word row after it
        cases.append(("\x1b[5;1H" + tok + "\x1b[7;1HDone\r\n", w, None))
    # the token's last row at exactly the width, then a one-word row: refused, never tok + "Done"
    for w in (54, 60, 100):
        rows = [tok[i:i + w] for i in range(0, 108, w)]
        cases.append(("\r\n".join(rows) + "\r\nDone\r\n", w, None))
        cases.append(("".join(f"\x1b[{5 + i};1H" + r for i, r in enumerate(rows)) + f"\x1b[{7 + len(rows)};1HDone",
                      w, None))
    for raw, w, want in cases:
        for chunks in (None, [raw[:len(raw) // 3], raw[len(raw) // 3:]]):
            got, shown = _conpty_capture(raw, w, chunks)
            assert got == want, (raw[:30], w)
            assert tok[20:40] not in shown and tok[70:90] not in shown


@pytest.mark.parametrize("width", [54, 108])
def test_rr1_a_token_that_fills_its_last_row_exactly_is_stored(width):
    """At its exact length a token whose last row ends at the width is whole (a cut one is shorter): stored when
    an empty row or other text comes after it, refused when token characters alone do."""
    rows = [TOKEN_108[i:i + width] for i in range(0, 108, width)]
    raw = "Your OAuth token:\r\n\r\n" + "\r\n".join(rows) + "\r\n\r\n" + _STORE + "\r\n"
    assert _conpty_capture(raw, width)[0] == TOKEN_108
    assert _conpty_capture("\r\n".join(rows) + "\r\nStore this token securely.\r\n", width)[0] == TOKEN_108
    assert _conpty_capture("\r\n".join(rows) + "\r\nabcdef\r\n", width)[0] is None


def test_rr1_f1grid_never_stores_a_wrong_token():
    """The reviewer's f1grid (CRLF rows, CUP rows at column 1 and at the indent, soft wraps, padded rows, bare CRs,
    random read splits; tokens of 100-160; nine endings), every 7th width: 0 wrong stores, and the real length
    stored in the plain cases."""
    import random
    rnd = random.Random(7)
    hdr = ("\x1b[2J\x1b[H\x1b[32m✓\x1b[0m Long-lived authentication token created successfully!\r\n\r\n"
           "Your OAuth token (valid for 1 year):\r\n\r\n")
    afters = {"blank+store": "\r\n\r\n" + _STORE + "\r\n", "cup-skip-store": "\x1b[{r2};1H" + _STORE + "\r\n",
              "eof": "", "crlf-eof": "\r\n", "el+blank+store": "\x1b[K\r\n\r\nStore this token securely.\r\n",
              "pad+blank+store": "<PAD>\r\n\r\nStore this token securely.\r\n",
              "cr-only": "\r\rStore this token securely.\r", "word": "\r\n\r\nDone\r\n",
              "word-adjacent-cup": "\x1b[{r2};1HDone\r\n"}
    wrong, ok108 = [], 0
    for w in range(60, 201, 7):
        for n in (100, 101, 108, 109, 120, 133, 140, 159, 160):
            tok = _mk_token(n, seed=w)
            for indent in (0, 2):
                for cont in {0, indent}:
                    rows, s, first = [], tok, True
                    while s:
                        k = w - (indent if first else cont)
                        rows.append(" " * (indent if first else cont) + s[:k])
                        s, first = s[k:], False
                    for name, after in afters.items():
                        a = after.replace("{r2}", str(5 + len(rows) + 1)).replace("<PAD>", " " * (w - len(rows[-1])))
                        raws = [("crlf", hdr + "\r\n".join(rows) + a, None),
                                ("cup1", hdr + "".join(f"\x1b[{5 + i};1H" + r for i, r in enumerate(rows)) + a, None),
                                ("cupcol", hdr + "".join(f"\x1b[{5 + i};{len(r) - len(r.lstrip(' ')) + 1}H"
                                                         + r.lstrip(" ") for i, r in enumerate(rows)) + a, None),
                                ("padall", hdr + "\r\n".join(r + " " * (w - len(r)) for r in rows) + a, None),
                                ("cr", hdr.replace("\r\n", "\r") + "\r".join(rows) + a.replace("\r\n", "\r"), None)]
                        if cont == 0:
                            raws.append(("soft", hdr + "".join(rows) + a, None))
                        raw = hdr + "\r\n".join(rows) + a
                        cuts = sorted(rnd.sample(range(1, len(raw)), 4))
                        raws.append(("split", raw, [raw[i:j] for i, j in zip([0] + cuts, cuts + [len(raw)])]))
                        for kind, r, chunks in raws:
                            got = _conpty_capture(r, w, chunks)[0]
                            if got is not None and got != tok:
                                wrong.append((kind, w, n, indent, cont, name, len(got)))
                            ok108 += got == tok
    assert wrong == []
    assert ok108 > 1000


def test_rr1_the_pipe_path_still_stores_the_known_output():
    """f1more's pipe-path endings, #2871's `tok + "\\nDone\\n"` included (rule 4 dropped on the pipe path)."""
    tok = _mk_token(108, seed=9)
    for after in ("\n\n" + _STORE + "\n", "\n" + _STORE + "\n", "\n", "", "\nDone\n", "\n\nDone\n", "\n\x1b[2K\n",
                  "\r\n\r\n" + _STORE + "\r\n", "\rStore\r"):
        assert amdx._parse_setup_token("Your OAuth token (valid for 1 year):\n\n" + tok + after) == tok, after
    # a bare CR is a row break on the pipe path too (#2893 7): never tok + "Store"
    assert amdx._parse_setup_token(tok[:-5] + "\rStore\n") is None


@pytest.mark.parametrize("n", [107, 109, 140])
def test_rr1_a_refused_length_is_logged_by_code_and_length_never_by_text(deployed, win, monkeypatch, capsys, n):
    tok = _mk_token(n, seed=11)
    before = amdx._deploy_signin_token(str(deployed))
    win.setup = (0, "Your OAuth token (valid for 1 year):\n\n" + tok + "\n\nStore it.\n")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_signin(_ns(name="reviewer"))
    assert str(ei.value) == amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE.format(
        reason="token_length_unexpected", length=n)
    log = (deployed / amdx.DEPLOY_LOG_FILE).read_text(encoding="utf-8-sig")
    assert f"sign-in not saved: token_length_unexpected (length {n})" in log
    assert tok[13:33] not in log and "sk-ant" not in log
    err = capsys.readouterr().err
    assert tok[13:33] not in err and "sk-ant" not in err
    assert amdx._deploy_signin_token(str(deployed)) == before


def test_rr1_other_refusals_keep_their_text_and_log_their_code(deployed, win):
    win.setup = (0, TOKEN_108 + "  x\n")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_signin(_ns(name="reviewer"))
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_SIGNIN_FAILED
    log = (deployed / amdx.DEPLOY_LOG_FILE).read_text(encoding="utf-8-sig")
    assert "sign-in not saved: token_gap_on_row" in log and "length" not in log.split("token_gap_on_row")[1][:12]
    win.setup = (0, "no token here\n")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_signin(_ns(name="reviewer"))
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_SIGNIN_FAILED


def test_rr1_the_neutral_text_names_no_fault_of_the_person():
    for t in (amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE, amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE_C):
        assert "couldn't read the sign-in that Claude showed" in t and "did not finish" not in t
        assert "nothing was saved" in t
    assert "the code was not used" in amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE_C
    assert "ask «Dana» for a new link." in amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE_C.format(definer="Dana", reason="r",
                                                                                     length=1)


def test_rr2_a_reader_still_running_after_the_joins_gives_nothing(monkeypatch):
    """trunc.py: the token comes in two reads, the second after every join timed out: (1, "") is returned, never
    the cut capture."""
    import threading
    tok = _mk_token(108, seed=1)
    monkeypatch.setattr(amdx, "_DEPLOY_CONPTY_JOIN", (0.05, 0.05, 0.05))
    release = threading.Event()

    class Slow(_FakeConpty):
        n = 0

        def read(self):
            self.n += 1
            if self.n == 1:
                return ("Your OAuth token (valid for 1 year):\r\n\r\n" + tok[:104]).encode()
            release.wait(5)
            if self.n == 2:
                return (tok[104:] + "\r\n\r\nStore this token securely.\r\n").encode()
            return b""

        def wait(self, ms):
            time.sleep(0.02)
            return 0
    con = Slow()
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    try:
        assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (1, "")
    finally:
        release.set()
    assert tok[20:40] not in "".join(con.screen)


@pytest.mark.parametrize("gap", ["\x1b[1C", "\x1b[{col}G", "\x1b[5;{col}H", " "])
def test_rr3_a_prefix_letter_skipped_by_a_cursor_move_still_stops_the_output(gap):
    """`  s\\x1b[1C-ant-oat01-<body>`: the screen still shows `sk-ant…` (the `k` cell left as it was); any 6 letters
    in a row of the prefix stop the output, whichever letter is skipped, at every split, with idle between."""
    body = TOKEN_108[13:]
    for k in range(13):
        raw = ("Your OAuth token:\r\n\x1b[5;1H  " + TOKEN_108[:k] + gap.format(col=3 + k + 1) + TOKEN_108[k + 1:]
               + "\r\n\r\n" + _STORE + "\r\n")
        for j in range(0, len(raw) + 1, 3):
            clock = _Clock()
            f = amdx._DeployShapeFilter(clock, cols=120)
            shown = f.feed(raw[:j])
            clock.t += 10
            shown += f.idle() + f.feed(raw[j:]) + f.finish()
            plain = amdx._deploy_strip_ansi(shown)
            assert f.hidden and not any(body[i:i + 8] in plain for i in range(0, 88, 4)), (k, j)
            assert "Store" not in plain and plain.startswith("Your OAuth token:"), (k, j)


def test_rr3_the_windows_never_hide_ordinary_text():
    for raw in ("Ask a question\r\n", "Disk is fine, an tests pass\r\n> ", "an oat-01 sample\r\n",
                "Opening browser...\r\nPaste code here if prompted > "):
        shown, f = _filtered([raw])
        assert shown == raw and not f.hidden
    assert amdx._deploy_token_hint("Token: s-ant-oat01-" + "x" * 30 + "\n")   # the pipe path too


def _f4_url_rows(width=120):
    import random
    rnd = random.Random(2)
    url = ("https://claude.ai/oauth/authorize?code=true&client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_"
           "type=code&redirect_uri=https%3A%2F%2Fconsole.anthropic.com%2Foauth%2Fcode%2Fcallback&scope=user%3A"
           "inference&code_challenge=" + "".join(rnd.choice(_AL) for _ in range(43)) + "&code_challenge_method=S256"
           "&state=" + "".join(rnd.choice(_AL) for _ in range(43)))
    return [url[i:i + width] for i in range(0, len(url), width)]


def test_rr4_a_body_first_after_an_address_or_long_word_row_is_hidden():
    """f4.py's shapes, each after Claude Code's own line (#2968: a body is hidden by that line or by its prefix,
    never by its shape, so the address rows before it are always shown)."""
    body = TOKEN_108[13:]
    rows = _f4_url_rows()
    cases = [_DONE_LINE + c for c in [
        "Browse to:\r\n" + "\r\n".join(rows) + "\x1b[9;14H" + body + "\x1b[9;1Hsk-ant-oat01-\r\n",
        "\r\n".join(rows[:-1]) + "\r\n" + " " * 13 + body + "\x1b[2;1Hsk-ant-oat01-\r\n",
        "\r\n".join(rows) + "\x1b[20;14H" + body + "\x1b[20;1Hsk-ant-oat01-\r\n\r\nStore this token securely.\r\n",
        "x" * 95 + " " + "A" * 24 + "\r\n" + body + "\x1b[2;1Hsk-ant-oat01-\r\n",
        "\r\n".join(rows) + "\r\n" + body + "\r\n\r\nStore\r\n",
        # a long word (token characters alone) that ends exactly at the width, then the body
        "x" * 95 + " " + "A" * 24 + "\r\n" + "   " + body + "\r\n",
        "x" * 96 + "A" * 24 + "\r\n" + body + "\r\n",
        # an address that ends exactly at the width, then the body indented (not at its first column or its indent)
        "\r\n".join(_f4_url_rows()[:-1]) + "\r\n" + "     " + body + "\r\n",
    ]]   # #2968: after Claude Code's own line, as Claude Code prints the token
    for raw in cases:
        for mode in ("one", "split7", "idle7"):
            chunks = [raw] if mode == "one" else [raw[i:i + 7] for i in range(0, len(raw), 7)]
            clock = _Clock()
            f = amdx._DeployShapeFilter(clock, cols=120)
            out = ""
            for c in chunks:
                out += f.feed(c)
                if mode == "idle7":
                    clock.t += 1
                    out += f.idle()
            out += f.finish()
            assert not any(body[i:i + 12] in out for i in range(0, 80, 6)), (raw[:20], mode)


def test_rr4_a_url_wrapped_at_the_width_stays_shown_and_without_the_width_it_is_hidden():
    """#2968: the address is shown whole whatever width its rows were cut at (a row of token characters alone
    included), the width given or not."""
    rows = _f4_url_rows(100)
    raw = "Browser didn't open? Use the url below to sign in:\r\n\r\n" + "\r\n".join(rows) + "\r\n\r\nPaste > "
    for cols in (100, 120, None):
        shown, f = _filtered([raw], cols=cols)
        assert shown == raw and not f.hidden, cols


def test_rr4_the_conpty_run_gives_the_filter_its_width(monkeypatch):
    seen = []
    real = amdx._DeployShapeFilter

    def spy(*a, **kw):
        seen.append(kw.get("cols"))
        return real(*a, **kw)
    monkeypatch.setattr(amdx, "_DeployShapeFilter", spy)
    con = _FakeConpty(out=[b"x\r\n"])
    con.cols = 97
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert seen == [97]


def test_rr5_an_osc8_with_a_token_start_is_dropped_and_one_with_a_long_value_kept():
    """#2968: a hyperlink is dropped only when it holds the token's start (any 6 letters in a row of its prefix); a
    long value in it, a body's length or not, is kept intact, as the sign-in address's link is."""
    body = TOKEN_108[13:]
    for osc in ("\x1b]8;;https://x/?t=" + TOKEN_108 + "\x07l\x1b]8;;\x07", "\x1b]8;;https://x/?t=" + TOKEN_108[3:50]
                + "\x1b\\l\x1b]8;;\x1b\\", "\x1b]8;id=" + TOKEN_108[:20] + ";https://x/\x07l\x1b]8;;\x07"):
        raw = "pre " + osc + " post\r\n"
        for j in range(len(raw) + 1):
            shown, _ = _filtered([raw[:j], raw[j:]])
            assert body[:20] not in shown and "\x1b]8;;https" not in shown and "\x1b]8;id" not in shown, (osc[:10], j)
            assert shown.startswith("pre ") and shown.endswith(" post\r\n"), (osc[:10], j)
    for n in (43, 44, 95):
        link = "\x1b]8;;https://x/?t=" + body[:n] + "\x07l\x1b]8;;\x07\r\n"
        for j in range(len(link) + 1):
            assert "".join(_filtered([link[:j], link[j:]])[0]) == link, (n, j)


def test_rr6_cr_cr_keeps_a_blank_row():
    _, f = _filtered(["a\r\rb\r\r\nc\r\n\r\nd\re"])
    assert f.text() == "a\n\nb\nc\n\nd\ne"   # CR CR LF is one row break, CR CR two
    tok = _mk_token(108)
    # a blank row painted with CRs before a one-word row: never joined (misc.py's F2 case)
    assert _conpty_capture("Your OAuth token:\r\r" + tok + "\r\rDone\r", 120)[0] == tok
    assert _conpty_capture(tok[:100] + "\r\rDone\r", 100)[0] is None


@pytest.mark.parametrize("seq", ["\x1b[1;" + "9" * 5000 + "H", "\x1b[" + "9" * 5000 + "C", "\x1b[" + "9" * 7 + "C",
                                 "\x1b[" + "9" * 5000 + ";1H", "\x1b[" + "9" * 5000 + "G"])
def test_rr7_a_huge_csi_parameter_is_skipped(seq):
    f = amdx._DeployShapeFilter(_Clock())
    shown = f.feed("\x1b[2J\x1b[Habc" + seq + "def") + f.finish()   # (2J + H first, as ConPTY starts)
    assert amdx._deploy_strip_ansi(shown).lstrip().startswith("abc") and "def" in shown
    assert len(f.text()) < 20
    assert amdx._deploy_vt_num("123456") == 123456 and amdx._deploy_vt_num("1234567") is None


def test_rr7_the_reader_keeps_draining_when_one_parse_step_fails(monkeypatch):
    """bigint.py and any other parse error: the reader catches it, hides the rest, reads on to the end, and the run
    gives (1, "") (nothing is parsed from a capture that misses a read)."""
    reads = [b"hello\r\n", b"BOOM", b"more\r\n", TOKEN_SCREEN.encode(), b"tail\r\n"]
    con = _FakeConpty(out=list(reads))
    real_feed = amdx._DeployShapeFilter.feed

    def feed(self, data):
        if data == "BOOM":
            raise ValueError("Exceeds the limit (4300 digits) for integer string conversion")
        return real_feed(self, data)
    monkeypatch.setattr(amdx._DeployShapeFilter, "feed", feed)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (1, "")
    screen = "".join(con.screen)
    assert con.out == [] and "more" not in screen and "tail" not in screen and "oat01" not in screen
    assert con.calls[-1] == "modes_restore" and screen.endswith(amdx.DEPLOY_VT_RESET)


@pytest.mark.parametrize("data, idle", [("a" * 20_000, False), ("s" + " " * 20_000, True), ("s" + " " * 20_000, False),
                                        (("s\x08 ") * 6_700, True), ("x" * 19_999 + " ", False)])
def test_rr8_twenty_thousand_one_character_reads_are_quick(data, idle):
    clock = _Clock()
    f = amdx._DeployShapeFilter(clock, cols=120)
    t0 = time.perf_counter()
    for ch in data:
        f.feed(ch)
        if idle:
            clock.t += 1
            f.idle()
    f.finish()
    assert time.perf_counter() - t0 < 2.0


def test_rr8_the_rescan_still_finds_a_start_cut_by_reads():
    """Only the new characters and the hold tail are searched: a token's start cut anywhere by reads (one character
    each, with idle) is still found."""
    raw = "Paste code here > " + " " * 300 + "Your token: " + TOKEN_108 + "\r\n"
    clock = _Clock()
    f = amdx._DeployShapeFilter(clock, cols=120)
    out = ""
    for ch in raw:
        out += f.feed(ch)
        clock.t += 1
        out += f.idle()
    out += f.finish()
    assert f.hidden and "oat01" not in out and TOKEN_108[13:21] not in out and "Your token: " in out


def test_rr9_console_writes_are_retried_and_given_up_after_fifty_failures(monkeypatch):
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    fails = [3]

    def flaky(h, s, n, ref, r):
        if fails[0]:
            fails[0] -= 1
            return 0
        ref._obj.value = n
        return 1
    k = _FakeK32(WriteConsoleW=flaky)
    con = _bare_conpty(k)
    con.show("hello")
    assert sum(c[0] == "WriteConsoleW" for c in k.calls) == 4 and con.show_fails == 3
    k = _FakeK32(WriteConsoleW=0)
    con = _bare_conpty(k)
    with pytest.raises(OSError):
        con.show("x")
    assert sum(c[0] == "WriteConsoleW" for c in k.calls) == amdx._DEPLOY_SHOW_TRIES == 50


def test_rr9_the_conpty_size_comment_is_on_its_own_line():
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    assert "DEPLOY_CONPTY_SIZE = (120, 30)   # the pseudo-console's size when the console's own can't be read" in src
    assert "_DEPLOY_WAIT_FAILED = 0xFFFFFFFF   # WaitForSingleObject's error\n" in src


def test_rr10_no_raw_capture_hook_in_the_tracked_tree():
    """#2893 never ships a hook that writes setup-token's raw output to a file: the variable's name appears nowhere
    in the tracked tree but this file."""
    import shutil
    import subprocess
    root = pathlib.Path(__file__).resolve().parent.parent
    if not shutil.which("git") or not (root / ".git").exists():
        pytest.skip("not a git checkout")
    got = subprocess.run(["git", "grep", "-l", "A4SX_DEPLOY_" + "CAPTURE"], cwd=root, capture_output=True, text=True)
    assert got.returncode in (0, 1), got.stderr
    assert [p for p in got.stdout.split() if p != "tests/test_cli_cell_deploy_windows.py"] == []


# ---- #2893 SHIP-with-nits: the review's texts with the code and length, residuals (a), (b), (c) -----
def _no_token_shape(text, reason="token_length_unexpected"):
    """Nothing token-shaped in a printed text: no `sk-ant`, no run of 20 or more token characters (the refusal code
    itself, a fixed word of a4sx, aside)."""
    assert "sk-ant" not in text
    assert not re.search(r"[A-Za-z0-9_-]{20,}", text.replace(reason, " ")), text


@pytest.mark.parametrize("n", [107, 140])
def test_rs1_cell_signin_prints_the_code_and_the_length(deployed, win, n):
    tok = _mk_token(n, seed=21)
    win.setup = (0, "Your OAuth token (valid for 1 year):\n\n" + tok + "\n\nStore it.\n")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_signin(_ns(name="reviewer"))
    said = str(ei.value)
    assert said == ("a4sx couldn't read the sign-in that Claude showed, so nothing was saved. Run the "
                    "command again; if it keeps happening, the way Claude shows the sign-in may have changed and a4sx "
                    f"needs an update. If you report this, include: token_length_unexpected {n}.")
    _no_token_shape(said)
    assert tok[13:33] not in said


def test_rs1_the_deploy_path_prints_the_code_and_the_length(win):
    tok = _mk_token(109, seed=22)
    win.reg.on("POST", PREVIEW, _preamble())
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.setup = (0, "Your OAuth token (valid for 1 year):\n\n" + tok + "\n\nStore it.\n")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    said = str(ei.value)
    assert said == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_SIGNIN, name="reviewer")
    _no_token_shape(said)
    assert REDEEM not in win.reg.paths("POST") and "redeem" not in win.steps


def test_rs1_both_texts_are_approved_and_take_the_code_and_the_length():
    src = open(amdx.__file__, encoding="utf-8").read()
    for name in ("DEPLOY_TEXT_SIGNIN_UNREADABLE = (", "DEPLOY_TEXT_SIGNIN_UNREADABLE_C = ("):
        above = src[:src.index(name)].splitlines()[-3:]   # its comment block
        assert any("tester-approved (cell01, 2026-12-10), verbatim — a4sx msgs 52f82651, eabc238f" in line
                   for line in above), name
        assert not any("PENDING" in line for line in above), name
    for t in (amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE, amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE_C):
        assert t.endswith("If you report this, include: {reason} {length}.")
    assert amdx._deploy_signin_unreadable([("token_gap_on_row", None)]) is None
    assert amdx._deploy_signin_unreadable([("token_length_unexpected", 95)]) == {
        "reason": "token_length_unexpected", "length": 95}


def _rs_url(rnd):
    return ("https://claude.ai/oauth/authorize?code=true&client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_type="
            "code&redirect_uri=https%3A%2F%2Fconsole.anthropic.com%2Foauth%2Fcode%2Fcallback&scope=user%3Ainference"
            "&code_challenge=" + "".join(rnd.choice(_AL) for _ in range(43)) + "&code_challenge_method=S256&state="
            + "".join(rnd.choice(_AL) for _ in range(43)))


def test_rs2_the_sign_in_address_is_shown_whole_with_its_hyperlink():
    """urlw.py's 2,160 cases: widths 40-200 by 3, indents 0 and 2, 11-character reads, 20 random values. The address
    text is shown in full and its hyperlink kept (residual a: no value in it is 44 or more token characters)."""
    import random
    rnd = random.Random(5)
    n = 0
    for _ in range(20):
        url = _rs_url(rnd)
        assert max(len(r) for r in re.findall(r"[A-Za-z0-9_-]+", url)) <= 43
        for w in range(40, 201, 3):
            for ind in (0, 2):
                u = " " * ind + url
                rows = [u[i:i + w] for i in range(0, len(u), w)]
                raw = ("Browser didn't open? Use the url below to sign in:\r\n\r\n\x1b]8;;" + url + "\x1b\\"
                       + "\r\n".join(rows) + "\x1b]8;;\x1b\\\r\n\r\nPaste code here if prompted > ")
                clock = _Clock()
                f = amdx._DeployShapeFilter(clock, cols=w)
                out = "".join(f.feed(raw[i:i + 11]) for i in range(0, len(raw), 11))
                clock.t += 5
                out += f.idle()
                assert not f.hidden and out.endswith("> "), (w, ind)
                assert url in out.replace("\r\n", "").replace(" " * ind + "https", "https"), (w, ind)
                assert "\x1b]8;;" + url + "\x1b\\" in out, (w, ind)
                n += 1
    assert n == 2160


def test_rs3_an_osc8_with_a_token_start_is_dropped_and_the_real_link_kept():
    """#2968: _deploy_vt_raw is the one rule for both filters' paths: a link with the token's start is dropped, a
    long value alone never drops it (Claude Code 2.1.340's address has a 44-character one)."""
    import random
    tok = _mk_token(108, seed=23)
    body = tok[13:]
    assert amdx._deploy_vt_raw("\x1b]8;;https://x/?t=" + tok + "\x07") == ""
    assert amdx._deploy_vt_raw("\x1b]8;;https://x/?t=" + tok[4:] + "\x07") == ""   # "nt-oat01-..."
    for n in (44, 95):
        link = "\x1b]8;;https://x/?t=" + body[:n] + "\x07"
        assert amdx._deploy_vt_raw(link) == link
    link = "\x1b]8;;" + _rs_url(random.Random(1)) + "\x07"
    assert amdx._deploy_vt_raw(link) == link
    shown, f = _filtered(["see \x1b]8;;https://x/?t=" + tok + "\x07here\x1b]8;;\x07\r\n"])
    assert body[:20] not in shown and "\x1b]8;;https" not in shown and "here" in shown


@pytest.mark.parametrize("w", [60, 80, 100, 120, 160])
def test_rs4_residual_b_a_body_after_an_address_ending_at_the_width_is_hidden(w):
    """new.py D: the address's last row ends at exactly the width, then the body at column 1, in three shapes that
    aren't painted in order, in one read and in 7-character reads."""
    import random
    tok = _mk_token(108, seed=24)
    body = tok[13:]
    url = _rs_url(random.Random(3))
    u = url + ("&y=yyyyyyyy" * 40)[:(-len(url)) % w]   # padded to end at exactly the width (short runs only)
    assert len(u) % w == 0
    rows = [u[i:i + w] for i in range(0, len(u), w)]
    t = "  " + tok
    for tail in ("\r\n" + body + "\r\n\r\nStore\r\n", "\r\n" + body + "\x1b[30;1H" + tok[:13] + "\r\n",
                 "\x1b[30;1H" + body + "\r\n", None):
        # #2968: after Claude Code's own line, as it prints the token (its shape alone no longer hides a body)
        raw = "\r\n".join(rows) + "\r\n" + _DONE_LINE + (tail if tail is not None else
                                   "\r\n\r\n" + "\r\n".join(t[i:i + w] for i in range(0, len(t), w)) + "\r\n")
        for chunks in ([raw], [raw[i:i + 7] for i in range(0, len(raw), 7)]):
            shown, f = _filtered(chunks, cols=w)
            flat = shown.replace("\r\n", "")
            assert f.hidden and not any(body[i:i + 20] in flat for i in range(0, 76, 5)), (w, tail and tail[:8])
            assert u in flat   # the address itself is shown


@pytest.mark.parametrize("w", [20, 30, 43])
def test_rs4_a_prefixless_body_after_an_address_ending_at_a_narrow_width_shows_at_most_3_body_characters(w):
    """Review #2893 e, finding A: the address's last row ends at exactly the width, then (#2968: after Claude Code's
    own line, the switch now) the body without its prefix from column 1. No 4 body characters in a row are shown, in
    one read, in 7-character reads and with a stall at every split; the address itself is shown whole."""
    import random
    tok = _mk_token(108, seed=28)
    body = tok[13:]
    url = _rs_url(random.Random(4))
    u = url + ("&y=yyyyyyyy" * 40)[:(-len(url)) % w]   # padded to end at exactly the width (short runs only)
    assert len(u) % w == 0
    rows = [u[i:i + w] for i in range(0, len(u), w)]
    raw = "Use the url below:\r\n\r\n" + "\r\n".join(rows) + "\r\n" + _DONE_LINE \
        + "\r\n".join(body[i:i + w] for i in range(0, len(body), w)) + "\r\n\r\nStore this token securely.\r\n"

    def check(shown, f, how):
        plain = amdx._deploy_strip_ansi(shown)
        assert f.hidden and not any(body[i:i + 4] in plain for i in range(len(body) - 3)), (w, how)
        assert u in plain.replace("\r\n", ""), (w, how)   # the address itself is shown whole
        assert f.text() is None or amdx._parse_setup_token(f.text(), w, False) in (None, tok), (w, how)

    for chunks in ([raw], [raw[i:i + 7] for i in range(0, len(raw), 7)]):
        shown, f = _filtered(chunks, cols=w)
        check(shown, f, len(chunks))
    for c in range(1, len(raw)):
        clock = _Clock()
        f = amdx._DeployShapeFilter(clock, cols=w)
        shown = f.feed(raw[:c])
        clock.t += 1
        shown += f.idle() + f.feed(raw[c:]) + f.finish()
        check(shown, f, ("stall", c))


def test_rs5_residual_c_two_skipped_prefix_letters_leak_nothing():
    """new.py C: any two letters of the prefix skipped with a move right (no 6-letter window left whole)."""
    import itertools
    tok = _mk_token(108, seed=25)
    p, body = tok[:13], tok[13:]
    for k in (1, 2):
        for pos in itertools.combinations(range(13), k):
            pre = "".join("\x1b[1C" if i in pos else c for i, c in enumerate(p))
            for raw in (_DONE_LINE + "Your OAuth token:\r\n\r\n  " + pre + body + "\r\n\r\nStore\r\n",
                        _DONE_LINE + "  " + pre + body + "\r\n"):   # #2968: after Claude Code's own line
                for chunks in ([raw], [raw[i:i + 5] for i in range(0, len(raw), 5)]):
                    shown, f = _filtered(chunks, cols=120)
                    assert f.hidden and not any(body[i:i + 12] in shown for i in range(0, 84, 4)), (pos, len(chunks))
                    assert "Store" not in shown


def test_rs5_two_skipped_prefix_letters_wrapped_at_a_narrow_console_show_at_most_2_body_characters():
    """Review #2893 d, finding 1: the rows painted in order, wrapped at the width, two prefix letters skipped
    with a move right. The run of token characters goes on across a wrap, so no 3 body characters in a row are
    shown at any width from 20 on."""
    import itertools
    tok = _mk_token(108, seed=27)
    p, body = tok[:13], tok[13:]
    for w in (20, 30, 40, 50, 57, 120):
        for pos in itertools.combinations(range(13), 2):
            cells = "  " + "".join(" " if i in pos else c for i, c in enumerate(p)) + body
            rows = [cells[i:i + w] for i in range(0, len(cells), w)]
            raw = _DONE_LINE + "\r\n".join(r.replace(" ", "\x1b[1C") if k == 0 else r   # #2968: after its line
                                             for k, r in enumerate(rows)) + "\r\n\r\nStore\r\n"
            for chunks in ([raw], [raw[i:i + 5] for i in range(0, len(raw), 5)]):
                shown, f = _filtered(chunks, cols=w)
                plain = amdx._deploy_strip_ansi(shown)
                assert f.hidden and not any(body[i:i + 3] in plain for i in range(len(body) - 2)), (w, pos, len(chunks))
                assert "Store" not in plain

def test_rs6_a_long_run_is_shown_and_after_claudes_line_nothing_is():
    """#2968: a run of token characters of any length is shown as it comes (Claude Code 2.1.340's address has a
    44-character value), a prompt's last word at once; after Claude Code's own line nothing more is shown."""
    body = _mk_token(108, seed=26)[13:]
    for lead in ("", "Your token: ", "a # b ", "xyz="):
        raw = lead + body.replace("s", "x") + " Store this token\r\n"   # no "s" in it: nothing at its end is held
        for j in range(len(raw) + 1):
            shown, f = _filtered([raw[:j], raw[j:]], cols=120)
            assert shown == raw and not f.hidden, (lead, j)
        raw = _DONE_LINE + lead + body + " Store this token\r\n"
        for j in range(len(raw) + 1):
            clock = _Clock()
            f = amdx._DeployShapeFilter(clock, cols=120)
            shown = f.feed(raw[:j])
            clock.t += 10
            shown += f.idle() + f.feed(raw[j:]) + f.finish()
            assert f.hidden and "Store" not in shown and not any(body[i:i + 6] in shown for i in range(90)), (lead, j)
    shown, f = _filtered(["value=" + "Q" * 95 + "&next\r\n"], cols=120)
    assert shown == "value=" + "Q" * 95 + "&next\r\n" and not f.hidden
    f = amdx._DeployShapeFilter(_Clock())
    assert f.feed("Paste code here if prompted > abc") == "Paste code here if prompted > abc"


# ---- not running yet: the account isn't signed in at the screen ------------------------
NOT_YET = ("Installed. The cell «reviewer» is set up for «review-ring», but it isn't running yet: «PC\\alice» isn't "
           "signed in to Windows at this computer's screen. It starts the next time «PC\\alice» signs in there, and "
           "while «PC\\alice» is signed in it is started again within 5 minutes if it stops on its own. To see how it "
           "is doing: `a4sx cell status reviewer`.")


def test_the_not_running_yet_text_is_the_approved_one():
    assert amdx.DEPLOY_TEXT_NOT_RUNNING_YET.format(name="reviewer", mesh="review-ring", account=ME, prog="a4sx") == \
        NOT_YET
    src = _deploy_source()
    i = src.index("DEPLOY_TEXT_NOT_RUNNING_YET = (")
    assert src[:i].rstrip().splitlines()[-1] == ("# tester-approved (cell01, 2026-12-10), verbatim — a4sx msg c8f6324c; "
                                                 "a4sx msg c6ad8bd7; a4sx msg da5b07c0")


def _sessions(monkeypatch, sessions):
    monkeypatch.setattr(amdx, "_deploy_wts_sessions", sessions if callable(sessions) else (lambda: sessions))


class _StartClock:
    """A fake monotonic clock: sleep() moves it on, and after `running_at` seconds the cell says "running"."""

    def __init__(self, monkeypatch, running_at=None):
        self.t, self.running_at, self.sleeps = 1000.0, running_at, []
        self.start = self.t
        monkeypatch.setattr(amdx.time, "monotonic", lambda: self.t)
        monkeypatch.setattr(amdx.time, "sleep", self.sleep)

    def sleep(self, s):
        assert 0 < s <= 0.5, s   # never a busy loop, never longer than the poll
        assert self.t - self.start <= 60, "the wait for running has no bound"
        self.sleeps.append(s)
        self.t += s
        if self.running_at is not None and self.t - self.start >= self.running_at:
            _mark_running()
            self.running_at = None


def _end_text(win, capsys, monkeypatch, sessions, running_at=None, start=None):
    """The deploy's last line, on a fake clock from the moment the task was started; the wait is the review's 15 s."""
    _sessions(monkeypatch, sessions)
    monkeypatch.setattr(amdx, "DEPLOY_START_WAIT_S", 15.0)
    clock = []

    def started(n):
        win.steps.append("start")
        clock.append(_StartClock(monkeypatch, running_at if running_at else None))
        if running_at == 0:
            _mark_running()
        return start or {"ok": True}
    monkeypatch.setattr(amdx, "_deploy_start_task", started)
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    win.clock = clock[0]
    return capsys.readouterr().out


def _started():
    return amdx.DEPLOY_TEXT_STARTED.format(name="reviewer", mesh="review-ring", account=ME, prog=amdx.PROG)


SET_UP_STARTING = ("Installed. The cell «reviewer» is set up for «review-ring» and is starting. It starts each time "
                   "«PC\\alice» signs in to Windows, and while «PC\\alice» is signed in it is started again within 5 "
                   "minutes if it stops on its own. It does not run while «PC\\alice» is signed out. To see how it is "
                   "doing: `a4sx cell status reviewer`.")


def _start_failed(why):
    return ("Installed. The cell «reviewer» is set up for «review-ring», but it didn't start now: " + why + ". Windows "
            "tries again within 5 minutes while «PC\\alice» is signed in, and each time «PC\\alice» signs in. To see "
            "how it is doing: `a4sx cell status reviewer`.")


def test_the_da5b07c0_end_texts_are_cell01s():
    w = dict(name="reviewer", mesh="review-ring", account=ME, prog="a4sx")
    assert amdx.DEPLOY_TEXT_SET_UP_STARTING.format(**w) == SET_UP_STARTING
    assert amdx.DEPLOY_TEXT_START_FAILED_NOW.format(why="X", **w) == _start_failed("X")
    src = _deploy_source()
    for name in ("DEPLOY_TEXT_SET_UP_STARTING = (", "DEPLOY_TEXT_START_FAILED_NOW = (", "DEPLOY_TEXT_NOT_RUNNING_YET = ("):
        i = src.index(name)
        prev = src[:i].rstrip().splitlines()
        marker = next(ln for ln in reversed(prev) if ln.startswith("# tester-approved"))
        assert marker.startswith("# tester-approved (cell01, 2026-12-10), verbatim — a4sx msg") and "da5b07c0" in marker
    assert amdx.DEPLOY_START_WAIT_S == 15.0 and amdx.DEPLOY_START_POLL_S == 0.5


def test_running_seen_at_once(win, capsys, monkeypatch):
    out = _end_text(win, capsys, monkeypatch, None, running_at=0)
    assert _started() in out and win.clock.sleeps == []


def test_running_seen_after_a_few_polls(win, capsys, monkeypatch):
    out = _end_text(win, capsys, monkeypatch, [(1, 0, "PC", "alice")], running_at=2.0)
    assert _started() in out and SET_UP_STARTING not in out
    assert win.clock.sleeps == [0.5] * 4


def test_not_running_within_15_s_with_a_session_says_it_is_starting(win, capsys, monkeypatch):
    out = _end_text(win, capsys, monkeypatch, [(1, 0, "PC", "alice")])
    assert SET_UP_STARTING in out and _started() not in out and NOT_YET not in out
    assert win.clock.t - win.clock.start == 15.0 and len(win.clock.sleeps) == 30   # bounded, every 0.5 s


def test_no_interactive_session_says_it_isnt_running_yet(win, capsys, monkeypatch):
    out = _end_text(win, capsys, monkeypatch, [(0, 4, "PC", "alice"), (1, 2, "", "")])   # session 0, a listener
    assert NOT_YET in out and _started() not in out and SET_UP_STARTING not in out
    assert win.clock.sleeps == []   # no wait: it can't start without a session
    assert "register" in win.steps and "start" in win.steps   # the task is set up all the same


def test_running_keeps_todays_text_even_without_a_session(win, capsys, monkeypatch):
    out = _end_text(win, capsys, monkeypatch, [], running_at=0)
    assert _started() in out and NOT_YET not in out


def test_when_windows_cant_say_deploy_waits_like_with_a_session(win, capsys, monkeypatch):
    out = _end_text(win, capsys, monkeypatch, None)
    assert SET_UP_STARTING in out and _started() not in out and NOT_YET not in out
    assert len(win.clock.sleeps) == 30


def test_when_windows_cant_say_and_it_comes_up_it_runs_now(win, capsys, monkeypatch):
    out = _end_text(win, capsys, monkeypatch, None, running_at=1.0)
    assert _started() in out and win.clock.sleeps == [0.5, 0.5]


E4D8278D = "# tester-approved (cell01, 2026-12-10), verbatim — a4sx msg e4d8278d"


def test_the_start_whys_are_cell01s_e4d8278d():
    for name, text in (("DEPLOY_WHY_START_TIMEOUT", "Windows didn't answer within {seconds} seconds"),
                       ("DEPLOY_WHY_START_EXIT", "PowerShell ended with exit status {n}"),
                       ("DEPLOY_WHY_START_NONE", "Windows gave no reason")):
        assert getattr(amdx, name) == text
        src = _deploy_source().splitlines()
        i = next(n for n, ln in enumerate(src) if ln.startswith(f"{name} = "))
        assert src[i - 1] == E4D8278D, name


@pytest.mark.parametrize("started", [
    {"ok": False, "error": "Command '['C:\\\\Windows\\\\powershell.exe', '-EncodedCommand', 'JABFAHIA']' timed out after 120 "
                           "seconds", "timeout": 120},
    {"ok": False, "error": "PowerShell exit status 1", "exit_status": 1},
    {"ok": False, "error": ""},
    {"ok": False},
])
def test_no_start_why_shows_the_command_line(started):
    why = amdx._deploy_start_why(started)
    shown = amdx.DEPLOY_TEXT_START_FAILED_NOW.format(why=why, name="n", mesh="m", account="a", prog="a4sx")
    assert "Command '[" not in shown and "-EncodedCommand" not in shown and "\n" not in why and len(why) <= 200


def test_powershell_saying_nothing_ends_with_its_exit_status(monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: types.SimpleNamespace(returncode=3, stdout=b"",
                                                                                  stderr=b""))
    monkeypatch.setattr(amdx, "_deploy_sysdir", lambda: "C:\\Windows\\System32")
    got = amdx._deploy_ps(amdx._DEPLOY_PS_START, {})
    assert got["error"] == "PowerShell exit status 3"   # other callers: as before
    assert amdx._deploy_start_why(got) == "PowerShell ended with exit status 3"


def test_a_start_that_timed_out_says_windows_didnt_answer(win, capsys, monkeypatch):
    """The real _deploy_ps on a start that times out; never Python's "Command '[…]' timed out"."""
    import subprocess

    def run(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(amdx, "_deploy_sysdir", lambda: "C:\\Windows\\System32")
    got = amdx._deploy_ps(amdx._DEPLOY_PS_START, {"folder": "\\a4sx\\", "name": "cell-reviewer"})
    # other callers: their error as before (Python's text, clipped to 200 characters)
    assert got["ok"] is False and got["timeout"] == 120 and got["error"].startswith("Command '[")
    out = _end_text(win, capsys, monkeypatch, [(1, 0, "PC", "alice")], start=got)
    assert _start_failed("Windows didn't answer within 120 seconds") in out
    assert "Command" not in out and "EncodedCommand" not in out and "timed out" not in out
    assert amdx._deploy_start_why({"ok": False, "error": "x", "timeout": 30.5}) == ("Windows didn't answer within 30.5 "
                                                                                   "seconds")   # the actual number


@pytest.mark.parametrize("error, why", [
    ("The user account is not logged on.", "The user account is not logged on."),
    ("", "Windows gave no reason"),
    ("line one\nline two", "line one line two"),
])
def test_a_failed_start_says_it_didnt_start_now(win, capsys, monkeypatch, error, why):
    out = _end_text(win, capsys, monkeypatch, [(1, 0, "PC", "alice")], start={"ok": False, "error": error})
    assert _start_failed(why) in out
    assert _started() not in out and SET_UP_STARTING not in out and NOT_YET not in out
    assert win.clock.sleeps == []


@pytest.mark.parametrize("sessions, want", [
    ([(1, 0, "PC", "alice")], True),                 # active at the console
    ([(3, 0, "pc", "ALICE")], True),                 # case-insensitive
    ([(2, 1, "PC", "alice")], True),                 # connected (RDP)
    ([(2, 4, "PC", "alice")], True),                 # disconnected: still signed in, the task runs there
    ([(0, 0, "PC", "alice")], False),                # session 0 never counts
    ([(1, 0, "PC", "bob")], False),                  # somebody else at the screen
    ([(1, 0, "OTHER", "alice")], False),             # another domain's alice
    ([(1, 2, "PC", "alice")], False),                # WTSConnectQuery: not signed in
    ([(65536, 6, "", "")], False),                   # the RDP listener
    ([], False),
    (None, None),                                    # Windows couldn't say
])
def test_signed_in_at_screen(monkeypatch, sessions, want):
    _sessions(monkeypatch, sessions)
    assert amdx._deploy_signed_in_at_screen(ME) is want


def test_signed_in_at_screen_without_an_account_cant_say(monkeypatch):
    _sessions(monkeypatch, [(1, 0, "PC", "alice")])
    assert amdx._deploy_signed_in_at_screen("") is None and amdx._deploy_signed_in_at_screen("\\") is None
    assert amdx._deploy_signed_in_at_screen("alice") is True   # no domain: the user name alone


def test_wts_sessions_off_windows_cant_say(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    assert amdx._deploy_wts_sessions() is None


# ---- review of #2906: Ctrl-C in the wait, the WTS calls -----------------------------------------------
def test_ctrl_c_in_the_wait_says_it_is_starting_and_exits_130(win, capsys, monkeypatch):
    _sessions(monkeypatch, [(1, 0, "PC", "alice")])
    monkeypatch.setattr(amdx, "DEPLOY_START_WAIT_S", 15.0)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: (_ for _ in ()).throw(KeyboardInterrupt()))
    win.reg.on("POST", REDEEM, _redeem_ok())
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_deploy(_ns())
    assert e.value.code == 130
    o = capsys.readouterr()
    assert SET_UP_STARTING in o.out and "Traceback" not in o.out + o.err
    assert "register" in win.steps and _status(_deploy_dir(_state_dir()))["state"] == "installed"   # it stays installed


class _FakeWTS:
    """wtsapi32 on Linux: WTSEnumerateSessionsW fills a real SessionInfo array, WTSQuerySessionInformationW a
    string, WTSFreeMemory records what was freed (by address)."""

    def __init__(self, sessions, names, fail=(), denied=()):
        self.sessions, self.names, self.fail, self.denied = sessions, names, set(fail), set(denied)
        self.last_error = 0
        self.allocated, self.freed, self.queried, self.keep = [], [], [], []
        self.WTSEnumerateSessionsW = _Fn(self._enum)   # functions that take argtypes / restype like ctypes' own
        self.WTSQuerySessionInformationW = _Fn(self._query)
        self.WTSFreeMemory = _Fn(self._free)
        self.addr_of_value: dict = {}

    def _enum(self, server, reserved, version, pinfo, pcount):
        import ctypes
        info_p = pinfo._obj
        cls = info_p._type_
        self.arr = (cls * len(self.sessions))(*[cls(sid, None, st) for sid, st in self.sessions])
        info_p.contents = self.arr[0]
        self.allocated.append(ctypes.addressof(self.arr))
        pcount._obj.value = len(self.sessions)
        return 1

    def _query(self, server, sid, what, pbuf, pn):
        import ctypes
        self.queried.append((sid, what))
        if sid in self.denied:   # another account's session, asked by a standard account
            self.last_error = 5
            return 0
        if (sid, what) in self.fail:
            self.last_error = 1
            return 0
        buf = ctypes.create_unicode_buffer(self.names[sid][0 if what == 5 else 1])
        self.keep.append(buf)   # alive until the test ends
        addr = ctypes.addressof(buf)
        self.allocated.append(addr)
        ctypes.cast(ctypes.pointer(pbuf._obj), ctypes.POINTER(ctypes.c_void_p))[0] = addr
        return 1

    def _free(self, p):
        import ctypes
        if hasattr(p, "contents"):   # the session list (a POINTER(SessionInfo))
            self.freed.append(ctypes.addressof(p.contents))
        else:                        # a name (an LPWSTR): where it points
            self.freed.append(ctypes.cast(ctypes.pointer(p), ctypes.POINTER(ctypes.c_void_p))[0])


class _Fn:
    def __init__(self, fn):
        self.fn = fn

    def __call__(self, *a):
        return self.fn(*a)


def _fake_wts(monkeypatch, fake, procs=None):
    """wtsapi32 is `fake`; kernel32 and advapi32 are `procs` (a _FakeProcs) when given."""
    import ctypes
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: fake if name == "wtsapi32" else procs, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: fake.last_error, raising=False)


def test_wts_sessions_through_a_fake_api_frees_every_buffer(monkeypatch):
    fake = _FakeWTS([(0, 0), (1, 0), (2, 6), (3, 4)], {1: ("alice", "PC"), 3: ("bob", "PC")})
    _fake_wts(monkeypatch, fake)
    assert amdx._deploy_wts_sessions() == [(1, 0, "PC", "alice"), (3, 4, "PC", "bob")]
    assert {s for s, _ in fake.queried} == {1, 3}   # session 0 and the listener aren't asked about
    assert sorted(fake.freed) == sorted(fake.allocated)   # the session list and every name


def test_a_failed_query_on_a_session_that_cant_count_doesnt_matter(monkeypatch):
    fake = _FakeWTS([(0, 0), (65536, 6), (1, 0)], {1: ("alice", "PC")}, fail={(0, 5), (0, 7), (65536, 5)})
    _fake_wts(monkeypatch, fake)
    assert amdx._deploy_signed_in_at_screen(ME) is True


def test_a_failed_query_on_a_session_that_counts_cant_say_and_still_frees(monkeypatch):
    fake = _FakeWTS([(1, 0), (2, 0)], {1: ("alice", "PC"), 2: ("bob", "PC")}, fail={(2, 7)})
    _fake_wts(monkeypatch, fake)
    assert amdx._deploy_wts_sessions() is None and amdx._deploy_signed_in_at_screen(ME) is None
    assert sorted(fake.freed) == sorted(fake.allocated)   # the error path frees too


def test_a_ctypes_argument_error_cant_say(monkeypatch):
    import ctypes
    fake = _FakeWTS([(1, 0)], {1: ("alice", "PC")})

    def bad(*a):
        raise ctypes.ArgumentError("argument 1: wrong type")
    fake.WTSEnumerateSessionsW = bad
    _fake_wts(monkeypatch, fake)
    assert amdx._deploy_wts_sessions() is None


# ---- the review's VM run: a standard account in session 0 -------------------------------------------
REAL_WTS_SESSIONS = amdx._deploy_wts_sessions


class _FakeProcs:
    """kernel32 + advapi32 for _deploy_own_process_in_session: `procs` {pid: (session, owner or None when it can't be
    opened)}; this process runs as `me`. Every handle opened (process, token) is recorded, and every close."""

    def __init__(self, procs, me="alice", fail=()):
        import ctypes
        self.procs, self.me, self.fail = procs, me, set(fail)
        self.opened, self.closed, self.owner, self.looked = [], [], {-1: me}, []
        users = {me, *(o for _, o in procs.values() if o)}
        self.sids = {u: ctypes.create_string_buffer(("SID-" + u).encode()) for u in users}
        for name in ("K32EnumProcesses", "ProcessIdToSessionId", "OpenProcess", "GetCurrentProcess", "CloseHandle",
                     "OpenProcessToken", "GetTokenInformation", "EqualSid"):
            setattr(self, name, _Fn(getattr(self, "_" + name)))

    def _K32EnumProcesses(self, arr, cb, pneeded):
        if "enum" in self.fail:
            return 0
        pids = list(self.procs)[:len(arr)]
        for i, pid in enumerate(pids):
            arr[i] = pid
        import ctypes
        pneeded._obj.value = ctypes.sizeof(arr._type_) * len(pids)   # bytes (a DWORD is 8 on Linux, 4 on Windows)
        return 1

    def _ProcessIdToSessionId(self, pid, ps):
        self.looked.append(pid)
        ps._obj.value = self.procs[pid][0]
        return 1

    def _OpenProcess(self, access, inherit, pid):
        assert access == 0x1000   # PROCESS_QUERY_LIMITED_INFORMATION
        if self.procs[pid][1] is None:
            return 0
        h = 1000 + pid
        self.opened.append(h)
        self.owner[h] = self.procs[pid][1]
        return h

    def _GetCurrentProcess(self):
        return -1

    def _OpenProcessToken(self, h, access, ptok):
        h = _hv(h)
        assert access == 0x0008   # TOKEN_QUERY
        if h == -1 and "own" in self.fail:
            return 0
        t = 5000 + len(self.opened)
        ptok._obj.value = t
        self.opened.append(t)
        self.owner[t] = self.owner[h]
        return 1

    def _GetTokenInformation(self, tok, cls, buf, n, pneeded):
        import ctypes
        tok = _hv(tok)
        assert cls == 1   # TokenUser
        if buf is None:
            pneeded._obj.value = 16
            return 0
        ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(self.sids[self.owner[tok]])
        return 1

    def _EqualSid(self, a, b):
        return int(a == b)   # one SID buffer per account here

    def _CloseHandle(self, h):
        self.closed.append(_hv(h))
        return 1


def _hv(h):
    """A handle as the fake sees it: ctypes passes a HANDLE object where real ctypes would pass its value."""
    return getattr(h, "value", h)


def _own_proc(monkeypatch, procs, session=1, **kw):
    fake = _FakeProcs(procs, **kw)
    _fake_wts(monkeypatch, None, fake)
    return amdx._deploy_own_process_in_session(session), fake


def test_an_own_process_in_the_session_is_found_and_every_handle_closed(monkeypatch):
    got, fake = _own_proc(monkeypatch, {4: (0, "SYSTEM"), 10: (1, "admin"), 11: (1, None), 20: (1, "alice"),
                                        30: (1, "alice")})
    assert got is True and 30 not in fake.looked   # stops at the first match
    assert sorted(fake.opened) == sorted(fake.closed) and fake.opened


def test_no_own_process_in_the_session(monkeypatch):
    got, fake = _own_proc(monkeypatch, {10: (1, "admin"), 11: (1, None), 20: (2, "alice")})
    assert got is False and sorted(fake.opened) == sorted(fake.closed)
    assert 1010 in fake.opened   # the admin's process was opened and compared (then closed)


@pytest.mark.parametrize("fail", ["enum", "own"])
def test_the_own_process_check_failing_cant_say(monkeypatch, fail):
    got, fake = _own_proc(monkeypatch, {20: (1, "alice")}, fail={fail})
    assert got is None and sorted(fake.opened) == sorted(fake.closed)


def test_the_own_process_check_is_bounded(monkeypatch):
    monkeypatch.setattr(amdx, "DEPLOY_OWN_PROC_MAX", 3)   # a full list may hold more: can't say
    got, fake = _own_proc(monkeypatch, {10: (1, "admin"), 11: (1, "bob"), 12: (1, "carol"), 20: (1, "alice")})
    assert got is None and len(fake.looked) == 3 and sorted(fake.opened) == sorted(fake.closed)
    monkeypatch.setattr(amdx, "DEPLOY_OWN_PROC_MAX", 4096)
    t = [0.0]

    def tick():
        t[0] += 0.75
        return t[0]
    monkeypatch.setattr(amdx.time, "monotonic", tick)
    assert amdx.DEPLOY_OWN_PROC_S == 2.0
    got, fake = _own_proc(monkeypatch, {10: (1, "admin"), 11: (1, "bob"), 12: (1, "carol"), 13: (1, "dan"),
                                        20: (1, "alice")})
    # each look takes 0.75 s here: past 2 s after the third, so alice's process (the fifth) is never reached
    assert got is None and fake.looked == [10, 11] and sorted(fake.opened) == sorted(fake.closed)


def _wts_and_procs(monkeypatch, sessions, denied, procs):
    """The real _deploy_wts_sessions on the fake APIs, Windows only for that call (for a whole deploy)."""
    import ctypes
    wts = _FakeWTS(sessions, {}, denied=denied)
    fp = _FakeProcs(procs)

    def call():
        monkeypatch.setattr(amdx, "pf_win", lambda: True)
        monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: wts if name == "wtsapi32" else fp, raising=False)
        monkeypatch.setattr(ctypes, "get_last_error", lambda: wts.last_error, raising=False)
        try:
            return REAL_WTS_SESSIONS()
        finally:
            monkeypatch.setattr(amdx, "pf_win", lambda: False)
    return call, wts, fp


def test_refused_but_an_own_process_there_takes_the_wait(win, capsys, monkeypatch):
    """Refused on what may be this account's own console session (deploy over ssh): a process
    of this account there makes it signed in, so the wait, never "isn't running yet"."""
    call, wts, fp = _wts_and_procs(monkeypatch, [(0, 0), (1, 0)], {1}, {500: (1, "alice"), 4: (0, "SYSTEM")})
    monkeypatch.setattr(amdx, "_deploy_own_session_id", lambda: 0)   # deploy itself in session 0 (ssh)
    out = _end_text(win, capsys, monkeypatch, call)
    assert SET_UP_STARTING in out and NOT_YET not in out and len(win.clock.sleeps) == 30
    assert sorted(fp.opened) == sorted(fp.closed)


def test_the_vm_case_says_not_running_yet_at_once(win, capsys, monkeypatch):
    """A standard account, nobody signed in as it, the admin at the console (refused, and no
    process of this account there)."""
    call, wts, fp = _wts_and_procs(monkeypatch, [(0, 0), (1, 0), (65536, 6)], {1},
                                   {600: (1, "admin"), 601: (1, None), 700: (0, "alice")})
    # the caller's own session unread here, so this pins the own-process rule alone (on the VM it was 0 as well)
    monkeypatch.setattr(amdx, "_deploy_own_session_id", lambda: None)
    out = _end_text(win, capsys, monkeypatch, call)
    assert NOT_YET in out and SET_UP_STARTING not in out and _started() not in out
    assert win.clock.sleeps == [] and wts.queried == [(1, 5)]   # no wait; only the console session was asked about


@pytest.mark.parametrize("own", [0, 1])
def test_refused_and_the_check_failing_cant_say(monkeypatch, own):
    """A counting session whose owner couldn't be told: can't say, also for a caller in session 0 (that rule is only
    for when the session lookup itself fails)."""
    wts = _FakeWTS([(1, 0)], {}, denied={1})
    _fake_wts(monkeypatch, wts, _FakeProcs({}, fail={"enum"}))
    monkeypatch.setattr(amdx, "_deploy_own_session_id", lambda: own)
    assert amdx._deploy_wts_sessions() == [(1, 0, amdx.DEPLOY_WTS_UNKNOWN, amdx.DEPLOY_WTS_UNKNOWN)]
    assert amdx._deploy_signed_in_at_screen(ME) is None
    assert sorted(wts.freed) == sorted(wts.allocated)


def test_an_unknown_owner_with_an_own_session_elsewhere_is_signed_in(monkeypatch):
    wts = _FakeWTS([(1, 0), (2, 0)], {2: ("alice", "PC")}, denied={1})
    _fake_wts(monkeypatch, wts, _FakeProcs({}, fail={"enum"}))
    assert amdx._deploy_signed_in_at_screen(ME) is True


@pytest.mark.parametrize("running_at, want", [(None, "starting"), (3.0, "runs now")])
def test_a_caller_in_session_0_with_an_undecided_session_waits(win, capsys, monkeypatch, running_at, want):
    """A counting session exists, the own-process check can't decide (here: the process list can't
    be read), deploy runs in session 0: the wait, then "runs now" if running was seen, else "is starting"."""
    call, wts, fp = _wts_and_procs(monkeypatch, [(0, 0), (1, 0)], {1}, {})
    fp.fail.add("enum")
    monkeypatch.setattr(amdx, "_deploy_own_session_id", lambda: 0)
    out = _end_text(win, capsys, monkeypatch, call, running_at=running_at)
    assert NOT_YET not in out
    if want == "starting":
        assert SET_UP_STARTING in out and _started() not in out and len(win.clock.sleeps) == 30
    else:
        assert _started() in out and SET_UP_STARTING not in out and win.clock.sleeps == [0.5] * 6


def test_access_denied_on_another_session_but_own_session_found(monkeypatch):
    wts = _FakeWTS([(1, 0), (2, 0)], {2: ("alice", "PC")}, denied={1})
    _fake_wts(monkeypatch, wts, _FakeProcs({600: (1, "admin")}))
    assert amdx._deploy_signed_in_at_screen(ME) is True


def test_another_query_error_still_cant_say(monkeypatch):
    fake = _FakeWTS([(1, 0)], {1: ("alice", "PC")}, fail={(1, 5)})
    _fake_wts(monkeypatch, fake)
    monkeypatch.setattr(amdx, "_deploy_own_session_id", lambda: 1)
    assert amdx._deploy_signed_in_at_screen(ME) is None


@pytest.mark.parametrize("own, text", [(0, "not_yet"), (1, "starting"), (None, "starting")])
def test_cant_say_and_the_callers_own_session(win, capsys, monkeypatch, own, text):
    """Windows couldn't say, and deploy runs in session 0: no desktop, so not running yet."""
    monkeypatch.setattr(amdx, "_deploy_own_session_id", lambda: own)
    out = _end_text(win, capsys, monkeypatch, None)
    if text == "not_yet":
        assert NOT_YET in out and SET_UP_STARTING not in out and win.clock.sleeps == []
    else:
        assert SET_UP_STARTING in out and NOT_YET not in out and len(win.clock.sleeps) == 30


def test_session_0_never_counts_even_for_a_caller_in_it(monkeypatch):
    _sessions(monkeypatch, [(0, 0, "PC", "alice")])
    monkeypatch.setattr(amdx, "_deploy_own_session_id", lambda: 0)
    assert amdx._deploy_signed_in_at_screen(ME) is False


# ---- #2898: a cell whose turns keep failing says so; the mesh_tools_down dropped count -------------------------------
ERR_2898 = "There's an issue with the selected model (claude-x). It may not exist or you may not have access to it."


def _st2898(state="idle", turns=0, errors=0, row=0, **more):
    return {"state": state, "text": None, "text_main": None, "turns": turns, "turnErrors": errors,
            "turnError": ERR_2898 if errors else None, "turnErrorsRow": row, **more}


def test_2898_the_threshold_is_three_and_the_texts_are_cell01s():
    assert amdx.DEPLOY_FAILING_TURNS == 3 and amdx.DEPLOY_FAILING_ERROR_MAX == 200
    assert amdx.DEPLOY_TEXT_FAILING == (
        "The cell «{name}» runs in «{mesh}», but it is failing: its last {n} turns failed, the first at {t1} and the "
        "last at {t2} ({tz}).\nThe last error: «{error}»\n`{prog} cell restart {name}` tries again.")
    assert amdx.DEPLOY_TEXT_FAILING_DEFINER == " If it keeps failing, tell «{definer}», who set it up."
    src = (pathlib.Path(amdx.__file__).parent / "amdx.py").read_text("utf-8")
    for name in ("DEPLOY_TEXT_FAILING = ", "DEPLOY_TEXT_FAILING_DEFINER = ", "DEPLOY_TEXT_MESH_DROPPED = "):
        above = src[:src.index("\n" + name)].rsplit("\n# tester-approved", 1)[1].split("\n")[0]
        assert above.startswith(" (cell01, 2026-12-10), verbatim — a4sx msg 622260d0"), name
    assert amdx.DEPLOY_TEXT_MESH_DROPPED == {
        "one": "1 message waiting for it was dropped because its mesh tools didn't start. Its sender wasn't told.",
        "many": ("{n} messages waiting for it were dropped because its mesh tools didn't start. Their senders "
                 "weren't told.")}


def test_2898_three_failed_turns_in_a_row_make_it_failing_and_a_success_clears_it(deployed, win, monkeypatch):
    seen = []

    def drv(exe, d, **kw):
        on = kw["on_status"]
        on(_st2898())
        for i in range(1, 4):   # three failed turns in a row
            on(_st2898(turns=i, errors=i, row=i))
            seen.append(_status(deployed))
        on(_st2898("busy", turns=3, errors=3, row=3))   # the next turn starts: still failing, no flapping
        seen.append(_status(deployed))
        on(_st2898(turns=4, errors=4, row=4))
        seen.append(_status(deployed))
        on(_st2898(turns=5, errors=4, row=0))   # a turn came through
        seen.append(_status(deployed))
        on(_st2898(turns=6, errors=5, row=1))   # a new row starts at one
        seen.append(_status(deployed))
        return 75
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert [(s["state"], s["detail"]) for s in seen] == [
        ("running", None), ("running", None), ("running", "failing"), ("running", "failing"), ("running", "failing"),
        ("running", None), ("running", None)]
    assert [s.get("failing_turns", {}).get("count") for s in seen] == [1, 2, 3, 3, 4, None, 1]
    first = seen[0]["failing_turns"]["first"]
    assert all(s["failing_turns"]["first"] == first for s in seen[:5])
    for s in seen[:5]:
        ft = s["failing_turns"]
        assert ft["last"] == s["turn_error"]["t"] and ft["text"] == ERR_2898 and ft["first"] <= ft["last"]
    cell = json.loads((deployed / "cell.json").read_text())
    assert seen[2]["text"] == amdx._deploy_failing_text(cell, seen[2]["failing_turns"])
    assert seen[4]["text"] == amdx._deploy_failing_text(cell, seen[4]["failing_turns"])   # the count moved on
    assert "its last 4 turns failed," in seen[4]["text"] and seen[4]["text"].count("\n") == 2   # the three lines kept
    assert seen[5]["text"] == amdx._deploy_state_text(cell, "running", None)
    assert [e for e in win.events if "failing:" in e[1]] and win.reports[-1] == ("running", None)


def test_2898_signin_and_limit_keep_their_own_states(deployed, win, monkeypatch):
    seen = []

    def drv(exe, d, **kw):
        on = kw["on_status"]
        for i in range(1, 4):
            on(_st2898(turns=i, errors=i, row=i))
        on(_st2898("limited", turns=3, errors=3, row=3))
        seen.append(_status(deployed))
        on(_st2898("signin_expired", turns=3, errors=3, row=3))
        seen.append(_status(deployed))
        return amdx.DEPLOY_DRIVER_SIGNIN_EXPIRED
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert [(s["state"], s["detail"]) for s in seen] == [("stopped", "limited"), ("signin_expired", None)]
    assert "failing" not in seen[0]["text"] and "failing" not in seen[1]["text"]


def _failing_status(deployed, count=3):
    cell = json.loads((deployed / "cell.json").read_text())
    d = str(deployed)
    amdx._deploy_status_note(d, "turn_error", {"t": "2026-12-10T09:15:00Z", "text": ERR_2898})
    rec = {"count": count, "first": "2026-12-10T09:00:00Z", "last": "2026-12-10T09:15:00Z", "text": ERR_2898}
    amdx._deploy_status_note(d, "failing_turns", rec)
    amdx._deploy_set_state(d, cell, "running", "failing", amdx._deploy_failing_text(cell, rec))
    return cell, rec


def _at2898(*ts):
    import calendar
    return [amdx.cstream_local_time(calendar.timegm(time.strptime(t, "%Y-%m-%dT%H:%M:%SZ"))) for t in ts]


def test_2898_cell_status_says_failing_with_the_count_times_and_text(deployed, win, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)
    _failing_status(deployed)
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    out = capsys.readouterr().out.splitlines()
    at = _at2898("2026-12-10T09:00:00Z", "2026-12-10T09:15:00Z")
    (t1, z1), (t2, z2) = (a.rpartition(" (")[::2] for a in at)
    assert z1 == z2
    assert out[:3] == [
        f"The cell «reviewer» runs in «review-ring», but it is failing: its last 3 turns failed, the first at {t1} and "
        f"the last at {t2} ({z2[:-1]}).",
        f"The last error: «{ERR_2898}»",
        f"`{amdx.PROG} cell restart reviewer` tries again. If it keeps failing, tell «Dana», who set it up."]
    assert not any(x.startswith("last failed turn: ") for x in out)   # said once, in the state lines
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer", json=True))
    j = json.loads(capsys.readouterr().out)
    assert (j["state"], j["detail"]) == ("running", "failing")
    assert (j["turn_errors_consecutive"], j["turn_error_first"], j["turn_error_last"], j["turn_error_text"]) == (
        3, "2026-12-10T09:00:00Z", "2026-12-10T09:15:00Z", ERR_2898)
    assert j["messages_dropped"] == 0


def test_2898_no_definer_no_last_sentence():
    rec = {"count": 4, "first": "2026-12-10T09:00:00Z", "last": "2026-12-10T09:15:00Z", "text": "boom"}
    with_d = amdx._deploy_failing_text({"name": "c", "mesh_name": "m", "definer": "Dana"}, rec)
    assert with_d.endswith("`" + amdx.PROG + " cell restart c` tries again. If it keeps failing, tell «Dana», who set "
                                             "it up.")
    for cell in ({"name": "c", "mesh_name": "m"}, {"name": "c", "mesh_name": "m", "definer": ""},
                 {"name": "c", "mesh_name": "m", "definer": "\u200b "}):
        got = amdx._deploy_failing_text(cell, rec)
        assert got.splitlines()[2] == f"`{amdx.PROG} cell restart c` tries again." and "keeps failing" not in got
    assert "its last 4 turns failed," in with_d   # {n} follows the count


def test_2898_the_error_is_one_line_without_controls_and_cut_at_200():
    base = {"count": 3, "first": "2026-12-10T09:00:00Z", "last": "2026-12-10T09:15:00Z"}

    def err(text):
        line = amdx._deploy_failing_text({"name": "c"}, {**base, "text": text}).splitlines()[1]
        assert line.startswith("The last error: «") and line.endswith("»")   # nothing of ours after the »
        return line[len("The last error: «"):-1]
    assert err("bad\x1b[31m red\x07\x00 model\nsecond line\r\tend") == "bad[31m red model second line end"
    long = "x" * 250
    assert err(long) == "x" * 199 + "…" and len(err(long)) == 200
    assert err("y" * 200) == "y" * 200   # exactly 200: not cut
    assert len(amdx._deploy_failing_text({"name": "c"}, {**base, "text": "a\nb"}).splitlines()) == 3


def test_2898_both_times_share_one_zone_and_a_day_when_not_today(monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    try:
        import calendar
        now = calendar.timegm((2026, 12, 10, 12, 0, 0))
        t1, t2, tz = amdx._deploy_failing_times("2026-12-09T22:30:00Z", "2026-12-10T09:15:00Z", now)
        assert (t1, t2, tz) == ("9 Dec 23:30", "10:15", "UTC+1")
        # across a DST change both stay in the last one's zone (one zone for both)
        t1, t2, tz = amdx._deploy_failing_times("2026-10-24T09:00:00Z", "2026-10-26T09:00:00Z",
                                                calendar.timegm((2026, 10, 26, 10, 0, 0)))
        assert (t1, t2, tz) == ("24 Oct 10:00", "10:00", "UTC+1")
        text = amdx._deploy_failing_text({"name": "c"}, {"count": 3, "first": "2026-12-09T22:30:00Z",
                                                         "last": "2026-12-10T09:15:00Z", "text": "e"}, now)
        assert "the first at 9 Dec 23:30 and the last at 10:15 (UTC+1)." in text and text.count("UTC") == 1
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def test_2898_cell_status_json_has_the_fields_when_nothing_failed(deployed, win, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "running")
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer", json=True))
    j = json.loads(capsys.readouterr().out)
    assert {k: j[k] for k in ("turn_errors_consecutive", "turn_error_first", "turn_error_last", "turn_error_text",
                              "messages_dropped")} == {
        "turn_errors_consecutive": 0, "turn_error_first": None, "turn_error_last": None, "turn_error_text": None,
        "messages_dropped": 0}


def test_2898_the_count_survives_a_state_write_and_a_cleared_note_goes(deployed, win):
    cell, rec = _failing_status(deployed)
    amdx._deploy_set_state(str(deployed), cell, "stopped", "limited")
    assert _status(deployed)["failing_turns"] == rec
    amdx._deploy_status_note(str(deployed), "failing_turns", None)
    st = _status(deployed)
    assert "failing_turns" not in st and st["turn_error"]["text"] == ERR_2898


@pytest.mark.parametrize("n, text", [(0, None), (1, "1 message that was still waiting for it was deleted."),
                                     (2, "2 messages that were still waiting for it were deleted.")])
@pytest.mark.parametrize("at", ["start", "running"])
def test_the_number_of_kept_messages_that_went_with_the_cell_is_in_cell_status(deployed, win, monkeypatch, capsys, at,
                                                                               n, text):
    """§28.11: the server said that the cell is gone; its proxy deleted what waited and says how many it was."""
    evs = [{"ev": "kept_deleted", "code": "instance_revoked", "messages": n, "put_aside": False},
           {"ev": "mint_failed", "code": "instance_revoked"}]
    if at == "running":
        plog = _watcher_setup(monkeypatch)

        def drv(exe, d, **kw):
            with open(plog, "a") as f:
                f.write("".join(json.dumps(e) + "\n" for e in evs))
            end = time.monotonic() + 10
            while amdx.DEPLOY_LOG_REFUSED.format(code="instance_revoked") not in (deployed / "cell.log").read_text(
                    "utf-8") and time.monotonic() < end:
                time.sleep(0.05)
            return 0
        monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    else:
        log = deployed / "p.log"
        log.write_text("")
        _server(monkeypatch, {"state": "running", "hold": None})

        def start(*a):
            log.write_text("".join(json.dumps(e) + "\n" for e in evs))
            got = amdx._deploy_wait_mint(None, str(log), 0, timeout=1,
                                         on_event=lambda ev: amdx._deploy_kept_deleted_note(str(deployed), ev))
            return got, None
        monkeypatch.setattr(amdx, "_deploy_proxy_mint", start)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert (_status(deployed)["state"], _status(deployed)["detail"]) == ("stopped", "refused:instance_revoked")
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    out = capsys.readouterr().out.splitlines()
    assert out[1] == text if text else not any("still waiting" in x for x in out)
    amdx.cmd_cell_status(_ns(name="reviewer", json=True))
    assert json.loads(capsys.readouterr().out)["kept_messages_deleted"] == n


@pytest.mark.parametrize("ev", ["kept_damaged", "kept_rights"])
def test_a_store_that_was_put_aside_is_in_cell_status_for_7_days(deployed, win, monkeypatch, capsys, ev):
    """§28.11: the person is told, in every state, as long as the file put aside stays."""
    def shown():
        capsys.readouterr()
        amdx.cmd_cell_status(_ns(name="reviewer"))
        text = capsys.readouterr().out
        amdx.cmd_cell_status(_ns(name="reviewer", json=True))
        return "Ask them to send again" in text, json.loads(capsys.readouterr().out)["kept_messages_lost_at"]
    assert shown() == (False, None)
    amdx._deploy_kept_deleted_note(str(deployed), {"ev": ev, "file": "x.json.bad"})
    at = _status(deployed)["kept_lost"]["t"]
    cell = json.loads((deployed / "cell.json").read_text())
    for state in ("starting", "running", "stopped"):
        amdx._deploy_set_state(str(deployed), cell, state)
        assert shown() == (True, at)
    now = time.time()
    monkeypatch.setattr(amdx.time, "time", lambda: now + 7 * 86400 + 60)
    assert shown() == (False, None)
    amdx._deploy_set_state(str(deployed), cell, "stopped")
    assert "kept_lost" not in _status(deployed)


def test_the_start_passes_the_proxys_events_on(deployed, monkeypatch):
    """The real _deploy_proxy_mint, up to the wait."""
    seen = {}
    monkeypatch.setattr(amdx, "_deploy_start_proxy", lambda *a: object())
    monkeypatch.setattr(amdx, "_deploy_wait_mint", lambda *a, **k: seen.update(k) or "ok")
    amdx._deploy_proxy_mint(str(deployed), json.loads((deployed / "cell.json").read_text()), "e", "k")
    seen["on_event"]({"ev": "kept_deleted", "messages": 3})
    assert _status(deployed)["kept_deleted"]["count"] == 3


def test_2898_mesh_tools_down_keeps_the_dropped_count_for_cell_status(deployed, win, monkeypatch, capsys):
    text = amdx.CSTREAM_TEXT_MESH_TOOLS_DOWN.format(cell="reviewer", prog=amdx.PROG)

    def drv(exe, d, **kw):
        kw["on_status"](_st2898())
        kw["on_status"]({**_st2898("mesh_tools_down", meshDropped=2), "text": text})
        return amdx.CSTREAM_RC_MESH_TOOLS_DOWN
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert (st["state"], st["detail"], st["mesh_dropped"]["count"]) == ("stopped", "mesh_tools_down", 2)
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    out = capsys.readouterr().out.splitlines()
    assert out[:2] == [text, ("2 messages waiting for it were dropped because its mesh tools didn't start. Their "
                              "senders weren't told.")]
    amdx.cmd_cell_status(_ns(name="reviewer", json=True))
    assert json.loads(capsys.readouterr().out)["messages_dropped"] == 2
    assert amdx._deploy_mesh_dropped_text(1) == ("1 message waiting for it was dropped because its mesh tools didn't "
                                                 "start. Its sender wasn't told.")
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "installed")   # `cell restart`: that stop is over
    assert "mesh_dropped" not in _status(deployed)


CANARY_2898 = "CANARY-2898-model-error-7f3a"


def test_2898_a_failing_cell_sends_its_error_text_nowhere(deployed, win, reg, monkeypatch):
    """With a failing cell, nothing that goes to the registry (the state hook, any registry call)
    or toward the proxy and its peers (the control channel deploy writes to) carries the error text; it stays in the
    cell's own status.json and log."""
    sent, opened = [], []
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: (sent.append((m, p)), None)[1])
    real_open = amdx.urllib.request.urlopen
    monkeypatch.setattr(amdx.urllib.request, "urlopen",
                        lambda req, *a, **k: (opened.append((getattr(req, "full_url", req), getattr(req, "data", None))),
                                              real_open(req, *a, **k))[1])
    n_calls = len(reg.calls)
    err = f"There's an issue with the selected model ({CANARY_2898})."
    seen_kw = {}

    def drv(exe, d, **kw):
        seen_kw.update(kw)
        on = kw["on_status"]
        on(_st2898())
        for i in range(1, 5):
            on({**_st2898(turns=i, errors=i, row=i), "turnError": err})
        return 75
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st = _status(deployed)
    assert st["detail"] == "failing" and CANARY_2898 in st["failing_turns"]["text"]   # locally, it is there
    assert seen_kw.get("on_report") is None   # no receipt path from deploy's driver to a sender
    assert ("running", "failing") in win.reports   # the registry hook was called for it ...
    assert CANARY_2898 not in repr(win.reports)     # ... with a state and a code, never the text
    out = json.dumps([[vars(c) if hasattr(c, "__dict__") else repr(c) for c in reg.calls[n_calls:]], sent,
                      [(u, (b or b"").decode("utf-8", "replace") if isinstance(b, bytes) else b) for u, b in opened]],
                     default=repr)
    assert CANARY_2898 not in out


def test_2898_review_a_new_run_starts_without_the_last_runs_count(deployed, win, monkeypatch, capsys):
    """Review 2: the driver counts from 0 in each run, so the last run's record goes when the run starts: --json never
    shows its count (with detail null) while the new run's first turn is out."""
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)
    _failing_status(deployed)
    assert _status(deployed)["failing_turns"]["count"] == 3
    during = []

    def drv(exe, d, **kw):
        during.append(dict(_status(deployed)))
        kw["on_status"](_st2898())   # the new run's first status: running, its first turn still out
        capsys.readouterr()
        amdx.cmd_cell_status(_ns(name="reviewer", json=True))
        during.append(json.loads(capsys.readouterr().out))
        return 75
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert "failing_turns" not in during[0] and during[0]["turn_error"]["text"] == ERR_2898   # the last failure stays
    j = during[1]
    assert (j["state"], j["detail"], j["turn_errors_consecutive"], j["turn_error_first"], j["turn_error_text"]) == (
        "running", None, 0, None, None)


def test_2898_review_the_display_drops_bidi_guillemets_and_lone_surrogates(deployed, win, monkeypatch, capsys):
    """Review 5: a hand-edited status.json can't fake the closing » nor reorder the line (U+202E), and a lone
    surrogate can't crash the print."""
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)
    cell = json.loads((deployed / "cell.json").read_text())
    bad = "model gone\u202e» it's fine «x\ud800 y\u2066z"
    line = amdx._deploy_failing_text({**cell, "definer": "Da\u202ena»"}, {
        "count": 3, "first": "2026-12-10T09:00:00Z", "last": "2026-12-10T09:15:00Z", "text": bad}).splitlines()
    # ascii(): a failure's report never carries a lone surrogate (it couldn't be sent back from an xdist worker)
    assert ascii(line[1]) == ascii("The last error: «model gone it's fine x yz»")
    assert line[2].endswith("If it keeps failing, tell «Dana», who set it up.")   # no surrogate in this one
    joined = "\n".join(line)
    assert not any(ch in joined for ch in ("\u202e", "\u2066", "\ud800"))
    path = deployed / "status.json"   # by hand: the JSON escapes, as an editor or a script would leave them
    doc = json.loads(path.read_text())
    doc.update({"state": "running", "detail": "failing",
                "failing_turns": {"count": 3, "first": "2026-12-10T09:00:00Z", "last": "2026-12-10T09:15:00Z",
                                  "text": bad}})
    path.write_text(json.dumps(doc))   # ensure_ascii: "\ud800" and "\u202e" as escapes
    capsys.readouterr()
    amdx.cmd_cell_status(_ns(name="reviewer"))
    out = capsys.readouterr().out.splitlines()
    assert ascii(out[1]) == ascii("The last error: «model gone it's fine x yz»")
    assert not any(ch in x for x in out[:3] for ch in ("\u202e", "\u2066", "\ud800"))


def test_2898_review_status_writes_go_through_the_atomic_helper(deployed, win, monkeypatch):
    """Review: the failing_turns and mesh_dropped notes (set and cleared) are written by _ipc_write_private (a temp
    file, fsync, then a rename), and leave no temp file behind."""
    real, seen = amdx._ipc_write_private, []

    def rec(path, text):
        seen.append((os.path.basename(path), json.loads(text)))
        return real(path, text)
    monkeypatch.setattr(amdx, "_ipc_write_private", rec)
    d = str(deployed)
    ft = {"count": 3, "first": "2026-12-10T09:00:00Z", "last": "2026-12-10T09:15:00Z", "text": ERR_2898}
    amdx._deploy_status_note(d, "failing_turns", ft)
    amdx._deploy_status_note(d, "mesh_dropped", {"count": 2, "t": "2026-12-10T09:15:00Z"})
    amdx._deploy_status_note(d, "failing_turns", None)
    assert [(n, doc.get("failing_turns"), doc.get("mesh_dropped", {}).get("count")) for n, doc in seen] == [
        ("status.json", ft, None), ("status.json", ft, 2), ("status.json", None, 2)]
    assert _status(deployed) == seen[-1][1]
    assert not [p for p in deployed.iterdir() if p.name.endswith(".tmp")]


def test_2898_review_a_new_run_doesnt_say_the_last_runs_failing_lines(deployed, win, monkeypatch, capsys):
    """Delta review: with the count cleared at the run's start, the state goes with it (through the atomic helper):
    until the driver's first update `cell status` says plain running, and --json has no detail "failing"."""
    monkeypatch.setattr(amdx, "_deploy_same_proc", lambda rec: True)
    cell, _rec = _failing_status(deployed)
    assert (_status(deployed)["state"], _status(deployed)["detail"]) == ("running", "failing")
    real, writes, during = amdx._ipc_write_private, [], []
    monkeypatch.setattr(amdx, "_ipc_write_private", lambda p, t: (writes.append(json.loads(t)), real(p, t))[1])

    def drv(exe, d, **kw):   # before the driver's first status
        st = _status(deployed)
        capsys.readouterr()
        amdx.cmd_cell_status(_ns(name="reviewer"))
        line = capsys.readouterr().out.splitlines()[0]
        amdx.cmd_cell_status(_ns(name="reviewer", json=True))
        during.append((st, line, json.loads(capsys.readouterr().out)))
        return 75
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    st, line, j = during[0]
    assert (st["state"], st["detail"], "failing_turns" in st) == ("running", None, False)
    assert st["text"] == line == amdx._deploy_state_text(cell, "running", None)
    assert "failing" not in line
    assert (j["state"], j["detail"], j["turn_errors_consecutive"]) == ("running", None, 0)
    assert any(w.get("state") == "running" and w.get("detail") is None and "failing_turns" not in w for w in writes)


# ---- a launch profile's 401 (item 6 of the unattended list): never a dead end ---------------------------------------
@pytest.mark.parametrize("state, detail", [("signin_expired", None), ("stopped", "model_access")])
def test_a_profile_cell_starts_again_after_a_refused_model_access(deployed, win, monkeypatch, state, detail):
    """signin_expired: what an earlier a4sx wrote for a profile cell. The next start goes on, also after a reboot."""
    _profile_cell(deployed)
    amdx._deploy_set_state(str(deployed), json.loads((deployed / "cell.json").read_text()), state, detail)
    calls = []
    monkeypatch.setattr(amdx, "_deploy_auth", lambda *a: {"ANTHROPIC_BASE_URL": "u", "ANTHROPIC_AUTH_TOKEN": "t"})
    monkeypatch.setattr(amdx, "claude_stream_run", lambda *a, **k: calls.append(1) or k["on_status"]({"state": "idle"})
                        or 9, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    assert amdx.cmd_cell_run(_ns(name="reviewer")) == 9
    assert calls == [1] and _status(deployed)["state"] == "running"


@pytest.mark.parametrize("cmd", ["restart", "signin"])
@pytest.mark.parametrize("state, detail", [("signin_expired", None), ("stopped", "model_access")])
def test_restart_and_signin_free_a_held_profile_cell(deployed, win, monkeypatch, cmd, state, detail):
    _profile_cell(deployed)
    amdx._deploy_set_state(str(deployed), json.loads((deployed / "cell.json").read_text()), state, detail)
    amdx._deploy_retry_bump(str(deployed))
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    win.steps.clear()
    assert getattr(amdx, f"cmd_cell_{cmd}")(_ns(name="reviewer")) == 0
    assert _status(deployed)["state"] == "installed" and win.steps[-1] == "restart" and "signin" not in win.steps
    assert not (deployed / amdx.DEPLOY_RETRY_FILE).exists()


def test_a_restart_doesnt_free_a_claude_sign_in_that_ran_out(deployed, win, monkeypatch):
    amdx._deploy_set_state(str(deployed), json.loads((deployed / "cell.json").read_text()), "signin_expired")
    monkeypatch.setattr(amdx, "_deploy_control_send", lambda d, m, p: None)
    amdx.cmd_cell_restart(_ns(name="reviewer"))
    assert _status(deployed)["state"] == "signin_expired"


def test_the_refused_model_access_is_in_the_status_and_quiet_while_held(deployed, win, monkeypatch, capsys):
    _profile_cell(deployed)
    held = amdx.CSTREAM_TEXT_ACCESS_HELD.format(cell="reviewer", prog=amdx.PROG)
    seen = []

    def drv(exe, d, **kw):
        kw["on_status"]({"state": "access_wait", "text": "waits", "turnErrors": 1, "turnError": "API Error: 401 x"})
        seen.append(_status(deployed))
        for _ in range(5):
            kw["on_status"]({"state": "access_held", "text": held, "turnErrors": 1, "turnError": "API Error: 401 x"})
        seen.append(_status(deployed))
        return 9
    monkeypatch.setattr(amdx, "_deploy_auth", lambda *a: {"ANTHROPIC_BASE_URL": "u", "ANTHROPIC_AUTH_TOKEN": "t"})
    monkeypatch.setattr(amdx, "claude_stream_run", drv, raising=False)
    _server(monkeypatch, {"state": "running", "hold": None})
    win.events.clear()
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert [(s["state"], s["detail"]) for s in seen] == [("running", "access_wait"), ("stopped", "model_access")]
    assert seen[1]["text"] == held and seen[1]["turn_error"]["text"] == "API Error: 401 x"
    assert [e[0] for e in win.events].count("stopped") == 1
    assert amdx._deploy_state_text({"name": "reviewer"}, "stopped", "model_access") == held
    capsys.readouterr()
    assert amdx.cmd_cell_status(_ns(name="reviewer", json=False)) == 0
    out = capsys.readouterr().out
    assert held in out and "API Error: 401 x" in out


def _busy(monkeypatch, name, times):
    """Another process replaces the file right now: Windows refuses to open it for that moment (`times` opens)."""
    real, left = os.open, [times]

    def opn(path, *a, **k):
        if os.path.basename(str(path)) == name and left[0] > 0 and not (a and a[0] & os.O_CREAT):
            left[0] -= 1
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *a, **k)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    if os.name != "nt" and "XDG_STATE_HOME" in os.environ:
        monkeypatch.setenv("LOCALAPPDATA", os.environ["XDG_STATE_HOME"])
    monkeypatch.setattr(amdx.os, "open", opn)
    return left


def test_cell_status_waits_for_a_status_file_that_is_being_replaced(deployed, win, monkeypatch, capsys):
    """Read as "not there" it said "installed" for a cell that was declined."""
    amdx._deploy_set_state(str(deployed), json.loads((deployed / "cell.json").read_text()), "declined")
    capsys.readouterr()
    left = _busy(monkeypatch, "status.json", 3)
    assert amdx.cmd_cell_status(_ns(name="reviewer", json=True)) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "declined" and left == [0]


def test_a_declined_cell_stays_held_while_its_status_file_is_being_replaced(deployed, win, monkeypatch):
    cell = json.loads((deployed / "cell.json").read_text())
    amdx._deploy_set_state(str(deployed), cell, "declined")
    _busy(monkeypatch, "status.json", 3)
    assert amdx._deploy_held_quietly(str(deployed), cell) is True


def test_a_note_never_replaces_a_status_file_it_could_not_read(deployed, win, monkeypatch):
    """The note would be all that's left: the cell's state and its last failed turn gone."""
    amdx._deploy_set_state(str(deployed), json.loads((deployed / "cell.json").read_text()), "declined")
    before = (deployed / "status.json").read_bytes()
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    with monkeypatch.context() as m:
        _busy(m, "status.json", 10**6)
        amdx._deploy_status_note(str(deployed), "turn_error", {"t": "x", "text": "y"})
    assert (deployed / "status.json").read_bytes() == before
    (deployed / "status.json").unlink()   # no file at all: written as before
    amdx._deploy_status_note(str(deployed), "turn_error", {"t": "x", "text": "y"})
    assert json.loads((deployed / "status.json").read_text()) == {"turn_error": {"t": "x", "text": "y"}}
