"""M2b-2 (W3 sign-in): `a4sx login` and `a4sx logout` of the Go a4sx CLI against cli/amdx.py, byte for byte.

As tests/test_cli_go_m2b_parity.py: both CLIs run in one isolated environment (tests/cli_contract), against the same
loopback stub registry, and must agree on the exit status, stdout, stderr, the HTTP calls (method, path, sign-in,
body) and the files each leaves (the sign-in store: `session` and `amdx.json`, their text and their modes). No real
server is ever reached and no browser is ever opened (A4SX_NO_BROWSER, or an SSH session, or --no-browser).
"""
from __future__ import annotations

import json
import os
import pathlib
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import time

import pytest

from tests.cli_contract import IsolatedCliEnv, StubRegistryServer
from tests.cli_contract.env import CliResult, read_proc_start
from tests.test_cli_go_m2b_parity import go_cli, py_cli  # noqa: F401  (the module's two CLIs)

SESSION_TOK = "ge_sess_" + "s" * 40
NEW_TOK = "ge_sess_" + "n" * 40
LIB_KEY = "ge_read_" + "k" * 52
ROUTER_TOK = "ge_tok_" + "r" * 40
IID_1 = "ins_" + "7" * 32
MESH_1 = "msh_" + "0" * 31 + "1"


@pytest.fixture
def env(tmp_path):
    with IsolatedCliEnv(tmp_path) as e:
        yield e


def _cfg_root(e) -> pathlib.Path:
    """The CLI's config root in `e`: home/.config, wherever XDG_CONFIG_HOME points."""
    return e.home / ".config"


def _cfg(e) -> pathlib.Path:
    return _cfg_root(e) / "a4sx"


def _old(e) -> pathlib.Path:
    return _cfg_root(e) / "agent-mdx"


def _files(e) -> dict:
    """The sign-in store as it is now: every file in the config dirs (text and mode), and the dirs' modes."""
    out = {}
    root = _cfg_root(e)
    for d in (_cfg(e), _old(e)):
        if not d.exists():
            continue
        out[str(d)] = ("dir", stat.S_IMODE(d.stat().st_mode) if os.name != "nt" else 0)
        for p in sorted(d.iterdir()):
            if p.is_dir():
                out[p.name] = ("dir",)
                continue
            mode = stat.S_IMODE(p.lstat().st_mode) if os.name != "nt" else 0
            # the migration marker says when and by which version: only that it is there, and its mode
            body = b"<marker>" if p.name == ".migrated-from-agent-mdx" else p.read_bytes()
            out[str(pathlib.Path(".config") / p.relative_to(root))] = (body, mode)
    return out


def _reset(e, files: dict | None = None):
    """The config dirs as `files` says: {relative path below home: text}; a value of None makes a folder."""
    for d in (_cfg(e), _old(e)):
        shutil.rmtree(d, ignore_errors=True)
    root = _cfg_root(e)
    for rel, text in (files or {}).items():
        p = (root / rel[len(".config/"):]) if rel.startswith(".config/") else (e.home / rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        if text is None:
            p.mkdir()
        else:
            p.write_text(text, encoding="utf-8")
            if os.name != "nt":
                os.chmod(p, 0o600)


def _run(e, argv, args, extra=None, stdin=None) -> CliResult:
    if hasattr(argv, "run") and stdin is None:
        return argv.run(e, args, extra)
    cmd = argv.argv if hasattr(argv, "argv") else argv
    t0 = time.monotonic()
    r = subprocess.run(cmd + args, capture_output=True, env=e.build_env(extra), cwd=str(e.workdir), timeout=120,
                       stdin=subprocess.DEVNULL if stdin is None else stdin)
    return CliResult(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"),
                     cmd + args, time.monotonic() - t0)


def _same(e, py_cli, go_cli, reg, args, extra=None, files=None, setup=None, runner=None):
    """Run args with both CLIs from the same start (the config dirs as `files`, then `setup`); compare what they
    print, the calls they make and the files they leave."""
    runner = runner or _run
    calls = []
    results = []
    for cli in (py_cli, go_cli):
        _reset(e, files)
        if setup:
            setup()
        n0 = len(reg.snapshot_calls()) if reg else 0
        r = runner(e, cli, args, extra)
        got = reg.snapshot_calls()[n0:] if reg else []
        calls.append([(c.method, c.path, c.auth, c.body) for c in got])
        results.append((r.returncode, r.stdout, r.stderr, _files(e)))
    (prc, pout, perr, pfiles), (grc, gout, gerr, gfiles) = results
    assert (grc, gout, gerr) == (prc, pout, perr), args
    assert calls[1] == calls[0], args
    assert gfiles == pfiles, args
    return results[0]


START = {"code": "c-1", "login_url": "http://127.0.0.1:9/device?c=1", "short_url": "http://127.0.0.1:9/d/AB",
         "user_code": "ABCD-EFGH", "verification_url": "http://127.0.0.1:9/device", "expires_in": 600}


class Flow:
    """A stub's device flow: start answers `starts` in turn, poll answers `polls` in turn (the last one repeats);
    reset() before each CLI's run."""

    def __init__(self, reg, polls, starts=None, me=(200, {"email": "a@example.test"}), ensure=(200, {"ok": True})):
        self.polls, self.starts = polls, starts or [(200, START)]
        self.i = self.j = 0
        reg.on("POST", r"/auth/cli/start", self._start)
        reg.on("GET", r"/auth/cli/poll\?code=.*", self._poll)
        reg.on("GET", r"/accounts/me", lambda _r: me)
        reg.on("POST", r"/library/ensure", lambda _r: ensure)

    def reset(self):
        self.i = self.j = 0

    def _start(self, _req):
        r = self.starts[min(self.i, len(self.starts) - 1)]
        self.i += 1
        return r

    def _poll(self, _req):
        r = self.polls[min(self.j, len(self.polls) - 1)]
        self.j += 1
        return r


def _base(reg):
    return {"A4SX_BASE": reg.base}


# -- login --token ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("answer", [(200, {"email": "a@example.test"}), (401, {"error": {"code": "auth_invalid"}})])
def test_login_token(env, py_cli, go_cli, answer):
    with StubRegistryServer() as reg:
        reg.on("GET", r"/accounts/me", answer)
        _same(env, py_cli, go_cli, reg, ["login", "--token", "  " + NEW_TOK + " "], _base(reg))
        # a stored sign-in for another server is replaced (and amdx.json names this one)
        _same(env, py_cli, go_cli, reg, ["login", "--tok", NEW_TOK, "--base", reg.base], None,
              files={".config/a4sx/session": SESSION_TOK, ".config/a4sx/amdx.json": '{"base": "elsewhere.example"}'})


def test_login_token_offline_and_bad_base(env, py_cli, go_cli):
    _same(env, py_cli, go_cli, None, ["login", "--token", NEW_TOK], {"A4SX_BASE": env.closed_port.host_port})
    for b in ("user@host", "ftp://x", "a..b", "h:99999"):
        _same(env, py_cli, go_cli, None, ["login", "--token", NEW_TOK, "--base", b])
        _same(env, py_cli, go_cli, None, ["login"], {"A4SX_BASE": b})


# -- the device flow ----------------------------------------------------------------------------------------------

APPROVED = (200, {"session": NEW_TOK})
PENDING = (200, {"status": "pending"})


@pytest.mark.parametrize("case", ["first", "new_account", "after_polls", "expired_then_ok", "email_pending",
                                  "ensure_fails", "ensure_401", "start_fails", "start_legacy", "start_503",
                                  "timed_out"])
def test_login_device_flow(env, py_cli, go_cli, case):
    with StubRegistryServer() as reg:
        polls, starts, ensure, me = [APPROVED], None, (200, {}), (200, {"email": "a@example.test"})
        if case == "new_account":
            polls = [(200, {"session": NEW_TOK, "new_account": True, "hint": "use Google next time ✓"})]
        elif case == "after_polls":
            polls = [PENDING, (202, {"status": "pending"}), APPROVED]
        elif case == "expired_then_ok":
            polls = [(404, {"error": {"code": "not_found"}}), APPROVED]
            starts = [(200, START), (201, {**START, "code": "c-2", "user_code": "WXYZ-1234", "short_url": None})]
        elif case == "email_pending":
            me = (200, {"email_verification_pending": True})
        elif case == "ensure_fails":
            ensure = (500, {"oops": "ü" * 400})
        elif case == "ensure_401":
            ensure = (401, {"error": {"code": "auth_invalid", "message": "Token expired."}})
        elif case == "start_fails":
            starts = [(400, {"error": {"code": "bad_provider", "message": "no such provider"}})]
        elif case == "start_legacy":
            starts = [(409, {"error": "legacy_code", "reason": "flat"})]
        elif case == "start_503":
            starts = [(503, {"error": {"code": "warming", "details": {"retry_after_s": "1"}}}), (200, START)]
        elif case == "timed_out":
            starts = [(200, {**START, "expires_in": 0})]
        flow = Flow(reg, polls, starts, me=me, ensure=ensure)
        args = ["login"] + (["--provider", "github"] if case in ("start_fails", "first") else [])
        _same(env, py_cli, go_cli, reg, args, _base(reg), setup=flow.reset)


def test_login_offline(env, py_cli, go_cli):
    _same(env, py_cli, go_cli, None, ["login"], {"A4SX_BASE": env.closed_port.host_port})


@pytest.mark.parametrize("extra,args", [
    ({"A4SX_NO_BROWSER": None}, ["login", "--no-browser"]),
    ({"A4SX_NO_BROWSER": None, "SSH_CONNECTION": "10.0.0.1 22 10.0.0.2 22"}, ["login"]),
    ({}, ["login"]),
])
def test_login_no_browser_reasons(env, py_cli, go_cli, extra, args):
    with StubRegistryServer() as reg:
        flow = Flow(reg, [APPROVED], [(200, {k: v for k, v in START.items() if k != "verification_url"})])
        _same(env, py_cli, go_cli, reg, args, {**_base(reg), **extra}, setup=flow.reset)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the display rule is Linux's")
def test_login_no_display(env, py_cli, go_cli):
    """No A4SX_NO_BROWSER, no SSH: on Linux without a display (or WSL without wslview: PATH is empty here) the reason
    is said; nothing is opened."""
    def _subproc(e, cli, args, extra=None):
        return _run(e, cli.argv if hasattr(cli, "argv") else cli, args, extra)

    with StubRegistryServer() as reg:
        flow = Flow(reg, [APPROVED])
        _same(env, py_cli, go_cli, reg, ["login"], {**_base(reg), "A4SX_NO_BROWSER": None, "DISPLAY": None,
                                                     "WAYLAND_DISPLAY": None}, setup=flow.reset, runner=_subproc)


# -- login with a cell running here (#2309 F3) --------------------------------------------------------------------

def _registry_dir(island: str) -> pathlib.Path:
    uid = os.getuid()
    run = pathlib.Path(f"/run/user/{uid}")
    if run.is_dir() and os.access(run, os.W_OK):
        return run / "a4sx-mesh" / island
    return pathlib.Path(f"/tmp/a4sx-mesh-{uid}") / island


@pytest.fixture
def running_cell(env):
    """A fake cell proxy running here: a sleeper whose argv says `--mesh-cell <iid> --mesh-tier reduced`, listed in
    a fresh island's registry (its own name, removed afterwards)."""
    if not sys.platform.startswith("linux"):
        pytest.skip("the fake proxy's registry entry is written the Linux way")
    island = "logintest-" + secrets.token_hex(6)
    reg_dir = _registry_dir(island)
    reg_dir.parent.mkdir(mode=0o700, exist_ok=True)
    reg_dir.mkdir(mode=0o700)
    p = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(120)", "--mesh-cell", IID_1,
                          "--mesh-tier", "reduced", "--harness-kind", "codex"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        start = None
        for _ in range(100):
            start = read_proc_start(p.pid)
            if start:
                break
            time.sleep(0.02)
        entry = reg_dir / "proxy-1.json"
        entry.write_text(json.dumps({"pid": p.pid, "proc_start": start, "name": "reviewer"}), encoding="utf-8")
        os.chmod(entry, 0o600)
        yield {".config/a4sx/config.json": json.dumps({"ipc": {"island": island}})}
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(reg_dir, ignore_errors=True)


def _pty_runner(answer: bytes | None):
    """Run with stdin and stderr on a terminal (echo off), the answer typed ahead (None: the input ends)."""
    import pty
    import termios

    def run(e, argv, args, extra=None):
        cmd = argv.argv if hasattr(argv, "argv") else argv
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        t0 = time.monotonic()
        p = subprocess.Popen(cmd + args, stdin=slave, stdout=subprocess.PIPE, stderr=slave, env=e.build_env(extra),
                             cwd=str(e.workdir))
        os.close(slave)
        if answer is None:
            os.write(master, b"\x04")   # ^D: the end of the input
        else:
            os.write(master, answer)
        err = b""
        while True:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            err += chunk
        out = p.stdout.read()
        rc = p.wait(timeout=60)
        os.close(master)
        return CliResult(rc, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), cmd + args,
                         time.monotonic() - t0)
    return run


@pytest.mark.parametrize("how", ["no_terminal", "yes", "no", "eof", "flag_yes"])
def test_login_with_a_cell_running(env, py_cli, go_cli, running_cell, how):
    with StubRegistryServer() as reg:
        reg.on("GET", r"/accounts/me", (200, {"email": "a@example.test"}))
        args = ["login", "--token", NEW_TOK] + (["-y"] if how == "flag_yes" else [])
        runner = {"yes": _pty_runner(b"yes\n"), "no": _pty_runner(b"n\n"), "eof": _pty_runner(None),
                  "flag_yes": _pty_runner(b"n\n")}.get(how)
        rc, _out, err, files = _same(env, py_cli, go_cli, reg, args, _base(reg), files=running_cell, runner=runner)
        stored = ".config/a4sx/session" in {k.replace(os.sep, "/") for k in files}
        assert "reviewer" in err
        assert ("Go on?" in err) == (how in ("yes", "no", "eof"))
        assert (rc, stored) == ((1, False) if how in ("no", "eof") else (0, True))
        assert ("note: " in err) == (how in ("no_terminal", "flag_yes"))
        # a sign-in already stored: nothing is asked, nothing said
        _same(env, py_cli, go_cli, reg, args, _base(reg), files={**running_cell, ".config/a4sx/apikey": "x"},
              runner=runner)


# -- logout -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("tok", [SESSION_TOK, LIB_KEY])
@pytest.mark.parametrize("answer", [(200, {}), (401, {"error": {"code": "auth_invalid"}}), (500, {"x": 1})])
def test_logout_signed_in(env, py_cli, go_cli, tok, answer):
    with StubRegistryServer() as reg:
        reg.on("POST", r"/auth/logout", answer)
        reg.on("POST", r"/library/keys/self/revoke", answer)
        _same(env, py_cli, go_cli, reg, ["logout"], None,
              files={".config/a4sx/session": tok + "\n", ".config/a4sx/amdx.json": json.dumps({"base": reg.base})})


def test_logout_offline_and_states(env, py_cli, go_cli):
    _same(env, py_cli, go_cli, None, ["logout"], {"A4SX_BASE": env.closed_port.host_port},
          files={".config/a4sx/session": SESSION_TOK})
    _same(env, py_cli, go_cli, None, ["logout"])                                       # not signed in
    _same(env, py_cli, go_cli, None, ["logout"], files={".config/a4sx/session": None})  # a folder there
    _same(env, py_cli, go_cli, None, ["logout"], files={".config/a4sx/session": "  \n"})  # empty: removed
    _same(env, py_cli, go_cli, None, ["logout"], {"A4SX_SESSION": SESSION_TOK})          # the env note
    _same(env, py_cli, go_cli, None, ["logout"], files={".config/a4sx/session": SESSION_TOK,
                                                        ".config/a4sx/amdx.json": '{"base": "user@host"}'})
    _same(env, py_cli, go_cli, None, ["logout"], {"A4SX_BASE": env.closed_port.host_port},
          files={".config/a4sx/session": SESSION_TOK, ".config/a4sx/amdx.json": None})   # amdx.json a folder


#: the old config dir is marked as copied already: the copy of ~/.config/agent-mdx into ~/.config/a4sx that the Python
#: CLI makes when it starts is a step of its own (not part of logout, and not in the Go build)
MIGRATED = {".config/a4sx/.migrated-from-agent-mdx": "x"}


def test_logout_all(env, py_cli, go_cli):
    with StubRegistryServer() as reg:
        reg.on("POST", r"/auth/logout", (200, {}))
        reg.on("POST", r"/library/keys/self/revoke", (401, {"error": {"code": "auth_invalid"}}))
        files = {".config/a4sx/session": SESSION_TOK, ".config/a4sx/amdx.json": json.dumps({"base": reg.base}),
                 ".config/a4sx/apikey": "sk-own-provider-key\n", ".config/a4sx/apikey.for": "openrouter\n",
                 ".config/agent-mdx/session": SESSION_TOK, ".config/agent-mdx/apikey": LIB_KEY, **MIGRATED}
        _same(env, py_cli, go_cli, reg, ["logout", "--all"], None, files=files)
        _same(env, py_cli, go_cli, reg, ["logout", "--al"], None,
              files={".config/a4sx/apikey": ROUTER_TOK, ".config/agent-mdx/apikey": "", **MIGRATED})
        _same(env, py_cli, go_cli, reg, ["logout", "--all"], None,
              files={".config/a4sx/apikey": "own", ".config/a4sx/apikey.for": "*"})
        _same(env, py_cli, go_cli, reg, ["logout", "--all"], {"A4SX_BASE": env.closed_port.host_port},
              files={".config/agent-mdx/session": SESSION_TOK, **MIGRATED})


@pytest.mark.parametrize("args", [["login", "--bogus"], ["login", "--token"], ["logout", "extra"],
                                  ["logout", "--all=1"]])
def test_usage_errors_exit_2(env, go_cli, args):
    g = _run(env, go_cli, args)
    assert g.returncode == 2 and ": error: " in g.stderr and g.stdout == ""


# -- the config copy and the legacy base, before every command (amdx main) -----------------------------------------

def test_old_config_dir_is_copied_first(env, py_cli, go_cli):
    """Only ~/.config/agent-mdx: both copy it to ~/.config/a4sx first (the old dir untouched), so logout ends and
    removes the copy, login stores the new sign-in there; no marker planted here."""
    with StubRegistryServer() as reg:
        reg.on("POST", r"/auth/logout", (200, {}))
        reg.on("GET", r"/accounts/me", (200, {"email": "a@example.test"}))
        old = {".config/agent-mdx/session": SESSION_TOK, ".config/agent-mdx/amdx.json": json.dumps({"base": reg.base}),
               ".config/agent-mdx/apikey": "sk-own\n"}
        _same(env, py_cli, go_cli, reg, ["logout"], None, files=old)
        _same(env, py_cli, go_cli, reg, ["logout", "--all"], None, files=old)
        _same(env, py_cli, go_cli, reg, ["login", "--token", NEW_TOK], _base(reg), files=old)
        # both dirs, unmarked: what the new one lacks is copied in, nothing overwritten
        _same(env, py_cli, go_cli, reg, ["logout", "--all"], None,
              files={**old, ".config/a4sx/amdx.json": json.dumps({"base": reg.base})})
        # copied even before a usage error (argparse's usage lines aren't in the Go build: the files and the first line)
        seen = []
        for cli in (py_cli, go_cli):
            _reset(env, old)
            r = _run(env, cli, ["logout", "--bogus"])
            seen.append((r.returncode, r.stderr.splitlines()[0], _files(env)))
        assert seen[0] == seen[1] and seen[0][0] == 2


@pytest.mark.parametrize("base", ["agent-mdx.uleak.de", "https://AGENT-MDX.uleak.de/", "x.agent-mdx.uleak.de"])
def test_legacy_base_is_rewritten_first(env, py_cli, go_cli, base):
    """A stored base of exactly the old apex becomes the public domain before anything is sent (no call here: the
    stored sign-in is empty, or only an own provider key is removed)."""
    lib = json.dumps({"base": base, "other": ["ü", 1.5]})
    _same(env, py_cli, go_cli, None, ["logout"], files={".config/a4sx/session": "  \n", ".config/a4sx/amdx.json": lib})
    _same(env, py_cli, go_cli, None, ["logout", "--all"],
          files={".config/a4sx/amdx.json": lib, ".config/a4sx/apikey": "sk-own", **MIGRATED})


# -- the sign-in file is private from the moment it exists -------------------------------------

@pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("strace"), reason="strace on Linux")
def test_session_file_is_created_private(env, go_cli, tmp_path):
    """With umask 0, every create of the sign-in file (or of its temp file) asks for 0600 itself: never created
    wider and tightened afterwards. Read from the system calls the Go binary makes."""
    with StubRegistryServer() as reg:
        reg.on("GET", r"/accounts/me", (200, {"email": "a@example.test"}))
        log = tmp_path / "strace.log"
        cmd = " ".join(shlex.quote(x) for x in [shutil.which("strace"), "-f", "-qq", "-e", "trace=open,openat,creat",
                                                 "-o", str(log)] + go_cli + ["login", "--token", NEW_TOK])
        r = subprocess.run(["/bin/sh", "-c", "umask 000; exec " + cmd], capture_output=True,
                           env=env.build_env(_base(reg)), cwd=str(env.workdir), timeout=60)
        assert r.returncode == 0, r.stderr
        cfg = str(_cfg(env))
        creates = [ln for ln in log.read_text().splitlines()
                   if cfg + "/session" in ln and "O_CREAT" in ln]
        assert creates, log.read_text()[-2000:]
        for ln in creates:
            assert ln.rstrip().split(",")[-1].split(")")[0].strip() == "0600", ln
        assert stat.S_IMODE((_cfg(env) / "session").stat().st_mode) == 0o600
