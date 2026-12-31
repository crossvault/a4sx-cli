"""RENAME-PLAN 2.4 `feat/cli-newname`: the CLI is `a4sx` (CLI_NAME), `amdx` keeps working.

Covers: the one-time config copy ~/.config/agent-mdx -> ~/.config/a4sx (copy once, never delete,
idempotent, modes, fallback), the env chain (A4SX_* -> AGENT_MDX_*, A4SX_* -> AMDX_*),
the --agent-mdx-* alias flags, argv[0] naming, self-update from both served paths (identical bytes),
the exact-value stored-base rewrite, the once-a-day rename notice, the UI mirror of the constants,
and the installer on a scratch HOME (no network: `curl` is a local stub).

Every test runs against a scratch HOME (tests/conftest.py gives test_cli_* modules one; the
migration tests pass explicit dirs under tmp_path as well).
"""
from __future__ import annotations

import asyncio
import contextlib
from tests._builders import load_python_module
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import time
import types

import pytest
from tests._netguard import guarded_env

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"

amdx = load_python_module(CLI_FILE, "amdx_cli_newname", cache=False)

_CHAIN_VARS = [f"{p}{x}" for p in ("A4SX_", "AGENT_MDX_", "AMDX_")
               for x in ("SESSION", "BASE", "API_KEY", "UPSTREAM_KEY", "DEFAULT_HEADERS", "DEFAULT_MODEL",
                         "FLEET_ROUTER_HOSTS", "HINTS", "NO_BROWSER")]


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    for v in _CHAIN_VARS:
        monkeypatch.delenv(v, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    amdx._set_prog(amdx.CLI_NAME)
    yield home
    amdx._set_prog(amdx.CLI_NAME)


def _mode(p: pathlib.Path) -> int:
    return stat.S_IMODE(p.lstat().st_mode)


# ---- the constants -----------------------------------------------------------------------------

def test_name_constants():
    assert amdx.CLI_NAME == "a4sx" and amdx.LEGACY_CLI_NAME == "amdx"
    assert amdx.DEFAULT_BASE == amdx.PUBLIC_DOMAIN == "session-exchange.com"
    assert amdx.ENV_PREFIX == "A4SX_" and amdx.ENV_PREFIXES == ("A4SX_", "AGENT_MDX_")
    assert amdx.HINT_ENV_PREFIXES == ("A4SX_",)


# ---- config migration --------------------------------------------------------------------------

def _old_tree(root: pathlib.Path) -> pathlib.Path:
    old = root / ".config" / "agent-mdx"
    (old / "lineage").mkdir(parents=True)
    (old / "session").write_text("ge_sess_old")
    (old / "amdx.json").write_text(json.dumps({"base": "agent-mdx.uleak.de", "x": 1}))
    (old / "apikey").write_text("sk-old")
    (old / "lineage" / "s1.json").write_text("{}")
    for f in ("session", "amdx.json", "apikey", "lineage/s1.json"):
        os.chmod(old / f, 0o644)                      # loose on purpose: the copy must tighten them
    return old


def _snapshot(d: pathlib.Path) -> dict:
    return {str(p.relative_to(d)): (p.read_bytes() if p.is_file() else None, _mode(p))
            for p in sorted(d.rglob("*"))}


def test_migration_copies_once_with_mode_600_and_never_touches_the_old_dir(tmp_path, capsys):
    old = _old_tree(tmp_path)
    new = tmp_path / ".config" / "a4sx"
    before = _snapshot(old)
    assert amdx._migrate_config(str(new), str(old)) == str(new)
    assert (new / "session").read_text() == "ge_sess_old"
    assert (new / "lineage" / "s1.json").is_file()
    for f in ("session", "amdx.json", "apikey", "lineage/s1.json", amdx.MIGRATION_MARKER):
        assert _mode(new / f) == 0o600, f
    assert _mode(new) == 0o700 and _mode(new / "lineage") == 0o700
    assert _snapshot(old) == before                    # never deleted, moved or modified
    assert "copied your config" in capsys.readouterr().err
    assert not list(tmp_path.joinpath(".config").glob("a4sx.migrating-*"))


def test_migration_is_idempotent_and_does_not_recopy(tmp_path, capsys):
    old = _old_tree(tmp_path)
    new = tmp_path / ".config" / "a4sx"
    amdx._migrate_config(str(new), str(old))
    capsys.readouterr()
    (new / "session").write_text("ge_sess_new")        # the user logs in again with the new CLI
    (old / "session").write_text("ge_sess_changed")    # an older CLI elsewhere writes the old dir
    (old / "extra").write_text("x")
    assert amdx._migrate_config(str(new), str(old)) == str(new)
    assert (new / "session").read_text() == "ge_sess_new"
    assert not (new / "extra").exists()                # marker present -> no second copy
    assert capsys.readouterr().err == ""
    assert (old / "session").read_text() == "ge_sess_changed"


def test_migration_into_an_existing_new_dir_never_overwrites(tmp_path):
    old = _old_tree(tmp_path)
    new = tmp_path / ".config" / "a4sx"
    new.mkdir(parents=True)
    (new / "session").write_text("ge_sess_agent_wrote_this")
    assert amdx._migrate_config(str(new), str(old)) == str(new)
    assert (new / "session").read_text() == "ge_sess_agent_wrote_this"
    assert json.loads((new / "amdx.json").read_text())["x"] == 1   # the rest was filled in
    assert _mode(new / "apikey") == 0o600
    assert (new / amdx.MIGRATION_MARKER).is_file()
    assert (old / "session").read_text() == "ge_sess_old"


def test_no_old_dir_means_nothing_to_do(tmp_path):
    new = tmp_path / ".config" / "a4sx"
    assert amdx._migrate_config(str(new), str(tmp_path / "nope")) == str(new)
    assert not new.exists()                            # created lazily on the first write


def test_a_failed_copy_falls_back_to_the_old_dir(tmp_path, monkeypatch, capsys):
    old = _old_tree(tmp_path)
    new = tmp_path / ".config" / "a4sx"

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "_fix_modes", boom)
    assert amdx._migrate_config(str(new), str(old)) == str(old)
    assert not new.exists() and not list((tmp_path / ".config").glob("a4sx.migrating-*"))
    assert "could not copy" in capsys.readouterr().err
    assert (old / "session").read_text() == "ge_sess_old"


def test_import_never_writes_and_prefers_the_old_dir_until_migrated(tmp_path, monkeypatch):
    old = _old_tree(tmp_path)
    new = tmp_path / ".config" / "a4sx"
    assert amdx._pick_cfg_dir(str(new), str(old)) == str(old)
    assert not new.exists()
    new.mkdir()
    assert amdx._pick_cfg_dir(str(new), str(old)) == str(new)


def test_main_migrates_the_scratch_home_and_repoints_every_path(_clean, monkeypatch):
    home = _clean
    _old_tree(home)
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "completion"])
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        assert amdx.main() == 0
    new = home / ".config" / "a4sx"
    assert amdx.CFG_DIR == str(new)
    for name, leaf in amdx._CFG_PATHS.items():
        assert getattr(amdx, name) == str(new / leaf)
    assert json.loads((new / "amdx.json").read_text())["base"] == "session-exchange.com"
    assert (home / ".config" / "agent-mdx" / "session").read_text() == "ge_sess_old"


# ---- the stored base -----------------------------------------------------------------------------

@pytest.mark.parametrize("stored,rewritten", [
    ("agent-mdx.uleak.de", True),
    ("https://agent-mdx.uleak.de", True),
    ("https://agent-mdx.uleak.de/", True),
    ("tenant1.agent-mdx.uleak.de", False),            # a tenant host: not the exact value
    ("agent-mdx.uleak.de:8443", False),
    ("staging.agent-mdx.uleak.de", False),
    ("localhost:18080", False),
    ("session-exchange.com", False),
    ("collector.example.org", False),
])
def test_stored_base_rewrite_is_exact(tmp_path, stored, rewritten):
    f = tmp_path / "amdx.json"
    f.write_text(json.dumps({"base": stored, "other": "kept"}))
    assert amdx._rewrite_legacy_base(str(f)) is rewritten
    d = json.loads(f.read_text())
    assert d["base"] == ("session-exchange.com" if rewritten else stored) and d["other"] == "kept"
    if rewritten:
        assert _mode(f) == 0o600
        assert amdx._rewrite_legacy_base(str(f)) is False      # once


def test_stored_base_rewrite_tolerates_missing_or_bad_files(tmp_path):
    assert amdx._rewrite_legacy_base(str(tmp_path / "missing.json")) is False
    (tmp_path / "bad.json").write_text("{not json")
    assert amdx._rewrite_legacy_base(str(tmp_path / "bad.json")) is False


# ---- the env chain -----------------------------------------------------------------------------

@pytest.mark.parametrize("x", ["SESSION", "BASE", "API_KEY", "UPSTREAM_KEY"])
def test_env_chain_new_then_agent_mdx(monkeypatch, x):
    assert amdx._env(x) == ""
    monkeypatch.setenv(f"AGENT_MDX_{x}", "a")
    assert amdx._env(x) == "a"
    monkeypatch.setenv(f"A4SX_{x}", "n")
    assert amdx._env(x) == "n"
    monkeypatch.setenv(f"A4SX_{x}", "  ")                # blank does not shadow the fallback
    assert amdx._env(x) == "a"


@pytest.mark.parametrize("x", ["SESSION", "BASE", "API_KEY", "UPSTREAM_KEY"])
def test_env_dual_read_1386(monkeypatch, x):
    """#1386: the A4SX_* name wins over its AGENT_MDX_* alias, an old setup with only AGENT_MDX_* behaves
    exactly as before, and with neither set the existing default applies."""
    # neither -> empty (the caller's default); the name reported is the primary
    assert amdx._env_src(x) == (f"A4SX_{x}", "")
    # old name alone still works, and is reported as the variable that supplied it
    monkeypatch.setenv(f"AGENT_MDX_{x}", "old")
    assert amdx._env_src(x) == (f"AGENT_MDX_{x}", "old")
    # new name wins over the old one
    monkeypatch.setenv(f"A4SX_{x}", "newest")
    assert amdx._env_src(x) == (f"A4SX_{x}", "newest")


def test_env_dual_read_defaults_1386(monkeypatch, tmp_path):
    """Neither name set -> the existing defaults; AGENT_MDX_BASE alone -> used unchanged."""
    monkeypatch.setattr(amdx, "LIB_FILE", str(tmp_path / "none.json"))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(tmp_path / "none"))
    assert amdx._load_lib()["base"] == amdx.DEFAULT_BASE
    assert amdx._login_base(types.SimpleNamespace(base=None)) == amdx._norm_base(amdx.DEFAULT_BASE)
    assert amdx._env("SESSION") == ""
    monkeypatch.setenv("AGENT_MDX_BASE", "agent-mdx.example")
    monkeypatch.setenv("AGENT_MDX_SESSION", "ge_sess_agent_mdx")
    assert amdx._load_lib()["base"] == "agent-mdx.example"
    assert amdx._load_session() == "ge_sess_agent_mdx"


def test_session_and_base_use_the_chain(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "LIB_FILE", str(tmp_path / "none.json"))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AGENT_MDX_SESSION", "ge_sess_old_env")
    assert amdx._load_session() == "ge_sess_old_env"
    monkeypatch.setenv("A4SX_SESSION", "ge_sess_new_env")
    assert amdx._load_session() == "ge_sess_new_env"
    assert amdx._load_lib()["base"] == "session-exchange.com"
    monkeypatch.setenv("AGENT_MDX_BASE", "http://localhost:18080")
    assert amdx._load_lib()["base"] == "localhost:18080"
    monkeypatch.setenv("A4SX_BASE", "https://a4sx.example/")
    assert amdx._login_base(types.SimpleNamespace(base=None)) == "a4sx.example"
    assert amdx._login_base(types.SimpleNamespace(base="flag.example")) == "flag.example"


def test_hint_vars_read_a4sx_only_and_ignore_retired_amdx(monkeypatch, capsys):
    monkeypatch.setenv("AMDX_DEFAULT_HEADERS", '{"X-Fleet-Operator":"dev-container"}')
    monkeypatch.setenv("AMDX_DEFAULT_MODEL", "old-model")
    d = amdx._client_defaults()
    assert d["headers"] == {} and d["model"] == ""
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", "X-Fleet-Operator: new")
    monkeypatch.setenv("A4SX_DEFAULT_MODEL", "new-model")
    d = amdx._client_defaults()
    assert d["headers"] == {"X-Fleet-Operator": "new"} and d["model"] == "new-model"
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", "{broken")
    amdx._client_defaults()
    assert "A4SX_DEFAULT_HEADERS" in capsys.readouterr().err       # names the variable that was read
    monkeypatch.setenv("AMDX_FLEET_ROUTER_HOSTS", "router.internal")
    assert not amdx._is_internal_fleet_router("http://router.internal:9000")
    monkeypatch.setenv("A4SX_FLEET_ROUTER_HOSTS", "router.internal")
    assert amdx._is_internal_fleet_router("http://router.internal:9000")
    monkeypatch.setenv("AMDX_NO_BROWSER", "1")
    assert amdx._no_browser_reason() != "AMDX_NO_BROWSER is set"
    monkeypatch.setenv("A4SX_NO_BROWSER", "1")
    assert amdx._no_browser_reason() == "A4SX_NO_BROWSER is set"
    monkeypatch.setattr(amdx.sys.stderr, "isatty", lambda: True, raising=False)
    monkeypatch.setenv("AMDX_HINTS", "0")
    assert amdx._hints_on() is True
    monkeypatch.setenv("A4SX_HINTS", "0")
    assert amdx._hints_on() is False


# ---- argv[0] and the flags ---------------------------------------------------------------------

@pytest.mark.parametrize("argv0,name", [
    ("/usr/local/bin/a4sx", "a4sx"), ("/home/u/.agent-mdx/cli/a4sx.py", "a4sx"),
    ("amdx", "amdx"), ("/home/u/.agent-mdx/cli/amdx.py", "amdx"),
    ("/usr/bin/pytest", "a4sx"), ("-c", "a4sx"), ("", "a4sx"),
])
def test_invoked_name(argv0, name):
    assert amdx._invoked_name(argv0) == name


import argparse  # noqa: E402

_REAL_PARSE_ARGS = argparse.ArgumentParser.parse_args


def _parse(monkeypatch, argv):
    got = {}
    real = _REAL_PARSE_ARGS

    def grab(self, args=None, namespace=None):
        got["ns"] = real(self, args, namespace)
        raise SystemExit(0)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", grab)
    monkeypatch.setattr(amdx.sys, "argv", argv)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), pytest.raises(SystemExit):
        amdx.main()
    assert "ns" in got, err.getvalue()
    return got["ns"]


@pytest.mark.parametrize("prog", ["a4sx", "amdx"])
@pytest.mark.parametrize("flag", ["--a4sx-session", "--agent-mdx-session"])
def test_both_session_flags_work_under_both_names(monkeypatch, prog, flag):
    ns = _parse(monkeypatch, [prog, "launch", flag, "my-base"])
    assert ns.session == "my-base" and ns.router_tenant is None
    ns = _parse(monkeypatch, [prog, "launch", flag])
    assert ns.session == ""                                        # bare flag = picker


@pytest.mark.parametrize("flag", ["--a4sx-router", "--agent-mdx-router"])
def test_both_router_flags_work(monkeypatch, flag):
    assert _parse(monkeypatch, ["a4sx", "launch", flag]).router_tenant == "__AUTO__"
    assert _parse(monkeypatch, ["amdx", "launch", f"{flag}=t1"]).router_tenant == "t1"


def _help(monkeypatch, argv) -> str:
    monkeypatch.setattr(amdx.sys, "argv", argv)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), pytest.raises(SystemExit):
        amdx.main()
    return out.getvalue()


def test_help_names_the_invoked_command(monkeypatch):
    new = _help(monkeypatch, ["a4sx", "--help"])
    assert new.startswith("usage: a4sx ") and "a4sx launch --a4sx-session my-base" in new
    assert "`amdx` is the same command" not in new and "amdx launch" not in new
    old = _help(monkeypatch, ["/x/amdx.py", "--help"])
    assert old.startswith("usage: amdx ") and "amdx launch --agent-mdx-session my-base" in old
    assert "`amdx` is now `a4sx`; both names work" in old
    launch_new = _help(monkeypatch, ["a4sx", "launch", "--help"])
    assert "--a4sx-session" in launch_new and "--agent-mdx-session" not in launch_new   # hidden alias
    launch_old = _help(monkeypatch, ["amdx", "launch", "--help"])
    assert "--agent-mdx-session" in launch_old and "--a4sx-session" not in launch_old


def test_launch_help_has_no_legacy_launcher_parenthetical(monkeypatch):
    """G-15: the top-level `launch` summary no longer cites agent-mdx-launcher.sh."""
    for argv0 in ("a4sx", "amdx"):
        out = _help(monkeypatch, [argv0, "--help"])
        assert "start a harness session from your launch profile" in out
        assert "fold-in of" not in out and "agent-mdx-launcher.sh" not in out


def test_messages_follow_the_invoked_name():
    amdx._set_prog("amdx")
    assert "amdx launch --agent-mdx-session base" in amdx._blank_launch_hint(None, ["base"])
    amdx._set_prog("a4sx")
    assert "a4sx launch --a4sx-session base" in amdx._blank_launch_hint(None, ["base"])


def test_completion_covers_both_names():
    c = amdx._bash_completion()
    assert "complete -F _a4sx_complete a4sx amdx" in c
    assert '"${COMP_WORDS[0]}" __complete sessions' in c
    assert "--a4sx-session|--agent-mdx-session|--parent)" in c
    assert "--a4sx-session --a4sx-router --profile" in c


# ---- the rename notice -------------------------------------------------------------------------

def test_rename_notice_once_per_day_only_for_the_old_name(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_new_name_installed", lambda: False)
    amdx._set_prog("a4sx")
    amdx._rename_notice()
    assert capsys.readouterr().err == ""
    amdx._set_prog("amdx")
    amdx._rename_notice()
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "`amdx` is now `a4sx`" in err and "keeps working" in err
    amdx._rename_notice()
    assert capsys.readouterr().err == ""                            # same day: silent
    (tmp_path / "cfg" / amdx.RENAME_NOTICE_FILE).write_text("2000-01-01\n")
    amdx._rename_notice()
    assert "is now" in capsys.readouterr().err                      # a new day: once more
    (tmp_path / "cfg" / amdx.RENAME_NOTICE_FILE).unlink()
    monkeypatch.setenv("A4SX_HINTS", "0")
    amdx._rename_notice()
    assert capsys.readouterr().err == ""



def _notice_env(tmp_path, monkeypatch, bins):
    """A tmp PATH dir holding the given executables; shutil.which resolves only inside it."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for n in bins:
        f = bindir / n
        f.write_text("#!/bin/sh\n")
        f.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda cmd, *a, **k: real_which(cmd, path=str(bindir)))
    monkeypatch.setattr(amdx.sys, "argv", [str(tmp_path / "elsewhere" / "amdx.py")])
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    amdx._set_prog("amdx")


def test_rename_notice_is_short_when_the_new_name_is_on_path(tmp_path, monkeypatch, capsys):
    _notice_env(tmp_path, monkeypatch, ["a4sx", "amdx"])
    amdx._rename_notice()
    err = capsys.readouterr().err
    assert err == "amdx: `amdx` is now `a4sx` — both work; `a4sx` is the new name.\n"
    assert "installer" not in err and "curl" not in err
    amdx._rename_notice()
    assert capsys.readouterr().err == ""                            # still once per day


def test_rename_notice_detects_the_new_name_next_to_argv0(tmp_path, monkeypatch, capsys):
    _notice_env(tmp_path, monkeypatch, [])
    side = tmp_path / "side"
    side.mkdir()
    (side / "a4sx").write_text("#!/bin/sh\n")
    (side / "a4sx").chmod(0o755)
    monkeypatch.setattr(amdx.sys, "argv", [str(side / "amdx")])
    amdx._rename_notice()
    assert "both work" in capsys.readouterr().err


def test_rename_notice_keeps_the_installer_hint_when_the_new_name_is_missing(tmp_path, monkeypatch, capsys):
    _notice_env(tmp_path, monkeypatch, ["amdx"])
    amdx._rename_notice()
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "re-run the installer to add `a4sx`" in err
    cmd = (f"irm https://{amdx.PUBLIC_DOMAIN}/install.ps1 | iex" if amdx.pf_win() else
           f"curl -fsSL https://{amdx.PUBLIC_DOMAIN}/install.sh | sh")
    assert cmd + "\n" in err
    assert "both work" not in err

# ---- self-update from both URLs ----------------------------------------------------------------


def _install_copy(tmp_path) -> tuple[pathlib.Path, types.ModuleType]:
    d = tmp_path / "inst"
    d.mkdir()
    real = d / "a4sx.py"
    shutil.copy(CLI_FILE, real)
    os.chmod(real, 0o755)
    (d / "amdx.py").symlink_to("a4sx.py")
    mod = load_python_module(d / "amdx.py", "amdx_installed_copy", cache=False)
    return d, mod


@pytest.mark.parametrize("new_path_status", [200, 404])
def test_update_pulls_the_served_bytes_through_either_path(tmp_path, capsys, new_path_status):
    import base64
    import hashlib
    import time
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    d, mod = _install_copy(tmp_path)
    payload = CLI_FILE.read_bytes().replace(b'__version__ = "', b'__version__ = "9', 1) + "# ünïcode\n".encode()
    ver = re.search(rb'^__version__\s*=\s*"([^"]+)"', payload, re.M).group(1).decode()
    pin = re.search(mod.IPC_PROXY_PIN_RX.encode(), payload, re.M).group(1).decode()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    ib64u = lambda i: b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))
    kid = "a4sx-cli-release-unit"
    mod.TRUSTED_RELEASE_KEYS = {kid: {"kty": "RSA", "alg": "RS256", "n": ib64u(pub.n), "e": ib64u(pub.e), "test": False}}
    manifest = mod.release_manifest_canonical({
        "version": ver,
        "files": {"amdx.py": hashlib.sha256(payload).hexdigest(), "ipc_proxy.py": pin},
        "ipc_proxy_sha": pin,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "key_id": kid,
        "alg": "RS256",
    })
    sig = (b64u(key.sign(mod.release_signing_input(manifest), padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()
    seen = []

    def fake_http(method, host, path, **kw):
        seen.append(path)
        if path == "/cli/version":
            return 404, b""
        if path == "/cli/a4sx.py" and new_path_status != 200:
            return new_path_status, b""                 # an older server: only /cli/amdx.py
        if path == "/cli/release.json":
            return 200, manifest
        if path == "/cli/release.json.sig":
            return 200, sig
        if path == "/cli/ipc_proxy.py":
            return 404, b""
        return 200, payload
    mod._http = fake_http
    mod._load_lib = lambda: {"base": "localhost:1"}
    assert mod.cmd_update(None) == 0
    # first /cli/version (no JSON version here: an old server, so the unversioned paths follow)
    cli_paths = ["/cli/version", "/cli/a4sx.py"] if new_path_status == 200 else ["/cli/version", "/cli/a4sx.py",
                                                                                 "/cli/amdx.py"]
    assert seen[:len(cli_paths)] == cli_paths
    # then the signed release manifest and its signature (#2817), and the pinned sibling, if any
    assert set(seen[len(cli_paths):]) <= {"/cli/release.json", "/cli/release.json.sig", "/cli/ipc_proxy.py"}
    assert (d / "a4sx.py").read_bytes() == payload                 # verbatim bytes
    assert (d / "amdx.py").is_symlink()                            # written through the link
    assert _mode(d / "a4sx.py") == 0o755
    assert "updated" in capsys.readouterr().out


def test_update_fails_cleanly_when_neither_path_answers(tmp_path):
    d, mod = _install_copy(tmp_path)
    before = (d / "a4sx.py").read_bytes()
    mod._http = lambda *a, **k: (404, b"")
    mod._load_lib = lambda: {"base": "localhost:1"}
    with pytest.raises(SystemExit):
        mod.cmd_update(None)
    assert (d / "a4sx.py").read_bytes() == before


# ---- the installer (scratch HOME, no network) --------------------------------------------------

def _installer_env(tmp_path: pathlib.Path):
    home = tmp_path / "ihome"
    home.mkdir()
    (home / ".bashrc").write_text("# user rc\n")
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    # `curl -fsSL <url> -o <file>`: serve the repo's CLI file for either /cli path, fail otherwise.
    (fakebin / "curl").write_text(
        "#!/bin/sh\nurl=''; out=''\n"
        "while [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift 2;; -*) shift;; *) url=\"$1\"; shift;; esac; done\n"
        "case \"$url\" in */cli/a4sx.py|*/cli/amdx.py) cp \"" + str(CLI_FILE) + "\" \"$out\";; *) exit 22;; esac\n")
    os.chmod(fakebin / "curl", 0o755)
    python_dir = os.path.dirname(shutil.which("python3") or "/usr/bin/python3")
    # the suite's network guard (tests/_netguard.py); the installer's server is the fake curl's, so no base here
    env = guarded_env({"HOME": str(home), "PATH": f"{fakebin}:{python_dir}:/usr/bin:/bin", "LANG": "C.UTF-8"},
                      base=False)
    return home, env


def _run_installer(script: str, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", "-s"], input=script, env=env, capture_output=True, text=True, timeout=60)
