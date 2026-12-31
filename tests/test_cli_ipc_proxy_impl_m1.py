"""Go ipc-proxy M1, launcher side: which ipc-proxy `a4sx launch` runs. --ipc-proxy-impl > A4SX_IPC_PROXY_IMPL >
config ipc.impl > py; `auto` is Python (no pinned Go build yet); an explicit `go` runs A4SX_IPC_PROXY_BIN after its
`mesh-capabilities` answer says "impl": "go", with one warning, and is refused (never replaced by Python) when it
can't. Also tools/build_ipc_proxy_go.sh: fails cleanly without a toolchain or a module, reproducible with one."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys

import pytest
from tests._netguard import guarded_env

from tests.test_local_mode_p2_launch import PROF, _ns, _wire, amdx, env  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "build_ipc_proxy_go.sh"
REAL_PROXY_PATH = amdx._ipc_proxy_path
AID = "I" + "B" * 43
BASH = shutil.which("bash") or "/bin/bash"
POSIX = pytest.mark.skipif(sys.platform.startswith("win"), reason="a POSIX shell script stands in for the Go binary")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(amdx, "_IPC_IMPL_LAUNCH", [None])
    monkeypatch.setattr(amdx, "_IPC_IMPL_WARNED", [])
    monkeypatch.setattr(amdx, "_MESH_PROXY_CAPS", {})
    for k in (amdx.IPC_IMPL_ENV, amdx.IPC_BIN_ENV, "A4SX_CONFIG"):
        monkeypatch.delenv(k, raising=False)


def _fake_go(tmp_path, caps=None, rc=0, name="a4sx-ipc-proxy", mode=0o755) -> str:
    """A stand-in for the Go binary: answers `mesh-capabilities` and `identity` like ipc_proxy.py does."""
    caps = {"impl": "go", "version": "0.1.0", "mesh": []} if caps is None else caps
    p = tmp_path / name
    p.write_text("#!/bin/sh\n"
                 'case "$1" in\n'
                 f"  mesh-capabilities) echo '{json.dumps(caps)}'; exit {rc} ;;\n"
                 f'  identity) printf \'{{"aid":"{AID}","name":"%s","island":"%s","proxy_id":"p-x",'
                 '"short_id":"BBBBBBBB"}\\n\' "$3" "$5" ;;\n'
                 "  *) exit 2 ;;\n"
                 "esac\n")
    p.chmod(mode)
    return str(p)


def _launching(a) -> None:
    amdx._IPC_IMPL_LAUNCH[0] = {"a": a}


def _a(**kw):
    return argparse.Namespace(**{"ipc_proxy_impl": None, "config": None, **kw})


# --- the argv helper ---------------------------------------------------------------------------------------------

def test_proxy_argv_python_and_binary():
    assert amdx._ipc_proxy_argv("/s/ipc_proxy-0123.py") == [sys.executable, "/s/ipc_proxy-0123.py"]
    assert amdx._ipc_proxy_argv("/s/IPC_PROXY.PY") == [sys.executable, "/s/IPC_PROXY.PY"]
    assert amdx._ipc_proxy_argv("/b/a4sx-ipc-proxy-linux-amd64") == ["/b/a4sx-ipc-proxy-linux-amd64"]


def test_the_three_call_sites_use_the_helper():
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert "sys.executable, proxy_path" not in src and 'sys.executable, pre["proxy_path"]' not in src
    assert src.count("_ipc_proxy_argv(proxy_path) + [") == 2
    # the launch's site, and `cell deploy`'s (#2871): the deployed cell's proxy, built as `launch --cell` builds it
    # cc-live-attach (§41.I): an attached Claude Code session's proxy, built the same way
    # all three through _ipc_run_argv, which passes the rules file
    site = '_ipc_run_argv(pre["proxy_path"], '
    assert src.count(site) == 3
    deploy = src[src.index("def _deploy_proxy_argv("):]
    deploy = deploy[:deploy.index("\ndef ", 10)]
    attach = src[src.index("def _cell_attach_proxy_argv("):]
    attach = attach[:attach.index("\ndef ", 10)]
    assert deploy.count(site) == 1 and attach.count(site) == 1
    assert src.replace(deploy, "").replace(attach, "").count(site) == 1


# --- the choice: flag > env > config > py; auto = py -------------------------------------------------------------

@pytest.mark.parametrize("flag,env_v,cfg_v,want", [
    (None, None, None, "py"), ("auto", None, None, "py"), (None, "auto", None, "py"), (None, None, "auto", "py"),
    ("go", None, None, "go"), (None, "go", None, "go"), (None, None, "go", "go"),
    ("py", "go", "go", "py"), (None, "py", "go", "py"), ("go", "py", "py", "go"),
    (None, " ", "go", "go"),   # an empty env value is "not set"
])
def test_choice_precedence(monkeypatch, flag, env_v, cfg_v, want):
    if env_v is not None:
        monkeypatch.setenv(amdx.IPC_IMPL_ENV, env_v)
    cfg = {"version": 1, "ipc": {"impl": cfg_v}} if cfg_v else None
    impl, src = amdx._ipc_impl_choice(_a(ipc_proxy_impl=flag), cfg)
    assert impl == want
    if want == "go":
        assert src in ("--ipc-proxy-impl go", "A4SX_IPC_PROXY_IMPL=go", "config ipc.impl go")


def test_env_values_are_exact(monkeypatch):
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "GO")
    with pytest.raises(amdx.ConfigError, match="A4SX_IPC_PROXY_IMPL='GO' is not"):
        amdx._ipc_impl_choice(_a(), None)


@POSIX
def test_a_mesh_string_is_not_mesh_mode(monkeypatch, tmp_path):
    b = _fake_go(tmp_path, caps={"impl": "go", "mesh": amdx.MESH_PROTO + "-ish", "cell": True})
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    assert "lacks mesh" in _refused(_a(ipc_proxy_impl="go", mesh="msh_x"))


def test_an_unknown_env_value_is_refused_with_the_values(monkeypatch):
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "both")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_impl_choice(_a(), None)
    assert str(e.value) == ("A4SX_IPC_PROXY_IMPL='both' is not an ipc-proxy implementation: use py (the Python "
                            "ipc-proxy, the default), go (the Go one, for testing) or auto (Python in this build), or "
                            "unset it. Nothing was started")


def test_default_and_auto_run_python_without_probing_anything(monkeypatch, tmp_path):
    monkeypatch.setenv(amdx.IPC_BIN_ENV, _fake_go(tmp_path))   # set, but not asked for: never used
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("probed")))
    for flag in (None, "auto", "py"):
        amdx._IPC_IMPL_LAUNCH[0] = None
        _launching(_a(ipc_proxy_impl=flag))
        assert amdx._ipc_go_selected() is None
    amdx._IPC_IMPL_LAUNCH[0] = None   # every other command: Python, nothing read
    assert amdx._ipc_go_selected() is None


def test_python_path_is_unchanged_by_default(monkeypatch, tmp_path, env):
    """The real _ipc_proxy_path: a private, verified ipc_proxy-<sha16>.py, run as [python, copy]."""
    _launching(_a())
    p = REAL_PROXY_PATH()
    assert p.endswith(f"ipc_proxy-{amdx.IPC_PROXY_SHA[:16]}.py") and amdx._IPC_VERIFIED[p] == amdx.IPC_PROXY_SHA
    assert amdx._ipc_proxy_argv(p) == [sys.executable, p]


# --- go: used with one warning -----------------------------------------------------------------------------------

WARN = ("a4sx: warning: using an unpinned Go proxy as the ipc-proxy ({path}, from A4SX_IPC_PROXY_BIN), for testing "
        "only: this a4sx has no release pin to check its bytes against\n")


@POSIX
def test_go_runs_the_named_binary_with_one_warning(monkeypatch, tmp_path, capsys):
    b = _fake_go(tmp_path)
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    _launching(_a(ipc_proxy_impl="go"))
    assert REAL_PROXY_PATH() == b and REAL_PROXY_PATH() == b   # decided once
    assert amdx._ipc_proxy_argv(b) == [b]
    assert capsys.readouterr().err == WARN.format(path=amdx._tilde(b))
    assert amdx._MESH_PROXY_CAPS[b]["impl"] == "go"
    assert b not in amdx._IPC_VERIFIED
    amdx._ipc_recheck(b)   # unpinned: no sha check (there is no pin to check against)


@POSIX
def test_go_from_env_and_config(monkeypatch, tmp_path, capsys):
    b = _fake_go(tmp_path)
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    _launching(_a())
    assert amdx._ipc_go_selected() == b
    monkeypatch.delenv(amdx.IPC_IMPL_ENV)
    cfgp = tmp_path / "config.json"
    cfgp.write_text(json.dumps({"version": 1, "ipc": {"impl": "go"}}))
    amdx._IPC_IMPL_LAUNCH[0] = None
    _launching(_a(config=str(cfgp)))
    assert amdx._ipc_go_selected() == b
    amdx._IPC_IMPL_LAUNCH[0] = None
    _launching(_a(config=str(cfgp), ipc_proxy_impl="py"))   # the flag wins over the config
    assert amdx._ipc_go_selected() is None
    assert capsys.readouterr().err.count("unpinned Go proxy") == 1   # one warning per binary and process


@POSIX
def test_launch_with_go_runs_the_binary_as_argv0(monkeypatch, env, capsys):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", REAL_PROXY_PATH)
    b = _fake_go(env["tmp"])
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", ipc_proxy_impl="go")) == 9
    pargv = calls["ipc"][2]
    assert pargv[0] == b and pargv[1:5] == ["run", "--agent", "alice", "--island"]
    assert pargv[-2:] == ["--state", str(env["state"] / "a4sx" / "agents" / "alice" / "state")]
    err = capsys.readouterr().err
    assert err.count("unpinned Go proxy") == 1 and WARN.format(path=amdx._tilde(b)) in err


@POSIX
def test_launch_default_still_runs_python(monkeypatch, env, capsys):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", REAL_PROXY_PATH)
    monkeypatch.setenv(amdx.IPC_BIN_ENV, _fake_go(env["tmp"]))   # set, but py was not overridden
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    pargv = calls["ipc"][2]
    assert pargv[0] == sys.executable and pargv[1].endswith(f"ipc_proxy-{amdx.IPC_PROXY_SHA[:16]}.py")
    assert pargv[2:4] == ["run", "--agent"] and "Go" not in capsys.readouterr().err


# --- go that can't run: refused, never Python --------------------------------------------------------------------

def _refusal(src: str, why: str, fix: str = "set A4SX_IPC_PROXY_BIN to a built a4sx-ipc-proxy binary",
             unset: str = "") -> str:
    return (f"{src} asks for the Go ipc-proxy, but {why}. a4sx does not switch to the Python ipc-proxy on its own "
            f"when you asked for Go, so the launch stops here. Fix: {fix}, or add --ipc-proxy-impl py to use the "
            f"Python ipc-proxy{unset}")


def _refused(a) -> str:
    _launching(a)
    with pytest.raises(amdx.ConfigError) as e:
        REAL_PROXY_PATH()
    return str(e.value)


def test_go_without_a_binary_is_refused():
    assert _refused(_a(ipc_proxy_impl="go")) == _refusal(
        "--ipc-proxy-impl go", "A4SX_IPC_PROXY_BIN is not set and this a4sx ships no Go ipc-proxy yet")


def test_the_fix_names_how_to_undo_env_and_config(monkeypatch, tmp_path):
    monkeypatch.setenv(amdx.IPC_IMPL_ENV, "go")
    assert _refused(_a()).endswith("Python ipc-proxy (or unset A4SX_IPC_PROXY_IMPL)")
    monkeypatch.delenv(amdx.IPC_IMPL_ENV)
    cfgp = tmp_path / "config.json"
    cfgp.write_text(json.dumps({"version": 1, "ipc": {"impl": "go"}}))
    assert _refused(_a(config=str(cfgp))).endswith(
        "Python ipc-proxy (or `a4sx config set ipc.impl py` for every launch)")


@POSIX
def test_go_with_a_non_executable_binary_is_refused(monkeypatch, tmp_path):
    b = _fake_go(tmp_path, mode=0o644)
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    assert _refused(_a(ipc_proxy_impl="go")) == _refusal(
        "--ipc-proxy-impl go", f"A4SX_IPC_PROXY_BIN ({amdx._tilde(b)}) is not an executable file")
    monkeypatch.setenv(amdx.IPC_BIN_ENV, str(tmp_path))   # a directory
    assert "is not an executable file" in _refused(_a(ipc_proxy_impl="go"))


@POSIX
@pytest.mark.parametrize("caps,rc,why", [
    ({"impl": "go", "mesh": []}, 3, "it exited with status 3"),
    ({"mesh": ["a4sx-mesh/0.1"]}, 0, 'its answer does not say "impl": "go"'),   # e.g. ipc_proxy.py itself
    ({"impl": "py"}, 0, 'its answer does not say "impl": "go"'),
    ([], 0, 'its answer does not say "impl": "go"'),
])
def test_go_whose_probe_fails_is_refused(monkeypatch, tmp_path, caps, rc, why):
    b = _fake_go(tmp_path, caps=caps, rc=rc)
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    assert _refused(_a(ipc_proxy_impl="go")) == _refusal(
        "--ipc-proxy-impl go", f"{amdx._tilde(b)} (from A4SX_IPC_PROXY_BIN) is not a working Go ipc-proxy: "
                               f"`mesh-capabilities` failed, {why}")


@POSIX
def test_go_whose_answer_is_not_json_is_refused(monkeypatch, tmp_path):
    b = tmp_path / "a4sx-ipc-proxy"
    b.write_text("#!/bin/sh\necho hello\n")
    b.chmod(0o755)
    monkeypatch.setenv(amdx.IPC_BIN_ENV, str(b))
    assert "`mesh-capabilities` failed, its answer is not JSON." in _refused(_a(ipc_proxy_impl="go"))


@POSIX
@pytest.mark.parametrize("kw,what,key", [
    ({"mesh": "msh_x"}, "--mesh / --cell (mesh mode)", "mesh"),
    ({"new_cell": True}, "--mesh / --cell (mesh mode)", "mesh"),
])
def test_go_lacking_a_capability_the_launch_needs_is_refused(monkeypatch, tmp_path, capsys, kw, what, key):
    b = _fake_go(tmp_path)   # "mesh": [] — what every M1-M3 Go build answers
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    assert _refused(_a(ipc_proxy_impl="go", **kw)) == _refusal(
        "--ipc-proxy-impl go", f"this launch needs {what}, which the Go ipc-proxy at {amdx._tilde(b)} does not "
                               f"support yet (its `mesh-capabilities` lacks {key})", fix="use a Go build that has it")
    assert "unpinned" not in capsys.readouterr().err   # refused: nothing said about using it


@POSIX
def test_go_with_mesh_mode_but_not_a_later_capability(monkeypatch, tmp_path):
    b = _fake_go(tmp_path, caps={"impl": "go", "mesh": [amdx.MESH_PROTO], "cell": True})
    monkeypatch.setenv(amdx.IPC_BIN_ENV, b)
    _launching(_a(ipc_proxy_impl="go", mesh="msh_x", cell="c1"))
    assert REAL_PROXY_PATH() == b
    amdx._IPC_IMPL_LAUNCH[0] = None
    assert "lacks presence_notices" in _refused(_a(ipc_proxy_impl="go", mesh="msh_x", mesh_presence_notices=True))
    assert "lacks host_hold" in _refused(_a(ipc_proxy_impl="go", cell="c1", agent_host_fd=5))
    assert "lacks lan_interface" in _refused(_a(ipc_proxy_impl="go", mesh="msh_x", mesh_lan_interface=["eth0"]))


def test_launch_with_go_and_no_binary_stops_before_anything_starts(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", REAL_PROXY_PATH)
    monkeypatch.setattr(amdx, "_mint_router_token_full", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", ipc_proxy_impl="go"))
    assert str(e.value.code) == "a4sx: " + _refusal("--ipc-proxy-impl go", "A4SX_IPC_PROXY_BIN is not set and this "
                                                                           "a4sx ships no Go ipc-proxy yet")
    assert "ipc" not in calls and "exec" not in calls and "proxy" not in calls


def test_cell_check_refuses_go_before_a_code_is_spent(monkeypatch):
    _launching(_a(ipc_proxy_impl="go", new_cell=True))
    why = amdx._launch_cell_proxy_ok()
    assert why.startswith("--ipc-proxy-impl go asks for the Go ipc-proxy, but A4SX_IPC_PROXY_BIN is not set")


def test_flag_without_any_ipc_proxy_is_said(monkeypatch, env, capsys):
    calls = _wire(monkeypatch, env, PROF)
    from tests.test_local_mode_p2_launch import _Launched
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns(ipc_proxy_impl="go"))
    assert "exec" in calls
    assert ("a4sx: note: --ipc-proxy-impl changes nothing here: this launch runs no ipc-proxy. Add --ipc-proxy, "
            "--mesh or --cell, or drop the flag.\n") in capsys.readouterr().err


# --- the flag and the config key ---------------------------------------------------------------------------------

_REAL_PARSE_ARGS = argparse.ArgumentParser.parse_args


def _parse(monkeypatch, argv):
    seen = {}
    real = _REAL_PARSE_ARGS

    def grab(self, args=None, namespace=None):
        seen["ns"] = real(self, args, namespace)
        raise SystemExit(0)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", grab)
    monkeypatch.setattr("sys.argv", ["a4sx"] + argv)
    with pytest.raises(SystemExit) as e:
        amdx.main()
    return seen.get("ns"), e.value.code


def test_flag_parses_and_refuses_unknown_values(monkeypatch, capsys):
    for v in ("py", "go", "auto"):
        ns, _ = _parse(monkeypatch, ["launch", "--ipc-proxy", "--as", "alice", "--ipc-proxy-impl", v])
        assert ns.ipc_proxy_impl == v and ns.ipc_proxy == "on"
    ns, _ = _parse(monkeypatch, ["launch"])
    assert ns.ipc_proxy_impl is None
    ns, code = _parse(monkeypatch, ["launch", "--ipc-proxy-impl", "rust"])
    assert ns is None and code == 2
    assert "--ipc-proxy-impl: invalid choice: 'rust' (choose from" in capsys.readouterr().err


def _config(tmp_path, key, value):
    import types
    cfg = tmp_path / "config.json"
    a = types.SimpleNamespace(action="set", key=key, value=value, config=str(cfg))
    return amdx.cmd_config(a), (json.loads(cfg.read_text()) if cfg.exists() else None)


def test_config_set_ipc_impl(tmp_path, capsys):
    rc, cfg = _config(tmp_path, "ipc.impl", "go")
    assert rc == 0 and cfg["ipc"]["impl"] == "go"
    err = capsys.readouterr().err
    assert "set ipc.impl in" in err and "A4SX_IPC_PROXY_BIN" in err and "config set ipc.impl py" in err
    rc, cfg = _config(tmp_path, "ipc.impl", "auto")
    assert rc == 0 and cfg["ipc"]["impl"] == "auto" and "A4SX_IPC_PROXY_BIN" not in capsys.readouterr().err
    rc, cfg = _config(tmp_path, "ipc.impl", "golang")
    assert rc == 1 and cfg["ipc"]["impl"] == "auto"   # not saved
    assert capsys.readouterr().err == ("a4sx: config: not saved — ipc.impl: must be py (the Python ipc-proxy, the default), "
                                       "go (the Go one, for testing) or auto (Python in this build)\n")
    assert "impl" in amdx.CONFIG_IPC_SETTABLE and amdx._config_settable(["ipc", "impl"])


def test_config_with_a_bad_ipc_impl_is_refused_and_ipc_proxy_stays_on_off():
    with pytest.raises(amdx.ConfigError, match=r"^ipc\.impl: must be py \(the Python ipc-proxy"):
        amdx._validate_config({"version": 1, "ipc": {"impl": "both"}})
    assert amdx._validate_config({"version": 1, "ipc": {"impl": "go", "proxy": "on"}})["ipc"] == {"impl": "go",
                                                                                                  "proxy": "on"}
    with pytest.raises(amdx.ConfigError, match="ipc.proxy: must be on or off"):
        amdx._validate_config({"version": 1, "ipc": {"proxy": "go"}})


def test_unknown_key_listing_names_ipc_impl(tmp_path, capsys):
    rc, _ = _config(tmp_path, "ipc.implementation", "go")
    assert rc == 2 and "ipc.{name,island,proxy,listen,public," in capsys.readouterr().err
    assert amdx.CONFIG_IPC_SETTABLE[-1] == "impl"


# --- cell discovery reads only --mesh-cell / --harness-pid out of the proxy's argv --------------------------------

def test_cell_discovery_does_not_care_about_argv0():
    for head in ([sys.executable, "/s/ipc_proxy-0123.py"], ["/b/a4sx-ipc-proxy-linux-amd64"]):
        argv = head + ["run", "--agent", "c1", "--mesh-cell", "ins_x", "--harness-pid", "42"]
        assert amdx._argv_flag_value(argv, "--mesh-cell") == "ins_x"
        assert amdx._argv_flag_value(argv, "--harness-pid") == "42"


# --- tools/build_ipc_proxy_go.sh ---------------------------------------------------------------------------------

def _script_copy(tmp_path, module: bool) -> pathlib.Path:
    """The build script in a scratch checkout (tools/ + an optional minimal ipcproxy-go/ module)."""
    (tmp_path / "tools").mkdir()
    s = tmp_path / "tools" / SCRIPT.name
    shutil.copy2(SCRIPT, s)
    if module:
        main = tmp_path / "ipcproxy-go" / "cmd" / "a4sx-ipc-proxy"
        main.mkdir(parents=True)
        (tmp_path / "ipcproxy-go" / "go.mod").write_text("module example.invalid/ipcproxy\n\ngo 1.22\n")
        (main / "main.go").write_text('package main\n\nimport "fmt"\n\nvar version = "0.1.0"\n\n'
                                      "func main() { fmt.Println(version) }\n")
    return s


def _run(script, env_extra, *args):
    e = guarded_env({"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"), **env_extra})
    return subprocess.run([BASH, str(script), *args], capture_output=True, text=True, env=e, timeout=600)


@POSIX
def test_build_script_is_executable_and_strict():
    assert SCRIPT.stat().st_mode & stat.S_IXUSR
    text = SCRIPT.read_text()
    assert text.startswith("#!/usr/bin/env bash\n") and "set -euo pipefail" in text and "${GO:-go}" in text
    assert "/root/" not in text and "go-toolchain" not in text   # no host-specific toolchain path
    assert 'CGO_ENABLED=0' in text and "-trimpath -buildvcs=false" in text
    assert 'LDFLAGS="-s -w -buildid= -X main.version=$VERSION' in text
    assert '-ldflags="$LDFLAGS"' in text


@POSIX
def test_build_script_without_go_fails_cleanly(tmp_path):
    s = _script_copy(tmp_path, module=True)
    r = _run(s, {"GO": str(tmp_path / "no-such-go")})
    assert r.returncode == 1 and r.stdout == ""
    assert r.stderr == (f"build_ipc_proxy_go: no Go toolchain: '{tmp_path / 'no-such-go'}' was not found. Install "
                        "Go, or point GO at one (GO=/path/to/go/bin/go). Nothing was built\n")
    only = tmp_path / "bin"   # a PATH with what runs before the check, and no `go`
    only.mkdir()
    (only / "dirname").symlink_to(shutil.which("dirname"))
    r = _run(s, {"PATH": str(only)})
    assert r.returncode == 1 and "no Go toolchain: 'go' was not found" in r.stderr
    assert r.returncode != 0
    assert not (tmp_path / "dist").exists()


@POSIX
def test_build_script_without_the_module_fails_cleanly(tmp_path):
    s = _script_copy(tmp_path, module=False)
    r = _run(s, {"GO": "/bin/true"})   # a "toolchain" that exists: the module check is what stops it
    assert r.returncode == 1 and r.stderr == ("build_ipc_proxy_go: no Go module at ipcproxy-go/ (go.mod missing) in "
                                              "this checkout, so there is nothing to build\n")
    r = _run(s, {"GO": "/bin/true"}, "--bogus")
    assert r.returncode == 1 and "unknown argument: --bogus" in r.stderr
    assert not (tmp_path / "dist").exists()


def _go() -> str | None:
    g = os.environ.get("GO") or shutil.which("go")
    return g if g and os.access(g, os.X_OK) else None


@POSIX
@pytest.mark.skipif(_go() is None, reason="no Go toolchain here (set GO=/path/to/go/bin/go to run it)")
def test_build_script_builds_reproducibly_with_a_toolchain(tmp_path):
    s = _script_copy(tmp_path, module=True)
    extra = {"GO": _go()}
    for k in ("GOCACHE", "GOPATH", "GOMODCACHE"):
        if os.environ.get(k):
            extra[k] = os.environ[k]
    r = _run(s, extra, "--check-reproducible")
    assert r.returncode == 0, r.stderr
    assert "reproducible: two builds of 0.1.0 have the same hashes" in r.stderr
    assert not (tmp_path / "dist").exists()   # the check writes nothing in the checkout
    r = subprocess.run([BASH, str(s), "--out", "rel-out", "--version", "0.2.0"], capture_output=True, text=True,
                       timeout=600, cwd=tmp_path, env=guarded_env({"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"),
                                                                    **extra}))
    assert r.returncode == 0, r.stderr   # a relative --out is the caller's, not the module dir's
    d = tmp_path / "rel-out" / "0.2.0"
    assert not (tmp_path / "ipcproxy-go" / "rel-out").exists()
    sums = (d / "SHA256SUMS").read_text().splitlines()
    assert [ln.split("  ")[1] for ln in sums] == ["a4sx-ipc-proxy-linux-amd64", "a4sx-ipc-proxy-linux-arm64"]
    import hashlib
    for ln in sums:
        h, f = ln.split("  ")
        assert hashlib.sha256((d / f).read_bytes()).hexdigest() == h
    if os.uname().machine in ("x86_64", "amd64"):
        assert subprocess.run([str(d / "a4sx-ipc-proxy-linux-amd64")], capture_output=True, text=True,
                              timeout=30).stdout == "0.2.0\n"


@POSIX
@pytest.mark.parametrize("out_arg", [r"C:\a4sx-out", "C:/a4sx-out", r"\\server\share\a4sx-out"])
def test_build_script_preserves_windows_out_path(tmp_path, out_arg):
    s = _script_copy(tmp_path, module=True)
    log = tmp_path / "seen-o.txt"
    fake_go = tmp_path / "fake-go"
    fake_go.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "out=''\n"
        "while [ $# -gt 0 ]; do\n"
        "  if [ \"$1\" = \"-o\" ]; then out=\"$2\"; shift 2; else shift; fi\n"
        "done\n"
        f"printf '%s\\n' \"$out\" >> '{log}'\n"
        f"mkdir -p \"{tmp_path}/$(dirname \"$out\")\"\n"
        f"printf '0.2.0\\n' > \"{tmp_path}/$out\"\n"
    )
    fake_go.chmod(0o755)
    r = subprocess.run(
        [BASH, str(s), "--out", out_arg, "--version", "0.2.0", "--targets", "linux/amd64"],
        capture_output=True, text=True, timeout=60, cwd=tmp_path,
        env=guarded_env({"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"), "GO": str(fake_go)}),
    )
    assert r.returncode == 0, r.stderr
    seen = log.read_text().splitlines()
    assert seen == [f"{out_arg}/0.2.0/a4sx-ipc-proxy-linux-amd64"]
    assert str(tmp_path) not in seen[0]
