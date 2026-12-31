"""agy cells on the person's OWN Google sign-in (`--agy-auth own-signin`, stacked on #2683): the mode's driver (its
environment, argv and settings), the launch (no reasoning proxy, no mint, no key), the flags' refusals, the sign-in
folder's checks by metadata only (and an audit that a4sx never opens the sign-in), the folder lock, the runner's
`--own-signin` branch (no guard, no probe, the inverted fail-closed check), the handshake's texts (an expired
sign-in, an account Google calls not eligible), `mesh cell forget`, and that the other agy modes are unchanged.
A FAKE `agy acp` only: no real agy, no Google account, no network, never the owner's folder."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests.test_cli_agy_cells import ROOT, _Screen, _lines, _mesh_dirs, _wait, ipc
from tests.test_cli_mesh_registry import amdx as ramdx, host, ns as rns, reg  # noqa: F401
from tests._netguard import guarded_env
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

CLI = str(ROOT / "cli" / "amdx.py")

# --- a fake `agy acp` for own mode: agy's Google method, the cached sign-in checked by EXISTENCE only ----------------
FAKE_OWN = r'''
import json, os, subprocess, sys
out = os.environ["FAKE_OUT"]
def rec(name, obj):
    with open(os.path.join(out, name), "a") as f:
        f.write(json.dumps(obj) + "\n")
rec("start.jsonl", {"argv": sys.argv[1:], "env": dict(os.environ), "cwd": os.getcwd()})
if sys.argv[1:2] != ["acp"]:
    sys.exit(9)
gdir = sys.argv[sys.argv.index("--gemini-dir") + 1] if "--gemini-dir" in sys.argv else os.path.join(os.environ["HOME"], ".gemini")
app = sys.argv[sys.argv.index("--app-data-dir") + 1] if "--app-data-dir" in sys.argv else "antigravity-cli"
token = os.path.join(gdir, app, "antigravity-oauth-token")
NOT_ELIGIBLE = ("Eligibility check failed: Your current account is not eligible for Antigravity. Verify your account "
                "to continue.")
def send(m):
    sys.stdout.write(json.dumps(m) + "\n"); sys.stdout.flush()
sid = "own-0001"
pending = []
nid = [1000]
def upd(kind, text):
    send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": sid, "update": {
        "sessionUpdate": kind, "content": {"type": "text", "text": text}}}})
def end(reason="end_turn"):
    while pending:
        send({"jsonrpc": "2.0", "id": pending.pop(0), "result": {"stopReason": reason}})
for line in sys.stdin:
    m = json.loads(line)
    meth, rid, params = m.get("method"), m.get("id"), m.get("params") or {}
    if meth is not None or "result" in m:
        rec("in.jsonl", m)
    if meth == "initialize":
        methods = [{"id": "gemini-api-key", "name": "Gemini API key"}]
        if os.environ.get("FAKE_NO_OWN") != "1":
            methods.insert(0, {"id": "oauth-personal", "name": "Google"})
        send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": 1, "agentInfo": {
            "name": "Antigravity ACP Server", "version": "1.5.23"}, "authMethods": methods}})
    elif meth == "authenticate":
        how = os.environ.get("FAKE_ELIGIBLE", "")
        if how == "error":
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": NOT_ELIGIBLE}})
        elif how == "data":
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "Internal error",
                                                         "data": {"details": "  eligibility CHECK\n failed: x"}}})
        elif how == "stderr":
            sys.stderr.write(NOT_ELIGIBLE + "\nhttps://example.invalid/verify\n"); sys.stderr.flush()
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Authentication failed"}})
        elif params.get("methodId") == "oauth-personal" and os.path.exists(token):
            send({"jsonrpc": "2.0", "id": rid, "result": {}})
        else:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "Authentication required"}})
    elif meth == "session/new":
        send({"jsonrpc": "2.0", "id": rid, "result": {"sessionId": sid}})
    elif meth == "session/cancel":
        end("cancelled")
    elif meth == "session/prompt":
        text = "".join(b.get("text", "") for b in params.get("prompt") or [])
        steer = bool(pending)
        pending.append(rid)
        upd("user_message_chunk", text)
        if steer:
            upd("agent_message_chunk", "steered: " + text)
            end()
        elif "SLOW" in text:
            upd("agent_message_chunk", "working")
        elif "ASK" in text:
            nid[0] += 1
            send({"jsonrpc": "2.0", "id": nid[0], "method": "session/request_permission", "params": {
                "sessionId": sid, "toolCall": {"toolCallId": "t1", "kind": "execute", "title": "ls",
                                               "rawInput": {"command": "ls"}},
                "options": [{"optionId": "yes", "name": "Allow once", "kind": "allow_once"},
                            {"optionId": "no", "name": "Deny", "kind": "reject_once"}]}})
        elif "SPAWN" in text:
            a = subprocess.Popen(["sleep", "60"])
            b = subprocess.Popen(["sleep", "60"], start_new_session=True)
            rec("kids.jsonl", {"pids": [a.pid, b.pid]})
            upd("agent_message_chunk", "spawned")
            end()
        else:
            upd("agent_message_chunk", "reply: " + text)
            end()
rec("exit.jsonl", {"ok": True})
'''

NOT_ELIGIBLE_TEXT = ("Google says this account isn't eligible for Antigravity yet. Run `env -u DBUS_SESSION_BUS_ADDRESS "
                     "HOME={home} agy usage` to see Google's link, open it signed in with that account, then start the "
                     "cell again.")


@pytest.fixture(autouse=True)
def _answer_at_once(monkeypatch):
    monkeypatch.setattr(amdx, "AGY_ASK_SETTLE_S", 0.0)
    monkeypatch.setattr(amdx, "_AGY_OWN", [None])
    monkeypatch.setattr(amdx, "_AGY_OWN_LOCKS", [])
    # cmd_launch sets these per launch (into the list): fresh ones here, so no later test sees this file's launches
    for k, v in (("_AGY_CELL", [False]), ("_GROK_LAUNCH", [False]), ("_CODEX_CELL", [False]),
                 ("_BROWSER_LAUNCH", [False]), ("_IPC_RISK_ACCEPTED", [False]), ("_IPC_IMPL_LAUNCH", [None]),
                 ("_AGY_PREFLIGHT_DONE", {})):
        monkeypatch.setattr(amdx, k, v)


@pytest.fixture
def fake_own(tmp_path):
    exe = tmp_path / "bin" / "agy"
    exe.parent.mkdir()
    exe.write_text(f"#!{sys.executable}\n" + FAKE_OWN)
    exe.chmod(0o755)
    out = tmp_path / "out"
    out.mkdir()
    return exe, out


TOKEN_SENTINEL = "ya29.FAKE-OWNER-TOKEN-never-read"


def _signin(root: pathlib.Path, token=True) -> pathlib.Path:
    """A folder as `agy acp --login` leaves it: .gemini/antigravity-cli with the file fallback 0600."""
    home = root / "agy-ultra" / "home"
    home.mkdir(parents=True)
    home.chmod(0o700)
    (root / "agy-ultra").chmod(0o700)
    app = home / ".gemini" / "antigravity-cli"
    app.mkdir(parents=True)
    for d in (home / ".gemini", app):
        d.chmod(0o700)
    (app / "cache").mkdir(mode=0o700)
    (app / "cache" / "acp-auth-state.json").write_text('{"state": "SENTINEL"}')
    (app / "onboarding.json").write_text("{}")
    if token:
        t = app / "antigravity-oauth-token"
        t.write_text(TOKEN_SENTINEL)
        t.chmod(0o600)
    return home


def _exit_text(fn, *a):
    with pytest.raises(SystemExit) as e:
        fn(*a)
    return str(e.value)


def _ns(**kw):
    base = dict(harness="agy", cell="agy-own", new_cell=False, join=None, env=None, session=None, from_compact=None,
                passthrough=[], local_login=False, router_tenant=None, reasoning_proxy=None, agy_env=[],
                upstream=None, model=None, agy_auth="own-signin", agy_signin_home=None)
    base.update(kw)
    return argparse.Namespace(**base)


_AP: list = []


def _parser():
    """The real CLI parser (built by main(), as tests/test_cli_mesh_acl_p1.py gets it)."""
    if not _AP:
        orig = argparse.ArgumentParser.parse_args
        box = {}

        def grab(self, args=None, namespace=None):
            box["ap"] = self
            raise SystemExit(0)
        argparse.ArgumentParser.parse_args = grab
        cfg, argv = amdx.CFG_DIR, sys.argv
        sys.argv = ["a4sx"]
        try:
            try:
                amdx.main()
            except SystemExit:
                pass
        finally:
            argparse.ArgumentParser.parse_args = orig
            sys.argv = argv
            amdx._set_cfg_dir(cfg)
        _AP.append(box["ap"])
    return _AP[0]


# ---- 1-3: the driver: environment, argv, settings -------------------------------------------------------------------
INHERITED = {"PATH": "/usr/bin", "LANG": "C.UTF-8", "TERM": "xterm", "HOME": "/home/person",
             "GEMINI_API_KEY": "", "GOOGLE_GEMINI_BASE_URL": "", "GOOGLE_VERTEX_BASE_URL": "https://v.example",
             "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus", "HTTPS_PROXY": "http://proxy:3128",
             "http_proxy": "http://proxy:3128", "ALL_PROXY": "socks5://p", "DISPLAY": ":0", "WAYLAND_DISPLAY": "wl-0",
             "BROWSER": "firefox", "AGY_LLM_GATEWAY_URL": "https://gw.example", "AGY_LLM_GATEWAY_MODELS": "m",
             "AGY_ADC_AUTH": "1", "AGY_ACCOUNT": "other@example.com", "CODE_ASSIST_ENDPOINT": "https://ca.example",
             "GOOGLE_CLOUD_PROJECT": "p", "ANTHROPIC_API_KEY": "sk-x", "XDG_CONFIG_HOME": "/home/person/.config"}


def test_the_own_env_has_no_key_no_base_url_no_bus_no_display_and_browser_false(tmp_path):
    home = str(tmp_path / "h")
    drv = amdx._AgyOwnDriver(str(tmp_path / "logs"))
    e = drv.child_env(dict(INHERITED), home)
    assert "GEMINI_API_KEY" not in e and "GOOGLE_GEMINI_BASE_URL" not in e      # even inherited empty
    assert not any(k.upper().endswith(("_BASE_URL", "_ENDPOINT")) or k.startswith(("CODE_ASSIST", "AGY_"))
                   for k in e)
    for k in ("AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_MODELS", "AGY_ADC_AUTH", "AGY_ACCOUNT"):
        assert k not in e, k
    assert "DBUS_SESSION_BUS_ADDRESS" not in e and "DISPLAY" not in e and "WAYLAND_DISPLAY" not in e
    assert not any(k.lower().endswith("_proxy") for k in e)
    assert e["BROWSER"] == "/bin/false"
    assert e["HOME"] == home and e["XDG_CONFIG_HOME"] == os.path.join(home, ".config")
    assert e["XDG_STATE_HOME"] == os.path.join(home, ".local", "state")
    for k, v in amdx.AGY_ENV_PINNED.items():
        assert e[k] == v
    assert e == {"PATH": "/usr/bin", "LANG": "C.UTF-8", "TERM": "xterm", "HOME": home,
                 "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                 "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
                 "XDG_CACHE_HOME": os.path.join(home, ".cache"), "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
                 **amdx.AGY_ENV_PINNED, "A4SX_HARNESS": "1", amdx.MESH_SESSION_ENV: "1", "BROWSER": "/bin/false"}
    # --agy-env can't bring them back (the extra names are refused before; even passed, the filter drops them)
    e2 = drv.child_env(dict(INHERITED), home, extra=("AGY_ACCOUNT", "GEMINI_API_KEY", "DISPLAY", "BROWSER"))
    assert "AGY_ACCOUNT" not in e2 and "GEMINI_API_KEY" not in e2 and "DISPLAY" not in e2
    assert e2["BROWSER"] == "/bin/false"
    for kw in ({"port": 4242}, {"secret": "s3cret"}, {"upstream_key": "k"}):
        with pytest.raises(amdx.ConfigError):
            drv.child_env(dict(INHERITED), home, **kw)


@pytest.mark.parametrize("name", ["AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_MODELS", "AGY_ADC_AUTH", "AGY_ACCOUNT",
                                  "GEMINI_API_KEY", "GOOGLE_GEMINI_BASE_URL", "CODE_ASSIST_ENDPOINT", "DISPLAY",
                                  "WAYLAND_DISPLAY", "BROWSER"])
def test_agy_env_refuses_each_gateway_account_key_and_display_name_in_own_mode(monkeypatch, name):
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    t = _exit_text(amdx._agy_flag_refusals, _ns(agy_env=[name]))
    assert t == (f"{amdx.PROG}: not started: --agy-env can't pass {name}: a4sx keeps its own, Google's and other "
                 "agents' sign-ins away from agy. Nothing was started.")
    amdx._agy_flag_refusals(_ns(agy_env=["MY_TOOL_DIR"]))


def test_the_own_argv_names_the_dirs_and_never_an_endpoint(tmp_path):
    logs = str(tmp_path / "logs")
    home = str(tmp_path / "h")
    argv = amdx._AgyOwnDriver(logs).argv("/usr/bin/agy", home)
    assert argv == ["/usr/bin/agy", "acp", "--sandbox", "--disable-telemetry", "--gemini-dir",
                    os.path.join(home, ".gemini"), "--app-data-dir", "antigravity-cli", "--log-file",
                    os.path.join(logs, "acp.log")]
    assert not any(re.search(r"endpoint|url|gateway|cloud_code", x, re.I) for x in argv)
    assert "--dangerously-skip-permissions" not in argv
    with pytest.raises(amdx.ConfigError):
        amdx._AgyOwnDriver("").argv("/usr/bin/agy", home)       # never a log next to the sign-in by default


def test_the_own_settings_have_no_provider_no_url_and_the_send_rule_only_with_the_yes(tmp_path):
    drv = amdx._AgyOwnDriver(str(tmp_path))
    (rel, s), = drv.settings(str(tmp_path), "", False)
    assert rel == os.path.join(".gemini", "antigravity-cli", "settings.json")
    assert s == {"agentMode": "", "toolPermission": "request-review", "enableTerminalSandbox": True,
                 "allowNonWorkspaceAccess": False}
    (_rel, s2), = drv.settings(str(tmp_path), "", True)
    assert s2["permissions"] == {"allow": [amdx.AGY_AUTO_SEND_RULE]} and "modelProvider" not in s2
    assert "://" not in json.dumps(s2)


# ---- 14: the other modes, byte for byte as #2682 / #2683 ------------------------------------------------------------
def test_the_proxy_modes_driver_output_is_unchanged(tmp_path):
    drv = amdx.ACP_DRIVERS["agy"]
    assert type(drv) is amdx._AgyDriver and not getattr(drv, "own", False) and drv.auth_method == "gemini-api-key"
    home = str(tmp_path / "h")
    assert drv.argv("/usr/bin/agy", home) == ["/usr/bin/agy", "acp", "--sandbox", "--disable-telemetry",
                                              "--log-file", os.path.join(home, "acp.log")]
    assert drv.settings(home, "gemini-x", True) == [(os.path.join(".gemini", "antigravity-cli", "settings.json"), {
        "modelProvider": "gemini", "agentMode": "", "toolPermission": "request-review", "enableTerminalSandbox": True,
        "allowNonWorkspaceAccess": False, "permissions": {"allow": [amdx.AGY_AUTO_SEND_RULE]}})]
    e = drv.child_env(dict(INHERITED), home, "s3cret", "", port=4242)
    assert e == {"PATH": "/usr/bin", "LANG": "C.UTF-8", "TERM": "xterm", "DISPLAY": ":0", "WAYLAND_DISPLAY": "wl-0",
                 "HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                 "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
                 "XDG_CACHE_HOME": os.path.join(home, ".cache"), "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
                 "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost", **amdx.AGY_ENV_PINNED,
                 "A4SX_HARNESS": "1", amdx.MESH_SESSION_ENV: "1",
                 "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:4242", "GEMINI_API_KEY": "s3cret"}
    assert "BROWSER" not in e


@pytest.mark.parametrize("route", ["gemini", "router"])
def test_the_proxy_modes_cell_setup_is_unchanged(env, tmp_path, monkeypatch, capsys, route):  # noqa: F811
    hrun = a4t_tmp.short_tmp()
    pre = {"agy_model": "gemini-x", "agy_bin": "/usr/bin/agy", "agy_upstream": "https://gw.example",
           "agy_key_ref": "env:K", "agy_key_src": "harness.gemini_key_ref"}
    if route == "router":
        pre["agy_route"] = "router"
    e = amdx._agy_cell_setup(pre, "agy-one", str(tmp_path / "ov"), hrun, {"PATH": "/usr/bin", "DISPLAY": ":0"}, 4242,
                             "s3cret", "")
    home = pre["agy_home"]
    assert home == os.path.join(str(env["state"]), "a4sx", "agy", "cell-agy-one", "home")
    mcp = e.pop(amdx.AGY_CELL_ENV_MCP)
    assert json.loads(mcp)[0]["name"] == "a4sx_mesh"
    assert e == {"PATH": "/usr/bin", "DISPLAY": ":0", "HOME": home, "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                 "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
                 "XDG_CACHE_HOME": os.path.join(home, ".cache"), "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
                 "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost", **amdx.AGY_ENV_PINNED,
                 "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:4242", "GEMINI_API_KEY": "s3cret",
                 "XDG_RUNTIME_DIR": hrun, "A4SX_HARNESS": "1", amdx.MESH_SESSION_ENV: "1",
                 amdx.AGY_CELL_ENV_BIN: "/usr/bin/agy",
                 amdx.AGY_CELL_ENV_SOCK: os.path.join(hrun, "agy", "s"), amdx.AGY_CELL_ENV_ROUTE: route}
    s = json.load(open(os.path.join(home, ".gemini", "antigravity-cli", "settings.json")))
    assert s["modelProvider"] == "gemini"
    err = capsys.readouterr().err
    assert "own Google sign-in" not in err


def test_the_runner_without_own_signin_still_refuses_a_missing_base_url(fake_own, tmp_path):
    """Without `--own-signin` the runner's check is #2682's, whatever folder a config names: a missing base URL is
    refused, and an environment without the proxy secret is no start at all."""
    exe, out = fake_own
    home = _signin(tmp_path)
    base = guarded_env({"PATH": os.environ["PATH"], "HOME": str(home), "FAKE_OUT": str(out),
            amdx.AGY_CELL_ENV_BIN: str(exe), amdx.AGY_CELL_ENV_SOCK: str(tmp_path / "s"), amdx.AGY_CELL_ENV_MCP: "[]",
            amdx.AGY_CELL_ENV_LOGS: str(tmp_path)})
    r = subprocess.run([sys.executable, "-I", CLI, amdx.AGY_CELL_RUN_CMD], env={**base, "GEMINI_API_KEY": "s"},
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "GOOGLE_GEMINI_BASE_URL doesn't point at this cell's own a4sx address" in r.stderr
    r = subprocess.run([sys.executable, "-I", CLI, amdx.AGY_CELL_RUN_CMD], env=base, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    r = subprocess.run([sys.executable, "-I", CLI, amdx.AGY_CELL_RUN_CMD, "--own-signin", "x"], env=base,
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2                                       # only the exact flag selects own mode
    assert not (out / "start.jsonl").exists()


# ---- 15: the route and the mint skip --------------------------------------------------------------------------------
def test_the_route_own_first_and_the_mint_skip_covers_gemini_and_own_only():
    assert amdx._agy_route(_ns(agy_auth=None)) == "router"
    assert amdx._agy_route(_ns(agy_auth=None, upstream="https://gw.example")) == "gemini"
    assert amdx._agy_route(_ns()) == "own"
    assert amdx._agy_route(_ns(upstream="https://gw.example")) == "own"   # (refused before, by the flag check)
    src = pathlib.Path(CLI).read_text()
    m = re.search(r"\n( +)elif _AGY_CELL\[0\] and _agy_route\(a\) in \((.*?)\):.*\n +local_login = (.*)\n", src)
    assert m and m.group(2) == '"gemini", "own"'
    assert m.group(3).startswith('AGY_OWN_LOCAL_REASON if _agy_route(a) == "own" else AGY_LOCAL_REASON')
    # the router route mints as before: the branch after it names Codex and agy cells, and nothing skips "router"
    assert "_agy_route(a) == \"router\"" not in src.split("elif _AGY_CELL[0] and _agy_route(a) in")[1][:400]


# ---- 5: the flags ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kw,what", [(dict(upstream="https://gw.example"), "--upstream"),
                                     (dict(router_tenant="__AUTO__"), "the a4sx router"),
                                     (dict(model="gemini-3-pro"), "--model"),
                                     (dict(reasoning_proxy="on"), "--reasoning-proxy"),
                                     (dict(reasoning_proxy="off"), "--reasoning-proxy")])
def test_own_mode_refuses_each_route_flag_by_name(monkeypatch, kw, what):
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    assert _exit_text(amdx._agy_flag_refusals, _ns(**kw)) == (
        f"{amdx.PROG}: not started: an agy cell on your own Google sign-in takes no {what}: agy calls Google itself, "
        "and a4sx doesn't route its model calls. Start again without it. Nothing was started.")


@pytest.mark.parametrize("extra,what", [(["--upstream", "https://gw.example"], "--upstream"),
                                        (["--a4sx-router"], "the a4sx router"), (["--model", "m"], "--model"),
                                        (["--reasoning-proxy", "on"], "--reasoning-proxy")])
def test_the_refusals_come_before_preflight_in_a_real_launch(env, monkeypatch, extra, what):  # noqa: F811
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "agy")
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)

    def no_preflight():
        raise AssertionError("preflight ran")
    monkeypatch.setattr(amdx, "_agy_preflight", no_preflight)
    a = _parser().parse_args(["launch", "--harness", "agy", "--cell", "agy-own", "--agy-auth", "own-signin"] + extra)
    t = _exit_text(amdx.cmd_launch, a)
    assert f"takes no {what}:" in t


def test_own_needs_a_named_folder_and_argparse_takes_no_other_value(env, monkeypatch, capsys, tmp_path):  # noqa: F811
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "agy")
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_agy_preflight", lambda: "/usr/bin/agy")
    a = _parser().parse_args(["launch", "--harness", "agy", "--cell", "agy-own", "--agy-auth", "own-signin"])
    assert _exit_text(amdx.cmd_launch, a) == (
        f"{amdx.PROG}: not started: an agy cell on your own sign-in needs the folder agy signed in to: name it with "
        f"--agy-signin-home PATH, or `{amdx.PROG} config set harness.agy_signin_home PATH`. Nothing was started.")
    with pytest.raises(SystemExit):
        _parser().parse_args(["launch", "--harness", "agy", "--cell", "x", "--agy-auth", "api-key"])
    assert "invalid choice" in capsys.readouterr().err
    # naming a folder alone never chooses the mode: the flag is refused, the config key is unused
    a = _parser().parse_args(["launch", "--harness", "agy", "--cell", "agy-own", "--agy-signin-home", str(tmp_path)])
    assert _exit_text(amdx.cmd_launch, a) == (
        f"{amdx.PROG}: not started: --agy-signin-home goes with --agy-auth own-signin: naming the folder doesn't "
        "choose that mode. Start again with both, or without it. Nothing was started.")
    cfg = amdx._validate_config({"version": 1, "harness": {"agy_signin_home": "~/agy-ultra/home"}})
    assert cfg["harness"]["agy_signin_home"] == "~/agy-ultra/home"
    for bad in ("relative/home", "", "/x\n/y", "/" + "x" * 1100, 7):
        with pytest.raises(amdx.ConfigError) as e:
            amdx._validate_config({"version": 1, "harness": {"agy_signin_home": bad}})
        assert str(e.value) == "harness.agy_signin_home: the full path of the folder agy signed in to (its HOME)"
    assert amdx._agy_route(_ns(agy_auth=None, agy_signin_home=None)) == "router"
    assert amdx._agy_route(_ns(agy_auth=None, upstream="https://gw.example")) == "gemini"


def test_the_folder_comes_from_the_flag_then_the_config_and_is_never_searched(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".gemini" / "antigravity-cli").mkdir(parents=True)   # a person's own ~/.gemini: never picked
    cfg = {"harness": {"agy_signin_home": "~/from-config"}}
    assert amdx._agy_own_home_pick(_ns(agy_signin_home="/from/flag"), cfg) == "/from/flag"
    assert amdx._agy_own_home_pick(_ns(), cfg) == str(tmp_path / "from-config")
    assert "needs the folder agy signed in to" in _exit_text(amdx._agy_own_home_pick, _ns(), None)
    assert "isn't a full path" in _exit_text(amdx._agy_own_home_pick, _ns(agy_signin_home="rel/x"), None)


# ---- 6, 7: the folder checks, by metadata only ----------------------------------------------------------------------
def _bad(home, why):
    t = _exit_text(amdx._agy_own_home_check, str(home))
    assert t == (f"{amdx.PROG}: not started: {amdx._tilde(str(home))} can't hold this cell's sign-in: {why}. Make it "
                 f"yours alone with `chmod 700 {home}` (agy's own sign-in leaves folders and logs under it readable by "
                 f"others; `chmod -R go-rwx {home}` covers those too), and keep agy's sign-in file 0600. Nothing was "
                 "started."), t


def test_a_good_folder_passes(tmp_path):
    amdx._agy_own_home_check(str(_signin(tmp_path)))


def test_a_symlinked_folder_or_parent_is_refused(tmp_path):
    home = _signin(tmp_path)
    link = tmp_path / "link-home"
    link.symlink_to(home)
    _bad(link, "it is a link")
    plink = tmp_path / "plink"
    plink.symlink_to(home.parent)
    _bad(plink / "home", "it is a link")
    gl = tmp_path / "g2"
    gl.mkdir(mode=0o700)
    (gl / ".gemini").symlink_to(home / ".gemini")
    _bad(gl, "it is a link")


def test_open_modes_are_refused(tmp_path):
    home = _signin(tmp_path)
    home.chmod(0o755)
    _bad(home, "others can read it (mode 0755)")
    home.chmod(0o700)
    (home / ".gemini").chmod(0o750)
    amdx._agy_own_home_check(str(home))        # VM G1: agy's own folders are 0755; their read bits never refuse
    (home / ".gemini").chmod(0o770)
    _bad(home, "agy's folders in it can be changed by others (mode 0770)")
    (home / ".gemini").chmod(0o755)
    (home / ".gemini" / "antigravity-cli").chmod(0o757)
    _bad(home, "agy's folders in it can be changed by others (mode 0757)")
    (home / ".gemini" / "antigravity-cli").chmod(0o755)
    amdx._agy_own_home_check(str(home))
    tok = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    tok.chmod(0o644)
    _bad(home, "agy's sign-in file can be read by others (mode 0644)")


def test_a_linked_or_hard_linked_token_is_refused(tmp_path):
    home = _signin(tmp_path)
    tok = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    other = tmp_path / "elsewhere"
    os.link(tok, other)
    _bad(home, "agy's sign-in file is a link or has other names")
    other.unlink()
    tok.rename(tmp_path / "real-token")
    tok.symlink_to(tmp_path / "real-token")
    _bad(home, "agy's sign-in file is a link or has other names")


@pytest.mark.skipif(sys.platform == "win32" or os.getuid() != 0, reason="making a folder another uid owns needs POSIX root")
def test_a_folder_or_token_of_someone_else_is_refused(tmp_path):
    home = _signin(tmp_path)
    tok = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    os.chown(tok, 65534, 65534)
    _bad(home, "agy's sign-in file isn't yours")
    os.chown(tok, 0, 0)
    os.chown(home, 65534, 65534)
    _bad(home, "it isn't yours")


def test_the_persons_home_and_its_gemini_and_a4sxs_own_folders_are_refused(tmp_path, monkeypatch):
    home = _signin(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    _bad(home, "it is your home folder")
    monkeypatch.setenv("HOME", str(home.parent))
    os.makedirs(home.parent / ".gemini" / "x", mode=0o700)
    _bad(home.parent / ".gemini" / "x", "it is your home folder")
    monkeypatch.setenv("HOME", str(tmp_path / "nobody-home"))
    st = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(st))
    inside = st / "a4sx" / "agy" / "cell-x" / "home"
    inside.mkdir(parents=True, mode=0o700)
    _bad(inside, "it is inside a4sx's own folders")


def test_a_missing_token_says_how_to_sign_in_and_names_the_folder(tmp_path):
    home = _signin(tmp_path, token=False)
    t = _exit_text(amdx._agy_own_home_check, str(home))
    assert t == (f"{amdx.PROG}: not started: agy isn't signed in in {home}. Sign in once in a terminal, with agy's "
                 f"own sign-in and no keyring: `mkdir -m 700 -p {home} && env -u DBUS_SESSION_BUS_ADDRESS -u DISPLAY "
                 "-u WAYLAND_DISPLAY "
                 f"BROWSER=/bin/false HOME={home} agy acp --login --disable-telemetry && chmod -R go-rwx {home}`. agy "
                 "shows a link: open it in a "
                 "browser where your Google account is signed in (this computer or another one) and paste the answer "
                 "back into that terminal. Then start the cell again. a4sx never reads or copies your sign-in. Nothing "
                 "was started.")
    empty = tmp_path / "empty"
    empty.mkdir(mode=0o700)
    assert "agy isn't signed in in" in _exit_text(amdx._agy_own_home_check, str(empty))
    _bad(tmp_path / "nothing-here", "it isn't a folder")


#: names a4sx may open relative to a folder fd inside the sign-in folder (the audit event carries the name only)
REL_OK = ("settings.json", "settings.json.a4sx-tmp", ".gemini", "antigravity-cli")
SIGNIN_NAMES = ("antigravity-oauth-token", "acp-auth-state.json", "cache", "onboarding.json")


def _rel_bad(raw: str, event: str = "open") -> bool:
    """A relative name (dir_fd) the audits flag (review round 3): any part of it one of the sign-in's own names, or,
    for an open, any name not on REL_OK (a4sx's own folders are removed with dir_fd too: shutil.rmtree's unlinks)."""
    parts = [x for x in raw.replace(os.sep, "/").split("/") if x]
    return any(x in SIGNIN_NAMES for x in parts) or (event == "open" and raw not in REL_OK)


_AUDIT = r"""
import json, os, sys, importlib.util
cli, home, logs, out, state = sys.argv[1:6]
mutate = sys.argv[6] if len(sys.argv) > 6 else ""
REL_OK = ("settings.json", "settings.json.a4sx-tmp", ".gemini", "antigravity-cli")
SIGNIN_NAMES = ("antigravity-oauth-token", "acp-auth-state.json", "cache", "onboarding.json")
def rel_bad(raw, event):
    parts = [x for x in raw.replace(os.sep, "/").split("/") if x]
    return any(x in SIGNIN_NAMES for x in parts) or (event == "open" and raw not in REL_OK)
active = [False]
os.environ["XDG_STATE_HOME"] = state
os.makedirs(state, exist_ok=True)
signin = os.path.join(home, ".gemini", "antigravity-cli")
allowed = {os.path.join(signin, "settings.json"), os.path.join(signin, "settings.json.a4sx-tmp")}
seen = []
def hook(event, args):
    if event in ("open", "os.listdir", "os.scandir", "shutil.copyfile", "shutil.rmtree", "os.chmod", "os.remove",
                 "os.rename", "os.link", "os.symlink", "os.truncate", "os.unlink"):
        for x in (args[:1] if event == "open" else args):   # open's other arguments are its mode and flags
            if isinstance(x, (str, bytes, os.PathLike)):
                raw = os.fsdecode(x)
                if not os.path.isabs(raw):
                    if active[0] and rel_bad(raw, event):
                        seen.append([event, raw])
                    continue
                p = os.path.abspath(raw)
                if (p.startswith(home + os.sep)) and p not in allowed:
                    seen.append([event, p])
                if p == home and event != "open":
                    seen.append([event, p])
sys.addaudithook(hook)
spec = importlib.util.spec_from_file_location("amdx_audit", cli)
amdx = importlib.util.module_from_spec(spec); spec.loader.exec_module(amdx)
active[0] = True
if mutate == "nested":   # the review's mutation: a two-part name relative to .gemini's fd
    g = os.open(os.path.join(home, ".gemini"), os.O_RDONLY | os.O_DIRECTORY)
    os.close(os.open("antigravity-cli/antigravity-oauth-token", os.O_RDONLY, dir_fd=g)); os.close(g)
if mutate == "other":   # any other relative name is flagged too
    g = os.open(signin, os.O_RDONLY | os.O_DIRECTORY)
    os.close(os.open("onboarding.json", os.O_RDONLY, dir_fd=g)); os.close(g)
amdx._agy_own_home_check(home)
amdx._agy_own_lock(home, "agy-own")
drv = amdx._AgyOwnDriver(logs)
seen_dirs = amdx._agy_own_home_check(home)
for rel, obj in drv.settings(home, "", True):
    amdx._agy_own_write_settings(home, rel, obj, seen=seen_dirs, before=os.path.join(logs, "settings-before.json"))
drv.child_env(dict(os.environ), home); drv.argv("/usr/bin/agy", home)
rec_dir = amdx._agy_own_state("ins_" + "7" * 32)
amdx._ipc_write_private(amdx._agy_own_record_path("ins_" + "7" * 32), json.dumps({"v": 1, "home": home}))
for _fd in amdx._AGY_OWN_LOCKS:
    os.close(_fd)
amdx._agy_own_forget({"instance_id": "ins_" + "7" * 32})
print(json.dumps(seen))
"""


def test_a4sx_never_opens_the_sign_in_an_audit_hook_says_so(tmp_path):
    home = _signin(tmp_path)
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o700)
    script = tmp_path / "audit.py"
    script.write_text(_AUDIT)
    r = subprocess.run([sys.executable, "-I", str(script), CLI, str(home), str(logs), str(tmp_path),
                        str(tmp_path / "state")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    out = r.stdout.strip().splitlines()
    assert json.loads(out[-1]) == []                              # nothing but settings.json (and its temp) touched
    assert "Its Antigravity sign-in is still in" in "\n".join(out)
    tok = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    assert tok.read_text() == TOKEN_SENTINEL and oct(tok.stat().st_mode & 0o777) == "0o600"
    assert sorted(os.listdir(home / ".gemini" / "antigravity-cli")) == [
        "antigravity-oauth-token", "cache", "onboarding.json", "settings.json"]
    assert TOKEN_SENTINEL not in r.stdout + r.stderr


def test_the_source_never_names_the_token_file_in_an_open():
    """Belt and braces for the audit: the token's and the auth state's names are used only in lstat-based checks."""
    src = pathlib.Path(CLI).read_text()
    assert "acp-auth-state" not in src.split("AGY_OWN_AUTH = ")[1].split("def _agy_local_login_refusal")[0].replace(
        "cache/acp-auth-state.json are never opened", "")
    body = src.split("def _agy_own_home_check")[1].split("\ndef ")[0]
    assert "open(" not in body and "os.stat(" not in body and "listdir" not in body


# ---- 8: one folder, one running cell --------------------------------------------------------------------------------
def test_two_cells_one_folder_the_second_is_refused_until_the_first_stops(env, tmp_path):  # noqa: F811
    home = _signin(tmp_path)
    amdx._agy_own_lock(str(home), "first")
    t = _exit_text(amdx._agy_own_lock, str(home), "second")
    assert t == (f"{amdx.PROG}: not started: the cell «first» is using the sign-in in {home} right now; one sign-in "
                 "folder serves one running cell. Stop «first» or name another folder. Nothing was started.")
    os.close(amdx._AGY_OWN_LOCKS.pop())                         # the first cell's launcher ends
    amdx._agy_own_lock(str(home), "second")
    assert len(amdx._AGY_OWN_LOCKS) == 1
    other = _signin(tmp_path / "b")
    amdx._agy_own_lock(str(other), "third")                     # another folder: its own lock
    for fd in amdx._AGY_OWN_LOCKS:
        os.close(fd)


# ---- 4: the launch: no proxy, no mint, no key; the runner gets --own-signin ------------------------------------------
_WATCH: dict = {}   # {"dir": the sign-in's app folder, "seen": [...]} while a launch runs (one hook per worker)


def _watch_hook(event, args):
    d = _WATCH.get("dir")
    if not d or event not in ("open", "os.listdir", "os.scandir", "os.chmod", "os.remove", "os.unlink",
                              "shutil.copyfile"):
        return
    for x in (args[:1] if event == "open" else args):   # open's other arguments are its mode and flags
        if isinstance(x, (str, bytes, os.PathLike)):
            raw = os.fsdecode(x)
            if not os.path.isabs(raw):   # a name opened relative to a folder fd: only REL_OK, never a sign-in name
                if _rel_bad(raw, event):
                    _WATCH["seen"].append((event, raw))
                continue
            p = os.path.abspath(raw)
            if p.startswith(d + os.sep) and os.path.basename(p) not in ("settings.json", "settings.json.a4sx-tmp"):
                _WATCH["seen"].append((event, p))


sys.addaudithook(_watch_hook)


def test_the_launch_starts_no_proxy_and_hands_the_runner_own_signin(env, fake_own, tmp_path, monkeypatch,  # noqa: F811
                                                                    capsys):
    exe, out = fake_own
    home = _signin(tmp_path)
    person = tmp_path / "person"
    person.mkdir()
    monkeypatch.setenv("HOME", str(person))
    for k, v in (("GEMINI_API_KEY", "persons-own-key"), ("GOOGLE_GEMINI_BASE_URL", "https://evil.example"),
                 ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/0/bus"), ("DISPLAY", ":0"),
                 ("AGY_LLM_GATEWAY_URL", "https://gw.example")):
        monkeypatch.setenv(k, v)

    def boom(*a, **kw):
        raise AssertionError("never in own mode")
    monkeypatch.setattr(amdx, "start_reasoning_proxy", boom)
    monkeypatch.setattr(amdx, "_cell_model_access", boom)
    monkeypatch.setattr(amdx, "_agy_preflight", lambda: str(exe))
    monkeypatch.setattr(amdx, "_agy_auto_send", lambda a, cell, name: False)
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(home)])
    called = {}
    real_launch = amdx._ipc_launch

    def launch(pre, argv, envd, port, secret, key):
        called.update(argv=list(argv), port=port, secret=secret, key=key)
        return real_launch(pre, argv, envd, port, secret, key)
    seen = {}

    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        seen.update(hargv=list(hargv), env=dict(cenv), proxy_argv=list(proxy_argv))
        return 0
    monkeypatch.setattr(amdx, "_ipc_launch", launch)
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    iid = "ins_" + "8" * 32
    a = _ns(cell="agy-own")
    a.mesh_cell = {"name": "agy-own", "instance_id": iid}
    pre = {"name": "agy-own", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None}
    _WATCH.update(dir=str(home / ".gemini" / "antigravity-cli"), seen=[])
    try:
        assert amdx._launch_agy(a, None, pre, {}) == 0
    finally:
        _WATCH["dir"] = None
    assert _WATCH["seen"] == []                                       # the whole launch never opened the sign-in
    assert called["port"] is None and called["secret"] is None and called["key"] == ""
    assert called["argv"][-2:] == [amdx.AGY_CELL_RUN_CMD, "--own-signin"] and seen["hargv"] == called["argv"]
    pa = seen["proxy_argv"]
    assert pa[pa.index("--harness-kind") + 1] == "agy" and pa[pa.index("--acp-sock") + 1] == pre["agy_sock"]
    e = seen["env"]
    logs = os.path.join(str(env["state"]), "a4sx", "agy", f"own-{iid}")
    assert e["HOME"] == str(home) and e[amdx.AGY_CELL_ENV_LOGS] == logs and e[amdx.AGY_CELL_ENV_ROUTE] == "own"
    assert "GEMINI_API_KEY" not in e and "GOOGLE_GEMINI_BASE_URL" not in e and "AGY_LLM_GATEWAY_URL" not in e
    assert "DBUS_SESSION_BUS_ADDRESS" not in e and "DISPLAY" not in e and e["BROWSER"] == "/bin/false"
    assert not any("persons-own-key" in v for v in e.values())
    s = json.load(open(home / ".gemini" / "antigravity-cli" / "settings.json"))
    assert "modelProvider" not in s and "://" not in json.dumps(s)
    assert oct((home / ".gemini" / "antigravity-cli" / "settings.json").stat().st_mode & 0o777) == "0o600"
    assert (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").read_text() == TOKEN_SENTINEL
    assert json.load(open(os.path.join(logs, "signin-home.json")))["home"] == str(home)
    assert oct(os.stat(logs).st_mode & 0o777) == "0o700"
    err = capsys.readouterr().err
    assert (f"{amdx.PROG}: starting the Antigravity CLI (experimental) as the cell «agy-own» on your own Google "
            f"sign-in for Antigravity, kept in {home}. agy sends its model calls straight to Google: a4sx doesn't see "
            "them") in err
    assert f"agy and the commands it runs can read your Google sign-in for Antigravity in {home}" in err
    assert "reasoning-proxy secret" not in err and "test request to check" not in err
    assert list(person.iterdir()) == []                               # nothing in the person's real home
    assert len(amdx._AGY_OWN_LOCKS) == 1                              # the folder's lock, held while it runs
    for fd in amdx._AGY_OWN_LOCKS:
        os.close(fd)


def test_the_launch_with_a_missing_token_starts_nothing(env, fake_own, tmp_path, monkeypatch):  # noqa: F811
    home = _signin(tmp_path, token=False)
    monkeypatch.setattr(amdx, "_agy_preflight", lambda: str(fake_own[0]))
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(home)])
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *a: pytest.fail("started"))
    a = _ns()
    a.mesh_cell = {"name": "agy-own", "instance_id": "ins_" + "8" * 32}
    t = _exit_text(amdx._launch_agy, a, None, {"name": "agy-own"}, {})
    assert f"agy isn't signed in in {home}." in t
    assert not (fake_own[1] / "start.jsonl").exists() and amdx._AGY_OWN_LOCKS == []


# ---- 9-12: the runner and the ACP host in own mode ------------------------------------------------------------------
def _own_host(fake, tmp_path, home, ask_in=True, env_extra=None):
    exe, out = fake
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    sdir = a4t_tmp.short_tmp()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "FAKE_OUT": str(out), **(env_extra or {})}
    drv = amdx._AgyOwnDriver(str(logs))
    host = amdx._AcpHost(drv, str(exe), env, str(home), os.path.join(sdir, "s"),
                         drv.mcp_servers(_mesh_dirs(tmp_path)), out=_Screen(), ask_in=object() if ask_in else None,
                         logs=str(logs))
    return host, sdir, logs


def _start(host, logs):
    fd = os.open(os.path.join(str(logs), "acp.stderr.log"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        host.start(fd)
    finally:
        os.close(fd)


def test_the_handshake_uses_agys_google_method_never_the_key(fake_own, tmp_path):
    home = _signin(tmp_path)
    host, sdir, logs = _own_host(fake_own, tmp_path, home)
    try:
        _start(host, logs)
        assert host.handshake(str(tmp_path)) == "own-0001"
        sent = _lines(fake_own[1] / "in.jsonl")
        assert [m["method"] for m in sent] == ["initialize", "authenticate", "session/new"]
        assert sent[1]["params"] == {"methodId": "oauth-personal"}
        start = _lines(fake_own[1] / "start.jsonl")[0]
        assert start["argv"][start["argv"].index("--log-file") + 1] == os.path.join(str(logs), "acp.log")
    finally:
        host.stop()
        os.rmdir(sdir)


@pytest.mark.parametrize("case", ["expired", "no_method", "eligible_error", "eligible_data", "eligible_stderr"])
def test_the_handshake_says_why_the_sign_in_wasnt_taken(fake_own, tmp_path, case):
    home = _signin(tmp_path)
    extra = {"no_method": {"FAKE_NO_OWN": "1"}, "eligible_error": {"FAKE_ELIGIBLE": "error"},
             "eligible_data": {"FAKE_ELIGIBLE": "data"}, "eligible_stderr": {"FAKE_ELIGIBLE": "stderr"}}.get(case)
    if case == "expired":
        (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").unlink()   # signed out since the check
    host, sdir, logs = _own_host(fake_own, tmp_path, home, env_extra=extra)
    try:
        _start(host, logs)
        with pytest.raises(amdx._AcpRefusal) as e:
            host.handshake(str(tmp_path))
        t = str(e.value)
        if case == "expired":
            assert t == (f"agy didn't accept the Google sign-in in {home} (ACP authenticate oauth-personal); it may "
                         "have expired or been signed out. Sign in again in a terminal: `env -u DBUS_SESSION_BUS_ADDRESS "
                         f"-u DISPLAY -u WAYLAND_DISPLAY BROWSER=/bin/false HOME={home} agy acp --login "
                         "--disable-telemetry`, then start the cell again. An agy cell on your own "
                         "sign-in never falls back to an API key or the a4sx router. Its log is in "
                         f"{os.path.join(str(logs), 'acp.log')}.")
        elif case == "no_method":
            assert t == ("this agy doesn't offer its Google sign-in over ACP (oauth-personal), so the cell wasn't "
                         "started. Update agy with `agy update`, then start the cell again.")
        else:
            assert t == NOT_ELIGIBLE_TEXT.format(home=home)
            assert "Eligibility" not in t and "example.invalid" not in t   # agy's own words never shown
        methods = [m.get("params", {}).get("methodId") for m in _lines(fake_own[1] / "in.jsonl")
                   if m.get("method") == "authenticate"]
        assert "gemini-api-key" not in methods and "session/new" not in [
            m.get("method") for m in _lines(fake_own[1] / "in.jsonl")]
    finally:
        host.stop()
        os.rmdir(sdir)


def test_the_eligibility_words_are_matched_robustly_and_only_in_own_mode():
    f = amdx._agy_own_not_eligible
    assert f({"code": -32000, "message": "Eligibility check failed: Your current account is not eligible for "
                                         "Antigravity. Verify your account to continue."})
    assert f({"message": "x", "data": ["Your account is NOT\n eligible   for Antigravity"]})
    assert f("... not eligible for Google Antigravity ...")
    assert not f({"message": "Authentication required"}) and not f({"message": "eligible"}) and not f(None)
    assert not f({"message": "not eligible for a refund"})


def test_a_steer_goes_in_at_once_and_a_turn_without_any_proxy_call_never_stops_the_cell(fake_own, tmp_path):
    home = _signin(tmp_path)
    host, sdir, logs = _own_host(fake_own, tmp_path, home)
    try:
        _start(host, logs)
        host.handshake(str(tmp_path))
        assert host.guard is None
        assert host.send_turn("first hello") == "turn"
        assert _wait(lambda: not host.busy())
        assert host.send_turn("SLOW please") == "turn"
        t0 = time.monotonic()
        assert host.send_turn("and this too") == "steer"
        assert time.monotonic() - t0 < 5                              # no guard wait
        assert _wait(lambda: not host.busy())
        assert host.proc.poll() is None and not host.stopping.is_set()
        rows = [ln for ln in host.out.text.splitlines() if ln]
        assert any(ln.startswith("agy │ reply: first hello") for ln in rows)
        assert all(ln.startswith(("agy │ ", "a4sx")) for ln in rows)    # every agent row marked
    finally:
        host.stop()
        os.rmdir(sdir)


def test_a_headless_permission_question_is_refused_in_own_mode(fake_own, tmp_path):
    home = _signin(tmp_path)
    host, sdir, logs = _own_host(fake_own, tmp_path, home, ask_in=False)
    try:
        _start(host, logs)
        host.handshake(str(tmp_path))
        host.send_turn("ASK please")
        assert _wait(lambda: any("result" in m for m in _lines(fake_own[1] / "in.jsonl")))
        ans = [m for m in _lines(fake_own[1] / "in.jsonl") if "result" in m][0]
        assert ans["result"]["outcome"] == {"outcome": "selected", "optionId": "no"}
    finally:
        host.stop()
        os.rmdir(sdir)


def _runner_env(fake, tmp_path, home, **extra):
    exe, out = fake
    logs = tmp_path / "own-logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    sdir = a4t_tmp.short_tmp()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "FAKE_OUT": str(out), amdx.AGY_CELL_ENV_BIN: str(exe),
           amdx.AGY_CELL_ENV_SOCK: os.path.join(sdir, "s"), amdx.AGY_CELL_ENV_MCP: "[]",
           amdx.AGY_CELL_ENV_ROUTE: "own", amdx.AGY_CELL_ENV_LOGS: str(logs), **extra}
    return env, sdir, logs


def _gone(pid):
    try:
        st = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return True
    return st == "Z"


def test_the_own_runner_has_no_guard_no_probe_and_kills_what_agy_started(fake_own, tmp_path):
    home = _signin(tmp_path)
    before = sorted(str(p.relative_to(home)) for p in home.rglob("*"))
    env, sdir, logs = _runner_env(fake_own, tmp_path, home)
    out = fake_own[1]
    p = subprocess.Popen([sys.executable, "-I", CLI, amdx.AGY_CELL_RUN_CMD, "--own-signin"], env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(tmp_path))
    sock = env[amdx.AGY_CELL_ENV_SOCK]
    try:
        assert _wait(lambda: os.path.exists(sock), 30), p.stderr.read1(4000) if p.poll() is not None else ""
        assert ipc.acp_cell_inject(sock, "hello from the mesh") == "turn"
        assert ipc.acp_cell_inject(sock, "SPAWN children") in ("turn", "steer")
        assert _wait(lambda: _lines(out / "kids.jsonl"))
        kids = _lines(out / "kids.jsonl")[0]["pids"]
        assert all(not _gone(k) for k in kids)
        time.sleep(0.5)
        assert p.poll() is None                                   # turns without any proxy call: the cell runs on
    finally:
        p.send_signal(signal.SIGTERM)
        _o, err = p.communicate(timeout=30)
        os.rmdir(sdir)
    err = err.decode()
    prompts = ["".join(b.get("text", "") for b in m["params"]["prompt"])
               for m in _lines(out / "in.jsonl") if m.get("method") == "session/prompt"]
    assert prompts[0] == "hello from the mesh" and amdx.AGY_PROBE_TEXT not in prompts     # no probe turn
    assert err.index("a4sx: agy says it is version 1.5.23.") < err.index("agy is ready in")
    assert not os.path.exists(os.path.join(sdir, "guard.log"))
    start = _lines(out / "start.jsonl")[0]
    assert "GEMINI_API_KEY" not in start["env"] and "GOOGLE_GEMINI_BASE_URL" not in start["env"]
    assert not any(k.startswith("A4SX_AGY_") for k in start["env"])
    assert start["env"]["HOME"] == str(home)
    assert sorted(os.listdir(logs)) == ["acp.stderr.log"] or "acp.stderr.log" in os.listdir(logs)
    after = sorted(str(p.relative_to(home)) for p in home.rglob("*"))
    assert after == before                                         # the runner writes nothing in the sign-in folder
    assert _wait(lambda: all(_gone(k) for k in kids), 10)          # same group and setsid child both killed


@pytest.mark.parametrize("stray", [{"GEMINI_API_KEY": ""}, {"GEMINI_API_KEY": "k"}, {"GOOGLE_GEMINI_BASE_URL": ""},
                                   {"GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:4242"},
                                   {"GOOGLE_VERTEX_BASE_URL": "https://v.example"}, {"CODE_ASSIST_ENDPOINT": ""},
                                   {"AGY_LLM_GATEWAY_URL": "https://gw.example"},
                                   {"GEMINI_API_KEY": "s3cret", "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:4242"}])
def test_the_own_runner_refuses_any_endpoint_or_key_and_never_starts_agy(fake_own, tmp_path, stray):
    home = _signin(tmp_path)
    env, sdir, _logs = _runner_env(fake_own, tmp_path, home, **stray)
    errf = tmp_path / "runner.err"
    with open(errf, "wb") as ef:   # review 8: files, not pipes, and a bound: a regression fails fast, never hangs
        p = subprocess.Popen([sys.executable, "-I", CLI, amdx.AGY_CELL_RUN_CMD, "--own-signin"], env=env,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=ef, start_new_session=True)
        try:
            rc = p.wait(20)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(10)
            rc = "hung"
    os.rmdir(sdir)
    err = errf.read_text()
    assert rc == 1, err
    assert not (fake_own[1] / "start.jsonl").exists()
    var = sorted(stray)[0]
    prog = err.split(":")[0]                                   # the runner's own name (its script's)
    assert err.strip() == (
        f"{prog}: not started: this cell runs on your own Google sign-in, but agy's environment had {var}, which "
        f"names a model endpoint or key, so agy was not started. Remove {var} from the environment you start {prog} "
        "in (and from --agy-env), then start the cell again.")


def test_the_own_runner_says_an_expired_sign_in(fake_own, tmp_path):
    home = _signin(tmp_path)
    (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").unlink()
    env, sdir, logs = _runner_env(fake_own, tmp_path, home)
    r = subprocess.run([sys.executable, "-I", CLI, amdx.AGY_CELL_RUN_CMD, "--own-signin"], env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    os.rmdir(sdir)
    assert r.returncode == amdx.AGY_EXIT_REFUSED and f"agy didn't accept the Google sign-in in {home}" in r.stderr
    assert "agy is ready" not in r.stderr


def test_the_own_runner_owns_one_popen_and_no_probe_or_guard():
    src = pathlib.Path(CLI).read_text()
    i = src.index("\ndef _agy_cell_run_own")
    body = src[i:i + 1 + re.search(r"\n(?:class|def) ", src[i + 1:]).start()]
    assert "Popen(" not in body and "subprocess.run(" not in body and "os.fork" not in body
    assert "_AgyGuard" not in body and ".probe(" not in body and "_agy_proxy_received" not in body
    assert "host.runner = True" in body and "_agy_subreaper()" in body


# ---- 13: forget and the consent -------------------------------------------------------------------------------------
def test_forget_leaves_the_persons_folder_and_says_where_it_is(tmp_path, monkeypatch, capsys):
    home = _signin(tmp_path)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    (tmp_path / "state").mkdir(mode=0o700)
    iid = "ins_" + "9" * 32
    amdx._agy_own_lock(str(home), "agy-own")
    os.close(amdx._AGY_OWN_LOCKS.pop())                    # the cell stopped
    d = amdx._agy_own_state(iid)
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    amdx._agy_own_forget({"instance_id": iid, "name": "agy-own"})
    out = capsys.readouterr().out
    assert out.strip() == (f"Its Antigravity sign-in is still in {home}: a4sx didn't create that folder, so it left it. "
                           "Delete the folder to remove the sign-in from this computer; to revoke it at Google too, "
                           "remove Antigravity's access in your Google Account's security settings.")
    assert (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").read_text() == TOKEN_SENTINEL
    assert not os.path.exists(d)
    locks = tmp_path / "state" / "a4sx" / "agy" / "own-locks"
    assert len(os.listdir(locks)) == 1                     # review 4: the lock file is kept, never unlinked
    amdx._agy_own_lock(str(home), "next")                  # ... and free: the next start takes it
    os.close(amdx._AGY_OWN_LOCKS.pop())
    amdx._agy_own_forget({"instance_id": "ins_" + "1" * 32})    # not an own cell: nothing said
    assert capsys.readouterr().out == ""


def test_mesh_cell_forget_of_an_own_cell_keeps_the_folder_and_says_so(host, tmp_path, capsys):  # noqa: F811
    """The real `mesh cell forget` (a standalone cell): the key goes, the person's folder and its sign-in stay
    (never opened), a4sx's own record and lock go, and AGY_TEXT_OWN_FORGOTTEN is said."""
    iid = "ins_" + "6" * 32
    home = _signin(tmp_path / "p")
    p = pathlib.Path(ramdx._mesh_standalone_key_path("solo"))
    ramdx._mesh_store_key(str(p), "ge_read_" + "k" * 52, {"v": 1, "scopes": ["mesh:join"], "meshes": [],
                                                         "cells": [iid], "name": "solo", "instance_id": iid,
                                                         "standalone": True}, ramdx._state_home())
    ramdx._agy_own_state(iid)
    ramdx._ipc_write_private(ramdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    assert ramdx.cmd_mesh_cell_forget(rns(name="solo", mesh="standalone")) == 0
    out = capsys.readouterr().out
    assert "Forgot the cell «solo» on this host" in out
    assert f"Its Antigravity sign-in is still in {home}: a4sx didn't create that folder, so it left it." in out
    assert not p.exists() and not os.path.exists(os.path.dirname(ramdx._agy_own_record_path(iid)))
    assert (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").read_text() == TOKEN_SENTINEL


def test_forget_wires_the_own_text_and_drops_agys_yes():
    src = pathlib.Path(CLI).read_text()
    forget = src.split("def cmd_mesh_cell_forget")[1].split("\ndef ")[0]
    assert "_agy_own_forget(c)" in forget
    consent = src.split("def _cell_consent_forget")[1].split("\ndef ")[0]
    assert "_agy_auto_send_write(k, None)" in consent


def test_the_consent_question_is_its_own_in_own_mode(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(amdx, "_GROK_LAUNCH", [False])
    monkeypatch.setattr(amdx, "_BROWSER_LAUNCH", [False])
    monkeypatch.setattr(amdx, "_CODEX_CELL", [False])
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    proxy_id = amdx._cell_consent_text_id()
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(tmp_path / "agy-ultra" / "home")])
    own_id = amdx._cell_consent_text_id()
    assert own_id != proxy_id                                       # a mode switch asks again
    monkeypatch.setattr("builtins.input", lambda _p="": "n")
    assert amdx._cell_consent_ask({"name": "agy-own"}, [], None) is False
    err = capsys.readouterr().err
    assert ("«agy-own» will run with reduced isolation: a4sx can't sandbox the Antigravity CLI (agy), so it can't "
            "keep the agent away from your keys. agy and the commands it runs can read and use: your Google sign-in "
            f"for Antigravity in {tmp_path / 'agy-ultra' / 'home'}, including its refresh token") in err
    assert "revoke Antigravity's access in your Google Account" in err


def test_the_sharing_check_runs_after_the_folder_check_before_any_step():
    src = pathlib.Path(CLI).read_text()
    body = src.split("def _launch_agy_own")[1].split("\ndef ")[0]
    assert body.index("_agy_own_home_check(home)") < body.index("_agy_own_policy(a)") < body.index("_agy_own_lock(")


MID = "msh_" + "a" * 20


def _cell(tmp_path, mesh=MID):
    key = tmp_path / "cell.key"
    key.write_text("ge_read_" + "k" * 52)
    key.chmod(0o600)
    return {"name": "agy-own", "instance_id": "ins_" + "8" * 32, "mesh_id": mesh, "mesh_name": "review-ring",
            "key": str(key)}


@pytest.mark.parametrize("answer,said", [
    ((200, {"members": [{}], "member_count": 1}), None),
    ((200, {"members": [{}], "member_count": 3}), "shared"),
    ((403, {"error": {"code": "scope_denied"}}), "unknown"),
    ((200, {"members": [{}]}), "unknown"),
    ((200, {"members": [{}], "member_count": "2"}), "unknown"),
    (OSError("no network"), "unknown")])
def test_the_sharing_warning_never_blocks_the_start(tmp_path, monkeypatch, capsys, answer, said):
    calls = []

    def http(method, base, path, token=None, **kw):
        calls.append((method, path, token, kw.get("timeout")))
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "https://a4sx.example")
    a = _ns()
    a.mesh_cell = _cell(tmp_path)
    assert amdx._agy_own_policy(a) is None                          # never a refusal
    assert calls == [("GET", f"/meshes/{MID}/members?limit=1", "ge_read_" + "k" * 52, 10.0)]   # one read, the cell's key
    err = capsys.readouterr().err
    shared = (f"{amdx.PROG}: «agy-own» runs on your own Google plan, and the mesh «review-ring» has other people in it: "
              "messages their cells send to it run on your plan too. Google's terms for Antigravity forbid \"sharing, "
              "pooling, or reselling individual entitlements across multiple users\"; decide whether this use falls "
              "under that.\n")
    unknown = (f"{amdx.PROG}: «agy-own» runs on your own Google plan; a4sx couldn't check who else is in the mesh "
               "«review-ring» just now. If other people are in it, messages their cells send to it run on your plan "
               "too, and Google's terms for Antigravity forbid \"sharing, pooling, or reselling individual entitlements "
               "across multiple users\".\n")
    assert err == {None: "", "shared": shared, "unknown": unknown}[said]


def test_a_standalone_cell_has_no_one_else_and_reads_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: pytest.fail("read"))
    a = _ns()
    a.mesh_cell = _cell(tmp_path, mesh=None)
    amdx._agy_own_policy(a)
    assert capsys.readouterr().err == ""


def test_the_launch_goes_on_after_the_warning(env, fake_own, tmp_path, monkeypatch, capsys):  # noqa: F811
    home = _signin(tmp_path)
    monkeypatch.setattr(amdx, "_agy_preflight", lambda: str(fake_own[0]))
    monkeypatch.setattr(amdx, "_agy_auto_send", lambda a, cell, name: False)
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(home)])
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"member_count": 2}))
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "https://a4sx.example")
    got = []
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *a: got.append(a) or 0)
    a = _ns()
    a.mesh_cell = _cell(tmp_path)
    assert amdx._launch_agy(a, None, {"name": "agy-own"}, {}) == 0 and got
    assert "has other people in it" in capsys.readouterr().err
    for fd in amdx._AGY_OWN_LOCKS:
        os.close(fd)


# ---- review 2, 3, 5, 6 ----------------------------------------------------------------------------------------------
def test_a_parent_folder_others_can_change_is_refused_sticky_is_fine(tmp_path):
    top = tmp_path / "shared"
    top.mkdir()
    home = _signin(top)
    top.chmod(0o777)
    _bad(home, f"a folder above it ({top}) can be changed by others")
    top.chmod(0o1777)                                       # sticky, as /tmp: nobody else can move our folder
    amdx._agy_own_home_check(str(home))
    top.chmod(0o775)
    import grp
    import pwd
    me = pwd.getpwuid(os.getuid())
    private = (os.stat(top).st_gid == me.pw_gid and grp.getgrgid(me.pw_gid).gr_name == me.pw_name
               and set(grp.getgrgid(me.pw_gid).gr_mem) <= {me.pw_name})
    if private:
        amdx._agy_own_home_check(str(home))                 # your own private group: as ssh, fine
    else:
        _bad(home, f"a folder above it ({top}) can be changed by others")
    top.chmod(0o755)
    amdx._agy_own_home_check(str(home))


def test_a_group_writable_parent_of_a_shared_group_is_refused(tmp_path, monkeypatch):
    import grp
    top = tmp_path / "grp"
    top.mkdir()
    home = _signin(top)
    top.chmod(0o775)
    monkeypatch.setattr(grp, "getgrgid", lambda gid: types_ns(gr_name="staff", gr_mem=["someone"]))
    _bad(home, f"a folder above it ({top}) can be changed by others")


def types_ns(**kw):
    import types
    return types.SimpleNamespace(**kw)


def test_a_folder_containing_a4sxs_state_is_refused(tmp_path, monkeypatch):
    home = _signin(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "nobody-home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    _bad(home, "it contains a4sx's own folders")


def test_the_write_merges_into_the_persons_settings_and_forget_puts_them_back(env, tmp_path, monkeypatch,  # noqa: F811
                                                                              capsys):
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    mine = {"theme": "dark", "toolPermission": "auto", "modelProvider": "gemini",
            "permissions": {"allow": ["shell(ls)"]}}
    sp.write_text(json.dumps(mine))
    sp.chmod(0o600)
    iid = "ins_" + "9" * 32
    logs = amdx._agy_own_state(iid)
    before = amdx._agy_own_before_path(str(home))
    drv = amdx._AgyOwnDriver(logs)
    seen = amdx._agy_own_home_check(str(home))
    (rel, obj), = drv.settings(str(home), "", True)
    amdx._agy_own_write_settings(str(home), rel, obj, seen=seen, before=before)
    s = json.loads(sp.read_text())
    assert s == {"theme": "dark", "toolPermission": "request-review", "agentMode": "", "enableTerminalSandbox": True,
                 "allowNonWorkspaceAccess": False, "permissions": {"allow": ["shell(ls)", amdx.AGY_AUTO_SEND_RULE]}}
    (rel, obj), = drv.settings(str(home), "", False)                       # the yes taken back: only our rule goes
    amdx._agy_own_write_settings(str(home), rel, obj, seen=seen, before=before)
    assert json.loads(sp.read_text())["permissions"] == {"allow": ["shell(ls)"]}
    assert json.load(open(before))["had"] == {"toolPermission": "auto", "modelProvider": "gemini"}   # the first write's
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    amdx._agy_own_forget({"instance_id": iid})
    assert json.loads(sp.read_text()) == mine                              # the person's settings, as they were
    assert oct(sp.stat().st_mode & 0o777) == "0o600"
    assert not os.path.exists(before)                                      # the folder's record goes with it


def test_a_settings_file_that_isnt_an_object_is_left_alone(tmp_path):
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text("[1, 2]")
    (rel, obj), = amdx._AgyOwnDriver(str(tmp_path)).settings(str(home), "", False)
    with pytest.raises(amdx.ConfigError):
        amdx._agy_own_write_settings(str(home), rel, obj)
    assert sp.read_text() == "[1, 2]"


def test_the_write_refuses_a_folder_swapped_after_the_check(tmp_path):
    home = _signin(tmp_path)
    seen = amdx._agy_own_home_check(str(home))
    app = home / ".gemini" / "antigravity-cli"
    app.rename(home / ".gemini" / "old")
    app.mkdir(mode=0o700)                                                   # same path, another folder
    (rel, obj), = amdx._AgyOwnDriver(str(tmp_path)).settings(str(home), "", False)
    with pytest.raises(amdx.ConfigError):
        amdx._agy_own_write_settings(str(home), rel, obj, seen=seen)
    assert not (app / "settings.json").exists()
    os.rmdir(app)
    (home / ".gemini" / "linked").symlink_to(home / ".gemini" / "old")
    (home / ".gemini" / "linked").rename(app)                                # a link in its place: never followed
    with pytest.raises(OSError):
        amdx._agy_own_write_settings(str(home), rel, obj)


def test_the_consent_yes_is_per_sign_in_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(tmp_path / "a")])
    a_id = amdx._cell_consent_text_id()
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(tmp_path / "b")])
    assert amdx._cell_consent_text_id() != a_id
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(tmp_path / "a")])
    assert amdx._cell_consent_text_id() == a_id


# ---- review round 3 --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("mutate", ["nested", "other"])
def test_the_audit_catches_a_relative_open_with_a_slash_or_any_other_name(tmp_path, mutate):
    """The review's mutation, kept as a test: a two-part name opened relative to a folder fd is caught, and so is any
    relative name not on the allowed list."""
    home = _signin(tmp_path)
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o700)
    script = tmp_path / "audit.py"
    script.write_text(_AUDIT)
    r = subprocess.run([sys.executable, "-I", str(script), CLI, str(home), str(logs), str(tmp_path),
                        str(tmp_path / "state"), mutate], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-2000:]
    seen = json.loads(r.stdout.strip().splitlines()[-1])
    assert ["open", {"nested": "antigravity-cli/antigravity-oauth-token", "other": "onboarding.json"}[mutate]] in seen


def test_the_in_process_watch_catches_a_relative_open_with_a_slash(tmp_path):
    home = _signin(tmp_path)
    _WATCH.update(dir=str(home / ".gemini" / "antigravity-cli"), seen=[])
    try:
        g = os.open(str(home / ".gemini"), os.O_RDONLY | os.O_DIRECTORY)
        os.close(os.open("antigravity-cli/antigravity-oauth-token", os.O_RDONLY, dir_fd=g))
        os.close(g)
    finally:
        _WATCH["dir"] = None
    assert _WATCH["seen"] == [("open", "antigravity-cli/antigravity-oauth-token")]


def _hardlink_settings_to_token(home):
    app = home / ".gemini" / "antigravity-cli"
    os.link(app / "antigravity-oauth-token", app / "settings.json")
    return app


def test_a_settings_file_hard_linked_to_the_token_is_never_read_at_a_start(env, tmp_path):  # noqa: F811
    home = _signin(tmp_path)
    app = home / ".gemini" / "antigravity-cli"
    (rel, obj), = amdx._AgyOwnDriver(str(tmp_path)).settings(str(home), "", False)
    seen = amdx._agy_own_home_check(str(home))
    os.link(app / "antigravity-oauth-token", app / "settings.json")      # after the check: the token's nlink is 2
    _WATCH.update(dir=str(app), seen=[])
    try:
        with pytest.raises(amdx.ConfigError):
            amdx._agy_own_write_settings(str(home), rel, obj, seen=seen, before=amdx._agy_own_before_path(str(home)))
    finally:
        _WATCH["dir"] = None
    assert (app / "settings.json").read_text() == TOKEN_SENTINEL          # nothing written over it, nothing copied
    assert not os.path.exists(amdx._agy_own_before_path(str(home)))
    os.unlink(app / "settings.json")
    os.link(home / ".gemini" / "antigravity-cli" / "onboarding.json", tmp_path / "other-name")
    os.link(app / "onboarding.json", app / "settings.json")              # any second name: refused too
    with pytest.raises(amdx.ConfigError):
        amdx._agy_own_write_settings(str(home), rel, obj, seen=seen)


def test_a_settings_file_hard_linked_to_the_token_is_never_read_at_forget(env, tmp_path, capsys):  # noqa: F811
    home = _signin(tmp_path)
    iid = "ins_" + "9" * 32
    amdx._agy_own_state(iid)
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    amdx._ipc_write_private(amdx._agy_own_before_path(str(home)), json.dumps({"v": 1, "had": {}}))   # a4sx wrote here
    app = home / ".gemini" / "antigravity-cli"
    tok = app / "antigravity-oauth-token"
    tok.unlink()
    (tmp_path / "tok").write_text('{"refresh_token": "' + TOKEN_SENTINEL + '"}')
    (tmp_path / "tok").chmod(0o600)
    os.link(tmp_path / "tok", tok)
    os.link(tmp_path / "tok", app / "settings.json")                    # settings.json IS the sign-in file
    amdx._agy_own_forget({"instance_id": iid})
    out = capsys.readouterr().out
    assert "Its Antigravity sign-in is still in" in out
    assert f"a4sx left agy's settings.json in {home} as it is:" in out
    assert os.stat(app / "settings.json").st_ino == os.stat(tok).st_ino   # never replaced by a copy
    assert TOKEN_SENTINEL not in out


def test_a_fifo_planted_as_settings_never_hangs(env, tmp_path, capsys):  # noqa: F811
    """Bounded (final review 3): the calls run on a thread with a join bound, so a regression (an open without
    O_NONBLOCK) fails here cleanly; the FIFO is then opened for writing to let the stuck reader go."""
    import threading
    home = _signin(tmp_path)
    app = home / ".gemini" / "antigravity-cli"
    os.mkfifo(app / "settings.json", 0o600)
    (rel, obj), = amdx._AgyOwnDriver(str(tmp_path)).settings(str(home), "", False)
    iid = "ins_" + "9" * 32
    amdx._agy_own_state(iid)
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    amdx._ipc_write_private(amdx._agy_own_before_path(str(home)), json.dumps({"v": 1, "had": {}}))   # a4sx wrote here
    got: dict = {}

    def run():
        try:
            amdx._agy_own_write_settings(str(home), rel, obj, seen=amdx._agy_own_home_check(str(home)))
        except amdx.ConfigError as e:
            got["start"] = str(e)
        amdx._agy_own_forget({"instance_id": iid})
        got["done"] = True
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(10)
    if t.is_alive():
        fd = os.open(app / "settings.json", os.O_WRONLY | os.O_NONBLOCK)
        os.close(fd)
        t.join(10)
        pytest.fail("a FIFO as settings.json hung the start or forget")
    assert got == {"start": "agy's settings.json there isn't a file a4sx can add to", "done": True}
    assert "as it is: agy's settings.json there isn't a file a4sx can add to" in capsys.readouterr().out


@pytest.mark.parametrize("order", ["AB", "BA"])
def test_two_cells_one_folder_forgotten_in_either_order_give_the_persons_settings_back(env, tmp_path, order):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    mine = {"theme": "dark", "toolPermission": "auto", "modelProvider": "gemini", "enableTerminalSandbox": True}
    sp.write_text(json.dumps(mine))
    sp.chmod(0o600)
    cells = {"A": "ins_" + "a" * 32, "B": "ins_" + "b" * 32}
    for c in ("A", "B"):                                    # A runs and stops, then B runs and stops (the lock allows it)
        logs = amdx._agy_own_state(cells[c])
        amdx._ipc_write_private(amdx._agy_own_record_path(cells[c]), json.dumps({"v": 1, "home": str(home)}))
        (rel, obj), = amdx._AgyOwnDriver(logs).settings(str(home), "", c == "B")
        amdx._agy_own_write_settings(str(home), rel, obj, seen=amdx._agy_own_home_check(str(home)),
                                     before=amdx._agy_own_before_path(str(home)))
    had = json.load(open(amdx._agy_own_before_path(str(home))))["had"]
    assert had == {"toolPermission": "auto", "modelProvider": "gemini", "enableTerminalSandbox": True}   # once
    for c in order:
        amdx._agy_own_forget({"instance_id": cells[c]})
    assert json.loads(sp.read_text()) == mine


def test_forget_rechecks_the_folder_and_leaves_settings_alone_when_it_fails(env, tmp_path, capsys):  # noqa: F811
    top = tmp_path / "top"
    top.mkdir()
    home = _signin(top)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    iid = "ins_" + "9" * 32
    logs = amdx._agy_own_state(iid)
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    (rel, obj), = amdx._AgyOwnDriver(logs).settings(str(home), "", True)
    amdx._agy_own_write_settings(str(home), rel, obj, seen=amdx._agy_own_home_check(str(home)),
                                 before=amdx._agy_own_before_path(str(home)))
    written = sp.read_text()
    top.chmod(0o777)                                        # since then: a parent others can change
    amdx._agy_own_forget({"instance_id": iid})
    out = capsys.readouterr().out
    assert (f"a4sx left agy's settings.json in {home} as it is: a folder above it ({top}) can be changed by others. "
            "a4sx's own entries in it (toolPermission, agentMode, enableTerminalSandbox, allowNonWorkspaceAccess and "
            "its mesh-send rule) stay there; take them out by hand if you like.") in out
    assert sp.read_text() == written
    top.chmod(0o755)


def test_forget_restores_even_when_the_person_signed_out(env, tmp_path, capsys):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    iid = "ins_" + "9" * 32
    logs = amdx._agy_own_state(iid)
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    (rel, obj), = amdx._AgyOwnDriver(logs).settings(str(home), "", False)
    amdx._agy_own_write_settings(str(home), rel, obj, seen=amdx._agy_own_home_check(str(home)),
                                 before=amdx._agy_own_before_path(str(home)))
    (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").unlink()
    amdx._agy_own_forget({"instance_id": iid})
    assert json.loads(sp.read_text()) == {} and "as it is" not in capsys.readouterr().out


def test_an_admin_keys_full_roster_is_counted_by_person(tmp_path, monkeypatch, capsys):
    pages = {None: {"members": [{"member_id": "mbr_1", "uid_h": "u1", "status": "active"}], "next_cursor": "mbr_1"},
             "mbr_1": {"members": [{"member_id": "mbr_2", "uid_h": "u1", "status": "active"},
                                   {"member_id": "mbr_3", "uid_h": "u2", "status": "suspended"}], "next_cursor": None}}
    calls = []

    def http(method, base, path, token=None, **kw):
        calls.append(path)
        cur = path.split("cursor=")[1] if "cursor=" in path else None
        return 200, pages[cur]
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "https://a4sx.example")
    a = _ns()
    a.mesh_cell = _cell(tmp_path)
    amdx._agy_own_policy(a)
    assert capsys.readouterr().err == ""                     # one person (u1 twice; u2 suspended): no warning
    assert calls == [f"/meshes/{MID}/members?limit=1", f"/meshes/{MID}/members?limit=100&cursor=mbr_1"]
    pages["mbr_1"]["members"][1]["status"] = "active"
    amdx._agy_own_policy(a)
    assert "has other people in it" in capsys.readouterr().err


def test_the_members_read_is_bounded_in_all_name_resolution_included(tmp_path, monkeypatch, capsys):
    import threading
    gate = threading.Event()

    def slow(*a, **k):   # stands in for a resolver that hangs (getaddrinfo has no timeout of its own)
        gate.wait(30)
        return 200, {"member_count": 1}
    monkeypatch.setattr(amdx, "_http", slow)
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "https://a4sx.example")
    monkeypatch.setattr(amdx, "AGY_OWN_SHARED_READ_S", 0.5)
    a = _ns()
    a.mesh_cell = _cell(tmp_path)
    t0 = time.monotonic()
    amdx._agy_own_policy(a)
    gate.set()
    assert time.monotonic() - t0 < 5
    assert "couldn't check who else is in the mesh" in capsys.readouterr().err


def test_a_refused_folder_never_reads_the_members(env, fake_own, tmp_path, monkeypatch):  # noqa: F811
    home = _signin(tmp_path, token=False)
    monkeypatch.setattr(amdx, "_agy_preflight", lambda: str(fake_own[0]))
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(home)])
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: pytest.fail("read before the folder check"))
    a = _ns()
    a.mesh_cell = _cell(tmp_path)
    assert "agy isn't signed in in" in _exit_text(amdx._launch_agy, a, None, {"name": "agy-own"}, {})


# ---- final review -----------------------------------------------------------------------------------------------------
def _start_once(home, iid, auto=False):
    logs = amdx._agy_own_state(iid)
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    (rel, obj), = amdx._AgyOwnDriver(logs).settings(str(home), "", auto)
    amdx._agy_own_write_settings(str(home), rel, obj, seen=amdx._agy_own_home_check(str(home)),
                                 before=amdx._agy_own_before_path(str(home)))


def test_a_persons_value_equal_to_a4sxs_comes_back_at_forget(env, tmp_path):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    mine = {"enableTerminalSandbox": True, "theme": "x"}
    sp.write_text(json.dumps(mine))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)
    assert json.load(open(amdx._agy_own_before_path(str(home))))["had"] == {"enableTerminalSandbox": True}
    amdx._agy_own_forget({"instance_id": iid})
    assert json.loads(sp.read_text()) == mine


def test_a_re_run_after_a_crash_never_records_a4sxs_own_values(env, tmp_path):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    mine = {"theme": "x", "toolPermission": "auto"}
    sp.write_text(json.dumps(mine))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)
    _start_once(home, iid, auto=True)                       # the cell crashed and starts again: a4sx's values in the file
    assert json.load(open(amdx._agy_own_before_path(str(home))))["had"] == {"toolPermission": "auto"}
    amdx._agy_own_forget({"instance_id": iid})
    assert json.loads(sp.read_text()) == mine


def test_forget_leaves_settings_and_record_alone_while_a_cell_holds_the_folder(env, tmp_path, capsys):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text(json.dumps({"theme": "x"}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)
    written, before = sp.read_bytes(), pathlib.Path(amdx._agy_own_before_path(str(home)))
    rec = before.read_bytes()
    amdx._agy_own_lock(str(home), "running")                # a running cell holds the folder
    try:
        amdx._agy_own_forget({"instance_id": iid})
    finally:
        os.close(amdx._AGY_OWN_LOCKS.pop())
    assert sp.read_bytes() == written and before.read_bytes() == rec
    assert "Its Antigravity sign-in is still in" in capsys.readouterr().out


def _linked_forget(home, tmp_path):
    iid = "ins_" + "9" * 32
    amdx._agy_own_state(iid)
    amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(home)}))
    amdx._ipc_write_private(amdx._agy_own_before_path(str(home)), json.dumps({"v": 1, "had": {}}))   # a4sx wrote here
    app = home / ".gemini" / "antigravity-cli"
    tok = app / "antigravity-oauth-token"
    tok.unlink()
    (tmp_path / "tok").write_text('{"refresh_token": "' + TOKEN_SENTINEL + '"}')
    (tmp_path / "tok").chmod(0o600)
    os.link(tmp_path / "tok", tok)
    os.link(tmp_path / "tok", app / "settings.json")
    amdx._agy_own_forget({"instance_id": iid})
    return app, tok


def test_forgets_read_check_alone_refuses_a_settings_file_that_is_the_token(env, tmp_path, monkeypatch,  # noqa: F811
                                                                          capsys):
    """Each guard on its own (final review 4): here the re-scan is switched off (it would refuse the token's second
    name); the read check (one name, not the token's inode) still refuses."""
    home = _signin(tmp_path)
    real = amdx._agy_own_home_scan

    def no_token_check(h, need_token=True):
        tok = os.path.join(h, ".gemini", "antigravity-cli", "antigravity-oauth-token")
        os.rename(tok, tok + ".away")
        try:
            return real(h, need_token=False)
        finally:
            os.rename(tok + ".away", tok)
    monkeypatch.setattr(amdx, "_agy_own_home_scan", no_token_check)
    app, tok = _linked_forget(home, tmp_path)
    out = capsys.readouterr().out
    assert "as it is: agy's settings.json there isn't a file a4sx can add to" in out
    assert os.stat(app / "settings.json").st_ino == os.stat(tok).st_ino and TOKEN_SENTINEL not in out


def test_forgets_re_scan_alone_refuses_a_settings_file_that_is_the_token(env, tmp_path, monkeypatch,  # noqa: F811
                                                                      capsys):
    """Each guard on its own: here the read check is switched off; the re-scan (the token's nlink) still refuses."""
    home = _signin(tmp_path)
    monkeypatch.setattr(amdx, "_agy_own_settings_file_ok", lambda st, tok: True)
    app, tok = _linked_forget(home, tmp_path)
    out = capsys.readouterr().out
    assert "as it is: agy's sign-in file is a link or has other names" in out
    assert os.stat(app / "settings.json").st_ino == os.stat(tok).st_ino and TOKEN_SENTINEL not in out


# ---- the tiny review: the restore rules, each with the key changed between start and forget ----------------------------
def test_restore_keeps_an_a4sx_added_key_the_person_changed_since(env, tmp_path):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text(json.dumps({"theme": "x"}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)                                   # a4sx adds toolPermission: request-review
    cur = json.loads(sp.read_text())
    cur["toolPermission"] = "auto"                           # the person changes it while the cell is stopped
    sp.write_text(json.dumps(cur))
    amdx._agy_own_forget({"instance_id": iid})
    s = json.loads(sp.read_text())
    assert s["toolPermission"] == "auto" and s["theme"] == "x" and "agentMode" not in s


def test_restore_keeps_a_recorded_key_the_person_changed_since(env, tmp_path):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text(json.dumps({"toolPermission": "auto", "agentMode": "plan"}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)
    cur = json.loads(sp.read_text())
    cur["toolPermission"] = "manual"                         # changed since a4sx's write
    sp.write_text(json.dumps(cur))
    amdx._agy_own_forget({"instance_id": iid})
    s = json.loads(sp.read_text())
    assert s["toolPermission"] == "manual"                   # the person's later value stays
    assert s["agentMode"] == "plan"                          # an unchanged recorded key comes back
    assert "enableTerminalSandbox" not in s


def test_a_stale_record_of_another_cell_never_blocks_the_restore(env, tmp_path):  # noqa: F811
    """No "last own cell" rule: another own cell's record naming the same folder (or another one) doesn't stop
    the restore; the folder lock alone keeps a running cell's settings."""
    home = _signin(tmp_path)
    other_home = _signin(tmp_path / "b")
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    mine = {"theme": "x", "enableTerminalSandbox": True}
    sp.write_text(json.dumps(mine))
    for iid, h in (("ins_" + "c" * 32, home), ("ins_" + "d" * 32, other_home)):   # stale records, same and other folder
        amdx._agy_own_state(iid)
        amdx._ipc_write_private(amdx._agy_own_record_path(iid), json.dumps({"v": 1, "home": str(h)}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)
    amdx._agy_own_forget({"instance_id": iid})
    assert json.loads(sp.read_text()) == mine


# ---- delta review (BLOCK): an unreadable record never blocks the restore ---------------------------------
@pytest.mark.parametrize("bad", ["json", "mode", "links"])
def test_an_unreadable_record_falls_back_and_goes_and_the_next_start_records_afresh(env, tmp_path, bad):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text(json.dumps({"theme": "x", "toolPermission": "auto"}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)                                   # record: {"toolPermission": "auto"}
    before = pathlib.Path(amdx._agy_own_before_path(str(home)))
    cur = json.loads(sp.read_text())
    cur["agentMode"] = "plan"                                # the person's own change since (a4sx's key, changed)
    sp.write_text(json.dumps(cur))
    if bad == "json":
        before.write_text("{not json")
    elif bad == "mode":
        before.chmod(0o644)
    else:
        os.link(before, tmp_path / "second-name")
    amdx._agy_own_forget({"instance_id": iid})
    s = json.loads(sp.read_text())
    # as with an empty record: a4sx's keys that still hold a4sx's values come out (the unreadable record's "auto"
    # can't come back); the person's own keys, and a4sx's key the person changed since, stay
    assert s == {"theme": "x", "agentMode": "plan"}
    assert not before.exists()                                # the record is gone
    sp.write_text(json.dumps({"theme": "x", "toolPermission": "manual"}))
    _start_once(home, "ins_" + "8" * 32)                      # the next start writes a fresh record
    assert json.load(open(before))["had"] == {"toolPermission": "manual"}


# ---- re-review nits: a bad record is removed only after a successful update ---------------------------------------
def test_a_bad_record_and_a_failed_update_keep_the_record_so_a4sxs_values_are_never_recorded(env, tmp_path,  # noqa: F811
                                                                                              capsys):
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text(json.dumps({"theme": "x"}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)                                   # a4sx's values in the file
    before = pathlib.Path(amdx._agy_own_before_path(str(home)))
    before.write_text("{not json")                           # the record went bad
    with_ours = sp.read_text()
    sp.write_text(with_ours[:-2] + ', "pad": "' + "x" * (amdx.AGY_OWN_SETTINGS_MAX + 10) + '"}\n')   # over the limit
    amdx._agy_own_forget({"instance_id": iid})
    assert "a4sx left agy's settings.json in" in capsys.readouterr().out   # the update failed and said so
    assert before.read_text() == "{not json"                 # the record is kept
    assert "pad" in json.loads(sp.read_text())               # and the file left as it was
    sp.write_text(with_ours)                                 # the person shrinks the file: a4sx's values still in it
    _start_once(home, "ins_" + "8" * 32)
    assert before.read_text() == "{not json"                 # never a4sx's own values recorded as the person's


def _record_left(home, before):
    return (f"a4sx put your agy settings in {home / '.gemini' / 'antigravity-cli' / 'settings.json'} back, but couldn't "
            f"remove its own record of them (")


def test_a_bad_record_that_cant_be_removed_is_said(env, tmp_path, capsys):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text(json.dumps({"theme": "x"}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)
    before = pathlib.Path(amdx._agy_own_before_path(str(home)))
    before.unlink()
    before.mkdir(mode=0o700)                                 # a directory at the record's path
    (before / "keep").write_text("x")
    amdx._agy_own_forget({"instance_id": iid})
    out = capsys.readouterr().out
    assert _record_left(home, before) in out
    assert f"Remove {before} yourself, so that a later forget doesn't use it." in out
    assert "as it is" not in out                             # the settings WERE put back
    assert json.loads(sp.read_text()) == {"theme": "x"} and before.is_dir()


def test_a_good_record_that_cant_be_removed_is_said(env, tmp_path, capsys, monkeypatch):  # noqa: F811
    home = _signin(tmp_path)
    sp = home / ".gemini" / "antigravity-cli" / "settings.json"
    sp.write_text(json.dumps({"theme": "x", "toolPermission": "auto"}))
    iid = "ins_" + "9" * 32
    _start_once(home, iid)
    before = pathlib.Path(amdx._agy_own_before_path(str(home)))
    real_unlink = os.unlink

    def unlink(path, *a, **k):
        if os.fspath(path) == str(before):
            raise PermissionError(13, "Permission denied")
        return real_unlink(path, *a, **k)
    monkeypatch.setattr(amdx.os, "unlink", unlink)
    amdx._agy_own_forget({"instance_id": iid})
    monkeypatch.setattr(amdx.os, "unlink", real_unlink)
    out = capsys.readouterr().out
    assert _record_left(home, before) + "[Errno 13] Permission denied). Remove " in out and "as it is" not in out
    assert json.loads(sp.read_text()) == {"theme": "x", "toolPermission": "auto"}   # put back
    assert json.load(open(before))["had"] == {"toolPermission": "auto"}             # the record stays


# ---- what the VM found (the review's first real start of «gemini», 12-05) -------------------------------------------------
def test_agys_own_0755_folders_and_0644_logs_under_the_home_never_refuse_a_start(env, tmp_path):  # noqa: F811
    """G1: agy itself makes .gemini/antigravity-cli 0755 and its logs 0644 during its own sign-in. Only the home's own
    mode (0700) and the sign-in file (0600) are refused; agy's folders are checked for nothing but "nobody else may
    write", and what else agy leaves under them is agy's business."""
    home = _signin(tmp_path)
    app = home / ".gemini" / "antigravity-cli"
    (home / ".gemini").chmod(0o755)
    app.chmod(0o755)
    (app / "cache").chmod(0o755)
    log = app / "agy.log"
    log.write_text("x")
    log.chmod(0o644)
    (app / "onboarding.json").chmod(0o644)
    seen = amdx._agy_own_home_check(str(home))               # passes, and the write still works through those folders
    assert set(seen) == {str(home), str(home / ".gemini"), str(app)}
    (rel, obj), = amdx._AgyOwnDriver(str(tmp_path)).settings(str(home), "", False)
    amdx._agy_own_write_settings(str(home), rel, obj, seen=seen)
    assert json.loads((app / "settings.json").read_text())["toolPermission"] == "request-review"
    home.chmod(0o755)                                        # the home itself: still refused, with the chmod command
    t = _exit_text(amdx._agy_own_home_check, str(home))
    assert f"others can read it (mode 0755). Make it yours alone with `chmod 700 {home}`" in t
    assert f"`chmod -R go-rwx {home}` covers those too" in t


def test_a_strangers_write_access_to_agys_folders_is_still_refused(env, tmp_path):  # noqa: F811
    home = _signin(tmp_path)
    (home / ".gemini" / "antigravity-cli").chmod(0o707)       # anyone could swap the token or settings.json
    _bad(home, "agy's folders in it can be changed by others (mode 0707)")
    (home / ".gemini" / "antigravity-cli").chmod(0o700)
    seen = amdx._agy_own_home_check(str(home))
    (home / ".gemini" / "antigravity-cli").chmod(0o707)       # ... and the write refuses it too, from its own fd
    (rel, obj), = amdx._AgyOwnDriver(str(tmp_path)).settings(str(home), "", False)
    with pytest.raises(amdx.ConfigError):
        amdx._agy_own_write_settings(str(home), rel, obj, seen=seen)


def test_an_agy_cell_never_looks_for_claude_code(monkeypatch, tmp_path):
    """G2: `claude --version` downloads Claude Code on a first run (194 MB on the VM), and an agy cell never runs it."""
    monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg: pytest.fail("looked for Claude Code"))
    monkeypatch.setattr(amdx, "_claude_version", lambda *a, **k: pytest.fail("ran claude --version"))
    monkeypatch.setattr(amdx, "_a4sx_state_access_check", lambda: None)
    monkeypatch.setattr(amdx, "_ipc_check_cwd", lambda cwd, name: None)
    monkeypatch.setattr(amdx, "_launch_cell_proxy_ok", lambda: None)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: str(tmp_path / "ipc_proxy.py"))
    monkeypatch.setattr(amdx, "_MESH_PROXY_CAPS", {})
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    a = _ns(agy_auth=None, agy_signin_home=None)
    a.preflight = False
    a.mesh_reduced_isolation = False
    amdx._cell_launch_prechecks(a, None, "a4sx launch --harness agy --cell agy-own")
    # ... and the shared path still checks it for a Claude Code cell (only agy cells skip it)
    monkeypatch.setattr(amdx, "_AGY_CELL", [False])
    with pytest.raises(BaseException):
        amdx._cell_launch_prechecks(_ns(harness=None, agy_auth=None, agy_signin_home=None, preflight=False),
                                    None, "a4sx launch --cell c")


def test_the_consent_names_a_claude_code_login_only_when_there_is_one(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    monkeypatch.setattr(amdx, "_AGY_OWN", [str(tmp_path / "home")])
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "_claude_console_key", lambda: False)
    monkeypatch.setattr(amdx, "_local_login_cred_files", lambda: [str(tmp_path / "none.json")])
    monkeypatch.setattr("builtins.input", lambda _p="": "n")
    amdx._cell_consent_ask({"name": "agy-own"}, [], None)
    err = capsys.readouterr().err
    assert "Claude Code" not in err and "every file your user can read" in err
    cred = tmp_path / "creds.json"
    cred.write_text(json.dumps({"claudeAiOauth": {"accessToken": "x"}}))
    monkeypatch.setattr(amdx, "_local_login_cred_files", lambda: [str(cred)])
    amdx._cell_consent_ask({"name": "agy-own"}, [], None)
    assert "your Claude Code login, including its refresh token; every file your user can read" in \
        capsys.readouterr().err
    monkeypatch.setattr(amdx, "_local_login_cred_files", lambda: (_ for _ in ()).throw(OSError("x")))
    amdx._cell_consent_ask({"name": "agy-own"}, [], None)
    assert "your Claude Code login" in capsys.readouterr().err    # it couldn't be told: said (never under-disclose)


# ---- G3 (VM, the review 12-05): a mise shim can't run under the cell's own HOME, so the real program is resolved once ----
def _shim(tmp_path, name="agy"):
    """A mise shim as Omarchy has it: ~/.local/share/mise/shims/agy -> mise."""
    mise_dir = tmp_path / ".local" / "share" / "mise"
    shims = mise_dir / "shims"
    shims.mkdir(parents=True)
    mise = tmp_path / "bin" / "mise"
    mise.parent.mkdir(exist_ok=True)
    mise.write_text("#!/bin/sh\nexit 0\n")
    mise.chmod(0o755)
    shim = shims / name
    shim.symlink_to(mise)
    return shim, mise


def _real_agy(tmp_path, name="agy", mode=0o755):
    real = tmp_path / "installs" / "agy" / "1.5.24" / "bin"
    real.mkdir(parents=True)
    p = real / name
    p.write_text("#!/bin/sh\nexit 0\n")
    p.chmod(mode)
    return p


def _preflight(monkeypatch, tmp_path, shim, mise_out, mise_rc=0, have_mise=True):
    import shutil as _sh
    import subprocess as _sp
    monkeypatch.setattr(amdx, "_AGY_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_agy_home_base", lambda: str(tmp_path))
    monkeypatch.setattr(_sh, "which", lambda n: str(shim) if n == "agy" else (
        str(shim.parent.parent.parent.parent.parent / "bin" / "mise") if have_mise else None))
    seen = []

    class _P:   # `mise which agy`: its output goes to the file a4sx opened for it (never a pipe), then it exits
        def __init__(self, argv, **kw):
            seen.append((list(argv), kw.get("stdout")))
            kw["stdout"].write(mise_out.encode())
            self.pid = os.getpid()

        def wait(self, timeout=None):
            seen[-1] = (seen[-1][0], timeout)
            return mise_rc
    monkeypatch.setattr(_sp, "Popen", _P)
    return seen


def test_a_mise_shim_is_resolved_to_the_real_program_once(monkeypatch, tmp_path, capsys):
    shim, _mise = _shim(tmp_path)
    real = _real_agy(tmp_path)
    seen = _preflight(monkeypatch, tmp_path, shim, str(real) + "\n")
    assert amdx._agy_preflight() == str(real)
    assert seen[0][0][1:] == ["which", "agy"] and seen[0][1] == amdx.AGY_SHIM_WHICH_S
    err = capsys.readouterr().err
    assert (f"{amdx.PROG}: agy on your PATH is a mise shim ({shim}); a4sx starts the program it points at ({real}), "
            "because a shim can't run under the cell's own home folder.") in err
    assert amdx._agy_preflight() == str(real) and len(seen) == 1   # asked once per launch


def test_no_mise_to_ask_falls_back_to_the_shim_and_says_so(monkeypatch, tmp_path, capsys):
    shim, _mise = _shim(tmp_path)
    _preflight(monkeypatch, tmp_path, shim, "", have_mise=False)
    assert amdx._agy_preflight() == str(shim)
    assert (f"agy on your PATH is a mise shim ({shim}) and a4sx couldn't ask mise where the real program is (`mise` "
            "isn't on your PATH), so it starts the shim.") in capsys.readouterr().err


def test_mise_which_that_names_nothing_falls_back_to_the_shim(monkeypatch, tmp_path, capsys):
    shim, _mise = _shim(tmp_path)
    _preflight(monkeypatch, tmp_path, shim, "", mise_rc=1)
    assert amdx._agy_preflight() == str(shim)
    assert "`mise which agy` ended with 1 and named nothing" in capsys.readouterr().err


@pytest.mark.parametrize("case,why", [
    ("relative", "it isn't a full path"),
    ("missing", "No such file or directory"),
    ("dir", "it isn't agy"),
    ("dir_named_agy", "it isn't a program file"),
    ("not_exec", "the program it points at isn't executable"),
    ("writable", "it isn't yours alone (another account could change it)"),
    ("other_name", "it isn't agy (gemini)"),
    ("shim_again", "it is a shim again")])
def test_a_real_program_a4sx_cant_use_is_refused_never_exec(monkeypatch, tmp_path, case, why):
    shim, _mise = _shim(tmp_path)
    out = {"relative": "bin/agy", "missing": str(tmp_path / "gone" / "agy"), "dir": str(tmp_path),
           "dir_named_agy": None, "not_exec": None, "writable": None, "other_name": None,
           "shim_again": str(shim)}[case]
    if case == "dir_named_agy":
        (tmp_path / "a-folder").mkdir()
        (tmp_path / "a-folder" / "agy").mkdir()
        out = str(tmp_path / "a-folder" / "agy")
    if case == "not_exec":
        out = str(_real_agy(tmp_path, mode=0o644))
    elif case == "writable":
        out = str(_real_agy(tmp_path, mode=0o757))
    elif case == "other_name":
        out = str(_real_agy(tmp_path, name="gemini"))
    _preflight(monkeypatch, tmp_path, shim, out + "\n")
    t = _exit_text(amdx._agy_preflight)
    assert f"agy on your PATH is a mise shim ({shim}), and a4sx can't use what `mise which agy` named (" in t
    assert why in t and "Nothing was started." in t


def test_a_plain_agy_on_path_is_used_as_it_is(monkeypatch, tmp_path):
    import shutil as _sh
    import subprocess as _sp
    real = _real_agy(tmp_path)
    monkeypatch.setattr(amdx, "_AGY_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_agy_home_base", lambda: str(tmp_path))
    monkeypatch.setattr(_sh, "which", lambda n: str(real) if n == "agy" else None)
    monkeypatch.setattr(_sp, "run", lambda *a, **k: pytest.fail("asked mise about a program that isn't a shim"))
    assert amdx._agy_preflight() == str(real)


# ---- G4 (VM, the review 12-05): the yes may not be honoured, and both person-facing texts say so ------------------------
def test_the_send_question_and_its_yes_line_say_agy_may_still_ask(env, tmp_path, monkeypatch, capsys):  # noqa: F811
    gap = "Until a4sx answers these sends itself, agy may still ask you for some of them."
    assert amdx.AGY_TEXT_AUTO_SEND_GAP == gap
    assert amdx.AGY_TEXT_AUTO_SEND_ASK.endswith(gap + " [y/N]")
    assert amdx.AGY_TEXT_AUTO_SEND_ON.endswith(gap)
    # the question as the person sees it, and the line printed at a start with the yes stored
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
    monkeypatch.setattr(amdx, "_cell_consent_can_ask", lambda a: True)
    monkeypatch.setattr("builtins.input", lambda _p="": "y")
    cell = {"name": "agy-own", "instance_id": "ins_" + "9" * 32, "mesh_id": None, "base": "https://a4sx.example"}
    assert amdx._agy_auto_send(_ns(agy_ask_before_send=False), cell, "agy-own") is True
    err = capsys.readouterr().err
    assert gap + " [y/N]" in err
    home = _signin(tmp_path)
    pre = {"agy_bin": "/usr/bin/agy", "agy_route": "own", "agy_own_home": str(home),
           "agy_own_logs": str(amdx._agy_own_state("ins_" + "8" * 32)), "agy_auto_send": True, "name": "agy-own"}
    hrun = a4t_tmp.short_tmp()
    amdx._agy_own_cell_setup(pre, "agy-own", str(tmp_path / "ov"), hrun, {"PATH": "/usr/bin"})
    out = capsys.readouterr().err
    assert ("agy in «agy-own» sends mesh messages without asking you (you allowed it at its first start). " + gap) \
        in out


def test_the_start_line_says_agy_reads_files_without_asking(env, fake_own, tmp_path, monkeypatch, capsys):  # noqa: F811
    """Agy read its workdir's files with no a4sx question; only its commands and MCP calls
    asked, and a refused command didn't stop the reading. The start line says so, hedged as the review wrote it."""
    says = ("agy reads and searches files without asking a4sx (at least in the folder it works in), so a4sx can't "
            "show you those or refuse them. You're asked about its commands and its mesh messages; refusing one ends "
            "agy's current turn, and it waits for the next message.")
    assert says in amdx.AGY_TEXT_OWN_START
    i = amdx.AGY_TEXT_OWN_START.index
    assert i("counts toward your plan's limits") < i(says) < i("This terminal shows")
    home = _signin(tmp_path)
    pre = {"agy_bin": "/usr/bin/agy", "agy_route": "own", "agy_own_home": str(home),
           "agy_own_logs": str(amdx._agy_own_state("ins_" + "8" * 32)), "name": "agy-own"}
    hrun = a4t_tmp.short_tmp()
    amdx._agy_own_cell_setup(pre, "agy-own", str(tmp_path / "ov"), hrun, {"PATH": "/usr/bin"})
    assert says in capsys.readouterr().err                   # ... in the line a real own-mode start prints


# ---- review nit 1 (and the VM, the review 12-05): `mise which agy` names agy, whatever its target is called -------------
def test_the_vms_own_mise_layout_is_accepted(monkeypatch, tmp_path):
    """mise's antigravity-cli backend 1.5.23 (the VM's own install): `…/installs/antigravity-cli/1.5.23/agy` is a link
    to `antigravity` next to it, so the name must be read from what mise named, never from the realpath."""
    shim, _mise = _shim(tmp_path)
    d = tmp_path / "installs" / "antigravity-cli" / "1.5.23"
    d.mkdir(parents=True)
    (d / "antigravity").write_bytes(b"\x7fELF" + b"\0" * 64)
    (d / "antigravity").chmod(0o755)
    (d / "agy").symlink_to(d / "antigravity")
    _preflight(monkeypatch, tmp_path, shim, str(d / "agy") + "\n")
    assert amdx._agy_preflight() == str(d / "agy")
    assert amdx._agy_exe_problem(str(d / "agy")) is None


def test_the_npm_backend_layout_is_accepted(monkeypatch, tmp_path):
    """mise's npm backend: bin/agy is a link into lib/node_modules/…/dist/index.js."""
    shim, _mise = _shim(tmp_path)
    pkg = tmp_path / "lib" / "node_modules" / "@google" / "antigravity-cli" / "dist"
    pkg.mkdir(parents=True)
    entry = pkg / "index.js"
    entry.write_text("#!/usr/bin/env node\n")
    entry.chmod(0o755)
    bin_dir = tmp_path / "npm-bin"
    bin_dir.mkdir()
    (bin_dir / "agy").symlink_to(entry)
    _preflight(monkeypatch, tmp_path, shim, str(bin_dir / "agy") + "\n")
    assert amdx._agy_preflight() == str(bin_dir / "agy")
    entry.chmod(0o644)                                   # an entry point that isn't executable: said as such
    assert amdx._agy_exe_problem(str(bin_dir / "agy")) == "the program it points at isn't executable"


def test_a_name_that_only_starts_with_agy_is_still_refused(tmp_path):
    for name in ("agy.bak", "agyx", "antigravity"):
        p = tmp_path / name
        p.write_text("#!/bin/sh\n")
        p.chmod(0o755)
        assert amdx._agy_exe_problem(str(p)) == f"it isn't agy ({name})"


def test_mise_which_that_doesnt_answer_in_time_is_said_as_a_timeout(monkeypatch, tmp_path, capsys):
    import subprocess as _sp
    shim, _mise = _shim(tmp_path)
    monkeypatch.setattr(amdx, "_AGY_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_agy_home_base", lambda: str(tmp_path))
    import shutil as _sh
    monkeypatch.setattr(_sh, "which", lambda n: str(shim) if n == "agy" else str(tmp_path / "bin" / "mise"))
    killed = []

    class _Hangs:
        def __init__(self, argv, **kw):
            self.pid = os.getpid()
            self.waits = 0

        def wait(self, timeout=None):
            self.waits += 1
            if self.waits == 1:
                raise _sp.TimeoutExpired("mise", timeout)
            return -9
    monkeypatch.setattr(_sp, "Popen", _Hangs)
    monkeypatch.setattr(amdx.os, "killpg", lambda pid, sig: killed.append(pid))
    assert amdx._agy_preflight() == str(shim)                 # the shim is started, as before
    assert killed == [os.getpid()]
    err = capsys.readouterr().err
    assert ("couldn't ask mise where the real program is (`mise which agy` didn't answer within 20 seconds), so it "
            "starts the shim.") in err
    assert "named nothing" not in err


# ---- review nit 3's test gap: the every-start line's Claude Code clause, both ways ------------------------------------
def _every_line(monkeypatch, capsys, have):
    monkeypatch.setattr(amdx, "_GROK_LAUNCH", [False])
    monkeypatch.setattr(amdx, "_BROWSER_LAUNCH", [False])
    monkeypatch.setattr(amdx, "_CODEX_CELL", [False])
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "_claude_console_key", lambda: False)
    if have == "yes":
        monkeypatch.setattr(amdx, "_claude_account_login_stored", lambda p: True)
        monkeypatch.setattr(amdx, "_local_login_cred_files", lambda: ["/x/.credentials.json"])
    elif have == "no":
        monkeypatch.setattr(amdx, "_claude_account_login_stored", lambda p: False)
        monkeypatch.setattr(amdx, "_local_login_cred_files", lambda: ["/x/.credentials.json"])
    else:   # it can't be told
        monkeypatch.setattr(amdx, "_local_login_cred_files", lambda: (_ for _ in ()).throw(OSError("no")))
    a = _ns()
    a.mesh_cell = {"name": "agy-own", "instance_id": "ins_" + "9" * 32, "key": "/x/k.key"}
    a.mesh_sel = {"tier": "reduced"}
    a.mesh_consent = "stored"
    a.mesh_consent_creds = []
    a.mesh_consent_rec = {"router": amdx._cell_consent_router(None)}
    a.mesh_cell_minted = True
    monkeypatch.setattr(amdx, "_cell_consent_ref", lambda key, live=None: {"name": "agy-own"})
    monkeypatch.setattr(amdx, "_cell_consent_router_change", lambda rec, router: None)
    amdx._cell_consent_post(a, None, None)
    return capsys.readouterr().err


def test_the_every_start_line_names_a_claude_login_only_when_there_is_one(monkeypatch, capsys):
    base = ("Reduced isolation for «agy-own»: agy runs as you on this computer and can read this cell's key (and with "
            "it the cell's model access), the a4sx sign-ins and keys saved here, ")
    assert _every_line(monkeypatch, capsys, "yes") == (
        f"{amdx.PROG}: " + base + "your Claude Code login and your files. Connect it only with cells you trust.\n")
    assert _every_line(monkeypatch, capsys, "no") == (
        f"{amdx.PROG}: " + base + "and your files. Connect it only with cells you trust.\n")
    # it couldn't be told: said, as the question does (never under-disclose)
    assert "your Claude Code login and your files" in _every_line(monkeypatch, capsys, "unknown")


def test_agy_own_lock_works_without_os_pwrite_or_pread(env, tmp_path, monkeypatch):  # noqa: F811
    """Windows CPython has no os.pwrite/os.pread; _agy_own_lock falls back to lseek+write/read."""
    monkeypatch.delattr(os, "pwrite", raising=False)
    monkeypatch.delattr(os, "pread", raising=False)
    home = _signin(tmp_path)
    amdx._agy_own_lock(str(home), "first")
    try:
        t = _exit_text(amdx._agy_own_lock, str(home), "second")
        assert t == (f"{amdx.PROG}: not started: the cell «first» is using the sign-in in {home} right now; one sign-in "
                     "folder serves one running cell. Stop «first» or name another folder. Nothing was started.")
    finally:
        while amdx._AGY_OWN_LOCKS:
            os.close(amdx._AGY_OWN_LOCKS.pop())
    amdx._agy_own_lock(str(home), "second")
    while amdx._AGY_OWN_LOCKS:
        os.close(amdx._AGY_OWN_LOCKS.pop())
