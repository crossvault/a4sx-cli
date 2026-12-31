"""Local mode P1: the local config file, key_ref, launch precedence (--explain), upstream kinds, and the
rule that a fleet token only ever goes to a fleet router. Everything runs against fake upstreams on
127.0.0.1; nothing leaves the machine and no real key is used."""
from __future__ import annotations

import argparse
import http.client
import http.server
from tests._builders import load_python_module
import json
import stat
import os
import pathlib
import subprocess
import sys
import threading

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_localmode", cache=False)

KEY = "upstream-key-for-tests-only"
FAKE_ANTHROPIC = "sk-ant-api03-" + "Ab1" * 30


class _Up:
    """A fake upstream that records requests; `redirect_to` makes it answer 302."""

    def __init__(self, redirect_to: str | None = None):
        self.seen: list[dict] = []
        up = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                up.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                "body": body})
                if redirect_to:
                    self.send_response(302)
                    self.send_header("location", redirect_to + "/v1/messages")
                    self.send_header("content-length", "0")
                    self.end_headers()
                    return
                out = b'{"ok":true}'
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"


@pytest.fixture
def up():
    u = _Up()
    yield u
    u.srv.shutdown()
    u.srv.server_close()


def _post(port, secret, path="/v1/messages", extra=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", path, body=b"{}", headers={"x-api-key": secret, **(extra or {})})
    r = c.getresponse()
    return r.status, r.read(), dict((k.lower(), v) for k, v in r.getheaders())


HARNESS_HEADERS = {"anthropic-version": "2023-06-01", "anthropic-beta": "b1", "x-claude-code-session-id": "s1",
                   "x-stainless-lang": "js", "authorization": "Bearer harness-own", "X-Fleet-Operator": "forged"}


# ---- config file -----------------------------------------------------------------------------------
def _write(tmp_path, obj, name="config.json"):
    p = tmp_path / name
    p.write_text(obj if isinstance(obj, str) else json.dumps(obj))
    return p


def _cfg(monkeypatch, tmp_path, obj):
    p = _write(tmp_path, obj)
    monkeypatch.setenv("A4SX_CONFIG", str(p))
    return p


def test_no_config_file_means_none(monkeypatch, tmp_path):
    monkeypatch.delenv("A4SX_CONFIG", raising=False)
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    assert amdx._load_config(argparse.Namespace(config=None)) is None


def test_an_explicit_missing_config_is_an_error(tmp_path):
    with pytest.raises(amdx.ConfigError, match="not found"):
        amdx._load_config(argparse.Namespace(config=str(tmp_path / "nope.json")))


@pytest.mark.parametrize("obj,msg", [
    ({"version": 2}, "version"),
    ({"reasoning": {}}, "version"),
    ({"version": 1, "routing": {}}, "unknown top-level"),
    ("{not json", "not valid JSON"),
    ({"version": 1, "reasoning": {"kind": "openai"}}, "reasoning.kind"),
    ({"version": 1, "reasoning": {"proxy": True}}, "reasoning.proxy"),
    ({"version": 1, "reasoning": {"key_ref": "literal-value"}}, "key_ref"),
])
def test_bad_configs_are_refused(tmp_path, obj, msg):
    p = _write(tmp_path, obj)
    with pytest.raises(amdx.ConfigError, match=msg):
        amdx._load_config(argparse.Namespace(config=str(p)))


def test_unknown_nested_keys_warn_and_are_dropped(tmp_path, capsys):
    p = _write(tmp_path, {"version": 1, "reasoning": {"kind": "anthropic", "colour": "blue",
                                                      "models": {"default": "m", "tiny": "x"}}})
    cfg = amdx._load_config(argparse.Namespace(config=str(p)))
    err = capsys.readouterr().err
    assert "reasoning.colour" in err and "reasoning.models.tiny" in err
    assert cfg["reasoning"] == {"kind": "anthropic", "models": {"default": "m"}}


@pytest.mark.parametrize("obj", [
    {"version": 1, "reasoning": {"key": "whatever"}},
    {"version": 1, "reasoning": {"headers": {"X-Api-Key": "abc"}}},
    {"version": 1, "reasoning": {"headers": {"Authorization": "xyz"}}},
    {"version": 1, "reasoning": {"headers": {"X-Note": FAKE_ANTHROPIC}}},
    {"version": 1, "reasoning": {"upstream": f"https://h.example/{FAKE_ANTHROPIC}"}},
    {"version": 1, "ipc": {"notes": ["ge_tok_" + "a" * 52]}},
    {"version": 1, "reasoning": {"headers": {"X-Note": "Bearer something"}}},
])
def test_a_plaintext_key_anywhere_is_refused_without_echoing_it(tmp_path, obj):
    p = _write(tmp_path, obj)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._load_config(argparse.Namespace(config=str(p)))
    assert FAKE_ANTHROPIC not in str(e.value) and "ge_tok_aaaa" not in str(e.value)
    assert "abc" not in str(e.value).split(":", 1)[-1] or "key_ref" in str(e.value)


# ---- key_ref ---------------------------------------------------------------------------------------
def test_key_ref_env(monkeypatch):
    monkeypatch.setenv("MY_TEST_KEY", KEY)
    assert amdx._resolve_key_ref("env:MY_TEST_KEY") == KEY
    monkeypatch.delenv("MY_TEST_KEY")
    with pytest.raises(amdx.ConfigError, match="not set"):
        amdx._resolve_key_ref("env:MY_TEST_KEY")


def test_key_ref_file_needs_mode_600(tmp_path):
    f = tmp_path / "k"
    f.write_text(KEY + "\n")
    os.chmod(f, 0o644)
    with pytest.raises(amdx.ConfigError, match="chmod 600"):
        amdx._resolve_key_ref(f"file:{f}")
    os.chmod(f, 0o600)
    assert amdx._resolve_key_ref(f"file:{f}") == KEY
    with pytest.raises(amdx.ConfigError, match="doesn't exist or is a symlink") as e:
        amdx._resolve_key_ref(f"file:{tmp_path / 'missing'}")
    assert "missing" not in str(e.value)


def test_key_ref_vault_and_unknown_schemes_are_refused():
    with pytest.raises(amdx.ConfigError, match="not supported yet"):
        amdx._resolve_key_ref("vault:openrouter")
    with pytest.raises(amdx.ConfigError):
        amdx._resolve_key_ref("http:x")


def test_key_ref_keyring_without_a_tool_says_so(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(amdx.ConfigError, match="secret-tool"):
        amdx._resolve_key_ref("keyring:openrouter")


# ---- the fleet-token host rule ----------------------------------------------------------------------
@pytest.mark.parametrize("url,ok", [
    ("http://192.168.77.14:8078", True), ("http://10.1.2.3:8078", True), ("http://127.0.0.1:8078", True),
    ("http://192.168.77.14:8077", False), ("http://127.0.0.1:8077", False),   # fleetcache, not the router
    ("http://192.168.77.14:9999", False), ("https://evil.example", False), ("https://openrouter.ai/api", False),
    ("http://8.8.8.8:8078", False),
])
def test_fleet_host_ok(url, ok):
    assert amdx._fleet_host_ok(url) is ok


def test_the_hint_env_never_widens_the_fleet_token_rule(monkeypatch):
    monkeypatch.setenv("A4SX_FLEET_ROUTER_HOSTS", "evil.example,evil.example:443")
    assert amdx._is_internal_fleet_router("https://evil.example")   # the header hint still sees it
    assert not amdx._fleet_host_ok("https://evil.example")
    assert amdx._fleet_host_ok("https://evil.example", {"evil.example:443"})   # only an explicit list does


@pytest.mark.parametrize("kw", [{"kind": "fleet"}, {"fleet_token": True}])
def test_the_proxy_refuses_a_fleet_token_to_a_non_fleet_host(up, kw):
    with pytest.raises(ValueError, match="not a fleet router"):
        amdx.start_reasoning_proxy(up.url, KEY, [], **kw)   # loopback but not :8077/:8078, not listed


def test_a_fleet_token_never_goes_to_a_third_party_kind(up):
    with pytest.raises(ValueError, match="never sent"):
        amdx.start_reasoning_proxy(up.url, KEY, [], fleet_token=True, kind="openrouter")


def test_redirects_are_never_followed():
    target = _Up()
    first = _Up(redirect_to=target.url)
    try:
        srv, port, secret = amdx.start_reasoning_proxy(first.url, KEY, [], kind="anthropic")
        status, _, hdrs = _post(port, secret)
        assert status == 302 and hdrs["location"].startswith(target.url)
        assert len(first.seen) == 1 and target.seen == []
        srv.shutdown()
    finally:
        first.srv.shutdown()
        target.srv.shutdown()


# ---- per-kind injection ----------------------------------------------------------------------------
def test_kind_fleet_sends_both_token_headers_and_the_operator(up):
    srv, port, secret = amdx.start_reasoning_proxy(up.url, KEY, [("X-Fleet-Operator", "ip-mesh-test")],
                                                   kind="fleet", fleet_hosts={f"127.0.0.1:{up.port}"})
    try:
        assert _post(port, secret, extra=HARNESS_HEADERS)[0] == 200
        h = up.seen[-1]["headers"]
        assert h["x-api-key"] == KEY and h["x-fleet-token"] == KEY and h["x-fleet-operator"] == "ip-mesh-test"
        assert "authorization" not in h
    finally:
        srv.shutdown()


def test_kind_anthropic_sends_x_api_key_and_no_fleet_headers(up):
    srv, port, secret = amdx.start_reasoning_proxy(up.url, KEY, [("X-Fleet-Operator", "ip-mesh-test"),
                                                                 ("X-Team", "t1")], kind="anthropic")
    try:
        assert _post(port, secret, extra=HARNESS_HEADERS)[0] == 200
        h = up.seen[-1]["headers"]
        assert h["x-api-key"] == KEY and not any(k.startswith("x-fleet-") for k in h)
        assert h["x-team"] == "t1" and "authorization" not in h
        assert h["anthropic-version"] == "2023-06-01" and h["x-claude-code-session-id"] == "s1"
    finally:
        srv.shutdown()


def test_kind_openrouter_sends_bearer_only_and_joins_the_api_base(up):
    srv, port, secret = amdx.start_reasoning_proxy(up.url + "/api", KEY, [("X-Fleet-Operator", "ip-mesh-test")],
                                                   kind="openrouter")
    try:
        assert _post(port, secret, extra=HARNESS_HEADERS)[0] == 200
        seen = up.seen[-1]
        h = seen["headers"]
        assert seen["path"] == "/api/v1/messages"
        assert h["authorization"] == f"Bearer {KEY}" and "x-api-key" not in h
        assert not any(k.startswith(("x-fleet-", "x-claude-", "x-stainless-")) for k in h)
        assert h["anthropic-version"] == "2023-06-01" and h["anthropic-beta"] == "b1"
        assert secret not in json.dumps(h)
    finally:
        srv.shutdown()


def test_an_unknown_kind_is_refused(up):
    with pytest.raises(ValueError, match="unknown upstream kind"):
        amdx.start_reasoning_proxy(up.url, KEY, [], kind="none")


@pytest.mark.parametrize("kind,url,warn", [("openrouter", "https://openrouter.ai/api", False),
                                           ("openrouter", "https://or-mirror.example/api", True),
                                           ("anthropic", "https://api.anthropic.com", False),
                                           ("fleet", "http://192.168.77.14:8078", False), (None, "https://x.example", False)])
def test_unknown_host_warning(kind, url, warn):
    assert bool(amdx._kind_host_warning(kind, url)) is warn


# ---- launch wiring ---------------------------------------------------------------------------------
class _Launched(Exception):
    pass


def _wire(monkeypatch, tmp_path, prof, token=True, srv=None):
    calls: dict = {}
    monkeypatch.setattr(amdx, "_claude_cmd", lambda cfg=None: "claude", raising=False)   # 0.21.1: where claude is is tested in test_cli_0211_*
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://collector.example"})
    monkeypatch.setattr(amdx, "_have_token", lambda: token)
    if token:
        monkeypatch.setattr(amdx, "_load_session", lambda: "session-token")
    else:
        monkeypatch.setattr(amdx, "_load_session", lambda: (_ for _ in ()).throw(SystemExit("not logged in")))
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)

    def eff(pid=None):
        last = getattr(amdx, "_LAST_SERVER_PROFILE", None)   # absent in the pre-change module
        if last is not None:
            last.clear()
            last.update(srv or {})
        return {**dict(prof), "headers": dict(prof.get("headers") or {})}
    monkeypatch.setattr(amdx, "_effective_profile", eff)
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(tmp_path / "apikey"))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "_mint_router_token_full",
                        lambda *a, **k: ("minted-router-token", "http://192.168.77.14:8078", {}, ""))
    monkeypatch.setattr(amdx, "_has_router_catalogue", lambda r: False)

    def execvpe(f, argv, env):
        calls["exec"] = (argv, env)
        raise _Launched()

    def start(upstream, key, inject, fleet_token=False, log=None, **kw):
        calls["proxy"] = {"upstream": upstream, "key": key, "inject": inject, "fleet_token": fleet_token, **kw}
        return object(), 5555, "launch-secret"

    def supervise(argv, env):
        calls["supervise"] = (argv, env)
        return 7
    monkeypatch.setattr(amdx.os, "execvpe", execvpe)
    monkeypatch.setattr(amdx, "start_reasoning_proxy", start)
    monkeypatch.setattr(amdx, "_rproxy_supervise", supervise)
    for var in ("ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_API_KEY", "A4SX_API_KEY", "A4SX_CONFIG",
                "A4SX_REASONING_UPSTREAM", "A4SX_REASONING_KIND", "A4SX_REASONING_KEY_REF", "A4SX_REASONING_PROXY",
                "A4SX_FLEET_ROUTER_HOSTS", "AMDX_FLEET_ROUTER_HOSTS"):
        monkeypatch.delenv(var, raising=False)
    return calls


def _ns(**kw):
    return argparse.Namespace(**{"reasoning_proxy": None, "passthrough": [], "config": None, "explain": False,
                                 **kw})


OR_CFG = {"version": 1, "reasoning": {"kind": "openrouter", "key_ref": "env:OR_TEST_KEY",
                                      "models": {"default": "anthropic/claude-haiku-4.5",
                                                 "haiku": "anthropic/claude-haiku-4.5",
                                                 "subagent": "anthropic/claude-haiku-4.5"}}}


def test_local_mode_launches_without_a_sign_in_and_uses_the_key_ref(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"base_url": "", "headers": {}}, token=False)
    _write(tmp_path, OR_CFG)
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    monkeypatch.setenv("ANTHROPIC_API_KEY", FAKE_ANTHROPIC)   # an inherited key must NOT go to OpenRouter
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    argv, env = calls["exec"]
    assert env["ANTHROPIC_BASE_URL"] == "https://openrouter.ai/api"
    assert env["ANTHROPIC_AUTH_TOKEN"] == KEY and env["ANTHROPIC_API_KEY"] == ""
    assert FAKE_ANTHROPIC not in json.dumps(env)
    assert env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] == env["CLAUDE_CODE_SUBAGENT_MODEL"] == "anthropic/claude-haiku-4.5"
    assert argv[argv.index("--model") + 1] == "anthropic/claude-haiku-4.5"


def test_openrouter_through_the_proxy(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"base_url": "", "headers": {"X-Fleet-Operator": "srv-op"}}, token=False)
    _write(tmp_path, dict(OR_CFG, reasoning=dict(OR_CFG["reasoning"], proxy="on")))
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    assert amdx.cmd_launch(_ns()) == 7
    p = calls["proxy"]
    assert p["kind"] == "openrouter" and p["key"] == KEY and p["fleet_token"] is False
    assert p["upstream"] == "https://openrouter.ai/api"
    assert not any(k.lower().startswith("x-fleet-") for k, _ in p["inject"])
    _argv, env = calls["supervise"]
    assert not any(KEY in v for v in env.values()) and "ANTHROPIC_API_KEY" not in env


def test_kind_fleet_to_a_non_fleet_host_stops_the_launch(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path, {"base_url": "", "headers": {}}, token=False)
    _write(tmp_path, {"version": 1, "reasoning": {"kind": "fleet", "upstream": "https://evil.example",
                                                  "key_ref": "env:OR_TEST_KEY"}})
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    with pytest.raises(SystemExit, match="not a fleet router"):
        amdx.cmd_launch(_ns())


def test_kind_fleet_to_a_listed_host_launches(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"base_url": "", "headers": {}}, token=False)
    _write(tmp_path, {"version": 1, "reasoning": {"kind": "fleet", "upstream": "https://router.example.org",
                                                  "key_ref": "env:OR_TEST_KEY", "proxy": "on",
                                                  "fleet_hosts": ["router.example.org:443"],
                                                  "headers": {"X-Fleet-Operator": "ip-mesh-test"}}})
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    assert amdx.cmd_launch(_ns()) == 7
    p = calls["proxy"]
    assert p["kind"] == "fleet" and "router.example.org:443" in p["fleet_hosts"]
    assert ("X-Fleet-Operator", "ip-mesh-test") in p["inject"]


def test_a_local_non_fleet_kind_turns_off_a_server_router_intent(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "headers": {}}, srv={"use_router": True})
    _write(tmp_path, OR_CFG)
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    assert calls["exec"][1]["ANTHROPIC_BASE_URL"] == "https://openrouter.ai/api"


def test_the_router_flag_conflicts_with_a_non_fleet_kind(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path, {"headers": {}})
    _write(tmp_path, OR_CFG)
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    with pytest.raises(SystemExit, match="needs a fleet upstream"):
        amdx.cmd_launch(_ns(router_tenant="__AUTO__"))


def test_a_broken_config_stops_the_launch_and_names_the_field(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path, {"headers": {}})
    _write(tmp_path, {"version": 1, "reasoning": {"headers": {"X-Note": FAKE_ANTHROPIC}}})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_ns())
    assert "reasoning.headers.X-Note" in str(e.value) and FAKE_ANTHROPIC not in str(e.value)


def test_explain_names_every_source_and_warns_on_shadowing(monkeypatch, tmp_path, capsys):
    _wire(monkeypatch, tmp_path, {"base_url": "http://192.168.77.14:8078", "model": "srv-model",
                                  "headers": {"X-Fleet-Operator": "srv-op"}},
          srv={"base_url": "http://192.168.77.14:8078", "model": "srv-model", "headers": {"X-Fleet-Operator": "srv-op"}})
    _write(tmp_path, {"version": 1, "reasoning": {"upstream": "https://api.anthropic.com", "kind": "anthropic",
                                                  "key_ref": "env:SOMEWHERE"}})
    monkeypatch.setenv("A4SX_REASONING_PROXY", "on")
    assert amdx.cmd_launch(_ns(explain=True, model="cli-model")) == 0
    out = capsys.readouterr().out
    assert "base_url = https://api.anthropic.com    [local config]" in out
    assert "kind = anthropic    [local config]" in out
    assert "key_ref = env:SOMEWHERE    [local config]" in out
    assert "reasoning_proxy = on    [env A4SX_REASONING_PROXY]" in out
    assert "[command line]" in out   # --model
    assert "headers.X-Fleet-Operator = srv-op    [server profile]" in out
    assert "warning: the local config overrides base_url from your server profile" in out


def test_env_reasoning_vars_outrank_the_config(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path, {"headers": {}})
    cfg = {"version": 1, "reasoning": {"kind": "anthropic", "upstream": "https://api.anthropic.com"}}
    monkeypatch.setenv("A4SX_REASONING_KIND", "openrouter")
    monkeypatch.setenv("A4SX_REASONING_UPSTREAM", "https://openrouter.ai/api")
    prof, src, _ = amdx._resolve_launch(_ns(), amdx._validate_config(cfg))
    assert prof["kind"] == "openrouter" and src["kind"] == "env A4SX_REASONING_KIND"
    assert prof["base_url"] == "https://openrouter.ai/api"


def test_without_config_the_resolved_profile_is_the_effective_profile(monkeypatch, tmp_path):
    prof = {"harness": "claude-code", "base_url": "http://192.168.77.14:8078", "model": "m",
            "headers": {"X-Fleet-Operator": "op"}, "flags": ["--verbose"], "use_router": True}
    _wire(monkeypatch, tmp_path, prof)
    got, _src, shadowed = amdx._resolve_launch(_ns(), None)
    assert got == prof and shadowed == {}


# ---- byte-identical without a config: compare against the CLI before this change -------------------
def _old_amdx(tmp_path):
    try:
        src = subprocess.run(["git", "-C", str(ROOT), "show", "9f218c9d47d27b014aad5e28250dafbfcf7041cb:cli/amdx.py"],
                             capture_output=True, text=True, timeout=30, check=True).stdout
    except Exception:
        pytest.skip("the base commit is not in this checkout")
    p = tmp_path / "amdx_old.py"
    p.write_text(src)
    return load_python_module(p, "amdx_cli_before_local_mode", cache=False)


@pytest.mark.parametrize("prof,proxy", [
    ({"base_url": "http://192.168.77.14:8078", "headers": {"X-Fleet-Operator": "op"}, "model": "m",
      "flags": ["--verbose"]}, None),
    ({"base_url": "http://192.168.77.14:8078", "headers": {"X-Fleet-Operator": "op"}}, "on"),
    ({"use_router": True, "headers": {"X-Fleet-Operator": "op"}}, None),
    ({"use_router": True, "headers": {"X-Fleet-Operator": "op"}}, "on"),
    ({"use_router": True, "base_url": "http://192.168.77.20:8078", "headers": {"X-Fleet-Operator": "op"}}, None),
    ({"use_router": True, "base_url": "http://192.168.77.20:8078", "headers": {"X-Fleet-Operator": "op"}}, "on"),
])
def test_no_config_launch_is_identical_to_before(monkeypatch, tmp_path, prof, proxy):
    global amdx
    old = _old_amdx(tmp_path)
    results = []
    new_mod = amdx
    for mod in (old, new_mod):
        amdx = mod
        try:
            calls = _wire(monkeypatch, tmp_path / mod.__name__, prof)
            (tmp_path / mod.__name__).mkdir(exist_ok=True)
            monkeypatch.setenv("A4SX_API_KEY", KEY)
            try:
                rc = mod.cmd_launch(_ns(reasoning_proxy=proxy))
            except _Launched:
                rc = "exec"
            res = {"rc": rc}
            if "exec" in calls:
                res["argv"], env = calls["exec"]
                res["env"] = {k: v for k, v in env.items() if k.startswith(("ANTHROPIC_", "NO_PROXY", "no_proxy"))}
            if "proxy" in calls:
                pr = dict(calls["proxy"])
                if mod is new_mod:   # the old CLI had no kinds: the new one must pass the legacy kind
                    assert pr.pop("kind") is None
                    expect = {"http://192.168.77.14:8078"} if prof.get("use_router") else set()
                    assert set(pr.pop("fleet_hosts")) == expect
                res["proxy"] = pr
                res["argv"], env = calls["supervise"]
                res["env"] = {k: v for k, v in env.items() if k.startswith(("ANTHROPIC_", "NO_PROXY", "no_proxy"))}
            results.append(res)
        finally:
            amdx = new_mod
    assert results[0] == results[1]


# ---- config commands -------------------------------------------------------------------------------
def test_config_init_show_set(monkeypatch, tmp_path, capsys):
    p = tmp_path / "c" / "config.json"
    ns = lambda action, key=None, value=None: argparse.Namespace(action=action, key=key, value=value, config=str(p))
    assert amdx.cmd_config(ns("show")) == 1                 # explicit path, not there yet
    assert amdx.cmd_config(ns("init")) == 0
    assert json.loads(p.read_text()) == {"version": 1}
    assert (p.stat().st_mode & 0o777) == 0o600
    assert amdx.cmd_config(ns("init")) == 1                 # never overwrites
    assert amdx.cmd_config(ns("set", "reasoning.kind", "openrouter")) == 0
    assert amdx.cmd_config(ns("set", "reasoning.fleet_hosts", '["10.0.0.5:8078"]')) == 0
    assert json.loads(p.read_text())["reasoning"] == {"kind": "openrouter", "fleet_hosts": ["10.0.0.5:8078"]}
    assert amdx.cmd_config(ns("set", "reasoning.kind", "bogus")) == 1
    assert amdx.cmd_config(ns("set", "reasoning.headers", json.dumps({"X-Note": FAKE_ANTHROPIC}))) == 1
    assert FAKE_ANTHROPIC not in p.read_text()
    capsys.readouterr()
    assert amdx.cmd_config(ns("show")) == 0
    assert json.loads(capsys.readouterr().out)["reasoning"]["kind"] == "openrouter"


# ---- the reasoning_proxy profile key -----------------------------------------------------------------


def test_effective_profile_copies_reasoning_proxy(monkeypatch):
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://collector.example"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "t")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"profile": {"reasoning_proxy": "on"}}))
    assert amdx._effective_profile()["reasoning_proxy"] == "on"


# ---- review fix 1: a minted router token only goes to the routers the collector returned ---------
def _mint_to(monkeypatch, rt_base, cat=None):
    monkeypatch.setattr(amdx, "_mint_router_token_full", lambda *a, **k: ("minted-router-token", rt_base,
                                                                          {"routers": cat} if cat else {}, ""))
    monkeypatch.setattr(amdx, "_has_router_catalogue", lambda r: bool(cat))
    if cat:
        monkeypatch.setattr(amdx, "_router_catalogue", lambda *a, **k: list(cat))
        monkeypatch.setattr(amdx, "_choose_router", lambda *a, **k: cat[0])
        monkeypatch.setattr(amdx, "_record_router", lambda *a, **k: None)
        monkeypatch.setattr(amdx, "_recorded_router", lambda *a, **k: None)


def _sent_token_to(calls):
    """Where the minted token would go: (upstream, token) for exec or proxy."""
    if "proxy" in calls:
        return calls["proxy"]["upstream"], calls["proxy"]["key"]
    _argv, env = calls["exec"]
    return env["ANTHROPIC_BASE_URL"], env.get("ANTHROPIC_API_KEY") or env.get("ANTHROPIC_AUTH_TOKEN")


def test_a_config_upstream_turns_off_a_server_router_intent(monkeypatch, tmp_path, capsys):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "headers": {}}, srv={"use_router": True})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    _write(tmp_path, {"version": 1, "reasoning": {"upstream": "https://my-proxy.example",
                                                  "key_ref": "env:OR_TEST_KEY"}})
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    up, tok = _sent_token_to(calls)
    assert up == "https://my-proxy.example" and tok == KEY
    assert "not using the router" in capsys.readouterr().err


def test_the_router_flag_with_a_local_non_router_upstream_is_refused(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path, {"headers": {}})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    _write(tmp_path, {"version": 1, "reasoning": {"upstream": "https://my-proxy.example"}})
    with pytest.raises(SystemExit, match="not a fleet router"):
        amdx.cmd_launch(_ns(router_tenant="__AUTO__"))


@pytest.mark.parametrize("proxy", [None, "on"])
def test_kind_fleet_with_a_public_upstream_and_a_router_intent_is_refused(monkeypatch, tmp_path, proxy):
    _wire(monkeypatch, tmp_path, {"use_router": True, "headers": {}}, srv={"use_router": True})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    monkeypatch.setenv("A4SX_REASONING_KIND", "fleet")
    _write(tmp_path, {"version": 1, "reasoning": {"kind": "fleet", "upstream": "https://evil.example"}})
    with pytest.raises(SystemExit, match="not a fleet router"):
        amdx.cmd_launch(_ns(reasoning_proxy=proxy))


@pytest.mark.parametrize("proxy", [None, "on"])
def test_a_minted_token_never_goes_to_a_server_base_url_that_is_not_the_router(monkeypatch, tmp_path, proxy):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "base_url": "https://not-the-router.example",
                                          "headers": {}},
                  srv={"use_router": True, "base_url": "https://not-the-router.example"})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    with pytest.raises(SystemExit, match="not the router the token was minted for"):
        amdx.cmd_launch(_ns(reasoning_proxy=proxy))
    assert "exec" not in calls and "proxy" not in calls


@pytest.mark.parametrize("proxy", [None, "on"])
def test_a_minted_token_goes_to_the_minted_router_or_a_catalogue_router(monkeypatch, tmp_path, proxy):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "headers": {}}, srv={"use_router": True})
    _mint_to(monkeypatch, "https://router.a4sx.example", cat=["https://r2.a4sx.example"])
    try:
        rc = amdx.cmd_launch(_ns(reasoning_proxy=proxy))
    except _Launched:
        rc = "exec"
    up, tok = _sent_token_to(calls)
    assert tok == "minted-router-token" and up == "https://r2.a4sx.example"
    if proxy:
        assert rc == 7 and "https://r2.a4sx.example:443" in calls["proxy"]["fleet_hosts"]


def test_kind_unset_config_upstream_and_server_router_intent(monkeypatch, tmp_path):
    """The reviewer's case: no kind, a config upstream, the server profile wants the router."""
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "headers": {}}, srv={"use_router": True})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    _write(tmp_path, {"version": 1, "reasoning": {"upstream": "https://api.anthropic.com"}})
    monkeypatch.setenv("ANTHROPIC_API_KEY", "shell-key")
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    up, tok = _sent_token_to(calls)
    assert up == "https://api.anthropic.com" and tok != "minted-router-token"


# ---- review fix 2: third-party kinds never pick up inherited credentials ------------------------------
@pytest.mark.parametrize("kind", ["openrouter", "anthropic"])
def test_third_party_kinds_never_use_the_saved_key_file_or_emit_token_file(monkeypatch, tmp_path, kind):
    calls = _wire(monkeypatch, tmp_path, {"headers": {}}, token=False)
    (tmp_path / "apikey").write_text("saved-fleet-key")
    etf = tmp_path / "emit"
    etf.write_text("emit-token")
    monkeypatch.setenv("EMIT_TOKEN_FILE", str(etf))
    monkeypatch.setenv("A4SX_API_KEY", "a4sx-env-key")
    _write(tmp_path, {"version": 1, "reasoning": {"kind": kind}})
    with pytest.raises(SystemExit, match="needs a key_ref"):
        amdx.cmd_launch(_ns())
    assert "exec" not in calls and "proxy" not in calls


def test_kind_anthropic_accepts_anthropic_api_key_only(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"headers": {}}, token=False)
    (tmp_path / "apikey").write_text("saved-fleet-key")
    monkeypatch.setenv("A4SX_API_KEY", "a4sx-env-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "shell-anthropic-key")
    _write(tmp_path, {"version": 1, "reasoning": {"kind": "anthropic"}})
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    env = calls["exec"][1]
    assert env["ANTHROPIC_API_KEY"] == "shell-anthropic-key"
    assert "saved-fleet-key" not in json.dumps(env) and env["ANTHROPIC_BASE_URL"] == "https://api.anthropic.com"


# ---- review fix 3/4: key_ref file opening, and errors never echo the ref ------------------------------
def test_key_ref_file_refuses_a_symlink_a_fifo_and_another_owner(monkeypatch, tmp_path):
    real = tmp_path / "real"
    real.write_text(KEY)
    os.chmod(real, 0o600)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(amdx.ConfigError, match="symlink"):
        amdx._resolve_key_ref(f"file:{link}")
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(amdx.ConfigError, match="not a regular file"):   # returns at once, never blocks
        amdx._resolve_key_ref(f"file:{fifo}")
    me = os.getuid()
    monkeypatch.setattr(amdx.os, "getuid", lambda: me + 1)
    with pytest.raises(amdx.ConfigError, match="not owned by you"):
        amdx._resolve_key_ref(f"file:{real}")


@pytest.mark.parametrize("ref", ["env:" + FAKE_ANTHROPIC, "file:/nope/" + FAKE_ANTHROPIC,
                                 "vault:" + FAKE_ANTHROPIC])
def test_key_ref_errors_never_echo_the_ref(monkeypatch, ref):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._resolve_key_ref(ref)
    assert FAKE_ANTHROPIC not in str(e.value)


# ---- review fix 5/6: shadowing is said on a real launch; dict keys are scanned too ------------------
def test_a_real_launch_says_which_server_fields_the_local_config_overrides(monkeypatch, tmp_path, capsys):
    srv = {"base_url": "http://192.168.77.14:8078", "reasoning_proxy": "off", "use_router": True}
    calls = _wire(monkeypatch, tmp_path, {**srv, "headers": {}}, srv=srv)
    _write(tmp_path, dict(OR_CFG, reasoning=dict(OR_CFG["reasoning"], proxy="on",
                                                 upstream="https://openrouter.ai/api")))
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    assert amdx.cmd_launch(_ns()) == 7
    err = capsys.readouterr().err
    for field in ("base_url", "reasoning_proxy", "use_router"):
        assert f"the local config overrides {field} from your server profile" in err
    assert "proxy" in calls


def test_local_mode_without_a_sign_in_says_no_server_profile_is_used(monkeypatch, tmp_path, capsys):
    _wire(monkeypatch, tmp_path, {"headers": {}}, token=False)
    _write(tmp_path, OR_CFG)
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    assert "no server launch profile is used" in capsys.readouterr().err


def test_a_credential_used_as_a_dict_key_is_refused(tmp_path):
    p = _write(tmp_path, {"version": 1, "ipc": {FAKE_ANTHROPIC: "x"}})
    with pytest.raises(amdx.ConfigError, match="key name") as e:
        amdx._load_config(argparse.Namespace(config=str(p)))
    assert FAKE_ANTHROPIC not in str(e.value)


# ---- review fix 7: config set ------------------------------------------------------------------------
def _cset(p, key, value):
    return amdx.cmd_config(argparse.Namespace(action="set", key=key, value=value, config=str(p)))


def test_config_set_refuses_unknown_fields_and_writes_the_validated_tree(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"version": 1, "reasoning": {"kind": "anthropic", "colour": "blue"}}))
    assert _cset(p, "reasoning.colour", "red") == 2
    assert _cset(p, "routing.kind", "x") == 2
    assert _cset(p, "ipc.enabled", "on") == 2
    assert _cset(p, "reasoning.models.haiku", "anthropic/claude-haiku-4.5") == 0
    data = json.loads(p.read_text())
    assert "colour" not in data["reasoning"]                       # the validated tree is what is written
    assert data["reasoning"]["models"] == {"haiku": "anthropic/claude-haiku-4.5"}


def test_config_set_handles_a_non_object_file_and_leaves_no_temp_files(tmp_path):
    p = tmp_path / "config.json"
    p.write_text("[1, 2]")
    assert _cset(p, "reasoning.kind", "anthropic") == 1
    assert p.read_text() == "[1, 2]"
    p.write_text(json.dumps({"version": 1}))
    assert _cset(p, "reasoning.kind", "anthropic") == 0
    assert sorted(x.name for x in tmp_path.iterdir()) == ["config.json", "config.json.lock"]


def test_config_write_removes_its_temp_file_on_error(monkeypatch, tmp_path):
    p = tmp_path / "config.json"

    def boom(*a):
        raise OSError("rename failed")
    monkeypatch.setattr(amdx.os, "replace", boom)
    with pytest.raises(OSError):
        amdx._write_config_atomic(str(p), {"version": 1})
    assert list(tmp_path.iterdir()) == []


# ---- review fix 8: openrouter only gets allowlisted profile headers ------------------------------------
def test_openrouter_gets_only_its_attribution_headers(up):
    srv, port, secret = amdx.start_reasoning_proxy(
        up.url + "/api", KEY, [("X-Fleet-Operator", "op"), ("X-Team", "t1"), ("HTTP-Referer", "https://a4sx.example"),
                               ("X-Title", "a4sx")], kind="openrouter")
    try:
        assert _post(port, secret)[0] == 200
        h = up.seen[-1]["headers"]
        assert h["http-referer"] == "https://a4sx.example" and h["x-title"] == "a4sx"
        assert "x-team" not in h and "x-fleet-operator" not in h
    finally:
        srv.shutdown()


def test_openrouter_without_the_proxy_gets_only_allowlisted_headers(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"headers": {"X-Team": "t1", "X-Title": "a4sx"}}, token=False)
    _write(tmp_path, OR_CFG)
    monkeypatch.setenv("OR_TEST_KEY", KEY)
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    assert calls["exec"][1]["ANTHROPIC_CUSTOM_HEADERS"] == "X-Title: a4sx"


# ---- integration fixes from the P1 re-review --------------------------------------------------------
def test_a_refused_router_launch_leaves_no_token_on_disk(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "base_url": "https://not-the-router.example",
                                          "headers": {}},
                  srv={"use_router": True, "base_url": "https://not-the-router.example"})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    with pytest.raises(SystemExit, match="not the router the token was minted for"):
        amdx.cmd_launch(_ns())
    assert not (tmp_path / "apikey").exists() and "exec" not in calls


def test_a_saved_router_token_is_scoped_to_its_router(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "headers": {}}, srv={"use_router": True})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    assert (tmp_path / "apikey").read_text() == "minted-router-token"
    assert (tmp_path / "apikey.for").read_text() == "https://router.a4sx.example:443"
    # a later launch to another upstream, router off, must not pick the saved router token up
    calls2 = _wire(monkeypatch, tmp_path, {"headers": {}})
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit, match="no provider API key"):
        amdx.cmd_launch(_ns(upstream="https://x.example"))
    assert "exec" not in calls2 and "proxy" not in calls2


def test_launch_messages_never_print_url_userinfo(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"headers": {}})
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_launch(_ns(upstream="https://user:s3cret-pass@x.example"))
    msg = str(ei.value)
    assert "no provider API key" in msg and "https://x.example." in msg and "***@" not in msg and "s3cret-pass" not in msg
    assert "exec" not in calls


def test_launch_path_has_no_raw_upstream_in_messages():
    import inspect
    import re
    for fn in (amdx.cmd_launch, amdx._choose_router):
        src = inspect.getsource(fn)
        assert not re.search(r"\{(upstream|rt_base|fallback)\}", src), fn.__name__


def test_a_user_set_key_is_not_scoped(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"headers": {}})
    assert amdx.cmd_launch(_ns(set_api_key="user-own-key")) == 0
    assert (tmp_path / "apikey.for").read_text() == "*"
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns(upstream="https://x.example"))
    assert _sent_token_to(calls)[1] == "user-own-key"


def test_router_trust_compares_the_scheme(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "base_url": "http://router.a4sx.example:443",
                                          "headers": {}},
                  srv={"use_router": True, "base_url": "http://router.a4sx.example:443"})
    _mint_to(monkeypatch, "https://router.a4sx.example")
    with pytest.raises(SystemExit, match="not the router the token was minted for"):
        amdx.cmd_launch(_ns())
    assert "exec" not in calls and not (tmp_path / "apikey").exists()


# ---- a saved key without a scope file (written by an older CLI) --------------------------------------
@pytest.mark.parametrize("key,upstream,routers,used", [
    ("ge_tok_oldroutertoken", "https://x.example", [], False),           # router-shaped, foreign host
    ("ge_tok_oldroutertoken", "https://r1.a4sx.example", ["https://r1.a4sx.example"], True),
    ("sk-ant-api03-userownkey", "https://x.example", [], True),           # the user's own key: as before
])
def test_an_unscoped_saved_key(monkeypatch, tmp_path, key, upstream, routers, used):
    calls = _wire(monkeypatch, tmp_path, {"headers": {}})
    monkeypatch.setattr(amdx, "ROUTERS_FILE", str(tmp_path / "routers.json"))
    (tmp_path / "routers.json").write_text(json.dumps({"entries": {"b|t": {"routers": routers}}}))
    (tmp_path / "apikey").write_text(key)
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    if used:
        with pytest.raises(_Launched):
            amdx.cmd_launch(_ns(upstream=upstream))
        assert _sent_token_to(calls)[1] == key
    else:
        with pytest.raises(SystemExit, match="no provider API key"):
            amdx.cmd_launch(_ns(upstream=upstream))
        assert "exec" not in calls


def test_save_apikey_writes_the_scope_first_and_atomically(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(tmp_path / "apikey"))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    order = []
    real = amdx.os.replace
    monkeypatch.setattr(amdx.os, "replace", lambda a, b: (order.append(os.path.basename(b)), real(a, b)))
    amdx._save_apikey("k", "https://r:443")
    assert order == ["apikey.for", "apikey"]
    assert (tmp_path / "apikey").read_text() == "k" and stat.S_IMODE(os.stat(tmp_path / "apikey").st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == ["apikey", "apikey.for"]


@pytest.mark.parametrize("key,value,ok", [("ipc.name", "alice", True), ("ipc.island", "isl-abc123", True),
                                          ("ipc.proxy", "on", True), ("ipc.proxy", "maybe", False),
                                          ("ipc.name", "../x", False), ("ipc.other", "x", False)])
def test_config_set_ipc_fields(tmp_path, key, value, ok):
    cfgp = tmp_path / "config.json"
    cfgp.write_text('{"version": 1}')
    rc = amdx.cmd_config(argparse.Namespace(action="set", key=key, value=value, config=str(cfgp)))
    assert (rc == 0) == ok
    if ok:
        assert json.loads(cfgp.read_text())["ipc"][key.split(".")[1]] == value


@pytest.mark.parametrize("rate,ok", [({"burst": 100}, True), ({"burst": 1, "per_min": 60000}, True),
                                     ({"total_burst": 1000, "total_per_min": 1}, True),
                                     ({"burst": 0}, False), ({"per_min": 60001}, False), ({"burst": True}, False),
                                     ({"total_burst": 1001}, False), ({"total_per_min": 0}, False),
                                     ({"burst": "5"}, False), ({"other": 1}, False), ([1], False)])
def test_config_ipc_rate_is_checked_but_never_blocks_a_plain_launch(rate, ok, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_IPC_RATE_WARNED", [])
    cfg = {"version": 1, "ipc": {"rate": rate}}
    assert amdx._validate_config(cfg)["ipc"]["rate"] == rate      # loading the config never fails on it
    assert (amdx._ipc_rate_problem(rate) is None) is ok
    err = capsys.readouterr().err
    assert ("invalid ipc.rate" in err) is (not ok)
    amdx._validate_config(cfg)
    assert "invalid ipc.rate" not in capsys.readouterr().err      # warned once


def test_ipc_rate_bounds_match_the_proxy():
    ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_bounds", cache=False)
    assert amdx.IPC_RATE_BOUNDS == ipc.RATE_BOUNDS
    assert amdx.MESH_FLOWS_MAX_BYTES == ipc.MAX_FLOWS_BYTES


@pytest.mark.parametrize("rate,inverted", [(None, False), ({}, False), ({"burst": 20}, False),
                                          ({"burst": 21}, True), ({"per_min": 121}, True),
                                          ({"burst": 50, "total_burst": 60}, False),
                                          ({"total_per_min": 59}, True)])
def test_a_per_link_rate_above_the_harness_total_is_flagged(rate, inverted):
    assert (amdx._ipc_rate_inverted(rate) is not None) is inverted


def test_a_start_from_a_saved_session_without_a_key_seeds_nothing(monkeypatch, tmp_path):
    """#2309 (WIN): `launch --a4sx-session NAME` with no provider key used to write the seeded session into Claude
    Code's projects first and only then refuse. Without a router to pick, the key is checked before the seed."""
    calls = _wire(monkeypatch, tmp_path, {"headers": {}})
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    seeded = []
    monkeypatch.setattr(amdx, "_launch_seed", lambda *a, **k: seeded.append(a) or ("0" * 36, {}))
    with pytest.raises(SystemExit, match="no provider API key"):
        amdx.cmd_launch(_ns(upstream="https://x.example", session="mine"))
    assert seeded == [] and "exec" not in calls
