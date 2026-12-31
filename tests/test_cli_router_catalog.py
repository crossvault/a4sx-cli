"""amdx 0.8.12 (router-fleet AM-5): multi-router launch — router catalogue, /health probe, per-session
router. Dark by default: a collector whose router-token reply has no `base_urls`/`ttl_s` gets exactly the
pre-0.8.12 launch (no catalogue fetch, no probe, no cache file)."""
import io
import json
import os
import pathlib
import stat
import time
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_rc", cache=False)

_SESSION = "ge_sess_SESSIONBEARERxyz"
R1, R2, R3 = "https://r1.example.test", "https://r2.example.test", "https://r3.example.test"


def _catalogue(*urls, ttl=300):
    return {"tenant": "t1", "ttl_s": ttl, "assignment": {"router_id": "a"},
            "routers": [{"id": f"r{i}", "url": u, "role": "customer"} for i, u in enumerate(urls)]}


class Server:
    """Fake collector: records every call; configurable token reply + /library/routers answer."""

    def __init__(self, token_reply, routers=(404, {"error": {"code": "not_found"}})):
        self.token_reply, self.routers, self.calls = token_reply, routers, []

    def __call__(self, method, base, path, **k):
        self.calls.append((method, path))
        if path == "/library/publish-targets":
            return 200, {"targets": [{"tenant_id": "t1"}]}
        if path.startswith("/library/router-token/"):
            return 201, dict(self.token_reply)
        if path.startswith("/library/routers"):
            r = self.routers
            if isinstance(r, Exception):
                raise r
            return r
        return 200, {}

    def paths(self):
        return [p for _, p in self.calls]


@pytest.fixture
def env(monkeypatch, tmp_path):
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(cfg / "apikey"))
    monkeypatch.setattr(amdx, "ROUTERS_FILE", str(cfg / "routers.json"))
    monkeypatch.setattr(amdx, "ROUTER_SESSIONS_DIR", str(cfg / "sessions"))
    monkeypatch.setattr(amdx, "LINEAGE_DIR", str(cfg / "lineage"))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: _SESSION)
    monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
    monkeypatch.setattr(amdx, "_claude_projects_dir", lambda: str(tmp_path / "projects"))
    for k in ("AGENT_MDX_API_KEY", "ANTHROPIC_API_KEY", "EMIT_TOKEN_FILE", "ANTHROPIC_CUSTOM_HEADERS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("A4SX_HINTS", "0")
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    probes = []
    state = {"healthy": set()}

    def probe(url, timeout=2):
        probes.append(url)
        return url in state["healthy"]
    monkeypatch.setattr(amdx, "_probe_router", probe)
    return types.SimpleNamespace(cfg=cfg, probes=probes, state=state, tmp=tmp_path, mp=monkeypatch)


def _launch(env, prof, server, session=None, meta=None):
    env.mp.setattr(amdx, "_effective_profile", lambda *a, **k: dict(prof))
    env.mp.setattr(amdx, "_http", server)
    if meta is not None:
        env.mp.setattr(amdx, "_launch_fetch_meta", lambda *a, **k: dict(meta))
    got = {}

    def fake_exec(prog, argv, e):
        got.update(env=e, argv=argv)
        raise SystemExit(0)
    env.mp.setattr(amdx.os, "execvpe", fake_exec)
    a = types.SimpleNamespace(set_api_key=None, profile=None, harness=None, model=None, upstream=None,
                              router_tenant=None, session=session, from_compact=False, rest=[], extra=[],
                              passthrough=[], trust_base=False)
    with pytest.raises(SystemExit):
        amdx.cmd_launch(a)
    return got


_ROUTER_PROF = {"harness": "claude-code", "model": "m", "headers": {}, "flags": [], "use_router": True}


# ---- default-dark: today's collector (no base_urls / ttl_s) -----------------------------------------
def _run_default(env, capsys, prof):
    server = Server({"token": "rtok", "base_url": R1})
    got = _launch(env, prof, server)
    return got, server, capsys.readouterr().err


def test_no_catalogue_fields_is_exactly_todays_launch(env, capsys):
    got, server, err = _run_default(env, capsys, _ROUTER_PROF)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R1 and got["env"]["ANTHROPIC_API_KEY"] == "rtok"
    # CLI 0.13.0: the harness-preset registry is read first (docs/harness-presets.md); nothing router-side changed
    assert server.paths() == ["/library/harness-presets?harness=claude-code", "/library/publish-targets",
                              "/library/router-token/t1"]
    assert env.probes == []
    assert not (env.cfg / "routers.json").exists() and not (env.cfg / "sessions").exists()
    assert err == (f"{amdx.PROG}: using the {amdx.BRAND_NAME} router @ {R1} (token saved; usage meters your paid workspace).\n"
                   f"{amdx.PROG}: launching claude-code (new blank session) @ {R1} model m in {os.getcwd()}\n")


def _trust_lan_router(env):
    """Since local mode, a server-profile base_url that is not the minted router only receives the router
    token when the local config lists it in reasoning.fleet_hosts."""
    cfgf = env.tmp / "config.json"
    cfgf.write_text(json.dumps({"version": 1, "reasoning": {"fleet_hosts": ["lan-router:8078"]}}))
    env.mp.setenv("A4SX_CONFIG", str(cfgf))


def test_a_non_router_profile_base_url_never_gets_the_router_token(env, capsys):
    prof = dict(_ROUTER_PROF, base_url="http://lan-router:8078")
    got, _server, _err = _run_default(env, capsys, prof)
    assert got == {}   # refused before the harness starts: the token never reaches lan-router


def test_no_catalogue_profile_base_url_precedence_unchanged(env, capsys):
    _trust_lan_router(env)
    prof = dict(_ROUTER_PROF, base_url="http://lan-router:8078")
    got, server, err = _run_default(env, capsys, prof)
    assert got["env"]["ANTHROPIC_BASE_URL"] == "http://lan-router:8078"
    assert env.probes == [] and all(not p.startswith("/library/routers") for p in server.paths())
    assert "overrides the token default" in err


def test_default_launch_output_identical_to_pre_am5_code_path(env, capsys, monkeypatch):
    """Same launch through the 0.8.11 function shape (_mint_router_token 2-tuple) gives the same env."""
    got, _, _ = _run_default(env, capsys, _ROUTER_PROF)
    assert amdx._mint_router_token("localhost:1", "tok", "t1") == ("rtok", R1)
    assert {k: got["env"][k] for k in ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY")} == \
        {"ANTHROPIC_BASE_URL": R1, "ANTHROPIC_API_KEY": "rtok"}


# ---- catalogue path ---------------------------------------------------------------------------------
def test_first_url_down_second_chosen(env, capsys):
    env.state["healthy"] = {R2}
    server = Server({"token": "rtok", "base_url": R1, "base_urls": [R1, R2], "ttl_s": 300},
                    routers=(200, _catalogue(R1, R2)))
    got = _launch(env, _ROUTER_PROF, server)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R2 and got["env"]["ANTHROPIC_API_KEY"] == "rtok"
    assert env.probes[:2] == [R1, R2]
    assert any(p.startswith("/library/routers?tenant=t1") for p in server.paths())
    # exactly one mint per launch
    assert sum(p.startswith("/library/router-token/") for p in server.paths()) == 1
    cache = json.loads((env.cfg / "routers.json").read_text())
    assert stat.S_IMODE(os.stat(env.cfg / "routers.json").st_mode) == 0o600
    assert [r["url"] for r in cache["entries"]["localhost:1|t1"]["routers"]] == [R1, R2]


def test_token_reply_base_urls_used_when_library_routers_absent(env):
    env.state["healthy"] = {R2}
    server = Server({"token": "rtok", "base_url": R1, "base_urls": [R1, R2]})   # /library/routers -> 404
    got = _launch(env, _ROUTER_PROF, server)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R2
    assert not (env.cfg / "routers.json").exists()


def test_all_down_refreshes_once_then_falls_back_to_profile(env, capsys):
    prof = dict(_ROUTER_PROF, base_url=R2)   # profile names a catalogue router
    server = Server({"token": "rtok", "base_url": R1, "ttl_s": 60}, routers=(200, _catalogue(R1, R2)))
    got = _launch(env, prof, server)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R2 and got["env"]["ANTHROPIC_API_KEY"] == "rtok"
    assert sum(p.startswith("/library/routers") for p in server.paths()) == 2   # initial + one refresh
    assert sorted(env.probes) == sorted([R1, R2])   # each probed once, profile router first
    assert env.probes[0] == R2
    assert "no router in the catalogue answered" in capsys.readouterr().err


def test_all_down_without_profile_uses_token_base_url(env):
    server = Server({"token": "rtok", "base_url": R1, "base_urls": [R1, R2]})
    got = _launch(env, _ROUTER_PROF, server)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R1


def test_refresh_finds_new_healthy_router(env):
    env.state["healthy"] = {R3}
    answers = iter([(200, _catalogue(R1)), (200, _catalogue(R3, R1))])
    server = Server({"token": "rtok", "base_url": R1, "ttl_s": 60})
    server.routers = None

    def http(method, base, path, **k):
        if path.startswith("/library/routers"):
            server.calls.append((method, path))
            return next(answers)
        return Server.__call__(server, method, base, path, **k)
    got = _launch(env, _ROUTER_PROF, http)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R3


def test_explicit_non_catalogue_profile_base_url_keeps_precedence(env, capsys):
    _trust_lan_router(env)
    prof = dict(_ROUTER_PROF, base_url="http://lan-router:8078")
    server = Server({"token": "rtok", "base_url": R1, "ttl_s": 60}, routers=(200, _catalogue(R1, R2)))
    got = _launch(env, prof, server)
    assert got["env"]["ANTHROPIC_BASE_URL"] == "http://lan-router:8078" and env.probes == []
    assert "overrides the token default" in capsys.readouterr().err


def test_fresh_cache_skips_fetch_and_stale_cache_used_when_collector_down(env):
    env.state["healthy"] = {R2}
    (env.cfg / "routers.json").write_text(json.dumps({"entries": {"localhost:1|t1": {
        "fetched_at": time.time(), "ttl_s": 300, "routers": [{"url": R2}]}}}))
    server = Server({"token": "rtok", "base_url": R1, "ttl_s": 300})
    got = _launch(env, _ROUTER_PROF, server)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R2
    assert not any(p.startswith("/library/routers") for p in server.paths())   # fresh cache used

    # stale copy + collector unreachable for the catalogue -> stale copy used
    (env.cfg / "routers.json").write_text(json.dumps({"entries": {"localhost:1|t1": {
        "fetched_at": time.time() - 10_000, "ttl_s": 300, "routers": [{"url": R2}]}}}))
    env.probes.clear()
    server2 = Server({"token": "rtok", "base_url": R1, "ttl_s": 300}, routers=(0, {}))
    got2 = _launch(env, _ROUTER_PROF, server2)
    assert got2["env"]["ANTHROPIC_BASE_URL"] == R2 and env.probes[0] == R2


def test_resume_prefers_recorded_router_and_records_new_session(env, tmp_path):
    env.state["healthy"] = {R1, R2}
    base_jsonl = tmp_path / "base.jsonl"
    base_jsonl.write_text(json.dumps({"sessionId": "old-sid", "type": "user"}) + "\n")
    (env.cfg / "sessions").mkdir()
    (env.cfg / "sessions" / "old-sid.router").write_text(R2 + "\n")
    meta = {"path": str(base_jsonl), "internal_sid": "old-sid", "cid": "c1", "version": "v1", "foreign": False}
    server = Server({"token": "rtok", "base_url": R1, "ttl_s": 60}, routers=(200, _catalogue(R1, R2)))
    got = _launch(env, _ROUTER_PROF, server, session="c1", meta=meta)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R2 and env.probes == [R2]
    new_sid = got["argv"][got["argv"].index("--resume") + 1]
    rec = env.cfg / "sessions" / f"{new_sid}.router"
    assert rec.read_text().strip() == R2 and stat.S_IMODE(os.stat(rec).st_mode) == 0o600


def test_resume_record_ignored_when_router_left_catalogue(env, tmp_path):
    env.state["healthy"] = {R1, R3}
    base_jsonl = tmp_path / "base.jsonl"
    base_jsonl.write_text(json.dumps({"sessionId": "old", "type": "user"}) + "\n")
    (env.cfg / "sessions").mkdir()
    (env.cfg / "sessions" / "old.router").write_text(R3)
    meta = {"path": str(base_jsonl), "internal_sid": "old", "cid": "c1", "version": "v1", "foreign": False}
    server = Server({"token": "rtok", "base_url": R1, "ttl_s": 60}, routers=(200, _catalogue(R1, R2)))
    got = _launch(env, _ROUTER_PROF, server, session="c1", meta=meta)
    assert got["env"]["ANTHROPIC_BASE_URL"] == R1


# ---- health probe -----------------------------------------------------------------------------------
class _Resp(io.BytesIO):
    def __init__(self, status, ctype, body):
        super().__init__(body)
        self.status, self.headers = status, {"content-type": ctype}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("status,ctype,body,ok", [
    (200, "application/json", b'{"ok": true, "posture": "x"}', True),
    (200, "text/html; charset=utf-8", b"<!doctype html><html></html>", False),   # SPA fallback
    (200, "application/json", b'{"ok": false}', False),
    (200, "application/json", b'{"status": "up"}', False),
    (503, "application/json", b'{"ok": true}', False),
    (200, "application/json", b"not json", False),
])
def test_probe_router_requires_json_ok(monkeypatch, status, ctype, body, ok):
    seen = {}

    def urlopen(req, timeout):
        seen.update(url=req.full_url, timeout=timeout, auth=req.get_header("Authorization"))
        return _Resp(status, ctype, body)
    monkeypatch.setattr(amdx.urllib.request, "urlopen", urlopen)
    assert amdx._probe_router(R1 + "/") is ok
    assert seen == {"url": R1 + "/health", "timeout": 2, "auth": None}


def test_probe_router_network_error_is_unhealthy(monkeypatch):
    def urlopen(req, timeout):
        raise OSError("refused")
    monkeypatch.setattr(amdx.urllib.request, "urlopen", urlopen)
    assert amdx._probe_router(R1) is False


def test_catalogue_urls_dedupes_and_drops_non_http():
    assert amdx._catalogue_urls([{"url": R1 + "/"}, {"url": "javascript:x"}, {"nope": 1}, "bad"],
                                [R2, R1], R3) == [R1, R2, R3]


def test_amdx_version_bumped():
    # 0.9.0 (library timestamps) superseded 0.8.12; the router catalogue behaviour is unchanged.
    assert tuple(map(int, amdx.__version__.split("."))) >= (0, 8, 12)
