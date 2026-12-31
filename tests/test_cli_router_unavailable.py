"""amdx 0.8.1: a server that has not made the router public (503 router_not_yet_available) yields a clear
message and a clean exit from both router-token and `launch --agent-mdx-router`, never a raw HTTP dump."""
import pathlib

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_ru", cache=False)

_UNAVAILABLE = (503, {"error": {"code": "router_not_yet_available", "message": "not yet"}})


def test_mint_router_token_explains_unavailable(monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: _UNAVAILABLE)
    with pytest.raises(SystemExit) as e:
        amdx._mint_router_token("localhost:1", "tok", "t1")
    assert "not available yet" in str(e.value) and "HTTP 503" not in str(e.value)


def test_other_errors_still_die_with_status(monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (403, {"error": {"code": "forbidden"}}))
    with pytest.raises(SystemExit) as e:
        amdx._mint_router_token("localhost:1", "tok", "t1")
    assert "HTTP 403" in str(e.value)


def test_success_returns_token_and_base(monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (201, {"token": "x", "base_url": "https://r"}))
    assert amdx._mint_router_token("localhost:1", "tok", "t1") == ("x", "https://r")


def test_onboard_router_choice_stores_no_hardcoded_host(monkeypatch):
    """Option 4 must not bake a router hostname into the profile: the router base URL comes from the
    minted token at launch, and a stored base_url would override it."""
    answers = iter(["", "4", "claude-opus-5"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    captured = {}
    monkeypatch.setattr(amdx, "cmd_profile", lambda ns: ns.set is not None and captured.update(sets=ns.set))
    amdx._launch_onboard("localhost:1", "tok")
    assert "use_router=1" in captured["sets"]
    assert not any(s.startswith("base_url=") for s in captured["sets"])


def _acquire_args(cid="kit-m-x"):
    import types
    return types.SimpleNamespace(cid=cid, tenant="", version="")


def test_acquire_memory_only_kit_explains_and_points_to_import(monkeypatch):
    env = {"error": {"code": "memory_only", "message": "m",
                     "details": {"use": "/memory/collections/kit-m-x/bundle",
                                 "import": "/memory/collections/kit-m-x/import"}}}
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (409, env))
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_acquire(_acquire_args())
    msg = str(e.value)
    assert "reading material" in msg and "/memory/collections/kit-m-x/import" in msg


def test_acquire_paid_kit_says_buy_first(monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (402, {"error": {"code": "payment_required"}}))
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_acquire(_acquire_args("kit-paid"))
    assert "paid kit" in str(e.value)


# ---- 0.8.4: profile-driven router + a configured base_url falls back instead of aborting ----------------
import types  # noqa: E402

_SESSION = "ge_sess_SESSIONBEARERxyz"


def _launch_env(monkeypatch, tmp_path, prof, http, router_tenant=None, upstream=None):
    keyfile = tmp_path / "apikey"
    keyfile.write_text("saved-provider-key")
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(keyfile))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: _SESSION)
    monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda *a, **k: dict(prof))
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.delenv("AGENT_MDX_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("EMIT_TOKEN_FILE", raising=False)
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    got = {}

    def fake_exec(prog, argv, env):
        got.update(env=env, argv=argv)
        raise SystemExit(0)
    monkeypatch.setattr(amdx.os, "execvpe", fake_exec)
    a = types.SimpleNamespace(set_api_key=None, profile=None, harness=None, model=None, upstream=upstream,
                              router_tenant=router_tenant, session=None, from_compact=False, rest=[],
                              extra=[], passthrough=[])
    with pytest.raises(SystemExit):
        amdx.cmd_launch(a)
    return got


_PROF = {"harness": "claude-code", "model": "m", "base_url": "http://lan-router:8078",
         "headers": {"X-Fleet-Operator": "dev"}, "flags": [], "use_router": True}


def test_profile_router_unavailable_falls_back_to_base_url_with_saved_key(monkeypatch, tmp_path, capsys):
    def http(method, base, path, **k):
        if path.startswith("/library/router-token/"):
            return _UNAVAILABLE
        if path == "/library/publish-targets":
            return 200, {"targets": [{"tenant_id": "t1"}]}
        return 200, {}
    got = _launch_env(monkeypatch, tmp_path, _PROF, http)
    env = got["env"]
    assert env["ANTHROPIC_BASE_URL"] == "http://lan-router:8078"
    assert env["ANTHROPIC_API_KEY"] == "saved-provider-key"
    # the session bearer must never become the upstream key
    assert _SESSION not in env["ANTHROPIC_API_KEY"] and _SESSION not in env.get("ANTHROPIC_AUTH_TOKEN", "")
    assert "router is not available" in capsys.readouterr().err


def test_profile_router_no_paid_tenant_also_falls_back(monkeypatch, tmp_path):
    def http(method, base, path, **k):
        if path == "/library/publish-targets":
            return 200, {"targets": []}
        return 200, {}
    env = _launch_env(monkeypatch, tmp_path, _PROF, http)["env"]
    assert env["ANTHROPIC_BASE_URL"] == "http://lan-router:8078" and env["ANTHROPIC_API_KEY"] == "saved-provider-key"


def test_explicit_router_flag_still_fails_clearly(monkeypatch, tmp_path):
    """--agent-mdx-router is an explicit request: no silent fallback."""
    def http(method, base, path, **k):
        if path.startswith("/library/router-token/"):
            return _UNAVAILABLE
        return 200, {"targets": [{"tenant_id": "t1"}]}
    with pytest.raises(SystemExit) as e:
        keyfile = tmp_path / "apikey"; keyfile.write_text("k")
        monkeypatch.setattr(amdx, "APIKEY_FILE", str(keyfile))
        monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
        monkeypatch.setattr(amdx, "_have_token", lambda: True)
        monkeypatch.setattr(amdx, "_load_session", lambda: _SESSION)
        monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
        monkeypatch.setattr(amdx, "_effective_profile", lambda *a, **k: dict(_PROF))
        monkeypatch.setattr(amdx, "_http", http)
        monkeypatch.setattr(amdx.os, "execvpe", lambda *a: pytest.fail("must not launch"))
        amdx.cmd_launch(types.SimpleNamespace(set_api_key=None, profile=None, harness=None, model=None,
                                              upstream=None, router_tenant="__AUTO__", session=None,
                                              from_compact=False, rest=[], extra=[], passthrough=[]))
    assert "not available yet" in str(e.value)


def test_profile_router_without_base_url_keeps_clear_error(monkeypatch, tmp_path):
    prof = dict(_PROF); prof.pop("base_url")
    def http(method, base, path, **k):
        if path.startswith("/library/router-token/"):
            return _UNAVAILABLE
        return 200, {"targets": [{"tenant_id": "t1"}]}
    keyfile = tmp_path / "apikey"; keyfile.write_text("k")
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(keyfile))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: _SESSION)
    monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda *a, **k: dict(prof))
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.setattr(amdx.os, "execvpe", lambda *a: pytest.fail("must not launch"))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(types.SimpleNamespace(set_api_key=None, profile=None, harness=None, model=None,
                                              upstream=None, router_tenant=None, session=None,
                                              from_compact=False, rest=[], extra=[], passthrough=[]))
    assert "not available yet" in str(e.value)
