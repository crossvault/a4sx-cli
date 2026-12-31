"""`a4sx logout` (CLI 0.10.78): revoke the stored credential on the server, best-effort, then delete it
locally. A library key revokes itself (POST /library/keys/self/revoke); a session ends (POST /auth/logout)."""
from __future__ import annotations

import json
import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_logout", cache=False)

KEY = "ge_read_" + "k" * 52
SESSION = "ge_sess_" + "s" * 40


@pytest.fixture
def cfg(monkeypatch, tmp_path):
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
        monkeypatch.delenv(p + "BASE", raising=False)
    monkeypatch.setattr(amdx, "SESSION_FILE", str(tmp_path / "session"))
    monkeypatch.setattr(amdx, "LIB_FILE", str(tmp_path / "amdx.json"))
    (tmp_path / "amdx.json").write_text(json.dumps({"base": "lib.example.test"}))
    calls = []

    def answer(status, body=None):
        def fake_http(method, host, path, token=None, body_=None, **kw):
            calls.append((method, host, path, token))
            return status, body or {}
        monkeypatch.setattr(amdx, "_http", fake_http)
    return types.SimpleNamespace(dir=tmp_path, calls=calls, answer=answer)


def _logout():
    return amdx.cmd_logout(types.SimpleNamespace())


@pytest.mark.parametrize("tok,path", [(KEY, "/library/keys/self/revoke"), (SESSION, "/auth/logout")])
def test_revokes_on_the_server_then_deletes_locally(cfg, capsys, tok, path):
    (cfg.dir / "session").write_text(tok + "\n")
    cfg.answer(200, {"id": "lib_x", "status": "revoked"})
    assert _logout() == 0
    assert cfg.calls == [("POST", "lib.example.test", path, tok)]
    assert not (cfg.dir / "session").exists()
    out = capsys.readouterr()
    want = "revoked on lib.example.test." if tok == KEY else "signed out on lib.example.test."
    assert want in out.out and tok not in out.out + out.err


@pytest.mark.parametrize("status,body", [(0, {"error": {"code": "network_error", "message": "x"}}),
                                         (401, {"error": {"code": "auth_invalid", "message": "x"}}),
                                         (503, {})])
def test_server_failure_still_deletes_locally(cfg, capsys, status, body):
    (cfg.dir / "session").write_text(KEY)
    cfg.answer(status, body)
    assert _logout() == 0
    assert not (cfg.dir / "session").exists()
    out = capsys.readouterr()
    text = out.out + out.err
    assert "HTTP" not in text and KEY not in text   # #2309 (u): plain words, never a raw HTTP code
    if status == 401:
        assert amdx.LOGOUT_TEXT_ALREADY_INVALID.format(base="lib.example.test") in out.out
    elif status == 0:
        assert amdx.KEY_REVOKE_TEXT_NOT_CONFIRMED.format(domain=amdx.PUBLIC_DOMAIN) in out.err
        assert "Account › Agent keys" in out.err
    else:
        assert amdx.LOGOUT_TEXT_NOT_CONFIRMED.format(base="lib.example.test", domain=amdx.PUBLIC_DOMAIN) in out.err
        assert "Removed it here anyway" in out.err and "Access & data" in out.err


def test_nothing_stored_calls_nothing(cfg, capsys):
    cfg.answer(200)
    assert _logout() == 0
    assert cfg.calls == []
    assert "not signed in here" in capsys.readouterr().out


def test_an_env_session_is_named_and_left_alone(cfg, capsys, monkeypatch):
    monkeypatch.setenv(amdx.ENV_PREFIX + "SESSION", SESSION)
    (cfg.dir / "session").write_text(KEY)
    cfg.answer(200)
    assert _logout() == 0
    assert [c[3] for c in cfg.calls] == [KEY]           # only the stored credential is revoked
    err = capsys.readouterr().err
    assert f"{amdx.ENV_PREFIX}SESSION is set" in err and SESSION not in err


def test_logout_is_a_command_in_the_help_groups():
    assert any("logout" in cmds for _g, cmds in amdx.COMMAND_GROUPS)
