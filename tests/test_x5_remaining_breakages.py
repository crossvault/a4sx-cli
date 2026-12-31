import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))
import amdx  # noqa: E402


class _FakeResp:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body
        self.headers = {}

    def read(self, n=None):
        return self._body if n is None else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_http_max_bytes_returns_response_too_large(monkeypatch):
    monkeypatch.setattr(amdx, "_http_open", lambda req, timeout: _FakeResp(200, b'{"data":"' + b"x" * 64 + b'"}'))
    st, body = amdx._http("GET", "example.invalid", "/meshes", timeout=5, max_bytes=32)
    assert st == 0
    assert body == {"error": {"code": "response_too_large", "message": amdx.HTTP_TEXT_TOO_LARGE}}


def test_mesh_call_passes_max_bytes_and_rejects_array_200(monkeypatch):
    seen = {}

    def _fake_http(method, host, path, **kw):
        seen["max_bytes"] = kw.get("max_bytes")
        return 200, []

    monkeypatch.setattr(amdx, "_http", _fake_http)
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "example.invalid")
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "a4sx_sk_test")
    st, r, rc = amdx._mesh_call(SimpleNamespace(wait=False), "GET", "/meshes", "list meshes")
    assert seen["max_bytes"] == amdx.HTTP_MAX_BODY_BYTES
    assert st == 0
    assert rc == 1
    assert r == {"error": {"code": "server_error", "message": amdx.HTTP_TEXT_NOT_SERVER}}


def test_mesh_wait_intent_stops_immediately_on_401(monkeypatch, capsys):
    hits = {"n": 0}

    def _fake_http(method, host, path, **kw):
        hits["n"] += 1
        return 401, {"error": {"code": "session_expired", "message": "session expired"}}

    monkeypatch.setattr(amdx, "_http", _fake_http)
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "a4sx_sk_test")
    rc = amdx._mesh_wait_intent("example.invalid", "intent_test123", timeout_s=30)
    assert rc == 1
    assert hits["n"] == 1
    err = capsys.readouterr().err
    assert "session expired" in err
    assert "login" in err
