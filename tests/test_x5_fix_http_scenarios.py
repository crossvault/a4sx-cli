import http.client
import io
import socket
import sys
import urllib.error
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


def test_http_rejects_captive_portal_html_and_empty_200(monkeypatch):
    for status, payload in (
        (200, b"<html>Sign in to Wi-Fi</html>"),
        (200, b""),
        (200, b"   \n\t "),
        (201, b""),
    ):
        monkeypatch.setattr(amdx, "_http_open", lambda req, timeout, s=status, p=payload: _FakeResp(s, p))
        st, body = amdx._http("GET", "example.invalid", "/meshes", timeout=5)
        assert st == 0
        assert body == {"error": {"code": "server_error", "message": amdx.HTTP_TEXT_NOT_SERVER}}

        ref = amdx._json_server_refusal("reading", "example.invalid", st, body)
        assert ref.code == "server_error"
        assert ref.message == amdx.HTTP_TEXT_NOT_SERVER

    monkeypatch.setattr(amdx, "_http_open", lambda req, timeout: _FakeResp(204, b""))
    assert amdx._http("DELETE", "example.invalid", "/meshes/msh_1/invites/inv_1", timeout=5) == (204, {})

    monkeypatch.setattr(amdx, "_http_open", lambda req, timeout: _FakeResp(200, b'{"ok": true}'))
    assert amdx._http("GET", "example.invalid", "/meshes", timeout=5) == (200, {"ok": True})


def test_http_dropped_mutating_warns_uncertain_outcome(monkeypatch):
    def _raise_remote_closed(req, timeout):
        raise http.client.RemoteDisconnected("Remote end closed connection without response")

    monkeypatch.setattr(amdx, "_http_open", _raise_remote_closed)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        st, body = amdx._http(method, "example.invalid", "/meshes", body={"name": "x"}, timeout=5)
        assert st == 0
        assert body["error"]["code"] == "network_error"
        assert amdx.HTTP_TEXT_DROPPED_MUTATING in body["error"]["message"]

    st, body = amdx._http("GET", "example.invalid", "/meshes", timeout=5)
    assert st == 0
    assert amdx.HTTP_TEXT_DROPPED_MUTATING not in body["error"]["message"]

    def _raise_refused(req, timeout):
        raise urllib.error.URLError(ConnectionRefusedError("refused"))

    monkeypatch.setattr(amdx, "_http_open", _raise_refused)
    st, body = amdx._http("POST", "example.invalid", "/meshes", body={"name": "x"}, timeout=5)
    assert st == 0
    assert amdx.HTTP_TEXT_DROPPED_MUTATING not in body["error"]["message"]

    def _raise_dns(req, timeout):
        raise urllib.error.URLError(socket.gaierror("name not known"))

    monkeypatch.setattr(amdx, "_http_open", _raise_dns)
    st, body = amdx._http("POST", "example.invalid", "/meshes", body={"name": "x"}, timeout=5)
    assert st == 0
    assert amdx.HTTP_TEXT_DROPPED_MUTATING not in body["error"]["message"]


def test_mesh_call_timeout_20_non_wait_and_60_wait(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "example.invalid")
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "a4sx_sk_test")

    def _fake_http(method, host, path, token=None, body=None, timeout=120, max_bytes=None):
        seen.append(timeout)
        return 200, {"meshes": []}

    monkeypatch.setattr(amdx, "_http", _fake_http)
    assert amdx._mesh_call(SimpleNamespace(wait=False), "GET", "/meshes", "list") == (200, {"meshes": []}, None)
    assert amdx._mesh_call(SimpleNamespace(wait=True), "POST", "/meshes", "create", body={}) == (200, {"meshes": []}, None)
    assert seen == [20, 60]
