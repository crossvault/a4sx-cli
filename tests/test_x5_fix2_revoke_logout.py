import contextlib
import http.client
import io
import json
import os
import sys
import tempfile
import urllib.error
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))
import amdx  # noqa: E402

WANT_KEY_MSG = (
    "We couldn't confirm that the key was revoked. Check it on the website under "
    "Account › Agent keys (https://session-exchange.com/account#account-agent-keys)."
)
WANT_LOGOUT_MSG = (
    "You're signed out on this computer. We couldn't confirm it with the server: "
    "check your sessions on the website under Account › Signed-in devices "
    "(https://session-exchange.com/account#sessions)."
)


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


class _Patcher:
    def __init__(self):
        self._undo = []

    def setattr(self, obj, name, value):
        missing = object()
        old = getattr(obj, name, missing)
        setattr(obj, name, value)
        self._undo.append(lambda: delattr(obj, name) if old is missing else setattr(obj, name, old))

    def delenv(self, key, raising=True):
        old = os.environ.get(key)
        if key in os.environ:
            del os.environ[key]
        elif raising:
            raise KeyError(key)
        self._undo.append(lambda: os.environ.__setitem__(key, old) if old is not None else None)

    def close(self):
        for fn in reversed(self._undo):
            fn()
        self._undo.clear()


def _setup_cfg(mp, tmp_path: Path):
    for p in amdx.ENV_PREFIXES:
        mp.delenv(p + "SESSION", raising=False)
        mp.delenv(p + "BASE", raising=False)
    mp.setattr(amdx, "SESSION_FILE", str(tmp_path / "session"))
    mp.setattr(amdx, "APIKEY_FILE", str(tmp_path / "apikey"))
    mp.setattr(amdx, "OLD_CFG_DIR", str(tmp_path / "old-cfg"))
    mp.setattr(amdx, "LIB_FILE", str(tmp_path / "amdx.json"))
    (tmp_path / "amdx.json").write_text(json.dumps({"base": "example.invalid"}), encoding="utf-8")


def _open_for(mode: str):
    def _open(req, timeout):
        if mode == "html200":
            return _FakeResp(200, b"<html>Sign in to Wi-Fi</html>")
        if mode == "empty200":
            return _FakeResp(200, b"")
        if mode == "drop":
            raise http.client.RemoteDisconnected("Remote end closed connection without response")
        raise AssertionError(f"unknown mode {mode!r}")
    return _open


def test_logout_session_unreadable_deletes_local_and_reports_sessions_page(monkeypatch, tmp_path):
    _setup_cfg(monkeypatch, tmp_path)
    tok = "ge_sess_test_unreadable_session"
    for mode in ("html200", "empty200", "drop"):
        Path(amdx.SESSION_FILE).write_text(tok + "\n", encoding="utf-8")
        monkeypatch.setattr(amdx, "_http_open", _open_for(mode))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = amdx.cmd_logout(SimpleNamespace(all=False))
        assert rc == 0, f"{mode}: rc={rc}"
        assert not Path(amdx.SESSION_FILE).exists(), f"{mode}: local session MUST be deleted"
        assert WANT_LOGOUT_MSG in err.getvalue(), f"{mode}: stderr={err.getvalue()!r}"
        assert tok not in out.getvalue() + err.getvalue()


def test_logout_library_key_unreadable_deletes_local_and_reports_keys_page(monkeypatch, tmp_path):
    _setup_cfg(monkeypatch, tmp_path)
    key = "ge_read_test_unreadable_library_key"
    for mode in ("html200", "empty200", "drop"):
        Path(amdx.SESSION_FILE).write_text(key + "\n", encoding="utf-8")
        monkeypatch.setattr(amdx, "_http_open", _open_for(mode))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = amdx.cmd_logout(SimpleNamespace(all=False))
        assert rc == 0, f"{mode}: rc={rc}"
        assert not Path(amdx.SESSION_FILE).exists(), f"{mode}: local key MUST be deleted"
        assert WANT_KEY_MSG in err.getvalue(), f"{mode}: stderr={err.getvalue()!r}"
        assert key not in out.getvalue() + err.getvalue()


def test_logout_all_unreadable_deletes_and_reports_both(monkeypatch, tmp_path):
    _setup_cfg(monkeypatch, tmp_path)
    old_dir = Path(amdx.OLD_CFG_DIR)
    old_dir.mkdir(parents=True)
    old_sess = old_dir / "session"
    old_key = old_dir / "apikey"
    old_sess.write_text("ge_sess_old_unreadable", encoding="utf-8")
    old_key.write_text("ge_read_old_unreadable", encoding="utf-8")
    monkeypatch.setattr(amdx, "_http_open", _open_for("empty200"))

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = amdx.cmd_logout(SimpleNamespace(all=True))
    assert rc == 0
    assert not old_sess.exists()
    assert not old_key.exists()
    assert WANT_LOGOUT_MSG in out.getvalue(), f"stdout={out.getvalue()!r}"
    assert WANT_KEY_MSG in out.getvalue(), f"stdout={out.getvalue()!r}"


def test_mesh_unpair_unreadable_uses_plain_key_revoke_text_and_deletes(monkeypatch, tmp_path):
    _setup_cfg(monkeypatch, tmp_path)
    key_path = tmp_path / "sandbox.key"
    side_path = tmp_path / "sandbox.json"
    monkeypatch.setattr(amdx, "_mesh_pairing_key_path", lambda tier, mid=None: str(key_path))
    monkeypatch.setattr(amdx, "_mesh_key_meta", lambda p: {"base": "example.invalid"})
    for mode in ("html200", "empty200"):
        key_path.write_text("ge_read_mesh_unpair_test", encoding="utf-8")
        side_path.write_text("{}", encoding="utf-8")
        monkeypatch.setattr(amdx, "_http_open", _open_for(mode))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = amdx.cmd_mesh_unpair(SimpleNamespace(mesh=None, cell=None, pinned=None, list=False))
        assert rc == 0, f"{mode}: rc={rc}"
        assert not key_path.exists(), f"{mode}: key MUST be deleted"
        assert not side_path.exists(), f"{mode}: sidecar MUST be deleted"
        assert WANT_KEY_MSG in err.getvalue(), f"{mode}: stderr={err.getvalue()!r}"
        assert "HTTP 0" not in err.getvalue(), f"{mode}: must not show raw HTTP 0"


def test_logout_http_503_keeps_existing_not_confirmed_text(monkeypatch, tmp_path):
    _setup_cfg(monkeypatch, tmp_path)
    Path(amdx.SESSION_FILE).write_text("ge_sess_503", encoding="utf-8")

    def _raise_503(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 503, "Service Unavailable", {}, io.BytesIO(b"{}"))

    monkeypatch.setattr(amdx, "_http_open", _raise_503)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = amdx.cmd_logout(SimpleNamespace(all=False))
    assert rc == 0
    assert not Path(amdx.SESSION_FILE).exists()
    want = amdx.LOGOUT_TEXT_NOT_CONFIRMED.format(base="example.invalid", domain=amdx.PUBLIC_DOMAIN)
    assert want in err.getvalue(), f"stderr={err.getvalue()!r}"


def _run_standalone():
    tests = [
        test_logout_session_unreadable_deletes_local_and_reports_sessions_page,
        test_logout_library_key_unreadable_deletes_local_and_reports_keys_page,
        test_logout_all_unreadable_deletes_and_reports_both,
        test_mesh_unpair_unreadable_uses_plain_key_revoke_text_and_deletes,
        test_logout_http_503_keeps_existing_not_confirmed_text,
    ]
    failed = []
    for fn in tests:
        mp = _Patcher()
        try:
            with tempfile.TemporaryDirectory() as td:
                fn(mp, Path(td))
            print(f"PASS {fn.__name__}")
        except Exception as exc:
            print(f"FAIL {fn.__name__}: {exc}")
            failed.append((fn.__name__, exc))
        finally:
            mp.close()
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    _run_standalone()
