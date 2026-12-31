"""Tests for cli/amdx.py, repairs of 1.1.1: part 2."""
from __future__ import annotations

import http.client
import http.server
import io
import json
import os
import pathlib
import socket
import threading
import types

import pytest

from tests._builders import load_python_module

AMDX_PATH = pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
amdx = load_python_module(AMDX_PATH, "amdx_gr_cli_02", cache=False)


# ---- Fault 1: _fuzzy_pick infinite busy-loop hang on EOF -------------------------------------------------------------
def _run_fuzzy_pick_pipe(monkeypatch, initial: bytes):
    import termios
    import tty

    r_fd, w_fd = os.pipe()
    if initial:
        os.write(w_fd, initial)
    os.close(w_fd)  # immediate EOF
    tin = os.fdopen(r_fd, "rb", buffering=0)
    tout = io.StringIO()
    monkeypatch.setattr(termios, "tcgetattr", lambda fd: [])
    monkeypatch.setattr(termios, "tcsetattr", lambda fd, when, attrs: None)
    monkeypatch.setattr(tty, "setraw", lambda fd: None)
    done = threading.Event()
    result = {}

    def run():
        try:
            amdx._fuzzy_pick([{"id": "c1", "title": "alpha"}], _dev=(r_fd, tin, tout))
        except SystemExit as e:
            result["exit"] = e.code
        except BaseException as e:  # noqa: BLE001
            result["err"] = e
        finally:
            done.set()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        finished = done.wait(1.0)
        return finished, result
    finally:
        tin.close()


def test_fuzzy_pick_exits_on_eof_instead_of_hanging(monkeypatch):
    finished, result = _run_fuzzy_pick_pipe(monkeypatch, b"")
    assert finished, "_fuzzy_pick hung on EOF instead of exiting"
    assert "exit" in result and "cancel" in str(result["exit"]).lower(), result


def test_fuzzy_pick_exits_on_eof_after_escape_instead_of_hanging(monkeypatch):
    finished, result = _run_fuzzy_pick_pipe(monkeypatch, b"\x1b")
    assert finished, "_fuzzy_pick hung on EOF after ESC"
    assert "exit" in result and "cancel" in str(result["exit"]).lower(), result


# ---- Fault 2: cmd_logout --all hangs on FIFO, crashes on invalid UTF-8 or directory ----------------------------------
def _wire_logout(monkeypatch, tmp_path):
    cfg_dir = tmp_path / "cfg"
    old_dir = tmp_path / "old"
    cfg_dir.mkdir()
    old_dir.mkdir()
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg_dir))
    monkeypatch.setattr(amdx, "OLD_CFG_DIR", str(old_dir))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(cfg_dir / "session"))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(cfg_dir / "apikey"))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "lib.example.test"})
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"ok": True}))
    monkeypatch.setattr(amdx, "_later_forget", lambda: None)
    return cfg_dir, old_dir


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
def test_logout_all_does_not_hang_on_fifo(monkeypatch, tmp_path):
    cfg_dir, old_dir = _wire_logout(monkeypatch, tmp_path)
    apikey = cfg_dir / "apikey"
    scope = cfg_dir / "apikey.for"
    old_sess = old_dir / "session"
    os.mkfifo(apikey, 0o600)
    os.mkfifo(scope, 0o600)
    os.mkfifo(old_sess, 0o600)

    done = threading.Event()
    res = {}

    def run():
        try:
            res["rc"] = amdx.cmd_logout(types.SimpleNamespace(all=True))
        except BaseException as e:  # noqa: BLE001
            res["err"] = e
        finally:
            done.set()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    assert done.wait(1.0), "cmd_logout --all waited forever on a FIFO"
    assert res.get("rc") == 0, res
    assert not apikey.exists() and not scope.exists() and not old_sess.exists()


def test_logout_all_handles_invalid_utf8_and_broken_symlink(monkeypatch, tmp_path):
    cfg_dir, old_dir = _wire_logout(monkeypatch, tmp_path)
    apikey = cfg_dir / "apikey"
    scope = cfg_dir / "apikey.for"
    old_sess = old_dir / "session"
    apikey.write_bytes(b"\xff\xfe\xfd")
    scope.write_bytes(b"\xff\xfe")
    os.symlink(str(tmp_path / "does-not-exist"), str(old_sess))

    assert amdx.cmd_logout(types.SimpleNamespace(all=True)) == 0
    assert not os.path.lexists(apikey)
    assert not os.path.lexists(scope)
    assert not os.path.lexists(old_sess)


def test_logout_all_reports_directory_instead_of_crashing(monkeypatch, tmp_path, capsys):
    cfg_dir, old_dir = _wire_logout(monkeypatch, tmp_path)
    apikey = cfg_dir / "apikey"
    old_sess = old_dir / "session"
    apikey.mkdir()
    old_sess.write_text("ge_sess_abc", encoding="utf-8")

    rc = amdx.cmd_logout(types.SimpleNamespace(all=True))
    err = capsys.readouterr().err
    assert rc == 1
    assert apikey.is_dir()
    assert not old_sess.exists()
    assert "folder" in err.lower() and "apikey" in err, err
    assert "nothing was done" not in err.lower(), err
    assert "sign-in file" not in err.lower(), err


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="requires non-root POSIX permissions")
def test_logout_all_unreadable_key_file_removes_and_continues(monkeypatch, tmp_path, capsys):
    cfg_dir, old_dir = _wire_logout(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(amdx, "_http", lambda m, b, path, **k: (calls.append((m, path, k.get("token"))), (200, {"ok": True}))[1])
    apikey = cfg_dir / "apikey"
    old_sess = old_dir / "session"
    apikey.write_text("ge_lib_secret", encoding="utf-8")
    old_sess.write_text("ge_sess_old", encoding="utf-8")
    os.chmod(apikey, 0o000)
    try:
        rc = amdx.cmd_logout(types.SimpleNamespace(all=True))
    finally:
        if apikey.exists():
            os.chmod(apikey, 0o600)
    captured = capsys.readouterr()
    assert rc == 1
    assert not os.path.lexists(apikey)
    assert not os.path.lexists(old_sess)
    assert "apikey" in captured.err and "couldn't read" in captured.err.lower(), captured.err
    assert ("POST", "/auth/logout", "ge_sess_old") in calls


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="requires non-root POSIX permissions")
def test_logout_all_unreadable_apikey_for_removes_and_continues(monkeypatch, tmp_path, capsys):
    cfg_dir, old_dir = _wire_logout(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(amdx, "_http", lambda m, b, path, **k: (calls.append((m, path, k.get("token"))), (200, {"ok": True}))[1])
    apikey = cfg_dir / "apikey"
    scope = cfg_dir / "apikey.for"
    old_sess = old_dir / "session"
    apikey.write_text("sk-provider-key", encoding="utf-8")
    scope.write_text("router", encoding="utf-8")
    old_sess.write_text("ge_sess_old2", encoding="utf-8")
    os.chmod(scope, 0o000)
    try:
        rc = amdx.cmd_logout(types.SimpleNamespace(all=True))
    finally:
        if scope.exists():
            os.chmod(scope, 0o600)
    captured = capsys.readouterr()
    assert rc == 1
    assert not os.path.lexists(apikey)
    assert not os.path.lexists(scope)
    assert not os.path.lexists(old_sess)
    assert "apikey.for" in captured.err and "couldn't read" in captured.err.lower(), captured.err
    assert ("POST", "/auth/logout", "ge_sess_old2") in calls


# ---- Fault 3: _resolve crashes on null title/id and falsely matches across title+id boundary -------------------------
def test_resolve_handles_null_title_and_id():
    rows = [
        {"id": None, "title": None, "tags": []},
        {"id": "col-2", "title": "my-session", "tags": []},
    ]
    assert amdx._resolve(rows, "my-session") == rows[1]
    assert amdx._resolve(rows, "nonexistent") is None


def test_resolve_does_not_match_across_title_and_id_boundary():
    rows = [{"id": "bar", "title": "foo", "tags": []}]
    assert amdx._resolve(rows, "ooba") is None


# ---- Fault 4: _token_stats and _token_stats_file crash on null token fields or non-dict usage ------------------------
def test_token_stats_and_file_handle_null_fields_and_non_dict_records(tmp_path):
    lines = [
        json.dumps({"message": {"usage": {"input_tokens": None, "cache_read_input_tokens": 100,
                                          "cache_creation_input_tokens": None, "output_tokens": None}}}),
        json.dumps({"message": {"usage": "not-a-dict"}}),
        json.dumps({"message": "not-a-dict", "usage": {"input_tokens": 50, "output_tokens": 7}}),
        json.dumps(["a", "list", "record"]),
    ]
    text = "\n".join(lines) + "\n"
    f = tmp_path / "sess.jsonl"
    f.write_text(text, encoding="utf-8")

    mem = amdx._token_stats(text)
    stream = amdx._token_stats_file(str(f), str(f))
    assert mem == stream
    assert mem["turns"] == 2
    assert mem["current"] == 50
    assert mem["peak"] == 100
    assert mem["output"] == 7


# ---- Fault 5: start_reasoning_proxy _send sends malformed IPv6 Host header and omits non-default port ----------------
def _ipv6_available() -> bool:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_available(), reason="IPv6 loopback unavailable")
def test_rproxy_ipv6_upstream_sends_bracketed_host_header():
    seen = {}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            seen["host"] = self.headers.get("host")
            n = int(self.headers.get("content-length") or "0")
            self.rfile.read(n)
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class S6(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6
        daemon_threads = True

    up = S6(("::1", 0), H)
    uport = up.server_address[1]
    threading.Thread(target=up.serve_forever, daemon=True).start()
    srv, port, secret = amdx.start_reasoning_proxy(f"http://[::1]:{uport}", "up-key", [])
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/messages", body=b"{}", headers={"x-api-key": secret, "content-type": "application/json"})
        r = c.getresponse()
        r.read()
        c.close()
        assert r.status == 200
        assert seen.get("host") == f"[::1]:{uport}", seen
    finally:
        srv.shutdown()
        srv.server_close()
        up.shutdown()
        up.server_close()


def test_rproxy_http_port_443_keeps_explicit_port_in_host_header(monkeypatch):
    real_conn = http.client.HTTPConnection
    captured = {}

    class FakeConn:
        def __init__(self, host, port, timeout=None, context=None):
            captured["init"] = (host, port)
            self.sock = types.SimpleNamespace(settimeout=lambda *_: None)

        def connect(self):
            pass

        def putrequest(self, method, target, **kw):
            pass

        def putheader(self, k, v):
            if k.lower() == "host":
                captured["host"] = v

        def endheaders(self, body):
            pass

        def getresponse(self):
            return types.SimpleNamespace(
                status=200, reason="OK", getheaders=lambda: [("content-type", "application/json")],
                read1=lambda n: b"", read=lambda n=-1: b"")

        def close(self):
            pass

    def dispatch(host, port, *args, **kw):
        if port == 443:
            return FakeConn(host, port, *args, **kw)
        return real_conn(host, port, *args, **kw)

    monkeypatch.setattr(http.client, "HTTPConnection", dispatch)
    srv, port, secret = amdx.start_reasoning_proxy("http://127.0.0.1:443", "up-key", [])
    try:
        c = real_conn("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/messages", body=b"{}", headers={"x-api-key": secret, "content-type": "application/json"})
        r = c.getresponse()
        r.read()
        c.close()
        assert captured.get("host") == "127.0.0.1:443", captured
    finally:
        srv.shutdown()
        srv.server_close()