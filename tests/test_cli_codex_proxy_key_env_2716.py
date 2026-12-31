"""#2716: a Codex launch's reasoning-proxy secret reaches no environment a command Codex runs can read.

Codex 0.142.4's app server ignores shell_environment_policy for exec_command: every command it runs gets the app
server's own environment, so whatever is there, the agent gets. The secret therefore goes into no environment at all:
a cell's launcher hands its runner a 0600 file (read once, removed), and the runner gives it to the app server over
its private socket (account/login/start, apiKey), where Codex keeps it in memory only (cli_auth_credentials_store =
"ephemeral"). The integration test at the end drives the REAL `codex app-server` (skipped where codex is missing or
older than CODEX_MIN_VERSION) with a stand-in model that makes Codex run a command dumping its environment."""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import tomllib

import pytest
from tests._builders import load_python_module
from tests._servers import Listener

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


amdx = _load("amdx_codex_key_2716", "cli/amdx.py")
ipc = _load("ipc_codex_key_2716", "cli/ipc_proxy.py")

MARKERS = ("A4SX_HARNESS", "A4SX_MESH_SESSION")
SECRETISH = re.compile(r"KEY|TOKEN|SECRET|PASSW|AUTH|CREDENTIAL", re.I)


def _hostile_env(home, **more):
    """What a launcher may be started with: a4sx's own variables, other agents' sign-ins, the old channel's name."""
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": "C.UTF-8",
            "A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1", amdx.CODEX_KEY_ENV: "planted-old-channel",
            "A4SX_MESH_KEY": "planted-mesh", "A4SX_API_KEY": "planted-api", "AMDX_DEFAULT_HEADERS": "planted-hdr",
            "AGENT_MDX_TOKEN": "planted-amt", amdx.ENV_RETIRED_PREFIXES[0] + "KEY": "planted-ret", "OPENAI_API_KEY": "planted-oai",
            "ANTHROPIC_AUTH_TOKEN": "planted-ant", "CODEX_API_KEY": "planted-cx", **more}


def _visible_ok(env: dict, secret: str):
    """The agent-visible environment rule: no secret anywhere, no planted value, no a4sx name but the markers,
    no secret-shaped name."""
    assert not [k for k, v in env.items() if secret in v or secret in k]
    assert not [k for k, v in env.items() if v.startswith("planted-")]
    assert {k for k in env if k.upper().startswith(("A4SX_", "AMDX_", "AGENT_MDX_") + amdx.ENV_RETIRED_PREFIXES)
            and k != "A4SX_TEST_NO_ANCESTOR_CLAUDE"} <= set(MARKERS)   # the test isolation's own (conftest, #3381)
    assert not [k for k in env if SECRETISH.search(k)]


# --- the config ----------------------------------------------------------------------------------------------------

def test_the_config_holds_no_key_and_names_no_variable_for_one():
    t = amdx._codex_config_toml(4242, "gpt-x")
    cfg = tomllib.loads(t)
    prov = cfg["model_providers"]["a4sx"]
    assert "env_key" not in prov and "experimental_bearer_token" not in prov and "auth" not in prov
    assert prov["requires_openai_auth"] is True                       # the login a4sx gives over the socket
    assert cfg["cli_auth_credentials_store"] == "ephemeral"           # in Codex's memory only: never an auth.json
    assert cfg["forced_login_method"] == "api"                        # no ChatGPT sign-in in its place
    assert amdx.CODEX_KEY_ENV not in t


@pytest.mark.parametrize("name", ["A4SX_MESH_KEY", "a4sx_anything", "AMDX_DEFAULT_HEADERS", "AGENT_MDX_TOKEN",
                                  amdx.ENV_RETIRED_PREFIXES[0] + "KEY", amdx.CODEX_KEY_ENV])
def test_the_policy_excludes_a4sx_names_by_pattern(name):
    import fnmatch
    pats = tomllib.loads(amdx._codex_config_toml(1, None))["shell_environment_policy"]["exclude"]
    # Codex matches these as case-insensitive globs (codex-rs/protocol/src/shell_environment.rs, 0.142.4)
    assert any(fnmatch.fnmatchcase(name.upper(), p.upper()) for p in pats)


def test_the_markers_are_put_back_after_the_exclude_and_only_for_a_cell():
    cell = tomllib.loads(amdx._codex_cell_config_toml(1, None, {"python": "/p", "cli": "/c", "cfg": "/f", "run": "/r",
                                                                "name": "cx"}, markers=MARKERS))
    assert cell["shell_environment_policy"]["set"] == {k: "1" for k in MARKERS}
    assert "set" not in tomllib.loads(amdx._codex_config_toml(1, None))["shell_environment_policy"]


# --- the app server's environment ----------------------------------------------------------------------------------

@pytest.mark.parametrize("cell", [False, True])
def test_the_app_servers_environment_is_what_the_agent_sees_and_holds_nothing(tmp_path, cell):
    env = amdx._codex_server_env(_hostile_env(tmp_path), "upstream-k", str(tmp_path / "h"), cell)
    _visible_ok(env, "upstream-k")
    assert amdx.CODEX_KEY_ENV not in env
    assert {k for k in env if k.startswith("A4SX_")} == (set(MARKERS) if cell else set())


# --- the key file: launcher -> runner ------------------------------------------------------------------------------

def test_the_key_file_is_private_and_read_once(tmp_path):
    p = str(tmp_path / "k")
    amdx._codex_key_file_put(p, "sec-1")
    assert os.stat(p).st_mode & 0o777 == 0o600
    assert amdx._codex_key_file_take(p) == "sec-1"
    assert not os.path.lexists(p) and amdx._codex_key_file_take(p) == ""   # once only


def test_a_stale_key_file_is_replaced_never_written_through(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("person's file")
    p = tmp_path / "k"
    os.symlink(victim, p)                      # left there: replaced, the link's target untouched
    amdx._codex_key_file_put(str(p), "sec-2")
    assert victim.read_text() == "person's file" and not p.is_symlink() and p.read_text() == "sec-2"


@pytest.mark.parametrize("bad", ["link", "open", "dir", "long", "empty", "relative"])
def test_a_key_file_not_as_written_gives_nothing_and_is_removed(tmp_path, bad):
    p = tmp_path / "k"
    if bad == "link":
        (tmp_path / "t").write_text("sec")
        os.symlink(tmp_path / "t", p)
    elif bad == "open":
        p.write_text("sec")
        p.chmod(0o640)
    elif bad == "dir":
        p.mkdir()
    elif bad == "long":
        amdx._codex_key_file_put(str(p), "x" * (amdx.CODEX_KEY_FILE_MAX + 1))
    elif bad == "empty":
        amdx._codex_key_file_put(str(p), " \n")
    assert amdx._codex_key_file_take("k" if bad == "relative" else str(p)) == ""
    if bad in ("open", "long", "empty"):
        assert not p.exists()


# --- the login over the socket -------------------------------------------------------------------------------------

def _frame(op, payload):
    n = len(payload)
    hdr = bytearray([0x80 | op])
    if n < 126:
        hdr.append(n)
    else:
        hdr += bytes([126]) + n.to_bytes(2, "big")
    return bytes(hdr) + payload


def _client_frame(conn, buf):
    while True:
        if len(buf) >= 2:
            n, i = buf[1] & 0x7F, 2
            if n == 126 and len(buf) >= 4:
                n, i = int.from_bytes(buf[2:4], "big"), 4
            if (n < 126 or i > 2) and len(buf) >= i + 4 + n:
                mask = buf[i:i + 4]
                data = bytes(b ^ mask[k % 4] for k, b in enumerate(buf[i + 4:i + 4 + n]))
                op = buf[0] & 0x0F
                del buf[:i + 4 + n]
                return op, data
        c = conn.recv(65536)
        if not c:
            return None, b""
        buf += c


class _LoginServer:
    """A stand-in app server: initialize, then account/login/start answered as Codex 0.142.4 does, or refused."""

    def __init__(self, path, refuse=False, answer=None):
        self.path, self.refuse, self.calls = path, refuse, []
        self.answer = {"type": "apiKey"} if answer is None else answer
        self.sock = Listener(socket.AF_UNIX)
        self.sock.bind(path)
        os.chmod(path, 0o600)
        self.sock.listen(4)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            head = b""
            while b"\r\n\r\n" not in head:
                head += conn.recv(4096)
            key = [ln.split(":", 1)[1].strip() for ln in head.decode().split("\r\n")
                   if ln.lower().startswith("sec-websocket-key")][0]
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode())
                                   .digest()).decode()
            conn.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         f"Sec-WebSocket-Accept: {acc}\r\n\r\n".encode())
            buf = bytearray()
            while True:
                op, data = _client_frame(conn, buf)
                if op is None or op == 8:
                    conn.close()
                    break
                m = json.loads(data)
                self.calls.append((m.get("method"), m.get("params")))
                if "id" not in m:
                    continue
                if m["method"] == "initialize":
                    res = {"result": {"userAgent": "fake"}}
                elif m["method"] == "account/login/start" and not self.refuse:
                    res = {"result": self.answer}
                else:
                    res = {"error": {"code": -32600, "message": "no"}}
                conn.sendall(_frame(1, json.dumps({"id": m["id"], **res}).encode()))

    def close(self):
        self.sock.close()


@pytest.fixture
def sockdir():
    d = tempfile.mkdtemp(prefix="cxk", dir="/tmp")   # a short socket path
    yield d
    if os.path.isdir(d):   # a launch removes its own socket's folder
        for n in os.listdir(d):
            os.unlink(os.path.join(d, n))
        os.rmdir(d)


def test_the_login_gives_the_secret_over_the_socket(sockdir):
    srv = _LoginServer(os.path.join(sockdir, "s"))
    try:
        assert amdx._codex_app_login(srv.path, "sec-3", 5) is True
    finally:
        srv.close()
    assert ("account/login/start", {"type": "apiKey", "apiKey": "sec-3"}) in srv.calls


def test_a_refused_login_is_a_failure(sockdir):
    srv = _LoginServer(os.path.join(sockdir, "s"), refuse=True)
    try:
        assert amdx._codex_app_login(srv.path, "sec-4", 5) is False
    finally:
        srv.close()


@pytest.mark.parametrize("answer", [{"type": "chatgpt"}, {}])
def test_a_login_answered_as_anything_but_an_api_key_is_a_failure(sockdir, answer):
    srv = _LoginServer(os.path.join(sockdir, "s"), answer=answer)
    try:
        assert amdx._codex_app_login(srv.path, "sec-12", 5) is False
    finally:
        srv.close()


def test_no_socket_is_a_failure_after_the_wait(sockdir):
    t0 = time.monotonic()
    assert amdx._codex_app_login(os.path.join(sockdir, "s"), "sec-5", 0.5) is False
    assert time.monotonic() - t0 < 5


def test_a_socket_others_may_open_gets_no_secret(sockdir):
    srv = _LoginServer(os.path.join(sockdir, "s"))
    os.chmod(srv.path, 0o666)   # the ipc-proxy client's own rule: never connected to
    try:
        assert amdx._codex_app_login(srv.path, "sec-6", 0.5) is False
    finally:
        srv.close()
    assert not any(c[0] == "account/login/start" for c in srv.calls)


def test_the_launch_stops_when_the_login_fails(tmp_path, monkeypatch, capsys, sockdir):
    """No TUI (and so no turn, no command) on a server without the model access."""
    started = []

    class P:
        pid = 4242

        def __init__(self, argv, **kw):
            started.append(list(argv))
            self.argv = argv
            if "app-server" in argv:
                pathlib.Path(argv[-1][len("unix://"):]).write_text("")

        def poll(self):
            return None

    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "_codex_stop_group", lambda s: None)
    monkeypatch.setattr(amdx, "_pdeath_preexec", lambda: None)
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/x/codex": (0, 142, 4)})
    monkeypatch.setattr(amdx, "_codex_app_login", lambda s, k, w: False)
    rc = amdx._codex_launch("/x/codex", {"PATH": "/bin"}, 0, "sec-7", "", None,
                            cell={"home": str(home), "sock": os.path.join(sockdir, "s")})
    # said by the launcher after the teardown, never here (_codex_say_after): the runner leaves its code
    assert rc == amdx.CODEX_RC_NO_LOGIN and [a[1] for a in started] == ["app-server"]
    assert "didn't take" not in capsys.readouterr().err
    assert amdx._codex_cell_refusal(os.path.join(sockdir, "s")) == amdx.CODEX_RC_NO_LOGIN


# --- the real codex app server -------------------------------------------------------------------------------------

def _codex_ok():
    exe = shutil.which("codex")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    return exe if ipc.codex_version_ok(out) else None


class _Model(http.server.BaseHTTPRequestHandler):
    """A stand-in Responses model: a turn's first request asks for exec_command running `probe`, the next ends it."""
    auth, probe = [], ""

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        _Model.auth.append(self.headers.get("authorization"))
        inp = [i for i in body.get("input") or [] if isinstance(i, dict)]
        n = len(_Model.auth)
        if inp and inp[-1].get("type") == "function_call_output":
            item = {"type": "message", "role": "assistant", "id": f"m{n}", "status": "completed",
                    "content": [{"type": "output_text", "text": "done", "annotations": []}]}
        else:
            names = [t.get("name") for t in body.get("tools") or []]
            name, args = (("exec_command", {"cmd": _Model.probe}) if "exec_command" in names
                          else ("shell", {"command": ["bash", "-c", _Model.probe]}))
            item = {"type": "function_call", "id": f"fc{n}", "call_id": f"call{n}", "name": name,
                    "arguments": json.dumps(args)}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "input_tokens_details": {"cached_tokens": 0},
                 "output_tokens_details": {"reasoning_tokens": 0}}
        for t, d in (("response.created", {"response": {"id": f"r{n}"}}),
                     ("response.output_item.done", {"output_index": 0, "item": item}),
                     ("response.completed", {"response": {"id": f"r{n}", "usage": usage}})):
            self.wfile.write(f"event: {t}\ndata: {json.dumps({'type': t, **d})}\n\n".encode())


@pytest.mark.skipif(_codex_ok() is None, reason="codex >= 0.142.4 not installed")
def test_the_real_app_server_runs_commands_without_the_secret_and_still_reaches_the_model(tmp_path, sockdir):
    """The cell's own pieces (config, server environment, login) against the real app server: the stand-in model
    sees the secret on every request; the command Codex runs sees it nowhere (its environment, its ancestors'
    /proc/<pid>/environ), and no file in CODEX_HOME holds it (auth.json, logs, shell snapshots)."""
    exe = _codex_ok()
    secret = "a4sx-2716-" + secrets.token_hex(16)
    out = tmp_path / "out"
    out.mkdir()
    _Model.auth = []
    _Model.probe = (f"env > {out}/env.$$; p=$$; while [ \"$p\" -gt 1 ]; do cat /proc/$p/environ 2>/dev/null "
                    f"| tr '\\0' '\\n' >> {out}/anc.$$; p=$(awk '{{print $4}}' /proc/$p/stat 2>/dev/null || echo 1); "
                    "done; echo probed")
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Model)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    (home / "config.toml").write_text(amdx._codex_config_toml(httpd.server_port, "standin-1", markers=MARKERS,
                                                              home=str(home)))
    env = amdx._codex_server_env(_hostile_env(tmp_path), "", str(home), True)
    sock = os.path.join(sockdir, "s")
    proc = subprocess.Popen([exe, "app-server", "--listen", f"unix://{sock}"], env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        assert amdx._codex_app_login(sock, secret, 30) is True
        assert amdx._codex_log_dbs(str(home))   # made at the server's start: the scrub has something to clean
        assert amdx._codex_log_scrub(str(home), secret, amdx.CODEX_LOG_SCRUB_WAIT_S) is True
        with ipc.CodexAppClient(ipc.codex_socket_path(sock), name="tui", timeout=120) as tui:
            assert secret not in json.dumps(tui.call("account/read", {}))   # (getAuthStatus does: pinned below)
            tid = tui.call("thread/start", {"cwd": str(tmp_path), "approvalPolicy": "never",
                                            "sandbox": "danger-full-access"})["thread"]["id"]
            tui.call("turn/start", {"threadId": tid, "input": [{"type": "text", "text": "probe"}]})
            t0 = time.monotonic()
            while (not any(n.get("method") == "turn/completed" for n in tui.notes)
                   and time.monotonic() - t0 < 90):
                tui.call("thread/loaded/list", {})
                time.sleep(0.2)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)   # this test's own server's group only
        except ProcessLookupError:
            pass
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(10)
        httpd.shutdown()
        httpd.server_close()
    assert _Model.auth and all(a == f"Bearer {secret}" for a in _Model.auth)   # the app server still authenticates
    envs = sorted(out.glob("env.*"))
    assert envs, "Codex ran no command: the probe proves nothing"
    for f in envs:
        cmd_env = dict(ln.split("=", 1) for ln in f.read_text().splitlines() if "=" in ln)
        _visible_ok(cmd_env, secret)
        assert cmd_env.get("A4SX_HARNESS") == "1"                    # #2553 B1: a4sx still knows it's in a cell
    for f in out.glob("anc.*"):
        assert secret not in f.read_text()                           # nor in the app server's /proc/<pid>/environ
    for dirpath, _dirs, files in os.walk(home):
        for n in files:
            assert secret.encode() not in pathlib.Path(dirpath, n).read_bytes(), n
    assert not (home / "auth.json").exists()


# --- Codex's own log of the login ----------------------------------------------------------------------------------

def _logdb(path, rows):
    import sqlite3
    con = sqlite3.connect(path, isolation_level=None)
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, level TEXT NOT NULL, "
                "target TEXT NOT NULL, feedback_log_body TEXT, thread_id TEXT)")
    for body in rows:
        con.execute("INSERT INTO logs (ts, level, target, feedback_log_body) VALUES (1, 'TRACE', 'log', ?)", [body])
    return con


def test_the_scrub_removes_every_byte_of_the_key_from_codexs_log_database(tmp_path):
    """0.142.4 TRACE-logs the WebSocket frame of account/login/start, key and all, into logs_2.sqlite."""
    frame = 'Received message {"method": "account/login/start", "params": {"type": "apiKey", "apiKey": "sec-8"}}'
    con = _logdb(str(tmp_path / "logs_2.sqlite"), ["Received message initialize", frame,
                                                    "app-server request: account/login/start"])
    try:   # Codex still has it open (a reader is what keeps a plain checkpoint from emptying the WAL)
        assert any(b"sec-8" in p.read_bytes() for p in tmp_path.iterdir())
        assert amdx._codex_log_scrub(str(tmp_path), "sec-8", 2) is True
        assert not any(b"sec-8" in p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
        left = [r[0] for r in con.execute("SELECT feedback_log_body FROM logs")]
        assert left == ["Received message initialize", "app-server request: account/login/start"]   # the rest kept
    finally:
        con.close()


def test_a_row_already_checkpointed_into_the_database_file_leaves_no_byte_behind(tmp_path):
    """Deleted rows stay in a page's free space unless SQLite's secure delete overwrites them."""
    con = _logdb(str(tmp_path / "logs_2.sqlite"), ["filler " * 40, 'Received message {"apiKey": "sec-13"}',
                                                    "app-server request: account/login/start", "filler2 " * 40])
    try:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")   # the frame is in the main file now, not only in the WAL
        assert b"sec-13" in (tmp_path / "logs_2.sqlite").read_bytes()
        assert amdx._codex_log_scrub(str(tmp_path), "sec-13", 2) is True
        assert not any(b"sec-13" in p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    finally:
        con.close()


def test_a_key_left_in_codexs_files_fails_the_launch_closed(tmp_path):
    (tmp_path / "app-server.log").write_text("TRACE Received message apiKey sec-9\n")   # not a database: can't clean
    assert amdx._codex_log_scrub(str(tmp_path), "sec-9", 0.2) is False


def test_without_a_log_database_the_scrub_fails_closed(tmp_path):
    """No logs_*.sqlite where the overlay pins it: a managed config moved it, and the key may sit there."""
    (tmp_path / "config.toml").write_text("x = 1\n")
    assert amdx._codex_log_scrub(str(tmp_path), "sec-10", 0.3) is False


def test_a_key_in_a_subfolder_fails_the_scrub(tmp_path):
    _logdb(str(tmp_path / "logs_2.sqlite"), ["app-server request: account/login/start"]).close()
    (tmp_path / "log").mkdir()
    (tmp_path / "log" / "codex-tui.log").write_text("x sec-14 y")
    assert amdx._codex_log_scrub(str(tmp_path), "sec-14", 0.5) is False


def test_a_key_across_a_read_boundary_is_found(tmp_path):
    (tmp_path / "big").write_bytes(b"x" * ((1 << 20) - 3) + b"sec-15")
    assert amdx._codex_home_holds(str(tmp_path), b"sec-15") is True
    assert amdx._codex_home_holds(str(tmp_path), b"sec-16") is False


def test_the_overlay_pins_codexs_databases_in_its_home():
    t = tomllib.loads(amdx._codex_config_toml(1, None, home="/s/cx/home"))
    assert t["sqlite_home"] == "/s/cx/home"
    c = tomllib.loads(amdx._codex_cell_config_toml(1, None, {"python": "/p", "cli": "/c", "cfg": "/f", "run": "/r",
                                                             "name": "cx"}, home="/s/cell"))
    assert c["sqlite_home"] == "/s/cell"


def test_the_launch_stops_when_codex_keeps_the_key(tmp_path, monkeypatch, capsys, sockdir):
    started = []

    class P:
        pid = 4242

        def __init__(self, argv, **kw):
            started.append(list(argv))
            if "app-server" in argv:
                pathlib.Path(argv[-1][len("unix://"):]).write_text("")

        def poll(self):
            return None

    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "_codex_stop_group", lambda s: None)
    monkeypatch.setattr(amdx, "_pdeath_preexec", lambda: None)
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/x/codex": (0, 142, 4)})
    monkeypatch.setattr(amdx, "_codex_app_login", lambda s, k, w: True)
    monkeypatch.setattr(amdx, "_codex_log_scrub", lambda h, k, w: False)
    rc = amdx._codex_launch("/x/codex", {"PATH": "/bin"}, 0, "sec-11", "", None,
                            cell={"home": str(home), "sock": os.path.join(sockdir, "s")})
    assert rc == amdx.CODEX_RC_LOGIN_KEPT and [a[1] for a in started] == ["app-server"]
    assert "into its own log files" not in capsys.readouterr().err
    assert amdx._codex_cell_refusal(os.path.join(sockdir, "s")) == amdx.CODEX_RC_LOGIN_KEPT
    assert amdx._codex_cell_refusal(os.path.join(sockdir, "s")) is None   # read once


def test_the_tui_keeps_rust_log(tmp_path, monkeypatch, sockdir):
    """N4: only the app server holds the key; the TUI may keep its debug level."""
    seen = {}

    class P:
        pid = 4242

        def __init__(self, argv, env=None, **kw):
            seen[argv[1]] = env
            if "app-server" in argv:
                pathlib.Path(argv[-1][len("unix://"):]).write_text("")

        def poll(self):
            return None

        def wait(self, *a):
            return 0
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    monkeypatch.setattr(subprocess, "Popen", P)
    for k, v in {"_codex_stop_group": lambda s: None, "_pdeath_preexec": lambda: None, "_codex_app_login":
                 lambda s, k, w: True, "_codex_log_scrub": lambda h, k, w: True, "_pf_supervisor_signals": lambda c: None,
                 "_wait_harness": lambda c: 0, "_CODEX_PREFLIGHT_VER": {"/x/codex": (0, 142, 4)}}.items():
        monkeypatch.setattr(amdx, k, v)
    assert amdx._codex_launch("/x/codex", {"PATH": "/bin", "RUST_LOG": "debug"}, 0, "sec-17", "", None,
                              cell={"home": str(home), "sock": os.path.join(sockdir, "s")}) == 0
    assert "RUST_LOG" not in seen["app-server"] and seen["--remote"]["RUST_LOG"] == "debug"


def test_rust_log_never_reaches_the_app_server(tmp_path):
    """A trace level would write the login's frame into app-server.log (the server's stderr) in CODEX_HOME."""
    assert "RUST_LOG" not in amdx._codex_server_env({"PATH": "/bin", "RUST_LOG": "trace"}, "", str(tmp_path), False)


# --- the refusals are said once the launch is over -----------------------------------------------------------------

class _ProbeErr:
    """stderr that, at the moment a line is written, tries the reasoning proxy's port: what the person reads is
    only true if nothing takes the key any more."""

    def __init__(self, port):
        self.port, self.lines = port, []

    def write(self, text):
        if text.strip():
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                open_ = True
            except OSError:
                open_ = False
            self.lines.append((text, open_))
        return len(text)

    def flush(self):
        pass


@pytest.mark.parametrize("code,needle", [(None, None), ("NO_LOGIN", "didn't take this launch's model access"),
                                         ("LOGIN_KEPT", "That key stopped working when this launch ended.")])
def test_the_refusal_is_said_only_after_the_proxy_stopped_taking_the_key(tmp_path, monkeypatch, code, needle):
    srv, port, _secret = amdx.start_reasoning_proxy("https://up.example", "upstream-k", [])
    err = _ProbeErr(port)
    monkeypatch.setattr(amdx.sys, "stderr", err)
    try:
        if code is None:   # the person's own exit: the launch's rc, nothing said, the proxy left to the process end
            assert amdx._codex_say_after(0, srv, None) == 0 and err.lines == []
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        rc = getattr(amdx, "CODEX_RC_" + code)
        assert amdx._codex_say_after(rc, srv, (rc, str(tmp_path / "home"))) == 1
    finally:
        srv.shutdown()
        srv.server_close()
    (text, open_), = err.lines
    assert needle in text and open_ is False


def test_the_runner_leaves_its_refusal_code_and_b1_keeps_it_in_process(tmp_path):
    sdir = tmp_path / "cx"
    sdir.mkdir(mode=0o700)
    amdx._codex_refused(amdx.CODEX_RC_LOGIN_KEPT, "/h", str(sdir / "s"), True)
    assert amdx._codex_cell_refusal(str(sdir / "s")) == amdx.CODEX_RC_LOGIN_KEPT
    amdx._codex_refused(amdx.CODEX_RC_LOGIN_KEPT, "/h", str(sdir / "s"), False)   # b1: in this process, no file
    assert amdx._CODEX_REFUSED[0] == (amdx.CODEX_RC_LOGIN_KEPT, "/h") and not (sdir / "refused").exists()


def test_a_stray_word_or_a_tui_exit_code_says_nothing(tmp_path):
    sdir = tmp_path / "cx"
    sdir.mkdir()
    (sdir / "refused").write_text("1")
    assert amdx._codex_cell_refusal(str(sdir / "s")) is None
    srv, port, _ = amdx.start_reasoning_proxy("https://up.example", "k", [])
    try:   # the TUI itself exited 86: no word was left, so nothing is said and the rc stays
        assert amdx._codex_say_after(amdx.CODEX_RC_NO_LOGIN, srv, None) == amdx.CODEX_RC_NO_LOGIN
        # a word that doesn't match how the launch ended is not believed either
        assert amdx._codex_say_after(0, srv, (amdx.CODEX_RC_LOGIN_KEPT, "/h")) == 0
        socket.create_connection(("127.0.0.1", port), timeout=1).close()   # and the proxy was left alone
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_codex_launch_refuses_the_agent_hosts_attach_fd():
    """The launch (and with it the key) must end with its Codex session: no other sessions kept alive under it."""
    import types
    a = types.SimpleNamespace(agent_host_attach_fd=7, reasoning_proxy=None)
    with pytest.raises(SystemExit) as ei:
        amdx._codex_flag_refusals(a)
    assert str(ei.value.code) == "a4sx: " + amdx.CODEX_TEXT_NOT_YET.format(what="--agent-host-attach-fd")


def test_the_cell_launchers_glue_says_the_runners_refusal_after_the_proxy_closed(tmp_path, monkeypatch):
    """_codex_cell_after (what cmd_launch runs once _ipc_launch returned): the runner's code and word give the line,
    said with the reasoning proxy already refusing connections."""
    sdir = tmp_path / "cx"
    sdir.mkdir(mode=0o700)
    pre = {"codex_sock": str(sdir / "s"), "codex_home": str(tmp_path / "home")}
    amdx._codex_refused(amdx.CODEX_RC_LOGIN_KEPT, pre["codex_home"], pre["codex_sock"], True)
    srv, port, _ = amdx.start_reasoning_proxy("https://up.example", "k", [])
    err = _ProbeErr(port)
    monkeypatch.setattr(amdx.sys, "stderr", err)
    try:
        assert amdx._codex_cell_after(amdx.CODEX_RC_LOGIN_KEPT, srv, pre) == 1
    finally:
        srv.shutdown()
        srv.server_close()
    (text, open_), = err.lines
    assert "That key stopped working when this launch ended." in text and open_ is False


class _Hung(BaseException):
    """Not an OSError (TimeoutError is one, and the code under test catches OSError): it always gets through."""


def _alarm(secs):
    def boom(*_a):
        raise _Hung("blocked: the launcher would hang the person's terminal")
    signal.signal(signal.SIGALRM, boom)
    signal.alarm(secs)


@pytest.mark.parametrize("what", ["fifo", "link", "huge", "dir"])
def test_whatever_the_agent_plants_at_the_refusal_path_neither_hangs_nor_speaks(tmp_path, what):
    """#3004 review N-a: the folder is the agent's to write too. A FIFO, a link, a huge file or a folder there: no hang,
    no line, and (but for a folder) gone afterwards."""
    sdir = tmp_path / "cx"
    sdir.mkdir(mode=0o700)
    path = sdir / "refused"
    if what == "fifo":
        os.mkfifo(path)
    elif what == "link":
        (tmp_path / "t").write_text(str(amdx.CODEX_RC_LOGIN_KEPT))
        os.symlink(tmp_path / "t", path)
    elif what == "huge":
        path.write_text(str(amdx.CODEX_RC_LOGIN_KEPT) + " " * 100000)
    else:
        path.mkdir()
        (path / "inside").write_text("the agent's")
    _alarm(5)
    try:
        assert amdx._codex_cell_refusal(str(sdir / "s")) is None
    finally:
        signal.alarm(0)
    if what != "dir":
        assert not os.path.lexists(path)
    else:   # a real folder is never removed, nor anything in it
        assert path.is_dir() and (path / "inside").read_text() == "the agent's"


def test_the_folder_is_not_even_looked_at_for_an_ordinary_exit(tmp_path):
    sdir = tmp_path / "cx"
    sdir.mkdir(mode=0o700)
    os.mkfifo(sdir / "refused")
    pre = {"codex_sock": str(sdir / "s"), "codex_home": "/h"}
    _alarm(5)
    try:
        assert amdx._codex_cell_after(0, None, pre) == 0 and amdx._codex_cell_after(130, None, pre) == 130
    finally:
        signal.alarm(0)
    assert os.path.lexists(sdir / "refused")   # untouched: only the two refusal codes read it


def test_a_fifo_at_the_key_path_doesnt_hold_the_runner(tmp_path):
    os.mkfifo(tmp_path / "k")
    _alarm(5)
    try:
        assert amdx._codex_key_file_take(str(tmp_path / "k")) == ""
    finally:
        signal.alarm(0)
