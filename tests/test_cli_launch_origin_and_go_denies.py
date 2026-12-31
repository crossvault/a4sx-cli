"""M8 Python launcher security twin:

1. Loopback model-API proxy refuses any HTTP request carrying an `Origin` header
   (case-insensitive) with 403 and a minimal error body (no secret echo), while
   still accepting normal requests without `Origin`. `/_a4sx/health` and
   `HEAD /api/hello` reveal nothing beyond "ok" (no version, upstream, or cell name).
2. Launched-cell rendered `a4sx-settings.json` includes Edit/denyWrite denies (and
   NOT Read/denyRead, so sandboxed cells can still run `a4sx cell diagnose`) for the
   Go install (Windows `Programs\\a4sx` whole tree including `native\\`, POSIX
   `~/.local/share/a4sx/app` + bin links, Go plugin dirs) and Bash denies for
   `a4sx.exe` and `a4sx-ipc-proxy[.exe]` (bare and full-path forms).
"""
from __future__ import annotations

import fnmatch
import http.client
import http.server
import json
import os
import pathlib
import threading

import pytest

from tests._builders import load_python_module
from tests._netguard import guarded_env

amdx = load_python_module(
    pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py",
    "amdx_cli_m8_twin",
    cache=False,
)

UPSTREAM_KEY = "upstream-key-m8-twin-test-only"
CELL_MESH = {"tier": "sandbox", "cell": {"name": "twin-cell"}}


class _FakeUpstream:
    def __init__(self):
        self.seen: list[dict] = []
        up = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                up.seen.append({"path": self.path, "body": body})
                out = b'{"id":"msg_1","type":"message","content":[{"type":"text","text":"ok"}]}'
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def rproxy():
    up = _FakeUpstream()
    srv, port, secret = amdx.start_reasoning_proxy(
        up.url,
        UPSTREAM_KEY,
        [("X-Fleet-Operator", "twin-cell")],
        fleet_token=True,
        fleet_hosts={f"127.0.0.1:{up.port}"},
    )
    yield up, port, secret
    srv.shutdown()
    srv.server_close()
    up.close()


def _http_call(port: int, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


# ---- 1. Loopback model-API proxy Origin header refusal + health/hello minimalism ----

@pytest.mark.parametrize("hdr_name", ["Origin", "origin", "ORIGIN", "OrIgIn"])
@pytest.mark.parametrize("method,path,body", [
    ("POST", "/v1/messages", b'{"messages":[]}'),
    ("GET", "/_a4sx/health", None),
    ("HEAD", "/api/hello", None),
    ("OPTIONS", "/v1/messages", None),
])
def test_loopback_proxy_refuses_origin_header_case_insensitive(rproxy, hdr_name, method, path, body):
    up, port, secret = rproxy
    status, _hdrs, raw = _http_call(
        port,
        method,
        path,
        body=body,
        headers={hdr_name: "https://evil.example", "x-api-key": secret, "content-type": "application/json"},
    )
    assert status == 403
    assert not up.seen
    text = raw.decode("utf-8", errors="replace")
    assert secret not in text
    assert UPSTREAM_KEY not in text
    assert "evil.example" not in text
    assert "twin-cell" not in text


def test_loopback_proxy_refuses_empty_origin_header(rproxy):
    up, port, secret = rproxy
    status, _hdrs, raw = _http_call(
        port,
        "POST",
        "/v1/messages",
        body=b"{}",
        headers={"Origin": "", "x-api-key": secret},
    )
    assert status == 403
    assert not up.seen
    assert secret.encode() not in raw


def test_loopback_proxy_accepts_requests_without_origin(rproxy):
    up, port, secret = rproxy
    status, _hdrs, raw = _http_call(
        port,
        "POST",
        "/v1/messages",
        body=b'{"messages":[]}',
        headers={"x-api-key": secret, "content-type": "application/json"},
    )
    assert status == 200
    assert b'"text":"ok"' in raw
    assert len(up.seen) == 1


def test_health_and_hello_reveal_nothing_beyond_ok(rproxy):
    up, port, secret = rproxy
    status, hdrs, raw = _http_call(port, "GET", "/_a4sx/health")
    assert status == 200
    assert json.loads(raw.decode("utf-8")) == {"ok": True}
    blob = raw.decode("utf-8") + "\n" + "\n".join(f"{k}: {v}" for k, v in hdrs.items())
    for forbidden in (amdx.__version__, up.url, f"127.0.0.1:{up.port}", "twin-cell", secret, UPSTREAM_KEY):
        assert forbidden not in blob

    h_status, h_hdrs, h_raw = _http_call(port, "HEAD", "/api/hello")
    assert h_status == 200
    assert h_raw == b""
    h_blob = "\n".join(f"{k}: {v}" for k, v in h_hdrs.items())
    for forbidden in (amdx.__version__, up.url, f"127.0.0.1:{up.port}", "twin-cell", secret, UPSTREAM_KEY):
        assert forbidden not in h_blob


# ---- 2. Launched-cell a4sx-settings.json Go install Edit/Read & Bash denies ----

def _setup_env(monkeypatch, tmp_path: pathlib.Path, *, win: bool, extra: dict[str, str] | None = None):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    cfg = tmp_path / "cfg"
    cfg.mkdir(exist_ok=True)
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    base_env = guarded_env({
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_STATE_HOME": str(state),
        "XDG_CONFIG_HOME": str(cfg),
        **(extra or {}),
    })
    for k in (
        "HOME", "USERPROFILE", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
        "LOCALAPPDATA", "APPDATA", "A4SX_BIN_DIR", "A4SX_IPC_PROXY_BIN",
    ):
        if k in base_env:
            monkeypatch.setenv(k, base_env[k])
        else:
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: win)
    monkeypatch.setattr(amdx.sys, "platform", "win32" if win else "linux")
    if win and os.name != "nt":
        monkeypatch.setattr(amdx, "pf_mkdir_private", lambda p: os.makedirs(p, exist_ok=True))
        monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None: True)
        monkeypatch.setattr(amdx, "_ipc_write_private", lambda p, text: pathlib.Path(p).write_text(text, encoding="utf-8"))
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(cfg / "session"))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(cfg / "apikey"))
    return home, state


def test_posix_launched_cell_settings_denies_go_install_write_only_and_bash(monkeypatch, tmp_path):
    xdg_data = tmp_path / "xdg-data"
    custom_bin = tmp_path / "custom-bin"
    custom_proxy = tmp_path / "opt" / "a4sx-ipc-proxy"
    home, _state = _setup_env(
        monkeypatch,
        tmp_path,
        win=False,
        extra={
            "XDG_DATA_HOME": str(xdg_data),
            "A4SX_BIN_DIR": str(custom_bin),
            "A4SX_IPC_PROXY_BIN": str(custom_proxy),
        },
    )
    overlay = tmp_path / "ov"
    overlay.mkdir()
    settings_path = amdx._ipc_settings(
        str(overlay), "reviewer", "isl-abc123", 5555, "sec", True, cwd=str(tmp_path / "work"), mesh=CELL_MESH
    )
    data = json.loads(pathlib.Path(settings_path).read_text(encoding="utf-8"))
    deny = set(data["permissions"]["deny"])
    deny_write = set(data["sandbox"]["filesystem"]["denyWrite"])
    deny_read = set(data["sandbox"]["filesystem"]["denyRead"])

    expected_dirs = [
        str(xdg_data / "a4sx" / "app"),
        str(home / ".local" / "share" / "a4sx" / "app"),
        amdx._cc_plugin_dir(),
        str(home / ".gemini" / "config" / "plugins" / "a4sx-mesh"),
        str(home / ".gemini" / "antigravity" / "plugins" / "a4sx-mesh"),
    ]
    for d in expected_dirs:
        for form in amdx._path_forms(d):
            assert {f"Edit(/{form})", f"Edit(/{form}/**)"} <= deny, d
            assert form in deny_write, d
            # B1: write-deny only — Go install paths are never in Read / denyRead
            assert f"Read(/{form})" not in deny and f"Read(/{form}/**)" not in deny, d
            assert form not in deny_read, d

    expected_files = [
        str(home / ".local" / "bin" / "a4sx"),
        str(home / ".local" / "bin" / "amdx"),
        str(home / ".local" / "bin" / "a4sx-ipc-proxy"),
        "/usr/local/bin/a4sx",
        "/usr/local/bin/amdx",
        "/usr/local/bin/a4sx-ipc-proxy",
        str(custom_bin / "a4sx"),
        str(custom_bin / "a4sx-ipc-proxy"),
        amdx.MESH_UID_SUDO_CMD,
        str(custom_proxy),
    ]
    for f in expected_files:
        for form in amdx._path_forms(f):
            assert f"Edit(/{form})" in deny, f
            assert form in deny_write, f
            assert f"Read(/{form})" not in deny, f
            assert form not in deny_read, f

    # Bin directories themselves must not be blanket-denied (only the a4sx bin links inside them).
    assert f"Edit(/{home / '.local' / 'bin'}/**)" not in deny
    assert "Edit(//usr/local/bin/**)" not in deny


def test_posix_launcher_and_symlink_target_remain_readable_in_sandbox(monkeypatch, tmp_path):
    """B1 regression: a sandboxed mesh cell can still execute/read `a4sx cell diagnose` through
    `~/.local/bin/a4sx` -> `~/.local/share/a4sx/app/current/a4sx` (neither symlink nor realpath
    is in Read or sandbox denyRead, while both stay in Edit and denyWrite)."""
    home, _state = _setup_env(monkeypatch, tmp_path, win=False)
    app_bin = home / ".local" / "share" / "a4sx" / "app" / "b1" / "a4sx"
    app_bin.parent.mkdir(parents=True)
    app_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    current = home / ".local" / "share" / "a4sx" / "app" / "current"
    current.symlink_to(app_bin.parent)
    link = home / ".local" / "bin" / "a4sx"
    link.parent.mkdir(parents=True)
    link.symlink_to(current / "a4sx")

    overlay = tmp_path / "ov"
    overlay.mkdir()
    settings_path = amdx._ipc_settings(
        str(overlay), "reviewer", "isl-abc123", 5555, "sec", True, cwd=str(tmp_path / "work"), mesh=CELL_MESH
    )
    data = json.loads(pathlib.Path(settings_path).read_text(encoding="utf-8"))
    deny = set(data["permissions"]["deny"])
    deny_write = set(data["sandbox"]["filesystem"]["denyWrite"])
    deny_read = set(data["sandbox"]["filesystem"]["denyRead"])

    for p in (str(link), str(app_bin), str(home / ".local" / "share" / "a4sx" / "app")):
        for form in amdx._path_forms(p):
            assert f"Edit(/{form})" in deny, p
            assert form in deny_write, p
            assert f"Read(/{form})" not in deny and f"Read(/{form}/**)" not in deny, p
            assert not any(
                form == rd or form.startswith(rd.rstrip("/") + "/") for rd in deny_read
            ), (p, form)


def test_windows_launched_cell_settings_denies_go_install_tree_including_native(monkeypatch, tmp_path):
    local_app = tmp_path / "LocalAppData"
    custom_bin = tmp_path / "CustomBin"
    custom_proxy = tmp_path / "bin" / "a4sx-ipc-proxy.exe"
    home, _state = _setup_env(
        monkeypatch,
        tmp_path,
        win=True,
        extra={
            "LOCALAPPDATA": str(local_app),
            "A4SX_BIN_DIR": str(custom_bin),
            "A4SX_IPC_PROXY_BIN": str(custom_proxy),
        },
    )
    overlay = tmp_path / "ov"
    overlay.mkdir()
    settings_path = amdx._ipc_settings(
        str(overlay), "reviewer", "isl-abc123", 5555, "sec", False, cwd=str(tmp_path / "work"), mesh=CELL_MESH
    )
    data = json.loads(pathlib.Path(settings_path).read_text(encoding="utf-8"))
    deny = set(data["permissions"]["deny"])

    programs_a4sx = str(local_app / "Programs" / "a4sx")
    for d in (
        programs_a4sx,
        amdx._cc_plugin_dir(),
        str(home / ".gemini" / "config" / "plugins" / "a4sx-mesh"),
        str(home / ".gemini" / "antigravity" / "plugins" / "a4sx-mesh"),
    ):
        for form in amdx._path_forms(d):
            assert {f"Edit(/{form})", f"Edit(/{form}/**)"} <= deny, d
            assert f"Read(/{form})" not in deny and f"Read(/{form}/**)" not in deny, d

    # S1: A4SX_BIN_DIR on Windows denies our binary names inside it, never blanket-denying the whole folder.
    for name in ("a4sx", "a4sx.exe", "a4sx.cmd", "amdx", "amdx.cmd", "a4sx-ipc-proxy", "a4sx-ipc-proxy.exe"):
        for form in amdx._path_forms(str(custom_bin / name)):
            assert f"Edit(/{form})" in deny, name
            assert f"Read(/{form})" not in deny, name
    for form in amdx._path_forms(str(custom_bin)):
        assert f"Edit(/{form}/**)" not in deny
        assert f"Edit(/{form})" not in deny

    for form in amdx._path_forms(str(custom_proxy)):
        assert f"Edit(/{form})" in deny
        assert f"Read(/{form})" not in deny

    # Rendered Programs\a4sx/** Edit rule matches native\a4sx.exe (and drive-letter forms cover both cases).
    for form in amdx._path_forms(programs_a4sx):
        rule = f"Edit(/{form}/**)"
        assert rule in deny
        pat = rule[len("Edit(/"):-1]
        assert fnmatch.fnmatchcase(f"{form}/native/a4sx.exe", pat)
    assert amdx._win_rule_forms(r"C:\Users\alice\AppData\Local\Programs\a4sx") == [
        "/c/Users/alice/AppData/Local/Programs/a4sx",
        "/C/Users/alice/AppData/Local/Programs/a4sx",
    ]


def test_launched_cell_bash_denies_cover_go_binaries(monkeypatch, tmp_path):
    """Part A: no Bash(...) deny rules are emitted for launched or deployed cells."""
    _setup_env(monkeypatch, tmp_path, win=False)
    overlay = tmp_path / "ov"
    overlay.mkdir()
    mesh_settings = json.loads(
        pathlib.Path(
            amdx._ipc_settings(str(overlay), "reviewer", "isl-abc123", 5555, "sec", False, mesh=CELL_MESH)
        ).read_text(encoding="utf-8")
    )
    plain_settings = json.loads(
        pathlib.Path(
            amdx._ipc_settings(str(overlay), "reviewer", "isl-abc123", 5555, "sec", False)
        ).read_text(encoding="utf-8")
    )
    cstream = amdx.cstream_settings()

    for deny_list in (
        mesh_settings["permissions"]["deny"],
        plain_settings["permissions"]["deny"],
        cstream["permissions"].get("deny", []),
    ):
        assert not any(r.startswith("Bash(") for r in deny_list)
    assert "deny" not in cstream["permissions"]
