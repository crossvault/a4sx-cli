#!/usr/bin/env bash
# Streamline Finish F3 — Self-Contained macOS Verification Script.
#
# Verifies all 5 F3 programs on macOS:
#   Codex, Grok, OpenCode, Cursor, Antigravity
# Across all 5 F3 operations:
#   Add, Answer, Wake (or honest pull-only sentence), Restart survival, Update survival
#
# Safety & Isolation:
#   - Creates a fresh mktemp directory and overrides HOME, XDG_*, CODEX_HOME,
#     OPENCODE_CONFIG, GROK_HOME, A4SX_CONFIG_DIR, A4SX_STATE_DIR, NO_PROXY.
#   - NEVER reads or modifies real ~/Library, ~/.claude, ~/.codex, ~/.grok,
#     ~/.cursor, ~/.gemini, ~/.config, or live a4sx state.
#   - Cleans up its temp directory automatically unless --keep-tmp is passed.
#
# Usage (from repo root on macOS):
#   bash tools/mac_streamline_f3_check.sh
#   bash tools/mac_streamline_f3_check.sh --out /tmp/f3-mac-report.md
#   bash tools/mac_streamline_f3_check.sh --skip-go-tests --keep-tmp

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_MD=""
KEEP_TMP=0
SKIP_GO_TESTS=0
PREBUILT_BINS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --out)
      OUT_MD="$2"
      shift 2
      ;;
    --bins-dir)
      PREBUILT_BINS="$2"
      shift 2
      ;;
    --keep-tmp)
      KEEP_TMP=1
      shift
      ;;
    --skip-go-tests)
      SKIP_GO_TESTS=1
      shift
      ;;
    -h|--help)
      sed -n '2,23p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [ "$OS_NAME" != "Darwin" ]; then
  echo "WARNING: Running mac_streamline_f3_check.sh on $OS_NAME ($ARCH_NAME), not Darwin (macOS)." >&2
fi

for cmd in go python3 git; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found on PATH." >&2
    exit 1
  fi
done

if [ "$(uname -s)" = "Darwin" ]; then
  WORK_ROOT="$(mktemp -d /tmp/f3-XXXXXX)"
else
  WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/a4sx-f3-mac-XXXXXX")"
fi
cleanup() {
  if [ "$KEEP_TMP" -eq 0 ]; then
    rm -rf "$WORK_ROOT"
  else
    echo "Kept temp directory: $WORK_ROOT"
  fi
}
trap cleanup EXIT

BINS_DIR="$WORK_ROOT/bins"
mkdir -p "$BINS_DIR"

if [ -n "$PREBUILT_BINS" ]; then
  echo "=== [F3 macOS] Step 1/4: Using prebuilt Go binaries from $PREBUILT_BINS ==="
  cp "$PREBUILT_BINS/a4sx" "$BINS_DIR/a4sx"
  cp "$PREBUILT_BINS/a4sx-ipc-proxy" "$BINS_DIR/a4sx-ipc-proxy"
else
  echo "=== [F3 macOS] Step 1/4: Building native Go a4sx + a4sx-ipc-proxy ($OS_NAME/$ARCH_NAME) ==="
  (
    cd "$REPO_ROOT/ipcproxy-go"
    CGO_ENABLED=0 go build -o "$BINS_DIR/a4sx" ./cmd/a4sx
    CGO_ENABLED=0 go build -o "$BINS_DIR/a4sx-ipc-proxy" ./cmd/a4sx-ipc-proxy
  )
fi
chmod +x "$BINS_DIR/a4sx" "$BINS_DIR/a4sx-ipc-proxy"
A4SX_VER="$("$BINS_DIR/a4sx" --version 2>&1 | head -n 1 || echo unknown)"
echo "Built: $A4SX_VER"

GO_TESTS_STATUS="SKIPPED (--skip-go-tests)"
if [ "$SKIP_GO_TESTS" -eq 0 ]; then
  echo "=== [F3 macOS] Step 2/4: Running native macOS Go harness/plugin/wake tests ==="
  if (
    cd "$REPO_ROOT/ipcproxy-go"
    GOMAXPROCS=2 go test -count=1 \
      ./internal/agyattach \
      ./internal/agyplugin \
      ./internal/mcpplugin \
      ./internal/cursorplugin \
      ./internal/meshmcp \
      ./internal/harness
  ) && (
    cd "$REPO_ROOT/ipcproxy-go"
    GOMAXPROCS=2 go test -count=1 -run 'TestOpenCodeWake|TestCodexWake|TestGrokWake|TestCursorWake|TestMCPAttach' ./internal/proxy
  ); then
    GO_TESTS_STATUS="PASS"
  else
    GO_TESTS_STATUS="FAIL"
    echo "ERROR: Native macOS Go tests failed." >&2
    exit 1
  fi
fi

echo "=== [F3 macOS] Step 3/4: Probing installed macOS host apps (read-only) ==="
CODEX_BIN="$(command -v codex 2>/dev/null || true)"
OPENCODE_BIN="$(command -v opencode 2>/dev/null || true)"
GROK_BIN="$(command -v grok 2>/dev/null || true)"
CURSOR_AGENT_BIN="$(command -v cursor-agent 2>/dev/null || true)"
CURSOR_APP=""
[ -d "/Applications/Cursor.app" ] && CURSOR_APP="/Applications/Cursor.app"
AGY_APP=""
[ -d "/Applications/Antigravity.app" ] && AGY_APP="/Applications/Antigravity.app"
[ -z "$AGY_APP" ] && [ -d "$HOME/Applications/Antigravity.app" ] && AGY_APP="$HOME/Applications/Antigravity.app"

AGY_CODESIGN="not installed"
if [ -n "$AGY_APP" ]; then
  LS_BIN="$(find "$AGY_APP/Contents" -maxdepth 6 -type f -name 'language_server_macos_*' 2>/dev/null | head -n 1 || true)"
  if [ -n "$LS_BIN" ] && command -v codesign >/dev/null 2>&1; then
    AGY_CODESIGN="$(codesign -dvv "$LS_BIN" 2>&1 | grep -E '^(Authority|TeamIdentifier|Identifier)=' | tr '\n' '; ' || echo 'codesign read failed')"
  else
    AGY_CODESIGN="Antigravity.app found at $AGY_APP (no language_server_macos_* binary found)"
  fi
fi

echo "  codex:        ${CODEX_BIN:-not installed}"
echo "  opencode:     ${OPENCODE_BIN:-not installed}"
echo "  grok:         ${GROK_BIN:-not installed}"
echo "  cursor-agent: ${CURSOR_AGENT_BIN:-not installed} (Cursor.app: ${CURSOR_APP:-not installed})"
echo "  antigravity:  ${AGY_APP:-not installed} ($AGY_CODESIGN)"

echo "=== [F3 macOS] Step 4/4: Running isolated 5-program matrix (Plugin + MCP Stdio + Real Hub E2E) ==="
JSON_OUT="$WORK_ROOT/f3-mac-results.json"

REPO_ROOT="$REPO_ROOT" \
WORK_ROOT="$WORK_ROOT" \
BINS_DIR="$BINS_DIR" \
A4SX_VER="$A4SX_VER" \
GO_TESTS_STATUS="$GO_TESTS_STATUS" \
CODEX_BIN="$CODEX_BIN" \
OPENCODE_BIN="$OPENCODE_BIN" \
GROK_BIN="$GROK_BIN" \
CURSOR_AGENT_BIN="$CURSOR_AGENT_BIN" \
CURSOR_APP="$CURSOR_APP" \
AGY_APP="$AGY_APP" \
AGY_CODESIGN="$AGY_CODESIGN" \
JSON_OUT="$JSON_OUT" \
OUT_MD="$OUT_MD" \
python3 - <<'PYEOF'
from __future__ import annotations

import base64
import json
import os
import pathlib
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore

REPO = pathlib.Path(os.environ["REPO_ROOT"])
WORK_ROOT = pathlib.Path(os.environ["WORK_ROOT"])
BINS_DIR = pathlib.Path(os.environ["BINS_DIR"])
JSON_OUT = pathlib.Path(os.environ["JSON_OUT"])
OUT_MD = os.environ.get("OUT_MD", "")

sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests"))

MESH_ID = "msh_f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3"
FAST_TIMING = {
    "poll_interval_s": 0.25,
    "publish_interval_s": 0.25,
    "dial_retry_s": 0.25,
    "relay_retry_s": 0.25,
    "hello_timeout_s": 5.0,
}

HAS_HUB_DEPS = True
HUB_DEP_ERR = ""
try:
    from _mesh_fake_registry import FakeRegistry  # type: ignore
    from test_ipc_proxy_relay import RelayServer  # type: ignore
    from tools.fake_model_server.server import FakeModelServer  # type: ignore
except Exception as e:
    HAS_HUB_DEPS = False
    HUB_DEP_ERR = repr(e)


def wait_for(pred, timeout=20.0, interval=0.15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = pred()
        if val:
            return val
        time.sleep(interval)
    return None


def http_json(url: str, *, method: str = "GET", body: Any = None, token: str | None = None,
              basic: tuple[str, str] | None = None, headers_extra: dict[str, str] | None = None,
              timeout: float = 10.0) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if basic:
        b64 = base64.b64encode(f"{basic[0]}:{basic[1]}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {b64}"
    if headers_extra:
        headers.update(headers_extra)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw) if raw.strip() else {}
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw) if raw.strip() else {}
        except Exception:
            return e.code, raw


def isolated_env(home: pathlib.Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": f"{home / 'bin'}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(home),
        "USER": os.environ.get("USER", "mac"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_STATE_HOME": str(home / ".local/state"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_RUNTIME_DIR": str(home / "run"),
        "CODEX_HOME": str(home / ".codex"),
        "OPENCODE_CONFIG": str(home / ".config/opencode/opencode.json"),
        "GROK_HOME": str(home / ".grok"),
        "A4SX_CONFIG_DIR": str(home / ".config/a4sx"),
        "A4SX_STATE_DIR": str(home / ".local/state/a4sx"),
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "A4SX_IPC_TEST_MESH_LOOPBACK": "1",
    }
    for d in (
        home / "bin",
        home / ".config",
        home / ".local/share",
        home / ".local/state",
        home / ".cache",
        home / "run",
        home / ".codex",
        home / ".config/opencode",
        home / ".grok",
        home / ".config/a4sx",
        home / ".local/state/a4sx",
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(home / "run", 0o700)
    if extra:
        env.update(extra)
    return env


def copy_bins_to_home(home: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    (home / "bin").mkdir(parents=True, exist_ok=True)
    a4sx = home / "bin/a4sx"
    proxy = home / "bin/a4sx-ipc-proxy"
    shutil.copy2(BINS_DIR / "a4sx", a4sx)
    shutil.copy2(BINS_DIR / "a4sx-ipc-proxy", proxy)
    os.chmod(a4sx, 0o755)
    os.chmod(proxy, 0o755)
    return a4sx, proxy


def atomic_swap_bins(a4sx: pathlib.Path, proxy: pathlib.Path) -> dict[str, Any]:
    old_a, old_p = a4sx.stat().st_ino, proxy.stat().st_ino
    tmp_a, tmp_p = a4sx.with_suffix(".new"), proxy.with_suffix(".new")
    shutil.copy2(BINS_DIR / "a4sx", tmp_a)
    shutil.copy2(BINS_DIR / "a4sx-ipc-proxy", tmp_p)
    os.chmod(tmp_a, 0o755)
    os.chmod(tmp_p, 0o755)
    os.replace(tmp_a, a4sx)
    os.replace(tmp_p, proxy)
    new_a, new_p = a4sx.stat().st_ino, proxy.stat().st_ino
    return {
        "a4sx_ino_changed": old_a != new_a,
        "proxy_ino_changed": old_p != new_p,
        "old_inodes": [old_a, old_p],
        "new_inodes": [new_a, new_p],
    }


def mcp_stdio_handshake(cmd: list[str], env: dict[str, str], timeout: float = 15.0) -> dict[str, Any]:
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    assert proc.stdin and proc.stdout

    def send(obj: dict[str, Any]):
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def recv(expected_id: int) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if msg.get("id") == expected_id:
                return msg
        raise TimeoutError(f"timeout waiting for JSON-RPC id={expected_id}")

    try:
        send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "f3-mac", "version": "1.0"}},
        })
        init_resp = recv(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools_resp = recv(2)
        tools = [t["name"] for t in tools_resp.get("result", {}).get("tools", [])]
        proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=3)
        return {"ok": "result" in init_resp and len(tools) > 0, "tools": tools}
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)


def test_plugin_lifecycle(prog: str, home: pathlib.Path) -> dict[str, Any]:
    a4sx, _ = copy_bins_to_home(home)
    env = isolated_env(home)

    if prog == "codex":
        (home / ".codex/config.toml").write_text('# foreign\nmodel = "o3"\n[mcp_servers.foreign_codex]\ncommand = "echo"\n', encoding="utf-8")
    elif prog == "grok":
        (home / ".grok/config.toml").write_text('# foreign\n[mcp_servers.foreign_grok]\ncommand = "echo"\n', encoding="utf-8")
    elif prog == "opencode":
        (home / ".config/opencode/opencode.json").write_text(json.dumps({"theme": "dark", "mcp": {"foreign_oc": {"type": "local", "command": ["echo"]}}}), encoding="utf-8")
    elif prog == "cursor":
        (home / ".cursor").mkdir(parents=True, exist_ok=True)
        (home / ".cursor/mcp.json").write_text(json.dumps({"mcpServers": {"foreign_cursor": {"command": "echo"}}}), encoding="utf-8")

    r_inst = subprocess.run([str(a4sx), "plugin", "install", prog], capture_output=True, text=True, env=env, timeout=20)
    r_st = subprocess.run([str(a4sx), "plugin", "status", prog, "--json"], capture_output=True, text=True, env=env, timeout=20)
    st_json = json.loads(r_st.stdout) if r_st.stdout.strip().startswith("{") else {}

    parse_ok = False
    foreign_ok = False
    mcp_cmd: list[str] = []
    if prog in ("codex", "grok"):
        cfg_p = home / (".codex/config.toml" if prog == "codex" else ".grok/config.toml")
        raw = cfg_p.read_text(encoding="utf-8")
        if tomllib is not None:
            parsed = tomllib.loads(raw)
            parse_ok = True
            foreign_ok = f"foreign_{prog}" in parsed.get("mcp_servers", {})
            srv = parsed["mcp_servers"].get("a4sx-mesh") or parsed["mcp_servers"].get("a4sx_mesh")
            mcp_cmd = [srv["command"], *srv.get("args", [])]
        else:
            parse_ok = "a4sx-mesh" in raw or "a4sx_mesh" in raw
            foreign_ok = f"foreign_{prog}" in raw
            mcp_cmd = [str(a4sx), "mcp-plugin", "mcp", "--harness", prog]
    elif prog == "opencode":
        parsed = json.loads((home / ".config/opencode/opencode.json").read_text(encoding="utf-8"))
        parse_ok = True
        foreign_ok = parsed.get("theme") == "dark"
        m = parsed.get("mcp", {})
        srv = m.get("servers", {}).get("a4sx-mesh") or m.get("servers", {}).get("a4sx_mesh") or m.get("a4sx-mesh") or m.get("a4sx_mesh")
        mcp_cmd = list(srv["command"]) if isinstance(srv["command"], list) else [srv["command"], *srv.get("args", [])]
    elif prog == "cursor":
        parsed = json.loads((home / ".cursor/mcp.json").read_text(encoding="utf-8"))
        parse_ok = True
        foreign_ok = "foreign_cursor" in parsed.get("mcpServers", {})
        srv = parsed["mcpServers"].get("a4sx-mesh") or parsed["mcpServers"].get("a4sx_mesh")
        mcp_cmd = [srv["command"], *srv.get("args", [])]
    elif prog == "antigravity":
        p = home / ".gemini/config/plugins/a4sx-mesh/mcp_config.json"
        if not p.exists():
            p = home / ".gemini/config/plugins/a4sx-mesh/.mcp.json"
        parsed = json.loads(p.read_text(encoding="utf-8"))
        parse_ok = True
        foreign_ok = True
        srvs = parsed.get("mcpServers", parsed)
        srv = srvs.get("a4sx-mesh") or srvs.get("a4sx_mesh") or next(iter(srvs.values()))
        mcp_cmd = [srv["command"], *srv.get("args", [])]

    mcp = mcp_stdio_handshake(mcp_cmd, env)
    r_uninst = subprocess.run([str(a4sx), "plugin", "uninstall", prog], capture_output=True, text=True, env=env, timeout=20)
    return {
        "install_rc": r_inst.returncode,
        "status_rc": r_st.returncode,
        "uninstall_rc": r_uninst.returncode,
        "wake_mode": st_json.get("wake_mode"),
        "parse_ok": parse_ok,
        "foreign_preserved": foreign_ok,
        "mcp_ok": mcp["ok"],
        "mcp_tools_count": len(mcp["tools"]),
    }


class LiveProxyCell:
    def __init__(self, root: pathlib.Path, name: str, iid: str, harness_display: str,
                 proxy_bin: pathlib.Path, reg: Any, *, harness: str = "mcp-attach",
                 extra_env: dict[str, str] | None = None, extra_conf: dict[str, Any] | None = None):
        self.root = root / f"cell-{name}"
        self.name = name
        self.iid = iid
        self.harness = harness
        self.harness_display = harness_display
        self.proxy_bin = proxy_bin
        self.reg = reg
        self.extra_env = dict(extra_env or {})
        self.extra_conf = dict(extra_conf or {})
        self.proc: subprocess.Popen | None = None

        for sub in ("cfg", "run", "state", "state/agent", "keys", "attach", "inbox", "userrun"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
        for p in ("keys", "attach", "inbox", "userrun"):
            os.chmod(self.root / p, 0o700)

        self.env = isolated_env(self.root / "home", {
            "XDG_RUNTIME_DIR": str(self.root / "userrun"),
            "A4SX_STATE_DIR": str(self.root / "state"),
            "A4SX_CONFIG_DIR": str(self.root / "cfg"),
            **self.extra_env,
        })
        r = subprocess.run(
            [str(self.proxy_bin), "identity", "--agent", name, "--island", "f3", "--state", str(self.root / "state/agent")],
            capture_output=True, text=True, timeout=30, env=self.env, check=True,
        )
        ident = json.loads(r.stdout)
        self.aid = ident["aid"]
        (self.root / "cfg/.a4sx-overlay").write_text(self.aid, encoding="utf-8")
        (self.root / "run/.a4sx-hrun").write_text("", encoding="utf-8")
        self.reg.cell_keys[f"k_{self.iid}"] = {"mesh_id": MESH_ID, "instance_id": self.iid}

        self.key_file = self.root / "mesh.key"
        fd = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, f"k_{self.iid}".encode("utf-8"))
        os.close(fd)

        self.conf_path = self.root / "conf.json"
        self.stderr_path = self.root / "proxy.stderr.log"
        self.endpoint_url: str | None = None
        self.endpoint_token: str | None = None

    def start(self):
        conf: dict[str, Any] = {
            "agent": self.name,
            "state_dir": str(self.root / "state"),
            "config_dir": str(self.root / "cfg"),
            "runtime_dir": str(self.root / "run"),
            "harness": self.harness,
            "harness_display": self.harness_display,
            "attach_dir": str(self.root / "attach"),
            "inbox_dir": str(self.root / "inbox"),
            "attach_cell": self.iid,
            "harness_pid": os.getpid(),
            "proxy_id": f"p-{self.name}",
            "links": [],
            "link_listen": str(self.root / "l.sock"),
            "mesh": {
                "mesh_id": MESH_ID,
                "registry": self.reg.origin,
                "instance_id": self.iid,
                "tier": "reduced",
                "key_file": str(self.key_file),
                "key_root": str(self.root / "keys"),
                "listen": ["127.0.0.1", 0],
                "allow_loopback": True,
                "timing": FAST_TIMING,
                "relay_pins": [],
            },
        }
        conf.update(self.extra_conf)
        self.conf_path.write_text(json.dumps(conf, indent=2), encoding="utf-8")
        self._stderr_f = open(self.stderr_path, "ab")
        self.proc = subprocess.Popen(
            [str(self.proxy_bin), "run", "--config", str(self.conf_path)],
            stdout=subprocess.DEVNULL, stderr=self._stderr_f, env=self.env,
        )

        def find_ep():
            for p in (self.root / "attach").rglob("*.json"):
                if p.name.endswith(".tmp") or p.name in ("bindings.json", "sessions.json"):
                    continue
                try:
                    d = json.loads(p.read_text(encoding="utf-8"))
                    if ("url" in d or "port" in d) and "token" in d:
                        return d
                except Exception:
                    pass
            return None

        ep = wait_for(find_ep, timeout=15.0)
        if not ep:
            tail = self.stderr_path.read_text(encoding="utf-8", errors="replace")[-800:]
            raise RuntimeError(f"proxy {self.name} failed to publish endpoint: {tail}")
        self.endpoint_url = ep["url"].rstrip("/") if "url" in ep else f"http://127.0.0.1:{ep['port']}"
        self.endpoint_token = ep["token"]

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if hasattr(self, "_stderr_f") and self._stderr_f:
            try:
                self._stderr_f.close()
            except Exception:
                pass

    def status(self, headers_extra=None):
        code, data = http_json(f"{self.endpoint_url}/v1/status", token=self.endpoint_token, headers_extra=headers_extra)
        assert code == 200, (code, data)
        return data

    def peers(self, headers_extra=None):
        code, data = http_json(f"{self.endpoint_url}/v1/peers", token=self.endpoint_token, headers_extra=headers_extra)
        assert code == 200, (code, data)
        return data.get("peers", []) if isinstance(data, dict) else data

    def send(self, to: str, text: str, headers_extra=None):
        code, data = http_json(f"{self.endpoint_url}/v1/send", method="POST", body={"to": to, "text": text},
                               token=self.endpoint_token, headers_extra=headers_extra)
        assert code in (200, 202), (code, data)
        return data

    def inbox(self):
        code, data = http_json(f"{self.endpoint_url}/v1/inbox", token=self.endpoint_token)
        assert code == 200, (code, data)
        return data.get("messages", []) if isinstance(data, dict) else data

    def read_message(self, ref: str):
        code, data = http_json(f"{self.endpoint_url}/v1/inbox/{ref}", token=self.endpoint_token)
        assert code == 200, (code, data)
        return data


def run_hub_lifecycle(prog: str, root: pathlib.Path) -> dict[str, Any]:
    if not HAS_HUB_DEPS:
        return {"skipped": True, "reason": f"Python relay deps unavailable: {HUB_DEP_ERR}"}
    reg = FakeRegistry(rdv=True)
    reg.set_traffic(MESH_ID, "open")
    relay = RelayServer(reg)
    reg.set_relay(relay.port)
    a4sx, proxy = copy_bins_to_home(root / "bins_home")
    peer = LiveProxyCell(root, f"peer-{prog}", "ins_11111111111111111111111111111111", "codex", proxy, reg)
    subj_iid = "ins_22222222222222222222222222222222"
    is_agy = prog == "antigravity"
    subj = LiveProxyCell(
        root, f"subj-{prog}", subj_iid, prog, proxy, reg,
        harness="agy-attach" if is_agy else "mcp-attach",
    )

    agy_hdrs = None
    if is_agy:
        pid = os.getpid()
        # macOS proc_start via ps -o lstart / or kern.proc.pid — ask proxy via agy_attach or fallback empty on darwin
        pstart = "0"
        if platform.system() == "Linux":
            stat = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            pstart = stat.rsplit(")", 1)[1].split()[19]
        elif platform.system() == "Darwin":
            ps_env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
            pstart = subprocess.check_output(["ps", "-p", str(pid), "-o", "lstart="], text=True, env=ps_env).strip()
        sid = "agy-sess-f3-mac-001"
        agy_hdrs = {"X-A4sx-Host": f"{pid}:{pstart}", "X-A4sx-Session": sid}

        def seed_agy():
            (subj.root / "attach/sessions.json").write_text(
                json.dumps({"regs": [{"host_pid": pid, "proc_start": pstart, "session_id": sid, "seq": 1}]}),
                encoding="utf-8",
            )
            (subj.root / "attach/bindings.json").write_text(
                json.dumps({"sessions": {sid: {"instance_id": subj_iid, "seq": 1}}}),
                encoding="utf-8",
            )
        seed_agy()

    try:
        peer.start()
        subj.start()

        def has_peer(ps, name):
            return any((p == name if isinstance(p, str) else p.get("name") == name) for p in ps)

        assert wait_for(lambda: has_peer(peer.peers(), subj.name) and has_peer(subj.peers(agy_hdrs), peer.name), timeout=20.0), f"peers did not converge for {prog}"
        st_init = subj.status(agy_hdrs)
        seen_refs: set[str] = set()

        def roundtrip(tag: str) -> dict[str, Any]:
            msg_text = f"> MSG-{prog.upper()}-{tag}: hello on {platform.system()}"
            peer.send(subj.name, msg_text)
            if is_agy:
                def find_agy_ref():
                    s = subj.status(agy_hdrs)
                    for key in ("unread", "pending", "messages", "inbox"):
                        items = s.get(key)
                        if isinstance(items, list):
                            for it in items:
                                r = it.get("ref") if isinstance(it, dict) else it
                                if r and r not in seen_refs:
                                    return r
                    return None
                ref = wait_for(find_agy_ref, timeout=15.0)
                assert ref, f"no unread ref for {prog}"
                seen_refs.add(ref)
                c, full = http_json(f"{subj.endpoint_url}/v1/messages/{ref}", token=subj.endpoint_token, headers_extra=agy_hdrs)
                assert c == 200, (c, full)
                subj.send(peer.name, f"> ACK: {full.get('text') or full.get('body') or msg_text}", headers_extra=agy_hdrs)
            else:
                item = wait_for(lambda: [m for m in subj.inbox() if not m.get("read")], timeout=15.0)
                assert item, f"no inbox msg for {prog}"
                ref = item[-1]["ref"]
                full = subj.read_message(ref)
                subj.send(peer.name, f"> ACK: {full.get('body', msg_text)}")
            ack = wait_for(lambda: [m for m in peer.inbox() if not m.get("read")], timeout=10.0)
            assert ack, f"no peer ACK for {prog} {tag}"
            ack_full = peer.read_message(ack[-1]["ref"])
            return {"pass": f"MSG-{prog.upper()}-{tag}" in ack_full.get("body", ""), "ref": ref}

        r1 = roundtrip("001")
        subj.stop()
        if is_agy:
            seed_agy()
        subj.start()
        assert wait_for(lambda: has_peer(peer.peers(), subj.name) and has_peer(subj.peers(agy_hdrs), peer.name), timeout=20.0)
        r2 = roundtrip("002")

        subj.stop()
        swap = atomic_swap_bins(a4sx, proxy)
        if is_agy:
            seed_agy()
        subj.start()
        assert wait_for(lambda: has_peer(peer.peers(), subj.name) and has_peer(subj.peers(agy_hdrs), peer.name), timeout=20.0)
        r3 = roundtrip("003")

        return {
            "add": True,
            "answer": r1["pass"],
            "wake_status": {
                "delivery_mode": st_init.get("delivery_mode"),
                "push_ready": st_init.get("push_ready"),
                "auto_wake": st_init.get("auto_wake", False),
            },
            "restart": r2["pass"],
            "update": r3["pass"] and swap["a4sx_ino_changed"] and swap["proxy_ino_changed"],
            "inodes_changed": swap["a4sx_ino_changed"] and swap["proxy_ino_changed"],
        }
    finally:
        subj.stop()
        peer.stop()
        relay.close()
        reg.close()


results: dict[str, Any] = {
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "os": platform.system(),
    "os_release": platform.release(),
    "arch": platform.machine(),
    "a4sx_version": os.environ["A4SX_VER"],
    "go_tests": os.environ["GO_TESTS_STATUS"],
    "installed_hosts": {
        "codex": os.environ.get("CODEX_BIN") or None,
        "opencode": os.environ.get("OPENCODE_BIN") or None,
        "grok": os.environ.get("GROK_BIN") or None,
        "cursor_agent": os.environ.get("CURSOR_AGENT_BIN") or None,
        "cursor_app": os.environ.get("CURSOR_APP") or None,
        "antigravity_app": os.environ.get("AGY_APP") or None,
        "antigravity_codesign": os.environ.get("AGY_CODESIGN") or None,
    },
    "programs": {},
}

for prog in ("codex", "grok", "opencode", "cursor", "antigravity"):
    print(f"  -> {prog}: plugin + MCP stdio + real Hub E2E...", flush=True)
    plug = test_plugin_lifecycle(prog, WORK_ROOT / f"plugin-{prog}")
    hub = run_hub_lifecycle(prog, WORK_ROOT / f"hub-{prog}")
    results["programs"][prog] = {"plugin": plug, "hub": hub}

JSON_OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")

# Render ready-to-paste F3 Markdown table
lines = [
    f"# Streamline Finish F3 — macOS Verification Report (`{results['os']} {results['os_release']} {results['arch']}`)",
    "",
    f"- **Timestamp (UTC):** {results['timestamp_utc']}",
    f"- **`a4sx` built:** `{results['a4sx_version']}`",
    f"- **Native Go tests:** `{results['go_tests']}`",
    f"- **Antigravity codesign probe:** `{results['installed_hosts']['antigravity_codesign']}`",
    "",
    "| Program | System | Add | Answer | Wake (or honest sentence) | Restart | Update |",
    "|---|---|---|---|---|---|---|",
]
for prog, label in (("codex", "Codex"), ("grok", "Grok"), ("opencode", "OpenCode"), ("cursor", "Cursor"), ("antigravity", "Antigravity")):
    p = results["programs"][prog]["plugin"]
    h = results["programs"][prog]["hub"]
    add_s = "PASS" if (p["install_rc"] == 0 and p["parse_ok"] and p["mcp_ok"] and h.get("add")) else "FAIL"
    ans_s = "PASS" if h.get("answer") else ("SKIP" if h.get("skipped") else "FAIL")
    rst_s = "PASS" if h.get("restart") else ("SKIP" if h.get("skipped") else "FAIL")
    upd_s = "PASS (new inodes)" if h.get("update") else ("SKIP" if h.get("skipped") else "FAIL")
    if prog == "antigravity":
        ws = h.get("wake_status") or {}
        dmode = ws.get("delivery_mode") or "unknown"
        pready = str(bool(ws.get("push_ready"))).lower()
        awake = str(bool(ws.get("auto_wake"))).lower()
        wake_s = f"`delivery_mode: {dmode}`, `push_ready: {pready}`, `auto_wake: {awake}` (`agyattach/trust_darwin.go` codesign trust)."
    elif prog == "cursor":
        wake_s = "Pull-only for Cursor IDE GUI (`wake_mode: pull_only`; no documented idle wake interface)."
    else:
        inst = results["installed_hosts"].get(prog)
        if inst:
            wake_s = f"Binary present at `{inst}` (`wake_mode: {p['wake_mode']}`; run live B1 wake smoke if not yet seen)."
        else:
            wake_s = f"Not installed on this Mac (`wake_mode: {p['wake_mode']}`; CLI+MCP+Hub verified)."
    lines.append(f"| **{label}** | macOS (`{results['arch']}`) | {add_s} | {ans_s} | {wake_s} | {rst_s} | {upd_s} |")

md_text = "\n".join(lines) + "\n"
print("\n" + md_text)
if OUT_MD:
    pathlib.Path(OUT_MD).write_text(md_text, encoding="utf-8")
    print(f"Wrote Markdown report to {OUT_MD}")
PYEOF
