"""Tests for #3340 low-priority follow-up:
(a) `a4sx_mesh` plugin MCP tools (`status`, `list_peers`, `send_message`, `read_message`) inside an `a4sx launch` cell;
(b) `cell diagnose` Store-Python warning (`_cell_diag_store_python`) accuracy on Windows.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import socket
import sys
import threading

import pytest

from tests._builders import load_python_module
from tests._servers import Listener

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_3340_t", cache=False)

STORE_PY = r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\python3.exe"
REAL_PY = r"C:\Users\u\AppData\Local\Programs\Python\Python312\python.exe"
STORE_CACHE = r"C:\Users\u\AppData\Local\Packages\PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0\LocalCache\Local\a4sx"


def _mcp(monkeypatch, capsys, *calls):
    lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}]
    for i, c in enumerate(calls, 1):
        lines.append({"jsonrpc": "2.0", "id": i, **c})
    monkeypatch.setattr(sys, "stdin", io.StringIO("".join(json.dumps(x) + "\n" for x in lines)))
    assert amdx._cca_mcp_main() == 0
    return [json.loads(x) for x in capsys.readouterr().out.splitlines()]


def _call(name, **args):
    return {"method": "tools/call", "params": {"name": name, "arguments": args}}


def _text_of(ans):
    r = ans["result"]
    return r["content"][0]["text"], r["isError"]


def _me():
    return os.getpid(), str(amdx._proc_facts(os.getpid())["start"])


def _setup_launch_cell(tmp_path, monkeypatch, *, cell="erin", mesh_id="msh_m1", mesh_name="team",
                       peers=(), doc_extra=None, write_doc=True, write_hrun=True):
    state = tmp_path / "state"
    overlay = state / "a4sx" / "harness" / cell / "claude"
    (overlay / "sessions").mkdir(parents=True)
    (overlay / amdx.IPC_OVERLAY_MARKER).write_text("aid_test\n", encoding="utf-8")

    hrun = tmp_path / "run"
    socks = hrun / "cc-socks"
    socks.mkdir(parents=True)
    if write_hrun:
        (hrun / amdx.IPC_HRUN_MARKER).write_text("aid_test\n", encoding="utf-8")

    for idx, peer in enumerate(peers, 1):
        sp = socks / f"{peer}.sock"
        rec = {"pid": os.getpid(), "name": peer, "messagingSocketPath": str(sp),
               "cwd": f"{amdx.GROK_MESH_MIRROR_CWD}/{peer}"}
        (overlay / "sessions" / f"{1000 + idx}.json").write_text(json.dumps(rec), encoding="utf-8")

    if write_doc:
        doc = {
            "v": 1,
            "agent": cell,
            "at": "2026-12-19T08:00:00Z",
            "launch": {"cell": cell, "mesh_id": mesh_id, "mesh_name": mesh_name},
            "meshes": [{"mesh_id": mesh_id, "registered": True, "peers": []}],
        }
        if doc_extra:
            for k, v in doc_extra.items():
                if k == "launch" and isinstance(v, dict):
                    doc["launch"].update(v)
                else:
                    doc[k] = v
        (overlay / amdx.CELL_DIAG_FILE).write_text(json.dumps(doc), encoding="utf-8")

    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(overlay))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(hrun))
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setenv("A4SX_HARNESS", "1")
    # this process is the cell's Claude Code, its parent the launch
    monkeypatch.setattr(amdx, "_cca_host", _me)
    rec = state / "a4sx" / "agents" / cell / "state"
    rec.mkdir(parents=True)
    (rec / "launch-default.json").write_text(json.dumps({"v": 1, "pid": os.getppid()}), encoding="utf-8")
    amdx._CCA_LAUNCH_OWN_SOCK.clear()
    return overlay, hrun, socks


# ---- Item (a): a4sx_mesh plugin tools inside an `a4sx launch` cell ----------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mirror sockets and pid liveness")
def test_launch_cell_status_and_list_peers(tmp_path, monkeypatch, capsys):
    _setup_launch_cell(tmp_path, monkeypatch, peers=["bob", "alice"])
    out = _mcp(monkeypatch, capsys, _call("status"), _call("list_peers"))
    assert _text_of(out[1]) == (amdx.CCA_TEXT_M_STATUS_BOUND.format(cell="erin", mesh="team", n=2), False)
    assert _text_of(out[2]) == ("alice\nbob", False)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mirror sockets")
def test_launch_cell_send_message_and_read_message(tmp_path, monkeypatch, capsys):
    _ov, _hrun, socks = _setup_launch_cell(tmp_path, monkeypatch, peers=["bob"])
    received = []
    srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(socks / "bob.sock"))
    srv.listen(4)

    def accept_one():
        c, _ = srv.accept()
        with c:
            data = b""
            while True:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
            received.append(data.decode("utf-8"))

    t = threading.Thread(target=accept_one, daemon=True)
    t.start()
    try:
        out = _mcp(
            monkeypatch, capsys,
            _call("send_message", to="bob", text="hello from launch"),
            _call("send_message", to="nobody", text="hi"),
            _call("send_message", to="bob"),
            _call("read_message", msg_id="m1"),
        )
    finally:
        t.join(5)
        srv.close()

    assert _text_of(out[1]) == (amdx.GROK_MESH_TEXT_SENT.format(to="bob"), False)
    assert len(received) == 1
    frame = json.loads(received[0])
    assert 'from-name="erin"' in frame["message"]["content"]
    assert "hello from launch" in frame["message"]["content"]
    assert _text_of(out[2]) == (amdx.GROK_MESH_TEXT_NO_PEER.format(to="nobody"), True)
    assert _text_of(out[3]) == (amdx.GROK_MESH_TEXT_BAD.format(why="it needs `to` and `text`"), True)
    assert _text_of(out[4]) == (amdx.CCA_TEXT_READ_GONE, True)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mirror sockets")
def test_launch_cell_proxy_down_mesh_off_and_unregistered(tmp_path, monkeypatch, capsys):
    # 1. Proxy exited
    _setup_launch_cell(tmp_path / "c1", monkeypatch, doc_extra={"launch": {"proxy_exit": 1}})
    out = _mcp(monkeypatch, capsys, _call("status"), _call("list_peers"), _call("send_message", to="bob", text="hi"))
    down = amdx.CCA_TEXT_M_STATUS_DOWN.format(cell="erin", mesh="team")
    assert _text_of(out[1]) == (down, False)
    assert _text_of(out[2]) == (down, True)
    assert _text_of(out[3]) == (down, True)

    # 2. Mesh mode off
    _setup_launch_cell(tmp_path / "c2", monkeypatch, doc_extra={"mesh_off": {"reason": "key rotated"}})
    out = _mcp(monkeypatch, capsys, _call("status"), _call("list_peers"))
    assert _text_of(out[1]) == (amdx.CCA_TEXT_ZERO_OFF.format(why="key rotated"), True)
    assert _text_of(out[2]) == (amdx.CCA_TEXT_ZERO_OFF.format(why="key rotated"), False)

    # 3. Unregistered
    _setup_launch_cell(tmp_path / "c3", monkeypatch,
                       doc_extra={"meshes": [{"mesh_id": "msh_m1", "registered": False, "peers": []}]})
    out = _mcp(monkeypatch, capsys, _call("status"), _call("list_peers"))
    assert _text_of(out[1]) == (amdx.CCA_TEXT_ZERO_UNREGISTERED.format(mesh="team"), False)
    assert _text_of(out[2]) == (amdx.CCA_TEXT_ZERO_UNREGISTERED.format(mesh="team"), False)

    # 4. Registered with 0 peers
    _setup_launch_cell(tmp_path / "c4", monkeypatch, peers=[])
    out = _mcp(monkeypatch, capsys, _call("status"), _call("list_peers"))
    assert _text_of(out[1]) == (amdx.CCA_TEXT_M_STATUS_BOUND.format(cell="erin", mesh="team", n=0), False)
    assert _text_of(out[2]) == (amdx.GROK_MESH_TEXT_NONE, False)


def test_unbound_non_launch_session_still_returns_unbound(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(amdx, "_cca_host", _me)
    prog = amdx.CLI_NAME

    out = _mcp(monkeypatch, capsys, _call("status"), _call("list_peers"), _call("send_message", to="bob", text="hi"))
    assert _text_of(out[1]) == (amdx.CCA_TEXT_M_STATUS_UNBOUND.format(prog=prog), False)
    assert _text_of(out[2]) == (amdx.CCA_TEXT_M_STATUS_UNBOUND.format(prog=prog), True)
    assert _text_of(out[3]) == (amdx.CCA_TEXT_M_UNBOUND.format(prog=prog), True)

    # Even with env markers set, a non-overlay CLAUDE_CONFIG_DIR (or missing marker) is no cell to act as; it is never
    # told to attach either
    fake = tmp_path / "not-overlay"
    fake.mkdir()
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setenv("A4SX_HARNESS", "1")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(fake))
    out2 = _mcp(monkeypatch, capsys, _call("status"))
    assert _text_of(out2[1]) == (amdx.CCA_TEXT_M_STATUS_UNSURE.format(
        prog=prog, ver=amdx.__version__, path=amdx._tilde(os.path.realpath(amdx.__file__))), False)


# ---- Item (b): `cell diagnose` Store-Python warning accuracy ----------------------------------------------

def _win_diag_env(tmp_path, monkeypatch, *, shell_py=STORE_PY, leftover_cache=True, plugin_py=None,
                  real_state_exists=True):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(sys, "executable", shell_py)
    monkeypatch.setattr(amdx, "_pf_win_store_state_dirs", lambda name=amdx.BRAND_SLUG: [STORE_CACHE] if leftover_cache else [])
    state_root = tmp_path / "real_state"
    if real_state_exists:
        state_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(state_root))
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "xdg_state"))
    pdir = tmp_path / "plugin"
    pdir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(amdx, "_cc_plugin_dir", lambda: str(pdir))
    if plugin_py is not None:
        (pdir / amdx.CC_PLUGIN_INSTALL_FILE).write_text(json.dumps({"python": plugin_py}), encoding="utf-8")
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=False: {"cells": []})
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda *a, **kw: [])
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: None)
    monkeypatch.setattr(amdx, "_cell_diag_key_docs", lambda name: [])
    monkeypatch.setattr(amdx, "_cell_diag_mesh_off", lambda name: None)
    monkeypatch.setattr(amdx, "_cell_diag_attach_down", lambda name, running: None)
    monkeypatch.setattr(amdx, "_cca_notices_kept", lambda cell=None: [])


def test_diag_store_python_no_false_warning_attached_cell_on_real_python(tmp_path, monkeypatch):
    _win_diag_env(tmp_path, monkeypatch, shell_py=STORE_PY, leftover_cache=True, plugin_py=STORE_PY)
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=False: {
        "cells": [{"name": "erin", "instance_id": "ci_1111111111111111"}]})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"pid": 4242, "instance_id": iid})
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": [REAL_PY, "-m", "ipc_proxy"]} if pid == 4242 else None)

    assert amdx._cell_diag_store_python("erin") is None
    doc = amdx._cell_diag_collect("erin", log={})
    assert "store_python" not in doc


def test_diag_store_python_no_false_warning_launched_cell_on_real_python(tmp_path, monkeypatch):
    _win_diag_env(tmp_path, monkeypatch, shell_py=STORE_PY, leftover_cache=True)
    sdir = pathlib.Path(amdx._ipc_state_dir("erin"))
    sdir.mkdir(parents=True)
    (sdir / "launch-default.json").write_text(json.dumps({"v": 1, "pid": 5151}), encoding="utf-8")
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": [REAL_PY, "amdx.py", "launch"]} if pid == 5151 else None)

    assert amdx._cell_diag_store_python("erin") is None
    doc = amdx._cell_diag_collect("erin", log={})
    assert "store_python" not in doc


def test_diag_store_python_no_false_warning_launcher_tick_and_configured_plugin(tmp_path, monkeypatch):
    # Launcher tick running on real Python, with leftover Store LocalCache
    _win_diag_env(tmp_path, monkeypatch, shell_py=REAL_PY, leftover_cache=True)
    assert amdx._cell_diag_store_python("erin", runtime=REAL_PY) is None

    # Stopped cell whose plugin is configured with real Python, even if shell & LocalCache are Store
    _win_diag_env(tmp_path / "sub", monkeypatch, shell_py=STORE_PY, leftover_cache=True, plugin_py=REAL_PY)
    assert amdx._cell_diag_store_python("erin") is None


def test_diag_store_python_warns_when_cell_runs_on_store_python(tmp_path, monkeypatch):
    # 1. Attached cell proxy runs on Store Python
    _win_diag_env(tmp_path / "s1", monkeypatch, shell_py=REAL_PY, leftover_cache=False, plugin_py=REAL_PY)
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=False: {
        "cells": [{"name": "erin", "instance_id": "ci_1111111111111111"}]})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"pid": 6262, "instance_id": iid})
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": [STORE_PY, "ipc_proxy.py"]} if pid == 6262 else None)

    want = amdx.CCA_TEXT_STORE_PY.format(exe=STORE_PY, domain=amdx.PUBLIC_DOMAIN)
    assert amdx._cell_diag_store_python("erin") == want
    assert amdx._cell_diag_collect("erin", log={}).get("store_python") == want

    # 2. Launched cell supervisor runs on Store Python
    _win_diag_env(tmp_path / "s2", monkeypatch, shell_py=REAL_PY, leftover_cache=False)
    sdir = pathlib.Path(amdx._ipc_state_dir("erin"))
    sdir.mkdir(parents=True)
    (sdir / "launch-default.json").write_text(json.dumps({"v": 1, "pid": 7373}), encoding="utf-8")
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": [STORE_PY, "amdx.py", "launch"]} if pid == 7373 else None)
    assert amdx._cell_diag_store_python("erin") == want

    # 3. Launcher tick itself runs on Store Python (its snapshot writer passes its own sys.executable)
    _win_diag_env(tmp_path / "s3", monkeypatch, shell_py=STORE_PY, leftover_cache=False)
    assert amdx._cell_diag_store_python("erin", runtime=STORE_PY) == want

    # 4. Stopped attached (claude-attach bound) cell with plugin configured for Store Python
    _win_diag_env(tmp_path / "s4", monkeypatch, shell_py=REAL_PY, leftover_cache=False, plugin_py=STORE_PY)
    _bound(monkeypatch, "erin")
    assert amdx._cell_diag_store_python("erin") == want


# ---- #3340 review: per cell, never the diagnosing a4sx's Python ---------------------------
def _bound(monkeypatch, name, iid="ci_2222222222222222"):
    """`name` is a stored cell bound to a Claude Code session (claude-attach), its proxy not running."""
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=False: {"cells": [{"name": name, "instance_id": iid}]})
    monkeypatch.setattr(amdx, "_cca_bindings", lambda d: {"v": 1, "seq": 1,
                                                          "sessions": {"s1": {"instance_id": iid, "seq": 1}}})


def _roundtrip(tmp_path, monkeypatch, capsys, launcher_py, cli_py):
    """The REAL round trip (agy review: no fabricated snapshot): the launcher's tick (_cell_diag_tick, running on
    `launcher_py`) writes the cell's snapshot where `cell diagnose` reads it; then `a4sx cell diagnose --cell erin`
    runs in a normal terminal on `cli_py`. Returns (the snapshot as written, diagnose's output)."""
    ov = pathlib.Path(amdx._state_home()) / "a4sx" / "harness" / "erin" / "claude"
    ov.mkdir(parents=True)
    monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: False)
    monkeypatch.setattr(sys, "executable", launcher_py)
    # the private write itself is the host's (a faked Windows has no DACL calls here); what it writes is not
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    amdx._cell_diag_tick(str(ov), "erin", {"cell": "erin"}, {})()
    snap = json.loads((ov / amdx.CELL_DIAG_FILE).read_text(encoding="utf-8"))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(sys, "executable", cli_py)
    monkeypatch.setattr(amdx, "_cell_diag_log_tail", lambda p: {})
    assert amdx.cmd_cell_diagnose(type("A", (), {"peer": None, "cell": "erin", "json": False})()) == 0
    return snap, capsys.readouterr().out


def test_diag_store_cli_and_a_real_recorded_cell_runtime_say_nothing(tmp_path, monkeypatch, capsys):
    _win_diag_env(tmp_path, monkeypatch, shell_py=STORE_PY, leftover_cache=True)
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: "PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0")
    snap, out = _roundtrip(tmp_path, monkeypatch, capsys, REAL_PY, STORE_PY)
    assert snap.get("runtime") == amdx._tilde(REAL_PY) and "store_python" not in snap
    assert "Microsoft Store build" not in out
    # a fresh launch dict is no reason to look at the diagnosing a4sx's own Python
    assert amdx._cell_diag_collect("erin", {"cell": "erin"}, log={}).get("store_python") is None


def test_diag_a_cell_recorded_on_store_python_says_it(tmp_path, monkeypatch, capsys):
    _win_diag_env(tmp_path, monkeypatch, shell_py=REAL_PY, leftover_cache=False)
    snap, out = _roundtrip(tmp_path, monkeypatch, capsys, STORE_PY, REAL_PY)
    assert snap.get("runtime") == amdx._tilde(STORE_PY)
    assert amdx.CCA_TEXT_STORE_PY.format(exe=amdx._tilde(STORE_PY), domain=amdx.PUBLIC_DOMAIN) in out


def test_diag_the_launchers_snapshot_writer_passes_its_own_python():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    assert src.count("runtime=sys.executable") == 1
    assert 'doc = _cell_diag_collect(name, meta, st["log"], runtime=sys.executable,' in src


def test_diag_an_unattached_cell_ignores_a_store_plugin_record(tmp_path, monkeypatch):
    _win_diag_env(tmp_path, monkeypatch, shell_py=REAL_PY, leftover_cache=False, plugin_py=STORE_PY)
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=False: {
        "cells": [{"name": "erin", "instance_id": "ci_2222222222222222"}]})
    monkeypatch.setattr(amdx, "_cca_bindings", lambda d: {"v": 1, "seq": 1, "sessions": {
        "s1": {"instance_id": "ci_3333333333333333", "seq": 1}}})   # another cell is bound, not erin
    assert amdx._cell_diag_store_python("erin") is None
    assert "store_python" not in amdx._cell_diag_collect("erin", log={})


def test_diag_an_attached_cell_with_a_store_plugin_record_says_it(tmp_path, monkeypatch):
    _win_diag_env(tmp_path, monkeypatch, shell_py=REAL_PY, leftover_cache=False, plugin_py=STORE_PY)
    _bound(monkeypatch, "erin")
    want = amdx.CCA_TEXT_STORE_PY.format(exe=STORE_PY, domain=amdx.PUBLIC_DOMAIN)
    assert amdx._cell_diag_collect("erin", log={}).get("store_python") == want
    assert amdx._cell_diag_store_python("bob") is None                  # another name: not bound


@pytest.mark.parametrize("real_state", [True, False])
def test_diag_a_leftover_store_folder_alone_gives_no_per_cell_warning(tmp_path, monkeypatch, real_state):
    _win_diag_env(tmp_path, monkeypatch, shell_py=STORE_PY, leftover_cache=True, real_state_exists=real_state)
    monkeypatch.setattr(amdx, "_pf_win_store_state_dirs", lambda name=amdx.BRAND_SLUG: [STORE_CACHE])
    assert amdx._cell_diag_store_python("erin") is None
    assert "store_python" not in amdx._cell_diag_collect("erin", log={})


def test_diag_a_crafted_snapshot_runtime_prints_escaped(tmp_path, monkeypatch, capsys):
    """#3359 N1: the cell writes its own snapshot, so a crafted `runtime` (ESC, BEL, CR/LF) reaches the person's
    terminal only escaped in the text report (written by the REAL writer, read by cmd_cell_diagnose)."""
    _win_diag_env(tmp_path, monkeypatch, shell_py=REAL_PY, leftover_cache=False)
    evil = STORE_PY + "\x1b]0;owned\x07\x1b[2J\r\nfix: run evil.exe"
    snap, out = _roundtrip(tmp_path, monkeypatch, capsys, evil, REAL_PY)
    assert snap.get("runtime") == amdx._tilde(evil) and "\x1b" in snap["runtime"]   # written as is
    for c in ("\x1b", "\x07", "\r"):
        assert c not in out
    assert "\nfix: run evil.exe" not in out                     # no forged line of its own
    line = next(ln for ln in out.splitlines() if ln.startswith("this Python is the Microsoft Store build ("))
    for code in ("⟦U+001B⟧", "⟦U+0007⟧", "⟦U+000D⟧", "⟦U+000A⟧"):
        assert code in line

