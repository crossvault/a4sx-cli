"""#3314: the plugin's SessionStart hook and `cc-plugin watch` say CCA_TEXT_REMOVED when they find
their bound cell removed. The registry is asked only when the proxy stopped on a refusal of the cell's key or of
the cell (review B1: its own code, or the one its peer view keeps), within CELL_REMOVED_CHECK_HOOK_S in the hook; a
LibreSSL or network stop, a healthy mesh and a plain proxy-down ask nothing. The watch then says the line alone
(review N2)."""
from __future__ import annotations

import threading
import time

from tests.test_cc_attach_hooks_mcp import (CLAUDE, CONTEXT, ENTRY, IID, _start_hook, _status_says, amdx,  # noqa: F401
                                            bind_here, cca, run_watch, state_for, stream, wait)

LINE = amdx.CCA_TEXT_REMOVED.format(cell="erin", mesh="team", cmd=f"{amdx.CLI_NAME} cell attach --mesh msh_m1 --json")
WHY = "the registry refused this cell"
LIBRESSL = "openssl can't make Ed25519 signatures (LibreSSL 3.3.6); install openssl@3"


def _removed(monkeypatch, gone: bool, code="instance_revoked"):
    asked = []
    monkeypatch.setattr(amdx, "_mesh_cells_list",
                        lambda write=True: {"default": None, "cells": [dict(ENTRY, path="/k/erin.key")]})
    monkeypatch.setattr(amdx, "_cell_removed_by_registry", lambda p, i, m, budget=5.0: asked.append(
        (p, i, m, budget)) or gone)
    monkeypatch.setattr(amdx, "_cell_mesh_stopped", lambda c: code)   # the proxy's peer view's stop code
    return asked


def test_the_hook_says_the_line_for_a_removed_bound_cell(cca, monkeypatch, capsys):
    asked = _removed(monkeypatch, True)
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True, "mesh": "stopped", "mesh_why": WHY}))
    rc, out = _start_hook(monkeypatch, capsys)
    assert rc == 0 and out == CONTEXT + LINE + "\n"
    assert asked == [("/k/erin.key", IID, "msh_m1", amdx.CELL_REMOVED_CHECK_HOOK_S)]


def test_the_hook_takes_the_proxys_own_code_too(cca, monkeypatch, capsys):
    asked = _removed(monkeypatch, True, code=None)
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True, "mesh": "stopped",
                                          "mesh_why": "auth_invalid"}))
    assert _start_hook(monkeypatch, capsys) == (0, CONTEXT + LINE + "\n") and len(asked) == 1


def test_the_hook_keeps_mesh_stopped_when_the_cell_is_not_removed(cca, monkeypatch, capsys):
    _removed(monkeypatch, False)
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True, "mesh": "stopped", "mesh_why": WHY}))
    rc, out = _start_hook(monkeypatch, capsys)
    assert out == CONTEXT + amdx.CCA_TEXT_MESH_STOPPED.format(cell="erin", why=WHY) + "\n"


def test_a_libressl_or_network_stop_asks_no_registry(cca, monkeypatch, capsys):
    asked = _removed(monkeypatch, True, code=None)
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True, "mesh": "stopped", "mesh_why": LIBRESSL}))
    rc, out = _start_hook(monkeypatch, capsys)
    assert out == CONTEXT + amdx.CCA_TEXT_MESH_STOPPED.format(cell="erin", why=LIBRESSL) + "\n" and asked == []


def test_the_hook_with_a_healthy_mesh_asks_no_registry(cca, monkeypatch, capsys):
    asked = _removed(monkeypatch, True)
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": True, "mesh": "up", "mesh_why": None}))
    assert _start_hook(monkeypatch, capsys) == (0, CONTEXT) and asked == []


def test_a_slow_registry_keeps_the_hook_within_its_budget_and_its_lines(cca, monkeypatch, capsys):
    """review B1: both calls share CELL_REMOVED_CHECK_HOOK_S; a timeout is no answer; the hook still says its
    context, the mesh-stopped line and the watch line."""
    monkeypatch.setattr(amdx, "_mesh_cells_list",
                        lambda write=True: {"default": None, "cells": [dict(ENTRY, path="/k/erin.key")]})
    monkeypatch.setattr(amdx, "_cell_mesh_stopped", lambda c: "auth_invalid")
    monkeypatch.setattr(amdx, "_mesh_cell_base_check", lambda p: "reg.example")
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda *a, **k: "ge_read_x")
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda *a, **k: "reg.example")
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "ge_sess_x")
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "reg.example")
    timeouts = []

    def http(method, base, path, token=None, timeout=None, **kw):   # a registry that answers slowly, then hangs
        timeouts.append(timeout)
        if len(timeouts) == 1:
            threading.Event().wait(1.5)
            return 401, {"error": {"code": "auth_invalid"}}
        threading.Event().wait(timeout)
        return 0, None
    monkeypatch.setattr(amdx, "_http", http)
    bind_here(cca)
    _status_says(monkeypatch, cca, (200, {"bound": True, "watching": False, "mesh": "stopped", "mesh_why": WHY}))
    t0 = time.monotonic()
    rc, out = _start_hook(monkeypatch, capsys)
    took = time.monotonic() - t0
    assert rc == 0 and took < amdx.CELL_REMOVED_CHECK_HOOK_S + 1.0
    assert timeouts[0] == amdx.CELL_REMOVED_CHECK_HOOK_S and timeouts[1] <= amdx.CELL_REMOVED_CHECK_HOOK_S - 1.4
    assert out == (CONTEXT + amdx.CCA_TEXT_MESH_STOPPED.format(cell="erin", why=WHY) + "\n"
                   + amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"]) + "\n")


def test_watch_with_its_proxy_down_starts_it_and_asks_no_registry(cca, monkeypatch):
    asked = _removed(monkeypatch, True)
    started = []
    monkeypatch.setattr(amdx, "_cell_attach_start_proxy", lambda e: started.append(e["instance_id"]), raising=False)
    bind_here(cca)
    out, t, res = run_watch(monkeypatch)
    assert wait(lambda: started == [IID])
    assert asked == [] and out.getvalue() == ""
    del cca.procs[CLAUDE]
    assert wait(lambda: not t.is_alive())


def test_watch_says_only_the_line_when_the_connected_proxys_cell_was_removed(cca, monkeypatch, stream):
    _removed(monkeypatch, True)
    fs = stream({"mesh": "stopped", "mesh_why": WHY})
    bind_here(cca)
    state_for(cca, fs.port)
    out, t, res = run_watch(monkeypatch)
    assert wait(lambda: len(out.lines()) == 1)
    time.sleep(0.3)
    # Batch 1 (#3309 §41.I.2): every watch line is shorter than CCA_WATCH_LINE_MAX; LINE is longer, so the watch
    # says the pointer alone, once (no connected line, no mesh-stopped line)
    assert amdx._cca_line_len({"type": "a4sx.status", "authority": "a4sx", "text": LINE}) >= amdx.CCA_WATCH_LINE_MAX
    assert [ln["text"] for ln in out.lines()] == [amdx.CCA_TEXT_DETAILS]
    del cca.procs[CLAUDE]
    fs.end()
    assert wait(lambda: not t.is_alive())


def test_watch_with_a_network_stop_asks_no_registry(cca, monkeypatch, stream):
    asked = _removed(monkeypatch, True, code=None)
    fs = stream({"mesh": "stopped", "mesh_why": LIBRESSL})
    bind_here(cca)
    state_for(cca, fs.port)
    out, t, res = run_watch(monkeypatch)
    assert wait(lambda: len(out.lines()) == 2)
    assert [ln["text"] for ln in out.lines()] == [amdx.CCA_TEXT_W_CONNECTED.format(cell="erin"),
                                                  amdx.CCA_TEXT_DETAILS]   # #3309 §41.I.2: the long line's pointer
    assert asked == []
    del cca.procs[CLAUDE]
    fs.end()
    assert wait(lambda: not t.is_alive())


# ---- the `status` MCP tool: the watch's "Details: a4sx_mesh status" for a removed cell
# leads here, so `status` says CCA_TEXT_REMOVED then; asked on the same refusal signal, within the hook's deadline -----
def _proxy_says(monkeypatch, cca, status: dict):
    state_for(cca, 1)
    asked = []

    def http(st, method, path, body=None, host=None, timeout=5.0, info=None):
        asked.append(path)
        return (200, {"peers": []}) if path.split("?", 1)[0] == "/v1/peers" else (200, status)
    monkeypatch.setattr(amdx, "_cca_http", http)
    return asked


def test_status_says_the_line_for_a_removed_bound_cell(cca, monkeypatch):
    asked = _removed(monkeypatch, True)
    bind_here(cca)
    _proxy_says(monkeypatch, cca, {"mesh": "stopped", "mesh_why": WHY})
    assert amdx._cca_tool("status", {}) == (LINE, True)
    assert asked == [("/k/erin.key", IID, "msh_m1", amdx.CELL_REMOVED_CHECK_HOOK_S)]


def test_status_keeps_mesh_stopped_for_a_refusal_of_a_cell_not_removed(cca, monkeypatch):
    asked = _removed(monkeypatch, False)
    bind_here(cca)
    _proxy_says(monkeypatch, cca, {"mesh": "stopped", "mesh_why": WHY})
    assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_MESH_STOPPED.format(cell="erin", why=WHY), True)
    assert len(asked) == 1


def test_status_with_a_libressl_stop_asks_no_registry(cca, monkeypatch):
    asked = _removed(monkeypatch, True, code=None)
    bind_here(cca)
    _proxy_says(monkeypatch, cca, {"mesh": "stopped", "mesh_why": LIBRESSL})
    assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_MESH_STOPPED.format(cell="erin", why=LIBRESSL), True)
    assert asked == []


def test_status_of_a_healthy_mesh_asks_no_registry(cca, monkeypatch):
    asked = _removed(monkeypatch, True)
    bind_here(cca)
    _proxy_says(monkeypatch, cca, {"mesh": "up"})
    assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_M_STATUS_BOUND.format(cell="erin", mesh="team", n=0), False)
    assert asked == []
