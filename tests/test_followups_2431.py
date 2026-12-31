"""Regression tests for #2431 (items 1-5)."""
from __future__ import annotations

import importlib.util
import pathlib
import threading
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def ipc():
    return _load("ipc_proxy_2431", ROOT / "cli" / "ipc_proxy.py")


@pytest.fixture(scope="module")
def amdx():
    return _load("amdx_2431", ROOT / "cli" / "amdx.py")


def test_sender_notice_refuses_info_ids(ipc, tmp_path):
    p = object.__new__(ipc.Proxy)
    p.lock = threading.Lock()
    p.sender_dir = str(tmp_path)
    p.sender_pending = {}
    p.send_answers = {}
    p._answer_send_notice = lambda *a, **k: False
    p.event = lambda *a, **k: None
    assert p.sender_notice("bob", "nid-1", "[a4sx ipc-proxy notice] hi", "info-123") is False
    assert list(tmp_path.iterdir()) == []


def test_relay_link_cap_notice_is_quiet_once_per_day_and_waits_for_harness(ipc):
    calls = []
    q_written = []
    host = object.__new__(ipc.Proxy)
    host.harness_present = False
    host.mesh_noticed = {}
    host.note_sock = None
    host.conf = {}
    host.quiet_notice = lambda key, text: (q_written.append((key, text)), True)[1]
    host.event = lambda *a, **k: None
    orig_mln = host.mesh_local_notice

    def spy_mln(key, text, sock=None, label="a4sx mesh (proxy notice)", quiet=True):
        calls.append((key, quiet))
        return orig_mln(key, text, sock=sock, label=label, quiet=quiet)

    host.mesh_local_notice = spy_mln

    m = object.__new__(ipc.MeshMode)
    m.host = host
    m.relay_refused_said = {}
    rec = {"name": "bob", "instance_id": "ins_" + "b" * 32}

    # No harness attached: flag must NOT be consumed yet.
    m.relay_link_refused(rec, "relay_link_limit")
    assert "relay_link_limit" not in m.relay_refused_said
    assert q_written == []

    # Once harness attaches: quiet notice is written once and daily flag is set.
    host.harness_present = True
    m.relay_link_refused(rec, "relay_link_limit")
    m.relay_link_refused(rec, "relay_link_limit")  # second call same day is silent
    assert calls[-1] == ("relay-cap:relay_link_limit", True)
    assert len(q_written) == 1
    assert "relay_link_limit" in m.relay_refused_said


def test_ahp_consent_check_reads_config_once(amdx, monkeypatch):
    reads = {"n": 0}
    fake_cfg = {"a": 1}

    def fake_ctx():
        reads["n"] += 1
        return {"reduced": True, "unknown": False, "cfg": fake_cfg}

    monkeypatch.setattr(amdx, "_ahp_consent_ctx", fake_ctx)
    monkeypatch.setattr(amdx, "_load_config", lambda *a, **k: pytest.fail("_load_config called directly"))
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=False: {"cells": [{"instance_id": "ins_1", "path": "/k"}]})
    monkeypatch.setattr(amdx, "_cell_consent_state", lambda path, row, ctx=None: "needed" if ctx and ctx["cfg"] is fake_cfg else "accepted")
    monkeypatch.setattr(amdx, "_cell_consent_ref", lambda path, row: {"name": "alice"})
    monkeypatch.setattr(amdx, "_mesh_stored_credentials", lambda cfg, allow_key=None: [])
    monkeypatch.setattr(amdx, "_cell_consent_no_tty_text", lambda ref, creds: "need yes: changed")
    res = amdx._ahp_consent_check({"instance_id": "ins_1"}, {})
    assert res == {"detail": "need yes: changed"}
    assert reads["n"] == 1


def test_cell_consent_post_early_path_skips_ask_again_line(amdx, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_cell_consent_ref", lambda key, live=None: {"name": "alice", "instance_id": "ins_" + "a" * 32, "base": "https://x", "mesh_id": "msh_" + "b" * 32})
    monkeypatch.setattr(amdx, "_cell_router_probe", lambda cell: ("known", "ws1"))
    monkeypatch.setattr(amdx, "_cell_consent_router_change", lambda rec, router: "workspace")
    monkeypatch.setattr(amdx, "_cell_consent_can_ask", lambda a: True)
    monkeypatch.setattr(amdx, "_cell_consent_record", lambda ref: {"items": []})
    monkeypatch.setattr(amdx, "_cell_consent_items_match", lambda creds, items: True)
    monkeypatch.setattr(amdx, "_cell_consent_changes", lambda old, creds: pytest.fail("early path must not call _cell_consent_changes"))
    monkeypatch.setattr(amdx, "_cell_consent_save", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_cell_consent_ask", lambda *a, **k: pytest.fail("early path must not ask again"))
    monkeypatch.setattr(amdx, "_cell_consent_print_start_warning", lambda *a, **k: None, raising=False)
    a = types.SimpleNamespace(
        mesh_consent="ask",
        mesh_cell={"name": "alice", "key": "/k"},
        mesh_sel={"tier": "reduced"},
        mesh_consent_creds=[],
        mesh_consent_said_yes=True,
        mesh_cell_minted=False,
        mesh_consent_rec=None,
    )
    amdx._cell_consent_post(a, None, None)
    err = capsys.readouterr().err
    assert "asks again" not in err
