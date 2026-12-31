"""Regression tests for E4 Go/Python CLI plain-words error parity."""
from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))

import amdx  # noqa: E402


def test_mesh_err_offline_does_not_print_http_0(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "registry.example")
    rc = amdx._mesh_err(0, None, "list meshes")
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "HTTP 0" not in captured.err
    assert "can't be reached" in captured.err
    assert "Nothing was changed" in captured.err


def test_mesh_err_not_server_omits_raw_server_error_prefix(capsys):
    body = {"error": {"code": "server_error", "message": amdx.HTTP_TEXT_NOT_SERVER}}
    rc = amdx._mesh_err(0, body, "list meshes")
    assert rc == 1
    captured = capsys.readouterr()
    assert "failed: server_error:" not in captured.err
    assert "couldn't list meshes:" in captured.err
    assert amdx.HTTP_TEXT_NOT_SERVER in captured.err


def test_mesh_err_response_too_large_includes_code(capsys):
    body = {"error": {"code": "response_too_large", "message": amdx.HTTP_TEXT_TOO_LARGE}}
    rc = amdx._mesh_err(0, body, "list meshes")
    assert rc == 1
    captured = capsys.readouterr()
    assert f"response_too_large: {amdx.HTTP_TEXT_TOO_LARGE}" in captured.err


def test_json_server_refusal_response_too_large_is_not_offline():
    body = {"error": {"code": "response_too_large", "message": amdx.HTTP_TEXT_TOO_LARGE}}
    ref = amdx._json_server_refusal("reading", "registry.example", 0, body)
    assert ref.code == "response_too_large"
    assert ref.message == amdx.HTTP_TEXT_TOO_LARGE


def test_fetch_why_recommends_cell_status_not_top_level_status():
    msg = amdx._fetch_why(503, {"error": {"code": "service_unavailable"}})
    assert f"`{amdx.PROG} cell status`" in msg
    assert f"`{amdx.PROG} status`" not in msg
