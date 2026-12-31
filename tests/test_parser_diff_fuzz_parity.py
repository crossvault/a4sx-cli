"""Differential fuzz parity & hardening tests for Python parsers."""
from __future__ import annotations

import json
import pathlib
from types import SimpleNamespace

import pytest

import cli.amdx as amdx
import cli.ipc_proxy as ipc

FIXTURE_PATH = pathlib.Path(__file__).resolve().parent / "fixtures" / "parser_diff_fuzz_parity.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
NOW_UNIX = float(FIXTURE["now_unix"])


@pytest.mark.parametrize("case", FIXTURE["x500_cases"], ids=lambda c: c["name"])
def test_x500_rdn_and_anthropic_pin_parity(case):
    rdns = amdx._cca_target_parse_x500_rdns(case["subject"])
    assert (rdns is not None) is case["rdns_ok"], case["name"]
    assert amdx._cca_target_win_subject_is_anthropic(case["subject"]) is case["is_anthropic"], case["name"]


@pytest.mark.parametrize("subject,want", [
    ("CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=DE", True),
    ("CN=Johanne\u017f Schindelin, O=Johanne\u017f Schindelin, L=Bruehl, C=DE", False),
    ("CN=Johanne\u00df Schindelin", False),
    ("CN=Johannes Schindelin\u001f", False),
    ("\u001cCN=Johannes Schindelin", False),
    ("CN=\u00a0Johannes Schindelin", False),
    ("CN=Johannes \u0421chindelin", False),   # Cyrillic Es
    ("CN=Johannes Schindelin\r\n", False),
    ("CN=Johannes Schindelin\u007f", False),
])
def test_deploy_signer_ok_ascii_exact_and_no_c0(subject, want):
    git_issuer = "CN=Microsoft ID Verified CS EOC CA 03, O=Microsoft Corporation, C=US"
    assert amdx._deploy_signer_ok("Valid", subject, amdx.DEPLOY_GIT_SIGNER, issuer=git_issuer) is want


@pytest.mark.parametrize("bad_harness", FIXTURE["harness_reject"])
def test_cell_attach_target_rejects_c0_and_non_ascii_harness(bad_harness, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    monkeypatch.delenv("A4SX_CELL", raising=False)
    args = SimpleNamespace(harness=bad_harness, target_pid="1234", target_session=None, json=True)
    rc = amdx._cell_attach_target_run(args, None, None, None)
    assert rc != 0
    out = capsys.readouterr().out
    assert amdx.CELL_ATTACH_TEXT_BAD_HARNESS in out


@pytest.mark.parametrize("case", FIXTURE["retry_after_cases"], ids=lambda c: c["name"])
def test_mesh_retry_after_parity(case):
    got = ipc.mesh_retry_after(case["input"], now=NOW_UNIX)
    if case["want_ok"]:
        assert got == case["want_seconds"], case["name"]
    else:
        assert got is None, case["name"]


@pytest.mark.parametrize("case", FIXTURE["retry_after_cases"], ids=lambda c: c["name"])
def test_amdx_retry_after_s_parity(case):
    got = amdx._retry_after_s(case["input"], now=NOW_UNIX)
    if case["want_ok"]:
        assert got is not None and got >= 0.0, case["name"]
    else:
        assert got is None, case["name"]
