"""Tests for T4 Step 5 (7a): post-update go-back command hint in cli/amdx.py."""
from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import re
import time
import types

import pytest
from tests._builders import load_python_module

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_update_goback_hint", cache=False)

KID = "a4sx-cli-release-goback-unit"
SIB = b"#!/usr/bin/env python3\nprint('ipc proxy')\n"
SIB_SHA = hashlib.sha256(SIB).hexdigest()
EXACT_HINT_101 = "To go back: a4sx update --version 1.0.1 --allow-downgrade"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(k) -> dict:
    pub = k.public_key().public_numbers()
    i2b = lambda i: _b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))  # noqa: E731
    return {"kty": "RSA", "alg": "RS256", "n": i2b(pub.n), "e": i2b(pub.e), "test": False}


def _sign(k, manifest: bytes) -> bytes:
    return (_b64u(k.sign(amdx.release_signing_input(manifest), padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()


def _cli(version: str) -> bytes:
    return f'__version__ = "{version}"\nIPC_PROXY_SHA = "{SIB_SHA}"\n'.encode()


def _manifest(cli: bytes, version: str) -> bytes:
    m = {
        "version": version,
        "files": {"amdx.py": hashlib.sha256(cli).hexdigest(), "ipc_proxy.py": SIB_SHA},
        "ipc_proxy_sha": SIB_SHA,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "key_id": KID,
        "alg": "RS256",
    }
    return amdx.release_manifest_canonical(m)


def _setup_update(tmp_path, monkeypatch, key, *, cur_ver: str, new_ver: str):
    state_root = tmp_path / "state"
    state_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_root))
    monkeypatch.delenv("A4SX_STATE_DIR", raising=False)

    inst = tmp_path / "inst"
    inst.mkdir(parents=True, exist_ok=True)
    cli_path = inst / "a4sx.py"
    cli_path.write_bytes(_cli(cur_ver))

    new_cli = _cli(new_ver)
    man = _manifest(new_cli, new_ver)
    sig = _sign(key, man)

    routes = {
        "/cli/version": (200, json.dumps({"cli": new_ver}).encode()),
        f"/cli/{new_ver}/{amdx.CLI_NAME}.py": (200, new_cli),
        f"/cli/{new_ver}/amdx.py": (200, new_cli),
        f"/cli/{new_ver}/ipc_proxy.py": (200, SIB),
        f"/cli/{new_ver}/release.json": (200, man),
        f"/cli/{new_ver}/release.json.sig": (200, sig),
    }

    def fake_http(method, base, path, **kw):
        st, body = routes.get(path, (404, b""))
        if kw.get("raw"):
            return st, body
        return st, (json.loads(body.decode()) if st == 200 and body else None)

    monkeypatch.setattr(amdx, "__file__", str(cli_path))
    monkeypatch.setattr(amdx, "__version__", cur_ver)
    monkeypatch.setattr(amdx, "_cli_in_source_checkout", lambda: False)
    monkeypatch.setattr(amdx, "_frozen", lambda: False)
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key)})
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", True)
    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx, "_runtime_update", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_own_rights_update", lambda: None)
    monkeypatch.setattr(amdx, "_win_launcher_fix", lambda: "")
    monkeypatch.setattr(amdx, "_win_sh_launchers_ensure", lambda: False)
    return state_root


def _args(*, pin=None, allow=False, as_json=False):
    ns = types.SimpleNamespace(base=None, pin_version=pin, allow_downgrade=allow)
    if as_json:
        ns.json = True
    return ns


def test_goback_hint_normal_upgrade(tmp_path, monkeypatch, key, capsys):
    _setup_update(tmp_path, monkeypatch, key, cur_ver="1.0.1", new_ver="1.0.2")
    assert amdx.cmd_update(_args()) == 0
    lines = capsys.readouterr().out.splitlines()
    assert EXACT_HINT_101 in lines


def test_goback_hint_same_version_omitted(tmp_path, monkeypatch, key, capsys):
    _setup_update(tmp_path, monkeypatch, key, cur_ver="1.0.2", new_ver="1.0.2")
    assert amdx.cmd_update(_args()) == 0
    out = capsys.readouterr().out
    assert "To go back:" not in out


@pytest.mark.parametrize("prev_ver", ["", "   ", "dev", "1.0", "1.0.1-rc1"])
def test_goback_hint_missing_or_invalid_prev_omitted(tmp_path, monkeypatch, capsys, prev_ver):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.delenv("A4SX_STATE_DIR", raising=False)
    monkeypatch.setattr(amdx, "__version__", prev_ver)
    amdx._update_done_said("1.0.2", "/tmp/a4sx.py")
    out = capsys.readouterr().out
    assert "To go back:" not in out


def test_goback_hint_omitted_when_prev_in_bad_versions_v1(tmp_path, monkeypatch, key, capsys):
    state_root = _setup_update(tmp_path, monkeypatch, key, cur_ver="1.0.1", new_ver="1.0.2")
    orch_dir = state_root / "a4sx" / "orchestrator"
    orch_dir.mkdir(parents=True, exist_ok=True)
    (orch_dir / "update-state.json").write_text(
        json.dumps(
            {
                "v": 1,
                "state": "idle",
                "bad_versions": [
                    {"version": "1.0.1", "reason": "self_check_failed", "marked_at": "2026-12-23T00:00:00Z"}
                ],
            }
        ),
        encoding="utf-8",
    )
    assert amdx.cmd_update(_args()) == 0
    out = capsys.readouterr().out
    assert "To go back:" not in out


def test_goback_hint_omitted_when_prev_in_bad_versions_v2_and_a4sx_state_dir(tmp_path, monkeypatch, key, capsys):
    _setup_update(tmp_path, monkeypatch, key, cur_ver="1.0.1", new_ver="1.0.2")
    custom_state = tmp_path / "custom-state"
    monkeypatch.setenv("A4SX_STATE_DIR", str(custom_state))
    orch_dir = custom_state / "a4sx" / "orchestrator"
    orch_dir.mkdir(parents=True, exist_ok=True)
    (orch_dir / "update-state-v2.json").write_text(
        json.dumps(
            {
                "v": 2,
                "state": "idle",
                "bad_versions": [
                    {"version": "1.0.1", "reason": "crash_loop", "marked_at": "2026-12-23T00:00:00Z"}
                ],
            }
        ),
        encoding="utf-8",
    )
    assert amdx.cmd_update(_args()) == 0
    out = capsys.readouterr().out
    assert "To go back:" not in out


def test_goback_hint_fail_open_on_corrupt_journal(tmp_path, monkeypatch, key, capsys):
    state_root = _setup_update(tmp_path, monkeypatch, key, cur_ver="1.0.1", new_ver="1.0.2")
    orch_dir = state_root / "a4sx" / "orchestrator"
    orch_dir.mkdir(parents=True, exist_ok=True)
    (orch_dir / "update-state.json").write_text("{not valid json", encoding="utf-8")
    assert amdx.cmd_update(_args()) == 0
    lines = capsys.readouterr().out.splitlines()
    assert EXACT_HINT_101 in lines


def test_goback_hint_json_mode_keeps_stdout_clean(tmp_path, monkeypatch, key, capsys):
    _setup_update(tmp_path, monkeypatch, key, cur_ver="1.0.1", new_ver="1.0.2")
    assert amdx.cmd_update(_args(as_json=True)) == 0
    out = capsys.readouterr().out
    assert out == ""
    assert "To go back:" not in out
