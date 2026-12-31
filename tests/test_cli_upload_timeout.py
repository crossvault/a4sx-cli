"""A push's read timeout scales with the upload: the server answers only after receiving, scrubbing
and storing the whole session, so a fixed 120 s timed out on ~145 MB sessions although they landed."""
from __future__ import annotations

from tests._builders import load_python_module
from pathlib import Path

CLI_FILE = Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_upload_timeout", cache=False)

MB = 1024 * 1024


def test_small_uploads_keep_the_default(monkeypatch):
    monkeypatch.delenv("A4SX_UPLOAD_TIMEOUT_S", raising=False)
    monkeypatch.delenv("AMDX_UPLOAD_TIMEOUT_S", raising=False)
    assert amdx._upload_timeout(0) == 120
    assert amdx._upload_timeout(100 * 1024) == 120


def test_large_uploads_get_time_proportional_to_size(monkeypatch):
    monkeypatch.delenv("A4SX_UPLOAD_TIMEOUT_S", raising=False)
    monkeypatch.delenv("AMDX_UPLOAD_TIMEOUT_S", raising=False)
    assert amdx._upload_timeout(145 * MB) == 120 + 290
    assert amdx._upload_timeout(145 * MB) > amdx._upload_timeout(10 * MB)


def test_env_override_wins_and_bad_values_are_ignored(monkeypatch):
    monkeypatch.setenv("A4SX_UPLOAD_TIMEOUT_S", "900")
    assert amdx._upload_timeout(1) == 900
    monkeypatch.setenv("A4SX_UPLOAD_TIMEOUT_S", "nope")
    monkeypatch.delenv("AMDX_UPLOAD_TIMEOUT_S", raising=False)
    assert amdx._upload_timeout(1) == 120
    monkeypatch.delenv("A4SX_UPLOAD_TIMEOUT_S")
    monkeypatch.setenv("AMDX_UPLOAD_TIMEOUT_S", "300")
    assert amdx._upload_timeout(1) == 120   # AMDX_ no longer read


def test_both_push_calls_pass_a_scaled_timeout():
    src = CLI_FILE.read_text()
    assert src.count('"/library/push" + qs') == 1            # the one upload helper, _push_upload
    assert src.count("_push_upload(base, token, qs, ") == 2  # used by both push and craft
    assert "timeout = _upload_timeout(len(blob))" in src


def test_timeout_is_capped_and_odd_digits_do_not_crash(monkeypatch):
    monkeypatch.delenv("A4SX_UPLOAD_TIMEOUT_S", raising=False)
    monkeypatch.delenv("AMDX_UPLOAD_TIMEOUT_S", raising=False)
    assert amdx._upload_timeout(10 * 1024 * MB) == amdx.UPLOAD_TIMEOUT_MAX_S == 1800
    monkeypatch.setenv("A4SX_UPLOAD_TIMEOUT_S", "\u00b2")      # isdigit() is True, int() raises
    assert amdx._upload_timeout(1) == 120


def test_override_edge_cases(monkeypatch):
    for bad in ("0", "-5", "", "  ", "abc"):
        monkeypatch.setenv("A4SX_UPLOAD_TIMEOUT_S", bad)
        monkeypatch.delenv("AMDX_UPLOAD_TIMEOUT_S", raising=False)
        assert amdx._upload_timeout(1) == 120, bad
    monkeypatch.setenv("A4SX_UPLOAD_TIMEOUT_S", "1000000000000000")      # 1e15 -> clamped, no OverflowError
    assert amdx._upload_timeout(1) == amdx.UPLOAD_TIMEOUT_OVERRIDE_MAX_S
    monkeypatch.setenv("A4SX_UPLOAD_TIMEOUT_S", "garbage")               # garbage A4SX_, retired AMDX_ ignored
    monkeypatch.setenv("AMDX_UPLOAD_TIMEOUT_S", "450")
    assert amdx._upload_timeout(1) == 120
