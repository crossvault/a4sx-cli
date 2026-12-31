"""Unit tests for Claude Code plugin peer_details formatting parity (G8)."""

import importlib.util
import pathlib


def _load_amdx():
    repo = pathlib.Path(__file__).resolve().parents[1]
    path = repo / "cli" / "amdx.py"
    spec = importlib.util.spec_from_file_location("a4sx_amdx_g8_test", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_cca_format_peer_line_parity():
    amdx = _load_amdx()
    fn = amdx._cca_format_peer_line

    assert fn("legacy-nil", None) == "legacy-nil"
    assert fn("empty-detail", {}) == "empty-detail"
    assert (
        fn(
            "db-specialist",
            {"name": "db-specialist", "online": True, "connected": True, "presence": "online", "kind": "agent", "role": "member"},
        )
        == "db-specialist (online, member)"
    )
    assert (
        fn(
            "web-ui",
            {"name": "web-ui", "online": True, "connected": True, "presence": "online", "kind": "browser", "own": True},
        )
        == "web-ui (online, browser, own)"
    )
    assert (
        fn(
            "bob",
            {"name": "bob", "online": False, "presence": "away", "kind": "agent", "role": "admin", "own": False, "person": "person:abcd1234"},
        )
        == "bob (away, admin, other, person:abcd1234)"
    )
    assert fn("fallback-online-bool", {"online": False}) == "fallback-online-bool (offline)"
