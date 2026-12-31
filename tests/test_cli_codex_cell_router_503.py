"""12-03 (#2640 review): a Codex cell whose mint answers 503 router_not_yet_available said "Turn the router on with
`a4sx profile --set use_router=true`" although use_router was on already. The 503 is its own case: no Claude Code
sign-in to fall back to, no use_router hint, the approved text (with the server's Retry-After, when it sent one, as
"about {n} minutes"), and nothing started. --upstream still wins, a Claude cell on the same 503 is unchanged, the 402
keeps its paid-workspace text, and a launch with no router at all keeps the old text."""
from __future__ import annotations

import email.utils
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _empty_xdg, _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import _cell_ns, _mint_route, _mints, _reply, run  # noqa: F401
from tests.test_cli_local_login_cells import local  # noqa: F401
from tests.test_cli_cell_local_default import NO_ROUTER, NOT_OPEN, newuser, _on_own_sign_in  # noqa: F401
from tests.test_cli_codex_cell_router_402 import PAID_TEXT, codex  # noqa: F401

FEW = ("a4sx: not started: the a4sx router for «reviewer» isn't available right now. Try again in a few minutes, or "
       "pass --upstream <url> with your own key. Nothing was started.")


def _about(n):
    return FEW.replace("in a few minutes", "in about a minute" if n == 1 else f"in about {n} minutes")


def _not_open_after(value):
    return (*NOT_OPEN, {"Retry-After": value})


def _launch_codex(reg, tmp_path, **kw):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_cell_ns(tmp_path, reg, harness="codex", mesh_reduced_isolation=True, **kw))
    return str(e.value)


def _nothing_started(reg):
    assert not reg.seen.get("ipc") and "argv" not in reg.seen and "proxy" not in reg.seen


def test_the_text_is_the_approved_one():
    assert amdx.CODEX_TEXT_CELL_ROUTER_NOT_AVAILABLE.format(cell="reviewer", when=amdx._retry_in_text(None)) == \
        FEW[len("a4sx: "):]


def test_a_codex_cell_on_a_503_without_retry_after_stops_with_the_text_and_starts_nothing(codex, tmp_path, capsys):
    reg = codex
    _store_cell()
    _mint_route(reg, NOT_OPEN)
    msg = _launch_codex(reg, tmp_path)
    assert msg == FEW
    assert "use_router" not in msg and amdx.CODEX_TEXT_NO_LOCAL_LOGIN.format(prog=amdx.PROG) not in msg
    assert len(_mints(reg)) == 1
    _nothing_started(reg)
    assert "Claude Code runs on its own sign-in" not in out_of(capsys)


@pytest.mark.parametrize("value,n", [("90", 2), ("60", 1), ("0", 1), ("1", 1), ("601", 11)])
def test_a_retry_after_in_seconds_says_about_n_minutes(codex, tmp_path, value, n):
    reg = codex
    _store_cell()
    _mint_route(reg, _not_open_after(value))
    assert _launch_codex(reg, tmp_path) == _about(n)
    _nothing_started(reg)


def test_a_retry_after_as_an_http_date_says_about_n_minutes(codex, tmp_path):
    reg = codex
    _store_cell()
    _mint_route(reg, _not_open_after(email.utils.formatdate(amdx.time.time() + 150, usegmt=True)))
    assert _launch_codex(reg, tmp_path) in (_about(3), _about(2))   # 150 s, less the second boundary crossed
    _nothing_started(reg)


def test_an_unreadable_retry_after_is_a_few_minutes(codex, tmp_path):
    reg = codex
    _store_cell()
    _mint_route(reg, _not_open_after("soon"))
    assert _launch_codex(reg, tmp_path) == FEW


@pytest.mark.parametrize("value,secs", [("90", 90.0), (" 120 ", 120.0), ("-5", None), ("", None), (None, None),
                                        ("1.5", None), ("x" * 65, None),
                                        ("Thu, 03 Dec 2026 12:02:00 GMT", 120.0),
                                        ("Thu, 03 Dec 2026 11:00:00 GMT", 0.0)])
def test_retry_after_parsing(value, secs):
    now = email.utils.parsedate_to_datetime("Thu, 03 Dec 2026 12:00:00 GMT").timestamp()
    assert amdx._retry_after_s(value, now=now) == secs


def test_an_explicit_upstream_is_unaffected_by_the_503(codex, tmp_path, monkeypatch, capsys):
    """--upstream on the same 503: the launch goes on to that upstream (stopped at the next step), not the text."""
    reg = codex
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-own-key")
    _store_cell()
    _mint_route(reg, _not_open_after("90"))

    class Reached(Exception):
        pass

    def stop(*a, **k):
        raise Reached
    monkeypatch.setattr(amdx, "_launch_local_login", stop)
    monkeypatch.setattr(amdx, "_ipc_preflight", stop)
    with pytest.raises(Reached):
        amdx.cmd_launch(_cell_ns(tmp_path, reg, harness="codex", mesh_reduced_isolation=True,
                                 upstream="https://up.example"))
    out = out_of(capsys)
    assert "isn't available right now" not in out and "--upstream https://up.example" in out


def test_a_claude_cell_on_the_same_503_is_unchanged(newuser, tmp_path, capsys):
    reg = newuser
    _store_cell()
    _mint_route(reg, _not_open_after("90"))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    _on_own_sign_in(reg)
    out = out_of(capsys)
    assert "the a4sx router isn't open for your account yet" in out and "isn't available right now" not in out


def test_the_402_still_says_it_needs_a_paid_workspace(codex, tmp_path):
    reg = codex
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    assert _launch_codex(reg, tmp_path) == PAID_TEXT


# a launch with no router at all (neither a 402 nor a 503) keeps the old text: test_cli_codex_launch_2463.py
# test_claude_codes_own_sign_in_is_refused_for_codex_with_the_fix (part of this fix's gate)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))


def test_one_minute_is_singular_and_an_absurd_wait_is_a_few_minutes():
    """#2647 review nits 1+2: "in about a minute" for n = 1; a Retry-After over a day isn't believed."""
    assert amdx._retry_in_text(0) == amdx._retry_in_text(60) == "in about a minute"
    assert amdx._retry_in_text(61) == "in about 2 minutes"
    assert amdx._retry_in_text(24 * 3600) == "in about 1440 minutes"
    assert amdx._retry_in_text(24 * 3600 + 60) == amdx._retry_in_text(9999999999) == "in a few minutes"
