"""Regression tests for _SrLazyRe identity comparison in _sr_check_token (MUST #1)."""
from __future__ import annotations

import re
from pathlib import Path

from a4sx_shared import scrub_rules as sr
from cli import amdx


def test_sr_token_prev_identity_fires_without_random_body_check():
    """A match from _SR_TOKEN_PREV must hit the `m.re is _SR_TOKEN_PREV._rx` fast path
    and redact even when the body is non-random (which _sr_token_span(..., True) rejects)."""
    # Classic ghp_ token with a non-random 36-char all-lowercase body:
    # _SR_TOKEN_PREV accepts it with require_random=False, whereas require_random=True rejects it.
    tok = "ghp_" + ("a" * 36)
    for mod in (sr, amdx):
        m = mod._SR_TOKEN_PREV.match(tok)
        assert m is not None, f"{mod.__name__}._SR_TOKEN_PREV failed to match {tok!r}"
        assert m.re is mod._SR_TOKEN_PREV._rx
        assert m.re is not mod._SR_TOKEN_PREV  # _SrLazyRe wrapper is never identical to Pattern
        span = mod._sr_check_token(m)
        assert span == (0, len(tok)), f"{mod.__name__}._sr_check_token(m) returned {span!r}, expected (0, {len(tok)})"


def test_no_bare_identity_comparison_against_sr_lazy_re():
    """Ensure neither scrub_rules.py nor cli/amdx.py compares `is _SR_TOKEN` or `is _SR_TOKEN_PREV` directly."""
    bad_re = re.compile(r"\bis\s+(?:_SR_TOKEN|_SR_TOKEN_PREV)\b(?!\._rx\b)")
    root = Path(__file__).resolve().parent.parent
    for rel in ("a4sx_shared/scrub_rules.py", "cli/amdx.py"):
        text = (root / rel).read_text(encoding="utf-8")
        hits = bad_re.findall(text)
        assert not hits, f"{rel} has bare identity check against _SrLazyRe: {hits}"
