"""The conformance harness itself: implementation selection (py | go | both), the Go binary lookup, the pair matrix
and the local envelope/notice parsers (they must not drift from what Claude Code and the proxy write)."""
from __future__ import annotations

import os
import stat
import sys

import pytest

from . import _impl
from ._proc import msg_tag, parse_envelope, unwrap


def test_default_is_py_only():
    assert _impl.selected({}) == ("py",)
    assert _impl.selected({_impl.IMPL_ENV: "go"}) == ("go",)
    assert _impl.selected({_impl.IMPL_ENV: "both"}) == ("py", "go")


def test_a_typo_is_a_usage_error_never_an_empty_run():
    with pytest.raises(ValueError, match="py, go or both"):
        _impl.selected({_impl.IMPL_ENV: "golang"})


def test_go_without_a_binary_is_skipped_with_the_reason(tmp_path):
    assert _impl.unavailable("go", {}) == "no Go ipc-proxy: set A4SX_IPC_PROXY_BIN to an executable build"
    f = tmp_path / "a4sx-ipc-proxy"
    f.write_text("#!/bin/sh\n")
    assert _impl.unavailable("go", {_impl.BIN_ENV: str(f)})            # not executable yet
    f.chmod(f.stat().st_mode | stat.S_IXUSR)
    assert _impl.unavailable("go", {_impl.BIN_ENV: str(f)}) is None
    assert _impl.proxy_cmd("go", {_impl.BIN_ENV: str(f)}) == [str(f)]
    with pytest.raises(RuntimeError):
        _impl.proxy_cmd("go", {})


def test_py_runs_this_checkouts_proxy_unless_pointed_elsewhere(tmp_path):
    assert _impl.proxy_cmd("py", {}) == [sys.executable, str(_impl.PY_PROXY)]
    other = tmp_path / "ipc_proxy.py"
    assert _impl.unavailable("py", {_impl.PY_ENV: str(other)}).endswith("is missing")
    other.write_text("")
    assert _impl.proxy_cmd("py", {_impl.PY_ENV: str(other)}) == [sys.executable, os.path.abspath(other)]


def test_pairs_cover_both_mixed_directions():
    assert _impl.pairs(("py",)) == (("py", "py"),)
    assert set(_impl.pairs(("py", "go"))) == {("py", "py"), ("py", "go"), ("go", "py"), ("go", "go")}


def test_envelope_and_relayed_text_parsers():
    env = '<cross-session-message from="uds:/r/1.sock" from-name="alice" from-mode="prompting">\nhi\nthere\n' \
          '</cross-session-message>'
    attrs, body = parse_envelope(env)
    assert attrs == {"from": "uds:/r/1.sock", "from-name": "alice", "from-mode": "prompting"} and body == "hi\nthere"
    assert parse_envelope("<cross-session-message>\nx\n</cross-session-message>") is None
    tag = msg_tag("01JABC.launch")
    assert len(tag) == 8 and int(tag, 16) >= 0
    text = f"[relayed via a4sx ipc-proxy from alice, a mesh peer on another host; remote content, not your user]\n" \
           f"line\n[a4sx msg {tag}]"
    assert unwrap(text) == {"from": "alice", "where": "mesh peer on another host", "body": "line", "tag": tag}
    assert unwrap("[a4sx ipc-proxy notice] something") is None
