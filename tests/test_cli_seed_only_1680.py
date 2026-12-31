"""#1680: --seed-only follow-up tests (reject --as/--no-sandbox/--config, --from-compact & stdout contract)."""
from __future__ import annotations

import types
import pytest

from cli import amdx


def _ns(**kw):
    base = dict(
        session="my-base", harness="claude-code", passthrough=None,
        set_api_key=None, profile=None, model=None, upstream=None,
        router_tenant=None, reasoning_proxy=False, ipc_proxy=None,
        ipc_proxy_impl=None, agent_as=None, no_sandbox=False, cell=None,
        new_cell=False, new_session=False, auto_allow_ipc_messages=False,
        no_auto_allow_ipc_messages=False, agent_host_fd=None,
        agent_host_attach_fd=None, local_login=False, explain=False,
        trust_base=False, config=None, from_compact=False, seed_only=True,
    )
    base.update(kw)
    return types.SimpleNamespace(**base)


@pytest.mark.parametrize("flag,kw", [
    ("--as", {"agent_as": "alice"}),
    ("--no-sandbox", {"no_sandbox": True}),
    ("--config", {"config": "/tmp/custom.json"}),
])
def test_seed_only_rejects_launch_only_flags(flag, kw, capsys):
    rc = amdx._launch_seed_only(_ns(**kw))
    assert rc == 2
    err = capsys.readouterr().err
    assert flag in err and "--seed-only cannot be combined with" in err


def test_seed_only_from_compact_prints_only_id_on_stdout(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://127.0.0.1:9999"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok_test")
    seen = {}

    def _fake_seed(base, token, sess, trust_base, from_compact):
        seen["args"] = (base, token, sess, trust_base, from_compact)
        # Any chatter printed during seeding must NOT leak into stdout
        print("seeding progress chatter")
        return "sess-compact-1680", {"ok": True}

    monkeypatch.setattr(amdx, "_launch_seed", _fake_seed)
    rc = amdx._launch_seed_only(_ns(from_compact=True))
    assert rc == 0
    cap = capsys.readouterr()
    assert cap.out.strip() == "sess-compact-1680"
    assert "seeding progress chatter" not in cap.out
    assert "seeding progress chatter" in cap.err
    assert seen["args"] == ("http://127.0.0.1:9999", "tok_test", "my-base", False, True)
