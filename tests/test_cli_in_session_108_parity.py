"""Regression tests for client 1.0.8 in-session refusal parity with 1.0.7
(revert of #2896/#2937/#2938 per the review & the review)."""
from __future__ import annotations

import sys

from cli import amdx


def test_harness_env_without_mesh_session_reaches_command_handlers(monkeypatch):
    """With A4SX_HARNESS=1 and without A4SX_MESH_SESSION, config init/set, mesh deny,
    and mesh cell auto-allow must reach their own command functions (not refused in main())."""
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    monkeypatch.setenv("A4SX_HARNESS", "1")
    monkeypatch.setattr(amdx, "_self_guard_in_session_on", lambda _cfg=None: True)

    seen: list[tuple[str, object]] = []
    monkeypatch.setattr(amdx, "cmd_config", lambda a: seen.append(("config", a.action)) or 0)
    monkeypatch.setattr(amdx, "cmd_mesh_deny", lambda a: seen.append(("mesh_deny", (a.a, a.b))) or 0)
    monkeypatch.setattr(
        amdx,
        "cmd_mesh_cell_auto_allow",
        lambda a: seen.append(("mesh_cell_auto_allow", a.cell_cmd)) or 0,
    )

    for argv in (
        ["a4sx", "config", "init"],
        ["a4sx", "config", "set", "ipc.self_guard", "false"],
        ["a4sx", "config", "set", "ipc.self_guard", ""],
        ["a4sx", "mesh", "deny", "alice", "bob"],
        ["a4sx", "mesh", "cell", "auto-allow", "reviewer", "on"],
    ):
        monkeypatch.setattr(sys, "argv", argv)
        assert amdx.main() == 0

    assert seen == [
        ("config", "init"),
        ("config", "set"),
        ("config", "set"),
        ("mesh_deny", ("alice", "bob")),
        ("mesh_cell_auto_allow", "auto-allow"),
    ]


def test_mesh_session_with_self_guard_on_refuses_config_set_as_in_107(monkeypatch, capsys):
    """Inside a mesh session (A4SX_MESH_SESSION=1) with self_guard on, `config set` is refused as in 1.0.7."""
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(amdx, "_self_guard_in_session_on", lambda _cfg=None: True)

    ran = []
    monkeypatch.setattr(amdx, "cmd_config", lambda a: ran.append(a) or 0)
    monkeypatch.setattr(sys, "argv", ["a4sx", "config", "set", "ipc.self_guard", "false"])

    assert amdx.main() == 1
    assert ran == []
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err


def test_plain_claude_start_gets_no_settings_from_a4sx(monkeypatch, tmp_path):
    """A plain Claude launch gets no `--settings` flag and no A4SX_PLAIN_SESSION env var from a4sx."""
    cfgp = tmp_path / "config.json"
    cfgp.write_text('{"version": 1}', encoding="utf-8")

    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.delenv("A4SX_PLAIN_SESSION", raising=False)
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "")
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "session")
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda pid: amdx._profile_over_defaults({"model": "m-1"}))
    monkeypatch.setattr(amdx, "_claude_cmd", lambda cfg=None: "claude")
    monkeypatch.setattr(amdx, "_fetch_presets", lambda harness, token=None: ([], ""))
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_claimed_not_started_line", lambda: None)

    seen: dict = {}
    monkeypatch.setattr(amdx.os, "execvpe", lambda f, argv, env: seen.update(argv=list(argv), env=dict(env)))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)

    a = amdx.argparse.Namespace(
        seed_only=False,
        set_api_key=None,
        preflight=False,
        mesh=None,
        ipc_proxy=None,
        explain=False,
        harness=None,
        reasoning_proxy=None,
        model=None,
        upstream=None,
        router_tenant=None,
        profile=None,
        session=None,
        passthrough=[],
        config=str(cfgp),
        cell=None,
        new_cell=False,
        local_login=False,
        trust_base=False,
    )
    amdx.cmd_launch(a)
    assert seen["argv"] == ["claude", "--model", "m-1"]
    assert "--settings" not in seen["argv"]
    assert not any(arg.startswith("--settings=") for arg in seen["argv"])
    assert "A4SX_PLAIN_SESSION" not in seen["env"]
