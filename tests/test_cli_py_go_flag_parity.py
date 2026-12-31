"""Permanent Python-vs-Go CLI command & flag parity regression test + Client 1.0.8 unit tests.

Covers:
1. Automated full-CLI command & option parity between Python (`cli/amdx.py`) and
   Go (`ipcproxy-go/cmd/a4sx`), backed by `tools/cli_py_go_flag_parity.py`, with
   an explicit documented allowlist ONLY for intentional non-app/non-guide
   differences. Fails immediately on any undocumented drift (or stale allowlist
   entry) on either side.
2. Targeted behavioral unit tests proving Python `mesh cell revoke`, `mesh cell deny`,
   `mesh cell rename`, `mesh permit`, and `mesh join` accept and properly execute
   `--wait`, `--no-browser`, `--preview`, and `--json` with Go parity.
"""
from __future__ import annotations

import argparse
import json
import sys

import pytest

import cli.amdx as amdx
from tools.cli_py_go_flag_parity import compute_diff, extract_go_cli, extract_python_cli

MESH = "msh_" + "a" * 32
INS_LIVE = "ins_" + "1" * 32
INS_PEND = "ins_" + "2" * 32
INTENT = "cfi_" + "9" * 32
INVITE = "a4sx_minv_" + "x" * 32
BASE = "mesh.test"

_AP: list[argparse.ArgumentParser] = []


def _parser() -> argparse.ArgumentParser:
    if not _AP:
        orig_parse = argparse.ArgumentParser.parse_args
        box: dict[str, argparse.ArgumentParser] = {}

        def grab(self, args=None, namespace=None):
            box["ap"] = self
            raise SystemExit(0)

        argparse.ArgumentParser.parse_args = grab
        cfg = amdx.CFG_DIR
        orig_argv = sys.argv
        sys.argv = ["a4sx", "--help"]
        try:
            try:
                amdx.main()
            except SystemExit:
                pass
        finally:
            argparse.ArgumentParser.parse_args = orig_parse
            amdx._set_cfg_dir(cfg)
            sys.argv = orig_argv
        _AP.append(box["ap"])
    return _AP[0]

# ---------------------------------------------------------------------------
# Explicit allowlist for intentional non-app/non-guide Python-vs-Go CLI diffs.
# Every entry here must have a documented rationale. Adding a new flag to one
# CLI without adding it to the other will fail test_shared_command_flag_parity!
# ---------------------------------------------------------------------------
ALLOWED_SHARED_FLAG_DIFFS: dict[str, tuple[set[str], set[str]]] = {
    # Native Go runtime / installer features (documented as Go-only in docs/mesh-cli.md)
    "cell attach": (
        {"--_poll"},
        {"--create-mesh", "--force", "--wake"},
    ),
    "update": (
        set(),
        {"--json"},
    ),
    "uninstall": (
        {"--dry-run"},
        {"--delete-keys", "--dir", "--json", "--keep-plugin", "--skip-stop-proxies"},
    ),
    # Python plugin subcommands forward flags via argparse.REMAINDER
    "plugin install": (
        {"--source", "--url"},
        {"--config", "--force", "--json", "--plugin-root", "--yes", "-y"},
    ),
    "plugin status": (
        set(),
        {"--all", "--config", "--json"},
    ),
    "plugin uninstall": (
        set(),
        {"--config", "--json", "--plugin-root", "--restore", "--yes", "-y"},
    ),
    # Legacy Python-only flags on shared mesh commands
    "mesh": (
        {"--config"},
        set(),
    ),
    # Go native Claude-only launcher vs Python multi-harness / legacy launcher
    "launch": (
        {
            "--a4sx-router", "--a4sx-session", "--agent-host-attach-fd", "--agent-host-fd",
            "--agent-host-take-back", "--agent-mdx-router", "--agent-mdx-session",
            "--agy-approve", "--agy-ask-before-send", "--agy-auth", "--agy-autostart",
            "--agy-env", "--agy-signin-home", "--agy-turn-timeout", "--agy-workdir",
            "--base-url", "--codex-ask-before-send", "--codex-env", "--from-compact",
            "--grok-always-approve", "--grok-ask-before-send", "--grok-bin", "--grok-env",
            "--grok-worker", "--grok-worker-as-allowed", "--grok-worker-autostart",
            "--grok-worker-turn-timeout", "--hold-for-approval", "--ipc-proxy-impl",
            "--join", "--json", "--new", "--new-cell", "--preflight", "--profile",
            "--provision-token-file", "--reasoning-proxy", "--seed-only", "--set-api-key",
            "--upstream", "--worker-tasks-from",
        },
        {
            "--in-mode", "--only-in-folder", "--only-in-mode", "--only-in-sandbox",
            "--only-with-settings", "--resume",
        },
    ),
}

ALLOWED_GO_ONLY_COMMANDS: set[str] = {
    "agy-plugin",
    "bugreport",
    "cc-plugin",
    "cd-plugin",
    "cell autostart",
    "cell detach",
    "cell slow-down-replies",
    "cell wake",
    "host-status",
    "install",
    "launch-hook",
    "mcp-plugin",
    "orchestrate",
}

ALLOWED_PY_ONLY_COMMANDS: set[str] = {
    "__complete",
    "acquire",
    "agent-host",
    "agent-host setup-vscode",
    "agent-host status",
    "agent-host stop",
    "agent-host token",
    "browser",
    "cell deploy",
    "cell restart",
    "cell resume",
    "cell run",
    "cell signin",
    "cell sleep",
    "cell start",
    "cell stop",
    "cell undeploy",
    "cell update",
    "cell update-log",
    "completion",
    "config",
    "craft",
    "delete",
    "fetch",
    "host",
    "host test-pass",
    "list",
    "mesh admin-key",
    "mesh allow",
    "mesh cell claim",
    "mesh cell profile",
    "mesh cell wake",
    "mesh cell wake off",
    "mesh cell wake set",
    "mesh cell wake show",
    "mesh cell wake test",
    "mesh deliveries",
    "mesh deny",
    "mesh flows",
    "mesh guard",
    "mesh guard serve",
    "mesh held",
    "mesh hub",
    "mesh introduction",
    "mesh introductions",
    "mesh island",
    "mesh pair",
    "mesh tag",
    "mesh unpair",
    "profile",
    "profiles",
    "push",
    "router-config",
    "router-token",
    "search",
    "squash",
    "tenants",
    "tokens",
    "workspaces",
}


# ---------------------------------------------------------------------------
# 1. Permanent Python-vs-Go CLI command & flag parity regression tests
# ---------------------------------------------------------------------------
def test_shared_command_flag_parity():
    """Every shared Python/Go CLI command must have identical flags unless explicitly allowlisted."""
    py_cli = extract_python_cli()
    go_cli = extract_go_cli()
    flag_diffs, _, _ = compute_diff(py_cli, go_cli)

    errors: list[str] = []
    for cmd in sorted(set(flag_diffs) | set(ALLOWED_SHARED_FLAG_DIFFS)):
        actual_py, actual_go = flag_diffs.get(cmd, (set(), set()))
        allow_py, allow_go = ALLOWED_SHARED_FLAG_DIFFS.get(cmd, (set(), set()))

        new_py = sorted(actual_py - allow_py)
        new_go = sorted(actual_go - allow_go)
        stale_py = sorted(allow_py - actual_py)
        stale_go = sorted(allow_go - actual_go)

        if new_py:
            errors.append(f"[{cmd}] undocumented Python-only flag(s): {new_py}")
        if new_go:
            errors.append(f"[{cmd}] undocumented Go-only flag(s): {new_go}")
        if stale_py:
            errors.append(f"[{cmd}] stale allowlist Python-only flag(s) (now in parity, remove from allowlist): {stale_py}")
        if stale_go:
            errors.append(f"[{cmd}] stale allowlist Go-only flag(s) (now in parity, remove from allowlist): {stale_go}")

    assert not errors, "Python-vs-Go CLI flag drift detected:\n  " + "\n  ".join(errors)


def test_command_set_parity_allowlist():
    """Every Go-only or Python-only command must be explicitly allowlisted (no silent command drift)."""
    py_cli = extract_python_cli()
    go_cli = extract_go_cli()
    _, py_only_cmds, go_only_cmds = compute_diff(py_cli, go_cli)

    new_go = sorted(go_only_cmds - ALLOWED_GO_ONLY_COMMANDS)
    stale_go = sorted(ALLOWED_GO_ONLY_COMMANDS - go_only_cmds)
    new_py = sorted(py_only_cmds - ALLOWED_PY_ONLY_COMMANDS)
    stale_py = sorted(ALLOWED_PY_ONLY_COMMANDS - py_only_cmds)

    errors: list[str] = []
    if new_go:
        errors.append(f"New undocumented Go-only command(s): {new_go}")
    if stale_go:
        errors.append(f"Stale ALLOWED_GO_ONLY_COMMANDS (remove): {stale_go}")
    if new_py:
        errors.append(f"New undocumented Python-only command(s): {new_py}")
    if stale_py:
        errors.append(f"Stale ALLOWED_PY_ONLY_COMMANDS (remove): {stale_py}")

    assert not errors, "Python-vs-Go CLI command drift detected:\n  " + "\n  ".join(errors)


# ---------------------------------------------------------------------------
# 2. Targeted unit tests for mesh cell revoke & deny (--wait, --no-browser)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("verb", ["revoke", "deny"])
def test_parser_mesh_cell_revoke_deny_accepts_wait_and_no_browser(verb):
    p = _parser()
    a = p.parse_args(["mesh", "cell", verb, MESH, INS_LIVE, "--yes", "--wait", "--no-browser"])
    assert a.fn is amdx.cmd_mesh_cell_admin
    assert a.cell_cmd == verb
    assert a.mesh == MESH
    assert a.cell == INS_LIVE
    assert a.yes is True
    assert a.wait is True
    assert a.no_browser is True


@pytest.mark.parametrize(
    "verb,method,suffix,iid",
    [
        ("revoke", "DELETE", "", INS_LIVE),
        ("deny", "POST", "/deny", INS_PEND),
    ],
)
def test_mesh_cell_revoke_deny_yes_wait_needs_signin_polls_to_confirm(
    monkeypatch, capsys, verb, method, suffix, iid
):
    """Go parity: `mesh cell revoke|deny ... --yes --wait --no-browser` handles 409 needs_signin by
    printing the confirmation link (never opening browser) and polling until confirmed (exit 0)."""
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: BASE)
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "sess_tok")
    monkeypatch.setattr(amdx.time, "sleep", lambda _s: None)

    opened_urls: list[tuple[str, bool]] = []

    def fake_open(url, no_browser=False):
        opened_urls.append((url, bool(no_browser)))
        return not no_browser

    monkeypatch.setattr(amdx, "_mesh_open_url", fake_open)

    calls: list[tuple[str, str, int | None]] = []
    poll_states = iter(["pending", "confirmed"])

    def fake_http(m, base, path, token=None, body=None, timeout=None, **kw):
        calls.append((m, path, timeout))
        if m == "GET" and path == f"/meshes/{MESH}":
            return 200, {"mesh_id": MESH, "name": "team-mesh"}
        if m == "GET" and path == f"/meshes/{MESH}/instances":
            return 200, {
                "instances": [
                    {"instance_id": INS_LIVE, "name": "alpha", "status": "active"},
                    {"instance_id": INS_PEND, "name": "beta", "status": "pending"},
                ]
            }
        if m == "GET" and path.startswith(f"/meshes/{MESH}/members"):
            return 200, {"members": []}
        if m == method and path == f"/meshes/{MESH}/instances/{iid}{suffix}":
            return 409, {
                "error": {
                    "code": "needs_signin",
                    "details": {"confirm_url": f"https://{BASE}/meshes/confirm/{INTENT}"},
                }
            }
        if m == "GET" and path == f"/meshes/confirm/{INTENT}/status":
            st = next(poll_states)
            return 200, {"status": st}
        raise AssertionError(f"unexpected http call: {m} {path}")

    monkeypatch.setattr(amdx, "_http", fake_http)

    a = _parser().parse_args(["mesh", "cell", verb, MESH, iid, "--yes", "--wait", "--no-browser"])
    rc = amdx.cmd_mesh_cell_admin(a)
    out = capsys.readouterr()

    assert rc == 0
    assert opened_urls == [(f"https://{BASE}/meshes/confirm/{INTENT}", True)]
    assert f"https://{BASE}/meshes/confirm/{INTENT}" in out.out
    assert "confirmed in the browser." in out.out
    # Timeout bumps to 60s when --wait is set (matching Go callWithHuman)
    mutating = [c for c in calls if c[0] == method]
    assert len(mutating) == 1 and mutating[0][2] == 60


@pytest.mark.parametrize(
    "verb,method,suffix,iid",
    [
        ("revoke", "DELETE", "", INS_LIVE),
        ("deny", "POST", "/deny", INS_PEND),
    ],
)
def test_mesh_cell_revoke_deny_no_wait_returns_needs_browser(
    monkeypatch, capsys, verb, method, suffix, iid
):
    """Without --wait, 409 needs_signin prints the link and exits MESH_EXIT_NEEDS_BROWSER without polling."""
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: BASE)
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "sess_tok")
    monkeypatch.setattr(amdx, "_mesh_open_url", lambda url, no_browser=False: False)

    def fake_http(m, base, path, token=None, body=None, timeout=None, **kw):
        if m == "GET" and path == f"/meshes/{MESH}":
            return 200, {"mesh_id": MESH, "name": "team-mesh"}
        if m == "GET" and path == f"/meshes/{MESH}/instances":
            return 200, {
                "instances": [
                    {"instance_id": INS_LIVE, "name": "alpha", "status": "active"},
                    {"instance_id": INS_PEND, "name": "beta", "status": "pending"},
                ]
            }
        if m == "GET" and path.startswith(f"/meshes/{MESH}/members"):
            return 200, {"members": []}
        if m == method and path == f"/meshes/{MESH}/instances/{iid}{suffix}":
            return 409, {
                "error": {
                    "code": "needs_signin",
                    "details": {"confirm_url": f"https://{BASE}/meshes/confirm/{INTENT}"},
                }
            }
        raise AssertionError(f"unexpected http call (should not poll without --wait): {m} {path}")

    monkeypatch.setattr(amdx, "_http", fake_http)

    a = _parser().parse_args(["mesh", "cell", verb, MESH, iid, "--yes", "--no-browser"])
    rc = amdx.cmd_mesh_cell_admin(a)
    out = capsys.readouterr()

    assert rc == amdx.MESH_EXIT_NEEDS_BROWSER
    assert f"https://{BASE}/meshes/confirm/{INTENT}" in out.out


# ---------------------------------------------------------------------------
# 3. Targeted unit tests for other app-called parity repairs
# ---------------------------------------------------------------------------
def test_parser_mesh_cell_rename_and_mesh_permit_wait_flags():
    p = _parser()
    a_ren = p.parse_args(["mesh", "cell", "rename", "old-cell", "new-cell", "--mesh", MESH, "--wait", "--no-browser"])
    assert a_ren.fn is amdx.cmd_mesh_cell_rename
    assert a_ren.wait is True and a_ren.no_browser is True

    a_perm = p.parse_args(["mesh", "permit", MESH, "cell-a", "cell-b", "--both", "--wait", "--json"])
    assert a_perm.fn is amdx.cmd_mesh_permit
    assert a_perm.wait is True and a_perm.json is True


def test_mesh_join_preview_json_and_mutex(monkeypatch, capsys):
    """Go parity: `mesh join <secret> --preview --json` prints preview JSON without redeeming,
    and `--preview` with `--request` or `--workspace` exits 2."""
    p = _parser()
    # Mutual exclusion with --request and --workspace
    a_req = p.parse_args(["mesh", "join", MESH, "--preview", "--request"])
    assert amdx.cmd_mesh_join(a_req) == 2
    assert "not allowed with argument --preview" in capsys.readouterr().err

    a_ws = p.parse_args(["mesh", "join", MESH, "--preview", "--workspace", "ws_1"])
    assert amdx.cmd_mesh_join(a_ws) == 2
    assert "not allowed with argument --preview" in capsys.readouterr().err

    # Invite preview with --json
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: BASE)
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "sess_tok")

    def fake_http(m, base, path, token=None, body=None, timeout=None, **kw):
        assert m == "POST" and path == "/meshes/invite-preview"
        return 200, {
            "card": {"mesh_id": MESH, "name": "demo-mesh"},
            "role": "member",
            "expires_at": "2027-01-01T00:00:00Z",
        }

    monkeypatch.setattr(amdx, "_http", fake_http)
    a_prev = p.parse_args(["mesh", "join", INVITE, "--preview", "--json"])
    rc = amdx.cmd_mesh_join(a_prev)
    out = capsys.readouterr()

    assert rc == 0
    doc = json.loads(out.out)
    assert doc["card"]["mesh_id"] == MESH
    assert doc["role"] == "member"


def test_mesh_join_yes_json_wait_needs_signin_keeps_stdout_valid_json(monkeypatch, capsys):
    """Go parity: `mesh join <secret> --yes --json --wait` routes human-step prompts to stderr
    and emits valid JSON on stdout upon confirmation."""
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: BASE)
    monkeypatch.setattr(amdx, "_mesh_session", lambda: "sess_tok")
    monkeypatch.setattr(amdx, "_mesh_open_url", lambda url, no_browser=False: False)
    monkeypatch.setattr(amdx.time, "sleep", lambda _s: None)

    def fake_http(m, base, path, token=None, body=None, timeout=None, **kw):
        if m == "POST" and path == "/meshes/invite-preview":
            return 200, {"card": {"mesh_id": MESH, "name": "demo-mesh"}, "role": "member"}
        if m == "POST" and path == "/meshes/join":
            return 409, {
                "error": {
                    "code": "needs_signin",
                    "details": {"confirm_url": f"https://{BASE}/meshes/confirm/{INTENT}"},
                }
            }
        if m == "GET" and path == f"/meshes/confirm/{INTENT}/status":
            return 200, {"status": "confirmed", "result_ref": MESH}
        raise AssertionError(f"unexpected http call: {m} {path}")

    monkeypatch.setattr(amdx, "_http", fake_http)
    a = _parser().parse_args(["mesh", "join", INVITE, "--yes", "--json", "--wait", "--no-browser"])
    rc = amdx.cmd_mesh_join(a)
    out = capsys.readouterr()

    assert rc == 0
    doc = json.loads(out.out)
    assert doc == {"confirmed": True, "mesh_id": MESH}
    assert f"https://{BASE}/meshes/confirm/{INTENT}" in out.err


def test_cell_status_accepts_mesh_and_filters(monkeypatch, tmp_path, capsys):
    """Go parity: `cell status <name> --mesh <MESH>` parses --mesh, matches the deployed cell's
    mesh, and rejects a mismatched --mesh with not-deployed error."""
    p = _parser()
    a = p.parse_args(["cell", "status", "alpha", "--mesh", MESH, "--json"])
    assert a.fn is amdx.cmd_cell_status
    assert a.name == "alpha"
    assert a.mesh == MESH
    assert a.json is True

    dep_dir = tmp_path / "deploy" / "alpha"
    dep_dir.mkdir(parents=True)
    (dep_dir / amdx.DEPLOY_CELL_FILE).write_text(
        json.dumps({"name": "alpha", "mesh_id": MESH, "mesh_name": "team-mesh", "instance_id": INS_LIVE}),
        encoding="utf-8",
    )
    (dep_dir / amdx.DEPLOY_STATUS_FILE).write_text(
        json.dumps({"state": "stopped", "detail": "user_stop"}),
        encoding="utf-8",
    )

    monkeypatch.setattr(amdx, "_deploy_not_elevated", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_pin_state_home", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_target", lambda _a: {"account": "test-user"})
    monkeypatch.setattr(amdx, "_deploy_cell_dir", lambda _t, _name: str(dep_dir))
    monkeypatch.setattr(amdx, "_deploy_task_info", lambda _name: {"ok": False})
    monkeypatch.setattr(amdx, "_cell_unattended_status_note", lambda *_args, **_kw: (False, None))

    rc = amdx.cmd_cell_status(a)
    out = capsys.readouterr()
    assert rc == 0
    doc = json.loads(out.out)
    assert doc["name"] == "alpha"
    assert doc["state"] == "stopped"

    # Mismatched --mesh exits with not-deployed error
    other_mesh = "msh_" + "b" * 32
    a_bad = p.parse_args(["cell", "status", "alpha", "--mesh", other_mesh, "--json"])
    with pytest.raises(SystemExit) as exc:
        amdx.cmd_cell_status(a_bad)
    assert exc.value.code != 0
