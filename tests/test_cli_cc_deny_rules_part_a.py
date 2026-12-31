"""CLI 1.0.3 Part A tests: Claude Code Bash deny-rule removal and Read(<state>/a4sx/bin) removal.

Proves via explicit before/after rule-diff assertions across:
- launch with mesh and without mesh (sandbox on and off)
- deployed cells (cstream_settings)
- Linux and Windows path forms
- <state>/a4sx/bin existing on disk and not existing on disk
that:
1. ONLY the named Bash(...) rules and Read(<state>/a4sx/bin) / Read(<state>/a4sx/bin/**) rules were removed.
2. sandbox.filesystem.denyRead and sandbox.filesystem.denyWrite are 100% byte-for-byte identical.
3. Keys, credentials, tokens, consent file, and Edit(<state>/a4sx/bin) protections stay intact.
"""
from __future__ import annotations

import json
import os
import pathlib

import pytest

from tests.test_cli_launch_origin_and_go_denies import CELL_MESH, _setup_env, amdx


_LEGACY_BASH_SUBS = ("mesh allow", "config set", "mesh cell auto-allow")


def _legacy_a4sx_bash_deny(subs=_LEGACY_BASH_SUBS) -> list[str]:
    """Exact pre-Part-A _a4sx_bash_deny() output."""
    deny: list[str] = []
    for cli in sorted({amdx.CLI_NAME, "a4sx", "amdx"}):
        for sub in subs:
            deny += [f"Bash({cli} {sub}:*)", f"Bash(python3 *{cli}.py {sub}*)", f"Bash(python *{cli}.py {sub}*)"]
    for go_bin in ("a4sx.exe", "a4sx-ipc-proxy", "a4sx-ipc-proxy.exe"):
        for sub in subs:
            deny += [f"Bash({go_bin} {sub}:*)", f"Bash(*{go_bin} {sub}*)"]
    for ps in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        for sub in subs:
            deny.append(f"Bash({ps} *{amdx.DEPLOY_LAUNCHER_FILE} {sub}*)")
    return deny


def _legacy_ipc_settings_expected(
    overlay: str,
    name: str,
    island: str,
    cwd: str,
    mesh: dict | None,
    cfg: dict | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Exact pre-Part-A (permissions.deny, sandbox.denyWrite, sandbox.denyRead)."""
    protected_dirs, protected_files = amdx._ipc_protected_paths(overlay, name, island, None, cwd)
    dirs = list(dict.fromkeys(f for p in protected_dirs for f in amdx._path_forms(p)))
    files: list[str] = []
    for p in protected_files:
        for f in amdx._path_forms(p):
            if f not in files:
                files.append(f)
    deny = [r for d in dirs for r in (f"Edit(/{d})", f"Edit(/{d}/**)")] + [f"Edit(/{f})" for f in files]
    harness_base = os.path.join(amdx._state_home(), "a4sx", "harness")
    for hb in amdx._path_forms(harness_base):
        for g in amdx.IPC_OVERLAY_GUARDED:
            deny += [f"Edit(/{hb}/*/claude/{g})", f"Edit(/{hb}/*/claude/{g}/**)"]
    for g in amdx._vscode_profile_globs():
        for f in amdx._path_forms(g):
            deny += [r for r in (f"Edit(/{f})", f"Edit(/{f}/**)") if r not in deny]
    deny += _legacy_a4sx_bash_deny()
    deny.append(f"Bash(*{amdx.CELL_CONSENT_FILE}*)")
    deny.append(f"Bash(*{amdx.AGENT_HOST_TOKEN_FILE}*)")
    if mesh is not None:
        deny += _legacy_a4sx_bash_deny(("launch",))

    read_dirs: list[str] = []
    read_files: list[str] = []
    if mesh is not None:
        # Pre-Part-A _mesh_read_denied == _mesh_sandbox_read_denied (includes <state>/a4sx/bin).
        rd, rf = amdx._mesh_sandbox_read_denied(name, cfg)
        read_dirs = list(dict.fromkeys(f for p in rd for f in amdx._path_forms(p)))
        read_files = list(dict.fromkeys(f for p in rf for f in amdx._path_forms(p)))
        deny += ([r for d in read_dirs for r in (f"Read(/{d})", f"Read(/{d}/**)")]
                 + [f"Read(/{f})" for f in read_files])

    cred = [
        f
        for p in amdx._local_login_cred_files()
        + [os.path.join(overlay, ".credentials.json"), amdx._agent_host_token_path()]
        for f in amdx._path_forms(p)
    ]
    deny += [f"Read(/{f})" for f in dict.fromkeys(cred) if f"Read(/{f})" not in deny]
    read_files += [f for f in dict.fromkeys(cred) if f not in read_files]

    deny_write = dirs + [h for h in amdx._path_forms(harness_base) if h not in dirs] + files
    deny_write += [
        f
        for p in amdx._vscode_profiles_dirs()
        for f in amdx._path_forms(p)
        if f not in deny_write
    ]
    deny_read = read_dirs + read_files
    return deny, deny_write, deny_read


@pytest.mark.parametrize("win", [False, True], ids=["linux", "windows"])
@pytest.mark.parametrize("with_mesh", [False, True], ids=["no_mesh", "with_mesh"])
@pytest.mark.parametrize("bin_exists", [False, True], ids=["bin_absent", "bin_present"])
@pytest.mark.parametrize("sandbox", [False, True], ids=["no_sandbox", "sandbox"])
def test_part_a_exact_before_after_rule_diff_and_sandbox_unchanged(
    monkeypatch, tmp_path, win, with_mesh, bin_exists, sandbox
):
    extra = {}
    if win:
        local_app = tmp_path / "LocalAppData"
        roaming_app = tmp_path / "RoamingAppData"
        local_app.mkdir(exist_ok=True)
        roaming_app.mkdir(exist_ok=True)
        extra["LOCALAPPDATA"] = str(local_app)
        extra["APPDATA"] = str(roaming_app)
    _home, _state = _setup_env(monkeypatch, tmp_path, win=win, extra=extra)
    if win != (os.name == "nt"):
        monkeypatch.setattr(amdx, "pf_mkdir_private", lambda p: os.makedirs(p, exist_ok=True))
        monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None: True)
        monkeypatch.setattr(amdx, "_ipc_write_private", lambda p, text: pathlib.Path(p).write_text(text, encoding="utf-8"))
    if not win and os.name == "nt":
        run_dir = tmp_path / "run"
        run_dir.mkdir(exist_ok=True)
        monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run_dir))
    state_a4sx = pathlib.Path(amdx._state_home()) / "a4sx"
    state_a4sx.mkdir(parents=True, exist_ok=True)
    # Seed extra state entries alongside optional bin dir so listdir() behavior is exercised.
    (state_a4sx / "extra-state").mkdir(exist_ok=True)
    bin_dir = state_a4sx / "bin"
    if bin_exists:
        bin_dir.mkdir(exist_ok=True)

    overlay = tmp_path / "ov"
    overlay.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    mesh = CELL_MESH if with_mesh else None
    cfg = {"reasoning": {"key_ref": f"file:{tmp_path / 'custom-key.txt'}"}}

    before_deny, before_deny_write, before_deny_read = _legacy_ipc_settings_expected(
        str(overlay), "reviewer", "isl-abc123", str(work), mesh, cfg
    )
    settings_path = amdx._ipc_settings(
        str(overlay), "reviewer", "isl-abc123", 5555, "sec", sandbox, cwd=str(work), mesh=mesh, cfg=cfg
    )
    after = json.loads(pathlib.Path(settings_path).read_text(encoding="utf-8"))
    after_deny = after["permissions"]["deny"]

    expected_removed = set(_legacy_a4sx_bash_deny()) | {
        f"Bash(*{amdx.CELL_CONSENT_FILE}*)",
        f"Bash(*{amdx.AGENT_HOST_TOKEN_FILE}*)",
    }
    if with_mesh:
        expected_removed |= set(_legacy_a4sx_bash_deny(("launch",)))
        for bf in amdx._path_forms(str(bin_dir)):
            expected_removed.add(f"Read(/{bf})")
            expected_removed.add(f"Read(/{bf}/**)")

    # Exact before/after diff: ONLY the named Bash rules + Read(<state>/a4sx/bin) were removed, zero added, order kept.
    assert set(before_deny) - set(after_deny) == expected_removed
    assert set(after_deny) - set(before_deny) == set()
    assert [r for r in before_deny if r not in expected_removed] == after_deny
    assert not any(r.startswith("Bash(") for r in after_deny)

    # <state>/a4sx/bin remains write-denied (Edit) and is NOT read-denied in permissions.deny.
    for bf in amdx._path_forms(str(bin_dir)):
        assert f"Edit(/{bf})" in after_deny
        assert f"Edit(/{bf}/**)" in after_deny
        assert f"Read(/{bf})" not in after_deny
        assert f"Read(/{bf}/**)" not in after_deny

    # Sandbox lists are 100% byte-for-byte identical (including exact order and <state>/a4sx/bin in denyRead!).
    if sandbox:
        fs = after["sandbox"]["filesystem"]
        assert fs["denyRead"] == before_deny_read
        assert fs["denyWrite"] == before_deny_write
        if with_mesh:
            for bf in amdx._path_forms(str(bin_dir)):
                assert bf in fs["denyRead"]
                assert bf in fs["denyWrite"]
    else:
        assert "sandbox" not in after

    # Security invariants: keys, credentials, tokens, consent file remain protected.
    for f in amdx._path_forms(amdx._cell_consent_path()):
        assert f"Edit(/{f})" in after_deny
    for f in amdx._path_forms(amdx._agent_host_token_path()):
        assert f"Read(/{f})" in after_deny
        assert f"Edit(/{f})" in after_deny
    if with_mesh:
        for secret_dir in (
            amdx._mesh_key_root(),
            str(state_a4sx / "agents"),
            str(state_a4sx / amdx.AGENT_HOST_DIR),
            str(state_a4sx / "browser"),
            str(state_a4sx / "extra-state"),
        ):
            for df in amdx._path_forms(secret_dir):
                assert f"Read(/{df})" in after_deny
                assert f"Read(/{df}/**)" in after_deny
        for secret_file in (
            amdx.SESSION_FILE,
            amdx.APIKEY_FILE,
            os.path.join(amdx._mesh_key_root(), amdx.MESH_KEY_FILE),
            str(tmp_path / "custom-key.txt"),
        ):
            for ff in amdx._path_forms(secret_file):
                assert f"Read(/{ff})" in after_deny


def test_part_a_deployed_cstream_settings_exact_diff():
    before_deny = _legacy_a4sx_bash_deny() + _legacy_a4sx_bash_deny(("launch",))
    after = amdx.cstream_settings()
    after_deny = after["permissions"].get("deny", [])

    assert "deny" not in after["permissions"]
    assert set(before_deny) - set(after_deny) == set(before_deny)
    assert set(after_deny) - set(before_deny) == set()
    assert after == {
        "permissions": {"allow": [amdx.CSTREAM_MCP_ALLOW]},
        "env": {
            "DISABLE_AUTOUPDATER": "1",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "ENABLE_TOOL_SEARCH": "false",
        },
    }


@pytest.mark.parametrize("win", [False, True], ids=["linux", "windows"])
def test_part_a_mesh_read_denied_split_keeps_sandbox_byte_identical(monkeypatch, tmp_path, win):
    """_mesh_read_denied excludes <state>/a4sx/bin (both existing and non-existing);
    _mesh_sandbox_read_denied preserves <state>/a4sx/bin in the exact legacy position."""
    extra = {"LOCALAPPDATA": str(tmp_path / "LocalAppData")} if win else {}
    _setup_env(monkeypatch, tmp_path, win=win, extra=extra)
    state_a4sx = pathlib.Path(amdx._state_home()) / "a4sx"
    state_a4sx.mkdir(parents=True, exist_ok=True)
    bin_path = str(state_a4sx / "bin")

    for bin_exists in (False, True):
        if bin_exists:
            (state_a4sx / "bin").mkdir(exist_ok=True)
        rule_dirs, rule_files = amdx._mesh_read_denied("alice")
        sb_dirs, sb_files = amdx._mesh_sandbox_read_denied("alice")

        assert bin_path not in rule_dirs
        assert bin_path in sb_dirs
        assert [d for d in sb_dirs if d != bin_path] == rule_dirs
        assert rule_files == sb_files
        if win:
            assert amdx._win_rule_forms(r"C:\Users\alice\AppData\Local\a4sx\bin") == [
                "/c/Users/alice/AppData/Local/a4sx/bin",
                "/C/Users/alice/AppData/Local/a4sx/bin",
            ]
