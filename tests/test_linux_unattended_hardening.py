"""Focused tests for Linux unattended cell hardening (L3, V1-V4)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import types

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "cli") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "cli"))

import amdx
from tools import linux_g3_soak as soak


def test_linux_linger_status_yes_no_and_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/loginctl" if name == "loginctl" else None)

    def _fake_run_yes(cmd, **kwargs):
        assert kwargs.get("stdin") == subprocess.DEVNULL
        return types.SimpleNamespace(returncode=0, stdout="yes\n", stderr="")

    monkeypatch.setattr("subprocess.run", _fake_run_yes)
    ok, hint = amdx._linux_linger_status("botuser")
    assert ok is True
    assert hint == ""

    def _fake_run_no(cmd, **kwargs):
        return types.SimpleNamespace(returncode=0, stdout="no\n", stderr="")

    monkeypatch.setattr("subprocess.run", _fake_run_no)
    ok, hint = amdx._linux_linger_status("botuser")
    assert ok is False
    assert "loginctl enable-linger botuser" in hint

    monkeypatch.setattr("shutil.which", lambda _name: None)
    ok, hint = amdx._linux_linger_status("botuser")
    assert ok is None
    assert hint == ""


def test_agy_approve_headless_exits_78_not_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    """When stdin is non-TTY / closed and --agy-approve consent is not stored, exit 78 (AGY_EXIT_REFUSED)
    so systemd RestartPreventExitStatus=78 stops instead of spinning in a restart loop."""
    wd = tmp_path / "work"
    home = tmp_path / "home"
    wd.mkdir()
    home.mkdir()
    monkeypatch.setattr(amdx, "_cell_consent_can_ask", lambda _a: False)
    monkeypatch.setattr(amdx, "_agy_approve_read", lambda *_args, **_kw: {})
    monkeypatch.setattr(amdx, "_cell_consent_key", lambda _c: "key|iid_test1234")

    a = types.SimpleNamespace(yes=False)
    cell = {"instance_id": "iid_test1234", "name": "worker-agy", "mesh_id": "msh_abc"}

    with pytest.raises(SystemExit) as exc:
        amdx._agy_approve_consent(a, cell, "worker-agy", str(home), str(wd))
    assert exc.value.code == amdx.AGY_EXIT_REFUSED
    assert exc.value.code == 78
    assert "worker-agy" in capsys.readouterr().err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux systemd unit rebind test")
def test_systemd_rebind_cell_units_mesh_preserves_setup(tmp_path: Path) -> None:
    user_dir = tmp_path / "systemd" / "user"
    user_dir.mkdir(parents=True)
    agy_u = user_dir / "a4sx-agy-worker01.service"
    grok_u = user_dir / "a4sx-grok-worker01-12345678.service"
    other_u = user_dir / "a4sx-agy-other.service"
    sym_u = user_dir / "a4sx-cell-worker01.service"
    decoy = tmp_path / "decoy.service"
    decoy.write_text('ExecStart="/bin/a4sx" "--mesh" "msh_old"\n', encoding="utf-8")
    os.symlink(decoy, sym_u)

    agy_u.write_text(
        "[Unit]\nDescription=agy\n\n[Service]\nType=simple\nStandardInput=null\n"
        'ExecStart="/usr/local/bin/a4sx" "launch" "--cell" "worker01" "--mesh" "msh_old" '
        '"--harness" "agy" "--agy-approve" "all-in-workdir"\nRestart=always\n',
        encoding="utf-8",
    )
    grok_u.write_text(
        "[Unit]\nDescription=grok\n\n[Service]\nType=simple\nStandardInput=null\n"
        'ExecStart="/usr/local/bin/a4sx" "launch" "--cell" "worker01" "--mesh" "msh_old" '
        '"--harness" "grok" "--grok-worker" "--grok-always-approve"\nRestart=always\n',
        encoding="utf-8",
    )
    other_u.write_text(
        "[Unit]\nDescription=other\n\n[Service]\n"
        'ExecStart="/usr/local/bin/a4sx" "launch" "--cell" "other" "--mesh" "msh_old"\n',
        encoding="utf-8",
    )

    calls: list[tuple[list[str], bool]] = []
    updated = amdx._systemd_rebind_cell_units_mesh(
        "worker01",
        "msh_old",
        "msh_second",
        unit_dir=str(user_dir),
        systemctl_fn=lambda args, *, check: calls.append((list(args), check)),
    )
    assert len(updated) == 2
    assert '"--mesh" "msh_second"' in agy_u.read_text(encoding="utf-8")
    assert '"--agy-approve" "all-in-workdir"' in agy_u.read_text(encoding="utf-8")
    assert '"--mesh" "msh_second"' in grok_u.read_text(encoding="utf-8")
    assert '"--grok-always-approve"' in grok_u.read_text(encoding="utf-8")
    assert '"--mesh" "msh_old"' in other_u.read_text(encoding="utf-8")
    assert '"--mesh" "msh_old"' in decoy.read_text(encoding="utf-8")  # symlink untouched
    assert (os.stat(agy_u).st_mode & 0o777) == 0o600
    assert (["daemon-reload"], False) in calls
    assert (["try-restart", "a4sx-agy-worker01.service"], False) in calls
    assert (["try-restart", "a4sx-grok-worker01-12345678.service"], False) in calls


def test_soak_hourly_and_summary_records(tmp_path: Path) -> None:
    out_dir = tmp_path / "soak"
    soak.record_event(out_dir, "restart", harness="grok", detail="watchdog-restart")
    soak.record_event(out_dir, "crash", harness="agy", detail="sigkill")
    soak.record_event(out_dir, "update", harness="claude-stream", detail="v1-to-v2")
    soak.record_event(out_dir, "mesh_move", harness="opencode", detail="m1-to-m2")

    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["restarts"] == 1
    assert summary["crashes"] == 1
    assert summary["updates"] == 1
    assert summary["mesh_moves"] == 1
    assert set(summary["harnesses"]) == {"agy", "claude-stream", "grok", "opencode"}

    hourly_lines = [json.loads(ln) for ln in (out_dir / "hourly.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(hourly_lines) == 1
    assert hourly_lines[0]["restarts"] == 1
    assert hourly_lines[0]["crashes"] == 1
    assert hourly_lines[0]["updates"] == 1
    assert hourly_lines[0]["mesh_moves"] == 1


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux E2E self-test")
def test_soak_e2e_self_test_cli(tmp_path: Path, capsys) -> None:
    out_dir = tmp_path / "selftest-out"
    rc = soak.main(["--self-test", "--out-dir", str(out_dir)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    checks = payload["checks"]
    assert checks["headless_stdin_closed_all_harnesses"] is True
    assert checks["restart_recovery"] is True
    assert checks["crash_recovery"] is True
    assert checks["update_recovery"] is True
    assert checks["mesh_move_recovery"] is True
    assert checks["records_written"] is True
    assert set(checks["harnesses_verified"].keys()) == set(soak.SUPPORTED_HARNESSES)
    assert all(checks["harnesses_verified"].values())

@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux systemd unit rebind test")
def test_systemd_rebind_exact_match_no_prefix_worker_or_mesh_collision(tmp_path: Path) -> None:
    user_dir = tmp_path / "systemd" / "user"
    user_dir.mkdir(parents=True)

    # 1. Prefix collision: "foo" vs "foo-bar"
    foo_u = user_dir / "a4sx-cell-foo.service"
    foobar_cell = user_dir / "a4sx-cell-foo-bar.service"
    foobar_grok = user_dir / "a4sx-grok-foo-bar.service"
    foo_body = '[Unit]\nDescription=foo\n\n[Service]\nExecStart="/usr/local/bin/a4sx" "launch" "--cell" "foo" "--mesh" "mesh-old"\n'
    foobar_cell_body = '[Unit]\nDescription=foo-bar\n\n[Service]\nExecStart="/usr/local/bin/a4sx" "launch" "--cell" "foo-bar" "--mesh" "mesh-old"\n'
    foobar_grok_body = '[Unit]\nDescription=foo-bar-grok\n\n[Service]\nExecStart="/usr/local/bin/a4sx" "launch" "--cell" "foo-bar" "--mesh" "mesh-old" "--harness" "grok"\n'
    foo_u.write_text(foo_body, encoding="utf-8")
    foobar_cell.write_text(foobar_cell_body, encoding="utf-8")
    foobar_grok.write_text(foobar_grok_body, encoding="utf-8")

    calls: list[tuple[list[str], bool]] = []
    updated = amdx._systemd_rebind_cell_units_mesh(
        "foo", "mesh-old", "mesh-new",
        unit_dir=str(user_dir),
        systemctl_fn=lambda args, *, check: calls.append((list(args), check)),
    )
    assert updated == [str(foo_u)]
    assert '"--mesh" "mesh-new"' in foo_u.read_text(encoding="utf-8")
    assert foobar_cell.read_text(encoding="utf-8") == foobar_cell_body
    assert foobar_grok.read_text(encoding="utf-8") == foobar_grok_body
    assert all("foo-bar" not in " ".join(c[0]) for c in calls)

    # 2. Cell named "worker" vs Grok worker a4sx-grok-worker-alice-1.service
    worker_u = user_dir / "a4sx-agy-worker.service"
    alice_grok = user_dir / "a4sx-grok-worker-alice-1.service"
    worker_body = '[Unit]\nDescription=worker\n\n[Service]\nExecStart="/usr/local/bin/a4sx" "launch" "--cell" "worker" "--mesh" "mesh-old"\n'
    alice_body = '[Unit]\nDescription=alice\n\n[Service]\nExecStart="/usr/local/bin/a4sx" "launch" "--cell" "alice" "--mesh" "mesh-old" "--harness" "grok" "--grok-worker"\n'
    worker_u.write_text(worker_body, encoding="utf-8")
    alice_grok.write_text(alice_body, encoding="utf-8")

    calls.clear()
    updated_w = amdx._systemd_rebind_cell_units_mesh(
        "worker", "mesh-old", "mesh-new",
        unit_dir=str(user_dir),
        systemctl_fn=lambda args, *, check: calls.append((list(args), check)),
    )
    assert updated_w == [str(worker_u)]
    assert alice_grok.read_text(encoding="utf-8") == alice_body
    assert all("a4sx-grok-worker-alice-1.service" not in c[0] for c in calls)

    # Moving "alice" updates a4sx-grok-worker-alice-1.service
    calls.clear()
    updated_a = amdx._systemd_rebind_cell_units_mesh(
        "alice", "mesh-old", "mesh-new2",
        unit_dir=str(user_dir),
        systemctl_fn=lambda args, *, check: calls.append((list(args), check)),
    )
    assert updated_a == [str(alice_grok)]
    assert '"--mesh" "mesh-new2"' in alice_grok.read_text(encoding="utf-8")
    assert (["try-restart", "a4sx-grok-worker-alice-1.service"], False) in calls

    # 3. Same cell name in two meshes + empty old_mesh_arg
    same_old = user_dir / "a4sx-agy-alpha-11111111.service"
    same_other = user_dir / "a4sx-agy-alpha-22222222.service"
    same_old_body = "[Unit]\nDescription=old\n\n[Service]\nExecStart=/usr/local/bin/a4sx launch --cell 'alpha' --mesh 'mesh-old'\n"
    same_other_body = '[Unit]\nDescription=other\n\n[Service]\nExecStart="/usr/local/bin/a4sx" "launch" "--cell" "alpha" "--mesh" "mesh-other"\n'
    same_old.write_text(same_old_body, encoding="utf-8")
    same_other.write_text(same_other_body, encoding="utf-8")

    calls.clear()
    assert amdx._systemd_rebind_cell_units_mesh(
        "alpha", "", "mesh-new",
        unit_dir=str(user_dir),
        systemctl_fn=lambda args, *, check: calls.append((list(args), check)),
    ) == []
    assert calls == []
    assert same_old.read_text(encoding="utf-8") == same_old_body
    assert same_other.read_text(encoding="utf-8") == same_other_body

    updated_m = amdx._systemd_rebind_cell_units_mesh(
        "alpha", "mesh-old", "mesh-new",
        unit_dir=str(user_dir),
        systemctl_fn=lambda args, *, check: calls.append((list(args), check)),
    )
    assert updated_m == [str(same_old)]
    assert '--mesh "mesh-new"' in same_old.read_text(encoding="utf-8")
    assert same_other.read_text(encoding="utf-8") == same_other_body
    assert (["try-restart", "a4sx-agy-alpha-11111111.service"], False) in calls
    assert all("a4sx-agy-alpha-22222222.service" not in c[0] for c in calls)
