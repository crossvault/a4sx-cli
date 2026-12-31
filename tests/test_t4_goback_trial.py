"""Fast unit and contract tests for tools/t4_goback_trial.py (Target T4 Step 1)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
TRIAL_SCRIPT = REPO_ROOT / "tools" / "t4_goback_trial.py"

if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import t4_goback_trial as t4  # noqa: E402


def _write_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _fast_fixture_mode() -> str:
    return "go" if os.name == "nt" else "shim"


def test_check_harness_cli_json_and_zero_home_writes(tmp_path: Path) -> None:
    fake_home = tmp_path / "fake_home"
    fake_state = tmp_path / "fake_state"
    fake_home.mkdir()
    fake_state.mkdir()

    env = dict(os.environ)
    env["HOME"] = str(fake_home)
    env["USERPROFILE"] = str(fake_home)
    env["XDG_STATE_HOME"] = str(fake_state)
    env["LOCALAPPDATA"] = str(fake_state)

    res = subprocess.run(
        [
            sys.executable,
            str(TRIAL_SCRIPT),
            "--check-harness",
            "--fixture-mode",
            _fast_fixture_mode(),
            "--json",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, f"stderr={res.stderr}\nstdout={res.stdout}"

    report = json.loads(res.stdout)
    assert report["schema_version"] == t4.SCHEMA_VERSION
    assert report["mode"] == "check-harness"
    assert report["status"] == "GREEN"
    assert report["passed"] is True
    assert report["summary"]["cases_total"] == 1
    assert report["summary"]["cases_passed"] == 1
    assert report["summary"]["checks_failed"] == 0
    assert report["summary"]["failed_checks"] == []

    check_names = {c["name"] for c in report["cases"][0]["checks"]}
    assert {
        "staged_4_binaries_vN",
        "vN_boots_and_verifies_siblings_and_state",
        "sibling_tamper_triggers_bundle_mismatch",
        "broken_vN1_crashes_on_boot",
        "healthy_vN1_boots_offline",
        "archive_packaged_with_sha256",
        "user_state_intact",
    }.issubset(check_names)

    # Strictly zero writes to ambient HOME / XDG_STATE_HOME.
    assert list(fake_home.iterdir()) == []
    assert list(fake_state.iterdir()) == []


def test_seed_isolated_env_strips_ambient_a4sx_vars(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("A4SX_SESSION", "ambient-should-not-leak")
    monkeypatch.setenv("AGENT_MDX_TOKEN", "ambient-legacy-should-not-leak")

    layout = t4.detect_platform_layout("linux")
    iso = t4.seed_isolated_env(
        tmp_path / "case-iso",
        layout,
        registry_url=t4.UNREACHABLE_REGISTRY_URL,
    )

    assert "A4SX_SESSION" not in iso.env
    assert "AGENT_MDX_TOKEN" not in iso.env
    assert iso.env["A4SX_ROLLBACK_JOURNAL"] == "1"
    assert iso.env["A4SX_REGISTRY_URL"] == t4.UNREACHABLE_REGISTRY_URL
    assert iso.env["HOME"] == str(iso.home_dir)
    assert iso.env["XDG_STATE_HOME"] == str(iso.state_root)
    assert iso.cells_path.is_file()
    assert iso.key_path.is_file()
    assert iso.ui_prefs_path.is_file()
    assert iso.host_manifest_path.is_file()
    assert len(iso.baseline_user_state_hashes) == 3

    if os.name != "nt":
        assert (iso.cells_path.stat().st_mode & 0o777) == 0o600
        assert (iso.key_path.stat().st_mode & 0o777) == 0o600
        assert (iso.ui_prefs_path.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("os_name", ["windows", "linux", "darwin"])
def test_package_bundle_archive_all_platforms(tmp_path: Path, os_name: str) -> None:
    layout = t4.detect_platform_layout(os_name)
    builder = t4.FixtureBuilder(tmp_path / f"b-{os_name}", layout, fixture_mode="shim")
    bundle = builder.build_bundle("pkg", version="0.1.6", mode="good")
    archive_path, size, sha = t4.package_bundle_archive(bundle, tmp_path / f"arch-{os_name}", layout)

    assert archive_path.is_file()
    assert size > 0
    assert len(sha) == 64

    if os_name == "windows":
        with zipfile.ZipFile(archive_path) as zf:
            names = set(zf.namelist())
        assert names == {"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe"}
    elif os_name == "linux":
        with tarfile.open(archive_path, "r:gz") as tf:
            names = set(tf.getnames())
        assert names == {"a4sx-mesh", "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"}
    else:
        with tarfile.open(archive_path, "r:gz") as tf:
            names = set(tf.getnames())
        assert "a4sx Mesh.app/Contents/Info.plist" in names
        for role in t4.BIN_ROLES:
            assert f"a4sx Mesh.app/Contents/MacOS/{role}" in names


def test_case1_verifiers_catch_every_failure_mode(tmp_path: Path) -> None:
    layout = t4.detect_platform_layout("linux" if os.name != "nt" else "windows")
    iso = t4.seed_isolated_env(tmp_path / "case1-unit", layout)
    builder = t4.FixtureBuilder(
        tmp_path / "case1-fixtures",
        layout,
        fixture_mode=_fast_fixture_mode(),
        go_bin=t4.find_go_binary(),
    )
    bundle_vn = builder.build_bundle("vn", version="0.1.5", mode="good")
    bundle_vn1 = builder.build_bundle("vn1", version="0.1.6", mode="crash")
    vn_hashes = t4.stage_bundle_to_install_dir(bundle_vn, iso.install_dir, layout)

    # 1. Partial 3-of-4 rollback mismatch MUST be caught by SHA-256 check AND sibling check.
    proxy_dst = layout.binary_path(iso.install_dir, "a4sx-ipc-proxy")
    proxy_orig = proxy_dst.read_bytes()
    proxy_dst.write_bytes(bundle_vn1.files["a4sx-ipc-proxy"].read_bytes())
    res_partial = t4.verify_all_binaries_match(
        "all_4_binaries_restored_to_vN", iso.install_dir, layout, vn_hashes
    )
    assert not res_partial.passed
    assert "a4sx-ipc-proxy" in res_partial.detail

    probe_partial = t4.launch_app_probe(iso.install_dir, layout, iso.env)
    chk_partial_boot = t4.verify_app_launch_healthy(
        "vN_starts_and_verifies_siblings", probe_partial, expected_version="0.1.5"
    )
    assert not chk_partial_boot.passed
    assert t4.BUNDLED_CLI_MISMATCH_MSG in probe_partial["stderr"]
    proxy_dst.write_bytes(proxy_orig)

    # 2. Missing bad_versions entry MUST fail even when state == "rolled_back".
    _write_json(iso.journal_v2_path, {"v": 2, "state": "rolled_back", "bad_versions": []})
    res_no_bad = t4.verify_journal_state(
        "journal_v2_rolled_back",
        iso.journal_v2_path,
        expected_state="rolled_back",
        require_bad_version="0.1.6",
    )
    assert not res_no_bad.passed
    assert "0.1.6" in res_no_bad.detail

    # 3. Missing v1 lockstep file MUST fail even when v2 is complete.
    _write_json(
        iso.journal_v2_path,
        {"v": 2, "state": "rolled_back", "bad_versions": [{"version": "0.1.6", "reason": "crash"}]},
    )
    res_v2_ok = t4.verify_journal_state(
        "journal_v2_rolled_back",
        iso.journal_v2_path,
        expected_state="rolled_back",
        require_bad_version="0.1.6",
    )
    assert res_v2_ok.passed
    res_v1_missing = t4.verify_journal_state(
        "journal_v1_rolled_back",
        iso.journal_v1_path,
        expected_state="rolled_back",
        require_bad_version="0.1.6",
    )
    assert not res_v1_missing.passed
    assert "missing" in res_v1_missing.detail

    # 4. Unarmed pending_verify / missing .prev.<hex> backups MUST fail.
    res_unarmed = t4.verify_pending_journal_and_backups(
        "pending_journal_and_prev_backups_armed",
        iso.journal_v1_path,
        iso.journal_v2_path,
        iso.install_dir,
        layout,
    )
    assert not res_unarmed.passed

    # 5. Lost cells.json MUST fail user-state check.
    iso.cells_path.unlink()
    res_lost_cells = t4.verify_user_state_intact(
        "user_state_intact_and_readable",
        iso.state_a4sx,
        iso.baseline_user_state_hashes,
    )
    assert not res_lost_cells.passed
    assert "cells.json" in res_lost_cells.detail

    # 6. Deadline exceeded MUST fail.
    assert not t4.verify_deadline("within_deadline", 121.5, 120.0).passed
    assert t4.verify_deadline("within_deadline", 18.2, 120.0).passed


def test_case2_network_outage_verifiers_catch_false_rollback_and_leftovers(tmp_path: Path) -> None:
    layout = t4.detect_platform_layout("linux")
    iso = t4.seed_isolated_env(
        tmp_path / "case2-unit",
        layout,
        registry_url=t4.UNREACHABLE_REGISTRY_URL,
    )
    builder = t4.FixtureBuilder(tmp_path / "case2-fixtures", layout, fixture_mode="shim")
    bundle_vn = builder.build_bundle("vn", version="0.1.5", mode="good")
    bundle_vn1 = builder.build_bundle("vn1", version="0.1.6", mode="good")

    # False rollback: install_dir reverted to vN instead of staying on vN+1.
    t4.stage_bundle_to_install_dir(bundle_vn, iso.install_dir, layout)
    res_reverted = t4.verify_all_binaries_match(
        "all_4_binaries_stay_on_vN1", iso.install_dir, layout, bundle_vn1.hashes
    )
    assert not res_reverted.passed

    # False rollback in journal + 0.1.6 wrongly added to bad_versions.
    _write_json(
        iso.journal_v1_path,
        {"v": 1, "state": "rolled_back", "bad_versions": [{"version": "0.1.6"}]},
    )
    res_false_rb = t4.verify_journal_state(
        "journal_v1_committed_without_bad_version",
        iso.journal_v1_path,
        expected_state="committed",
        forbid_bad_version="0.1.6",
    )
    assert not res_false_rb.passed
    assert "rolled_back" in res_false_rb.detail
    assert "0.1.6" in res_false_rb.detail

    # Even if state == "committed", having 0.1.6 in bad_versions MUST fail.
    _write_json(
        iso.journal_v2_path,
        {"v": 2, "state": "committed", "bad_versions": [{"version": "0.1.6"}]},
    )
    res_bad_listed = t4.verify_journal_state(
        "journal_v2_committed_without_bad_version",
        iso.journal_v2_path,
        expected_state="committed",
        forbid_bad_version="0.1.6",
    )
    assert not res_bad_listed.passed

    # Leftover .prev.<hex> backup file after commit MUST fail cleanup check.
    leftover = iso.install_dir / "a4sx-mesh.prev.0123456789abcdef"
    leftover.write_bytes(b"stale-backup")
    res_leftover = t4.verify_prev_backups_cleaned("prev_backups_cleaned_up", iso.install_dir, layout)
    assert not res_leftover.passed
    assert leftover.name in res_leftover.detail

    # Clean committed state passes all checks.
    leftover.unlink()
    t4.stage_bundle_to_install_dir(bundle_vn1, iso.install_dir, layout)
    _write_json(iso.journal_v1_path, {"v": 1, "state": "committed", "bad_versions": []})
    _write_json(iso.journal_v2_path, {"v": 2, "state": "committed", "bad_versions": []})
    assert t4.verify_all_binaries_match("stay", iso.install_dir, layout, bundle_vn1.hashes).passed
    assert t4.verify_journal_state("v1", iso.journal_v1_path, expected_state="committed", forbid_bad_version="0.1.6").passed
    assert t4.verify_journal_state("v2", iso.journal_v2_path, expected_state="committed", forbid_bad_version="0.1.6").passed
    assert t4.verify_prev_backups_cleaned("clean", iso.install_dir, layout).passed


class _UnimplementedRollbackDriver:
    """Simulates current develop behavior: swaps files in place without arming rollback journal."""

    def __init__(self, layout: t4.PlatformLayout) -> None:
        self.layout = layout

    def apply_desktop_update(
        self,
        *,
        archive_path: Path,
        expected_sha256: str,
        expected_size: int,
        target_path: Path,
        target_is_dir: bool,
        env: dict[str, str],
    ) -> dict:
        install_dir = target_path if target_is_dir else target_path.parent
        if self.layout.archive_kind == "zip":
            with zipfile.ZipFile(archive_path) as zf:
                zf.extractall(install_dir)
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                if sys.version_info >= (3, 12):
                    tf.extractall(install_dir, filter="data")
                else:
                    tf.extractall(install_dir)
        for role in t4.BIN_ROLES:
            p = self.layout.binary_path(install_dir, role)
            if p.is_file() and os.name != "nt":
                os.chmod(p, 0o755)
        return {
            "ok": True,
            "target_path": str(target_path),
            "relaunch_path": str(self.layout.binary_path(install_dir, "a4sx-mesh")),
            "backup_paths": [],
            "applied_files": [self.layout.binary_filename(r) for r in t4.BIN_ROLES],
        }

    def run_watchdog(
        self,
        *,
        host_manifest_path: Path,
        timeout_sec: float,
        env: dict[str, str],
    ) -> dict:
        return {
            "ok": True,
            "already_running": False,
            "autostart_disabled": False,
            "rolled_back": False,
            "journal_state": "idle",
        }

    def run_recover(
        self,
        *,
        journal_path: Path,
        install_dir: Path,
        watchdog_path: Path | None = None,
        timeout_sec: float = 30.0,
        env: dict[str, str],
    ) -> dict:
        return {
            "ok": False,
            "action": "watchdog_failed",
            "watchdog_exit_code": 43,
            "rolled_back": False,
            "journal_state": "idle",
        }


def test_case3_broken_watchdog_verifier_catches_broken_watchdog_or_mesh(tmp_path: Path) -> None:
    layout = t4.detect_platform_layout("linux" if os.name != "nt" else "windows")
    iso = t4.seed_isolated_env(tmp_path / "case3-unit", layout)
    builder = t4.FixtureBuilder(
        tmp_path / "case3-fixtures",
        layout,
        fixture_mode=_fast_fixture_mode(),
        go_bin=t4.find_go_binary(),
    )
    bundle_vn = builder.build_bundle("vn", version="0.1.5", mode="good")
    bundle_vn1_broken = builder.build_bundle(
        "vn1-broken-wd",
        version="0.1.6",
        mode="good",
        role_modes={"a4sx-watchdog": "crash43", "a4sx-mesh": "crash"},
    )
    t4.stage_bundle_to_install_dir(bundle_vn, iso.install_dir, layout)

    good_mesh = t4.launch_app_probe(iso.install_dir, layout, iso.env)
    good_wd = t4.launch_role_probe(iso.install_dir, layout, "a4sx-watchdog", iso.env)
    assert t4.verify_app_and_watchdog_launch_healthy(
        "vN_starts_and_verifies_siblings", good_mesh, good_wd, expected_version="0.1.5"
    ).passed

    # Stage double-broken vN+1 -> a4sx-mesh exits 42, a4sx-watchdog exits 43.
    broken_dir = tmp_path / "case3-broken-install"
    t4.stage_bundle_to_install_dir(bundle_vn1_broken, broken_dir, layout)
    bad_mesh = t4.launch_app_probe(broken_dir, layout, iso.env)
    bad_wd = t4.launch_role_probe(broken_dir, layout, "a4sx-watchdog", iso.env)
    assert bad_mesh["returncode"] == 42
    assert bad_wd["returncode"] == 43

    # Good mesh + broken watchdog MUST fail the combined verifier.
    chk_bad_wd = t4.verify_app_and_watchdog_launch_healthy(
        "vN_starts_and_verifies_siblings", good_mesh, bad_wd, expected_version="0.1.5"
    )
    assert not chk_bad_wd.passed
    assert "a4sx-watchdog" in chk_bad_wd.detail

    # Broken mesh + good watchdog MUST also fail the combined verifier.
    chk_bad_mesh = t4.verify_app_and_watchdog_launch_healthy(
        "vN_starts_and_verifies_siblings", bad_mesh, good_wd, expected_version="0.1.5"
    )
    assert not chk_bad_mesh.passed
    assert "a4sx-mesh" in chk_bad_mesh.detail


def test_expect_red_cli_contract_without_go(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    layout = t4.detect_platform_layout()
    monkeypatch.setattr(t4, "find_go_binary", lambda explicit=None: "/fake/go")
    monkeypatch.setattr(t4, "go_meets_min_version", lambda go_bin, repo_root: (True, "1.27.5"))
    monkeypatch.setattr(
        t4,
        "RepoGoDriver",
        lambda repo_root, work_dir, go_bin, lay: _UnimplementedRollbackDriver(lay),
    )

    rc_red = t4.main(
        [
            "--run",
            "--case",
            "all",
            "--fixture-mode",
            _fast_fixture_mode(),
            "--watchdog-idle-timeout-seconds",
            "0.1",
            "--expect-red",
            "--json",
        ]
    )
    out_red = capsys.readouterr().out
    assert rc_red == 0
    report = json.loads(out_red)
    assert report["schema_version"] == t4.SCHEMA_VERSION
    assert report["mode"] == "run"
    assert report["status"] == "RED"
    assert report["passed"] is False
    assert report["expect_red"] is True
    assert report["summary"]["cases_total"] == 3
    assert report["summary"]["cases_passed"] == 0

    case_by_id = {c["case_id"]: c for c in report["cases"]}
    c1 = {chk["name"]: chk for chk in case_by_id["broken-start"]["checks"]}
    assert c1["desktop_apply_succeeded"]["passed"] is True
    assert c1["user_state_intact_and_readable"]["passed"] is True
    assert c1["pending_journal_and_prev_backups_armed"]["passed"] is False
    assert c1["all_4_binaries_restored_to_vN"]["passed"] is False
    assert c1["journal_v1_rolled_back"]["passed"] is False
    assert c1["journal_v2_rolled_back"]["passed"] is False

    c2 = {chk["name"]: chk for chk in case_by_id["network-outage"]["checks"]}
    assert c2["all_4_binaries_stay_on_vN1"]["passed"] is True
    assert c2["vN1_starts_offline_and_verifies_siblings"]["passed"] is True
    assert c2["journal_v1_committed_without_bad_version"]["passed"] is False
    assert c2["journal_v2_committed_without_bad_version"]["passed"] is False

    c3 = {chk["name"]: chk for chk in case_by_id["broken-watchdog"]["checks"]}
    assert c3["desktop_apply_succeeded"]["passed"] is True
    assert c3["user_state_intact_and_readable"]["passed"] is True
    assert c3["pending_journal_and_prev_backups_armed"]["passed"] is False
    assert c3["all_4_binaries_restored_to_vN"]["passed"] is False
    assert c3["vN_starts_and_verifies_siblings"]["passed"] is False
    assert c3["journal_v1_rolled_back"]["passed"] is False
    assert c3["journal_v2_rolled_back"]["passed"] is False

    # Without --expect-red, the same RED baseline MUST exit 1.
    rc_normal = t4.main(
        [
            "--run",
            "--case",
            "broken-start",
            "--fixture-mode",
            _fast_fixture_mode(),
            "--watchdog-idle-timeout-seconds",
            "0.1",
            "--json",
        ]
    )
    _ = capsys.readouterr()
    assert rc_normal == 1


def test_live_repo_go_driver_green() -> None:
    go_bin = t4.find_go_binary()
    ok_go, reason = t4.go_meets_min_version(go_bin, REPO_ROOT)
    if not ok_go:
        pytest.skip(reason)

    res = subprocess.run(
        [
            sys.executable,
            str(TRIAL_SCRIPT),
            "--run",
            "--case",
            "all",
            "--fixture-mode",
            _fast_fixture_mode(),
            "--go",
            str(go_bin),
            "--json",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if (
        res.returncode == 2
        and os.environ.get("GOPROXY") == "off"
        and "module lookup disabled by GOPROXY=off" in res.stdout
    ):
        pytest.skip("offline GOPROXY=off sandbox without populated GOMODCACHE")
    assert res.returncode == 0, f"stderr={res.stderr}\nstdout={res.stdout}"
    report = json.loads(res.stdout)
    assert report["schema_version"] == t4.SCHEMA_VERSION
    assert report["mode"] == "run"
    assert report["status"] == "GREEN"
    assert report["passed"] is True
    assert report["expect_red"] is False
    assert report["summary"]["cases_total"] == 3
    assert report["summary"]["cases_passed"] == 3
    assert report["summary"]["checks_total"] == 24
    assert report["summary"]["checks_passed"] == 24
    assert report["summary"]["checks_failed"] == 0
    assert report["summary"]["failed_checks"] == []

    case_by_id = {c["case_id"]: c for c in report["cases"]}
    c1 = {chk["name"]: chk for chk in case_by_id["broken-start"]["checks"]}
    assert c1["desktop_apply_succeeded"]["passed"] is True
    assert c1["pending_journal_and_prev_backups_armed"]["passed"] is True
    assert c1["all_4_binaries_restored_to_vN"]["passed"] is True
    assert c1["vN_starts_and_verifies_siblings"]["passed"] is True
    assert c1["user_state_intact_and_readable"]["passed"] is True
    assert c1["journal_v1_rolled_back"]["passed"] is True
    assert c1["journal_v2_rolled_back"]["passed"] is True

    c2 = {chk["name"]: chk for chk in case_by_id["network-outage"]["checks"]}
    assert c2["desktop_apply_succeeded"]["passed"] is True
    assert c2["all_4_binaries_stay_on_vN1"]["passed"] is True
    assert c2["vN1_starts_offline_and_verifies_siblings"]["passed"] is True
    assert c2["user_state_intact_and_readable"]["passed"] is True
    assert c2["journal_v1_committed_without_bad_version"]["passed"] is True
    assert c2["journal_v2_committed_without_bad_version"]["passed"] is True
    assert c2["prev_backups_cleaned_up"]["passed"] is True

    c3 = {chk["name"]: chk for chk in case_by_id["broken-watchdog"]["checks"]}
    assert c3["within_deadline"]["passed"] is True
    assert c3["desktop_apply_succeeded"]["passed"] is True
    assert c3["pending_journal_and_prev_backups_armed"]["passed"] is True
    assert c3["all_4_binaries_restored_to_vN"]["passed"] is True
    assert c3["vN_starts_and_verifies_siblings"]["passed"] is True
    assert c3["user_state_intact_and_readable"]["passed"] is True
    assert c3["journal_v1_rolled_back"]["passed"] is True
    assert c3["journal_v2_rolled_back"]["passed"] is True
    c3_diag = case_by_id["broken-watchdog"]["diagnostics"]
    assert c3_diag["broken_vN1_mesh_boot"]["returncode"] == 42
    assert c3_diag["recover_runs"][0]["watchdog_exit_code"] == 43
    assert c3_diag["recover_runs"][-1]["rolled_back"] is True
    assert c3_diag["post_rollback_recover_boot"]["returncode"] == 0
