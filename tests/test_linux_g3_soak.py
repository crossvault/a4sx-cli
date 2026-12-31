"""Unit tests for tools/linux_g3_soak.py (G3 Linux unattended soak + T5 probe)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import linux_g3_soak as soak


def _fake_cmd(
    *,
    unit_active: str = "active",
    main_pid: int = 4242,
    n_restarts: int = 1,
    diag_doc: dict | None = None,
    live_rc: int = 0,
    live_out: str = "delivered",
    live_err: str = "",
    offline_rc: int = 1,
    offline_out: str = "",
    offline_err: str = "notice: peer offline",
):
    sent_payloads: list[list[str]] = []

    def runner(cmd: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
        if cmd[:2] == ["systemctl", "--user"]:
            if "is-active" in cmd:
                return (0 if unit_active == "active" else 3, unit_active + "\n", "")
            if "show" in cmd:
                return (0, f"MainPID={main_pid}\nNRestarts={n_restarts}\n", "")
        if len(cmd) >= 3 and cmd[1:3] == ["cell", "diagnose"]:
            doc = diag_doc if diag_doc is not None else {
                "v": 1,
                "diagnosis": {
                    "meshes": [
                        {
                            "registered": True,
                            "mesh_status": "up",
                            "peers": [
                                {"name": "peer-a", "link": "direct"},
                                {"name": "peer-b", "link": "relay"},
                            ],
                        }
                    ],
                    "errors": [],
                },
            }
            return (0, json.dumps(doc), "")
        if len(cmd) >= 3 and cmd[1:3] == ["mesh", "send"]:
            sent_payloads.append(list(cmd))
            if any("G3-SOAK-OFFLINE" in arg for arg in cmd):
                return (offline_rc, offline_out, offline_err)
            return (live_rc, live_out, live_err)
        raise AssertionError(f"unexpected command: {cmd}")

    return runner, sent_payloads


def test_proc_rss_and_fd_parsing(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    pid_dir = proc / "1234"
    fd_dir = pid_dir / "fd"
    fd_dir.mkdir(parents=True)
    (pid_dir / "status").write_text(
        "Name:\ta4sx-grok\nVmPeak:\t512000 kB\nVmRSS:\t48120 kB\nThreads:\t4\n",
        encoding="utf-8",
    )
    for i in range(7):
        (fd_dir / str(i)).write_text("", encoding="utf-8")

    rss_kib, fd_count = soak.read_proc_metrics(1234, proc_root=proc)
    assert rss_kib == 48120
    assert fd_count == 7

    # Non-existent PID degrades cleanly to None.
    assert soak.read_proc_metrics(999999, proc_root=proc) == (None, None)
    assert soak.read_proc_metrics(0, proc_root=proc) == (None, None)


def test_single_tick_csv_and_markdown_append(tmp_path: Path) -> None:
    out_dir = tmp_path / "soak"
    proc = tmp_path / "proc"
    (proc / "sys" / "kernel" / "random").mkdir(parents=True)
    (proc / "sys" / "kernel" / "random" / "boot_id").write_text(
        "11111111-2222-3333-4444-555555555555\n", encoding="utf-8"
    )
    (proc / "4242" / "fd").mkdir(parents=True)
    (proc / "4242" / "status").write_text("VmRSS:\t16384 kB\n", encoding="utf-8")
    for i in range(3):
        (proc / "4242" / "fd" / str(i)).write_text("", encoding="utf-8")

    runner, _ = _fake_cmd(main_pid=4242, n_restarts=2)

    row1 = soak.run_tick(
        cell="grok-linux",
        out_dir=out_dir,
        unit="a4sx-grok-linux.service",
        peer="peer-a",
        offline_peer="peer-off",
        a4sx_bin="a4sx",
        proc_root=proc,
        cmd_runner=runner,
    )
    row2 = soak.run_tick(
        cell="grok-linux",
        out_dir=out_dir,
        unit="a4sx-grok-linux.service",
        peer="peer-a",
        offline_peer="peer-off",
        a4sx_bin="a4sx",
        proc_root=proc,
        cmd_runner=runner,
    )

    csv_path = out_dir / "soak.csv"
    md_path = out_dir / "soak.md"
    assert csv_path.is_file()
    assert md_path.is_file()

    with csv_path.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2
    assert rows[0]["seq"] == "1"
    assert rows[1]["seq"] == "2"
    assert rows[0]["boot_id"] == "11111111-2222-3333-4444-555555555555"
    assert rows[0]["post_reboot"] == "0"
    assert rows[1]["post_reboot"] == "0"
    assert rows[0]["unit_state"] == "active"
    assert rows[0]["main_pid"] == "4242"
    assert rows[0]["n_restarts"] == "2"
    assert rows[0]["vm_rss_kib"] == "16384"
    assert rows[0]["fd_count"] == "3"
    assert rows[0]["mesh_up"] == "1"
    assert rows[0]["links_count"] == "2"
    assert rows[0]["errors_count"] == "0"
    assert row1["seq"] == 1 and row2["seq"] == 2

    md_lines = [ln for ln in md_path.read_text(encoding="utf-8").splitlines() if ln.startswith("|")]
    # Header + separator + 2 data rows
    assert len(md_lines) == 4


def test_boot_id_change_sets_post_reboot(tmp_path: Path) -> None:
    out_dir = tmp_path / "soak"
    proc = tmp_path / "proc"
    boot_file = proc / "sys" / "kernel" / "random" / "boot_id"
    boot_file.parent.mkdir(parents=True)
    runner, _ = _fake_cmd(main_pid=0)

    boot_file.write_text("aaaaaaaa-0000-0000-0000-000000000001\n", encoding="utf-8")
    r1 = soak.run_tick(
        cell="c1", out_dir=out_dir, proc_root=proc, cmd_runner=runner
    )
    assert r1["post_reboot"] == 0

    boot_file.write_text("bbbbbbbb-0000-0000-0000-000000000002\n", encoding="utf-8")
    r2 = soak.run_tick(
        cell="c1", out_dir=out_dir, proc_root=proc, cmd_runner=runner
    )
    assert r2["post_reboot"] == 1
    assert r2["boot_id"] == "bbbbbbbb-0000-0000-0000-000000000002"

    # Subsequent tick on the new boot returns to 0.
    r3 = soak.run_tick(
        cell="c1", out_dir=out_dir, proc_root=proc, cmd_runner=runner
    )
    assert r3["post_reboot"] == 0


def test_t5_live_ping_and_offline_sender_notice(tmp_path: Path) -> None:
    out_dir = tmp_path / "soak"
    proc = tmp_path / "proc"
    runner_ok, sent = _fake_cmd(
        main_pid=0,
        live_rc=0,
        live_out="delivered",
        offline_rc=1,
        offline_err="peer stopped; delivery failed",
    )

    r1 = soak.run_tick(
        cell="c1",
        out_dir=out_dir,
        peer="peer-live",
        offline_peer="peer-stopped",
        proc_root=proc,
        cmd_runner=runner_ok,
    )
    assert r1["live_status"] == "ok"
    assert isinstance(r1["live_rtt_ms"], int) and r1["live_rtt_ms"] >= 0
    assert r1["offline_notice_ok"] == 1
    assert any("G3-SOAK #1" in arg for cmd in sent for arg in cmd)
    assert any("G3-SOAK-OFFLINE #1" in arg for cmd in sent for arg in cmd)

    # Silent success on an offline peer MUST fail T5 verification (offline_notice_ok == 0).
    runner_silent, _ = _fake_cmd(
        main_pid=0,
        live_rc=0,
        live_out="delivered",
        offline_rc=0,
        offline_out="ok",
        offline_err="",
    )
    r2 = soak.run_tick(
        cell="c1",
        out_dir=out_dir,
        peer="peer-live",
        offline_peer="peer-stopped",
        proc_root=proc,
        cmd_runner=runner_silent,
    )
    assert r2["offline_notice_ok"] == 0


def test_emit_systemd_outputs_valid_service_and_timer(capsys: pytest.CaptureFixture[str]) -> None:
    rc = soak.main(
        [
            "--cell",
            "grok-g3",
            "--unit",
            "a4sx-grok-g3.service",
            "--peer",
            "peer-a",
            "--offline-peer",
            "peer-off",
            "--out-dir",
            "/var/tmp/g3-soak",
            "--interval",
            "300",
            "--emit-systemd",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "[Unit]" in out
    assert "[Service]" in out
    assert "[Timer]" in out
    assert "[Install]" in out
    assert "0600" in out
    assert "--once" in out
    assert "--cell grok-g3" in out
    assert "OnUnitActiveSec=300s" in out
    assert "Persistent=true" in out
    assert "WantedBy=timers.target" in out


def test_zero_secrets_logged(tmp_path: Path) -> None:
    out_dir = tmp_path / "soak"
    proc = tmp_path / "proc"
    canary_token = "ghp_CANARYSECRETTOKEN9876543210abcdef"
    canary_bearer = "Bearer sk-canary-live-secret-999999999"
    canary_body = "TOP_SECRET_MESSAGE_BODY_XYZ"

    diag_doc = {
        "v": 1,
        "diagnosis": {
            "meshes": [{"registered": True, "mesh_status": "up", "peers": []}],
            "errors": [{"msg": f"auth failed with {canary_token} and {canary_bearer}"}],
        },
    }
    runner, _ = _fake_cmd(
        main_pid=0,
        diag_doc=diag_doc,
        live_rc=1,
        live_out=f"body={canary_body} {canary_token}",
        live_err=f"denied {canary_bearer}",
        offline_rc=1,
        offline_err=f"offline {canary_token} {canary_body}",
    )

    soak.run_tick(
        cell="c1",
        out_dir=out_dir,
        peer="peer-live",
        offline_peer="peer-off",
        proc_root=proc,
        cmd_runner=runner,
    )

    csv_text = (out_dir / "soak.csv").read_text(encoding="utf-8")
    md_text = (out_dir / "soak.md").read_text(encoding="utf-8")
    combined = csv_text + "\n" + md_text
    assert canary_token not in combined
    assert canary_bearer not in combined
    assert "sk-canary" not in combined
    assert canary_body not in combined
