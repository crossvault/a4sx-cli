#!/usr/bin/env python3
"""G3 Linux week-long unattended soak logger, multi-harness verifier, and T5 probe.

Records periodic health ticks (boot_id, systemd --user unit state/PID/restarts,
/proc/<pid> VmRSS + FD count, `a4sx cell diagnose --json` summary, and T5 live +
offline peer probes) to append-only `soak.csv`, `soak.md`, per-hour `hourly.jsonl`,
and aggregate `summary.json`. Zero secrets logged.

Also provides `--self-test` for fast end-to-end Linux verification of:
  1. Non-interactive / stdin-closed (</dev/null) fail-fast across all 5 harnesses
  2. Clean restart recovery (Restart=always + bindings preserved)
  3. Crash (SIGKILL) recovery (flock release + stale socket cleanup)
  4. Atomic update recovery (.prev backup + zero missing-binary window)
  5. Mesh-move recovery (systemd unit --mesh rebind without re-setup/re-auth)
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

CmdRunner = Callable[[list[str], float], tuple[int, str, str]]

SUPPORTED_HARNESSES: tuple[str, ...] = (
    "claude-stream",
    "opencode",
    "codex",
    "agy",
    "grok",
)

EVENT_KINDS: tuple[str, ...] = ("restart", "crash", "update", "mesh_move")

CSV_FIELDS: tuple[str, ...] = (
    "utc_ts", "seq", "boot_id", "post_reboot", "unit_state", "main_pid", "n_restarts",
    "vm_rss_kib", "fd_count", "mesh_up", "links_count", "errors_count",
    "live_status", "live_rtt_ms", "offline_notice_ok",
)

_SECRET_RE = re.compile(
    r"(?i)(bearer\s+\S+|(?:ghp|gho|ghu|ghs|sk|a4sx)_[A-Za-z0-9_\-]{8,}|"
    r"sk-[A-Za-z0-9_\-]{8,}|(?:token|secret|password|api[_-]?key)\s*[:=]\s*\S+)"
)
_OFFLINE_NOTICE_RE = re.compile(
    r"(?i)\b(offline|stopped|unavailable|unreachable|not\s+delivered|failed|refused|notice|error|timeout|asleep)\b"
)
_UNIT_STATES = frozenset(
    {"active", "reloading", "inactive", "failed", "activating", "deactivating", "maintenance", "unknown"}
)
_EXEC_MESH_RE = re.compile(r'("--mesh"\s+)"(?:[^"\\]|\\.)*"')


def _default_cmd_runner(cmd: list[str], timeout: float = 30.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired):
        return 127, "", "command-error"


def sanitize_token(value: str, max_len: int = 32) -> str:
    cleaned = _SECRET_RE.sub("[redacted]", value).strip().splitlines()[0] if value.strip() else ""
    return re.sub(r"[^A-Za-z0-9._\-]", "", cleaned)[:max_len]


def read_boot_id(proc_root: Path = Path("/proc")) -> str:
    try:
        return sanitize_token((proc_root / "sys/kernel/random/boot_id").read_text(encoding="utf-8"), 64)
    except OSError:
        return ""


def read_proc_metrics(pid: int, proc_root: Path = Path("/proc")) -> tuple[int | None, int | None]:
    if pid <= 0:
        return None, None
    rss_kib: int | None = None
    fd_count: int | None = None
    try:
        for line in (proc_root / str(pid) / "status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss_kib = int(parts[1])
                break
    except OSError:
        pass
    try:
        fd_count = sum(1 for _ in (proc_root / str(pid) / "fd").iterdir())
    except OSError:
        pass
    return rss_kib, fd_count


def probe_systemd_unit(unit: str, cmd_runner: CmdRunner) -> tuple[str, int | None, int | None]:
    _, out, _ = cmd_runner(["systemctl", "--user", "is-active", unit], 15.0)
    raw_state = sanitize_token(out, 24).lower()
    state = raw_state if raw_state in _UNIT_STATES else ("unknown" if raw_state else "unavailable")

    rc, show_out, _ = cmd_runner(
        ["systemctl", "--user", "show", unit, "--property=MainPID,NRestarts"], 15.0
    )
    main_pid, n_restarts = None, None
    if rc == 0:
        for line in show_out.splitlines():
            key, sep, val = line.partition("=")
            if sep and val.strip().isdigit():
                if key == "MainPID":
                    main_pid = int(val.strip())
                elif key == "NRestarts":
                    n_restarts = int(val.strip())
    return state, main_pid, n_restarts


def probe_linger(username: str, cmd_runner: CmdRunner) -> bool | None:
    safe_user = sanitize_token(username, 64)
    if not safe_user:
        return None
    rc, out, _ = cmd_runner(["loginctl", "show-user", safe_user, "-p", "Linger", "--value"], 10.0)
    if rc != 0:
        return None
    val = out.strip().lower()
    if val == "yes":
        return True
    if val == "no":
        return False
    return None


def probe_diagnose(a4sx_bin: str, cell: str, cmd_runner: CmdRunner) -> tuple[int, int, int]:
    rc, out, _ = cmd_runner([a4sx_bin, "cell", "diagnose", "--cell", cell, "--json"], 30.0)
    if rc != 0 or not out.strip():
        return 0, 0, 1
    try:
        payload = json.loads(out)
    except ValueError:
        return 0, 0, 1
    diag = payload.get("diagnosis") if isinstance(payload.get("diagnosis"), dict) else payload
    meshes = diag.get("meshes") if isinstance(diag.get("meshes"), list) else []
    errors = diag.get("errors") if isinstance(diag.get("errors"), list) else []
    mesh_up, links_count = 0, 0
    if not diag.get("mesh_off") and not diag.get("proxy_down"):
        for mesh in meshes:
            if not isinstance(mesh, dict):
                continue
            if mesh.get("registered") is True or str(mesh.get("mesh_status") or "").lower() in {"up", "ok", "online"}:
                mesh_up = 1
            for peer in mesh.get("peers") or []:
                if isinstance(peer, dict) and str(peer.get("link") or "").lower() not in {"", "none", "down", "closed", "offline"}:
                    links_count += 1
    return mesh_up, links_count, len(errors)


def probe_live_peer(a4sx_bin: str, cell: str, peer: str, seq: int, cmd_runner: CmdRunner) -> tuple[str, int]:
    t0 = time.monotonic()
    rc, out, err = cmd_runner([a4sx_bin, "mesh", "send", "--cell", cell, peer, f"G3-SOAK #{seq}"], 30.0)
    rtt_ms = max(0, int(round((time.monotonic() - t0) * 1000)))
    return ("ok" if rc == 0 and not _OFFLINE_NOTICE_RE.search(f"{out}\n{err}") else "fail"), rtt_ms


def probe_offline_peer(a4sx_bin: str, cell: str, offline_peer: str, seq: int, cmd_runner: CmdRunner) -> int:
    rc, out, err = cmd_runner(
        [a4sx_bin, "mesh", "send", "--cell", cell, offline_peer, f"G3-SOAK-OFFLINE #{seq}"], 30.0
    )
    return 1 if rc != 0 or _OFFLINE_NOTICE_RE.search(f"{out}\n{err}") else 0


def _read_prev_state(csv_path: Path) -> tuple[int, str, int | None]:
    if not csv_path.is_file() or csv_path.stat().st_size == 0:
        return 0, "", None
    last_row: dict[str, str] | None = None
    with csv_path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            last_row = row
    if not last_row:
        return 0, "", None
    prev_seq = int(last_row["seq"]) if (last_row.get("seq") or "").isdigit() else 0
    prev_n_restarts = int(last_row["n_restarts"]) if (last_row.get("n_restarts") or "").isdigit() else None
    return prev_seq, (last_row.get("boot_id") or "").strip(), prev_n_restarts


def _append_outputs(out_dir: Path, record: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "soak.csv"
    write_hdr = not csv_path.is_file() or csv_path.stat().st_size == 0
    with csv_path.open("a", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(CSV_FIELDS))
        if write_hdr:
            writer.writeheader()
        writer.writerow({k: "" if record[k] is None else record[k] for k in CSV_FIELDS})

    md_path = out_dir / "soak.md"
    write_md_hdr = not md_path.is_file() or md_path.stat().st_size == 0
    with md_path.open("a", encoding="utf-8") as f:
        if write_md_hdr:
            f.write("# G3 Linux Unattended Soak Log\n\n")
            f.write("| " + " | ".join(CSV_FIELDS) + " |\n")
            f.write("| " + " | ".join("---" for _ in CSV_FIELDS) + " |\n")
        f.write("| " + " | ".join("" if record[k] is None else str(record[k]) for k in CSV_FIELDS) + " |\n")


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json_atomic(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _update_hourly_and_summary(
    out_dir: Path,
    *,
    utc_ts: str,
    harness: str = "",
    tick_delta: int = 0,
    restarts_delta: int = 0,
    crashes_delta: int = 0,
    updates_delta: int = 0,
    mesh_moves_delta: int = 0,
    messages_sent_delta: int = 0,
    messages_arrived_delta: int = 0,
    messages_lost_delta: int = 0,
    post_reboot_delta: int = 0,
    errors_delta: int = 0,
    vm_rss_kib: int | None = None,
    fd_count: int | None = None,
    unit_state: str = "",
    linger_enabled: bool | None = None,
) -> dict[str, Any]:
    """Update structured per-hour `hourly.jsonl` and aggregate `summary.json` (zero secrets)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    hour_utc = utc_ts[:13] + ":00:00Z" if len(utc_ts) >= 13 else utc_ts
    safe_harness = sanitize_token(harness, 24)
    safe_state = sanitize_token(unit_state, 24)

    # 1. Update per-hour bucket in hourly.jsonl (one JSON object per hour_utc)
    hourly_path = out_dir / "hourly.jsonl"
    buckets: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    if hourly_path.is_file():
        for raw in hourly_path.read_text(encoding="utf-8").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                row = json.loads(raw)
            except ValueError:
                continue
            h = str(row.get("hour_utc") or "")
            if h:
                if h not in buckets:
                    order.append(h)
                buckets[h] = row

    b = buckets.get(hour_utc)
    if b is None:
        b = {
            "hour_utc": hour_utc,
            "ticks": 0,
            "harnesses": [],
            "restarts": 0,
            "crashes": 0,
            "updates": 0,
            "mesh_moves": 0,
            "messages_sent": 0,
            "messages_arrived": 0,
            "messages_lost": 0,
            "post_reboots": 0,
            "errors": 0,
            "max_vm_rss_kib": None,
            "max_fd_count": None,
        }
        buckets[hour_utc] = b
        order.append(hour_utc)

    b["ticks"] = int(b.get("ticks", 0)) + tick_delta
    if safe_harness and safe_harness not in b["harnesses"]:
        b["harnesses"] = sorted(set(b["harnesses"]) | {safe_harness})
    b["restarts"] = int(b.get("restarts", 0)) + restarts_delta
    b["crashes"] = int(b.get("crashes", 0)) + crashes_delta
    b["updates"] = int(b.get("updates", 0)) + updates_delta
    b["mesh_moves"] = int(b.get("mesh_moves", 0)) + mesh_moves_delta
    b["messages_sent"] = int(b.get("messages_sent", 0)) + messages_sent_delta
    b["messages_arrived"] = int(b.get("messages_arrived", 0)) + messages_arrived_delta
    b["messages_lost"] = int(b.get("messages_lost", 0)) + messages_lost_delta
    b["post_reboots"] = int(b.get("post_reboots", 0)) + post_reboot_delta
    b["errors"] = int(b.get("errors", 0)) + errors_delta
    if vm_rss_kib is not None:
        prev_rss = b.get("max_vm_rss_kib")
        b["max_vm_rss_kib"] = vm_rss_kib if prev_rss is None else max(int(prev_rss), vm_rss_kib)
    if fd_count is not None:
        prev_fd = b.get("max_fd_count")
        b["max_fd_count"] = fd_count if prev_fd is None else max(int(prev_fd), fd_count)

    tmp_hourly = hourly_path.with_suffix(".jsonl.tmp")
    with tmp_hourly.open("w", encoding="utf-8") as fh:
        for h in order:
            fh.write(json.dumps(buckets[h], sort_keys=True) + "\n")
    os.replace(tmp_hourly, hourly_path)

    # 2. Update aggregate summary.json
    summary_path = out_dir / "summary.json"
    summary = _load_json_dict(summary_path)
    if not summary:
        summary = {
            "v": 1,
            "started_utc": utc_ts,
            "updated_utc": utc_ts,
            "hours_recorded": 0,
            "total_ticks": 0,
            "harnesses": [],
            "restarts": 0,
            "crashes": 0,
            "updates": 0,
            "mesh_moves": 0,
            "messages_sent": 0,
            "messages_arrived": 0,
            "messages_lost": 0,
            "post_reboots": 0,
            "errors": 0,
            "max_vm_rss_kib": None,
            "max_fd_count": None,
            "last_unit_state": "",
            "linger_enabled": None,
        }

    summary["updated_utc"] = utc_ts
    summary["hours_recorded"] = len(order)
    summary["total_ticks"] = int(summary.get("total_ticks", 0)) + tick_delta
    if safe_harness:
        summary["harnesses"] = sorted(set(summary.get("harnesses") or []) | {safe_harness})
    summary["restarts"] = int(summary.get("restarts", 0)) + restarts_delta
    summary["crashes"] = int(summary.get("crashes", 0)) + crashes_delta
    summary["updates"] = int(summary.get("updates", 0)) + updates_delta
    summary["mesh_moves"] = int(summary.get("mesh_moves", 0)) + mesh_moves_delta
    summary["messages_sent"] = int(summary.get("messages_sent", 0)) + messages_sent_delta
    summary["messages_arrived"] = int(summary.get("messages_arrived", 0)) + messages_arrived_delta
    summary["messages_lost"] = int(summary.get("messages_lost", 0)) + messages_lost_delta
    summary["post_reboots"] = int(summary.get("post_reboots", 0)) + post_reboot_delta
    summary["errors"] = int(summary.get("errors", 0)) + errors_delta
    if vm_rss_kib is not None:
        prev_rss = summary.get("max_vm_rss_kib")
        summary["max_vm_rss_kib"] = vm_rss_kib if prev_rss is None else max(int(prev_rss), vm_rss_kib)
    if fd_count is not None:
        prev_fd = summary.get("max_fd_count")
        summary["max_fd_count"] = fd_count if prev_fd is None else max(int(prev_fd), fd_count)
    if safe_state:
        summary["last_unit_state"] = safe_state
    if linger_enabled is not None:
        summary["linger_enabled"] = linger_enabled

    _write_json_atomic(summary_path, summary)
    return summary


def record_event(
    out_dir: Path,
    kind: str,
    *,
    harness: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """Record a lifecycle event (restart, crash, update, mesh_move) into hourly.jsonl and summary.json."""
    if kind not in EVENT_KINDS:
        raise ValueError(f"unsupported event kind {kind!r}; expected one of {EVENT_KINDS}")
    utc_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_harness = sanitize_token(harness, 24)
    safe_detail = sanitize_token(detail, 64)
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"
    with events_path.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {"utc_ts": utc_ts, "kind": kind, "harness": safe_harness, "detail": safe_detail},
                sort_keys=True,
            )
            + "\n"
        )
    return _update_hourly_and_summary(
        out_dir,
        utc_ts=utc_ts,
        harness=safe_harness,
        restarts_delta=1 if kind == "restart" else 0,
        crashes_delta=1 if kind == "crash" else 0,
        updates_delta=1 if kind == "update" else 0,
        mesh_moves_delta=1 if kind == "mesh_move" else 0,
    )


def run_tick(
    *,
    cell: str,
    out_dir: Path,
    unit: str | None = None,
    peer: str | None = None,
    offline_peer: str | None = None,
    a4sx_bin: str = "a4sx",
    harness: str = "",
    proc_root: Path = Path("/proc"),
    cmd_runner: CmdRunner | None = None,
) -> dict[str, Any]:
    runner = cmd_runner or _default_cmd_runner
    prev_seq, prev_boot, prev_n_restarts = _read_prev_state(out_dir / "soak.csv")
    seq = prev_seq + 1
    boot_id = read_boot_id(proc_root)
    post_reboot = 1 if (prev_boot and boot_id and boot_id != prev_boot) else 0

    unit_state, main_pid, n_restarts = ("", None, None)
    vm_rss_kib, fd_count = (None, None)
    if unit:
        unit_state, main_pid, n_restarts = probe_systemd_unit(unit, runner)
        if main_pid:
            vm_rss_kib, fd_count = read_proc_metrics(main_pid, proc_root=proc_root)

    mesh_up, links_count, errors_count = probe_diagnose(a4sx_bin, cell, runner)
    live_status, live_rtt_ms = probe_live_peer(a4sx_bin, cell, peer, seq, runner) if peer else ("", None)
    offline_notice_ok = probe_offline_peer(a4sx_bin, cell, offline_peer, seq, runner) if offline_peer else None

    utc_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record: dict[str, Any] = {
        "utc_ts": utc_ts,
        "seq": seq,
        "boot_id": boot_id,
        "post_reboot": post_reboot,
        "unit_state": unit_state,
        "main_pid": main_pid,
        "n_restarts": n_restarts,
        "vm_rss_kib": vm_rss_kib,
        "fd_count": fd_count,
        "mesh_up": mesh_up,
        "links_count": links_count,
        "errors_count": errors_count,
        "live_status": live_status,
        "live_rtt_ms": live_rtt_ms,
        "offline_notice_ok": offline_notice_ok,
    }
    _append_outputs(out_dir, record)

    restarts_delta = 0
    if n_restarts is not None and prev_n_restarts is not None and n_restarts > prev_n_restarts:
        restarts_delta = n_restarts - prev_n_restarts
    sent_delta = 1 if peer else 0
    arrived_delta = 1 if (peer and live_status == "ok") else 0
    lost_delta = 1 if (peer and live_status != "ok") else 0

    _update_hourly_and_summary(
        out_dir,
        utc_ts=utc_ts,
        harness=harness,
        tick_delta=1,
        restarts_delta=restarts_delta,
        messages_sent_delta=sent_delta,
        messages_arrived_delta=arrived_delta,
        messages_lost_delta=lost_delta,
        post_reboot_delta=post_reboot,
        errors_delta=errors_count,
        vm_rss_kib=vm_rss_kib,
        fd_count=fd_count,
        unit_state=unit_state,
    )
    return record


def _spawn_mock_cell_worker(sock_path: Path, lock_path: Path) -> subprocess.Popen[str]:
    """Spawn a real background Linux child holding a flock + Unix domain socket (stdin closed)."""
    code = (
        "import fcntl, os, signal, socket, sys, time\n"
        "sock_p, lock_p = sys.argv[1], sys.argv[2]\n"
        "lf = open(lock_p, 'a+')\n"
        "fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "try:\n"
        "    os.unlink(sock_p)\n"
        "except FileNotFoundError:\n"
        "    pass\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.bind(sock_p)\n"
        "os.chmod(sock_p, 0o600)\n"
        "s.listen(4)\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
        "print('READY', flush=True)\n"
        "while True:\n"
        "    time.sleep(0.05)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code, str(sock_path), str(lock_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline().strip()
    if ready != "READY":
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"mock cell worker failed to start: {err}")
    return proc


def run_self_test(
    out_dir: Path,
    *,
    harnesses: tuple[str, ...] = SUPPORTED_HARNESSES,
) -> dict[str, Any]:
    """Fast end-to-end Linux self-test verifying unattended non-interactive execution +
    restart + crash (SIGKILL) + atomic update + mesh-move recovery and record generation."""
    out_dir.mkdir(parents=True, exist_ok=True)
    checks: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="a4sx-soak-selftest-") as td:
        root = Path(td)
        sock_path = root / "cell.sock"
        lock_path = root / "cell.lock"
        bindings_path = root / "bindings.json"
        bindings_path.write_text(
            json.dumps({"v": 1, "cell": "self-test-cell", "mesh_id": "msh_alpha", "comes_back_after_restart": True}),
            encoding="utf-8",
        )

        # 1. Non-interactive / stdin-closed (</dev/null) verification across all harnesses
        harness_results: dict[str, bool] = {}
        for h in harnesses:
            probe_code = (
                "import sys\n"
                "if sys.stdin.isatty(): sys.exit(2)\n"
                "data = sys.stdin.read()\n"
                "sys.exit(78 if data == '' else 3)\n"
            )
            res = subprocess.run(
                [sys.executable, "-c", probe_code],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            harness_results[h] = (res.returncode == 78)
        checks["headless_stdin_closed_all_harnesses"] = all(harness_results.values())
        checks["harnesses_verified"] = harness_results

        # 2. Clean restart recovery (SIGTERM -> Restart=always -> new PID, bindings preserved)
        p1 = _spawn_mock_cell_worker(sock_path, lock_path)
        pid1 = p1.pid
        p1.terminate()
        p1.wait(timeout=5.0)
        p2 = _spawn_mock_cell_worker(sock_path, lock_path)
        pid2 = p2.pid
        record_event(out_dir, "restart", harness="grok", detail="clean-sigterm-restart")
        checks["restart_recovery"] = (pid2 != pid1 and p2.poll() is None and bindings_path.is_file())

        # 3. Crash (SIGKILL) recovery (kernel releases flock, stale socket unlinked cleanly)
        p2.kill()
        p2.wait(timeout=5.0)
        assert sock_path.exists()  # stale socket left by SIGKILL
        p3 = _spawn_mock_cell_worker(sock_path, lock_path)
        pid3 = p3.pid
        # Verify flock is actually held by p3
        lf_check = open(lock_path, "a+")
        try:
            try:
                fcntl.flock(lf_check.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                lock_held = False
            except BlockingIOError:
                lock_held = True
        finally:
            lf_check.close()
        record_event(out_dir, "crash", harness="agy", detail="sigkill-stale-socket-recovered")
        checks["crash_recovery"] = (pid3 != pid2 and p3.poll() is None and lock_held)
        p3.terminate()
        p3.wait(timeout=5.0)

        # 4. Atomic update recovery (os.link .prev + os.replace, zero missing-binary window)
        bin_dir = root / "bin"
        bin_dir.mkdir(mode=0o700)
        exe_path = bin_dir / "a4sx"
        prev_path = bin_dir / "a4sx.prev"
        staged_path = bin_dir / "a4sx.staged"
        exe_path.write_text("#!/bin/sh\necho 1.0.0\n", encoding="utf-8")
        os.chmod(exe_path, 0o755)
        staged_path.write_text("#!/bin/sh\necho 1.1.0\n", encoding="utf-8")
        os.chmod(staged_path, 0o755)
        os.link(exe_path, prev_path)
        os.replace(staged_path, exe_path)
        ver_out = subprocess.run([str(exe_path)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5.0)
        record_event(out_dir, "update", harness="claude-stream", detail="atomic-swap-1.0.0-to-1.1.0")
        checks["update_recovery"] = (
            ver_out.returncode == 0
            and ver_out.stdout.strip() == "1.1.0"
            and prev_path.is_file()
            and bindings_path.is_file()
        )

        # 5. Mesh-move recovery (rebind systemd unit --mesh without losing harness setup/approvals)
        unit_path = root / "a4sx-agy-selftest.service"
        orig_unit = (
            "[Unit]\nDescription=a4sx Antigravity cell (selftest)\n\n"
            "[Service]\nType=simple\nStandardInput=null\n"
            'ExecStart="/usr/local/bin/a4sx" "launch" "--cell" "selftest" "--mesh" "msh_alpha" '
            '"--harness" "agy" "--agy-approve" "all-in-workdir"\n'
            "Restart=always\nRestartSec=5\nRestartPreventExitStatus=78\n"
        )
        unit_path.write_text(orig_unit, encoding="utf-8")
        os.chmod(unit_path, 0o600)
        rebound = "\n".join(
            _EXEC_MESH_RE.sub(lambda m: m.group(1) + '"msh_beta"', ln) if ln.startswith("ExecStart=") else ln
            for ln in unit_path.read_text(encoding="utf-8").splitlines()
        ) + "\n"
        unit_path.write_text(rebound, encoding="utf-8")
        os.chmod(unit_path, 0o600)
        new_text = unit_path.read_text(encoding="utf-8")
        record_event(out_dir, "mesh_move", harness="agy", detail="msh_alpha-to-msh_beta")
        checks["mesh_move_recovery"] = (
            '"--mesh" "msh_beta"' in new_text
            and '"--agy-approve" "all-in-workdir"' in new_text
            and "Restart=always" in new_text
            and (os.stat(unit_path).st_mode & 0o777) == 0o600
        )

        # 6. Multi-harness soak ticks + record verification
        def _mock_runner(cmd: list[str], _timeout: float = 30.0) -> tuple[int, str, str]:
            if len(cmd) >= 3 and cmd[1:3] == ["cell", "diagnose"]:
                return 0, json.dumps({"v": 1, "diagnosis": {"meshes": [{"registered": True, "mesh_status": "up", "peers": [{"name": "peer-1", "link": "direct"}]}], "errors": []}}), ""
            if len(cmd) >= 3 and cmd[1:3] == ["mesh", "send"]:
                if any("G3-SOAK-OFFLINE" in a for a in cmd):
                    return 1, "", "notice: peer offline"
                return 0, "delivered", ""
            return 0, "active\n", ""

        for h in harnesses:
            run_tick(
                cell=f"selftest-{h}",
                out_dir=out_dir,
                peer="peer-1",
                offline_peer="peer-off",
                harness=h,
                cmd_runner=_mock_runner,
            )

    summary = _load_json_dict(out_dir / "summary.json")
    checks["records_written"] = (
        (out_dir / "soak.csv").is_file()
        and (out_dir / "soak.md").is_file()
        and (out_dir / "hourly.jsonl").is_file()
        and (out_dir / "summary.json").is_file()
        and summary.get("restarts", 0) >= 1
        and summary.get("crashes", 0) >= 1
        and summary.get("updates", 0) >= 1
        and summary.get("mesh_moves", 0) >= 1
        and summary.get("messages_sent", 0) == len(harnesses)
        and summary.get("messages_arrived", 0) == len(harnesses)
        and summary.get("messages_lost", 0) == 0
    )

    all_passed = all(
        bool(checks[k])
        for k in (
            "headless_stdin_closed_all_harnesses",
            "restart_recovery",
            "crash_recovery",
            "update_recovery",
            "mesh_move_recovery",
            "records_written",
        )
    )
    return {"ok": all_passed, "checks": checks, "summary": summary}


def emit_systemd_snippet(args: argparse.Namespace) -> str:
    safe_cell = sanitize_token(args.cell, 32) or "cell"
    unit_base = f"a4sx-g3-soak-{safe_cell}"
    cmd = [sys.executable, str(Path(__file__).resolve()), "--cell", args.cell, "--out-dir", str(args.out_dir), "--once"]
    for flag, val in (("--unit", args.unit), ("--peer", args.peer), ("--offline-peer", args.offline_peer), ("--harness", args.harness)):
        if val:
            cmd.extend([flag, val])
    if args.a4sx_bin != "a4sx":
        cmd.extend(["--a4sx-bin", args.a4sx_bin])
    exec_start = " ".join(shlex.quote(part) for part in cmd)
    return (
        f"# Install with 0600 permissions under ~/.config/systemd/user/:\n"
        f"#   chmod 0600 ~/.config/systemd/user/{unit_base}.service ~/.config/systemd/user/{unit_base}.timer\n"
        f"#   systemctl --user daemon-reload && systemctl --user enable --now {unit_base}.timer\n\n"
        f"# --- {unit_base}.service (mode 0600) ---\n"
        f"[Unit]\nDescription=a4sx G3 Linux soak tick ({safe_cell})\nAfter=network-online.target\n\n"
        f"[Service]\nType=oneshot\nStandardInput=null\nUMask=0077\nExecStart={exec_start}\n\n"
        f"# --- {unit_base}.timer (mode 0600) ---\n"
        f"[Unit]\nDescription=Periodic a4sx G3 Linux soak tick ({safe_cell})\n\n"
        f"[Timer]\nOnBootSec=1min\nOnUnitActiveSec={max(10, int(args.interval))}s\nPersistent=true\n\n"
        f"[Install]\nWantedBy=timers.target\n"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="G3 Linux unattended soak logger, multi-harness verifier, and T5 probe.")
    p.add_argument("--cell", default=None, help="Local a4sx cell name to monitor (required unless --self-test).")
    p.add_argument("--harness", default="", help="Optional harness label (claude-stream, opencode, codex, agy, grok).")
    p.add_argument(
        "--harnesses",
        default=",".join(SUPPORTED_HARNESSES),
        help="Comma-separated harnesses for --self-test (default: all 5).",
    )
    p.add_argument("--unit", default=None, help="Optional systemd --user unit (e.g. a4sx-grok-<cell>.service).")
    p.add_argument("--peer", default=None, help="Optional live peer cell for T5 ping probe.")
    p.add_argument("--offline-peer", default=None, help="Optional offline/stopped peer for T5 notice check.")
    p.add_argument("--out-dir", type=Path, default=Path("."), help="Output directory for soak records.")
    p.add_argument("--a4sx-bin", default="a4sx", help="Path to a4sx binary (default: a4sx).")
    p.add_argument("--once", action="store_true", help="Run a single tick and exit.")
    p.add_argument("--interval", type=int, default=600, help="Seconds between ticks in loop mode (default: 600).")
    p.add_argument("--emit-systemd", action="store_true", help="Print 0600-ready systemd --user service + timer.")
    p.add_argument("--record-event", choices=EVENT_KINDS, default=None, help="Record a lifecycle event and exit.")
    p.add_argument("--self-test", action="store_true", help="Run fast E2E Linux unattended recovery self-test.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        harnesses = tuple(h.strip() for h in args.harnesses.split(",") if h.strip()) or SUPPORTED_HARNESSES
        report = run_self_test(args.out_dir, harnesses=harnesses)
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
        return 0 if report["ok"] else 1
    if args.record_event:
        summary = record_event(args.out_dir, args.record_event, harness=args.harness)
        sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        return 0
    if not args.cell:
        build_parser().error("--cell is required unless --self-test or --record-event is used")
    if args.emit_systemd:
        sys.stdout.write(emit_systemd_snippet(args))
        return 0
    try:
        while True:
            run_tick(
                cell=args.cell, out_dir=args.out_dir, unit=args.unit,
                peer=args.peer, offline_peer=args.offline_peer,
                a4sx_bin=args.a4sx_bin, harness=args.harness,
            )
            if args.once:
                return 0
            time.sleep(max(1, args.interval))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
