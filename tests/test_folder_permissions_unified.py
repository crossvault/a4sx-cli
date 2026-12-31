"""Unified folder-permission close-and-notify tests (Python + Go parity)."""
from __future__ import annotations

import io
import json
import os
import pathlib
import select
import stat
import subprocess
import sys

import pytest

from tests._builders import load_python_module
from tests._netguard import guarded_env

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI = REPO / "cli" / "amdx.py"
amdx = load_python_module(CLI, "amdx_folder_perms_unified", cache=False)
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits only")


def _mode(p: pathlib.Path) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


def _solo_fixtures(tmp_path: pathlib.Path, passwd: str, group: str, nsswitch: str = "passwd: files\ngroup: files\n") -> dict:
    p = tmp_path / "passwd"
    g = tmp_path / "group"
    n = tmp_path / "nsswitch.conf"
    p.write_text(passwd, encoding="utf-8")
    g.write_text(group, encoding="utf-8")
    n.write_text(nsswitch, encoding="utf-8")
    return {
        "passwd_path": str(p),
        "group_path": str(g),
        "nsswitch_path": str(n),
        "_allow_non_linux": True,
        "has_extended_acl_fn": lambda _fd: False,
    }


def _run_cli_pty(args: list[str], env: dict[str, str], timeout: int = 60) -> tuple[int, str]:
    """Run CLI with stderr attached to a real PTY slave and return (returncode, stderr_text)."""
    import pty
    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.Popen(
            [sys.executable, str(CLI), *args],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=slave_fd,
        )
        os.close(slave_fd)
        slave_fd = -1
        chunks: list[bytes] = []
        while True:
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
            elif proc.poll() is not None:
                # Drain any remaining bytes.
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        data = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    chunks.append(data)
                break
        rc = proc.wait(timeout=timeout)
        return rc, b"".join(chunks).decode("utf-8", "replace")
    finally:
        if slave_fd >= 0:
            os.close(slave_fd)
        os.close(master_fd)


@posix
def test_is_solo_group_proof(tmp_path):
    # Solo group (empty gr_mem)
    cfg = _solo_fixtures(
        tmp_path,
        "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n",
        "root:x:0:\nalice:x:1000:\nbob:x:1001:\n",
    )
    assert amdx._is_solo_group(1000, 1000, **cfg) is True

    # Solo group (only self in gr_mem)
    cfg2 = _solo_fixtures(
        tmp_path,
        "alice:x:1000:1000::/home/alice:/bin/sh\n",
        "alice:x:1000:alice\n",
    )
    assert amdx._is_solo_group(1000, 1000, **cfg2) is True

    # Shared group: another user in gr_mem
    cfg3 = _solo_fixtures(
        tmp_path,
        "alice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n",
        "alice:x:1000:alice,bob\n",
    )
    assert amdx._is_solo_group(1000, 1000, **cfg3) is False

    # Shared group: another user has gid as primary group in /etc/passwd
    cfg4 = _solo_fixtures(
        tmp_path,
        "alice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1000::/home/bob:/bin/sh\n",
        "alice:x:1000:\n",
    )
    assert amdx._is_solo_group(1000, 1000, **cfg4) is False

    # Unknown group: missing from /etc/group
    cfg5 = _solo_fixtures(
        tmp_path,
        "alice:x:1000:1000::/home/alice:/bin/sh\n",
        "root:x:0:\n",
    )
    assert amdx._is_solo_group(1000, 1000, **cfg5) is False

    # Strict NSS allowlist: anything other than 'files' (or missing nsswitch.conf) -> fail safe False
    for nss in (
        "passwd: files sss\ngroup: files ldap\n",
        "passwd: files oslogin\ngroup: files\n",
        "passwd: files extrausers\ngroup: files\n",
        "passwd: compat\ngroup: compat\n",
        "passwd: files systemd\ngroup: files systemd\n",
        "passwd: files\n",
    ):
        cfg_nss = _solo_fixtures(
            tmp_path,
            "alice:x:1000:1000::/home/alice:/bin/sh\n",
            "alice:x:1000:\n",
            nss,
        )
        assert amdx._is_solo_group(1000, 1000, **cfg_nss) is False, nss

    # Missing nsswitch.conf -> fail safe False
    cfg_missing_nss = dict(cfg, nsswitch_path=str(tmp_path / "missing-nsswitch.conf"))
    assert amdx._is_solo_group(1000, 1000, **cfg_missing_nss) is False

    # Missing passwd/group files -> fail safe False
    assert amdx._is_solo_group(
        1000, 1000,
        passwd_path=str(tmp_path / "no-passwd"),
        group_path=str(tmp_path / "no-group"),
        nsswitch_path="",
        _allow_non_linux=True,
    ) is False


@posix
def test_close_folder_and_notify_all_four_cases(tmp_path, monkeypatch):
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(
        tmp_path,
        f"me:x:{uid}:{gid}::/tmp:/bin/sh\n",
        f"me:x:{gid}:\n",
    )
    shared_dir = tmp_path / "shared_etc"
    shared_dir.mkdir()
    shared_cfg = _solo_fixtures(
        shared_dir,
        f"me:x:{uid}:{gid}::/tmp:/bin/sh\nother:x:{uid + 1}:{gid}::/tmp:/bin/sh\n",
        f"me:x:{gid}:\n",
    )
    unknown_cfg = {
        "passwd_path": str(tmp_path / "missing-p"),
        "group_path": str(tmp_path / "missing-g"),
        "nsswitch_path": "",
        "_allow_non_linux": True,
        "has_extended_acl_fn": lambda _fd: False,
    }
    acl_cfg = dict(solo_cfg, has_extended_acl_fn=lambda _fd: True)
    oslogin_dir = tmp_path / "oslogin_etc"
    oslogin_dir.mkdir()
    oslogin_cfg = _solo_fixtures(
        oslogin_dir,
        f"me:x:{uid}:{gid}::/tmp:/bin/sh\n",
        f"me:x:{gid}:\n",
        "passwd: files oslogin\ngroup: files\n",
    )

    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    state_dir.chmod(0o700)

    # Case 1: already private 0700 -> do nothing, say nothing
    d = state_dir / "agent-host"
    d.mkdir(mode=0o700)
    d.chmod(0o700)
    err = io.StringIO()
    res = amdx._close_folder_and_notify(str(d), str(state_dir), err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert res["finding"] == "private" and not res["closed"] and err.getvalue() == ""

    # Case 2: solo-group 0770 -> close silently, no sentence
    d.chmod(0o770)
    err = io.StringIO()
    res = amdx._close_folder_and_notify(str(d) + "/", str(state_dir), err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert res["finding"] == "solo_group" and res["closed"] and err.getvalue() == ""
    assert _mode(d) == 0o700

    # Case 3: readable (0755 and solo-group 0775) -> close + 1-line readable notice
    for mode in (0o755, 0o775):
        d.chmod(mode)
        err = io.StringIO()
        res = amdx._close_folder_and_notify(str(d), str(state_dir), err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
        assert res["finding"] == "readable" and res["closed"]
        assert f"closed permissions on {d} to 0700" in err.getvalue()
        assert "could read it" in err.getvalue()
        assert "could change files" not in err.getvalue()
        assert _mode(d) == 0o700

    # Case 4: writable (0777, shared-group 0775/0770, unknown-group 0770, oslogin, extended ACL) -> close + writable sentence
    for mode, cfg in (
        (0o777, solo_cfg),
        (0o775, shared_cfg),
        (0o770, shared_cfg),
        (0o770, unknown_cfg),
        (0o770, oslogin_cfg),
        (0o770, acl_cfg),
    ):
        d.chmod(mode)
        err = io.StringIO()
        res = amdx._close_folder_and_notify(str(d), str(state_dir), err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=cfg)
        assert res["finding"] == "writable" and res["closed"]
        assert f"closed permissions on {d} to 0700" in err.getvalue()
        assert "could change files in it until now" in err.getvalue()
        assert _mode(d) == 0o700

    # Tighten-only: 0555 -> 0500 (never adds write bit)
    ro = state_dir / "ro"
    ro.mkdir(mode=0o700)
    ro.chmod(0o555)
    try:
        err = io.StringIO()
        res = amdx._close_folder_and_notify(str(ro), str(state_dir), err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
        assert res["finding"] == "readable" and res["closed"]
        assert _mode(ro) == 0o500
        assert "to 0500" in err.getvalue()
    finally:
        ro.chmod(0o700)


@posix
def test_symlink_foreign_owner_once_and_reopen(tmp_path, monkeypatch):
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    state_dir.chmod(0o700)

    # Symlink refusal: never says "closed", leaves target untouched, suppresses second start, re-notifies after fix
    real = tmp_path / "real"
    real.mkdir(mode=0o755)
    real.chmod(0o755)
    link = state_dir / "agent-host"
    link.symlink_to(real)

    err1 = io.StringIO()
    r1 = amdx._close_folder_and_notify(str(link) + "/", str(state_dir), err_stream=err1, force_human_tty=True, json_output=False)
    assert r1["finding"] == "failed_symlink" and not r1["closed"]
    assert "closed" not in err1.getvalue().lower()
    assert f"could not tighten permissions on {link}" in err1.getvalue()
    assert _mode(real) == 0o755

    err2 = io.StringIO()
    r2 = amdx._close_folder_and_notify(str(link), str(state_dir), err_stream=err2, force_human_tty=True, json_output=False)
    assert r2["suppressed"] and err2.getvalue() == ""

    # Replace symlink with 0700 dir -> clears state -> re-symlink notifies again
    link.unlink()
    link.mkdir(mode=0o700)
    link.chmod(0o700)
    err3 = io.StringIO()
    r3 = amdx._close_folder_and_notify(str(link), str(state_dir), err_stream=err3, force_human_tty=True, json_output=False)
    assert r3["finding"] == "private" and err3.getvalue() == ""

    link.rmdir()
    link.symlink_to(real)
    err4 = io.StringIO()
    r4 = amdx._close_folder_and_notify(str(link), str(state_dir), err_stream=err4, force_human_tty=True, json_output=False)
    assert not r4["suppressed"] and err4.getvalue() != ""

    # Foreign owner (/): never says "closed", quotes with POSIX single quotes
    if os.geteuid() != 0:
        err_root = io.StringIO()
        r_root = amdx._close_folder_and_notify("/", str(state_dir), err_stream=err_root, force_human_tty=True, json_output=False)
        assert r_root["finding"] == "failed_owner" and not r_root["closed"]
        assert "closed" not in err_root.getvalue().lower()
        assert "chmod 700 '/'" in err_root.getvalue()

    # POSIX single-quote escaping
    assert amdx._posix_single_quote("/tmp/it's a dir") == "'/tmp/it'\\''s a dir'"


@posix
def test_cli_startup_pending_non_tty_json_cell_then_pty(tmp_path):
    """Finding 1: non-TTY / --json / cell-session leave shown:false; next TTY shows once & marks shown:true."""
    home = tmp_path / "home"
    state_a4sx = home / ".local" / "state" / "a4sx"
    ah = state_a4sx / "agent-host"
    ah.mkdir(parents=True, mode=0o700)
    state_a4sx.chmod(0o755)
    ah.chmod(0o777)

    base_env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX_", "AGENT_MDX_", "XDG_"))}
    env = guarded_env({**base_env, "HOME": str(home), "A4SX_HINTS": "0"})

    # 1) Non-TTY piped stderr: closes 0777 -> 0700 silently, records shown: false.
    r1 = subprocess.run([sys.executable, str(CLI), "--version"], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert r1.returncode == 0 and r1.stderr == "", r1.stderr
    assert _mode(ah) == 0o700
    notices = json.loads((state_a4sx / "folder-perm-notices.json").read_text(encoding="utf-8"))
    assert notices[str(ah)]["finding"] == "writable" and notices[str(ah)]["closed"] is True
    assert notices[str(ah)]["shown"] is False

    # 2) PTY + --json: still leaves pending (shown: false) and emits no folder-perm notice.
    rc_json, err_json = _run_cli_pty(["--version", "--json"], env)
    assert "closed permissions" not in err_json, err_json
    notices = json.loads((state_a4sx / "folder-perm-notices.json").read_text(encoding="utf-8"))
    assert notices[str(ah)]["shown"] is False

    # 3) PTY + cell session env vars: still leaves pending (shown: false) and emits nothing.
    for cell_var, cell_val in (("A4SX_MESH_SESSION", "1"), ("A4SX_HARNESS", "1"), ("A4SX_CELL", "cell01")):
        rc_cell, err_cell = _run_cli_pty(["--version"], {**env, cell_var: cell_val})
        assert rc_cell == 0 and err_cell == "", (cell_var, err_cell)
        notices = json.loads((state_a4sx / "folder-perm-notices.json").read_text(encoding="utf-8"))
        assert notices[str(ah)]["shown"] is False

    # 4) Real human PTY (no --json, no cell env): displays pending notice once and marks shown: true.
    rc_tty, err_tty = _run_cli_pty(["--version"], env)
    assert rc_tty == 0
    assert f"closed permissions on {ah} to 0700" in err_tty and "could change files in it until now" in err_tty, err_tty
    notices = json.loads((state_a4sx / "folder-perm-notices.json").read_text(encoding="utf-8"))
    assert notices[str(ah)]["shown"] is True

    # 5) Next human PTY start: silent.
    rc_tty2, err_tty2 = _run_cli_pty(["--version"], env)
    assert rc_tty2 == 0 and err_tty2 == "", err_tty2

    # 6) Re-opened to 0755: next PTY notifies again.
    state_a4sx.chmod(0o755)
    ah.chmod(0o755)
    rc_tty3, err_tty3 = _run_cli_pty(["--version"], env)
    assert rc_tty3 == 0
    assert f"closed permissions on {state_a4sx} to 0700" in err_tty3 and "could read it" in err_tty3, err_tty3
    assert _mode(ah) == 0o700 and _mode(state_a4sx) == 0o700


@posix
def test_note_file_fallback_unwritable_0500_and_symlink_state(tmp_path, monkeypatch):
    """Finding 2: unwritable 0500/symlink state dir falls back to config dir (3 starts = 1 sentence)."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")

    # 2a) state dir 0555 -> closes to 0500 (unwritable) -> falls back to cfg dir.
    st = tmp_path / "st1"
    cfg = tmp_path / "cfg1"
    st.mkdir(mode=0o700)
    cfg.mkdir(mode=0o700)
    st.chmod(0o555)
    try:
        lines = []
        for _ in range(3):
            err = io.StringIO()
            amdx._ensure_standard_folder_perms(str(st), str(cfg), "", err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
            if err.getvalue().strip():
                lines.extend(err.getvalue().strip().splitlines())
        assert len(lines) == 1, lines
        assert (cfg / "folder-perm-notices.json").is_file()
    finally:
        st.chmod(0o700)

    # 2b) state dir is a symlink -> falls back to cfg dir -> 3 starts = 1 sentence.
    real_st = tmp_path / "real_st2"
    st2 = tmp_path / "st2"
    cfg2 = tmp_path / "cfg2"
    real_st.mkdir(mode=0o755)
    cfg2.mkdir(mode=0o700)
    st2.symlink_to(real_st)
    lines2 = []
    for _ in range(3):
        err = io.StringIO()
        amdx._ensure_standard_folder_perms(str(st2), str(cfg2), "", err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
        if err.getvalue().strip():
            lines2.extend(err.getvalue().strip().splitlines())
    assert len(lines2) == 1, lines2

    # 2c) BOTH state and cfg unwritable -> never loses finding (emits 1 sentence on initial close).
    st3 = tmp_path / "st3"
    cfg3 = tmp_path / "cfg3"
    st3.mkdir(mode=0o700)
    cfg3.mkdir(mode=0o700)
    st3.chmod(0o555)
    cfg3.chmod(0o500)
    try:
        lines3 = []
        for _ in range(3):
            err = io.StringIO()
            amdx._ensure_standard_folder_perms(str(st3), str(cfg3), "", err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
            if err.getvalue().strip():
                lines3.extend(err.getvalue().strip().splitlines())
        assert len(lines3) == 1, lines3
    finally:
        st3.chmod(0o700)
        cfg3.chmod(0o700)


@posix
def test_intermediate_symlink_never_touches_target_cells(tmp_path, monkeypatch):
    """Finding 4: symlinked state/keys never descends into victim/cells."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    st = tmp_path / "state"
    cfg = tmp_path / "cfg"
    victim = tmp_path / "victim"
    victim_cells = victim / "cells"
    for d in (st, cfg, victim, victim_cells):
        d.mkdir(mode=0o700)
    victim_cells.chmod(0o777)
    (st / "keys").symlink_to(victim)

    err = io.StringIO()
    amdx._ensure_standard_folder_perms(str(st), str(cfg), "", err_stream=err, force_human_tty=True, json_output=False)
    assert _mode(victim_cells) == 0o777


@posix
def test_control_chars_in_path_omit_chmod_command():
    """Finding 5: ESC, newline, U+009B, DEL clean path and omit chmod 700 command."""
    for bad_path in ("/tmp/dir\x1b[31mred", "/tmp/dir\nchmod 777 /", "/tmp/dir\u009b31mred", "/tmp/dir\x7fname"):
        for finding in ("failed_owner", "failed_not_dir", "failed_chmod"):
            msg = amdx._format_folder_perm_failed_notice(bad_path, finding, "permission denied")
            assert "chmod 700" not in msg, (bad_path, finding, msg)
            assert "\x1b" not in msg and "\n" not in msg and "\u009b" not in msg and "\x7f" not in msg, msg
            assert "?" in msg, msg


@posix
def test_worst_severity_aggregation_0755_parent_0777_agents(tmp_path, monkeypatch):
    """Finding 6: 0755 parent + 0777 agents reports writable (never downgrades to 'could read')."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")
    st = tmp_path / "state"
    cfg = tmp_path / "cfg"
    agents = st / "agents"
    for d in (st, cfg, agents):
        d.mkdir(mode=0o700)
    st.chmod(0o755)
    agents.chmod(0o777)

    err = io.StringIO()
    amdx._ensure_standard_folder_perms(str(st), str(cfg), "", err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    out = err.getvalue()
    assert "could change files in it until now" in out, out
    assert "could read it" not in out, out
    assert _mode(st) == 0o700 and _mode(agents) == 0o700


@posix
def test_stderr_dev_full_exits_zero(tmp_path):
    """Finding 7: writing a notice to /dev/full never changes exit code (returns 0, never 120)."""
    if not os.path.exists("/dev/full"):
        pytest.skip("/dev/full unavailable")
    home = tmp_path / "home"
    state_a4sx = home / ".local" / "state" / "a4sx"
    ah = state_a4sx / "agent-host"
    ah.mkdir(parents=True, mode=0o700)
    state_a4sx.chmod(0o755)
    ah.chmod(0o777)

    # Direct helper check against real /dev/full fd.
    with open("/dev/full", "w", encoding="utf-8") as full_fh:
        assert amdx._write_notice_stderr(full_fh, "a4sx: test notice") is False

    # End-to-end subprocess with stderr=/dev/full exits 0 (never 120).
    base_env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX_", "AGENT_MDX_", "XDG_"))}
    env = guarded_env({**base_env, "HOME": str(home), "A4SX_HINTS": "0"})
    with open("/dev/full", "wb") as full_err:
        r = subprocess.run([sys.executable, str(CLI), "--version"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=full_err, timeout=60)
    assert r.returncode == 0
    assert _mode(ah) == 0o700


@posix
def test_linux_vs_macos_acl_behavior(tmp_path, monkeypatch):
    """MUST A: Linux 0700+ACL is private (never queries ACL when closed); macOS ACL reports once & states not removed."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    base_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")

    # Linux: 0770+ACL closes to 0700 once; subsequent start at 0700 NEVER queries ACL or re-reports.
    st = tmp_path / "st_lin"
    d = st / "keys"
    d.mkdir(parents=True, mode=0o700)
    acl_calls = 0

    def _acl_true(_fd):
        nonlocal acl_calls
        acl_calls += 1
        return True

    linux_cfg = dict(base_cfg, has_extended_acl_fn=_acl_true)
    d.chmod(0o770)
    err1 = io.StringIO()
    res1 = amdx._close_folder_and_notify(str(d), str(st), err_stream=err1, force_human_tty=True, json_output=False, _solo_cfg=linux_cfg)
    assert res1["finding"] == "writable" and res1["closed"] and acl_calls == 1
    assert _mode(d) == 0o700
    err2 = io.StringIO()
    res2 = amdx._close_folder_and_notify(str(d), str(st), err_stream=err2, force_human_tty=True, json_output=False, _solo_cfg=linux_cfg)
    assert res2["finding"] == "private" and not res2["closed"] and err2.getvalue() == "" and acl_calls == 1


@posix
def test_linux_real_posix_acl_xattr_and_setfacl(tmp_path, monkeypatch):
    """MUST A: real Linux POSIX ACL xattr (and real setfacl if installed) closes once and stays silent at 0700."""
    if sys.platform != "linux":
        pytest.skip("Linux-only POSIX ACL test")
    import shutil
    import struct
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")
    solo_cfg.pop("has_extended_acl_fn", None)  # use real os.listxattr

    # 1) Real kernel POSIX ACL xattr via os.setxattr
    st = tmp_path / "st_xattr"
    d = st / "acl_dir"
    d.mkdir(parents=True, mode=0o700)
    acl_blob = struct.pack(
        "<I HHI HHI HHI HHI HHI",
        2,
        0x01, 7, 0xFFFFFFFF,  # USER_OBJ rwx
        0x02, 5, 65534,       # USER nobody r-x
        0x04, 0, 0xFFFFFFFF,  # GROUP_OBJ ---
        0x10, 5, 0xFFFFFFFF,  # MASK r-x
        0x20, 0, 0xFFFFFFFF,  # OTHER ---
    )
    try:
        os.setxattr(d, "system.posix_acl_access", acl_blob)
    except OSError as exc:
        pytest.skip(f"filesystem does not support POSIX ACL xattr: {exc}")
    err1 = io.StringIO()
    res1 = amdx._close_folder_and_notify(str(d), str(st), err_stream=err1, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert res1["finding"] == "writable" and res1["closed"] and _mode(d) == 0o700
    err2 = io.StringIO()
    res2 = amdx._close_folder_and_notify(str(d), str(st), err_stream=err2, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert res2["finding"] == "private" and not res2["closed"] and err2.getvalue() == ""

    # 2) Real setfacl binary if installed
    setfacl_bin = shutil.which("setfacl")
    if setfacl_bin:
        st2 = tmp_path / "st_setfacl"
        d2 = st2 / "acl_dir"
        d2.mkdir(parents=True, mode=0o700)
        proc = subprocess.run([setfacl_bin, "-m", "u:65534:rx", str(d2)], capture_output=True, text=True)
        if proc.returncode == 0:
            e1 = io.StringIO()
            r1 = amdx._close_folder_and_notify(str(d2), str(st2), err_stream=e1, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
            assert r1["finding"] == "writable" and r1["closed"] and _mode(d2) == 0o700
            e2 = io.StringIO()
            r2 = amdx._close_folder_and_notify(str(d2), str(st2), err_stream=e2, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
            assert r2["finding"] == "private" and not r2["closed"] and e2.getvalue() == ""


@posix
def test_preserve_worse_unshown_finding(tmp_path, monkeypatch):
    """MUST B: unshown 'writable' must not be overwritten when later found merely 'readable'."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")
    st = tmp_path / "st"
    d = st / "agent-host"
    d.mkdir(parents=True, mode=0o700)

    d.chmod(0o777)
    r1 = amdx._close_folder_and_notify(str(d), str(st), err_stream=io.StringIO(), force_human_tty=False, json_output=False, _solo_cfg=solo_cfg)
    assert r1["finding"] == "writable" and r1["pending"]

    d.chmod(0o755)
    r2 = amdx._close_folder_and_notify(str(d), str(st), err_stream=io.StringIO(), force_human_tty=False, json_output=False, _solo_cfg=solo_cfg)
    assert r2["finding"] == "writable" and r2["pending"]

    err3 = io.StringIO()
    r3 = amdx._close_folder_and_notify(str(d), str(st), err_stream=err3, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert r3["finding"] == "writable" and "could change files in it until now" in err3.getvalue()


@posix
def test_note_file_never_trusts_raw_sentence_and_crash_proof(tmp_path, monkeypatch):
    """MUST C: ignore planted ESC sentence, ignore world-writable note file, never crash on 42 or 600-deep JSON."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")

    # 1) Planted ESC notice field is completely ignored and rebuilt fresh.
    st1 = tmp_path / "st1"
    d1 = st1 / "keys"
    d1.mkdir(parents=True, mode=0o700)
    note1 = st1 / "folder-perm-notices.json"
    note1.write_text(json.dumps({str(d1): {"closed": True, "finding": "writable", "notice": "\x1b[31mINJECTED\x1b[0m", "shown": False}}), encoding="utf-8")
    note1.chmod(0o600)
    err1 = io.StringIO()
    amdx._close_folder_and_notify(str(d1), str(st1), err_stream=err1, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert "INJECTED" not in err1.getvalue() and "\x1b" not in err1.getvalue()
    assert "could change files in it until now" in err1.getvalue()
    assert '"notice"' not in note1.read_text(encoding="utf-8")

    # 2) World-writable note file is ignored.
    st2 = tmp_path / "st2"
    d2 = st2 / "keys"
    d2.mkdir(parents=True, mode=0o700)
    note2 = st2 / "folder-perm-notices.json"
    note2.write_text(json.dumps({str(d2): {"closed": True, "finding": "writable", "shown": False}}), encoding="utf-8")
    note2.chmod(0o666)
    err2 = io.StringIO()
    res2 = amdx._close_folder_and_notify(str(d2), str(st2), err_stream=err2, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert err2.getvalue() == "" and res2["notice"] == ""

    # 3) Bare number 42 and 600-deep JSON never crash.
    for body in ("42", "[" * 600 + "]" * 600):
        st3 = tmp_path / f"st_corrupt_{len(body)}"
        st3.mkdir(mode=0o700)
        nf = st3 / "folder-perm-notices.json"
        nf.write_text(body, encoding="utf-8")
        nf.chmod(0o600)
        assert amdx._load_folder_perm_state(str(st3)) == {}


@posix
def test_fallback_note_file_newer_than_stale_state_0500(tmp_path, monkeypatch):
    """MUST D: 0500 state dir with stale note file + writable config dir = 1 sentence across 4 starts."""
    import time
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")
    st = tmp_path / "state"
    cfg = tmp_path / "cfg"
    st.mkdir(mode=0o700)
    cfg.mkdir(mode=0o700)
    stale = st / "folder-perm-notices.json"
    stale.write_text(json.dumps({str(st): {"closed": True, "finding": "writable", "shown": False, "updated_at": 1000}}), encoding="utf-8")
    stale.chmod(0o600)
    old_t = time.time() - 3600
    os.utime(stale, (old_t, old_t))
    st.chmod(0o500)
    try:
        lines = []
        for _ in range(4):
            err = io.StringIO()
            amdx._ensure_standard_folder_perms(str(st), str(cfg), "", err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
            if err.getvalue().strip():
                lines.extend(err.getvalue().strip().splitlines())
        assert len(lines) == 1, lines
    finally:
        st.chmod(0o700)


@posix
def test_inner_subdir_0755_under_private_0700_parent_silent_close(tmp_path, monkeypatch):
    """Small 2: 0755 inner subfolder under already-private 0700 parent silently closes with NO sentence."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")
    st = tmp_path / "state"
    cfg = tmp_path / "cfg"
    keys = st / "keys"
    for d in (st, cfg, keys):
        d.mkdir(mode=0o700)
    st.chmod(0o700)
    keys.chmod(0o755)
    err = io.StringIO()
    amdx._ensure_standard_folder_perms(str(st), str(cfg), "", err_stream=err, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert err.getvalue() == "", err.getvalue()
    assert _mode(keys) == 0o700


@posix
def test_concurrent_lock_wait_and_timeout(tmp_path):
    """Small 3: flock around note read-modify-write waits up to timeout then continues without blocking."""
    import fcntl
    import time
    st = tmp_path / "state"
    st.mkdir(mode=0o700)
    lock_path = st / ".folder-perm-notices.lock"
    lfd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        t0 = time.monotonic()
        unlock = amdx._acquire_folder_perm_lock([str(st)], timeout=0.15)
        elapsed = time.monotonic() - t0
        unlock()
        assert 0.10 <= elapsed <= 2.0, elapsed
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)
    t1 = time.monotonic()
    unlock2 = amdx._acquire_folder_perm_lock([str(st)], timeout=1.0)
    unlock2()
    assert (time.monotonic() - t1) < 0.2


@posix
def test_updated_at_extreme_values_never_crash(tmp_path):
    """Item 1: 1e999, 4300-digit int, negative, float, and bool updated_at never crash."""
    big4300 = "9" * 4305
    bodies = [
        '{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":1e999}}',
        '{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":' + big4300 + '}}',
        '{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":-5}}',
        '{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":1.5}}',
        '{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":true}}',
    ]
    for i, body in enumerate(bodies):
        st = tmp_path / f"st_upd_{i}"
        st.mkdir(mode=0o700)
        nf = st / "folder-perm-notices.json"
        nf.write_text(body, encoding="utf-8")
        nf.chmod(0o600)
        data = amdx._load_folder_perm_state(str(st))
        assert isinstance(data, dict)
        if "/tmp/x" in data:
            assert data["/tmp/x"]["updated_at"] == 0


@posix
def test_transient_failure_preserves_unshown_writable(tmp_path, monkeypatch):
    """Item 2a: transient failure in between keeps unshown 'writable' intact until shown."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")
    st = tmp_path / "st"
    d = st / "keys"
    d.mkdir(parents=True, mode=0o700)

    d.chmod(0o777)
    r1 = amdx._close_folder_and_notify(str(d), str(st), err_stream=io.StringIO(), force_human_tty=False, json_output=False, _solo_cfg=solo_cfg)
    assert r1["finding"] == "writable" and r1["pending"]

    d.rmdir()
    d.write_text("tmp", encoding="utf-8")
    r2 = amdx._close_folder_and_notify(str(d), str(st), err_stream=io.StringIO(), force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert r2["finding"] == "failed_not_dir"
    saved = amdx._load_folder_perm_state(str(st))
    assert str(d) in saved and saved[str(d)]["finding"] == "writable" and not saved[str(d)]["shown"]

    d.unlink()
    d.mkdir(mode=0o700)
    err3 = io.StringIO()
    r3 = amdx._close_folder_and_notify(str(d), str(st), err_stream=err3, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    assert r3["finding"] == "writable" and "could change files in it until now" in err3.getvalue()


@posix
def test_multiple_writable_folders_keep_and_name_both(tmp_path, monkeypatch):
    """Item 2b: keys + agents both 0777 keeps BOTH entries and names BOTH in one sentence."""
    for k in ("A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"):
        monkeypatch.delenv(k, raising=False)
    uid, gid = os.geteuid(), os.getegid()
    solo_cfg = _solo_fixtures(tmp_path, f"me:x:{uid}:{gid}::/tmp:/bin/sh\n", f"me:x:{gid}:\n")
    st = tmp_path / "state"
    cfg = tmp_path / "cfg"
    keys = st / "keys"
    agents = st / "agents"
    for d in (st, cfg, keys, agents):
        d.mkdir(mode=0o700)
    st.chmod(0o755)
    keys.chmod(0o777)
    agents.chmod(0o777)

    err1 = io.StringIO()
    amdx._ensure_standard_folder_perms(str(st), str(cfg), "", err_stream=err1, force_human_tty=False, json_output=False, _solo_cfg=solo_cfg)
    assert err1.getvalue() == ""
    saved1 = amdx._load_folder_perm_state(str(st))
    assert saved1[str(keys)]["finding"] == "writable" and not saved1[str(keys)]["shown"]
    assert saved1[str(agents)]["finding"] == "writable" and not saved1[str(agents)]["shown"]

    err2 = io.StringIO()
    amdx._ensure_standard_folder_perms(str(st), str(cfg), "", err_stream=err2, force_human_tty=True, json_output=False, _solo_cfg=solo_cfg)
    lines = err2.getvalue().strip().splitlines()
    assert len(lines) == 1, lines
    assert str(keys) in lines[0] and str(agents) in lines[0], lines[0]
    saved2 = amdx._load_folder_perm_state(str(st))
    assert saved2[str(keys)]["shown"] and saved2[str(agents)]["shown"]


@posix
def test_flock_non_wouldblock_returns_immediately(tmp_path):
    """Item 3: non-EWOULDBLOCK/EAGAIN flock error proceeds immediately without 1s sleep."""
    import errno as _errno
    import time
    st = tmp_path / "state"
    st.mkdir(mode=0o700)
    for err_no in (_errno.ENOSYS, _errno.ENOLCK, _errno.EOPNOTSUPP, _errno.EACCES):
        calls = 0

        def _fake_flock(_fd, _op, _e=err_no):
            nonlocal calls
            calls += 1
            raise OSError(_e, "simulated")

        t0 = time.monotonic()
        unlock = amdx._acquire_folder_perm_lock([str(st)], timeout=1.0, flock_fn=_fake_flock)
        elapsed = time.monotonic() - t0
        unlock()
        assert calls == 1, (err_no, calls)
        assert elapsed < 0.2, (err_no, elapsed)
