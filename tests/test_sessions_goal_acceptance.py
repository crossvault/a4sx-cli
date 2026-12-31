"""End-to-end Python acceptance test suite for what saved sessions promise.

Fast, self-contained, and strictly isolated to temporary directories (never touches
live user state). Proves:

1. `a4sx backup` -> `a4sx backups` -> `a4sx restore` across all 5 harnesses
   (`claude-code`, `codex-cli`, `opencode`, `grok-build`, `antigravity`) in both
   `--plain` and `--as-cell` modes, verifying earlier conversation turns survive
   and exact 1-sentence `limitation_note()` is shown where applicable.
2. Planted secrets (PEM private key, `sk-ant-...` / `ghp_...` API tokens,
   `a4sx_session=` sign-in cookie, `a4sx_minv_...` invite code) have 0 occurrences
   across backup files, restored files, stdout/stderr, and logs.
3. Overwrite refused without `--yes`, and locked/running files refused cleanly
   (including Windows `PermissionError(errno=13, winerror=None)` simulation).
4. Desktop App `saved-sessions/catalog.json` <-> CLI `backups` bidirectional
   visibility with zero duplicate entries.
"""

from __future__ import annotations

import errno
import json
import logging
from pathlib import Path
from unittest import mock

import pytest

from cli import amdx
from cli import session_backup as sb
from cli import session_harnesses as sh

ALL_HARNESSES: tuple[str, ...] = (
    "claude-code",
    "codex-cli",
    "opencode",
    "grok-build",
    "antigravity",
)

# Planted secrets covering every kind of secret.
PLANTED_PEM_BODY = "MIIE_GOAL_PLANTED_PRIVATE_KEY_BODY_998877"
PLANTED_PEM_BLOCK = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    f"{PLANTED_PEM_BODY}\n"
    "-----END RSA PRIVATE KEY-----"
)
PLANTED_ANTHROPIC_KEY = "sk-ant-api03-GOALACCEPTANCEANTHROPIC123456"
PLANTED_GITHUB_TOKEN = "ghp_GOALACCEPTANCEGITHUBTOKEN1234567890"
PLANTED_SIGNIN_COOKIE_VAL = "GOAL_PLANTED_SIGNIN_COOKIE_998877"
PLANTED_SIGNIN_COOKIE = f"a4sx_session={PLANTED_SIGNIN_COOKIE_VAL}"
PLANTED_INVITE_CODE = "a4sx_minv_GOALPLANTEDINVITECODE123456"

ALL_PLANTED_SECRETS: tuple[str, ...] = (
    PLANTED_PEM_BODY,
    PLANTED_PEM_BLOCK,
    PLANTED_ANTHROPIC_KEY,
    PLANTED_GITHUB_TOKEN,
    PLANTED_SIGNIN_COOKIE_VAL,
    PLANTED_SIGNIN_COOKIE,
    PLANTED_INVITE_CODE,
)


def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point all user-state and harness home env vars into `tmp_path`."""
    fake_home = tmp_path / "home"
    state_home = tmp_path / "xdg_state"
    data_home = tmp_path / "xdg_data"
    local_app = tmp_path / "local_appdata"
    for d in (fake_home, state_home, data_home, local_app):
        d.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    monkeypatch.setenv("LOCALAPPDATA", str(local_app))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(fake_home / ".claude"))
    monkeypatch.setenv("CODEX_HOME", str(fake_home / ".codex"))
    monkeypatch.setenv("GROK_HOME", str(fake_home / ".grok"))
    return state_home


def _run_cli(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    state_home: Path,
    argv: list[str],
    *,
    running_cells: list[dict[str, str]] | None = None,
) -> tuple[int, str, str]:
    """Invoke `a4sx` CLI in-process with isolated state and captured output."""
    monkeypatch.setenv(amdx.CHAT_BACKUP_ENV, "1")
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda: list(running_cells or ()))
    monkeypatch.setattr("sys.argv", ["a4sx", *argv])
    rc = amdx.main()
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _make_harness_transcript(
    tmp_path: Path,
    program: str,
) -> tuple[Path, str, str, str]:
    """Create a realistic native session with planted secrets for `program`.

    Returns `(source_path, orig_session_id, user_turn_marker, assistant_turn_marker)`.
    """
    secret_payload = (
        f" anthropic={PLANTED_ANTHROPIC_KEY}"
        f" github={PLANTED_GITHUB_TOKEN}"
        f" Cookie: {PLANTED_SIGNIN_COOKIE};"
        f" invite={PLANTED_INVITE_CODE}"
        f" pem={PLANTED_PEM_BLOCK}"
    )
    user_marker = f"EARLIER_USER_TURN_{program.upper().replace('-', '_')}"
    assistant_marker = f"EARLIER_ASSISTANT_TURN_{program.upper().replace('-', '_')}"

    if program == "claude-code":
        sid = "11111111-aaaa-4111-8111-111111111111"
        lines = [
            {
                "type": "user",
                "uuid": "u1",
                "sessionId": sid,
                "cwd": "/old/claude/workspace",
                "message": {"role": "user", "content": f"{user_marker}: verify release.{secret_payload}"},
            },
            {
                "type": "assistant",
                "uuid": "a1",
                "parentUuid": "u1",
                "sessionId": sid,
                "cwd": "/old/claude/workspace",
                "message": {"role": "assistant", "content": f"{assistant_marker}: release checks green."},
            },
        ]
        path = tmp_path / "src_claude" / f"{sid}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        return path, sid, user_marker, assistant_marker

    if program == "codex-cli":
        sid = "22222222-bbbb-4222-8222-222222222222"
        lines = [
            {
                "timestamp": "2026-12-26T09:00:00Z",
                "type": "session_meta",
                "payload": {"id": sid, "cwd": "/old/codex/workspace", "cli_version": "0.141.0"},
            },
            {
                "timestamp": "2026-12-26T09:00:01Z",
                "type": "turn_context",
                "payload": {"cwd": "/old/codex/workspace", "model": "o3"},
            },
            {
                "timestamp": "2026-12-26T09:00:02Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": f"{user_marker}: patch parser.{secret_payload}"}],
                },
            },
            {
                "timestamp": "2026-12-26T09:00:05Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": f"{assistant_marker}: parser patched."}],
                },
            },
        ]
        path = tmp_path / "src_codex" / f"rollout-2026-12-26T09-00-00-{sid}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        return path, sid, user_marker, assistant_marker

    if program == "opencode":
        sid = "ses_019b1234abcd567890ABCDEFGH"
        doc = {
            "info": {
                "id": sid,
                "title": "Goal acceptance OpenCode",
                "directory": "/old/opencode/workspace",
                "time": {"created": 1766656800000, "updated": 1766656900000},
            },
            "messages": [
                {
                    "info": {"id": "msg_01", "sessionID": sid, "role": "user"},
                    "parts": [
                        {
                            "id": "prt_01",
                            "sessionID": sid,
                            "type": "text",
                            "text": f"{user_marker}: refactor router.{secret_payload}",
                        }
                    ],
                },
                {
                    "info": {"id": "msg_02", "sessionID": sid, "role": "assistant"},
                    "parts": [
                        {
                            "id": "prt_02",
                            "sessionID": sid,
                            "type": "text",
                            "text": f"{assistant_marker}: router refactored.",
                        }
                    ],
                },
            ],
        }
        path = tmp_path / "src_opencode" / "opencode-export.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return path, sid, user_marker, assistant_marker

    if program == "grok-build":
        sid = "33333333-cccc-4333-8333-333333333333"
        sdir = tmp_path / "src_grok" / "session-dir"
        sdir.mkdir(parents=True, exist_ok=True)
        lines = [
            {
                "timestamp": 1766656800,
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "user_message_chunk",
                        "content": {"type": "text", "text": f"{user_marker}: run tests.{secret_payload}"},
                    },
                },
            },
            {
                "timestamp": 1766656805,
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": f"{assistant_marker}: all tests passed."},
                    },
                },
            },
        ]
        (sdir / "updates.jsonl").write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        (sdir / "chat_history.jsonl").write_text('{"raw":"GROK_SIDECAR_FORBIDDEN"}\n', encoding="utf-8")
        return sdir, sid, user_marker, assistant_marker

    if program == "antigravity":
        sid = "conv-goal-4444"
        lines = [
            {
                "step_index": 0,
                "source": "SYSTEM",
                "type": "SYSTEM_MESSAGE",
                "status": "DONE",
                "created_at": "2026-12-26T09:00:00Z",
                "content": "INTERNAL_VENDOR_SYSTEM_DROPPED",
            },
            {
                "step_index": 1,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "created_at": "2026-12-26T09:00:01Z",
                "content": f"{user_marker}: summarize session.{secret_payload}",
            },
            {
                "step_index": 2,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-12-26T09:00:02Z",
                "content": f"{assistant_marker}: summary complete.",
            },
        ]
        path = tmp_path / "src_agy" / sid / "transcript_full.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        return path, sid, user_marker, assistant_marker

    raise AssertionError(f"unexpected harness: {program}")


def _assert_zero_secrets_in_text(blob: str, label: str) -> None:
    for secret in ALL_PLANTED_SECRETS:
        assert blob.count(secret) == 0, f"Planted secret {secret!r} leaked in {label}"


def _assert_zero_secrets_in_tree(root: Path) -> None:
    files = [p for p in root.rglob("*") if p.is_file()]
    assert files, f"Expected files under {root}"
    for fp in files:
        _assert_zero_secrets_in_text(fp.read_text(encoding="utf-8", errors="replace"), str(fp))


# ---------------------------------------------------------------------------
# Invariant 1 & 2: Full backup -> backups -> restore (plain & cell) across ALL
# 5 harnesses, verifying earlier turns survive, exact 1-sentence limitation_note,
# and 0 occurrences of planted secrets across backups, restored files, stdout,
# stderr, and logs.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("program", ALL_HARNESSES)
def test_goal_invariant_1_and_2_all_five_harnesses_roundtrip_and_zero_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    program: str,
) -> None:
    state_home = _isolate_env(monkeypatch, tmp_path)
    src, orig_sid, user_marker, assistant_marker = _make_harness_transcript(tmp_path, program)
    snap_name = f"goal-{program}"

    adapter = sh.get_adapter(program)
    expected_limitation = adapter.limitation_note()
    if program == "claude-code":
        assert expected_limitation is None
    else:
        assert isinstance(expected_limitation, str) and expected_limitation.endswith(".")
        assert expected_limitation[:-1].count(". ") <= 1, "limitation_note() must be 1-2 short sentences"

    with caplog.at_level(logging.DEBUG):
        # Step 1: a4sx backup
        rc, out_b, err_b = _run_cli(
            monkeypatch,
            capsys,
            state_home,
            ["backup", str(src), "--name", snap_name, "--program", program, "--json"],
        )
        assert rc == 0, err_b
        _assert_zero_secrets_in_text(out_b, f"backup stdout ({program})")
        _assert_zero_secrets_in_text(err_b, f"backup stderr ({program})")

        backed = json.loads(out_b)
        assert backed["program"] == program
        assert backed["keys_copied"] is False
        assert backed["private_only"] is True
        assert backed["secrets_stripped"] >= 4
        backup_path = Path(backed["path"])
        assert backup_path.is_file()
        backup_blob = backup_path.read_text(encoding="utf-8")
        _assert_zero_secrets_in_text(backup_blob, f"backup file ({backup_path})")
        assert "GROK_SIDECAR_FORBIDDEN" not in backup_blob

        # Step 2: a4sx backups (JSON + human table)
        rc, out_l, err_l = _run_cli(
            monkeypatch,
            capsys,
            state_home,
            ["backups", "--search", snap_name, "--json"],
        )
        assert rc == 0, err_l
        _assert_zero_secrets_in_text(out_l, f"backups stdout ({program})")
        _assert_zero_secrets_in_text(err_l, f"backups stderr ({program})")
        listed = json.loads(out_l)
        assert listed["count"] == 1
        assert listed["backups"][0]["id"] == backed["id"]
        assert listed["backups"][0]["program"] == program

        # Step 3a: a4sx restore --plain (human text output checks exact 1-sentence limitation_note)
        plain_text_dest = tmp_path / f"plain-text-{program}"
        rc, out_pt, err_pt = _run_cli(
            monkeypatch,
            capsys,
            state_home,
            ["restore", backed["id"], "--program", program, "--plain", "--dest", str(plain_text_dest)],
        )
        assert rc == 0, err_pt
        _assert_zero_secrets_in_text(out_pt, f"restore --plain text stdout ({program})")
        _assert_zero_secrets_in_text(err_pt, f"restore --plain text stderr ({program})")
        assert sb.TEXT_RESTORED_PLAIN in out_pt
        if expected_limitation:
            assert expected_limitation in out_pt
        else:
            assert "not automatic yet" not in out_pt
        _assert_zero_secrets_in_tree(plain_text_dest)

        # Step 3b: a4sx restore --plain --json (verifies turns survive & fresh session ID)
        plain_dest = tmp_path / f"plain-json-{program}"
        rc, out_pj, err_pj = _run_cli(
            monkeypatch,
            capsys,
            state_home,
            ["restore", backed["id"], "--program", program, "--plain", "--dest", str(plain_dest), "--json"],
        )
        assert rc == 0, err_pj
        _assert_zero_secrets_in_text(out_pj, f"restore --plain json stdout ({program})")
        _assert_zero_secrets_in_text(err_pj, f"restore --plain json stderr ({program})")
        r_plain = json.loads(out_pj)
        assert r_plain["harness_restored"] is True
        assert r_plain["mode"] == "plain"
        assert r_plain["program"] == program
        assert r_plain["keys_copied"] is False
        assert r_plain["new_keys_required"] is False
        assert r_plain["limitation"] == (expected_limitation or "")
        assert r_plain["session_id"] and r_plain["session_id"] != orig_sid

        restored_plain_file = Path(r_plain["restored_path"])
        assert restored_plain_file.is_file()
        restored_plain_text = restored_plain_file.read_text(encoding="utf-8")
        assert user_marker in restored_plain_text
        assert assistant_marker in restored_plain_text
        if program == "antigravity":
            assert "INTERNAL_VENDOR_SYSTEM_DROPPED" not in restored_plain_text
            transcript_file = restored_plain_file.with_name("transcript.jsonl")
            assert transcript_file.is_file()
            transcript_text = transcript_file.read_text(encoding="utf-8")
            assert user_marker in transcript_text
            assert assistant_marker in transcript_text
        _assert_zero_secrets_in_tree(plain_dest)

        # Step 3c: a4sx restore --as-cell --json (fresh identity, turns survive, exact limitation)
        cell_dest = tmp_path / f"cell-json-{program}"
        rc, out_cj, err_cj = _run_cli(
            monkeypatch,
            capsys,
            state_home,
            ["restore", backed["id"], "--program", program, "--as-cell", "--dest", str(cell_dest), "--json"],
        )
        assert rc == 0, err_cj
        _assert_zero_secrets_in_text(out_cj, f"restore --as-cell json stdout ({program})")
        _assert_zero_secrets_in_text(err_cj, f"restore --as-cell json stderr ({program})")
        r_cell = json.loads(out_cj)
        assert r_cell["harness_restored"] is True
        assert r_cell["mode"] == "cell"
        assert r_cell["keys_copied"] is False
        assert r_cell["new_keys_required"] is True
        assert r_cell["notice"] == sb.TEXT_RESTORED_AS_CELL
        assert r_cell["limitation"] == (expected_limitation or "")
        assert r_cell["session_id"] and r_cell["session_id"] not in (orig_sid, r_plain["session_id"])
        assert r_cell["launch_command"][:2] == ["a4sx", "launch"]

        restored_cell_file = Path(r_cell["restored_path"])
        assert restored_cell_file.is_file()
        restored_cell_text = restored_cell_file.read_text(encoding="utf-8")
        assert user_marker in restored_cell_text
        assert assistant_marker in restored_cell_text

        manifest_path = cell_dest / "cell-restore.json"
        assert manifest_path.is_file()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["new_keys_required"] is True
        assert manifest["keys_copied"] is False
        assert manifest["session_id"] == r_cell["session_id"]
        _assert_zero_secrets_in_tree(cell_dest)

    # Zero occurrences across all captured logs as well.
    _assert_zero_secrets_in_text(caplog.text, f"caplog ({program})")
    for rec in caplog.records:
        _assert_zero_secrets_in_text(rec.getMessage(), f"log record ({program})")


def test_goal_invariant_2_secret_files_never_backed_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_home = _isolate_env(monkeypatch, tmp_path)
    for fname, body in (
        ("cell01.key", PLANTED_PEM_BLOCK),
        ("mesh-join.key", PLANTED_INVITE_CODE),
        ("credentials.json", json.dumps({"api_key": PLANTED_ANTHROPIC_KEY})),
    ):
        secret_file = tmp_path / fname
        secret_file.write_text(body, encoding="utf-8")
        rc, out, err = _run_cli(monkeypatch, capsys, state_home, ["backup", str(secret_file)])
        assert rc == 1
        assert "never included" in err
        _assert_zero_secrets_in_text(out + err, f"secret-file refusal ({fname})")


# ---------------------------------------------------------------------------
# Invariant 3: Overwrite refused without --yes, and locked/running files
# refused cleanly (including Windows PermissionError(errno=13, winerror=None)).
# ---------------------------------------------------------------------------


def test_goal_invariant_3_overwrite_refused_without_yes_and_running_cell_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_home = _isolate_env(monkeypatch, tmp_path)
    src, _, user_marker, _ = _make_harness_transcript(tmp_path, "claude-code")

    # Export to a file, then verify overwriting that export file without --yes is refused.
    export_path = tmp_path / "portable.a4sx-backup.json"
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backup", str(src), "--name", "guard-cell", "--program", "claude-code", "--to-file", str(export_path)],
    )
    assert rc == 0, err
    original_export = export_path.read_text(encoding="utf-8")

    monkeypatch.setattr(amdx, "_backup_confirm_prompt", lambda _sb, _p: False)
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backup", str(src), "--name", "guard-cell", "--program", "claude-code", "--to-file", str(export_path)],
    )
    assert rc == 1
    assert "Nothing was overwritten" in err
    assert export_path.read_text(encoding="utf-8") == original_export

    # Restore into dest once.
    dest = tmp_path / "restore-target"
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", str(export_path), "--program", "claude-code", "--plain", "--dest", str(dest), "--json"],
    )
    assert rc == 0, err
    first = json.loads(out)

    # Second restore into same dest without --yes is refused and leaves existing files untouched.
    existing_copy = dest / f"restored-1-{src.name}"
    assert existing_copy.is_file()
    existing_copy.write_text("DO_NOT_OVERWRITE_SENTINEL\n", encoding="utf-8")
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", str(export_path), "--program", "claude-code", "--plain", "--dest", str(dest)],
    )
    assert rc == 1
    assert "Nothing was overwritten" in err
    assert existing_copy.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE_SENTINEL\n"

    # With --yes, restore succeeds and mints a fresh session_id.
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", str(export_path), "--program", "claude-code", "--plain", "--dest", str(dest), "--yes", "--json"],
    )
    assert rc == 0, err
    second = json.loads(out)
    assert second["session_id"] != first["session_id"]
    assert user_marker in Path(second["restored_path"]).read_text(encoding="utf-8")

    # Running cell refused cleanly without creating destination folder.
    running_dest = tmp_path / "running-cell-dest"
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", str(export_path), "--program", "claude-code", "--as-cell", "--dest", str(running_dest), "--yes"],
        running_cells=[{"name": "guard-cell"}],
    )
    assert rc == 1
    assert sb.TEXT_RUNNING_REFUSED in err
    assert not running_dest.exists()


@pytest.mark.parametrize("winerror_val", [None, 5, 32])
def test_goal_invariant_3_locked_file_windows_permission_error_refused_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    winerror_val: int | None,
) -> None:
    state_home = _isolate_env(monkeypatch, tmp_path)
    src, _, _, _ = _make_harness_transcript(tmp_path, "codex-cli")

    def _make_perm_err() -> PermissionError:
        exc = PermissionError(errno.EACCES, "Sharing violation")
        if winerror_val is not None:
            exc.winerror = winerror_val  # type: ignore[attr-defined]
        return exc

    # 1. Backup of a locked source file fails cleanly with plain-English lock error.
    import os
    real_os_open = os.open
    def _locked_os_open(path, *args, **kwargs):
        if os.fspath(path) == str(src):
            raise _make_perm_err()
        return real_os_open(path, *args, **kwargs)
    with mock.patch("os.open", side_effect=_locked_os_open):
        rc, out, err = _run_cli(
            monkeypatch,
            capsys,
            state_home,
            ["backup", str(src), "--program", "codex-cli"],
        )
    assert rc == 1
    assert "another program is using it right now" in err

    # 2. Create a valid backup, then simulate NTFS lock during harness restore write.
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backup", str(src), "--name", "lock-test", "--program", "codex-cli", "--json"],
    )
    assert rc == 0, err
    snap_id = json.loads(out)["id"]

    def _raise_locked_open(*_args, **_kwargs):
        raise _make_perm_err()

    with mock.patch("builtins.open", side_effect=_raise_locked_open):
        rc, out, err = _run_cli(
            monkeypatch,
            capsys,
            state_home,
            ["restore", snap_id, "--program", "codex-cli", "--plain", "--dest", str(tmp_path / "locked-dest")],
        )
    assert rc == 1
    assert "another program is using it right now" in err

    # 3. Direct session_harnesses guard also refuses lock marker files cleanly.
    snap = sh.save_session(src, harness="codex-cli")
    home = tmp_path / "codex_lock_home"
    dest = tmp_path / "codex_lock_ws"
    dest.mkdir()
    locked_sid = "99999999-9999-4999-8999-999999999999"
    with pytest.raises(sh.RunningChatGuardError):
        sh.restore_session(snap, dest, harness_home=home, active_session_ids=[locked_sid], session_id=locked_sid)


# ---------------------------------------------------------------------------
# Invariant 4: Desktop App saved-sessions/catalog.json <-> CLI backups
# bidirectional visibility with zero duplicate entries.
# ---------------------------------------------------------------------------


def test_goal_invariant_4_app_catalog_and_cli_backups_bidirectional_no_duplicates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_home = _isolate_env(monkeypatch, tmp_path)
    state_root = sb.state_a4sx_dir()
    store_root = sb.store_dir(state_root)

    # 1. CLI saves two backups (one chat, one via --program codex-cli).
    src_claude, _, _, _ = _make_harness_transcript(tmp_path, "claude-code")
    src_codex, _, _, _ = _make_harness_transcript(tmp_path, "codex-cli")

    rc, out1, err1 = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backup", str(src_claude), "--name", "CLI Claude Chat", "--program", "claude-code", "--json"],
    )
    assert rc == 0, err1
    cli_claude = json.loads(out1)

    rc, out2, err2 = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backup", str(src_codex), "--name", "CLI Codex Chat", "--program", "codex-cli", "--json"],
    )
    assert rc == 0, err2
    cli_codex = json.loads(out2)

    # 2. Desktop App writes sibling `saved-sessions/catalog.json` with:
    #    - one App-only saved chat (with planted secret to verify scrubbing on CLI restore),
    #    - one App-only saved cell,
    #    - one duplicate entry referencing `cli_claude["id"]` (must deduplicate to 0 dupes).
    cat_dir = state_root / "saved-sessions"
    app_snap_dir = cat_dir / "snapshots" / "app-chat-001"
    app_snap_dir.mkdir(parents=True, exist_ok=True)
    app_hist = app_snap_dir / "conversation.jsonl"
    app_hist.write_text(
        json.dumps(
            {
                "type": "user",
                "uuid": "u1",
                "sessionId": "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa",
                "cwd": "/app/workspace",
                "message": {
                    "role": "user",
                    "content": f"APP_CATALOG_TURN_SURVIVES {PLANTED_SIGNIN_COOKIE} {PLANTED_INVITE_CODE}",
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    catalog_doc = {
        "version": 1,
        "items": [
            {
                "id": "app-chat-001",
                "name": "Desktop App Saved Chat",
                "kind": "session",
                "program": "Claude Code",
                "saved_at": "2026-12-26T09:10:00Z",
                "size_bytes": app_hist.stat().st_size,
                "computer_name": "desktop-box",
                "snapshot_path": str(app_hist),
                "encrypted": False,
            },
            {
                "id": "app-cell-002",
                "name": "Desktop App Saved Cell",
                "kind": "cell",
                "program": "OpenCode",
                "saved_at": "2026-12-26T09:05:00Z",
                "size_bytes": 128,
                "computer_name": "desktop-box",
                "snapshot_path": "",
                "encrypted": False,
            },
            {
                "id": cli_claude["id"],
                "name": cli_claude["name"],
                "kind": "session",
                "program": "Claude Code",
                "saved_at": cli_claude["created_at"],
                "size_bytes": cli_claude["size_bytes"],
                "computer_name": cli_claude["computer"],
                "snapshot_path": cli_claude["path"],
                "encrypted": False,
            },
        ],
    }
    catalog_path = cat_dir / "catalog.json"
    catalog_path.write_text(json.dumps(catalog_doc, indent=2) + "\n", encoding="utf-8")

    # 3. Direction A (App -> CLI): `a4sx backups --json` sees all 4 unique items with 0 duplicates.
    rc, out_list, err_list = _run_cli(monkeypatch, capsys, state_home, ["backups", "--json"])
    assert rc == 0, err_list
    listed = json.loads(out_list)
    ids = [it["id"] for it in listed["backups"]]
    assert len(ids) == len(set(ids)) == 4, f"Expected 4 unique IDs, got {ids}"
    assert set(ids) == {cli_claude["id"], cli_codex["id"], "app-chat-001", "app-cell-002"}

    # CLI search finds App-only entries cleanly.
    rc, out_search, err_search = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backups", "--search", "Desktop App Saved Chat", "--json"],
    )
    assert rc == 0, err_search
    assert [it["id"] for it in json.loads(out_search)["backups"]] == ["app-chat-001"]

    # CLI can restore an App-only catalog entry, keeping turns and stripping planted secrets.
    app_restore_dest = tmp_path / "restored-from-app"
    rc, out_ar, err_ar = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", "app-chat-001", "--plain", "--dest", str(app_restore_dest), "--json"],
    )
    assert rc == 0, err_ar
    _assert_zero_secrets_in_text(out_ar + err_ar, "app-catalog restore output")
    ar_res = json.loads(out_ar)
    assert ar_res["program"] == "claude-code"
    assert "APP_CATALOG_TURN_SURVIVES" in Path(ar_res["restored_path"]).read_text(encoding="utf-8")
    _assert_zero_secrets_in_tree(app_restore_dest)

    # 4. Direction B (CLI -> App): scanning `<state>/a4sx/backups/*.a4sx-backup.json` alongside
    #    `saved-sessions/catalog.json` (matching Desktop App's Catalog.List contract) discovers
    #    both CLI backups + both App-only items with 0 duplicates and valid `a4sx.backup/1` schema.
    app_seen: set[str] = set()
    app_merged_ids: list[str] = []
    for it in json.loads(catalog_path.read_text(encoding="utf-8"))["items"]:
        if it["id"] not in app_seen:
            app_seen.add(it["id"])
            app_merged_ids.append(it["id"])
    for p in sorted(store_root.glob(f"*{sb.FILE_SUFFIX}")):
        snap = json.loads(p.read_text(encoding="utf-8"))
        assert snap["schema"] == sb.SCHEMA_VERSION
        assert snap["private_only"] is True
        assert snap["keys_copied"] is False
        if snap["id"] not in app_seen:
            app_seen.add(snap["id"])
            app_merged_ids.append(snap["id"])

    assert len(app_merged_ids) == len(set(app_merged_ids)) == 4
    assert set(app_merged_ids) == {cli_claude["id"], cli_codex["id"], "app-chat-001", "app-cell-002"}
