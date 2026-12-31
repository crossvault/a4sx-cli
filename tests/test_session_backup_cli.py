"""Fast unit tests for `a4sx backup`, `a4sx backups`, and `a4sx restore` (Python CLI)."""

from __future__ import annotations

import errno
import json
import re
from pathlib import Path

import pytest

from cli import session_backup as sb


def test_backup_backups_restore_roundtrip(tmp_path: Path) -> None:
    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)
    chat_dir = tmp_path / ".claude" / "projects" / "demo"
    chat_dir.mkdir(parents=True)
    chat_file = chat_dir / "chat-01.jsonl"
    want = '{"role":"user","text":"hello from python roundtrip"}\n'
    chat_file.write_text(want, encoding="utf-8")

    res = sb.create_backup(store_root=store_root, source_file=chat_file, name="My Chat")
    assert res["privacy"] == sb.TEXT_PRIVACY_SAVED
    assert res["snapshot"]["program"] == "claude-code"
    assert res["snapshot"]["keys_copied"] is False

    items = sb.list_backups(store_root)
    assert len(items) == 1
    assert items[0]["name"] == "My Chat"
    assert items[0]["program_label"] == "Claude Code"

    dest = tmp_path / "restored"
    rres = sb.restore_backup(
        store_root=store_root,
        state_root=state_root,
        id_or_file=items[0]["id"],
        mode="plain",
        dest_dir=dest,
    )
    assert rres["notice"] == sb.TEXT_RESTORED_PLAIN
    assert (dest / "restored-1-chat-01.jsonl").read_text(encoding="utf-8") == want


def test_planted_keys_tokens_signins_invites_stripped(tmp_path: Path) -> None:
    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)
    planted = [
        "sk-ant-api03-PLANTEDSECRETKEY1234567890",
        "a4sx_mcc_PLANTEDCELLTOKEN987654321",
        "a4sx_minv_PLANTEDINVITE999888777",
        "ge_sess_PLANTEDSESSIONTOKEN555444",
        "Bearer PLANTEDBEARERTOKENXYZ123",
        "a4sx_invite_PLANTEDCODEABC123",
        "ghp_PLANTEDGITHUBTOKEN12345678901234",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.PLANTEDJWTSIG999999",
        "PLANTEDPASSWORDVALUE999",
        "PLANTEDPRIVATEKEYLINE",
    ]
    chat = tmp_path / "planted.jsonl"
    chat.write_text(
        "\n".join(
            [
                '{"role":"user","text":"keep me"}',
                f'api={planted[0]}',
                f'cell={planted[1]} inv={planted[2]}',
                f'sess={planted[3]} auth={planted[4]}',
                f'code={planted[5]} gh={planted[6]}',
                f'jwt={planted[7]}',
                f'password={planted[8]}',
                f"-----BEGIN RSA PRIVATE KEY-----\n{planted[9]}\n-----END RSA PRIVATE KEY-----",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    to_file = tmp_path / "export.a4sx-backup.json"
    res = sb.create_backup(store_root=store_root, source_file=chat, to_file=to_file)
    assert res["privacy"] == sb.TEXT_PRIVACY_TO_FILE

    dest = tmp_path / "restored"
    sb.restore_backup(
        store_root=store_root,
        state_root=state_root,
        id_or_file=str(to_file),
        mode="plain",
        dest_dir=dest,
    )

    export_blob = to_file.read_text(encoding="utf-8")
    restored_blob = (dest / "restored-1-planted.jsonl").read_text(encoding="utf-8")
    for secret in planted:
        assert secret not in export_blob
        assert secret not in restored_blob
    assert "keep me" in restored_blob

    key_file = tmp_path / "cell01.key"
    key_file.write_text("a4sx_mcc_SECRET", encoding="utf-8")
    with pytest.raises(sb.BackupError, match="never included"):
        sb.create_backup(store_root=store_root, source_file=key_file)


def test_restore_refuses_overwrite_without_prompt_and_running_cell(tmp_path: Path) -> None:
    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)
    chat = tmp_path / "notes.jsonl"
    chat.write_text("new-version\n", encoding="utf-8")
    to_file = tmp_path / "snap.json"
    sb.create_backup(
        store_root=store_root,
        source_file=chat,
        cell=sb.CellInput(name="builder01", mesh_name="team"),
        to_file=to_file,
    )

    # Running cell refused without creating destination folder
    dest_running = tmp_path / "running-dest"
    with pytest.raises(sb.RunningCellError):
        sb.restore_backup(
            store_root=store_root,
            state_root=state_root,
            id_or_file=str(to_file),
            mode="cell",
            dest_dir=dest_running,
            yes=True,
            running_names={"builder01"},
        )
    assert not dest_running.exists()

    # Overwrite refused without --yes or confirmation
    dest = tmp_path / "target"
    dest.mkdir()
    existing = dest / "restored-1-notes.jsonl"
    existing.write_text("keep-original\n", encoding="utf-8")
    with pytest.raises(sb.OverwriteRefusedError):
        sb.restore_backup(
            store_root=store_root,
            state_root=state_root,
            id_or_file=str(to_file),
            mode="plain",
            dest_dir=dest,
            yes=False,
            confirm=lambda _p: False,
        )
    assert existing.read_text(encoding="utf-8") == "keep-original\n"

    # Succeeds with --yes
    sb.restore_backup(
        store_root=store_root,
        state_root=state_root,
        id_or_file=str(to_file),
        mode="plain",
        dest_dir=dest,
        yes=True,
    )
    assert existing.read_text(encoding="utf-8") == "new-version\n"


def test_cross_os_path_safety_and_windows_ntfs_lock_detection() -> None:
    for bad in (
        "../escape.jsonl",
        r"..\escape.jsonl",
        "/etc/passwd",
        r"C:\Windows\win.ini",
        r"\\server\share\x.jsonl",
        "CON.jsonl",
        "NUL",
        "cell01.key",
        "mesh-join.key",
        "sub/credentials.json",
    ):
        with pytest.raises(sb.BackupError):
            sb.validate_rel_path(bad)

    assert sb.safe_file_stem("CON").upper() != "CON"
    assert sb.is_locked_os_error(PermissionError(errno.EACCES, "Permission denied"))
    e = OSError(errno.EACCES, "locked")
    assert sb.is_locked_os_error(e)


def test_app_catalog_bridge_visibility_dedup_and_restore(tmp_path: Path) -> None:
    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)
    cat_dir = state_root / "saved-sessions"
    snap_dir = cat_dir / "snapshots" / "app-only-1"
    snap_dir.mkdir(parents=True)

    planted = "sk-ant-api03-PYBRIDGEAPPSECRET1234567890"
    app_hist = snap_dir / "conversation.jsonl"
    app_hist.write_text(
        f'{{"role":"user","text":"hello from app catalog {planted}"}}\n',
        encoding="utf-8",
    )

    # Create one CLI backup (which will also be referenced in catalog.json to test deduplication).
    cli_src = tmp_path / "cli.jsonl"
    cli_src.write_text('{"role":"user","text":"from cli"}\n', encoding="utf-8")
    cli_res = sb.create_backup(store_root=store_root, source_file=cli_src, name="CLI Saved")
    cli_id = cli_res["snapshot"]["id"]

    # Write sibling saved-sessions/catalog.json with one App-only entry + one shared ID.
    catalog_doc = {
        "version": 1,
        "items": [
            {
                "id": "app-only-1",
                "name": "App Saved Chat",
                "kind": "session",
                "program": "Claude Code",
                "saved_at": "2026-12-26T08:40:00Z",
                "size_bytes": 64,
                "computer_name": "workstation",
                "snapshot_path": str(app_hist),
                "encrypted": False,
            },
            {
                "id": cli_id,
                "name": "CLI Saved",
                "kind": "session",
                "program": "Claude Code",
                "saved_at": cli_res["snapshot"]["created_at"],
                "size_bytes": 32,
                "computer_name": "workstation",
                "snapshot_path": cli_res["path"],
                "encrypted": False,
            },
        ],
    }
    (cat_dir / "catalog.json").write_text(json.dumps(catalog_doc, indent=2), encoding="utf-8")

    # list_backups sees both items with ZERO duplicates for cli_id.
    items = sb.list_backups(store_root)
    ids = [it["id"] for it in items]
    assert len(ids) == 2
    assert set(ids) == {"app-only-1", cli_id}

    app_row = next(it for it in items if it["id"] == "app-only-1")
    assert app_row["name"] == "App Saved Chat"
    assert app_row["program"] == "claude-code"
    assert app_row["program_label"] == "Claude Code"

    # Search finds the App-only item.
    searched = sb.list_backups(store_root, search="App Saved")
    assert [it["id"] for it in searched] == ["app-only-1"]

    # restore_backup restores the App-only item cleanly and strips planted secrets.
    dest = tmp_path / "restored-app"
    rres = sb.restore_backup(
        store_root=store_root,
        state_root=state_root,
        id_or_file="app-only-1",
        mode="plain",
        dest_dir=dest,
    )
    assert rres["notice"] == sb.TEXT_RESTORED_PLAIN
    restored_text = (dest / "restored-1-conversation.jsonl").read_text(encoding="utf-8")
    assert "hello from app catalog" in restored_text
    assert planted not in restored_text

# ---------------------------------------------------------------------------
# T7 + T3-B integration: end-to-end CLI backup -> backups -> restore across all 5 harnesses
# ---------------------------------------------------------------------------

_E2E_PLANTED_SECRETS = (
    "sk-ant-api03-E2EPLANTEDSECRET1234567890",
    "sk-proj-E2EPLANTEDOPENAIKEY9876543210",
    "xai-E2EPLANTEDXAIKEY11223344556677",
    "AIzaSyE2EPLANTEDGOOGLEKEY1234567890AB",
    "ghp_E2EPLANTEDGITHUBTOKEN123456789012",
    "a4sx_inv_E2EPLANTEDINVITE99887766",
    "a4sx_mcc_E2EPLANTEDCELLTOKEN11223344",
    "eyJhbGciOiJIUzI1NiJ9.E2EPLANTEDBEARER.SIG",
    "e2e_supersecret_session_cookie_998877",
)


def _make_harness_source(tmp_path: Path, program: str) -> tuple[Path, str]:
    """Create a realistic native transcript with planted secrets for each of the 5 harnesses."""
    if program == "claude-code":
        sid = "11111111-1111-4111-8111-111111111111"
        lines = [
            {
                "type": "user",
                "uuid": "u1",
                "sessionId": sid,
                "cwd": "/old/claude/repo",
                "message": {
                    "role": "user",
                    "content": (
                        f"Check Claude build. key={_E2E_PLANTED_SECRETS[0]} "
                        f"invite={_E2E_PLANTED_SECRETS[5]} Authorization: Bearer {_E2E_PLANTED_SECRETS[7]}"
                    ),
                },
            },
            {
                "type": "assistant",
                "uuid": "a1",
                "parentUuid": "u1",
                "sessionId": sid,
                "cwd": "/old/claude/repo",
                "message": {"role": "assistant", "content": "Claude build is green."},
                "session_token": _E2E_PLANTED_SECRETS[8],
            },
        ]
        f = tmp_path / "claude_src" / f"{sid}.jsonl"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        return f, sid

    if program == "codex-cli":
        sid = "22222222-2222-4222-8222-222222222222"
        lines = [
            {
                "timestamp": "2026-12-26T08:00:00Z",
                "type": "session_meta",
                "payload": {"id": sid, "cwd": "/old/codex/repo", "cli_version": "0.141.0"},
            },
            {
                "timestamp": "2026-12-26T08:00:01Z",
                "type": "turn_context",
                "payload": {"cwd": "/old/codex/repo", "model": "o3"},
            },
            {
                "timestamp": "2026-12-26T08:00:02Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {
                            "type": "input_text",
                            "text": (
                                f"Fix Codex parser. openai={_E2E_PLANTED_SECRETS[1]} "
                                f"gh={_E2E_PLANTED_SECRETS[4]} cell={_E2E_PLANTED_SECRETS[6]}"
                            ),
                        }
                    ],
                },
            },
            {
                "timestamp": "2026-12-26T08:00:05Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Codex parser fixed."}],
                },
            },
        ]
        f = tmp_path / "codex_src" / f"rollout-2026-12-26T08-00-00-{sid}.jsonl"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        return f, sid

    if program == "opencode":
        sid = "ses_019b1234abcd567890ABCDEFGH"
        doc = {
            "info": {
                "id": sid,
                "title": "Refactor OpenCode router",
                "directory": "/old/opencode/repo",
                "time": {"created": 1766656800000, "updated": 1766656900000},
            },
            "messages": [
                {
                    "info": {"id": "msg_1", "sessionID": sid, "role": "user"},
                    "parts": [
                        {
                            "id": "prt_1",
                            "sessionID": sid,
                            "type": "text",
                            "text": (
                                f"Refactor OpenCode router. google={_E2E_PLANTED_SECRETS[3]} "
                                f"invite={_E2E_PLANTED_SECRETS[5]}"
                            ),
                        }
                    ],
                },
                {
                    "info": {
                        "id": "msg_2",
                        "sessionID": sid,
                        "role": "assistant",
                        "session_token": _E2E_PLANTED_SECRETS[8],
                    },
                    "parts": [
                        {"id": "prt_2", "sessionID": sid, "type": "text", "text": "OpenCode router done."}
                    ],
                },
            ],
        }
        f = tmp_path / "opencode_src" / "opencode-export.json"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return f, sid

    if program == "grok-build":
        sid = "33333333-3333-4333-8333-333333333333"
        sdir = tmp_path / "grok_src" / "grok-demo"
        sdir.mkdir(parents=True, exist_ok=True)
        lines = [
            {
                "timestamp": 1766656800,
                "method": "session/update",
                "params": {
                    "sessionId": sid,
                    "update": {
                        "sessionUpdate": "user_message_chunk",
                        "content": {
                            "type": "text",
                            "text": (
                                f"Run Grok suite. xai={_E2E_PLANTED_SECRETS[2]} "
                                f"cell={_E2E_PLANTED_SECRETS[6]}"
                            ),
                        },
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
                        "content": {"type": "text", "text": "Grok suite passed."},
                    },
                },
            },
        ]
        (sdir / "updates.jsonl").write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        (sdir / "chat_history.jsonl").write_text('{"raw":"GROK_SIDECAR_NEVER_COPY"}\n', encoding="utf-8")
        return sdir, sid

    if program == "antigravity":
        sid = "conv-4444"
        lines = [
            {
                "step_index": 0,
                "source": "SYSTEM",
                "type": "SYSTEM_MESSAGE",
                "status": "DONE",
                "created_at": "2026-12-26T08:00:00Z",
                "content": "VENDOR_SYSTEM_MESSAGE_MUST_BE_DROPPED",
            },
            {
                "step_index": 1,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "created_at": "2026-12-26T08:00:01Z",
                "content": (
                    f"Summarize Antigravity session. google={_E2E_PLANTED_SECRETS[3]} "
                    f"Bearer {_E2E_PLANTED_SECRETS[7]}"
                ),
            },
            {
                "step_index": 2,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "created_at": "2026-12-26T08:00:02Z",
                "content": "Antigravity summary ready.",
                "media": [{"mime_type": "image/png", "data": "MEDIA_BLOB_STRIPPED"}],
            },
        ]
        f = tmp_path / "agy_src" / sid / "transcript_full.jsonl"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        return f, sid

    raise AssertionError(f"unexpected program: {program}")


def _run_cli(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    state_home: Path,
    argv: list[str],
) -> tuple[int, str, str]:
    from cli import amdx

    monkeypatch.setenv(amdx.CHAT_BACKUP_ENV, "1")
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    monkeypatch.setenv("HOME", str(state_home / "home"))
    monkeypatch.setenv("USERPROFILE", str(state_home / "home"))
    monkeypatch.setenv("XDG_DATA_HOME", str(state_home / "xdg_data"))
    monkeypatch.setenv("LOCALAPPDATA", str(state_home / "localappdata"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(state_home / "claude_cfg"))
    monkeypatch.setenv("CODEX_HOME", str(state_home / "codex_home"))
    monkeypatch.setenv("GROK_HOME", str(state_home / "grok_home"))
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda: [])
    monkeypatch.setattr("sys.argv", ["a4sx", *argv])
    rc = amdx.main()
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _assert_no_planted_secrets_under(root: Path) -> None:
    files = [p for p in root.rglob("*") if p.is_file()]
    assert files, f"expected restored files under {root}"
    for fp in files:
        blob = fp.read_text(encoding="utf-8", errors="replace")
        for secret in _E2E_PLANTED_SECRETS:
            assert secret not in blob, f"leaked secret {secret!r} in {fp}"


@pytest.mark.parametrize(
    "program",
    ["claude-code", "codex-cli", "opencode", "grok-build", "antigravity"],
)
def test_cli_e2e_backup_backups_restore_all_five_harnesses_plain_and_cell(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    program: str,
) -> None:
    from cli import session_harnesses as sh

    state_home = tmp_path / "xdg_state"
    src, orig_sid = _make_harness_source(tmp_path, program)
    snap_name = f"demo-{program}"

    # 1. a4sx backup
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backup", str(src), "--name", snap_name, "--program", program, "--json"],
    )
    assert rc == 0, err
    backed = json.loads(out)
    assert backed["program"] == program
    assert backed["keys_copied"] is False
    assert backed["secrets_stripped"] >= 2
    saved_blob = Path(backed["path"]).read_text(encoding="utf-8")
    for secret in _E2E_PLANTED_SECRETS:
        assert secret not in saved_blob
    assert "GROK_SIDECAR_NEVER_COPY" not in saved_blob

    # 2. a4sx backups
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backups", "--search", snap_name, "--json"],
    )
    assert rc == 0, err
    listed = json.loads(out)
    assert listed["count"] == 1
    assert listed["backups"][0]["id"] == backed["id"]
    assert listed["backups"][0]["program"] == program

    expected_limitation = sh.get_adapter(program).limitation_note() or ""

    # 3a. a4sx restore --plain (human text output verifies exact 1-sentence limitation_note())
    plain_text_dest = tmp_path / f"restore-text-{program}"
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", backed["id"], "--program", program, "--plain", "--dest", str(plain_text_dest)],
    )
    assert rc == 0, err
    assert sb.TEXT_RESTORED_PLAIN in out
    assert "Next step:" in out
    if expected_limitation:
        assert expected_limitation in out
    else:
        assert "not automatic yet" not in out
    _assert_no_planted_secrets_under(plain_text_dest)

    # 3b. a4sx restore --plain --json (verifies native harness delegation & rewritten format)
    plain_dest = tmp_path / f"restore-plain-{program}"
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", backed["id"], "--program", program, "--plain", "--dest", str(plain_dest), "--json"],
    )
    assert rc == 0, err
    r_plain = json.loads(out)
    assert r_plain["harness_restored"] is True
    assert r_plain["mode"] == "plain"
    assert r_plain["program"] == program
    assert r_plain["keys_copied"] is False
    assert r_plain["new_keys_required"] is False
    assert r_plain["limitation"] == expected_limitation
    assert r_plain["session_id"] and r_plain["session_id"] != orig_sid
    restored_path = Path(r_plain["restored_path"])
    assert restored_path.is_file()
    assert str(restored_path) in r_plain["files"]
    assert r_plain["launch_command"]

    if program == "claude-code":
        recs = [json.loads(ln) for ln in restored_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert all(r["sessionId"] == r_plain["session_id"] for r in recs)
        assert all(r["cwd"] == str(plain_dest.resolve()) for r in recs)
    elif program == "codex-cli":
        recs = [json.loads(ln) for ln in restored_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert recs[0]["type"] == "session_meta"
        assert recs[0]["payload"]["id"] == r_plain["session_id"]
        assert recs[0]["payload"]["cwd"] == str(plain_dest.resolve())
    elif program == "opencode":
        doc = json.loads(restored_path.read_text(encoding="utf-8"))
        assert doc["info"]["id"] == r_plain["session_id"]
        assert doc["info"]["directory"] == str(plain_dest.resolve())
        assert all(m["info"]["sessionID"] == r_plain["session_id"] for m in doc["messages"])
        assert r_plain["handoff_path"] == str(restored_path)
    elif program == "grok-build":
        assert restored_path.name == "updates.jsonl"
        recs = [json.loads(ln) for ln in restored_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert all(r["params"]["sessionId"] == r_plain["session_id"] for r in recs)
    elif program == "antigravity":
        assert restored_path.name == "handoff.md"
        assert r_plain["handoff_path"] == str(restored_path)
        handoff_text = restored_path.read_text(encoding="utf-8")
        assert "Summarize Antigravity session" in handoff_text
        assert "VENDOR_SYSTEM_MESSAGE_MUST_BE_DROPPED" not in handoff_text
        transcript_path = restored_path.with_name("transcript.jsonl")
        assert transcript_path.is_file()
        assert str(transcript_path) in r_plain["files"]
        t_blob = transcript_path.read_text(encoding="utf-8")
        assert "VENDOR_SYSTEM_MESSAGE_MUST_BE_DROPPED" not in t_blob
        assert "MEDIA_BLOB_STRIPPED" not in t_blob

    _assert_no_planted_secrets_under(plain_dest)

    # 3c. a4sx restore --as-cell --json (fresh identity, cell manifest, launch command, no secrets)
    cell_dest = tmp_path / f"restore-cell-{program}"
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", backed["id"], "--program", program, "--as-cell", "--dest", str(cell_dest), "--json"],
    )
    assert rc == 0, err
    r_cell = json.loads(out)
    assert r_cell["harness_restored"] is True
    assert r_cell["mode"] == "cell"
    assert r_cell["new_keys_required"] is True
    assert r_cell["keys_copied"] is False
    assert r_cell["notice"] == sb.TEXT_RESTORED_AS_CELL
    assert r_cell["limitation"] == expected_limitation
    assert r_cell["session_id"] and r_cell["session_id"] not in (orig_sid, r_plain["session_id"])
    assert r_cell["launch_command"][:2] == ["a4sx", "launch"]
    assert Path(r_cell["restored_path"]).is_file()

    manifest_path = cell_dest / "cell-restore.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["new_keys_required"] is True
    assert manifest["keys_copied"] is False
    assert manifest["session_id"] == r_cell["session_id"]
    assert manifest["launch_command"] == r_cell["launch_command"]
    _assert_no_planted_secrets_under(cell_dest)


@pytest.mark.parametrize("winerror_val", [None, 5, 32])
def test_restore_preserves_windows_ntfs_lock_guard_through_harness_delegation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    winerror_val: int | None,
) -> None:
    from cli import session_harnesses as sh

    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)
    src, _ = _make_harness_source(tmp_path, "codex-cli")
    res = sb.create_backup(store_root=store_root, source_file=src, program="codex-cli")

    def _raise_locked(*_args, **_kwargs):
        exc = PermissionError(errno.EACCES, "Sharing violation")
        if winerror_val is not None:
            exc.winerror = winerror_val
        raise sh.RunningChatGuardError(sh.USER_FACING_STRINGS["guard_locked_session"]) from exc

    monkeypatch.setattr(sh, "_write_exclusive_utf8", _raise_locked)
    with pytest.raises(sb.LockedFileError):
        sb.restore_backup(
            store_root=store_root,
            state_root=state_root,
            id_or_file=res["snapshot"]["id"],
            mode="plain",
            program="codex-cli",
            dest_dir=tmp_path / "locked-dest",
        )


def test_restore_program_aliases_and_yes_overwrite_flag_backward_compat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from cli import session_harnesses as sh

    state_home = tmp_path / "xdg_state"
    src, _ = _make_harness_source(tmp_path, "codex-cli")
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["backup", str(src), "--name", "alias-check", "--program", "codex", "--json"],
    )
    assert rc == 0, err
    snap_id = json.loads(out)["id"]

    dest = tmp_path / "alias-dest"
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", snap_id, "--program", "codex", "--plain", "--dest", str(dest), "--json"],
    )
    assert rc == 0, err
    first = json.loads(out)
    assert first["program"] == "codex-cli"
    assert first["limitation"] == sh.get_adapter("codex-cli").limitation_note()

    # Second restore to same --dest without --yes is refused cleanly
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", snap_id, "--program", "codex", "--plain", "--dest", str(dest)],
    )
    assert rc == 1
    assert "Nothing was overwritten" in err

    # With --yes it succeeds and mints a fresh session_id
    rc, out, err = _run_cli(
        monkeypatch,
        capsys,
        state_home,
        ["restore", snap_id, "--program", "codex", "--plain", "--dest", str(dest), "--yes", "--json"],
    )
    assert rc == 0, err
    second = json.loads(out)
    assert second["harness_restored"] is True
    assert second["session_id"] != first["session_id"]


def test_restore_takes_over_the_conversation_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A Claude Code chat comes back through the function `a4sx launch` uses for a saved session, and a file of the
    backup gets a name of a4sx's own, in no folder."""
    from cli import amdx

    more = {"isSidechain": False, "sessionId": "old", "cwd": "/another/folder"}
    chat = [
        {"type": "permission-mode", "permissionMode": "plan", "sessionId": "old"},
        {"type": "user", "uuid": "u1", "parentUuid": None, "permissionMode": "plan", **more,
         "message": {"role": "user", "content": "What is 2+2?"}},
        {"type": "system", "subtype": "local_command", "uuid": "s1", "parentUuid": "u1", **more, "content": "/model x"},
        {"type": "assistant", "uuid": "a1", "parentUuid": "s1", **more,
         "message": {"role": "assistant", "model": "x", "content": [{"type": "text", "text": "4"}]}},
        {"type": "user", "uuid": "u2", "parentUuid": "a1", **more,   # JSON may hold a U+2028 as it is: no end of a line
         "message": {"role": "user", "content": "Thanks.\u2028Bye."}},
    ]
    saved = tmp_path / f"saved{sb.FILE_SUFFIX}"
    files = {"chat.jsonl": "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in chat),
             ".claude/settings.json": "{}", "opencode.json": "{}", "a/b.txt": "one", "a-b.txt": "two",
             "folder/" * 40 + "n" * 240 + ".txt": "three"}
    saved.write_text(json.dumps({
        "schema": sb.SCHEMA_VERSION, "id": "saved-1", "name": "saved", "kind": "chat", "program": "claude-code",
        "files": [{"rel_path": k, "content": v} for k, v in files.items()]}), encoding="utf-8")
    dest = tmp_path / "project"
    for mode in ("--plain", "--as-cell"):
        rc, out, err = _run_cli(monkeypatch, capsys, tmp_path / "state",
                                ["restore", str(saved), mode, "--dest", str(dest), "--yes", "--json"])
        assert rc == 0, err
        res = json.loads(out)
        got = [json.loads(ln) for ln in Path(res["restored_path"]).read_text(encoding="utf-8").strip().split("\n")]
        assert got == amdx._foreign_records(chat, res["session_id"], str(dest))
        assert [(r["uuid"], r["parentUuid"], r["message"]["content"]) for r in got] == [
            ("u1", None, "What is 2+2?"), ("a1", "u1", [{"type": "text", "text": "4"}]), ("u2", "a1", "Thanks.\u2028Bye.")]
        assert sorted(p.name for p in dest.iterdir()) == ["cell-restore.json"] * (mode == "--as-cell") + [
            "restored-1-chat.jsonl", "restored-2-settings.json", "restored-3-opencode.json", "restored-4-b.txt",
            "restored-5-a-b.txt", "restored-6-" + "n" * 196 + ".txt"]


@pytest.mark.parametrize("program", ["claude-code", "codex-cli", "opencode", "grok-build", "antigravity"])
def test_a_chat_with_half_a_character_pair_comes_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], program: str
) -> None:
    """JSON may hold one half of a pair as an escape, for example where a program cut a text inside an emoji."""
    src, _ = _make_harness_source(tmp_path, program)
    f = src / "updates.jsonl" if src.is_dir() else src
    f.write_text(re.sub(r"(key|openai|google|xai)=", r"half=\\ud83d \g<0>", f.read_text(encoding="utf-8")), encoding="utf-8")
    rc, out, err = _run_cli(monkeypatch, capsys, tmp_path / "state", ["backup", str(src), "--program", program, "--json"])
    assert rc == 0, err
    rc, out, err = _run_cli(monkeypatch, capsys, tmp_path / "state", [
        "restore", json.loads(out)["id"], "--plain", "--dest", str(tmp_path / "project"), "--json"])
    assert rc == 0, err
    assert "half=\\ud83d " in Path(json.loads(out)["restored_path"]).read_text(encoding="utf-8")


@pytest.mark.parametrize("end", ["", "\n"])
def test_a_chat_whose_last_line_was_only_half_written_is_saved_and_comes_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], end: str
) -> None:
    """Its program was writing when the chat was saved: the lines before are cleaned and brought back as always."""
    src, _ = _make_harness_source(tmp_path, "claude-code")
    with open(src, "a", encoding="utf-8") as fh:
        fh.write('{"type": "user", "mess' + end)
    rc, out, err = _run_cli(monkeypatch, capsys, tmp_path / "state", ["backup", str(src), "--program", "claude", "--json"])
    assert rc == 0, err
    saved = json.loads(out)
    _assert_no_planted_secrets_under(Path(saved["path"]).parent)
    rc, out, err = _run_cli(monkeypatch, capsys, tmp_path / "state", [
        "restore", saved["id"], "--plain", "--dest", str(tmp_path / "project"), "--json"])
    assert rc == 0, err
    got = Path(json.loads(out)["restored_path"]).read_text(encoding="utf-8").splitlines()
    assert [json.loads(ln)["uuid"] for ln in got] == ["u1", "a1"]


@pytest.mark.parametrize("argv", [["backup", "x"], ["backups"], ["restore", "x", "--yes"], ["backups", "--help"]])
def test_commands_are_off_without_the_switch(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path, argv: list[str]
) -> None:
    from cli import amdx

    monkeypatch.delenv(amdx.CHAT_BACKUP_ENV, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr("sys.argv", ["a4sx", *argv])
    with pytest.raises(SystemExit) as e:
        amdx.main()
    assert e.value.code == 2
    assert "private copy" not in capsys.readouterr().out


def test_help_names_them_only_with_the_switch(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    from cli import amdx

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    for on in ("", "1"):
        monkeypatch.setenv(amdx.CHAT_BACKUP_ENV, on)
        monkeypatch.setattr("sys.argv", ["a4sx", "--help"])
        with pytest.raises(SystemExit):
            amdx.main()
        assert ("    backups " in capsys.readouterr().out) is bool(on)
