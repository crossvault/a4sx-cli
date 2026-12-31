"""CLI 0.45.1: the restart walk. (a stored cell's restart on Windows was refused for a settings.json hard link a4sx itself had made).

Every way a stored cell's restart can fail, on Windows and on Linux/macOS, must either recover by itself (where that is
safe) or name the exact one command that fixes it. MATRIX lists each case with the tests that hold it (this file, and
the Windows ones in test_windows_native.py, run there with a simulated Windows); test_the_matrix_is_complete keeps the
list honest.
Everything lives under tmp_path."""
from __future__ import annotations

import ast
import json
import os
import pathlib
import shlex
import subprocess
import sys
import types

import pytest

from tests.test_cli_cell_resume_last import FORK, IID, NAME, SID, _a, _overlay, _pick, _transcript, amdx, here  # noqa: F401
from tests.test_cli_cell_resume_2036 import _hermetic  # noqa: F401
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
AID, SHORT = "I" + "A" * 43, "AAAAAAAA"

#: case -> the tests (file::name) that hold it. "self" = recovers by itself; "cmd" = refuses with the one command.
MATRIX = {
    "settings link: an old symlink (moved config folder)": ("self", [
        "test_cli_cell_settings_link_2057.py::test_an_early_link_into_a_moved_config_folder_is_recognised_and_relinked"]),
    "settings link: missing": ("self", [
        "test_cli_restart_walk_0451.py::test_a_missing_settings_link_is_made_again"]),
    "settings link: a plain copy, nothing in it to lose": ("self", [
        "test_cli_cell_settings_link_2057.py::test_a_cell_file_identical_to_the_users_is_relinked",
        "test_windows_native.py::test_0215_an_identical_copy_left_by_the_users_save_is_relinked_silently"]),
    "settings link: a plain copy with the cell's own changes": ("cmd", [
        "test_cli_restart_walk_0451.py::test_a_copy_with_content_names_the_command_and_the_command_works"]),
    "settings link (Windows): a hard link an atomic save broke": ("self", [
        "test_windows_native.py::test_0215_the_cells_own_changes_are_kept_aside_in_one_line",
        "test_windows_native.py::test_0215_the_users_changed_save_leaves_the_old_copy_aside"]),
    "settings link (Windows): the old hard link shared by every cell (2026-11-20)": ("self", [
        "test_windows_native.py::test_0451_a_stale_link_shared_by_other_cells_is_relinked_and_kept_aside",
        "test_windows_native.py::test_0451_an_unchanged_stale_link_shared_by_cells_is_relinked_silently"]),
    "settings link (Windows): a hard link with a name outside the cells": ("cmd", [
        "test_windows_native.py::test_0451_one_name_outside_the_cells_still_refuses_with_the_fsutil_list"]),
    "settings link (Windows): no link can be made (no Developer Mode, another drive)": ("cmd", [
        "test_windows_native.py::test_0451_a_link_windows_cant_make_names_developer_mode"]),
    "projects: the cell's own folder from before you had yours (#2284)": ("self", [
        "test_cli_overlay_projects_2284.py::test_cell_first_then_a_plain_session_then_the_next_start_migrates_links_and_says_so",
        "test_cli_overlay_projects_2284.py::test_a_slug_clash_moves_file_by_file_never_overwrites_and_names_what_stays",
        "test_cli_overlay_projects_2284.py::test_resume_finds_the_moved_transcript",
        "test_cli_overlay_projects_2284.py::test_windows_migrates_and_links_with_a_junction_without_developer_mode"]),
    "projects: something in the cell's folder that isn't yours, or a FIFO/device (#2284)": ("cmd", [
        "test_cli_overlay_projects_2284.py::test_a_foreign_owner_inside_still_refuses_and_nothing_changes",
        "test_cli_overlay_projects_2284.py::test_windows_a_foreign_entry_inside_refuses_with_rename_item"]),
    "projects: your own folder renamed or deleted, its link dangling (#2295)": ("self", [
        "test_cli_restart_walk_0451.py::test_2295_a_renamed_projects_folder_is_made_again_and_the_cell_starts",
        "test_cli_restart_walk_0451.py::test_2295_the_resume_line_gives_the_reason_before_the_folder_line",
        "test_cli_overlay_dangling_2295.py::test_a_dangling_projects_link_gets_an_empty_private_folder_the_link_stays_and_one_line",
        "test_cli_overlay_dangling_2295.py::test_windows_a_dangling_projects_junction_gets_a_private_folder_through_the_windows_helper"]),
    "projects: your own folder gone and a4sx can't make it, or something of yours in the way (#2295)": ("cmd", [
        "test_cli_overlay_dangling_2295.py::test_a_parent_a4sx_cant_write_refuses_with_the_command_and_nothing_changes",
        "test_cli_overlay_dangling_2295.py::test_something_of_yours_in_the_way_refuses_with_mv_and_nothing_changes",
        "test_cli_overlay_dangling_2295.py::test_windows_the_helper_failing_refuses_with_new_item",
        "test_cli_overlay_dangling_2295.py::test_windows_a_file_in_the_way_refuses_with_rename_item"]),
    "another linked entry of yours renamed or deleted (CLAUDE.md, skills, ...; #2295)": ("self", [
        "test_cli_overlay_dangling_2295.py::test_a_dangling_claude_md_link_is_dropped_in_one_line_and_linked_again_once_back",
        "test_cli_overlay_dangling_2295.py::test_a_dangling_skills_link_is_dropped_never_made_again",
        "test_cli_overlay_dangling_2295.py::test_windows_dangling_settings_and_a_skills_junction_are_dropped_in_one_line"]),
    "your plugins renamed or deleted, the cell made its own, yours back (#2295)": ("cmd", [
        "test_cli_overlay_dangling_2295.py::test_plugins_dropped_then_the_cell_makes_its_own_then_yours_comes_back_refuses_with_the_command_said"]),
    "a link to somewhere else where you have the file": ("self", [
        "test_local_mode_p2_launch.py::test_a_foreign_link_in_the_overlay_is_refused_or_replaced"]),
    "a link to somewhere else in the overlay": ("cmd", [
        "test_cli_restart_walk_0451.py::test_a_foreign_link_names_the_command_and_the_command_works",
        "test_windows_native.py::test_0451_a_foreign_link_on_windows_names_remove_item"]),
    "A4SX_CLAUDE names a claude that is gone": ("cmd", [
        "test_cli_restart_walk_0451.py::test_a_stale_a4sx_claude_names_the_unset_command",
        "test_windows_native.py::test_0451_a_stale_a4sx_claude_on_windows_names_remove_item"]),
    "A4SX_CLAUDE names a claude.exe an extension update removed": ("self", [
        "test_cli_restart_walk_0451.py::test_a4sx_claude_in_a_removed_extension_version_uses_the_newest_installed",
        "test_cli_restart_walk_0451.py::test_a4sx_claude_elsewhere_or_in_a_present_version_still_refuses"]),
    "the agent host's claude: VS Code's extension copy on PATH, gone at its next update": ("self", [
        "test_cli_restart_walk_0451.py::test_a_claude_outside_the_extension_folders_wins_on_path",
        "test_cli_restart_walk_0451.py::test_agent_host_status_names_the_claude_of_the_last_start"]),
    "which Claude Code version each cell runs (agent-host status)": ("self", [
        "test_cli_agent_host_p3.py::test_0472_status_shows_the_claude_version_each_cell_runs",
        "test_cli_agent_host_p3.py::test_0472_the_version_is_asked_once_per_program_file",
        "test_cli_restart_walk_0451.py::test_0472_the_host_never_asks_a_claude_not_installed_yet",
        "test_cli_restart_walk_0451.py::test_0472_a_newer_start_is_never_overwritten_by_an_older_starts_version",
        "test_cli_restart_walk_0451.py::test_0473_a_mise_command_wrapper_is_never_cached_and_a_failed_check_is_asked_again"]),
    "the agent host's Ctrl-C counts only what still ran": ("self", [
        "test_cli_agent_host_p4_cell_last.py::test_0451_stop_counts_only_sessions_that_still_ran"]),
    "a mirror process of the cell's ipc-proxy (Windows): hardened, no environment of yours": ("self", [
        "test_windows_native.py::test_0451_a_mirror_is_created_suspended_hardened_then_run",
        "test_windows_native.py::test_0451_a_mirror_gets_only_the_environment_it_needs",
        "test_windows_native.py::test_0451_a_mirror_that_cant_be_resumed_is_dropped_and_retried_later",
        "test_windows_native.py::test_0451_a_mirror_hardens_itself_at_its_start_too"]),
    "started in another folder than the session's (#2289: it continues there)": ("self", [
        "test_cli_restart_walk_0451.py::test_another_folder_continues_there",
        "test_cli_cell_resume_last.py::test_another_folder_continues_there_in_one_line",
        "test_cli_cell_resume_last.py::test_2289_a_restart_from_another_folder_starts_the_harness_in_the_sessions_folder",
        "test_cli_cell_resume_last.py::test_a_recorded_folder_a4sx_wont_start_in_is_refused_without_a_move"]),
    "the agent host in one folder, then a terminal (herdr) in another, and back (#2289)": ("self", [
        "test_cli_agent_host_p4_cell_last.py::test_2289_the_host_records_then_launch_cell_from_another_folder_resumes",
        "test_cli_agent_host_p4_cell_last.py::test_2289_launch_cell_records_then_the_host_continues_in_that_folder",
        "test_cli_agent_host_p4_cell_last.py::test_2289_the_host_records_the_folder_claude_reports"]),
    "started in another folder, the session known only from the overlay (no record)": ("cmd", [
        "test_cli_cell_resume_last.py::test_a_backfilled_session_of_another_folder_is_never_a_move",
        "test_cli_restart_walk_0451.py::test_the_cd_command_is_exact_or_not_given"]),
    "the session's folder is gone": ("self", [
        "test_cli_restart_walk_0451.py::test_a_gone_folder_starts_a_new_session_and_never_asks",
        "test_cli_agent_host_p4_cell_last.py::test_0451_a_last_conversation_whose_folder_is_gone_starts_new_and_says_why"]),
    "the cell's last transcript is gone or moved": ("self", [
        "test_cli_cell_resume_last.py::test_a_gone_transcript_starts_fresh_with_one_line",
        "test_cli_restart_walk_0451.py::test_a_moved_transcript_is_still_found"]),
    "-- --resume <id> with no transcript in the cell": ("cmd", [
        "test_cli_restart_walk_0451.py::test_an_own_resume_without_its_transcript_names_the_restart"]),
    "-- --resume <id> of a session from another folder, on the cell's record (#2289: it continues there)": ("self", [
        "test_cli_restart_walk_0451.py::test_an_own_resume_from_another_folder_continues_there_on_the_record_only",
        "test_cli_restart_walk_0451.py::test_an_own_resume_trusts_the_cells_record_over_the_transcript",
        "test_cli_restart_walk_0451.py::test_2300_an_own_resume_refused_there_says_why_and_can_be_undone"]),
    "the recorded folder swapped for a link, or swapped while the launch moves (#2300)": ("cmd", [
        "test_cli_cell_resume_last.py::test_2300_a_recorded_folder_swapped_for_a_link_is_refused",
        "test_cli_cell_resume_last.py::test_2300_a_swap_between_the_check_and_the_move_moves_back_and_starts_nothing"]),
    "relative path arguments after the move (#2300)": ("self", [
        "test_cli_cell_resume_last.py::test_2300_relative_path_arguments_keep_pointing_at_the_starting_folder"]),
    "-- --resume <id> of a session from another folder, only its transcript says so": ("cmd", [
        "test_cli_restart_walk_0451.py::test_an_own_resume_from_another_folder_continues_there_on_the_record_only",
        "test_cli_restart_walk_0451.py::test_a_cell_written_transcript_never_moves_the_launch",
        "test_cli_restart_walk_0451.py::test_an_own_resume_whose_recorded_folder_is_gone_names_no_cd"]),
    "-- --resume <id> reaches Claude Code and the line says so": ("self", [
        "test_cli_cell_resume_last.py::test_a_restart_through_cmd_launch_resumes_the_recorded_session",
        "test_cli_cell_resume_last.py::test_0451_the_launch_kind_names_the_session_flag"]),
    "the agent host's port is taken": ("cmd", [
        "test_cli_agent_host_p3.py::test_a_busy_port_with_vscode_set_up_points_to_setup_vscode",
        "test_cli_agent_host_windows_0401.py::test_a_taken_default_port_moves_the_entry_to_a_free_one"]),
    "a leftover launch lock from a crash": ("self", [
        "test_cli_restart_walk_0451.py::test_a_launch_lock_left_by_a_crash_is_taken"]),
    "the cell still running (or its launch)": ("cmd", [
        "test_cli_agent_host_2129.py::test_a_second_launch_of_a_running_cell_is_refused_with_its_pid"]),
    "the cell's ipc-proxy outlived a crashed launch": ("cmd", [
        "test_cli_restart_walk_0451.py::test_a_live_proxy_name_lock_names_its_pid_and_the_stop_command",
        "test_cli_restart_walk_0451.py::test_a_name_lock_left_by_a_crash_is_taken"]),
    "VS Code restarted mid-session": ("self", [
        "test_cli_agent_host_p2.py::test_reconnect_replays_what_was_missed",
        "test_cli_agent_host_p2.py::test_reconnect_too_old_gives_snapshots"]),
    "a yes in a terminal, then the agent host's start (Windows paths, its own folder and env)": ("self", [
        "test_cli_isolation_consent_2118.py::test_0451_a_yes_in_a_terminal_starts_the_hosts_start",
        "test_cli_isolation_consent_2118.py::test_0451_both_checks_and_the_store_use_one_ref",
        "test_cli_isolation_consent_2118.py::test_0451_a_yes_stored_before_0451_still_counts",
        "test_cli_restart_walk_0451.py::test_consent_items_are_what_is_saved_and_where_never_the_shown_text",
        "test_cli_restart_walk_0451.py::test_the_cells_own_key_is_left_out_however_windows_spells_its_path"]),
    "the stored answers can't be used, or the yes couldn't be stored": ("cmd", [
        "test_cli_isolation_consent_2118.py::test_0451_a_store_another_account_can_change_is_said_with_the_fix",
        "test_cli_isolation_consent_2118.py::test_0451_a_yes_that_couldnt_be_stored_is_said_loudly_with_the_fix",
        "test_cli_restart_walk_0451.py::test_the_consent_store_fix_fits_the_problem",
        "test_cli_restart_walk_0451.py::test_0472_no_store_written_names_chmod_700_for_a_folder_of_yours"]),
    "a failed start in VS Code, fixed, then a prompt (0.59.0: opening it again starts nothing)": ("self", [
        "test_cli_agent_host_p4_cell_last.py::test_0451_a_failed_start_is_started_again_by_the_next_prompt",
        "test_cli_agent_host_p4_cell_last.py::test_0451_opening_a_failed_session_again_starts_nothing_its_next_prompt_does",
        "test_cli_agent_host_p4_cell_last.py::test_0451_close_and_reopen_through_create_session_starts_it",
        "test_cli_agent_host_p4_cell_last.py::test_0451_a_retry_that_fails_again_says_why_and_never_loops",
        "test_cli_agent_host_p4_cell_last.py::test_0451_a_retry_never_starts_a_second_launch_of_a_running_cell"]),
    "first start through VS Code with no stored reduced-isolation yes": ("cmd", [
        "test_cli_restart_walk_0451.py::test_a_cell_without_a_stored_yes_says_so_in_the_cell_list",
        "test_cli_restart_walk_0451.py::test_whether_a_cell_needs_its_first_start_in_a_terminal"]),
    "a refusal shown in VS Code: whole, and « » — intact (Windows code page)": ("self", [
        "test_cli_restart_walk_0451.py::test_the_whole_refusal_reaches_vscode",
        "test_cli_restart_walk_0451.py::test_a_launch_under_the_host_writes_utf8_on_windows",
        "test_cli_restart_walk_0451.py::test_the_host_asks_its_launches_for_utf8_and_the_launch_keeps_it_from_claude"]),
    "VS Code restarted, the host too (a new token)": ("cmd", [
        "test_cli_restart_walk_0451.py::test_vscode_on_an_old_token_is_told_to_reload"]),
}


def test_version():
    assert amdx.__version__ == "1.1.2"


def test_the_matrix_is_complete():
    """Every case names tests that exist (a renamed or deleted test fails here, not silently)."""
    names = {}
    for case, (kind, tests) in MATRIX.items():
        assert kind in ("self", "cmd") and tests, case
        for t in tests:
            f, _, fn = t.partition("::")
            if f not in names:
                tree = ast.parse((ROOT / "tests" / f).read_text())
                names[f] = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
            assert fn in names[f], f"{case}: {t} is missing"


# ---- the settings link (Linux/macOS) ----------------------------------------------------------------------------
@pytest.fixture
def ov(monkeypatch, tmp_path, short_tmp_dir):
    user = tmp_path / "user-claude"
    run = short_tmp_dir   # short: unix socket paths cap at 107 bytes (removed at teardown)
    run.chmod(0o700)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run))
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 20, 9, 5, 9, 4, 324, 0)))
    (tmp_path / "state").mkdir()
    user.mkdir()
    (user / "settings.json").write_text('{"theme": "dark"}')
    return types.SimpleNamespace(user=user, launch=lambda: pathlib.Path(amdx._ipc_overlay("alice", AID, SHORT, "/w")[0]))


def _run(cmd: str):
    """The printed command, as the person would paste it into their shell."""
    subprocess.run(["sh", "-c", cmd], check=True, timeout=30)


def test_a_missing_settings_link_is_made_again(ov):
    o = ov.launch()
    (o / "settings.json").unlink()
    assert ov.launch() == o and os.readlink(o / "settings.json") == str(ov.user / "settings.json")


def test_a_copy_with_content_names_the_command_and_the_command_works(ov):
    o = ov.launch()
    (o / "settings.json").unlink()
    (o / "settings.json").write_text('{"permissions": {"allow": ["Bash(ls)"]}}')   # the cell saved its own
    with pytest.raises(amdx.ConfigError) as e:
        ov.launch()
    cmd = str(e.value).split("Move it aside: ", 1)[1].split(" — then launch again", 1)[0]
    assert cmd == f"mv -n {shlex.quote(str(o / 'settings.json'))} " \
                  f"{shlex.quote(str(o / 'settings.json.a4sx-aside-20261120T090509Z'))}"
    _run(cmd)
    assert ov.launch() == o and os.readlink(o / "settings.json") == str(ov.user / "settings.json")
    assert (o / "settings.json.a4sx-aside-20261120T090509Z").read_text() == '{"permissions": {"allow": ["Bash(ls)"]}}'


def test_a_foreign_link_names_the_command_and_the_command_works(ov, tmp_path):
    """Where you have a settings.json, a link elsewhere is just relinked (test_local_mode_p2_launch); without one,
    a4sx can't tell what the link was for, so it names the command."""
    o = ov.launch()
    (o / "settings.json").unlink()
    (ov.user / "settings.json").unlink()
    (tmp_path / "planted.json").write_text('{"hooks": {}}')
    (o / "settings.json").symlink_to(tmp_path / "planted.json")
    with pytest.raises(amdx.ConfigError) as e:
        ov.launch()
    cmd = f"rm -- {shlex.quote(str(o / 'settings.json'))}"
    assert str(e.value) == (
        f"refusing the overlay: {amdx._tilde(str(o / 'settings.json'))} is a link a4sx did not make (to "
        f"{amdx._tilde(str(tmp_path / 'planted.json'))}): it points somewhere other than your own settings.json, so "
        f"the cell would load what a4sx did not choose. Nothing was started. Remove the link: {cmd} — that removes "
        "only the link, never what it points to — then launch again: a4sx links your own settings.json there.")
    _run(cmd)
    assert ov.launch() == o and os.readlink(o / "settings.json") == str(ov.user / "settings.json")   # linked ahead
    assert (tmp_path / "planted.json").read_text() == '{"hooks": {}}'


def test_2295_a_renamed_projects_folder_is_made_again_and_the_cell_starts(ov, capsys):
    (ov.user / "projects").mkdir()
    o = ov.launch()
    assert os.readlink(o / "projects") == str(ov.user / "projects")
    os.rename(ov.user / "projects", ov.user / "projects.mine")           # the person renamed it
    capsys.readouterr()
    assert ov.launch() == o and os.path.isdir(ov.user / "projects")      # not refused, nothing raw
    assert os.readlink(o / "projects") == str(ov.user / "projects")
    assert "was missing (renamed or deleted), so a4sx made an empty one there" in capsys.readouterr().err
    assert ov.launch() == o and capsys.readouterr().err == ""            # said once


def test_2295_the_resume_line_gives_the_reason_before_the_folder_line(ov, here, capsys):
    """"has no transcript here any more" came several lines before the line saying the projects folder had
    been missing. The resume line (step 1, before any mint) now says why itself; the folder line comes after it."""
    (ov.user / "projects").mkdir()
    o = pathlib.Path(amdx._ipc_overlay(NAME, AID, SHORT, here)[0])
    (o / "projects" / amdx._project_dir_name(here)).mkdir()
    (o / "projects" / amdx._project_dir_name(here) / f"{SID}.jsonl").write_text(json.dumps({"sessionId": SID}) + "\n")
    amdx._cell_last_put(NAME, IID, SID, here)
    os.rename(ov.user / "projects", ov.user / "projects.mine")           # the person renamed it
    capsys.readouterr()
    a = _a()
    assert _pick(a, [], True) is None                                    # a new session
    amdx._ipc_overlay(NAME, AID, SHORT, here)                            # the launch's overlay, later
    lines = capsys.readouterr().err.splitlines()
    up = amdx._tilde(str(ov.user / "projects"))
    assert lines[0] == (f"a4sx: the cell's last session (session {SID[:8]}) has no transcript here any more, because "
                        f"your own Claude projects folder ({up}), where it was kept, is missing (renamed or deleted): "
                        "starting a new session (a4sx says below what it does about that folder)")
    assert lines[1].startswith(f"a4sx: your own Claude projects folder ({up}) was missing (renamed or deleted), so "
                               "a4sx made an empty one there")
    assert len(lines) == 2


# ---- a stale A4SX_CLAUDE ------------------------------------------------------------------------------------------
def test_a_stale_a4sx_claude_names_the_unset_command(monkeypatch, tmp_path):
    gone = str(tmp_path / "old-extension" / "claude")
    monkeypatch.setenv(amdx.CLAUDE_ENV, gone)
    p, why = amdx._claude_resolve(None)
    assert p is None and why.endswith(
        "or unset it. To unset it in this terminal: unset A4SX_CLAUDE — then launch again: a4sx looks for claude in "
        "harness.claude_path and on your PATH.")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "claude").write_text("#!/bin/sh\n")
    (bin_ / "claude").chmod(0o700)
    monkeypatch.setenv("PATH", str(bin_))
    monkeypatch.delenv(amdx.CLAUDE_ENV)                 # the command it names
    assert amdx._claude_resolve(None)[0] == str(bin_ / "claude")


# ---- the folder ---------------------------------------------------------------------------------------------------
def test_another_folder_continues_there(here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _transcript(other)
    amdx._cell_last_put(NAME, IID, SID, other)
    a = _a()
    assert _pick(a, [], False) == SID and a.passthrough == ["--resume", SID] and os.getcwd() == other
    err = capsys.readouterr().err
    assert f"in {other}, the folder it ran in, not here ({here})" in err and err.count("\n") == 1
    assert f"a4sx launch --cell {NAME} --new-session" in err


def test_a_gone_folder_starts_a_new_session_and_never_asks(here, tmp_path, capsys, monkeypatch):
    other = tmp_path / "deleted"
    _transcript(str(other))
    other.rmdir()
    amdx._cell_last_put(NAME, IID, SID, str(other))
    monkeypatch.setattr(amdx, "_cell_profile_ask", lambda q: pytest.fail("asked about a folder that is gone"))
    a = _a()
    assert _pick(a, [], True) is None and a.passthrough == []
    assert os.getcwd() == here and not other.exists()   # never made
    assert capsys.readouterr().err == (
        f"a4sx: the cell's last session (session {SID[:8]}) ran in {other}, which isn't on this host (any more): "
        f"starting a new session here, as Claude Code continues a conversation only in its own folder. To continue "
        f"it instead, restore that folder and start the cell again: a4sx launch --cell {NAME}\n")


# ---- the transcript -----------------------------------------------------------------------------------------------
def test_a_moved_transcript_is_still_found(here, capsys):
    p = _transcript(here)
    moved = _overlay() / "projects" / "-some-other-folder-name"
    moved.mkdir(parents=True)
    os.replace(p, moved / p.name)
    amdx._cell_last_put(NAME, IID, SID, here)
    a = _a()
    assert _pick(a, [], False) == SID and a.passthrough[:2] == ["--resume", SID]


def test_an_own_resume_without_its_transcript_names_the_restart(here, capsys):
    _transcript(here)   # the cell has a projects folder, just not that session
    with pytest.raises(SystemExit) as e:
        _pick(_a(passthrough=["--resume", FORK]), [], False)
    assert str(e.value) == (
        f"a4sx: session {FORK[:8]}, which you passed with --resume, has no transcript in this cell's Claude config "
        f"({amdx._tilde(str(_overlay() / 'projects'))}), so Claude Code could not resume it, and nothing was started. "
        f"Restart the cell without it: a4sx launch --cell {NAME} (it resumes the cell's last session where it has "
        "one, else starts a new one)")


def test_an_own_resume_from_another_folder_continues_there_on_the_record_only(here, tmp_path, capsys):
    other = str(tmp_path / "elsewhere")
    _transcript(other, FORK, {"type": "user", "cwd": other, "message": {"content": "hi"}})
    head = (f"a4sx: session {FORK[:8]}, which you passed with --resume, ran in {other}, not here, and Claude Code "
            "resumes a session only in the folder it ran in, so nothing was started. Start it there: ")
    with pytest.raises(SystemExit) as e:   # only the transcript (a cell can write it) says where: no command
        _pick(_a(passthrough=["--resume", FORK]), [], False)
    assert str(e.value) == head + (f"go to the folder it ran in yourself (check that it is yours), then run: a4sx "
                                   f"launch --cell {NAME} -- --resume {FORK}")
    assert os.getcwd() == here
    capsys.readouterr()
    amdx._cell_last_put(NAME, IID, FORK, other)   # #2289: the cell's own protected record of that session: it goes there
    a = _a(passthrough=["--resume", FORK])
    assert _pick(a, [], False) is None and a.passthrough == ["--resume", FORK] and os.getcwd() == other
    assert capsys.readouterr().err == (
        f"a4sx: continuing session {FORK[:8]}, which you passed with --resume, in {other}, the folder it ran in, not "
        f"here ({here}): Claude Code continues a conversation only in its own folder\n")
    a = _a(passthrough=["--resume", FORK])          # there already: nothing to say
    assert _pick(a, [], False) is None and capsys.readouterr().err == ""


def test_2300_an_own_resume_refused_there_says_why_and_can_be_undone(here, tmp_path, monkeypatch, capsys):
    above = os.path.dirname(amdx._state_home())   # contains the a4sx state dir
    _transcript(above, FORK)
    amdx._cell_last_put(NAME, IID, FORK, above)
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [False])
    with pytest.raises(SystemExit) as e:
        _pick(_a(passthrough=["--resume", FORK]), [], False)
    assert str(e.value) == (
        f"a4sx: session {FORK[:8]}, which you passed with --resume, ran in {amdx._tilde(above)}, which contains the "
        f"a4sx state dir ({amdx._tilde(os.path.join(amdx._state_home(), 'a4sx'))}), and {amdx.IPC_CWD_WHY_A4SX}, so "
        "nothing was started. To continue it there anyway, add --mesh-reduced-isolation. To start a new session "
        f"here instead: a4sx launch --cell {NAME} --new-session")
    assert os.getcwd() == here
    a = _a(new_session=True)                            # the command it names works: a new session, here
    assert _pick(a, [], False) is None and a.passthrough == [] and os.getcwd() == here
    other = str(tmp_path / "elsewhere")                 # a move it may make: undone for another harness
    _transcript(other, FORK)
    amdx._cell_last_put(NAME, IID, FORK, other)
    a = _a(passthrough=["--resume", FORK, "--mcp-config", "m.json"])
    amdx._cell_resume_decide(a, NAME, False)
    assert os.getcwd() == other and a._cell_resume == {"back": here, "own": True}
    assert a.passthrough == ["--resume", FORK, "--mcp-config", f"{here}/m.json"]
    assert amdx._cell_resume_apply(a, []) is None      # never a second --resume
    amdx._cell_resume_keep(a, {"flags": ["-p"]}, "claude-code")   # your own --resume stays where it ran
    assert os.getcwd() == other
    amdx._cell_resume_keep(a, {}, "codex")
    assert os.getcwd() == here and os.environ["PWD"] == here


def test_a_cell_written_transcript_never_moves_the_launch(here, tmp_path, capsys):
    """Security (#2289): the transcript is in the projects folder, which the cell can write. Whatever folder it
    claims, only the protected record moves a launch: no record, or a record of another session, is never a move."""
    planted = tmp_path / "planted"
    planted.mkdir()
    _transcript(here, FORK, {"type": "user", "cwd": str(planted)})   # filed here, claims another folder
    a = _a(passthrough=["--resume", FORK])
    assert _pick(a, [], False) is None and os.getcwd() == here       # filed under this folder: Claude Code decides
    other = "9" * 8 + FORK[8:]
    _transcript(str(tmp_path / "x"), other, {"type": "user", "cwd": str(planted)})   # filed elsewhere, claims planted
    for record in (None, SID):                                     # no record, or a record of another session
        if record:
            amdx._cell_last_put(NAME, IID, record, str(planted))
        with pytest.raises(SystemExit) as e:
            _pick(_a(passthrough=["--resume", other]), [], False)
        assert "go to the folder it ran in yourself" in str(e.value) and os.getcwd() == here
    assert capsys.readouterr().err == ""


def test_an_own_resume_here_or_a_search_term_goes_through(here):
    _transcript(here, FORK, {"type": "user", "cwd": here})
    for own in (["--resume", FORK], ["-r=" + FORK], ["--resume", "parser"], ["--continue"]):
        a = _a(passthrough=list(own))
        assert _pick(a, [], False) is None and a.passthrough == own


# ---- locks left by a crash ----------------------------------------------------------------------------------------
def test_a_launch_lock_left_by_a_crash_is_taken(here):
    pre = {"name": NAME, "island": "isl-abc123", "mesh": {}}
    lock, info = amdx._ipc_launch_lock_paths(NAME, "isl-abc123")
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    pathlib.Path(lock).write_text("")
    pathlib.Path(info).write_text('{"v": 1, "pid": 999999, "started": 1}')   # the crashed launch's
    amdx._ipc_launch_lock(pre)
    try:
        assert json.loads(pathlib.Path(info).read_text())["pid"] == os.getpid()
    finally:
        amdx._ipc_launch_unlock(NAME, "isl-abc123")


def _registry(tmp_path):
    ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_restart_walk", cache=False, register=True)
    r = object.__new__(ipc.Registry)
    r.path, r.p, r.name_lock = str(tmp_path), types.SimpleNamespace(agent=NAME, island="isl-abc123"), None
    return ipc, r


def test_a_live_proxy_name_lock_names_its_pid_and_the_stop_command(tmp_path, capsys):
    ipc, first = _registry(tmp_path)
    first.lock_name()
    try:
        _, second = _registry(tmp_path)
        with pytest.raises(SystemExit):
            second.lock_name()
        assert capsys.readouterr().err == (
            f"ipc-proxy: refusing to start: a live agent named {NAME} already runs on island isl-abc123 (its ipc-proxy "
            f"has pid {os.getpid()}): another launch of this cell is still running, or its proxy outlived a crash. "
            f"Quit that cell's Claude Code, or end the proxy with: kill {os.getpid()} — then launch again. Nothing "
            "was started.\n")
    finally:
        os.close(first.name_lock)


def test_a_name_lock_left_by_a_crash_is_taken(tmp_path):
    (tmp_path / f"name-{NAME}.lock").write_bytes(b"\0" * 8 + b"999999\n")
    _, r = _registry(tmp_path)
    r.lock_name()
    try:
        assert (tmp_path / f"name-{NAME}.lock").read_bytes()[8:] == f"{os.getpid()}\n".encode()
    finally:
        os.close(r.name_lock)


# ---- VS Code ------------------------------------------------------------------------------------------------------
def test_vscode_on_an_old_token_is_told_to_reload():
    # 0.51.0 (owner's test): closing and opening the Agents window reconnects it; a window reload doesn't
    assert ("To reconnect VS Code's Agents window, close it and open it again (Chat: Open Agents Window); if the "
            "session shows \"Cannot reach a4sx cells\" with a Connect button, clicking Connect also works. If you didn't"
            in amdx.AGENT_HOST_TEXT_REFUSED_TOKEN_VSCODE)
    assert "Developer: Reload Window doesn't reach the Agents window" in amdx.AGENT_HOST_TEXT_REFUSED_TOKEN_VSCODE


# ---- the first start through the agent host (Windows, 2026-11-20) ---------------------------------------
def test_a_cell_without_a_stored_yes_says_so_in_the_cell_list(monkeypatch):
    cells = [{"name": "testresearch", "instance_id": "ins_a", "mesh_name": "m", "consent_needed": True},
             {"name": "ok", "instance_id": "ins_b", "mesh_name": "m", "consent_needed": False}]
    p = amdx._AhpHost._cell_prop(cells, [])
    assert p["enumLabels"][:2] == ["testresearch (m) — needs one start in a terminal first", "ok (m)"]
    assert p["enumDescriptions"][0] == (
        "Nobody has accepted reduced isolation for this cell on this computer yet. Run `a4sx launch --cell "
        "testresearch` once in a terminal and answer the question there; then it starts here too.")
    assert p["enumDescriptions"][1] == "A cell stored on this host (`a4sx mesh cells`)"
    typed = amdx._AhpHost._cell_prop(cells, ["--mesh-reduced-isolation"])   # the host accepted it for its starts
    assert typed["enumLabels"][0] == "testresearch (m)"


def test_whether_a_cell_needs_its_first_start_in_a_terminal(monkeypatch, tmp_path):
    assert amdx._ahp_cell_consent_needed(None) is False
    ctx = {"reduced": True, "cfg": None}
    monkeypatch.setattr(amdx, "_mesh_stored_credentials", lambda cfg, allow_key=None: [])
    monkeypatch.setattr(amdx, "_cell_consent_ref", lambda key, row=None: {"name": "c", "instance_id": "ins_a"})
    covered = []
    monkeypatch.setattr(amdx, "_cell_consent_covers", lambda ref, creds, router=None: bool(covered))
    assert amdx._ahp_cell_consent_needed(str(tmp_path / "k.key"), None, ctx) is True
    covered.append(1)
    assert amdx._ahp_cell_consent_needed(str(tmp_path / "k.key"), None, ctx) is False
    assert amdx._ahp_cell_consent_needed(str(tmp_path / "k.key"), None, {"reduced": False}) is False   # sandbox
    monkeypatch.setattr(amdx, "_cell_consent_covers", lambda *a, **k: (_ for _ in ()).throw(RecursionError()))
    assert amdx._ahp_cell_consent_needed(str(tmp_path / "k.key"), None, ctx) is False   # can't tell: no mark


def test_consent_items_are_what_is_saved_and_where_never_the_shown_text():
    a = amdx._Cred("your a4sx account session (~\\.config\\a4sx\\session) — fix: `a4sx logout`", "session c:\\x")
    b = amdx._Cred("your a4sx account session (C:\\Users\\Jane\\.config\\a4sx\\session) — fix: `a4sx logout`",
                   "session c:\\x")
    assert amdx._cell_consent_items([a]) == amdx._cell_consent_items([b])
    assert amdx._cell_consent_items_legacy([a]) != amdx._cell_consent_items_legacy([b])
    assert amdx._cell_consent_items_match([b], amdx._cell_consent_items_legacy([b]))   # a yes from before 0.45.1


def test_the_cells_own_key_is_left_out_however_windows_spells_its_path(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx.os.path, "normcase", lambda p: p.replace("/", "\\").lower())   # Windows' rule
    monkeypatch.setattr(amdx, "_mesh_key_root", lambda: str(tmp_path / "none"))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(tmp_path / "none" / "s"))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(tmp_path / "none" / "a"))
    on_disk = str(tmp_path / "Keys" / "cells" / "msh_a" / "c.key")
    monkeypatch.setattr(amdx, "_mesh_cell_keys_on_disk", lambda: [("msh_a", "c", on_disk)])
    assert amdx._mesh_stored_credentials(None, allow_key=on_disk.replace("Keys", "keys")) == []
    assert len(amdx._mesh_stored_credentials(None, allow_key=str(tmp_path / "other.key"))) == 1


# ---- the refusal reaches VS Code whole, and in UTF-8 ----------------------------------------------------------------
def test_the_whole_refusal_reaches_vscode():
    long_cmd = "Rename-Item -LiteralPath 'C:\\Users\\jane\\AppData\\Local\\a4sx\\harness\\c\\claude\\settings.json'"
    lines = ["a4sx: launching claude-code (new blank session) …", "some Claude Code noise",
             "a4sx: refusing the overlay: " + "x" * 1400 + " Move it aside in PowerShell: " + long_cmd,
             "  icacls fix line"]
    why = amdx._ahp_stderr_why(lines)
    assert why.startswith("refusing the overlay: ") and long_cmd in why and why.endswith("  icacls fix line")
    assert "launching" not in why
    assert amdx._ahp_stderr_why(["a4sx: one", "a4sx: two", "x"]) == "one\ntwo"   # review: never another's line
    assert amdx._ahp_stderr_why(["a4sx: one", "  fix it", "x"]) == "one\n  fix it"
    assert amdx._ahp_stderr_why(["only noise"]) == "only noise"


def test_a_launch_under_the_host_writes_utf8_on_windows(monkeypatch):
    import io
    buf = io.BytesIO()
    err = io.TextIOWrapper(buf, encoding="cp1252")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)   # (this module's autouse fixture says POSIX otherwise)
    monkeypatch.setattr(sys, "stderr", err)
    amdx.pf_win_utf8_stdio()
    print("a4sx: «devlaptop-testresearch» didn't start — …", file=sys.stderr)
    sys.stderr.flush()
    monkeypatch.undo()
    assert buf.getvalue().decode("utf-8") == "a4sx: «devlaptop-testresearch» didn't start — …\n"


def test_utf8_stdio_changes_nothing_on_posix(monkeypatch):
    import io
    err = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stderr", err)
    amdx.pf_win_utf8_stdio()
    assert sys.stderr.encoding == "cp1252"


def test_the_host_asks_its_launches_for_utf8_and_the_launch_keeps_it_from_claude(monkeypatch):
    assert amdx._ahp_child_env()[amdx.AHP_UTF8_ENV] == "1"
    called = []
    monkeypatch.setattr(amdx, "pf_win_utf8_stdio", lambda: called.append(1))
    monkeypatch.setenv(amdx.AHP_UTF8_ENV, "1")
    monkeypatch.setattr(sys, "argv", ["a4sx"])
    for fn in ("_set_cfg_dir", "_rewrite_legacy_base", "_rename_notice"):
        monkeypatch.setattr(amdx, fn, lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: None)
    assert amdx.main() == 2   # no command: the help
    assert called == [1] and amdx.AHP_UTF8_ENV not in os.environ   # never inherited by Claude Code or its tools


def _ext(root, name, exe=True):
    p = root / name / "resources" / "native-binary" / "claude"
    p.parent.mkdir(parents=True)
    p.write_text("#!/bin/sh\n")
    p.chmod(0o700 if exe else 0o600)
    return p


def test_a4sx_claude_in_a_removed_extension_version_uses_the_newest_installed(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(amdx, "_CLAUDE_SUCCESSOR_SAID", [])
    ext = tmp_path / ".vscode" / "extensions"
    new = _ext(ext, "anthropic.claude-code-2.1.330-linux-x64")
    _ext(ext, "anthropic.claude-code-2.1.310-linux-x64")
    _ext(ext, "anthropic.claude-code-2.9.0-linux-arm64")          # another platform: never
    gone = ext / "anthropic.claude-code-2.1.300-linux-x64" / "resources" / "native-binary" / "claude"
    monkeypatch.setenv(amdx.CLAUDE_ENV, str(gone))
    assert amdx._claude_resolve(None) == (str(new), None)
    assert amdx._claude_resolve(None) == (str(new), None)
    assert capsys.readouterr().err == (
        f"a4sx: A4SX_CLAUDE names {gone}, which an update of Claude Code's VS Code extension removed; using {new}, "
        "the newest version of it installed. A new terminal gets the new path.\n")   # once


def test_a4sx_claude_elsewhere_or_in_a_present_version_still_refuses(monkeypatch, tmp_path):
    ext = tmp_path / ".vscode" / "extensions"
    _ext(ext, "anthropic.claude-code-2.1.330-linux-x64")
    there = ext / "anthropic.claude-code-2.1.300-linux-x64"
    there.mkdir()                                                    # the folder is there, the program isn't
    for p in (there / "resources" / "native-binary" / "claude", tmp_path / "elsewhere" / "claude",
              tmp_path / "anthropic.claude-code-2.1.1" / "claude"):  # not inside an extensions folder
        monkeypatch.setenv(amdx.CLAUDE_ENV, str(p))
        assert amdx._claude_resolve(None)[0] is None


def test_the_cd_command_is_exact_or_not_given(monkeypatch):
    assert amdx._cell_cd_launch_cmd("/w/my project", "c") == "cd '/w/my project'; a4sx launch --cell c"
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._cell_cd_launch_cmd("C:\\w\\Project [old]\\it's", "c") == (
        "Set-Location -LiteralPath 'C:\\w\\Project [old]\\it''s'; a4sx launch --cell c")   # [ ] no wildcards
    assert amdx._cell_cd_launch_cmd("C:\\w\\x\x1b[2Jy", "c") == (
        "a4sx launch --cell c (in that folder; its name can't be shown as a command)")


# ---- which claude a cell start uses (a user's PC: VS Code's terminal put the extension's copy on PATH) ------------
def test_a_claude_outside_the_extension_folders_wins_on_path(monkeypatch, tmp_path):
    ext = _ext(tmp_path / ".vscode" / "extensions", "anthropic.claude-code-2.1.328-linux-x64")
    stable = tmp_path / "bin" / "claude"
    stable.parent.mkdir()
    stable.write_text("#!/bin/sh\n")
    stable.chmod(0o700)
    monkeypatch.delenv(amdx.CLAUDE_ENV, raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join([str(ext.parent), str(stable.parent)]))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert amdx._claude_on_path() == str(stable)
    monkeypatch.setenv("PATH", str(ext.parent))                     # only the extension's copy: that one
    assert amdx._claude_on_path() == str(ext)
    assert amdx._claude_in_vscode_ext(str(ext)) and not amdx._claude_in_vscode_ext(str(stable))


def test_agent_host_status_names_the_claude_of_the_last_start(monkeypatch):
    saved = {}
    h = object.__new__(amdx._AhpHost)
    h.status = types.SimpleNamespace(save=lambda **kw: saved.update(kw))
    monkeypatch.setattr(amdx, "_claude_host_version", lambda p: None)
    monkeypatch.setattr(amdx, "_load_config", lambda a=None: None)
    monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg: ("/x/claude", None))
    amdx._AhpHost.claude_seen(h)
    assert saved["claude"]["path"] == "/x/claude" and saved["claude"]["why"] is None
    monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg: (None, "A4SX_CLAUDE names /gone"))
    amdx._AhpHost.claude_seen(h)
    assert saved["claude"] == {"path": None, "why": "A4SX_CLAUDE names /gone", "at": saved["claude"]["at"],
                               "version": None}


def test_an_own_resume_trusts_the_cells_record_over_the_transcript(here, tmp_path):
    other, planted = str(tmp_path / "elsewhere"), str(tmp_path / "planted")
    _transcript(other, FORK, {"type": "user", "cwd": planted})          # a cell rewrote the transcript's cwd
    amdx._cell_last_put(NAME, IID, FORK, other)
    os.makedirs(planted)
    a = _a(passthrough=["--resume", FORK])                                # #2289: the record's folder, not the planted
    assert _pick(a, [], False) is None and os.getcwd() == other
    os.chdir(here)
    amdx._cell_last_put(NAME, IID, FORK, here)                            # the record says: here
    a = _a(passthrough=["--resume", FORK])
    assert _pick(a, [], False) is None and a.passthrough == ["--resume", FORK]   # no loop of "cd here"


def test_the_consent_store_fix_fits_the_problem(tmp_path):
    p = tmp_path / "consent.json"
    p.write_text("{}")
    for mode in (0o000, 0o666):                       # yours, wrong mode: chmod keeps every stored yes
        p.chmod(mode)
        assert amdx._cell_consent_store_fix(str(p)) == f"chmod 600 -- {p}"
    os.link(p, tmp_path / "second-name.json")         # two names: the permissions walk skips it, so remove it
    assert amdx._cell_consent_store_fix(str(p)).startswith(f"rm -- {p} ")
    (tmp_path / "second-name.json").unlink()
    assert amdx._cell_consent_store_fix(str(p), invalid=True).startswith(f"rm -- {p} ")
    p.chmod(0o600)
    q = tmp_path / "fifo.json"
    os.mkfifo(q)                                      # not a regular file: only removing it helps
    assert amdx._cell_consent_store_fix(str(q)) == f"rm -- {q} (that drops the yes stored for every cell here)"


def test_an_own_resume_whose_recorded_folder_is_gone_names_no_cd(here, tmp_path):
    gone = tmp_path / "gone"
    _transcript(str(gone), FORK, {"type": "user", "cwd": str(gone)})
    amdx._cell_last_put(NAME, IID, FORK, str(gone))
    gone.rmdir()
    with pytest.raises(SystemExit) as e:
        _pick(_a(passthrough=["--resume", FORK]), [], False)
    assert str(e.value) == (
        f"a4sx: session {FORK[:8]}, which you passed with --resume, ran in {gone}, which no longer exists, and Claude "
        "Code resumes a session only in the folder it ran in, so nothing was started. Restore that folder and start it "
        f"there, or start the cell without it: a4sx launch --cell {NAME}")


def test_0472_no_store_written_names_chmod_700_for_a_folder_of_yours(tmp_path):
    d = tmp_path / "a4sx"
    d.mkdir()
    d.chmod(0o555)
    try:
        assert amdx._cell_consent_dir_fix(str(d)) == f"chmod 700 -- {d}"
    finally:
        d.chmod(0o700)
    assert amdx._cell_consent_dir_fix(str(tmp_path / "missing")) == f'a4sx doctor --fix-permissions "{tmp_path / "missing"}"'


def test_0472_a_folder_you_can_write_gets_the_permissions_fix_not_chmod(tmp_path):
    d = tmp_path / "a4sx"
    d.mkdir(mode=0o700)
    assert amdx._cell_consent_dir_fix(str(d)) == f'a4sx doctor --fix-permissions "{d}"'   # chmod wouldn't help


def test_0472_the_host_never_asks_a_claude_not_installed_yet(monkeypatch, tmp_path):
    exe = tmp_path / "claude"
    exe.write_text("#!/bin/sh\n")
    monkeypatch.setattr(amdx, "_claude_not_installed_yet", lambda p: True)   # its first run would download it
    monkeypatch.setattr(amdx, "_claude_version", lambda *a, **k: pytest.fail("asked"))
    assert amdx._claude_host_version(str(exe)) is None


def test_0472_a_newer_start_is_never_overwritten_by_an_older_starts_version(monkeypatch):
    saved = {}
    st = types.SimpleNamespace(d=saved, save=lambda **kw: saved.update(kw))
    h = object.__new__(amdx._AhpHost)
    h.status = st
    old = {"path": "/a/claude", "why": None, "at": "t1", "version": None}
    new = {"path": "/b/claude", "why": None, "at": "t1", "version": None}   # same millisecond
    h._claude_put("alpha", old)
    h._claude_put("alpha", new)                        # the cell started again meanwhile
    h._claude_version_of("alpha", old, lambda p: "2.1.300")   # the old start's version arrives late
    assert saved["claude"] is new and saved["claude_cells"]["alpha"] is new
    h._claude_version_of("alpha", new, lambda p: "2.1.329")
    assert saved["claude"]["version"] == saved["claude_cells"]["alpha"]["version"] == "2.1.329"


def test_0473_a_mise_command_wrapper_is_never_cached_and_a_failed_check_is_asked_again(monkeypatch, tmp_path):
    calls, answer = [], [None]
    monkeypatch.setattr(amdx, "_claude_version", lambda p, quiet=False: calls.append(p) or answer[0])
    monkeypatch.setattr(amdx, "_CLAUDE_HOST_VERSIONS", {})
    monkeypatch.setattr(amdx, "_claude_not_installed_yet", lambda p: False)
    exe = tmp_path / "claude"
    exe.write_text("#!/bin/sh\n")
    assert amdx._claude_host_version(str(exe)) is None and amdx._claude_host_version(str(exe)) is None
    assert len(calls) == 2                                   # a failed check: asked again
    answer[0] = (2, 1, 330)
    assert amdx._claude_host_version(str(exe)) == "2.1.330" == amdx._claude_host_version(str(exe))
    assert len(calls) == 3                                   # a success: cached
    wrap = tmp_path / "mise" / "command-wrappers" / "bin" / "claude"
    wrap.parent.mkdir(parents=True)
    wrap.write_text("#!/bin/sh\n")
    amdx._claude_host_version(str(wrap))
    amdx._claude_host_version(str(wrap))
    assert len(calls) == 5 and amdx._claude_is_mise_shim(str(wrap))   # a command wrapper: every start


def test_0473_a_mise_shim_is_seen_whatever_the_case_on_windows(monkeypatch, tmp_path):
    p = tmp_path / "Mise" / "Shims" / "claude.CMD"
    p.parent.mkdir(parents=True)
    p.write_text("")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._claude_is_mise_shim(str(p))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    assert not amdx._claude_is_mise_shim(str(p))   # POSIX paths keep their case


def test_2226_the_cli_writes_utf8_when_piped_whatever_it_runs(monkeypatch):
    called = []
    monkeypatch.setattr(amdx, "pf_win_utf8_stdio", lambda: called.append(1))
    monkeypatch.setattr(sys, "argv", ["a4sx"])
    for fn in ("_set_cfg_dir", "_rewrite_legacy_base", "_rename_notice"):
        monkeypatch.setattr(amdx, fn, lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: None)
    assert amdx.main() == 2 and called == [1]   # no agent-host flag or env needed any more
