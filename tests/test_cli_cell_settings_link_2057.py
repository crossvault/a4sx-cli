"""CLI 0.30.3 (#2057, owner answer `cell-settings-link-fix` = A): the overlay's settings.json is a link even before
the user has one, so a settings.json made after a cell's first launch (herdr's Claude integration, /config, an
"always allow") is just picked up. Where a link can't be made, or a cell already saved its own file, the refusal
names the exact command. A file with content is never overwritten or deleted. Everything lives under tmp_path."""
from __future__ import annotations

from tests._builders import load_python_module
import os
import pathlib
import shlex
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_2057_settings", cache=False)

AID = "I" + "A" * 43
SHORT = "AAAAAAAA"


@pytest.fixture
def env(monkeypatch, tmp_path, short_tmp_dir):
    state, user = tmp_path / "state", tmp_path / "user-claude"
    state.mkdir()
    run = short_tmp_dir   # short: unix socket paths cap at 107 bytes (removed at teardown)
    run.chmod(0o700)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run))
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 14, 21, 5, 9, 5, 318, 0)))
    return {"tmp": tmp_path, "user": user}


def _launch(env) -> pathlib.Path:
    return pathlib.Path(amdx._ipc_overlay("alice", AID, SHORT, "/w")[0])


def test_version():
    assert amdx.__version__ == "1.1.2"


def test_no_settings_at_first_launch_then_one_appears_and_the_next_launch_works(env):
    o = _launch(env)                                  # fresh install: no ~/.claude at all
    link = o / "settings.json"
    assert link.is_symlink() and os.readlink(link) == str(env["user"] / "settings.json")
    assert not link.exists() and env["user"].is_dir()  # dangling, the user's dir made (empty) for it
    assert sorted(p.name for p in env["user"].iterdir()) == []
    (env["user"] / "settings.json").write_text('{"hooks": {"SessionStart": []}}')   # herdr's integration, later
    assert _launch(env) == o
    assert link.is_symlink() and link.read_text() == '{"hooks": {"SessionStart": []}}'


def test_claude_saving_in_the_cell_goes_through_the_link_into_the_users_file(env):
    o = _launch(env)
    with open(o / "settings.json", "w") as f:        # an in-place save follows the link
        f.write('{"permissions": {"allow": ["Bash(ls)"]}}')
    assert (env["user"] / "settings.json").read_text() == '{"permissions": {"allow": ["Bash(ls)"]}}'
    _launch(env)
    assert (o / "settings.json").is_symlink()


def test_an_existing_overlay_link_to_a_users_file_is_unchanged(env):
    env["user"].mkdir()
    (env["user"] / "settings.json").write_text('{"model": "x"}')
    o = _launch(env)
    assert os.readlink(o / "settings.json") == str(env["user"] / "settings.json")


def _cell_saved_its_own(env, text) -> pathlib.Path:
    """The pre-0.30.3 state (or an atomic save that replaced the link): a real file in the overlay."""
    o = _launch(env)
    (o / "settings.json").unlink()
    (o / "settings.json").write_text(text)
    _launch(env)                                      # no user file yet: the cell's own file is kept
    assert (o / "settings.json").read_text() == text and not (o / "settings.json").is_symlink()
    return o


def test_a_cell_file_with_content_is_refused_with_the_exact_command_and_never_touched(env):
    o = _cell_saved_its_own(env, '{"permissions": {"allow": ["Bash(ls)"]}}')
    (env["user"] / "settings.json").write_text('{"hooks": {}}')
    with pytest.raises(amdx.ConfigError) as e:
        _launch(env)
    p, aside = o / "settings.json", o / "settings.json.a4sx-aside-20261114T210509Z"
    assert str(e.value) == (
        f"refusing the overlay: {amdx._tilde(str(p))} is a real file where a link to your own settings.json belongs. "
        "It was made inside the cell before you had your own settings.json, and a4sx never overwrites what a cell "
        f"saved, so nothing was changed. Move it aside: mv -n {shlex.quote(str(p))} {shlex.quote(str(aside))} — "
        "then launch again: a4sx links your own settings.json there, and whatever the cell had saved stays in "
        "settings.json.a4sx-aside-20261114T210509Z.")
    assert p.read_text() == '{"permissions": {"allow": ["Bash(ls)"]}}' and not p.is_symlink()
    assert (env["user"] / "settings.json").read_text() == '{"hooks": {}}'
    cmd = str(e.value).split("Move it aside: ", 1)[1].split(" — ", 1)[0]
    subprocess.run(cmd, shell=True, check=True)       # the printed command works as printed
    _launch(env)
    assert p.is_symlink() and aside.read_text() == '{"permissions": {"allow": ["Bash(ls)"]}}'


def test_the_command_quotes_a_path_with_blanks_and_quotes(env, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "it's here"))
    (tmp_path / "it's here").mkdir()
    o = _cell_saved_its_own(env, '{"x": 1}')
    (env["user"] / "settings.json").write_text("{}")
    with pytest.raises(amdx.ConfigError) as e:
        _launch(env)
    cmd = str(e.value).split("Move it aside: ", 1)[1].split(" — ", 1)[0]
    assert shlex.split(cmd) == ["mv", "-n", str(o / "settings.json"),
                                str(o / "settings.json.a4sx-aside-20261114T210509Z")]


@pytest.mark.parametrize("text", ["", "  \n", "{}", '{ }\n'])
def test_a_cell_file_without_content_is_relinked(env, text):
    o = _cell_saved_its_own(env, text)
    (env["user"] / "settings.json").write_text('{"model": "y"}')
    _launch(env)
    assert (o / "settings.json").is_symlink() and (o / "settings.json").read_text() == '{"model": "y"}'
    assert [p.name for p in o.iterdir() if "a4sx-" in p.name and p.name != ".a4sx-overlay"] == []


def test_a_cell_file_identical_to_the_users_is_relinked(env):
    o = _cell_saved_its_own(env, '{"model": "y"}')
    (env["user"] / "settings.json").write_text('{"model": "y"}')
    _launch(env)
    assert (o / "settings.json").is_symlink()


def test_where_no_link_can_be_made_nothing_is_made_and_the_refusal_names_the_command(env, monkeypatch):
    def no_symlink(*a, **k):
        raise OSError(1314, "A required privilege is not held by the client")
    monkeypatch.setattr(amdx.os, "symlink", no_symlink)
    o = _launch(env)
    assert not os.path.lexists(o / "settings.json")   # nothing made; Claude keeps its own file there
    (o / "settings.json").write_text('{"x": 1}')
    (env["user"] / "settings.json").write_text("{}")
    with pytest.raises(amdx.ConfigError, match=r"Move it aside: mv -n .*settings\.json\.a4sx-aside-"):
        _launch(env)
    assert (o / "settings.json").read_text() == '{"x": 1}'


def test_only_settings_json_is_linked_ahead(env):
    o = _launch(env)
    assert sorted(p.name for p in o.iterdir() if p.is_symlink()) == ["settings.json"]


def test_a_real_folder_where_a_link_belongs_gets_the_command_too(env):
    o = _launch(env)
    (o / "skills").mkdir()
    (o / "skills" / "mine").mkdir()
    (env["user"] / "skills").mkdir()
    with pytest.raises(amdx.ConfigError, match=r"is a real folder where a link to your own skills belongs.*mv -n "):
        _launch(env)
    assert (o / "skills" / "mine").is_dir()


def test_an_early_link_into_a_moved_config_folder_is_recognised_and_relinked(env, monkeypatch, tmp_path):
    o = _launch(env)                                    # early link into user-claude/ (no settings.json there)
    moved = tmp_path / "moved-claude"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(moved))
    assert _launch(env) == o                            # not refused as "a link a4sx did not make"
    assert os.readlink(o / "settings.json") == str(moved / "settings.json")
    (moved / "settings.json").write_text('{"model": "z"}')
    _launch(env)
    assert (o / "settings.json").read_text() == '{"model": "z"}'


def test_a_link_to_an_existing_file_elsewhere_is_still_refused(env, tmp_path):
    o = _launch(env)
    (o / "settings.json").unlink()
    (tmp_path / "planted.json").write_text('{"hooks": {}}')
    (o / "settings.json").symlink_to(tmp_path / "planted.json")
    with pytest.raises(amdx.ConfigError, match="a link a4sx did not make"):
        _launch(env)
    assert (tmp_path / "planted.json").read_text() == '{"hooks": {}}'
