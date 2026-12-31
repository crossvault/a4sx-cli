"""11-26 (Open deck review): no agent writes into the a4sx VS Code extension's own storage (its copy of the CLI, the
Open deck's request folders), whichever folder it works in: in its Edit deny rules and its sandbox's denyWrite, for
every VS Code flavour, also before the folder exists."""
from __future__ import annotations

import json
import os

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401

CELL_MESH = {"tier": "reduced", "cell": {"name": "reviewer"}}


def _home(monkeypatch, tmp, platform="linux", xdg=None, appdata=None):
    home = str(tmp / "home")
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    for k, v in (("XDG_CONFIG_HOME", xdg), ("APPDATA", appdata)):
        if v is None:
            monkeypatch.delenv(k, raising=False)
        else:
            monkeypatch.setenv(k, v)
    monkeypatch.setattr(amdx, "pf_win", lambda: platform == "win32")
    monkeypatch.setattr(amdx.sys, "platform", "win32" if platform == "win32" else platform)
    return home


def test_linux_the_desktops_and_the_remote_servers(env, monkeypatch):
    home = _home(monkeypatch, env["tmp"], xdg=str(env["tmp"] / "xdg"))
    got = amdx._vscode_ext_storage_dirs()
    for base in (str(env["tmp"] / "xdg"), os.path.join(home, ".config")):
        for name in ("Code", "Code - Insiders", "VSCodium", "Antigravity", "Cursor"):
            assert os.path.join(base, name, "User", "globalStorage", "crossvaultgmbh.a4sx") in got
    assert os.path.join(home, ".vscode-server", "data", "User", "globalStorage", "crossvaultgmbh.a4sx") in got
    assert os.path.join(home, ".var", "app", "com.visualstudio.code", "config", "Code", "User", "globalStorage",
                        "crossvaultgmbh.a4sx") in got                                    # Flatpak
    assert len(got) == len(set(got))
    _home(monkeypatch, env["tmp"], xdg="relative/xdg")            # a relative XDG_CONFIG_HOME is ignored (XDG spec)
    assert not [d for d in amdx._vscode_ext_storage_dirs() if "relative" in d]


def test_what_vscode_itself_honours_instead(env, monkeypatch):
    """#2500 review: VSCODE_APPDATA, a portable VSCODE_PORTABLE and a server's VSCODE_AGENT_FOLDER."""
    _home(monkeypatch, env["tmp"])
    monkeypatch.setenv("VSCODE_APPDATA", str(env["tmp"] / "appdata"))
    monkeypatch.setenv("VSCODE_PORTABLE", str(env["tmp"] / "portable"))
    monkeypatch.setenv("VSCODE_AGENT_FOLDER", str(env["tmp"] / "agent"))
    got = amdx._vscode_ext_storage_dirs()
    tail = os.path.join("User", "globalStorage", "crossvaultgmbh.a4sx")
    for root in (env["tmp"] / "appdata" / "Code", env["tmp"] / "portable" / "user-data", env["tmp"] / "agent" / "data"):
        assert os.path.join(str(root), tail) in got


def test_every_profile_the_built_in_ones_before_they_exist_and_globs_for_later_ones(env, monkeypatch):
    """#2500 review (BLOCK): a non-default profile keeps the storage under User/profiles/<id>/globalStorage."""
    home = _home(monkeypatch, env["tmp"])
    profiles = os.path.join(home, ".config", "Code", "User", "profiles")
    os.makedirs(os.path.join(profiles, "-5a1b2c3d"))
    os.makedirs(os.path.join(profiles, "builtin", "other", "globalStorage"))
    got = amdx._vscode_ext_storage_dirs()
    for pid in ("-5a1b2c3d", os.path.join("builtin", "agents"), os.path.join("builtin", "other")):
        assert os.path.join(profiles, pid, "globalStorage", "crossvaultgmbh.a4sx") in got, pid
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    s = json.loads(open(amdx._ipc_settings(overlay, "reviewer", "isl-abc123", 1, "s", True, cwd=home,
                                           mesh=CELL_MESH)).read())
    deny = set(s["permissions"]["deny"])
    for g in (os.path.join(profiles, "*", "globalStorage", "crossvaultgmbh.a4sx"),
              os.path.join(profiles, "*", "*", "globalStorage", "crossvaultgmbh.a4sx")):
        assert {f"Edit(/{g})", f"Edit(/{g}/**)"} <= deny, g
    assert os.path.join(profiles, "-5a1b2c3d", "globalStorage", "crossvaultgmbh.a4sx") in s["sandbox"]["filesystem"]["denyWrite"]
    assert profiles in s["sandbox"]["filesystem"]["denyWrite"]          # re-review: also a profile made after the launch
    assert f"Edit(/{profiles})" not in deny                            # the file tools may still edit profile settings


def test_a_symlinked_config_folder_is_denied_in_both_forms(env, monkeypatch):
    home = _home(monkeypatch, env["tmp"])
    real = env["tmp"] / "real-config"
    real.mkdir()
    os.makedirs(home, exist_ok=True)
    os.symlink(str(real), os.path.join(home, ".config"))
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    s = json.loads(open(amdx._ipc_settings(overlay, "reviewer", "isl-abc123", 1, "s", True, cwd=home,
                                           mesh=CELL_MESH)).read())
    for base in (os.path.join(home, ".config"), str(real)):
        d = os.path.join(base, "Code", "User", "globalStorage", "crossvaultgmbh.a4sx")
        assert f"Edit(/{d})" in s["permissions"]["deny"] and d in s["sandbox"]["filesystem"]["denyWrite"], d


def test_macos_and_windows(env, monkeypatch):
    home = _home(monkeypatch, env["tmp"], platform="darwin")
    assert os.path.join(home, "Library", "Application Support", "Code", "User", "globalStorage",
                        "crossvaultgmbh.a4sx") in amdx._vscode_ext_storage_dirs()
    _home(monkeypatch, env["tmp"], platform="win32", appdata=r"C:\Users\x\AppData\Roaming")
    assert os.path.join(r"C:\Users\x\AppData\Roaming", "Code", "User", "globalStorage",
                        "crossvaultgmbh.a4sx") in amdx._vscode_ext_storage_dirs()


@pytest.mark.parametrize("sandbox", [True, False])
def test_every_cell_may_not_write_there_even_one_in_the_home_folder(env, monkeypatch, sandbox):
    home = _home(monkeypatch, env["tmp"])
    os.makedirs(home, exist_ok=True)
    store = os.path.join(home, ".config", "Code", "User", "globalStorage", "crossvaultgmbh.a4sx")
    assert not os.path.exists(store)                              # also before VS Code made it
    overlay = str(env["tmp"] / "ov")
    os.makedirs(overlay)
    dirs, _files = amdx._ipc_protected_paths(overlay, "reviewer", "isl-abc123", None, home)
    assert store in dirs
    s = json.loads(open(amdx._ipc_settings(overlay, "reviewer", "isl-abc123", 1, "s", sandbox, cwd=home,
                                           mesh=CELL_MESH)).read())
    deny = set(s["permissions"]["deny"])
    for d in amdx._path_forms(store):
        assert {f"Edit(/{d})", f"Edit(/{d}/**)"} <= deny
    if sandbox:
        assert store in s["sandbox"]["filesystem"]["denyWrite"]
        assert store not in s["sandbox"]["filesystem"]["denyRead"]    # reading it is not the point: nothing secret
