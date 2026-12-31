"""Wave 22: Windows path-casing bug fixes in cli/amdx.py.

Covers:
1. `_tilde`: shortens home prefix even when drive/directory casing differs.
2. `_later_place`: compares drive letters with `os.path.normcase` so `c:` matches `C:`.
3. `_cft_unpack`: validates archive member and symlink containment case-insensitively on Windows.
4. `_agy_own_inside`: compares paths with `os.path.normcase`.
5. `_ipc_protected_paths`: detects overlay/cwd inside `_su_root()` case-insensitively so it does not
   deny the entire state root when casing differs.
"""
from __future__ import annotations

import importlib.util
import ntpath
import os
import pathlib
import re
import stat
import sys
import zipfile

import pytest

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_AMDX_PATH = _ROOT / "cli" / "amdx.py"


def _load_amdx():
    spec = importlib.util.spec_from_file_location("amdx_wave22", _AMDX_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


amdx = _load_amdx()


def test_tilde_case_insensitive_windows_path(monkeypatch):
    monkeypatch.setattr(amdx.os, "path", ntpath)
    monkeypatch.setattr(amdx.os, "sep", "\\")
    monkeypatch.setattr(ntpath, "expanduser", lambda p: r"C:\Users\Alice" if p == "~" else p)

    assert amdx._tilde(r"c:\users\alice\.config\a4sx") == r"~\.config\a4sx"
    assert amdx._tilde(r"C:\Users\Alice\.config\a4sx") == r"~\.config\a4sx"
    assert amdx._tilde(r"D:\Other\Alice\.config\a4sx") == r"D:\Other\Alice\.config\a4sx"


def test_later_place_drive_letter_case_insensitive(monkeypatch):
    monkeypatch.setattr(amdx.os, "path", ntpath)
    monkeypatch.setattr(amdx.os, "sep", "\\")
    root = r"C:\Users\Alice\.claude\projects"
    monkeypatch.setattr(
        amdx,
        "_later_roots",
        lambda: [("claude", root, 1, re.compile(r"[^/\\]+\.jsonl"))],
    )

    path_lower_drive = r"c:\Users\Alice\.claude\projects\proj1\session.jsonl"
    got = amdx._later_place(path_lower_drive)
    assert got == ("claude", root, ["proj1", "session.jsonl"])

    path_other_drive = r"d:\Users\Alice\.claude\projects\proj1\session.jsonl"
    assert amdx._later_place(path_other_drive) is None


def test_cft_unpack_allows_case_mismatched_realpath_and_rejects_escape(tmp_path, monkeypatch):
    zpath = tmp_path / "archive.zip"
    dest = tmp_path / "dest"
    dest.mkdir()
    with zipfile.ZipFile(zpath, "w") as z:
        z.writestr("sub/file.txt", b"hello")
        info = zipfile.ZipInfo("sub/link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, b"../sub/file.txt")

    made_dirs: list[str] = []
    made_links: list[tuple[str, str]] = []
    monkeypatch.setattr(amdx, "pf_makedirs_private", lambda d: (made_dirs.append(d), os.makedirs(d, exist_ok=True)))
    monkeypatch.setattr(amdx.os, "symlink", lambda link, target: made_links.append((link, target)))

    real_realpath = os.path.realpath

    def flipped_realpath(p: str) -> str:
        res = real_realpath(p)
        if os.name == "nt" and len(res) >= 2 and res[1] == ":":
            # Flip drive letter casing for member targets while keeping root as-is
            if res.lower() != real_realpath(str(dest)).lower():
                return res[0].swapcase() + res[1:]
        return res

    monkeypatch.setattr(amdx.os.path, "realpath", flipped_realpath)
    amdx._cft_unpack(str(zpath), str(dest))
    assert (dest / "sub" / "file.txt").read_bytes() == b"hello"
    assert made_links and made_links[0][0] == "../sub/file.txt"

    # Symlink escaping root must still be rejected.
    escape_zip = tmp_path / "escape.zip"
    escape_dest = tmp_path / "escape_dest"
    escape_dest.mkdir()
    with zipfile.ZipFile(escape_zip, "w") as z:
        info = zipfile.ZipInfo("bad_link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, b"../outside")
    with pytest.raises(ValueError, match="link out of the folder"):
        amdx._cft_unpack(str(escape_zip), str(escape_dest))


def test_agy_own_inside_case_insensitive_windows_path(monkeypatch):
    monkeypatch.setattr(amdx.os, "path", ntpath)
    monkeypatch.setattr(amdx.os, "sep", "\\")

    assert amdx._agy_own_inside(r"c:\users\alice\work\proj", r"C:\Users\Alice\Work")
    assert amdx._agy_own_inside(r"c:\users\alice\work", r"C:\Users\Alice\Work")
    assert not amdx._agy_own_inside(r"c:\users\alice\work2", r"C:\Users\Alice\Work")
    assert not amdx._agy_own_inside(r"d:\users\alice\work\proj", r"C:\Users\Alice\Work")


def test_ipc_protected_paths_detects_overlay_inside_su_root_case_insensitively(monkeypatch):
    state_root = r"C:\Users\Alice\AppData\Local\a4sx"
    overlay_lower = r"c:\users\alice\appdata\local\a4sx\agents\bot\overlay"

    monkeypatch.setattr(amdx.os, "path", ntpath)
    monkeypatch.setattr(amdx.os, "sep", "\\")
    monkeypatch.setattr(amdx, "_state_home", lambda: r"C:\Users\Alice\AppData\Local")
    monkeypatch.setattr(amdx, "_su_root", lambda: state_root)
    monkeypatch.setattr(amdx, "_vscode_ext_storage_dirs", lambda: [])
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: r"C:\Users\Alice\.claude")
    monkeypatch.setattr(amdx, "_cell_projects_root", lambda: r"C:\Users\Alice\.claude\projects")
    monkeypatch.setattr(amdx.os, "listdir", lambda _d: [])
    monkeypatch.setattr(amdx.os.path, "isdir", lambda _d: False)
    monkeypatch.setattr(amdx.os.path, "realpath", lambda p: p)

    dirs, files = amdx._ipc_protected_paths(
        overlay_lower, "bot", "isl-1", None, cwd=None
    )

    assert state_root not in dirs
    assert ntpath.join(state_root, amdx.SU_COPIES_DIR) in dirs
    assert ntpath.join(state_root, amdx.SU_LOCK_FILE) in files
    assert ntpath.join(state_root, amdx.SU_START_ENTRY_FILE) in files
