"""`a4sx agent-host` on native Windows (CLI 0.39.0 / 0.40.0): the host's private files, VS Code's settings and the
folder picker on Windows (the process side: test_cli_agent_host_windows_host.py).

These run on Linux with sys.platform switched to "win32" and the Win32 ACL calls
replaced by fakes (the pattern of test_windows_native.py). What they show: every Windows branch goes through the
ACL helpers (folders and files created private, an existing folder or file checked with pf_owned_private), no
POSIX-only call (dir fds, uids, os.kill) is taken there, and the refusals say what to do. What only a real Windows PC
can show (the real DACLs, junctions, VS Code reading the file) has to be tried there.
"""
from __future__ import annotations

from tests._builders import load_python_module
import json
import ntpath
import os
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_windows", cache=False)

ME = "S-1-5-21-1111-2222-3333-1001"
OTHER = "S-1-5-21-1111-2222-3333-1002"
EVERYONE = "S-1-1-0"
FA = 0x1F01FF
TOK = "tok_" + "a" * 40


class FakeAcl:
    """The Win32 ACL calls: every path is private to ME unless set otherwise; creations are recorded."""

    def __init__(self):
        self.acls, self.made = {}, []

    def read(self, path):
        return self.acls.get(os.path.abspath(str(path)), (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")]))

    def create_dir(self, path):          # CreateDirectoryW with the private SD
        os.mkdir(path)
        self.made.append((os.path.abspath(str(path)), True))

    def create_file(self, path):         # CreateFileW(CREATE_NEW) with the private SD
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self.made.append((os.path.abspath(str(path)), False))
        return fd

    def set_dacl(self, path, is_dir):
        pytest.fail(f"tightened after creation: {path}")


@pytest.fixture
def win(monkeypatch, tmp_path):
    acl = FakeAcl()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_win_read_acl", acl.read)
    monkeypatch.setattr(amdx, "_pf_win_create_dir", acl.create_dir)
    monkeypatch.setattr(amdx, "_pf_win_create_file", acl.create_file)
    monkeypatch.setattr(amdx, "_pf_win_set_dacl", acl.set_dacl)
    monkeypatch.setattr(amdx, "_pf_win_account_info", lambda sid: (True, ["S-1-5-32-545"]))
    monkeypatch.setattr(amdx, "_PF_ADMIN_MEMBER", {})
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setitem(sys.modules, "winreg", None)
    for d in ("lad", "roaming", "home"):
        (tmp_path / d).mkdir()
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])
    monkeypatch.setattr(amdx, "_agent_host_port_free", lambda a, p: True)   # this box's ports aren't the point
    acl.kept = []

    def keep_acl(src, dst):   # ReplaceFileW: the bytes of src, the access list of dst (recorded here)
        acl.kept.append(os.path.abspath(str(dst)))
        os.replace(src, dst)
    monkeypatch.setattr(amdx, "_pf_win_replace_keep_acl", keep_acl)
    monkeypatch.setattr(amdx, "_VSCODE_MADE_PRIVATE", [])   # per process in real runs; per test here
    monkeypatch.setattr(amdx, "_VSCODE_KEPT_ACL", [])

    def no_posix(*a, **k):
        pytest.fail("a POSIX-only call on Windows")
    monkeypatch.setattr(amdx.os, "kill", no_posix)   # os.kill(pid, 0) on Windows is TerminateProcess
    return acl


def _hostdir(tmp_path) -> pathlib.Path:
    return tmp_path / "lad" / "a4sx" / "agent-host"


# ---- the host's private folder and files -------------------------------------------------------------------------

def test_the_token_file_is_created_private_in_a_folder_made_private(win, tmp_path):
    tok = amdx._AgentHostTokenFile()
    d = _hostdir(tmp_path)
    assert tok.path == str(d / "connection-token")
    assert (d / "connection-token").read_text() == tok.token() + "\n"
    assert (str(d), True) in win.made                                    # the folder: private from the start
    tmp = [p for p, is_dir in win.made if not is_dir]
    assert len(tmp) == 1 and tmp[0].startswith(str(d / "connection-token") + ".") and not os.path.exists(tmp[0])
    assert sorted(os.listdir(d)) == ["connection-token"]
    assert amdx._agent_host_read_token() == (tok.token(), None)
    tok.remove()
    assert not (d / "connection-token").exists()


def test_a_later_start_keeps_its_file_when_an_earlier_one_stops(win, tmp_path):
    first = amdx._AgentHostTokenFile()
    same = amdx._AgentHostTokenFile()
    assert same.token() == first.token() and same.reused   # #2219: persisted across restarts
    second = amdx._AgentHostTokenFile(rotate=True)
    assert second.token() != first.token()
    first.remove()   # holds the rotated token now: left alone
    assert (_hostdir(tmp_path) / "connection-token").read_text() == second.token() + "\n"
    second.remove()
    assert not (_hostdir(tmp_path) / "connection-token").exists()


def test_a_folder_other_accounts_can_open_is_refused_with_the_fix(win, tmp_path):
    d = _hostdir(tmp_path)
    d.mkdir(parents=True)
    win.acls[str(d)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])
    with pytest.raises(amdx.ConfigError) as e:
        amdx._AgentHostTokenFile()
    text = str(e.value)
    assert text == amdx.AGENT_HOST_TEXT_TOKEN_FILE_WIN.format(
        dir=str(d), why="it isn't a private folder of yours (another account can open it, or it belongs to one)",
        fix=f'{amdx.CLI_NAME} doctor --fix-permissions "{d}"')
    assert "nothing was started" in text and TOK not in text
    assert os.listdir(d) == [] and not any(not is_dir for _p, is_dir in win.made)   # no token byte written
    win.acls[str(d)] = (OTHER, [(0, 0, FA, ME)])                                    # owned by someone else
    with pytest.raises(amdx.ConfigError, match="isn't a private folder of yours"):
        amdx._AgentHostTokenFile()


def test_a_linked_folder_is_refused(win, tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    _hostdir(tmp_path).parent.mkdir(parents=True)
    try:
        _hostdir(tmp_path).symlink_to(real)
    except OSError as e:
        if getattr(e, "winerror", None) == 1314:
            pytest.skip("symlinks require SeCreateSymbolicLinkPrivilege on Windows")
        raise
    with pytest.raises(amdx.ConfigError, match="it isn't a real folder"):
        amdx._AgentHostTokenFile()
    assert os.listdir(real) == []


def test_a_junction_is_refused_like_a_link(win, tmp_path, monkeypatch):
    d = _hostdir(tmp_path)
    d.mkdir(parents=True)
    ino = os.lstat(d).st_ino
    monkeypatch.setattr(amdx, "_pf_reparse", lambda st: st.st_ino == ino)   # FILE_ATTRIBUTE_REPARSE_POINT
    with pytest.raises(amdx.ConfigError, match="it isn't a real folder"):
        amdx._AgentHostTokenFile()


def test_status_and_vscode_files_round_trip_and_refuse_what_isnt_private(win, tmp_path):
    amdx._agent_host_private_write("status.json", {"v": 1, "pid": 7})
    assert amdx._agent_host_private_read("status.json") == {"v": 1, "pid": 7}
    p = _hostdir(tmp_path) / "status.json"
    win.acls[str(p)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])
    assert amdx._agent_host_private_read("status.json") is None          # readable by others: not used
    win.acls.pop(str(p))
    os.link(p, tmp_path / "second-name")
    assert amdx._agent_host_private_read("status.json") is None          # a hard link: not used
    os.unlink(tmp_path / "second-name")
    p.write_text("[1]")
    assert amdx._agent_host_private_read("status.json") is None          # not an object
    win.acls[str(_hostdir(tmp_path))] = (OTHER, [(0, 0, FA, ME)])
    with pytest.raises(ValueError, match="isn't a private folder"):
        amdx._agent_host_private_write("vscode.json", {"x": 1})


def test_the_running_check_never_uses_os_kill(win, monkeypatch):
    seen = []

    def start(pid):
        seen.append(pid)
        if pid == 2:
            raise ProcessLookupError(3, "gone")
        if pid == 3:
            raise PermissionError(5, "denied")
        return "133000000000000000"
    monkeypatch.setattr(amdx, "pf_win_proc_start", start)
    assert amdx._agent_host_pid_alive(1) is True and amdx._agent_host_pid_alive(2) is False
    assert amdx._agent_host_pid_alive(3) is True and amdx._agent_host_pid_alive(0) is False
    assert seen == [1, 2, 3]


# ---- VS Code's settings on Windows --------------------------------------------------------------------------------

def test_vscode_settings_live_in_appdata(win, tmp_path, monkeypatch):
    base = str(tmp_path / "roaming")
    assert amdx._vscode_settings_base() == base
    assert [amdx._vscode_settings_path(k) for k in ("stable", "insiders", "vscodium", "oss")] == [
        os.path.join(base, f, "User", "settings.json") for f in ("Code", "Code - Insiders", "VSCodium", "Code - OSS")]
    monkeypatch.setenv("APPDATA", "relative\\path")
    assert amdx._vscode_settings_base() == os.path.join(str(tmp_path / "home"), "AppData", "Roaming")
    monkeypatch.delenv("APPDATA")
    assert amdx._vscode_settings_base() == os.path.join(str(tmp_path / "home"), "AppData", "Roaming")


def _ns(**kw):
    d = dict(host="127.0.0.1", port=None, local_login=False, mesh_reduced_isolation=False, mesh_isolated=False,
             profile=None, editor=None, no_start=False, off=False, json=False)
    d.update(kw)
    return types.SimpleNamespace(**d)


def _user(tmp_path, folder="Code") -> pathlib.Path:
    d = tmp_path / "roaming" / folder / "User"
    d.mkdir(parents=True, exist_ok=True)
    return d


def test_setup_vscode_no_start_writes_the_entry_created_private(win, tmp_path, capsys):
    u = _user(tmp_path)
    (u / "settings.json").write_text('{\n  // mine\n  "editor.fontSize": 14\n}\n')
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    out = capsys.readouterr().out
    text = (u / "settings.json").read_text()
    assert "// mine" in text and '"address": "ws://127.0.0.1:8765"' in text and "connectionToken" not in text
    assert (u / "settings.json.a4sx-backup").read_text() == '{\n  // mine\n  "editor.fontSize": 14\n}\n'
    made = [p for p, is_dir in win.made if not is_dir]
    assert any(p.startswith(str(u / ".settings.json.a4sx-")) for p in made)               # the new file
    assert any(p.startswith(str(u / ".settings.json.a4sx-backup.a4sx-")) for p in made)   # and the backup
    assert sorted(os.listdir(u)) == ["settings.json", "settings.json.a4sx-backup"]        # no temp file left
    assert "VS Code: added" in out
    saved = json.loads((_hostdir(tmp_path) / "vscode.json").read_text())
    assert saved == {"host": "127.0.0.1", "port": 8765, "editors": ["stable"], "pending": False}
    assert amdx.cmd_agent_host_status(_ns()) == 0
    out = capsys.readouterr().out
    assert amdx.AGENT_HOST_TEXT_STATUS_NEVER in out
    assert "VS Code: set up for ws://127.0.0.1:8765 in VS Code" in out


def test_setup_vscode_starts_the_host_on_windows(win, tmp_path, monkeypatch):
    # CLI 0.40.0: the host runs on Windows, so setup-vscode goes on to start it (as on Linux and macOS)
    _user(tmp_path)
    started = []
    monkeypatch.setattr(amdx, "_agent_host_port_free", lambda a, p: True)   # this machine's 8765 is not the point
    monkeypatch.setattr(amdx, "cmd_agent_host", lambda a: started.append((a.host, a.port, a.vscode_note)) or 0)
    assert amdx.cmd_agent_host_setup_vscode(_ns()) == 0
    assert started == [("127.0.0.1", 8765, True)]
    saved = json.loads((_hostdir(tmp_path) / "vscode.json").read_text())
    assert saved["pending"] is True and saved["editors"] == ["stable"]   # the start writes the entry with its token


def test_a_settings_file_another_account_can_change_is_refused(win, tmp_path, capsys):
    u = _user(tmp_path)
    (u / "settings.json").write_text("{}\n")
    win.acls[str(u / "settings.json")] = (ME, [(0, 0, FA, ME), (0, 0, 0x1301BF, EVERYONE)])   # Everyone: modify
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    err = capsys.readouterr().err
    assert f"(VS Code's settings file) gives Everyone write" in err and (u / "settings.json").read_text() == "{}\n"
    assert "/remove:g '*S-1-1-0'" in err   # the Everyone entry, by its SID
    win.acls.pop(str(u / "settings.json"))
    win.acls[str(u)] = (OTHER, [(0, 0, FA, OTHER)])                                            # the folder
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    assert f"(VS Code's settings folder) belongs to" in capsys.readouterr().err   # with takeown as the fix


def test_a_settings_file_that_is_a_reparse_point_is_refused(win, tmp_path, monkeypatch, capsys):
    u = _user(tmp_path)
    (u / "settings.json").write_text("{}\n")
    ino = os.lstat(u / "settings.json").st_ino
    monkeypatch.setattr(amdx, "_pf_reparse", lambda st: st.st_ino == ino)
    with pytest.raises(SystemExit):
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    assert "a link or a junction" in capsys.readouterr().err and (u / "settings.json").read_text() == "{}\n"


def test_the_windows_write_refuses_a_file_vscode_changed_meanwhile(win, tmp_path):
    u = _user(tmp_path)
    p = u / "settings.json"
    p.write_text("{}\n")
    text, before, dkey = amdx._vscode_read(str(p), "VS Code", "ws://127.0.0.1:8765")
    p.write_text('{"x": 1}\n')   # VS Code saved in between
    with pytest.raises(amdx.ConfigError, match="changed"):
        amdx._vscode_write(str(p), "{}\n", before, None, "fix", "VS Code", "the token", dkey)
    assert p.read_text() == '{"x": 1}\n' and sorted(os.listdir(u)) == ["settings.json"]


# ---- the folder picker on Windows ---------------------------------------------------------------------------------

@pytest.mark.parametrize("uri_path,want", [
    ("/C:/Users/me", "C:\\Users\\me"), ("/c:/Users/me/", "C:\\Users\\me"), ("/c:", "C:\\"), ("/c:/", "C:\\"),
    ("/D:/a/../b", "D:\\b"), ("/c:/Users/me/x y", "C:\\Users\\me\\x y")])
def test_windows_file_uris_become_drive_paths(uri_path, want):
    assert amdx._ahp_res_win_uri_path(uri_path) == want


@pytest.mark.parametrize("uri_path", [
    "/Users/me", "//server/share", "/C:", "/C:\\Users", "/C:/Users/x:stream", "/C://server/x", "/CC:/x",
    "/C:/x\x00y", "C:/x", "/?/C:/x", "/./C:/x", "/C:/Users/me/CON", "/C:/Users/nul.txt", "/C:/x/com1 . ",
    "/C:/LPT9/x"])
def test_windows_file_uris_without_a_plain_drive_path_are_refused(uri_path):
    if uri_path == "/C:":
        assert amdx._ahp_res_win_uri_path(uri_path) == "C:\\"   # the drive itself (outside every root anyway)
        return
    assert amdx._ahp_res_win_uri_path(uri_path) is None


def test_a_windows_uri_with_a_share_is_refused_with_the_windows_text(win):
    with pytest.raises(amdx._AhpError) as e:
        amdx._ahp_res_path("file:///C:/Users/x:secret", ["C:\\Users\\me"])
    assert e.value.code == -32602 and e.value.message == amdx.AGENT_HOST_TEXT_RES_URI_WIN.format(
        uri="file:///C:/Users/x:secret")
    with pytest.raises(amdx._AhpError) as e:
        amdx._ahp_res_path("file://server/share/x", ["C:\\Users\\me"])
    assert e.value.code == -32602


def test_windows_uris_out_have_the_drive_and_forward_slashes(win):
    assert amdx._ahp_file_uri("C:\\Users\\me\\my folder") == "file:///C:/Users/me/my%20folder"


def test_hidden_folders_below_home_are_never_inside_on_windows(win, tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "AppData" / "Roaming").mkdir(parents=True)
    (home / "Projects" / "x").mkdir(parents=True)
    real_lstat = os.lstat

    def lstat(p, *a, **k):
        r = real_lstat(p, *a, **k)
        attrs = 0x2 if os.path.basename(str(p)) == "AppData" else 0x10
        return types.SimpleNamespace(**{n: getattr(r, n) for n in dir(r)
                                        if n.startswith("st_") and n != "st_file_attributes"},
                                     st_file_attributes=attrs)
    monkeypatch.setattr(amdx.os, "lstat", lstat)
    roots = [str(home)]
    assert amdx._ahp_res_inside(str(home / "Projects" / "x"), roots)
    assert not amdx._ahp_res_inside(str(home / "AppData"), roots)
    assert not amdx._ahp_res_inside(str(home / "AppData" / "Roaming"), roots)
    assert not amdx._ahp_res_inside(str(home / ".ssh"), roots)


def test_windows_roots_compare_without_case_and_never_a_drive_root(win, monkeypatch):
    monkeypatch.setattr(amdx.os.path, "normcase", ntpath.normcase)   # what os.path is on Windows
    monkeypatch.setattr(amdx, "_ahp_res_win_hidden", lambda root, rel: False)
    assert amdx._ahp_res_inside("/HOME/ME/projects", ["/home/me"])
    monkeypatch.setattr(amdx.os.path, "dirname", ntpath.dirname)
    monkeypatch.setattr(amdx.os.path, "isabs", ntpath.isabs)
    monkeypatch.setattr(amdx.os.path, "abspath", lambda p: p)
    monkeypatch.setattr(amdx.os.path, "normpath", ntpath.normpath)
    monkeypatch.setattr(amdx.os.path, "realpath", lambda p: p)
    monkeypatch.setattr(amdx.os.path, "expanduser", lambda p: "C:\\Users\\me")
    assert amdx._ahp_res_roots("C:\\") == ["C:\\Users\\me"]


def test_a_crlf_settings_file_round_trips_byte_for_byte(win, tmp_path):
    # review of #2193: read in binary (pf_open_regular), so Windows' CRLF and a Ctrl-Z byte survive, backup included
    u = _user(tmp_path)
    raw = b'{\r\n  // mine \x1a kept\r\n  "editor.fontSize": 14\r\n}\r\n'
    (u / "settings.json").write_bytes(raw)
    assert amdx.cmd_agent_host_setup_vscode(_ns(no_start=True)) == 0
    assert (u / "settings.json.a4sx-backup").read_bytes() == raw
    new = (u / "settings.json").read_bytes()
    assert b"\x1a kept" in new and b"\n" not in new.replace(b"\r\n", b"")   # CRLF throughout


def test_device_names_are_not_folders(win):
    for p in ("/C:/Users/me/Console", "/C:/Users/me/nullable", "/C:/Users/me/com10"):
        assert amdx._ahp_res_win_uri_path(p) is not None


def test_windows_save_and_off_failures_give_the_windows_fix(win, tmp_path, monkeypatch):
    _user(tmp_path)
    d = _hostdir(tmp_path)
    d.mkdir(parents=True)
    win.acls[str(d)] = (OTHER, [(0, 0, FA, ME)])
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host_setup_vscode(_ns(no_start=True))
    assert e.value.code.startswith("a4sx: " + amdx.AGENT_HOST_TEXT_VSCODE_SAVE_WIN.split("{")[0])
    assert f'doctor --fix-permissions "{d}"' in e.value.code and "chmod" not in e.value.code
    win.acls.pop(str(d))
    (d / "vscode.json").write_text("{}")
    monkeypatch.setattr(amdx.os, "unlink", lambda p: (_ for _ in ()).throw(PermissionError(13, "denied")))
    with pytest.raises(amdx.ConfigError) as e2:
        amdx._agent_host_private_remove("vscode.json")
    assert "doctor --fix-permissions" in str(e2.value) and "0700" not in str(e2.value)


def test_a_start_folder_inside_a_hidden_folder_is_no_root_on_windows(win, tmp_path, monkeypatch):
    hidden = tmp_path / "home" / "AppData" / "Local"
    hidden.mkdir(parents=True)
    real_lstat = os.lstat

    def lstat(p, *a, **k):
        r = real_lstat(p, *a, **k)
        attrs = 0x2 if os.path.basename(str(p)) == "AppData" else 0x10
        return types.SimpleNamespace(**{n: getattr(r, n) for n in dir(r)
                                        if n.startswith("st_") and n != "st_file_attributes"},
                                     st_file_attributes=attrs)
    monkeypatch.setattr(amdx.os, "lstat", lstat)
    roots = amdx._ahp_res_roots(str(hidden))
    assert str(hidden) not in roots and str(tmp_path / "home") in roots


def test_settings_are_read_through_the_binary_regular_file_open(monkeypatch, tmp_path):
    # on Linux text mode doesn't exist; that the read goes through pf_open_regular (O_BINARY on Windows) is what counts
    seen = []
    real = amdx.pf_open_regular
    monkeypatch.setattr(amdx, "pf_open_regular", lambda p, *a, **k: seen.append(p) or real(p, *a, **k))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    u = tmp_path / "Code" / "User"
    u.mkdir(parents=True)
    (u / "settings.json").write_text("{}\n")
    amdx._vscode_read(str(u / "settings.json"), "VS Code", "ws://127.0.0.1:8765")
    assert seen == [str(u / "settings.json")]


# ---- W2: New Session's folder picker starts at file:/// ---------------------------------------

ROOTS = ["C:\\Users\\me", "D:\\work\\repo"]


@pytest.mark.parametrize("uri,want", [
    ("file:///", ["C:", "D:"]), ("file:///C:", ["Users"]), ("file:///c%3A/", ["Users"]), ("file:///C:/Users", ["me"]),
    ("file:///c:/users/", ["me"]), ("file:///D:/", ["work"]), ("file:///D:/work", ["repo"])])
def test_the_folders_above_a_root_show_only_the_way_to_it(win, uri, want):
    assert amdx._ahp_res_on_the_way(uri, ROOTS)[1] == want


@pytest.mark.parametrize("uri", ["file:///C:/Users/me", "file:///C:/Users/me/proj", "file:///C:/Windows",
                                 "file:///C:/Users/other", "file:///E:/", "file:///.vscode/settings.json",
                                 "file://server/share", "file:///C:/Users/x:stream", "http://x/", None])
def test_anything_else_is_not_on_the_way(win, uri):
    assert amdx._ahp_res_on_the_way(uri, ROOTS) is None   # a root itself and below: the normal checks


def test_the_picker_walks_down_to_a_root_and_lists_nothing_else(win, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_res_roots", lambda cwd: ROOTS)
    h = amdx._AhpHost(None, {}, "C:\\", lambda *a: None, cells=lambda: [])
    assert h.m_resourceList(None, {"uri": "file:///"}) == {"entries": [{"name": "C:", "type": "directory"},
                                                                       {"name": "D:", "type": "directory"}]}
    assert h.m_resourceList(None, {"uri": "file:///C:"})["entries"] == [{"name": "Users", "type": "directory"}]
    assert h.m_resourceResolve(None, {"uri": "file:///"}) == {"uri": "file:///", "type": "directory"}
    with pytest.raises(amdx._AhpError) as e:   # a sibling of the way: refused as outside, as before
        h.m_resourceList(None, {"uri": "file:///C:/Windows"})
    assert e.value.code == amdx.AHP_ERR_DENIED


def test_the_vscode_probe_without_a_drive_is_not_found_not_a_bad_uri(win):
    for uri in ("file:///.vscode/settings.json", "file:///.vscode", "file:///x/y"):
        with pytest.raises(amdx._AhpError) as e:
            amdx._ahp_res_path(uri, ROOTS)
        assert e.value.code == amdx.AHP_ERR_NOT_FOUND, uri
    for uri in ("file:///C:/Users/x:secret", "file://server/share/x", "file:////server/share"):   # still refused
        with pytest.raises(amdx._AhpError) as e:
            amdx._ahp_res_path(uri, ROOTS)
        assert e.value.code == -32602, uri


def test_a_home_on_a_network_share_is_no_drive(win):
    assert amdx._ahp_res_on_the_way("file:///", ["\\\\server\\share\\me", "C:\\work"])[1] == ["C:"]
    assert amdx._ahp_res_on_the_way("file:///", ["\\\\server\\share\\me"]) is None


# ---- #2285: OK at the picker's top is no folder (the session would run in the host's start folder) ---------------

CELL = {"instance_id": "ins_" + "6" * 32, "name": "c1", "mesh_id": "m", "mesh_name": "M", "default": True}


@pytest.mark.parametrize("cfg", [{"cell": "plain"}, {}, {"cell": CELL["instance_id"]}])
@pytest.mark.parametrize("key,uri", [("workingDirectory", "file:///"), ("workingDirectories", ["file:///"]),
                                     ("workingDirectory", "file://localhost//")])
def test_the_top_of_the_picker_is_refused_as_a_working_directory(win, monkeypatch, cfg, key, uri):
    monkeypatch.setattr(amdx, "_ahp_res_roots", lambda cwd: ROOTS)
    if cfg.get("cell") == "plain":
        cfg = {"cell": amdx.AHP_PLAIN}
    h = amdx._AhpHost(None, {}, "C:\\Users\\me", lambda *a: None, cells=lambda: [CELL])
    with pytest.raises(amdx._AhpError) as e:
        h.m_createSession(None, {"channel": "ahp-session:/new1", "config": cfg, key: uri})
    assert e.value.code == -32602
    assert e.value.message == amdx.AGENT_HOST_TEXT_PICK_TOP_WIN
    assert h.by_uri == {}   # nothing was started


@pytest.mark.parametrize("uri,shown", [("file:///C:", "C:\\"), ("file:///c%3A/Users", "C:\\Users"),
                                       ("file:///D:/work", "D:\\work")])
def test_a_folder_on_the_way_down_is_refused_too(win, monkeypatch, uri, shown):
    monkeypatch.setattr(amdx, "_ahp_res_roots", lambda cwd: ROOTS)
    h = amdx._AhpHost(None, {}, "C:\\Users\\me", lambda *a: None, cells=lambda: [CELL])
    with pytest.raises(amdx._AhpError) as e:
        h.m_createSession(None, {"channel": "ahp-session:/new1", "config": {"cell": amdx.AHP_PLAIN},
                                 "workingDirectory": uri})
    assert e.value.code == -32602 and "only shows the way down" in str(e.value)
    assert h.by_uri == {}


def test_a_real_folder_is_not_caught_by_the_top_check(win, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_res_roots", lambda cwd: ROOTS)
    h = amdx._AhpHost(None, {}, "C:\\Users\\me", lambda *a: None, cells=lambda: [])
    for uri in ("file:///C:/Users/me", "file:///C:/Users/me/proj", None):
        h._picked_virtual_win({"workingDirectory": uri})   # no error: the normal checks follow


def test_linux_and_macos_keep_file_root_as_before(monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    h = amdx._AhpHost(None, {}, "/home/me", lambda *a: None, cells=lambda: [])
    h._picked_virtual_win({"workingDirectory": "file:///"})   # unchanged: the normal checks decide


def test_the_pick_texts_say_what_why_fix_and_consequence():
    for t in (amdx.AGENT_HOST_TEXT_PICK_TOP_WIN, amdx.AGENT_HOST_TEXT_PICK_WAY_WIN):
        assert t.startswith("Pick a folder: ") and "can't run there" in t and "press OK" in t
        assert t.endswith("nothing was started")


# review (#2285 delta): the start folder is usually inside home, so the roots nest; home itself is a root, browsed
# and picked as is, never "on the way" to the start folder
NESTED = ["C:\\Users\\me", "C:\\Users\\me\\proj"]


@pytest.mark.parametrize("uri", ["file:///C:/Users/me", "file:///c%3A/users/me/", "file:///C:/Users/me/proj",
                                 "file:///C:/Users/me/other"])
def test_a_root_or_a_folder_inside_one_is_never_on_the_way(win, uri):
    assert amdx._ahp_res_on_the_way(uri, NESTED) is None


def test_with_nested_roots_the_way_down_stops_at_home(win):
    assert amdx._ahp_res_on_the_way("file:///", NESTED)[1] == ["C:"]
    assert amdx._ahp_res_on_the_way("file:///C:/Users", NESTED)[1] == ["me"]


def test_home_is_listed_whole_and_can_be_picked_with_the_start_folder_inside_it(win, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_res_roots", lambda cwd: NESTED)
    h = amdx._AhpHost(None, {}, "C:\\Users\\me\\proj", lambda *a: None, cells=lambda: [CELL])
    seen = []

    def normal(u, roots):   # the normal checks and listing, not the way-down answer that showed only "proj"
        seen.append(u)
        raise amdx._AhpError(amdx.AHP_ERR_NOT_FOUND, "normal path")
    monkeypatch.setattr(amdx, "_ahp_res_path", normal)
    for m in (h.m_resourceList, h.m_resourceResolve):
        with pytest.raises(amdx._AhpError, match="normal path"):
            m(None, {"uri": "file:///C:/Users/me"})
    assert seen == ["file:///C:/Users/me"] * 2
    h._picked_virtual_win({"workingDirectory": "file:///C:/Users/me"})   # not refused


def test_a_continued_session_still_ignores_the_picker_top(win, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_res_roots", lambda cwd: ROOTS)
    h = amdx._AhpHost(None, {}, "C:\\Users\\me", lambda *a: None, cells=lambda: [])
    started = []
    monkeypatch.setattr(h, "_create_plain", lambda uri, p, cfg, default=False: started.append(cfg["cell"]))
    h.m_createSession(None, {"channel": "ahp-session:/new1", "config": {"cell": amdx.AHP_CONTINUE},
                             "workingDirectory": "file:///"})
    assert started == [amdx.AHP_CONTINUE]   # runs in its own recorded folder, as before
