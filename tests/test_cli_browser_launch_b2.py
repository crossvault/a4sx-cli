"""Mesh M2, B2 (the launcher's side): `a4sx launch --cell NAME --harness browser` behind A4SX_EXPERIMENTAL=browser.
Kind refusals both ways (spec v0.11 §33.3, the mint's 409 cell_kind_mismatch as plain text), no display, no
sandbox (never --no-sandbox), a foreign or default profile dir, the cell's own 0700 profile, the proxy started with
--harness-kind browser, the answers sent as the Grok cell's mesh tool sends, and `a4sx browser install` (pinned
Chrome for Testing: the official storage only, the checksum before anything is unpacked). No browser, no network."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import socket
import stat
import threading
import zipfile

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests._netguard import guarded_env
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test
from tests._servers import Listener

bh = amdx._browser_mod()


@pytest.fixture(autouse=True)
def _flags_reset(monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "browser")
    amdx._BROWSER_LAUNCH[0] = False
    amdx._GROK_LAUNCH[0] = False
    yield
    amdx._BROWSER_LAUNCH[0] = False
    amdx._GROK_LAUNCH[0] = False


def _ns(**kw):
    base = dict(cell="shop-browser", new_cell=False, join=None, harness="browser", reasoning_proxy=None, upstream=None,
                router_tenant=None, local_login=False, model=None, profile=None, session=None, from_compact=None,
                passthrough=[], env=None, grok_env=[], agent_host_fd=None)
    base.update(kw)
    return argparse.Namespace(**base)


def _cell(tmp, kind="browser"):
    key = tmp / "cell.key"
    key.write_text("cell-key-for-tests")
    key.chmod(0o600)
    return {"name": "shop-browser", "mesh_id": "msh_" + "a" * 20, "instance_id": "ins_1", "key": str(key)}


def test_the_switch(monkeypatch):
    assert amdx._browser_experimental()
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "grok,codex")
    assert not amdx._browser_experimental()


@pytest.mark.parametrize("kw,want", [
    ({"cell": None}, "a browser runs only as a mesh cell"),
    ({"new_cell": True, "cell": None}, "--new-cell (a claimed cell is an agent cell)"),
    ({"upstream": "https://x"}, "takes no --upstream"),
    ({"local_login": True}, "takes no --local-login"),
    ({"passthrough": ["--x"]}, "takes no extra arguments after --"),
    ({"model": "m"}, "takes no --model"),
])
def test_flag_refusals(kw, want, monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    with pytest.raises(SystemExit) as e:
        amdx._browser_flag_refusals(_ns(**kw))
    assert want in str(e.value) and "Nothing was started." in str(e.value)


def test_windows_waits(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    with pytest.raises(SystemExit) as e:
        amdx._browser_flag_refusals(_ns())
    assert "Linux and macOS for now" in str(e.value)


def _fake_http(rows, status=200, calls=None):
    def h(method, base, path, token=None, timeout=0, **kw):
        if calls is not None:
            calls.append((method, path, token))
        return status, {"instances": rows}
    return h


def test_the_kind_comes_from_the_cells_own_instance(env, monkeypatch):
    cell = _cell(env["tmp"])
    calls = []
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "https://reg.example")
    monkeypatch.setattr(amdx, "_http", _fake_http([{"instance_id": "ins_1", "kind": "browser"}], calls=calls))
    assert amdx._cell_kind(cell) == "browser"
    assert calls == [("GET", f"/meshes/{cell['mesh_id']}/instances", "cell-key-for-tests")]
    monkeypatch.setattr(amdx, "_http", _fake_http([{"instance_id": "ins_1"}]))
    assert amdx._cell_kind(cell) == "agent"                          # absent kind reads as agent (§33.1)
    monkeypatch.setattr(amdx, "_http", _fake_http([{"instance_id": "other", "kind": "browser"}]))
    assert amdx._cell_kind(cell) is None
    monkeypatch.setattr(amdx, "_http", _fake_http([], status=0))
    assert amdx._cell_kind(cell) is None

    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(amdx, "_http", boom)
    assert amdx._cell_kind(cell) is None
    assert amdx._cell_kind({**cell, "mesh_id": None}) is None       # a standalone cell: no mesh to ask


def test_kind_refusals_both_ways(env, monkeypatch):
    cell = _cell(env["tmp"])
    a = argparse.Namespace(mesh_cell=cell)
    kind = ["agent"]
    timeouts = []
    monkeypatch.setattr(amdx, "_cell_kind", lambda c, timeout=20: timeouts.append(timeout) or kind[0])
    amdx._BROWSER_LAUNCH[0] = True                                   # the browser on an agent cell
    with pytest.raises(SystemExit) as e:
        amdx._cell_kind_refusals(a)
    assert "«shop-browser» isn't a browser cell, so it can't run a browser" in str(e.value)
    kind[0] = None                                                   # unconfirmed: fails closed
    with pytest.raises(SystemExit) as e:
        amdx._cell_kind_refusals(a)
    assert "didn't confirm that «shop-browser» is a browser cell" in str(e.value)
    kind[0] = "browser"
    amdx._cell_kind_refusals(a)                                      # goes on
    amdx._BROWSER_LAUNCH[0] = False                                  # an agent harness on a browser cell
    with pytest.raises(SystemExit) as e:
        amdx._cell_kind_refusals(a)
    assert "«shop-browser» is a browser cell; start it with" in str(e.value) and "--harness browser" in str(e.value)
    kind[0] = None                                                   # an agent start: an unanswered check goes on
    amdx._cell_kind_refusals(a)
    assert timeouts == [20, 20, 20, 5, 5]                            # an agent start waits 5 s at most
    assert a.mesh_cell_kind is None
    amdx._BROWSER_LAUNCH[0] = True
    kind[0] = "browser"
    amdx._cell_kind_refusals(a)
    assert a.mesh_cell_kind == "browser"                             # what the launch hands to the host (§33.3)
    amdx._BROWSER_LAUNCH[0] = False


def test_the_mints_kind_mismatch_is_plain_text(env, monkeypatch):
    cell = _cell(env["tmp"])
    monkeypatch.setattr(amdx, "_mesh_key_base", lambda p: "https://reg.example")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (409, {"error": {
        "code": "cell_kind_mismatch", "message": "server words", "details": {"kind": "browser"}}}))
    with pytest.raises(SystemExit) as e:
        amdx._cell_model_access(cell)
    msg = str(e.value)
    assert "«shop-browser» is a browser cell; start it with" in msg and "server words" not in msg


def test_premint_and_prechecks_let_a_browser_start_through(monkeypatch):
    amdx._cell_premint_refusals(argparse.Namespace(harness="browser", env=None, session=None, passthrough=[]))
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "")
    with pytest.raises(SystemExit) as e:                             # without the switch: no launcher (as before)
        amdx._cell_premint_refusals(argparse.Namespace(harness="browser", env=None, session=None, passthrough=[]))
    assert "has no launcher yet" in str(e.value)


def test_the_reduced_reason_and_consent_texts_are_the_browsers(monkeypatch):
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", "x")
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    amdx._BROWSER_LAUNCH[0] = True
    if amdx.sys.platform.startswith("linux"):
        assert amdx._cell_reduced_why() == amdx.BROWSER_TEXT_REDUCED_WHY
    browser_id = amdx._cell_consent_text_id()
    amdx._BROWSER_LAUNCH[0] = False
    assert browser_id != amdx._cell_consent_text_id()               # a yes for a Claude cell never counts here


def test_every_cell_is_denied_the_browser_state(env):
    dirs, _files = amdx._mesh_read_denied("alice")
    assert os.path.join(str(env["state"]), "a4sx", "browser") in dirs


# --- the profile ----------------------------------------------------------------------------------------------------
def test_the_cells_own_profile_is_made_private(env):
    mid = "msh_" + "a" * 20
    p = amdx._browser_profile_dir(mid, "shop-browser")
    assert p == os.path.join(str(env["state"]), "a4sx", "browser", mid, "shop-browser", "profile")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o700
    assert bh.profile_why(p, p) is None


def test_a_linked_profile_is_refused(env, tmp_path):
    mid = "msh_" + "a" * 20
    cell_dir = os.path.join(str(env["state"]), "a4sx", "browser", mid, "shop-browser")
    os.makedirs(cell_dir, mode=0o700)
    other = tmp_path / "google-chrome"
    other.mkdir(mode=0o700)
    os.symlink(other, os.path.join(cell_dir, "profile"))
    with pytest.raises(SystemExit) as e:
        amdx._browser_profile_dir(mid, "shop-browser")
    assert "a browser cell uses only the profile a4sx made for it" in str(e.value)


def test_profile_why(tmp_path):
    home = tmp_path / "home"
    own = tmp_path / "own"
    own.mkdir(mode=0o700)
    assert bh.profile_why(str(own), str(own), home=str(home)) is None
    assert bh.profile_why(str(own), str(tmp_path / "x"), home=str(home)) == "not this cell's profile"   # foreign
    default = home / ".config" / "google-chrome"
    default.mkdir(parents=True, mode=0o700)
    assert bh.profile_why(str(default), str(default), home=str(home)) == "a browser's own profile"  # the default
    (default / "Profile 1").mkdir(mode=0o700)
    assert bh.profile_why(str(default / "Profile 1"), str(default / "Profile 1"), home=str(home)) == \
        "a browser's own profile"
    os.chmod(own, 0o755)
    assert bh.profile_why(str(own), str(own), home=str(home)) == "not a private folder of yours"
    assert bh.profile_why("rel", "rel") == "not this cell's profile"


# --- the sandbox and the display -------------------------------------------------------------------------------------
def test_sandbox_why(tmp_path):
    chrome = str(tmp_path / "chrome")
    vals = {}
    read = vals.get
    assert bh.sandbox_why(chrome, platform="linux", euid=1000, read=read) is None
    assert bh.sandbox_why(chrome, platform="linux", euid=0, read=read) == "it would run as root"
    vals["/proc/sys/kernel/unprivileged_userns_clone"] = "0"
    assert bh.sandbox_why(chrome, platform="linux", euid=1000, read=read) == "user namespaces are off"
    vals.clear()
    vals["/proc/sys/kernel/apparmor_restrict_unprivileged_userns"] = "1"
    assert "AppArmor" in bh.sandbox_why(chrome, platform="linux", euid=1000, read=read)
    assert bh.sandbox_why(chrome, platform="darwin", euid=0, read=read) is None
    assert "--no-sandbox" not in bh.chrome_argv(chrome, "/p", 1)


def _pre(env):
    return {"name": "shop-browser", "island": "isl", "mesh": {"cell": {}}}


def _launchable(env, monkeypatch, tmp_path):
    chrome = tmp_path / "chrome"
    chrome.write_text("#!/bin/sh\n")
    chrome.chmod(0o755)
    monkeypatch.setattr(amdx, "_browser_chrome_path", lambda: str(chrome))
    monkeypatch.setattr(bh, "display_missing", lambda *a, **k: False)
    monkeypatch.setattr(bh, "sandbox_why", lambda *a, **k: None)
    monkeypatch.setattr(bh, "netns_plan", lambda *a, **k: ("layer1", None))   # F6 layer 2: tests/test_browser_f6_netns.py
    return argparse.Namespace(mesh_cell=_cell(tmp_path), harness="browser", mesh_cell_kind="browser"), str(chrome)


def test_no_display_no_browser_no_sandbox_refuse_before_anything_starts(env, monkeypatch, tmp_path):
    a, _chrome = _launchable(env, monkeypatch, tmp_path)
    started = []
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *x, **k: started.append(x) or 0)
    monkeypatch.setattr(bh, "display_missing", lambda *x, **k: True)
    with pytest.raises(SystemExit) as e:
        amdx._launch_browser(a, None, _pre(env))
    assert "this session has none" in str(e.value)
    monkeypatch.setattr(bh, "display_missing", lambda *x, **k: False)
    monkeypatch.setattr(amdx, "_browser_chrome_path", lambda: None)
    with pytest.raises(SystemExit) as e:
        amdx._launch_browser(a, None, _pre(env))
    assert "browser install" in str(e.value) and amdx.CFT_VERSION in str(e.value)
    monkeypatch.setattr(amdx, "_browser_chrome_path", lambda: _chrome)
    monkeypatch.setattr(bh, "sandbox_why", lambda *x, **k: "user namespaces are off")
    with pytest.raises(SystemExit) as e:
        amdx._launch_browser(a, None, _pre(env))
    assert "Chrome's sandbox can't run here (user namespaces are off)" in str(e.value)
    with pytest.raises(SystemExit) as e:
        amdx._launch_browser(argparse.Namespace(mesh_cell=None), None, None)
    assert "a browser runs only as a mesh cell" in str(e.value)
    assert started == []


def test_the_start_runs_the_host_under_the_cells_proxy(env, monkeypatch, tmp_path, capsys):
    a, chrome = _launchable(env, monkeypatch, tmp_path)
    got = {}
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, e, port, secret, key: got.update(
        pre=pre, argv=argv, port=port) or 0)
    assert amdx._launch_browser(a, None, _pre(env)) == 0
    argv, pre = got["argv"], got["pre"]
    assert argv[1:4] == ["-I", os.path.realpath(amdx.__file__), "browser-host"]
    assert argv[argv.index("--chrome") + 1] == chrome
    prof = argv[argv.index("--profile") + 1]
    assert prof == pre["browser_profile"] and prof.endswith(os.path.join("shop-browser", "profile"))
    assert got["port"] is None                                       # no reasoning proxy: a browser runs no model
    assert argv[argv.index("--kind") + 1] == "browser"               # the kind the launch confirmed (§33.3)
    err = capsys.readouterr().err
    assert "browser cell «shop-browser»: Chrome for Testing" in err and "browser cell «shop-browser» stopped." in err
    assert ("This browser cell can't yet stop web pages from sending UDP on your network; use it only with sites you "
            "trust.") in err                                          # B7 F6: said at every start


def test_the_host_env_is_a_windows_needs_only(monkeypatch):
    env = {"PATH": "/bin", "DISPLAY": ":0", "WAYLAND_DISPLAY": "w", "XDG_RUNTIME_DIR": "/run/user/1", "LC_ALL": "C",
           "ANTHROPIC_API_KEY": "k", "GITHUB_TOKEN": "t", "A4SX_MESH_SESSION": "1", "HOME": "/h"}
    child = amdx._browser_child_env(env, "/cfg", "/run", "shop-browser", "/n")
    assert child["XDG_RUNTIME_DIR"] == "/run/user/1"                 # the window's own runtime dir (Wayland) kept
    assert child["A4SX_MESH_CFG"] == "/cfg" and child["A4SX_MESH_RUN"] == "/run" and child["A4SX_MESH_NOTICES"] == "/n"
    for k in ("ANTHROPIC_API_KEY", "GITHUB_TOKEN", "A4SX_MESH_SESSION"):
        assert k not in child
    child = amdx._browser_child_env({**env, "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1/bus"}, "/cfg", "/run",
                                    "c", None)
    assert child["DBUS_SESSION_BUS_ADDRESS"] == "disabled:"         # set, so no X11 autolaunch finds the person's bus


def test_browser_host_refuses_to_run_by_hand(monkeypatch):
    for k in ("A4SX_MESH_CFG", "A4SX_MESH_RUN", "A4SX_MESH_CELL", "A4SX_HARNESS"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit) as e:
        amdx._browser_host_main(["--chrome", "/c", "--profile", "/p", "--allow", "/a", "--log", "/l", "--mesh-id", "m"])
    assert "is started by" in str(e.value)


def test_browser_host_refuses_another_profile(env, monkeypatch, tmp_path):
    cfg, run = tmp_path / "cfgd", tmp_path / "rund"
    for d in (cfg, run):
        d.mkdir(mode=0o700)
    monkeypatch.setenv("A4SX_MESH_CFG", str(cfg))
    monkeypatch.setenv("A4SX_MESH_RUN", str(run))
    monkeypatch.setenv("A4SX_MESH_CELL", "shop-browser")
    monkeypatch.setenv("A4SX_HARNESS", "1")
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    with pytest.raises(SystemExit) as e:
        amdx._browser_host_main(["--chrome", "/c", "--profile", str(other), "--allow", "/a", "--log", "/l",
                                 "--mesh-id", "msh_" + "a" * 20, "--kind", "browser"])
    assert "never another one" in str(e.value)


@pytest.mark.parametrize("kind", [None, "agent", "", "Browser"])
def test_browser_host_refuses_a_cell_not_confirmed_as_a_browser_cell(env, monkeypatch, tmp_path, kind):
    cfg, run = tmp_path / "cfgd", tmp_path / "rund"
    for d in (cfg, run):
        d.mkdir(mode=0o700)
    for k, v in (("A4SX_MESH_CFG", str(cfg)), ("A4SX_MESH_RUN", str(run)), ("A4SX_MESH_CELL", "shop-browser"),
                 ("A4SX_HARNESS", "1")):
        monkeypatch.setenv(k, v)
    argv = ["--chrome", "/c", "--profile", "/p", "--allow", "/a", "--log", "/l", "--mesh-id", "msh_" + "a" * 20]
    with pytest.raises(SystemExit) as e:
        amdx._browser_host_main(argv + (["--kind", kind] if kind is not None else []))
    assert "«shop-browser» isn't a browser cell, so it can't run a browser" in str(e.value)


def test_browser_host_checks_the_mesh_id(env, monkeypatch, tmp_path):
    for k, v in (("A4SX_MESH_CFG", str(tmp_path)), ("A4SX_MESH_RUN", str(tmp_path)),
                 ("A4SX_MESH_CELL", "shop-browser"), ("A4SX_HARNESS", "1")):
        monkeypatch.setenv(k, v)
    for mid in ("../../x", "msh_a/../b", "m"):
        with pytest.raises(SystemExit) as e:
            amdx._browser_host_main(["--chrome", "/c", "--profile", "/p", "--allow", "/a", "--log", "/l",
                                     "--mesh-id", mid, "--kind", "browser"])
        assert "is started by" in str(e.value)


def test_a_launch_without_a_confirmed_kind_starts_nothing(env, monkeypatch, tmp_path):
    a, _chrome = _launchable(env, monkeypatch, tmp_path)
    started = []
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *x, **k: started.append(x) or 0)
    a.mesh_cell_kind = None
    with pytest.raises(SystemExit) as e:
        amdx._launch_browser(a, None, _pre(env))
    assert "isn't a browser cell" in str(e.value) and started == []


# --- the answers go out as the Grok cell's mesh tool sends them -------------------------------------------------------
def test_the_answer_reaches_the_callers_mirror(env, tmp_path, monkeypatch):
    base = a4t_tmp.short_tmp()
    cfg, run = os.path.join(base, "cfg"), os.path.join(base, "run")
    os.makedirs(os.path.join(cfg, "sessions"), mode=0o700)
    os.makedirs(os.path.join(run, "cc-socks"), mode=0o700)
    os.chmod(cfg, 0o700)
    os.chmod(run, 0o700)
    sock = os.path.join(run, "cc-socks", "1-alice.sock")
    srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    srv.listen(2)
    with open(os.path.join(cfg, "sessions", f"{os.getpid()}.json"), "w") as f:
        json.dump({"pid": os.getpid(), "name": "alice", "messagingSocketPath": sock,
                   "cwd": "/a4sx-ipc-mirror/alice"}, f)
    got = []

    def accept():
        c, _ = srv.accept()
        data = b""
        while True:
            d = c.recv(65536)
            if not d:
                break
            data += d
        got.append(json.loads(data))
        c.close()
    t = threading.Thread(target=accept, daemon=True)
    t.start()
    monkeypatch.delenv("A4SX_MESH_NOTICES", raising=False)
    send = amdx._browser_reply_sender(cfg, run, "shop-browser", bh.REPLY_FRAME_MAX)
    answer = bh.answer_text({"v": 1, "req_id": "r1", "ok": True, "origin": "https://e.com", "text": "y" * 100_000})
    assert send("alice", answer) is None                             # longer than an agent's 32 KiB: still sent
    t.join(5)
    fr = got[0]
    assert fr["type"] == "user" and fr["from"].startswith("uds:" + os.path.join(run, "cc-socks"))
    env_text = fr["message"]["content"]
    assert env_text.startswith('<cross-session-message from="uds:') and 'from-name="shop-browser"' in env_text
    assert json.loads(env_text.split("\n", 1)[1].rsplit("\n", 1)[0])["req_id"] == "r1"
    assert "isn't a cell this cell can message" in send("bob", answer)
    srv.close()


# --- a4sx browser install --------------------------------------------------------------------------------------------
def _zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data, mode in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            z.writestr(info, data)
    return buf.getvalue()


def _install_env(env, monkeypatch, blob, pin=None):
    monkeypatch.setattr(amdx, "_cft_platform", lambda: "linux64")
    monkeypatch.setattr(amdx, "CFT_PINNED", {"linux64": pin or hashlib.sha256(blob).hexdigest()})
    urls = []

    def fetch(url, fd):
        urls.append(url)
        os.write(fd, blob)
        return hashlib.sha256(blob).hexdigest()
    monkeypatch.setattr(amdx, "_cft_fetch", fetch)
    return urls


def test_install_checks_then_unpacks(env, monkeypatch, capsys):
    blob = _zip([("chrome-linux64/chrome", b"#!/bin/sh\n", 0o100755), ("chrome-linux64/res.pak", b"x", 0o104644)])
    urls = _install_env(env, monkeypatch, blob)
    assert amdx.cmd_browser(argparse.Namespace(action="install")) == 0
    assert urls == [f"{amdx.CFT_BASE}/{amdx.CFT_VERSION}/linux64/chrome-linux64.zip"]
    exe = amdx._browser_chrome_path()
    assert exe and exe.endswith("chrome-linux64/chrome") and os.access(exe, os.X_OK)
    pak = os.path.join(os.path.dirname(exe), "res.pak")
    assert not os.stat(pak).st_mode & 0o4000                         # never a setuid bit from an archive
    assert "its checksum matched" in capsys.readouterr().err
    base = os.path.join(str(env["state"]), "a4sx", "browser", "cft")
    assert not [n for n in os.listdir(base) if n.startswith(".download-")]
    assert amdx.cmd_browser(argparse.Namespace(action="install")) == 0
    assert "is installed" in capsys.readouterr().err and len(urls) == 1


def test_install_refuses_a_mismatch_and_unpacks_nothing(env, monkeypatch):
    blob = _zip([("chrome-linux64/chrome", b"#!/bin/sh\necho ran > /tmp/never\n", 0o100755)])
    _install_env(env, monkeypatch, blob, pin="0" * 64)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_browser(argparse.Namespace(action="install"))
    assert "doesn't match its pinned checksum" in str(e.value)
    base = os.path.join(str(env["state"]), "a4sx", "browser", "cft")
    assert os.listdir(base) == []                                    # the download deleted, nothing unpacked
    assert amdx._browser_chrome_path() is None


def test_install_refuses_without_a_pin_or_the_switch(env, monkeypatch):
    monkeypatch.setattr(amdx, "_cft_platform", lambda: "mac-arm64")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_browser(argparse.Namespace(action="install"))
    assert "no pinned Chrome for Testing for this computer (mac-arm64)" in str(e.value)
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_browser(argparse.Namespace(action="install"))
    assert "A4SX_EXPERIMENTAL=browser" in str(e.value)


@pytest.mark.parametrize("members", [
    [("../evil", b"x", 0o100644)],
    [("/abs", b"x", 0o100644)],
    [("chrome-linux64/link", b"/etc/passwd", 0o120777)],
    [("chrome-linux64/link", b"../../outside", 0o120777)],
])
def test_unpack_keeps_everything_inside(tmp_path, members):
    z = tmp_path / "a.zip"
    z.write_bytes(_zip(members))
    dest = tmp_path / "dest"
    dest.mkdir()
    with pytest.raises(ValueError):
        amdx._cft_unpack(str(z), str(dest))


def test_fetch_takes_the_official_storage_only():
    with pytest.raises(ValueError):
        amdx._cft_fetch("https://example.com/chrome-linux64.zip", 0)


def test_the_pinned_table():
    assert amdx.CFT_BASE == "https://storage.googleapis.com/chrome-for-testing-public"
    for plat, sha in amdx.CFT_PINNED.items():
        assert plat in amdx.CFT_CHROME and len(sha) == 64 and int(sha, 16) >= 0


# --- test mode: documentation ranges only -----------------------------------------------------
@pytest.fixture
def _no_test_allow():
    bh.set_test_allow([])
    yield
    bh.set_test_allow([])


@pytest.mark.parametrize("entry", ["127.0.0.0/8", "127.0.0.1/32", "10.0.0.0/8", "192.168.1.0/24", "169.254.169.254/32",
                                   "fe80::/10", "::1/128", "fc00::/7", "8.8.8.0/24", "192.0.0.0/16", "192.0.2.0/23",
                                   "2001:db8::/31", "0.0.0.0/0", "192.0.2.1/24", "not-a-cidr"])
def test_test_allow_refuses_anything_but_documentation_ranges(entry, monkeypatch, _no_test_allow):
    nets, bad = bh.parse_test_allow(f"192.0.2.0/24, {entry}")
    assert nets == [] and bad == entry
    monkeypatch.setenv(bh.TEST_ALLOW_ENV, entry)
    with pytest.raises(SystemExit) as e:
        amdx._browser_test_allow(bh)
    assert f"and {entry} isn't one. Nothing was started." in str(e.value)


def test_test_allow_the_allowed_case(monkeypatch, _no_test_allow):
    nets, bad = bh.parse_test_allow("192.0.2.0/24,198.51.100.8/29, 203.0.113.0/24,2001:db8:1::/48")
    assert bad is None and [str(n) for n in nets] == ["192.0.2.0/24", "198.51.100.8/29", "203.0.113.0/24",
                                                      "2001:db8:1::/48"]
    assert bh.address_checked("192.0.2.10") == bh.WHY_LOCAL          # nothing allowed until it is set
    bh.set_test_allow(nets)
    assert bh.address_refused("192.0.2.10") == bh.WHY_LOCAL          # address_refused stays as it is
    for ok in ("192.0.2.10", "198.51.100.9", "2001:db8:1::5"):
        assert bh.address_checked(ok) is None, ok
    for no in ("198.51.100.20", "2001:db8:2::1", "127.0.0.1", "10.0.0.1", "192.168.0.1"):
        assert bh.address_checked(no) == bh.WHY_LOCAL, no
    assert bh.url_scope("http://192.0.2.10/") is None and bh.url_scope("http://127.0.0.1/") == bh.WHY_LOCAL
    assert bh.resolve_checked("fixture.example", 443, resolve=lambda *a: [(2, 1, 6, "", ("192.0.2.10", 443))]) == \
        ("192.0.2.10", None)
    assert bh.resolve_checked("x.example", 443, resolve=lambda *a: [(2, 1, 6, "", ("192.0.2.10", 443)),
                                                                     (2, 1, 6, "", ("127.0.0.1", 443))])[1] == bh.WHY_LOCAL


def test_test_allow_needs_the_switch_and_the_start_says_so(env, monkeypatch, tmp_path, capsys, _no_test_allow):
    monkeypatch.setenv(bh.TEST_ALLOW_ENV, "127.0.0.0/8")
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "grok")
    assert amdx._browser_test_allow(bh) == []                        # without A4SX_EXPERIMENTAL=browser: ignored
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "browser")
    a, _chrome = _launchable(env, monkeypatch, tmp_path)
    monkeypatch.setattr(amdx, "_ipc_launch", lambda *x, **k: 0)
    with pytest.raises(SystemExit):                                  # refused at start
        amdx._launch_browser(a, None, _pre(env))
    monkeypatch.setenv(bh.TEST_ALLOW_ENV, "192.0.2.0/24")
    capsys.readouterr()
    assert amdx._launch_browser(a, None, _pre(env)) == 0
    assert "test mode: also reaching 192.0.2.0/24 (documentation ranges only)" in capsys.readouterr().err
    child = amdx._browser_child_env(dict(os.environ), "/c", "/r", "shop-browser", None)
    assert child[bh.TEST_ALLOW_ENV] == "192.0.2.0/24" and child["A4SX_EXPERIMENTAL"] == "browser"


def test_the_debugging_pipe_never_a_port():
    argv = bh.chrome_argv("/c", "/p", 1)
    assert "--remote-debugging-pipe" in argv
    assert not any(x.startswith("--remote-debugging-port") for x in argv)


# --- --proxy-only (tests) --------------------------------------------------------------------------------------------
def test_proxy_only_writes_a_private_curl_config_and_never_prints_the_secret(tmp_path):
    import base64
    import subprocess
    import time
    mid = "msh_" + "b" * 20
    envp = guarded_env({"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "XDG_STATE_HOME": str(tmp_path / "st"),
            "A4SX_EXPERIMENTAL": "browser"})
    proc = subprocess.Popen([amdx.sys.executable, "-I", os.path.realpath(amdx.__file__), "browser-host",
                             "--proxy-only", "--mesh-id", mid, "--cell", "shop-browser"], env=envp,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    cell_dir = tmp_path / "st" / "a4sx" / "browser" / mid / "shop-browser"
    try:
        end = time.monotonic() + 60
        while not (cell_dir / "proxy.curlrc").exists() and time.monotonic() < end and proc.poll() is None:
            time.sleep(0.1)
        rec = json.loads((cell_dir / "proxy.json").read_text())
        curlrc = (cell_dir / "proxy.curlrc").read_text()
        for f in ("proxy.json", "proxy.curlrc"):
            assert stat.S_IMODE(os.stat(cell_dir / f).st_mode) == 0o600
        assert curlrc == f'proxy = "http://127.0.0.1:{rec["port"]}"\nproxy-user = "a4sx:{rec["secret"]}"\n'
        assert rec["user"] == "a4sx"

        def ask(auth):
            c = socket.create_connection(("127.0.0.1", rec["port"]), timeout=10)
            head = "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n"
            if auth:
                head += "Proxy-Authorization: Basic " + base64.b64encode(f"a4sx:{rec['secret']}".encode()).decode() + "\r\n"
            c.sendall((head + "\r\n").encode())
            got = c.recv(4096)
            c.close()
            return got
        assert b" 407 " in ask(False)                                # only with its secret
        assert b" 403 " in ask(True)                                 # and still never loopback
    finally:
        proc.terminate()
        out, err = proc.communicate(timeout=30)
    assert "proxy only (tests): listening on 127.0.0.1:" in err and "curl -K" in err
    assert rec["secret"] not in out + err
    assert not (cell_dir / "proxy.json").exists() and not (cell_dir / "proxy.curlrc").exists()


def test_proxy_only_needs_the_switch(tmp_path):
    import subprocess
    envp = guarded_env({"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "XDG_STATE_HOME": str(tmp_path / "st")})
    r = subprocess.run([amdx.sys.executable, "-I", os.path.realpath(amdx.__file__), "browser-host", "--proxy-only",
                        "--mesh-id", "msh_" + "b" * 20, "--cell", "c1"], env=envp, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode != 0 and "--proxy-only needs A4SX_EXPERIMENTAL=browser" in r.stderr



# ---- round 3: B7 ----------------------------------------------------------------------------------------------------
def test_a_browser_cells_reduced_isolation_texts_are_the_browsers(monkeypatch):
    cell = {"name": "b7-browser", "mesh_id": "msh_" + "a" * 20}
    amdx._BROWSER_LAUNCH[0] = True
    browser = amdx.MESH_TEXT_CELL_CONSENT_EVERY_BROWSER.format(cell="b7-browser")
    assert amdx._mesh_reduced_warning("mesh", cell) == browser
    assert amdx._cell_reduced_keep_warning("mesh", cell) == browser
    assert amdx.MESH_TEXT_CELL_SIGNINS_FOUND_BROWSER in amdx._cell_signins_warning([])
    for t in (browser, amdx._cell_signins_warning([])):
        assert "your agent" not in t and "model access" not in t and "provider sign-ins" not in t
    amdx._BROWSER_LAUNCH[0] = False
    assert "your agent" in amdx._mesh_reduced_warning("mesh", cell)  # an agent cell keeps its own text


def test_the_flag_start_prints_the_browsers_text(env, monkeypatch, capsys, tmp_path):
    """B7 item 1: with --mesh-reduced-isolation (no stored yes) the launch printed the agent's warning."""
    key = tmp_path / "c.key"
    key.write_text("k")
    cell = {"name": "b7-browser", "mesh_id": "msh_" + "a" * 20}
    pre = {"name": "b7-browser", "mesh": {"tier": "reduced", "key": str(key), "mesh_id": cell["mesh_id"],
                                          "mesh_name": "m", "registry": "https://r.example", "cell": cell}}
    fd = os.open(os.devnull, os.O_RDONLY)
    monkeypatch.setattr(amdx, "_mesh_open_key_fd", lambda k: fd)
    monkeypatch.setattr(amdx, "_mesh_proxy_client_info", lambda p: (_ for _ in ()).throw(SystemExit("stop")))
    amdx._BROWSER_LAUNCH[0] = True
    try:
        with pytest.raises(SystemExit):                              # stopped right after the warning
            amdx._mesh_launch_parts(pre, ["proxy"], "", {})
    finally:
        amdx._BROWSER_LAUNCH[0] = False
        os.close(fd)
    err = capsys.readouterr().err
    assert amdx.MESH_TEXT_CELL_CONSENT_EVERY_BROWSER.format(cell="b7-browser") in err
    assert "your agent" not in err and "model access" not in err


def test_a_browser_cells_restart_names_the_browser_harness(env, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_cell_keys_on_disk", lambda: [])
    cell = {"name": "b7-browser", "mesh_id": "msh_" + "a" * 20}
    amdx._BROWSER_LAUNCH[0] = True
    assert amdx._cell_restart_command(cell).endswith("launch --cell b7-browser --harness browser")
    amdx._BROWSER_LAUNCH[0] = False
    assert amdx._cell_restart_command(cell).endswith("launch --cell b7-browser")


def test_a_browser_cell_goes_on_when_a_key_is_saved_while_it_runs(env, monkeypatch, capsys, tmp_path):
    """The launcher's side: nothing is checked while it runs, nothing is said, and its host stays."""
    key = tmp_path / "c.key"
    key.write_text("k")
    cell = {"name": "b7-browser", "mesh_id": "msh_" + "a" * 20, "instance_id": "ins_" + "a" * 32}
    pre = {"name": "b7-browser", "proxy_path": "/p", "mesh": {
        "tier": "reduced", "key": str(key), "mesh_id": cell["mesh_id"], "mesh_name": "m",
        "registry": "https://r.example", "cell": cell}}
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, "/p", {"cell": True, "keep_signins": True})
    monkeypatch.setattr(amdx, "_mesh_proxy_client_info", lambda p: False)
    monkeypatch.setattr(amdx, "_mesh_open_key_fd", lambda k: os.open(os.devnull, os.O_RDONLY))
    monkeypatch.setattr(amdx, "_mesh_stored_credentials", lambda cfg, allow_key=None: ["a key of another cell"])
    holder = {"notices": amdx._LaunchNotices(None)}
    amdx._BROWSER_LAUNCH[0] = True
    try:
        argv, fds, tick = amdx._mesh_launch_parts(pre, ["proxy"], "", holder)
    finally:
        amdx._BROWSER_LAUNCH[0] = False
    for fd in fds:
        os.close(fd)
    assert tick is None and "--mesh-keep-signins" in argv
    assert "Mesh mode stopped" not in capsys.readouterr().err and holder["notices"].blocks == []


def test_the_host_gets_the_cells_own_dirs_and_stops_on_a_mesh_stop_notice(tmp_path):
    stopped = []
    srv = bh.HostServer(str(tmp_path), None, lambda *a: None, emit=lambda line: None,
                        on_mesh_stopped=lambda: stopped.append(1))
    srv.take({"v": 1, "kind": "notice", "msg_id": "n1", "body": "[a4sx ipc-proxy notice] the rules changed"})
    assert stopped == []
    srv.take({"v": 1, "kind": "notice", "msg_id": "n2",
              "body": "[a4sx ipc-proxy notice] Mesh mode stopped: x\n[a4sx msg 01X]"})
    assert stopped == [1]


# ---- round 4 (F2): every hint for a browser cell names --harness browser, and a4sx ---------------------------------
@pytest.mark.parametrize("text,want", [
    ("Run `a4sx launch --cell shop-browser` once in a terminal", "Run `a4sx launch --cell shop-browser --harness browser` once"),
    ("start it later with: amdx launch --cell shop-browser", "start it later with: a4sx launch --cell shop-browser --harness browser"),
    ("`a4sx launch --cell c --mesh msh_x`", "`a4sx launch --cell c --mesh msh_x --harness browser`"),
    ("`a4sx launch --cell c --harness browser`", "`a4sx launch --cell c --harness browser`"),
    ("`a4sx launch --cell shop-browser-2`", "`a4sx launch --cell shop-browser-2 --harness browser`"),
])
def test_browser_hints_name_the_browser_harness(text, want):
    amdx._BROWSER_LAUNCH[0] = True
    try:
        assert want in amdx._start_hint(text)
    finally:
        amdx._BROWSER_LAUNCH[0] = False
    assert amdx._start_hint(text) == text                           # an agent cell's hints are its own


def test_the_no_terminal_refusal_names_the_browser_harness(env, monkeypatch):
    monkeypatch.setattr(amdx, "_cell_consent_any", lambda ref: None)
    monkeypatch.setattr(amdx, "_CELL_CONSENT_PROBLEM", [])
    amdx._BROWSER_LAUNCH[0] = True
    try:
        t = amdx._cell_consent_no_tty_text({"name": "shop-browser"})
    finally:
        amdx._BROWSER_LAUNCH[0] = False
    assert "Run `a4sx launch --cell shop-browser --harness browser` once in a terminal" in t


def test_a_browser_launchs_notices_are_printed_once_and_never_handed_on(capsys):
    n = amdx._LaunchNotices(None)
    sent = []
    n._send = lambda key, text: sent.append(key)
    amdx._BROWSER_LAUNCH[0] = True
    try:
        n.say("mesh-off", "the mesh is off", "detail")
    finally:
        amdx._BROWSER_LAUNCH[0] = False
    n.print_after()
    err = capsys.readouterr().err
    assert err.count("the mesh is off") == 1 and sent == [] and n.blocks == []


def test_a_browser_cell_whose_proxy_ended_stops_its_host_at_once(env, monkeypatch, capsys, tmp_path):
    """A saved key doesn't stop a browser cell (above); its proxy's end does, said once with the restart."""
    import signal
    import time
    monkeypatch.setattr(amdx, "_mesh_cell_keys_on_disk", lambda: [])
    holder = {"notices": amdx._LaunchNotices(None),
              "browser_cell": {"name": "b7-browser", "mesh_id": "msh_" + "a" * 20}}
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP)}
    amdx._BROWSER_LAUNCH[0] = True
    t0 = time.monotonic()
    try:
        amdx._ipc_supervise(["sleep", "30"], dict(os.environ), ["sh", "-c", "exit 3"], dict(os.environ),
                            str(tmp_path / "log" / "proxy.log"), (), None, holder)
    finally:
        amdx._BROWSER_LAUNCH[0] = False
        for s, h in old.items():
            signal.signal(s, h)
    assert time.monotonic() - t0 < 20
    err = capsys.readouterr().err
    assert err.count("the ipc-proxy stopped (exit 3), so this browser cell has no mesh now; its browser stops too. "
                     "Start it again: `a4sx launch --cell b7-browser --harness browser`.") == 1



def test_the_udp_limit_is_the_approved_text():
    assert bh.TEXT_START_UDP_LIMIT == ("This browser cell can't yet stop web pages from sending UDP on your network; "
                                       "use it only with sites you trust.")
