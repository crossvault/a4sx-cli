"""The binary route, the CLI's side (CLI 0.59.192): one frozen a4sx
(PyInstaller, tools/build_binary.py) runs itself as `<binary> …`, its proxy as `<binary> __ipc-proxy …` and the four
`python -I -c SRC` hooks as `<binary> __py-c NAME …`; the script install is unchanged. Frozen is simulated here with
sys.frozen + sys.executable (no binary is built); tests/test_cli_binary_smoke.py runs a real one.

Covered: _self_cmd / _self_pyc_argv / _self_mcp, every spawn site's frozen form (and a static guard that no new
`[sys.executable, "-I", __file__ …]` appears), the sibling skip, no plan A re-exec, the separate signed binaries file
(and the release manifest that stays as it is), `update`'s checks, probe and swap (the tar.gz and its `current` link;
Windows mocked: the zip), the start's cleanup of what an update left, and deploy's refusal."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import time
import types
import zipfile

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = ROOT / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_binary_frozen", cache=False)
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_binary_frozen", cache=False)
SRC = CLI_FILE.read_text("utf-8")


@pytest.fixture
def frozen(tmp_path, monkeypatch):
    """A frozen a4sx at tmp_path/bin/a4sx (an empty executable file standing in for the binary)."""
    b = tmp_path / "bin"
    b.mkdir()
    exe = b / "a4sx"
    exe.write_bytes(b"OLD-BINARY")
    exe.chmod(0o755)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    return exe


def test_the_cli_version():
    assert amdx.__version__ == "1.1.2"


# ---- the one seam -------------------------------------------------------------------------------------------------
def test_self_cmd_script(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(sys, "executable", "/opt/py/bin/python3")
    me = os.path.realpath(amdx.__file__)
    assert not amdx._frozen()
    assert amdx._self_path() == me
    assert amdx._self_cmd() == ["/opt/py/bin/python3", "-I", me]
    assert amdx._self_cmd(isolated=False) == ["/opt/py/bin/python3", me]
    for name, const in amdx.SELF_PYC_SOURCES.items():
        assert amdx._self_pyc_argv(name) == ["/opt/py/bin/python3", "-I", "-c", getattr(amdx, const)]
    m = amdx._self_mcp(cfg="C", run="R", name="n")
    assert m == {"python": "/opt/py/bin/python3", "cli": me, "cfg": "C", "run": "R", "name": "n"}
    assert amdx._mcp_args(m, "grok-mesh-mcp") == ["-I", me, "grok-mesh-mcp"]


def test_self_cmd_frozen(frozen):
    exe = os.path.realpath(frozen)
    assert amdx._frozen() and amdx._self_path() == exe
    assert amdx._self_cmd() == [exe] and amdx._self_cmd(isolated=False) == [exe]
    assert amdx._self_pyc_argv("ipc-info-hook") == [exe, "__py-c", "ipc-info-hook"]
    m = amdx._self_mcp(cfg="C", run="R", name="n")
    assert (m["python"], m["cli"], m["args"]) == (exe, exe, [])
    assert amdx._mcp_args(m, "grok-mesh-mcp") == ["grok-mesh-mcp"]


def test_every_hook_source_name_is_a_string_constant():
    assert set(amdx.SELF_PYC_SOURCES) == {"ipc-write-hook", "ipc-info-hook", "ipc-sender-hook", "ipc-prompt-hook", "ipc-proxy-wait", "agy-userns-probe"}
    assert all(isinstance(getattr(amdx, c), str) and getattr(amdx, c) for c in amdx.SELF_PYC_SOURCES.values())


def test_no_self_spawn_builds_python_and_file_by_hand():
    """Every `[sys.executable, (-I,) <this file>, …]` goes through _self_cmd now; the only ones left are the seam
    itself, the §43 start entry (a separate script, never frozen: §43 is off when frozen) and the plan A re-exec."""
    allowed = {"_self_cmd", "_self_pyc_argv", "_self_mcp", "_su_entry_argv", "_runtime_reexec", "_cca_commands",
               "_ipc_proxy_argv", "_ahp_consent_launch_argv", "run_child"}
    bad, fn = [], None
    for ln in SRC.splitlines():
        m = re.match(r"(?:def|    def) (\w+)", ln)
        if m:
            fn = m.group(1)
        if re.search(r"\[sys\.executable[^\]]*(__file__|\"-I\")", ln) or \
                re.search(r"\"python\": sys\.executable", ln) or "realpath(__file__), " in ln:
            if fn not in allowed:
                bad.append((fn, ln.strip()))
    assert bad == []


# ---- the proxy is the binary ---------------------------------------------------------------------------------------
def test_ipc_proxy_argv(frozen, monkeypatch):
    exe = os.path.realpath(frozen)
    assert amdx._ipc_proxy_argv(exe) == [exe, "__ipc-proxy"]
    assert amdx._ipc_proxy_argv("/x/ipc_proxy.py") == [sys.executable, "/x/ipc_proxy.py"]
    assert amdx._ipc_proxy_argv("/x/a4sx-ipc-proxy") == ["/x/a4sx-ipc-proxy"]   # the Go one
    monkeypatch.delattr(sys, "frozen")
    assert amdx._ipc_proxy_argv(exe) == [exe]


def test_frozen_never_looks_for_checks_or_fetches_the_sibling(frozen, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("no sibling lookup when frozen")
    for f in ("_http", "_ipc_proxy_candidates", "_store_ipc_proxy", "_fetch_ipc_proxy"):
        monkeypatch.setattr(amdx, f, boom)
    monkeypatch.setattr(amdx, "_ipc_go_selected", lambda: None)
    assert amdx._ipc_proxy_path() == os.path.realpath(frozen)
    assert amdx._ensure_ipc_proxy() == os.path.realpath(frozen)
    assert amdx._ipc_recheck(os.path.realpath(frozen)) is None   # not a private copy: nothing to re-hash
    assert amdx._cli_in_source_checkout() is False


def test_the_script_path_still_checks_the_sibling(monkeypatch, tmp_path):
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(amdx, "_cli_in_source_checkout", lambda: False)
    monkeypatch.setattr(amdx, "_ipc_proxy_candidates", lambda sha: [str(tmp_path / "nope.py")])
    monkeypatch.setattr(amdx, "_fetch_ipc_proxy", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "collector.test"})
    with pytest.raises(SystemExit, match="could not get a matching ipc_proxy.py"):
        amdx._ensure_ipc_proxy()


def test_ipc_proxy_respawns_itself_through_the_binary(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert ipc.self_argv() == [sys.executable, os.path.abspath(ipc.__file__)]
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert ipc.self_argv() == [sys.executable, "__ipc-proxy"]
    assert ipc.SELF_IPC_PROXY_CMD == amdx.SELF_IPC_PROXY_CMD
    assert "self_argv() + [\"zygote\"" in (ROOT / "cli" / "ipc_proxy.py").read_text("utf-8")


def test_a_frozen_mac_proxy_takes_the_own_runtime_path(monkeypatch):
    monkeypatch.setattr(ipc, "pf_mac", lambda: True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert ipc.mesh_own_runtime() is True
    monkeypatch.delattr(sys, "frozen")
    monkeypatch.setattr(sys, "executable", "/usr/bin/python3")
    assert ipc.mesh_own_runtime() is False


def test_the_entry_hands_ipc_proxy_its_own_argv(monkeypatch):
    entry = load_python_module(ROOT / "tools" / "a4sx_binary_entry.py", "a4sx_entry_t", cache=False)
    seen = []
    monkeypatch.setattr(entry.runpy, "run_module", lambda mod, run_name: seen.append((mod, run_name, list(sys.argv))))
    monkeypatch.setattr(sys, "argv", ["/b/a4sx", "__ipc-proxy", "run", "--agent", "x"])
    entry.main()
    monkeypatch.setattr(sys, "argv", ["/b/a4sx", "cell", "attach"])
    entry.main()
    assert seen == [("ipc_proxy", "__main__", ["/b/a4sx", "run", "--agent", "x"]),
                    ("amdx", "__main__", ["/b/a4sx", "cell", "attach"])]
    assert entry.SELF_IPC_PROXY_CMD == amdx.SELF_IPC_PROXY_CMD


# ---- the commands baked into the plugin, the hooks and the MCP configs -------------------------------------------
def test_cca_commands_frozen_and_script(frozen, monkeypatch):
    exe = os.path.realpath(frozen)
    c = amdx._cca_commands()
    assert c["prefix"] == f'"{exe}" cc-plugin' and c["watch"] == f'"{exe}" cc-plugin watch'
    assert c["hook_start"] == f'"{exe}" cc-plugin hook session-start'
    assert (c["python"], c["cli"], c["mcp_command"], c["mcp_args"]) == (exe, exe, exe, ["cc-plugin", "mcp"])
    files = amdx._cc_plugin_render(c)
    hooks = files["a4sx-mesh/hooks/hooks.json"].decode()
    assert f'\\"{exe}\\" cc-plugin hook session-start' in hooks and "-I" not in hooks
    monkeypatch.delattr(sys, "frozen")
    me = os.path.realpath(amdx.__file__)
    c = amdx._cca_commands()
    assert c["prefix"] == f'"{sys.executable}" -I "{me}" cc-plugin'
    assert c["mcp_args"] == ["-I", me, "cc-plugin", "mcp"]


def test_switching_to_the_binary_makes_the_installed_plugin_stale(frozen, monkeypatch, tmp_path):
    """A plugin installed by the script install names python + amdx.py: the binary sees it as stale (cell attach
    then rewrites it with the binary's path)."""
    monkeypatch.setattr(amdx, "_cc_plugin_dir", lambda: str(tmp_path / "plug"))
    (tmp_path / "plug").mkdir()
    rec = {"v": 1, "python": "/usr/bin/python3", "cli": "/home/u/.agent-mdx/cli/a4sx.py", "sha256": {}}
    (tmp_path / "plug" / amdx.CC_PLUGIN_INSTALL_FILE).write_text(json.dumps(rec))
    assert amdx._cc_plugin_status() == "stale"


@pytest.mark.parametrize("fn,name,args", [("_ipc_info_hook", "ipc-info-hook", ("/s",)),
                                          ("_ipc_sender_hook", "ipc-sender-hook", ("/s",))])
def test_the_hooks_run_the_binary_by_name(frozen, fn, name, args):
    exe = os.path.realpath(frozen)
    hooks = getattr(amdx, fn)(*args)
    cmd = next(iter(hooks.values()))[0]["hooks"][0]["command"]
    assert cmd == f"{shlex.join([exe, '__py-c', name, *args])} || true"


def test_the_write_ask_hook_runs_the_binary_by_name(frozen, tmp_path):
    exe = os.path.realpath(frozen)
    cmd = amdx._ipc_write_ask_hook(str(tmp_path))["PreToolUse"][0]["hooks"][0]["command"]
    assert cmd.startswith(shlex.join([exe, "__py-c", "ipc-write-hook", os.path.realpath(tmp_path)]))
    assert " -c " not in cmd


def test_the_codex_and_grok_configs_name_the_binary(frozen, monkeypatch):
    exe = os.path.realpath(frozen)
    mcp = amdx._self_mcp(cfg="/c", run="/r", name="n", notices=None)
    toml = amdx._codex_cell_config_toml(4000, None, mcp)
    assert f'command = {json.dumps(exe)}\nargs = ["grok-mesh-mcp"]\n' in toml
    assert f'command = {json.dumps(exe)}\nargs = ["grok-mesh-mcp"]\n' in amdx._grok_config_toml(mcp)
    srv = amdx.cstream_mcp_config(mcp)["mcpServers"][amdx.GROK_MESH_MCP_NAME]
    assert (srv["command"], srv["args"]) == (exe, ["grok-mesh-mcp"])
    monkeypatch.delattr(sys, "frozen")
    mcp = amdx._self_mcp(cfg="/c", run="/r", name="n", notices=None)
    me = os.path.realpath(amdx.__file__)
    assert f'args = ["-I", {json.dumps(me)}, "grok-mesh-mcp"]\n' in amdx._codex_cell_config_toml(4000, None, mcp)
    # a hand-made {python, cli} dict (older callers, tests) keeps today's form
    assert amdx._mcp_args({"python": "p", "cli": "c"}, "x") == ["-I", "c", "x"]


def test_the_agent_host_and_consent_launches_run_the_binary(frozen):
    exe = os.path.realpath(frozen)
    cell = {"name": "bob", "mesh_id": "msh_x"}
    assert amdx._agent_host_launch_argv(cell, 7, {})[:4] == [exe, "launch", "--cell", "bob"]
    assert amdx._agent_host_claim_argv(cell, 7, {})[:3] == [exe, "launch", "--new-cell"]
    argv = amdx._ahp_consent_launch_argv({"name": "bob"}, {})
    assert argv[:4] == [exe, "launch", "--cell", "bob"]


# ---- `__py-c`: the hooks' sources, by name ----------------------------------------------------------------------
def test_py_c_runs_the_named_source_like_python_c(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX", "XDG_", "CLAUDE"))}
    env["HOME"] = str(tmp_path)
    d = tmp_path / "sender"
    d.mkdir()
    a = subprocess.run([sys.executable, "-I", str(CLI_FILE), "__py-c", "ipc-info-hook", str(d)], env=env,
                       capture_output=True, text=True, timeout=60, input="{}")
    b = subprocess.run([sys.executable, "-I", "-c", amdx._IPC_INFO_HOOK_PY, str(d)], env=env,
                       capture_output=True, text=True, timeout=60, input="{}")
    assert (a.returncode, a.stdout) == (b.returncode, b.stdout) == (0, "")
    bad = subprocess.run([sys.executable, "-I", str(CLI_FILE), "__py-c", "nope"], env=env, capture_output=True,
                         timeout=60)
    assert bad.returncode == 2


def test_the_hidden_commands_are_not_in_the_help():
    r = subprocess.run([sys.executable, "-I", str(CLI_FILE), "--help"], capture_output=True, text=True, timeout=60,
                       env={k: v for k, v in os.environ.items() if not k.startswith(("A4SX", "XDG_"))})
    assert "__py-c" not in r.stdout and "__ipc-proxy" not in r.stdout


# ---- plan A: no re-exec when frozen ---------------------------------------------------------------------------------
def test_a_frozen_mac_never_reexecs_under_the_runtime(frozen, monkeypatch, tmp_path):
    py = tmp_path / "rt" / "python3"
    py.parent.mkdir()
    py.write_text("#!/bin/sh\n")
    py.chmod(0o755)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(amdx, "_runtime_python", lambda *a, **k: str(py))
    monkeypatch.setattr(amdx.os, "execv", lambda *a: (_ for _ in ()).throw(AssertionError("re-exec")))
    amdx._runtime_reexec()


# ---- the release manifest stays as it is; the binaries file is separate -------------------------------------------
SHA = "ab" * 32


def _man(extra=None):
    m = {"version": "0.59.191", "files": {"amdx.py": "1" * 64, "ipc_proxy.py": "2" * 64}, "ipc_proxy_sha": "2" * 64,
         "issued_at": "2026-12-18T10:00:00Z", "key_id": "k1", "alg": "RS256"}
    m.update(extra or {})
    return amdx.release_manifest_canonical(m)


def test_the_release_manifest_takes_no_binaries_field():
    """The release manifest stays byte-for-byte today's format (CLIs before 0.59.192 refuse an unknown
    field, so `binaries` lives in its own signed file)."""
    assert amdx.release_manifest_parse(_man()) is not None
    assert amdx.release_manifest_parse(_man({"binaries": {"linux-x64": {"sha256": SHA, "size": 1}}})) is None


def _bfile(binaries=None, version="0.59.191", **kw):
    b = binaries if binaries is not None else {
        "linux-x64": {"sha256": SHA, "size": 1234, "url_path": f"/cli/{version}/a4sx-linux-x64.tar.gz"}}
    m = {"alg": "RS256", "key_id": "k1", "version": version, "issued_at": "2026-12-18T10:00:00Z",
         "release_manifest_sha256": "c" * 64, "binaries": b}
    m.update(kw)
    return amdx.release_manifest_canonical(m)


def _e(key, sha=SHA, size=1234, v="0.59.191", url=None):
    return {"sha256": sha, "size": size, "url_path": url or f"/cli/{v}/{amdx.bin_name(key)}"}


@pytest.mark.parametrize("b,ok", [
    ({"linux-x64": _e("linux-x64")}, True),
    ({k: _e(k) for k in ("macos-arm64", "macos-x64", "linux-x64", "linux-arm64", "windows-x64")}, True),
    ({}, False), ({"windows-x86": _e("windows-x64")}, False), ({"linux-x64": {"sha256": SHA, "size": 1}}, False),
    ({"linux-x64": _e("linux-x64", url="/cli/0.59.190/a4sx-linux-x64.tar.gz")}, False),
    ({"linux-x64": _e("linux-x64", url="/cli/0.59.191/a4sx-macos-arm64.tar.gz")}, False),
    ({"linux-x64": _e("linux-x64", url="https://evil.test/a4sx-linux-x64.tar.gz")}, False),
    ({"linux-x64": _e("linux-x64", sha=SHA.upper())}, False), ({"linux-x64": _e("linux-x64", size=0)}, False),
    ({"linux-x64": _e("linux-x64", size=True)}, False), ({"linux-x64": _e("linux-x64", size=257 << 20)}, False),
    ({"linux-x64": dict(_e("linux-x64"), extra=1)}, False)])
def test_the_binaries_file_shape(b, ok):
    assert (amdx.binaries_parse(_bfile(b)) is not None) is ok


def test_the_binaries_file_needs_exactly_its_fields():
    assert amdx.binaries_parse(_bfile()) is not None
    assert amdx.binaries_parse(_bfile(files={})) is None
    assert amdx.binaries_parse(_bfile(release_manifest_sha256="x")) is None
    assert amdx.binaries_parse(_bfile()[:-1] + b" }") is None   # not canonical


@pytest.mark.parametrize("plat,mach,want", [
    ("linux", "x86_64", "linux-x64"), ("linux", "aarch64", "linux-arm64"), ("darwin", "arm64", "macos-arm64"),
    ("darwin", "x86_64", "macos-x64"), ("win32", "AMD64", "windows-x64"), ("linux", "riscv64", None)])
def test_bin_key(monkeypatch, plat, mach, want):
    import platform
    monkeypatch.setattr(sys, "platform", plat)
    monkeypatch.setattr(amdx, "pf_win", lambda: plat == "win32")
    monkeypatch.setattr(platform, "machine", lambda: mach)
    assert amdx._bin_key() == want


# ---- the swap -------------------------------------------------------------------------------------------------------
def test_posix_swap_is_one_rename_keeping_the_mode(frozen):
    frozen.chmod(0o750)
    amdx._bin_swap(str(frozen), b"NEW", win=False)
    assert frozen.read_bytes() == b"NEW" and (frozen.stat().st_mode & 0o777) == 0o750
    assert sorted(os.listdir(frozen.parent)) == ["a4sx"]


def test_windows_swap_renames_the_running_exe_aside(tmp_path):
    exe = tmp_path / "a4sx.exe"
    exe.write_bytes(b"V1")
    amdx._bin_swap(str(exe), b"V2", win=True)
    assert exe.read_bytes() == b"V2" and (tmp_path / "a4sx.exe.old").read_bytes() == b"V1"
    amdx._bin_swap(str(exe), b"V3", win=True)   # the older .old goes first
    assert exe.read_bytes() == b"V3" and (tmp_path / "a4sx.exe.old").read_bytes() == b"V2"
    assert sorted(os.listdir(tmp_path)) == ["a4sx.exe", "a4sx.exe.old"]


def test_windows_swap_with_an_old_exe_still_running(tmp_path, monkeypatch):
    exe = tmp_path / "a4sx.exe"
    exe.write_bytes(b"V2")
    (tmp_path / "a4sx.exe.old").write_bytes(b"V1")
    real = os.unlink

    def unlink(p, *a, **k):
        if str(p).endswith("a4sx.exe.old"):
            raise PermissionError(13, "in use")   # Windows: a running exe can't be deleted
        return real(p, *a, **k)
    monkeypatch.setattr(amdx.os, "unlink", unlink)
    amdx._bin_swap(str(exe), b"V3", win=True)
    names = sorted(os.listdir(tmp_path))
    assert exe.read_bytes() == b"V3" and (tmp_path / "a4sx.exe.old").read_bytes() == b"V1"
    extra = [n for n in names if n not in ("a4sx.exe", "a4sx.exe.old")]
    assert len(extra) == 1 and re.fullmatch(r"a4sx\.exe\.[0-9a-f]{8}\.old", extra[0])
    assert (tmp_path / extra[0]).read_bytes() == b"V2"


def test_windows_swap_puts_the_old_exe_back_when_the_new_one_cant_go_in(tmp_path, monkeypatch):
    exe = tmp_path / "a4sx.exe"
    exe.write_bytes(b"V1")
    real = os.rename

    def rename(a, b):
        if str(a).endswith(".new"):
            raise PermissionError(13, "denied")
        return real(a, b)
    monkeypatch.setattr(amdx.os, "rename", rename)
    with pytest.raises(OSError):
        amdx._bin_swap(str(exe), b"V2", win=True)
    assert exe.read_bytes() == b"V1" and sorted(os.listdir(tmp_path)) == ["a4sx.exe"]


def test_cleanup_removes_the_renamed_exes_only(tmp_path, monkeypatch):
    exe = tmp_path / "a4sx.exe"
    for n in ("a4sx.exe", "a4sx.exe.old", "a4sx.exe.0123abcd.old", "other.old", "a4sx.exe.part"):
        (tmp_path / n).write_bytes(b"x")
    amdx._bin_cleanup(str(exe))
    assert sorted(os.listdir(tmp_path)) == ["a4sx.exe", "a4sx.exe.part", "other.old"]


def _win_onedir(tmp_path, monkeypatch, *folders, mine="_a4sx-0.59.191-aaaaaaaa", age=2 * 3600):
    """A packed Windows a4sx that runs from `mine`, with other contents folders beside it, each `age` seconds old."""
    exe = tmp_path / "a4sx.exe"
    exe.write_bytes(b"x")
    for n in (mine, *folders):
        (tmp_path / n / "lib").mkdir(parents=True)
        for f in ("python312.dll", "python3.dll", "late.pyd", "lib/late.txt"):
            (tmp_path / n / f).write_bytes(b"x")
        t = time.time() - age
        os.utime(tmp_path / n, (t, t))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / mine), raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._bin_is_onedir()
    return mine


def _tree(p):
    return sorted(str(x.relative_to(p)) for x in p.rglob("*"))


def test_cleanup_on_windows_onedir_removes_unused_contents_folders(tmp_path, monkeypatch):
    old, busy = "_a4sx-0.59.190-bbbbbbbb", "_a4sx-0.59.189-cccccccc"
    trash, trash_busy = ".a4sx-trash-0123456789ab", ".a4sx-trash-ba9876543210"
    mine = _win_onedir(tmp_path, monkeypatch, old, busy, trash, trash_busy, "_a4sx-notours", ".a4sx-trash-mine")
    before = _tree(tmp_path / busy)
    real = os.unlink

    def unlink(p, *a, **k):
        if os.path.basename(os.path.dirname(str(p))) in (busy, trash_busy) and str(p).endswith("python312.dll"):
            raise PermissionError(13, "in use")   # Windows: a process still has it loaded
        return real(p, *a, **k)
    monkeypatch.setattr(amdx.os, "unlink", unlink)
    amdx._bin_cleanup()
    assert sorted(os.listdir(tmp_path)) == sorted(["a4sx.exe", mine, busy, trash_busy, "_a4sx-notours",
                                                   ".a4sx-trash-mine"])
    assert _tree(tmp_path / busy) == _tree(tmp_path / trash_busy) == before   # not one file is missing


def test_cleanup_on_windows_leaves_a_folder_an_update_may_just_have_made(tmp_path, monkeypatch):
    new = "_a4sx-0.59.192-dddddddd"
    mine = _win_onedir(tmp_path, monkeypatch, new, age=60)
    amdx._bin_cleanup()
    assert sorted(os.listdir(tmp_path)) == sorted(["a4sx.exe", mine, new]) and (tmp_path / new / "python312.dll").exists()


@pytest.mark.parametrize("case", ["no dll", "two dlls", "dll is a folder", "unreadable"])
def test_cleanup_on_windows_keeps_what_it_cannot_judge(tmp_path, monkeypatch, case):
    old = "_a4sx-0.59.190-bbbbbbbb"
    _win_onedir(tmp_path, monkeypatch, old)
    dll = tmp_path / old / "python312.dll"
    if case == "no dll":
        dll.unlink()
    elif case == "two dlls":
        (tmp_path / old / "python311.dll").write_bytes(b"x")
    elif case == "dll is a folder":
        dll.unlink()
        dll.mkdir()
    else:
        real = os.listdir

        def listdir(p="."):
            if str(p).endswith(old):
                raise PermissionError(13, "no")
            return real(p)
        monkeypatch.setattr(amdx.os, "listdir", listdir)
    t = time.time() - 7200
    os.utime(tmp_path / old, (t, t))
    before = _tree(tmp_path / old)
    amdx._bin_cleanup()
    assert _tree(tmp_path / old) == before


def test_cleanup_on_windows_finishes_what_it_set_aside(tmp_path, monkeypatch):
    trash = ".a4sx-trash-0123456789ab"
    mine = _win_onedir(tmp_path, monkeypatch, trash)
    (tmp_path / trash / "python312.dll").unlink()   # the DLL went first, the rest was in use for a moment
    amdx._bin_cleanup()
    assert sorted(os.listdir(tmp_path)) == sorted(["a4sx.exe", mine])


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own rules about files in use and junctions")
def test_cleanup_on_windows_with_a_real_program_in_the_old_folder_and_a_junction(tmp_path, monkeypatch):
    import _winapi
    import glob
    import shutil
    python = sys.executable   # _win_onedir puts the stand-in a4sx there
    old, idle, link = "_a4sx-0.59.190-bbbbbbbb", "_a4sx-0.59.188-eeeeeeee", "_a4sx-0.59.187-ffffffff"
    app, other = tmp_path / "app", tmp_path / "elsewhere"
    app.mkdir()
    mine = _win_onedir(app, monkeypatch, old, idle)
    src = [p for p in glob.glob(os.path.join(sys.base_prefix, "python3*.dll")) if not p.endswith("python3.dll")][0]
    (app / old / "python312.dll").unlink()
    dll = app / old / os.path.basename(src)
    shutil.copyfile(src, dll)
    (other / "lib").mkdir(parents=True)
    (other / "python312.dll").write_bytes(b"x")
    _winapi.CreateJunction(str(other), str(app / link))
    t = time.time() - 7200
    for p in (app / old, other):
        os.utime(p, (t, t))
    before = _tree(app / old)
    prog = subprocess.Popen([python, "-I", "-c", "import ctypes, sys; ctypes.WinDLL(sys.argv[1]); print('up', "
                             "flush=True); sys.stdin.readline()", str(dll)], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
    try:
        assert prog.stdout.readline().strip() == "up"
        amdx._bin_cleanup()
        assert _tree(app / old) == before                          # in use: whole
        assert not (app / idle).exists()                           # nobody used it
        assert _tree(other) == ["lib", "python312.dll"]            # a junction is never followed
        assert os.path.lexists(app / link)
    finally:
        prog.communicate("\n", timeout=30)
    os.utime(app / old, (t, t))
    amdx._bin_cleanup()
    assert sorted(os.listdir(app)) == sorted(["a4sx.exe", mine, link])   # gone once the program has ended


def test_cleanup_off_windows_leaves_contents_folders(tmp_path, monkeypatch):
    exe = tmp_path / "a4sx"
    exe.write_bytes(b"x")
    for n in ("_a4sx-0.59.191-aaaaaaaa", "_a4sx-0.59.190-bbbbbbbb"):
        (tmp_path / n).mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / "_a4sx-0.59.191-aaaaaaaa"), raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    amdx._bin_cleanup()
    assert len(os.listdir(tmp_path)) == 3


def _zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, data in entries.items():
            z.writestr(n, data)
    return buf.getvalue()


NEWC = "_a4sx-0.59.192-dddddddd"


def test_onedir_swap_unpacks_the_new_folder_then_swaps_the_exe(tmp_path):
    exe = tmp_path / "a4sx.exe"
    exe.write_bytes(b"V1")
    (tmp_path / "_a4sx-0.59.191-aaaaaaaa").mkdir()
    amdx._bin_swap_dir(str(exe), _zip({"a4sx.exe": b"V2", f"{NEWC}/python312.dll": b"dll",
                                       f"{NEWC}/lib/x.pyd": b"pyd"}), win=True)
    assert exe.read_bytes() == b"V2" and (tmp_path / "a4sx.exe.old").read_bytes() == b"V1"
    assert (tmp_path / NEWC / "lib" / "x.pyd").read_bytes() == b"pyd"
    assert sorted(os.listdir(tmp_path)) == sorted(["a4sx.exe", "a4sx.exe.old", NEWC, "_a4sx-0.59.191-aaaaaaaa"])


@pytest.mark.parametrize("entries", [
    {"a4sx.exe": b"x"},                                                          # no contents folder
    {f"{NEWC}/a.dll": b"x"},                                                     # no exe
    {"a4sx.exe": b"x", f"{NEWC}/a.dll": b"x", "evil.bat": b"x"},                 # another file at the top
    {"a4sx.exe": b"x", f"{NEWC}/a.dll": b"x", "_a4sx-0.59.193-eeeeeeee/b": b"x"},   # two contents folders
    {"a4sx.exe": b"x", f"{NEWC}/../a.dll": b"x"},
    {"a4sx.exe": b"x", "/abs/a.dll": b"x", f"{NEWC}/a": b"x"},
    {"a4sx.exe": b"x", f"{NEWC}\\a.dll": b"x"},
    {"a4sx.exe": b"x", "other/a.dll": b"x"}])
def test_onedir_swap_refuses_a_zip_of_another_shape_and_changes_nothing(tmp_path, entries):
    exe = tmp_path / "a4sx.exe"
    exe.write_bytes(b"V1")
    with pytest.raises(OSError):
        amdx._bin_swap_dir(str(exe), _zip(entries), win=True)
    assert exe.read_bytes() == b"V1" and os.listdir(tmp_path) == ["a4sx.exe"]


def test_onedir_swap_refuses_a_non_zip(tmp_path):
    exe = tmp_path / "a4sx.exe"
    exe.write_bytes(b"V1")
    with pytest.raises(OSError):
        amdx._bin_swap_dir(str(exe), b"not a zip", win=True)
    assert os.listdir(tmp_path) == ["a4sx.exe"]


# ---- macOS / Linux: the packed onedir build (tar.gz) and the install's `current` link ---------------------------
import tarfile  # noqa: E402

B1, B2 = "0.59.191-aaaaaaaa", "0.59.192-bbbbbbbb"


#: a stand-in exe: it answers the probe (`__ipc-proxy mesh-capabilities`) as a4sx does, else prints "new"
NEW_EXE = b"#!/bin/sh\ncase \"$1 $2\" in '__ipc-proxy mesh-capabilities') echo '{\"mesh\": []}' ;; *) echo new ;; esac\n"
BAD_EXE = b"#!/bin/sh\nexit 1\n"   # e.g. a build for a newer glibc or macOS: it doesn't run here


def _tgz(build: str, exe=NEW_EXE, extra=None, link=None) -> bytes:
    """A packed build: a4sx, NOTICE and _a4sx-<build>/ (with a file, and `link` = (name, target) if given)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        def add(name, data=b"", mode=0o644, kind=tarfile.REGTYPE, linkname=""):
            i = tarfile.TarInfo(name)
            i.type, i.mode, i.size, i.linkname = kind, mode, len(data) if kind == tarfile.REGTYPE else 0, linkname
            t.addfile(i, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
        add("a4sx", exe, 0o755)
        add("NOTICE", b"licences\n")
        add(f"_a4sx-{build}", kind=tarfile.DIRTYPE, mode=0o755)
        add(f"_a4sx-{build}/libpython3.12.so", b"lib")
        if link:
            add(f"_a4sx-{build}/{link[0]}", kind=tarfile.SYMTYPE, linkname=link[1])
        for n, d in (extra or {}).items():
            add(n, d)
    return buf.getvalue()


@pytest.fixture
def no_other_a4sx(monkeypatch):
    """An a4sx that runs on this computer keeps old builds (_bin_unused); these tests don't depend on it."""
    monkeypatch.setattr(amdx, "_bin_pids", lambda: [1, os.getpid()])


@pytest.fixture
def app(tmp_path, monkeypatch):
    """The installed layout: <app>/<B1>/{a4sx, NOTICE, _a4sx-B1/}, <app>/current -> B1, bin/a4sx -> app/current/a4sx;
    this process "is" app/B1/a4sx (frozen)."""
    a = tmp_path / "share" / "a4sx" / "app"
    (a / B1 / f"_a4sx-{B1}").mkdir(parents=True)
    exe = a / B1 / "a4sx"
    exe.write_bytes(b"#!/bin/sh\necho old\n")
    exe.chmod(0o755)
    (a / "current").symlink_to(B1)
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "a4sx").symlink_to(a / "current" / "a4sx")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_bin_pids", lambda: [1, os.getpid()])   # as no_other_a4sx (also used by other files)
    return a


def test_self_path_names_the_stable_current_link(app):
    assert amdx._self_path() == str(app / "current" / "a4sx")
    assert amdx._self_cmd() == [str(app / "current" / "a4sx")]
    assert amdx._ipc_proxy_argv(os.path.realpath(app / B1 / "a4sx")) == [os.path.realpath(app / B1 / "a4sx"),
                                                                         "__ipc-proxy"]
    assert amdx._cca_commands()["watch"] == f'"{app / "current" / "a4sx"}" cc-plugin watch'


def test_tar_swap_switches_current_and_keeps_the_running_build(app):
    amdx._bin_swap_tar(amdx._self_path(), _tgz(B2))
    assert os.readlink(app / "current") == B2
    assert (app / B2 / "a4sx").read_bytes() == NEW_EXE and os.access(app / B2 / "a4sx", os.X_OK)
    assert (app / B2 / f"_a4sx-{B2}" / "libpython3.12.so").read_bytes() == b"lib"
    assert sorted(os.listdir(app)) == sorted([B1, B2, "current"])   # B1 runs: it stays until the next update
    out = subprocess.run([str(app.parent.parent.parent / "bin" / "a4sx")], capture_output=True, text=True)
    assert out.stdout == "new\n"


def _age(p, s=7200):
    t = time.time() - s
    os.utime(p, (t, t))


def test_tar_swap_prunes_builds_older_than_the_previous_one(app):
    """Review S3: the new build, the previous one (`current` before) and the running one stay; older builds go, and
    leftovers (.stage.*, .old.*) only once they are an hour old (another update may still be filling one)."""
    for old in ("0.59.189-cccccccc", "0.59.190-dddddddd", ".stage.0123456789ab", ".old.0.59.188-eeeeeeee.12345678"):
        (app / old).mkdir()
    _age(app / ".old.0.59.188-eeeeeeee.12345678")
    (app / ".stage.fedcba987654").mkdir()
    _age(app / ".stage.fedcba987654")
    theirs = ["not-a-build", ".old.x.12345678", ".old.photos", ".stage.play", ".stage.0123456789abc"]
    for n in theirs:
        (app / n).mkdir()
        _age(app / n)
    (app / ".stage.aB3xY9").mkdir()   # install.sh's
    _age(app / ".stage.aB3xY9")
    amdx._bin_swap_tar(amdx._self_path(), _tgz(B2))
    assert sorted(os.listdir(app)) == sorted([B1, B2, "current", ".stage.0123456789ab", *theirs])


def test_the_previous_build_survives_the_next_update(app, monkeypatch):
    """Running from B1, update to B2 (current: B2), then a process of B2 updates to B3: B1, the build before the
    previous one, goes; B2 (previous, still running) stays."""
    amdx._bin_swap_tar(amdx._self_path(), _tgz(B2))
    monkeypatch.setattr(sys, "executable", str(app / B2 / "a4sx"))
    B3 = "0.59.193-cccccccc"
    amdx._bin_swap_tar(amdx._self_path(), _tgz(B3))
    assert os.readlink(app / "current") == B3 and sorted(os.listdir(app)) == sorted([B2, B3, "current"])


def test_tar_swap_never_reuses_a_build_folder_unverified(app):
    """Review S4: a folder already named like the new build (tampered, or a half-written one) is set aside; the
    verified stage takes its place."""
    (app / B2).mkdir()
    (app / B2 / "a4sx").write_bytes(b"#!/bin/sh\necho tampered\n")
    amdx._bin_swap_tar(amdx._self_path(), _tgz(B2))
    assert os.readlink(app / "current") == B2 and (app / B2 / "a4sx").read_bytes() == NEW_EXE
    aside = [n for n in os.listdir(app) if n.startswith(f".old.{B2}.")]
    assert len(aside) == 1 and (app / aside[0] / "a4sx").read_bytes() == b"#!/bin/sh\necho tampered\n"


def test_tar_swap_of_the_running_builds_name_replaces_it_verified(app):
    amdx._bin_swap_tar(amdx._self_path(), _tgz(B1))
    assert os.readlink(app / "current") == B1 and (app / B1 / "a4sx").read_bytes() == NEW_EXE


def test_tar_swap_probes_the_new_build_before_switching(app):
    """Review S1: a build that doesn't run here is never switched to; the folder it made goes, the old one stays."""
    with pytest.raises(amdx.BinBuildError) as e:
        amdx._bin_swap_tar(amdx._self_path(), _tgz(B2, exe=BAD_EXE))
    assert e.value.code == "probe"
    assert os.readlink(app / "current") == B1 and sorted(os.listdir(app)) == sorted([B1, "current"])


def test_new_build_folders_are_never_group_writable(app):
    """Review S2: with umask 002 the unpacked folders still come out 0755 (files as packed, never g/o-writable)."""
    old = os.umask(0o002)
    try:
        amdx._bin_swap_tar(amdx._self_path(), _tgz(B2))
    finally:
        os.umask(old)
    for d, dirs, files in os.walk(app / B2):
        assert stat_mode(d) == 0o755, d
        for f in files:
            assert stat_mode(os.path.join(d, f)) & 0o022 == 0, f
    assert stat_mode(app / B2 / "a4sx") == 0o755


def stat_mode(p):
    return os.lstat(p).st_mode & 0o7777


def test_tar_swap_takes_links_inside_the_build(app):
    amdx._bin_swap_tar(amdx._self_path(), _tgz(B2, link=("Python", "libpython3.12.so")))
    assert os.readlink(app / B2 / f"_a4sx-{B2}" / "Python") == "libpython3.12.so"


@pytest.mark.parametrize("kw", [
    {"extra": {"evil.sh": b"x"}}, {"extra": {f"_a4sx-{B1}/x": b"x"}}, {"link": ("out", "../../../etc/passwd")},
    {"link": ("abs", "/etc/passwd")}, {"extra": {f"_a4sx-{B2}/../escape": b"x"}}, {"exe": b"x", "extra": {}}])
def test_tar_swap_refuses_another_shape_and_changes_nothing(app, kw):
    body = _tgz(B2, **kw)
    if kw.get("exe") == b"x":   # an exe that isn't executable
        buf = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(body)) as src, tarfile.open(fileobj=buf, mode="w:gz") as dst:
            for m in src.getmembers():
                if m.name == "a4sx":
                    m.mode = 0o644
                dst.addfile(m, src.extractfile(m) if m.isfile() else None)
        body = buf.getvalue()
    with pytest.raises(OSError):
        amdx._bin_swap_tar(amdx._self_path(), body)
    assert os.readlink(app / "current") == B1 and sorted(os.listdir(app)) == sorted([B1, "current"])


def test_tar_swap_refuses_a_non_tar(app):
    with pytest.raises(OSError):
        amdx._bin_swap_tar(amdx._self_path(), b"not a tar")
    assert sorted(os.listdir(app)) == sorted([B1, "current"])


def test_tar_swap_by_hand_unpacked_folder(tmp_path, monkeypatch, no_other_a4sx):
    """No `current` link (a folder unpacked by hand): the new contents folder beside the exe, then one rename each;
    at a later start the contents folders older than the previous one go (NIT: POSIX cleanup)."""
    d = tmp_path / "a4sx-dir"
    (d / f"_a4sx-{B1}").mkdir(parents=True)
    exe = d / "a4sx"
    exe.write_bytes(b"old")
    exe.chmod(0o755)
    (d / "NOTICE").write_bytes(b"old notice")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    amdx._bin_swap_tar(str(exe), _tgz(B2))
    assert exe.read_bytes() == NEW_EXE and (d / "NOTICE").read_bytes() == b"licences\n"
    assert sorted(os.listdir(d)) == sorted(["a4sx", "NOTICE", f"_a4sx-{B1}", f"_a4sx-{B2}"])
    # a later start of B2, after one more update had left B1 beside it, older than it: B0 (older still) goes
    (d / "_a4sx-0.59.190-0000aaaa").mkdir()
    _age(d / "_a4sx-0.59.190-0000aaaa", 9000)
    _age(d / f"_a4sx-{B1}", 3000)
    monkeypatch.setattr(sys, "_MEIPASS", str(d / f"_a4sx-{B2}"), raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    amdx._bin_cleanup()
    assert (d / "_a4sx-0.59.190-0000aaaa").is_dir()   # put here just now: an update beside this start may need it
    monkeypatch.setattr(amdx, "BIN_LEFTOVER_AGE_S", -1)
    amdx._bin_cleanup()
    assert sorted(os.listdir(d)) == sorted(["a4sx", "NOTICE", f"_a4sx-{B1}", f"_a4sx-{B2}"])


# ---- `update` of a frozen a4sx: release manifest + binaries file, both signed ------------------------------------
pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

KID = "a4sx-cli-release-unit"
NEWV = "0.59.192"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(k, test=False) -> dict:
    pub = k.public_key().public_numbers()
    i2b = lambda i: _b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))  # noqa: E731
    return {"kty": "RSA", "alg": "RS256", "n": i2b(pub.n), "e": i2b(pub.e), "test": test}


def _sign(k, prefix: bytes, raw: bytes) -> bytes:
    return (_b64u(k.sign(prefix + raw, padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _release(version=NEWV) -> bytes:
    return amdx.release_manifest_canonical({
        "version": version, "files": {"amdx.py": "1" * 64, "ipc_proxy.py": "2" * 64}, "ipc_proxy_sha": "2" * 64,
        "issued_at": _now(), "key_id": KID, "alg": "RS256"})


def _binaries(rel: bytes, pins: dict, version=NEWV, bind=None) -> bytes:
    return amdx.release_manifest_canonical({
        "alg": "RS256", "key_id": KID, "version": version, "issued_at": _now(),
        "release_manifest_sha256": bind or hashlib.sha256(rel).hexdigest(),
        "binaries": {k: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b),
                         "url_path": f"/cli/{version}/{amdx.bin_name(k)}"} for k, b in pins.items()}})


class Srv:
    def __init__(self, files: dict, header_sha=None):
        self.files, self.header_sha, self.calls = files, header_sha, []

    def http(self, method, host, path, raw=False, resp_headers=None, max_bytes=None, **kw):
        self.calls.append(path)
        if path == "/cli/version":
            return 200, json.dumps({"cli": NEWV}).encode()
        body = self.files.get(path)
        if body is None:
            return 404, b'{"error":"not_found"}'
        if resp_headers is not None:
            resp_headers["x-a4sx-sha256"] = self.header_sha or hashlib.sha256(body).hexdigest()
        return 200, body if max_bytes is None else body[:max_bytes + 1]


NEW_TGZ = _tgz(B2)


@pytest.fixture
def upd(app, monkeypatch, key):
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key)})
    monkeypatch.setattr(amdx, "__version__", "0.59.191")
    monkeypatch.setattr(amdx, "_bin_key", lambda: "linux-x64")
    for f in ("_update_ipc_sibling", "_runtime_update", "_win_launcher_fix", "_win_sh_launchers_ensure"):
        monkeypatch.setattr(amdx, f, lambda *a, **k: (_ for _ in ()).throw(AssertionError(f"{f} when frozen")))

    def setup(new=NEW_TGZ, key_name="linux-x64", served=None, rel=None, bins=None, rel_sig=None, bin_sig=None,
              header_sha=None, extra=None):
        rel = rel if rel is not None else _release()
        bins = bins if bins is not None else _binaries(rel, {key_name: new})
        files = {f"/cli/{NEWV}/release.json": rel, f"/cli/{NEWV}/binaries.json": bins,
                 f"/cli/{NEWV}/release.json.sig": rel_sig if rel_sig is not None else _sign(
                     key, amdx.RELEASE_SIG_DOMAIN, rel),
                 f"/cli/{NEWV}/binaries.json.sig": bin_sig if bin_sig is not None else _sign(
                     key, amdx.BINARIES_SIG_DOMAIN, bins),
                 f"/cli/{NEWV}/{amdx.bin_name(key_name)}": served if served is not None else new, **(extra or {})}
        s = Srv({k: v for k, v in files.items() if v != b"-"}, header_sha)
        monkeypatch.setattr(amdx, "_http", s.http)
        return s
    return setup


def _args(**kw):
    return types.SimpleNamespace(base="collector.test", pin_version=None, allow_downgrade=False, **kw)


def _untouched(app):
    return os.readlink(app / "current") == B1 and sorted(os.listdir(app)) == sorted([B1, "current"])


def _refused(why):
    return f"a4sx: update refused ({why}). Nothing was changed: a4sx 0.59.191 stays installed."


def test_frozen_update_switches_the_install_to_the_new_build(upd, app, capsys):
    s = upd()
    assert amdx.cmd_update(_args()) == 0
    assert os.readlink(app / "current") == B2 and (app / B2 / "a4sx").read_bytes() == NEW_EXE
    out = capsys.readouterr()
    assert f"release check passed: {NEWV} matches the release manifest signed with the release key {KID}." in out.err
    assert out.out == (f"a4sx updated: 0.59.191 -> {NEWV}  ({app / 'current' / 'a4sx'})\n"
                       "Running cells keep the previous version until they restart.\n"
                       "To go back: a4sx update --version 0.59.191 --allow-downgrade\n")
    assert s.calls[1:] == [f"/cli/{NEWV}/release.json", f"/cli/{NEWV}/release.json.sig", f"/cli/{NEWV}/binaries.json",
                           f"/cli/{NEWV}/binaries.json.sig", f"/cli/{NEWV}/a4sx-linux-x64.tar.gz"]


def test_frozen_update_never_writes_into_the_bundle(upd, app, monkeypatch, tmp_path):
    """The main risk of a frozen update: __file__ is inside PyInstaller's bundle, never the install."""
    bundle = tmp_path / "_MEI1234"
    bundle.mkdir()
    (bundle / "amdx.py").write_bytes(b"bundle")
    monkeypatch.setattr(amdx, "__file__", str(bundle / "amdx.py"))
    upd()
    amdx.cmd_update(_args())
    assert (bundle / "amdx.py").read_bytes() == b"bundle" and os.readlink(app / "current") == B2


def _refusal(upd, app, **kw):
    upd(**kw)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(_args())
    assert _untouched(app)
    return str(e.value)


def test_the_binding_to_the_verified_release_manifest_is_required(upd, app):
    """A binaries file bound to another release manifest is refused (nothing changes)."""
    rel = _release()
    msg = _refusal(upd, app, rel=rel, bins=_binaries(rel, {"linux-x64": NEW_TGZ}, bind="d" * 64))
    assert msg == _refused("the downloaded binaries.json doesn't match its signed release manifest")


@pytest.mark.parametrize("case,why", [
    ("unsigned_release", "no signed release manifest was served for it"),
    ("unsigned_binaries", "no signed release manifest was served for it"),
    ("bad_binaries_sig", "the signature on its release manifest is not valid"),
    ("release_prefix_on_binaries", "the signature on its release manifest is not valid"),
    ("binaries_sig_on_release", "the signature on its release manifest is not valid"),
    ("other_version", "the downloaded a4sx is 0.59.193, but its signed release manifest names 0.59.192"),
    ("bytes", "the downloaded a4sx-linux-x64.tar.gz doesn't match its signed release manifest"),
    ("size", "the downloaded a4sx-linux-x64.tar.gz doesn't match its signed release manifest"),
    ("header", "the downloaded a4sx-linux-x64.tar.gz doesn't match its signed release manifest")])
def test_frozen_update_refuses_anything_unverified(upd, app, key, other_key, case, why):
    """Never an unverified binary, unlike the script's warn-only update."""
    rel = _release()
    bins = _binaries(rel, {"linux-x64": NEW_TGZ})
    kw = {"rel": rel, "bins": bins}
    if case == "unsigned_release":
        kw["rel_sig"] = b"-"
    elif case == "unsigned_binaries":
        kw["bin_sig"] = b"-"
    elif case == "bad_binaries_sig":
        kw["bin_sig"] = _sign(other_key, amdx.BINARIES_SIG_DOMAIN, bins)
    elif case == "release_prefix_on_binaries":   # domain separation: the right key, the release manifest's prefix
        kw["bin_sig"] = _sign(key, amdx.RELEASE_SIG_DOMAIN, bins)
    elif case == "binaries_sig_on_release":
        kw["rel_sig"] = _sign(key, amdx.BINARIES_SIG_DOMAIN, rel)
    elif case == "other_version":
        kw["bins"] = _binaries(rel, {"linux-x64": NEW_TGZ}, version="0.59.193")
        kw["extra"] = {"/cli/0.59.193/a4sx-linux-x64.tar.gz": NEW_TGZ}
    elif case == "bytes":
        kw["served"] = NEW_TGZ[:-1] + bytes([NEW_TGZ[-1] ^ 1])
    elif case == "size":
        kw["served"] = NEW_TGZ + b"x"
    elif case == "header":
        kw["header_sha"] = "f" * 64
    assert _refusal(upd, app, **kw) == _refused(why)


def test_frozen_update_refuses_a_test_key(upd, app, monkeypatch, key):
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key, test=True)})
    assert _refusal(upd, app) == _refused(f"its release manifest is signed with the TEST key {KID}, not a release key")


def test_frozen_update_without_a_binary_for_this_machine(upd, app):
    rel = _release()
    msg = _refusal(upd, app, rel=rel, bins=_binaries(rel, {"macos-arm64": NEW_TGZ}), key_name="macos-arm64")
    assert msg == (f"a4sx: update failed: collector.test doesn't offer a4sx {NEWV}. Nothing was changed: "
                   "a4sx 0.59.191 stays installed.")


def test_frozen_update_on_windows_onedir(upd, app, monkeypatch, tmp_path):
    """Windows mocked (kept compiling and tested; no Windows binary ships): the zip, its contents folder beside the
    exe, the running exe renamed aside."""
    d = tmp_path / "win"
    d.mkdir()
    exe = d / "a4sx.exe"
    exe.write_bytes(b"OLD-BINARY")
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_bin_key", lambda: "windows-x64")
    z = _zip({"a4sx.exe": b"V2", f"{NEWC}/python312.dll": b"dll"})
    upd(new=z, key_name="windows-x64")
    assert amdx.cmd_update(_args()) == 0
    assert exe.read_bytes() == b"V2" and (d / "a4sx.exe.old").read_bytes() == b"OLD-BINARY"
    assert (d / NEWC / "python312.dll").read_bytes() == b"dll"


# ---- domain separation: a release manifest's signature never verifies as a binaries file's, and back --------------
def test_domain_separation_in_the_cli(key):
    rel = _release()
    bins = _binaries(rel, {"linux-x64": NEW_TGZ})
    keys = {KID: _jwk(key)}
    good = amdx.release_check_binaries(rel, _sign(key, amdx.RELEASE_SIG_DOMAIN, rel), bins,
                                       _sign(key, amdx.BINARIES_SIG_DOMAIN, bins), NEW_TGZ, "linux-x64",
                                       current="0.59.191", keys=keys)
    assert good[0] == "ok"
    # the binaries file's signature never passes as the release manifest's (and the same bytes signed with the
    # release prefix never pass as a binaries file's)
    assert amdx.release_check_manifest(rel, _sign(key, amdx.BINARIES_SIG_DOMAIN, rel), keys=keys)[0] == \
        "bad_signature"
    assert amdx.release_check_binaries(rel, _sign(key, amdx.RELEASE_SIG_DOMAIN, rel), bins,
                                       _sign(key, amdx.RELEASE_SIG_DOMAIN, bins), NEW_TGZ, "linux-x64",
                                       current="0.59.191", keys=keys)[0] == "bad_signature"
    assert amdx.RELEASE_SIG_DOMAIN == b"a4sx-cli-release/v1\n" and amdx.BINARIES_SIG_DOMAIN == b"a4sx-cli-binaries/v1\n"


SIGNER = load_python_module(ROOT / "tools" / "cli_release_sign.py", "cli_release_sign_binfrozen", cache=False)


def _pem(k) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


@pytest.mark.parametrize("kind", ["release", "binaries"])
def test_the_signer_signs_each_kind_under_its_own_prefix_only(key, tmp_path, kind):
    rel = _release()
    bins = _binaries(rel, {"linux-x64": NEW_TGZ})
    raw = rel if kind == "release" else bins
    f = tmp_path / ("a4sx-cli-release.json" if kind == "release" else "a4sx-cli-binaries.json")
    f.write_bytes(raw)
    kf = tmp_path / "k.pem"
    kf.write_bytes(_pem(key))
    kf.chmod(0o600)
    pub = tmp_path / "pub.json"
    pub.write_text(json.dumps(dict(_jwk(key), key_id=KID)))
    argv = [str(f), "--release-tag", f"v{NEWV}", "--pubkey", str(pub), "--key-file", str(kf)]
    assert SIGNER.main(argv + (["--kind", "binaries"] if kind == "binaries" else []),
                       env={"A4SX_RELEASE_SIGN": "1"}) == 0
    sig = (tmp_path / (f.name + ".sig")).read_bytes()
    keys = {KID: _jwk(key)}
    if kind == "release":
        assert amdx.release_check_manifest(rel, sig, keys=keys)[0] == "ok"
        assert amdx.release_check_binaries(rel, sig, bins, sig, NEW_TGZ, "linux-x64", current="0.59.191",
                                           keys=keys)[0] == "bad_signature"
    else:
        rsig = _sign(key, amdx.RELEASE_SIG_DOMAIN, rel)
        assert amdx.release_check_binaries(rel, rsig, bins, sig, NEW_TGZ, "linux-x64", current="0.59.191",
                                           keys=keys)[0] == "ok"
        assert amdx.release_check_manifest(bins, sig, keys=keys)[0] != "ok"
        assert amdx.release_check_manifest(rel, sig, keys=keys)[0] == "bad_signature"
    assert SIGNER.SIG_DOMAIN == amdx.RELEASE_SIG_DOMAIN and SIGNER.BINARIES_SIG_DOMAIN == amdx.BINARIES_SIG_DOMAIN


def test_the_signer_refuses_a_file_of_the_other_kind(key, tmp_path):
    rel = _release()
    bins = _binaries(rel, {"linux-x64": NEW_TGZ})
    for raw, kind in ((rel, "binaries"), (bins, "release")):
        f = tmp_path / "m.json"
        f.write_bytes(raw)
        with pytest.raises(SystemExit, match="refused"):
            SIGNER.main([str(f), "--release-tag", f"v{NEWV}", "--pubkey", "x", "--kind", kind],
                        env={"A4SX_RELEASE_SIGN": "1"})


def test_the_signer_keeps_parsing_the_release_manifest_as_today():
    assert "binaries" not in SIGNER.FIELDS and SIGNER.parse_manifest(_man({"binaries": {}})) is None
    assert SIGNER.parse_binaries(_bfile()) is not None and SIGNER.parse_binaries(_man()) is None


TOOL = load_python_module(ROOT / "tools" / "cli_binaries_manifest.py", "cli_binaries_manifest_t", cache=False)
import build_binary_pins as pins  # noqa: E402  (tools/ is on the path since TOOL)


def _record(archive, key):
    """The build record tools/build_binary.py writes beside `archive`."""
    pins.write_record(archive, base=pins.base(key), packages=pins.packages(key), test_build=False, version=NEWV,
                      commit="a" * 40, dirty=False)


def test_the_binaries_tool_is_deterministic_and_checks(key, tmp_path, monkeypatch):
    rel = _release()
    rf = tmp_path / "a4sx-cli-release.json"
    rf.write_bytes(rel)
    (tmp_path / "a4sx-cli-release.json.sig").write_bytes(_sign(key, amdx.RELEASE_SIG_DOMAIN, rel))
    art = tmp_path / "a4sx-linux-x64.tar.gz"
    art.write_bytes(NEW_TGZ)
    _record(art, "linux-x64")
    out = tmp_path / "a4sx-cli-binaries.json"
    common = ["--release-manifest", str(rf), "--binary", f"linux-x64={art}"]
    monkeypatch.setattr(TOOL, "load_cli", lambda d: amdx)
    monkeypatch.setattr(TOOL, "check_source", lambda *_: None)     # tests/test_build_binary_pins.py
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key)})
    assert TOOL.main(common + ["--key-id", KID, "--issued-at", _now(), "-o", str(out)]) == 0
    raw = out.read_bytes()
    assert TOOL.main(common + ["--key-id", KID, "--issued-at", amdx.binaries_parse(raw)["issued_at"],
                               "-o", str(tmp_path / "again.json")]) == 0
    assert (tmp_path / "again.json").read_bytes() == raw
    b = amdx.binaries_parse(raw)
    assert b["release_manifest_sha256"] == hashlib.sha256(rel).hexdigest() and b["version"] == NEWV
    assert b["binaries"] == {"linux-x64": {"sha256": hashlib.sha256(NEW_TGZ).hexdigest(), "size": len(NEW_TGZ),
                                           "url_path": f"/cli/{NEWV}/a4sx-linux-x64.tar.gz"}}
    assert TOOL.main(common + ["--check", str(out)]) == 0
    art.write_bytes(NEW_TGZ + b"x")
    with pytest.raises(SystemExit, match="is the record of another build"):
        TOOL.main(common + ["--check", str(out)])
    _record(art, "linux-x64")
    assert TOOL.main(common + ["--check", str(out)]) == 1
    art.write_bytes(NEW_TGZ)
    (tmp_path / "a4sx-cli-binaries.json.sig").write_bytes(_sign(key, amdx.BINARIES_SIG_DOMAIN, raw))
    assert TOOL.main(common + ["--verify-sig", str(out)]) == 0
    (tmp_path / "a4sx-cli-binaries.json.sig").write_bytes(_sign(key, amdx.RELEASE_SIG_DOMAIN, raw))
    assert TOOL.main(common + ["--verify-sig", str(out)]) == 1
    with pytest.raises(SystemExit, match="is named a4sx-macos-arm64.tar.gz"):
        TOOL.main(["--release-manifest", str(rf), "--binary", f"macos-arm64={art}", "--key-id", KID, "--issued-at", _now()])


# ---- what stays off when frozen -------------------------------------------------------------------------------------
def test_deploy_is_refused_when_frozen(frozen, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_is_windows", lambda: True)
    monkeypatch.setattr(amdx, "_deploy_machine", lambda: "AMD64")
    with pytest.raises(SystemExit) as e:
        amdx._deploy_run(types.SimpleNamespace())
    assert "`cell deploy` doesn't work with the a4sx program file yet" in str(e.value)


def test_cell_self_update_stays_off_when_frozen(frozen):
    with pytest.raises(amdx.SuError):
        amdx._su_migrate_manual()
    assert amdx._su_follow_manual("bob") is False
    assert amdx.SU_TEXTS["frozen"] == amdx.SU_TEXTS["self_update_off"]   # an approved text, not the bare code


@pytest.mark.parametrize("case,why", [("probe", "the unpacked program doesn't run on this system"),
                                      ("layout", "it isn't an a4sx program folder")])
def test_a_verified_build_that_cant_be_installed_is_refused_honestly(upd, app, case, why):
    """NIT: no more "update failed: cannot write …" for a build that is fine as bytes but can't go in here."""
    new = _tgz(B2, exe=BAD_EXE) if case == "probe" else _tgz(B2, extra={"evil.sh": b"x"})
    msg = _refusal(upd, app, new=new)
    assert msg == (f"a4sx: update refused: the downloaded a4sx-linux-x64.tar.gz can't be installed here ({why}). "
                   "Nothing was changed: a4sx 0.59.191 stays installed.")


# ---- cell attach: the running proxy of this very binary is not "foreign" ----------------------------------------
@pytest.mark.parametrize("argv1,version,foreign", [("__ipc-proxy", "THIS", False), ("__ipc-proxy", "0.59.185", True),
                                                   ("/old/ipc_proxy.py", "THIS", True)])
def test_a_frozen_attach_keeps_its_own_binarys_proxy(frozen, monkeypatch, argv1, version, foreign):
    iid = "ins_" + "a" * 32
    exe = os.path.realpath(frozen)
    v = amdx.__version__ if version == "THIS" else version
    argv = [exe, argv1, "run", "--agent", "bob", "--mesh-cell", iid, "--mesh-client-version", v]
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": argv, "start": "S", "mine": True, "ppid": 1})
    assert amdx._cell_attach_proxy_foreign({"pid": 42, "proc_start": "S"}, iid) is foreign


@pytest.mark.parametrize("change,foreign", [
    ({}, False), ({"client_version": "0.59.185"}, True), ({"client_version": None}, True),
    ({"python": "/elsewhere/a4sx"}, True), ({"proxy_sha": "0" * 64}, True), ({"argv1": "/old/ipc_proxy.py"}, True)])
def test_a_frozen_attach_keeps_its_own_proxy_as_its_state_file_describes_it(frozen, monkeypatch, change, foreign):
    """What the program file's proxy really writes: its own path, no proxy_sha (ipc_proxy.py is inside the program)."""
    iid = "ins_" + "a" * 32
    exe = os.path.realpath(frozen)
    argv = [exe, change.get("argv1", "__ipc-proxy"), "run", "--agent", "bob", "--mesh-cell", iid,
            "--mesh-client-version", amdx.__version__]
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": argv, "start": "S", "mine": True, "ppid": 1})
    st = {"pid": 42, "proc_start": "S", "python": str(frozen), "proxy_sha": None, "client_version": amdx.__version__}
    st.update({k: v for k, v in change.items() if k != "argv1"})
    assert amdx._cell_attach_proxy_foreign(st, iid) is foreign


def test_the_deploy_text_carries_cell01s_stamp():
    i = SRC.index("\nDEPLOY_TEXT_FROZEN = ")
    assert SRC[:i].splitlines()[-2] == "# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg f5899e86"


def test_the_update_refusal_texts_are_marked():
    """The wrapper and two reasons are the review's; the probe reason is install.sh's approved one."""
    st = "# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 5e6c4679 (texts-binary-1)"
    i = SRC.index("\nUPDATE_TEXT_BIN_REFUSED = ")
    assert SRC[:i].splitlines()[-2] == st
    block = SRC[SRC.index("UPDATE_BIN_WHY = {"):SRC.index("\n}\n", SRC.index("UPDATE_BIN_WHY = {"))]
    assert block.count(st) == 2 and "PENDING cell01" not in SRC
    assert block.count("# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 8b2c6dd7") == 1
