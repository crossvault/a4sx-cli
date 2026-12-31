#!/usr/bin/env python3
"""Dual Go-vs-Python CLI parity suite for `a4sx plugin` (plan).

Runs the shared `a4sx plugin` command matrix against BOTH:
  - Python CLI (`cli/amdx.py`)
  - Go CLI (`ipcproxy-go/cmd/a4sx`)
in isolated temporary homes so no host state is ever touched, plus verifies
cross-harness uniformity across all 8 Go-supported harnesses:
  claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, chatgpt.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AMDX_PY = REPO_ROOT / "cli" / "amdx.py"
GO_DIR = REPO_ROOT / "ipcproxy-go"

ALL_8_HARNESSES = [
    "claude-code",
    "antigravity",
    "claude-desktop",
    "codex",
    "cursor",
    "opencode",
    "grok",
    "chatgpt",
]

PULL_MCP_HARNESSES = [
    ("cursor", "mcp.json"),
    ("codex", "config.toml"),
    ("opencode", "opencode.json"),
    ("grok", "config.toml"),
    ("chatgpt", "mcp.json"),
]

HARNESS_ALIASES = [
    ("agy", "antigravity"),
    ("cursor-ide", "cursor"),
    ("codex-cli", "codex"),
    ("codex-desktop", "codex"),
    ("open-code", "opencode"),
    ("chatgpt-desktop", "chatgpt"),
    ("grok-cli", "grok"),
    ("grok-desktop", "grok"),
    ("grok-build", "grok"),
]

EXPECTED_CC_FILES = {
    ".claude-plugin/marketplace.json",
    "a4sx-mesh/.claude-plugin/plugin.json",
    "a4sx-mesh/hooks/hooks.json",
    "a4sx-mesh/monitors/monitors.json",
    "a4sx-mesh/.mcp.json",
    "a4sx-mesh/skills/a4sx-mesh/SKILL.md",
    "a4sx-mesh/hooks/mode_hook.py",
}


def _find_go_binary() -> str:
    from tests._go import go_tool

    found = go_tool()
    if found:
        return found
    pytest.skip("go toolchain not found on PATH")
    raise AssertionError("unreachable")


@pytest.fixture(scope="module")
def go_a4sx_bin() -> Path:
    from tests._builders import build_go_binary

    go_exe = _find_go_binary()
    return build_go_binary("./cmd/a4sx", go_bin=go_exe, mod_dir=GO_DIR, extra_env={"GOMAXPROCS": "1"}, timeout=180)


def _isolated_env(home: Path) -> dict[str, str]:
    empty_path = home / "empty-bin"
    empty_path.mkdir(parents=True, exist_ok=True)
    state_home = home / "xdg-state"
    config_home = home / "xdg-config"
    codex_home = home / "codex-home"
    grok_home = home / "grok-home"
    state_home.mkdir(parents=True, exist_ok=True)
    config_home.mkdir(parents=True, exist_ok=True)
    env = {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_STATE_HOME": str(state_home),
        "XDG_CONFIG_HOME": str(config_home),
        "LOCALAPPDATA": str(state_home),
        "APPDATA": str(config_home),
        "CODEX_HOME": str(codex_home),
        "GROK_HOME": str(grok_home),
        "PATH": str(empty_path),
        "A4SX_TEST_NO_ANCESTOR_CLAUDE": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "LANG", "LC_ALL"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


_PY_CLI_SMOKED = False


def _run_py_cli(home: Path, env: dict[str, str], args: list[str]) -> subprocess.CompletedProcess[str]:
    global _PY_CLI_SMOKED
    cmd = [sys.executable, "-I", str(AMDX_PY), *args]
    if not _PY_CLI_SMOKED:
        _PY_CLI_SMOKED = True
        return subprocess.run(
            cmd,
            cwd=str(home),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    from tests._builders import load_python_module

    mod = load_python_module(AMDX_PY, "amdx_a5_parity_plugins", cache=True)
    old_env = dict(os.environ)
    old_cwd = os.getcwd()
    old_argv = sys.argv
    old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr
    buf_out, buf_err = io.StringIO(), io.StringIO()
    rc = 0
    try:
        os.environ.clear()
        os.environ.update(env)
        os.chdir(str(home))
        sys.argv = [str(AMDX_PY), *args]
        sys.stdin, sys.stdout, sys.stderr = io.StringIO(""), buf_out, buf_err
        mod._set_prog("amdx")
        mod.NEW_CFG_DIR, mod.OLD_CFG_DIR = mod._cfg_dirs()
        mod._set_cfg_dir(mod._pick_cfg_dir(mod.NEW_CFG_DIR, mod.OLD_CFG_DIR))
        if hasattr(mod, "_HTTP_OPENER"):
            mod._HTTP_OPENER._opener = None
        try:
            res = mod.main()
            rc = 0 if res is None else int(res)
        except SystemExit as exc:
            if exc.code is None:
                rc = 0
            elif isinstance(exc.code, int):
                rc = exc.code
            else:
                buf_err.write(str(exc.code) + "\n")
                rc = 1
        except Exception:
            traceback.print_exc(file=buf_err)
            rc = 1
    finally:
        sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err
        sys.argv = old_argv
        os.chdir(old_cwd)
        os.environ.clear()
        os.environ.update(old_env)
    return subprocess.CompletedProcess(cmd, rc, buf_out.getvalue(), buf_err.getvalue())


def _run_cli(impl: str, go_bin: Path, home: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = _isolated_env(home)
    if impl == "python":
        return _run_py_cli(home, env, args)
    if impl == "go":
        cmd = [str(go_bin), *args]
    else:
        raise ValueError(f"unknown impl: {impl}")
    return subprocess.run(
        cmd,
        cwd=str(home),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


# ---------------------------------------------------------------------------
# 1. Shared Go-vs-Python parity matrix (identical contract on both CLIs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["plugin", "--help"],
        ["plugin", "-h"],
        ["plugin", "install", "--help"],
        ["plugin", "install", "-h"],
        ["plugin", "install", "claude-code", "--help"],
        ["plugin", "install", "claude-code", "-h"],
    ],
)
def test_dual_plugin_help_parity(go_a4sx_bin: Path, tmp_path: Path, args: list[str]) -> None:
    py_home = tmp_path / "py"
    go_home = tmp_path / "go"
    py_home.mkdir()
    go_home.mkdir()

    py_res = _run_cli("python", go_a4sx_bin, py_home, args)
    go_res = _run_cli("go", go_a4sx_bin, go_home, args)

    assert py_res.returncode == 0, f"python failed: {py_res.stderr}"
    assert go_res.returncode == 0, f"go failed: {go_res.stderr}"
    assert "usage:" in py_res.stdout.lower()
    assert "usage:" in go_res.stdout.lower()
    # Side-effect-free: neither creates the claude-code plugin directory
    assert not (py_home / "xdg-state" / "a4sx" / "claude-code-plugin").exists()
    assert not (go_home / "xdg-state" / "a4sx" / "claude-code-plugin").exists()


@pytest.mark.parametrize(
    "args",
    [
        ["plugin"],
        ["plugin", "bogus"],
        ["plugin", "install"],
        ["plugin", "install", "unknown-harness"],
        ["plugin", "install", "claude-code", "--source", "/tmp/evil"],
        ["plugin", "install", "claude-code", "--source=/tmp/evil"],
        ["plugin", "install", "claude-code", "--url", "https://example.invalid/p.zip"],
        ["plugin", "install", "claude-code", "--url=https://example.invalid/p.zip"],
        ["plugin", "install", "https://example.invalid/p.zip"],
        ["plugin", "install", "./local-plugin"],
        ["plugin", "install", "claude-code", "extra-arg"],
    ],
)
def test_dual_plugin_error_exit_code_parity(go_a4sx_bin: Path, tmp_path: Path, args: list[str]) -> None:
    py_home = tmp_path / "py"
    go_home = tmp_path / "go"
    py_home.mkdir()
    go_home.mkdir()

    py_res = _run_cli("python", go_a4sx_bin, py_home, args)
    go_res = _run_cli("go", go_a4sx_bin, go_home, args)

    assert py_res.returncode == 2, f"python expected rc=2, got {py_res.returncode}: {py_res.stdout} {py_res.stderr}"
    assert go_res.returncode == 2, f"go expected rc=2, got {go_res.returncode}: {go_res.stdout} {go_res.stderr}"
    assert py_res.stderr.strip() != ""
    assert go_res.stderr.strip() != ""
    # Nothing written on refusal
    assert not (py_home / "xdg-state" / "a4sx" / "claude-code-plugin").exists()
    assert not (go_home / "xdg-state" / "a4sx" / "claude-code-plugin").exists()


def test_dual_plugin_install_claude_code_parity(go_a4sx_bin: Path, tmp_path: Path) -> None:
    py_home = tmp_path / "py"
    go_home = tmp_path / "go"
    py_home.mkdir()
    go_home.mkdir()

    for impl, home in [("python", py_home), ("go", go_home)]:
        res1 = _run_cli(impl, go_a4sx_bin, home, ["plugin", "install", "claude-code"])
        assert res1.returncode == 0, f"{impl} install failed: out={res1.stdout!r} err={res1.stderr!r}"

        mkt_dir = home / "xdg-state" / "a4sx" / "claude-code-plugin"
        rec_path = mkt_dir / "a4sx-install.json"
        mcp_path = mkt_dir / "a4sx-mesh" / ".mcp.json"
        assert rec_path.is_file(), f"{impl} missing {rec_path}"
        assert mcp_path.is_file(), f"{impl} missing {mcp_path}"

        rec = json.loads(rec_path.read_text(encoding="utf-8"))
        assert rec.get("v") == 1
        assert set(rec.get("sha256", {}).keys()) == EXPECTED_CC_FILES
        for rel in EXPECTED_CC_FILES:
            assert (mkt_dir / rel).is_file(), f"{impl} missing plugin file {rel}"

        # Idempotent second install succeeds with exit 0
        res2 = _run_cli(impl, go_a4sx_bin, home, ["plugin", "install", "claude-code"])
        assert res2.returncode == 0, f"{impl} reinstall failed: out={res2.stdout!r} err={res2.stderr!r}"


# ---------------------------------------------------------------------------
# 2. Go-superset vs Python documented differences
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["plugin", "status", "--all"],
        ["plugin", "status", "claude-code"],
        ["plugin", "uninstall", "claude-code"],
        ["plugin", "install", "codex"],
        ["plugin", "install", "cursor"],
        ["plugin", "install", "opencode"],
        ["plugin", "install", "grok"],
        ["plugin", "install", "chatgpt"],
        ["plugin", "install", "claude-desktop"],
    ],
)
def test_python_intentionally_rejects_go_only_plugin_commands(
    go_a4sx_bin: Path, tmp_path: Path, args: list[str]
) -> None:
    if sys.platform == "win32":
        pytest.skip("Windows Python has a dedicated Antigravity refusal path")
    py_home = tmp_path / "py"
    py_home.mkdir()
    py_res = _run_cli("python", go_a4sx_bin, py_home, args)
    assert py_res.returncode == 2, f"expected Python rc=2 for Go-only {args}, got {py_res.returncode}"


# ---------------------------------------------------------------------------
# 3. Go 8-harness full lifecycle, flags, exit codes, and JSON schema parity
# ---------------------------------------------------------------------------


def test_go_plugin_status_all_json_and_text(go_a4sx_bin: Path, tmp_path: Path) -> None:
    home = tmp_path / "go"
    home.mkdir()

    res_json = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "--all", "--json"])
    assert res_json.returncode == 0, res_json.stderr
    data = json.loads(res_json.stdout)
    assert "harnesses" in data
    harnesses = data["harnesses"]
    assert [h["harness"] for h in harnesses] == [
        "claude-code",
        "antigravity",
        "claude-desktop",
        "cursor",
        "codex",
        "opencode",
        "chatgpt",
        "grok",
    ]
    required_keys = {"harness", "installed", "wake_mode", "config_path"}
    optional_keys = {"issues", "shared_with_codex"}
    for item in harnesses:
        keys = set(item.keys())
        assert required_keys <= keys <= (required_keys | optional_keys), (
            f"unexpected keys for {item.get('harness')}: {sorted(keys)}"
        )
        assert item["installed"] is False
        assert item["wake_mode"] in ("auto", "pull_only")

    res_txt = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "--all"])
    assert res_txt.returncode == 0, res_txt.stderr
    for h in ALL_8_HARNESSES:
        assert h in res_txt.stdout


def test_go_claude_code_lifecycle_and_json(go_a4sx_bin: Path, tmp_path: Path) -> None:
    home = tmp_path / "go"
    home.mkdir()

    st0 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "claude-code", "--json"])
    assert st0.returncode == 1
    d0 = json.loads(st0.stdout)
    assert d0["harness"] == "claude-code"
    assert d0["installed"] is False
    assert d0["wake_mode"] == "auto"
    assert d0["config_path"].endswith(".mcp.json")

    inst = _run_cli("go", go_a4sx_bin, home, ["plugin", "install", "claude-code"])
    assert inst.returncode == 0, inst.stderr

    st1 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "claude-code", "--json"])
    assert st1.returncode == 0
    d1 = json.loads(st1.stdout)
    assert d1["installed"] is True

    uninst = _run_cli("go", go_a4sx_bin, home, ["plugin", "uninstall", "claude-code", "--json"])
    assert uninst.returncode == 0, uninst.stderr
    du = json.loads(uninst.stdout)
    assert du["harness"] == "claude-code"
    assert du["removed"] is True
    assert "config_path" in du

    st2 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "claude-code", "--json"])
    assert st2.returncode == 1
    assert json.loads(st2.stdout)["installed"] is False


def test_go_antigravity_lifecycle_plugin_root_force_json(go_a4sx_bin: Path, tmp_path: Path) -> None:
    home = tmp_path / "go"
    home.mkdir()
    plugin_root = home / "custom-agy-plugin"

    # Empty --plugin-root refused with exit 2
    bad_root = _run_cli("go", go_a4sx_bin, home, ["plugin", "install", "antigravity", "--plugin-root="])
    assert bad_root.returncode == 2

    # Uninstalled status -> exit 1
    st0 = _run_cli(
        "go", go_a4sx_bin, home, ["plugin", "status", "antigravity", "--plugin-root", str(plugin_root), "--json"]
    )
    assert st0.returncode == 1
    d0 = json.loads(st0.stdout)
    assert d0["harness"] == "antigravity"
    assert d0["installed"] is False
    assert d0["wake_mode"] in ("auto", "pull_only")
    assert d0["config_path"] == str(plugin_root / "mcp_config.json")

    # Install with --plugin-root and --json
    inst = _run_cli(
        "go", go_a4sx_bin, home, ["plugin", "install", "antigravity", "--plugin-root", str(plugin_root), "--json"]
    )
    assert inst.returncode == 0, f"out={inst.stdout!r} err={inst.stderr!r}"
    di = json.loads(inst.stdout)
    assert di["harness"] == "antigravity"
    assert di["installed"] is True
    assert di["config_path"] == str(plugin_root / "mcp_config.json")

    # Status now installed -> exit 0
    st1 = _run_cli(
        "go", go_a4sx_bin, home, ["plugin", "status", "agy", "--plugin-root", str(plugin_root), "--json"]
    )
    assert st1.returncode == 0
    assert json.loads(st1.stdout)["installed"] is True

    # Force reinstall with --json
    inst2 = _run_cli(
        "go",
        go_a4sx_bin,
        home,
        ["plugin", "install", "antigravity", "--plugin-root", str(plugin_root), "--force", "--json"],
    )
    assert inst2.returncode == 0, inst2.stderr
    assert json.loads(inst2.stdout)["installed"] is True

    # Uninstall with --plugin-root and --json
    uninst = _run_cli(
        "go", go_a4sx_bin, home, ["plugin", "uninstall", "antigravity", "--plugin-root", str(plugin_root), "--json"]
    )
    assert uninst.returncode == 0, f"out={uninst.stdout!r} err={uninst.stderr!r}"
    du = json.loads(uninst.stdout)
    assert du["harness"] == "antigravity"
    assert du["removed"] is True
    assert du["config_path"] == str(plugin_root / "mcp_config.json")

    # Second uninstall reports removed=False
    uninst2 = _run_cli(
        "go", go_a4sx_bin, home, ["plugin", "uninstall", "antigravity", "--plugin-root", str(plugin_root), "--json"]
    )
    assert uninst2.returncode == 0, uninst2.stderr
    assert json.loads(uninst2.stdout)["removed"] is False


def test_go_claude_desktop_lifecycle_config_force_restore_json(go_a4sx_bin: Path, tmp_path: Path) -> None:
    home = tmp_path / "go"
    home.mkdir()
    cfg = home / "claude_desktop_config.json"
    cfg.write_text('{"mcpServers": {"other": {"command": "echo"}}}\n', encoding="utf-8")

    # Missing --config value -> exit 2
    bad_cfg = _run_cli("go", go_a4sx_bin, home, ["plugin", "install", "claude-desktop", "--config=", "--yes"])
    assert bad_cfg.returncode == 2

    # Uninstalled status -> exit 1
    st0 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "claude-desktop", "--config", str(cfg), "--json"])
    assert st0.returncode == 1
    d0 = json.loads(st0.stdout)
    assert d0["harness"] == "claude-desktop"
    assert d0["installed"] is False
    assert d0["wake_mode"] == "pull_only"
    assert d0["config_path"] == str(cfg)

    # Install with --config, --yes, --json
    inst = _run_cli(
        "go", go_a4sx_bin, home, ["plugin", "install", "claude-desktop", "--config", str(cfg), "--yes", "--json"]
    )
    assert inst.returncode == 0, f"out={inst.stdout!r} err={inst.stderr!r}"
    di = json.loads(inst.stdout)
    assert di["harness"] == "claude-desktop"
    assert di["installed"] is True
    assert di["config_path"] == str(cfg)
    assert di["already_installed"] is False
    assert "backup_path" in di and "exe_path" in di

    # Status now installed -> exit 0
    st1 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "claude-desktop", "--config", str(cfg), "--json"])
    assert st1.returncode == 0
    assert json.loads(st1.stdout)["installed"] is True

    # Uninstall with --config, --yes, --restore, --json
    uninst = _run_cli(
        "go",
        go_a4sx_bin,
        home,
        ["plugin", "uninstall", "claude-desktop", "--config", str(cfg), "--yes", "--restore", "--json"],
    )
    assert uninst.returncode == 0, f"out={uninst.stdout!r} err={uninst.stderr!r}"
    du = json.loads(uninst.stdout)
    assert du["harness"] == "claude-desktop"
    assert du["restored"] is True
    assert du["config_path"] == str(cfg)

    # Status uninstalled again -> exit 1
    st2 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", "claude-desktop", "--config", str(cfg), "--json"])
    assert st2.returncode == 1
    assert json.loads(st2.stdout)["installed"] is False


@pytest.mark.parametrize("harness,filename", PULL_MCP_HARNESSES)
def test_go_pull_mcp_harness_lifecycle_and_uniform_status_json(
    go_a4sx_bin: Path, tmp_path: Path, harness: str, filename: str
) -> None:
    home = tmp_path / harness
    home.mkdir()
    cfg = home / filename

    # Status before install -> exit 1, uniform core JSON keys present
    st0 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", harness, "--config", str(cfg), "--json"])
    assert st0.returncode == 1, f"{harness} status0 err={st0.stderr!r}"
    d0 = json.loads(st0.stdout)
    assert d0["harness"] == harness
    assert d0["installed"] is False
    assert d0["wake_mode"] == "pull_only"
    assert d0["config_path"] == str(cfg)

    # Install with --config --json
    inst = _run_cli("go", go_a4sx_bin, home, ["plugin", "install", harness, "--config", str(cfg), "--json"])
    assert inst.returncode == 0, f"{harness} install err={inst.stderr!r}"
    di = json.loads(inst.stdout)
    assert di["harness"] == harness
    assert di["installed"] is True
    assert di["config_path"] == str(cfg)

    # Status after install -> exit 0, uniform core JSON keys present
    st1 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", harness, "--config", str(cfg), "--json"])
    assert st1.returncode == 0, f"{harness} status1 err={st1.stderr!r}"
    d1 = json.loads(st1.stdout)
    assert d1["harness"] == harness
    assert d1["installed"] is True
    assert d1["wake_mode"] == "pull_only"
    assert d1["entry_present"] is True

    # Force reinstall -> exit 0
    inst_f = _run_cli(
        "go", go_a4sx_bin, home, ["plugin", "install", harness, "--config", str(cfg), "--force", "--json"]
    )
    assert inst_f.returncode == 0, f"{harness} force install err={inst_f.stderr!r}"

    # Uninstall with --config --json
    uninst = _run_cli("go", go_a4sx_bin, home, ["plugin", "uninstall", harness, "--config", str(cfg), "--json"])
    assert uninst.returncode == 0, f"{harness} uninstall err={uninst.stderr!r}"
    du = json.loads(uninst.stdout)
    assert du["harness"] == harness
    assert du["removed"] is True

    # Status after uninstall -> exit 1
    st2 = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", harness, "--config", str(cfg), "--json"])
    assert st2.returncode == 1
    assert json.loads(st2.stdout)["installed"] is False


@pytest.mark.parametrize("alias,canon", HARNESS_ALIASES)
def test_go_harness_aliases_status_json(go_a4sx_bin: Path, tmp_path: Path, alias: str, canon: str) -> None:
    home = tmp_path / alias
    home.mkdir()
    res = _run_cli("go", go_a4sx_bin, home, ["plugin", "status", alias, "--json"])
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["harness"] == canon
    assert data["installed"] is False


def test_go_source_flag_with_harness_name_not_misrouted(go_a4sx_bin: Path, tmp_path: Path) -> None:
    home = tmp_path / "go"
    home.mkdir()
    for target in ("antigravity", "claude-desktop", "codex", "cursor"):
        res = _run_cli("go", go_a4sx_bin, home, ["plugin", "install", "--source", target])
        assert res.returncode == 2, f"--source {target} should fail with rc=2, got {res.returncode}"


def test_inprocess_py_cli_isolates_all_cfg_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests._builders import load_python_module

    home = tmp_path / "cfg-paths-home"
    home.mkdir()
    monkeypatch.setattr(sys.modules[__name__], "_PY_CLI_SMOKED", True)
    res = _run_py_cli(home, _isolated_env(home), ["--help"])
    assert res.returncode == 0, res
    mod = load_python_module(AMDX_PY, "amdx_a5_parity_plugins", cache=True)
    cfg_root = (home / ".config").resolve()
    cfg_dir = Path(mod.CFG_DIR).resolve()
    assert cfg_root in cfg_dir.parents, (cfg_dir, cfg_root)
    assert mod._CFG_PATHS
    for name, leaf in mod._CFG_PATHS.items():
        got = Path(getattr(mod, name)).resolve()
        assert got == (cfg_dir / leaf).resolve(), f"{name}={got} expected under {cfg_dir}"
        assert cfg_root in got.parents, f"{name}={got} escaped isolated config root {cfg_root}"
