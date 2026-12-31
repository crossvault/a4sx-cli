"""A7: Self-proving program setup guides.

Verifies that every `a4sx ...` command documented in `docs/guides/*.md` matches
both the compiled native Go `a4sx` binary and Python `cli/amdx.py`, and proves
via negative meta-tests that any drift between a guide and the program fails
immediately.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
GUIDES_DIR = REPO_ROOT / "docs" / "guides"
PY_CLI = REPO_ROOT / "cli" / "amdx.py"

SUPPORTED_HARNESSES = (
    "claude-code",
    "codex",
    "cursor",
    "opencode",
    "grok",
    "antigravity",
    "claude-desktop",
    "chatgpt",
)

LINUX_INSTALLABLE_HARNESSES = tuple(
    h for h in SUPPORTED_HARNESSES if h != "claude-desktop"
)

# Flags intentionally supported by native Go `a4sx` but not legacy Python `cli/amdx.py`.
GO_ONLY_CELL_ATTACH_FLAGS = frozenset({"--harness", "--create-mesh", "--conversation"})

PLACEHOLDER_MAP = {
    "<cell-name>": "demo-cell",
    "<mesh-id>": "msh_demo",
    "<mesh-name>": "demo-mesh",
    "<invite-link-or-code>": "a4sx_minv_" + "a" * 32,
    "$env:ANTIGRAVITY_CONVERSATION_ID": "conv-demo-1234",
    "$ANTIGRAVITY_CONVERSATION_ID": "conv-demo-1234",
}

FENCE_OPEN_RE = re.compile(r"^```([A-Za-z0-9_-]*)\s*$")
FLAG_RE = re.compile(r"--[a-z][a-z0-9-]*")


@dataclass(frozen=True)
class GuideCommand:
    source: str
    line_no: int
    raw: str
    argv: tuple[str, ...]


def normalize_token(tok: str) -> str:
    return PLACEHOLDER_MAP.get(tok, tok)


def extract_a4sx_commands(markdown_text: str, source: str = "<memory>") -> list[GuideCommand]:
    """Deterministically extract every `a4sx ...` command from fenced code blocks."""
    commands: list[GuideCommand] = []
    in_fence = False
    fence_lang = ""
    allowed_langs = {"", "bash", "sh", "powershell", "ps1", "a4sx-cmd"}

    for idx, line in enumerate(markdown_text.splitlines(), start=1):
        stripped = line.strip()
        if not in_fence:
            m = FENCE_OPEN_RE.match(stripped)
            if m:
                in_fence = True
                fence_lang = m.group(1).lower()
            continue

        if stripped == "```":
            in_fence = False
            fence_lang = ""
            continue

        if fence_lang not in allowed_langs:
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "a4sx" or stripped.startswith("a4sx "):
            parts = shlex.split(stripped, comments=True, posix=True)
            if parts and parts[0] == "a4sx":
                argv = tuple(normalize_token(p) for p in parts[1:])
                commands.append(
                    GuideCommand(source=source, line_no=idx, raw=stripped, argv=argv)
                )
    return commands


def all_guide_commands() -> list[GuideCommand]:
    cmds: list[GuideCommand] = []
    for path in sorted(GUIDES_DIR.glob("*.md")):
        cmds.extend(extract_a4sx_commands(path.read_text(encoding="utf-8"), source=path.name))
    return cmds


def _find_go_binary() -> str:
    from tests._go import go_tool

    found = go_tool()
    if found:
        return found
    pytest.skip("no Go toolchain (set A4SX_GO to a go binary)")


@pytest.fixture(scope="session")
def go_a4sx_bin(tmp_path_factory: pytest.TempPathFactory) -> Path:
    go_exe = _find_go_binary()
    out_dir = tmp_path_factory.mktemp("a4sx-go-bin")
    bin_path = out_dir / "a4sx"
    env = os.environ.copy()
    env["GOMAXPROCS"] = "1"
    proc = subprocess.run(
        [go_exe, "build", "-o", str(bin_path), "./cmd/a4sx"],
        cwd=str(REPO_ROOT / "ipcproxy-go"),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"go build ./cmd/a4sx failed:\n{proc.stderr}\n{proc.stdout}"
    return bin_path


def make_isolated_env(home_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    # Strictly drop any inherited XDG_* or Windows profile env vars so
    # plugin install/uninstall never touch the live user profile.
    for key in list(env):
        if key.upper().startswith("XDG_"):
            env.pop(key, None)
    for key in ("HOMEDRIVE", "HOMEPATH"):
        env.pop(key, None)

    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["LOCALAPPDATA"] = str(home_dir / "AppData" / "Local")
    env["APPDATA"] = str(home_dir / "AppData" / "Roaming")
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_STATE_HOME"] = str(home_dir / ".local" / "state")
    env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home_dir / ".cache")
    # Closed local port so offline tests never hit the live network.
    env["A4SX_BASE"] = "http://127.0.0.1:1"
    # Prevent Claude Code/host env leakage from any parent test runner.
    for key in (
        "CLAUDECODE",
        "CLAUDE_CODE_SESSION_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
        "A4SX_SESSION_ID",
        "A4SX_TOKEN",
    ):
        env.pop(key, None)
    return env


def _run_cmd(argv: list[str], env: dict[str, str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _extract_flags(argv: tuple[str, ...]) -> list[str]:
    flags: list[str] = []
    for tok in argv:
        if tok.startswith("--"):
            flags.append(tok.split("=", 1)[0])
    return flags


_HELP_FLAGS_CACHE: dict[tuple[tuple[str, ...], tuple[str, ...]], set[str]] = {}


def _help_flags(prefix_cmd: list[str], subcmd: list[str], env: dict[str, str]) -> set[str]:
    key = (tuple(prefix_cmd), tuple(subcmd))
    if key in _HELP_FLAGS_CACHE:
        return _HELP_FLAGS_CACHE[key]
    proc = _run_cmd([*prefix_cmd, *subcmd, "--help"], env)
    assert proc.returncode == 0, (
        f"--help failed for {' '.join(subcmd)}: rc={proc.returncode}\n"
        f"stdout={proc.stdout}\nstderr={proc.stderr}"
    )
    flags = set(FLAG_RE.findall(proc.stdout + "\n" + proc.stderr))
    _HELP_FLAGS_CACHE[key] = flags
    return flags


def verify_command_against_go(go_bin: Path, cmd: GuideCommand, env: dict[str, str]) -> None:
    """Verify a single extracted guide command against the real compiled Go `a4sx` binary."""
    argv = cmd.argv
    ctx = f"{cmd.source}:{cmd.line_no} `{cmd.raw}`"
    assert argv, f"Empty a4sx command at {ctx}"

    if argv == ("--version",):
        proc = _run_cmd([str(go_bin), "--version"], env)
        assert proc.returncode == 0, f"Go --version failed ({ctx}): {proc.stderr}"
        assert "a4sx" in proc.stdout, f"Unexpected Go --version output ({ctx}): {proc.stdout}"
        return

    head = argv[0]

    if head == "login":
        help_flags = _help_flags([str(go_bin)], ["login"], env)
        for fl in _extract_flags(argv[1:]):
            assert fl in help_flags, f"Flag {fl} not in Go `a4sx login --help` ({ctx})"
        proc = _run_cmd([str(go_bin), *argv], env)
        combined = proc.stdout + "\n" + proc.stderr
        assert proc.returncode != 2, f"Go `login` rejected args ({ctx}): {combined}"
        assert "unrecognized arguments" not in combined.lower(), f"Go `login` unrecognized args ({ctx}): {combined}"
        assert "unknown flag" not in combined.lower(), f"Go `login` unknown flag ({ctx}): {combined}"
        return

    if head == "plugin":
        assert len(argv) >= 2, f"Incomplete `a4sx plugin` command ({ctx})"
        sub = argv[1]
        assert sub in {"install", "status", "uninstall"}, (
            f"Unsupported `a4sx plugin` subcommand {sub!r} ({ctx})"
        )
        proc = _run_cmd([str(go_bin), *argv], env)
        combined = proc.stdout + "\n" + proc.stderr
        assert proc.returncode != 2, f"Go `plugin {sub}` rejected args ({ctx}): {combined}"
        assert "unrecognized arguments" not in combined.lower(), f"Go `plugin {sub}` unrecognized args ({ctx}): {combined}"
        assert "invalid arguments" not in combined.lower(), f"Go `plugin {sub}` invalid args ({ctx}): {combined}"

        if sub == "status" and "--all" in argv:
            assert proc.returncode == 0, f"Go `plugin status --all` failed ({ctx}): {combined}"
            if "--json" in argv:
                data = json.loads(proc.stdout)
                found = {item["harness"] for item in data["harnesses"]}
                assert set(SUPPORTED_HARNESSES).issubset(found), (
                    f"Missing harnesses in status --all --json: {set(SUPPORTED_HARNESSES) - found}"
                )
            return

        # Single-harness plugin install / status / uninstall
        target = next((a for a in argv[2:] if not a.startswith("-")), "")
        assert target in SUPPORTED_HARNESSES, f"Unknown harness {target!r} ({ctx})"
        if target == "claude-desktop" and sys.platform.startswith("linux"):
            if sub in {"install", "uninstall"}:
                assert proc.returncode == 1, f"Expected fail-closed exit 1 for claude-desktop on Linux ({ctx}): {combined}"
                assert "windows and macos only" in combined.lower(), (
                    f"Expected Windows/macOS-only message ({ctx}): {combined}"
                )
            else:
                assert "harness: claude-desktop" in combined, f"Unexpected status output ({ctx}): {combined}"
            return

        if sub in {"install", "uninstall"}:
            assert proc.returncode == 0, f"Go `plugin {sub} {target}` failed ({ctx}): {combined}"
        else:
            # `plugin status <harness>` exits 0 when installed, 1 when not installed; both print `harness: <target>`.
            assert proc.returncode in (0, 1), f"Unexpected exit code ({ctx}): {combined}"
            assert f"harness: {target}" in combined, f"Unexpected status output ({ctx}): {combined}"
        return

    if head == "cell":
        assert len(argv) >= 2, f"Incomplete `a4sx cell` command ({ctx})"
        sub = argv[1]
        assert sub in {"attach", "diagnose", "autostart", "detach"}, (
            f"Unsupported `a4sx cell` subcommand {sub!r} ({ctx})"
        )
        help_flags = _help_flags([str(go_bin)], ["cell", sub], env)
        for fl in _extract_flags(argv[2:]):
            assert fl in help_flags, f"Flag {fl} not in Go `a4sx cell {sub} --help` ({ctx})"
        proc = _run_cmd([str(go_bin), *argv], env)
        combined = proc.stdout + "\n" + proc.stderr
        assert proc.returncode != 2, f"Go `cell {sub}` rejected args ({ctx}): {combined}"
        assert "unrecognized arguments" not in combined.lower(), f"Go `cell {sub}` unrecognized args ({ctx}): {combined}"
        assert "unknown flag" not in combined.lower(), f"Go `cell {sub}` unknown flag ({ctx}): {combined}"
        assert "--harness takes" not in combined, f"Go `cell attach` rejected harness ({ctx}): {combined}"
        if sub == "diagnose" and "--cell" in argv and "--json" in argv:
            assert proc.returncode == 0, f"Go `cell diagnose --cell ... --json` failed ({ctx}): {combined}"
            parsed = json.loads(proc.stdout)
            assert parsed.get("diagnosis", {}).get("agent") == "demo-cell"
        return

    if head == "mesh":
        assert len(argv) >= 2, f"Incomplete `a4sx mesh` command ({ctx})"
        sub = argv[1]
        assert sub in {"cells", "create", "invite", "join", "list", "show", "me", "usage"}, (
            f"Unsupported `a4sx mesh` subcommand {sub!r} ({ctx})"
        )
        proc = _run_cmd([str(go_bin), *argv], env)
        combined = proc.stdout + "\n" + proc.stderr
        assert proc.returncode != 2, f"Go `mesh {sub}` rejected args ({ctx}): {combined}"
        assert "isn't in this a4sx build yet" not in combined.lower(), (
            f"Go `mesh {sub}` unsupported form ({ctx}): {combined}"
        )
        if sub == "cells" and "--json" in argv:
            assert proc.returncode == 0, f"Go `mesh cells --json` failed ({ctx}): {combined}"
            parsed = json.loads(proc.stdout)
            assert isinstance(parsed.get("cells"), list)
        return

    pytest.fail(f"Unverified `a4sx` command family {head!r} in {ctx}")


def verify_command_against_python(cmd: GuideCommand, env: dict[str, str]) -> None:
    """Verify a guide command against Python `cli/amdx.py` (checking shared surface & flags)."""
    py_prefix = [sys.executable, str(PY_CLI)]
    argv = cmd.argv
    ctx = f"{cmd.source}:{cmd.line_no} `{cmd.raw}`"
    assert argv, f"Empty a4sx command at {ctx}"

    if argv == ("--version",):
        proc = _run_cmd([*py_prefix, "--version"], env)
        assert proc.returncode == 0, f"Python --version failed ({ctx}): {proc.stderr}"
        assert "amdx" in proc.stdout or "a4sx" in proc.stdout
        return

    head = argv[0]

    if head == "login":
        help_flags = _help_flags(py_prefix, ["login"], env)
        for fl in _extract_flags(argv[1:]):
            assert fl in help_flags, f"Flag {fl} not in Python `login --help` ({ctx})"
        proc = _run_cmd([*py_prefix, *argv], env)
        combined = proc.stdout + "\n" + proc.stderr
        assert proc.returncode != 2, f"Python `login` rejected args ({ctx}): {combined}"
        assert "unrecognized arguments" not in combined.lower(), f"Python `login` unrecognized args ({ctx}): {combined}"
        return

    if head == "plugin":
        assert len(argv) >= 2, f"Incomplete `plugin` command ({ctx})"
        sub = argv[1]
        if sub == "install" and argv[2:] == ("claude-code",):
            proc = _run_cmd([*py_prefix, *argv], env)
            combined = proc.stdout + "\n" + proc.stderr
            assert proc.returncode == 0, f"Python `plugin install claude-code` failed ({ctx}): {combined}"
            return
        # Multi-harness plugin install/status/uninstall are native Go features,
        # already verified by `verify_command_against_go`.
        assert sub in {"install", "status", "uninstall"}, f"Unknown plugin subcommand {sub!r} ({ctx})"
        return

    if head == "cell":
        assert len(argv) >= 2, f"Incomplete `cell` command ({ctx})"
        sub = argv[1]
        if sub == "attach":
            help_flags = _help_flags(py_prefix, ["cell", "attach"], env)
            for fl in _extract_flags(argv[2:]):
                if fl in GO_ONLY_CELL_ATTACH_FLAGS:
                    continue
                assert fl in help_flags, f"Flag {fl} not in Python `cell attach --help` ({ctx})"
            return
        if sub == "diagnose":
            help_flags = _help_flags(py_prefix, ["cell", "diagnose"], env)
            for fl in _extract_flags(argv[2:]):
                assert fl in help_flags, f"Flag {fl} not in Python `cell diagnose --help` ({ctx})"
            proc = _run_cmd([*py_prefix, *argv], env)
            combined = proc.stdout + "\n" + proc.stderr
            assert proc.returncode == 0, f"Python `cell diagnose` failed ({ctx}): {combined}"
            parsed = json.loads(proc.stdout)
            assert parsed.get("diagnosis", {}).get("agent") == "demo-cell"
            return
        return

    if head == "mesh":
        assert len(argv) >= 2, f"Incomplete `mesh` command ({ctx})"
        sub = argv[1]
        if sub == "cells" and "--json" in argv:
            proc = _run_cmd([*py_prefix, *argv], env)
            combined = proc.stdout + "\n" + proc.stderr
            assert proc.returncode == 0, f"Python `mesh cells --json` failed ({ctx}): {combined}"
            parsed = json.loads(proc.stdout)
            assert isinstance(parsed.get("cells"), list)
            return
        return

    pytest.fail(f"Unverified `a4sx` command family {head!r} in {ctx}")


# ---------------------------------------------------------------------------
# 1. Coverage & structure tests across all 8 harnesses and 3 OSes
# ---------------------------------------------------------------------------


def test_make_isolated_env_isolates_profile_and_xdg_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel = str(tmp_path / "live-user-sentinel")
    monkeypatch.setenv("HOME", sentinel)
    monkeypatch.setenv("USERPROFILE", sentinel)
    monkeypatch.setenv("LOCALAPPDATA", sentinel)
    monkeypatch.setenv("APPDATA", sentinel)
    monkeypatch.setenv("HOMEDRIVE", "Z:")
    monkeypatch.setenv("HOMEPATH", r"\Users\live")
    monkeypatch.setenv("XDG_CONFIG_HOME", sentinel)
    monkeypatch.setenv("XDG_STATE_HOME", sentinel)
    monkeypatch.setenv("XDG_DATA_HOME", sentinel)
    monkeypatch.setenv("XDG_CACHE_HOME", sentinel)
    monkeypatch.setenv("XDG_RUNTIME_DIR", sentinel)

    home_dir = tmp_path / "isolated-home"
    env = make_isolated_env(home_dir)
    resolved_tmp = tmp_path.resolve()

    for var in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA"):
        val = Path(env[var]).resolve()
        assert val.is_relative_to(resolved_tmp), f"{var}={env[var]!r} escapes {tmp_path}"
        assert env[var] != sentinel

    for var in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        val = Path(env[var]).resolve()
        assert val.is_relative_to(resolved_tmp), f"{var}={env[var]!r} escapes {tmp_path}"
        assert env[var] != sentinel

    assert "XDG_RUNTIME_DIR" not in env
    assert "HOMEDRIVE" not in env
    assert "HOMEPATH" not in env


def test_all_eight_harnesses_have_guides_covering_windows_macos_linux() -> None:
    assert (GUIDES_DIR / "README.md").is_file(), "Missing docs/guides/README.md"
    for harness in SUPPORTED_HARNESSES:
        guide = GUIDES_DIR / f"{harness}.md"
        assert guide.is_file(), f"Missing setup guide for {harness}: {guide}"
        text = guide.read_text(encoding="utf-8")
        for os_name in ("Windows", "macOS", "Linux"):
            assert os_name in text, f"{guide.name} must cover {os_name}"
        assert "install.ps1" in text, f"{guide.name} must include Windows installer"
        assert "install.sh" in text, f"{guide.name} must include macOS/Linux installer"
        assert "a4sx --version" in text, f"{guide.name} must verify installation with `a4sx --version`"
        assert "a4sx login" in text, f"{guide.name} must include `a4sx login`"
        assert f"a4sx plugin install {harness}" in text, f"{guide.name} must include plugin install"
        assert f"a4sx plugin status {harness}" in text, f"{guide.name} must include plugin status"
        assert f"a4sx plugin uninstall {harness}" in text, f"{guide.name} must include plugin uninstall"
        assert "a4sx cell attach" in text, f"{guide.name} must include `a4sx cell attach`"


def test_extracted_guide_command_count_is_substantial() -> None:
    cmds = all_guide_commands()
    # 8 harness guides x ~12 commands each + README = 90+ commands
    assert len(cmds) >= 80, f"Expected >= 80 extracted commands across guides, got {len(cmds)}"


# ---------------------------------------------------------------------------
# 2. Every extracted guide command runs against Go `a4sx` AND Python `cli/amdx.py`
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    all_guide_commands(),
    ids=lambda c: f"{c.source}:L{c.line_no}:{' '.join(c.argv[:3])}",
)
def test_every_guide_command_verified_against_go_and_python(
    go_a4sx_bin: Path,
    tmp_path: Path,
    cmd: GuideCommand,
) -> None:
    env = make_isolated_env(tmp_path / "home")
    verify_command_against_go(go_a4sx_bin, cmd, env)
    verify_command_against_python(cmd, env)


# ---------------------------------------------------------------------------
# 3. Full isolated temp-home plugin lifecycle (install -> status -> uninstall)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("harness", SUPPORTED_HARNESSES)
def test_isolated_plugin_lifecycle_matches_guides(
    go_a4sx_bin: Path,
    tmp_path: Path,
    harness: str,
) -> None:
    env = make_isolated_env(tmp_path / f"home-{harness}")

    before = _run_cmd([str(go_a4sx_bin), "plugin", "status", "--all", "--json"], env)
    assert before.returncode == 0, before.stderr
    before_map = {h["harness"]: h for h in json.loads(before.stdout)["harnesses"]}
    assert before_map[harness]["installed"] is False

    install = _run_cmd([str(go_a4sx_bin), "plugin", "install", harness], env)
    if harness == "claude-desktop" and sys.platform.startswith("linux"):
        assert install.returncode == 1
        assert "windows and macos only" in (install.stdout + install.stderr).lower()
        return

    assert install.returncode == 0, f"install {harness} failed: {install.stdout}\n{install.stderr}"

    status_one = _run_cmd([str(go_a4sx_bin), "plugin", "status", harness], env)
    assert status_one.returncode == 0, f"status {harness} failed: {status_one.stdout}\n{status_one.stderr}"
    assert "installed: true" in status_one.stdout

    mid = _run_cmd([str(go_a4sx_bin), "plugin", "status", "--all", "--json"], env)
    assert mid.returncode == 0
    mid_map = {h["harness"]: h for h in json.loads(mid.stdout)["harnesses"]}
    assert mid_map[harness]["installed"] is True

    uninstall = _run_cmd([str(go_a4sx_bin), "plugin", "uninstall", harness], env)
    assert uninstall.returncode == 0, f"uninstall {harness} failed: {uninstall.stdout}\n{uninstall.stderr}"

    after = _run_cmd([str(go_a4sx_bin), "plugin", "status", "--all", "--json"], env)
    assert after.returncode == 0
    after_map = {h["harness"]: h for h in json.loads(after.stdout)["harnesses"]}
    assert after_map[harness]["installed"] is False


# ---------------------------------------------------------------------------
# 4. Negative meta-tests: mutating a guide MUST fail the suite immediately
# ---------------------------------------------------------------------------


def test_negative_meta_mutated_flag_fails_both_go_and_python(
    go_a4sx_bin: Path,
    tmp_path: Path,
) -> None:
    original = (GUIDES_DIR / "claude-code.md").read_text(encoding="utf-8")
    mutated = original.replace(
        "a4sx cell attach --as <cell-name> --mesh <mesh-id> --json",
        "a4sx cell attach --bogus-flag --as <cell-name> --mesh <mesh-id> --json",
        1,
    )
    assert mutated != original
    mutated_cmds = [
        c for c in extract_a4sx_commands(mutated, source="claude-code.md (mutated)")
        if "--bogus-flag" in c.argv
    ]
    assert len(mutated_cmds) == 1
    env = make_isolated_env(tmp_path / "home")

    with pytest.raises(AssertionError):
        verify_command_against_go(go_a4sx_bin, mutated_cmds[0], env)
    with pytest.raises(AssertionError):
        verify_command_against_python(mutated_cmds[0], env)


def test_negative_meta_mutated_subcommand_fails_immediately(
    go_a4sx_bin: Path,
    tmp_path: Path,
) -> None:
    original = (GUIDES_DIR / "codex.md").read_text(encoding="utf-8")
    mutated = original.replace(
        "a4sx plugin install codex",
        "a4sx plugin bogus-subcmd codex",
        1,
    )
    assert mutated != original
    mutated_cmds = [
        c for c in extract_a4sx_commands(mutated, source="codex.md (mutated)")
        if "bogus-subcmd" in c.argv
    ]
    assert len(mutated_cmds) == 1
    env = make_isolated_env(tmp_path / "home")

    with pytest.raises(AssertionError):
        verify_command_against_go(go_a4sx_bin, mutated_cmds[0], env)


def test_negative_meta_mutated_harness_name_fails_immediately(
    go_a4sx_bin: Path,
    tmp_path: Path,
) -> None:
    bad_plugin_md = "```bash\na4sx plugin install nonexistent-ide\n```\n"
    bad_attach_md = "```bash\na4sx cell attach --harness nonexistent-ide --as <cell-name> --mesh <mesh-id> --json\n```\n"
    env = make_isolated_env(tmp_path / "home")

    bad_plugin_cmd = extract_a4sx_commands(bad_plugin_md, source="mutated-plugin.md")[0]
    bad_attach_cmd = extract_a4sx_commands(bad_attach_md, source="mutated-attach.md")[0]

    with pytest.raises(AssertionError):
        verify_command_against_go(go_a4sx_bin, bad_plugin_cmd, env)
    with pytest.raises(AssertionError):
        verify_command_against_go(go_a4sx_bin, bad_attach_cmd, env)


def test_negative_meta_missing_json_flag_on_mesh_cells_fails_go(
    go_a4sx_bin: Path,
    tmp_path: Path,
) -> None:
    # F7: `a4sx mesh cells` now supports human-readable output without --json.
    ok_md = "```bash\na4sx mesh cells\n```\n"
    ok_cmd = extract_a4sx_commands(ok_md, source="ok-mesh.md")[0]
    env = make_isolated_env(tmp_path / "home")
    verify_command_against_go(go_a4sx_bin, ok_cmd, env)

    # A command that still requires --json (mesh usage) must still fail verification.
    bad_md = "```bash\na4sx mesh usage\n```\n"
    bad_cmd = extract_a4sx_commands(bad_md, source="mutated-mesh.md")[0]
    with pytest.raises(AssertionError):
        verify_command_against_go(go_a4sx_bin, bad_cmd, env)
