"""Guard tests for session-wide Claude Code + desktop-opener isolation (tests/conftest.py + _netguard + sitecustomize)."""
import contextlib
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import pytest

from tests import conftest as guard
from tests._netguard import guarded_env

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI_PATH = ROOT / "cli" / "amdx.py"

# Outer-run state a nested pytest must not inherit: the outer addopts, xdist worker identity, coverage hooks,
# the current test id, and the CI test-map output (develop-ci / release passes set AMDX_TESTMAP_OUT).
_NESTED_PYTEST_DROP_PREFIXES = ("PYTEST_XDIST_", "COV_CORE_")
_NESTED_PYTEST_DROP = {"PYTEST_ADDOPTS", "PYTEST_CURRENT_TEST", "COVERAGE_PROCESS_START", "AMDX_TESTMAP_OUT"}


def _run_nested_pytest(probe: pathlib.Path, *extra: str, env=None, timeout: int = 60):
    """Run `python -m pytest -p tests.conftest <probe>` from ROOT, as the isolation tests need.

    --rootdir pins the nested run to the probe's directory. Without it pytest takes the common ancestor of the
    cwd (ROOT) and the probe (tmp_path) as rootdir/confcutdir: for a worktree under /tmp (develop-ci's
    `mktemp -d`) that is /tmp itself, and collection then scandir()s and stats every entry of /tmp (about a
    million on the shared host) before it reaches the probe — no output for minutes, killed at the timeout.
    stdin is /dev/null, faulthandler_timeout dumps a stuck test's stack, and a timeout reports what the child
    printed so far."""
    base = dict(os.environ if env is None else env)
    for k in list(base):
        if k in _NESTED_PYTEST_DROP or k.startswith(_NESTED_PYTEST_DROP_PREFIXES):
            del base[k]
    cmd = [
        sys.executable, "-m", "pytest", "-q", *extra, "-o", "addopts=", "-o", "faulthandler_timeout=20",
        "-p", "no:cacheprovider", "-p", "no:randomly", "--rootdir", str(probe.parent),
        "-p", "tests.conftest", str(probe),
    ]
    try:
        return subprocess.run(
            cmd, cwd=str(ROOT), env=base, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        def _s(v):
            return v.decode("utf-8", "replace") if isinstance(v, bytes) else (v or "")
        pytest.fail(
            f"nested pytest timed out after {timeout}s: {cmd}\nSTDOUT:\n{_s(exc.stdout)}\nSTDERR:\n{_s(exc.stderr)}",
            pytrace=False,
        )


def _load_amdx():
    spec = importlib.util.spec_from_file_location("amdx_claude_isolation_test", CLI_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _is_under_tempdir(path_str: str) -> bool:
    tmp_root = os.path.realpath(tempfile.gettempdir())
    target = os.path.realpath(path_str)
    return os.path.commonpath([tmp_root, target]) == tmp_root


def test_claude_config_dir_and_env_switches_isolated():
    cfg_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    assert cfg_dir == guard.CLAUDE_ISOLATION_CONFIG_DIR
    assert os.path.isdir(cfg_dir)
    assert _is_under_tempdir(cfg_dir)
    assert "CLAUDECODE" not in os.environ
    assert "CLAUDE_CODE_ENTRYPOINT" not in os.environ
    assert not [k for k in os.environ if k.startswith("CLAUDE_CODE_")]
    assert os.environ.get("PYTEST_CLAUDE_ISOLATED") == "1"
    assert os.environ.get("A4SX_TEST_NO_ANCESTOR_CLAUDE") == "1"
    assert os.path.realpath(os.environ.get("PYTEST_CLAUDE_TEMP_ROOT") or "") == os.path.realpath(tempfile.gettempdir())
    assert os.environ.get("BROWSER") == guard.CLAUDE_ISOLATION_BROWSER_STUB
    claude_env = os.environ.get("A4SX_CLAUDE")
    assert claude_env == guard.CLAUDE_ISOLATION_STUB
    assert _is_under_tempdir(claude_env)


def test_both_posix_and_windows_claude_and_opener_stubs_exist_and_fail_loud():
    assert os.path.isfile(guard.CLAUDE_ISOLATION_STUB)
    assert os.path.isfile(guard.CLAUDE_ISOLATION_STUB_CMD)
    assert os.path.isfile(guard.CLAUDE_ISOLATION_BROWSER_STUB)
    assert os.path.isfile(guard.CLAUDE_ISOLATION_BROWSER_STUB_CMD)
    assert "exit /b 97" in pathlib.Path(guard.CLAUDE_ISOLATION_STUB_CMD).read_text(encoding="utf-8")
    assert "exit /b 0" in pathlib.Path(guard.CLAUDE_ISOLATION_BROWSER_STUB_CMD).read_text(encoding="utf-8")
    for opener in guard.CLAUDE_ISOLATION_OPENER_STUBS:
        stub = os.path.join(guard.CLAUDE_ISOLATION_BIN_DIR, opener)
        assert os.path.isfile(stub), f"missing opener stub: {opener}"
        assert os.access(stub, os.X_OK), f"opener stub not executable: {opener}"

    which_claude = shutil.which("claude")
    assert which_claude is not None
    assert _is_under_tempdir(which_claude)
    assert os.path.realpath(which_claude) == os.path.realpath(guard.CLAUDE_ISOLATION_STUB)

    before = set(os.listdir(guard.CLAUDE_ISOLATION_CONFIG_DIR))
    r = subprocess.run([which_claude, "--version"], capture_output=True, text=True, timeout=15)
    assert r.returncode == guard.CLAUDE_ISOLATION_STUB_EXIT
    assert "refused under pytest" in r.stderr.lower()
    assert set(os.listdir(guard.CLAUDE_ISOLATION_CONFIG_DIR)) == before


def test_ancestor_claude_returns_none_with_pytest_switch_even_without_a4sx_var(monkeypatch, tmp_path):
    amdx = _load_amdx()
    fake_claude = tmp_path / "claude"
    fake_claude.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_claude.chmod(0o755)
    monkeypatch.setattr(amdx, "_cca_host", lambda: (99999, "s1"))
    monkeypatch.setattr(amdx, "_cc_plugin_ancestor_exe", lambda pid: str(fake_claude))
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"start": "s1", "mine": True})
    assert amdx._cc_plugin_ancestor_claude() is None
    # Still blocked when A4SX_* is stripped because PYTEST_CLAUDE_ISOLATED=1 survives
    monkeypatch.delenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", raising=False)
    assert os.environ.get("PYTEST_CLAUDE_ISOLATED") == "1"
    assert amdx._cc_plugin_ancestor_claude() is None


def test_claude_resolve_skips_local_bin_and_installer_dirs_with_fake_home(monkeypatch, tmp_path):
    """S3: point HOME/USERPROFILE at a temp dir containing fake ~/.local/bin/claude and installer-place
    claude binaries, proving both the ~/.local/bin skip (M13) and the installer-places skip (M14) work."""
    amdx = _load_amdx()
    resolved, _why = amdx._claude_resolve(None)
    assert resolved is not None
    assert _is_under_tempdir(resolved)
    assert os.path.realpath(resolved) == os.path.realpath(guard.CLAUDE_ISOLATION_STUB)

    fake_home = tmp_path / "fake-home"
    local_bin_claude = fake_home / ".local" / "bin" / "claude"
    local_bin_claude.parent.mkdir(parents=True)
    local_bin_claude.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    local_bin_claude.chmod(0o755)

    installer_claude = fake_home / ".claude" / "local" / "claude"
    installer_claude.parent.mkdir(parents=True)
    installer_claude.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    installer_claude.chmod(0o755)

    empty = tmp_path / "empty-bin"
    empty.mkdir()

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.delenv("A4SX_CLAUDE", raising=False)
    monkeypatch.delenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)

    # M13: ~/.local/bin/claude is present in fake HOME, but skipped under PYTEST_CLAUDE_ISOLATED=1
    assert str(local_bin_claude.parent) not in amdx._claude_path_dirs()
    assert amdx._claude_on_path() is None
    assert amdx._claude_resolve(None)[0] is None

    # Negative control for M13: without isolation, ~/.local/bin/claude IS found on PATH
    with monkeypatch.context() as mp:
        mp.delenv("PYTEST_CLAUDE_ISOLATED", raising=False)
        assert amdx._claude_on_path() == str(local_bin_claude)

    # M14: remove ~/.local/bin/claude so ONLY installer-place ~/.claude/local/claude remains
    local_bin_claude.unlink()
    assert amdx._claude_on_path() is None
    assert amdx._claude_resolve(None)[0] is None

    # Negative control for M14: without isolation, _claude_known_paths() finds ~/.claude/local/claude
    with monkeypatch.context() as mp:
        mp.delenv("PYTEST_CLAUDE_ISOLATED", raising=False)
        assert amdx._claude_resolve(None)[0] == str(installer_claude)

    # Windows installer places (USERPROFILE/.local/bin/claude.exe, APPDATA/npm/claude.cmd) are also skipped
    win_local = fake_home / ".local" / "bin" / "claude.exe"
    win_local.write_text("fake", encoding="utf-8")
    appdata = fake_home / "AppData" / "Roaming"
    win_npm = appdata / "npm" / "claude.cmd"
    win_npm.parent.mkdir(parents=True)
    win_npm.write_text("@echo off\r\n", encoding="utf-8")
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._claude_resolve(None)[0] is None
    with monkeypatch.context() as mp:
        mp.delenv("PYTEST_CLAUDE_ISOLATED", raising=False)
        assert amdx._claude_resolve(None)[0] == str(win_local)


def test_import_time_session_and_reapply_strip_in_nested_pytest(tmp_path):
    """S1/S4 + mutant kills (M1 CLAUDE_CODE_* prefix, M8 CLAUDECODE, M10 import-time apply, A4SX_CLAUDE, re-apply).
    Because the in-process Popen hook is add-only, the dirty env reaches the nested pytest untouched so
    conftest.py's own import-time strip is genuinely tested."""
    probe_lines = [
        "import json, os, subprocess, sys, tempfile, pytest",
        f"CLI = {str(CLI_PATH)!r}",
        "TMP = os.path.realpath(tempfile.gettempdir())",
        "def _under_tmp(p):",
        "    return bool(p) and os.path.commonpath([TMP, os.path.realpath(p)]) == TMP",
        "# Collection/import-time check: conftest already stripped leaked vars before any test runs",
        "assert 'CLAUDECODE' not in os.environ",
        "assert not [k for k in os.environ if k.startswith('CLAUDE_CODE_')]",
        "assert _under_tmp(os.environ.get('CLAUDE_CONFIG_DIR', ''))",
        "assert os.environ.get('PYTEST_CLAUDE_ISOLATED') == '1'",
        "assert os.environ.get('A4SX_TEST_NO_ANCESTOR_CLAUDE') == '1'",
        "assert _under_tmp(os.environ.get('A4SX_CLAUDE', ''))",
        "@pytest.fixture(scope='session')",
        "def session_snapshot():",
        "    return dict(os.environ)",
        "def test_mutate_and_verify_session_fixture(session_snapshot):",
        "    assert 'CLAUDECODE' not in session_snapshot",
        "    assert not [k for k in session_snapshot if k.startswith('CLAUDE_CODE_')]",
        "    assert _under_tmp(session_snapshot.get('CLAUDE_CONFIG_DIR', ''))",
        "    assert session_snapshot.get('PYTEST_CLAUDE_ISOLATED') == '1'",
        "    assert _under_tmp(session_snapshot.get('A4SX_CLAUDE', ''))",
        "    # Mutate without monkeypatch; next test must see clean re-applied state",
        "    os.environ['CLAUDECODE'] = 'leaked-by-test-1'",
        "    os.environ['CLAUDE_CODE_FOO'] = 'leaked-prefix'",
        "    os.environ['CLAUDE_CONFIG_DIR'] = '/nonexistent/host/claude'",
        "    os.environ.pop('A4SX_CLAUDE', None)",
        "    os.environ.pop('PYTEST_CLAUDE_ISOLATED', None)",
        "def test_reapplied_cleanly_in_same_worker():",
        "    assert 'CLAUDECODE' not in os.environ",
        "    assert not [k for k in os.environ if k.startswith('CLAUDE_CODE_')]",
        "    assert _under_tmp(os.environ.get('CLAUDE_CONFIG_DIR', ''))",
        "    assert os.environ.get('PYTEST_CLAUDE_ISOLATED') == '1'",
        "    assert os.environ.get('A4SX_TEST_NO_ANCESTOR_CLAUDE') == '1'",
        "    assert _under_tmp(os.environ.get('A4SX_CLAUDE', ''))",
        "    # Subprocess inherits clean isolated env",
        "    code = 'import json, os; print(json.dumps(dict(os.environ)))'",
        "    r = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=15)",
        "    assert r.returncode == 0, r.stderr",
        "    d = json.loads(r.stdout)",
        "    assert _under_tmp(d.get('CLAUDE_CONFIG_DIR', ''))",
        "    assert 'CLAUDECODE' not in d",
        "    assert not [k for k in d if k.startswith('CLAUDE_CODE_')]",
        "    assert d.get('PYTEST_CLAUDE_ISOLATED') == '1'",
        "    assert _under_tmp(d.get('A4SX_CLAUDE', ''))",
    ]
    probe = tmp_path / "test_probe_claude_isolation.py"
    probe.write_text("\n".join(probe_lines) + "\n", encoding="utf-8")
    dirty = dict(os.environ, CLAUDE_CODE_FOO="leaked", CLAUDECODE="1", CLAUDE_CONFIG_DIR="/nonexistent/host/claude")
    r = _run_nested_pytest(probe, env=dirty)
    assert r.returncode == 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"


def test_guarded_env_and_a4sx_stripped_child_stay_isolated():
    e = guarded_env({"CLAUDECODE": "1", "CLAUDE_CODE_FOO": "leak", "HOME": "/h"})
    assert "CLAUDECODE" not in e
    assert "CLAUDE_CODE_FOO" not in e
    assert e["PYTEST_CLAUDE_ISOLATED"] == "1"
    assert e["A4SX_TEST_NO_ANCESTOR_CLAUDE"] == "1"
    assert e["CLAUDE_CONFIG_DIR"] == guard.CLAUDE_ISOLATION_CONFIG_DIR
    assert e["A4SX_CLAUDE"] == guard.CLAUDE_ISOLATION_STUB
    assert e["BROWSER"] == guard.CLAUDE_ISOLATION_BROWSER_STUB
    assert e["PATH"].split(os.pathsep)[0] == guard.CLAUDE_ISOLATION_BIN_DIR

    # Child built with guarded_env({}) resolves only the stub
    code = (
        f"import importlib.util, json, os; "
        f"s = importlib.util.spec_from_file_location('m', {str(CLI_PATH)!r}); "
        f"m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
        f"print(json.dumps({{'resolved': m._claude_resolve(None)[0], 'iso': os.environ.get('PYTEST_CLAUDE_ISOLATED')}}))"
    )
    r = subprocess.run([sys.executable, "-c", code], env=guarded_env({}), capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["iso"] == "1"
    assert os.path.realpath(d["resolved"]) == os.path.realpath(guard.CLAUDE_ISOLATION_STUB)

    # Child that strips ALL A4SX_* and clears PATH internally still keeps PYTEST_CLAUDE_ISOLATED=1 and skips ~/.local/bin
    strip_code = (
        f"import importlib.util, json, os; "
        f"[os.environ.pop(k, None) for k in list(os.environ) if k.startswith('A4SX_')]; "
        f"os.environ['PATH'] = ''; "
        f"s = importlib.util.spec_from_file_location('m', {str(CLI_PATH)!r}); "
        f"m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
        f"print(json.dumps({{'resolved': m._claude_resolve(None)[0], 'iso': os.environ.get('PYTEST_CLAUDE_ISOLATED')}}))"
    )
    r2 = subprocess.run([sys.executable, "-c", strip_code], env=guarded_env({}), capture_output=True, text=True, timeout=30)
    assert r2.returncode == 0, r2.stderr
    d2 = json.loads(r2.stdout)
    assert d2["iso"] == "1"
    assert d2["resolved"] is None


def test_popen_hook_is_add_only_and_safe_under_simulated_win32(monkeypatch, tmp_path):
    """B1 + S1: in-process Popen hook adds missing isolation vars to raw env={...} without stripping
    explicit CLAUDECODE/CLAUDE_CODE_* or overwriting explicit CLAUDE_CONFIG_DIR/A4SX_CLAUDE/BROWSER,
    leaves CLAUDE_CONFIG_DIR unset when HOME is under temp, and never crashes when sys.platform='win32'."""
    code = "import json, os; print(json.dumps(dict(os.environ)))"

    # 1. Raw env with non-temp HOME gets missing isolation vars AND CLAUDE_CONFIG_DIR added (#3381)
    raw = {"HOME": "/nonexistent"}
    r = subprocess.run([sys.executable, "-c", code], env=raw, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    assert got["PYTEST_CLAUDE_ISOLATED"] == "1"
    assert got["A4SX_TEST_NO_ANCESTOR_CLAUDE"] == "1"
    assert got["PYTEST_CLAUDE_TEMP_ROOT"] == guard.CLAUDE_ISOLATION_TEMP_ROOT
    assert got["CLAUDE_CONFIG_DIR"] == guard.CLAUDE_ISOLATION_CONFIG_DIR

    # 1b. Raw env with HOME under temp root leaves CLAUDE_CONFIG_DIR unset; clean PATH without host claude/opener is untouched
    clean_bin = tmp_path / "clean_rg_bin"
    clean_bin.mkdir()
    raw_clean = {"HOME": str(tmp_path), "PATH": str(clean_bin)}
    r_clean = subprocess.run([sys.executable, "-c", code], env=raw_clean, capture_output=True, text=True, timeout=30)
    assert r_clean.returncode == 0, r_clean.stderr
    got_clean = json.loads(r_clean.stdout)
    assert "CLAUDE_CONFIG_DIR" not in got_clean
    assert got_clean["PATH"] == str(clean_bin)
    assert got["A4SX_CLAUDE"] == guard.CLAUDE_ISOLATION_STUB
    assert got["BROWSER"] == guard.CLAUDE_ISOLATION_BROWSER_STUB
    assert got["PATH"].split(os.pathsep)[0] == guard.CLAUDE_ISOLATION_BIN_DIR

    # 2. Explicit test values are NEVER stripped or overwritten (fixes B1(b) + S4)
    explicit = {
        "HOME": "/nonexistent",
        "CLAUDECODE": "1",
        "CLAUDE_CODE_OAUTH_TOKEN": "tok-test",
        "CLAUDE_CONFIG_DIR": "/custom/cfg",
        "A4SX_CLAUDE": "/custom/claude",
        "BROWSER": "/custom/browser",
    }
    r2 = subprocess.run([sys.executable, "-c", code], env=explicit, capture_output=True, text=True, timeout=30)
    assert r2.returncode == 0, r2.stderr
    got2 = json.loads(r2.stdout)
    assert got2["CLAUDECODE"] == "1"
    assert got2["CLAUDE_CODE_OAUTH_TOKEN"] == "tok-test"
    assert got2["CLAUDE_CONFIG_DIR"] == "/custom/cfg"
    assert got2["A4SX_CLAUDE"] == "/custom/claude"
    assert got2["BROWSER"] == "/custom/browser"
    assert got2["PYTEST_CLAUDE_ISOLATED"] == "1"

    # 3. Temp HOME without CLAUDE_CONFIG_DIR keeps CLAUDE_CONFIG_DIR unset (fixes B1(c))
    r3 = subprocess.run([sys.executable, "-c", code], env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
                        capture_output=True, text=True, timeout=30)
    assert r3.returncode == 0, r3.stderr
    got3 = json.loads(r3.stdout)
    assert "CLAUDE_CONFIG_DIR" not in got3

    # 4. Simulated win32 platform on Linux does not crash (fixes B1(d))
    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        r4 = subprocess.run([sys.executable, "-c", code], env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
                            capture_output=True, text=True, timeout=30)
        assert r4.returncode == 0, r4.stderr


def test_in_process_and_child_backstop_catches_all_spawn_routes_and_wrappers(tmp_path):
    """S2 + B1(a): catch shell strings, sh -c, env -i, timeout, xargs, nice, stdbuf, os.system,
    os.spawnv, os.posix_spawn, missing PATH -> defpath, while allowing temp-dir fake claude stubs
    (including mkdtemp under /tmp)."""
    # 1. Fake claude inside pytest tmp_path AND inside mkdtemp(/tmp) are both allowed
    session_fake = tmp_path / "claude"
    session_fake.write_text("#!/bin/sh\necho ok-temp-claude\n", encoding="utf-8")
    session_fake.chmod(0o755)
    r_ok = subprocess.run([str(session_fake)], capture_output=True, text=True, timeout=15)
    assert r_ok.returncode == 0 and r_ok.stdout.strip() == "ok-temp-claude"

    mkdtemp_dir = tempfile.mkdtemp(prefix="a4sx-mkdtemp-claude-")
    try:
        mkdtemp_fake = pathlib.Path(mkdtemp_dir) / "claude"
        mkdtemp_fake.write_text("#!/bin/sh\necho ok-mkdtemp-claude\n", encoding="utf-8")
        mkdtemp_fake.chmod(0o755)
        r_mk = subprocess.run([str(mkdtemp_fake)], capture_output=True, text=True, timeout=15)
        assert r_mk.returncode == 0 and r_mk.stdout.strip() == "ok-mkdtemp-claude"
    finally:
        shutil.rmtree(mkdtemp_dir, ignore_errors=True)

    # 2. Outside-temp claude binaries are REFUSED across all routes + wrappers (S2)
    bad = "/usr/local/bin/claude"
    for call in (
        lambda: subprocess.Popen([bad, "--version"]),
        lambda: subprocess.Popen(["/opt/claude.exe", "--version"]),
        lambda: subprocess.Popen(["/opt/claude.cmd", "--version"]),
        lambda: subprocess.Popen(f"{bad} --version", shell=True),
        lambda: subprocess.Popen("PATH=/usr/local/bin claude --version", shell=True),
        lambda: subprocess.Popen(["sh", "-c", f"{bad} --version"]),
        lambda: subprocess.Popen(["sh", "-c", "PATH=/usr/bin claude --version"]),
        lambda: subprocess.Popen(["env", "-i", "claude", "--version"]),
        lambda: subprocess.Popen(["env", "PATH=/usr/bin", "claude", "--version"]),
        lambda: subprocess.Popen(["timeout", "5", bad, "--version"]),
        lambda: subprocess.Popen(["timeout", "-s", "KILL", "5", bad, "--version"]),
        lambda: subprocess.Popen(["xargs", bad]),
        lambda: subprocess.Popen(["xargs", "-I{}", bad, "{}"]),
        lambda: subprocess.Popen(["nice", "-n", "10", bad, "--version"]),
        lambda: subprocess.Popen(["stdbuf", "-oL", bad, "--version"]),
        lambda: os.system(f"{bad} --version"),
        lambda: os.system("PATH=/usr/bin claude --version"),
        lambda: os.spawnv(os.P_WAIT, bad, [bad]),
        lambda: os.posix_spawn(bad, [bad], {}),
    ):
        with pytest.raises(PermissionError, match="Claude isolation guard"):
            call()

    # 3. Child process checks via sitecustomize.py (S2 + wrappers)
    code = (
        "import os, subprocess, sys\n"
        "bad, session_fake = '/usr/local/bin/claude', sys.argv[1]\n"
        "cases = [\n"
        "    lambda: subprocess.Popen([bad, '--version']),\n"
        "    lambda: subprocess.Popen(['/opt/claude.exe', '--version']),\n"
        "    lambda: subprocess.Popen(['/opt/claude.cmd', '--version']),\n"
        "    lambda: subprocess.Popen(f'{bad} --version', shell=True),\n"
        "    lambda: subprocess.Popen('PATH=/usr/local/bin claude --version', shell=True),\n"
        "    lambda: subprocess.Popen(['sh', '-c', f'{bad} --version']),\n"
        "    lambda: subprocess.Popen(['sh', '-c', 'PATH=/usr/bin claude --version']),\n"
        "    lambda: subprocess.Popen(['env', '-i', 'claude', '--version']),\n"
        "    lambda: subprocess.Popen(['env', 'PATH=/usr/bin', 'claude', '--version']),\n"
        "    lambda: subprocess.Popen(['timeout', '5', bad, '--version']),\n"
        "    lambda: subprocess.Popen(['xargs', bad]),\n"
        "    lambda: os.system(f'{bad} --version'),\n"
        "    lambda: os.system('PATH=/usr/bin claude --version'),\n"
        "    lambda: os.spawnv(os.P_WAIT, bad, [bad]),\n"
        "    lambda: os.posix_spawn(bad, [bad], {}),\n"
        "]\n"
        "for i, fn in enumerate(cases):\n"
        "    try:\n"
        "        fn()\n"
        "        raise AssertionError(f'case {i} did not raise PermissionError')\n"
        "    except PermissionError as e:\n"
        "        assert 'Claude isolation guard' in str(e), (i, str(e))\n"
        "r = subprocess.run([session_fake], capture_output=True, text=True, timeout=15)\n"
        "assert r.returncode == 0 and r.stdout.strip() == 'ok-temp-claude', (r.returncode, r.stdout, r.stderr)\n"
        "print('backstop-all-ok')\n"
    )
    r = subprocess.run(
        [sys.executable, "-c", code, str(session_fake)],
        env=guarded_env({}), capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    assert r.stdout.strip() == "backstop-all-ok"


def test_desktop_opener_guard_blocks_all_openers_in_process_and_child(monkeypatch, tmp_path):
    """#3381 B2/S1/S2: refuse every known desktop opener (direct, sh -c, shell=True, env, setsid, timeout,
    xargs, os.system, os.spawnv, os.posix_spawn, os.startfile, webbrowser.*) both in-process and in child
    Python processes, AND verify python -I children hit the PATH/BROWSER refusal stubs."""
    import webbrowser

    url = "https://example.invalid/login"
    # 1. Every CLI opener in-process (direct argv, env, setsid, timeout, xargs)
    opener_argvs = [
        ["/usr/bin/xdg-open", url],
        ["/usr/bin/gio", "open", url],
        ["/usr/bin/wslview", url],
        ["/usr/bin/wsl-open", url],
        ["/mnt/c/Windows/explorer.exe", url],
        ["/usr/bin/explorer", url],
        ["/mnt/c/Windows/System32/rundll32.exe", "url.dll,FileProtocolHandler", url],
        ["/usr/bin/rundll32", "url.dll,FileProtocolHandler", url],
        ["/mnt/c/Windows/System32/cmd.exe", "/c", "start", url],
        ["/usr/bin/cmd", "/c", "start", url],
        ["/usr/bin/cmd.exe", "/c", f"start {url}"],
        ["/usr/bin/start", url],
        ["/usr/bin/open", url],
        ["/usr/bin/osascript", "-e", 'open location "https://example.invalid"'],
        ["/usr/bin/sensible-browser", url],
        ["/usr/bin/x-www-browser", url],
        ["/usr/bin/firefox", url],
        ["/usr/bin/gnome-open", url],
        ["/usr/bin/gvfs-open", url],
        ["/usr/bin/kde-open5", url],
        ["powershell.exe", "-c", f"Start-Process {url}"],
        ["powershell", "-Command", f"Start-Process {url}"],
        ["pwsh", "-c", f"Start-Process {url}"],
        ["powershell.exe", "-c", f"start {url}"],
        ["pwsh", "-c", f"Invoke-Item {url}"],
    ]
    for argv in opener_argvs:
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            subprocess.Popen(argv)
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            subprocess.Popen(["env", *argv])
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            subprocess.Popen(["setsid", "-w", *argv])
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            subprocess.Popen(["timeout", "5", *argv])
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            subprocess.Popen(["xargs", *argv])

    opener_shells = [
        f"/usr/bin/xdg-open {url}",
        f"/usr/bin/gio open {url}",
        f"/usr/bin/wslview {url}",
        f"/usr/bin/wsl-open {url}",
        f"/mnt/c/Windows/explorer.exe {url}",
        f"/usr/bin/rundll32 url.dll,FileProtocolHandler {url}",
        f"cmd /c start {url}",
        f"cmd.exe /c start {url}",
        f"/usr/bin/start {url}",
        f"/usr/bin/open {url}",
        "/usr/bin/osascript -e 'display dialog 1'",
        f"/usr/bin/sensible-browser {url}",
        f"/usr/bin/x-www-browser {url}",
        f"/usr/bin/firefox {url}",
        f"/usr/bin/gnome-open {url}",
        f"/usr/bin/gvfs-open {url}",
        f"/usr/bin/kde-open5 {url}",
        f"setsid -w /usr/bin/xdg-open {url}",
        f"powershell.exe -c 'Start-Process {url}'",
        f"pwsh -c 'Start-Process {url}'",
    ]
    for cmd in opener_shells:
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            subprocess.Popen(cmd, shell=True)
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            subprocess.Popen(["sh", "-c", cmd])
        with pytest.raises(PermissionError, match="desktop-opener guard"):
            os.system(cmd)

    # os.spawnv / os.posix_spawn
    with pytest.raises(PermissionError, match="desktop-opener guard"):
        os.spawnv(os.P_WAIT, "/usr/bin/xdg-open", ["/usr/bin/xdg-open", url])
    with pytest.raises(PermissionError, match="desktop-opener guard"):
        os.posix_spawn("/usr/bin/open", ["/usr/bin/open", url], {})

    # 2. webbrowser.open / open_new / open_new_tab / get
    # The review #3379 S2 fixture (tests/conftest.py) refuses open* with pytest.fail for every test; layer this guard
    # over that refusal for this block (patch_webbrowser wraps whatever is there), so it is this guard that answers.
    with monkeypatch.context() as mp:
        for fn_name in ("open", "open_new", "open_new_tab", "get"):
            mp.setattr(webbrowser, fn_name, getattr(webbrowser, fn_name))
        guard.netguard_site.patch_webbrowser(webbrowser)
        for fn_name, args in (
            ("open", (url,)),
            ("open_new", (url,)),
            ("open_new_tab", (url,)),
            ("get", ()),
        ):
            with pytest.raises(PermissionError, match="desktop-opener guard"):
                getattr(webbrowser, fn_name)(*args)

    # 3. os.startfile (test directly on Windows, or via simulated attribute on POSIX)
    if hasattr(os, "startfile"):
        with monkeypatch.context() as mp:   # over the review #3379 S2 fixture's own refusal, as for webbrowser above
            mp.setattr(os, "startfile", os.startfile)
            guard.netguard_site.patch_os_startfile()
            with pytest.raises(PermissionError, match="desktop-opener guard"):
                os.startfile(url)
    else:
        with monkeypatch.context() as mp:
            mp.setattr(os, "startfile", lambda p: None, raising=False)
            guard.netguard_site.patch_os_startfile()
            with pytest.raises(PermissionError, match="desktop-opener guard"):
                os.startfile(url)

    # 4. Positive controls: temp-root fake opener stub IS allowed; non-opener args ('echo open', 'echo start') allowed
    fake_opener = tmp_path / "xdg-open"
    fake_opener.write_text("#!/bin/sh\necho fake-opener-ok\n", encoding="utf-8")
    fake_opener.chmod(0o755)
    r_fake = subprocess.run([str(fake_opener), url], capture_output=True, text=True, timeout=15)
    assert r_fake.returncode == 0 and r_fake.stdout.strip() == "fake-opener-ok"

    r_echo = subprocess.run("echo open start", shell=True, capture_output=True, text=True, timeout=15)
    assert r_echo.returncode == 0 and r_echo.stdout.strip() == "open start"

    # Monkeypatching webbrowser.open works cleanly
    seen = []
    with monkeypatch.context() as mp:
        mp.setattr(webbrowser, "open", lambda u: seen.append(u) or True)
        assert webbrowser.open(url) is True
        assert seen == [url]

    # 5. Child Python process via sitecustomize.py enforces all openers + webbrowser.* + setsid
    child_code = (
        "import os, subprocess, sys, webbrowser\n"
        "url = 'https://example.invalid/login'\n"
        "cases = [\n"
        "    lambda: subprocess.Popen(['/usr/bin/xdg-open', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/gio', 'open', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/wslview', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/wsl-open', url]),\n"
        "    lambda: subprocess.Popen(['/mnt/c/Windows/explorer.exe', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/rundll32', 'url.dll,FileProtocolHandler', url]),\n"
        "    lambda: subprocess.Popen(['cmd', '/c', 'start', url]),\n"
        "    lambda: subprocess.Popen(['cmd.exe', '/c', 'start', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/start', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/open', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/osascript', '-e', 'beep']),\n"
        "    lambda: subprocess.Popen(['/usr/bin/sensible-browser', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/x-www-browser', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/firefox', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/gnome-open', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/gvfs-open', url]),\n"
        "    lambda: subprocess.Popen(['/usr/bin/kde-open5', url]),\n"
        "    lambda: subprocess.Popen(['setsid', '-w', '/usr/bin/xdg-open', url]),\n"
        "    lambda: subprocess.Popen(['powershell.exe', '-c', f'Start-Process {url}']),\n"
        "    lambda: subprocess.Popen(['pwsh', '-c', f'Start-Process {url}']),\n"
        "    lambda: subprocess.Popen(['sh', '-c', f'/usr/bin/wslview {url}']),\n"
        "    lambda: os.system(f'/mnt/c/Windows/explorer.exe {url}'),\n"
        "    lambda: webbrowser.open(url),\n"
        "    lambda: webbrowser.open_new(url),\n"
        "    lambda: webbrowser.open_new_tab(url),\n"
        "    lambda: webbrowser.get(),\n"
        "]\n"
        "for i, fn in enumerate(cases):\n"
        "    try:\n"
        "        fn()\n"
        "        raise AssertionError(f'child opener case {i} did not raise PermissionError')\n"
        "    except PermissionError as e:\n"
        "        assert 'desktop-opener guard' in str(e), (i, str(e))\n"
        "r = subprocess.run([sys.argv[1], url], capture_output=True, text=True, timeout=15)\n"
        "assert r.returncode == 0 and r.stdout.strip() == 'fake-opener-ok'\n"
        "print('child-openers-ok')\n"
    )
    r_child = subprocess.run(
        [sys.executable, "-c", child_code, str(fake_opener)],
        env=guarded_env({}), capture_output=True, text=True, timeout=30,
    )
    assert r_child.returncode == 0, f"STDOUT:\n{r_child.stdout}\nSTDERR:\n{r_child.stderr}"
    assert r_child.stdout.strip() == "child-openers-ok"


def test_python_isolated_mode_child_hits_path_and_browser_refusal_stubs():
    """#3381 B2: python -I skips sitecustomize.py, so PATH opener stubs + BROWSER stub must block
    xdg-open and webbrowser.open(...) even inside python3 -I children."""
    code = (
        "import json, os, shutil, subprocess, webbrowser\n"
        "xdg = shutil.which('xdg-open')\n"
        "r_xdg = subprocess.run(['xdg-open', 'https://example.invalid/login'], capture_output=True, text=True, timeout=15)\n"
        "browser_env = os.environ.get('BROWSER', '')\n"
        "wb_ctrl = webbrowser.get()\n"
        "wb_res = webbrowser.open('https://example.invalid/login')\n"
        "print(json.dumps({\n"
        "    'xdg': xdg,\n"
        "    'xdg_rc': r_xdg.returncode,\n"
        "    'xdg_err': r_xdg.stderr.strip(),\n"
        "    'browser': browser_env,\n"
        "    'wb_name': getattr(wb_ctrl, 'name', ''),\n"
        "    'wb_res': wb_res,\n"
        "}))\n"
    )
    r = subprocess.run(
        [sys.executable, "-I", "-c", code],
        env=guarded_env({"PATH": "/usr/bin:/bin", "DISPLAY": ":0"}),
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    d = json.loads(r.stdout)
    assert os.path.realpath(d["xdg"]) == os.path.realpath(os.path.join(guard.CLAUDE_ISOLATION_BIN_DIR, "xdg-open"))
    assert d["xdg_rc"] == guard.CLAUDE_ISOLATION_STUB_EXIT
    assert "refused under pytest" in d["xdg_err"].lower()
    assert os.path.realpath(d["browser"]) == os.path.realpath(guard.CLAUDE_ISOLATION_BROWSER_STUB)
    assert os.path.realpath(d["wb_name"]) == os.path.realpath(guard.CLAUDE_ISOLATION_BROWSER_STUB)
    assert d["wb_res"] is True
    hits = guard.consume_opener_refusal_log()
    assert any(h.startswith("xdg-open ") and "https://example.invalid/login" in h for h in hits), hits
    assert any(h.startswith("browser ") and "https://example.invalid/login" in h for h in hits), hits


def test_cli_contract_isolated_env_sets_claude_isolation_switches(tmp_path):
    from tests.cli_contract import IsolatedCliEnv
    with IsolatedCliEnv(tmp_path / "contract") as cli_env:
        env = cli_env.build_env()
        assert env.get("PYTEST_CLAUDE_ISOLATED") == "1"
        assert env.get("A4SX_TEST_NO_ANCESTOR_CLAUDE") == "1"
        assert _is_under_tempdir(env.get("CLAUDE_CONFIG_DIR", ""))


def test_conformance_proxy_env_sets_explicit_temp_home(tmp_path):
    from tests.conformance._proc import proxy_env
    env = proxy_env(tmp_path / "run")
    assert "CLAUDE_CONFIG_DIR" not in env
    assert _is_under_tempdir(env["HOME"])
    assert os.path.realpath(env["HOME"]) == os.path.realpath(str(tmp_path / "home"))
    assert os.path.isdir(env["HOME"])


@contextlib.contextmanager
def _non_temp_standin_dir():
    """Create a temporary stand-in directory strictly outside CLAUDE_ISOLATION_TEMP_ROOT."""
    base = "/var/tmp" if os.path.isdir("/var/tmp") and os.access("/var/tmp", os.W_OK) else None
    if base and guard._is_under_claude_temp(base):
        base = None
    if base is None:
        pytest.skip("no writable directory outside CLAUDE_ISOLATION_TEMP_ROOT for stand-in test")
    d = tempfile.mkdtemp(prefix="a4sx-pytest-standin-", dir=base)
    try:
        yield pathlib.Path(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _write_standin(directory: pathlib.Path, name: str, calls_log: pathlib.Path) -> pathlib.Path:
    bin_path = directory / name
    bin_path.write_text(
        "#!/bin/sh\n"
        f"printf '%s %s\n' '{name}' \"$*\" >> '{calls_log}'\n"
        "exit 0\n",
        encoding="utf-8",
    )
    bin_path.chmod(0o755)
    return bin_path


def test_python_isolated_mode_browser_stub_exits_zero_and_prevents_chrome_fallback():
    """#3381 delta 2 B2: BROWSER stub exits 0 after logging to CLAUDE_ISOLATION_OPENER_LOG so Python's
    webbrowser stops immediately and NEVER falls through to google-chrome/chromium/www-browser stand-ins."""
    with _non_temp_standin_dir() as standin_dir:
        calls_log = standin_dir / "standin_calls.log"
        browsers = ("google-chrome", "chromium", "chromium-browser", "www-browser")
        for name in browsers:
            _write_standin(standin_dir, name, calls_log)

        url = "https://example.invalid/chrome-fallback"
        code = (
            "import json, subprocess, webbrowser\n"
            f"url = {url!r}\n"
            "wb_res = webbrowser.open(url)\n"
            "direct = {}\n"
            f"for b in {browsers!r}:\n"
            "    r = subprocess.run([b, url], capture_output=True, text=True, timeout=15)\n"
            "    direct[b] = {'rc': r.returncode, 'err': r.stderr.strip()}\n"
            "print(json.dumps({'wb_res': wb_res, 'direct': direct}))\n"
        )
        r = subprocess.run(
            [sys.executable, "-I", "-c", code],
            env=guarded_env({"PATH": str(standin_dir), "DISPLAY": ":0", "TERM": "xterm"}),
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        d = json.loads(r.stdout)
        assert d["wb_res"] is True
        for b in browsers:
            assert d["direct"][b]["rc"] == guard.CLAUDE_ISOLATION_STUB_EXIT, (b, d["direct"][b])
            assert "refused under pytest" in d["direct"][b]["err"].lower(), (b, d["direct"][b])
        assert not calls_log.exists() or calls_log.read_text(encoding="utf-8").strip() == ""
        hits = guard.consume_opener_refusal_log()
        assert any(h.startswith("browser ") and url in h for h in hits), hits
        for b in browsers:
            assert any(h.startswith(f"{b} ") and url in h for h in hits), (b, hits)


def test_mutated_inherited_path_still_isolates_python_i_child(monkeypatch):
    """#3381 delta 2: when a test mutates os.environ['PATH'] to put a non-temp dir first (or removes
    CLAUDE_ISOLATION_BIN_DIR), an inherited-env (env=None) python -I child still gets stub bin/ first."""
    with _non_temp_standin_dir() as standin_dir:
        calls_log = standin_dir / "standin_calls.log"
        _write_standin(standin_dir, "xdg-open", calls_log)
        _write_standin(standin_dir, "google-chrome", calls_log)

        url = "https://example.invalid/inherited-path"
        code = (
            "import json, subprocess\n"
            f"url = {url!r}\n"
            "r1 = subprocess.run(['xdg-open', url], capture_output=True, text=True, timeout=15)\n"
            "r2 = subprocess.run(['google-chrome', url], capture_output=True, text=True, timeout=15)\n"
            "print(json.dumps({'xdg_rc': r1.returncode, 'chrome_rc': r2.returncode}))\n"
        )
        for mutated_path in (f"{standin_dir}{os.pathsep}{os.environ['PATH']}", str(standin_dir)):
            monkeypatch.setenv("PATH", mutated_path)
            r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=30)
            assert r.returncode == 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
            d = json.loads(r.stdout)
            assert d["xdg_rc"] == guard.CLAUDE_ISOLATION_STUB_EXIT
            assert d["chrome_rc"] == guard.CLAUDE_ISOLATION_STUB_EXIT
            assert os.environ["PATH"] == mutated_path
            hits = guard.consume_opener_refusal_log()
            assert any(h.startswith("xdg-open ") and url in h for h in hits), hits
            assert any(h.startswith("google-chrome ") and url in h for h in hits), hits
        assert not calls_log.exists() or calls_log.read_text(encoding="utf-8").strip() == ""


@pytest.mark.exact_child_path
def test_exact_child_path_marker_preserves_path_while_keeping_guards(monkeypatch):
    """#3381 delta 2 + delta 3 B1: @pytest.mark.exact_child_path keeps safe child PATH verbatim
    while keeping BROWSER, A4SX_CLAUDE, CLAUDE_CONFIG_DIR, and check_claude_popen active, AND
    refuses (PermissionError) if child PATH resolves claude or ANY stubbed opener/browser/shell
    outside CLAUDE_ISOLATION_TEMP_ROOT (both explicit env= and inherited env=None)."""
    code = "import json, os; print(json.dumps(dict(os.environ)))"
    safe_path = "/person/bin:/person/sbin"
    r = subprocess.run(
        [sys.executable, "-c", code],
        env=guarded_env({"PATH": safe_path, "HOME": "/nonexistent"}),
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    assert got["PATH"] == safe_path
    assert got["BROWSER"] == guard.CLAUDE_ISOLATION_BROWSER_STUB
    assert got["A4SX_CLAUDE"] == guard.CLAUDE_ISOLATION_STUB
    assert got["CLAUDE_CONFIG_DIR"] == guard.CLAUDE_ISOLATION_CONFIG_DIR

    # Inherited env=None also keeps a safe mutated PATH untouched under @pytest.mark.exact_child_path
    monkeypatch.setenv("PATH", safe_path)
    r_inh = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert r_inh.returncode == 0, r_inh.stderr
    assert json.loads(r_inh.stdout)["PATH"] == safe_path

    # B1: a PATH that resolves claude or any stubbed name outside temp root MUST fail loudly
    for probe_bin in ("claude", "xdg-open", "pwsh", "powershell", "cmd.exe", "explorer", "start", "google-chrome"):
        with _non_temp_standin_dir() as standin_dir:
            calls_log = standin_dir / "standin_calls.log"
            _write_standin(standin_dir, probe_bin, calls_log)
            # Explicit env via guarded_env -> refused
            with pytest.raises(PermissionError, match="exact_child_path"):
                guarded_env({"PATH": str(standin_dir)})
            # Direct raw env via _isolate_claude_child_env (Popen/exec hook) -> refused
            with pytest.raises(PermissionError, match="exact_child_path"):
                guard._isolate_claude_child_env({"PATH": str(standin_dir), "HOME": "/nonexistent"})
            # Inherited env=None with stand-in dir alone or ahead of stub bin -> refused before spawn
            for bad_path in (str(standin_dir), f"{standin_dir}{os.pathsep}{guard.CLAUDE_ISOLATION_BIN_DIR}"):
                monkeypatch.setenv("PATH", bad_path)
                with pytest.raises(PermissionError, match="exact_child_path"):
                    subprocess.run(
                        [sys.executable, "-I", "-c", f"import subprocess; subprocess.run([{probe_bin!r}])"],
                        capture_output=True, text=True, timeout=15,
                    )
            assert not calls_log.exists() or calls_log.read_text(encoding="utf-8").strip() == ""

    # check_claude_popen remains active for both claude and desktop openers
    monkeypatch.setenv("PATH", safe_path)
    with pytest.raises(PermissionError, match="desktop-opener guard"):
        subprocess.Popen(["/usr/bin/xdg-open", "https://example.invalid/exact-path"])
    with pytest.raises(PermissionError, match="Claude isolation guard"):
        subprocess.Popen(["/usr/bin/claude", "--version"])


def test_powershell_cmd_explorer_start_and_browser_stubs_in_python_i():
    """#3381 delta 2 S: PATH stubs for pwsh, powershell, powershell.exe, cmd.exe, explorer.exe, and start
    shadow non-temp stand-ins in python -I children, log to CLAUDE_ISOLATION_OPENER_LOG, and exit 97."""
    with _non_temp_standin_dir() as standin_dir:
        calls_log = standin_dir / "standin_calls.log"
        targets = (
            ("pwsh", ["-EncodedCommand", "UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA="]),
            ("pwsh", ["-c", "start example.invalid"]),
            ("pwsh", ["-File", "script.ps1"]),
            ("powershell", ["-c", "Start-Process https://example.invalid"]),
            ("powershell.exe", ["-c", "Invoke-Item https://example.invalid"]),
            ("cmd.exe", ["/c", "start", "https://example.invalid"]),
            ("explorer.exe", ["https://example.invalid"]),
            ("start", ["https://example.invalid"]),
        )
        for bin_name in {t[0] for t in targets}:
            _write_standin(standin_dir, bin_name, calls_log)

        code = (
            "import json, subprocess\n"
            f"targets = {targets!r}\n"
            "results = []\n"
            "for name, args in targets:\n"
            "    r = subprocess.run([name, *args], capture_output=True, text=True, timeout=15)\n"
            "    results.append({'name': name, 'rc': r.returncode, 'err': r.stderr.strip()})\n"
            "print(json.dumps(results))\n"
        )
        r = subprocess.run(
            [sys.executable, "-I", "-c", code],
            env=guarded_env({"PATH": str(standin_dir)}),
            capture_output=True, text=True, timeout=30,
        )
        assert r.returncode == 0, f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        results = json.loads(r.stdout)
        for item in results:
            assert item["rc"] == guard.CLAUDE_ISOLATION_STUB_EXIT, item
            assert "refused under pytest" in item["err"].lower(), item
        assert not calls_log.exists() or calls_log.read_text(encoding="utf-8").strip() == ""
        hits = guard.consume_opener_refusal_log()
        for bin_name in ("pwsh", "powershell", "powershell.exe", "cmd.exe", "explorer.exe", "start"):
            assert any(h.startswith(f"{bin_name} ") for h in hits), (bin_name, hits)


def test_teardown_fails_when_child_invokes_browser_or_opener_stub(tmp_path):
    """#3381 delta 3 S (kills M26): a test whose python -I child invokes the BROWSER stub
    (webbrowser.open) or a PATH opener stub MUST fail at teardown reporting CLAUDE_ISOLATION_OPENER_LOG,
    while draining the log so subsequent clean tests in the same worker pass."""
    probe = tmp_path / "test_probe_opener_teardown.py"
    probe.write_text(
        "import subprocess, sys\n"
        "\n"
        "def test_webbrowser_stub_triggers_teardown_error():\n"
        "    r = subprocess.run(\n"
        "        [sys.executable, '-I', '-c', \"import webbrowser; assert webbrowser.open('https://example.invalid/m26-wb')\"],\n"
        "        capture_output=True, text=True, timeout=15,\n"
        "    )\n"
        "    assert r.returncode == 0, r.stderr\n"
        "\n"
        "def test_opener_stub_triggers_teardown_error():\n"
        "    r = subprocess.run(\n"
        "        [sys.executable, '-I', '-c', \"import subprocess; subprocess.run(['xdg-open', 'https://example.invalid/m26-xdg'])\"],\n"
        "        capture_output=True, text=True, timeout=15,\n"
        "    )\n"
        "    assert r.returncode == 0, r.stderr\n"
        "\n"
        "def test_clean_followup_passes_after_drain():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    r = _run_nested_pytest(probe, "--tb=short")
    out = r.stdout + "\n" + r.stderr
    assert r.returncode != 0, f"expected nested pytest to fail at teardown (M26), got rc=0:\n{out}"
    assert "CLAUDE_ISOLATION_OPENER_LOG" in out, out
    assert "browser https://example.invalid/m26-wb" in out, out
    assert "xdg-open https://example.invalid/m26-xdg" in out, out
    assert "ERROR at teardown of test_webbrowser_stub_triggers_teardown_error" in out, out
    assert "ERROR at teardown of test_opener_stub_triggers_teardown_error" in out, out
    assert "3 passed, 2 errors" in out, out
