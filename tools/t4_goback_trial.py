#!/usr/bin/env python3
"""Target T4 end-to-end go-back trial script.

Exercises a realistic 4-binary desktop app install (a4sx-mesh, a4sx,
a4sx-ipc-proxy, a4sx-watchdog) with sibling SHA-256 pins and isolated user
state (cells.json, cell key, ui-prefs.json) against the repository's real
Go desktop updater (internal/install.ApplyDesktopUpdate) and host watchdog
(internal/orchestrator.RunHost) with A4SX_ROLLBACK_JOURNAL=1.

Cases:
  1. broken-start:
     Install good vN (0.1.5) -> apply broken vN+1 (0.1.6) that crashes on
     boot -> must roll back within --deadline-seconds to vN with all 4
     binaries matching vN's exact pre-swap SHA-256 (zero bundle mismatch),
     vN starting cleanly and verifying sibling SHA-256 pins, cells.json +
     key + ui-prefs.json byte-for-byte intact and readable, and BOTH
     update-state.json (v1) and update-state-v2.json (v2) recording
     state == "rolled_back" with "0.1.6" in bad_versions.
  2. network-outage:
     Install good vN (0.1.5) -> apply healthy vN+1 (0.1.6) with unreachable
     registry/network (A4SX_REGISTRY_URL=http://127.0.0.1:1) -> must commit
     healthy (state == "committed" in v1 and v2 journals), clean up .prev.*
     backups, keep all 4 binaries on vN+1, and NEVER add "0.1.6" to
     bad_versions.
  3. broken-watchdog:
     Install good vN (0.1.5) -> apply double-broken vN+1 (0.1.6) where BOTH
     the new a4sx-watchdog (exit 43) AND the new a4sx-mesh (exit 42) crash on
     startup -> the real unexchanged cmd/a4sx-recover binary (built into a
     separate recover_dir never touched by ApplyDesktopUpdate) must roll back
     all 4 binaries (including a4sx-watchdog) to vN within --deadline-seconds,
     with BOTH restored vN a4sx-mesh and vN a4sx-watchdog starting cleanly and
     passing sibling SHA-256 verification, user state intact, and v1 + v2
     journals recording state == "rolled_back" with "0.1.6" in bad_versions.

Pure Python 3 stdlib, cross-platform (Windows, Linux, macOS), zero network,
and 100% isolated inside a private temporary directory (no writes to real
user home, registry, or Task Scheduler).
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any
import zipfile

SCHEMA_VERSION = 1
DEFAULT_VN = "0.1.5"
DEFAULT_VN1 = "0.1.6"
DEFAULT_DEADLINE_SECONDS = 120.0
DEFAULT_WATCHDOG_IDLE_TIMEOUT = 1.0
UNREACHABLE_REGISTRY_URL = "http://127.0.0.1:1"
BUNDLED_CLI_MISMATCH_MSG = (
    "The a4sx in this folder doesn't belong to this version of the app. "
    "Download the app again."
)

BIN_ROLES: tuple[str, ...] = (
    "a4sx-mesh",
    "a4sx",
    "a4sx-ipc-proxy",
    "a4sx-watchdog",
)
SIBLING_ROLES: tuple[str, ...] = (
    "a4sx",
    "a4sx-ipc-proxy",
    "a4sx-watchdog",
)

CELL_MESH_ID = "msh_trialmesh00000001"
CELL_INSTANCE_ID = "ins_trialcell00000001"
CELL_NAME = "trial-cell"
CELL_KEY_REL = f"cells/{CELL_MESH_ID}/{CELL_NAME}.key"

_PREV_BACKUP_RE = re.compile(r"\.prev\.[0-9a-f]{8,32}$")
_OLD_BACKUP_RE = re.compile(r"\.old\.[0-9a-f]{8,32}$")


@dataclass(frozen=True)
class PlatformLayout:
    os_name: str  # "windows" | "linux" | "darwin"
    exe_suffix: str
    archive_kind: str  # "zip" | "tar.gz" | "app.tar.gz"
    app_bundle_name: str = ""

    def binary_filename(self, role: str) -> str:
        return f"{role}{self.exe_suffix}"

    def binary_relpath(self, role: str) -> Path:
        name = self.binary_filename(role)
        if self.os_name == "darwin":
            return Path(self.app_bundle_name) / "Contents" / "MacOS" / name
        return Path(name)

    def binary_path(self, install_dir: Path, role: str) -> Path:
        return install_dir / self.binary_relpath(role)

    def apply_target_path(self, install_dir: Path) -> Path:
        if self.os_name == "windows":
            return install_dir
        if self.os_name == "darwin":
            return install_dir / self.app_bundle_name
        return install_dir / self.binary_filename("a4sx-mesh")

    def backup_scan_dir(self, install_dir: Path) -> Path:
        return install_dir


def detect_platform_layout(os_override: str | None = None) -> PlatformLayout:
    raw = (os_override or platform.system()).strip().lower()
    if raw.startswith("win"):
        return PlatformLayout(os_name="windows", exe_suffix=".exe", archive_kind="zip")
    if raw in ("darwin", "macos", "osx"):
        return PlatformLayout(
            os_name="darwin",
            exe_suffix="",
            archive_kind="app.tar.gz",
            app_bundle_name="a4sx Mesh.app",
        )
    return PlatformLayout(os_name="linux", exe_suffix="", archive_kind="tar.gz")


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str
    expected: Any = None
    actual: Any = None


@dataclass
class CaseReport:
    case_id: str
    description: str
    passed: bool
    elapsed_seconds: float
    checks: list[CheckResult] = field(default_factory=list)
    diagnostics: dict[str, Any] = field(default_factory=dict)


@dataclass
class BundleBuild:
    version: str
    mode: str  # "good" | "crash"
    fixture_kind: str  # "go" | "shim"
    root_dir: Path
    files: dict[str, Path]
    hashes: dict[str, str]


@dataclass
class IsolatedCaseEnv:
    case_root: Path
    home_dir: Path
    state_root: Path
    state_a4sx: Path
    install_dir: Path
    orchestrator_dir: Path
    host_manifest_path: Path
    journal_v1_path: Path
    journal_v2_path: Path
    cells_path: Path
    key_path: Path
    ui_prefs_path: Path
    env: dict[str, str]
    baseline_user_state_hashes: dict[str, str]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _chmod_private_dir(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o700)


def _chmod_private_file(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o600)


def _chmod_exec(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o755)


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(path.parent)
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_text(data, encoding="utf-8")
    _chmod_private_file(path)


def snapshot_user_state(state_a4sx: Path) -> dict[str, str]:
    targets = {
        "cells.json": state_a4sx / "cells.json",
        f"keys/{CELL_KEY_REL}": state_a4sx / "keys" / Path(CELL_KEY_REL),
        "ui-prefs.json": state_a4sx / "ui-prefs.json",
    }
    return {
        rel: sha256_file(p)
        for rel, p in targets.items()
        if p.is_file() and not p.is_symlink()
    }


def seed_isolated_env(
    case_root: Path,
    layout: PlatformLayout,
    *,
    registry_url: str | None = None,
    rollback_journal_enabled: bool = True,
) -> IsolatedCaseEnv:
    """Create 100% isolated home, state, and install directories with seeded user data."""
    case_root = case_root.resolve()
    case_root.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(case_root)

    home_dir = case_root / "home"
    state_root = case_root / "state"
    state_a4sx = state_root / "a4sx"
    install_dir = case_root / "install"
    orchestrator_dir = state_a4sx / "orchestrator"
    keys_mesh_dir = state_a4sx / "keys" / "cells" / CELL_MESH_ID
    config_dir = home_dir / ".config" / "a4sx"

    for d in (
        home_dir,
        home_dir / ".config",
        config_dir,
        state_root,
        state_a4sx,
        state_a4sx / "keys",
        state_a4sx / "keys" / "cells",
        keys_mesh_dir,
        orchestrator_dir,
        install_dir,
    ):
        d.mkdir(parents=True, exist_ok=True)
        _chmod_private_dir(d)

    cells_path = state_a4sx / "cells.json"
    key_path = state_a4sx / "keys" / Path(CELL_KEY_REL)
    sidecar_path = keys_mesh_dir / f"{CELL_NAME}.json"
    ui_prefs_path = state_a4sx / "ui-prefs.json"
    journal_v1_path = orchestrator_dir / "update-state.json"
    journal_v2_path = orchestrator_dir / "update-state-v2.json"
    lock_path = orchestrator_dir / "orchestrator.lock"
    host_manifest_path = orchestrator_dir / "host-manifest.json"

    _write_private_json(
        cells_path,
        {
            "v": 1,
            "default": CELL_INSTANCE_ID,
            "cells": [
                {
                    "instance_id": CELL_INSTANCE_ID,
                    "name": CELL_NAME,
                    "mesh_id": CELL_MESH_ID,
                    "mesh_name": "trial-mesh",
                    "key": CELL_KEY_REL,
                }
            ],
        },
    )
    _write_private_json(
        key_path,
        {
            "v": 1,
            "fixture": "t4-goback-trial-synthetic-cell-key",
            "cell": CELL_NAME,
            "instance_id": CELL_INSTANCE_ID,
        },
    )
    _write_private_json(
        sidecar_path,
        {
            "v": 1,
            "name": CELL_NAME,
            "mesh_id": CELL_MESH_ID,
            "instance_id": CELL_INSTANCE_ID,
        },
    )
    _write_private_json(
        ui_prefs_path,
        {
            "start_hidden": False,
            "back_to_last_good": True,
        },
    )
    _write_private_json(
        host_manifest_path,
        {
            "v": 1,
            "install_dir": str(install_dir),
            "journal_path": str(journal_v1_path),
            "lock_path": str(lock_path),
            "probe_interval_sec": 1,
            "required_soak_sec": 2,
            "targets": [],
        },
    )

    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if ku.startswith("A4SX_") or ku.startswith("AGENT_MDX_"):
            continue
        env[k] = v

    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["XDG_STATE_HOME"] = str(state_root)
    env["LOCALAPPDATA"] = str(state_root)
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["APPDATA"] = str(home_dir / ".config")
    env["A4SX_HINTS"] = "0"
    if rollback_journal_enabled:
        env["A4SX_ROLLBACK_JOURNAL"] = "1"
    if registry_url:
        env["A4SX_REGISTRY_URL"] = registry_url

    baseline = snapshot_user_state(state_a4sx)
    return IsolatedCaseEnv(
        case_root=case_root,
        home_dir=home_dir,
        state_root=state_root,
        state_a4sx=state_a4sx,
        install_dir=install_dir,
        orchestrator_dir=orchestrator_dir,
        host_manifest_path=host_manifest_path,
        journal_v1_path=journal_v1_path,
        journal_v2_path=journal_v2_path,
        cells_path=cells_path,
        key_path=key_path,
        ui_prefs_path=ui_prefs_path,
        env=env,
        baseline_user_state_hashes=baseline,
    )


_FIXTURE_GO_SRC = r'''package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	version     = "0.0.0"
	role        = "a4sx-mesh"
	mode        = "good"
	pinA4sx     = ""
	pinProxy    = ""
	pinWatchdog = ""
)

const mismatchMsg = "The a4sx in this folder doesn't belong to this version of the app. Download the app again."

func exeName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

func fileSHA256(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("not regular file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func resolveStateA4sx() string {
	if v := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); v != "" {
		return filepath.Join(v, "a4sx")
	}
	if runtime.GOOS == "windows" {
		if v := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); v != "" {
			return filepath.Join(v, "a4sx")
		}
	}
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		home = strings.TrimSpace(os.Getenv("USERPROFILE"))
	}
	return filepath.Join(home, ".local", "state", "a4sx")
}

func verifyUserState(stateA4sx string) (int, bool, error) {
	cellsRaw, err := os.ReadFile(filepath.Join(stateA4sx, "cells.json"))
	if err != nil {
		return 0, false, fmt.Errorf("read cells.json: %w", err)
	}
	var cellsDoc struct {
		V     int `json:"v"`
		Cells []struct {
			InstanceID string `json:"instance_id"`
			Name       string `json:"name"`
			Key        string `json:"key"`
		} `json:"cells"`
	}
	if err := json.Unmarshal(cellsRaw, &cellsDoc); err != nil {
		return 0, false, fmt.Errorf("parse cells.json: %w", err)
	}
	if cellsDoc.V != 1 || len(cellsDoc.Cells) == 0 {
		return 0, false, fmt.Errorf("invalid cells.json content")
	}
	for _, c := range cellsDoc.Cells {
		keyPath := filepath.Join(stateA4sx, "keys", filepath.FromSlash(c.Key))
		keyRaw, err := os.ReadFile(keyPath)
		if err != nil {
			return 0, false, fmt.Errorf("read key %s: %w", c.Key, err)
		}
		var keyDoc map[string]any
		if err := json.Unmarshal(keyRaw, &keyDoc); err != nil {
			return 0, false, fmt.Errorf("parse key %s: %w", c.Key, err)
		}
	}
	prefsRaw, err := os.ReadFile(filepath.Join(stateA4sx, "ui-prefs.json"))
	if err != nil {
		return 0, false, fmt.Errorf("read ui-prefs.json: %w", err)
	}
	var prefsDoc struct {
		StartHidden    bool `json:"start_hidden"`
		BackToLastGood bool `json:"back_to_last_good"`
	}
	if err := json.Unmarshal(prefsRaw, &prefsDoc); err != nil {
		return 0, false, fmt.Errorf("parse ui-prefs.json: %w", err)
	}
	return len(cellsDoc.Cells), prefsDoc.BackToLastGood, nil
}

func main() {
	if mode == "crash" {
		fmt.Fprintf(os.Stderr, "fatal: simulated %s (%s) startup crash\n", version, role)
		os.Exit(42)
	}
	if mode == "crash43" {
		fmt.Fprintf(os.Stderr, "fatal: simulated %s (%s) startup crash\n", version, role)
		os.Exit(43)
	}
	for _, a := range os.Args[1:] {
		if a == "__version-plain" {
			fmt.Println(version)
			return
		}
	}
	if role != "a4sx-mesh" {
		out, _ := json.Marshal(map[string]any{
			"ok":      true,
			"role":    role,
			"version": version,
		})
		fmt.Println(string(out))
		return
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve executable: %v\n", err)
		os.Exit(16)
	}
	dir := filepath.Dir(exe)
	pins := map[string]string{
		exeName("a4sx"):           pinA4sx,
		exeName("a4sx-ipc-proxy"): pinProxy,
		exeName("a4sx-watchdog"):  pinWatchdog,
	}
	for name, want := range pins {
		got, err := fileSHA256(filepath.Join(dir, name))
		if err != nil || want == "" || got != want {
			fmt.Fprintln(os.Stderr, mismatchMsg)
			os.Exit(17)
		}
	}

	stateA4sx := resolveStateA4sx()
	cellCount, backToLastGood, err := verifyUserState(stateA4sx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "state check failed: %v\n", err)
		os.Exit(18)
	}

	out, _ := json.Marshal(map[string]any{
		"ok":                true,
		"role":              role,
		"version":           version,
		"siblings_verified": true,
		"state_verified":    true,
		"cell_count":        cellCount,
		"back_to_last_good": backToLastGood,
	})
	fmt.Println(string(out))
}
'''


def _shim_script(
    *,
    version: str,
    role: str,
    mode: str,
    pins: dict[str, str],
) -> str:
    py = sys.executable
    pins_json = json.dumps(pins, sort_keys=True)
    return f"""#!{py}
import hashlib, json, os, pathlib, sys

VERSION = {version!r}
ROLE = {role!r}
MODE = {mode!r}
PINS = json.loads({pins_json!r})
MISMATCH_MSG = {BUNDLED_CLI_MISMATCH_MSG!r}

if MODE == "crash":
    sys.stderr.write(f"fatal: simulated {{VERSION}} ({{ROLE}}) startup crash\\n")
    sys.exit(42)
if MODE == "crash43":
    sys.stderr.write(f"fatal: simulated {{VERSION}} ({{ROLE}}) startup crash\\n")
    sys.exit(43)

if "__version-plain" in sys.argv[1:]:
    print(VERSION)
    sys.exit(0)

if ROLE != "a4sx-mesh":
    print(json.dumps({{"ok": True, "role": ROLE, "version": VERSION}}))
    sys.exit(0)

here = pathlib.Path(__file__).resolve().parent
for name, want in PINS.items():
    p = here / name
    if p.is_symlink() or not p.is_file():
        sys.stderr.write(MISMATCH_MSG + "\\n")
        sys.exit(17)
    got = hashlib.sha256(p.read_bytes()).hexdigest()
    if not want or got != want:
        sys.stderr.write(MISMATCH_MSG + "\\n")
        sys.exit(17)

state_root = os.environ.get("XDG_STATE_HOME") or os.environ.get("LOCALAPPDATA")
if state_root:
    state_a4sx = pathlib.Path(state_root) / "a4sx"
else:
    state_a4sx = pathlib.Path(os.environ.get("HOME") or os.environ.get("USERPROFILE") or ".") / ".local" / "state" / "a4sx"

try:
    cells_doc = json.loads((state_a4sx / "cells.json").read_text(encoding="utf-8"))
    if cells_doc.get("v") != 1 or not cells_doc.get("cells"):
        raise ValueError("invalid cells.json")
    for entry in cells_doc["cells"]:
        key_path = state_a4sx / "keys" / pathlib.Path(entry["key"])
        json.loads(key_path.read_text(encoding="utf-8"))
    prefs_doc = json.loads((state_a4sx / "ui-prefs.json").read_text(encoding="utf-8"))
except Exception as exc:
    sys.stderr.write(f"state check failed: {{exc}}\\n")
    sys.exit(18)

print(json.dumps({{
    "ok": True,
    "role": ROLE,
    "version": VERSION,
    "siblings_verified": True,
    "state_verified": True,
    "cell_count": len(cells_doc["cells"]),
    "back_to_last_good": bool(prefs_doc.get("back_to_last_good", False)),
}}))
"""


def _parse_version_tuple(raw: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", raw)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or "0"))


def read_min_go_version(repo_root: Path) -> tuple[int, ...]:
    go_mod = repo_root / "ipcproxy-go" / "go.mod"
    if go_mod.is_file():
        for line in go_mod.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("go "):
                parsed = _parse_version_tuple(stripped[3:])
                if parsed is not None:
                    return parsed
    return (1, 21, 0)


def go_version_tuple(go_bin: str) -> tuple[int, ...] | None:
    try:
        res = subprocess.run([go_bin, "version"], capture_output=True, text=True, timeout=10)
    except Exception:
        return None
    if res.returncode != 0:
        return None
    m = re.search(r"\bgo(\d+\.\d+(?:\.\d+)?)", res.stdout)
    if not m:
        return None
    return _parse_version_tuple(m.group(1))


def go_meets_min_version(go_bin: str | None, repo_root: Path) -> tuple[bool, str]:
    if not go_bin:
        return False, "Go toolchain not found (pass --go or set GO)"
    want = read_min_go_version(repo_root)
    got = go_version_tuple(go_bin)
    if got is None:
        return False, f"unable to determine Go version from {go_bin}"
    if got < want:
        got_s = ".".join(str(x) for x in got)
        want_s = ".".join(str(x) for x in want)
        return (
            False,
            f"Go toolchain {got_s} at {go_bin} is older than ipcproxy-go/go.mod requirement {want_s} (pass --go or set GO)",
        )
    return True, ".".join(str(x) for x in got)


def find_go_binary(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if Path(explicit).is_file() else shutil.which(explicit)
    env_go = os.environ.get("GO", "").strip()
    if env_go:
        if Path(env_go).is_file():
            return env_go
        found = shutil.which(env_go)
        if found:
            return found
    return shutil.which("go")


def find_repo_root(start: Path | None = None) -> Path:
    base = (start or Path(__file__).resolve().parent.parent).resolve()
    if (base / "ipcproxy-go" / "go.mod").is_file():
        return base
    for parent in base.parents:
        if (parent / "ipcproxy-go" / "go.mod").is_file():
            return parent
    raise RuntimeError(f"cannot locate repo root containing ipcproxy-go/go.mod from {base}")


class FixtureBuilder:
    """Builds realistic 4-binary bundles with embedded sibling SHA-256 pins."""

    def __init__(
        self,
        work_dir: Path,
        layout: PlatformLayout,
        *,
        fixture_mode: str = "auto",
        go_bin: str | None = None,
    ) -> None:
        self.work_dir = work_dir.resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.layout = layout
        self.go_bin = go_bin
        if fixture_mode == "auto":
            if layout.os_name == "windows":
                self.fixture_kind = "go"
            else:
                self.fixture_kind = "go" if go_bin else "shim"
        else:
            self.fixture_kind = fixture_mode
        if self.fixture_kind == "go" and not self.go_bin:
            raise RuntimeError("fixture_mode='go' requires a Go toolchain (pass --go or set GO)")
        self._go_src_dir: Path | None = None

    def _ensure_go_src(self) -> Path:
        if self._go_src_dir is None:
            d = self.work_dir / "fixture-go-src"
            d.mkdir(parents=True, exist_ok=True)
            (d / "go.mod").write_text("module t4fixture\n\ngo 1.21\n", encoding="utf-8")
            (d / "main.go").write_text(_FIXTURE_GO_SRC, encoding="utf-8")
            self._go_src_dir = d
        return self._go_src_dir

    def _build_go_binary(
        self,
        out_path: Path,
        *,
        version: str,
        role: str,
        mode: str,
        pins: dict[str, str],
    ) -> None:
        assert self.go_bin is not None
        src_dir = self._ensure_go_src()
        ldflags = " ".join(
            [
                f"-X main.version={version}",
                f"-X main.role={role}",
                f"-X main.mode={mode}",
                f"-X main.pinA4sx={pins.get('a4sx', '')}",
                f"-X main.pinProxy={pins.get('a4sx-ipc-proxy', '')}",
                f"-X main.pinWatchdog={pins.get('a4sx-watchdog', '')}",
            ]
        )
        cmd = [
            self.go_bin,
            "build",
            "-trimpath",
            f"-ldflags={ldflags}",
            "-o",
            str(out_path),
            ".",
        ]
        res = subprocess.run(cmd, cwd=str(src_dir), capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"go build fixture {role} ({version}/{mode}) failed: {res.stderr.strip()}"
            )
        _chmod_exec(out_path)

    def build_bundle(
        self,
        label: str,
        *,
        version: str,
        mode: str,
        role_modes: dict[str, str] | None = None,
    ) -> BundleBuild:
        bundle_dir = self.work_dir / f"bundle-{label}-{version}-{mode}"
        if bundle_dir.exists():
            shutil.rmtree(bundle_dir)
        bundle_dir.mkdir(parents=True, exist_ok=True)

        files: dict[str, Path] = {}
        hashes: dict[str, str] = {}
        overrides = role_modes or {}

        # Build the 3 sibling binaries first so a4sx-mesh can embed their exact SHA-256 pins.
        for role in SIBLING_ROLES:
            eff_mode = overrides.get(role, mode)
            out_path = bundle_dir / self.layout.binary_filename(role)
            if self.fixture_kind == "go":
                self._build_go_binary(out_path, version=version, role=role, mode=eff_mode, pins={})
            else:
                out_path.write_text(
                    _shim_script(version=version, role=role, mode=eff_mode, pins={}),
                    encoding="utf-8",
                )
                _chmod_exec(out_path)
            files[role] = out_path
            hashes[role] = sha256_file(out_path)

        # Build a4sx-mesh with embedded sibling SHA-256 pins.
        mesh_mode = overrides.get("a4sx-mesh", mode)
        mesh_path = bundle_dir / self.layout.binary_filename("a4sx-mesh")
        if self.fixture_kind == "go":
            self._build_go_binary(
                mesh_path,
                version=version,
                role="a4sx-mesh",
                mode=mesh_mode,
                pins={r: hashes[r] for r in SIBLING_ROLES},
            )
        else:
            shim_pins = {self.layout.binary_filename(r): hashes[r] for r in SIBLING_ROLES}
            mesh_path.write_text(
                _shim_script(version=version, role="a4sx-mesh", mode=mesh_mode, pins=shim_pins),
                encoding="utf-8",
            )
            _chmod_exec(mesh_path)
        files["a4sx-mesh"] = mesh_path
        hashes["a4sx-mesh"] = sha256_file(mesh_path)

        return BundleBuild(
            version=version,
            mode=mode,
            fixture_kind=self.fixture_kind,
            root_dir=bundle_dir,
            files=files,
            hashes=hashes,
        )


def _macos_info_plist(version: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>a4sx-mesh</string>
  <key>CFBundleIdentifier</key>
  <string>io.a4sx.mesh.trial</string>
  <key>CFBundleName</key>
  <string>a4sx Mesh</string>
  <key>CFBundleShortVersionString</key>
  <string>{version}</string>
</dict>
</plist>
"""


def stage_bundle_to_install_dir(
    bundle: BundleBuild,
    install_dir: Path,
    layout: PlatformLayout,
) -> dict[str, str]:
    """Copy a 4-binary bundle into install_dir plus desktop-install.json & install-manifest.json."""
    install_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(install_dir)

    if layout.os_name == "darwin":
        app_dir = install_dir / layout.app_bundle_name
        macos_dir = app_dir / "Contents" / "MacOS"
        macos_dir.mkdir(parents=True, exist_ok=True)
        plist_path = app_dir / "Contents" / "Info.plist"
        plist_path.write_text(_macos_info_plist(bundle.version), encoding="utf-8")

    installed_hashes: dict[str, str] = {}
    file_hashes_by_name: dict[str, str] = {}
    installed_paths: list[str] = []
    for role in BIN_ROLES:
        dst = layout.binary_path(install_dir, role)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bundle.files[role], dst)
        _chmod_exec(dst)
        digest = sha256_file(dst)
        installed_hashes[role] = digest
        file_hashes_by_name[layout.binary_filename(role)] = digest
        installed_paths.append(str(dst))

    _write_private_json(
        install_dir / "desktop-install.json",
        {
            "v": 1,
            "cli_version": "1.0.2",
            "app_version": bundle.version,
            "file_hashes": file_hashes_by_name,
            "extra_files": [str(layout.binary_path(install_dir, "a4sx-ipc-proxy"))],
        },
    )
    _write_private_json(
        install_dir / "install-manifest.json",
        {
            "v": 1,
            "install_dir": str(install_dir),
            "files": installed_paths,
        },
    )
    return installed_hashes


def package_bundle_archive(
    bundle: BundleBuild,
    archive_dir: Path,
    layout: PlatformLayout,
) -> tuple[Path, int, str]:
    """Create the OS-native desktop update archive for ApplyDesktopUpdate."""
    archive_dir.mkdir(parents=True, exist_ok=True)
    if layout.archive_kind == "zip":
        archive_path = archive_dir / f"a4sx-desktop-{bundle.version}-{bundle.mode}.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for role in BIN_ROLES:
                zf.write(bundle.files[role], arcname=layout.binary_filename(role))
    elif layout.archive_kind == "app.tar.gz":
        archive_path = archive_dir / f"a4sx-desktop-{bundle.version}-{bundle.mode}.app.tar.gz"
        plist_bytes = _macos_info_plist(bundle.version).encode("utf-8")
        with tarfile.open(archive_path, "w:gz") as tf:
            plist_tmp = archive_dir / "Info.plist"
            plist_tmp.write_bytes(plist_bytes)
            tf.add(plist_tmp, arcname=f"{layout.app_bundle_name}/Contents/Info.plist")
            plist_tmp.unlink()
            for role in BIN_ROLES:
                arcname = f"{layout.app_bundle_name}/Contents/MacOS/{layout.binary_filename(role)}"
                tf.add(bundle.files[role], arcname=arcname)
    else:
        archive_path = archive_dir / f"a4sx-desktop-{bundle.version}-{bundle.mode}.tar.gz"
        with tarfile.open(archive_path, "w:gz") as tf:
            for role in BIN_ROLES:
                tf.add(bundle.files[role], arcname=layout.binary_filename(role))

    size = archive_path.stat().st_size
    digest = sha256_file(archive_path)
    return archive_path, size, digest


_REPO_DRIVER_GO_SRC = r'''package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

func emit(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func runApply(args []string) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	archive := fs.String("archive", "", "archive path")
	shaHex := fs.String("sha256", "", "expected sha256")
	size := fs.Int64("size", 0, "expected size")
	target := fs.String("target", "", "target path")
	targetIsDir := fs.Bool("target-is-dir", false, "target is dir")
	if err := fs.Parse(args); err != nil {
		emit(map[string]any{"ok": false, "error": err.Error()})
		return 2
	}
	res, err := install.ApplyDesktopUpdate(install.DesktopApplyOptions{
		ArchivePath:    *archive,
		TargetPath:     *target,
		TargetIsDir:    *targetIsDir,
		ExpectedSHA256: *shaHex,
		ExpectedSize:   *size,
	})
	if err != nil {
		emit(map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	emit(map[string]any{
		"ok":            true,
		"target_path":   res.TargetPath,
		"relaunch_path": res.RelaunchPath,
		"backup_paths":  res.BackupPaths,
		"applied_files": res.AppliedFiles,
	})
	return 0
}

func runWatchdog(args []string) int {
	fs := flag.NewFlagSet("watchdog", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "host-manifest.json path")
	timeoutSec := fs.Float64("timeout-sec", 1.0, "max run duration in seconds")
	if err := fs.Parse(args); err != nil {
		emit(map[string]any{"ok": false, "error": err.Error()})
		return 2
	}
	if *timeoutSec <= 0 {
		*timeoutSec = 1.0
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec*float64(time.Second)))
	defer cancel()

	res, err := orchestrator.RunHost(orchestrator.HostRunOptions{
		ConfigPath:     *cfgPath,
		ExplicitConfig: true,
		BaseCtx:        ctx,
	})
	if err != nil {
		emit(map[string]any{"ok": false, "error": err.Error()})
		return 1
	}
	jState := ""
	if res.Journal != nil {
		jState = string(res.Journal.State)
	}
	emit(map[string]any{
		"ok":                 true,
		"already_running":    res.AlreadyRunning,
		"autostart_disabled": res.AutostartDisabled,
		"rolled_back":        res.RolledBack,
		"failed_path":        res.FailedPath,
		"journal_path":       res.JournalPath,
		"journal_state":      jState,
	})
	return 0
}

func main() {
	if len(os.Args) < 2 {
		emit(map[string]any{"ok": false, "error": "missing subcommand (apply|watchdog)"})
		os.Exit(2)
	}
	switch os.Args[1] {
	case "apply":
		os.Exit(runApply(os.Args[2:]))
	case "watchdog":
		os.Exit(runWatchdog(os.Args[2:]))
	default:
		emit(map[string]any{"ok": false, "error": "unknown subcommand: " + os.Args[1]})
		os.Exit(2)
	}
}
'''


class RepoGoDriver:
    """Compiles a zero-repo-mutation Go -overlay driver against ipcproxy-go internals."""

    def __init__(self, repo_root: Path, work_dir: Path, go_bin: str, layout: PlatformLayout) -> None:
        self.repo_root = repo_root.resolve()
        self.ipcproxy_dir = self.repo_root / "ipcproxy-go"
        self.work_dir = work_dir.resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.go_bin = go_bin
        self.layout = layout
        self.binary_path = self.work_dir / f"t4-repo-driver{layout.exe_suffix}"
        self._built = False
        # Separate unexchanged helper dir for cmd/a4sx-recover (never touched by ApplyDesktopUpdate).
        self.recover_dir = self.work_dir.parent / "recover"
        self.recover_binary_path = self.recover_dir / f"a4sx-recover{layout.exe_suffix}"
        self._recover_built = False

    def build(self) -> Path:
        if self._built and self.binary_path.is_file():
            return self.binary_path
        src_path = self.work_dir / "t4_driver_main.go"
        src_path.write_text(_REPO_DRIVER_GO_SRC, encoding="utf-8")
        virtual_main = self.ipcproxy_dir / "cmd" / "t4trialdriver" / "main.go"
        overlay_path = self.work_dir / "t4_driver_overlay.json"
        overlay_path.write_text(
            json.dumps({"Replace": {str(virtual_main): str(src_path)}}),
            encoding="utf-8",
        )
        cmd = [
            self.go_bin,
            "build",
            "-overlay",
            str(overlay_path),
            "-o",
            str(self.binary_path),
            "./cmd/t4trialdriver",
        ]
        res = subprocess.run(cmd, cwd=str(self.ipcproxy_dir), capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"go build repo driver failed (rc={res.returncode}): {res.stderr.strip()}"
            )
        self._built = True
        return self.binary_path

    def build_recover(self) -> Path:
        if self._recover_built and self.recover_binary_path.is_file():
            return self.recover_binary_path
        self.recover_dir.mkdir(parents=True, exist_ok=True)
        _chmod_private_dir(self.recover_dir)
        cmd = [
            self.go_bin,
            "build",
            "-trimpath",
            "-o",
            str(self.recover_binary_path),
            "./cmd/a4sx-recover",
        ]
        res = subprocess.run(cmd, cwd=str(self.ipcproxy_dir), capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"go build cmd/a4sx-recover failed (rc={res.returncode}): {res.stderr.strip()}"
            )
        _chmod_exec(self.recover_binary_path)
        self._recover_built = True
        return self.recover_binary_path

    def apply_desktop_update(
        self,
        *,
        archive_path: Path,
        expected_sha256: str,
        expected_size: int,
        target_path: Path,
        target_is_dir: bool,
        env: dict[str, str],
    ) -> dict[str, Any]:
        exe = self.build()
        cmd = [
            str(exe),
            "apply",
            "--archive",
            str(archive_path),
            "--sha256",
            expected_sha256,
            "--size",
            str(expected_size),
            "--target",
            str(target_path),
        ]
        if target_is_dir:
            cmd.append("--target-is-dir")
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        return _parse_driver_json("apply", res)

    def run_watchdog(
        self,
        *,
        host_manifest_path: Path,
        timeout_sec: float,
        env: dict[str, str],
    ) -> dict[str, Any]:
        exe = self.build()
        cmd = [
            str(exe),
            "watchdog",
            "--config",
            str(host_manifest_path),
            "--timeout-sec",
            f"{timeout_sec:.3f}",
        ]
        res = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=max(timeout_sec + 30.0, 45.0),
        )
        return _parse_driver_json("watchdog", res)

    def run_recover(
        self,
        *,
        journal_path: Path,
        install_dir: Path,
        watchdog_path: Path | None = None,
        timeout_sec: float = 30.0,
        env: dict[str, str],
    ) -> dict[str, Any]:
        exe = self.build_recover()
        cmd = [
            str(exe),
            "--journal",
            str(journal_path),
            "--install-dir",
            str(install_dir),
            "--once",
            "--json",
        ]
        if watchdog_path is not None:
            cmd.extend(["--watchdog", str(watchdog_path)])
        res = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=max(timeout_sec, 15.0),
        )
        return _parse_driver_json("recover", res)


def _parse_driver_json(subcmd: str, res: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    raw = (res.stdout or "").strip()
    if raw:
        last_line = raw.splitlines()[-1]
        try:
            parsed = json.loads(last_line)
            if isinstance(parsed, dict):
                parsed["returncode"] = res.returncode
                if res.stderr.strip():
                    parsed["stderr"] = res.stderr.strip()
                return parsed
        except json.JSONDecodeError:
            pass
    return {
        "ok": False,
        "error": f"{subcmd} failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}",
        "returncode": res.returncode,
    }


# ---------------------------------------------------------------------------
# Pure Verifier Functions (directly unit-tested for every failure mode)
# ---------------------------------------------------------------------------


def _extract_bad_versions(journal_doc: dict[str, Any]) -> list[str]:
    raw = journal_doc.get("bad_versions")
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, dict) and isinstance(item.get("version"), str):
            out.append(item["version"])
        elif isinstance(item, str):
            out.append(item)
    return out


def read_journal_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.exists():
        return None, f"missing {path.name}"
    if path.is_symlink() or not path.is_file():
        return None, f"{path.name} is not a regular file"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"invalid JSON in {path.name}: {exc}"
    if not isinstance(doc, dict):
        return None, f"{path.name} root is not a JSON object"
    return doc, None


def verify_journal_state(
    name: str,
    journal_path: Path,
    *,
    expected_state: str,
    require_bad_version: str | None = None,
    forbid_bad_version: str | None = None,
) -> CheckResult:
    doc, err = read_journal_json(journal_path)
    if err is not None or doc is None:
        return CheckResult(
            name=name,
            passed=False,
            detail=err or "unreadable journal",
            expected={
                "state": expected_state,
                "require_bad_version": require_bad_version,
                "forbid_bad_version": forbid_bad_version,
            },
            actual=None,
        )

    state = doc.get("state")
    bad_versions = _extract_bad_versions(doc)
    problems: list[str] = []
    if state != expected_state:
        problems.append(f"state={state!r}, want {expected_state!r}")
    if require_bad_version and require_bad_version not in bad_versions:
        problems.append(f"{require_bad_version!r} missing from bad_versions={bad_versions!r}")
    if forbid_bad_version and forbid_bad_version in bad_versions:
        problems.append(f"{forbid_bad_version!r} unexpectedly present in bad_versions={bad_versions!r}")

    return CheckResult(
        name=name,
        passed=not problems,
        detail="ok" if not problems else "; ".join(problems),
        expected={
            "state": expected_state,
            "require_bad_version": require_bad_version,
            "forbid_bad_version": forbid_bad_version,
        },
        actual={"state": state, "bad_versions": bad_versions},
    )


def verify_all_binaries_match(
    name: str,
    install_dir: Path,
    layout: PlatformLayout,
    expected_hashes: dict[str, str],
) -> CheckResult:
    actual_hashes: dict[str, str | None] = {}
    mismatches: list[str] = []
    for role in BIN_ROLES:
        p = layout.binary_path(install_dir, role)
        if not p.is_file() or p.is_symlink():
            actual_hashes[role] = None
            mismatches.append(f"{role}: missing")
            continue
        got = sha256_file(p)
        actual_hashes[role] = got
        want = expected_hashes.get(role)
        if not want or got != want:
            mismatches.append(f"{role}: sha256 mismatch")

    return CheckResult(
        name=name,
        passed=not mismatches,
        detail="all 4 binaries match expected SHA-256" if not mismatches else "; ".join(mismatches),
        expected=expected_hashes,
        actual=actual_hashes,
    )


def verify_user_state_intact(
    name: str,
    state_a4sx: Path,
    baseline_hashes: dict[str, str],
) -> CheckResult:
    actual = snapshot_user_state(state_a4sx)
    problems: list[str] = []
    for rel, want in baseline_hashes.items():
        got = actual.get(rel)
        if got is None:
            problems.append(f"{rel}: missing")
        elif got != want:
            problems.append(f"{rel}: modified")
    return CheckResult(
        name=name,
        passed=not problems,
        detail="cells.json, key file, and ui-prefs.json intact" if not problems else "; ".join(problems),
        expected=baseline_hashes,
        actual=actual,
    )


def find_backup_entries(install_dir: Path, layout: PlatformLayout) -> dict[str, list[str]]:
    scan_dir = layout.backup_scan_dir(install_dir)
    prev_entries: list[str] = []
    old_entries: list[str] = []
    if scan_dir.is_dir():
        for entry in sorted(scan_dir.iterdir(), key=lambda p: p.name):
            if _PREV_BACKUP_RE.search(entry.name):
                prev_entries.append(entry.name)
            elif _OLD_BACKUP_RE.search(entry.name):
                old_entries.append(entry.name)
    return {"prev": prev_entries, "old": old_entries}


def verify_pending_journal_and_backups(
    name: str,
    journal_v1_path: Path,
    journal_v2_path: Path,
    install_dir: Path,
    layout: PlatformLayout,
) -> CheckResult:
    v1_doc, v1_err = read_journal_json(journal_v1_path)
    v2_doc, v2_err = read_journal_json(journal_v2_path)
    backups = find_backup_entries(install_dir, layout)
    problems: list[str] = []

    if v1_err or not v1_doc or v1_doc.get("state") != "pending_verify":
        problems.append(
            f"v1 update-state.json not pending_verify ({v1_err or v1_doc.get('state')!r})"
        )
    if v2_err or not v2_doc or v2_doc.get("state") != "pending_verify":
        problems.append(
            f"v2 update-state-v2.json not pending_verify ({v2_err or v2_doc.get('state')!r})"
        )

    expected_prev_count = 1 if layout.os_name == "darwin" else len(BIN_ROLES)
    if len(backups["prev"]) < expected_prev_count:
        problems.append(
            f"expected >= {expected_prev_count} retained .prev.<hex> backup(s), found {backups['prev']!r}"
        )

    return CheckResult(
        name=name,
        passed=not problems,
        detail="pending_verify armed in v1+v2 and .prev.* backups retained"
        if not problems
        else "; ".join(problems),
        expected={
            "v1_state": "pending_verify",
            "v2_state": "pending_verify",
            "min_prev_backups": expected_prev_count,
        },
        actual={
            "v1_state": None if not v1_doc else v1_doc.get("state"),
            "v2_state": None if not v2_doc else v2_doc.get("state"),
            "prev_backups": backups["prev"],
            "old_backups": backups["old"],
        },
    )


def verify_prev_backups_cleaned(
    name: str,
    install_dir: Path,
    layout: PlatformLayout,
) -> CheckResult:
    backups = find_backup_entries(install_dir, layout)
    leftovers = backups["prev"] + backups["old"]
    return CheckResult(
        name=name,
        passed=not leftovers,
        detail="no leftover .prev.* or .old.* backup files"
        if not leftovers
        else f"leftover backup files: {leftovers!r}",
        expected=[],
        actual=leftovers,
    )


def launch_role_probe(
    install_dir: Path,
    layout: PlatformLayout,
    role: str,
    env: dict[str, str],
    *,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    exe = layout.binary_path(install_dir, role)
    if not exe.is_file():
        return {"returncode": -1, "stdout": "", "stderr": f"missing {exe}", "payload": None}
    res = subprocess.run(
        [str(exe)],
        cwd=str(exe.parent),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )
    payload: dict[str, Any] | None = None
    out = (res.stdout or "").strip()
    if out:
        try:
            parsed = json.loads(out.splitlines()[-1])
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None
    return {
        "returncode": res.returncode,
        "stdout": out,
        "stderr": (res.stderr or "").strip(),
        "payload": payload,
    }


def launch_app_probe(
    install_dir: Path,
    layout: PlatformLayout,
    env: dict[str, str],
    *,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    return launch_role_probe(install_dir, layout, "a4sx-mesh", env, timeout_sec=timeout_sec)


def verify_app_launch_healthy(
    name: str,
    probe: dict[str, Any],
    *,
    expected_version: str,
) -> CheckResult:
    rc = probe.get("returncode")
    payload = probe.get("payload")
    problems: list[str] = []
    if rc != 0:
        problems.append(f"exit_code={rc} (stderr={probe.get('stderr', '')!r})")
    if not isinstance(payload, dict):
        problems.append("missing JSON health output")
    else:
        if payload.get("ok") is not True:
            problems.append(f"ok={payload.get('ok')!r}")
        if payload.get("version") != expected_version:
            problems.append(f"version={payload.get('version')!r}, want {expected_version!r}")
        if payload.get("siblings_verified") is not True:
            problems.append("siblings_verified is not true")
        if payload.get("state_verified") is not True:
            problems.append("state_verified is not true")

    return CheckResult(
        name=name,
        passed=not problems,
        detail=f"a4sx-mesh {expected_version} started cleanly with verified siblings and state"
        if not problems
        else "; ".join(problems),
        expected={
            "returncode": 0,
            "version": expected_version,
            "siblings_verified": True,
            "state_verified": True,
        },
        actual={
            "returncode": rc,
            "payload": payload,
            "stderr": probe.get("stderr", ""),
        },
    )


def verify_app_and_watchdog_launch_healthy(
    name: str,
    mesh_probe: dict[str, Any],
    watchdog_probe: dict[str, Any],
    *,
    expected_version: str,
) -> CheckResult:
    mesh_chk = verify_app_launch_healthy(name, mesh_probe, expected_version=expected_version)
    problems: list[str] = []
    if not mesh_chk.passed:
        problems.append(f"a4sx-mesh: {mesh_chk.detail}")

    wd_rc = watchdog_probe.get("returncode")
    wd_payload = watchdog_probe.get("payload")
    if wd_rc != 0:
        problems.append(
            f"a4sx-watchdog: exit_code={wd_rc} (stderr={watchdog_probe.get('stderr', '')!r})"
        )
    if not isinstance(wd_payload, dict):
        problems.append("a4sx-watchdog: missing JSON health output")
    else:
        if wd_payload.get("ok") is not True:
            problems.append(f"a4sx-watchdog: ok={wd_payload.get('ok')!r}")
        if wd_payload.get("role") != "a4sx-watchdog":
            problems.append(
                f"a4sx-watchdog: role={wd_payload.get('role')!r}, want 'a4sx-watchdog'"
            )
        if wd_payload.get("version") != expected_version:
            problems.append(
                f"a4sx-watchdog: version={wd_payload.get('version')!r}, want {expected_version!r}"
            )

    return CheckResult(
        name=name,
        passed=not problems,
        detail=f"a4sx-mesh and a4sx-watchdog {expected_version} started cleanly with verified siblings and state"
        if not problems
        else "; ".join(problems),
        expected={
            "mesh": mesh_chk.expected,
            "watchdog": {"returncode": 0, "ok": True, "role": "a4sx-watchdog", "version": expected_version},
        },
        actual={
            "mesh": mesh_chk.actual,
            "watchdog": {
                "returncode": wd_rc,
                "payload": wd_payload,
                "stderr": watchdog_probe.get("stderr", ""),
            },
        },
    )


def verify_deadline(name: str, elapsed_seconds: float, deadline_seconds: float) -> CheckResult:
    ok = elapsed_seconds <= deadline_seconds
    return CheckResult(
        name=name,
        passed=ok,
        detail=f"completed in {elapsed_seconds:.2f}s (deadline {deadline_seconds:.1f}s)"
        if ok
        else f"exceeded deadline: {elapsed_seconds:.2f}s > {deadline_seconds:.1f}s",
        expected={"max_seconds": deadline_seconds},
        actual={"elapsed_seconds": round(elapsed_seconds, 3)},
    )


# ---------------------------------------------------------------------------
# End-to-End Case Runners
# ---------------------------------------------------------------------------


def run_case1_broken_start(
    *,
    work_dir: Path,
    layout: PlatformLayout,
    builder: FixtureBuilder,
    driver: Any,
    vn: str = DEFAULT_VN,
    vn1: str = DEFAULT_VN1,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    watchdog_idle_timeout: float = DEFAULT_WATCHDOG_IDLE_TIMEOUT,
) -> CaseReport:
    t0 = time.monotonic()
    case_env = seed_isolated_env(work_dir / "case1-broken-start", layout)
    diag: dict[str, Any] = {}

    bundle_vn = builder.build_bundle("case1-vn", version=vn, mode="good")
    bundle_vn1_broken = builder.build_bundle("case1-vn1-broken", version=vn1, mode="crash")

    vn_installed_hashes = stage_bundle_to_install_dir(bundle_vn, case_env.install_dir, layout)
    preflight = launch_app_probe(case_env.install_dir, layout, case_env.env)
    preflight_check = verify_app_launch_healthy(
        "preflight_vN_healthy", preflight, expected_version=vn
    )
    diag["preflight_vN"] = preflight
    if not preflight_check.passed:
        raise RuntimeError(f"Case 1 preflight vN failed: {preflight_check.detail}")

    archive_path, archive_size, archive_sha = package_bundle_archive(
        bundle_vn1_broken, work_dir / "case1-archives", layout
    )
    apply_res = driver.apply_desktop_update(
        archive_path=archive_path,
        expected_sha256=archive_sha,
        expected_size=archive_size,
        target_path=layout.apply_target_path(case_env.install_dir),
        target_is_dir=(layout.os_name == "windows"),
        env=case_env.env,
    )
    diag["apply_result"] = apply_res

    post_apply_pending = verify_pending_journal_and_backups(
        "pending_journal_and_prev_backups_armed",
        case_env.journal_v1_path,
        case_env.journal_v2_path,
        case_env.install_dir,
        layout,
    )

    # Boot the newly applied broken vN+1 (expected to crash with non-zero exit).
    crash_probe = launch_app_probe(case_env.install_dir, layout, case_env.env)
    diag["broken_vN1_boot"] = crash_probe

    # Run the real repo watchdog (up to 3 attempts if pending_verify is armed,
    # or one quick bounded pass when pending_verify isn't armed yet on develop).
    watchdog_runs: list[dict[str, Any]] = []
    max_attempts = 3 if post_apply_pending.passed else 1
    for attempt in range(max_attempts):
        remaining = max(0.2, deadline_seconds - (time.monotonic() - t0))
        step_timeout = (
            min(remaining, max(5.0, deadline_seconds / max_attempts))
            if post_apply_pending.passed
            else min(remaining, watchdog_idle_timeout)
        )
        wd_res = driver.run_watchdog(
            host_manifest_path=case_env.host_manifest_path,
            timeout_sec=step_timeout,
            env=case_env.env,
        )
        watchdog_runs.append(wd_res)
        if wd_res.get("rolled_back"):
            break
        v1_doc, _ = read_journal_json(case_env.journal_v1_path)
        if not v1_doc or v1_doc.get("state") != "pending_verify":
            break
        if attempt + 1 < max_attempts:
            _ = launch_app_probe(case_env.install_dir, layout, case_env.env)
    diag["watchdog_runs"] = watchdog_runs

    post_rollback_probe = launch_app_probe(case_env.install_dir, layout, case_env.env)
    diag["post_rollback_boot"] = post_rollback_probe
    elapsed = time.monotonic() - t0

    checks = [
        verify_deadline("within_deadline", elapsed, deadline_seconds),
        CheckResult(
            name="desktop_apply_succeeded",
            passed=bool(apply_res.get("ok")),
            detail="ApplyDesktopUpdate succeeded"
            if apply_res.get("ok")
            else str(apply_res.get("error", "apply failed")),
            expected=True,
            actual=bool(apply_res.get("ok")),
        ),
        post_apply_pending,
        verify_all_binaries_match(
            "all_4_binaries_restored_to_vN",
            case_env.install_dir,
            layout,
            vn_installed_hashes,
        ),
        verify_app_launch_healthy(
            "vN_starts_and_verifies_siblings",
            post_rollback_probe,
            expected_version=vn,
        ),
        verify_user_state_intact(
            "user_state_intact_and_readable",
            case_env.state_a4sx,
            case_env.baseline_user_state_hashes,
        ),
        verify_journal_state(
            "journal_v1_rolled_back",
            case_env.journal_v1_path,
            expected_state="rolled_back",
            require_bad_version=vn1,
        ),
        verify_journal_state(
            "journal_v2_rolled_back",
            case_env.journal_v2_path,
            expected_state="rolled_back",
            require_bad_version=vn1,
        ),
    ]
    return CaseReport(
        case_id="broken-start",
        description=f"Broken {vn1} crashes on start -> auto-rollback to {vn} within {deadline_seconds:.0f}s",
        passed=all(c.passed for c in checks),
        elapsed_seconds=round(elapsed, 3),
        checks=checks,
        diagnostics=diag,
    )


def run_case2_network_outage(
    *,
    work_dir: Path,
    layout: PlatformLayout,
    builder: FixtureBuilder,
    driver: Any,
    vn: str = DEFAULT_VN,
    vn1: str = DEFAULT_VN1,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    watchdog_idle_timeout: float = DEFAULT_WATCHDOG_IDLE_TIMEOUT,
) -> CaseReport:
    t0 = time.monotonic()
    case_env = seed_isolated_env(
        work_dir / "case2-network-outage",
        layout,
        registry_url=UNREACHABLE_REGISTRY_URL,
    )
    diag: dict[str, Any] = {"registry_url": UNREACHABLE_REGISTRY_URL}

    bundle_vn = builder.build_bundle("case2-vn", version=vn, mode="good")
    bundle_vn1_good = builder.build_bundle("case2-vn1-good", version=vn1, mode="good")

    stage_bundle_to_install_dir(bundle_vn, case_env.install_dir, layout)
    archive_path, archive_size, archive_sha = package_bundle_archive(
        bundle_vn1_good, work_dir / "case2-archives", layout
    )
    apply_res = driver.apply_desktop_update(
        archive_path=archive_path,
        expected_sha256=archive_sha,
        expected_size=archive_size,
        target_path=layout.apply_target_path(case_env.install_dir),
        target_is_dir=(layout.os_name == "windows"),
        env=case_env.env,
    )
    diag["apply_result"] = apply_res

    post_apply_pending = verify_pending_journal_and_backups(
        "pending_journal_armed_before_commit",
        case_env.journal_v1_path,
        case_env.journal_v2_path,
        case_env.install_dir,
        layout,
    )

    # Healthy vN+1 boots locally with unreachable A4SX_REGISTRY_URL.
    offline_boot = launch_app_probe(case_env.install_dir, layout, case_env.env)
    diag["offline_vN1_boot"] = offline_boot

    # Let the watchdog run through the local soak window (or a quick bounded pass
    # if pending_verify isn't armed yet).
    remaining = max(0.2, deadline_seconds - (time.monotonic() - t0))
    wd_timeout = (
        min(remaining, 15.0)
        if post_apply_pending.passed
        else min(remaining, watchdog_idle_timeout)
    )
    wd_res = driver.run_watchdog(
        host_manifest_path=case_env.host_manifest_path,
        timeout_sec=wd_timeout,
        env=case_env.env,
    )
    diag["watchdog_run"] = wd_res

    post_soak_boot = launch_app_probe(case_env.install_dir, layout, case_env.env)
    diag["post_soak_boot"] = post_soak_boot
    elapsed = time.monotonic() - t0

    checks = [
        verify_deadline("within_deadline", elapsed, deadline_seconds),
        CheckResult(
            name="desktop_apply_succeeded",
            passed=bool(apply_res.get("ok")),
            detail="ApplyDesktopUpdate succeeded"
            if apply_res.get("ok")
            else str(apply_res.get("error", "apply failed")),
            expected=True,
            actual=bool(apply_res.get("ok")),
        ),
        verify_all_binaries_match(
            "all_4_binaries_stay_on_vN1",
            case_env.install_dir,
            layout,
            bundle_vn1_good.hashes,
        ),
        verify_app_launch_healthy(
            "vN1_starts_offline_and_verifies_siblings",
            post_soak_boot,
            expected_version=vn1,
        ),
        verify_user_state_intact(
            "user_state_intact_and_readable",
            case_env.state_a4sx,
            case_env.baseline_user_state_hashes,
        ),
        verify_journal_state(
            "journal_v1_committed_without_bad_version",
            case_env.journal_v1_path,
            expected_state="committed",
            forbid_bad_version=vn1,
        ),
        verify_journal_state(
            "journal_v2_committed_without_bad_version",
            case_env.journal_v2_path,
            expected_state="committed",
            forbid_bad_version=vn1,
        ),
        verify_prev_backups_cleaned(
            "prev_backups_cleaned_up",
            case_env.install_dir,
            layout,
        ),
    ]
    return CaseReport(
        case_id="network-outage",
        description=f"Healthy {vn1} with unreachable server/network commits cleanly and never rolls back",
        passed=all(c.passed for c in checks),
        elapsed_seconds=round(elapsed, 3),
        checks=checks,
        diagnostics=diag,
    )


def run_case3_broken_watchdog(
    *,
    work_dir: Path,
    layout: PlatformLayout,
    builder: FixtureBuilder,
    driver: Any,
    vn: str = DEFAULT_VN,
    vn1: str = DEFAULT_VN1,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
) -> CaseReport:
    """Hard double-broken case: BOTH new a4sx-watchdog (exit 43) AND a4sx-mesh (exit 42) crash."""
    t0 = time.monotonic()
    case_env = seed_isolated_env(work_dir / "case3-broken-watchdog", layout)
    diag: dict[str, Any] = {}

    bundle_vn = builder.build_bundle("case3-vn", version=vn, mode="good")
    bundle_vn1_double_broken = builder.build_bundle(
        "case3-vn1-broken-wd",
        version=vn1,
        mode="good",
        role_modes={"a4sx-watchdog": "crash43", "a4sx-mesh": "crash"},
    )

    vn_installed_hashes = stage_bundle_to_install_dir(bundle_vn, case_env.install_dir, layout)
    preflight_mesh = launch_app_probe(case_env.install_dir, layout, case_env.env)
    preflight_wd = launch_role_probe(case_env.install_dir, layout, "a4sx-watchdog", case_env.env)
    preflight_chk = verify_app_and_watchdog_launch_healthy(
        "preflight_vN_healthy",
        preflight_mesh,
        preflight_wd,
        expected_version=vn,
    )
    diag["preflight_vN_mesh"] = preflight_mesh
    diag["preflight_vN_watchdog"] = preflight_wd
    if not preflight_chk.passed:
        raise RuntimeError(f"Case 3 preflight vN failed: {preflight_chk.detail}")

    archive_path, archive_size, archive_sha = package_bundle_archive(
        bundle_vn1_double_broken, work_dir / "case3-archives", layout
    )
    apply_res = driver.apply_desktop_update(
        archive_path=archive_path,
        expected_sha256=archive_sha,
        expected_size=archive_size,
        target_path=layout.apply_target_path(case_env.install_dir),
        target_is_dir=(layout.os_name == "windows"),
        env=case_env.env,
    )
    diag["apply_result"] = apply_res

    post_apply_pending = verify_pending_journal_and_backups(
        "pending_journal_and_prev_backups_armed",
        case_env.journal_v1_path,
        case_env.journal_v2_path,
        case_env.install_dir,
        layout,
    )

    # Confirm broken vN+1 a4sx-mesh crashes immediately (exit 42).
    broken_mesh_probe = launch_app_probe(case_env.install_dir, layout, case_env.env)
    diag["broken_vN1_mesh_boot"] = broken_mesh_probe

    # Run the real unexchanged a4sx-recover binary (up to 4 invocations / until
    # rollback completes, bounded within deadline_seconds).
    watchdog_path = layout.binary_path(case_env.install_dir, "a4sx-watchdog")
    recover_runs: list[dict[str, Any]] = []
    max_invocations = 4 if post_apply_pending.passed else 1
    for _ in range(max_invocations):
        remaining = max(0.5, deadline_seconds - (time.monotonic() - t0))
        rec_res = driver.run_recover(
            journal_path=case_env.journal_v1_path,
            install_dir=case_env.install_dir,
            watchdog_path=watchdog_path,
            timeout_sec=min(remaining, 30.0),
            env=case_env.env,
        )
        recover_runs.append(rec_res)
        if rec_res.get("rolled_back"):
            break
        v1_doc, _ = read_journal_json(case_env.journal_v1_path)
        if not v1_doc or v1_doc.get("state") not in ("pending_verify", "rolling_back"):
            break
    diag["recover_runs"] = recover_runs

    post_rollback_mesh = launch_app_probe(case_env.install_dir, layout, case_env.env)
    post_rollback_wd = launch_role_probe(case_env.install_dir, layout, "a4sx-watchdog", case_env.env)
    diag["post_rollback_mesh_boot"] = post_rollback_mesh
    diag["post_rollback_watchdog_boot"] = post_rollback_wd
    if recover_runs and recover_runs[-1].get("rolled_back"):
        diag["post_rollback_recover_boot"] = driver.run_recover(
            journal_path=case_env.journal_v1_path,
            install_dir=case_env.install_dir,
            watchdog_path=watchdog_path,
            timeout_sec=max(1.0, deadline_seconds - (time.monotonic() - t0)),
            env=case_env.env,
        )
    elapsed = time.monotonic() - t0

    checks = [
        verify_deadline("within_deadline", elapsed, deadline_seconds),
        CheckResult(
            name="desktop_apply_succeeded",
            passed=bool(apply_res.get("ok")),
            detail="ApplyDesktopUpdate succeeded"
            if apply_res.get("ok")
            else str(apply_res.get("error", "apply failed")),
            expected=True,
            actual=bool(apply_res.get("ok")),
        ),
        post_apply_pending,
        verify_all_binaries_match(
            "all_4_binaries_restored_to_vN",
            case_env.install_dir,
            layout,
            vn_installed_hashes,
        ),
        verify_app_and_watchdog_launch_healthy(
            "vN_starts_and_verifies_siblings",
            post_rollback_mesh,
            post_rollback_wd,
            expected_version=vn,
        ),
        verify_user_state_intact(
            "user_state_intact_and_readable",
            case_env.state_a4sx,
            case_env.baseline_user_state_hashes,
        ),
        verify_journal_state(
            "journal_v1_rolled_back",
            case_env.journal_v1_path,
            expected_state="rolled_back",
            require_bad_version=vn1,
        ),
        verify_journal_state(
            "journal_v2_rolled_back",
            case_env.journal_v2_path,
            expected_state="rolled_back",
            require_bad_version=vn1,
        ),
    ]
    return CaseReport(
        case_id="broken-watchdog",
        description=(
            f"Double-broken {vn1} (a4sx-watchdog exit 43 + a4sx-mesh exit 42) -> "
            f"unexchanged a4sx-recover rolls back all 4 binaries to {vn} within {deadline_seconds:.0f}s"
        ),
        passed=all(c.passed for c in checks),
        elapsed_seconds=round(elapsed, 3),
        checks=checks,
        diagnostics=diag,
    )


def run_check_harness(
    *,
    work_dir: Path,
    layout: PlatformLayout,
    builder: FixtureBuilder,
    vn: str = DEFAULT_VN,
    vn1: str = DEFAULT_VN1,
) -> CaseReport:
    """Verify isolated fixtures, 4-binary layout, sibling SHA-256 pinning, and archive packaging."""
    t0 = time.monotonic()
    case_env = seed_isolated_env(work_dir / "check-harness", layout)
    checks: list[CheckResult] = []

    bundle_vn = builder.build_bundle("harness-vn", version=vn, mode="good")
    bundle_vn1_broken = builder.build_bundle("harness-vn1-broken", version=vn1, mode="crash")
    bundle_vn1_good = builder.build_bundle("harness-vn1-good", version=vn1, mode="good")

    staged_hashes = stage_bundle_to_install_dir(bundle_vn, case_env.install_dir, layout)
    checks.append(
        verify_all_binaries_match("staged_4_binaries_vN", case_env.install_dir, layout, staged_hashes)
    )

    good_probe = launch_app_probe(case_env.install_dir, layout, case_env.env)
    checks.append(
        verify_app_launch_healthy(
            "vN_boots_and_verifies_siblings_and_state", good_probe, expected_version=vn
        )
    )

    # Tamper 1 of 3 siblings -> a4sx-mesh MUST reject with MsgBundledCLIMismatch.
    a4sx_path = layout.binary_path(case_env.install_dir, "a4sx")
    orig_bytes = a4sx_path.read_bytes()
    a4sx_path.write_bytes(orig_bytes + b"\n# tampered\n")
    _chmod_exec(a4sx_path)
    tampered_probe = launch_app_probe(case_env.install_dir, layout, case_env.env)
    a4sx_path.write_bytes(orig_bytes)
    _chmod_exec(a4sx_path)
    tamper_caught = (
        tampered_probe["returncode"] != 0
        and BUNDLED_CLI_MISMATCH_MSG in tampered_probe.get("stderr", "")
    )
    checks.append(
        CheckResult(
            name="sibling_tamper_triggers_bundle_mismatch",
            passed=tamper_caught,
            detail="tampered sibling rejected with MsgBundledCLIMismatch"
            if tamper_caught
            else f"unexpected tampered result: rc={tampered_probe['returncode']} stderr={tampered_probe['stderr']!r}",
            expected={"returncode": "non-zero", "stderr_contains": BUNDLED_CLI_MISMATCH_MSG},
            actual={"returncode": tampered_probe["returncode"], "stderr": tampered_probe["stderr"]},
        )
    )

    # Verify broken vN+1 crashes cleanly with non-zero exit.
    crash_dir = work_dir / "check-harness-crash"
    stage_bundle_to_install_dir(bundle_vn1_broken, crash_dir, layout)
    crash_probe = launch_app_probe(crash_dir, layout, case_env.env)
    checks.append(
        CheckResult(
            name="broken_vN1_crashes_on_boot",
            passed=crash_probe["returncode"] != 0,
            detail=f"broken {vn1} exited {crash_probe['returncode']}"
            if crash_probe["returncode"] != 0
            else "broken fixture unexpectedly exited 0",
            expected="non-zero exit",
            actual=crash_probe["returncode"],
        )
    )

    # Verify healthy vN+1 works offline with unreachable registry URL.
    offline_env = dict(case_env.env)
    offline_env["A4SX_REGISTRY_URL"] = UNREACHABLE_REGISTRY_URL
    offline_dir = work_dir / "check-harness-offline"
    stage_bundle_to_install_dir(bundle_vn1_good, offline_dir, layout)
    offline_probe = launch_app_probe(offline_dir, layout, offline_env)
    checks.append(
        verify_app_launch_healthy(
            "healthy_vN1_boots_offline", offline_probe, expected_version=vn1
        )
    )

    # Verify OS-native archive packaging + SHA-256.
    archive_path, archive_size, archive_sha = package_bundle_archive(
        bundle_vn1_broken, work_dir / "harness-archives", layout
    )
    checks.append(
        CheckResult(
            name="archive_packaged_with_sha256",
            passed=archive_path.is_file() and archive_size > 0 and len(archive_sha) == 64,
            detail=f"{archive_path.name} ({archive_size} bytes, sha256={archive_sha[:12]}...)",
            expected={"archive_kind": layout.archive_kind},
            actual={"name": archive_path.name, "size": archive_size},
        )
    )
    checks.append(
        verify_user_state_intact(
            "user_state_intact",
            case_env.state_a4sx,
            case_env.baseline_user_state_hashes,
        )
    )

    elapsed = time.monotonic() - t0
    return CaseReport(
        case_id="check-harness",
        description="Isolated fixture layout, sibling SHA-256 pinning, and archive self-check",
        passed=all(c.passed for c in checks),
        elapsed_seconds=round(elapsed, 3),
        checks=checks,
        diagnostics={"fixture_kind": builder.fixture_kind, "platform": layout.os_name},
    )


def _git_head_short(repo_root: Path) -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def build_report(
    *,
    mode: str,
    layout: PlatformLayout,
    cases: list[CaseReport],
    repo_commit: str,
    expect_red: bool = False,
    temp_dir: str | None = None,
) -> dict[str, Any]:
    all_passed = all(c.passed for c in cases)
    failed_checks = [
        f"{c.case_id}.{chk.name}"
        for c in cases
        for chk in c.checks
        if not chk.passed
    ]
    total_checks = sum(len(c.checks) for c in cases)
    passed_checks = total_checks - len(failed_checks)
    status = "GREEN" if all_passed else "RED"
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "platform": layout.os_name,
        "repo_commit": repo_commit,
        "status": status,
        "passed": all_passed,
        "expect_red": expect_red,
        "summary": {
            "cases_total": len(cases),
            "cases_passed": sum(1 for c in cases if c.passed),
            "checks_total": total_checks,
            "checks_passed": passed_checks,
            "checks_failed": len(failed_checks),
            "failed_checks": failed_checks,
        },
        "cases": [asdict(c) for c in cases],
    }
    if temp_dir:
        report["temp_dir"] = temp_dir
    return report


def format_human_report(report: dict[str, Any]) -> str:
    lines = [
        f"T4 Go-Back Trial [{report['status']}] mode={report['mode']} platform={report['platform']} commit={report['repo_commit'] or 'unknown'}",
    ]
    for c in report["cases"]:
        tag = "PASS" if c["passed"] else "FAIL"
        lines.append(f"  [{tag}] {c['case_id']} ({c['elapsed_seconds']:.2f}s) - {c['description']}")
        for chk in c["checks"]:
            ctag = "PASS" if chk["passed"] else "FAIL"
            lines.append(f"      [{ctag}] {chk['name']}: {chk['detail']}")
    s = report["summary"]
    lines.append(
        f"Summary: {s['checks_passed']}/{s['checks_total']} checks passed across "
        f"{s['cases_passed']}/{s['cases_total']} case(s)."
    )
    if s["failed_checks"]:
        lines.append("Missing/failing checks: " + ", ".join(s["failed_checks"]))
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Target T4 go-back trial script (broken vN+1 rollback + network-outage non-rollback)."
    )
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--run",
        action="store_true",
        default=False,
        help="Run end-to-end T4 trial against repo ipcproxy-go (default mode).",
    )
    mode_group.add_argument(
        "--check-harness",
        action="store_true",
        default=False,
        help="Verify isolated fixtures, 4-binary layout, and sibling SHA-256 pinning (exits 0).",
    )
    p.add_argument(
        "--case",
        choices=("all", "broken-start", "network-outage", "broken-watchdog"),
        default="all",
        help="Which case(s) to run in --run mode (default: all).",
    )
    p.add_argument(
        "--deadline-seconds",
        type=float,
        default=DEFAULT_DEADLINE_SECONDS,
        help=f"Maximum allowed seconds per case (default: {DEFAULT_DEADLINE_SECONDS:.0f}).",
    )
    p.add_argument(
        "--watchdog-idle-timeout-seconds",
        type=float,
        default=DEFAULT_WATCHDOG_IDLE_TIMEOUT,
        help="Bounded watchdog wait when pending_verify is not armed yet (default: 1.0s).",
    )
    p.add_argument(
        "--fixture-mode",
        choices=("auto", "go", "shim"),
        default="auto",
        help="How to build trial app fixtures (default: auto).",
    )
    p.add_argument("--go", dest="go_bin", default=None, help="Path to go executable (or set GO env var).")
    p.add_argument("--json", action="store_true", default=False, help="Emit machine-readable JSON report.")
    p.add_argument(
        "--expect-red",
        action="store_true",
        default=False,
        help="Exit 0 only when --run completes cleanly and reports expected RED checks.",
    )
    p.add_argument(
        "--keep-temp",
        action="store_true",
        default=False,
        help="Keep isolated temporary directory for inspection.",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.deadline_seconds <= 0:
        print("error: --deadline-seconds must be > 0", file=sys.stderr)
        return 2

    layout = detect_platform_layout()
    go_bin = find_go_binary(args.go_bin)
    mode = "check-harness" if args.check_harness else "run"

    repo_root = find_repo_root()
    repo_commit = _git_head_short(repo_root)

    if mode == "run":
        ok_go, go_msg = go_meets_min_version(go_bin, repo_root)
        if not ok_go:
            if args.json:
                print(
                    json.dumps(
                        {
                            "schema_version": SCHEMA_VERSION,
                            "mode": mode,
                            "platform": layout.os_name,
                            "status": "ERROR",
                            "passed": False,
                            "error": go_msg,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
            else:
                print(f"error: {go_msg}", file=sys.stderr)
            return 2

    tmp_dir = Path(tempfile.mkdtemp(prefix="a4sx-t4-trial-")).resolve()
    _chmod_private_dir(tmp_dir)
    try:
        builder = FixtureBuilder(
            tmp_dir / "fixtures",
            layout,
            fixture_mode=args.fixture_mode,
            go_bin=go_bin,
        )
        cases: list[CaseReport] = []
        if mode == "check-harness":
            cases.append(run_check_harness(work_dir=tmp_dir, layout=layout, builder=builder))
        else:
            assert go_bin is not None
            driver = RepoGoDriver(repo_root, tmp_dir / "driver", go_bin, layout)
            if args.case in ("all", "broken-start"):
                cases.append(
                    run_case1_broken_start(
                        work_dir=tmp_dir,
                        layout=layout,
                        builder=builder,
                        driver=driver,
                        deadline_seconds=args.deadline_seconds,
                        watchdog_idle_timeout=args.watchdog_idle_timeout_seconds,
                    )
                )
            if args.case in ("all", "network-outage"):
                cases.append(
                    run_case2_network_outage(
                        work_dir=tmp_dir,
                        layout=layout,
                        builder=builder,
                        driver=driver,
                        deadline_seconds=args.deadline_seconds,
                        watchdog_idle_timeout=args.watchdog_idle_timeout_seconds,
                    )
                )
            if args.case in ("all", "broken-watchdog"):
                cases.append(
                    run_case3_broken_watchdog(
                        work_dir=tmp_dir,
                        layout=layout,
                        builder=builder,
                        driver=driver,
                        deadline_seconds=args.deadline_seconds,
                    )
                )

        report = build_report(
            mode=mode,
            layout=layout,
            cases=cases,
            repo_commit=repo_commit,
            expect_red=args.expect_red,
            temp_dir=str(tmp_dir) if args.keep_temp else None,
        )
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(format_human_report(report))

        if mode == "check-harness":
            return 0 if report["passed"] else 1
        if args.expect_red:
            return 0 if not report["passed"] else 1
        return 0 if report["passed"] else 1
    except Exception as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "mode": mode,
                        "platform": layout.os_name,
                        "status": "ERROR",
                        "passed": False,
                        "error": str(exc),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(f"T4 trial harness error: {exc}", file=sys.stderr)
        return 2
    finally:
        if not args.keep_temp:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
