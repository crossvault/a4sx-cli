#!/usr/bin/env bash
# Build reproducible desktop release packages for a4sx Mesh in production mode.
#
# Usage:
#   tools/build_desktop_release.sh --version X.Y.Z[-beta] [OPTIONS]
#
# Options:
#   --target TARGET      Target package(s): windows-x64 | darwin-universal | all (default: all)
#   --version VERSION    Desktop app release version (e.g. 0.1.4-beta, 1.0.0) [required]
#   --cli-version VER    Bundled CLI/companion version X.Y.Z (default: cli/amdx.py __version__; another version
#                        only together with --allow-dirty, which marks the build as a test build)
#   --companions-dir DIR Use prebuilt companion binaries from DIR instead of building them (requires --companions-sums and --companions-commit)
#   --companions-sums FILE SHA-256 sums file verifying every companion binary copied from --companions-dir
#   --companions-commit SHA Source commit 40-char hex SHA recorded in build-info.json companions.source_commit (required when --companions-dir is set)
#   --go-archive FILE    Official Go archive for this build host (default: download it from https://go.dev/dl/)
#   --out-dir DIR        Output directory for release archives, SHA256SUMS, and build-info.json (default: dist/desktop)
#   --out DIR            Alias for --out-dir
#   --sign               Enable macOS codesign (macOS host only; requires APPLE_SIGNING_IDENTITY)
#   --notarize           Enable macOS codesign + notarization (macOS host only; implies --sign)
#   --unsigned           Explicitly build unsigned macOS artifacts (records macos_signing="unsigned" in build-info.json)
#   --commit SHA         Source commit 40-char hex SHA (ONLY allowed for exported source trees without .git)
#   --allow-dirty        Allow building from a dirty git worktree (modified, untracked, or ignored ipcproxy-go files; stamps -dirty on commit SHA)
#   --dry-run            Validate arguments and print the build, scan, and pack plan without building
#   -h, --help           Show this help text and exit
#
# Environment:
#   PYTHON               Python 3 executable (default: auto-detected python3 or python)
#   GO*                  Dropped by this script (GO, GOROOT, GOTOOLDIR, GOFLAGS, GOCACHEPROG, ...); it sets its own
#   CC, CXX, CGO_*, PKG_CONFIG*, SDKROOT, DEVELOPER_DIR, CPATH, LIBRARY_PATH, ...  Dropped too: the C compiler is
#                        the machine's own (macOS: the one `xcode-select` names)
#   A4SX_BUILD_JOBS      How many processors Go uses at the same time (default: all); the programs are the same
#   GOTOOLCHAIN          Forced to 'local' by this script to prevent automatic toolchain downloads
#   GOWORK               Forced to 'off' by this script to prevent stray go.work overrides
#   GOENV                Forced to 'off' by this script to ignore machine-local Go env files
#   MACOS_CODESIGN_ENABLED  Forwarded to tools/package_macos_app.py when --sign/--notarize is used (cleared on --unsigned)
#
# Safety guarantees:
#   - Builds use pinned checksums: checks the Go archive against tools/go-toolchain.sha256 before
#     unpacking it into the stage folder, uses only that Go with a build cache and a module cache
#     of its own there, and runs `go mod download` and `go mod verify` in both modules first.
#   - Exports GOTOOLCHAIN=local, GOWORK=off, and GOENV=off and refuses any Go toolchain whose
#     exact version does not match the version required by ipcproxy-go/go.mod and
#     ipcproxy-go/ui-spike/go.mod.
#   - In a git checkout (.git present), checks `git status --porcelain` AND
#     `git status --porcelain --ignored -- ipcproxy-go` (catching modified, untracked, and
#     ignored leftovers inside ipcproxy-go/) and refuses building unless --allow-dirty is
#     explicitly passed; refuses --commit so real checkouts cannot be spoofed.
#   - In an exported source tree (no .git), requires --commit <40-char-hex-sha> and records
#     `"exported": true` in build-info.json instead of `"dirty"`.
#   - On darwin-universal (or all), requires either --sign/--notarize or explicit --unsigned
#     (keeps canonical archive filenames and records macos_signing in build-info.json).
#   - Builds ipcproxy-go/ui-spike with `-tags production` (never dev/debug or test-key tags).
#   - Stamps PE VersionInfo resources on Windows companions and a4sx-mesh.exe, embeds
#     expectedWatchdogSHA256 in a4sx.exe, and embeds all companion Bundled*SHA256 pins.
#   - Runs tools/check_desktop_release_binary.py BEFORE packing any archive and refuses to pack
#     if any forbidden dev/debug/test marker or SHA-256 pin mismatch is detected.
#   - Writes SHA256SUMS and build-info.json (commit, dirty or exported flag, Go version,
#     Go archive with its SHA-256, Go env pins, versions, target, all inner binary SHA-256 hashes,
#     and archive SHA-256 hashes).
set -euo pipefail

# Go, the C compiler and their settings come only from this script: variables for them from outside are dropped.
for build_var in ${!GO@} ${!CGO_@} ${!PKG_CONFIG@} CC CXX FC AR SDKROOT CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH \
    OBJC_INCLUDE_PATH LIBRARY_PATH COMPILER_PATH CCC_OVERRIDE_OPTIONS DEVELOPER_DIR TOOLCHAINS; do
    unset "$build_var"
done
case "${A4SX_BUILD_JOBS:-}" in
    "") ;;
    *[!0-9]*|0*) echo "build_desktop_release: A4SX_BUILD_JOBS must be a number from 1 up" >&2; exit 2 ;;
    *) export GOMAXPROCS="$A4SX_BUILD_JOBS" ;;
esac
export GOTOOLCHAIN=local
export GOWORK=off
export GOENV=off

PROG=build_desktop_release
ROOT="${A4SX_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
IPC_MODULE_DIR="$ROOT/ipcproxy-go"
UI_SPIKE_DIR="$ROOT/ipcproxy-go/ui-spike"
UI_STATUS_PKG="github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
BUILD_CLI_SCRIPT="$ROOT/tools/build_ipc_proxy_go.sh"
SCANNER_SCRIPT="$ROOT/tools/check_desktop_release_binary.py"
MACOS_PACKAGER="$ROOT/tools/package_macos_app.py"

GO_SUMS_FILE="$ROOT/tools/go-toolchain.sha256"
GO_ARCHIVE=""
GO_BIN=""
TARGET="all"
VERSION=""
CLI_VERSION=""
COMPANIONS_DIR=""
COMPANIONS_SUMS=""
COMPANIONS_COMMIT=""
OUT_DIR="$ROOT/dist/desktop"
DRY_RUN=0
ALLOW_DIRTY=0
COMMIT_OVERRIDE=""
COMMIT_ARG_SET=0
IS_EXPORTED=0
GIT_DIRTY=0
MACOS_SIGN=0
MACOS_NOTARIZE=0
MACOS_UNSIGNED=0

STAGE_DIR=""
UI_SYSO=""

die() {
    echo "$PROG: $*" >&2
    exit 1
}

usage() {
    awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
}

cleanup() {
    if [ -n "$UI_SYSO" ] && [ -f "$UI_SYSO" ]; then
        rm -f "$UI_SYSO"
        UI_SYSO=""
    fi
    if [ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ]; then
        # Go keeps the folders of its module cache read-only
        rm -rf "$STAGE_DIR" 2>/dev/null || { chmod -R u+w "$STAGE_DIR"; rm -rf "$STAGE_DIR"; }
        STAGE_DIR=""
    fi
}
trap cleanup EXIT

detect_python() {
    if [ -n "${PYTHON:-}" ]; then
        printf '%s' "$PYTHON"
        return 0
    fi
    if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
        printf '%s' "python3"
        return 0
    fi
    if command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
        printf '%s' "python"
        return 0
    fi
    return 1
}

read_amdx_version() {
    sed -n 's/^__version__[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT/cli/amdx.py" 2>/dev/null | head -n 1 || true
}

while [ $# -gt 0 ]; do
    case "$1" in
        --target)
            [ $# -ge 2 ] || die "--target needs windows-x64, darwin-universal, or all"
            TARGET=$2
            shift 2
            ;;
        --target=*)
            TARGET=${1#--target=}
            shift
            ;;
        --version)
            [ $# -ge 2 ] || die "--version needs a release version (e.g. 0.1.4-beta)"
            VERSION=$2
            shift 2
            ;;
        --version=*)
            VERSION=${1#--version=}
            shift
            ;;
        --cli-version)
            [ $# -ge 2 ] || die "--cli-version needs a strict X.Y.Z version"
            CLI_VERSION=$2
            shift 2
            ;;
        --cli-version=*)
            CLI_VERSION=${1#--cli-version=}
            shift
            ;;
        --companions-dir)
            [ $# -ge 2 ] || die "--companions-dir needs a directory"
            COMPANIONS_DIR=$2
            shift 2
            ;;
        --companions-dir=*)
            COMPANIONS_DIR=${1#--companions-dir=}
            shift
            ;;
        --companions-sums)
            [ $# -ge 2 ] || die "--companions-sums needs a SHA-256 sums file"
            COMPANIONS_SUMS=$2
            shift 2
            ;;
        --companions-sums=*)
            COMPANIONS_SUMS=${1#--companions-sums=}
            shift
            ;;
        --companions-commit)
            [ $# -ge 2 ] || die "--companions-commit needs a 40-char hex SHA"
            COMPANIONS_COMMIT=$2
            shift 2
            ;;
        --companions-commit=*)
            COMPANIONS_COMMIT=${1#--companions-commit=}
            shift
            ;;
        --go-archive)
            [ $# -ge 2 ] || die "--go-archive needs a file"
            GO_ARCHIVE=$2
            shift 2
            ;;
        --go-archive=*)
            GO_ARCHIVE=${1#--go-archive=}
            shift
            ;;
        --out-dir|--out)
            [ $# -ge 2 ] || die "$1 needs a directory"
            OUT_DIR=$2
            shift 2
            ;;
        --out-dir=*)
            OUT_DIR=${1#--out-dir=}
            shift
            ;;
        --out=*)
            OUT_DIR=${1#--out=}
            shift
            ;;
        --sign)
            MACOS_SIGN=1
            shift
            ;;
        --notarize)
            MACOS_NOTARIZE=1
            MACOS_SIGN=1
            shift
            ;;
        --unsigned)
            MACOS_UNSIGNED=1
            shift
            ;;
        --commit)
            [ $# -ge 2 ] || die "--commit needs a 40-char hex SHA"
            COMMIT_OVERRIDE=$2
            COMMIT_ARG_SET=1
            shift 2
            ;;
        --commit=*)
            COMMIT_OVERRIDE=${1#--commit=}
            COMMIT_ARG_SET=1
            shift
            ;;
        --allow-dirty)
            ALLOW_DIRTY=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument: $1 (see --help)"
            ;;
    esac
done

case "$TARGET" in
    windows-x64|darwin-universal|all) ;;
    *) die "unsupported --target '$TARGET' (expected windows-x64, darwin-universal, or all)" ;;
esac

if [ "$MACOS_UNSIGNED" = 1 ] && { [ "$MACOS_SIGN" = 1 ] || [ "$MACOS_NOTARIZE" = 1 ]; }; then
    die "--unsigned cannot be combined with --sign or --notarize"
fi

if [ "$TARGET" = "darwin-universal" ] || [ "$TARGET" = "all" ]; then
    if [ "$MACOS_SIGN" = 0 ] && [ "$MACOS_NOTARIZE" = 0 ] && [ "$MACOS_UNSIGNED" = 0 ]; then
        die "target '$TARGET' includes darwin-universal: pass either --sign (or --notarize) or explicit --unsigned"
    fi
fi

MACOS_SIGNING_MODE="none"
if [ "$TARGET" = "darwin-universal" ] || [ "$TARGET" = "all" ]; then
    if [ "$MACOS_NOTARIZE" = 1 ]; then
        MACOS_SIGNING_MODE="notarized"
    elif [ "$MACOS_SIGN" = 1 ]; then
        MACOS_SIGNING_MODE="signed"
    else
        MACOS_SIGNING_MODE="unsigned"
    fi
fi

[ -n "$VERSION" ] || die "--version is required (e.g. --version 0.1.4-beta)"
case "$VERSION" in
    0.0.0|0.0.0-go|0.0.0-dev|dev)
        die "refusing placeholder desktop version '$VERSION'"
        ;;
esac
printf '%s\n' "$VERSION" | grep -Eq '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})([.-][0-9A-Za-z.-]+)?$' \
    || die "invalid --version '$VERSION' (expected X.Y.Z or X.Y.Z-suffix)"

REPO_CLI_VERSION=$(read_amdx_version)
if [ -z "$CLI_VERSION" ]; then
    CLI_VERSION=$REPO_CLI_VERSION
    [ -n "$CLI_VERSION" ] || die "could not read __version__ from cli/amdx.py"
fi
case "$CLI_VERSION" in
    0.0.0|0.0.0-go|0.0.0-dev)
        die "refusing placeholder --cli-version '$CLI_VERSION'"
        ;;
esac
printf '%s\n' "$CLI_VERSION" | grep -Eq '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$' \
    || die "invalid --cli-version '$CLI_VERSION' (expected strict X.Y.Z)"
if [ "$CLI_VERSION" != "$REPO_CLI_VERSION" ] && [ "$ALLOW_DIRTY" = 0 ]; then
    die "--cli-version $CLI_VERSION differs from the version in cli/amdx.py (${REPO_CLI_VERSION:-unreadable}); leave --cli-version out, or add --allow-dirty for a test build"
fi

case "$OUT_DIR" in
    /*|[A-Za-z]:/*|[A-Za-z]:\\*) ;;
    *) OUT_DIR="$PWD/$OUT_DIR" ;;
esac

[ -f "$IPC_MODULE_DIR/go.mod" ] || die "missing ipcproxy-go/go.mod under $ROOT"
[ -f "$UI_SPIKE_DIR/go.mod" ] || die "missing ipcproxy-go/ui-spike/go.mod under $ROOT"
[ -f "$BUILD_CLI_SCRIPT" ] || die "missing $BUILD_CLI_SCRIPT"
[ -f "$SCANNER_SCRIPT" ] || die "missing $SCANNER_SCRIPT"
[ -f "$MACOS_PACKAGER" ] || die "missing $MACOS_PACKAGER"
[ -f "$GO_SUMS_FILE" ] || die "missing $GO_SUMS_FILE"
[ -z "$GO_ARCHIVE" ] || [ -f "$GO_ARCHIVE" ] || die "--go-archive: no such file: $GO_ARCHIVE"
if [ -n "$COMPANIONS_DIR" ]; then
    [ -n "$COMPANIONS_SUMS" ] || die "--companions-dir requires --companions-sums FILE"
    [ -n "$COMPANIONS_COMMIT" ] || die "--companions-dir requires --companions-commit SHA"
    [ -d "$COMPANIONS_DIR" ] || die "--companions-dir: no such directory: $COMPANIONS_DIR"
    [ -f "$COMPANIONS_SUMS" ] || die "--companions-sums: no such file: $COMPANIONS_SUMS"
    if [[ ! "$COMPANIONS_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
        die "invalid --companions-commit '$COMPANIONS_COMMIT' (expected 40-char lowercase hex SHA)"
    fi
elif [ -n "$COMPANIONS_SUMS" ]; then
    die "--companions-sums requires --companions-dir DIR"
fi

PYTHON_BIN=$(detect_python) || die "no Python 3 interpreter found (set PYTHON=/path/to/python3)"

if [ -e "$ROOT/.git" ] || [ -L "$ROOT/.git" ]; then
    if [ "$COMMIT_ARG_SET" = 1 ]; then
        die "--commit is only allowed for exported source trees without .git (refusing to override git HEAD in $ROOT)"
    fi
    IS_EXPORTED=0
    command -v git >/dev/null 2>&1 || die "git is required to record commit SHA and verify clean worktree"
    GIT_COMMIT=$(git -C "$ROOT" rev-parse --verify HEAD 2>/dev/null | tr -d '\r') \
        || die "could not resolve git HEAD commit in $ROOT"
    [ -n "$GIT_COMMIT" ] || die "could not resolve git HEAD commit in $ROOT"
    GIT_STATUS_OUT=$(git -C "$ROOT" status --porcelain | tr -d '\r') \
        || die "git status --porcelain failed in $ROOT"
    GIT_IPC_STATUS_OUT=$(git -C "$ROOT" status --porcelain --ignored -- ipcproxy-go | tr -d '\r') \
        || die "git status --porcelain --ignored -- ipcproxy-go failed in $ROOT"
    GIT_IPC_IGNORED_OUT=$(printf '%s\n' "$GIT_IPC_STATUS_OUT" | grep '^!! ' || true)

    DIRTY_ENTRIES=""
    if [ -n "$GIT_STATUS_OUT" ]; then
        DIRTY_ENTRIES="$GIT_STATUS_OUT"
    fi
    if [ -n "$GIT_IPC_IGNORED_OUT" ]; then
        if [ -n "$DIRTY_ENTRIES" ]; then
            DIRTY_ENTRIES="${DIRTY_ENTRIES}"$'\n'"${GIT_IPC_IGNORED_OUT}"
        else
            DIRTY_ENTRIES="$GIT_IPC_IGNORED_OUT"
        fi
    fi

    if [ -n "$DIRTY_ENTRIES" ]; then
        GIT_DIRTY=1
        GIT_COMMIT_LABEL="${GIT_COMMIT}-dirty"
    else
        GIT_DIRTY=0
        GIT_COMMIT_LABEL="$GIT_COMMIT"
    fi

    if [ "$DRY_RUN" = 0 ] && [ "$GIT_DIRTY" = 1 ] && [ "$ALLOW_DIRTY" = 0 ]; then
        dirty_preview=$(printf '%s\n' "$DIRTY_ENTRIES" | head -n 5)
        die "refusing to build from a dirty git worktree in $ROOT (uncommitted, untracked, or ignored ipcproxy-go files present; commit/clean or pass --allow-dirty):
$dirty_preview"
    fi
else
    if [ "$COMMIT_ARG_SET" = 0 ] || [ -z "$COMMIT_OVERRIDE" ]; then
        die "no .git found in $ROOT; pass --commit <40-char-hex-sha> to build from an exported source tree"
    fi
    if [[ ! "$COMMIT_OVERRIDE" =~ ^[0-9a-f]{40}$ ]]; then
        die "invalid --commit '$COMMIT_OVERRIDE' (expected clean 40-char lowercase hex SHA)"
    fi
    IS_EXPORTED=1
    GIT_DIRTY=0
    GIT_COMMIT="$COMMIT_OVERRIDE"
    GIT_COMMIT_LABEL="$COMMIT_OVERRIDE"
fi
if [ "$CLI_VERSION" != "$REPO_CLI_VERSION" ]; then   # --allow-dirty was given: mark it as a test build
    GIT_DIRTY=1
    GIT_COMMIT_LABEL="${GIT_COMMIT}-dirty"
fi

read_go_mod_requirements() {
    "$PYTHON_BIN" -c '
import pathlib, re, sys

def parse_ver(raw: str) -> tuple[int, int, int]:
    parts = [int(p) for p in raw.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])

def read_mod(path: pathlib.Path) -> str:
    text = path.read_text(encoding="utf-8")
    go_ver = None
    tc_ver = None
    for line in text.splitlines():
        m = re.match(r"^\s*go\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*(?://.*)?$", line)
        if m:
            go_ver = m.group(1)
        t = re.match(r"^\s*toolchain\s+go([0-9]+\.[0-9]+(?:\.[0-9]+)?)\s*(?://.*)?$", line)
        if t:
            tc_ver = t.group(1)
    if not go_ver:
        raise SystemExit(f"missing go directive in {path}")
    if tc_ver and parse_ver(tc_ver) > parse_ver(go_ver):
        return tc_ver
    return go_ver

ipc_ver = read_mod(pathlib.Path(sys.argv[1]))
ui_ver = read_mod(pathlib.Path(sys.argv[2]))
req_ver = ui_ver if parse_ver(ui_ver) >= parse_ver(ipc_ver) else ipc_ver
print(f"{ipc_ver}\t{ui_ver}\t{req_ver}")
' "$IPC_MODULE_DIR/go.mod" "$UI_SPIKE_DIR/go.mod"
}

GO_MOD_LINE=$(read_go_mod_requirements | tr -d '\r') \
    || die "failed to read Go version requirements from ipcproxy-go/go.mod and ipcproxy-go/ui-spike/go.mod"
IPC_GO_VERSION=$(printf '%s' "$GO_MOD_LINE" | cut -f1)
UI_GO_VERSION=$(printf '%s' "$GO_MOD_LINE" | cut -f2)
REQUIRED_GO_VERSION=$(printf '%s' "$GO_MOD_LINE" | cut -f3)

# The Go archive for this build host and its pinned SHA-256
case "$(uname -s)" in
    Linux) GO_HOST=linux ;;
    Darwin) GO_HOST=darwin ;;
    MINGW*|MSYS*|CYGWIN*) GO_HOST=windows ;;
    *) GO_HOST=$(uname -s) ;;
esac
case "$(uname -m)" in
    x86_64|amd64) GO_HOST="$GO_HOST-amd64" ;;
    arm64|aarch64) GO_HOST="$GO_HOST-arm64" ;;
    *) GO_HOST="$GO_HOST-$(uname -m)" ;;
esac
case "$GO_HOST" in
    windows-*) GO_ARCHIVE_NAME="go$REQUIRED_GO_VERSION.$GO_HOST.zip" ;;
    *) GO_ARCHIVE_NAME="go$REQUIRED_GO_VERSION.$GO_HOST.tar.gz" ;;
esac
GO_ARCHIVE_SHA256=$(tr -d '\r' < "$GO_SUMS_FILE" | awk -v name="$GO_ARCHIVE_NAME" '$2 == name { print $1 }')
[[ "$GO_ARCHIVE_SHA256" =~ ^[0-9a-f]{64}$ ]] \
    || die "tools/go-toolchain.sha256 needs exactly one SHA-256 for $GO_ARCHIVE_NAME (the Go version comes from go.mod)"

ACTUAL_GO_RAW=""
ACTUAL_GO_VERSION=""

verify_go_toolchain() {
    command -v "$GO_BIN" >/dev/null 2>&1 \
        || die "no Go toolchain: $GO_ARCHIVE_NAME has no go/bin/go"
    ACTUAL_GO_RAW=$(GOTOOLCHAIN=local GOWORK=off GOENV=off "$GO_BIN" version | tr -d '\r') \
        || die "failed to run 'GOTOOLCHAIN=local GOWORK=off GOENV=off $GO_BIN version'"
    # shellcheck disable=SC2016  # the $ in there belongs to Python's patterns and texts, the shell must not touch it
    ACTUAL_GO_VERSION=$("$PYTHON_BIN" -c '
import re, sys

raw = sys.argv[1].strip()
req = sys.argv[2].strip()
ipc_v = sys.argv[3].strip()
ui_v = sys.argv[4].strip()

def parse_ver(v: str) -> tuple[int, int, int]:
    parts = [int(p) for p in v.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])

m = re.match(r"^go version go([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\s|$)", raw)
if not m:
    sys.stderr.write(f"unexpected `go version` output: {raw!r} (expected release Go {req})\n")
    sys.exit(1)

actual = m.group(1)
if parse_ver(actual) != parse_ver(req):
    sys.stderr.write(
        f"Go toolchain version mismatch with GOTOOLCHAIN=local: "
        f"found Go {actual} ({raw}), but go.mod requires exact Go {req} "
        f"(ipcproxy-go/go.mod={ipc_v}, ipcproxy-go/ui-spike/go.mod={ui_v})\n"
    )
    sys.exit(1)
print(actual)
' "$ACTUAL_GO_RAW" "$REQUIRED_GO_VERSION" "$IPC_GO_VERSION" "$UI_GO_VERSION" | tr -d '\r') \
        || die "refusing to build with mismatched Go toolchain (required exact Go $REQUIRED_GO_VERSION with GOTOOLCHAIN=local)"
}

sha256_file() {
    "$PYTHON_BIN" -c '
import hashlib, pathlib, sys
h = hashlib.sha256()
with pathlib.Path(sys.argv[1]).open("rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
sys.stdout.buffer.write((h.hexdigest() + "\n").encode("ascii"))
' "$1"
}

stage_and_verify_companions() {
    local src_dir=$1 sums_file=$2 dst_dir=$3
    shift 3
    "$PYTHON_BIN" -c '
import hashlib, pathlib, re, shutil, sys

src_dir = pathlib.Path(sys.argv[1])
sums_file = pathlib.Path(sys.argv[2])
dst_dir = pathlib.Path(sys.argv[3])
required = sys.argv[4:]

if not src_dir.is_dir():
    raise SystemExit(f"companions directory not found: {src_dir}")
if not sums_file.is_file():
    raise SystemExit(f"companions sums file not found: {sums_file}")

expected = {}
for lineno, raw in enumerate(sums_file.read_text(encoding="utf-8").splitlines(), 1):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
    if not m:
        raise SystemExit(f"invalid SHA-256 line {lineno} in {sums_file}: {raw!r}")
    digest, name = m.group(1).lower(), m.group(2).strip()
    if name in expected:
        raise SystemExit(f"duplicate entry for {name!r} in {sums_file}")
    expected[name] = digest

def sha256_path(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

dst_dir.mkdir(parents=True, exist_ok=True)
for name in required:
    src = src_dir / name
    if name not in expected:
        raise SystemExit(f"missing SHA-256 entry for {name!r} in {sums_file}")
    if src.is_symlink() or not src.is_file():
        raise SystemExit(f"missing or non-regular companion binary: {src}")
    actual = sha256_path(src)
    if actual != expected[name]:
        raise SystemExit(
            f"SHA-256 mismatch for {name}: expected {expected[name]}, got {actual}"
        )
    dst = dst_dir / name
    shutil.copyfile(src, dst)
    copied_sha = sha256_path(dst)
    if copied_sha != expected[name]:
        raise SystemExit(
            f"SHA-256 mismatch after copying {name}: expected {expected[name]}, got {copied_sha}"
        )
' "$src_dir" "$sums_file" "$dst_dir" "$@" || die "companion verification failed"
}

verify_expected_sums() {
    local sums_file=$1
    shift
    "$PYTHON_BIN" -c '
import hashlib, pathlib, re, sys

sums_file = pathlib.Path(sys.argv[1])
specs = sys.argv[2:]

if not sums_file.is_file():
    raise SystemExit(f"companions sums file not found: {sums_file}")

expected = {}
for lineno, raw in enumerate(sums_file.read_text(encoding="utf-8").splitlines(), 1):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
    if not m:
        raise SystemExit(f"invalid SHA-256 line {lineno} in {sums_file}: {raw!r}")
    digest, name = m.group(1).lower(), m.group(2).strip()
    if name in expected:
        raise SystemExit(f"duplicate entry for {name!r} in {sums_file}")
    expected[name] = digest

def sha256_path(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

for spec in specs:
    if "=" not in spec:
        raise SystemExit(f"invalid verify spec: {spec!r}")
    label, path_str = spec.split("=", 1)
    if label not in expected:
        raise SystemExit(f"missing SHA-256 entry for {label!r} in {sums_file}")
    target = pathlib.Path(path_str)
    if target.is_symlink() or not target.is_file():
        raise SystemExit(f"missing or non-regular file for verification: {target}")
    actual = sha256_path(target)
    if actual != expected[label]:
        raise SystemExit(
            f"SHA-256 mismatch for {label}: expected {expected[label]}, got {actual}"
        )
' "$sums_file" "$@" || die "universal companion verification failed"
}

# Take the Go archive, check its SHA-256, and only then unpack it; from here on GO_BIN is that Go.
prepare_go_toolchain() {
    local archive="$STAGE_DIR/$GO_ARCHIVE_NAME" url="https://go.dev/dl/$GO_ARCHIVE_NAME" actual
    if [ -n "$GO_ARCHIVE" ]; then
        cp "$GO_ARCHIVE" "$archive" || die "could not read --go-archive $GO_ARCHIVE"
    else
        echo "$PROG: downloading $url" >&2
        curl -fsSL --proto '=https' --retry 3 -o "$archive" "$url" \
            || die "could not download $url (or pass --go-archive FILE)"
    fi
    actual=$(sha256_file "$archive")
    [ "$actual" = "$GO_ARCHIVE_SHA256" ] \
        || die "refusing the Go archive ${GO_ARCHIVE:-$url}: its SHA-256 is $actual, tools/go-toolchain.sha256 has $GO_ARCHIVE_SHA256 for $GO_ARCHIVE_NAME"
    mkdir "$STAGE_DIR/toolchain"
    case "$archive" in
        *.zip) "$PYTHON_BIN" -I -m zipfile -e "$archive" "$STAGE_DIR/toolchain" ;;
        *) tar -xzf "$archive" -C "$STAGE_DIR/toolchain" ;;
    esac || die "could not unpack $GO_ARCHIVE_NAME"
    rm -f "$archive"
    GO_BIN="$STAGE_DIR/toolchain/go/bin/go"
    export GOCACHE="$STAGE_DIR/gocache"
    export GOPATH="$STAGE_DIR/gopath"   # the module cache is $GOPATH/pkg/mod
    verify_go_toolchain
}

# Fetch the modules of both go.mod files into the stage folder and check them against go.sum.
verify_go_modules() {
    local module
    for module in "$IPC_MODULE_DIR" "$UI_SPIKE_DIR"; do
        (cd "$module" && "$GO_BIN" mod download) >&2 || die "go mod download failed in $module"
        (cd "$module" && "$GO_BIN" mod verify) >&2 || die "go mod verify failed in $module"
    done
}

record_binary_hash() {
    local section=$1 subkey=$2 name=$3 hash=$4
    printf '%s\t%s\t%s\t%s\n' "$section" "$subkey" "$name" "$hash" >> "$STAGE_DIR/binary_hashes.tsv"
}

write_build_info_json() {
    local dst_json=$1
    "$PYTHON_BIN" -c '
import json, os, pathlib, sys

(
    dst_path,
    bin_tsv,
    arc_tsv,
    commit,
    commit_label,
    dirty_flag,
    exported_flag,
    go_version,
    go_version_raw,
    ipc_go_ver,
    ui_go_ver,
    req_go_ver,
    desktop_ver,
    cli_ver,
    target,
    macos_signing,
    go_archive_name,
    go_archive_sha256,
    companions_used,
    companions_commit,
) = sys.argv[1:21]

binaries = {}
for line in pathlib.Path(bin_tsv).read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    section, subkey, name, digest = line.split("\t", 3)
    sec_obj = binaries.setdefault(section, {})
    if subkey:
        sub_obj = sec_obj.setdefault(subkey, {})
        sub_obj[name] = digest
    else:
        sec_obj[name] = digest

for section, val in list(binaries.items()):
    if all(isinstance(v, dict) for v in val.values()):
        binaries[section] = {k: dict(sorted(v.items())) for k, v in sorted(val.items())}
    else:
        binaries[section] = dict(sorted(val.items()))

archives = {}
for line in pathlib.Path(arc_tsv).read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    name, digest = line.split("\t", 1)
    archives[name] = digest
archives = dict(sorted(archives.items()))

payload = {
    "commit": commit,
    "commit_label": commit_label,
}
if exported_flag == "1":
    payload["exported"] = True
else:
    payload["dirty"] = dirty_flag == "1"
payload.update({
    "go_version": go_version,
    "go_version_raw": go_version_raw,
    "go_archive": {"name": go_archive_name, "sha256": go_archive_sha256},
    "go_mod_versions": {
        "ipcproxy-go/go.mod": ipc_go_ver,
        "ipcproxy-go/ui-spike/go.mod": ui_go_ver,
    },
    "required_go_version": req_go_ver,
    "gotoolchain": "local",
    "gowork": "off",
    "goenv": "off",
    "desktop_version": desktop_ver,
    "cli_version": cli_ver,
    "target": target,
    "macos_signing": macos_signing,
    "binaries": binaries,
    "archives": archives,
})
if companions_used == "1":
    payload["companions"] = {
        "source_commit": companions_commit,
        "version": cli_ver,
    }

dst = pathlib.Path(dst_path)
dst.parent.mkdir(parents=True, exist_ok=True)
tmp = dst.with_name(dst.name + ".tmp")
tmp.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
os.replace(tmp, dst)
' \
        "$dst_json" \
        "$STAGE_DIR/binary_hashes.tsv" \
        "$STAGE_DIR/archive_hashes.tsv" \
        "$GIT_COMMIT" \
        "$GIT_COMMIT_LABEL" \
        "$GIT_DIRTY" \
        "$IS_EXPORTED" \
        "$ACTUAL_GO_VERSION" \
        "$ACTUAL_GO_RAW" \
        "$IPC_GO_VERSION" \
        "$UI_GO_VERSION" \
        "$REQUIRED_GO_VERSION" \
        "$VERSION" \
        "$CLI_VERSION" \
        "$TARGET" \
        "$MACOS_SIGNING_MODE" \
        "$GO_ARCHIVE_NAME" \
        "$GO_ARCHIVE_SHA256" \
        "$( [ -n "$COMPANIONS_DIR" ] && echo 1 || echo 0 )" \
        "$COMPANIONS_COMMIT"
}

pack_deterministic_zip() {
    local src_dir=$1 dst_zip=$2
    "$PYTHON_BIN" -c '
import os, pathlib, sys, zipfile

src_dir = pathlib.Path(sys.argv[1])
dst_zip = pathlib.Path(sys.argv[2])
names = sorted(sys.argv[3:])
dst_zip.parent.mkdir(parents=True, exist_ok=True)
part = dst_zip.with_name(dst_zip.name + ".part")
if part.exists():
    part.unlink()
try:
    with zipfile.ZipFile(part, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name in names:
            p = src_dir / name
            if p.is_symlink() or not p.is_file():
                raise SystemExit(f"missing or non-regular file for zip: {p}")
            zi = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, p.read_bytes())
    os.replace(part, dst_zip)
except Exception:
    if part.exists():
        part.unlink()
    raise
' "$src_dir" "$dst_zip" "a4sx-ipc-proxy.exe" "a4sx-mesh.exe" "a4sx-watchdog.exe" "a4sx.exe"
}

pack_deterministic_app_tar_gz() {
    local bundle_dir=$1 dst_targz=$2
    "$PYTHON_BIN" -c '
import gzip, os, pathlib, sys, tarfile

bundle_dir = pathlib.Path(sys.argv[1]).resolve()
dst_targz = pathlib.Path(sys.argv[2]).resolve()
bundle_name = bundle_dir.name
if not bundle_dir.is_dir() or not bundle_name.endswith(".app"):
    raise SystemExit(f"invalid .app bundle directory: {bundle_dir}")

entries = []
for root, dirs, files in os.walk(bundle_dir, followlinks=False):
    dirs.sort()
    files.sort()
    cur = pathlib.Path(root)
    rel = cur.relative_to(bundle_dir)
    arc_dir = bundle_name if rel == pathlib.Path(".") else f"{bundle_name}/{rel.as_posix()}"
    entries.append((arc_dir + "/", cur, True))
    for fname in files:
        fpath = cur / fname
        if fpath.is_symlink() or not fpath.is_file():
            raise SystemExit(f"unsafe or symlink entry in bundle: {fpath}")
        rel_f = fpath.relative_to(bundle_dir).as_posix()
        entries.append((f"{bundle_name}/{rel_f}", fpath, False))

entries.sort(key=lambda item: item[0])
dst_targz.parent.mkdir(parents=True, exist_ok=True)
part = dst_targz.with_name(dst_targz.name + ".part")
if part.exists():
    part.unlink()
mtime = 1767225600  # 2026-01-01T00:00:00Z
try:
    with part.open("wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, compresslevel=9, mtime=mtime) as gz_fh:
            with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for arc_name, fs_path, is_dir in entries:
                    ti = tarfile.TarInfo(name=arc_name)
                    ti.mtime = mtime
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    if is_dir:
                        ti.type = tarfile.DIRTYPE
                        ti.mode = 0o755
                        tf.addfile(ti)
                    else:
                        data = fs_path.read_bytes()
                        ti.type = tarfile.REGTYPE
                        ti.size = len(data)
                        if arc_name.startswith(f"{bundle_name}/Contents/MacOS/"):
                            ti.mode = 0o755
                        else:
                            ti.mode = 0o644
                        with fs_path.open("rb") as src_fh:
                            tf.addfile(ti, src_fh)
    os.replace(part, dst_targz)
except Exception:
    if part.exists():
        part.unlink()
    raise
' "$bundle_dir" "$dst_targz"
}

BUILT_ARCHIVES=()

build_windows_x64() {
    local zip_name="a4sx-mesh-${VERSION}-windows-x64.zip"
    local dst_zip="$OUT_DIR/$zip_name"

    if [ "$DRY_RUN" = 1 ]; then
        echo "[dry-run] windows-x64 plan (commit=$GIT_COMMIT_LABEL, desktop=$VERSION, cli=$CLI_VERSION, GOTOOLCHAIN=local, GOWORK=off, GOENV=off, required_go=$REQUIRED_GO_VERSION):"
        if [ -n "$COMPANIONS_DIR" ]; then
            echo "  1-2. Copy prebuilt companion binaries (a4sx.exe, a4sx-ipc-proxy.exe, a4sx-watchdog.exe) byte-for-byte from $COMPANIONS_DIR and verify SHA-256 against $COMPANIONS_SUMS"
        else
            echo "  1. tools/build_ipc_proxy_go.sh --cmd a4sx --version $CLI_VERSION --targets windows/amd64 (builds a4sx-watchdog.exe with -H=windowsgui, stamps expectedWatchdogSHA256 into a4sx.exe, embeds PE VersionInfo)"
            echo "  2. tools/build_ipc_proxy_go.sh --cmd a4sx-ipc-proxy --version $CLI_VERSION --targets windows/amd64 (embeds PE VersionInfo)"
        fi
        echo "  3. Compute SHA-256 pins for a4sx.exe, a4sx-ipc-proxy.exe, a4sx-watchdog.exe"
        echo "  4. ipcproxy-go/ui-spike: go run ./cmd/genwinres -arch amd64 -version $VERSION -product-version $VERSION"
        echo "  5. ipcproxy-go/ui-spike: go build -tags production -trimpath -buildvcs=false -ldflags '-H=windowsgui -s -w -buildid= -X main.AppVersion=$VERSION -X $UI_STATUS_PKG.BundledCLISHA256=<sha> -X $UI_STATUS_PKG.BundledProxySHA256=<sha> -X $UI_STATUS_PKG.BundledWatchdogSHA256=<sha>' -o a4sx-mesh.exe ."
        echo "  6. tools/check_desktop_release_binary.py --verify-bundled-dir <stage> (refuse to pack on any failure)"
        echo "  7. Pack deterministic zip -> $dst_zip"
        echo "  8. Write SHA256SUMS and build-info.json (with all 4 inner .exe SHA-256 hashes)"
        return 0
    fi

    local cli_stage="$STAGE_DIR/win-cli"
    local pkg_dir="$STAGE_DIR/win-pkg"
    mkdir -p "$cli_stage" "$pkg_dir"

    if [ -n "$COMPANIONS_DIR" ]; then
        echo "$PROG: [windows-x64] staging and verifying prebuilt companion binaries from $COMPANIONS_DIR (cli=$CLI_VERSION)" >&2
        stage_and_verify_companions "$COMPANIONS_DIR" "$COMPANIONS_SUMS" "$pkg_dir" "a4sx.exe" "a4sx-ipc-proxy.exe" "a4sx-watchdog.exe"
    else
        echo "$PROG: [windows-x64] building companion binaries (cli=$CLI_VERSION)" >&2
        GOTOOLCHAIN=local GOWORK=off GOENV=off GO="$GO_BIN" GOAMD64=v1 bash "$BUILD_CLI_SCRIPT" --cmd a4sx --version "$CLI_VERSION" --targets "windows/amd64" --out "$cli_stage"
        GOTOOLCHAIN=local GOWORK=off GOENV=off GO="$GO_BIN" GOAMD64=v1 bash "$BUILD_CLI_SCRIPT" --cmd a4sx-ipc-proxy --version "$CLI_VERSION" --targets "windows/amd64" --out "$cli_stage"

        cp "$cli_stage/$CLI_VERSION/a4sx-watchdog-windows-amd64.exe" "$pkg_dir/a4sx-watchdog.exe"
        cp "$cli_stage/$CLI_VERSION/a4sx-windows-amd64.exe" "$pkg_dir/a4sx.exe"
        cp "$cli_stage/$CLI_VERSION/a4sx-ipc-proxy-windows-amd64.exe" "$pkg_dir/a4sx-ipc-proxy.exe"
    fi

    local cli_sha proxy_sha wd_sha mesh_sha
    cli_sha=$(sha256_file "$pkg_dir/a4sx.exe")
    proxy_sha=$(sha256_file "$pkg_dir/a4sx-ipc-proxy.exe")
    wd_sha=$(sha256_file "$pkg_dir/a4sx-watchdog.exe")

    echo "$PROG: [windows-x64] generating PE resources for a4sx-mesh.exe ($VERSION)" >&2
    UI_SYSO="$UI_SPIKE_DIR/rsrc_windows_amd64.syso"
    (cd "$UI_SPIKE_DIR" && env -u GOOS -u GOARCH GOTOOLCHAIN=local GOWORK=off GOENV=off CGO_ENABLED=0 GOFLAGS=-mod=readonly \
        "$GO_BIN" run ./cmd/genwinres \
        -arch amd64 \
        -version "$VERSION" \
        -product-version "$VERSION" \
        -out "$UI_SYSO") \
        || die "ui-spike cmd/genwinres failed for windows/amd64"

    local ui_win_ldflags="-H=windowsgui -s -w -buildid= -X main.AppVersion=$VERSION -X $UI_STATUS_PKG.BundledCLISHA256=$cli_sha -X $UI_STATUS_PKG.BundledProxySHA256=$proxy_sha -X $UI_STATUS_PKG.BundledWatchdogSHA256=$wd_sha"
    echo "$PROG: [windows-x64] building a4sx-mesh.exe ($VERSION, -tags production)" >&2
    (cd "$UI_SPIKE_DIR" && GOTOOLCHAIN=local GOWORK=off GOENV=off CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1 GOFLAGS=-mod=readonly \
        "$GO_BIN" build -tags production -trimpath -buildvcs=false \
        -ldflags="$ui_win_ldflags" \
        -o "$pkg_dir/a4sx-mesh.exe" .) \
        || die "go build failed for windows/amd64 a4sx-mesh.exe"

    rm -f "$UI_SYSO"
    UI_SYSO=""

    echo "$PROG: [windows-x64] scanning built package before packing" >&2
    "$PYTHON_BIN" "$SCANNER_SCRIPT" --verify-bundled-dir "$pkg_dir" \
        || die "refusing to pack $zip_name: release binary scanner failed"

    mesh_sha=$(sha256_file "$pkg_dir/a4sx-mesh.exe")
    record_binary_hash "windows-x64" "" "a4sx.exe" "$cli_sha"
    record_binary_hash "windows-x64" "" "a4sx-ipc-proxy.exe" "$proxy_sha"
    record_binary_hash "windows-x64" "" "a4sx-watchdog.exe" "$wd_sha"
    record_binary_hash "windows-x64" "" "a4sx-mesh.exe" "$mesh_sha"

    echo "$PROG: [windows-x64] packing deterministic zip -> $dst_zip" >&2
    pack_deterministic_zip "$pkg_dir" "$dst_zip"
    BUILT_ARCHIVES+=("$zip_name")
}

build_darwin_universal() {
    local targz_name="a4sx-mesh-${VERSION}-darwin-universal.app.tar.gz"
    local dmg_name="a4sx-mesh-${VERSION}-darwin-universal.dmg"
    local dst_targz="$OUT_DIR/$targz_name"
    local dst_dmg="$OUT_DIR/$dmg_name"

    if [ "$DRY_RUN" = 1 ]; then
        echo "[dry-run] darwin-universal plan (commit=$GIT_COMMIT_LABEL, desktop=$VERSION, cli=$CLI_VERSION, macos_signing=$MACOS_SIGNING_MODE, GOTOOLCHAIN=local, GOWORK=off, GOENV=off, required_go=$REQUIRED_GO_VERSION):"
        if [ -n "$COMPANIONS_DIR" ]; then
            echo "  1-2. Copy prebuilt single-arch companion binaries (a4sx-darwin-arm64, a4sx-darwin-amd64, a4sx-ipc-proxy-darwin-arm64, a4sx-ipc-proxy-darwin-amd64) byte-for-byte from $COMPANIONS_DIR and verify SHA-256 against $COMPANIONS_SUMS"
        else
            echo "  1. GOAMD64=v1 tools/build_ipc_proxy_go.sh --cmd a4sx --version $CLI_VERSION --targets 'darwin/arm64 darwin/amd64'"
            echo "  2. GOAMD64=v1 tools/build_ipc_proxy_go.sh --cmd a4sx-ipc-proxy --version $CLI_VERSION --targets 'darwin/arm64 darwin/amd64'"
        fi
        echo "  3. /usr/bin/lipo -create universal a4sx and a4sx-ipc-proxy helpers and compute post-lipo SHA-256 pins (BundledCLISHA256, BundledProxySHA256)"
        echo "  4. For each arch (arm64, amd64 with GOAMD64=v1): build a4sx-mesh with MACOSX_DEPLOYMENT_TARGET=13.0 CGO_ENABLED=1 CGO_CFLAGS='-mmacosx-version-min=13.0' CGO_LDFLAGS='-mmacosx-version-min=13.0' -tags production -trimpath -buildvcs=false -ldflags '-s -w -buildid= -X main.AppVersion=$VERSION -X $UI_STATUS_PKG.BundledCLISHA256=<universal-sha> -X $UI_STATUS_PKG.BundledProxySHA256=<universal-sha>'"
        echo "  5. tools/check_desktop_release_binary.py <mesh-arm64> <mesh-amd64> <a4sx-arm64> <a4sx-amd64> <proxy-arm64> <proxy-amd64> (refuse to assemble/pack on any failure)"
        echo "  6. tools/package_macos_app.py --arch universal --version $VERSION ... --dmg $dst_dmg (signing=$MACOS_SIGNING_MODE; macOS host with /usr/bin/lipo and /usr/bin/hdiutil)"
        echo "  7. tools/check_desktop_release_binary.py <a4sx Mesh.app/Contents/MacOS/{a4sx-mesh,a4sx,a4sx-ipc-proxy}> (post-lipo verification)"
        if [ -n "$COMPANIONS_DIR" ]; then
            echo "  7b. Verify universal companion binaries (a4sx Mesh.app/Contents/MacOS/a4sx, a4sx Mesh.app/Contents/MacOS/a4sx-ipc-proxy) against $COMPANIONS_SUMS (both required)"
        fi
        echo "  8. Pack deterministic .app.tar.gz -> $dst_targz"
        echo "  9. Write SHA256SUMS and build-info.json (with 6 thin + 3 universal inner binary SHA-256 hashes)"
        return 0
    fi

    if [ "$(uname -s)" != "Darwin" ]; then
        die "darwin-universal assembly (cgo WebKit, lipo, and .dmg) requires a macOS host (or pass --dry-run to inspect the plan)"
    fi

    local cli_stage="$STAGE_DIR/darwin-cli"
    local uni_stage="$STAGE_DIR/darwin-uni-helpers"
    local mesh_stage="$STAGE_DIR/darwin-mesh"
    local app_stage="$STAGE_DIR/darwin-app"
    mkdir -p "$cli_stage" "$uni_stage" "$mesh_stage" "$app_stage"

    if [ -n "$COMPANIONS_DIR" ]; then
        echo "$PROG: [darwin-universal] staging and verifying prebuilt companion binaries from $COMPANIONS_DIR (cli=$CLI_VERSION)" >&2
        stage_and_verify_companions "$COMPANIONS_DIR" "$COMPANIONS_SUMS" "$cli_stage/$CLI_VERSION" \
            "a4sx-darwin-arm64" \
            "a4sx-darwin-amd64" \
            "a4sx-ipc-proxy-darwin-arm64" \
            "a4sx-ipc-proxy-darwin-amd64"
    else
        echo "$PROG: [darwin-universal] building companion binaries (cli=$CLI_VERSION)" >&2
        GOTOOLCHAIN=local GOWORK=off GOENV=off GO="$GO_BIN" GOAMD64=v1 bash "$BUILD_CLI_SCRIPT" --cmd a4sx --version "$CLI_VERSION" --targets "darwin/arm64 darwin/amd64" --out "$cli_stage"
        GOTOOLCHAIN=local GOWORK=off GOENV=off GO="$GO_BIN" GOAMD64=v1 bash "$BUILD_CLI_SCRIPT" --cmd a4sx-ipc-proxy --version "$CLI_VERSION" --targets "darwin/arm64 darwin/amd64" --out "$cli_stage"
    fi

    echo "$PROG: [darwin-universal] lipo universal helper binaries to compute post-lipo SHA-256 pins" >&2
    local helper_name
    for helper_name in a4sx a4sx-ipc-proxy; do
        /usr/bin/lipo -create \
            "$cli_stage/$CLI_VERSION/${helper_name}-darwin-arm64" \
            "$cli_stage/$CLI_VERSION/${helper_name}-darwin-amd64" \
            -output "$uni_stage/$helper_name" \
            || die "lipo failed for universal helper $helper_name"
        /usr/bin/lipo "$uni_stage/$helper_name" -verify_arch arm64 \
            || die "lipo verify_arch arm64 failed for universal helper $helper_name"
        /usr/bin/lipo "$uni_stage/$helper_name" -verify_arch x86_64 \
            || die "lipo verify_arch x86_64 failed for universal helper $helper_name"
    done

    local cli_sha proxy_sha
    cli_sha=$(sha256_file "$uni_stage/a4sx")
    proxy_sha=$(sha256_file "$uni_stage/a4sx-ipc-proxy")

    local ui_darwin_ldflags="-s -w -buildid= -X main.AppVersion=$VERSION -X $UI_STATUS_PKG.BundledCLISHA256=$cli_sha -X $UI_STATUS_PKG.BundledProxySHA256=$proxy_sha"
    local arch mesh_bin
    for arch in arm64 amd64; do
        mesh_bin="$mesh_stage/a4sx-mesh-darwin-$arch"
        echo "$PROG: [darwin-universal] building a4sx-mesh-darwin-$arch ($VERSION, -tags production, cgo)" >&2
        if [ "$arch" = "amd64" ]; then
            (cd "$UI_SPIKE_DIR" && \
                GOTOOLCHAIN=local \
                GOWORK=off \
                GOENV=off \
                MACOSX_DEPLOYMENT_TARGET=13.0 \
                CGO_ENABLED=1 \
                CGO_CFLAGS="-mmacosx-version-min=13.0" \
                CGO_LDFLAGS="-mmacosx-version-min=13.0" \
                GOOS=darwin GOARCH=amd64 GOAMD64=v1 GOFLAGS=-mod=readonly \
                "$GO_BIN" build -tags production -trimpath -buildvcs=false \
                -ldflags="$ui_darwin_ldflags" \
                -o "$mesh_bin" .) \
                || die "go build failed for darwin/amd64 a4sx-mesh"
        else
            (cd "$UI_SPIKE_DIR" && \
                GOTOOLCHAIN=local \
                GOWORK=off \
                GOENV=off \
                MACOSX_DEPLOYMENT_TARGET=13.0 \
                CGO_ENABLED=1 \
                CGO_CFLAGS="-mmacosx-version-min=13.0" \
                CGO_LDFLAGS="-mmacosx-version-min=13.0" \
                GOOS=darwin GOARCH="$arch" GOFLAGS=-mod=readonly \
                "$GO_BIN" build -tags production -trimpath -buildvcs=false \
                -ldflags="$ui_darwin_ldflags" \
                -o "$mesh_bin" .) \
                || die "go build failed for darwin/$arch a4sx-mesh"
        fi
    done

    echo "$PROG: [darwin-universal] scanning per-arch binaries before bundle assembly" >&2
    "$PYTHON_BIN" "$SCANNER_SCRIPT" \
        "$mesh_stage/a4sx-mesh-darwin-arm64" \
        "$mesh_stage/a4sx-mesh-darwin-amd64" \
        "$cli_stage/$CLI_VERSION/a4sx-darwin-arm64" \
        "$cli_stage/$CLI_VERSION/a4sx-darwin-amd64" \
        "$cli_stage/$CLI_VERSION/a4sx-ipc-proxy-darwin-arm64" \
        "$cli_stage/$CLI_VERSION/a4sx-ipc-proxy-darwin-amd64" \
        || die "refusing to pack macOS artifacts: release binary scanner failed"

    record_binary_hash "darwin-universal" "thin" "a4sx-mesh-darwin-arm64" "$(sha256_file "$mesh_stage/a4sx-mesh-darwin-arm64")"
    record_binary_hash "darwin-universal" "thin" "a4sx-mesh-darwin-amd64" "$(sha256_file "$mesh_stage/a4sx-mesh-darwin-amd64")"
    record_binary_hash "darwin-universal" "thin" "a4sx-darwin-arm64" "$(sha256_file "$cli_stage/$CLI_VERSION/a4sx-darwin-arm64")"
    record_binary_hash "darwin-universal" "thin" "a4sx-darwin-amd64" "$(sha256_file "$cli_stage/$CLI_VERSION/a4sx-darwin-amd64")"
    record_binary_hash "darwin-universal" "thin" "a4sx-ipc-proxy-darwin-arm64" "$(sha256_file "$cli_stage/$CLI_VERSION/a4sx-ipc-proxy-darwin-arm64")"
    record_binary_hash "darwin-universal" "thin" "a4sx-ipc-proxy-darwin-amd64" "$(sha256_file "$cli_stage/$CLI_VERSION/a4sx-ipc-proxy-darwin-amd64")"

    local pkg_args=(
        --arch universal
        --version "$VERSION"
        --arm64-bin "$mesh_stage/a4sx-mesh-darwin-arm64"
        --amd64-bin "$mesh_stage/a4sx-mesh-darwin-amd64"
        --helper-arm64 "a4sx=$cli_stage/$CLI_VERSION/a4sx-darwin-arm64"
        --helper-amd64 "a4sx=$cli_stage/$CLI_VERSION/a4sx-darwin-amd64"
        --helper-arm64 "a4sx-ipc-proxy=$cli_stage/$CLI_VERSION/a4sx-ipc-proxy-darwin-arm64"
        --helper-amd64 "a4sx-ipc-proxy=$cli_stage/$CLI_VERSION/a4sx-ipc-proxy-darwin-amd64"
        --out "$app_stage"
        --dmg "$dst_dmg"
        --overwrite
    )
    if [ "$MACOS_SIGN" = 1 ]; then
        pkg_args+=(--sign)
    fi
    if [ "$MACOS_NOTARIZE" = 1 ]; then
        pkg_args+=(--notarize)
    fi

    echo "$PROG: [darwin-universal] assembling universal .app bundle and .dmg (signing=$MACOS_SIGNING_MODE)" >&2
    if [ "$MACOS_UNSIGNED" = 1 ]; then
        env -u MACOS_CODESIGN_ENABLED "$PYTHON_BIN" "$MACOS_PACKAGER" "${pkg_args[@]}" \
            || die "package_macos_app.py failed for darwin-universal"
    else
        "$PYTHON_BIN" "$MACOS_PACKAGER" "${pkg_args[@]}" \
            || die "package_macos_app.py failed for darwin-universal"
    fi

    local bundle_dir="$app_stage/a4sx Mesh.app"
    echo "$PROG: [darwin-universal] scanning all universal bundle binaries before packing tarball" >&2
    "$PYTHON_BIN" "$SCANNER_SCRIPT" \
        "$bundle_dir/Contents/MacOS/a4sx-mesh" \
        "$bundle_dir/Contents/MacOS/a4sx" \
        "$bundle_dir/Contents/MacOS/a4sx-ipc-proxy" \
        || { rm -f "$dst_dmg"; die "refusing to pack $targz_name: post-lipo scanner failed"; }

    if [ -n "$COMPANIONS_DIR" ]; then
        echo "$PROG: [darwin-universal] verifying universal companion binaries against $COMPANIONS_SUMS" >&2
        verify_expected_sums "$COMPANIONS_SUMS" \
            "a4sx Mesh.app/Contents/MacOS/a4sx=$bundle_dir/Contents/MacOS/a4sx" \
            "a4sx Mesh.app/Contents/MacOS/a4sx-ipc-proxy=$bundle_dir/Contents/MacOS/a4sx-ipc-proxy" \
            || { rm -f "$dst_dmg"; exit 1; }
    fi

    record_binary_hash "darwin-universal" "universal" "a4sx Mesh.app/Contents/MacOS/a4sx-mesh" "$(sha256_file "$bundle_dir/Contents/MacOS/a4sx-mesh")"
    record_binary_hash "darwin-universal" "universal" "a4sx Mesh.app/Contents/MacOS/a4sx" "$(sha256_file "$bundle_dir/Contents/MacOS/a4sx")"
    record_binary_hash "darwin-universal" "universal" "a4sx Mesh.app/Contents/MacOS/a4sx-ipc-proxy" "$(sha256_file "$bundle_dir/Contents/MacOS/a4sx-ipc-proxy")"

    echo "$PROG: [darwin-universal] packing deterministic .app.tar.gz -> $dst_targz" >&2
    pack_deterministic_app_tar_gz "$bundle_dir" "$dst_targz"
    BUILT_ARCHIVES+=("$targz_name" "$dmg_name")
}

if [ "$DRY_RUN" = 0 ]; then
    STAGE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/${PROG}.XXXXXX")
    : > "$STAGE_DIR/binary_hashes.tsv"
    : > "$STAGE_DIR/archive_hashes.tsv"
    prepare_go_toolchain
    echo "$PROG: commit=$GIT_COMMIT_LABEL go=$ACTUAL_GO_VERSION ($GO_ARCHIVE_NAME, GOTOOLCHAIN=local GOWORK=off GOENV=off) target=$TARGET desktop=$VERSION cli=$CLI_VERSION" >&2
    verify_go_modules
    mkdir -p "$OUT_DIR"
else
    echo "[dry-run] Go: ${GO_ARCHIVE:-https://go.dev/dl/$GO_ARCHIVE_NAME}, SHA-256 $GO_ARCHIVE_SHA256 (checked before unpacking into the stage folder), then go mod download and go mod verify in both modules"
fi

case "$TARGET" in
    windows-x64)
        build_windows_x64
        ;;
    darwin-universal)
        build_darwin_universal
        ;;
    all)
        build_windows_x64
        build_darwin_universal
        ;;
esac

if [ "$DRY_RUN" = 1 ]; then
    echo "$PROG: dry-run ok (commit=$GIT_COMMIT_LABEL, required_go=$REQUIRED_GO_VERSION, GOTOOLCHAIN=local, GOWORK=off, GOENV=off, target=$TARGET, macos_signing=$MACOS_SIGNING_MODE, version=$VERSION, cli_version=$CLI_VERSION, out=$OUT_DIR)"
    exit 0
fi

: > "$OUT_DIR/SHA256SUMS.tmp"
for arc in "${BUILT_ARCHIVES[@]}"; do
    [ -f "$OUT_DIR/$arc" ] || die "expected archive missing: $OUT_DIR/$arc"
    arc_sha=$(sha256_file "$OUT_DIR/$arc")
    printf '%s  %s\n' "$arc_sha" "$arc" >> "$OUT_DIR/SHA256SUMS.tmp"
    printf '%s\t%s\n' "$arc" "$arc_sha" >> "$STAGE_DIR/archive_hashes.tsv"
done
mv "$OUT_DIR/SHA256SUMS.tmp" "$OUT_DIR/SHA256SUMS"
write_build_info_json "$OUT_DIR/build-info.json"
cat "$OUT_DIR/SHA256SUMS"
echo "$PROG: wrote ${#BUILT_ARCHIVES[@]} archive(s), SHA256SUMS, and build-info.json into $OUT_DIR (commit=$GIT_COMMIT_LABEL, go=$ACTUAL_GO_VERSION)" >&2
