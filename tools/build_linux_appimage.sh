#!/usr/bin/env bash
# Build a thin purego Linux x86_64 AppImage (or staged AppDir) for a4sx Mesh.
#
# Usage:
#   tools/build_linux_appimage.sh --version X.Y.Z[-beta] [OPTIONS]
#
# Options:
#   --version VERSION      Desktop app release version (e.g. 0.1.6-beta, 1.0.0) [required]
#   --cli-version VER      Bundled CLI/companion version X.Y.Z (default: cli/amdx.py __version__;
#                          another version requires --allow-dirty, marking a test build)
#   --gtk3                 Build with GTK3/WebKit2GTK 4.1 (-tags "production purego gtk3")
#                          instead of default GTK4/WebKitGTK 6.0 (-tags "production purego")
#   --go-archive FILE      Official Go archive for linux/amd64 (checked against tools/go-toolchain.sha256;
#                          default: download from https://go.dev/dl/)
#   --appimagetool FILE    Path to appimagetool binary or AppImage (default: look up on PATH;
#                          if unavailable, stage a4sx-mesh.AppDir under --out-dir clearly)
#   --appimagetool-sha256 SHA256
#                          Optional 64-char lowercase hex SHA-256 pin for appimagetool
#                          (also configurable via APPIMAGETOOL_SHA256 env var; refuses to run
#                          appimagetool if its SHA-256 does not match)
#   --out-dir DIR          Output directory for AppImage / AppDir, SHA256SUMS, and build-info.json
#                          (default: dist/desktop)
#   --out DIR              Alias for --out-dir
#   --commit SHA           Source commit 40-char hex SHA (ONLY allowed for exported source trees without .git)
#   --allow-dirty          Allow building from a dirty git worktree (stamps -dirty on commit SHA)
#   --dry-run              Validate arguments and print the build plan without building
#   -h, --help             Show this help text and exit
#
# Notes:
#   - Explicitly builds all 3 pure-Go Linux companion binaries (a4sx, a4sx-ipc-proxy, a4sx-watchdog),
#     because tools/build_ipc_proxy_go.sh only auto-builds a4sx-watchdog on Windows.
#   - Builds ipcproxy-go/ui-spike with CGO_ENABLED=0 -tags "production purego" (or "production purego gtk3")
#     so the Go binary carries no glibc link dependency; host GTK/WebKit libs are dlopen'd at runtime.
#   - Runs tools/check_desktop_release_binary.py --verify-bundled-dir before staging/packing AppDir.
#   - AppRun intentionally leaves host LD_LIBRARY_PATH untouched so system GTK/WebKit and xdg-open work cleanly.
set -euo pipefail

# Drop inherited Go / C toolchain overrides so builds stay reproducible.
for build_var in ${!GO@} ${!CGO_@} ${!PKG_CONFIG@} CC CXX FC AR SDKROOT CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH \
    OBJC_INCLUDE_PATH LIBRARY_PATH COMPILER_PATH CCC_OVERRIDE_OPTIONS DEVELOPER_DIR TOOLCHAINS; do
    unset "$build_var"
done
case "${A4SX_BUILD_JOBS:-}" in
    "") ;;
    *[!0-9]*|0*) echo "build_linux_appimage: A4SX_BUILD_JOBS must be a number from 1 up" >&2; exit 2 ;;
    *) export GOMAXPROCS="$A4SX_BUILD_JOBS" ;;
esac
export GOTOOLCHAIN=local
export GOWORK=off
export GOENV=off

PROG=build_linux_appimage
ROOT="${A4SX_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
IPC_MODULE_DIR="$ROOT/ipcproxy-go"
UI_SPIKE_DIR="$ROOT/ipcproxy-go/ui-spike"
UI_STATUS_PKG="github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
BUILD_CLI_SCRIPT="$ROOT/tools/build_ipc_proxy_go.sh"
SCANNER_SCRIPT="$ROOT/tools/check_desktop_release_binary.py"
ICON_SRC="$UI_SPIKE_DIR/icon.png"
GO_SUMS_FILE="$ROOT/tools/go-toolchain.sha256"

GO_ARCHIVE=""
GO_BIN=""
APPIMAGETOOL=""
APPIMAGETOOL_SHA256="${APPIMAGETOOL_SHA256:-}"
VERSION=""
CLI_VERSION=""
OUT_DIR="$ROOT/dist/desktop"
USE_GTK3=0
DRY_RUN=0
ALLOW_DIRTY=0
COMMIT_OVERRIDE=""
COMMIT_ARG_SET=0
IS_EXPORTED=0
GIT_DIRTY=0
STAGE_DIR=""

die() {
    echo "$PROG: $*" >&2
    exit 1
}

usage() {
    awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
}

cleanup() {
    if [ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ]; then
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
        --version)
            [ $# -ge 2 ] || die "--version needs a release version (e.g. 0.1.6-beta)"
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
        --gtk3)
            USE_GTK3=1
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
        --appimagetool)
            [ $# -ge 2 ] || die "--appimagetool needs a file"
            APPIMAGETOOL=$2
            shift 2
            ;;
        --appimagetool=*)
            APPIMAGETOOL=${1#--appimagetool=}
            shift
            ;;
        --appimagetool-sha256)
            [ $# -ge 2 ] || die "--appimagetool-sha256 needs a 64-char lowercase hex SHA-256"
            APPIMAGETOOL_SHA256=$2
            shift 2
            ;;
        --appimagetool-sha256=*)
            APPIMAGETOOL_SHA256=${1#--appimagetool-sha256=}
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

[ -n "$VERSION" ] || die "--version is required (e.g. --version 0.1.6-beta)"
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
    die "--cli-version $CLI_VERSION differs from cli/amdx.py (${REPO_CLI_VERSION:-unreadable}); omit --cli-version or pass --allow-dirty for a test build"
fi

if [ -n "$APPIMAGETOOL_SHA256" ]; then
    [[ "$APPIMAGETOOL_SHA256" =~ ^[0-9a-f]{64}$ ]] \
        || die "invalid APPIMAGETOOL_SHA256 / --appimagetool-sha256 '$APPIMAGETOOL_SHA256' (expected 64 lowercase hex chars)"
fi

if [ "$USE_GTK3" = 1 ]; then
    GTK_STACK="gtk3"
    BUILD_TAGS="production purego gtk3"
else
    GTK_STACK="gtk4"
    BUILD_TAGS="production purego"
fi

case "$OUT_DIR" in
    /*|[A-Za-z]:/*|[A-Za-z]:\\*) ;;
    *) OUT_DIR="$PWD/$OUT_DIR" ;;
esac

[ -f "$IPC_MODULE_DIR/go.mod" ] || die "missing ipcproxy-go/go.mod under $ROOT"
[ -f "$UI_SPIKE_DIR/go.mod" ] || die "missing ipcproxy-go/ui-spike/go.mod under $ROOT"
[ -f "$BUILD_CLI_SCRIPT" ] || die "missing $BUILD_CLI_SCRIPT"
[ -f "$SCANNER_SCRIPT" ] || die "missing $SCANNER_SCRIPT"
[ -f "$ICON_SRC" ] || die "missing $ICON_SRC"
[ -f "$GO_SUMS_FILE" ] || die "missing $GO_SUMS_FILE"
[ -z "$GO_ARCHIVE" ] || [ -f "$GO_ARCHIVE" ] || die "--go-archive: no such file: $GO_ARCHIVE"
[ -z "$APPIMAGETOOL" ] || [ -x "$APPIMAGETOOL" ] || die "--appimagetool: not executable or missing: $APPIMAGETOOL"

PYTHON_BIN=$(detect_python) || die "no Python 3 interpreter found (set PYTHON=/path/to/python3)"

if [ -e "$ROOT/.git" ] || [ -L "$ROOT/.git" ]; then
    if [ "$COMMIT_ARG_SET" = 1 ]; then
        die "--commit is only allowed for exported source trees without .git"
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
        die "refusing to build from a dirty git worktree in $ROOT (commit/clean or pass --allow-dirty):
$dirty_preview"
    fi
else
    if [ "$COMMIT_ARG_SET" = 0 ] || [ -z "$COMMIT_OVERRIDE" ]; then
        die "no .git found in $ROOT; pass --commit <40-char-hex-sha>"
    fi
    if [[ ! "$COMMIT_OVERRIDE" =~ ^[0-9a-f]{40}$ ]]; then
        die "invalid --commit '$COMMIT_OVERRIDE' (expected clean 40-char lowercase hex SHA)"
    fi
    IS_EXPORTED=1
    GIT_DIRTY=0
    GIT_COMMIT="$COMMIT_OVERRIDE"
    GIT_COMMIT_LABEL="$COMMIT_OVERRIDE"
fi
if [ "$CLI_VERSION" != "$REPO_CLI_VERSION" ]; then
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
    || die "failed to read Go version requirements from go.mod files"
IPC_GO_VERSION=$(printf '%s' "$GO_MOD_LINE" | cut -f1)
UI_GO_VERSION=$(printf '%s' "$GO_MOD_LINE" | cut -f2)
REQUIRED_GO_VERSION=$(printf '%s' "$GO_MOD_LINE" | cut -f3)

GO_ARCHIVE_NAME="go${REQUIRED_GO_VERSION}.linux-amd64.tar.gz"
GO_ARCHIVE_SHA256=$(tr -d '\r' < "$GO_SUMS_FILE" | awk -v name="$GO_ARCHIVE_NAME" '$2 == name { print $1 }')
[[ "$GO_ARCHIVE_SHA256" =~ ^[0-9a-f]{64}$ ]] \
    || die "tools/go-toolchain.sha256 needs exactly one SHA-256 for $GO_ARCHIVE_NAME"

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

verify_go_toolchain() {
    command -v "$GO_BIN" >/dev/null 2>&1 \
        || die "no Go toolchain: $GO_ARCHIVE_NAME has no go/bin/go"
    ACTUAL_GO_RAW=$(GOTOOLCHAIN=local GOWORK=off GOENV=off "$GO_BIN" version | tr -d '\r') \
        || die "failed to run $GO_BIN version"
    ACTUAL_GO_VERSION=$("$PYTHON_BIN" -c '
import re, sys
raw, req = sys.argv[1].strip(), sys.argv[2].strip()
m = re.match(r"^go version go([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\s|$)", raw)
if not m:
    sys.stderr.write(f"unexpected go version output: {raw!r}\n")
    sys.exit(1)
if m.group(1) != req:
    sys.stderr.write(f"Go version mismatch: found {m.group(1)}, expected {req}\n")
    sys.exit(1)
print(m.group(1))
' "$ACTUAL_GO_RAW" "$REQUIRED_GO_VERSION" | tr -d '\r') \
        || die "refusing to build with mismatched Go toolchain (required exact Go $REQUIRED_GO_VERSION)"
}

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
        || die "refusing Go archive ${GO_ARCHIVE:-$url}: SHA-256 is $actual, expected $GO_ARCHIVE_SHA256"
    mkdir "$STAGE_DIR/toolchain"
    tar -xzf "$archive" -C "$STAGE_DIR/toolchain" || die "could not unpack $GO_ARCHIVE_NAME"
    rm -f "$archive"
    GO_BIN="$STAGE_DIR/toolchain/go/bin/go"
    export GOCACHE="$STAGE_DIR/gocache"
    export GOPATH="$STAGE_DIR/gopath"
    verify_go_toolchain
}

verify_go_modules() {
    local module
    for module in "$IPC_MODULE_DIR" "$UI_SPIKE_DIR"; do
        (cd "$module" && "$GO_BIN" mod download) >&2 || die "go mod download failed in $module"
        (cd "$module" && "$GO_BIN" mod verify) >&2 || die "go mod verify failed in $module"
    done
}

find_appimagetool() {
    if [ -n "$APPIMAGETOOL" ]; then
        printf '%s' "$APPIMAGETOOL"
        return 0
    fi
    if command -v appimagetool >/dev/null 2>&1; then
        command -v appimagetool
        return 0
    fi
    if command -v appimagetool-x86_64.AppImage >/dev/null 2>&1; then
        command -v appimagetool-x86_64.AppImage
        return 0
    fi
    return 1
}

verify_appimagetool_sha256() {
    local tool_bin=$1 expected=${2:-} actual
    [ -n "$expected" ] || return 0
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] \
        || die "invalid APPIMAGETOOL_SHA256 '$expected' (expected 64 lowercase hex chars)"
    [ -f "$tool_bin" ] || die "appimagetool not found: $tool_bin"
    actual=$(sha256_file "$tool_bin")
    [ "$actual" = "$expected" ] \
        || die "refusing appimagetool $tool_bin: SHA-256 is $actual, expected $expected"
}

write_appdir_metadata() {
    local appdir=$1
    mkdir -p "$appdir/usr/share/applications" "$appdir/usr/share/icons/hicolor/512x512/apps"

    cat > "$appdir/AppRun" <<'EOF'
#!/bin/sh
set -eu
APPDIR="$(dirname "$(readlink -f "$0")")"
# Thin purego AppImage: do not override host LD_LIBRARY_PATH so system GTK/WebKit
# and external tools launched via xdg-open / terminals behave normally.
exec "$APPDIR/usr/bin/a4sx-mesh" "$@"
EOF
    chmod 0755 "$appdir/AppRun"

    cat > "$appdir/a4sx-mesh.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=a4sx Mesh
Comment=Local mesh companion for a4sx
Exec=a4sx-mesh
Icon=a4sx-mesh
Terminal=false
Categories=Network;
StartupWMClass=a4sx-mesh
X-AppImage-Version=${VERSION}
EOF
    chmod 0644 "$appdir/a4sx-mesh.desktop"
    if command -v desktop-file-validate >/dev/null 2>&1; then
        desktop-file-validate "$appdir/a4sx-mesh.desktop" \
            || die "generated a4sx-mesh.desktop failed desktop-file-validate"
    fi
    cp "$appdir/a4sx-mesh.desktop" "$appdir/usr/share/applications/a4sx-mesh.desktop"
    chmod 0644 "$appdir/usr/share/applications/a4sx-mesh.desktop"

    cp "$ICON_SRC" "$appdir/a4sx-mesh.png"
    chmod 0644 "$appdir/a4sx-mesh.png"
    cp "$ICON_SRC" "$appdir/usr/share/icons/hicolor/512x512/apps/a4sx-mesh.png"
    chmod 0644 "$appdir/usr/share/icons/hicolor/512x512/apps/a4sx-mesh.png"
    ln -sfn "a4sx-mesh.png" "$appdir/.DirIcon"
}

write_build_info_json() {
    local dst_json=$1 packed=$2 appimage_name=$3 appimage_sha=$4
    local cli_sha=$5 proxy_sha=$6 wd_sha=$7 mesh_sha=$8
    "$PYTHON_BIN" -c '
import json, os, pathlib, sys
(
    dst_path,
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
    gtk_stack,
    build_tags,
    go_archive_name,
    go_archive_sha256,
    packed,
    appimage_name,
    appimage_sha,
    cli_sha,
    proxy_sha,
    wd_sha,
    mesh_sha,
) = sys.argv[1:24]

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
    "target": "linux-x64-appimage",
    "gtk_stack": gtk_stack,
    "build_tags": build_tags,
    "cgo_enabled": False,
    "bundled_libs": False,
    "packed": packed == "1",
    "binaries": {
        "linux-x64": {
            "a4sx": cli_sha,
            "a4sx-ipc-proxy": proxy_sha,
            "a4sx-mesh": mesh_sha,
            "a4sx-watchdog": wd_sha,
        }
    },
    "archives": {appimage_name: appimage_sha} if packed == "1" else {},
})
dst = pathlib.Path(dst_path)
dst.parent.mkdir(parents=True, exist_ok=True)
tmp = dst.with_name(dst.name + ".tmp")
tmp.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
os.replace(tmp, dst)
' \
        "$dst_json" \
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
        "$GTK_STACK" \
        "$BUILD_TAGS" \
        "$GO_ARCHIVE_NAME" \
        "$GO_ARCHIVE_SHA256" \
        "$packed" \
        "$appimage_name" \
        "$appimage_sha" \
        "$cli_sha" \
        "$proxy_sha" \
        "$wd_sha" \
        "$mesh_sha"
}

APPIMAGE_NAME="a4sx-mesh-${VERSION}-x86_64.AppImage"
DST_APPIMAGE="$OUT_DIR/$APPIMAGE_NAME"
DST_APPDIR="$OUT_DIR/a4sx-mesh.AppDir"

if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] linux-x64-appimage plan (commit=$GIT_COMMIT_LABEL, desktop=$VERSION, cli=$CLI_VERSION, gtk_stack=$GTK_STACK, tags='$BUILD_TAGS', required_go=$REQUIRED_GO_VERSION):"
    echo "  1. Verify Go archive ${GO_ARCHIVE:-https://go.dev/dl/$GO_ARCHIVE_NAME} against SHA-256 $GO_ARCHIVE_SHA256 and run go mod download/verify"
    echo "  2. tools/build_ipc_proxy_go.sh --cmd a4sx --version $CLI_VERSION --targets linux/amd64"
    echo "  3. tools/build_ipc_proxy_go.sh --cmd a4sx-ipc-proxy --version $CLI_VERSION --targets linux/amd64"
    echo "  4. tools/build_ipc_proxy_go.sh --cmd a4sx-watchdog --version $CLI_VERSION --targets linux/amd64"
    echo "  5. Copy companions to AppDir/usr/bin/ (0755) and compute SHA-256 pins"
    echo "  6. ipcproxy-go/ui-spike: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -tags '$BUILD_TAGS' -trimpath -buildvcs=false -ldflags '-s -w -buildid= -X main.AppVersion=$VERSION -X $UI_STATUS_PKG.BundledCLISHA256=<sha> -X $UI_STATUS_PKG.BundledProxySHA256=<sha> -X $UI_STATUS_PKG.BundledWatchdogSHA256=<sha>' -o AppDir/usr/bin/a4sx-mesh ."
    echo "  7. tools/check_desktop_release_binary.py --verify-bundled-dir AppDir/usr/bin"
    echo "  8. Write AppRun (0755), a4sx-mesh.desktop, a4sx-mesh.png, .DirIcon, and usr/share/..."
    if [ -n "$APPIMAGETOOL_SHA256" ]; then
        echo "  9. Verify appimagetool SHA-256 ($APPIMAGETOOL_SHA256) and pack -> $DST_APPIMAGE (or stage $DST_APPDIR if appimagetool is unavailable)"
    else
        echo "  9. Pack via appimagetool -> $DST_APPIMAGE (or stage $DST_APPDIR if appimagetool is unavailable)"
    fi
    echo " 10. Write SHA256SUMS and build-info.json into $OUT_DIR"
    exit 0
fi

if [ "$(uname -s)" != "Linux" ]; then
    die "Linux AppImage packaging requires a Linux host (pass --dry-run to inspect the plan)"
fi
HOST_ARCH=$(uname -m)
case "$HOST_ARCH" in
    x86_64|amd64) ;;
    *) die "unsupported host architecture '$HOST_ARCH': this script builds linux/amd64 (x86_64) AppImages only" ;;
esac
command -v tar >/dev/null 2>&1 \
    || die "missing required tool 'tar' (Ubuntu/Debian: sudo apt install tar; Fedora: sudo dnf install tar)"
if [ -z "$GO_ARCHIVE" ]; then
    command -v curl >/dev/null 2>&1 \
        || die "missing required tool 'curl' (Ubuntu/Debian: sudo apt install curl; Fedora: sudo dnf install curl; or pass --go-archive FILE)"
fi

STAGE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/${PROG}.XXXXXX")
CLI_STAGE="$STAGE_DIR/linux-cli"
APPDIR="$STAGE_DIR/a4sx-mesh.AppDir"
BIN_DIR="$APPDIR/usr/bin"
mkdir -p "$CLI_STAGE" "$BIN_DIR" "$OUT_DIR"

prepare_go_toolchain
echo "$PROG: commit=$GIT_COMMIT_LABEL go=$ACTUAL_GO_VERSION gtk_stack=$GTK_STACK tags='$BUILD_TAGS' desktop=$VERSION cli=$CLI_VERSION" >&2
verify_go_modules

echo "$PROG: building all 3 companion binaries for linux/amd64 (cli=$CLI_VERSION)" >&2
GOTOOLCHAIN=local GOWORK=off GOENV=off GO="$GO_BIN" GOAMD64=v1 bash "$BUILD_CLI_SCRIPT" --cmd a4sx --version "$CLI_VERSION" --targets "linux/amd64" --out "$CLI_STAGE"
GOTOOLCHAIN=local GOWORK=off GOENV=off GO="$GO_BIN" GOAMD64=v1 bash "$BUILD_CLI_SCRIPT" --cmd a4sx-ipc-proxy --version "$CLI_VERSION" --targets "linux/amd64" --out "$CLI_STAGE"
GOTOOLCHAIN=local GOWORK=off GOENV=off GO="$GO_BIN" GOAMD64=v1 bash "$BUILD_CLI_SCRIPT" --cmd a4sx-watchdog --version "$CLI_VERSION" --targets "linux/amd64" --out "$CLI_STAGE"

cp "$CLI_STAGE/$CLI_VERSION/a4sx-linux-amd64" "$BIN_DIR/a4sx"
cp "$CLI_STAGE/$CLI_VERSION/a4sx-ipc-proxy-linux-amd64" "$BIN_DIR/a4sx-ipc-proxy"
cp "$CLI_STAGE/$CLI_VERSION/a4sx-watchdog-linux-amd64" "$BIN_DIR/a4sx-watchdog"
chmod 0755 "$BIN_DIR/a4sx" "$BIN_DIR/a4sx-ipc-proxy" "$BIN_DIR/a4sx-watchdog"

CLI_SHA=$(sha256_file "$BIN_DIR/a4sx")
PROXY_SHA=$(sha256_file "$BIN_DIR/a4sx-ipc-proxy")
WD_SHA=$(sha256_file "$BIN_DIR/a4sx-watchdog")

UI_LINUX_LDFLAGS="-s -w -buildid= -X main.AppVersion=$VERSION -X $UI_STATUS_PKG.BundledCLISHA256=$CLI_SHA -X $UI_STATUS_PKG.BundledProxySHA256=$PROXY_SHA -X $UI_STATUS_PKG.BundledWatchdogSHA256=$WD_SHA"
echo "$PROG: building a4sx-mesh ($VERSION, CGO_ENABLED=0, -tags '$BUILD_TAGS')" >&2
(cd "$UI_SPIKE_DIR" && \
    GOTOOLCHAIN=local \
    GOWORK=off \
    GOENV=off \
    CGO_ENABLED=0 \
    GOOS=linux \
    GOARCH=amd64 \
    GOAMD64=v1 \
    GOFLAGS=-mod=readonly \
    "$GO_BIN" build -tags "$BUILD_TAGS" -trimpath -buildvcs=false \
    -ldflags="$UI_LINUX_LDFLAGS" \
    -o "$BIN_DIR/a4sx-mesh" .) \
    || die "go build failed for linux/amd64 a4sx-mesh"
chmod 0755 "$BIN_DIR/a4sx-mesh"

echo "$PROG: verifying bundled linux/amd64 binaries and SHA-256 pins" >&2
"$PYTHON_BIN" "$SCANNER_SCRIPT" --verify-bundled-dir "$BIN_DIR" \
    || die "refusing to stage/pack AppImage: release binary scanner failed"

MESH_SHA=$(sha256_file "$BIN_DIR/a4sx-mesh")

write_appdir_metadata "$APPDIR"

needs_appimage_extract_and_run() {
    local ldconfig_bin=""
    [ "${APPIMAGE_EXTRACT_AND_RUN:-0}" = "1" ] && return 0
    [ -e /dev/fuse ] && [ -r /dev/fuse ] && [ -w /dev/fuse ] || return 0
    command -v fusermount >/dev/null 2>&1 || command -v fusermount3 >/dev/null 2>&1 || return 0
    ldconfig_bin=$(command -v ldconfig 2>/dev/null || { [ -x /sbin/ldconfig ] && echo /sbin/ldconfig; } || true)
    if [ -n "$ldconfig_bin" ]; then
        "$ldconfig_bin" -p 2>/dev/null | grep -q 'libfuse\.so\.2' || return 0
    fi
    return 1
}

if TOOL_BIN=$(find_appimagetool); then
    verify_appimagetool_sha256 "$TOOL_BIN" "$APPIMAGETOOL_SHA256"
    echo "$PROG: packing $DST_APPIMAGE using $TOOL_BIN" >&2
    rm -f "$DST_APPIMAGE"
    tool_args=()
    if needs_appimage_extract_and_run; then
        case "$TOOL_BIN" in
            *.AppImage) tool_args+=(--appimage-extract-and-run) ;;
        esac
    fi
    ARCH=x86_64 VERSION="$VERSION" "$TOOL_BIN" "${tool_args[@]}" "$APPDIR" "$DST_APPIMAGE" \
        || die "appimagetool failed to pack $DST_APPIMAGE"
    chmod 0755 "$DST_APPIMAGE"
    APPIMAGE_SHA=$(sha256_file "$DST_APPIMAGE")
    printf '%s  %s\n' "$APPIMAGE_SHA" "$APPIMAGE_NAME" > "$OUT_DIR/SHA256SUMS"
    write_build_info_json "$OUT_DIR/build-info.json" 1 "$APPIMAGE_NAME" "$APPIMAGE_SHA" "$CLI_SHA" "$PROXY_SHA" "$WD_SHA" "$MESH_SHA"
    cat "$OUT_DIR/SHA256SUMS"
    echo "$PROG: wrote $DST_APPIMAGE, SHA256SUMS, and build-info.json (gtk_stack=$GTK_STACK)" >&2
else
    echo "$PROG: appimagetool not found on PATH; staging AppDir at $DST_APPDIR" >&2
    rm -rf "$DST_APPDIR"
    cp -a "$APPDIR" "$DST_APPDIR"
    {
        printf '%s  %s\n' "$CLI_SHA" "a4sx-mesh.AppDir/usr/bin/a4sx"
        printf '%s  %s\n' "$PROXY_SHA" "a4sx-mesh.AppDir/usr/bin/a4sx-ipc-proxy"
        printf '%s  %s\n' "$MESH_SHA" "a4sx-mesh.AppDir/usr/bin/a4sx-mesh"
        printf '%s  %s\n' "$WD_SHA" "a4sx-mesh.AppDir/usr/bin/a4sx-watchdog"
    } > "$OUT_DIR/SHA256SUMS"
    write_build_info_json "$OUT_DIR/build-info.json" 0 "$APPIMAGE_NAME" "" "$CLI_SHA" "$PROXY_SHA" "$WD_SHA" "$MESH_SHA"
    cat "$OUT_DIR/SHA256SUMS"
    echo "$PROG: staged $DST_APPDIR (pack manually with: ARCH=x86_64 VERSION=$VERSION appimagetool '$DST_APPDIR' '$DST_APPIMAGE')" >&2
fi
