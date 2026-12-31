#!/usr/bin/env bash
# Build a single-file, unsigned, per-user Windows installer (.exe) for a4sx Mesh using Inno Setup 6.
#
# Usage:
#   tools/build_windows_installer.sh (--zip FILE | --src-dir DIR) [OPTIONS]
#
# Options:
#   --zip FILE          Pre-built a4sx-mesh-X.Y.Z[-beta]-windows-x64.zip (from build_desktop_release.sh)
#   --src-dir DIR       Directory containing all 4 clean Windows .exe binaries
#   --version VER       Desktop app version X.Y.Z[-beta] (auto-read from build-info.json beside --zip if omitted)
#   --cli-version VER   Bundled CLI version X.Y.Z (auto-read from build-info.json or cli/amdx.py if omitted)
#   --out-dir DIR       Output directory (default: dist/installer)
#   --iscc PATH         Path to Inno Setup compiler ISCC.exe (auto-detected if omitted)
#   --ico PATH          Path to .ico file (default: generated from ipcproxy-go/ui-spike/icon.png via png_to_ico.py)
#   --skip-scan         Skip tools/check_desktop_release_binary.py (ONLY for offline test fixtures)
#   --dry-run           Validate inputs and print the build plan without invoking ISCC
#   -h, --help          Show this help text and exit
#
# Notes:
#   - Produces an UNSIGNED installer (signing is handled separately via Microsoft Artifact Signing /
#     tools/sign_windows_artifact_signing.py once an owner signing certificate is provisioned).
#   - Never runs bare `go build` for Windows .exe binaries; always packages pre-built release binaries.
set -euo pipefail

PROG=build_windows_installer
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ISS_SCRIPT="$ROOT/tools/windows/a4sx-mesh.iss"
SCANNER_SCRIPT="$ROOT/tools/check_desktop_release_binary.py"
ICO_SCRIPT="$ROOT/tools/windows/png_to_ico.py"
DEFAULT_ICON_PNG="$ROOT/ipcproxy-go/ui-spike/icon.png"

ZIP_FILE=""
SRC_DIR=""
VERSION=""
CLI_VERSION=""
OUT_DIR="$ROOT/dist/installer"
ISCC_BIN=""
ICO_FILE=""
SKIP_SCAN=0
DRY_RUN=0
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
        rm -rf "$STAGE_DIR"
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

detect_iscc() {
    if [ -n "$ISCC_BIN" ]; then
        [ -f "$ISCC_BIN" ] || die "--iscc not found: $ISCC_BIN"
        printf '%s' "$ISCC_BIN"
        return 0
    fi
    if [ -n "${ISCC_EXE:-}" ]; then
        [ -f "$ISCC_EXE" ] || die "ISCC_EXE not found: $ISCC_EXE"
        printf '%s' "$ISCC_EXE"
        return 0
    fi
    local cand
    for cand in ISCC.exe ISCC; do
        if command -v "$cand" >/dev/null 2>&1; then
            command -v "$cand"
            return 0
        fi
    done
    for cand in \
        "/c/Program Files (x86)/Inno Setup 6/ISCC.exe" \
        "/c/Program Files/Inno Setup 6/ISCC.exe" \
        "${LOCALAPPDATA:-}/Programs/Inno Setup 6/ISCC.exe"; do
        if [ -n "$cand" ] && [ -f "$cand" ]; then
            printf '%s' "$cand"
            return 0
        fi
    done
    return 1
}

to_win_path() {
    local p=$1
    if command -v cygpath >/dev/null 2>&1; then
        p=$(cygpath -w "$p")
    fi
    # Strip trailing backslash/slash unless it is a bare drive root like C:\
    while [[ "$p" =~ [\\/]$ ]] && [[ ! "$p" =~ ^[A-Za-z]:[\\/]$ ]]; do
        p="${p%?}"
    done
    printf '%s' "$p"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --zip) [ $# -ge 2 ] || die "--zip needs a file"; ZIP_FILE=$2; shift 2 ;;
        --zip=*) ZIP_FILE=${1#--zip=}; shift ;;
        --src-dir) [ $# -ge 2 ] || die "--src-dir needs a directory"; SRC_DIR=$2; shift 2 ;;
        --src-dir=*) SRC_DIR=${1#--src-dir=}; shift ;;
        --version) [ $# -ge 2 ] || die "--version needs X.Y.Z[-beta]"; VERSION=$2; shift 2 ;;
        --version=*) VERSION=${1#--version=}; shift ;;
        --cli-version) [ $# -ge 2 ] || die "--cli-version needs X.Y.Z"; CLI_VERSION=$2; shift 2 ;;
        --cli-version=*) CLI_VERSION=${1#--cli-version=}; shift ;;
        --out-dir|--out) [ $# -ge 2 ] || die "$1 needs a directory"; OUT_DIR=$2; shift 2 ;;
        --out-dir=*|--out=*) OUT_DIR=${1#*=}; shift ;;
        --iscc) [ $# -ge 2 ] || die "--iscc needs a path to ISCC.exe"; ISCC_BIN=$2; shift 2 ;;
        --iscc=*) ISCC_BIN=${1#--iscc=}; shift ;;
        --ico) [ $# -ge 2 ] || die "--ico needs a .ico path"; ICO_FILE=$2; shift 2 ;;
        --ico=*) ICO_FILE=${1#--ico=}; shift ;;
        --skip-scan) SKIP_SCAN=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

PYTHON_BIN=$(detect_python) || die "python3/python is required"
[ -f "$ISS_SCRIPT" ] || die "missing Inno Setup script: $ISS_SCRIPT"
if [ -n "$ZIP_FILE" ] && [ -n "$SRC_DIR" ]; then
    die "specify only one of --zip or --src-dir"
fi
if [ -z "$ZIP_FILE" ] && [ -z "$SRC_DIR" ]; then
    die "specify either --zip FILE or --src-dir DIR"
fi

# Auto-read versions from build-info.json beside --zip when available.
BUILD_INFO_JSON=""
if [ -n "$ZIP_FILE" ]; then
    [ -f "$ZIP_FILE" ] || die "--zip file not found: $ZIP_FILE"
    cand_bi="$(dirname "$ZIP_FILE")/build-info.json"
    if [ -f "$cand_bi" ]; then
        BUILD_INFO_JSON="$cand_bi"
        if [ -z "$VERSION" ]; then
            VERSION=$("$PYTHON_BIN" -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("desktop_version",""))' "$cand_bi" | tr -d '\r')
        fi
        if [ -z "$CLI_VERSION" ]; then
            CLI_VERSION=$("$PYTHON_BIN" -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("cli_version",""))' "$cand_bi" | tr -d '\r')
        fi
    fi
fi

if [ -z "$CLI_VERSION" ] && [ -f "$ROOT/cli/amdx.py" ]; then
    CLI_VERSION=$(sed -n 's/^__version__[[:space:]]*=[[:space:]]*["'\'']\([^"'\'']*\)["'\''].*/\1/p' "$ROOT/cli/amdx.py" | head -n 1 | tr -d '\r')
fi

[ -n "$VERSION" ] || die "--version is required (could not auto-detect from build-info.json)"
[ -n "$CLI_VERSION" ] || die "--cli-version is required (could not auto-detect from build-info.json or cli/amdx.py)"

# Convert desktop version X.Y.Z[-beta] into 4-part Windows PE file version X.Y.Z.0.
FILE_VERSION=$("$PYTHON_BIN" -c '
import re, sys
v = sys.argv[1].strip()
m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9._-]+)?$", v)
if not m:
    raise SystemExit(f"invalid version: {v!r}")
print(f"{m.group(1)}.{m.group(2)}.{m.group(3)}.0")
' "$VERSION" | tr -d '\r') || die "invalid --version: $VERSION"

STAGE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/${PROG}.XXXXXX")
BIN_STAGE="$STAGE_DIR/bin"
mkdir -p "$BIN_STAGE"

if [ -n "$ZIP_FILE" ]; then
    "$PYTHON_BIN" -c '
import hashlib, json, pathlib, sys, zipfile
zip_path = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
bi_path = sys.argv[3]
want = ["a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-mesh.exe"]
if bi_path:
    bi = json.loads(pathlib.Path(bi_path).read_text(encoding="utf-8"))
    exp_arc = bi.get("archives", {}).get(zip_path.name)
    if exp_arc:
        got_arc = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        if got_arc != exp_arc:
            raise SystemExit(f"zip SHA-256 mismatch: got {got_arc}, build-info.json has {exp_arc}")
with zipfile.ZipFile(zip_path, "r") as zf:
    names = set(zf.namelist())
    missing = [n for n in want if n not in names]
    if missing:
        raise SystemExit(f"zip missing required binaries: {missing}")
    for n in want:
        data = zf.read(n)
        if data[:2] != b"MZ":
            raise SystemExit(f"{n} is not a Windows PE executable (missing MZ header)")
        (dst / n).write_bytes(data)
' "$ZIP_FILE" "$BIN_STAGE" "$BUILD_INFO_JSON" || die "failed to unpack/verify --zip $ZIP_FILE"
else
    [ -d "$SRC_DIR" ] || die "--src-dir not found: $SRC_DIR"
    for name in a4sx.exe a4sx-ipc-proxy.exe a4sx-watchdog.exe a4sx-mesh.exe; do
        [ -f "$SRC_DIR/$name" ] || die "missing binary in --src-dir: $SRC_DIR/$name"
        cp "$SRC_DIR/$name" "$BIN_STAGE/$name"
    done
fi

if [ "$SKIP_SCAN" = 0 ]; then
    echo "$PROG: scanning 4 Windows binaries via check_desktop_release_binary.py" >&2
    "$PYTHON_BIN" "$SCANNER_SCRIPT" --verify-bundled-dir "$BIN_STAGE" \
        || die "release binary scanner failed; refusing to package installer"
fi

# Read hashes + estimated installed size (KB).
read -r CLI_SHA PROXY_SHA WD_SHA MESH_SHA EST_KB < <("$PYTHON_BIN" -c '
import hashlib, pathlib, sys
d = pathlib.Path(sys.argv[1])
names = ["a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-mesh.exe"]
hashes = []
total = 0
for n in names:
    b = (d / n).read_bytes()
    if b[:2] != b"MZ":
        raise SystemExit(f"{n} is missing MZ header")
    hashes.append(hashlib.sha256(b).hexdigest())
    total += len(b)
# Add ~4096 KB headroom for unins000.exe, unins000.dat, and manifests.
print(" ".join(hashes + [str((total + 1023) // 1024 + 4096)]))
' "$BIN_STAGE" | tr -d '\r') || die "failed to hash binaries"

if [ -n "$ICO_FILE" ]; then
    [ -f "$ICO_FILE" ] || die "--ico file not found: $ICO_FILE"
    ICO_USE="$ICO_FILE"
else
    [ -f "$DEFAULT_ICON_PNG" ] || die "missing default icon PNG: $DEFAULT_ICON_PNG"
    ICO_USE="$STAGE_DIR/a4sx-mesh.ico"
    "$PYTHON_BIN" "$ICO_SCRIPT" "$DEFAULT_ICON_PNG" "$ICO_USE" || die "failed to generate .ico"
fi

OUT_EXE="$OUT_DIR/a4sx-mesh-${VERSION}-windows-x64-setup.exe"

if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] a4sx Mesh Windows installer plan (unsigned):"
    echo "  version:       $VERSION (PE $FILE_VERSION)"
    echo "  cli_version:   $CLI_VERSION"
    echo "  a4sx.exe:      $CLI_SHA"
    echo "  ipc-proxy:     $PROXY_SHA"
    echo "  watchdog:      $WD_SHA"
    echo "  a4sx-mesh.exe: $MESH_SHA"
    echo "  est_size_kb:   $EST_KB"
    echo "  iss:           $ISS_SCRIPT"
    echo "  output:        $OUT_EXE"
    exit 0
fi

ISCC_FOUND=$(detect_iscc) || die "Inno Setup compiler ISCC.exe not found (pass --iscc PATH or install Inno Setup 6)"
mkdir -p "$OUT_DIR"

echo "$PROG: compiling installer with $ISCC_FOUND -> $OUT_EXE" >&2
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "$ISCC_FOUND" \
    "/DMyAppVersion=$VERSION" \
    "/DMyCLIVersion=$CLI_VERSION" \
    "/DMyFileVersion=$FILE_VERSION" \
    "/DMySrcDir=$(to_win_path "$BIN_STAGE")" \
    "/DMyOutDir=$(to_win_path "$OUT_DIR")" \
    "/DMyIconFile=$(to_win_path "$ICO_USE")" \
    "/DMyCLISHA256=$CLI_SHA" \
    "/DMyProxySHA256=$PROXY_SHA" \
    "/DMyWatchdogSHA256=$WD_SHA" \
    "/DMyMeshSHA256=$MESH_SHA" \
    "/DMyEstimatedSizeKB=$EST_KB" \
    "$(to_win_path "$ISS_SCRIPT")" \
    || die "ISCC failed"

[ -f "$OUT_EXE" ] || die "expected installer not produced: $OUT_EXE"

"$PYTHON_BIN" -c '
import hashlib, json, pathlib, sys
exe = pathlib.Path(sys.argv[1])
out_dir = exe.parent
data = exe.read_bytes()
if data[:2] != b"MZ":
    raise SystemExit("compiled installer missing MZ PE header")
digest = hashlib.sha256(data).hexdigest()
(out_dir / (exe.name + ".sha256")).write_text(f"{digest}  {exe.name}\n", encoding="utf-8")
info = {
    "installer": exe.name,
    "size_bytes": len(data),
    "sha256": digest,
    "desktop_version": sys.argv[2],
    "cli_version": sys.argv[3],
    "file_version": sys.argv[4],
    "target": "windows-x64",
    "signed": False,
    "signing_note": "unsigned pending owner Microsoft Artifact Signing certificate",
    "binaries": {
        "a4sx.exe": sys.argv[5],
        "a4sx-ipc-proxy.exe": sys.argv[6],
        "a4sx-watchdog.exe": sys.argv[7],
        "a4sx-mesh.exe": sys.argv[8],
    },
    "estimated_size_kb": int(sys.argv[9]),
}
(out_dir / "installer-build-info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
print(f"{digest}  {exe.name} ({len(data)} bytes)")
' "$OUT_EXE" "$VERSION" "$CLI_VERSION" "$FILE_VERSION" "$CLI_SHA" "$PROXY_SHA" "$WD_SHA" "$MESH_SHA" "$EST_KB"
