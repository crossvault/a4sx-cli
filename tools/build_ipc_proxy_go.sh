#!/usr/bin/env bash
# Build the Go ipc-proxy reproducibly for Linux, macOS and Windows (unsigned, dev-only until #2817).
#
#   tools/build_ipc_proxy_go.sh [--version X.Y.Z] [--out DIR] [--targets "OS/ARCH ..." | --all-targets]
#                               [--check-reproducible]
#
# Targets: linux/amd64 linux/arm64 (the default), darwin/amd64 darwin/arm64 windows/amd64 (--all-targets: all five).
# Builds the module in ipcproxy-go/ (main package ./cmd/a4sx-ipc-proxy) with
#   CGO_ENABLED=0 GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.version=<ver>"
# into <out>/<ver>/a4sx-ipc-proxy-<os>-<arch>[.exe] plus <out>/<ver>/SHA256SUMS (default <out>: dist/ipc-proxy).
# The toolchain is ${GO:-go}, so a user-local one works: GO=/path/to/go/bin/go tools/build_ipc_proxy_go.sh
# <ver> is --version, else the `version` variable in the main package (var version = "X.Y.Z").
# --check-reproducible builds everything twice into temporary dirs and compares the hashes; it writes nothing else.
# (Both builds share the Go build cache.) No binary is ever committed: dist/ is in .gitignore.
set -euo pipefail

PROG=build_ipc_proxy_go
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
MODULE_DIR="$ROOT/ipcproxy-go"
MOD_PATH="github.com/crossvault/a4sx-cli/ipcproxy-go"
MAIN_PKG=./cmd/a4sx-ipc-proxy
NAME=a4sx-ipc-proxy
ALL_TARGETS="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"
TARGETS="linux/amd64 linux/arm64"
GO_BIN=${GO:-go}
VERSION="${A4SX_RELEASE_VERSION:-}"
WATCHDOG_SHA256="${A4SX_WATCHDOG_SHA256:-}"
FROM_AMDX=0
OUT="$ROOT/dist/ipc-proxy"
CHECK=0
ACTIVE_SYSO=""

cleanup_syso() {
    if [ -n "$ACTIVE_SYSO" ]; then
        rm -f "$ACTIVE_SYSO"
        ACTIVE_SYSO=""
    fi
}
trap cleanup_syso EXIT

die() { echo "$PROG: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version) [ $# -ge 2 ] || die "--version needs a value (X.Y.Z)"; VERSION=$2; shift 2 ;;
        --version=*) VERSION=${1#--version=}; shift ;;
        --from-amdx) FROM_AMDX=1; shift ;;
        --cmd)
            [ $# -ge 2 ] || die "--cmd needs a4sx, a4sx-watchdog, or a4sx-ipc-proxy"
            case "$2" in
                a4sx) MAIN_PKG=./cmd/a4sx; NAME=a4sx ;;
                a4sx-watchdog) MAIN_PKG=./cmd/a4sx-watchdog; NAME=a4sx-watchdog ;;
                a4sx-ipc-proxy) MAIN_PKG=./cmd/a4sx-ipc-proxy; NAME=a4sx-ipc-proxy ;;
                *) die "--cmd $2: use a4sx, a4sx-watchdog, or a4sx-ipc-proxy" ;;
            esac
            shift 2 ;;
        --cmd=*)
            val=${1#--cmd=}
            case "$val" in
                a4sx) MAIN_PKG=./cmd/a4sx; NAME=a4sx ;;
                a4sx-watchdog) MAIN_PKG=./cmd/a4sx-watchdog; NAME=a4sx-watchdog ;;
                a4sx-ipc-proxy) MAIN_PKG=./cmd/a4sx-ipc-proxy; NAME=a4sx-ipc-proxy ;;
                *) die "--cmd $val: use a4sx, a4sx-watchdog, or a4sx-ipc-proxy" ;;
            esac
            shift ;;
        --out) [ $# -ge 2 ] || die "--out needs a directory"; OUT=$2; shift 2 ;;
        --out=*) OUT=${1#--out=}; shift ;;
        --targets) [ $# -ge 2 ] || die "--targets needs a value"; TARGETS=$2; shift 2 ;;
        --targets=*) TARGETS=${1#--targets=}; shift ;;
        --watchdog-sha256) [ $# -ge 2 ] || die "--watchdog-sha256 needs a 64-hex SHA-256"; WATCHDOG_SHA256=$2; shift 2 ;;
        --watchdog-sha256=*) WATCHDOG_SHA256=${1#--watchdog-sha256=}; shift ;;
        --all-targets) TARGETS=$ALL_TARGETS; shift ;;
        --check-reproducible) CHECK=1; shift ;;
        -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

case "$OUT" in /*|[A-Za-z]:[\\/]*|\\\\*) ;; *) OUT="$PWD/$OUT" ;; esac   # go build runs inside the module dir: never relative (POSIX or Windows path)

command -v "$GO_BIN" >/dev/null 2>&1 \
    || die "no Go toolchain: '$GO_BIN' was not found. Install Go, or point GO at one (GO=/path/to/go/bin/go). Nothing was built"
[ -d "$MODULE_DIR" ] && [ -f "$MODULE_DIR/go.mod" ] \
    || die "no Go module at ipcproxy-go/ (go.mod missing) in this checkout, so there is nothing to build"
[ -d "$MODULE_DIR/${MAIN_PKG#./}" ] || die "no main package at ipcproxy-go/${MAIN_PKG#./}; nothing was built"

read_amdx_version() {
    sed -n 's/^__version__[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT/cli/amdx.py" 2>/dev/null | head -n 1 || true
}

if [ -z "$VERSION" ] && [ "$FROM_AMDX" = 1 ]; then
    VERSION=$(read_amdx_version)
    [ -n "$VERSION" ] || die "--from-amdx: could not read __version__ from cli/amdx.py"
fi

if [ "${A4SX_REQUIRE_RELEASE_VERSION:-0}" = "1" ] && [ -z "$VERSION" ]; then
    die "A4SX_REQUIRE_RELEASE_VERSION=1: release version is unset (set A4SX_RELEASE_VERSION, --version, or --from-amdx)"
fi

if [ -z "$VERSION" ]; then
    if [ -f "$ROOT/cli/amdx.py" ]; then
        VERSION=$(read_amdx_version)
    fi
    if [ -z "$VERSION" ]; then
        VERSION=$(sed -n 's/^[[:space:]]*var[[:space:]]\{1,\}version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
            "$MODULE_DIR/${MAIN_PKG#./}"/*.go 2>/dev/null | head -n 1 || true)
    fi
    [ -n "$VERSION" ] || die "no version: pass --version X.Y.Z (neither cli/amdx.py __version__ nor main.version found)"
fi

if [ "${A4SX_REQUIRE_RELEASE_VERSION:-0}" = "1" ] || [ "$NAME" = "a4sx" ] || [ "$NAME" = "a4sx-watchdog" ]; then
    case "$VERSION" in
        0.0.0|0.0.0-go|0.0.0-dev)
            die "refusing placeholder release version '$VERSION'" ;;
    esac
    case "$VERSION" in *$'\n'*) die "'$VERSION' is not a strict X.Y.Z release version" ;; esac
    printf '%s\n' "$VERSION" | grep -Eq '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$' \
        || die "'$VERSION' is not a strict X.Y.Z release version"
fi
case "$VERSION" in *$'\n'*) die "--version $VERSION: use X.Y.Z" ;; esac
printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$' \
    || die "--version $VERSION: use X.Y.Z"

if [ -n "$WATCHDOG_SHA256" ]; then
    case "$WATCHDOG_SHA256" in *$'\n'*) die "--watchdog-sha256 must be a 64-char hex SHA-256" ;; esac
    WATCHDOG_SHA256=$(printf '%s' "$WATCHDOG_SHA256" | tr 'A-F' 'a-f')
    printf '%s\n' "$WATCHDOG_SHA256" | grep -Eq '^[0-9a-f]{64}$' \
        || die "--watchdog-sha256 must be a 64-char hex SHA-256"
fi

LDFLAGS="-s -w -buildid= -X main.version=$VERSION -X $MOD_PATH/internal/cli.Version=$VERSION -X $MOD_PATH/internal/ccplugin.PluginVersion=$VERSION -X $MOD_PATH/internal/release.StampedVersionMarker=a4sx-release-stamp:$VERSION"

sha256() {   # sha256 of one file, hex only
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

bin_name() {
    local os=$1 arch=$2
    if [ "$os" = "windows" ]; then printf '%s-%s-%s.exe' "$NAME" "$os" "$arch"
    else printf '%s-%s-%s' "$NAME" "$os" "$arch"; fi
}

# build_one_windows_syso PKG_DIR BIN_NAME DESC ARCH
build_one_windows_syso() {
    local pkg_dir=$1 bin_name_base=$2 desc=$3 arch=$4
    ACTIVE_SYSO="$MODULE_DIR/${pkg_dir}/zz_genwinres_windows_${arch}.syso"
    (cd "$MODULE_DIR" && env -u GOOS -u GOARCH CGO_ENABLED=0 GOFLAGS=-mod=readonly \
        "$GO_BIN" run ./tools/genwinres \
        -arch "$arch" \
        -version "$VERSION" \
        -product-version "$VERSION" \
        -company "crossVault GmbH" \
        -product "a4sx" \
        -description "$desc" \
        -internal-name "$bin_name_base" \
        -original-filename "${bin_name_base}.exe" \
        -assembly-name "de.crossvault.${bin_name_base}" \
        -out "$ACTIVE_SYSO") \
        || die "genwinres failed for windows/$arch ($bin_name_base)"
}

# build_into DIR: every target into DIR, then DIR/SHA256SUMS
build_into() {
    local dir=$1 target os arch bin
    local built_bins=""
    local base_ldflags="$LDFLAGS"
    mkdir -p "$dir"
    for target in $TARGETS; do
        os=${target%/*}; arch=${target#*/}
        bin=$(bin_name "$os" "$arch")
        local LDFLAGS="$base_ldflags"
        if [ "$os" = "windows" ]; then
            if [ "$NAME" = "a4sx" ]; then
                local wd_sha="$WATCHDOG_SHA256"
                if [ -z "$wd_sha" ]; then
                    local wd_bin="a4sx-watchdog-windows-${arch}.exe"
                    echo "$PROG: building $wd_bin $VERSION (watchdog first for SHA-256 pin)" >&2
                    build_one_windows_syso "cmd/a4sx-watchdog" "a4sx-watchdog" "a4sx Host Watchdog" "$arch"
                    (cd "$MODULE_DIR" && CGO_ENABLED=0 GOOS=windows GOARCH=$arch GOFLAGS=-mod=readonly \
                        "$GO_BIN" build -trimpath -buildvcs=false \
                        -ldflags="$base_ldflags -H=windowsgui" -o "$dir/$wd_bin" ./cmd/a4sx-watchdog) \
                        || die "go build failed for windows/$arch (a4sx-watchdog)"
                    cleanup_syso
                    LC_ALL=C grep -aFq "a4sx-release-stamp:$VERSION" "$dir/$wd_bin" \
                        || die "built binary $wd_bin is missing unique stamped version marker 'a4sx-release-stamp:$VERSION'"
                    wd_sha=$(sha256 "$dir/$wd_bin")
                    built_bins="$built_bins $wd_bin"
                fi
                LDFLAGS="$base_ldflags -X $MOD_PATH/internal/install.expectedWatchdogSHA256=$wd_sha"
                build_one_windows_syso "${MAIN_PKG#./}" "$NAME" "a4sx CLI" "$arch"
            elif [ "$NAME" = "a4sx-watchdog" ]; then
                LDFLAGS="$base_ldflags -H=windowsgui"
                build_one_windows_syso "${MAIN_PKG#./}" "$NAME" "a4sx Host Watchdog" "$arch"
            else
                build_one_windows_syso "${MAIN_PKG#./}" "$NAME" "a4sx IPC Proxy" "$arch"
            fi
        fi
        echo "$PROG: building $bin $VERSION" >&2
        (cd "$MODULE_DIR" && CGO_ENABLED=0 GOOS=$os GOARCH=$arch GOFLAGS=-mod=readonly \
            "$GO_BIN" build -trimpath -buildvcs=false \
            -ldflags="$LDFLAGS" -o "$dir/$bin" "$MAIN_PKG") \
            || die "go build failed for $os/$arch; nothing usable was written for it"
        cleanup_syso
        if [ "$NAME" = "a4sx" ] || [ "$NAME" = "a4sx-watchdog" ]; then
            LC_ALL=C grep -aFq "a4sx-release-stamp:$VERSION" "$dir/$bin" \
                || die "built binary $bin is missing unique stamped version marker 'a4sx-release-stamp:$VERSION'"
        else
            LC_ALL=C grep -aFq "$VERSION" "$dir/$bin" \
                || die "built binary $bin is missing stamped version '$VERSION'"
        fi
        built_bins="$built_bins $bin"
    done
    : > "$dir/SHA256SUMS.tmp"
    for bin in $built_bins; do   # exactly the binaries this run built, never a stale file next to them
        [ -f "$dir/$bin" ] || die "go build wrote no $bin; nothing usable was written"
        printf '%s  %s\n' "$(sha256 "$dir/$bin")" "$bin" >> "$dir/SHA256SUMS.tmp"
    done
    mv "$dir/SHA256SUMS.tmp" "$dir/SHA256SUMS"
}

if [ "$CHECK" = 1 ]; then
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/$PROG.XXXXXX")
    cleanup() {   # only the files this run wrote, one name at a time, then the (then empty) dirs
        cleanup_syso
        local d target
        for d in "$tmp/a" "$tmp/b"; do
            for target in $TARGETS; do
                rm -f "$d/$(bin_name "${target%/*}" "${target#*/}")"
                if [ "$NAME" = "a4sx" ] && [ "${target%/*}" = "windows" ]; then
                    rm -f "$d/a4sx-watchdog-windows-${target#*/}.exe"
                fi
            done
            rm -f "$d/SHA256SUMS" "$d/SHA256SUMS.tmp"
            rmdir "$d" 2>/dev/null || true
        done
        rmdir "$tmp" 2>/dev/null || true
    }
    trap cleanup EXIT
    build_into "$tmp/a"
    build_into "$tmp/b"
    if cmp -s "$tmp/a/SHA256SUMS" "$tmp/b/SHA256SUMS"; then
        cat "$tmp/a/SHA256SUMS"
        echo "$PROG: reproducible: two builds of $VERSION have the same hashes" >&2
        exit 0
    fi
    diff "$tmp/a/SHA256SUMS" "$tmp/b/SHA256SUMS" >&2 || true
    die "NOT reproducible: two builds of $VERSION differ (see above)"
fi

dest="$OUT/$VERSION"
build_into "$dest"
cat "$dest/SHA256SUMS"
echo "$PROG: wrote ${dest#"$ROOT"/}/ (${TARGETS// /, })" >&2
