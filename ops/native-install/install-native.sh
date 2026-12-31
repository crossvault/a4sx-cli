#!/bin/sh
# a4sx native macOS (arm64 / x86_64) manual installer.
# Verifies our RS256-signed release.json + binaries.json manifests and archive SHA-256
# before extracting a4sx Mesh.app. Requires only stock macOS tools (zero Homebrew/Python/sudo).
# Usage:  curl -fsSL https://session-exchange.com/install-native.sh | sh
set -eu

LABEL="a4sx"; DEFAULT_BASE="https://session-exchange.com"; RELEASE_FLOOR="0.59.158"
MAX_MANIFEST_BYTES=65536; MAX_ARTIFACT_BYTES=268435456; MAX_ARCHIVE_MEMBERS=4096
APP_NAME="a4sx Mesh.app"

BASE="${A4SX_BASE:-$DEFAULT_BASE}"; VERSION="${A4SX_VERSION:-}"
APP_DIR="${A4SX_APP_DIR:-$HOME/Applications}"; BIN_DIR="${A4SX_BIN_DIR:-$HOME/.local/bin}"
ALLOW_DOWNGRADE=0

die() {
  printf '%s: %s\n' "$LABEL" "$1" >&2
  [ -n "${2:-}" ] && printf '%s: %s\n' "$LABEL" "$2" >&2
  printf '%s: Nothing was installed.\n' "$LABEL" >&2
  exit 1
}

# Refuse root runs upfront (this is a per-user installer).
[ "$(id -u)" -ne 0 ] || die "refusing to run as root." "Run this installer as your normal user account."

while [ "$#" -gt 0 ]; do
  case "$1" in
    --base) [ "$#" -ge 2 ] || die "--base requires a URL"; BASE="$2"; shift 2 ;;
    --version) [ "$#" -ge 2 ] || die "--version requires X.Y.Z"; VERSION="$2"; shift 2 ;;
    --app-dir) [ "$#" -ge 2 ] || die "--app-dir requires a path"; APP_DIR="$2"; shift 2 ;;
    --bin-dir) [ "$#" -ge 2 ] || die "--bin-dir requires a path"; BIN_DIR="$2"; shift 2 ;;
    --allow-downgrade) ALLOW_DOWNGRADE=1; shift ;;
    -h|--help) printf 'Usage: %s [--base URL] [--version X.Y.Z] [--app-dir DIR] [--bin-dir DIR] [--allow-downgrade]\n' "$0"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[ "$(uname -s 2>/dev/null)" = "Darwin" ] || die "this installer is for macOS (arm64 / x86_64)."
HOST_ARCH=$(uname -m 2>/dev/null || printf unknown)
case "$HOST_ARCH" in
  arm64|aarch64) PLATFORM_KEY="macos-arm64" ;;
  x86_64|amd64)
    if [ "$HOST_ARCH" = "x86_64" ] && [ "$(/usr/sbin/sysctl -n sysctl.proc_translated 2>/dev/null || printf 0)" = "1" ]; then
      PLATFORM_KEY="macos-arm64"
    else
      PLATFORM_KEY="macos-x64"
    fi ;;
  *) die "unsupported macOS architecture: $HOST_ARCH (expected arm64 or x86_64)." ;;
esac

for tool in curl openssl tar awk sed mktemp find readlink tee mkfifo; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
if command -v shasum >/dev/null 2>&1; then SHA_MODE="shasum"
elif command -v sha256sum >/dev/null 2>&1; then SHA_MODE="sha256sum"
else die "missing required SHA-256 tool (shasum or sha256sum)"; fi

sha256_file() {
  if [ "$SHA_MODE" = "shasum" ]; then shasum -a 256 "$1" | awk '{print tolower($1)}'
  else sha256sum "$1" | awk '{print tolower($1)}'; fi
}
sha256_stdin() {
  if [ "$SHA_MODE" = "shasum" ]; then shasum -a 256 | awk '{print tolower($1)}'
  else sha256sum | awk '{print tolower($1)}'; fi
}
file_size() { wc -c < "$1" | awk '{print $1}'; }
semver_valid() { printf '%s\n' "$1" | awk '/^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/{ok=1} END{exit !ok}'; }
semver_ge() {
  awk -v a="$1" -v b="$2" 'BEGIN{ split(a,x,"."); split(b,y,".");
    for(i=1;i<=3;i++){ if((x[i]+0)>(y[i]+0)) exit 0; if((x[i]+0)<(y[i]+0)) exit 1 } exit 0 }'
}

# Validate BASE strictly: HTTPS only, no userinfo/query/fragment/whitespace/path.
BASE=$(printf '%s' "$BASE" | sed 's:/*$::')
[ -n "$BASE" ] || die "A4SX_BASE is empty."
case "$BASE" in *" "*|*"	"*|*"@"*|*"?"*|*"#"*|*"'"*|*'"'*) die "refusing unsafe base URL: $BASE" "Use a plain https:// host URL such as $DEFAULT_BASE." ;; esac
case "$BASE" in
  https://*)
    HOST_PORT="${BASE#https://}"
    case "$HOST_PORT" in ""|*/*) die "refusing base URL with path or empty host: $BASE" ;; esac ;;
  *) die "refusing non-HTTPS base URL: $BASE" "Only https:// URLs are accepted." ;;
esac

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/a4sx-native.XXXXXX" 2>/dev/null) || die "could not create temporary folder."
chmod 700 "$TMPD"
trap 'rm -rf "$TMPD"' EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

# Pinned RS256 production release public keys (matches ipcproxy-go/internal/release/trust_gen.go).
write_pinned_keys() {
  cat > "$TMPD/key-0.pem" <<'EOF'
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAncMW8AOiqH+lY8aauFYQ
ksvIHyj20jkvaHVJaDiy4eesHlT5Bxw2NYn8aF2PWNQtCfoJdAEGpLLaZ4uREnnx
z2JP2gDpWeqw2NF1N4jF05/Mzfiy61pVjayL6rElZnJAVfTTT9eZ/XGJ8PutZDRU
CspjF01bvs2UW7uZdhsFH7ASET3l4VfMKFfDCZfApEpRZugAfN7OYM/yEiKf8BgY
np15L7YblHAzT7PNXxxqi+ZKAb1sGEtLS/RyYUXohkuviOgvdBAFcfDlPlBe5fxL
3kTWJKiL1dOD7bsF9wlzOV0zyuVJtXyes2HmfFzxySrUvFYn2DvhayTNvd7jPKBT
Z+jrHbZ7xQR1yWS6KTbzFcSz01LAxbC9MLYFJoMFBTgcFSiUm9MKyrMxvPt2IHj3
9YhFQAI2N29vecXSEwL63eVy46CGrw+e7CbLA2HuOsciJQ/9G66qHixFfF1XI6+N
9t2ymBJLssfFQpTL2uKI3ZK1l5KTmjY7XhRhC8WeBsOXAgMBAAE=
-----END PUBLIC KEY-----
EOF
  cat > "$TMPD/key-1.pem" <<'EOF'
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAvblo8Sse5vo0WZfk3Zc4
j0tm8Zz3YMgjrVgJT9AhQ2/lC5EXAEup+APw1BzV/kdVLtMFDSPQ+m1VcM2lGWvJ
gisL6dpk6hg0lKg2Xe7PWJsQJgYtZNRxFiTPNRX6PYqVts8qWRUFTy0vgRNPOWtU
K4oaQ6iMM2dn0wieRgzPr9Z2+yrntor3/9zwgbNdPX6JUVpu08mKf9/XuXB3PORM
8nk+0iR7ViaqV7NTeMhvQLf1sIQNDbijcFnMGPmY8sBtH8uuu0bvCyyNjnMgSsLh
719blHVU59I4dbPDr5VWudKvpbSLnLJrTp9C5g+Uppv4MXfcSqP9Wv6Zvbw5AXZ/
rzdS7P3xehsqEGfAdf0tvV0wFo6haGEFLvEpU93ONku+NU2mdhpvnGxCo4S+JOkP
eAdSLb3bySQK3KDN+plyKHZUCy+bqOClR3kxYXx9ya2saQiyQMtTK6yE6Vl2cx/O
+gfdFp8zWGn9E5HqpO2R61B1Am4APvz3sKUlqQKPd6lTAgMBAAE=
-----END PUBLIC KEY-----
EOF
  KEY_LIST="a4sx-cli-release-2026-12=$TMPD/key-0.pem a4sx-cli-release-2026-12-backup=$TMPD/key-1.pem"
}
write_pinned_keys

fetch_exact() {
  url="$1"; out="$2"; max_b="$3"; timeout_s="$4"
  code=$(curl -sS -g --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time "$timeout_s" \
    --max-filesize "$max_b" -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' \
    -w '%{http_code}' -o "$out.part" "$url" 2>"$out.err") && rc=0 || rc=$?
  if [ "$rc" -ne 0 ]; then
    detail=$(tr '\n' ' ' < "$out.err" 2>/dev/null | cut -c1-200); rm -f "$out.part" "$out.err"
    die "download failed for $url (curl error $rc: ${detail:-unknown})."
  fi
  rm -f "$out.err"
  case "$code" in
    200) ;;
    3[0-9][0-9]) rm -f "$out.part"; die "refused HTTP redirect ($code) from $url." ;;
    *) rm -f "$out.part"; die "server returned HTTP $code for $url." ;;
  esac
  sz=$(file_size "$out.part")
  [ "$sz" -ge 1 ] && [ "$sz" -le "$max_b" ] || { rm -f "$out.part"; die "response size out of bounds for $url ($sz bytes)."; }
  mv -f "$out.part" "$out"
}

verify_rs256_manifest() {
  domain="$1"; json_file="$2"; sig_file="$3"
  sig_b64u=$(tr -d '\r\n ' < "$sig_file")
  printf '%s\n' "$sig_b64u" | awk '/^[A-Za-z0-9_-]+$/{ok=1} END{exit !ok}' || die "release signature has invalid encoding."
  sig_b64=$(printf '%s' "$sig_b64u" | tr '_-' '/+')
  case $(( ${#sig_b64} % 4 )) in
    2) sig_b64="${sig_b64}==" ;; 3) sig_b64="${sig_b64}=" ;; 1) die "release signature has invalid base64url length." ;;
  esac
  printf '%s' "$sig_b64" | openssl base64 -d -A > "$TMPD/sig.bin" 2>/dev/null || die "could not decode release signature."
  [ "$(file_size "$TMPD/sig.bin")" -ge 256 ] || die "release signature is too short."
  { printf '%s\n' "$domain"; cat "$json_file"; } > "$TMPD/signed.in"
  MATCHED_KEY_ID=""
  for entry in $KEY_LIST; do
    if openssl dgst -sha256 -verify "${entry#*=}" -signature "$TMPD/sig.bin" "$TMPD/signed.in" >/dev/null 2>&1; then
      MATCHED_KEY_ID="${entry%%=*}"; break
    fi
  done
  rm -f "$TMPD/sig.bin" "$TMPD/signed.in"
  [ -n "$MATCHED_KEY_ID" ] || die "RS256 signature verification failed for $(basename "$json_file")." "The download was tampered with or signed by an untrusted key."
}

check_issued_at_format() {
  printf '%s\n' "$1" | awk '/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/{ok=1} END{exit !ok}' || die "manifest issued_at is malformed: $1"
}
check_ascii_single_line() { LC_ALL=C awk 'NR>1{exit 1} /[^\x20-\x7e]/{exit 1}' "$1" || die "manifest is not canonical printable ASCII JSON."; }

# 1. Resolve version, enforce release floor, and check downgrade policy.
if [ -z "$VERSION" ]; then
  fetch_exact "$BASE/cli/version" "$TMPD/version.json" 512 30
  VERSION=$(awk '{ if(match($0,/^\{"cli":[[:space:]]*"([^"]+)"\}$/)){ s=substr($0,RSTART,RLENGTH); sub(/^\{"cli":[[:space:]]*"/,"",s); sub(/"\}$/,"",s); print s } }' "$TMPD/version.json")
fi
semver_valid "$VERSION" || die "invalid release version: ${VERSION:-empty}"
semver_ge "$VERSION" "$RELEASE_FLOOR" || die "refusing version $VERSION below security floor $RELEASE_FLOOR."

EXISTING_CLI="$APP_DIR/$APP_NAME/Contents/MacOS/a4sx"
if [ -f "$EXISTING_CLI" ] && [ ! -L "$EXISTING_CLI" ] && [ -x "$EXISTING_CLI" ]; then
  EXISTING_VER=$(env -i PATH=/usr/bin:/bin "$EXISTING_CLI" __version-plain 2>/dev/null | awk '{print $1}' || true)
  if [ -n "$EXISTING_VER" ] && semver_valid "$EXISTING_VER"; then
    if ! semver_ge "$VERSION" "$EXISTING_VER" && [ "$ALLOW_DOWNGRADE" != "1" ]; then
      die "refusing downgrade from $EXISTING_VER to $VERSION." "Pass --allow-downgrade to allow downgrading."
    fi
  fi
fi

# 2. Fetch and verify release.json + release.json.sig (RS256) BEFORE parsing JSON.
PREFIX="/cli/$VERSION"
fetch_exact "$BASE$PREFIX/release.json" "$TMPD/release.json" "$MAX_MANIFEST_BYTES" 30
fetch_exact "$BASE$PREFIX/release.json.sig" "$TMPD/release.json.sig" "$MAX_MANIFEST_BYTES" 30
verify_rs256_manifest "a4sx-cli-release/v1" "$TMPD/release.json" "$TMPD/release.json.sig"
REL_KEY_ID="$MATCHED_KEY_ID"; check_ascii_single_line "$TMPD/release.json"

REL_FIELDS=$(awk '{
  if(!match($0,/^\{"alg":"RS256",/)) exit 1
  if(!match($0,/,"issued_at":"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z","key_id":"[A-Za-z0-9][A-Za-z0-9._-]*"/)) exit 1
  split(substr($0,RSTART,RLENGTH),p,"\""); issued=p[4]; kid=p[8]
  if(!match($0,/,"version":"[^"]+"\}$/)) exit 1
  split(substr($0,RSTART,RLENGTH),vp,"\""); print issued " " kid " " vp[4]
}' "$TMPD/release.json") || die "release.json failed canonical structure validation."
set -f; set -- $REL_FIELDS; set +f
REL_ISSUED="$1"; REL_MANIFEST_KID="$2"; REL_VER="$3"
[ "$REL_MANIFEST_KID" = "$REL_KEY_ID" ] || die "release.json key_id mismatch ($REL_MANIFEST_KID != $REL_KEY_ID)."
[ "$REL_VER" = "$VERSION" ] || die "release.json version mismatch ($REL_VER != $VERSION)."
check_issued_at_format "$REL_ISSUED"; REL_SHA=$(sha256_file "$TMPD/release.json")

# 3. Fetch and verify binaries.json + binaries.json.sig (RS256) bound to release.json.
fetch_exact "$BASE$PREFIX/binaries.json" "$TMPD/binaries.json" "$MAX_MANIFEST_BYTES" 30
fetch_exact "$BASE$PREFIX/binaries.json.sig" "$TMPD/binaries.json.sig" "$MAX_MANIFEST_BYTES" 30
verify_rs256_manifest "a4sx-cli-binaries/v1" "$TMPD/binaries.json" "$TMPD/binaries.json.sig"
BIN_KEY_ID="$MATCHED_KEY_ID"; check_ascii_single_line "$TMPD/binaries.json"

BIN_META=$(awk '{
  if(!match($0,/^\{"alg":"RS256","binaries":\{/)) exit 1
  if(!match($0,/,"issued_at":"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z","key_id":"[A-Za-z0-9][A-Za-z0-9._-]*","release_manifest_sha256":"[0-9a-f]{64}","version":"[^"]+"\}$/)) exit 1
  split(substr($0,RSTART,RLENGTH),p,"\""); print p[4] " " p[8] " " p[12] " " p[16]
}' "$TMPD/binaries.json") || die "binaries.json failed canonical structure validation."
set -f; set -- $BIN_META; set +f
BIN_ISSUED="$1"; BIN_MANIFEST_KID="$2"; BIN_REL_SHA="$3"; BIN_VER="$4"
[ "$BIN_MANIFEST_KID" = "$BIN_KEY_ID" ] || die "binaries.json key_id mismatch."
[ "$BIN_VER" = "$VERSION" ] || die "binaries.json version mismatch."
[ "$BIN_REL_SHA" = "$REL_SHA" ] || die "binaries.json is not bound to verified release.json."
check_issued_at_format "$BIN_ISSUED"

# Strict closed schema {sha256, size, url_path} for $PLATFORM_KEY; data-driven availability gate.
ART_FIELDS=$(awk -v k="$PLATFORM_KEY" '{
  pat="\"" k "\":\\{\"sha256\":\"[0-9a-f]{64}\",\"size\":[1-9][0-9]{0,9},\"url_path\":\"[^\"]+\"\\}"
  if(!match($0, pat)) exit 1
  seg=substr($0,RSTART,RLENGTH); split(seg,p,"\"")
  sz=seg; sub(/.*"size":/,"",sz); sub(/,"url_path".*/,"",sz)
  print p[6] " " sz " " p[12]
}' "$TMPD/binaries.json") || {
  printf "%s: there's no signed a4sx download for %s yet. Nothing was installed.\n" "$LABEL" "$PLATFORM_KEY" >&2
  exit 1
}
set -f; set -- $ART_FIELDS; set +f
ART_SHA="$1"; ART_SIZE="$2"; ART_URL_PATH="$3"
if [ "$ART_URL_PATH" != "/cli/$VERSION/a4sx-$PLATFORM_KEY.tar.gz" ]; then
  printf "%s: there's no signed a4sx download for %s yet. Nothing was installed.\n" "$LABEL" "$PLATFORM_KEY" >&2
  exit 1
fi
[ "$ART_SIZE" -ge 1 ] && [ "$ART_SIZE" -le "$MAX_ARTIFACT_BYTES" ] || die "archive size out of bounds: $ART_SIZE"

# 4. Download archive and pre-verify exact size + SHA-256 BEFORE inspecting tar.
ARCHIVE="$TMPD/a4sx-$PLATFORM_KEY.tar.gz"
printf '%s: downloading a4sx %s (%s)...\n' "$LABEL" "$VERSION" "$PLATFORM_KEY"
fetch_exact "$BASE$ART_URL_PATH" "$ARCHIVE" "$ART_SIZE" 600
GOT_SIZE=$(file_size "$ARCHIVE"); GOT_SHA=$(sha256_file "$ARCHIVE")
[ "$GOT_SIZE" = "$ART_SIZE" ] || die "archive size mismatch (expected $ART_SIZE, got $GOT_SIZE)."
[ "$GOT_SHA" = "$ART_SHA" ] || die "archive SHA-256 mismatch (expected $ART_SHA, got $GOT_SHA)." "The downloaded archive may be corrupted or tampered with."

# 5. Pre-inspect .tar.gz entries strictly BEFORE unpacking (defense-in-depth).
tar -tzf "$ARCHIVE" > "$TMPD/tar.names" 2>/dev/null || die "could not list archive entries."
tar -tvzf "$ARCHIVE" > "$TMPD/tar.long" 2>/dev/null || die "could not inspect archive metadata."
awk -v app="$APP_NAME" -v maxm="$MAX_ARCHIVE_MEMBERS" '
  NR==FNR { names[NR]=$0; ncount=NR; next }
  {
    if(FNR>maxm){ print "archive exceeds member limit" > "/dev/stderr"; exit 1 }
    raw=names[FNR]; if(raw ~ /^\.\//) sub(/^\.\//,"",raw); sub(/\/+$/,"",raw)
    if(raw=="" || raw==".") next
    t=substr($1,1,1)
    if(t=="l"){ print "refused symlink: " raw > "/dev/stderr"; exit 1 }
    if(t!="-" && t!="d"){ print "refused entry type: " raw > "/dev/stderr"; exit 1 }
    if(substr($1,2) ~ /[sStT]/){ print "refused special mode: " raw > "/dev/stderr"; exit 1 }
    if(raw ~ /^\// || index(raw,"\\")>0 || index(raw,":")>0){ print "refused unsafe path: " raw > "/dev/stderr"; exit 1 }
    n=split(raw,parts,"/")
    for(i=1;i<=n;i++) if(parts[i]=="" || parts[i]=="." || parts[i]==".."){ print "refused traversal: " raw > "/dev/stderr"; exit 1 }
    if(parts[1]!=app && !(n==1 && raw=="NOTICE" && t=="-")){ print "refused top entry: " raw > "/dev/stderr"; exit 1 }
    fold=tolower(raw)
    if(seen[raw] || seen_fold[fold]){ print "refused duplicate: " raw > "/dev/stderr"; exit 1 }
    seen[raw]=1; seen_fold[fold]=1
    if(raw==app"/Contents/Info.plist" && t=="-") has_plist=1
    if(raw==app"/Contents/MacOS/a4sx" && t=="-") has_cli=1
    if(raw==app"/Contents/MacOS/a4sx-mesh" && t=="-") has_mesh=1
  }
  END { if(ncount==0 || FNR!=ncount || !has_plist || !has_cli || !has_mesh){ print "archive missing required bundle files" > "/dev/stderr"; exit 1 } }
' "$TMPD/tar.names" "$TMPD/tar.long" || die "archive safety check failed."

# 6. Single-pass hash-and-extract into private staging dir (eliminates hash-to-unpack TOCTOU).
STAGE="$TMPD/stage"; mkdir -p "$STAGE"; chmod 700 "$STAGE"
SHA_FIFO="$TMPD/sha.fifo"; mkfifo -m 600 "$SHA_FIFO"
sha256_stdin < "$SHA_FIFO" > "$TMPD/extract.sha" &
SHA_PID=$!
if ! tee "$SHA_FIFO" < "$ARCHIVE" | tar -xzf - -C "$STAGE"; then
  wait "$SHA_PID" 2>/dev/null || true
  die "failed to extract verified archive."
fi
wait "$SHA_PID" || die "failed to hash extracted archive stream."
STREAM_SHA=$(cat "$TMPD/extract.sha")
[ "$STREAM_SHA" = "$ART_SHA" ] || die "archive stream SHA-256 mismatch during extraction."

# Post-extraction filesystem audit (refuse all symlinks and any non-regular/non-dir entry).
BAD_TYPE=$(find "$STAGE" ! -type f ! -type d -print | head -n 1 || true)
[ -z "$BAD_TYPE" ] || die "archive safety check failed: refused non-regular or symlink entry."

STAGED_APP="$STAGE/$APP_NAME"
STAGED_PLIST="$STAGED_APP/Contents/Info.plist"
STAGED_CLI="$STAGED_APP/Contents/MacOS/a4sx"
STAGED_MESH="$STAGED_APP/Contents/MacOS/a4sx-mesh"
[ -d "$STAGED_APP" ] && [ ! -L "$STAGED_APP" ] || die "staged app bundle is missing or unsafe."
[ -f "$STAGED_PLIST" ] && [ ! -L "$STAGED_PLIST" ] || die "staged Info.plist is missing or unsafe."
[ -f "$STAGED_CLI" ] && [ ! -L "$STAGED_CLI" ] || die "staged a4sx CLI binary is missing or unsafe."
[ -f "$STAGED_MESH" ] && [ ! -L "$STAGED_MESH" ] || die "staged a4sx-mesh binary is missing or unsafe."
chmod 755 "$STAGED_CLI" "$STAGED_MESH"
[ -x "$STAGED_CLI" ] || die "staged a4sx CLI binary is not executable."
[ -x "$STAGED_MESH" ] || die "staged a4sx-mesh binary is not executable."
if [ -f "$STAGED_APP/Contents/MacOS/a4sx-ipc-proxy" ] && [ ! -L "$STAGED_APP/Contents/MacOS/a4sx-ipc-proxy" ]; then
  chmod 755 "$STAGED_APP/Contents/MacOS/a4sx-ipc-proxy"
fi

check_self() {
  out=$(env -i PATH=/usr/bin:/bin "$1" __version-plain 2>/dev/null) || return 1
  printf '%s\n' "$out" | awk -v want="$VERSION" '{ has_go=0; for(i=2;i<=NF;i++) if($i=="impl:go") has_go=1; if($1==want && has_go) ok=1 } END{ exit !ok }'
}
check_self "$STAGED_CLI" || die "staged a4sx __version-plain self-check failed (expected '$VERSION impl:go')."

# 7. Atomically stage-and-swap into $APP_DIR/a4sx Mesh.app and symlink $BIN_DIR/a4sx.
[ ! -L "$APP_DIR" ] || die "refusing symlink app directory: $APP_DIR"
[ ! -L "$BIN_DIR" ] || die "refusing symlink bin directory: $BIN_DIR"
mkdir -p "$APP_DIR" "$BIN_DIR"
TARGET_APP="$APP_DIR/$APP_NAME"; STAGE_DEST="$APP_DIR/.a4sx-mesh-stage.$$"; PREV_APP="$APP_DIR/.a4sx-mesh-prev.$$"
rm -rf "$STAGE_DEST" "$PREV_APP"
cp -R -p "$STAGED_APP" "$STAGE_DEST" || die "failed to stage app bundle into $APP_DIR."
if [ -e "$TARGET_APP" ] || [ -L "$TARGET_APP" ]; then
  mv "$TARGET_APP" "$PREV_APP" || { rm -rf "$STAGE_DEST"; die "failed to back up previous app bundle."; }
fi
if ! mv "$STAGE_DEST" "$TARGET_APP"; then
  rm -rf "$STAGE_DEST"; [ -e "$PREV_APP" ] && mv "$PREV_APP" "$TARGET_APP" 2>/dev/null || true
  die "failed to move new app bundle into place."
fi
rm -rf "$PREV_APP"

TMP_LINK="$BIN_DIR/.a4sx.link.$$"; rm -f "$TMP_LINK"
ln -s "$TARGET_APP/Contents/MacOS/a4sx" "$TMP_LINK" || die "failed to create a4sx symlink."
mv -f "$TMP_LINK" "$BIN_DIR/a4sx" || { rm -f "$TMP_LINK"; die "failed to activate a4sx symlink."; }
check_self "$BIN_DIR/a4sx" || die "installed a4sx __version-plain self-check failed."

printf '%s: verified RS256 signature (%s) and archive SHA-256.\n' "$LABEL" "$REL_KEY_ID"
printf '%s: installed a4sx %s -> %s\n' "$LABEL" "$VERSION" "$TARGET_APP"
printf '%s: CLI symlink -> %s/a4sx\n' "$LABEL" "$BIN_DIR"
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) printf '%s: add %s to your PATH if needed: export PATH="%s:$PATH"\n' "$LABEL" "$BIN_DIR" "$BIN_DIR" ;; esac
printf '%s: open "%s" to sign in and connect cells.\n' "$LABEL" "$TARGET_APP"
