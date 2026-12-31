#!/usr/bin/env bash
# Run all Go native fuzz targets in ipcproxy-go for 1 hour each (or FUZZ_TIME override).
# Usage:
#   ./tools/run_go_fuzz_hour.sh                     # 1h per target, GOMAXPROCS=1
#   FUZZ_TIME=30s ./tools/run_go_fuzz_hour.sh       # quick smoke sweep
#   ./tools/run_go_fuzz_hour.sh --fuzztime=5m       # custom duration
#
# Security policy (plan):
#   If any fuzz target crashes, this script records the failing package/target name
#   and exits non-zero WITHOUT printing raw crasher payloads to stdout/CI logs.
#   Inspect testdata/fuzz/<FuzzTarget>/ locally and encrypt real findings before sharing.

set -euo pipefail

FUZZ_TIME="${FUZZ_TIME:-1h}"
for arg in "$@"; do
  case "$arg" in
    --fuzztime=*) FUZZ_TIME="${arg#*=}" ;;
    --help|-h)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

export GOMAXPROCS="${GOMAXPROCS:-1}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG_DIR="${FUZZ_LOG_DIR:-$ROOT/.fuzz-logs}"
mkdir -p "$LOG_DIR"

# Discover every Fuzz* function across both Go modules (ipcproxy-go and ipcproxy-go/ui-spike).
MODULES=("$ROOT/ipcproxy-go" "$ROOT/ipcproxy-go/ui-spike")
TARGETS=()
for mod in "${MODULES[@]}"; do
  [ -f "$mod/go.mod" ] || continue
  while IFS= read -r line; do
    [ -n "$line" ] && TARGETS+=("$mod|$line")
  done < <(
    cd "$mod"
    grep -rnE '^func Fuzz[A-Za-z0-9_]+\(f \*testing\.F\)' . --include='*_test.go' --exclude-dir='ui-spike' 2>/dev/null \
      | awk -F: '{
          pkg = $1; sub(/\/[^\/]+$/, "", pkg);
          fn = $3; sub(/^func /, "", fn); sub(/\(.*/, "", fn);
          print pkg " " fn
        }' \
      | sort -u
  )
done

if [ "${#TARGETS[@]}" -eq 0 ]; then
  echo "No Fuzz* targets found under ipcproxy-go/" >&2
  exit 1
fi

echo "=== Go Fuzz Sweep: ${#TARGETS[@]} targets, fuzztime=${FUZZ_TIME}, GOMAXPROCS=${GOMAXPROCS} ==="

FAILED=()
for entry in "${TARGETS[@]}"; do
  mod="${entry%%|*}"
  rest="${entry#*|}"
  pkg="${rest%% *}"
  fn="${rest##* }"
  rel_mod="${mod#$ROOT/}"
  safe_log="$LOG_DIR/$(echo "${rel_mod}_${pkg}_${fn}" | tr '/.' '__').log"
  echo "--- Running [${rel_mod}] ${pkg} :: ${fn} (${FUZZ_TIME}) ---"
  if (cd "$mod" && go test -run='^$' -fuzz="^${fn}$" -fuzztime="${FUZZ_TIME}" "$pkg") >"$safe_log" 2>&1; then
    tail -n 3 "$safe_log"
  else
    echo "CRASH/FAILURE in [${rel_mod}] ${pkg} :: ${fn} (details kept private in ${safe_log}; do NOT paste crasher payloads in public reports)" >&2
    FAILED+=("[${rel_mod}] ${pkg}::${fn}")
  fi
done

if [ "${#FAILED[@]}" -gt 0 ]; then
  echo "=== FAILED TARGETS (${#FAILED[@]}) ===" >&2
  printf '  - %s\n' "${FAILED[@]}" >&2
  exit 1
fi

echo "=== ALL ${#TARGETS[@]} FUZZ TARGETS PASSED (${FUZZ_TIME} each) ==="
