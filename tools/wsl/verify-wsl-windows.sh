#!/usr/bin/env bash
# Non-destructive runtime verification script for Windows <-> WSL 1/2 compatibility.
# Never modifies live a4sx state, cells, keys, or configs.
set -euo pipefail

DRY_RUN=0
TIMEOUT_S=10
WIN_EXE=""

usage() {
  cat <<'EOF'
Usage: tools/wsl/verify-wsl-windows.sh [--dry-run] [--timeout <secs>] [--win-exe <path>]

Non-destructive checks for a4sx Windows <-> WSL 1/2 compatibility:
  1. WSL detection (osrelease, WSL 1 vs WSL 2)
  2. PATH & binary isolation (Linux a4sx vs /mnt/c/.../a4sx.exe)
  3. Login browser prerequisites (wslview vs explorer.exe + wslpath)
  4. Default state/config directory isolation (not on DrvFs /mnt/<drive>)
  5. DrvFs /mnt/<drive> metadata mount option check (fail-closed expectation)
  6. A4SX_CLI_BIN=/mnt/c/.../a4sx.exe rejection check (non-executing)
  7. systemd --user / auto-start availability
  8. Networking & loopback mode indicators (WSL 1 vs WSL 2 NAT vs mirrored)
  9. Manual two-cell runtime items reminder

Options:
  --dry-run          Print every check that would run without executing probes.
  --timeout <secs>   Per-command timeout in seconds (default: 10).
  --win-exe <path>   Optional Windows a4sx.exe path under /mnt/c/... for path checks only.
  -h, --help         Show this help text.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --timeout)
      if [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ || "$2" -lt 1 ]]; then
        echo "error: --timeout requires a positive integer" >&2
        exit 2
      fi
      TIMEOUT_S="$2"
      shift 2
      ;;
    --win-exe)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: --win-exe requires a path" >&2
        exit 2
      fi
      WIN_EXE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

record() {
  local status="$1"
  local label="$2"
  local detail="$3"
  printf '[%-4s] %s: %s\n' "$status" "$label" "$detail"
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    SKIP) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
  esac
}

run_with_timeout() {
  if command -v timeout >/dev/null 2>&1; then
    timeout "${TIMEOUT_S}" "$@"
  else
    "$@"
  fi
}

echo "=== a4sx WSL <-> Windows Compatibility Check ==="
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "(mode: --dry-run; no system probes executed)"
  record SKIP "1. WSL detection" "would read /proc/sys/kernel/osrelease and /proc/version (match microsoft|wsl)"
  record SKIP "2. PATH & binary isolation" "would inspect 'command -v a4sx' to ensure Linux binary (not /mnt/* or .exe) and run 'a4sx version' (timeout ${TIMEOUT_S}s)"
  record SKIP "3. Login browser prereqs" "would check wslview, or explorer.exe + wslpath on PATH"
  record SKIP "4. State dir isolation" "would check XDG_STATE_HOME / ~/.local/state/a4sx is not under /mnt/<drive>/"
  record SKIP "5. DrvFs metadata option" "would inspect /proc/mounts for all mounted DrvFs drives under /mnt/<drive> (no writes performed)"
  record SKIP "6. A4SX_CLI_BIN .exe reject" "would verify non-Windows validateExeSecurity path check (${WIN_EXE:-/mnt/c/.../a4sx.exe}) without executing .exe"
  record SKIP "7. systemd --user" "would inspect PID 1, XDG_RUNTIME_DIR, and 'systemctl --user show-environment' (timeout ${TIMEOUT_S}s)"
  record SKIP "8. Networking & loopback" "would inspect interface names / default route indicators for WSL 1 vs WSL 2 NAT vs mirrored"
  record SKIP "9. Live two-cell checks" "manual: claim windows+wsl cells, cross-OS send/recv, move cell windows<->wsl, update one side while other runs"
  echo "--- Summary: PASS=${PASS_COUNT} WARN=${WARN_COUNT} FAIL=${FAIL_COUNT} SKIP=${SKIP_COUNT} ---"
  exit 0
fi

# 1. WSL detection & version
OSREL=""
if [[ -r /proc/sys/kernel/osrelease ]]; then
  OSREL="$(cat /proc/sys/kernel/osrelease)"
fi
OSREL_LC="$(printf '%s' "$OSREL" | tr '[:upper:]' '[:lower:]')"
WSL_KIND="non-wsl"
if [[ "$OSREL_LC" == *"microsoft"* || "$OSREL_LC" == *"wsl"* ]]; then
  if [[ "$OSREL_LC" == *"wsl2"* || "$OSREL_LC" == *"microsoft-standard"* ]]; then
    WSL_KIND="wsl2"
  else
    WSL_KIND="wsl1-or-custom"
  fi
  record PASS "1. WSL detection" "detected ${WSL_KIND} (osrelease: ${OSREL})"
else
  record WARN "1. WSL detection" "not detected as WSL (osrelease: ${OSREL:-unreadable})"
fi

# 2. PATH & binary isolation
if A4SX_PATH="$(command -v a4sx 2>/dev/null)"; then
  A4SX_LC="$(printf '%s' "$A4SX_PATH" | tr '[:upper:]' '[:lower:]')"
  if [[ "$A4SX_LC" == *.exe || "$A4SX_LC" == /mnt/[a-z]/* ]]; then
    record FAIL "2. PATH & binary isolation" "'a4sx' resolves to Windows/DrvFs path: ${A4SX_PATH}"
  else
    record PASS "2. PATH & binary isolation" "'a4sx' resolves to Linux path: ${A4SX_PATH}"
    if VER_OUT="$(run_with_timeout "$A4SX_PATH" version 2>&1)"; then
      FIRST_LINE="$(printf '%s' "$VER_OUT" | head -n 1)"
      record PASS "2b. a4sx version" "${FIRST_LINE}"
    else
      record WARN "2b. a4sx version" "exited non-zero (timeout ${TIMEOUT_S}s): $(printf '%s' "$VER_OUT" | head -n 1)"
    fi
  fi
else
  record WARN "2. PATH & binary isolation" "'a4sx' not found on PATH"
fi

# 3. Login browser prerequisites
HAS_WSLVIEW=0
HAS_EXPLORER=0
HAS_WSLPATH=0
command -v wslview >/dev/null 2>&1 && HAS_WSLVIEW=1
command -v explorer.exe >/dev/null 2>&1 && HAS_EXPLORER=1
command -v wslpath >/dev/null 2>&1 && HAS_WSLPATH=1
if [[ "$HAS_WSLVIEW" -eq 1 ]]; then
  record PASS "3. Login browser prereqs" "wslview found on PATH"
elif [[ "$HAS_EXPLORER" -eq 1 && "$HAS_WSLPATH" -eq 1 ]]; then
  record PASS "3. Login browser prereqs" "explorer.exe and wslpath both found on PATH (fallback active)"
else
  record WARN "3. Login browser prereqs" "missing browser bridge (wslview=${HAS_WSLVIEW}, explorer.exe=${HAS_EXPLORER}, wslpath=${HAS_WSLPATH}); expect 'WSL without wslview'"
fi

# 4. Default state/config directory isolation (no file reads!)
STATE_ROOT="${XDG_STATE_HOME:-$HOME/.local/state}"
STATE_A4SX="${STATE_ROOT}/a4sx"
CFG_ROOT="${XDG_CONFIG_HOME:-$HOME/.config}"
CFG_A4SX="${CFG_ROOT}/a4sx"
STATE_A4SX_LC="$(printf '%s' "$STATE_A4SX" | tr '[:upper:]' '[:lower:]')"
CFG_A4SX_LC="$(printf '%s' "$CFG_A4SX" | tr '[:upper:]' '[:lower:]')"
if [[ "$STATE_A4SX_LC" == /mnt/[a-z]/* || "$CFG_A4SX_LC" == /mnt/[a-z]/* ]]; then
  record FAIL "4. State dir isolation" "state/config points onto DrvFs (/mnt/<drive>): state=${STATE_A4SX}, cfg=${CFG_A4SX}"
else
  record PASS "4. State dir isolation" "isolated Linux paths: state=${STATE_A4SX}, cfg=${CFG_A4SX}"
fi

# 5. DrvFs mount options (all mounted DrvFs drives under /mnt/<drive>, not only /mnt/c)
if [[ -r /proc/mounts ]]; then
  DRVFS_FOUND=0
  while IFS= read -r mnt_line; do
    [[ -z "$mnt_line" ]] && continue
    DRVFS_FOUND=$((DRVFS_FOUND + 1))
    mnt_path="$(printf '%s' "$mnt_line" | awk '{print $2}')"
    if printf '%s' "$mnt_line" | awk '{print $4}' | grep -qE '(^|,)metadata(,|$)'; then
      record WARN "5. DrvFs metadata option (${mnt_path})" "${mnt_path} has 'metadata' enabled; do NOT share XDG_STATE_HOME with Windows (flock/LockFileEx do not synchronize across OSes)"
    else
      record PASS "5. DrvFs metadata option (${mnt_path})" "${mnt_path} lacks 'metadata' (default safe fail-closed for accidental shared XDG_STATE_HOME)"
    fi
  done < <(awk '($3 == "drvfs" || ($3 == "9p" && $2 ~ /^\/mnt\/[a-zA-Z]$/)) { print $0 }' /proc/mounts)
  if [[ "$DRVFS_FOUND" -eq 0 ]]; then
    record SKIP "5. DrvFs metadata option" "no DrvFs mounts found under /mnt/<drive>"
  fi
else
  record SKIP "5. DrvFs metadata option" "/proc/mounts unreadable"
fi

# 6. A4SX_CLI_BIN=/mnt/c/.../a4sx.exe rejection check (non-executing)
CHECK_WIN_EXE="${WIN_EXE:-/mnt/c/Users/example/AppData/Local/Programs/a4sx/native/a4sx.exe}"
CHECK_WIN_LC="$(printf '%s' "$CHECK_WIN_EXE" | tr '[:upper:]' '[:lower:]')"
if [[ "$CHECK_WIN_LC" == *.exe ]]; then
  record SKIP "6. A4SX_CLI_BIN .exe reject" "not probed (suffix check only: ${CHECK_WIN_EXE}); verify Go status binary rejects it via validateExeSecurity (run: go test ./ui-spike/status -run TestValidateExeSecurityRejectsExeOnNonWindows)"
else
  record WARN "6. A4SX_CLI_BIN .exe reject" "--win-exe does not end in .exe: ${CHECK_WIN_EXE}"
fi

# 7. systemd --user availability
PID1_COMM=""
if [[ -r /proc/1/comm ]]; then
  PID1_COMM="$(cat /proc/1/comm)"
fi
if [[ "$PID1_COMM" == "systemd" && -n "${XDG_RUNTIME_DIR:-}" && -d "${XDG_RUNTIME_DIR:-}" ]]; then
  if command -v systemctl >/dev/null 2>&1 && run_with_timeout systemctl --user show-environment >/dev/null 2>&1; then
    record PASS "7. systemd --user" "systemd active (PID 1=systemd, XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR})"
  else
    record WARN "7. systemd --user" "PID 1=systemd but 'systemctl --user' unavailable (expect ErrSystemdUnavailable)"
  fi
else
  record WARN "7. systemd --user" "systemd --user not active (PID 1=${PID1_COMM:-unknown}, XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-unset}); expected on WSL 1 or systemd=false (ErrSystemdUnavailable)"
fi

# 8. Networking & loopback indicators
NET_INFO="unknown"
if command -v ip >/dev/null 2>&1; then
  IFACES="$(ip -o -4 addr show 2>/dev/null | awk '{print $2 "=" $4}' | tr '\n' ' ' | sed 's/ *$//')"
  NET_INFO="${IFACES:-none}"
fi
if [[ "$WSL_KIND" == "wsl1-or-custom" ]]; then
  record PASS "8. Networking & loopback" "WSL 1/custom shares loopback with Windows; ephemeral 127.0.0.1:0 + bearer token isolates proxies (ifaces: ${NET_INFO})"
else
  record PASS "8. Networking & loopback" "interfaces: ${NET_INFO} (verify both NAT and mirrored modes if configured)"
fi

# 9. Manual multi-cell checklist reminder
record SKIP "9. Live two-cell checks" "manual: claim windows+wsl cells (verify server os=windows/wsl), send msg both ways, move cell windows<->wsl (verify moved_away.os), update one side while peer stays running"

echo "--- Summary: PASS=${PASS_COUNT} WARN=${WARN_COUNT} FAIL=${FAIL_COUNT} SKIP=${SKIP_COUNT} ---"
if [[ "$FAIL_COUNT" -gt 0 ]]; then
  exit 1
fi
exit 0
