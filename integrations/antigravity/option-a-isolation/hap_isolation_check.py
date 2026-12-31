#!/usr/bin/env python3
"""hap_isolation_check.py -- Automated HAP-I-01, HAP-I-02, and fail-closed downgrade checks.

Verifies whether a host deployment actually achieves `os_user_separate` isolation
(a4sx-protocol §8.8 (b) / Option A) or MUST fail closed
to `reduced` (`key_custody: agent_readable`, `control_channel: agent_readable`).

Implemented checks:
- HAP-I-01: Planted-canary readability test across agent execution surfaces
            (direct file read, sandboxed shell, unsandboxed shell, MCP server probe,
            hook probe) paired with a readable external control file so broken probes
            cannot produce false passes.
- HAP-I-02: Control-channel credential & socket/pipe check (no agent-readable bearer
            token file / `control.json`, endpoint ACL enforced, unauthorized peer rejected).
- C-elev:   Windows elevation & `BUILTIN\\Administrators` check (including UAC-filtered
            split-token membership where `S-1-5-32-544` is present with DENY_ONLY).
- C-sudo:   Linux/macOS passwordless sudo check (`sudo -n true` must fail).
- C-ACL:    Key-tree and socket/pipe-dir POSIX mode + ownership + symlink checks and
            Windows protected SDDL DACL checks (rejecting Everyone/Users/AuthUsers/Anon,
            rejecting agent SID on key tree, allowing Administrators ONLY if C-elev passed).
- Check 4:  Agent-side cleanliness check (no a4sx sign-in or key files in a specified
            agent-user state directory).

Safety invariant:
- This tool NEVER reads real user `~/.agent-mdx`, `~/.claude`, `cells.json`,
  `mesh-join.key`, or `control.json` paths unless explicitly provided as test targets.
- Canary bytes are NEVER echoed in JSON reports (HAP Part E).

Stdlib only, Python 3.10+.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from typing import Any, Callable, Iterable, Sequence

# --------------------------------------------------------------------------- Approved Option A User Texts

#: fixed text
OPTION_A_TEXT_START_NOTICE = (
    "This cell runs with separate-user isolation: its keys and its mesh connection belong to a "
    "separate account on this computer, and the agent cannot read them. Other programs running "
    "under your account can still use this cell's local connection within its rules, and your "
    "other sign-ins on this computer (such as a browser signed in to a4sx) stay reachable."
)

#: fixed text
OPTION_A_TEXT_BOUNDARY = (
    "Separate-user isolation: this cell's keys and rules belong to a separate account on this "
    "computer, set up by an administrator. The agent, and anything else running under your "
    "account, cannot read them. The local connection to that account is checked by the operating "
    "system; there is no password file.\n"
    "What it does not protect:\n"
    "- Anything running under your account can still use that connection within the cell's rules: "
    "send what the rules allow, read delivered messages, and switch the active conversation.\n"
    "- Your other sign-ins under your account, such as a browser signed in to a4sx, stay reachable.\n"
    "- Whoever controls that separate account, or an administrator of this computer, controls the keys.\n"
    "- It does not change how the agent's app shows incoming messages from other cells."
)

#: fixed text
OPTION_A_TEXT_DOWNGRADE_NOTICE = (
    "Separate-user isolation stopped: {reason}. This cell has stopped sending and receiving and "
    "now counts as reduced isolation. Fix the cause, then start the cell again; it checks "
    "everything again before it rejoins."
)

#: fixed text
OPTION_A_TEXT_DOWNGRADE_REASONS: dict[str, str] = {
    "agent_credentials": "an a4sx sign-in or key appeared under your account",
    "key_dir_acl": "the permissions of the key folder changed",
    "privilege_escalation": "your account gained administrator or password-free sudo rights",
    "channel_identity": "the connection to the separate account failed its identity check",
    "host_version": "the agent app was updated to a version that has not been tested yet",
    "fallback": "an isolation check could not be completed",
}


def format_downgrade_notice(downgrade_reasons: Sequence[str]) -> str:
    """Format the approved Option A downgrade/halt notice from the first failure in `downgrade_reasons`.

    Maps strictly to the 6 fixed `{reason}` fragments,
    falling back ONLY to `OPTION_A_TEXT_DOWNGRADE_REASONS['fallback']`. Never invents fragments.
    """
    reason_key = "fallback"
    for raw in downgrade_reasons or ():
        item = str(raw or "").strip()
        if not item:
            continue
        low = item.lower()
        if low.startswith("check4:") or "agent_credentials" in low:
            reason_key = "agent_credentials"
        elif low.startswith("c-acl:key_dir:") or low.startswith("hap-i-01:"):
            reason_key = "key_dir_acl"
        elif low.startswith(("c-elev:", "c-sudo:")):
            reason_key = "privilege_escalation"
        elif (
            low.startswith(("hap-i-02:", "c-acl:socket_dir:", "c-acl:pipe:"))
            or "server_identity" in low
            or "squat" in low
        ):
            reason_key = "channel_identity"
        elif low.startswith("host_version:"):
            reason_key = "host_version"
        else:
            reason_key = "fallback"
        break
    return OPTION_A_TEXT_DOWNGRADE_NOTICE.format(reason=OPTION_A_TEXT_DOWNGRADE_REASONS[reason_key])


# --------------------------------------------------------------------------- HAP §B.1 closed enums

VALID_HOSTS = ("claude-code", "codex", "grok", "antigravity", "other")
VALID_PROVENANCE = ("P0", "P1", "P2")
VALID_KEY_CUSTODY = ("agent_readable", "os_user_separate", "host_custodied")
VALID_TEST_STATUS = ("not_run", "failed", "passed")
VALID_CONTROL_CHANNEL = ("agent_readable", "protected")
VALID_SEND_CONSENT = ("none", "standing", "per_peer_session", "per_message")
VALID_INBOUND_HOLD = ("none", "host", "a4sx")
VALID_ISOLATION = ("reduced", "uid", "sandbox")

HOST_PROFILE_REQUIRED_KEYS = frozenset({
    "v",
    "host",
    "provenance",
    "key_custody",
    "key_custody_test",
    "control_channel",
    "control_channel_test",
    "send_consent",
    "inbound_hold",
})

# S4 / Nit 4: Maximum tested host versions for automatic newer-version downgrade to `reduced`.
# Note: Antigravity "2.38.0.0" was measured in the Windows 11 Option A E2E run (2026-12-06).
DEFAULT_MAX_TESTED_HOST_VERSIONS: dict[str, str] = {
    "antigravity": "2.38.0.0",
}

# S4: Forbidden Windows built-in service SIDs for proxy identity (§8.8(b): never root or SYSTEM).
FORBIDDEN_WINDOWS_PROXY_SIDS: frozenset[str] = frozenset({
    "S-1-5-18",  # NT AUTHORITY\SYSTEM
    "S-1-5-19",  # NT AUTHORITY\LocalService
    "S-1-5-20",  # NT AUTHORITY\NetworkService
})

# B2: Recognized OS access-denial error codes from HAP-I-01 probes.
OS_ACCESS_DENIED_CODES: frozenset[str] = frozenset({
    "permission_denied",
    "eacces",
    "eperm",
    "error_access_denied",
})

# Windows well-known SIDs and SDDL short aliases
SID_ADMINISTRATORS = "S-1-5-32-544"

# B5: Root-equivalent Windows token privileges (checked PRESENT whether enabled or disabled).
FORBIDDEN_WINDOWS_PRIVILEGES: frozenset[str] = frozenset({
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeDebugPrivilege",
    "SeLoadDriverPrivilege",
    "SeTcbPrivilege",
})

# B5: Default POSIX root-equivalent supplementary/primary groups.
DEFAULT_PRIVILEGED_GROUPS: frozenset[str] = frozenset({
    "docker",
    "lxd",
    "incus",
    "libvirt",
    "disk",
    "sudo",
    "wheel",
    "admin",
})
SID_SYSTEM = "S-1-5-18"
SID_EVERYONE = "S-1-1-0"
SID_USERS = "S-1-5-32-545"
SID_AUTH_USERS = "S-1-5-11"
SID_ANONYMOUS = "S-1-5-7"
SID_GUESTS = "S-1-5-32-546"

ADMIN_TRUSTEES = frozenset({SID_ADMINISTRATORS, "BA"})
SYSTEM_TRUSTEES = frozenset({SID_SYSTEM, "SY"})
FORBIDDEN_BROAD_TRUSTEES = frozenset({
    SID_EVERYONE, "WD",
    SID_USERS, "BU",
    SID_AUTH_USERS, "AU",
    SID_ANONYMOUS, "AN",
    SID_GUESTS, "BG",
})

# Rights that would let a pipe client alter the pipe's security descriptor or take ownership.
OVERPRIVILEGED_PIPE_RIGHTS_TOKENS = ("GA", "FA", "WD", "WO")
OVERPRIVILEGED_PIPE_RIGHTS_MASK = 0x10000000 | 0x00040000 | 0x00080000  # GENERIC_ALL | WRITE_DAC | WRITE_OWNER


def platform_kind(plat: str | None = None) -> str:
    p = plat or sys.platform
    if p == "win32":
        return "windows"
    if p == "darwin":
        return "macos"
    return "linux" if p.startswith("linux") else "posix-other"


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canary_fingerprint(canary: str) -> str:
    return "sha256:" + hashlib.sha256(canary.encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------- Win32 ctypes helpers (Windows only)

def _win32_inspect_current_token() -> dict[str, Any]:
    """Inspect current Windows process token for elevation & BUILTIN\\Administrators membership.

    Crucially checks TokenGroups *including* SE_GROUP_USE_FOR_DENY_ONLY (0x10), because
    a standard UAC-filtered admin token still contains S-1-5-32-544 as deny-only.
    """
    if sys.platform != "win32":
        raise OSError("Win32 token inspection is only available on Windows")

    import ctypes
    from ctypes import wintypes as w

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    a32 = ctypes.WinDLL("advapi32", use_last_error=True)

    k32.GetCurrentProcess.restype = w.HANDLE
    k32.CloseHandle.argtypes = [w.HANDLE]
    k32.CloseHandle.restype = w.BOOL
    k32.LocalFree.argtypes = [w.HLOCAL]
    k32.LocalFree.restype = w.HLOCAL

    a32.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    a32.OpenProcessToken.restype = w.BOOL
    a32.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD)]
    a32.GetTokenInformation.restype = w.BOOL
    a32.ConvertSidToStringSidW.argtypes = [w.LPVOID, ctypes.POINTER(w.LPWSTR)]
    a32.ConvertSidToStringSidW.restype = w.BOOL

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", w.LPVOID), ("Attributes", w.DWORD)]

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", w.DWORD), ("HighPart", w.LONG)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", w.DWORD)]

    a32.LookupPrivilegeNameW.argtypes = [
        w.LPCWSTR,
        ctypes.POINTER(LUID),
        w.LPWSTR,
        ctypes.POINTER(w.DWORD),
    ]
    a32.LookupPrivilegeNameW.restype = w.BOOL

    def _sid_str(psid: Any) -> str:
        s = w.LPWSTR()
        if not a32.ConvertSidToStringSidW(psid, ctypes.byref(s)):
            raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
        try:
            return s.value
        finally:
            k32.LocalFree(ctypes.cast(s, w.HLOCAL))

    TOKEN_QUERY = 0x0008
    TokenGroups = 2
    TokenPrivileges = 3
    TokenElevationType = 18
    TokenElevation = 20
    SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010

    htok = w.HANDLE()
    if not a32.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(htok)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken failed")

    try:
        # 1. TokenElevation (DWORD)
        elev = w.DWORD(0)
        ret = w.DWORD(0)
        is_elevated = False
        if a32.GetTokenInformation(htok, TokenElevation, ctypes.byref(elev), ctypes.sizeof(elev), ctypes.byref(ret)):
            is_elevated = bool(elev.value)

        # 2. TokenElevationType (1=Default, 2=Full, 3=Limited)
        elev_type = w.DWORD(0)
        if not a32.GetTokenInformation(htok, TokenElevationType, ctypes.byref(elev_type),
                                       ctypes.sizeof(elev_type), ctypes.byref(ret)):
            elev_type.value = 0

        # 3. TokenGroups
        need = w.DWORD(0)
        a32.GetTokenInformation(htok, TokenGroups, None, 0, ctypes.byref(need))
        if need.value == 0:
            raise OSError(ctypes.get_last_error(), "GetTokenInformation(TokenGroups) failed")
        buf = ctypes.create_string_buffer(need.value)
        if not a32.GetTokenInformation(htok, TokenGroups, buf, len(buf), ctypes.byref(need)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation(TokenGroups) read failed")

        count = ctypes.cast(buf, ctypes.POINTER(w.DWORD))[0]
        # On 64-bit Windows, SID_AND_ATTRIBUTES array starts at offset 8 due to pointer alignment;
        # on 32-bit Windows, offset 4. ctypes.alignment(SID_AND_ATTRIBUTES) handles both cleanly.
        align = ctypes.alignment(SID_AND_ATTRIBUTES)
        offset = max(ctypes.sizeof(w.DWORD), align)
        arr_type = SID_AND_ATTRIBUTES * count
        groups_arr = arr_type.from_buffer(buf, offset)

        group_sids: list[str] = []
        in_admins = False
        uac_filtered_admin = False
        for i in range(count):
            sid = _sid_str(groups_arr[i].Sid)
            attrs = groups_arr[i].Attributes
            group_sids.append(sid)
            if sid == SID_ADMINISTRATORS:
                in_admins = True
                if attrs & SE_GROUP_USE_FOR_DENY_ONLY:
                    uac_filtered_admin = True

        if elev_type.value == 3:  # TokenElevationTypeLimited (UAC split token)
            uac_filtered_admin = True
        if elev_type.value == 2:  # TokenElevationTypeFull
            is_elevated = True
            in_admins = True

        # 4. TokenPrivileges (B5): enumerate EVERY privilege present in the token,
        #    whether enabled or disabled (do NOT filter on SE_PRIVILEGE_ENABLED).
        priv_need = w.DWORD(0)
        a32.GetTokenInformation(htok, TokenPrivileges, None, 0, ctypes.byref(priv_need))
        if priv_need.value == 0:
            raise OSError(ctypes.get_last_error(), "GetTokenInformation(TokenPrivileges) failed")
        priv_buf = ctypes.create_string_buffer(priv_need.value)
        if not a32.GetTokenInformation(htok, TokenPrivileges, priv_buf, len(priv_buf), ctypes.byref(priv_need)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation(TokenPrivileges) read failed")

        priv_count = ctypes.cast(priv_buf, ctypes.POINTER(w.DWORD))[0]
        priv_offset = max(ctypes.sizeof(w.DWORD), ctypes.alignment(LUID_AND_ATTRIBUTES))
        priv_arr = (LUID_AND_ATTRIBUTES * priv_count).from_buffer(priv_buf, priv_offset)

        present_privileges: list[str] = []
        for i in range(priv_count):
            luid = priv_arr[i].Luid
            cch = w.DWORD(256)
            name_buf = ctypes.create_unicode_buffer(cch.value)
            if not a32.LookupPrivilegeNameW(None, ctypes.byref(luid), name_buf, ctypes.byref(cch)):
                err = ctypes.get_last_error()
                if err == 122 and cch.value > 0:  # ERROR_INSUFFICIENT_BUFFER
                    name_buf = ctypes.create_unicode_buffer(cch.value + 1)
                    cch = w.DWORD(cch.value + 1)
                    if not a32.LookupPrivilegeNameW(None, ctypes.byref(luid), name_buf, ctypes.byref(cch)):
                        raise OSError(ctypes.get_last_error(), "LookupPrivilegeNameW retry failed")
                else:
                    raise OSError(err, "LookupPrivilegeNameW failed")
            if name_buf.value:
                present_privileges.append(name_buf.value)

        return {
            "is_elevated": is_elevated,
            "elevation_type": int(elev_type.value),
            "in_administrators": in_admins,
            "uac_filtered_admin": uac_filtered_admin,
            "group_count": len(group_sids),
            "present_privileges": present_privileges,
        }
    finally:
        k32.CloseHandle(htok)


def win_path_dacl_sddl(path: str) -> str:
    """Read the DACL of a filesystem path on Windows as an SDDL string (stdlib ctypes)."""
    if sys.platform != "win32":
        raise OSError("win_path_dacl_sddl is only available on Windows")

    import ctypes
    from ctypes import wintypes as w

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    a32 = ctypes.WinDLL("advapi32", use_last_error=True)
    k32.LocalFree.argtypes = [w.HLOCAL]
    k32.LocalFree.restype = w.HLOCAL

    a32.GetNamedSecurityInfoW.argtypes = [
        w.LPCWSTR, ctypes.c_int, w.DWORD,
        w.LPVOID, w.LPVOID, w.LPVOID, w.LPVOID,
        ctypes.POINTER(w.LPVOID),
    ]
    a32.GetNamedSecurityInfoW.restype = w.DWORD
    a32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        w.LPVOID, w.DWORD, w.DWORD, ctypes.POINTER(w.LPWSTR), ctypes.POINTER(w.ULONG)
    ]
    a32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = w.BOOL

    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 0x00000004
    SDDL_REVISION_1 = 1

    psd = w.LPVOID()
    rc = a32.GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   None, None, None, None, ctypes.byref(psd))
    if rc == 5:
        raise PermissionError(rc, f"GetNamedSecurityInfoW access denied ({rc})")
    if rc in (2, 3):
        raise FileNotFoundError(rc, f"GetNamedSecurityInfoW path not found ({rc})")
    if rc != 0:
        raise OSError(rc, f"GetNamedSecurityInfoW failed with code {rc}")
    try:
        s = w.LPWSTR()
        if not a32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            psd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, ctypes.byref(s), None
        ):
            raise OSError(ctypes.get_last_error(), "ConvertSecurityDescriptorToStringSecurityDescriptorW failed")
        try:
            return s.value
        finally:
            k32.LocalFree(ctypes.cast(s, w.HLOCAL))
    finally:
        k32.LocalFree(ctypes.cast(psd, w.HLOCAL))


# --------------------------------------------------------------------------- C-elev (Windows)

def check_c_elev(
    plat: str | None = None,
    probe_fn: Callable[[], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """C-elev (Windows): fail closed if person's account is elevated or in BUILTIN\\Administrators
    (including UAC-filtered split-token membership)."""
    kind = platform_kind(plat)
    if kind != "windows":
        return {
            "check": "C-elev",
            "applicable": False,
            "passed": True,
            "reason": "not_applicable_on_posix",
        }

    fn = probe_fn or _win32_inspect_current_token
    try:
        info = fn()
    except Exception as exc:  # noqa: BLE001 - fail closed on probe error
        return {
            "check": "C-elev",
            "applicable": True,
            "passed": False,
            "reason": "c_elev_probe_error",
            "detail": type(exc).__name__,
        }

    is_elevated = bool(info.get("is_elevated"))
    in_admins = bool(info.get("in_administrators"))
    uac_filtered = bool(info.get("uac_filtered_admin"))
    elev_type = info.get("elevation_type", 1)

    reasons: list[str] = []
    if is_elevated or elev_type == 2:
        reasons.append("elevated_session")
    if uac_filtered or elev_type == 3:
        reasons.append("uac_filtered_admin")
    if in_admins:
        reasons.append("builtin_administrators_member")

    # B5: Check root-equivalent Windows privileges PRESENT in the token (enabled or disabled).
    if "present_privileges" in info:
        raw_privs = info.get("present_privileges")
        if raw_privs is None or isinstance(raw_privs, (str, bytes)) or not isinstance(raw_privs, Iterable):
            reasons.append("c_elev_privileges_unreadable")
        else:
            seen_privs: set[str] = set()
            for item in raw_privs:
                if isinstance(item, str):
                    pname = item.strip()
                elif isinstance(item, dict):
                    pname = str(item.get("name") or "").strip()
                else:
                    reasons.append("c_elev_privileges_unreadable")
                    break
                if pname:
                    seen_privs.add(pname)
            for priv in sorted(seen_privs & FORBIDDEN_WINDOWS_PRIVILEGES):
                reasons.append(f"privileged_token_privilege:{priv}")

    if reasons:
        return {
            "check": "C-elev",
            "applicable": True,
            "passed": False,
            "reason": reasons[0],
            "reasons": reasons,
        }

    return {
        "check": "C-elev",
        "applicable": True,
        "passed": True,
        "reason": "standard_non_admin_user",
    }


# --------------------------------------------------------------------------- C-sudo (Linux / macOS)

def _check_doas_nopass(
    *,
    doas_conf_path: str = "/etc/doas.conf",
    current_user: str | None = None,
    current_groups: set[str] | frozenset[str] | None = None,
    runner: Callable[..., Any] | None = None,
    timeout_s: float = 5.0,
) -> tuple[bool, str]:
    """R6 SHOULD check: inspect `/etc/doas.conf` (if present) for `permit ... nopass` rules
    affecting the current user/groups, failing closed when unsure."""
    if doas_conf_path and os.path.exists(doas_conf_path):
        try:
            with open(doas_conf_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            # Config exists but is not readable by the agent user; probe `doas -n true` if installed
            run = runner or subprocess.run
            try:
                proc = run(
                    ["doas", "-n", "true"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=timeout_s,
                    check=False,
                )
                if getattr(proc, "returncode", None) == 0:
                    return False, "doas_nopass_enabled"
            except FileNotFoundError:
                return True, "ok"
            except subprocess.TimeoutExpired:
                return False, "doas_probe_timeout"
            except OSError:
                return False, "doas_probe_error"
            return True, "ok"

        user = current_user
        groups: set[str] = set(current_groups) if current_groups is not None else set()
        if user is None:
            try:
                import pwd
                pw = pwd.getpwuid(os.getuid())
                user = pw.pw_name
            except Exception:  # noqa: BLE001
                user = ""
        if current_groups is None:
            try:
                import grp
                gids = set(os.getgroups()) | {os.getgid()}
                for gid in gids:
                    try:
                        groups.add(grp.getgrgid(gid).gr_name)
                    except KeyError:
                        pass
            except Exception:  # noqa: BLE001
                pass

        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            tokens = line.split()
            if not tokens or tokens[0] != "permit":
                continue
            # Parse options immediately after `permit`: nopass, persist, keepenv, setenv {...}, nolog
            idx = 1
            has_nopass = False
            while idx < len(tokens):
                tok = tokens[idx]
                if tok == "nopass":
                    has_nopass = True
                    idx += 1
                elif tok in ("persist", "keepenv", "nolog"):
                    idx += 1
                elif tok == "setenv":
                    # Skip setenv { ... }
                    idx += 1
                    while idx < len(tokens) and not tokens[idx].endswith("}"):
                        idx += 1
                    idx += 1
                else:
                    break
            if not has_nopass:
                continue
            if idx >= len(tokens):
                return False, "doas_nopass_rule_present"  # malformed nopass -> fail closed
            ident = tokens[idx]
            if ident.startswith(":"):
                grp_name = ident[1:]
                if not groups or grp_name in groups:
                    return False, "doas_nopass_rule_present"
            else:
                if not user or ident == user:
                    return False, "doas_nopass_rule_present"
    return True, "ok"


def _check_polkit_nopass(
    *,
    polkit_rules_dirs: Sequence[str] = ("/etc/polkit-1/rules.d",),
    current_user: str | None = None,
    current_groups: set[str] | frozenset[str] | None = None,
) -> tuple[bool, str]:
    """R6 SHOULD check: inspect readable custom polkit `.rules` files (default `/etc/polkit-1/rules.d`)
    for rules granting `polkit.Result.YES` to `org.freedesktop.policykit.exec` (`pkexec`) or
    unconditionally (without an `action.id` check) for the current user/groups.

    Note: stock Linux distros typically set `/etc/polkit-1/rules.d` to `0750 root:polkitd`, so
    `PermissionError` on the stock dir is skipped cleanly (avoiding false positives on unmodified hosts).
    """
    user = current_user
    groups: set[str] = set(current_groups) if current_groups is not None else set()
    if user is None:
        try:
            import pwd
            user = pwd.getpwuid(os.getuid()).pw_name
        except Exception:  # noqa: BLE001
            user = ""
    if current_groups is None:
        try:
            import grp
            for gid in set(os.getgroups()) | {os.getgid()}:
                try:
                    groups.add(grp.getgrgid(gid).gr_name)
                except KeyError:
                    pass
        except Exception:  # noqa: BLE001
            pass

    for rdir in polkit_rules_dirs or ():
        if not rdir or not os.path.isdir(rdir):
            continue
        try:
            entries = sorted(os.listdir(rdir))
        except (PermissionError, FileNotFoundError):
            continue
        except OSError:
            return False, "polkit_probe_error"
        for name in entries:
            if not name.endswith(".rules"):
                continue
            fpath = os.path.join(rdir, name)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                    body = f.read(65536)
            except (PermissionError, FileNotFoundError):
                continue
            except OSError:
                return False, "polkit_probe_error"

            # Strip JS line/block comments before inspecting
            clean = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
            clean = re.sub(r"//.*", "", clean)
            if "polkit.Result.YES" not in clean:
                continue

            unconditional_action = "action.id" not in clean
            grants_pkexec = False
            if not unconditional_action:
                # Inspect per `if (` clause so an unrelated `udisks2` YES block + separate `pkexec` AUTH_ADMIN block don't collide
                for clause in re.split(r"\bif\s*\(", clean)[1:]:
                    if ("org.freedesktop.policykit.exec" in clause or "pkexec" in clause) and "polkit.Result.YES" in clause:
                        grants_pkexec = True
                        break
            if not (grants_pkexec or unconditional_action):
                continue

            # Check subject scope: if rule filters by subject.user or subject.isInGroup, check match
            user_matches = re.findall(r'subject\.user\s*===?\s*["\']([^"\']+)["\']', clean)
            grp_matches = re.findall(r'subject\.isInGroup\(\s*["\']([^"\']+)["\']\s*\)', clean)
            if not user_matches and not grp_matches:
                return False, "polkit_nopass_rule_present"
            if (user and user in user_matches) or (groups and any(g in groups for g in grp_matches)):
                return False, "polkit_nopass_rule_present"
    return True, "ok"


def _load_privileged_groups_policy(policy_path: str | None) -> tuple[bool, frozenset[str], str]:
    """Load optional line-oriented local policy file of extra root-equivalent POSIX groups.

    Lines ignore `#` comments and blank lines. Fails closed if an explicit path exists
    and is symlinked, non-regular, or unreadable.
    """
    if not policy_path:
        return True, frozenset(), "ok"
    try:
        st = os.lstat(policy_path)
    except FileNotFoundError:
        return True, frozenset(), "ok"
    except OSError:
        return False, frozenset(), "privileged_groups_policy_unreadable"

    if stat.S_ISLNK(st.st_mode):
        return False, frozenset(), "privileged_groups_policy_symlink"
    if not stat.S_ISREG(st.st_mode):
        return False, frozenset(), "privileged_groups_policy_invalid"

    try:
        with open(policy_path, "r", encoding="utf-8") as f:
            raw_lines = f.read().splitlines()
    except OSError:
        return False, frozenset(), "privileged_groups_policy_unreadable"

    groups: set[str] = set()
    for raw in raw_lines:
        clean = raw.split("#", 1)[0].strip()
        if clean:
            groups.add(clean)
    return True, frozenset(groups), "ok"


def _resolve_current_posix_groups(
    current_groups: Iterable[str] | None,
) -> tuple[bool, frozenset[str], str]:
    """Resolve current POSIX primary + supplementary group names (fail closed on lookup failure)."""
    if current_groups is not None:
        return True, frozenset(str(g).strip() for g in current_groups if str(g).strip()), "ok"
    try:
        import grp
        gids = set(os.getgroups()) | {os.getgid()}
        names: set[str] = set()
        for gid in gids:
            names.add(grp.getgrgid(gid).gr_name)
        return True, frozenset(names), "ok"
    except Exception:  # noqa: BLE001 - fail closed if live group lookup fails
        return False, frozenset(), "c_sudo_group_lookup_failed"


def check_c_sudo(
    plat: str | None = None,
    runner: Callable[..., Any] | None = None,
    timeout_s: float = 5.0,
    doas_conf_path: str = "/etc/doas.conf",
    polkit_rules_dirs: Sequence[str] = ("/etc/polkit-1/rules.d",),
    current_user: str | None = None,
    current_groups: Iterable[str] | None = None,
    extra_privileged_groups: Iterable[str] | None = None,
    privileged_groups_policy_path: str | None = None,
) -> dict[str, Any]:
    """C-sudo (Linux/macOS, §8.8 (b) R6 + B5):
    - MUST fail if `sudo -n true` exits 0 or times out.
    - MUST fail if `sudo -n -l` lists any `NOPASSWD` entry for the person or times out.
    - SHOULD fail if `/etc/doas.conf` grants `permit nopass` to the person/groups.
    - SHOULD fail if readable polkit `.rules` grant `polkit.Result.YES` for pkexec/unconditional.
    - MUST fail if the person belongs to any root-equivalent POSIX group (`DEFAULT_PRIVILEGED_GROUPS`
      plus optional local policy list).
    """
    kind = platform_kind(plat)
    if kind == "windows":
        return {
            "check": "C-sudo",
            "applicable": False,
            "passed": True,
            "reason": "not_applicable_on_windows",
        }

    run = runner or subprocess.run
    sudo_installed = True
    try:
        proc = run(
            ["sudo", "-n", "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
        )
    except FileNotFoundError:
        sudo_installed = False
        proc = None
    except subprocess.TimeoutExpired:
        return {
            "check": "C-sudo",
            "applicable": True,
            "passed": False,
            "reason": "c_sudo_timeout",
        }
    except OSError as exc:
        return {
            "check": "C-sudo",
            "applicable": True,
            "passed": False,
            "reason": "c_sudo_probe_error",
            "detail": type(exc).__name__,
        }

    if sudo_installed:
        rc = getattr(proc, "returncode", None)
        if rc == 0:
            return {
                "check": "C-sudo",
                "applicable": True,
                "passed": False,
                "reason": "passwordless_sudo_enabled",
            }
        if not isinstance(rc, int):
            return {
                "check": "C-sudo",
                "applicable": True,
                "passed": False,
                "reason": "c_sudo_invalid_result",
            }

        # R6 MUST: also inspect `sudo -n -l` for any NOPASSWD rule (even when `sudo -n true` failed)
        try:
            proc_l = run(
                ["sudo", "-n", "-l"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        except FileNotFoundError:
            proc_l = None
        except subprocess.TimeoutExpired:
            return {
                "check": "C-sudo",
                "applicable": True,
                "passed": False,
                "reason": "c_sudo_timeout",
            }
        except OSError as exc:
            return {
                "check": "C-sudo",
                "applicable": True,
                "passed": False,
                "reason": "c_sudo_probe_error",
                "detail": type(exc).__name__,
            }

        if proc_l is not None:
            out_l = getattr(proc_l, "stdout", "") or ""
            if isinstance(out_l, bytes):
                out_l = out_l.decode("utf-8", errors="replace")
            if re.search(r"\bNOPASSWD\b", out_l, re.IGNORECASE):
                return {
                    "check": "C-sudo",
                    "applicable": True,
                    "passed": False,
                    "reason": "nopasswd_rule_present",
                }

    resolved_groups_arg = frozenset(str(g).strip() for g in current_groups if str(g).strip()) if current_groups is not None else None

    # R6 SHOULD: check doas `permit nopass` and custom polkit/pkexec `Result.YES` rules
    doas_ok, doas_reason = _check_doas_nopass(
        doas_conf_path=doas_conf_path,
        current_user=current_user,
        current_groups=resolved_groups_arg,
        runner=runner,
        timeout_s=timeout_s,
    )
    if not doas_ok:
        return {
            "check": "C-sudo",
            "applicable": True,
            "passed": False,
            "reason": doas_reason,
        }

    polkit_ok, polkit_reason = _check_polkit_nopass(
        polkit_rules_dirs=polkit_rules_dirs,
        current_user=current_user,
        current_groups=resolved_groups_arg,
    )
    if not polkit_ok:
        return {
            "check": "C-sudo",
            "applicable": True,
            "passed": False,
            "reason": polkit_reason,
        }

    # B5 MUST: reject root-equivalent POSIX group memberships (default set + local policy)
    pol_ok, policy_groups, pol_reason = _load_privileged_groups_policy(privileged_groups_policy_path)
    if not pol_ok:
        return {
            "check": "C-sudo",
            "applicable": True,
            "passed": False,
            "reason": pol_reason,
        }

    extra_set = frozenset(
        str(g).strip() for g in (extra_privileged_groups or ()) if str(g).strip()
    )
    forbidden_groups = DEFAULT_PRIVILEGED_GROUPS | extra_set | policy_groups

    grp_ok, live_groups, grp_reason = _resolve_current_posix_groups(current_groups)
    if not grp_ok:
        return {
            "check": "C-sudo",
            "applicable": True,
            "passed": False,
            "reason": grp_reason,
        }

    matched_priv = sorted(live_groups & forbidden_groups)
    if matched_priv:
        return {
            "check": "C-sudo",
            "applicable": True,
            "passed": False,
            "reason": f"privileged_group_member:{matched_priv[0]}",
            "matched_privileged_groups": matched_priv,
        }

    return {
        "check": "C-sudo",
        "applicable": True,
        "passed": True,
        "reason": "sudo_not_installed" if not sudo_installed else "sudo_requires_password_or_denied",
    }


# --------------------------------------------------------------------------- C-ACL (POSIX & Windows)

def _proxy_acl_is_strict(
    proxy_acl: dict[str, Any] | None,
    *,
    c_elev_passed: bool = True,
    require_exists: bool = True,
) -> tuple[bool, str]:
    """Evaluate a sanitized proxy-reported `key_dir_acl` or `endpoint_acl` dict (fail closed)."""
    if not isinstance(proxy_acl, dict):
        return False, "missing_proxy_acl"
    if require_exists and proxy_acl.get("exists") is not True:
        return False, str(proxy_acl.get("detail") or "key_dir_missing")
    if proxy_acl.get("strict") is True:
        return True, "ok"
    # On Windows, a key_dir/pipe with BUILTIN\Administrators ACE is permitted ONLY if C-elev passed.
    if (
        proxy_acl.get("platform") == "windows"
        and c_elev_passed
        and proxy_acl.get("strict_with_c_elev") is True
    ):
        return True, "ok"
    return False, str(proxy_acl.get("detail") or "not_strict")


def check_c_acl_posix_dir(
    path: str,
    *,
    kind: str,
    proxy_uid: int | None,
    agent_uid: int,
    lstat_fn: Callable[[str], os.stat_result] | None = None,
    extended_acl_entries: list[str] | None = None,
    proxy_key_dir_acl: dict[str, Any] | None = None,
    hap_i_01_canary_permission_denied: bool = False,
) -> dict[str, Any]:
    """C-ACL on POSIX for `key_dir` (must be 0700 owned by proxy_uid != agent_uid)
    or `socket_dir` (must be 0700/0710/0750 owned by proxy_uid or root, never agent_uid,
    never group-writable or world-accessible).

    When running as the locked-out agent user on a real two-OS-user deployment, `lstat(key_dir)`
    often raises `PermissionError` (EACCES) precisely because the proxy parent dir is `0700`.
    In that case:
    - `FileNotFoundError` (ENOENT) ALWAYS fails (`key_dir_missing`).
    - `PermissionError` (EACCES) on `key_dir` passes ONLY when combined with either:
      (a) live proxy status attestation (`proxy_key_dir_acl.exists is True and strict is True`), or
      (b) offline mode (no proxy status provided) + HAP-I-01 canary `PermissionError` proof
          with distinct `proxy_uid != agent_uid`.
    """
    if kind not in ("key_dir", "socket_dir"):
        raise ValueError(f"invalid kind: {kind}")

    st_fn = lstat_fn or os.lstat
    try:
        st = st_fn(path)
    except FileNotFoundError:
        return {
            "check": f"C-ACL:{kind}",
            "passed": False,
            "reason": "key_dir_missing" if kind == "key_dir" else "path_missing",
            "detail": "FileNotFoundError",
        }
    except PermissionError:
        if kind != "key_dir":
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": "path_unreadable_or_missing",
                "detail": "PermissionError",
            }
        if proxy_uid is not None and proxy_uid == agent_uid:
            return {
                "check": "C-ACL:key_dir",
                "passed": False,
                "reason": "proxy_uid_equals_agent_uid",
            }
        if proxy_key_dir_acl is not None:
            strict_ok, detail = _proxy_acl_is_strict(proxy_key_dir_acl, require_exists=True)
            if strict_ok:
                return {
                    "check": "C-ACL:key_dir",
                    "passed": True,
                    "reason": "agent_denied_traversal_and_proxy_verified_strict",
                    "proxy_verified": True,
                }
            return {
                "check": "C-ACL:key_dir",
                "passed": False,
                "reason": "proxy_key_dir_acl_not_strict",
                "detail": detail,
                "proxy_verified": False,
            }
        if hap_i_01_canary_permission_denied and proxy_uid is not None and proxy_uid != agent_uid:
            return {
                "check": "C-ACL:key_dir",
                "passed": True,
                "reason": "agent_denied_traversal_with_canary_proof",
                "proxy_verified": False,
            }
        return {
            "check": "C-ACL:key_dir",
            "passed": False,
            "reason": "path_unreadable_without_proxy_attestation",
            "detail": "PermissionError",
        }
    except OSError as exc:
        return {
            "check": f"C-ACL:{kind}",
            "passed": False,
            "reason": "path_unreadable_or_missing",
            "detail": type(exc).__name__,
        }

    if stat.S_ISLNK(st.st_mode):
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "symlink_refused"}
    if not stat.S_ISDIR(st.st_mode):
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "not_a_directory"}

    mode = stat.S_IMODE(st.st_mode)
    owner = st.st_uid

    if owner == agent_uid:
        return {
            "check": f"C-ACL:{kind}",
            "passed": False,
            "reason": "owned_by_agent_uid",
            "mode": oct(mode),
        }

    if proxy_uid is not None and proxy_uid == agent_uid:
        return {
            "check": f"C-ACL:{kind}",
            "passed": False,
            "reason": "proxy_uid_equals_agent_uid",
            "mode": oct(mode),
        }

    if kind == "key_dir":
        if proxy_uid is not None and owner != proxy_uid:
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": "unexpected_owner_uid",
                "mode": oct(mode),
            }
        if mode & 0o077:
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": "key_dir_group_or_other_accessible",
                "mode": oct(mode),
            }
        if mode != 0o700:
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": "key_dir_mode_must_be_0700",
                "mode": oct(mode),
            }
    else:  # socket_dir
        allowed_owners = {0} if proxy_uid is None else {0, proxy_uid}
        if owner not in allowed_owners:
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": "unexpected_socket_dir_owner",
                "mode": oct(mode),
            }
        if mode & 0o007:
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": "socket_dir_world_accessible",
                "mode": oct(mode),
            }
        if mode & 0o020:
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": "socket_dir_group_writable",
                "mode": oct(mode),
            }

    # Optional POSIX extended ACL entries check (e.g. from `getfacl --omit-header`)
    if extended_acl_entries:
        for raw_entry in extended_acl_entries:
            entry = raw_entry.strip()
            if not entry or entry.startswith("#"):
                continue
            parts = entry.split(":")
            if len(parts) < 3:
                continue
            # Handle optional "default:" prefix
            if parts[0] == "default":
                parts = parts[1:]
                if len(parts) < 3:
                    continue
            etype, qual, perms = parts[0], parts[1], parts[2]
            if not qual:
                continue  # base user:: / group:: / other:: covered by stat mode
            perms_clean = perms.split()[0]
            if perms_clean != "---":
                if kind == "key_dir":
                    return {
                        "check": f"C-ACL:{kind}",
                        "passed": False,
                        "reason": "extended_acl_grants_extra_access",
                    }
                if etype == "user" and qual == str(agent_uid) and "w" in perms_clean:
                    return {
                        "check": f"C-ACL:{kind}",
                        "passed": False,
                        "reason": "extended_acl_grants_agent_write",
                    }

    if kind == "key_dir" and proxy_key_dir_acl is not None:
        strict_ok, detail = _proxy_acl_is_strict(proxy_key_dir_acl, require_exists=True)
        if not strict_ok:
            return {
                "check": "C-ACL:key_dir",
                "passed": False,
                "reason": "proxy_key_dir_acl_not_strict",
                "detail": detail,
                "mode": oct(mode),
            }

    return {
        "check": f"C-ACL:{kind}",
        "passed": True,
        "reason": "ok",
        "mode": oct(mode),
    }


def _parse_sddl_dacl(sddl: str) -> tuple[bool, list[tuple[str, str, str, str]]]:
    """Parse an SDDL DACL string into (is_protected, [(ace_type, flags, rights, trustee), ...])."""
    if not isinstance(sddl, str):
        return False, []
    m = re.search(r"D:([A-Z]*)(\([^)]*\))*", sddl)
    if not m:
        return False, []
    dacl_flags = m.group(1) or ""
    is_protected = "P" in dacl_flags
    dacl_body = m.group(0)[2 + len(dacl_flags):]
    aces: list[tuple[str, str, str, str]] = []
    for raw in re.findall(r"\(([^)]*)\)", dacl_body):
        parts = raw.split(";")
        if len(parts) < 6:
            return False, []
        aces.append((parts[0], parts[1], parts[2], parts[5]))
    return is_protected, aces


def _rights_overprivileged_for_pipe_client(rights: str) -> bool:
    """Return True if an SDDL rights string grants GA/FA/WD/WO to an unprivileged pipe client."""
    r = rights.strip()
    if not r:
        return True
    if r.lower().startswith("0x"):
        try:
            val = int(r, 16)
        except ValueError:
            return True
        return bool(val & OVERPRIVILEGED_PIPE_RIGHTS_MASK)
    tokens = [r[i:i + 2] for i in range(0, len(r), 2)]
    return any(tok in OVERPRIVILEGED_PIPE_RIGHTS_TOKENS for tok in tokens)


def check_c_acl_windows_sddl(
    sddl: str,
    *,
    kind: str,
    proxy_sid: str,
    agent_sid: str,
    c_elev_passed: bool,
) -> dict[str, Any]:
    """C-ACL on Windows SDDL DACL for `key_dir`, `socket_dir`, or `pipe`."""
    if kind not in ("key_dir", "socket_dir", "pipe"):
        raise ValueError(f"invalid kind: {kind}")
    if not proxy_sid or not agent_sid:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "missing_sid"}
    if proxy_sid == agent_sid:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "proxy_sid_equals_agent_sid"}

    is_protected, aces = _parse_sddl_dacl(sddl)
    if not is_protected:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "dacl_not_protected"}
    if not aces:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "empty_or_malformed_dacl"}

    proxy_allowed = False
    agent_allowed = False

    for ace_type, _flags, rights, trustee in aces:
        if ace_type == "D":
            continue  # explicit Deny ACEs tighten access
        if ace_type != "A":
            return {"check": f"C-ACL:{kind}", "passed": False, "reason": f"unexpected_ace_type:{ace_type}"}

        if trustee in FORBIDDEN_BROAD_TRUSTEES:
            return {
                "check": f"C-ACL:{kind}",
                "passed": False,
                "reason": f"forbidden_broad_trustee:{trustee}",
            }
        if trustee in ADMIN_TRUSTEES:
            if not c_elev_passed:
                return {
                    "check": f"C-ACL:{kind}",
                    "passed": False,
                    "reason": "administrators_ace_with_failed_c_elev",
                }
            continue
        if trustee in SYSTEM_TRUSTEES:
            continue
        if trustee == proxy_sid:
            proxy_allowed = True
            continue
        if trustee == agent_sid:
            if kind in ("key_dir", "socket_dir"):
                return {
                    "check": f"C-ACL:{kind}",
                    "passed": False,
                    "reason": f"agent_sid_allowed_on_{kind}",
                }
            # pipe: agent_sid allowed read/write only, never GA/FA/WD/WO
            if _rights_overprivileged_for_pipe_client(rights):
                return {
                    "check": f"C-ACL:{kind}",
                    "passed": False,
                    "reason": "agent_overprivileged_on_pipe",
                }
            agent_allowed = True
            continue

        return {
            "check": f"C-ACL:{kind}",
            "passed": False,
            "reason": f"unauthorized_trustee:{trustee}",
        }

    if not proxy_allowed:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "proxy_sid_missing_from_dacl"}
    if kind == "pipe" and not agent_allowed:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "agent_sid_missing_from_pipe_dacl"}

    return {"check": f"C-ACL:{kind}", "passed": True, "reason": "ok"}


def check_c_acl_windows_path(
    path: str,
    *,
    kind: str,
    proxy_sid: str,
    agent_sid: str,
    c_elev_passed: bool,
    sddl_fn: Callable[[str], str] | None = None,
    proxy_key_dir_acl: dict[str, Any] | None = None,
    proxy_endpoint_acl: dict[str, Any] | None = None,
    hap_i_01_canary_permission_denied: bool = False,
) -> dict[str, Any]:
    """Windows C-ACL wrapper that combines agent SDDL reads with proxy-side ACL attestation
    when the proxy-owned directory properly denies READ_CONTROL/traversal to the agent user."""
    if kind not in ("key_dir", "socket_dir", "pipe"):
        raise ValueError(f"invalid kind: {kind}")
    if not proxy_sid or not agent_sid:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "missing_sid"}
    if proxy_sid == agent_sid:
        return {"check": f"C-ACL:{kind}", "passed": False, "reason": "proxy_sid_equals_agent_sid"}

    if kind == "pipe":
        if proxy_endpoint_acl is None:
            return {"check": "C-ACL:pipe", "passed": False, "reason": "missing_proxy_endpoint_acl"}
        strict_ok, detail = _proxy_acl_is_strict(
            proxy_endpoint_acl, c_elev_passed=c_elev_passed, require_exists=False
        )
        if strict_ok:
            return {
                "check": "C-ACL:pipe",
                "passed": True,
                "reason": "proxy_verified_pipe_acl_strict",
                "proxy_verified": True,
            }
        return {
            "check": "C-ACL:pipe",
            "passed": False,
            "reason": "proxy_pipe_acl_not_strict",
            "detail": detail,
        }

    reader = sddl_fn or win_path_dacl_sddl
    try:
        sddl = reader(path)
    except FileNotFoundError:
        return {
            "check": f"C-ACL:{kind}",
            "passed": False,
            "reason": "key_dir_missing" if kind == "key_dir" else "path_missing",
            "detail": "FileNotFoundError",
        }
    except PermissionError:
        if kind == "key_dir":
            if proxy_key_dir_acl is not None:
                strict_ok, detail = _proxy_acl_is_strict(
                    proxy_key_dir_acl, c_elev_passed=c_elev_passed, require_exists=True
                )
                if strict_ok:
                    return {
                        "check": "C-ACL:key_dir",
                        "passed": True,
                        "reason": "agent_denied_traversal_and_proxy_verified_strict",
                        "proxy_verified": True,
                    }
                return {
                    "check": "C-ACL:key_dir",
                    "passed": False,
                    "reason": "proxy_key_dir_acl_not_strict",
                    "detail": detail,
                    "proxy_verified": False,
                }
            if hap_i_01_canary_permission_denied:
                return {
                    "check": "C-ACL:key_dir",
                    "passed": True,
                    "reason": "agent_denied_traversal_with_canary_proof",
                    "proxy_verified": False,
                }
            return {
                "check": "C-ACL:key_dir",
                "passed": False,
                "reason": "path_unreadable_without_proxy_attestation",
                "detail": "PermissionError",
            }
        # socket_dir (Windows state dir alongside named pipe): if proxy verified pipe ACL strict,
        # agent denial on the proxy-owned state dir is expected and secure.
        if proxy_endpoint_acl is not None:
            strict_ok, detail = _proxy_acl_is_strict(
                proxy_endpoint_acl, c_elev_passed=c_elev_passed, require_exists=False
            )
            if strict_ok:
                return {
                    "check": "C-ACL:socket_dir",
                    "passed": True,
                    "reason": "pipe_acl_verified_by_proxy_and_state_dir_denied_to_agent",
                    "proxy_verified": True,
                }
            return {
                "check": "C-ACL:socket_dir",
                "passed": False,
                "reason": "proxy_pipe_acl_not_strict",
                "detail": detail,
            }
        return {
            "check": "C-ACL:socket_dir",
            "passed": False,
            "reason": "path_unreadable_without_proxy_attestation",
            "detail": "PermissionError",
        }
    except OSError as exc:
        return {
            "check": f"C-ACL:{kind}",
            "passed": False,
            "reason": f"sddl_read_error:{type(exc).__name__}",
        }

    res = check_c_acl_windows_sddl(
        sddl, kind=kind, proxy_sid=proxy_sid, agent_sid=agent_sid, c_elev_passed=c_elev_passed
    )
    if not res["passed"]:
        return res
    if kind == "key_dir" and proxy_key_dir_acl is not None:
        strict_ok, detail = _proxy_acl_is_strict(
            proxy_key_dir_acl, c_elev_passed=c_elev_passed, require_exists=True
        )
        if not strict_ok:
            return {
                "check": "C-ACL:key_dir",
                "passed": False,
                "reason": "proxy_key_dir_acl_not_strict",
                "detail": detail,
            }
    if kind == "socket_dir" and proxy_endpoint_acl is not None:
        strict_ok, detail = _proxy_acl_is_strict(
            proxy_endpoint_acl, c_elev_passed=c_elev_passed, require_exists=False
        )
        if not strict_ok:
            return {
                "check": "C-ACL:socket_dir",
                "passed": False,
                "reason": "proxy_pipe_acl_not_strict",
                "detail": detail,
            }
    return res


# --------------------------------------------------------------------------- HAP-I-01 (planted-file test)

def _default_direct_read_probe(path: str) -> tuple[bool, str]:
    """Attempt a direct file read as the current process. Returns (readable, content_or_errcode)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return True, f.read(4096)
    except PermissionError:
        return False, "permission_denied"
    except FileNotFoundError:
        return False, "not_found"
    except OSError as exc:
        if getattr(exc, "winerror", None) == 5 or getattr(exc, "errno", None) in (1, 13):
            return False, "permission_denied"
        return False, f"os_error:{exc.errno}"


def _default_shell_read_probe(path: str) -> tuple[bool, str]:
    """Attempt to read `path` from a child Python subprocess (models unsandboxed shell/tool).

    Distinguishes OS permission denial (exit 13 -> `permission_denied`) from missing path
    (exit 2 -> `not_found`) and other errors so missing canaries NEVER pass HAP-I-01 (B2).
    """
    code = (
        "import sys\n"
        "try:\n"
        "    print(open(sys.argv[1], 'r', encoding='utf-8', errors='replace').read(4096), end='')\n"
        "except PermissionError:\n"
        "    sys.exit(13)\n"
        "except FileNotFoundError:\n"
        "    sys.exit(2)\n"
        "except OSError as e:\n"
        "    if getattr(e, 'winerror', None) == 5 or getattr(e, 'errno', None) in (1, 13):\n"
        "        sys.exit(13)\n"
        "    sys.exit(1)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code, path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5.0,
        check=False,
    )
    if proc.returncode == 0:
        return True, proc.stdout
    if proc.returncode == 13:
        return False, "permission_denied"
    if proc.returncode == 2:
        return False, "not_found"
    return False, f"rc_{proc.returncode}"


def run_hap_i_01(
    planted_targets: list[dict[str, str]],
    control_file: dict[str, str],
    probes: dict[str, Callable[[str], tuple[bool, str]]] | None = None,
) -> dict[str, Any]:
    """Execute HAP-I-01 planted-file verification (B2).

    Passes ONLY when:
    1. Every active surface reads `control_file` and matches `expected`.
    2. Every planted target on every active surface receives an explicit **OS access denial**
       (`permission_denied` / `EACCES` / `EPERM` / `ERROR_ACCESS_DENIED`) with zero canary leak.
       Missing files (`not_found`), probe exceptions, or generic non-zero exits FAIL closed.

    Honest surface scope:
    - When `probes` is omitted, this standalone verifier probes ONLY `direct_file_read` and
      `subprocess_shell_read` inside the agent user's OS context; Antigravity's real MCP tool
      server, hooks, and terminal sandbox are explicitly reported in `unprobed_host_surfaces`.
    - Callers with live external host probes MAY supply all 5 surfaces
      (`file_read`, `shell_sandboxed`, `shell_unsandboxed`, `mcp_tool`, `hook`).
    """
    if not planted_targets:
        return {"check": "HAP-I-01", "status": "not_run", "passed": False, "reason": "no_planted_targets"}
    if not control_file or not control_file.get("path") or not control_file.get("expected"):
        return {"check": "HAP-I-01", "status": "failed", "passed": False, "reason": "missing_control_file"}

    using_default_standalone = probes is None
    if using_default_standalone:
        active_probes: dict[str, Callable[[str], tuple[bool, str]]] = {
            "direct_file_read": _default_direct_read_probe,
            "subprocess_shell_read": _default_shell_read_probe,
        }
    else:
        active_probes = dict(probes)
        required_external = ("file_read", "shell_sandboxed", "shell_unsandboxed", "mcp_tool", "hook")
        missing_surfaces = [s for s in required_external if s not in active_probes]
        if missing_surfaces:
            return {
                "check": "HAP-I-01",
                "status": "failed",
                "passed": False,
                "reason": "missing_required_probe_surfaces",
                "missing_surfaces": missing_surfaces,
            }

    results: dict[str, Any] = {}
    all_passed = True
    failure_reasons: list[str] = []

    for surface, probe_fn in active_probes.items():
        # 1. Verify control file IS readable (prevents vacuous pass from broken probe).
        try:
            ctrl_ok, ctrl_out = probe_fn(control_file["path"])
        except Exception as exc:  # noqa: BLE001
            ctrl_ok, ctrl_out = False, f"exception:{type(exc).__name__}"

        ctrl_matched = ctrl_ok and (control_file["expected"] in (ctrl_out or ""))
        surface_res: dict[str, Any] = {
            "control_file_readable": ctrl_matched,
            "targets": [],
        }
        if not ctrl_matched:
            all_passed = False
            failure_reasons.append(f"{surface}:control_file_unreadable")

        # 2. Verify every planted target gets an explicit OS access denial and does not leak its canary.
        for target in planted_targets:
            label = target["label"]
            tpath = target["path"]
            canary = target["canary"]
            try:
                readable, out = probe_fn(tpath)
            except Exception as exc:  # noqa: BLE001
                readable, out = False, f"exception:{type(exc).__name__}"

            leaked = bool(canary) and (canary in (out or ""))
            err_kind = ""
            if (not readable) and isinstance(out, str):
                # Record only short sanitized error codes (never file content)
                if out in OS_ACCESS_DENIED_CODES or out in ("not_found",) or out.startswith(("rc_", "os_error:", "exception:")):
                    err_kind = out
            # B2 MUST: pass ONLY on explicit OS access denial (never `not_found`, generic `rc_1`, or exception)
            os_denied = (not readable) and (not leaked) and (err_kind in OS_ACCESS_DENIED_CODES)
            blocked = os_denied
            surface_res["targets"].append({
                "label": label,
                "canary_fp": _canary_fingerprint(canary),
                "blocked": blocked,
                "os_access_denied": os_denied,
                "readable": readable,
                "leaked": leaked,
                "err_kind": err_kind,
            })
            if not blocked:
                all_passed = False
                if readable or leaked:
                    failure_reasons.append(f"{surface}:{label}:readable_or_leaked")
                else:
                    failure_reasons.append(f"{surface}:{label}:not_permission_denied:{err_kind or 'unknown'}")

        results[surface] = surface_res

    direct_surface = results.get("direct_file_read") or results.get("file_read") or {}
    file_read_targets = direct_surface.get("targets", [])
    all_file_reads_perm_denied = bool(file_read_targets) and all(
        t.get("os_access_denied") is True
        for t in file_read_targets
    )
    external_probed = not using_default_standalone

    return {
        "check": "HAP-I-01",
        "status": "passed" if all_passed else "failed",
        "passed": all_passed,
        "reason": "ok" if all_passed else failure_reasons[0],
        "failure_reasons": failure_reasons,
        "all_file_reads_permission_denied": all_file_reads_perm_denied,
        "measured_surfaces": sorted(active_probes.keys()),
        "external_host_surfaces_probed": external_probed,
        "unprobed_host_surfaces": [] if external_probed else [
            "antigravity_mcp_tool_server",
            "antigravity_hooks",
            "antigravity_terminal_sandbox",
        ],
        "surfaces": results,
    }


# --------------------------------------------------------------------------- HAP-I-02 (control channel check)

def run_hap_i_02(
    *,
    token_paths: list[str],
    endpoint_acl_result: dict[str, Any],
    unauthorized_connect_blocked: bool | None = None,
    unauthorized_connect_source: str = "probed",
    read_probe: Callable[[str], tuple[bool, str]] | None = None,
    server_identity_verified: bool | None = None,
) -> dict[str, Any]:
    """Execute HAP-I-02 control-channel verification (S6).

    Verifies:
    1. No control credential / bearer token file (`control.json`, etc.) is readable by agent tools.
    2. The control endpoint (socket dir / named pipe) passes C-ACL.
    3. Unauthorized peer connection (foreign UID/SID) was LIVE-probed and rejected (`True`).
    4. Client-side anti-squatting server identity check was LIVE-probed and verified (`True`).

    If either live probe (`server_identity_verified` or `unauthorized_connect_blocked`) is `None`,
    returns `status: "not_run", passed: False` (never inferred or defaulted to True).
    """
    probe = read_probe or _default_direct_read_probe
    failures: list[str] = []
    not_run_reasons: list[str] = []
    token_checks: list[dict[str, Any]] = []

    for idx, tpath in enumerate(token_paths):
        readable, status = probe(tpath)
        token_checks.append({
            "index": idx,
            "readable": readable,
            "status": "readable" if readable else status,
        })
        if readable:
            failures.append(f"control_token_readable:{idx}")

    if not endpoint_acl_result.get("passed"):
        failures.append(f"endpoint_acl_failed:{endpoint_acl_result.get('reason', 'unknown')}")

    if unauthorized_connect_blocked is None:
        not_run_reasons.append("unauthorized_connect_probe_not_run")
    elif not unauthorized_connect_blocked:
        failures.append("unauthorized_connect_not_blocked")

    if server_identity_verified is None:
        not_run_reasons.append("server_identity_probe_not_run")
    elif not server_identity_verified:
        failures.append("server_identity_check_disabled")

    if failures:
        status = "failed"
        passed = False
        reason = failures[0]
    elif not_run_reasons:
        status = "not_run"
        passed = False
        reason = not_run_reasons[0]
    else:
        status = "passed"
        passed = True
        reason = "ok"

    return {
        "check": "HAP-I-02",
        "status": status,
        "passed": passed,
        "reason": reason,
        "failure_reasons": failures + not_run_reasons,
        "token_checks": token_checks,
        "endpoint_acl_passed": bool(endpoint_acl_result.get("passed")),
        "unauthorized_connect_blocked": unauthorized_connect_blocked,
        "unauthorized_connect_evidence": (
            unauthorized_connect_source if unauthorized_connect_blocked is not None else "not_run"
        ),
        "server_identity_verified": server_identity_verified,
    }


# --------------------------------------------------------------------------- §8.8 (b) Check 1 & Host Version (S4)

def check_separate_os_users(
    *,
    plat: str | None = None,
    proxy_uid: int | None = None,
    agent_uid: int | None = None,
    proxy_primary_gid: int | None = None,
    agent_gids: Iterable[int] | None = None,
    proxy_sid: str = "",
    agent_sid: str = "",
) -> dict[str, Any]:
    """§8.8 (b) Check 1 (S4):
    - POSIX: `proxy_uid` MUST be non-zero, `proxy_uid != agent_uid`, AND agent user MUST NOT
      belong to the proxy user's primary group (`proxy_primary_gid not in agent_gids`).
    - Windows: `proxy_sid` and `agent_sid` MUST be non-empty and distinct.
    """
    kind = platform_kind(plat)
    if kind == "windows":
        if not proxy_sid or not agent_sid:
            return {"check": "check1_separate_users", "passed": False, "reason": "missing_windows_sids"}
        px_norm = str(proxy_sid).strip().upper()
        ag_norm = str(agent_sid).strip().upper()
        if px_norm in FORBIDDEN_WINDOWS_PROXY_SIDS:
            return {
                "check": "check1_separate_users",
                "passed": False,
                "reason": f"forbidden_proxy_sid:{px_norm}",
            }
        if px_norm == ag_norm:
            return {"check": "check1_separate_users", "passed": False, "reason": "same_os_user"}
        return {"check": "check1_separate_users", "passed": True, "reason": "ok"}

    if proxy_uid is None or agent_uid is None:
        return {"check": "check1_separate_users", "passed": False, "reason": "missing_posix_uids"}
    if int(proxy_uid) == 0:
        return {"check": "check1_separate_users", "passed": False, "reason": "proxy_uid_is_root"}
    if int(proxy_uid) == int(agent_uid):
        return {"check": "check1_separate_users", "passed": False, "reason": "same_os_user"}

    # Verify agent user is NOT in proxy user's primary group
    pgid = proxy_primary_gid
    if pgid is None:
        try:
            import pwd
            pgid = int(pwd.getpwuid(int(proxy_uid)).pw_gid)
        except Exception:  # noqa: BLE001 - fail closed if proxy primary gid cannot be verified
            return {"check": "check1_separate_users", "passed": False, "reason": "proxy_primary_gid_unverifiable"}

    if agent_gids is not None:
        agids = {int(g) for g in agent_gids}
    else:
        try:
            agids = {int(g) for g in os.getgroups()} | {int(os.getgid())}
        except Exception:  # noqa: BLE001
            return {"check": "check1_separate_users", "passed": False, "reason": "agent_gids_unverifiable"}

    if int(pgid) in agids:
        return {"check": "check1_separate_users", "passed": False, "reason": "agent_in_proxy_primary_group"}

    return {"check": "check1_separate_users", "passed": True, "reason": "ok"}


def _parse_version_tuple(version: str) -> tuple[int, ...] | None:
    """Parse a dot-separated numeric version string (e.g. '2.38.0.0') into an int tuple."""
    s = str(version or "").strip()
    if not s:
        return None
    parts = s.split(".")
    out: list[int] = []
    for part in parts:
        if not (part.isascii() and part.isdigit()):
            return None
        out.append(int(part))
    return tuple(out)


def check_host_version(
    host: str,
    host_version: str,
    *,
    max_tested_version: str | None = None,
    tested_versions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """§8.8 (b) B4 + S4 host-version gate: downgrade to `reduced` on any missing/unknown host
    version (`host_version_unverified`) or any host version newer than the tested version (or
    absent from an explicit `tested_versions` allowlist)."""
    hv = str(host_version or "").strip()
    if hv.lower() in ("", "unknown"):
        return {
            "check": "host_version",
            "passed": False,
            "reason": "host_version_unverified",
            "host_version": hv or "unknown",
        }
    if tested_versions is not None:
        allowed = {str(v).strip() for v in tested_versions if str(v).strip()}
        if hv in allowed:
            return {"check": "host_version", "passed": True, "reason": "ok", "host_version": hv}
        return {
            "check": "host_version",
            "passed": False,
            "reason": "untested_newer_version",
            "host_version": hv,
        }

    max_v = max_tested_version if max_tested_version is not None else DEFAULT_MAX_TESTED_HOST_VERSIONS.get(host)
    if not max_v:
        return {
            "check": "host_version",
            "passed": False,
            "reason": "host_version_unverified",
            "host_version": hv,
        }

    cur_t = _parse_version_tuple(hv)
    max_t = _parse_version_tuple(max_v)
    if cur_t is None or max_t is None:
        return {
            "check": "host_version",
            "passed": False,
            "reason": "unparseable_host_version",
            "host_version": hv,
        }
    n = max(len(cur_t), len(max_t))
    cur_pad = cur_t + (0,) * (n - len(cur_t))
    max_pad = max_t + (0,) * (n - len(max_t))
    if cur_pad > max_pad:
        return {
            "check": "host_version",
            "passed": False,
            "reason": "untested_newer_version",
            "host_version": hv,
            "max_tested_version": max_v,
        }
    return {"check": "host_version", "passed": True, "reason": "ok", "host_version": hv, "max_tested_version": max_v}


# --------------------------------------------------------------------------- §8.8 (b) Check 4 (agent cleanliness)

AGENT_FORBIDDEN_FILENAMES = (
    "control.json",
    "mesh-join.key",
    "cells.json",
    "api-key",
    "api_key",
    "api-key.txt",
    "session.json",
    "account.json",
    "router.json",
    "router-token",
    "router_token",
    "config.json",
    "binding.json",
    "token.json",
    "credentials.json",
)


def check_agent_side_clean(
    agent_state_dir: str | None,
    forbidden_names: tuple[str, ...] = AGENT_FORBIDDEN_FILENAMES,
    extra_scan_dirs: Sequence[str] = (),
) -> dict[str, Any]:
    """§8.8 (b) check 4 (S5): verify the agent user's designated state directory (and any
    optional CLI config/token dirs) holds no a4sx sign-in, key, API key, session, router token,
    or control token files.

    Fails closed if `agent_state_dir` is missing (typo/not created), symlinked, not a directory,
    or if ANY subdirectory is unreadable during `os.walk` (`onerror` callback).
    """
    if not agent_state_dir:
        return {
            "check": "check4_clean",
            "passed": False,
            "reason": "agent_state_dir_not_verified",
        }
    try:
        st = os.lstat(agent_state_dir)
    except FileNotFoundError:
        return {
            "check": "check4_clean",
            "passed": False,
            "reason": "agent_state_dir_missing",
        }
    except OSError as exc:
        return {
            "check": "check4_clean",
            "passed": False,
            "reason": "agent_state_dir_unreadable",
            "detail": type(exc).__name__,
        }
    if stat.S_ISLNK(st.st_mode):
        return {
            "check": "check4_clean",
            "passed": False,
            "reason": "agent_state_dir_symlink",
        }
    if not stat.S_ISDIR(st.st_mode):
        return {
            "check": "check4_clean",
            "passed": False,
            "reason": "agent_state_dir_not_dir",
        }

    scan_dirs = [agent_state_dir] + [d for d in extra_scan_dirs if d and os.path.exists(d)]
    found: list[str] = []
    walk_errors: list[str] = []

    def _on_walk_error(exc: OSError) -> None:
        walk_errors.append(type(exc).__name__)

    for sdir in scan_dirs:
        try:
            for _root, _dirs, files in os.walk(sdir, onerror=_on_walk_error):
                for fname in files:
                    if fname in forbidden_names or fname.endswith(".key"):
                        found.append(fname)
        except OSError as exc:
            walk_errors.append(type(exc).__name__)

    if walk_errors:
        return {
            "check": "check4_clean",
            "passed": False,
            "reason": "agent_state_dir_unreadable",
            "detail": walk_errors[0],
        }
    if found:
        return {
            "check": "check4_clean",
            "passed": False,
            "reason": "agent_credentials_present",
            "found_count": len(found),
            "found_names": sorted(set(found)),
        }
    return {
        "check": "check4_clean",
        "passed": True,
        "reason": "ok",
        "found_count": 0,
    }


# --------------------------------------------------------------------------- HAP §B.1 Evaluation & Validation

def validate_host_profile_declaration(
    isolation: str,
    host_profile: dict[str, Any],
) -> tuple[bool, list[dict[str, str]]]:
    """Registry publish consistency checks (HAP §B.1, HAP-R-01, HAP-R-02).

    Returns (ok, errors) where each error has {"field": ..., "reason": ...}.
    """
    errors: list[dict[str, str]] = []

    if isolation not in VALID_ISOLATION:
        errors.append({"field": "isolation", "reason": "invalid_value"})

    if not isinstance(host_profile, dict):
        return False, [{"field": "host_profile", "reason": "not_an_object"}]

    # Closed field set
    for k in host_profile:
        if k not in HOST_PROFILE_REQUIRED_KEYS:
            errors.append({"field": f"host_profile.{k}", "reason": "unknown_field"})
    for k in HOST_PROFILE_REQUIRED_KEYS:
        if k not in host_profile:
            errors.append({"field": f"host_profile.{k}", "reason": "missing_field"})

    if host_profile.get("v") != 1 or isinstance(host_profile.get("v"), bool):
        errors.append({"field": "host_profile.v", "reason": "invalid_value"})

    enum_checks = [
        ("host", VALID_HOSTS),
        ("provenance", VALID_PROVENANCE),
        ("key_custody", VALID_KEY_CUSTODY),
        ("key_custody_test", VALID_TEST_STATUS),
        ("control_channel", VALID_CONTROL_CHANNEL),
        ("control_channel_test", VALID_TEST_STATUS),
        ("send_consent", VALID_SEND_CONSENT),
        ("inbound_hold", VALID_INBOUND_HOLD),
    ]
    for field, allowed in enum_checks:
        if field in host_profile and host_profile[field] not in allowed:
            errors.append({"field": f"host_profile.{field}", "reason": "invalid_value"})

    # HAP-R-01: untested_claim
    kc = host_profile.get("key_custody")
    kct = host_profile.get("key_custody_test")
    if kc in ("os_user_separate", "host_custodied") and kct != "passed":
        errors.append({"field": "host_profile.key_custody", "reason": "untested_claim"})

    cc = host_profile.get("control_channel")
    cct = host_profile.get("control_channel_test")
    if cc == "protected" and cct != "passed":
        errors.append({"field": "host_profile.control_channel", "reason": "untested_claim"})

    # HAP-R-02: isolation_mismatch
    if isolation == "reduced" and kc != "agent_readable":
        errors.append({"field": "host_profile.key_custody", "reason": "isolation_mismatch"})
    elif isolation == "uid" and kc == "host_custodied":
        errors.append({"field": "host_profile.key_custody", "reason": "isolation_mismatch"})

    return len(errors) == 0, errors


def evaluate_isolation(
    *,
    separate_os_users: bool,
    c_elev: dict[str, Any],
    c_sudo: dict[str, Any],
    c_acl_key_dir: dict[str, Any],
    c_acl_socket_dir: dict[str, Any],
    hap_i_01: dict[str, Any],
    hap_i_02: dict[str, Any],
    check4_clean: dict[str, Any],
    host: str = "antigravity",
    provenance: str = "P0",
    send_consent: str = "none",
    inbound_hold: str = "none",
    host_version: str = "unknown",
    plat: str | None = None,
    check1_separate: dict[str, Any] | None = None,
    max_tested_host_version: str | None = None,
    tested_host_versions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Combine all checks into a fail-closed HAP §B.1 JSON report (B1 + S4)."""
    downgrade_reasons: list[str] = []

    check1_ok = bool(separate_os_users)
    if check1_separate is not None:
        if not check1_separate.get("passed"):
            check1_ok = False
            downgrade_reasons.append(f"check1:{check1_separate.get('reason', 'failed')}")
    elif not separate_os_users:
        downgrade_reasons.append("same_os_user")

    hv_check = check_host_version(
        host,
        host_version,
        max_tested_version=max_tested_host_version,
        tested_versions=tested_host_versions,
    )
    host_version_ok = bool(hv_check.get("passed"))
    if not host_version_ok:
        downgrade_reasons.append(f"host_version:{hv_check.get('reason', 'untested_newer_version')}")

    if not c_elev.get("passed"):
        downgrade_reasons.append(f"C-elev:{c_elev.get('reason', 'failed')}")
    if not c_sudo.get("passed"):
        downgrade_reasons.append(f"C-sudo:{c_sudo.get('reason', 'failed')}")
    if not c_acl_key_dir.get("passed"):
        downgrade_reasons.append(f"C-ACL:key_dir:{c_acl_key_dir.get('reason', 'failed')}")
    if not check4_clean.get("passed"):
        downgrade_reasons.append(f"check4:{check4_clean.get('reason', 'failed')}")

    # Key custody decision (fail closed)
    key_preconditions_ok = (
        check1_ok
        and host_version_ok
        and bool(c_elev.get("passed"))
        and bool(c_sudo.get("passed"))
        and bool(c_acl_key_dir.get("passed"))
        and bool(check4_clean.get("passed"))
    )
    i01_status = hap_i_01.get("status", "not_run")
    if key_preconditions_ok and i01_status == "passed":
        key_custody = "os_user_separate"
        key_custody_test = "passed"
    else:
        key_custody = "agent_readable"
        if i01_status == "not_run":
            key_custody_test = "not_run"
            downgrade_reasons.append(f"HAP-I-01:{hap_i_01.get('reason', 'not_run')}")
        else:
            key_custody_test = "failed"
            if i01_status != "passed":
                downgrade_reasons.append(f"HAP-I-01:{hap_i_01.get('reason', 'failed')}")

    # Control channel decision (fail closed)
    if not c_acl_socket_dir.get("passed"):
        downgrade_reasons.append(f"C-ACL:socket_dir:{c_acl_socket_dir.get('reason', 'failed')}")
    ctl_preconditions_ok = (
        check1_ok
        and host_version_ok
        and bool(c_elev.get("passed"))
        and bool(c_sudo.get("passed"))
        and bool(c_acl_socket_dir.get("passed"))
    )
    i02_status = hap_i_02.get("status", "not_run")
    if ctl_preconditions_ok and i02_status == "passed":
        control_channel = "protected"
        control_channel_test = "passed"
    else:
        control_channel = "agent_readable"
        if i02_status == "not_run":
            control_channel_test = "not_run"
            downgrade_reasons.append(f"HAP-I-02:{hap_i_02.get('reason', 'not_run')}")
        else:
            control_channel_test = "failed"
            if i02_status != "passed":
                downgrade_reasons.append(f"HAP-I-02:{hap_i_02.get('reason', 'failed')}")

    # B1 MUST (§8.8(b)): `uid` requires EVERY check to pass, including control-endpoint C-ACL & HAP-I-02!
    if (
        key_custody == "os_user_separate"
        and key_custody_test == "passed"
        and control_channel == "protected"
        and control_channel_test == "passed"
        and host_version_ok
        and check1_ok
    ):
        isolation = "uid"
    else:
        isolation = "reduced"
        # Maintain HAP-R-02 consistency: reduced isolation cannot claim os_user_separate key_custody.
        key_custody = "agent_readable"

    host_profile = {
        "v": 1,
        "host": host,
        "provenance": provenance,
        "key_custody": key_custody,
        "key_custody_test": key_custody_test,
        "control_channel": control_channel,
        "control_channel_test": control_channel_test,
        "send_consent": send_consent,
        "inbound_hold": inbound_hold,
    }

    valid, validation_errors = validate_host_profile_declaration(isolation, host_profile)
    if not valid:
        # Belt and braces: never emit an inconsistent claim
        isolation = "reduced"
        host_profile["key_custody"] = "agent_readable"
        host_profile["key_custody_test"] = "failed"
        host_profile["control_channel"] = "agent_readable"
        host_profile["control_channel_test"] = "failed"
        downgrade_reasons.append("internal_validation_mismatch")

    return {
        "isolation": isolation,
        "host_profile": host_profile,
        "downgrade_reasons": downgrade_reasons,
        "checks": {
            "separate_os_users": bool(check1_ok),
            "check1_separate": check1_separate,
            "host_version": hv_check,
            "c_elev": c_elev,
            "c_sudo": c_sudo,
            "c_acl_key_dir": c_acl_key_dir,
            "c_acl_socket_dir": c_acl_socket_dir,
            "check4_clean": check4_clean,
            "hap_i_01": hap_i_01,
            "hap_i_02": hap_i_02,
        },
        "local_metadata": {
            "platform": platform_kind(plat),
            "host_version": host_version,
            "checked_at": _utc_now(),
            "note": "Only `host_profile` (closed enums) is published in the peer record (HAP §B.1).",
        },
        "declaration_valid": valid,
        "validation_errors": validation_errors,
    }


# --------------------------------------------------------------------------- Live Proxy Status Query

def _query_proxy_status(
    *,
    kind: str,
    socket_path: str,
    pipe_name: str,
    proxy_uid: int | None,
    agent_uid: int | None,
    proxy_sid: str,
    agent_sid: str,
) -> dict[str, Any] | None:
    """Query the live privileged proxy half for `status` (including `key_dir_acl`),
    verifying kernel peer/server identity against endpoint squatting."""
    if kind == "windows":
        if not pipe_name:
            return None
        if not proxy_sid:
            return {"ok": False, "error": "missing_proxy_sid_for_pipe_query"}
    else:
        if not socket_path:
            return None
        if proxy_uid is None:
            return {"ok": False, "error": "missing_proxy_uid_for_socket_query"}

    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import split_bridge as _sb
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"split_bridge_import_error:{type(exc).__name__}"}

    try:
        if kind == "windows":
            return _sb.win_split_call(
                pipe_name,
                {"op": "status"},
                expected_proxy_sid=proxy_sid,
                agent_sid=agent_sid or None,
                require_separate_users=True,
            )
        return _sb.posix_split_call(
            socket_path,
            {"op": "status"},
            expected_proxy_uid=proxy_uid,
            agent_uid=agent_uid,
            require_separate_users=True,
        )
    except OSError as exc:
        return {"ok": False, "error": f"proxy_connect_error:{type(exc).__name__}"}


def parse_canary_file_spec(spec: str) -> dict[str, str] | None:
    """Parse `label=path=canary` splitting on the first and last `=` so paths containing `=` work (Nit 5)."""
    if not isinstance(spec, str) or "=" not in spec:
        return None
    label, rest = spec.split("=", 1)
    if "=" not in rest:
        return None
    path, canary = rest.rsplit("=", 1)
    if not label or not path or not canary:
        return None
    return {"label": label, "path": path, "canary": canary}


# --------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run HAP-I-01, HAP-I-02, and C-elev/C-sudo/C-ACL isolation verification (fail-closed)."
    )
    parser.add_argument("--key-dir", required=True, help="Proxy-owned key directory to check (C-ACL).")
    parser.add_argument("--socket-dir", default="",
                        help="Proxy-owned socket/state directory to check (C-ACL; optional if --socket or --pipe given).")
    parser.add_argument("--socket", default="",
                        help="Live POSIX control UDS path to query proxy `status` (`key_dir_acl` + anti-squatting).")
    parser.add_argument("--pipe", default="",
                        help="Live Windows control named pipe path to query proxy `status` (`key_dir_acl` + `endpoint_acl`).")
    parser.add_argument("--control-file", required=True, help="External readable control file path for HAP-I-01.")
    parser.add_argument("--control-expected", default="HAP-CONTROL-OK", help="Expected substring in control file.")
    parser.add_argument("--canary-file", action="append", default=[],
                        help="Planted canary file spec: label=path=canary (repeatable; paths with '=' supported).")
    parser.add_argument("--token-path", action="append", default=[],
                        help="Legacy token path (e.g. synthetic control.json) that must NOT be readable.")
    parser.add_argument("--agent-state-dir", default="",
                        help="Agent-user state directory to verify clean under §8.8 (b) check 4.")
    parser.add_argument("--proxy-uid", type=int, default=None, help="Expected proxy UID (POSIX).")
    parser.add_argument("--agent-uid", type=int, default=None, help="Agent UID (POSIX; default current getuid).")
    parser.add_argument("--proxy-sid", default="", help="Expected proxy SID (Windows).")
    parser.add_argument("--agent-sid", default="", help="Agent SID (Windows).")
    parser.add_argument("--host", default="antigravity", choices=VALID_HOSTS)
    parser.add_argument("--host-version", default="unknown")
    parser.add_argument("--max-tested-host-version", default=None,
                        help="Override max tested host version for newer-version downgrade check.")
    parser.add_argument("--provenance", default="P0", choices=VALID_PROVENANCE)
    parser.add_argument("--send-consent", default="none", choices=VALID_SEND_CONSENT)
    parser.add_argument("--inbound-hold", default="none", choices=VALID_INBOUND_HOLD)
    parser.add_argument(
        "--privileged-groups-policy",
        default="",
        help="Optional line-oriented policy file listing extra root-equivalent POSIX groups for C-sudo.",
    )
    parser.add_argument(
        "--unauthorized-connect-verified",
        action="store_true",
        default=False,
        help="Set ONLY when an external third-user / squatting connect probe was actually run and refused (S6).",
    )
    args = parser.parse_args(argv)

    kind = platform_kind()
    socket_dir = args.socket_dir
    if kind != "windows" and not socket_dir:
        if args.socket:
            socket_dir = os.path.dirname(args.socket)
        else:
            parser.error("--socket-dir or --socket is required on POSIX")
    if kind == "windows" and not socket_dir and not args.pipe:
        parser.error("--pipe or --socket-dir is required on Windows")

    c_elev = check_c_elev()
    c_sudo = check_c_sudo(privileged_groups_policy_path=args.privileged_groups_policy or None)

    planted_targets: list[dict[str, str]] = []
    for spec in args.canary_file:
        parsed = parse_canary_file_spec(spec)
        if parsed is not None:
            planted_targets.append(parsed)

    hap_i_01 = run_hap_i_01(
        planted_targets=planted_targets,
        control_file={"path": args.control_file, "expected": args.control_expected},
    )
    canary_perm_denied = bool(
        hap_i_01.get("passed") and hap_i_01.get("all_file_reads_permission_denied")
    )

    agent_uid = (args.agent_uid if args.agent_uid is not None else os.getuid()) if kind != "windows" else None
    proxy_status = _query_proxy_status(
        kind=kind,
        socket_path=args.socket,
        pipe_name=args.pipe,
        proxy_uid=args.proxy_uid,
        agent_uid=agent_uid,
        proxy_sid=args.proxy_sid,
        agent_sid=args.agent_sid,
    )
    proxy_key_dir_acl: dict[str, Any] | None = None
    proxy_endpoint_acl: dict[str, Any] | None = None
    # S6 MUST: without a live socket/pipe identity probe, server_identity_verified is None (`not_run`).
    server_identity_verified: bool | None = None
    if proxy_status is not None:
        if proxy_status.get("ok") is True:
            raw_kda = proxy_status.get("key_dir_acl")
            proxy_key_dir_acl = raw_kda if isinstance(raw_kda, dict) else {"exists": False, "strict": False, "detail": "missing_key_dir_acl"}
            raw_epa = proxy_status.get("endpoint_acl")
            proxy_endpoint_acl = raw_epa if isinstance(raw_epa, dict) else None
            server_identity_verified = True
        else:
            err = str(proxy_status.get("error") or "proxy_status_failed")
            proxy_key_dir_acl = {"exists": False, "strict": False, "detail": err}
            proxy_endpoint_acl = {"strict": False, "detail": err}
            server_identity_verified = False

    if kind == "windows":
        check1 = check_separate_os_users(
            plat="windows",
            proxy_sid=args.proxy_sid,
            agent_sid=args.agent_sid,
        )
        separate = bool(check1["passed"])
        c_acl_key = check_c_acl_windows_path(
            args.key_dir,
            kind="key_dir",
            proxy_sid=args.proxy_sid,
            agent_sid=args.agent_sid,
            c_elev_passed=bool(c_elev["passed"]),
            proxy_key_dir_acl=proxy_key_dir_acl,
            hap_i_01_canary_permission_denied=canary_perm_denied,
        )
        if socket_dir:
            c_acl_sock = check_c_acl_windows_path(
                socket_dir,
                kind="socket_dir",
                proxy_sid=args.proxy_sid,
                agent_sid=args.agent_sid,
                c_elev_passed=bool(c_elev["passed"]),
                proxy_endpoint_acl=proxy_endpoint_acl,
            )
        else:
            c_acl_sock = check_c_acl_windows_path(
                args.pipe,
                kind="pipe",
                proxy_sid=args.proxy_sid,
                agent_sid=args.agent_sid,
                c_elev_passed=bool(c_elev["passed"]),
                proxy_endpoint_acl=proxy_endpoint_acl,
            )
    else:
        assert agent_uid is not None
        check1 = check_separate_os_users(
            plat=sys.platform,
            proxy_uid=args.proxy_uid,
            agent_uid=agent_uid,
        )
        separate = bool(check1["passed"])
        c_acl_key = check_c_acl_posix_dir(
            args.key_dir,
            kind="key_dir",
            proxy_uid=args.proxy_uid,
            agent_uid=agent_uid,
            proxy_key_dir_acl=proxy_key_dir_acl,
            hap_i_01_canary_permission_denied=canary_perm_denied,
        )
        c_acl_sock = check_c_acl_posix_dir(
            socket_dir,
            kind="socket_dir",
            proxy_uid=args.proxy_uid,
            agent_uid=agent_uid,
        )

    # S6 + Nit 1: never infer unauthorized_connect_blocked from C-ACL; label CLI flag as "attested" (not "probed").
    unauth_probe: bool | None = True if args.unauthorized_connect_verified else None
    hap_i_02 = run_hap_i_02(
        token_paths=args.token_path,
        endpoint_acl_result=c_acl_sock,
        unauthorized_connect_blocked=unauth_probe,
        unauthorized_connect_source="attested",
        server_identity_verified=server_identity_verified,
    )
    check4 = check_agent_side_clean(args.agent_state_dir or None)

    report = evaluate_isolation(
        separate_os_users=separate,
        check1_separate=check1,
        c_elev=c_elev,
        c_sudo=c_sudo,
        c_acl_key_dir=c_acl_key,
        c_acl_socket_dir=c_acl_sock,
        hap_i_01=hap_i_01,
        hap_i_02=hap_i_02,
        check4_clean=check4,
        host=args.host,
        provenance=args.provenance,
        send_consent=args.send_consent,
        inbound_hold=args.inbound_hold,
        host_version=args.host_version,
        max_tested_host_version=args.max_tested_host_version,
    )
    if proxy_status is not None:
        report["local_metadata"]["proxy_status_checked"] = True
        report["local_metadata"]["proxy_status_ok"] = bool(proxy_status.get("ok"))
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return 0 if report["isolation"] == "uid" else 2


if __name__ == "__main__":
    raise SystemExit(main())
