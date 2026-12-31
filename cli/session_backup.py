"""Private, cross-OS session and cell backup/restore helpers for `a4sx`.

Shared on-disk schema (`a4sx.backup/1`) and exact plain-English strings with
the Go CLI (`ipcproxy-go/internal/backup`) and desktop app.

Fixed safety rules:
- Private only (0700 dirs, 0600 files on POSIX; per-user LOCALAPPDATA on Windows).
- Never copies keys, tokens, sign-ins, or invite codes (enforced on save and restore).
- Never overwrites or deletes without asking, and never touches a running chat.
- Handles Windows NTFS locked files (`PermissionError`, errno 13, winerror 5/32) cleanly.
"""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import socket
import stat
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "a4sx.backup/1"
FILE_SUFFIX = ".a4sx-backup.json"
MAX_FILE_BYTES = 64 * 1024 * 1024

# Exact plain-English user-facing strings (shared with the app and Go CLI).
TEXT_PRIVACY_SAVED = (
    "Private to your account. Your a4sx keys and program sign-ins are never included. "
    "We remove keys and tokens we recognise from this copy. Check it before you rely on that."
)
TEXT_PRIVACY_TO_FILE = (
    "Saved to this file on this computer. Your a4sx keys and program sign-ins are never included. "
    "What was written in the chat stays in it, passwords too."
)
TEXT_OVERWRITE_PROMPT = "Already exists: {path}. Overwrite it? [y/N]: "
TEXT_OVERWRITE_REFUSED = (
    "Nothing was overwritten. Pass --yes to replace {path}, or pick a different folder with --dest."
)
TEXT_RUNNING_REFUSED = (
    "That cell is running right now. Bringing back never touches a running chat. "
    "Stop or detach it first, or bring it back with a new name or folder."
)
TEXT_RESTORED_AS_CELL = (
    "Restored as a cell with a fresh identity. Your a4sx keys and program sign-ins are never included; "
    "sign in or attach to reconnect."
)
TEXT_RESTORED_PLAIN = "Restored as plain chat files. Nothing running was touched."
TEXT_PROGRAM_LIMITATION = (
    "Saved the conversation files so you can open them in {label}. "
    "Continuing directly inside {label} is not automatic yet."
)
TEXT_SAFETY_RULE = (
    "Nothing is overwritten or deleted without asking. Bringing back never touches a running chat."
)
TEXT_EMPTY_LIST = "No saved chats or cells yet. Run 'a4sx backup <name-or-file>' to save one."
TEXT_EMPTY_SEARCH = 'No saved chats or cells match "{query}".'
TEXT_FILE_LOCKED = (
    "Could not access {path} because another program is using it right now. "
    "Close that file or try again in a moment."
)
TEXT_DISK_FULL = (
    "Not enough free space on this drive to finish saving, so the incomplete copy was removed "
    "and nothing was changed. Free up some room or pick another drive and try again."
)


class BackupError(Exception):
    """Base error for backup/restore operations."""


class OverwriteRefusedError(BackupError):
    """Raised when a target exists and the user did not approve replacing it."""

    def __init__(self, path: str) -> None:
        super().__init__(TEXT_OVERWRITE_REFUSED.format(path=path))
        self.path = path


class RunningCellError(BackupError):
    """Raised when restoring as a cell while that cell is currently running."""

    def __init__(self) -> None:
        super().__init__(TEXT_RUNNING_REFUSED)


class LockedFileError(BackupError):
    """Raised when an OS file lock (e.g. Windows NTFS errno=13 / winerror=5,32) blocks access."""

    def __init__(self, path: str) -> None:
        super().__init__(TEXT_FILE_LOCKED.format(path=path))
        self.path = path


class DiskFullError(BackupError):
    """Raised when the disk runs out of free space (ENOSPC / Windows ERROR_DISK_FULL)."""

    def __init__(self, path: str = "") -> None:
        super().__init__(TEXT_DISK_FULL)
        self.path = path


_A4SX_SECRET_RE = re.compile(
    r"a4sx_m(?:pc|cc|cl|inv|pt)_[A-Za-z0-9_-]*|a4sx_rt_[A-Za-z0-9_-]*"
    r"|ge_(?:read|emit|admin|tok|reg|sess)_[A-Za-z0-9_-]+"
)
_BEARER_RE = re.compile(r"(?i)\bBearer[ \t]+['\"]?[^\s'\",;}\]\\]+")
_EXTRA_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)\ba4sx_(?:inv|invite|pair|pairing|tok|token|key|sec|secret)_[A-Za-z0-9_-]+\b"),
    re.compile(r"(?i)\bmesh-join-[A-Za-z0-9_-]{8,}\b"),
)
_KV_SECRET_RE = re.compile(
    r"""(?i)\b(invite[_-]?code|pairing[_-]?code|setup[-_]?token|api[_-]?key|access[_-]?token|"""
    r"""refresh[_-]?token|session[_-]?token|auth[_-]?token|client[_-]?secret|password|"""
    r"""a4sx_session|session[_-]?cookie|sign[_-]?in[_-]?cookie|auth[_-]?cookie)"""
    r"""\s*([:=])\s*("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]'"]+)"""
)

_SECRET_BASENAMES = {
    "keys",
    "session",
    "mesh-join.key",
    "credentials.json",
    "auth.json",
    "token",
    "tokens.json",
    ".env",
    "id_rsa",
    "id_ed25519",
}
_SECRET_EXTS = (".key", ".pem", ".p12", ".pfx", ".jks")
_SECRET_KEYWORDS = (
    "invite-code",
    "invite_code",
    "setup-token",
    "setup_token",
    "secret",
    "credential",
)
_WIN_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def is_locked_os_error(exc: OSError) -> bool:
    """Detect Windows/POSIX file lock PermissionError (including Python 3.12 winerror=None, errno=13)."""
    if isinstance(exc, PermissionError):
        return True
    if getattr(exc, "errno", None) == errno.EACCES:
        return True
    if getattr(exc, "winerror", None) in (5, 32):
        return True
    return False


def is_no_space_os_error(exc: OSError) -> bool:
    """Detect disk-full errors across POSIX (ENOSPC) and Windows (ERROR_DISK_FULL/ERROR_HANDLE_DISK_FULL)."""
    if getattr(exc, "errno", None) == errno.ENOSPC:
        return True
    if getattr(exc, "winerror", None) in (39, 112):
        return True
    msg = str(exc).lower()
    return "no space left on device" in msg or "not enough space on the disk" in msg


def scrub_text(text: str) -> tuple[str, int]:
    """Remove keys, tokens, sign-ins, and invite codes from text."""
    if not text:
        return "", 0
    count = 0

    def _repl_redacted(_m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "<redacted>"

    def _repl_removed(_m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[removed]"

    def _repl_kv(m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{m.group(1)}{m.group(2)}[removed]"

    out = _A4SX_SECRET_RE.sub(_repl_redacted, text)
    out = _BEARER_RE.sub(lambda m: _repl_bearer(m), out)
    if out != text and count == 0:
        count += 1
    for pat in _EXTRA_SECRET_PATTERNS:
        out = pat.sub(_repl_removed, out)
    out = _KV_SECRET_RE.sub(_repl_kv, out)
    return out, count


def _repl_bearer(m: re.Match[str]) -> str:
    raw = m.group(0)
    idx = max(raw.rfind(" "), raw.rfind("\t"), raw.rfind("'"), raw.rfind('"')) + 1
    if raw[idx:].startswith("<redacted>"):
        return raw
    return raw[:idx] + "<redacted>"


def _load_session_harnesses():
    """Load `cli/session_harnesses.py` whether imported as a package or run standalone."""
    try:
        from cli import session_harnesses as sh
        return sh
    except ImportError:
        import importlib.util

        if "session_harnesses" in sys.modules:
            return sys.modules["session_harnesses"]
        mod_path = Path(__file__).resolve().with_name("session_harnesses.py")
        spec = importlib.util.spec_from_file_location("session_harnesses", mod_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["session_harnesses"] = mod
        spec.loader.exec_module(mod)
        return mod


def _scrub_file_content(raw_text: str) -> tuple[str, int]:
    """Scrub secrets from text and (when secrets exist in JSON keys) JSON/JSONL records."""
    clean, count = scrub_text(raw_text)
    stripped = clean.strip()
    if not stripped or not stripped.startswith("{"):
        return clean, count

    sh = _load_session_harnesses()
    # Try single JSON object first (e.g., OpenCode export).
    try:
        whole = json.loads(stripped)
    except (ValueError, RecursionError):
        whole = None
    if isinstance(whole, dict):
        scrubbed_obj, n_json = sh._scrub_json_obj(whole)
        if n_json > 0:
            if "\n" in stripped:
                return json.dumps(scrubbed_obj, indent=2) + "\n", count + n_json
            return json.dumps(scrubbed_obj) + "\n", count + n_json
        return clean, count

    # Try JSONL objects (Claude Code, Codex, Grok, Antigravity).
    parsed_lines: list[dict[str, Any]] = []
    lines, rest = clean.rstrip().split("\n"), ""
    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            if parsed_lines and lineno == len(lines):
                rest = raw_line   # the chat is saved while its program is writing this line
                break
            return clean, count
        if not isinstance(obj, dict):
            return clean, count
        parsed_lines.append(obj)
    if not parsed_lines:
        return clean, count

    scrubbed_lines: list[dict[str, Any]] = []
    n_jsonl = 0
    for obj in parsed_lines:
        sobj, cnt = sh._scrub_json_obj(obj)
        scrubbed_lines.append(sobj)
        n_jsonl += cnt
    if n_jsonl > 0:
        return "".join(json.dumps(r) + "\n" for r in scrubbed_lines) + rest, count + n_jsonl
    return clean, count


def is_secret_filename(name: str) -> bool:
    base = Path(name.replace("\\", "/")).name.lower()
    if base in _SECRET_BASENAMES:
        return True
    if any(base.endswith(ext) for ext in _SECRET_EXTS):
        return True
    if any(kw in base for kw in _SECRET_KEYWORDS):
        return True
    return False


def state_a4sx_dir() -> Path:
    """Resolve <state>/a4sx identically across Linux, macOS, and Windows."""
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg:
        return Path(xdg) / "a4sx"
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "").strip()
        if local:
            return Path(local) / "a4sx"
        return Path.home() / "AppData" / "Local" / "a4sx"
    return Path.home() / ".local" / "state" / "a4sx"


def store_dir(state_root: Path | str | None = None) -> Path:
    root = Path(state_root) if state_root is not None else state_a4sx_dir()
    return root / "backups"


def safe_file_stem(s: str) -> str:
    s = s.strip()
    chars: list[str] = []
    for ch in s:
        o = ord(ch)
        if o < 32 or o == 127:
            continue
        if ch in '<>:"/\\|?*' or ch.isspace():
            chars.append("-")
        else:
            chars.append(ch)
    out = "".join(chars).strip(". -")
    if not out:
        return "backup"
    upper = out.upper().split(".", 1)[0]
    if upper in _WIN_RESERVED:
        out = "_" + out
    out = out[:64].rstrip(". -")
    return out or "backup"


def validate_rel_path(rel: str) -> str:
    if not rel:
        raise BackupError("empty relative path")
    if "\x00" in rel:
        raise BackupError("invalid NUL byte in path")
    if rel.startswith("/") or rel.startswith("\\"):
        raise BackupError(f"absolute path not allowed: {rel!r}")
    if len(rel) >= 2 and rel[0].isalpha() and rel[1] == ":":
        raise BackupError(f"drive path not allowed: {rel!r}")
    norm = rel.replace("\\", "/")
    clean_parts: list[str] = []
    for part in norm.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise BackupError(f"parent directory traversal not allowed: {rel!r}")
        if any(c in part for c in '<>:"|?*'):
            raise BackupError(f"invalid filename character in {rel!r}")
        if part.upper().split(".", 1)[0] in _WIN_RESERVED:
            raise BackupError(f"reserved Windows filename not allowed: {rel!r}")
        if is_secret_filename(part):
            raise BackupError(f"secret file not allowed in backup: {rel!r}")
        clean_parts.append(part)
    if not clean_parts:
        raise BackupError("empty relative path")
    joined = "/".join(clean_parts)
    if is_secret_filename(joined):
        raise BackupError(f"secret file not allowed in backup: {rel!r}")
    return joined


def normalize_program(raw: str | None) -> tuple[str, str]:
    k = (raw or "").strip().lower()
    mapping = {
        "claude": ("claude-code", "Claude Code"),
        "claude-code": ("claude-code", "Claude Code"),
        "claude code": ("claude-code", "Claude Code"),
        "claude_code": ("claude-code", "Claude Code"),
        "claudecode": ("claude-code", "Claude Code"),
        "cc": ("claude-code", "Claude Code"),
        "codex": ("codex-cli", "Codex"),
        "codex-cli": ("codex-cli", "Codex"),
        "codex_cli": ("codex-cli", "Codex"),
        "codex-desktop": ("codex-cli", "Codex"),
        "openai-codex": ("codex-cli", "Codex"),
        "openai codex": ("codex-cli", "Codex"),
        "opencode": ("opencode", "OpenCode"),
        "open-code": ("opencode", "OpenCode"),
        "open code": ("opencode", "OpenCode"),
        "open_code": ("opencode", "OpenCode"),
        "grok": ("grok-build", "Grok"),
        "grok-build": ("grok-build", "Grok"),
        "grok_build": ("grok-build", "Grok"),
        "antigravity": ("antigravity", "Antigravity"),
        "agy": ("antigravity", "Antigravity"),
        "antigravity-desktop": ("antigravity", "Antigravity"),
        "": ("unknown", "Chat"),
        "unknown": ("unknown", "Chat"),
    }
    return mapping.get(k, (k, (raw or "").strip()))


def detect_program_from_path(path: str | Path) -> tuple[str, str]:
    low = str(path).replace("\\", "/").lower()
    if "/.claude/" in low or "claude-code" in low:
        return normalize_program("claude-code")
    if "/.codex/" in low or "/codex/" in low:
        return normalize_program("codex-cli")
    if "/opencode/" in low or "/.opencode/" in low:
        return normalize_program("opencode")
    if "/.grok/" in low or "/grok/" in low:
        return normalize_program("grok-build")
    if "/antigravity/" in low or "/.gemini/" in low:
        return normalize_program("antigravity")
    return normalize_program("")


def human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024.0:.1f} KB"
    return f"{n / (1024.0 * 1024.0):.1f} MB"


def _sync_dir(dir_path: Path) -> None:
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dfd = os.open(str(dir_path), flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        try:
            os.close(dfd)
        except OSError:
            pass


def _is_root_system_symlink(cur: Path) -> bool:
    if os.name == "nt":
        return False
    return str(cur.parent) == "/" and cur.name in ("tmp", "var", "etc", "run")


def _check_no_symlink_ancestors(path: Path, stop_at: Path | None = None) -> None:
    raw = str(path)
    if "\x00" in raw:
        raise BackupError("invalid NUL byte in path")
    cur = Path(os.path.abspath(raw))
    stop = Path(os.path.abspath(str(stop_at))) if stop_at is not None else None
    while True:
        if not _is_root_system_symlink(cur):
            if os.path.islink(cur):
                raise BackupError(f"refusing symlink path component: {cur.name!r}")
        if stop is not None and cur == stop:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _read_safe_regular_bytes(path: Path, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Open and read `path` without following symlinks, refusing symlinked parents,
    non-regular files, and hardlinks (st_nlink > 1)."""
    _check_no_symlink_ancestors(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise BackupError(f"refusing symlink source: {path.name!r}") from exc
        if is_locked_os_error(exc):
            raise LockedFileError(str(path)) from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(f"refusing non-regular file: {path.name!r}")
        if st.st_nlink > 1:
            raise BackupError(f"refusing hardlinked file: {path.name!r} (nlink={st.st_nlink})")
        if max_bytes > 0 and st.st_size > max_bytes:
            raise BackupError(
                f"{str(path)!r} is too large for a single snapshot (limit {max_bytes // (1024 * 1024)} MB)"
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1 if max_bytes > 0 else -1)
        if max_bytes > 0 and len(data) > max_bytes:
            raise BackupError(
                f"{str(path)!r} is too large for a single snapshot (limit {max_bytes // (1024 * 1024)} MB)"
            )
        return data
    except OSError as exc:
        if is_locked_os_error(exc):
            raise LockedFileError(str(path)) from exc
        raise
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_private_atomic(path: Path, data: bytes) -> None:
    _check_no_symlink_ancestors(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        if is_no_space_os_error(exc):
            raise DiskFullError(str(path)) from exc
        raise
    if os.name != "nt":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".a4sx-backup-", suffix=".tmp", dir=str(path.parent))
    except OSError as exc:
        if is_no_space_os_error(exc):
            raise DiskFullError(str(path)) from exc
        raise
    tmp_path = Path(tmp_name)
    fd_owned = True
    try:
        if os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        fh = os.fdopen(fd, "wb")
        fd_owned = False
        with fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.replace(tmp_path, path)
        except OSError as exc:
            if is_locked_os_error(exc):
                raise LockedFileError(str(path)) from exc
            if is_no_space_os_error(exc):
                raise DiskFullError(str(path)) from exc
            raise
        _sync_dir(path.parent)
    except OSError as exc:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        if is_no_space_os_error(exc):
            raise DiskFullError(str(path)) from exc
        raise
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def default_restore_dir(state_root: Path, name: str, snap_id: str) -> Path:
    stem = safe_file_stem(name) or "restored"
    short_id = safe_file_stem(snap_id)[-16:]
    folder = f"{stem}-{short_id}" if short_id else stem
    return state_root / "restored" / folder


@dataclass
class CellInput:
    name: str
    mesh_id: str = ""
    mesh_name: str = ""
    program: str = "claude-code"
    wake: str = "unset"
    slow_down_replies: bool = True
    autostart: bool = False
    follow: bool = False
    rules_json: str = ""
    transcript_path: str = ""


def create_backup(
    *,
    store_root: Path,
    source_file: str | Path | None = None,
    cell: CellInput | None = None,
    name: str = "",
    to_file: str | Path | None = None,
    program: str = "",
    computer: str = "",
    overwrite_ok: bool = False,
    confirm: Callable[[str], bool] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    host = computer or socket.gethostname() or "this-computer"
    kind = "cell" if cell is not None else "chat"
    prog_id, prog_label = normalize_program(program)
    if prog_id == "unknown" and cell is not None and cell.program:
        prog_id, prog_label = normalize_program(cell.program)
    if prog_id == "unknown" and source_file:
        prog_id, prog_label = detect_program_from_path(source_file)

    snap_name = name.strip()
    if not snap_name and cell is not None:
        snap_name = cell.name
    if not snap_name and source_file:
        snap_name = Path(source_file).stem
    if not snap_name:
        snap_name = "saved-chat"

    total_stripped = 0
    files: list[dict[str, Any]] = []

    sh = _load_session_harnesses()

    def _add_file(src_raw: str | Path) -> None:
        nonlocal total_stripped, prog_id, prog_label
        src = Path(src_raw)
        _check_no_symlink_ancestors(src)
        if src.is_dir():
            grok_log = src / sh.GROK_SESSION_LOG
            _check_no_symlink_ancestors(grok_log)
            if grok_log.is_file():
                src = grok_log
                if prog_id == "unknown":
                    prog_id, prog_label = normalize_program("grok-build")
            else:
                raise BackupError(f"{str(src)!r} is a folder; pass a chat file or cell name")
        if is_secret_filename(src.name):
            raise BackupError(
                f"cannot back up {src.name!r}: your a4sx keys and program sign-ins are never included"
            )
        if prog_id == "grok-build" and src.name in sh.GROK_FORBIDDEN_SIDECARS:
            raise BackupError(sh.USER_FACING_STRINGS["grok_sidecar_refused"])
        if not os.path.lexists(src):
            raise BackupError(f"file not found: {src}")
        raw_bytes = _read_safe_regular_bytes(src, max_bytes=MAX_FILE_BYTES)
        if raw_bytes.startswith(sh.SQLITE_MAGIC):
            raise BackupError(sh.USER_FACING_STRINGS["opencode_sqlite_refused"])
        if prog_id == "unknown":
            detected = sh.detect_harness_from_bytes(raw_bytes, filename=src.name)
            if detected:
                prog_id, prog_label = normalize_program(detected)
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        clean, n = _scrub_file_content(raw_text)
        total_stripped += n
        rel = safe_file_stem(src.stem) + src.suffix
        try:
            rel = validate_rel_path(rel)
        except BackupError:
            rel = "chat.jsonl"
        files.append({"rel_path": rel, "content": clean, "size": len(clean.encode("utf-8"))})

    if source_file:
        _add_file(source_file)

    cell_meta: dict[str, Any] | None = None
    if cell is not None:
        rules_clean, n = scrub_text(cell.rules_json)
        total_stripped += n
        cell_meta = {
            "name": cell.name,
            "mesh_id": cell.mesh_id,
            "mesh_name": cell.mesh_name,
            "wake": cell.wake,
            "slow_down_replies": bool(cell.slow_down_replies),
            "autostart": bool(cell.autostart),
            "follow": bool(cell.follow),
            "rules_json": rules_clean,
        }
        if cell.transcript_path and not source_file:
            _add_file(cell.transcript_path)

    snap_id = f"{now_dt.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}"
    size_bytes = sum(f["size"] for f in files) + (
        len(cell_meta["rules_json"].encode("utf-8")) if cell_meta else 0
    )

    snap: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "id": snap_id,
        "name": snap_name,
        "kind": kind,
        "program": prog_id,
        "program_label": prog_label,
        "created_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "computer": host,
        "os": "windows" if os.name == "nt" else sys.platform,
        "private_only": True,
        "keys_copied": False,
        "secrets_stripped": total_stripped,
        "files": files,
        "size_bytes": size_bytes,
    }
    if cell_meta is not None:
        snap["cell"] = cell_meta

    payload = (json.dumps(snap, indent=2) + "\n").encode("utf-8")
    if snap["size_bytes"] == 0:
        snap["size_bytes"] = len(payload)
        payload = (json.dumps(snap, indent=2) + "\n").encode("utf-8")

    if to_file:
        dest = Path(to_file)
        _check_no_symlink_ancestors(dest)
        privacy = TEXT_PRIVACY_TO_FILE
        if os.path.lexists(dest) and not overwrite_ok:
            if confirm is None or not confirm(str(dest)):
                raise OverwriteRefusedError(str(dest))
    else:
        _check_no_symlink_ancestors(store_root)
        dest = store_root / f"{snap_id}{FILE_SUFFIX}"
        privacy = TEXT_PRIVACY_SAVED

    _write_private_atomic(dest, payload)
    return {"snapshot": snap, "path": str(dest), "privacy": privacy}


def _sibling_catalog_path(store_root: Path) -> Path | None:
    if store_root.name.lower() != "backups":
        return None
    return store_root.parent / "saved-sessions" / "catalog.json"


def _read_sibling_catalog_items(store_root: Path) -> tuple[list[dict[str, Any]], Path | None]:
    cat_path = _sibling_catalog_path(store_root)
    if cat_path is None:
        return [], None
    for cand in (cat_path, cat_path.with_name("catalog.json.bak")):
        for attempt in range(3):
            if not os.path.lexists(cand):
                break
            try:
                raw_bytes = _read_safe_regular_bytes(cand, max_bytes=MAX_FILE_BYTES)
                doc = json.loads(raw_bytes.decode("utf-8"))
            except BackupError:
                break
            except (OSError, ValueError):
                if attempt < 2:
                    time.sleep(0.015)
                    continue
                break
            if isinstance(doc, dict) and isinstance(doc.get("items"), list):
                return [it for it in doc["items"] if isinstance(it, dict)], cat_path
            break
    return [], None


def list_backups(store_root: Path, search: str = "") -> list[dict[str, Any]]:
    q = search.strip().lower()
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    if os.path.lexists(store_root):
        _check_no_symlink_ancestors(store_root)
        for p in store_root.iterdir():
            if p.is_symlink() or not p.is_file() or not p.name.endswith(FILE_SUFFIX):
                continue
            try:
                raw_bytes = _read_safe_regular_bytes(p, max_bytes=MAX_FILE_BYTES + (2 * 1024 * 1024))
                raw = raw_bytes.decode("utf-8")
                snap = json.loads(raw)
            except Exception:
                continue
            if not isinstance(snap, dict) or snap.get("schema") != SCHEMA_VERSION:
                continue
            snap_id = str(snap.get("id", "")).strip()
            if snap_id:
                if snap_id in seen:
                    continue
                seen.add(snap_id)
            if q:
                hay = " ".join(
                    str(snap.get(k, ""))
                    for k in ("id", "name", "kind", "program", "program_label", "computer")
                ).lower()
                cell = snap.get("cell")
                if isinstance(cell, dict):
                    hay += f" {cell.get('mesh_name', '')} {cell.get('mesh_id', '')}".lower()
                if q not in hay:
                    continue
            out.append(
                {
                    "id": snap_id,
                    "name": snap.get("name", ""),
                    "kind": snap.get("kind", "chat"),
                    "program": snap.get("program", "unknown"),
                    "program_label": snap.get("program_label", "Chat"),
                    "created_at": snap.get("created_at", ""),
                    "size_bytes": int(snap.get("size_bytes") or len(raw.encode("utf-8"))),
                    "computer": snap.get("computer", ""),
                    "path": str(p),
                }
            )

    cat_items, cat_path = _read_sibling_catalog_items(store_root)
    for it in cat_items:
        item_id = str(it.get("id", "")).strip()
        if not item_id or item_id in seen:
            continue
        seen.add(item_id)
        kind = "cell" if str(it.get("kind", "")).strip().lower() == "cell" else "chat"
        prog_id, prog_label = normalize_program(str(it.get("program", "")))
        name = str(it.get("name", ""))
        computer = str(it.get("computer_name", ""))
        if q:
            hay = " ".join((item_id, name, kind, prog_id, prog_label, computer)).lower()
            if q not in hay:
                continue
        snap_path = str(it.get("snapshot_path", "")).strip() or (str(cat_path) if cat_path else "")
        out.append(
            {
                "id": item_id,
                "name": name,
                "kind": kind,
                "program": prog_id,
                "program_label": prog_label,
                "created_at": str(it.get("saved_at", "")),
                "size_bytes": int(it.get("size_bytes") or 0),
                "computer": computer,
                "path": snap_path,
            }
        )

    out.sort(key=lambda r: (r["created_at"], r["id"]), reverse=True)
    return out


def _load_summary(store_root: Path, item: dict[str, Any]) -> tuple[dict[str, Any], Path]:
    p = Path(item["path"])
    if p.name.endswith(FILE_SUFFIX):
        return _load_file(p)
    return _load_from_sibling_catalog(store_root, item["id"])


def _load_from_sibling_catalog(store_root: Path, item_id: str) -> tuple[dict[str, Any], Path]:
    cat_items, cat_path = _read_sibling_catalog_items(store_root)
    for it in cat_items:
        if str(it.get("id", "")).strip() != item_id:
            continue
        if it.get("encrypted"):
            raise BackupError(f"saved backup {item_id!r} is encrypted; unlock it in the app first")
        kind = "cell" if str(it.get("kind", "")).strip().lower() == "cell" else "chat"
        prog_id, prog_label = normalize_program(str(it.get("program", "")))
        files: list[dict[str, Any]] = []
        total_stripped = 0
        snap_path_str = str(it.get("snapshot_path", "")).strip()
        snap_path = Path(snap_path_str) if snap_path_str else None
        if snap_path and os.path.lexists(snap_path) and not is_secret_filename(snap_path.name):
            try:
                raw_bytes = _read_safe_regular_bytes(snap_path, max_bytes=MAX_FILE_BYTES)
            except (BackupError, FileNotFoundError):
                raw_bytes = None
            if raw_bytes is not None:
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                clean, n = scrub_text(raw_text)
                total_stripped += n
                rel = safe_file_stem(snap_path.stem) + snap_path.suffix
                try:
                    rel = validate_rel_path(rel)
                except BackupError:
                    rel = "chat.jsonl"
                files.append({"rel_path": rel, "content": clean, "size": len(clean.encode("utf-8"))})
        snap: dict[str, Any] = {
            "schema": SCHEMA_VERSION,
            "id": item_id,
            "name": str(it.get("name", "")),
            "kind": kind,
            "program": prog_id,
            "program_label": prog_label,
            "created_at": str(it.get("saved_at", "")),
            "computer": str(it.get("computer_name", "")),
            "os": "windows" if os.name == "nt" else sys.platform,
            "private_only": True,
            "keys_copied": False,
            "secrets_stripped": total_stripped,
            "files": files,
            "size_bytes": int(it.get("size_bytes") or 0),
        }
        if kind == "cell":
            snap["cell"] = {"name": str(it.get("name", ""))}
        return snap, snap_path or (cat_path or store_root)
    raise BackupError(f"no saved backup found for {item_id!r}; run 'a4sx backups' to see what is saved")


def load_backup(store_root: Path, id_or_file: str) -> tuple[dict[str, Any], Path]:
    key = id_or_file.strip()
    if not key:
        raise BackupError("give a saved backup ID, name, or file path")
    cand = Path(key)
    if os.path.lexists(cand) and not cand.is_dir():
        return _load_file(cand)
    items = list_backups(store_root)
    prefix_matches: list[dict[str, Any]] = []
    name_matches: list[dict[str, Any]] = []
    for it in items:
        if it["id"] == key:
            return _load_summary(store_root, it)
        if it["id"].startswith(key):
            prefix_matches.append(it)
        if it["name"].lower() == key.lower():
            name_matches.append(it)
    if len(prefix_matches) == 1:
        return _load_summary(store_root, prefix_matches[0])
    if len(prefix_matches) > 1:
        raise BackupError(
            f"more than one saved backup starts with {key!r}; pass the full ID from 'a4sx backups'"
        )
    if name_matches:
        return _load_summary(store_root, name_matches[0])
    raise BackupError(f"no saved backup found for {key!r}; run 'a4sx backups' to see what is saved")


def _load_file(path: Path) -> tuple[dict[str, Any], Path]:
    raw_bytes = _read_safe_regular_bytes(path, max_bytes=MAX_FILE_BYTES + (2 * 1024 * 1024))
    try:
        snap = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise BackupError(f"{str(path)!r} is not a valid a4sx backup file") from exc
    if not isinstance(snap, dict) or snap.get("schema") != SCHEMA_VERSION:
        raise BackupError(f"{str(path)!r} is not a valid a4sx backup file")
    return snap, path


def _sanitize_harness_cell_name(raw: str) -> str:
    cleaned = (raw or "").strip()
    if cleaned and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", cleaned):
        return cleaned
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", safe_file_stem(cleaned)).lstrip("._-")
    if stem and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", stem[:64]):
        return stem[:64]
    return "restored-cell"


def _extract_source_session_id(prog_id: str, content: str, rel_path: str) -> str:
    stripped = content.strip()
    if prog_id == "opencode" and stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict) and isinstance(doc.get("info"), dict):
                sid = str(doc["info"].get("id") or "").strip()
                if sid:
                    return sid
        except (ValueError, RecursionError):
            pass
    for raw_line in stripped.split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except (ValueError, RecursionError):
            break
        if not isinstance(rec, dict):
            break
        if prog_id == "claude-code" and isinstance(rec.get("sessionId"), str) and rec["sessionId"].strip():
            return rec["sessionId"].strip()
        if prog_id == "codex-cli" and rec.get("type") == "session_meta" and isinstance(rec.get("payload"), dict):
            sid = str(rec["payload"].get("id") or "").strip()
            if sid:
                return sid
        if prog_id == "grok-build" and isinstance(rec.get("params"), dict):
            sid = str(rec["params"].get("sessionId") or "").strip()
            if sid:
                return sid
        break
    return Path(rel_path).stem or "restored-session"


def _chmod_private_file(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def restore_backup(
    *,
    store_root: Path,
    state_root: Path,
    id_or_file: str,
    mode: str = "",
    program: str = "",
    dest_dir: str | Path | None = None,
    yes: bool = False,
    confirm: Callable[[str], bool] | None = None,
    running_names: set[str] | None = None,
    harness_home: str | Path | None = None,
    use_native_harness_home: bool = False,
    active_session_ids: set[str] | list[str] | tuple[str, ...] | None = None,
    cell_name: str = "",
    now: datetime | None = None,
    session_id: str | None = None,
) -> dict[str, Any]:
    snap, _ = load_backup(store_root, id_or_file)
    resolved_mode = mode or ("cell" if snap.get("kind") == "cell" else "plain")
    if resolved_mode not in ("cell", "plain"):
        raise BackupError(f"unknown restore mode {resolved_mode!r} (use --as-cell or --plain)")

    resolved_cell_name = cell_name.strip() if cell_name else ""
    if not resolved_cell_name:
        if isinstance(snap.get("cell"), dict) and snap["cell"].get("name"):
            resolved_cell_name = str(snap["cell"]["name"])
        else:
            resolved_cell_name = str(snap.get("name", ""))

    if resolved_mode == "cell":
        if running_names and resolved_cell_name.lower() in {n.lower() for n in running_names}:
            raise RunningCellError()

    sh = _load_session_harnesses()
    if program and program.strip():
        prog_id, prog_label = normalize_program(program)
    else:
        raw_prog = str(snap.get("program") or "")
        prog_id, prog_label = normalize_program(raw_prog)
        if prog_id == "unknown" and snap.get("program_label"):
            prog_label = str(snap["program_label"])

    target_dir = (
        Path(dest_dir)
        if dest_dir
        else default_restore_dir(state_root, snap.get("name", "restored"), snap.get("id", ""))
    )
    _check_no_symlink_ancestors(target_dir)

    file_plan: list[tuple[Path, bytes]] = []
    primary_file: tuple[str, str] | None = None
    for f in snap.get("files") or []:
        rel = validate_rel_path(str(f.get("rel_path", "")))
        clean_content, _ = _scrub_file_content(str(f.get("content", "")))
        if primary_file is None:
            primary_file = (rel, clean_content)
        # a name of a4sx's own, in no folder: no program takes the file for its settings. The number keeps two names apart
        name = rel.split("/")[-1].encode("utf-8")[-200:].decode("utf-8", "ignore")
        full = target_dir / f"restored-{len(file_plan) + 1}-{name}"
        _check_no_symlink_ancestors(full, stop_at=target_dir)
        file_plan.append((full, clean_content.encode("utf-8")))

    if prog_id == "unknown" and primary_file is not None:
        detected = sh.detect_harness_from_bytes(primary_file[1].encode("utf-8"), filename=Path(primary_file[0]).name)
        if detected:
            prog_id, prog_label = normalize_program(detected)

    collision_paths = [full for full, _ in file_plan]
    cell_manifest_path = target_dir / "cell-restore.json"
    if resolved_mode == "cell":
        collision_paths.append(cell_manifest_path)

    collisions = [full for full in collision_paths if os.path.lexists(full)]
    if collisions and not yes:
        first = str(collisions[0])
        if confirm is None or not confirm(first):
            raise OverwriteRefusedError(first)

    # Track pre-existing files so a mid-restore failure (e.g. ENOSPC) rolls back
    # cleanly without leaving newly created partial files or clobbered originals.
    prior_backups: dict[Path, bytes | None] = {}
    for p in collision_paths:
        if p.is_file():
            try:
                prior_backups[p] = p.read_bytes()
            except OSError:
                prior_backups[p] = None
        else:
            prior_backups[p] = None

    written: list[str] = []
    written_paths: list[Path] = []

    def _rollback_written() -> None:
        for wp in reversed(written_paths):
            orig = prior_backups.get(wp)
            try:
                if orig is None:
                    wp.unlink(missing_ok=True)
                else:
                    _write_private_atomic(wp, orig)
            except Exception:
                pass

    try:
        for full, data in file_plan:
            _write_private_atomic(full, data)
            written.append(str(full))
            written_paths.append(full)

        harness_result = None
        harness_warnings: list[str] = []
        limitation = ""
        if prog_id in sh.SUPPORTED_HARNESSES:
            adapter = sh.get_adapter(prog_id)
            limitation = adapter.limitation_note() or ""
            if primary_file is not None:
                primary_rel, primary_content = primary_file
                primary_bytes = primary_content.encode("utf-8")
                if primary_bytes.startswith(sh.SQLITE_MAGIC):
                    raise BackupError(sh.USER_FACING_STRINGS["opencode_sqlite_refused"])
                harness_cell = _sanitize_harness_cell_name(resolved_cell_name) if resolved_mode == "cell" else ""
                harness_snap = sh.SessionSnapshot(
                    harness=prog_id,
                    source_session_id=_extract_source_session_id(prog_id, primary_content, primary_rel),
                    cwd=str(target_dir),
                    payload=primary_bytes,
                    filename=Path(primary_rel).name,
                    title=str(snap.get("name", "")),
                    saved_at=str(snap.get("created_at", "")),
                    cell_name=harness_cell,
                )
                if harness_home is not None:
                    effective_harness_home: Path | None = Path(harness_home)
                elif use_native_harness_home:
                    effective_harness_home = None
                else:
                    effective_harness_home = target_dir
                try:
                    harness_result = sh.restore_session(
                        harness_snap,
                        target_dir,
                        as_cell=(resolved_mode == "cell"),
                        cell_name=harness_cell or None,
                        harness_home=effective_harness_home,
                        active_session_ids=active_session_ids,
                        now=now,
                        session_id=session_id,
                    )
                except sh.RunningChatGuardError as exc:
                    if isinstance(exc.__cause__, OSError) and is_locked_os_error(exc.__cause__):
                        raise LockedFileError(str(target_dir)) from exc.__cause__
                    raise BackupError(str(exc)) from exc
                except OSError as exc:
                    if is_locked_os_error(exc):
                        raise LockedFileError(str(target_dir)) from exc
                    if is_no_space_os_error(exc):
                        raise DiskFullError(str(target_dir)) from exc
                    raise
                except sh.SnapshotFormatError as exc:
                    if sh.USER_FACING_STRINGS["opencode_sqlite_refused"] in str(exc):
                        raise BackupError(str(exc)) from exc
                    harness_warnings.append(str(exc))
                    limitation = ""   # it says how a chat comes back
                except sh.SessionHarnessError as exc:
                    raise BackupError(str(exc)) from exc

                if harness_result is not None:
                    limitation = harness_result.limitation_note or ""
                    harness_paths: list[str] = [harness_result.restored_path]
                    if harness_result.handoff_path and harness_result.handoff_path not in harness_paths:
                        harness_paths.append(harness_result.handoff_path)
                    if prog_id == "antigravity":
                        agy_transcript = Path(harness_result.restored_path).with_name("transcript.jsonl")
                        if agy_transcript.is_file() and str(agy_transcript) not in harness_paths:
                            harness_paths.append(str(agy_transcript))
                    for hp in harness_paths:
                        _chmod_private_file(Path(hp))
                        if hp not in written:
                            written.append(hp)
                        if Path(hp) not in written_paths:
                            written_paths.append(Path(hp))
        elif prog_id != "claude-code":
            limitation = TEXT_PROGRAM_LIMITATION.format(label=prog_label)

        if resolved_mode == "cell":
            manifest: dict[str, Any] = {
                "schema": SCHEMA_VERSION,
                "restored_from_id": snap.get("id", ""),
                "name": snap.get("name", ""),
                "program": prog_id,
                "new_keys_required": True,
                "keys_copied": False,
            }
            if harness_result is not None:
                manifest["session_id"] = harness_result.session_id
                manifest["restored_path"] = harness_result.restored_path
                manifest["launch_command"] = list(harness_result.launch_command)
                if harness_result.handoff_path:
                    manifest["handoff_path"] = harness_result.handoff_path
            cell = snap.get("cell")
            if isinstance(cell, dict):
                rules_clean, _ = scrub_text(str(cell.get("rules_json", "")))
                manifest["cell"] = {
                    "name": cell.get("name", ""),
                    "mesh_id": cell.get("mesh_id", ""),
                    "mesh_name": cell.get("mesh_name", ""),
                    "wake": cell.get("wake", ""),
                    "slow_down_replies": bool(cell.get("slow_down_replies", True)),
                    "autostart": bool(cell.get("autostart", False)),
                    "follow": bool(cell.get("follow", False)),
                    "rules_json": rules_clean,
                }
            _write_private_atomic(cell_manifest_path, (json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
            written.append(str(cell_manifest_path))
            written_paths.append(cell_manifest_path)
    except Exception:
        _rollback_written()
        raise

    notice = TEXT_RESTORED_AS_CELL if resolved_mode == "cell" else TEXT_RESTORED_PLAIN

    res: dict[str, Any] = {
        "id": snap.get("id", ""),
        "name": snap.get("name", ""),
        "mode": resolved_mode,
        "program": prog_id,
        "program_label": prog_label,
        "dest_dir": str(target_dir),
        "files": written,
        "new_keys_required": resolved_mode == "cell",
        "keys_copied": False,
        "notice": notice,
        "limitation": limitation,
        "harness_restored": harness_result is not None,
        "session_id": harness_result.session_id if harness_result is not None else "",
        "restored_path": harness_result.restored_path if harness_result is not None else "",
        "handoff_path": harness_result.handoff_path if harness_result is not None else None,
        "launch_command": list(harness_result.launch_command) if harness_result is not None else [],
        "cell_name": harness_result.cell_name if harness_result is not None else None,
    }
    if harness_warnings:
        res["warnings"] = harness_warnings
    return res
