"""Multi-harness session save and restore adapters for a4sx (T3-B).

Supports reading/saving and bringing back sessions for all five harnesses across
Linux, macOS, and Windows:

1. Claude Code  (`claude-code`) — `~/.claude/projects/<encoded-cwd>/<new_uuid>.jsonl`
2. Codex        (`codex-cli`)   — `~/.codex/sessions/YYYY/MM/DD/rollout-<ts>-<new_uuid>.jsonl`
3. OpenCode     (`opencode`)    — importable OpenCode session export JSON (never mutates live `opencode.db`)
4. Grok         (`grok-build`)  — `${GROK_HOME:-~/.grok}/sessions/<url-encoded-cwd>/<new_uuid>/updates.jsonl`
5. Antigravity  (`antigravity`) — clean Markdown handoff + scrubbed JSONL transcript

Safety & privacy invariants (fixed rules):
- Never copies keys, tokens, sign-ins, or invite codes into saved snapshots, restored files, or logs.
- Bringing back NEVER touches a running chat or overwrites an existing file; every restore mints a
  fresh session ID and uses exclusive file creation (`O_CREAT | O_EXCL` / mode `"x"`).
- Stdlib-only, no I/O at import, no touching of live home directories unless explicitly invoked.
"""
from __future__ import annotations

import datetime as _dt
import errno
import json
import os
import re
import secrets
import stat
import sys
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote as _url_quote

# ---------------------------------------------------------------------------
# Public constants & user-facing safety / limitation strings
# ---------------------------------------------------------------------------

SUPPORTED_HARNESSES: tuple[str, ...] = (
    "claude-code",
    "codex-cli",
    "opencode",
    "grok-build",
    "antigravity",
)

HARNESS_DISPLAY_NAMES: dict[str, str] = {
    "claude-code": "Claude Code",
    "codex-cli": "Codex",
    "opencode": "OpenCode",
    "grok-build": "Grok",
    "antigravity": "Antigravity",
}

HARNESS_ALIASES: dict[str, str] = {
    "claude": "claude-code",
    "claude-code": "claude-code",
    "claude_code": "claude-code",
    "codex": "codex-cli",
    "codex-cli": "codex-cli",
    "codex_cli": "codex-cli",
    "codex-desktop": "codex-cli",
    "opencode": "opencode",
    "open-code": "opencode",
    "open_code": "opencode",
    "grok": "grok-build",
    "grok-build": "grok-build",
    "grok_build": "grok-build",
    "antigravity": "antigravity",
    "agy": "antigravity",
    "antigravity-desktop": "antigravity",
}

# One-sentence plain-English limitation notes per program.
LIMITATION_NOTES: dict[str, str | None] = {
    "claude-code": None,
    "codex-cli": (
        "Your conversation comes back. Permissions you had given start fresh."
    ),
    "opencode": (
        "Opens as a new OpenCode chat with your earlier messages."
    ),
    "grok-build": (
        "Opens as a new Grok chat with your earlier messages."
    ),
    "antigravity": (
        "Antigravity can't take over old chats. A new chat starts and gets your earlier messages to read."
    ),
}

# Consolidated safety / privacy / guard strings for user-facing review.
USER_FACING_STRINGS: dict[str, str] = {
    "guard_existing_file": (
        "A chat file already exists there. Choose another name or location, or bring the copy back as a new chat."
    ),
    "guard_active_session": (
        "This chat is running. Close it first, or bring the copy back as a new chat."
    ),
    "guard_locked_session": (
        "This chat is currently in use. Close it first, or bring the copy back as a new chat."
    ),
    "guard_symlink": (
        "That location points to another folder or file. Pick a regular folder on this computer instead."
    ),
    "privacy_secrets_stripped": (
        "Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too."
    ),
    "privacy_server_cleaned": (
        "We remove keys and tokens we recognise from this copy. Check it before you rely on that."
    ),
    "opencode_sqlite_refused": (
        "OpenCode keeps live chats in its own database. Export the chat with `opencode export <id>` first."
    ),
    "grok_sidecar_refused": (
        "Only the conversation file (`updates.jsonl`) is saved for Grok chats; program sign-ins and cache files are never included."
    ),
    "limitation_codex": LIMITATION_NOTES["codex-cli"] or "",
    "limitation_opencode": LIMITATION_NOTES["opencode"] or "",
    "limitation_grok": LIMITATION_NOTES["grok-build"] or "",
    "limitation_antigravity": LIMITATION_NOTES["antigravity"] or "",
}

REDACTION_MARKER = "[REDACTED-SECRET]"

SQLITE_MAGIC = b"SQLite format 3\x00"
GROK_SESSION_LOG = "updates.jsonl"
GROK_FORBIDDEN_SIDECARS = frozenset({
    "chat_history.jsonl",
    "system_prompt.txt",
    "prompt_context.json",
    "tool_definitions.json",
    "summary.json",
    "plan.json",
    "rewind_points.jsonl",
    "signals.json",
    "feedback.jsonl",
})

_AGY_TYPES = frozenset({
    "USER_INPUT",
    "PLANNER_RESPONSE",
    "GENERIC",
    "SYSTEM_MESSAGE",
    "CHECKPOINT",
    "ERROR_MESSAGE",
})
_AGY_SOURCES = frozenset({"USER_EXPLICIT", "MODEL", "SYSTEM"})
_AGY_MEDIA_ALLOWED_KEYS = frozenset({"mime_type"})
_GROK_METHODS = frozenset({"session/update", "_x.ai/session/update"})

_PROJECT_DIR_MAX = 200
_PROJECT_DIR_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class SessionHarnessError(Exception):
    """Base error for multi-harness session save/restore operations."""


class UnsupportedHarnessError(SessionHarnessError):
    """Raised when an unknown or unsupported harness name is requested."""


class RunningChatGuardError(SessionHarnessError):
    """Raised when restoring would overwrite an existing, locked, or active chat."""


class SnapshotFormatError(SessionHarnessError):
    """Raised when a session file or snapshot payload is malformed or refused."""


# ---------------------------------------------------------------------------
# Secret / credential stripping (keys, tokens, sign-ins, invite codes)
# ---------------------------------------------------------------------------

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Anthropic / OpenAI / xAI / Google / GitHub / Slack / AWS / Stripe tokens
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # a4sx invite codes, pairing codes, cell keys, session tokens
    re.compile(r"\ba4sx_(?:m(?:pc|cc|cl|inv|pt)|inv|invite|pair|pairing|tok|token|key|sec|secret|rt)_[A-Za-z0-9_\-]{8,}\b", re.IGNORECASE),
    re.compile(r"\bmesh-join-[A-Za-z0-9_\-]{8,}\b", re.IGNORECASE),
    # Authorization Bearer / Basic headers
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-~+/]+=*"),
    # Key=value / JSON-style secret assignments in free text
    re.compile(
        r"""(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|auth[_-]?token|"""
        r"""client[_-]?secret|private[_-]?key|signing[_-]?key|invite[_-]?code|pairing[_-]?code|"""
        r"""signin[_-]?link|sign[_-]?in[_-]?token|password|passwd|cookie|"""
        r"""a4sx_session|session[_-]?cookie|sign[_-]?in[_-]?cookie|auth[_-]?cookie)\b\s*[:=]\s*["']?)"""
        r"""([^\s"',;}\]]{6,})"""
    ),
)

_SECRET_JSON_KEYS = frozenset({
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "session_token",
    "auth_token",
    "id_token",
    "bearer_token",
    "client_secret",
    "private_key",
    "signing_key",
    "secret_key",
    "invite_code",
    "pairing_code",
    "signin_link",
    "sign_in_token",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "set-cookie",
    "mesh_join_key",
    "cell_key",
})


def scrub_secrets(text: str) -> tuple[str, int]:
    """Strip keys, tokens, sign-ins, and invite codes from `text`.

    Returns `(scrubbed_text, redaction_count)`. Never logs or echoes secret values.
    """
    if not text:
        return text, 0
    total = 0

    def _pem_sub(_m: re.Match[str]) -> str:
        nonlocal total
        total += 1
        return REDACTION_MARKER

    out = _PEM_BLOCK_RE.sub(_pem_sub, text)

    for pat in _TOKEN_PATTERNS:
        if pat.groups >= 2:
            def _kv_sub(m: re.Match[str]) -> str:
                nonlocal total
                val = m.group(2)
                if val == REDACTION_MARKER:
                    return m.group(0)
                total += 1
                return f"{m.group(1)}{REDACTION_MARKER}"
            out = pat.sub(_kv_sub, out)
        elif pat.groups == 1:
            def _bearer_sub(m: re.Match[str]) -> str:
                nonlocal total
                if m.group(0).endswith(REDACTION_MARKER):
                    return m.group(0)
                total += 1
                return f"{m.group(1)}{REDACTION_MARKER}"
            out = pat.sub(_bearer_sub, out)
        else:
            def _tok_sub(m: re.Match[str]) -> str:
                nonlocal total
                if m.group(0) == REDACTION_MARKER:
                    return m.group(0)
                total += 1
                return REDACTION_MARKER
            out = pat.sub(_tok_sub, out)

    return out, total


def _scrub_json_obj(obj: Any) -> tuple[Any, int]:
    """Recursively scrub secret keys and string values inside a JSON structure."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        count = 0
        for k, v in obj.items():
            k_norm = k.strip().lower().replace("-", "_") if isinstance(k, str) else ""
            if k_norm in _SECRET_JSON_KEYS and isinstance(v, str) and v and v != REDACTION_MARKER:
                out[k] = REDACTION_MARKER
                count += 1
            else:
                sv, sc = _scrub_json_obj(v)
                out[k] = sv
                count += sc
        return out, count
    if isinstance(obj, list):
        out_list = []
        count = 0
        for item in obj:
            si, sc = _scrub_json_obj(item)
            out_list.append(si)
            count += sc
        return out_list, count
    if isinstance(obj, str):
        return scrub_secrets(obj)
    return obj, 0


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class SessionSnapshot:
    """Portable, secret-scrubbed representation of a saved harness session."""

    harness: str
    source_session_id: str
    cwd: str
    payload: bytes
    filename: str
    title: str = ""
    saved_at: str = ""
    cell_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    redacted_secrets: int = 0

    def __post_init__(self) -> None:
        self.harness = normalize_harness_id(self.harness)
        if not self.saved_at:
            self.saved_at = _utc_now_iso()

    def text(self) -> str:
        return self.payload.decode("utf-8")

    def to_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness,
            "source_session_id": self.source_session_id,
            "cwd": self.cwd,
            "payload": self.payload.decode("utf-8"),
            "filename": self.filename,
            "title": self.title,
            "saved_at": self.saved_at,
            "cell_name": self.cell_name,
            "metadata": dict(self.metadata),
            "redacted_secrets": self.redacted_secrets,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SessionSnapshot":
        raw_payload = data.get("payload", "")
        payload_bytes = raw_payload.encode("utf-8") if isinstance(raw_payload, str) else bytes(raw_payload)
        return cls(
            harness=str(data["harness"]),
            source_session_id=str(data.get("source_session_id", "")),
            cwd=str(data.get("cwd", "")),
            payload=payload_bytes,
            filename=str(data.get("filename", "session.jsonl")),
            title=str(data.get("title", "")),
            saved_at=str(data.get("saved_at", "")),
            cell_name=str(data.get("cell_name", "")),
            metadata=dict(data.get("metadata") or {}),
            redacted_secrets=int(data.get("redacted_secrets", 0)),
        )


@dataclass
class RestoreResult:
    """Outcome of restoring a saved session into a target harness."""

    harness: str
    mode: str  # "plain" or "cell"
    session_id: str
    restored_path: str
    dest_dir: str
    cell_name: str | None = None
    launch_command: list[str] = field(default_factory=list)
    limitation_note: str | None = None
    handoff_path: str | None = None
    warnings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Cross-OS path & ID helpers
# ---------------------------------------------------------------------------

def _utc_now(now: _dt.datetime | None = None) -> _dt.datetime:
    if now is None:
        return _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=_dt.timezone.utc)
    return now.astimezone(_dt.timezone.utc)


def _utc_now_iso(now: _dt.datetime | None = None) -> str:
    return _utc_now(now).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_harness_id(harness: str) -> str:
    if not isinstance(harness, str) or not harness.strip():
        raise UnsupportedHarnessError("Harness name must be a non-empty string.")
    key = harness.strip().lower()
    if key in HARNESS_ALIASES:
        return HARNESS_ALIASES[key]
    raise UnsupportedHarnessError(
        f"Unsupported harness {harness!r}. Supported: {', '.join(SUPPORTED_HARNESSES)}."
    )


def _project_dir_hash(cwd: str) -> str:
    """Match Claude Code's base36 hash for paths longer than 200 UTF-16 code units."""
    h = 0
    for ch in cwd:
        cp = ord(ch)
        if cp > 0xFFFF:
            cp -= 0x10000
            units = (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF))
        else:
            units = (cp,)
        for u in units:
            h = ((h << 5) - h + u) & 0xFFFFFFFF
            if h >= 0x80000000:
                h -= 0x100000000
    n = abs(h)
    if n == 0:
        return "0"
    digits = []
    while n:
        n, r = divmod(n, 36)
        digits.append(_PROJECT_DIR_BASE36[r])
    return "".join(reversed(digits))


def encode_claude_project_dir(cwd: str) -> str:
    """Encode a working directory into Claude Code's project folder name (cross-OS)."""
    out: list[str] = []
    for ch in cwd:
        if ("0" <= ch <= "9") or ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            out.append(ch)
        elif ord(ch) > 0xFFFF:
            out.append("--")
        else:
            out.append("-")
    sanitized = "".join(out)
    if len(sanitized) <= _PROJECT_DIR_MAX:
        return sanitized
    return f"{sanitized[:_PROJECT_DIR_MAX]}-{_project_dir_hash(cwd)}"


def encode_grok_cwd(cwd: str) -> str:
    """Encode a working directory into Grok Build's URL-encoded session folder name."""
    return _url_quote(str(cwd), safe="")


def _resolve_dest_dir(dest_dir: str | os.PathLike[str]) -> str:
    raw = os.fspath(dest_dir)
    if not raw or not str(raw).strip():
        raise SessionHarnessError("Destination folder cannot be empty.")
    return os.path.abspath(os.path.expanduser(str(raw)))


def _mint_fresh_uuid(exclude: Iterable[str] = ()) -> str:
    excluded = {s for s in exclude if s}
    for _ in range(16):
        cand = str(uuid.uuid4())
        if cand not in excluded:
            return cand
    raise RunningChatGuardError(USER_FACING_STRINGS["guard_active_session"])


def _mint_fresh_opencode_id(exclude: Iterable[str] = ()) -> str:
    """Mint an OpenCode-compatible `ses_` session ID (12 hex + 14 base62)."""
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    excluded = {s for s in exclude if s}
    for _ in range(16):
        hex_part = secrets.token_hex(6)
        b62_part = "".join(secrets.choice(alphabet) for _ in range(14))
        cand = f"ses_{hex_part}{b62_part}"
        if cand not in excluded:
            return cand
    raise RunningChatGuardError(USER_FACING_STRINGS["guard_active_session"])


def _default_home() -> Path:
    return Path.home()


def _resolve_harness_root(harness: str, harness_home: str | os.PathLike[str] | None) -> Path:
    if harness_home is not None:
        return Path(os.path.abspath(os.path.expanduser(os.fspath(harness_home))))
    home = _default_home()
    if harness == "claude-code":
        env = os.environ.get("CLAUDE_CONFIG_DIR")
        return Path(os.path.expanduser(env)) if env else home / ".claude"
    if harness == "codex-cli":
        env = os.environ.get("CODEX_HOME")
        return Path(os.path.expanduser(env)) if env else home / ".codex"
    if harness == "grok-build":
        env = os.environ.get("GROK_HOME")
        return Path(os.path.expanduser(env)) if env else home / ".grok"
    if harness == "opencode":
        if sys.platform == "win32":
            local_app = os.environ.get("LOCALAPPDATA")
            if local_app:
                return Path(local_app) / "opencode"
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            return Path(os.path.expanduser(xdg)) / "opencode"
        return home / ".local" / "share" / "opencode"
    if harness == "antigravity":
        return home / ".gemini" / "antigravity"
    raise UnsupportedHarnessError(f"Unsupported harness: {harness!r}")


# ---------------------------------------------------------------------------
# Running-chat guard & safe exclusive file writer
# ---------------------------------------------------------------------------

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_WIN_RESERVED_SESSION_IDS = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def _validate_session_id(sid: str) -> str:
    if not isinstance(sid, str) or not sid.strip():
        raise SnapshotFormatError("Session ID must be a non-empty string.")
    cleaned = sid.strip()
    if (
        "\x00" in cleaned
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or not _SAFE_SESSION_ID_RE.fullmatch(cleaned)
        or cleaned.upper().split(".", 1)[0] in _WIN_RESERVED_SESSION_IDS
    ):
        raise SnapshotFormatError(f"Invalid session ID: {sid!r}")
    return cleaned


def _is_root_system_symlink(cur: Path) -> bool:
    if os.name == "nt":
        return False
    return str(cur.parent) == "/" and cur.name in ("tmp", "var", "etc", "run")


def _check_no_symlink_ancestors(path: Path, *, err_cls: type[Exception] = RunningChatGuardError) -> None:
    raw = str(path)
    if "\x00" in raw:
        raise err_cls("Invalid NUL byte in path.")
    cur = Path(os.path.abspath(raw))
    while True:
        if not _is_root_system_symlink(cur):
            if os.path.islink(cur):
                raise err_cls(USER_FACING_STRINGS["guard_symlink"])
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _guard_target_path(
    target: Path,
    session_id: str,
    active_session_ids: Iterable[str] | None = None,
) -> None:
    """Verify that writing `target` cannot touch a running chat or overwrite an existing file."""
    active = {s for s in (active_session_ids or ()) if s}
    if session_id in active:
        raise RunningChatGuardError(USER_FACING_STRINGS["guard_active_session"])

    _check_no_symlink_ancestors(target, err_cls=RunningChatGuardError)

    if os.path.lexists(target):
        raise RunningChatGuardError(USER_FACING_STRINGS["guard_existing_file"])

    # Check for lock markers next to the target or in the target's session directory.
    lock_candidates = (
        Path(f"{target}.lock"),
        target.with_suffix(target.suffix + ".lock"),
        target.parent / f"{session_id}.lock",
    )
    for lock_path in lock_candidates:
        if os.path.lexists(lock_path):
            raise RunningChatGuardError(USER_FACING_STRINGS["guard_locked_session"])


def _is_locked_file_error(exc: OSError) -> bool:
    """Detect Windows NTFS / POSIX locked-file errors (PermissionError errno 13, winerror 5/32)."""
    if isinstance(exc, PermissionError):
        return True
    if exc.errno in (errno.EACCES, errno.EPERM, errno.EBUSY):
        return True
    if getattr(exc, "winerror", None) in (5, 32, 33):
        return True
    return False


_ORIG_PATH_READ_BYTES = Path.read_bytes


def _read_bytes_safe(path: Path) -> bytes:
    """Read bytes from `path` without following symlinks, refusing symlinked parents,
    non-regular files, and hardlinks (st_nlink > 1)."""
    _check_no_symlink_ancestors(path, err_cls=SnapshotFormatError)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise SnapshotFormatError(USER_FACING_STRINGS["guard_symlink"]) from exc
        if _is_locked_file_error(exc):
            raise RunningChatGuardError(USER_FACING_STRINGS["guard_locked_session"]) from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SnapshotFormatError(f"Refusing non-regular file: {path.name}")
        if st.st_nlink > 1:
            raise SnapshotFormatError(f"Refusing hardlinked file: {path.name} (nlink={st.st_nlink})")
        if Path.read_bytes is not _ORIG_PATH_READ_BYTES:
            os.close(fd)
            fd = -1
            return path.read_bytes()
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read()
    except OSError as exc:
        if _is_locked_file_error(exc):
            raise RunningChatGuardError(USER_FACING_STRINGS["guard_locked_session"]) from exc
        raise
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_text_utf8_safe(path: Path) -> str:
    """Read UTF-8 text from `path`, turning Windows NTFS / POSIX lock errors into RunningChatGuardError."""
    raw = _read_bytes_safe(path)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotFormatError(f"Session file is not valid UTF-8: {path.name}") from exc


def _write_exclusive_utf8(target: Path, content: str) -> None:
    """Create `target` exclusively with UTF-8 LF encoding. Cleans up on partial failure."""
    _check_no_symlink_ancestors(target, err_cls=RunningChatGuardError)
    target.parent.mkdir(parents=True, exist_ok=True)
    _check_no_symlink_ancestors(target, err_cls=RunningChatGuardError)
    created = False

    def _nofollow_opener(p: str, flags: int) -> int:
        return os.open(p, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)

    try:
        with open(target, "x", encoding="utf-8", errors="backslashreplace", newline="\n", opener=_nofollow_opener) as fh:
            created = True
            fh.write(content)
    except FileExistsError as exc:
        raise RunningChatGuardError(USER_FACING_STRINGS["guard_existing_file"]) from exc
    except OSError as exc:
        if created:
            try:
                target.unlink()
            except OSError:
                pass
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            raise RunningChatGuardError(USER_FACING_STRINGS["guard_symlink"]) from exc
        if _is_locked_file_error(exc):
            raise RunningChatGuardError(USER_FACING_STRINGS["guard_locked_session"]) from exc
        raise
    except Exception:
        if created:
            try:
                target.unlink()
            except OSError:
                pass
        raise


def _check_not_symlink(path: Path) -> None:
    _check_no_symlink_ancestors(path, err_cls=SnapshotFormatError)


def _parse_jsonl_records(text: str, harness_label: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    lines = text.rstrip().split("\n")
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError) as exc:
            if records and lineno == len(lines):
                break   # the chat was saved while its program was writing this line
            raise SnapshotFormatError(
                f"{harness_label} transcript is not valid JSON on line {lineno}."
            ) from exc
        if not isinstance(obj, dict):
            raise SnapshotFormatError(
                f"{harness_label} transcript line {lineno} must be a JSON object."
            )
        records.append(obj)
    if not records:
        raise SnapshotFormatError(f"{harness_label} transcript is empty.")
    return records


def _serialize_jsonl(records: list[dict[str, Any]]) -> str:
    return "".join(json.dumps(r) + "\n" for r in records)   # ASCII: a text may hold half of a character pair


def _validate_cell_name(cell_name: str) -> str:
    if not isinstance(cell_name, str) or not cell_name.strip():
        raise SessionHarnessError("cell_name is required when restoring as a cell.")
    cleaned = cell_name.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", cleaned):
        raise SessionHarnessError(
            "cell_name may only contain letters, digits, dots, underscores, and hyphens."
        )
    return cleaned


# ---------------------------------------------------------------------------
# What comes back: nobody can tell who wrote the file, so only the conversation does, as with `a4sx launch`
# ---------------------------------------------------------------------------

def _launch_module():
    """cli/amdx.py: its `_foreign_records` says what `a4sx launch` takes over from a saved session, and so does it here."""
    if hasattr(sys.modules["__main__"], "_foreign_records"):
        return sys.modules["__main__"]   # `a4sx restore` runs as this file
    from cli import amdx
    return amdx


def _nothing_said() -> SnapshotFormatError:
    return SnapshotFormatError(_launch_module().LAUNCH_TEXT_SEED_NOTHING.format(done="started"))


def _said_text(content: Any) -> str:
    """The text of a message: the content itself, or the text of its parts."""
    parts = content if isinstance(content, list) else [content]
    texts = [p.get("text") if isinstance(p, dict) else p for p in parts]
    return "\n".join(t for t in texts if isinstance(t, str))


# ---------------------------------------------------------------------------
# Base Adapter
# ---------------------------------------------------------------------------

class SessionHarnessAdapter(ABC):
    """Base interface for saving/reading and bringing back a harness session."""

    harness_id: str = ""
    display_name: str = ""

    def limitation_note(self) -> str | None:
        """Return a 1-sentence plain-English explanation of what this program cannot do natively, or None."""
        return LIMITATION_NOTES.get(self.harness_id)

    @abstractmethod
    def read_session(
        self,
        source_path: str | os.PathLike[str],
        *,
        cwd: str | None = None,
        title: str = "",
        cell_name: str = "",
    ) -> SessionSnapshot:
        """Read and scrub a native session from disk into a portable `SessionSnapshot`."""

    @abstractmethod
    def restore_plain(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        """Bring a saved session back into the plain program without touching running chats."""

    @abstractmethod
    def restore_as_cell(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        cell_name: str,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        """Bring a saved session back so it can be launched as a mesh cell (with fresh identity)."""

    def _assert_snapshot_harness(self, snapshot: SessionSnapshot) -> None:
        if normalize_harness_id(snapshot.harness) != self.harness_id:
            raise SnapshotFormatError(
                f"Snapshot belongs to {snapshot.harness!r}, not {self.harness_id!r}."
            )

    def _choose_new_id(
        self,
        snapshot: SessionSnapshot,
        active_session_ids: Iterable[str] | None,
        requested_id: str | None,
        *,
        opencode: bool = False,
    ) -> str:
        active = {s for s in (active_session_ids or ()) if s}
        if requested_id is not None:
            cleaned_id = _validate_session_id(requested_id)
            if cleaned_id == snapshot.source_session_id or cleaned_id in active:
                raise RunningChatGuardError(USER_FACING_STRINGS["guard_active_session"])
            return cleaned_id
        exclude = active | ({snapshot.source_session_id} if snapshot.source_session_id else set())
        return _mint_fresh_opencode_id(exclude) if opencode else _mint_fresh_uuid(exclude)


# ---------------------------------------------------------------------------
# 1. Claude Code Adapter
# ---------------------------------------------------------------------------

class ClaudeCodeAdapter(SessionHarnessAdapter):
    harness_id = "claude-code"
    display_name = "Claude Code"

    def read_session(
        self,
        source_path: str | os.PathLike[str],
        *,
        cwd: str | None = None,
        title: str = "",
        cell_name: str = "",
    ) -> SessionSnapshot:
        path = Path(os.path.abspath(os.path.expanduser(os.fspath(source_path))))
        _check_not_symlink(path)
        if not path.is_file():
            raise SnapshotFormatError(f"Claude Code session file not found: {path.name}")
        raw = _read_text_utf8_safe(path)
        records = _parse_jsonl_records(raw, self.display_name)

        source_sid = ""
        detected_cwd = cwd or ""
        scrubbed_records: list[dict[str, Any]] = []
        redactions = 0
        for rec in records:
            if not source_sid and isinstance(rec.get("sessionId"), str) and rec["sessionId"].strip():
                source_sid = rec["sessionId"].strip()
            if not detected_cwd and isinstance(rec.get("cwd"), str) and rec["cwd"].strip():
                detected_cwd = rec["cwd"].strip()
            srec, cnt = _scrub_json_obj(rec)
            scrubbed_records.append(srec)
            redactions += cnt

        if not source_sid:
            source_sid = path.stem

        return SessionSnapshot(
            harness=self.harness_id,
            source_session_id=source_sid,
            cwd=detected_cwd,
            payload=_serialize_jsonl(scrubbed_records).encode("utf-8"),
            filename=f"{source_sid}.jsonl",
            title=title,
            cell_name=cell_name,
            redacted_secrets=redactions,
        )

    def _restore_common(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        mode: str,
        cell_name: str | None,
        harness_home: str | os.PathLike[str] | None,
        active_session_ids: Iterable[str] | None,
        session_id: str | None,
    ) -> RestoreResult:
        self._assert_snapshot_harness(snapshot)
        resolved_dest = _resolve_dest_dir(dest_dir)
        new_sid = self._choose_new_id(snapshot, active_session_ids, session_id)
        root = _resolve_harness_root(self.harness_id, harness_home)
        proj_dir = root / "projects" / encode_claude_project_dir(resolved_dest)
        target = proj_dir / f"{new_sid}.jsonl"

        _guard_target_path(target, new_sid, active_session_ids)

        launch = _launch_module()
        records = [_scrub_json_obj(rec)[0] for rec in _parse_jsonl_records(snapshot.text(), self.display_name)]
        rewritten = launch._foreign_records(records, new_sid, resolved_dest)
        if launch._foreign_nothing(rewritten):
            raise _nothing_said()

        _write_exclusive_utf8(target, _serialize_jsonl(rewritten))

        if mode == "cell":
            assert cell_name is not None
            cmd = ["a4sx", "launch", "--cell", cell_name, "--", "--resume", new_sid]
        else:
            cmd = ["claude", "--resume", new_sid]

        return RestoreResult(
            harness=self.harness_id,
            mode=mode,
            session_id=new_sid,
            restored_path=str(target),
            dest_dir=resolved_dest,
            cell_name=cell_name,
            launch_command=cmd,
            limitation_note=self.limitation_note(),
        )

    def restore_plain(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="plain",
            cell_name=None,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )

    def restore_as_cell(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        cell_name: str,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        clean_cell = _validate_cell_name(cell_name)
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="cell",
            cell_name=clean_cell,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )


# ---------------------------------------------------------------------------
# 2. Codex Adapter
# ---------------------------------------------------------------------------

class CodexAdapter(SessionHarnessAdapter):
    harness_id = "codex-cli"
    display_name = "Codex"

    def read_session(
        self,
        source_path: str | os.PathLike[str],
        *,
        cwd: str | None = None,
        title: str = "",
        cell_name: str = "",
    ) -> SessionSnapshot:
        path = Path(os.path.abspath(os.path.expanduser(os.fspath(source_path))))
        _check_not_symlink(path)
        if not path.is_file():
            raise SnapshotFormatError(f"Codex chat file not found: {path.name}")
        raw = _read_text_utf8_safe(path)
        records = _parse_jsonl_records(raw, self.display_name)
        if records[0].get("type") != "session_meta" or not isinstance(records[0].get("payload"), dict):
            raise SnapshotFormatError("Codex chat file must start with a `session_meta` record.")

        meta_payload = records[0]["payload"]
        source_sid = str(meta_payload.get("id") or path.stem)
        detected_cwd = cwd or str(meta_payload.get("cwd") or "")

        scrubbed_records: list[dict[str, Any]] = []
        redactions = 0
        for rec in records:
            if "type" not in rec or "payload" not in rec:
                raise SnapshotFormatError("Codex chat records must contain `type` and `payload`.")
            srec, cnt = _scrub_json_obj(rec)
            scrubbed_records.append(srec)
            redactions += cnt

        return SessionSnapshot(
            harness=self.harness_id,
            source_session_id=source_sid,
            cwd=detected_cwd,
            payload=_serialize_jsonl(scrubbed_records).encode("utf-8"),
            filename=path.name if path.name.startswith("rollout-") else f"rollout-{source_sid}.jsonl",
            title=title,
            cell_name=cell_name,
            redacted_secrets=redactions,
        )

    def _restore_common(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        mode: str,
        cell_name: str | None,
        harness_home: str | os.PathLike[str] | None,
        active_session_ids: Iterable[str] | None,
        now: _dt.datetime | None,
        session_id: str | None,
    ) -> RestoreResult:
        self._assert_snapshot_harness(snapshot)
        resolved_dest = _resolve_dest_dir(dest_dir)
        new_sid = self._choose_new_id(snapshot, active_session_ids, session_id)
        ts = _utc_now(now)
        root = _resolve_harness_root(self.harness_id, harness_home)
        day_dir = root / "sessions" / ts.strftime("%Y") / ts.strftime("%m") / ts.strftime("%d")
        ts_slug = ts.strftime("%Y-%m-%dT%H-%M-%S")
        target = day_dir / f"rollout-{ts_slug}-{new_sid}.jsonl"

        _guard_target_path(target, new_sid, active_session_ids)

        records = _parse_jsonl_records(snapshot.text(), self.display_name)
        if records[0].get("type") != "session_meta" or not isinstance(records[0].get("payload"), dict):
            raise SnapshotFormatError("Codex chat file must start with a `session_meta` record.")

        said: list[dict[str, Any]] = []
        for rec in records[1:]:
            srec, _ = _scrub_json_obj(rec)
            old = srec.get("payload")
            if not isinstance(old, dict):
                continue
            if srec.get("type") == "response_item" and old.get("role") in ("user", "assistant"):   # what the model reads
                text, part = _said_text(old.get("content")), "input_text" if old["role"] == "user" else "output_text"
                payload = {"type": "message", "role": old["role"], "content": [{"type": part, "text": text}]}
            elif srec.get("type") == "event_msg" and old.get("type") in ("user_message", "agent_message"):   # what Codex shows
                text = _said_text(old.get("message"))
                payload = {"type": old["type"], "message": text}
            else:
                continue
            if text.strip():
                when = srec.get("timestamp")
                said.append({"timestamp": when if isinstance(when, str) else _utc_now_iso(ts), "type": srec["type"],
                             "payload": payload})
        if not said:
            raise _nothing_said()
        # Codex opens no chat without `originator` and `cli_version`
        meta = {"id": new_sid, "timestamp": _utc_now_iso(ts), "cwd": resolved_dest, "originator": "a4sx-restore",
                "cli_version": ""}
        said.insert(0, {"timestamp": _utc_now_iso(ts), "type": "session_meta", "payload": meta})

        _write_exclusive_utf8(target, _serialize_jsonl(said))

        if mode == "cell":
            assert cell_name is not None
            cmd = ["a4sx", "launch", "--harness", "codex", "--cell", cell_name, "--", "resume", new_sid]
        else:
            cmd = ["codex", "resume", new_sid]

        return RestoreResult(
            harness=self.harness_id,
            mode=mode,
            session_id=new_sid,
            restored_path=str(target),
            dest_dir=resolved_dest,
            cell_name=cell_name,
            launch_command=cmd,
            limitation_note=self.limitation_note(),
        )

    def restore_plain(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="plain",
            cell_name=None,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            now=now,
            session_id=session_id,
        )

    def restore_as_cell(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        cell_name: str,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        clean_cell = _validate_cell_name(cell_name)
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="cell",
            cell_name=clean_cell,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            now=now,
            session_id=session_id,
        )


# ---------------------------------------------------------------------------
# 3. OpenCode Adapter
# ---------------------------------------------------------------------------

class OpenCodeAdapter(SessionHarnessAdapter):
    harness_id = "opencode"
    display_name = "OpenCode"

    def read_session(
        self,
        source_path: str | os.PathLike[str],
        *,
        cwd: str | None = None,
        title: str = "",
        cell_name: str = "",
    ) -> SessionSnapshot:
        path = Path(os.path.abspath(os.path.expanduser(os.fspath(source_path))))
        _check_not_symlink(path)
        if not path.is_file():
            raise SnapshotFormatError(f"OpenCode export file not found: {path.name}")
        raw_bytes = _read_bytes_safe(path)
        if raw_bytes.startswith(SQLITE_MAGIC):
            raise SnapshotFormatError(USER_FACING_STRINGS["opencode_sqlite_refused"])
        try:
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise SnapshotFormatError("OpenCode export is not valid UTF-8 JSON.") from exc

        if not isinstance(doc, dict) or not isinstance(doc.get("info"), dict) or not isinstance(doc.get("messages"), list):
            raise SnapshotFormatError("OpenCode export must be a JSON object with `info` and `messages`.")

        info = doc["info"]
        source_sid = str(info.get("id") or path.stem)
        detected_cwd = cwd or str(info.get("directory") or "")
        detected_title = title or str(info.get("title") or "")

        scrubbed_doc, redactions = _scrub_json_obj(doc)
        compact = json.dumps(scrubbed_doc, separators=(",", ":")) + "\n"

        return SessionSnapshot(
            harness=self.harness_id,
            source_session_id=source_sid,
            cwd=detected_cwd,
            payload=compact.encode("utf-8"),
            filename=f"{source_sid}.json",
            title=detected_title,
            cell_name=cell_name,
            redacted_secrets=redactions,
        )

    def _restore_common(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        mode: str,
        cell_name: str | None,
        harness_home: str | os.PathLike[str] | None,
        active_session_ids: Iterable[str] | None,
        session_id: str | None,
    ) -> RestoreResult:
        self._assert_snapshot_harness(snapshot)
        resolved_dest = _resolve_dest_dir(dest_dir)
        new_sid = self._choose_new_id(snapshot, active_session_ids, session_id, opencode=True)
        root = _resolve_harness_root(self.harness_id, harness_home)
        target = root / "restored" / f"{new_sid}.json"

        _guard_target_path(target, new_sid, active_session_ids)

        if snapshot.payload.startswith(SQLITE_MAGIC):
            raise SnapshotFormatError(USER_FACING_STRINGS["opencode_sqlite_refused"])
        try:
            doc = json.loads(snapshot.text())
        except (ValueError, RecursionError) as exc:
            raise SnapshotFormatError("OpenCode snapshot is not valid JSON.") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("info"), dict) or not isinstance(doc.get("messages"), list):
            raise SnapshotFormatError("OpenCode snapshot must contain `info` and `messages`.")

        scrubbed_doc, _ = _scrub_json_obj(doc)
        now = int(_utc_now(None).timestamp() * 1000) - len(scrubbed_doc["messages"])   # a new message comes after them all
        messages: list[dict[str, Any]] = []
        asked = ""
        for msg in scrubbed_doc["messages"]:
            old = msg.get("info") if isinstance(msg, dict) else None
            parts = msg.get("parts") if isinstance(old, dict) else None
            text = _said_text([p for p in parts if isinstance(p, dict) and p.get("type") == "text"]
                              if isinstance(parts, list) else None)
            if not text.strip() or old.get("role") not in ("user", "assistant"):
                continue
            # `opencode import` wants all these fields, empty ones too: the person's own agent and model go on.
            # OpenCode sorts by the id, which starts with the time; the id of a message it has already is left out.
            n = len(messages)
            mark = f"_{((now + n) << 12) % (1 << 48):012x}{new_sid[-14:]}"
            info = {"id": "msg" + mark, "sessionID": new_sid, "role": old["role"], "time": {"created": now + n}, "agent": ""}
            if old["role"] == "user":
                asked = info["id"]
                info["model"] = {"providerID": "", "modelID": ""}
            else:
                info.update(parentID=asked or info["id"], providerID="", modelID="", mode="", cost=0,
                            path={"cwd": resolved_dest, "root": resolved_dest},
                            tokens={"input": 0, "output": 0, "reasoning": 0, "cache": {"read": 0, "write": 0}})
            messages.append({"info": info, "parts": [
                {"id": "prt" + mark, "sessionID": new_sid, "messageID": info["id"], "type": "text", "text": text}]})
        if not messages:
            raise _nothing_said()
        title = scrubbed_doc["info"].get("title")
        bundle = {"info": {"id": new_sid, "slug": new_sid, "version": "", "directory": resolved_dest,
                           "title": title if isinstance(title, str) else snapshot.title,
                           "time": {"created": now, "updated": now}}, "messages": messages}

        _write_exclusive_utf8(target, json.dumps(bundle, indent=2) + "\n")

        if mode == "cell":
            assert cell_name is not None
            cmd = ["a4sx", "launch", "--harness", "opencode", "--cell", cell_name]
        else:
            cmd = ["opencode", "import", str(target)]

        return RestoreResult(
            harness=self.harness_id,
            mode=mode,
            session_id=new_sid,
            restored_path=str(target),
            dest_dir=resolved_dest,
            cell_name=cell_name,
            launch_command=cmd,
            limitation_note=self.limitation_note(),
            handoff_path=str(target),
        )

    def restore_plain(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="plain",
            cell_name=None,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )

    def restore_as_cell(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        cell_name: str,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        clean_cell = _validate_cell_name(cell_name)
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="cell",
            cell_name=clean_cell,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )


# ---------------------------------------------------------------------------
# 4. Grok Adapter
# ---------------------------------------------------------------------------

class GrokAdapter(SessionHarnessAdapter):
    harness_id = "grok-build"
    display_name = "Grok"

    def read_session(
        self,
        source_path: str | os.PathLike[str],
        *,
        cwd: str | None = None,
        title: str = "",
        cell_name: str = "",
    ) -> SessionSnapshot:
        path = Path(os.path.abspath(os.path.expanduser(os.fspath(source_path))))
        _check_not_symlink(path)
        if path.is_dir():
            log_path = path / GROK_SESSION_LOG
            _check_not_symlink(log_path)
            if not log_path.is_file():
                raise SnapshotFormatError(f"Grok chat folder does not contain `{GROK_SESSION_LOG}`.")
            path = log_path
        else:
            if path.name in GROK_FORBIDDEN_SIDECARS:
                raise SnapshotFormatError(USER_FACING_STRINGS["grok_sidecar_refused"])
            if not path.is_file():
                raise SnapshotFormatError(f"Grok chat log not found: {path.name}")

        raw = _read_text_utf8_safe(path)
        records = _parse_jsonl_records(raw, self.display_name)

        source_sid = ""
        scrubbed_records: list[dict[str, Any]] = []
        redactions = 0
        for rec in records:
            if rec.get("method") not in _GROK_METHODS or not isinstance(rec.get("params"), dict):
                raise SnapshotFormatError(
                    "Grok chat log lines must have `method` (`session/update` or `_x.ai/session/update`) and `params`."
                )
            params = rec["params"]
            if not source_sid and isinstance(params.get("sessionId"), str) and params["sessionId"].strip():
                source_sid = params["sessionId"].strip()
            srec, cnt = _scrub_json_obj(rec)
            scrubbed_records.append(srec)
            redactions += cnt

        if not source_sid:
            source_sid = path.parent.name or "grok-session"

        return SessionSnapshot(
            harness=self.harness_id,
            source_session_id=source_sid,
            cwd=cwd or "",
            payload=_serialize_jsonl(scrubbed_records).encode("utf-8"),
            filename=GROK_SESSION_LOG,
            title=title,
            cell_name=cell_name,
            redacted_secrets=redactions,
        )

    def _restore_common(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        mode: str,
        cell_name: str | None,
        harness_home: str | os.PathLike[str] | None,
        active_session_ids: Iterable[str] | None,
        session_id: str | None,
    ) -> RestoreResult:
        self._assert_snapshot_harness(snapshot)
        resolved_dest = _resolve_dest_dir(dest_dir)
        new_sid = self._choose_new_id(snapshot, active_session_ids, session_id)
        root = _resolve_harness_root(self.harness_id, harness_home)
        target = root / "sessions" / encode_grok_cwd(resolved_dest) / new_sid / GROK_SESSION_LOG

        _guard_target_path(target, new_sid, active_session_ids)

        records = _parse_jsonl_records(snapshot.text(), self.display_name)
        rewritten: list[dict[str, Any]] = []
        for rec in records:
            if rec.get("method") not in _GROK_METHODS or not isinstance(rec.get("params"), dict):
                raise SnapshotFormatError("Grok snapshot contains an invalid update envelope.")
            srec, _ = _scrub_json_obj(rec)
            old, when = srec["params"].get("update"), srec.get("timestamp")
            if isinstance(old, dict) and old.get("sessionUpdate") in ("user_message_chunk", "agent_message_chunk"):
                rewritten.append({
                    "timestamp": when if type(when) is int else 0, "method": "session/update",
                    "params": {"sessionId": new_sid, "update": {
                        "sessionUpdate": old["sessionUpdate"],
                        "content": {"type": "text", "text": _said_text(old.get("content"))}}}})
        if not any(r["params"]["update"]["content"]["text"].strip() for r in rewritten):
            raise _nothing_said()

        _write_exclusive_utf8(target, _serialize_jsonl(rewritten))

        if mode == "cell":
            assert cell_name is not None
            cmd = ["a4sx", "launch", "--harness", "grok", "--cell", cell_name, "--", "--resume", new_sid]
        else:
            cmd = ["grok", "--resume", new_sid]

        return RestoreResult(
            harness=self.harness_id,
            mode=mode,
            session_id=new_sid,
            restored_path=str(target),
            dest_dir=resolved_dest,
            cell_name=cell_name,
            launch_command=cmd,
            limitation_note=self.limitation_note(),
        )

    def restore_plain(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="plain",
            cell_name=None,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )

    def restore_as_cell(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        cell_name: str,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        clean_cell = _validate_cell_name(cell_name)
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="cell",
            cell_name=clean_cell,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )


# ---------------------------------------------------------------------------
# 5. Antigravity Adapter
# ---------------------------------------------------------------------------

def _sanitize_agy_record(rec: dict[str, Any]) -> tuple[dict[str, Any] | None, int]:
    """Validate and sanitize a single Antigravity transcript record."""
    rtype = rec.get("type")
    source = rec.get("source")
    if rtype not in _AGY_TYPES or source not in _AGY_SOURCES:
        raise SnapshotFormatError(
            f"Invalid Antigravity record type/source: {rtype!r}/{source!r}."
        )
    if "step_index" not in rec or "created_at" not in rec:
        raise SnapshotFormatError("Antigravity records require `step_index` and `created_at`.")

    # Drop vendor SYSTEM_MESSAGE records (not user/model turns).
    if rtype == "SYSTEM_MESSAGE" and source == "SYSTEM":
        return None, 0

    cleaned, redactions = _scrub_json_obj(rec)
    if isinstance(cleaned.get("media"), list):
        safe_media = []
        for item in cleaned["media"]:
            if isinstance(item, dict) and isinstance(item.get("mime_type"), str):
                safe_media.append({k: v for k, v in item.items() if k in _AGY_MEDIA_ALLOWED_KEYS})
        cleaned["media"] = safe_media
    return cleaned, redactions


def _render_agy_handoff(
    records: list[dict[str, Any]],
    *,
    session_id: str,
    dest_dir: str,
    title: str,
    cell_name: str | None,
) -> str:
    lines: list[str] = [
        f"# Restored Antigravity Chat ({session_id})",
        "",
        f"- **Folder:** `{dest_dir}`",
    ]
    if title:
        lines.append(f"- **Title:** {title}")
    if cell_name:
        lines.append(f"- **Cell:** `{cell_name}`")
    lines.extend(["", "## Earlier Turns", ""])

    turn_count = 0
    for rec in records:
        rtype = rec.get("type")
        content = rec.get("content")
        if not isinstance(content, str) or not content.strip():
            continue
        if rtype == "USER_INPUT":
            turn_count += 1
            lines.append(f"### User (step {rec.get('step_index')})")
            lines.append("")
            lines.append(content.strip())
            lines.append("")
        elif rtype == "PLANNER_RESPONSE":
            turn_count += 1
            lines.append(f"### Assistant (step {rec.get('step_index')})")
            lines.append("")
            lines.append(content.strip())
            lines.append("")
    if turn_count == 0:
        lines.append("_No text turns were recorded in the saved transcript._")
        lines.append("")
    return "\n".join(lines)


class AntigravityAdapter(SessionHarnessAdapter):
    harness_id = "antigravity"
    display_name = "Antigravity"

    def read_session(
        self,
        source_path: str | os.PathLike[str],
        *,
        cwd: str | None = None,
        title: str = "",
        cell_name: str = "",
    ) -> SessionSnapshot:
        path = Path(os.path.abspath(os.path.expanduser(os.fspath(source_path))))
        _check_not_symlink(path)
        if not path.is_file():
            raise SnapshotFormatError(f"Antigravity transcript file not found: {path.name}")
        raw = _read_text_utf8_safe(path)
        records = _parse_jsonl_records(raw, self.display_name)

        kept: list[dict[str, Any]] = []
        redactions = 0
        for rec in records:
            cleaned, cnt = _sanitize_agy_record(rec)
            redactions += cnt
            if cleaned is not None:
                kept.append(cleaned)

        if not kept:
            raise SnapshotFormatError("Antigravity transcript contained no restorable records.")

        source_sid = path.parent.name if path.name in ("transcript.jsonl", "transcript_full.jsonl") else path.stem
        return SessionSnapshot(
            harness=self.harness_id,
            source_session_id=source_sid,
            cwd=cwd or "",
            payload=_serialize_jsonl(kept).encode("utf-8"),
            filename="transcript.jsonl",
            title=title,
            cell_name=cell_name,
            redacted_secrets=redactions,
        )

    def _restore_common(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        mode: str,
        cell_name: str | None,
        harness_home: str | os.PathLike[str] | None,
        active_session_ids: Iterable[str] | None,
        session_id: str | None,
    ) -> RestoreResult:
        self._assert_snapshot_harness(snapshot)
        resolved_dest = _resolve_dest_dir(dest_dir)
        new_sid = self._choose_new_id(snapshot, active_session_ids, session_id)
        root = _resolve_harness_root(self.harness_id, harness_home)
        out_dir = root / "restored" / new_sid
        handoff_path = out_dir / "handoff.md"
        transcript_path = out_dir / "transcript.jsonl"

        _guard_target_path(handoff_path, new_sid, active_session_ids)
        _guard_target_path(transcript_path, new_sid, active_session_ids)

        records = _parse_jsonl_records(snapshot.text(), self.display_name)
        sanitized: list[dict[str, Any]] = []
        for rec in records:
            cleaned, _ = _sanitize_agy_record(rec)
            if cleaned is not None:
                sanitized.append(cleaned)

        handoff_md = _render_agy_handoff(
            sanitized,
            session_id=new_sid,
            dest_dir=resolved_dest,
            title=snapshot.title,
            cell_name=cell_name,
        )

        _write_exclusive_utf8(transcript_path, _serialize_jsonl(sanitized))
        try:
            _write_exclusive_utf8(handoff_path, handoff_md)
        except Exception:
            try:
                transcript_path.unlink()
            except OSError:
                pass
            raise

        if mode == "cell":
            assert cell_name is not None
            cmd = ["a4sx", "launch", "--harness", "agy", "--cell", cell_name]
        else:
            cmd = ["agy", "--cwd", resolved_dest]

        return RestoreResult(
            harness=self.harness_id,
            mode=mode,
            session_id=new_sid,
            restored_path=str(handoff_path),
            dest_dir=resolved_dest,
            cell_name=cell_name,
            launch_command=cmd,
            limitation_note=self.limitation_note(),
            handoff_path=str(handoff_path),
        )

    def restore_plain(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="plain",
            cell_name=None,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )

    def restore_as_cell(
        self,
        snapshot: SessionSnapshot,
        dest_dir: str | os.PathLike[str],
        *,
        cell_name: str,
        harness_home: str | os.PathLike[str] | None = None,
        active_session_ids: Iterable[str] | None = None,
        now: _dt.datetime | None = None,
        session_id: str | None = None,
    ) -> RestoreResult:
        clean_cell = _validate_cell_name(cell_name)
        return self._restore_common(
            snapshot,
            dest_dir,
            mode="cell",
            cell_name=clean_cell,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            session_id=session_id,
        )


# ---------------------------------------------------------------------------
# Registry & high-level convenience API
# ---------------------------------------------------------------------------

_ADAPTERS: dict[str, SessionHarnessAdapter] = {
    "claude-code": ClaudeCodeAdapter(),
    "codex-cli": CodexAdapter(),
    "opencode": OpenCodeAdapter(),
    "grok-build": GrokAdapter(),
    "antigravity": AntigravityAdapter(),
}


def get_adapter(harness: str) -> SessionHarnessAdapter:
    """Return the adapter instance for any supported harness ID or alias."""
    return _ADAPTERS[normalize_harness_id(harness)]


def all_limitation_notes() -> dict[str, str | None]:
    """Return `{harness_id: limitation_note()}` for all 5 supported harnesses."""
    return {hid: adapter.limitation_note() for hid, adapter in _ADAPTERS.items()}


def detect_harness_from_bytes(data: bytes, filename: str = "") -> str | None:
    """Sniff which of the 5 harnesses produced `data`, or return None if unknown."""
    if not data or data.startswith(SQLITE_MAGIC):
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    stripped = text.lstrip()
    if not stripped:
        return None

    # OpenCode export: single JSON object with `info` and `messages`
    try:
        whole = json.loads(stripped)
        if isinstance(whole, dict) and isinstance(whole.get("info"), dict) and isinstance(whole.get("messages"), list):
            return "opencode"
    except (ValueError, RecursionError):
        pass

    # JSONL formats: inspect first non-empty line
    for raw in stripped.split("\n"):
        line = raw.strip()
        if not line:
            continue
        try:
            first = json.loads(line)
        except (ValueError, RecursionError):
            return None
        if not isinstance(first, dict):
            return None
        if first.get("type") == "session_meta" and isinstance(first.get("payload"), dict):
            return "codex-cli"
        if first.get("method") in _GROK_METHODS and isinstance(first.get("params"), dict):
            return "grok-build"
        if (
            "step_index" in first
            and first.get("source") in _AGY_SOURCES
            and first.get("type") in _AGY_TYPES
            and "created_at" in first
        ):
            return "antigravity"
        if "sessionId" in first or first.get("type") in ("user", "assistant", "system", "summary"):
            return "claude-code"
        return None
    return None


def save_session(
    source_path: str | os.PathLike[str],
    *,
    harness: str | None = None,
    cwd: str | None = None,
    title: str = "",
    cell_name: str = "",
) -> SessionSnapshot:
    """Read and scrub a session from `source_path` (auto-detecting harness if omitted)."""
    path = Path(os.path.abspath(os.path.expanduser(os.fspath(source_path))))
    if harness is not None:
        return get_adapter(harness).read_session(path, cwd=cwd, title=title, cell_name=cell_name)

    if path.is_dir() and (path / GROK_SESSION_LOG).is_file():
        return get_adapter("grok-build").read_session(path, cwd=cwd, title=title, cell_name=cell_name)

    _check_not_symlink(path)
    if not path.is_file():
        raise SnapshotFormatError(f"Chat file not found: {path.name}")
    raw = _read_bytes_safe(path)
    if raw.startswith(SQLITE_MAGIC):
        raise SnapshotFormatError(USER_FACING_STRINGS["opencode_sqlite_refused"])
    detected = detect_harness_from_bytes(raw, filename=path.name)
    if detected is None:
        raise UnsupportedHarnessError(f"Could not detect a supported harness for {path.name!r}.")
    return get_adapter(detected).read_session(path, cwd=cwd, title=title, cell_name=cell_name)


def restore_session(
    snapshot: SessionSnapshot,
    dest_dir: str | os.PathLike[str],
    *,
    as_cell: bool = False,
    cell_name: str | None = None,
    harness_home: str | os.PathLike[str] | None = None,
    active_session_ids: Iterable[str] | None = None,
    now: _dt.datetime | None = None,
    session_id: str | None = None,
) -> RestoreResult:
    """Bring `snapshot` back into its native harness, either plainly or as a cell."""
    adapter = get_adapter(snapshot.harness)
    if as_cell:
        effective_cell = cell_name or snapshot.cell_name
        if not effective_cell:
            raise SessionHarnessError("cell_name is required when as_cell=True.")
        return adapter.restore_as_cell(
            snapshot,
            dest_dir,
            cell_name=effective_cell,
            harness_home=harness_home,
            active_session_ids=active_session_ids,
            now=now,
            session_id=session_id,
        )
    return adapter.restore_plain(
        snapshot,
        dest_dir,
        harness_home=harness_home,
        active_session_ids=active_session_ids,
        now=now,
        session_id=session_id,
    )
