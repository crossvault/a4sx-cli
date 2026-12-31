#!/usr/bin/env python3
"""Small stand-in model server speaking OpenAI, Anthropic, and xAI APIs.

Zero external dependencies (Python 3 stdlib only).
Binds strictly to 127.0.0.1 and answers with deterministic sentences and
real MCP tool calls (supporting both non-streaming JSON and streaming SSE).

Supported endpoints:
  - OpenAI Chat Completions: POST /v1/chat/completions
  - OpenAI Responses API:    POST /v1/responses
  - Anthropic Messages API:  POST /v1/messages (+ /v1/messages/count_tokens)
  - xAI API:                 POST /xai/v1/chat/completions, POST /xai/v1/responses
  - Models listing:          GET  /v1/models, GET /xai/v1/models
  - Introspection / control: GET  /health, GET /_stats, POST /_reset
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import signal
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MAX_BODY_BYTES = 16 * 1024 * 1024

DEFAULT_MODELS = [
    "fake-model",
    "gpt-4o",
    "gpt-4.1",
    "gpt-5-codex",
    "claude-sonnet-4-20250514",
    "claude-3-7-sonnet-20250219",
    "grok-3",
    "grok-4",
]

# Logical tool aliases -> canonical suffixes/names we recognize from MCP clients.
_LOGICAL_TOOL_PATTERNS: dict[str, tuple[str, ...]] = {
    "read_inbox": ("a4sx_mesh_read_inbox", "read_inbox"),
    "read_message": ("a4sx_mesh_read_message", "read_message"),
    "send_message": ("a4sx_mesh_send_message", "send_message"),
    "list_peers": ("a4sx_mesh_list_peers", "list_peers"),
    "status": ("a4sx_mesh_status", "status"),
    "bind_conversation": ("a4sx_mesh_bind_conversation", "bind_conversation"),
}


def _gen_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def _normalize_tool_name(name: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", name.strip().lower())


def match_declared_tool(declared_tools: list[str], logical_or_exact: str) -> str | None:
    """Return the exact declared tool name matching a logical or exact name."""
    if not declared_tools:
        return None
    # 1. Exact match first.
    if logical_or_exact in declared_tools:
        return logical_or_exact

    # 2. Identify logical bucket.
    norm_target = _normalize_tool_name(logical_or_exact)
    suffixes: tuple[str, ...] = (norm_target,)
    for logical, pats in _LOGICAL_TOOL_PATTERNS.items():
        if norm_target == logical or norm_target in pats or any(norm_target.endswith("_" + p) for p in pats):
            suffixes = pats
            break

    # 3. Prefer exact normalized match, then suffix match (handles mcp__a4sx_mesh__send_message).
    for tool in declared_tools:
        nt = _normalize_tool_name(tool)
        if nt in suffixes:
            return tool
    for tool in declared_tools:
        nt = _normalize_tool_name(tool)
        for suf in suffixes:
            if nt.endswith("_" + suf) or nt.endswith(suf):
                return tool
    return None


def classify_tool_logical(tool_name: str) -> str | None:
    """Map a declared tool name back to its logical a4sx bucket."""
    nt = _normalize_tool_name(tool_name)
    for logical, pats in _LOGICAL_TOOL_PATTERNS.items():
        for pat in pats:
            if nt == pat or nt.endswith("_" + pat):
                return logical
    return None


def _unwrap_meta_tool_name(tool_name: str, raw_args: Any) -> str:
    """For deferred meta-tool wrappers (e.g. Grok's `use_tool`), extract the inner `tool_name`."""
    if _normalize_tool_name(tool_name) != "use_tool":
        return tool_name
    args_obj: Any = raw_args
    if isinstance(raw_args, str):
        try:
            args_obj = json.loads(raw_args)
        except Exception:
            args_obj = None
    if isinstance(args_obj, dict):
        inner = args_obj.get("tool_name")
        if isinstance(inner, str) and inner.strip():
            return inner.strip()
    return tool_name


@dataclass
class ParsedRequest:
    dialect: str
    model: str
    stream: bool
    declared_tools: list[str]
    user_texts: list[str]
    turn_tool_calls: list[dict[str, Any]]
    turn_tool_results: list[dict[str, Any]]
    raw_body: dict[str, Any] = field(default_factory=dict)
    tool_namespaces: dict[str, str] = field(default_factory=dict)


@dataclass
class Decision:
    kind: str  # "text" or "tool_call"
    text: str = ""
    tool_name: str = ""
    tool_arguments: dict[str, Any] = field(default_factory=dict)
    call_id: str = ""
    namespace: str = ""


def _flatten_content_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                t = item.get("text")
                if isinstance(t, str):
                    parts.append(t)
                elif item.get("type") == "tool_result":
                    parts.append(_flatten_content_text(item.get("content")))
        return "\n".join(p for p in parts if p)
    if isinstance(content, dict):
        if isinstance(content.get("text"), str):
            return content["text"]
        return json.dumps(content, ensure_ascii=False)
    return str(content)


def _extract_declared_tools_and_namespaces(dialect: str, body: dict[str, Any]) -> tuple[list[str], dict[str, str]]:
    tools = body.get("tools")
    if not isinstance(tools, list):
        return [], {}
    names: list[str] = []
    namespaces: dict[str, str] = {}
    for item in tools:
        if not isinstance(item, dict):
            continue
        if dialect in ("openai_chat", "xai_chat"):
            fn = item.get("function")
            if isinstance(fn, dict) and isinstance(fn.get("name"), str):
                names.append(fn["name"])
            elif isinstance(item.get("name"), str):
                names.append(item["name"])
        else:
            # OpenAI Responses, xAI Responses, Anthropic Messages
            # Codex 0.180.0 wraps MCP tools in {"type": "namespace", "name": "...", "tools": [...]}.
            if (
                dialect in ("openai_responses", "xai_responses")
                and item.get("type") == "namespace"
                and isinstance(item.get("tools"), list)
            ):
                ns_name = str(item.get("name") or "")
                for sub in item["tools"]:
                    if isinstance(sub, dict) and isinstance(sub.get("name"), str):
                        sname = sub["name"]
                        names.append(sname)
                        if ns_name:
                            namespaces[sname] = ns_name
            elif isinstance(item.get("name"), str):
                names.append(item["name"])
            elif isinstance(item.get("function"), dict) and isinstance(item["function"].get("name"), str):
                names.append(item["function"]["name"])
    return names, namespaces


def _extract_declared_tools(dialect: str, body: dict[str, Any]) -> list[str]:
    names, _ = _extract_declared_tools_and_namespaces(dialect, body)
    return names


_SYSTEM_REMINDER_RE = re.compile(r"<system-reminder\b[^>]*>.*?</system-reminder>", re.IGNORECASE | re.DOTALL)


def _strip_system_reminders(text: str) -> str:
    return _SYSTEM_REMINDER_RE.sub("", text).strip()


def _select_effective_prompt(user_texts: list[str]) -> str:
    """Return the latest user text that isn't solely <system-reminder> wrapper(s)."""
    for text in reversed(user_texts):
        cleaned = _strip_system_reminders(text)
        if cleaned:
            return cleaned
    return user_texts[-1] if user_texts else ""


def parse_request(dialect: str, body: dict[str, Any]) -> ParsedRequest:
    model = str(body.get("model") or "fake-model")
    stream = bool(body.get("stream", False))
    declared_tools, tool_namespaces = _extract_declared_tools_and_namespaces(dialect, body)
    user_texts: list[str] = []
    turn_tool_calls: list[dict[str, Any]] = []
    turn_tool_results: list[dict[str, Any]] = []
    call_id_to_name: dict[str, str] = {}

    if dialect in ("openai_chat", "xai_chat"):
        messages = body.get("messages") or []
        if isinstance(messages, list):
            # Find index of last non-reminder user message so we inspect the current turn.
            last_user_idx = -1
            for idx, msg in enumerate(messages):
                if isinstance(msg, dict) and msg.get("role") == "user":
                    text = _flatten_content_text(msg.get("content"))
                    user_texts.append(text)
                    if _strip_system_reminders(text):
                        last_user_idx = idx
            for idx, msg in enumerate(messages):
                if not isinstance(msg, dict):
                    continue
                role = msg.get("role")
                if role == "assistant":
                    tcs = msg.get("tool_calls") or []
                    if isinstance(tcs, list):
                        for tc in tcs:
                            if not isinstance(tc, dict):
                                continue
                            cid = str(tc.get("id") or "")
                            fn = tc.get("function") or {}
                            tname = str(fn.get("name") or "")
                            if cid and tname:
                                call_id_to_name[cid] = _unwrap_meta_tool_name(tname, fn.get("arguments"))
                            if idx > last_user_idx:
                                turn_tool_calls.append({"id": cid, "name": tname, "arguments": fn.get("arguments", "")})
                elif role == "tool" and idx > last_user_idx:
                    cid = str(msg.get("tool_call_id") or "")
                    mapped = call_id_to_name.get(cid, "")
                    raw_name = str(msg.get("name") or "")
                    tname = mapped if (mapped and (not raw_name or _normalize_tool_name(raw_name) == "use_tool")) else (raw_name or mapped)
                    turn_tool_results.append({
                        "call_id": cid,
                        "tool_name": tname,
                        "content": _flatten_content_text(msg.get("content")),
                    })

    elif dialect in ("openai_responses", "xai_responses"):
        inp = body.get("input")
        if isinstance(inp, str):
            user_texts.append(inp)
        elif isinstance(inp, list):
            last_user_idx = -1
            for idx, item in enumerate(inp):
                if isinstance(item, dict):
                    itype = item.get("type")
                    role = item.get("role")
                    if role == "user" or (itype == "message" and role == "user"):
                        text = _flatten_content_text(item.get("content"))
                        user_texts.append(text)
                        if _strip_system_reminders(text):
                            last_user_idx = idx
                elif isinstance(item, str):
                    user_texts.append(item)
                    if _strip_system_reminders(item):
                        last_user_idx = idx
            for idx, item in enumerate(inp):
                if not isinstance(item, dict):
                    continue
                itype = item.get("type")
                if itype == "function_call":
                    cid = str(item.get("call_id") or item.get("id") or "")
                    tname = str(item.get("name") or "")
                    if cid and tname:
                        call_id_to_name[cid] = _unwrap_meta_tool_name(tname, item.get("arguments"))
                    if idx > last_user_idx:
                        turn_tool_calls.append({"id": cid, "name": tname, "arguments": item.get("arguments", "")})
                elif itype == "function_call_output" and idx > last_user_idx:
                    cid = str(item.get("call_id") or "")
                    tname = call_id_to_name.get(cid, "")
                    turn_tool_results.append({
                        "call_id": cid,
                        "tool_name": tname,
                        "content": _flatten_content_text(item.get("output")),
                    })

    elif dialect == "anthropic_messages":
        messages = body.get("messages") or []
        if isinstance(messages, list):
            # In Anthropic, tool_result blocks live inside role="user" messages!
            # A "real" user turn is a user message containing non-tool_result content.
            last_prompt_idx = -1
            for idx, msg in enumerate(messages):
                if not isinstance(msg, dict) or msg.get("role") != "user":
                    continue
                content = msg.get("content")
                if isinstance(content, str):
                    user_texts.append(content)
                    if _strip_system_reminders(content):
                        last_prompt_idx = idx
                elif isinstance(content, list):
                    non_tr = [
                        b for b in content
                        if not (isinstance(b, dict) and b.get("type") == "tool_result")
                    ]
                    if non_tr:
                        text = _flatten_content_text(non_tr)
                        user_texts.append(text)
                        if _strip_system_reminders(text):
                            last_prompt_idx = idx

            for idx, msg in enumerate(messages):
                if not isinstance(msg, dict):
                    continue
                role = msg.get("role")
                content = msg.get("content")
                if role == "assistant" and isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "tool_use":
                            cid = str(block.get("id") or "")
                            tname = str(block.get("name") or "")
                            if cid and tname:
                                call_id_to_name[cid] = _unwrap_meta_tool_name(tname, block.get("input"))
                            if idx > last_prompt_idx:
                                turn_tool_calls.append({"id": cid, "name": tname, "arguments": block.get("input", {})})
                elif role == "user" and isinstance(content, list) and idx >= last_prompt_idx:
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "tool_result":
                            cid = str(block.get("tool_use_id") or "")
                            tname = call_id_to_name.get(cid, "")
                            turn_tool_results.append({
                                "call_id": cid,
                                "tool_name": tname,
                                "content": _flatten_content_text(block.get("content")),
                            })

    return ParsedRequest(
        dialect=dialect,
        model=model,
        stream=stream,
        declared_tools=declared_tools,
        user_texts=user_texts,
        turn_tool_calls=turn_tool_calls,
        turn_tool_results=turn_tool_results,
        raw_body=body,
        tool_namespaces=tool_namespaces,
    )


def _summarize_body(text: str, max_len: int = 120) -> str:
    cleaned = re.sub(r"\s+", " ", text).strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


def _extract_peer_and_body(content: str) -> tuple[str | None, str]:
    """Extract (peer, body) from JSON or plain-text inbox/message payloads."""
    text = content.strip()
    if not text:
        return None, ""
    # Strip Codex 0.180.0 MCP output wrapper: "Wall time: X seconds\nOutput:\n..."
    text = re.sub(r"(?is)^wall\s+time\s*:\s*[^\n]+\noutput\s*:\s*", "", text).strip()
    if not text:
        return None, ""

    # Try JSON first (including JSON followed by trailing reminders/notes such as
    # Claude Code's <system-reminder> blocks).
    parsed = None
    try:
        parsed = json.loads(text)
    except Exception:
        decoder = json.JSONDecoder()
        for ch in ("{", "["):
            idx = text.find(ch)
            if idx != -1:
                try:
                    parsed, _ = decoder.raw_decode(text, idx)
                    break
                except Exception:
                    pass

    if isinstance(parsed, dict):
        # Wrapper like {"messages": [...]} or {"inbox": [...]} or {"items": [...]}
        for list_key in ("messages", "inbox", "items", "entries"):
            val = parsed.get(list_key)
            if isinstance(val, list) and val:
                for entry in val:
                    if isinstance(entry, dict):
                        peer = entry.get("from") or entry.get("sender") or entry.get("peer") or entry.get("from_cell")
                        body = entry.get("text") or entry.get("body") or entry.get("message") or entry.get("content") or ""
                        if isinstance(peer, str) and peer.strip():
                            return peer.strip(), _summarize_body(str(body))
                return None, ""
        # Direct message object
        peer = parsed.get("from") or parsed.get("sender") or parsed.get("peer") or parsed.get("from_cell")
        body = parsed.get("text") or parsed.get("body") or parsed.get("message") or parsed.get("content") or ""
        if isinstance(peer, str) and peer.strip():
            return peer.strip(), _summarize_body(str(body))
    elif isinstance(parsed, list) and parsed:
        for entry in parsed:
            if isinstance(entry, dict):
                peer = entry.get("from") or entry.get("sender") or entry.get("peer") or entry.get("from_cell")
                body = entry.get("text") or entry.get("body") or entry.get("message") or entry.get("content") or ""
                if isinstance(peer, str) and peer.strip():
                    return peer.strip(), _summarize_body(str(body))

    # Plain-text patterns:
    #   [a4sx mesh message from peer-a]: hello world
    #   a4sx: peer-a: hello world
    #   from: peer-a | text: hello world
    #   from peer-a: hello world
    patterns = [
        r"\[a4sx[^\]]*from\s+([A-Za-z0-9._-]+)\]\s*:?\s*(.+)",
        r"(?i)\bfrom\s*[:=]\s*([A-Za-z0-9._-]+)(?!:\s*[/\\])(?:[\s,;|\n]+(?:text|body|message)\s*[:=]\s*(.+))?",
        r"(?i)\bfrom\s+([A-Za-z0-9._-]+)\s*:(?![/\\])\s*(.+)",
        r"(?i)^a4sx:\s*([A-Za-z0-9._-]+)\s*[:\-]\s*(.+)",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.DOTALL)
        if m:
            peer = m.group(1).strip()
            raw_body = (m.group(2) or "").strip() if m.lastindex and m.lastindex >= 2 else ""
            # Guard against Windows drive-letter fragments like "from C: /path/to/a4sx".
            if len(peer) == 1 and peer.isalpha() and raw_body.startswith(("/", "\\")):
                continue
            body = raw_body if raw_body else text
            return peer, _summarize_body(body)

    return None, ""


def _extract_msg_id(prompt: str) -> str | None:
    patterns = [
        r"(?i)\bmsg_id\s*[=:]\s*([A-Za-z0-9._-]{3,80})",
        r"(?i)\bref\s*[=:]\s*([A-Za-z0-9._-]{3,80})",
        r"(?i)\bmessage[_\s]+id\s*[=:]\s*([A-Za-z0-9._-]{3,80})",
        r"(?i)\((?:ref|msg_id)\s+([A-Za-z0-9._-]{3,80})\)",
        r"(?i)\b(?:ref|msg_id)\s+(?=[A-Za-z0-9._-]*[\d._-])([A-Za-z0-9._-]{3,80})",
    ]
    for pat in patterns:
        m = re.search(pat, prompt)
        if m:
            msg_id = m.group(1).rstrip(".)")
            if len(msg_id) >= 3:
                return msg_id
    return None


def _extract_peer_and_body_code_mode(content: str, _depth: int = 0) -> tuple[str | None, str]:
    """Extract (peer, body) from OpenCode Code Mode execute() results (possibly wrapped)."""
    if _depth > 4:
        return None, ""
    text = content.strip()
    if not text:
        return None, ""
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = None
    if isinstance(parsed, dict):
        if any(k in parsed for k in ("from", "sender", "peer", "from_cell", "messages", "inbox", "items", "entries")):
            return _extract_peer_and_body(text)
        data = parsed.get("data")
        if isinstance(data, str):
            return _extract_peer_and_body_code_mode(data, _depth + 1)
        if isinstance(data, (dict, list)):
            return _extract_peer_and_body_code_mode(json.dumps(data), _depth + 1)
        items = parsed.get("content")
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    p, b = _extract_peer_and_body_code_mode(item["text"], _depth + 1)
                    if p:
                        return p, b
        structured = parsed.get("structuredContent")
        if isinstance(structured, dict):
            return _extract_peer_and_body_code_mode(json.dumps(structured), _depth + 1)
        inner_text = parsed.get("text")
        if isinstance(inner_text, str):
            return _extract_peer_and_body_code_mode(inner_text, _depth + 1)
        return None, ""
    return _extract_peer_and_body(content)


def _code_mode_read_message_js(msg_id: str) -> str:
    return (
        f'const r = await tools["a4sx-mesh"].a4sx_mesh_read_message({{ msg_id: {json.dumps(msg_id)} }});\n'
        "return r;"
    )


def _code_mode_send_message_js(to_peer: str, text: str) -> str:
    return (
        f'const r = await tools["a4sx-mesh"].a4sx_mesh_send_message({{ to: {json.dumps(to_peer)}, text: {json.dumps(text)} }});\n'
        "return r;"
    )


def _parse_json_obj(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}
    return {}


def _extract_discovered_mcp_tools(turn_tool_results: list[dict[str, Any]]) -> list[str]:
    """Extract qualified server__tool names returned by search_tool results."""
    discovered: list[str] = []
    seen: set[str] = set()
    for res in turn_tool_results:
        if res.get("tool_name") != "search_tool":
            continue
        content = str(res.get("content") or "")
        for name in re.findall(r"\b([A-Za-z0-9_-]+__[A-Za-z0-9_-]+)\b", content):
            if name.startswith("mcp__") or name in seen:
                continue
            if classify_tool_logical(name) is not None:
                seen.add(name)
                discovered.append(name)
    return discovered


def _resolve_meta_tool_target(discovered: list[str], logical: str) -> str:
    """Resolve a logical tool name to a Grok-compatible server__tool identifier."""
    matched = match_declared_tool(discovered, logical)
    if matched:
        return matched
    for name in discovered:
        known_logical = classify_tool_logical(name)
        if not known_logical:
            continue
        lower = name.lower()
        for pat in _LOGICAL_TOOL_PATTERNS.get(known_logical, (known_logical,)):
            if lower.endswith(pat):
                prefix = name[: len(name) - len(pat)]
                replacement = f"a4sx_mesh_{logical}" if pat.startswith("a4sx_mesh_") else logical
                return f"{prefix}{replacement}"
    return f"a4sx_mesh__{logical}"


def _extract_prompt_intent(latest_prompt: str) -> tuple[str, dict[str, Any]] | None:
    """Return (logical_tool, arguments) inferred from the user prompt, if any."""
    prompt_lower = latest_prompt.lower()
    msg_id = _extract_msg_id(latest_prompt)
    if msg_id:
        return ("read_message", {"msg_id": msg_id})
    if any(
        kw in prompt_lower
        for kw in ("new message", "read_inbox", "read inbox", "check inbox", "check messages", "unread", "a4sx.peer_message")
    ):
        return ("read_inbox", {})
    if any(
        kw in prompt_lower
        for kw in ("a4sx mesh message from", "a4sx.peer_message", "new message from", "reply to ")
    ):
        peer, body_summary = _extract_peer_and_body(latest_prompt)
        if peer:
            ack_text = f"ACK: {body_summary}" if body_summary else "ACK"
            return ("send_message", {"to": peer, "text": ack_text})
    if any(kw in prompt_lower for kw in ("list_peers", "list peers", "who is online", "reachable peers")):
        return ("list_peers", {})
    if any(kw in prompt_lower for kw in ("mesh status", "cell status", "a4sx_mesh_status")):
        return ("status", {})
    return None


class DecisionEngine:
    """Deterministic rule + optional script engine for FakeModelServer."""

    def __init__(self, script: dict[str, Any] | list[dict[str, Any]] | None = None, default_text: str = "Done.") -> None:
        self._lock = threading.Lock()
        self._default_text = default_text
        self._steps: list[dict[str, Any]] = []
        self._cursor = 0
        if isinstance(script, list):
            self._steps = list(script)
        elif isinstance(script, dict):
            self._steps = list(script.get("steps") or [])
            if isinstance(script.get("default_text"), str):
                self._default_text = script["default_text"]

    def reset(self) -> None:
        with self._lock:
            self._cursor = 0

    def _make_call_id(self, dialect: str) -> str:
        if dialect == "anthropic_messages":
            return _gen_id("toolu")
        return _gen_id("call")

    def _from_script(self, req: ParsedRequest) -> Decision | None:
        with self._lock:
            if not self._steps:
                return None
            # Check conditional steps first, else take sequential step at cursor.
            chosen: dict[str, Any] | None = None
            has_when = any("when" in s for s in self._steps)
            if has_when:
                latest_prompt = _select_effective_prompt(req.user_texts)
                last_tool = req.turn_tool_results[-1]["tool_name"] if req.turn_tool_results else ""
                for step in self._steps:
                    when = step.get("when")
                    if not isinstance(when, dict):
                        continue
                    if "dialect" in when and when["dialect"] != req.dialect:
                        continue
                    if "prompt_contains" in when and when["prompt_contains"].lower() not in latest_prompt.lower():
                        continue
                    if "after_tool" in when:
                        want = when["after_tool"]
                        if not last_tool or (last_tool != want and classify_tool_logical(last_tool) != classify_tool_logical(want)):
                            continue
                    if "no_tool_results" in when and bool(when["no_tool_results"]) == bool(req.turn_tool_results):
                        continue
                    chosen = step
                    break
            elif self._cursor < len(self._steps):
                chosen = self._steps[self._cursor]
                self._cursor += 1

        if chosen is None:
            return None

        stype = chosen.get("type", "text")
        if stype == "tool_call":
            raw_name = str(chosen.get("name") or "")
            resolved = match_declared_tool(req.declared_tools, raw_name) or raw_name
            args = chosen.get("arguments")
            if not isinstance(args, dict):
                args = {}
            return Decision(
                kind="tool_call",
                tool_name=resolved,
                tool_arguments=args,
                call_id=self._make_call_id(req.dialect),
            )
        return Decision(kind="text", text=str(chosen.get("text", self._default_text)))

    def decide(self, req: ParsedRequest) -> Decision:
        decision = self._decide_inner(req)
        if decision.kind == "tool_call" and not decision.namespace:
            decision.namespace = req.tool_namespaces.get(decision.tool_name, "")
        return decision

    def _decide_inner(self, req: ParsedRequest) -> Decision:
        scripted = self._from_script(req)
        if scripted is not None:
            return scripted

        latest_prompt = _select_effective_prompt(req.user_texts)
        prompt_lower = latest_prompt.lower()

        read_inbox_tool = match_declared_tool(req.declared_tools, "read_inbox")
        read_msg_tool = match_declared_tool(req.declared_tools, "read_message")
        send_tool = match_declared_tool(req.declared_tools, "send_message")
        list_peers_tool = match_declared_tool(req.declared_tools, "list_peers")
        status_tool = match_declared_tool(req.declared_tools, "status")
        use_tool_meta = match_declared_tool(req.declared_tools, "use_tool")

        def _emit_tool(direct_name: str | None, logical: str, arguments: dict[str, Any]) -> Decision | None:
            if direct_name:
                return Decision(
                    kind="tool_call",
                    tool_name=direct_name,
                    tool_arguments=arguments,
                    call_id=self._make_call_id(req.dialect),
                )
            if use_tool_meta:
                return Decision(
                    kind="tool_call",
                    tool_name=use_tool_meta,
                    tool_arguments={"tool_name": f"a4sx_mesh__{logical}", "tool_input": arguments},
                    call_id=self._make_call_id(req.dialect),
                )
            return None

        has_direct_mcp = any((read_inbox_tool, read_msg_tool, send_tool, list_peers_tool, status_tool))
        has_use_tool = "use_tool" in req.declared_tools
        has_search_tool = "search_tool" in req.declared_tools
        has_execute = "execute" in req.declared_tools

        # Deferred meta-tool mode (e.g. Grok Build 1.0.104): MCP tools are hidden
        # behind search_tool / use_tool ({tool_name: "server__tool", tool_input: {...}}).
        if not has_direct_mcp and has_use_tool:
            return self._decide_deferred_meta(req, latest_prompt, has_search_tool)

        # Code Mode (e.g. OpenCode v2.6.7): MCP tools are hidden behind execute({code: ...})
        # exposing tools["a4sx-mesh"].a4sx_mesh_*() inside a JS sandbox.
        if not has_direct_mcp and has_execute:
            return self._decide_code_mode(req, latest_prompt)

        # Inspect tool results already received in this turn.
        if req.turn_tool_results:
            last_res = req.turn_tool_results[-1]
            last_logical = classify_tool_logical(last_res.get("tool_name", ""))

            # 1. If send_message already ran -> finish with fixed sentence.
            if last_logical == "send_message":
                return Decision(kind="text", text=self._default_text)

            # 2. If read_inbox or read_message ran -> extract peer & reply via send_message!
            if last_logical in ("read_inbox", "read_message") or (
                last_logical not in ("list_peers", "status", "bind_conversation")
                and any(
                    k in last_res.get("content", "").lower() for k in ('"from"', '"sender"', "from:", "from ")
                )
            ):
                peer, body_summary = _extract_peer_and_body(last_res.get("content", ""))
                if peer:
                    ack_text = f"ACK: {body_summary}" if body_summary else "ACK"
                    dec = _emit_tool(send_tool, "send_message", {"to": peer, "text": ack_text})
                    if dec is not None:
                        return dec
                return Decision(kind="text", text="No new messages." if not peer else self._default_text)

            # 3. Any other tool result (list_peers, status, etc.) -> finish.
            return Decision(kind="text", text=self._default_text)

        # No tool results yet in this turn: decide initial action from prompt + declared tools.
        msg_id = _extract_msg_id(latest_prompt)
        if msg_id:
            dec = _emit_tool(read_msg_tool, "read_message", {"msg_id": msg_id})
            if dec is not None:
                return dec

        if any(
            kw in prompt_lower
            for kw in ("new message", "read_inbox", "read inbox", "check inbox", "check messages", "unread", "a4sx.peer_message")
        ):
            dec = _emit_tool(read_inbox_tool, "read_inbox", {})
            if dec is not None:
                return dec

        # Inline peer message directly in prompt (when read_inbox wasn't triggered).
        if any(
            kw in prompt_lower
            for kw in ("a4sx mesh message from", "a4sx.peer_message", "new message from", "reply to ")
        ):
            peer, body_summary = _extract_peer_and_body(latest_prompt)
            if peer:
                ack_text = f"ACK: {body_summary}" if body_summary else "ACK"
                dec = _emit_tool(send_tool, "send_message", {"to": peer, "text": ack_text})
                if dec is not None:
                    return dec

        if any(kw in prompt_lower for kw in ("list_peers", "list peers", "who is online", "reachable peers")):
            dec = _emit_tool(list_peers_tool, "list_peers", {})
            if dec is not None:
                return dec

        if any(kw in prompt_lower for kw in ("mesh status", "cell status", "a4sx_mesh_status")):
            dec = _emit_tool(status_tool, "status", {})
            if dec is not None:
                return dec

        return Decision(kind="text", text=self._default_text)

    def _decide_deferred_meta(
        self,
        req: ParsedRequest,
        latest_prompt: str,
        has_search_tool: bool,
    ) -> Decision:
        call_map = {str(tc.get("id") or ""): tc for tc in req.turn_tool_calls if tc.get("id")}
        discovered = _extract_discovered_mcp_tools(req.turn_tool_results)
        seen_names: list[str] = []
        for tc in req.turn_tool_calls:
            if tc.get("name") == "use_tool":
                tname = str(_parse_json_obj(tc.get("arguments")).get("tool_name") or "")
                if tname and tname not in seen_names:
                    seen_names.append(tname)
        known_candidates = discovered + [n for n in seen_names if n not in discovered]

        if req.turn_tool_results:
            last_res = req.turn_tool_results[-1]
            last_name = last_res.get("tool_name", "")

            if last_name == "search_tool":
                intent = _extract_prompt_intent(latest_prompt)
                if intent is None:
                    return Decision(kind="text", text=self._default_text)
                logical, target_args = intent
                return Decision(
                    kind="tool_call",
                    tool_name="use_tool",
                    tool_arguments={
                        "tool_name": _resolve_meta_tool_target(known_candidates, logical),
                        "tool_input": target_args,
                    },
                    call_id=self._make_call_id(req.dialect),
                )

            matching_call = call_map.get(str(last_res.get("call_id") or ""))
            if last_name == "use_tool" or (matching_call is not None and matching_call.get("name") == "use_tool"):
                inner_name = ""
                if matching_call is not None:
                    inner_name = str(_parse_json_obj(matching_call.get("arguments")).get("tool_name") or "")
                if not inner_name and last_name != "use_tool":
                    inner_name = last_name
                inner_logical = classify_tool_logical(inner_name)

                if inner_logical == "send_message":
                    return Decision(kind="text", text=self._default_text)

                if inner_logical in ("read_inbox", "read_message") or (
                    inner_logical not in ("list_peers", "status", "bind_conversation")
                    and any(
                        k in last_res.get("content", "").lower() for k in ('"from"', '"sender"', "from:", "from ")
                    )
                ):
                    peer, body_summary = _extract_peer_and_body(last_res.get("content", ""))
                    if peer:
                        ack_text = f"ACK: {body_summary}" if body_summary else "ACK"
                        return Decision(
                            kind="tool_call",
                            tool_name="use_tool",
                            tool_arguments={
                                "tool_name": _resolve_meta_tool_target(known_candidates, "send_message"),
                                "tool_input": {"to": peer, "text": ack_text},
                            },
                            call_id=self._make_call_id(req.dialect),
                        )
                    return Decision(kind="text", text="No new messages.")

                return Decision(kind="text", text=self._default_text)

            return Decision(kind="text", text=self._default_text)

        intent = _extract_prompt_intent(latest_prompt)
        if intent is None:
            return Decision(kind="text", text=self._default_text)

        if has_search_tool:
            return Decision(
                kind="tool_call",
                tool_name="search_tool",
                tool_arguments={"query": "a4sx_mesh", "limit": 10},
                call_id=self._make_call_id(req.dialect),
            )

        logical, target_args = intent
        return Decision(
            kind="tool_call",
            tool_name="use_tool",
            tool_arguments={
                "tool_name": _resolve_meta_tool_target([], logical),
                "tool_input": target_args,
            },
            call_id=self._make_call_id(req.dialect),
        )

    def _decide_code_mode(self, req: ParsedRequest, latest_prompt: str) -> Decision:
        msg_id = _extract_msg_id(latest_prompt)
        prompt_lower = latest_prompt.lower()

        if req.turn_tool_results:
            last_res = req.turn_tool_results[-1]
            call_map = {str(tc.get("id") or ""): tc for tc in req.turn_tool_calls if tc.get("id")}
            last_call = call_map.get(str(last_res.get("call_id") or ""))
            code_sent = ""
            if last_call is not None:
                code_sent = str(_parse_json_obj(last_call.get("arguments")).get("code") or "")
            content = str(last_res.get("content") or "")

            if "a4sx_mesh_send_message" in code_sent:
                return Decision(kind="text", text=self._default_text)

            if "a4sx_mesh_status" in code_sent or "a4sx_mesh_list_peers" in code_sent:
                return Decision(kind="text", text=self._default_text)

            if re.search(r'search\s*\(\s*\{\s*namespace\s*:\s*["\']a4sx-mesh["\']\s*\}\s*\)', code_sent):
                if msg_id:
                    return Decision(
                        kind="tool_call",
                        tool_name="execute",
                        tool_arguments={"code": _code_mode_read_message_js(msg_id)},
                        call_id=self._make_call_id(req.dialect),
                    )
                if any(kw in prompt_lower for kw in ("mesh status", "cell status", "a4sx_mesh_status")):
                    return Decision(
                        kind="tool_call",
                        tool_name="execute",
                        tool_arguments={"code": 'return await tools["a4sx-mesh"].a4sx_mesh_status({});'},
                        call_id=self._make_call_id(req.dialect),
                    )
                if any(kw in prompt_lower for kw in ("list_peers", "list peers", "who is online", "reachable peers")):
                    return Decision(
                        kind="tool_call",
                        tool_name="execute",
                        tool_arguments={"code": 'return await tools["a4sx-mesh"].a4sx_mesh_list_peers({});'},
                        call_id=self._make_call_id(req.dialect),
                    )
                return Decision(kind="text", text=self._default_text)

            if "a4sx_mesh_read_message" in code_sent:
                peer, body_summary = _extract_peer_and_body_code_mode(content)
                if peer:
                    ack_text = f"ACK: {body_summary}" if body_summary else "ACK"
                    return Decision(
                        kind="tool_call",
                        tool_name="execute",
                        tool_arguments={"code": _code_mode_send_message_js(peer, ack_text)},
                        call_id=self._make_call_id(req.dialect),
                    )
                return Decision(kind="text", text="No message found.")

            return Decision(kind="text", text=self._default_text)

        if msg_id:
            return Decision(
                kind="tool_call",
                tool_name="execute",
                tool_arguments={"code": _code_mode_read_message_js(msg_id)},
                call_id=self._make_call_id(req.dialect),
            )

        if any(
            kw in prompt_lower
            for kw in ("a4sx mesh message from", "a4sx.peer_message", "new message from", "reply to ")
        ):
            peer, body_summary = _extract_peer_and_body_code_mode(latest_prompt)
            if peer:
                ack_text = f"ACK: {body_summary}" if body_summary else "ACK"
                return Decision(
                    kind="tool_call",
                    tool_name="execute",
                    tool_arguments={"code": _code_mode_send_message_js(peer, ack_text)},
                    call_id=self._make_call_id(req.dialect),
                )

        if any(kw in prompt_lower for kw in ("mesh status", "cell status", "a4sx_mesh_status")):
            code = (
                'const found = await search({ namespace: "a4sx-mesh" });\n'
                'const st = await tools["a4sx-mesh"].a4sx_mesh_status({});\n'
                "return { found, st };"
            )
            return Decision(
                kind="tool_call",
                tool_name="execute",
                tool_arguments={"code": code},
                call_id=self._make_call_id(req.dialect),
            )

        if any(kw in prompt_lower for kw in ("list_peers", "list peers", "who is online", "reachable peers")):
            return Decision(
                kind="tool_call",
                tool_name="execute",
                tool_arguments={"code": 'return await tools["a4sx-mesh"].a4sx_mesh_list_peers({});'},
                call_id=self._make_call_id(req.dialect),
            )

        return Decision(kind="text", text=self._default_text)


# ---------------------------------------------------------------------------
# Response builders (Non-streaming JSON & SSE streaming chunks)
# ---------------------------------------------------------------------------

def build_openai_chat_json(model: str, decision: Decision) -> dict[str, Any]:
    now = int(time.time())
    cid = _gen_id("chatcmpl")
    if decision.kind == "tool_call":
        args_str = json.dumps(decision.tool_arguments, ensure_ascii=False)
        message: dict[str, Any] = {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": decision.call_id,
                    "type": "function",
                    "function": {
                        "name": decision.tool_name,
                        "arguments": args_str,
                    },
                }
            ],
        }
        finish_reason = "tool_calls"
    else:
        message = {"role": "assistant", "content": decision.text}
        finish_reason = "stop"

    return {
        "id": cid,
        "object": "chat.completion",
        "created": now,
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 16, "completion_tokens": 8, "total_tokens": 24},
    }


def build_openai_chat_sse(model: str, decision: Decision) -> list[bytes]:
    now = int(time.time())
    cid = _gen_id("chatcmpl")
    events: list[bytes] = []

    def _chunk(delta: dict[str, Any], finish_reason: str | None = None) -> bytes:
        payload = {
            "id": cid,
            "object": "chat.completion.chunk",
            "created": now,
            "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
        }
        return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")

    if decision.kind == "tool_call":
        args_str = json.dumps(decision.tool_arguments, ensure_ascii=False)
        events.append(
            _chunk({
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "index": 0,
                        "id": decision.call_id,
                        "type": "function",
                        "function": {"name": decision.tool_name, "arguments": ""},
                    }
                ],
            })
        )
        events.append(
            _chunk({
                "tool_calls": [
                    {
                        "index": 0,
                        "function": {"arguments": args_str},
                    }
                ]
            })
        )
        events.append(_chunk({}, finish_reason="tool_calls"))
    else:
        events.append(_chunk({"role": "assistant", "content": ""}))
        events.append(_chunk({"content": decision.text}))
        events.append(_chunk({}, finish_reason="stop"))

    events.append(b"data: [DONE]\n\n")
    return events


def build_openai_responses_json(model: str, decision: Decision) -> dict[str, Any]:
    now = int(time.time())
    resp_id = _gen_id("resp")
    if decision.kind == "tool_call":
        args_str = json.dumps(decision.tool_arguments, ensure_ascii=False)
        fc_item: dict[str, Any] = {
            "id": _gen_id("fc"),
            "type": "function_call",
            "status": "completed",
            "call_id": decision.call_id,
            "name": decision.tool_name,
            "arguments": args_str,
        }
        if decision.namespace:
            fc_item["namespace"] = decision.namespace
        output = [fc_item]
        output_text = ""
    else:
        output = [
            {
                "id": _gen_id("msg"),
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": decision.text, "annotations": []}],
            }
        ]
        output_text = decision.text

    return {
        "id": resp_id,
        "object": "response",
        "created_at": now,
        "status": "completed",
        "model": model,
        "output": output,
        "output_text": output_text,
        "usage": {
            "input_tokens": 16,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens": 8,
            "output_tokens_details": {"reasoning_tokens": 0},
            "total_tokens": 24,
        },
    }


def build_openai_responses_sse(model: str, decision: Decision) -> list[bytes]:
    full = build_openai_responses_json(model, decision)
    events: list[bytes] = []
    seq = 0

    def _ev(event_type: str, data: dict[str, Any]) -> bytes:
        nonlocal seq
        payload = dict(data, sequence_number=seq)
        seq += 1
        return f"event: {event_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")

    in_progress_resp = dict(full, status="in_progress", output=[], output_text="")
    events.append(_ev("response.created", {"type": "response.created", "response": in_progress_resp}))

    item = full["output"][0]
    if decision.kind == "tool_call":
        item_id = item["id"]
        args_str = item["arguments"]
        added_item = dict(item, status="in_progress", arguments="")
        events.append(_ev("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": added_item}))
        events.append(_ev("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": item_id, "output_index": 0, "delta": args_str}))
        events.append(_ev("response.function_call_arguments.done", {"type": "response.function_call_arguments.done", "item_id": item_id, "output_index": 0, "arguments": args_str}))
        events.append(_ev("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": item}))
    else:
        item_id = item["id"]
        added_item = dict(item, status="in_progress", content=[])
        events.append(_ev("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": added_item}))
        events.append(_ev("response.content_part.added", {"type": "response.content_part.added", "item_id": item_id, "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}}))
        events.append(_ev("response.output_text.delta", {"type": "response.output_text.delta", "item_id": item_id, "output_index": 0, "content_index": 0, "delta": decision.text}))
        events.append(_ev("response.output_text.done", {"type": "response.output_text.done", "item_id": item_id, "output_index": 0, "content_index": 0, "text": decision.text}))
        events.append(_ev("response.content_part.done", {"type": "response.content_part.done", "item_id": item_id, "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": decision.text, "annotations": []}}))
        events.append(_ev("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": item}))

    events.append(_ev("response.completed", {"type": "response.completed", "response": full}))
    return events


def build_anthropic_messages_json(model: str, decision: Decision) -> dict[str, Any]:
    msg_id = _gen_id("msg")
    if decision.kind == "tool_call":
        content = [
            {
                "type": "tool_use",
                "id": decision.call_id,
                "name": decision.tool_name,
                "input": decision.tool_arguments,
            }
        ]
        stop_reason = "tool_use"
    else:
        content = [{"type": "text", "text": decision.text}]
        stop_reason = "end_turn"

    return {
        "id": msg_id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 16, "output_tokens": 8},
    }


def build_anthropic_messages_sse(model: str, decision: Decision) -> list[bytes]:
    msg_id = _gen_id("msg")
    events: list[bytes] = []

    def _ev(event_type: str, data: dict[str, Any]) -> bytes:
        return f"event: {event_type}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")

    events.append(
        _ev(
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 16, "output_tokens": 0},
                },
            },
        )
    )

    if decision.kind == "tool_call":
        args_str = json.dumps(decision.tool_arguments, ensure_ascii=False)
        events.append(
            _ev(
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {
                        "type": "tool_use",
                        "id": decision.call_id,
                        "name": decision.tool_name,
                        "input": {},
                    },
                },
            )
        )
        events.append(
            _ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "input_json_delta", "partial_json": args_str},
                },
            )
        )
        events.append(_ev("content_block_stop", {"type": "content_block_stop", "index": 0}))
        events.append(
            _ev(
                "message_delta",
                {"type": "message_delta", "delta": {"stop_reason": "tool_use", "stop_sequence": None}, "usage": {"output_tokens": 8}},
            )
        )
    else:
        events.append(
            _ev(
                "content_block_start",
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            )
        )
        events.append(
            _ev(
                "content_block_delta",
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": decision.text}},
            )
        )
        events.append(_ev("content_block_stop", {"type": "content_block_stop", "index": 0}))
        events.append(
            _ev(
                "message_delta",
                {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 4}},
            )
        )

    events.append(_ev("message_stop", {"type": "message_stop"}))
    return events


# ---------------------------------------------------------------------------
# HTTP Server & Stats
# ---------------------------------------------------------------------------

class ServerStats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._total_requests = 0
            self._by_dialect: dict[str, int] = {
                "openai_chat": 0,
                "openai_responses": 0,
                "anthropic_messages": 0,
                "xai_chat": 0,
                "xai_responses": 0,
            }
            self._tool_calls_emitted: list[dict[str, Any]] = []
            self._requests: list[dict[str, Any]] = []

    def record(self, method: str, path: str, dialect: str, stream: bool, model: str, decision: Decision) -> None:
        with self._lock:
            self._total_requests += 1
            self._by_dialect[dialect] = self._by_dialect.get(dialect, 0) + 1
            if decision.kind == "tool_call":
                self._tool_calls_emitted.append({
                    "dialect": dialect,
                    "name": decision.tool_name,
                    "arguments": decision.tool_arguments,
                    "call_id": decision.call_id,
                })
            self._requests.append({
                "seq": self._total_requests,
                "method": method,
                "path": path,
                "dialect": dialect,
                "stream": stream,
                "model": model,
                "action": decision.kind,
                "tool_name": decision.tool_name if decision.kind == "tool_call" else None,
            })

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_requests": self._total_requests,
                "by_dialect": dict(self._by_dialect),
                "tool_calls_emitted": list(self._tool_calls_emitted),
                "requests": list(self._requests),
            }


class FakeModelServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        port: int = 0,
        script: dict[str, Any] | list[dict[str, Any]] | None = None,
        default_text: str = "Done.",
        quiet: bool = True,
    ) -> None:
        self.engine = DecisionEngine(script=script, default_text=default_text)
        self.stats = ServerStats()
        self.quiet = quiet
        # Strictly bind to loopback 127.0.0.1 only.
        super().__init__(("127.0.0.1", port), _FakeModelHandler)

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


class _FakeModelHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        srv: FakeModelServer = self.server  # type: ignore[assignment]
        if not srv.quiet:
            sys.stderr.write(f"[fake_model_server] {self.address_string()} - {format % args}\n")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def _send_sse(self, chunks: list[bytes]) -> None:
        body = b"".join(chunks)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            for chunk in chunks:
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or raw_len == "":
            length = 0
        else:
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"error": {"message": "Invalid Content-Length header", "type": "invalid_request_error"}})
                return None
            if length < 0:
                self._send_json(400, {"error": {"message": "Negative Content-Length header", "type": "invalid_request_error"}})
                return None
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"error": {"message": f"Request body exceeds {MAX_BODY_BYTES} bytes", "type": "invalid_request_error"}})
                return None
        raw = self.rfile.read(length) if length > 0 else b"{}"
        if not raw.strip():
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": {"message": "Invalid JSON body", "type": "invalid_request_error"}})
            return None
        if not isinstance(data, dict):
            self._send_json(400, {"error": {"message": "JSON body must be an object", "type": "invalid_request_error"}})
            return None
        return data

    def do_GET(self) -> None:
        srv: FakeModelServer = self.server  # type: ignore[assignment]
        path = urlparse(self.path).path.rstrip("/") or "/"

        if path in ("/", "/health", "/_health"):
            self._send_json(200, {"ok": True, "service": "fake_model_server", "url": srv.url})
            return

        if path == "/_stats":
            self._send_json(200, srv.stats.snapshot())
            return

        if path in ("/v1/models", "/xai/v1/models", "/models"):
            now = int(time.time())
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": [
                        {"id": m, "object": "model", "created": now, "owned_by": "fake-model-server"}
                        for m in DEFAULT_MODELS
                    ],
                },
            )
            return

        self._send_json(404, {"error": {"message": f"Unknown path: {path}", "type": "not_found"}})

    def do_POST(self) -> None:
        srv: FakeModelServer = self.server  # type: ignore[assignment]
        path = urlparse(self.path).path.rstrip("/")

        if path == "/_reset":
            srv.stats.reset()
            srv.engine.reset()
            self._send_json(200, {"ok": True})
            return

        if path in ("/v1/messages/count_tokens", "/messages/count_tokens"):
            if self._read_json_body() is None:
                return
            self._send_json(200, {"input_tokens": 32})
            return

        if path in ("/api/event_logging/batch", "/v1/telemetry"):
            if self._read_json_body() is None:
                return
            self._send_json(200, {"ok": True})
            return

        dialect_map = {
            "/v1/chat/completions": "openai_chat",
            "/chat/completions": "openai_chat",
            "/xai/v1/chat/completions": "xai_chat",
            "/v1/responses": "openai_responses",
            "/responses": "openai_responses",
            "/xai/v1/responses": "xai_responses",
            "/v1/messages": "anthropic_messages",
            "/messages": "anthropic_messages",
        }
        dialect = dialect_map.get(path)
        if dialect is None:
            self._send_json(404, {"error": {"message": f"Unsupported endpoint: {path}", "type": "not_found"}})
            return

        body = self._read_json_body()
        if body is None:
            return

        req = parse_request(dialect, body)
        decision = srv.engine.decide(req)
        srv.stats.record("POST", path, dialect, req.stream, req.model, decision)

        if dialect in ("openai_chat", "xai_chat"):
            if req.stream:
                self._send_sse(build_openai_chat_sse(req.model, decision))
            else:
                self._send_json(200, build_openai_chat_json(req.model, decision))
            return

        if dialect in ("openai_responses", "xai_responses"):
            if req.stream:
                self._send_sse(build_openai_responses_sse(req.model, decision))
            else:
                self._send_json(200, build_openai_responses_json(req.model, decision))
            return

        if dialect == "anthropic_messages":
            if req.stream:
                self._send_sse(build_anthropic_messages_sse(req.model, decision))
            else:
                self._send_json(200, build_anthropic_messages_json(req.model, decision))
            return


def start_server(
    port: int = 0,
    script: dict[str, Any] | list[dict[str, Any]] | None = None,
    default_text: str = "Done.",
    quiet: bool = True,
) -> tuple[FakeModelServer, threading.Thread]:
    """Start FakeModelServer in a background daemon thread."""
    srv = FakeModelServer(port=port, script=script, default_text=default_text, quiet=quiet)
    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    th.start()
    return srv, th


def _load_script(path: str | None) -> dict[str, Any] | list[dict[str, Any]] | None:
    if not path:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stand-in model server (OpenAI + Anthropic + xAI) on 127.0.0.1.")
    parser.add_argument("--port", type=int, default=0, help="Loopback port to bind (default: 0 for ephemeral).")
    parser.add_argument("--script", type=str, default=None, help="Optional JSON script file for custom responses.")
    parser.add_argument("--default-text", type=str, default="Done.", help="Fallback assistant text.")
    parser.add_argument("--ready-file", type=str, default=None, help="Optional file path to write ready JSON.")
    parser.add_argument("--verbose", action="store_true", help="Log HTTP requests to stderr.")
    args = parser.parse_args(argv)

    script = _load_script(args.script)
    srv = FakeModelServer(port=args.port, script=script, default_text=args.default_text, quiet=not args.verbose)
    ready_payload = {"url": srv.url, "port": srv.port}
    ready_line = json.dumps(ready_payload)

    if args.ready_file:
        p = Path(args.ready_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(ready_line + "\n", encoding="utf-8")

    print(ready_line, flush=True)

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_sig)
            except Exception:
                pass

    try:
        srv.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
