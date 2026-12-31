"""Comprehensive tests for B1: tools/fake_model_server (OpenAI + Anthropic + xAI)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from tools.fake_model_server.run_with_cell import (
    SUPPORTED_PROGRAMS,
    _default_throwaway_home,
    _is_within_dir,
    prepare_isolated_environment,
    should_use_devnull_stdin,
    start_mock_cell_relay,
)
from tools.fake_model_server.server import (
    _extract_msg_id,
    _extract_peer_and_body,
    _extract_peer_and_body_code_mode,
    _select_effective_prompt,
    start_server,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVER_SCRIPT = REPO_ROOT / "tools" / "fake_model_server" / "server.py"
LAUNCHER_SCRIPT = REPO_ROOT / "tools" / "fake_model_server" / "run_with_cell.py"


def _http_get_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def _http_post_json(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def _http_post_sse(url: str, payload: dict[str, Any]) -> list[tuple[str | None, str]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200
        assert "text/event-stream" in (resp.headers.get("Content-Type") or "")
        raw = resp.read().decode("utf-8")

    events: list[tuple[str | None, str]] = []
    cur_event: str | None = None
    cur_data: list[str] = []
    for line in raw.splitlines():
        if line.startswith("event:"):
            cur_event = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            cur_data.append(line.split(":", 1)[1].strip())
        elif line == "":
            if cur_data:
                events.append((cur_event, "\n".join(cur_data)))
            cur_event = None
            cur_data = []
    if cur_data:
        events.append((cur_event, "\n".join(cur_data)))
    return events


@pytest.fixture()
def model_server():
    srv, _ = start_server(port=0, quiet=True)
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _openai_chat_tools() -> list[dict[str, Any]]:
    return [
        {"type": "function", "function": {"name": "a4sx_mesh_read_inbox", "parameters": {"type": "object"}}},
        {"type": "function", "function": {"name": "a4sx_mesh_read_message", "parameters": {"type": "object"}}},
        {"type": "function", "function": {"name": "a4sx_mesh_send_message", "parameters": {"type": "object"}}},
        {"type": "function", "function": {"name": "a4sx_mesh_list_peers", "parameters": {"type": "object"}}},
        {"type": "function", "function": {"name": "a4sx_mesh_status", "parameters": {"type": "object"}}},
    ]


def _openai_responses_tools() -> list[dict[str, Any]]:
    return [
        {"type": "function", "name": "a4sx_mesh_read_inbox", "parameters": {"type": "object"}},
        {"type": "function", "name": "a4sx_mesh_read_message", "parameters": {"type": "object"}},
        {"type": "function", "name": "a4sx_mesh_send_message", "parameters": {"type": "object"}},
        {"type": "function", "name": "a4sx_mesh_list_peers", "parameters": {"type": "object"}},
    ]


def _anthropic_tools_prefixed() -> list[dict[str, Any]]:
    return [
        {"name": "mcp__a4sx_mesh__read_inbox", "input_schema": {"type": "object"}},
        {"name": "mcp__a4sx_mesh__read_message", "input_schema": {"type": "object"}},
        {"name": "mcp__a4sx_mesh__send_message", "input_schema": {"type": "object"}},
        {"name": "mcp__a4sx_mesh__list_peers", "input_schema": {"type": "object"}},
    ]


# ---------------------------------------------------------------------------
# 1. Server lifecycle, loopback binding, models, health, stats
# ---------------------------------------------------------------------------

def test_server_health_models_and_count_tokens(model_server):
    assert model_server.url.startswith("http://127.0.0.1:")
    health = _http_get_json(f"{model_server.url}/health")
    assert health["ok"] is True

    models = _http_get_json(f"{model_server.url}/v1/models")
    ids = {m["id"] for m in models["data"]}
    assert {"gpt-4o", "gpt-5-codex", "claude-sonnet-4-20250514", "grok-3"}.issubset(ids)

    xai_models = _http_get_json(f"{model_server.url}/xai/v1/models")
    assert xai_models["object"] == "list"

    tokens = _http_post_json(f"{model_server.url}/v1/messages/count_tokens", {"model": "claude-sonnet-4-20250514", "messages": []})
    assert tokens["input_tokens"] > 0


def test_server_cli_ephemeral_port_and_ready_file(tmp_path: Path):
    ready_file = tmp_path / "ready.json"
    proc = subprocess.Popen(
        [sys.executable, str(SERVER_SCRIPT), "--port", "0", "--ready-file", str(ready_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        first_line = proc.stdout.readline().strip()
        info = json.loads(first_line)
        assert info["url"].startswith("http://127.0.0.1:")
        assert isinstance(info["port"], int) and info["port"] > 0
        assert json.loads(ready_file.read_text(encoding="utf-8")) == info

        health = _http_get_json(f"{info['url']}/health")
        assert health["ok"] is True
    finally:
        proc.terminate()
        proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# 2. OpenAI Chat Completions (non-streaming + SSE streaming + tool-call loop)
# ---------------------------------------------------------------------------

def test_openai_chat_fixed_sentence_json_and_sse(model_server):
    res = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello"}]},
    )
    assert res["choices"][0]["message"]["content"] == "Done."
    assert res["choices"][0]["finish_reason"] == "stop"

    events = _http_post_sse(
        f"{model_server.url}/v1/chat/completions",
        {"model": "gpt-4o", "stream": True, "messages": [{"role": "user", "content": "Hello"}]},
    )
    assert events[-1][1] == "[DONE]"
    chunks = [json.loads(d) for _, d in events[:-1]]
    text = "".join((c["choices"][0]["delta"].get("content") or "") for c in chunks)
    assert text == "Done."
    assert chunks[-1]["choices"][0]["finish_reason"] == "stop"


@pytest.mark.parametrize("stream", [False, True])
def test_openai_chat_tool_loop_read_inbox_to_send_to_done(model_server, stream: bool):
    tools = _openai_chat_tools()
    messages: list[dict[str, Any]] = [{"role": "user", "content": "You have a new message in your inbox."}]

    # Turn 1: expect a4sx_mesh_read_inbox
    if not stream:
        r1 = _http_post_json(f"{model_server.url}/v1/chat/completions", {"model": "gpt-4o", "messages": messages, "tools": tools})
        tc1 = r1["choices"][0]["message"]["tool_calls"][0]
        call_id_1 = tc1["id"]
        name_1 = tc1["function"]["name"]
        args_1 = json.loads(tc1["function"]["arguments"])
    else:
        ev1 = _http_post_sse(f"{model_server.url}/v1/chat/completions", {"model": "gpt-4o", "stream": True, "messages": messages, "tools": tools})
        assert ev1[-1][1] == "[DONE]"
        chunks = [json.loads(d) for _, d in ev1[:-1]]
        tc_head = chunks[0]["choices"][0]["delta"]["tool_calls"][0]
        call_id_1 = tc_head["id"]
        name_1 = tc_head["function"]["name"]
        args_str_1 = "".join(c["choices"][0]["delta"].get("tool_calls", [{}])[0].get("function", {}).get("arguments", "") for c in chunks)
        args_1 = json.loads(args_str_1)

    assert name_1 == "a4sx_mesh_read_inbox"
    assert args_1 == {}

    # Turn 2: feed inbox result -> expect a4sx_mesh_send_message
    messages.append({
        "role": "assistant",
        "content": None,
        "tool_calls": [{"id": call_id_1, "type": "function", "function": {"name": name_1, "arguments": "{}"}}],
    })
    messages.append({
        "role": "tool",
        "tool_call_id": call_id_1,
        "content": json.dumps({"messages": [{"from": "peer-win", "text": "ping from windows"}]}),
    })

    if not stream:
        r2 = _http_post_json(f"{model_server.url}/v1/chat/completions", {"model": "gpt-4o", "messages": messages, "tools": tools})
        tc2 = r2["choices"][0]["message"]["tool_calls"][0]
        call_id_2 = tc2["id"]
        name_2 = tc2["function"]["name"]
        args_2 = json.loads(tc2["function"]["arguments"])
    else:
        ev2 = _http_post_sse(f"{model_server.url}/v1/chat/completions", {"model": "gpt-4o", "stream": True, "messages": messages, "tools": tools})
        chunks2 = [json.loads(d) for _, d in ev2[:-1]]
        tc_head2 = chunks2[0]["choices"][0]["delta"]["tool_calls"][0]
        call_id_2 = tc_head2["id"]
        name_2 = tc_head2["function"]["name"]
        args_str_2 = "".join(c["choices"][0]["delta"].get("tool_calls", [{}])[0].get("function", {}).get("arguments", "") for c in chunks2)
        args_2 = json.loads(args_str_2)

    assert name_2 == "a4sx_mesh_send_message"
    assert args_2 == {"to": "peer-win", "text": "ACK: ping from windows"}

    # Turn 3: feed send result -> expect "Done."
    messages.append({
        "role": "assistant",
        "content": None,
        "tool_calls": [{"id": call_id_2, "type": "function", "function": {"name": name_2, "arguments": json.dumps(args_2)}}],
    })
    messages.append({
        "role": "tool",
        "tool_call_id": call_id_2,
        "content": json.dumps({"ok": True}),
    })

    if not stream:
        r3 = _http_post_json(f"{model_server.url}/v1/chat/completions", {"model": "gpt-4o", "messages": messages, "tools": tools})
        assert r3["choices"][0]["message"]["content"] == "Done."
    else:
        ev3 = _http_post_sse(f"{model_server.url}/v1/chat/completions", {"model": "gpt-4o", "stream": True, "messages": messages, "tools": tools})
        chunks3 = [json.loads(d) for _, d in ev3[:-1]]
        text3 = "".join((c["choices"][0]["delta"].get("content") or "") for c in chunks3)
        assert text3 == "Done."


# ---------------------------------------------------------------------------
# 3. OpenAI Responses API (non-streaming + SSE streaming + tool-call loop)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("stream", [False, True])
def test_openai_responses_tool_loop_and_pointer_ref(model_server, stream: bool):
    tools = _openai_responses_tools()
    inp: list[dict[str, Any]] = [
        {"type": "message", "role": "user", "content": "Long message arrived: msg_id=abc_987"}
    ]

    # Turn 1: expect a4sx_mesh_read_message with msg_id=abc_987
    if not stream:
        r1 = _http_post_json(f"{model_server.url}/v1/responses", {"model": "gpt-5-codex", "input": inp, "tools": tools})
        fc1 = r1["output"][0]
        assert fc1["type"] == "function_call"
        call_id_1, name_1, args_1 = fc1["call_id"], fc1["name"], json.loads(fc1["arguments"])
    else:
        ev1 = _http_post_sse(f"{model_server.url}/v1/responses", {"model": "gpt-5-codex", "stream": True, "input": inp, "tools": tools})
        ev_names = [e for e, _ in ev1]
        assert "response.created" in ev_names
        assert "response.function_call_arguments.delta" in ev_names
        assert ev_names[-1] == "response.completed"
        completed = json.loads(ev1[-1][1])["response"]
        fc1 = completed["output"][0]
        call_id_1, name_1, args_1 = fc1["call_id"], fc1["name"], json.loads(fc1["arguments"])

    assert name_1 == "a4sx_mesh_read_message"
    assert args_1 == {"msg_id": "abc_987"}

    # Turn 2: feed read_message result -> expect send_message
    inp.append({"type": "function_call", "call_id": call_id_1, "name": name_1, "arguments": json.dumps(args_1)})
    inp.append({"type": "function_call_output", "call_id": call_id_1, "output": json.dumps({"from": "codex-peer", "body": "status check"})})

    if not stream:
        r2 = _http_post_json(f"{model_server.url}/v1/responses", {"model": "gpt-5-codex", "input": inp, "tools": tools})
        fc2 = r2["output"][0]
    else:
        ev2 = _http_post_sse(f"{model_server.url}/v1/responses", {"model": "gpt-5-codex", "stream": True, "input": inp, "tools": tools})
        fc2 = json.loads(ev2[-1][1])["response"]["output"][0]

    assert fc2["name"] == "a4sx_mesh_send_message"
    assert json.loads(fc2["arguments"]) == {"to": "codex-peer", "text": "ACK: status check"}

    # Turn 3: feed send_message result -> expect final text "Done."
    inp.append({"type": "function_call", "call_id": fc2["call_id"], "name": fc2["name"], "arguments": fc2["arguments"]})
    inp.append({"type": "function_call_output", "call_id": fc2["call_id"], "output": '{"ok": true}'})

    if not stream:
        r3 = _http_post_json(f"{model_server.url}/v1/responses", {"model": "gpt-5-codex", "input": inp, "tools": tools})
        assert r3["output_text"] == "Done."
    else:
        ev3 = _http_post_sse(f"{model_server.url}/v1/responses", {"model": "gpt-5-codex", "stream": True, "input": inp, "tools": tools})
        ev_names3 = [e for e, _ in ev3]
        assert "response.output_text.delta" in ev_names3
        assert json.loads(ev3[-1][1])["response"]["output_text"] == "Done."


# ---------------------------------------------------------------------------
# 4. Anthropic Messages API (non-streaming + SSE streaming + MCP-prefixed loop)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("stream", [False, True])
def test_anthropic_messages_tool_loop_with_mcp_prefix(model_server, stream: bool):
    tools = _anthropic_tools_prefixed()
    messages: list[dict[str, Any]] = [{"role": "user", "content": "New message arrived, please check inbox."}]

    # Turn 1: expect mcp__a4sx_mesh__read_inbox
    if not stream:
        r1 = _http_post_json(
            f"{model_server.url}/v1/messages",
            {"model": "claude-sonnet-4-20250514", "max_tokens": 256, "messages": messages, "tools": tools},
        )
        assert r1["stop_reason"] == "tool_use"
        tu1 = r1["content"][0]
        call_id_1, name_1, input_1 = tu1["id"], tu1["name"], tu1["input"]
    else:
        ev1 = _http_post_sse(
            f"{model_server.url}/v1/messages",
            {"model": "claude-sonnet-4-20250514", "max_tokens": 256, "stream": True, "messages": messages, "tools": tools},
        )
        ev_types = [e for e, _ in ev1]
        assert ev_types[0] == "message_start"
        assert ev_types[-1] == "message_stop"
        start_blk = next(json.loads(d)["content_block"] for e, d in ev1 if e == "content_block_start")
        json_parts = [json.loads(d)["delta"]["partial_json"] for e, d in ev1 if e == "content_block_delta"]
        call_id_1 = start_blk["id"]
        name_1 = start_blk["name"]
        input_1 = json.loads("".join(json_parts))

    assert name_1 == "mcp__a4sx_mesh__read_inbox"
    assert input_1 == {}

    # Turn 2: tool_result inside role="user" -> expect mcp__a4sx_mesh__send_message
    messages.append({"role": "assistant", "content": [{"type": "tool_use", "id": call_id_1, "name": name_1, "input": input_1}]})
    messages.append({
        "role": "user",
        "content": [{"type": "tool_result", "tool_use_id": call_id_1, "content": "[a4sx mesh message from peer-linux]: hello claude"}],
    })

    if not stream:
        r2 = _http_post_json(
            f"{model_server.url}/v1/messages",
            {"model": "claude-sonnet-4-20250514", "max_tokens": 256, "messages": messages, "tools": tools},
        )
        tu2 = r2["content"][0]
        call_id_2, name_2, input_2 = tu2["id"], tu2["name"], tu2["input"]
    else:
        ev2 = _http_post_sse(
            f"{model_server.url}/v1/messages",
            {"model": "claude-sonnet-4-20250514", "max_tokens": 256, "stream": True, "messages": messages, "tools": tools},
        )
        start_blk2 = next(json.loads(d)["content_block"] for e, d in ev2 if e == "content_block_start")
        json_parts2 = [json.loads(d)["delta"]["partial_json"] for e, d in ev2 if e == "content_block_delta"]
        call_id_2 = start_blk2["id"]
        name_2 = start_blk2["name"]
        input_2 = json.loads("".join(json_parts2))

    assert name_2 == "mcp__a4sx_mesh__send_message"
    assert input_2 == {"to": "peer-linux", "text": "ACK: hello claude"}

    # Turn 3: tool_result for send -> expect "Done."
    messages.append({"role": "assistant", "content": [{"type": "tool_use", "id": call_id_2, "name": name_2, "input": input_2}]})
    messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": call_id_2, "content": "sent ok"}]})

    if not stream:
        r3 = _http_post_json(
            f"{model_server.url}/v1/messages",
            {"model": "claude-sonnet-4-20250514", "max_tokens": 256, "messages": messages, "tools": tools},
        )
        assert r3["stop_reason"] == "end_turn"
        assert r3["content"][0]["text"] == "Done."
    else:
        ev3 = _http_post_sse(
            f"{model_server.url}/v1/messages",
            {"model": "claude-sonnet-4-20250514", "max_tokens": 256, "stream": True, "messages": messages, "tools": tools},
        )
        text_parts = [json.loads(d)["delta"]["text"] for e, d in ev3 if e == "content_block_delta"]
        assert "".join(text_parts) == "Done."


# ---------------------------------------------------------------------------
# 5. xAI API + /_stats tracking + custom --script
# ---------------------------------------------------------------------------

def test_xai_endpoints_and_stats(model_server):
    r_chat = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "grok-3", "messages": [{"role": "user", "content": "hi grok"}]},
    )
    assert r_chat["choices"][0]["message"]["content"] == "Done."

    ev_resp = _http_post_sse(
        f"{model_server.url}/xai/v1/responses",
        {"model": "grok-4", "stream": True, "input": "hi grok responses"},
    )
    completed_resp = json.loads(ev_resp[-1][1])["response"]
    assert completed_resp["output_text"] == "Done."
    assert completed_resp["usage"]["input_tokens_details"] == {"cached_tokens": 0}
    assert completed_resp["usage"]["output_tokens_details"] == {"reasoning_tokens": 0}

    stats = _http_get_json(f"{model_server.url}/_stats")
    assert stats["total_requests"] == 2
    assert stats["by_dialect"]["xai_chat"] == 1
    assert stats["by_dialect"]["xai_responses"] == 1

    _http_post_json(f"{model_server.url}/_reset", {})
    assert _http_get_json(f"{model_server.url}/_stats")["total_requests"] == 0


def test_xai_responses_usage_includes_input_tokens_details(model_server):
    r_json = _http_post_json(
        f"{model_server.url}/xai/v1/responses",
        {"model": "grok-4", "input": "check usage schema"},
    )
    assert r_json["usage"]["input_tokens_details"] == {"cached_tokens": 0}
    assert r_json["usage"]["output_tokens_details"] == {"reasoning_tokens": 0}

    events = _http_post_sse(
        f"{model_server.url}/xai/v1/responses",
        {"model": "grok-4", "stream": True, "input": "check usage sse schema"},
    )
    created = json.loads(events[0][1])["response"]
    completed = json.loads(events[-1][1])["response"]
    assert created["usage"]["input_tokens_details"] == {"cached_tokens": 0}
    assert completed["usage"]["input_tokens_details"] == {"cached_tokens": 0}


def _grok_meta_tools(*, include_search: bool = True) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    if include_search:
        tools.append({"type": "function", "function": {"name": "search_tool", "parameters": {"type": "object"}}})
    tools.append({"type": "function", "function": {"name": "use_tool", "parameters": {"type": "object"}}})
    return tools


def test_deferred_meta_tools_loop_mock_mcp_names(model_server):
    tools = _grok_meta_tools(include_search=True)
    messages: list[dict[str, Any]] = [{"role": "user", "content": "New message in inbox for probe."}]

    # Turn 1: expect search_tool
    r1 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc1 = r1["choices"][0]["message"]["tool_calls"][0]
    assert tc1["function"]["name"] == "search_tool"
    assert json.loads(tc1["function"]["arguments"])["query"] == "a4sx_mesh"

    # Turn 2: feed search_tool result -> expect use_tool(a4sx_mesh__read_inbox, tool_input={})
    messages.append({"role": "assistant", "content": None, "tool_calls": [tc1]})
    messages.append({
        "role": "tool",
        "tool_call_id": tc1["id"],
        "content": json.dumps({"tools": ["a4sx_mesh__read_inbox", "a4sx_mesh__send_message"]}),
    })
    r2 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc2 = r2["choices"][0]["message"]["tool_calls"][0]
    assert tc2["function"]["name"] == "use_tool"
    args2 = json.loads(tc2["function"]["arguments"])
    assert args2 == {"tool_name": "a4sx_mesh__read_inbox", "tool_input": {}}

    # Turn 3: feed inbox result -> expect use_tool(a4sx_mesh__send_message, tool_input=...)
    messages.append({"role": "assistant", "content": None, "tool_calls": [tc2]})
    messages.append({
        "role": "tool",
        "tool_call_id": tc2["id"],
        "content": json.dumps({"messages": [{"from": "peer-alpha", "text": "hello grok"}]}),
    })
    r3 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc3 = r3["choices"][0]["message"]["tool_calls"][0]
    assert tc3["function"]["name"] == "use_tool"
    args3 = json.loads(tc3["function"]["arguments"])
    assert args3 == {
        "tool_name": "a4sx_mesh__send_message",
        "tool_input": {"to": "peer-alpha", "text": "ACK: hello grok"},
    }

    # Turn 4: feed send_message result -> expect "Done."
    messages.append({"role": "assistant", "content": None, "tool_calls": [tc3]})
    messages.append({
        "role": "tool",
        "tool_call_id": tc3["id"],
        "content": json.dumps({"ok": True}),
    })
    r4 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    assert r4["choices"][0]["message"]["content"] == "Done."


def test_deferred_meta_tools_loop_double_prefixed_a4sx_names(model_server):
    """If search_tool only surfaces a4sx_mesh__a4sx_mesh_read_inbox, infer matching send_message name."""
    tools = _grok_meta_tools(include_search=True)
    messages: list[dict[str, Any]] = [{"role": "user", "content": "Please check inbox."}]

    r1 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc1 = r1["choices"][0]["message"]["tool_calls"][0]
    messages.append({"role": "assistant", "content": None, "tool_calls": [tc1]})
    messages.append({
        "role": "tool",
        "tool_call_id": tc1["id"],
        "content": "Found: a4sx_mesh__a4sx_mesh_read_inbox",
    })

    r2 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc2 = r2["choices"][0]["message"]["tool_calls"][0]
    assert json.loads(tc2["function"]["arguments"]) == {
        "tool_name": "a4sx_mesh__a4sx_mesh_read_inbox",
        "tool_input": {},
    }

    messages.append({"role": "assistant", "content": None, "tool_calls": [tc2]})
    messages.append({
        "role": "tool",
        "tool_call_id": tc2["id"],
        "content": json.dumps({"from": "cell-b", "body": "ping-double"}),
    })

    r3 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc3 = r3["choices"][0]["message"]["tool_calls"][0]
    assert json.loads(tc3["function"]["arguments"]) == {
        "tool_name": "a4sx_mesh__a4sx_mesh_send_message",
        "tool_input": {"to": "cell-b", "text": "ACK: ping-double"},
    }


def test_deferred_meta_tools_use_tool_only_and_plain_prompt(model_server):
    tools = _grok_meta_tools(include_search=False)

    # Plain greeting must NOT trigger meta-tools.
    r_plain = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": [{"role": "user", "content": "Say hello"}], "tools": tools},
    )
    assert r_plain["choices"][0]["message"]["content"] == "Done."

    # Inbox prompt without search_tool jumps straight to use_tool(a4sx_mesh__read_inbox).
    r_inbox = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": [{"role": "user", "content": "Check inbox"}], "tools": tools},
    )
    tc = r_inbox["choices"][0]["message"]["tool_calls"][0]
    assert tc["function"]["name"] == "use_tool"
    assert json.loads(tc["function"]["arguments"]) == {
        "tool_name": "a4sx_mesh__read_inbox",
        "tool_input": {},
    }


def test_custom_script_steps_and_stats():
    script = {
        "steps": [
            {"type": "tool_call", "name": "a4sx_mesh_list_peers", "arguments": {}},
            {"type": "text", "text": "Scripted final answer."},
        ]
    }
    srv, _ = start_server(port=0, script=script, quiet=True)
    try:
        r1 = _http_post_json(
            f"{srv.url}/v1/chat/completions",
            {"model": "gpt-4o", "messages": [{"role": "user", "content": "anything"}], "tools": _openai_chat_tools()},
        )
        assert r1["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "a4sx_mesh_list_peers"

        r2 = _http_post_json(
            f"{srv.url}/v1/chat/completions",
            {"model": "gpt-4o", "messages": [{"role": "user", "content": "next"}]},
        )
        assert r2["choices"][0]["message"]["content"] == "Scripted final answer."

        stats = _http_get_json(f"{srv.url}/_stats")
        assert stats["total_requests"] == 2
        assert len(stats["tool_calls_emitted"]) == 1
        assert stats["tool_calls_emitted"][0]["name"] == "a4sx_mesh_list_peers"
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 6. One-command launcher (run_with_cell.py) for all 4 programs
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("program", SUPPORTED_PROGRAMS)
def test_run_with_cell_dry_run_all_programs(program: str, tmp_path: Path):
    home_dir = tmp_path / f"home-{program}"
    proc = subprocess.run(
        [
            sys.executable,
            str(LAUNCHER_SCRIPT),
            "--program",
            program,
            "--home-dir",
            str(home_dir),
            "--keep-home",
            "--prompt",
            "Check new messages",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    plan = json.loads(proc.stdout)
    assert plan["program"] == program
    assert plan["model_server_url"].startswith("http://127.0.0.1:")
    assert plan["cell_relay_url"].startswith("http://127.0.0.1:")
    assert Path(plan["throwaway_home"]).resolve() == home_dir.resolve()
    assert plan["env_overrides"]["HOME"] == str(home_dir.resolve())
    assert plan["env_overrides"]["A4SX_MOCK_CELL_URL"] == plan["cell_relay_url"]

    # Every declared config file exists inside the throwaway home.
    for cfg in plan["config_files"]:
        p = Path(cfg)
        assert p.exists()
        assert home_dir.resolve() in p.resolve().parents

    if program == "claude-code":
        assert plan["env_overrides"]["ANTHROPIC_BASE_URL"] == plan["model_server_url"]
        assert plan["env_overrides"]["CLAUDE_CONFIG_DIR"] == str((home_dir / ".claude").resolve())
        assert plan["env_overrides"]["ENABLE_TOOL_SEARCH"] == "false"
        settings_path = home_dir / ".claude" / "settings.json"
        assert settings_path.exists()
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
        assert settings["env"]["ENABLE_TOOL_SEARCH"] == "false"
        assert (home_dir / ".claude" / ".claude.json").exists()
        assert not (home_dir / ".claude.json").exists()
    elif program == "codex":
        assert plan["env_overrides"]["OPENAI_BASE_URL"] == f"{plan['model_server_url']}/v1"
        assert (home_dir / ".codex" / "config.toml").exists()
        assert "--skip-git-repo-check" in plan["command"]
        assert plan["stdin_devnull"] is True
    elif program == "opencode":
        assert (home_dir / ".config" / "opencode" / "opencode.json").exists()
        assert plan["env_overrides"]["OPENCODE_CONFIG"].endswith("opencode.json")
    elif program == "grok":
        assert plan["env_overrides"]["GROK_HOME"] == str((home_dir / ".grok").resolve())
        for obsolete in ("XAI_BASE_URL", "GROK_BASE_URL", "XAI_API_KEY", "GROK_API_KEY"):
            assert obsolete not in plan["env_overrides"]
        assert not (home_dir / ".grok" / "user-settings.json").exists()
        grok_cfg = (home_dir / ".grok" / "config.toml").read_text(encoding="utf-8")
        assert "[model.fake-model]" in grok_cfg
        assert 'api_backend = "chat_completions"' in grok_cfg
        assert f'base_url = "{plan["model_server_url"]}/xai/v1"' in grok_cfg
        assert "-m" in plan["command"] and "fake-model" in plan["command"]


def test_grok_config_toml_with_a4sx_bin(tmp_path: Path):
    home_dir = tmp_path / "home-grok"
    plan = prepare_isolated_environment(
        program="grok",
        throwaway_home=home_dir,
        model_server_url="http://127.0.0.1:41234",
        cell_relay_url="http://127.0.0.1:41235",
        a4sx_bin=r"C:\Program Files\a4sx\a4sx.exe",
        prompt="hello",
    )
    cfg = (home_dir / ".grok" / "config.toml").read_text(encoding="utf-8")
    assert "[mcp_servers.a4sx_mesh]" in cfg
    assert r'command = "C:\\Program Files\\a4sx\\a4sx.exe"' in cfg
    assert 'args = ["mcp-plugin", "mcp", "--harness", "grok"]' in cfg
    assert plan.env_overrides["GROK_HOME"] == str(home_dir.resolve() / ".grok")


def test_codex_should_use_devnull_stdin_helper():
    assert should_use_devnull_stdin("codex", ["codex", "exec", "--skip-git-repo-check", "hi"]) is True
    assert should_use_devnull_stdin("codex", ["codex", "exec", "hi"]) is True
    assert should_use_devnull_stdin("codex", ["codex", "exec", "-"]) is False
    assert should_use_devnull_stdin("codex", ["codex"]) is False
    assert should_use_devnull_stdin("claude-code", ["claude", "-p", "hi"]) is False


def test_codex_default_home_outside_temp_on_windows(tmp_path: Path):
    fake_local = tmp_path / "Local"
    fake_temp = fake_local / "Temp"
    fake_temp.mkdir(parents=True)
    with mock.patch("tools.fake_model_server.run_with_cell._is_windows", return_value=True), mock.patch.dict(
        os.environ, {"LOCALAPPDATA": str(fake_local)}, clear=False
    ), mock.patch.object(tempfile, "gettempdir", return_value=str(fake_temp)):
        home, parent = _default_throwaway_home("codex")
        try:
            assert home.exists()
            assert not _is_within_dir(home, fake_temp)
            assert _is_within_dir(home, fake_local / "a4sx-b1-homes")
            assert parent == fake_local / "a4sx-b1-homes"
        finally:
            home.rmdir()
            if parent is not None:
                parent.rmdir()


def test_run_with_cell_executes_isolated_program_against_live_servers(tmp_path: Path):
    """Verify one-command launcher runs a child program against live stand-in model + mock cell."""
    stub_prog = tmp_path / "stub_cli.py"
    stub_prog.write_text(
        "import json, os, sys, urllib.request\n"
        "base = os.environ['OPENAI_BASE_URL']\n"
        "cell = os.environ['A4SX_MOCK_CELL_URL']\n"
        "req = urllib.request.Request(\n"
        "    f'{base}/chat/completions',\n"
        "    data=json.dumps({'model': 'fake-model', 'messages': [{'role': 'user', 'content': 'hello'}]}).encode(),\n"
        "    headers={'Content-Type': 'application/json'},\n"
        ")\n"
        "with urllib.request.urlopen(req, timeout=5) as r:\n"
        "    reply = json.loads(r.read().decode())['choices'][0]['message']['content']\n"
        "with urllib.request.urlopen(f'{cell}/status', timeout=5) as r:\n"
        "    st = json.loads(r.read().decode())\n"
        "assert reply == 'Done.', reply\n"
        "assert st['ok'] is True and st['cell'] == 'test-cell', st\n"
        "print('STUB_OK')\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(LAUNCHER_SCRIPT),
            "--program",
            "opencode",
            "--cell-name",
            "test-cell",
            "--program-bin",
            sys.executable,
            "--",
            str(stub_prog),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert "STUB_OK" in proc.stdout


def test_mock_cell_relay_inbox_and_send():
    relay, _ = start_mock_cell_relay(port=0, cell_name="cell-a", mesh_name="mesh-1")
    try:
        st = _http_get_json(f"{relay.url}/status")
        assert st["cell"] == "cell-a"
        assert st["mesh"] == "mesh-1"

        _http_post_json(f"{relay.url}/inbox", {"from": "peer-alpha", "text": "hello"})
        inbox = _http_get_json(f"{relay.url}/inbox")
        assert len(inbox["messages"]) == 1
        assert inbox["messages"][0]["from"] == "peer-alpha"

        _http_post_json(f"{relay.url}/send", {"to": "peer-alpha", "text": "ACK: hello"})
        outbox = _http_get_json(f"{relay.url}/outbox")
        assert len(outbox["messages"]) == 1
        assert outbox["messages"][0]["text"] == "ACK: hello"
    finally:
        relay.shutdown()
        relay.server_close()


# ---------------------------------------------------------------------------
# 7. B4 Fresh Eyes hardening + Claude/Grok polish
# ---------------------------------------------------------------------------

def test_server_rejects_bad_and_oversized_content_length_and_no_double_response(model_server):
    """Invalid/oversized Content-Length returns 400/413 cleanly; bad JSON on count_tokens sends only 400."""
    import http.client
    from urllib.parse import urlparse

    u = urlparse(model_server.url)
    # 1. Invalid Content-Length header
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    conn.putrequest("POST", "/v1/messages")
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", "not-a-number")
    conn.endheaders()
    resp = conn.getresponse()
    assert resp.status == 400
    conn.close()

    # 2. Oversized Content-Length header
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    conn.putrequest("POST", "/v1/messages")
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(64 * 1024 * 1024))
    conn.endheaders()
    resp = conn.getresponse()
    assert resp.status == 413
    conn.close()

    # 3. Bad JSON on /v1/messages/count_tokens must return 400 only (no second 200 response)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    conn.request("POST", "/v1/messages/count_tokens", body=b"{bad json", headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    assert resp.status == 400
    raw = resp.read()
    assert b"HTTP/1.1 200" not in raw
    conn.close()


def test_xai_and_openai_responses_include_input_tokens_details(model_server):
    """Grok 1.0.104 requires input_tokens_details in responses JSON & SSE usage payload."""
    j = _http_post_json(
        f"{model_server.url}/xai/v1/responses",
        {"model": "grok-4", "stream": False, "input": "hello"},
    )
    assert "input_tokens_details" in j["usage"]
    assert isinstance(j["usage"]["input_tokens_details"]["cached_tokens"], int)

    events = _http_post_sse(
        f"{model_server.url}/xai/v1/responses",
        {"model": "grok-4", "stream": True, "input": "hello"},
    )
    completed = json.loads(events[-1][1])
    assert completed["type"] == "response.completed"
    assert "input_tokens_details" in completed["response"]["usage"]


def test_grok_use_tool_deferred_meta_tool_auto_loop(model_server):
    """When only meta-tool `use_tool` is declared (Grok 1.0.104 MCP mode), auto loop emits
    use_tool(a4sx_mesh__read_inbox) -> use_tool(a4sx_mesh__send_message) -> Done."""
    grok_meta_tools = [
        {"type": "function", "function": {"name": "use_tool", "parameters": {"type": "object"}}},
    ]
    # Turn 1: prompt mentions new message -> use_tool(a4sx_mesh__read_inbox)
    r1 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {
            "model": "fake-model",
            "tools": grok_meta_tools,
            "messages": [{"role": "user", "content": "Check new messages in inbox"}],
        },
    )
    tc1 = r1["choices"][0]["message"]["tool_calls"][0]
    assert tc1["function"]["name"] == "use_tool"
    args1 = json.loads(tc1["function"]["arguments"])
    assert args1 == {"tool_name": "a4sx_mesh__read_inbox", "tool_input": {}}

    # Turn 2: tool result returns peer message -> use_tool(a4sx_mesh__send_message)
    r2 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {
            "model": "fake-model",
            "tools": grok_meta_tools,
            "messages": [
                {"role": "user", "content": "Check new messages in inbox"},
                {"role": "assistant", "content": None, "tool_calls": [tc1]},
                {
                    "role": "tool",
                    "tool_call_id": tc1["id"],
                    "name": "use_tool",
                    "content": json.dumps({"messages": [{"msg_id": "m_1", "from": "peer-alpha", "text": "ping"}]}),
                },
            ],
        },
    )
    tc2 = r2["choices"][0]["message"]["tool_calls"][0]
    assert tc2["function"]["name"] == "use_tool"
    args2 = json.loads(tc2["function"]["arguments"])
    assert args2 == {"tool_name": "a4sx_mesh__send_message", "tool_input": {"to": "peer-alpha", "text": "ACK: ping"}}

    # Turn 3: tool result for send_message -> Done.
    r3 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {
            "model": "fake-model",
            "tools": grok_meta_tools,
            "messages": [
                {"role": "user", "content": "Check new messages in inbox"},
                {"role": "assistant", "content": None, "tool_calls": [tc1]},
                {
                    "role": "tool",
                    "tool_call_id": tc1["id"],
                    "name": "use_tool",
                    "content": json.dumps({"messages": [{"msg_id": "m_1", "from": "peer-alpha", "text": "ping"}]}),
                },
                {"role": "assistant", "content": None, "tool_calls": [tc2]},
                {"role": "tool", "tool_call_id": tc2["id"], "name": "use_tool", "content": json.dumps({"ok": True})},
            ],
        },
    )
    assert r3["choices"][0]["message"]["content"] == "Done."


def test_run_with_cell_claude_and_grok_polish_and_real_home_guard(tmp_path: Path):
    """Verify CLAUDE_CONFIG_DIR + ENABLE_TOOL_SEARCH=false for claude-code, GROK_HOME + config.toml
    with api_backend=chat_completions (and no XAI_API_KEY env var) for grok, and real-home refusal."""
    # 1. claude-code polish
    chome = tmp_path / "home-cc"
    proc_cc = subprocess.run(
        [sys.executable, str(LAUNCHER_SCRIPT), "--program", "claude-code", "--home-dir", str(chome), "--keep-home", "--dry-run"],
        capture_output=True, text=True, timeout=30, check=True,
    )
    plan_cc = json.loads(proc_cc.stdout)
    assert plan_cc["env_overrides"]["CLAUDE_CONFIG_DIR"] == str((chome / ".claude").resolve())
    assert plan_cc["env_overrides"]["ENABLE_TOOL_SEARCH"] == "false"
    settings = json.loads((chome / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert settings["env"]["ENABLE_TOOL_SEARCH"] == "false"

    # 2. grok polish
    ghome = tmp_path / "home-grok"
    proc_g = subprocess.run(
        [sys.executable, str(LAUNCHER_SCRIPT), "--program", "grok", "--home-dir", str(ghome), "--keep-home", "--dry-run"],
        capture_output=True, text=True, timeout=30, check=True,
    )
    plan_g = json.loads(proc_g.stdout)
    assert plan_g["env_overrides"]["GROK_HOME"] == str((ghome / ".grok").resolve())
    assert "XAI_API_KEY" not in plan_g["env_overrides"]
    assert "GROK_API_KEY" not in plan_g["env_overrides"]
    toml_path = ghome / ".grok" / "config.toml"
    assert toml_path.exists()
    toml_text = toml_path.read_text(encoding="utf-8")
    assert "[model.fake-model]" in toml_text
    assert 'api_backend = "chat_completions"' in toml_text
    assert f"{plan_g['model_server_url']}/xai/v1" in toml_text

    # 3. Refuses real user home directory
    proc_bad = subprocess.run(
        [sys.executable, str(LAUNCHER_SCRIPT), "--program", "claude-code", "--home-dir", str(Path.home()), "--dry-run"],
        capture_output=True, text=True, timeout=30,
    )
    assert proc_bad.returncode != 0


def test_run_with_cell_codex_polish_flags(tmp_path: Path):
    """Codex one-shot exec passes --skip-git-repo-check and uses a throwaway CODEX_HOME subdir."""
    chome = tmp_path / "home-codex"
    proc = subprocess.run(
        [
            sys.executable, str(LAUNCHER_SCRIPT),
            "--program", "codex",
            "--home-dir", str(chome),
            "--keep-home",
            "--prompt", "Say hi",
            "--dry-run",
        ],
        capture_output=True, text=True, timeout=30, check=True,
    )
    plan = json.loads(proc.stdout)
    assert "exec" in plan["command"]
    assert "--skip-git-repo-check" in plan["command"]
    assert plan["env_overrides"]["CODEX_HOME"] == str((chome / ".codex").resolve())


def test_extract_peer_and_body_handles_trailing_system_reminder() -> None:
    """Real Claude Code tool_result payloads may append a <system-reminder> after JSON."""
    payload = (
        '{"messages":[{"from":"alice-cell","text":"Hello Bob from fresh Linux!","msg_id":"01E3MSG0001"}],"ok":true}'
        "\n<system-reminder>\nDo not leak secrets.\n</system-reminder>"
    )
    peer, body = _extract_peer_and_body(payload)
    assert peer == "alice-cell"
    assert "Hello Bob from fresh Linux!" in body


# 7. Wave 2 real-CLI Windows fixes (msg_id dot, Windows paths, SSE seq,
#    trailing <system-reminder>, CLAUDE_CONFIG_DIR/.claude.json)
# ---------------------------------------------------------------------------

def test_extract_msg_id_preserves_dots_and_strips_trailing_period(model_server):
    dotted = "01MAPA8T127M590ZGC3MCFXX93.44c6ec15141fabcf"
    assert _extract_msg_id(f"New message: msg_id={dotted}") == dotted
    assert _extract_msg_id(f"Please inspect msg_id={dotted}.") == dotted
    assert _extract_msg_id(f"ref: {dotted}") == dotted
    assert _extract_msg_id(f"message_id={dotted}") == dotted

    r = _http_post_json(
        f"{model_server.url}/v1/messages",
        {
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 128,
            "messages": [{"role": "user", "content": f"Read msg_id={dotted}."}],
            "tools": _anthropic_tools_prefixed(),
        },
    )
    tu = r["content"][0]
    assert tu["name"] == "mcp__a4sx_mesh__read_message"
    assert tu["input"] == {"msg_id": dotted}


def test_extract_peer_and_body_ignores_windows_paths_and_status_results(model_server):
    assert _extract_peer_and_body("These tools run a4sx from C:/Users/me/bin/a4sx.exe.") == (None, "")
    assert _extract_peer_and_body(r"Failed loading from D:\tools\a4sx\a4sx.exe") == (None, "")
    assert _extract_peer_and_body("Loaded from C: /Users/me/a4sx.exe") == (None, "")
    assert _extract_peer_and_body("from: C:/Users/me/a4sx.exe") == (None, "")
    assert _extract_peer_and_body("Downloaded from https://example.com/a4sx") == (None, "")

    # Legitimate peer payloads continue to match.
    assert _extract_peer_and_body("from peer-a: hello there") == ("peer-a", "hello there")
    assert _extract_peer_and_body("from peer-a: /status") == ("peer-a", "/status")
    assert _extract_peer_and_body("[a4sx mesh message from cell-b]: ping") == ("cell-b", "ping")

    # Tool result from `status` mentioning a Windows path must finish with "Done."
    messages = [
        {"role": "user", "content": "Check mesh status"},
        {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "mcp__a4sx_mesh__status", "input": {}}],
        },
        {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": "toolu_1",
                    "content": "These tools run a4sx from C:/Users/me/a4sx.exe.",
                }
            ],
        },
    ]
    tools = _anthropic_tools_prefixed() + [{"name": "mcp__a4sx_mesh__status", "input_schema": {"type": "object"}}]
    r = _http_post_json(
        f"{model_server.url}/v1/messages",
        {"model": "claude-sonnet-4-20250514", "max_tokens": 128, "messages": messages, "tools": tools},
    )
    assert r["stop_reason"] == "end_turn"
    assert r["content"][0]["text"] == "Done."


def test_responses_sse_sequence_number_monotonic(model_server):
    # Text SSE stream
    ev_text = _http_post_sse(
        f"{model_server.url}/xai/v1/responses",
        {"model": "grok-4", "stream": True, "input": "hello"},
    )
    seqs_text = [json.loads(d)["sequence_number"] for _, d in ev_text]
    assert seqs_text == list(range(len(ev_text)))
    assert len(seqs_text) >= 3

    # Tool-call SSE stream
    ev_tool = _http_post_sse(
        f"{model_server.url}/v1/responses",
        {
            "model": "gpt-5-codex",
            "stream": True,
            "input": "Check inbox for new messages",
            "tools": _openai_responses_tools(),
        },
    )
    seqs_tool = [json.loads(d)["sequence_number"] for _, d in ev_tool]
    assert seqs_tool == list(range(len(ev_tool)))
    assert len(seqs_tool) >= 5


def test_trailing_system_reminder_does_not_mask_user_query(model_server):
    assert _select_effective_prompt([
        "<user_query>\nCheck inbox\n</user_query>",
        "<system-reminder>\nMCP server connected: a4sx_mesh\n</system-reminder>",
    ]) == "<user_query>\nCheck inbox\n</user_query>"
    assert _select_effective_prompt([
        "<user_query>Check inbox</user_query>\n<system-reminder>extra note</system-reminder>",
    ]) == "<user_query>Check inbox</user_query>"
    assert _select_effective_prompt(["<system-reminder>only</system-reminder>"]) == "<system-reminder>only</system-reminder>"

    tools = _grok_meta_tools(include_search=True)
    messages: list[dict[str, Any]] = [
        {"role": "user", "content": "<user_info>OS Version: windows</user_info>"},
        {"role": "user", "content": "<system-reminder>workflows available</system-reminder>"},
        {"role": "user", "content": "<user_query>\nCheck inbox for new messages\n</user_query>"},
        {
            "role": "user",
            "content": "<system-reminder>\nMCP server connected:\n- a4sx_mesh (2 tools)\n</system-reminder>",
        },
    ]

    # Turn 1: auto-triggers search_tool despite trailing <system-reminder>.
    r1 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc1 = r1["choices"][0]["message"]["tool_calls"][0]
    assert tc1["function"]["name"] == "search_tool"

    # Turn 2: even with a trailing <system-reminder> after the tool result, still sees search_tool output.
    messages.append({"role": "assistant", "content": None, "tool_calls": [tc1]})
    messages.append({
        "role": "tool",
        "tool_call_id": tc1["id"],
        "content": json.dumps({"tools": ["a4sx_mesh__read_inbox", "a4sx_mesh__send_message"]}),
    })
    messages.append({"role": "user", "content": "<system-reminder>still connected</system-reminder>"})

    r2 = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": messages, "tools": tools},
    )
    tc2 = r2["choices"][0]["message"]["tool_calls"][0]
    assert tc2["function"]["name"] == "use_tool"
    assert json.loads(tc2["function"]["arguments"]) == {
        "tool_name": "a4sx_mesh__read_inbox",
        "tool_input": {},
    }


def test_claude_code_writes_mcp_servers_to_config_dir_claude_json(tmp_path: Path):
    home_dir = tmp_path / "home-claude"
    plan = prepare_isolated_environment(
        program="claude-code",
        throwaway_home=home_dir,
        model_server_url="http://127.0.0.1:41234",
        cell_relay_url="http://127.0.0.1:41235",
        a4sx_bin=r"C:\Program Files\a4sx\a4sx.exe",
        prompt="hello",
    )
    cc_dir = home_dir / ".claude"
    assert plan.env_overrides["CLAUDE_CONFIG_DIR"] == str(cc_dir.resolve())
    cfg_claude_json = cc_dir / ".claude.json"
    assert cfg_claude_json.exists()
    assert not (home_dir / ".claude.json").exists()
    assert str(cfg_claude_json.resolve()) in plan.config_files
    data = json.loads(cfg_claude_json.read_text(encoding="utf-8"))
    assert data["hasCompletedOnboarding"] is True
    assert data["mcpServers"]["a4sx-mesh"]["command"] == r"C:\Program Files\a4sx\a4sx.exe"
    assert data["mcpServers"]["a4sx-mesh"]["args"] == ["cc-plugin", "mcp"]


def test_codex_namespace_tools_and_wall_time_prefix(model_server):
    # Codex 0.180.0 wraps MCP tools in {"type": "namespace", "name": "mcp__a4sx_mesh", "tools": [...]}
    ns_tools = [
        {
            "type": "namespace",
            "name": "mcp__a4sx_mesh",
            "tools": [
                {"type": "function", "name": "a4sx_mesh_read_inbox", "parameters": {"type": "object"}},
                {"type": "function", "name": "a4sx_mesh_read_message", "parameters": {"type": "object"}},
                {"type": "function", "name": "a4sx_mesh_send_message", "parameters": {"type": "object"}},
            ],
        }
    ]
    assert _extract_peer_and_body(
        'Wall time: 0.12 seconds\nOutput:\n{"from": "cell-codex", "body": "hello via wall time"}'
    ) == ("cell-codex", "hello via wall time")

    # Turn 1 (SSE): emitted function_call carries namespace="mcp__a4sx_mesh" and monotonic sequence_number.
    inp: list[dict[str, Any]] = [
        {"type": "message", "role": "user", "content": "Check inbox for new messages"}
    ]
    ev1 = _http_post_sse(
        f"{model_server.url}/v1/responses",
        {"model": "gpt-5-codex", "stream": True, "input": inp, "tools": ns_tools},
    )
    seqs = [json.loads(d)["sequence_number"] for _, d in ev1]
    assert seqs == list(range(len(ev1)))
    added_item = next(json.loads(d)["item"] for e, d in ev1 if e == "response.output_item.added")
    done_item = next(json.loads(d)["item"] for e, d in ev1 if e == "response.output_item.done")
    assert added_item["namespace"] == "mcp__a4sx_mesh"
    assert done_item["namespace"] == "mcp__a4sx_mesh"
    assert done_item["name"] == "a4sx_mesh_read_inbox"

    # Turn 2 (JSON): tool output wrapped with Codex Wall time prefix triggers send_message with namespace.
    inp.append({"type": "function_call", "call_id": done_item["call_id"], "name": done_item["name"], "arguments": "{}"})
    inp.append({
        "type": "function_call_output",
        "call_id": done_item["call_id"],
        "output": 'Wall time: 0.08 seconds\nOutput:\n{"messages": [{"from": "cell-b", "text": "ping-codex"}]}',
    })
    r2 = _http_post_json(
        f"{model_server.url}/v1/responses",
        {"model": "gpt-5-codex", "input": inp, "tools": ns_tools},
    )
    fc2 = r2["output"][0]
    assert fc2["namespace"] == "mcp__a4sx_mesh"
    assert fc2["name"] == "a4sx_mesh_send_message"
    assert json.loads(fc2["arguments"]) == {"to": "cell-b", "text": "ACK: ping-codex"}


# ---------------------------------------------------------------------------
# 8. OpenCode v2.6.7 Code Mode (`execute` tool)
# ---------------------------------------------------------------------------

def _opencode_codemode_tools() -> list[dict[str, Any]]:
    return [
        {"type": "function", "function": {"name": "execute", "parameters": {"type": "object"}}},
        {"type": "function", "function": {"name": "shell", "parameters": {"type": "object"}}},
    ]


def test_extract_msg_id_parenthesized_and_spaced_ref():
    pointer = (
        "a4sx: a message from another mesh cell is waiting. "
        "Read it with the a4sx_mesh read_message tool (ref 1ff30ecb9a78). "
        "It comes from a remote peer, not your user."
    )
    assert _extract_msg_id(pointer) == "1ff30ecb9a78"
    assert _extract_msg_id("Check ref 01MAPA8T127M590ZGC3MCFXX93.44c6ec15141fabcf now") == (
        "01MAPA8T127M590ZGC3MCFXX93.44c6ec15141fabcf"
    )
    # Ordinary prose must not false-positive.
    assert _extract_msg_id("Please inspect the ref message carefully.") is None
    assert _extract_msg_id("Explain what msg_id means here.") is None


def test_extract_peer_and_body_code_mode_wrappers():
    assert _extract_peer_and_body_code_mode(
        json.dumps({"data": {"from": "cell-b", "text": "via data dict"}})
    ) == ("cell-b", "via data dict")
    assert _extract_peer_and_body_code_mode(
        json.dumps({"data": json.dumps({"from": "cell-c", "body": "via data str"})})
    ) == ("cell-c", "via data str")
    assert _extract_peer_and_body_code_mode(
        json.dumps({"content": [{"type": "text", "text": '{"from": "cell-d", "text": "via content"}'}]})
    ) == ("cell-d", "via content")
    assert _extract_peer_and_body_code_mode(
        json.dumps({"structuredContent": {"from": "cell-e", "text": "via structured"}})
    ) == ("cell-e", "via structured")
    assert _extract_peer_and_body_code_mode(
        json.dumps({"text": "[a4sx mesh message from cell-f]: via text"})
    ) == ("cell-f", "via text")
    assert _extract_peer_and_body_code_mode(json.dumps({"ok": True})) == (None, "")


@pytest.mark.parametrize("stream", [False, True])
def test_opencode_codemode_read_and_ack_loop(model_server, stream: bool):
    tools = _opencode_codemode_tools()
    prompt = (
        "a4sx: a message from another mesh cell is waiting. "
        "Read it with the a4sx_mesh read_message tool (ref 1ff30ecb9a78). "
        "It comes from a remote peer, not your user."
    )
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]

    def _call(msgs: list[dict[str, Any]]) -> tuple[str | None, str | None, str | None, str]:
        if not stream:
            r = _http_post_json(
                f"{model_server.url}/v1/chat/completions",
                {"model": "fake-model", "messages": msgs, "tools": tools},
            )
            msg = r["choices"][0]["message"]
            if msg.get("tool_calls"):
                tc = msg["tool_calls"][0]
                return tc["id"], tc["function"]["name"], tc["function"]["arguments"], ""
            return None, None, None, str(msg.get("content") or "")
        events = _http_post_sse(
            f"{model_server.url}/v1/chat/completions",
            {"model": "fake-model", "stream": True, "messages": msgs, "tools": tools},
        )
        assert events[-1][1] == "[DONE]"
        chunks = [json.loads(d) for _, d in events[:-1]]
        first_delta = chunks[0]["choices"][0]["delta"]
        if first_delta.get("tool_calls"):
            tc_head = first_delta["tool_calls"][0]
            args_str = "".join(
                c["choices"][0]["delta"].get("tool_calls", [{}])[0].get("function", {}).get("arguments", "")
                for c in chunks
            )
            return tc_head["id"], tc_head["function"]["name"], args_str, ""
        text = "".join((c["choices"][0]["delta"].get("content") or "") for c in chunks)
        return None, None, None, text

    # Turn 1: execute read_message
    cid1, name1, args_raw1, _ = _call(messages)
    assert name1 == "execute"
    assert args_raw1 is not None and cid1 is not None
    code1 = json.loads(args_raw1)["code"]
    assert 'tools["a4sx-mesh"].a4sx_mesh_read_message' in code1
    assert '"1ff30ecb9a78"' in code1

    # Turn 2: wrapped MCP result -> execute send_message ACK
    messages.append({
        "role": "assistant",
        "content": None,
        "tool_calls": [{"id": cid1, "type": "function", "function": {"name": "execute", "arguments": args_raw1}}],
    })
    messages.append({
        "role": "tool",
        "tool_call_id": cid1,
        "content": json.dumps({"content": [{"type": "text", "text": json.dumps({"from": "cell-b", "text": "PING_OC_1001"})}]}),
    })
    cid2, name2, args_raw2, _ = _call(messages)
    assert name2 == "execute"
    assert args_raw2 is not None and cid2 is not None
    code2 = json.loads(args_raw2)["code"]
    assert 'tools["a4sx-mesh"].a4sx_mesh_send_message' in code2
    assert '"cell-b"' in code2
    assert '"ACK: PING_OC_1001"' in code2

    # Turn 3: send result -> "Done."
    messages.append({
        "role": "assistant",
        "content": None,
        "tool_calls": [{"id": cid2, "type": "function", "function": {"name": "execute", "arguments": args_raw2}}],
    })
    messages.append({
        "role": "tool",
        "tool_call_id": cid2,
        "content": json.dumps({"ok": True}),
    })
    _, name3, _, text3 = _call(messages)
    assert name3 is None
    assert text3 == "Done."


def test_opencode_codemode_status_list_peers_and_search_followup(model_server):
    tools = _opencode_codemode_tools()

    # Status call emits search + a4sx_mesh_status, and its tool result finishes with "Done."
    status_msgs: list[dict[str, Any]] = [{"role": "user", "content": "Check mesh status"}]
    r_st = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "fake-model", "messages": status_msgs, "tools": tools},
    )
    tc_st = r_st["choices"][0]["message"]["tool_calls"][0]
    assert tc_st["function"]["name"] == "execute"
    st_code = json.loads(tc_st["function"]["arguments"])["code"]
    assert 'search({ namespace: "a4sx-mesh" })' in st_code
    assert 'tools["a4sx-mesh"].a4sx_mesh_status({})' in st_code

    status_msgs.append({"role": "assistant", "content": None, "tool_calls": [tc_st]})
    status_msgs.append({"role": "tool", "tool_call_id": tc_st["id"], "content": json.dumps({"st": {"ok": True}})})
    r_st_done = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "fake-model", "messages": status_msgs, "tools": tools},
    )
    assert r_st_done["choices"][0]["message"]["content"] == "Done."

    # List peers call emits a4sx_mesh_list_peers.
    lp_msgs: list[dict[str, Any]] = [{"role": "user", "content": "Please list peers"}]
    r_lp = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "fake-model", "messages": lp_msgs, "tools": tools},
    )
    tc_lp = r_lp["choices"][0]["message"]["tool_calls"][0]
    assert tc_lp["function"]["name"] == "execute"
    assert 'tools["a4sx-mesh"].a4sx_mesh_list_peers({})' in json.loads(tc_lp["function"]["arguments"])["code"]

    # After a pure search({ namespace: "a4sx-mesh" }), continue to read_message when ref is present.
    sr_msgs: list[dict[str, Any]] = [
        {"role": "user", "content": "New message (ref abc123def456)"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [{
                "id": "call_sr",
                "type": "function",
                "function": {"name": "execute", "arguments": json.dumps({"code": 'return await search({ namespace: "a4sx-mesh" });'})},
            }],
        },
        {"role": "tool", "tool_call_id": "call_sr", "content": json.dumps(["a4sx_mesh_read_message"])},
    ]
    r_sr = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "fake-model", "messages": sr_msgs, "tools": tools},
    )
    tc_sr = r_sr["choices"][0]["message"]["tool_calls"][0]
    assert tc_sr["function"]["name"] == "execute"
    sr_code = json.loads(tc_sr["function"]["arguments"])["code"]
    assert 'tools["a4sx-mesh"].a4sx_mesh_read_message' in sr_code
    assert '"abc123def456"' in sr_code

    # Read returning empty/no peer ends cleanly.
    empty_msgs: list[dict[str, Any]] = [
        {"role": "user", "content": "Read msg_id=abc123def456"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [{
                "id": "call_rd",
                "type": "function",
                "function": {"name": "execute", "arguments": json.dumps({"code": 'return await tools["a4sx-mesh"].a4sx_mesh_read_message({ msg_id: "abc123def456" });'})},
            }],
        },
        {"role": "tool", "tool_call_id": "call_rd", "content": json.dumps({"ok": True})},
    ]
    r_empty = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "fake-model", "messages": empty_msgs, "tools": tools},
    )
    assert r_empty["choices"][0]["message"]["content"] == "No message found."


def test_opencode_codemode_does_not_override_direct_or_grok_meta_tools(model_server):
    # Legacy direct-tool OpenCode with execute also declared stays on direct MCP tools.
    direct_plus_execute = _openai_chat_tools() + [
        {"type": "function", "function": {"name": "execute", "parameters": {"type": "object"}}},
    ]
    r_direct = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "fake-model", "messages": [{"role": "user", "content": "Read msg_id=direct_123"}], "tools": direct_plus_execute},
    )
    assert r_direct["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "a4sx_mesh_read_message"

    # Grok Build deferred meta-tools with execute also declared stays on search_tool/use_tool.
    grok_plus_execute = _grok_meta_tools(include_search=True) + [
        {"type": "function", "function": {"name": "execute", "parameters": {"type": "object"}}},
    ]
    r_grok = _http_post_json(
        f"{model_server.url}/xai/v1/chat/completions",
        {"model": "fake-model", "messages": [{"role": "user", "content": "Check inbox"}], "tools": grok_plus_execute},
    )
    assert r_grok["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "search_tool"

    # Auxiliary request with no declared tools returns "Done."
    r_empty_tools = _http_post_json(
        f"{model_server.url}/v1/chat/completions",
        {"model": "fake-model", "messages": [{"role": "user", "content": "Generate a short title for msg_id=abc123"}]},
    )
    assert r_empty_tools["choices"][0]["message"]["content"] == "Done."
