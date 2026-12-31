"""agy cells on the a4sx router: the reasoning proxy's Gemini <-> Anthropic Messages translator (kind gemini-messages).

Golden pairs. The Gemini request shapes follow google-gemini/gemini-cli (Apache-2.0, read at d2d10b90a, 2026-12-02):
  - packages/core/src/config/defaultModelConfigs.ts: chat turns send temperature 1, topP 0.95, topK 64 and
    thinkingConfig {includeThoughts: true, thinkingBudget: -1} (2.5) or {thinkingLevel: HIGH} (3); the web-search and
    url-context helpers send tools [{googleSearch: {}}] / [{urlContext: {}}] alone;
  - packages/core/src/core/turn.ts: a functionCall's id becomes "<name>__<id>" (made up when the model gave none);
  - packages/core/src/utils/generateContentResponseUtilities.ts: functionResponse {id, name, response: {output}};
  - packages/core/src/utils/historyHardening.ts: thought parts are stripped from the history, a part's
    thoughtSignature is kept, a missing one on a functionCall becomes "skip_thought_signature_validator";
  - packages/core/src/core/geminiChat.ts: a model content with no parts is valid; finishReason
    MALFORMED_FUNCTION_CALL is a known reason.
The Anthropic side follows the Messages API docs: content blocks (text, image, document, tool_use, tool_result,
thinking with signature, redacted_thinking), the streaming events (message_start, content_block_start/delta/stop with
text_delta, thinking_delta, signature_delta, input_json_delta, message_delta, message_stop, error), adaptive thinking
with output_config.effort (budget_tokens and sampling parameters are refused by current models).
Everything runs on 127.0.0.1 against a fake router; nothing leaves the machine.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import pathlib
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests import test_cli_agy_cells as agyt

ROUTER_TOKEN = "rt-cell-model-key-LEAKCANARY-0123456789"
OPUS = "claude-opus-5-5"


def _req(body, model=OPUS, method="generateContent"):
    return amdx._gm_request(body, model, method)


# ---- golden: a plain text turn, both ways --------------------------------------------------------------------------
GEMINI_CLI_TEXT_TURN = {
    "contents": [{"role": "user", "parts": [{"text": "What is in README.md?"}]}],
    "systemInstruction": {"role": "user", "parts": [{"text": "You are an interactive CLI agent."}]},
    "generationConfig": {"temperature": 1, "topP": 0.95, "topK": 64, "maxOutputTokens": 8192,
                         "thinkingConfig": {"includeThoughts": True, "thinkingBudget": -1}},
}
ANTHROPIC_TEXT_TURN = {
    "model": OPUS, "messages": [{"role": "user", "content": [{"type": "text", "text": "What is in README.md?"}]}],
    "system": "You are an interactive CLI agent.", "max_tokens": 8192,
    "thinking": {"type": "adaptive", "display": "summarized"},
}
ANTHROPIC_TEXT_ANSWER = {"id": "msg_01", "type": "message", "role": "assistant", "model": OPUS,
                         "content": [{"type": "text", "text": "It describes a4sx."}], "stop_reason": "end_turn",
                         "usage": {"input_tokens": 120, "output_tokens": 9, "cache_read_input_tokens": 30}}
GEMINI_TEXT_ANSWER = {"candidates": [{"content": {"role": "model", "parts": [{"text": "It describes a4sx."}]},
                                      "index": 0, "finishReason": "STOP"}],
                      "usageMetadata": {"promptTokenCount": 150, "candidatesTokenCount": 9, "totalTokenCount": 159,
                                        "cachedContentTokenCount": 30},
                      "modelVersion": OPUS, "responseId": "msg_01"}


def test_text_turn_golden_both_ways():
    body, ctx = _req(GEMINI_CLI_TEXT_TURN)
    assert body == ANTHROPIC_TEXT_TURN                      # sampling isn't sent: current Claude models 400 it
    assert amdx._GmAnswer(ctx).message(ANTHROPIC_TEXT_ANSWER) == GEMINI_TEXT_ANSWER
    s, _ = _req(GEMINI_CLI_TEXT_TURN, method="streamGenerateContent")
    assert s == {**ANTHROPIC_TEXT_TURN, "stream": True}


def test_sampling_is_mapped_but_only_sent_when_switched_on(monkeypatch):
    monkeypatch.setattr(amdx, "RPROXY_GM_SAMPLING", True)
    body, _ = _req(GEMINI_CLI_TEXT_TURN)
    assert (body["temperature"], body["top_p"], body["top_k"]) == (1, 0.95, 64)


@pytest.mark.parametrize("tc,thinking,effort", [
    ({"thinkingBudget": 0}, None, "low"),                          # "don't think": the lowest effort (5.x can't stop)
    ({"thinkingBudget": 1024}, {"type": "adaptive"}, "low"),
    ({"thinkingBudget": 5000}, {"type": "adaptive"}, "medium"),
    ({"thinkingBudget": 24576}, {"type": "adaptive"}, "high"),
    ({"thinkingBudget": 32768}, {"type": "adaptive"}, "xhigh"),
    ({"thinkingBudget": -1}, {"type": "adaptive"}, None),           # dynamic: the model decides
    ({"thinkingLevel": "HIGH", "includeThoughts": True}, {"type": "adaptive", "display": "summarized"}, "high"),
    ({"thinkingLevel": "low"}, {"type": "adaptive"}, "low"),
])
def test_thinking_config_becomes_adaptive_thinking_and_effort(tc, thinking, effort):
    body, _ = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]}],
                    "generationConfig": {"thinkingConfig": tc, "stopSequences": ["END", ""], "candidateCount": 1}})
    assert body.get("thinking") == thinking and "budget_tokens" not in json.dumps(body)
    assert body.get("output_config") == ({"effort": effort} if effort else None)
    assert body["stop_sequences"] == ["END"] and body["max_tokens"] == amdx.RPROXY_GM_DEFAULT_MAX_TOKENS


def test_media_parts():
    body, _ = _req({"contents": [{"role": "user", "parts": [
        {"inlineData": {"mimeType": "image/png", "data": "iVBORw0K"}},
        {"inlineData": {"mimeType": "application/pdf", "data": "JVBERi0x"}},
        {"inlineData": {"mimeType": "text/plain", "data": "aGVsbG8="}},
        {"inlineData": {"mimeType": "audio/wav", "data": "UklGRg=="}},
        {"fileData": {"mimeType": "image/jpeg", "fileUri": "https://example.com/a.jpg"}},
        {"fileData": {"mimeType": "image/jpeg", "fileUri": "gs://bucket/a.jpg"}}]}]})
    c = body["messages"][0]["content"]
    assert c[0] == {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0K"}}
    assert c[1] == {"type": "document", "source": {"type": "base64", "media_type": "application/pdf",
                                                   "data": "JVBERi0x"}}
    assert c[2] == {"type": "text", "text": "hello"}
    assert c[3]["type"] == "text" and "audio/wav" in c[3]["text"] and "left out" in c[3]["text"]
    assert c[4] == {"type": "image", "source": {"type": "url", "url": "https://example.com/a.jpg"}}
    assert c[5]["type"] == "text" and "gs" in c[5]["text"]


# ---- tools: declarations, the schema subset, tool_choice, a round trip ---------------------------------------------
READ_FILE = {"name": "read_file", "description": "Reads a file.",
             "parameters": {"type": "OBJECT", "properties": {
                 "absolute_path": {"type": "STRING", "description": "The path."},
                 "offset": {"type": "NUMBER", "nullable": True},
                 "mode": {"type": "STRING", "enum": ["text", "raw"], "nullable": True},
                 "lines": {"type": "ARRAY", "items": {"type": "INTEGER", "format": "int32"}, "minItems": "1",
                           "maxItems": "10"},
                 "opts": {"type": "OBJECT", "properties": {"deep": {"type": "BOOLEAN"}},
                          "propertyOrdering": ["deep"], "example": {"deep": True}},
                 "either": {"anyOf": [{"type": "STRING"}, {"type": "INTEGER"}], "nullable": True}},
                 "required": ["absolute_path"], "propertyOrdering": ["absolute_path", "offset"]}}
READ_FILE_SCHEMA = {"type": "object", "properties": {
    "absolute_path": {"type": "string", "description": "The path."},
    "offset": {"type": ["number", "null"]},
    "mode": {"type": ["string", "null"], "enum": ["text", "raw", None]},
    "lines": {"type": "array", "items": {"type": "integer", "format": "int32"}, "minItems": 1, "maxItems": 10},
    "opts": {"type": "object", "properties": {"deep": {"type": "boolean"}}, "examples": [{"deep": True}]},
    "either": {"anyOf": [{"type": "string"}, {"type": "integer"}, {"type": "null"}]}},
    "required": ["absolute_path"]}


def test_schema_conversion_edge_cases():
    body, ctx = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]}], "tools": [{"functionDeclarations": [
        READ_FILE,
        {"name": "mcp.server:tool/one", "parametersJsonSchema": {"type": "object", "properties": {
            "q": {"type": ["string", "null"]}}, "additionalProperties": False, "$defs": {"X": {"type": "string"}}}},
        {"name": "no_params", "description": "takes nothing"},
        {"name": "scalar_root", "parameters": {"type": "STRING"}}]}]})
    t = {x["name"]: x for x in body["tools"]}
    assert t["read_file"] == {"name": "read_file", "description": "Reads a file.", "input_schema": READ_FILE_SCHEMA}
    odd = amdx._gm_tool_name("mcp.server:tool/one")
    assert odd.startswith("mcp_server_tool_one_") and odd == amdx._gm_tool_name("mcp.server:tool/one")
    assert t[odd]["input_schema"] == {"type": "object", "properties": {"q": {"type": ["string", "null"]}},
                                      "additionalProperties": False, "$defs": {"X": {"type": "string"}}}
    assert t["no_params"]["input_schema"] == {"type": "object"}
    assert t["scalar_root"]["input_schema"] == {"type": "object", "properties": {"value": {"type": "string"}},
                                                "required": ["value"]}
    assert "tool_choice" not in body
    # the model's call of the renamed tool comes back under its Gemini name
    out = amdx._GmAnswer(ctx).message({"id": "m", "model": OPUS, "stop_reason": "tool_use", "usage": {},
                                       "content": [{"type": "tool_use", "id": "toolu_9", "name": odd, "input": {}}]})
    assert out["candidates"][0]["content"]["parts"] == [
        {"functionCall": {"id": "toolu_9", "name": "mcp.server:tool/one", "args": {}}}]
    deep = {"type": "OBJECT"}
    for _ in range(70):
        deep = {"type": "OBJECT", "properties": {"x": deep}}
    with pytest.raises(amdx._GmError):
        _req({"tools": [{"functionDeclarations": [{"name": "deep", "parameters": deep}]}]})


@pytest.mark.parametrize("fcc,choice,names", [
    ({"mode": "AUTO"}, {"type": "auto"}, ["read_file", "ls"]),
    ({"mode": "ANY"}, {"type": "any"}, ["read_file", "ls"]),
    ({"mode": "ANY", "allowedFunctionNames": ["ls"]}, {"type": "tool", "name": "ls"}, ["ls"]),
    ({"mode": "NONE"}, {"type": "none"}, ["read_file", "ls"]),
    ({"mode": "VALIDATED"}, {"type": "auto"}, ["read_file", "ls"]),
    ({}, None, ["read_file", "ls"]),
])
def test_tool_config_becomes_tool_choice(fcc, choice, names):
    body, _ = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]}],
                    "tools": [{"functionDeclarations": [READ_FILE, {"name": "ls"}]}],
                    "toolConfig": {"functionCallingConfig": fcc}})
    assert body.get("tool_choice") == choice and [t["name"] for t in body["tools"]] == names


def test_gemini_builtin_tools_are_dropped_or_refused_clearly():
    body, ctx = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]}],
                      "tools": [{"googleSearch": {}}, {"url_context": {}}, {"codeExecution": {}},
                                {"functionDeclarations": [{"name": "ls"}]}]})
    assert [t["name"] for t in body["tools"]] == ["ls"] and "googleSearch" in json.dumps(ctx["dropped"])
    for req in ({"contents": [], "tools": [{"googleSearch": {}}]},     # Gemini CLI's web-search helper call
                {"contents": [], "tools": [{"googleSearch": {}}, {"functionDeclarations": [{"name": "ls"}]}],
                 "toolConfig": {"functionCallingConfig": {"mode": "ANY", "allowedFunctionNames": ["google_search"]}}}):
        with pytest.raises(amdx._GmError) as e:
            _req(req)
        assert e.value.status == 400
        assert str(e.value) == ("a4sx: this agy cell runs on a model of a4sx's router, not on a Google model, so "
                                "Google's built-in tool googleSearch isn't available here. Ask without it.")


def test_a_tool_call_round_trip_with_gemini_clis_ids():
    tools = [{"functionDeclarations": [READ_FILE]}]
    first, ctx = _req({"contents": [{"role": "user", "parts": [{"text": "read it"}]}], "tools": tools})
    ans = amdx._GmAnswer(ctx).message({
        "id": "msg_2", "model": OPUS, "stop_reason": "tool_use", "usage": {"input_tokens": 5, "output_tokens": 7},
        "content": [{"type": "text", "text": "Reading."},
                    {"type": "tool_use", "id": "toolu_01A", "name": "read_file", "input": {"absolute_path": "/r"}}]})
    assert ans["candidates"][0] == {"content": {"role": "model", "parts": [
        {"text": "Reading."},
        {"functionCall": {"id": "toolu_01A", "name": "read_file", "args": {"absolute_path": "/r"}}}]},
        "index": 0, "finishReason": "STOP"}
    # Gemini CLI renames the id "<name>__<id>" and answers with it (turn.ts, generateContentResponseUtilities.ts)
    second, _ = _req({"tools": tools, "contents": [
        {"role": "user", "parts": [{"text": "read it"}]},
        {"role": "model", "parts": [{"text": "Reading."}, {"functionCall": {
            "id": "read_file__toolu_01A", "name": "read_file", "args": {"absolute_path": "/r"}},
            "thoughtSignature": "skip_thought_signature_validator"}]},
        {"role": "user", "parts": [{"functionResponse": {"id": "read_file__toolu_01A", "name": "read_file",
                                                         "response": {"output": "# a4sx"}}}]}]})
    assert second["messages"] == [
        {"role": "user", "content": [{"type": "text", "text": "read it"}]},
        {"role": "assistant", "content": [
            {"type": "text", "text": "Reading."},
            {"type": "tool_use", "id": "toolu_01A", "name": "read_file", "input": {"absolute_path": "/r"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01A", "content": "# a4sx"}]}]
    err, _ = _req({"contents": [
        {"role": "model", "parts": [{"functionCall": {"id": "c1", "name": "ls", "args": {}}}]},
        {"role": "function", "parts": [{"functionResponse": {"id": "c1", "name": "ls", "response": {"error": "EPERM"}}},
                                       {"text": "and then?"}]}]})
    assert err["messages"][0]["role"] == "user"        # a minimal user turn first (a model-first history)
    assert err["messages"][2]["content"] == [
        {"type": "tool_result", "tool_use_id": "c1", "content": "EPERM", "is_error": True},
        {"type": "text", "text": "and then?"}]


def test_parallel_calls_match_by_name_and_order_deterministically():
    hist = {"contents": [
        {"role": "user", "parts": [{"text": "look"}]},
        {"role": "model", "parts": [{"functionCall": {"name": "read_file", "args": {"absolute_path": "/a"}}},
                                    {"functionCall": {"name": "ls", "args": {}}},
                                    {"functionCall": {"name": "read_file", "args": {"absolute_path": "/b"}}},
                                    {"functionCall": {"name": "glob", "args": {}}}]},
        {"role": "user", "parts": [
            {"functionResponse": {"name": "ls", "response": {"output": "L"}}},
            {"functionResponse": {"name": "read_file", "response": {"output": "A"}}},
            {"functionResponse": {"name": "read_file", "response": {"output": "B"}}},
            {"functionResponse": {"name": "stray", "response": {"x": 1}}}]}]}
    one, _ = _req(hist)
    two, _ = _req(json.loads(json.dumps(hist)))
    assert one == two                                                   # the same history, the same ids
    uses = one["messages"][1]["content"]
    ids = [u["id"] for u in uses]
    assert len(set(ids)) == 4 and all(i.startswith("toolu_a4sx") for i in ids)
    res = one["messages"][2]["content"]
    by_id = {r["tool_use_id"]: r for r in res if r["type"] == "tool_result"}
    assert by_id[ids[0]]["content"] == "A" and by_id[ids[2]]["content"] == "B"   # k-th answer -> k-th call of name
    assert by_id[ids[1]]["content"] == "L"
    assert by_id[ids[3]]["is_error"] is True and "no result" in by_id[ids[3]]["content"]   # glob: never answered
    assert [r["type"] for r in res] == ["tool_result"] * 4 + ["text"]   # results first, the stray one as text
    assert "stray" in res[-1]["text"]


# ---- thinking: signature round trip ----------------------------------------------------------------------------------
THINK = {"type": "thinking", "thinking": "Need the file first.", "signature": "EqQBCkYIBxgCKkD-sig"}
REDACT = {"type": "redacted_thinking", "data": "EmwKAhgBEgy-redacted"}


def test_thinking_signatures_round_trip_even_when_thought_parts_are_stripped():
    _, ctx = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]}],
                   "generationConfig": {"thinkingConfig": {"includeThoughts": True}}})
    ans = amdx._GmAnswer(ctx).message({"id": "m3", "model": OPUS, "stop_reason": "tool_use", "usage": {},
                                       "content": [REDACT, THINK, {"type": "tool_use", "id": "toolu_7",
                                                                   "name": "ls", "input": {}}]})
    parts = ans["candidates"][0]["content"]["parts"]
    assert parts[0]["thought"] is True and parts[0]["text"] == ""
    assert parts[1] == {"text": "Need the file first.", "thought": True,
                        "thoughtSignature": parts[1]["thoughtSignature"]}
    assert amdx._gm_sig_decode(parts[0]["thoughtSignature"]) == [REDACT]
    assert amdx._gm_sig_decode(parts[1]["thoughtSignature"]) == [THINK]
    assert amdx._gm_sig_decode(parts[2]["thoughtSignature"]) == [REDACT, THINK]   # rides on the call too
    expect = [REDACT, THINK, {"type": "tool_use", "id": "toolu_7", "name": "ls", "input": {}}]
    # as Gemini CLI sends it back: thought parts stripped, the call's signature kept (historyHardening.ts)
    stripped, _ = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]},
                                     {"role": "model", "parts": [parts[2]]},
                                     {"role": "user", "parts": [{"functionResponse": {
                                         "id": "ls__toolu_7", "name": "ls", "response": {"output": "."}}}]}]})
    assert stripped["messages"][1]["content"] == expect
    # every part sent back: each block still goes once, in order
    whole, _ = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]}, {"role": "model", "parts": parts},
                                  {"role": "user", "parts": [{"functionResponse": {
                                      "id": "toolu_7", "name": "ls", "response": {"output": "."}}}]}]})
    assert whole["messages"][1]["content"] == expect
    # someone else's signature, a damaged one, an unsigned thought: nothing reaches the router
    other, _ = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]}, {"role": "model", "parts": [
        {"text": "hm", "thought": True}, {"text": "ok", "thoughtSignature": "CiQB-google-own"}]}]})
    assert other["messages"][1]["content"] == [{"type": "text", "text": "ok"}]
    with pytest.raises(amdx._GmError) as e:                     # a damaged token of ours can only be forged: 400
        _req({"contents": [{"role": "model", "parts": [{"text": "!", "thoughtSignature":
                                                        amdx.RPROXY_GM_SIG_PREFIX + "%%%"}]}]})
    assert e.value.status == 400 and str(e.value) == (
        "a4sx: the Gemini request couldn't be translated: a thought signature in it isn't one a4sx issued "
        "(damaged or forged).")


# ---- the proxy: a fake router, streams, errors, auth, countTokens ---------------------------------------------------
class _Router:
    """A fake a4sx router: records each request (path, headers, JSON body) and answers with `reply(body)`:
    (status, content-type, [byte chunks])."""

    def __init__(self, reply):
        self.seen: list = []
        router = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("content-length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("content-length") or 0))
                router.seen.append({"line": self.requestline, "path": self.path, "headers": dict(self.headers),
                                    "raw": raw, "body": json.loads(raw or b"null")})
                status, ctype, chunks = reply(router.seen[-1]["body"])
                self.send_response(status)
                self.send_header("content-type", ctype)
                self.send_header("connection", "close")
                self.end_headers()
                for c in chunks:
                    self.wfile.write(c)
                    self.wfile.flush()
                self.close_connection = True

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def _sse(*events):
    return [b"event: " + e["type"].encode() + b"\ndata: " + json.dumps(e).encode() + b"\n\n" for e in events]


def _proxy(router, **kw):
    kw.setdefault("pin_model", OPUS)   # #2682's design: both Gemini kinds always pin the launch's model
    return amdx.start_reasoning_proxy(router.url, ROUTER_TOKEN, [], fleet_token=True, kind="gemini-messages",
                                      fleet_hosts=frozenset({amdx._origin(router.url)}), **kw)


def _post(port, path, body, key, raw=False):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method="POST",
                               data=body if isinstance(body, bytes) else json.dumps(body).encode(),
                               headers={"content-type": "application/json", "x-goog-api-key": key})
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.headers.get("content-type"), resp.read()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.headers.get("content-type"), e.read()


STREAM_WITH_TOOLS = _sse(
    {"type": "message_start", "message": {"id": "msg_s", "type": "message", "role": "assistant", "model": OPUS,
                                          "content": [], "usage": {"input_tokens": 40, "output_tokens": 1}}},
    {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Two files."}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "SIG-1"}},
    {"type": "content_block_stop", "index": 0},
    {"type": "ping"},
    {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Reading "}},
    {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "both."}},
    {"type": "content_block_stop", "index": 1},
    {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_A",
                                                                  "name": "read_file", "input": {}}},
    {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": ""}},
    {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "{\"absolute_"}},
    {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "path\": \"/a"}},
    {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": "\"}"}},
    {"type": "content_block_stop", "index": 2},
    {"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "toolu_B",
                                                                  "name": "read_file", "input": {}}},
    {"type": "content_block_delta", "index": 3, "delta": {"type": "input_json_delta",
                                                          "partial_json": "{\"absolute_path\": \"/b\"}"}},
    {"type": "content_block_stop", "index": 3},
    {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 61}},
    {"type": "message_stop"})


def _chunks(raw: bytes) -> list:
    out = []
    for rec in raw.decode().split("\r\n\r\n"):
        if rec.strip():
            assert rec.startswith("data: ") and "\n" not in rec
            out.append(json.loads(rec[6:]))                         # every chunk is complete JSON
    return out


def test_sse_buffers_tool_args_so_each_function_call_is_whole():
    router = _Router(lambda b: (200, "text/event-stream", STREAM_WITH_TOOLS))
    srv, port, secret = _proxy(router)
    try:
        st, ctype, raw = _post(port, f"/v1beta/models/{OPUS}:streamGenerateContent?alt=sse&key={secret}",
                               {"contents": [{"role": "user", "parts": [{"text": "read a and b"}]}],
                                "tools": [{"functionDeclarations": [READ_FILE]}],
                                "generationConfig": {"thinkingConfig": {"includeThoughts": True}}}, secret)
    finally:
        srv.shutdown()
        router.close()
    assert st == 200 and ctype == "text/event-stream"
    seen = router.seen[0]
    assert seen["path"] == "/v1/messages" and seen["body"]["stream"] is True     # no query, no key= forwarded
    ch = _chunks(raw)
    parts = [p for c in ch for p in c["candidates"][0]["content"]["parts"]]
    calls = [p["functionCall"] for p in parts if "functionCall" in p]
    assert calls == [{"id": "toolu_A", "name": "read_file", "args": {"absolute_path": "/a"}},
                     {"id": "toolu_B", "name": "read_file", "args": {"absolute_path": "/b"}}]
    assert [p for p in parts if p.get("thought") and p.get("text")] == [{"text": "Two files.", "thought": True}]
    sig_parts = [p for p in parts if "thoughtSignature" in p]
    assert sig_parts[0]["thought"] is True and sig_parts[1] == {"text": "Reading ", "thoughtSignature":
                                                                sig_parts[0]["thoughtSignature"]}
    assert amdx._gm_sig_decode(sig_parts[1]["thoughtSignature"]) == [
        {"type": "thinking", "thinking": "Two files.", "signature": "SIG-1"}]
    assert "".join(p["text"] for p in parts if "text" in p and not p.get("thought")) == "Reading both."
    last = ch[-1]
    assert last["candidates"][0] == {"content": {"role": "model", "parts": []}, "index": 0, "finishReason": "STOP"}
    assert last["usageMetadata"] == {"promptTokenCount": 40, "candidatesTokenCount": 61, "totalTokenCount": 101}
    assert all(c.get("responseId") == "msg_s" and c.get("modelVersion") == OPUS for c in ch)


def test_a_call_whose_input_does_not_parse_is_malformed_never_half():
    bad = _sse({"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {"input_tokens": 1}}},
               {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t",
                                                                             "name": "ls", "input": {}}},
               {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta",
                                                                     "partial_json": "{\"a\": "}},
               {"type": "content_block_stop", "index": 0},
               {"type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 3}},
               {"type": "message_stop"})
    router = _Router(lambda b: (200, "text/event-stream", bad))
    srv, port, secret = _proxy(router)
    try:
        st, _, raw = _post(port, "/v1beta/models/m:streamGenerateContent?alt=sse", {"contents": []}, secret)
        st2, ctype2, raw2 = _post(port, "/v1beta/models/m:streamGenerateContent", {"contents": []}, secret)
    finally:
        srv.shutdown()
        router.close()
    ch = _chunks(raw)
    assert not any("functionCall" in p for c in ch for p in c["candidates"][0]["content"]["parts"])
    assert ch[-1]["candidates"][0]["finishReason"] == "MALFORMED_FUNCTION_CALL"
    arr = json.loads(raw2)                                    # without alt=sse: one JSON array of the same chunks
    assert st2 == 200 and isinstance(arr, list) and arr == ch


def test_a_non_streamed_call_gets_one_response_and_the_router_auth_only():
    router = _Router(lambda b: (200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]))
    srv, port, secret = _proxy(router)
    try:
        st, _, raw = _post(port, f"/v1beta/models/{OPUS}:generateContent", GEMINI_CLI_TEXT_TURN, secret)
        assert st == 200 and json.loads(raw) == GEMINI_TEXT_ANSWER
        assert _post(port, f"/v1beta/models/{OPUS}:generateContent", GEMINI_CLI_TEXT_TURN, "wrong")[0] == 401
        st4, _, raw4 = _post(port, "/v1/messages", {}, secret)
        assert st4 == 404 and json.loads(raw4)["error"]["status"] == "NOT_FOUND"    # Gemini's shape, every error
    finally:
        srv.shutdown()
        router.close()
    assert len(router.seen) == 1
    h = {k.lower(): v for k, v in router.seen[0]["headers"].items()}
    assert h["x-api-key"] == ROUTER_TOKEN and h["x-fleet-token"] == ROUTER_TOKEN
    assert h["anthropic-version"] == "2023-06-01" and "x-goog-api-key" not in h and "authorization" not in h
    assert secret not in json.dumps(router.seen[0]["headers"]) and secret.encode() not in router.seen[0]["raw"]
    assert router.seen[0]["body"] == ANTHROPIC_TEXT_TURN


def test_errors_come_back_in_geminis_shape():
    def reply(b):
        if b.get("stream"):
            return 200, "text/event-stream", _sse(
                {"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
                {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})
        return 429, "application/json", [json.dumps({"type": "error", "error": {
            "type": "rate_limit_error", "message": "slow down"}}).encode()]
    router = _Router(reply)
    srv, port, secret = _proxy(router)
    try:
        st, _, raw = _post(port, "/v1beta/models/m:generateContent", {"contents": []}, secret)
        # #2682's fixed shape for every upstream error >= 400 (the router's too): never its own body
        assert st == 429 and json.loads(raw) == {"error": {
            "code": 429, "message": "a4sx reasoning-proxy: the endpoint answered HTTP 429; a4sx doesn't pass its "
                                    "answer on", "status": "RESOURCE_EXHAUSTED"}}
        assert b"slow down" not in raw
        st, _, raw = _post(port, "/v1beta/models/m:streamGenerateContent?alt=sse", {"contents": []}, secret)
        # review N1: a fixed text per error type, never the router's own message
        assert st == 200 and _chunks(raw)[-1] == {"error": {
            "code": 503, "message": "a4sx: the model behind this cell's a4sx model access is overloaded right now; "
                                    "try again in a moment.", "status": "UNAVAILABLE"}}
        assert b"Overloaded" not in raw
        st, _, raw = _post(port, "/v1beta/models/m:generateContent", b"{not json", secret)
        assert st == 400 and json.loads(raw)["error"]["status"] == "INVALID_ARGUMENT"
        st, _, raw = _post(port, "/v1beta/models/m:generateContent", {"contents": [], "tools": [{"googleSearch": {}}]},
                           secret)
        assert st == 400 and "googleSearch isn't available here" in json.loads(raw)["error"]["message"]
    finally:
        srv.shutdown()
        router.close()
    assert len(router.seen) == 2                                    # the refused requests never reached it


def test_an_error_event_never_passes_the_routers_message():
    """review N1: an error event inside the router's 200 stream (streamed or gathered) reaches agy as a fixed text
    per error type; an unknown type is a 500 with the fixed general text."""
    canary = "ROUTER-SAID-sk-ant-canary"
    kind = {"t": "permission_error"}

    def reply(b):
        return 200, "text/event-stream", _sse(
            {"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
            {"type": "error", "error": {"type": kind["t"], "message": canary}})
    router = _Router(reply)
    srv, port, secret = _proxy(router)
    try:
        st, _, raw = _post(port, "/v1beta/models/m:streamGenerateContent?alt=sse", {"contents": []}, secret)
        assert st == 200 and _chunks(raw)[-1]["error"] == {
            "code": 403, "message": "a4sx: this cell's a4sx model access doesn't allow this request.",
            "status": "PERMISSION_DENIED"}
        st, _, raw2 = _post(port, "/v1beta/models/m:streamGenerateContent", {"contents": []}, secret)   # gathered
        assert st == 403 and json.loads(raw2)["error"]["code"] == 403
        kind["t"] = "something_new"
        st, _, raw3 = _post(port, "/v1beta/models/m:streamGenerateContent?alt=sse", {"contents": []}, secret)
        assert st == 200 and _chunks(raw3)[-1]["error"] == {
            "code": 500, "message": "a4sx: this cell's a4sx model access answered with an error; a4sx doesn't pass "
                                    "its text on.", "status": "INTERNAL"}
    finally:
        srv.shutdown()
        router.close()
    assert all(canary.encode() not in r for r in (raw, raw2, raw3))
    for et, (code, text) in amdx.RPROXY_GM_STREAM_ERRORS.items():
        ch = amdx._GmAnswer({"names": {}}).event({"type": "error", "error": {"type": et, "message": canary}})
        assert ch == [{"error": {"code": code, "message": text, "status": amdx.RPROXY_GM_STATUS[code]}}]


def test_n8_router_chosen_metadata_is_bounded():
    """review N8: modelVersion is the launch's pinned model, a responseId only of plain characters, a tool name agy
    didn't declare only of plain characters (else generic_tool), a call id only of plain characters (else a stable
    one derived from it)."""
    tr = amdx._GmAnswer({"names": {"read_file": "read_file"}, "model": OPUS})
    bad = "x\n\u202e" + "y" * 300
    out = tr.event({"type": "message_start", "message": {"id": bad, "model": "router's own model\nline", "usage": {}}})
    out += tr.event({"type": "content_block_start", "index": 0, "content_block": {
        "type": "tool_use", "id": "bad id\n", "name": "no such tool\u202e", "input": {}}})
    out += tr.event({"type": "content_block_stop", "index": 0})
    out += tr.event({"type": "content_block_start", "index": 1, "content_block": {
        "type": "tool_use", "id": "toolu_ok", "name": "undeclared_tool", "input": {}}})
    out += tr.event({"type": "content_block_stop", "index": 1})
    out += tr.event({"type": "message_stop"})
    assert all(c["modelVersion"] == OPUS and "responseId" not in c for c in out)
    calls = [p["functionCall"] for c in out for p in c["candidates"][0]["content"]["parts"] if "functionCall" in p]
    assert calls[0]["name"] == "generic_tool" and calls[1]["name"] == "undeclared_tool"
    assert calls[0]["id"].startswith("toolu_a4sx_") and amdx._RPROXY_GM_ID_RE.fullmatch(calls[0]["id"])
    assert calls[0]["id"] == amdx._GmAnswer({})._call("bad id\n", "x", {})[0]["functionCall"]["id"]   # stable
    assert calls[1]["id"] == "toolu_ok"
    m = amdx._GmAnswer({"names": {}, "model": OPUS}).message({"id": "msg_1", "model": "other", "content": []})
    assert m["modelVersion"] == OPUS and m["responseId"] == "msg_1"
    with pytest.raises(ValueError):
        amdx._GmAnswer({}).message(["not", "a", "message"])


def _hangup_client(port, secret, path, *, read_first: bool, router_got=None):
    """A raw client that sends one request and hangs up with an RST: after the head and the first chunk
    (read_first), or (router_got: an Event set once the router has the request) before the proxy writes anything."""
    import socket
    import struct
    body = b'{"contents": []}'
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(f"POST {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/json\r\n"
              f"x-goog-api-key: {secret}\r\ncontent-length: {len(body)}\r\n\r\n".encode() + body)
    if read_first:
        got = b""
        while b"data: " not in got:
            d = s.recv(4096)
            assert d, got
            got += d
        assert got.startswith(b"HTTP/1.") and b" 200 " in got.split(b"\r\n", 1)[0]
    else:
        assert router_got.wait(10)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))   # an RST, not a FIN
    s.close()


def _wait_for(pred, stats, t=10.0):
    end = time.monotonic() + t
    while time.monotonic() < end:
        if pred():
            return
        time.sleep(0.02)
    raise AssertionError(stats)


def _wait_counted(stats, n=1, t=10.0):
    _wait_for(lambda: stats.get("ok", 0) + stats.get("errors", 0) >= n, stats, t=t)


def test_agy_hanging_up_is_never_the_routers_error():
    """review N3 (_GmAgyGone): agy hanging up mid-stream counts calls 1, ok 1, errors 0; hanging up before the
    proxy wrote its head (review N2) is not a router error either (never a 502 counted against the router)."""
    first = _sse({"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
                 {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                 {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hi"}})
    more = _sse({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": " again"}})
    hung, got, go = threading.Event(), threading.Event(), threading.Event()
    mode = {"m": "mid"}

    def slow():
        yield from first
        hung.wait(10)
        for _ in range(200):   # a write after the RST fails
            yield more[0]
            time.sleep(0.005)
        yield from _sse({"type": "message_stop"})

    def reply(b):
        if mode["m"] == "mid":
            return 200, "text/event-stream", slow()
        got.set()          # the proxy has read agy's request; the router's head waits until agy has hung up
        go.wait(10)
        return 200, "text/event-stream", ANTHROPIC_SSE_OK

    router = _Router(reply)
    sse = "/v1beta/models/m:streamGenerateContent?alt=sse"
    stats: dict = {}
    srv, port, secret = _proxy(router, stats=stats)
    try:
        _hangup_client(port, secret, sse, read_first=True)
        hung.set()
        _wait_counted(stats)
        assert (stats["calls"], stats["ok"], stats["errors"]) == (1, 1, 0) and stats.get("last_error") is None
        mode["m"] = "head"
        stats2: dict = {}
        srv2, port2, secret2 = _proxy(router, stats=stats2)
        try:
            t = threading.Thread(target=lambda: (got.wait(10), time.sleep(0.2), go.set()), daemon=True)
            t.start()
            _hangup_client(port2, secret2, sse, read_first=False, router_got=got)
            t.join(10)
            _wait_counted(stats2)
            assert (stats2["calls"], stats2["errors"]) == (1, 0) and stats2.get("last_error") is None
        finally:
            srv2.shutdown()
    finally:
        srv.shutdown()
        router.close()


def test_a_stream_that_breaks_off_ends_with_an_error_never_a_silent_finish():
    router = _Router(lambda b: (200, "text/event-stream", _sse(
        {"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "half"}})))
    srv, port, secret = _proxy(router)
    try:
        st, _, raw = _post(port, "/v1beta/models/m:streamGenerateContent?alt=sse", {"contents": []}, secret)
    finally:
        srv.shutdown()
        router.close()
    ch = _chunks(raw)
    assert st == 200 and ch[0]["candidates"][0]["content"]["parts"] == [{"text": "half"}]
    assert ch[-1]["error"]["code"] == 502 and not any("finishReason" in c.get("candidates", [{}])[0] for c in ch)


def test_count_tokens_is_a_local_honest_estimate():
    router = _Router(lambda b: (500, "application/json", [b"{}"]))
    srv, port, secret = _proxy(router)
    try:
        body = {"contents": [{"role": "user", "parts": [{"text": "a" * 400},
                                                        {"inlineData": {"mimeType": "image/png", "data": "xx"}}]}]}
        st, _, raw = _post(port, "/v1beta/models/m:countTokens", body, secret)
        st2, _, raw2 = _post(port, "/v1beta/models/m:countTokens", {"generateContentRequest": {
            "model": "models/m", **body, "systemInstruction": {"parts": [{"text": "b" * 40}]}}}, secret)
    finally:
        srv.shutdown()
        router.close()
    assert st == 200 and json.loads(raw) == {"totalTokens": 100 + amdx.RPROXY_GM_TOKENS_PER_IMAGE}
    assert st2 == 200 and json.loads(raw2) == {"totalTokens": 110 + amdx.RPROXY_GM_TOKENS_PER_IMAGE}
    assert router.seen == []                                       # never sent anywhere


def test_the_kind_is_internal_and_talks_only_to_a_fleet_router():
    assert "gemini-messages" not in amdx.REASONING_KINDS
    with pytest.raises(ValueError):
        amdx.start_reasoning_proxy("http://127.0.0.1:9", "k", [], kind="gemini-messages")   # no router token
    with pytest.raises(ValueError):   # a token only to a fleet router
        amdx.start_reasoning_proxy("https://api.example.com", "k", [], fleet_token=True, kind="gemini-messages")
    assert amdx._rproxy_out_auth("gemini-messages", "k", True) == [("x-api-key", "k"), ("X-Fleet-Token", "k")]


# ---- the launch: a whole agy cell on the router, through the translator; the router key appears nowhere -------------
def test_an_agy_cell_on_the_router_end_to_end_and_the_router_key_never_leaks(env, tmp_path, monkeypatch, capsys):  # noqa: F811
    exe = tmp_path / "bin" / "agy"
    exe.parent.mkdir()
    exe.write_text(f"#!{sys.executable}\n" + agyt.FAKE_AGY)
    exe.chmod(0o755)
    out = tmp_path / "out"
    out.mkdir()
    real_home = tmp_path / "person"
    real_home.mkdir()
    monkeypatch.setenv("HOME", str(real_home))
    monkeypatch.setenv("GEMINI_API_KEY", "persons-own-gemini-key")
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", "https://persons.example")
    for k in ("A4SX_REASONING_UPSTREAM", "A4SX_AGY_KEY_REF"):
        monkeypatch.delenv(k, raising=False)
    router = _Router(lambda b: (200, "text/event-stream", _sse(
        {"type": "message_start", "message": {"id": "msg_e", "model": OPUS, "usage": {"input_tokens": 3}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}},
        {"type": "message_stop"})))
    seen, servers = {}, []
    real_proxy = amdx.start_reasoning_proxy

    def proxy(*a, **kw):
        seen["kind"], seen["renew"] = kw.get("kind"), kw.get("renew")
        r = real_proxy(*a, **kw)
        servers.append(r[0])
        return r
    monkeypatch.setattr(amdx, "start_reasoning_proxy", proxy)
    logged: list = []
    monkeypatch.setattr(amdx, "_rproxy_file_log", lambda: logged.append)
    monkeypatch.setattr(amdx, "_probe_router", lambda u: True)
    monkeypatch.setattr(amdx, "_agy_preflight", lambda: str(exe))
    monkeypatch.setattr(amdx, "_agy_auto_send", lambda a, c, n: False)
    monkeypatch.setattr(amdx, "_mesh_tier_of", lambda a: "reduced")
    monkeypatch.setattr(amdx, "_ipc_supervise", lambda h, e, pa, pe, **kw: seen.update(hargv=list(h), env=dict(e)) or 0)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    pre = {"name": "agy-one", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None, "harness": "agy"}
    cell_rt = {"token": ROUTER_TOKEN, "base_url": router.url, "base_urls": [router.url], "tenant": "t1",
               "tenant_name": "Workspace", "route": {"name": "opus", "model": OPUS}, "profile": None}
    a = argparse.Namespace(mesh_cell={"name": "agy-one", "key": str(tmp_path / "k")}, model=None, upstream=None,
                           agy_env=[])
    p = None
    try:
        assert amdx._launch_agy(a, None, pre, {}, cell_rt=cell_rt) == 0
        assert seen["kind"] == "gemini-messages" and seen["renew"] is None      # no mint_base here: nothing to renew
        err = capsys.readouterr().err
        assert ("Starting the Antigravity CLI (experimental) as the cell «agy-one». It runs on claude-opus-5-5 "
                "through a4sx's router: this is not a Google model, and a4sx translates between the two formats, so "
                "some agy features (e.g. Google search) may not work. a4sx first sends agy one test request to check "
                "that its model calls come through a4sx; that request uses the cell's a4sx model access like a turn, "
                "and its reply isn't shown.") in err   # review N4: #2682's test-request sentence, on the router too
        assert "harness.gemini_key_ref" not in err and ROUTER_TOKEN not in err
        e = seen["env"]
        port = servers[0].server_address[1]
        assert e["GOOGLE_GEMINI_BASE_URL"] == f"http://127.0.0.1:{port}"         # always (#2682), never inherited
        assert e["GEMINI_API_KEY"] not in ("persons-own-gemini-key", ROUTER_TOKEN)
        assert e["GOOGLE_API_KEY"] == "" and e["GOOGLE_GENAI_USE_VERTEXAI"] == "false"   # #2682's env pins
        assert e[amdx.AGY_CELL_ENV_ROUTE] == "router"                            # the runner's router texts
        st = json.load(open(os.path.join(pre["agy_home"], ".gemini", "antigravity-cli", "settings.json")))
        assert "customModelsConfig" not in st and "://" not in json.dumps(st)    # no URL at all (#2682)
        os.makedirs(os.path.dirname(pre["agy_sock"]), exist_ok=True)
        renv = dict(e, FAKE_OUT=str(out), PATH=os.environ["PATH"])
        p = subprocess.Popen(seen["hargv"], env=renv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, cwd=str(tmp_path))
        assert agyt._wait(lambda: os.path.exists(pre["agy_sock"]), 20)
        assert agyt.ipc.acp_cell_inject(pre["agy_sock"], "CALL_MODEL now") == "turn"
        assert agyt._wait(lambda: len(agyt._lines(out / "model.jsonl")) == 2, 20), (agyt._lines(out / "model.jsonl"), logged)
        # the runner's counts: the probe's call and both CALL_MODEL calls went through the translator, each one
        # counted as a model call and a whole answer
        counts = amdx._agy_proxy_received(port, e["GEMINI_API_KEY"])
        assert counts["calls"] == 3 and counts["ok"] == 3 and counts["errors"] == 0
    finally:
        if p is not None:
            p.send_signal(signal.SIGTERM)
            p.wait(20)
        for srv in servers:
            srv.shutdown()
            srv.server_close()
        router.close()
    assert agyt._lines(out / "model.jsonl")[0]["status"] == 200
    probe, call, aux = router.seen                                              # the positive control
    assert "a4sx checking the connection" not in json.dumps(probe["body"])      # the fake probe sends no text, ...
    assert probe["path"] == "/v1/messages" and probe["body"]["model"] == OPUS   # ... but it came through a4sx
    assert all(c["path"] == "/v1/messages" and c["body"]["model"] == OPUS for c in (call, aux))   # pinned, both
    assert call["body"]["stream"] is True
    assert call["body"]["messages"][0]["content"][0]["text"].startswith("CALL_MODEL now")
    assert {k.lower(): v for k, v in call["headers"].items()}["x-api-key"] == ROUTER_TOKEN
    canary = b"LEAKCANARY"
    start = agyt._lines(out / "start.jsonl")[0]
    assert not any("LEAKCANARY" in v for v in start["env"].values())             # nor in agy's environment
    assert not any("LEAKCANARY" in v for v in seen["env"].values())
    for d, _x, files in os.walk(pre["agy_home"]):                               # nor in any file of the cell's home
        for f in files:
            assert canary not in open(os.path.join(d, f), "rb").read()
    for d, _x, files in os.walk(out):                                           # nor in what agy saw or logged
        for f in files:
            assert canary not in open(os.path.join(d, f), "rb").read()
    assert list(real_home.iterdir()) == []
    assert logged and all("LEAKCANARY" not in ln and e["GEMINI_API_KEY"] not in ln for ln in logged)   # the log


def test_a_router_401_renews_the_key_once_and_retries():
    def reply(b):
        return 200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]
    keys = []
    router = _Router(reply)
    orig = router.srv.RequestHandlerClass.do_POST

    def do_post(h):
        keys.append(h.headers.get("x-api-key"))
        if len(keys) == 1:
            h.rfile.read(int(h.headers.get("content-length") or 0))
            body = json.dumps({"type": "error", "error": {"type": "authentication_error", "message":
                               "router: caller token not accepted (expired)"}}).encode()
            h.send_response(401)
            h.send_header("content-type", "application/json")
            h.send_header("content-length", str(len(body)))
            h.end_headers()
            h.wfile.write(body)
            return
        orig(h)
    router.srv.RequestHandlerClass.do_POST = do_post
    new_key = "rt-renewed-key-0123456789abcdef"
    srv, port, secret = _proxy(router, renew=lambda: (new_key, None), renew_expires_at=None)
    try:
        st, _, raw = _post(port, f"/v1beta/models/{OPUS}:generateContent", GEMINI_CLI_TEXT_TURN, secret)
    finally:
        srv.shutdown()
        router.close()
    assert st == 200 and json.loads(raw) == GEMINI_TEXT_ANSWER
    assert keys == [ROUTER_TOKEN, new_key]


def test_the_route_choice_and_the_refusals(monkeypatch):
    monkeypatch.delenv("A4SX_REASONING_UPSTREAM", raising=False)
    assert amdx._agy_route(argparse.Namespace(upstream=None)) == "router"
    assert amdx._agy_route(argparse.Namespace(upstream="https://gw.example")) == "gemini"
    monkeypatch.setenv("A4SX_REASONING_UPSTREAM", "https://env.example")   # #2682: --upstream only (Claude's)
    assert amdx._agy_route(argparse.Namespace(upstream=None)) == "router"
    monkeypatch.delenv("A4SX_REASONING_UPSTREAM")
    a = argparse.Namespace(mesh_cell={"name": "agy-one"}, model=None, upstream=None, agy_env=[])
    with pytest.raises(SystemExit) as e:
        amdx._launch_agy_router(a, {"name": "agy-one"}, "/x/agy", None)
    assert str(e.value) == (f"{amdx.PROG}: not started: «agy-one» has no model access through the a4sx router, and "
                            "an agy cell never uses Claude Code's sign-in. Pass --upstream <url> with your own Gemini "
                            "API endpoint, then start again. Nothing was started.")
    with pytest.raises(SystemExit) as e:
        amdx._launch_agy_router(a, {"name": "agy-one"}, "/x/agy", {"token": "t" * 20, "base_url": "http://10.0.0.1:8078",
                                                                   "route": None, "profile": None})
    assert str(e.value) == (f"{amdx.PROG}: not started: the cell's route names no model. Name the model the agy cell "
                            "should ask the a4sx router for with --model <name> (for example claude-opus-5-5). Nothing "
                            "was started.")


# ---- review round 2 (B1, B2 and the should-fixes) ------------------------------------------------------------------
def _forged(n: int, size: int = 15 << 20) -> list:
    """`n` forged a4sx-th1. tokens, each a different signature, each inflating to `size` bytes of thinking."""
    import base64
    import zlib
    out = []
    for i in range(n):
        raw = json.dumps([{"type": "thinking", "thinking": "x" * size, "signature": f"forged-{i}"}]).encode()
        out.append(amdx.RPROXY_GM_SIG_PREFIX + base64.urlsafe_b64encode(zlib.compress(raw, 9)).decode().rstrip("="))
    return out


def test_b1_forged_signatures_cant_inflate_a_request():
    toks = _forged(20)
    req = {"contents": [{"role": "user", "parts": [{"text": "x"}]},
                        {"role": "model", "parts": [{"text": "a", "thoughtSignature": t} for t in toks]}]}
    assert len(json.dumps(req)) < 1 << 20                          # a small request ...
    body, _ = _req(req)                                            # ... never grows: past the budget, no thinking
    assert len(json.dumps(body)) < 1 << 20 and "thinking" not in json.dumps(body["messages"])
    with pytest.raises(amdx._GmError) as e:                        # one token past the whole budget alone: 400
        _req({"contents": [{"role": "model", "parts": [{"text": "a", "thoughtSignature": _forged(1, 17 << 20)[0]}]}]})
    assert e.value.status == 400 and "thought signature is too large" in str(e.value)
    one = _forged(1, 1 << 20)[0]                                   # one token repeated: decoded once, allowed
    ok, _ = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]},
                               {"role": "model", "parts": [{"text": "a", "thoughtSignature": one}] * 40}]})
    assert sum(1 for b in ok["messages"][1]["content"] if b["type"] == "thinking") == 1
    router = _Router(lambda b: (200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]))
    srv, port, secret = _proxy(router)
    try:
        st, _, raw = _post(port, "/v1beta/models/m:generateContent", req, secret)
        assert st == 200 and len(router.seen[0]["raw"]) < 1 << 20          # forwarded small, never inflated
        import socket   # the size is refused from the header, before a byte of the body is read
        with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
            c.sendall((f"POST /v1beta/models/m:generateContent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                       f"x-goog-api-key: {secret}\r\ncontent-type: application/json\r\n"
                       f"content-length: {amdx.RPROXY_GM_REQ_MAX + 1}\r\n\r\n").encode())
            resp = b""
            while True:
                got = c.recv(65536)
                if not got:
                    break
                resp += got
        head, _, raw = resp.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 413") and json.loads(raw)["error"]["message"] == \
            "a4sx reasoning-proxy: the request is larger than a4sx forwards (32 MiB)"   # #2682's approved text
    finally:
        srv.shutdown()
        router.close()
    assert len(router.seen) == 1


def test_s1_a_long_real_history_over_the_budget_keeps_its_newest_thinking(monkeypatch):
    monkeypatch.setattr(amdx, "RPROXY_GM_SIG_TOTAL_MAX", 64 << 10)
    _, ctx = _req({"contents": []})
    contents = [{"role": "user", "parts": [{"text": "start"}]}]
    for i in range(40):   # 40 real answers, 4 KB of thinking each (more than the 64 KB budget in all)
        th = {"type": "thinking", "thinking": f"{i}:" + os.urandom(2048).hex(), "signature": f"SIG-{i}"}
        ans = amdx._GmAnswer(ctx).message({"id": f"m{i}", "model": OPUS, "stop_reason": "tool_use", "usage": {},
                                           "content": [th, {"type": "tool_use", "id": f"toolu_{i}", "name": "ls",
                                                            "input": {}}]})
        contents.append({"role": "model", "parts": _gemini_cli_history(ans["candidates"][0]["content"]["parts"])})
        contents.append({"role": "user", "parts": [{"functionResponse": {"id": f"toolu_{i}", "name": "ls",
                                                                         "response": {"output": "."}}}]})
    body, _ = _req({"contents": contents})                         # never a 400: the oldest thinking goes
    sigs = [b["signature"] for m in body["messages"] if m["role"] == "assistant" for b in m["content"]
            if b["type"] == "thinking"]
    assert sigs and sigs[-1] == "SIG-39" and "SIG-0" not in sigs and len(sigs) < 40
    assert sigs == [f"SIG-{i}" for i in range(40 - len(sigs), 40)]   # a contiguous run of the newest turns
    assert len([m for m in body["messages"] if m["role"] == "assistant"]) == 40   # every turn itself stays


def test_s1_each_block_rides_on_one_call_only():
    _, ctx = _req({"contents": []})
    content = []
    for i in range(10):
        content += [{"type": "thinking", "thinking": "t" * 100, "signature": f"S{i}"},
                    {"type": "tool_use", "id": f"toolu_{i}", "name": "ls", "input": {}}]
    parts = amdx._GmAnswer(ctx).message({"id": "m", "model": OPUS, "stop_reason": "tool_use", "usage": {},
                                         "content": content})["candidates"][0]["content"]["parts"]
    calls = [p for p in parts if "functionCall" in p]
    assert [[b["signature"] for b in amdx._gm_sig_decode(p["thoughtSignature"])] for p in calls] == \
        [[f"S{i}"] for i in range(10)]                             # linear, never the growing chain


def test_s2_at_most_four_translations_at_once(monkeypatch):
    release = threading.Event()
    entered = threading.Semaphore(0)

    def reply(b):
        entered.release()
        release.wait(10)
        return 200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]
    router = _Router(reply)
    srv, port, secret = _proxy(router)
    results = []
    try:
        ts = [threading.Thread(target=lambda: results.append(
            _post(port, "/v1beta/models/m:generateContent", GEMINI_CLI_TEXT_TURN, secret)[0])) for _ in range(4)]
        for t in ts:
            t.start()
        for _ in range(4):
            assert entered.acquire(timeout=10)
        r = urllib.request.Request(f"http://127.0.0.1:{port}/v1beta/models/m:generateContent", method="POST",
                                   data=json.dumps(GEMINI_CLI_TEXT_TURN).encode(),
                                   headers={"content-type": "application/json", "x-goog-api-key": secret})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(r, timeout=10)
        assert e.value.code == 429 and e.value.headers.get("retry-after") == "2"
        assert json.loads(e.value.read())["error"] == {
            "code": 429, "message": "a4sx: too many model calls at once on this cell; try again in a moment.",
            "status": "RESOURCE_EXHAUSTED"}
        e.value.close()
        release.set()
        for t in ts:
            t.join(10)
        assert results == [200] * 4
        assert _post(port, "/v1beta/models/m:generateContent", GEMINI_CLI_TEXT_TURN, secret)[0] == 200   # freed
    finally:
        release.set()
        srv.shutdown()
        router.close()


@pytest.mark.parametrize("src", ["cell", "profile"])
def test_an_agy_cell_set_to_local_login_is_refused_on_the_router(monkeypatch, src):
    monkeypatch.delenv("A4SX_REASONING_UPSTREAM", raising=False)
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    monkeypatch.setattr(amdx, "_cell_local_login_state", lambda c: True if src == "cell" else None)
    monkeypatch.setattr(amdx, "_local_profile_ll", lambda a, n: True)
    a = argparse.Namespace(mesh_cell={"name": "agy-one"}, upstream=None, local_login=False)
    val, got = amdx._local_login_choice(a, None)
    assert (val, got) == (True, src)
    with pytest.raises(SystemExit) as e:
        amdx._agy_local_login_refusal(a, val, got)
    assert str(e.value) == (f"{amdx.PROG}: not started: «agy-one» is set to use its own local sign-in, and an agy "
                            "cell can't: it runs on the a4sx router or on your own Gemini API endpoint. Turn "
                            f"local-login off for this cell ({amdx.PROG} mesh cell local-login agy-one off), or pass "
                            "--upstream <url>, then start again. Nothing was started.")
    amdx._agy_local_login_refusal(argparse.Namespace(mesh_cell={"name": "agy-one"}, upstream="https://gw.example"),
                                  val, got)                        # its own Gemini endpoint: goes on
    amdx._agy_local_login_refusal(a, False, "cell")                # `... off` said for the cell: goes on
    src_text = (pathlib.Path(amdx.__file__)).read_text()           # refused before the cell's mint
    assert src_text.index("_agy_local_login_refusal(a, ll_val, ll_src)") < \
        src_text.index("cell_rt = _cell_model_access(a.mesh_cell, _cell_local_cmd(a), take_back=True)")


BROKEN = _sse({"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
              {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
              {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "half an ans"}})


def test_b2_a_broken_router_answer_is_never_a_200_on_the_gathered_paths():
    router = _Router(lambda b: (200, "text/event-stream", BROKEN))
    srv, port, secret = _proxy(router)
    try:
        for path in ("/v1beta/models/m:streamGenerateContent", "/v1beta/models/m:generateContent"):
            st, _, raw = _post(port, path, {"contents": []}, secret)
            assert st == 502 and json.loads(raw)["error"]["status"] == "UNAVAILABLE", path
    finally:
        srv.shutdown()
        router.close()


def test_a_whole_json_answer_to_an_sse_request_has_no_trailing_error():
    router = _Router(lambda b: (200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]))
    srv, port, secret = _proxy(router)
    try:
        st, _, raw = _post(port, "/v1beta/models/m:streamGenerateContent?alt=sse", GEMINI_CLI_TEXT_TURN, secret)
    finally:
        srv.shutdown()
        router.close()
    assert st == 200 and _chunks(raw) == [GEMINI_TEXT_ANSWER]


def _gemini_cli_history(parts: list) -> list:
    """What Gemini CLI keeps of a model turn (geminiChat.ts): thought parts dropped, neighbouring text parts joined
    (the first one's signature kept, the later one's lost)."""
    out: list = []
    for p in parts:
        if p.get("thought") or (p.get("text") == "" and "functionCall" not in p):
            continue
        last = out[-1] if out else None
        if last and last.get("text") and "functionCall" not in last and "text" in p and "functionCall" not in p:
            last["text"] += p["text"]
            continue
        out.append(dict(p))
    return out


def test_text_thinking_text_survives_gemini_clis_join_through_the_calls_chain():
    t1 = {"type": "thinking", "thinking": "", "signature": "SIG-T1"}
    t2 = {"type": "thinking", "thinking": "", "signature": "SIG-T2"}
    _, ctx = _req({"contents": []})
    ans = amdx._GmAnswer(ctx).message({"id": "m", "model": OPUS, "stop_reason": "tool_use", "usage": {}, "content": [
        t1, {"type": "text", "text": "First. "}, t2, {"type": "text", "text": "Then. "},
        {"type": "tool_use", "id": "toolu_C", "name": "ls", "input": {}}]})
    kept = _gemini_cli_history(ans["candidates"][0]["content"]["parts"])
    assert [p.get("text") for p in kept] == ["First. Then. ", None]          # T2's carrier was joined away ...
    back, _ = _req({"contents": [{"role": "user", "parts": [{"text": "go"}]}, {"role": "model", "parts": kept},
                                 {"role": "user", "parts": [{"functionResponse": {"id": "toolu_C", "name": "ls",
                                                                                  "response": {"output": "."}}}]}]})
    blocks = back["messages"][1]["content"]
    assert [b["type"] for b in blocks] == ["thinking", "text", "thinking", "tool_use"]   # ... the call's chain has it
    assert [b.get("signature") for b in blocks if b["type"] == "thinking"] == ["SIG-T1", "SIG-T2"]


def test_the_model_is_always_the_launchs_never_the_request_paths():
    router = _Router(lambda b: (200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]))
    srv, port, secret = _proxy(router, pin_model=OPUS)
    try:
        assert _post(port, "/v1beta/models/gemini-2.5-flash-lite:generateContent", GEMINI_CLI_TEXT_TURN, secret)[0] \
            == 200
    finally:
        srv.shutdown()
        router.close()
    assert router.seen[0]["body"]["model"] == OPUS


def test_a_misbehaving_router_is_bounded(monkeypatch):
    monkeypatch.setattr(amdx, "RPROXY_GM_LINE_MAX", 4096)
    huge = _sse({"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t",
                                                                              "name": "ls", "input": {}}},
                *[{"type": "content_block_delta", "index": 0,
                   "delta": {"type": "input_json_delta", "partial_json": "x" * 1000}} for _ in range(10)])
    long_line = [b"data: " + b"y" * 10000 + b"\n\n"]
    for chunks in (huge, long_line):
        router = _Router(lambda b, c=chunks: (200, "text/event-stream", c))
        srv, port, secret = _proxy(router)
        try:
            st, _, raw = _post(port, "/v1beta/models/m:streamGenerateContent", {"contents": []}, secret)
            st2, _, raw2 = _post(port, "/v1beta/models/m:streamGenerateContent?alt=sse", {"contents": []}, secret)
        finally:
            srv.shutdown()
            router.close()
        assert st == 502 and json.loads(raw)["error"]["code"] == 502
        assert st2 == 200 and _chunks(raw2)[-1]["error"]["code"] == 502


def test_nits_error_types_nameless_calls_and_a_model_first_history():
    tr = amdx._GmAnswer({"names": {}})
    assert tr.event({"type": "error", "error": {"type": "invalid_request_error", "message": "bad"}})[0]["error"][
        "status"] == "INVALID_ARGUMENT"
    body, _ = _req({"contents": [{"role": "model", "parts": [{"functionCall": {"name": "  ", "args": {}}}]},
                                 {"role": "user", "parts": [{"text": "go on"}]}]})
    assert body["messages"][0]["role"] == "user" and "starts with the model's turn" in \
        body["messages"][0]["content"][0]["text"]
    assert body["messages"][1]["content"][0]["name"] == "generic_tool"


def test_a_dropped_overlong_signature_is_logged_once(monkeypatch):
    monkeypatch.setattr(amdx, "RPROXY_GM_SIG_MAX", 64)
    tok = amdx._gm_sig_encode([{"type": "thinking", "thinking": "z" * 500, "signature": "S"}])
    assert len(tok) > 64
    router = _Router(lambda b: (200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]))
    logged: list = []
    srv, port, secret = _proxy(router, log=logged.append)
    req = {"contents": [{"role": "user", "parts": [{"text": "x"}]},
                        {"role": "model", "parts": [{"text": "a", "thoughtSignature": tok}]},
                        {"role": "user", "parts": [{"text": "y"}]}]}
    try:
        for _ in range(2):
            assert _post(port, "/v1beta/models/m:generateContent", req, secret)[0] == 200
    finally:
        srv.shutdown()
        router.close()
    assert sum("thinking dropped" in ln for ln in logged) == 1
    assert "thinking" not in json.dumps(router.seen[0]["body"]["messages"])


# ---- round 4: N1 (a damaged token of ours), the dropped-thinking notice -----------------------------------------
def _token_bytes(raw: bytes) -> str:
    import base64
    return amdx.RPROXY_GM_SIG_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


@pytest.mark.parametrize("damage", ["checksum", "cut", "not_json", "trailing"])
def test_n1_a_damaged_token_of_ours_refuses_the_request(damage):
    import zlib
    good = zlib.compress(json.dumps([{"type": "thinking", "thinking": "x" * (1 << 20), "signature": "S"}]).encode())
    raw = {"checksum": good[:-4] + bytes(b ^ 0xFF for b in good[-4:]), "cut": good[:-10],
           "not_json": zlib.compress(b"\x00not json"), "trailing": good + b"more"}[damage]
    req = {"contents": [{"role": "user", "parts": [{"text": "x"}]},
                        {"role": "model", "parts": [{"text": "a", "thoughtSignature": _token_bytes(raw)}]}]}
    with pytest.raises(amdx._GmError) as e:
        _req(req)
    assert e.value.status == 400 and str(e.value) == \
        ("a4sx: the Gemini request couldn't be translated: a thought signature in it isn't one a4sx issued "
         "(damaged or forged).")


def test_n1_inflation_stops_at_the_budget_before_the_checksum(monkeypatch):
    import zlib
    monkeypatch.setattr(amdx, "RPROXY_GM_SIG_TOTAL_MAX", 1 << 20)
    bomb = zlib.compress(b"[" + b" " * (64 << 20))                  # 64 MiB of inflation, never read whole
    blocks, n, _, over = amdx._gm_sig_decode_sized(_token_bytes(bomb))
    assert over and n == (1 << 20) + 1 and blocks == []
    with pytest.raises(amdx._GmError) as e:                          # alone past the budget: 400
        _req({"contents": [{"role": "model", "parts": [{"text": "a", "thoughtSignature": _token_bytes(bomb)}]}]})
    assert "too large" in str(e.value)


def test_the_first_dropped_thinking_is_said_once_in_the_cells_transcript(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "RPROXY_GM_SIG_TOTAL_MAX", 8 << 10)
    _, ctx = _req({"contents": []})
    contents = [{"role": "user", "parts": [{"text": "start"}]}]
    for i in range(6):
        th = {"type": "thinking", "thinking": os.urandom(1024).hex(), "signature": f"SIG-{i}"}
        ans = amdx._GmAnswer(ctx).message({"id": "m", "model": OPUS, "stop_reason": "end_turn", "usage": {},
                                           "content": [th, {"type": "text", "text": f"t{i}"}]})
        contents += [{"role": "model", "parts": _gemini_cli_history(ans["candidates"][0]["content"]["parts"])},
                     {"role": "user", "parts": [{"text": "more"}]}]
    router = _Router(lambda b: (200, "application/json", [json.dumps(ANTHROPIC_TEXT_ANSWER).encode()]))
    said: list = []
    got = threading.Event()
    srv, port, secret = _proxy(router, gm_notice=lambda w: (said.append(w), got.set()))
    try:
        for _ in range(3):
            assert _post(port, "/v1beta/models/m:generateContent", {"contents": contents}, secret)[0] == 200
        assert got.wait(5)
    finally:
        srv.shutdown()
        router.close()
    assert said == ["thinking_dropped"]                             # once per proxy (= per cell session)
    monkeypatch.setattr(amdx, "RPROXY_GM_SIG_TOTAL_MAX", 16 << 20)   # the real budget for the wording
    # the runner shows it in the cell's own a4sx transcript, once, from the fixed list only
    exe = tmp_path / "bin" / "agy"
    exe.parent.mkdir()
    exe.write_text(f"#!{sys.executable}\n" + agyt.FAKE_AGY)
    exe.chmod(0o755)
    out = tmp_path / "out"
    out.mkdir()
    host, sdir = agyt._host((exe, out), tmp_path)
    try:
        host.start()
        host.handshake(str(tmp_path))
        host.serve()
        pre = {"agy_sock": host.sock}
        amdx._agy_runner_notice(pre, "thinking_dropped")
        amdx._agy_runner_notice(pre, "thinking_dropped")
        amdx._agy_runner_notice(pre, "anything else")
    finally:
        host.stop()
    text = ("a4sx: this agy session's history passed 16 MiB of saved reasoning, so the oldest turns' reasoning is "
            "no longer sent to the model; the turns themselves are kept.")
    assert host.out.text.count(text) == 1 and "anything else" not in host.out.text
    os.rmdir(sdir)


# ---- round 5: R1 (a token a typed client can round-trip as bytes), N2 (the notice handler) ------------------------
def test_r1_our_token_is_standard_base64_and_survives_a_bytes_round_trip():
    import base64
    tok = amdx._gm_sig_encode([THINK])
    raw = base64.b64decode(tok, validate=True)                     # what Go genai's []byte holds
    assert raw.startswith(b"a4sx-th1") and tok.startswith(amdx.RPROXY_GM_SIG_B64_LEAD)
    again = base64.b64encode(raw).decode()                         # ... and sends back
    assert again == tok and amdx._gm_sig_decode(again) == [THINK]
    old = amdx.RPROXY_GM_SIG_PREFIX + base64.urlsafe_b64encode(raw[8:]).decode().rstrip("=")
    assert amdx._gm_sig_decode(old) == [THINK]                     # the 12-03 form, still read for one release
    back, _ = _req({"contents": [{"role": "user", "parts": [{"text": "x"}]},
                                 {"role": "model", "parts": [{"text": "ok", "thoughtSignature": again}]}]})
    assert back["messages"][1]["content"][0] == THINK
    mangled = bytearray(raw)
    mangled[-3] ^= 0x55                                            # a byte changed on the way: 400, as before
    for bad in (base64.b64encode(bytes(mangled)).decode(), tok[:-6] + "!!!!==", "YTRzeC10" + "A" * 20):
        with pytest.raises(amdx._GmError) as e:
            _req({"contents": [{"role": "model", "parts": [{"text": "a", "thoughtSignature": bad}]}]})
        assert e.value.status == 400 and "isn't one a4sx issued" in str(e.value)
    import zlib                                                     # the size checks hold on the new form too
    bomb = base64.b64encode(b"a4sx-th1" + zlib.compress(b"[" + b" " * (20 << 20))).decode()
    with pytest.raises(amdx._GmError) as e:
        _req({"contents": [{"role": "model", "parts": [{"text": "a", "thoughtSignature": bomb}]}]})
    assert "too large" in str(e.value)


def test_n2_a_bad_notice_request_never_breaks_the_runner_or_its_screen(tmp_path):
    exe = tmp_path / "bin" / "agy"
    exe.parent.mkdir()
    exe.write_text(f"#!{sys.executable}\n" + agyt.FAKE_AGY)
    exe.chmod(0o755)
    out = tmp_path / "out"
    out.mkdir()
    host, sdir = agyt._host((exe, out), tmp_path)

    def call(params):
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(5)
            c.connect(host.sock)
            c.sendall((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "a4sx/notice", "params": params})
                       + "\n").encode())
            return json.loads(c.recv(4096) or b"null")
    try:
        host.start()
        host.handshake(str(tmp_path))
        host.serve()
        for params in ({"what": []}, {"what": {"a": 1}}, {"what": None}):
            assert call(params)["error"]["data"]["kind"] == "bad_request"
        assert call({"what": "thinking_dropped"})["result"] == {"shown": True}
        boom = host._status

        def broken(text):
            raise RuntimeError("screen")
        host._status = broken                                       # a handler error: logged, never shown
        assert call({"what": "thinking_dropped"})["result"] == {"shown": False}   # said once already
        host.notices_said.clear()
        assert call({"what": "thinking_dropped"}) is None           # no answer, and no traceback anywhere
        host._status = boom
    finally:
        host.stop()
    assert "Traceback" not in host.out.text
    log = open(os.path.join(host.home, "a4sx-runner.log")).read()
    assert "control socket: handler error RuntimeError" in log and "screen" not in log
    os.rmdir(sdir)


# ---- merged with #2682's final design: the counts, the probe, the fixed error shape, the pin, loopback http ---------
fake_agy = agyt.fake_agy   # the fixture: the fake `agy acp` of test_cli_agy_cells

ANTHROPIC_SSE_OK = _sse(
    {"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
    {"type": "content_block_stop", "index": 0},
    {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 1}},
    {"type": "message_stop"})


def test_the_translator_counts_for_the_runners_probe_and_guard():
    """received / calls / ok / errors / last_error, as kind gemini's: a translated model call is a call; countTokens
    (answered here) isn't; "ok" only for a whole answer; the router's error (HTTP, in the stream, a broken stream)
    is an error with the status agy got."""
    mode = {"m": "ok"}

    def reply(b):
        if mode["m"] == "ok":
            return 200, "text/event-stream", ANTHROPIC_SSE_OK
        if mode["m"] == "403":
            return 403, "application/json", [b'{"type":"error","error":{"type":"permission_error","message":"x"}}']
        if mode["m"] == "event":
            return 200, "text/event-stream", _sse(
                {"type": "message_start", "message": {"id": "m", "model": OPUS, "usage": {}}},
                {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})
        return 200, "text/event-stream", _sse({"type": "message_start", "message": {"id": "m", "usage": {}}})
    router = _Router(reply)
    stats: dict = {}
    srv, port, secret = _proxy(router, stats=stats)
    sse = "/v1beta/models/gemini-3.1-pro-low:streamGenerateContent?alt=sse"
    try:
        assert amdx._agy_proxy_received(port, secret)["received"] == 0   # the read itself isn't counted
        st, _, _ = _post(port, sse, {"contents": []}, secret)
        _wait_for(lambda: (stats["calls"], stats["ok"], stats["errors"]) == (1, 1, 0), stats)
        assert st == 200 and (stats["calls"], stats["ok"], stats["errors"]) == (1, 1, 0)
        st, _, _ = _post(port, "/v1beta/models/m:countTokens", {"contents": []}, secret)
        assert st == 200 and (stats["received"], stats["calls"]) == (2, 1)   # local: never a model call
        mode["m"] = "403"
        st, _, raw = _post(port, sse, {"contents": []}, secret)
        _wait_for(lambda: (stats["calls"], stats["ok"], stats["errors"], stats["last_error"]) == (2, 1, 1, 403), stats)
        assert st == 403 and b'"x"' not in raw
        assert (stats["calls"], stats["ok"], stats["errors"], stats["last_error"]) == (2, 1, 1, 403)
        mode["m"] = "event"
        st, _, _ = _post(port, sse, {"contents": []}, secret)
        _wait_for(lambda: (stats["ok"], stats["errors"], stats["last_error"]) == (1, 2, 503), stats)
        assert st == 200 and (stats["ok"], stats["errors"], stats["last_error"]) == (1, 2, 503)
        mode["m"] = "broken"
        st, _, _ = _post(port, "/v1beta/models/m:generateContent", {"contents": []}, secret)
        _wait_for(lambda: (stats["ok"], stats["errors"], stats["last_error"]) == (1, 3, 502), stats)
        assert st == 502 and (stats["ok"], stats["errors"], stats["last_error"]) == (1, 3, 502)
        assert stats["models"] == {"gemini-3.1-pro-low": 3, "m": 1}       # agy's own names, never forwarded
    finally:
        srv.shutdown()
        router.close()
    assert all(c["body"]["model"] == OPUS for c in router.seen)


def test_a_router_redirect_is_never_handed_to_agy():
    router = _Router(lambda b: (307, "application/json", [b"{}"]))
    router_hdr = router.srv.RequestHandlerClass
    orig = router_hdr.send_response

    def send_response(h, code, message=None):
        orig(h, code, message)
        if code == 307:
            h.send_header("location", "https://elsewhere.example/steal")
    router_hdr.send_response = send_response
    stats: dict = {}
    srv, port, secret = _proxy(router, stats=stats)
    try:
        st, _, raw = _post(port, "/v1beta/models/m:generateContent", {"contents": []}, secret)
    finally:
        srv.shutdown()
        router.close()
    assert st == 502 and b"elsewhere" not in raw and len(router.seen) == 1
    assert json.loads(raw)["error"]["message"] == ("a4sx reasoning-proxy: the endpoint answered with a redirect, "
                                                   "which a4sx doesn't follow")
    assert (stats["errors"], stats["last_error"], stats["ok"]) == (1, 307, 0)


def test_the_translator_needs_a_pinned_model_and_loopback_only_plain_http():
    with pytest.raises(ValueError, match="needs a pinned model name"):
        amdx.start_reasoning_proxy("http://127.0.0.1:9", "k", [], fleet_token=True, kind="gemini-messages",
                                   fleet_hosts=frozenset({"http://127.0.0.1:9"}))
    with pytest.raises(ValueError, match="must use https"):
        amdx.start_reasoning_proxy("http://10.0.0.1:8078", "k", [], fleet_token=True, kind="gemini-messages",
                                   fleet_hosts=frozenset({"http://10.0.0.1:8078"}), pin_model=OPUS)


def test_a_length_that_cant_be_read_is_refused_before_reading():
    import socket
    router = _Router(lambda b: (200, "text/event-stream", ANTHROPIC_SSE_OK))
    srv, port, secret = _proxy(router)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
            c.sendall((f"POST /v1beta/models/m:generateContent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                       f"x-goog-api-key: {secret}\r\ncontent-length: -5\r\n\r\n").encode())
            resp = b""
            while True:
                got = c.recv(65536)
                if not got:
                    break
                resp += got
    finally:
        srv.shutdown()
        router.close()
    head, _, raw = resp.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 400")
    assert json.loads(raw)["error"]["message"] == "a4sx reasoning-proxy: the request's length can't be read"
    assert router.seen == []


class _GmRunner:
    """The real runner (a subprocess) on the fake agy, its reasoning proxy the translator to a fake router."""

    def __init__(self, fake_agy, tmp_path, router, **extra):
        self.stats: dict = {}
        self.srv, port, self.secret = _proxy(router, stats=self.stats)
        self.env, self.sdir = agyt._runner_env(fake_agy, tmp_path, f"http://127.0.0.1:{port}", self.secret)
        self.env[amdx.AGY_CELL_ENV_ROUTE] = "router"
        self.env.update(extra)
        self.sock = self.env[amdx.AGY_CELL_ENV_SOCK]
        self.p = subprocess.Popen([sys.executable, "-I", str(agyt.ROOT / "cli" / "amdx.py"), amdx.AGY_CELL_RUN_CMD],
                                  env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, cwd=str(tmp_path))

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        outs, errs = self.p.communicate(timeout=30)
        self.srv.shutdown()
        self.srv.server_close()
        try:
            os.rmdir(self.sdir)
        except OSError:
            pass
        return outs, errs


def test_the_probe_passes_through_the_translator_and_the_guard_counts_its_calls(fake_agy, tmp_path):
    router = _Router(lambda b: (200, "text/event-stream", ANTHROPIC_SSE_OK))
    r = _GmRunner(fake_agy, tmp_path, router)
    try:
        assert agyt._wait(lambda: os.path.exists(r.sock), 30)
        assert r.stats["calls"] == 1 and r.stats["ok"] == 1 and len(router.seen) == 1   # the probe, translated
        assert agyt._prompts(fake_agy[1]) == [amdx.AGY_PROBE_TEXT]
        assert agyt.ipc.acp_cell_inject(r.sock, "CALL_MODEL now") == "turn"   # a turn's calls, translated, count
        assert agyt._wait(lambda: len(agyt._lines(fake_agy[1] / "model.jsonl")) == 2, 20)
        assert agyt._wait(lambda: r.stats["calls"] == 3, 10)
        time.sleep(1.0)
        assert r.p.poll() is None                                              # the guard is content
    finally:
        r.p.send_signal(signal.SIGTERM)
        outs, errs = r.close()
        router.close()
    assert b"is ready" in errs and agyt._STOP_TEXT.encode() not in outs + errs
    assert all(c["path"] == "/v1/messages" and c["body"]["model"] == OPUS for c in router.seen)


@pytest.mark.parametrize("case", ["status", "no_status"])
def test_a_probe_the_router_refuses_says_so_in_the_routers_words(fake_agy, tmp_path, case):
    refuse = (403, "application/json", [b'{"type":"error","error":{"type":"permission_error","message":"no route"}}'])
    # no_status: the router answers, agy ends the probe in an ACP error of its own (no router status seen)
    router = _Router(lambda b: refuse if case == "status" else (200, "text/event-stream", ANTHROPIC_SSE_OK))
    r = _GmRunner(fake_agy, tmp_path, router, **({} if case == "status" else {"FAKE_PROBE": "acperr"}))
    try:
        r.p.wait(60)
    finally:
        outs, errs = r.close()
        router.close()
    want = ("a4sx: agy's test request reached a4sx's model access, but it answered with an error"
            + (" (HTTP 403)" if case == "status" else "") + ", so the cell wasn't started. agy's log: ")
    assert want.encode() in errs, errs[-1500:]
    assert b"your endpoint" not in errs and b"is ready" not in errs and r.p.returncode == 1
    assert r.stats["errors"] == (1 if case == "status" else 0) and not os.path.exists(r.sock)
