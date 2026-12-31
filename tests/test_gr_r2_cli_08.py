from __future__ import annotations

import base64
import http.server
import json
import socket
import threading
import urllib.error
import urllib.request
import zlib

import pytest

from tests.test_local_mode_p2_launch import amdx


def _start_gm_proxy(upstream_url: str, stats: dict | None = None):
    host_port = upstream_url.split("://", 1)[1]
    return amdx.start_reasoning_proxy(
        upstream_url,
        "k" * 20,
        [],
        fleet_token=True,
        kind=amdx.RPROXY_GM_KIND,
        fleet_hosts=(host_port,),
        pin_model="claude-opus-5-5",
        stats={} if stats is None else stats,
    )


def _post_gm(port: int, secret: str, path: str, body: dict):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": secret},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def test_gm_sig_decode_legacy_rejects_non_base64():
    raw = json.dumps([{"type": "thinking", "thinking": "hi", "signature": "s"}], separators=(",", ":")).encode()
    payload = base64.urlsafe_b64encode(zlib.compress(raw, 6)).decode()
    unpadded = payload.rstrip("=")
    assert amdx._gm_sig_decode_sized("a4sx-th1." + payload)[0][0]["thinking"] == "hi"
    assert amdx._gm_sig_decode_sized("a4sx-th1." + unpadded)[0][0]["thinking"] == "hi"
    for bad in (
        "a4sx-th1.!@#$" + unpadded,
        "a4sx-th1." + unpadded[:4] + " " + unpadded[4:],
        "a4sx-th1." + unpadded + "\n",
        "a4sx-th1." + unpadded.replace("-", "+").replace("_", "/") if ("-" in unpadded or "_" in unpadded) else "a4sx-th1.+/" + unpadded,
        "a4sx-th1.a",
        "a4sx-th1.ab=",
        "a4sx-th1.",
    ):
        with pytest.raises(amdx._GmError) as ei:
            amdx._gm_sig_decode_sized(bad)
        assert ei.value.status == 400


def test_gm_schema_unicode_and_huge_digits():
    out = amdx._gm_schema({"type": "STRING", "minLength": "²", "maxLength": "9" * 5000})
    assert out["minLength"] == "²"
    assert out["maxLength"] == "9" * 5000
    assert amdx._gm_schema({"type": "STRING", "minLength": "42"})["minLength"] == 42


def test_gm_schema_nullable_null_no_duplicate():
    assert amdx._gm_schema({"type": "NULL", "nullable": True}) == {"type": "null"}
    assert amdx._gm_schema({"type": "STRING", "nullable": True}) == {"type": ["string", "null"]}


@pytest.mark.parametrize(
    "label,body",
    [
        ("inlineData.mimeType", {"contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": 123, "data": "abc"}}]}]}),
        ("fileData.mimeType", {"contents": [{"role": "user", "parts": [{"fileData": {"mimeType": ["image/png"], "fileUri": "https://example.com/a.png"}}]}]}),
        ("functionDeclarations", {"tools": [{"functionDeclarations": 123}], "contents": [{"role": "user", "parts": [{"text": "hi"}]}]}),
        ("systemInstruction.parts", {"systemInstruction": {"parts": 123}, "contents": [{"role": "user", "parts": [{"text": "hi"}]}]}),
        ("executableCode", {"contents": [{"role": "model", "parts": [{"executableCode": "print(1)"}]}]}),
        ("codeExecutionResult", {"contents": [{"role": "model", "parts": [{"codeExecutionResult": "ok"}]}]}),
        ("functionResponse.parts", {"contents": [{"role": "user", "parts": [{"functionResponse": {"name": "f", "parts": 123}}]}]}),
    ],
)
def test_gm_request_wrong_field_types_return_400(label, body):
    with pytest.raises(amdx._GmError, match="couldn't be translated") as ei:
        amdx._gm_request(body, "claude-opus-5-5", "generateContent")
    assert ei.value.status == 400, label

    srv, port, secret = _start_gm_proxy("http://127.0.0.1:9")
    try:
        st, resp = _post_gm(port, secret, "/v1beta/models/gemini-2.5-pro:generateContent", body)
        assert st == 400, (label, resp)
    finally:
        srv.shutdown()
        srv.server_close()


def test_received_stats_snapshot_thread_safe(monkeypatch):
    monkeypatch.setattr(amdx, "RPROXY_GEMINI_MODELS_MAX", 500)
    srv, port, secret = _start_gm_proxy("http://127.0.0.1:9")
    bad = []
    stop = threading.Event()

    def writer():
        for i in range(120):
            try:
                _post_gm(port, secret, f"/v1beta/models/m{i}:generateContent", {})
            except Exception:
                pass
        stop.set()

    def reader():
        while not stop.is_set():
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/_a4sx/received",
                headers={"x-goog-api-key": secret},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    if r.status != 200:
                        bad.append((r.status, r.read()))
            except urllib.error.HTTPError as e:
                bad.append((e.code, e.read()))
            except Exception as e:
                bad.append((type(e).__name__, str(e)))

    try:
        wt = threading.Thread(target=writer, daemon=True)
        rt1 = threading.Thread(target=reader, daemon=True)
        rt2 = threading.Thread(target=reader, daemon=True)
        wt.start()
        rt1.start()
        rt2.start()
        wt.join(timeout=15)
        rt1.join(timeout=15)
        rt2.join(timeout=15)
        assert bad == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_rproxy_keys_run_ahead_stop_race():
    keys = amdx._RproxyKeys(lambda _k: [], [], lambda: ("k" * 20, None), None)
    orig_clear = keys._wake.clear

    def racy_clear():
        keys.stop()
        orig_clear()

    keys._wake.clear = racy_clear
    t = threading.Thread(target=keys.run_ahead, daemon=True)
    t.start()
    t.join(timeout=0.5)
    alive = t.is_alive()
    if alive:
        keys._wake.set()
        t.join(timeout=0.5)
    assert alive is False


def test_gm_answer_case_insensitive_sse_content_type():
    class SseHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            payload = (
                b'data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":1}}}\n\n'
                b'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":"ok"}}\n\n'
                b'data: {"type":"message_stop"}\n\n'
            )
            self.send_response(200)
            self.send_header("Content-Type", "Text/Event-Stream; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    up = http.server.HTTPServer(("127.0.0.1", 0), SseHandler)
    up_port = up.server_address[1]
    threading.Thread(target=up.serve_forever, daemon=True).start()
    srv, pport, secret = _start_gm_proxy(f"http://127.0.0.1:{up_port}")
    try:
        st, resp = _post_gm(
            pport,
            secret,
            "/v1beta/models/gemini-2.5-pro:generateContent",
            {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]},
        )
        assert st == 200, resp
        assert resp["candidates"][0]["content"]["parts"][0]["text"] == "ok"
    finally:
        srv.shutdown()
        srv.server_close()
        up.shutdown()
        up.server_close()


def test_gm_answer_signature_delta_bounded():
    tr = amdx._GmAnswer({"names": {}, "model": "claude-opus-5-5"})
    tr.event({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}})
    half = (amdx.RPROXY_GM_LINE_MAX // 2) + 10
    tr.event({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "a" * half}})
    with pytest.raises(amdx._GmTooBig):
        tr.event({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "b" * half}})


def test_gm_messages_preserves_distinct_empty_sig_thinking():
    tok = amdx._gm_sig_encode([
        {"type": "thinking", "thinking": "first", "signature": ""},
        {"type": "thinking", "thinking": "second", "signature": ""},
    ])
    msgs = amdx._gm_messages([{"role": "model", "parts": [{"text": "a", "thoughtSignature": tok}]}], {})
    thinking_texts = [b["thinking"] for b in msgs[1]["content"] if b.get("type") == "thinking"]
    assert thinking_texts == ["first", "second"]


def test_gm_messages_strips_function_response_name():
    msgs = amdx._gm_messages([
        {"role": "model", "parts": [{"functionCall": {"name": "foo ", "args": {}}}]},
        {"role": "function", "parts": [{"functionResponse": {"name": "foo ", "response": {"output": "bar"}}}]},
    ], {})
    assert msgs[2]["content"] == [
        {"type": "tool_result", "tool_use_id": msgs[1]["content"][0]["id"], "content": "bar"}
    ]


def test_read_body_rejects_blank_chunk_size_line():
    srv, port, secret = _start_gm_proxy("http://127.0.0.1:9")
    try:
        sk = socket.create_connection(("127.0.0.1", port), timeout=5)
        sk.sendall((
            f"POST /v1beta/models/gemini-2.5-pro:countTokens HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"x-goog-api-key: {secret}\r\n"
            f"Transfer-Encoding: chunked\r\n\r\n"
            f"2\r\n{{}}\r\n\r\n\r\n"
        ).encode())
        resp = b""
        while True:
            ch = sk.recv(4096)
            if not ch:
                break
            resp += ch
        sk.close()
        assert resp.startswith(b"HTTP/1.1 400 "), resp[:200]
    finally:
        srv.shutdown()
        srv.server_close()
