"""A minimal blocking WebSocket + JSON-RPC client for the agent-host tests (#2129 phase 2). Test-only."""
import base64
import json
import os
import socket
import time


class HttpRefused(Exception):
    def __init__(self, status, body):
        super().__init__(f"{status}: {body}")
        self.status, self.body = status, body


class Client:
    """`answer_pings`: a ping read is answered with its pong (as VS Code's WebSocket does, once it has read the frames
    before it); False never answers. `frames` logs every frame read, in order: ("text", message), ("ping", payload),
    ("close", code)."""

    def __init__(self, port, token=None, host_header=None, path="/", origins=(), answer_pings=True):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        q = f"?tkn={token}" if token is not None else ""
        key = base64.b64encode(os.urandom(16)).decode()
        extra = "".join(f"Origin: {o}\r\n" for o in origins)   # one header per entry (none: like a program)
        self.s.sendall((f"GET {path}{q} HTTP/1.1\r\nHost: {host_header or f'127.0.0.1:{port}'}\r\n{extra}"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: {key}\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = self.s.recv(4096)
            if not c:
                break
            buf += c
        head, _, rest = buf.partition(b"\r\n\r\n")
        status = head.split(b"\r\n")[0].decode()
        if " 101 " not in status:
            body = rest
            while True:
                c = self.s.recv(4096)
                if not c:
                    break
                body += c
            raise HttpRefused(status, body.decode())
        self.buf = rest
        self.next_id = 0
        self.seq = 0
        self.events = []      # notifications received (in order)
        self.closed = False
        self.answer_pings = answer_pings
        self.frames = []

    # -- frames
    def _send_frame(self, op, payload):
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x80 | op])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
        else:
            head += bytes([0x80 | 127]) + n.to_bytes(8, "big")
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.s.sendall(head + mask + data)

    def _read(self, n):
        while len(self.buf) < n:
            c = self.s.recv(65536)
            if not c:
                self.closed = True
                raise EOFError("closed")
            self.buf += c
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _recv(self, timeout):
        self.s.settimeout(timeout)
        b1, b2 = self._read(2)
        op, n = b1 & 0x0F, b2 & 0x7F
        if n == 126:
            n = int.from_bytes(self._read(2), "big")
        elif n == 127:
            n = int.from_bytes(self._read(8), "big")
        payload = self._read(n)
        if op == 0x8:
            self.closed = True
            self.frames.append(("close", int.from_bytes(payload[:2], "big") if len(payload) >= 2 else None))
            raise EOFError("close frame")
        if op == 0x9:
            self.frames.append(("ping", payload))
            if self.answer_pings:
                self._send_frame(0xA, payload)
            return None
        if op == 0x1:
            m = json.loads(payload)
            self.frames.append(("text", m))
            return m
        return None

    def send(self, obj):
        self._send_frame(0x1, json.dumps(obj).encode())

    # -- JSON-RPC
    def request(self, method, params=None, timeout=10):
        self.next_id += 1
        mid = self.next_id
        self.send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            m = self._recv(max(0.05, end - time.monotonic()))
            if m is None:
                continue
            if m.get("id") == mid and ("result" in m or "error" in m):
                return m
            self.events.append(m)
        raise TimeoutError(method)

    def init(self, versions=("1.1.0",), client_id="test-client", subs=()):
        r = self.request("initialize", {"channel": "ahp-root://", "protocolVersions": list(versions),
                                        "clientId": client_id, "initialSubscriptions": list(subs)})
        return r

    def dispatch(self, channel, action):
        self.seq += 1
        self.send({"jsonrpc": "2.0", "method": "dispatchAction",
                   "params": {"channel": channel, "clientSeq": self.seq, "action": action}})
        return self.seq

    def actions(self):
        return [e["params"] for e in self.events if e.get("method") == "action"]

    def wait(self, pred, timeout=15, what="an action"):
        """The first action envelope (seen before or arriving now) for which pred(envelope) is true."""
        end = time.monotonic() + timeout
        i = 0
        while True:
            acts = self.actions()
            for env in acts[i:]:
                if pred(env):
                    return env
            i = len(acts)
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"no {what}; got {[a['action']['type'] for a in acts][-30:]}")
            try:
                m = self._recv(min(left, 1.0))
            except socket.timeout:
                continue
            if m is not None:
                self.events.append(m)

    def drain(self, secs=0.5):
        end = time.monotonic() + secs
        while time.monotonic() < end:
            try:
                m = self._recv(max(0.05, end - time.monotonic()))
            except (socket.timeout, EOFError):
                break
            if m is not None:
                self.events.append(m)

    def close(self):
        try:
            self._send_frame(0x8, (1000).to_bytes(2, "big"))
            self.s.close()
        except OSError:
            pass
