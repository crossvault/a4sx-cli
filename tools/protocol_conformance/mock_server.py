"""Self-contained local mock v0.12.48 mesh registry and pinned TLS 1.3 peer simulator.

Zero external dependencies (Python stdlib + system openssl CLI only).
Binds strictly to 127.0.0.1:0 (ephemeral loopback port, zero internet traffic).
Implements only the public a4sx mesh registry v0.12.48 wire protocol.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .crypto_stdlib import (
    Ed25519Identity,
    RS256Signer,
    aid_from_spki,
    b64u_decode,
    b64u_encode,
    extract_spki_der_from_cert_der,
    pop_input,
    reg_challenge_input,
    spki_s256,
    tls_client_input,
    verify_ed25519_spki,
)

PROTO_VERSION = "a4sx-mesh/0.1"
FRAME_MAX = 256 * 1024  # §8.2 step 3: 256 KiB frame cap
POP_RE = re.compile(r"^v1\.(ins_[0-9a-f]{32}|new)\.([0-9]{1,12})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{86})$")
C1_RE = re.compile(r"^c1\.new\.([A-Za-z0-9_-]{43,128})\.([A-Za-z0-9_-]{86})\Z")


def encode_frame(obj: dict[str, Any]) -> bytes:
    """Encode a JSON object as a §8.2 4-byte big-endian length-prefixed frame."""
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed before frame completed")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: socket.socket, max_len: int = FRAME_MAX) -> dict[str, Any]:
    """Read one §8.2 4-byte big-endian length-prefixed JSON frame."""
    hdr = read_exact(sock, 4)
    length = struct.unpack(">I", hdr)[0]
    if length == 0 or length > max_len:
        raise ValueError(f"invalid frame length {length}")
    raw = read_exact(sock, length)
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("frame payload is not a JSON object")
    return obj


class MockMeshRegistry:
    """Local loopback mock v0.12.48 mesh registry on 127.0.0.1:0."""

    def __init__(self, workdir: Path, mesh_id: str | None = None, relay_port: int | None = None) -> None:
        self.workdir = workdir
        self.mesh_id = mesh_id or ("msh_" + secrets.token_hex(16))
        self.signer = RS256Signer(workdir, kid="k1")
        self.relay_port = relay_port
        self.token_ttl = 300
        self.list_ttl = 300
        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)

        # Recorded state and telemetry for conformance assertions
        self.calls: list[tuple[str, str]] = []
        self.instances: dict[str, dict[str, Any]] = {}
        self.records: dict[tuple[str, str], dict[str, Any]] = {}
        self.reg_forms: list[str] = []
        self.challenges: dict[str, dict[str, Any]] = {}
        self.challenges_used: set[str] = set()
        self.pop_nonces: set[str] = set()
        self.pop_verified_count = 0
        self.jwks_fetched = 0
        self.revocations_fetched = 0
        self.peers_fetched = 0
        self.peers_deleted: list[str] = []
        self.mints: list[dict[str, Any]] = []
        self.puts: list[dict[str, Any]] = []
        self.seq = 1

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def register_reference_peer(
        self,
        ident: Ed25519Identity,
        name: str = "ref-peer",
        listen_port: int | None = None,
        instance_id: str | None = None,
    ) -> str:
        """Pre-register a conformance reference peer in the mock registry."""
        iid = instance_id or ("ins_" + "ff" * 16)
        with self.lock:
            self.instances[iid] = {
                "mesh_id": self.mesh_id,
                "member_id": "mbr_" + "ee" * 16,
                "spki": ident.spki_der,
                "aid": ident.aid,
                "name": name,
                "isolation": "reduced",
            }
            cands: list[dict[str, Any]] = []
            if listen_port is not None:
                cands.append({"kind": "tls", "reach": "direct", "addr": "127.0.0.1", "port": listen_port})
            self.records[(self.mesh_id, iid)] = {
                "mesh_id": self.mesh_id,
                "instance_id": iid,
                "aid": ident.aid,
                "name": name,
                "pop_spki_s256": ident.s256,
                "role": "member",
                "presence": "online",
                "candidates": cands,
                "relay_for_mesh": False,
                "seq": 1,
            }
            self.cond.notify_all()
        return iid

    def member_token(self, iid: str, **overrides: Any) -> str:
        with self.lock:
            ins = self.instances[iid]
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.origin,
            "aud": ins["mesh_id"],
            "sub": iid,
            "mbr": ins["member_id"],
            "uid_h": "h_conformance",
            "aid": ins["aid"],
            "role": "member",
            "mesh_rev": 1,
            "proto": "conformance",
            "proto_v": "1",
            "cnf": {"spki_s256": spki_s256(ins["spki"])},
            "iat": now,
            "exp": now + self.token_ttl,
            "jti": b64u_encode(secrets.token_bytes(16)),
        }
        claims.update(overrides)
        return self.signer.sign_jwt(claims, "a4sx-mesh-member+jwt")

    def revocation_list(self) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.origin,
            "aud": self.mesh_id,
            "seq": self.seq,
            "mesh_status": "active",
            "entries": [],
            "feds": {},
            "kids_revoked": [],
            "iat": now,
            "exp": now + self.list_ttl,
        }
        if self.relay_port:
            claims["relay"] = {"v": 1, "port": self.relay_port}
        return self.signer.sign_jwt(claims, "a4sx-mesh-revocations+jwt")

    def _verify_pop(self, header: str | None, iid: str, method: str, path: str, body: bytes, spki: bytes | None = None) -> bool:
        m = POP_RE.match(header or "")
        if not m or m.group(1) != iid:
            return False
        ts = int(m.group(2))
        nonce = m.group(3)
        if abs(time.time() - ts) > 120:
            return False
        with self.lock:
            if nonce in self.pop_nonces:
                return False
            use_spki = spki if iid == "new" else (self.instances.get(iid) or {}).get("spki")
        if not use_spki:
            return False
        msg = pop_input(method, path, ts, nonce, body)
        try:
            sig = b64u_decode(m.group(4))
        except Exception:
            return False
        if not verify_ed25519_spki(use_spki, msg, sig):
            return False
        with self.lock:
            self.pop_nonces.add(nonce)
            self.pop_verified_count += 1
        return True

    def _verify_reg_proof(self, proof: Any, auth_key: str, mesh_id: str, path: str, rest: bytes, spki: bytes) -> tuple[int, str] | None:
        if isinstance(proof, str) and proof.startswith("c1."):
            m = C1_RE.match(proof)
            if not m:
                return 401, "pop_invalid"
            challenge = m.group(1)
            msg = reg_challenge_input(path, challenge, rest)
            try:
                sig = b64u_decode(m.group(2))
            except Exception:
                return 401, "pop_invalid"
            if not verify_ed25519_spki(spki, msg, sig):
                return 401, "pop_invalid"
            with self.lock:
                c = self.challenges.get(challenge)
                if c is None or c["mesh_id"] != mesh_id or c["key"] != auth_key:
                    return 401, "challenge_invalid"
                if challenge in self.challenges_used or time.time() - c["iat"] > 120:
                    return 401, "challenge_invalid"
                self.challenges_used.add(challenge)
                self.reg_forms.append("c1")
            return None
        if not self._verify_pop(proof if isinstance(proof, str) else None, "new", "POST", path, rest, spki):
            return 401, "pop_invalid"
        with self.lock:
            self.reg_forms.append("v1")
        return None

    def _auth_member(self, auth_hdr: str | None, pop_hdr: str | None, mesh_id: str, method: str, path: str, body: bytes) -> dict[str, Any] | str | None:
        tok = (auth_hdr or "").removeprefix("Bearer ").strip()
        parts = tok.split(".")
        if len(parts) != 3:
            return None
        try:
            claims = json.loads(b64u_decode(parts[1]).decode("utf-8"))
        except Exception:
            return None
        if claims.get("aud") != mesh_id or claims.get("exp", 0) < time.time() - 30:
            return None
        sub = claims.get("sub")
        if not isinstance(sub, str) or not self._verify_pop(pop_hdr, sub, method, path, body):
            return "pop_invalid"
        return claims

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        reg = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, obj: Any) -> None:
                raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_err(self, status: int, code: str, details: dict[str, Any] | None = None) -> None:
                err: dict[str, Any] = {"code": code, "message": code}
                if details:
                    err["details"] = details
                self._send_json(status, {"error": err})

            def _read_body(self) -> bytes:
                n = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(n) if n > 0 else b""

            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

            def do_PUT(self) -> None:
                self._dispatch("PUT")

            def do_DELETE(self) -> None:
                self._dispatch("DELETE")

            def _dispatch(self, method: str) -> None:
                parsed = urlsplit(self.path)
                path = parsed.path
                q = {k: v[-1] for k, v in parse_qs(parsed.query).items()}
                body = self._read_body()
                with reg.lock:
                    reg.calls.append((method, path))

                if path == "/health" and method == "GET":
                    return self._send_json(200, {"status": "ok", "protocol": "v0.12.48"})

                if path == "/.well-known/a4sx-mesh-jwks.json" and method == "GET":
                    with reg.lock:
                        reg.jwks_fetched += 1
                    return self._send_json(200, {"keys": [reg.signer.jwk()]})

                m = re.match(r"^/meshes/([^/]+)/(.+)$", path)
                if not m:
                    return self._send_err(404, "not_found")
                mesh_id, what = m.group(1), m.group(2)
                if mesh_id != reg.mesh_id:
                    return self._send_err(404, "mesh_not_found")

                if what == "registration-challenge" and method == "POST":
                    auth = (self.headers.get("Authorization") or "")
                    if not auth.startswith("Bearer "):
                        return self._send_err(401, "unauthorized")
                    key = auth[len("Bearer "):]
                    ch = b64u_encode(secrets.token_bytes(32))
                    with reg.lock:
                        reg.challenges[ch] = {"mesh_id": mesh_id, "key": key, "iat": time.time()}
                    return self._send_json(200, {"challenge": ch, "expires_in": 120})

                if what == "instances" and method == "POST":
                    auth = (self.headers.get("Authorization") or "")
                    if not auth.startswith("Bearer "):
                        return self._send_err(401, "unauthorized")
                    key = auth[len("Bearer "):]
                    try:
                        doc = json.loads(body.decode("utf-8"))
                    except Exception:
                        return self._send_err(400, "bad_json")
                    spki_b64 = doc.get("pop_spki")
                    if not isinstance(spki_b64, str):
                        return self._send_err(400, "bad_field")
                    try:
                        spki = b64u_decode(spki_b64)
                        expected_aid = aid_from_spki(spki)
                    except Exception:
                        return self._send_err(400, "bad_spki")
                    if doc.get("aid") != expected_aid:
                        return self._send_err(400, "aid_mismatch")
                    proof = doc.get("proof") or self.headers.get("A4sx-Mesh-PoP")
                    rest = json.dumps(
                        {k: v for k, v in doc.items() if k != "proof"},
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                    ).encode("utf-8")
                    err = reg._verify_reg_proof(proof, key, mesh_id, self.path, rest, spki)
                    if err is not None:
                        return self._send_err(*err)
                    with reg.lock:
                        for iid, ins in reg.instances.items():
                            if ins["spki"] == spki and ins["mesh_id"] == mesh_id:
                                return self._send_json(200, {"instance": {"instance_id": iid, "aid": ins["aid"]}})
                        iid = "ins_" + secrets.token_hex(16)
                        reg.instances[iid] = {
                            "mesh_id": mesh_id,
                            "member_id": "mbr_" + secrets.token_hex(16),
                            "spki": spki,
                            "aid": expected_aid,
                            "name": doc.get("name") or "sut-cell",
                            "isolation": doc.get("isolation") or "reduced",
                        }
                        reg.cond.notify_all()
                    return self._send_json(201, {"instance": {"instance_id": iid, "aid": expected_aid}})

                if what == "credential" and method == "POST":
                    try:
                        doc = json.loads(body.decode("utf-8"))
                    except Exception:
                        return self._send_err(400, "bad_json")
                    iid = doc.get("instance_id")
                    with reg.lock:
                        reg.mints.append(doc)
                        exists = isinstance(iid, str) and iid in reg.instances
                    if not exists or not reg._verify_pop(self.headers.get("A4sx-Mesh-PoP"), iid, "POST", self.path, body):
                        return self._send_err(401, "pop_invalid")
                    tok = reg.member_token(iid)
                    return self._send_json(
                        200,
                        {
                            "member_token": tok,
                            "exp": int(time.time()) + reg.token_ttl,
                            "jwks_url": f"{reg.origin}/.well-known/a4sx-mesh-jwks.json",
                        },
                    )

                claims = reg._auth_member(
                    self.headers.get("Authorization"),
                    self.headers.get("A4sx-Mesh-PoP"),
                    mesh_id,
                    method,
                    self.path,
                    body,
                )
                if claims is None:
                    return self._send_err(401, "member_token_invalid")
                if claims == "pop_invalid":
                    return self._send_err(401, "pop_invalid")
                assert isinstance(claims, dict)
                sub = claims["sub"]

                if what == "revocations" and method == "GET":
                    with reg.lock:
                        reg.revocations_fetched += 1
                    wait = int(q.get("wait", "0") or "0")
                    since = q.get("since")
                    if wait > 0 and since is not None:
                        with reg.cond:
                            reg.cond.wait_for(lambda: reg.seq > int(since), timeout=min(wait, 1))
                    return self._send_json(200, {"lists": [reg.revocation_list()]})

                if what == "link-tokens" and method == "GET":
                    return self._send_json(200, {"link_tokens": []})

                if what == "peers/self" and method == "PUT":
                    try:
                        doc = json.loads(body.decode("utf-8"))
                    except Exception:
                        return self._send_err(400, "bad_json")
                    with reg.lock:
                        reg.puts.append(doc)
                        ins = reg.instances[sub]
                        rec = {
                            "mesh_id": mesh_id,
                            "instance_id": sub,
                            "aid": ins["aid"],
                            "name": ins["name"],
                            "pop_spki_s256": spki_s256(ins["spki"]),
                            "role": "member",
                            "presence": doc.get("presence", "online"),
                            "candidates": doc.get("candidates", []),
                            "relay_for_mesh": bool(doc.get("relay_for_mesh", False)),
                            "seq": doc.get("seq", 1),
                        }
                        reg.records[(mesh_id, sub)] = rec
                        reg.cond.notify_all()
                    return self._send_json(200, {"record": rec, "expires_at": "2099-01-01T00:00:00Z", "unverified": []})

                if what == "peers/self" and method == "DELETE":
                    with reg.lock:
                        reg.records.pop((mesh_id, sub), None)
                        reg.peers_deleted.append(sub)
                        reg.cond.notify_all()
                    self.send_response(204)
                    self.end_headers()
                    return

                if what == "peers" and method == "GET":
                    with reg.lock:
                        reg.peers_fetched += 1
                        peers = [r for (m_id, i_id), r in reg.records.items() if m_id == mesh_id and i_id != sub]
                    wait = int(q.get("wait", "0") or "0")
                    if wait > 0 and q.get("since") == str(len(peers)):
                        with reg.cond:
                            reg.cond.wait(timeout=min(wait, 0.5))
                        with reg.lock:
                            peers = [r for (m_id, i_id), r in reg.records.items() if m_id == mesh_id and i_id != sub]
                    return self._send_json(200, {"peers": peers, "removed": [], "cursor": str(len(peers))})

                return self._send_err(404, "not_found")

        return Handler


class ReferencePeer:
    """Conformance harness reference peer that speaks §8.2 pinned TLS 1.3 and §8.2a proxy frames."""

    def __init__(self, registry: MockMeshRegistry, workdir: Path, name: str = "ref-peer") -> None:
        self.registry = registry
        self.name = name
        self.ident = Ed25519Identity(workdir, name=name)
        self.iid = registry.register_reference_peer(self.ident, name=name)
        self.launch = "lch_" + secrets.token_hex(8)
        self.slot = "s1"

    def dial_sut(
        self,
        host: str,
        port: int,
        sut_iid: str,
        sut_spki_s256: str,
        *,
        nonce_override: str | None = None,
        ts_override: int | None = None,
        corrupt_sig: bool = False,
        tamper_token: bool = False,
        token_overrides: dict[str, Any] | None = None,
        timeout: float = 5.0,
    ) -> tuple[ssl.SSLSocket, dict[str, Any], str]:
        """Dial the SUT's §8.2 TLS 1.3 listener. Returns (tls_sock, server_hello, nonce_used)."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        tls_sock = ctx.wrap_socket(raw, server_hostname=host)
        try:
            cert_der = tls_sock.getpeercert(binary_form=True)
            if not cert_der:
                raise RuntimeError("SUT presented no TLS certificate")
            peer_spki = extract_spki_der_from_cert_der(cert_der)
            got_s256 = spki_s256(peer_spki)
            if got_s256 != sut_spki_s256:
                raise RuntimeError(f"TLS SPKI pin mismatch: got {got_s256}, expected {sut_spki_s256}")

            nonce_c = nonce_override or b64u_encode(secrets.token_bytes(16))
            ts = int(time.time()) if ts_override is None else int(ts_override)
            sig_input = tls_client_input(
                sut_spki_s256,
                self.ident.s256,
                nonce_c,
                ts,
                self.registry.mesh_id,
                sut_iid,
                self.registry.mesh_id,
                self.iid,
            )
            sig = bytearray(self.ident.sign(sig_input))
            if corrupt_sig:
                sig[0] ^= 0xFF

            token = self.registry.member_token(self.iid, **(token_overrides or {}))
            if tamper_token:
                parts = token.split(".")
                bad_sig = bytearray(b64u_decode(parts[2]))
                bad_sig[0] ^= 0xFF
                token = f"{parts[0]}.{parts[1]}.{b64u_encode(bytes(bad_sig))}"

            hello = {
                "t": "hello",
                "v": PROTO_VERSION,
                "role": "client",
                "spki": b64u_encode(self.ident.spki_der),
                "n_c": nonce_c,
                "ts": ts,
                "sig": b64u_encode(bytes(sig)),
                "member_token": token,
                "relay_upgrade": 1,
            }
            tls_sock.sendall(encode_frame(hello))
            srv_hello = recv_frame(tls_sock)
            return tls_sock, srv_hello, nonce_c
        except Exception:
            try:
                tls_sock.close()
            except OSError:
                pass
            raise

    def build_announce(self, seq: int = 1, epoch: int = 1) -> dict[str, Any]:
        ann = {
            "kind": "announce",
            "aid": self.ident.aid,
            "name": self.name,
            "origin_proxy": self.iid,
            "slot": self.slot,
            "launch": self.launch,
            "seq": seq,
            "epoch": epoch,
            "caps": ["rcpt", "ttl", "duprcpt"],
        }
        return {"t": "msg", "m": {"v": 1, "op": "announce", "ann": json.dumps(ann, separators=(",", ":"))}}

    def build_msg(
        self,
        sut_aid: str,
        sut_name: str,
        body: str,
        msg_id: str,
        *,
        from_aid: str | None = None,
        from_name: str | None = None,
        hop_count: int = 1,
        rcpt: bool = True,
        seq: int = 1,
    ) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        return {
            "t": "msg",
            "m": {
                "v": 1,
                "op": "msg",
                "msg_id": msg_id,
                "origin_proxy": self.iid,
                "delivery": "any",
                "to": {"aid": sut_aid, "slot": "s1", "launch": "sut", "name": sut_name},
                "from": {
                    "aid": from_aid or self.ident.aid,
                    "slot": self.slot,
                    "launch": self.launch,
                    "name": from_name or self.name,
                },
                "seq": seq,
                "epoch": 1,
                "ts": now_ms,
                "exp": now_ms + 300_000,
                "body": body,
                "rcpt": rcpt,
                "hop": {"ttl": 16, "count": hop_count, "path": [self.iid] * hop_count},
            },
        }
