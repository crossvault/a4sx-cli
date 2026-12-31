"""A fake mesh registry for the ipc-proxy mesh-mode tests (specs/mesh-registry/v0.1 §4-§5).

A real HTTP server on 127.0.0.1 (plain http: the proxy allows that for a loopback registry only) with an
RS256 keyring (signed with `cryptography`, a test-only signer). It serves the JWKS, registers instances
(checking the registration proof), mints member tokens (checking the PoP), serves signed revocation lists
with a long-poll, link tokens, and the PR-4 peer-record routes (or a plain 404, as before PR-4 is live).
Every PoP is verified against the registered key, so the proxy's §4.3 headers are checked too. Registration takes
both forms of its proof: the timestamp form and, since a4sx-protocol v0.12.15 §4.3a, the challenge form over a challenge
from `POST /meshes/{id}/registration-challenge` (`reg_challenge` False: an older registry without it).
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import NameOID

try:
    from tests import _short_tmp
except ImportError:   # loaded with tests/ itself on sys.path
    import _short_tmp  # type: ignore[no-redef]

#: v0.12 §35.6: the registry's text for 403 cell_paused
PAUSED_TEXT = ("This cell is paused by its person, so it can't connect to the mesh. Resume it in the You tab of the "
               "mesh dashboard, then start it again.")
POP_RE = re.compile(r"^v1\.(ins_[0-9a-f]{32}|new)\.([0-9]{1,12})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{86})$")
#: a4sx-protocol v0.12.15 §4.3a: the challenge form of the registration proof
C1_RE = re.compile(r"^c1\.new\.([A-Za-z0-9_-]{43,128})\.([A-Za-z0-9_-]{86})\Z")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _echo_tls_files():
    """A self-signed CA-flagged certificate for 127.0.0.1 (the fake echo's 'web certificate') and its key."""
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake-registry")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(k, hashes.SHA256()))
    d = _short_tmp.short_tmp()   # removed by close(), else at the end of the test (or the session)
    cp, kp = os.path.join(d, "echo.crt"), os.path.join(d, "echo.key")
    with open(cp, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    return d, cp, kp


class FakeRegistry:
    def __init__(self, peers_route=True, rendezvous=True, refuse_put=None, rdv=False):
        self.keys = {"k1": rsa.generate_private_key(public_exponent=65537, key_size=2048)}
        self.instances: dict[str, dict] = {}       # instance_id -> {mesh_id, member_id, spki, aid, name}
        self.entries: dict[str, list] = {}         # mesh_id -> revocation entries
        self.seq: dict[str, int] = {}
        self.records: dict[tuple, dict] = {}       # (mesh_id, instance_id) -> record
        self.peers_route = peers_route
        # like the server with its rendezvous off: 400 bad_endpoint at
        # the first `punch`/`site` candidate
        self.rendezvous = rendezvous
        self.site_code = "bad_endpoint"             # or too_many_candidates: the §8.1a per-member cap
        self.lan_share = True                       # False: a v0.1 registry, `lan_share` is an unknown field
        self.held = False                           # True: a v0.10 registry with the dashboard flag (accepts `held`)
        self.pq_tls = True                          # P0: takes and serves `pq_tls`; False: refuses it (400 bad_field)
        # v0.12.42 §32.6 and the mode of a cell that only asks: "all" lists `asks` and `person_mode` at once, "limited" lists
        # `asks` only to a record that announced the mode, "mode" never lists `asks`; None: a registry before the fields
        self.asks = None
        self.ask_ref = False                        # True: also lists `ask_ref`, the optional third key of `asks`
        self.helds = {}                             # (mesh, instance) -> the last `held` taken (never served)
        self.clock_behind = 0                       # seconds the registry's clock is behind the cells' (#2570 B1)
        self.client_info = True                     # False: a v0.2 registry (or console flag off): v0.3 §17.7
        self.registrations: list[dict] = []         # the bodies of every instance registration
        # v0.3 §19 (cell-first): bearer key -> {"mesh_id", "instance_id"} of a cell (a cell-pinned key), and the
        # §19.6 strict-mode rule (AGENT_MDX_MESH_CELL_FIRST on, AGENT_MDX_MESH_HOST_PAIRING off): only a cell key may
        # register a NEW instance. `cell_first = False` with cell keys set is a cell-first server with host pairing on
        self.cell_keys: dict[str, dict] = {}
        self.cell_first = False
        self.unverified_names = set()               # #2265: these cells' `direct` candidates fail the TLS probe
        self.pending_names = set()                  # #2230: these cells wait for approval: no member token (403)
                                                    # (left out of the record and named in `unverified`)
        self.auth_missing = set()                   # routes ("instances", "credential", "revocations", "peers")
                                                    # answered 401 auth_missing, as for a header-less request
        self.refuse_put = refuse_put                # (status, code): every peer-record PUT is refused so
        self.puts: list[dict] = []                  # the bodies of every peer-record PUT
        self.calls: list[tuple[str, str]] = []
        self.token_ttl = 600
        # v0.12 §35: paused instance ids (every mint and member-token route answers 403 cell_paused with
        # PAUSED_TEXT, checked before the revocation the pause wrote)
        self.paused: set[str] = set()
        self.paused_calls: list[tuple[str, str]] = []
        self.paused_floor: dict[str, int] = {}      # iid -> the pause entry's `at` (a mint waits past it)
        # (mesh, iid) -> why ("paused", "revoked" or None): a record a pause (or remove_instance) dropped, served as a
        # `removed` entry in every diff until it is back; `removed_why` False: an older registry (no `why` at all)
        self.gone: dict[tuple, str | None] = {}
        self.removed_why = True
        # True: as on the server, a cursor carries the process run (`boot`); none, or one from another
        # run (restart()), gets every live record with `full: true` and no `removed`. False: the older stand-in
        self.full_lists = False
        self.boot = 1
        self.list_ttl = 900                         # a signed revocation list's lifetime (§4.7: 15 min)
        self.warming = False                        # 11-28: a registry starting up: every route but the JWKS 503s
        self.warming_retry_after = None             # 12-03: the Retry-After it sends while warming (str), or none
        self.warming_body = None                    # 12-03: e.g. b"<html>..." (a maintenance page: not JSON)
        self.revocation_queries: list[dict] = []    # the query of every revocations call, in order
        self.mint_offset = 0                        # seconds added to iat (negative: expired tokens)
        # #3041 / #3042: the registry's clock against this host's, for the §4.3 PoP window and the Date header only
        # (tokens keep the host clock, so a scenario shows the PoP correction alone)
        self.pop_clock_offset = 0
        self.mt_ok: set[str] = set()                # instance ids with a member-token call that passed (token + PoP)
        # a4sx-protocol v0.12.15 §4.3a, the registration challenge: `reg_challenge` False is an OLDER registry (the
        # route answers the platform's unknown-path 404, a c1 proof is 401 pop_invalid); `challenge_route_answer`
        # (status, code) refuses every challenge request so (405, 403 scope_denied, ...). A challenge is random, bound
        # to the mesh and the bearer key that fetched it, expires 120 s after issue on the registry's clock
        # (pop_clock_offset) and is accepted once; `challenge_invalid_next` makes the next c1 registrations answer
        # 401 challenge_invalid with these reasons (whatever the challenge; None: checked as usual). The certificate's notBefore may be at most
        # 120 s (timestamp form) or 3600 s (c1) ahead of the registry's clock (§2.5), else 400 bad_pop_key.
        self.reg_challenge = True
        self.challenge_route_answer = None
        self.challenges: dict[str, dict] = {}      # challenge -> {"mesh_id", "key", "iat"}
        self.challenges_used: set[str] = set()
        self.challenge_invalid_next: list[str] = []
        self.challenge_fetches = 0
        self.reg_forms: list[str] = []             # "c1" / "v1" per registration that passed its proof
        self.cond = threading.Condition()
        self.nonces: set = set()
        # §9 rendezvous (PR-9): off = the routes answer a plain 404, like a registry with the flag off
        self.rdv = rdv
        self.rdvs: dict[str, dict] = {}
        self.echoes: dict[tuple, tuple] = {}        # (mesh_id, instance_id) -> (ip, port, time)
        self.echo_count = 0
        self.start_delay = 0.3                      # seconds from the answer to `start_at` (the spec says 2)
        self.drop_offers = False                    # offers are created but never delivered (no answer)
        self.addr_override = None                   # fn(mesh_id, instance_id) -> addresses to attach instead
        self.echo_cafile = self.echo_port = None
        self._echo_sock = None
        self._echo_dir = None
        # federation (spec v0.3 §10): fed_id -> {"meshes": [a, b] sorted, "epoch", "active"}; partner records are
        # served under `federated=1` WITHOUT presence or candidates (§10.7 (1)), rendezvous only
        self.feds: dict[str, dict] = {}
        # spec v0.4 §23: mesh_id -> traffic policy, signed into that mesh's OWN list as `traffic` (absent: no claim,
        # a v0.3 registry); `partner_traffic` also puts it into partner lists (a registry bug the proxy must ignore)
        self.traffic: dict[str, str] = {}
        self.partner_traffic = False
        # #2130 Phase 2: mesh_id -> the `delivery` claim (any value, the proxy validates) and the `mesh_name` claim,
        # both signed into that mesh's OWN list only (absent: no claim, an older registry)
        self.delivery: dict[str, object] = {}
        self.mesh_names: dict[str, str] = {}
        self.cancelled: dict[str, list] = {}       # instance_id -> rdv ids cancelled under it (one report each)
        self.peer_link_headers: list[int] = []     # how many link tokens each federated peer listing carried
        # spec v0.5 §24.5: the `relay` claim in each mesh's OWN list, {"v": 1, "port": relay_port} while set (the
        # test relay listens on another loopback port of the same host; tests/test_ipc_proxy_relay.py)
        self.relay_port = None
        # c16 (relay_upgrade): a new instance of this name gets this id (the test fixes which end is the lower id)
        self.iid_by_name = {}
        # c16: fn(viewer instance id, record) -> the record that viewer is served (a changed copy, the same one, or
        # None: not served to it)
        self.view = None
        # spec v0.7 §26.5 (#1861 P2): mesh_id -> {"mode": "grants", "policy_rev": n, "cells": {iid: {"attended": bool,
        # "peers": {hex: bits}}}}; each caller's OWN list carries `policy_mode`, `traffic: closed` and its own `rules`.
        # `rules_raw[iid]` replaces that caller's claim verbatim ("missing": none at all) for the fail-closed tests.
        self.grants: dict[str, dict] = {}
        self.rules_raw: dict[str, object] = {}
        self.mints: list[dict] = []                 # every mint body
        self.mint_fields = True                     # False: a pre-v0.7 registry (400 bad_field on the new fields)
        self.mint_harness = True                    # False: a pre-v0.12.23 registry (400 bad_field on `harness`)
        self.mint_refuse = None                     # (status, code): every mint is refused (409 client_update_required)
        self.mint_refuse_only = None                # a set of instance ids: mint_refuse applies to their mints only
        if rdv:
            self._echo_dir, self.echo_cafile, key = _echo_tls_files()
            self._echo_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._echo_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            self._echo_ctx.load_cert_chain(self.echo_cafile, key)
            self._echo_sock = socket.socket()
            self._echo_sock.bind(("127.0.0.1", 0))
            self._echo_sock.listen(16)
            self.echo_port = self._echo_sock.getsockname()[1]
            self._echo_thread = threading.Thread(target=self._echo_loop, daemon=True)
            self._echo_thread.start()
        self._closing = False
        self._echo_workers: set[tuple[threading.Thread, socket.socket]] = set()
        self._echo_lock = threading.Lock()
        reg_ref = self

        class _QuietThreadingHTTPServer(ThreadingHTTPServer):
            """#3249: track/join handler threads on close() and never write tracebacks to stderr at shutdown."""
            daemon_threads = True

            def __init__(self, addr, handler_cls):
                self._hlock = threading.Lock()
                self._active: dict[threading.Thread, socket.socket] = {}
                super().__init__(addr, handler_cls)

            def process_request_thread(self, request, client_address):
                th = threading.current_thread()
                with self._hlock:
                    self._active[th] = request
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    with self._hlock:
                        self._active.pop(th, None)

            def handle_error(self, request, client_address):
                exc = sys.exc_info()[1]
                if reg_ref._closing or sys.is_finalizing() or isinstance(
                    exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError)
                ):
                    return
                super().handle_error(request, client_address)

            def join_handlers(self, timeout=2.0):
                with self._hlock:
                    items = list(self._active.items())
                for _th, req in items:
                    try:
                        req.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                deadline = time.monotonic() + timeout
                for th, _req in items:
                    rem = deadline - time.monotonic()
                    if rem > 0 and th.is_alive():
                        th.join(rem)

        self.srv = _QuietThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        # poll_interval 0.05 (default 0.5): shutdown() waits up to one poll, i.e. ~0.45 s per test teardown
        self._srv_thread = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._srv_thread.start()
        self.origin = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        with self.cond:
            self._closing = True
            self.cond.notify_all()
        self.srv.shutdown()
        self._srv_thread.join(5)
        self.srv.join_handlers(2.0)
        self.srv.server_close()
        if self._echo_sock is not None:
            try:   # close() alone never wakes the accept() blocked in _echo_loop (Linux): it would outlive the test
                self._echo_sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._echo_sock.close()
            self._echo_thread.join(5)
            with self._echo_lock:
                workers = list(self._echo_workers)
            for _th, sock in workers:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            for th, _sock in workers:
                th.join(2)
        _short_tmp.remove(self._echo_dir)   # the echo's cert and key: this registry's own dir

    # -- the echo listener (§9.1)
    def _echo_loop(self):
        while True:
            try:
                c, src = self._echo_sock.accept()
            except OSError:
                return
            t = threading.Thread(target=self._echo_one_tracked, args=(c, src), daemon=True)
            with self._echo_lock:
                self._echo_workers.add((t, c))
            t.start()

    def _echo_one_tracked(self, c, src):
        pair = (threading.current_thread(), c)
        try:
            self._echo_one(c, src)
        finally:
            with self._echo_lock:
                self._echo_workers.discard(pair)

    def _echo_one(self, c, src):
        try:
            c.settimeout(5)
            t = self._echo_ctx.wrap_socket(c, server_side=True)
            n = struct.unpack(">I", t.recv(4))[0]
            data = b""
            while len(data) < n:
                chunk = t.recv(n - len(data))
                if not chunk:
                    return
                data += chunk
            fr = json.loads(data)
            claims = json.loads(unb64u(fr["member_token"].split(".")[1]))
            if fr.get("t") != "echo" or claims.get("aud") != fr.get("mesh_id") \
                    or not self._pop_ok(fr.get("pop"), claims.get("sub"), "ECHO", "/echo", b""):
                return
            with self.cond:
                self.echoes[(fr["mesh_id"], claims["sub"])] = (src[0], src[1], time.time())
                self.echo_count += 1
            out = json.dumps({"t": "observed", "addr": src[0], "port": src[1], "at": "x"}).encode()
            t.sendall(struct.pack(">I", len(out)) + out)
            t.close()
        except Exception:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def _addrs(self, mesh_id, iid):
        if self.addr_override is not None:
            return self.addr_override(mesh_id, iid)
        e = self.echoes.get((mesh_id, iid))
        return [{"addr": e[0], "port": e[1]}] if e and e[2] > time.time() - 120 else []

    # -- federation
    def federate(self, a, b):
        fid = "fed_" + secrets.token_hex(16)
        with self.cond:
            self.feds[fid] = {"meshes": sorted([a, b]), "epoch": 1, "active": True}
            for m in (a, b):
                self.seq[m] = self.seq.get(m, 1) + 1
            self.cond.notify_all()
        return fid

    def end_federation(self, fid):
        """§10.6: the link ends; a `fed` entry in both lists, out of both `feds`, its rendezvous cancelled."""
        with self.cond:
            f = self.feds[fid]
            f["active"], f["epoch"] = False, f["epoch"] + 1
            for m in f["meshes"]:
                self.entries.setdefault(m, []).append({"kind": "fed", "id": fid, "at": int(time.time()) + 1})
                self.seq[m] = self.seq.get(m, 1) + 1
            for rid, r in list(self.rdvs.items()):
                if {r["mesh"], r["to_mesh"]} == set(f["meshes"]):
                    self.rdvs.pop(rid)
                    self.cancelled.setdefault(r["from"], []).append(rid)
                    if r["sent"]:
                        self.cancelled.setdefault(r["to"], []).append(rid)
            self.cond.notify_all()

    def _fed_between(self, a, b):
        return next((fid for fid, f in self.feds.items() if f["active"] and set(f["meshes"]) == {a, b} and a != b), None)

    def link_tokens_for(self, mesh_id):
        now = int(time.time())
        out = []
        for fid, f in sorted(self.feds.items()):
            if f["active"] and mesh_id in f["meshes"]:
                c = {"iss": self.origin, "aud": f["meshes"], "sub": fid, "epoch": f["epoch"],
                     "protos": {m: "test/1" for m in f["meshes"]}, "iat": now, "exp": now + 600,
                     "jti": b64u(secrets.token_bytes(16))}
                out.append({"fed_id": fid, "peer_mesh_id": next(m for m in f["meshes"] if m != mesh_id),
                            "epoch": f["epoch"], "token": self.sign(c, "a4sx-mesh-link+jwt"), "exp": now + 600})
        return out

    def partners(self, mesh_id):
        return sorted(next(m for m in f["meshes"] if m != mesh_id) for f in self.feds.values()
                      if f["active"] and mesh_id in f["meshes"])

    def _rendezvous(self, h, method, mesh_id, what, claims, raw, q):
        me = claims["sub"]
        if what == "rendezvous" and method == "POST":
            body = json.loads(raw)
            tgt = body.get("target_instance")
            tmesh = body.get("target_mesh") or mesh_id
            if tmesh != mesh_id:
                fid = self._fed_between(mesh_id, tmesh)
                lt = body.get("link_token")
                try:
                    lc = json.loads(unb64u(lt.split(".")[1])) if isinstance(lt, str) else {}
                except Exception:
                    lc = {}
                # an ACTIVE federation and its current link token; the partner's presence is never checked
                if fid is None or lc.get("sub") != fid or lc.get("epoch") != self.feds[fid]["epoch"] \
                        or self.instances.get(tgt, {}).get("mesh_id") != tmesh:
                    return h._err(404, "peer_not_found")
            elif (mesh_id, tgt) not in self.records or tgt == me:
                return h._err(404, "peer_not_found")
            if not self._addrs(mesh_id, me):
                return h._err(409, "echo_required")
            for r in self.rdvs.values():
                if {r["from"], r["to"]} == {me, tgt} and r["exp"] > time.time():
                    return h._err(409, "rendezvous_pending")
            rid = "rdv_" + secrets.token_hex(16)
            with self.cond:
                self.rdvs[rid] = {"from": me, "to": tgt, "mesh": mesh_id, "to_mesh": tmesh, "exp": time.time() + 30,
                                  "state": "offered", "offer_addrs": self._addrs(mesh_id, me), "sent": False,
                                  "go_sent": False}
                self.cond.notify_all()
            return h._send(202, {"rdv_id": rid, "expires_at": "x"})
        if what == "rendezvous" and method == "GET":
            wait = int(q.get("wait", 0))

            def box():
                now = time.time()
                offers = [dict(rdv_id=rid, mode="punch", from_mesh=r["mesh"], from_instance=r["from"],
                               peer_addresses=r["offer_addrs"], expires_at="x")
                          for rid, r in self.rdvs.items() if r["to"] == me and r["state"] == "offered"
                          and not r["sent"] and r["exp"] > now and not self.drop_offers]
                gos = [dict(rdv_id=rid, mode="punch", peer_mesh=r["to_mesh"], peer_instance=r["to"],
                            peer_addresses=r["go_addrs"], start_at="x",
                            start_in_ms=max(0, int((r["start"] - now) * 1000)),
                            tls_role="server" if me < r["to"] else "client")
                       for rid, r in self.rdvs.items() if r["from"] == me and r["state"] == "go" and not r["go_sent"]]
                return offers, gos
            with self.cond:
                offers, gos = box()
                if wait and not offers and not gos and not self.cancelled.get(me):
                    self.cond.wait_for(lambda: self._closing or any(box()) or bool(self.cancelled.get(me)), timeout=min(wait, 2))
                    offers, gos = box()
                for o in offers:
                    self.rdvs[o["rdv_id"]]["sent"] = True
                for g in gos:
                    self.rdvs[g["rdv_id"]]["go_sent"] = True
                gone = self.cancelled.pop(me, [])
            out = {"offers": offers, "go": gos, "echo_port": self.echo_port}
            if gone:
                out["cancelled"] = gone
            return h._send(200, out)
        if what.startswith("rendezvous/") and what.endswith("/answer") and method == "POST":
            rid = what.split("/")[1]
            r = self.rdvs.get(rid)
            if r is None or r["to"] != me or r["state"] != "offered" or r["exp"] <= time.time():
                return h._err(404, "rendezvous_not_found")
            body = json.loads(raw)
            if body.get("decline"):
                with self.cond:
                    self.rdvs.pop(rid, None)
                h.send_response(204)
                h.end_headers()
                return None
            if not self._addrs(mesh_id, me):
                return h._err(409, "echo_required")
            with self.cond:
                r.update(state="go", start=time.time() + self.start_delay, go_addrs=self._addrs(mesh_id, me),
                         offer_addrs=self._addrs(r["mesh"], r["from"]))
                self.cond.notify_all()
            return h._send(200, {"start_at": "x", "start_in_ms": int(self.start_delay * 1000),
                                 "tls_role": "server" if me < r["from"] else "client",
                                 "peer_addresses": r["offer_addrs"]})
        return h._err(404, "not_found")

    # -- signing
    def jwks(self):
        out = []
        for kid, k in self.keys.items():
            n = k.public_key().public_numbers()
            out.append({"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
                        "n": b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": b64u(n.e.to_bytes(3, "big"))})
        return {"keys": out}

    def sign(self, claims, typ, kid="k1"):
        h = {"alg": "RS256", "typ": typ, "kid": kid}
        si = f"{b64u(json.dumps(h).encode())}.{b64u(json.dumps(claims).encode())}"
        return f"{si}.{b64u(self.keys[kid].sign(si.encode(), padding.PKCS1v15(), hashes.SHA256()))}"

    def revocation_list(self, mesh_id, status="active", partner=False, caller=None):
        now = int(time.time())
        feds = {fid: f["epoch"] for fid, f in self.feds.items() if f["active"] and mesh_id in f["meshes"]}
        c = {"iss": self.origin, "aud": mesh_id, "seq": self.seq.get(mesh_id, 1), "mesh_status": status,
             "entries": list(self.entries.get(mesh_id, [])), "feds": feds, "kids_revoked": [], "iat": now,
             "exp": now + self.list_ttl}
        if mesh_id in self.traffic and (not partner or self.partner_traffic):
            c["traffic"] = self.traffic[mesh_id]
        if self.relay_port and not partner:
            c["relay"] = {"v": 1, "port": self.relay_port}
        if mesh_id in self.delivery and not partner:
            c["delivery"] = self.delivery[mesh_id]
        if mesh_id in self.mesh_names and not partner:
            c["mesh_name"] = self.mesh_names[mesh_id]
        g = self.grants.get(mesh_id)
        if g is not None and not partner:
            c["policy_mode"], c["traffic"] = g.get("mode", "grants"), "closed"
            cell = (g.get("cells") or {}).get(caller) or {}
            rules = {"v": 1, "sub": caller, "policy_rev": g.get("policy_rev", 1),
                     "attended": bool(cell.get("attended", False)), "peers": dict(cell.get("peers") or {})}
            raw = self.rules_raw.get(caller, rules)
            if raw != "missing":
                c["rules"] = raw
        return self.sign(c, "a4sx-mesh-revocations+jwt")

    def set_grants(self, mesh_id, doc):
        """v0.7 §26.5: a recompile moves the list `seq`, so long-polling proxies get the new rules at once."""
        with self.cond:
            if doc is None:
                self.grants.pop(mesh_id, None)
            else:
                self.grants[mesh_id] = doc
            self.seq[mesh_id] = self.seq.get(mesh_id, 1) + 1
            self.cond.notify_all()

    def set_relay(self, port):
        """v0.5 §24.5: offer (a port) or withdraw (None) the relay; moves every list's `seq`."""
        with self.cond:
            self.relay_port = port
            for m in {i["mesh_id"] for i in self.instances.values()}:
                self.seq[m] = self.seq.get(m, 1) + 1
            self.cond.notify_all()

    def set_delivery(self, mesh_id, claim):
        """#2130 Phase 2: a delivery change moves the list `seq` (None removes the claim)."""
        with self.cond:
            if claim is None:
                self.delivery.pop(mesh_id, None)
            else:
                self.delivery[mesh_id] = claim
            self.seq[mesh_id] = self.seq.get(mesh_id, 1) + 1
            self.cond.notify_all()

    def set_traffic(self, mesh_id, policy):
        """spec v0.4 §23.4: a policy change moves the list `seq`, so long-polling proxies hear it at once."""
        with self.cond:
            if policy is None:
                self.traffic.pop(mesh_id, None)
            else:
                self.traffic[mesh_id] = policy
            self.seq[mesh_id] = self.seq.get(mesh_id, 1) + 1
            self.cond.notify_all()

    def revoke(self, mesh_id, kind, ident):
        with self.cond:
            self.entries.setdefault(mesh_id, []).append({"kind": kind, "id": ident, "at": int(time.time()) + 1})
            self.seq[mesh_id] = self.seq.get(mesh_id, 1) + 1
            self.cond.notify_all()

    def restart(self):
        """A registry process restart: the in-memory peer book (records, tombstones) starts empty, old cursors are
        another run's (full_lists)."""
        with self.cond:
            self.boot += 1
            self.records.clear()
            self.gone.clear()
            self.cond.notify_all()

    def pause(self, iid):
        """§35.3: paused, an `instance` entry in the same step, the record dropped, long-polls woken."""
        ins = self.instances[iid]
        with self.cond:
            self.paused.add(iid)
            self.records.pop((ins["mesh_id"], iid), None)
            self.gone[(ins["mesh_id"], iid)] = "paused"
            self.revoke(ins["mesh_id"], "instance", iid)
            self.paused_floor[iid] = self.entries[ins["mesh_id"]][-1]["at"]

    def remove_instance(self, iid, why=None):
        """An instance removed for good: its `instance` entry, its record gone (`why` on the removed entry if given)."""
        ins = self.instances[iid]
        with self.cond:
            self.records.pop((ins["mesh_id"], iid), None)
            self.gone[(ins["mesh_id"], iid)] = why
            self.revoke(ins["mesh_id"], "instance", iid)

    def resume(self, iid):
        with self.cond:
            self.paused.discard(iid)

    def member_token(self, iid, mesh_id=None, **over):
        ins = self.instances[iid]
        now = int(time.time()) + self.mint_offset
        c = {"iss": self.origin, "aud": mesh_id or ins["mesh_id"], "sub": iid, "mbr": ins["member_id"], "uid_h": "h_x",
             "aid": ins["aid"], "role": "member", "mesh_rev": 1, "proto": "test", "proto_v": "1",
             "cnf": {"spki_s256": b64u(hashlib.sha256(ins["spki"]).digest())}, "iat": now,
             "exp": now + self.token_ttl, "jti": b64u(secrets.token_bytes(16))}
        c.update(over)
        return self.sign(c, "a4sx-mesh-member+jwt")

    # -- PoP
    def _pop_ok(self, header, iid, method, path, body, spki=None):
        m = POP_RE.match(header or "")
        if (not m or m.group(1) != iid or abs(time.time() + self.pop_clock_offset - int(m.group(2))) > 120
                or m.group(3) in self.nonces):
            return False
        spki = spki if iid == "new" else self.instances.get(iid, {}).get("spki")
        if spki is None:
            return False
        msg = ("a4sx-mesh-pop/1\n" + method + "\n" + path + "\n" + m.group(2) + "\n" + m.group(3) + "\n"
               + hashlib.sha256(body).hexdigest()).encode()
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(spki[12:]).verify(unb64u(m.group(4)), msg)
        except Exception:
            return False
        self.nonces.add(m.group(3))
        return True

    def _reg_proof(self, h, mesh_id, proof, rest, spki):
        """None when the registration proof passes (either form), else (status, code, details)."""
        if not (isinstance(proof, str) and proof.startswith("c1.")):
            if not self._pop_ok(proof, "new", "POST", h.path, rest, spki):
                return 401, "pop_invalid", None
            self.reg_forms.append("v1")
            return None
        m = C1_RE.match(proof)
        if not self.reg_challenge or m is None:
            return 401, "pop_invalid", None
        challenge = m.group(1)
        msg = ("a4sx-mesh-reg/1\nPOST\n" + h.path + "\n" + challenge + "\n" + hashlib.sha256(rest).hexdigest()).encode()
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(spki[12:]).verify(unb64u(m.group(2)), msg)
        except Exception:
            return 401, "pop_invalid", None
        with self.cond:
            forced = self.challenge_invalid_next.pop(0) if self.challenge_invalid_next else None
            if forced is not None:   # None: this registration's challenge is checked as usual
                return 401, "challenge_invalid", {"reason": forced}
            c = self.challenges.get(challenge)
            key = (h.headers.get("Authorization") or "")[len("Bearer "):]
            if c is None:
                return 401, "challenge_invalid", {"reason": "malformed"}
            if c["mesh_id"] != mesh_id or c["key"] != key:
                return 401, "challenge_invalid", {"reason": "scope"}
            if time.time() + self.pop_clock_offset - c["iat"] > 120:
                return 401, "challenge_invalid", {"reason": "expired"}
            if challenge in self.challenges_used:
                return 401, "challenge_invalid", {"reason": "used"}
            self.challenges_used.add(challenge)
        self.reg_forms.append("c1")
        return None

    @staticmethod
    def cert_not_before(pop_cert: str) -> float:
        cert = x509.load_der_x509_certificate(unb64u(pop_cert))
        nb = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before
        return (nb if nb.tzinfo else nb.replace(tzinfo=dt.timezone.utc)).timestamp()

    def _mt(self, h, mesh_id, body):
        tok = (h.headers.get("Authorization") or "").removeprefix("Bearer ")
        try:
            claims = json.loads(unb64u(tok.split(".")[1]))
        except Exception:
            return None
        if claims.get("aud") != mesh_id or claims.get("exp", 0) < time.time() - 30:
            return None
        if not self._pop_ok(h.headers.get("A4sx-Mesh-PoP"), claims.get("sub"), h.command, h.path, body):
            return "pop_invalid"   # as the server: a good token, then the PoP
        self.mt_ok.add(claims.get("sub"))
        return claims

    def _handler(self):
        reg = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def date_time_string(self, timestamp=None):   # the Date header: the registry's own clock
                return super().date_time_string(time.time() + reg.pop_clock_offset if timestamp is None else timestamp)

            def _send(self, st, obj=None, ctype="application/json", headers=None):
                data = obj if isinstance(obj, bytes) else b"" if obj is None else json.dumps(obj).encode()
                self.send_response(st)
                self.send_header("Content-Type", ctype)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _err(self, st, code, details=None, message=None):
                self._send(st, {"error": {"code": code, "message": message or code, "details": details or {},
                                          "request_id": "r"}})

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def do_GET(self):
                self._route("GET")

            def do_POST(self):
                self._route("POST")

            def do_PUT(self):
                self._route("PUT")

            def do_DELETE(self):
                self._route("DELETE")

            def _route(self, method):
                raw = self._body()
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                reg.calls.append((method, u.path))
                p = u.path.split("/")
                if u.path == "/.well-known/a4sx-mesh-jwks.json":
                    return self._send(200, reg.jwks())
                if len(p) < 4 or p[1] != "meshes":
                    return self._err(404, "not_found")
                mesh_id, what = p[2], "/".join(p[3:])
                if reg.warming:   # as the server: 503, code `warming`, retry-after 5
                    hdr = {"Retry-After": reg.warming_retry_after} if reg.warming_retry_after is not None else None
                    if reg.warming_body is not None:
                        return self._send(503, reg.warming_body, ctype="text/html", headers=hdr)
                    return self._send(503, {"error": {"code": "warming", "message": "warming", "details": {},
                                                      "request_id": "r"}}, headers=hdr)
                if what.split("/")[0] in reg.auth_missing:
                    return self._err(401, "auth_missing")
                if what == "registration-challenge" and method == "POST":   # §4.3a
                    if not reg.reg_challenge:
                        return self._err(404, "not_found")
                    if reg.challenge_route_answer is not None:
                        return self._err(*reg.challenge_route_answer)
                    try:
                        cb = json.loads(raw) if raw else {}
                    except ValueError:
                        cb = None
                    if not isinstance(cb, dict) or cb:
                        return self._err(400, "bad_field", {"field": sorted(cb)[0] if isinstance(cb, dict) else "body"})
                    ch = b64u(secrets.token_bytes(32))
                    with reg.cond:
                        reg.challenge_fetches += 1
                        reg.challenges[ch] = {"mesh_id": mesh_id, "iat": time.time() + reg.pop_clock_offset,
                                              "key": (self.headers.get("Authorization") or "")[len("Bearer "):]}
                    return self._send(200, {"challenge": ch, "expires_in": 120})
                if what == "instances" and method == "POST":
                    body = json.loads(raw)
                    spki = unb64u(body["pop_spki"])
                    rest = json.dumps({k: v for k, v in body.items() if k != "proof"}, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=True).encode()
                    if not reg.client_info:   # as the registry: the fields first, before the certificate and the
                        unknown = sorted(set(body) & {"os", "client_version"})   # proof; nothing is spent
                        if unknown:
                            reg.registrations.append(body)
                            return self._err(400, "bad_field", {"field": unknown[0]})
                    proof = body.get("proof")
                    ahead = 3600 if isinstance(proof, str) and proof.startswith("c1.") else 120
                    try:
                        nb = reg.cert_not_before(body["pop_cert"])
                    except Exception:
                        nb = float("inf")
                    if nb > time.time() + reg.pop_clock_offset + ahead:
                        return self._err(400, "bad_pop_key")   # §2.5: checked before the proof (§5.6)
                    bad = reg._reg_proof(self, mesh_id, proof, rest, spki)
                    if bad is not None:
                        return self._err(bad[0], bad[1], bad[2])
                    reg.registrations.append(body)
                    cell = reg.cell_keys.get((self.headers.get("Authorization") or "")[len("Bearer "):])
                    if cell is not None:   # §19.5: exactly its cell; reserved -> 201, same key 200, else 409
                        if cell["mesh_id"] != mesh_id:
                            return self._err(404, "mesh_not_found")
                        iid = body.get("instance_id", cell["instance_id"])
                        if iid != cell["instance_id"]:
                            return self._err(403, "key_not_instance_capable", {"reason": "other_cell"})
                        ins = reg.instances.get(iid)
                        if ins is not None:
                            if ins["spki"] != spki:
                                return self._err(409, "cell_in_use")
                            return self._send(200, {"instance": {"instance_id": iid, "aid": ins["aid"]}})
                        reg.instances[iid] = {"mesh_id": mesh_id, "member_id": "mbr_" + secrets.token_hex(16),
                                              "spki": spki, "aid": body["aid"], "name": cell.get("name"),
                                              "isolation": body["isolation"]}
                        return self._send(201, {"instance": {"instance_id": iid, "aid": body["aid"]}})
                    for iid, ins in reg.instances.items():
                        if ins["spki"] == spki and ins["mesh_id"] == mesh_id:
                            return self._send(200, {"instance": {"instance_id": iid, "aid": ins["aid"]}})
                    if reg.cell_first:     # §19.6 strict mode: a host key can't add a new instance
                        return self._err(403, "key_not_instance_capable", {"reason": "cell_first"})
                    iid = reg.iid_by_name.get(body.get("name")) or "ins_" + secrets.token_hex(16)
                    reg.instances[iid] = {"mesh_id": mesh_id, "member_id": "mbr_" + secrets.token_hex(16), "spki": spki,
                                          "aid": body["aid"], "name": body["name"], "isolation": body["isolation"]}
                    return self._send(201, {"instance": {"instance_id": iid, "aid": body["aid"]}})
                if what == "credential" and method == "POST":
                    mb = json.loads(raw)
                    reg.mints.append(mb)
                    if not reg.mint_fields:
                        extra = sorted(set(mb) - {"instance_id"})
                        if extra:
                            return self._err(400, "bad_field", {"field": extra[0]})
                    if not reg.mint_harness and "harness" in mb:
                        return self._err(400, "bad_field", {"field": "harness"})
                    if reg.mint_refuse is not None and (reg.mint_refuse_only is None
                                                        or mb.get("instance_id") in reg.mint_refuse_only):
                        return self._err(*reg.mint_refuse)
                    iid = mb.get("instance_id")
                    cell = reg.cell_keys.get((self.headers.get("Authorization") or "")[len("Bearer "):])
                    if cell is not None and iid != cell["instance_id"]:
                        return self._err(403, "key_not_instance_capable", {"reason": "other_cell"})
                    if iid not in reg.instances or not reg._pop_ok(self.headers.get("A4sx-Mesh-PoP"), iid, "POST",
                                                                   self.path, raw):
                        return self._err(401, "pop_invalid")
                    if reg.instances[iid].get("name") in reg.pending_names:
                        return self._err(403, "instance_pending")
                    if iid in reg.paused:   # §35.3: after the PoP, no token
                        reg.paused_calls.append((method, what))
                        return self._err(403, "cell_paused", message=PAUSED_TEXT)
                    if reg.paused_floor.get(iid, 0) >= int(time.time()):   # §4.7: never in the entry's second
                        time.sleep(reg.paused_floor[iid] + 1 - time.time())
                    tok = reg.member_token(iid, mesh_id)
                    return self._send(200, {"member_token": tok, "exp": int(time.time()) + reg.token_ttl,
                                            "jwks_url": f"{reg.origin}/.well-known/a4sx-mesh-jwks.json"})
                claims = reg._mt(self, mesh_id, raw)
                if claims is None:
                    return self._err(401, "member_token_invalid")
                if claims == "pop_invalid":
                    return self._err(401, "pop_invalid")
                if claims.get("sub") in reg.paused:   # §35.3: before the revocation the pause wrote
                    reg.paused_calls.append((method, what))
                    return self._err(403, "cell_paused", message=PAUSED_TEXT)
                if what == "rendezvous" or what.startswith("rendezvous/"):
                    if not reg.rdv:
                        return self._send(404, {"detail": "Not Found"})
                    return reg._rendezvous(self, method, mesh_id, what, claims, raw, q)
                if what == "revocations":
                    reg.revocation_queries.append(dict(q))
                    wait, since = int(q.get("wait", 0)), q.get("since")
                    if wait and since is not None:
                        with reg.cond:
                            reg.cond.wait_for(lambda: reg._closing or reg.seq.get(mesh_id, 1) > int(since), timeout=wait)
                    lists = [reg.revocation_list(mesh_id, caller=claims.get("sub"))]
                    if q.get("federated") == "1":
                        lists += [reg.revocation_list(m, partner=True) for m in reg.partners(mesh_id)]
                    return self._send(200, {"lists": lists})
                if what == "link-tokens":
                    return self._send(200, {"link_tokens": reg.link_tokens_for(mesh_id)})
                if what.startswith("peers"):
                    if not reg.peers_route:
                        return self._send(404, {"detail": "Not Found"})
                    if what == "peers/self" and method == "PUT":
                        body = json.loads(raw)
                        reg.puts.append(body)
                        if reg.refuse_put is not None:
                            return self._err(*reg.refuse_put)
                        if "lan_share" in body and not reg.lan_share:
                            return self._err(400, "bad_field", {"field": "lan_share"})
                        if "pq_tls" in body and (not reg.pq_tls or not isinstance(body["pq_tls"], bool)):
                            return self._err(400, "bad_field", {"field": "pq_tls"})   # a registry before the field
                        for f in ("asks", "person_mode"):
                            if f in body and reg.asks is None:
                                return self._err(400, "bad_field", {"field": f})
                        q = body.get("asks")
                        if q is not None and (set(q) - ({"ask_ref"} if reg.ask_ref else set()) != {"n", "oldest_ts"} or not 1 <= q["n"] <= 9 or q["oldest_ts"] % 60):
                            return self._err(400, "bad_field", {"field": "asks.n"})
                        if body.get("person_mode", "questions") not in ("prompts", "prompts+questions", "questions"):
                            return self._err(400, "bad_field", {"field": "person_mode"})
                        if "held" in body and not reg.held:     # v0.9, or v0.10 with the flag off
                            return self._err(400, "bad_field", {"field": "held"})
                        h = body.get("held")   # as the server reads it (v0.10 §32)
                        if h is not None:
                            if not (isinstance(h, dict) and set(h) == {"n", "oldest_ts"}):
                                return self._err(400, "bad_field", {"field": "held"})
                            if not (isinstance(h["n"], int) and 0 <= h["n"] <= 99):
                                return self._err(400, "bad_field", {"field": "held.n"})
                            if not (isinstance(h["oldest_ts"], int) and h["oldest_ts"] % 60 == 0
                                    and 0 <= h["oldest_ts"] <= time.time() + 600 - reg.clock_behind):
                                return self._err(400, "bad_field", {"field": "held.oldest_ts"})
                        if not reg.rendezvous:
                            for i, c in enumerate(body["candidates"]):
                                if c.get("reach") in ("punch", "site"):
                                    return self._err(400, reg.site_code, {"index": i})
                        ins = reg.instances[claims["sub"]]
                        unv = [i for i, c in enumerate(body["candidates"]) if ins["name"] in reg.unverified_names
                               and c.get("kind") == "tls" and c.get("reach") == "direct"]
                        rec = {"mesh_id": mesh_id, "instance_id": claims["sub"], "aid": ins["aid"], "name": ins["name"],
                               "pop_spki_s256": b64u(hashlib.sha256(ins["spki"]).digest()), "role": "member",
                               "presence": body["presence"],
                               "candidates": [c for i, c in enumerate(body["candidates"]) if i not in unv],
                               "relay_for_mesh": body["relay_for_mesh"], "seq": body["seq"],
                               **({"pq_tls": body["pq_tls"]} if "pq_tls" in body else {})}
                        with reg.cond:
                            reg.records[(mesh_id, claims["sub"])] = rec
                            if h:
                                reg.helds[(mesh_id, claims["sub"])] = dict(h)
                            else:
                                reg.helds.pop((mesh_id, claims["sub"]), None)
                            reg.cond.notify_all()
                        return self._send(200, {"record": rec, "expires_at": "x", "unverified": unv,
                                                **({"accepts": [*(["held"] if reg.held else []), *(["person_mode"] if reg.asks else []), *(["ask_ref"] if reg.ask_ref else []),
                                                                *(["asks"] if reg.asks == "all" or (reg.asks == "limited" and
                                                                                                    "person_mode" in body) else [])]}
                                                   if reg.held or reg.asks else {})})
                    if what == "peers/self" and method == "DELETE":
                        reg.records.pop((mesh_id, claims["sub"]), None)
                        self.send_response(204)
                        self.end_headers()
                        return
                    if what == "peers" and method == "GET":
                        wait = int(q.get("wait", 0))

                        def listed():
                            out = [r for (m, _i), r in reg.records.items() if m == mesh_id and _i != claims["sub"]]
                            g = reg.grants.get(mesh_id)
                            if g is not None:       # v0.7 §26.6: only the cells the caller has any bit with
                                mine = ((g.get("cells") or {}).get(claims["sub"]) or {}).get("peers") or {}
                                out = [r for r in out if mine.get(r["instance_id"][4:], 0)]
                            if mesh_id in reg.traffic:      # v0.4 §23.3: the per-viewer `own` hint, same mesh only
                                me = (reg.instances.get(claims["sub"]) or {}).get("member_id")
                                out = [dict(r, own=(reg.instances.get(r.get("instance_id")) or {}).get("member_id") == me)
                                       for r in out]
                            if q.get("federated") == "1":
                                # like the registry: each partner's registered sessions (names and keys only, no
                                # presence, candidates or relay info), for a current link token in the header
                                toks = (self.headers.get("A4sx-Mesh-Link-Tokens") or "").split(",")
                                held = set()
                                for t in toks:
                                    try:
                                        c = json.loads(unb64u(t.split(".")[1]))
                                    except Exception:
                                        continue
                                    f = reg.feds.get(c.get("sub"))
                                    if f and f["active"] and f["epoch"] == c.get("epoch") and mesh_id in f["meshes"]:
                                        held |= set(f["meshes"]) - {mesh_id}
                                reg.peer_link_headers.append(len([t for t in toks if t]))
                                for pm in sorted(held & set(reg.partners(mesh_id))):
                                    out += [{"mesh_id": pm, "instance_id": iid, "aid": ins["aid"], "name": ins["name"],
                                             "pop_spki_s256": b64u(hashlib.sha256(ins["spki"]).digest())}
                                            for iid, ins in sorted(reg.instances.items()) if ins["mesh_id"] == pm]
                            if reg.view is not None:
                                out = [v for r in out if (v := reg.view(claims["sub"], r)) is not None]
                            return out
                        recs = listed()
                        pre = f"b{reg.boot}." if reg.full_lists else ""
                        full = reg.full_lists and not str(q.get("since", "")).startswith(pre)
                        if wait and q.get("since") == pre + str(len(recs)):
                            with reg.cond:
                                if not reg._closing:
                                    reg.cond.wait(timeout=min(wait, 1))
                            recs = listed()
                        # §35.3: a paused cell's record leaves every peer's view at once (a `removed` entry), in a
                        # diff only (`since`), as the server: a full list carries none
                        # `why` as #2651's _removed_why, read at answer time: "revoked" first (the instance or member
                        # gone for good), then "paused" while it is still paused, else none
                        gone = [{"mesh_id": m, "instance_id": i,
                                 **({"why": w} if (w := "revoked" if w0 == "revoked" else
                                                   "paused" if i in reg.paused else None) and reg.removed_why else {})}
                                for (m, i), w0 in sorted(reg.gone.items())
                                if m == mesh_id and (m, i) not in reg.records and i != claims["sub"]] \
                            if "since" in q and not full else []
                        return self._send(200, {"peers": recs, "removed": gone, "cursor": pre + str(len(recs)),
                                                **({"full": True} if full else {})})
                return self._err(404, "not_found")

        return H
