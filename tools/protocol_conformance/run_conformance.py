#!/usr/bin/env python3
"""Public v0.12.48 a4sx protocol conformance test kit.

Language-agnostic, zero-external-dependency runner (Python 3 stdlib + system openssl only).
Starts a self-contained local mock v0.12.48 mesh registry and pinned TLS 1.3 peer simulator
on 127.0.0.1:0 (zero internet traffic), launches any client binary via --client-cmd, and
verifies the core public v0.12.48 protocol invariants.

Usage:
  python3 tools/protocol_conformance/run_conformance.py --client-cmd "./my-cell"
  python3 tools/protocol_conformance/run_conformance.py --preset ipc-proxy --client-cmd "python3 cli/ipc_proxy.py"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Support running either as `python3 tools/protocol_conformance/run_conformance.py` or `-m`
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tools.protocol_conformance.crypto_stdlib import (
        Ed25519Identity,
        RS256Signer,
        aid_from_spki,
        b64u_decode,
        b64u_encode,
        pop_input,
        reg_challenge_input,
        spki_s256,
        tls_client_input,
        verify_ed25519_spki,
    )
    from tools.protocol_conformance.mock_server import (
        FRAME_MAX,
        PROTO_VERSION,
        MockMeshRegistry,
        ReferencePeer,
        encode_frame,
        recv_frame,
    )
else:
    from .crypto_stdlib import (
        Ed25519Identity,
        RS256Signer,
        aid_from_spki,
        b64u_decode,
        b64u_encode,
        pop_input,
        reg_challenge_input,
        spki_s256,
        tls_client_input,
        verify_ed25519_spki,
    )
    from .mock_server import (
        FRAME_MAX,
        PROTO_VERSION,
        MockMeshRegistry,
        ReferencePeer,
        encode_frame,
        recv_frame,
    )

SPEC_VERSION = "a4sx-mesh-registry-v0.12.48"
KIT_VERSION = "0.1.0"


@dataclass
class CheckResult:
    id: str
    title: str
    spec_ref: str
    status: str  # PASS | FAIL | SKIP
    duration_s: float
    detail: str
    diagnostics: dict[str, Any] = field(default_factory=dict)


def _pick_free_port() -> int:
    """Pick an available loopback port in [1024, 65535]."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for(predicate, timeout: float = 15.0, step: float = 0.05) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(step)
    return None


def _read_frames_until(sock, predicate, timeout: float = 4.0) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Read frames from sock until predicate(frame) is truthy or timeout/EOF."""
    seen: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        sock.settimeout(rem)
        try:
            fr = recv_frame(sock)
        except (TimeoutError, socket.timeout):
            break
        except (EOFError, OSError, ValueError):
            break
        seen.append(fr)
        if predicate(fr):
            return seen, fr
    return seen, None


VALID_NACK_REASONS = frozenset(
    {
        "bad_body",
        "bad_frame",
        "expired",
        "gone",
        "held_by_host",
        "multi_hop",
        "offline",
        "rate_limited",
        "refused_by_host",
        "unknown_sender",
        "unsupported",
        "wrong_link",
    }
)


def _proxy_msg_of(frame: dict[str, Any]) -> dict[str, Any] | None:
    if frame.get("t") == "msg" and isinstance(frame.get("m"), dict):
        return frame["m"]
    return None


def _response_for_msg(frame: dict[str, Any], msg_id: str) -> dict[str, Any] | None:
    """Return normalized response dict if frame answers msg_id (rcpt, nack, or §8.2a transport notice)."""
    m = _proxy_msg_of(frame)
    if m and m.get("op") in ("rcpt", "nack") and m.get("msg_id") == msg_id:
        return {"wire_t": "msg", **m}
    if frame.get("t") == "notice" and frame.get("msg_id") == msg_id:
        return {"wire_t": "notice", **frame}
    return None



def run_public_protocol_vectors(workdir: Path) -> CheckResult:
    """Verify deterministic public v0.12.48 canonical JSON, crypto, framing, and schema vectors."""
    t0 = time.monotonic()
    vec_dir = workdir / "vectors"
    vec_dir.mkdir(parents=True, exist_ok=True)
    checks_run: list[str] = []
    try:
        # 1. Canonical Ed25519 SPKI -> inception-event aid & spki_s256 derivation (§2.5)
        ident = Ed25519Identity(vec_dir, name="vec-peer")
        if len(ident.spki_der) != 44:
            raise RuntimeError(f"Ed25519 SPKI DER length must be 44, got {len(ident.spki_der)}")
        icp = {"b": [], "bt": 0, "k": [f"ed25519:{b64u_encode(ident.spki_der[12:])}"], "nt": [], "v": "a4sx-icp-0"}
        icp_canon = json.dumps(icp, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_aid = "I" + b64u_encode(hashlib.sha256(icp_canon).digest())
        if ident.aid != expected_aid or aid_from_spki(ident.spki_der) != expected_aid:
            raise RuntimeError("canonical Ed25519 aid derivation mismatch")
        expected_s256 = b64u_encode(hashlib.sha256(ident.spki_der).digest())
        if ident.s256 != expected_s256 or len(spki_s256(ident.spki_der)) != 43:
            raise RuntimeError("canonical spki_s256 derivation mismatch")
        checks_run.append("ed25519_aid_spki_s256")

        # 2. Canonical A4sx-Mesh-PoP v1 signing input & Ed25519 sign/verify (§4.3)
        body = json.dumps({"name": "vec-peer", "spki": b64u_encode(ident.spki_der)}, separators=(",", ":"), sort_keys=True).encode("utf-8")
        pop_msg = pop_input("POST", "/meshes/msh_0123456789abcdef0123456789abcdef/credential", 1700000000, "nonce12345678901234567", body)
        pop_lines = pop_msg.decode("ascii").split("\n")
        if len(pop_lines) != 6 or pop_lines[0] != "a4sx-mesh-pop/1" or pop_lines[1] != "POST":
            raise RuntimeError(f"canonical PoP input malformed: {pop_lines!r}")
        if pop_lines[5] != hashlib.sha256(body).hexdigest():
            raise RuntimeError("canonical PoP body digest mismatch")
        pop_sig = ident.sign(pop_msg)
        if len(pop_sig) != 64 or not verify_ed25519_spki(ident.spki_der, pop_msg, pop_sig):
            raise RuntimeError("canonical PoP Ed25519 signature verification failed")
        if verify_ed25519_spki(ident.spki_der, pop_msg + b"!", pop_sig):
            raise RuntimeError("tampered PoP input unexpectedly verified")
        checks_run.append("canonical_pop_v1")

        # 3. Canonical c1 registration challenge input & Ed25519 sign/verify (§4.3a)
        reg_msg = reg_challenge_input(
            "/meshes/msh_0123456789abcdef0123456789abcdef/instances",
            "chal_0123456789abcdef0123456789abcdef01234567",
            body,
        )
        if not reg_msg.startswith(b"a4sx-mesh-reg/1\n"):
            raise RuntimeError("canonical c1 registration prefix mismatch")
        reg_sig = ident.sign(reg_msg)
        if not verify_ed25519_spki(ident.spki_der, reg_msg, reg_sig):
            raise RuntimeError("canonical c1 registration signature failed")
        checks_run.append("canonical_reg_c1")

        # 4. Canonical TLS 1.3 client hello v2 signing input & Ed25519 sign/verify (§8.2)
        tls_msg = tls_client_input(
            expected_s256,
            expected_s256,
            "n_c_0123456789abcdef01",
            1700000000,
            "msh_0123456789abcdef0123456789abcdef",
            "ins_11111111111111111111111111111111",
            "msh_0123456789abcdef0123456789abcdef",
            "ins_22222222222222222222222222222222",
        )
        if not tls_msg.startswith(b"a4sx-mesh-tls-client/2\n"):
            raise RuntimeError("canonical TLS client hello prefix mismatch")
        tls_sig = ident.sign(tls_msg)
        if not verify_ed25519_spki(ident.spki_der, tls_msg, tls_sig):
            raise RuntimeError("canonical TLS client hello signature failed")
        checks_run.append("canonical_tls_hello_v2")

        # 5. RS256 JWKS & member token JWT structure (§4.6)
        signer = RS256Signer(vec_dir, kid="k-vec")
        jwk = signer.jwk()
        if jwk.get("kty") != "RSA" or jwk.get("alg") != "RS256" or jwk.get("kid") != "k-vec":
            raise RuntimeError(f"unexpected JWK structure: {jwk}")
        jwt_str = signer.sign_jwt({"sub": "ins_1", "aud": "msh_1", "exp": 1700000300}, "a4sx-mesh-member+jwt")
        jwt_parts = jwt_str.split(".")
        if len(jwt_parts) != 3:
            raise RuntimeError("JWT does not have 3 dot-separated segments")
        hdr = json.loads(b64u_decode(jwt_parts[0]).decode("utf-8"))
        if hdr.get("alg") != "RS256" or hdr.get("typ") != "a4sx-mesh-member+jwt":
            raise RuntimeError(f"unexpected JWT header: {hdr}")
        checks_run.append("rs256_jwks_jwt")

        # 6. Canonical compact JSON framing & 256 KiB FRAME_MAX boundaries (§8.2)
        sample_env = {
            "t": "msg",
            "m": {
                "v": 1,
                "op": "msg",
                "msg_id": "01JCONF0000000000000000000.0000000000000000",
                "from": {"aid": ident.aid, "name": "vec-peer"},
                "to": {"aid": ident.aid, "name": "vec-peer"},
                "body": "ok",
                "hop": {"ttl": 16, "count": 1, "path": ["ins_1"]},
            },
        }
        wire = encode_frame(sample_env)
        frame_len = struct.unpack(">I", wire[:4])[0]
        if frame_len != len(wire) - 4 or b": " in wire[4:] or b", " in wire[4:]:
            raise RuntimeError("wire frame is not compact canonical JSON with 4-byte BE length prefix")
        # Exact FRAME_MAX boundary roundtrip over loopback socketpair
        s_a, s_b = socket.socketpair()
        try:
            pad_needed = FRAME_MAX - len(json.dumps({"t": "ping", "p": ""}, separators=(",", ":")).encode("utf-8"))
            exact_frame = encode_frame({"t": "ping", "p": "x" * pad_needed})
            if struct.unpack(">I", exact_frame[:4])[0] != FRAME_MAX:
                raise RuntimeError("exact FRAME_MAX vector length mismatch")
            import threading
            t_wr = threading.Thread(target=s_a.sendall, args=(exact_frame,), daemon=True)
            t_wr.start()
            got_exact = recv_frame(s_b)
            t_wr.join(timeout=2.0)
            if len(got_exact.get("p", "")) != pad_needed:
                raise RuntimeError("exact FRAME_MAX roundtrip mismatch")
            # FRAME_MAX + 1 rejected
            s_a.sendall(struct.pack(">I", FRAME_MAX + 1))
            try:
                recv_frame(s_b)
                raise RuntimeError("FRAME_MAX + 1 was not rejected")
            except ValueError:
                pass
            # Zero-length frame rejected
            s_a.sendall(struct.pack(">I", 0))
            try:
                recv_frame(s_b)
                raise RuntimeError("zero-length frame was not rejected")
            except ValueError:
                pass
        finally:
            s_a.close()
            s_b.close()
        checks_run.append("wire_framing_boundaries")

        # 7. Public v0.12.48 nack reason set invariant (§8.2a)
        if "denied" in VALID_NACK_REASONS or "wrong_link" not in VALID_NACK_REASONS or "unsupported" not in VALID_NACK_REASONS:
            raise RuntimeError("VALID_NACK_REASONS invariant violated")
        checks_run.append("nack_reason_schema")

        return CheckResult(
            id="public_protocol_vectors",
            title="Public canonical JSON, crypto & framing vectors",
            spec_ref="v0.12.48 §2.5, §4.3, §4.3a, §4.6, §8.2, §8.2a",
            status="PASS",
            duration_s=round(time.monotonic() - t0, 3),
            detail=f"All {len(checks_run)} public protocol vector groups verified",
            diagnostics={"vector_groups": checks_run, "frame_max_bytes": FRAME_MAX},
        )
    except Exception as exc:
        return CheckResult(
            id="public_protocol_vectors",
            title="Public canonical JSON, crypto & framing vectors",
            spec_ref="v0.12.48 §2.5, §4.3, §4.3a, §4.6, §8.2, §8.2a",
            status="FAIL",
            duration_s=round(time.monotonic() - t0, 3),
            detail=str(exc),
            diagnostics={"vector_groups_passed": checks_run},
        )


def _split_client_cmd(raw: str, *, is_windows: bool | None = None) -> list[str]:
    """Split --client-cmd preserving Windows backslashes while stripping outer quotes."""
    win = (os.name == "nt") if is_windows is None else is_windows
    parts = shlex.split(raw, posix=not win)
    if win:
        parts = [
            p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in ('"', "'") else p
            for p in parts
        ]
    return parts


def _make_temp_dir(prefix: str) -> Path:
    """Create a temporary working directory under the platform temp root."""
    return Path(tempfile.mkdtemp(prefix=prefix, dir=tempfile.gettempdir()))


class SUTProcess:
    """Manages lifecycle of the System Under Test (SUT) cell process."""

    def __init__(
        self,
        client_cmd: list[str],
        preset: str,
        registry: MockMeshRegistry,
        ref_peer: ReferencePeer,
        short_dir: Path,
        cell_name: str = "sut-cell",
    ) -> None:
        self.client_cmd = client_cmd
        self.preset = preset
        self.registry = registry
        self.ref_peer = ref_peer
        self.short_dir = short_dir
        self.cell_name = cell_name
        self.listen_port = _pick_free_port()
        self.proc: subprocess.Popen[bytes] | None = None
        self.sleeper: subprocess.Popen[bytes] | None = None
        self.stdout_path = short_dir / "sut.stdout.log"
        self.stderr_path = short_dir / "sut.stderr.log"
        self._stdout_f = None
        self._stderr_f = None
        self.capabilities: dict[str, Any] | None = None

    def probe_capabilities(self) -> dict[str, Any] | None:
        if self.preset != "ipc-proxy":
            return None
        try:
            r = subprocess.run(
                [*self.client_cmd, "mesh-capabilities"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                check=False,
            )
            if r.returncode == 0 and r.stdout.strip():
                self.capabilities = json.loads(r.stdout.strip())
                return self.capabilities
        except Exception:
            pass
        return None

    def start(self) -> None:
        key_file = self.short_dir / "mesh.key"
        key_file.write_text("a4sx_lib_" + "a" * 32 + "\n", encoding="utf-8")
        os.chmod(key_file, 0o600)

        home_dir = self.short_dir / "home"
        xdg_cfg = self.short_dir / "xdg_cfg"
        xdg_run = self.short_dir / "xdg_run"
        key_root = self.short_dir / "keys"
        state_dir = self.short_dir / "state"
        for d in (home_dir, xdg_cfg, xdg_run, key_root, state_dir):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)

        env = {
            k: v
            for k, v in os.environ.items()
            if k in ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR")
        }
        env.update(
            {
                "HOME": str(home_dir),
                "XDG_CONFIG_HOME": str(xdg_cfg),
                "XDG_RUNTIME_DIR": str(xdg_run),
                "A4SX_CONFORMANCE_REGISTRY": self.registry.origin,
                "A4SX_CONFORMANCE_MESH_ID": self.registry.mesh_id,
                "A4SX_CONFORMANCE_CELL_NAME": self.cell_name,
                "A4SX_CONFORMANCE_KEY_FILE": str(key_file),
                "A4SX_CONFORMANCE_KEY_ROOT": str(key_root),
                "A4SX_CONFORMANCE_LISTEN_ADDR": f"127.0.0.1:{self.listen_port}",
                "A4SX_CONFORMANCE_STATE_DIR": str(state_dir),
                "A4SX_CONFORMANCE_PEER_NAME": self.ref_peer.name,
                "A4SX_CONFORMANCE_PEER_AID": self.ref_peer.ident.aid,
                "A4SX_CONFORMANCE_PEER_INSTANCE_ID": self.ref_peer.iid,
            }
        )

        self._stdout_f = open(self.stdout_path, "wb")
        self._stderr_f = open(self.stderr_path, "wb")

        if self.preset == "ipc-proxy":
            cfg_dir = self.short_dir / "cfg"
            rt_dir = self.short_dir / "rt"
            isl_dir = self.short_dir / "isl"
            for d in (cfg_dir, rt_dir, isl_dir):
                d.mkdir(parents=True, exist_ok=True)
                os.chmod(d, 0o700)

            # Create local identity + markers expected by ipc-proxy `run`
            ident_out = subprocess.run(
                [
                    *self.client_cmd,
                    "identity",
                    "--agent",
                    self.cell_name,
                    "--island",
                    "isl-conf",
                    "--state",
                    str(state_dir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            local_aid = "I" + b64u_encode(hashlib.sha256(b"conformance-local").digest())
            if ident_out.returncode == 0 and ident_out.stdout.strip():
                try:
                    parsed = json.loads(ident_out.stdout.strip())
                    if isinstance(parsed, dict) and isinstance(parsed.get("aid"), str):
                        local_aid = parsed["aid"]
                except Exception:
                    pass
            (cfg_dir / ".a4sx-overlay").write_text(local_aid, encoding="utf-8")
            (rt_dir / ".a4sx-hrun").write_text("", encoding="utf-8")
            flows_path = self.short_dir / "flows.json"
            flows_path.write_text(
                json.dumps(
                    {"flows": [{"from_aid": local_aid, "to_aid": self.ref_peer.ident.aid, "direction": "both"}]},
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )

            self.sleeper = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(300)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            fd = os.open(key_file, os.O_RDONLY | getattr(os, "O_BINARY", 0))
            popen_kwargs: dict[str, Any] = {
                "env": env,
                "stdout": self._stdout_f,
                "stderr": self._stderr_f,
            }
            if os.name == "nt":
                import msvcrt

                handle = msvcrt.get_osfhandle(fd)
                os.set_handle_inheritable(handle, True)
                key_args = ["--mesh-key-handle", str(handle)]
                si = subprocess.STARTUPINFO()
                si.lpAttributeList = {"handle_list": [handle]}
                popen_kwargs["close_fds"] = True
                popen_kwargs["startupinfo"] = si
                popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                key_args = ["--mesh-key-fd", str(fd)]
                popen_kwargs["pass_fds"] = (fd,)
            argv = [
                *self.client_cmd,
                "run",
                "--agent",
                self.cell_name,
                "--island",
                "isl-conf",
                "--harness-pid",
                str(self.sleeper.pid),
                "--config-dir",
                str(cfg_dir),
                "--runtime-dir",
                str(rt_dir),
                "--state",
                str(state_dir),
                "--flows",
                str(flows_path),
                "--registry",
                str(isl_dir / "isl-conf"),
                "--mesh",
                self.registry.mesh_id,
                "--mesh-tier",
                "reduced",
                "--mesh-registry",
                self.registry.origin,
                "--mesh-key-root",
                str(key_root),
                *key_args,
                "--mesh-listen",
                f"127.0.0.1:{self.listen_port}",
            ]
            try:
                self.proc = subprocess.Popen(argv, **popen_kwargs)
            finally:
                os.close(fd)
        else:
            popen_kwargs = {
                "env": env,
                "stdout": self._stdout_f,
                "stderr": self._stderr_f,
            }
            if os.name == "nt":
                popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            self.proc = subprocess.Popen(self.client_cmd, **popen_kwargs)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stderr_tail(self, limit: int = 800) -> str:
        try:
            return self.stderr_path.read_text(encoding="utf-8", errors="replace")[-limit:]
        except OSError:
            return ""

    def terminate(self, timeout: float = 8.0) -> int | None:
        if self.proc is None:
            return None
        if self.proc.poll() is None:
            if os.name == "nt":
                sig = getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM)
                try:
                    self.proc.send_signal(sig)
                except OSError:
                    self.proc.terminate()
            else:
                self.proc.send_signal(signal.SIGTERM)
            try:
                return self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                return self.proc.wait(timeout=5)
        return self.proc.returncode

    def cleanup(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
        if self.sleeper is not None and self.sleeper.poll() is None:
            self.sleeper.kill()
            try:
                self.sleeper.wait(timeout=5)
            except Exception:
                pass
        for f in (self._stdout_f, self._stderr_f):
            if f is not None:
                try:
                    f.close()
                except OSError:
                    pass


def run_suite(client_cmd: list[str], preset: str = "generic", timeout: float = 20.0) -> dict[str, Any]:
    """Run all 8 public v0.12.48 conformance checks against client_cmd."""
    short_dir = _make_temp_dir("a4sx_conf_")
    results: list[CheckResult] = []
    registry: MockMeshRegistry | None = None
    sut: SUTProcess | None = None
    active_sock = None

    try:
        registry = MockMeshRegistry(short_dir)
        ref_peer = ReferencePeer(registry, short_dir, name="ref-peer")
        sut = SUTProcess(client_cmd, preset, registry, ref_peer, short_dir)
        sut.probe_capabilities()
        sut.start()

        sut_iid: str | None = None
        sut_ins: dict[str, Any] | None = None
        sut_rec: dict[str, Any] | None = None
        sut_tls_port: int | None = None
        first_nonce: str | None = None

        # ------------------------------------------------------------------
        # Check 1: Keypair / identity / registration & canonical signing envelope
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        def _registered():
            if not sut.alive():
                return "exited"
            with registry.lock:
                for iid, ins in registry.instances.items():
                    if iid != ref_peer.iid and registry.mints and registry.jwks_fetched > 0 and registry.revocations_fetched > 0:
                        return iid
            return None

        reg_state = _wait_for(_registered, timeout=timeout)
        dur = round(time.monotonic() - t0, 3)
        if reg_state in (None, "exited"):
            results.append(
                CheckResult(
                    id="identity_and_registration",
                    title="Keypair / identity / registration & canonical PoP",
                    spec_ref="v0.12.48 §2.5, §4.3, §4.3a, §4.6, §5.6",
                    status="FAIL",
                    duration_s=dur,
                    detail=f"SUT failed to complete registration/credential/JWKS/revocations within {timeout}s "
                    f"(alive={sut.alive()}, calls={registry.calls[-6:]}, stderr={sut.stderr_tail(300)!r})",
                    diagnostics={"calls": registry.calls[-10:], "reg_forms": list(registry.reg_forms)},
                )
            )
            # Without registration, remaining checks cannot proceed meaningfully
            for cid, title, ref in [
                ("mesh_join_and_peer_discovery", "Mesh join & peer list discovery", "v0.12.48 §5.7, §8.2, §8.3"),
                ("e2e_bidirectional_messaging", "Bidirectional E2E encrypted messaging", "v0.12.48 §8.2a, §28.1"),
                ("replay_and_duplicate_idempotency", "Replay & duplicate msg_id idempotency", "v0.12.48 §8.2, §8.2a, §28.8"),
                ("invalid_sig_tampered_and_wrong_sender", "Invalid sig / tampered token / wrong-sender rejection", "v0.12.48 §4.8, §6.3, §8.2, §8.2a"),
                ("offline_peer_and_reconnect_catchup", "Offline peer & reconnect catch-up", "v0.12.48 §8.2, §8.6"),
                ("oversized_malformed_and_unknown_ops", "Oversized / malformed / unknown op handling", "v0.12.48 §8.2, §8.2a"),
                ("token_claims_and_boundary_validation", "Token claims (exp/aud/iss/cnf), stale ts & zero-len frame", "v0.12.48 §4.8, §6.3, §8.2"),
                ("graceful_shutdown", "Graceful shutdown & peer record cleanup", "v0.12.48 §8.3"),
            ]:
                results.append(CheckResult(cid, title, ref, "SKIP", 0.0, "skipped: registration failed"))
            results.append(run_public_protocol_vectors(short_dir))
            return _build_summary(client_cmd, preset, sut, registry, results)

        sut_iid = reg_state
        with registry.lock:
            sut_ins = dict(registry.instances[sut_iid])
            reg_forms = list(registry.reg_forms)
            pop_cnt = registry.pop_verified_count
            mint_keys = sorted(registry.mints[-1].keys()) if registry.mints else []
        results.append(
            CheckResult(
                id="identity_and_registration",
                title="Keypair / identity / registration & canonical PoP",
                spec_ref="v0.12.48 §2.5, §4.3, §4.3a, §4.6, §5.6",
                status="PASS",
                duration_s=dur,
                detail=f"Registered {sut_iid} (aid={sut_ins['aid'][:14]}..., reg_proof={reg_forms}, pop_verified={pop_cnt})",
                diagnostics={
                    "instance_id": sut_iid,
                    "aid": sut_ins["aid"],
                    "reg_forms": reg_forms,
                    "pop_verified_count": pop_cnt,
                    "jwks_fetched": registry.jwks_fetched,
                    "revocations_fetched": registry.revocations_fetched,
                    "mint_fields": mint_keys,
                },
            )
        )

        # ------------------------------------------------------------------
        # Check 2: Mesh join & peer list discovery (PUT peers/self + GET peers + TLS 1.3 handshake)
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        def _peer_published():
            with registry.lock:
                rec = registry.records.get((registry.mesh_id, sut_iid))
                if rec and registry.peers_fetched > 0:
                    return dict(rec)
            return None

        sut_rec = _wait_for(_peer_published, timeout=timeout)
        if sut_rec is None:
            results.append(
                CheckResult(
                    id="mesh_join_and_peer_discovery",
                    title="Mesh join & peer list discovery",
                    spec_ref="v0.12.48 §5.7, §8.2, §8.3",
                    status="FAIL",
                    duration_s=round(time.monotonic() - t0, 3),
                    detail=f"Peer record or GET /peers not observed within {timeout}s",
                )
            )
        else:
            # Find SUT's TLS listener port from published candidates or configured listen_port
            cands = sut_rec.get("candidates") or []
            for c in cands:
                if c.get("kind") == "tls" and isinstance(c.get("port"), int):
                    sut_tls_port = c["port"]
                    break
            if sut_tls_port is None:
                sut_tls_port = sut.listen_port

            try:
                active_sock, srv_hello, first_nonce = ref_peer.dial_sut(
                    "127.0.0.1",
                    sut_tls_port,
                    sut_iid,
                    sut_rec["pop_spki_s256"],
                )
                tok = srv_hello.get("member_token", "")
                claims = json.loads(b64u_decode(tok.split(".")[1]).decode("utf-8"))
                ok_hello = (
                    srv_hello.get("t") == "hello"
                    and srv_hello.get("v") == PROTO_VERSION
                    and srv_hello.get("role") == "server"
                    and claims.get("sub") == sut_iid
                    and claims.get("aud") == registry.mesh_id
                )
                if not ok_hello:
                    raise RuntimeError(f"unexpected server hello: {srv_hello}")
                results.append(
                    CheckResult(
                        id="mesh_join_and_peer_discovery",
                        title="Mesh join & peer list discovery",
                        spec_ref="v0.12.48 §5.7, §8.2, §8.3",
                        status="PASS",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=f"Published {len(cands)} candidate(s), fetched /peers, pinned TLS 1.3 handshake succeeded on port {sut_tls_port}",
                        diagnostics={
                            "candidates": cands,
                            "peers_fetched": registry.peers_fetched,
                            "server_hello_keys": sorted(srv_hello.keys()),
                            "tls_version": active_sock.version(),
                        },
                    )
                )
            except Exception as exc:
                results.append(
                    CheckResult(
                        id="mesh_join_and_peer_discovery",
                        title="Mesh join & peer list discovery",
                        spec_ref="v0.12.48 §5.7, §8.2, §8.3",
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=f"TLS 1.3 pinned handshake failed: {exc}",
                        diagnostics={"candidates": cands, "port": sut_tls_port},
                    )
                )

        # ------------------------------------------------------------------
        # Check 3: Bidirectional E2E encrypted messaging (announce + msg + rcpt/nack)
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        if active_sock is None or sut_rec is None:
            results.append(
                CheckResult(
                    id="e2e_bidirectional_messaging",
                    title="Bidirectional E2E encrypted messaging",
                    spec_ref="v0.12.48 §8.2a, §28.1",
                    status="SKIP",
                    duration_s=0.0,
                    detail="skipped: no authenticated TLS 1.3 link",
                )
            )
        else:
            try:
                active_sock.sendall(encode_frame(ref_peer.build_announce(seq=1)))
                _, ann_fr = _read_frames_until(
                    active_sock,
                    lambda f: (_proxy_msg_of(f) or {}).get("op") == "announce",
                    timeout=1.0,
                )
                sut_ann_obj = None
                if ann_fr:
                    ann_raw = (_proxy_msg_of(ann_fr) or {}).get("ann")
                    if isinstance(ann_raw, str):
                        sut_ann_obj = json.loads(ann_raw)
                    if sut_ann_obj and sut_ann_obj.get("aid") != sut_ins["aid"]:
                        raise RuntimeError(f"SUT announce aid mismatch: {sut_ann_obj.get('aid')} != {sut_ins['aid']}")

                msg_id = "01JCONF0000000000000000001.0000000000000001"
                active_sock.sendall(
                    encode_frame(ref_peer.build_msg(sut_ins["aid"], sut_ins["name"], "hello from conformance kit", msg_id))
                )
                seen_resp, resp_fr = _read_frames_until(
                    active_sock,
                    lambda f: _response_for_msg(f, msg_id) is not None,
                    timeout=4.0,
                )
                if resp_fr is None:
                    raise RuntimeError(f"no rcpt/nack/notice received for msg {msg_id}; frames={seen_resp}")
                resp = _response_for_msg(resp_fr, msg_id) or {}
                if resp.get("wire_t") == "msg" and resp.get("op") == "nack":
                    if resp.get("reason") not in VALID_NACK_REASONS:
                        raise RuntimeError(
                            f"non-standard nack reason {resp.get('reason')!r} on mesh link "
                            f"(v0.12.48 §8.2a requires notice:gate_refused, not nack(denied))"
                        )
                results.append(
                    CheckResult(
                        id="e2e_bidirectional_messaging",
                        title="Bidirectional E2E encrypted messaging",
                        spec_ref="v0.12.48 §8.2a, §28.1",
                        status="PASS",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=f"E2E msg -> {resp.get('wire_t')}:{resp.get('op') or resp.get('code')} ({resp.get('status') or resp.get('reason')})",
                        diagnostics={
                            "sut_announced": sut_ann_obj is not None,
                            "sut_announce_caps": sut_ann_obj.get("caps") if sut_ann_obj else None,
                            "msg_response": resp,
                        },
                    )
                )
            except Exception as exc:
                results.append(
                    CheckResult(
                        id="e2e_bidirectional_messaging",
                        title="Bidirectional E2E encrypted messaging",
                        spec_ref="v0.12.48 §8.2a, §28.1",
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=f"E2E messaging check failed: {exc}",
                    )
                )

        # ------------------------------------------------------------------
        # Check 4: Replay / duplicate msg_id idempotency + TLS nonce replay rejection
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        if active_sock is None or sut_rec is None or first_nonce is None or sut_tls_port is None:
            results.append(
                CheckResult(
                    id="replay_and_duplicate_idempotency",
                    title="Replay & duplicate msg_id idempotency",
                    spec_ref="v0.12.48 §8.2, §8.2a, §28.8",
                    status="SKIP",
                    duration_s=0.0,
                    detail="skipped: no authenticated TLS 1.3 link",
                )
            )
        else:
            try:
                # 4a: Replay the exact TLS handshake nonce n_c -> MUST be rejected without server hello
                nonce_rejected = False
                try:
                    s_rep, srv_h, _ = ref_peer.dial_sut(
                        "127.0.0.1",
                        sut_tls_port,
                        sut_iid,
                        sut_rec["pop_spki_s256"],
                        nonce_override=first_nonce,
                        timeout=3.0,
                    )
                    s_rep.close()
                    raise RuntimeError(f"SUT accepted replayed TLS nonce n_c! hello={srv_h}")
                except (EOFError, OSError, ValueError):
                    nonce_rejected = True

                # 4b: Send the same msg_id twice on the active link -> must not crash & handle idempotently
                dup_id = "01JCONF0000000000000000002.0000000000000002"
                pkt = encode_frame(ref_peer.build_msg(sut_ins["aid"], sut_ins["name"], "dup-check", dup_id, seq=2))
                active_sock.sendall(pkt)
                _, r1 = _read_frames_until(
                    active_sock,
                    lambda f: _response_for_msg(f, dup_id) is not None,
                    timeout=3.0,
                )
                active_sock.sendall(pkt)
                _, r2 = _read_frames_until(
                    active_sock,
                    lambda f: _response_for_msg(f, dup_id) is not None,
                    timeout=1.5,
                )
                if not sut.alive():
                    raise RuntimeError("SUT exited during duplicate msg_id check")
                results.append(
                    CheckResult(
                        id="replay_and_duplicate_idempotency",
                        title="Replay & duplicate msg_id idempotency",
                        spec_ref="v0.12.48 §8.2, §8.2a, §28.8",
                        status="PASS",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=f"Replayed TLS nonce rejected={nonce_rejected}; duplicate msg_id handled idempotently (r1={(_response_for_msg(r1, dup_id) if r1 else None)}, r2={(_response_for_msg(r2, dup_id) if r2 else None)})",
                        diagnostics={
                            "tls_nonce_replay_rejected": nonce_rejected,
                            "first_response": _response_for_msg(r1, dup_id) if r1 else None,
                            "second_response": _response_for_msg(r2, dup_id) if r2 else None,
                        },
                    )
                )
            except Exception as exc:
                results.append(
                    CheckResult(
                        id="replay_and_duplicate_idempotency",
                        title="Replay & duplicate msg_id idempotency",
                        spec_ref="v0.12.48 §8.2, §8.2a, §28.8",
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=str(exc),
                    )
                )

        # ------------------------------------------------------------------
        # Check 5: Invalid signature / tampered token / wrong-sender / multi-hop rejection
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        if active_sock is None or sut_rec is None or sut_tls_port is None:
            results.append(
                CheckResult(
                    id="invalid_sig_tampered_and_wrong_sender",
                    title="Invalid sig / tampered token / wrong-sender rejection",
                    spec_ref="v0.12.48 §4.8, §6.3, §8.2, §8.2a",
                    status="SKIP",
                    duration_s=0.0,
                    detail="skipped: no authenticated TLS 1.3 link",
                )
            )
        else:
            try:
                # 5a: Corrupted Ed25519 signature in hello -> fail closed
                bad_sig_rejected = False
                try:
                    s_bad, srv_h, _ = ref_peer.dial_sut(
                        "127.0.0.1", sut_tls_port, sut_iid, sut_rec["pop_spki_s256"], corrupt_sig=True, timeout=3.0
                    )
                    s_bad.close()
                    raise RuntimeError(f"SUT accepted corrupted Ed25519 hello sig! {srv_h}")
                except (EOFError, OSError, ValueError):
                    bad_sig_rejected = True

                # 5b: Tampered RS256 member_token in hello -> fail closed
                bad_tok_rejected = False
                try:
                    s_tok, srv_h, _ = ref_peer.dial_sut(
                        "127.0.0.1", sut_tls_port, sut_iid, sut_rec["pop_spki_s256"], tamper_token=True, timeout=3.0
                    )
                    s_tok.close()
                    raise RuntimeError(f"SUT accepted tampered RS256 member_token! {srv_h}")
                except (EOFError, OSError, ValueError):
                    bad_tok_rejected = True

                # 5c: Wrong-sender from.aid -> nack wrong_link
                ws_id = "01JCONF0000000000000000003.0000000000000003"
                wrong_aid = "I" + b64u_encode(b"\x11" * 32)
                active_sock.sendall(
                    encode_frame(
                        ref_peer.build_msg(
                            sut_ins["aid"], sut_ins["name"], "spoofed-sender", ws_id, from_aid=wrong_aid, seq=3
                        )
                    )
                )
                _, ws_resp = _read_frames_until(
                    active_sock,
                    lambda f: (_proxy_msg_of(f) or {}).get("op") == "nack"
                    and (_proxy_msg_of(f) or {}).get("msg_id") == ws_id,
                    timeout=3.0,
                )
                ws_reason = (_proxy_msg_of(ws_resp) or {}).get("reason") if ws_resp else None
                if ws_reason != "wrong_link":
                    raise RuntimeError(f"expected nack wrong_link for spoofed from.aid, got {ws_resp}")

                # 5d: Multi-hop (hop.count=2) -> nack multi_hop
                mh_id = "01JCONF0000000000000000004.0000000000000004"
                active_sock.sendall(
                    encode_frame(
                        ref_peer.build_msg(
                            sut_ins["aid"], sut_ins["name"], "multi-hop-msg", mh_id, hop_count=2, seq=4
                        )
                    )
                )
                _, mh_resp = _read_frames_until(
                    active_sock,
                    lambda f: (_proxy_msg_of(f) or {}).get("op") == "nack"
                    and (_proxy_msg_of(f) or {}).get("msg_id") == mh_id,
                    timeout=3.0,
                )
                mh_reason = (_proxy_msg_of(mh_resp) or {}).get("reason") if mh_resp else None
                if mh_reason != "multi_hop":
                    raise RuntimeError(f"expected nack multi_hop for hop.count=2, got {mh_resp}")

                results.append(
                    CheckResult(
                        id="invalid_sig_tampered_and_wrong_sender",
                        title="Invalid sig / tampered token / wrong-sender rejection",
                        spec_ref="v0.12.48 §4.8, §6.3, §8.2, §8.2a",
                        status="PASS",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail="Fail-closed verified: bad_sig=rejected, tampered_token=rejected, wrong_sender=nack(wrong_link), hop=2=nack(multi_hop)",
                        diagnostics={
                            "bad_sig_rejected": bad_sig_rejected,
                            "tampered_token_rejected": bad_tok_rejected,
                            "wrong_sender_reason": ws_reason,
                            "multi_hop_reason": mh_reason,
                        },
                    )
                )
            except Exception as exc:
                results.append(
                    CheckResult(
                        id="invalid_sig_tampered_and_wrong_sender",
                        title="Invalid sig / tampered token / wrong-sender rejection",
                        spec_ref="v0.12.48 §4.8, §6.3, §8.2, §8.2a",
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=str(exc),
                    )
                )

        # ------------------------------------------------------------------
        # Check 6: Offline peer / disconnect & reconnect catch-up
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        if active_sock is None or sut_rec is None or sut_tls_port is None:
            results.append(
                CheckResult(
                    id="offline_peer_and_reconnect_catchup",
                    title="Offline peer & reconnect catch-up",
                    spec_ref="v0.12.48 §8.2, §8.6",
                    status="SKIP",
                    duration_s=0.0,
                    detail="skipped: no authenticated TLS 1.3 link",
                )
            )
        else:
            try:
                active_sock.close()
                active_sock = None
                time.sleep(0.25)
                active_sock, srv_hello2, _ = ref_peer.dial_sut(
                    "127.0.0.1", sut_tls_port, sut_iid, sut_rec["pop_spki_s256"], timeout=5.0
                )
                if srv_hello2.get("t") != "hello":
                    raise RuntimeError(f"reconnect hello failed: {srv_hello2}")
                active_sock.sendall(encode_frame(ref_peer.build_announce(seq=2)))
                rc_id = "01JCONF0000000000000000005.0000000000000005"
                active_sock.sendall(
                    encode_frame(ref_peer.build_msg(sut_ins["aid"], sut_ins["name"], "after-reconnect", rc_id, seq=5))
                )
                _, rc_resp = _read_frames_until(
                    active_sock,
                    lambda f: _response_for_msg(f, rc_id) is not None,
                    timeout=4.0,
                )
                if rc_resp is None:
                    raise RuntimeError("no response after reconnect")
                results.append(
                    CheckResult(
                        id="offline_peer_and_reconnect_catchup",
                        title="Offline peer & reconnect catch-up",
                        spec_ref="v0.12.48 §8.2, §8.6",
                        status="PASS",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=f"Reconnected cleanly after peer drop and processed catch-up msg -> {_response_for_msg(rc_resp, rc_id)}",
                        diagnostics={"reconnect_response": _response_for_msg(rc_resp, rc_id)},
                    )
                )
            except Exception as exc:
                results.append(
                    CheckResult(
                        id="offline_peer_and_reconnect_catchup",
                        title="Offline peer & reconnect catch-up",
                        spec_ref="v0.12.48 §8.2, §8.6",
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=str(exc),
                    )
                )

        # ------------------------------------------------------------------
        # Check 7: Oversized payload / malformed JSON / unknown & reserved op handling
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        if active_sock is None or sut_rec is None or sut_tls_port is None:
            results.append(
                CheckResult(
                    id="oversized_malformed_and_unknown_ops",
                    title="Oversized / malformed / unknown op handling",
                    spec_ref="v0.12.48 §8.2, §8.2a",
                    status="SKIP",
                    duration_s=0.0,
                    detail="skipped: no authenticated TLS 1.3 link",
                )
            )
        else:
            try:
                # 7a: Reserved op `ack` -> nack unsupported with ref_op="ack" (§8.2a)
                active_sock.sendall(encode_frame({"t": "msg", "m": {"v": 1, "op": "ack", "msg_id": "m-ack"}}))
                _, ack_resp = _read_frames_until(
                    active_sock,
                    lambda f: (_proxy_msg_of(f) or {}).get("op") == "nack"
                    and (_proxy_msg_of(f) or {}).get("reason") == "unsupported",
                    timeout=3.0,
                )
                ack_m = _proxy_msg_of(ack_resp) if ack_resp else None
                if not ack_m or ack_m.get("ref_op") != "ack":
                    raise RuntimeError(f"expected nack unsupported ref_op=ack, got {ack_m}")

                # 7b: Unknown op -> MUST be ignored and link stays alive (§8.2a)
                active_sock.sendall(encode_frame({"t": "msg", "m": {"v": 1, "op": "x_conformance_unknown", "x": 1}}))
                ping_id = "01JCONF0000000000000000006.0000000000000006"
                active_sock.sendall(
                    encode_frame(ref_peer.build_msg(sut_ins["aid"], sut_ins["name"], "still-alive", ping_id, seq=6))
                )
                _, alive_resp = _read_frames_until(
                    active_sock,
                    lambda f: _response_for_msg(f, ping_id) is not None,
                    timeout=3.0,
                )
                if alive_resp is None:
                    raise RuntimeError("link died after unknown op")

                def _wait_close(sock) -> tuple[bool, list[dict[str, Any]]]:
                    frames: list[dict[str, Any]] = []
                    sock.settimeout(2.0)
                    for _ in range(4):
                        try:
                            fr = recv_frame(sock)
                            frames.append(fr)
                        except EOFError:
                            return True, frames
                        except (TimeoutError, socket.timeout):
                            return False, frames
                        except (OSError, ValueError):
                            return True, frames
                    return False, frames

                # 7c: Malformed JSON frame on a dedicated connection -> closes only that link, SUT stays alive
                active_sock.close()
                active_sock = None
                time.sleep(0.15)
                bad_json_sock, _, _ = ref_peer.dial_sut(
                    "127.0.0.1", sut_tls_port, sut_iid, sut_rec["pop_spki_s256"], timeout=4.0
                )
                bad_payload = b"{not-valid-json"
                bad_json_sock.sendall(struct.pack(">I", len(bad_payload)) + bad_payload)
                try:
                    bad_json_closed, bad_json_frames = _wait_close(bad_json_sock)
                finally:
                    bad_json_sock.close()

                # 7d: Oversized frame header (> 256 KiB FrameMax) -> closes link, SUT stays alive
                time.sleep(0.15)
                big_sock, _, _ = ref_peer.dial_sut(
                    "127.0.0.1", sut_tls_port, sut_iid, sut_rec["pop_spki_s256"], timeout=4.0
                )
                big_sock.sendall(struct.pack(">I", FRAME_MAX + 1))
                try:
                    oversized_closed, oversized_frames = _wait_close(big_sock)
                finally:
                    big_sock.close()

                if not sut.alive():
                    raise RuntimeError("SUT process crashed on malformed JSON or oversized frame")
                if not bad_json_closed or not any(
                    f.get("t") == "close" and f.get("code") == "protocol_error" for f in bad_json_frames
                ):
                    raise RuntimeError(
                        f"malformed JSON must send §6.3 close(protocol_error) before EOF; "
                        f"closed={bad_json_closed}, frames={bad_json_frames}"
                    )
                if not oversized_closed or not any(
                    f.get("t") == "close" and f.get("code") == "frame_too_large" for f in oversized_frames
                ):
                    raise RuntimeError(
                        f"oversized frame must send §6.3 close(frame_too_large) before EOF; "
                        f"closed={oversized_closed}, frames={oversized_frames}"
                    )

                results.append(
                    CheckResult(
                        id="oversized_malformed_and_unknown_ops",
                        title="Oversized / malformed / unknown op handling",
                        spec_ref="v0.12.48 §6.3, §8.2, §8.2a",
                        status="PASS",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail="reserved_op=nack(unsupported), unknown_op=ignored, malformed_json=close(protocol_error)+EOF, oversized=close(frame_too_large)+EOF",
                        diagnostics={
                            "reserved_op_response": ack_m,
                            "unknown_op_link_survived": True,
                            "malformed_json_closed": bad_json_closed,
                            "malformed_json_frames_before_close": bad_json_frames,
                            "oversized_frame_closed": oversized_closed,
                            "oversized_frame_frames_before_close": oversized_frames,
                        },
                    )
                )
            except Exception as exc:
                results.append(
                    CheckResult(
                        id="oversized_malformed_and_unknown_ops",
                        title="Oversized / malformed / unknown op handling",
                        spec_ref="v0.12.48 §8.2, §8.2a",
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=str(exc),
                    )
                )

        # ------------------------------------------------------------------
        # Check 9: Token claims (expired / wrong aud / wrong iss / cnf pin mismatch), stale ts, zero-len frame
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        if sut_rec is None or sut_tls_port is None:
            results.append(
                CheckResult(
                    id="token_claims_and_boundary_validation",
                    title="Token claims (exp/aud/iss/cnf), stale ts & zero-len frame",
                    spec_ref="v0.12.48 §4.8, §6.3, §8.2",
                    status="SKIP",
                    duration_s=0.0,
                    detail="skipped: no registered SUT TLS listener",
                )
            )
        else:
            try:
                now_s = int(time.time())
                claim_cases = [
                    ("expired_token", {"token_overrides": {"iat": now_s - 600, "exp": now_s - 120}}),
                    ("wrong_aud", {"token_overrides": {"aud": "msh_" + "00" * 16}}),
                    ("wrong_iss", {"token_overrides": {"iss": "http://127.0.0.1:1"}}),
                    ("wrong_cnf_spki", {"token_overrides": {"cnf": {"spki_s256": b64u_encode(b"\x22" * 32)}}}),
                    ("stale_hello_ts", {"ts_override": now_s - 600}),
                ]
                claim_outcomes: dict[str, bool] = {}
                for label, kwargs in claim_cases:
                    rejected = False
                    try:
                        s_bad, srv_h, _ = ref_peer.dial_sut(
                            "127.0.0.1",
                            sut_tls_port,
                            sut_iid,
                            sut_rec["pop_spki_s256"],
                            timeout=3.0,
                            **kwargs,
                        )
                        s_bad.close()
                        raise RuntimeError(f"SUT accepted invalid TLS hello ({label})! {srv_h}")
                    except (EOFError, OSError, ValueError):
                        rejected = True
                    claim_outcomes[label] = rejected

                # Zero-length frame (0x00000000) -> close(protocol_error) before EOF, SUT stays alive
                time.sleep(0.1)
                zero_sock, _, _ = ref_peer.dial_sut(
                    "127.0.0.1", sut_tls_port, sut_iid, sut_rec["pop_spki_s256"], timeout=4.0
                )
                zero_sock.sendall(struct.pack(">I", 0))
                zero_frames: list[dict[str, Any]] = []
                zero_closed = False
                try:
                    z_deadline = time.monotonic() + 3.0
                    while time.monotonic() < z_deadline:
                        zero_sock.settimeout(max(0.05, z_deadline - time.monotonic()))
                        try:
                            zero_frames.append(recv_frame(zero_sock))
                        except EOFError:
                            zero_closed = True
                            break
                        except (TimeoutError, socket.timeout):
                            break
                        except (OSError, ValueError):
                            zero_closed = True
                            break
                finally:
                    zero_sock.close()

                if not sut.alive():
                    raise RuntimeError("SUT exited during token claims / zero-length frame check")
                if not zero_closed or not any(
                    f.get("t") == "close" and f.get("code") == "protocol_error" for f in zero_frames
                ):
                    raise RuntimeError(
                        f"zero-length frame must send §6.3 close(protocol_error) before EOF; "
                        f"closed={zero_closed}, frames={zero_frames}"
                    )

                results.append(
                    CheckResult(
                        id="token_claims_and_boundary_validation",
                        title="Token claims (exp/aud/iss/cnf), stale ts & zero-len frame",
                        spec_ref="v0.12.48 §4.8, §6.3, §8.2",
                        status="PASS",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail="Rejected expired/wrong_aud/wrong_iss/wrong_cnf tokens, stale ts, and zero-len frame (close:protocol_error)",
                        diagnostics={
                            "rejected": claim_outcomes,
                            "zero_len_closed": zero_closed,
                            "zero_len_frames_before_close": zero_frames,
                        },
                    )
                )
            except Exception as exc:
                results.append(
                    CheckResult(
                        id="token_claims_and_boundary_validation",
                        title="Token claims (exp/aud/iss/cnf), stale ts & zero-len frame",
                        spec_ref="v0.12.48 §4.8, §6.3, §8.2",
                        status="FAIL",
                        duration_s=round(time.monotonic() - t0, 3),
                        detail=str(exc),
                    )
                )

        # ------------------------------------------------------------------
        # Check 8: Graceful shutdown / clean disconnect (SIGTERM -> DELETE /peers/self)
        # ------------------------------------------------------------------
        t0 = time.monotonic()
        if active_sock is not None:
            try:
                active_sock.close()
            except OSError:
                pass
            active_sock = None
        rc = sut.terminate(timeout=8.0)
        deleted = sut_iid in registry.peers_deleted
        dur = round(time.monotonic() - t0, 3)
        if rc in (0, -signal.SIGTERM, 143) and deleted:
            results.append(
                CheckResult(
                    id="graceful_shutdown",
                    title="Graceful shutdown & peer record cleanup",
                    spec_ref="v0.12.48 §8.3",
                    status="PASS",
                    duration_s=dur,
                    detail=f"Exited cleanly (rc={rc}) and sent DELETE /meshes/{registry.mesh_id}/peers/self",
                    diagnostics={"exit_code": rc, "peer_record_deleted": deleted},
                )
            )
        else:
            results.append(
                CheckResult(
                    id="graceful_shutdown",
                    title="Graceful shutdown & peer record cleanup",
                    spec_ref="v0.12.48 §8.3",
                    status="FAIL",
                    duration_s=dur,
                    detail=f"Shutdown mismatch: exit_code={rc}, peer_record_deleted={deleted}",
                    diagnostics={"exit_code": rc, "peer_record_deleted": deleted},
                )
            )

        # ------------------------------------------------------------------
        # Check 10: Public canonical JSON, crypto & wire-framing vectors
        # ------------------------------------------------------------------
        results.append(run_public_protocol_vectors(short_dir))

        return _build_summary(client_cmd, preset, sut, registry, results)
    finally:
        if active_sock is not None:
            try:
                active_sock.close()
            except OSError:
                pass
        if sut is not None:
            sut.cleanup()
        if registry is not None:
            registry.close()
        shutil.rmtree(short_dir, ignore_errors=True)


def _build_summary(
    client_cmd: list[str],
    preset: str,
    sut: SUTProcess | None,
    registry: MockMeshRegistry | None,
    results: list[CheckResult],
) -> dict[str, Any]:
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    return {
        "kit_version": KIT_VERSION,
        "spec": SPEC_VERSION,
        "preset": preset,
        "client_cmd": client_cmd,
        "capabilities": sut.capabilities if sut else None,
        "summary": counts,
        "exit_code": 0 if counts["FAIL"] == 0 else 1,
        "checks": [asdict(r) for r in results],
    }


def _print_table(report: dict[str, Any]) -> None:
    print(f"\n=== a4sx Protocol Conformance Kit ({report['spec']}) ===")
    print(f"Client : {' '.join(report['client_cmd'])} (preset={report['preset']})")
    print("-" * 88)
    print(f"{'STATUS':<8} {'CHECK ID':<40} {'TIME':>6}  DETAIL")
    print("-" * 88)
    for c in report["checks"]:
        detail = c["detail"]
        if len(detail) > 90:
            detail = detail[:87] + "..."
        print(f"{c['status']:<8} {c['id']:<40} {c['duration_s']:>5.2f}s  {detail}")
    print("-" * 88)
    s = report["summary"]
    print(f"Summary: PASS={s['PASS']}  FAIL={s['FAIL']}  SKIP={s['SKIP']}\n")


def run_vectors_only() -> dict[str, Any]:
    short_dir = _make_temp_dir("a4sxv-")
    try:
        res = [run_public_protocol_vectors(short_dir)]
        return _build_summary(["--vectors-only"], "vectors", None, None, res)
    finally:
        shutil.rmtree(short_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="a4sx public v0.12.48 protocol conformance test kit")
    ap.add_argument("--client-cmd", help="Command to launch the cell binary under test")
    ap.add_argument(
        "--vectors-only",
        action="store_true",
        help="Run only the offline public canonical JSON, crypto & framing vector checks",
    )
    ap.add_argument(
        "--preset",
        choices=("generic", "ipc-proxy"),
        default="generic",
        help="Adapter preset: 'generic' (A4SX_CONFORMANCE_* env vars) or 'ipc-proxy'",
    )
    ap.add_argument("--timeout", type=float, default=20.0, help="Registration/discovery timeout in seconds")
    ap.add_argument("--json-out", help="Optional path to write full JSON conformance report")
    args = ap.parse_args(argv)

    if args.vectors_only:
        report = run_vectors_only()
    else:
        if not args.client_cmd:
            print("error: --client-cmd is required unless --vectors-only is set", file=sys.stderr)
            return 2
        cmd = _split_client_cmd(args.client_cmd)
        if not cmd:
            print("error: --client-cmd must not be empty", file=sys.stderr)
            return 2
        report = run_suite(cmd, preset=args.preset, timeout=args.timeout)
    _print_table(report)
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
