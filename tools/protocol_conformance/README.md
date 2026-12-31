# a4sx Public Protocol Conformance Test Kit (`v0.12.48`)

A self-contained, zero-external-dependency conformance harness for testing **any** a4sx mesh cell implementation (Go, Python, Rust, TypeScript, C, etc.) against the public `a4sx` mesh registry `v0.12.48` wire protocol.

- **Zero pip dependencies**: Python 3.10+ standard library + system `openssl` CLI only.
- **Zero internet traffic**: Spins up an ephemeral loopback mock v0.12.48 registry (`http://127.0.0.1:<port>`) and a pinned TLS 1.3 reference peer simulator on `127.0.0.1`.
- **Single command**: Run any cell binary and get a clear `PASS` / `FAIL` / `SKIP` table plus optional machine-readable JSON output.

## Quickstart

### Offline public protocol vectors only (no binary needed)

```bash
python3 tools/protocol_conformance/run_conformance.py --vectors-only
```

### Generic cell binary (any language)

```bash
python3 tools/protocol_conformance/run_conformance.py \
  --client-cmd "./path/to/my-cell-binary --conformance" \
  --json-out conformance-report.json
```

### Built-in `ipc-proxy` preset (Go or Python `ipc-proxy`)

```bash
# Python proxy
python3 tools/protocol_conformance/run_conformance.py \
  --preset ipc-proxy \
  --client-cmd "python3 cli/ipc_proxy.py" \
  --json-out py-report.json

# Go proxy
python3 tools/protocol_conformance/run_conformance.py \
  --preset ipc-proxy \
  --client-cmd "./a4sx-ipc-proxy" \
  --json-out go-report.json
```

## Generic Adapter Contract (`--preset generic`)

When invoked with `--preset generic` (the default), the runner spawns `--client-cmd` with the following environment variables set:

| Variable | Description |
|---|---|
| `A4SX_CONFORMANCE_REGISTRY` | Base URL of the local mock v0.12.48 registry (`http://127.0.0.1:<port>`) |
| `A4SX_CONFORMANCE_MESH_ID` | Mesh identifier (`msh_<32 hex>`) |
| `A4SX_CONFORMANCE_CELL_NAME` | Cell name to register (`sut-cell`) |
| `A4SX_CONFORMANCE_KEY_FILE` | Path to a `0600` file containing the mesh join key (`a4sx_lib_...`) |
| `A4SX_CONFORMANCE_KEY_ROOT` | Writable directory for the cell's Ed25519 identity and self-signed TLS cert |
| `A4SX_CONFORMANCE_LISTEN_ADDR` | Loopback `127.0.0.1:<port>` address for the cell's §8.2 TLS 1.3 listener |
| `A4SX_CONFORMANCE_STATE_DIR` | Writable state directory for the cell |
| `A4SX_CONFORMANCE_PEER_NAME` | Name of the harness reference peer (`ref-peer`) |
| `A4SX_CONFORMANCE_PEER_AID` | Mesh `aid` of the harness reference peer |
| `A4SX_CONFORMANCE_PEER_INSTANCE_ID` | Instance ID (`ins_...`) of the harness reference peer |

Your cell should:
1. Generate or load an Ed25519 keypair and self-signed TLS 1.3 certificate in `A4SX_CONFORMANCE_KEY_ROOT`.
2. Register with `A4SX_CONFORMANCE_REGISTRY` using `c1` registration challenge (§4.3a) or `v1` PoP (§4.3), mint a member token (`POST /meshes/{id}/credential`), fetch the JWKS (`/.well-known/a4sx-mesh-jwks.json`) and revocation list (`GET /meshes/{id}/revocations`).
3. Publish its peer record (`PUT /meshes/{id}/peers/self`), fetch peers (`GET /meshes/{id}/peers`), and accept §8.2 pinned TLS 1.3 connections on `A4SX_CONFORMANCE_LISTEN_ADDR`.
4. On `SIGTERM`, remove its peer record (`DELETE /meshes/{id}/peers/self`, §8.3) and exit cleanly.

## Protocol Invariants Tested (`v0.12.48`)

| # | Check ID | Spec Sections | What Is Verified |
|---|---|---|---|
| 1 | `identity_and_registration` | §2.5, §4.3, §4.3a, §4.6, §5.6 | Canonical Ed25519 `aid` & SPKI, `c1`/`v1` registration proof, RS256 JWKS fetch, `A4sx-Mesh-PoP` credential mint, signed revocation list fetch |
| 2 | `mesh_join_and_peer_discovery` | §5.7, §8.2, §8.3 | `PUT /peers/self`, `GET /peers`, TLS 1.3 SPKI-pinned mutual `a4sx-mesh/0.1` handshake |
| 3 | `e2e_bidirectional_messaging` | §8.2a, §28.1 | `announce` + E2E `msg` frame exchange and valid `rcpt` / `nack` / `notice` handling |
| 4 | `replay_and_duplicate_idempotency` | §8.2, §8.2a, §28.8 | Replayed TLS client `hello` nonce `n_c` rejected fail-closed; duplicate `msg_id` handled idempotently |
| 5 | `invalid_sig_tampered_and_wrong_sender` | §4.8, §6.3, §8.2, §8.2a | Corrupted Ed25519 `hello` signature rejected, tampered RS256 `member_token` rejected, spoofed `from.aid` -> `nack(wrong_link)`, `hop.count=2` -> `nack(multi_hop)` |
| 6 | `offline_peer_and_reconnect_catchup` | §8.2, §8.6 | Abrupt peer disconnect followed by clean TLS 1.3 reconnect and catch-up message handling |
| 7 | `oversized_malformed_and_unknown_ops` | §8.2, §8.2a | Reserved `op: "ack"` -> `nack(unsupported, ref_op="ack")`, unknown `op` ignored without dropping link, malformed JSON & oversized (>256 KiB) frames close only the offending link without crashing the cell |
| 8 | `token_claims_and_boundary_validation` | §4.8, §6.3, §8.2 | Expired `member_token`, cross-mesh `aud`, wrong `iss`, `cnf.spki_s256` pin mismatch, and stale hello `ts` rejected fail-closed; zero-length frame emits `close(protocol_error)` before EOF |
| 9 | `graceful_shutdown` | §8.3 | `SIGTERM` triggers clean exit and `DELETE /meshes/{id}/peers/self` |
| 10 | `public_protocol_vectors` | §2.5, §4.3, §4.3a, §4.6, §8.2, §8.2a | Deterministic offline verification of canonical Ed25519 `aid`/`spki_s256`, `A4sx-Mesh-PoP` v1, `c1` registration challenge, TLS 1.3 hello v2 signing input, RS256 JWKS/JWT, compact JSON & 256 KiB framing boundaries |

## Exit Codes & JSON Output

- Exit `0`: All non-skipped checks passed (`FAIL == 0`).
- Exit `1`: One or more checks failed.
- Exit `2`: Invalid CLI arguments.

When `--json-out PATH` is passed, the runner writes a JSON document with `kit_version`, `spec`, `preset`, `client_cmd`, `capabilities`, `summary` (`PASS`/`FAIL`/`SKIP`), `exit_code`, and per-check `checks[]` including wire-level `diagnostics`.
