#!/usr/bin/env python3
"""Build the UNSIGNED CLI release manifest (a4sx-cli-release.json) from cli/.

Safe anywhere: it reads cli/ and writes JSON; it needs no key and never signs. It runs in the release workflow's
KEYLESS build job (it executes cli/amdx.py to share the CLI's format rules, which is why it must never run where the
key is). The signing job gets its output as data and signs it with the standalone tools/cli_release_sign.py.

    python3 -I tools/cli_release_manifest.py --key-id KEY_ID [--issued-at 2026-12-08T09:00:00Z] [-o OUT]
    python3 -I tools/cli_release_manifest.py --check OUT       # exit 1 if OUT no longer matches cli/

--with-runtime adds the `runtime` field (CLI 0.59.190, plan A part 2): the macOS runtime's version and per-arch sha256,
from cli/amdx.py's RUNTIME_VERSION / RUNTIME_SHA. OFF by default on purpose: a CLI before 0.59.190 refuses a manifest
with a field it doesn't know (its v1 parser), so `a4sx update` from one of those warns "not in the expected format" and
cell self-update (signed-only) refuses the release. Turn it on only when those CLIs no longer
matter. --check keeps whether the checked file has the field, and then also checks it against cli/.

Deterministic: the same cli/ files and the same --issued-at / --key-id / --next-key give the same bytes. Without
--issued-at the time is SOURCE_DATE_EPOCH, else the commit time of HEAD; the tool never reads the clock.
--check keeps the checked file's issued_at, key_id and next_keys and rebuilds the rest from cli/, so it fails when
amdx.py, ipc_proxy.py, the version or the IPC_PROXY_SHA pin changed after the manifest was built.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_cli(cli_dir: pathlib.Path):
    """The CLI module itself, so the manifest's byte form and field rules are the ones `a4sx update` checks."""
    spec = importlib.util.spec_from_file_location("_a4sx_cli_for_release_manifest", cli_dir / "amdx.py")
    mod = importlib.util.module_from_spec(spec)
    exec(compile((cli_dir / "amdx.py").read_bytes(), str(cli_dir / "amdx.py"), "exec"), mod.__dict__)   # no cached file
    return mod


def default_issued_at() -> str:
    sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if sde:
        t = int(sde)
    else:
        out = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%ct"], capture_output=True, text=True)
        if out.returncode != 0 or not out.stdout.strip():
            raise SystemExit("no --issued-at, no SOURCE_DATE_EPOCH and no git commit time: give --issued-at")
        t = int(out.stdout.strip())
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def build(cli_dir: pathlib.Path, *, issued_at: str, key_id: str, alg: str | None = None,
          next_keys: list | None = None, runtime: bool = False) -> bytes:
    """The canonical manifest bytes for the files in `cli_dir`. Raises SystemExit on anything inconsistent."""
    cli = load_cli(cli_dir)
    amdx = (cli_dir / "amdx.py").read_bytes()
    files = {}
    for name in cli.RELEASE_FILES:
        p = cli_dir / name
        if not p.is_file():
            raise SystemExit(f"{p} is missing: a release ships {', '.join(cli.RELEASE_FILES)}")
        files[name] = hashlib.sha256(p.read_bytes()).hexdigest()
    pin = re.search(cli.IPC_PROXY_PIN_RX.encode(), amdx, re.M)
    pin = pin.group(1).decode() if pin else ""
    if pin != files[cli.IPC_PROXY_FILE]:
        raise SystemExit(f"IPC_PROXY_SHA in amdx.py ({pin or 'none'}) is not the sha256 of {cli.IPC_PROXY_FILE}: "
                         "run tools/stamp_ipc_proxy_sha.py first")
    pinned = cli.TRUSTED_RELEASE_KEYS.get(key_id)
    if alg is None:   # the pinned key's algorithm; an unpinned key_id must name it
        if pinned is None:
            raise SystemExit(f"key_id {key_id!r} is not pinned in amdx.py: give --alg")
        alg = pinned["alg"]
    if alg not in cli._RELEASE_VERIFIERS:
        raise SystemExit(f"alg {alg!r} is not one the CLI verifies ({', '.join(sorted(cli._RELEASE_VERIFIERS))})")
    if pinned is not None and pinned.get("alg") != alg:
        raise SystemExit(f"alg {alg!r} is not the pinned key's ({pinned.get('alg')!r})")
    m = {"version": cli.__version__, "files": files, "ipc_proxy_sha": pin, "issued_at": issued_at, "key_id": key_id,
         "alg": alg}
    if next_keys:
        m["next_keys"] = sorted(next_keys, key=lambda k: k.get("key_id", ""))
    if runtime:   # read from the file's own lines, as the server and `update` read them
        pins = cli.runtime_pins_from_text(amdx.decode("utf-8"))
        if pins is None or pins != (cli.RUNTIME_VERSION, cli.RUNTIME_SHA):
            raise SystemExit("amdx.py has no well-formed RUNTIME_VERSION / RUNTIME_SHA lines: no runtime field to write")
        m["runtime"] = cli.runtime_manifest_field(*pins)
    raw = cli.release_manifest_canonical(m)
    if cli.release_manifest_parse(raw) is None:      # the CLI's own rules: what we write, `update` must accept
        raise SystemExit("the manifest does not pass the CLI's format check (key id, issued_at or next_keys shape)")
    return raw


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--cli-dir", type=pathlib.Path, default=ROOT / "cli")
    ap.add_argument("--key-id", help="the release key that will sign it (a key_id in TRUSTED_RELEASE_KEYS)")
    ap.add_argument("--issued-at", help="UTC, YYYY-MM-DDTHH:MM:SSZ")
    ap.add_argument("--alg", help="signature algorithm (default: the pinned key's, e.g. RS256)")
    ap.add_argument("--next-key", action="append", default=[], type=pathlib.Path,
                    help="a JSON file with a public key (key_id, kty, alg, n, e) to announce in next_keys")
    ap.add_argument("-o", "--out", type=pathlib.Path, help="write here (default: stdout)")
    ap.add_argument("--pubkey-out", type=pathlib.Path,
                    help="also write the pinned public key for --key-id (JSON data for the signing job)")
    ap.add_argument("--with-runtime", action="store_true",
                    help="add the macOS runtime pins (the `runtime` field; CLIs before 0.59.190 refuse it)")
    ap.add_argument("--check", type=pathlib.Path, metavar="MANIFEST", help="exit 1 if MANIFEST doesn't match cli/")
    ap.add_argument("--verify-sig", type=pathlib.Path, metavar="MANIFEST",
                    help="exit 1 unless MANIFEST.sig passes the CLI's own release_check against cli/ (keyless)")
    a = ap.parse_args(argv)
    if a.verify_sig:
        cli = load_cli(a.cli_dir)
        sig = a.verify_sig.with_name(a.verify_sig.name + ".sig")
        code, _info = cli.release_check(a.verify_sig.read_bytes(), sig.read_bytes() if sig.is_file() else None,
                                        (a.cli_dir / "amdx.py").read_bytes(), current="0.0.0")
        if code != "ok":
            print(f"{a.verify_sig}: the release check says {code}", file=sys.stderr)
            return 1
        return 0
    if a.check:
        raw = a.check.read_bytes()
        cli = load_cli(a.cli_dir)
        old = cli.release_manifest_parse(raw)
        if old is None:
            print(f"{a.check}: not a canonical release manifest", file=sys.stderr)
            return 1
        want = build(a.cli_dir, issued_at=old["issued_at"], key_id=old["key_id"], alg=old["alg"],
                     next_keys=old.get("next_keys"), runtime="runtime" in old)
        if want != raw:
            print(f"{a.check}: stale: it doesn't match {a.cli_dir} (rebuild it, then sign again)", file=sys.stderr)
            return 1
        return 0
    if not a.key_id:
        ap.error("--key-id is required")
    nk = [json.loads(p.read_text("utf-8")) for p in a.next_key]
    raw = build(a.cli_dir, issued_at=a.issued_at or default_issued_at(), key_id=a.key_id, alg=a.alg, next_keys=nk,
                runtime=a.with_runtime)
    if a.pubkey_out:
        pinned = load_cli(a.cli_dir).TRUSTED_RELEASE_KEYS.get(a.key_id)
        if pinned is None:
            raise SystemExit(f"key_id {a.key_id!r} is not pinned in amdx.py: no public key to write")
        a.pubkey_out.write_text(json.dumps(dict(pinned, key_id=a.key_id), sort_keys=True) + "\n", "ascii")
    if a.out:
        a.out.write_bytes(raw)
    else:
        sys.stdout.write(raw.decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
