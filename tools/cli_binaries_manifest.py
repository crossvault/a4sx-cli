#!/usr/bin/env python3
"""Build the UNSIGNED binaries file of the binary route (a4sx-cli-binaries.json; docs/cli-release-manifest.md).

It pins the packed builds (tools/build_binary.py: a4sx-<os>-<arch>.tar.gz, .zip on Windows) of one release and binds
them to that release's manifest (a4sx-cli-release.json) by its sha256. Keyless like tools/cli_release_manifest.py;
the signing step is `python3 -I -S tools/cli_release_sign.py BINARIES --kind binaries …`, whose prefix
(a4sx-cli-binaries/v1) keeps the two kinds of signature apart.

    python3 -I tools/cli_binaries_manifest.py --release-manifest cli/a4sx-cli-release.json --key-id KEY_ID \\
        --binary macos-arm64=dist/a4sx-macos-arm64.tar.gz --binary linux-x64=… [--issued-at …] [-o OUT]
    python3 -I tools/cli_binaries_manifest.py --check OUT --release-manifest … --binary KEY=PATH …
    python3 -I tools/cli_binaries_manifest.py --verify-sig OUT --release-manifest …   # OUT.sig and its .sig (keyless)

Deterministic: the same release manifest, artefacts, --key-id and --issued-at give the same bytes. Without
--issued-at the time is SOURCE_DATE_EPOCH, else the commit time of HEAD; the tool never reads the clock. The version
is the release manifest's. Builds use pinned checksums: each archive needs its build record beside it
(<archive>.build.json, written by tools/build_binary.py), of exactly this archive and exactly this checkout's pins; a
test build is refused. All archives are the release manifest's version, built from one commit with nothing changed, and
the CLI's files in that commit are the release manifest's; --repo (this checkout) must have the commit. --check keeps
the checked file's issued_at, key_id and alg and rebuilds the rest from the given files, so it fails when an artefact or
the release manifest changed.
"""
from __future__ import annotations

import sys

if __name__ == "__main__" and not sys.flags.isolated:   # else a file in tools/ could hide one of Python's modules
    raise SystemExit("cli_binaries_manifest: start it with -I: python3 -I tools/cli_binaries_manifest.py")

import argparse
import hashlib
import os
import pathlib
import types


def _own(name: str) -> types.ModuleType:
    """tools/<name>.py, read as text. An import would also take a folder, a library or a cached file of that name, and
    git doesn't show those."""
    if name not in sys.modules:
        path = pathlib.Path(__file__).resolve().with_name(name + ".py")
        mod = sys.modules[name] = types.ModuleType(name)
        mod.__file__ = str(path)
        exec(compile(path.read_bytes(), str(path), "exec"), mod.__dict__)
    return sys.modules[name]


_pins, _release = _own("build_binary_pins"), _own("cli_release_manifest")
check_record, check_source = _pins.check_record, _pins.check_source
ROOT, default_issued_at, load_cli = _release.ROOT, _release.default_issued_at, _release.load_cli


def build(cli, release_raw: bytes, binaries: dict, *, issued_at: str, key_id: str, alg: str | None = None,
          repo: pathlib.Path = ROOT, commit: str = "HEAD") -> bytes:
    """The canonical binaries-file bytes. `binaries`: key -> artefact path. Raises SystemExit on anything off."""
    rel = cli.release_manifest_parse(release_raw)
    if rel is None:
        raise SystemExit("the release manifest is not one the CLI accepts (canonical, well-shaped)")
    pinned = cli.TRUSTED_RELEASE_KEYS.get(key_id)
    if alg is None:
        if pinned is None:
            raise SystemExit(f"key_id {key_id!r} is not pinned in amdx.py: give --alg")
        alg = pinned["alg"]
    verifiers = getattr(cli, "_RELEASE_VERIFIERS", None)
    if verifiers is not None and alg not in verifiers:
        raise SystemExit(f"alg {alg!r} is not one the CLI verifies ({', '.join(sorted(verifiers))})")
    if pinned is not None and pinned.get("alg") != alg:
        raise SystemExit(f"alg {alg!r} is not the pinned key's ({pinned.get('alg')!r})")
    if not binaries:
        raise SystemExit("no --binary given")
    v = rel["version"]
    out, commits = {}, {}
    for k, p in sorted(binaries.items()):
        if not cli.BIN_KEY_RE.fullmatch(k):
            raise SystemExit(f"{k!r} is not a binaries key (<linux|macos|windows>-<x64|arm64>)")
        p = pathlib.Path(p)
        want = cli.bin_name(k)
        if p.name != want:
            raise SystemExit(f"{p} for {k}: the packed build for {k} is named {want}")
        commits[k] = check_record(p, k, v)
        data = p.read_bytes()
        out[k] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "url_path": f"/cli/{v}/{want}"}
    if len(set(commits.values())) > 1:
        raise SystemExit("the archives were built from different commits: "
                         + ", ".join(f"{k} from {c}" for k, c in commits.items()))
    check_source(repo, commits[k], rel["files"], commit)
    m = {"alg": alg, "key_id": key_id, "version": v, "issued_at": issued_at,
         "release_manifest_sha256": hashlib.sha256(release_raw).hexdigest(), "binaries": out}
    raw = cli.release_manifest_canonical(m)
    if cli.binaries_parse(raw) is None:   # the CLI's own rules: what we write, `update` must accept
        raise SystemExit("the binaries file does not pass the CLI's format check")
    return raw


def _pairs(items) -> dict:
    out = {}
    for it in items:
        k, sep, p = it.partition("=")
        if not sep or k in out:
            raise SystemExit(f"--binary {it!r}: give KEY=PATH, once per key")
        out[k] = p
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--cli-dir", type=pathlib.Path, default=ROOT / "cli")
    ap.add_argument("--repo", type=pathlib.Path, default=ROOT, help="the git checkout with the archives' commit")
    ap.add_argument("--commit", default="HEAD", help="the release's commit in --repo (default: HEAD)")
    ap.add_argument("--release-manifest", type=pathlib.Path, required=True,
                    help="the a4sx-cli-release.json this file binds to (its exact bytes)")
    ap.add_argument("--binary", action="append", default=[], metavar="KEY=PATH")
    ap.add_argument("--key-id")
    ap.add_argument("--alg")
    ap.add_argument("--issued-at", help="UTC, YYYY-MM-DDTHH:MM:SSZ")
    ap.add_argument("-o", "--out", type=pathlib.Path)
    ap.add_argument("--check", type=pathlib.Path, metavar="FILE")
    ap.add_argument("--verify-sig", type=pathlib.Path, metavar="FILE",
                    help="exit 1 unless FILE.sig and the release manifest's .sig pass the CLI's own check (keyless)")
    a = ap.parse_args(argv)
    cli = load_cli(a.cli_dir)
    release_raw = a.release_manifest.read_bytes()
    if a.verify_sig:
        raw = a.verify_sig.read_bytes()
        b = cli.binaries_parse(raw)
        sig = a.verify_sig.with_name(a.verify_sig.name + ".sig")
        rsig = a.release_manifest.with_name(a.release_manifest.name + ".sig")
        if b is None:
            print(f"{a.verify_sig}: not a canonical binaries file", file=sys.stderr)
            return 1
        rsig_raw = rsig.read_bytes() if rsig.is_file() else None
        sig_raw = sig.read_bytes() if sig.is_file() else None
        paths = _pairs(a.binary)
        first = sorted(b["binaries"])[0]
        # the signatures, the versions and the binding (no artefact: only the tarball itself may then differ)
        code, info = cli.release_check_binaries(release_raw, rsig_raw, raw, sig_raw, b"", first, current="0.0.0")
        bad = [] if code == "ok" or (code == "file_mismatch" and info.get("file") == cli.bin_name(first)) else [code]
        for k, p in sorted(paths.items()):   # and each artefact given
            code, _info = cli.release_check_binaries(release_raw, rsig_raw, raw, sig_raw, pathlib.Path(p).read_bytes(),
                                                     k, current="0.0.0")
            if code != "ok":
                bad.append(f"{k}: {code}")
        if bad:
            print(f"{a.verify_sig}: the check says " + ", ".join(bad), file=sys.stderr)
            return 1
        return 0
    if a.check:
        raw = a.check.read_bytes()
        old = cli.binaries_parse(raw)
        if old is None:
            print(f"{a.check}: not a canonical binaries file", file=sys.stderr)
            return 1
        want = build(cli, release_raw, _pairs(a.binary), issued_at=old["issued_at"], key_id=old["key_id"],
                     alg=old["alg"], repo=a.repo, commit=a.commit)
        if want != raw:
            print(f"{a.check}: stale: it doesn't match the given release manifest and artefacts", file=sys.stderr)
            return 1
        return 0
    if not a.key_id:
        ap.error("--key-id is required")
    raw = build(cli, release_raw, _pairs(a.binary), issued_at=a.issued_at or default_issued_at(), key_id=a.key_id,
                alg=a.alg, repo=a.repo, commit=a.commit)
    if a.out:
        a.out.write_bytes(raw)
    else:
        sys.stdout.write(raw.decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
