"""Regression tests for tools/cli_binaries_manifest.py."""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import cli_binaries_manifest as cbm  # noqa: E402


def test_cli_binaries_manifest_rejects_unsupported_or_mismatched_alg(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cbm, "check_record", lambda p, k, v: "a" * 40)
    monkeypatch.setattr(cbm, "check_source", lambda repo, commit, files, release: None)
    archive = tmp_path / "a4sx-linux-x64.tar.gz"
    archive.write_bytes(b"fake-archive-bytes")
    rel_raw = b'{"version":"1.2.3","files":{}}'
    fake_cli = types.SimpleNamespace(
        release_manifest_parse=lambda raw: {"version": "1.2.3", "files": {}},
        TRUSTED_RELEASE_KEYS={"k1": {"alg": "RS256"}},
        _RELEASE_VERIFIERS={"RS256": object()},
        BIN_KEY_RE=__import__("re").compile(r"linux-x64"),
        bin_name=lambda k: f"a4sx-{k}.tar.gz",
        release_manifest_canonical=lambda m: json.dumps(m, sort_keys=True, separators=(",", ":")).encode("ascii"),
        binaries_parse=lambda raw: json.loads(raw.decode("ascii")),
    )

    with pytest.raises(SystemExit, match="not one the CLI verifies"):
        cbm.build(
            fake_cli,
            rel_raw,
            {"linux-x64": str(archive)},
            issued_at="2026-12-01T00:00:00Z",
            key_id="k-unpinned",
            alg="BOGUS",
            repo=tmp_path,
        )

    fake_cli.TRUSTED_RELEASE_KEYS = {"k1": {"alg": "RS256"}}
    fake_cli._RELEASE_VERIFIERS = {"RS256": object(), "Ed25519": object()}
    with pytest.raises(SystemExit, match="not the pinned key's"):
        cbm.build(
            fake_cli,
            rel_raw,
            {"linux-x64": str(archive)},
            issued_at="2026-12-01T00:00:00Z",
            key_id="k1",
            alg="Ed25519",
            repo=tmp_path,
        )
