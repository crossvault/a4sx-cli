"""Regression checks for #1950 (already fixed on develop by #2512/#2526 and #3041).

Verifies without pytest that:
- In a source checkout, mismatched IPC_PROXY_SHA never fetches and never overwrites cli/ipc_proxy.py
  via _ensure_ipc_proxy(), _ipc_proxy_path(), cmd_update(), or _store_ipc_proxy().
- MeshMode.write_peer_view() in cli/ipc_proxy.py guards peers.json writes with _peer_view_lock and
  includes threading.get_ident() in its temp filename.
- tests/conftest.py still checks cli/amdx.py and cli/ipc_proxy.py hashes at pytest_sessionfinish.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import pathlib
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"
SIB_FILE = REPO / "cli" / "ipc_proxy.py"
CONFTEST_FILE = REPO / "tests" / "conftest.py"


def _load_amdx(name: str):
    spec = importlib.util.spec_from_file_location(name, CLI_FILE)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestIssue1950NoOverwrite(unittest.TestCase):
    def test_mismatched_pin_never_overwrites_or_fetches_in_checkout(self):
        sib_before = _sha256(SIB_FILE)
        cli_before = _sha256(CLI_FILE)
        amdx = _load_amdx("amdx_g5_1950")
        self.assertTrue(amdx._cli_in_source_checkout())

        fake_body = b"#!/usr/bin/env python3\n# fake ipc proxy\n"
        fake_sha = hashlib.sha256(fake_body).hexdigest()
        self.assertNotEqual(fake_sha, sib_before)

        calls = []
        old_sha = amdx.IPC_PROXY_SHA
        old_http = amdx._http
        old_cache = os.environ.get("XDG_CACHE_HOME")
        old_state = os.environ.get("XDG_STATE_HOME")
        try:
            amdx.IPC_PROXY_SHA = fake_sha
            amdx._http = lambda *a, **k: (calls.append(a), (200, fake_body))[1]
            with tempfile.TemporaryDirectory() as td:
                os.environ["XDG_CACHE_HOME"] = td
                os.environ["XDG_STATE_HOME"] = td
                cache_dir = pathlib.Path(td) / amdx.CLI_NAME
                cache_dir.mkdir(parents=True, mode=0o700)
                (cache_dir / f"ipc_proxy-{fake_sha}.py").write_bytes(fake_body)

                with self.assertRaises(SystemExit) as cm:
                    amdx._ensure_ipc_proxy()
                self.assertIn("Nothing was fetched.", str(cm.exception))
                self.assertEqual(calls, [])

                with self.assertRaises(amdx.ConfigError) as cm2:
                    amdx._ipc_proxy_path()
                self.assertIn("Nothing was fetched.", str(cm2.exception))
                self.assertEqual(calls, [])

                with self.assertRaises(SystemExit) as cm3:
                    amdx.cmd_update(None)
                self.assertIn("Nothing was changed.", str(cm3.exception))
                self.assertEqual(calls, [])

                stored = amdx._store_ipc_proxy(fake_body, fake_sha)
                if stored is not None:
                    self.assertNotEqual(pathlib.Path(stored).resolve(), SIB_FILE.resolve())
        finally:
            amdx.IPC_PROXY_SHA = old_sha
            amdx._http = old_http
            if old_cache is None:
                os.environ.pop("XDG_CACHE_HOME", None)
            else:
                os.environ["XDG_CACHE_HOME"] = old_cache
            if old_state is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = old_state

        self.assertEqual(_sha256(SIB_FILE), sib_before)
        self.assertEqual(_sha256(CLI_FILE), cli_before)

    def test_store_ipc_proxy_writes_only_temp_cache_in_checkout(self):
        sib_before = _sha256(SIB_FILE)
        amdx = _load_amdx("amdx_g5_1950_store")
        fake_body = b"#!/usr/bin/env python3\n# temp copy\n"
        fake_sha = hashlib.sha256(fake_body).hexdigest()
        old_cache = os.environ.get("XDG_CACHE_HOME")
        try:
            with tempfile.TemporaryDirectory() as td:
                os.environ["XDG_CACHE_HOME"] = td
                stored = amdx._store_ipc_proxy(fake_body, fake_sha)
                self.assertIsNotNone(stored)
                stored_path = pathlib.Path(stored).resolve()
                self.assertNotEqual(stored_path, SIB_FILE.resolve())
                self.assertTrue(stored_path.is_relative_to(pathlib.Path(td).resolve()))
                self.assertEqual(stored_path.read_bytes(), fake_body)
        finally:
            if old_cache is None:
                os.environ.pop("XDG_CACHE_HOME", None)
            else:
                os.environ["XDG_CACHE_HOME"] = old_cache
        self.assertEqual(_sha256(SIB_FILE), sib_before)

    def test_peers_json_writer_is_locked_and_thread_scoped(self):
        src = SIB_FILE.read_text(encoding="utf-8")
        self.assertIn("self._peer_view_lock = threading.Lock()", src)
        idx = src.index("def write_peer_view(self):")
        body = src[idx:idx + 6000]
        self.assertIn('vlock = getattr(self, "_peer_view_lock", None)', body)
        self.assertIn('tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"', body)
        self.assertIn("os.replace(tmp, path)", body)

    def test_conftest_guards_cli_source_files(self):
        src = CONFTEST_FILE.read_text(encoding="utf-8")
        self.assertIn("_CLI_SRC_AT_START", src)
        self.assertIn('for n in ("amdx.py", "ipc_proxy.py")', src)
        self.assertIn("def pytest_sessionfinish(", src)


if __name__ == "__main__":
    unittest.main()
