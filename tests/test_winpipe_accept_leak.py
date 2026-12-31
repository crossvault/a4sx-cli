"""Unit tests for #4475: WinPipeServer.accept() closes the failed handle and clears self.pending
when _wp_create(self.path, first=False) raises after a failed _wp_connect().

Stdlib unittest only (runs with `python -m unittest -v tests/test_winpipe_accept_leak.py`).
"""
from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent.parent
IPC_PROXY_PATH = ROOT / "cli" / "ipc_proxy.py"


def _load_ipc_proxy():
    spec = importlib.util.spec_from_file_location("ipc_proxy_winpipe_leak_test", IPC_PROXY_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ipc = _load_ipc_proxy()


class TestWinPipeAcceptLeak(unittest.TestCase):
    def test_wp_create_oserror_after_connect_error_closes_handle_and_clears_pending(self) -> None:
        closed: list[tuple[int, bool, bool]] = []
        create_calls = 0

        def fake_create(path: str, first: bool = False) -> int:
            nonlocal create_calls
            create_calls += 1
            if create_calls == 1:
                return 42
            if create_calls == 2:
                return 43
            raise OSError("cannot create next pipe instance")

        def fake_connect(h: int) -> None:
            raise OSError("connect failed")

        def fake_close(h: int, connected: bool = True, flush: bool = False) -> None:
            closed.append((h, connected, flush))

        with (
            mock.patch.object(ipc, "_wp_create", fake_create),
            mock.patch.object(ipc, "_wp_connect", fake_connect),
            mock.patch.object(ipc, "_wp_close", fake_close),
        ):
            srv = ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "a" * 32, backlog=2)
            self.assertEqual(srv.pending, 42)
            self.assertEqual(srv._spares, [43])
            with self.assertRaisesRegex(OSError, "cannot create next pipe instance"):
                srv.accept()

        self.assertIsNone(srv.pending)
        self.assertEqual(srv._spares, [])
        self.assertEqual(closed, [(42, False, False), (43, False, False)])
        self.assertEqual(create_calls, 3)

    def test_wp_create_base_exception_clears_pending_even_if_close_raises(self) -> None:
        closed: list[int] = []
        create_calls = 0

        def fake_create(path: str, first: bool = False) -> int:
            nonlocal create_calls
            create_calls += 1
            if create_calls == 1:
                return 99
            if create_calls == 2:
                return 100
            raise OSError("boom")

        def fake_close(h: int, connected: bool = True, flush: bool = False) -> None:
            closed.append(h)
            raise OSError("close failed")

        with (
            mock.patch.object(ipc, "_wp_create", fake_create),
            mock.patch.object(ipc, "_wp_connect", side_effect=OSError("bad")),
            mock.patch.object(ipc, "_wp_close", fake_close),
        ):
            srv = ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "b" * 32, backlog=2)
            with self.assertRaisesRegex(OSError, "close failed"):
                srv.accept()

        self.assertIsNone(srv.pending)
        self.assertEqual(srv._spares, [])
        self.assertEqual(closed, [99, 100])

    def test_wp_create_success_creates_next_before_closing_failed_handle(self) -> None:
        events: list[tuple] = []
        next_h = 0

        def fake_create(path: str, first: bool = False) -> int:
            nonlocal next_h
            next_h += 1
            events.append(("create", next_h, first))
            return next_h

        def fake_connect(h: int) -> None:
            events.append(("connect", h))
            if h == 1:
                raise OSError("transient disconnect")

        def fake_close(h: int, connected: bool = True, flush: bool = False) -> None:
            events.append(("close", h, connected))

        with (
            mock.patch.object(ipc, "_wp_create", fake_create),
            mock.patch.object(ipc, "_wp_connect", fake_connect),
            mock.patch.object(ipc, "_wp_close", fake_close),
        ):
            srv = ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "c" * 32, backlog=2)
            conn = srv.accept()

        self.assertEqual(conn.h, 2)
        self.assertEqual(srv.pending, 3)
        self.assertEqual(srv._spares, [4])
        self.assertLess(events.index(("create", 3, False)), events.index(("close", 1, False)))


if __name__ == "__main__":
    unittest.main()
