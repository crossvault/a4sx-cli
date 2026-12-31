"""Test servers that end cleanly: a listening socket another thread waits on, and a stop with a limit.

On Linux `close()` doesn't wake a thread inside `accept()`. The thread stays in the system call with the old descriptor
number; when the kernel restarts the call (any signal), it accepts on whatever socket has that number by then, i.e. it
takes a connection meant for a later test's server, and that server then hangs in its own `accept()`.

* `Listener`: a `socket.socket` whose `close()` first wakes every thread inside its `accept()` and waits until they left.
  Use it for each listener that one thread accepts on and another closes.
* `limit_shutdown()` (called once by tests/conftest.py): `socketserver`'s `shutdown()` waits without a limit; under the
  suite it raises after LIMIT_S, so a stuck server fails its own test instead of holding the whole run.
"""
from __future__ import annotations

import errno
import socket
import socketserver
import threading

LIMIT_S = 30.0


class Listener(socket.socket):
    def __init__(self, *args, **kw):
        self._cond, self._inside, self._ending = threading.Condition(), 0, False
        super().__init__(*args, **kw)

    def accept(self):
        with self._cond:
            if self._ending:
                raise OSError(errno.EBADF, "the listener is closed")
            self._inside += 1
        try:
            conn, addr = super().accept()
        finally:
            with self._cond:
                self._inside -= 1
                self._cond.notify_all()
        if self._ending:                      # _wake's own connection, or one that came too late
            conn.close()
            raise OSError(errno.EBADF, "the listener is closed")
        return conn, addr

    def _wake(self):
        try:
            self.shutdown(socket.SHUT_RDWR)   # Linux: accept() returns EINVAL
        except OSError:                       # macOS and Windows refuse that on a listener: one connection instead
            with socket.socket(self.family, self.type) as c:
                c.settimeout(1)
                try:
                    c.connect(self.getsockname())
                except OSError:
                    pass

    def close(self):
        with self._cond:
            self._ending = True
            if self._inside and self.fileno() >= 0:
                name = self.getsockname()
                self._wake()
                if not self._cond.wait_for(lambda: not self._inside, LIMIT_S):
                    # left open on purpose: closed now, the thread could take a later server's connection
                    raise AssertionError(f"test server {name}: a thread is still inside accept() after {LIMIT_S:g} s")
        super().close()


def limit_shutdown():
    def shutdown(self):
        # BaseServer.shutdown() with a limit
        self._BaseServer__shutdown_request = True
        if not self._BaseServer__is_shut_down.wait(LIMIT_S):
            raise AssertionError(f"test server {self.server_address}: serve_forever didn't end within {LIMIT_S:g} s "
                                 "after shutdown() (its thread is stuck in accept() or in a request, or never ran)")
    socketserver.BaseServer.shutdown = shutdown
