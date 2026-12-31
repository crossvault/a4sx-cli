"""Stand-in local model server speaking OpenAI, Anthropic, and xAI APIs.

Zero external dependencies (Python 3 stdlib only). Binds strictly to 127.0.0.1.
"""

from .server import FakeModelServer, start_server

__all__ = ["FakeModelServer", "start_server"]
