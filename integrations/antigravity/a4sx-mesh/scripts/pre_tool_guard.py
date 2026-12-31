#!/usr/bin/env python3
"""Deprecated PreToolUse hook stub for the legacy Python Antigravity `a4sx-mesh` plugin.

Kept as a silent exit-0 no-op so any previously installed `hooks.json` entry
pointing to `scripts/pre_tool_guard.py` never blocks a tool call.
"""
import sys


def main() -> int:
    return 0


if __name__ == "__main__":
    sys.exit(main())
