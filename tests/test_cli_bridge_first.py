"""Verify the native installers request /cli/version without overriding User-Agent."""
from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
NATIVE = ROOT / "ops" / "native-install"


def test_the_native_installers_ask_without_a_version_so_they_get_the_newest():
    for name in ("install-native.sh", "install-native.ps1"):
        s = (NATIVE / name).read_text("utf-8")
        assert s.count('/cli/version"') == 1, name
        assert not re.search(r"user-?agent|curl[^\n]* -A ", s, re.I), name
