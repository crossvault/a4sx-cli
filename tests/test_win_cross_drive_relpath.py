"""Unit tests for cross-drive os.path.relpath guards in cli/amdx.py (F2 dim3)."""

from __future__ import annotations

import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
AMDX_PATH = REPO_ROOT / "cli" / "amdx.py"


def _load_amdx():
    spec = importlib.util.spec_from_file_location("amdx_f2_relpath", AMDX_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(os.name == "nt", "Windows drive-letter test")
class TestCrossDriveRelpathGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.amdx = _load_amdx()

    def test_ipc_secure_dir_cross_drive_raises_config_error(self):
        with self.assertRaises(self.amdx.ConfigError) as ctx:
            self.amdx._ipc_secure_dir(r"D:\a4sx\sock", r"C:\Users\test\AppData\Local\a4sx-run")
        self.assertIn("not below", str(ctx.exception))

    def test_a4sx_makedirs_cross_drive_falls_back_cleanly(self):
        with mock.patch.object(self.amdx.os, "makedirs") as mk:
            self.amdx._a4sx_makedirs(r"D:\other\dir", root=r"C:\Users\test\.config\a4sx")
        mk.assert_called_once_with(r"D:\other\dir", mode=0o777, exist_ok=True)

    def test_deploy_cell_bash_cross_drive_returns_recorded_path(self):
        rec = r"D:\Program Files\Git\bin\bash.exe"
        with mock.patch.object(self.amdx, "_deploy_git_dir", return_value=r"C:\Users\test\AppData\Local\a4sx\git\v1"):
            self.assertEqual(self.amdx._deploy_cell_bash({"bash": rec, "account": ""}), rec)

    def test_deploy_cell_bash_valueerror_fallback(self):
        rec = r"C:\Users\test\AppData\Local\a4sx\git\v1\bin\bash.exe"
        with mock.patch.object(self.amdx, "_deploy_git_dir", return_value=r"C:\Users\test\AppData\Local\a4sx\git\v1"), \
             mock.patch.object(self.amdx, "_deploy_git_persons_bash", return_value=None), \
             mock.patch.object(self.amdx.os.path, "relpath", side_effect=ValueError("cross-mount")):
            self.assertEqual(self.amdx._deploy_cell_bash({"bash": rec, "account": ""}), rec)


if __name__ == "__main__":
    unittest.main()
