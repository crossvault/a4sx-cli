"""Where a Python 3.9 is on this machine: $A4SX_PY39, `python3.9` on PATH, a uv-managed CPython 3.9, or one in ~/.local/bin."""
import glob
import os
import shutil
import subprocess


def find_py39():
    uv = os.environ.get("UV_PYTHON_INSTALL_DIR") or os.path.expanduser("~/.local/share/uv/python")
    cands = [os.environ.get("A4SX_PY39") or "", shutil.which("python3.9") or ""]
    cands += sorted(glob.glob(os.path.join(glob.escape(uv), "cpython-3.9.*", "bin", "python3.9")))
    cands.append(os.path.expanduser("~/.local/bin/python3.9"))
    for c in cands:
        if c and os.access(c, os.X_OK):       # False, not an error, in a folder this account may not look into
            r = subprocess.run([c, "-I", "-c", "import sys; print(sys.version_info[:2] == (3, 9))"],
                               capture_output=True, text=True, timeout=30)
            if r.stdout.strip() == "True":
                return c
    return None
