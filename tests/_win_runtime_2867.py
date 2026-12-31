"""A tiny a4sx-win-runtime-x64.zip made by #2867's own packager (tools/build_win_runtime.py, build_runtime_zip), so
deploy's runtime reader is checked against that writer, never against a hand-written manifest.

The upstream archives are fakes of a few bytes each; the packager is told their SHA-256s through its own
python_component / openssl_component overrides, so everything it writes (schema_version, runtime_version, signed,
the `files` map of zip-relative paths) is its own.

Regenerate the committed fixture (tests/fixtures/win_runtime_2867/a4sx-win-runtime-x64.zip) with:

    python tests/_win_runtime_2867.py tools/build_win_runtime.py \\
        tests/fixtures/win_runtime_2867/a4sx-win-runtime-x64.zip
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import pathlib
import sys
import zipfile

GENERATOR_COMMIT = "b297b147b1b81daaa03ab1d123b07cba3f062ee7"   # #2867, SHIP
FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "win_runtime_2867" / "a4sx-win-runtime-x64.zip"
TREE_PACKAGER = pathlib.Path(__file__).resolve().parents[1] / "tools" / "build_win_runtime.py"

PY_FILES = {"python.exe": b"fake python.exe\n", "python312.dll": b"fake dll\n", "python312.zip": b"fake stdlib\n",
            "python312._pth": b"python312.zip\r\n.\r\nimport site\r\n", "LICENSE.txt": b"fake PSF license\n"}
OSSL_FILES = {"x64/bin/openssl.exe": b"fake openssl.exe\n", "x64/bin/libcrypto-3-x64.dll": b"fake libcrypto\n",
              "x64/bin/libssl-3-x64.dll": b"fake libssl\n", "ssl/openssl.cnf": b"# fake openssl.cnf\n",
              "LICENSE.txt": b"fake Apache-2.0 license\n", "x86/bin/openssl.exe": b"not taken\n"}


def load_packager(path) -> object:
    spec = importlib.util.spec_from_file_location("build_win_runtime_2867", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data)
    return buf.getvalue()


def build(bwr, work: pathlib.Path, out_zip: pathlib.Path) -> dict:
    """build_runtime_zip on the fakes; returns the components it was given (for its own verify_runtime_zip)."""
    work.mkdir(parents=True, exist_ok=True)
    py, ossl = _zip(PY_FILES), _zip(OSSL_FILES)
    (work / "py.zip").write_bytes(py)
    (work / "ossl.zip").write_bytes(ossl)
    comps = {"python_component": {**bwr.PYTHON_COMPONENT, "sha256": hashlib.sha256(py).hexdigest()},
             "openssl_component": {**bwr.OPENSSL_COMPONENT, "sha256": hashlib.sha256(ossl).hexdigest(),
                                   "license_sha256": hashlib.sha256(OSSL_FILES["LICENSE.txt"]).hexdigest()}}
    bwr.build_runtime_zip(work / "py.zip", work / "ossl.zip", out_zip, **comps)
    return comps


if __name__ == "__main__":
    import tempfile
    packager, out = sys.argv[1], pathlib.Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as t:
        build(load_packager(packager), pathlib.Path(t), out)
    print(hashlib.sha256(out.read_bytes()).hexdigest(), out)
