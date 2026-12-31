"""#3324: Linux Python builds without os.memfd_create (or kernels returning ENOSYS) must fall back
to the private temp-file path in ipc_proxy._openssl instead of crashing with AttributeError."""
from __future__ import annotations

import errno
import json
import os
import pathlib
import sys

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli/ipc_proxy.py", "ipc_proxy_3324_memfd", cache=False)


def _fake_openssl(tmp_path: pathlib.Path, rc: int = 0) -> tuple[pathlib.Path, pathlib.Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "openssl-calls.json"
    exe = bindir / "openssl"
    exe.write_text(
        f"""#!{sys.executable} -I
import json, os, stat, sys
a = sys.argv[1:]
if a == ["version"]:   # it runs, only the signing fails: the code stays "openssl", not "openssl_unusable"
    print("OpenSSL 3.0.13 30 Jan 2024")
    sys.exit(0)
src = a[a.index("-in") + 1]
if "-rawin" in a and (src == "-" or src.startswith("/proc/")):
    sys.stderr.write("Error: unable to determine file size for oneshot operation\\n")
    sys.exit(1)
st = os.lstat(src)
json.dump(
    {{
        "path": src,
        "data": open(src, "rb").read().decode(),
        "regular": stat.S_ISREG(st.st_mode),
        "mode": stat.S_IMODE(st.st_mode),
    }},
    open({str(log)!r}, "w"),
)
if {rc}:
    sys.stderr.write("Error: simulated failure\\n")
    sys.exit({rc})
sys.stdout.buffer.write(b"s" * 64)
""",
        encoding="utf-8",
    )
    exe.chmod(0o755)
    return bindir, log


def test_linux_openssl_falls_back_to_private_tempfile_when_memfd_create_missing(monkeypatch, tmp_path):
    if ipc.pf_win() or ipc.pf_mac():
        pytest.skip("Linux-only memfd fallback test")
    bindir, log = _fake_openssl(tmp_path)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ.get('PATH', '')}")
    monkeypatch.delattr(os, "memfd_create", raising=False)
    kd = tmp_path / "keydir"
    kd.mkdir(mode=0o700)

    sig = ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg", in_dir=str(kd))

    assert sig == b"s" * 64
    seen = json.loads(log.read_text(encoding="utf-8"))
    assert os.path.dirname(seen["path"]) == str(kd)
    assert seen["data"] == "msg"
    assert seen["regular"] and seen["mode"] == 0o600
    assert list(kd.iterdir()) == []


def test_linux_openssl_falls_back_to_private_tempfile_when_memfd_create_enosys(monkeypatch, tmp_path):
    if ipc.pf_win() or ipc.pf_mac():
        pytest.skip("Linux-only memfd fallback test")
    bindir, log = _fake_openssl(tmp_path)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ.get('PATH', '')}")

    def _enosys(*_args, **_kwargs):
        raise OSError(errno.ENOSYS, "Function not implemented")

    monkeypatch.setattr(os, "memfd_create", _enosys, raising=False)
    kd = tmp_path / "keydir"
    kd.mkdir(mode=0o700)

    sig = ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg", in_dir=str(kd))

    assert sig == b"s" * 64
    seen = json.loads(log.read_text(encoding="utf-8"))
    assert os.path.dirname(seen["path"]) == str(kd)
    assert seen["data"] == "msg"
    assert seen["regular"] and seen["mode"] == 0o600
    assert list(kd.iterdir()) == []


def test_linux_openssl_tempfile_fallback_unlinks_on_openssl_failure(monkeypatch, tmp_path):
    if ipc.pf_win() or ipc.pf_mac():
        pytest.skip("Linux-only memfd fallback test")
    bindir, log = _fake_openssl(tmp_path, rc=1)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ.get('PATH', '')}")
    monkeypatch.delattr(os, "memfd_create", raising=False)
    kd = tmp_path / "keydir"
    kd.mkdir(mode=0o700)

    with pytest.raises(ipc.MeshError, match="openssl failed: Error: simulated failure") as exc:
        ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg", in_dir=str(kd))

    assert exc.value.code == "openssl"
    assert json.loads(log.read_text(encoding="utf-8"))["data"] == "msg"
    assert list(kd.iterdir()) == []


def test_linux_openssl_tempfile_fallback_requires_in_dir(monkeypatch):
    if ipc.pf_win() or ipc.pf_mac():
        pytest.skip("Linux-only memfd fallback test")
    called = []
    monkeypatch.setattr(ipc.subprocess, "run", lambda *a, **k: called.append(a))
    monkeypatch.delattr(os, "memfd_create", raising=False)

    with pytest.raises(ipc.MeshError, match="needs a private dir"):
        ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg")

    assert called == []


def test_linux_mesh_identity_sign_matches_with_and_without_memfd_create(monkeypatch, tmp_path):
    if ipc.pf_win() or ipc.pf_mac():
        pytest.skip("Linux-only memfd fallback test")
    if ipc.mesh_ed25519_pure_reason() is not None:
        pytest.skip("host openssl does not use the external openssl signing path")
    kd = tmp_path / "keydir"
    kd.mkdir(mode=0o700)
    ident = ipc.MeshIdentity(str(kd))
    assert not ident.pure
    before = sorted(p.name for p in kd.iterdir())

    sig_with_memfd = ident.sign(b"issue-3324-payload")
    monkeypatch.delattr(os, "memfd_create", raising=False)
    sig_without_memfd = ident.sign(b"issue-3324-payload")

    assert sig_without_memfd == sig_with_memfd
    assert len(sig_without_memfd) == 64
    assert sorted(p.name for p in kd.iterdir()) == before
