#!/usr/bin/env python3
"""Build the a4sx binary for THIS machine: cli/amdx.py + cli/ipc_proxy.py (+ cli/browser_host.py) frozen with their
own Python into one program (the binary route, CLI 0.59.191; docs/runbooks/cli-binary-build.md).

    python3 -I tools/build_binary.py --download [--out DIR]                  # with network: fetch the pinned files
    python3 -I tools/build_binary.py [--mode onefile|onedir] [--out DIR]     # without network: build from them

Builds use pinned checksums (tools/build_binary_pins.py): everything the binary is built with comes from the --inputs
folder, each file checked against its pinned sha256, and every build makes its own environment from the checked bytes.
The a4sx files and this script come from the checkout's commit (`run_from_commit`), so nothing else in the checkout gets
into the program; a checkout with changes stops.
  * macOS, Windows: it unpacks the pinned python-build-standalone archive.
  * Linux: it starts a container of the pinned Ubuntu image (podman or docker) without network, installs the pinned
    .debs there (Ubuntu's Python 3.12) and runs itself in it; before it builds, it compares dpkg's list with the pins.
  * All: a venv of that Python, without pip, with the pinned wheels unpacked into it.
The Python that runs this script only runs this script: any 3.9 or later will do, nothing is installed into it, and
nothing of it goes into the binary. If PyInstaller takes a file from anywhere else on the machine, the build stops.
--test-build is the exception: it builds the checkout's files as they are, with the Python that runs the script and
whatever is installed there, and names and records the result as a test build, which tools/cli_binaries_manifest.py
refuses.

Prerequisites: on macOS the Xcode Command Line Tools (codesign), on Linux podman or docker, on Windows nothing more
(signtool only for real signing).

What it does: PyInstaller with --name a4sx, the entry tools/a4sx_binary_entry.py (`a4sx __ipc-proxy …` runs the proxy,
anything else the CLI), cli/ on the module path with amdx, ipc_proxy and browser_host as hidden imports, readline and
tkinter left out, no UPX.
--mode onedir (the default, the form that ships on every OS): a folder with the exe, a NOTICE and a contents folder
`_a4sx-<version>-<build id>` (unique per build), packed deterministically (sorted entries, SOURCE_DATE_EPOCH or the
commit time as every mtime, uid/gid 0, fixed modes, no gzip name or time) as dist/a4sx-<os>-<arch>.tar.gz (macOS,
Linux) or dist/a4sx-windows-<arch>.zip: the names the server serves at /cli/<version>/ and the keys of the signed
binaries file (tools/cli_binaries_manifest.py --binary KEY=PATH). The bytes PyInstaller makes are not reproducible
themselves (build ids, signatures), so a rebuild gives another sha256: the binaries file pins THE built file.
--mode onefile: dist/a4sx-<os>-<arch>-onefile[.exe], a comparison build only (it unpacks itself at every start and runs
as two processes, so a SIGKILL or SIGSTOP reaches only the unpacker); never served.

Signing (one hook per OS, before the artefact is hashed; a NO-OP that says "unsigned (no credentials)" without them;
no secret is ever printed):
  * macOS: always at least an ad-hoc signature (`codesign --force -s -`; arm64 runs nothing unsigned). With
    A4SX_MAC_SIGN_ID (a "Developer ID Application: …" identity in the keychain): PyInstaller signs the bundled
    binaries with it, then `codesign --force --options runtime --timestamp -s ID` on the exe (A4SX_MAC_ENTITLEMENTS:
    an optional entitlements plist), and with A4SX_MAC_NOTARY_PROFILE (a `notarytool store-credentials` keychain
    profile; A4SX_MAC_NOTARY_KEYCHAIN when it lives in another keychain) `xcrun notarytool submit --wait` of a zip
    of it. A bare binary can't be stapled: Gatekeeper checks it online at its first run.
  * Windows: with A4SX_WIN_SIGNTOOL (signtool.exe) and either A4SX_WIN_SIGN_CERT_SHA1 (a code-signing certificate in
    the user's store, by thumbprint) or A4SX_WIN_TS_DLIB + A4SX_WIN_TS_METADATA (Azure Trusted Signing's
    Azure.CodeSigning.Dlib.dll and its metadata.json): `signtool sign /fd SHA256 /tr <timestamp> /td SHA256 …` on
    the exe. A4SX_WIN_TS_URL overrides the timestamp server.
  * Linux: none (the signed release manifest pins the sha256).

It prints the artefact's path, size and sha256, and the build's facts (Python, OpenSSL, PyInstaller, mode), and writes
the build record <artefact>.build.json: the Python (on Linux the Ubuntu image) and every package it was built with, with
version and sha256.
"""
from __future__ import annotations

import sys

if __name__ == "__main__" and not sys.flags.isolated:   # before any import that PYTHONPATH could redirect
    raise SystemExit("build_binary: start it with -I: python3 -I tools/build_binary.py")

import argparse
import ast
import hashlib
import io
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import tarfile
import types
import uuid
import zipfile


def _own(name: str) -> types.ModuleType:
    """tools/<name>.py, read as text. An import would also take a folder, a library or a cached file of that name, and
    git doesn't show those."""
    if name not in sys.modules:
        path = pathlib.Path(__file__).resolve().with_name(name + ".py")
        mod = sys.modules[name] = types.ModuleType(name)
        mod.__file__ = str(path)
        exec(compile(path.read_bytes(), str(path), "exec"), mod.__dict__)
    return sys.modules[name]


pins = _own("build_binary_pins")
ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "cli"
ENTRY = ROOT / "tools" / "a4sx_binary_entry.py"
NAME = "a4sx"
HIDDEN = ("amdx", "ipc_proxy", "browser_host")
#: stdlib modules the CLI and the proxy import inside functions, some on one OS only. PyInstaller's analysis finds
#: function-level imports too; these are named anyway, so a module only one OS imports is never left out there
HIDDEN_STDLIB = ("ssl", "sqlite3", "ctypes", "ctypes.util", "zipfile", "tarfile", "secrets", "hmac", "ipaddress",
                 "uuid", "http.server", "socketserver", "unicodedata", "asyncio")
HIDDEN_POSIX = ("fcntl", "termios", "pty", "tty", "resource", "grp", "pwd")
HIDDEN_WINDOWS = ("ctypes.wintypes", "msvcrt", "winreg", "_winapi", "_overlapped")
#: never bundled: readline would bring GNU readline (GPL) along, and the CLI never imports it; tkinter is unused
EXCLUDE = ("readline", "tkinter")
DEFAULT_TS_URL = "http://timestamp.acs.microsoft.com"
NOTICE = "NOTICE"
_MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
          b"\xbe\xba\xfe\xca")


def source_date_epoch() -> int:
    """SOURCE_DATE_EPOCH, else the commit time of HEAD, else 0: the packed files' mtime (deterministic packing)."""
    v = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if v.isdigit():
        return int(v)
    r = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%ct"], capture_output=True, text=True)
    return int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip().isdigit() else 0


def source_state() -> dict:
    """Which source this is, for the record: {commit, dirty}; no commit outside a git checkout."""
    git = ["git", "-C", str(ROOT)]
    head = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True)
    changed = subprocess.run(git + ["status", "--porcelain"], capture_output=True, text=True)
    if head.returncode or changed.returncode:
        return {"commit": None, "dirty": True}
    return {"commit": head.stdout.strip(), "dirty": bool(changed.stdout.strip())}


def macho_files(folder: pathlib.Path) -> list:
    """Every Mach-O file under `folder` (dylibs, .so extension modules, the exe), deepest first: what codesign signs
    one by one before the exe itself (links are skipped: their targets are signed)."""
    out = []
    for p in sorted(folder.rglob("*"), key=lambda x: (-len(x.parts), str(x))):
        if p.is_file() and not p.is_symlink():
            with open(p, "rb") as f:
                if f.read(4) in _MACHO:
                    out.append(p)
    return out


def say(msg: str) -> None:
    print(f"build_binary: {msg}", flush=True)


def os_key() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    raise SystemExit(f"build_binary: no binary is built for {sys.platform}")


def arch_key() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64", "x64"):
        return "x64"
    if m in ("arm64", "aarch64"):
        return "arm64"
    raise SystemExit(f"build_binary: no binary is built for the processor {m!r}")


def cli_version() -> str:
    m = re.search(r'^__version__ = "([0-9]+\.[0-9]+\.[0-9]+)"', (CLI / "amdx.py").read_text("utf-8"), re.M)
    if not m:
        raise SystemExit("build_binary: cli/amdx.py names no __version__")
    return m.group(1)


def sha256(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(argv: list, **kw) -> subprocess.CompletedProcess:
    say("run: " + " ".join(str(a) for a in argv))
    return subprocess.run([str(a) for a in argv], check=True, **kw)


def build_env(work: pathlib.Path) -> dict:
    """The environment of every build step: nothing in it redirects Python, PyInstaller or the library loader."""
    drop = ("PYTHON", "PYINSTALLER_", "LD_", "DYLD_", "__PYVENV")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(drop)}
    return dict(env, PYINSTALLER_CONFIG_DIR=str(work / "pyi-config"))


def make_env(archive: bytes | None, wheels: list, work: pathlib.Path, env: dict) -> pathlib.Path:
    """A fresh venv in `work` from checked bytes alone; returns its Python. `archive`: the standalone Python to unpack
    (None: in the pinned image, whose Python runs this script). The wheels are pure ones: unpacking installs them."""
    win = sys.platform == "win32"
    python = pathlib.Path(sys.executable)
    if archive is not None:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as t:
            t.extractall(work / "python", **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
        python = work / "python" / "python" / ("python.exe" if win else "bin/python3")
    run([python, "-I", "-m", "venv", "--without-pip", work / "venv"], env=env)
    site = next((work / "venv").glob("Lib/site-packages" if win else "lib/python3*/site-packages"))
    for w in wheels:
        with zipfile.ZipFile(io.BytesIO(w)) as z:
            z.extractall(site)
    return work / "venv" / ("Scripts/python.exe" if win else "bin/python")


def engine() -> str:
    return shutil.which("podman") or shutil.which("docker") or sys.exit(
        "build_binary: a Linux build runs in the pinned Ubuntu image: podman or docker is needed")


def export(commit: str, dest: pathlib.Path) -> None:
    """`pins.SOURCE` as `commit` has it, byte for byte, into `dest`."""
    git = ["git", "--no-replace-objects", "-C", str(ROOT)]
    names = subprocess.run(git + ["ls-tree", "-r", "-z", "--name-only", "--full-tree", commit, "--",
                                   *pins.SOURCE],
                           check=True, capture_output=True).stdout.decode("utf-8").split("\0")[:-1]
    for n in names:
        (dest / n).parent.mkdir(parents=True, exist_ok=True)
        (dest / n).write_bytes(subprocess.run(git + ["cat-file", "blob", f"{commit}:{n}"], check=True,
                                              capture_output=True).stdout)


def run_from_commit(key: str, inputs: pathlib.Path, out: pathlib.Path, work: pathlib.Path, mode: str) -> int:
    """This script again, from an export of the checkout's commit in out/.source. On Linux in a container of the pinned
    image: no network, the export and `inputs` read-only, the .debs copied, checked again and installed first; only
    `out` comes back."""
    pins.check_base(key, inputs)
    pins.check_wheels(key, inputs)
    now = source_state()
    if now["dirty"]:
        raise SystemExit("build_binary: a build needs a git checkout without changes: commit everything first, or use "
                         "--test-build")
    src, epoch = out / ".source", str(source_date_epoch())
    if src.exists():
        shutil.rmtree(src)
    export(now["commit"], src)
    args = ["--from-commit", now["commit"], "--mode", mode]
    if not key.startswith("linux"):
        run([sys.executable, "-I", src / "tools" / "build_binary.py", *args, "--inputs", inputs, "--work", work,
             "--out", out], env=dict(os.environ, SOURCE_DATE_EPOCH=epoch))
        return 0
    debs = pins.base(key)["files"]
    steps = ('mkdir /tmp/debs && cd /inputs && cp "$@" /tmp/debs && cd /tmp/debs && echo "$SUMS" | '
             'sha256sum -c --strict --quiet && DEBIAN_FRONTEND=noninteractive dpkg -i "$@" && '
             "exec python3.12 -I /src/tools/build_binary.py "
             f"{' '.join(args)} --inputs /inputs --work /tmp/work --out /out")
    run([engine(), "run", "--rm", "--pull=never", "--network=none", "--security-opt", "label=disable",
         "-e", f"SOURCE_DATE_EPOCH={epoch}", "-e", "SUMS=" + "\n".join(f"{f['sha256']}  {f['file']}" for f in debs),
         "-v", f"{src}:/src:ro", "-v", f"{inputs}:/inputs:ro", "-v", f"{out}:/out", pins.UBUNTU_IMAGE,
         "sh", "-ec", steps, "sh"] + [f["file"] for f in debs])
    say(f"/out is {out}")
    return 0


def check_origin(build: pathlib.Path, allowed: tuple) -> None:
    """Every file PyInstaller took (its own lists, build/*.toc) lies in one of the `allowed` folders."""
    taken, lists = set(), sorted(build.glob("*.toc"))

    def walk(x) -> None:
        if isinstance(x, tuple) and len(x) == 3 and all(isinstance(v, str) for v in x) and x[2].isupper():
            taken.add(x[1])
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    for p in lists:
        walk(ast.literal_eval(p.read_text("utf-8")))
    if not taken:
        raise SystemExit(f"build_binary: {build} has no lists of the files PyInstaller took")
    outside = sorted(p for p in taken if p and (os.path.isabs(p) or os.path.exists(p))     # some entries name no file
                     and not any(pathlib.Path(p).resolve().is_relative_to(a) for a in allowed))
    if outside:
        raise SystemExit("build_binary: these files are from this machine, not from the pinned ones: "
                         + ", ".join(outside))


_PROBE = """import importlib.metadata as m, json, platform, ssl, sys
d = {x.metadata["Name"]: x for x in m.distributions()}
print(json.dumps({"python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION, "tls13": ssl.HAS_TLSv1_3,
                  "base": sys.base_prefix, "packages": sorted((n, x.version) for n, x in d.items()),
                  "site": str(d["pyinstaller"].locate_file("")) if "pyinstaller" in d else ""}))"""


def probe(py, env: dict) -> dict:
    """What the build Python is and holds: its version, OpenSSL, packages."""
    f = json.loads(subprocess.run([str(py), "-I", "-c", _PROBE], check=True, capture_output=True, text=True,
                                  env=env).stdout)
    if not f["site"]:
        raise SystemExit(f"build_binary: PyInstaller is not installed in {py}")
    if not (f["openssl"].startswith("OpenSSL ") and f["tls13"]):
        raise SystemExit(f"build_binary: this Python's ssl is {f['openssl']} (needs OpenSSL with TLS 1.3)")
    return f


def pyinstaller_argv(py, mode: str, work: pathlib.Path, contents: str | None, mac_id: str | None) -> list:
    a = [py, "-I", "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN",
         "--name", NAME, "--console", "--noupx",
         "--distpath", work / "dist", "--workpath", work / "build", "--specpath", work,
         "--paths", CLI]
    for h in HIDDEN + HIDDEN_STDLIB + (HIDDEN_WINDOWS if sys.platform == "win32" else HIDDEN_POSIX):
        a += ["--hidden-import", h]
    for m in EXCLUDE:
        a += ["--exclude-module", m]
    a += ["--onefile"] if mode == "onefile" else ["--onedir", "--contents-directory", contents]
    if mac_id:
        a += ["--codesign-identity", mac_id]
        ent = os.environ.get("A4SX_MAC_ENTITLEMENTS")
        if ent:
            a += ["--osx-entitlements-file", ent]
    a.append(ENTRY)
    return a


def sign_macos(exe: pathlib.Path, mac_id: str | None, onedir: bool = False) -> str:
    """At least ad-hoc; Developer ID + hardened runtime + notarization when the credentials are there. A onedir
    folder: every Mach-O in its contents folder first (deepest first), then the exe."""
    inner = [p for p in macho_files(exe.parent) if p != exe] if onedir else []
    if not mac_id:
        for p in inner:
            run(["codesign", "--force", "-s", "-", p], stdout=subprocess.DEVNULL)
        run(["codesign", "--force", "-s", "-", exe])
        run(["codesign", "--verify", "--verbose=2", exe])
        say("unsigned (no credentials): ad-hoc signature applied (A4SX_MAC_SIGN_ID not set)")
        return "ad-hoc"
    a = ["codesign", "--force", "--options", "runtime", "--timestamp", "-s", mac_id]
    ent = os.environ.get("A4SX_MAC_ENTITLEMENTS")
    for p in inner:
        run(a + [p], stdout=subprocess.DEVNULL)
    if ent:
        a += ["--entitlements", ent]
    run(a + [exe])
    run(["codesign", "--verify", "--strict", "--verbose=2", exe])
    prof = os.environ.get("A4SX_MAC_NOTARY_PROFILE")
    if not prof:
        say("signed with A4SX_MAC_SIGN_ID; not notarized (A4SX_MAC_NOTARY_PROFILE not set)")
        return "developer-id"
    z = exe.parent.parent / f"{exe.name}.notarize.zip"
    run(["ditto", "-c", "-k", "--keepParent", exe.parent if onedir else exe, z])
    try:
        kc = os.environ.get("A4SX_MAC_NOTARY_KEYCHAIN")   # a profile stored in another keychain than the login one
        run(["xcrun", "notarytool", "submit", z, "--keychain-profile", prof, "--wait"]
            + (["--keychain", kc] if kc else []))
    finally:
        z.unlink(missing_ok=True)
    say("signed with A4SX_MAC_SIGN_ID and notarized (a bare binary can't be stapled)")
    return "developer-id+notarized"


def sign_windows(exe: pathlib.Path) -> str:
    tool = os.environ.get("A4SX_WIN_SIGNTOOL")
    thumb = os.environ.get("A4SX_WIN_SIGN_CERT_SHA1")
    dlib, meta = os.environ.get("A4SX_WIN_TS_DLIB"), os.environ.get("A4SX_WIN_TS_METADATA")
    if not tool or not (thumb or (dlib and meta)):
        say("unsigned (no credentials): A4SX_WIN_SIGNTOOL with A4SX_WIN_SIGN_CERT_SHA1 or A4SX_WIN_TS_DLIB + "
            "A4SX_WIN_TS_METADATA not set")
        return "unsigned"
    a = [tool, "sign", "/v", "/fd", "SHA256", "/tr", os.environ.get("A4SX_WIN_TS_URL") or DEFAULT_TS_URL,
         "/td", "SHA256"]
    a += ["/sha1", thumb] if thumb else ["/dlib", dlib, "/dmdf", meta]
    run(a + [exe])
    run([tool, "verify", "/pa", "/v", exe])
    return "authenticode"


def zip_dir(src: pathlib.Path, dest: pathlib.Path, mtime: int) -> None:
    """Windows: the onedir folder's CONTENT (the exe, the NOTICE, the contents folder) at the top of a zip, in a fixed
    order with fixed times."""
    import time
    dt = time.gmtime(max(mtime, 315532800))[:6]   # a zip can't date before 1980
    files = sorted(p for p in src.rglob("*") if p.is_file() or p.is_symlink())
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in files:
            if p.is_symlink():
                raise SystemExit(f"build_binary: {p} is a symlink; the Windows zip can't carry it")
            zi = zipfile.ZipInfo(p.relative_to(src).as_posix(), dt)
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, p.read_bytes())


def tar_dir(src: pathlib.Path, dest: pathlib.Path, mtime: int) -> None:
    """macOS, Linux: the onedir folder's CONTENT (the exe, the NOTICE, the contents folder) at the top of a tar.gz,
    deterministic: sorted entries, mtime `mtime`, uid/gid 0 with no names, modes 0755 (folders, executables) or 0644,
    links kept as links, and a gzip header without a name or a time."""
    import gzip
    import stat
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for p in sorted(src.rglob("*"), key=lambda x: x.relative_to(src).as_posix()):
            ti = t.gettarinfo(str(p), p.relative_to(src).as_posix())
            ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = mtime, 0, 0, "", ""
            ti.pax_headers = {}
            if ti.isdir() or (ti.isfile() and os.stat(p).st_mode & stat.S_IXUSR):
                ti.mode = 0o755
            elif ti.isfile():
                ti.mode = 0o644
            elif not ti.issym():
                raise SystemExit(f"build_binary: {p} is neither a file, a folder nor a link")
            if ti.isfile():
                with open(p, "rb") as f:
                    t.addfile(ti, f)
            else:
                t.addfile(ti)
    with open(dest, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as g:
        g.write(buf.getvalue())


def libraries(folder: pathlib.Path) -> list:
    return sorted(p for p in folder.rglob("*") if p.is_file() and (".so" in p.name or p.suffix in (".dylib", ".dll")))


def write_notice(folder: pathlib.Path, version: str, key: str, piv: str, facts: dict, test_build: bool) -> None:
    """The NOTICE beside the exe: what this folder bundles and the licence texts the build Python has for them."""
    base = pathlib.Path(facts["base"])
    mm = ".".join(facts["python"].split(".")[:2])
    py_lic = next((p for p in (base / "LICENSE.txt", base / "lib" / f"python{mm}" / "LICENSE.txt",
                               pathlib.Path(f"/usr/share/doc/python{mm}/copyright")) if p.is_file()), None)
    pyi_lic = next(iter(sorted(pathlib.Path(facts["site"]).glob("pyinstaller-*.dist-info/licenses/COPYING.txt"))),
                   None)
    libs = sorted({p.name for p in libraries(folder)})
    # the NOTICE's own lines (ours); the licence texts below them are quoted
    parts = ["TEST BUILD, not for a release.", ""] if test_build else []
    parts += [f"a4sx {version} ({key}): this folder is the a4sx program with its own Python. It bundles the software",
              "listed below; each part keeps its own licence.", "",
              f"- Python {facts['python']} ({facts['python']}): the PSF License Agreement, text below.",
              f"- {facts['openssl']}: the Apache License 2.0 (https://www.openssl.org/source/license.html).",
              f"- the PyInstaller {piv} bootloader: the GNU GPL 2.0 or later with the PyInstaller bootloader exception, "
              "text below.",
              "- libraries Python links, in this folder: " + (", ".join(libs) if libs else "none"), ""]
    for title, p in (("Python", py_lic), ("PyInstaller", pyi_lic)):
        parts += ["=" * 78, f"{title}: {p.name if p else 'licence file not found on the build machine'}", "=" * 78,
                  p.read_text("utf-8", "replace") if p else "", ""]
    (folder / NOTICE).write_text("\n".join(parts), "utf-8")


def main(argv=None) -> int:
    key_os, key_arch = os_key(), arch_key()
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--mode", choices=("onedir", "onefile"), default="onedir",
                    help="onedir (the default, the form that ships) or onefile (a comparison build, never served)")
    ap.add_argument("--out", type=pathlib.Path, default=ROOT / "dist",
                    help="where the artefact goes (default: dist/ in the checkout)")
    ap.add_argument("--work", type=pathlib.Path, default=None, help="PyInstaller's build folder (default: OUT/.work)")
    ap.add_argument("--inputs", type=pathlib.Path, default=None,
                    help="the folder with the pinned files (default: OUT/.inputs)")
    ap.add_argument("--download", action="store_true",
                    help="only fetch the pinned files for this machine into --inputs (and the Linux image), then stop")
    ap.add_argument("--test-build", action="store_true",
                    help="build with the Python that runs this script and its packages; never for a release")
    ap.add_argument("--from-commit", metavar="COMMIT", help=argparse.SUPPRESS)   # run_from_commit's own call
    a = ap.parse_args(argv)
    if a.from_commit and (ROOT / ".git").exists():
        ap.error("--from-commit is only for the script's own call, in the copy it makes of the commit")
    key = f"{key_os}-{key_arch}"
    out = a.out.resolve()
    work = (a.work or out / ".work").resolve()
    inputs = (a.inputs or out / ".inputs").resolve()
    if a.download:
        pins.download(key, inputs)
        if key_os == "linux":
            run([engine(), "pull", pins.UBUNTU_IMAGE])
        return 0
    # the served name, or one the server never serves for a comparison build; a build that stops leaves no archive there
    art = out / (f"{NAME}-{key}" + ("-test" if a.test_build else "") + (
        ("-onefile" + (".exe" if key_os == "windows" else "")) if a.mode == "onefile"
        else ".zip" if key_os == "windows" else ".tar.gz"))
    for old in (art, pins.record_path(art)):
        old.unlink(missing_ok=True)
    if not (a.from_commit or a.test_build):
        try:
            return run_from_commit(key, inputs, out, work, a.mode)
        except subprocess.CalledProcessError:
            raise SystemExit("build_binary: the build stopped (why: above); there is no archive") from None
    version = cli_version()
    own = {"commit": a.from_commit, "dirty": False} if a.from_commit else source_state()
    if not a.test_build:   # everything is checked before anything runs or is written
        packages, wheels = pins.check_wheels(key, inputs)
        archive = None if key_os == "linux" else pins.check_base(key, inputs)[0]
        if key_os == "linux":
            q = ["dpkg-query", "-W", "-f", "${Package}_${Version}_${Architecture}\\n"]
            own["image_packages"] = pins.check_image(key, subprocess.run(q, check=True, capture_output=True,
                                                                         text=True).stdout.split())
    out.mkdir(parents=True, exist_ok=True)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    benv = build_env(work)
    py = pathlib.Path(sys.executable) if a.test_build else make_env(archive, wheels, work, benv)
    facts = probe(py, benv)
    if a.test_build:
        base = {"kind": "test build: the Python that ran the script", "files": []}
        packages = [{"name": n, "version": v, "file": None, "sha256": None} for n, v in facts["packages"]]
    else:
        base = pins.base(key)
        pins.check_installed(facts["packages"], packages)
    piv = dict(facts["packages"])["pyinstaller"]
    mac_id = os.environ.get("A4SX_MAC_SIGN_ID") if key_os == "macos" else None
    contents = f"_a4sx-{version}-{uuid.uuid4().hex[:8]}" if a.mode == "onedir" else None
    run(pyinstaller_argv(py, a.mode, work, contents, mac_id), env=benv)
    exe_name = NAME + (".exe" if key_os == "windows" else "")
    built = work / "dist" / NAME / exe_name if a.mode == "onedir" else work / "dist" / exe_name
    if not built.is_file():
        raise SystemExit(f"build_binary: PyInstaller made no {built}")
    if not a.test_build and key_os != "linux":   # the Linux image holds nothing that isn't pinned
        check_origin(work / "build" / NAME, (work, ROOT))
    ent = os.environ.get("A4SX_MAC_ENTITLEMENTS") if mac_id else None
    if ent:
        own["entitlements"] = {"file": pathlib.Path(ent).name, "sha256": sha256(pathlib.Path(ent))}
    signed = (sign_macos(built, mac_id, onedir=a.mode == "onedir") if key_os == "macos"
              else sign_windows(built) if key_os == "windows" else "none (Linux)")
    # a smoke of both programs in it (neither reaches the network): the CLI's help, the proxy's capabilities. In a
    # throwaway home, so the build machine's own a4sx config and state are never read or written
    home = work / "smoke-home"
    home.mkdir()
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), APPDATA=str(home / "AppData" / "Roaming"),
               LOCALAPPDATA=str(home / "AppData" / "Local"), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_STATE_HOME=str(home / ".local" / "state"), XDG_CACHE_HOME=str(home / ".cache"),
               XDG_DATA_HOME=str(home / ".local" / "share"))
    run([built, "--help"], stdout=subprocess.DEVNULL, env=env)
    run([built, "__ipc-proxy", "mesh-capabilities"], stdout=subprocess.DEVNULL, env=env)
    if a.mode == "onedir":
        write_notice(built.parent, version, key, piv, facts, a.test_build)
        (zip_dir if key_os == "windows" else tar_dir)(built.parent, art, source_date_epoch())
    else:
        shutil.copy2(built, art)
    sha = sha256(art)
    pins.write_record(art, base=base, packages=packages, test_build=a.test_build, version=version, target=key,
                      mode=a.mode, python=facts["python"], openssl=facts["openssl"], signature=signed, **own)
    say(f"a4sx {version}, {key}, {a.mode}; Python {facts['python']}, {facts['openssl']}, "
        f"PyInstaller {piv}; signature: {signed}")
    say(f"artefact: {art}")
    say(f"size: {art.stat().st_size} bytes")
    say(f"sha256: {sha}")
    say(f"build record: {pins.record_path(art)} (keep the two together)")
    if a.test_build:
        say("TEST BUILD: made with this machine's own Python and packages; it can't go into the binaries file")
    elif a.mode == "onedir":
        say(f"binaries file: python3 -I tools/cli_binaries_manifest.py --release-manifest … --binary {key}={art}")
    else:
        say("onefile: a comparison build only (it runs as two processes; the server never serves it)")
    print(f"{sha}  {art.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
