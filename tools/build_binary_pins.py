"""Builds use pinned checksums: what tools/build_binary.py builds the a4sx binary from, and the record it writes.

Packages: build_binary_requirements.txt (exact version and sha256 per system). What they are installed on, the base:
  * Linux: the Ubuntu image UBUNTU_IMAGE (by digest) and on top of it the .debs of build_binary_ubuntu.txt;
  * macOS, Windows: python-build-standalone in the version cli/amdx.py pins for a4sx's own macOS runtime
    (RUNTIME_VERSION); the macOS sums are RUNTIME_SHA there, the Windows one is PYTHON_SHA here.
`download` fetches the files for one system into a folder and keeps only what has its pinned sum. Before a build,
`check_base` and `check_wheels` check that folder (no network); `check_installed` and `check_image` compare the finished
environment with the lists. `write_record` puts <archive>.build.json beside the archive, and `check_record` is how
tools/cli_binaries_manifest.py reads it before an archive goes into the signed binaries file. Standard library only.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIST = ROOT / "tools" / "build_binary_requirements.txt"
UBUNTU_LIST = ROOT / "tools" / "build_binary_ubuntu.txt"
#: what goes into the program or builds it; a build takes these files from the commit
SOURCE = ("cli", "tools/a4sx_binary_entry.py", "tools/build_binary.py", "tools/build_binary_pins.py",
          "tools/build_binary_requirements.txt", "tools/build_binary_ubuntu.txt")
UBUNTU_URL = "https://launchpad.net/ubuntu/+archive/primary/+files"
PYTHON_URL = "https://github.com/astral-sh/python-build-standalone/releases/download"
#: ubuntu:24.04 of 2026-12-14, the index for every processor
UBUNTU_IMAGE = "docker.io/library/ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
#: sha256 of the image's own packages: sorted <name>_<version without epoch>_<arch> lines of its /var/lib/dpkg/status
UBUNTU_IMAGE_PACKAGES = {"amd64": "e436c0ee7c7e18d8732b4bfbb6fcfb206c5fedaa7b2f69031e0338843f451a69"}
#: binaries key -> Ubuntu's processor name or python-build-standalone's target, and the list's two markers there. Only
#: systems somebody has built and tried
TARGETS = {"linux-x64": ("amd64", "linux", "x86_64"),
           "macos-arm64": ("aarch64-apple-darwin", "darwin", "arm64"),
           "windows-x64": ("x86_64-pc-windows-msvc", "win32", "AMD64")}
#: from the release's own SHA256SUMS; a new RUNTIME_VERSION needs its line here
PYTHON_SHA = {"cpython-3.12.16+20261201-x86_64-pc-windows-msvc-install_only_stripped.tar.gz":
              "952f83b16f7e8023bac5e1c48dba9e4c1b9a14d63341eb5433c05869093acb97"}
_LINE = re.compile(r"([A-Za-z0-9._-]+)==([A-Za-z0-9.]+)(?: ; (.+))? --hash=sha256:([0-9a-f]{64})")
_MARKER = re.compile(r'(sys_platform|platform_machine) == "([A-Za-z0-9_]+)"')
_DEB = re.compile(r"([0-9a-f]{64})  (([a-z0-9.+-]+)_([A-Za-z0-9.+~-]+)_(amd64|arm64|all)\.deb)")
_WHEEL = re.compile(r"[A-Za-z0-9._]+-[A-Za-z0-9.]+-[A-Za-z0-9._-]+\.whl")


def stop(msg: str):
    raise SystemExit(f"build_binary_pins: {msg}")


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _target(key: str) -> tuple:
    return TARGETS.get(key) or stop(f"nothing is pinned for {key}: builds are for {', '.join(TARGETS)}")


def _lines(path: pathlib.Path, rx, form: str):
    for n, line in enumerate(path.read_text("utf-8").splitlines(), 1):
        if line.strip() and not line.startswith("#"):
            yield rx.fullmatch(line.strip()) or stop(f"{path.name} line {n} is not `{form}`"), n


def packages(key: str) -> list:
    """The Python packages for `key`: [{name, version, sha256}]."""
    here = dict(zip(("sys_platform", "platform_machine"), _target(key)[1:]))
    form, out = "name==version [; marker] --hash=sha256:…", []
    for m, n in _lines(LIST, _LINE, form):
        marks = [_MARKER.fullmatch(c) or stop(f"{LIST.name} line {n} is not `{form}`") for c in
                 (m[3].split(" and ") if m[3] else [])]
        if all(here[c[1]] == c[2] for c in marks):
            out.append({"name": m[1], "version": m[2], "sha256": m[4]})
    return out


def base(key: str) -> dict:
    """What the packages are installed on for `key`: {kind, files: [{name, version, file, sha256}]}, image on Linux."""
    target = _target(key)[0]
    if key.startswith("linux"):
        debs = [m for m, _ in _lines(UBUNTU_LIST, _DEB, "sha256  name_version_arch.deb") if m[5] in (target, "all")]
        return {"kind": "ubuntu", "image": UBUNTU_IMAGE,
                "files": [{"name": m[3], "version": m[4], "file": m[2], "sha256": m[1]} for m in debs]}
    text = (ROOT / "cli" / "amdx.py").read_text("utf-8")
    v = re.search(r'^RUNTIME_VERSION = "([0-9.]+\+[0-9]{8})"$', text, re.M)
    shas = re.search(r"^RUNTIME_SHA = \{\n(.*?)^\}$", text, re.M | re.S)
    if not v or not shas:
        stop("cli/amdx.py has no RUNTIME_VERSION and RUNTIME_SHA lines")
    file = f"cpython-{v[1]}-{target}-install_only_stripped.tar.gz"
    mac = dict(re.findall(r'^    "([a-z0-9_-]+)": "([0-9a-f]{64})",$', shas[1], re.M))
    sha = mac.get(key.replace("x64", "x86_64")) or PYTHON_SHA.get(file)
    if not sha:
        stop(f"{file} has no pinned checksum: add its line from the release's SHA256SUMS to PYTHON_SHA")
    return {"kind": "python-build-standalone",
            "files": [{"name": "cpython", "version": v[1], "file": file, "sha256": sha}]}


def _get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def download(key: str, inputs: pathlib.Path) -> None:
    """The one step with network: the pinned files for `key` into `inputs`, each checked before it is kept."""
    inputs.mkdir(parents=True, exist_ok=True)
    b = base(key)
    at = UBUNTU_URL if b["kind"] == "ubuntu" else f"{PYTHON_URL}/{b['files'][0]['version'].split('+')[1]}"
    todo = [(f"{at}/{urllib.parse.quote(f['file'])}", f["file"], f["sha256"]) for f in b["files"]]
    for p in packages(key):
        urls = json.loads(_get(f"https://pypi.org/pypi/{p['name']}/{p['version']}/json"))["urls"]
        u = next((u for u in urls if u["digests"]["sha256"] == p["sha256"]), None)
        if u is None or not _WHEEL.fullmatch(u["filename"]):
            stop(f"PyPI has no wheel of {p['name']} {p['version']} with the checksum in {LIST.name}")
        todo.append((u["url"], u["filename"], p["sha256"]))
    for url, name, want in todo:
        if not (inputs / name).is_file() or hashlib.sha256((inputs / name).read_bytes()).hexdigest() != want:
            data = _get(url)
            if hashlib.sha256(data).hexdigest() != want:
                stop(f"{url} doesn't have the pinned checksum {want}: it was not kept")
            (inputs / name).write_bytes(data)
        print(f"{want}  {name}", flush=True)


def checked(p: pathlib.Path, want: str) -> bytes:
    """The bytes of `p`, which have the sum `want`: a build uses these bytes, it doesn't read the file again."""
    if not p.is_file():
        stop(f"{p.parent} has no {p.name}: run tools/build_binary.py --download first")
    data = p.read_bytes()
    if hashlib.sha256(data).hexdigest() != want:
        stop(f"{p} doesn't have its pinned checksum {want}: delete it and run --download again")
    return data


def check_base(key: str, inputs: pathlib.Path) -> list:
    """The checked bytes of each file of `base`."""
    return [checked(inputs / f["file"], f["sha256"]) for f in base(key)["files"]]


def check_wheels(key: str, inputs: pathlib.Path) -> tuple:
    """The packages for `key`, each with its `file` in `inputs`, and the wheels' bytes. Any other wheel stops."""
    want, found, data = packages(key), {}, []
    for p in sorted(inputs.glob("*.whl")):
        name, version = (p.name.split("-") + [""])[:2]
        pin = next((w for w in want if norm(w["name"]) == norm(name)), None)
        if pin is None:
            stop(f"{p} is not in {LIST.name} for {key}: take it out of the folder")
        if version != pin["version"]:
            stop(f"{p} is version {version}, the list has {pin['name']}=={pin['version']}: take it out of the folder")
        data.append(checked(p, pin["sha256"]))
        found[pin["name"]] = dict(pin, file=p.name)
    missing = [f"{w['name']}=={w['version']}" for w in want if w["name"] not in found]
    if missing:
        stop(f"{inputs} has no wheel of {', '.join(missing)}: run tools/build_binary.py --download first")
    return list(found.values()), data


def check_installed(installed: list, want: list) -> None:
    """`installed` ([name, version] pairs) is exactly the list's packages: none missing, none more, no other version."""
    have = sorted(f"{norm(n)}=={v}" for n, v in installed)
    need = sorted(f"{norm(w['name'])}=={w['version']}" for w in want)
    if have != need:
        stop(f"the build environment holds {', '.join(have) or 'nothing'}; the list says {', '.join(need)}")


def check_image(key: str, installed: list) -> list:
    """`installed` (dpkg's <name>_<version>_<arch> lines) is exactly the .debs of the list and the pinned image's own
    packages; returns the image's own, for the record."""
    have = {re.sub(r"_[0-9]+:", "_", x) for x in installed}
    debs = {f["file"][:-len(".deb")] for f in base(key)["files"]}
    own = sorted(have - debs)
    if debs - have:
        stop(f"these packages of {UBUNTU_LIST.name} are not installed: {', '.join(sorted(debs - have))}")
    if hashlib.sha256("\n".join(own).encode()).hexdigest() != UBUNTU_IMAGE_PACKAGES[_target(key)[0]]:
        stop(f"the other packages here are not the ones of {UBUNTU_IMAGE}: {', '.join(own)}")
    return own


def record_path(archive: pathlib.Path) -> pathlib.Path:
    return archive.with_name(archive.name + ".build.json")


def write_record(archive: pathlib.Path, *, base: dict, packages: list, test_build: bool, **facts) -> None:
    rec = {"schema": 1, "archive": archive.name, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
           "test_build": test_build, "base": base, "packages": packages, **facts}
    record_path(archive).write_bytes((json.dumps(rec, indent=1, sort_keys=True) + "\n").encode("utf-8"))


def check_record(archive: pathlib.Path, key: str, version: str) -> str:
    """`archive` has its build record, isn't a test build, is `version`, and was built from a clean git checkout and
    exactly this checkout's pins; returns the commit it was built from."""
    p = record_path(archive)
    try:
        rec = json.loads(p.read_bytes())
        test, of, on = rec["test_build"], (rec["archive"], rec["sha256"]), rec["base"]
        commit, dirty, is_version = rec["commit"], rec["dirty"], rec["version"]
        built = sorted((w["name"], w["version"], w["sha256"]) for w in rec["packages"])
    except (OSError, ValueError, KeyError, TypeError):
        stop(f"{archive} has no readable build record {p.name} beside it: keep the two files from "
             "tools/build_binary.py together")
    if test is not False:
        stop(f"{archive} is a test build: only a build from the pinned lists goes into the binaries file")
    if of != (archive.name, hashlib.sha256(archive.read_bytes()).hexdigest()):
        stop(f"{p.name} is the record of another build than {archive}")
    if on != base(key) or built != sorted((w["name"], w["version"], w["sha256"]) for w in packages(key)):
        stop(f"{archive} was built from other pins than this checkout's")
    if is_version != version:
        stop(f"{archive} is a4sx {is_version}, the release manifest says {version}")
    if dirty is not False or not re.fullmatch(r"[0-9a-f]{40}", str(commit)):
        stop(f"{archive} was not built from a clean git checkout: commit everything, then build it again")
    return commit


def check_source(repo: pathlib.Path, commit: str, files: dict, release: str) -> None:
    """The a4sx files in `commit` are the release's: `files` (the release manifest's, file name in cli/ -> sha256), and
    all of SOURCE is as in the commit `release`, except the signed files, which come after the build."""
    git = ["git", "--no-replace-objects", "-C", str(repo)]
    if subprocess.run(git + ["cat-file", "-e", commit + "^{commit}"], capture_output=True).returncode:
        stop(f"the archives were built from commit {commit}, which {repo} doesn't have: fetch it")
    other = {f"cli/{n}" for n, sha in files.items()
             if hashlib.sha256(subprocess.run(git + ["cat-file", "blob", f"{commit}:cli/{n}"],
                                              capture_output=True).stdout).hexdigest() != sha}
    other.update(subprocess.run(git + ["diff", "--name-only", "--no-renames", "-z", commit, release, "--", *SOURCE,
                                       ":(exclude)cli/a4sx-cli-*.json*"], check=True,
                                capture_output=True).stdout.decode("utf-8").split("\0")[:-1])
    if other:
        stop(f"the archives were built from commit {commit}, where {', '.join(sorted(other))} isn't the release's: "
             "build them again from the release's commit")
