"""Builds use pinned checksums (tools/build_binary_pins.py, tools/build_binary.py; docs/runbooks/cli-binary-build.md).

Everything here is made up in tmp_path (a list, small wheels, a "Python" archive, a stand-in for PyInstaller's output),
for each system the binary is built for, on any system: nothing is downloaded, installed or really built."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import types
import zipfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_binary as bb  # noqa: E402
import build_binary_pins as pins  # noqa: E402
import cli_binaries_manifest as signlist  # noqa: E402

KEYS = sorted(pins.TARGETS)
LINUX = pytest.mark.parametrize("world", ["linux-x64"], indirect=True)


def _sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _wheel(folder: pathlib.Path, name: str, version: str, body: str = "") -> pathlib.Path:
    p = folder / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(f"{name}.py", body)
        z.writestr(f"{name}-{version}.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    return p


@pytest.fixture(params=KEYS)
def world(request, tmp_path, monkeypatch):
    """A made-up repo with a list of two packages (one only on macOS) and a base, and the folder that fits it."""
    key, inputs, repo = request.param, tmp_path / "inputs", tmp_path / "repo"
    inputs.mkdir()
    (repo / "cli").mkdir(parents=True)
    with tarfile.open(inputs / "py", "w:gz") as t:
        t.addfile(tarfile.TarInfo("python/LICENSE.txt"), io.BytesIO())
    sha = _sha(inputs / "py")
    (repo / "cli" / "amdx.py").write_text(
        '__version__ = "1.2.3"\nRUNTIME_VERSION = "3.12.1+20260101"\nRUNTIME_SHA = {\n'
        f'    "macos-arm64": "{sha}",\n    "macos-x86_64": "{sha}",\n}}\n', "utf-8")
    monkeypatch.setattr(pins, "ROOT", repo)
    monkeypatch.setattr(bb, "CLI", repo / "cli")
    win = "cpython-3.12.1+20260101-x86_64-pc-windows-msvc-install_only_stripped.tar.gz"
    monkeypatch.setattr(pins, "PYTHON_SHA", {win: sha})
    monkeypatch.setattr(pins, "UBUNTU_LIST", tmp_path / "ubuntu.txt")
    debs = {f"python3.12_3.12.1-1_{a}.deb": a.encode() for a in ("amd64", "arm64")} | {"tzdata_1_all.deb": b"tz"}
    pins.UBUNTU_LIST.write_text("# a comment\n" + "".join(
        f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in debs.items()), "utf-8")
    own = hashlib.sha256(b"libc6_2.39-1_x\nzlib1g_1.3_x").hexdigest()
    monkeypatch.setattr(pins, "UBUNTU_IMAGE_PACKAGES", {"amd64": own, "arm64": own})
    if key.startswith("linux"):
        (inputs / "py").unlink()
        for f in pins.base(key)["files"]:
            (inputs / f["file"]).write_bytes(debs[f["file"]])
    else:
        (inputs / "py").rename(inputs / pins.base(key)["files"][0]["file"])
    a, b = _wheel(inputs, "pyinstaller", "2.0"), _wheel(inputs, "mac-only", "1.0")
    monkeypatch.setattr(pins, "LIST", tmp_path / "list.txt")
    pins.LIST.write_text(f"# a comment\n\npyinstaller==2.0 --hash=sha256:{_sha(a)}\n"
                         f'mac-only==1.0 ; sys_platform == "darwin" --hash=sha256:{_sha(b)}\n', "utf-8")
    if not key.startswith("macos"):
        b.unlink()
    return types.SimpleNamespace(key=key, inputs=inputs, wheel=a, tmp=tmp_path,
                                 base=[inputs / f["file"] for f in pins.base(key)["files"]])


def _installed(w) -> list:
    return [[p["name"], p["version"]] for p in pins.packages(w.key)]


def test_the_right_files_pass(world):
    got, data = pins.check_wheels(world.key, world.inputs)
    want = ["mac-only", "pyinstaller"] if world.key.startswith("macos") else ["pyinstaller"]
    assert [p["name"] for p in got] == want and data[-1] == world.wheel.read_bytes()
    assert got[-1] == {"name": "pyinstaller", "version": "2.0", "sha256": _sha(world.wheel), "file": world.wheel.name}
    assert len(world.base) == (2 if world.key.startswith("linux") else 1)
    assert pins.check_base(world.key, world.inputs) == [p.read_bytes() for p in world.base]
    pins.check_installed(_installed(world), got)


def test_a_wrong_sum_stops(world):
    _wheel(world.inputs, "pyinstaller", "2.0", body="other")
    with pytest.raises(SystemExit, match=r"pyinstaller-2\.0.* doesn't have its pinned checksum"):
        pins.check_wheels(world.key, world.inputs)
    world.base[-1].write_bytes(world.base[-1].read_bytes() + b"x")
    with pytest.raises(SystemExit, match="doesn't have its pinned checksum"):
        pins.check_base(world.key, world.inputs)


def test_an_extra_package_stops(world):
    _wheel(world.inputs, "extra", "1.0")
    with pytest.raises(SystemExit, match=r"extra-1\.0.* is not in list\.txt"):
        pins.check_wheels(world.key, world.inputs)
    with pytest.raises(SystemExit, match=r"holds extra==1\.0, .*the list says"):
        pins.check_installed(_installed(world) + [["extra", "1.0"]], pins.packages(world.key))


def test_a_package_that_is_not_there_stops(world):
    world.wheel.unlink()
    with pytest.raises(SystemExit, match=r"has no wheel of pyinstaller==2\.0: run .*--download first"):
        pins.check_wheels(world.key, world.inputs)
    world.base[0].unlink()
    with pytest.raises(SystemExit, match=r"has no c?python-?3\.12.*: run .*--download first"):
        pins.check_base(world.key, world.inputs)
    with pytest.raises(SystemExit, match="the list says .*pyinstaller==2"):
        pins.check_installed(_installed(world)[1:], pins.packages(world.key))


def test_a_wrong_version_stops(world):
    world.wheel.unlink()
    _wheel(world.inputs, "pyinstaller", "2.1")
    with pytest.raises(SystemExit, match=r"is version 2\.1, the list has pyinstaller==2\.0"):
        pins.check_wheels(world.key, world.inputs)
    with pytest.raises(SystemExit, match=r"holds .*pyinstaller==2\.1.*the list says"):
        pins.check_installed([["PyInstaller", "2.1"]] + _installed(world)[1:], pins.packages(world.key))


@pytest.mark.parametrize("line", ["pyinstaller>=2.0", "pyinstaller==2.0", "--index-url https://x.test",
                                  'a==1 ; python_version < "3" --hash=sha256:' + "0" * 64])
def test_a_list_line_in_another_form_stops(world, line):
    pins.LIST.write_text(line + "\n", "utf-8")
    with pytest.raises(SystemExit, match="line 1 is not"):
        pins.packages(world.key)


@LINUX
@pytest.mark.parametrize("change, says", [
    (None, None), (lambda x: x[1:], "are not installed: python3.12_3.12.1-1"),
    (lambda x: ["python3.12_3.12.2-1_" + x[0].rsplit("_", 1)[1]] + x[1:], "are not installed: python3.12_3.12.1-1"),
    (lambda x: x + ["extra_1_x"], "the other packages here are not the ones of"),
    (lambda x: x[:-1], "the other packages here are not the ones of")])
def test_the_ubuntu_packages_are_the_lists_and_the_images(world, change, says):
    here = [p.name[:-4] for p in world.base] + ["libc6_2.39-1_x", "zlib1g_1:1.3_x"]
    if change is None:
        assert pins.check_image(world.key, here) == ["libc6_2.39-1_x", "zlib1g_1.3_x"]
        return
    with pytest.raises(SystemExit, match=says):
        pins.check_image(world.key, change(here))


def test_the_download_keeps_only_what_has_its_sum(world, monkeypatch):
    files = {p.name: p.read_bytes() for p in world.inputs.iterdir()}

    def get(url):
        m = re.fullmatch(r"https://pypi\.org/pypi/([^/]+)/([^/]+)/json", url)
        if not m:
            return files[pins.urllib.parse.unquote(url.rsplit("/", 1)[1])]
        n = f"{m[1].replace('-', '_')}-{m[2]}-py3-none-any.whl"
        return json.dumps({"urls": [{"filename": n, "url": f"https://files.test/{n}",
                                     "digests": {"sha256": hashlib.sha256(files[n]).hexdigest()}}]}).encode()

    monkeypatch.setattr(pins, "_get", get)
    pins.download(world.key, world.tmp / "new")
    assert {p.name: p.read_bytes() for p in (world.tmp / "new").iterdir()} == files
    files[world.base[0].name] += b"x"
    with pytest.raises(SystemExit, match="doesn't have the pinned checksum .*: it was not kept"):
        pins.download(world.key, world.tmp / "other")
    assert list((world.tmp / "other").iterdir()) == []


# ---- the build, with a stand-in for the environment and for PyInstaller ------------------------------------------------

@pytest.fixture
def build(world, monkeypatch):
    """bb.main for world.key, with `run` making the folder and the list PyInstaller would make; build.ran = the
    commands, build.taken = more files for the list."""
    ran, taken = [], []

    def run(argv, **kw):
        ran.append([str(a) for a in argv])
        if "PyInstaller" in ran[-1]:
            d = pathlib.Path(argv[argv.index("--distpath") + 1]) / "a4sx"
            (d / argv[argv.index("--contents-directory") + 1]).mkdir(parents=True)
            (d / ("a4sx.exe" if world.key.startswith("windows") else "a4sx")).write_bytes(b"program")
            toc = pathlib.Path(argv[argv.index("--workpath") + 1]) / "a4sx" / "COLLECT-00.toc"
            toc.parent.mkdir(parents=True)
            toc.write_text(repr(([("a4sx", str(d / "a4sx"), "EXECUTABLE"), ("amdx", str(bb.ROOT / "cli" / "amdx.py"),
                                 "PYMODULE")] + [("x.dll", str(p), "BINARY") for p in taken], False)), "utf-8")

    monkeypatch.setattr(bb, "run", run)
    monkeypatch.setattr(bb, "os_key", lambda: world.key.split("-")[0])
    monkeypatch.setattr(bb, "arch_key", lambda: world.key.split("-")[1])
    monkeypatch.setattr(bb, "make_env", lambda archive, wheels, work, env: pathlib.Path("the-pinned-python"))
    monkeypatch.setattr(bb, "engine", lambda: "podman")
    monkeypatch.setattr(bb, "source_state", lambda: {"commit": "a" * 40, "dirty": False})
    monkeypatch.setattr(bb, "ROOT", world.tmp / "source")       # the copy of the commit, no checkout
    monkeypatch.setattr(bb, "export", lambda commit, dest: (dest.mkdir(parents=True), (dest / commit).touch()))
    dpkg = [p.name[:-4] for p in world.base] + ["libc6_2.39-1_x", "zlib1g_1:1.3_x"]
    monkeypatch.setattr(bb.subprocess, "run", lambda argv, **kw: types.SimpleNamespace(stdout="\n".join(dpkg)))
    monkeypatch.setattr(bb, "probe", lambda py, env: {"python": "3.12.1", "openssl": "OpenSSL 3", "base": str(world.tmp),
                                                      "site": str(world.tmp), "packages": _installed(world)})
    for v in ("A4SX_MAC_SIGN_ID", "A4SX_WIN_SIGNTOOL"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    out = world.tmp / "dist"
    return types.SimpleNamespace(ran=ran, taken=taken, out=out, main=lambda *a: bb.main(["--out", str(out), *a]),
                                 pinned=lambda: bb.main(["--out", str(out), "--inputs", str(world.inputs),
                                                         "--from-commit", "a" * 40]))


def _sign_list(world, monkeypatch, archive):
    """tools/cli_binaries_manifest.py for one archive (a stand-in CLI: only the names and the version matter here)."""
    cli = types.SimpleNamespace(
        BIN_KEY_RE=re.compile(r"(linux|macos|windows)-(x64|arm64)"), TRUSTED_RELEASE_KEYS={"k": {"alg": "RS256"}},
        bin_name=lambda k: f"a4sx-{k}" + (".zip" if k.startswith("windows") else ".tar.gz"),
        release_manifest_parse=lambda raw: {"version": "1.2.3", "files": {}}, binaries_parse=json.loads,
        release_manifest_canonical=lambda m: json.dumps(m, sort_keys=True).encode())
    monkeypatch.setattr(signlist, "load_cli", lambda d: cli)
    monkeypatch.setattr(signlist, "check_source", lambda *_: None)      # has a test of its own below
    (world.tmp / "rel.json").write_bytes(b"{}")
    signlist.main(["--release-manifest", str(world.tmp / "rel.json"), "--key-id", "k", "--issued-at", "now",
                   "--binary", f"{world.key}={archive}", "-o", str(world.tmp / "list.json")])
    return json.loads((world.tmp / "list.json").read_bytes())["binaries"][world.key]["sha256"]


def _ext(key):
    return ".zip" if key.startswith("windows") else ".tar.gz"


def test_a_build_without_the_checked_files_stops_before_anything_runs(world, build):
    with pytest.raises(SystemExit, match="run tools/build_binary.py --download first"):
        build.main()
    assert build.ran == [] and not build.out.exists()


def test_a_build_starts_this_script_again_from_the_commit(world, build, monkeypatch):
    """On Linux in the pinned image, without network."""
    src, own = build.out / ".source", "/tools/build_binary.py --from-commit " + "a" * 40 + " --mode onedir "
    src.mkdir(parents=True)
    (src / "left over").touch()
    assert build.main("--inputs", str(world.inputs)) == 0
    assert [p.name for p in src.iterdir()] == ["a" * 40]
    (argv,) = build.ran
    if world.key.startswith("linux"):
        assert argv[:2] == ["podman", "run"] and "--network=none" in argv and "--pull=never" in argv
        assert f"{world.inputs}:/inputs:ro" in argv and f"{src}:/src:ro" in argv
        assert "SUMS=" + "\n".join(f"{_sha(p)}  {p.name}" for p in world.base) in argv
        after = argv[argv.index(pins.UBUNTU_IMAGE) + 1:]
        assert re.search(r"@sha256:[0-9a-f]{64}$", pins.UBUNTU_IMAGE) and after[:2] == ["sh", "-ec"]
        assert re.search(r'cp "\$@" /tmp/debs && cd /tmp/debs && .* sha256sum -c --strict --quiet && .*dpkg -i "\$@" && '
                         r"exec python3\.12 -I /src" + own, after[2])
        assert after[4:] == [p.name for p in world.base]
    else:
        assert argv[:2] == [sys.executable, "-I"] and (src.as_posix() + own) in " ".join(argv).replace("\\", "/")
    world.base[-1].write_bytes(b"other")
    with pytest.raises(SystemExit, match="doesn't have its pinned checksum"):
        build.main("--inputs", str(world.inputs))
    assert len(build.ran) == 1


def test_a_checkout_with_changes_stops(world, build, monkeypatch):
    for state in ({"commit": "a" * 40, "dirty": True}, {"commit": None, "dirty": True}):
        monkeypatch.setattr(bb, "source_state", lambda s=state: s)
        with pytest.raises(SystemExit, match="needs a git checkout without changes"):
            build.main("--inputs", str(world.inputs))
    assert build.ran == []


def test_a_file_from_the_machine_stops_the_build(world, build):
    old = [build.out / f"a4sx-{world.key}{e}" for e in (".zip", ".zip.build.json", ".tar.gz", ".tar.gz.build.json")]
    build.out.mkdir()
    [p.touch() for p in old]
    build.taken.append(world.tmp / "machine" / "ucrtbase.dll")
    if world.key.startswith("linux"):       # the image holds nothing that isn't pinned
        assert build.pinned() == 0
        return
    with pytest.raises(SystemExit, match=r"are from this machine, not from the pinned ones: .*ucrtbase\.dll"):
        build.pinned()
    assert len([p for p in old if p.exists()]) == 2     # the archive of an earlier build is gone too


def test_a_version_that_cant_be_read_leaves_no_old_archive(world, build, monkeypatch):
    old = build.out / ("a4sx-" + world.key + (".zip" if world.key.startswith("windows") else ".tar.gz"))
    build.out.mkdir()
    old.touch()

    def unread():
        raise SystemExit("no version")
    monkeypatch.setattr(bb, "cli_version", unread)
    with pytest.raises(SystemExit, match="no version"):
        build.pinned()
    assert not old.exists()


def test_a_build_that_stops_says_so_in_one_line(world, build, monkeypatch):
    def fail(argv, **kw):
        raise subprocess.CalledProcessError(1, argv)
    monkeypatch.setattr(bb, "run", fail)
    with pytest.raises(SystemExit, match="the build stopped .*there is no archive"):
        build.main("--inputs", str(world.inputs))


def test_a_file_found_through_a_relative_path_stops_the_build(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "x.dll").touch()
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "a.toc").write_text(repr([("m", "", "OPTION"), ("n", "not a file", "OPTION"),
                                                ("x", "x.dll", "BINARY")]))
    with pytest.raises(SystemExit, match=r"not from the pinned ones: x\.dll$"):
        bb.check_origin(tmp_path / "b", (tmp_path / "work",))


def test_from_commit_is_refused_in_a_checkout(world, build, capsys):
    (bb.ROOT / ".git").mkdir(parents=True)
    with pytest.raises(SystemExit):
        build.pinned()
    assert "only for the script's own call" in capsys.readouterr().err and build.ran == []


def test_without_pyinstallers_lists_the_build_stops(tmp_path):
    with pytest.raises(SystemExit, match="has no lists of the files PyInstaller took"):
        bb.check_origin(tmp_path, (tmp_path,))


@pytest.mark.parametrize("world", ["macos-arm64"], indirect=True)
def test_the_entitlements_file_is_in_the_record(world, build, monkeypatch):
    ent = world.tmp / "some.plist"
    ent.write_bytes(b"<plist/>")
    monkeypatch.setenv("A4SX_MAC_ENTITLEMENTS", str(ent))
    for sign_id, want in ((None, None), ("Developer ID", {"file": "some.plist", "sha256": _sha(ent)})):
        if sign_id:
            monkeypatch.setenv("A4SX_MAC_SIGN_ID", sign_id)
        assert build.pinned() == 0
        assert json.loads((build.out / "a4sx-macos-arm64.tar.gz.build.json").read_bytes()).get("entitlements") == want


def test_a_pinned_build_is_recorded_and_accepted_by_the_signing_step(world, build, monkeypatch):
    linux = world.key.startswith("linux")
    assert build.pinned() == 0
    art = build.out / f"a4sx-{world.key}{_ext(world.key)}"
    rec = json.loads(pins.record_path(art).read_bytes())
    assert rec["test_build"] is False and rec["sha256"] == _sha(art) and rec["version"] == "1.2.3"
    assert rec["base"]["kind"] == ("ubuntu" if linux else "python-build-standalone")
    assert rec["base"].get("image") == (pins.UBUNTU_IMAGE if linux else None)
    assert [(f["file"], f["sha256"]) for f in rec["base"]["files"]] == [(p.name, _sha(p)) for p in world.base]
    assert rec.get("image_packages") == (["libc6_2.39-1_x", "zlib1g_1.3_x"] if linux else None)
    assert rec["packages"] == pins.check_wheels(world.key, world.inputs)[0]
    assert [a[0] for a in build.ran if "PyInstaller" in a] == ["the-pinned-python"]
    assert _sign_list(world, monkeypatch, art) == _sha(art)
    for change, says in (({"version": "1.2.2"}, "is a4sx 1.2.2, the release manifest says 1.2.3"),
                         ({"dirty": True}, "was not built from a clean git checkout"),
                         ({"commit": None}, "was not built from a clean git checkout"),
                         ({"commit": "a" * 40 + "-dirty"}, "was not built from a clean git checkout")):
        pins.record_path(art).write_text(json.dumps({**rec, **change}), "utf-8")
        with pytest.raises(SystemExit, match=says):
            _sign_list(world, monkeypatch, art)
    pins.record_path(art).write_text(json.dumps(rec), "utf-8")
    pins.LIST.write_text(pins.LIST.read_text("utf-8").replace("pyinstaller==2.0", "pyinstaller==2.1"), "utf-8")
    with pytest.raises(SystemExit, match="was built from other pins than this checkout's"):
        _sign_list(world, monkeypatch, art)
    pins.LIST.write_text(pins.LIST.read_text("utf-8").replace("pyinstaller==2.1", "pyinstaller==2.0"), "utf-8")
    rec["base"]["files"][0]["version"] = "0"
    pins.record_path(art).write_text(json.dumps(rec), "utf-8")
    with pytest.raises(SystemExit, match="was built from other pins than this checkout's"):
        _sign_list(world, monkeypatch, art)
    art.write_bytes(b"another archive")
    with pytest.raises(SystemExit, match="is the record of another build"):
        _sign_list(world, monkeypatch, art)
    pins.record_path(art).unlink()
    with pytest.raises(SystemExit, match="has no readable build record"):
        _sign_list(world, monkeypatch, art)


def test_the_source_is_the_commits(tmp_path, monkeypatch):
    """A changed checkout is seen; what git doesn't show (an ignored file, a file it was told to skip) stays out of the
    export; the signing step takes only a commit whose a4sx files are the release's."""
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(bb, "ROOT", repo)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    assert bb.source_state() == {"commit": None, "dirty": True}         # an unpacked copy, no checkout

    def git(*a) -> str:
        return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
                               "-c", "core.autocrlf=false", *a], check=True, capture_output=True,
                              text=True).stdout.strip()

    def commit(**files) -> str:
        for name, body in files.items():
            p = repo / ({"entry": "tools/a4sx_binary_entry.py", "build": "tools/build_binary.py",
                         "signed": "cli/a4sx-cli-release.json"}.get(name) or f"cli/{name}.py")
            p.parent.mkdir(exist_ok=True)
            p.write_bytes(body)
        git("add", ".")
        git("commit", "-q", "-m", "x")
        return git("rev-parse", "HEAD")

    git("init", "-q")
    (repo / ".gitignore").write_text("ssl.py\n")
    one = commit(amdx=b"one\n", browser_host=b"b\n", entry=b"e\n")
    assert bb.source_state() == {"commit": one, "dirty": False}
    (repo / "cli" / "ssl.py").write_text("ignored")
    git("update-index", "--assume-unchanged", "cli/amdx.py")
    (repo / "cli" / "amdx.py").write_text("changed, and git doesn't say so")
    assert bb.source_state() == {"commit": one, "dirty": False}
    bb.export(one, tmp_path / "src")
    assert {p.relative_to(tmp_path / "src").as_posix(): p.read_bytes() for p in (tmp_path / "src").rglob("*.py")} == {
        "cli/amdx.py": b"one\n", "cli/browser_host.py": b"b\n", "tools/a4sx_binary_entry.py": b"e\n"}
    git("update-index", "--no-assume-unchanged", "cli/amdx.py")
    assert bb.source_state() == {"commit": one, "dirty": True}

    two = commit(amdx=b"two\n")
    files = {"amdx.py": hashlib.sha256(b"two\n").hexdigest()}
    signed = commit(signed=b"{}")                   # comes after the build
    pins.check_source(repo, two, files, two)
    pins.check_source(repo, two, files, signed)
    with pytest.raises(SystemExit, match="where cli/amdx.py isn't the release's"):
        pins.check_source(repo, one, files, one)    # another release manifest than the commit's
    for more in ({"entry": b"e2\n"}, {"build": b"new\n"}, {"extra": b"new\n"}):
        release = commit(**more)
        changed = {"entry": "tools/a4sx_binary_entry.py", "build": "tools/build_binary.py",
                   "extra": "cli/extra.py"}[next(iter(more))]
        for built, says in ((signed, f"where {changed} isn't the release's"), ("f" * 40, "doesn't have: fetch it")):
            with pytest.raises(SystemExit, match=says):
                pins.check_source(repo, built, files, release)
        signed = release


def _planted(folder: pathlib.Path) -> None:
    """The scripts, and what git may not show beside them; each of these stops the script if Python runs it."""
    for pattern in ("build_binary*", "cli_*.py"):
        for p in (ROOT / "tools").glob(pattern):
            if p.is_file():
                shutil.copy(p, folder)
    stop = compile("raise SystemExit('planted')", "planted", "exec")
    pyc = importlib._bootstrap_external._code_to_hash_pyc(stop, b"\0" * 8, False)     # not compared with the source
    for name in ("build_binary_pins", "cli_release_manifest"):
        cached = pathlib.Path(importlib.util.cache_from_source(str(folder / f"{name}.py")))
        cached.parent.mkdir(exist_ok=True)
        cached.write_bytes(pyc)
        (folder / name).mkdir()
        (folder / name / "__init__.pyc").write_bytes(pyc)
    for name in ("argparse", "bisect", "colorsys"):
        (folder / f"{name}.py").write_text("raise SystemExit('planted')")


@pytest.mark.parametrize("name", ["build_binary.py", "cli_binaries_manifest.py"])
def test_nothing_planted_in_tools_runs(tmp_path, name):
    _planted(tmp_path)
    r = subprocess.run([sys.executable, "-I", name, "--help"], capture_output=True, text=True, cwd=tmp_path)
    assert r.returncode == 0 and "usage:" in r.stdout, r


def test_the_ci_script_takes_pythons_own_modules(tmp_path):
    _planted(tmp_path)
    shutil.rmtree(tmp_path / "cli_release_manifest")        # GitHub checks out afresh, so its imports are plain ones
    shutil.rmtree(tmp_path / "__pycache__")
    code = "import runpy, sys; runpy.run_path(sys.argv[1], run_name='x'); import colorsys"
    r = subprocess.run([sys.executable, "-I", "-c", code, str(tmp_path / "cli_release_manifest_ci.py")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r


def test_the_cli_is_read_from_its_source(tmp_path):
    (tmp_path / "amdx.py").write_text("X = 1\n")
    cached = pathlib.Path(importlib.util.cache_from_source(str(tmp_path / "amdx.py")))
    cached.parent.mkdir()
    other = compile("X = 2", "x", "exec")
    cached.write_bytes(importlib._bootstrap_external._code_to_hash_pyc(other, b"\0" * 8, False))
    assert signlist.load_cli(tmp_path).X == 1


@pytest.mark.parametrize("name, works", [("build_binary.py", "--download"), ("cli_binaries_manifest.py", "--verify-sig"),
                                         ("cli_release_sign.py", "unknown argument: --help")])
def test_the_script_starts_only_with_i(tmp_path, name, works):
    for module in ("argparse", "base64", "hashlib"):
        (tmp_path / f"{module}.py").write_text("raise SystemExit('a file from PYTHONPATH')")
    env = {**bb.os.environ, "PYTHONPATH": str(tmp_path)}
    for flags, says in ((["-I"], works), ([], "start it with -I")):
        r = subprocess.run([sys.executable, *flags, str(ROOT / "tools" / name), "--help"], env=env, capture_output=True,
                           text=True)
        assert says in r.stdout + r.stderr, r


def test_archives_from_two_commits_are_refused(world, monkeypatch, tmp_path):
    seen = iter(["a" * 40, "b" * 40])
    monkeypatch.setattr(signlist, "check_record", lambda p, k, v: next(seen))
    cli = types.SimpleNamespace(BIN_KEY_RE=re.compile(".*"), TRUSTED_RELEASE_KEYS={"k": {"alg": "RS256"}},
                                bin_name=lambda k: k, release_manifest_parse=lambda raw: {"version": "1", "files": {}})
    for k in ("linux-x64", "macos-arm64"):
        (tmp_path / k).write_bytes(b"x")
    with pytest.raises(SystemExit, match="built from different commits: linux-x64 from a+, macos-arm64 from b+"):
        signlist.build(cli, b"{}", {k: tmp_path / k for k in ("linux-x64", "macos-arm64")}, issued_at="now", key_id="k")


def test_a_test_build_is_marked_and_refused_by_the_signing_step(world, build, monkeypatch):
    assert build.main("--test-build") == 0
    test = build.out / f"a4sx-{world.key}-test{_ext(world.key)}"
    rec = json.loads(pins.record_path(test).read_bytes())
    assert rec["test_build"] is True and rec["base"]["kind"].startswith("test build") and not rec["base"]["files"]
    assert [a[0] for a in build.ran if "PyInstaller" in a] == [sys.executable]
    if world.key.startswith("windows"):
        notice = zipfile.ZipFile(test).read("NOTICE")
    else:
        notice = tarfile.open(test).extractfile("NOTICE").read()
    assert notice.startswith(b"TEST BUILD, not for a release.")
    with pytest.raises(SystemExit, match="is named a4sx-"):
        _sign_list(world, monkeypatch, test)
    art = build.out / f"a4sx-{world.key}{_ext(world.key)}"   # also under the release's name
    pins.record_path(test).rename(pins.record_path(art))
    test.rename(art)
    with pytest.raises(SystemExit, match="is a test build: only a build from the pinned lists"):
        _sign_list(world, monkeypatch, art)


def test_the_build_environment_takes_no_python_setting_from_the_machine(tmp_path, monkeypatch):
    for v in ("PYTHONPATH", "PYTHONHOME", "PYINSTALLER_CONFIG_DIR", "LD_LIBRARY_PATH"):
        monkeypatch.setenv(v, "elsewhere")
    env = bb.build_env(tmp_path)
    assert "elsewhere" not in env.values() and env["PYINSTALLER_CONFIG_DIR"] == str(tmp_path / "pyi-config")


# ---- the repo's own pins ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("key", KEYS)
def test_the_repo_pins_every_package_and_the_python_for_each_system(key):
    names = {"pyinstaller", "pyinstaller-hooks-contrib", "altgraph", "packaging", "setuptools"}
    names |= {"macholib"} if key.startswith("macos") else {"pefile", "pywin32-ctypes"} if "windows" in key else set()
    got = pins.packages(key)
    assert sorted(p["name"] for p in got) == sorted(names)
    b = pins.base(key)
    if key.startswith("linux"):
        arch = pins.TARGETS[key][0]
        assert {"python3.12", "libpython3.12t64", "binutils"} <= {f["name"] for f in b["files"]}
        assert len({f["name"] for f in b["files"]}) == len(b["files"]) == 21
        assert all(f["file"] == f"{f['name']}_{f['version']}_{arch if 'all.deb' not in f['file'] else 'all'}.deb"
                   for f in b["files"])
        return
    (py,) = b["files"]
    text = (ROOT / "cli" / "amdx.py").read_text("utf-8")
    assert f'RUNTIME_VERSION = "{py["version"]}"' in text and py["file"].startswith(f"cpython-{py['version']}-")
    if key.startswith("macos"):   # the same archives as a4sx's own macOS runtime: one pin, in cli/amdx.py
        assert f'"{key.replace("x64", "x86_64")}": "{py["sha256"]}"' in text and py["file"] not in pins.PYTHON_SHA


def test_the_wheels_are_unpacked_into_a_fresh_environment(tmp_path, monkeypatch):
    """make_env with a made-up standalone Python: the venv comes from that Python, the wheels' files land in it."""
    win = sys.platform == "win32"
    exe, site = ("python.exe", "Lib/site-packages") if win else ("bin/python3", "lib/python3.12/site-packages")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.addfile(tarfile.TarInfo(f"python/{exe}"), io.BytesIO())
    ran = []
    monkeypatch.setattr(bb, "run", lambda argv, **kw: (ran.append(argv), (tmp_path / "venv" / site).mkdir(parents=True)))
    py = bb.make_env(buf.getvalue(), [_wheel(tmp_path, "one", "1.0").read_bytes()], tmp_path, {})
    assert ran == [[tmp_path / "python" / "python" / exe, "-I", "-m", "venv", "--without-pip", tmp_path / "venv"]]
    assert ran[0][0].is_file() and py.is_relative_to(tmp_path / "venv")
    assert (tmp_path / "venv" / site / "one-1.0.dist-info" / "METADATA").is_file()
