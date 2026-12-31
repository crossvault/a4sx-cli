"""`a4sx cell deploy`: a4sx's own copy of Git for Windows: it asks by default, and a switch
installs without a question; the portable package instead of the
Inno installer, which asks for an administrator). This host is Linux: the download, the signer
check and the self-extractor's run are seams replaced here (never the network, never a real package); the temp folder,
the atomic rename and the cleanup are real.

Pinned here: the question (yes, no, end of input; default No), no terminal with and without --install-git (and --yes
never installs), the switch skipping the question, every refusal before the run (hash, size, signer, a redirect to a
foreign host) running nothing, an unpack that fails or leaves no bash.exe leaving nothing at the final path (and the
honest text when a4sx can't remove its temp folder), nothing redeemed and no scratch file left on every failure or no,
the order (after the pre-check, before Claude Code and the redeem), the 7-Zip command line (no installer switch), and
the pin's constants."""
from __future__ import annotations

import builtins
import hashlib
import os
import pathlib
import types

import pytest

from tests.test_cli_cell_deploy_windows import (PREVIEW, REDEEM, REVOKE, Win, _ns, _opener_from, _preamble,  # noqa: F401
                                                _preview_of_redeem, _pre, _redeem_ok, _state_dir, _unspent, ME)
from tests.test_cli_mesh_registry import MESH, amdx, reg  # noqa: F401

FAKE = b"MZ-fake-portable-git" * 10
REAL_RUN = amdx._deploy_run_git_unpack
REAL_GIT_BASH = amdx._deploy_git_bash
GOOD_SIGNER = "CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=DE"
GOOD_ISSUER = "CN=Microsoft ID Verified CS EOC CA 03, O=Microsoft Corporation, C=US"
GOOD_ISSUER_AOC = "CN=Microsoft ID Verified CS AOC CA 01, O=Microsoft Corporation, C=US"
PROG = amdx.PROG


class Git:
    """The Git seams: the (fake) self-extractor writes bin\\bash.exe into the folder it was given only when it ends
    with exit status 0; a failing one leaves a partial unpack there. `present`: the person's own Git is there."""

    def __init__(self, win: Win, monkeypatch):
        self.win, self.mp = win, monkeypatch
        self.bash = str(win.local / "Programs" / "Git" / "bin" / "bash.exe")   # the person's own
        self.home = win.local / "a4sx" / "git"
        self.own = self.home / amdx.DEPLOY_GIT_VERSION / "bin" / "bash.exe"           # a4sx's own copy
        self.present = False
        self.appears = True
        self.fetched = FAKE
        self.signature = ("Valid", GOOD_SIGNER, GOOD_ISSUER)
        self.rc_why = None
        self.started = True
        self.bash_link = None   # a path: the unpack leaves bin\\bash.exe as a link to it
        self.tmp_private: list = []
        self.runs: list = []
        self.asked: list = []
        self.answer = "n"
        self.tty = True
        m = monkeypatch.setattr
        m(amdx, "DEPLOY_GIT_SHA256", hashlib.sha256(FAKE).hexdigest())
        m(amdx, "DEPLOY_GIT_SIZE", len(FAKE))
        monkeypatch.delenv("CLAUDE_CODE_GIT_BASH_PATH", raising=False)
        # the person's own Git, else the real lookup (which finds a4sx's own copy once it is there)
        m(amdx, "_deploy_git_bash", lambda target: self.bash if self.present else REAL_GIT_BASH(target))
        m(amdx, "_deploy_fetch_git", self._fetch)
        m(amdx, "_deploy_git_signature", self._sig)
        m(amdx, "_deploy_run_git_unpack", self._run)
        m(amdx, "_deploy_can_ask", lambda: self.tty)
        m(builtins, "input", self._input)

    def _fetch(self):
        self.win.steps.append("git-fetch")
        if getattr(self, "during_fetch", None):
            self.during_fetch()
        return self.fetched

    def _sig(self, path):
        self.win.steps.append("git-signature")
        self.signed_path = path
        assert pathlib.Path(path).read_bytes() == self.fetched   # the checked file is the one on disk
        return self.signature

    def _run(self, exe, d):
        self.win.steps.append("git-unpack")
        # what runs is the checked file, in a private scratch folder of the account's deploy state
        assert pathlib.Path(exe).read_bytes() == FAKE and exe == self.signed_path
        assert pathlib.Path(exe).parent.name.startswith(".git-")
        # it unpacks into a4sx's own temp folder, made (empty) before, next to the version folder, never into it
        t = pathlib.Path(d)
        assert t.parent == self.home and t.name.startswith(".unpack-") and t.is_dir() and not list(t.iterdir())
        assert not (self.home / amdx.DEPLOY_GIT_VERSION).exists()
        self.tmp_private.append(amdx.pf_owned_private(d, mask=0o077))   # private from the moment it exists
        self.runs.append((exe, d))
        if self.started:   # a partial unpack, then bash.exe last
            (t / "usr" / "share").mkdir(parents=True)
            (t / "usr" / "share" / "doc.txt").write_text("x")
            if self.rc_why is None and self.appears:
                for b in (t / "bin" / "bash.exe", t / "usr" / "bin" / "bash.exe"):
                    b.parent.mkdir(parents=True, exist_ok=True)
                    b.write_bytes(b"MZ-bash")
                if self.bash_link:
                    (t / "bin" / "bash.exe").unlink()
                    os.symlink(self.bash_link, t / "bin" / "bash.exe")
        return self.rc_why, self.started

    @property
    def unpacked(self) -> bool:
        return self.own.is_file()

    def _input(self, prompt=""):
        self.asked.append(prompt)
        if self.answer is EOFError:
            raise EOFError
        return self.answer


@pytest.fixture
def git(reg, tmp_path, monkeypatch):
    return Git(Win(reg, tmp_path, monkeypatch), monkeypatch)


def _no_git_scratch():
    dep = _state_dir() / "a4sx" / "deploy"
    assert not list(dep.glob(".git-*"))


def _no_git_left(g: "Git"):
    """A failed unpack leaves nothing: no version folder, no temp folder, and no a4sx\\git this run made."""
    assert not (g.home / amdx.DEPLOY_GIT_VERSION).exists()
    assert not g.home.exists() or not list(g.home.glob(".unpack-*"))
    assert not g.home.exists()


def _nothing_happened(g: Git):
    assert REDEEM not in g.win.reg.paths("POST") and "redeem" not in g.win.steps and "register" not in g.win.steps
    assert not (_state_dir() / "a4sx" / "deploy" / "reviewer").exists()
    _no_git_scratch()
    dep = _state_dir() / "a4sx" / "deploy"
    assert not dep.exists() or list(dep.iterdir())   # no empty deploy folder this run made


def _failed(why, nothing):
    return amdx.DEPLOY_TEXT_RESUME_STOPPED.format(reason=amdx.DEPLOY_TEXT_RESUME_REASON_GIT, name="reviewer")


def _left(path):
    return amdx.DEPLOY_TEXT_GIT_LEFT.format(path=path) + " " + amdx.DEPLOY_TEXT_GIT_CODE_UNUSED


def _installed_text(acct=None):
    return amdx.DEPLOY_TEXT_GIT_INSTALLED.format(version="2.56.1", account=acct or amdx._deploy_shown(ME, 104),
                                                 path=amdx._deploy_shown(amdx._deploy_git_dir({"account": ME}), 200))


# ---- asking ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("answer", ["y", "yes", " Y "])
def test_asked_yes_installs_after_the_precheck_and_before_claude_and_the_redeem(git, capsys, answer):
    git.answer = answer
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    s = git.win.steps
    assert s[:7] == ["provision", "runtime", "precheck", "git-fetch", "git-signature", "git-unpack", "signature"]
    assert s.index("provision") < s.index("git-unpack") < s.index("redeem")
    assert git.asked == [""] and len(git.runs) == 1
    err = capsys.readouterr().err
    acct = amdx._deploy_shown(ME, 104)
    assert f"{PROG}: " + amdx.DEPLOY_TEXT_GIT_ASK.format(version="2.56.1", account=acct, mb=0, disk=390) in err
    assert amdx.DEPLOY_TEXT_GIT_INSTALLING.format(version="2.56.1", account=acct) in err
    assert _installed_text() in err
    # unpacked into a temp folder, then renamed: the version folder holds it, no temp folder stays
    assert pathlib.Path(git.runs[0][1]).parent == git.home and not pathlib.Path(git.runs[0][1]).exists()
    assert git.unpacked and (git.home / "2.56.1" / "usr" / "bin" / "bash.exe").is_file()
    assert amdx._deploy_git_dir({"account": ME}) == str(git.home / "2.56.1")
    assert not list(git.home.glob(".unpack-*"))
    _no_git_scratch()


@pytest.mark.parametrize("answer", ["n", "", "no", "maybe", EOFError])
def test_no_or_end_of_input_changes_nothing(git, answer):
    git.answer = answer
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei.value)
    assert git.win.steps == ["provision", "runtime"] and not git.runs   # before the pre-check, nothing fetched or run
    _nothing_happened(git)


def test_no_terminal_without_the_switch_is_todays_missing_text_plus_the_hint(git):
    git.tty = False
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei.value)
    assert not git.asked and not git.runs and git.win.steps == ["provision", "runtime"]
    _nothing_happened(git)


def test_yes_never_installs_software(git):
    """--yes is not the switch: no terminal plus `yes` still stops."""
    git.tty = False
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(yes=True))
    assert str(ei.value) == _failed("", "")
    assert not git.runs


@pytest.mark.parametrize("tty", [False, True])
def test_the_switch_installs_without_asking(git, tty):
    git.tty = tty
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0
    assert not git.asked and len(git.runs) == 1
    _no_git_scratch()


def test_git_already_there_asks_nothing_and_installs_nothing(git):
    git.present = True
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0
    assert not git.asked and not git.runs and "git-fetch" not in git.win.steps
    assert not git.home.exists()   # the person's own Git: a4sx sets up no copy of its own


def test_a4sx_own_copy_from_an_earlier_run_is_used_and_nothing_is_fetched(git):
    git.own.parent.mkdir(parents=True)
    git.own.write_bytes(b"MZ-bash")
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0   # no switch, a terminal: not even asked
    assert not git.asked and not git.runs and "git-fetch" not in git.win.steps


def test_a_precheck_failure_after_a_yes_installs_nothing(git):
    git.answer = "y"
    git.win.precheck = {"ok": False, "reason": "Access is denied."}
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    assert git.win.steps == ["provision", "runtime", "precheck"] and not git.runs
    _nothing_happened(git)


def test_the_can_ask_helper_needs_a_terminal_and_no_harness(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: True)
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
    assert amdx._deploy_can_ask()
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: True)
    assert not amdx._deploy_can_ask()
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: False)
    assert not amdx._deploy_can_ask()


# ---- refusals before anything runs ----------------------------------------------------------------------------------
@pytest.mark.parametrize("break_it, why", [
    (lambda g: setattr(g, "fetched", FAKE[:-1] + b"X"), "the downloaded file isn't the Git for Windows package a4sx expects (its size or checksum differs)"),   # hash
    (lambda g: setattr(g, "fetched", FAKE + b"!"), "the downloaded file isn't the Git for Windows package a4sx expects (its size or checksum differs)"),          # size
    (lambda g: setattr(g, "signature", ("Valid", 'CN="Someone Else", O="Johannes Schindelin Ltd"')),
     "its package isn't signed as a4sx expects (expected signer: Johannes Schindelin, who signs Git for Windows; "
     "Windows says: signed by CN="),
    (lambda g: setattr(g, "signature", ("HashMismatch", GOOD_SIGNER)),
     "its package isn't signed as a4sx expects (expected signer: Johannes Schindelin, who signs Git for Windows; "
     "Windows says: HashMismatch)"),
    (lambda g: setattr(g, "fetched", "github.com: a redirect to evil.example, which isn't github.com's"),
     "a redirect to evil.example, which isn't github.com's"),
])
def test_a_refusal_before_the_run_runs_nothing_and_changes_nothing(git, break_it, why):
    break_it(git)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    msg = str(ei.value)
    assert msg == _failed(why, amdx.DEPLOY_TEXT_NOTHING)
    assert "couldn't remove" not in msg
    assert not git.runs and "git-unpack" not in git.win.steps
    _nothing_happened(git)
    _no_git_left(git)


def test_the_redirect_check_refuses_a_foreign_host(monkeypatch):
    """The real fetch: a redirect off GitHub's hosts is refused at the hop (never followed)."""
    seen = {}

    def opener(handler):
        class O:
            def open(self, req, timeout=None):
                seen["url"] = req.full_url
                seen["ua"] = req.get_header("User-agent")
                h = handler()
                h.redirect_request(req, None, 302, "Found", {}, "https://evil.example/Git.exe")
                raise AssertionError("followed")
        return O()
    monkeypatch.setattr(amdx, "_deploy_installer_opener", opener)
    got = amdx._deploy_fetch_git()
    assert got == "github.com: a redirect to evil.example, which isn't github.com's"
    assert seen["url"] == amdx.DEPLOY_GIT_URL and seen["ua"] == f"a4sx/{amdx.__version__}"


@pytest.mark.parametrize("hop", ["https://release-assets.githubusercontent.com/x",
                                 "https://objects.githubusercontent.com/x"])
def test_the_redirect_to_githubs_asset_hosts_is_followed(monkeypatch, hop):
    class R:
        status = 200
        done = False

        def geturl(self):
            return hop

        def read(self, n):
            if self.done:
                return b""
            self.done = True
            return FAKE

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(handler):
        class O:
            def open(self, req, timeout=None):
                assert handler().redirect_request(req, None, 302, "Found", {}, hop) is not None
                return R()
        return O()
    monkeypatch.setattr(amdx, "_deploy_installer_opener", opener)
    monkeypatch.setattr(amdx, "DEPLOY_GIT_SIZE", len(FAKE))
    assert amdx._deploy_fetch_git() == FAKE


def test_a_final_address_off_github_is_refused(monkeypatch):
    class R:
        status = 200

        def geturl(self):
            return "https://evil.example/Git.exe"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(lambda req, timeout=0: R()))
    assert amdx._deploy_fetch_git() == "the installer's address led to evil.example, which isn't github.com's"


def test_the_claude_fetch_whys_are_unchanged(monkeypatch):
    """The fetch helper is shared: the approved redirect why reads as before, for Claude Code's own host."""
    import io

    def opener(handler):
        class O:
            def open(self, req, timeout=None):
                handler().redirect_request(req, None, 302, "Found", {}, "https://evil.example/x")
        return O()
    monkeypatch.setattr(amdx, "_deploy_installer_opener", opener)
    assert amdx._deploy_fetch_claude(io.BytesIO()) == ("downloads.claude.ai: a redirect to evil.example, which isn't "
                                                       "downloads.claude.ai's")


def test_the_git_fetch_streams_and_stops_past_the_size(monkeypatch):
    """_deploy_fetch_git goes through the same streaming fetch: more than the pinned size is refused, and reading
    stops right after the maximum."""
    asked = []

    class R:
        status = 200
        headers: dict = {}

        def geturl(self):
            return amdx.DEPLOY_GIT_URL

        def read(self, n):
            asked.append(n)
            return b"x" * n

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(amdx, "_deploy_installer_opener", _opener_from(lambda req, timeout=0: R()))
    monkeypatch.setattr(amdx, "DEPLOY_GIT_SIZE", 100)
    assert amdx._deploy_fetch_git() == "github.com sent more than the 100 bytes of the Git for Windows package"
    assert sum(asked) == 101


# ---- the unpack ran: atomic, so a failure leaves nothing at the final path -------------------------------------------
def test_an_unpack_that_fails_leaves_nothing_and_says_nothing_changed(git):
    git.rc_why = "unpacking it stopped with exit status 2"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("unpacking it stopped with exit status 2", amdx.DEPLOY_TEXT_NOTHING)
    assert len(git.runs) == 1 and not pathlib.Path(git.runs[0][1]).exists()   # the partial unpack went
    _nothing_happened(git)
    _no_git_left(git)


def test_an_unpack_that_leaves_no_bash_leaves_nothing(git):
    git.appears = False
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("it was unpacked, but bin\\bash.exe isn't in it", amdx.DEPLOY_TEXT_NOTHING)
    _nothing_happened(git)
    _no_git_left(git)


def test_a_temp_folder_a4sx_cant_remove_is_named_honestly(git, monkeypatch):
    git.rc_why = "unpacking it stopped with exit status 2"
    tried = []
    monkeypatch.setattr(amdx, "_deploy_rmtree_real", lambda p, root=None: tried.append((p, root)))   # it fails
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    tmp = git.runs[0][1]
    assert tried == [(tmp, str(git.home.parent))]   # exactly the temp folder, bounded by %LOCALAPPDATA%\a4sx
    assert str(ei.value) == _failed("unpacking it stopped with exit status 2", _left(amdx._deploy_shown(tmp, 200)))
    assert not (git.home / amdx.DEPLOY_GIT_VERSION).exists()   # never at the final path
    assert REDEEM not in git.win.reg.paths("POST") and "register" not in git.win.steps
    _no_git_scratch()


def _in_the_way(why, path):
    return _failed(why, amdx.DEPLOY_TEXT_NOTHING)


def test_a4sx_own_leftover_without_bash_is_removed_and_set_up_again_without_asking_about_it(git):
    """A real folder of a4sx's own, inside a4sx\\git, is removed and the run goes
    on; never written over: the new copy comes from the temp folder."""
    old = git.home / amdx.DEPLOY_GIT_VERSION
    (old / "x").mkdir(parents=True)
    (old / "x" / "stale.txt").write_text("old")
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0
    assert len(git.runs) == 1 and git.unpacked and not (old / "x").exists()
    assert sorted(os.listdir(git.home)) == [amdx.DEPLOY_GIT_VERSION]


def test_a_link_at_the_version_folder_is_refused_with_its_own_ending(git, tmp_path):
    outside = tmp_path / "outside"
    (outside / "bin").mkdir(parents=True)
    (outside / "keep.txt").write_text("x")
    git.home.mkdir(parents=True)
    os.symlink(outside, git.home / amdx.DEPLOY_GIT_VERSION)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    d = git.home / amdx.DEPLOY_GIT_VERSION
    assert str(ei.value) == _in_the_way(f"{amdx._deploy_shown(str(d), 200)} is a link or not a folder", d)
    assert "without bin" not in str(ei.value) and "git-scm.com" not in str(ei.value)
    assert not git.runs and "git-fetch" not in git.win.steps
    assert (outside / "keep.txt").is_file() and os.path.islink(d)
    _nothing_happened(git)


@pytest.mark.parametrize("level", ["home", "dest"])
def test_a_version_folder_another_account_can_change_is_never_removed(git, level):
    d = git.home / amdx.DEPLOY_GIT_VERSION
    (d / "x").mkdir(parents=True)
    bad = git.home if level == "home" else d
    os.chmod(bad, 0o777)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _in_the_way(f"{amdx._deploy_shown(str(bad), 200)} is there already, but another account "
                                        "owns it or can change it", bad)
    assert not git.runs and "git-fetch" not in git.win.steps and (d / "x").is_dir()
    _nothing_happened(git)


def test_a_version_folder_owned_by_another_account_is_never_removed(git, monkeypatch):
    d = git.home / amdx.DEPLOY_GIT_VERSION
    (d / "x").mkdir(parents=True)
    real = amdx.pf_owned_private
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: (
        False if os.path.abspath(p) == str(d) else real(p, st, mask)))   # someone else's, as on Windows
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _in_the_way(f"{amdx._deploy_shown(str(d), 200)} is there already, but another account "
                                        "owns it or can change it", d)
    assert not git.runs and (d / "x").is_dir()


def test_a_leftover_a4sx_cant_rename_aside_is_named_honestly_and_nothing_changes(git, monkeypatch):
    """F2: Windows refuses the rename while a file in it is in use: the review's leftover text, and the folder is whole."""
    d = git.home / amdx.DEPLOY_GIT_VERSION
    (d / "x").mkdir(parents=True)
    (d / "x" / "f.txt").write_text("x")
    real = os.rename

    def rename(a, b, **kw):
        if str(a) == str(d):
            raise PermissionError(32, "The process cannot access the file because it is being used")
        return real(a, b, **kw)
    monkeypatch.setattr(os, "rename", rename)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("rename failed", amdx.DEPLOY_TEXT_NOTHING)
    assert not git.runs and (d / "x" / "f.txt").is_file() and sorted(os.listdir(git.home)) == [d.name]
    assert REDEEM not in git.win.reg.paths("POST") and "register" not in git.win.steps
    _no_git_scratch()


def test_the_composed_texts():
    """The drafts, with {nothing} always true."""
    nothing = amdx.DEPLOY_TEXT_NOTHING
    assert amdx.DEPLOY_TEXT_GIT_DECLINED.format(nothing=nothing) == (
        "Nothing was changed, and the code was not used. Install Git for Windows from git-scm.com, or run the command "
        "from the link again with --install-git and a4sx keeps its own copy for its cells.")
    assert amdx.DEPLOY_TEXT_GIT_INSTALL_FAILED.format(why="W", nothing=nothing) == (
        "a4sx couldn't set up its own copy of Git for Windows: W. Nothing was changed, and the code was not used. "
        "Install Git for Windows from git-scm.com, then run the command from the link again.")
    assert amdx.DEPLOY_TEXT_GIT_INSTALL_FAILED.format(why="W", nothing=_left("P")) == (
        "a4sx couldn't set up its own copy of Git for Windows: W. A copy of Git for Windows that a4sx couldn't use is "
        "left in P; you can delete that folder. Nothing else was changed, and the code was not used. Install Git for "
        "Windows from git-scm.com, then run the command from the link again.")
    assert (amdx.DEPLOY_TEXT_GIT_MISSING.format(nothing=nothing)
            + amdx.DEPLOY_TEXT_GIT_MISSING_SWITCH.format(disk=390)).endswith(
        "Nothing was changed, and the code was not used. Or run it again with --install-git, and a4sx keeps its own "
        "copy of Git for Windows (about 390 MB) for its cells.")
    assert amdx.DEPLOY_TEXT_GIT_ASK.format(version="2.56.1", account="PC\\a", mb=60, disk=390) == (
        "Claude Code needs Git for Windows to run commands, and a4sx didn't find it on this computer. Should a4sx keep "
        "its own copy of Git for Windows 2.56.1 (about 390 MB) for its cells, for the Windows account «PC\\a» only? "
        "It downloads about 60 MB from github.com and needs no administrator rights. [y/N] ")
    assert round(amdx.DEPLOY_GIT_SIZE / 1e6) == 60 and amdx.DEPLOY_GIT_DISK_MB == 390
    assert amdx.DEPLOY_TEXT_GIT_INSTALLING.format(version="2.56.1", account="PC\\a") == (
        "Setting up a4sx's own copy of Git for Windows 2.56.1 for «PC\\a»; this can take a few minutes…")
    assert amdx.DEPLOY_TEXT_GIT_IN_THE_WAY.format(why="W", nothing=nothing, path="P") == (
        "a4sx couldn't set up its own copy of Git for Windows: W. Nothing was changed, and the code was not used. "
        "Delete P, then run the command from the link again.")
    assert not hasattr(amdx, "DEPLOY_TEXT_GIT_PARTLY")   # an atomic unpack is never "partly installed"


def test_the_scratch_files_are_removed_one_by_one_and_only_the_temp_folder_as_a_tree(git, monkeypatch):
    import os
    removed, rmdirs, trees = [], [], []
    real_remove, real_rmdir, real_tree = os.remove, os.rmdir, amdx._deploy_rmtree_real
    monkeypatch.setattr(os, "remove", lambda p, **kw: (removed.append(p), real_remove(p, **kw))[1])
    monkeypatch.setattr(os, "rmdir", lambda p, **kw: (rmdirs.append(p), real_rmdir(p, **kw))[1])
    monkeypatch.setattr(amdx, "_deploy_rmtree_real", lambda p, root=None: (trees.append((p, root)),
                                                                           real_tree(p, root))[1])
    git.rc_why = "unpacking it stopped with exit status 2"
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns(install_git=True))
    exe, tmp = git.runs[0]
    assert exe in removed and str(pathlib.Path(exe).parent) in rmdirs
    assert not pathlib.Path(exe).parent.exists()
    git_trees = [t for t in trees if "git" in pathlib.Path(t[0]).parts]
    assert git_trees == [(tmp, str(git.home.parent))] and not pathlib.Path(tmp).exists()
    assert str(git.home) in rmdirs   # a4sx\git, made by this run and empty again


def test_never_run_from_an_elevated_session(git, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_elevated", lambda: True)
    why, left = amdx._deploy_install_git({"account": ME})
    assert why == "this window runs as administrator" and left is None and not git.runs
    assert "git-fetch" not in git.win.steps


def test_an_elevated_window_prints_its_own_text_never_git_scm(git, monkeypatch):
    """The elevated reason says a4sx installs for the account only, never "Install it from
    git-scm.com". A fallback: cmd_cell_deploy refuses an elevated window before (DEPLOY_TEXT_ELEVATED)."""
    seen = []
    # not elevated at the guard, elevated at the Git step
    monkeypatch.setattr(amdx, "_deploy_elevated", lambda: (seen.append(1), len(seen) > 1)[1])
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("this window runs as administrator", amdx.DEPLOY_TEXT_NOTHING)
    assert "git-scm.com" not in str(ei.value) and not git.runs
    _nothing_happened(git)


def test_a_timeout_leaves_nothing(git):
    """The temp folder of a timed-out unpack is removed: nothing changed."""
    git.rc_why = "unpacking it took longer than 15 minutes"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("unpacking it took longer than 15 minutes", amdx.DEPLOY_TEXT_NOTHING)
    assert len(git.runs) == 1
    _nothing_happened(git)
    _no_git_left(git)


# ---- the self-extractor's command line and the pin -------------------------------------------------------------------
class FakeProc:
    """subprocess.Popen's stand-in: records its command line and keywords; wait() returns `rc` or times out."""

    def __init__(self, seen, rc=0, slow=False):
        self.seen, self.rc, self.slow, self.killed, self.closed = seen, rc, slow, 0, 0

    def __call__(self, cmd, **kw):
        self.seen.update(cmd=cmd, kw=kw)
        return self

    def wait(self, timeout=None):
        import subprocess
        if self.slow and not self.killed:
            self.seen["timeout"] = timeout
            raise subprocess.TimeoutExpired("x", timeout)
        return self.rc

    def kill(self):
        self.killed += 1

    def close(self):   # _pf_win_create_process's handles (a Popen has none of its own to close)
        self.closed += 1


EXE, DIR = (r"C:\Users\a b\AppData\Local\a4sx\deploy\.git-1\PortableGit-2.56.1-64-bit.7z.exe",
            r"C:\Users\a b\AppData\Local\a4sx\git\.unpack-0123456789ab")
#: Inno Setup's switches, which the old installer took: none of them may ever be on the unpack's command line
INNO_SWITCHES = ("/VERYSILENT", "/SILENT", "/CURRENTUSER", "/ALLUSERS", "/DIR", "/LOG", "/NORESTART", "/NOCANCEL",
                 "/SP-", "/SUPPRESSMSGBOXES", "/TASKS", "/COMPONENTS", "/NOICONS", "/LOADINF", "/GROUP")


def test_the_unpack_command_line_is_exactly_the_7z_form(monkeypatch, tmp_path):
    import re
    import subprocess
    seen = {}
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (None, True)
    assert seen["cmd"] == f'"{EXE}" -o"{DIR}" -y'   # exactly: no other switch
    for sw in INNO_SWITCHES:
        assert sw.lower() not in seen["cmd"].lower(), sw
    assert not re.search(r'(^|\s)/[A-Za-z]', seen["cmd"].replace(f'"{EXE}"', "").replace(f'"{DIR}"', ""))
    assert amdx._deploy_git_cmdline(EXE, DIR) == seen["cmd"]
    assert "shell" not in seen["kw"] and seen["kw"]["env"] == amdx._deploy_git_unpack_env()
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen, rc=5))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == ("unpacking it stopped with exit status 5", True)
    slow = FakeProc(seen, slow=True)
    monkeypatch.setattr(subprocess, "Popen", slow)
    why, ran = amdx._deploy_run_git_unpack(EXE, DIR)
    assert why == "unpacking it took longer than 15 minutes" and ran is True and slow.killed == 1
    assert seen["timeout"] == amdx.DEPLOY_GIT_RUN_TIMEOUT_S
    with pytest.raises(OSError):
        amdx._deploy_git_cmdline(EXE, 'C:\\x"y')
    with pytest.raises(OSError):
        amdx._deploy_git_cmdline('C:\\x"y.exe', DIR)
    assert not hasattr(amdx, "DEPLOY_GIT_ARGS")   # the Inno switches are gone with the installer


# ---- review of #2894 (findings 3-5): a start that fails, the env, the job ---------------------------------------------
@pytest.mark.parametrize("err", [OSError(2, "The system cannot find the file specified"),
                                 PermissionError(5, "Access is denied")])
def test_a_create_process_failure_is_reported_as_not_started(monkeypatch, err):
    import subprocess

    def boom(cmd, **kw):
        raise err
    monkeypatch.setattr(subprocess, "Popen", boom)
    why, ran = amdx._deploy_run_git_unpack(EXE, DIR)
    assert why == "its package didn't start: " + err.strerror and ran is False


def test_a_failed_start_says_nothing_changed(git, monkeypatch):
    import subprocess

    def boom(cmd, **kw):
        raise OSError(193, "%1 is not a valid Win32 application")
    monkeypatch.setattr(amdx, "_deploy_run_git_unpack", REAL_RUN)
    monkeypatch.setattr(subprocess, "Popen", boom)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("its package didn't start: %1 is not a valid Win32 application",
                                    amdx.DEPLOY_TEXT_NOTHING)
    _nothing_happened(git)
    _no_git_left(git)


def test_a_failed_start_from_the_seam_says_nothing_changed(git):
    git.rc_why, git.started = "its package didn't start: denied", False
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("its package didn't start: denied", amdx.DEPLOY_TEXT_NOTHING)
    _nothing_happened(git)
    _no_git_left(git)


def test_a_quote_in_a_path_is_refused_before_the_download(git, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_deploy_git_dir", lambda target: str(tmp_path / 'a"b' / "a4sx" / "git" / "2.56.1"))
    calls = []
    monkeypatch.setattr(amdx, "_deploy_fetch_git", lambda: calls.append("fetch") or FAKE)
    monkeypatch.setattr(amdx, "_deploy_fetch", lambda *a, **k: calls.append("raw-fetch") or FAKE)
    why, left = amdx._deploy_install_git({"account": ME})
    assert "can't be quoted" in why and left is None
    assert not calls and not git.runs
    _no_git_scratch()


GIT_ENV_KEYS = {"SystemRoot", "windir", "ComSpec", "PATHEXT", "OS", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
                "SystemDrive", "ProgramData", "ALLUSERSPROFILE", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
                "CommonProgramFiles", "CommonProgramW6432", "PUBLIC", "USERNAME", "USERDOMAIN", "COMPUTERNAME",
                "PSModulePath", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH", "PATH"}
GIT_ENV_NEVER = ("A4SX_HARNESS", "A4SX_MESH_SESSION", "AGENT_MDX_HOME", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR",
                 "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "AZDO_PAT", "MY_SECRET", "API_KEY", "PASSWORD",
                 "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "NODE_EXTRA_CA_CERTS",
                 "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_DIR", "PYTHONPATH",
                 "HOME", "XDG_CONFIG_HOME")


def test_the_git_unpack_env_is_exactly_claudes_list_without_path_proxy_ca_plus_the_profile(monkeypatch):
    for k in list(os.environ):
        monkeypatch.delenv(k)
    for k in sorted(GIT_ENV_KEYS) + list(GIT_ENV_NEVER):
        monkeypatch.setenv(k, "v-" + k)
    monkeypatch.setenv("PATH", "C:\\evil;C:\\Windows\\System32")
    monkeypatch.setattr(amdx, "_deploy_sysdir", lambda: "C:\\Windows\\System32")
    env = amdx._deploy_git_unpack_env()
    assert set(env) == GIT_ENV_KEYS   # the exact key set
    assert env["PATH"] == "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem"
    assert env["SystemDrive"] == "v-SystemDrive" and env["LOCALAPPDATA"] == "v-LOCALAPPDATA"
    assert {k.upper() for k in amdx.DEPLOY_GIT_ENV_KEEP} | {"PATH"} == {k.upper() for k in GIT_ENV_KEYS}
    assert set(amdx.DEPLOY_GIT_ENV_KEEP) - set(amdx.DEPLOY_INSTALLER_ENV_KEEP) == {
        "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH"}
    import subprocess
    seen = {}
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    amdx._deploy_run_git_unpack(EXE, DIR)
    assert set(seen["kw"]["env"]) == GIT_ENV_KEYS   # what the self-extractor gets, no other key


def test_the_git_unpack_env_never_holds_a_session_secret_proxy_or_ca_name():
    bad = ("A4SX", "AGENT_MDX", "CLAUDE", "ANTHROPIC", "GITHUB", "GH_", "AZDO", "GIT_", "PYTHON", "XDG")
    tokenish = ("TOKEN", "SECRET", "KEY", "PASSWORD", "PASS", "PAT", "CRED", "AUTH", "PROXY", "CERT", "CA_", "SSL")
    for k in list(amdx.DEPLOY_GIT_ENV_KEEP) + ["PATH"]:
        u = k.upper()
        assert not u.startswith(bad), k
        bare = u.replace("PATHEXT", "").replace("PATH", "")   # PATH, PATHEXT, PSModulePath, HOMEPATH aren't "PAT"
        assert not any(t in bare for t in tokenish), k
    assert not {k.upper() for k in amdx.DEPLOY_GIT_ENV_KEEP} & {k.upper() for k in GIT_ENV_NEVER}


class _Calls(list):
    """The job's calls in order; `desk`: the desktop's (create, spawn, close), apart."""
    desk: list


def _windows_job(monkeypatch, resume=0, desktop="HDESK", station="WinSta0"):
    """Windows, faked: the job, the resume and the unpack's own desktop. The spawn (_pf_win_create_process) goes to
    subprocess.Popen (each test's FakeProc) with its flags as creationflags; the desktop it was given is recorded."""
    import subprocess
    calls = _Calls()
    calls.desk = []
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_station_name", lambda: calls.desk.append(("station",)) or station)
    monkeypatch.setattr(amdx, "_pf_win_desktop_create",
                        lambda name, access=amdx.PF_WIN_DESKTOP_ACCESS: calls.desk.append(("create", name)) or desktop)
    monkeypatch.setattr(amdx, "_pf_win_desktop_close", lambda h: calls.desk.append(("close-desktop", h)) or
                        calls.append(("close-desktop", h)))

    def spawn(cmd, env, flags, desk=None):
        calls.desk.append(("spawn", desk))
        return subprocess.Popen(cmd, env=env, creationflags=flags)
    monkeypatch.setattr(amdx, "_pf_win_create_process", spawn)
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: calls.append("job") or "JOB")
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda p: calls.append("resume") or resume)
    monkeypatch.setattr(amdx, "_pf_win_job_terminate", lambda j: calls.append(("terminate", j)) or True)
    monkeypatch.setattr(amdx, "_pf_win_handle_close", lambda j: calls.append(("close", j)))
    monkeypatch.setattr(amdx, "_pf_win_job_active", lambda j: 0)
    return calls


def test_on_windows_a_timeout_ends_the_whole_job(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}
    slow = FakeProc(seen, slow=True)
    monkeypatch.setattr(subprocess, "Popen", slow)
    why, ran = amdx._deploy_run_git_unpack(EXE, DIR)
    assert "took longer than" in why and ran is True
    assert seen["kw"]["creationflags"] == amdx.PF_WIN_CREATE_SUSPENDED   # in the job before it runs
    assert calls == ["job", "resume", ("terminate", "JOB"), ("close", "JOB"), ("close-desktop", "HDESK")]
    assert slow.killed == 1


def test_on_windows_the_job_is_closed_after_a_normal_run(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (None, True)
    assert calls == ["job", "resume", ("close", "JOB"), ("close-desktop", "HDESK")]


def test_on_windows_a_resume_failure_is_not_started(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch, resume=0xC0000022), {}
    proc = FakeProc(seen)
    monkeypatch.setattr(subprocess, "Popen", proc)
    why, ran = amdx._deploy_run_git_unpack(EXE, DIR)
    assert why == "its package didn't start (Windows status 0xC0000022)" and ran is False
    assert proc.killed == 1 and calls == ["job", "resume", ("close", "JOB"), ("close-desktop", "HDESK")]


# ---- review of #2894 (finding 2): the re-hash through the held handle ------------------------------------------------
def test_bytes_changed_before_the_held_handle_rehash_are_refused_and_nothing_runs(git, monkeypatch):
    import io
    opened = []

    def swapped(path):   # the file was changed between the in-memory hash and the held handle's read
        opened.append(path)
        return io.BytesIO(FAKE[:-1] + b"Y")
    monkeypatch.setattr(amdx, "_deploy_open_shared_read", swapped)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    msg = str(ei.value)
    assert msg == _failed("the package file changed after a4sx checked it", amdx.DEPLOY_TEXT_NOTHING)
    assert len(opened) == 1 and not git.runs
    assert "git-signature" not in git.win.steps and "git-unpack" not in git.win.steps
    _nothing_happened(git)


def test_the_pin_moves_together_and_is_github_only():
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    i = src.index("DEPLOY_GIT_VERSION = ")
    block = src[i:i + 900]
    for name in ("DEPLOY_GIT_FILE", "DEPLOY_GIT_URL", "DEPLOY_GIT_SHA256", "DEPLOY_GIT_SIZE", "DEPLOY_GIT_SIGNER"):
        assert name + " = " in block
    assert amdx.DEPLOY_GIT_URL == ("https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/"
                                   "PortableGit-2.56.1-64-bit.7z.exe")
    assert amdx.DEPLOY_GIT_FILE == "PortableGit-2.56.1-64-bit.7z.exe"
    assert amdx.DEPLOY_GIT_URL.endswith("/" + amdx.DEPLOY_GIT_FILE)
    # the release API's asset digest, the release notes' table and a local sha256sum, all three (2026-12-10)
    assert amdx.DEPLOY_GIT_SHA256 == "9dd04a608ceb5f6ab32a73709e0ecb159d211da71b697c45ff81f6dd0c6b49c7"
    assert amdx.DEPLOY_GIT_SIZE == 60125512 and round(amdx.DEPLOY_GIT_SIZE / 1e6) == 60
    assert set(amdx.DEPLOY_GIT_HOSTS) == {"github.com", "objects.githubusercontent.com",
                                          "release-assets.githubusercontent.com"}
    assert amdx._deploy_signer_ok("Valid", GOOD_SIGNER, amdx.DEPLOY_GIT_SIGNER, issuer=GOOD_ISSUER)
    assert amdx._deploy_signer_ok("Valid", GOOD_SIGNER, amdx.DEPLOY_GIT_SIGNER, issuer=GOOD_ISSUER_AOC)
    assert not amdx._deploy_signer_ok("Valid", GOOD_SIGNER, amdx.DEPLOY_GIT_SIGNER)   # missing issuer refused
    assert not amdx._deploy_signer_ok("Valid", GOOD_SIGNER)   # Claude Code's signer stays the default
    assert not amdx._deploy_signer_ok("NotSigned", GOOD_SIGNER, amdx.DEPLOY_GIT_SIGNER, issuer=GOOD_ISSUER)


def test_the_switch_and_its_help(monkeypatch, capsys):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "cell", "deploy", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    out = " ".join(capsys.readouterr().out.split())
    assert "--install-git" in out and "--yes" not in out
    assert " ".join(amdx.DEPLOY_TEXT_HELP_INSTALL_GIT.split()) in out
    assert amdx.DEPLOY_TEXT_HELP_INSTALL_GIT == (
        "if Git for Windows is missing, let a4sx keep its own copy for its cells without asking (a version a4sx "
        "checks before use, about 390 MB, for this Windows account; no administrator rights needed)")


def test_the_texts_are_pending_never_marked_approved():
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    for name in ("DEPLOY_TEXT_GIT_MISSING_SWITCH", "DEPLOY_TEXT_GIT_ASK", "DEPLOY_TEXT_GIT_INSTALLING",
                 "DEPLOY_TEXT_GIT_INSTALLED", "DEPLOY_TEXT_GIT_DECLINED", "DEPLOY_TEXT_GIT_INSTALL_FAILED",
                 "DEPLOY_GIT_WHY_ELEVATED", "DEPLOY_TEXT_GIT_INSTALL_ELEVATED", "DEPLOY_TEXT_GIT_LEFT",
                 "DEPLOY_TEXT_GIT_CODE_UNUSED", "DEPLOY_TEXT_NOTHING_BUT_GIT", "DEPLOY_TEXT_STEP_FAILED_GIT",
                 "DEPLOY_TEXT_GIT_STAYS", "DEPLOY_TEXT_HELP_INSTALL_GIT", "UNINSTALL_WHY_GIT",
                 "DEPLOY_TEXT_GIT_IN_THE_WAY", "DEPLOY_TEXT_GIT_LEFTOVER_STUCK", "DEPLOY_TEXT_GIT_REMOVED_OLD",
                 "DEPLOY_TEXT_GIT_TOP_LINK"):
        i = src.index(f"\n{name} = ")
        comments = []
        for line in reversed(src[:i].split("\n")):   # the comment lines right above it
            if not line.startswith("#"):
                break
            comments.append(line)
        assert any(c.startswith("# tester-approved (cell01, 2026-12-10)") for c in comments), name
        assert not any("PENDING" in c for c in comments), name


# ---- the signer: BOTH a Valid status (WinVerifyTrust: a trusted chain) AND pinned Subject + Issuer --------------------
@pytest.mark.parametrize("status", ["UnknownError", "NotTrusted", "HashMismatch", "NotSigned", "Incompatible",
                                    "NotSupportedFileFormat", "", "valid", "Error"])
def test_the_right_name_without_a_valid_status_is_refused(status):
    assert not amdx._deploy_signer_ok(status, GOOD_SIGNER, amdx.DEPLOY_GIT_SIGNER, issuer=GOOD_ISSUER)


@pytest.mark.parametrize("subject", ['CN="Someone Else", O="Other Org"', "CN=Johannes Schindelin Jr, O=JS GmbH",
                                     "CN=johannes schindelin", "OU=Johannes Schindelin", "", 'CN="Anthropic, PBC"',
                                     "CN=Johannes Schindelin",
                                     "CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=US",
                                     GOOD_SIGNER + ", CN=Johannes Schindelin",
                                     GOOD_SIGNER + ", O=Johannes Schindelin",
                                     GOOD_SIGNER + ", C=DE",
                                     GOOD_SIGNER + ", NOEQUALS"])
def test_a_valid_status_with_another_name_is_refused(subject):
    assert not amdx._deploy_signer_ok("Valid", subject, amdx.DEPLOY_GIT_SIGNER, issuer=GOOD_ISSUER)


@pytest.mark.parametrize("issuer", [
    "",
    "CN=Microsoft ID Verified CS Evil, O=Microsoft Corporation, C=US",
    "CN=Microsoft ID Verified CS EOC CA 03, O=Other Corp, C=US",
    "CN=Microsoft ID Verified CS EOC CA 03, O=Microsoft Corporation, C=DE",
    GOOD_ISSUER + ", CN=Microsoft ID Verified CS EOC CA 03",
    GOOD_ISSUER + ", O=Microsoft Corporation",
    GOOD_ISSUER + ", C=US",
    GOOD_ISSUER + ", NOEQUALS",
])
def test_a_valid_status_with_wrong_issuer_is_refused(issuer):
    assert not amdx._deploy_signer_ok("Valid", GOOD_SIGNER, amdx.DEPLOY_GIT_SIGNER, issuer=issuer)


@pytest.mark.parametrize("status", ["UnknownError", "NotTrusted", "HashMismatch"])
def test_a_deploy_with_an_untrusted_signature_runs_nothing(git, status):
    git.signature = (status, GOOD_SIGNER, GOOD_ISSUER)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed(status, amdx.DEPLOY_TEXT_NOTHING)
    assert not git.runs
    _nothing_happened(git)


def test_a_deploy_with_a_valid_signature_by_someone_else_runs_nothing(git):
    git.signature = ("Valid", 'CN="Someone Else", O="Someone Else"', GOOD_ISSUER)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("wrong signer", amdx.DEPLOY_TEXT_NOTHING)
    assert not git.runs
    _nothing_happened(git)


def test_a_deploy_with_a_wrong_issuer_runs_nothing(git):
    git.signature = ("Valid", GOOD_SIGNER, "CN=Microsoft ID Verified CS Evil, O=Microsoft Corporation, C=US")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("wrong signer", amdx.DEPLOY_TEXT_NOTHING)
    assert not git.runs
    _nothing_happened(git)


# ---- never elevated (that refusal stays first), and only a4sx's own tree ---------------------------------------------
def test_an_elevated_session_is_refused_before_the_package_is_fetched(git, monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_deploy_fetch_git", lambda: calls.append("fetch") or FAKE)
    monkeypatch.setattr(amdx, "_deploy_fetch", lambda *a, **k: calls.append("raw-fetch") or FAKE)
    monkeypatch.setattr(amdx, "_deploy_elevated", lambda: True)
    with pytest.raises(SystemExit) as ei:   # the whole command: refused first thing
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == f"{PROG}: " + amdx.DEPLOY_TEXT_ELEVATED
    why, left = amdx._deploy_install_git({"account": ME})   # and the step on its own
    assert why == "this window runs as administrator" and left is None
    assert calls == [] and not git.runs and not git.home.exists()


class Unpacker:
    """subprocess.Popen's stand-in for the real _deploy_run_git_unpack: reads -o"<folder>" back from the command line
    and writes bin\\bash.exe there, as the self-extractor does."""

    def __init__(self):
        self.cmds = []

    def __call__(self, cmd, **kw):
        import re
        self.cmds.append(cmd)
        m = re.fullmatch(r'"([^"]+)" -o"([^"]+)" -y', cmd)
        assert m, cmd
        b = pathlib.Path(m.group(2)) / "bin" / "bash.exe"
        b.parent.mkdir(parents=True)
        b.write_bytes(b"MZ-bash")
        return FakeProc({})


@pytest.mark.parametrize("local", ["alice", "a b", "ü"])
def test_the_real_run_unpacks_into_a4sx_own_tree_only(git, monkeypatch, tmp_path, local):
    import subprocess
    lad = tmp_path / local / "AppData" / "Local"
    unpack = Unpacker()
    monkeypatch.setattr(amdx, "_deploy_run_git_unpack", REAL_RUN)   # the real command line, subprocess faked
    monkeypatch.setattr(subprocess, "Popen", unpack)
    monkeypatch.setattr(amdx, "_deploy_appdata", lambda target: str(lad))
    why, left = amdx._deploy_install_git({"account": ME})
    assert why is None and left is None and len(unpack.cmds) == 1
    d = amdx._deploy_git_dir({"account": ME})
    assert d == os.path.join(str(lad), "a4sx", "git", "2.56.1")   # %LOCALAPPDATA%\a4sx\git\<version>
    assert "Programs" not in d
    for sw in INNO_SWITCHES:
        assert sw.lower() not in unpack.cmds[0].lower(), sw
    tmp = os.path.join(str(lad), "a4sx", "git", ".unpack-")
    assert unpack.cmds[0].startswith(f'"') and f' -o"{tmp}' in unpack.cmds[0] and unpack.cmds[0].endswith('" -y')
    assert amdx._deploy_git_own_bash({"account": ME}) == os.path.join(d, "bin", "bash.exe")
    assert sorted(os.listdir(os.path.dirname(d))) == ["2.56.1"]   # no temp folder stays
    assert not (lad / "Programs").exists()
    _no_git_scratch()


def test_the_persons_own_git_comes_first_then_a4sx_own_copy(tmp_path, monkeypatch):
    lad = tmp_path / "lad"
    monkeypatch.setenv("LOCALAPPDATA", str(lad))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    monkeypatch.setenv("ProgramW6432", "")
    monkeypatch.delenv("CLAUDE_CODE_GIT_BASH_PATH", raising=False)
    target = {"account": ME}
    assert amdx._deploy_git_bash(target) is None
    own = lad / "a4sx" / "git" / "2.56.1" / "bin" / "bash.exe"
    own.parent.mkdir(parents=True)
    own.write_bytes(b"MZ")
    assert amdx._deploy_git_bash(target) == str(own)   # a4sx's own copy, when the person has none
    theirs = lad / "Programs" / "Git" / "bin" / "bash.exe"
    theirs.parent.mkdir(parents=True)
    theirs.write_bytes(b"MZ")
    assert amdx._deploy_git_bash(target) == str(theirs)   # the person's own Git, always first
    pf = tmp_path / "pf" / "Git" / "bin" / "bash.exe"
    pf.parent.mkdir(parents=True)
    pf.write_bytes(b"MZ")
    assert amdx._deploy_git_bash(target) == str(pf)
    monkeypatch.setenv("CLAUDE_CODE_GIT_BASH_PATH", str(theirs))
    assert amdx._deploy_git_bash(target) == str(theirs)


def test_a4sx_own_copy_through_a_link_is_never_used(tmp_path, monkeypatch):
    lad = tmp_path / "lad"
    monkeypatch.setenv("LOCALAPPDATA", str(lad))
    elsewhere = tmp_path / "elsewhere" / "bin"
    elsewhere.mkdir(parents=True)
    (elsewhere / "bash.exe").write_bytes(b"MZ")
    (lad / "a4sx" / "git").mkdir(parents=True)
    os.symlink(elsewhere.parent, lad / "a4sx" / "git" / "2.56.1")
    assert amdx._deploy_git_own_bash({"account": ME}) is None


# ---- after a Git install in this run: Git stays, so no later text says "Nothing was changed"
def _but_git():
    return amdx.DEPLOY_TEXT_NOTHING_BUT_GIT.format(version=amdx.DEPLOY_GIT_VERSION, account=amdx._deploy_shown(ME, 104))


def _after_git_fails(git, capsys, exit_text, **kw):
    """Run deploy with --install-git into a later local failure: exits with texts-2967-r2 + DEPLOY_TEXT_GIT_STAYS,
    no redeem, nothing staged left, Git installed, and the flag cleared after the run."""
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True, **kw))
    msg = str(ei.value)
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in msg
    assert _git_stays() in msg and "Nothing was changed" not in msg and amdx.DEPLOY_TEXT_NOTHING not in msg
    assert len(git.runs) == 1 and git.unpacked
    assert "Nothing was changed" not in capsys.readouterr().err
    assert REDEEM not in git.win.reg.paths("POST") and "register" not in git.win.steps
    assert not (_state_dir() / "a4sx" / "deploy" / "reviewer").exists()
    _no_git_scratch()
    assert amdx._deploy_git_installed_in_this_run is None   # never carried into the next run
    assert amdx._deploy_nothing() == amdx.DEPLOY_TEXT_NOTHING
    return msg


def test_after_git_the_claude_fetch_failing_says_git_stays(git, capsys, monkeypatch):
    git.win.pinned.unlink()
    monkeypatch.setattr(amdx, "_deploy_fetch_claude", lambda out: "downloads.claude.ai answered HTTP 403")
    _after_git_fails(git, capsys, amdx.DEPLOY_TEXT_CLAUDE_INSTALL_FAILED_RETRY.format(
        account=ME, why="downloads.claude.ai answered HTTP 403", nothing=_but_git(),
        definer=amdx.DEPLOY_TEXT_DEFINER_UNKNOWN))


def test_after_git_a_download_that_isnt_the_pin_says_git_stays(git, capsys):
    git.win.pinned.unlink()
    git.win.serve(b"MZ-not-the-pin")   # the right size, other bytes
    _after_git_fails(git, capsys, amdx.DEPLOY_TEXT_CLAUDE_PIN_FAILED.format(
        want=amdx._deploy_pin_str(), why="its bytes aren't the pinned build of that version", nothing=_but_git()))


def test_after_git_claudes_signer_check_failing_says_git_stays(git, capsys):
    git.win.signature = ("NotSigned", "")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    msg = str(ei.value)
    assert msg == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_CLAUDE, name="reviewer") + " " + _git_stays()
    assert "Nothing was changed" not in msg and len(git.runs) == 1
    assert REDEEM not in git.win.reg.paths("POST") and amdx._deploy_git_installed_in_this_run is None
    _no_git_scratch()


def test_after_git_claudes_version_failing_says_git_stays(git, capsys):
    git.win.version = (0, 0, 1)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    msg = str(ei.value)
    assert msg == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_CLAUDE, name="reviewer") + " " + _git_stays()
    assert "Nothing was changed" not in msg and REDEEM not in git.win.reg.paths("POST")


def test_after_git_staging_failing_says_git_stays(git, capsys, monkeypatch):
    def broken(rt):
        raise OSError("disk full")
    monkeypatch.setattr(amdx, "_deploy_install_version", broken)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    msg = str(ei.value)
    assert msg == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_STAGE, name="reviewer") + " " + _git_stays()
    assert "Nothing was changed" not in msg and REDEEM not in git.win.reg.paths("POST")
    assert amdx._deploy_git_installed_in_this_run is None


def test_after_git_a_failed_signin_before_the_redeem_says_git_stays(git, capsys):
    git.win.reg.on("POST", PREVIEW, _preamble())
    git.win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    git.win.setup = (1, "")
    msg = _after_git_fails(git, capsys, amdx.DEPLOY_TEXT_SIGNIN_C.format(definer="Dana").replace(
        amdx.DEPLOY_TEXT_NOTHING, _but_git()))
    assert amdx.DEPLOY_TEXT_RESUME_REASON_SIGNIN in msg and _git_stays() in msg
    assert "signin" in git.win.steps and REDEEM not in git.win.reg.paths("POST")


def test_a_precheck_refusal_comes_before_any_git_install_so_its_text_stays(git):
    # the pre-check runs before the install (review 5), so a refusal can never follow a Git install in this run
    git.win.precheck = {"ok": False, "reason": "Access is denied."}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_TASK, name="reviewer")
    assert not git.runs and "Git for Windows" not in str(ei.value)
    _nothing_happened(git)


@pytest.mark.parametrize("present", [True, False])
def test_without_a_git_install_in_this_run_the_old_sentence_stays(git, monkeypatch, present):
    # Git already there, or not installed because an earlier check failed: never mentions Git stays
    git.present = present
    git.win.signature = ("NotSigned", "")
    git.win.precheck = {"ok": True} if present else {"ok": False, "reason": "no"}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert not git.runs
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei.value)
    assert amdx.DEPLOY_TEXT_NOTHING_BUT_GIT.split("{")[0] not in str(ei.value)
    assert amdx._deploy_nothing() == amdx.DEPLOY_TEXT_NOTHING


def test_the_flag_from_a_run_never_reaches_the_next_run(git, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_git_installed_in_this_run", {"version": "9.9", "account": "x"})   # a leak
    git.present = True
    git.win.signature = ("NotSigned", "")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert "already reserved for you" in str(ei.value) and "9.9" not in str(ei.value)


def test_the_git_stays_text_is_pending_and_said_by_nothing_after_a_success(git):
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    above = src[:src.index("\nDEPLOY_TEXT_NOTHING_BUT_GIT = ")].split("\n")[-3:]
    assert any(c.startswith("# tester-approved (cell01, 2026-12-10)") for c in above) and not any("PENDING" in c for c in above)
    assert amdx.DEPLOY_TEXT_NOTHING_BUT_GIT == ("a4sx's own copy of Git for Windows {version} was set up for "
                                                "«{account}» and stays for its cells; `a4sx uninstall` removes it. "
                                                "Nothing else was changed, and the code was not used.")
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0
    assert amdx._deploy_git_installed_in_this_run is None


# ---- a step failing after the redeem: STEP_FAILED_GIT only when this run installed Git
@pytest.mark.parametrize("installed", [True, False])
def test_a_step_failing_after_the_redeem_says_git_stays_only_when_this_run_installed_it(git, installed):
    git.present = not installed
    git.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    git.win.reg.on("POST", REVOKE, (204, {}))
    git.win.register = {"ok": False, "error": "The task XML is malformed"}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    msg = str(ei.value)
    step, why = "registering the background task", "The task XML is malformed"
    if installed:
        assert msg == (f"{PROG}: Setting the cell up stopped at {step} ({why}). The cell's key was revoked and nothing "
                       f"of the cell was left on this computer. a4sx's own copy of Git for Windows "
                       f"{amdx.DEPLOY_GIT_VERSION}, set up for «{amdx._deploy_shown(ME, 104)}» in this run, stays for "
                       "its cells; `a4sx uninstall` removes it. Ask «Dana» for a new link.")
        assert len(git.runs) == 1 and git.unpacked
    else:
        assert msg == f"{PROG}: " + amdx.DEPLOY_TEXT_STEP_FAILED.format(step=step, why=why, definer="Dana")
        assert not git.runs and "Git for Windows" not in msg
    assert REVOKE in git.win.reg.paths("POST")
    assert amdx._deploy_git_installed_in_this_run is None


def test_the_step_failed_texts():
    assert amdx.DEPLOY_TEXT_STEP_FAILED == ("Setting the cell up stopped at {step} ({why}). The cell's key was revoked "
                                            "and nothing was left on this computer; ask «{definer}» for a new link.")
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    above = src[:src.index("\nDEPLOY_TEXT_STEP_FAILED_GIT = ")].split("\n")[-1]
    assert above.startswith("# Windows (_deploy_step_failed)") and "tester-approved" not in above
    above = src[:src.index("\nDEPLOY_TEXT_STEP_FAILED_GIT = ")].split("\n")[-2]
    assert above.startswith("# tester-approved (cell01, 2026-12-10), verbatim — a4sx msg 60fcb112 (sweep) (a4sx msgs ee57a0f4, e5d37a8d)")


# ---- the run flag is set only after a verified install -------------------------------------
@pytest.mark.parametrize("mode", ["nonzero", "no-bash"])
def test_a_failing_unpack_never_prints_the_git_stays_texts(git, capsys, monkeypatch, mode):
    if mode == "nonzero":
        git.rc_why = "unpacking it stopped with exit status 1"
        why = "unpacking it stopped with exit status 1"
    else:
        git.appears = False   # exit status 0, but no bash.exe afterwards
        why = "it was unpacked, but bin\\bash.exe isn't in it"
    flag_at_exit = []
    real_exit = amdx._deploy_exit
    monkeypatch.setattr(amdx, "_deploy_exit", lambda t: (flag_at_exit.append(amdx._deploy_git_installed_in_this_run),
                                                        real_exit(t)))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed(why, amdx.DEPLOY_TEXT_NOTHING)
    assert flag_at_exit == [None]   # never set: the unpack wasn't verified
    out = str(ei.value) + capsys.readouterr().err
    assert "stays" not in out and "nothing of the cell" not in out and "partly" not in out
    assert _installed_text() not in out
    assert len(git.runs) == 1
    _nothing_happened(git)
    _no_git_left(git)


def test_the_git_version_reads_the_same_in_every_text():
    v, acct = "2.56.1", "alice"
    assert amdx.DEPLOY_GIT_VERSION == v
    said = [amdx.DEPLOY_TEXT_NOTHING_BUT_GIT.format(version=amdx.DEPLOY_GIT_VERSION, account=acct),
            amdx.DEPLOY_TEXT_STEP_FAILED_GIT.format(version=amdx.DEPLOY_GIT_VERSION, account=acct, step="s", why="w",
                                                    definer="d"),
            amdx.DEPLOY_TEXT_GIT_INSTALLING.format(version=amdx.DEPLOY_GIT_VERSION, account=acct),
            amdx.DEPLOY_TEXT_GIT_INSTALLED.format(version=amdx.DEPLOY_GIT_VERSION, account=acct, path="P"),
            amdx.DEPLOY_TEXT_GIT_STAYS.format(version=amdx.DEPLOY_GIT_VERSION, account=acct)]
    for t in said:
        assert f"Git for Windows {v}" in t, t
    import re
    assert {m for t in said for m in re.findall(r"Git for Windows (\d+(?:\.\d+)*)", t)} == {v}


# ---- review of #2894 (finding 1): every refusal or failure from the redeem on says once that Git stays ----------------
def _git_stays():
    return amdx.DEPLOY_TEXT_GIT_STAYS.format(version=amdx.DEPLOY_GIT_VERSION, account=amdx._deploy_shown(ME, 104))


def _r_preview_changed(g, mp):
    g.win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    g.win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(preset="other")))


def _r_mesh_differs(g, mp):
    other = "msh_" + "9" * 32
    g.win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    g.win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(), mesh_id=other, meshes=[other]))
    g.win.reg.on("GET", f"/meshes/{other}", (200, {"mesh_id": other, "name": "other-ring"}))


def _r_already(g, mp):   # not reachable while --name must equal the answer's name; forced through the folder seam
    g.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    import sys
    real = amdx._deploy_cell_dir

    def cell_dir(target, name):   # the after-redeem check sees another, existing cell's folder
        d = real(target, name)
        if sys._getframe(1).f_code.co_name != "_deploy_after_redeem":
            return d
        os.makedirs(d + "-old", exist_ok=True)
        return d + "-old"
    mp.setattr(amdx, "_deploy_cell_dir", cell_dir)


def _r_store_fails(g, mp):
    g.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))

    def broken(*a, **k):
        raise OSError("disk full")
    mp.setattr(amdx, "_mesh_store_key", broken)


def _r_step(step):
    def arrange(g, mp):
        g.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
        if step == "files":
            def broken(*a, **k):
                raise OSError("disk full")
            mp.setattr(amdx, "_deploy_write_files", broken)
        else:
            g.win.register = {"ok": False, "error": "The task XML is malformed"}
    return arrange


AFTER_THE_REDEEM = {
    "redeem: code not found": lambda g, mp: g.win.reg.on("POST", REDEEM, (404, {"error": {
        "code": "cell_code_not_found", "message": "x"}})),
    "redeem: expired": lambda g, mp: g.win.reg.on("POST", REDEEM, (410, {"error": {"code": "gone", "message": "x"}})),
    "redeem: too many tokens": lambda g, mp: g.win.reg.on("POST", REDEEM, (429, {"error": {
        "code": "too_many_tokens", "message": "x"}})),
    "redeem: too many attempts": lambda g, mp: g.win.reg.on("POST", REDEEM, (429, {"error": {
        "code": "rate_limited", "message": "x"}})),
    "redeem: meshes off": lambda g, mp: g.win.reg.on("POST", REDEEM, (404, {})),
    "redeem: server error": lambda g, mp: g.win.reg.on("POST", REDEEM, (500, {"error": {
        "code": "internal", "message": "boom"}})),
    "not a key for one cell": lambda g, mp: g.win.reg.on("POST", REDEEM, (200, {"status": "ok"})),
    "PREVIEW_CHANGED": _r_preview_changed,
    # (INSTRUCTORS_MISSING_REDEEMED is gone with #2871: a missing instructors list stops at the preview, before the redeem)
    "TOKEN_MISSING": lambda g, mp: (mp.setattr(amdx, "DEPLOY_TOKEN_FIELDS_REQUIRED", True),
                                    g.win.reg.on("POST", REDEEM, _redeem_ok())),
    # §29.2: a preset the preview didn't show is refused as a difference from it (the preview itself agreed)
    "TOKEN_DISAGREES": lambda g, mp: (g.win.reg.on("POST", PREVIEW, (200, {"preamble": _pre(definer="Dana")})),
                                      g.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"preset": "folder",
                                                                                      "definer": "Dana"}))),
    "NAME_DIFFERS_REDEEMED": lambda g, mp: g.win.reg.on("POST", REDEEM, _redeem_ok(name="other")),
    "ALREADY_REDEEMED": _r_already,
    "storing the key fails": _r_store_fails,
    "PREVIEW_CHANGED (the key's mesh)": _r_mesh_differs,
    "STEP_FAILED (writing the files)": _r_step("files"),
    "STEP_FAILED (the task)": _r_step("register"),
}


@pytest.mark.parametrize("installed", [True, False], ids=["git-installed", "git-there"])
def test_every_refusal_after_the_redeem_says_once_that_git_stays(git, capsys, monkeypatch, installed):
    said, printed = _git_stays(), {}
    for i, (name, arrange) in enumerate(AFTER_THE_REDEEM.items()):
        with monkeypatch.context() as mp:
            git.present, git.runs[:] = not installed, []
            if git.unpacked:   # the copy the last round set up stays; moved aside so this round sets one up again
                os.rename(git.own.parent.parent, git.home / f"aside-{i}")
            git.win.register = {"ok": True}
            # every deploy starts with the preview since #2871 (no redeem-first fallback), then the provision (§29.2):
            # the fake's, which preview and provision what each case's redeem hands out (the usual answer when that
            # redeem fails), so each case below reaches the redeem and fails after it (a case may set its own preview)
            git.win.reg.routes[:] = [r for r in git.win.reg.routes if r[1] != PREVIEW or r[2] == git.win.prov.preview]
            git.win.prov.redeem_fn = None   # the fake's redeem route stays; each case sets its own answer
            git.win.prov.reissue()          # each round: a new link (the last round's token is spent)
            git.win.reg.calls.clear()
            git.win.reg.on("POST", REVOKE, (204, {}))
            arrange(git, mp)
            with pytest.raises(SystemExit) as ei:
                amdx.cmd_cell_deploy(_ns(install_git=True))
            msg, err = str(ei.value), capsys.readouterr().err
        printed[name] = msg
        assert REDEEM in git.win.reg.paths("POST"), name   # each of them is after the redeem
        assert "register" not in git.win.steps or name.startswith("STEP_FAILED (the task)"), name
        assert amdx._deploy_git_installed_in_this_run is None
        if installed:
            assert len(git.runs) == 1, name
            assert (msg + err).count(said) == 1, (name, msg)
            if "STEP_FAILED" not in name:   # appended: the text before it is the one said without a Git install
                assert msg.endswith(" " + said) and "was set up for" not in msg, (name, msg)
        else:
            assert not git.runs and "Git for Windows" not in msg + err, (name, msg)
        git.win.steps.clear()
    for name, msg in printed.items():
        print(f"[{name}] {msg}")
    assert len(printed) == len(AFTER_THE_REDEEM)


def test_the_git_stays_sentence_is_appended_once_and_only_with_the_run_flag(monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_git_installed_in_this_run", None)
    assert amdx._deploy_git_stays("a4sx: nothing was stored") == "a4sx: nothing was stored"
    monkeypatch.setattr(amdx, "_deploy_git_installed_in_this_run", {"version": "2.56.1", "account": "PC\\alice"})
    s = ("a4sx's own copy of Git for Windows 2.56.1, set up for «PC\\alice» in this run, stays for its cells; "
         "`a4sx uninstall` removes it.")
    assert amdx._deploy_git_stays("a4sx: nothing was stored") == "a4sx: nothing was stored. " + s
    assert amdx._deploy_git_stays("a4sx: Its key was revoked.") == "a4sx: Its key was revoked. " + s
    assert amdx._deploy_git_stays("a4sx: x. " + s + " Ask.") == "a4sx: x. " + s + " Ask."   # never twice
    assert amdx._deploy_git_stays(None) is None and amdx._deploy_git_stays(0) == 0
    assert s in amdx.DEPLOY_TEXT_STEP_FAILED_GIT.format(step="s", why="w", definer="d", version="2.56.1",
                                                        account="PC\\alice")
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    above = src[:src.index("\nDEPLOY_TEXT_GIT_STAYS = ")].split("\n")[-3:]
    assert above[0].startswith("# tester-approved (cell01, 2026-12-10)") and not any("PENDING" in c for c in above)


def test_an_empty_exit_text_gets_the_git_sentence_alone_without_a_leading_dot(monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_git_installed_in_this_run", {"version": "2.56.1", "account": "PC\\alice"})
    s = ("a4sx's own copy of Git for Windows 2.56.1, set up for «PC\\alice» in this run, stays for its cells; "
         "`a4sx uninstall` removes it.")
    for empty in ("", "  ", "\n"):
        got = amdx._deploy_git_stays(empty)
        assert got == f"{amdx.PROG}: {s}" and ". " + s not in got, repr(empty)


@pytest.mark.parametrize("boom", [KeyboardInterrupt, RuntimeError], ids=["ctrl-c", "unexpected-exception"])
@pytest.mark.parametrize("installed", [True, False], ids=["git-installed", "git-there"])
def test_ctrl_c_or_a_crash_after_the_redeem_revokes_and_says_git_stays(git, capsys, monkeypatch, boom, installed):
    git.present = not installed
    git.win.reg.on("POST", REVOKE, (204, {}))
    git.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))

    def broken(*a, **k):
        raise boom("x")
    monkeypatch.setattr(amdx, "_mesh_store_key", broken)
    with pytest.raises(boom):
        amdx.cmd_cell_deploy(_ns(install_git=True))
    err = capsys.readouterr().err
    assert REDEEM in git.win.reg.paths("POST") and REVOKE in git.win.reg.paths("POST")   # undone and revoked
    assert amdx._deploy_git_installed_in_this_run is None
    if installed:
        # one "a4sx:" per line (item 3): the sentence starts with "a4sx" and gets no prefix
        assert len(git.runs) == 1 and err.splitlines().count(_git_stays()) == 1
        assert f"{amdx.PROG}: {_git_stays()}" not in err
    else:
        assert not git.runs and "Git for Windows" not in err


# ---- review of #2894, finding A: a4sx's own copy is used only when it is ours and private ---------------
def _own_copy(lad: pathlib.Path) -> pathlib.Path:
    """a4sx's own copy as a4sx leaves it: real folders, ours, writable by nobody else."""
    bash = lad / "a4sx" / "git" / amdx.DEPLOY_GIT_VERSION / "bin" / "bash.exe"
    bash.parent.mkdir(parents=True)
    bash.write_bytes(b"MZ")
    for p in (lad / "a4sx", lad / "a4sx" / "git", bash.parent.parent, bash.parent):
        os.chmod(p, 0o755)
    os.chmod(bash, 0o644)
    return bash


def _levels(bash: pathlib.Path) -> dict:
    return {"home": bash.parent.parent.parent, "dest": bash.parent.parent, "bin": bash.parent, "bash": bash}


@pytest.fixture
def lad(tmp_path, monkeypatch):
    lad = tmp_path / "lad"
    monkeypatch.setenv("LOCALAPPDATA", str(lad))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    monkeypatch.setenv("ProgramW6432", "")
    monkeypatch.delenv("CLAUDE_CODE_GIT_BASH_PATH", raising=False)
    return lad


def test_an_owned_private_own_copy_is_used(lad):
    bash = _own_copy(lad)
    assert amdx._deploy_git_own_bash({"account": ME}) == str(bash)
    assert amdx._deploy_git_bash({"account": ME}) == str(bash)


@pytest.mark.parametrize("level", ["home", "dest", "bin", "bash"])
def test_an_own_copy_another_account_can_change_is_never_used(lad, level):
    bash = _own_copy(lad)
    p = _levels(bash)[level]
    os.chmod(p, 0o666 if level == "bash" else 0o777)
    assert amdx._deploy_git_own_bash({"account": ME}) is None
    assert amdx._deploy_git_bash({"account": ME}) is None


@pytest.mark.parametrize("level", ["home", "dest", "bin", "bash"])
def test_an_own_copy_owned_by_another_account_is_never_used(lad, monkeypatch, level):
    bash = _own_copy(lad)
    foreign = str(_levels(bash)[level])
    real = amdx.pf_owned_private
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: (
        False if os.path.abspath(p) == foreign else real(p, st, mask)))
    assert amdx._deploy_git_own_bash({"account": ME}) is None


def test_an_own_bash_exe_that_is_a_link_is_never_used(lad, tmp_path):
    bash = _own_copy(lad)
    elsewhere = tmp_path / "elsewhere.exe"
    elsewhere.write_bytes(b"MZ")
    bash.unlink()
    os.symlink(elsewhere, bash)
    assert amdx._deploy_git_own_bash({"account": ME}) is None


def test_an_own_copy_another_account_can_change_is_asked_about_never_used_silently(git):
    bash = _own_copy(git.win.local)
    os.chmod(bash.parent, 0o777)
    git.answer = "n"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert len(git.asked) == 1 and str(ei.value) == _failed("declined", amdx.DEPLOY_TEXT_NOTHING)
    assert not git.runs and bash.is_file()


# ---- finding B: the guards of the unpack, each pinned ----------------------------------------------------------------
def test_the_bounded_removal_never_reaches_outside_a4sx(tmp_path):
    top = tmp_path / "lad" / "a4sx"
    home = top / "git"
    home.mkdir(parents=True)
    outside = tmp_path / "lad" / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("x")

    tmp = home / ".unpack-1"   # links inside: removed as links, never followed
    tmp.mkdir()
    os.symlink(outside, tmp / "dirlink")
    os.symlink(outside / "keep.txt", tmp / "filelink")
    amdx._deploy_rmtree_real(str(tmp), str(top))
    assert not tmp.exists() and (outside / "keep.txt").is_file()

    os.symlink(outside, home / ".unpack-2")   # the temp folder itself a link
    amdx._deploy_rmtree_real(str(home / ".unpack-2"), str(top))
    assert (outside / "keep.txt").is_file()

    top2 = tmp_path / "lad2" / "a4sx"   # a4sx\git a link to an outside folder
    top2.mkdir(parents=True)
    outside2 = tmp_path / "outside2"
    (outside2 / ".unpack-3").mkdir(parents=True)
    (outside2 / ".unpack-3" / "keep.txt").write_text("x")
    os.symlink(outside2, top2 / "git")
    amdx._deploy_rmtree_real(str(top2 / "git" / ".unpack-3"), str(top2))
    assert (outside2 / ".unpack-3" / "keep.txt").is_file()

    other = tmp_path / "other" / ".unpack-4"   # a root mismatch
    other.mkdir(parents=True)
    (other / "keep.txt").write_text("x")
    amdx._deploy_rmtree_real(str(other), str(top))
    assert (other / "keep.txt").is_file()

    for p in (str(home / ".." / ".." / "outside"), str(tmp_path / "lad" / "a4sx2")):   # `..` and a prefix sibling
        pathlib.Path(p).mkdir(exist_ok=True)
        (pathlib.Path(p) / "keep.txt").write_text("x")
        assert not amdx._deploy_chain_real(p, str(top))
        amdx._deploy_rmtree_real(p, str(top))
        assert (pathlib.Path(p) / "keep.txt").is_file()


def test_the_chain_check_needs_the_path_under_its_root(tmp_path):
    top = tmp_path / "a4sx"
    (top / "git").mkdir(parents=True)
    (tmp_path / "a4sx2" / "git").mkdir(parents=True)
    assert amdx._deploy_chain_real(str(top / "git"), str(top))
    assert not amdx._deploy_chain_real(str(tmp_path / "a4sx2" / "git"), str(top))
    assert not amdx._deploy_chain_real(str(top / ".." / "a4sx2"), str(top))
    assert not amdx._deploy_chain_real(str(tmp_path), str(top))


def test_a_linked_a4sx_git_is_refused_after_the_checks_and_never_written_through(git, tmp_path):
    outside = tmp_path / "outside-git"
    outside.mkdir()
    git.home.parent.mkdir(parents=True)
    os.symlink(outside, git.home)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _in_the_way(f"{amdx._deploy_shown(str(git.home), 200)} is a link or not a folder",
                                        git.home)
    assert not git.runs and list(outside.iterdir()) == [] and os.path.islink(git.home)
    _nothing_happened(git)


def test_an_a4sx_git_another_account_can_change_is_refused_by_the_write_test(git):
    git.home.mkdir(parents=True)
    os.chmod(git.home, 0o777)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed(f"{git.home} can be changed by another account", amdx.DEPLOY_TEXT_NOTHING)
    assert not git.runs and list(git.home.iterdir()) == []


def test_the_temp_folder_is_private_and_random_each_run(git):
    import re
    git.rc_why = "unpacking it stopped with exit status 2"
    for _ in range(2):
        why, left = amdx._deploy_install_git({"account": ME})
        assert why == "unpacking it stopped with exit status 2" and left is None
    names = [pathlib.Path(d).name for _, d in git.runs]
    assert len(names) == 2 and names[0] != names[1]
    for n in names:   # at least 48 random bits
        assert re.fullmatch(r"\.unpack-[0-9a-f]{12,}", n), n
    assert git.tmp_private == [True, True]


def test_a_temp_folder_that_is_there_already_is_refused_never_reused(git, monkeypatch):
    real = os.urandom
    monkeypatch.setattr(os, "urandom", lambda n: b"\x01" * n if n == 6 else real(n))
    planted = git.home / ".unpack-010101010101"
    planted.mkdir(parents=True)
    (planted / "planted.txt").write_text("x")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("temp exists", amdx.DEPLOY_TEXT_NOTHING)
    assert not git.runs and (planted / "planted.txt").is_file()
    assert not (git.home / amdx.DEPLOY_GIT_VERSION).exists()


def test_an_unpack_whose_bash_exe_is_a_link_is_never_renamed(git, tmp_path):
    elsewhere = tmp_path / "elsewhere.exe"
    elsewhere.write_bytes(b"MZ")
    git.bash_link = str(elsewhere)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("it was unpacked, but bin\\bash.exe isn't in it", amdx.DEPLOY_TEXT_NOTHING)
    assert elsewhere.is_file()
    _nothing_happened(git)
    _no_git_left(git)


# ---- finding D: the self-extractor's post-install chain runs in the job, and is waited for ---------------------------
def test_on_windows_a_refused_job_never_runs_the_package(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}
    monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: calls.append("job") or None)
    proc = FakeProc(seen)
    monkeypatch.setattr(subprocess, "Popen", proc)
    why, ran = amdx._deploy_run_git_unpack(EXE, DIR)
    assert why == ("its package wasn't started: Windows didn't let a4sx start it in a way that a4sx can also stop it "
                   "again") and ran is False
    assert calls == ["job", ("close-desktop", "HDESK")] and proc.killed == 1   # never resumed: nothing of it ran


def test_on_windows_the_post_install_chain_is_waited_for_before_the_folder_counts(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}
    left = [2, 1, 0]
    monkeypatch.setattr(amdx, "_pf_win_job_active", lambda j: calls.append("active") or left.pop(0))
    monkeypatch.setattr(amdx.time, "sleep", lambda s: calls.append("sleep"))
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (None, True)
    assert calls == ["job", "resume", "active", "sleep", "active", "sleep", "active", ("close", "JOB"),
                     ("close-desktop", "HDESK")]


def test_on_windows_a_post_install_chain_past_the_time_limit_is_ended(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}
    clock = [0.0]
    monkeypatch.setattr(amdx, "_pf_win_job_active", lambda j: 1)   # bash of post-install.bat never ends
    monkeypatch.setattr(amdx.time, "monotonic", lambda: clock[0])

    def sleep(s):
        clock[0] += 60
    monkeypatch.setattr(amdx.time, "sleep", sleep)
    proc = FakeProc(seen)
    monkeypatch.setattr(subprocess, "Popen", proc)
    why, ran = amdx._deploy_run_git_unpack(EXE, DIR)
    assert why == "unpacking it took longer than 15 minutes" and ran is True
    assert calls == ["job", "resume", ("terminate", "JOB"), ("close", "JOB"), ("close-desktop", "HDESK")]
    assert proc.killed == 1


def test_the_unpack_docstring_names_the_post_install_chain():
    doc = amdx._deploy_run_git_unpack.__doc__
    assert "post-install.bat" in doc and "starts no other process" not in doc


# ---- the review's pins -------------------------------------------------------------------------------
def test_an_own_copy_from_an_earlier_cell_asks_nothing_fetches_nothing_and_never_says_in_this_run(git, capsys):
    _own_copy(git.win.local)
    git.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    git.win.reg.on("POST", REVOKE, (204, {}))
    git.win.register = {"ok": False, "error": "The task XML is malformed"}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())   # a terminal, no switch
    msg = str(ei.value) + capsys.readouterr().err
    assert not git.asked and not git.runs and "git-fetch" not in git.win.steps
    assert "in this run" not in msg and "Setting up a4sx's own copy" not in msg
    assert amdx.DEPLOY_TEXT_GIT_STAYS.split("{")[0] not in msg
    assert str(ei.value) == f"{PROG}: " + amdx.DEPLOY_TEXT_STEP_FAILED.format(
        step="registering the background task", why="The task XML is malformed", definer="Dana")


def test_the_persons_own_git_installed_later_is_used_from_the_next_start(git, capsys, monkeypatch):
    from tests.test_cli_cell_deploy_windows import _deploy_dir, _server
    own = _own_copy(git.win.local)
    git.win.reg.on("POST", REDEEM, _redeem_ok(deploy={"definer": "Dana"}))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    d = _deploy_dir(_state_dir())
    import json
    assert json.loads((d / "cell.json").read_text())["bash"] == str(own)
    seen = []
    monkeypatch.setattr(amdx, "claude_stream_run", lambda exe, cd, **kw: seen.append(kw["bash_path"]) or 0,
                        raising=False)
    _server(monkeypatch, {"state": "running", "hold": None}, {"state": "running", "hold": None})
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert seen == [str(own)]   # a4sx's own copy while the person has none
    theirs = git.win.local / "Programs" / "Git" / "bin" / "bash.exe"
    theirs.parent.mkdir(parents=True)
    theirs.write_bytes(b"MZ")
    capsys.readouterr()
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert seen == [str(own), str(theirs)]   # the next start: theirs
    out = capsys.readouterr()
    said = out.out + out.err + "".join(p.read_text(errors="replace") for p in d.rglob("*")
                                        if p.is_file() and p.suffix in (".json", ".log", ".txt"))
    assert "removed" not in said and own.is_file()   # a4sx's copy stays, and nothing claims otherwise


@pytest.mark.parametrize("level", ["dest", "bin"])
def test_an_own_copy_through_a_link_is_never_used_even_where_the_owner_check_passes(lad, tmp_path, monkeypatch, level):
    """On Windows a link can pass the owner check (its own ACL): the chain check alone must refuse it."""
    bash = _own_copy(lad)
    p = _levels(bash)[level]
    moved = tmp_path / ("moved-" + level)
    os.rename(p, moved)
    os.symlink(moved, p)
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: True)
    assert amdx._deploy_git_own_bash({"account": ME}) is None


# ---- the review (item 4): a removed leftover, then a failure: "Nothing else was changed" ---------
def test_a_removed_leftover_then_a_failing_unpack_says_so_and_nothing_else_changed(git):
    old = git.home / amdx.DEPLOY_GIT_VERSION
    (old / "x").mkdir(parents=True)
    git.rc_why = "unpacking it stopped with exit status 2"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("unpacking it stopped with exit status 2", amdx.DEPLOY_TEXT_NOTHING)
    assert "Nothing was changed" not in str(ei.value) and not old.exists() and len(git.runs) == 1
    assert REDEEM not in git.win.reg.paths("POST") and "register" not in git.win.steps
    _no_git_scratch()


def test_a_failing_unpack_without_a_removal_still_says_nothing_was_changed(git):
    git.rc_why = "unpacking it stopped with exit status 2"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("unpacking it stopped with exit status 2", amdx.DEPLOY_TEXT_NOTHING)
    assert "removed a copy of its own" not in str(ei.value)
    assert amdx._deploy_git_old == {"removed": None, "left": None}



# ---- review of #2894 (F1, F2): the leftover is renamed aside, then removed; what changed is said -------
def _leftover(g):
    d = g.home / amdx.DEPLOY_GIT_VERSION
    (d / "x").mkdir(parents=True)
    (d / "x" / "stale.txt").write_text("old")
    return d


def _removed(d):
    return (f"a4sx removed a copy of its own in {amdx._deploy_shown(str(d), 200)} that it couldn't use. Nothing else "
            "was changed, and the code was not used.")


@pytest.mark.parametrize("fail", ["exit", "timeout", "no-bash"])
def test_a_removed_leftover_then_any_failure_says_it_was_removed(git, fail):
    d = _leftover(git)
    if fail == "no-bash":
        git.appears = False
        why = "it was unpacked, but bin\\bash.exe isn't in it"
    else:
        why = git.rc_why = ("unpacking it stopped with exit status 2" if fail == "exit"
                            else "unpacking it took longer than 15 minutes")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed(why, _removed(d))
    assert "Nothing was changed" not in str(ei.value) and not d.exists()
    assert not list(git.home.glob(".old-*")) and not list(git.home.glob(".unpack-*"))


def test_a_removed_leftover_then_an_oserror_says_it_was_removed(git, monkeypatch):
    d = _leftover(git)

    def boom(p):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "pf_mkdir_private", boom)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _failed("No space left on device", _removed(d))


def test_a_removed_leftover_then_ctrl_c_says_it_was_removed(git, capsys, monkeypatch):
    d = _leftover(git)

    def interrupted(exe, tmp):
        raise KeyboardInterrupt
    monkeypatch.setattr(amdx, "_deploy_run_git_unpack", interrupted)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert ei.value.code == 130
    err = capsys.readouterr().err
    assert _removed(d) + "\n" in err and f"{PROG}: {_removed(d)}" not in err and "Nothing was changed" not in err
    assert not d.exists() and not list(git.home.glob(".unpack-*"))


def test_ctrl_c_without_a_removal_says_nothing_about_a_removal(git, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "_deploy_run_git_unpack", lambda exe, tmp: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert ei.value.code == 130
    assert "removed a copy" not in capsys.readouterr().err


def test_the_leftover_is_renamed_aside_to_a_random_private_name_before_its_removal(git, monkeypatch):
    d = _leftover(git)
    renames, trees = [], []
    real_rename, real_tree = os.rename, amdx._deploy_rmtree_real
    monkeypatch.setattr(os, "rename", lambda a, b, **kw: (renames.append((str(a), str(b))), real_rename(a, b, **kw))[1])
    monkeypatch.setattr(amdx, "_deploy_rmtree_real", lambda p, root=None: (trees.append(p), real_tree(p, root))[1])
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0
    import re
    old = renames[0][1]
    assert renames[0][0] == str(d) and pathlib.Path(old).parent == git.home
    assert re.fullmatch(r"\.old-[0-9a-f]{12,}", pathlib.Path(old).name)
    assert str(d) not in trees and old in trees   # never removed where it stands
    assert git.unpacked and not (d / "x").exists()


def test_a_renamed_aside_leftover_a4sx_cant_remove_is_said_in_the_existing_words(git, capsys, monkeypatch):
    d = _leftover(git)
    real_tree = amdx._deploy_rmtree_real
    monkeypatch.setattr(amdx, "_deploy_rmtree_real",
                        lambda p, root=None: None if ".old-" in p else real_tree(p, root))
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0   # the final path is clear: set up anew
    olds = list(git.home.glob(".old-*"))
    assert len(olds) == 1 and git.unpacked
    err = capsys.readouterr().err
    assert f"{PROG}: " + amdx.DEPLOY_TEXT_GIT_LEFT.format(path=amdx._deploy_shown(str(olds[0]), 200)) in err
    assert "removed a copy of its own" not in err


def test_a_renamed_aside_leftover_a4sx_cant_remove_then_a_failure(git, monkeypatch):
    d = _leftover(git)
    real_tree = amdx._deploy_rmtree_real
    monkeypatch.setattr(amdx, "_deploy_rmtree_real",
                        lambda p, root=None: None if ".old-" in p else real_tree(p, root))
    git.rc_why = "unpacking it stopped with exit status 2"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    old = list(git.home.glob(".old-*"))[0]
    assert str(ei.value) == _failed("unpacking it stopped with exit status 2", _left(amdx._deploy_shown(str(old), 200)))
    assert "removed a copy of its own" not in str(ei.value) and not d.exists()


def test_the_removal_never_follows_a_link_inside_the_leftover(git, tmp_path):
    """A link inside goes as a link; what it points at stays."""
    d = _leftover(git)
    outside = tmp_path / "outside-data"
    (outside / "sub").mkdir(parents=True)
    (outside / "sub" / "keep.txt").write_text("keep")
    os.symlink(outside, d / "x" / "dirlink")
    os.symlink(outside / "sub" / "keep.txt", d / "filelink")
    git.win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0
    assert (outside / "sub" / "keep.txt").read_text() == "keep" and not (d / "x").exists()


def test_a_leftover_flagged_as_a_reparse_point_is_never_removed(git, monkeypatch):
    """A junction at the version folder (FILE_ATTRIBUTE_REPARSE_POINT): a link, never renamed or removed."""
    d = _leftover(git)
    real = os.lstat

    def lstat(p, *a, **kw):
        st = real(p, *a, **kw)
        if os.path.abspath(p) == str(d):
            return types.SimpleNamespace(st_mode=st.st_mode, st_uid=st.st_uid, st_file_attributes=0x400)
        return st
    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert str(ei.value) == _in_the_way(f"{amdx._deploy_shown(str(d), 200)} is a link or not a folder", d)
    assert (d / "x" / "stale.txt").is_file() and not git.runs


# ---- the review (item 2): a4sx itself (and above) is never to be deleted; deeper levels are -----------
def _top_text(why):
    return amdx.DEPLOY_TEXT_GIT_TOP_LINK.format(why=why, nothing=amdx.DEPLOY_TEXT_NOTHING)


def test_the_top_text():
    assert amdx.DEPLOY_TEXT_GIT_TOP_LINK.format(why="P is a link", nothing=amdx.DEPLOY_TEXT_NOTHING) == (
        "a4sx couldn't set up its own copy of Git for Windows: P is a link, and a4sx keeps that copy only in a real "
        "folder. Nothing was changed, and the code was not used. Install Git for Windows from git-scm.com, then run "
        "the command from the link again.")


@pytest.mark.parametrize("kind", ["link", "file"])
def test_a4sx_itself_a_link_or_not_a_folder_is_never_to_be_deleted(git, tmp_path, kind, capsys):
    top = git.home.parent
    top.mkdir(parents=True, exist_ok=True)
    shutil_move(top, tmp_path / "real-a4sx")
    if kind == "link":
        (tmp_path / "real-a4sx" / "git" / amdx.DEPLOY_GIT_VERSION).mkdir(parents=True)
        os.symlink(tmp_path / "real-a4sx", top)
        why = f"{amdx._deploy_shown(str(top), 200)} is a link"
    else:
        top.write_text("not a folder")
        why = f"{amdx._deploy_shown(str(top), 200)} is not a folder"
    with pytest.raises(SystemExit) as ei:
        amdx._deploy_get_git({"account": ME})
    assert str(ei.value) == _top_text(why)
    assert "Delete" not in str(ei.value) + capsys.readouterr().err and not git.runs


def test_a_link_above_a4sx_is_never_to_be_deleted(git, tmp_path, capsys, monkeypatch):
    """%LOCALAPPDATA% itself a link (above a4sx): a4sx checks its own tree from %LOCALAPPDATA%\\a4sx down, as every
    other part of deploy does, so this is no refusal; and nothing ever says to delete it."""
    monkeypatch.setattr(amdx, "_deploy_git_installed_in_this_run", None)   # set by the success below; restored
    local = git.win.local
    local.mkdir(parents=True, exist_ok=True)
    shutil_move(local, tmp_path / "real-local")
    os.symlink(tmp_path / "real-local", local)
    try:
        path = amdx._deploy_get_git({"account": ME})
    except SystemExit as e:
        path, out = None, str(e)
    else:
        out = ""
    out += capsys.readouterr().err
    assert "Delete" not in out
    assert path == str(git.own)


def test_a4sx_git_a_link_says_delete(git, tmp_path):
    outside = tmp_path / "outside-git"
    outside.mkdir()
    git.home.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(outside, git.home)
    with pytest.raises(SystemExit) as ei:
        amdx._deploy_get_git({"account": ME})
    assert str(ei.value) == amdx.DEPLOY_TEXT_GIT_IN_THE_WAY.format(
        why=f"{amdx._deploy_shown(str(git.home), 200)} is a link or not a folder",
        nothing=amdx.DEPLOY_TEXT_NOTHING, path=amdx._deploy_shown(str(git.home), 200))
    assert "Delete " in str(ei.value)


def test_the_version_folder_a_link_says_delete(git, tmp_path):
    outside = tmp_path / "outside-ver"
    outside.mkdir()
    git.home.mkdir(parents=True)
    d = git.home / amdx.DEPLOY_GIT_VERSION
    os.symlink(outside, d)
    with pytest.raises(SystemExit) as ei:
        amdx._deploy_get_git({"account": ME})
    assert str(ei.value) == amdx.DEPLOY_TEXT_GIT_IN_THE_WAY.format(
        why=f"{amdx._deploy_shown(str(d), 200)} is a link or not a folder",
        nothing=amdx.DEPLOY_TEXT_NOTHING, path=amdx._deploy_shown(str(d), 200))


def shutil_move(a, b):
    import shutil
    shutil.move(str(a), str(b))


# ---- F3: every pinned version below a4sx\git, and finding A's checks at each start ----------------------------------
def test_a_cell_of_an_older_pin_gets_the_persons_own_git_and_its_copy_is_checked_at_each_start(lad):
    old = lad / "a4sx" / "git" / "2.50.0" / "bin" / "bash.exe"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"MZ")
    cell = {"account": ME, "bash": str(old)}
    assert amdx._deploy_cell_bash(cell) == str(old)   # still ours and private
    os.chmod(old.parent, 0o777)
    assert amdx._deploy_cell_bash(cell) is None       # changed since: never handed to Claude Code
    os.chmod(old.parent, 0o755)
    theirs = lad / "Programs" / "Git" / "bin" / "bash.exe"
    theirs.parent.mkdir(parents=True)
    theirs.write_bytes(b"MZ")
    assert amdx._deploy_cell_bash(cell) == str(theirs)   # the person's own Git, from this start on
    other = {"account": ME, "bash": "C:\\Somewhere\\Git\\bin\\bash.exe"}
    assert amdx._deploy_cell_bash(other) == other["bash"]   # the person's own, recorded at deploy: as it is
    assert amdx._deploy_cell_bash({"account": ME, "bash": ""}) is None


def test_a_recorded_own_copy_that_is_gone_is_never_handed_on(lad):
    gone = lad / "a4sx" / "git" / amdx.DEPLOY_GIT_VERSION / "bin" / "bash.exe"
    assert amdx._deploy_cell_bash({"account": ME, "bash": str(gone)}) is None


# ---- F4: a count Windows doesn't give is never 0 -------------------------------------------------------------------
def test_on_windows_an_unknown_process_count_is_waited_out_and_never_renamed(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}
    clock = [0.0]
    monkeypatch.setattr(amdx, "_pf_win_job_active", lambda j: None)
    monkeypatch.setattr(amdx.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(amdx.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + 60))
    proc = FakeProc(seen)
    monkeypatch.setattr(subprocess, "Popen", proc)
    why, ran = amdx._deploy_run_git_unpack(EXE, DIR)
    assert why == "Windows did not report whether unpacking had finished within 15 minutes" and ran is True
    assert calls == ["job", "resume", ("terminate", "JOB"), ("close", "JOB"), ("close-desktop", "HDESK")]


# ---- F5: bash.exe must be a regular file, not a folder and not a reparse point (the owner check forced to pass) -----
def test_an_own_bash_exe_that_is_a_folder_is_never_used(lad, monkeypatch):
    bash = _own_copy(lad)
    bash.unlink()
    bash.mkdir(mode=0o755)
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: True)
    assert amdx._deploy_git_own_bash({"account": ME}) is None


def test_an_own_bash_exe_flagged_as_a_reparse_point_is_never_used(lad, monkeypatch):
    bash = _own_copy(lad)
    real = os.lstat

    def lstat(p, *a, **kw):
        st = real(p, *a, **kw)
        if os.path.abspath(p) == str(bash):
            return types.SimpleNamespace(st_mode=st.st_mode, st_uid=st.st_uid, st_file_attributes=0x400)
        return st
    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: True)
    assert amdx._deploy_git_own_bash({"account": ME}) is None
    monkeypatch.setattr(os, "lstat", real)
    assert amdx._deploy_git_own_bash({"account": ME}) == str(bash)   # the same file without the flag: used



# ---- the review: no "unfinished" in any of these texts; one "a4sx:" per stderr line ------------------
def test_no_text_of_this_feature_says_unfinished():
    for n in dir(amdx):
        if n.startswith(("DEPLOY_TEXT_GIT", "DEPLOY_GIT_WHY")) or n in ("DEPLOY_TEXT_NOTHING_BUT_GIT",
                                                                         "DEPLOY_TEXT_STEP_FAILED_GIT"):
            assert "unfinished" not in str(getattr(amdx, n)), n
    doc = (pathlib.Path(amdx.__file__).parent.parent / "docs" / "mesh-cli.md").read_text(encoding="utf-8")
    i = doc.index("Git for Windows (when you have none, a4sx asks whether")
    assert "unfinished" not in doc[i:i + 1500]


def _lines(err):
    return [ln for ln in err.splitlines() if ln]


@pytest.mark.parametrize("case", ["success", "old-left-success", "ctrl-c", "stays-non-text"])
def test_no_stderr_line_starts_with_a_doubled_prefix(git, capsys, monkeypatch, case):
    if case in ("old-left-success", "ctrl-c"):
        _leftover(git)
    if case == "old-left-success":
        real_tree = amdx._deploy_rmtree_real
        monkeypatch.setattr(amdx, "_deploy_rmtree_real",
                            lambda p, root=None: None if ".old-" in p else real_tree(p, root))
    if case == "ctrl-c":
        monkeypatch.setattr(amdx, "_deploy_run_git_unpack", lambda e, t: (_ for _ in ()).throw(KeyboardInterrupt))
        with pytest.raises(SystemExit) as ei:
            amdx.cmd_cell_deploy(_ns(install_git=True))
        assert ei.value.code == 130
    elif case == "stays-non-text":
        monkeypatch.setattr(amdx, "_deploy_git_installed_in_this_run", {"version": "2.56.1", "account": "PC\\a"})
        assert amdx._deploy_git_stays(3) == 3
    else:
        git.win.reg.on("POST", REDEEM, _redeem_ok())
        assert amdx.cmd_cell_deploy(_ns(install_git=True)) == 0
    lines = _lines(capsys.readouterr().err)
    assert lines and not [ln for ln in lines if ln.startswith(f"{PROG}: {PROG}")], lines
    if case == "success":
        assert _installed_text() in lines
    if case == "old-left-success":
        old = list(git.home.glob(".old-*"))[0]
        assert f"{PROG}: A copy of Git for Windows that a4sx couldn't use is left in {old}; you can delete that " \
               "folder." in lines



# ---- delta review (N1 and two test gaps) ----------------------------------------------------------------
def test_ctrl_c_during_the_removal_of_the_renamed_aside_copy_names_it(git, capsys, monkeypatch):
    d = _leftover(git)
    real_tree = amdx._deploy_rmtree_real

    def interrupted(p, root=None):
        if ".old-" in p:
            raise KeyboardInterrupt
        return real_tree(p, root)
    monkeypatch.setattr(amdx, "_deploy_rmtree_real", interrupted)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert ei.value.code == 130
    old = list(git.home.glob(".old-*"))
    assert len(old) == 1 and not d.exists() and not git.runs
    lines = _lines(capsys.readouterr().err)
    assert (f"{PROG}: A copy of Git for Windows that a4sx couldn't use is left in "
            f"{amdx._deploy_shown(str(old[0]), 200)}; you can delete that folder. Nothing else was changed, and the "
            "code was not used.") in lines
    assert not any("removed a copy" in ln or "Nothing was changed" in ln for ln in lines)


def test_a_link_planted_at_a4sx_git_during_the_download_is_refused_after_it(git, tmp_path):
    outside = tmp_path / "planted"
    outside.mkdir()

    def plant():
        git.home.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(outside, git.home)
    git.during_fetch = plant
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    assert "git-fetch" in git.win.steps and not git.runs
    assert str(ei.value) == _in_the_way(f"{amdx._deploy_shown(str(git.home), 200)} is a link or not a folder",
                                        git.home)
    assert list(outside.iterdir()) == []


def test_a_recorded_bash_path_of_another_shape_below_a4sx_git_is_never_handed_on(lad):
    _own_copy(lad)   # a valid copy of this version is there
    ver = lad / "a4sx" / "git" / amdx.DEPLOY_GIT_VERSION
    other = ver / "usr" / "bin" / "bash.exe"
    other.parent.mkdir(parents=True)
    other.write_bytes(b"MZ")
    for rec in (other, ver / "bash.exe", lad / "a4sx" / "git" / "bash.exe"):
        assert amdx._deploy_cell_bash({"account": ME, "bash": str(rec)}) is None, rec
    assert amdx._deploy_cell_bash({"account": ME, "bash": str(ver / "bin" / "bash.exe")}) == str(ver / "bin" /
                                                                                                   "bash.exe")


# ---- the review's VM run: the package on a desktop of its own, closed on every way out --------------
def test_the_unpack_runs_on_a_random_desktop_of_its_own(monkeypatch):
    import re
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    for _ in range(2):
        assert amdx._deploy_run_git_unpack(EXE, DIR) == (None, True)
    names = [c[1] for c in calls.desk if c[0] == "create"]
    assert len(names) == 2 and names[0] != names[1]
    for n in names:
        assert re.fullmatch(r"a4sx-git-[0-9a-f]{16}", n), n
    spawns = [c[1] for c in calls.desk if c[0] == "spawn"]
    assert spawns == [f"WinSta0\\{n}" for n in names]   # lpDesktop: that desktop in the person's window station
    assert seen["kw"]["creationflags"] == amdx.PF_WIN_CREATE_SUSPENDED   # still suspended, job, then resume


class _Interrupting(FakeProc):
    def wait(self, timeout=None):
        raise KeyboardInterrupt


@pytest.mark.parametrize("way", ["success", "unpack-failure", "timeout", "job-refused", "resume-failure", "oserror",
                                 "ctrl-c"])
def test_the_desktop_is_closed_on_every_way_out(monkeypatch, way):
    import subprocess
    calls, seen = _windows_job(monkeypatch, resume=0xC0000022 if way == "resume-failure" else 0), {}
    if way == "job-refused":
        monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: calls.append("job") or None)
    if way == "oserror":
        def refused(cmd, env, flags, desk=None):
            calls.desk.append(("spawn", desk))
            raise OSError(5, "Access is denied")
        monkeypatch.setattr(amdx, "_pf_win_create_process", refused)
    proc = {"unpack-failure": FakeProc(seen, rc=2), "timeout": FakeProc(seen, slow=True),
            "ctrl-c": _Interrupting(seen)}.get(way, FakeProc(seen))
    monkeypatch.setattr(subprocess, "Popen", proc)
    if way == "ctrl-c":
        with pytest.raises(KeyboardInterrupt):
            amdx._deploy_run_git_unpack(EXE, DIR)
    else:
        amdx._deploy_run_git_unpack(EXE, DIR)
    assert [c for c in calls.desk if c[0] == "close-desktop"] == [("close-desktop", "HDESK")]
    assert calls[-1] == ("close-desktop", "HDESK")   # last: after the job is closed


def test_a_refused_desktop_runs_the_package_on_the_persons_desktop_and_says_nothing(monkeypatch, capsys):
    import subprocess
    calls, seen = _windows_job(monkeypatch, desktop=None), {}
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (None, True)
    assert [c[0] for c in calls.desk] == ["station", "create", "spawn"] and calls.desk[2] == ("spawn", None)
    assert calls == ["job", "resume", ("close", "JOB")]   # no desktop to close
    out = capsys.readouterr()
    assert out.out == "" and out.err == ""


class _FakeFn:
    """A ctypes function stand-in: settable restype/argtypes, records its calls, answers with `fn`."""

    def __init__(self, fn):
        self.fn, self.calls = fn, []

    def __call__(self, *a):
        self.calls.append(a)
        return self.fn(*a)


def test_the_desktop_is_made_with_the_least_access_and_no_inheritable_handle(monkeypatch):
    import ctypes
    create = _FakeFn(lambda *a: 77)
    close = _FakeFn(lambda h: 1)
    dll = types.SimpleNamespace(CreateDesktopW=create, CloseDesktop=close)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: dll, raising=False)
    assert amdx._pf_win_desktop_create("a4sx-git-00") == 77
    name, device, devmode, flags, access, lpsa = create.calls[0]
    assert (name, device, devmode, flags, lpsa) == ("a4sx-git-00", None, None, 0, None)   # lpsa NULL: no inherit
    assert access == amdx.PF_WIN_DESKTOP_ACCESS == 0x0087   # READ/WRITEOBJECTS, CREATEWINDOW, CREATEMENU only
    for bit in (0x0008, 0x0010, 0x0020, 0x0040, 0x0100, 0x00010000, 0x00040000, 0x00080000):
        assert not access & bit   # no HOOKCONTROL, JOURNAL*, ENUMERATE, SWITCHDESKTOP, DELETE, WRITE_DAC, WRITE_OWNER
    amdx._pf_win_desktop_close(77)
    assert close.calls == [(77,)]
    create.fn = lambda *a: None   # refused
    assert amdx._pf_win_desktop_create("a4sx-git-01") is None


def test_the_process_is_created_suspended_on_the_given_desktop_with_nothing_inherited(monkeypatch):
    import ctypes
    seen = {}

    def create_process(app, line, pa, ta, inherit, flags, env, cwd, psi, ppi):
        si, pi = psi._obj, ppi._obj
        seen.update(app=app, line=line.value, inherit=inherit, flags=flags, desktop=si.lpDesktop, cb=si.cb,
                    env=env[:])
        pi.hProcess, pi.hThread = 11, 12
        return 1
    k32 = types.SimpleNamespace(CreateProcessW=_FakeFn(create_process), CloseHandle=_FakeFn(lambda h: 1),
                                TerminateProcess=_FakeFn(lambda h, c: 1), WaitForSingleObject=_FakeFn(lambda h, m: 0),
                                GetExitCodeProcess=_FakeFn(lambda h, p: 1))
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: k32, raising=False)
    p = amdx._pf_win_create_process('"C:\\p.exe" -o"C:\\d" -y', {"A": "1"}, amdx.PF_WIN_CREATE_SUSPENDED,
                                    "WinSta0\\a4sx-git-0123")
    assert seen["desktop"] == "WinSta0\\a4sx-git-0123" and seen["inherit"] is False and seen["app"] is None
    assert seen["flags"] == amdx.PF_WIN_CREATE_SUSPENDED | 0x00000400 and seen["line"] == '"C:\\p.exe" -o"C:\\d" -y'
    assert seen["env"].startswith("A=1\0\0")   # exactly the env block (_deploy_env_block)
    assert p._handle == 11
    p.close()
    assert k32.CloseHandle.calls == [(12,), (11,)] and p._handle is None
    seen.clear()
    amdx._pf_win_create_process("x", {}, 0, None)
    assert seen["desktop"] is None   # no desktop of its own: lpDesktop unset


@pytest.mark.parametrize("rc,shown", [(4294967295, "0xFFFFFFFF"), (0xC0000005, "0xC0000005"),
                                      (0x7FFFFFFF, "2147483647"), (2, "2")])
def test_an_exit_status_above_0x7fffffff_is_shown_in_hex(monkeypatch, rc, shown):
    import subprocess
    _windows_job(monkeypatch)
    monkeypatch.setattr(subprocess, "Popen", FakeProc({}, rc=rc))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (f"unpacking it stopped with exit status {shown}", True)



# ---- delta review (G1, G3, G4, G6) ----------------------------------------------------------------------
def test_the_desktop_is_named_in_the_real_window_station(monkeypatch):
    import subprocess
    calls, seen = _windows_job(monkeypatch, station="Service-0x0-3e7$"), {}
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (None, True)
    name = [c[1] for c in calls.desk if c[0] == "create"][0]
    assert ("spawn", f"Service-0x0-3e7$\\{name}") in calls.desk


def test_an_unreadable_window_station_means_no_desktop_of_its_own(monkeypatch, capsys):
    import subprocess
    calls, seen = _windows_job(monkeypatch, station=None), {}
    monkeypatch.setattr(subprocess, "Popen", FakeProc(seen))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (None, True)
    assert [c[0] for c in calls.desk] == ["station", "spawn"] and ("spawn", None) in calls.desk   # never created
    assert ("close-desktop", "HDESK") not in calls and capsys.readouterr().err == ""


def test_the_window_station_name_is_read_from_windows(monkeypatch):
    import ctypes
    got = {}

    def info(h, index, buf, size, needed):
        got.update(h=h, index=index)
        buf.value = "WinSta-ssh"
        return 1
    u32 = types.SimpleNamespace(GetProcessWindowStation=_FakeFn(lambda: 42), GetUserObjectInformationW=_FakeFn(info))
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: u32, raising=False)
    assert amdx._pf_win_station_name() == "WinSta-ssh" and got == {"h": 42, "index": 2}   # UOI_NAME
    u32.GetUserObjectInformationW.fn = lambda *a: 0
    assert amdx._pf_win_station_name() is None
    u32.GetProcessWindowStation.fn = lambda: None
    assert amdx._pf_win_station_name() is None


@pytest.mark.parametrize("where", ["job", "resume"])
def test_an_interrupt_before_the_resume_leaves_no_suspended_process(monkeypatch, where):
    import subprocess
    calls, seen = _windows_job(monkeypatch), {}

    def boom(p):
        raise KeyboardInterrupt
    if where == "job":
        monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", boom)
    else:
        monkeypatch.setattr(amdx, "_pf_win_resume", boom)
    proc = FakeProc(seen)
    monkeypatch.setattr(subprocess, "Popen", proc)
    with pytest.raises(KeyboardInterrupt):
        amdx._deploy_run_git_unpack(EXE, DIR)
    assert proc.killed == 1 and proc.closed == 1   # ended, its handles closed
    assert ("close", "JOB") in calls if where == "resume" else ("close", "JOB") not in calls
    assert calls[-1] == ("close-desktop", "HDESK")


@pytest.mark.parametrize("way", ["success", "unpack-failure", "timeout", "job-refused", "resume-failure", "ctrl-c"])
def test_the_process_handles_are_closed_on_every_way_out(monkeypatch, way):
    import subprocess
    calls, seen = _windows_job(monkeypatch, resume=0xC0000022 if way == "resume-failure" else 0), {}
    if way == "job-refused":
        monkeypatch.setattr(amdx, "_pf_win_kill_on_close_job", lambda p: None)
    proc = {"unpack-failure": FakeProc(seen, rc=2), "timeout": FakeProc(seen, slow=True),
            "ctrl-c": _Interrupting(seen)}.get(way, FakeProc(seen))
    monkeypatch.setattr(subprocess, "Popen", proc)
    if way == "ctrl-c":
        with pytest.raises(KeyboardInterrupt):
            amdx._deploy_run_git_unpack(EXE, DIR)
    else:
        amdx._deploy_run_git_unpack(EXE, DIR)
    assert proc.closed == 1


@pytest.mark.parametrize("rc,shown", [(-9, "-9"), (-15, "-15")])
def test_a_negative_exit_status_stays_decimal(monkeypatch, rc, shown):
    import subprocess
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(subprocess, "Popen", FakeProc({}, rc=rc))
    assert amdx._deploy_run_git_unpack(EXE, DIR) == (f"unpacking it stopped with exit status {shown}", True)


# ---- the review (review G5): the unreadable sign-in after a Git setup says Git stays, before the report
def _unreadable(g, mp):
    g.win.reg.on("POST", PREVIEW, _preamble())
    g.win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))

    def signin(d, cell, say=True, why=None):
        why.append(("token_length_unexpected", 120))
        return False
    mp.setattr(amdx, "_deploy_signin", signin)


@pytest.mark.parametrize("installed", [True, False], ids=["git-installed", "git-there"])
def test_the_unreadable_sign_in_after_a_git_setup_says_git_stays_before_the_report(git, capsys, monkeypatch,
                                                                                  installed):
    git.present = not installed
    _unreadable(git, monkeypatch)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(install_git=True))
    msg = str(ei.value)
    approved = amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE_C.format(definer="Dana", reason="token_length_unexpected",
                                                           length=120)
    head, report = approved.split(amdx.DEPLOY_SIGNIN_REPORT_PART)
    assert report == "token_length_unexpected 120."
    if installed:
        assert _git_stays() in msg and "already reserved for you" in msg
        assert len(git.runs) == 1 and msg.count("stays for its cells") == 1
    else:
        assert "already reserved for you" in msg and "Git for Windows" not in msg and not git.runs
    assert REDEEM not in git.win.reg.paths("POST") and "register" not in git.win.steps


@pytest.mark.parametrize("flag", [{"version": "2.56.1", "account": "PC\\a"}, None])
def test_both_unreadable_texts_get_the_git_sentence_before_the_report_only_with_the_run_flag(monkeypatch, flag):
    monkeypatch.setattr(amdx, "_deploy_git_installed_in_this_run", flag)
    said = amdx.DEPLOY_TEXT_GIT_STAYS.format(version="2.56.1", account="PC\\a")
    for t in (amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE.format(reason="r", length=1),
              amdx.DEPLOY_TEXT_SIGNIN_UNREADABLE_C.format(definer="D", reason="r", length=1)):
        out = amdx._deploy_git_stays_text(t)
        head, report = t.split(amdx.DEPLOY_SIGNIN_REPORT_PART)
        if flag:
            assert out == f"{head} {said} If you report this, include: r 1."
            assert amdx._deploy_git_stays_text(out) == out   # once
            assert amdx._deploy_git_stays(f"{PROG}: {t}") == f"{PROG}: {out}"   # the same through the exit path
        else:
            assert out == t and said not in out


def test_deploy_exit_no_double_prefix_2900():
    with pytest.raises(SystemExit) as ei:
        amdx._deploy_exit("a4sx couldn't do the thing.")
    assert str(ei.value) == "a4sx couldn't do the thing."
    with pytest.raises(SystemExit) as ei2:
        amdx._deploy_exit("Something else went wrong.")
    assert str(ei2.value) == f"{PROG}: Something else went wrong."
