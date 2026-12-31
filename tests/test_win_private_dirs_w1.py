"""W1: since Python 3.12.4 os.mkdir(path, 0o700) on Windows writes a protected
DACL (OWNER RIGHTS, SYSTEM, Administrators: full control). a4sx's private-dir check refused that, so a dir the proxy
made at its start (state, sessions, cc-socks) or the island dir (a4sx-mesh\\<island>\\m) made every later launch of
every cell refuse ("other accounts can change it: Owner rights").

1. Every os.mkdir / os.makedirs WITH A MODE in the CLI and the proxy runs only where Windows never goes; on Windows
   private dirs are made by pf_mkdir_private / pf_makedirs_private (a walk over both files' source, below).
2. The check: an OWNER RIGHTS ACE is the owner's own access, private only when that owner is you or SYSTEM; with
   any other owner (Administrators, another user, a group) it is refused. Nothing else is widened.
3. The words: OWNER RIGHTS is named for what it is, never "other accounts can change it", with the one fix command.
"""
from __future__ import annotations

import ast
import pathlib

import pytest

from tests.test_windows_native import amdx, ipc, win  # noqa: F401  (the Windows stand-in fixture)

ROOT = pathlib.Path(__file__).resolve().parents[1]
ME = "S-1-5-21-1111111111-2222222222-3333333333-1001"
OTHER = "S-1-5-21-1111111111-2222222222-3333333333-1002"
SYSTEM, ADMINS, OWNER_RIGHTS, USERS = "S-1-5-18", "S-1-5-32-544", "S-1-3-4", "S-1-5-32-545"
FULL = 0x1F01FF
READ = 0x120089

#: reviewed: these functions run only on POSIX (each says so; the caller takes another path on Windows)
POSIX_ONLY = {
    ("cli/amdx.py", "_ipc_link_ahead"),     # "POSIX only (Windows: see the caller)"
    ("cli/amdx.py", "_grok_worker_systemd_dir"),  # Linux systemd --user only (caller exits non-Linux before calling)
}
#: the helpers that are the mkdir themselves (their Windows branch is pf_mkdir_private / CreateDirectoryW)
HELPERS = {"pf_makedirs_private", "pf_mkdir_private", "_a4sx_makedirs"}


def _is_pf_win(node) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "pf_win"


def _guarded(call, parents, fn) -> bool:
    """The call is in the body of `if not pf_win():`, the else of `if pf_win():`, or after an earlier
    `if pf_win(): … return/raise` in its function."""
    child, p = call, parents.get(call)
    while p is not None and p is not fn:
        if isinstance(p, ast.If):
            neg = isinstance(p.test, ast.UnaryOp) and isinstance(p.test.op, ast.Not) and _is_pf_win(p.test.operand)
            if (neg and child in p.body) or (_is_pf_win(p.test) and child in p.orelse):
                return True
        child, p = p, parents.get(p)
    for stmt in ast.walk(fn):
        if (isinstance(stmt, ast.If) and _is_pf_win(stmt.test) and stmt.lineno < call.lineno and stmt.body
                and isinstance(stmt.body[-1], (ast.Return, ast.Raise))):
            return True
    return False


def test_every_mkdir_with_a_mode_stays_off_windows():
    found, bad = [], []
    for rel in ("cli/amdx.py", "cli/ipc_proxy.py"):
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
        parents = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
        for n in ast.walk(tree):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("mkdir", "makedirs")
                    and isinstance(n.func.value, ast.Name) and n.func.value.id in ("os", "_pf_os")):
                continue
            if not (len(n.args) >= 2 or any(k.arg == "mode" for k in n.keywords)):
                continue                       # no mode: the parent's (private) ACL is inherited, as before 3.12.4
            fn, p = None, parents.get(n)
            while p is not None:
                if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn = p
                    break
                p = parents.get(p)
            name = fn.name if fn else "<module>"
            found.append((rel, n.lineno, name))
            if name in HELPERS or (rel, name) in POSIX_ONLY or (fn is not None and _guarded(n, parents, fn)):
                continue
            bad.append(f"{rel}:{n.lineno} in {name}()")
    assert len(found) >= 10                   # the walk sees the sites (a parser change would hide them)
    assert bad == [], ("an os.mkdir/os.makedirs with a mode can run on Windows: there Python 3.12.4+ gives it an "
                       "OWNER RIGHTS + Administrators ACL that a4sx refuses; use pf_makedirs_private / "
                       "pf_mkdir_private", bad)


@pytest.mark.parametrize("mod", ["amdx", "ipc"])
@pytest.mark.parametrize("owner,ok", [(ME, True), (SYSTEM, True), (ADMINS, False), (OTHER, False), (USERS, False)])
def test_owner_rights_is_private_only_for_your_own_or_systems_dir(win, monkeypatch, mod, owner, ok):
    m = amdx if mod == "amdx" else ipc
    monkeypatch.setattr(m, "pf_uid", lambda: ME)
    monkeypatch.setattr(m, "_pf_win_admin_member", lambda sid: False)
    # exactly what Python 3.12.4+ writes for os.mkdir(path, 0o700)
    aces = [(0, 0x03, FULL, OWNER_RIGHTS), (0, 0x03, FULL, SYSTEM), (0, 0x03, FULL, ADMINS)]
    if owner == USERS:   # a group owning it: never trusted as an owner either
        assert m.pf_acl_private(owner, aces) is False
        return
    assert m.pf_acl_private(owner, aces) is ok
    assert m.pf_acl_private(owner, aces, write_only=True) is ok


@pytest.mark.parametrize("mod", ["amdx", "ipc"])
def test_nothing_else_is_widened(win, monkeypatch, mod):
    m = amdx if mod == "amdx" else ipc
    monkeypatch.setattr(m, "pf_uid", lambda: ME)
    monkeypatch.setattr(m, "_pf_win_admin_member", lambda sid: False)
    base = [(0, 0x03, FULL, OWNER_RIGHTS), (0, 0x03, FULL, SYSTEM)]
    assert m.pf_acl_private(ME, base) is True
    assert m.pf_acl_private(ME, base + [(0, 0x03, READ, USERS)]) is False                  # another account reads
    assert m.pf_acl_private(ME, base + [(0, 0x03, READ, USERS)], write_only=True) is True  # (as before: reads only)
    assert m.pf_acl_private(ME, base + [(0, 0x03, FULL, OTHER)], write_only=True) is False
    assert m.pf_acl_private(ME, base + [(5, 0x03, FULL, OTHER)]) is False                  # an object ACE: never
    assert m.pf_acl_private(ME, None) is False                                              # a NULL DACL
    assert m.pf_acl_private(OTHER, base) is False                                           # a foreign owner


def test_the_words_name_owner_rights_and_keep_the_one_fix(win, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "pf_uid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_win_admin_member", lambda sid: False)
    aces = [(0, 0x03, FULL, OWNER_RIGHTS), (0, 0x03, FULL, SYSTEM), (0, 0x03, FULL, ADMINS)]
    # your own dir with OWNER RIGHTS: private, no refusal at all
    assert amdx._pf_win_writers((ME, aces)) == [] and amdx._pf_win_hard_refusal(str(tmp_path), (ME, aces)) is None
    # owned by Administrators: refused for what it is (its owner), never "other accounts can change it"
    text = amdx._pf_win_hard_refusal(str(tmp_path), (ADMINS, aces))
    assert text and "it belongs to" in text and "Administrators" in text and "other accounts can change it" not in text
    assert "doctor --fix-permissions" in text
    # the up-front tree check (an Administrators owner passes its owner test): OWNER RIGHTS named as the owner's access
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p: (ADMINS, aces))
    words, acl, admin, others = amdx._a4sx_entry_problem(str(tmp_path), None, True)
    assert "OWNER RIGHTS" in words and "its owner" in words and "Administrators" in words
    assert "other accounts" not in words and others is True
    # your dir with OWNER RIGHTS next to a real other account: that account is still named as one, OWNER RIGHTS not
    mixed = (ME, aces + [(0, 0x03, FULL, OTHER)])
    text = amdx._pf_win_hard_refusal(str(tmp_path), mixed)
    assert "other accounts can change it" in text and "doctor --fix-permissions" in text
    assert amdx._pf_win_writers(mixed) == [f"{amdx._pf_win_label(OTHER)} (full control)"] or \
        all("OWNER RIGHTS" not in w for w in amdx._pf_win_writers(mixed))


def test_the_named_refusal_follows_the_same_rule(win, monkeypatch, tmp_path):
    """_pf_win_acl_problem (the refusal that names the account, e.g. for VS Code's settings) decides as pf_acl_private."""
    monkeypatch.setattr(amdx, "pf_uid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_win_admin_member", lambda sid: False)
    aces = [(0, 0x03, FULL, OWNER_RIGHTS), (0, 0x03, FULL, SYSTEM), (0, 0x03, FULL, ADMINS)]
    for owner, problem in ((ME, False), (SYSTEM, False), (ADMINS, True)):
        monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p, _o=owner: (_o, aces))
        sid, words, is_owner = amdx._pf_win_acl_problem(str(tmp_path), write_only=True)
        assert (sid is not None) is problem, owner
        assert amdx.pf_acl_private(owner, aces, write_only=True) is (not problem)
        if problem:
            assert "OWNER RIGHTS" in words and "other accounts" not in words
