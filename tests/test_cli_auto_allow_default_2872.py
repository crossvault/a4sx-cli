"""#2872 piece 2: a --mesh / --cell start of a Claude Code cell that STARTS in the bypass class takes the mesh's
routed messages without the per-message hold, by default. "Ask first" is the opt-in (flag, cell `off`, host `false`).

- the matrix: bypass vs prompting x flag x cell x host x headless x user hold x agent host / hold-for-approval, for
  both values of each owner switch (H6, H7): the choice and its source, what the settings layer writes
  (crossSessionInbound, the write-ask hook H8), the launch mode reported (§26.7 auto_allow_ipc), the hint;
- the holds that stay (H1-H5) and the refusals of an explicit auto-allow, which the default never trips;
- the one-time notice (once per host, a private marker written atomically), the start lines, the texts' variants;
- trust_remote_bypass retired (H9): the proxy ignores it with one config_ignored event (only `ipc_proxy run --config`
  ever read it: a4sx launch never did, so there is no start line, review of #2891 F1);
- bypass detection reads Claude Code's options only (review of #2891 F2).
Every value is synthetic.
"""
from __future__ import annotations

import io
import json
import os
import stat
import sys
import types

import pytest

from tests.test_cli_mesh_registry import amdx  # noqa: F401
from tests.test_ipc_proxy_poc import FakePeer, aid_of, fake_sock, nodes, root, wait_for  # noqa: F401

CELL = {"instance_id": "ins_" + "7" * 32, "name": "reviewer"}
MESH = {"mesh_id": "msh_" + "A" * 20, "mesh_name": "review-ring", "tier": "reduced", "cell": CELL}
BYPASS = ["--dangerously-skip-permissions"]
WRITE_TOOLS = "Write|Edit|MultiEdit|NotebookEdit"


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A temp HOME, state dir and Claude config dir, a project folder as cwd, no managed settings."""
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    proj = tmp_path / "proj"
    proj.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("XDG_STATE_HOME", str(h / "state"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(h / ".claude"))
    managed_dir = tmp_path / "managed"
    managed = managed_dir / "managed-settings.json"
    monkeypatch.setattr(amdx, "_mesh_managed_settings_dirs", lambda: [str(managed_dir)])
    monkeypatch.chdir(proj)
    return types.SimpleNamespace(home=h, proj=proj, managed=managed, managed_dir=managed_dir,
                                 user=h / ".claude" / "settings.json")


def _a(flag=None, held=None):
    return types.SimpleNamespace(auto_allow_ipc_messages=flag == "on", no_auto_allow_ipc_messages=flag == "off",
                                 mesh_cell=dict(CELL), agent_host_fd=7 if held == "agent_host" else None,
                                 hold_for_approval=held == "hold_for_approval")


def _cfg(hst):
    return {} if hst is None else {"ipc": {"auto_allow_messages": hst == "on"}}


def _pre(a, cfg, harness="claude-code", mesh=MESH):
    choice = amdx._ipc_auto_allow_choice(a, cfg)
    return {"auto_allow": amdx._ipc_auto_allow_source(a, cfg, choice), "auto_allow_choice": choice,
            "harness": harness, "mesh": dict(mesh) if mesh is not None else None, "cfg": cfg}


def _layer(tmp_path, **kw) -> dict:
    ov = tmp_path / "ov"
    ov.mkdir(exist_ok=True)
    return json.loads(open(amdx._ipc_settings(str(ov), "alice", "isl-abc123", 1, "s", False, **kw)).read())


def _start(tmp_path, pre, args, held, headless, cfg):
    """The launch's own wiring (_ipc_launch_locked): the effective auto-allow, the layer hold, the settings layer, the
    launch mode and the hint, for a Claude Code cell."""
    aa = amdx._ipc_auto_allow_effective(pre, args, held, headless)
    layer_hold = bool(headless and not aa and not held)
    s = _layer(tmp_path, cwd=str(tmp_path / "proj"), mesh=pre["mesh"], cfg=cfg, auto_allow_messages=bool(aa),
               host_held=held, headless=layer_hold)
    mode = amdx._ipc_launch_mode(args, aa, held, pre["harness"])
    hint = amdx._ipc_launch_hint_detail(args, aa, held, layer_hold=layer_hold, harness=pre["harness"])
    hooks = [e["matcher"] for e in (s.get("hooks") or {}).get("PreToolUse", [])]
    return aa, layer_hold, s.get("crossSessionInbound"), WRITE_TOOLS in hooks, mode, hint


# ---- 1. the matrix ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("h7", [True, False])
@pytest.mark.parametrize("h6", [True, False])
@pytest.mark.parametrize("held", [None, "agent_host", "hold_for_approval"])
@pytest.mark.parametrize("uhold", [False, True])
@pytest.mark.parametrize("headless", [False, True])
@pytest.mark.parametrize("hst", ["on", "off", None])
@pytest.mark.parametrize("cell", ["on", "off", None])
@pytest.mark.parametrize("flag", ["on", "off", None])
@pytest.mark.parametrize("perm", ["bypass", "prompting"])
def test_the_matrix(home, tmp_path, monkeypatch, perm, flag, cell, hst, headless, uhold, held, h6, h7):
    monkeypatch.setattr(amdx, "AUTO_ALLOW_DEFAULT_HEADLESS", h7)
    monkeypatch.setattr(amdx, "AUTO_ALLOW_DEFAULT_YIELDS_TO_USER_HOLD", h6)
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: {"on": True, "off": False}.get(cell))
    if uhold:
        home.user.write_text(json.dumps({"crossSessionInbound": "hold"}))
    args = BYPASS if perm == "bypass" else []
    a, cfg = _a(flag, held), _cfg(hst)
    pre = _pre(a, cfg)
    # the explicit choice: piece 1's precedence, unchanged
    if flag:
        want = (flag == "on", "flag")
    elif cell == "off" or (cell == "on" and held is None):
        want = (cell == "on", "cell")
    elif hst:
        want = (hst == "on", "config")
    else:
        want = (False, "default")
    assert pre["auto_allow_choice"] == want
    assert bool(pre["auto_allow"]) is want[0]   # the default never counts as the explicit opt-in (H1-H3 refusals)
    default = (want[1] == "default" and held is None and perm == "bypass" and (h7 or not headless)
               and not (uhold and h6))
    aa, layer_hold, inbound, hook, mode, hint = _start(tmp_path, pre, args, held is not None, headless, cfg)
    assert pre["auto_allow_default"] is default
    eff = want[0] or default
    assert bool(aa) is eff
    assert layer_hold is bool(headless and not eff and held is None)
    # the settings layer: accept for the effective auto-allow or a held start; hold for a4sx's headless hold
    assert inbound == ("accept" if eff or held else "hold" if layer_hold else None)
    # CLI 1.0.3: write-ask hook is off by default (only installed when ipc.auto_allow_writes_outside_cwd is explicitly False)
    assert hook is False
    # §26.7 by effect: auto_allow_ipc for the effective accept or a user-level accept (none here)
    assert mode == {"permission_bypass": perm == "bypass", "auto_allow_ipc": eff}
    if eff and not want[0]:
        assert hint == ("accept", "default")
    elif eff:
        assert hint == ("accept", "auto_allow")


# ---- 2. the holds that stay ------------------------------------------------------------------------------------------
def test_h5_a_repos_or_the_organizations_hold_stays(home, tmp_path):
    for path in (home.proj / ".claude" / "settings.json", home.managed):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"crossSessionInbound": "hold"}))
        pre = _pre(_a(), {})
        assert amdx._ipc_auto_allow_effective(pre, BYPASS, False, False) is None
        assert amdx._ipc_launch_hint_detail(BYPASS, None, False) == ("hold", "strict")
        assert amdx._ipc_launch_mode(BYPASS, None, False) == {"permission_bypass": True, "auto_allow_ipc": False}
        path.unlink()


def _layer_path(home, layer):
    return {
        "user": home.user,
        "local": home.proj / ".claude" / "settings.local.json",
        "repo": home.proj / ".claude" / "settings.json",
        "org": home.managed,
        "org_part": home.managed_dir / "managed-settings.d" / "10.json",
    }[layer]


@pytest.mark.parametrize("word,takes", [("accept", True), ("hold", False), ("refuse", False)])
@pytest.mark.parametrize("layer", ["user", "local", "repo", "org", "org_part"])
def test_the_default_yields_to_refuse_as_to_hold(home, layer, word, takes):
    """"refuse" is stricter than "hold"; the default's accept would outrank it"""
    path = _layer_path(home, layer)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"crossSessionInbound": word}))
    assert amdx._ipc_auto_allow_default(None, "claude-code", BYPASS, False, False, True, str(home.proj)) is takes


@pytest.mark.parametrize("name,raw", [
    ("damaged", '{"crossSessionInbound": "acc'),
    ("empty", ""),
    ("unknown_int", json.dumps({"crossSessionInbound": 1})),
    ("unknown_word", json.dumps({"crossSessionInbound": "maybe"})),
])
@pytest.mark.parametrize("layer", ["user", "local", "repo", "org", "org_part"])
def test_damaged_empty_and_unknown_count_as_a_hold(home, layer, name, raw):
    path = _layer_path(home, layer)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(raw)
    assert amdx._ipc_auto_allow_default(None, "claude-code", BYPASS, False, False, True, str(home.proj)) is False


def test_only_the_bypass_class_start_counts(home, monkeypatch):
    """--allow-dangerously-skip-permissions only makes bypass available (it starts prompting); auto and acceptEdits
    are prompting in Claude Code's parity classes: none of them gets the default (a protocol change otherwise)."""
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: None)
    for args, want in ((["--allow-dangerously-skip-permissions"], False), (["--permission-mode", "auto"], False),
                       (["--permission-mode=acceptEdits"], False), (["--permission-mode", "bypassPermissions"], True),
                       (["--dangerously-skip-permissions"], True), ([], False)):
        assert bool(amdx._ipc_auto_allow_effective(_pre(_a(), {}), args, False, False)) is want, args
    (home.proj / ".claude").mkdir()
    (home.proj / ".claude" / "settings.local.json").write_text(
        json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
    assert amdx._ipc_auto_allow_effective(_pre(_a(), {}), [], False, False) == amdx.IPC_TEXT_AUTO_ALLOW_SRC_DEFAULT


def test_other_harnesses_and_non_mesh_starts_are_unchanged(home, monkeypatch):
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: None)
    for harness in ("grok", "codex", "agy", amdx.BROWSER_HARNESS):
        pre = _pre(_a(), {}, harness=harness)
        assert amdx._ipc_auto_allow_effective(pre, BYPASS, False, False) is None and not pre["auto_allow_default"]
    pre = _pre(_a(), {}, mesh=None)   # a plain --ipc-proxy start (island flows): opt-in as before
    assert amdx._ipc_auto_allow_effective(pre, BYPASS, False, False) is None


def test_the_default_never_trips_the_refusals_of_an_explicit_auto_allow(home, monkeypatch):
    """Not wired as "auto_allow defaults true": the agent host, --hold-for-approval and human chat look at the explicit
    source only, which is None with nothing set (bypass start or not)."""
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: None)
    a = _a()
    assert amdx._ipc_auto_allow_choice(a, {}) == (False, "default")
    assert amdx._ipc_auto_allow_choice(a, {}, default=True) == (True, "default")
    assert amdx._ipc_auto_allow_source(a, {}) is None
    assert amdx._ipc_auto_allow_source(a, {}, (True, "default")) is None
    mesh = {"cell": CELL, "tier": "reduced"}
    assert amdx._ipc_host_fd(types.SimpleNamespace(agent_host_fd=None), mesh, None) is None
    # under a held start the default is off; the layer accepts for the hold (H1-H3), as before
    for held in ("agent_host", "hold_for_approval"):
        pre = _pre(_a(held=held), {})
        assert amdx._ipc_auto_allow_effective(pre, BYPASS, True, False) is None


# ---- 3. the start lines and texts ------------------------------------------------------------------------------------
def test_the_default_start_line(home):
    pre = _pre(_a(), {})
    line = amdx._ipc_default_accept_notice(pre, pre["mesh"])
    assert line == "a4sx: " + amdx.IPC_TEXT_AUTO_ALLOW_DEFAULT.format(prog="a4sx", mesh="review-ring", cell="reviewer")
    assert line.startswith("a4sx: This cell runs with permission prompts skipped") and "WARNING" not in line
    assert "`a4sx mesh cell auto-allow reviewer off` brings the question back" in line
    assert "`a4sx mesh policy review-ring --effective`" in line
    bare = dict(pre, mesh={"mesh_id": "msh_" + "B" * 20, "tier": "reduced"})   # a --mesh session, no stored cell
    line = amdx._ipc_default_accept_notice(bare, bare["mesh"])
    # review of #2891: no `mesh cell auto-allow NAME off` there (it can't apply); the start flag instead
    assert line == "a4sx: " + amdx.IPC_TEXT_AUTO_ALLOW_DEFAULT_NO_CELL.format(prog="a4sx", mesh="msh_" + "B" * 20)
    assert line == ("a4sx: This cell runs with permission prompts skipped, so it takes the mesh messages the mesh's "
                    "rules route to it without asking you first, and such a message can lead to tool calls without a "
                    "prompt. `a4sx mesh policy msh_" + "B" * 20 + " --effective` shows who can reach it; start it "
                    "with --no-auto-allow-ipc-messages to be asked again.")
    assert "auto-allow" not in line.replace("--no-auto-allow-ipc-messages", "")


def test_the_config_true_text_names_only_the_holds_that_outrank_it():
    """Review of #2891: an explicit host `true` outranks the person's own hold, so the text names a repo's or the
    organization's hold only."""
    t = amdx.IPC_TEXT_AUTO_ALLOW_CONFIG.format(prog="a4sx")
    assert "or a hold in a repo's or your organization's Claude Code settings says otherwise" in t
    assert "hold in your Claude Code settings" not in t


@pytest.mark.parametrize("h7", [True, False])
def test_the_headless_hold_text_follows_h7(monkeypatch, h7):
    monkeypatch.setattr(amdx, "AUTO_ALLOW_DEFAULT_HEADLESS", h7)
    t = amdx._ipc_headless_hold_text()
    if h7:
        assert t == amdx.IPC_TEXT_HEADLESS_HOLD and "doesn't take messages without asking" in t
        # F5: the reason also fits a cell that yields to a hold (H6) and a plain --ipc-proxy start
        assert "a crossSessionInbound: hold in your Claude Code settings applies" in t
        assert "it isn't a --mesh or --cell start" in t
    else:
        assert t == amdx.IPC_TEXT_HEADLESS_HOLD_KEPT.format(prog="a4sx")
        assert "also in a cell that runs with permission prompts skipped" in t
    assert "--auto-allow-ipc-messages" in t


def test_the_own_hold_line_names_the_cell(monkeypatch):
    line = amdx._ipc_own_hold_line("bypass", "reviewer")
    assert "asking before each message is turned on for it" in line
    assert "`a4sx mesh cell auto-allow reviewer unset`" in line and "{" not in line
    assert "`a4sx mesh cell auto-allow NAME on`" in amdx._ipc_own_hold_line("user")
    assert amdx._ipc_own_hold_line("default") is None and amdx._ipc_own_hold_line("auto_allow") is None


@pytest.mark.parametrize("h7", [True, False])
@pytest.mark.parametrize("h6", [True, False])
def test_the_notice_and_explain_texts_follow_both_switches(monkeypatch, h6, h7):
    monkeypatch.setattr(amdx, "AUTO_ALLOW_DEFAULT_HEADLESS", h7)
    monkeypatch.setattr(amdx, "AUTO_ALLOW_DEFAULT_YIELDS_TO_USER_HOLD", h6)
    n = amdx._auto_allow_default_notice_text()
    lines = n.split("\n")
    assert len(lines) == 4   # the review's four lines
    assert lines[0] == (f"New in a4sx {amdx.__version__}: a cell that runs with permission prompts skipped now takes "
                        "the mesh messages that the mesh's rules route to it without asking you first"
                        + (", also when it starts without a terminal" if h7 else "")
                        + ". Before, each message waited for your approval.")
    assert "`a4sx mesh policy MESH --effective` shows them" in lines[1]
    assert "`a4sx mesh cell auto-allow NAME off` for one cell" in lines[2]
    assert ("`a4sx config set ipc.auto_allow_messages false` for every cell on this computer that has no setting of "
            "its own") in lines[2]
    assert lines[3].endswith("This notice is shown once.")
    assert "every cell" not in n.replace("for every cell on this computer that has no setting of its own", "")
    assert "{" not in n and "WARNING" not in n
    e = amdx._explain_auto_allow_default()
    assert ("or in your own holds them" in e) is h6 and ("no terminal or runs with -p" in e) is (not h7)
    monkeypatch.setattr(amdx, "AUTO_ALLOW_DEFAULT_YIELDS_TO_USER_HOLD", not h6)
    assert amdx._auto_allow_default_notice_text() == n   # no H6 variant pieces in the notice any more


def test_explain_names_the_default(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: None)
    lines = amdx._explain_auto_allow(_a(), {})
    assert lines[0] == "  auto_allow_ipc_messages = default    [default: nothing is set]"
    assert lines[1] == amdx._explain_auto_allow_default() and lines[-1] == amdx.AA_EXPLAIN_ORDER.format(prog="a4sx")
    assert amdx._explain_auto_allow(_a(), _cfg("off"))[0] == \
        "  auto_allow_ipc_messages = false    [host config ipc.auto_allow_messages]"


# ---- 4. the one-time notice ------------------------------------------------------------------------------------------
def test_the_notice_is_shown_once_per_host_with_a_private_marker(home, capsys):
    path = amdx._auto_allow_default_notice_path()
    assert path == os.path.join(str(home.home / "state"), "a4sx", amdx.AUTO_ALLOW_DEFAULT_NOTICE_FILE)
    assert amdx._auto_allow_default_notice_once({}) is True
    assert capsys.readouterr().err == "a4sx: " + amdx._auto_allow_default_notice_text() + "\n"
    st = os.stat(path)
    assert stat.S_IMODE(st.st_mode) == 0o600
    assert json.loads(open(path).read())["shown"] == amdx.__version__
    assert [n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")] == []   # atomic: no temp copy left
    assert amdx._auto_allow_default_notice_once({}) is False
    assert capsys.readouterr().err == ""


def test_the_notice_names_the_starts_mesh_as_the_start_line_does(home, capsys):
    pre = _pre(_a(), {})
    assert amdx._auto_allow_default_notice_once(pre) is True
    err = capsys.readouterr().err
    assert err == "a4sx: " + amdx._auto_allow_default_notice_text("review-ring") + "\n"
    assert "`a4sx mesh policy review-ring --effective` shows them" in err and "MESH" not in err
    assert "`a4sx mesh policy review-ring --effective`" in amdx._ipc_default_accept_notice(pre, pre["mesh"])


def test_the_notice_waits_for_a_terminal_and_a_failed_write_shows_it_again(home, capsys, monkeypatch):
    assert amdx._auto_allow_default_notice_once({"host_fd": 5}) is False   # the agent host: no terminal to read it
    assert capsys.readouterr().err == "" and not os.path.exists(amdx._auto_allow_default_notice_path())
    # F3: a start without a terminal or with -p neither prints it nor marks it: it stays for the next terminal start
    assert amdx._auto_allow_default_notice_once({}, headless=True) is False
    assert capsys.readouterr().err == "" and not os.path.exists(amdx._auto_allow_default_notice_path())

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "_atomic_write", boom)
    assert amdx._auto_allow_default_notice_once({}) is True
    assert amdx._auto_allow_default_notice_once({}) is True   # not marked: shown again, never a failed start
    assert capsys.readouterr().err.count("New in a4sx") == 2


# ---- 5. trust_remote_bypass (H9) -------------------------------------------------------------------------------------
def test_the_proxy_ignores_trust_remote_bypass_and_says_so_once(nodes, root):
    (p2,) = nodes("P2")
    p2.start_harness()
    p2.start_proxy([{"peer": "P1", "accept": True, "peer_sock": fake_sock(root, "P1")}],
                   trust_remote_bypass=["alice.acme"])
    fake1 = FakePeer("P1", p2.link_sock)
    fake1.announce("alice.acme", "Ialice")
    fake1.msg("alice.acme", "Ialice", aid_of(p2), "claims bypass", perm="bypass")
    assert wait_for(lambda: p2.inbox())
    assert p2.inbox()[0]["attrs"]["from-mode"] == "prompting"   # a named sender's claim is no longer trusted
    assert [e["key"] for e in p2.events("config_ignored")] == ["trust_remote_bypass"]


def test_the_proxy_no_longer_reads_the_key():
    src = open(os.path.join(os.path.dirname(__file__), "..", "cli", "ipc_proxy.py"), encoding="utf-8").read()
    assert "trust_bypass" not in src and 'conf.get("trust_remote_bypass"' not in src
    assert amdx.IPC_PROXY_SHA == __import__("hashlib").sha256(
        open(os.path.join(os.path.dirname(__file__), "..", "cli", "ipc_proxy.py"), "rb").read()).hexdigest()


# ---- 6. config ipc.auto_allow_messages ---------------------------------------------------------------------------------
def test_config_true_false_and_default(home, capsys):
    cfgp = str(home.home / "config.json")

    def setv(v):
        ns = amdx.argparse.Namespace(action="set", key="ipc.auto_allow_messages", value=v, config=cfgp)
        assert amdx.cmd_config(ns) == 0
        return capsys.readouterr().err, json.loads(open(cfgp).read())
    err, doc = setv("true")
    assert doc["ipc"]["auto_allow_messages"] is True and amdx.IPC_TEXT_AUTO_ALLOW_CONFIG.format(prog="a4sx") in err
    err, doc = setv("false")
    assert doc["ipc"]["auto_allow_messages"] is False
    assert amdx.IPC_TEXT_AUTO_ALLOW_CONFIG_OFF.format(prog="a4sx") in err
    err, doc = setv("default")
    assert "auto_allow_messages" not in doc.get("ipc", {})
    assert amdx.IPC_TEXT_AUTO_ALLOW_CONFIG_DEFAULT.format(prog="a4sx") in err


# ---- 7. the launch itself --------------------------------------------------------------------------------------------
def _launch(tmp_path, monkeypatch, args, cfg=None, headless=False):
    """_ipc_launch for a --mesh session of a Claude Code cell, up to the supervisor (recorded, never run)."""
    seen: dict = {}

    def supervise(hargv, env, proxy_argv, proxy_env, **kw):
        seen["hargv"] = list(hargv)
        return 0

    def parts(pre, pa, sp, h):
        seen["pre"] = pre
        return pa, (), None
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_mesh_launch_parts", parts)
    monkeypatch.setattr(amdx, "_ipc_headless", lambda argv: headless)
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: None)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    mesh = {"mesh_id": "msh_" + "B" * 20, "mesh_name": "review-ring", "tier": "reduced"}
    pre = {"name": "reviewer", "island": "isl", "mesh": mesh, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": cfg, "rate": {}, "auto_allow": None,
           "auto_allow_choice": amdx._ipc_auto_allow_choice(types.SimpleNamespace(), cfg), "harness": "claude-code"}
    rc = amdx._ipc_launch(pre, ["claude", *args], dict(os.environ), 4242, "s3cret", "")
    hargv = seen.get("hargv") or []
    spath = hargv[hargv.index("--settings") + 1] if "--settings" in hargv else None
    layer = json.loads(open(spath).read()) if spath else {}
    return rc, seen.get("pre") or pre, layer


def test_a_bypass_start_takes_them_by_default_end_to_end(home, tmp_path, monkeypatch, capsys):
    rc, pre, layer = _launch(tmp_path, monkeypatch, BYPASS)
    err = capsys.readouterr().err
    assert rc == 0
    assert pre["auto_allow_default"] is True and pre["auto_allow"] is None
    assert layer["crossSessionInbound"] == "accept"
    assert "hooks" not in layer or WRITE_TOOLS not in [e["matcher"] for e in layer["hooks"].get("PreToolUse", [])]
    assert pre["launch_mode"] == {"permission_bypass": True, "auto_allow_ipc": True}   # the registry (§26.7)
    assert (pre["inbound_hint"], pre["inbound_src"]) == ("accept", "default")
    assert "a4sx: This cell runs with permission prompts skipped" in err and "WARNING: this cell" not in err
    assert "Write and Edit outside" not in err
    assert err.count("New in a4sx") == 1   # the one-time notice, then never again
    capsys.readouterr()
    _launch(tmp_path, monkeypatch, BYPASS)
    assert "New in a4sx" not in capsys.readouterr().err
    # Opting in via ipc.auto_allow_writes_outside_cwd=false installs the hook and prints the start notice.
    rc2, _pre2, layer2 = _launch(tmp_path, monkeypatch, BYPASS, cfg={"ipc": {"auto_allow_writes_outside_cwd": False}})
    err2 = capsys.readouterr().err
    assert rc2 == 0
    assert [e["matcher"] for e in layer2["hooks"]["PreToolUse"]][0] == WRITE_TOOLS
    assert "Write and Edit outside" in err2


def test_a_prompting_start_and_an_explicit_off_are_unchanged_end_to_end(home, tmp_path, monkeypatch, capsys):
    rc, pre, layer = _launch(tmp_path, monkeypatch, [])
    assert pre["auto_allow_default"] is False and "crossSessionInbound" not in layer and (
        "hooks" not in layer or WRITE_TOOLS not in [e["matcher"] for e in layer["hooks"].get("PreToolUse", [])])
    assert pre["launch_mode"] == {"permission_bypass": False, "auto_allow_ipc": False}
    capsys.readouterr()
    cfg = {"ipc": {"auto_allow_messages": False, "trust_remote_bypass": ["alice.acme"]}}
    rc, pre, layer = _launch(tmp_path, monkeypatch, BYPASS, cfg=cfg)
    err = capsys.readouterr().err
    assert pre["auto_allow_default"] is False and "crossSessionInbound" not in layer
    assert pre["launch_mode"] == {"permission_bypass": True, "auto_allow_ipc": False}
    assert (pre["inbound_hint"], pre["inbound_src"]) == ("bypass", "bypass")
    assert "asking before each message is turned on for it" in err   # the own-hold line
    assert "trust_remote_bypass" not in err   # F1: a4sx launch never read the key, so no start line names it
    assert "This cell runs with permission prompts skipped" not in err


@pytest.mark.parametrize("h7", [True, False])
def test_a_headless_bypass_start_follows_h7_end_to_end(home, tmp_path, monkeypatch, capsys, h7):
    monkeypatch.setattr(amdx, "AUTO_ALLOW_DEFAULT_HEADLESS", h7)
    rc, pre, layer = _launch(tmp_path, monkeypatch, BYPASS, headless=True)
    err = capsys.readouterr().err
    assert layer["crossSessionInbound"] == ("accept" if h7 else "hold")
    assert pre["layer_hold"] is (not h7)
    assert (amdx.IPC_TEXT_HEADLESS_HOLD_KEPT.format(prog="a4sx") in err) is (not h7)
    assert pre["launch_mode"]["auto_allow_ipc"] is h7
    # F3: no one-time notice at a start without a terminal, and no marker: the next terminal start shows it
    assert "New in a4sx" not in err and not os.path.exists(amdx._auto_allow_default_notice_path())
    _launch(tmp_path, monkeypatch, BYPASS)
    assert capsys.readouterr().err.count("New in a4sx") == 1 and os.path.exists(amdx._auto_allow_default_notice_path())


def test_the_version_is_bumped():
    assert amdx.__version__ == "1.1.2"


# ---- 8. bypass detection (review of #2891 F2) ------------------------------------------------------------------------
@pytest.mark.parametrize("args", [
    ["fix the --dangerously-skip-permissions docs"],   # a positional prompt is never shell-split
    ["--", "--dangerously-skip-permissions"],   # after `--`: no option
    ["--append-system-prompt", "never use --permission-mode bypassPermissions"],   # an option's value
    ["--append-system-prompt=never use --permission-mode bypassPermissions"],
    ["--append-system-prompt", "--dangerously-skip-permissions"],   # a required value, whatever it looks like
    ["--system-prompt", "--dangerously-skip-permissions"], ["--model", "--dangerously-skip-permissions"],
    ["--add-dir", "--dangerously-skip-permissions"], ["--allowedTools", "--dangerously-skip-permissions"],
    ["--allowed-tools", "--dangerously-skip-permissions"], ["--disallowedTools", "--dangerously-skip-permissions"],
    ["--mcp-config", "--dangerously-skip-permissions"], ["--settings", "--dangerously-skip-permissions"],
    ["--session-id", "--dangerously-skip-permissions"],
    ["-p", "say --dangerously-skip-permissions"], ["--print", "say --permission-mode bypassPermissions"],
    ["--resume", "x --dangerously-skip-permissions"], ["-r", "--permission-mode=bypassPermissions now"],
    ["--permission-mode", "bypassPermissions", "--permission-mode", "default"],   # the last one wins
    # review of #2891 (F2 residual): a value that starts with `-` and holds whitespace is a value, never split
    ["--append-system-prompt", "- never pass --dangerously-skip-permissions"],
    ["--append-system-prompt", "--dangerously-skip-permissions is forbidden"],
    ["--system-prompt", "--permission-mode bypassPermissions"],
    ["--model", "-x --dangerously-skip-permissions"], ["-n", "- --dangerously-skip-permissions"],
    ["--settings", "--permission-mode=bypassPermissions x"],
    ["--append-system-prompt", "- never pass --dangerously-skip-permissions", "fix the docs"],
    ["--model opus", "--append-system-prompt", "- never pass --dangerously-skip-permissions"],   # after a profile
    ["--append-system-prompt", "- a", "--append-system-prompt", "- never --permission-mode bypassPermissions"],
])
def test_text_that_only_mentions_a_bypass_flag_is_no_bypass_start(home, monkeypatch, args):
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: None)
    assert amdx._mesh_inbound_layers(args, str(home.proj))[0] is False
    pre = _pre(_a(), {})
    assert amdx._ipc_auto_allow_effective(pre, args, False, False) is None and pre["auto_allow_default"] is False


@pytest.mark.parametrize("args", [
    ["--dangerously-skip-permissions"], ["--permission-mode", "bypassPermissions"],
    ["--permission-mode=bypassPermissions"], ["--permission-mode=BypassPermissions"],
    ["--permission-mode bypassPermissions"],   # a profile entry that holds two words
    ["-p", "--dangerously-skip-permissions"],   # -p takes no value: Claude Code parses the flag
    ["--resume", "--dangerously-skip-permissions"], ["--model", "opus", "--dangerously-skip-permissions"],
    ["--permission-mode", "default", "--permission-mode", "bypassPermissions"],
    # re-checked with the F2 residual fix: a profile string is still split; a value doesn't swallow what follows it
    ["--model opus --dangerously-skip-permissions"], ["--resume --dangerously-skip-permissions"],
    ["--append-system-prompt", "- never pass it", "--dangerously-skip-permissions"],
    ["--append-system-prompt", "- x y", "--permission-mode bypassPermissions"],
    ["--resume", "--permission-mode bypassPermissions"],
])
def test_a_real_bypass_start_still_counts(home, monkeypatch, args):
    monkeypatch.setattr(amdx, "_cell_auto_allow_state", lambda c: None)
    assert amdx._mesh_inbound_layers(args, str(home.proj))[0] is True
    pre = _pre(_a(), {})
    assert amdx._ipc_auto_allow_effective(pre, args, False, False) == amdx.IPC_TEXT_AUTO_ALLOW_SRC_DEFAULT


def test_the_reviewers_probes_end_to_end(home, tmp_path, monkeypatch):
    """The three false positives of the review: a prompting cell, unchanged (no accept, no hook, attended mode)."""
    for args in (["fix the --dangerously-skip-permissions docs"], ["--", "--dangerously-skip-permissions"],
                 ["--append-system-prompt", "never use --permission-mode bypassPermissions"]):
        rc, pre, layer = _launch(tmp_path, monkeypatch, args)
        assert rc == 0 and pre["auto_allow_default"] is False and "crossSessionInbound" not in layer, args
        assert (pre["inbound_hint"], pre["inbound_src"]) == ("prompting", "prompting"), args


def test_other_callers_keep_the_profile_split():
    """_bypass_tokens is unchanged for its other callers (#2130 launch mode, settings overrides, root bypass)."""
    assert amdx._bypass_tokens(["--permission-mode bypassPermissions"]) == ["--permission-mode", "bypassPermissions"]
