"""#2973, widened: a notice to the SENDER never names the receiver's harness, because the
sender can't know it (no hello, announcement or receipt carries it). Every sender text a receipt can produce
(RCPT_TEXTS through rcpt_text, the late corrections with Proxy.LATE_WHY, inbox_uncertain) is checked for every
status and detail, plus a guard that scans the tables themselves for known harness names."""
from __future__ import annotations

from tests._builders import load_python_module
import pathlib
import re
import shutil
import string
import weakref

import pytest
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_rcpt_no_harness_2973", cache=False)

#: harness (and harness-vendor) names a sender text must never contain
HARNESS_RE = re.compile(r"claude|codex|grok|gemini|open ?code|\bagy\b|antigravity|cursor|copilot|aider", re.I)
PEER = "vm-01"   # a peer name that contains no harness name itself
#: what a peer may put in `detail`: the enum, nothing, and strings the proxy must never let through
DETAILS = (None, *ipc.RCPT_DETAILS, "uncertain", "late", "Grok", "Claude Code", "codex", "<script>")
CHANGED = ("held_mode_mismatch", "held")   # dropped, inbox_uncertain, LATE_WHY: #2974
APPROVED = "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg 27a53731"


def _fields(t):
    return {f for _, f, _, _ in string.Formatter().parse(t) if f}


amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_rcpt_no_harness_2973", cache=False)

#: the only sender-facing texts that may name a harness, each about THIS cell's own harness (decided on #2986), never
#: the receiver's: (table, key) -> (why, the text exactly as it is allowed; any change has to be made here too)
OWN_HARNESS = {
    ("NOTICE_REASONS", "not_this_session"): (
        "a refusal of this cell's own send: its own Claude Code session",
        "a4sx couldn't confirm that it came from this cell's own Claude Code session (the process that wrote it isn't "
        "the one the cell started), so it didn't send it. Fix: quit Claude Code, start the cell again with `a4sx "
        "launch`, then send it again"),
    ("NOTICE_REASONS", "session_check_failed"): (
        "a refusal of this cell's own send: the look at who wrote it broke",
        "a4sx couldn't find out whether it came from this cell's own Claude Code session, so it didn't send it. Fix: send "
        "it again. If that doesn't help, quit Claude Code, start the cell again with `a4sx launch`, then send it again"),
    ("NOTICE_REASONS", "unreadable"): (
        "a refusal of this cell's own send: what its own Claude Code wrote",
        "this cell's a4sx couldn't read what Claude Code wrote (a message format it doesn't know, or text that contains "
        "the cross-session message tag itself), so it didn't send it. Fix: run `a4sx update` and restart the cell, then "
        "send it again without that tag in the text"),
}
# #2992: the four delivery labels about this cell's own harness (refused not_this_session / unreadable / bad_token, and
# unconfirmed uncertain) left MESH_DELIVERY_SHOW_WHY for MESH_DELIVERY_SHOW_OWN ({harness}: the cell's own harness by
# name) and its neutral twin; NOTICE_REASONS' two own-send texts are made from ipc_proxy's OWN_NOTICE_TEXTS with
# "Claude Code" (the Go table's form). The template tables are scanned below (no name in them) and pinned exactly here
OWN_TEMPLATES = {
    ("MESH_DELIVERY_SHOW_OWN", ("refused", "not_this_session")):
        "not sent: it didn't come from this cell's own {harness} session",
    ("MESH_DELIVERY_SHOW_OWN", ("refused", "session_check_failed")):
        "not sent: a4sx couldn't find out whether it came from this cell's own {harness} session",
    ("MESH_DELIVERY_SHOW_OWN", ("refused", "unreadable")): "not sent: this cell's a4sx couldn't read what {harness} wrote",
    ("MESH_DELIVERY_SHOW_OWN", ("refused", "bad_token")):
        "not sent: a program without this cell's inbox key wrote to it (not its {harness})",
    ("MESH_DELIVERY_SHOW_OWN", ("unconfirmed", "uncertain")):
        "handed to this cell's {harness}, which didn't confirm it in time (it may be there)",
    ("MESH_DELIVERY_SHOW_OWN_NEUTRAL", ("refused", "not_this_session")):
        "not sent: it didn't come from this cell's own agent session",
    ("MESH_DELIVERY_SHOW_OWN_NEUTRAL", ("refused", "session_check_failed")):
        "not sent: a4sx couldn't find out whether it came from this cell's own agent session",
    ("MESH_DELIVERY_SHOW_OWN_NEUTRAL", ("refused", "unreadable")):
        "not sent: this cell's a4sx couldn't read what its agent wrote",
    ("MESH_DELIVERY_SHOW_OWN_NEUTRAL", ("refused", "bad_token")):
        "not sent: a program without this cell's inbox key wrote to it (not its agent)",
    ("MESH_DELIVERY_SHOW_OWN_NEUTRAL", ("unconfirmed", "uncertain")):
        "handed to this cell's agent, which didn't confirm it in time (it may be there)",
    ("OWN_NOTICE_TEXTS", "not_this_session"):
        "a4sx couldn't confirm that it came from this cell's own {harness} session (the process that wrote it isn't "
        "the one the cell started), so it didn't send it. Fix: quit {harness}, start the cell again with `a4sx "
        "launch`, then send it again",
    ("OWN_NOTICE_TEXTS", "session_check_failed"):
        "a4sx couldn't find out whether it came from this cell's own {harness} session, so it didn't send it. Fix: send it "
        "again. If that doesn't help, quit {harness}, start the cell again with `a4sx launch`, then send it again",
    ("OWN_NOTICE_TEXTS", "unreadable"):
        "this cell's a4sx couldn't read what {harness} wrote (a message format it doesn't know, or text that contains "
        "the cross-session message tag itself), so it didn't send it. Fix: run `a4sx update` and restart the cell, "
        "then send it again without that tag in the text",
    ("OWN_NOTICE_TEXTS_NEUTRAL", "not_this_session"):
        "a4sx couldn't confirm that it came from this cell's own agent session (the process that wrote it isn't the "
        "one the cell started), so it didn't send it. Fix: quit this cell's agent, start the cell again with `a4sx "
        "launch`, then send it again",
    ("OWN_NOTICE_TEXTS_NEUTRAL", "session_check_failed"):
        "a4sx couldn't find out whether it came from this cell's own agent session, so it didn't send it. Fix: send it "
        "again. If that doesn't help, quit this cell's agent, start the cell again with `a4sx launch`, then send it again",
    ("OWN_NOTICE_TEXTS_NEUTRAL", "unreadable"):
        "this cell's a4sx couldn't read what its agent wrote (a message format it doesn't know, or text that contains "
        "the cross-session message tag itself), so it didn't send it. Fix: run `a4sx update` and restart the cell, "
        "then send it again without that tag in the text",
}


def test_the_own_harness_templates_are_pinned_exactly():
    """#2992: every own-harness template and its neutral twin, exactly; no other key in those tables."""
    tables = {"MESH_DELIVERY_SHOW_OWN": amdx.MESH_DELIVERY_SHOW_OWN,
              "MESH_DELIVERY_SHOW_OWN_NEUTRAL": amdx.MESH_DELIVERY_SHOW_OWN_NEUTRAL,
              "OWN_NOTICE_TEXTS": ipc.OWN_NOTICE_TEXTS, "OWN_NOTICE_TEXTS_NEUTRAL": ipc.OWN_NOTICE_TEXTS_NEUTRAL}
    assert {(t, k): v for t, tab in tables.items() for k, v in tab.items()} == OWN_TEMPLATES
    for (table, key), text in OWN_TEMPLATES.items():
        assert ("{harness}" in text) is not table.endswith("_NEUTRAL"), (table, key)
    for k in amdx.MESH_DELIVERY_SHOW_OWN:   # a key is in one table only: the WHY table can't shadow it
        assert k not in amdx.MESH_DELIVERY_SHOW_WHY


def _id(x):
    """Readable test ids: a tuple key as status/reason, a long text left out."""
    if isinstance(x, tuple):
        return "/".join(map(str, x))
    return x if isinstance(x, str) and len(x) < 40 else ""


def _texts():
    yield from (("RCPT_TEXTS", k, v) for k, v in ipc.RCPT_TEXTS.items())
    yield from (("NOTICE_REASONS", k, v) for k, v in ipc.NOTICE_REASONS.items())
    yield from (("MESH_DELIVERY_SHOW", k, v) for k, v in amdx.MESH_DELIVERY_SHOW.items())
    yield from (("MESH_DELIVERY_SHOW_WHY", k, v) for k, v in amdx.MESH_DELIVERY_SHOW_WHY.items())
    yield from (("LATE_WHY", k, v) for k, v in ipc.Proxy.LATE_WHY.items())
    yield from (("RCPT_DROP_WHY", k, v) for k, v in ipc.RCPT_DROP_WHY.items())
    yield from (("DELIVERY_TEXTS", k, v) for k, v in ipc.DELIVERY_TEXTS.items())
    yield from (("OWN_NOTICE_TEXTS", k, v) for k, v in ipc.OWN_NOTICE_TEXTS.items())   # #2992
    yield from (("OWN_NOTICE_TEXTS_NEUTRAL", k, v) for k, v in ipc.OWN_NOTICE_TEXTS_NEUTRAL.items())
    yield from (("MESH_DELIVERY_SHOW_OWN", k, v) for k, v in amdx.MESH_DELIVERY_SHOW_OWN.items())
    yield from (("MESH_DELIVERY_SHOW_OWN_NEUTRAL", k, v) for k, v in amdx.MESH_DELIVERY_SHOW_OWN_NEUTRAL.items())


@pytest.mark.parametrize("table,key,text", list(_texts()), ids=_id)
def test_no_sender_text_names_a_harness(table, key, text):
    """The guard: no sender-facing table names any harness, whatever text is added to it later; only the allow-listed
    texts about this cell's own harness may."""
    if (table, key) in OWN_HARNESS:
        assert text == OWN_HARNESS[(table, key)][1], (table, key)   # pinned exactly: no leak can hide in it
        return
    assert not HARNESS_RE.search(text), f"{table}[{key!r}] names a harness: {text}"


def test_the_allow_list_is_exact():
    """Each allow-listed key still exists and still names a harness; nothing else does."""
    tables = {"NOTICE_REASONS": ipc.NOTICE_REASONS, "MESH_DELIVERY_SHOW_WHY": amdx.MESH_DELIVERY_SHOW_WHY}
    for (table, key), (why, text) in OWN_HARNESS.items():
        assert why and tables[table][key] == text and HARNESS_RE.search(text), (table, key)
    named = {(t, k) for t, k, v in _texts() if HARNESS_RE.search(v)}
    assert named == set(OWN_HARNESS), named


@pytest.mark.parametrize("key", [("inbox", None), ("held", None), ("inbox", "late"), ("inbox", "uncertain"),
                                 ("untracked", "held_no_final")], ids=_id)
def test_the_delivery_labels_carry_cell01s_approval(key):
    src = (ROOT / "cli" / "amdx.py").read_text("utf-8")
    st, why = key
    head = f'    "{st}": "' if why is None else f'    ("{st}", "{why}"): "'
    i = src.index(head, src.index("MESH_DELIVERY_SHOW = {"))
    assert src[:i].rstrip("\n").rsplit("\n", 1)[1].strip().startswith(
        "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg 7f6b8efb"), key


def test_the_delivery_labels_exactly_as_printed():
    """Exactly as printed."""
    assert amdx.MESH_DELIVERY_SHOW["inbox"] == "in the receiving agent session's inbox"
    assert amdx.MESH_DELIVERY_SHOW["held"] == ("held by the receiving cell until its person approves it (not seen by "
                                               "its agent yet)")
    w = amdx.MESH_DELIVERY_SHOW_WHY
    assert w[("untracked", "held_no_final")] == ("held for an hour without a decision: the receiving cell's person has "
                                                 "to approve or decline it there; a4sx stopped following it")
    assert w[("inbox", "late")] == ("reached the receiving agent session's inbox after all, after it had been reported "
                                    "as not confirmed")
    assert w[("inbox", "uncertain")] == ("handed to the receiving agent session, which didn't confirm it (it most likely "
                                         "arrived)")


@pytest.mark.parametrize("status", ipc.RCPT_STATUSES)
@pytest.mark.parametrize("detail", DETAILS)
def test_every_receipt_notice_is_harness_neutral(status, detail):
    t = ipc.rcpt_text(PEER, status, detail)
    if status == "inbox" and detail != ipc.PULL_ONLY_CAP:
        assert t is None
        return
    assert t and PEER in t
    assert not HARNESS_RE.search(t), t
    for raw in ("Grok", "Claude Code", "codex", "<script>"):   # a peer's raw detail never reaches the text
        assert raw not in t


@pytest.mark.parametrize("detail", DETAILS)
def test_every_late_correction_is_harness_neutral(detail):
    for status, why in ipc.Proxy.LATE_WHY.items():
        t = ipc.RCPT_TEXTS["late_refused"].format(p=PEER, why=why.format(p=PEER))
        assert not HARNESS_RE.search(t), (status, t)
    held = ipc.RCPT_TEXTS["late_held"].format(p=PEER, held=ipc.rcpt_text(PEER, "held", detail))
    assert not HARNESS_RE.search(held), held
    assert not HARNESS_RE.search(ipc.RCPT_TEXTS["inbox_uncertain"].format(p=PEER))


@pytest.mark.parametrize("key", CHANGED)
def test_the_changed_texts_name_the_cell_and_take_only_their_fields(key):
    t = ipc.RCPT_TEXTS[key]
    assert _fields(t) <= {"p", "why"} and "p" in _fields(t)
    assert "{p}" in t[:20]   # the receiving cell, up front
    assert _fields(ipc.Proxy.LATE_WHY["dropped"]) == {"p"}


def test_the_changed_texts_say_what_happened():
    t = lambda s, d=None: ipc.rcpt_text(PEER, s, d)   # noqa: E731
    assert t("held").startswith(f"{PEER} received your message but holds it for its person's approval, so its agent")
    assert f"so {PEER} holds them until its person approves them" in t("held", "mode_mismatch")


def test_the_changed_texts_carry_cell01s_approval():
    src = (ROOT / "cli" / "ipc_proxy.py").read_text("utf-8")
    for key in CHANGED:
        i = src.index(f'    "{key}": "')
        assert src[:i].rstrip("\n").rsplit("\n", 1)[1].strip() == APPROVED, key
    assert src.count(APPROVED) == len(CHANGED)


def test_the_approved_texts_exactly_as_printed():
    """Exactly as printed."""
    assert ipc.RCPT_TEXTS["held"] == (
        "{p} received your message but holds it for its person's approval, so its agent has not seen it yet. Fix: ask "
        "{p}'s person to approve it, or to let {p} take mesh messages without asking (`a4sx mesh cell auto-allow` for "
        "that cell, or `--auto-allow-ipc-messages` at its start). Don't resend while it is held; you'll be told if it "
        "is released or expires.")
    assert ipc.RCPT_TEXTS["held_mode_mismatch"] == (
        "{p} received your message, but its agent has not seen it: {p} runs in a different permission mode (it skips "
        "permission prompts) and asks before each message from the mesh, so {p} holds them until its person approves "
        "them, and in an unattended or headless session the hold expires undelivered. Fix: ask {p}'s person to "
        "approve it, or to let {p} take mesh messages without asking (`a4sx mesh cell auto-allow` for that cell, or "
        "`--auto-allow-ipc-messages` at its start). Don't resend while it is held; you'll be told if it is released "
        "or expires.")


# --- end to end through on_frame: what the sender's harness is actually told ----------------------------------------

class FakeLink:
    mesh_link = False

    def __init__(self, peer):
        self.peer, self.alive, self.sent, self.entry = peer, True, [], None

    def send(self, fr):
        self.sent.append(fr)
        return True


def _stub():
    """A proxy that isn't started, in a short folder of its own under /tmp (socket path cap, see #2459)."""
    d = pathlib.Path(a4t_tmp.short_tmp())
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    aid = ipc.ensure_identity(str(d / "state" / "identity.json"), "alice", None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (d / "run" / ipc.HRUN_MARKER).write_text("")
    p = ipc.Proxy({"proxy_id": "p-alice", "agent": "alice", "state_dir": str(d / "state"), "config_dir": str(d / "cfg"),
                   "runtime_dir": str(d / "run"), "links": [], "flows": []})
    weakref.finalize(p, shutil.rmtree, str(d), True)
    said = []
    p._say_from = lambda target, text, nid: said.append((target, text)) or True
    p.native_receipt = lambda *a, **k: None
    return p, said


@pytest.mark.parametrize("status,detail", [("held", None), ("held", "mode_mismatch"), ("held", "setting"),
                                           ("held", "Grok"), ("dropped", None), ("dropped", "bad_frame"),
                                           ("dropped", "rate_limit"), ("dropped", "Claude Code"),
                                           ("inbox", "uncertain")])
def test_the_sender_is_never_told_a_harness_end_to_end(status, detail):
    p, said = _stub()
    link = FakeLink("p-vm01")
    p.track_sent("M1", PEER, link, True)
    fr = {"v": 1, "op": "rcpt", "msg_id": "M1", "status": status, "harness": "grok", "agent": "Claude Code"}
    if detail is not None:
        fr["detail"] = detail
    p.on_frame(link, fr)
    assert len(said) == 1, said
    assert said[0][1].startswith("[a4sx ipc-proxy notice] ") and PEER in said[0][1]
    assert not HARNESS_RE.search(said[0][1]), said[0][1]
