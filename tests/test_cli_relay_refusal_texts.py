"""CLI 0.26.3 (#1893 review, nit 6): refusals reach the person with their why and fix.

- The relay's refusals of a dial for relay traffic (`relay_free_quota`, `relay_free_paused`, `relay_peer_quota`,
  `relay_quota_exceeded`) were recorded only as an event code. The proxy now says the registry's text once per code
  per UTC day on stderr (like the relay fallback line) and keeps it in its peer view, where `a4sx mesh peers` and
  `a4sx launch --preflight` print it next to the other publish problems; a relayed link coming up again clears it.
- A cell claim refused because too many claims from the network are waiting (`429 claim_ip_limit`) prints the
  server's why and fix and the real wait (a claim lasts 10 minutes), never "wait a minute".
"""
from __future__ import annotations

import types

import pytest

from tests.test_cli_mesh_0121 import MESH, amdx, ipc, out_of, owner, reg  # noqa: F401

FREE_TEXT = ("Your free account's relay traffic for today (UTC) is used up. Direct and LAN connections still work; "
             "the relay works again tomorrow, or right away with a paid workspace you own.")
PAUSED_TEXT = ("The a4sx relay is paused for free accounts for the rest of today (UTC), because free relay traffic "
               "reached today's platform limit. Direct and LAN connections still work; the relay works again "
               "tomorrow, or right away with a paid workspace you own.")


def _mode(events):
    host_ = types.SimpleNamespace(agent="bob", mesh_aids=set(), harness_present=False,
                                  event=lambda kind, **kw: events.append((kind, kw)))
    m = ipc.MeshMode(host_, {"mesh_id": MESH, "tier": "reduced", "registry": "https://registry.example",
                             "key": "a4sx_lib_" + "t" * 32, "key_root": amdx._mesh_key_root(), "agent": "bob"})
    m.iid = "ins_" + "1" * 32
    return m


def _refusing(code, text, status=429):
    def ws(*a, **k):
        e = ipc.MeshError(code, text)
        e.status, e.details = status, {}
        raise e
    return ws


def test_the_registrys_long_relay_text_is_kept_whole():
    assert len(PAUSED_TEXT) < ipc.MESH_RELAY_TEXT_MAX
    assert set(ipc.MESH_RELAY_QUOTA_CODES) == {"relay_quota_exceeded", "relay_free_quota", "relay_free_paused",
                                               "relay_peer_quota", "relay_link_limit", "relay_mesh_link_limit",
                                               "limit_check_unavailable"}
    # #1896 review (nit 1): the ones about right now are never kept for the day
    assert set(ipc.MESH_RELAY_NOW_CODES) == {"relay_peer_quota", "relay_link_limit", "relay_mesh_link_limit",
                                             "limit_check_unavailable"}


def test_a_relay_quota_refusal_is_said_once_and_shown_by_the_cli(owner, capsys):
    events = []
    m = _mode(events)
    m._relay_ws = _refusing("relay_free_quota", FREE_TEXT)
    rec = {"instance_id": "ins_" + "2" * 32}
    for _ in range(3):
        assert m.relay_dial(rec) is None
    err = capsys.readouterr().err
    assert err.count("the a4sx relay refused a connection: " + FREE_TEXT) == 1   # once per code per day
    assert [k for k, _ in events].count("relay_dial_failed") == 3                 # still an event each time
    assert m.publish_status()["relay"] == {"code": "relay_free_quota", "text": FREE_TEXT}
    m.write_peer_view()
    assert amdx._mesh_publish_problems(MESH) == [{"agent": "bob", "kind": "relay", "code": "relay_free_quota",
                                                  "text": FREE_TEXT}]
    amdx._mesh_print_publish_problems(MESH)
    out = out_of(capsys)
    assert "your session bob on this host: the a4sx relay refused a connection: " + FREE_TEXT in out
    # another code is said too, and replaces the shown one
    m._relay_ws = _refusing("relay_free_paused", PAUSED_TEXT)
    m.relay_dial(rec)
    assert "relay refused a connection: " + PAUSED_TEXT in capsys.readouterr().err
    assert m.publish_status()["relay"]["code"] == "relay_free_paused"


def test_the_dialler_of_a_peer_out_of_traffic_sees_the_neutral_text(owner, capsys):
    text = ("The other side can't take another relay connection right now. Direct and LAN connections still work; "
            "this session tries the relay again on its own, so it may connect later today or tomorrow (UTC).")
    m = _mode([])
    m._relay_ws = _refusing("relay_peer_quota", text)
    m.relay_dial({"instance_id": "ins_" + "2" * 32})
    assert "relay refused a connection: " + text in capsys.readouterr().err
    m.write_peer_view()
    assert amdx._mesh_publish_problems(MESH)[0]["text"] == text


def test_other_relay_refusals_stay_events_only(owner, capsys):
    events = []
    m = _mode(events)
    for code in ("relay_peer_offline", "relay_declined", "rate_limited", "member_revoked", "unreachable"):
        m._relay_ws = _refusing(code, "x")
        m.relay_dial({"instance_id": "ins_" + "2" * 32})
    assert "relay refused" not in capsys.readouterr().err
    assert "relay" not in m.publish_status()


def test_the_shown_refusal_ends_with_the_day_or_a_relayed_link(owner, monkeypatch):
    m = _mode([])
    m._relay_ws = _refusing("relay_quota_exceeded", "The relay limit for today is reached.")
    m.relay_dial({"instance_id": "ins_" + "2" * 32})
    assert "relay" in m.publish_status()
    day = int(ipc.time.time() // 86400)
    m.relay_refused["day"] = day - 1                                     # yesterday's
    assert "relay" not in m.publish_status()
    m.relay_refused["day"] = day
    assert "relay" in m.publish_status()
    # a relayed link coming up clears it (the relay carries our links again)
    link = types.SimpleNamespace(kind="relay", peer="ins_" + "3" * 32, entry={"aid": "I" + "Z" * 43, "name": "z"},
                                 info={"aud": MESH}, opened_by=m.iid, alive=True, start=lambda: None,
                                 close=lambda *a: None)
    m.host.mesh_link_up = lambda l: None
    monkeypatch.setattr(m, "say", lambda text: None)
    assert m._link_up(link) is True
    assert m.relay_refused is None and "relay" not in m.publish_status()


# ---- the claim per network ------------------------------------------------------------------------------------
CLAIM_TEXT = ("Too many cell requests from your network are waiting for an answer. A request expires 10 minutes "
              "after it starts, so answer the waiting ones in your browser, or try again once the oldest has "
              "expired. Nothing was started.")


@pytest.mark.parametrize("wait,want", [(599, "about 10 minutes"), (61, "about 2 minutes"), (60, "about 1 minute."),
                                       (5, "about 1 minute.")])
def test_a_claim_refused_for_the_network_says_why_and_the_real_wait(monkeypatch, capsys, wait, want):
    def http(method, host, path, **kw):
        return 429, {"error": {"code": "claim_ip_limit", "message": CLAIM_TEXT, "details": {"retry_after_s": wait}}}
    monkeypatch.setattr(amdx, "_http", http)
    with pytest.raises(SystemExit) as ei:
        amdx._mesh_claim_start("registry.example", "laptop")
    assert "expires in " + want.rstrip(".") + ". Nothing was stored" in str(ei.value)
    assert "wait a minute" not in str(ei.value)
    assert CLAIM_TEXT in capsys.readouterr().err


def test_a_claim_refused_for_the_network_without_a_text_uses_the_clis_own(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (429, {"error": {"code": "claim_ip_limit"}}))
    with pytest.raises(SystemExit) as ei:
        amdx._mesh_claim_start("registry.example", None)
    assert amdx.MESH_TEXT_CLAIM_IP_LIMIT in capsys.readouterr().err and "nothing was stored" in str(ei.value)
    assert amdx.MESH_TEXT_CLAIM_IP_LIMIT == CLAIM_TEXT


def test_the_platform_wide_claim_limit_keeps_its_text(monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (429, {"error": {"code": "rate_limited", "message": "r"}}))
    with pytest.raises(SystemExit) as ei:
        amdx._mesh_claim_start("registry.example", None)
    assert "too many new cells are being claimed right now" in str(ei.value)


# ---- #1896 review (CLI 0.26.4) -------------------------------------------------------------------------------
LINK_TEXT = ("Your account has too many relay connections open right now, so the a4sx relay didn't open another one. "
             "This limit counts connections open at the same time, not traffic. Close a session you no longer need, "
             "or wait until one ends; this session tries again on its own. Direct and LAN connections still work.")


def _relay_link(m):
    return types.SimpleNamespace(kind="relay", peer="ins_" + "3" * 32, entry={"aid": "I" + "Z" * 43, "name": "z"},
                                 info={"aud": MESH}, opened_by=m.iid, alive=True, start=lambda: None,
                                 close=lambda *a: None)


def test_a_link_count_refusal_is_not_kept_for_the_day(owner, capsys, monkeypatch):
    """Nit 1: a cap on links open at once clears as soon as a link ends. The proxy keeps it in the peer view only
    while its dials keep meeting it, says it again once it lapsed (not once a day), and a relayed link clears it."""
    m = _mode([])
    m._relay_ws = _refusing("relay_link_limit", LINK_TEXT)
    rec = {"instance_id": "ins_" + "2" * 32}
    clock = [1000.0]
    monkeypatch.setattr(ipc.time, "monotonic", lambda: clock[0])
    for _ in range(3):                                                   # dials a minute apart: one episode
        m.relay_dial(rec)
        clock[0] += 60
    assert capsys.readouterr().err.count(LINK_TEXT) == 1
    assert m.publish_status()["relay"] == {"code": "relay_link_limit", "text": LINK_TEXT}
    clock[0] += ipc.MESH_RELAY_NOW_KEEP_S                                # no dial met it for a while: it lapsed
    assert "relay" not in m.publish_status()
    m.relay_dial(rec)                                                    # the same day, a new episode: said again
    assert capsys.readouterr().err.count(LINK_TEXT) == 1
    assert m.publish_status()["relay"]["code"] == "relay_link_limit"
    m.host.mesh_link_up = lambda l: None
    monkeypatch.setattr(m, "say", lambda text: None)
    assert m._link_up(_relay_link(m)) is True                            # a link succeeds: cleared
    assert m.relay_refused is None and "relay" not in m.publish_status()


def test_a_day_quota_after_a_link_count_refusal_is_said(owner, capsys):
    """The review: a real daily-quota refusal with the same code as the concurrency one was never said. They have
    their own codes now, so each is said."""
    m = _mode([])
    rec = {"instance_id": "ins_" + "2" * 32}
    m._relay_ws = _refusing("relay_link_limit", LINK_TEXT)
    m.relay_dial(rec)
    m._relay_ws = _refusing("relay_quota_exceeded", "The relay limit for today is reached.")
    m.relay_dial(rec)
    err = capsys.readouterr().err
    assert LINK_TEXT in err and "The relay limit for today is reached." in err
    assert m.publish_status()["relay"]["code"] == "relay_quota_exceeded"


def test_a_limit_check_that_couldnt_run_reaches_the_person(owner, capsys):
    text = ("We couldn't check your plan's limits just now, so nothing was changed. This is a temporary problem on our "
            "side, not a limit you reached. Try again in a minute.")
    m = _mode([])
    m._relay_ws = _refusing("limit_check_unavailable", text, status=503)
    m.relay_dial({"instance_id": "ins_" + "2" * 32})
    assert "relay refused a connection: " + text in capsys.readouterr().err
    assert m.publish_status()["relay"] == {"code": "limit_check_unavailable", "text": text}


@pytest.mark.parametrize("raw", ["a\x85b", "a\x9bb", "a\u202eb", "a\u2066b", "a\u200fb", "a\x1bb", "a\nb", "a\x7fb"])
def test_the_proxy_strips_what_the_cli_strips(raw):
    """Nit 7: C1, bidi and other format characters are stripped too (the CLI's `_mesh_clean` rule), not only C0."""
    assert ipc.mesh_printable(raw) == "a b"
    assert amdx._mesh_clean(raw) == "ab"                                 # the CLI drops them; the proxy blanks them
    assert ipc.mesh_printable("Résumé — ok", 6) == "Résumé"


def test_the_proxy_says_only_printable_text(owner, capfd):
    m = _mode([])
    m.say("evil\u202etxt.exe \x9b31m red")
    err = capfd.readouterr().err
    assert "\u202e" not in err and "\x9b" not in err and "evil txt.exe" in err


def test_a_registry_text_with_controls_is_cleaned_before_it_is_kept(owner, capsys):
    m = _mode([])

    class Reg:
        def request(self, *a, **k):
            return 429, {"error": {"code": "relay_link_limit", "message": "too\u202e many\x85 links\u2067"}}
    m.reg, m._key = Reg(), "k"
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", "/x", auth="key")
    assert str(ei.value) == "too  many  links "
