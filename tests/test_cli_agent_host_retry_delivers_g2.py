"""#2309 G2 (found on real Windows): the message that retries a failed start goes to Claude once the cell runs.

Before, the first message after a failed start retried it but was itself refused ("this message wasn't sent: send it
again once «X» is running"), so the person typed it twice. Now that message is shown at once with a short note in its
turn (AGENT_HOST_TEXT_RETRYING), queued on the new session and sent exactly once when it runs, as a restart's message
is (#2309). Unchanged: within the retry guard nothing starts and nothing is sent (RETRY_SOON); a second message while
it starts is STILL_STARTING; a cell that moved away gets the take-back question (#2315), never a retry; a retry held
for the reduced-isolation yes (#2304) gets the hold and the message isn't sent; a retry that fails again ends the
message's turn with the failure's text, and it is never sent later; a Delete while it starts drops it.
"""
from __future__ import annotations

import json
import time

from tests.test_cli_agent_host_p4_cell_last import (CHAT, URI, _client, _failing, _launches, _prompt, amdx,  # noqa: F401
                                                    host)


def _users(h):
    p = h.dir / "stdin-alpha.jsonl"
    lines = [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
    return [m["message"]["content"][0]["text"] for m in lines if m.get("type") == "user"]


def _echo(c, seq):
    return c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")


def _send(c, text):
    seq = _prompt(c, text)
    env = _echo(c, seq)
    return env, (env.get("action") or {}).get("turnId")


def _end(c, tid, timeout=20):
    return c.wait(lambda e: e["channel"] == CHAT and e["action"].get("turnId") == tid and e["action"]["type"] in (
        "chat/turnComplete", "chat/error", "chat/turnCancelled"), timeout=timeout, what="turn end")["action"]


def _note(c, tid):
    return c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/responsePart" and
                  e["action"]["part"].get("kind") == "systemNotification", what="the note")["action"]["part"]["content"]


def test_the_text_is_pinned():
    assert amdx.AGENT_HOST_TEXT_RETRYING.format(name="alpha", why="it refused") == (
        "«alpha» couldn't start before (it refused); a4sx is starting it again now, and your message goes to it once "
        "it runs. If it fails again, this session says why.")


def test_the_retrying_message_is_delivered_once_after_ready(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch)
    first = host.by_uri[URI]
    why = amdx._ahp_text(first.ended, 4000)
    refuse.unlink()   # fixed in a terminal
    env, tid = _send(c, "hello")
    assert "rejectionReason" not in env                    # accepted: shown at once
    assert _note(c, tid) == amdx.AGENT_HOST_TEXT_RETRYING.format(name="alpha", why=why)
    assert _end(c, tid)["type"] == "chat/turnComplete"     # the retried message's own turn completes
    n = host.by_uri[URI]
    assert n is not first and n.tries == 2 and _launches(host) == 2
    time.sleep(0.3)
    assert _users(host) == ["hello"]                       # Claude's stdin: exactly once
    turns = host.snapshot(CHAT)["state"]["turns"]
    assert [t["message"]["text"] for t in turns] == ["start", "hello"]   # each message once in the chat
    assert _turned(c, "hello again") == "chat/turnComplete" and _users(host) == ["hello", "hello again"]


def _turned(c, text):
    _env, tid = _send(c, text)
    return _end(c, tid)["type"]


def test_a_retry_that_fails_again_never_sends_it(host, tmp_path, monkeypatch):
    c, _refuse = _failing(host, tmp_path, monkeypatch)   # the refusal stays
    env, tid = _send(c, "hello")
    assert "rejectionReason" not in env
    end = _end(c, tid)
    assert end["type"] == "chat/error"
    assert "nobody has accepted that for this cell on this computer yet" in end["part"]["error"]["message"]
    assert _launches(host) == 2
    n = host.by_uri[URI]
    assert n.queued is None and n.turn is None
    time.sleep(0.3)
    assert _users(host) == []


def test_within_the_guard_nothing_starts_and_nothing_is_sent(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch, guard=60.0)
    first = host.by_uri[URI]
    refuse.unlink()
    env, _tid = _send(c, "hello")
    assert env["rejectionReason"].startswith("«alpha» isn't running (") and \
        env["rejectionReason"].endswith("This message wasn't sent.")
    time.sleep(0.3)
    assert _launches(host) == 1 and host.by_uri[URI] is first and _users(host) == []


def test_a_second_message_while_the_retry_starts_is_still_starting(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch)
    refuse.unlink()
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "0.4")
    env, tid = _send(c, "hello")
    assert "rejectionReason" not in env
    env2, _ = _send(c, "and this")
    assert env2["rejectionReason"] == amdx.AGENT_HOST_TEXT_STILL_STARTING.format(name="alpha")
    seq = c.dispatch(CHAT, {"type": "chat/pendingMessageSet", "kind": "queued", "id": "p1",
                            "message": {"text": "queued too", "origin": {"kind": "user"}}})
    assert _echo(c, seq)["rejectionReason"] == amdx.AGENT_HOST_TEXT_STILL_STARTING.format(name="alpha")
    assert _end(c, tid)["type"] == "chat/turnComplete"
    time.sleep(0.3)
    assert _users(host) == ["hello"]


def test_a_delete_while_the_retry_starts_drops_it(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch)
    refuse.unlink()
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "0.4")
    env, _tid = _send(c, "hello")
    assert "rejectionReason" not in env
    n = host.by_uri[URI]
    assert c.request("disposeSession", {"channel": URI})["result"] is None
    assert n.done_ev.wait(15)
    time.sleep(0.55)   # past the moment it would have answered
    assert n.queued is None and not n.ready and _users(host) == []


def test_a_moved_away_cell_gets_the_take_back_question_never_a_retry(host, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", 0.0)
    moved = tmp_path / "moved"
    moved.write_text("")
    monkeypatch.setenv("AHP_FAKE_MOVED_FILE", str(moved))
    c = _client(host)
    c.request("subscribe", {"channel": URI})
    c.request("subscribe", {"channel": CHAT})
    _prompt(c, "start")
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/creationFailed", what="the question")
    first = host.by_uri[URI]
    end = time.time() + 15
    while not host.retryable(first) and time.time() < end:
        time.sleep(0.05)
    env, _tid = _send(c, "hello")
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_TAKE_BACK_WAITS.format(why=amdx._ahp_text(first.ended, 4000))
    time.sleep(0.3)
    assert _launches(host) == 1 and host.by_uri[URI] is first and _users(host) == []


def test_a_retry_without_the_reduced_isolation_yes_gets_the_hold_and_isnt_sent(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch)
    refuse.unlink()
    monkeypatch.setattr(amdx, "_ahp_consent_check", lambda cell, opts: {"detail": None})   # the yes is missing
    env, tid = _send(c, "hello")
    assert "rejectionReason" not in env
    end = _end(c, tid)
    n = host.by_uri[URI]
    assert end["type"] == "chat/error" and end["part"]["error"] == {
        "errorType": "consentNeeded",
        "message": amdx.AGENT_HOST_TEXT_CONSENT_NOT_SENT.format(name="alpha", cmd=n._consent_cmd())}
    time.sleep(0.5)
    assert n.consent_wait and not n.started and n.queued is None
    assert _launches(host) == 1 and _users(host) == []
