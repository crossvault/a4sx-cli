"""What a cell's question to its person is made of (ipc_proxy.hc_question_item), the check for known forms of keys (the same list
as the CLI's), and the limits on disk (HcQuestionLimits)."""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from tests._builders import load_python_module

CLI = Path(__file__).resolve().parents[1] / "cli"
ipc = load_python_module(CLI / "ipc_proxy.py", "ipc_proxy_question_item", cache=False)
amdx = load_python_module(CLI / "amdx.py", "amdx_question_item", cache=False)
NOW, HOUR, DAY = 1_800_000_000, 3600, 86400
BASE = {"cell": "shop", "where": "team", "host": "h", "asked_at": NOW}
YES = {"question": "May I do it?", "after": "I do it once."}


def refused(**kw):
    with pytest.raises(ipc.HcRefused) as e:
        ipc.hc_question_item(**{**YES, **kw}, **BASE)
    return e.value.step


# --- the texts --------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["question", "after"])
@pytest.mark.parametrize("bad", ["", "  \n\t ", "\x00\u202e", None, 7, ["x"], "\ud800"])
def test_a_required_text_is_there_and_is_a_text(field, bad):
    assert refused(**{field: bad}) == "bad_text"


def test_what_happens_after_a_yes_cant_be_left_out():
    with pytest.raises(TypeError):
        ipc.hc_question_item("May I?", **BASE)


@pytest.mark.parametrize("sign", ["\u200b", "\u2060", "\ufeff", "\u00ad", "\u3164", "\u2800", "\u115f", "\U000e0100"])
@pytest.mark.parametrize("where", ["question", "after", "context", "name", "value"])
def test_a_sign_nobody_can_see_is_refused(where, sign):
    kw = {"facts": [{"name": "n", "value": "v", where: f"a{sign}b"}]} if where in ("name", "value") else {where: f"a{sign}b"}
    assert refused(**kw) == "bad_text"


def test_emoji_and_scripts_that_need_a_joiner_are_fine():
    t = "\U0001f469\u200d\U0001f4bb \u2764\ufe0f \u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 " + ipc.HC_SUBDIVISION_FLAGS[0]
    assert ipc.hc_question_item("ok " + t, t, **BASE)["questions"][0]["options"][0]["note"] == t


@pytest.mark.parametrize("facts", ["x", {"name": "n"}, [["n", "v"]], [{"name": "n"}], [{"name": "n", "value": "v", "x": "y"}],
                                   [{"name": "", "value": "v"}], [{"name": "n", "value": ""}]])
def test_facts_have_exactly_a_name_and_a_value(facts):
    assert refused(facts=facts) == "bad_text"


def test_no_choices_can_be_given():
    with pytest.raises(TypeError):
        ipc.hc_question_item(**YES, choices=["Yes", "Always"], **BASE)


def test_a_body_over_the_relays_cap_is_refused():
    big = ipc.hc_question_item("q" * 1000, "a" * 500, "c" * 1000, [{"name": "n", "value": "v" * 800}] * 6, **BASE)
    ipc.hc_question_fits(big, 65536)
    with pytest.raises(ipc.HcRefused) as e:
        ipc.hc_question_fits(ipc.hc_question_item("\U0001f600" * 1000, "\U0001f600" * 500, "\U0001f600" * 1000, **BASE), 16384)
    assert e.value.step == "too_long"


# --- known forms of keys: one list -----------------------------------------------------------------------------------------
A20, A40 = "Ab3" * 7, "aB3d" * 10
JWT = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"])
FORMS = {"github": "ghp_" + "aB3d" * 9, "github fine": "github_pat_" + A40, "openai": "sk-proj-" + A40, "openai old": "sk-" + "aB3d" * 12,
         "anthropic": "sk-ant-api03-" + A40, "google": "AIza" + "aB3d5" * 7, "google oauth": "ya29." + A40, "slack": "xoxb-1234567890-" + A20,
         "aws": "AKIA" + "ABCD1234" * 2, "stripe": "sk_live_" + "aB3d" * 6, "webhook": "whsec_" + "aB3d" * 8, "groq": "gsk_" + A40,
         "xai": "xai-" + A40, "jwt": JWT, "url": "https://bob:hunter2pass@example.com/x",
         "pem": "-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n" * 3 + "-----END PRIVATE KEY-----"}


def test_the_list_of_key_forms_is_the_clis():
    assert ipc.HC_KEY_FORMS == (amdx._SR_V2_KEYS, amdx._SR_CLASSIC_KEYS, amdx._SR_GLUED)


@pytest.mark.parametrize("form", FORMS)
def test_both_sides_find_the_same(form):
    text = f"Use {FORMS[form]} for it?"
    _out, counts, _hits = amdx.scrub_detail(text, "secrets-only")
    assert counts and ipc.hc_has_secret(text)


# a password or a key that only its name gives away: one list of examples, both checks give the same answer
NAMED = [
    "password=Sommer2026xyz",
    "password=hunter2",
    "password = \"Sommer 2026\"",
    "Password: Sommer2026xyz",
    "--password Sommer2026xyz",
    "passwd=x8Kq2z",
    "DB_PASSWORD=Sommer2026xyz",
    "MYSQL_PWD=Sommer2026xyz",
    "passphrase=correct-horse-battery",
    "{\"password\": \"Sommer2026xyz\"}",
    "API_KEY=abcdef1234567890abcdef",
    "api_key=abcdef1234567890abcdef",
    "apikey: abcdef1234567890abcdef",
    "api-key=abcdef1234567890abcdef",
    "OPENAI_API_KEY='abcdef1234567890abcdef'",
    "client_secret=abcdef1234567890",
    "SECRET=abcdef1234567890",
    "AUTH_TOKEN=abcdef1234567890abcdef",
    "access_token=abcdef1234567890abcdef",
    "https://x.example/?token=abcdef1234567890abcdef",
    "Authorization: Bearer abcdef1234567890abcdef",
    "authorization: bearer abcdef1234567890abcdef",
    "curl -H \"Authorization: Bearer abcdef1234567890abcdef\"",
    "Bearer abcdef1234567890abcdef",
    "Authorization: Basic dXNlcjpwYXNzd29yZA==",
    "X-API-Key: abcdef1234567890abcdef",
    "password=123456",
    "password: required",
]
NOT_NAMED = [
    "password=",
    "password=$DB_PASSWORD",
    "password=***",
    "Reset the password of the test account?",
    "my password is Sommer2026",
    "token: 4096",
    "max_tokens=4096",
    "tokens used: 12000",
    "password_length=12",
    "api_key_env=OPENAI_API_KEY",
    "public_key=abcdef1234567890abcdef",
    "Send it with a Bearer token?",
    "Authorization: required",
    "Is the secret: rotate or keep?",
    "API key: rotate it or keep it?",
    "key=value",
]


@pytest.mark.parametrize("text", NAMED + NOT_NAMED)
def test_a_named_secret_is_found_by_both_or_by_neither(text):
    want = text in NAMED
    assert bool(amdx.scrub_detail(text, "secrets-only")[1]) is want and ipc.hc_has_secret(text) is want


@pytest.mark.parametrize("field", ["question", "after", "context", "name", "value"])
@pytest.mark.parametrize("text", ["password=Kx81", "API_KEY=abcd1234efgh", "Authorization: Bearer abcd1234efgh"])
def test_a_refusal_never_repeats_what_it_found(field, text):
    kw = {"facts": [{"name": "n", "value": "v", field: text}]} if field in ("name", "value") else {field: text}
    with pytest.raises(ipc.HcRefused) as e:
        ipc.hc_question_item(**{**YES, **kw}, **BASE)
    assert e.value.step == "looks_like_secret" and "".join(map(str, e.value.args)) == "looks_like_secret" and str(e.value) == "looks_like_secret"


@pytest.mark.parametrize("field", ["question", "after", "context", "name", "value"])
def test_a_key_in_any_text_is_refused(field):
    k = "sk_live_" + "aB3d" * 6
    kw = {"facts": [{"name": "n", "value": "v", field: k}]} if field in ("name", "value") else {field: k}
    assert refused(**kw) == "looks_like_secret"


def test_a_key_split_by_a_sign_that_is_taken_out_is_found():
    assert refused(after="sk_li\u202eve_" + "aB3d" * 6) == "looks_like_secret"


@pytest.mark.parametrize("text", ["May I run task-abcdefghijklmnopqrstuvwxyz12 now?", "Delete commit 4c7c64c14076d831ee3c6ff42f65a66d1f117f8e?",
                                  "Open https://example.com/a?b=c", "Reset the password of the test account?"])
def test_everyday_texts_are_no_keys(text):
    assert not ipc.hc_has_secret(text) and not amdx.scrub_detail(text, "secrets-only")[1]


# --- the limits, on disk ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def lim(tmp_path):
    return Lim(tmp_path / "human-questions.json")


class Lim:
    def __init__(self, path):
        self.path, self.now, self.events = path, NOW, []
        self.open()

    def open(self):
        self.l = ipc.HcQuestionLimits(str(self.path), lambda: self.now, lambda kind, **kw: self.events.append(kind))

    def ask(self, n=0, **kw):
        it = ipc.hc_question_item(**{**YES, "question": f"May I do {n}?", **kw}, **BASE)
        try:
            self.l.take(it)
        except ipc.HcRefused as e:
            return e.step
        return it


def test_six_an_hour_and_twenty_a_day_also_after_a_restart(lim):
    n = 0
    for _hour in range(3):
        for _ in range(6):
            assert isinstance(lim.ask(n), dict)
            n += 1
        lim.open()
        assert lim.ask(99) == "too_many"
        lim.now += HOUR
    assert isinstance(lim.ask(18), dict) and isinstance(lim.ask(19), dict) and lim.ask(20) == "too_many"
    lim.now = NOW + DAY - 1
    lim.open()
    assert lim.ask(21) == "too_many"
    lim.now += 1
    assert isinstance(lim.ask(22), dict)


def test_the_same_question_not_for_a_day_after_a_no(lim):
    it = lim.ask()
    assert isinstance(lim.ask(), dict)                 # without a No it may ask again
    lim.l.said_no(it)
    lim.open()
    assert lim.ask() == "same_question"
    lim.now += DAY - 1
    assert lim.ask() == "same_question"
    lim.now += 1
    assert isinstance(lim.ask(), dict)


@pytest.mark.parametrize("other", [{"after": "I do it twice."}, {"context": "x"}, {"facts": [{"name": "n", "value": "v"}]}])
def test_every_text_counts_for_the_same_question(lim, other):
    lim.l.said_no(lim.ask())
    assert lim.ask() == "same_question" and isinstance(lim.ask(**other), dict)


def test_the_file_is_private_small_and_holds_no_text(lim):
    for i in range(6):
        lim.l.said_no(lim.ask(i, question=f"MARKER number {i}?"))
    raw = lim.path.read_text()
    assert "MARKER" not in raw and "do it" not in raw and len(raw) < ipc.HC_QUESTION_FILE_MAX
    if os.name == "posix":
        assert stat.S_IMODE(lim.path.stat().st_mode) == 0o600
    doc = json.loads(raw)
    other = Lim(lim.path.with_name("other.json"))
    other.l.said_no(other.ask(0, question="MARKER number 0?"))
    assert doc["no"][0][0] not in other.path.read_text()   # another key, so another mark for the same question


@pytest.mark.parametrize("bad", ["", "{", "[]", "{}", '{"v": 2}', "x" * 200_000, None, "future", "short key", "padded"])
def test_a_damaged_file_never_lifts_a_limit(lim, bad):
    lim.l.said_no(lim.ask())
    if bad is None:
        lim.path.unlink()
        lim.path.mkdir()                                 # there, but not readable as a file
    else:
        doc = json.loads(lim.path.read_text())
        lim.path.write_text(json.dumps({**doc, "asked": ["x"]}) if bad == "future" else json.dumps({**doc, "key": "ab"}) if bad == "short key"
                            else json.dumps(doc) + " " * ipc.HC_QUESTION_FILE_MAX if bad == "padded"
                            else bad)
    lim.open()
    assert lim.ask() == "too_many" and lim.ask(5) == "too_many"
    assert lim.events == ["question_limits_damaged"] + ["question_limits_unwritten"] * (bad is None)
    lim.now += 3600 - 1
    assert lim.ask(5) == "too_many"
    if bad is not None:
        lim.open()
        assert lim.ask(5) == "too_many" and lim.events == ["question_limits_damaged"]   # written anew, with the same wait
        lim.now += 1
        assert isinstance(lim.ask(), dict)               # the question the person said No to as well: the file's Nos are gone


def test_a_full_list_of_nos_asks_nothing_and_drops_none(lim):
    lim.ask()
    doc = json.loads(lim.path.read_text())
    room = ipc.HC_QUESTION_NOS_MAX - ipc.HC_QUESTION_OPEN_MAX
    lim.path.write_text(json.dumps({**doc, "asked": [], "no": [[f"m{i}", NOW] for i in range(room)]}))
    lim.open()
    it = lim.ask(1)
    assert isinstance(it, dict)
    lim.l.said_no(it)
    assert lim.ask(2) == "too_many" and len(json.loads(lim.path.read_text())["no"]) == room + 1 and not lim.events


def test_what_cant_be_counted_isnt_asked(lim, monkeypatch):
    def full(*a):
        raise OSError("disk full")
    monkeypatch.setattr(ipc, "pf_write_private", full)
    assert lim.ask() == "not_available"
    assert "question_limits_unwritten" in lim.events


def test_a_no_counts_even_where_it_cant_be_written(lim, monkeypatch):
    it = lim.ask()
    monkeypatch.setattr(ipc, "pf_write_private", lambda *a: (_ for _ in ()).throw(OSError()))
    lim.l.said_no(it)
    monkeypatch.undo()
    assert lim.ask() == "same_question"
    assert isinstance(lim.ask(1), dict)                 # this one writes the No as well
    lim.open()
    assert lim.ask() == "same_question"


def test_a_clock_that_was_ahead_never_makes_a_limit_longer(lim):
    lim.now = NOW + 30 * DAY
    for i in range(6):
        lim.ask(i)
    lim.now = NOW
    assert lim.ask(7) == "too_many"
    lim.now = NOW + HOUR
    assert isinstance(lim.ask(8), dict)
