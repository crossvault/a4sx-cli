"""The ipc-proxy's side of the registration challenge (a4sx-protocol mesh registry v0.12.15 §4.3a, §2.5, §6.2; #3138).

A proxy whose clock was off failed its registration (the timestamp form of the registration `proof` accepts ±120 s
and gives the proxy no time to correct from) and showed a false "own sign-in failing". It now fetches a challenge
right before each registration and signs it (`c1.new.<challenge>.<sig>`, label `a4sx-mesh-reg/1`), so registration
doesn't depend on its clock; the later PoPs keep their bounded Date offset (#3041/#3137, at most 3600 s).

Real sockets and real keys: MeshMode nodes (system openssl) against tests/_mesh_fake_registry.py, which speaks c1
(single use, bound to mesh and key, 120 s on its own clock), checks the certificate's notBefore per form (+3600 s c1,
+120 s timestamp) and can act as an OLDER registry (404 on the route, 405, 403 scope_denied). The clock skew is the
fake registry's (`pop_clock_offset`: its PoP window, its challenge clock, its notBefore check and its Date header),
set BEFORE the proxy starts, so the proxy's certificate is made at a clock that is off against the registry's.
"""
from __future__ import annotations

import base64
import hashlib
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from tests.test_ipc_proxy_mesh import FAST, MESH, StubHost, ipc, wait_for  # noqa: F401
from tests._mesh_fake_registry import FakeRegistry, unb64u

SIGNIN_FAILING = "own sign-in to the registry is failing"
UNBOUNDED = "which is more than a4sx corrects for, so this cell can't reach the mesh"
ROUTE = f"/meshes/{MESH}/registration-challenge"


@pytest.fixture(autouse=True)
def clean_store(tmp_path, monkeypatch):
    """Tier (c) refuses while any a4sx sign-in is stored: give every test an empty config home."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture
def reg():
    r = FakeRegistry()
    yield r
    r.close()


@pytest.fixture
def node(tmp_path, reg):
    made = []

    def make(name="alice", start=True, timing=None):
        host = StubHost(name)
        mc = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
              "key_root": str(tmp_path / "keys" / name), "agent": name, "listen": None, "allow_loopback": True,
              "timing": dict(FAST, **(timing or {}))}
        m = ipc.MeshMode(host, mc)
        host.mesh = m
        m.said = []
        real_say = m.say
        m.say = lambda text: (m.said.append(text), real_say(text))
        made.append(m)
        if start:
            m.start()
            assert m.started.wait(45), host.events
        return m

    yield make
    for m in made:
        m.stop()


def _challenge_calls(reg):
    return [c for c in reg.calls if c == ("POST", ROUTE)]


def _no_false_signin_failure(m):
    assert getattr(m, "auth_error", None) in (None, "clock_skew"), m.auth_error
    assert getattr(m, "auth_error", None) != "pop_invalid"
    assert not [k for k, _ in m.host.local if k == "mesh-auth-failed"], m.host.local
    assert not [s for s in m.said if SIGNIN_FAILING in s], m.said


# ---- the wire: what the proxy signs -----------------------------------------------------------------------------
def test_the_c1_proof_signs_the_spec_bytes_under_its_own_label(tmp_path):
    ident = ipc.MeshIdentity(str(tmp_path))
    challenge = base64.urlsafe_b64encode(b"\x01" * 57).decode().rstrip("=")      # 76 characters, like the registry's
    body = b'{"aid":"x"}'
    proof = ipc.mesh_reg_challenge_proof(ident, f"/meshes/{MESH}/instances", challenge, body)
    head, sig = proof.rsplit(".", 1)
    assert head == f"c1.new.{challenge}" and len(sig) == 86
    msg = (f"a4sx-mesh-reg/1\nPOST\n/meshes/{MESH}/instances\n{challenge}\n" + hashlib.sha256(body).hexdigest()).encode()
    assert ipc.mesh_reg_challenge_input("POST", f"/meshes/{MESH}/instances", challenge, body) == msg
    ed25519.Ed25519PublicKey.from_public_bytes(ident.spki[12:]).verify(unb64u(sig), msg)   # raises if not
    # never the §4.3 label: a c1 signature never verifies as a PoP and the other way round
    assert not msg.startswith(b"a4sx-mesh-pop/1")


@pytest.mark.parametrize("bad", ["A" * 42, "A" * 129, "A" * 42 + "=", "A" * 42 + "+", "", None, 7])
def test_a_challenge_outside_the_grammar_is_never_signed(tmp_path, bad):
    ident = ipc.MeshIdentity(str(tmp_path))
    with pytest.raises(ipc.MeshError) as ei:
        ipc.mesh_reg_challenge_proof(ident, "/p", bad, b"")
    assert ei.value.code == "bad_answer"


def test_the_certificates_not_before_is_this_hosts_time_when_it_was_made(tmp_path):
    t0 = time.time()
    ident = ipc.MeshIdentity(str(tmp_path))
    nb = ipc.mesh_cert_not_before(ident.cert_der)
    assert nb is not None and t0 - 2 <= nb <= time.time() + 1
    assert nb == FakeRegistry.cert_not_before(base64.urlsafe_b64encode(ident.cert_der).decode().rstrip("="))
    assert ipc.mesh_cert_not_before(b"\x30\x00") is None and ipc.mesh_cert_not_before(b"") is None
    assert (ipc.MESH_CERT_AHEAD_C1_S, ipc.MESH_CERT_AHEAD_TS_S) == (3600, 120)


# ---- the happy path, the clock off BEFORE registration ----------------------------------------------------------
def test_a_proxy_ten_minutes_ahead_registers_with_a_challenge_and_its_pops_are_corrected(reg, node):
    reg.pop_clock_offset = -600           # the registry's clock 10 minutes behind this host's
    m = node()
    assert reg.reg_forms == ["c1"] and len(_challenge_calls(reg)) == 1
    p = reg.registrations[0]["proof"]
    assert p.startswith("c1.new.") and next(iter(reg.challenges_used)) in p
    # its certificate (made at this host's clock) starts ~600 s after the registry's now: the c1 allowance (3600 s)
    nb = ipc.mesh_cert_not_before(m.ident.cert_der)
    assert 480 <= nb - (time.time() + reg.pop_clock_offset) <= 3600
    # the mint's PoP took the Date offset (§4.3a "Every other PoP"), within the 3600 s cap
    assert abs(m.clock_offset_s + 600) <= 3
    assert [kw for k, kw in m.host.events if k == "mesh_clock_skew" and kw.get("code") == "ahead"]
    assert m.auth_error is None and m.local_fault() is None
    _no_false_signin_failure(m)


def test_a_proxy_three_hours_behind_registers_and_then_says_its_clock_is_too_far_off(reg, node):
    reg.pop_clock_offset = 3 * 3600       # the registry's clock 3 hours ahead of this host's
    m = node(start=False, timing={"backoff_start_s": 0.05, "backoff_max_s": 0.2})
    m.start()
    # registration needs no clock: the instance is there, in the challenge form
    assert wait_for(lambda: reg.instances, timeout=30), m.host.events
    assert reg.reg_forms and set(reg.reg_forms) == {"c1"}
    # the mint's PoP can't be corrected past an hour: the clock is named, never a sign-in failure
    assert wait_for(lambda: m.auth_error == "clock_skew", timeout=30), (m.auth_error, m.host.events[-10:])
    mints = lambda: len([c for c in reg.calls if c == ("POST", f"/meshes/{MESH}/credential")])  # noqa: E731
    assert wait_for(lambda: mints() >= 4, timeout=30)                  # the bootstrap keeps trying (its backoff) ...
    # ... the mint only: the registration took, so no retry spends another challenge (the account's allowance)
    assert reg.reg_forms == ["c1"] and len(_challenge_calls(reg)) == 1
    assert len([c for c in reg.calls if c == ("POST", f"/meshes/{MESH}/instances")]) == 1
    assert m.auth_error == "clock_skew" and m.local_fault() == "clock_skew"
    assert sum(UNBOUNDED in s for s in m.said) == 1, m.said               # said once over every retry
    assert abs(m.clock_skew_s - 3 * 3600) <= 3 and m.clock_offset_s == 0
    assert not m.started.is_set()
    _no_false_signin_failure(m)


# ---- 401 challenge_invalid: one new challenge, once ---------------------------------------------------------------
@pytest.mark.parametrize("reason", ["malformed", "scope", "expired", "used", "something_new"])
def test_challenge_invalid_fetches_a_new_challenge_and_registers_once_more(reg, node, reason):
    reg.challenge_invalid_next = [reason]
    m = node()
    assert len(_challenge_calls(reg)) == 2 and reg.reg_forms == ["c1"]
    ev = [kw for k, kw in m.host.events if k == "mesh_reg_challenge_invalid"]
    assert ev == [{"reason": reason, "again": False}]
    _no_false_signin_failure(m)
    assert m.auth_error is None


def test_the_proxy_hears_a_new_id_once(reg, node):
    m, heard = node(start=False), []
    m.host.mesh_cell_known = lambda: heard.append(m.iid)
    m.register()
    m.register()
    assert heard == [m.iid] and m.iid.startswith("ins_")


def test_a_second_challenge_invalid_in_a_row_is_reported_not_retried_again(reg, node):
    reg.challenge_invalid_next = ["used", "expired"]
    m = node(start=False)
    with pytest.raises(ipc.MeshError) as ei:
        m.register()
    e = ei.value
    assert e.code == "challenge_invalid" and e.status == 401 and str(e) == ipc.MESH_TEXT_CHALLENGE_INVALID
    assert len(_challenge_calls(reg)) == 2                                  # one retry, never a loop
    assert len([c for c in reg.calls if c == ("POST", f"/meshes/{MESH}/instances")]) == 2
    assert reg.instances == {} and reg.challenge_invalid_next == []
    assert [kw["again"] for k, kw in m.host.events if k == "mesh_reg_challenge_invalid"] == [False, True]
    assert m.auth_error is None and m.auth_error_count == 0                  # the challenge, not the sign-in
    _no_false_signin_failure(m)


def test_the_bootstrap_says_the_reported_one_once_and_comes_up_under_its_backoff(reg, node):
    reg.challenge_invalid_next = ["expired"] * 4                           # two registration attempts' worth
    m = node(timing={"backoff_start_s": 0.05, "backoff_max_s": 0.1})
    assert reg.reg_forms == ["c1"] and len(_challenge_calls(reg)) == 5
    said = [s for s in m.said if s.startswith("challenge_invalid: ")]
    # The text ends in a full stop, so the tail is a sentence of its own
    assert said == ["challenge_invalid: The session's registration challenge wasn't valid (malformed, expired, already "
                    "used, or not for this mesh and key). The proxy will fetch a new one. Mesh mode is off until it "
                    "registers (still trying; local peers keep working)."], m.said
    assert ipc.MESH_TEXT_UP_AFTER_RETRY in m.said
    _no_false_signin_failure(m)


def test_the_text_is_the_specs_challenge_invalid_text_verbatim():
    assert ipc.MESH_TEXT_CHALLENGE_INVALID == (
        "The session's registration challenge wasn't valid (malformed, expired, already used, or not for this mesh "
        "and key). The proxy will fetch a new one.")


# ---- an older registry: the timestamp form ------------------------------------------------------------------------
def _old(reg, how):
    if how == "404":
        reg.reg_challenge = False
    elif how == "405":
        reg.challenge_route_answer = (405, "method_not_allowed")
    else:
        reg.challenge_route_answer = (403, "scope_denied")


@pytest.mark.parametrize("how", ["404", "405", "403 scope_denied"])
def test_a_registry_without_challenges_gets_the_timestamp_form_and_is_remembered(reg, node, how):
    _old(reg, how)
    m = node()
    assert reg.reg_forms == ["v1"] and reg.registrations[0]["proof"].startswith("v1.new.")
    assert len(_challenge_calls(reg)) == 1
    ev = [kw for k, kw in m.host.events if k == "mesh_reg_challenge_absent"]
    assert len(ev) == 1 and ev[0]["status"] == int(how[:3])
    m.register()                                                            # for the rest of this process
    assert len(_challenge_calls(reg)) == 1 and reg.reg_forms == ["v1", "v1"]
    _no_false_signin_failure(m)


def test_an_older_registry_with_the_clock_five_minutes_off_takes_the_date_offset_for_the_timestamp_form(reg, node):
    reg.reg_challenge = False
    reg.pop_clock_offset = 300            # the registry 5 minutes ahead: the first timestamp proof is refused
    m = node()
    assert reg.reg_forms[0] == "v1" and abs(m.clock_offset_s - 300) <= 3
    assert m.auth_error is None
    _no_false_signin_failure(m)


@pytest.mark.parametrize("answer", [(404, "mesh_not_found"), (403, "key_not_instance_capable"),
                                    (403, "member_inactive"), (401, "auth_invalid")])
def test_every_other_refusal_of_the_challenge_is_the_registrations_own(reg, node, answer):
    reg.challenge_route_answer = answer
    m = node(start=False)
    with pytest.raises(ipc.MeshError) as ei:
        m.register()
    assert (ei.value.status, ei.value.code) == answer
    assert not m.reg_challenge_absent and reg.registrations == []           # no timestamp-form fallback


def test_a_challenge_answer_without_a_usable_challenge_registers_nothing(reg, node, monkeypatch):
    m = node(start=False)
    real = m.reg.request

    def request(method, path, **kw):
        if path == ROUTE:
            return 200, {"challenge": "short", "expires_in": 120}
        return real(method, path, **kw)
    monkeypatch.setattr(m.reg, "request", request)
    with pytest.raises(ipc.MeshError) as ei:
        m.register()
    assert ei.value.code == "bad_answer" and reg.registrations == []


def test_no_time_is_read_from_the_challenge_answer(reg, node, monkeypatch):
    """`expires_in` is not a clock and the challenge is opaque: an answer whose expires_in is 0, or absent, still
    registers with that very challenge, byte for byte."""
    m = node(start=False)
    real = m.reg.request
    sent = []

    def request(method, path, **kw):
        st, r = real(method, path, **kw)
        if path == ROUTE and st == 200:
            sent.append(r["challenge"])
            r = {"challenge": r["challenge"]} if len(sent) == 1 else {"challenge": r["challenge"], "expires_in": 0}
        return st, r
    monkeypatch.setattr(m.reg, "request", request)
    m.register()
    m.register()
    assert reg.reg_forms == ["c1", "c1"]
    assert [b["proof"].split(".")[2] for b in reg.registrations] == sent


# ---- the certificate's notBefore ----------------------------------------------------------------------------------
def test_a_certificate_ten_minutes_ahead_fails_only_the_timestamp_form(reg, node):
    reg.reg_challenge = False
    reg.pop_clock_offset = -600
    m = node(start=False)
    with pytest.raises(ipc.MeshError) as ei:
        m.register()
    assert ei.value.code == "bad_pop_key"
    ev = [kw for k, kw in m.host.events if k == "mesh_reg_cert_ahead"]
    assert len(ev) == 1 and ev[0]["allowed_s"] == 120 and ev[0]["form"] == "ts" and 580 <= ev[0]["ahead_s"] <= 620
    reg.reg_challenge = True
    m.reg_challenge_absent = False
    m.register()                                                            # the same certificate, the c1 allowance
    assert reg.reg_forms == ["c1"]


def test_a_certificate_more_than_an_hour_ahead_fails_the_challenge_form_too(reg, node):
    reg.pop_clock_offset = -4000
    m = node(start=False)
    with pytest.raises(ipc.MeshError) as ei:
        m.register()
    assert ei.value.code == "bad_pop_key"
    ev = [kw for k, kw in m.host.events if k == "mesh_reg_cert_ahead"]
    assert len(ev) == 1 and ev[0]["allowed_s"] == 3600 and ev[0]["form"] == "c1"
    assert reg.instances == {}


def test_a_mint_refused_for_another_reason_registers_again_before_the_next_try(reg, node):
    """A mint refused with pop_invalid that isn't the clock's (the registry doesn't know the instance any more, or
    its key moved) is followed by a registration again, as before."""
    m = node(start=False, timing={"backoff_start_s": 0.05, "backoff_max_s": 0.1})
    real, n = reg._pop_ok, []

    def pop_ok(header, iid, method, path, body, spki=None):   # the first two mints are refused, the clock agrees
        if iid != "new" and path.endswith("/credential") and len(n) < 2:
            n.append(1)
            return False
        return real(header, iid, method, path, body, spki)
    reg._pop_ok = pop_ok
    m.start()
    assert m.started.wait(45)
    assert len(n) == 2 and reg.reg_forms == ["c1", "c1", "c1"] and len(_challenge_calls(reg)) == 3


def test_a_bad_field_between_two_challenge_invalid_starts_the_count_again_within_two_challenges(reg, node):
    reg.client_info = False                       # an older console: os and client_version are unknown fields
    reg.challenge_invalid_next = ["expired"]      # the registry checks the fields first: bad_field spends nothing
    m = node(start=False)
    with pytest.raises(ipc.MeshError) as ei:      # bad_field, then challenge_invalid: the call's two challenges spent
        m.register()
    assert ei.value.code == "challenge_invalid" and str(ei.value) == ipc.MESH_TEXT_CHALLENGE_INVALID
    assert len(_challenge_calls(reg)) == 2 and m.client_info_refused
    # the bad_field retry reset "in a row": this challenge_invalid is the first of its row, said so
    assert [kw["again"] for k, kw in m.host.events if k == "mesh_reg_challenge_invalid"] == [False]
    m.register()                                  # the next call (the bootstrap's backoff) registers, without the fields
    assert len(_challenge_calls(reg)) == 3 and "os" not in reg.registrations[-1]


def test_each_register_call_fetches_at_most_two_challenges_and_the_next_call_starts_again(reg, node):
    """The cap is per register() call: a call reports its second challenge_invalid in a row after two challenges; the
    next call (the bootstrap's backoff) has its own two, and registers with the second."""
    reg.challenge_invalid_next = ["used", "used", "used"]
    m = node(start=False)
    with pytest.raises(ipc.MeshError) as ei:
        m.register()
    assert ei.value.code == "challenge_invalid" and len(_challenge_calls(reg)) == 2
    m.register()
    assert len(_challenge_calls(reg)) == 4 and reg.reg_forms == ["c1"] and reg.instances
    assert [kw["again"] for k, kw in m.host.events if k == "mesh_reg_challenge_invalid"] == [False, True, False]
