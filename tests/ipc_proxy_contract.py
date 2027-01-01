"""The ipc-proxy's observable contract that outlives one implementation (Go ipc-proxy M0, #2154; conformance plan
§2.2-§2.3, coexistence.md §4).

Two surfaces other code reads by text, so a second implementation (the Go proxy) must produce them exactly:

* STDERR — the lines `a4sx launch` greps in the proxy's stderr (amdx `_mesh_off_watch`, CLI 0.22.2): mesh mode
  turned off with a reason, the bootstrap retry, and mesh mode on after a retry.
* EVENTS — the declared subset of `proxy.log` (one JSON object per line: `t`, `proxy`, `ev`, then the fields).
  The conformance suite asserts only on these events and fields; every other event is implementation-internal
  and may differ (zygote and fork internals, link chatter). A field listed here must be present on every line of
  that event the declared call sites write; extra fields are allowed.

Plain data, no pytest, so tools and the Go side's test generator can read it. Version this with the spec
(specs/ipc-proxy-events is the long form, conformance plan §2.3)."""
from __future__ import annotations

CONTRACT_VERSION = 1

#: every proxy.log line has these (Proxy.event)
EVENT_BASE = ("t", "proxy", "ev")

#: event name -> the fields every line of it carries (beyond EVENT_BASE)
EVENTS = {
    # process
    "start": ("aid", "launch", "island", "local"),
    "harness": (),
    "harness_ambiguous": (),
    "identity_adopted": ("aid",),
    "config_ignored": ("key",),
    # local side: mirrors, links, routes (spec.md A §3)
    "mirror_up": ("name",),
    "route": ("name",),
    "link_up": ("peer",),
    "link_down": ("peer",),
    "link_refused": ("peer", "reason"),
    "link_unneeded": ("peer",),
    "ann_refused": (),
    "flows": (),
    "flow_widened": (),
    # messages, refusals and receipts (spec.md A §3.9, §3.13, §6)
    "sent": ("msg_id", "to", "via", "rcpt"),
    "outcome": ("dir", "peer", "peer_id", "msg_id", "status"),
    "drop": ("reason",),
    "nack_local": ("reason", "name", "msg_id"),
    "nack_rx": ("reason",),
    "nack_ignored": (),
    "gate_refused": ("peer", "code"),
    "rate_limited_total": ("peer", "msg_id"),
    "deliver_uncertain": ("peer", "msg_id"),
    "rcpt_replayed": ("peer", "msg_id", "status"),
    # the sender's queue and redelivery (#2165, #2170, #2171, #2177)
    "queued": ("name", "msg_id"),
    "dequeued": ("name", "msg_id"),
    "drain_requeued": ("peer", "msg_id"),
    "sent_requeued": ("peer", "msg_id"),
    # Claude Code's own message receipts and send-time notices (#2164)
    "native_receipt": ("name", "msg_id", "status", "ok"),
    "sender_notice_taken": ("name",),
    "sender_notice_fallback": ("name", "ok"),
    # mesh (spec.md B)
    "mesh_link_up": ("peer",),
    "mesh_stopped": ("code",),
    "access_rules": ("mode", "ok"),
    "policy_reach_changed": ("lost", "gained"),
    "traffic_policy": ("policy",),
    "mesh_notice_presence_muted": ("peer", "code"),   # #2152: presence notices are off unless opted in
    # agent-host hold (spec.md A §5.3)
    "host_held": ("hid",),
    "host_control_closed": (),
    "host_hold_closed": (),
}

#: events a scenario may read only from the Python proxy (zygote / fork internals: Go re-executes itself)
PY_ONLY_EVENTS = ("zygote_up",)

#: the `outcome.status` values a reader may see (`a4sx mesh deliveries`, the conformance invariants)
OUTCOME_STATUSES = ("sent", "queued", "unconfirmed", "inbox", "held", "released", "denied", "expired", "refused", "dropped",
                    "lost", "timeout", "untracked", "tool")

#: the proxy.log events `a4sx cell diagnose` reports as problems (amdx `CELL_DIAG_ERROR_EVENTS`, CLI 0.38.0), and the
#: only fields it shows (amdx `_CELL_DIAG_FIELDS`, field -> shape). The fields are optional: a line without one shows
#: without it, so only the names and shapes are the contract.
DIAGNOSE_EVENTS = (
    "drop", "gate_refused", "nack_local", "nack_rx", "nack_ignored", "link_refused", "dial_refused", "dial_failed",
    "ann_refused", "relay_declined", "relay_dial_failed", "relay_conn_error", "relay_listen_failed",
    "mesh_link_refused", "mesh_handshake_refused", "mesh_fail_closed", "mesh_client_update_required", "mesh_stopped",
    "mesh_peers_unavailable", "mint_failed", "publish_failed", "registry_error", "sync_error", "link_send_failed",
    "mirror_error", "mirror_lost", "mirror_deliver_unavailable", "harness_ambiguous", "harness_no_key",
    "rcpt_untracked", "revocations_failed", "notice_dropped", "mesh_clock_skew", "mesh_part_failed")
#: plus `access_rules` (its last line, and every one with ok false)
DIAGNOSE_RULES_EVENT = "access_rules"
DIAGNOSE_FIELDS = {"peer": "id", "name": "id", "msg_id": "id", "reason": "code", "code": "code", "error": "code",
                   "status": "code", "mode": "code", "http": "int", "policy_rev": "int", "ok": "bool", "out": "bool",
                   "why": "code", "mint": "code", "detail": "code"}   # 11-30: what paused a cell (its list or its own token)

#: the stderr lines `a4sx launch` greps (amdx `_MESH_OFF_RE`, `_MESH_RETRY_TAIL`, `_MESH_UP_RE`), and an example of
#: each as the proxy writes it today
STDERR = {
    "mesh_off_re": r"^ipc-proxy: mesh: (.+?)(?:; mesh mode is off|(?<=\.) Mesh mode is off)\b",
    "mesh_retry_tail": "; mesh mode is off until it registers (still trying",
    # CLI 0.59.165: after a reason that ends in a full stop, the tail is its own sentence
    "mesh_retry_tail_sentence": " Mesh mode is off until it registers (still trying",
    "mesh_up_re": r"^ipc-proxy: mesh: mesh mode is on\b",
}
STDERR_EXAMPLES = {
    "off": "ipc-proxy: mesh: openssl: no openssl found; mesh mode is off (local peers keep working)",
    "off_session": "ipc-proxy: mesh: mesh_inactive: that mesh is not active; mesh mode is off for this session "
                   "(local peers keep working)",
    "retry": "ipc-proxy: mesh: registry_unreachable: timed out; mesh mode is off until it registers (still trying; "
             "local peers keep working)",
    "up_after_retry": "ipc-proxy: mesh: mesh mode is on: registered after all",
    "retry_sentence": "ipc-proxy: mesh: challenge_invalid: The session's registration challenge wasn't valid (malformed, "
                      "expired, already used, or not for this mesh and key). The proxy will fetch a new one. Mesh mode "
                      "is off until it registers (still trying; local peers keep working).",
    "off_session_sentence": "ipc-proxy: mesh: bad_pop_key: The session's key wasn't accepted. Mesh mode is off for this "
                            "session (local peers keep working).",
}
