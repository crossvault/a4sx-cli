# `peer_notice` Wire Protocol Specification

Status: Draft extension to the `a4sx` proxy wire protocol (`v: 1`).

## Purpose

`op: "peer_notice"` lets a receiving cell proxy send a tiny, fixed-code status hint back to the sender proxy of an already-delivered message over the authenticated link (for example, that the receiver read the message and its answer is waiting for its person's yes).

It is strictly advisory: it carries no free text, never wakes or starts any agent process, and is safely ignored by older `a4sx` proxies.

## Frame Format

```json
{"v": 1, "op": "peer_notice", "code": "answer_pending", "msg_id": "<msg_id>"}
```

| Field | Type | Max size / validation | Description |
|---|---|---|---|
| `v` | integer | Must equal `1` | Wire protocol version. Any other value is ignored. |
| `op` | string | `"peer_notice"` | Frame operation name. |
| `code` | string | ≤ 32 ASCII bytes; fixed enum | Allowed values: `"answer_pending"` ONLY. Any unknown code is silently dropped. |
| `msg_id` | string | 1–96 chars (`^[A-Za-z0-9._:-]{1,96}$`) | Must match an active outbound delivery sent to this exact link. |

Unknown fields at any level MUST be ignored by receivers. Any free-text field (such as `text`, `body`, `note`, or `message`) MUST NOT be rendered, forwarded to an agent, or echoed into logs.

Total frame size is bounded by `MaxLine` as with all `v: 1` proxy frames.

## Allowed `code` Enum

| `code` | Meaning | Receiver wording (rendered locally in receiver's own words) |
|---|---|---|
| `"answer_pending"` | Receiver read `msg_id`; an answer waits for its person's approval. | `«{peer}» has read your message. Its answer waits for its person's yes.` |

No other `code` values are defined or accepted in this version.

## Receiver Enforcement Rules

1. **Authorization (mesh policy):** Only a peer currently allowed by mesh policy to write to the receiver may emit an accepted `peer_notice`. Local denies/blocks reject the notice silently without consuming reply-window slots.
2. **Matching outbound delivery & deduplication:** The `msg_id` must match an in-flight/tracked outbound delivery whose link matches the sender link. At most one notice per `msg_id` is rendered.
3. **Rate limits:** Receivers enforce both:
   - Per-peer token bucket: burst `2`, sustained `10` frames/min.
   - Global token bucket: burst `10`, sustained `60` frames/min.
   Frames exceeding either bucket are silently dropped.
4. **Silent drop on invalid/unknown input:** Unknown `code` values, oversized `code` strings, malformed `msg_id` values, unauthorized peers, and rate-limited frames are dropped silently with no `nack`, no log echo of attacker-controlled strings, and no connection reset.
5. **No wake side effects:** A `peer_notice` MUST NEVER wake, resume, or start an agent, harness, or CLI process. It only records a local display notice.

## Backward Compatibility (Older `a4sx` Proxies)

`peer_notice` is intentionally NOT in `ReservedOps`. Older `a4sx` proxies receiving an unknown `op: "peer_notice"`:
- silently ignore the frame,
- send no `nack` or refusal,
- drop no queued or delivered messages, and
- keep the link open.
