// Basic unit check for conversation formatting helpers in assets/app.js.
/*APP*/
const failures = [];
const want = (what, got, exp) => {
  if (JSON.stringify(got) !== JSON.stringify(exp)) {
    failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`);
  }
};

want("direction label asked", convDirectionLabel("asked"), "Asked");
want("direction label replied", convDirectionLabel("replied"), "Replied");
want("direction label waiting", convDirectionLabel("waiting"), "Waiting");
want("direction label fallback", convDirectionLabel("event"), "Event");

want("arrow asked incoming", convDirectionArrow({ direction: "asked", from: "beta", to: "alpha" }, "alpha"), "←");
want("arrow replied outgoing", convDirectionArrow({ direction: "replied", from: "alpha", to: "beta" }, "alpha"), "→");
want("arrow waiting", convDirectionArrow({ direction: "waiting", from: "alpha", to: "beta" }, "alpha"), "⏳");
want("arrow event", convDirectionArrow({ direction: "event", from: "alpha" }, "alpha"), "!");

want("route asked", convRouteText({ direction: "asked", from: "beta", to: "alpha" }), "beta asked alpha");
want("route replied", convRouteText({ direction: "replied", from: "alpha", to: "beta" }), "alpha replied to beta");
want("route draft waiting", convRouteText({ direction: "waiting", kind: "draft", from: "alpha", to: "beta" }), "alpha waiting to send to beta");
want("route reply waiting", convRouteText({ direction: "waiting", kind: "waiting_reply", from: "alpha", to: "beta" }), "alpha waiting on beta");
want("route no target", convRouteText({ direction: "event", from: "alpha", to: "" }), "alpha");

want("chip sent", convStatusChip({ status: "sent" }), { text: "sent", cls: "pill-ok" });
want("chip delivered", convStatusChip({ status: "delivered" }), { text: "delivered", cls: "pill-ok" });
want("chip awaiting approval", convStatusChip({ status: "awaiting approval" }), { text: "waiting for click", cls: "pill-warn" });
want("chip pending", convStatusChip({ status: "pending" }), { text: "waiting for click", cls: "pill-warn" });
want("chip waiting reply", convStatusChip({ status: "waiting for reply" }), { text: "waiting for reply", cls: "pill-warn" });
want("chip failed", convStatusChip({ status: "failed" }), { text: "failed", cls: "pill-bad" });
want("chip dropped", convStatusChip({ status: "dropped" }), { text: "dropped", cls: "pill-bad" });
want("chip empty draft", convStatusChip({ kind: "draft", status: "" }), { text: "waiting for click", cls: "pill-warn" });

want("timestamp empty", convTimeLabel({}), "");
want("timestamp rfc3339", typeof convTimeLabel({ timestamp: "2026-12-25T12:00:00Z" }), "string");
want("timestamp unix_t", typeof convTimeLabel({ unix_t: 1798190400 }), "string");

if (failures.length) {
  console.error(failures.join("\n"));
  process.exit(1);
}
