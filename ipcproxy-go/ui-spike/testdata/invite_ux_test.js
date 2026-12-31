// Runs invite helpers of app.js in place of APP.
/*APP*/
const assert = require("assert");

// formatInviteMoreSummary: empty for safe defaults, compact summary for overrides
assert.strictEqual(
  formatInviteMoreSummary({ role: "member", maxUses: 1, expires: "7d", isPublic: false, note: "" }),
  ""
);
assert.strictEqual(
  formatInviteMoreSummary({ role: "admin", maxUses: 5, expires: "30d", isPublic: false, note: "Sam" }),
  "(admin, 5 uses, 30d, note)"
);
assert.strictEqual(
  formatInviteMoreSummary({ role: "member", maxUses: 100, expires: "24h", isPublic: true, note: "" }),
  "(100 uses, 24h, public)"
);

// formatInviteExpiry: friendly relative time, graceful fallback for non-date strings
const now = Date.parse("2026-12-25T16:00:00Z");
assert.strictEqual(formatInviteExpiry("", now), "");
assert.strictEqual(formatInviteExpiry("2026-12-25T15:59:00Z", now), "expired");
assert.strictEqual(formatInviteExpiry("2026-12-25T16:01:00Z", now), "in about a minute");
assert.strictEqual(formatInviteExpiry("2026-12-25T16:05:00Z", now), "in 5 minutes");
assert.strictEqual(formatInviteExpiry("2026-12-25T19:00:00Z", now), "in 3 hours");
assert.strictEqual(formatInviteExpiry("2027-01-01T16:00:00Z", now), "in 7 days");
assert.strictEqual(formatInviteExpiry("not-a-date", now), "not-a-date");

// classifyInviteErrorReason: plain-language teammate errors
assert.strictEqual(classifyInviteErrorReason("Invite has expired").kind, "expired");
assert.match(classifyInviteErrorReason("invite_expired").message, /expired/i);

assert.strictEqual(classifyInviteErrorReason("This invite was already used").kind, "used");
assert.strictEqual(classifyInviteErrorReason("max uses reached").kind, "used");
assert.strictEqual(classifyInviteErrorReason("invite exhausted").kind, "used");

assert.strictEqual(classifyInviteErrorReason("Invite revoked by admin").kind, "revoked");
assert.strictEqual(classifyInviteErrorReason("invite canceled").kind, "revoked");

assert.strictEqual(classifyInviteErrorReason("This invite is bound to another email address").kind, "wrong_account");
assert.strictEqual(classifyInviteErrorReason("signed in as wrong account").kind, "wrong_account");
assert.strictEqual(classifyInviteErrorReason("email mismatch").kind, "wrong_account");

assert.strictEqual(classifyInviteErrorReason("User is already a member of this mesh").kind, "already_member");
assert.strictEqual(classifyInviteErrorReason("invite not found").kind, "not_found");
assert.strictEqual(classifyInviteErrorReason("404").kind, "not_found");

assert.strictEqual(classifyInviteErrorReason("temporary network outage").kind, "other");
assert.strictEqual(classifyInviteErrorReason("temporary network outage").message, "");
assert.strictEqual(classifyInviteErrorReason("").kind, "unknown");
