// Runs agyPushNotice of app.js in place of APP.
const failures = [];
/*APP*/
const want = "Ask the agent in this chat to run `a4sx cell attach --as agy1`, then new messages show up by themselves again.";
const withheld = "Messages that came in since then are kept until you do.";
const check = (what, got, exp) => { if (got !== exp) failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`); };
check("missing with push_notice", agyPushNotice({ agy_attach: true, push_env_missing: true, push_ready: false, push_notice: want }), want);
check("missing empty push_notice (dead/unreachable)", agyPushNotice({ agy_attach: true, push_env_missing: true, push_ready: false }), "");
check("push_ready true suppresses", agyPushNotice({ agy_attach: true, push_env_missing: true, push_ready: true, push_notice: want }), "");
check("push_ready true clean", agyPushNotice({ agy_attach: true, push_env_missing: false, push_ready: true }), "");
check("non-agy ignored", agyPushNotice({ agy_attach: false, push_env_missing: true, push_ready: false }), "");
check("null/empty", agyPushNotice(null), "");
if (want.includes(withheld)) failures.push("withheld sentence must not appear");
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
