// Runs inviteFor of app.js in place of APP.
/*APP*/
const got = [{ bound: true }, { bound: false, public: true }, { bound: false }].map(inviteFor).join();
if (got !== "One person,Public link,Any") { console.error(got); process.exit(1); }
