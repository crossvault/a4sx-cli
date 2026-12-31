// Runs formatBrowserConfirmError of app.js in place of APP.
let account = "";
const signedInAppAccount = () => account;
/*APP*/
const may = "It may have gone through anyway. Look at the list before you try again.";
const general = "Browser confirmation timed out. If your browser is signed in with a different a4sx account than this app, switch to the same account in your browser and try again.";
const named = "Browser confirmation timed out. If your browser is signed in with a different a4sx account than a$&b, switch to a$&b in your browser and try again.";
const failures = [];
const want = (what, got, exp) => { if (got !== exp) failures.push(`${what}: ${got}\n  want ${exp}`); };
for (const [who, hint] of [["", general], ["a$&b", named]]) {
  account = who;
  want("with the hint" + who, formatBrowserConfirmError({ status: "timeout", error: `${may} ${general}` }, ""), `${may} ${hint}`);
  want("without the hint" + who, formatBrowserConfirmError({ status: "timeout", error: may }, ""), `${may} ${hint}`);
  want("nothing said" + who, formatBrowserConfirmError({ status: "timeout" }, ""), hint);
}
want("another fault", formatBrowserConfirmError({ status: "error", error: "no" }, ""), "no");
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
