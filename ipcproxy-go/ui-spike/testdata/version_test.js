// Runs renderRunningVersions and the click of app.js in place of APP.
let info = null, updateState = null;
const els = {}, opened = [], failures = [];
const $ = (id) => (els[id] ||= { textContent: "", hidden: true, dataset: {} });
const activeCLIInfo = () => ({}), openSettings = (name) => opened.push(name), syncLayout4VersionAbout = () => {};
/*APP*/
const want = (what, got, exp) => { if (got !== exp) failures.push(`${what}: ${got}, want ${exp}`); };
renderRunningVersions();
want("before the version is known", $("#app-version").textContent, "");
for (const [i, u, v] of [["0.1.5-beta", null, "0.1.5-beta"], ["dev", null, "dev"], ["0.1.5-beta", "0.1.6", "0.1.6"], [null, "0.1.5-beta", "0.1.5-beta"]]) {
  info = i && { app_version: i }; updateState = u && { app_version: u };
  renderRunningVersions();
  want("line", $("#app-version").textContent, `a4sx Mesh ${v}`);
  want("whole text", $("#app-version").title, `a4sx Mesh ${v}`);
  want("the same as in Settings", $("#host-running-versions").textContent.startsWith(`Running: app ${v} `), true);
}
$("#app-version").onclick();
want("the click opens", opened.join(), "host");
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
