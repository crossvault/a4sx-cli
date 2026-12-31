// Runs folderShown and kvRowEl of app.js in place of APP.
const domEl = (tag, attrs, ...kids) => ({ ...attrs, kids });
/*APP*/
const real = "/w/pro\u202eject", s = { cwd: real, cwd_shown: "/w/project" };
const row = (x) => { const v = kvRowEl("Folder", folderShown(x), { copy: "folder path", copyText: x.cwd }).kids[1]; return [v.text, v.title, v.dataset.copy]; };
const got = JSON.stringify([row(s), row({ cwd: "/w/a" }), folderShown({})]);
const want = JSON.stringify([["/w/project", "/w/project (click to copy)", real], ["/w/a", "/w/a (click to copy)", "/w/a"], ""]);
if (got !== want) { console.error(got + "\nwant " + want); process.exit(1); }
