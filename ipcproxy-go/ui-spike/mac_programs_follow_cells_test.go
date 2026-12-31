package main

import "testing"

// More > Programs kept saying "No cells" after chats had become cells while the page was open, until "Look again".
func TestProgramsPageFollowsTheCells(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "loadSnap")+jsPart(t, src, "let programsCellsSeen", "\nfunction programsPageHeld")+
		"\nasync function followCellsOnProgramsPage"+jsPart(t, src, "\nasync function followCellsOnProgramsPage", "\n}\n")[len("\nasync function followCellsOnProgramsPage"):]+"\n}\n"+`
let snap = null, answer = null, held = false, shown = true, asked = [], drawn = 0, live = 0, programsCache = null, cellKeyPageStatus = {};
const sec = document.createElement("section");
sec.className = "ssec"; sec.setAttribute("data-ssec", "programs"); document.body.appendChild(sec);
Object.defineProperty(sec, "offsetParent", { get: () => (shown ? {} : null) });
let duringCall = () => {};
async function call(name) { asked.push(name); if (name === "Snapshot") return answer; duringCall(); return { programs: [] }; }
function programsPageHeld() { return held; }
function renderProgramsList() { drawn++; }
function pruneStaleMeshRequestsCache() {} function render() {} function loadCellsBack() {} function loadAccounts() {}
function checkPendingNotice() {} function checkPendingNav() {}
globalThis.__a4sxProgramsLive = { refreshProgramsLive: async (mayShow) => { if (!mayShow()) return false; live++; return true; } };
let at = 0;
const wait = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
let finished = false;
process.on("exit", (code) => { if (!code && !finished) { console.error("the test didn't reach its end"); process.exitCode = 1; } });
const read = async (names, more) => { answer = { at: ++at, cells: { cells: names.map((n) => ({ name: n, mesh_id: "m", local: { state: "running" } })) }, ...more }; await loadSnap(); await wait(); };
`, `
await read([]);
assert.deepStrictEqual([drawn, live], [0, 0], "first reading: opening the page has looked");
await read(["alice", "bob"]);
assert.deepStrictEqual([drawn, live], [1, 1], "new cells: looks again by itself");
await read(["bob", "alice"], { traffic: 7 });
assert.deepStrictEqual([drawn, live], [1, 1], "same cells: no new look");
assert(asked.every((n) => n === "Snapshot" || n === "GetInstalledPrograms"), "nothing that asks the server: " + asked);

held = true; await read(["alice"]);
assert.deepStrictEqual([drawn, live], [1, 1], "a button under the mouse: waits");
held = false; await read(["alice"]);
assert.deepStrictEqual([drawn, live], [2, 2], "caught up at the next reading");

duringCall = () => { held = true; }; await read([]);
assert.deepStrictEqual([drawn, live], [2, 2], "the mouse came to a button while it looked");
duringCall = () => {}; held = false; await read([]);
assert.deepStrictEqual([drawn, live], [3, 3]);

shown = false; await read(["alice"]);
shown = true; await read(["alice"]);
assert.deepStrictEqual([drawn, live], [3, 3], "page closed: nothing is scanned, opening it looks anyway");
finished = true;
`)
}
