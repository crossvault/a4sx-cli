const CELL_WAKING_UI_ENABLED = false;
const mk = (o = {}) => Object.assign({ hidden: true, textContent: "", value: "", disabled: false, classList: { add() {}, remove() {} } }, o);
const els = { "#addchat-err": mk(), "#addchat-done": mk(), "#addchat-done-msg": mk({ hidden: false }), "#addchat-done-try": mk(), "#addchat-mesh-select": mk({ value: "msh_1234567890abcdef" }) };
const $ = (s) => els[s] || null;
let addChatBusy = false; const addChatAdded = new Set();
const call = async () => (/*RES*/);
const loadSnap = () => {}; const mayHaveChanged = () => false;
const clearModalError = () => {}; const addChatWakeWidgets = new Map();
const addChatPeerSuggestion = () => "try"; const addChatReasonText = () => "reason";
/*APP*/
(async () => {
  const btn = mk({ textContent: "Add" });
  await handleAddOpenChat({ pid: 1001, session_id: "cc-sess-0001", harness: "claude-code", title: "Website" }, "k", btn, mk({ value: "website" }));
  const shown = [btn.textContent, ...Object.values(els).filter((e) => !e.hidden).map((e) => e.textContent)].join(" | ");
  console.log("the window shows: " + shown);
  const bad = [];
  if (btn.textContent === "Added") bad.push("button says Added before the approval");
  if (/is in your mesh/.test(shown)) bad.push("says the chat is in the mesh before the approval");
  if (!shown.includes("W4X9-R2T5")) bad.push("the code isn't shown");
  if (bad.length) { console.log(bad.join("\n")); process.exit(1); }
})();
