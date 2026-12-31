// Runs pluginConfirmCopy of app.js in place of APP.
const failures = [];
let info = null;
/*APP*/
const check = (what, got, exp) => {
  if (JSON.stringify(got) !== JSON.stringify(exp)) {
    failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`);
  }
};
const withBackup = [
  ["claude-desktop", "Claude Desktop"],
  ["cursor", "Cursor"],
  ["codex", "Codex"],
  ["grok", "Grok Build"],
  ["opencode", "OpenCode"],
  ["chatgpt", "ChatGPT"],
];
const noBackup = [
  ["claude-code", "Claude Code"],
  ["antigravity", "Antigravity"],
];
for (const [id, name] of withBackup) {
  check(`install ${id}`, pluginConfirmCopy("install", id), {
    title: `Set up ${name}?`,
    body: `a4sx adds its plugin to ${name} on this computer, so your chats can get messages. A copy of the settings file is kept. You can remove the plugin here at any time.`,
    confirmLabel: "Set up",
  });
  check(`uninstall ${id}`, pluginConfirmCopy("uninstall", id), {
    title: `Remove the a4sx plugin from ${name}?`,
    body: `Your cells in ${name} no longer get messages until you set it up again.`,
    confirmLabel: "Remove",
  });
}
for (const [id, name] of noBackup) {
  check(`install ${id}`, pluginConfirmCopy("install", id), {
    title: `Set up ${name}?`,
    body: `a4sx adds its plugin to ${name} on this computer, so your chats can get messages. You can remove the plugin here at any time.`,
    confirmLabel: "Set up",
  });
  check(`uninstall ${id}`, pluginConfirmCopy("uninstall", id), {
    title: `Remove the a4sx plugin from ${name}?`,
    body: `Your cells in ${name} no longer get messages until you set it up again.`,
    confirmLabel: "Remove",
  });
}
check("install chatgpt sharedWithCodex", pluginConfirmCopy("install", "chatgpt", { sharedWithCodex: true }), {
  title: "Set up ChatGPT?",
  body: "a4sx adds its plugin to ChatGPT on this computer, so your chats can get messages. A copy of the settings file is kept. You can remove the plugin here at any time. ChatGPT and Codex use the same settings on Windows, so this sets up both.",
  confirmLabel: "Set up",
});
check("uninstall chatgpt sharedWithCodex", pluginConfirmCopy("uninstall", "chatgpt", { sharedWithCodex: true }), {
  title: "Remove the a4sx plugin from ChatGPT?",
  body: "Your cells in ChatGPT no longer get messages until you set it up again. ChatGPT and Codex use the same settings on Windows, so this removes the plugin from both.",
  confirmLabel: "Remove",
});
check("warn none", pluginOutputWarning("Installed cleanly."), "");
check("warn hooks.json", pluginOutputWarning("ok\na4sx: Note: an entry in hooks.json may still run a4sx.\n"), "Note: an entry in hooks.json may still run a4sx.");
check("warn kept files + perm", pluginOutputWarning("Removed; kept user-modified files: plugin.json.\nCouldn't remove these files (check folder permissions): hooks.json."), "Removed; kept user-modified files: plugin.json. Couldn't remove these files (check folder permissions): hooks.json.");
check("warn shared codex", pluginOutputWarning("The ChatGPT app for Windows and Codex use the same settings."), "The ChatGPT app for Windows and Codex use the same settings.");
check("hint cursor", pluginPostInstallHint("cursor"), "Reload MCP in Cursor or open a new chat to use it.");
check("hint chatgpt", pluginPostInstallHint("chatgpt"), "Open a new chat in ChatGPT to use it.");
check("hint antigravity", pluginPostInstallHint("antigravity"), "Open a new Antigravity chat to load it.");
check("hint other", pluginPostInstallHint("claude-desktop"), "");
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
