"""CLI_TEXTS for macOS native install, uninstall, and update (Plan 2 M3); gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    ("InstallTextMacRefusedAsRoot", "{prog}: install refused: {prog} won't install as root (sudo). Run it as your "
     "normal macOS user. Nothing was changed.", "go"),
    ("UninstallTextMacRefusedAsRoot", "{prog}: uninstall refused: {prog} won't uninstall as root (sudo). Run it as "
     "your normal macOS user. Nothing was removed.", "go"),
    ("UpdateTextMacRefusedAsRoot", "{prog}: update refused: {prog} won't update as root (sudo). Run it as your "
     "normal macOS user. Nothing was changed.", "go"),
    ("InstallTextMacDone", "{prog}: installed {bundle} (binary: {exe}).", "go"),
    ("InstallTextMacCLILinked", "{prog}: linked CLI at {link}.", "go"),
    ("InstallTextMacLaunchAgentOn", "{prog}: automatic start is on ({label} at {plist}). To turn it off, run "
     "`{prog} install --no-autostart`.", "go"),
    ("InstallTextMacAutostartHint", "{prog}: automatic start was not turned on. To turn it on later, run "
     "`{prog} install --autostart`.", "go"),
    ("InstallTextMacAppKept", "{prog}: the a4sx Mesh app at {bundle} stays as it is. {prog} uses the program inside "
     "it.", "go"),
    ("InstallTextMacNotOurs", "{prog}: install stopped: {bundle} wasn't made by `{prog} install`, or the app there is "
     "incomplete, so it was left as it is. Nothing was changed. If you don't need it, move it to the Trash and run the "
     "command again.", "go"),
    ("UninstallTextMacBundleKept", "{prog}: uninstalled ({count} file(s) removed). {bundle} was left as it is, because "
     "it wasn't made by `{prog} install`, or was changed since. If you don't need it, move it to the Trash. Cell keys "
     "and cells.json were kept, and running cells keep running.", "go"),
    ("UninstallTextMacBundleKeptKeysDeleted", "{prog}: uninstalled ({count} file(s) removed). {bundle} was left as it "
     "is, because it wasn't made by `{prog} install`, or was changed since. If you don't need it, move it to the Trash. "
     "Cell keys and cells.json were deleted.", "go"),
    ("UninstallTextMacAppWithoutAgy", "The a4sx Mesh app is still installed, but Antigravity isn't connected to it any "
     "more.", "go"),
    ("UninstallTextMacAgyHookOutPluginKept", "The a4sx entry was taken out of {file}. The Antigravity plugin itself was "
     "kept.", "go"),
    ("UninstallTextMacLinkNotOurs", "{link} was left as it is, because it isn't the link that a4sx made.", "go"),
    ("UpdateTextMacInApp", "{prog}: update refused: this {prog} is part of the a4sx Mesh app. Update the app instead. "
     "Nothing was changed.", "go"),
    ("UpdateTextMacLaunchAgentRestarted", "{prog}: restarted automatic start ({label}).", "go"),
    ("UninstallTextMacLinkedLaunchAgentsDir", "Your LaunchAgents folder is a link, and a4sx's autostart file is in "
     "it, so a4sx didn't change anything. Remove {path} yourself, then run the uninstall again.", "go"),
]
