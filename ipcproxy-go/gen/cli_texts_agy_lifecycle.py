"""CLI_TEXTS for Antigravity hook lifecycle during `a4sx uninstall`; gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    ("UninstallTextAgyHookBlocked",
     "{prog}: uninstall stopped before removing a4sx because {file} couldn't be changed, and an entry in it still "
     "runs a4sx. If a4sx were removed now, Antigravity could refuse every tool call. Open {file} and delete the "
     "\"a4sx-mesh-guard\" entry. If you added a hook of your own inside it, keep that one and delete only the part "
     "that runs a4sx. Then run {prog} uninstall again.",
     "go"),
    ("UninstallTextAgyHookBlockedUnconfirmed",
     "{prog}: uninstall stopped before removing a4sx because {file} couldn't be changed. If a4sx were removed now, "
     "Antigravity could refuse every tool call. Open {file} and delete the \"a4sx-mesh-guard\" entry. If you added "
     "a hook of your own inside it, keep that one and delete only the part that runs a4sx. Then run {prog} uninstall "
     "again.",
     "go"),
    ("UninstallTextAgyHookInvalidJSON",
     "{prog}: uninstall stopped before removing a4sx because {file} isn't valid JSON, so a4sx can't check or update it. "
     "Repair {file} or move it away, then run {prog} uninstall again.",
     "go"),
    ("UninstallTextAgyHookKeptPlugin",
     "The a4sx entry was taken out of {file}, because it can't work without a4sx.",
     "go"),
    ("UninstallTextAgyHookRestoreFailed",
     "a4sx is still installed, but its entry in {file} is gone. To put it back, run {prog} plugin install "
     "antigravity.",
     "go"),
    ("UninstallTextAgyHookForeignKept",
     "Kept the \"a4sx-mesh-guard\" entry in {file}, because its command isn't the one a4sx wrote. If it uses a4sx, "
     "delete the entry yourself, or Antigravity can refuse every tool call.",
     "go"),
    ("UninstallTextAgyHookAndPluginRemoved",
     "Removed the a4sx entry from {file} and the Antigravity plugin.",
     "go"),
    ("UninstallTextAgyHookEntryStillRuns",
     "{prog}: uninstall stopped before removing a4sx because the entry \"{name}\" in {file} still runs it. "
     "If a4sx were removed now, Antigravity could refuse every tool call. Open {file}, delete that entry, then run "
     "{prog} uninstall again.",
     "go"),
    ("UninstallTextAgyHookJunctionBlocked",
     "{prog}: uninstall stopped before removing a4sx because {dir} is a link to another folder, and a4sx doesn't "
     "change files there. If a4sx were removed now, Antigravity could refuse every tool call. Open {file} yourself, "
     "delete the \"a4sx-mesh-guard\" entry. If you added a hook of your own inside it, keep that one and delete only "
     "the part that runs a4sx. Then run {prog} uninstall again.",
     "go"),
    ("UninstallTextAgyHookLinkUncheckable",
     "{prog}: uninstall stopped before removing a4sx because {dir} is a link a4sx can't safely check. "
     "If a4sx were removed now, Antigravity could refuse every tool call. Replace the link with a normal folder "
     "or file. Copy over the settings you want to keep, but leave out the \"a4sx-mesh-guard\" entry in hooks.json. "
     "If you added a hook of your own inside it, copy that one too, but not the part that runs a4sx. "
     "Then run {prog} uninstall again.",
     "go"),
    ("InstallTextAgyGuardBehindLinkNotice",
     "{prog}: an old a4sx guard in {path} no longer does anything. {prog} left it there because the file is "
     "behind a link. You can delete that part yourself.",
     "go"),
    ("InstallTextAgyGuardReadOnlyNotice",
     "{prog}: an old a4sx guard in {path} no longer does anything. {prog} couldn't change the file. "
     "You can delete that part yourself.",
     "go"),
]
