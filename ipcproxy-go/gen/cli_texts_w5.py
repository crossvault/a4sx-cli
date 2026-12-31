"""CLI_TEXTS of `a4sx update`, `a4sx install`, and `a4sx uninstall` (W5 CLI wiring); gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    # Reused verbatim from cli/amdx.py (already approved in Python).
    ("UpdateTextBadVersion", "UPDATE_TEXT_BAD_VERSION"),
    ("UpdateTextBelowFloor", "UPDATE_TEXT_BELOW_FLOOR"),
    ("UpdateTextDowngrade", "UPDATE_TEXT_DOWNGRADE"),
    ("UpdateTextSigVerified", "UPDATE_TEXT_SIG_VERIFIED"),
    ("UpdateTextSigRefused", "UPDATE_TEXT_SIG_REFUSED"),
    ("UpdateTextRedirect", "UPDATE_TEXT_REDIRECT"),
    ("UpdateTextUnreachable", "UPDATE_TEXT_UNREACHABLE"),
    ("UpdateTextOther", "UPDATE_TEXT_OTHER"),
    ("UpdateTextPlatformNotServed", "{prog}: update refused: no signed native {prog} update archive is served for "
     "{platform} yet. Nothing was changed.", "go"),
    ("UpdateTextWinDesktopApp", "This {prog} came with the desktop app and is updated with it: open the app, "
     "Settings \u2192 Host & Updates \u2192 Check for updates.", "go"),
    ("UpdateTextWinDesktopAppDownload", "This {prog} came with the desktop app and is updated with it: open the app, "
     "Settings \u2192 Host & Updates \u2192 Check for updates. Or download the current app from "
     "https://session-exchange.com.", "go"),
    ("UpdateTextInsecureURL", "{prog}: update refused: {base} is not an HTTPS address. Nothing was downloaded or "
     "changed.", "go"),
    ("UpdateTextInvalidBase", "{prog}: update refused: {base} is not a valid server address. Nothing was downloaded "
     "or changed.", "go"),
    ("UpdateTextLocked", "{prog}: update stopped: another {prog} update is already running in this folder. Wait for "
     "it to finish and try again.", "go"),
    ("UpdateTextUnsafePath", "{prog}: update refused: the install folder or binary path is not a safe private "
     "location. Nothing was changed.", "go"),
    ("UpdateTextBinaryTooLarge", "{prog}: update refused: the downloaded update exceeded the size limit. Nothing was "
     "changed.", "go"),
    ("UpdateTextInvalidArchive", '{prog}: update stopped: the downloaded file is damaged or incomplete. Nothing was changed. Run {prog} update again.', "go"),
    ("UpdateTextSigWhyBad", "the download's signature isn't right ({code}). It wasn't installed. Try {prog} update again later; if it happens again, please tell us: security@crossvault.de", "go"),
    ("UpdateTextRollbackRestored", "{prog}: update rolled back: the new {prog} failed its self-check, so the previous "
     "version was restored. The failed binary was kept at {failed}.", "go"),
    ("UpdateTextRollbackFailed", "{prog}: update failed: the new version didn't start, and putting the old one back failed too (old: {prev}, new: {failed}). Install {prog} again from the download page. Your cells and keys are kept.", "go"),
    ("UpdateTextDone", "{prog}: updated to {version} at {exe}. Running cells keep the previous version until they "
     "restart.", "go"),
    ("UpdateTextGoBackHint", "To go back: a4sx update --version {prev} --allow-downgrade", "go"),
    # The update journal can't be used (T4)
    ("JournalTextSetAside", "The record of the last update was damaged. {prog} kept it under another name "
     "and started a new one.", "go"),
    ("JournalTextSetAsideOnly", "The record of the last update was damaged. {prog} kept it under another name.",
     "go"),
    ("JournalTextUnreadableAside", "The record of the last update couldn't be read. {prog} kept it under another "
     "name and started a new one.", "go"),
    ("JournalTextUnreadableAsideOnly", "The record of the last update couldn't be read. {prog} kept it under "
     "another name.", "go"),
    ("JournalTextNewer", "This was updated by a newer a4sx.", "go"),
    ("JournalTextUnreadable", "{prog} couldn't read the record of the last update and left it as it was. The "
     "next update tries again.", "go"),
    ("JournalTextInUse", "{prog} couldn't read the record of the last update, so nothing was changed. "
     "Another program may be using it. Try again in a minute.", "go"),
    ("UpdateTextFailed", '{prog}: update failed ({code}). Nothing was changed. Run {prog} update again. If it fails the same way, send us the word in brackets.', "go"),
    # Install
    ("InstallTextDone", '{prog}: installed: {exe}. PATH was not changed: add the folder to PATH, or run {exe} directly. (Install record: {manifest})', "go"),
    ("InstallTextAutostartOn", "{prog}: {prog} now starts automatically when you sign in to Windows.", "go"),
    ("InstallTextPluginInstalled", "{prog}: installed the Claude Code plugin for {exe}.", "go"),
    ("InstallTextPluginNotRegistered", "{prog}: note: wrote the Claude Code plugin files, but could not register them "
     "with the `claude` CLI automatically. Run `{prog} plugin install claude-code` to try again, or register the "
     "plugin folder in Claude Code.", "go"),
    ("InstallTextPluginUnsupported", "{prog}: install refused: `--plugin {plugin}` is not available in this build "
     "yet; run `{prog} plugin install {plugin}` instead. Nothing was written.", "go"),
    ("InstallTextFailed", '{prog}: install failed ({code}). Nothing else was changed. Check that you may write to that folder, then run {prog} install again.', "go"),
    # Only when <name>.prev is a program that still runs (install.ReplaceError).
    ("InstallTextOldRuns", "{prog}: the install couldn't finish, because an older {prog} is still running. Close the "
     "programs that use it, for example Claude Code, and run `install` again with the {prog}.exe from the new download. "
     "The version you have now stays installed and works.", "go"),
    # Uninstall
    ("UninstallTextDeleteKeysNonInteractive", "{prog}: uninstall refused: --delete-keys requires interactive "
     "confirmation in a terminal and cannot run with --json or redirected input. Nothing was removed.", "go"),
    ("UninstallTextDeleteKeysPrompt", "WARNING: --delete-keys permanently deletes your cell keys ({keys}) and "
     "cell list ({cells}); those cells can't connect again afterwards. Type `delete` to confirm, or press Enter to "
     "cancel: ", "go"),
    ("UninstallTextDeleteKeysDenied", "{prog}: uninstall cancelled: key deletion was not confirmed. Nothing was "
     "removed.", "go"),
    ("UninstallTextManifestMissing", '{prog}: nothing was removed: {dir} has no install record of a4sx. Name the folder that {prog} was installed in.', "go"),
    ("UninstallTextManifestInvalid", '{prog}: nothing was removed: the install record in {dir} is damaged. Install {prog} into {dir} again, then run {prog} uninstall.', "go"),
    ("UninstallTextStopProxiesFailed", "{prog}: uninstall stopped: could not stop the running cell {cell}. "
     "Stop it first (`{prog} mesh cell stop {cell}`) or pass --skip-stop-proxies. Installed files were not removed.",
     "go"),
    ("UninstallTextLaunchedProxyRunning", "{prog}: uninstall stopped: launched cell {cell} is still running from "
     "{dir}. Stop it with `{prog} mesh cell stop {cell}` first, or pass --skip-stop-proxies. Nothing was removed.",
     "go"),
    ("UninstallTextDone", "{prog}: uninstalled from {dir} ({count} file(s) removed). Cell keys and cells.json were "
     "kept.", "go"),
    ("UninstallTextDoneKeysDeleted", "{prog}: uninstalled from {dir} ({count} file(s) removed). Cell keys and "
     "cells.json were deleted.", "go"),
    ("UninstallTextKeptInUse", '{prog}: {count} file(s) are still in use and were kept. Close the running {prog} windows and cells, then run {prog} uninstall again.', "go"),
    # An autostart entry that stays: another copy's, or one that can't be told
    ("UninstallTextKeptOther", "The {entry} belongs to another a4sx copy in {dir} and stays, so that copy still starts "
     "by itself.", "go"),
    ("UninstallTextKeptOtherRemove", "Only if you don't use that copy any more, remove it with: {command}", "go"),
    ("UninstallTextKeptUnknown", "a4sx couldn't tell which copy the {entry} belongs to, so it stays.", "go"),
    ("UninstallTextKeptUnknownRemove", "Only if you don't use a4sx on this computer any more, remove it with: "
     "{command}", "go"),
    ("UninstallTextKeptTask", "scheduled task {name}", "go"),
    ("UninstallTextKeptRunValue", "autostart entry {name}", "go"),
    ("UninstallTextKeptLaunchAgent", "LaunchAgent {label}", "go"),
    # their commands: PowerShell and cmd, or zsh
    ("UninstallTextRemoveTaskCommand", 'schtasks /Delete /TN "{name}" /F', "go"),
    ("UninstallTextRemoveRunValueCommand", 'reg delete "HKCU\\{key}" /v {name} /f', "go"),
    ("UninstallTextRemoveLaunchAgentCommand", 'launchctl bootout gui/$(id -u)/{label}; rm "{plist}"', "go"),
    ("UninstallTextWatchdogUnknown", "a4sx couldn't tell which copy the running watchdog (process {pid}) belongs to, so "
     "it keeps running. It ends when you restart the computer, unless another copy starts it.", "go"),
    ("UninstallTextFailed", '{prog}: uninstall failed ({code}). Close the running {prog} windows and cells, then run {prog} uninstall again.', "go"),
    # Orchestrate / host-status (O3)
    ("OrchestrateTextAlreadyRunning", 'a4sx is already running in the background. Nothing new was started.', "go"),
    ("OrchestrateTextRolledBack", "The new version of a4sx didn't pass its check, so the previous one is running again.", "go"),
    ("OrchestrateTextSummary", "orchestrator: state={state} targets={targets}", "go"),
    ("HostStatusTextSummary", "running={running} state={state} targets={targets}", "go"),
    ("OrchestrateTextConfigInvalid", "{prog} orchestrate: the orchestrator config {path} is not valid. Nothing was "
     "started.", "go"),
    ("OrchestrateTextConfigMissing", "{prog} orchestrate: no orchestrator config was found at {path}. Nothing was "
     "started.", "go"),
    ("OrchestrateTextUnsafePath", "{prog} orchestrate: {path} is not a safe private location. Nothing was started.",
     "go"),
    ("OrchestrateTextLockFailed", "{prog} orchestrate: could not take the orchestrator lock. Nothing was started.",
     "go"),
    ("OrchestrateTextJournalInvalid", "{prog} orchestrate: the update journal is damaged, so no automatic rollback "
     "was done. Reinstall {prog} from the download page.", "go"),
    ("OrchestrateTextRollbackFailed", "{prog} orchestrate: going back to the previous version failed. Reinstall "
     "{prog} from the download page.", "go"),
    ("OrchestrateTextBadVersion", "{prog} orchestrate: this version is marked as bad and won't be started again. "
     "Install a newer version.", "go"),
    ("OrchestrateTextFailed", '{prog}: a4sx stopped running in the background ({code}). Start it again; if it stops again, run {prog} cell diagnose.', "go"),
    # Per-cell autostart & machine opt-in
    ("CellAutostartTextMissingArgs",
     "{prog}: cell autostart needs --as <name> and on or off; `{prog} mesh cells` lists the cells on this computer",
     "go"),
    ("CellAutostartTextOn",
     "{prog}: cell \u00ab{name}\u00bb will come back after a restart on this computer.", "go"),
    ("CellAutostartTextOnAttached",
     "{prog}: cell \u00ab{name}\u00bb will reconnect after a restart as soon as you open its {harness} session again.",
     "go"),
    ("CellAutostartTextOnMachineOff",
     "{prog}: cell \u00ab{name}\u00bb is set to come back after a restart, but that's turned off for this computer. "
     "Run `{prog} install --autostart` to turn it on.", "go"),
    ("CellAutostartTextOff",
     "{prog}: cell \u00ab{name}\u00bb won't come back after a restart on this computer.", "go"),
    ("CellAutostartTextNotFound",
     "{prog}: cell \u00ab{name}\u00bb has no local setup on this computer yet. Nothing was changed.", "go"),
    ("OrchestrateTextTurnedOff",
     "{prog}: after-restart recovery is turned off for this computer. Run `{prog} install --autostart` to turn it on.",
     "go"),
    ("CellAutostartTextUnsupportedHarness",
     "{prog}: after-restart recovery for {harness} cells isn't in this a4sx build yet. Nothing was changed.",
     "go"),
    # §41.J.4 unbound agy-attach state label
    ("AgyWaitingForConversationLabel", "waiting for its conversation", "go"),
]
