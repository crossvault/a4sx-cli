"""GO_TEXTS for Go package `mcpplugin`; gen_texts.py reads every texts_*.py."""

PACKAGE = "mcpplugin"

TEXTS = [
    (
        "TextPluginCommandHelp",
        "usage: a4sx plugin [-h] <subcommand> ...\n\n"
        "Install, uninstall, or inspect the a4sx plugin for a supported harness\n"
        "(claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, chatgpt).\n\n"
        "subcommands:\n"
        "  install               install the a4sx plugin for a harness\n"
        "  uninstall             uninstall the a4sx plugin for a harness\n"
        "  status                show plugin install status for a harness or --all\n\n"
        "options:\n"
        "  -h, --help            show this help message and exit\n",
        "go",
    ),
    (
        "TextChatGPTWindowsInstalled",
        "The ChatGPT app for Windows and Codex use the same settings, so a4sx is now set up in both. Open a new chat to use it.",
        "go",
    ),
    (
        "TextChatGPTWindowsAlreadyInstalled",
        "The ChatGPT app for Windows and Codex use the same settings.",
        "go",
    ),
    (
        "TextChatGPTWindowsUninstalled",
        "The ChatGPT app for Windows and Codex use the same settings, so a4sx is now removed from both.",
        "go",
    ),
    ("TextPluginSourceRefused", "{prog}: a plugin can't be installed from another address (--source, --url). Run {prog} plugin install {harness} without it.", "go"),
    ("TextPluginInvalidHarness", '{prog}: unknown program. {prog} plugin --help lists the supported ones.', "go"),
    ("TextPluginSymlinkRefused", "{prog}: {harness}: the settings file is a link to another file, so a4sx didn't change it. Name the real file with --config. Nothing was changed.", "go"),
    ("TextPluginMalformedConfig", "{prog}: {harness}: the settings file has a mistake in it and can't be read. Correct it, then run this command again. Nothing was changed.", "go"),
    ("TextPluginDuplicateJSONKey", '{prog}: {harness}: the settings file has the same entry twice. Remove one of them, then run this command again. Nothing was changed.', "go"),
    ("TextPluginUnsupportedTOML", "{prog}: {harness}: the settings file is written in a way that a4sx can't change safely. Add the a4sx entry by hand. Nothing was changed.", "go"),
    ("TextPluginFileTooLarge", "{prog}: {harness}: the settings file is unusually large, so a4sx didn't change it. Is the path after --config right? Nothing was changed.", "go"),
    ("TextPluginPathRefused", "{prog}: {harness}: a4sx can't use this path. Name a normal file in your home folder with --config. Nothing was changed.", "go"),
    ("TextPluginNoBackup", "{prog}: {harness}: there's no backup to restore. Run {prog} plugin uninstall {harness} without --restore: it removes only the a4sx entry.", "go"),
    ("TextPluginDriftDetected", '{prog}: {harness}: the settings file was changed after a4sx was added. Look at it first; --force goes on anyway, and your changes can be lost. Nothing was changed.', "go"),
    ("TextPluginBackupIntegrity", "{prog}: {harness}: the backup was changed or is damaged, so it wasn't restored. Without --restore, only the a4sx entry is removed.", "go"),
    ("TextPluginLockHeld", '{prog}: {harness}: another a4sx command is changing this settings file. Wait a few seconds, then try again.', "go"),
    ("TextPluginForeignEntry", "{prog}: {harness}: the settings file has an a4sx entry that a4sx didn't add. Look at it first; --force replaces it. Nothing was changed.", "go"),
    ("TextPluginConcurrentEdit", '{prog}: {harness}: another program changed the settings file at the same moment. Nothing was overwritten. Run this command again.', "go"),
]
