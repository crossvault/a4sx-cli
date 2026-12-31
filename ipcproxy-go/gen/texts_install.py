"""GO_TEXTS for Go package `install`; gen_texts.py reads every texts_*.py."""

PACKAGE = "install"

TEXTS = [
    # moved here unchanged from platform_windows.go; no approval on record
    # macOS LaunchAgent refusal & consent texts
    ("MsgLaunchAgentRefusedAsRoot",
     "a4sx won't set up automatic start as root (sudo). Run it as your normal macOS user. Nothing was changed.", "go"),
    ("MsgLaunchAgentConsentRequired",
     "Starting a4sx automatically at login needs your OK first. Nothing was changed.", "go"),
    ("PromptLaunchAgentConsent",
     "Start a4sx automatically when you log in to this Mac? You can turn this off again later. [y/N]", "go"),
    ("InstallTextDowngradeRefused",
     "{prog}: a newer version ({installed}) is already installed in {dir}, so {source} doesn't replace it. Nothing was changed.", "go"),
]
