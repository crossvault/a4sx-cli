"""GO_TEXTS for Go package `cellcmd`; gen_texts.py reads every texts_*.py."""

PACKAGE = "cellcmd"

TEXTS = [
    (
        "MissingA4sxExeNotice",
        "a4sx.exe is missing. A virus scanner may have removed it. Install it again to connect your chats.",
        "go",
    ),
    # PR #4857: accurate diagnose head when stale lock/pid files were cleaned (internal/cellcmd/report.go).
    (
        "DiagHeadCleanedText",
        "Cleaned %d stale lock/pid file(s); nothing was sent. Message content is never shown.",
        "go",
    ),
    # PR #4836: hint when a user runs top-level `a4sx status` (cmd/a4sx/main.go).
    (
        "StatusNotTopLevelHintText",
        "`status` isn't a top-level command; use `%s cell status` or `%s doctor`. Nothing was read or changed.",
        "go",
    ),
]
