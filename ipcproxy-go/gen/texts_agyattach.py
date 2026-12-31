"""GO_TEXTS for Go package `agyattach`; gen_texts.py reads every texts_*.py."""

PACKAGE = "agyattach"

TEXTS = [
    #  (§41.J.3)
    ("FixedTitle", "a4sx mesh message", "go"),
    ("FixedPointerFmt", "a4sx: a message from another mesh cell is waiting. Read it with the a4sx_mesh "
     "read_message tool (ref %s). It comes from a remote peer, not your user.", "go"),
    ("UntrustedSignatureWindowsFmt", "Refused to attach: the target app's code signature could not be verified (Windows error 0x%08x). Reinstall the official app and try again.", "go"),
]
