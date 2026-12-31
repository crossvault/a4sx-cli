"""GO_TEXTS for Go package `pf`; gen_texts.py reads every texts_*.py."""

PACKAGE = "pf"

TEXTS = [
    ("HostControlFdNotSocketText", "--host-control-fd must be one end of a socket pair (the agent host makes it)",
     "py:HostHold.__init__"),
    ("DirOwnerUidText", "refusing %s: owned by uid %d, not by us (%d)", "py:secure_dirs"),
    ("HostControlFdNotOpenText", "--host-control-fd: that fd is not open", "py:HostHold.__init__"),
    ("HostControlFdNotUnixText", "--host-control-fd must be a unix stream socket pair", "py:HostHold.__init__"),
    ("DirModeText", "refusing %s: mode %s, must be 0o700", "py:secure_dirs"),
    ("HostControlFdWindowsText", "--host-control-fd is not supported on Windows", "go"),
    # W0b: the Windows refusals of secure_dirs and Proxy.__init__, word for word; not new texts.
    ("WinDirNotPrivateText", "refusing %s: not private to us (its owner or an ACE lets another user in)",
     "py:secure_dirs"),
    ("WinOwnDirNotPrivateText", "refusing %s: not a private directory of ours (only we and SYSTEM)",
     "py:Proxy.__init__"),
    ("NotRealDirTextPf", "refusing %s: not a real directory (a symlink or a file)", "py:secure_dirs"),
]
