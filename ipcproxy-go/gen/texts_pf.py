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
    # #5227: unified folder permission closing and one-time notices (internal/pf/folderperms_unix.go).
    ("FolderPermsClosedReadableText", "a4sx: closed permissions on %s to %04o so only your account can access it because other users on this computer could read it.", "go"),
    ("FolderPermsClosedWritableText", "a4sx: closed permissions on %s to %04o because other users on this computer could change files in it until now; check its contents (such as settings, keys, or cell files) for unexpected changes.", "go"),
    ("FolderPermsClosedReadableMultiText", "a4sx: closed permissions on %s to %04o so only your account can access them because other users on this computer could read them.", "go"),
    ("FolderPermsClosedWritableMultiText", "a4sx: closed permissions on %s to %04o because other users on this computer could change files in them until now; check their contents (such as settings, keys, or cell files) for unexpected changes.", "go"),
    ("FolderPermsFailedSymlinkText", "a4sx: could not tighten permissions on %s (it is a symlink); replace it with a private directory owned by your account.", "go"),
    ("FolderPermsFailedOwnerCtrlText", "a4sx: could not tighten permissions on %s (owned by another account); check ownership and make it private (0700).", "go"),
    ("FolderPermsFailedNotDirCtrlText", "a4sx: could not tighten permissions on %s (not a directory); replace it with a private directory.", "go"),
    ("FolderPermsFailedOtherCtrlText", "a4sx: could not tighten permissions on %s (%s); fix permissions manually to 0700.", "go"),
    ("FolderPermsFailedOwnerText", "a4sx: could not tighten permissions on %s (owned by another account); check ownership and run chmod 700 %s.", "go"),
    ("FolderPermsFailedNotDirText", "a4sx: could not tighten permissions on %s (not a directory); replace it with a private directory and run chmod 700 %s.", "go"),
    ("FolderPermsFailedOtherText", "a4sx: could not tighten permissions on %s (%s); fix permissions manually with chmod 700 %s.", "go"),
    ("FolderPermsDetailForeignOwnerText", "owned by another account", "go"),
    ("FolderPermsDetailSymlinkText", "it is a symlink", "go"),
    ("FolderPermsDetailModeRemainedText", "mode remained %04o after fchmod", "go"),
]
