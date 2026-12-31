"""CLI_TEXTS for Package A5 meshes & people commands (mesh leave, archive, restore, transfer, member, group);
gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    # mesh leave
    ("MeshTextLeave", "MESH_TEXT_LEAVE"),
    ("MeshLeaveStillMemberText", "still a member.", "amdx:cmd_mesh_leave"),
    ("MeshLeaveWhat", "leave the mesh", "amdx:cmd_mesh_leave"),
    ("MeshLeftText", "left «%s»", "amdx:cmd_mesh_leave"),
    # mesh archive
    ("MeshTextArchive", "MESH_TEXT_ARCHIVE"),
    ("MeshTextArchived", "MESH_TEXT_ARCHIVED"),
    ("MeshArchiveWhat", "archive the mesh", "amdx:cmd_mesh_archive"),
    # mesh restore
    ("MeshTextRestored", "MESH_TEXT_RESTORED"),
    ("MeshRestoreWhat", "restore the mesh", "amdx:cmd_mesh_restore"),
    # mesh transfer
    ("MeshTextTransferSame", "MESH_TEXT_TRANSFER_SAME"),
    ("MeshTextTransferWho", "MESH_TEXT_TRANSFER_WHO"),
    ("MeshTransferWhat", "hand over the mesh", "amdx:cmd_mesh_transfer"),
    # mesh member
    ("MemberTextConfirmSuspend",
     "Suspend {who} in «{mesh}»? Their cells stop reaching anyone in the mesh, the hub included, until an admin lifts it in the console.",
     "amdx:*"),
    ("MemberTextConfirmRemove",
     "Remove {who} from «{mesh}»? All of their cells and invites are revoked, and an invite made before now can't let them back in.",
     "amdx:*"),
    ("MemberTextDoneSuspend",
     "suspended {who} in «{mesh}». Lifting it is done in the console, signed in.",
     "amdx:*"),
    ("MemberTextDoneRemove",
     "removed {who} from «{mesh}»; their cells and invites are revoked.",
     "amdx:*"),
    ("MemberTextUnknown", "MEMBER_TEXT_UNKNOWN"),
    ("MemberTextAmbiguous", "MEMBER_TEXT_AMBIGUOUS"),
    ("MemberTextHidden", "MEMBER_TEXT_HIDDEN"),
    ("MemberTextOwner", "MEMBER_TEXT_OWNER"),
    ("MemberTextOwnerRequired", "MEMBER_TEXT_OWNER_REQUIRED"),
    ("MemberSuspendWhat", "suspend the member", "amdx:cmd_mesh_member"),
    ("MemberRemoveWhat", "remove the member", "amdx:cmd_mesh_member"),
    # mesh group
    ("MeshTextGroupNone", "MESH_TEXT_GROUP_NONE"),
    ("MeshTextGroupLine", "MESH_TEXT_GROUP_LINE"),
    ("MeshTextGroupRules", "MESH_TEXT_GROUP_RULES"),
    ("MeshTextGroupMissing", "MESH_TEXT_GROUP_MISSING"),
    ("MeshTextGroupExists", "MESH_TEXT_GROUP_EXISTS"),
    ("MeshTextGroupInUse", "MESH_TEXT_GROUP_IN_USE"),
]
