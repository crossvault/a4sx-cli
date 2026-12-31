"""CLI_TEXTS of `mesh join` (`_mesh_invite_secret` and `cmd_mesh_join`); gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    # _mesh_invite_secret
    ("MeshJoinHiddenPromptText", "invite link or secret (hidden): ", "amdx:_mesh_invite_secret"),
    ("MeshJoinBadInviteText",
     "%s: that is not an a4sx mesh invite (a link ending in #a4sx_minv_…, or the a4sx_minv_… secret itself)",
     "amdx:_mesh_invite_secret"),
    ("MeshJoinNoEchoText",
     "{prog}: this terminal can't hide what you type, so a4sx didn't ask for the invite. Run the command again in another terminal.",
     "go"),
    ("MeshJoinIncompletePreviewText",
     "{prog}: the server sent an incomplete invite preview, so nothing was joined. Try again later.",
     "go"),
    # cmd_mesh_join constants
    ("MeshTextJoin", "MESH_TEXT_JOIN"),
    ("MeshTextRequestSent", "MESH_TEXT_REQUEST_SENT"),
    ("MeshTextJoinNext", "MESH_TEXT_JOIN_NEXT"),
    # cmd_mesh_join inline texts
    ("MeshJoinWorkspaceWhat", "join through the workspace", "amdx:cmd_mesh_join"),
    ("MeshJoinWorkspaceJoinedText", "joined «%s» as %s", "amdx:cmd_mesh_join"),
    ("MeshJoinAskToJoinText", "Ask to join?", "amdx:cmd_mesh_join"),
    ("MeshJoinRequestNothingSentText", "nothing sent.", "amdx:cmd_mesh_join"),
    ("MeshJoinRequestWhat", "send the join request", "amdx:cmd_mesh_join"),
    ("MeshJoinPreviewWhat", "read the invite", "amdx:cmd_mesh_join"),
    ("MeshJoinPreviewLineText", "invite to «%s» (%s) as %s", "amdx:cmd_mesh_join"),
    ("MeshJoinPreviewValidUntilText", ", valid until %s", "amdx:cmd_mesh_join"),
    ("MeshJoinPreviewNoteText", "note from the admin: %s", "amdx:cmd_mesh_join"),
    ("MeshJoinPromptText", "Join?", "amdx:cmd_mesh_join"),
    ("MeshJoinDeclinedText", "not joined; the invite is unused.", "amdx:cmd_mesh_join"),
    ("MeshJoinWhat", "join", "amdx:cmd_mesh_join"),
    ("MeshJoinJoinedText", "joined «%s» as %s (%s)", "amdx:cmd_mesh_join"),
    # A4SX_MESH_SESSION=1 dispatch guard (amdx.py main / _mesh_session_blocks / _docs_line)
    ("MeshTextInSession", "MESH_TEXT_IN_SESSION"),
    ("MeshTextInSessionFix", "MESH_TEXT_IN_SESSION_FIX"),
    ("MeshTextInSessionPerson", "MESH_TEXT_IN_SESSION_PERSON"),
    ("DocsLineText", "Docs: %s (`%s docs %s`)", "amdx:_docs_line"),
]
