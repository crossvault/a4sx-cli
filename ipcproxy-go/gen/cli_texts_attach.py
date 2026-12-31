"""CLI_TEXTS of `cell attach` (M2b-1b): the claim, its poller, the key store, the proxy start and the answers."""

TEXTS = [
    # the answers (approved constants, by value)
    ("CCATextNextWatch", "CCA_TEXT_NEXT_WATCH"),
    ("CCATextNextDone", "CCA_TEXT_NEXT_DONE"),
    ("CCATextNextApprove", "CCA_TEXT_NEXT_APPROVE"),
    ("CCATextNextApproveChat", "CCA_TEXT_NEXT_APPROVE_CHAT"),
    ("CCATextApproveLead", "CCA_TEXT_APPROVE_LEAD"),
    ("CCATextBoundaryShort", "CCA_TEXT_BOUNDARY_SHORT"),
    ("CCATextMeshStopped", "CCA_TEXT_MESH_STOPPED"),
    ("CCATextRemoved", "CCA_TEXT_REMOVED"),
    ("CellAttachTextNoSession", "CELL_ATTACH_TEXT_NO_SESSION"),
    ("CellAttachTextLongState", "CELL_ATTACH_TEXT_LONG_STATE"),
    ("CellAttachTextLongStateWay", "CELL_ATTACH_TEXT_LONG_STATE_WAY"),
    ("CellAttachTextRebound", "CELL_ATTACH_TEXT_REBOUND"),
    ("CellAttachTextProxyOld", "CELL_ATTACH_TEXT_PROXY_OLD"),
    ("CellAttachTextProxyFailed", "CELL_ATTACH_TEXT_PROXY_FAILED"),
    ("CellAttachTextRetry", "CELL_ATTACH_TEXT_RETRY"),
    ("CellAttachTextExpired", "CELL_ATTACH_TEXT_EXPIRED"),
    ("CellAttachTextClaimGone", "CELL_ATTACH_TEXT_CLAIM_GONE"),
    ("CellAttachTextJoinArgv", "CELL_ATTACH_TEXT_JOIN_ARGV"),
    ("CellAttachTextJoinUnsupported", "CELL_ATTACH_TEXT_JOIN_UNSUPPORTED"),
    ("CellAttachTextStandalone", "CELL_ATTACH_TEXT_STANDALONE"),
    ("CellAttachTextDone", "CELL_ATTACH_TEXT_DONE"),
    ("CellAttachTextSecondChat", "CELL_ATTACH_TEXT_SECOND_CHAT"),
    ("CellAttachTextAgain", "CELL_ATTACH_TEXT_AGAIN"),
    ("CellAttachTextNow", "CELL_ATTACH_TEXT_NOW"),
    ("CellAttachTextKeepPrivate", "CELL_ATTACH_TEXT_KEEP_PRIVATE"),
    ("CellAttachTextWrongMesh", "CELL_ATTACH_TEXT_WRONG_MESH"),
    ("CellAttachTextWrongMeshKept", "CELL_ATTACH_TEXT_WRONG_MESH_KEPT"),
    ("CellAttachTextNoMesh", "CELL_ATTACH_TEXT_NO_MESH"),
    ("CellAttachTextNoMeshKept", "CELL_ATTACH_TEXT_NO_MESH_KEPT"),
    ("CellAttachTextApproverUnknown", "CELL_ATTACH_TEXT_APPROVER_UNKNOWN"),
    ("CellAttachTextApproverEnd", "CELL_ATTACH_TEXT_APPROVER_END"),
    ("CellAttachTextLateKept", "CELL_ATTACH_TEXT_LATE_KEPT"),
    ("CellAttachTextNotOneKept", "CELL_ATTACH_TEXT_NOT_ONE_KEPT"),
    ("CellAttachTextLongNameKept", "CELL_ATTACH_TEXT_LONG_NAME_KEPT"),
    ("CellAttachTextRunningElsewhere", "CELL_ATTACH_TEXT_RUNNING_ELSEWHERE"),
    ("CellAttachTextOtherMesh", "CELL_ATTACH_TEXT_OTHER_MESH"),
    ("CellAttachTextPendingOther", "CELL_ATTACH_TEXT_PENDING_OTHER"),
    ("JoinTextWith", "JOIN_TEXT_WITH"),
    ("JoinTextRead", "JOIN_TEXT_READ"),
    ("JoinTextCellCode", "JOIN_TEXT_CELL_CODE"),
    ("JoinTextOtherServer", "JOIN_TEXT_OTHER_SERVER"),
    ("MeshTextClaimCode", "MESH_TEXT_CLAIM_CODE"),
    # JOIN_TEXT_ERRORS (the claim with --join -): the server's refusal of the invite
    ("JoinErrInviteNotFound", "that invite link doesn't work (it was revoked, or the mesh is gone); ask the mesh's admins "
     "for a new one.", "amdx:*"),
    ("JoinErrInviteExpired", "the invite link has expired; ask the mesh's admins for a new one.", "amdx:*"),
    ("JoinErrInviteUsedUp", "the invite link has been used as often as it may be; ask the mesh's admins for a new one.",
     "amdx:*"),
    ("JoinErrMemberRemoved", "you were removed from this mesh, and this invite link can't let you back in; only a new "
     "invite the mesh's admins make for you can.", "amdx:*"),
    ("JoinErrMemberLimit", "the mesh is full: its owner's plan has no room for another person. Ask the mesh's owner.",
     "amdx:*"),
    ("JoinErrCellLimit", "you already run as many cells as your plan allows; remove one you no longer use (`{prog} "
     "mesh cells` lists the ones stored here), then start again.", "amdx:*"),
    ("JoinErrLinkPaused", "this join link is paused for now; try again later.", "amdx:*"),
    ("JoinErrMeshArchived", "the mesh this invite is for is archived, so it can't be joined now; ask its admins.",
     "amdx:*"),
    ("JoinErrRateLimited", "too many joins from your account or your network in the last hour; try again later.",
     "amdx:*"),
    ("MeshTextClaimCheckMachine", "MESH_TEXT_CLAIM_CHECK_MACHINE"),
    ("MeshTextClaimCheckMachineNoHost", "MESH_TEXT_CLAIM_CHECK_MACHINE_NO_HOST"),
    ("MeshTextClaimDenied", "MESH_TEXT_CLAIM_DENIED"),
    ("MeshTextClaimExpired", "MESH_TEXT_CLAIM_EXPIRED"),
    ("MeshTextClaim404", "MESH_TEXT_CLAIM_404"),
    ("MeshTextClaimIPLimit", "MESH_TEXT_CLAIM_IP_LIMIT"),
    # the argument refusals (_cell_attach_run)
    ("AttachBadMeshText", "--mesh takes a mesh id (msh_…); nothing was sent", "amdx:_cell_attach_run"),
    ("AttachBadAsText", "--as %s: a cell's name uses only a-z, 0-9 and '-', starts and ends with a letter or digit, "
     "and has at most 48 characters; nothing was sent", "amdx:_cell_attach_run"),
    ("AttachSeveralNamedText", "%s: several cells named «%s» are stored here; add --mesh with one of: ",
     "amdx:_mesh_cell_pick"),
    # the invite (_launch_join_secret_of)
    ("JoinNotInviteText", "%s: that is not an a4sx mesh invite (a link ending in #a4sx_minv_…, or the a4sx_minv_… "
     "secret itself)", "amdx:_launch_join_secret_of"),
    ("JoinNothingSentText", "\n%s: nothing was sent", "amdx:_launch_join_secret_now"),
    # the claim (_mesh_claim_start / _mesh_claim_wait)
    ("ClaimNothingStoredSuffix", " Nothing was stored", "amdx:_mesh_claim_start"),
    ("ClaimBadAnswerText", "%s: the server's answer to the cell claim is not one this %s can use; nothing was stored",
     "amdx:_mesh_claim_start"),
    ("ClaimNoServerText", "%s: this server doesn't offer browser-approved cells yet; nothing was stored. Create the "
     "cell in the mesh console and start it with its code: `%s launch --cell -`", "amdx:_mesh_claim_start"),
    ("ClaimOldestExpiresText", "%s: the oldest waiting request expires in about %s minute%s. Nothing was stored",
     "amdx:_mesh_claim_start"),
    ("ClaimNothingStoredText", "%s: nothing was stored", "amdx:_mesh_claim_start"),
    ("ClaimTooManyText", "%s: too many new cells are being claimed right now; wait a minute, then try again. Nothing "
     "was stored", "amdx:_mesh_claim_start"),
    ("ClaimNoAnswerText", "%s: no answer from the server; nothing was stored", "amdx:_mesh_claim_start"),
    ("ClaimStartingWhat", "starting the cell claim", "amdx:_mesh_claim_start"),
    ("ClaimBadNameText", "%s: propose another name with --as <name> (a-z, 0-9 and '-', at most 48 characters)",
     "amdx:_mesh_claim_start"),
    ("ClaimCollectedText", "%s: this claim's key was already handed out and is never shown again; nothing was stored. "
     "Remove the cell in the console (Cells), then start a new one", "amdx:_mesh_claim_wait"),
    ("ClaimMergeText", "%s: the mesh is being merged; still waiting (nothing is lost).", "amdx:_mesh_claim_wait"),
    ("ClaimCapText", "%s: your account already holds the most agent keys it may. Revoke one in your browser under "
     "Account › Agent keys; this keeps waiting.", "amdx:_mesh_claim_wait"),
    ("ClaimCheckingWhat", "checking the cell claim", "amdx:_mesh_claim_wait"),
    # the key store (_cell_attach_store / _mesh_cell_store_failed)
    ("StoreNotOneCellText", "%s: the server answered with a key that is not a key for one cell; it was revoked and "
     "nothing was stored", "amdx:_cell_attach_store"),
    ("StoreLongNameText", "%s: the cell's name «%s» has more than 48 characters, more than a session name may have "
     "here; its key was revoked and nothing was stored", "amdx:_cell_attach_store"),
    ("StoreHeldText", "%s: this host already holds the key of a cell «%s» (%s). The new cell's key was revoked (that "
     "removes the new cell) and nothing was stored. Forget the stored one first (`%s mesh cell forget %s`), then "
     "start again", "amdx:_mesh_claim_keep_stored_key"),
    ("StoreFailedText", "%s: could not store the cell key (%s); it was revoked on the server (best effort, which "
     "removes the cell). Nothing was stored", "amdx:_mesh_cell_store_failed"),
    # the proxy start (_cell_attach_start_proxy and the parts of launch it uses)
    ("MeshTextNoProxyMesh", "MESH_TEXT_NO_PROXY_MESH"),
    ("MeshTextCellUID", "MESH_TEXT_CELL_UID"),
    ("PFTextSignalChanged", "PF_TEXT_SIGNAL_CHANGED"),
    ("PFTextStartUnreadable", "its start time can't be read", "amdx:_pf_win_terminate_verified"),
    ("WinProfileTooLongText", "IPC_TEXT_WIN_PROFILE_TOO_LONG"),
    ("WinRunTooLongText", "IPC_TEXT_WIN_RUN_TOO_LONG"),
    ("IdentityUnreadableText", "the cell's ipc-proxy identity is unreadable", "amdx:_deploy_proxy_prepare"),
    ("KeyNotPrivateText", "%s must be a regular file of yours with mode 600", "amdx:_mesh_open_key_fd"),
    ("KeepSigninsOldProxyText", "A cell in reduced isolation with a4sx sign-ins saved on this host needs a newer "
     "ipc_proxy.py, so the cell didn't start. Run `%s update`, then start it again", "amdx:_mesh_launch_parts"),
    ("ProxyDidntStartLogText", "%s %s: the ipc-proxy didn't start (%s)\n", "amdx:_cell_attach_start_proxy"),
    ("IdentityReplyUnreadableText", "ipc-proxy identity: unreadable reply", "amdx:_ipc_identity"),
    ("IdentityReplyBadText", "ipc-proxy identity: bad reply", "amdx:_ipc_identity"),
    ("IslandBadText", "ipc.island: use [a-z0-9._-], at most 48 characters", "amdx:_ipc_island"),
    ("IpcWritesBoolBadText", "ipc.%s: true or false", "amdx:_validate_config"),
    ("IslandFileBadText", "%s does not hold a valid island id", "amdx:_ipc_island"),
    ("MarkerNotFolderText", "%s is a link or not a folder", "amdx:_deploy_marker"),
    ("MarkerNotPrivateText", "%s isn't private to this account", "amdx:_deploy_marker"),
    ("MarkerNotPlainText", "%s is not a plain file", "amdx:_deploy_marker"),
    ("MarkerOtherAgentText", "%s is for another agent", "amdx:_deploy_marker"),
    ("ConfigNotJSONText", "%s is not valid JSON", "amdx:_load_config"),
    ("NoMeshKeyText", "no mesh key is stored for this host", "amdx:_mesh_launch_parts"),
    ("KeyIsLinkWinText", "%s is a link; the mesh key must be a regular file", "amdx:_mesh_open_key_fd"),
    ("KeyNotPrivateWinText", "%s must be a regular file only you (and SYSTEM) can read", "amdx:_mesh_open_key_fd"),
    ("CapsNotGoText", 'its answer does not say "impl": "go"', "amdx:_ipc_go_proxy"),
    ("PublicIgnoredNoteText", "%s: note: ipc.public is ignored without a listener (`%s config set ipc.listen <port>`)",
     "amdx:_mesh_launch_parts"),
    ("LanShareIgnoredNoteText", "%s: note: mesh.lan_share_cross_account is ignored in isolation %s (it is read only from "
     "the sandbox's protected config); this host's LAN addresses go to your own sessions only",
     "amdx:_mesh_launch_parts"),
    # Go-only: the Go CLI runs only the Go ipc-proxy
    ("GoImplPyText", "%s asks for the Python ipc-proxy, but this a4sx build runs only the Go ipc-proxy. Unset it (or "
     "run `a4sx config set ipc.impl go`), or use the Python a4sx for this cell. Nothing was changed.", "go"),
    ("RulesTextTwo", "RULES_TEXT_TWO"),
    ("RulesTextOtherBad", "RULES_TEXT_OTHER_BAD"),
    ("GoProxyMissingText", "this a4sx can't find its Go ipc-proxy (%s). It should be the file a4sx-ipc-proxy next to "
     "a4sx, or the file that A4SX_IPC_PROXY_BIN names. Reinstall a4sx. Nothing was changed.", "go"),
    ("GoProxyBrokenText", "the Go ipc-proxy at %s didn't answer `mesh-capabilities` (%s). Reinstall a4sx. Nothing "
     "was changed.", "go"),
    ("GoKeepsRunningText", "%s This cell keeps running on its current ipc-proxy for now; a4sx switches only once the "
     "new Go ipc-proxy can serve it.", "go"),
    ("GoListenNotInBuildText", "this a4sx build can't start a cell with a direct listener yet (ipc.listen in the "
     "config). Remove that setting, or use the Python a4sx for this cell. Nothing was changed.", "go"),
    # the poller (_cell_attach_poll_main)
    ("PollNoJobText", "%s: cell attach --_poll: no job on stdin", "amdx:_cell_attach_poll_main_inner"),
    ("PollStatusUnwritableText", "%s: the claim status can't be written (%s)", "amdx:_cell_attach_poll_main_inner"),
    # cell attach --target-pid / --target-session (PR #3434; verbatim constants from cli/amdx.py)
    ("CellAttachTextTargetInHarness", "CELL_ATTACH_TEXT_TARGET_IN_HARNESS"),
    ("CellAttachTextTargetNotLive", "CELL_ATTACH_TEXT_TARGET_NOT_LIVE"),
    ("CellAttachTextTargetNoConfig", "CELL_ATTACH_TEXT_TARGET_NO_CONFIG"),
    ("CellAttachTextTargetAlreadyCell", "CELL_ATTACH_TEXT_TARGET_ALREADY_CELL"),
    ("CellAttachTextTargetSessionMulti", "CELL_ATTACH_TEXT_TARGET_SESSION_MULTI"),
    ("CellAttachTextTargetSessionNone", "CELL_ATTACH_TEXT_TARGET_SESSION_NONE"),
    ("CellAttachTextTargetSessionBad", "CELL_ATTACH_TEXT_TARGET_SESSION_BAD"),
    ("CellAttachTextTargetPIDBad", "CELL_ATTACH_TEXT_TARGET_PID_BAD"),
    ("CellAttachTextHelpTargetPID", "CELL_ATTACH_TEXT_HELP_TARGET_PID"),
    ("CellAttachTextHelpTargetSession", "CELL_ATTACH_TEXT_HELP_TARGET_SESSION"),
    ("CellAttachTextTargetServerOld", "CELL_ATTACH_TEXT_TARGET_SERVER_OLD"),
    ("CellAttachTextTargetVersionUnchecked",
     "a4sx couldn't check the server's version. Nothing was changed. Try again in a moment.", "go"),
    ("CellAttachTextTargetStateMismatch", "CELL_ATTACH_TEXT_TARGET_STATE_MISMATCH"),
    ("CellAttachTextTargetClaudeOnly", "CELL_ATTACH_TEXT_TARGET_CLAUDE_ONLY"),
    # preserve stored cell key on claim
    ("StoreUncheckedClaimText",
     "this host already holds a key of a cell «{name}» in {mesh}, and a4sx couldn't "
     "check whether it is still in use ({why}), so it was kept. The new cell's key "
     "was revoked (that removes the new cell) and nothing was stored. Try again "
     "later; if the stored key is no longer needed, remove it first (`{prog} mesh "
     "unpair --cell {name} --mesh {mesh}`), then run the same command again", "go"),
    ("StoreUncheckedNotRevokedText",
     "this host already holds a key of a cell «{name}» in {mesh}, and a4sx "
     "couldn't check whether it is still in use ({why}), so it was kept and "
     "the new key was not stored. a4sx couldn't confirm that the new cell's "
     "key was revoked, so the new cell may still exist: remove it in the mesh "
     "console, {url}, then try again later", "go"),
    ("StoreKeptNotRevokedText",
     "this host already holds the key of a cell «{name}» ({where}), so it was kept "
     "and the new key was not stored. a4sx couldn't confirm that the new cell's key "
     "was revoked, so the new cell may still exist: remove it in the mesh console, "
     "{url}. If the stored key is no longer needed, forget it first (`{prog} mesh "
     "cell forget {name}`), then start again", "go"),
    ("StoreUnreadableWhy", "its key file on this host can't be read", "go"),
]
