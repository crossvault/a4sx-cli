"""CLI_TEXTS of `launch --cell -`: a cell code read, redeemed, and its cell's key stored."""

TEXTS = [
    ("CellCodePromptText", "Cell code (from the mesh console or `%s mesh cell create`, not shown): ",
     "amdx:_mesh_read_cell_code"),
    ("CellCodeTypedNoteText", "%s: note: a code typed on the command line stays in your shell history and is visible to "
     "`ps` while this runs; `--cell -` reads it from stdin instead. (It is single use.)", "amdx:_mesh_read_cell_code"),
    ("CellCodeCancelledText", "cancelled; nothing was sent", "amdx:_mesh_read_secret_stdin"),
    ("CellCodeIsInviteText", "MESH_TEXT_CELL_CODE_IS_INVITE"),
    ("CellCodeNotOneText", "%s: that isn't a cell code (they start with a4sx_mcc_ and have 22 more characters); nothing "
     "was sent", "amdx:_mesh_read_cell_code"),
    ("CellCodeNoStoreText", "a4sx can't store a cell key on this computer (%s). The code wasn't read, and nothing was "
     "sent.", "go"),
    ("CellCodeNoAnswerText", "%s: no answer from the server while redeeming the cell code, so the code may be used. "
     "Remove the cell in the mesh console and create it again; nothing was stored", "amdx:_mesh_cell_redeem"),
    ("CellCodeUnknownText", "%s: that cell code isn't valid: it is unknown or already used, or its cell was removed or "
     "has already started. Create the cell again (in the mesh console or with `%s mesh cell create`); nothing was "
     "stored", "amdx:_mesh_cell_redeem"),
    ("CellCodeExpiredText", "%s: that cell code has expired. Remove the cell in the mesh console and create it again; "
     "nothing was stored", "amdx:_mesh_cell_redeem"),
    ("CellCodeNothingStoredText", "Nothing was stored", "amdx:_mesh_cell_redeem"),
    ("CellCodeUnsupportedText", "%s: this server doesn't offer cells yet; nothing was stored. Until it does, sessions "
     "start as before: `%s launch --mesh <mesh id> --as <name>`", "amdx:_mesh_cell_redeem"),
    ("CellCodeTooManyKeysText", "%s: your account already holds the most agent keys it may; revoke one in your browser "
     "under Account › Agent keys, then use the code again (it was not used). Nothing was stored",
     "amdx:_mesh_cell_redeem"),
    ("CellCodeTooManyTriesText", "%s: too many attempts from here; wait a few minutes, then try again with the same "
     "code if it hasn't expired. Nothing was stored", "amdx:_mesh_cell_redeem"),
    ("CellCodeWhatText", "redeeming the cell code", "amdx:_mesh_cell_redeem"),
    ("CellCodeNothingStoredExitText", "%s: nothing was stored", "amdx:_mesh_cell_redeem"),
    ("CellCodeWrongMeshText", "MESH_TEXT_CODE_WRONG_MESH"),
    ("CellCodeWrongMeshKeptText", "MESH_TEXT_CODE_WRONG_MESH_KEPT"),
    # the store (_mesh_cell_store_reply)
    ("CellCodeNotOneCellText", "%s: the server answered with a key that is not a key for one cell; it was revoked and "
     "nothing was stored", "amdx:_mesh_cell_store_reply"),
    ("CellCodeLongNameText", "%s: the cell's name «%s» has more than 48 characters, more than a session name may have "
     "here, so its key was not stored. Remove the cell in the mesh console and create it again with a shorter name",
     "amdx:_mesh_cell_store_reply"),
    ("CellCodeUncheckedText", "MESH_TEXT_CELL_KEY_UNCHECKED"),
    ("CellCodeLiveNotRevokedText", "MESH_TEXT_CELL_KEY_LIVE_NOT_REVOKED"),
    ("CellCodeLiveText", "%s: this host already holds the key of a live cell «%s» in %s. The new cell's key was revoked "
     "(that removes the new cell) and nothing was stored. Remove the stored one first (`%s mesh unpair --cell %s "
     "--mesh %s`), then create the cell again", "amdx:_mesh_cell_store_reply"),
    ("CellCodeStoreFailedText", "%s: could not store the cell key (%s); it was revoked on the server (best effort, which "
     "removes the cell), so create the cell again once this is fixed", "amdx:_mesh_cell_store_reply"),
    ("CellCodeStoppingText", "%s: stopping. The new cell's key is being revoked; that can take up to 20 seconds.", "go"),
    ("CellCodeStoppedText", "%s: stopped. The new cell's key was revoked, which removes the cell, and nothing was stored. "
     "The code is used; create the cell again to get a new one.", "go"),
    ("CellCodeStoppedKeptText", "{prog}: stopped. The code is used and nothing was stored, but a4sx couldn't confirm that "
     "the new cell's key was revoked. Remove the cell in the mesh console, {url}, and create it again.", "go"),
    ("CellCodeNoServerWhy", "this computer has no note of which server it belongs to", "go"),
    # before a key is stored: the running cells it takes off the mesh (_mesh_key_store_ask)
    ("KeyStopsOneText", "1 cell runs here (%s). Its mesh mode stops until you restart it and accept this key.",
     "amdx:*"),
    ("KeyStopsManyText", "%s cells run here (%s). Their mesh mode stops until you restart them and accept this key.",
     "amdx:*"),
    ("KeyStopsOneNoteText", "1 cell runs here (%s). Once this key is stored, its mesh mode stops until you restart it "
     "and accept the key.", "amdx:*"),
    ("KeyStopsManyNoteText", "%s cells run here (%s). Once this key is stored, their mesh mode stops until you restart "
     "them and accept the key.", "amdx:*"),
    ("KeyStopsDeclinedText", "MESH_TEXT_KEY_DECLINED"),
    ("KeyStopsDeclinedCodeText", "MESH_TEXT_KEY_DECLINED_CODE"),
]
