"""CLI_TEXTS of the shared ground and the mesh reads (M2b-1a); gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    # the program, the env prefix and the apex
    ("Prog", "CLI_NAME"),
    ("AmdxVersion", "__version__"),   # the amdx release this build mirrors (the migration marker)
    ("HelpText", "", "pyhelp"),   # `a4sx --help`, bare `a4sx`: Python's argparse help, byte for byte
    ("EnvPrefix", "ENV_PREFIX"),
    ("PublicDomain", "PUBLIC_DOMAIN"),
    ("LegacyPublicDomain", "LEGACY_PUBLIC_DOMAIN"),
    ("BrandSlug", "BRAND_SLUG"),
    ("LegacySlug", "LEGACY_SLUG"),
    # the base: bad values
    ("BaseTextNoHost", "BASE_TEXT_NO_HOST"),
    ("BaseTextUserinfo", "BASE_TEXT_USERINFO"),
    ("BaseTextBadHost", "BASE_TEXT_BAD_HOST"),
    ("BaseTextSavedNoHost", "BASE_TEXT_SAVED_NO_HOST"),
    ("BaseTextSavedUserinfo", "BASE_TEXT_SAVED_USERINFO"),
    ("BaseTextSavedBadHost", "BASE_TEXT_SAVED_BAD_HOST"),
    ("BaseTextSavedFixLogin", "BASE_TEXT_SAVED_FIX_LOGIN"),
    ("BaseTextSavedFixEdit", "BASE_TEXT_SAVED_FIX_EDIT"),
    # amdx.json: not a regular file (a note, the default base), or broken (_load_lib's crash, in words)
    ("LibTextNotFile", "LIB_TEXT_NOT_FILE"),
    ("LibBrokenText", "%s can't be used as your saved server setting (it must be a JSON object with the server address "
     "as text in \"base\"). Nothing was sent. To fix it, %s.", "go"),
    # the HTTP client
    ("HTTPTextRedirect", "HTTP_TEXT_REDIRECT"),
    ("HTTPCouldNotReachText", "could not reach %s: %s", "amdx:_http"),
    # sign-in and the mesh error lines
    ("MeshTextNotSignedIn", "MESH_TEXT_NOT_SIGNED_IN"),
    ("MeshTextSignedInElsewhere", "MESH_TEXT_SIGNED_IN_ELSEWHERE"),
    ("MeshTextEnvSessionElsewhere", "MESH_TEXT_ENV_SESSION_ELSEWHERE"),
    ("MeshTextSigninEnded", "MESH_TEXT_SIGNIN_ENDED"),
    ("MeshTextOff", "MESH_TEXT_OFF"),
    ("MeshTextRouteMissing", "MESH_TEXT_ROUTE_MISSING"),
    ("MeshTextCellFirst", "MESH_TEXT_CELL_FIRST"),
    ("MeshTextJSONSignin", "MESH_TEXT_JSON_SIGNIN"),
    ("MeshTextJSONServer", "MESH_TEXT_JSON_SERVER"),
    ("SessionTextNotFile", "SESSION_TEXT_NOT_FILE"),
    ("SessionHintText", " — your %s session has expired or is no longer valid: run `%s login` (or refresh %sSESSION)",
     "amdx:_session_hint"),
    ("MeshErrFailedText", "%s: %s failed: %s%s", "amdx:_mesh_err"),
    ("MeshErrFailedLeadText", "%s: %s failed: ", "amdx:_mesh_err"),
    ("MeshErrFailedOffText", "%s: %s failed. ", "amdx:_mesh_err"),
    ("JSONFixLoginText", "Run `%s login` (the sign-in has expired or is no longer valid), then try again.",
     "amdx:_json_server_refusal"),
    ("JSONFixUpdateText", "Run `%s update`, then try again; it may need a newer server.", "amdx:_json_server_refusal"),
    ("JSONFixLaterText", "Try again later.", "amdx:_json_server_refusal"),
    ("JSONFixOfflineText", "Check the connection (and %sBASE), then try again.", "amdx:_json_server_refusal"),
    ("JSONOfflineDetailText", "nothing (it could not be reached)", "amdx:_json_server_refusal"),
    ("JSONFailedExitText", "%s failed (exit %s)", "amdx:_json_run"),
    # refused inside a mesh session (internal/cli/insession.go); its other texts are in cli_texts_mesh_join.py
    ("DocsURLText", "https://%s/guide/%s", "amdx:_docs_url"),
    # mesh list / show
    ("MeshResolveNeitherText", "%s: %s is neither a mesh id (msh_…) nor a mesh name", "amdx:_mesh_resolve_id"),
    ("MeshResolveNoneText", "%s: no mesh named %s among the meshes you can see", "amdx:_mesh_resolve_id"),
    ("MeshResolveSeveralText", "%s: several meshes are named %s; use the id: ", "amdx:_mesh_resolve_id"),
    ("MeshListWhat", "list meshes", "amdx:cmd_mesh_list_registry"),
    ("MeshShowWhat", "show the mesh", "amdx:cmd_mesh_show"),
    ("MeshLookupWhat", "mesh lookup", "amdx:_mesh_resolve_id"),
    ("MeshMeWhat", "your overview", "amdx:cmd_mesh_me"),
    ("MeshMeReadingWhat", "reading your overview", "amdx:cmd_mesh_me"),
    ("MeshUsageWhat", "relay usage", "amdx:cmd_mesh_usage"),
    ("MeshUsageReadingWhat", "reading the usage", "amdx:cmd_mesh_usage"),
    # the human forms this build doesn't have yet
    # private folders and files (_ipc_secure_dir)
    ("DirNotRealText", "refusing %s: not a real directory", "amdx:_ipc_secure_dir"),
    ("DirNotBelowText", "refusing %s: it isn't below %s; nothing was written", "go"),
    ("DirNotPrivateText", "refusing %s: it isn't a folder private to you (only you and SYSTEM, or mode 0700); "
     "nothing was written", "go"),
    # the cell list (_mesh_cells_list)
    ("CellsListBrokenText", "%s: note: the cell list %s could not be read; it was rebuilt from the cell keys stored "
     "here (no default cell is set).", "amdx:_mesh_cells_list"),
    ("CellsListDupsText", "%s: warning: several cell keys stored here name the same cell (%s); none of them is "
     "started as the default. Keep the one you stored: `%s mesh cells` lists them, `%s mesh cell forget <name> "
     "--mesh <mesh id>` removes one.", "amdx:_mesh_cells_list"),
    # the running cells (_mesh_running_cells: why a running proxy has no launch above it)
    ("RunWhyOtherUserText", "it runs as another user", "amdx:_mesh_running_cells"),
    ("RunWhyParentUnreadableText", "its parent process can't be read", "amdx:_mesh_running_cells"),
    ("RunWhyNotLaunchText", "its parent (pid %s) is not an %s launch of a cell", "amdx:_mesh_running_cells"),
    ("InvalidIslandText", "%s: invalid island id %s", "amdx:_mesh_island"),
    ("UnparseableURLText", "<unparseable url>", "amdx:_shown_url"),
    ("RunWhyReusedText", "its parent pid %s now belongs to a process that started after it", "amdx:_mesh_running_cells"),
    # mesh cells --json
    ("CellAttachTextCellsAttached", "CELL_ATTACH_TEXT_CELLS_ATTACHED"),
    ("CellTextOffMeshCredStore", "running, off the mesh: restart to accept the new sign-in", "amdx:*"),
    ("CellTextOffMeshOpenSSL", "running, off the mesh: a4sx can't use this computer's OpenSSL", "amdx:*"),
    ("CellTextOffMeshMoved", "running, off the mesh: the cell moved to another computer", "amdx:*"),
    ("CellTextOffMeshUpdate", "running, off the mesh: the mesh needs a newer a4sx", "amdx:*"),
    ("DeployStatusNeedsSigninText", "waiting for its Claude sign-in", "amdx:*"),
    ("DeployStatusSigninExpiredText", "its Claude sign-in has expired or was revoked", "amdx:*"),
    ("DeployStatusLimitedText", "its Claude plan's limit is used up", "amdx:*"),
    ("CellTextWaits", "waiting for your answer in its window", "amdx:*"),
    ("CellTextOffMeshOther", "running, off the mesh: restart it to bring it back", "amdx:*"),
    ("MeshErrFreshEnvText", " (or set a fresh %s)", "amdx:_mesh_err"),
    # argparse's own refusal
    ("ArgInvalidChoiceText", "invalid choice: %s (choose from %s)", "argparse:*"),
    ("ArgIgnoredExplicitText", "ignored explicit argument %s", "argparse:*"),
    ("ArgExpectedOneText", "expected one argument", "argparse:*"),
    ("ArgRequiredText", "the following arguments are required: %s", "argparse:*"),
    ("ArgAmbiguousText", "ambiguous option: %s could match %s", "argparse:*"),
    ("ArgUnrecognizedText", "unrecognized arguments: %s", "argparse:*"),
    ("ArgPrefixText", "argument %s: %s", "argparse:*"),
    # http.client's and _redirect_where's words in a failed call's line
    ("HTTPRemoteClosedText", "Remote end closed connection without response", "httpclient:*"),
    ("RedirectSameServerText", "another address on the same server", "amdx:_redirect_where"),
    ("RedirectAnotherText", "another address", "amdx:_redirect_where"),
    ("GoNotInBuildText", "`%s` isn't in this a4sx build yet (it has: %s). Run it with the Python a4sx. Nothing was "
     "read or changed.", "go"),
    ("GoJSONOnlyText", "`%s %s` without --json isn't in this a4sx build yet: add --json, or run it with the Python "
     "a4sx. Nothing was read or changed.", "go"),
]
