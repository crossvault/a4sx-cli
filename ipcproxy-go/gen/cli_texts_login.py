"""CLI_TEXTS of `a4sx login` and `a4sx logout` (M2b-2, W3 sign-in); gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    ("UpstreamCmdPlaceholder", "UPSTREAM_CMD_PLACEHOLDER"),
    # login: the server, --token
    ("LoginSigningInText", "signing in to %s://%s", "amdx:cmd_login"),
    ("LoginTokenInvalidText", "that token isn't a valid session (HTTP %s) — do a fresh `%s login`", "amdx:cmd_login"),
    ("LoginTokenSavedText", "saved. your personal library is ready on %s — no browser needed.", "amdx:cmd_login"),
    # login: the device flow
    ("LoginBrowserFailedText", "the browser could not be opened", "amdx:_login_browser_and_poll"),
    ("LoginWaitingText", "waiting for you to sign in and approve in the browser...", "amdx:_login_browser_and_poll"),
    ("LoginStillWaitingText", "  still waiting… (%sm%ss left) — open the link and approve the code %s",
     "amdx:_login_browser_and_poll"),
    ("LoginTimedOutText", "login timed out — nobody approved it; run `%s login` again when you're ready",
     "amdx:_login_browser_and_poll"),
    ("LoginRestartedText", "\nthe sign-in %s — started a fresh one (%s/%s); a link you already opened keeps working.",
     "amdx:_login_browser_and_poll"),
    ("LoginMissingPollTokenText",
     "%s: the sign-in server's reply was missing its security token, so sign-in stopped. Run `%s login` again.",
     "amdx:_login_browser_and_poll"),
    ("LoginConfirmEmailText", "\nsigned in, but this account must confirm an email address first: open %s://%s/ in a "
     "browser, confirm the code we email you, then run `%s login` again.", "amdx:cmd_login"),
    ("LoginSignedInText", "\nsigned in on %s. To start a cell, run `a4sx launch --cell` in a project folder.", "amdx:cmd_login"),
    ("LoginNewAccountText", "\nthis sign-in created a new account. %s", "amdx:cmd_login"),
    ("LoginDieText", "Could not complete %s: %s. Try again in a moment%s", "amdx:_die"),
    ("LoginDieUnexpectedText",
     "Could not complete %s because the server returned an unexpected error (%s). Try again in a moment, or run with `--debug` if it persists%s",
     "amdx:_die"),
    ("LoginServerWaitText", "the server %s (HTTP %s) — retrying in %ss…", "amdx:_login_start"),
    # login: why no browser is opened here
    ("LoginNoBrowserSSHText", "this is an SSH session", "amdx:_no_browser_reason"),
    ("LoginNoBrowserDisplayText", "there is no graphical display (DISPLAY / WAYLAND_DISPLAY unset)",
     "amdx:_no_browser_reason"),
    ("LoginNoBrowserNoneText", "no web browser is configured", "amdx:_no_browser_reason"),
    ("LoginNoBrowserTextModeText", "only a text-mode browser is available", "amdx:_no_browser_reason"),
    # login: the pairing
    ("LoginOpenExpiredVerb", "If the browser tab says it expired, open", "amdx:_show_pairing"),
    ("LoginOpenText", "\n%s in your browser and sign in:\n\n  %s\n", "amdx:_show_pairing"),
    ("LoginNoBrowserHereText", "\nNo browser can be opened from here (%s).", "amdx:_show_pairing"),
    ("LoginAnyDeviceText", "Sign in from any device — your phone or another computer:\n\n  %s\n", "amdx:_show_pairing"),
    ("LoginVerifyURLText", "  (or open %s and type the code below)\n", "amdx:_show_pairing"),
    ("LoginTokenHintText", "Already signed in somewhere? `%s login --token <ge_sess_…>` stores a session you already "
     "have — no browser needed.\n", "amdx:_show_pairing"),
    ("LoginCodeText", "On the approval page, confirm this code matches (anti-phishing check):\n\n      %s\n",
     "amdx:_show_pairing"),
    # login: cells running here that would leave the mesh (#2309 F3)
    ("LoginStopsOneText", "1 cell runs here (%s). Its mesh mode stops until you restart it and accept this sign-in.",
     "amdx:*"),
    ("LoginStopsManyText", "%s cells run here (%s). Their mesh mode stops until you restart them and accept this "
     "sign-in.", "amdx:*"),
    ("MeshTextLoginAsk", "MESH_TEXT_LOGIN_ASK"),
    ("MeshTextLoginDeclined", "MESH_TEXT_LOGIN_DECLINED"),
    # login: the sign-in store
    ("LoginNotSavedWriteText", "%s: nothing was saved: could not write %s private to you (%s)",
     "amdx:_pf_win_secret_write"),
    ("LoginNotSavedDirText", "%s: nothing was saved: cannot make %s private to you (%s); keep it on an NTFS drive "
     "inside your user profile", "amdx:_pf_win_cfg_dir"),
    # logout
    ("LogoutNotSignedInText", "not signed in here — no stored %s credential to remove.", "amdx:cmd_logout"),
    ("LogoutTextAlreadyInvalid", "LOGOUT_TEXT_ALREADY_INVALID"),
    ("LogoutTextNotConfirmed", "LOGOUT_TEXT_NOT_CONFIRMED"),
    ("LogoutNoteNotConfirmed", "LOGOUT_NOTE_NOT_CONFIRMED"),
    ("KeyRevokeTextNotConfirmed", "KEY_REVOKE_TEXT_NOT_CONFIRMED"),
    ("LogoutTextUnreadable", "LOGOUT_TEXT_UNREADABLE"),
    ("LogoutRemovedText", "signed out: the stored %s credential is removed from this machine.", "amdx:cmd_logout"),
    ("LogoutAllInvalidNote", "it was already no longer valid on %s", "amdx:cmd_logout"),
    ("LogoutRouterNote", "NOT revoked: a router token can't revoke itself; revoke it on your account page "
     "(Account › Tokens) if it may still be valid", "amdx:cmd_logout"),
    ("LogoutProviderKeyNote", "your own provider key: deleted here only, it stays valid with its provider",
     "amdx:cmd_logout"),
    ("LogoutEnvNoteText", "note: %s is set in this shell and still signs you in; unset it to sign out fully.",
     "amdx:cmd_logout"),
    # before every command: the old config dir copied in, the legacy base rewritten (amdx main)
    ("LoginMigratedText", "%s: copied your config %s -> %s (the old dir is kept).", "amdx:_migrate_config"),
    ("LoginMigrateFailedText", "%s: could not copy %s to %s (%s); using %s for now.", "amdx:_migrate_config"),
    ("LoginMigrationMarkerText", "copied from %s on %s by %s %s\n", "amdx:_write_marker"),
    # Windows: CFG_DIR private before a sign-in is written
    ("LoginNotSavedText", "%s: nothing was saved: %s", "amdx:_pf_win_cfg_dir"),
    ("LoginMadePrivateText", "%s: made %s private to you (it was readable by other accounts)",
     "amdx:_pf_win_dir_private"),
    ("LoginDirNotRealText", "refusing %s: it is not a real directory but a link, a junction or a file, so what a4sx "
     "writes there could land somewhere else. Move it aside (in PowerShell: ", "amdx:_pf_win_dir_private"),
    ("LoginDirNotRealRenameText", 'Rename-Item "%s" "%s.old") and run the command again; a4sx then creates ',
     "amdx:_pf_win_dir_private"),
    ("LoginDirNotRealTailText", "a private folder in its place. Until then a4sx does not use it.",
     "amdx:_pf_win_dir_private"),
    # #3353: the login page the browser opens (the URL never in a process's argv); {url} is the HTML-escaped login
    # URL. Byte for byte the Python twin's page.
    ("LoginPageHTML", "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><meta name=\"referrer\" "
     "content=\"no-referrer\">\n<meta http-equiv=\"refresh\" content=\"0; url={url}\">\n<title>a4sx sign-in</title>"
     "</head>\n<body><a href=\"{url}\">Continue to the a4sx sign-in</a></body></html>\n", "go"),
]

