"""GO_TEXTS for Go package `mesh`; gen_texts.py reads every texts_*.py."""

PACKAGE = "mesh"

TEXTS = [
    # Moved here from the Go code (#3027 round 2), each word for word from its Python source; not new texts.
    ("KeyFileNotPrivateText", "Refused to use %s because its permissions are too open or it isn't a regular file owned by you. Restrict it to owner-only read/write (`chmod 600`) and retry.", "go"),
    ("KeyFileNotPrivateWindowsText", "Refused to use %s because its permissions are too open or it isn't a regular file owned by you. Restrict its permissions to your Windows user only (Properties > Security or `icacls`) and retry.", "go"),
    ("CertNotEd25519Text", "the instance certificate does not hold an Ed25519 key", "py:MeshIdentity.__init__"),
    ("BadRegistryText", "--mesh-registry must be https://<host>[:port] (http only for a loopback dev registry)",
     "py:MeshRegistry.__init__"),
    ("NotEd25519SPKIText", "not an Ed25519 SPKI", "py:mesh_aid_from_spki"),
    #  round 2: Go parses key.pem itself; Python leaves that to openssl.)
    ("KeyNotEd25519Text", "key.pem isn't a valid key of an a4sx cell. If you have a backup of this file, put it back: the key is what makes this cell itself.", "go"),
    #  round 2b F6: Go checks that key.pem is the certificate's key.)
    ("KeyCertMismatchText", "This cell's private key (`key.pem`) doesn't match its certificate, so it can't join the mesh. Restore the matching `key.pem` from backup or re-issue this cell's credentials and try again.", "go"),
    ("RevocationsHTTPText", "Could not refresh the mesh revocation list (server error %d). The proxy will retry automatically; check your network or sign-in if this persists.", "go"),
    # #3036 (MeshMode), each word for word from its Python source; not new texts.
    ("BadMeshIDText", "--mesh needs a valid mesh ID starting with `msh_`. Run `a4sx mesh list` to see your mesh IDs.", "py:MeshMode.__init__"),
    ("BadTierText", "--mesh-tier is sandbox, uid or reduced", "py:MeshMode.__init__"),
    ("UidTierText", "separate-user isolation is not built into this proxy yet", "py:MeshMode.__init__"),
    ("MeshRetryingText", "mesh mode is off until it registers (still trying; local peers keep working)", "py:*"),
    ("MeshUpAfterRetryText", "mesh mode is on: registered after all", "py:*"),
    ("MeshPartFailedText", "internal: a part of the mesh connection failed (%s: %s); it's started again by itself", "py:*"),
    ("MeshPartDownText", "This cell hasn't been fully connected to its mesh since %s: %s. a4sx keeps trying by itself.", "py:*"),
    ("MeshPartBackText", "This cell is fully connected to its mesh again.", "py:*"),
    ("MeshPartWhyDiskFullText", "the disk is full", "py:*"),
    ("MeshPartWhyNoAccessText", "a4sx can't write one of its files", "py:*"),
    ("MeshPartWhyNoAnswerText", "the server can't be reached", "py:*"),
    ("MeshPartWhyNotLetInText", "the server doesn't let this cell in right now", "py:*"),
    ("MeshPartWhyNotBoundText", "no chat is connected to this cell", "py:*"),
    ("MeshPartWhyKeyMissingText", "this cell's key isn't on this computer", "py:*"),
    ("MeshPartWhyUnexpectedText", "an unexpected error", "py:*"),
    # #3036 round 6 (F7): the first bootstrap retry line with its message part, word for word.
    ("MeshBootstrapRetryText", "%s: %s; %s", "py:MeshMode._bootstrap"),
    # a4sx-protocol v0.12.15 §4.3a (the registration challenge), each word for word from its Python source; not
    # new texts. the review's sentence rule: a `{code}: {text}` that ends in a full stop gets its
    # tail as a sentence of its own; MeshRetryingSentenceText is Python's MESH_TEXT_RETRYING_SENTENCE (tester-
    # MeshChallengeInvalidText the spec's §6.2 text.
    ("MeshRetryingSentenceText", "Mesh mode is off until it registers (still trying; local peers keep working).",
     "py:*"),
    ("MeshBootstrapRetrySentenceText", "%s: %s %s", "py:MeshMode._bootstrap"),
    ("MeshChallengeInvalidText", "The session's registration challenge wasn't valid (malformed, expired, already "
     "used, or not for this mesh and key). The proxy will fetch a new one.", "py:*"),
    ("RegChallengeBadText", "the registry's registration challenge is not 43-128 base64url characters",
     "py:MeshMode._registration_challenge"),
    # #3166 review (finding 1): the bootstrap's stop line and what it says with it, each word for word from its
    # Python source; not new texts. MeshOffSessionSentenceText is Python's MESH_TEXT_OFF_SESSION_SENTENCE
    # rule); the sentence form of the
    # line is MeshBootstrapRetrySentenceText's "%s: %s %s" (Python says both in MeshMode._bootstrap).
    ("MeshOffSessionText", "%s: %s; mesh mode is off for this session (local peers keep working)",
     "py:MeshMode._bootstrap"),
    ("MeshOffSessionSentenceText", "Mesh mode is off for this session (local peers keep working).", "py:*"),
    ("MeshCellFirstText", "Sessions now start from a cell. Create one in the mesh console or with `a4sx mesh cell "
     "create <mesh> <name>`, then start it with `a4sx launch --cell -`.", "py:*"),
    ("MeshClientUpdateText", "This mesh uses access rules, and this version of a4sx can't follow them, so this "
     "cell stays offline in the mesh. Update a4sx (`a4sx update`) and start the cell again. Local peers keep "
     "working.", "py:*"),
    ("MeshCellMovedText", "Mesh mode stopped: \u00ab%s\u00bb was started on another computer, so this session left "
     "the mesh.", "py:*"),
    ("MeshThisCellText", "this cell", "py:MeshMode.moved_text"),
    # #3166 review (round 3): the mint's stop line (MeshMode._mint_or_stop) and its sentence form
    # (MESH_TEXT_OFF_SESSION_SHORT_SENTENCE,, and
    # register's own refusals of the registry's answer, each word for word; not new texts.
    ("MeshOffSessionShortText", "%s: %s; mesh mode is off for this session", "py:MeshMode._mint_or_stop"),
    ("MeshOffSessionShortSentenceText", "Mesh mode is off for this session.", "py:*"),
    ("BadAidText", "the registry registered another aid for this key", "py:MeshMode.register"),
    ("RegNoInstanceText", "the registry answered the registration without an instance id", "py:MeshMode.register"),
    ("RegOtherInstanceText", "the registry registered another instance than this cell", "py:MeshMode.register"),
    # #2283: pending-cell approval notice to an admin's running cell (internal/mesh/mode.go handlePendingCells).
    ("MeshPendingCellNoticeText", "\u00ab%s\u00bb waits for your approval in \u00ab%s\u00bb; let it in or turn it away: %s", "go"),
]
