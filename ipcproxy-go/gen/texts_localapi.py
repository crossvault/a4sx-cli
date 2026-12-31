"""GO_TEXTS for Go package `localapi`; gen_texts.py reads every texts_*.py."""

PACKAGE = "localapi"

TEXTS = [
    # M8-1 (internal/localapi): verified directly against cli/amdx.py (amdx:CONST_NAME and amdx:*).
    ("ErrPlainHTTPText", "Blocked an unencrypted `http://` proxy URL. Use `https://` for remote servers (plain `http://` is only allowed for localhost or private-network addresses).", "amdx:*"),
    ("ErrUnknownKindText", "reasoning-proxy: unknown upstream kind %s", "amdx:*"),
    ("ErrFleetKindText", "reasoning-proxy: a fleet token is never sent to a kind=%s upstream", "amdx:*"),
    ("ErrFleetHostText", "reasoning-proxy: refusing to send a fleet token to a host that is not a fleet router (list it in the local config's reasoning.fleet_hosts if it is one)", "amdx:*"),
    ("ErrRenewFleetOnlyText", "reasoning-proxy: key renewal is only for a fleet router token", "amdx:*"),
    ("RouterRejectedPrefix", "router: caller token not accepted", "amdx:RPROXY_ROUTER_REJECTED"),
    ("TextRenewRetry", "The proxy tries again by itself in about {wait}; until then this session's model calls fail, so send your message again after that.", "amdx:RPROXY_TEXT_RENEW_RETRY"),
    ("TextRenewUnavailable", "the router no longer accepts this session's key, and a new one couldn't be fetched just now. The proxy tries again by itself in about {wait}; until then this session's model calls fail, so send your message again after that.", "amdx:RPROXY_TEXT_RENEW_UNAVAILABLE"),
    ("TextRenewNotTaken", "the proxy got a new key for this session just now, but the router doesn't accept it yet. The proxy tries again by itself in about {wait}; until then this session's model calls fail, so send your message again after that.", "amdx:RPROXY_TEXT_RENEW_NOT_TAKEN"),
]
