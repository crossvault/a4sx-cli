package harness

// The app-server / runner socket checks shared by the Codex and ACP adapters, ported from cli/ipc_proxy.py:
// SocketPath (OS-specific in sockpath_unix.go / sockpath_windows.go) and peerOK (codex_peer_ok).

import (
	"net"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// CodexLinkHops is CODEX_LINK_HOPS: the most symlinks followed to the socket on POSIX (a longer chain is refused).
const CodexLinkHops = 8

// peerUidOf is the uid of the process at the other end of c (pf.PeerCred); a var so a test can play another user.
var peerUidOf = func(c *net.UnixConn) (int, error) {
	_, uid, err := pf.PeerCred(c)
	return uid, err
}

// peerOK is codex_peer_ok: the process that answered c runs as us (SO_PEERCRED / LOCAL_PEERCRED on POSIX;
// SIO_AF_UNIX_GETPEERPID + user SID match on Windows). Where the peer can't be read, or "us" can't be told, it is
// refused.
func peerOK(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	uid, err := peerUidOf(uc)
	if err != nil {
		return false
	}
	me, err := pfUid()
	return err == nil && pf.PeerIsUs(uc, uid, me)
}
