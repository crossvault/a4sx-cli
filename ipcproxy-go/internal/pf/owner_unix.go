//go:build unix

package pf

import (
	"net"
	"os"
)

// The OS-neutral ownership helpers (W0a). Each caller still asks its own "who are we" hook first (pf.Uid or a
// test's stand-in) and refuses on its error; these helpers then decide with that uid. On POSIX they are exactly the
// comparisons the call sites made before: same checks, same order, same refusals. On Windows (owner_windows.go) the
// uid means nothing and the decision is the SID / ACL one.

// PeerIsUs: the process at the other end of c (whose uid PeerCred gave as peerUid) runs as us (me, from pf.Uid).
// POSIX: peerUid == me.
func PeerIsUs(_ *net.UnixConn, peerUid, me int) bool {
	return peerUid == me
}

// OwnedPrivateFile: the file open as f, whose fstat is fi, is ours (me, from pf.Uid) and grants group and others
// none of `mask` (pf_owned_private on one handle). POSIX: fi's owner is me and fi's mode has no bit of mask.
func OwnedPrivateFile(_ *os.File, fi os.FileInfo, me int, mask os.FileMode) bool {
	return FileUid(fi) == me && fi.Mode().Perm()&mask == 0
}

// IsPrivateOwnedAt is IsPrivateOwned for the directory at path (lstat'ed as fi): POSIX decides from fi alone.
func IsPrivateOwnedAt(_ string, fi os.FileInfo) bool {
	return IsPrivateOwned(fi)
}

// OwnedPrivateDir: the directory at path (lstat'ed as fi) is ours and grants group and others none of `mask`.
func OwnedPrivateDir(_ string, fi os.FileInfo, mask os.FileMode) bool {
	me, err := Uid()
	return err == nil && FileOwnedBy(fi, me, mask)
}

// FileOwnedBy: fi (an lstat or fstat result) belongs to us (me, from pf.Uid) and its mode has no bit of mask
// (mask 0: the owner only). POSIX: fi's owner is me. For the checks that hold a FileInfo and nothing else.
func FileOwnedBy(fi os.FileInfo, me int, mask os.FileMode) bool {
	return FileUid(fi) == me && fi.Mode().Perm()&mask == 0
}

// FileOwnedByOrRoot is _cx_trusted_owner: fi belongs to us (me) or to root.
func FileOwnedByOrRoot(fi os.FileInfo, me int) bool {
	return FileUid(fi) == me || FileUid(fi) == 0
}

// IsOwnedPrivateUnixSocket reports whether path is a real Unix domain socket (not a symlink, directory, regular
// file, or FIFO) owned by the current user with no group or other permission bits (fail closed on any error).
func IsOwnedPrivateUnixSocket(path string) bool {
	if path == "" {
		return false
	}
	me, err := Uid()
	if err != nil {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	return FileOwnedBy(fi, me, 0o077)
}
