//go:build !windows

package harness

// POSIX socket path checks ported from cli/ipc_proxy.py: _cx_ours, _cx_trusted_owner, _cx_safe_dirs and
// codex_socket_path. Where "us" can't be told (pfUid's error) every check refuses.

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// cxOurs is _cx_ours: fi belongs to us.
func cxOurs(fi os.FileInfo) bool {
	uid, err := pfUid()
	return err == nil && pf.FileOwnedBy(fi, uid, 0)
}

// cxTrustedOwner is _cx_trusted_owner: fi belongs to us or to root.
func cxTrustedOwner(fi os.FileInfo) bool {
	uid, err := pfUid()
	return err == nil && pf.FileOwnedByOrRoot(fi, uid)
}

// cxSafeDirs is _cx_safe_dirs: every directory from / down to dir (absolute, link-free) is owned by root or by
// us, and one others may write only with the sticky bit; the last one must be ours and writable by no one else.
func cxSafeDirs(dir string) bool {
	var parts []string
	for _, p := range strings.Split(dir, string(os.PathSeparator)) {
		if p != "" {
			parts = append(parts, p)
		}
	}
	chain := []string{string(os.PathSeparator)}
	for i := range parts {
		chain = append(chain, string(os.PathSeparator)+strings.Join(parts[:i+1], string(os.PathSeparator)))
	}
	for k, d := range chain {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || !cxTrustedOwner(fi) {
			return false
		}
		groupOtherW := fi.Mode().Perm()&0o022 != 0
		if k == len(chain)-1 {
			if !cxOurs(fi) || groupOtherW {
				return false
			}
		} else if groupOtherW && fi.Mode()&os.ModeSticky == 0 {
			return false
		}
	}
	return true
}

// realpath is os.path.realpath for a path that exists (the links resolved, absolute).
func realpath(p string) (string, error) {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	return filepath.Abs(r)
}

// pyDirname is posixpath.dirname: everything up to the last separator, its trailing separators off (unless
// that is all there is). No cleaning, unlike filepath.Dir, which would drop a `x/..` as text.
func pyDirname(p string) string {
	sep := string(os.PathSeparator)
	head := p[:strings.LastIndex(p, sep)+1]
	if head != "" && strings.Trim(head, sep) != "" {
		head = strings.TrimRight(head, sep)
	}
	return head
}

// SocketPath is codex_socket_path: the socket to connect to, or ok false. It must be a socket of ours with no
// group or other bits; links are followed one at a time (at most CodexLinkHops), each only when it is ours and sits
// in a directory chain no one else can swap (cxSafeDirs); the final socket's directory chain must pass too. The
// RESOLVED path is returned, so the connect never goes through a link again.
func SocketPath(path string) (string, bool) {
	if path == "" {
		return "", false
	}
	cur, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}
	hop := 0
	for ; hop <= CodexLinkHops; hop++ {
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", false
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			break
		}
		// os.path.realpath(os.path.dirname(cur)): the directory part as written (never cleaned: `b/..` after a
		// link b is the kernel's, resolved through b's target, not dropped as text), then the links resolved
		here, err := realpath(pyDirname(cur))
		if err != nil || !cxOurs(fi) || !cxSafeDirs(here) {
			return "", false
		}
		target, err := os.Readlink(cur)
		if err != nil {
			return "", false
		}
		if filepath.IsAbs(target) { // os.path.join: never normalised (`..` is the kernel's, at the next lstat)
			cur = target
		} else if strings.HasSuffix(here, string(os.PathSeparator)) {
			cur = here + target
		} else {
			cur = here + string(os.PathSeparator) + target
		}
	}
	if hop > CodexLinkHops {
		return "", false // too many links
	}
	real, err := realpath(cur)
	if err != nil || !cxSafeDirs(filepath.Dir(real)) {
		return "", false
	}
	fi, err := os.Lstat(real)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || !cxOurs(fi) || fi.Mode().Perm()&0o077 != 0 {
		return "", false
	}
	return real, true
}
