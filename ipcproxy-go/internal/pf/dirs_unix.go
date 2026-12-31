//go:build unix

package pf

import "os"

// MkdirPrivate is pf_mkdir_private on POSIX: mkdir 0700 (os.ErrExist when it exists).
func MkdirPrivate(path string) error { return os.Mkdir(path, 0o700) }

// MkdirAllPrivate is pf_makedirs_private on POSIX: os.MkdirAll(path, 0o700); existing dirs are left as they are.
func MkdirAllPrivate(path string) error { return os.MkdirAll(path, 0o700) }

// SettleOwnDir is what Proxy.__init__ does after making one of its own dirs: on POSIX a dir of ours with group or
// other bits is tightened to 0700 (TightenOwnedDir), never refused, so it always gives "".
func SettleOwnDir(path string) string {
	TightenOwnedDir(path)
	return ""
}

// Replace is pf_replace on POSIX: os.Rename (replacing dst atomically).
func Replace(src, dst string) error { return os.Rename(src, dst) }

// ReplacePrivateState matches Replace on POSIX (no Windows sharing/lock retry needed).
func ReplacePrivateState(src, dst string) error { return Replace(src, dst) }
