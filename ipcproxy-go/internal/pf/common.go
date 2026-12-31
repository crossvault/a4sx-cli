package pf

import (
	"errors"
	"os"
	"strings"
	"time"
)

// ErrLocked is what LockNB returns when another process holds the lock.
var ErrLocked = errors.New("held by another process")

// ErrAccessUnverified is what an ownership or peer-credential helper returns where this build cannot check it
// (Windows: the SID/ACL checks of cli/ipc_proxy.py pf_uid/pf_peer_cred are not ported). Callers refuse on it.
var ErrAccessUnverified = errors.New("access check not ported to this OS")

// StatKey is (ino, mtime_ns, size), what the Python proxy caches parsed files by.
type StatKey struct {
	Ino     uint64
	MtimeNs int64
	Size    int64
}

// KeyOf builds the StatKey of a stat result.
func KeyOf(fi os.FileInfo) StatKey {
	return StatKey{Ino: Ino(fi), MtimeNs: fi.ModTime().UnixNano(), Size: fi.Size()}
}

// StatSettle is how old a file's mtime must be before its StatKey may stand for its content.
const StatSettle = 2 * time.Second

// StatSettled reports whether a stat result may be cached: its mtime is at least StatSettle before `now`, which the
// caller takes BEFORE the stat. Until then a second write of the same size can land in the same clock tick and
// leave the key unchanged (on Windows Ino is made from mtime and size, so a replaced file has the same key too).
// An mtime in the future is never settled. Known limit, accepted: on a network drive whose clock is more than
// StatSettle behind, a fresh file already looks settled. Matches cli/ipc_proxy.py stat_settled.
func StatSettled(fi os.FileInfo, now time.Time) bool {
	return now.Sub(fi.ModTime()) >= StatSettle
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	b := []byte(s)
	if b[0] >= 'a' && b[0] <= 'z' {
		b[0] -= 'a' - 'A'
	}
	return string(b)
}

// FormatMacLstart formats a Unix epoch second the way macOS `ps -o lstart=` does under LC_ALL=C TZ=UTC
// (e.g. "Thu Nov 12 16:21:47 2026" or "Mon Jan  5 09:04:03 2026").
func FormatMacLstart(sec int64) string {
	return time.Unix(sec, 0).UTC().Format(time.ANSIC)
}

// ParseMacProcArgs2 parses a macOS KERN_PROCARGS2 sysctl buffer:
// 4-byte little-endian argc, NUL-terminated exec path, NUL padding, then argc NUL-terminated argv strings
// (the environment follows and is never read). Matches cli/ipc_proxy.py pf_mac_parse_procargs.
func ParseMacProcArgs2(raw []byte) (string, []string, error) {
	if len(raw) < 4 {
		return "", nil, errors.New("short process arguments")
	}
	argc := int(uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24)
	rest := raw[4:]
	i := 0
	for i < len(rest) && rest[i] != 0 {
		i++
	}
	if i >= len(rest) {
		return "", nil, errors.New("no exec path in the process arguments")
	}
	exe := string(rest[:i])
	for i < len(rest) && rest[i] == 0 {
		i++
	}
	if argc < 0 || argc > 65536 {
		return "", nil, errors.New("bad argc in process arguments")
	}
	// Exactly argc entries, empty ones included (an empty argument still uses one of the argc slots, so skipping
	// it would read on into the environment); fewer is an error. Matches pf_mac_parse_procargs: args[:argc] of
	// rest[i:].split(b"\0").
	args := strings.Split(string(rest[i:]), "\x00")
	if len(args) < argc {
		return "", nil, errors.New("truncated process arguments")
	}
	return exe, args[:argc], nil
}
