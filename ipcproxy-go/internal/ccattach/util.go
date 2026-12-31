package ccattach

import (
	"crypto/sha256"
	"encoding/hex"
	"runtime"
	"strings"
	"time"
)

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func isDarwin() bool { return runtime.GOOS == "darwin" }

// macSeconds is pf_mac_start_seconds: the seconds of a `ps -o lstart=` text ("Thu Dec 17 21:05:03 2026", UTC).
func macSeconds(s string) (int64, bool) {
	f := strings.Join(strings.Fields(s), " ")
	for _, layout := range []string{"Mon Jan 2 15:04:05 2006", "Mon Jan _2 15:04:05 2006"} {
		if t, err := time.ParseInLocation(layout, f, time.UTC); err == nil {
			return t.Unix(), true
		}
	}
	return 0, false
}
