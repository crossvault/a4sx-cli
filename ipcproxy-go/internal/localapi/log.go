package localapi

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// DefaultLogMaxBytes is the 1 MiB rotation threshold for reasoning-proxy.log (single .1 copy).
const DefaultLogMaxBytes int64 = 1 << 20

func openRegularAppend(path string) (*os.File, error) {
	f, err := openLogFile(path)
	if err != nil {
		return nil, err
	}
	if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if serr != nil {
			return nil, serr
		}
		return nil, errors.New("localapi: log path is not a regular file")
	}
	chmodPrivate(f)
	return f, nil
}

// NewFileLog returns an owner-only, regular-file-only, 1-rotation logger.
func NewFileLog(path string, maxBytes int64) func(string) {
	if maxBytes <= 0 {
		maxBytes = DefaultLogMaxBytes
	}
	var mu sync.Mutex
	tightenRotated(path + ".1")
	return func(line string) {
		if path == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if dir := filepath.Dir(path); dir != "" && dir != "." && pf.MkdirAllPrivate(dir) != nil {
			return
		}
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Size() >= maxBytes {
			if f, oerr := openRegularAppend(path); oerr == nil {
				_ = f.Close()
				if pf.RotateFile(path, path+".1") == nil {
					tightenRotated(path + ".1")
				}
			}
		}
		f, err := openRegularAppend(path)
		if err != nil {
			return
		}
		defer f.Close()
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == 0 {
				return ' '
			}
			return r
		}, line)
		_, _ = f.WriteString(time.Now().UTC().Format(time.RFC3339) + " " + clean + "\n")
	}
}
