//go:build unix

package sessionbackup

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func osAvailableDiskSpace(dir string) (uint64, error) {
	probe := existingAncestor(dir)
	var st unix.Statfs_t
	if err := unix.Statfs(probe, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, nil
	}
	return st.Bavail * uint64(st.Bsize), nil
}

func existingAncestor(path string) string {
	cur := filepath.Clean(path)
	for {
		if _, err := os.Stat(cur); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur
		}
		cur = parent
	}
}

func isPlatformNoSpace(err error) bool {
	return errors.Is(err, unix.ENOSPC)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
