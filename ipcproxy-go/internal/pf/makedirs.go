package pf

import (
	"errors"
	"os"
	"path/filepath"
)

// MakedirsPrivate creates every missing directory component with private permissions; existing ones are left alone.
func MakedirsPrivate(path string) error {
	path, _ = filepath.Abs(path)
	var missing []string
	for p := path; ; {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			break
		}
		missing = append(missing, p)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := MkdirPrivate(missing[i]); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}
