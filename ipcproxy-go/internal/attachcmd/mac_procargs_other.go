//go:build !darwin

package attachcmd

import "errors"

func readMacProcArgsRaw(pid int) ([]byte, error) {
	return nil, errors.New("kern.procargs2 unsupported on this OS")
}
