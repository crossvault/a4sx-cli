//go:build !darwin

package install

import (
	"errors"
	"syscall"
)

var errDarwinAtomicSwapUnsupported = errors.New("darwin_atomic_swap_unsupported")

func desktopDarwinAtomicSwapOS(_, _ string) error {
	return errDarwinAtomicSwapUnsupported
}

func isDarwinAtomicSwapFallbackErr(err error) bool {
	return errors.Is(err, errDarwinAtomicSwapUnsupported) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, errors.ErrUnsupported)
}
