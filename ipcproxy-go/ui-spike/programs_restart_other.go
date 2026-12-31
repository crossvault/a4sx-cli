//go:build !darwin && !windows && !linux

package main

import (
	"context"
	"errors"
)

func defaultGracefulCloseApp(context.Context, restartTargetProc) error {
	return errors.New("unsupported_os")
}

func defaultGracefulCloseClaude(context.Context, restartTargetProc) error {
	return errors.New("unsupported_os")
}

func defaultForceEndProc(context.Context, restartTargetProc) error {
	return errors.New("unsupported_os")
}

func defaultRelaunchApp(context.Context, AppRelaunchSpec) error {
	return errors.New("unsupported_os")
}
