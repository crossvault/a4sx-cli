//go:build !windows && !darwin && !linux

package main

import (
	"context"
	"os"
	"strconv"
)

func defaultCurrentUserID() string {
	return strconv.Itoa(os.Getuid())
}

func defaultListProcesses(context.Context) ([]ProcSample, error) {
	return nil, nil
}

func defaultReadExeVersion(string) (string, error) {
	return "", nil
}

func defaultReadWindowsAppx(context.Context, string) (ProgramMSIXInfo, bool, error) {
	return ProgramMSIXInfo{}, false, nil
}
