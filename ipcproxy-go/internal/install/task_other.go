//go:build !windows

package install

import (
	"os"
	"os/user"
)

type noopTaskRunner struct{}

func defaultTaskRunner() TaskRunner {
	mustNotUseRealSideEffect("TaskRunner (schtasks)")
	return noopTaskRunner{}
}

func defaultTaskUserID() (string, error) {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username, nil
	}
	if u := os.Getenv("USER"); u != "" {
		return u, nil
	}
	return "user", nil
}

func (noopTaskRunner) CreateFromXML(taskName string, _ []byte) error {
	if err := ValidateTaskName(taskName); err != nil {
		return err
	}
	return ErrUnsupportedOS
}

func (noopTaskRunner) Delete(taskName string) error {
	if err := ValidateTaskName(taskName); err != nil {
		return err
	}
	return nil
}

// QueryWatchdogTaskXML validates taskName against the closed allowlist; returns missing on non-Windows.
func QueryWatchdogTaskXML(taskName string) ([]byte, bool, error) {
	if err := ValidateTaskName(taskName); err != nil {
		return nil, false, err
	}
	return nil, false, nil
}

func (noopTaskRunner) QueryXML(taskName string) ([]byte, bool, error) {
	return nil, false, ValidateTaskName(taskName)
}

func consoleCodePages() []codePage { return nil }

// EndWatchdogTask validates taskName against the closed allowlist; no-op on non-Windows.
func EndWatchdogTask(taskName string) error {
	mustNotUseRealSideEffect("EndWatchdogTask (schtasks /End /TN " + taskName + ")")
	return ValidateTaskName(taskName)
}
