//go:build !linux

package install

type noopSystemdRunner struct{}

func defaultSystemdRunner() SystemdRunner {
	mustNotUseRealSideEffect("SystemdRunner (systemctl --user)")
	return noopSystemdRunner{}
}

func readSelfCgroup() string  { return "" }
func isProcessAlive(int) bool { return false }

func (noopSystemdRunner) DaemonReload() error              { return ErrUnsupportedOS }
func (noopSystemdRunner) EnableNow(string) error           { return ErrUnsupportedOS }
func (noopSystemdRunner) DisableNow(string) error          { return ErrUnsupportedOS }
func (noopSystemdRunner) TryRestart(string) error          { return ErrUnsupportedOS }
func (noopSystemdRunner) IsActive(string) (bool, error)    { return false, ErrUnsupportedOS }
func (noopSystemdRunner) CheckLinger(string) (bool, error) { return false, ErrUnsupportedOS }
