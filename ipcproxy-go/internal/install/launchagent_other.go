//go:build !darwin

package install

type noopLaunchAgentRunner struct{}

func defaultLaunchAgentRunner() LaunchAgentRunner {
	mustNotUseRealSideEffect("LaunchAgentRunner (launchctl)")
	return noopLaunchAgentRunner{}
}

func (noopLaunchAgentRunner) Bootstrap(_, label string) error {
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return err
	}
	return ErrUnsupportedOS
}

func (noopLaunchAgentRunner) Bootout(label, _ string) error {
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return err
	}
	return nil
}

func (noopLaunchAgentRunner) Print(label string) (string, error) {
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return "", err
	}
	return "", ErrUnsupportedOS
}
