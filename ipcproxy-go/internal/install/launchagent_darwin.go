//go:build darwin

package install

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
)

const launchctlPath = "/bin/launchctl"

type launchctlExecFunc func(exe string, args ...string) ([]byte, error)

type darwinLaunchAgentRunner struct {
	execFn launchctlExecFunc
	uidFn  func() int
}

func defaultLaunchAgentRunner() LaunchAgentRunner {
	mustNotUseRealSideEffect("LaunchAgentRunner (launchctl)")
	return &darwinLaunchAgentRunner{}
}

func (r *darwinLaunchAgentRunner) uid() int {
	if r != nil && r.uidFn != nil {
		return r.uidFn()
	}
	return os.Getuid()
}

func (r *darwinLaunchAgentRunner) domainTarget() string {
	return fmt.Sprintf("gui/%d", r.uid())
}

func (r *darwinLaunchAgentRunner) serviceTarget(label string) string {
	return fmt.Sprintf("gui/%d/%s", r.uid(), label)
}

func (r *darwinLaunchAgentRunner) run(args ...string) ([]byte, error) {
	if r != nil && r.execFn != nil {
		return r.execFn(launchctlPath, args...)
	}
	mustNotUseRealSideEffect(fmt.Sprintf("launchctl (%v)", args))
	hostpath.Service()
	cmd := exec.Command(launchctlPath, args...)
	return cmd.CombinedOutput()
}

func (r *darwinLaunchAgentRunner) Bootstrap(plistPath, label string) error {
	if r.uid() == 0 {
		return ErrLaunchAgentRefusedAsRoot
	}
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return err
	}
	if !isSafePOSIXAbsPath(plistPath) {
		return fmt.Errorf("%w: plist_path", ErrUnsafeLaunchAgent)
	}
	domain := r.domainTarget()
	if out, err := r.run("bootstrap", domain, plistPath); err != nil {
		// If already loaded, bootout cleanly and retry bootstrap once.
		if _, perr := r.run("print", r.serviceTarget(label)); perr == nil {
			_, _ = r.run("bootout", r.serviceTarget(label))
			if out2, err2 := r.run("bootstrap", domain, plistPath); err2 != nil {
				return fmt.Errorf("launchctl_bootstrap: %w (%s)", err2, string(out2))
			}
			return nil
		}
		return fmt.Errorf("launchctl_bootstrap: %w (%s)", err, string(out))
	}
	return nil
}

func (r *darwinLaunchAgentRunner) Bootout(label, _ string) error {
	if r.uid() == 0 {
		return ErrLaunchAgentRefusedAsRoot
	}
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return err
	}
	target := r.serviceTarget(label)
	if out, err := r.run("bootout", target); err != nil {
		// Locale-independent idempotency check: if print also fails, the job is already unloaded.
		if _, perr := r.run("print", target); perr != nil {
			return nil
		}
		return fmt.Errorf("launchctl_bootout: %w (%s)", err, string(out))
	}
	return nil
}

func (r *darwinLaunchAgentRunner) Print(label string) (string, error) {
	if err := ValidateLaunchAgentLabel(label); err != nil {
		return "", err
	}
	out, err := r.run("print", r.serviceTarget(label))
	if err != nil {
		return string(out), fmt.Errorf("launchctl_print: %w", err)
	}
	return string(out), nil
}
