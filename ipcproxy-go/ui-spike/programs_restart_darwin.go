//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
	"golang.org/x/sys/unix"
)

var (
	darwinAppKitOnce      sync.Once
	darwinAppKitOK        bool
	darwinAutoreleasePush func() uintptr
	darwinAutoreleasePop  func(uintptr)
)

func initDarwinAppKit() bool {
	darwinAppKitOnce.Do(func() {
		if objcLib, err := purego.Dlopen("/usr/lib/libobjc.A.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL); err == nil {
			purego.RegisterLibFunc(&darwinAutoreleasePush, objcLib, "objc_autoreleasePoolPush")
			purego.RegisterLibFunc(&darwinAutoreleasePop, objcLib, "objc_autoreleasePoolPop")
		}
		if _, err := purego.Dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", purego.RTLD_NOW|purego.RTLD_GLOBAL); err == nil {
			darwinAppKitOK = true
		}
	})
	return darwinAppKitOK
}

// verifyDarwinPIDStartTime re-checks kernel UID and start time right before OS signaling.
func verifyDarwinPIDStartTime(target restartTargetProc) error {
	if target.PID <= 0 || target.StartTimeUnixNano <= 0 {
		return errors.New("pid_start_time_mismatch")
	}
	k, err := unix.SysctlKinfoProc("kern.proc.pid", target.PID)
	if err != nil || int(k.Proc.P_pid) != target.PID {
		return errProcessGone
	}
	if int(k.Eproc.Ucred.Uid) != os.Getuid() {
		return errors.New("owner_mismatch")
	}
	startNano := k.Proc.P_starttime.Sec*1e9 + int64(k.Proc.P_starttime.Usec)*1e3
	if startNano != target.StartTimeUnixNano {
		return errors.New("pid_start_time_mismatch")
	}
	return nil
}

// defaultGracefulCloseApp uses NSRunningApplication.terminate() via purego/objc
// (NEVER AppleScript!) against a verified PID on macOS, locked to an OS thread
// inside an Objective-C autorelease pool.
func defaultGracefulCloseApp(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("app_restart_close")
	if err := verifyDarwinPIDStartTime(target); err != nil {
		return err
	}
	if !initDarwinAppKit() {
		if err := unix.Kill(target.PID, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
		return nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if darwinAutoreleasePush != nil && darwinAutoreleasePop != nil {
		pool := darwinAutoreleasePush()
		defer darwinAutoreleasePop(pool)
	}
	cls := objc.GetClass("NSRunningApplication")
	if cls == 0 {
		if err := unix.Kill(target.PID, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
		return nil
	}
	selByPID := objc.RegisterName("runningApplicationWithProcessIdentifier:")
	selTerminate := objc.RegisterName("terminate")
	app := objc.Send[objc.ID](objc.ID(cls), selByPID, int32(target.PID))
	if app == 0 {
		if err := unix.Kill(target.PID, unix.SIGTERM); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
		return nil
	}
	if ok := objc.Send[bool](app, selTerminate); !ok {
		if err := verifyDarwinPIDStartTime(target); errors.Is(err, errProcessGone) {
			return errProcessGone
		}
		return errors.New("terminate_refused")
	}
	return nil
}

// defaultGracefulCloseClaude sends SIGINT to an a4sx-owned CLI cell PID on macOS.
func defaultGracefulCloseClaude(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("claude_restart_close")
	if err := verifyDarwinPIDStartTime(target); err != nil {
		return err
	}
	if err := unix.Kill(target.PID, unix.SIGINT); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// defaultForceEndProc sends SIGKILL ONLY after the user confirmed the second question
// and kernel UID + start time were re-verified.
func defaultForceEndProc(_ context.Context, target restartTargetProc) error {
	install.BlockRealInTests("proc_force_end")
	if err := verifyDarwinPIDStartTime(target); err != nil {
		if isProcessGoneErr(err) {
			return nil
		}
		return err
	}
	if err := unix.Kill(target.PID, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// defaultRelaunchApp relaunches the EXACT previously-running .app bundle path
// via `/usr/bin/open -n <exact-bundle-path>` (NEVER `open -a "Antigravity"` and
// NEVER exec.CommandContext so canceling ctx cannot kill the relaunched process),
// with a4sx environment variables and secrets scrubbed.
func defaultRelaunchApp(_ context.Context, spec AppRelaunchSpec) error {
	install.BlockRealInTests("app_restart_relaunch")
	bundle := strings.TrimSpace(spec.BundlePath)
	if bundle == "" {
		bundle = extractAppBundlePath(spec.ExePath)
	}
	if bundle == "" || !filepath.IsAbs(bundle) || strings.ContainsRune(bundle, 0) || !strings.HasSuffix(strings.ToLower(bundle), ".app") {
		return errors.New("invalid_bundle_path")
	}
	if _, err := os.Stat(bundle); err != nil {
		return err
	}
	cmd := exec.Command("/usr/bin/open", "-n", bundle)
	if len(spec.Env) > 0 {
		cmd.Env = scrubA4SXEnv(spec.Env)
	} else {
		cmd.Env = scrubA4SXEnv(os.Environ())
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
