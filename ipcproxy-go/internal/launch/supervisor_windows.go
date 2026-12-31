//go:build windows

package launch

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// proxyStopAge is how old the proxy has to be before it is asked to stop. A Ctrl-Break that comes while Windows is still
// loading the program (its first 20 ms or so) can get lost, without an error, and the program then never gets another one
// either: launch waited its whole GraceTimeout for it. A chat that ends right after its start waits this long at most.
const proxyStopAge = 500 * time.Millisecond

type winJob struct{ h windows.Handle }

func newKillOnCloseJob() *winJob {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(h)
		return nil
	}
	return &winJob{h: h}
}
func (j *winJob) assignPID(pid int) {
	if j != nil && j.h != 0 && pid > 0 {
		if ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid)); err == nil {
			_ = windows.AssignProcessToJobObject(j.h, ph)
			_ = windows.CloseHandle(ph)
		}
	}
}
func (j *winJob) finish(terminate bool) {
	if j == nil || j.h == 0 {
		return
	}
	if terminate {
		_ = windows.TerminateJobObject(j.h, 1)
	} else {
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		_, _ = windows.SetInformationJobObject(j.h, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	}
	j.close()
}
func (j *winJob) close() {
	if j != nil && j.h != 0 {
		_ = windows.CloseHandle(j.h)
		j.h = 0
	}
}
func supervisePlatform(cfg SuperviseConfig, notices *LaunchNotices) (int, error) {
	var inherit []syscall.Handle
	var keyFile, logFile *os.File
	var keyHandle uint64
	cleanupProxyFiles := func() {
		if keyFile != nil {
			_ = keyFile.Close()
			keyFile = nil
		}
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
	}
	if len(cfg.ProxyArgv) > 0 && cfg.RequireProxy {
		if fi, err := os.Stat(cfg.ProxyArgv[0]); err != nil {
			return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, cli.Clean(err.Error(), 200)))
		} else if !fi.Mode().IsRegular() {
			return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, TextProxyNotRegular))
		}
		if cfg.KeyFilePath != "" {
			kf, err := pf.OpenNoFollow(cfg.KeyFilePath, os.O_RDONLY, 0)
			if err != nil {
				return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, cli.Clean(err.Error(), 200)))
			}
			h := windows.Handle(kf.Fd())
			if herr := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); herr != nil {
				_ = kf.Close()
				return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, cli.Clean(herr.Error(), 200)))
			}
			keyFile, keyHandle, inherit = kf, uint64(h), append(inherit, syscall.Handle(h))
		}
		if cfg.ProxyLogPath != "" {
			logFile, _ = openProxyLog(cfg.ProxyLogPath)
		}
	}

	harnessJob := newKillOnCloseJob()
	defer harnessJob.close()

	harness := exec.Command(cfg.HarnessArgv[0], cfg.HarnessArgv[1:]...)
	harness.Env, harness.Stdin, harness.Stdout, harness.Stderr = ensureWinDefaultEnv(cfg.HarnessEnv, true), cfg.Stdin, cfg.Streams.Out, cfg.Streams.Err
	term := saveTermModes(termWinAPI, cfg.Stdin, cfg.Streams.Out) // #2343
	err := startHarness(cfg, harness, func() { harnessJob.assignPID(harness.Process.Pid) }, func() {
		harnessJob.finish(true) // with what claude.cmd has started
		_ = harness.Process.Kill()
	})
	if harness.Process != nil {
		defer term.ended(-1, true, harness.Process.Pid) // the early returns (they kill the harness) and a panic
	}
	if err != nil {
		cleanupProxyFiles()
		return 1, err
	}
	if cfg.OnHarnessStart != nil {
		cfg.OnHarnessStart(harness.Process.Pid)
	}

	var proxy *exec.Cmd
	var proxyJob *winJob
	var proxyCh chan error
	var proxyStarted time.Time
	if len(cfg.ProxyArgv) > 0 {
		argv := append(append([]string(nil), cfg.ProxyArgv...), "--harness-pid", strconv.Itoa(harness.Process.Pid))
		if !cfg.RequireProxy {
			if cfg.KeyFilePath != "" {
				if kf, err := pf.OpenNoFollow(cfg.KeyFilePath, os.O_RDONLY, 0); err != nil {
					notices.Add(TextProxyKeyOpenFailed)
				} else if h := windows.Handle(kf.Fd()); windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT) != nil {
					_ = kf.Close()
					notices.Add(TextProxyKeyHandleFailed)
				} else {
					keyFile, keyHandle, inherit = kf, uint64(h), append(inherit, syscall.Handle(h))
				}
			}
			if (cfg.KeyFilePath == "" || keyFile != nil) && cfg.ProxyLogPath != "" {
				logFile, _ = openProxyLog(cfg.ProxyLogPath)
			}
		}
		if keyFile != nil {
			argv = append(argv, "--mesh-key-handle", strconv.FormatUint(keyHandle, 10))
		}
		if cfg.KeyFilePath == "" || keyFile != nil {
			p := exec.Command(argv[0], argv[1:]...)
			p.Env, p.Stdout, p.Stderr = cfg.ProxyEnv, logFile, logFile
			p.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP, AdditionalInheritedHandles: inherit}
			if err := p.Start(); err != nil {
				cleanupProxyFiles()
				if cfg.RequireProxy {
					_ = harness.Process.Kill()
					_ = harness.Wait()
					harnessJob.finish(true)
					return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, cli.Clean(err.Error(), 200)))
				}
				notices.Add(fmt.Sprintf(TextProxyNotStartedNoteFmt, err.Error()))
			} else {
				proxyStarted = time.Now()
				proxy, proxyJob, proxyCh = p, newKillOnCloseJob(), make(chan error, 1)
				proxyJob.assignPID(proxy.Process.Pid)
				if cfg.OnProxyStart != nil {
					cfg.OnProxyStart(proxy.Process.Pid)
				}
				go func() { proxyCh <- proxy.Wait() }()
			}
		}
		cleanupProxyFiles()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	harnessErr, stopAsked := superviseLoop(
		harness, proxy, proxyCh, sigCh, nil,
		func() { _ = harness.Process.Kill() },
		func() {
			time.Sleep(proxyStopAge - time.Since(proxyStarted)) // nothing for an older one
			_ = windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(proxy.Process.Pid))
		},
		cfg, notices,
	)
	proxyJob.close()
	harnessJob.finish(stopAsked)
	term.ended(exitCodeOf(harnessErr), stopAsked || stopMarked(cfg.ProxyLogPath), harness.Process.Pid) // before signal.Stop: no Ctrl-C in the middle
	return exitCodeOf(harnessErr), nil
}

// stopMarked is amdx's _mesh_cell_stop_marked: did `mesh cell stop` leave its mark for this launch (its own pid and
// start) next to the proxy's log? The mark is taken away either way.
func stopMarked(proxyLog string) bool {
	start, err := pf.ProcStart(os.Getpid())
	if proxyLog == "" || err != nil {
		return false
	}
	path := filepath.Join(filepath.Dir(proxyLog), cli.Format(cli.MeshCellStopMark, "pid", strconv.Itoa(os.Getpid()), "start", start))
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	_ = os.Remove(path)
	return fi.Mode().IsRegular()
}
func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
