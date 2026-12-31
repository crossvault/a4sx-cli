//go:build !windows

package launch

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func supervisePlatform(cfg SuperviseConfig, notices *LaunchNotices) (int, error) {
	var keyFile, logFile *os.File
	var extra []*os.File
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
		} else if !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, TextProxyNotExecutable))
		}
		if cfg.KeyFilePath != "" {
			kf, err := pf.OpenNoFollow(cfg.KeyFilePath, os.O_RDONLY, 0)
			if err != nil {
				return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, cli.Clean(err.Error(), 200)))
			}
			keyFile, extra = kf, append(extra, kf)
		}
		if cfg.ProxyLogPath != "" {
			logFile, _ = openProxyLog(cfg.ProxyLogPath)
		}
	}

	harness := exec.Command(cfg.HarnessArgv[0], cfg.HarnessArgv[1:]...)
	harness.Env, harness.Stdin, harness.Stdout, harness.Stderr = cfg.HarnessEnv, cfg.Stdin, cfg.Streams.Out, cfg.Streams.Err
	pf.SetPdeathsig(harness)
	if err := startHarness(cfg, harness, func() {}, func() { _ = harness.Process.Kill() }); err != nil {
		cleanupProxyFiles()
		return 1, err
	}
	if cfg.OnHarnessStart != nil {
		cfg.OnHarnessStart(harness.Process.Pid)
	}

	var proxy *exec.Cmd
	var proxyCh chan error
	if len(cfg.ProxyArgv) > 0 {
		argv := append(append([]string(nil), cfg.ProxyArgv...), "--harness-pid", strconv.Itoa(harness.Process.Pid))
		if !cfg.RequireProxy {
			if cfg.KeyFilePath != "" {
				if kf, err := pf.OpenNoFollow(cfg.KeyFilePath, os.O_RDONLY, 0); err != nil {
					notices.Add(TextProxyKeyOpenFailed)
				} else {
					keyFile, extra = kf, append(extra, kf)
				}
			}
			if (cfg.KeyFilePath == "" || keyFile != nil) && cfg.ProxyLogPath != "" {
				logFile, _ = openProxyLog(cfg.ProxyLogPath)
			}
		}
		if keyFile != nil {
			argv = append(argv, "--mesh-key-fd", "3")
		}
		if cfg.KeyFilePath == "" || keyFile != nil {
			p := exec.Command(argv[0], argv[1:]...)
			p.Env, p.Stdout, p.Stderr, p.ExtraFiles = cfg.ProxyEnv, logFile, logFile, extra
			pf.SetPdeathsig(p)
			if p.SysProcAttr == nil {
				p.SysProcAttr = &syscall.SysProcAttr{}
			}
			p.SysProcAttr.Setsid = true
			if err := p.Start(); err != nil {
				cleanupProxyFiles()
				if cfg.RequireProxy {
					_ = harness.Process.Kill()
					_ = harness.Wait()
					return 1, cli.Exit(fmt.Sprintf(TextProxyNotStartedStopFmt, cli.Clean(err.Error(), 200)))
				}
				notices.Add(fmt.Sprintf(TextProxyNotStartedNoteFmt, err.Error()))
			} else {
				proxy, proxyCh = p, make(chan error, 1)
				if cfg.OnProxyStart != nil {
					cfg.OnProxyStart(proxy.Process.Pid)
				}
				go func() { proxyCh <- proxy.Wait() }()
			}
		}
		cleanupProxyFiles()
	}

	sigCh := make(chan os.Signal, 4)
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGHUP)
	defer func() { signal.Stop(sigCh); signal.Reset(syscall.SIGINT, syscall.SIGQUIT) }()

	harnessErr, _ := superviseLoop(
		harness, proxy, proxyCh, sigCh,
		func(sig os.Signal) { _ = harness.Process.Signal(sig) },
		func() { _ = harness.Process.Signal(syscall.SIGTERM) },
		func() { _ = proxy.Process.Signal(syscall.SIGTERM) },
		cfg, notices,
	)
	return exitCodeOf(harnessErr), nil
}
func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return 1
}
