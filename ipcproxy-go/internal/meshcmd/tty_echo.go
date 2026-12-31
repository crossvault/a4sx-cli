package meshcmd

import (
	"os"
	"os/signal"
	"sync"
)

// Test seams for echo-off, typeahead flush, and signal handling during hidden TTY prompts.
var (
	disableStdinEchoFn = disableStdinEcho
	flushStdinTTYFn    = flushStdinTTY
	onEchoSignal       = defaultOnEchoSignal
)

// disableEchoWithSignalGuard registers echo-restore signal handling BEFORE applying applyDisable,
// guarantees the hardware restore callback runs at most once, restores synchronously on signal
// before terminating, and stops the watcher goroutine cleanly on normal restore.
func disableEchoWithSignalGuard(applyDisable func() (restoreHardware func(), err error)) (func(), error) {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, echoRestoreSignals...)

	restoreHW, err := applyDisable()
	if err != nil {
		signal.Stop(sigCh)
		return nil, err
	}

	var restoreOnce sync.Once
	doRestore := func() {
		restoreOnce.Do(restoreHW)
	}
	doneCh := make(chan struct{})
	watcherDone := make(chan struct{})

	go func() {
		defer close(watcherDone)
		select {
		case <-doneCh:
			return
		case sig := <-sigCh:
			doRestore()
			_, _ = os.Stderr.Write([]byte("\n"))
			signal.Stop(sigCh)
			onEchoSignal(sig)
		}
	}()

	var closeOnce sync.Once
	return func() {
		closeOnce.Do(func() {
			doRestore()
			signal.Stop(sigCh)
			close(doneCh)
			<-watcherDone
		})
	}, nil
}
