package attachcmd

import (
	"errors"
	"os"
	"os/exec"
	"sync"
)

// spawned is a process spawnDetached started: its exit code once Wait returns (review S1: readable on every OS).
type spawned struct {
	mu   sync.Mutex
	done bool
	code int
}

func (p *spawned) poll() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.code, p.done
}

var (
	spawnMu sync.Mutex
	spawns  = map[int]*spawned{}
)

// spawnDetached is amdx's _cca_spawn_detached: start argv detached from this process (it outlives it, gets no console
// window and no kill-on-close job) and return its pid at once. stdinBytes, when not nil, is written to its stdin pipe
// and the pipe closed: the only way a secret reaches the child (never argv or env). logPath: its stderr (appended,
// created private), else nothing. files: what it inherits (POSIX: fds 3, 4, … in order; Windows: those handles).
func spawnDetached(argv []string, stdinBytes []byte, logPath string, files []*os.File, env []string) (int, error) {
	return spawnDetachedOut(argv, stdinBytes, logPath, files, env, false)
}

// spawnDetachedOut is spawnDetached; outToLog: its stdout goes to the log too (else the null device).
func spawnDetachedOut(argv []string, stdinBytes []byte, logPath string, files []*os.File, env []string,
	outToLog bool) (int, error) {
	if len(argv) == 0 {
		return 0, errors.New("no argv")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer devnull.Close()
	cmd.Stdout = devnull
	cmd.Stderr = devnull
	if logPath != "" {
		lf, err := openLogAppend(logPath)
		if err != nil {
			return 0, err
		}
		defer lf.Close()
		cmd.Stderr = lf
		if outToLog {
			cmd.Stdout = lf
		}
	}
	var stdinW *os.File
	if stdinBytes != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return 0, err
		}
		defer r.Close()
		cmd.Stdin, stdinW = r, w
	} else {
		cmd.Stdin = devnull
	}
	if err := startDetached(cmd, files); err != nil {
		if stdinW != nil {
			stdinW.Close()
		}
		return 0, err
	}
	if stdinW != nil {
		_, _ = stdinW.Write(stdinBytes) // it ended before reading: it says why in its own status
		stdinW.Close()
	}
	sp := &spawned{}
	spawnMu.Lock()
	spawns[cmd.Process.Pid] = sp
	spawnMu.Unlock()
	go func() {
		err := cmd.Wait()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = exitCodeOf(ee.ProcessState)
		} else if err != nil {
			code = -1
		}
		sp.mu.Lock()
		sp.done, sp.code = true, code
		sp.mu.Unlock()
	}()
	return cmd.Process.Pid, nil
}

func spawnedOf(pid int) *spawned {
	spawnMu.Lock()
	defer spawnMu.Unlock()
	return spawns[pid]
}

func forgetSpawn(pid int) {
	spawnMu.Lock()
	delete(spawns, pid)
	spawnMu.Unlock()
}
