//go:build linux

package meshcmd

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openTestPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	mfd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	master = os.NewFile(uintptr(mfd), "/dev/ptmx")
	t.Cleanup(func() { _ = master.Close() })

	if err := unix.IoctlSetPointerInt(mfd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock ptmx: %v", err)
	}
	ptyNum, err := unix.IoctlGetInt(mfd, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("TIOCGPTN: %v", err)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	sfd, err := unix.Open(slavePath, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", slavePath, err)
	}
	slave = os.NewFile(uintptr(sfd), slavePath)
	t.Cleanup(func() { _ = slave.Close() })

	// Ensure deterministic initial terminal flags: ECHO, ICANON, ISIG all ON.
	tios, err := unix.IoctlGetTermios(sfd, unix.TCGETS)
	if err != nil {
		t.Fatalf("TCGETS initial: %v", err)
	}
	tios.Lflag |= unix.ECHO | unix.ICANON | unix.ISIG
	tios.Cc[unix.VINTR] = 0x03 // Ctrl-C
	tios.Cc[unix.VQUIT] = 0x1c // Ctrl-\
	if err := unix.IoctlSetTermios(sfd, unix.TCSETS, tios); err != nil {
		t.Fatalf("TCSETS initial: %v", err)
	}
	return master, slave
}

func TestMeshJoinRealPTYRestoresEchoOnSignals(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "a4sx-test")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/a4sx")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../cmd/a4sx: %v\n%s", err, out)
	}

	cases := []struct {
		name      string
		trigger   func(t *testing.T, master *os.File, cmd *exec.Cmd)
		wantSig   syscall.Signal
		wantCodes []int
	}{
		{
			name: "Ctrl-C (SIGINT)",
			trigger: func(t *testing.T, master *os.File, _ *exec.Cmd) {
				if _, err := master.Write([]byte{0x03}); err != nil {
					t.Fatalf("write Ctrl-C to PTY master: %v", err)
				}
			},
			wantSig:   syscall.SIGINT,
			wantCodes: []int{130},
		},
		{
			name: "SIGTERM",
			trigger: func(t *testing.T, _ *os.File, cmd *exec.Cmd) {
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatalf("send SIGTERM: %v", err)
				}
			},
			wantSig:   syscall.SIGTERM,
			wantCodes: []int{143},
		},
		{
			name: `Ctrl-\ (SIGQUIT)`,
			trigger: func(t *testing.T, master *os.File, _ *exec.Cmd) {
				if _, err := master.Write([]byte{0x1c}); err != nil {
					t.Fatalf("write Ctrl-\\ to PTY master: %v", err)
				}
			},
			wantSig:   syscall.SIGQUIT,
			wantCodes: []int{131}, // short exit 131 without Go SIGQUIT stack dump
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			master, slave := openTestPTY(t)
			home := t.TempDir()

			cmd := exec.Command(binPath, "mesh", "join", "-")
			cmd.Stdin = slave
			cmd.Stdout = slave
			cmd.Stderr = slave
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Setsid:  true,
				Setctty: true,
				Ctty:    0,
			}
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"HOME=" + home,
				"XDG_CONFIG_HOME=" + filepath.Join(home, "cfg"),
				"XDG_STATE_HOME=" + filepath.Join(home, "state"),
				"A4SX_BASE=127.0.0.1:1",
				"A4SX_SESSION=ge_sess_ptytest1234567890",
			}

			if err := cmd.Start(); err != nil {
				t.Fatalf("start a4sx: %v", err)
			}

			// Read PTY master asynchronously until the hidden prompt appears.
			var mu sync.Mutex
			var seen bytes.Buffer
			promptSeen := make(chan struct{})
			var promptOnce sync.Once
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				buf := make([]byte, 256)
				for {
					n, err := master.Read(buf)
					if n > 0 {
						mu.Lock()
						seen.Write(buf[:n])
						hasPrompt := strings.Contains(seen.String(), "invite link or secret (hidden): ")
						mu.Unlock()
						if hasPrompt {
							promptOnce.Do(func() { close(promptSeen) })
						}
					}
					if err != nil {
						return
					}
				}
			}()

			select {
			case <-promptSeen:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
				mu.Lock()
				got := seen.String()
				mu.Unlock()
				t.Fatalf("timed out waiting for hidden prompt on PTY (saw %q)", got)
			}

			// Confirm ECHO is OFF right now while waiting at the hidden prompt.
			tiosDuring, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil {
				t.Fatalf("TCGETS during prompt: %v", err)
			}
			if tiosDuring.Lflag&unix.ECHO != 0 {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
				t.Fatalf("expected ECHO to be OFF while prompting, got Lflag=0x%x", tiosDuring.Lflag)
			}

			// Trigger Ctrl-C or SIGTERM and wait for process exit.
			tc.trigger(t, master, cmd)

			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			var waitErr error
			select {
			case waitErr = <-waitCh:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-waitCh
				t.Fatalf("timed out waiting for a4sx to exit after %s", tc.name)
			}

			if waitErr == nil {
				t.Fatalf("expected non-zero exit after %s, got exit 0", tc.name)
			}
			if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
				if ws.Signaled() {
					if ws.Signal() != tc.wantSig {
						t.Fatalf("terminated by signal %v, want %v", ws.Signal(), tc.wantSig)
					}
				} else {
					matched := false
					for _, c := range tc.wantCodes {
						if ws.ExitStatus() == c {
							matched = true
						}
					}
					if !matched {
						t.Fatalf("exited with code %d, want signal %v or codes %v", ws.ExitStatus(), tc.wantSig, tc.wantCodes)
					}
				}
			}

			// Verify ECHO is restored to ON on the PTY slave!
			tiosAfter, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
			if err != nil {
				t.Fatalf("TCGETS after exit: %v", err)
			}
			if tiosAfter.Lflag&unix.ECHO == 0 {
				t.Fatalf("ECHO was NOT restored after %s (Lflag=0x%x)", tc.name, tiosAfter.Lflag)
			}

			_ = slave.Close()
			<-readDone // to the end: everything the program wrote; closing master first would cut that off
			_ = master.Close()

			if tc.wantSig == syscall.SIGQUIT {
				mu.Lock()
				got := seen.String()
				mu.Unlock()
				if strings.Contains(got, "SIGQUIT: quit") || strings.Contains(got, "goroutine ") {
					t.Fatalf("SIGQUIT dumped Go stack trace to terminal: %q", got)
				}
			}
		})
	}
}

func TestMeshJoinRealPTYFlushesEarlyTypeaheadBeforePrompt(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "a4sx-test")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/a4sx")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../cmd/a4sx: %v\n%s", err, out)
	}

	var previewCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/meshes/invite-preview" {
			previewCalls.Add(1)
			_, _ = w.Write([]byte(testJoinPreviewJSON("early-flush-mesh", "", "")))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
	}))
	t.Cleanup(srv.Close)

	baseHost := strings.TrimPrefix(srv.URL, "http://")
	master, slave := openTestPTY(t)
	home := t.TempDir()

	// Write garbage typeahead BEFORE the process even starts / before the prompt appears!
	if _, err := master.Write([]byte("early_garbage\n")); err != nil {
		t.Fatalf("write early garbage: %v", err)
	}

	cmd := exec.Command(binPath, "mesh", "join", "-", "--preview", "--json")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, "cfg"),
		"XDG_STATE_HOME=" + filepath.Join(home, "state"),
		"A4SX_BASE=" + baseHost,
		"A4SX_SESSION=ge_sess_ptypretypeahead123",
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start a4sx: %v", err)
	}

	var mu sync.Mutex
	var seen bytes.Buffer
	hiddenSeen := make(chan struct{})
	var hiddenOnce sync.Once
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				mu.Lock()
				seen.Write(buf[:n])
				cur := seen.String()
				mu.Unlock()
				if strings.Contains(cur, "invite link or secret (hidden): ") {
					hiddenOnce.Do(func() { close(hiddenSeen) })
				}
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case <-hiddenSeen:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("timed out waiting for hidden prompt")
	}

	// Send the real invite after the prompt appeared; early_garbage must have been flushed.
	if _, err := master.Write([]byte(testJoinInvite + "\n")); err != nil {
		t.Fatalf("write real invite: %v", err)
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	select {
	case err := <-waitCh:
		if err != nil {
			mu.Lock()
			got := seen.String()
			mu.Unlock()
			t.Fatalf("expected exit 0 after pre-prompt flush, got err=%v out=%q", err, got)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
		t.Fatalf("timed out waiting for exit")
	}

	_ = slave.Close()
	<-readDone // to the end: everything the program wrote; closing master first would cut that off
	_ = master.Close()

	if previewCalls.Load() != 1 {
		t.Fatalf("expected previewCalls=1, got %d", previewCalls.Load())
	}
	mu.Lock()
	got := seen.String()
	mu.Unlock()
	if !strings.Contains(got, "early-flush-mesh") {
		t.Fatalf("expected preview JSON containing early-flush-mesh, got %q", got)
	}
}

func TestMeshJoinRealPTYFlushesTypeahead(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "a4sx-test")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/a4sx")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../cmd/a4sx: %v\n%s", err, out)
	}

	var previewCalls, joinCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/meshes/invite-preview":
			previewCalls.Add(1)
			_, _ = w.Write([]byte(testJoinPreviewJSON("typeahead-mesh", "welcome", "2026-10-31T00:00:00Z")))
		case "/meshes/join":
			joinCalls.Add(1)
			_, _ = w.Write([]byte(testJoinCardJSON("typeahead-mesh", "member")))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
		}
	}))
	t.Cleanup(srv.Close)

	baseHost := strings.TrimPrefix(srv.URL, "http://")
	master, slave := openTestPTY(t)
	home := t.TempDir()

	cmd := exec.Command(binPath, "mesh", "join", "-")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, "cfg"),
		"XDG_STATE_HOME=" + filepath.Join(home, "state"),
		"A4SX_BASE=" + baseHost,
		"A4SX_SESSION=ge_sess_ptytypeahead123456",
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start a4sx: %v", err)
	}

	var mu sync.Mutex
	var seen bytes.Buffer
	hiddenSeen := make(chan struct{})
	joinPromptSeen := make(chan struct{})
	var hiddenOnce, joinOnce sync.Once
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				mu.Lock()
				seen.Write(buf[:n])
				cur := seen.String()
				mu.Unlock()
				if strings.Contains(cur, "invite link or secret (hidden): ") {
					hiddenOnce.Do(func() { close(hiddenSeen) })
				}
				if strings.Contains(cur, "Join? [y/N] ") {
					joinOnce.Do(func() { close(joinPromptSeen) })
				}
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case <-hiddenSeen:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("timed out waiting for hidden prompt")
	}

	// Paste "CODE\ny\n" in ONE write — the buffered "y\n" must be flushed and NOT auto-confirm Join?!
	if _, err := master.Write([]byte(testJoinInvite + "\ny\n")); err != nil {
		t.Fatalf("write typeahead paste: %v", err)
	}

	select {
	case <-joinPromptSeen:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		mu.Lock()
		got := seen.String()
		mu.Unlock()
		t.Fatalf("timed out waiting for Join? prompt (saw %q)", got)
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	// Confirm the process did NOT auto-confirm and is still waiting at Join? [y/N]!
	select {
	case err := <-waitCh:
		mu.Lock()
		got := seen.String()
		mu.Unlock()
		t.Fatalf("process exited prematurely (typeahead y\\n was NOT flushed!): err=%v joinCalls=%d out=%q", err, joinCalls.Load(), got)
	case <-time.After(200 * time.Millisecond):
	}
	if joinCalls.Load() != 0 {
		t.Fatalf("POST /meshes/join was called despite typeahead flush (count=%d)", joinCalls.Load())
	}

	// Now explicitly decline at Join? [y/N].
	if _, err := master.Write([]byte("n\n")); err != nil {
		t.Fatalf("write decline: %v", err)
	}
	select {
	case <-waitCh:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
		t.Fatalf("timed out waiting for exit after decline")
	}

	if previewCalls.Load() != 1 || joinCalls.Load() != 0 {
		t.Fatalf("want preview=1 join=0, got preview=%d join=%d", previewCalls.Load(), joinCalls.Load())
	}
	_ = slave.Close()
	<-readDone // to the end: everything the program wrote; closing master first would cut that off
	_ = master.Close()
	mu.Lock()
	got := seen.String()
	mu.Unlock()
	if !strings.Contains(got, "not joined; the invite is unused.") {
		t.Fatalf("expected decline message in PTY output, got %q", got)
	}
	if strings.Contains(got, testJoinInvite) {
		t.Fatalf("invite secret leaked into PTY output")
	}
}

func TestMeshJoinRealPTYFlushesTypeaheadDuringPreview(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "a4sx-test")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/a4sx")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../cmd/a4sx: %v\n%s", err, out)
	}

	previewStarted := make(chan struct{})
	releasePreview := make(chan struct{})
	var previewOnce sync.Once
	var joinCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/meshes/invite-preview":
			previewOnce.Do(func() { close(previewStarted) })
			<-releasePreview
			_, _ = w.Write([]byte(testJoinPreviewJSON("inflight-mesh", "welcome", "2026-10-31T00:00:00Z")))
		case "/meshes/join":
			joinCalls.Add(1)
			_, _ = w.Write([]byte(testJoinCardJSON("inflight-mesh", "member")))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found"}}`))
		}
	}))
	t.Cleanup(func() {
		select {
		case <-releasePreview:
		default:
			close(releasePreview)
		}
		srv.Close()
	})

	baseHost := strings.TrimPrefix(srv.URL, "http://")
	master, slave := openTestPTY(t)
	home := t.TempDir()

	cmd := exec.Command(binPath, "mesh", "join", "-")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, "cfg"),
		"XDG_STATE_HOME=" + filepath.Join(home, "state"),
		"A4SX_BASE=" + baseHost,
		"A4SX_SESSION=ge_sess_ptyinflight1234567",
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start a4sx: %v", err)
	}

	var mu sync.Mutex
	var seen bytes.Buffer
	hiddenSeen := make(chan struct{})
	joinPromptSeen := make(chan struct{})
	var hiddenOnce, joinOnce sync.Once
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				mu.Lock()
				seen.Write(buf[:n])
				cur := seen.String()
				mu.Unlock()
				if strings.Contains(cur, "invite link or secret (hidden): ") {
					hiddenOnce.Do(func() { close(hiddenSeen) })
				}
				if strings.Contains(cur, "Join? [y/N] ") {
					joinOnce.Do(func() { close(joinPromptSeen) })
				}
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case <-hiddenSeen:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("timed out waiting for hidden prompt")
	}

	// Send ONLY the invite code so POST /meshes/invite-preview starts (after post-read flush).
	if _, err := master.Write([]byte(testJoinInvite + "\n")); err != nil {
		t.Fatalf("write invite: %v", err)
	}
	select {
	case <-previewStarted:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("timed out waiting for /meshes/invite-preview request")
	}

	// Type "y\n" WHILE /meshes/invite-preview is still in flight (before the mesh is shown!).
	if _, err := master.Write([]byte("y\n")); err != nil {
		t.Fatalf("write in-flight y: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	close(releasePreview)

	select {
	case <-joinPromptSeen:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		mu.Lock()
		got := seen.String()
		mu.Unlock()
		t.Fatalf("timed out waiting for Join? prompt (saw %q)", got)
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	// Confirm the in-flight "y\n" was flushed right before Join? and did NOT auto-confirm!
	select {
	case err := <-waitCh:
		mu.Lock()
		got := seen.String()
		mu.Unlock()
		t.Fatalf("process exited prematurely (in-flight y\\n was NOT flushed!): err=%v joinCalls=%d out=%q", err, joinCalls.Load(), got)
	case <-time.After(200 * time.Millisecond):
	}
	if joinCalls.Load() != 0 {
		t.Fatalf("POST /meshes/join was called despite pre-Join flush (count=%d)", joinCalls.Load())
	}

	// Explicitly decline at Join? [y/N].
	if _, err := master.Write([]byte("n\n")); err != nil {
		t.Fatalf("write decline: %v", err)
	}
	select {
	case <-waitCh:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
		t.Fatalf("timed out waiting for exit after decline")
	}
	if joinCalls.Load() != 0 {
		t.Fatalf("expected joinCalls=0, got %d", joinCalls.Load())
	}

	_ = slave.Close()
	_ = master.Close()
	<-readDone
}
