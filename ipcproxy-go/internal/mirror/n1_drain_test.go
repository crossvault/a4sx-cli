//go:build unix

package mirror

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestN1MirrorDrainHelper(t *testing.T) {
	if os.Getenv("N1_MIRROR_DRAIN_HELPER") == "" {
		return
	}
	Main("bob", os.Getenv("N1_MIRROR_SESS"), os.Getenv("N1_MIRROR_SOCK"), "")
}

func TestN1MirrorDrainOnGracefulEOF(t *testing.T) {
	const N = 200
	lost, refused := 0, 0
	for i := 0; i < N; i++ {
		sessDir := t.TempDir()
		sockDir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestN1MirrorDrainHelper$")
		cmd.Env = append(os.Environ(),
			"N1_MIRROR_DRAIN_HELPER=1",
			"N1_MIRROR_SESS="+sessDir,
			"N1_MIRROR_SOCK="+sockDir,
		)
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(out)
		line, err := br.ReadString('\n')
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal(err)
		}
		var ready struct {
			Sock string `json:"sock"`
		}
		if err := json.Unmarshal([]byte(line), &ready); err != nil || ready.Sock == "" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("bad ready line %q: %v", line, err)
		}
		u, err := net.Dial("unix", ready.Sock)
		if err != nil {
			_ = in.Close()
			_ = cmd.Wait()
			t.Fatal(err)
		}
		if _, err := u.Write([]byte("{\"msg\":\"in-flight\"}\n")); err != nil {
			refused++
		}
		_ = in.Close()
		b, _ := io.ReadAll(br)
		if !strings.Contains(string(b), "in-flight") {
			lost++
		}
		_ = u.Close()
		_ = cmd.Wait()
	}
	if lost != 0 || refused != 0 {
		t.Fatalf("mirror drain on graceful EOF: lost %d of %d (write refused %d), want 0", lost, N, refused)
	}
}
