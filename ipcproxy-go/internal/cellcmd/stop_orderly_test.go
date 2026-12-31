package cellcmd

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const orderlyIID = "ins_00000000000000000000000000000abc"

// TestHelperOrderly plays an attached cell's proxy. CELLCMD_ORDERLY: "ends" (does its work for 700 ms, then leaves a
// file "done" and ends), "old" (doesn't know the call), "stuck" (says yes and stays).
func TestHelperOrderly(t *testing.T) {
	how, dir := os.Getenv("CELLCMD_ORDERLY"), os.Getenv("CELLCMD_ORDERLY_DIR")
	if how == "" {
		t.Skip("helper process")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tok, end := strings.Repeat("a", 64), make(chan struct{})
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if how == "old" || r.Method != http.MethodPost || r.URL.Path != "/v1/shutdown" || r.Header.Get("Authorization") != "Bearer "+tok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not_found"}`))
				return
			}
			if how == "ends" {
				time.AfterFunc(700*time.Millisecond, func() { close(end) })
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
	}()
	st := cli.Obj{{K: "v", V: 1}, {K: "pid", V: os.Getpid()}, {K: "proc_start", V: cli.Proc(os.Getpid()).Start},
		{K: "port", V: ln.Addr().(*net.TCPAddr).Port}, {K: "token", V: tok}, {K: "cell", V: "bob"},
		{K: "instance_id", V: orderlyIID}, {K: "impl", V: "go"}}
	if err := ccattach.Write(filepath.Join(dir, "cells", orderlyIID+".json"), st); err != nil {
		t.Fatal(err)
	}
	select {
	case <-end:
		_ = os.WriteFile(filepath.Join(dir, "done"), nil, 0o600)
	case <-time.After(60 * time.Second):
	}
	os.Exit(0)
}

// On Windows there is no signal that lets a proxy end its work, so `mesh cell stop` cut it off, and the messages still
// waiting in it were lost without a word (420 messages in 15 stops: 6 of them).
func TestStopOnWindowsLetsTheProxyEndItsWork(t *testing.T) {
	if !cli.Win() {
		t.Skip("elsewhere SIGTERM does it")
	}
	for _, c := range []struct {
		how       string
		orderly   bool
		min, most time.Duration
	}{{"ends", true, 600 * time.Millisecond, 5 * time.Second}, {"old", false, 0, 2 * time.Second}, {"stuck", false, time.Second, 5 * time.Second}} {
		t.Run(c.how, func(t *testing.T) {
			home := t.TempDir()
			for _, k := range []string{"USERPROFILE", "HOME", "LOCALAPPDATA", "XDG_STATE_HOME"} {
				t.Setenv(k, home)
			}
			grace := stopGrace
			t.Cleanup(func() { stopGrace = grace })
			if c.how == "stuck" {
				stopGrace = 1200 * time.Millisecond
			}
			d, err := ccattach.Dir()
			if err != nil {
				t.Fatal(err)
			}
			if err := pf.MakedirsPrivate(filepath.Join(d, "cells")); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperOrderly$")
			cmd.Env = append(os.Environ(), "CELLCMD_ORDERLY="+c.how, "CELLCMD_ORDERLY_DIR="+d)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })
			var st cli.Obj
			for i := 0; st == nil && i < 500; i++ {
				time.Sleep(20 * time.Millisecond)
				st = ccattach.ProxyStateInDir(d, orderlyIID)
			}
			if st == nil {
				t.Fatal("the stand-in has no state")
			}
			start := cli.GetStr(st, "proc_start")
			if askShutdown(orderlyIID, cmd.Process.Pid, wrongStart(start)) || askShutdown(orderlyIID, cmd.Process.Pid+4, start) {
				t.Fatal("asked although the state names another process")
			}
			t0 := time.Now()
			if e := endProxy(orderlyIID, cmd.Process.Pid, start); e != "" {
				t.Fatalf("endProxy: %s", e)
			}
			took := time.Since(t0)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("the proxy still runs")
			}
			_, err = os.Stat(filepath.Join(d, "done"))
			if (err == nil) != c.orderly || took < c.min || took > c.most {
				t.Fatalf("ended its work: %v, want %v; took %s", err == nil, c.orderly, took)
			}
		})
	}
}
