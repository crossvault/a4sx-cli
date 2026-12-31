package proxy

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "a4sx-s-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func newBindTestProxy(t *testing.T) (*Proxy, string, string) {
	t.Helper()
	base := shortTempDir(t)
	regDir := filepath.Join(base, "reg")
	if err := pf.MkdirPrivate(regDir); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{
		ID:    "p-test01",
		State: base,
		conf:  map[string]any{},
	}
	p.reg = NewRegistry(p, regDir, base)
	return p, regDir, p.reg.SockPath
}

func makeStaleUnixSock(t *testing.T, path string) {
	t.Helper()
	old := pf.Umask(0o077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	pf.Umask(old)
	if err != nil {
		t.Fatalf("listen stale sock %s: %v", path, err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatalf("close stale sock %s: %v", path, err)
	}
}

func TestBindListenerRecoversStaleSocketInPrivateRunDir(t *testing.T) {
	p, _, sockPath := newBindTestProxy(t)
	// Simulate a stale AF_UNIX socket left behind by a cancelled launch (no registry entry / prevIno == 0).
	makeStaleUnixSock(t, sockPath)

	ln, code, msg, err := p.bindListenerErr()
	if err != nil || msg != "" || code != 0 || ln == nil {
		t.Fatalf("bindListenerErr() = (ln=%v, code=%d, msg=%q, err=%v), want clean bind", ln, code, msg, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	// Verify the newly bound listener actually accepts connections.
	accepted := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			_ = c.Close()
		}
		accepted <- aerr
	}()
	c, derr := net.DialTimeout("unix", sockPath, 2*time.Second)
	if derr != nil {
		t.Fatalf("dial rebound socket: %v", derr)
	}
	_ = c.Close()
	if aerr := <-accepted; aerr != nil {
		t.Fatalf("accept on rebound socket: %v", aerr)
	}
}

func TestBindListenerRefusesLiveSocket(t *testing.T) {
	p, _, sockPath := newBindTestProxy(t)
	old := pf.Umask(0o077)
	live, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	pf.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()

	ln, code, msg, berr := p.bindListenerErr()
	if ln != nil {
		ln.Close()
		t.Fatal("stole a live listening socket")
	}
	wantMsg := fmt.Sprintf(LiveListenerText, sockPath)
	if berr != nil || code != ExitConfig || msg != wantMsg {
		t.Fatalf("got (code=%d, msg=%q, err=%v), want (code=%d, msg=%q, err=nil)", code, msg, berr, ExitConfig, wantMsg)
	}

	// Verify the original live listener is still alive and accepting.
	accepted := make(chan error, 1)
	go func() {
		c, aerr := live.Accept()
		if aerr == nil {
			_ = c.Close()
		}
		accepted <- aerr
	}()
	c, derr := net.DialTimeout("unix", sockPath, 2*time.Second)
	if derr != nil {
		t.Fatalf("live listener broken after refusal: %v", derr)
	}
	_ = c.Close()
	if aerr := <-accepted; aerr != nil {
		t.Fatalf("live listener accept failed: %v", aerr)
	}
}

func TestBindListenerRefusesForeignRegularFile(t *testing.T) {
	p, _, sockPath := newBindTestProxy(t)
	want := []byte("foreign-file-contents")
	if err := os.WriteFile(sockPath, want, 0o600); err != nil {
		t.Fatal(err)
	}

	ln, code, msg, berr := p.bindListenerErr()
	if ln != nil {
		ln.Close()
		t.Fatal("removed a foreign regular file")
	}
	wantMsg := fmt.Sprintf(NotOurSocketText, sockPath)
	if berr != nil || code != ExitConfig || msg != wantMsg {
		t.Fatalf("got (code=%d, msg=%q, err=%v), want (code=%d, msg=%q, err=nil)", code, msg, berr, ExitConfig, wantMsg)
	}
	got, err := os.ReadFile(sockPath)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("foreign file modified or removed: got=%q err=%v", got, err)
	}
}

func TestBindListenerRefusesSymlink(t *testing.T) {
	p, regDir, sockPath := newBindTestProxy(t)
	target := filepath.Join(regDir, "real-stale.sock")
	makeStaleUnixSock(t, target)
	if err := os.Symlink(target, sockPath); err != nil {
		t.Skipf("symlink creation unavailable on this host: %v", err)
	}

	ln, code, msg, berr := p.bindListenerErr()
	if ln != nil {
		ln.Close()
		t.Fatal("removed a symlink at socket path")
	}
	wantMsg := fmt.Sprintf(NotOurSocketText, sockPath)
	if berr != nil || code != ExitConfig || msg != wantMsg {
		t.Fatalf("got (code=%d, msg=%q, err=%v), want (code=%d, msg=%q, err=nil)", code, msg, berr, ExitConfig, wantMsg)
	}
	fi, err := os.Lstat(sockPath)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was altered or removed: fi=%v err=%v", fi, err)
	}
}

func TestBindListenerRefusesNonPrivateSocket(t *testing.T) {
	p, _, sockPath := newBindTestProxy(t)
	makeStaleUnixSock(t, sockPath)
	makePathNonPrivate(t, sockPath)

	ln, code, msg, berr := p.bindListenerErr()
	if ln != nil {
		ln.Close()
		t.Fatal("removed a non-private socket")
	}
	wantMsg := fmt.Sprintf(NotOurSocketText, sockPath)
	if berr != nil || code != ExitConfig || msg != wantMsg {
		t.Fatalf("got (code=%d, msg=%q, err=%v), want (code=%d, msg=%q, err=nil)", code, msg, berr, ExitConfig, wantMsg)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("non-private socket was removed: %v", err)
	}
}

func TestBindListenerRefusesConfigModeWithoutMatchingPid(t *testing.T) {
	dir := shortTempDir(t)
	privDir := filepath.Join(dir, "priv")
	if err := pf.MkdirPrivate(privDir); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(privDir, "cfg.sock")
	makeStaleUnixSock(t, sockPath)

	p := &Proxy{
		ID:    "p-cfg01",
		State: dir,
		conf:  map[string]any{"link_listen": sockPath},
	}
	ln, code, msg, berr := p.bindListenerErr()
	if ln != nil {
		ln.Close()
		t.Fatal("removed stale socket in --config mode without matching prevIno")
	}
	wantMsg := fmt.Sprintf(NotOurSocketText, sockPath)
	if berr != nil || code != ExitConfig || msg != wantMsg {
		t.Fatalf("got (code=%d, msg=%q, err=%v), want (code=%d, msg=%q, err=nil)", code, msg, berr, ExitConfig, wantMsg)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("socket was removed: %v", err)
	}
}

func TestCanRecoverStaleSockRefusesOutsideAndNonPrivateDir(t *testing.T) {
	p, _, _ := newBindTestProxy(t)

	// 1. Stale socket in a different private directory outside p.reg.Path -> refused.
	otherDir := filepath.Join(shortTempDir(t), "other")
	if err := pf.MkdirPrivate(otherDir); err != nil {
		t.Fatal(err)
	}
	otherSock := filepath.Join(otherDir, "p-test01.sock")
	makeStaleUnixSock(t, otherSock)
	if p.canRecoverStaleSock(otherSock) {
		t.Fatal("accepted stale socket outside our private registry dir")
	}

	// 2. Stale socket inside a non-private registry dir -> refused.
	wideBase := shortTempDir(t)
	wideDir := filepath.Join(wideBase, "wide")
	if err := pf.MkdirPrivate(wideDir); err != nil {
		t.Fatal(err)
	}
	wideSock := filepath.Join(wideDir, "p-wide.sock")
	makeStaleUnixSock(t, wideSock)
	makePathNonPrivate(t, wideDir)
	pWide := &Proxy{
		ID:    "p-wide",
		State: wideBase,
		conf:  map[string]any{},
	}
	pWide.reg = NewRegistry(pWide, wideDir, wideBase)
	if pWide.canRecoverStaleSock(wideSock) {
		t.Fatal("accepted stale socket inside a non-private directory")
	}
}
