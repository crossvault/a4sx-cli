package mesh

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWave33ReadInstanceJSONNoFollow(t *testing.T) {
	dir := t.TempDir()

	// Valid small JSON file is read.
	okPath := filepath.Join(dir, "instance.json")
	want := []byte(`{"instance_id":"ins_abc","spki_s256":"xyz"}`)
	if err := os.WriteFile(okPath, want, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := readInstanceJSONNoFollow(okPath)
	if err != nil {
		t.Fatalf("readInstanceJSONNoFollow(valid): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Oversized instance.json is rejected.
	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("a"), maxInstanceFileBytes+1), 0o600); err != nil {
		t.Fatalf("WriteFile big: %v", err)
	}
	if _, err := readInstanceJSONNoFollow(bigPath); err == nil {
		t.Fatalf("expected error for oversized instance.json, got nil")
	}

	// Directory is not a regular file.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := readInstanceJSONNoFollow(subDir); err == nil {
		t.Fatalf("expected error for directory instance.json, got nil")
	}
}

func TestWave33DialWSRejectsUnsafeOriginAndPath(t *testing.T) {
	badOrigins := []string{
		"https://user:pass@relay.example",
		"https://relay.example/?x=1",
		"https://relay.example/#frag",
		"https://relay.example/subpath",
		"http://127.0.0.1:8080/subpath",
		"http://127.0.0.1:8080?x=1",
		"http://[::1]:8080#frag",
	}
	for _, origin := range badOrigins {
		t.Run("origin_"+origin, func(t *testing.T) {
			conn, err := DialWS(origin, "/ws", nil, 2*time.Second)
			if conn != nil {
				_ = conn.Close(1000, "unexpected")
			}
			if err == nil || !strings.Contains(err.Error(), "invalid relay origin") {
				t.Fatalf("DialWS(%q, \"/ws\") err=%v, want invalid relay origin", origin, err)
			}
		})
	}

	// Bad request paths are rejected with protocol_error before sending anything.
	// Use a loopback origin that fails only after path check? Actually path check runs
	// after dial; verify via a dummy listener on 127.0.0.1:0.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	origin := "http://" + ln.Addr().String()
	for _, badPath := range []string{"", "ws", "//evil.example/ws", "/ws bad", "/ws\tbad", "/ws\r\nX: 1"} {
		t.Run("path_"+badPath, func(t *testing.T) {
			conn, err := DialWS(origin, badPath, nil, 2*time.Second)
			if conn != nil {
				_ = conn.Close(1000, "unexpected")
			}
			var ve *VerifyError
			if !errors.As(err, &ve) || ve.Code != "protocol_error" {
				t.Fatalf("DialWS(%q, %q) err=%v, want VerifyError{protocol_error}", origin, badPath, err)
			}
		})
	}
}
