package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestWave42_AddChatAttachRejectsTrailingJSON(t *testing.T) {
	orig := addOpenChatFn
	defer func() { addOpenChatFn = orig }()

	calls := 0
	addOpenChatFn = func(_ *status.ActionRunner, _ context.Context, _ status.AddChatRequest) status.AddChatResult {
		calls++
		return status.AddChatResult{OK: true}
	}

	u := &UI{}
	h := u.AddChatHandler()

	badBodies := []string{
		`{"pid":"1"} garbage`,
		`{"pid":"1"}{"pid":"2"}`,
		`{"pid":"1"},`,
		`{"pid":"1"}]`,
	}
	for _, body := range badBodies {
		req := httptest.NewRequest(http.MethodPost, "/attach", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: got status %d, want %d", body, rec.Code, http.StatusBadRequest)
		}
	}
	if calls != 0 {
		t.Fatalf("addOpenChatFn called %d times for invalid bodies, want 0", calls)
	}

	// Trailing whitespace after a single valid object must still succeed.
	req := httptest.NewRequest(http.MethodPost, "/attach", bytes.NewBufferString("{\"pid\":\"1\"}\n  "))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid body with trailing whitespace: got status %d, want %d", rec.Code, http.StatusOK)
	}
	if calls != 1 {
		t.Fatalf("addOpenChatFn called %d times for valid body, want 1", calls)
	}
}

func TestWave42_OpenUIPrefsFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"start_hidden":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Regular file must open cleanly.
	f, err := openUIPrefsFile(target)
	if err != nil {
		t.Fatalf("openUIPrefsFile regular file failed: %v", err)
	}
	_ = f.Close()

	link := filepath.Join(dir, "ui-prefs.json")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows host: %v", err)
		}
		t.Fatal(err)
	}

	f2, err := openUIPrefsFile(link)
	if err == nil {
		_ = f2.Close()
		t.Fatalf("openUIPrefsFile followed symlink %s", link)
	}
}
