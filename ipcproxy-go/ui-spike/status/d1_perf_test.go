package status

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoopbackClientPoolSize(t *testing.T) {
	tr, ok := defaultLoopbackClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("defaultLoopbackClient.Transport = %T, want *http.Transport", defaultLoopbackClient.Transport)
	}
	if tr.MaxIdleConns < 100 {
		t.Fatalf("MaxIdleConns = %d, want >= 100", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost < 100 {
		t.Fatalf("MaxIdleConnsPerHost = %d, want >= 100", tr.MaxIdleConnsPerHost)
	}
}

func TestPollProxyStatusesCachesAGYCLIResolution(t *testing.T) {
	origWin := agyPushNoticeWindows
	agyPushNoticeWindows = true
	defer func() { agyPushNoticeWindows = origWin }()

	var cliCalls atomic.Int64
	origExeFn := agyNoticeCLIExeFn
	agyNoticeCLIExeFn = func() string {
		cliCalls.Add(1)
		return `C:\Program Files\a4sx\native\a4sx.exe`
	}
	defer func() { agyNoticeCLIExeFn = origExeFn }()

	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid == 5150 }
	defer func() { procAliveFn = origAlive }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + strings.Repeat("1", 64):
			_, _ = w.Write([]byte(`{"cell":"agy1","agy_attach":true,"push_ready":false,"push_env_missing":true}`))
		case "Bearer " + strings.Repeat("2", 64):
			_, _ = w.Write([]byte(`{"cell":"agy2","agy_attach":true,"push_ready":false,"push_env_missing":true}`))
		case "Bearer " + strings.Repeat("3", 64):
			_, _ = w.Write([]byte(`{"cell":"agy3","agy_attach":true,"push_ready":false}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	port := serverPort(t, srv)

	dir := t.TempDir()
	cellsDir := filepath.Join(dir, "attach", "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeCell := func(iid, cell, tok string, stateMissing bool) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"v": 1, "pid": 5150, "port": port, "token": tok,
			"cell": cell, "instance_id": iid,
			"agy_attach": true, "push_ready": false, "push_env_missing": stateMissing,
		})
		if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCell("ins_1", "agy1", strings.Repeat("1", 64), false)
	writeCell("ins_2", "agy2", strings.Repeat("2", 64), false)
	writeCell("ins_3", "agy3", strings.Repeat("3", 64), true) // fallback from cells/<iid>.json

	got := PollProxyStatusesWithClient(dir, srv.Client())
	if len(got) != 3 {
		t.Fatalf("got %d cells, want 3", len(got))
	}
	if calls := cliCalls.Load(); calls != 1 {
		t.Fatalf("agyNoticeCLIExeFn called %d times across 3 AGY cells, want 1", calls)
	}
	for _, name := range []string{"agy1", "agy2", "agy3"} {
		if got[name].PushNotice == "" {
			t.Errorf("%s: expected non-empty PushNotice", name)
		}
	}

	// Non-Windows: zero calls to agyNoticeCLIExeFn.
	cliCalls.Store(0)
	agyPushNoticeWindows = false
	_ = PollProxyStatusesWithClient(dir, srv.Client())
	if calls := cliCalls.Load(); calls != 0 {
		t.Fatalf("agyNoticeCLIExeFn called %d times with push notice disabled, want 0", calls)
	}
}

func TestWatchdogStatusCacheTTLAndInvalidation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := watchdogStatusCache{nowFn: func() time.Time { return now }}

	if _, ok := c.get(watchdogCacheTTL); ok {
		t.Fatal("empty cache must miss")
	}
	want := WatchdogStatus{Enabled: true, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
	c.set(want)

	now = now.Add(watchdogCacheTTL - time.Second)
	if got, ok := c.get(watchdogCacheTTL); !ok || got != want {
		t.Fatalf("cache hit before TTL: got (%+v, %v), want (%+v, true)", got, ok, want)
	}

	now = now.Add(2 * time.Second)
	if _, ok := c.get(watchdogCacheTTL); ok {
		t.Fatal("cache must miss after TTL expiry")
	}

	c.set(want)
	c.invalidate()
	if _, ok := c.get(watchdogCacheTTL); ok {
		t.Fatal("cache must miss immediately after invalidate")
	}
}

func TestFeedPauseResumeAndInterval(t *testing.T) {
	f := NewFeedPaused(t.TempDir(), defaultLoopbackClient)
	if f.Paused() {
		t.Fatal("default Feed must not be paused")
	}
	if got := f.Interval(); got != time.Second {
		t.Fatalf("default Interval() = %v, want 1s", got)
	}

	f.SetPaused(true)
	if !f.Paused() {
		t.Fatal("expected Paused() == true after SetPaused(true)")
	}
	f.SetPaused(false)
	if f.Paused() {
		t.Fatal("expected Paused() == false after SetPaused(false)")
	}

	f.SetInterval(30 * time.Second)
	if got := f.Interval(); got != 30*time.Second {
		t.Fatalf("Interval() = %v, want 30s", got)
	}
	f.SetInterval(0)
	if got := f.Interval(); got != time.Second {
		t.Fatalf("Interval() after SetInterval(0) = %v, want 1s", got)
	}
}
