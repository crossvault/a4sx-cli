package status

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

type statusRTFunc func(*http.Request) (*http.Response, error)

func (f statusRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type statusTimeoutErr struct{ msg string }

func (e statusTimeoutErr) Error() string   { return e.msg }
func (e statusTimeoutErr) Timeout() bool   { return true }
func (e statusTimeoutErr) Temporary() bool { return true }

func TestDesktopUpdaterOfflineScenariosAndBackoffRecovery(t *testing.T) {
	newUpdater := func(baseURL string, allowedHosts []string, hc *http.Client) *DesktopUpdater {
		return &DesktopUpdater{
			AppVersionFn: func() string { return "0.1.3-beta" },
			GOOS:         "windows",
			GOARCH:       "amd64",
			BaseURL:      baseURL,
			AllowedHosts: allowedHosts,
			HTTPClient:   hc,
			StateDir:     t.TempDir(),
			ExecPathFn: func() (string, error) {
				return `C:\Users\nonadmin\AppData\Local\Programs\a4sx\native\a4sx-mesh.exe`, nil
			},
			WritableCheckFn: func(string) bool { return true },
			TrustedDirFn:    func(string) bool { return true },
		}
	}

	t.Run("dns_timeout_and_mitm_cert_failures", func(t *testing.T) {
		cases := []struct {
			name            string
			err             error
			wantSubstr      string
			wantFailedCheck bool
		}{
			{
				name:            "dns_failure",
				err:             &net.DNSError{Err: "no such host", Name: "session-exchange.com", IsNotFound: true},
				wantSubstr:      TextCouldntReachTheUpdateServer,
				wantFailedCheck: false,
			},
			{
				name:            "tls_handshake_timeout",
				err:             statusTimeoutErr{msg: "net/http: TLS handshake timeout"},
				wantSubstr:      TextCouldntReachTheUpdateServer,
				wantFailedCheck: false,
			},
			{
				name:            "request_deadline_exceeded",
				err:             context.DeadlineExceeded,
				wantSubstr:      TextUpdateCheckTimedOutSentence,
				wantFailedCheck: false,
			},
			{
				name:            "captive_portal_mitm_cert",
				err:             x509.UnknownAuthorityError{},
				wantSubstr:      TextCouldntReachTheUpdateServer,
				wantFailedCheck: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int32
				hc := &http.Client{Transport: statusRTFunc(func(*http.Request) (*http.Response, error) {
					hits.Add(1)
					return nil, tc.err
				})}
				u := newUpdater("https://session-exchange.com", []string{"session-exchange.com"}, hc)
				st := u.Check(context.Background())
				if st.Available {
					t.Fatalf("expected Available=false, got %+v", st)
				}
				if !strings.Contains(st.Error, tc.wantSubstr) {
					t.Fatalf("Error = %q, want substring %q", st.Error, tc.wantSubstr)
				}
				if st.FailedCheck != tc.wantFailedCheck {
					t.Fatalf("FailedCheck = %v, want %v (Error=%q)", st.FailedCheck, tc.wantFailedCheck, st.Error)
				}
				if tc.wantFailedCheck && strings.Contains(st.Error, "http") {
					t.Fatalf("failed check must not link to manual download: %q", st.Error)
				}
				if hits.Load() != 1 {
					t.Fatalf("expected exactly 1 request (no tight spin), got %d", hits.Load())
				}
			})
		}
	})

	t.Run("tcp_connect_refused_dead_port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		u := newUpdater("https://"+addr, []string{addr}, nil)
		st := u.Check(context.Background())
		if st.Available || !strings.Contains(st.Error, TextCouldntReachTheUpdateServer) || st.FailedCheck {
			t.Fatalf("unexpected dead-port state: %+v", st)
		}
	})

	t.Run("captive_portal_html_and_503_retry_after_via_tls_httptest", func(t *testing.T) {
		var mode atomic.Int32 // 0=short HTML 200, 1=oversized HTML 200, 2=503 Retry-After
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			switch mode.Load() {
			case 0:
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "<html><body>WiFi Login Portal</body></html>")
			case 1:
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "<html>"+strings.Repeat("x", 1024)+"</html>")
			case 2:
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "<html>Unavailable</html>")
			}
		}))
		defer srv.Close()
		parsed, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}

		u := newUpdater(srv.URL, []string{parsed.Host}, srv.Client())

		// Short captive-portal HTML 200 -> fail-closed check error, never leaks HTML.
		mode.Store(0)
		hits.Store(0)
		st0 := u.Check(context.Background())
		if st0.Available || !st0.FailedCheck || !strings.Contains(st0.Error, TextUpdateDidntPassTheCheck) {
			t.Fatalf("short captive portal: unexpected state %+v", st0)
		}
		if strings.Contains(st0.Error, "html") || strings.Contains(st0.Error, "WiFi") {
			t.Fatalf("short captive portal leaked raw HTML: %q", st0.Error)
		}
		if hits.Load() != 1 {
			t.Fatalf("short captive portal: expected 1 request, got %d", hits.Load())
		}

		// Oversized captive-portal HTML 200 -> bounded read error, fail-closed.
		mode.Store(1)
		hits.Store(0)
		st1 := u.Check(context.Background())
		if st1.Available || !st1.FailedCheck || !strings.Contains(st1.Error, TextUpdateLargerThanAllowed) {
			t.Fatalf("oversized captive portal: unexpected state %+v", st1)
		}
		if hits.Load() != 1 {
			t.Fatalf("oversized captive portal: expected 1 request, got %d", hits.Load())
		}

		// HTTP 503 with Retry-After -> server-problem message, exactly 1 request (zero spin).
		mode.Store(2)
		hits.Store(0)
		st2 := u.Check(context.Background())
		if st2.Available || st2.FailedCheck || !strings.Contains(st2.Error, TextUpdateServerHasAProblem) {
			t.Fatalf("503 Retry-After: unexpected state %+v", st2)
		}
		if hits.Load() != 1 {
			t.Fatalf("503 Retry-After: expected 1 request (no spin), got %d", hits.Load())
		}
	})

	t.Run("update_checker_24h_offline_ttl_and_clean_recovery", func(t *testing.T) {
		var online atomic.Bool
		var calls atomic.Int32
		u := newUpdater("https://session-exchange.com", []string{"session-exchange.com"}, nil)
		u.CheckFunc = func(context.Context) (DesktopCheckResult, error) {
			calls.Add(1)
			if !online.Load() {
				return DesktopCheckResult{}, &net.DNSError{Err: "no such host", Name: "session-exchange.com", IsNotFound: true}
			}
			return DesktopCheckResult{
				Available:         true,
				LatestVersion:     "0.1.4-beta",
				HasPlatformBundle: true,
				SchemaVersion:     release.DesktopSchemaVersionV2,
			}, nil
		}

		now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
		checker := NewDesktopUpdateChecker(u)
		checker.Now = func() time.Time { return now }

		// Simulate polling every minute for 24 hours while offline.
		for m := 0; m < 24*60; m++ {
			st := checker.Get(context.Background(), false)
			if st.Available || !strings.Contains(st.Error, TextCouldntReachTheUpdateServer) {
				t.Fatalf("minute %d offline: unexpected state %+v", m, st)
			}
			now = now.Add(time.Minute)
		}
		// 15-minute TTL bounds 24h of polling to exactly 96 checks.
		if got := calls.Load(); got != 96 {
			t.Fatalf("24h offline calls = %d, want 96 (15m TTL)", got)
		}

		// Connectivity returns -> next check after TTL recovers cleanly.
		online.Store(true)
		now = now.Add(UpdateCheckTTL)
		recovered := checker.Get(context.Background(), false)
		if !recovered.Available || recovered.Error != "" || recovered.LatestVersion != "0.1.4-beta" {
			t.Fatalf("expected clean recovery after outage, got %+v", recovered)
		}
	})
}

func TestSnapshotOfflinePreservesCachedPeersAndRecovers(t *testing.T) {
	resetLastGoodMeshPeers()
	t.Cleanup(resetLastGoodMeshPeers)

	const mid = "msh_0123456789abcdef0123456789abcdef"
	oldJSON := snapshotJSONFn
	oldH := snapshotHarnessesFn
	oldW := snapshotWatchdogFn
	t.Cleanup(func() {
		snapshotJSONFn = oldJSON
		snapshotHarnessesFn = oldH
		snapshotWatchdogFn = oldW
	})
	snapshotHarnessesFn = func(context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(context.Context) WatchdogStatus { return WatchdogStatus{} }

	var mode atomic.Int32 // 0=online, 1=full outage, 2=list back / peers still down, 3=recovered
	snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
		switch mode.Load() {
		case 1:
			return nil, errors.New("could not reach api.example: <urlopen error [Errno 11001] getaddrinfo failed>")
		case 2:
			if len(args) >= 2 && args[0] == "mesh" && args[1] == "list" {
				return map[string]any{"meshes": []any{map[string]any{"mesh_id": mid, "name": "team"}}}, nil
			}
			return nil, errors.New("could not reach api.example: <urlopen error timed out>")
		}
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "list" {
			return map[string]any{"meshes": []any{map[string]any{"mesh_id": mid, "name": "team"}}}, nil
		}
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "peers" {
			return map[string]any{
				"peers": []any{
					map[string]any{"instance_id": "ins_1", "name": "peer-a", "own": false, "presence": "online"},
				},
			}, nil
		}
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "members" {
			return map[string]any{
				"members": []any{
					map[string]any{"display_name": "Bob", "instances": []any{"ins_1"}},
				},
			}, nil
		}
		return map[string]any{}, nil
	}

	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	a := Amdx{Bin: "/fake/a4sx"}

	// 1. Online baseline populates cached peers.
	s1 := TakeInDir(a, a4sxDir, claudeDir, &http.Client{})
	if len(s1.Errors) != 0 {
		t.Fatalf("baseline errors = %v", s1.Errors)
	}
	if arr, ok := s1.MeshPeers[mid].([]any); !ok || len(arr) != 1 {
		t.Fatalf("baseline peers = %#v", s1.MeshPeers[mid])
	}

	// 2. Full outage: no panic, clear errors recorded, StatusSource == "none".
	mode.Store(1)
	s2 := TakeInDir(a, a4sxDir, claudeDir, &http.Client{})
	if s2.StatusSource != "none" {
		t.Fatalf("outage StatusSource = %q, want none", s2.StatusSource)
	}
	for _, k := range []string{"cells", "me", "usage", "meshes"} {
		if s2.Errors[k] == "" {
			t.Fatalf("expected error for %q during outage, got %v", k, s2.Errors)
		}
	}

	// 3. Partial recovery (list back, peers/members still down): cached peers were NOT wiped!
	mode.Store(2)
	s3 := TakeInDir(a, a4sxDir, claudeDir, &http.Client{})
	arr3, ok := s3.MeshPeers[mid].([]any)
	if !ok || len(arr3) != 1 || arr3[0].(map[string]any)["owner"] != "Bob" {
		t.Fatalf("expected cached peer+owner to survive full outage, got %#v", s3.MeshPeers[mid])
	}
	if s3.MeshPeersIncomplete[mid] == "" || s3.MeshMembersIncomplete[mid] == "" {
		t.Fatalf("expected incomplete markers while peers/members still fail: peers=%v members=%v", s3.MeshPeersIncomplete, s3.MeshMembersIncomplete)
	}

	// 4. Full recovery: errors cleared, incomplete markers cleared.
	mode.Store(3)
	s4 := TakeInDir(a, a4sxDir, claudeDir, &http.Client{})
	if len(s4.Errors) != 0 || len(s4.MeshPeersIncomplete) != 0 || len(s4.MeshMembersIncomplete) != 0 {
		t.Fatalf("expected clean recovery, got errors=%v peersInc=%v membersInc=%v", s4.Errors, s4.MeshPeersIncomplete, s4.MeshMembersIncomplete)
	}
}

func TestDesktopUpdaterNonAdminPathsAndReadOnlyTarget(t *testing.T) {
	stateDir := t.TempDir()
	stageDir, err := createPrivateUpdateStageDir(stateDir)
	if err != nil {
		t.Fatalf("createPrivateUpdateStageDir: %v", err)
	}
	if !strings.HasPrefix(strings.ToLower(stageDir), strings.ToLower(stateDir)) {
		t.Fatalf("stageDir %q not under stateDir %q", stageDir, stateDir)
	}
	if err := CleanupStaleDesktopStageDir(stateDir); err != nil {
		t.Fatalf("CleanupStaleDesktopStageDir: %v", err)
	}

	// Read-only install directory (e.g. non-admin running from Program Files) returns
	// clean non-writable reason without requesting elevation.
	u := &DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.3-beta" },
		GOOS:            "windows",
		GOARCH:          "amd64",
		TargetPath:      `C:\Program Files\a4sx`,
		TrustedDirFn:    func(string) bool { return true },
		WritableCheckFn: func(string) bool { return false },
	}
	sup, reason := u.SelfUpdateCapability()
	if sup || reason != selfUpdateReasonNotWritable {
		t.Fatalf("read-only non-admin target = (%v, %q), want (false, %q)", sup, reason, selfUpdateReasonNotWritable)
	}

	if runtime.GOOS == "windows" {
		fakeLocal := filepath.Join(t.TempDir(), "LocalAppData")
		t.Setenv("XDG_STATE_HOME", "")
		t.Setenv("LOCALAPPDATA", fakeLocal)
		if got := StateHome(); got != fakeLocal {
			t.Fatalf("StateHome() = %q, want %q", got, fakeLocal)
		}
		if got := A4SX(); got != filepath.Join(fakeLocal, "a4sx") {
			t.Fatalf("A4SX() = %q, want under %q", got, fakeLocal)
		}
	}
}
