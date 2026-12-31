package orchestrator

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func FuzzEvaluateStatusObj(f *testing.F) {
	seeds := []string{
		`{}`,
		`{"impl":"go","mesh":"up"}`,
		`{"impl":"go","mesh":"connecting"}`,
		`{"impl":"go","mesh":"stopped","mesh_why":"auth_revoked"}`,
		`{"impl":"go","mesh":"stopped"}`,
		`{"impl":"go","mesh":"stopped","mesh_why":null}`,
		`{"impl":"go","mesh":"stopped","mesh_why":true}`,
		`{"impl":"go","mesh":"stopped","mesh_why":false}`,
		`{"impl":"go","mesh":"stopped","mesh_why":12345}`,
		`{"impl":"go","mesh":"stopped","mesh_why":1e308}`,
		`{"impl":"go","mesh":"stopped","mesh_why":{"nested":["a",1,null,true]}}`,
		`{"impl":"go","mesh":"stopped","mesh_why":"\u001b[31merr\u0000\n\r"}`,
		`{"impl":"go","mesh":"stopped","mesh_why":"` + strings.Repeat("x", 1000) + `"}`,
		`{"impl":"go","mesh":"stopped","mesh_why":"   \t\n  "}`,
		`{"impl":"python","mesh":"up"}`,
		`{"impl":"GO","mesh":"up"}`,
		`{"impl":123,"mesh":"up"}`,
		`{"impl":"go","mesh":"up","push_ready":true,"agy_attach":true,"conversation_bound":false,"exe_sha":"deadbeef"}`,
		`{"impl":"go","mesh":"up","agy_attach":true,"conversation_bound":true}`,
		`{"impl":"go","mesh":"up","agy_attach":true,"conversation_bound":"false"}`,
		`{"impl":"go","mesh":"up","pid":1234,"port":8080,"seq":9}`,
		`{"impl":"go","mesh":"up","pid":99999999999999999999999,"port":1.5,"seq":1e5}`,
		`{"impl":"go","mesh":"up","pid":-1,"port":"8080","seq":null}`,
		`{"impl":"go","mesh":"up","impl":"rust"}`,
		`null`,
		`[]`,
		`"hello"`,
		`123`,
		`{bad json`,
		"\xff\xfe\x00",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	// Nil input must fail closed with ErrProbeUnreachable.
	nilRes := EvaluateStatusObj(nil)
	if nilRes.LocalHealthy || nilRes.WANOnline || !errors.Is(nilRes.Err, ErrProbeUnreachable) {
		f.Fatalf("EvaluateStatusObj(nil) = %+v, want unhealthy/ErrProbeUnreachable", nilRes)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxJournalBytes {
			return
		}
		v, err := cli.LoadsOrdered(data)
		if err != nil {
			return
		}
		obj, ok := v.(cli.Obj)
		if !ok {
			return
		}

		res := EvaluateStatusObj(obj)

		impl := cli.GetStr(obj, "impl")
		mesh := cli.GetStr(obj, "mesh")
		agyAttach, _ := getBoolField(obj, "agy_attach")
		convBound, hasConvBound := getBoolField(obj, "conversation_bound")
		wantWaiting := agyAttach && hasConvBound && !convBound

		if res.WaitingForConversation != wantWaiting {
			t.Fatalf("WaitingForConversation = %v, want %v", res.WaitingForConversation, wantWaiting)
		}
		if res.Impl != impl || res.MeshState != mesh {
			t.Fatalf("field mismatch: got impl=%q mesh=%q, want impl=%q mesh=%q", res.Impl, res.MeshState, impl, mesh)
		}
		if impl != "" && impl != "go" {
			if res.LocalHealthy || res.WANOnline || !errors.Is(res.Err, ErrWrongImpl) {
				t.Fatalf("wrong impl %q did not fail closed: %+v", impl, res)
			}
		} else if mesh == "stopped" {
			if res.LocalHealthy || res.WANOnline || !res.TerminalRefusal || !errors.Is(res.Err, ErrTerminalRefusal) {
				t.Fatalf("stopped mesh did not produce terminal refusal: %+v", res)
			}
			if res.MeshWhy == "" {
				t.Fatalf("stopped mesh produced empty MeshWhy: %+v", res)
			}
			if utf8.RuneCountInString(res.MeshWhy) > 4096 {
				t.Fatalf("MeshWhy unexpectedly large: %d runes", utf8.RuneCountInString(res.MeshWhy))
			}
		} else {
			if !res.LocalHealthy || res.TerminalRefusal || res.Err != nil {
				t.Fatalf("valid local status rejected: impl=%q mesh=%q res=%+v", impl, mesh, res)
			}
			if res.WANOnline != (mesh == "up") {
				t.Fatalf("WANOnline = %v for mesh=%q", res.WANOnline, mesh)
			}
		}

		// Exercise numeric and boolean extraction helpers without panicking.
		for _, k := range []string{"pid", "port", "seq", "push_ready", "agy_attach", "conversation_bound"} {
			_, _ = getIntField(obj, k)
			_, _ = ObjInt(obj, k)
			_, _ = getBoolField(obj, k)
		}
	})
}

func FuzzParseJournal(f *testing.F) {
	manyBad := make([]BadVersionEntry, MaxBadVersions)
	for i := range manyBad {
		manyBad[i] = BadVersionEntry{Version: "0.1.0", Reason: "fail"}
	}
	tooManyBad := append(slices.Clone(manyBad), BadVersionEntry{Version: "0.2.0", Reason: "overflow"})
	manyBadJSON, _ := json.Marshal(Journal{V: JournalVersion, State: StateRolledBack, BadVersions: manyBad})
	tooManyBadJSON, _ := json.Marshal(Journal{V: JournalVersion, State: StateRolledBack, BadVersions: tooManyBad})

	seeds := []string{
		`{"v":1,"state":"idle","attempts":0,"max_attempts":3}`,
		`{"v":1,"state":"idle","attempts":0,"max_attempts":0}`,
		`{"v":1,"state":"pending_verify","target_version":"0.60.12","prev_version":"0.60.11","target_exe":"C:\\a\\a4sx.exe","prev_exe":"C:\\a\\a4sx.exe.prev","attempts":1,"max_attempts":3}`,
		`{"v":1,"state":"committed","target_version":"0.60.12","attempts":1,"max_attempts":3,"committed_at":"2026-12-19T12:00:00Z"}`,
		`{"v":1,"state":"rolled_back","target_version":"0.60.12","attempts":4,"max_attempts":3,"bad_versions":[{"version":"0.60.12","reason":"max_attempts_exceeded","marked_at":"2026-12-19T12:00:00Z"}]}`,
		string(manyBadJSON),
		string(tooManyBadJSON),
		`{"v":1,"state":"idle","attempts":-1,"max_attempts":3}`,
		`{"v":1,"state":"idle","attempts":0,"max_attempts":-1}`,
		`{"v":1,"state":"unknown","attempts":0,"max_attempts":3}`,
		`{"v":1,"state":"","attempts":0,"max_attempts":3}`,
		`{"v":0,"state":"idle"}`,
		`{"v":2,"state":"idle"}`,
		`{"v":2,"state":"pending_verify","attempts":0,"max_attempts":3}`,
		`{"v":1,"state":"idle","unknown_field":true}`,
		`{"v":1,"state":"idle"}{"v":1,"state":"committed"}`,
		`{"v":1,"state":"idle"} trailing`,
		`{"v":1,"STATE":"pending_verify"}`,
		`{"v":1,"state":"idle","attempts":9999999999999999999999}`,
		`{"v":1,"state":"idle","started_at":"not-a-time"}`,
		`null`,
		`[]`,
		`""`,
		``,
		"\x00\xff\xfe",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxJournalBytes {
			return
		}
		raw := string(data)
		j, err := parseJournal(raw)
		if err != nil {
			// Exercise the LoadJournal newer-schema probe path without panicking.
			var known Journal
			_ = updatejournal.IsNewerJournal(raw, JournalVersion, &known, func() error {
				return validateJournal(&known)
			})
			return
		}
		if j == nil {
			t.Fatal("parseJournal returned (nil, nil)")
		}
		if j.V != JournalVersion {
			t.Fatalf("V = %d, want %d", j.V, JournalVersion)
		}
		switch j.State {
		case StateIdle, StatePendingVerify, StateCommitted, StateRolledBack:
		default:
			t.Fatalf("invalid accepted state %q", j.State)
		}
		if j.Attempts < 0 {
			t.Fatalf("negative Attempts accepted: %d", j.Attempts)
		}
		if j.MaxAttempts < 1 {
			t.Fatalf("non-positive MaxAttempts after parse: %d", j.MaxAttempts)
		}
		if len(j.BadVersions) > MaxBadVersions {
			t.Fatalf("BadVersions exceeded cap: %d > %d", len(j.BadVersions), MaxBadVersions)
		}
		wantCleanup := j.State != StatePendingVerify
		if j.CanCleanupPrev() != wantCleanup {
			t.Fatalf("CanCleanupPrev() = %v for state %q, want %v", j.CanCleanupPrev(), j.State, wantCleanup)
		}

		// Round-trip invariant: any accepted journal must serialize and re-parse identically.
		encoded, merr := json.Marshal(j)
		if merr != nil {
			t.Fatalf("json.Marshal(parsed journal): %v", merr)
		}
		j2, perr := parseJournal(string(encoded))
		if perr != nil {
			t.Fatalf("round-trip parseJournal failed: %v", perr)
		}
		if j2.V != j.V || j2.State != j.State || j2.Attempts != j.Attempts ||
			j2.MaxAttempts != j.MaxAttempts || len(j2.BadVersions) != len(j.BadVersions) ||
			j2.TargetVersion != j.TargetVersion || j2.PrevVersion != j.PrevVersion ||
			j2.TargetExe != j.TargetExe || j2.PrevExe != j.PrevExe {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", j2, j)
		}
	})
}

func FuzzHostManifestJSON(f *testing.F) {
	seeds := []string{
		`{"v":1}`,
		`{"v":1,"targets":[]}`,
		`{"v":1,"targets":[{"instance_id":"ins_alpha01","cell_name":"alpha","harness":"agy-attach","window_sec":60}]}`,
		`{"v":1,"future_key":true,"targets":[{"instance_id":"ins_fwd01","future_nested":{"x":1}}]}`,
		`{"v":1,"targets":[{"instance_id":"../escape"}]}`,
		`{"v":1,"targets":[{"instance_id":"ins_a/b"}]}`,
		`{"v":1,"targets":[{"instance_id":"ins_"}]}`,
		`{"v":1,"targets":[{"instance_id":""}]}`,
		`{"v":1,"targets":[{"instance_id":"ins_` + strings.Repeat("a", 65) + `"}]}`,
		`{"v":1,"targets":[{"instance_id":"ins_` + strings.Repeat("a", 64) + `"}]}`,
		`{"v":1,"targets":[{"instance_id":"ins_ok1","max_restarts_in_window":-5,"window_sec":-10,"probe_timeout_sec":9223372036854775807}]}`,
		`{"v":2,"targets":[]}`,
		`{"v":0,"targets":[]}`,
		`{"v":1}{"v":1}`,
		`{"v":1} trailing`,
		`null`,
		`[]`,
		`{`,
		``,
		string(make([]byte, MaxHostManifestBytes+1)),
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxHostManifestBytes {
			return
		}
		var m HostManifest
		dec := json.NewDecoder(strings.NewReader(string(data)))
		if err := dec.Decode(&m); err != nil {
			return
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return
		}
		if err := validateHostManifest(&m); err != nil {
			return
		}
		if m.V != HostManifestVersion {
			t.Fatalf("unexpected manifest version accepted: %d", m.V)
		}
		for _, tgt := range m.Targets {
			if !ccattach.IIDRE.MatchString(tgt.InstanceID) {
				t.Fatalf("invalid instance_id accepted: %q", tgt.InstanceID)
			}
		}

		// Round-trip invariant: any accepted manifest must serialize and re-validate cleanly.
		encoded, merr := json.Marshal(&m)
		if merr != nil {
			t.Fatalf("json.Marshal(HostManifest): %v", merr)
		}
		var m2 HostManifest
		dec2 := json.NewDecoder(strings.NewReader(string(encoded)))
		if err := dec2.Decode(&m2); err != nil {
			t.Fatalf("round-trip decode failed: %v", err)
		}
		if err := validateHostManifest(&m2); err != nil {
			t.Fatalf("round-trip validateHostManifest failed: %v", err)
		}
		if m2.V != m.V || len(m2.Targets) != len(m.Targets) {
			t.Fatalf("round-trip mismatch: got v=%d targets=%d, want v=%d targets=%d", m2.V, len(m2.Targets), m.V, len(m.Targets))
		}
	})
}

func TestHostManifestLoaderParityAndBounds(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, HostManifestFileName)

	cases := []struct {
		name   string
		data   []byte
		wantOK bool
	}{
		{"valid_empty", []byte(`{"v":1}`), true},
		{"valid_target", []byte(`{"v":1,"targets":[{"instance_id":"ins_alpha01","cell_name":"alpha","harness":"agy-attach"}]}`), true},
		{"forward_compat_unknown", []byte(`{"v":1,"future":true,"targets":[{"instance_id":"ins_fwd01","x":1}]}`), true},
		{"wrong_version", []byte(`{"v":2}`), false},
		{"bad_instance_id_traversal", []byte(`{"v":1,"targets":[{"instance_id":"../escape"}]}`), false},
		{"bad_instance_id_empty", []byte(`{"v":1,"targets":[{"instance_id":""}]}`), false},
		{"trailing_garbage", []byte(`{"v":1} trailing`), false},
		{"oversized", append([]byte(`{"v":1,"journal_path":"`), append([]byte(strings.Repeat("a", MaxHostManifestBytes)), []byte(`"}`)...)...), false},
		{"exact_max_bytes", append([]byte(`{"v":1}`), []byte(strings.Repeat(" ", MaxHostManifestBytes-len(`{"v":1}`)))...), true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(manifestPath, tc.data, 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			m, errM := LoadHostManifest(manifestPath)
			c, errC := LoadHostConfig(manifestPath, true)
			if (errM == nil) != (errC == nil) {
				t.Fatalf("LoadHostManifest err=%v disagrees with LoadHostConfig err=%v", errM, errC)
			}
			if (errM == nil) != tc.wantOK {
				t.Fatalf("got err=%v, wantOK=%v", errM, tc.wantOK)
			}
			if tc.wantOK {
				if m.V != HostManifestVersion || c.V != HostConfigVersion || len(m.Targets) != len(c.Targets) {
					t.Fatalf("loader mismatch: m=%+v c=%+v", m, c)
				}
			}
		})
	}
}

func FuzzBackoffAndTargetNorm(f *testing.F) {
	f.Add(0, int64(0), int64(0), 0, 0, 0, 0, 0, 0, 0)
	f.Add(1, int64(DefaultBackoffInitial), int64(DefaultBackoffMax), 5, 600, 900, 2, 30, 300, 3)
	f.Add(5, int64(DefaultBackoffInitial), int64(DefaultBackoffMax), -1, -1, -1, -1, -1, -1, -1)
	f.Add(100, int64(1), int64(math.MaxInt64), math.MinInt, math.MinInt, math.MinInt, math.MinInt, math.MinInt, math.MinInt, math.MinInt)
	f.Add(math.MaxInt, int64(math.MaxInt64/2+1), int64(math.MaxInt64), math.MaxInt, math.MaxInt, math.MaxInt, math.MaxInt, math.MaxInt, math.MaxInt, math.MaxInt)
	f.Add(math.MinInt, int64(math.MinInt64), int64(math.MinInt64), 3, 10, 20, 30, 5, 10, 1)
	f.Add(2, int64(10*time.Second), int64(2*time.Second), 1, 1, 1, 1, 1, 1, 1)

	f.Fuzz(func(t *testing.T, failCount int, initialNs, maxNs int64, maxRestarts, windowSec, cooldownSec, backoffInitSec, backoffMaxSec, healthyResetSec, probeTimeoutSec int) {
		initD := time.Duration(initialNs)
		maxD := time.Duration(maxNs)

		effInit := initD
		if effInit <= 0 {
			effInit = DefaultBackoffInitial
		}
		effMax := maxD
		if effMax <= 0 {
			effMax = DefaultBackoffMax
		}
		if effMax < effInit {
			effMax = effInit
		}

		d := BackoffDelay(failCount, initD, maxD)
		if d <= 0 {
			t.Fatalf("BackoffDelay(%d, %v, %v) = %v <= 0", failCount, initD, maxD, d)
		}
		if d < effInit || d > effMax {
			t.Fatalf("BackoffDelay(%d, %v, %v) = %v outside [%v, %v]", failCount, initD, maxD, d, effInit, effMax)
		}
		if failCount <= 1 && d != effInit {
			t.Fatalf("BackoffDelay(%d, %v, %v) = %v, want %v", failCount, initD, maxD, d, effInit)
		}
		if failCount > 0 && failCount < math.MaxInt {
			next := BackoffDelay(failCount+1, initD, maxD)
			if next < d {
				t.Fatalf("BackoffDelay not monotonic: f(%d)=%v > f(%d)=%v (init=%v max=%v)", failCount, d, failCount+1, next, initD, maxD)
			}
		}

		norm := (Target{
			InstanceID:          "ins_fuzz01",
			MaxRestartsInWindow: maxRestarts,
			Window:              time.Duration(windowSec) * time.Second,
			Cooldown:            time.Duration(cooldownSec) * time.Second,
			BackoffInitial:      time.Duration(backoffInitSec) * time.Second,
			BackoffMax:          time.Duration(backoffMaxSec) * time.Second,
			HealthyResetWindow:  time.Duration(healthyResetSec) * time.Second,
			ProbeTimeout:        time.Duration(probeTimeoutSec) * time.Second,
		}).normalized()

		if norm.MaxRestartsInWindow <= 0 ||
			norm.Window <= 0 ||
			norm.Cooldown <= 0 ||
			norm.BackoffInitial <= 0 ||
			norm.BackoffMax < norm.BackoffInitial ||
			norm.HealthyResetWindow <= 0 ||
			norm.ProbeTimeout <= 0 {
			t.Fatalf("normalized() failed positive invariants: %+v", norm)
		}
	})
}

func FuzzSafeChildPathAndHarness(f *testing.F) {
	seeds := []struct {
		rel    string
		nested bool
		h      string
		pk     string
		ver    string
	}{
		{"ok.exe", false, "agy-attach", "agy-attach", "v1.2.3"},
		{"ok.exe", true, "claude-attach", "", "V1.2.3"},
		{"sub/nested.exe", true, "claude-desktop", "mcp-attach", " 1.2.3 "},
		{"sub/nested.exe", false, "codex-cli", "mcp_attach", "vv1.0"},
		{"../ok.exe", true, "codex-desktop", "codex-attach", ""},
		{"sub/../ok.exe", true, "grok-build", "grok-attach", "v"},
		{"./ok.exe", false, "cursor", "", "0.60.12"},
		{"/ok.exe", true, "opencode", "mcp-attach", "v0.60.12"},
		{"ok.exe/", false, "chatgpt", "mcp-attach", "1.0.0"},
		{`sub\nested.exe`, true, "mcp-attach", "mcp-attach", "v"},
		{`C:\ok.exe`, true, "agy-attach", "mcp-attach", "1"},
		{`C:ok.exe`, true, "claude-attach", "agy-attach", "1"},
		{"ok.exe\x00", false, " agy-attach ", " agy-attach ", "\x00v1"},
		{"ok.exe:stream", false, "unknown", "unknown", "1.2"},
		{"ok.exe.", false, "", "", ""},
		{"sub//nested.exe", true, "codex", "mcp-attach", "1.0"},
		{"", true, "grok", "", ""},
	}
	for _, s := range seeds {
		f.Add(s.rel, s.nested, s.h, s.pk, s.ver)
	}

	baseDir := f.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "ok.exe"), []byte("ok"), 0o600); err != nil {
		f.Fatal(err)
	}
	subDir := filepath.Join(baseDir, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "nested.exe"), []byte("nested"), 0o600); err != nil {
		f.Fatal(err)
	}

	allowed := make(map[string]bool)
	for _, h := range ActiveRecoveryHarnesses() {
		allowed[h] = true
	}

	f.Fuzz(func(t *testing.T, rel string, allowNested bool, harness, proxyKind, ver string) {
		got, err := safeChildPath(baseDir, rel, allowNested)
		if err == nil {
			if rel == "" || strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') ||
				strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") ||
				filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" ||
				(len(rel) >= 2 && rel[1] == ':') {
				t.Fatalf("safeChildPath accepted unsafe rel=%q -> %q", rel, got)
			}
			if !allowNested && strings.Contains(rel, "/") {
				t.Fatalf("safeChildPath allowed nested path when allowNested=false: %q", rel)
			}
			for _, seg := range strings.Split(rel, "/") {
				if seg == "" || seg == "." || seg == ".." {
					t.Fatalf("safeChildPath accepted bad segment %q in %q", seg, rel)
				}
			}
			r, rerr := filepath.Rel(baseDir, got)
			if rerr != nil || r == "." || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
				t.Fatalf("safeChildPath escaped baseDir=%q: rel=%q got=%q r=%q rerr=%v", baseDir, rel, got, r, rerr)
			}
		}

		// Closed-allowlist invariants for harness and proxy_kind normalization.
		nh, okH := NormalizeBoundHarness(harness)
		if okH {
			if !allowed[nh] {
				t.Fatalf("NormalizeBoundHarness(%q) returned non-allowlisted %q", harness, nh)
			}
			nh2, okH2 := NormalizeBoundHarness(nh)
			if !okH2 || nh2 != nh {
				t.Fatalf("NormalizeBoundHarness not idempotent: %q -> %q (%v)", nh, nh2, okH2)
			}
		} else if nh != "" {
			t.Fatalf("NormalizeBoundHarness(%q) failed with non-empty value %q", harness, nh)
		}

		npk, okPK := ResolveBoundProxyKind(harness, proxyKind)
		if okPK {
			if !okH {
				t.Fatalf("ResolveBoundProxyKind(%q, %q) succeeded without valid harness", harness, proxyKind)
			}
			switch nh {
			case cli.AgyAttachHarness, cli.CellAttachHarness:
				if npk != nh {
					t.Fatalf("push harness %q resolved to unexpected proxy_kind %q", nh, npk)
				}
			default:
				if npk != cli.MCPAttachHarness {
					t.Fatalf("pull harness %q resolved to unexpected proxy_kind %q", nh, npk)
				}
			}
		} else if npk != "" {
			t.Fatalf("ResolveBoundProxyKind(%q, %q) failed with non-empty value %q", harness, proxyKind, npk)
		}

		// normalizeMarkerVersion must never panic and must be trimmed.
		mv := normalizeMarkerVersion(ver)
		if mv != strings.TrimSpace(mv) {
			t.Fatalf("normalizeMarkerVersion(%q) returned untrimmed %q", ver, mv)
		}
	})
}
