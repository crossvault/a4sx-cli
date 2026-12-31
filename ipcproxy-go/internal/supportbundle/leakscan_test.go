package supportbundle

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestRedactSweepOnScrubString(t *testing.T) {
	redacttest.Sweep(t, 128, func(msg string) string {
		return ScrubString(msg, 0)
	})
}

func TestScrubStringStripsPIIAndNetworkValues(t *testing.T) {
	cases := []struct {
		name string
		in   string
		leak string
	}{
		{"email", "contact alice.canary@example.org for access", "alice.canary@example.org"},
		{"win_path", `error reading C:\Users\Alice\secret.json`, `C:\Users\Alice`},
		{"unc_path", `share \\fileserver\private\doc.txt`, `\\fileserver\private`},
		{"posix_path", "open /home/alice/.config/a4sx/cells.json", "/home/alice/"},
		{"ipv4", "connect 198.51.100.42 failed", "198.51.100.42"},
		{"ipv6", "connect 2001:db8::42 failed", "2001:db8::42"},
		{"cookie", "Set-Cookie: session=shortval123; HttpOnly", "shortval123"},
		{"password", "password=hunter2", "hunter2"},
		{"pairing_code", "pair code ABCD-EFGH", "ABCD-EFGH"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubString(tc.in, 0)
			if strings.Contains(strings.ToLower(got), strings.ToLower(tc.leak)) {
				t.Fatalf("ScrubString leaked %q in %q", tc.leak, got)
			}
		})
	}
}

func TestZeroPrivateLeakScannerAndCanaries(t *testing.T) {
	// Build a clean archive with realistic facts AND a full canary blocklist.
	bl := &Blocklist{}
	for _, p := range redacttest.Prefixes {
		bl.Add(p + "CANARYSECRETVALUE1234567890")
	}
	canaries := []string{
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"ABCD-EFGH",
		"canary.user@example.org",
		"MaxMustermann",
		"my-secret-cell",
		"my-secret-mesh",
		"msh_CANARYMESHID12345",
		"ins_CANARYINSTANCEID12345",
		"peer-canary-name",
		"IABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg",
		"550e8400-e29b-41d4-a716-446655440000",
		"198.51.100.42",
		"2001:db8::42",
		"relay.internal.invalid",
		"https://relay.internal.invalid/pair?tok=secret#frag",
		"MESSAGE_BODY_SENTINEL_998877",
		`C:\Users\MaxMustermann\AppData\Local\a4sx`,
		`/home/maxmustermann/.local/state/a4sx`,
		"a4sx_m\u200bpc_ZEROWIDTHCANARY12345",
		"a4sx_m\u2003cc_EMSPACECANARY12345",
		"a4sx_m\u00a0cl_NBSPCANARY12345",
		"a4sx_r\ufffdt_REPLACECANARY12345",
	}
	bl.AddAll(canaries...)

	f := baselineFacts()
	f.RawSnapshotErrors = map[string]string{"cells": strings.Join(canaries, " ")}
	f.RawRecentErrors = append([]string{}, canaries...)
	f.RawWatchdogError = "timeout " + canaries[0]
	f.RawAutostartError = "permission denied " + canaries[3]

	b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
	if err != nil {
		t.Fatalf("Build refused unexpectedly: %v", err)
	}
	if err := ScanArchive(b.ZIP, bl); err != nil {
		t.Fatalf("ScanArchive rejected valid clean bundle: %v", err)
	}
	assertNoLeak(t, b, canaries...)
}

func TestFailClosedOnPostBuildCanaryInjection(t *testing.T) {
	cases := []struct {
		name   string
		inject string
		bl     []string
	}{
		{"a4sx_token", "a4sx_mpc_LEAKED1234567890", nil},
		{"zero_width_split_token", "a4sx_m\u200bpc_LEAKED1234567890", nil},
		{"nbsp_split_token", "a4sx_m\u00a0cc_LEAKED1234567890", nil},
		{"emspace_split_token", "a4sx_m\u2003cl_LEAKED1234567890", nil},
		{"replacement_split_token", "a4sx_r\ufffdt_LEAKED1234567890", nil},
		{"bearer", "Bearer supersecrettoken99", nil},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMifQ.xyz1234567890", nil},
		{"pem", "-----BEGIN RSA PRIVATE KEY-----", nil},
		{"pairing_code", "WXYZ-1234", nil},
		{"email", "leak@example.com", nil},
		{"mesh_id", "msh_abcdef123456", nil},
		{"instance_id", "ins_abcdef123456", nil},
		{"agent_id", "IABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg", nil},
		{"uuid", "550e8400-e29b-41d4-a716-446655440000", nil},
		{"win_path", `C:\Users\bob\secret.txt`, nil},
		{"unc_path", `\\fileserver\share\doc`, nil},
		{"posix_path", `/home/alice/.config/a4sx`, nil},
		{"ipv4", "198.51.100.42", nil},
		{"ipv6", "2001:db8::42", nil},
		{"private_hostname", "relay.internal.invalid", nil},
		{"disallowed_url", "https://evil.example.com/a", nil},
		{"blocklist_word", "ProjectSecretCell", []string{"ProjectSecretCell"}},
		{"long_token", strings.Repeat("Z", 44), nil},
		{"sk_key", "sk-1234567890abcdef", nil},
		{"gh_token", "ghp_1234567890abcdef", nil},
		{"opencode_password_env", "OPENCODE_SERVER_PASSWORD", nil},
		{"windows_sid", "S-1-5-21-999999-888888-777777-1001", nil},
		{"basic_auth", "Basic dXNlcjpwYXNzd29yZA==", nil},
		{"token_auth", "Authorization: Token tok_secret12345", nil},
		{"cookie_kv", "Set-Cookie: sid=abc123", nil},
		{"password_kv", "password=hunter2", nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bl := &Blocklist{}
			bl.AddAll(tc.bl...)
			b, err := Build(Options{
				Now:       testNow(),
				Facts:     baselineFacts(),
				Blocklist: bl,
				testMutateFiles: func(files map[string][]byte) {
					files["summary.txt"] = append(files["summary.txt"], []byte("\n"+tc.inject+"\n")...)
				},
			})
			if !errors.Is(err, ErrPrivacyRefused) {
				t.Fatalf("case %s: expected ErrPrivacyRefused, got %v", tc.name, err)
			}
			if strings.Contains(err.Error(), "entry_extra") || strings.Contains(err.Error(), "manifest_") {
				t.Fatalf("case %s: refused for wrong reason (metadata, not content): %v", tc.name, err)
			}
			if b != nil {
				t.Fatalf("case %s: expected nil bundle (0 bytes) on refusal", tc.name)
			}
			// Never echo the injected secret value in the refusal error!
			if strings.Contains(err.Error(), tc.inject) {
				t.Fatalf("case %s: refusal error leaked secret value: %v", tc.name, err)
			}
		})
	}
}

func TestScanArchiveRejectsBadZIPMetadata(t *testing.T) {
	clean, err := Build(Options{Now: testNow(), Facts: baselineFacts()})
	if err != nil {
		t.Fatalf("Build clean: %v", err)
	}

	dosDate := uint16((NormalizedZIPTime.Year()-1980)<<9 | int(NormalizedZIPTime.Month())<<5 | NormalizedZIPTime.Day())
	dosTime := uint16(NormalizedZIPTime.Hour()<<11 | NormalizedZIPTime.Minute()<<5 | NormalizedZIPTime.Second()/2)

	repack := func(mutateZW func(*zip.Writer), mutateHdr func(*zip.FileHeader)) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		if mutateZW != nil {
			mutateZW(zw)
		}
		for _, name := range AllowedFiles {
			hdr := &zip.FileHeader{Name: name, Method: zip.Deflate, ModifiedDate: dosDate, ModifiedTime: dosTime}
			hdr.SetMode(os.FileMode(0o600))
			if mutateHdr != nil && name == "README.txt" {
				mutateHdr(hdr)
			}
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(clean.Files[name]); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	// 1. Archive comment
	bad := repack(func(zw *zip.Writer) { _ = zw.SetComment("secret comment") }, nil)
	if err := ScanArchive(bad, nil); !errors.Is(err, ErrPrivacyRefused) || !strings.Contains(err.Error(), "zip_comment") {
		t.Fatalf("expected zip_comment refusal, got %v", err)
	}

	// 2. Entry comment
	bad = repack(nil, func(h *zip.FileHeader) { h.Comment = "hidden" })
	if err := ScanArchive(bad, nil); !errors.Is(err, ErrPrivacyRefused) || !strings.Contains(err.Error(), "entry_comment") {
		t.Fatalf("expected entry_comment refusal, got %v", err)
	}

	// 3. Entry extra field
	bad = repack(nil, func(h *zip.FileHeader) { h.Extra = []byte{0x01, 0x02, 0x00, 0x00} })
	if err := ScanArchive(bad, nil); !errors.Is(err, ErrPrivacyRefused) || !strings.Contains(err.Error(), "entry_extra") {
		t.Fatalf("expected entry_extra refusal, got %v", err)
	}

	// 4. Non-normalized timestamp (using ModifiedDate/ModifiedTime so it hits non_normalized_mtime, not entry_extra)
	bad = repack(nil, func(h *zip.FileHeader) {
		h.ModifiedDate = uint16((2026-1980)<<9 | 12<<5 | 25)
		h.ModifiedTime = uint16(10<<11 | 55<<5)
	})
	if err := ScanArchive(bad, nil); !errors.Is(err, ErrPrivacyRefused) || !strings.Contains(err.Error(), "non_normalized_mtime") {
		t.Fatalf("expected non_normalized_mtime refusal, got %v", err)
	}

	// 5. Symlink mode bits
	bad = repack(nil, func(h *zip.FileHeader) { h.SetMode(os.ModeSymlink | 0o777) })
	if err := ScanArchive(bad, nil); !errors.Is(err, ErrPrivacyRefused) || !strings.Contains(err.Error(), "non_regular_entry") {
		t.Fatalf("expected non_regular_entry refusal, got %v", err)
	}

	// 6. Extra disallowed file
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range append(append([]string{}, AllowedFiles...), "extra.txt") {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate, ModifiedDate: dosDate, ModifiedTime: dosTime}
		hdr.SetMode(os.FileMode(0o600))
		w, _ := zw.CreateHeader(hdr)
		if d, ok := clean.Files[name]; ok {
			_, _ = w.Write(d)
		} else {
			_, _ = w.Write([]byte("nope"))
		}
	}
	_ = zw.Close()
	if err := ScanArchive(buf.Bytes(), nil); !errors.Is(err, ErrPrivacyRefused) || !strings.Contains(err.Error(), "file_count") {
		t.Fatalf("expected file_count refusal, got %v", err)
	}
}

func TestDoctorSummarySanitizesAndPassesLeakScan(t *testing.T) {
	f := baselineFacts()
	f.DoctorSummary = &DoctorSummary{
		SymlinkWarnings:     -3,
		PermWarnings:        2,
		RelayPreflightClass: ErrorClass("a4sx_mpc_CANARYDOCTOR1234567890"),
	}
	bl := &Blocklist{}
	bl.Add("a4sx_mpc_CANARYDOCTOR1234567890")
	b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
	if err != nil {
		t.Fatalf("Build refused unexpectedly: %v", err)
	}
	if b.Summary.DoctorSummary == nil {
		t.Fatalf("expected DoctorSummary in summary")
	}
	if b.Summary.DoctorSummary.SymlinkWarnings != 0 || b.Summary.DoctorSummary.PermWarnings != 2 {
		t.Fatalf("unexpected counts: %+v", b.Summary.DoctorSummary)
	}
	if b.Summary.DoctorSummary.RelayPreflightClass != ErrUnknown {
		t.Fatalf("expected invalid ErrorClass sanitized to %q, got %q", ErrUnknown, b.Summary.DoctorSummary.RelayPreflightClass)
	}
	if !strings.Contains(string(b.Files["summary.txt"]), "[doctor_summary]") {
		t.Fatalf("expected [doctor_summary] in summary.txt")
	}
	assertNoLeak(t, b, "CANARYDOCTOR")
}
