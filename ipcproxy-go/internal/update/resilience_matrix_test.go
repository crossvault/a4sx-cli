package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func assertNoTempArtifacts(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "a4sx-update-") && strings.HasSuffix(name, ".tmp") {
			t.Fatalf("leftover temp file in %s: %s", dir, name)
		}
		if e.IsDir() && stalePartDirRE.MatchString(name) {
			t.Fatalf("leftover .part dir in %s: %s", dir, name)
		}
	}
}

func assertOrigExeIntact(t *testing.T, exePath string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("existing exe unreadable after failure: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("existing exe modified after failure: got %q, want %q", got, want)
	}
}

// TestResilienceVersionMatrix covers strict semver comparison, beta/rc rejection,
// equal versions, downgrade refusal, floor enforcement, and malformed strings —
// both at release.CompareSemver/CheckVersionPolicy and via Run's /cli/version & TargetVersion gates.
func TestResilienceVersionMatrix(t *testing.T) {
	t.Run("compare_semver", func(t *testing.T) {
		cases := []struct {
			name    string
			a       string
			b       string
			wantCmp int
			wantErr error
		}{
			{name: "beta_vs_release_rejected", a: "0.1.5-beta", b: "0.1.6", wantErr: release.ErrInvalidVersion},
			{name: "rc1_vs_release_rejected", a: "0.1.6-rc1", b: "0.1.6", wantErr: release.ErrInvalidVersion},
			{name: "upgrade_1_0_3_to_1_0_6", a: "1.0.3", b: "1.0.6", wantCmp: -1},
			{name: "downgrade_1_0_6_to_1_0_3", a: "1.0.6", b: "1.0.3", wantCmp: 1},
			{name: "equal_1_0_6", a: "1.0.6", b: "1.0.6", wantCmp: 0},
			{name: "equal_release_floor", a: release.ReleaseFloor, b: release.ReleaseFloor, wantCmp: 0},
			{name: "major_bump", a: "0.59.999", b: "1.0.0", wantCmp: -1},
			{name: "malformed_empty_a", a: "", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_empty_b", a: "1.0.3", b: "", wantErr: release.ErrInvalidVersion},
			{name: "malformed_v_prefix", a: "v1.0.3", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_leading_zero", a: "01.0.3", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_two_part", a: "1.0", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_four_part", a: "1.0.3.0", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_build_meta", a: "1.0.3+build1", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_whitespace", a: "1.0.3 ", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_negative", a: "1.-1.0", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_alpha", a: "latest", b: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_too_many_digits", a: "1234567.0.0", b: "1.0.6", wantErr: release.ErrInvalidVersion},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := release.CompareSemver(tc.a, tc.b)
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("CompareSemver(%q, %q): err=%v, want %v", tc.a, tc.b, err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("CompareSemver(%q, %q): unexpected err=%v", tc.a, tc.b, err)
				}
				if got != tc.wantCmp {
					t.Fatalf("CompareSemver(%q, %q)=%d, want %d", tc.a, tc.b, got, tc.wantCmp)
				}
			})
		}
	})

	t.Run("version_policy_and_run_gate", func(t *testing.T) {
		cases := []struct {
			name           string
			current        string
			target         string
			allowDowngrade bool
			wantErr        error
		}{
			{name: "upgrade_1_0_3_to_1_0_6", current: "1.0.3", target: "1.0.6", wantErr: nil},
			{name: "equal_allowed_1_0_6", current: "1.0.6", target: "1.0.6", wantErr: nil},
			{name: "downgrade_1_0_6_to_1_0_3_refused", current: "1.0.6", target: "1.0.3", allowDowngrade: false, wantErr: release.ErrDowngrade},
			{name: "downgrade_1_0_6_to_1_0_3_allowed", current: "1.0.6", target: "1.0.3", allowDowngrade: true, wantErr: nil},
			{name: "target_0_1_6_below_floor_refused", current: "0.1.5", target: "0.1.6", allowDowngrade: true, wantErr: release.ErrBelowFloor},
			{name: "beta_target_refused", current: "0.1.5-beta", target: "0.1.6-rc1", wantErr: release.ErrInvalidVersion},
			{name: "beta_current_refused_with_valid_target", current: "0.1.5-beta", target: "1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "rc1_target_refused", current: "1.0.3", target: "0.1.6-rc1", wantErr: release.ErrInvalidVersion},
			{name: "malformed_v_prefix_target", current: "1.0.3", target: "v1.0.6", wantErr: release.ErrInvalidVersion},
			{name: "malformed_empty_target", current: "1.0.3", target: "", wantErr: release.ErrInvalidVersion},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := release.CheckVersionPolicy(tc.current, tc.target, tc.allowDowngrade)
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("CheckVersionPolicy(%q, %q, %v): unexpected err=%v", tc.current, tc.target, tc.allowDowngrade, err)
					}
					return
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CheckVersionPolicy(%q, %q, %v): err=%v, want %v", tc.current, tc.target, tc.allowDowngrade, err, tc.wantErr)
				}
			})
		}

		// Verify Run refuses prerelease/malformed /cli/version responses before touching manifests or exe.
		for _, badVer := range []string{"0.1.5-beta", "0.1.6-rc1", "v1.0.6", "01.0.6", "", "1.0"} {
			t.Run("run_rejects_version_endpoint_"+badVer, func(t *testing.T) {
				withAllowUnserved(t)
				f := newTestFixture(t)
				var manifestHits atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == VersionPath {
						_, _ = w.Write([]byte(`{"cli":"` + badVer + `"}`))
						return
					}
					manifestHits.Add(1)
					http.NotFound(w, r)
				}))
				t.Cleanup(srv.Close)

				_, err := Run(context.Background(), Options{
					BaseURL:        srv.URL,
					ExePath:        f.exePath,
					CurrentVersion: "1.0.3",
					GOOS:           "linux",
					GOARCH:         "amd64",
					HTTPClient:     srv.Client(),
				})
				if !errors.Is(err, release.ErrInvalidVersion) {
					t.Fatalf("bad /cli/version %q: err=%v, want ErrInvalidVersion", badVer, err)
				}
				if manifestHits.Load() != 0 {
					t.Fatalf("manifest fetched despite invalid /cli/version %q", badVer)
				}
				assertOrigExeIntact(t, f.exePath, f.origBytes)
				assertNoTempArtifacts(t, f.installDir)
			})
		}

		// Verify Run refuses downgrade via pinned TargetVersion with zero HTTP calls.
		t.Run("run_pinned_downgrade_zero_http", func(t *testing.T) {
			withAllowUnserved(t)
			f := newTestFixture(t)
			var hits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				http.NotFound(w, r)
			}))
			t.Cleanup(srv.Close)

			_, err := Run(context.Background(), Options{
				BaseURL:        srv.URL,
				ExePath:        f.exePath,
				CurrentVersion: "1.0.6",
				TargetVersion:  "1.0.3",
				AllowDowngrade: false,
				GOOS:           "linux",
				GOARCH:         "amd64",
				HTTPClient:     srv.Client(),
			})
			if !errors.Is(err, release.ErrDowngrade) {
				t.Fatalf("expected ErrDowngrade, got %v", err)
			}
			if hits.Load() != 0 {
				t.Fatalf("expected 0 HTTP requests on pinned downgrade refusal, got %d", hits.Load())
			}
			assertOrigExeIntact(t, f.exePath, f.origBytes)
		})
	})
}

// TestResilienceDownloadCorruptionAndInterruption verifies corrupted, truncated,
// zero-length, wrong-SHA-256, and aborted/interrupted downloads never overwrite the
// existing executable or leave temporary files behind.
func TestResilienceDownloadCorruptionAndInterruption(t *testing.T) {
	const ver = "1.0.6"
	goodArchive := buildValidReleaseTarGz(t, ver, []byte("valid-new-binary-v1.0.6"))

	cases := []struct {
		name      string
		mode      string // "corrupt", "truncated", "zero", "wrong_sha", "abort"
		wantErrIs error
	}{
		{name: "corrupted_same_length", mode: "corrupt", wantErrIs: release.ErrArtifactMismatch},
		{name: "truncated_body", mode: "truncated", wantErrIs: release.ErrArtifactMismatch},
		{name: "zero_length_body", mode: "zero", wantErrIs: release.ErrArtifactMismatch},
		{name: "wrong_signed_sha256", mode: "wrong_sha", wantErrIs: release.ErrArtifactMismatch},
		{name: "interrupted_stream_abort", mode: "abort"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixture(t)
			withEphemeralVerify(t, f.priv, f.trustKey)

			nowTS := time.Now().UTC().Format(time.RFC3339)
			amdxSHA := strings.Repeat("a", 64)
			ipcSHA := strings.Repeat("b", 64)
			relRaw, err := json.Marshal(map[string]any{
				"alg":           release.SigAlgRS256,
				"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
				"ipc_proxy_sha": ipcSHA,
				"issued_at":     nowTS,
				"key_id":        f.trustKey.KeyID,
				"version":       ver,
			})
			if err != nil {
				t.Fatal(err)
			}
			relSig := f.sign(t, release.ReleaseSigDomain, relRaw)
			relSum := sha256.Sum256(relRaw)
			artSum := sha256.Sum256(goodArchive)
			artSHA := hex.EncodeToString(artSum[:])
			if tc.mode == "wrong_sha" {
				artSHA = strings.Repeat("0", 64)
			}
			artRoute := release.ExpectedURLPath(ver, "linux-x64")
			binRaw, err := json.Marshal(map[string]any{
				"alg": release.SigAlgRS256,
				"binaries": map[string]release.BinaryArtifact{
					"linux-x64": {
						SHA256:  artSHA,
						Size:    int64(len(goodArchive)),
						URLPath: artRoute,
					},
				},
				"issued_at":               nowTS,
				"key_id":                  f.trustKey.KeyID,
				"release_manifest_sha256": hex.EncodeToString(relSum[:]),
				"version":                 ver,
			})
			if err != nil {
				t.Fatal(err)
			}
			binSig := f.sign(t, release.BinariesSigDomain, binRaw)

			prefix := "/cli/" + ver
			mux := http.NewServeMux()
			mux.HandleFunc(VersionPath, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"cli":"` + ver + `"}`))
			})
			mux.HandleFunc(prefix+"/release.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relRaw) })
			mux.HandleFunc(prefix+"/release.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relSig) })
			mux.HandleFunc(prefix+"/binaries.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binRaw) })
			mux.HandleFunc(prefix+"/binaries.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binSig) })
			mux.HandleFunc(artRoute, func(w http.ResponseWriter, r *http.Request) {
				switch tc.mode {
				case "corrupt":
					corrupted := append([]byte(nil), goodArchive...)
					corrupted[len(corrupted)/2] ^= 0xAA
					_, _ = w.Write(corrupted)
				case "truncated":
					_, _ = w.Write(goodArchive[:len(goodArchive)/2])
				case "zero":
					w.WriteHeader(http.StatusOK)
				case "wrong_sha":
					_, _ = w.Write(goodArchive)
				case "abort":
					w.Header().Set("Content-Length", "99999")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(goodArchive[:10])
					if fl, ok := w.(http.Flusher); ok {
						fl.Flush()
					}
					panic(http.ErrAbortHandler)
				}
			})

			srv := httptest.NewTLSServer(mux)
			t.Cleanup(srv.Close)

			_, err = Run(context.Background(), Options{
				BaseURL:        srv.URL,
				ExePath:        f.exePath,
				CurrentVersion: "1.0.3",
				GOOS:           "linux",
				GOARCH:         "amd64",
				TrustKeys:      []release.TrustKey{f.trustKey},
				HTTPClient:     srv.Client(),
			})
			if err == nil {
				t.Fatalf("case %s: expected error, got nil", tc.name)
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("case %s: got err=%v, want %v", tc.name, err, tc.wantErrIs)
			}
			assertOrigExeIntact(t, f.exePath, f.origBytes)
			assertNoTempArtifacts(t, f.installDir)
		})
	}
}

// TestResilienceRedirectMatrix verifies ALL redirect status codes (301/302/303/307/308)
// are refused across metadata and binary endpoints, including downgrades to HTTP and
// redirects to another host, with zero requests sent to the redirect target.
func TestResilienceRedirectMatrix(t *testing.T) {
	const ver = "1.0.6"
	goodArchive := buildValidReleaseTarGz(t, ver, []byte("new-bin"))
	artRoute := release.ExpectedURLPath(ver, "linux-x64")

	endpoints := []string{
		VersionPath,
		"/cli/" + ver + "/release.json",
		"/cli/" + ver + "/release.json.sig",
		"/cli/" + ver + "/binaries.json",
		"/cli/" + ver + "/binaries.json.sig",
		artRoute,
	}
	statuses := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	}

	var targetHits atomic.Int32
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte("should-never-be-fetched"))
	}))
	t.Cleanup(httpTarget.Close)

	httpsOtherHost := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte("should-never-be-fetched"))
	}))
	t.Cleanup(httpsOtherHost.Close)

	targets := []struct {
		name string
		url  string
	}{
		{name: "downgrade_to_http", url: httpTarget.URL},
		{name: "other_https_host", url: httpsOtherHost.URL},
	}

	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	baseSrv, _ := f.makeReleaseServer(t, ver, goodArchive, goodArchive)
	baseHandler := baseSrv.Config.Handler

	for _, ep := range endpoints {
		for _, status := range statuses {
			for _, tgt := range targets {
				name := strings.TrimPrefix(ep, "/") + "/" + http.StatusText(status) + "/" + tgt.name
				t.Run(name, func(t *testing.T) {
					redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == ep {
							http.Redirect(w, r, tgt.url+r.URL.Path, status)
							return
						}
						baseHandler.ServeHTTP(w, r)
					}))
					t.Cleanup(redirSrv.Close)

					before := targetHits.Load()
					_, err := Run(context.Background(), Options{
						BaseURL:        redirSrv.URL,
						ExePath:        f.exePath,
						CurrentVersion: "1.0.3",
						GOOS:           "linux",
						GOARCH:         "amd64",
						TrustKeys:      []release.TrustKey{f.trustKey},
						HTTPClient:     redirSrv.Client(),
					})
					if !errors.Is(err, ErrRedirectRefused) {
						t.Fatalf("expected ErrRedirectRefused for %s %d -> %s, got %v", ep, status, tgt.name, err)
					}
					if targetHits.Load() != before {
						t.Fatalf("redirect target was contacted for %s %d -> %s", ep, status, tgt.name)
					}
					assertOrigExeIntact(t, f.exePath, f.origBytes)
					assertNoTempArtifacts(t, f.installDir)
				})
			}
		}
	}
}

// TestResilienceArchiveTraversalAndShape covers zip-slip, backslash/NUL/colon symlinks,
// missing/extra files, wrong entry types, empty/corrupt gzip, and Windows .exe archive names.
func TestResilienceArchiveTraversalAndShape(t *testing.T) {
	validDir := "_a4sx-1.0.6-a1b2c3d4"
	base := []tarEntry{
		{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("notice")},
		{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("exe")},
		{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
	}

	rejectCases := []struct {
		name    string
		exeName string
		raw     []byte
	}{
		{
			name:    "zip_slip_parent_evil_exe",
			exeName: "a4sx",
			raw:     buildTarGz(t, append(append([]tarEntry(nil), base...), tarEntry{name: "../evil.exe", typeflag: tar.TypeReg, body: []byte("x")})),
		},
		{
			name:    "zip_slip_backslash_evil_exe",
			exeName: "a4sx",
			raw:     buildTarGz(t, append(append([]tarEntry(nil), base...), tarEntry{name: `..\evil.exe`, typeflag: tar.TypeReg, body: []byte("x")})),
		},
		{
			name:    "zip_slip_dot_slash_parent",
			exeName: "a4sx",
			raw:     buildTarGz(t, append(append([]tarEntry(nil), base...), tarEntry{name: "./../evil.exe", typeflag: tar.TypeReg, body: []byte("x")})),
		},
		{
			name:    "dot_segment_in_nested_path",
			exeName: "a4sx",
			raw:     buildTarGz(t, append(append([]tarEntry(nil), base...), tarEntry{name: "././a4sx", typeflag: tar.TypeReg, body: []byte("x")})),
		},
		{
			name:    "nul_byte_in_pax_path",
			exeName: "a4sx",
			raw: func() []byte {
				// Emit a raw PAX extended header carrying a NUL byte in `path=...`
				// (Go's tar.Writer refuses to emit invalid PAX records directly).
				var tarBuf bytes.Buffer
				tw := tar.NewWriter(&tarBuf)
				for _, e := range base {
					if err := tw.WriteHeader(&tar.Header{
						Name:     e.name,
						Typeflag: e.typeflag,
						Mode:     e.mode,
						Format:   tar.FormatUSTAR,
						Size:     int64(len(e.body)),
					}); err != nil {
						t.Fatalf("WriteHeader(%s): %v", e.name, err)
					}
					if e.typeflag == tar.TypeReg {
						if _, err := tw.Write(e.body); err != nil {
							t.Fatalf("Write(%s): %v", e.name, err)
						}
					}
				}
				paxBody := []byte("33 path=" + validDir + "/a\x00b\n")
				// Write raw 512-byte ustar header with TypeXHeader ('x') directly since
				// tar.Writer forbids manually encoding TypeXHeader records.
				var hdr [512]byte
				copy(hdr[0:], "PaxHeaders.0/bad")
				copy(hdr[100:], "0000644\x00")
				copy(hdr[108:], "0000000\x00")
				copy(hdr[116:], "0000000\x00")
				copy(hdr[124:], "00000000041\x00") // octal 33
				copy(hdr[136:], "00000000000\x00")
				copy(hdr[148:], "        ")
				hdr[156] = tar.TypeXHeader
				copy(hdr[257:], "ustar\x0000")
				var sum int64
				for _, b := range hdr {
					sum += int64(b)
				}
				chk := []byte("000000\x00 ")
				for i := 5; i >= 0; i-- {
					chk[i] = byte('0' + (sum & 7))
					sum >>= 3
				}
				copy(hdr[148:156], chk)
				// Trim tarBuf trailing 1024-byte EOF marker? We haven't closed tw yet, so flush first.
				if err := tw.Flush(); err != nil {
					t.Fatal(err)
				}
				tarBuf.Write(hdr[:])
				tarBuf.Write(paxBody)
				if pad := (512 - len(paxBody)%512) % 512; pad > 0 {
					tarBuf.Write(make([]byte, pad))
				}
				if err := tw.WriteHeader(&tar.Header{
					Name:     validDir + "/placeholder",
					Typeflag: tar.TypeReg,
					Mode:     0o644,
					Format:   tar.FormatUSTAR,
					Size:     1,
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				if err := tw.Close(); err != nil {
					t.Fatal(err)
				}
				var gzBuf bytes.Buffer
				gzw := gzip.NewWriter(&gzBuf)
				if _, err := gzw.Write(tarBuf.Bytes()); err != nil {
					t.Fatal(err)
				}
				if err := gzw.Close(); err != nil {
					t.Fatal(err)
				}
				return gzBuf.Bytes()
			}(),
		},
		{
			name:    "colon_in_symlink_target",
			exeName: "a4sx",
			raw:     buildTarGz(t, append(append([]tarEntry(nil), base...), tarEntry{name: validDir + "/drive", typeflag: tar.TypeSymlink, linkname: "C:evil"})),
		},
		{
			name:    "missing_exe_entry",
			exeName: "a4sx",
			raw: buildTarGz(t, []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("notice")},
				{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			}),
		},
		{
			name:    "missing_contents_dir",
			exeName: "a4sx",
			raw: buildTarGz(t, []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("notice")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("exe")},
			}),
		},
		{
			name:    "two_different_contents_dirs",
			exeName: "a4sx",
			raw: buildTarGz(t, []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("notice")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("exe")},
				{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
				{name: "_a4sx-1.0.7-deadbeef", typeflag: tar.TypeDir, mode: 0o755},
			}),
		},
		{
			name:    "top_level_exe_as_symlink",
			exeName: "a4sx",
			raw: buildTarGz(t, []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("notice")},
				{name: "a4sx", typeflag: tar.TypeSymlink, linkname: validDir + "/real"},
				{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			}),
		},
		{
			name:    "top_level_notice_as_dir",
			exeName: "a4sx",
			raw: buildTarGz(t, []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeDir, mode: 0o755},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("exe")},
				{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			}),
		},
		{
			name:    "wrong_platform_watchdog_name",
			exeName: "a4sx.exe",
			raw: buildTarGz(t, []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("notice")},
				{name: "a4sx.exe", typeflag: tar.TypeReg, mode: 0o755, body: []byte("exe")},
				{name: "a4sx-watchdog", typeflag: tar.TypeReg, mode: 0o755, body: []byte("wd")},
				{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
			}),
		},
		{
			name:    "empty_tar_gzip",
			exeName: "a4sx",
			raw:     buildTarGz(t, nil),
		},
		{
			name:    "zero_length_archive_bytes",
			exeName: "a4sx",
			raw:     []byte{},
		},
		{
			name:    "non_gzip_garbage",
			exeName: "a4sx",
			raw:     []byte("not a gzip archive at all"),
		},
		{
			name:    "truncated_gzip_stream",
			exeName: "a4sx",
			raw: func() []byte {
				full := buildTarGz(t, base)
				return full[:len(full)/2]
			}(),
		},
		{
			name:    "trailing_corrupt_gzip_bytes_ignored_by_header_only_or_rejected",
			exeName: "a4sx",
			raw: func() []byte {
				var buf bytes.Buffer
				gzw := gzip.NewWriter(&buf)
				_, _ = gzw.Write([]byte("not-a-valid-tar-header"))
				_ = gzw.Close()
				return buf.Bytes()
			}(),
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := validateAndReadTarGz(tc.raw, tc.exeName); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("case %s: expected ErrInvalidArchive, got %v", tc.name, err)
			}
		})
	}

	t.Run("valid_windows_exe_and_watchdog_accepted", func(t *testing.T) {
		raw := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("notice")},
			{name: "a4sx.exe", typeflag: tar.TypeReg, mode: 0o755, body: []byte("exe")},
			{name: "a4sx-watchdog.exe", typeflag: tar.TypeReg, mode: 0o755, body: []byte("wd")},
			{name: validDir, typeflag: tar.TypeDir, mode: 0o755},
		})
		members, buildID, err := validateAndReadTarGz(raw, "a4sx.exe")
		if err != nil {
			t.Fatalf("expected valid windows archive accepted, got %v", err)
		}
		if buildID != "1.0.6-a1b2c3d4" || len(members) != 4 {
			t.Fatalf("unexpected buildID=%q members=%d", buildID, len(members))
		}
	})
}

// TestResilienceZeroAndOversizedManifests verifies zero-length and oversized metadata
// and artifact size boundaries fail closed with zero overwrites and zero temp leaks.
func TestResilienceZeroAndOversizedManifests(t *testing.T) {
	const ver = "1.0.6"
	goodArchive := buildValidReleaseTarGz(t, ver, []byte("new-bin"))

	t.Run("version_endpoint_bounds", func(t *testing.T) {
		exactBody := `{"cli":"1.0.6"}` + strings.Repeat(" ", MaxVersionBytes-len(`{"cli":"1.0.6"}`))
		if len(exactBody) != MaxVersionBytes {
			t.Fatalf("exactBody len=%d, want %d", len(exactBody), MaxVersionBytes)
		}

		cases := []struct {
			name    string
			body    string
			wantErr error
		}{
			{name: "zero_length", body: "", wantErr: release.ErrInvalidVersion},
			{name: "whitespace_only", body: "   \n\t ", wantErr: release.ErrInvalidVersion},
			{name: "invalid_json", body: `{"cli":`, wantErr: release.ErrInvalidVersion},
			{name: "trailing_garbage", body: `{"cli":"1.0.6"} {}`, wantErr: release.ErrInvalidVersion},
			{name: "oversized_plus_one", body: strings.Repeat(" ", MaxVersionBytes+1), wantErr: ErrBinaryTooLarge},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				withAllowUnserved(t)
				f := newTestFixture(t)
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write([]byte(tc.body))
				}))
				t.Cleanup(srv.Close)

				_, err := Run(context.Background(), Options{
					BaseURL:        srv.URL,
					ExePath:        f.exePath,
					CurrentVersion: "1.0.3",
					GOOS:           "linux",
					GOARCH:         "amd64",
					HTTPClient:     srv.Client(),
				})
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("case %s: got err=%v, want %v", tc.name, err, tc.wantErr)
				}
				assertOrigExeIntact(t, f.exePath, f.origBytes)
				assertNoTempArtifacts(t, f.installDir)
			})
		}

		t.Run("exact_max_version_bytes_accepted", func(t *testing.T) {
			got, err := parseVersionResponse([]byte(exactBody))
			if err != nil || got != "1.0.6" {
				t.Fatalf("exact %d-byte version response: got=(%q, %v), want (\"1.0.6\", nil)", MaxVersionBytes, got, err)
			}
		})
	})

	t.Run("manifest_and_sig_zero_and_oversized", func(t *testing.T) {
		paths := []string{
			"/cli/" + ver + "/release.json",
			"/cli/" + ver + "/release.json.sig",
			"/cli/" + ver + "/binaries.json",
			"/cli/" + ver + "/binaries.json.sig",
		}
		for _, p := range paths {
			t.Run("zero_"+strings.TrimPrefix(p, "/"), func(t *testing.T) {
				f := newTestFixture(t)
				withEphemeralVerify(t, f.priv, f.trustKey)
				baseSrv, downloads := f.makeReleaseServer(t, ver, goodArchive, goodArchive)
				baseHandler := baseSrv.Config.Handler
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == p {
						w.WriteHeader(http.StatusOK)
						return
					}
					baseHandler.ServeHTTP(w, r)
				}))
				t.Cleanup(srv.Close)

				_, err := Run(context.Background(), Options{
					BaseURL:        srv.URL,
					ExePath:        f.exePath,
					CurrentVersion: "1.0.3",
					GOOS:           "linux",
					GOARCH:         "amd64",
					TrustKeys:      []release.TrustKey{f.trustKey},
					HTTPClient:     srv.Client(),
				})
				if err == nil {
					t.Fatalf("expected error on zero-length %s", p)
				}
				if downloads.Load() != 0 {
					t.Fatalf("expected 0 binary downloads on zero-length %s, got %d", p, downloads.Load())
				}
				assertOrigExeIntact(t, f.exePath, f.origBytes)
				assertNoTempArtifacts(t, f.installDir)
			})

			t.Run("oversized_"+strings.TrimPrefix(p, "/"), func(t *testing.T) {
				f := newTestFixture(t)
				withEphemeralVerify(t, f.priv, f.trustKey)
				baseSrv, downloads := f.makeReleaseServer(t, ver, goodArchive, goodArchive)
				baseHandler := baseSrv.Config.Handler
				oversized := bytes.Repeat([]byte("A"), release.MaxManifestBytes+1)
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == p {
						_, _ = w.Write(oversized)
						return
					}
					baseHandler.ServeHTTP(w, r)
				}))
				t.Cleanup(srv.Close)

				_, err := Run(context.Background(), Options{
					BaseURL:        srv.URL,
					ExePath:        f.exePath,
					CurrentVersion: "1.0.3",
					GOOS:           "linux",
					GOARCH:         "amd64",
					TrustKeys:      []release.TrustKey{f.trustKey},
					HTTPClient:     srv.Client(),
				})
				if !errors.Is(err, ErrBinaryTooLarge) {
					t.Fatalf("expected ErrBinaryTooLarge on oversized %s, got %v", p, err)
				}
				if downloads.Load() != 0 {
					t.Fatalf("expected 0 binary downloads on oversized %s, got %d", p, downloads.Load())
				}
				assertOrigExeIntact(t, f.exePath, f.origBytes)
				assertNoTempArtifacts(t, f.installDir)
			})
		}
	})

	t.Run("signed_artifact_size_zero_or_over_cap", func(t *testing.T) {
		for _, badSize := range []int64{0, -1, MaxBinaryBytes + 1} {
			f := newTestFixture(t)
			withEphemeralVerify(t, f.priv, f.trustKey)

			nowTS := time.Now().UTC().Format(time.RFC3339)
			amdxSHA := strings.Repeat("a", 64)
			ipcSHA := strings.Repeat("b", 64)
			relRaw, _ := json.Marshal(map[string]any{
				"alg":           release.SigAlgRS256,
				"files":         map[string]string{"amdx.py": amdxSHA, "ipc_proxy.py": ipcSHA},
				"ipc_proxy_sha": ipcSHA,
				"issued_at":     nowTS,
				"key_id":        f.trustKey.KeyID,
				"version":       ver,
			})
			relSig := f.sign(t, release.ReleaseSigDomain, relRaw)
			relSum := sha256.Sum256(relRaw)
			artRoute := release.ExpectedURLPath(ver, "linux-x64")
			binRaw, _ := json.Marshal(map[string]any{
				"alg": release.SigAlgRS256,
				"binaries": map[string]release.BinaryArtifact{
					"linux-x64": {
						SHA256:  strings.Repeat("c", 64),
						Size:    badSize,
						URLPath: artRoute,
					},
				},
				"issued_at":               nowTS,
				"key_id":                  f.trustKey.KeyID,
				"release_manifest_sha256": hex.EncodeToString(relSum[:]),
				"version":                 ver,
			})
			binSig := f.sign(t, release.BinariesSigDomain, binRaw)

			var downloads atomic.Int32
			prefix := "/cli/" + ver
			mux := http.NewServeMux()
			mux.HandleFunc(VersionPath, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"cli":"` + ver + `"}`))
			})
			mux.HandleFunc(prefix+"/release.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relRaw) })
			mux.HandleFunc(prefix+"/release.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(relSig) })
			mux.HandleFunc(prefix+"/binaries.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binRaw) })
			mux.HandleFunc(prefix+"/binaries.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binSig) })
			mux.HandleFunc(artRoute, func(w http.ResponseWriter, r *http.Request) {
				downloads.Add(1)
				_, _ = w.Write(goodArchive)
			})
			srv := httptest.NewTLSServer(mux)
			t.Cleanup(srv.Close)

			_, err := Run(context.Background(), Options{
				BaseURL:        srv.URL,
				ExePath:        f.exePath,
				CurrentVersion: "1.0.3",
				GOOS:           "linux",
				GOARCH:         "amd64",
				TrustKeys:      []release.TrustKey{f.trustKey},
				HTTPClient:     srv.Client(),
			})
			if !errors.Is(err, ErrBinaryTooLarge) {
				t.Fatalf("badSize=%d: expected ErrBinaryTooLarge, got %v", badSize, err)
			}
			if downloads.Load() != 0 {
				t.Fatalf("badSize=%d: expected 0 archive downloads, got %d", badSize, downloads.Load())
			}
			assertOrigExeIntact(t, f.exePath, f.origBytes)
		}
	})
}

// TestResilienceUnsafeTargetPath verifies missing or directory target paths return ErrUnsafePath
// cleanly with zero network traffic.
func TestResilienceUnsafeTargetPath(t *testing.T) {
	t.Run("directory_as_exe_path", func(t *testing.T) {
		withAllowUnserved(t)
		dirTarget := filepath.Join(t.TempDir(), "a4sx-dir")
		if err := os.Mkdir(dirTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		t.Cleanup(srv.Close)

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        dirTarget,
			CurrentVersion: "1.0.3",
			GOOS:           "linux",
			GOARCH:         "amd64",
			HTTPClient:     srv.Client(),
		})
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for directory exe path, got %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP requests, got %d", hits.Load())
		}
	})

	t.Run("missing_exe_path", func(t *testing.T) {
		withAllowUnserved(t)
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
		}))
		t.Cleanup(srv.Close)

		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        missing,
			CurrentVersion: "1.0.3",
			GOOS:           "linux",
			GOARCH:         "amd64",
			HTTPClient:     srv.Client(),
		})
		if !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for missing exe path, got %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 HTTP requests, got %d", hits.Load())
		}
	})
}
