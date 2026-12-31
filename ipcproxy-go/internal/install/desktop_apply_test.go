package install

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

type testZipEntry struct {
	name string
	data []byte
	mode os.FileMode
}

func buildTestZipBytes(t *testing.T, entries []testZipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip CreateHeader(%q): %v", e.name, err)
		}
		if len(e.data) > 0 {
			if _, err := w.Write(e.data); err != nil {
				t.Fatalf("zip Write(%q): %v", e.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip Close: %v", err)
	}
	return buf.Bytes()
}

type testTarEntry struct {
	name     string
	typeflag byte
	mode     int64
	linkname string
	data     []byte
}

func buildTestTarGzBytes(t *testing.T, entries []testTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Linkname: e.linkname,
			Format:   tar.FormatPAX,
		}
		if tf == tar.TypeReg || tf == tar.TypeRegA {
			hdr.Size = int64(len(e.data))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%q): %v", e.name, err)
		}
		if (tf == tar.TypeReg || tf == tar.TypeRegA) && len(e.data) > 0 {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatalf("tar Write(%q): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

func makeValidWindowsDesktopZip(t *testing.T, tag string) []byte {
	t.Helper()
	return buildTestZipBytes(t, []testZipEntry{
		{name: "a4sx-mesh.exe", data: []byte("mesh-" + tag), mode: 0o755},
		{name: "a4sx.exe", data: []byte("cli-" + tag), mode: 0o755},
		{name: "a4sx-ipc-proxy.exe", data: []byte("proxy-" + tag), mode: 0o755},
		{name: "NOTICE", data: []byte("notice-" + tag), mode: 0o644},
	})
}

func makeValidDarwinAppTarGz(t *testing.T, tag string, extra ...testTarEntry) []byte {
	t.Helper()
	entries := []testTarEntry{
		{name: DefaultMacAppDirName + "/", typeflag: tar.TypeDir, mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/", typeflag: tar.TypeDir, mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/MacOS/", typeflag: tar.TypeDir, mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/Info.plist", data: []byte("<plist>" + tag + "</plist>"), mode: 0o644},
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx-mesh", data: []byte("mac-mesh-" + tag), mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx", data: []byte("mac-cli-" + tag), mode: 0o755},
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx-ipc-proxy", data: []byte("mac-proxy-" + tag), mode: 0o755},
	}
	entries = append(entries, extra...)
	return buildTestTarGzBytes(t, entries)
}

func makeValidLinuxDesktopTarGz(t *testing.T, tag string) []byte {
	t.Helper()
	return buildTestTarGzBytes(t, []testTarEntry{
		{name: "a4sx-mesh", data: []byte("linux-mesh-" + tag), mode: 0o755},
		{name: "a4sx", data: []byte("linux-cli-" + tag), mode: 0o755},
		{name: "a4sx-ipc-proxy", data: []byte("linux-proxy-" + tag), mode: 0o755},
	})
}

func writeTempArchive(t *testing.T, name string, raw []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("writeTempArchive: %v", err)
	}
	return p
}

func TestDesktopV2UpdateCheckAndDownloadAllPlatforms(t *testing.T) {
	f := newDesktopTestFixture(t)
	f.withEphemeralDesktopVerify(t)

	winZip := makeValidWindowsDesktopZip(t, "0.1.3-beta")
	macTar := makeValidDarwinAppTarGz(t, "0.1.3-beta")
	linX64 := makeValidLinuxDesktopTarGz(t, "0.1.3-beta-x64")
	linArm64 := makeValidLinuxDesktopTarGz(t, "0.1.3-beta-arm64")

	ts := f.startServer(t, desktopServerConfig{
		version:       "0.862.0",
		schemaVersion: release.DesktopSchemaVersionV2,
		appVersion:    "0.1.3-beta",
		artifacts: map[string][]byte{
			release.DesktopKeyWindowsX64AppZip:     winZip,
			release.DesktopKeyMacOSUniversalAppTar: macTar,
			DesktopKeyLinuxX64AppTar:               linX64,
			DesktopKeyLinuxArm64AppTar:             linArm64,
		},
	})

	cases := []struct {
		name        string
		goos        string
		goarch      string
		wantKey     string
		wantPayload []byte
	}{
		{"windows_x64", "windows", "amd64", release.DesktopKeyWindowsX64AppZip, winZip},
		{"darwin_universal", "darwin", "arm64", release.DesktopKeyMacOSUniversalAppTar, macTar},
		{"linux_x64", "linux", "amd64", DesktopKeyLinuxX64AppTar, linX64},
		{"linux_arm64", "linux", "arm64", DesktopKeyLinuxArm64AppTar, linArm64},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			destDir := filepath.Join(t.TempDir(), "stage")
			res, err := CheckAndDownloadDesktopV2(context.Background(), DesktopUpdateOptions{
				BaseURL:             ts.srv.URL,
				AllowedHosts:        []string{ts.host},
				InstalledAppVersion: "0.1.2-beta",
				GOOS:                tc.goos,
				GOARCH:              tc.goarch,
				DestDir:             destDir,
				TrustKeys:           []release.TrustKey{f.trustKey},
				HTTPClient:          ts.srv.Client(),
				Now:                 f.now,
			})
			if err != nil {
				t.Fatalf("CheckAndDownloadDesktopV2(%s) failed: %v", tc.name, err)
			}
			if res.AppVersion != "0.1.3-beta" || res.Version != "0.862.0" || res.ArtifactKey != tc.wantKey {
				t.Fatalf("unexpected v2 result: %+v", res)
			}
			got, err := os.ReadFile(res.StagedPath)
			if err != nil {
				t.Fatalf("read staged archive: %v", err)
			}
			if !bytes.Equal(got, tc.wantPayload) {
				t.Fatalf("staged payload mismatch for %s", tc.name)
			}
		})
	}
}

func TestDesktopV2FailClosedRefusals(t *testing.T) {
	f := newDesktopTestFixture(t)
	f.withEphemeralDesktopVerify(t)

	payload := makeValidWindowsDesktopZip(t, "0.1.3-beta")
	tampered := append([]byte(nil), payload...)
	tampered[0] ^= 0xff

	cases := []struct {
		name          string
		installedApp  string
		cfg           desktopServerConfig
		wantErr       error
		wantDownloads int32
	}{
		{
			name:         "v1_manifest_refused",
			installedApp: "0.1.2-beta",
			cfg: desktopServerConfig{
				version:       "0.862.0",
				schemaVersion: release.DesktopSchemaVersion,
				artifacts:     map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
			},
			wantErr:       release.ErrInvalidManifest,
			wantDownloads: 0,
		},
		{
			name:         "equal_app_version_refused",
			installedApp: "0.1.3-beta",
			cfg: desktopServerConfig{
				version:       "0.862.0",
				schemaVersion: release.DesktopSchemaVersionV2,
				appVersion:    "0.1.3-beta",
				artifacts:     map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
			},
			wantErr:       release.ErrAlreadyCurrent,
			wantDownloads: 0,
		},
		{
			name:         "equal_app_version_ignoring_build_meta_refused",
			installedApp: "0.1.3-beta+local.1",
			cfg: desktopServerConfig{
				version:       "0.862.0",
				schemaVersion: release.DesktopSchemaVersionV2,
				appVersion:    "0.1.3-beta+ci.99",
				artifacts:     map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
			},
			wantErr:       release.ErrAlreadyCurrent,
			wantDownloads: 0,
		},
		{
			name:         "downgrade_app_version_refused",
			installedApp: "0.1.3",
			cfg: desktopServerConfig{
				version:       "0.862.0",
				schemaVersion: release.DesktopSchemaVersionV2,
				appVersion:    "0.1.3-beta",
				artifacts:     map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
			},
			wantErr:       release.ErrDowngrade,
			wantDownloads: 0,
		},
		{
			name:         "bad_rs256_sig_refused",
			installedApp: "0.1.2-beta",
			cfg: desktopServerConfig{
				version:       "0.862.0",
				schemaVersion: release.DesktopSchemaVersionV2,
				appVersion:    "0.1.3-beta",
				artifacts:     map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
				badDesktopSig: true,
			},
			wantErr:       release.ErrBadSignature,
			wantDownloads: 0,
		},
		{
			name:         "release_manifest_sha256_mismatch_refused",
			installedApp: "0.1.2-beta",
			cfg: desktopServerConfig{
				version:          "0.862.0",
				schemaVersion:    release.DesktopSchemaVersionV2,
				appVersion:       "0.1.3-beta",
				artifacts:        map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
				wrongReleaseHash: true,
			},
			wantErr:       release.ErrManifestHashMismatch,
			wantDownloads: 0,
		},
		{
			name:         "sha256_mismatch_refused",
			installedApp: "0.1.2-beta",
			cfg: desktopServerConfig{
				version:        "0.862.0",
				schemaVersion:  release.DesktopSchemaVersionV2,
				appVersion:     "0.1.3-beta",
				artifacts:      map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
				servedOverride: map[string][]byte{release.DesktopKeyWindowsX64AppZip: tampered},
			},
			wantErr:       release.ErrArtifactMismatch,
			wantDownloads: 1,
		},
		{
			name:         "size_mismatch_refused",
			installedApp: "0.1.2-beta",
			cfg: desktopServerConfig{
				version:        "0.862.0",
				schemaVersion:  release.DesktopSchemaVersionV2,
				appVersion:     "0.1.3-beta",
				artifacts:      map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
				servedOverride: map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload[:len(payload)-4]},
			},
			wantErr:       release.ErrArtifactMismatch,
			wantDownloads: 1,
		},
		{
			name:         "cross_origin_redirect_refused",
			installedApp: "0.1.2-beta",
			cfg: desktopServerConfig{
				version:             "0.862.0",
				schemaVersion:       release.DesktopSchemaVersionV2,
				appVersion:          "0.1.3-beta",
				artifacts:           map[string][]byte{release.DesktopKeyWindowsX64AppZip: payload},
				redirectArtifactKey: release.DesktopKeyWindowsX64AppZip,
			},
			wantErr:       ErrDesktopRedirectRefused,
			wantDownloads: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := f.startServer(t, tc.cfg)
			destDir := filepath.Join(t.TempDir(), "stage")
			applyCalled := false
			_, err := CheckAndDownloadDesktopV2(context.Background(), DesktopUpdateOptions{
				BaseURL:             ts.srv.URL,
				AllowedHosts:        []string{ts.host},
				InstalledAppVersion: tc.installedApp,
				GOOS:                "windows",
				GOARCH:              "amd64",
				DestDir:             destDir,
				TrustKeys:           []release.TrustKey{f.trustKey},
				HTTPClient:          ts.srv.Client(),
				Now:                 f.now,
				ApplyFunc: func(_ context.Context, _ *DesktopUpdateResult) error {
					applyCalled = true
					return nil
				},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: want error %v, got %v", tc.name, tc.wantErr, err)
			}
			if applyCalled {
				t.Fatalf("%s: ApplyFunc must never run on failure", tc.name)
			}
			if got := ts.downloadsByKey[release.DesktopKeyWindowsX64AppZip].Load(); got != tc.wantDownloads {
				t.Fatalf("%s: download count = %d, want %d", tc.name, got, tc.wantDownloads)
			}
		})
	}
}

func TestDesktopV2EndToEndMockHTTPSDownloadAndAtomicApply(t *testing.T) {
	f := newDesktopTestFixture(t)
	f.withEphemeralDesktopVerify(t)

	root := t.TempDir()
	var (
		artKey     string
		artPayload []byte
		targetPath string
		checkFile  string
		wantNew    string
		wantLaunch string
	)

	switch runtime.GOOS {
	case "windows":
		artKey = release.DesktopKeyWindowsX64AppZip
		artPayload = makeValidWindowsDesktopZip(t, "0.1.3-beta")
		targetPath = filepath.Join(root, "native")
		if err := os.MkdirAll(targetPath, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe"} {
			if err := os.WriteFile(filepath.Join(targetPath, name), []byte("old-0.1.2"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		checkFile = filepath.Join(targetPath, "a4sx-mesh.exe")
		wantNew = "mesh-0.1.3-beta"
		wantLaunch = checkFile
	case "darwin":
		artKey = release.DesktopKeyMacOSUniversalAppTar
		artPayload = makeValidDarwinAppTarGz(t, "0.1.3-beta")
		targetPath = filepath.Join(root, DefaultMacAppDirName)
		if err := os.MkdirAll(filepath.Join(targetPath, "Contents", "MacOS"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetPath, "Contents", "MacOS", "a4sx-mesh"), []byte("old-0.1.2"), 0o755); err != nil {
			t.Fatal(err)
		}
		checkFile = filepath.Join(targetPath, "Contents", "MacOS", "a4sx-mesh")
		wantNew = "mac-mesh-0.1.3-beta"
		wantLaunch = checkFile
	case "linux":
		artKey = DesktopKeyLinuxX64AppTar
		if runtime.GOARCH == "arm64" {
			artKey = DesktopKeyLinuxArm64AppTar
		}
		artPayload = makeValidLinuxDesktopTarGz(t, "0.1.3-beta")
		targetPath = filepath.Join(root, "a4sx-mesh")
		if err := os.WriteFile(targetPath, []byte("old-0.1.2"), 0o755); err != nil {
			t.Fatal(err)
		}
		checkFile = targetPath
		wantNew = "linux-mesh-0.1.3-beta"
		wantLaunch = targetPath
	default:
		t.Skipf("unsupported test OS %s", runtime.GOOS)
	}

	ts := f.startServer(t, desktopServerConfig{
		version:       "0.862.0",
		schemaVersion: release.DesktopSchemaVersionV2,
		appVersion:    "0.1.3-beta",
		artifacts:     map[string][]byte{artKey: artPayload},
	})

	stageDir := filepath.Join(root, "dl-stage")
	res, err := CheckDownloadAndApplyDesktopV2(context.Background(), DesktopV2UpdateAndApplyOptions{
		Update: DesktopUpdateOptions{
			BaseURL:             ts.srv.URL,
			AllowedHosts:        []string{ts.host},
			InstalledAppVersion: "0.1.2-beta",
			DestDir:             stageDir,
			TrustKeys:           []release.TrustKey{f.trustKey},
			HTTPClient:          ts.srv.Client(),
			Now:                 f.now,
		},
		Apply: DesktopApplyOptions{
			TargetPath: targetPath,
		},
	})
	if err != nil {
		t.Fatalf("CheckDownloadAndApplyDesktopV2 failed: %v", err)
	}
	if res.Download == nil || res.Applied == nil || !res.Download.Applied {
		t.Fatalf("expected completed download + apply result, got %+v", res)
	}
	if res.Download.AppVersion != "0.1.3-beta" {
		t.Fatalf("AppVersion = %q, want 0.1.3-beta", res.Download.AppVersion)
	}
	if res.Applied.RelaunchPath != wantLaunch {
		t.Fatalf("RelaunchPath = %q, want %q", res.Applied.RelaunchPath, wantLaunch)
	}
	got, err := os.ReadFile(checkFile)
	if err != nil {
		t.Fatalf("read applied binary: %v", err)
	}
	if string(got) != wantNew {
		t.Fatalf("applied binary content = %q, want %q", string(got), wantNew)
	}
}

func TestExtractDesktopZipSafeNegativeSecurityCases(t *testing.T) {
	cases := []struct {
		name    string
		entries []testZipEntry
	}{
		{"zip_slip_dotdot", []testZipEntry{{name: "../evil.exe", data: []byte("x")}}},
		{"zip_slip_nested", []testZipEntry{{name: "sub/../../evil.exe", data: []byte("x")}}},
		{"zip_abs_posix", []testZipEntry{{name: "/etc/evil", data: []byte("x")}}},
		{"zip_drive_letter", []testZipEntry{{name: "C:/Windows/evil.exe", data: []byte("x")}}},
		{"zip_backslash", []testZipEntry{{name: `sub\evil.exe`, data: []byte("x")}}},
		{"zip_symlink_refused", []testZipEntry{{name: "link", data: []byte("a4sx.exe"), mode: os.ModeSymlink | 0o777}}},
		{"zip_fifo_refused", []testZipEntry{{name: "pipe", data: nil, mode: os.ModeNamedPipe | 0o600}}},
		{"zip_setuid_refused", []testZipEntry{{name: "suid.exe", data: []byte("x"), mode: os.ModeSetuid | 0o755}}},
		{"zip_case_collision", []testZipEntry{{name: "a4sx.exe", data: []byte("a")}, {name: "A4SX.EXE", data: []byte("b")}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			zipPath := writeTempArchive(t, tc.name+".zip", buildTestZipBytes(t, tc.entries))
			stageDir := filepath.Join(t.TempDir(), "stage")
			if err := os.MkdirAll(stageDir, 0o700); err != nil {
				t.Fatal(err)
			}
			_, err := ExtractDesktopZipSafe(zipPath, stageDir, DesktopExtractOptions{})
			if !errors.Is(err, ErrDesktopArchiveUnsafe) {
				t.Fatalf("%s: expected ErrDesktopArchiveUnsafe, got %v", tc.name, err)
			}
			ents, _ := os.ReadDir(stageDir)
			if len(ents) != 0 {
				t.Fatalf("%s: stageDir must be wiped on failure, found %d entries", tc.name, len(ents))
			}
		})
	}

	t.Run("zip_size_cap", func(t *testing.T) {
		zipPath := writeTempArchive(t, "big.zip", buildTestZipBytes(t, []testZipEntry{
			{name: "a4sx-mesh.exe", data: bytes.Repeat([]byte("A"), 2048)},
		}))
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := ExtractDesktopZipSafe(zipPath, stageDir, DesktopExtractOptions{MaxBytes: 1024})
		if !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("expected ErrDesktopArchiveUnsafe on size cap, got %v", err)
		}
	})

	t.Run("zip_file_count_cap", func(t *testing.T) {
		zipPath := writeTempArchive(t, "many.zip", buildTestZipBytes(t, []testZipEntry{
			{name: "f1", data: []byte("1")},
			{name: "f2", data: []byte("2")},
			{name: "f3", data: []byte("3")},
		}))
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := ExtractDesktopZipSafe(zipPath, stageDir, DesktopExtractOptions{MaxFiles: 2})
		if !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("expected ErrDesktopArchiveUnsafe on file cap, got %v", err)
		}
	})
}

func TestExtractDesktopTarGzSafeNegativeSecurityCases(t *testing.T) {
	cases := []struct {
		name    string
		opts    DesktopExtractOptions
		entries []testTarEntry
	}{
		{
			name:    "tar_slip_dotdot",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "../evil", data: []byte("x")}},
		},
		{
			name:    "tar_abs_path",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "/tmp/evil", data: []byte("x")}},
		},
		{
			name:    "tar_drive_letter",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "C:/evil", data: []byte("x")}},
		},
		{
			name:    "tar_backslash",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: `sub\evil`, data: []byte("x")}},
		},
		{
			name:    "tar_hardlink_refused",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "hl", typeflag: tar.TypeLink, linkname: "a4sx-mesh"}},
		},
		{
			name:    "tar_fifo_refused",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "myfifo", typeflag: tar.TypeFifo}},
		},
		{
			name:    "tar_char_device_refused",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "tty0", typeflag: tar.TypeChar}},
		},
		{
			name:    "tar_setuid_refused",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "suid", mode: 0o4755, data: []byte("x")}},
		},
		{
			name:    "tar_symlink_refused_when_disabled",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: false},
			entries: []testTarEntry{{name: "link", typeflag: tar.TypeSymlink, linkname: "a4sx-mesh"}},
		},
		{
			name:    "tar_symlink_escape_root",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "sub/escape", typeflag: tar.TypeSymlink, linkname: "../../outside"}},
		},
		{
			name:    "tar_symlink_abs_target",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "abs", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}},
		},
		{
			name: "macos_symlink_escape_bundle",
			opts: DesktopExtractOptions{AllowIntraRootSymlinks: true, SymlinkRootPrefix: DefaultMacAppDirName},
			entries: []testTarEntry{
				{name: DefaultMacAppDirName + "/Contents/escape", typeflag: tar.TypeSymlink, linkname: "../../NOTICE"},
			},
		},
		{
			name: "macos_symlink_to_bundle_root_refused",
			opts: DesktopExtractOptions{AllowIntraRootSymlinks: true, SymlinkRootPrefix: DefaultMacAppDirName},
			entries: []testTarEntry{
				{name: DefaultMacAppDirName + "/Contents/escape", typeflag: tar.TypeSymlink, linkname: ".."},
			},
		},
		{
			name: "macos_symlink_outside_bundle_prefix_refused",
			opts: DesktopExtractOptions{AllowIntraRootSymlinks: true, SymlinkRootPrefix: DefaultMacAppDirName},
			entries: []testTarEntry{
				{name: "top-link", typeflag: tar.TypeSymlink, linkname: DefaultMacAppDirName + "/Contents/Info.plist"},
			},
		},
		{
			name:    "tar_case_collision",
			opts:    DesktopExtractOptions{AllowIntraRootSymlinks: true},
			entries: []testTarEntry{{name: "a4sx-mesh", data: []byte("1")}, {name: "A4SX-MESH", data: []byte("2")}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tarPath := writeTempArchive(t, tc.name+".tar.gz", buildTestTarGzBytes(t, tc.entries))
			stageDir := filepath.Join(t.TempDir(), "stage")
			if err := os.MkdirAll(stageDir, 0o700); err != nil {
				t.Fatal(err)
			}
			_, err := ExtractDesktopTarGzSafe(tarPath, stageDir, tc.opts)
			if !errors.Is(err, ErrDesktopArchiveUnsafe) {
				t.Fatalf("%s: expected ErrDesktopArchiveUnsafe, got %v", tc.name, err)
			}
			ents, _ := os.ReadDir(stageDir)
			if len(ents) != 0 {
				t.Fatalf("%s: stageDir must be wiped on failure, found %d entries", tc.name, len(ents))
			}
		})
	}

	t.Run("tar_size_and_file_caps", func(t *testing.T) {
		tarPath := writeTempArchive(t, "cap.tar.gz", buildTestTarGzBytes(t, []testTarEntry{
			{name: "a", data: bytes.Repeat([]byte("X"), 2048)},
		}))
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ExtractDesktopTarGzSafe(tarPath, stageDir, DesktopExtractOptions{MaxBytes: 1024}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("expected ErrDesktopArchiveUnsafe on tar size cap, got %v", err)
		}
		tarMany := writeTempArchive(t, "many.tar.gz", buildTestTarGzBytes(t, []testTarEntry{
			{name: "f1", data: []byte("1")},
			{name: "f2", data: []byte("2")},
			{name: "f3", data: []byte("3")},
		}))
		if _, err := ExtractDesktopTarGzSafe(tarMany, stageDir, DesktopExtractOptions{MaxFiles: 2}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("expected ErrDesktopArchiveUnsafe on tar file cap, got %v", err)
		}
	})
}

func TestValidateDesktopSymlinkTargetIntraBundleAndChains(t *testing.T) {
	seen := map[string]bool{}
	canon, resolved, err := validateDesktopSymlinkTarget(
		DefaultMacAppDirName+"/Contents/Frameworks/Foo.framework/Current",
		"Versions/A",
		DefaultMacAppDirName,
		seen,
	)
	if err != nil {
		t.Fatalf("valid intra-bundle symlink rejected: %v", err)
	}
	if canon != "Versions/A" || resolved != DefaultMacAppDirName+"/Contents/Frameworks/Foo.framework/Versions/A" {
		t.Fatalf("unexpected symlink target (%q, %q)", canon, resolved)
	}

	// Chained symlink traversal (CVE-2025-4517 style) must fail closed.
	seen[DefaultMacAppDirName+"/Contents/a/l"] = true
	if _, _, err := validateDesktopSymlinkTarget(
		DefaultMacAppDirName+"/Contents/a/m",
		"l/../Resources",
		DefaultMacAppDirName,
		seen,
	); !errors.Is(err, ErrDesktopArchiveUnsafe) {
		t.Fatalf("chained symlink expected ErrDesktopArchiveUnsafe, got %v", err)
	}
}

func TestApplyDesktopWindowsZipHappyPathAndRollback(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "native")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe"} {
		if err := os.WriteFile(filepath.Join(targetDir, name), []byte("old-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	zipBytes := makeValidWindowsDesktopZip(t, "0.1.3-beta")
	zipPath := writeTempArchive(t, "win.zip", zipBytes)

	// Missing required binary fails closed before touching targetDir.
	badZipBytes := buildTestZipBytes(t, []testZipEntry{
		{name: "a4sx-mesh.exe", data: []byte("only-one")},
	})
	badZip := writeTempArchive(t, "missing.zip", badZipBytes)
	if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    badZip,
		ExpectedSHA256: desktopSHA256HexBytes(badZipBytes),
		ExpectedSize:   int64(len(badZipBytes)),
	}, targetDir); !errors.Is(err, ErrDesktopBundleInvalid) {
		t.Fatalf("missing exe: expected ErrDesktopBundleInvalid, got %v", err)
	}

	// Simulated mid-swap failure on the 2nd staged->dst rename must roll back the 1st swapped file cleanly.
	origRename := desktopRenameFunc
	t.Cleanup(func() { desktopRenameFunc = origRename })
	stageRenames := 0
	desktopRenameFunc = func(oldpath, newpath string) error {
		if strings.Contains(oldpath, ".a4sx-desktop-stage-") {
			stageRenames++
			if stageRenames == 2 {
				return errors.New("simulated_mid_swap_io_error")
			}
		}
		return origRename(oldpath, newpath)
	}

	_, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    zipPath,
		ExpectedSHA256: desktopSHA256HexBytes(zipBytes),
		ExpectedSize:   int64(len(zipBytes)),
	}, targetDir)
	if !errors.Is(err, ErrDesktopSwapFailed) {
		t.Fatalf("expected ErrDesktopSwapFailed on simulated mid-swap error, got %v", err)
	}
	for _, name := range []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe"} {
		got, rerr := os.ReadFile(filepath.Join(targetDir, name))
		if rerr != nil {
			t.Fatalf("rollback missing %s: %v", name, rerr)
		}
		if string(got) != "old-"+name {
			t.Fatalf("rollback failed for %s: got %q, want %q", name, string(got), "old-"+name)
		}
	}
	ents, _ := os.ReadDir(targetDir)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".old.") {
			t.Fatalf("leftover backup after rollback: %s", e.Name())
		}
	}

	// Restore rename and verify happy path swap + relaunch path.
	desktopRenameFunc = origRename
	res, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    zipPath,
		ExpectedSHA256: desktopSHA256HexBytes(zipBytes),
		ExpectedSize:   int64(len(zipBytes)),
	}, targetDir)
	if err != nil {
		t.Fatalf("applyDesktopWindowsZipCore happy path failed: %v", err)
	}
	if res.RelaunchPath != filepath.Join(targetDir, "a4sx-mesh.exe") {
		t.Fatalf("unexpected RelaunchPath: %q", res.RelaunchPath)
	}
	got, err := os.ReadFile(filepath.Join(targetDir, "a4sx-mesh.exe"))
	if err != nil || string(got) != "mesh-0.1.3-beta" {
		t.Fatalf("unexpected updated a4sx-mesh.exe: (%q, %v)", string(got), err)
	}
	if err := CleanupDesktopOldFiles(targetDir); err != nil {
		t.Fatalf("CleanupDesktopOldFiles: %v", err)
	}
}

func TestApplyDesktopDarwinBundleHappyPathIntraSymlinkAndRollback(t *testing.T) {
	root := t.TempDir()
	appPath := filepath.Join(root, DefaultMacAppDirName)
	if err := os.MkdirAll(filepath.Join(appPath, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appPath, "Contents", "Info.plist"), []byte("<plist>0.1.2</plist>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appPath, "Contents", "MacOS", "a4sx-mesh"), []byte("old-mac-0.1.2"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Verify ResolveMacAppBundleFromExec extracts the bundle root from Contents/MacOS/<exe>.
	gotApp, err := ResolveMacAppBundleFromExec(filepath.Join(appPath, "Contents", "MacOS", "a4sx-mesh"))
	if err != nil || gotApp != appPath {
		t.Fatalf("ResolveMacAppBundleFromExec = (%q, %v), want %q", gotApp, err, appPath)
	}
	if _, err := ResolveMacAppBundleFromExec(filepath.Join(root, "plain-bin")); !errors.Is(err, ErrDesktopBundleInvalid) {
		t.Fatalf("non-bundle exec expected ErrDesktopBundleInvalid, got %v", err)
	}

	var extras []testTarEntry
	if runtime.GOOS != "windows" {
		extras = []testTarEntry{
			{name: DefaultMacAppDirName + "/Contents/Resources/", typeflag: tar.TypeDir, mode: 0o755},
			{name: DefaultMacAppDirName + "/Contents/Resources/real.txt", data: []byte("hello"), mode: 0o644},
			{name: DefaultMacAppDirName + "/Contents/Resources/alias.txt", typeflag: tar.TypeSymlink, linkname: "real.txt"},
		}
	}
	tarBytes := makeValidDarwinAppTarGz(t, "0.1.3-beta", extras...)
	tarPath := writeTempArchive(t, "macos.app.tar.gz", tarBytes)

	// Missing Info.plist fails closed without touching existing bundle.
	badTarBytes := buildTestTarGzBytes(t, []testTarEntry{
		{name: DefaultMacAppDirName + "/Contents/MacOS/a4sx-mesh", data: []byte("x"), mode: 0o755},
	})
	badTar := writeTempArchive(t, "bad-mac.tar.gz", badTarBytes)
	if _, err := applyDesktopDarwinBundleCore(DesktopApplyOptions{
		ArchivePath:    badTar,
		ExpectedSHA256: desktopSHA256HexBytes(badTarBytes),
		ExpectedSize:   int64(len(badTarBytes)),
	}, appPath); !errors.Is(err, ErrDesktopBundleInvalid) {
		t.Fatalf("missing Info.plist expected ErrDesktopBundleInvalid, got %v", err)
	}

	// Simulated rename-aside fallback failure moving staged bundle into appPath must roll back oldApp -> appPath.
	origSwap := desktopDarwinSwapFunc
	origRename := desktopRenameFunc
	t.Cleanup(func() {
		desktopDarwinSwapFunc = origSwap
		desktopRenameFunc = origRename
	})
	desktopDarwinSwapFunc = func(_, _ string) error {
		return syscall.EINVAL
	}
	desktopRenameFunc = func(oldpath, newpath string) error {
		if strings.Contains(oldpath, ".a4sx-desktop-stage-") && newpath == appPath {
			return errors.New("simulated_darwin_swap_error")
		}
		return origRename(oldpath, newpath)
	}
	if _, err := applyDesktopDarwinBundleCore(DesktopApplyOptions{
		ArchivePath:    tarPath,
		ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
		ExpectedSize:   int64(len(tarBytes)),
	}, appPath); !errors.Is(err, ErrDesktopSwapFailed) {
		t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
	}
	gotOld, err := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", "a4sx-mesh"))
	if err != nil || string(gotOld) != "old-mac-0.1.2" {
		t.Fatalf("macOS bundle rollback failed: (%q, %v)", string(gotOld), err)
	}

	// Happy path swap (uses real RENAME_SWAP on Darwin, rename-aside fallback elsewhere) + cleanup.
	desktopDarwinSwapFunc = origSwap
	desktopRenameFunc = origRename
	res, err := applyDesktopDarwinBundleCore(DesktopApplyOptions{
		ArchivePath:    tarPath,
		ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
		ExpectedSize:   int64(len(tarBytes)),
	}, appPath)
	if err != nil {
		t.Fatalf("applyDesktopDarwinBundleCore failed: %v", err)
	}
	wantRelaunch := filepath.Join(appPath, "Contents", "MacOS", DefaultMacExecutable)
	if res.RelaunchPath != wantRelaunch {
		t.Fatalf("RelaunchPath = %q, want %q", res.RelaunchPath, wantRelaunch)
	}
	gotNew, err := os.ReadFile(wantRelaunch)
	if err != nil || string(gotNew) != "mac-mesh-0.1.3-beta" {
		t.Fatalf("updated mac binary = (%q, %v)", string(gotNew), err)
	}
	parentEnts, _ := os.ReadDir(root)
	for _, e := range parentEnts {
		if strings.Contains(e.Name(), ".old.") || strings.Contains(e.Name(), ".a4sx-desktop-stage-") {
			t.Fatalf("leftover dir after macOS swap: %s", e.Name())
		}
	}
}

func TestApplyDesktopLinuxTarGzHappyPathAndRollback(t *testing.T) {
	tarBytes := makeValidLinuxDesktopTarGz(t, "0.1.3-beta")
	tarPath := writeTempArchive(t, "linux.tar.gz", tarBytes)

	t.Run("binary_target_swap_and_rollback", func(t *testing.T) {
		root := t.TempDir()
		binPath := filepath.Join(root, "a4sx-mesh")
		cliPath := filepath.Join(root, "a4sx")
		if err := os.WriteFile(binPath, []byte("old-linux-mesh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cliPath, []byte("old-linux-cli"), 0o755); err != nil {
			t.Fatal(err)
		}

		origRename := desktopRenameFunc
		t.Cleanup(func() { desktopRenameFunc = origRename })
		stageRenames := 0
		desktopRenameFunc = func(oldpath, newpath string) error {
			if strings.Contains(oldpath, ".a4sx-desktop-stage-") {
				stageRenames++
				if stageRenames == 2 {
					return errors.New("simulated_linux_swap_error")
				}
			}
			return origRename(oldpath, newpath)
		}
		if _, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		}, binPath); !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
		}
		if got, err := os.ReadFile(binPath); err != nil || string(got) != "old-linux-mesh" {
			t.Fatalf("rollback failed for binPath: (%q, %v)", string(got), err)
		}
		if got, err := os.ReadFile(cliPath); err != nil || string(got) != "old-linux-cli" {
			t.Fatalf("rollback failed for cliPath: (%q, %v)", string(got), err)
		}

		desktopRenameFunc = origRename
		res, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		}, binPath)
		if err != nil {
			t.Fatalf("applyDesktopLinuxTarGzCore binary swap failed: %v", err)
		}
		if res.RelaunchPath != binPath {
			t.Fatalf("RelaunchPath = %q, want %q", res.RelaunchPath, binPath)
		}
		if got, err := os.ReadFile(binPath); err != nil || string(got) != "linux-mesh-0.1.3-beta" {
			t.Fatalf("updated linux binary = (%q, %v)", string(got), err)
		}
	})

	t.Run("dir_target_swap_and_rollback", func(t *testing.T) {
		root := t.TempDir()
		dirTarget := filepath.Join(root, "desktop")
		if err := os.MkdirAll(dirTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirTarget, "a4sx-mesh"), []byte("old-dir-mesh"), 0o755); err != nil {
			t.Fatal(err)
		}

		origRename := desktopRenameFunc
		t.Cleanup(func() { desktopRenameFunc = origRename })
		desktopRenameFunc = func(oldpath, newpath string) error {
			if strings.Contains(oldpath, ".a4sx-desktop-stage-") && newpath == dirTarget {
				return errors.New("simulated_linux_dir_swap_error")
			}
			return origRename(oldpath, newpath)
		}
		if _, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		}, dirTarget); !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(dirTarget, "a4sx-mesh")); err != nil || string(got) != "old-dir-mesh" {
			t.Fatalf("dir rollback failed: (%q, %v)", string(got), err)
		}

		desktopRenameFunc = origRename
		res, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		}, dirTarget)
		if err != nil {
			t.Fatalf("dir swap failed: %v", err)
		}
		if res.RelaunchPath != filepath.Join(dirTarget, "a4sx-mesh") {
			t.Fatalf("unexpected dir RelaunchPath: %q", res.RelaunchPath)
		}
		if got, err := os.ReadFile(res.RelaunchPath); err != nil || string(got) != "linux-mesh-0.1.3-beta" {
			t.Fatalf("updated dir binary = (%q, %v)", string(got), err)
		}
	})
}

func TestDesktopArchiveR2SecurityBlockers(t *testing.T) {
	t.Run("trailing_dot_space_and_windows_reserved_names", func(t *testing.T) {
		badNames := []string{
			"foo.",
			"foo ",
			"sub./file.txt",
			"sub /file.txt",
			"CON",
			"prn.txt",
			"AUX",
			"nul.exe",
			"COM1",
			"com9.log",
			"LPT1",
			"lpt9.dat",
			"CONIN$",
			"conout$.txt",
			"sub/NUL.bin",
			"CON .txt",
			"prn   .log",
			"sub/AUX .exe",
		}
		for _, name := range badNames {
			zipPath := writeTempArchive(t, "bad.zip", buildTestZipBytes(t, []testZipEntry{{name: name, data: []byte("x")}}))
			stageDir := filepath.Join(t.TempDir(), "stage")
			if err := os.MkdirAll(stageDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := ExtractDesktopZipSafe(zipPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
				t.Fatalf("zip %q: expected ErrDesktopArchiveUnsafe, got %v", name, err)
			}

			tarPath := writeTempArchive(t, "bad.tar.gz", buildTestTarGzBytes(t, []testTarEntry{{name: name, data: []byte("x")}}))
			if _, err := ExtractDesktopTarGzSafe(tarPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
				t.Fatalf("tar %q: expected ErrDesktopArchiveUnsafe, got %v", name, err)
			}
		}
	})

	t.Run("zip_external_attrs_symlink_without_unix_creator_version", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		hdr := &zip.FileHeader{
			Name:           "sneaky-link",
			Method:         zip.Deflate,
			CreatorVersion: 0, // MS-DOS creator causes f.Mode() to omit Unix symlink bit
			ExternalAttrs:  (0o120777 << 16),
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("../outside"))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		zipPath := writeTempArchive(t, "sneaky.zip", buf.Bytes())
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ExtractDesktopZipSafe(zipPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("expected ErrDesktopArchiveUnsafe for raw ExternalAttrs symlink, got %v", err)
		}
	})

	t.Run("implicit_parent_dir_vs_file_conflict", func(t *testing.T) {
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		zipPath := writeTempArchive(t, "conflict.zip", buildTestZipBytes(t, []testZipEntry{
			{name: "sub/a.txt", data: []byte("1")},
			{name: "SUB", data: []byte("2")},
		}))
		if _, err := ExtractDesktopZipSafe(zipPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("zip dir/file conflict expected ErrDesktopArchiveUnsafe, got %v", err)
		}
		tarPath := writeTempArchive(t, "conflict.tar.gz", buildTestTarGzBytes(t, []testTarEntry{
			{name: "sub/a.txt", data: []byte("1")},
			{name: "SUB", data: []byte("2")},
		}))
		if _, err := ExtractDesktopTarGzSafe(tarPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("tar dir/file conflict expected ErrDesktopArchiveUnsafe, got %v", err)
		}
	})

	t.Run("recursive_directory_symlink_loops_refused", func(t *testing.T) {
		cases := []struct {
			entry  string
			link   string
			prefix string
		}{
			{DefaultMacAppDirName + "/Contents/a/self-dir", ".", DefaultMacAppDirName},
			{DefaultMacAppDirName + "/Contents/a/b/loop", "..", DefaultMacAppDirName},
			{DefaultMacAppDirName + "/Contents/a/self", "self", DefaultMacAppDirName},
			{DefaultMacAppDirName + "/Contents/a/Self", "self", DefaultMacAppDirName},
			{"a/b/loop", "..", ""},
			{"a/self", "self", ""},
		}
		for _, tc := range cases {
			if _, _, err := validateDesktopSymlinkTarget(tc.entry, tc.link, tc.prefix, map[string]bool{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
				t.Fatalf("loop (%q -> %q): expected ErrDesktopArchiveUnsafe, got %v", tc.entry, tc.link, err)
			}
		}
	})

	t.Run("case_insensitive_apfs_symlink_chain_refused", func(t *testing.T) {
		seen := map[string]bool{
			strings.ToLower(DefaultMacAppDirName + "/Contents/Link"): true,
		}
		if _, _, err := validateDesktopSymlinkTarget(
			DefaultMacAppDirName+"/Contents/Other",
			"link/Real",
			DefaultMacAppDirName,
			seen,
		); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("case-insensitive symlink chain expected ErrDesktopArchiveUnsafe, got %v", err)
		}
		if err := checkNoSymlinkAncestor(DefaultMacAppDirName+"/Contents/link/child.txt", seen); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("case-insensitive symlink ancestor expected ErrDesktopArchiveUnsafe, got %v", err)
		}

		if runtime.GOOS != "windows" {
			tarPath := writeTempArchive(t, "apfs-chain.tar.gz", buildTestTarGzBytes(t, []testTarEntry{
				{name: DefaultMacAppDirName + "/Contents/Link", typeflag: tar.TypeSymlink, linkname: "Frameworks/Real"},
				{name: DefaultMacAppDirName + "/Contents/Other", typeflag: tar.TypeSymlink, linkname: "link"},
			}))
			stageDir := filepath.Join(t.TempDir(), "stage")
			if err := os.MkdirAll(stageDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := ExtractDesktopTarGzSafe(tarPath, stageDir, DesktopExtractOptions{
				AllowIntraRootSymlinks: true,
				SymlinkRootPrefix:      DefaultMacAppDirName,
			}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
				t.Fatalf("APFS case-insensitive tar symlink chain expected ErrDesktopArchiveUnsafe, got %v", err)
			}
		}
	})

	t.Run("windows_targz_unconditionally_refuses_symlinks", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("Windows-only unconditional tar.gz symlink refusal test")
		}
		tarPath := writeTempArchive(t, "win-sym.tar.gz", buildTestTarGzBytes(t, []testTarEntry{
			{name: DefaultMacAppDirName + "/Contents/Resources/real.txt", data: []byte("ok")},
			{name: DefaultMacAppDirName + "/Contents/Resources/alias.txt", typeflag: tar.TypeSymlink, linkname: "real.txt"},
		}))
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ExtractDesktopTarGzSafe(tarPath, stageDir, DesktopExtractOptions{
			AllowIntraRootSymlinks: true,
			SymlinkRootPrefix:      DefaultMacAppDirName,
		}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("Windows tar.gz must refuse all symlinks unconditionally, got %v", err)
		}
	})

	t.Run("gzip_multistream_and_uncompressed_header_bomb_and_dot_entry_dos", func(t *testing.T) {
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}

		// 1. Concatenated multi-member gzip stream must be refused.
		part1 := buildTestTarGzBytes(t, []testTarEntry{{name: "a4sx-mesh", data: []byte("ok")}})
		part2 := buildTestTarGzBytes(t, []testTarEntry{{name: "evil", data: []byte("bad")}})
		multiPath := writeTempArchive(t, "multi.tar.gz", append(append([]byte(nil), part1...), part2...))
		if _, err := ExtractDesktopTarGzSafe(multiPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("multistream gzip expected ErrDesktopArchiveUnsafe, got %v", err)
		}

		// 2. PAX metadata / uncompressed stream bomb exceeding MaxBytes despite tiny file payload.
		var bombBuf bytes.Buffer
		gzw := gzip.NewWriter(&bombBuf)
		tw := tar.NewWriter(gzw)
		paxRec := map[string]string{"comment": strings.Repeat("Z", 8192)}
		if err := tw.WriteHeader(&tar.Header{
			Name:       "tiny",
			Typeflag:   tar.TypeReg,
			Mode:       0o644,
			Size:       1,
			Format:     tar.FormatPAX,
			PAXRecords: paxRec,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		_ = tw.Close()
		_ = gzw.Close()
		bombPath := writeTempArchive(t, "pax-bomb.tar.gz", bombBuf.Bytes())
		if _, err := ExtractDesktopTarGzSafe(bombPath, stageDir, DesktopExtractOptions{MaxBytes: 4096}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("PAX uncompressed bomb expected ErrDesktopArchiveUnsafe, got %v", err)
		}

		// 3. Millions-of-"."-entries CPU DoS: skipped "." entries MUST count toward MaxFiles.
		dotTarEntries := []testTarEntry{
			{name: ".", typeflag: tar.TypeDir},
			{name: "./", typeflag: tar.TypeDir},
			{name: ".", typeflag: tar.TypeDir},
			{name: "real.txt", data: []byte("ok")},
		}
		dotTarPath := writeTempArchive(t, "dots.tar.gz", buildTestTarGzBytes(t, dotTarEntries))
		if _, err := ExtractDesktopTarGzSafe(dotTarPath, stageDir, DesktopExtractOptions{MaxFiles: 3}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("dot-entry tar DoS expected ErrDesktopArchiveUnsafe, got %v", err)
		}

		dotZipPath := writeTempArchive(t, "dots.zip", buildTestZipBytes(t, []testZipEntry{
			{name: "./", mode: os.ModeDir | 0o755},
			{name: "./", mode: os.ModeDir | 0o755},
			{name: "./", mode: os.ModeDir | 0o755},
			{name: "real.txt", data: []byte("ok")},
		}))
		if _, err := ExtractDesktopZipSafe(dotZipPath, stageDir, DesktopExtractOptions{MaxFiles: 3}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("dot-entry zip DoS expected ErrDesktopArchiveUnsafe, got %v", err)
		}
	})
}

func TestApplyDesktopLinuxMovedOldRollbackPreservesOriginalFileAndDir(t *testing.T) {
	tarBytes := buildTestTarGzBytes(t, []testTarEntry{
		{name: "a4sx", data: []byte("new-cli"), mode: 0o755},
		{name: "a4sx-ipc-proxy", data: []byte("new-proxy"), mode: 0o755},
		{name: "a4sx-mesh", data: []byte("new-mesh"), mode: 0o755},
		{name: "extra-dir/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "extra-dir/new.txt", data: []byte("new-dir-content"), mode: 0o644},
	})
	tarPath := writeTempArchive(t, "linux-rollback-r2.tar.gz", tarBytes)

	// Subtest 1: fail rename(staged, dst) on pre-existing regular file a4sx-ipc-proxy
	// (on Windows this takes the movedOld=true branch; on Linux it takes hardlink backup).
	t.Run("fail_on_existing_regular_file", func(t *testing.T) {
		root := t.TempDir()
		meshPath := filepath.Join(root, "a4sx-mesh")
		cliPath := filepath.Join(root, "a4sx")
		proxyPath := filepath.Join(root, "a4sx-ipc-proxy")
		if err := os.WriteFile(meshPath, []byte("orig-mesh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cliPath, []byte("orig-cli"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(proxyPath, []byte("orig-proxy-must-survive"), 0o755); err != nil {
			t.Fatal(err)
		}

		origRename := desktopRenameFunc
		t.Cleanup(func() { desktopRenameFunc = origRename })
		desktopRenameFunc = func(oldpath, newpath string) error {
			if strings.Contains(oldpath, ".a4sx-desktop-stage-") && newpath == proxyPath {
				return errors.New("simulated_proxy_rename_failure")
			}
			return origRename(oldpath, newpath)
		}

		_, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		}, meshPath)
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
		}
		for p, want := range map[string]string{
			meshPath:  "orig-mesh",
			cliPath:   "orig-cli",
			proxyPath: "orig-proxy-must-survive",
		} {
			got, rerr := os.ReadFile(p)
			if rerr != nil || string(got) != want {
				t.Fatalf("rollback corrupted %s: got (%q, %v), want %q", filepath.Base(p), string(got), rerr, want)
			}
		}
	})

	// Subtest 2: fail rename(staged, dst) on pre-existing DIRECTORY extra-dir (this triggers
	// movedOld=true && replaced=false on BOTH Linux AND Windows!). Original extra-dir/keep.txt
	// MUST be restored intact — NEVER deleted by rollback!
	t.Run("fail_on_existing_dir_moved_old_not_deleted", func(t *testing.T) {
		root := t.TempDir()
		meshPath := filepath.Join(root, "a4sx-mesh")
		cliPath := filepath.Join(root, "a4sx")
		proxyPath := filepath.Join(root, "a4sx-ipc-proxy")
		extraDir := filepath.Join(root, "extra-dir")
		keepFile := filepath.Join(extraDir, "keep.txt")
		if err := os.WriteFile(meshPath, []byte("orig-mesh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cliPath, []byte("orig-cli"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(proxyPath, []byte("orig-proxy"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(extraDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keepFile, []byte("precious-original-dir-data"), 0o644); err != nil {
			t.Fatal(err)
		}

		origRename := desktopRenameFunc
		t.Cleanup(func() { desktopRenameFunc = origRename })
		desktopRenameFunc = func(oldpath, newpath string) error {
			if strings.Contains(oldpath, ".a4sx-desktop-stage-") && newpath == extraDir {
				return errors.New("simulated_dir_rename_failure")
			}
			return origRename(oldpath, newpath)
		}

		_, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		}, meshPath)
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
		}
		gotKeep, rerr := os.ReadFile(keepFile)
		if rerr != nil || string(gotKeep) != "precious-original-dir-data" {
			t.Fatalf("movedOld rollback lost extra-dir/keep.txt: got (%q, %v)", string(gotKeep), rerr)
		}
		if got, rerr := os.ReadFile(proxyPath); rerr != nil || string(got) != "orig-proxy" {
			t.Fatalf("rollback failed for proxyPath: (%q, %v)", string(got), rerr)
		}
		if got, rerr := os.ReadFile(meshPath); rerr != nil || string(got) != "orig-mesh" {
			t.Fatalf("rollback failed for meshPath: (%q, %v)", string(got), rerr)
		}
	})

	// Subtest 3: verify rollback errors are surfaced alongside the primary swap error.
	t.Run("rollback_error_surfaced", func(t *testing.T) {
		root := t.TempDir()
		meshPath := filepath.Join(root, "a4sx-mesh")
		extraDir := filepath.Join(root, "extra-dir")
		if err := os.WriteFile(meshPath, []byte("orig-mesh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(extraDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(extraDir, "keep.txt"), []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}

		origRename := desktopRenameFunc
		t.Cleanup(func() { desktopRenameFunc = origRename })
		desktopRenameFunc = func(oldpath, newpath string) error {
			if strings.Contains(oldpath, ".a4sx-desktop-stage-") && newpath == extraDir {
				return errors.New("primary_swap_err")
			}
			if strings.Contains(oldpath, ".old.") && newpath == extraDir {
				return errors.New("rb_restore_err")
			}
			return origRename(oldpath, newpath)
		}

		_, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
			ArchivePath:    tarPath,
			ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
			ExpectedSize:   int64(len(tarBytes)),
		}, meshPath)
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("expected ErrDesktopSwapFailed, got %v", err)
		}
		if !strings.Contains(err.Error(), "primary_swap_err") || !strings.Contains(err.Error(), "rb_restore_err") {
			t.Fatalf("expected both primary and rollback errors surfaced, got %v", err)
		}
	})
}

func TestApplyDesktopUpdateRequiredDigestAndMismatch(t *testing.T) {
	root := t.TempDir()
	var (
		archiveBytes []byte
		archiveName  string
		targetPath   string
	)
	switch runtime.GOOS {
	case "windows":
		archiveBytes = makeValidWindowsDesktopZip(t, "0.1.3-beta")
		archiveName = "win.zip"
		targetPath = filepath.Join(root, "native")
		if err := os.MkdirAll(targetPath, 0o700); err != nil {
			t.Fatal(err)
		}
	case "darwin":
		archiveBytes = makeValidDarwinAppTarGz(t, "0.1.3-beta")
		archiveName = "mac.app.tar.gz"
		targetPath = filepath.Join(root, DefaultMacAppDirName)
	case "linux":
		archiveBytes = makeValidLinuxDesktopTarGz(t, "0.1.3-beta")
		archiveName = "linux.tar.gz"
		targetPath = filepath.Join(root, "a4sx-mesh")
	default:
		t.Skipf("unsupported test OS %s", runtime.GOOS)
	}

	archivePath := writeTempArchive(t, archiveName, archiveBytes)
	validHash := desktopSHA256HexBytes(archiveBytes)
	validSize := int64(len(archiveBytes))
	wrongHash := desktopSHA256HexBytes([]byte("different-payload"))

	cases := []struct {
		name    string
		sha256  string
		size    int64
		wantErr error
	}{
		{"empty_sha256", "", validSize, ErrDesktopDigestRequired},
		{"uppercase_sha256", strings.ToUpper(validHash), validSize, ErrDesktopDigestRequired},
		{"short_sha256", validHash[:63], validSize, ErrDesktopDigestRequired},
		{"non_hex_sha256", strings.Repeat("g", 64), validSize, ErrDesktopDigestRequired},
		{"whitespace_sha256", " " + validHash[:63], validSize, ErrDesktopDigestRequired},
		{"zero_size", validHash, 0, ErrDesktopDigestRequired},
		{"negative_size", validHash, -1, ErrDesktopDigestRequired},
		{"size_too_small", validHash, validSize - 1, release.ErrArtifactMismatch},
		{"size_too_large", validHash, validSize + 1, release.ErrArtifactMismatch},
		{"sha256_mismatch", wrongHash, validSize, release.ErrArtifactMismatch},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ApplyDesktopUpdate(DesktopApplyOptions{
				ArchivePath:    archivePath,
				TargetPath:     targetPath,
				ExpectedSHA256: tc.sha256,
				ExpectedSize:   tc.size,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ApplyDesktopUpdate(%s): want %v, got %v", tc.name, tc.wantErr, err)
			}
		})
	}

	// Verify all three per-OS apply cores also fail closed when digest/size is missing or mismatched.
	winZip := makeValidWindowsDesktopZip(t, "0.1.3-beta")
	winPath := writeTempArchive(t, "core-win.zip", winZip)
	macTar := makeValidDarwinAppTarGz(t, "0.1.3-beta")
	macPath := writeTempArchive(t, "core-mac.tar.gz", macTar)
	linTar := makeValidLinuxDesktopTarGz(t, "0.1.3-beta")
	linPath := writeTempArchive(t, "core-lin.tar.gz", linTar)

	if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{ArchivePath: winPath}, filepath.Join(root, "w")); !errors.Is(err, ErrDesktopDigestRequired) {
		t.Fatalf("windows core missing digest: want ErrDesktopDigestRequired, got %v", err)
	}
	if _, err := applyDesktopDarwinBundleCore(DesktopApplyOptions{ArchivePath: macPath}, filepath.Join(root, DefaultMacAppDirName)); !errors.Is(err, ErrDesktopDigestRequired) {
		t.Fatalf("darwin core missing digest: want ErrDesktopDigestRequired, got %v", err)
	}
	if _, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{ArchivePath: linPath}, filepath.Join(root, "l-bin")); !errors.Is(err, ErrDesktopDigestRequired) {
		t.Fatalf("linux core missing digest: want ErrDesktopDigestRequired, got %v", err)
	}
	if _, err := applyDesktopWindowsZipCore(DesktopApplyOptions{
		ArchivePath:    winPath,
		ExpectedSHA256: wrongHash,
		ExpectedSize:   int64(len(winZip)),
	}, filepath.Join(root, "w")); !errors.Is(err, release.ErrArtifactMismatch) {
		t.Fatalf("windows core hash mismatch: want ErrArtifactMismatch, got %v", err)
	}
	if _, err := applyDesktopDarwinBundleCore(DesktopApplyOptions{
		ArchivePath:    macPath,
		ExpectedSHA256: desktopSHA256HexBytes(macTar),
		ExpectedSize:   int64(len(macTar)) + 1,
	}, filepath.Join(root, DefaultMacAppDirName)); !errors.Is(err, release.ErrArtifactMismatch) {
		t.Fatalf("darwin core size mismatch: want ErrArtifactMismatch, got %v", err)
	}
	if _, err := applyDesktopLinuxTarGzCore(DesktopApplyOptions{
		ArchivePath:    linPath,
		ExpectedSHA256: wrongHash,
		ExpectedSize:   int64(len(linTar)),
	}, filepath.Join(root, "l-bin")); !errors.Is(err, release.ErrArtifactMismatch) {
		t.Fatalf("linux core hash mismatch: want ErrArtifactMismatch, got %v", err)
	}
}

func TestDesktopArchiveDotRegularFileAndReaderExtraction(t *testing.T) {
	t.Run("tar_regular_file_named_dot_rejected", func(t *testing.T) {
		tarPath := writeTempArchive(t, "dot-reg.tar.gz", buildTestTarGzBytes(t, []testTarEntry{
			{name: ".", typeflag: tar.TypeReg, data: []byte("sneaky")},
			{name: "ok.txt", typeflag: tar.TypeReg, data: []byte("ok")},
		}))
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ExtractDesktopTarGzSafe(tarPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("tar regular file '.': want ErrDesktopArchiveUnsafe, got %v", err)
		}
		if _, err := validateDesktopArchivePath("./", false); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("validateDesktopArchivePath('./', false): want ErrDesktopArchiveUnsafe, got %v", err)
		}
	})

	t.Run("zip_regular_file_named_dot_rejected", func(t *testing.T) {
		zipPath := writeTempArchive(t, "dot-reg.zip", buildTestZipBytes(t, []testZipEntry{
			{name: ".", data: []byte("sneaky"), mode: 0o644},
			{name: "ok.txt", data: []byte("ok"), mode: 0o644},
		}))
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ExtractDesktopZipSafe(zipPath, stageDir, DesktopExtractOptions{}); !errors.Is(err, ErrDesktopArchiveUnsafe) {
			t.Fatalf("zip regular file '.': want ErrDesktopArchiveUnsafe, got %v", err)
		}
	})

	t.Run("extract_from_reader_helpers", func(t *testing.T) {
		zipRaw := makeValidWindowsDesktopZip(t, "reader")
		zipStage := filepath.Join(t.TempDir(), "zip-stage")
		if err := os.MkdirAll(zipStage, 0o700); err != nil {
			t.Fatal(err)
		}
		files, err := ExtractDesktopZipSafeFromReader(bytes.NewReader(zipRaw), int64(len(zipRaw)), zipStage, DesktopExtractOptions{})
		if err != nil || len(files) == 0 {
			t.Fatalf("ExtractDesktopZipSafeFromReader failed: (%v, %v)", files, err)
		}

		tarRaw := makeValidLinuxDesktopTarGz(t, "reader")
		tarStage := filepath.Join(t.TempDir(), "tar-stage")
		if err := os.MkdirAll(tarStage, 0o700); err != nil {
			t.Fatal(err)
		}
		files, err = ExtractDesktopTarGzSafeFromReader(bytes.NewReader(tarRaw), tarStage, DesktopExtractOptions{})
		if err != nil || len(files) == 0 {
			t.Fatalf("ExtractDesktopTarGzSafeFromReader failed: (%v, %v)", files, err)
		}
	})

	t.Run("symlink_archive_path_refused", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink archive test")
		}
		tarRaw := makeValidLinuxDesktopTarGz(t, "sym")
		realArchive := writeTempArchive(t, "real.tar.gz", tarRaw)
		linkArchive := filepath.Join(t.TempDir(), "link.tar.gz")
		if err := os.Symlink(realArchive, linkArchive); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		stageDir := filepath.Join(t.TempDir(), "stage")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := ExtractDesktopTarGzSafe(linkArchive, stageDir, DesktopExtractOptions{
			ExpectedSHA256: desktopSHA256HexBytes(tarRaw),
			ExpectedSize:   int64(len(tarRaw)),
			RequireDigest:  true,
		}); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("symlink archive path: want ErrUnsafePath, got %v", err)
		}
	})
}

func makeExistingDarwinBundle(t *testing.T, appPath, tag string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(appPath, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appPath, "Contents", "Info.plist"), []byte("<plist>"+tag+"</plist>"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{DefaultMacExecutable, "a4sx", "a4sx-ipc-proxy"} {
		if err := os.WriteFile(filepath.Join(appPath, "Contents", "MacOS", bin), []byte("old-"+bin+"-"+tag), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// fakeAtomicSwapDirs simulates RENAME_SWAP on non-Darwin hosts for deterministic unit tests.
func fakeAtomicSwapDirs(a, b string) error {
	tmp := b + ".swap-tmp"
	if err := os.Rename(b, tmp); err != nil {
		return err
	}
	if err := os.Rename(a, b); err != nil {
		_ = os.Rename(tmp, b)
		return err
	}
	if err := os.Rename(tmp, a); err != nil {
		_ = os.Rename(b, a)
		_ = os.Rename(tmp, b)
		return err
	}
	return nil
}

func TestApplyDesktopDarwinAtomicSwapSeams(t *testing.T) {
	tarBytes := makeValidDarwinAppTarGz(t, "0.2.0-beta")
	tarPath := writeTempArchive(t, "macos-atomic.app.tar.gz", tarBytes)
	baseOpts := DesktopApplyOptions{
		ArchivePath:    tarPath,
		ExpectedSHA256: desktopSHA256HexBytes(tarBytes),
		ExpectedSize:   int64(len(tarBytes)),
	}

	t.Run("atomic_swap_verifies_before_removing_old_app", func(t *testing.T) {
		root := t.TempDir()
		appPath := filepath.Join(root, DefaultMacAppDirName)
		makeExistingDarwinBundle(t, appPath, "0.1.0")

		origSwap := desktopDarwinSwapFunc
		origVerify := desktopDarwinVerifyBundleFunc
		origRemove := desktopRemoveStageDirFunc
		origRename := desktopRenameFunc
		t.Cleanup(func() {
			desktopDarwinSwapFunc = origSwap
			desktopDarwinVerifyBundleFunc = origVerify
			desktopRemoveStageDirFunc = origRemove
			desktopRenameFunc = origRename
		})

		swapCalls := 0
		renameCalls := 0
		removedBeforeVerify := false
		removedAfterVerify := false
		verifiedOldPresentInStage := false
		var capturedStagedBundle string

		desktopRenameFunc = func(oldpath, newpath string) error {
			renameCalls++
			return origRename(oldpath, newpath)
		}
		desktopDarwinSwapFunc = func(stagedApp, currentApp string) error {
			swapCalls++
			capturedStagedBundle = stagedApp
			return fakeAtomicSwapDirs(stagedApp, currentApp)
		}
		desktopRemoveStageDirFunc = func(path string) error {
			if !verifiedOldPresentInStage {
				removedBeforeVerify = true
			} else {
				removedAfterVerify = true
			}
			return origRemove(path)
		}
		desktopDarwinVerifyBundleFunc = func(bundlePath, expectedSHA string) error {
			// Old app MUST still sit at capturedStagedBundle during post-swap verification.
			oldMesh, err := os.ReadFile(filepath.Join(capturedStagedBundle, "Contents", "MacOS", DefaultMacExecutable))
			if err != nil {
				t.Errorf("old app missing from staging dir during verification: %v", err)
			} else if string(oldMesh) != "old-a4sx-mesh-0.1.0" {
				t.Errorf("staging dir old app content = %q, want old-a4sx-mesh-0.1.0", string(oldMesh))
			} else {
				verifiedOldPresentInStage = true
			}
			return origVerify(bundlePath, expectedSHA)
		}

		res, err := applyDesktopDarwinBundleCore(baseOpts, appPath)
		if err != nil {
			t.Fatalf("applyDesktopDarwinBundleCore failed: %v", err)
		}
		if swapCalls != 1 {
			t.Fatalf("swapCalls = %d, want 1", swapCalls)
		}
		if renameCalls != 0 {
			t.Fatalf("renameCalls = %d, want 0 (no rename-aside fallback expected)", renameCalls)
		}
		if !verifiedOldPresentInStage || removedBeforeVerify || !removedAfterVerify {
			t.Fatalf("invalid verify/remove order: verifiedOld=%v removedBefore=%v removedAfter=%v",
				verifiedOldPresentInStage, removedBeforeVerify, removedAfterVerify)
		}
		gotNew, err := os.ReadFile(res.RelaunchPath)
		if err != nil || string(gotNew) != "mac-mesh-0.2.0-beta" {
			t.Fatalf("new app binary = (%q, %v), want mac-mesh-0.2.0-beta", string(gotNew), err)
		}
		ents, _ := os.ReadDir(root)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".a4sx-desktop-stage-") || strings.Contains(e.Name(), ".old.") {
				t.Fatalf("unexpected leftover after verified swap: %s", e.Name())
			}
		}
	})

	t.Run("fallback_on_unsupported_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"exdev", syscall.EXDEV},
			{"einval", syscall.EINVAL},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				appPath := filepath.Join(root, DefaultMacAppDirName)
				makeExistingDarwinBundle(t, appPath, "0.1.0")

				origSwap := desktopDarwinSwapFunc
				origRename := desktopRenameFunc
				t.Cleanup(func() {
					desktopDarwinSwapFunc = origSwap
					desktopRenameFunc = origRename
				})
				renameCalls := 0
				desktopDarwinSwapFunc = func(_, _ string) error { return tc.err }
				desktopRenameFunc = func(oldpath, newpath string) error {
					renameCalls++
					return origRename(oldpath, newpath)
				}

				res, err := applyDesktopDarwinBundleCore(baseOpts, appPath)
				if err != nil {
					t.Fatalf("fallback on %s failed: %v", tc.name, err)
				}
				if renameCalls != 2 {
					t.Fatalf("renameCalls = %d, want 2 (rename-aside fallback)", renameCalls)
				}
				gotNew, err := os.ReadFile(res.RelaunchPath)
				if err != nil || string(gotNew) != "mac-mesh-0.2.0-beta" {
					t.Fatalf("updated binary = (%q, %v)", string(gotNew), err)
				}
			})
		}
	})

	t.Run("non_fallback_error_fails_cleanly_without_fallback", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"eacces", syscall.EACCES},
			{"enoent", syscall.ENOENT},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				appPath := filepath.Join(root, DefaultMacAppDirName)
				makeExistingDarwinBundle(t, appPath, "0.1.0")

				origSwap := desktopDarwinSwapFunc
				origRename := desktopRenameFunc
				t.Cleanup(func() {
					desktopDarwinSwapFunc = origSwap
					desktopRenameFunc = origRename
				})
				renameCalls := 0
				desktopDarwinSwapFunc = func(_, _ string) error { return tc.err }
				desktopRenameFunc = func(oldpath, newpath string) error {
					renameCalls++
					return origRename(oldpath, newpath)
				}

				_, err := applyDesktopDarwinBundleCore(baseOpts, appPath)
				if !errors.Is(err, ErrDesktopSwapFailed) {
					t.Fatalf("%s: want ErrDesktopSwapFailed, got %v", tc.name, err)
				}
				if renameCalls != 0 {
					t.Fatalf("%s: renameCalls = %d, want 0 (must not fall back)", tc.name, renameCalls)
				}
				gotOld, err := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", DefaultMacExecutable))
				if err != nil || string(gotOld) != "old-a4sx-mesh-0.1.0" {
					t.Fatalf("%s: original app modified: (%q, %v)", tc.name, string(gotOld), err)
				}
			})
		}
	})

	t.Run("post_swap_verify_failure_rolls_back_atomically", func(t *testing.T) {
		root := t.TempDir()
		appPath := filepath.Join(root, DefaultMacAppDirName)
		makeExistingDarwinBundle(t, appPath, "0.1.0")

		origSwap := desktopDarwinSwapFunc
		origVerify := desktopDarwinVerifyBundleFunc
		t.Cleanup(func() {
			desktopDarwinSwapFunc = origSwap
			desktopDarwinVerifyBundleFunc = origVerify
		})

		swapCalls := 0
		desktopDarwinSwapFunc = func(stagedApp, currentApp string) error {
			swapCalls++
			return fakeAtomicSwapDirs(stagedApp, currentApp)
		}
		desktopDarwinVerifyBundleFunc = func(bundlePath, _ string) error {
			// Verify the new app really was swapped in before we reject it.
			got, err := os.ReadFile(filepath.Join(bundlePath, "Contents", "MacOS", DefaultMacExecutable))
			if err != nil || string(got) != "mac-mesh-0.2.0-beta" {
				t.Errorf("expected swapped new app during verify, got (%q, %v)", string(got), err)
			}
			return errors.New("simulated_post_swap_verify_failure")
		}

		_, err := applyDesktopDarwinBundleCore(baseOpts, appPath)
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("want ErrDesktopSwapFailed, got %v", err)
		}
		if swapCalls != 2 {
			t.Fatalf("swapCalls = %d, want 2 (forward swap + atomic rollback swap)", swapCalls)
		}
		gotRestored, err := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", DefaultMacExecutable))
		if err != nil || string(gotRestored) != "old-a4sx-mesh-0.1.0" {
			t.Fatalf("rollback did not restore original app: (%q, %v)", string(gotRestored), err)
		}
		ents, _ := os.ReadDir(root)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".a4sx-desktop-stage-") {
				t.Fatalf("stage dir should be cleaned up after successful rollback: %s", e.Name())
			}
		}
	})

	t.Run("post_swap_verify_real_sha256_mismatch_rolls_back", func(t *testing.T) {
		root := t.TempDir()
		appPath := filepath.Join(root, DefaultMacAppDirName)
		makeExistingDarwinBundle(t, appPath, "0.1.0")

		origSwap := desktopDarwinSwapFunc
		t.Cleanup(func() { desktopDarwinSwapFunc = origSwap })

		swapCalls := 0
		desktopDarwinSwapFunc = func(stagedApp, currentApp string) error {
			swapCalls++
			if err := fakeAtomicSwapDirs(stagedApp, currentApp); err != nil {
				return err
			}
			if swapCalls == 1 {
				// Corrupt the swapped-in binary to trigger real SHA-256 verification failure.
				return os.WriteFile(filepath.Join(currentApp, "Contents", "MacOS", DefaultMacExecutable), []byte("corrupted"), 0o755)
			}
			return nil
		}

		_, err := applyDesktopDarwinBundleCore(baseOpts, appPath)
		if !errors.Is(err, ErrDesktopSwapFailed) || !strings.Contains(err.Error(), "post_swap_sha256_mismatch") {
			t.Fatalf("want ErrDesktopSwapFailed(post_swap_sha256_mismatch), got %v", err)
		}
		if swapCalls != 2 {
			t.Fatalf("swapCalls = %d, want 2", swapCalls)
		}
		gotRestored, err := os.ReadFile(filepath.Join(appPath, "Contents", "MacOS", DefaultMacExecutable))
		if err != nil || string(gotRestored) != "old-a4sx-mesh-0.1.0" {
			t.Fatalf("rollback failed to restore original app: (%q, %v)", string(gotRestored), err)
		}
	})

	t.Run("post_swap_verify_rollback_failure_preserves_stage_dir_and_surfaces_both_errors", func(t *testing.T) {
		root := t.TempDir()
		appPath := filepath.Join(root, DefaultMacAppDirName)
		makeExistingDarwinBundle(t, appPath, "0.1.0")

		origSwap := desktopDarwinSwapFunc
		origVerify := desktopDarwinVerifyBundleFunc
		t.Cleanup(func() {
			desktopDarwinSwapFunc = origSwap
			desktopDarwinVerifyBundleFunc = origVerify
		})

		swapCalls := 0
		desktopDarwinSwapFunc = func(stagedApp, currentApp string) error {
			swapCalls++
			if swapCalls == 1 {
				return fakeAtomicSwapDirs(stagedApp, currentApp)
			}
			return errors.New("simulated_rollback_swap_error")
		}
		desktopDarwinVerifyBundleFunc = func(_, _ string) error {
			return errors.New("simulated_verify_error")
		}

		_, err := applyDesktopDarwinBundleCore(baseOpts, appPath)
		if !errors.Is(err, ErrDesktopSwapFailed) {
			t.Fatalf("want ErrDesktopSwapFailed, got %v", err)
		}
		if !strings.Contains(err.Error(), "simulated_verify_error") || !strings.Contains(err.Error(), "simulated_rollback_swap_error") {
			t.Fatalf("expected both verify and rollback errors surfaced, got %v", err)
		}
		ents, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		foundOldInStage := false
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".a4sx-desktop-stage-") {
				oldMesh, rerr := os.ReadFile(filepath.Join(root, e.Name(), DefaultMacAppDirName, "Contents", "MacOS", DefaultMacExecutable))
				if rerr == nil && string(oldMesh) == "old-a4sx-mesh-0.1.0" {
					foundOldInStage = true
				}
			}
		}
		if !foundOldInStage {
			t.Fatalf("expected stage dir holding original old app to be preserved when rollback swap fails")
		}
	})

	t.Run("stop_after_swap_leaves_new_app_and_old_app_in_stage_dir", func(t *testing.T) {
		root := t.TempDir()
		appPath := filepath.Join(root, DefaultMacAppDirName)
		makeExistingDarwinBundle(t, appPath, "0.1.0")

		origSwap := desktopDarwinSwapFunc
		origRemove := desktopRemoveStageDirFunc
		t.Cleanup(func() {
			desktopDarwinSwapFunc = origSwap
			desktopRemoveStageDirFunc = origRemove
		})

		desktopDarwinSwapFunc = fakeAtomicSwapDirs
		// Simulate process stop/crash right after swap (before stageDir removal runs).
		desktopRemoveStageDirFunc = func(_ string) error {
			return errors.New("simulated_stop_before_cleanup")
		}

		res, err := applyDesktopDarwinBundleCore(baseOpts, appPath)
		if err != nil {
			t.Fatalf("non-fatal stage cleanup failure should not fail verified swap: %v", err)
		}
		gotNew, err := os.ReadFile(res.RelaunchPath)
		if err != nil || string(gotNew) != "mac-mesh-0.2.0-beta" {
			t.Fatalf("new app = (%q, %v), want mac-mesh-0.2.0-beta", string(gotNew), err)
		}
		ents, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		var stageDirs []string
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".a4sx-desktop-stage-") {
				stageDirs = append(stageDirs, filepath.Join(root, e.Name()))
			}
		}
		if len(stageDirs) != 1 {
			t.Fatalf("expected 1 leftover stage dir holding old app, found %v", stageDirs)
		}
		oldInStage, err := os.ReadFile(filepath.Join(stageDirs[0], DefaultMacAppDirName, "Contents", "MacOS", DefaultMacExecutable))
		if err != nil || string(oldInStage) != "old-a4sx-mesh-0.1.0" {
			t.Fatalf("old app in stage dir = (%q, %v), want old-a4sx-mesh-0.1.0", string(oldInStage), err)
		}
	})
}
