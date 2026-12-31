package update

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func TestValidateBaseURLTrimsAndRejectsBareQueryOrFragment(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"  https://example.com  ", "https://example.com"},
		{"\thttps://example.com/\n", "https://example.com"},
		{"  https://example.com/prefix///  ", "https://example.com/prefix"},
	}
	for _, tc := range valid {
		u, err := ValidateBaseURL(tc.in, false)
		if err != nil {
			t.Fatalf("ValidateBaseURL(%q) unexpected error: %v", tc.in, err)
		}
		if got := u.String(); got != tc.want {
			t.Fatalf("ValidateBaseURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"https://example.com?",
		"https://example.com/?",
		"https://example.com/?a=1",
		"https://example.com#",
		"https://example.com/#",
		"https://example.com/#frag",
		"https://example.com/?#",
		"https://example.com/#/",
		"  https://example.com/?  ",
		"  https://example.com/#  ",
		"https://user:pass@example.com",
	}
	for _, raw := range invalid {
		if u, err := ValidateBaseURL(raw, false); !errors.Is(err, ErrInvalidBaseURL) {
			t.Fatalf("ValidateBaseURL(%q) = (%v, %v), want ErrInvalidBaseURL", raw, u, err)
		}
	}
}

func TestArchiveSeenSymlinksCaseInsensitive(t *testing.T) {
	const dir = "_a4sx-0.59.193-12345678"
	cases := []struct {
		name    string
		entries []tarEntry
	}{
		{
			name: "uppercase_symlink_parent_lowercase_child",
			entries: []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
				{name: dir, typeflag: tar.TypeDir, mode: 0o755},
				{name: dir + "/L", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: dir + "/l/pwned", typeflag: tar.TypeReg, mode: 0o644, body: []byte("nope")},
			},
		},
		{
			name: "mixed_case_dir_symlink_parent",
			entries: []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
				{name: dir, typeflag: tar.TypeDir, mode: 0o755},
				{name: dir + "/Sub/L", typeflag: tar.TypeSymlink, linkname: "../.."},
				{name: dir + "/sub/l/pwned", typeflag: tar.TypeReg, mode: 0o644, body: []byte("nope")},
			},
		},
		{
			name: "uppercase_symlink_lowercase_target_chain",
			entries: []tarEntry{
				{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
				{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
				{name: dir, typeflag: tar.TypeDir, mode: 0o755},
				{name: dir + "/L", typeflag: tar.TypeSymlink, linkname: ".."},
				{name: dir + "/m", typeflag: tar.TypeSymlink, linkname: "l/../.."},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildTarGz(t, tc.entries)
			if _, _, err := validateAndReadTarGz(raw, "a4sx"); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("validateAndReadTarGz(%s): got %v, want ErrInvalidArchive", tc.name, err)
			}
			members, _, err := validateTarGzStream(bytes.NewReader(raw), "a4sx")
			if !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("validateTarGzStream(%s): got %v, want ErrInvalidArchive", tc.name, err)
			}
			// End-to-end Run check verifying nothing is unpacked into installDir or its parent.
			f := newTestFixture(t)
			withEphemeralVerify(t, f.priv, f.trustKey)
			srv, _ := f.makeReleaseServer(t, "0.59.193", raw, raw)
			_, rerr := Run(context.Background(), Options{
				BaseURL:        srv.URL,
				ExePath:        f.exePath,
				CurrentVersion: "0.59.160",
				GOOS:           "linux",
				GOARCH:         "amd64",
				TrustKeys:      []release.TrustKey{f.trustKey},
				HTTPClient:     srv.Client(),
				SelfCheck:      func(context.Context, string) error { return nil },
			})
			if !errors.Is(rerr, ErrInvalidArchive) {
				t.Fatalf("Run(%s): got %v, want ErrInvalidArchive", tc.name, rerr)
			}
			if _, statErr := os.Stat(filepath.Join(f.installDir, "pwned")); !os.IsNotExist(statErr) {
				t.Fatalf("pwned escaped into installDir")
			}
			if _, statErr := os.Stat(filepath.Join(filepath.Dir(f.installDir), "pwned")); !os.IsNotExist(statErr) {
				t.Fatalf("pwned escaped into parent of installDir")
			}
			_ = members
		})
	}

	// Unpack-path check with a real mixed-case parent symlink/junction in stageDir.
	t.Run("unpack_mixed_case_symlink_parent_refused", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(root, "outside")
		stage := filepath.Join(root, "stage")
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(stage, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(stage, dir, "L")
		if runtime.GOOS == "windows" {
			cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
			if os.Getenv("SystemRoot") == "" {
				cmdExe = `C:\Windows\System32\cmd.exe`
			}
			if out, err := exec.Command(cmdExe, "/c", "mklink", "/J", linkPath, outside).CombinedOutput(); err != nil {
				t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
			}
		} else {
			if err := os.Symlink(outside, linkPath); err != nil {
				t.Fatal(err)
			}
		}
		raw := buildTarGz(t, []tarEntry{
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
			{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("e")},
			{name: dir, typeflag: tar.TypeDir, mode: 0o755},
			{name: dir + "/l/pwned", typeflag: tar.TypeReg, mode: 0o644, body: []byte("nope")},
		})
		members, _, err := validateTarGzStream(bytes.NewReader(raw), "a4sx")
		if err != nil {
			t.Fatalf("validateTarGzStream fixture: %v", err)
		}
		sum := sha256.Sum256(raw)
		uerr := unpackTarGzReaderIntoDir(bytes.NewReader(raw), stage, members, int64(len(raw)), hex.EncodeToString(sum[:]))
		if runtime.GOOS == "windows" {
			if !errors.Is(uerr, ErrInvalidArchive) {
				t.Fatalf("unpackTarGzReaderIntoDir mixed-case junction parent: got %v, want ErrInvalidArchive", uerr)
			}
			if _, statErr := os.Stat(filepath.Join(outside, "pwned")); !os.IsNotExist(statErr) {
				t.Fatalf("file escaped through mixed-case junction into outside dir")
			}
		} else {
			// On case-sensitive Unix filesystems, L and l are distinct directories; ensure outside is untouched.
			if _, statErr := os.Stat(filepath.Join(outside, "pwned")); !os.IsNotExist(statErr) {
				t.Fatalf("file escaped into outside dir")
			}
		}
	})
}

func TestDirectLayoutRestoreContentsCleansFreshBuildID(t *testing.T) {
	const nextVer = "0.59.161"
	const freshContents = "_a4sx-" + nextVer + "-a1b2c3d4"

	t.Run("self_check_failure_removes_fresh_contents", func(t *testing.T) {
		f := newTestFixture(t)
		withEphemeralVerify(t, f.priv, f.trustKey)
		archive := buildValidReleaseTarGz(t, nextVer, []byte("new-exe-bytes"))
		srv, _ := f.makeReleaseServer(t, nextVer, archive, archive)

		var calls int
		_, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        f.exePath,
			CurrentVersion: "0.59.160",
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck: func(context.Context, string) error {
				calls++
				if calls >= 2 {
					return errors.New("live self-check failed")
				}
				return nil
			},
		})
		if !errors.Is(err, ErrSelfCheckFailed) {
			t.Fatalf("expected ErrSelfCheckFailed, got %v", err)
		}
		destContents := filepath.Join(f.installDir, freshContents)
		if _, statErr := os.Lstat(destContents); !os.IsNotExist(statErr) {
			t.Fatalf("fresh contents dir leaked after self-check failure: %s (statErr=%v)", destContents, statErr)
		}
		gotExe, rerr := os.ReadFile(f.exePath)
		if rerr != nil || !bytes.Equal(gotExe, f.origBytes) {
			t.Fatalf("original exe not intact: err=%v got=%q", rerr, gotExe)
		}
	})
}
