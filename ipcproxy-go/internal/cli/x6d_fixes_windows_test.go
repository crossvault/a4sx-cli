//go:build windows

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func TestDecodeNTUnicodeStringSafety(t *testing.T) {
	minUS := uint32(unsafe.Sizeof(windows.NTUnicodeString{}))

	if _, ok := decodeNTUnicodeString(make([]byte, minUS-1), minUS-1); ok {
		t.Fatal("expected short buffer to be rejected")
	}
	buf := make([]byte, minUS+16)
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	us.Length = 4
	us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS+1]))
	if _, ok := decodeNTUnicodeString(buf, uint32(len(buf))); ok {
		t.Fatal("expected unaligned Buffer pointer to be rejected")
	}
	us.Length = 3
	us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS]))
	if _, ok := decodeNTUnicodeString(buf, uint32(len(buf))); ok {
		t.Fatal("expected odd Length to be rejected")
	}
	us.Length = 18
	us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS]))
	if _, ok := decodeNTUnicodeString(buf, uint32(len(buf))); ok {
		t.Fatal("expected out-of-bounds Length to be rejected")
	}
	want := "hello"
	u16, err := windows.UTF16FromString(want)
	if err != nil {
		t.Fatal(err)
	}
	u16 = u16[:len(u16)-1]
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[minUS])), len(u16)), u16)
	us.Length = uint16(len(u16) * 2)
	us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS]))
	got, ok := decodeNTUnicodeString(buf, uint32(len(buf)))
	if !ok || got != want {
		t.Fatalf("decodeNTUnicodeString = (%q, %v), want (%q, true)", got, ok, want)
	}
}

func TestEnsurePrivateDirValidatesBaseAndAllowsDotDotCache(t *testing.T) {
	t.Run("dot_dot_cache_subdir_allowed", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "base")
		if err := pf.MkdirPrivate(base); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(base, "..cache")
		if err := EnsurePrivateDir(target, base); err != nil {
			t.Fatalf("EnsurePrivateDir(..cache) failed: %v", err)
		}
	})

	t.Run("junction_base_refused_on_rel_dot", func(t *testing.T) {
		root := t.TempDir()
		realTarget := filepath.Join(root, "real")
		if err := pf.MkdirPrivate(realTarget); err != nil {
			t.Fatal(err)
		}
		junc := filepath.Join(root, "junc")
		cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
		if os.Getenv("SystemRoot") == "" {
			cmdExe = `C:\Windows\System32\cmd.exe`
		}
		if out, err := exec.Command(cmdExe, "/c", "mklink", "/J", junc, realTarget).CombinedOutput(); err != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
		}
		if err := EnsurePrivateDir(junc, junc); err == nil {
			t.Fatal("expected EnsurePrivateDir(junction, junction) to refuse junction base")
		}
	})

	t.Run("non_private_base_refused_on_rel_dot", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "open")
		if err := os.Mkdir(base, 0o700); err != nil {
			t.Fatal(err)
		}
		me, err := pf.UserSID()
		if err != nil {
			t.Fatal(err)
		}
		sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + me + ")(A;OICI;FR;;;WD)")
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(base, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(base, base); err == nil {
			t.Fatal("expected EnsurePrivateDir(open, open) to refuse non-private base")
		}
	})

	t.Run("private_base_accepted_on_rel_dot", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "priv")
		if err := pf.MkdirPrivate(base); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(base, base); err != nil {
			t.Fatalf("EnsurePrivateDir(priv, priv) unexpected error: %v", err)
		}
	})
}
