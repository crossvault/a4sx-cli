package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeCmdForExe(t *testing.T) {
	t.Run("non-windows always returns bare a4sx", func(t *testing.T) {
		got := nativeCmdForExe("linux", "/usr/local/bin/a4sx", func(string) (string, error) {
			return "", errors.New("not found")
		}, nil, nil)
		if got != "a4sx" {
			t.Fatalf("got %q, want %q", got, "a4sx")
		}
	})

	t.Run("empty exe path returns bare a4sx", func(t *testing.T) {
		got := nativeCmdForExe("windows", "   ", nil, nil, nil)
		if got != "a4sx" {
			t.Fatalf("got %q, want %q", got, "a4sx")
		}
	})

	t.Run("python a4sx.cmd first on PATH returns full PowerShell path", func(t *testing.T) {
		exe := `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx.exe`
		got := nativeCmdForExe("windows", exe, func(string) (string, error) {
			return `C:\Users\alice\AppData\Local\Programs\a4sx\a4sx.cmd`, nil
		}, nil, nil)
		want := `& "` + filepath.Clean(exe) + `"`
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("nothing on PATH returns full PowerShell path", func(t *testing.T) {
		exe := `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx.exe`
		got := nativeCmdForExe("windows", exe, func(string) (string, error) {
			return "", errors.New("not found")
		}, nil, nil)
		want := `& "` + filepath.Clean(exe) + `"`
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("different exe on PATH returns full PowerShell path", func(t *testing.T) {
		exe := `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx.exe`
		got := nativeCmdForExe("windows", exe, func(string) (string, error) {
			return `C:\Other\a4sx.exe`, nil
		}, nil, nil)
		want := `& "` + filepath.Clean(exe) + `"`
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("same native exe first on PATH returns bare a4sx", func(t *testing.T) {
		exe := `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx.exe`
		got := nativeCmdForExe("windows", exe, func(string) (string, error) {
			return `c:\users\alice\appdata\local\programs\a4sx\native\a4sx.exe`, nil
		}, func(string) (os.FileInfo, error) {
			return nil, errors.New("synthetic")
		}, os.SameFile)
		if got != "a4sx" {
			t.Fatalf("got %q, want %q", got, "a4sx")
		}
	})

	t.Run("username with space and dollar sign escaped for PowerShell", func(t *testing.T) {
		exe := `C:\Users\Jane Doe\AppData\Local\Programs\a4sx\native\a4sx.exe`
		got := nativeCmdForExe("windows", exe, func(string) (string, error) {
			return `C:\Users\Jane Doe\AppData\Local\Programs\a4sx\a4sx.cmd`, nil
		}, nil, nil)
		want := `& "` + filepath.Clean(exe) + `"`
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if !strings.Contains(got, "Jane Doe") {
			t.Fatalf("expected space preserved in %q", got)
		}

		exeDollar := `C:\Users\a$b` + "`" + `c\native\a4sx.exe`
		gotDollar := nativeCmdForExe("windows", exeDollar, func(string) (string, error) {
			return "", errors.New("not found")
		}, nil, nil)
		if !strings.Contains(gotDollar, "a`$b``c") {
			t.Fatalf("expected PowerShell escaping in %q", gotDollar)
		}

		exeCurly := "C:\\Users\\a\u201cb\u201dc\u201ed\\native\\a4sx.exe"
		gotCurly := nativeCmdForExe("windows", exeCurly, func(string) (string, error) {
			return "", errors.New("not found")
		}, nil, nil)
		if !strings.Contains(gotCurly, "a`\u201cb`\u201dc`\u201ed") {
			t.Fatalf("expected curly double-quote escaping in %q", gotCurly)
		}
	})
}

func TestApplyNativeCmd(t *testing.T) {
	prog := `& "C:\Users\Jane Doe\AppData\Local\Programs\a4sx\native\a4sx.exe"`

	t.Run("replaces commands but preserves prose", func(t *testing.T) {
		in := "This session isn't an a4sx cell. Run `a4sx cell attach --as winpc-agy` or a4sx cell diagnose; the a4sx plugin uses a4sx agy-plugin status."
		got := ApplyNativeCmd(in, prog)
		want := "This session isn't an a4sx cell. Run `" + prog + " cell attach --as winpc-agy` or " + prog + " cell diagnose; the a4sx plugin uses " + prog + " agy-plugin status."
		if got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("leaves text untouched when prog is a4sx or empty", func(t *testing.T) {
		in := "Ask the agent to run `a4sx cell attach --as bob`."
		if got := ApplyNativeCmd(in, "a4sx"); got != in {
			t.Fatalf("unexpected change for a4sx: %q", got)
		}
		if got := ApplyNativeCmd(in, ""); got != in {
			t.Fatalf("unexpected change for empty: %q", got)
		}
	})

	t.Run("does not replace partial word prefix", func(t *testing.T) {
		in := "run my-a4sx cell attach or /bin/a4sx cell attach"
		if got := ApplyNativeCmd(in, prog); got != in {
			t.Fatalf("unexpected change for prefixed token: %q", got)
		}
	})
}
