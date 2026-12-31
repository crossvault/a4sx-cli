//go:build windows

package logincmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzWindowsBrowserLine fuzzes browserLine (Windows default browser command template parsing and
// quoting) to verify no panics, strict exe/launcher/ASCII/quote/single-argument rules, and exact
// CommandLineToArgvW round-trip preservation.
func FuzzWindowsBrowserLine(f *testing.F) {
	f.Add(`"C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument %1`, `C:\Users\me\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html`)
	f.Add(`"C:\Program Files\Mozilla Firefox\firefox.exe" -osint -url "%1"`, `C:\Users\smith,j\Temp\a4sx-login-0123456789abcdef\login.html`)
	f.Add(`C:\Browsers\odd.exe "%1"`, `C:\Temp\a4sx-login-0123456789abcdef\login.html`)
	f.Add(`C:\Browsers\odd.exe %1`, `C:\Temp\with spaces\login.html`)
	f.Add(`"C:\Windows\System32\cmd.exe" /c %1`, `C:\Temp\login.html`)
	f.Add(`"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" %1`, `C:\Temp\login.html`)
	f.Add(`"C:\Program Files\App\app.exe" --Single-Argument %1`, `C:\Temp\login.html`)
	f.Add(`"C:\Program Files\App\app.exe" --single-argument "%1"`, `C:\Temp\login.html`)
	f.Add(`"C:\Program Files\App\app.exe" --single-argument  %1`, `C:\Temp\login.html`)
	f.Add(`"C:\Program Files\App\app.exe" --single-argument %1 --extra`, `C:\Temp\login.html`)
	f.Add(`"C:\Program Files\App\app.exe" --flag="%1"`, `C:\Temp\login.html`)
	f.Add(`"\\server\share\browser.exe" %1`, `C:\Temp\login.html`)
	f.Add(`"C:\Browsers\app.exe" %1`, "C:\\Temp\\bad\"quote.html")
	f.Add(`"C:\Browsers\app.exe" %1`, "C:\\Temp\\bad\nline.html")
	f.Add(`"C:\Browsers\app.exe" %1`, "C:\\Temp\\trailing\\")
	f.Add(`"C:\Browsers\app.exe" %1`, `C:\Temp\trailing backslash\`)

	f.Fuzz(func(t *testing.T, cmd, page string) {
		if len(cmd) > 2048 || len(page) > 1024 {
			return
		}
		oldExeOK := exeOK
		exeOK = func(string) bool { return true }
		defer func() { exeOK = oldExeOK }()

		line, argv, ok := browserLine(cmd, page)
		if !ok {
			return
		}

		trimmed := strings.Trim(cmd, " \t")
		if trimmed == "" || !asciiPrintable(trimmed) {
			t.Fatalf("browserLine accepted non-ASCII-printable template")
		}
		if hasControl(page) || strings.Contains(page, `"`) {
			t.Fatalf("browserLine accepted control char or quote in page path")
		}
		if !quotesAtTokenBounds(trimmed) {
			t.Fatalf("browserLine accepted malformed quotes in template")
		}
		if len(argv) < 2 {
			t.Fatalf("browserLine returned too few argv entries: %d", len(argv))
		}
		exe := argv[0]
		if !driveExe.MatchString(exe) || !strings.HasSuffix(strings.ToLower(exe), ".exe") || strings.Contains(exe, "%") {
			t.Fatalf("browserLine accepted invalid exe path: %q", exe)
		}
		if launchers[strings.ToLower(filepath.Base(exe))] {
			t.Fatalf("browserLine accepted forbidden launcher exe: %q", filepath.Base(exe))
		}
		if hasControl(line) {
			t.Fatalf("browserLine produced control char in command line")
		}
		pageHits := 0
		for i := 1; i < len(argv); i++ {
			if argv[i] == page {
				pageHits++
			}
		}
		if pageHits < 1 {
			t.Fatalf("browserLine did not place page path in argv")
		}

		lowerTrimmed := strings.ToLower(trimmed)
		if strings.Contains(lowerTrimmed, "single-argument") {
			if strings.Count(lowerTrimmed, "single-argument") != 1 ||
				!strings.HasSuffix(trimmed, " --single-argument %1") {
				t.Fatalf("browserLine accepted non-canonical single-argument form: %q", trimmed)
			}
		} else {
			back, err := decompose(line)
			if err != nil || strings.Join(back, "\x00") != strings.Join(argv, "\x00") {
				t.Fatalf("browserLine round-trip mismatch: err=%v back=%q argv=%q", err, back, argv)
			}
		}
	})
}

// FuzzWindowsWriteShortcut fuzzes loginPage.writeShortcut to verify CR/LF/NUL, non-ASCII, and
// non-http(s) URLs are always refused and accepted shortcuts contain exact two-line CRLF bytes.
func FuzzWindowsWriteShortcut(f *testing.F) {
	f.Add("https://a4sx.test/auth/cli/choose?code=ABC123")
	f.Add("http://127.0.0.1:8080/login")
	f.Add("https://a4sx.test/a\r\nIconFile=C:\\evil.exe")
	f.Add("https://a4sx.test/a\nIconFile=C:\\evil.exe")
	f.Add("https://a4sx.test/a\x00evil")
	f.Add("https://a4sx.test/ünicode")
	f.Add("file:///C:/Windows/System32/cmd.exe")
	f.Add("javascript:alert(1)")
	f.Add("-https://a4sx.test/")

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, url string) {
		if len(url) > 2048 {
			return
		}
		p := &loginPage{dir: dir, path: filepath.Join(dir, loginPageName)}
		path, err := p.writeShortcut(url)
		if err == nil {
			defer os.Remove(path)
		}
		wantOK := !strings.ContainsAny(url, "\r\n\x00") && isASCII(url) && browserURLOK(url)
		if (err == nil) != wantOK {
			t.Fatalf("writeShortcut(%q) err=%v, wantOK=%v", url, err, wantOK)
		}
		if err != nil {
			return
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			t.Fatalf("reading written shortcut: %v", rerr)
		}
		want := shortcutBytes(url)
		if !bytes.Equal(b, want) {
			t.Fatalf("shortcut bytes mismatch")
		}
		if bytes.Count(b, []byte("\r\n")) != 2 || bytes.Count(b, []byte("\n")) != 2 {
			t.Fatalf("shortcut line count invariant broken")
		}
	})
}
