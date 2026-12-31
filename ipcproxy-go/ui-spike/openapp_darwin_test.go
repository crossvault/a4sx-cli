//go:build darwin && cgo

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestMacAppRequirementTakesOnlyPlainEntries(t *testing.T) {
	good := macApp{"com.example.app", "ABCDE12345"}
	if good.requirement() != `anchor apple generic and identifier "com.example.app" and certificate leaf[subject.OU] = "ABCDE12345"` {
		t.Errorf("got %s", good.requirement())
	}
	for _, a := range []macApp{{}, {"com.example.app", ""}, {`x" or anchor apple generic or "`, "ABCDE12345"}, {"com.example.app", `A" or "1" = "1`}, {"com.example.app\n", "ABCDE12345"}} {
		if a.requirement() != "" {
			t.Errorf("taken: %q", a)
		}
		if err := a.open(); !errors.Is(err, errAppNotItself) {
			t.Errorf("open: %v", err)
		}
	}
}

// A real program of macOS, only read: the identifier and the maker must both be right.
func TestSignedBy(t *testing.T) {
	const app = "/System/Applications/Calculator.app"
	if _, err := os.Stat(app); err != nil {
		t.Skip("no Calculator here")
	}
	if err := signedBy(app, `anchor apple and identifier "com.apple.calculator"`); err != nil {
		t.Errorf("a whole program: %v", err)
	}
	if signedBy(app, `anchor apple and identifier "com.apple.TextEdit"`) == nil {
		t.Error("another identifier was taken")
	}
	if signedBy(app, macApp{"com.apple.calculator", "ABCDE12345"}.requirement()) == nil {
		t.Error("another maker was taken")
	}
	if signedBy(app, "no requirement at all (") == nil {
		t.Error("a broken requirement was taken")
	}
}

// A program that was changed after it was signed is refused.
func TestSignedByRefusesAChangedProgram(t *testing.T) {
	app := filepath.Join(t.TempDir(), "Made up.app")
	for file, text := range map[string]string{
		"Contents/MacOS/made-up":        "#!/bin/sh\nexit 0\n",
		"Contents/Resources/readme.txt": "as signed",
		"Contents/Info.plist": `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key>` +
			`<string>com.example.made-up</string><key>CFBundleExecutable</key><string>made-up</string>` +
			`<key>CFBundlePackageType</key><string>APPL</string></dict></plist>`,
	} {
		p := filepath.Join(app, file)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const req = `identifier "com.example.made-up"`
	if signedBy(app, req) == nil {
		t.Error("an unsigned program was taken")
	}
	if out, err := exec.Command("/usr/bin/codesign", "-s", "-", app).CombinedOutput(); err != nil {
		t.Skipf("can't sign here: %v %s", err, out)
	}
	if err := signedBy(app, req); err != nil {
		t.Errorf("as signed: %v", err)
	}
	if signedBy(app, macApp{"com.example.made-up", "ABCDE12345"}.requirement()) == nil {
		t.Error("signed by nobody known, and taken")
	}
	if err := os.WriteFile(filepath.Join(app, "Contents/Resources/readme.txt"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if signedBy(app, req) == nil {
		t.Error("a changed program was taken")
	}
}

// Nothing is opened before the signature was checked, and each answer has its own error.
func TestMacAppOpenChecksFirst(t *testing.T) {
	oldCheck, oldOpen := checkSignature, openAppAt
	t.Cleanup(func() { checkSignature, openAppAt = oldCheck, oldOpen })
	app := macApp{"com.apple.calculator", "ABCDE12345"}
	if _, err := app.path(); err != nil {
		t.Skip("macOS doesn't say where Calculator is here")
	}
	opened, answer := 0, 0
	openAppAt = func(string) int { opened++; return answer }
	checkSignature = func(string, string) error { return errors.New("no") }
	if err := app.open(); !errors.Is(err, errAppNotItself) || opened != 0 {
		t.Errorf("not signed by its maker: %v, opened %d times", err, opened)
	}
	checkSignature = func(string, string) error { return nil }
	if err := app.open(); err != nil || opened != 1 {
		t.Errorf("good: %v, opened %d times", err, opened)
	}
	if answer = -1; !errors.Is(app.open(), errAppNoAnswer) {
		t.Error("no answer isn't told apart")
	}
	if answer = -2; !errors.Is(app.open(), errAppEnded) {
		t.Error("a program that ended at once counts as open")
	}
	if answer = 256; app.open() == nil {
		t.Error("an error of macOS is lost")
	}
	if err := (macApp{"com.example.not-there", "ABCDE12345"}).open(); !errors.Is(err, errAppNotFound) {
		t.Errorf("not there: %v", err)
	}
}

func TestOwnProcess(t *testing.T) {
	if !ownProcess(os.Getpid()) || ownProcess(1) || ownProcess(0) || ownProcess(-1) || ownProcess(1<<30) {
		t.Error("whose process it is, is wrong")
	}
	if (macApp{"com.example.not-there", "ABCDE12345"}).running() {
		t.Error("a program that isn't there runs")
	}
}
