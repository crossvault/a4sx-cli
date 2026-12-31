package updatejournal

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// holdAlone opens path as a virus scanner may do it: nobody else can open it until release is called.
func holdAlone(t *testing.T, path string) (release func()) {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("hold %s: %v", path, err)
	}
	open := true
	release = func() {
		if open {
			open = false
			_ = windows.CloseHandle(h)
		}
	}
	t.Cleanup(release)
	return release
}

// denyRead takes away the right to read path from everybody, for good: only the content, or (whole) all of "read" as
// icacls /deny name:R does it. The second one also keeps the file from being renamed.
func denyRead(t *testing.T, path string, whole bool) {
	t.Helper()
	rights := "RD"
	if whole {
		rights = "R"
	}
	if out, err := exec.Command("icacls", path, "/deny", "*S-1-1-0:("+rights+")").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("icacls", path, "/remove:d", "*S-1-1-0").Run() })
}

// Rights that don't even allow renaming: no error that tells a person to try again, and nothing is moved.
func TestAJournalThatCannotBeMovedEitherStays(t *testing.T) {
	shortRetry(t, 200*time.Millisecond)
	for _, v2 := range []string{goodRaw(2, "idle", "0.1.6"), "{"} {
		v1Path := put(t, v2, goodRaw(1, "idle", "0.1.6"))
		denyRead(t, V2Path(v1Path), true)
		if code, err := Prepare(v1Path); code != WarnUnreadable || err != nil || len(asides(t, v1Path)) != 0 {
			t.Fatalf("Prepare = %q, %v, %v", code, err, asides(t, v1Path))
		}
		if _, err := os.Stat(v1Path); err != nil {
			t.Fatalf("the old file isn't back: %v", err)
		}
	}
}

// "Access denied" may also last for a moment only, for a file that is just being deleted. Try again first.
func TestAccessDeniedForAMomentIsTriedAgain(t *testing.T) {
	shortRetry(t, 3*time.Second)
	good := goodRaw(2, "pending_verify", "0.1.6")
	v1Path := put(t, good, idleV1)
	denyRead(t, V2Path(v1Path), true)
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = exec.Command("icacls", V2Path(v1Path), "/remove:d", "*S-1-1-0").Run()
	}()
	if code, err := Prepare(v1Path); code != "" || err != nil || len(asides(t, v1Path)) != 0 {
		t.Fatalf("Prepare = %q, %v, %v", code, err, asides(t, v1Path))
	}
	denyRead(t, V2Path(v1Path), true)
	retryFor = 700 * time.Millisecond
	start := time.Now()
	if code, err := Prepare(v1Path); code != WarnUnreadable || err != nil || time.Since(start) < retryFor {
		t.Fatalf("after %v: %q, %v", time.Since(start), code, err)
	}
}
