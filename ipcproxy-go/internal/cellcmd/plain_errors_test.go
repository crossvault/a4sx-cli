package cellcmd

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestPlainOSErrStripsPathErrorAndScrubsSecrets(t *testing.T) {
	if got := plainOSErr(nil, 120); got != "" {
		t.Fatalf("expected empty string for nil error, got %q", got)
	}

	rawPath := `C:\Users\alice\AppData\Local\a4sx\cells\msh_1\alpha.key`
	pe := &os.PathError{Op: "remove", Path: rawPath, Err: syscall.EACCES}
	got := plainOSErr(pe, 120)
	if strings.Contains(got, "remove ") || strings.Contains(got, rawPath) {
		t.Fatalf("plainOSErr leaked raw PathError prefix/path: %q", got)
	}
	if got == "" {
		t.Fatalf("plainOSErr returned empty reason for EACCES")
	}

	// Secret placed so it spans the truncation boundary must be fully redacted before cutting.
	secret := "a4sx_mcc_ABCDEFGHIJKLMNOPQRSTUV"
	errWithSecret := errors.New(strings.Repeat("x", 15) + " " + secret + " trailing")
	scrubbed := plainOSErr(errWithSecret, 25)
	if strings.Contains(scrubbed, "a4sx_mcc_") || strings.Contains(scrubbed, "ABCDEF") {
		t.Fatalf("plainOSErr leaked secret across truncation limit: %q", scrubbed)
	}
	if !strings.Contains(scrubbed, "<redacted") {
		t.Fatalf("expected redaction marker, got %q", scrubbed)
	}

	// Control characters must be stripped.
	ctrlErr := errors.New("bad\x1b[31m\x00state\nline2")
	cleaned := plainOSErr(ctrlErr, 120)
	if strings.ContainsAny(cleaned, "\x1b\x00\n\r") {
		t.Fatalf("plainOSErr left control characters: %q", cleaned)
	}
}
