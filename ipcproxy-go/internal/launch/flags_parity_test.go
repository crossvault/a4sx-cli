package launch

import (
	"errors"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// A5 parity: flags accepted by Python's `a4sx launch` parser are accepted (or cleanly
// deferred with TextNotInBuildFlag) by Go's ParseFlagsForOS.
func TestParseFlagsPythonParity(t *testing.T) {
	opts, err := ParseFlagsForOS([]string{
		"--cell", "alpha",
		"--no-browser",
		"--yes",
		"--trust-base",
		"--provider", "anthropic",
		"--explain",
	}, "linux")
	if err != nil {
		t.Fatalf("ParseFlagsForOS failed: %v", err)
	}
	if !opts.NoBrowser || !opts.Yes || !opts.TrustBase || opts.Provider != "anthropic" || !opts.Explain {
		t.Fatalf("unexpected opts: %+v", opts)
	}

	// Bool flags with =value must return a UsageError (exit 2).
	for _, bad := range []string{"--no-browser=1", "--yes=true", "--trust-base=1"} {
		_, err := ParseFlagsForOS([]string{bad}, "linux")
		var ue *cli.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("%s: want UsageError, got %v", bad, err)
		}
	}

	// --provider without a value must return a UsageError (exit 2).
	if _, err := ParseFlagsForOS([]string{"--provider"}, "linux"); err == nil {
		t.Fatal("--provider without arg: expected UsageError")
	} else {
		var ue *cli.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("--provider without arg: want UsageError, got %T (%v)", err, err)
		}
	}

	// --preflight is deferred (ExitError status 1), not unrecognized (UsageError status 2).
	_, err = ParseFlagsForOS([]string{"--preflight", "--json"}, "linux")
	var xe *cli.ExitError
	if !errors.As(err, &xe) {
		t.Fatalf("--preflight: want ExitError (deferred refusal), got %T (%v)", err, err)
	}
}
