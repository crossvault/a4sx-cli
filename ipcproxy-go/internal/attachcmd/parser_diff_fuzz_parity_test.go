package attachcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

type diffFuzzFixture struct {
	X500Cases []struct {
		Name        string `json:"name"`
		Subject     string `json:"subject"`
		RDNsOK      bool   `json:"rdns_ok"`
		IsAnthropic bool   `json:"is_anthropic"`
	} `json:"x500_cases"`
	HarnessReject []string `json:"harness_reject"`
}

func loadDiffFuzzFixture(t *testing.T) diffFuzzFixture {
	t.Helper()
	p := filepath.Join("..", "..", "..", "tests", "fixtures", "parser_diff_fuzz_parity.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read fixture %s: %v", p, err)
	}
	var f diffFuzzFixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	return f
}

func TestX500DiffFuzzParity(t *testing.T) {
	f := loadDiffFuzzFixture(t)
	if len(f.X500Cases) == 0 {
		t.Fatal("empty x500_cases in fixture")
	}
	for _, tc := range f.X500Cases {
		t.Run(tc.Name, func(t *testing.T) {
			rdns, ok := parseX500RDNs(tc.Subject)
			if ok != tc.RDNsOK {
				t.Errorf("parseX500RDNs(%q) ok=%v (rdns=%v), want %v", tc.Subject, ok, rdns, tc.RDNsOK)
			}
			if got := winSubjectIsAnthropic(tc.Subject); got != tc.IsAnthropic {
				t.Errorf("winSubjectIsAnthropic(%q) = %v, want %v", tc.Subject, got, tc.IsAnthropic)
			}
		})
	}
}

func TestAttachHarnessRejectsC0AndNonASCII(t *testing.T) {
	f := loadDiffFuzzFixture(t)
	if len(f.HarnessReject) == 0 {
		t.Fatal("empty harness_reject in fixture")
	}
	for _, bad := range f.HarnessReject {
		t.Run(bad, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			s := cli.Streams{Out: &out, Err: &errBuf}
			rc, err := Cmd(s, []string{"--harness", bad, "--json"})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if rc == 0 {
				t.Errorf("Cmd(--harness %q) succeeded (rc=0, out=%q), want non-zero rejection", bad, out.String())
			}
		})
	}
}
