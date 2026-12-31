package mesh

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type retryAfterFixture struct {
	NowUnix int64 `json:"now_unix"`
	Cases   []struct {
		Name        string  `json:"name"`
		Input       string  `json:"input"`
		WantOK      bool    `json:"want_ok"`
		WantSeconds float64 `json:"want_seconds"`
	} `json:"retry_after_cases"`
}

func TestRetryAfterDiffFuzzParity(t *testing.T) {
	p := filepath.Join("..", "..", "..", "tests", "fixtures", "parser_diff_fuzz_parity.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read fixture %s: %v", p, err)
	}
	var f retryAfterFixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("empty retry_after_cases in fixture")
	}
	now := time.Unix(f.NowUnix, 0).UTC()
	for _, tc := range f.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, ok := RetryAfterSeconds(tc.Input, now)
			if ok != tc.WantOK {
				t.Fatalf("RetryAfterSeconds(%q) ok=%v (got=%v), want ok=%v", tc.Input, ok, got, tc.WantOK)
			}
			if tc.WantOK && got != tc.WantSeconds {
				t.Errorf("RetryAfterSeconds(%q) = %v, want %v", tc.Input, got, tc.WantSeconds)
			}
		})
	}
}
