package logincmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoginPollLegacyEscapesCode(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	base := strings.TrimPrefix(srv.URL, "http://")
	loginPoll(base, "a+b&c=d#e%f", "")
	want := "code=a%2Bb%26c%3Dd%23e%25f"
	if gotQuery != want {
		t.Fatalf("legacy poll query = %q, want %q", gotQuery, want)
	}
}

func TestPyIntUnderscoreValidation(t *testing.T) {
	good := map[string]int{
		"5":     5,
		"1_000": 1000,
		"+1_2":  12,
		"-3_4":  -34,
	}
	for in, want := range good {
		if got, ok := pyInt(in); !ok || got != want {
			t.Errorf("pyInt(%q) = (%d, %v), want (%d, true)", in, got, ok, want)
		}
	}
	bad := []string{"_5", "+_5", "-_5", "5_", "5__0", "_", "__", "+_", "-_"}
	for _, in := range bad {
		if got, ok := pyInt(in); ok {
			t.Errorf("pyInt(%q) = (%d, true), want rejection", in, got)
		}
	}
}
