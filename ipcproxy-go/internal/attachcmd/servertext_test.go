package attachcmd

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

func TestServerTextWhenACellIsClaimed(t *testing.T) {
	var status int
	var code, message string
	orig := cli.Transport
	t.Cleanup(func() { cli.Transport = orig })
	cli.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		b, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": message}})
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})
	claim := func(join string) string {
		var out, errb strings.Builder
		s := cli.Streams{Out: &out, Err: &errb}
		c, err := claimStartCall(s, "registry.example", "laptop", join, "", nil, false)
		if c != nil || err == nil {
			t.Fatalf("claimed: %v", c)
		}
		return out.String() + errb.String() + exitText(err) // as the function returns it
	}
	joinCode := ""
	for c := range joinTextErrors {
		if !joinOursCodes[c] {
			joinCode = c
		}
	}
	redacttest.Sweep(t, 400, func(m string) string {
		status, code, message = 429, "claim_ip_limit", m
		return claim("")
	})
	redacttest.Sweep(t, 400, func(m string) string {
		status, code, message = 409, joinCode, m
		return claim("a4sx_minv_" + strings.Repeat("j", 22))
	})
}

func TestServerTextWhyTheProxyDidntStart(t *testing.T) {
	log := filepath.Join(t.TempDir(), "proxy.log")
	redacttest.Sweep(t, 300, func(m string) string {
		fail(log, errors.New(m))
		return last.Why
	})
}
