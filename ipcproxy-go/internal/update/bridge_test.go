//go:build a4sx_testkeys

package update

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// TestBridgeRound runs the real update against the real server routes, started by tests/test_cli_bridge_first.py: a
// program that knows only the keys from before the change is offered the bridge, the bridge gets the newest release,
// and skipping the bridge is refused with nothing changed.
func TestBridgeRound(t *testing.T) {
	path := os.Getenv("A4SX_TEST_BRIDGE")
	if path == "" {
		t.Skip("run by tests/test_cli_bridge_first.py, which starts the server")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Base        string
		OldVersion  string `json:"old_version"`
		Bridge      string
		Newest      string
		Keys        map[string]struct{ N, E string }
		OldTrust    []string `json:"old_trust"`
		BridgeTrust []string `json:"bridge_trust"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	withAllowUnserved(t)
	base := t.TempDir()
	dir := filepath.Join(base, "a4sx")
	if err := pf.SecureDir(dir, base); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "a4sx")
	if err := os.WriteFile(exe, []byte("installed "+c.OldVersion), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(current, target string, trust []string) (string, error) {
		var keys []release.TrustKey
		for _, id := range trust {
			keys = append(keys, release.TrustKey{KeyID: id, Kty: "RSA", Alg: release.SigAlgRS256, N: c.Keys[id].N, E: c.Keys[id].E})
		}
		// UserAgent as cmd/a4sx/update.go sets it
		res, err := Run(context.Background(), Options{BaseURL: c.Base, ExePath: exe, CurrentVersion: current,
			TargetVersion: target, AllowInsecureHTTP: true, TrustKeys: keys, UserAgent: "a4sx/" + current,
			GOOS: "linux", GOARCH: "amd64", SelfCheck: func(context.Context, string) error { return nil }})
		if err != nil {
			return "", err
		}
		return res.Version, nil
	}

	if _, err := run(c.OldVersion, c.Newest, c.OldTrust); !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("skipping the bridge: err = %v, want ErrBadSignature", err)
	}
	if b, err := os.ReadFile(exe); err != nil || string(b) != "installed "+c.OldVersion {
		t.Fatalf("a refused update changed the program: %v", err)
	}
	if v, err := run(c.OldVersion, "", c.OldTrust); err != nil || v != c.Bridge {
		t.Fatalf("first update: %q, %v; want the bridge %s", v, err, c.Bridge)
	}
	if v, err := run(c.Bridge, "", c.BridgeTrust); err != nil || v != c.Newest {
		t.Fatalf("second update: %q, %v; want %s", v, err, c.Newest)
	}
}
