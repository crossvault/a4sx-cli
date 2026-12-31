package ccplugin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestDefaultCheckCellRemovedUsesSystemProxy(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("A4SX_BASE", "")
	t.Setenv("AGENT_MDX_BASE", "")
	if _, err := EnsureAttachDir(); err != nil {
		t.Fatal(err)
	}

	iid := "ins_55555555555555555555555555555555"
	mid := "msh_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	var proxyHits atomic.Int32
	var gotAuth atomic.Value
	var gotURL atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		gotURL.Store(r.URL.String())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"cells":[{"instance_id":"`+iid+`","status":"revoked"}]}`)
	}))
	defer proxy.Close()

	pu, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	restore := cli.OverrideProxySourcesForTest(
		func() (cli.SystemProxyConfig, error) {
			return cli.SystemProxyConfig{
				Enabled:  true,
				Server:   pu.Host,
				Override: "<local>",
			}, nil
		},
		func(string) string { return "" },
		func(*http.Request) (*url.URL, error) { return nil, nil },
	)
	defer restore()

	// Non-loopback target MUST route through the configured Windows system proxy.
	keyRel := seedStoredCell(t, tmp, iid, "erin", mid, "review-ring", "http://registry.invalid", true)
	keyPath := filepath.Join(tmp, "a4sx", "keys", filepath.FromSlash(keyRel))
	if !defaultCheckCellRemoved(keyPath, iid, mid, 2*time.Second) {
		t.Fatalf("expected revoked=true via system proxy (hits=%d)", proxyHits.Load())
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("proxy hits = %d, want 1", proxyHits.Load())
	}
	if got, _ := gotURL.Load().(string); got != "http://registry.invalid/me/mesh/cells" {
		t.Fatalf("proxy saw URL %q, want http://registry.invalid/me/mesh/cells", got)
	}
	if got, _ := gotAuth.Load().(string); got != "Bearer secret-cell-key-token" {
		t.Fatalf("proxy saw Authorization %q, want Bearer secret-cell-key-token", got)
	}

	// Loopback target MUST bypass the configured system proxy.
	var directHits atomic.Int32
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"cells":[{"instance_id":"`+iid+`","status":"revoked"}]}`)
	}))
	defer direct.Close()

	keyRel2 := seedStoredCell(t, tmp, iid, "loop", mid, "review-ring", direct.URL, true)
	keyPath2 := filepath.Join(tmp, "a4sx", "keys", filepath.FromSlash(keyRel2))
	if !defaultCheckCellRemoved(keyPath2, iid, mid, 2*time.Second) {
		t.Fatal("expected revoked=true via direct loopback server")
	}
	if directHits.Load() != 1 {
		t.Fatalf("direct hits = %d, want 1", directHits.Load())
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("loopback leaked to proxy: proxy hits = %d, want 1", proxyHits.Load())
	}

	// ProxyOverride bypass: configure a rule matching bypass.invalid and confirm the proxy is skipped.
	restoreOv := cli.OverrideProxySourcesForTest(
		func() (cli.SystemProxyConfig, error) {
			return cli.SystemProxyConfig{
				Enabled:  true,
				Server:   pu.Host,
				Override: "bypass.invalid;<local>",
			}, nil
		},
		func(string) string { return "" },
		func(*http.Request) (*url.URL, error) { return nil, nil },
	)
	defer restoreOv()
	hc, closeIdle := newRemovedCheckClient(2 * time.Second)
	defer closeIdle()
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatalf("newRemovedCheckClient missing *http.Transport with Proxy func")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://bypass.invalid/me/mesh/cells", nil)
	if got, err := tr.Proxy(req); err != nil || got != nil {
		t.Fatalf("override bypass: got (%v, %v), want (nil, nil)", got, err)
	}
	if strings.Contains(keyPath, " ") {
		t.Logf("note: test keyPath contains space: %s", keyPath)
	}
}
