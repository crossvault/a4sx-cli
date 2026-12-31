package mesh

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type recordRT struct{ hosts []string }

func (r *recordRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.hosts = append(r.hosts, req.URL.Host)
	return nil, errors.New("recorded")
}

// F5: a request only ever goes to the configured registry origin: the path must be "/" plus more (never "//host",
// "@host/…" or a bare word), so the built URL can't name another host. And no proxy from the environment, as
// Python's MeshRegistry (http.client straight to the host).
func TestRegistryClientOnlyEverTheOrigin(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	rc, err := NewRegistryClient("https://registry.example:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := rc.Client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("the registry transport takes a proxy from the environment: %T %v", rc.Client.Transport, ok)
	}
	rec := &recordRT{}
	rc.Client.Transport = rec
	for _, p := range []string{"@evil.example/x", "//evil.example/x", "evil.example/x", "", ".evil.example/x",
		"?x=1", "#frag", ":1/x"} {
		if res := rc.Do(context.Background(), RequestOpts{Method: "GET", Path: p}); res.Status != 0 {
			t.Fatalf("%q: %+v", p, res)
		}
	}
	if len(rec.hosts) != 0 {
		t.Fatalf("a bad path reached the transport: %v", rec.hosts)
	}
	rc.Do(context.Background(), RequestOpts{Method: "GET", Path: "/.well-known/a4sx-mesh-jwks.json"})
	if len(rec.hosts) != 1 || rec.hosts[0] != "registry.example:8443" {
		t.Fatalf("a good path: %v", rec.hosts)
	}
}
