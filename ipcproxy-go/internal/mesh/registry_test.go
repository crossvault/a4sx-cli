package mesh

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewRegistryClientRejectsBadOrigins(t *testing.T) {
	for _, bad := range []string{
		"",
		"http://example.com",
		"https://user:pass@example.com",
		"https://example.com/subpath",
		"https://example.com?q=1",
		"ftp://127.0.0.1:8080",
	} {
		if _, err := NewRegistryClient(bad, ""); err == nil {
			t.Fatalf("expected error for origin %q", bad)
		}
	}
	if _, err := NewRegistryClient("http://127.0.0.1:9999", ""); err != nil {
		t.Fatalf("loopback http must be allowed: %v", err)
	}
	if _, err := NewRegistryClient("https://sessionexchange.com", ""); err != nil {
		t.Fatalf("https origin must be allowed: %v", err)
	}
}

func TestRegistryClientPoPNoRedirectAndJWKSCache(t *testing.T) {
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, jwk := makeRSAJWK(t, "kid-live", 2048)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/a4sx-mesh-jwks.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
		case "/meshes/msh_1/register":
			body, _ := io.ReadAll(r.Body)
			pop := r.Header.Get("A4sx-Mesh-PoP")
			parts := strings.Split(pop, ".")
			if len(parts) != 5 || parts[0] != "v1" || parts[1] != "ins_test1" {
				w.WriteHeader(401)
				return
			}
			ts, _ := strconv.ParseInt(parts[2], 10, 64)
			sig, err := B64UDecode(parts[4])
			if err != nil || !VerifyEd25519SPKI(id.SPKI, PopInput(r.Method, r.URL.RequestURI(), ts, parts[3], body), sig) {
				w.WriteHeader(401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/redirect":
			http.Redirect(w, r, "/.well-known/a4sx-mesh-jwks.json", http.StatusFound)
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`{"not":"json-content-type"}`))
		case "/rate":
			w.Header().Set("Retry-After", "12")
			w.WriteHeader(429)
		}
	}))
	defer srv.Close()

	rc, err := NewRegistryClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. PoP-signed POST verifies against id.SPKI
	res := rc.Do(ctx, RequestOpts{
		Method: "POST", Path: "/meshes/msh_1/register?v=1",
		Body: map[string]any{"name": "c1"}, PoPIdent: id, PoPInstID: "ins_test1",
	})
	if res.Status != 200 || res.JSON == nil || res.JSON["ok"] != true {
		t.Fatalf("PoP POST failed: %+v", res)
	}

	// 2. Redirects are never followed
	redir := rc.Do(ctx, RequestOpts{Method: "GET", Path: "/redirect"})
	if redir.Status != 302 {
		t.Fatalf("expected 302 without following redirect, got %d", redir.Status)
	}

	// 3. Non-JSON Content-Type (SPA HTML fallback) returns nil JSON
	htmlRes := rc.Do(ctx, RequestOpts{Method: "GET", Path: "/html"})
	if htmlRes.Status != 200 || htmlRes.JSON != nil {
		t.Fatalf("expected nil JSON for text/html, got %+v", htmlRes)
	}

	// 4. Retry-After parsed on 429
	rateRes := rc.Do(ctx, RequestOpts{Method: "GET", Path: "/rate"})
	if rateRes.Status != 429 || rateRes.RetryAfter != 12*time.Second {
		t.Fatalf("expected Retry-After 12s, got %+v", rateRes)
	}

	// 5. JWKSCache fetches and respects KidMinGap
	cache := NewJWKSCache(rc)
	doc := cache.Get(ctx)
	if doc == nil || len(doc["keys"].([]any)) != 1 {
		t.Fatalf("unexpected JWKS: %+v", doc)
	}
	if !cache.RefreshForKid(ctx) {
		t.Fatal("first RefreshForKid should fetch")
	}
	if cache.RefreshForKid(ctx) {
		t.Fatal("second RefreshForKid inside KidMinGap should be throttled")
	}
}
