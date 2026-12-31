package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RegistryClient talks strictly to one configured registry origin (§4.6):
// HTTPS only (plain HTTP allowed strictly for loopback dev/test registries),
// zero redirects followed, responses capped at RespMax (1 MiB), JSON-only Content-Type check.
type RegistryClient struct {
	Origin      string
	Issuer      string
	Client      *http.Client
	clockOffset atomic.Int64 // bounded PoP timestamp offset (seconds) derived from registry Date header
}

// ClockOffset returns the active PoP timestamp offset in seconds.
func (rc *RegistryClient) ClockOffset() int64 {
	return rc.clockOffset.Load()
}

// SetClockOffset updates the active PoP timestamp offset in seconds.
func (rc *RegistryClient) SetClockOffset(secs int64) {
	rc.clockOffset.Store(secs)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// NewRegistryClient validates origin and builds a strict no-redirect RegistryClient.
func NewRegistryClient(origin, issuer string) (*RegistryClient, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		(u.Scheme == "http" && !isLoopbackHost(u.Hostname())) {
		return nil, errors.New(BadRegistryText)
	}
	normOrigin := u.Scheme + "://" + strings.ToLower(u.Host)
	iss := strings.TrimRight(issuer, "/")
	if iss == "" {
		iss = normOrigin
	}
	// No proxy from the environment (HTTPS_PROXY, HTTP_PROXY, ALL_PROXY): Python's MeshRegistry connects with
	// http.client.HTTPSConnection straight to the registry host, which honours none of them.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &RegistryClient{Origin: normOrigin, Issuer: iss, Client: client}, nil
}

// RequestOpts configures one registry API call.
type RequestOpts struct {
	Method    string
	Path      string
	Body      any
	Bearer    string
	PoPIdent  *Identity
	PoPInstID string
	Headers   map[string]string
	Timeout   time.Duration
}

// RequestResult holds the HTTP status, parsed JSON object (if valid JSON), and optional Retry-After.
type RequestResult struct {
	Status     int
	JSON       map[string]any
	RetryAfter time.Duration
	ServerDate time.Time
	TimedOut   bool
}

// Do executes one bounded registry HTTP call against the configured origin only.
func (rc *RegistryClient) Do(ctx context.Context, opts RequestOpts) RequestResult {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyBytes []byte
	if opts.Body != nil {
		b, err := json.Marshal(opts.Body)
		if err != nil {
			return RequestResult{}
		}
		bodyBytes = b
	}

	var bodyReader io.Reader
	if opts.Body != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	// Only ever the configured origin: a path is "/" plus more, never "//host" or anything that would make the
	// joined URL name another host (e.g. "@evil.example/"); the built URL's origin is checked as well.
	if !strings.HasPrefix(opts.Path, "/") || strings.HasPrefix(opts.Path, "//") {
		return RequestResult{}
	}
	req, err := http.NewRequestWithContext(rctx, strings.ToUpper(opts.Method), rc.Origin+opts.Path, bodyReader)
	if err != nil || req.URL.User != nil || req.URL.Scheme+"://"+strings.ToLower(req.URL.Host) != rc.Origin {
		return RequestResult{}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "a4sx-ipc-proxy/"+Proto)
	for k, v := range opts.Headers {
		req.Header.Set(k, v)
	}
	if opts.Body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if opts.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+opts.Bearer)
	}
	if opts.PoPIdent != nil {
		ts := time.Now().Unix() + rc.ClockOffset()
		hdr, err := opts.PoPIdent.PoPHeaderAt(opts.PoPInstID, opts.Method, opts.Path, bodyBytes, ts)
		if err != nil {
			return RequestResult{}
		}
		req.Header.Set("A4sx-Mesh-PoP", hdr)
	}

	resp, err := rc.Client.Do(req)
	if err != nil {
		return RequestResult{TimedOut: errors.Is(err, context.DeadlineExceeded)}
	}
	defer resp.Body.Close()

	res := RequestResult{Status: resp.StatusCode}
	res.ServerDate = HTTPDate(resp.Header.Get("Date")) // #3041 take_server_date: the Date of this answer
	if res.Status == 429 || res.Status == 502 || res.Status == 503 || res.Status == 504 {
		if ra, ok := RetryAfterSeconds(resp.Header.Get("Retry-After"), time.Now()); ok {
			res.RetryAfter = time.Duration(ra * float64(time.Second))
		}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, RespMax+1))
	if err != nil || len(raw) == 0 || len(raw) > RespMax {
		return res
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "json") {
		return res
	}
	if obj, err := jsonObj(raw); err == nil {
		res.JSON = obj
	}
	return res
}

// JWKSCache fetches and caches /.well-known/a4sx-mesh-jwks.json from the configured registry origin only (§4.6).
type JWKSCache struct {
	Reg       *RegistryClient
	MaxAge    time.Duration
	KidMinGap time.Duration

	mu    sync.Mutex
	doc   map[string]any
	at    time.Time
	kidAt time.Time
}

// NewJWKSCache creates a JWKS cache with the §4.6 default cadence (300s max-age, 60s unknown-kid floor).
func NewJWKSCache(reg *RegistryClient) *JWKSCache {
	return &JWKSCache{Reg: reg, MaxAge: 300 * time.Second, KidMinGap: 60 * time.Second}
}

// Fetch replaces the cached key set from /.well-known/a4sx-mesh-jwks.json (drops retired kids).
func (c *JWKSCache) Fetch(ctx context.Context) bool {
	res := c.Reg.Do(ctx, RequestOpts{Method: "GET", Path: "/.well-known/a4sx-mesh-jwks.json", Timeout: 15 * time.Second})
	if res.Status != 200 || res.JSON == nil {
		return false
	}
	rawKeys, ok := res.JSON["keys"].([]any)
	if !ok {
		return false
	}
	keys := make([]any, 0, len(rawKeys))
	for _, item := range rawKeys {
		if km, ok := item.(map[string]any); ok {
			if kid, ok := km["kid"].(string); ok && kid != "" {
				keys = append(keys, km)
			}
		}
	}
	c.mu.Lock()
	c.doc = map[string]any{"keys": keys}
	c.at = time.Now()
	c.mu.Unlock()
	return true
}

// Get returns the cached JWKS, refetching when absent or older than MaxAge.
func (c *JWKSCache) Get(ctx context.Context) map[string]any {
	c.mu.Lock()
	stale := c.doc == nil || time.Since(c.at) >= c.MaxAge
	doc := c.doc
	c.mu.Unlock()
	if stale {
		c.Fetch(ctx)
		c.mu.Lock()
		doc = c.doc
		c.mu.Unlock()
	}
	return doc
}

// RefreshForKid refetches on an unknown kid at most once per KidMinGap.
func (c *JWKSCache) RefreshForKid(ctx context.Context) bool {
	c.mu.Lock()
	if !c.kidAt.IsZero() && time.Since(c.kidAt) < c.KidMinGap {
		c.mu.Unlock()
		return false
	}
	c.kidAt = time.Now()
	c.mu.Unlock()
	return c.Fetch(ctx)
}
