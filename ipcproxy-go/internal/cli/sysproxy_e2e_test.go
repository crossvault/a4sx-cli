package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func selfSignedTLSServer(t *testing.T, dnsName string, h http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pool
}

func TestTransportRoutesHTTPAndHTTPSThroughSystemProxyAndBypassesLoopback(t *testing.T) {
	origTransport := Transport
	t.Cleanup(func() {
		Transport = origTransport
	})

	baseTr, ok := Transport.(*http.Transport)
	if !ok || baseTr.Proxy == nil {
		t.Fatalf("cli.Transport must be *http.Transport with Proxy configured, got %T", Transport)
	}

	const tlsHost = "tls-target.invalid"
	var tlsTargetHits atomic.Int32
	tlsSrv, tlsRoots := selfSignedTLSServer(t, tlsHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsTargetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"via":"https-proxy","path":"`+r.URL.Path+`"}`)
	}))
	tlsAddr := tlsSrv.Listener.Addr().String()

	var httpProxyHits atomic.Int32
	var connectHits atomic.Int32
	var connectTarget atomic.Value
	var lastHTTPURL atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectHits.Add(1)
			connectTarget.Store(r.Host)
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			upstream, err := net.DialTimeout("tcp", tlsAddr, 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			clientConn, buf, err := hj.Hijack()
			if err != nil {
				_ = upstream.Close()
				return
			}
			_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = buf.Flush()
			go func() {
				defer upstream.Close()
				defer clientConn.Close()
				_, _ = io.Copy(upstream, clientConn)
			}()
			go func() {
				defer upstream.Close()
				defer clientConn.Close()
				_, _ = io.Copy(clientConn, upstream)
			}()
			return
		}
		httpProxyHits.Add(1)
		lastHTTPURL.Store(r.URL.String())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"via":"http-proxy"}`)
	}))
	defer proxy.Close()

	pu, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	restore := OverrideProxySourcesForTest(
		func() (SystemProxyConfig, error) {
			return SystemProxyConfig{
				Enabled:  true,
				Server:   pu.Host,
				Override: "*.bypass.invalid;<local>",
			}, nil
		},
		func(string) string { return "" },
		func(*http.Request) (*url.URL, error) { return nil, nil },
	)
	defer restore()

	// 1. Outbound HTTP request via real cli.Transport routes through system proxy.
	httpReq, err := http.NewRequest(http.MethodGet, "http://http-target.invalid/v1/ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	httpClient := &http.Client{Transport: Transport, Timeout: 5 * time.Second}
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP via system proxy failed: %v", err)
	}
	body, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != 200 || string(body) != `{"via":"http-proxy"}` {
		t.Fatalf("HTTP response: status=%d body=%q", httpResp.StatusCode, string(body))
	}
	if httpProxyHits.Load() != 1 {
		t.Fatalf("HTTP proxy hits = %d, want 1", httpProxyHits.Load())
	}
	if got, _ := lastHTTPURL.Load().(string); got != "http://http-target.invalid/v1/ping" {
		t.Fatalf("proxy saw HTTP URL %q, want http://http-target.invalid/v1/ping", got)
	}

	// 2. Outbound HTTPS request via cli.Call + cloned cli.Transport (preserving Proxy)
	//    tunnels through CONNECT on the system proxy and verifies the leaf TLS cert.
	trClone := baseTr.Clone()
	trClone.TLSClientConfig = &tls.Config{RootCAs: tlsRoots, ServerName: tlsHost}
	trClone.ForceAttemptHTTP2 = false
	defer trClone.CloseIdleConnections()
	Transport = trClone

	res := Call(Request{Method: http.MethodGet, Base: tlsHost, Path: "/v1/ping", Timeout: 5 * time.Second})
	if res.Status != 200 {
		t.Fatalf("HTTPS Call via CONNECT proxy failed: status=%d body=%v", res.Status, res.Body)
	}
	if connectHits.Load() != 1 || tlsTargetHits.Load() != 1 {
		t.Fatalf("CONNECT hits=%d tlsTargetHits=%d, want 1 and 1", connectHits.Load(), tlsTargetHits.Load())
	}
	if got, _ := connectTarget.Load().(string); got != tlsHost+":443" {
		t.Fatalf("CONNECT target = %q, want %q", got, tlsHost+":443")
	}

	// 3. ProxyOverride rules skip the proxy on cli.Transport.Proxy.
	for _, bypassURL := range []string{"https://svc.bypass.invalid/v1", "http://intranet/v1"} {
		req, _ := http.NewRequest(http.MethodGet, bypassURL, nil)
		if got, err := baseTr.Proxy(req); err != nil || got != nil {
			t.Fatalf("ProxyOverride %s: got (%v, %v), want (nil, nil)", bypassURL, got, err)
		}
	}

	// 4. Loopback request via real cli.Transport bypasses the system proxy completely.
	Transport = origTransport
	var directHits atomic.Int32
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"via":"direct"}`)
	}))
	defer direct.Close()
	du, err := url.Parse(direct.URL)
	if err != nil {
		t.Fatal(err)
	}
	loopRes := Call(Request{Method: http.MethodGet, Base: du.Host, Path: "/local", Timeout: 5 * time.Second})
	if loopRes.Status != 200 {
		t.Fatalf("loopback Call failed: status=%d body=%v", loopRes.Status, loopRes.Body)
	}
	if directHits.Load() != 1 {
		t.Fatalf("loopback direct hits = %d, want 1", directHits.Load())
	}
	if httpProxyHits.Load() != 1 || connectHits.Load() != 1 {
		t.Fatalf("loopback leaked to proxy: httpHits=%d connectHits=%d", httpProxyHits.Load(), connectHits.Load())
	}
}
