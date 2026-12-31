package cli

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

type errRoundTripper struct {
	err error
}

func (e errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}

type bodyErrRoundTripper struct {
	status int
	err    error
}

type x5ErrReadCloser struct {
	err error
}

func (e x5ErrReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e x5ErrReadCloser) Close() error             { return nil }

func (b bodyErrRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: b.status,
		Header:     make(http.Header),
		Body:       x5ErrReadCloser{err: b.err},
	}, nil
}

func TestCallRejectsCaptivePortalHTMLAndEmpty200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Sign in to Wi-Fi</body></html>"))
		case "/empty200":
			w.WriteHeader(http.StatusOK)
		case "/whitespace200":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("   \n\t  "))
		case "/array200":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"unexpected":"array"}]`))
		case "/empty204":
			w.WriteHeader(http.StatusNoContent)
		case "/html502":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html>502 Bad Gateway</html>"))
		case "/valid201":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()
	base := strings.TrimPrefix(srv.URL, "http://")

	for _, path := range []string{"/html", "/empty200", "/whitespace200", "/array200"} {
		r := Call(Request{Method: "GET", Base: base, Path: path, Timeout: 5 * time.Second})
		if r.Status != 0 {
			t.Fatalf("%s: expected Status 0, got %d (body=%#v)", path, r.Status, r.Body)
		}
		code, msg := ServerError(r.Body)
		if code != "server_error" || msg != HTTPNotServerText {
			t.Fatalf("%s: got (%q, %q), want (%q, %q)", path, code, msg, "server_error", HTTPNotServerText)
		}
	}

	r204 := Call(Request{Method: "DELETE", Base: base, Path: "/empty204", Timeout: 5 * time.Second})
	if r204.Status != 204 {
		t.Fatalf("empty204: expected Status 204, got %d", r204.Status)
	}
	if _, ok := r204.Body.(Obj); !ok {
		t.Fatalf("empty204: expected empty Obj, got %#v", r204.Body)
	}

	r502 := Call(Request{Method: "GET", Base: base, Path: "/html502", Timeout: 5 * time.Second})
	if r502.Status != 502 {
		t.Fatalf("html502: expected Status 502, got %d", r502.Status)
	}

	r201 := Call(Request{Method: "POST", Base: base, Path: "/valid201", Body: Obj{}, Timeout: 5 * time.Second})
	if r201.Status != 201 {
		t.Fatalf("valid201: expected Status 201, got %d", r201.Status)
	}
}

func TestCallDroppedMutatingRequestWarnsUncertainOutcome(t *testing.T) {
	// Real TCP server that reads the POST body and closes without sending a response.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			_ = conn.Close()
		}
	}()

	r := Call(Request{Method: "POST", Base: ln.Addr().String(), Path: "/meshes", Body: Obj{{K: "name", V: "test"}}, Timeout: 5 * time.Second})
	if r.Status != 0 {
		t.Fatalf("expected Status 0 on dropped POST, got %d", r.Status)
	}
	code, msg := ServerError(r.Body)
	if code != "network_error" {
		t.Fatalf("expected network_error, got %q (%q)", code, msg)
	}
	if !strings.Contains(msg, HTTPDroppedMutatingText) {
		t.Fatalf("expected dropped mutating warning %q in %q", HTTPDroppedMutatingText, msg)
	}

	// Dropped GET must NOT carry the mutating warning.
	rg := Call(Request{Method: "GET", Base: ln.Addr().String(), Path: "/meshes", Timeout: 5 * time.Second})
	_, gmsg := ServerError(rg.Body)
	if strings.Contains(gmsg, HTTPDroppedMutatingText) {
		t.Fatalf("GET must not include mutating warning: %q", gmsg)
	}

	// Mid-body read error on PUT must include the mutating warning.
	oldRT := Transport
	t.Cleanup(func() { Transport = oldRT })
	Transport = bodyErrRoundTripper{status: 200, err: io.ErrUnexpectedEOF}
	rp := Call(Request{Method: "PUT", Base: "example.invalid", Path: "/meshes/msh_1/policy", Body: Obj{}, Timeout: 5 * time.Second})
	_, pmsg := ServerError(rp.Body)
	if !strings.Contains(pmsg, HTTPDroppedMutatingText) {
		t.Fatalf("mid-body PUT error must include mutating warning: %q", pmsg)
	}

	// Pre-connect dial refusal on POST must NOT include the mutating warning.
	Transport = errRoundTripper{err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}}
	rd := Call(Request{Method: "POST", Base: "example.invalid", Path: "/meshes", Body: Obj{}, Timeout: 5 * time.Second})
	_, dmsg := ServerError(rd.Body)
	if strings.Contains(dmsg, HTTPDroppedMutatingText) {
		t.Fatalf("pre-connect dial error must not include mutating warning: %q", dmsg)
	}

	// DNS error on POST must NOT include the mutating warning.
	Transport = errRoundTripper{err: &net.DNSError{Err: "no such host", Name: "example.invalid"}}
	rn := Call(Request{Method: "POST", Base: "example.invalid", Path: "/meshes", Body: Obj{}, Timeout: 5 * time.Second})
	_, nmsg := ServerError(rn.Body)
	if strings.Contains(nmsg, HTTPDroppedMutatingText) {
		t.Fatalf("DNS error must not include mutating warning: %q", nmsg)
	}

	// Connection reset after connect on PATCH must include the mutating warning.
	Transport = errRoundTripper{err: &net.OpError{Op: "read", Net: "tcp", Err: errors.Join(syscall.ECONNRESET)}}
	rr := Call(Request{Method: "PATCH", Base: "example.invalid", Path: "/meshes/msh_1/instances/ins_1", Body: Obj{}, Timeout: 5 * time.Second})
	_, rmsg := ServerError(rr.Body)
	if !strings.Contains(rmsg, HTTPDroppedMutatingText) {
		t.Fatalf("post-connect reset on PATCH must include mutating warning: %q", rmsg)
	}
}

func TestCallOversizedResponseReturnsTooLargeError(t *testing.T) {
	oldMax := HTTPMaxBodyBytes
	HTTPMaxBodyBytes = 64
	t.Cleanup(func() { HTTPMaxBodyBytes = oldMax })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/too-big":
			_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("a", 80) + `"}`))
		case "/exact-fit":
			// Exactly 64 bytes of valid JSON.
			_, _ = w.Write([]byte(`{"data":"` + strings.Repeat("a", 53) + `"}`))
		}
	}))
	defer srv.Close()
	base := strings.TrimPrefix(srv.URL, "http://")

	rBig := Call(Request{Method: "GET", Base: base, Path: "/too-big", Timeout: 5 * time.Second})
	if rBig.Status != 0 {
		t.Fatalf("expected Status 0 on oversized body, got %d", rBig.Status)
	}
	code, msg := ServerError(rBig.Body)
	if code != "response_too_large" || msg != HTTPResponseTooLargeText {
		t.Fatalf("got (%q, %q), want (%q, %q)", code, msg, "response_too_large", HTTPResponseTooLargeText)
	}

	rFit := Call(Request{Method: "GET", Base: base, Path: "/exact-fit", Timeout: 5 * time.Second})
	if rFit.Status != 200 {
		t.Fatalf("expected Status 200 on exact-limit body, got %d (body=%#v)", rFit.Status, rFit.Body)
	}
}
