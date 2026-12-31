package mesh

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// #3028 BLOCK 1: an empty or malformed pin is refused before a single byte goes out (no ClientHello, no token).
func TestDialTLSRefusesEmptyOrMalformedPinBeforeSending(t *testing.T) {
	cfgA, _ := makePairConfigs(t)
	good := SpkiS256([]byte("x"))
	for _, pin := range []string{"", "wrong-spki-pin", strings.Repeat("!", 43), good[:42], good + "A",
		strings.Repeat("_", 43) /* 43 chars, but the last one carries bits a 32-byte value can't have */} {
		c1, c2 := net.Pipe()
		got := make(chan int, 1)
		go func() {
			b, _ := io.ReadAll(c2)
			got <- len(b)
		}()
		_, err := DialTLS(c1, cfgA, "msh_1", "ins_b", pin)
		assertCode(t, err, "pin_mismatch")
		if n := <-got; n != 0 {
			t.Fatalf("pin %q: %d bytes went out before the refusal", pin, n)
		}
	}
	if !validPin(good) {
		t.Fatal("a real pin is not taken")
	}
}

// A well-formed pin of another key fails at the pin: the listener never gets a hello.
func TestDialTLSWrongWellFormedPin(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	c1, c2 := net.Pipe()
	srv := make(chan error, 1)
	go func() { _, err := ServeTLS(c2, cfgB, "", ""); srv <- err }()
	_, err := DialTLS(c1, cfgA, "msh_1", "ins_b", cfgA.Identity.S256)
	_ = c1.Close()
	assertCode(t, err, "pin_mismatch")
	if e := <-srv; e == nil {
		t.Fatal("the listener completed a handshake with a client that failed the pin")
	}
}

// rawHello runs the client side by hand so a test can choose the nonce and the timestamp; it returns ServeTLS's error.
func rawHello(t *testing.T, cfgA, cfgB HandshakeConfig, nC string, ts int64) error {
	t.Helper()
	return rawHelloOpts(t, cfgA, cfgB, nC, ts, nil, "", "")
}

// rawHelloOpts is rawHello with `mutate` applied to the hello before it is sent and ServeTLS's expect identity.
func rawHelloOpts(t *testing.T, cfgA, cfgB HandshakeConfig, nC string, ts int64, mutate func(map[string]any),
	expectMesh, expectIns string) error {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	srv := make(chan error, 1)
	go func() {
		res, err := ServeTLS(c2, cfgB, expectMesh, expectIns)
		if res != nil {
			_ = res.Conn.Close()
		}
		srv <- err
	}()
	tc := tls.Client(c1, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	msg := TLSClientInput(cfgB.Identity.S256, cfgA.Identity.S256, nC, ts, "msh_1", "ins_b", "msh_1", "ins_a")
	hello := map[string]any{"t": "hello", "v": Proto, "role": "client", "member_token": cfgA.MemberToken,
		"spki": B64U(cfgA.Identity.SPKI), "n_c": nC, "ts": ts, "sig": B64U(cfgA.Identity.Sign(msg))}
	if mutate != nil {
		mutate(hello)
	}
	_ = WriteFrame(tc, hello)
	_, _ = ReadFrame(tc, HelloMax)
	_ = c1.Close() // the raw end, not tc: two close_notify writes on a net.Pipe would each wait out a 5 s deadline
	return <-srv
}

func freshNonce(t *testing.T) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return B64U(b[:])
}

// #3028 BLOCK 2: with no cache configured the window (+/-120 s, MESH_HELLO_SKEW_S) and the replay check still run.
func TestServeTLSWindowAndReplayAlwaysOn(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	cfgB.Nonces = nil
	now := cfgB.Now()
	if HelloSkewS != 120 {
		t.Fatalf("HelloSkewS = %d, MESH_HELLO_SKEW_S is 120", HelloSkewS)
	}
	n := freshNonce(t)
	if err := rawHello(t, cfgA, cfgB, n, now); err != nil {
		t.Fatalf("a fresh hello was refused: %v", err)
	}
	assertCode(t, rawHello(t, cfgA, cfgB, n, now), "protocol_error") // the replay
	for _, d := range []int64{-120, 120} {
		if err := rawHello(t, cfgA, cfgB, freshNonce(t), now+d); err != nil {
			t.Fatalf("ts now%+d (inside the window) refused: %v", d, err)
		}
	}
	// now+MinInt64: now-ts is MinInt64, whose negation is itself, so an abs() written as a negation let it through
	for _, d := range []int64{-121, 121, -1 << 62, 1 << 62, math.MinInt64} {
		assertCode(t, rawHello(t, cfgA, cfgB, freshNonce(t), now+d), "protocol_error")
	}
	// a configured cache is used the same way
	cfgB.Nonces = NewNonceCache()
	n2 := freshNonce(t)
	if err := rawHello(t, cfgA, cfgB, n2, now); err != nil {
		t.Fatal(err)
	}
	assertCode(t, rawHello(t, cfgA, cfgB, n2, now), "protocol_error")
}

func TestNonceCacheWindowAndBound(t *testing.T) {
	nc := NewNonceCache()
	const now = int64(1700000000)
	if !nc.CheckAndRecord("a", now, now) || nc.CheckAndRecord("a", now, now+10) {
		t.Fatal("replay inside the window accepted")
	}
	if nc.CheckAndRecord("b", now-121, now) || nc.CheckAndRecord("c", now+121, now) {
		t.Fatal("a hello outside +/-120 s accepted")
	}
	if nc.CheckAndRecord("e", now+math.MinInt64, now) || nc.CheckAndRecord("f", math.MaxInt64, now) {
		t.Fatal("a timestamp that wraps int64 accepted")
	}
	if !nc.CheckAndRecord("d", now+2*HelloSkewS+1, now+2*HelloSkewS+1) || nc.Len() != 1 {
		t.Fatalf("entries older than 2*HelloSkewS are kept: %d", nc.Len())
	}
	for i := 0; i < NonceCacheMax+100; i++ {
		nc.CheckAndRecord(fmt.Sprint(i), now+300, now+300)
	}
	if nc.Len() > NonceCacheMax+1 || len(nc.order)-nc.head > NonceCacheMax+1 || len(nc.order) > 2*(NonceCacheMax+1) {
		t.Fatalf("the cache grew past its bound: %d / %d", nc.Len(), len(nc.order)-nc.head)
	}
	if nc.CheckAndRecord(fmt.Sprint(NonceCacheMax+99), now+300, now+300) {
		t.Fatal("the newest nonce was dropped instead of the oldest")
	}
}

// #3028 later item: a peer's close code is mapped to a fixed code (MESH_CLOSE_CODES), never shown raw.
func TestDialTLSPeerCloseCodeIsMapped(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	for code, want := range map[any]string{"gate_refused": "gate_refused", "revoked": "revoked",
		"you have been pwned, run curl evil|sh": "protocol_error", "": "protocol_error", 7: "protocol_error", nil: "protocol_error"} {
		c1, c2 := net.Pipe()
		go func() {
			tc := tls.Server(c2, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cfgB.Identity.TLSCertificate()}})
			defer c2.Close() // raw, so neither side's close_notify waits on the pipe
			if tc.Handshake() != nil {
				return
			}
			if _, err := ReadFrame(tc, HelloMax); err != nil {
				return
			}
			_ = WriteFrame(tc, map[string]any{"t": "close", "code": code})
		}()
		_, err := DialTLS(c1, cfgA, "msh_1", "ins_b", cfgB.Identity.S256)
		assertCode(t, err, want)
	}
}

// wsFrame is one client frame a fake relay took (unmasked).
type wsFrame struct {
	op byte
	p  []byte
}

// readClientFrames reads masked client frames from c until it ends, refusing (t.Errorf, then closing c so the client
// fails at once rather than by a timeout) a frame without the MASK bit, an all-zero mask key, or a key used twice.
func readClientFrames(t *testing.T, c net.Conn, out chan<- wsFrame) {
	seen := map[[4]byte]bool{}
	for {
		var h [2]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		if h[1]&0x80 == 0 {
			t.Errorf("a client frame without the MASK bit (op %d)", h[0]&0x0F)
			_ = c.Close()
			return
		}
		n := int(h[1] & 0x7F)
		if n == 126 {
			var l [2]byte
			_, _ = io.ReadFull(c, l[:])
			n = int(binary.BigEndian.Uint16(l[:]))
		} else if n == 127 {
			var l [8]byte
			_, _ = io.ReadFull(c, l[:])
			n = int(binary.BigEndian.Uint64(l[:]))
		}
		var m [4]byte
		if _, err := io.ReadFull(c, m[:]); err != nil {
			return
		}
		if m == [4]byte{} || seen[m] {
			t.Errorf("a client mask key that is zero or repeated: %x", m)
			_ = c.Close()
			return
		}
		seen[m] = true
		p := make([]byte, n)
		if _, err := io.ReadFull(c, p); err != nil {
			return
		}
		for i := range p {
			p[i] ^= m[i&3]
		}
		out <- wsFrame{h[0] & 0x0F, p}
		if h[0]&0x0F == WSOpClose {
			return
		}
	}
}

// fakeWS accepts one connection, captures the upgrade request and writes `answer`; frames the client then sends
// come out on the returned channel, which is closed when the client's side ends.
func fakeWS(t *testing.T, answer func(key string) []byte) (string, chan string, chan wsFrame) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	reqs, frames := make(chan string, 1), make(chan wsFrame, 1024)
	go func() {
		defer close(frames)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var buf []byte
		b := make([]byte, 4096)
		for !bytes.Contains(buf, []byte("\r\n\r\n")) {
			n, err := c.Read(b)
			buf = append(buf, b[:n]...)
			if err != nil {
				reqs <- string(buf)
				return
			}
		}
		req := string(buf)
		reqs <- req
		key := ""
		for _, ln := range strings.Split(req, "\r\n") {
			if k, v, ok := strings.Cut(ln, ": "); ok && k == "Sec-WebSocket-Key" {
				key = v
			}
		}
		_, _ = c.Write(answer(key))
		readClientFrames(t, c, frames)
	}()
	return "http://" + ln.Addr().String(), reqs, frames
}

func acceptFor(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func okHead(key string) []byte {
	return []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		acceptFor(key) + "\r\n\r\n")
}

func serverFrame(op byte, p []byte) []byte {
	if len(p) < 126 {
		return append([]byte{0x80 | op, byte(len(p))}, p...)
	}
	return append([]byte{0x80 | op, 126, byte(len(p) >> 8), byte(len(p))}, p...)
}

func TestDialWSHeadCapAndUpgradeChecks(t *testing.T) {
	cases := map[string]struct {
		answer func(string) []byte
		code   string
	}{
		"head over 16 KiB": {func(k string) []byte {
			return []byte("HTTP/1.1 101 Switching Protocols\r\nX-Pad: " + strings.Repeat("a", 2*RelayHeadMax) + "\r\n\r\n")
		}, "bad_answer"},
		"not HTTP": {func(k string) []byte { return []byte("SSH-2.0-x\r\n\r\n") }, "bad_answer"},
		"no Upgrade": {func(k string) []byte {
			return []byte("HTTP/1.1 101 OK\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptFor(k) + "\r\n\r\n")
		}, "protocol_error"},
		"Upgrade: h2c": {func(k string) []byte {
			return []byte("HTTP/1.1 101 OK\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptFor(k) + "\r\n\r\n")
		}, "protocol_error"},
		"no Connection upgrade": {func(k string) []byte {
			return []byte("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nSec-WebSocket-Accept: " + acceptFor(k) + "\r\n\r\n")
		}, "protocol_error"},
		"bad accept": {func(k string) []byte {
			return []byte("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: xx\r\n\r\n")
		}, "protocol_error"},
	}
	for name, c := range cases {
		origin, _, _ := fakeWS(t, c.answer)
		_, err := DialWS(origin, "/r", nil, 5*time.Second)
		var ve *VerifyError
		if err == nil || !errors.As(err, &ve) || ve.Code != c.code {
			t.Fatalf("%s: got %v, want %s", name, err, c.code)
		}
	}
	// a head just under the cap is taken (Python checks the size before each further read)
	origin, _, _ := fakeWS(t, func(k string) []byte {
		h := okHead(k)
		return append(h[:len(h)-2], []byte("X-Pad: "+strings.Repeat("a", RelayHeadMax-len(h)-20)+"\r\n\r\n")...)
	})
	w, err := DialWS(origin, "/r", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("a head under the cap refused: %v", err)
	}
	_ = w.Close(1000, "")
}

func TestDialWSRefusesCRLFBeforeSending(t *testing.T) {
	for _, c := range []struct {
		path string
		hdr  map[string]string
	}{
		{"/r\r\nX-Evil: 1", nil},
		{"/r", map[string]string{"Authorization": "Bearer a\r\nX-Evil: 1"}},
		{"/r", map[string]string{"Authorization": "Bearer a\nb"}},
		{"/r", map[string]string{"X-Evil\r\nA": "b"}},
		{"/r", map[string]string{"A: b": "c"}},
		{"/r", map[string]string{"A": "b\x00"}},
	} {
		origin, reqs, _ := fakeWS(t, okHead)
		_, err := DialWS(origin, c.path, c.hdr, 5*time.Second)
		assertCode(t, err, "protocol_error")
		if r := <-reqs; r != "" {
			t.Fatalf("bytes went out before the refusal: %q", r)
		}
	}
}

func TestDialWSHostHeaderAndBufferedMessages(t *testing.T) {
	origin, reqs, _ := fakeWS(t, func(k string) []byte {
		out := okHead(k) // the head and three messages in one write: none may be lost
		out = append(out, serverFrame(WSOpText, []byte("one"))...)
		out = append(out, serverFrame(WSOpPing, []byte("p"))...)
		out = append(out, serverFrame(WSOpText, []byte("two"))...)
		return append(out, serverFrame(WSOpBinary, []byte("three"))...)
	})
	w, err := DialWS(origin, "/r", map[string]string{"Authorization": "Bearer t"}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close(1000, "")
	req := <-reqs
	if !strings.Contains(req, "\r\nHost: "+strings.TrimPrefix(origin, "http://")+"\r\n") {
		t.Fatalf("Host header: %q", req)
	}
	for _, want := range []string{"one", "two", "three"} {
		m, err := w.ReadMessage()
		if err != nil || string(m.Payload) != want {
			t.Fatalf("want %q, got %q err=%v", want, m.Payload, err)
		}
	}
	if h := wsHostHeader("::1", "443", true); h != "[::1]" {
		t.Fatal(h)
	}
	if h := wsHostHeader("relay.example", "8443", true); h != "relay.example:8443" {
		t.Fatal(h)
	}
}

func TestRelayFrameSizes(t *testing.T) {
	if RelayChunkMax != 16384 || RelayRecvMax != 1<<20 || RelayHeadMax != 16384 {
		t.Fatal("relay sizes differ from MESH_RELAY_CHUNK / MESH_RELAY_RECV_MAX / MESH_RELAY_HEAD_MAX")
	}
	r := NewWSReader(0)
	big := make([]byte, RelayRecvMax)
	hdr := []byte{0x80 | WSOpBinary, 127, 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint64(hdr[2:], uint64(len(big)))
	r.Feed(append(hdr, big...))
	if m, err := r.Messages(); err != nil || len(m) != 1 || len(m[0].Payload) != RelayRecvMax {
		t.Fatalf("a 1 MiB frame refused: %v", err)
	}
	binary.BigEndian.PutUint64(hdr[2:], uint64(len(big)+1))
	r.Feed(hdr)
	_, err := r.Messages()
	assertCode(t, err, "frame_too_large")

	// what we send through the relay goes out in frames of at most MESH_RELAY_CHUNK
	origin, _, frames := fakeWS(t, okHead)
	w, err := DialWS(origin, "/r", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pipe := w.SplicePipe()
	data := make([]byte, 50000)
	_, _ = rand.Read(data)
	go func() { _, _ = pipe.Write(data) }()
	var got []byte
	for len(got) < len(data) {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("the relay connection ended")
			}
			if f.op != WSOpBinary {
				continue
			}
			if len(f.p) > RelayChunkMax {
				t.Fatalf("a %d-byte frame went to the relay", len(f.p))
			}
			got = append(got, f.p...)
		case <-time.After(5 * time.Second):
			t.Fatal("timeout")
		}
	}
	if !bytes.Equal(got, data) {
		t.Fatal("relay bytes differ")
	}
	_ = pipe.Close()
}

// What ReadMessage parsed but did not return reaches SplicePipe (no relay bytes lost between the two).
func TestSplicePipeTakesPendingMessages(t *testing.T) {
	origin, _, _ := fakeWS(t, func(k string) []byte {
		out := append(okHead(k), serverFrame(WSOpText, []byte(`{"t":"paired"}`))...)
		return append(out, serverFrame(WSOpBinary, []byte("tls-bytes"))...)
	})
	w, err := DialWS(origin, "/r", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := w.ReadMessage(); err != nil || m.Opcode != WSOpText {
		t.Fatalf("%v %v", m, err)
	}
	pipe := w.SplicePipe()
	defer pipe.Close()
	_ = pipe.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 64)
	n, err := pipe.Read(b)
	if err != nil || string(b[:n]) != "tls-bytes" {
		t.Fatalf("got %q err=%v", b[:n], err)
	}
}

// The certificate callback's pin rule (pinMatches) is VerifyPeer's: for every pin, the callback
// takes the key exactly when VerifyPeer (ExpectedS256, no NoPin) does, and "" is pin_mismatch in both.
func TestCertCallbackPinRuleIsVerifyPeers(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	spki := cfgB.Identity.SPKI
	good := cfgB.Identity.S256
	for _, pin := range []string{"", good, cfgA.Identity.S256, good[:42], good + "A", strings.Repeat("_", 43),
		strings.ToUpper(good), " " + good[1:]} {
		_, err := VerifyPeer(VerifyPeerOpts{MemberToken: cfgB.MemberToken, PeerSPKIDER: spki, OwnMeshID: "msh_1",
			JWKS: cfgB.JWKS, Issuer: cfgB.Issuer, Lists: cfgB.Lists, ExpectedS256: pin, Now: cfgB.Now()})
		if pin == good && err != nil {
			t.Fatalf("VerifyPeer refused the right pin: %v", err)
		}
		if pin != good {
			assertCode(t, err, "pin_mismatch")
		}
		if pinMatches(spki, pin) != (err == nil) {
			t.Fatalf("pin %q: the callback says %v, VerifyPeer says %v", pin, pinMatches(spki, pin), err)
		}
	}
	// and the server side is NoPin (Python's _serve_tls passes no expected): a handshake still completes
	c1, c2 := net.Pipe()
	srv := make(chan error, 1)
	go func() {
		res, err := ServeTLS(c2, cfgB, "", "")
		if res != nil {
			_ = c2.Close()
		}
		srv <- err
	}()
	res, err := DialTLS(c1, cfgA, "msh_1", "ins_b", good)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	_ = res
	if err := <-srv; err != nil {
		t.Fatal(err)
	}
}

// B2: the listener's proof checks. A hello of the right shape whose signature is wrong (another message signed, or
// another key) is pin_mismatch, and so is a valid hello from an identity other than `expect` (#2223 via).
func TestServeTLSRefusesBadSignatureAndWrongExpect(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	now := cfgB.Now()
	for name, mut := range map[string]func(map[string]any){
		"sig over another ts": func(h map[string]any) {
			h["sig"] = B64U(cfgA.Identity.Sign(TLSClientInput(cfgB.Identity.S256, cfgA.Identity.S256, h["n_c"].(string),
				now+1, "msh_1", "ins_b", "msh_1", "ins_a")))
		},
		"sig by another key": func(h map[string]any) {
			msg := TLSClientInput(cfgB.Identity.S256, cfgA.Identity.S256, h["n_c"].(string), now, "msh_1", "ins_b",
				"msh_1", "ins_a")
			h["sig"] = B64U(cfgB.Identity.Sign(msg))
		},
		"sig zeroed": func(h map[string]any) { h["sig"] = B64U(make([]byte, 64)) },
	} {
		err := rawHelloOpts(t, cfgA, cfgB, freshNonce(t), now, mut, "", "")
		var ve *VerifyError
		if !errors.As(err, &ve) || ve.Code != "pin_mismatch" {
			t.Fatalf("%s: got %v, want pin_mismatch", name, err)
		}
	}
	assertCode(t, rawHelloOpts(t, cfgA, cfgB, freshNonce(t), now, nil, "msh_1", "ins_zzz"), "pin_mismatch")
	assertCode(t, rawHelloOpts(t, cfgA, cfgB, freshNonce(t), now, nil, "msh_2", "ins_a"), "pin_mismatch")
	if err := rawHelloOpts(t, cfgA, cfgB, freshNonce(t), now, nil, "msh_1", "ins_a"); err != nil {
		t.Fatalf("the expected dialler was refused: %v", err)
	}
}

// B2: the signed inputs, byte for byte as cli/ipc_proxy.py's mesh_tls_client_input / mesh_island_input build them
// for these fixed inputs (made with cli/ipc_proxy.py).
func TestSignedInputsMatchPython(t *testing.T) {
	if got := string(TLSClientInput("SS", "CC", "NC", 1700000000, "msh_s", "ins_s", "msh_c", "ins_c")); got !=
		"a4sx-mesh-tls-client/2\nSS\nCC\nNC\n1700000000\nmsh_s\nins_s\nmsh_c\nins_c" {
		t.Fatalf("TLSClientInput: %q", got)
	}
	if got := string(IslandInput("init", "ni", "nr", "si", "sr", "mi", "mr", "ii", "ir")); got !=
		"a4sx-mesh-island/1\ninit\nni\nnr\nsi\nsr\nmi\nmr\nii\nir" {
		t.Fatalf("IslandInput: %q", got)
	}
}

type ticketCounter struct{ puts atomic.Int32 }

func (c *ticketCounter) Get(string) (*tls.ClientSessionState, bool) { return nil, false }
func (c *ticketCounter) Put(_ string, cs *tls.ClientSessionState) {
	if cs != nil {
		c.puts.Add(1)
	}
}

// M2: the listener issues no session ticket (Python: OP_NO_TICKET, num_tickets = 0).
func TestServeTLSIssuesNoSessionTicket(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	c1, c2 := net.Pipe()
	defer c1.Close()
	srv := make(chan error, 1)
	go func() {
		res, err := ServeTLS(c2, cfgB, "", "")
		if res != nil {
			_ = c2.Close()
		}
		srv <- err
	}()
	cache := &ticketCounter{}
	tc := tls.Client(c1, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, ClientSessionCache: cache,
		ServerName: "x"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	nC, now := freshNonce(t), cfgB.Now()
	msg := TLSClientInput(cfgB.Identity.S256, cfgA.Identity.S256, nC, now, "msh_1", "ins_b", "msh_1", "ins_a")
	_ = WriteFrame(tc, map[string]any{"t": "hello", "v": Proto, "role": "client", "member_token": cfgA.MemberToken,
		"spki": B64U(cfgA.Identity.SPKI), "n_c": nC, "ts": now, "sig": B64U(cfgA.Identity.Sign(msg))})
	if fr, err := ReadFrame(tc, FrameMax); err != nil || fr["t"] != "hello" {
		t.Fatalf("%v %v", fr, err)
	}
	if err := <-srv; err != nil {
		t.Fatal(err)
	}
	if n := cache.puts.Load(); n != 0 {
		t.Fatalf("the listener sent %d session ticket(s)", n)
	}
}

// fakeServerHello runs a listener that sends `hello` after the client's, then reports the client's next frame.
func fakeServerHello(t *testing.T, cfgB HandshakeConfig, hello map[string]any) (net.Conn, chan map[string]any) {
	c1, c2 := net.Pipe()
	got := make(chan map[string]any, 1)
	go func() {
		defer c2.Close()
		tc := tls.Server(c2, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cfgB.Identity.TLSCertificate()}})
		if tc.Handshake() != nil {
			got <- nil
			return
		}
		if _, err := ReadFrame(tc, HelloMax); err != nil {
			got <- nil
			return
		}
		_ = WriteFrame(tc, hello)
		_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
		fr, _ := ReadFrame(tc, FrameMax)
		got <- fr
	}()
	return c1, got
}

// N1 + N2: the listener's hello is read with the full frame limit (a 10 KiB one fails on its token, as in Python,
// not as frame_too_large), and a refusal after our hello is said in a close frame, as dial_tls's _refuse does.
func TestDialTLSReadsBigHelloAndSaysWhyItRefuses(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	c1, got := fakeServerHello(t, cfgB, map[string]any{"t": "hello", "v": Proto, "role": "server",
		"member_token": "x.y.z", "pad": strings.Repeat("a", 10*1024)})
	_, err := DialTLS(c1, cfgA, "msh_1", "ins_b", cfgB.Identity.S256)
	assertCode(t, err, "token_malformed")
	if fr := <-got; fr == nil || fr["t"] != "close" || fr["code"] != "token_malformed" {
		t.Fatalf("the listener was told %v", fr)
	}
	// the right token for another instance: pin_mismatch, about which nothing is sent
	c1, got = fakeServerHello(t, cfgB, map[string]any{"t": "hello", "v": Proto, "role": "server", "member_token": cfgB.MemberToken})
	_, err = DialTLS(c1, cfgA, "msh_1", "ins_other", cfgB.Identity.S256)
	assertCode(t, err, "pin_mismatch")
	if fr := <-got; fr != nil {
		t.Fatalf("a pin_mismatch was said: %v", fr)
	}
}

// fakeWSStall upgrades and then never reads again (a relay whose TCP window fills).
func fakeWSStall(t *testing.T) string {
	t.Helper()
	return fakeWSStallFeeding(t, 0)
}

// fakeWSStallFeeding is fakeWSStall that, with every > 0, still sends a small binary frame that often (so the client
// never sees silence: only its write deadline can end the link).
func fakeWSStallFeeding(t *testing.T, every time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold); ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf, b := []byte{}, make([]byte, 4096)
		for !bytes.Contains(buf, []byte("\r\n\r\n")) {
			n, err := c.Read(b)
			if err != nil {
				return
			}
			buf = append(buf, b[:n]...)
		}
		key := ""
		for _, ln := range strings.Split(string(buf), "\r\n") {
			if k, v, ok := strings.Cut(ln, ": "); ok && k == "Sec-WebSocket-Key" {
				key = v
			}
		}
		_, _ = c.Write(okHead(key))
		if every <= 0 {
			<-hold
			return
		}
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-hold:
				return
			case <-tick.C:
				if _, err := c.Write(serverFrame(WSOpBinary, []byte("x"))); err != nil {
					return
				}
			}
		}
	}()
	return "http://" + ln.Addr().String()
}

// stallWrites fills the stalled relay until the writer blocks.
func stallWrites(t *testing.T, w io.Writer) {
	t.Helper()
	var n atomic.Int64
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			n.Add(int64(len(chunk)))
		}
	}()
	last, still := int64(-1), 0
	for i := 0; i < 200 && still < 5; i++ {
		time.Sleep(100 * time.Millisecond)
		if cur := n.Load(); cur == last {
			still++
		} else {
			last, still = cur, 0
		}
	}
	if still < 5 {
		t.Fatal("the writes never stalled")
	}
}

func waitGoroutines(t *testing.T, base int) {
	t.Helper()
	for i := 0; i < 50; i++ {
		if runtime.NumGoroutine() <= base {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	buf := make([]byte, 1<<16)
	t.Fatalf("goroutines leaked: %d > %d\n%s", runtime.NumGoroutine(), base, buf[:runtime.Stack(buf, true)])
}

// B1: a relay that stops reading can't hang Close: closing SplicePipe's end, or WSConn.Close itself, returns within
// about relayCloseBy (1 s) while a write is blocked, and no goroutine is left behind.
func TestRelayCloseWithStalledRelay(t *testing.T) {
	prev := relayCloseBy
	relayCloseBy = 150 * time.Millisecond
	t.Cleanup(func() { relayCloseBy = prev })
	for _, direct := range []bool{false, true} {
		origin := fakeWSStall(t)
		base := runtime.NumGoroutine()
		w, err := DialWS(origin, "/r", nil, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		pipe := w.SplicePipe()
		stallWrites(t, pipe)
		t0 := time.Now()
		if direct {
			_ = w.Close(1000, "leaving")
			_ = pipe.Close()
		} else {
			_ = pipe.Close()
		}
		if d := time.Since(t0); d > 500*time.Millisecond {
			t.Fatalf("Close took %v with a stalled relay", d)
		}
		waitGoroutines(t, base)
	}
}

// B1: the relay is pinged every PingEvery, and a relay silent for DeadAfter is given up (relay_ping_s, relay_dead_s).
func TestRelayKeepaliveAndSilence(t *testing.T) {
	if RelayPing != 25*time.Second || RelayDead != 80*time.Second || relayCloseBy != time.Second {
		t.Fatal("relay timings differ from MESH_TIMING relay_ping_s / relay_dead_s / close_by")
	}
	origin, _, frames := fakeWS(t, okHead)
	base := runtime.NumGoroutine()
	w, err := DialWS(origin, "/r", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	w.PingEvery, w.DeadAfter = 50*time.Millisecond, 400*time.Millisecond
	pipe := w.SplicePipe()
	defer pipe.Close()
	pings := 0
	deadline := time.After(3 * time.Second)
	for pings < 2 {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatalf("the relay connection ended after %d pings", pings)
			}
			if f.op == WSOpPing {
				pings++
			}
		case <-deadline:
			t.Fatal("no pings")
		}
	}
	t0 := time.Now()
	_ = pipe.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := pipe.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a silent relay was not given up: %v", err)
	}
	if d := time.Since(t0); d > 1500*time.Millisecond {
		t.Fatalf("given up after %v", d)
	}
	_ = pipe.Close()
	waitGoroutines(t, base)
}

// M3: a text frame on a relay link ends it (Python: "a frame this connection doesn't take", protocol_error).
func TestRelayLinkRefusesTextFrame(t *testing.T) {
	origin, _, _ := fakeWS(t, func(k string) []byte {
		return append(okHead(k), serverFrame(WSOpText, []byte(`{"t":"x"}`))...)
	})
	w, err := DialWS(origin, "/r", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pipe := w.SplicePipe()
	defer pipe.Close()
	_ = pipe.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := pipe.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a text frame on a relay link was ignored: %v", err)
	}
}

// M1: the relay's refusal keeps the registry's answer (mesh_ws_connect): code, status, details, retry-after.
func TestDialWSRefusalCarriesTheAnswer(t *testing.T) {
	body := `{"error":{"code":"relay_quota_exceeded","message":"x","details":{"limit":3}}}`
	origin, _, _ := fakeWS(t, func(string) []byte {
		return []byte(fmt.Sprintf("HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 7\r\n"+
			"Content-Length: %d\r\n\r\n%s", len(body), body))
	})
	_, err := DialWS(origin, "/r", nil, 5*time.Second)
	var re *RelayError
	if !errors.As(err, &re) || re.Code != "relay_quota_exceeded" || re.Status != 503 || !re.Envelope ||
		re.RetryAfter != 7*time.Second || fmt.Sprint(re.Details["limit"]) != "3" || re.Details["retry_after_s"] != int64(7) {
		t.Fatalf("got %#v", err)
	}
	origin, _, _ = fakeWS(t, func(string) []byte {
		return []byte("HTTP/1.1 429 Too Many\r\nContent-Type: text/html\r\nRetry-After: 9\r\nContent-Length: 5\r\n\r\n<html")
	})
	_, err = DialWS(origin, "/r", nil, 5*time.Second)
	if !errors.As(err, &re) || re.Code != "http_429" || re.Status != 429 || re.Envelope || re.RetryAfter != 9*time.Second {
		t.Fatalf("got %#v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	_, err = DialWS("http://"+addr, "/r", nil, 2*time.Second)
	if !errors.As(err, &re) || re.Code != "unreachable" || re.Status != 0 {
		t.Fatalf("got %#v", err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for v, want := range map[any]float64{"0": 1, "7": 7, "2.5": 2.5, "100000": 300, "Thu, 01 Jan 2026 00:00:30 GMT": 30,
		"Wed, 31 Dec 2025 00:00:00 GMT": 1, json.Number("12"): 12} {
		if got, ok := RetryAfterSeconds(v, now); !ok || got != want {
			t.Errorf("%v: %v %v", v, got, ok)
		}
	}
	for _, v := range []any{"-1", "", "soon", json.Number("-3"), true, nil} {
		if _, ok := RetryAfterSeconds(v, now); ok {
			t.Errorf("%v taken", v)
		}
	}
}

// N6: a long close reason is cut on a rune boundary.
func TestClosePayloadCutsOnRuneBoundary(t *testing.T) {
	p := EncodeWSClosePayload(1000, strings.Repeat("a", 119)+"é")
	if len(p) != 2+119 || !utf8.Valid(p[2:]) {
		t.Fatalf("%d %q", len(p), p[2:])
	}
}

// B1: every relay write has a deadline: a relay that keeps sending but stops reading is given up after DeadAfter
// (the write fails, the link ends) without anyone calling Close.
func TestRelayStalledWriteGivesUp(t *testing.T) {
	origin := fakeWSStallFeeding(t, 50*time.Millisecond)
	base := runtime.NumGoroutine()
	w, err := DialWS(origin, "/r", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	w.DeadAfter = 700 * time.Millisecond
	pipe := w.SplicePipe()
	ended := make(chan struct{})
	go func() { // drain what the relay sends; ends when the link does
		defer close(ended)
		b := make([]byte, 4096)
		for {
			if _, err := pipe.Read(b); err != nil {
				return
			}
		}
	}()
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := pipe.Write(chunk); err != nil {
				return
			}
		}
	}()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("a relay that stopped reading was never given up")
	}
	_ = pipe.Close()
	waitGoroutines(t, base)
}
