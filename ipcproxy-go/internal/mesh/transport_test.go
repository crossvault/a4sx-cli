package mesh

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func makePairConfigs(t *testing.T) (HandshakeConfig, HandshakeConfig) {
	t.Helper()
	now := int64(1700000000)
	iss := "https://sessionexchange.com"
	priv, jwk := makeRSAJWK(t, "k1", 2048)
	jwks := map[string]any{"keys": []any{jwk}}

	idA, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	idB, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	revJWS := signJWS(t, priv,
		map[string]any{"alg": "RS256", "typ": RevocationsTyp, "kid": "k1"},
		map[string]any{
			"iss": iss, "aud": "msh_1", "iat": now - 10, "exp": now + 600,
			"seq": 1, "mesh_status": "active", "entries": []any{}, "feds": map[string]any{}, "kids_revoked": []any{},
		},
	)
	rl, err := VerifyRevocationList(revJWS, jwks, iss, "msh_1", nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	tokA := signJWS(t, priv,
		map[string]any{"alg": "RS256", "typ": MemberTyp, "kid": "k1"},
		map[string]any{
			"iss": iss, "aud": "msh_1", "sub": "ins_a", "mbr": "mbr_a", "role": "member",
			"aid": idA.Aid, "cnf": map[string]any{"spki_s256": idA.S256}, "iat": now - 5, "exp": now + 300,
		},
	)
	tokB := signJWS(t, priv,
		map[string]any{"alg": "RS256", "typ": MemberTyp, "kid": "k1"},
		map[string]any{
			"iss": iss, "aud": "msh_1", "sub": "ins_b", "mbr": "mbr_b", "role": "member",
			"aid": idB.Aid, "cnf": map[string]any{"spki_s256": idB.S256}, "iat": now - 5, "exp": now + 300,
		},
	)
	lists := map[string]*RevocationList{"msh_1": rl}
	cfgA := HandshakeConfig{
		Identity: idA, MeshID: "msh_1", InstanceID: "ins_a", MemberToken: tokA,
		JWKS: jwks, Issuer: iss, Lists: lists, Nonces: NewNonceCache(),
		Timeout: 5 * time.Second, Now: func() int64 { return now },
	}
	cfgB := HandshakeConfig{
		Identity: idB, MeshID: "msh_1", InstanceID: "ins_b", MemberToken: tokB,
		JWKS: jwks, Issuer: iss, Lists: lists, Nonces: NewNonceCache(),
		Timeout: 5 * time.Second, Now: func() int64 { return now },
	}
	return cfgA, cfgB
}

func TestMutualTLS13HandshakePinMismatchAndGateRefused(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)

	// 1. Happy path bidirectional TLS 1.3 handshake + framed message exchange
	c1, c2 := net.Pipe()
	srvDone := make(chan *HandshakeResult, 1)
	srvErr := make(chan error, 1)
	go func() {
		res, err := ServeTLS(c2, cfgB, "", "")
		srvErr <- err
		srvDone <- res
	}()
	cliRes, err := DialTLS(c1, cfgA, "msh_1", "ins_b", cfgB.Identity.S256)
	if err != nil {
		t.Fatalf("DialTLS failed: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("ServeTLS failed: %v", err)
	}
	srvRes := <-srvDone
	defer cliRes.Conn.Close()
	defer srvRes.Conn.Close()

	if cliRes.Peer.Sub != "ins_b" || srvRes.Peer.Sub != "ins_a" || !cliRes.PeerUpgrades || !srvRes.PeerUpgrades {
		t.Fatalf("unexpected handshake results: cli=%+v srv=%+v", cliRes.Peer, srvRes.Peer)
	}
	go func() {
		_ = WriteFrame(cliRes.Conn, map[string]any{"t": "msg", "m": map[string]any{"body": "hello-mesh"}})
	}()
	got, err := ReadFrame(srvRes.Conn, FrameMax)
	if err != nil || got["t"] != "msg" {
		t.Fatalf("ReadFrame failed: got=%+v err=%v", got, err)
	}

	// 2. Pin mismatch: client rejects before sending hello
	p1, p2 := net.Pipe()
	srvDone2 := make(chan struct{})
	go func() { _, _ = ServeTLS(p2, cfgB, "", ""); close(srvDone2) }()
	_, err = DialTLS(p1, cfgA, "msh_1", "ins_b", "wrong-spki-pin")
	_ = p1.Close()
	_ = p2.Close()
	<-srvDone2
	assertCode(t, err, "pin_mismatch")

	// 3. Gate refused -> client receives gate_refused close frame with no server token leaked
	cfgB.GateAllow = func(_, _ string) bool { return false }
	g1, g2 := net.Pipe()
	srvDone3 := make(chan struct{})
	go func() { _, _ = ServeTLS(g2, cfgB, "", ""); close(srvDone3) }()
	_, err = DialTLS(g1, cfgA, "msh_1", "ins_b", cfgB.Identity.S256)
	_ = g1.Close()
	_ = g2.Close()
	<-srvDone3
	assertCode(t, err, "gate_refused")
}

func TestWSReaderStrictValidationAndFragmentation(t *testing.T) {
	r := NewWSReader(1024)
	// Unmasked fragmented server binary message: frag1 ("hel") + cont ("lo") with an interleaved ping
	f1 := append([]byte{WSOpBinary, 3}, []byte("hel")...)
	ping := append([]byte{0x80 | WSOpPing, 2}, []byte("hi")...)
	f2 := append([]byte{0x80 | WSOpCont, 2}, []byte("lo")...)
	r.Feed(append(append(f1, ping...), f2...))
	msgs, err := r.Messages()
	if err != nil || len(msgs) != 2 {
		t.Fatalf("got msgs=%+v err=%v", msgs, err)
	}
	if msgs[0].Opcode != WSOpPing || string(msgs[0].Payload) != "hi" {
		t.Fatalf("expected interleaved ping first, got %+v", msgs[0])
	}
	if msgs[1].Opcode != WSOpBinary || string(msgs[1].Payload) != "hello" {
		t.Fatalf("expected reassembled 'hello', got %+v", msgs[1])
	}

	// Masked server frame must fail closed as protocol_error
	r2 := NewWSReader(1024)
	r2.Feed([]byte{0x80 | WSOpBinary, 0x80 | 1, 1, 2, 3, 4, 'x'})
	_, err = r2.Messages()
	assertCode(t, err, "protocol_error")
}

func TestTLS13HandshakeOverWebSocketRelaySplicePipe(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)

	// Minimal in-process RFC 6455 binary relay server bridging a hijacked WS connection to ServeTLS.
	srvResCh := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + wsGUID))
		acc := base64.StdEncoding.EncodeToString(sum[:])
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n")
		_ = rw.Flush()

		// Bridge masked client frames <-> unmasked server frames to ServeTLS over a net.Pipe()
		peerA, peerB := net.Pipe()
		go func() {
			res, err := ServeTLS(peerB, cfgB, "", "")
			srvResCh <- err
			if res != nil {
				defer res.Conn.Close()
				if fr, err := ReadFrame(res.Conn, FrameMax); err == nil && fr["t"] == "ping" {
					_ = WriteFrame(res.Conn, map[string]any{"t": "pong"})
				}
			}
		}()
		// peerA -> WS client (unmasked binary server frames)
		go func() {
			buf := make([]byte, 32*1024)
			for {
				n, err := peerA.Read(buf)
				if n > 0 {
					var hdr bytes.Buffer
					hdr.WriteByte(0x80 | WSOpBinary)
					if n < 126 {
						hdr.WriteByte(byte(n))
					} else {
						hdr.WriteByte(126)
						_ = binary.Write(&hdr, binary.BigEndian, uint16(n))
					}
					hdr.Write(buf[:n])
					if _, werr := conn.Write(hdr.Bytes()); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		// WS client (masked) -> peerA; every frame must carry the MASK bit and a fresh non-zero key
		br := bufio.NewReader(conn)
		seenMask := map[[4]byte]bool{}
		for {
			var h2 [2]byte
			if _, err := io.ReadFull(br, h2[:]); err != nil {
				_ = peerA.Close()
				return
			}
			op := h2[0] & 0x0F
			n := int(h2[1] & 0x7F)
			if h2[1]&0x80 == 0 {
				t.Errorf("a client frame without the MASK bit")
				_ = peerA.Close()
				return
			}
			if n == 126 {
				var l2 [2]byte
				if _, err := io.ReadFull(br, l2[:]); err != nil {
					return
				}
				n = int(binary.BigEndian.Uint16(l2[:]))
			}
			var mask [4]byte
			if _, err := io.ReadFull(br, mask[:]); err != nil {
				return
			}
			if mask == [4]byte{} || seenMask[mask] {
				t.Errorf("a client mask key that is zero or repeated: %x", mask)
				_ = peerA.Close()
				return
			}
			seenMask[mask] = true
			payload := make([]byte, n)
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
			if op == WSOpBinary {
				if _, err := peerA.Write(payload); err != nil {
					return
				}
			} else if op == WSOpClose {
				_ = peerA.Close()
				return
			}
		}
	}))
	defer srv.Close()

	ws, err := DialWS(srv.URL, "/meshes/msh_1/relay/dial", nil, 5*time.Second)
	if err != nil {
		t.Fatalf("DialWS failed: %v", err)
	}
	pipe := ws.SplicePipe()
	cliRes, err := DialTLS(pipe, cfgA, "msh_1", "ins_b", cfgB.Identity.S256)
	if err != nil {
		t.Fatalf("DialTLS over WS relay failed: %v", err)
	}
	defer cliRes.Conn.Close()
	if err := <-srvResCh; err != nil {
		t.Fatalf("ServeTLS over WS relay failed: %v", err)
	}
	if err := WriteFrame(cliRes.Conn, map[string]any{"t": "ping"}); err != nil {
		t.Fatal(err)
	}
	pong, err := ReadFrame(cliRes.Conn, FrameMax)
	if err != nil || pong["t"] != "pong" {
		t.Fatalf("expected pong over WS-relayed TLS 1.3 link, got %+v err=%v", pong, err)
	}
}
