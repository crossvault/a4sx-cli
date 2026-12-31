package mesh

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func newTestTLSPair(t *testing.T) (*tls.Conn, *tls.Conn) {
	t.Helper()
	c1, c2 := net.Pipe()
	cli := tls.Client(c1, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	srv := tls.Server(c2, &tls.Config{Certificates: []tls.Certificate{ruTestCert(t)}, MinVersion: tls.VersionTLS13})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("cli handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("srv handshake: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
		_ = cli.Close()
	})
	return srv, cli
}

func newTestMeshLink(conn *tls.Conn) *MeshLink {
	ml := &MeshLink{
		Path: "direct",
		Peer: "ins_peer",
		Aid:  "Ipeer",
		Name: "peer",
		Kind: "tls",
		Conn: conn,
	}
	ml.alive.Store(true)
	return ml
}

func TestMeshLinkSendFrameDeniedEmitsGateRefusedNotice(t *testing.T) {
	srv, cli := newTestTLSPair(t)
	ml := newTestMeshLink(srv)
	defer ml.markDead()

	done := make(chan map[string]any, 2)
	go func() {
		defer close(done)
		for range 2 {
			_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
			fr, err := ReadFrame(cli, FrameMax)
			if err != nil {
				return
			}
			done <- fr
		}
	}()

	if !ml.SendFrame(map[string]any{"v": 1, "op": "nack", "msg_id": "M-denied-1", "reason": "denied"}) {
		t.Fatal("SendFrame(nack denied) returned false")
	}
	if !ml.SendFrame(map[string]any{"v": 1, "op": "nack", "msg_id": "M-unsup-1", "reason": "unsupported"}) {
		t.Fatal("SendFrame(nack unsupported) returned false")
	}

	fr1 := <-done
	if fr1["t"] != "notice" || fr1["code"] != "gate_refused" || fr1["msg_id"] != "M-denied-1" {
		t.Fatalf("denied nack on mesh link must emit notice:gate_refused, got %#v", fr1)
	}
	if _, hasReason := fr1["reason"]; hasReason {
		t.Fatalf("plain denied gate_refused notice should omit reason for 1.0.3/1.0.5/1.0.6 compat, got %#v", fr1)
	}

	fr2 := <-done
	if fr2["t"] != "msg" {
		t.Fatalf("valid §8.2a nack reason must stay wrapped in msg frame, got %#v", fr2)
	}
	inner, _ := fr2["m"].(map[string]any)
	if inner["op"] != "nack" || inner["reason"] != "unsupported" || inner["msg_id"] != "M-unsup-1" {
		t.Fatalf("unexpected inner frame for unsupported nack: %#v", inner)
	}
}

func TestReadLinkLoopSendsCloseBeforeEOF(t *testing.T) {
	cases := []struct {
		name     string
		payload  []byte
		wantCode string
	}{
		{
			name: "malformed_json",
			payload: func() []byte {
				raw := []byte("{not-valid-json")
				buf := make([]byte, 4+len(raw))
				binary.BigEndian.PutUint32(buf[:4], uint32(len(raw)))
				copy(buf[4:], raw)
				return buf
			}(),
			wantCode: "protocol_error",
		},
		{
			name: "oversized_frame",
			payload: func() []byte {
				buf := make([]byte, 4)
				binary.BigEndian.PutUint32(buf[:4], uint32(FrameMax+1))
				return buf
			}(),
			wantCode: "frame_too_large",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cli := newTestTLSPair(t)
			ml := newTestMeshLink(srv)
			m := &Mode{Host: &stubHost{}}

			loopDone := make(chan struct{})
			go func() {
				defer close(loopDone)
				m.readLinkLoop(ml)
			}()

			if _, err := cli.Write(tc.payload); err != nil {
				t.Fatalf("write bad frame: %v", err)
			}
			_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
			fr, err := ReadFrame(cli, FrameMax)
			if err != nil {
				t.Fatalf("expected §6.3 close frame before EOF, got err=%v", err)
			}
			if fr["t"] != "close" || fr["code"] != tc.wantCode {
				t.Fatalf("got close frame %#v, want t=close code=%q", fr, tc.wantCode)
			}
			if _, err := ReadFrame(cli, FrameMax); err == nil {
				t.Fatal("expected EOF after §6.3 close frame")
			}
			<-loopDone
		})
	}
}
