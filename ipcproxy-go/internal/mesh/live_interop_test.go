package mesh

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestInteropLiveHandshakeWithPython is for a comparison with Python that is not in this repository (when A4SX_MESH_LIVE_CONFIG names its
// config): a real Python MeshMode (cli/ipc_proxy.py) listens on 127.0.0.1 with a fake registry's member token, and
// this Go end, with its own member token from the same registry, (1) dials the Python listener (DialTLS against
// _serve_tls), then (2) listens and lets Python dial it (dial_tls against ServeTLS). Its answers go to result.json.
func TestInteropLiveHandshakeWithPython(t *testing.T) {
	path := os.Getenv("A4SX_MESH_LIVE_CONFIG")
	if path == "" {
		t.Skip("A4SX_MESH_LIVE_CONFIG not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		JWKS        map[string]any `json:"jwks"`
		Issuer      string         `json:"issuer"`
		MeshID      string         `json:"mesh_id"`
		KeyDir      string         `json:"key_dir"`
		InstanceID  string         `json:"instance_id"`
		MemberToken string         `json:"member_token"`
		Revocations string         `json:"revocations"`
		PyInstance  string         `json:"py_instance_id"`
		PyS256      string         `json:"py_s256"`
		PyPort      int            `json:"py_port"`
		OutDir      string         `json:"out_dir"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	id, err := LoadOrCreateIdentity(in.KeyDir) // the key Python's MeshIdentity made (openssl)
	if err != nil {
		t.Fatal(err)
	}
	rl, err := VerifyRevocationList(in.Revocations, in.JWKS, in.Issuer, in.MeshID, nil, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := HandshakeConfig{Identity: id, MeshID: in.MeshID, InstanceID: in.InstanceID, MemberToken: in.MemberToken,
		JWKS: in.JWKS, Issuer: in.Issuer, Lists: map[string]*RevocationList{in.MeshID: rl}, Nonces: NewNonceCache(),
		Timeout: 15 * time.Second}
	code := func(err error) string {
		var ve *VerifyError
		if err == nil {
			return "ok"
		} else if errors.As(err, &ve) {
			return ve.Code
		}
		return "error: " + err.Error()
	}
	out := map[string]any{
		"tls_input":    B64U(TLSClientInput("SS", "CC", "NC", 1700000000, "msh_s", "ins_s", "msh_c", "ins_c")),
		"island_input": B64U(IslandInput("init", "ni", "nr", "si", "sr", "mi", "mr", "ii", "ir")),
		"s256":         id.S256,
	}
	write := func() {
		b, _ := json.Marshal(out)
		if err := os.WriteFile(filepath.Join(in.OutDir, "result.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// (1) Go dials the Python listener.
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(in.PyPort)), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := DialTLS(c, cfg, in.MeshID, in.PyInstance, in.PyS256)
	out["dial"] = code(err)
	if res != nil {
		out["dial_peer"] = res.Peer.Sub
		_ = c.Close() // the raw socket: the Python link goes down at once
	}
	// (2) Python dials this Go listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(90 * time.Second))
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(filepath.Join(in.OutDir, "port"), []byte(port), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := ln.Accept()
	if err != nil {
		out["serve"] = code(err)
		write()
		return
	}
	defer a.Close()
	res2, err := ServeTLS(a, cfg, "", "")
	out["serve"] = code(err)
	if res2 != nil {
		out["serve_peer"] = res2.Peer.Sub
	}
	write()
	// hold the link until Python has looked at its end
	for i := 0; i < 600; i++ {
		if _, err := os.Stat(filepath.Join(in.OutDir, "done")); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}
