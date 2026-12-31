package mesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestInteropEmitForPython is for a comparison with Python that is not in this repository (when A4SX_MESH_INTEROP_DIR is set)
// to verify byte-exact on-disk MeshIdentity, Aid, SpkiS256, and Ed25519 PoP interop with cli/ipc_proxy.py.
func TestInteropEmitForPython(t *testing.T) {
	dir := os.Getenv("A4SX_MESH_INTEROP_DIR")
	if dir == "" {
		t.Skip("A4SX_MESH_INTEROP_DIR not set")
	}
	id, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.SaveInstance("ins_gointerop1"); err != nil {
		t.Fatal(err)
	}
	msg := PopInput("POST", "/meshes/msh_1/register", 1700000123, "nonce42", []byte(`{"hello":"mesh"}`))
	sig := id.Sign(msg)
	out, _ := json.Marshal(map[string]string{
		"aid":       id.Aid,
		"s256":      id.S256,
		"sig_b64u":  B64U(sig),
		"spki_b64u": B64U(id.SPKI),
	})
	if err := os.WriteFile(dir+"/interop_out.json", out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestInteropVerifyFromPython is for a comparison with Python that is not in this repository (when A4SX_MESH_INTEROP_VECTORS names its
// vectors.json): Python signs member tokens and revocation lists (good ones and negative vectors) and records what
// cli/ipc_proxy.py's verifiers answer; Go verifies the same bytes and writes its own answers for the test to compare.
// The vectors also name a key dir made by Python's MeshIdentity (openssl): Go loads it and signs a PoP input.
func TestInteropVerifyFromPython(t *testing.T) {
	path := os.Getenv("A4SX_MESH_INTEROP_VECTORS")
	if path == "" {
		t.Skip("A4SX_MESH_INTEROP_VECTORS not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		JWKS    map[string]any `json:"jwks"`
		Issuer  string         `json:"issuer"`
		MeshID  string         `json:"mesh_id"`
		Now     int64          `json:"now"`
		KeyDir  string         `json:"key_dir"`
		Vectors []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
			JWS  string `json:"jws"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	code := func(err error) string {
		if err == nil {
			return "ok"
		}
		var ve *VerifyError
		if errors.As(err, &ve) {
			return ve.Code
		}
		return "error: " + err.Error()
	}
	codes := map[string]string{}
	for _, v := range in.Vectors {
		switch v.Kind {
		case "member":
			_, err = VerifyJWS(v.JWS, MemberTyp, in.JWKS, in.Issuer, in.Now, TokenMaxLifeS, nil, TokenMaxBytes)
		case "revocations":
			_, err = VerifyRevocationList(v.JWS, in.JWKS, in.Issuer, in.MeshID, nil, in.Now, nil)
		default:
			t.Fatalf("unknown kind %q", v.Kind)
		}
		codes[v.Name] = code(err)
	}
	out := map[string]any{"codes": codes}
	id, err := LoadOrCreateIdentity(in.KeyDir)
	if err != nil {
		t.Fatal(err)
	}
	out["aid"], out["s256"] = id.Aid, id.S256
	out["sig_b64u"] = B64U(id.Sign(PopInput("POST", "/meshes/msh_1/register", 1700000123, "nonce42", []byte(`{"py":"key"}`))))
	b, _ := json.Marshal(out)
	if err := os.WriteFile(path+".go.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPolicyNetfilterFromPython is for a comparison with Python that is not in this repository (when A4SX_MESH_POLICY_VECTORS names its
// vectors.json): Python lists addresses, launch-mode strings, rule grids and dial-budget sequences; Go answers each
// with Dialable, SiteAddrOK, ParseLaunchMode/LaunchIsUnattended, GrantsRefusal and DialBudget and writes the answers
// next to the vectors for the test to compare with cli/ipc_proxy.py's own (mesh_dialable, mesh_site_addr_ok,
// mesh_parse_launch_mode/mesh_launch_unattended, grants_refusal, MeshDialBudget).
func TestPolicyNetfilterFromPython(t *testing.T) {
	path := os.Getenv("A4SX_MESH_POLICY_VECTORS")
	if path == "" {
		t.Skip("A4SX_MESH_POLICY_VECTORS not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Addrs []struct {
			Addr string `json:"addr"`
			Port int    `json:"port"`
			LB   bool   `json:"lb"`
		} `json:"addrs"`
		Launch []string `json:"launch"`
		Grants []struct {
			Launch   *string `json:"launch"`
			Attended bool    `json:"attended"`
			Bits     int64   `json:"bits"`
			Own      bool    `json:"own"`
			Cap      string  `json:"cap"`
			Dir      string  `json:"dir"`
		} `json:"grants"`
		RulesOwn string            `json:"rules_own"`
		Rules    []json.RawMessage `json:"rules"`
		Budget   [][]struct {
			T     float64 `json:"t"`
			Addr  string  `json:"addr"`
			Port  int     `json:"port"`
			Punch bool    `json:"punch"`
		} `json:"budget"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	type launchOut struct {
		OK         bool  `json:"ok"`
		PB         *bool `json:"pb"`
		AA         *bool `json:"aa"`
		Unattended bool  `json:"unattended"`
	}
	out := struct {
		Dialable []bool      `json:"dialable"`
		Site     []bool      `json:"site"`
		Launch   []launchOut `json:"launch"`
		Grants   []string    `json:"grants"`
		Budget   [][]bool    `json:"budget"`
		Rules    []bool      `json:"rules"`
	}{}
	for _, a := range in.Addrs {
		out.Dialable = append(out.Dialable, Dialable(a.Addr, a.Port, a.LB))
		out.Site = append(out.Site, SiteAddrOK(a.Addr, a.Port, a.LB))
	}
	for _, s := range in.Launch {
		lm, ok := ParseLaunchMode(s)
		lo := launchOut{OK: ok, Unattended: LaunchIsUnattended(lm)}
		if lm != nil {
			lo.PB, lo.AA = &lm.PermissionBypass, &lm.AutoAllowIPC
		}
		out.Launch = append(out.Launch, lo)
	}
	const peer = "0123456789abcdef0123456789abcdef"
	for _, g := range in.Grants {
		var lm *LaunchMode
		if g.Launch != nil {
			lm, _ = ParseLaunchMode(*g.Launch)
		}
		rules := &AccessRules{Rev: big.NewInt(1), Attended: g.Attended, Peers: map[string]int64{peer: g.Bits}}
		out.Grants = append(out.Grants, GrantsRefusal(rules, lm, peer, g.Own, g.Cap, g.Dir))
	}
	for _, r := range in.Rules {
		dec := json.NewDecoder(bytes.NewReader(r))
		dec.UseNumber()
		var m map[string]any
		ok := dec.Decode(&m) == nil
		if ok {
			_, ok = ParseAccessRules(m, in.RulesOwn)
		}
		out.Rules = append(out.Rules, ok)
	}
	for _, seq := range in.Budget {
		base := time.Unix(1700000000, 0)
		var now time.Time
		b := NewDialBudget()
		b.Now = func() time.Time { return now }
		var res []bool
		for _, op := range seq {
			now = base.Add(time.Duration(op.T * float64(time.Second)))
			res = append(res, b.Take(op.Addr, op.Port, op.Punch))
		}
		out.Budget = append(out.Budget, res)
	}
	enc, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".go.json", enc, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLanFromPython is for a comparison with Python that is not in this repository (A4SX_MESH_LAN_VECTORS): the LAN dial rules (#3036
// round 5) against cli/ipc_proxy.py's own functions — this host's own and site prefixes (mesh_own_prefixes /
// mesh_site_prefixes: the "adapters" that count), mesh_site_source, mesh_site_sig_ok, MeshPreAuth.source and
// MeshMode.lan_candidates on the same inputs.
func TestLanFromPython(t *testing.T) {
	path := os.Getenv("A4SX_MESH_LAN_VECTORS")
	if path == "" {
		t.Skip("A4SX_MESH_LAN_VECTORS not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var in struct {
		Allowed [][]string `json:"allowed"`
		Source  []struct {
			Addr     string      `json:"addr"`
			Port     json.Number `json:"port"`
			LB       bool        `json:"lb"`
			Prefixes [][3]string `json:"prefixes"`
		} `json:"source"`
		Sig []struct {
			Cand map[string]any `json:"cand"`
			Mesh string         `json:"mesh"`
			Ins  string         `json:"ins"`
			Seq  int64          `json:"seq"`
			SPKI string         `json:"spki"`
		} `json:"sig"`
		PreAuth []string `json:"preauth"`
		Lan     []struct {
			Rec      map[string]any `json:"rec"`
			LB       bool           `json:"lb"`
			Ifs      []string       `json:"ifs"`
			Prefixes [][3]string    `json:"prefixes"`
		} `json:"lan"`
	}
	if err := dec.Decode(&in); err != nil {
		t.Fatal(err)
	}
	toPrefixes := func(ps [][3]string) []OwnPrefix {
		var out []OwnPrefix
		for _, p := range ps {
			out = append(out, OwnPrefix{Name: p[0], Own: netip.MustParseAddr(p[1]), Net: netip.MustParsePrefix(p[2])})
		}
		return out
	}
	fromPrefixes := func(ps []OwnPrefix) [][3]string {
		out := [][3]string{}
		for _, p := range ps {
			out = append(out, [3]string{p.Name, p.Own.String(), p.Net.String()})
		}
		return out
	}
	out := struct {
		Own     [][][3]string `json:"own"`
		Site    [][][3]string `json:"site"`
		Source  []*string     `json:"source"`
		Sig     []bool        `json:"sig"`
		PreAuth []string      `json:"preauth"`
		Lan     [][][3]string `json:"lan"`
	}{}
	for _, allowed := range in.Allowed {
		own := OwnPrefixes(allowed)
		out.Own = append(out.Own, fromPrefixes(own))
		out.Site = append(out.Site, fromPrefixes(SitePrefixes(own, allowed)))
	}
	for _, v := range in.Source {
		port, ok := candPort(v.Port)
		var res *string
		if ok {
			if src, ok := SiteSource(v.Addr, port, toPrefixes(v.Prefixes), v.LB); ok {
				s := src.String()
				res = &s
			}
		}
		out.Source = append(out.Source, res)
	}
	for _, v := range in.Sig {
		spki, err := B64UDecode(v.SPKI)
		if err != nil {
			t.Fatal(err)
		}
		out.Sig = append(out.Sig, SiteSigOK(v.Cand, v.Mesh, v.Ins, v.Seq, spki))
	}
	for _, a := range in.PreAuth {
		ta, err := net.ResolveTCPAddr("tcp", a)
		if err != nil {
			t.Fatal(a, err)
		}
		out.PreAuth = append(out.PreAuth, PreAuthSource(ta))
	}
	for _, v := range in.Lan {
		pre := toPrefixes(v.Prefixes)
		m := &Mode{MeshID: "msh_lan", Cfg: Config{AllowLoopback: v.LB, LanInterfaces: v.Ifs,
			OwnPrefixes: func([]string) []OwnPrefix { return pre }}}
		rec := &PeerRecord{}
		rec.MeshID, _ = v.Rec["mesh_id"].(string)
		rec.Seq, rec.HasSeq = exactInt(v.Rec["seq"])
		if cl, ok := v.Rec["candidates"].([]any); ok {
			for _, c := range cl {
				if cm, ok := c.(map[string]any); ok {
					rec.Candidates = append(rec.Candidates, cm)
				}
			}
		}
		res := [][3]string{}
		for _, sc := range m.lanCandidates(rec, nil, false) {
			res = append(res, [3]string{sc.addr, strconv.Itoa(sc.port), sc.src.String()})
		}
		out.Lan = append(out.Lan, res)
	}
	enc, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".go.json", enc, 0o600); err != nil {
		t.Fatal(err)
	}
}
