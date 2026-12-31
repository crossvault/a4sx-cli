package cellchat

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

var fuzzDNSLabelRx = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// whatwgEndsInNumber reports whether host ends in a decimal or 0x-hex numeric label
// that WHATWG URL parsers (browsers) interpret as an IPv4 address literal.
// For example: "0177.0.0.1", "127.1", "0x7f.0.0.1", "1.0x7f".
func whatwgEndsInNumber(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 {
		return false
	}
	last := parts[len(parts)-1]
	if last == "" && len(parts) > 1 {
		last = parts[len(parts)-2]
	}
	if last == "" {
		return false
	}
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if len(last) >= 2 && last[0] == '0' && (last[1] == 'x' || last[1] == 'X') {
		for i := 2; i < len(last); i++ {
			c := last[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return false
}

func assertValidBareDNSHost(t *testing.T, host string) {
	t.Helper()
	if host == "" {
		t.Fatal("accepted empty host")
	}
	if len(host) > 253 {
		t.Fatalf("accepted overlong host (%d bytes)", len(host))
	}
	if host != strings.ToLower(host) {
		t.Fatalf("accepted non-lowercase host: %q", host)
	}
	if host != strings.TrimSpace(host) {
		t.Fatalf("accepted host with surrounding whitespace: %q", host)
	}
	for _, r := range host {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			t.Fatalf("accepted host with control rune %U", r)
		}
		if r >= 0x80 {
			t.Fatalf("accepted host with non-ASCII rune %U", r)
		}
	}
	if strings.ContainsAny(host, `\/?#@:[]% `) {
		t.Fatalf("accepted host with forbidden URL delimiter: %q", host)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		t.Fatalf("accepted host with invalid dot placement: %q", host)
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		t.Fatalf("accepted single-label host: %q", host)
	}
	for _, lbl := range labels {
		if !fuzzDNSLabelRx.MatchString(lbl) {
			t.Fatalf("accepted host with invalid DNS label %q in %q", lbl, host)
		}
	}
	if net.ParseIP(host) != nil {
		t.Fatalf("accepted IP literal host: %q", host)
	}
	if whatwgEndsInNumber(host) {
		t.Fatalf("accepted WHATWG numeric/IPv4-like host: %q", host)
	}
	again, err := ValidateKeyOriginHost(host)
	if err != nil || again != host {
		t.Fatalf("ValidateKeyOriginHost not idempotent: got (%q, %v), want (%q, nil)", again, err, host)
	}
}

func FuzzValidateKeyOriginHost(f *testing.F) {
	seeds := []string{
		"",
		"   ",
		"key.session-exchange.com",
		"KEY.Session-Exchange.COM",
		"a.b",
		"a-1.b-2.example.org",
		"localhost",
		"127.0.0.1",
		"0.0.0.0",
		"192.168.1.1",
		"0177.0.0.1",
		"127.1",
		"0x7f.0.0.1",
		"2130706433",
		"1.0x7f",
		"a.0x",
		"key%2esession-exchange.com",
		"::1",
		"[::1]",
		"fe80::1",
		"http://key.session-exchange.com",
		"https://key.session-exchange.com",
		"javascript:alert(1)",
		"key.session-exchange.com:443",
		"key.session-exchange.com:",
		"key.session-exchange.com/you",
		"key.session-exchange.com?x=1",
		"key.session-exchange.com#m=1",
		"user@key.session-exchange.com",
		`key.session-exchange.com\evil`,
		"key.session-exchange.com\n",
		"key.session-exchange.com\r\n",
		"key.session-exchange.com\x00",
		"key.session-exchange.com\x7f",
		"key.session-exchange.com\u0085",
		"key.session-exchange.com.",
		".key.session-exchange.com",
		"key..session-exchange.com",
		"-bad.example.com",
		"bad-.example.com",
		"bad host.example.com",
		"bad\thost.example.com",
		"bad\u00a0host.example.com",
		"kеy.example.com", // Cyrillic е
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 127) + "com",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		host, err := ValidateKeyOriginHost(raw)
		if err != nil {
			return
		}
		assertValidBareDNSHost(t, host)
	})
}

func assertValidKeyPageURL(t *testing.T, got, wantHost, wantMesh string) {
	t.Helper()
	if !strings.HasPrefix(got, "https://") {
		t.Fatalf("accepted non-https URL: %q", got)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("accepted unparseable URL %q: %v", got, err)
	}
	if u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Port() != "" {
		t.Fatalf("accepted URL with invalid scheme/opaque/user/port: %q", got)
	}
	if strings.Contains(u.Host, ":") {
		t.Fatalf("accepted URL with colon/empty-port in host: %q", got)
	}
	if u.Hostname() != wantHost {
		t.Fatalf("accepted URL host %q != expected lowercase %q", u.Hostname(), wantHost)
	}
	if u.Path != "/you" || u.RawPath != "" {
		t.Fatalf("accepted URL with unexpected path: %q", got)
	}
	if u.RawQuery != "" || u.ForceQuery {
		t.Fatalf("accepted URL with query: %q", got)
	}
	if idx := strings.IndexByte(got, '#'); idx >= 0 {
		rawFrag := got[idx+1:]
		if strings.ContainsRune(rawFrag, '%') {
			t.Fatalf("accepted URL with percent sign in raw fragment: %q", got)
		}
		if !strings.HasPrefix(rawFrag, "m=") || !cli.MeshIDRE.MatchString(strings.TrimPrefix(rawFrag, "m=")) {
			t.Fatalf("accepted URL with unexpected raw fragment: %q", got)
		}
		if got != "https://"+wantHost+"/you#"+rawFrag {
			t.Fatalf("accepted URL %q not canonical for host %q", got, wantHost)
		}
	} else if got != "https://"+wantHost+"/you" {
		t.Fatalf("accepted URL %q != canonical %q", got, "https://"+wantHost+"/you")
	}
	if u.RawFragment != "" && u.RawFragment != u.Fragment {
		t.Fatalf("accepted URL with percent-encoded fragment: %q", got)
	}
	if wantMesh != "" {
		if u.Fragment != "m="+wantMesh {
			t.Fatalf("accepted cell URL fragment %q, want m=%s", u.Fragment, wantMesh)
		}
		if !cli.MeshIDRE.MatchString(wantMesh) {
			t.Fatalf("accepted invalid mesh_id %q", wantMesh)
		}
	} else if u.Fragment != "" {
		if !strings.HasPrefix(u.Fragment, "m=") {
			t.Fatalf("accepted URL with unexpected fragment: %q", got)
		}
		mid := strings.TrimPrefix(u.Fragment, "m=")
		if !cli.MeshIDRE.MatchString(mid) {
			t.Fatalf("accepted URL with invalid fragment mesh_id: %q", mid)
		}
	}
}

func FuzzBuildAndValidateCellKeyPageURL(f *testing.F) {
	f.Add("key.session-exchange.com", "msh_StudioMesh0123", "https://key.session-exchange.com/you#m=msh_StudioMesh0123")
	f.Add("key.session-exchange.com", "msh_StudioMesh0123", "https://key.session-exchange.com/you")
	f.Add("key.session-exchange.com", "", "http://key.session-exchange.com/you")
	f.Add("key.session-exchange.com", "msh_", "https://key.session-exchange.com/you#m=msh_")
	f.Add("key.session-exchange.com", "../msh_abc", "https://key.session-exchange.com/you#m=../msh_abc")
	f.Add("key.session-exchange.com", "msh_abc&x=1", "https://evil.example/you")
	f.Add("key.session-exchange.com", "msh_"+strings.Repeat("A", 65), "https://key.session-exchange.com:443/you")
	f.Add("key.session-exchange.com", "msh_a", "https://key.session-exchange.com:/you")
	f.Add("key.session-exchange.com", "msh_a", "https://key.session-exchange.com/you?")
	f.Add("key.session-exchange.com", "msh_a", "https://key.session-exchange.com/you#")
	f.Add("key.session-exchange.com", "msh_a", "https://KEY.SESSION-EXCHANGE.COM/you")
	f.Add("key.session-exchange.com", "msh_a", "https://key.session-exchange.com/you#m%3Dmsh_a")
	f.Add("key.session-exchange.com", "msh_a", "https://key.session-exchange.com/%79ou")
	f.Add("key.session-exchange.com", "msh_a", "https://@key.session-exchange.com/you")
	f.Add("key.session-exchange.com", "msh_a", "https://user:pass@key.session-exchange.com/you")
	f.Add("key.session-exchange.com", "msh_a", `https://key.session-exchange.com\evil/you`)
	f.Add("key.session-exchange.com", "msh_a", "https://key.session-exchange.com.evil.com/you")
	f.Add("key.session-exchange.com", "msh_a", "https://evil.com#https://key.session-exchange.com/you")
	f.Add("key.session-exchange.com", "msh_a", "javascript://key.session-exchange.com/%0aalert(1)")
	f.Add("http://key.session-exchange.com", "msh_a", "https://key.session-exchange.com/you")
	f.Add("0177.0.0.1", "msh_a", "https://0177.0.0.1/you#m=msh_a")

	f.Fuzz(func(t *testing.T, keyHost, meshID, rawURL string) {
		validHost, hostErr := ValidateKeyOriginHost(keyHost)

		genURL, genErr := BuildGeneralKeyPageURL(keyHost)
		if genErr == nil {
			if hostErr != nil {
				t.Fatalf("BuildGeneralKeyPageURL succeeded for invalid host %q", keyHost)
			}
			assertValidKeyPageURL(t, genURL, validHost, "")
		}

		cellURL, cellErr := BuildCellKeyPageURL(keyHost, meshID)
		if cellErr == nil {
			if hostErr != nil {
				t.Fatalf("BuildCellKeyPageURL succeeded for invalid host %q", keyHost)
			}
			if !cli.MeshIDRE.MatchString(meshID) {
				t.Fatalf("BuildCellKeyPageURL accepted invalid mesh_id %q", meshID)
			}
			assertValidKeyPageURL(t, cellURL, validHost, meshID)
		}

		validated, valErr := ValidateKeyPageURLForHost(rawURL, keyHost)
		if valErr == nil {
			if hostErr != nil {
				t.Fatalf("ValidateKeyPageURLForHost succeeded for invalid expectedHost %q", keyHost)
			}
			if validated != rawURL {
				t.Fatalf("ValidateKeyPageURLForHost altered input: raw=%q got=%q", rawURL, validated)
			}
			assertValidKeyPageURL(t, validated, validHost, "")
		}
	})
}

func FuzzHasChatTokenAndQuestionLine(f *testing.F) {
	f.Add("", "", 0)
	f.Add("chat", "shop", 1)
	f.Add("CHAT", "shop", 2)
	f.Add("chatter+mychat+chat2", "shop", -1)
	f.Add("prompts+chat+questions", "   ", 3)
	f.Add("prompts+questions", "<img src=x onerror=alert(1)>", 1)
	f.Add(" chat ", "cell", math.MinInt)
	f.Add("+chat+", "cell", math.MaxInt)
	f.Add("chat+", "cell", -100)
	f.Add("++", "cell", 0)

	f.Fuzz(func(t *testing.T, personMode, cellName string, n int) {
		wantChat := slices.Contains(strings.Split(personMode, "+"), "chat")
		if got := HasChatToken(personMode); got != wantChat {
			t.Fatalf("HasChatToken(%q) = %v, want %v", personMode, got, wantChat)
		}

		line := QuestionLine(cellName, n)
		if n <= 0 {
			if line != "" {
				t.Fatalf("QuestionLine(%q, %d) = %q, want empty string", cellName, n, line)
			}
			return
		}
		if line == "" {
			t.Fatalf("QuestionLine(%q, %d) returned empty string for positive count", cellName, n)
		}
		if strings.HasPrefix(line, "0 ") || strings.HasPrefix(line, "-") {
			t.Fatalf("QuestionLine(%q, %d) emitted invalid count prefix: %q", cellName, n, line)
		}
		wantName := strings.TrimSpace(cellName)
		if wantName == "" {
			wantName = "this cell"
		}
		var wantLine string
		if n == 1 {
			wantLine = "1 question from " + wantName
		} else {
			wantLine = fmt.Sprintf("%s questions from %s", strconv.Itoa(n), wantName)
		}
		if line != wantLine {
			t.Fatalf("QuestionLine(%q, %d) = %q, want %q", cellName, n, line, wantLine)
		}
	})
}

func FuzzExtractKeyPageServer(f *testing.F) {
	f.Add([]byte(`{}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`null`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`[]`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"human":{"own_page":true,"key_origin":"key.session-exchange.com"}}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"human":{"own_page":false,"key_origin":"key.session-exchange.com"}}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"human":{"own_page":"true","key_origin":"key.session-exchange.com"}}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"cells":[{"instance_id":"ins_ShopCell012345","key_origin":"evil.example","own_page":true}]}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"human":{"own_page":true,"key_origin":"0177.0.0.1"}}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"cells":[{"instance_id":"ins_ShopCell012345","mesh_id":"msh_StudioMesh0123","name":"shop","person_mode":"chat+prompts","asks":{"n":2}}]}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"cells":[{"instance_id":"ins_ShopCell012345","asks":{"n":-1}}]}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"cells":[{"instance_id":"ins_ShopCell012345","asks":{"n":1.5}}]}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"cells":[{"instance_id":"ins_ShopCell012345","asks":{"n":1e30}}]}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`{"key_origin":"evil.example","own_page":true}`), "msh_StudioMesh0123", "shop")
	f.Add([]byte(`not json`), "msh_StudioMesh0123", "shop")

	f.Fuzz(func(t *testing.T, rawJSON []byte, meshID, displayName string) {
		var me any
		_ = json.Unmarshal(rawJSON, &me)

		srv := ExtractKeyPageServer(me)
		if srv.HasPage {
			root, ok := me.(map[string]any)
			if !ok {
				t.Fatalf("ExtractKeyPageServer enabled for non-object root: %T", me)
			}
			human, ok := root["human"].(map[string]any)
			if !ok {
				t.Fatal("ExtractKeyPageServer enabled without human object")
			}
			ownPage, ok := human["own_page"].(bool)
			if !ok || !ownPage {
				t.Fatal("ExtractKeyPageServer enabled without human.own_page == true")
			}
			rawHost, ok := human["key_origin"].(string)
			if !ok {
				t.Fatal("ExtractKeyPageServer enabled without string human.key_origin")
			}
			wantHost, err := ValidateKeyOriginHost(rawHost)
			if err != nil || srv.Host != wantHost {
				t.Fatalf("ExtractKeyPageServer host mismatch: got %q, want (%q, %v)", srv.Host, wantHost, err)
			}
			assertValidBareDNSHost(t, srv.Host)
		}

		// Explicitly confirm hosts placed on cell rows are never trusted.
		cellHostPayload := map[string]any{
			"cells": []any{
				map[string]any{
					"instance_id": "ins_ShopCell012345",
					"key_origin":  "evil.example",
					"own_page":    true,
					"human": map[string]any{
						"key_origin": "evil.example",
						"own_page":   true,
					},
				},
			},
			"key_origin": "evil.example",
			"own_page":   true,
		}
		if cs := ExtractKeyPageServer(cellHostPayload); cs.HasPage || cs.Host != "" {
			t.Fatalf("ExtractKeyPageServer trusted non-root human host: %+v", cs)
		}

		ov, found := FindCellOverview(me, "ins_ShopCell012345")
		if found {
			if !cli.MeshInsIDRE.MatchString(ov.InstanceID) {
				t.Fatalf("FindCellOverview returned invalid instance_id: %q", ov.InstanceID)
			}
			if ov.MeshID != "" && !cli.MeshIDRE.MatchString(ov.MeshID) {
				t.Fatalf("FindCellOverview returned invalid mesh_id: %q", ov.MeshID)
			}
			if ov.AsksKnown && ov.AsksCount < 0 {
				t.Fatalf("FindCellOverview accepted negative asks count: %d", ov.AsksCount)
			}
		}

		links := DeriveCellLinks(srv, ov, meshID, displayName)
		if links.KeyPageURL != "" {
			if !srv.HasPage {
				t.Fatal("DeriveCellLinks emitted KeyPageURL when HasPage is false")
			}
			if !cli.MeshIDRE.MatchString(meshID) {
				t.Fatalf("DeriveCellLinks emitted KeyPageURL for invalid mesh_id %q", meshID)
			}
			assertValidKeyPageURL(t, links.KeyPageURL, srv.Host, meshID)
		}
		if links.CanAnswer {
			if !links.HasPage || !ov.AsksKnown || ov.AsksCount <= 0 || links.QuestionLine == "" {
				t.Fatalf("DeriveCellLinks invalid CanAnswer state: links=%+v ov=%+v", links, ov)
			}
		} else if links.QuestionLine != "" {
			t.Fatalf("DeriveCellLinks emitted QuestionLine while CanAnswer is false: %q", links.QuestionLine)
		}
		if links.CanTalk {
			if !links.HasPage || links.KeyPageURL == "" || !HasChatToken(ov.PersonMode) {
				t.Fatalf("DeriveCellLinks invalid CanTalk state: links=%+v ov=%+v", links, ov)
			}
		}
	})
}
