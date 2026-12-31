package cellchat

import (
	"errors"
	"testing"
)

const (
	testKeyHost = "key.session-exchange.com"
	testMeshID  = "msh_StudioMesh0123"
	testCellID  = "ins_ShopCell012345"
)

func TestEnabledDefaultOff(t *testing.T) {
	t.Setenv(EnvFlag, "")
	if Enabled() {
		t.Fatal("Enabled() must be false when env flag is unset")
	}
	for _, off := range []string{"", "0", "false", "no", "off", "enabled"} {
		if EnabledValue(off) {
			t.Errorf("EnabledValue(%q) = true, want false", off)
		}
	}
	for _, on := range []string{"1", "true", "TRUE", " yes ", "On"} {
		if !EnabledValue(on) {
			t.Errorf("EnabledValue(%q) = false, want true", on)
		}
	}
}

func TestHasChatTokenWholeWordMatch(t *testing.T) {
	cases := []struct {
		mode string
		want bool
	}{
		{"", false},
		{"questions", false},
		{"prompts+questions", false},
		{"chatter", false},
		{"mychat", false},
		{"chat2+questions", false},
		{" chat ", false},
		{"chat", true},
		{"chat+prompts+questions", true},
		{"questions+chat", true},
		{"prompts+chat+questions", true},
	}
	for _, tc := range cases {
		if got := HasChatToken(tc.mode); got != tc.want {
			t.Errorf("HasChatToken(%q) = %v, want %v", tc.mode, got, tc.want)
		}
	}
}

func TestValidateKeyOriginHostAndURLs(t *testing.T) {
	validHost, err := ValidateKeyOriginHost("KEY.Session-Exchange.COM")
	if err != nil || validHost != testKeyHost {
		t.Fatalf("got host=%q err=%v, want %q", validHost, err, testKeyHost)
	}

	for _, bad := range []string{
		"",
		"   ",
		"http://key.session-exchange.com",
		"https://key.session-exchange.com",
		"key.session-exchange.com:443",
		"key.session-exchange.com/you",
		"key.session-exchange.com?x=1",
		"key.session-exchange.com#m=1",
		"user@key.session-exchange.com",
		`key.session-exchange.com\evil`,
		"key.session-exchange.com\n",
		"127.0.0.1",
		"0177.0.0.1",
		"127.1",
		"0x7f.0.0.1",
		"a.0x",
		"1.0x7f",
		"key%2esession-exchange.com",
		"key..session-exchange.com",
		"key.session-exchange.com.",
		"localhost",
		"bad host.example",
	} {
		if _, err := ValidateKeyOriginHost(bad); !errors.Is(err, ErrInvalidKeyHost) {
			t.Errorf("ValidateKeyOriginHost(%q) err=%v, want ErrInvalidKeyHost", bad, err)
		}
	}

	genURL, err := BuildGeneralKeyPageURL(testKeyHost)
	if err != nil || genURL != "https://key.session-exchange.com/you" {
		t.Fatalf("BuildGeneralKeyPageURL = %q, err=%v", genURL, err)
	}
	cellURL, err := BuildCellKeyPageURL(testKeyHost, testMeshID)
	if err != nil || cellURL != "https://key.session-exchange.com/you#m="+testMeshID {
		t.Fatalf("BuildCellKeyPageURL = %q, err=%v", cellURL, err)
	}

	// Bad mesh_id refused.
	for _, badMesh := range []string{"", "msh_", "../msh_abc", "shop", "msh_bad id", "msh_abc&x=1"} {
		if _, err := BuildCellKeyPageURL(testKeyHost, badMesh); !errors.Is(err, ErrInvalidMeshID) {
			t.Errorf("BuildCellKeyPageURL bad mesh %q: err=%v, want ErrInvalidMeshID", badMesh, err)
		}
	}

	// Non-https, wrong host, port, query, path, or credentials refused.
	for _, badURL := range []string{
		"http://key.session-exchange.com/you",
		"https://evil.example/you",
		"https://key.session-exchange.com:8443/you",
		"https://key.session-exchange.com:/you",
		"https://user@key.session-exchange.com/you",
		"https://@key.session-exchange.com/you",
		"https://KEY.SESSION-EXCHANGE.COM/you",
		"HTTPS://key.session-exchange.com/you",
		"https://key.session-exchange.com/other",
		"https://key.session-exchange.com/%79ou",
		"https://key.session-exchange.com/you?next=evil",
		"https://key.session-exchange.com/you?",
		"https://key.session-exchange.com/you#",
		"https://key.session-exchange.com/you#other=1",
		"https://key.session-exchange.com/you#m%3D" + testMeshID,
		"https://key.session-exchange.com/you#m=" + testMeshID + "%20",
		"https://key.session-exchange.com/you#m=../bad",
	} {
		if _, err := ValidateKeyPageURLForHost(badURL, testKeyHost); err == nil {
			t.Errorf("ValidateKeyPageURLForHost(%q) succeeded, want error", badURL)
		}
	}

	// Canonical accepted URLs match byte for byte.
	for _, goodURL := range []string{
		"https://key.session-exchange.com/you",
		"https://key.session-exchange.com/you#m=" + testMeshID,
	} {
		got, err := ValidateKeyPageURLForHost(goodURL, testKeyHost)
		if err != nil || got != goodURL {
			t.Errorf("ValidateKeyPageURLForHost(%q) = (%q, %v), want (%q, nil)", goodURL, got, err, goodURL)
		}
	}
}

func TestExtractKeyPageServerIgnoresCellHosts(t *testing.T) {
	// Missing human block or own_page not true => HasPage false.
	for _, me := range []any{
		nil,
		map[string]any{},
		map[string]any{"human": map[string]any{"key_origin": testKeyHost}}, // own_page missing
		map[string]any{"human": map[string]any{"key_origin": testKeyHost, "own_page": false}},
		map[string]any{"human": map[string]any{"key_origin": "http://bad", "own_page": true}},
		// Host placed on a cell row must NEVER be trusted.
		map[string]any{"cells": []any{map[string]any{"instance_id": testCellID, "key_origin": "evil.example"}}},
	} {
		if srv := ExtractKeyPageServer(me); srv.HasPage {
			t.Fatalf("ExtractKeyPageServer(%#v) unexpectedly enabled: %+v", me, srv)
		}
	}

	srv := ExtractKeyPageServer(map[string]any{
		"human": map[string]any{"key_origin": testKeyHost, "own_page": true},
	})
	if !srv.HasPage || srv.Host != testKeyHost {
		t.Fatalf("ExtractKeyPageServer valid failed: %+v", srv)
	}
}

func TestAsksAndQuestionLine(t *testing.T) {
	srv := KeyPageServer{Host: testKeyHost, HasPage: true}

	// Missing asks => AsksKnown false, CanAnswer false, empty QuestionLine (never "0").
	meMissing := map[string]any{
		"cells": []any{map[string]any{"instance_id": testCellID, "mesh_id": testMeshID, "name": "shop", "person_mode": "questions"}},
	}
	ov, ok := FindCellOverview(meMissing, testCellID)
	if !ok || ov.AsksKnown {
		t.Fatalf("missing asks must report AsksKnown=false: ok=%v ov=%+v", ok, ov)
	}
	l := DeriveCellLinks(srv, ov, testMeshID, "shop")
	if l.CanAnswer || l.QuestionLine != "" || l.CanTalk {
		t.Fatalf("unexpected links for missing asks + questions mode: %+v", l)
	}

	// asks.n == 0 => AsksKnown true, CanAnswer false, empty QuestionLine.
	meZero := map[string]any{
		"cells": []any{map[string]any{"instance_id": testCellID, "mesh_id": testMeshID, "name": "shop", "asks": map[string]any{"n": float64(0)}}},
	}
	ov, _ = FindCellOverview(meZero, testCellID)
	l = DeriveCellLinks(srv, ov, testMeshID, "shop")
	if !ov.AsksKnown || ov.AsksCount != 0 || l.CanAnswer || l.QuestionLine != "" {
		t.Fatalf("asks.n=0 wrong: ov=%+v links=%+v", ov, l)
	}

	// asks.n == 1 => exact singular.
	meOne := map[string]any{
		"cells": []any{map[string]any{"instance_id": testCellID, "mesh_id": testMeshID, "name": "shop", "person_mode": "chat+prompts+questions", "asks": map[string]any{"n": float64(1)}}},
	}
	ov, _ = FindCellOverview(meOne, testCellID)
	l = DeriveCellLinks(srv, ov, testMeshID, "shop")
	if !l.CanTalk || !l.CanAnswer || l.QuestionLine != "1 question from shop" {
		t.Fatalf("asks.n=1 wrong: %+v", l)
	}

	// asks.n == 2 => exact plural.
	meTwo := map[string]any{
		"cells": []any{map[string]any{"instance_id": testCellID, "mesh_id": testMeshID, "name": "shop", "asks": map[string]any{"n": float64(2)}}},
	}
	ov, _ = FindCellOverview(meTwo, testCellID)
	l = DeriveCellLinks(srv, ov, testMeshID, "shop")
	if l.CanTalk || !l.CanAnswer || l.QuestionLine != "2 questions from shop" {
		t.Fatalf("asks.n=2 wrong: %+v", l)
	}

	// HTML in cell name stays literal plain text (UI renders via textContent / domEl).
	htmlName := `<img src=x onerror=alert(1)>`
	if got := QuestionLine(htmlName, 1); got != `1 question from <img src=x onerror=alert(1)>` {
		t.Fatalf("QuestionLine altered literal name: %q", got)
	}

	// Bad mesh_id => no KeyPageURL, no Talk, no Answer.
	lBad := DeriveCellLinks(srv, ov, "bad/mesh", "shop")
	if lBad.KeyPageURL != "" || lBad.CanTalk || lBad.CanAnswer {
		t.Fatalf("bad mesh_id must produce no clickable links: %+v", lBad)
	}
}
