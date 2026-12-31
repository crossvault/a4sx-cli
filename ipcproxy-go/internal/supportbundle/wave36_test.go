package supportbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWave36VerifyManifestRejectsTrailingJSON(t *testing.T) {
	files := map[string][]byte{}
	var m Manifest
	m.SchemaVersion = SchemaVersion
	m.CreatedUTC = "2026-12-25T18:00Z"
	m.PrivacyScan = "passed"
	for _, name := range AllowedFiles {
		if name == "manifest.json" {
			continue
		}
		data := []byte("{}")
		files[name] = data
		sum := sha256.Sum256(data)
		m.Files = append(m.Files, ManifestFile{
			Name:   name,
			Bytes:  len(data),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	base, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	files["manifest.json"] = base
	if _, err := verifyManifest(files); err != nil {
		t.Fatalf("clean manifest rejected: %v", err)
	}
	for _, suffix := range []string{` {}`, ` {"leak":"x"}`, ` garbage`} {
		files["manifest.json"] = append(append([]byte(nil), base...), []byte(suffix)...)
		if _, err := verifyManifest(files); err == nil {
			t.Fatalf("expected trailing %q to be rejected by verifyManifest", suffix)
		}
	}
}

func TestWave36VerifySummaryJSONRejectsTrailingJSON(t *testing.T) {
	var s Summary
	s.SchemaVersion = SchemaVersion
	s.ConnectivityProbes.PublicEndpoint.Host = PublicDomain
	base, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	if err := verifySummaryJSON(base); err != nil {
		t.Fatalf("clean summary rejected: %v", err)
	}
	for _, suffix := range []string{` {}`, ` {"extra":1}`, ` trailing`} {
		raw := append(append([]byte(nil), base...), []byte(suffix)...)
		if err := verifySummaryJSON(raw); err == nil {
			t.Fatalf("expected trailing %q to be rejected by verifySummaryJSON", suffix)
		}
	}
}

func TestWave36ScanContentRejectsNonHTTPSPortAndBareQuery(t *testing.T) {
	// Bare https://session-exchange.com/ must remain allowed.
	if err := scanContent("readme.txt", "see https://session-exchange.com/\n", nil, nil); err != nil {
		t.Fatalf("expected bare https origin to be allowed: %v", err)
	}
	for _, bad := range []string{
		"http://session-exchange.com/",
		"https://session-exchange.com:8443/",
		"https://session-exchange.com/?",
	} {
		if err := scanContent("readme.txt", "see "+bad+"\n", nil, nil); err == nil {
			t.Fatalf("expected %q to be rejected by scanContent", bad)
		}
	}
}

func TestWave36ScanProxyLogsSkipsTrailingJSONTokens(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "proxy.log")
	content := "{\"ev\":\"proxy_start\"}\n" +
		"{\"ev\":\"proxy_start\"}{\"ev\":\"extra\"}\n" +
		"{\"ev\":\"proxy_start\"} trailing\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	h := ScanProxyLogs([]string{logPath}, time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC))
	if h.LinesParsed != 1 {
		t.Fatalf("LinesParsed = %d, want 1", h.LinesParsed)
	}
	if h.LinesSkipped != 2 {
		t.Fatalf("LinesSkipped = %d, want 2", h.LinesSkipped)
	}
}
