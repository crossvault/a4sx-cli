package supportbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func TestWave42_VerifyManifestRejectsTrailingJSON(t *testing.T) {
	files := make(map[string][]byte, len(AllowedFiles))
	var entries []ManifestFile
	for _, name := range AllowedFiles {
		if name == "manifest.json" {
			continue
		}
		data := []byte("{}\n")
		files[name] = data
		sum := sha256.Sum256(data)
		entries = append(entries, ManifestFile{
			Name:   name,
			Bytes:  len(data),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	m := Manifest{
		SchemaVersion: SchemaVersion,
		CreatedUTC:    "2026-12-25T12:00Z",
		PrivacyScan:   "passed",
		Files:         entries,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}

	// Clean manifest with trailing whitespace passes.
	files["manifest.json"] = append(append([]byte(nil), raw...), '\n', ' ')
	if _, err := verifyManifest(files); err != nil {
		t.Fatalf("clean manifest rejected: %v", err)
	}

	// Trailing garbage or second JSON object must be refused with ErrPrivacyRefused.
	for _, suffix := range []string{" garbage", `{"extra":"secret"}`, ","} {
		files["manifest.json"] = append(append([]byte(nil), raw...), suffix...)
		if _, err := verifyManifest(files); !errors.Is(err, ErrPrivacyRefused) {
			t.Fatalf("manifest with suffix %q: got err=%v, want ErrPrivacyRefused", suffix, err)
		}
	}
}

func TestWave42_VerifySummaryJSONRejectsTrailingJSON(t *testing.T) {
	s := Summary{
		SchemaVersion: SchemaVersion,
		ConnectivityProbes: ConnectivityProbes{
			PublicEndpoint: PublicEndpointProbe{Host: PublicDomain},
		},
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}

	// Clean summary with trailing whitespace passes.
	if err := verifySummaryJSON(append(append([]byte(nil), raw...), '\n')); err != nil {
		t.Fatalf("clean summary rejected: %v", err)
	}

	// Trailing garbage or second JSON object must be refused with ErrPrivacyRefused.
	for _, suffix := range []string{" garbage", `{"token":"secret"}`, "]"} {
		if err := verifySummaryJSON(append(append([]byte(nil), raw...), suffix...)); !errors.Is(err, ErrPrivacyRefused) {
			t.Fatalf("summary with suffix %q: got err=%v, want ErrPrivacyRefused", suffix, err)
		}
	}
}
