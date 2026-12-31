package status

import (
	"testing"
)

func TestX6aLowSecurityHardenings(t *testing.T) {
	validCode := "a4sx_minv_0123456789abcdef0123"
	if got, err := extractInviteSecret(validCode); err != nil || got != validCode {
		t.Fatalf("valid invite code failed: got=%q err=%v", got, err)
	}
	if got, err := extractInviteSecret("https://example.invalid/join#" + validCode); err != nil || got != validCode {
		t.Fatalf("valid https invite URL failed: got=%q err=%v", got, err)
	}
	for _, bad := range []string{
		"http://example.invalid/join#" + validCode,
		"javascript://example.invalid/#" + validCode,
		"https://user:pass@example.invalid/join#" + validCode,
		"not-a-url#" + validCode,
		"#" + validCode,
	} {
		if got, err := extractInviteSecret(bad); err == nil {
			t.Fatalf("extractInviteSecret(%q) succeeded with %q, want error", bad, got)
		}
	}

	if err := validateManifestRef("https://example.invalid/manifest.json"); err != nil {
		t.Fatalf("valid manifest ref failed: %v", err)
	}
	for _, bad := range []string{
		"https://user:pass@example.invalid/manifest.json",
		"https://user@example.invalid/manifest.json",
		`https://example.invalid/a\b.json`,
		`https://example.invalid\evil.json`,
	} {
		if err := validateManifestRef(bad); err == nil {
			t.Fatalf("validateManifestRef(%q) succeeded, want error", bad)
		}
	}
}
