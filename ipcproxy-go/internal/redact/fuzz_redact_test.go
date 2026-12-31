package redact

import (
	"strings"
	"testing"
)

// FuzzRedactText fuzzes secret redaction on untrusted server/message text,
// including obfuscation with hidden/zero-width/control characters.
// Invariants:
//   - never panics on arbitrary bytes/UTF-8
//   - idempotent: Text(Text(s)) == Text(s)
//   - known secret token shapes injected into arbitrary surrounding text never survive
//     (even when hidden runes like U+200B / U+FE0F / NUL are interleaved)
func FuzzRedactText(f *testing.F) {
	f.Add("ok", "a4sx_mpc_secret12345", "tail")
	f.Add("Authorization: Bearer ", "tok_abc123", ".")
	f.Add("err: ", "ge_admin_supersecret", " happened")
	f.Add("\u200b\x00", "a4sx_rt_hidden999", "\ufffd")
	f.Add("", "", "")

	f.Fuzz(func(t *testing.T, prefix, secretSuffix, suffix string) {
		if len(prefix) > 1024 {
			prefix = prefix[:1024]
		}
		if len(secretSuffix) > 128 {
			secretSuffix = secretSuffix[:128]
		}
		if len(suffix) > 1024 {
			suffix = suffix[:1024]
		}

		// 1. Arbitrary input must not panic and must be idempotent.
		once := Text(prefix + secretSuffix + suffix)
		twice := Text(once)
		if once != twice {
			t.Fatalf("Text not idempotent:\n once: %q\ntwice: %q", once, twice)
		}

		// 2. Sanitize a safe alphanumeric token suffix so we can assert no-leak property.
		var tokBuf strings.Builder
		for i := 0; i < len(secretSuffix) && tokBuf.Len() < 24; i++ {
			c := secretSuffix[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				tokBuf.WriteByte(c)
			}
		}
		if tokBuf.Len() < 8 {
			tokBuf.WriteString("SecretXYZ9")
		}
		tok := "Q9zX7vK2" + tokBuf.String()
		if strings.Contains(prefix, tok) || strings.Contains(suffix, tok) {
			return
		}

		// Direct secret tokens must be redacted.
		for _, secret := range []string{
			"a4sx_mpc_" + tok,
			"a4sx_rt_" + tok,
			"ge_admin_" + tok,
		} {
			in := prefix + " " + secret + " " + suffix
			out := Text(in)
			if strings.Contains(out, secret) {
				t.Fatalf("secret %q leaked in Text(%q) -> %q", secret, in, out)
			}
			// Also test with hidden zero-width joiner/format chars interleaved inside the secret.
			obfuscated := secret[:5] + "\u200b\ufe0f" + secret[5:]
			outObf := Text(prefix + " " + obfuscated + " " + suffix)
			if strings.Contains(outObf, tok) {
				t.Fatalf("obfuscated secret %q leaked token %q in -> %q", obfuscated, tok, outObf)
			}
		}

		// Bearer token must be redacted.
		bearerIn := prefix + " Bearer " + tok + " " + suffix
		bearerOut := Text(bearerIn)
		if strings.Contains(bearerOut, "Bearer "+tok) {
			t.Fatalf("Bearer token leaked in %q -> %q", bearerIn, bearerOut)
		}
	})
}
