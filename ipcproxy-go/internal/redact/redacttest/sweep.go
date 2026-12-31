// Package redacttest has, for tests only, the texts that every place showing a server's text is tried with.
package redacttest

import (
	"strings"
	"testing"
)

// Prefixes are those of redact.RE (TestSameKindsAsPython compares it with the Python CLI's).
var Prefixes = []string{"a4sx_mpc_", "a4sx_mcc_", "a4sx_mcl_", "a4sx_minv_", "a4sx_mpt_", "a4sx_rt_",
	"ge_read_", "ge_emit_", "ge_admin_", "ge_tok_", "ge_reg_", "ge_sess_"}

// Sweep tries say, which shows a text of about n characters, with made-up texts.
func Sweep(t *testing.T, n int, say func(msg string) string) {
	t.Helper()
	for _, p := range append([]string{"Bearer "}, Prefixes...) {
		token := p + strings.Repeat("k", 52)
		check := func(what string, at int, msg string) {
			if got := say(msg); strings.Contains(got, p+"k") {
				t.Fatalf("%s, %s %d: %q", p, what, at, got)
			}
		}
		for start := max(n-len(token)-3, 1); start <= n+2; start++ {
			check("text", start, strings.Repeat("x", start-1)+" "+token+" and more")
		}
		for left := 1; left <= 20; left++ {
			check("short text", left, "slow down "+token[:len(p)+left])
		}
		// other characters in between
		for _, ch := range []string{"\u00a0", "\u2003", "\ufffd", "\u200b"} {
			for at := 1; at < len(p)+20; at++ {
				if p == "Bearer " && at < len(p) {
					continue
				}
				got := say("no: " + token[:at] + ch + token[at:len(p)+20] + " and more")
				if strings.Contains(got, "kk") {
					t.Fatalf("%s, %+q at %d: %q", p, ch, at, got)
				}
			}
		}
	}
}
