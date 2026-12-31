package attachcmd

import (
	"strings"
	"testing"
)

// The poller's job is checked strictly; point 3: the secret comes out as bytes.
func TestParseJobIsStrict(t *testing.T) {
	sec := "a4sx_mcl_" + strings.Repeat("A", 22)
	cid := "clm_" + strings.Repeat("a", 32)
	good := `{"claim_id":"` + cid + `","poll_secret":"` + sec + `","ttl":600,"base":"h:1","session_id":"s","host_pid":7,"proc_start":"9","cwd":"/w"}`
	j, ok := parseJob([]byte(good))
	if !ok || string(j.secret) != sec || j.ttl != 600 || !j.hasHost || j.hostPid != 7 || j.cwd != "/w" {
		t.Fatalf("good job: %v %+v", ok, j)
	}
	for _, bad := range []string{
		strings.Replace(good, `"ttl":600`, `"ttl":600.0`, 1),
		strings.Replace(good, `"ttl":600`, `"ttl":"600"`, 1),
		strings.Replace(good, `"ttl":600`, `"ttl":true`, 1),
		strings.Replace(good, sec, "a4sx_mcl_short", 1),
		strings.Replace(good, `"session_id":"s"`, `"session_id":""`, 1),
		strings.Replace(good, `"base":"h:1"`, `"base":1`, 1),
		strings.Replace(good, cid, "clm_nope", 1),
		`not json`, ``, `[]`,
		good + strings.Repeat(" ", jobMax),
	} {
		if _, ok := parseJob([]byte(bad)); ok {
			t.Errorf("taken: %.80s", bad)
		}
	}
	b := []byte("secret")
	zero(b)
	if string(b) != "\x00\x00\x00\x00\x00\x00" {
		t.Fatal("zero")
	}
}
