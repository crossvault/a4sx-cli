package mirror

import (
	"errors"
	"testing"
	"time"
)

// The .key name hash as cli/ipc_proxy.py's cc_socket_key_hash computes it (values from Python).
func TestCCSocketKeyHashMatchesPython(t *testing.T) {
	for p, want := range map[string]string{
		`\\.\pipe\LOCAL\cc-msg-0123456789ABCDEFabcdef0123456789`: "905f6bd59a601b46a2cf0e642adf476d31c2445e386f964240386850872866dd",
		`//?/PIPE/local/Cc-Msg-X`:                                "332cd5e4556a1db335e88017023e1720bf20f8d5efefbd48b89635d5b0bb86b1",
		`\\.\pipe\name.`:                                         "6f894633d48be6e323db3f4435cf0366a307c31c4a07bf5b3dd76bf8d82d4045",
		`\\.\pipe\Plain`:                                         "bffdc071dc7d93719e7c943642b43e1f99beb7cbeb2151782e761bc92667d9ab",
		"/tmp/x.sock":                                            "637dcac45d9fc223254902d771792b3eeab9d0bdac55664d7eda1376560945c5",
		`\\.\pipe\LOCAL\a\b`:                                     "833f0bda585341bd4d6526fd78d99c86c8cf5df8c71cbf35a13213252ce55383",
	} {
		if got := CCSocketKeyHash(p); got != want {
			t.Errorf("%q: %s, want %s", p, got, want)
		}
	}
}

type chunks struct {
	parts [][]byte
}

func (c *chunks) readSome(int, time.Time) ([]byte, error) {
	if len(c.parts) == 0 {
		return nil, errors.New("eof")
	}
	p := c.parts[0]
	c.parts = c.parts[1:]
	return p, nil
}

// _win_authed_line: the message counts only after an auth line with exactly the published token.
func TestAuthedLine(t *testing.T) {
	const tok = "t0k"
	auth := []byte(`{"type":"auth","token":"t0k"}` + "\n")
	for name, tc := range map[string]struct {
		parts [][]byte
		want  authed
	}{
		"authed":         {[][]byte{auth, []byte("{\"m\":1}\n")}, authed{line: []byte(`{"m":1}`)}},
		"split":          {[][]byte{auth[:5], auth[5:], []byte("{\"m\""), []byte(":1}\n")}, authed{line: []byte(`{"m":1}`)}},
		"wrong token":    {[][]byte{[]byte(`{"type":"auth","token":"x"}` + "\n{\"m\":1}\n")}, authed{refused: true}},
		"no auth":        {[][]byte{[]byte("{\"m\":1}\n")}, authed{refused: true}},
		"probe":          {nil, authed{probe: true}},
		"auth only":      {[][]byte{auth}, authed{probe: true}},
		"unterminated":   {[][]byte{auth, []byte(`{"m":1}`)}, authed{line: []byte(`{"m":1}`)}},
		"token not text": {[][]byte{[]byte(`{"type":"auth","token":5}` + "\n{\"m\":1}\n")}, authed{refused: true}},
	} {
		got := authedLine(&chunks{parts: tc.parts}, tok, time.Second)
		if string(got.line) != string(tc.want.line) || got.probe != tc.want.probe || got.refused != tc.want.refused ||
			got.tooLong != tc.want.tooLong {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}
