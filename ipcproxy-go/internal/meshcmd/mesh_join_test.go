package meshcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const testJoinInvite = "a4sx_minv_0123456789abcdef012345"

func testJoinPreviewJSON(name, note, expires string) string {
	doc := map[string]any{
		"card": map[string]any{
			"mesh_id": testAdminMeshID,
			"name":    name,
			"join":    "invite",
		},
		"role": "member",
	}
	if note != "" {
		doc["note"] = note
	}
	if expires != "" {
		doc["expires_at"] = expires
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func testJoinCardJSON(name, role string) string {
	doc := map[string]any{
		"mesh_id": testAdminMeshID,
		"name":    name,
		"role":    role,
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func TestMeshJoinStdinPreviewOnlyNeverJoins(t *testing.T) {
	inputs := []struct {
		name  string
		stdin string
	}{
		{"raw secret LF", testJoinInvite + "\n"},
		{"invite URL CRLF", "  https://session-exchange.com/meshes/invite#" + testJoinInvite + "  \r\n"},
	}

	for _, tc := range inputs {
		for _, jsonMode := range []bool{true, false} {
			modeName := "human"
			if jsonMode {
				modeName = "json"
			}
			t.Run(tc.name+"/"+modeName, func(t *testing.T) {
				clearHarnessEnv(t)
				stdinReader = strings.NewReader(tc.stdin)
				rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
					if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
						return 200, testJoinPreviewJSON("review-ring", "welcome aboard", "2026-10-31T00:00:00Z")
					}
					t.Errorf("unexpected HTTP call %s %s (preview must NEVER join)", req.Method, req.URL.Path)
					return 500, `{}`
				}}
				setupCellCreateEnv(t, testAdminBase, rt)

				argv := []string{"-", "--preview"}
				if jsonMode {
					argv = append(argv, "--json")
				}
				var out, errb strings.Builder
				rc, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
				if err != nil || rc != 0 {
					t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
				}
				if len(rt.reqs) != 1 || rt.reqs[0].Method != "POST" || rt.reqs[0].URL.Path != "/meshes/invite-preview" {
					t.Fatalf("expected only POST /meshes/invite-preview, got %d reqs", len(rt.reqs))
				}
				sent := decodeJSONObj(t, string(rt.bodies[0]))
				if sent["invite"] != testJoinInvite || len(sent) != 1 {
					t.Fatalf("unexpected preview payload: %+v", sent)
				}
				if strings.Contains(out.String(), testJoinInvite) || strings.Contains(errb.String(), testJoinInvite) {
					t.Fatalf("invite secret leaked into output: out=%q err=%q", out.String(), errb.String())
				}
				if jsonMode {
					if errb.Len() != 0 {
						t.Fatalf("unexpected stderr under --preview --json: %q", errb.String())
					}
					got := decodeJSONObj(t, out.String())
					if got["role"] != "member" || got["note"] != "welcome aboard" {
						t.Fatalf("unexpected preview JSON: %+v", got)
					}
					card, _ := got["card"].(map[string]any)
					if card["mesh_id"] != testAdminMeshID || card["name"] != "review-ring" {
						t.Fatalf("unexpected preview card: %+v", card)
					}
				} else {
					text := out.String()
					for _, want := range []string{
						"invite to «review-ring» (" + testAdminMeshID + ") as member, valid until 2026-10-31T00:00:00Z",
						"note from the admin: welcome aboard",
						cli.Format(cli.MeshTextJoin, "a", "review-ring"),
					} {
						if !strings.Contains(text, want) {
							t.Fatalf("human preview missing %q in %q", want, text)
						}
					}
				}
			})
		}
	}
}

func TestMeshJoinStdinAndArgvRedeemWithYes(t *testing.T) {
	cases := []struct {
		name   string
		target string
		stdin  string
	}{
		{"stdin raw secret", "-", testJoinInvite + "\n"},
		{"stdin invite URL", "-", "https://session-exchange.com/meshes/invite#" + testJoinInvite + "\n"},
		{"argv raw secret", testJoinInvite, ""},
		{"argv invite URL", "https://session-exchange.com/meshes/invite#" + testJoinInvite, ""},
	}

	for _, tc := range cases {
		for _, jsonMode := range []bool{true, false} {
			modeName := "human"
			if jsonMode {
				modeName = "json"
			}
			t.Run(tc.name+"/"+modeName, func(t *testing.T) {
				clearHarnessEnv(t)
				stdinReader = strings.NewReader(tc.stdin)
				rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
					switch {
					case req.Method == "POST" && req.URL.Path == "/meshes/invite-preview":
						return 200, testJoinPreviewJSON("review-ring", "welcome", "2026-10-31T00:00:00Z")
					case req.Method == "POST" && req.URL.Path == "/meshes/join":
						return 200, testJoinCardJSON("review-ring", "member")
					}
					return 500, `{}`
				}}
				setupCellCreateEnv(t, testAdminBase, rt)

				argv := []string{tc.target, "--yes"}
				if jsonMode {
					argv = append(argv, "--json")
				}
				var out, errb strings.Builder
				rc, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
				if err != nil || rc != 0 {
					t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
				}
				if len(rt.reqs) != 2 ||
					rt.reqs[0].Method != "POST" || rt.reqs[0].URL.Path != "/meshes/invite-preview" ||
					rt.reqs[1].Method != "POST" || rt.reqs[1].URL.Path != "/meshes/join" {
					t.Fatalf("unexpected HTTP sequence: %d reqs", len(rt.reqs))
				}
				for i, b := range rt.bodies {
					sent := decodeJSONObj(t, string(b))
					if sent["invite"] != testJoinInvite || len(sent) != 1 {
						t.Fatalf("req[%d] unexpected payload: %+v", i, sent)
					}
				}
				if strings.Contains(out.String(), testJoinInvite) || strings.Contains(errb.String(), testJoinInvite) {
					t.Fatalf("invite secret leaked: out=%q err=%q", out.String(), errb.String())
				}
				if jsonMode {
					if errb.Len() != 0 {
						t.Fatalf("unexpected stderr under --yes --json: %q", errb.String())
					}
					got := decodeJSONObj(t, out.String())
					if got["mesh_id"] != testAdminMeshID || got["name"] != "review-ring" || got["role"] != "member" {
						t.Fatalf("unexpected join JSON: %+v", got)
					}
				} else {
					text := out.String()
					for _, want := range []string{
						cli.Format(cli.MeshTextJoin, "a", "review-ring"),
						"welcome",
						"joined «review-ring» as member (" + testAdminMeshID + ")",
						cli.MeshTextJoinNext,
					} {
						if !strings.Contains(text, want) {
							t.Fatalf("human join missing %q in %q", want, text)
						}
					}
				}
			})
		}
	}
}

func TestMeshJoinWithoutYesNonTTYRefusesAndNeverJoins(t *testing.T) {
	for _, jsonMode := range []bool{false, true} {
		name := "human"
		if jsonMode {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			clearHarnessEnv(t)
			stdinReader = strings.NewReader(testJoinInvite + "\n")
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
				if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
					return 200, testJoinPreviewJSON("review-ring", "", "")
				}
				t.Errorf("unexpected HTTP call %s %s without --yes on non-TTY", req.Method, req.URL.Path)
				return 500, `{}`
			}}
			setupCellCreateEnv(t, testAdminBase, rt)

			argv := []string{"-"}
			if jsonMode {
				argv = append(argv, "--json")
			}
			var out, errb strings.Builder
			_, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
			var ee *cli.ExitError
			if !errors.As(err, &ee) || !strings.Contains(ee.Text, "run the command again with --yes") {
				t.Fatalf("expected non-TTY --yes ExitError, got %v", err)
			}
			if len(rt.reqs) != 1 || rt.reqs[0].URL.Path != "/meshes/invite-preview" {
				t.Fatalf("expected only preview call, got %d reqs", len(rt.reqs))
			}
			if !strings.Contains(errb.String(), "Join?") {
				t.Fatalf("expected Join? prompt on stderr, got %q", errb.String())
			}
			if jsonMode && out.Len() != 0 {
				t.Fatalf("stdout polluted under --json on non-TTY refusal: %q", out.String())
			}
			if strings.Contains(out.String(), testJoinInvite) || strings.Contains(errb.String(), testJoinInvite) ||
				strings.Contains(ee.Text, testJoinInvite) {
				t.Fatalf("invite secret leaked on refusal")
			}
		})
	}
}

func TestMeshJoinInteractiveTTYConfirmAndDecline(t *testing.T) {
	t.Run("accept", func(t *testing.T) {
		clearHarnessEnv(t)
		stdinIsTTY = func() bool { return true }
		stdinReader = strings.NewReader(testJoinInvite + "\ny\n")
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			switch {
			case req.Method == "POST" && req.URL.Path == "/meshes/invite-preview":
				return 200, testJoinPreviewJSON("review-ring", "", "")
			case req.Method == "POST" && req.URL.Path == "/meshes/join":
				return 200, testJoinCardJSON("review-ring", "member")
			}
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-"})
		if err != nil || rc != 0 {
			t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
		}
		if len(rt.reqs) != 2 || rt.reqs[1].URL.Path != "/meshes/join" {
			t.Fatalf("expected preview+join, got %d reqs", len(rt.reqs))
		}
		if !strings.Contains(errb.String(), cli.MeshJoinHiddenPromptText) {
			t.Fatalf("expected hidden prompt on stderr, got %q", errb.String())
		}
		if strings.Contains(out.String(), testJoinInvite) || strings.Contains(errb.String(), testJoinInvite) {
			t.Fatalf("invite secret leaked")
		}
	})

	t.Run("decline", func(t *testing.T) {
		clearHarnessEnv(t)
		stdinIsTTY = func() bool { return true }
		stdinReader = strings.NewReader(testJoinInvite + "\nn\n")
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
				return 200, testJoinPreviewJSON("review-ring", "", "")
			}
			t.Errorf("unexpected HTTP call %s %s after decline", req.Method, req.URL.Path)
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-"})
		if err != nil || rc != 1 {
			t.Fatalf("rc=%d err=%v, want rc=1 err=nil", rc, err)
		}
		if !strings.Contains(out.String(), "not joined; the invite is unused.") {
			t.Fatalf("unexpected stdout on decline: %q", out.String())
		}
	})
}

func TestMeshJoinAdversarialInputsFailClosedBeforeHTTP(t *testing.T) {
	// Boundary: exact 4096 bytes ending with valid invite URL is allowed.
	t.Run("exact 4096 bytes boundary accepted", func(t *testing.T) {
		clearHarnessEnv(t)
		prefix := "https://session-exchange.com/meshes/invite#"
		padLen := maxInviteStdinBytes - len(prefix) - len(testJoinInvite)
		exact := strings.Repeat(" ", padLen) + prefix + testJoinInvite
		if len(exact) != maxInviteStdinBytes {
			t.Fatalf("setup len=%d, want %d", len(exact), maxInviteStdinBytes)
		}
		stdinReader = strings.NewReader(exact)
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			return 200, testJoinPreviewJSON("boundary-mesh", "", "")
		}}
		setupCellCreateEnv(t, testAdminBase, rt)
		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
		if err != nil || rc != 0 {
			t.Fatalf("exact 4096 bytes failed: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
		}
	})

	badStdinCases := []struct {
		name  string
		input []byte
	}{
		{"oversized 4097 bytes", append(bytes.Repeat([]byte(" "), maxInviteStdinBytes-len(testJoinInvite)+1), []byte(testJoinInvite)...)},
		{"oversized 8 KiB", bytes.Repeat([]byte("a"), 8192)},
		{"empty stdin", []byte("")},
		{"whitespace only", []byte("   \t\r\n")},
		{"NUL after secret", []byte(testJoinInvite + "\x00")},
		{"NUL before secret", []byte("\x00" + testJoinInvite)},
		{"NUL before newline", []byte(testJoinInvite + "\x00\n")},
		{"ESC control char in URL prefix", []byte("https://session-exchange.com/meshes/invite\x1b[31m#" + testJoinInvite)},
		{"BEL control char in secret", []byte(testJoinInvite + "\x07")},
		{"DEL byte 0x7f", []byte(testJoinInvite + "\x7f")},
		{"embedded CR", []byte("https://host\r#" + testJoinInvite)},
		{"double UTF-8 BOM raw", append([]byte{0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf}, []byte(testJoinInvite+"\n")...)},
		{"double UTF-8 BOM URL", append([]byte{0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf}, []byte("https://session-exchange.com/meshes/invite#"+testJoinInvite+"\n")...)},
		{"invalid UTF-8 bytes", append([]byte{0xff, 0xfe}, []byte("#"+testJoinInvite)...)},
		{"not an invite URL", []byte("https://x.example/whatever\n")},
		{"too-short secret", []byte("a4sx_minv_short\n")},
		{"wrong prefix", []byte("a4sx_other_0123456789abcdef012345\n")},
	}

	for _, tc := range badStdinCases {
		t.Run("stdin/"+tc.name, func(t *testing.T) {
			clearHarnessEnv(t)
			stdinReader = bytes.NewReader(tc.input)
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
				t.Errorf("bad stdin %q must NOT make HTTP call (%s %s)", tc.name, req.Method, req.URL.Path)
				return 500, `{}`
			}}
			setupCellCreateEnv(t, testAdminBase, rt)

			var out, errb strings.Builder
			_, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
			var ee *cli.ExitError
			if !errors.As(err, &ee) || !strings.Contains(ee.Text, "not an a4sx mesh invite") {
				t.Fatalf("expected bad-invite ExitError, got %v", err)
			}
			if len(rt.reqs) != 0 {
				t.Fatalf("expected 0 HTTP calls, got %d", len(rt.reqs))
			}
			if strings.Contains(ee.Text, testJoinInvite) || strings.Contains(out.String(), testJoinInvite) ||
				strings.Contains(errb.String(), testJoinInvite) {
				t.Fatalf("invite secret leaked in error/output")
			}
		})
	}

	badArgvCases := [][]string{
		{"https://x.example/whatever"},
		{"a4sx_minv_tooshort"},
		{"https://x.example/invite\x00#" + testJoinInvite},
		{testJoinInvite + "\x1b[31m"},
		{testJoinInvite + "\r"},
		{testJoinInvite + "\x07"},
	}
	for _, argv := range badArgvCases {
		clearHarnessEnv(t)
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			t.Errorf("bad argv %v must NOT make HTTP call", argv)
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)
		var out, errb strings.Builder
		_, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
		var ee *cli.ExitError
		if !errors.As(err, &ee) || !strings.Contains(ee.Text, "not an a4sx mesh invite") {
			t.Fatalf("argv=%v: expected bad-invite ExitError, got %v", argv, err)
		}
		if len(rt.reqs) != 0 {
			t.Fatalf("argv=%v: expected 0 HTTP calls, got %d", argv, len(rt.reqs))
		}
		if strings.Contains(ee.Text, testJoinInvite) {
			t.Fatalf("argv=%v: secret leaked in error %q", argv, ee.Text)
		}
	}

	// Flag mutual exclusion: --preview with --request or --workspace -> UsageError (exit 2), 0 HTTP calls.
	for _, argv := range [][]string{
		{testAdminMeshID, "--preview", "--request"},
		{testAdminMeshID, "--preview", "--workspace", "t_1"},
	} {
		clearHarnessEnv(t)
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			t.Errorf("conflicting flags %v must NOT make HTTP call", argv)
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)
		var out, errb strings.Builder
		_, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
		var ue *cli.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("argv=%v: expected UsageError, got %v", argv, err)
		}
		if len(rt.reqs) != 0 {
			t.Fatalf("argv=%v: expected 0 HTTP calls", argv)
		}
	}
}

func TestMeshJoinServerErrorsAndZeroTokenEcho(t *testing.T) {
	cases := []struct {
		name     string
		onPath   string
		status   int
		code     string
		msg      string
		wantReqs int
	}{
		{
			name:     "404 invalid or expired invite on preview",
			onPath:   "/meshes/invite-preview",
			status:   404,
			code:     "invite_not_found",
			msg:      "Invite " + testJoinInvite + " not found or expired.",
			wantReqs: 1,
		},
		{
			name:     "403 invite bound to another email",
			onPath:   "/meshes/invite-preview",
			status:   403,
			code:     "invite_bound",
			msg:      "Invite " + testJoinInvite + " belongs to another email.",
			wantReqs: 1,
		},
		{
			name:     "429 rate limited",
			onPath:   "/meshes/invite-preview",
			status:   429,
			code:     "rate_limited",
			msg:      "Too many invite attempts for " + testJoinInvite,
			wantReqs: 1,
		},
		{
			name:     "409 already member on join",
			onPath:   "/meshes/join",
			status:   409,
			code:     "already_member",
			msg:      "Already a member (invite " + testJoinInvite + ").",
			wantReqs: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearHarnessEnv(t)
			stdinReader = strings.NewReader(testJoinInvite + "\n")
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
				if req.URL.Path == tc.onPath {
					errObj, _ := json.Marshal(map[string]any{
						"error": map[string]any{"code": tc.code, "message": tc.msg},
					})
					return tc.status, string(errObj)
				}
				if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
					return 200, testJoinPreviewJSON("review-ring", "", "")
				}
				return 500, `{}`
			}}
			setupCellCreateEnv(t, testAdminBase, rt)

			var out, errb strings.Builder
			rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--yes", "--json"})
			if err != nil || rc != 1 {
				t.Fatalf("rc=%d err=%v, want rc=1 err=nil (out=%q err=%q)", rc, err, out.String(), errb.String())
			}
			if len(rt.reqs) != tc.wantReqs {
				t.Fatalf("got %d reqs, want %d", len(rt.reqs), tc.wantReqs)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout polluted on error: %q", out.String())
			}
			if !strings.Contains(errb.String(), tc.code) {
				t.Fatalf("stderr %q missing error code %q", errb.String(), tc.code)
			}
			if strings.Contains(errb.String(), testJoinInvite) || strings.Contains(out.String(), testJoinInvite) {
				t.Fatalf("raw invite token echoed in error output: %q", errb.String())
			}
			if !strings.Contains(errb.String(), "<redacted>") {
				t.Fatalf("expected secret redaction marker in stderr: %q", errb.String())
			}
		})
	}
}

func TestMeshJoinSanitizesUntrustedServerStrings(t *testing.T) {
	clearHarnessEnv(t)
	stdinReader = strings.NewReader(testJoinInvite + "\n")
	evilName := "\x1b[31mEvil\x1b[0m\r\n\u202espoof\x07"
	evilNote := "\x1b]2;pwn\x07line1\nline2\u202e"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "POST" && req.URL.Path == "/meshes/invite-preview":
			return 200, testJoinPreviewJSON(evilName, evilNote, "2026-10-31\x1b[31mT00:00:00Z")
		case req.Method == "POST" && req.URL.Path == "/meshes/join":
			return 200, testJoinCardJSON(evilName, "member\x1b[31m")
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--yes"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}
	text := out.String()
	for _, forbidden := range []string{"\x1b", "\x07", "\r", "\u202e"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("forbidden control/bidi rune %q survived sanitization in %q", forbidden, text)
		}
	}
	if !strings.Contains(text, "«[31mEvil[0mspoof»") {
		t.Fatalf("expected sanitized guillemet-framed mesh name in %q", text)
	}
	if !strings.Contains(text, "note from the admin: ]2;pwnline1line2") {
		t.Fatalf("expected sanitized admin note in %q", text)
	}
	if !strings.Contains(text, "joined «[31mEvil[0mspoof» as member[31m ("+testAdminMeshID+")") {
		t.Fatalf("expected sanitized final joined line in %q", text)
	}

	// Verify preview mesh name, admin note, and final joined name ALSO redact secrets while cleaning.
	clearHarnessEnv(t)
	stdinReader = strings.NewReader(testJoinInvite + "\n")
	rt2 := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "POST" && req.URL.Path == "/meshes/invite-preview":
			return 200, testJoinPreviewJSON("m\x1b[31m-"+testJoinInvite, "n\x07-"+testJoinInvite, "2026-10-31T00:00:00Z")
		case req.Method == "POST" && req.URL.Path == "/meshes/join":
			return 200, testJoinCardJSON("final\u202e-"+testJoinInvite, "member")
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt2)
	out.Reset()
	errb.Reset()
	rc, err = Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--yes"})
	if err != nil || rc != 0 {
		t.Fatalf("secret-sanitized human join: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}
	if strings.Contains(out.String(), testJoinInvite) {
		t.Fatalf("human preview/note/joined output leaked invite secret: %q", out.String())
	}
	if !strings.Contains(out.String(), "invite to «m[31m-<redacted>»") ||
		!strings.Contains(out.String(), "note from the admin: n-<redacted>") ||
		!strings.Contains(out.String(), "joined «final-<redacted>» as member") {
		t.Fatalf("unexpected cleaned+redacted human output: %q", out.String())
	}
}

func TestMeshJoinRequestAndWorkspaceParity(t *testing.T) {
	t.Run("request with message and yes", func(t *testing.T) {
		clearHarnessEnv(t)
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			switch {
			case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
				return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"review-ring"}`
			case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/requests":
				return 201, `{"request_id":"jrq_7","status":"pending"}`
			}
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb},
			[]string{testAdminMeshID, "--request", "--message", "hi", "--yes"})
		if err != nil || rc != 0 {
			t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
		}
		sent := decodeJSONObj(t, string(rt.bodies[1]))
		if sent["message"] != "hi" {
			t.Fatalf("unexpected request body: %+v", sent)
		}
		want := "Your request to join «review-ring» was sent. An admin will decide. (request jrq_7)"
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stdout %q missing %q", out.String(), want)
		}
	})

	t.Run("request without yes non-TTY refuses", func(t *testing.T) {
		clearHarnessEnv(t)
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			if req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID {
				return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"review-ring"}`
			}
			t.Errorf("must not POST request without --yes on non-TTY")
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		_, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--request"})
		var ee *cli.ExitError
		if !errors.As(err, &ee) || !strings.Contains(ee.Text, "run the command again with --yes") {
			t.Fatalf("expected non-TTY refusal, got %v", err)
		}
		if !strings.Contains(errb.String(), "Ask to join?") {
			t.Fatalf("expected Ask to join? on stderr, got %q", errb.String())
		}
	})

	t.Run("workspace join needs_signin returns exit 3", func(t *testing.T) {
		clearHarnessEnv(t)
		const intent = "cfi_wsjoin01"
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			if req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/join" {
				return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`
			}
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)
		openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb},
			[]string{testAdminMeshID, "--workspace", "t_1", "--json"})
		if err != nil || rc != meshExitNeedsBrowser {
			t.Fatalf("rc=%d err=%v, want rc=%d", rc, err, meshExitNeedsBrowser)
		}
		sent := decodeJSONObj(t, string(rt.bodies[0]))
		if sent["workspace"] != "t_1" {
			t.Fatalf("unexpected workspace payload: %+v", sent)
		}
		if out.Len() != 0 {
			t.Fatalf("stdout polluted under --json on 409 needs_signin: %q", out.String())
		}
		if !strings.Contains(errb.String(), "/meshes/confirm/"+intent) {
			t.Fatalf("expected confirm URL on stderr, got %q", errb.String())
		}
	})

	t.Run("join 409 needs_signin with --wait --json", func(t *testing.T) {
		clearHarnessEnv(t)
		stdinReader = strings.NewReader(testJoinInvite + "\n")
		const intent = "cfi_invjoin02"
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			switch {
			case req.Method == "POST" && req.URL.Path == "/meshes/invite-preview":
				return 200, testJoinPreviewJSON("review-ring", "", "")
			case req.Method == "POST" && req.URL.Path == "/meshes/join":
				return 409, `{"error":{"code":"needs_signin","details":{"confirm_url":"https://` + testAdminBase + `/meshes/confirm/` + intent + `"}}}`
			case req.Method == "GET" && req.URL.Path == "/meshes/confirm/"+intent+"/status":
				return 200, `{"status":"confirmed","result_ref":"` + testAdminMeshID + `"}`
			}
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)
		openURL = func(u string, noBrowser bool) (bool, string, func()) { return true, "", func() {} }

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--yes", "--wait", "--json"})
		if err != nil || rc != 0 {
			t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
		}
		got := decodeJSONObj(t, out.String())
		if got["confirmed"] != true || got["mesh_id"] != testAdminMeshID {
			t.Fatalf("unexpected confirmed json: %+v", got)
		}
		if !strings.Contains(errb.String(), "/meshes/confirm/"+intent) {
			t.Fatalf("expected confirm URL on stderr, got %q", errb.String())
		}
	})
}

type panicOnReadReader struct{ reads atomic.Int32 }

func (p *panicOnReadReader) Read(_ []byte) (int, error) {
	p.reads.Add(1)
	return 0, errors.New("stdinReader must not be read when echo-off fails")
}

func TestMeshJoinEchoOffFailureRefusesBeforePrompt(t *testing.T) {
	clearHarnessEnv(t)
	stdinIsTTY = func() bool { return true }
	pr := &panicOnReadReader{}
	stdinReader = pr

	oldDisable := disableStdinEchoFn
	oldFlush := flushStdinTTYFn
	flushed := false
	disableStdinEchoFn = func() (func(), error) {
		return nil, errors.New("enotty: cannot disable echo")
	}
	flushStdinTTYFn = func() { flushed = true }
	t.Cleanup(func() {
		disableStdinEchoFn = oldDisable
		flushStdinTTYFn = oldFlush
	})

	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		t.Errorf("echo-off failure must not make HTTP calls (%s %s)", req.Method, req.URL.Path)
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	_, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-"})
	var ee *cli.ExitError
	want := "a4sx: this terminal can't hide what you type, so a4sx didn't ask for the invite. Run the command again in another terminal."
	if !errors.As(err, &ee) || ee.Text != want {
		t.Fatalf("err=%v, want ExitError %q", err, want)
	}
	if pr.reads.Load() != 0 {
		t.Fatalf("stdinReader was read %d times despite echo-off refusal", pr.reads.Load())
	}
	if strings.Contains(errb.String(), cli.MeshJoinHiddenPromptText) || strings.Contains(out.String(), cli.MeshJoinHiddenPromptText) {
		t.Fatalf("hidden prompt was printed despite echo-off failure: out=%q err=%q", out.String(), errb.String())
	}
	if flushed {
		t.Fatalf("flushStdinTTYFn must not be called when echo-off fails")
	}
	if len(rt.reqs) != 0 {
		t.Fatalf("expected 0 HTTP calls, got %d", len(rt.reqs))
	}
}

func TestMeshJoinDisableEchoSignalGuardLifecycle(t *testing.T) {
	// 1. Failure in applyDisable returns error and leaks no goroutines.
	beforeFail := runtime.NumGoroutine()
	if _, err := disableEchoWithSignalGuard(func() (func(), error) {
		return nil, errors.New("ioctl failed")
	}); err == nil {
		t.Fatalf("expected error from failing applyDisable")
	}
	if got := runtime.NumGoroutine(); got > beforeFail+2 {
		t.Fatalf("goroutine leak on applyDisable failure: before=%d after=%d", beforeFail, got)
	}

	// 2. Normal restore invokes hardware restore exactly once, is idempotent, and exits watcher cleanly.
	var calls atomic.Int32
	restore, err := disableEchoWithSignalGuard(func() (func(), error) {
		return func() { calls.Add(1) }, nil
	})
	if err != nil {
		t.Fatalf("disableEchoWithSignalGuard: %v", err)
	}
	restore()
	restore() // idempotent
	if calls.Load() != 1 {
		t.Fatalf("expected hardware restore once, got %d", calls.Load())
	}
}

func TestMeshJoinTTYFlushesTypeaheadHook(t *testing.T) {
	clearHarnessEnv(t)
	stdinIsTTY = func() bool { return true }
	stdinReader = strings.NewReader(testJoinInvite + "\nn\n")

	var events []string
	oldDisable := disableStdinEchoFn
	oldFlush := flushStdinTTYFn
	disableStdinEchoFn = func() (func(), error) {
		events = append(events, "disable")
		restored := false
		return func() {
			if !restored {
				restored = true
				events = append(events, "restore")
			}
		}, nil
	}
	flushStdinTTYFn = func() { events = append(events, "flush") }
	t.Cleanup(func() {
		disableStdinEchoFn = oldDisable
		flushStdinTTYFn = oldFlush
	})

	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
			return 200, testJoinPreviewJSON("review-ring", "", "")
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-"})
	if err != nil || rc != 1 {
		t.Fatalf("rc=%d err=%v", rc, err)
	}
	if len(events) < 5 || events[0] != "disable" || events[1] != "flush" || events[2] != "flush" ||
		events[3] != "restore" || events[4] != "flush" {
		t.Fatalf("expected [disable flush flush restore flush ...], got %v", events)
	}
}

func TestMeshJoinOpenPipeDoesNotHang(t *testing.T) {
	clearHarnessEnv(t)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	stdinReader = pr

	// Write invite + newline WITHOUT closing pw (open pipe).
	go func() {
		_, _ = pw.Write([]byte(testJoinInvite + "\n"))
	}()

	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
			return 200, testJoinPreviewJSON("pipe-mesh", "", "")
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	type result struct {
		rc  int
		err error
		out string
	}
	ch := make(chan result, 1)
	go func() {
		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
		ch <- result{rc: rc, err: err, out: out.String()}
	}()

	select {
	case res := <-ch:
		if res.err != nil || res.rc != 0 {
			t.Fatalf("open pipe failed: rc=%d err=%v out=%q", res.rc, res.err, res.out)
		}
		got := decodeJSONObj(t, res.out)
		card, _ := got["card"].(map[string]any)
		if card["name"] != "pipe-mesh" {
			t.Fatalf("unexpected card: %+v", card)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("mesh join - blocked waiting for EOF on an open pipe")
	}
}

func TestMeshJoinNonTTYMultilineNeverAutoConfirms(t *testing.T) {
	clearHarnessEnv(t)
	stdinReader = strings.NewReader(testJoinInvite + "\ny\n")
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
			return 200, testJoinPreviewJSON("review-ring", "", "")
		}
		t.Errorf("non-TTY multiline stdin must NEVER call %s %s without --yes", req.Method, req.URL.Path)
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	_, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-"})
	var ee *cli.ExitError
	if !errors.As(err, &ee) || !strings.Contains(ee.Text, "run the command again with --yes") {
		t.Fatalf("expected non-TTY refusal, got %v", err)
	}
	if len(rt.reqs) != 1 || rt.reqs[0].URL.Path != "/meshes/invite-preview" {
		t.Fatalf("expected only preview call, got %d reqs", len(rt.reqs))
	}
}

func TestMeshJoinStdinSingleUTF8BOMAccepted(t *testing.T) {
	bom := []byte{0xef, 0xbb, 0xbf}
	cases := []struct {
		name  string
		input []byte
	}{
		{"BOM + raw secret", append(append([]byte{}, bom...), []byte(testJoinInvite+"\n")...)},
		{"BOM + invite URL", append(append([]byte{}, bom...), []byte("https://session-exchange.com/meshes/invite#"+testJoinInvite+"\r\n")...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearHarnessEnv(t)
			stdinReader = bytes.NewReader(tc.input)
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
				if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
					return 200, testJoinPreviewJSON("bom-mesh", "", "")
				}
				return 500, `{}`
			}}
			setupCellCreateEnv(t, testAdminBase, rt)

			var out, errb strings.Builder
			rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
			if err != nil || rc != 0 {
				t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
			}
			sent := decodeJSONObj(t, string(rt.bodies[0]))
			if sent["invite"] != testJoinInvite {
				t.Fatalf("unexpected invite sent: %+v", sent)
			}
		})
	}
}

func TestMeshJoinRedactsSecretsInAdditionalPaths(t *testing.T) {
	// (a) Invite secret/link passed with --request or --workspace -> resolveID must redact it.
	for _, argv := range [][]string{
		{testJoinInvite, "--request"},
		{"https://session-exchange.com/meshes/invite#" + testJoinInvite, "--request"},
		{testJoinInvite, "--workspace", "t_1"},
		{"https://session-exchange.com/meshes/invite#" + testJoinInvite, "--workspace", "t_1"},
	} {
		clearHarnessEnv(t)
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			t.Errorf("unexpected HTTP call for %v", argv)
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		_, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
		if err == nil {
			t.Fatalf("argv=%v: expected error", argv)
		}
		if strings.Contains(err.Error(), testJoinInvite) || strings.Contains(out.String(), testJoinInvite) ||
			strings.Contains(errb.String(), testJoinInvite) {
			t.Fatalf("argv=%v: secret leaked in err=%q out=%q errb=%q", argv, err.Error(), out.String(), errb.String())
		}
		if !strings.Contains(err.Error(), "<redacted>") {
			t.Fatalf("argv=%v: expected <redacted> in error %q", argv, err.Error())
		}
	}

	// (b) Invite secret passed as extra positional or unknown flag -> UsageError scrubs it.
	for _, argv := range [][]string{
		{"-", testJoinInvite},
		{"--unknown=" + testJoinInvite, "-"},
		{"--yes=" + testJoinInvite, "-"},
		{"-", "https://session-exchange.com/meshes/invite#" + testJoinInvite},
	} {
		clearHarnessEnv(t)
		var out, errb strings.Builder
		_, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
		var ue *cli.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("argv=%v: expected UsageError, got %v", argv, err)
		}
		if strings.Contains(ue.Error(), testJoinInvite) {
			t.Fatalf("argv=%v: UsageError leaked invite secret: %q", argv, ue.Error())
		}
		if !strings.Contains(ue.Error(), "<redacted>") {
			t.Fatalf("argv=%v: expected <redacted> in UsageError %q", argv, ue.Error())
		}
	}

	// (c) Server echoes percent-encoded forms of the invite secret -> scrubbed cleanly!
	encodedForms := []struct {
		name    string
		echoed  string
		mustNot string
	}{
		{"underscores %5F", "a4sx%5Fminv%5F0123456789abcdef012345", "0123456789abcdef012345"},
		{"lowercase %5f", "a4sx%5fminv%5f0123456789abcdef012345", "0123456789abcdef012345"},
		{"hex inside body", "a4sx_minv_012345%36%3789abcdef012345", "89abcdef012345"},
		{"full prefix encoded", "%61%34%73%78%5f%6d%69%6e%76%5f0123456789abcdef012345", "0123456789abcdef012345"},
		{"double encoded", "a4sx%255Fminv%255F0123456789abcdef012345", "0123456789abcdef012345"},
	}
	for _, tc := range encodedForms {
		t.Run("server_echo/"+tc.name, func(t *testing.T) {
			clearHarnessEnv(t)
			stdinReader = strings.NewReader(testJoinInvite + "\n")
			rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
				b, _ := json.Marshal(map[string]any{
					"error": map[string]any{
						"code":    "invite_not_found",
						"message": "Bad invite: " + tc.echoed + " (expired)",
					},
				})
				return 404, string(b)
			}}
			setupCellCreateEnv(t, testAdminBase, rt)

			var out, errb strings.Builder
			rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
			if err != nil || rc != 1 {
				t.Fatalf("rc=%d err=%v", rc, err)
			}
			if strings.Contains(errb.String(), tc.mustNot) || strings.Contains(errb.String(), tc.echoed) {
				t.Fatalf("percent-encoded secret leaked in stderr: %q", errb.String())
			}
			if !strings.Contains(errb.String(), "<redacted>") {
				t.Fatalf("expected <redacted> in stderr: %q", errb.String())
			}
		})
	}
}

func TestMeshJoinBadInvitePreservesExactPlaceholder(t *testing.T) {
	const wantExact = "a4sx: that is not an a4sx mesh invite (a link ending in #a4sx_minv_…, or the a4sx_minv_… secret itself)"

	// 1. Human / Finish stderr path preserves exact approved placeholder text verbatim.
	clearHarnessEnv(t)
	var out, errb strings.Builder
	rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"https://x.example/whatever"})
	gotRC := cli.Finish(cli.Streams{Out: &out, Err: &errb}, rc, err)
	if gotRC != 1 {
		t.Fatalf("Finish rc=%d, want 1", gotRC)
	}
	if strings.TrimSpace(errb.String()) != wantExact {
		t.Fatalf("stderr = %q, want %q", strings.TrimSpace(errb.String()), wantExact)
	}
	if strings.Contains(errb.String(), "<redacted>") {
		t.Fatalf("bare placeholder was wrongly redacted in stderr: %q", errb.String())
	}

	// 2. RunJSON (--json) error envelope also preserves the exact approved text verbatim.
	clearHarnessEnv(t)
	out.Reset()
	errb.Reset()
	jrc := cli.RunJSON(cli.Streams{Out: &out, Err: &errb}, func(s cli.Streams) (int, error) {
		return Join(s, []string{"https://x.example/whatever", "--json"})
	})
	if jrc != 1 {
		t.Fatalf("RunJSON rc=%d, want 1", jrc)
	}
	if strings.TrimSpace(errb.String()) != wantExact {
		t.Fatalf("RunJSON stderr = %q, want %q", strings.TrimSpace(errb.String()), wantExact)
	}
	doc := decodeJSONObj(t, out.String())
	errObj, _ := doc["error"].(map[string]any)
	wantMsg := strings.TrimPrefix(wantExact, "a4sx: ")
	if errObj["message"] != wantMsg {
		t.Fatalf("RunJSON error.message = %q, want %q", errObj["message"], wantMsg)
	}
	if strings.Contains(out.String(), "<redacted>") {
		t.Fatalf("bare placeholder was wrongly redacted in JSON output: %q", out.String())
	}
}

func TestMeshJoinRefusesEmptyOrNullPreviewEvenWithYes(t *testing.T) {
	const wantIncomplete = "a4sx: the server sent an incomplete invite preview, so nothing was joined. Try again later."
	badBodies := []struct {
		name string
		body string
	}{
		{"empty object", "{}"},
		{"missing card", `{"role":"member"}`},
		{"null card", `{"card":null,"role":"member"}`},
		{"empty card", `{"card":{},"role":"member"}`},
		{"whitespace only name and id", `{"card":{"name":"   \t ","mesh_id":"   "},"role":"member"}`},
		{"control and invisible only name with no id", `{"card":{"name":"\u200B\u202E\u0007\u000d\u000a","mesh_id":""},"role":"member"}`},
		{"control only id with no name", `{"card":{"name":"","mesh_id":"\u0000\u001b\u200B"},"role":"member"}`},
	}

	for _, tc := range badBodies {
		for _, jsonMode := range []bool{false, true} {
			mode := "human"
			if jsonMode {
				mode = "json"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				clearHarnessEnv(t)
				stdinReader = strings.NewReader(testJoinInvite + "\n")
				joinCalls := 0
				rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
					switch req.URL.Path {
					case "/meshes/invite-preview":
						return 200, tc.body
					case "/meshes/join":
						joinCalls++
						return 200, testJoinCardJSON("should-not-join", "member")
					}
					return 500, `{}`
				}}
				setupCellCreateEnv(t, testAdminBase, rt)

				argv := []string{"-", "--yes"}
				if jsonMode {
					argv = append(argv, "--json")
				}
				var out, errb strings.Builder
				_, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
				var ee *cli.ExitError
				if !errors.As(err, &ee) || ee.Text != wantIncomplete {
					t.Fatalf("expected incomplete preview ExitError %q for %q, got %v", wantIncomplete, tc.body, err)
				}
				if joinCalls != 0 {
					t.Fatalf("POST /meshes/join MUST NOT be called when preview is %q (got %d)", tc.body, joinCalls)
				}
				if jsonMode && out.Len() != 0 {
					t.Fatalf("stdout polluted under --json on invalid preview: %q", out.String())
				}
			})
		}
	}

	// Empty and non-object ("null") 200 bodies are rejected centrally by cli.Call with HTTPNotServerText (rc=1, nothing joined).
	for _, tc := range []struct {
		name string
		body string
	}{
		{"null", "null"},
		{"empty body", ""},
	} {
		for _, jsonMode := range []bool{false, true} {
			mode := "human"
			if jsonMode {
				mode = "json"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				clearHarnessEnv(t)
				stdinReader = strings.NewReader(testJoinInvite + "\n")
				joinCalls := 0
				rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
					switch req.URL.Path {
					case "/meshes/invite-preview":
						return 200, tc.body
					case "/meshes/join":
						joinCalls++
						return 200, testJoinCardJSON("should-not-join", "member")
					}
					return 500, `{}`
				}}
				setupCellCreateEnv(t, testAdminBase, rt)
				argv := []string{"-", "--yes"}
				if jsonMode {
					argv = append(argv, "--json")
				}
				var out, errb strings.Builder
				rc, err := Join(cli.Streams{Out: &out, Err: &errb}, argv)
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				if rc == 0 {
					t.Fatalf("expected non-zero rc on %s 200 preview body", tc.name)
				}
				if !strings.Contains(errb.String(), cli.HTTPNotServerText) {
					t.Fatalf("expected %q in stderr, got %q", cli.HTTPNotServerText, errb.String())
				}
				if joinCalls != 0 {
					t.Fatalf("POST /meshes/join MUST NOT be called when preview is %q (got %d)", tc.body, joinCalls)
				}
				if jsonMode && out.Len() != 0 {
					t.Fatalf("stdout polluted under --json on %s preview: %q", tc.name, out.String())
				}
			})
		}
	}
}

func TestMeshJoinJSONOutputAndErrorsScrubEchoedSecrets(t *testing.T) {
	const rtTok = "a4sx_rt_routersecret9876543210"

	t.Run("preview --json scrubs echoed secrets", func(t *testing.T) {
		clearHarnessEnv(t)
		stdinReader = strings.NewReader(testJoinInvite + "\n")
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			return 200, testJoinPreviewJSON("mesh-"+testJoinInvite, "note "+rtTok, "2026-10-31T00:00:00Z")
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
		if err != nil || rc != 0 {
			t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
		}
		if strings.Contains(out.String(), testJoinInvite) || strings.Contains(out.String(), rtTok) {
			t.Fatalf("preview --json leaked secret: %q", out.String())
		}
		got := decodeJSONObj(t, out.String())
		if !strings.Contains(got["note"].(string), "<redacted>") {
			t.Fatalf("expected <redacted> in preview JSON note: %+v", got)
		}
	})

	t.Run("join --yes --json scrubs echoed secrets", func(t *testing.T) {
		clearHarnessEnv(t)
		stdinReader = strings.NewReader(testJoinInvite + "\n")
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			switch req.URL.Path {
			case "/meshes/invite-preview":
				return 200, testJoinPreviewJSON("review-ring", "", "")
			case "/meshes/join":
				return 200, testJoinCardJSON("mesh-"+testJoinInvite+"-"+rtTok, "member")
			}
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--yes", "--json"})
		if err != nil || rc != 0 {
			t.Fatalf("rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
		}
		if strings.Contains(out.String(), testJoinInvite) || strings.Contains(out.String(), rtTok) {
			t.Fatalf("join --yes --json leaked secret: %q", out.String())
		}
		got := decodeJSONObj(t, out.String())
		if !strings.Contains(got["name"].(string), "<redacted>") {
			t.Fatalf("expected <redacted> in join JSON name: %+v", got)
		}
	})

	t.Run("invisible-split secret in server error is scrubbed", func(t *testing.T) {
		clearHarnessEnv(t)
		stdinReader = strings.NewReader(testJoinInvite + "\n")
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			b, _ := json.Marshal(map[string]any{
				"error": map[string]any{
					"code":    "invite_not_found",
					"message": "Bad a4sx_minv_\u200B0123456789abcdef012345!",
				},
			})
			return 404, string(b)
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
		if err != nil || rc != 1 {
			t.Fatalf("rc=%d err=%v", rc, err)
		}
		if strings.Contains(errb.String(), "0123456789abcdef012345") {
			t.Fatalf("invisible-split secret survived Clean/Scrub in stderr: %q", errb.String())
		}
		if !strings.Contains(errb.String(), "<redacted>") {
			t.Fatalf("expected <redacted> in stderr: %q", errb.String())
		}
	})

	t.Run("jsonServerRefusal scrubs raw and percent-encoded secrets", func(t *testing.T) {
		body, _ := cli.LoadsOrdered([]byte(`{"error":{"code":"bad","message":"leaked ` + testJoinInvite + ` and a4sx%5Frt%5Froutersecret9876543210"}}`))
		ref := jsonServerRefusal("read", testAdminBase, 400, body)
		if strings.Contains(ref.Message, testJoinInvite) || strings.Contains(ref.Message, "routersecret9876543210") {
			t.Fatalf("jsonServerRefusal leaked secret: %q", ref.Message)
		}
		if !strings.Contains(ref.Message, "<redacted>") {
			t.Fatalf("jsonServerRefusal missing <redacted>: %q", ref.Message)
		}
	})

	t.Run("preview and join --json scrub secrets in JSON keys too", func(t *testing.T) {
		clearHarnessEnv(t)
		stdinReader = strings.NewReader(testJoinInvite + "\n")
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			switch req.URL.Path {
			case "/meshes/invite-preview":
				return 200, `{"card":{"mesh_id":"` + testAdminMeshID + `","name":"key-mesh"},"role":"member","k_` + testJoinInvite + `":"v"}`
			case "/meshes/join":
				return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"key-mesh","role":"member","k_` + rtTok + `":"v"}`
			}
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		if rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"}); err != nil || rc != 0 {
			t.Fatalf("preview rc=%d err=%v", rc, err)
		}
		if strings.Contains(out.String(), testJoinInvite) || !strings.Contains(out.String(), `"k_<redacted>"`) {
			t.Fatalf("preview JSON key not scrubbed: %q", out.String())
		}

		stdinReader = strings.NewReader(testJoinInvite + "\n")
		out.Reset()
		errb.Reset()
		if rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--yes", "--json"}); err != nil || rc != 0 {
			t.Fatalf("join rc=%d err=%v", rc, err)
		}
		if strings.Contains(out.String(), rtTok) || !strings.Contains(out.String(), `"k_<redacted>"`) {
			t.Fatalf("join JSON key not scrubbed: %q", out.String())
		}
	})

	t.Run("request --json and workspace --json output valid scrubbed JSON", func(t *testing.T) {
		clearHarnessEnv(t)
		rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
			switch {
			case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
				return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"review-ring"}`
			case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/requests":
				return 201, `{"request_id":"jrq_9","status":"pending","echo":"` + testJoinInvite + `"}`
			case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/join":
				return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"review-ring","role":"member","echo":"` + rtTok + `"}`
			}
			return 500, `{}`
		}}
		setupCellCreateEnv(t, testAdminBase, rt)

		var out, errb strings.Builder
		rc, err := Join(cli.Streams{Out: &out, Err: &errb},
			[]string{testAdminMeshID, "--request", "--message", "hi", "--yes", "--json"})
		if err != nil || rc != 0 || errb.Len() != 0 {
			t.Fatalf("request --json: rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
		}
		if strings.Contains(out.String(), testJoinInvite) {
			t.Fatalf("request --json leaked secret: %q", out.String())
		}
		gotReq := decodeJSONObj(t, out.String())
		if gotReq["request_id"] != "jrq_9" || gotReq["echo"] != "<redacted>" {
			t.Fatalf("unexpected request JSON: %+v", gotReq)
		}

		out.Reset()
		errb.Reset()
		rc, err = Join(cli.Streams{Out: &out, Err: &errb},
			[]string{testAdminMeshID, "--workspace", "t_1", "--json"})
		if err != nil || rc != 0 || errb.Len() != 0 {
			t.Fatalf("workspace --json: rc=%d err=%v out=%q errb=%q", rc, err, out.String(), errb.String())
		}
		if strings.Contains(out.String(), rtTok) {
			t.Fatalf("workspace --json leaked secret: %q", out.String())
		}
		gotWS := decodeJSONObj(t, out.String())
		if gotWS["mesh_id"] != testAdminMeshID || gotWS["echo"] != "<redacted>" {
			t.Fatalf("unexpected workspace JSON: %+v", gotWS)
		}
	})

	t.Run("JSONError redacts secrets in message field", func(t *testing.T) {
		var out, errb strings.Builder
		s := cli.Streams{Out: &out, Err: &errb}
		rc := s.JSONError("bad_invite", "rejected "+testJoinInvite+" and "+rtTok)
		if rc != 1 {
			t.Fatalf("JSONError rc=%d, want 1", rc)
		}
		if strings.Contains(out.String(), testJoinInvite) || strings.Contains(out.String(), rtTok) {
			t.Fatalf("JSONError leaked secret: %q", out.String())
		}
		doc := decodeJSONObj(t, out.String())
		errObj, _ := doc["error"].(map[string]any)
		if errObj["message"] != "rejected <redacted> and <redacted>" {
			t.Fatalf("unexpected JSONError message: %q", errObj["message"])
		}
	})

	t.Run("meshErr pre-Clean and post-Clean scrubbers each catch unique inputs", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			msg  string
		}{
			{"ANSI CSI cut caught by pre-Clean scrubber", "Bad a4sx_minv_S\x1b[31m0123456789abcdef012345!"},
			{"NBSP cut caught by post-Clean scrubber", "Bad a4sx_minv_\u00A00123456789abcdef012345!"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clearHarnessEnv(t)
				stdinReader = strings.NewReader(testJoinInvite + "\n")
				rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
					b, _ := json.Marshal(map[string]any{
						"error": map[string]any{
							"code":    "invite_not_found",
							"message": tc.msg,
						},
					})
					return 404, string(b)
				}}
				setupCellCreateEnv(t, testAdminBase, rt)

				var out, errb strings.Builder
				rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
				if err != nil || rc != 1 {
					t.Fatalf("rc=%d err=%v", rc, err)
				}
				if strings.Contains(errb.String(), "0123456789abcdef012345") {
					t.Fatalf("secret leaked in stderr: %q", errb.String())
				}
				if !strings.Contains(errb.String(), "<redacted>") {
					t.Fatalf("expected <redacted> in stderr: %q", errb.String())
				}
			})
		}
	})
}

func TestMeshJoinPreviewBasicPlanNameDisplaysIntactBeforeJoinPrompt(t *testing.T) {
	clearHarnessEnv(t)
	stdinIsTTY = func() bool { return true }
	stdinReader = strings.NewReader(testJoinInvite + "\nn\n")
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		if req.Method == "POST" && req.URL.Path == "/meshes/invite-preview" {
			return 200, testJoinPreviewJSON("Basic plan", "", "")
		}
		t.Errorf("unexpected HTTP call %s %s after decline", req.Method, req.URL.Path)
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var combined strings.Builder
	rc, err := Join(cli.Streams{Out: &combined, Err: &combined}, []string{"-"})
	if err != nil || rc != 1 {
		t.Fatalf("rc=%d err=%v out=%q", rc, err, combined.String())
	}
	text := combined.String()
	if strings.Contains(text, "Basic <redacted>") {
		t.Fatalf("mesh name \"Basic plan\" was wrongly redacted: %q", text)
	}
	nameIdx := strings.Index(text, "«Basic plan»")
	joinIdx := strings.Index(text, "Join?")
	if nameIdx < 0 || joinIdx < 0 || nameIdx >= joinIdx {
		t.Fatalf("expected «Basic plan» intact before Join?, got %q", text)
	}
}

func TestMeshJoinPreviewJSONRedactsSecretInsideEscapeSequence(t *testing.T) {
	const escapedSecret = "a4sx_minv_fedcba9876543210fedcba"
	clearHarnessEnv(t)
	stdinReader = strings.NewReader(testJoinInvite + "\n")
	escapedName := "mesh \x1b]0;" + escapedSecret + "\x07"
	escapedNote := "\x1b]8;;https://x/#" + escapedSecret + "\x07"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch req.URL.Path {
		case "/meshes/invite-preview":
			return 200, testJoinPreviewJSON(escapedName, escapedNote, "2026-10-31T00:00:00Z")
		case "/meshes/join":
			return 200, testJoinCardJSON(escapedName, "member")
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--preview", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("preview rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}
	if strings.Contains(out.String(), escapedSecret) || strings.Contains(out.String(), "fedcba9876543210") {
		t.Fatalf("preview --json leaked secret inside escape sequence: %q", out.String())
	}
	got := decodeJSONObj(t, out.String())
	card, _ := got["card"].(map[string]any)
	if !strings.Contains(card["name"].(string), "<redacted>") || !strings.Contains(got["note"].(string), "<redacted>") {
		t.Fatalf("expected <redacted> in escaped preview JSON fields: %+v", got)
	}

	stdinReader = strings.NewReader(testJoinInvite + "\n")
	out.Reset()
	errb.Reset()
	rc, err = Join(cli.Streams{Out: &out, Err: &errb}, []string{"-", "--yes", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("join rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}
	if strings.Contains(out.String(), escapedSecret) || strings.Contains(out.String(), "fedcba9876543210") {
		t.Fatalf("join --yes --json leaked secret inside escape sequence: %q", out.String())
	}
	gotJoin := decodeJSONObj(t, out.String())
	if !strings.Contains(gotJoin["name"].(string), "<redacted>") {
		t.Fatalf("expected <redacted> in escaped join JSON name: %+v", gotJoin)
	}
}

func TestMeshJoinPasteWrappersAndTrailingPunctuation(t *testing.T) {
	url := "https://session-exchange.com/meshes/invite#" + testJoinInvite
	goodCases := []struct {
		name string
		arg  string
	}{
		{"double-quoted URL", `"` + url + `"`},
		{"single-quoted URL", `'` + url + `'`},
		{"angle-bracketed URL", `<` + url + `>`},
		{"markdown-paren URL with period", `(` + url + `).`},
		{"quoted bare secret", `'` + testJoinInvite + `'`},
		{"backtick bare secret", "`" + testJoinInvite + "`"},
		{"spaces around quoted URL", `  "` + url + `"  `},
		{"smart double-quoted URL", `“` + url + `”`},
		{"smart single-quoted secret", `‘` + testJoinInvite + `’`},
		{"guillemet URL with ellipsis", `‹` + url + `›…`},
	}
	for _, tc := range goodCases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb strings.Builder
			got, err := inviteSecret(cli.Streams{Out: &out, Err: &errb}, tc.arg)
			if err != nil {
				t.Fatalf("inviteSecret(%q) failed: %v", tc.name, err)
			}
			if got != testJoinInvite {
				t.Fatalf("inviteSecret(%q) = %q, want %q", tc.name, got, testJoinInvite)
			}
		})
	}

	// Security boundaries remain strict: embedded newlines, BOM, and control chars must still be rejected without echoing the secret.
	badCases := []string{
		testJoinInvite + "\nextra",
		"\ufeff" + testJoinInvite,
		testJoinInvite + "\x00",
	}
	for _, bad := range badCases {
		var out, errb strings.Builder
		_, err := inviteSecret(cli.Streams{Out: &out, Err: &errb}, bad)
		if err == nil {
			t.Fatalf("expected error for bad input %q", bad)
		}
		if strings.Contains(err.Error(), testJoinInvite) {
			t.Fatalf("inviteSecret leaked secret in error: %q", err.Error())
		}
	}
}
