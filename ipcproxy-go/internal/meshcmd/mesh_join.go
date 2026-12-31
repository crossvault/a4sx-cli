package meshcmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const maxInviteStdinBytes = 4096

var meshInviteSecretRE = regexp.MustCompile(`^a4sx_minv_[A-Za-z0-9_-]{16,128}$`)

// trimInviteWrappers strips outer quotes, brackets, and trailing chat/mail punctuation
// (as the website does) so invites copied from Slack/email/Markdown work on the first try.
func trimInviteWrappers(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, `"'`+"`"+`<([«“”‘’‹`)
	s = strings.TrimRight(s, `.,;:!?)]}>'"`+"`"+`»“”‘’›…`)
	return strings.TrimSpace(s)
}

// readBoundedLine reads up to limit bytes stopping after '\n' or EOF, without buffering
// past '\n' so a subsequent confirmation prompt on the same TTY stream sees remaining input
// and an open non-TTY pipe never hangs waiting for EOF.
func readBoundedLine(r io.Reader, limit int) ([]byte, error) {
	buf := make([]byte, 0, 128)
	var b [1]byte
	zeroReads := 0
	for len(buf) < limit {
		n, err := r.Read(b[:])
		if n > 0 {
			zeroReads = 0
			buf = append(buf, b[0])
			if b[0] == '\n' {
				return buf, nil
			}
		} else if err == nil {
			zeroReads++
			if zeroReads > 100 {
				return nil, io.ErrNoProgress
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return buf, nil
			}
			return nil, err
		}
	}
	return buf, nil
}

// inviteSecret extracts and validates an invite secret from `a4sx_minv_…`, an invite URL
// (`…/meshes/invite#<secret>`), or `-` (stdin, bounded strictly to 4 KiB).
// Never echoes raw input or the invite secret in any error.
func inviteSecret(s cli.Streams, arg string) (string, error) {
	badInvite := func() (string, error) {
		return "", cli.Exit(fmt.Sprintf(cli.MeshJoinBadInviteText, cli.Prog))
	}

	var raw string
	if arg == "-" {
		var rawBytes []byte
		var err error
		if stdinIsTTY() {
			restore, echoErr := disableStdinEchoFn()
			if echoErr != nil {
				return "", cli.Exit(cli.Format(cli.MeshJoinNoEchoText, "prog", cli.Prog))
			}
			defer restore()
			flushStdinTTYFn()
			fmt.Fprint(s.Err, cli.MeshJoinHiddenPromptText)
			rawBytes, err = readBoundedLine(stdinReader, maxInviteStdinBytes+1)
			flushStdinTTYFn()
			restore()
			fmt.Fprintln(s.Err)
		} else {
			rawBytes, err = readBoundedLine(stdinReader, maxInviteStdinBytes+1)
		}
		if err != nil || len(rawBytes) > maxInviteStdinBytes || !utf8.Valid(rawBytes) {
			return badInvite()
		}
		// Drop at most one leading UTF-8 BOM (U+FEFF) at the very start of stdin.
		rawBytes = bytes.TrimPrefix(rawBytes, []byte{0xef, 0xbb, 0xbf})
		// Reject NUL, any remaining BOM (double-BOM), and any forbidden control bytes on the line.
		for _, r := range string(rawBytes) {
			if r == 0 || r == '\ufeff' || (r < 0x20 && r != '\r' && r != '\n' && r != '\t') || r == 0x7f {
				return badInvite()
			}
		}
		// Allow only trailing CR/LF and outer spaces/tabs; embedded newlines or control chars are refused.
		raw = strings.Trim(strings.TrimRight(string(rawBytes), "\r\n"), " \t")
	} else {
		if len(arg) > maxInviteStdinBytes || !utf8.ValidString(arg) || hasControlRune(arg) || strings.ContainsRune(arg, '\ufeff') {
			return badInvite()
		}
		raw = strings.TrimSpace(arg)
	}

	if raw == "" || hasControlRune(raw) {
		return badInvite()
	}
	raw = trimInviteWrappers(raw)
	if idx := strings.IndexByte(raw, '#'); idx >= 0 {
		raw = raw[idx+1:]
	}
	raw = trimInviteWrappers(raw)
	if !meshInviteSecretRE.MatchString(raw) {
		return badInvite()
	}
	return raw, nil
}

func validInvitePreview(pv any) bool {
	o, ok := pv.(cli.Obj)
	if !ok || len(o) == 0 {
		return false
	}
	cv, hasCard := o.Get("card")
	if !hasCard {
		return false
	}
	card, ok := cv.(cli.Obj)
	if !ok {
		return false
	}
	cleanName := strings.TrimSpace(cli.Clean(cli.GetStr(card, "name"), 64))
	cleanID := strings.TrimSpace(cli.Clean(cli.GetStr(card, "mesh_id"), 40))
	return cleanName != "" || cleanID != ""
}

func printInvitePreview(out io.Writer, pv any) string {
	card, _ := cli.Get(pv, "card")
	rawName := cli.GetStr(card, "name")
	if rawName == "" {
		rawName = cli.GetStr(card, "mesh_id")
	}
	if rawName == "" {
		rawName = "?"
	}
	name := cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(rawName), 64))
	meshID := cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(cli.GetStr(card, "mesh_id")), 40))
	role := cli.GetStr(pv, "role")
	if role == "" {
		role = "member"
	}
	line := fmt.Sprintf(cli.MeshJoinPreviewLineText, name, meshID, cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(role), 12)))
	if exp := cli.GetStr(pv, "expires_at"); exp != "" {
		line += fmt.Sprintf(cli.MeshJoinPreviewValidUntilText, cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(exp), 32)))
	}
	fmt.Fprintln(out, line)
	if note := cli.GetStr(pv, "note"); note != "" {
		fmt.Fprintf(out, cli.MeshJoinPreviewNoteText+"\n", cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(note), 140)))
	}
	fmt.Fprintln(out, cli.Format(cli.MeshTextJoin, "a", name))
	return name
}

// Join is `mesh join <target> [--preview] [--request [--message M]] [--workspace W] [--yes] [--json]
// [--no-browser] [--wait]` (amdx's cmd_mesh_join, extended with --preview and --json).
func Join(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " mesh join"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--preview", "--request", "--yes", "--json", "--no-browser", "--wait"},
		Vals:  []string{"--message", "--workspace"},
		Pos:   []string{"target"},
	}, argv)
	if err != nil {
		return 0, err
	}

	preview := a.Bool("--preview")
	request := a.Bool("--request")
	yes := a.Bool("--yes")
	jsonMode := a.Bool("--json")
	noBrowser := a.Bool("--no-browser")
	wait := a.Bool("--wait")
	workspace := ""
	if w := a.Val("--workspace"); w != nil {
		workspace = *w
	}
	message := ""
	if m := a.Val("--message"); m != nil {
		message = *m
	}
	target := *a.P("target")

	if preview && request {
		return 0, &cli.UsageError{
			Prog: prog,
			Msg:  fmt.Sprintf(cli.ArgPrefixText, "--request", fmt.Sprintf(cli.ArgNotAllowedWithText, "--preview")),
		}
	}
	if preview && workspace != "" {
		return 0, &cli.UsageError{
			Prog: prog,
			Msg:  fmt.Sprintf(cli.ArgPrefixText, "--workspace", fmt.Sprintf(cli.ArgNotAllowedWithText, "--preview")),
		}
	}

	if workspace != "" || request {
		mid, err := resolveID(s, target)
		if err != nil {
			return 0, err
		}
		if workspace != "" {
			out := map[string]string{}
			st, r, rc, ok, err := callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/join",
				cli.MeshJoinWorkspaceWhat, cli.Obj{{K: "workspace", V: workspace}},
				callOpts{noBrowser: noBrowser, wait: wait, out: out, humanToErr: jsonMode})
			if err != nil {
				return 0, err
			}
			if !ok {
				if rc == 0 && jsonMode {
					doc := cli.Obj{{K: "mesh_id", V: mid}, {K: "confirmed", V: true}}
					s.PrintJSONIndent1(doc)
				}
				return rc, nil
			}
			if st == 202 && isObj(r) && cli.GetStr(r, "confirm_url") != "" {
				base, berr := cli.RegBase()
				if berr != nil {
					return 0, berr
				}
				hs := s
				if jsonMode {
					hs = cli.Streams{Out: s.Err, Err: s.Err}
				}
				hrc, _ := humanStep(hs, 409, syntheticNeedsSignin(cli.GetStr(r, "confirm_url")),
					cli.MeshJoinWorkspaceWhat, base, noBrowser, wait, out, "")
				if hrc == 0 && jsonMode {
					s.PrintJSONIndent1(cli.Obj{{K: "mesh_id", V: mid}, {K: "confirmed", V: true}})
				}
				return hrc, nil
			}
			if jsonMode {
				s.PrintJSONIndent1(cli.ScrubJSON(r))
				return 0, nil
			}
			role := cli.GetStr(r, "role")
			if role == "" {
				role = "member"
			}
			fmt.Fprintf(s.Out, cli.MeshJoinWorkspaceJoinedText+"\n",
				cli.Clean(cli.GetStr(r, "name"), 64), cli.Clean(role, 12))
			return 0, nil
		}

		// --request path
		_, card, rc, ok, err := callWithHuman(s, "GET", "/meshes/"+cli.Q(mid), cli.MeshShowWhat, nil,
			callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
		if err != nil || !ok {
			return rc, err
		}
		rawName := cli.GetStr(card, "name")
		if rawName == "" {
			rawName = mid
		}
		name := cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(rawName), 64))
		if !jsonMode {
			fmt.Fprintln(s.Out, cli.Format(cli.MeshTextJoin, "a", name))
		} else if !yes {
			fmt.Fprintln(s.Err, cli.Format(cli.MeshTextJoin, "a", name))
		}
		promptStreams := s
		if jsonMode {
			promptStreams = cli.Streams{Out: s.Err, Err: s.Err}
		}
		confirmed, err := confirmPrompt(promptStreams, cli.MeshJoinAskToJoinText, yes)
		if err != nil {
			return 0, err
		}
		if !confirmed {
			if !jsonMode {
				fmt.Fprintln(s.Out, cli.MeshJoinRequestNothingSentText)
			} else {
				fmt.Fprintln(s.Err, cli.MeshJoinRequestNothingSentText)
			}
			return 1, nil
		}
		body := cli.Obj{}
		if message != "" {
			body = cli.Obj{{K: "message", V: message}}
		}
		_, r, rc, ok, err := callWithHuman(s, "POST", "/meshes/"+cli.Q(mid)+"/requests",
			cli.MeshJoinRequestWhat, body, callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
		if err != nil || !ok {
			return rc, err
		}
		if jsonMode {
			s.PrintJSONIndent1(cli.ScrubJSON(r))
			return 0, nil
		}
		fmt.Fprintf(s.Out, "%s (request %s)\n",
			cli.Format(cli.MeshTextRequestSent, "a", name), cli.Clean(cli.GetStr(r, "request_id"), 40))
		return 0, nil
	}

	// Invite preview / redeem path
	secret, err := inviteSecret(s, target)
	if err != nil {
		return 0, err
	}
	_, pv, rc, ok, err := callWithHuman(s, "POST", "/meshes/invite-preview", cli.MeshJoinPreviewWhat,
		cli.Obj{{K: "invite", V: secret}}, callOpts{noBrowser: noBrowser, wait: wait, humanToErr: jsonMode})
	if err != nil || !ok {
		return rc, err
	}
	if !validInvitePreview(pv) {
		return 0, cli.Exit(cli.Format(cli.MeshJoinIncompletePreviewText, "prog", cli.Prog))
	}

	if preview {
		if jsonMode {
			s.PrintJSONIndent1(cli.ScrubJSON(pv))
			return 0, nil
		}
		printInvitePreview(s.Out, pv)
		return 0, nil
	}

	var name string
	if !jsonMode {
		name = printInvitePreview(s.Out, pv)
	} else {
		card, _ := cli.Get(pv, "card")
		rawName := cli.GetStr(card, "name")
		if rawName == "" {
			rawName = cli.GetStr(card, "mesh_id")
		}
		if rawName == "" {
			rawName = "?"
		}
		name = cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(rawName), 64))
		if !yes {
			printInvitePreview(s.Err, pv)
		}
	}

	promptStreams := s
	if jsonMode {
		promptStreams = cli.Streams{Out: s.Err, Err: s.Err}
	}
	if !yes && stdinIsTTY() {
		flushStdinTTYFn()
	}
	confirmed, err := confirmPrompt(promptStreams, cli.MeshJoinPromptText, yes)
	if err != nil {
		return 0, err
	}
	if !confirmed {
		if !jsonMode {
			fmt.Fprintln(s.Out, cli.MeshJoinDeclinedText)
		} else {
			fmt.Fprintln(s.Err, cli.MeshJoinDeclinedText)
		}
		return 1, nil
	}

	out := map[string]string{}
	st, r, rc, ok, err := callWithHuman(s, "POST", "/meshes/join", cli.MeshJoinWhat,
		cli.Obj{{K: "invite", V: secret}}, callOpts{noBrowser: noBrowser, wait: wait, out: out, humanToErr: jsonMode})
	if err != nil {
		return 0, err
	}
	if !ok {
		if rc == 0 && jsonMode {
			doc := cli.Obj{{K: "confirmed", V: true}}
			if ref := out["result_ref"]; ref != "" {
				doc = append(doc, pyjson.KV{K: "mesh_id", V: ref})
			}
			s.PrintJSONIndent1(doc)
		}
		return rc, nil
	}
	if st == 202 && isObj(r) && cli.GetStr(r, "confirm_url") != "" {
		base, berr := cli.RegBase()
		if berr != nil {
			return 0, berr
		}
		hs := s
		if jsonMode {
			hs = cli.Streams{Out: s.Err, Err: s.Err}
		}
		hrc, _ := humanStep(hs, 409, syntheticNeedsSignin(cli.GetStr(r, "confirm_url")),
			cli.MeshJoinWhat, base, noBrowser, wait, out, "")
		if hrc == 0 && jsonMode {
			doc := cli.Obj{{K: "confirmed", V: true}}
			if ref := out["result_ref"]; ref != "" {
				doc = append(doc, pyjson.KV{K: "mesh_id", V: ref})
			}
			s.PrintJSONIndent1(doc)
		}
		return hrc, nil
	}
	if jsonMode {
		s.PrintJSONIndent1(cli.ScrubJSON(r))
		return 0, nil
	}
	joinedName := cli.GetStr(r, "name")
	if joinedName == "" {
		joinedName = name
	}
	joinedRole := cli.GetStr(r, "role")
	if joinedRole == "" {
		joinedRole = "member"
	}
	fmt.Fprintf(s.Out, cli.MeshJoinJoinedText+"\n",
		cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(joinedName), 64)),
		cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(joinedRole), 12)),
		cli.ScrubSecrets(cli.Clean(cli.ScrubSecrets(cli.GetStr(r, "mesh_id")), 40)))
	fmt.Fprintln(s.Out, cli.MeshTextJoinNext)
	return 0, nil
}
