package launch

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	HookWriteAsk     = "write-ask"
	HookSenderNotice = "sender-notice"
	HookInfoNotice   = "info-notice"
	NoticePrefix     = "[a4sx ipc-proxy notice] "
	NoticeMaxRunes   = 2000
	InfoNoticeMaxSum = 8000
	SenderNoticeWait = 3 * time.Second
)

var (
	senderMsgIDRe   = regexp.MustCompile(`^[0-9A-Za-z_-]{8,64}$`)
	surrogateEscRe  = regexp.MustCompile(`\\u[dD][89a-fA-F][0-9a-fA-F]{2}`)
	surrogatePairRe = regexp.MustCompile(`\\u[dD][89aAbB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}`)
)

func hasLoneSurrogate(raw []byte) bool {
	if !surrogateEscRe.Match(raw) {
		return false
	}
	return surrogateEscRe.Match(surrogatePairRe.ReplaceAll(raw, nil))
}

// ResolveHookExe returns the resolved real path of the a4sx executable (never PATH lookup or .prev).
func ResolveHookExe(override string) string {
	p := override
	if p == "" {
		p, _ = os.Executable()
	}
	if p == "" {
		return cli.BrandSlug
	}
	p = evalSymlinksBestEffort(p)
	if cli.Win() && strings.HasSuffix(strings.ToLower(p), ".prev") {
		p = p[:len(p)-len(".prev")]
	}
	return p
}

func writeAskDecision(reason string) string {
	return pyjson.Dumps(pyjson.Obj{{K: "hookSpecificOutput", V: pyjson.Obj{
		{K: "hookEventName", V: "PreToolUse"}, {K: "permissionDecision", V: "ask"}, {K: "permissionDecisionReason", V: reason},
	}}})
}

func cmdHook(matcher, cmd string, timeout int) []pyjson.Obj {
	h := pyjson.Obj{{K: "type", V: "command"}, {K: "command", V: cmd}}
	if timeout > 0 {
		h = append(h, pyjson.KV{K: "timeout", V: timeout})
	}
	e := pyjson.Obj{}
	if matcher != "" {
		e = append(e, pyjson.KV{K: "matcher", V: matcher})
	}
	return []pyjson.Obj{append(e, pyjson.KV{K: "hooks", V: []pyjson.Obj{h}})}
}

func WriteAskHookList(exePath, cwd string) []pyjson.Obj {
	real := evalSymlinksBestEffort(cwd)
	reason := strings.ReplaceAll(WriteAskTemplate, "{cwd}", cli.Tilde(real))
	cmd := shJoin([]string{exePath, "launch-hook", HookWriteAsk, real, reason, evalSymlinksBestEffort(cli.Home())}) + " || printf '%s\\n' " + shQuote(writeAskDecision(reason))
	return cmdHook(IpcWriteTools, cmd, 0)
}

func SenderNoticeHookList(exePath, senderDir string) []pyjson.Obj {
	return cmdHook("SendMessage", shJoin([]string{exePath, "launch-hook", HookSenderNotice, senderDir})+" || true", 10)
}

func InfoNoticeHookList(exePath, senderDir string) []pyjson.Obj {
	return cmdHook("", shJoin([]string{exePath, "launch-hook", HookInfoNotice, senderDir})+" || true", 10)
}

func LaunchHook(kind string, args []string, stdin io.Reader, env []string) (string, int) {
	return LaunchHookWithWait(kind, args, stdin, env, SenderNoticeWait)
}

func LaunchHookWithWait(kind string, args []string, stdin io.Reader, _ []string, wait time.Duration) (string, int) {
	switch kind {
	case HookWriteAsk:
		return runWriteAskHook(args, stdin), 0
	case HookSenderNotice:
		return runSenderNoticeHook(args, stdin, wait), 0
	case HookInfoNotice:
		return runInfoNoticeHook(args), 0
	default:
		return "", 2
	}
}

func readJSONMap(raw []byte) (m map[string]any) {
	_ = json.Unmarshal(raw, &m)
	return m
}

func isPyFalsy(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case float64:
		return x == 0
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

func pyStrField(m map[string]any, key string) (string, bool) {
	v := m[key]
	if isPyFalsy(v) {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

func runWriteAskHook(args []string, stdin io.Reader) string {
	if len(args) < 3 {
		return ""
	}
	cRaw, reason, c, h := args[0], args[1], normCase(args[0]), normCase(args[2])
	ask := writeAskDecision(reason) + "\n"
	raw, err := io.ReadAll(io.LimitReader(stdin, 64<<20))
	if err != nil || !utf8.Valid(raw) || hasLoneSurrogate(raw) {
		return ask
	}
	d := readJSONMap(raw)
	if d == nil {
		return ask
	}
	var t map[string]any
	if tiRaw, has := d["tool_input"]; has && !isPyFalsy(tiRaw) {
		var ok bool
		if t, ok = tiRaw.(map[string]any); !ok {
			return ask
		}
	}
	p, ok := pyStrField(t, "file_path")
	if !ok {
		return ask
	}
	if p == "" {
		if p, ok = pyStrField(t, "notebook_path"); !ok {
			return ask
		}
	}
	if p == "" {
		return ""
	}
	base, ok := pyStrField(d, "cwd")
	if !ok {
		return ask
	}
	if base == "" {
		base = cRaw
	}
	if strings.HasPrefix(p, "~") && p != "~" && !strings.HasPrefix(p, "~/") && !(cli.Win() && strings.HasPrefix(p, `~\`)) {
		return ask
	}
	rPath, ok := realPathChecked(joinPathOS(base, expandUser(p)))
	if !ok {
		return ask
	}
	resolved, sep := normCase(rPath), string(os.PathSeparator)
	inside := resolved == c || strings.HasPrefix(resolved, strings.TrimRight(c, sep)+sep)
	if inside && c == h {
		rel, rerr := filepath.Rel(c, resolved)
		parts, la0, la1 := strings.Split(rel, sep), "Library", "LaunchAgents"
		if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
			for i := range parts {
				parts[i] = strings.ToLower(parts[i])
			}
			la0, la1 = "library", "launchagents"
		}
		inside = rerr == nil && !strings.HasPrefix(parts[0], ".") && parts[0] != "bin" && !(len(parts) >= 2 && parts[0] == la0 && parts[1] == la1)
	}
	if !inside {
		return ask
	}
	return ""
}

func takeNoticeFile(p, t string) ([]byte, map[string]any, string) {
	raw, err := cli.ReadRegularNoFollow(t, 1<<20)
	_ = os.Remove(t)
	if err != nil {
		return nil, nil, ""
	}
	data := []byte(raw)
	n := readJSONMap(data)
	m, _ := n["text"].(string)
	if !validNoticeText(m) {
		return nil, nil, ""
	}
	return data, n, m
}

func runSenderNoticeHook(args []string, stdin io.Reader, wait time.Duration) string {
	if len(args) < 1 || args[0] == "" {
		return ""
	}
	raw, _ := io.ReadAll(io.LimitReader(stdin, 4<<20))
	resp, _ := readJSONMap(raw)["tool_response"].(map[string]any)
	id, _ := resp["msg_id"].(string)
	if !senderMsgIDRe.MatchString(id) || strings.HasPrefix(id, "info-") {
		return ""
	}
	dir := args[0]
	p, t, deadline := filepath.Join(dir, id+".json"), filepath.Join(dir, id+".taken"), time.Now().Add(wait)
	for os.Rename(p, t) != nil {
		var seen []string
		if sd, err := cli.ReadRegularNoFollow(filepath.Join(dir, "seen.json"), 1<<20); err == nil {
			_ = json.Unmarshal([]byte(sd), &seen)
		}
		if slices.Contains(seen, id) || time.Now().After(deadline) {
			if os.Rename(p, t) != nil {
				return ""
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	_, n, m := takeNoticeFile(p, t)
	if m == "" {
		return ""
	}
	// what happened first, the mark and the message's tag last (ipc_proxy.py notice_shown)
	if j := strings.LastIndexByte(m, '\n'); j >= len(NoticePrefix) && strings.HasPrefix(m[j+1:], "[a4sx msg ") {
		m = m[len(NoticePrefix):j+1] + NoticePrefix + m[j+1:]
	}
	out := pyjson.Obj{{K: "hookSpecificOutput", V: pyjson.Obj{{K: "hookEventName", V: "PostToolUse"}, {K: "additionalContext", V: m}}}}
	if failed, _ := n["failed"].(bool); failed {
		out = append(out, pyjson.KV{K: "decision", V: "block"}, pyjson.KV{K: "reason", V: m})
	}
	return pyjson.Dumps(out) + "\n"
}

func runInfoNoticeHook(args []string) string {
	if len(args) < 1 || args[0] == "" {
		return ""
	}
	dir, out, total := args[0], []string(nil), 0
	for _, name := range sortedDirNames(dir) {
		if !strings.HasPrefix(name, "info-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		p, t := filepath.Join(dir, name), filepath.Join(dir, name[:len(name)-5]+".taken")
		if os.Rename(p, t) != nil {
			continue
		}
		data, _, m := takeNoticeFile(p, t)
		if m == "" {
			continue
		}
		if mlen := utf8.RuneCountInString(m); total+mlen > InfoNoticeMaxSum {
			if f, ferr := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); ferr == nil {
				_, _ = f.Write(data)
				_ = f.Close()
			}
			break
		} else {
			out, total = append(out, m), total+mlen
		}
	}
	if len(out) == 0 {
		return ""
	}
	joined := strings.Join(out, "\n")
	return pyjson.Dumps(pyjson.Obj{
		{K: "systemMessage", V: joined},
		{K: "hookSpecificOutput", V: pyjson.Obj{{K: "hookEventName", V: "UserPromptSubmit"}, {K: "additionalContext", V: joined}}},
	}) + "\n"
}

func validNoticeText(m string) bool {
	if !strings.HasPrefix(m, NoticePrefix) || utf8.RuneCountInString(m) > NoticeMaxRunes {
		return false
	}
	return strings.IndexFunc(m, func(r rune) bool {
		return r != '\n' && r != ' ' && (r == utf8.RuneError || !utf8.ValidRune(r) ||
			unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Co, unicode.Zl, unicode.Zp, unicode.Zs) ||
			!unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S))
	}) < 0
}

func shQuote(s string) string {
	if s == "" {
		return "''"
	}
	if strings.IndexFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("_@%+=:,./-", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func shJoin(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shQuote(a)
	}
	return strings.Join(parts, " ")
}
