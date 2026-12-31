package proxy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mirror"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// argSpec is one argparse option: kind "str", "int" or "flag" (store_true) or "append".
type argSpec struct {
	name, kind string
	required   bool
}

// parseArgs is argparse's parse_args for long options only (with its unique-prefix abbreviations and
// `--opt=value`); an error exits 2 with one line, as `_Args.error` does.
func parseArgs(specs []argSpec, argv []string) map[string]any {
	out := map[string]any{}
	byName := map[string]argSpec{}
	var names []string
	for _, s := range specs {
		byName[s.name] = s
		names = append(names, s.name)
		if s.kind == "append" {
			out[s.name] = []string{}
		}
	}
	var unknown []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !strings.HasPrefix(a, "--") || a == "--" {
			unknown = append(unknown, a)
			continue
		}
		key, val, hasVal := strings.Cut(a, "=")
		spec, ok := byName[key]
		if !ok {
			var hits []string
			for _, n := range names {
				if strings.HasPrefix(n, key) {
					hits = append(hits, n)
				}
			}
			if len(hits) > 1 {
				die(ExitConfig, fmt.Sprintf(ArgAmbiguousText, key, strings.Join(hits, ", ")))
			}
			if len(hits) == 0 {
				unknown = append(unknown, a)
				continue
			}
			spec = byName[hits[0]]
		}
		if spec.kind == "flag" {
			if hasVal {
				die(ExitConfig, fmt.Sprintf(ArgErrorText, spec.name, fmt.Sprintf(ArgIgnoredExplicitText, PyRepr(val))))
			}
			out[spec.name] = true
			continue
		}
		if !hasVal {
			if i+1 >= len(argv) || (strings.HasPrefix(argv[i+1], "-") && len(argv[i+1]) > 1 && !isNegNumber(argv[i+1])) {
				die(ExitConfig, fmt.Sprintf(ArgErrorText, spec.name, ArgExpectedOneText))
			}
			i++
			val = argv[i]
		}
		switch spec.kind {
		case "int":
			n, err := pyInt(val)
			if err != nil {
				die(ExitConfig, fmt.Sprintf(ArgErrorText, spec.name, fmt.Sprintf(ArgInvalidValueText, "int", PyRepr(val))))
			}
			out[spec.name] = n
		case "append":
			out[spec.name] = append(out[spec.name].([]string), val)
		default:
			out[spec.name] = val
		}
	}
	var missing []string
	for _, s := range specs {
		if _, ok := out[s.name]; s.required && !ok {
			missing = append(missing, s.name)
		}
	}
	if len(missing) > 0 {
		die(ExitConfig, fmt.Sprintf(ArgRequiredText, strings.Join(missing, ", ")))
	}
	if len(unknown) > 0 {
		die(ExitConfig, fmt.Sprintf(ArgUnrecognizedText, strings.Join(unknown, " ")))
	}
	return out
}

var pyIntRe = regexp.MustCompile(`\A[+-]?[0-9](?:_?[0-9])*\z`)

// pyInt is int(s) for a str: surrounding whitespace, a sign, single underscores between digits.
func pyInt(s string) (int, error) {
	s = strings.TrimSpace(s)
	if !pyIntRe.MatchString(s) {
		return 0, strconv.ErrSyntax
	}
	return strconv.Atoi(strings.ReplaceAll(s, "_", ""))
}

func isNegNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func argStr(a map[string]any, k string) string { s, _ := a[k].(string); return s }

func argInt(a map[string]any, k string) (int, bool) { n, ok := a[k].(int); return n, ok }

// MainRun is main_run: `run` (local mode by flags, or --config test mode).
func MainRun(argv []string) {
	var specs []argSpec
	for _, f := range []string{"--config", "--agent", "--island", "--config-dir", "--runtime-dir", "--flows", "--registry",
		"--state", "--link-cmd", "--mesh", "--mesh-tier", "--mesh-registry", "--mesh-issuer", "--mesh-key-root",
		"--mesh-settings", "--mesh-listen", "--mesh-public", "--mesh-site-interfaces", "--mesh-client-version",
		"--mesh-cell", "--mesh-launch-mode", "--mesh-inbound-hint", "--sender-notices-dir",
		"--harness-kind", "--harness", "--grok-home", "--grok-bin", "--grok-auth", "--codex-sock", "--acp-sock", "--acp-key-file", "--attach-dir"} {
		specs = append(specs, argSpec{f, "str", false})
	}
	for _, f := range []string{"--harness-pid", "--mesh-key-fd", "--mesh-key-handle", "--launcher-notice-fd",
		"--launcher-notice-handle", "--host-control-fd"} {
		specs = append(specs, argSpec{f, "int", false})
	}
	for _, f := range []string{"--mesh-relay", "--mesh-via", "--mesh-lan-share-cross-account", "--mesh-keep-signins", "--mesh-presence-notices"} {
		specs = append(specs, argSpec{f, "flag", false})
	}
	specs = append(specs, argSpec{"--mesh-lan-interface", "append", false})
	specs = append(specs, argSpec{"--mesh-relay-pin", "append", false})
	for _, k := range RateDefaultOrder {
		specs = append(specs, argSpec{"--rate-" + strings.ReplaceAll(k, "_", "-"), "int", false})
	}
	a := parseArgs(specs, argv)
	// main_run: `mesh = mesh_conf_from_args(a) if a.mesh else None`, right after the arguments and before
	// anything else is read, so its refusals (exit 2/3) come first, as in Python
	var meshConf map[string]any
	if argStr(a, "--mesh") != "" {
		meshConf = meshConfFromArgs(a)
	}
	rate := pyjson.Obj{}
	for _, k := range RateDefaultOrder {
		if n, ok := argInt(a, "--rate-"+strings.ReplaceAll(k, "_", "-")); ok {
			rate = append(rate, pyjson.KV{K: k, V: n})
		}
	}
	var conf map[string]any
	var applied pyjson.Obj
	hpid, hasHpid := argInt(a, "--harness-pid")
	if cp := argStr(a, "--config"); cp != "" {
		b, err := os.ReadFile(cp)
		if err != nil {
			die(ExitConfig, fmt.Sprintf(ConfigUnreadableText, pf.PyErrName(err)))
		}
		v, err := pyjson.Loads(b)
		if err != nil {
			die(ExitConfig, fmt.Sprintf(ConfigUnreadableText, "JSONDecodeError"))
		}
		m, ok := v.(map[string]any)
		if !ok {
			die(ExitConfig, ConfigNotObjectText)
		}
		conf = m
		if lc := argStr(a, "--link-cmd"); lc != "" {
			conf["link_cmd"] = lc
		}
		if hasHpid && hpid != 0 {
			conf["harness_pid"] = int64(hpid)
		}
		tt, has := conf["test_timing"]
		delete(conf, "test_timing")
		if has {
			var order []string
			if ov, err := pyjson.LoadsOrdered(b); err == nil {
				if o, ok := ov.(pyjson.Obj); ok {
					if t, ok := o.Get("test_timing"); ok {
						if to, ok := t.(pyjson.Obj); ok {
							for _, kv := range to {
								order = append(order, kv.K)
							}
						}
					}
				}
			}
			applied = applyTestTiming(tt, order)
		}
	} else {
		need := []struct {
			flag string
			ok   bool
		}{{"--agent", argStr(a, "--agent") != ""}, {"--island", argStr(a, "--island") != ""},
			{"--harness-pid", (hasHpid && hpid != 0) || argStr(a, "--harness-kind") == AttachHarness || argStr(a, "--harness-kind") == AgyAttachHarness || NormalizeMCPHarnessKind(argStr(a, "--harness-kind")) == MCPAttachHarness}, // attach: no pid
			{"--config-dir", argStr(a, "--config-dir") != ""},
			{"--runtime-dir", argStr(a, "--runtime-dir") != ""}}
		var missing []string
		for _, n := range need {
			if !n.ok {
				missing = append(missing, n.flag)
			}
		}
		if len(missing) > 0 {
			die(ExitConfig, "run needs "+strings.Join(missing, ", "))
		}
		agent, island := argStr(a, "--agent"), argStr(a, "--island")
		if !NameRe.MatchString(agent) || !NameRe.MatchString(island) {
			die(ExitConfig, BadAgentOrIslandText)
		}
		var reg, base string
		if r := argStr(a, "--registry"); r != "" {
			abs, _ := filepath.Abs(r)
			reg, base = r, filepath.Dir(abs)
		} else { // only without --registry, as main_run: the default base is made and checked only when used
			reg, base = DefaultRegistry(island)
		}
		flows := argStr(a, "--flows")
		if flows == "" {
			flows = DefaultFlows(island)
		}
		state := argStr(a, "--state")
		if state == "" {
			state = DefaultState(agent)
		}
		conf = map[string]any{"agent": agent, "island": island, "harness_pid": int64(hpid),
			"config_dir": argStr(a, "--config-dir"), "runtime_dir": argStr(a, "--runtime-dir"), "flows_file": flows,
			"flows_other": OtherFlows(island, flows),
			"registry":    reg, "registry_base": base, "state_dir": state}
	}
	if len(rate) > 0 {
		merged := map[string]any{}
		if old, ok := conf["rate"].(map[string]any); ok {
			for k, v := range old {
				merged[k] = v
			}
		}
		for _, kv := range rate {
			merged[kv.K] = int64(kv.V.(int))
		}
		conf["rate"] = merged
	}
	if h, ok := a["--mesh-inbound-hint"].(string); ok {
		if !inList(h, InboundHints) {
			die(ExitConfig, fmt.Sprintf(InboundHintText, strings.Join(InboundHints, "|")))
		}
		conf["inbound_hint"] = h
	}
	if fd, ok := argInt(a, "--host-control-fd"); ok {
		if fd < 3 {
			die(ExitConfig, HostControlFdLowText)
		}
		conf["host_control_fd"] = int64(fd)
	}
	if d, ok := a["--sender-notices-dir"].(string); ok {
		if dir := senderNoticesDir(d); dir != "" {
			conf["sender_notices_dir"] = dir
		}
	}
	if fd, ok := argInt(a, "--launcher-notice-fd"); ok && fd >= 0 {
		conf["launcher_notice_fd"] = int64(fd)
	}
	if hk, set := a["--harness-kind"]; set && hk != nil {
		// main_run's --harness-kind block, in its order and with its texts; Go has no browser-cell host
		kind, _ := hk.(string)
		pidSet := hasHpid && hpid != 0
		switch {
		case kind == "browser":
			die(ExitConfig, HarnessBrowserGoText)
		case kind == "codex":
			sock := argStr(a, "--codex-sock")
			if sock == "" || !filepath.IsAbs(sock) {
				die(ExitConfig, HarnessCodexSockText)
			}
			if !pidSet {
				die(ExitConfig, HarnessCodexPidText)
			}
			conf["harness"] = "codex"
			conf["codex_sock"] = sock
		case kind == "agy" || kind == "claude-stream" || kind == "opencode":
			sock := argStr(a, "--acp-sock")
			if sock == "" || !filepath.IsAbs(sock) {
				die(ExitConfig, fmt.Sprintf(HarnessAcpSockText, kind))
			}
			if !pidSet {
				die(ExitConfig, fmt.Sprintf(HarnessAcpPidText, kind))
			}
			conf["harness"] = kind
			conf["acp_sock"] = sock
			if kf := argStr(a, "--acp-key-file"); kf != "" {
				if !filepath.IsAbs(kf) {
					die(ExitConfig, AcpKeyFileAbsText)
				}
				conf["acp_key_file"] = kf
			}
		case kind == AttachHarness || kind == AgyAttachHarness || NormalizeMCPHarnessKind(kind) == MCPAttachHarness: // live-attach: session a4sx didn't launch
			kind = NormalizeMCPHarnessKind(kind)
			if argStr(a, "--grok-home") != "" || argStr(a, "--grok-bin") != "" || argStr(a, "--grok-auth") != "" ||
				argStr(a, "--codex-sock") != "" || argStr(a, "--acp-sock") != "" || pidSet {
				die(ExitConfig, strings.Replace(AttachNoFlagsText, AttachHarness, kind, 1))
			}
			d := argStr(a, "--attach-dir")
			if fi, err := os.Stat(d); d == "" || !filepath.IsAbs(d) || err != nil || !fi.IsDir() {
				die(ExitConfig, strings.Replace(AttachDirText, AttachHarness, kind, 1))
			}
			cell := ""
			if meshConf != nil {
				cell, _ = meshConf["cell"].(string)
			} else if mc, ok := conf["mesh"].(map[string]any); ok {
				cell, _ = mc["cell"].(string)
			}
			if cell == "" {
				cell, _ = conf["attach_cell"].(string)
			}
			if !AttachIIDRe.MatchString(cell) {
				die(ExitConfig, strings.Replace(AttachCellText, AttachHarness, kind, 1))
			}
			if disp := argStr(a, "--harness"); disp != "" {
				if kind != MCPAttachHarness || !ValidMCPHarnessDisplay(disp) {
					die(ExitConfig, MCPBadHarnessText)
				}
				conf["harness_display"] = disp
			}
			conf["harness"] = kind
			conf["attach_dir"] = d
			conf["attach_cell"] = cell
		default:
			if kind != "grok" {
				die(ExitConfig, HarnessKindsText)
			}
			home, gbin := argStr(a, "--grok-home"), argStr(a, "--grok-bin")
			if home == "" || !filepath.IsAbs(home) || gbin == "" || !filepath.IsAbs(gbin) {
				die(ExitConfig, HarnessGrokPathsText)
			}
			if _, err := os.Lstat(home); err != nil {
				die(ExitConfig, GrokHomeMissingText)
			}
			if !harness.GrokHomePrivate(home) {
				die(ExitConfig, GrokHomePrivateText)
			}
			conf["harness"] = "grok"
			conf["grok_home"] = home
			conf["grok_bin"] = gbin
			if ga := argStr(a, "--grok-auth"); ga != "" {
				if !filepath.IsAbs(ga) {
					die(ExitConfig, GrokAuthAbsText)
				}
				conf["grok_auth"] = ga
			}
		}
	}
	if meshConf != nil {
		conf["mesh"] = meshConf
	} else if mc, ok := conf["mesh"].(map[string]any); ok {
		// main_run, --config (tests): PR_SET_DUMPABLE=0, and the key from a 0600 file opened without following a link
		if !pf.SetNonDumpable() {
			die(ExitGuard, MeshNonDumpableConfigText)
		}
		if kf, _ := mc["key_file"].(string); truthy(mc["key_file"]) {
			f, err := pf.OpenNoFollow(kf, os.O_RDONLY, 0)
			if err != nil {
				die(ExitGuard, "mesh: "+pyOSErrorText(err, kf))
			}
			key, _, why := meshReadKey(f)
			if why != "" {
				die(ExitGuard, "mesh: "+why)
			}
			mc["key"] = key
		}
		// --config (tests): the loopback switch takes BOTH the config's allow_loopback and the env, and only here
		// (main_run: mc["allow_loopback"] = bool(mc.get("allow_loopback")) and env == "1"); a --mesh cell never.
		meshConfigLoopback(mc)
		meshConfigNoRelayUpgrade(mc)
	}
	if conf["harness"] == AttachHarness || conf["harness"] == AgyAttachHarness || conf["harness"] == MCPAttachHarness { // one proxy per attached cell, before anything in the state dir is touched
		dir, _ := conf["attach_dir"].(string)
		AttachSingleInstance(dir, attachCellOf(conf)) // --config (tests) too: attach_cell, else mesh.cell
	}
	p := New(conf)
	if applied != nil {
		p.Event("test_timing", kvOf(applied)...)
	}
	p.Run()
}

func kvOf(o pyjson.Obj) []any {
	var out []any
	for _, kv := range o {
		out = append(out, kv.K, kv.V)
	}
	return out
}

// applyTestTiming is apply_test_timing: a --config `test_timing` object may only shorten the clocks.
func applyTestTiming(tt any, order []string) pyjson.Obj {
	if tt == nil {
		return nil
	}
	m, ok := tt.(map[string]any)
	if !ok {
		die(ExitConfig, TestTimingNotObjectText)
	}
	if len(order) != len(m) { // the file's order (a dict keeps it); sorted only if it can't be read
		order = order[:0]
		for k := range m {
			order = append(order, k)
		}
		sort.Strings(order)
	}
	out := pyjson.Obj{}
	for _, k := range order {
		v := m[k]
		ptr := timingVar(k)
		if ptr == nil {
			die(ExitConfig, fmt.Sprintf(TestTimingKeyText, k, strings.Join(TestTimingKeys, ", ")))
		}
		cur := *ptr
		low := 0.0
		if k == "delivery_ttl_min_s" {
			low = 1
		}
		f, isNum := pyjson.Number(v)
		if _, isBool := v.(bool); isBool || !isNum || f < low || f > cur {
			die(ExitConfig, fmt.Sprintf(TestTimingRangeText, k, pyNum(low, true), pyNum(cur, timingIsInt(k))))
		}
		*ptr = f
		out = append(out, pyjson.KV{K: k, V: v})
	}
	return out
}

func pyNum(f float64, isInt bool) string {
	if isInt {
		return strconv.FormatInt(int64(f), 10)
	}
	return pyjson.Float(f)
}

// senderNoticesDir is sender_notices_dir: the private dir for send-time notices (made 0700 here, or an existing
// one that is ours and private), or "" (then every notice goes the old way).
func senderNoticesDir(path string) string {
	if !filepath.IsAbs(path) {
		return ""
	}
	if err := pf.MkdirPrivate(path); err != nil && !errors.Is(err, os.ErrExist) {
		return ""
	}
	fi, err := os.Lstat(path)
	if err != nil || !pf.IsPrivateOwnedAt(path, fi) {
		return ""
	}
	ents, err := os.ReadDir(path)
	if err != nil {
		return ""
	}
	for _, de := range ents {
		n := de.Name()
		stem, ext, dot := rpartition(strings.TrimLeft(n, "."), ".")
		if dot && (ext == "json" || ext == "taken" || ext == "tmp") &&
			(NativeIDRe.MatchString(stem) || stem == "seen" || strings.HasPrefix(stem, "seen.")) {
			_ = os.Remove(filepath.Join(path, n))
		}
	}
	return path
}

func rpartition(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", s, false
	}
	return s[:i], s[i+len(sep):], true
}

// MainIdentity is main_identity: create or read an agent identity, print it as one JSON line.
func MainIdentity(argv []string) {
	a := parseArgs([]argSpec{{"--agent", "str", true}, {"--island", "str", true}, {"--state", "str", false}}, argv)
	agent, island := argStr(a, "--agent"), argStr(a, "--island")
	if !NameRe.MatchString(agent) || !NameRe.MatchString(island) {
		die(ExitConfig, BadAgentOrIslandText)
	}
	state := argStr(a, "--state")
	if state == "" {
		state = DefaultState(agent)
	}
	abs, _ := filepath.Abs(state)
	ident := EnsureIdentity(filepath.Join(filepath.Dir(abs), "identity.json"), agent, island)
	aid, _ := ident["aid"].(string)
	fmt.Println(pyjson.Dumps(pyjson.Obj{{"aid", aid}, {"name", ident["name"]}, {"island", ident["island"]},
		{"proxy_id", ProxyIDOf(aid)}, {"short_id", ShortIDOf(aid)}}))
}

// meshCapTiers is mesh_capabilities' "tiers": only reduced isolation runs on Windows and macOS (no sandbox tier
// there yet; tier (b) is Linux-only), sandbox and reduced elsewhere. It names what meshConfFromArgs accepts here.
func meshCapTiers() []any {
	if meshGOOS == "windows" || meshGOOS == "darwin" {
		return []any{"reduced"}
	}
	return []any{"sandbox", "reduced"}
}

// MeshCapabilities is what `mesh-capabilities` answers: the Python keys (the launcher reads them) plus the
// implementation and its version.
func MeshCapabilities() pyjson.Obj {
	return pyjson.Obj{{"mesh", []any{MeshProto}}, {"tiers", meshCapTiers()},
		{"client_info", true}, {"lan_interface", true}, {"cell", true}, {"keep_signins", true},
		{"presence_notices", true}, {"launch_mode", true}, {"rules", true}, {"launcher_notices", true},
		{"relay", true}, {"relay_on_demand", true}, {"delivery_receipts", true}, {"inbound_hint", true},
		{"sender_notices", true}, {"host_hold", true},
		{"claude_attach", true}, // cc-live-attach (§41.I): takes --harness-kind claude-attach --attach-dir DIR
		{"agy_attach", true},    // agy-attach (§41.J): takes --harness-kind agy-attach --attach-dir DIR
		{"mcp_attach", true},    // mcp-attach (§41.K): takes --harness-kind mcp-attach --attach-dir DIR
		{"listen_range", true}, {"impl", "go"}, {"version", Version}}
}

func readFdLine(f *os.File, limit int) []byte {
	var buf []byte
	b := make([]byte, 1)
	for len(buf) < limit && (len(buf) == 0 || buf[len(buf)-1] != '\n') {
		n, err := f.Read(b)
		if n == 0 || err != nil {
			break
		}
		buf = append(buf, b[0])
	}
	return buf
}

// StdioMain is the ssh forced command side: the caller's hello must name exactly linkPeer.
func StdioMain(linkPeer, path string) {
	hello := readFdLine(os.Stdin, 4096)
	v, err := pyjson.Loads(hello)
	if err != nil {
		die(ExitConfig, BadHelloText)
	}
	h, ok := v.(map[string]any)
	if !ok || h["op"] != "hello" || h["proxy"] != linkPeer {
		var claim any
		if ok {
			claim = h["proxy"]
		}
		die(ExitConfig, fmt.Sprintf(LinkKeyClaimText, PyRepr(linkPeer), PyRepr(claim)))
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		die(1, pf.StrError(err))
	}
	c.Write(hello)
	back, ok, rerr := mirror.ReadLine(c, 5*time.Second, true)
	if rerr != nil {
		die(1, pf.StrError(rerr))
	}
	if !ok || len(back) == 0 {
		die(ExitConfig, LinkRefusedText)
	}
	os.Stdout.Write(append(back, '\n'))
	pipe(c)
}

// ConnectMain is plain stdio <-> local link socket (tests).
func ConnectMain(path string) {
	c, err := net.Dial("unix", path)
	if err != nil {
		die(1, pf.StrError(err))
	}
	pipe(c)
}

func pipe(c net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(c, os.Stdin); done <- struct{}{} }()
	go func() { _, _ = io.Copy(os.Stdout, c); done <- struct{}{} }()
	<-done
}

// meshLaunchFromArg is mesh_parse_launch_mode for --mesh-launch-mode: the mesh config's `launch` dict, or false when
// the value is malformed (the caller refuses with EXIT_CONFIG).
func meshLaunchFromArg(v string) (map[string]any, bool) {
	lm, ok := mesh.ParseLaunchMode(v)
	if !ok {
		return nil, false
	}
	return map[string]any{"permission_bypass": lm.PermissionBypass, "auto_allow_ipc": lm.AutoAllowIPC}, true
}

// meshConfigLoopback is main_run's `mc["allow_loopback"] = bool(mc.get("allow_loopback")) and env == "1"` for a
// --config mesh object: loopback dialling needs BOTH (a --mesh cell never gets it).
func meshConfigLoopback(mc map[string]any) {
	mc["allow_loopback"] = truthy(mc["allow_loopback"]) && os.Getenv(MeshLoopbackEnv) == "1"
}

// meshConfigNoRelayUpgrade: a tests-only switch, --config and the env only (never --mesh, never the config's own
// value): our hellos leave `relay_upgrade` out, as an older peer's (the c12 duplicate-link conformance cases).
func meshConfigNoRelayUpgrade(mc map[string]any) {
	mc[noRelayUpgradeKey] = os.Getenv(NoRelayUpgradeEnv) == "1"
}

const noRelayUpgradeKey = "_test_no_relay_upgrade"

// meshKeyRe is MESH_KEY_RE.
var meshKeyRe = regexp.MustCompile(`\A[A-Za-z0-9_.~+/=-]+\n?\z`) // plus 16..4096 characters (RE2 caps {n,m} at 1000)

// meshReadKey ports mesh_read_key_fd: the mesh:join key from a regular 0600 file of ours (fstat of the very handle),
// one read of at most 8192 bytes, then closed; "" and the refusal's message (MeshError text) when it isn't one.
func meshReadKey(f *os.File) (key, path, why string) {
	if f == nil {
		return "", "", fmt.Sprintf(KeyFdUnreadableText, "Bad file descriptor")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", "", fmt.Sprintf(KeyFdUnreadableText, pf.StrError(err))
	}
	// Python: `path = os.readlink(f"/proc/self/fd/{fd}")` right after the fstat, inside the same try: a path that
	// can't be read refuses the key (never a silent "" that tier (a)'s settings check would then leave out)
	path, err = meshKeyFdPath(f)
	if err != nil {
		return "", "", fmt.Sprintf(KeyFdUnreadableText, pf.StrError(err))
	}
	uid, uerr := pf.Uid()
	if uerr != nil || !st.Mode().IsRegular() || !pf.OwnedPrivateFile(f, st, uid, 0o077) {
		return "", "", KeyFdNotPrivateText
	}
	buf := make([]byte, 8193)
	n, err := f.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		return "", "", fmt.Sprintf(KeyFdUnreadableText, pf.StrError(err))
	}
	data := buf[:n]
	key = strings.TrimSpace(strings.ToValidUTF8(string(data), "\uFFFD"))
	if n > 8192 || len(key) < 16 || len(key) > 4096 || !meshKeyRe.MatchString(key) {
		return "", "", KeyFdNoKeyText
	}
	return key, path, ""
}

// meshKeyFdPath is the key fd's path (pf.FdPath of the very handle); a var so a test can make it fail.
var meshKeyFdPath = func(f *os.File) (string, error) { return pf.FdPath(int(f.Fd())) }

// pyOSErrorText is str(OSError) for an open that failed: "[Errno N] strerror: 'path'".
func pyOSErrorText(err error, path string) string {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return err.Error()
	}
	q := "'" + strings.ReplaceAll(strings.ReplaceAll(path, "\\", "\\\\"), "'", "\\'") + "'"
	if strings.Contains(path, "'") && !strings.Contains(path, "\"") {
		q = "\"" + strings.ReplaceAll(path, "\\", "\\\\") + "\""
	}
	return fmt.Sprintf("[Errno %d] %s: %s", int(en), pf.StrError(err), q)
}
