package proxy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// meshGOOS is runtime.GOOS for mesh_conf_from_args' tier check (a var only so a test can run the macOS and
// Windows refusals on Linux).
var meshGOOS = runtime.GOOS

// meshTiers is MESH_TIERS.
var meshTiers = []string{"sandbox", "uid", "reduced"}

// meshLanIfRe is MESH_LAN_IF_RE (#1723: a Linux interface or a Windows adapter name), used with fullmatch.
var meshLanIfRe = regexp.MustCompile(`\A[A-Za-z0-9 _.:()#-]{1,64}\z`)

// meshClientVersionRe is MESH_CLIENT_VERSION_RE (a SemVer 2.0 string), used with fullmatch.
var meshClientVersionRe = regexp.MustCompile(`\A(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})` +
	`(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z`)

// MeshListenPortsMax is MESH_LISTEN_PORTS_MAX; MeshRelayPinsMax is MESH_RELAY_PINS_MAX.
const (
	MeshListenPortsMax = 64
	MeshRelayPinsMax   = 64
)

// meshConfFromArgs ports mesh_conf_from_args (the PR-6 launcher contract), in its order: PR_SET_DUMPABLE=0 first,
// the tier (EXIT_GUARD for a tier this OS or this proxy doesn't run, EXIT_CONFIG for a missing --mesh-registry or
// --mesh-key-root), then the key through the launcher's fd only, then tier (a)'s settings check, then the flags'
// own checks. Exits 2/3 on a refusal, so the launcher can tell a refusal from a start.
func meshConfFromArgs(a map[string]any) map[string]any {
	if !pf.SetNonDumpable() {
		if runtime.GOOS == "darwin" {
			die(ExitGuard, MeshNonDumpableMacText)
		}
		if runtime.GOOS == "windows" {
			die(ExitGuard, MeshNonDumpableWinText)
		}
		die(ExitGuard, MeshNonDumpableText)
	}
	tier := argStr(a, "--mesh-tier")
	if tier == "" {
		tier = "reduced"
	}
	if (meshGOOS == "windows" || meshGOOS == "darwin") && tier != "reduced" {
		osName := "macOS"
		if meshGOOS == "windows" {
			osName = "Windows"
		}
		die(ExitGuard, fmt.Sprintf(MeshTierOSText, tier, osName))
	}
	if tier == "uid" {
		die(ExitGuard, MeshTierUidText)
	}
	if !inList(tier, meshTiers) || argStr(a, "--mesh-registry") == "" || argStr(a, "--mesh-key-root") == "" {
		die(ExitConfig, MeshNeedsFlagsText)
	}
	fd, ok := argInt(a, "--mesh-key-fd")
	if h, isH := argInt(a, "--mesh-key-handle"); isH && meshGOOS == "windows" {
		// mesh_key_fd_from_handle: on Windows the launcher hands the key over as an inherited HANDLE (os.NewFile
		// takes one there), and it wins over --mesh-key-fd as in Python
		fd, ok = h, true
	}
	if !ok {
		die(ExitConfig, MeshNeedsKeyFdText)
	}
	key, keyFile, why := meshReadKey(os.NewFile(uintptr(fd), "mesh-key"))
	if why != "" {
		die(ExitGuard, "--mesh: "+why)
	}
	if tier == "sandbox" {
		if bad := meshSettingsProblems(argStr(a, "--mesh-settings"), argStr(a, "--mesh-key-root"), keyFile); len(bad) > 0 {
			die(ExitGuard, fmt.Sprintf(MeshRefusingText, strings.Join(bad, "; ")))
		}
	}
	mc := map[string]any{"mesh_id": argStr(a, "--mesh"), "tier": tier, "registry": argStr(a, "--mesh-registry"),
		"key": key, "key_root": argStr(a, "--mesh-key-root")}
	if keyFile != "" {
		mc["key_file"] = keyFile
	}
	if v := argStr(a, "--mesh-issuer"); v != "" {
		mc["issuer"] = v
	}
	if v := argStr(a, "--mesh-listen"); v != "" {
		host, base, end, ok := meshParseListen(v)
		if !ok {
			die(ExitConfig, fmt.Sprintf(MeshListenText, MeshListenPortsMax))
		}
		mc["listen"] = []any{host, int64(base), int64(end)}
	}
	if v := argStr(a, "--mesh-public"); v != "" {
		host, port, ok := meshParsePublic(v)
		if !ok {
			die(ExitConfig, MeshPublicText)
		}
		pub := []any{host, nil}
		if port > 0 {
			pub[1] = int64(port)
		}
		mc["public"] = pub
	}
	var ifs []any
	if tier != "reduced" {
		for _, x := range strings.Split(argStr(a, "--mesh-site-interfaces"), ",") {
			if x != "" {
				ifs = append(ifs, x)
			}
		}
	}
	mc["site_interfaces"] = ifs
	if truthy(a["--mesh-lan-share-cross-account"]) && tier == "sandbox" {
		mc["lan_share"] = "mesh"
	}
	if v := argStr(a, "--mesh-client-version"); len(v) <= 32 && meshClientVersionRe.MatchString(v) {
		mc["client_version"] = v // mesh_client_version_ok; anything else is left out (it never gates anything)
	}
	var lanIfs []any
	lanArg, _ := a["--mesh-lan-interface"].([]string)
	for _, n := range lanArg {
		if !meshLanIfRe.MatchString(n) {
			die(ExitConfig, MeshLanIfText)
		}
		lanIfs = append(lanIfs, n)
	}
	if len(lanIfs) > mesh.LanIfMax {
		die(ExitConfig, fmt.Sprintf(MeshLanIfMaxText, mesh.LanIfMax))
	}
	mc["lan_interfaces"] = lanIfs // #1723: reaches buildMeshConfig (Config.LanInterfaces), as from --config
	cell, hasCell := a["--mesh-cell"].(string)
	if hasCell && !(mesh.ObjRe.MatchString(cell) && strings.HasPrefix(cell, "ins_")) {
		die(ExitConfig, MeshCellText)
	}
	if hasCell {
		mc["cell"] = cell
	}
	keep := truthy(a["--mesh-keep-signins"])
	if keep && (!hasCell || tier != "reduced") {
		die(ExitConfig, MeshKeepSigninsText)
	}
	if keep {
		mc["keep_signins"] = true
	}
	if v, ok := a["--mesh-launch-mode"].(string); ok {
		// mesh_parse_launch_mode, and a malformed value is a config error (never "attended", never silently none)
		launch, ok := meshLaunchFromArg(v)
		if !ok {
			die(ExitConfig, MeshLaunchModeText)
		}
		mc["launch"] = launch
	}
	if truthy(a["--mesh-relay"]) {
		mc["relay"] = true
	}
	if truthy(a["--mesh-via"]) {
		mc["via"] = true
	}
	if truthy(a["--mesh-presence-notices"]) {
		mc["presence_notices"] = true
	}
	pins, _ := a["--mesh-relay-pin"].([]string)
	if len(pins) > MeshRelayPinsMax {
		pins = pins[:MeshRelayPinsMax]
	}
	var relayPins []any
	for _, p := range pins {
		relayPins = append(relayPins, p)
	}
	mc["relay_pins"] = relayPins
	return mc
}

// meshParseListen ports mesh_parse_listen: ADDR:PORT or ADDR:PORT-END ([IPv6]:…), at most MeshListenPortsMax ports,
// each 1024-65535.
func meshParseListen(v string) (string, int, int, bool) {
	i := strings.LastIndex(v, ":")
	host, ports := "", v
	if i >= 0 {
		host, ports = v[:i], v[i+1:]
	}
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return "", 0, 0, false
		}
		host = host[1 : len(host)-1]
		if strings.ContainsAny(host, "[]") || !strings.Contains(host, ":") {
			return "", 0, 0, false
		}
	} else if strings.Contains(host, ":") {
		return "", 0, 0, false
	}
	m := regexp.MustCompile(`\A([0-9]{1,5})(?:-([0-9]{1,5}))?\z`).FindStringSubmatch(ports)
	if m == nil {
		return "", 0, 0, false
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return "", 0, 0, false
	}
	base, _ := strconv.Atoi(m[1])
	end := base
	if m[2] != "" {
		end, _ = strconv.Atoi(m[2])
	}
	if !mesh.PortOK(base) || !mesh.PortOK(end) || end < base || end-base+1 > MeshListenPortsMax {
		return "", 0, 0, false
	}
	return host, base, end, true
}

var meshPublicBracketRe = regexp.MustCompile(`\A\[([0-9A-Fa-f:.]+)\](?::([0-9]{1,5}))?\z`)
var meshPortRe = regexp.MustCompile(`\A[0-9]{1,5}\z`)

// meshParsePublic ports mesh_parse_public: (addr, port or 0) from ADDR, ADDR:PORT or [IPv6]:PORT when the address
// passes the §8.1 dial filter and the port is 1024-65535.
func meshParsePublic(v string) (string, int, bool) {
	if len(v) > 64 {
		return "", 0, false
	}
	var host, port string
	hasPort := false
	if m := meshPublicBracketRe.FindStringSubmatch(v); m != nil {
		host, port = m[1], m[2]
		hasPort = port != ""
	} else if strings.Count(v, ":") == 1 {
		host, port, _ = strings.Cut(v, ":")
		hasPort = true
	} else {
		host = v
	}
	if hasPort && !meshPortRe.MatchString(port) {
		return "", 0, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", 0, false
	}
	host = ip.String()
	p := 0
	if hasPort {
		p, _ = strconv.Atoi(port)
	}
	check := p
	if !hasPort {
		check = 1024
	}
	if !mesh.Dialable(host, check, false) {
		return "", 0, false
	}
	return host, p, true
}

// meshSettingsProblems ports mesh_settings_problems (§8.8 (a)): the harness's settings layer must enforce the
// sandbox, its denyRead must cover the key root, the key file and the credential files, and project MCP servers
// must not be auto-approved. The problems found (empty when mesh mode may go on).
func meshSettingsProblems(path, keyRoot, keyFile string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return []string{SettingsUnreadableText}
	}
	v, err := pyjson.Loads(b)
	if err != nil {
		return []string{SettingsUnreadableText}
	}
	s, ok := v.(map[string]any)
	if !ok {
		return []string{SettingsNotObjectText}
	}
	var out []string
	sb, _ := s["sandbox"].(map[string]any)
	if sb == nil {
		sb = map[string]any{}
	}
	if sb["enabled"] != true || sb["failIfUnavailable"] != true || sb["allowUnsandboxedCommands"] != false {
		out = append(out, SandboxNotEnforcedText)
	}
	fs, _ := sb["filesystem"].(map[string]any)
	var deny []string
	for _, d := range pyIterStrings(fs["denyRead"]) {
		if strings.HasPrefix(d, "/") || filepath.IsAbs(d) {
			deny = append(deny, d)
		}
	}
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		base = expandUser("~/.config")
	}
	need := []string{keyRoot}
	if keyFile != "" {
		need = append(need, keyFile)
	}
	for _, d := range []string{"a4sx", "agent-mdx"} {
		for _, n := range []string{"session", "apikey"} {
			need = append(need, filepath.Join(base, d, n))
		}
	}
	for _, p := range need {
		forms := []string{pyAbspath(p), Realpath(p)}
		covered := true
		for _, f := range forms {
			hit := false
			for _, d := range deny {
				if in, ok := withinOS(f, d); ok {
					if in {
						hit = true
						break
					}
					continue
				}
				dd := strings.TrimRight(d, "/")
				if f == dd || strings.HasPrefix(f, dd+"/") {
					hit = true
					break
				}
			}
			if !hit {
				covered = false
				break
			}
		}
		if !covered {
			out = append(out, fmt.Sprintf(DenyReadNotCoveredText, p))
		}
	}
	if truthy(s["enableAllProjectMcpServers"]) {
		out = append(out, McpAutoApproveText)
	}
	return out
}

// pyIterStrings is `[d for d in (x or []) if isinstance(d, str)]`: a list's strings, a string's characters, a
// dict's keys (what Python iterates).
func pyIterStrings(x any) []string {
	var out []string
	switch t := x.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		for _, r := range t {
			out = append(out, string(r))
		}
	case map[string]any:
		for k := range t {
			out = append(out, k)
		}
	}
	return out
}

// pyAbspath is os.path.abspath: joined onto the working directory and normalised, links untouched.
func pyAbspath(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return a
}
