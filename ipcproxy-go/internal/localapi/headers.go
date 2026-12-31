package localapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

type Header struct{ Name, Value string }

const (
	BrandName   = "a4sx"
	FleetHeader = "X-Fleet-Operator"
)

var (
	ForwardPaths      = []string{"/v1/messages", "/v1/chat/completions", "/v1/responses", "/responses", "/backend-api/codex/responses"}
	headerNameRE      = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)
	privateV4Prefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	defaultPassNames  = wordSet("content-type accept accept-encoding user-agent x-app")
	defaultPassPref   = []string{"anthropic-", "x-claude-", "x-stainless-"}
	hopHeaders        = wordSet("connection keep-alive proxy-connection proxy-authenticate proxy-authorization te trailer transfer-encoding upgrade content-length host")
	kindHeaderAllow   = map[string]map[string]bool{"openrouter": wordSet("http-referer x-title")}
	legacyEnvPrefixes = []string{"POLARIS_", "AMDX_"}
	scrubEnvNames     = []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS", "EMIT_TOKEN_FILE", "ANTHROPIC_BASE_URL"}
	kindPassPolicies  = map[string]kindPassPolicy{
		"":           {names: defaultPassNames, prefixes: defaultPassPref},
		"fleet":      {names: defaultPassNames, prefixes: defaultPassPref},
		"anthropic":  {names: defaultPassNames, prefixes: defaultPassPref},
		"openrouter": {names: wordSet("content-type accept accept-encoding user-agent anthropic-version anthropic-beta")},
	}
)

type kindPassPolicy struct {
	names    map[string]bool
	prefixes []string
}

func wordSet(s string) map[string]bool {
	m := make(map[string]bool)
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}
func isPrivateOrLoopbackIP(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && (ip.IsLoopback() || slices.ContainsFunc(privateV4Prefixes, func(p netip.Prefix) bool { return p.Contains(ip) }))
}
func parseSchemeHostPort(rawURL string, implicitHTTP bool) (scheme, host string, port int, u *url.URL, ok bool) {
	if implicitHTTP && !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", "", 0, nil, false
	}
	scheme, host = strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
	if implicitHTTP && scheme == "" {
		scheme = "http"
	}
	if host == "" {
		return "", "", 0, nil, false
	}
	if ps := u.Port(); ps != "" {
		p, perr := strconv.Atoi(ps)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", 0, nil, false
		}
		return scheme, host, p, u, true
	}
	return scheme, host, map[string]int{"https": 443, "http": 80}[scheme], u, true
}
func OriginOf(rawURL string) string {
	scheme, host, port, _, ok := parseSchemeHostPort(rawURL, true)
	if !ok {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port > 0 {
		return fmt.Sprintf("%s://%s:%d", scheme, host, port)
	}
	return scheme + "://" + host
}
func ShownURL(rawURL string) string {
	o := OriginOf(rawURL)
	if strings.HasPrefix(o, "https://") {
		o = strings.TrimSuffix(o, ":443")
	} else if strings.HasPrefix(o, "http://") {
		o = strings.TrimSuffix(o, ":80")
	}
	if o == "" {
		return "<unparseable url>"
	}
	return o
}
func CheckUpstream(upstream string) (scheme, host string, port int, basePath string, err error) {
	scheme, host, port, u, ok := parseSchemeHostPort(upstream, false)
	if !ok || (scheme != "http" && scheme != "https") {
		return "", "", 0, "", fmt.Errorf("reasoning-proxy: unsupported upstream %q", ShownURL(upstream))
	}
	if scheme == "http" && host != "localhost" && !isPrivateOrLoopbackIP(host) {
		return "", "", 0, "", errors.New(ErrPlainHTTPText)
	}
	return scheme, host, port, strings.TrimRight(u.Path, "/"), nil
}
func FleetHostOK(rawURL string, trusted []string) bool {
	_, host, port, _, ok := parseSchemeHostPort(rawURL, false)
	if !ok {
		return false
	}
	orig, hostPortHost := OriginOf(rawURL), host
	if strings.Contains(hostPortHost, ":") {
		hostPortHost = "[" + hostPortHost + "]"
	}
	hostPort := fmt.Sprintf("%s:%d", hostPortHost, port)
	return slices.Contains(trusted, orig) || slices.Contains(trusted, host) || slices.Contains(trusted, hostPort) ||
		(isPrivateOrLoopbackIP(host) && port == 8078)
}
func KindHeaders(kind string, headers []Header) []Header {
	out := make([]Header, 0, len(headers))
	allow, stripFleet := kindHeaderAllow[kind], kind == "anthropic" || kind == "openrouter"
	for _, h := range headers {
		low := strings.ToLower(h.Name)
		if !(stripFleet && strings.HasPrefix(low, "x-fleet-")) && (allow == nil || allow[low]) {
			out = append(out, h)
		}
	}
	return out
}
func OutAuth(kind, key string, fleetToken bool) []Header {
	if kind == "openrouter" {
		return []Header{{Name: "Authorization", Value: "Bearer " + key}}
	}
	if kind == "fleet" || (kind == "" && fleetToken) {
		return []Header{{Name: "x-api-key", Value: key}, {Name: "X-Fleet-Token", Value: key}}
	}
	return []Header{{Name: "x-api-key", Value: key}}
}
func PathOK(path string) bool { return slices.Contains(ForwardPaths, path) }
func ChildEnv(env map[string]string, port int, secret, upstreamKey string) map[string]string {
	return childEnvWithOS(env, port, secret, upstreamKey, runtime.GOOS == "windows")
}
func childEnvWithOS(env map[string]string, port int, secret, upstreamKey string, isWin bool) map[string]string {
	child := make(map[string]string, len(env)+4)
	var winNoProxyKeys []string
	for k, v := range env {
		up := strings.ToUpper(k)
		if hasAnyPrefix(up, legacyEnvPrefixes) || (upstreamKey != "" && strings.Contains(v, upstreamKey)) {
			continue
		}
		if isWin && slices.Contains(scrubEnvNames, up) {
			continue
		}
		if isWin && up == "NO_PROXY" {
			winNoProxyKeys = append(winNoProxyKeys, k)
			continue
		}
		child[k] = v
	}
	for _, k := range scrubEnvNames {
		delete(child, k)
	}
	child["ANTHROPIC_BASE_URL"], child["ANTHROPIC_AUTH_TOKEN"] = fmt.Sprintf("http://127.0.0.1:%d", port), secret
	if isWin {
		slices.Sort(winNoProxyKeys)
		var winNoProxy []string
		for _, k := range winNoProxyKeys {
			winNoProxy = appendNoProxy(winNoProxy, env[k])
		}
		child["NO_PROXY"] = strings.Join(appendNoProxy(winNoProxy, "127.0.0.1,localhost"), ",")
		return child
	}
	for _, varName := range []string{"NO_PROXY", "no_proxy"} {
		child[varName] = strings.Join(appendNoProxy(appendNoProxy(nil, child[varName]), "127.0.0.1,localhost"), ",")
	}
	return child
}
func appendNoProxy(cur []string, raw string) []string {
	for _, item := range strings.Split(raw, ",") {
		if item != "" && !slices.Contains(cur, item) {
			cur = append(cur, item)
		}
	}
	return cur
}
func hasAnyPrefix(s string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}
func CleanText(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			if n++; maxRunes > 0 && n >= maxRunes {
				break
			}
		}
	}
	return b.String()
}
func extractErrorMessage(raw []byte) string {
	var d map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &d) != nil {
		return ""
	}
	switch e := d["error"].(type) {
	case map[string]any:
		m, _ := e["message"].(string)
		return m
	case string:
		return e
	}
	return ""
}
func UpstreamSaid(status int, raw []byte) string {
	base := fmt.Sprintf("the %s router answered %d", BrandName, status)
	if msg := CleanText(redact.Text(extractErrorMessage(raw)), 200); msg != "" {
		return base + ": " + strings.TrimRight(msg, ".") + "."
	}
	return base + "."
}
