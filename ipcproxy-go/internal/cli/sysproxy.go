package cli

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

// ErrSystemProxyUnreadable is returned when the per-user OS proxy setting cannot
// be read. ProxyFromEnvironmentOrSystem never silently falls back to a direct
// connection on a read failure.
var ErrSystemProxyUnreadable = errors.New("Could not read the system proxy setting, so no direct connection was made.")

// SystemProxyConfig holds the read-only per-user OS proxy settings (on Windows,
// HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings).
type SystemProxyConfig struct {
	Enabled       bool
	Server        string
	Override      string
	AutoConfigURL string
}

// proxySourcesMu guards sysProxyReader, getenvProxy, and envProxyFunc so
// parallel unit tests using OverrideProxySourcesForTest cannot race.
var proxySourcesMu sync.RWMutex

// sysProxyReader is swapped by unit tests so registry parsing and precedence
// can be tested without touching the host's real Windows registry.
var sysProxyReader = readSystemProxyConfig

// getenvProxy and envProxyFunc are swapped by unit tests (net/http.ProxyFromEnvironment
// caches environment variables via sync.Once inside the Go runtime).
var (
	getenvProxy  = os.Getenv
	envProxyFunc = http.ProxyFromEnvironment
)

// OverrideProxySourcesForTest replaces the OS proxy reader and env lookup hooks
// for cross-package unit tests (e.g. internal/ccplugin) and returns a restore func.
func OverrideProxySourcesForTest(
	reader func() (SystemProxyConfig, error),
	getenv func(string) string,
	envProxy func(*http.Request) (*url.URL, error),
) func() {
	proxySourcesMu.Lock()
	origReader, origGetenv, origEnvFunc := sysProxyReader, getenvProxy, envProxyFunc
	if reader != nil {
		sysProxyReader = reader
	}
	if getenv != nil {
		getenvProxy = getenv
	}
	if envProxy != nil {
		envProxyFunc = envProxy
	}
	proxySourcesMu.Unlock()
	return func() {
		proxySourcesMu.Lock()
		sysProxyReader = origReader
		getenvProxy = origGetenv
		envProxyFunc = origEnvFunc
		proxySourcesMu.Unlock()
	}
}

// ProxyFromEnvironmentOrSystem resolves the HTTP proxy for req.
//
// Precedence:
//  1. Explicit environment variables (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY,
//     case-insensitive) via http.ProxyFromEnvironment. When an env var for req's
//     scheme (or ALL_PROXY) is set, the OS setting is NOT consulted so NO_PROXY
//     exclusions remain authoritative.
//  2. Loopback targets (localhost, *.localhost, 127.0.0.0/8, ::1, ::ffff:127.0.0.0/8)
//     always bypass the OS proxy.
//  3. Standalone NO_PROXY / no_proxy exclusions, even when HTTP_PROXY / HTTPS_PROXY /
//     ALL_PROXY are unset, bypass before reading the OS setting.
//  4. Per-user OS proxy setting (on Windows: HKCU\...\Internet Settings
//     ProxyEnable, ProxyServer, ProxyOverride). If the setting cannot be read,
//     ErrSystemProxyUnreadable is returned instead of silently switching to a
//     direct connection. PAC scripts (AutoConfigURL) are not executed.
func ProxyFromEnvironmentOrSystem(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	proxySourcesMu.RLock()
	reader := sysProxyReader
	getenv := getenvProxy
	envProxy := envProxyFunc
	proxySourcesMu.RUnlock()

	if envHasProxyForScheme(req.URL.Scheme, getenv) {
		return envProxy(req)
	}
	if isLoopbackProxyHost(req.URL.Hostname()) {
		return nil, nil
	}
	if np := envNoProxyValue(getenv); np != "" && noProxyMatches(req.URL.Host, np) {
		return nil, nil
	}
	cfg, err := reader()
	if err != nil {
		return nil, ErrSystemProxyUnreadable
	}
	if !cfg.Enabled || strings.TrimSpace(cfg.Server) == "" {
		return nil, nil
	}
	if hostMatchesWinProxyOverride(req.URL.Host, req.URL.Hostname(), cfg.Override) {
		return nil, nil
	}
	return parseWinProxyServer(cfg.Server, req.URL.Scheme)
}

// DetectSystemProxyMode returns a privacy-safe classification of the active
// proxy configuration for diagnostics: "http_env", "manual", "pac", "unknown",
// or "none". It never returns proxy hosts, URLs, or credentials.
func DetectSystemProxyMode() string {
	proxySourcesMu.RLock()
	reader := sysProxyReader
	getenv := getenvProxy
	proxySourcesMu.RUnlock()

	if getenv != nil {
		for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"} {
			if strings.TrimSpace(getenv(k)) != "" {
				return "http_env"
			}
		}
	}
	cfg, err := reader()
	if err != nil {
		return "unknown"
	}
	if cfg.Enabled && strings.TrimSpace(cfg.Server) != "" {
		return "manual"
	}
	if strings.TrimSpace(cfg.AutoConfigURL) != "" {
		return "pac"
	}
	return "none"
}

func envNoProxyValue(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	if v := strings.TrimSpace(getenv("NO_PROXY")); v != "" {
		return v
	}
	return strings.TrimSpace(getenv("no_proxy"))
}

// noProxyMatches reports whether hostPort matches a comma-separated NO_PROXY list
// (supporting "*", CIDR prefixes, IPv4/IPv6 literals including IPv4-mapped IPv6,
// optional ports, and domain/suffix matches).
func noProxyMatches(hostPort, noProxy string) bool {
	reqHost, reqPort := splitProxyHostPort(hostPort)
	if reqHost == "" {
		return false
	}
	reqAddr, reqErr := netip.ParseAddr(reqHost)
	reqIsAddr := reqErr == nil
	if reqIsAddr {
		reqAddr = reqAddr.Unmap()
	}
	for _, raw := range strings.Split(noProxy, ",") {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		if strings.Contains(entry, "/") {
			if pfx, err := netip.ParsePrefix(entry); err == nil {
				if reqIsAddr && pfx.Contains(reqAddr) {
					return true
				}
				continue
			}
		}
		entryHost, entryPort := splitProxyHostPort(entry)
		if entryPort != "" && entryPort != reqPort {
			continue
		}
		if entryHost == "" {
			continue
		}
		if reqIsAddr {
			if entryAddr, err := netip.ParseAddr(entryHost); err == nil && reqAddr == entryAddr.Unmap() {
				return true
			}
		}
		if strings.HasPrefix(entryHost, ".") {
			if strings.HasSuffix(reqHost, entryHost) || reqHost == entryHost[1:] {
				return true
			}
			continue
		}
		if reqHost == entryHost || strings.HasSuffix(reqHost, "."+entryHost) {
			return true
		}
	}
	return false
}

func splitProxyHostPort(s string) (host, port string) {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" {
		return "", ""
	}
	if strings.HasPrefix(v, "[") {
		if strings.Contains(v, "]:") {
			if h, p, err := net.SplitHostPort(v); err == nil {
				return strings.TrimSuffix(strings.Trim(h, "[]"), "."), p
			}
		}
		return strings.TrimSuffix(strings.Trim(v, "[]"), "."), ""
	}
	if strings.Count(v, ":") == 1 {
		if h, p, err := net.SplitHostPort(v); err == nil {
			return strings.TrimSuffix(h, "."), p
		}
	}
	return strings.TrimSuffix(v, "."), ""
}

func envHasProxyForScheme(scheme string, getenv func(string) string) bool {
	if getenv == nil {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(scheme))
	var keys []string
	switch s {
	case "http":
		keys = []string{"HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"}
	case "https":
		keys = []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"}
	default:
		keys = []string{"ALL_PROXY", "all_proxy"}
	}
	for _, k := range keys {
		if strings.TrimSpace(getenv(k)) != "" {
			return true
		}
	}
	return false
}

func isLoopbackProxyHost(hostname string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(hostname), "[]"))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// parseWinProxyServer parses a Windows Internet Settings ProxyServer value for scheme
// ("http" or "https"). It accepts both:
//   - single proxy form: "proxy.corp:8080", "http://proxy.corp:8080", "[::1]:8080"
//   - per-scheme form:   "http=h1:8080;https=h2:8443;ftp=h3:21"
//
// Unsupported schemes (e.g. socks=, ftp=) and malformed values return (nil, nil).
func parseWinProxyServer(raw, scheme string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || hasProxyControlChar(raw) {
		return nil, nil
	}
	want := strings.ToLower(strings.TrimSpace(scheme))
	if want != "http" && want != "https" {
		return nil, nil
	}
	candidate := ""
	if strings.Contains(raw, "=") || strings.Contains(raw, ";") {
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(k), want) {
				candidate = strings.TrimSpace(v)
				break
			}
		}
		if candidate == "" {
			return nil, nil
		}
	} else {
		candidate = raw
	}
	if candidate == "" || hasProxyControlChar(candidate) {
		return nil, nil
	}
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return nil, nil
	}
	us := strings.ToLower(u.Scheme)
	if us != "http" && us != "https" {
		return nil, nil
	}
	if u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, nil
	}
	if p := u.Port(); p != "" {
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return nil, nil
			}
		}
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return nil, nil
		}
	}
	return u, nil
}

// hostMatchesWinProxyOverride reports whether host/hostname matches a Windows
// semicolon-separated ProxyOverride list (supporting "<local>" and "*" wildcards).
func hostMatchesWinProxyOverride(hostPort, hostname, override string) bool {
	override = strings.TrimSpace(override)
	if override == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(hostname), "[]"), "."))
	hp := strings.ToLower(strings.TrimSpace(hostPort))
	if h == "" {
		return false
	}
	for _, entry := range strings.Split(override, ";") {
		pat := strings.ToLower(strings.TrimSpace(entry))
		if pat == "" {
			continue
		}
		if pat == "<local>" {
			if !strings.Contains(h, ".") && !strings.Contains(h, ":") {
				return true
			}
			continue
		}
		pat = strings.TrimSuffix(pat, ".")
		// If the rule includes a port (either "host:port" or "[ipv6]:port"), match against host:port.
		if strings.HasPrefix(pat, "[") && strings.Contains(pat, "]:") {
			if wildcardMatch(pat, hp) {
				return true
			}
			continue
		}
		if strings.Contains(pat, ":") && !strings.HasPrefix(pat, "[") && strings.Count(pat, ":") == 1 {
			if wildcardMatch(pat, hp) {
				return true
			}
			continue
		}
		pat = strings.Trim(pat, "[]")
		if wildcardMatch(pat, h) {
			return true
		}
	}
	return false
}

// wildcardMatch matches s against pattern supporting only '*' (zero or more chars).
func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func hasProxyControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
