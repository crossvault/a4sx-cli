package harness

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The proxy variables are handed on to the programs and can carry a user name and a password. A password may hold any
// character, so no pattern finds it for sure: the values themselves are remembered and hidden wherever they appear.
var (
	proxyLoginOnce sync.Once
	proxyLoginMu   sync.Mutex
	proxyLogins    []string // longest first
	percentHexRe   = regexp.MustCompile(`%[0-9A-F]{2}`)
)

// A shorter password is hidden only together with its user name: alone it would cut ordinary words to pieces.
const proxyLoginMinLen = 4

func isProxyVar(name string) bool {
	switch strings.ToUpper(name) {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
		return true
	}
	return false
}

// noteProxyLogin remembers the user name and password in the value of a proxy variable, with or without "http://".
func noteProxyLogin(name, value string) {
	if !isProxyVar(name) {
		return
	}
	if i := strings.Index(value, "://"); i >= 0 {
		value = value[i+3:]
	}
	at := strings.LastIndexByte(value, '@')
	if at <= 0 {
		return
	}
	if d := strings.IndexAny(value, "/?#"); d >= 0 && d < at && !strings.Contains(value[:d], "@") && isHostAndPort(value[:d]) {
		return // the "@" belongs to the path
	}
	login := value[:at]
	if login == ":" {
		return // both empty: every colon would be hidden
	}
	_, pass, hasPass := strings.Cut(login, ":")

	var found []string
	add := func(raw string, minLen int) {
		plain := raw
		if p, err := url.PathUnescape(raw); err == nil {
			plain = p
		}
		if len(plain) < minLen {
			return
		}
		quoted, _ := json.Marshal(plain)
		forms := []string{raw, plain, strings.Trim(string(quoted), `"`), url.QueryEscape(plain), url.PathEscape(plain)}
		for _, f := range forms {
			found = append(found, f, percentHexRe.ReplaceAllStringFunc(f, strings.ToLower))
		}
	}
	add(login, 1+proxyLoginMinLen)
	if hasPass {
		add(login, 3) // "a:b" is no ordinary word
		add(pass, proxyLoginMinLen)
		user, _, _ := strings.Cut(login, ":")
		if u, err := url.PathUnescape(user); err == nil {
			user = u
		}
		if p, err := url.PathUnescape(pass); err == nil {
			pass = p
		}
		if len(user)+len(pass) >= 2 {
			found = append(found, url.UserPassword(user, pass).String(),
				base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
		}
	}

	proxyLoginMu.Lock()
	defer proxyLoginMu.Unlock()
	all := append(slices.Clone(proxyLogins), found...)
	slices.SortFunc(all, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	proxyLogins = slices.Compact(all)
}

func hideProxyLogins(s string) string {
	proxyLoginOnce.Do(func() {
		for _, kv := range os.Environ() {
			if k, v, ok := strings.Cut(kv, "="); ok {
				noteProxyLogin(k, v)
			}
		}
	})
	proxyLoginMu.Lock()
	known := proxyLogins
	proxyLoginMu.Unlock()
	for _, k := range known {
		s = strings.ReplaceAll(s, k, "[REDACTED]")
	}
	return s
}

// scrubBasic hides the value after "Basic" when it is a login ("user:password" in base64), not a word as in "Basic settings".
func scrubBasic(m string) string {
	sub := stdioBasicRe.FindStringSubmatch(m)
	v := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(sub[2], "="))
	raw, err := base64.RawStdEncoding.DecodeString(v)
	if err != nil || !strings.Contains(string(raw), ":") {
		return m
	}
	return sub[1] + "[REDACTED]"
}
