package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// legacyDomain is amdx's LEGACY_PUBLIC_DOMAIN: a stored base of exactly this host is rewritten (logincmd).
const legacyDomain = cli.LegacyPublicDomain

// The packages the Go a4sx sends requests from (M2b's, and M2a's plugin, whose hook start goes through them).
var requestPackages = []string{"../../internal/cli", "../../internal/meshcmd", "../../internal/ccattach",
	"../../internal/attachcmd", "../../internal/cellcmd", "../../internal/logincmd", "../../internal/ccplugin",
	"../../internal/launch", "../../internal/localapi", "."}

// a host name (optionally with scheme, port, path); file names (amdx.json, proxy.log) aren't hosts
var hostRE = regexp.MustCompile(`(?i)^(?:https?://)?((?:[a-z0-9-]+\.)+([a-z]{2,63}))(?::\d+)?(?:/\S*)?$`)

// the last label of a real host: the generic TLDs and every two-letter country code. Event and file names
// (a4sx.status, amdx.json) end in neither.
var genericTLD = map[string]bool{"com": true, "net": true, "org": true, "io": true, "dev": true, "app": true,
	"ai": true, "info": true, "biz": true, "cloud": true, "xyz": true, "tech": true, "site": true, "online": true,
	"local": true, "localhost": true, "internal": true, "test": true, "invalid": true, "page": true, "run": true,
	"host": true, "link": true, "live": true, "network": true, "systems": true, "services": true, "world": true}

// knownLocalFiles are exact local filename literals whose extension collides with a two-letter ccTLD
// (e.g. .md = Moldova, .py = Paraguay). Tightly allowlisted by exact filename rather than broad extension
// so a real host literal ending in .md or .py is still caught.
var knownLocalFiles = map[string]bool{
	"claude.md":           true,
	"a4sx-cell-prompt.md": true,
	"start-entry.py":      true,
}

func isBareFile(raw, host, _ string) bool {
	return strings.EqualFold(raw, host) && knownLocalFiles[strings.ToLower(host)]
}

func realTLD(l string) bool { return len(l) == 2 || genericTLD[l] }

// #3342 B2: no code falls back to a host other than PublicDomain or the legacy migration domain. A request's host
// comes from the cell's stored base, the saved/env base, or cli.PublicDomain; a hardcoded host anywhere in these
// packages (like ccplugin's old "a4sx.io") fails here.
func TestNoHostLiteralsButOurs(t *testing.T) {
	allowed := map[string]bool{strings.ToLower(cli.PublicDomain): true, legacyDomain: true}
	fset := token.NewFileSet()
	for _, dir := range requestPackages {
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			n := e.Name()
			if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
				continue
			}
			p := filepath.Join(dir, n)
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(nd ast.Node) bool {
				if _, imp := nd.(*ast.ImportSpec); imp {
					return false
				}
				lit, ok := nd.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				m := hostRE.FindStringSubmatch(strings.TrimSpace(s))
				if m == nil || !realTLD(strings.ToLower(m[2])) || isBareFile(strings.TrimSpace(s), m[1], strings.ToLower(m[2])) {
					return true
				}
				if host := strings.ToLower(m[1]); !allowed[host] && !strings.HasSuffix(host, ".example") {
					t.Errorf("%s: host literal %q (only %s or %s may be a fallback)", fset.Position(lit.Pos()), s,
						cli.PublicDomain, legacyDomain)
				}
				return true
			})
		}
	}
}
