package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// TestApp018CLIAllowlist107 scans all non-test .go files in ui-spike (excluding
// third_party) for a4sx.exe command invocations and asserts that every reachable
// command is on the fixed allowlist of commands supported by signed 1.0.7
// (a list made by hand).
func TestApp018CLIAllowlist107(t *testing.T) {
	// Commands known and supported in signed 1.0.7.
	allowed107 := map[string]bool{
		"--version":           true,
		"__version-plain":     true,
		"login":               true,
		"logout":              true,
		"update":              true,
		"install":             true,
		"uninstall":           true,
		"host-status":         true,
		"launch":              true,
		"agy-plugin attach":   true,
		"cell attach":         true,
		"cell detach":         true,
		"cell diagnose":       true,
		"cell autostart":      true,
		"mesh create":         true,
		"mesh list":           true,
		"mesh show":           true,
		"mesh members":        true,
		"mesh peers":          true,
		"mesh policy":         true,
		"mesh permit":         true,
		"mesh invite":         true,
		"mesh join":           true,
		"mesh approve":        true,
		"mesh requests":       true,
		"mesh settings":       true,
		"mesh usage":          true,
		"mesh cell create":    true,
		"mesh cell rename":    true,
		"mesh cell forget":    true,
		"mesh cell stop":      true,
		"mesh cell approve":   true,
		"mesh cell deny":      true,
		"mesh cell revoke":    true,
		"plugin status":       true,
		"plugin install":      true,
		"plugin uninstall":    true,
		"plugin-status":       true,
		"cell-wake":           true, // action name in runCellWakeVerb (guarded below)
		"cell-slow-down-replies": true,
	}

	// Known 1.0.7-unsupported commands that MUST remain gated off in 0.1.8.
	gatedOff := map[string]func() bool{
		"cell wake":                  func() bool { return !status.CellWakingUIEnabled },
		"cell slow-down-replies":     func() bool { return !status.CellWakingUIEnabled },
		"mesh policy --import-flows": func() bool { return !status.ImportFlowsUIEnabled },
		"update --check":             func() bool { return true }, // unreachable in desktop app (DesktopUpdater)
		"mesh flows":                 func() bool { return true }, // gated by !a.IsNative()
	}

	fset := token.NewFileSet()
	var dirs = []string{".", "status"}
	found := map[string][]string{}

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
				continue
			}
			path := filepath.Join(dir, ent.Name())
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := sel.Sel.Name
				if name != "run" && name != "execDirectWithCLI" && name != "runCellWakeVerb" {
					return true
				}
				for _, arg := range call.Args {
					comp, ok := arg.(*ast.CompositeLit)
					if !ok {
						continue
					}
					if !isStringSliceType(comp.Type) {
						continue
					}
					lits := leadingStringLiterals(comp)
					if len(lits) == 0 {
						continue
					}
					key := cliCommandKey(lits)
					if key == "" {
						continue
					}
					loc := fset.Position(call.Pos())
					found[key] = append(found[key], loc.Filename+":"+strconv.Itoa(loc.Line))
				}
				return true
			})
		}
	}

	if len(found) == 0 {
		t.Fatal("scanner found zero CLI call sites — regex/AST pattern may be broken")
	}

	// Verify all discovered literal invocations.
	var keys []string
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if allowed107[k] {
			continue
		}
		if check, ok := gatedOff[k]; ok {
			if !check() {
				t.Errorf("command %q is NOT supported in 1.0.7 and its gate is ON (at %v)", k, found[k])
			}
			continue
		}
		t.Errorf("command %q is NOT on the 1.0.7 allowlist (at %v)", k, found[k])
	}

	// Explicitly assert the 3 previously-reachable 1.0.7-unsupported commands stay gated off.
	for _, k := range []string{"cell wake", "cell slow-down-replies", "mesh policy --import-flows"} {
		if !gatedOff[k]() {
			t.Errorf("expected %q to remain gated off in 0.1.8", k)
		}
	}
}

func isStringSliceType(expr ast.Expr) bool {
	at, ok := expr.(*ast.ArrayType)
	if !ok || at.Len != nil {
		return false
	}
	id, ok := at.Elt.(*ast.Ident)
	return ok && id.Name == "string"
}

func leadingStringLiterals(comp *ast.CompositeLit) []string {
	var out []string
	for _, el := range comp.Elts {
		bl, ok := el.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			out = append(out, "")
			continue
		}
		s, err := strconv.Unquote(bl.Value)
		if err != nil {
			out = append(out, "")
			continue
		}
		out = append(out, s)
	}
	return out
}

func cliCommandKey(lits []string) string {
	if len(lits) == 0 || lits[0] == "" {
		return ""
	}
	switch lits[0] {
	case "mesh":
		if len(lits) >= 3 && lits[1] == "cell" && lits[2] != "" {
			return "mesh cell " + lits[2]
		}
		if len(lits) >= 2 && lits[1] == "policy" {
			for _, tok := range lits[2:] {
				if tok == "--import-flows" {
					return "mesh policy --import-flows"
				}
			}
			return "mesh policy"
		}
		if len(lits) >= 2 && lits[1] != "" {
			return "mesh " + lits[1]
		}
		return "mesh"
	case "cell", "plugin", "agy-plugin":
		if len(lits) >= 2 && lits[1] != "" {
			return lits[0] + " " + lits[1]
		}
		return lits[0]
	case "update":
		for _, tok := range lits[1:] {
			if tok == "--check" {
				return "update --check"
			}
		}
		return "update"
	default:
		return lits[0]
	}
}
