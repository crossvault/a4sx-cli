package main

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// mainOrder is where main() handles --snapshot and --icon and drops the markers, as indexes of its statements.
func mainOrder(t *testing.T) (snapshot, icon, drop int) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, icon, drop = -1, -1, -1
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "main" {
			continue
		}
		for i, st := range fn.Body.List {
			switch x := st.(type) {
			case *ast.IfStmt:
				flag := ""
				if x.Init != nil {
					ast.Inspect(x.Init, func(n ast.Node) bool {
						if l, ok := n.(*ast.BasicLit); ok {
							flag = l.Value
						}
						return true
					})
				} else if sel, ok := x.Cond.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "hasSnapshot":
						flag = `"--snapshot"`
					case "hasIcon":
						flag = `"--icon"`
					}
				}
				_, returns := x.Body.List[len(x.Body.List)-1].(*ast.ReturnStmt)
				if flag == `"--snapshot"` && returns {
					snapshot = i
				} else if flag == `"--icon"` && returns {
					icon = i
				}
			case *ast.ExprStmt:
				if c, ok := x.X.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "dropSessionMarkers" {
						drop = i
					}
				}
			}
		}
	}
	return snapshot, icon, drop
}

func TestMarkersAreDroppedAfterTheHeadlessFlags(t *testing.T) {
	if s, i, d := mainOrder(t); s < 0 || i <= s || d != i+1 {
		t.Fatalf("main: --snapshot at %d, --icon at %d, dropSessionMarkers at %d; want them in this order, the last one right after --icon", s, i, d)
	}
}

func goBuild(t *testing.T, dir, name, pkg string) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), name)
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", exe, pkg)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, out)
	}
	return exe
}

func setMarkers(t *testing.T) {
	for _, k := range sessionMarkers {
		t.Setenv(k, "1")
	}
}

func TestStartedProgramsSeeNoMarkers(t *testing.T) {
	dir := t.TempDir()
	src := "package main\nimport (\"encoding/json\"; \"os\")\nfunc main() {\n\tset := []string{}\n\tfor _, k := range []string{\"" +
		strings.Join(sessionMarkers, `", "`) + "\"} {\n\t\tif _, ok := os.LookupEnv(k); ok {\n\t\t\tset = append(set, k)\n\t\t}\n\t}\n" +
		"\t_ = json.NewEncoder(os.Stdout).Encode(map[string]any{\"set\": set})\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	c := status.Amdx{Bin: goBuild(t, dir, "standin", "main.go")}
	seen := func() (n []int) {
		run, err := c.JSON(status.DefaultHostStatusTimeout, "mesh", "me", "--json")
		if err != nil {
			t.Fatal(err)
		}
		res := status.NewActionRunner(c).GetMeshSettings(context.Background(), "msh_a1")
		for _, m := range []any{run, res.Data} {
			m, _ := m.(map[string]any)
			set, ok := m["set"].([]any)
			if !ok {
				t.Fatalf("no answer of the program: %+v %+v", run, res)
			}
			n = append(n, len(set))
		}
		return n
	}
	setMarkers(t)
	if n := seen(); !slices.Equal(n, []int{5, 5}) {
		t.Fatalf("the program sees %v of the 5 variables before", n)
	}
	dropSessionMarkers()
	if n := seen(); !slices.Equal(n, []int{0, 0}) {
		t.Errorf("the program still sees %v of the variables", n)
	}
}

// The real a4sx of this tree: a click works with the variables set, --snapshot keeps the rules.
func TestRulesInsideASession(t *testing.T) {
	if s, i, _ := mainOrder(t); s < 0 || i <= s {
		t.Fatal("main() would start the app")
	}
	bin := goBuild(t, "..", "a4sx", "./cmd/a4sx")
	setMarkers(t)
	out, args := filepath.Join(t.TempDir(), "snapshot.json"), os.Args
	os.Args = []string{args[0], "--snapshot", out, "--a4sx-bin", bin}
	defer func() { os.Args = args }()
	main()
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Snapshot struct {
			CLISource                string `json:"cli_source"`
			Cells, Me, Usage, Meshes any
			Errors                   map[string]string
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Snapshot
	for _, k := range []string{"cells", "me", "usage", "meshes"} {
		if !strings.Contains(s.Errors[k], cli.MeshTextInSession) {
			t.Errorf("--snapshot, %s: %q, want the refusal (a4sx: %s)", k, s.Errors[k], s.CLISource)
		}
	}
	if s.Cells != nil || s.Me != nil || s.Usage != nil || s.Meshes != nil {
		t.Errorf("--snapshot has data: %+v", s)
	}

	r := status.NewActionRunner(status.Amdx{Bin: bin})
	click := func() string {
		res := r.GetMeshSettings(context.Background(), "msh_a1")
		return res.Error + " " + res.Output
	}
	if got := click(); !strings.Contains(got, cli.MeshTextInSession) {
		t.Fatalf("before: %q", got)
	}
	dropSessionMarkers()
	if got := click(); strings.Contains(got, cli.MeshTextInSession) || strings.TrimSpace(got) == "" {
		t.Errorf("a click: %q", got)
	}
}
