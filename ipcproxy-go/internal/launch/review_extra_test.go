package launch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewWriteAskExtra(t *testing.T) {
	py := findPython(t)
	pyScript := extractPyHookScript(t, py, repoAmdxPath(t), "_IPC_WRITE_HOOK_PY")
	root := evalSymlinksBestEffort(t.TempDir())
	proj, home, out := filepath.Join(root, "proj"), filepath.Join(root, "home"), filepath.Join(root, "outside")
	for _, d := range []string{proj, home, filepath.Join(out, "sub")} {
		_ = os.MkdirAll(d, 0o700)
	}
	_ = os.Symlink(filepath.Join(out, "newfile"), filepath.Join(proj, "dangling"))
	_ = os.Symlink(filepath.Join(out, "sub"), filepath.Join(proj, "lsub"))
	_ = os.Symlink(filepath.Join(out, "chain2"), filepath.Join(proj, "chain1"))
	_ = os.Symlink(filepath.Join(out, "missingdir", "f"), filepath.Join(out, "chain2"))
	_ = os.WriteFile(filepath.Join(out, "exists"), nil, 0o600)
	_ = os.Symlink(filepath.Join(out, "exists"), filepath.Join(proj, "lexists"))
	big := strings.Repeat("x", 5<<20)
	fp := func(p string) string { return `{"tool_input":{"file_path":` + mustJSON(p) + `}}` }
	cases := []struct{ name, cwd, stdin string }{
		{"dangling_link_to_outside", proj, fp(filepath.Join(proj, "dangling"))},
		{"dangling_chain", proj, fp(filepath.Join(proj, "chain1"))},
		{"link_dotdot", proj, fp(filepath.Join(proj, "lsub") + "/../escaped")},
		{"link_existing_outside", proj, fp(filepath.Join(proj, "lexists"))},
		{"tool_input_string", proj, `{"tool_input":"abc"}`},
		{"tool_input_list", proj, `{"tool_input":[1]}`},
		{"file_path_number", proj, `{"tool_input":{"file_path":123}}`},
		{"file_path_number_nb_inside", proj, `{"tool_input":{"file_path":123,"notebook_path":` + mustJSON(filepath.Join(proj, "a.ipynb")) + `}}`},
		{"tilde_user", proj, `{"tool_input":{"file_path":"~root/x"}}`},
		{"cwd_number_rel", proj, `{"cwd":5,"tool_input":{"file_path":"a.txt"}}`},
		{"cwd_field_elsewhere", proj, `{"cwd":` + mustJSON(out) + `,"tool_input":{"file_path":"a.txt"}}`},
		{"json_null", proj, `null`},
		{"json_list", proj, `[]`},
		{"lone_surrogate", proj, `{"tool_input":{"file_path":` + mustJSON(proj) + `+"/\ud800"}}`},
		{"lone_surrogate2", proj, `{"tool_input":{"file_path":"` + proj + `/\ud800x"}}`},
		{"invalid_utf8", proj, "{\"tool_input\":{\"file_path\":\"" + proj + "/\xff\"}}"},
		{"huge_inside", proj, `{"tool_input":{"file_path":` + mustJSON(filepath.Join(proj, "big.txt")) + `,"content":"` + big + `"}}`},
		{"empty_stdin", proj, ``},
		{"tool_input_null", proj, `{"tool_input":null}`},
		{"dotdot_lexical_inside", proj, fp(proj + "/x/../y")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pyOut, pyRC := runPythonExpr(t, py, pyScript, tc.stdin, tc.cwd, "R", home)
			goOut, goRC := LaunchHook(HookWriteAsk, []string{tc.cwd, "R", home}, strings.NewReader(tc.stdin), nil)
			d := func(s string) string {
				if s == "" {
					return "NO-OUTPUT"
				}
				return "ASK"
			}
			if (tc.name == "tilde_user" || tc.name == "lone_surrogate2") && goRC == 0 && strings.Contains(goOut, `"permissionDecision": "ask"`) {
				t.Logf("fail-closed %s: go=ASK py=%s", tc.name, d(pyOut))
				return
			}
			if goRC != pyRC || goOut != pyOut {
				t.Errorf("MISMATCH %s: go=%s py=%s", tc.name, d(goOut), d(pyOut))
			} else {
				t.Logf("same %s: %s", tc.name, d(goOut))
			}
		})
	}
}
