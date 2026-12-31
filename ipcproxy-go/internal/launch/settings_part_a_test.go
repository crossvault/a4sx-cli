package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestPartADenyRuleDiffAndSandboxUnchanged verifies CLI 1.0.3 Part A in Go:
//   - Zero Bash(...) rules are emitted in permissions.deny (mesh & non-mesh).
//   - Read(<state>/a4sx/bin) and Read(<state>/a4sx/bin/**) are omitted from permissions.deny
//     whether <state>/a4sx/bin exists on disk or not.
//   - Edit(<state>/a4sx/bin) and Edit(<state>/a4sx/bin/**) stay in permissions.deny.
//   - sandbox.filesystem.denyRead and sandbox.filesystem.denyWrite are 100% identical to legacy
//     (exact order, including <state>/a4sx/bin in denyRead for mesh launches).
//   - All keys, credentials, tokens, and consent protections remain intact.
func TestPartADenyRuleDiffAndSandboxUnchanged(t *testing.T) {
	for _, binExists := range []bool{false, true} {
		for _, mesh := range []bool{false, true} {
			for _, sandbox := range []bool{false, true} {
				name := "binAbsent"
				if binExists {
					name = "binPresent"
				}
				if mesh {
					name += "_mesh"
				} else {
					name += "_nomesh"
				}
				if sandbox {
					name += "_sandbox"
				} else {
					name += "_nosandbox"
				}
				t.Run(name, func(t *testing.T) {
					tmp := t.TempDir()
					home := filepath.Join(tmp, "home")
					cfgDir := filepath.Join(tmp, "cfg")
					stateHome := filepath.Join(tmp, "state")
					userClaude := filepath.Join(home, ".claude")
					ov := filepath.Join(stateHome, "a4sx", "harness", "reviewer", "claude")
					cwd := filepath.Join(tmp, "work")
					for _, d := range []string{home, cfgDir, stateHome, userClaude, ov, cwd} {
						if err := os.MkdirAll(d, 0o700); err != nil {
							t.Fatal(err)
						}
					}
					t.Setenv("HOME", home)
					t.Setenv("USERPROFILE", home)
					t.Setenv("A4SX_CONFIG", filepath.Join(cfgDir, "config.json"))
					t.Setenv("XDG_CONFIG_HOME", cfgDir)
					t.Setenv("XDG_STATE_HOME", stateHome)
					t.Setenv("CLAUDE_CONFIG_DIR", userClaude)
					t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", userClaude)
					if cli.Win() {
						localApp := filepath.Join(tmp, "localapp")
						roamingApp := filepath.Join(tmp, "roamingapp")
						_ = os.MkdirAll(localApp, 0o700)
						_ = os.MkdirAll(roamingApp, 0o700)
						t.Setenv("LOCALAPPDATA", localApp)
						t.Setenv("APPDATA", roamingApp)
					}

					stateA4sx := cli.StateA4sx()
					if err := os.MkdirAll(filepath.Join(stateA4sx, "extra-state"), 0o700); err != nil {
						t.Fatal(err)
					}
					binDir := filepath.Join(stateA4sx, "bin")
					if binExists {
						if err := os.MkdirAll(binDir, 0o700); err != nil {
							t.Fatal(err)
						}
					}

					keyRefFile := filepath.Join(tmp, "custom-key.txt")
					cfg := map[string]any{"reasoning": map[string]any{"key_ref": "file:" + keyRefFile}}

					obj, err := RenderSettings(SettingsOptions{
						Overlay: ov,
						Name:    "reviewer",
						Island:  "isl-abc123",
						Port:    5555,
						Secret:  "sec",
						Cwd:     cwd,
						Sandbox: sandbox,
						Mesh:    mesh,
						Cfg:     cfg,
					})
					if err != nil {
						t.Fatalf("RenderSettings: %v", err)
					}

					var doc struct {
						Permissions struct {
							Deny []string `json:"deny"`
						} `json:"permissions"`
						Sandbox *struct {
							Filesystem struct {
								DenyWrite []string `json:"denyWrite"`
								DenyRead  []string `json:"denyRead"`
							} `json:"filesystem"`
						} `json:"sandbox"`
					}
					if err := json.Unmarshal([]byte(FormatSettingsJSON(obj)), &doc); err != nil {
						t.Fatal(err)
					}
					deny := doc.Permissions.Deny

					// 1. Zero Bash(...) rules.
					for _, r := range deny {
						if strings.HasPrefix(r, "Bash(") {
							t.Fatalf("unexpected Bash deny rule: %q", r)
						}
					}

					// 2. MeshReadDenied vs MeshSandboxReadDenied split.
					ruleDirs, ruleFiles := MeshReadDenied("reviewer", cfg)
					sbDirs, sbFiles := MeshSandboxReadDenied("reviewer", cfg)
					if slices.Contains(ruleDirs, binDir) {
						t.Fatalf("MeshReadDenied must not include %q", binDir)
					}
					if !slices.Contains(sbDirs, binDir) {
						t.Fatalf("MeshSandboxReadDenied must include %q", binDir)
					}
					var sbWithoutBin []string
					for _, d := range sbDirs {
						if d != binDir {
							sbWithoutBin = append(sbWithoutBin, d)
						}
					}
					if !slices.Equal(sbWithoutBin, ruleDirs) {
						t.Fatalf("MeshReadDenied dirs mismatch:\ngot:  %v\nwant: %v", ruleDirs, sbWithoutBin)
					}
					if !slices.Equal(sbFiles, ruleFiles) {
						t.Fatalf("MeshReadDenied files mismatch:\ngot:  %v\nwant: %v", ruleFiles, sbFiles)
					}

					// 3. <state>/a4sx/bin: Edit stays, Read is gone.
					binForms := PathForms(binDir)
					for _, bf := range binForms {
						if !slices.Contains(deny, "Edit(/"+bf+")") || !slices.Contains(deny, "Edit(/"+bf+"/**)") {
							t.Fatalf("missing Edit deny for <state>/a4sx/bin form %q", bf)
						}
						if slices.Contains(deny, "Read(/"+bf+")") || slices.Contains(deny, "Read(/"+bf+"/**)") {
							t.Fatalf("unexpected Read deny for <state>/a4sx/bin form %q", bf)
						}
					}

					// 4. Exact legacy sandbox.filesystem.denyRead (order + contents byte-for-byte identical).
					if sandbox {
						if doc.Sandbox == nil {
							t.Fatal("expected sandbox block")
						}
						var wantDenyRead []string
						if mesh {
							wantDenyRead = append(wantDenyRead, expandForms(sbDirs)...)
							wantDenyRead = append(wantDenyRead, expandForms(sbFiles)...)
						}
						secDir := envOr("CLAUDE_SECURESTORAGE_CONFIG_DIR", UserClaudeDir())
						creds := appendUnique(nil,
							filepath.Join(secDir, ".credentials.json"),
							filepath.Join(cli.Home(), ".claude", ".credentials.json"),
							filepath.Join(ov, ".credentials.json"),
							filepath.Join(stateA4sx, AgentHostDir, AgentHostTokenFile),
						)
						for _, f := range expandForms(creds) {
							if !slices.Contains(wantDenyRead, f) {
								wantDenyRead = append(wantDenyRead, f)
							}
						}
						if !slices.Equal(doc.Sandbox.Filesystem.DenyRead, wantDenyRead) {
							t.Fatalf("sandbox.filesystem.denyRead changed:\ngot:  %v\nwant: %v", doc.Sandbox.Filesystem.DenyRead, wantDenyRead)
						}
						for _, bf := range binForms {
							if mesh && !slices.Contains(doc.Sandbox.Filesystem.DenyRead, bf) {
								t.Fatalf("sandbox.filesystem.denyRead lost <state>/a4sx/bin form %q", bf)
							}
							if !slices.Contains(doc.Sandbox.Filesystem.DenyWrite, bf) {
								t.Fatalf("sandbox.filesystem.denyWrite lost <state>/a4sx/bin form %q", bf)
							}
						}
					} else if doc.Sandbox != nil {
						t.Fatal("unexpected sandbox block when Sandbox=false")
					}

					// 5. Security invariants: keys, tokens, consent, extra state entries stay denied.
					for _, f := range PathForms(filepath.Join(stateA4sx, CellConsentFile)) {
						if !slices.Contains(deny, "Edit(/"+f+")") {
							t.Fatalf("missing Edit deny for consent file form %q", f)
						}
					}
					for _, f := range PathForms(filepath.Join(stateA4sx, AgentHostDir, AgentHostTokenFile)) {
						if !slices.Contains(deny, "Read(/"+f+")") || !slices.Contains(deny, "Edit(/"+f+")") {
							t.Fatalf("missing Read/Edit deny for agent-host token form %q", f)
						}
					}
					if mesh {
						for _, d := range []string{
							filepath.Join(stateA4sx, "keys"),
							filepath.Join(stateA4sx, "agents"),
							filepath.Join(stateA4sx, AgentHostDir),
							filepath.Join(stateA4sx, "browser"),
							filepath.Join(stateA4sx, "extra-state"),
						} {
							for _, df := range PathForms(d) {
								if !slices.Contains(deny, "Read(/"+df+")") || !slices.Contains(deny, "Read(/"+df+"/**)") {
									t.Fatalf("missing Read deny for %s (form %q)", d, df)
								}
							}
						}
						for _, f := range PathForms(keyRefFile) {
							if !slices.Contains(deny, "Read(/"+f+")") {
								t.Fatalf("missing Read deny for key_ref file form %q", f)
							}
						}
					}
				})
			}
		}
	}
}
