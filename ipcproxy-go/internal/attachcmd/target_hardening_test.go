package attachcmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func buildTestMacProcArgs2(argc int32, execPath string, padNuls int, argv, env []string) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, argc)
	buf.WriteString(execPath)
	buf.WriteByte(0)
	for i := 0; i < padNuls; i++ {
		buf.WriteByte(0)
	}
	for _, a := range argv {
		buf.WriteString(a)
		buf.WriteByte(0)
	}
	for _, e := range env {
		buf.WriteString(e)
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func TestB1LinuxJSRuntimeSystemRootsAndSpoofedHomePrefix(t *testing.T) {
	env := newTargetTestEnv(t)

	// Verify exact fixed Linux system runtime roots (never user-home).
	wantRoots := []string{"/usr/bin", "/usr/local/bin", "/usr/lib", "/opt", "/snap"}
	gotRoots := targetLinuxRuntimeRoots()
	if len(gotRoots) != len(wantRoots) {
		t.Fatalf("targetLinuxRuntimeRoots() = %v, want %v", gotRoots, wantRoots)
	}
	for i := range wantRoots {
		if gotRoots[i] != wantRoots[i] {
			t.Fatalf("targetLinuxRuntimeRoots()[%d] = %q, want %q", i, gotRoots[i], wantRoots[i])
		}
	}

	// Spoofed home-dir prefix: ~/spoof/fakeprefix/bin/node with sibling lib/node_modules/@anthropic-ai/claude-code/cli.js
	spoofPrefix := filepath.Join(env.home, "spoof", "fakeprefix")
	spoofNode := writeFakeFile(t, filepath.Join(spoofPrefix, "bin", "node"), []byte("ELF"))
	spoofPkg := filepath.Join(spoofPrefix, "lib", "node_modules", "@anthropic-ai", "claude-code")
	spoofCLI := writeFakeFile(t, filepath.Join(spoofPkg, "cli.js"), []byte("console.log('spoof')\n"))
	writeFakeFile(t, filepath.Join(spoofPkg, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code"}`))

	if targetExeIsClaude(spoofNode, []string{"node", spoofCLI}) {
		t.Fatalf("spoofed home-dir runtime %q must be rejected under fixed system roots", spoofNode)
	}
}

func TestB1LinuxJSRuntimeForbiddenFlags(t *testing.T) {
	env := newTargetTestEnv(t)
	sysRoot := filepath.Join(env.home, "fake-sysroot")
	sysNode := writeFakeFile(t, filepath.Join(sysRoot, "bin", "node"), []byte("ELF"))
	targetLinuxRuntimeRootsFn = func() []string { return []string{filepath.Join(sysRoot, "bin")} }

	pkgDir := filepath.Join(sysRoot, "lib", "node_modules", "@anthropic-ai", "claude-code")
	validCLI := writeFakeFile(t, filepath.Join(pkgDir, "cli.js"), []byte("ok\n"))
	writeFakeFile(t, filepath.Join(pkgDir, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code"}`))

	if !targetExeIsClaude(sysNode, []string{"node", validCLI}) {
		t.Fatalf("baseline valid node + claude cli.js should pass")
	}

	forbiddenArgvs := [][]string{
		{"node", "-e", "evil()", validCLI},
		{"node", "-p", "1+1", validCLI},
		{"node", "-r", "/tmp/evil.js", validCLI},
		{"node", "-c", validCLI},
		{"node", "-i", validCLI},
		{"node", "-qe", "evil()", validCLI},
		{"node", "-ir", "/tmp/evil.js", validCLI},
		{"node", "-e=evil()", validCLI},
		{"node", "--eval", "evil()", validCLI},
		{"node", "--eval=evil()", validCLI},
		{"node", "--print", "1", validCLI},
		{"node", "--require", "/tmp/evil.js", validCLI},
		{"node", "--require=/tmp/evil.js", validCLI},
		{"node", "--import", "/tmp/evil.mjs", validCLI},
		{"node", "--loader", "/tmp/evil.mjs", validCLI},
		{"node", "--experimental-loader", "/tmp/evil.mjs", validCLI},
		{"node", "--preload", "/tmp/evil.js", validCLI},
		{"node", "--check", validCLI},
		{"node", "--interactive", validCLI},
		{"node", "--"},
		{"node", "", validCLI},
	}
	for _, argv := range forbiddenArgvs {
		if targetExeIsClaude(sysNode, argv) {
			t.Errorf("targetExeIsClaude must reject forbidden JS argv %v", argv)
		}
	}
}

func TestB1WinAndMacRefuseJSRuntimes(t *testing.T) {
	for _, osName := range []string{"windows", "darwin"} {
		t.Run(osName, func(t *testing.T) {
			env := newTargetTestEnv(t)
			sysRoot := filepath.Join(env.home, "fake-sysroot")
			runtimeName := "node"
			if osName == "windows" {
				runtimeName = "node.exe"
				targetIsWin = func() bool { return true }
			} else {
				targetIsMac = func() bool { return true }
			}
			sysNode := writeFakeFile(t, filepath.Join(sysRoot, "bin", runtimeName), []byte("BIN"))
			targetLinuxRuntimeRootsFn = func() []string { return []string{filepath.Join(sysRoot, "bin")} }
			pkgDir := filepath.Join(sysRoot, "lib", "node_modules", "@anthropic-ai", "claude-code")
			validCLI := writeFakeFile(t, filepath.Join(pkgDir, "cli.js"), []byte("ok\n"))
			writeFakeFile(t, filepath.Join(pkgDir, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code"}`))

			if targetExeIsClaude(sysNode, []string{runtimeName, validCLI}) {
				t.Fatalf("%s must refuse JS runtime targets", osName)
			}
		})
	}
}

func TestB1WindowsAuthenticodeX500RDNsAndSignature(t *testing.T) {
	const realAnthropicSubject = `CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US, SERIALNUMBER=4860621, OID.2.5.4.15=Private Organization, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`

	rdnCases := []struct {
		name    string
		subject string
		want    bool
	}{
		{"exact_real_subject", realAnthropicSubject, true},
		{"case_insensitive_keys_and_no_cn_l_s_pin", `o="Anthropic, PBC", c=US, serialnumber=4860621, oid.1.3.6.1.4.1.311.60.2.1.2=Delaware, oid.1.3.6.1.4.1.311.60.2.1.3=US`, true},
		{"different_cn_l_s_still_accepted", `CN="Claude Code", O="Anthropic, PBC", L=New York, S=NY, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, true},
		{"wrong_serialnumber", `CN="Anthropic, PBC", O="Anthropic, PBC", L=San Francisco, S=California, C=US, SERIALNUMBER=4860622, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"missing_serialnumber", `CN="Anthropic, PBC", O="Anthropic, PBC", C=US, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"wrong_jurisdiction_state", `CN="Anthropic, PBC", O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=California, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"wrong_jurisdiction_country", `CN="Anthropic, PBC", O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=GB`, false},
		{"wrong_c_gb", `CN="Anthropic, PBC", O="Anthropic, PBC", L=London, C=GB, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"duplicate_o_with_evil", `CN="Anthropic, PBC", O="Anthropic, PBC", O="Evil Corp", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"duplicate_o_both_anthropic", `O="Anthropic, PBC", O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"trailing_junk_after_closing_quote", `O="Anthropic, PBC"junk, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"unclosed_quote", `O="Anthropic, PBC, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"evil_signer_subject", `CN="Evil Signer", O="Evil Signer", L=San Francisco, S=California, C=US, SERIALNUMBER=9999999, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"o_only_missing_ev_rdns", `O="Anthropic, PBC"`, false},
		{"missing_eq_middle_token", `O="Anthropic, PBC", GARBAGE, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"missing_eq_standalone", `GARBAGE`, false},
		{"missing_eq_trailing_token", `O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US, TRAILING_NO_EQ`, false},
		{"empty_key_leading", `=foo, O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"empty_key_middle", `O="Anthropic, PBC", =bar, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`, false},
		{"empty_key_commas", `, =, `, false},
		{"empty_key_whitespace", `   =val`, false},
		{"empty", "", false},
	}
	for _, tc := range rdnCases {
		t.Run("rdn_"+tc.name, func(t *testing.T) {
			if got := winSubjectIsAnthropic(tc.subject); got != tc.want {
				t.Errorf("winSubjectIsAnthropic(%q) = %v, want %v", tc.subject, got, tc.want)
			}
		})
	}
	// Explicit parser-level fail-closed check for missing '=' and empty key tokens.
	for _, badSyntax := range []string{
		`O="Anthropic, PBC", GARBAGE, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`,
		`GARBAGE`,
		`O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US, TRAILING_NO_EQ`,
		`=foo, O="Anthropic, PBC", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`,
		`O="Anthropic, PBC", =bar, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`,
		`, =, `,
		`   =val`,
	} {
		if rdns, ok := parseX500RDNs(badSyntax); ok || len(rdns) != 0 {
			t.Errorf("parseX500RDNs(%q) = (%v, %v), want (nil, false)", badSyntax, rdns, ok)
		}
	}

	// Table/loop over all 5 pinned EV fields: dropping each one individually AND duplicating each one individually (10 cases, all rejected).
	evFields := []struct {
		key  string
		pair string
	}{
		{"O", `O="Anthropic, PBC"`},
		{"C", `C=US`},
		{"SERIALNUMBER", `SERIALNUMBER=4860621`},
		{"OID.1.3.6.1.4.1.311.60.2.1.2", `OID.1.3.6.1.4.1.311.60.2.1.2=Delaware`},
		{"OID.1.3.6.1.4.1.311.60.2.1.3", `OID.1.3.6.1.4.1.311.60.2.1.3=US`},
	}
	for i, f := range evFields {
		t.Run("ev_drop_"+f.key, func(t *testing.T) {
			var parts []string
			for j, other := range evFields {
				if j != i {
					parts = append(parts, other.pair)
				}
			}
			subj := strings.Join(parts, ", ")
			if winSubjectIsAnthropic(subj) {
				t.Errorf("dropping %s must be rejected: %q", f.key, subj)
			}
		})
		t.Run("ev_dup_"+f.key, func(t *testing.T) {
			parts := make([]string, 0, len(evFields)+1)
			for _, other := range evFields {
				parts = append(parts, other.pair)
			}
			parts = append(parts, f.pair)
			subj := strings.Join(parts, ", ")
			if winSubjectIsAnthropic(subj) {
				t.Errorf("duplicating %s must be rejected: %q", f.key, subj)
			}
		})
	}

	t.Run("verify_signature_command_and_status", func(t *testing.T) {
		if winAuthenticodeTimeout != 15*time.Second {
			t.Fatalf("winAuthenticodeTimeout = %v, want 15s", winAuthenticodeTimeout)
		}
		env := newTargetTestEnv(t)
		targetIsWin = func() bool { return true }
		t.Setenv("SystemRoot", `C:\Windows`)
		winExe := writeFakeFile(t, filepath.Join(env.home, ".local", "bin", "claude.exe"), []byte("MZ"))

		validSubjJSON := strings.ReplaceAll(realAnthropicSubject, `"`, `\"`)
		var gotName string
		var gotEnv []string
		var gotTimeout time.Duration
		sigCases := []struct {
			name string
			rc   int
			out  string
			err  error
			want bool
		}{
			{"valid_anthropic_ev", 0, `{"status":"Valid","subject":"` + validSubjJSON + `"}`, nil, true},
			{"status_not_signed", 0, `{"status":"NotSigned","subject":"` + validSubjJSON + `"}`, nil, false},
			{"status_hash_mismatch", 0, `{"status":"HashMismatch","subject":"` + validSubjJSON + `"}`, nil, false},
			{"status_unknown_error", 0, `{"status":"UnknownError","subject":"` + validSubjJSON + `"}`, nil, false},
			{"status_empty", 0, `{"status":"","subject":"` + validSubjJSON + `"}`, nil, false},
			{"duplicate_o_rdn", 0, `{"status":"Valid","subject":"O=\"Anthropic, PBC\", O=\"Evil Corp\", C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US"}`, nil, false},
			{"trailing_quote_junk", 0, `{"status":"Valid","subject":"O=\"Anthropic, PBC\"junk, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US"}`, nil, false},
			{"evil_signer", 0, `{"status":"Valid","subject":"CN=\"Evil Signer\", O=\"Evil Signer\", C=US"}`, nil, false},
			{"nonzero_rc", 1, `{"status":"Valid","subject":"` + validSubjJSON + `"}`, nil, false},
			{"context_deadline_exceeded", -1, "", context.DeadlineExceeded, false},
			{"exec_err", -1, "", errors.New("boom"), false},
			{"empty_json", 0, `{}`, nil, false},
			{"bad_json", 0, `not-json`, nil, false},
		}
		for _, tc := range sigCases {
			t.Run(tc.name, func(t *testing.T) {
				targetRunSigCmd = func(timeout time.Duration, extraEnv []string, name string, args ...string) (int, []byte, error) {
					gotTimeout = timeout
					gotName = name
					gotEnv = extraEnv
					return tc.rc, []byte(tc.out), tc.err
				}
				got := targetVerifySignature(winExe)
				if got != tc.want {
					t.Errorf("targetVerifySignature = %v, want %v", got, tc.want)
				}
				if gotTimeout != 15*time.Second {
					t.Errorf("signature timeout = %v, want 15s", gotTimeout)
				}
				wantPS := filepath.Join(`C:\Windows`, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
				if gotName != wantPS {
					t.Errorf("powershell path = %q, want %q", gotName, wantPS)
				}
				wantEnv := "A4SX_SIG_EXE=" + winExe
				if len(gotEnv) != 1 || gotEnv[0] != wantEnv {
					t.Errorf("extraEnv = %v, want [%q]", gotEnv, wantEnv)
				}
			})
		}
	})
}

func TestB1MacOSCodesignTeamIDPin(t *testing.T) {
	// Pin exact verified Apple Developer Team ID Q6L2SF6YDW and Claude Code identifier com.anthropic.claude-code,
	// rejecting old/wrong Q6L2SF6Y3L and any other Anthropic-signed binary (e.g. Claude Desktop Electron).
	if !strings.Contains(targetMacCodesignReq, `identifier "com.anthropic.claude-code" and `) {
		t.Fatalf("targetMacCodesignReq must pin identifier com.anthropic.claude-code: %q", targetMacCodesignReq)
	}
	if !strings.Contains(targetMacCodesignReq, `certificate leaf[subject.OU] = "Q6L2SF6YDW"`) {
		t.Fatalf("targetMacCodesignReq must pin Q6L2SF6YDW: %q", targetMacCodesignReq)
	}
	if strings.Contains(targetMacCodesignReq, "Q6L2SF6Y3L") {
		t.Fatalf("targetMacCodesignReq must NOT contain Q6L2SF6Y3L: %q", targetMacCodesignReq)
	}
	const wantReq = `identifier "com.anthropic.claude-code" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW"`
	if targetMacCodesignReq != wantReq {
		t.Fatalf("targetMacCodesignReq = %q, want %q", targetMacCodesignReq, wantReq)
	}

	env := newTargetTestEnv(t)
	targetIsMac = func() bool { return true }
	macExe := writeFakeFile(t, filepath.Join(env.home, ".local", "bin", "claude"), []byte("MACHO"))

	var gotName string
	var gotArgs []string
	targetRunSigCmd = func(timeout time.Duration, extraEnv []string, name string, args ...string) (int, []byte, error) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		// Simulate codesign verifying the pinned Team ID requirement.
		for _, a := range args {
			if a == "-R="+wantReq {
				return 0, nil, nil
			}
		}
		return 1, nil, nil
	}
	if !targetExeIsClaude(macExe, []string{"claude"}) {
		t.Fatalf("signed macOS native claude with pinned Q6L2SF6YDW must succeed")
	}
	if gotName != "/usr/bin/codesign" {
		t.Fatalf("codesign exe = %q, want /usr/bin/codesign", gotName)
	}
	wantExe := macExe
	if resolved, err := filepath.EvalSymlinks(macExe); err == nil {
		wantExe = resolved
	}
	wantArgs := []string{"--verify", "--strict", "-R=" + wantReq, "--", wantExe}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("codesign args = %v, want %v", gotArgs, wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("codesign args[%d] = %q, want %q", i, gotArgs[i], wantArgs[i])
		}
	}

	// Simulate binary signed by wrong Team ID (e.g. Q6L2SF6Y3L): codesign exits non-zero -> refused.
	targetRunSigCmd = func(timeout time.Duration, extraEnv []string, name string, args ...string) (int, []byte, error) {
		return 1, []byte("test-requirement: code failed to satisfy specified code requirement(s)"), nil
	}
	if targetExeIsClaude(macExe, []string{"claude"}) {
		t.Fatalf("macOS binary failing Q6L2SF6YDW codesign requirement (e.g. Q6L2SF6Y3L) must be rejected")
	}

	// Exec error -> fail closed.
	targetRunSigCmd = func(timeout time.Duration, extraEnv []string, name string, args ...string) (int, []byte, error) {
		return -1, nil, errors.New("codesign not found")
	}
	if targetExeIsClaude(macExe, []string{"claude"}) {
		t.Fatalf("codesign exec error must fail closed")
	}
}

func TestStateHomeMatchesMacOSKernProcArgs2(t *testing.T) {
	t.Run("argv_before_env_survivor_killer", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }
		otherState := filepath.Join(env.home, "other-state")

		// Attacker puts matching HOME and XDG_STATE_HOME in argv, while real envp has a different XDG_STATE_HOME.
		// Parser MUST skip argv (argc=3) and read ONLY envp -> mismatch -> false.
		rawSpoof := buildTestMacProcArgs2(
			3,
			"/usr/local/bin/claude",
			2,
			[]string{"claude", "HOME=" + env.home, "XDG_STATE_HOME=" + env.home},
			[]string{"HOME=" + env.home, "XDG_STATE_HOME=" + otherState},
		)
		targetMacProcArgs = func(pid int) ([]byte, error) { return rawSpoof, nil }
		if targetStateHomeMatches(testTargetPID, "Mon Dec 20 00:00:00 2026") {
			t.Fatalf("macOS state-root check must ignore argv and fail closed on mismatched envp")
		}

		// Inverse: argv has mismatched XDG_STATE_HOME, real envp matches caller -> true.
		rawMatch := buildTestMacProcArgs2(
			2,
			"/usr/local/bin/claude",
			1,
			[]string{"claude", "XDG_STATE_HOME=" + otherState},
			[]string{"HOME=" + env.home, "XDG_STATE_HOME=" + env.home},
		)
		targetMacProcArgs = func(pid int) ([]byte, error) { return rawMatch, nil }
		if !targetStateHomeMatches(testTargetPID, "Mon Dec 20 00:00:00 2026") {
			t.Fatalf("macOS state-root check should succeed when envp XDG_STATE_HOME matches caller")
		}
	})

	t.Run("requires_home_in_envp", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }
		// HOME present in argv only, absent in envp -> must return false.
		rawNoHome := buildTestMacProcArgs2(
			2,
			"/usr/local/bin/claude",
			1,
			[]string{"claude", "HOME=" + env.home},
			[]string{"XDG_STATE_HOME=" + env.home},
		)
		targetMacProcArgs = func(pid int) ([]byte, error) { return rawNoHome, nil }
		if targetStateHomeMatches(testTargetPID, "Mon Dec 20 00:00:00 2026") {
			t.Fatalf("macOS state-root check must fail closed when HOME is absent from envp")
		}
	})

	t.Run("a4sx_state_dir_and_default_home_local_state", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }
		otherState := filepath.Join(env.home, "other-state")

		// A4SX_STATE_DIR overrides XDG_STATE_HOME.
		rawOverride := buildTestMacProcArgs2(
			1, "/usr/local/bin/claude", 1,
			[]string{"claude"},
			[]string{"HOME=" + env.home, "XDG_STATE_HOME=" + otherState, "A4SX_STATE_DIR=" + env.home},
		)
		targetMacProcArgs = func(pid int) ([]byte, error) { return rawOverride, nil }
		if !targetStateHomeMatches(testTargetPID, "Mon Dec 20 00:00:00 2026") {
			t.Fatalf("A4SX_STATE_DIR matching caller should succeed")
		}

		// Default ~/.local/state when neither A4SX_STATE_DIR nor XDG_STATE_HOME is set.
		defaultState := filepath.Join(env.home, ".local", "state")
		t.Setenv("XDG_STATE_HOME", defaultState)
		rawDefault := buildTestMacProcArgs2(
			1, "/usr/local/bin/claude", 1,
			[]string{"claude"},
			[]string{"HOME=" + env.home},
		)
		targetMacProcArgs = func(pid int) ([]byte, error) { return rawDefault, nil }
		if !targetStateHomeMatches(testTargetPID, "Mon Dec 20 00:00:00 2026") {
			t.Fatalf("default $HOME/.local/state matching caller should succeed")
		}
	})

	t.Run("unreadable_or_malformed_fails_closed", func(t *testing.T) {
		_ = newTargetTestEnv(t)
		targetIsMac = func() bool { return true }

		targetMacProcArgs = func(pid int) ([]byte, error) { return nil, errors.New("EPERM") }
		if targetStateHomeMatches(testTargetPID, "Mon Dec 20 00:00:00 2026") {
			t.Fatalf("unreadable kern.procargs2 must fail closed")
		}

		for _, bad := range [][]byte{
			nil,
			{1, 0, 0},
			{0xff, 0xff, 0xff, 0xff, '/', 'a', 0}, // negative argc
			{5, 0, 0, 0, '/', 'a', 0, 'x', 0},     // truncated argv
		} {
			if got := parseMacProcArgsEnv(bad); got != nil {
				t.Errorf("parseMacProcArgsEnv(%x) = %v, want nil", bad, got)
			}
		}
	})
}

func TestStateHomeMatchesWindowsPluginRegVsDay0(t *testing.T) {
	t.Run("unreadable_peb_rejects_missing_and_day0_accepts_plugin_hooks", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsWin = func() bool { return true }
		targetWinEnvironFn = func(int) map[string]string { return nil }

		// No registration -> fail closed.
		if targetStateHomeMatches(testTargetPID, testWinFiletime) {
			t.Fatalf("Windows with no registration must fail closed")
		}

		// Poller day0 registration -> MUST fail closed (never counts as plugin hook registration).
		h := &ccattach.Host{Pid: testTargetPID, Start: testWinFiletime}
		if err := ccattach.RegisterWithConfig(h, testTargetSID, "day0", env.targetCwd, env.targetCfg); err != nil {
			t.Fatal(err)
		}
		if targetStateHomeMatches(testTargetPID, testWinFiletime) {
			t.Fatalf("Windows must NOT accept day0 poller registration as state-root proof")
		}

		// Plugin hook registration -> accepted for exact (pid, procStart) only.
		if err := ccattach.RegisterWithConfig(h, testTargetSID, "startup", env.targetCwd, env.targetCfg); err != nil {
			t.Fatal(err)
		}
		if !targetStateHomeMatches(testTargetPID, testWinFiletime) {
			t.Fatalf("Windows must accept verified plugin hook registration")
		}
		if targetStateHomeMatches(testTargetPID, "999999999999999999") {
			t.Fatalf("Windows must reject mismatched proc_start")
		}
	})

	t.Run("readable_peb_env_matching_and_mismatch", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsWin = func() bool { return true }

		targetWinEnvironFn = func(int) map[string]string {
			return map[string]string{"LOCALAPPDATA": env.home}
		}
		if !targetStateHomeMatches(testTargetPID, testWinFiletime) {
			t.Fatalf("matching Windows LOCALAPPDATA should succeed")
		}

		targetWinEnvironFn = func(int) map[string]string {
			return map[string]string{"LOCALAPPDATA": filepath.Join(env.home, "other-localappdata")}
		}
		if targetStateHomeMatches(testTargetPID, testWinFiletime) {
			t.Fatalf("mismatched Windows LOCALAPPDATA must fail closed")
		}
	})
}

func TestCellAttachHelpIncludesStampedTargetTexts(t *testing.T) {
	for _, flag := range []string{"-h", "--help"} {
		t.Run(flag, func(t *testing.T) {
			var out, errb bytes.Buffer
			rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{flag})
			if err != nil || rc != 0 || errb.Len() != 0 {
				t.Fatalf("Cmd(%q) rc=%d err=%v stderr=%q", flag, rc, err, errb.String())
			}
			got := out.String()
			for _, want := range []string{
				"--target-pid PID",
				textTargetHelpPID,
				"--target-session SID",
				textTargetHelpSession,
			} {
				if !strings.Contains(got, want) {
					t.Errorf("help output missing %q:\n%s", want, got)
				}
			}
		})
	}
}

func TestTargetBindWritesPendingCtx(t *testing.T) {
	env := newTargetTestEnv(t)
	env.claimReply = map[string]any{
		"status":      "approved",
		"token":       "ge_read_" + strings.Repeat("k", 40),
		"token_type":  "library",
		"scopes":      []string{"mesh:join"},
		"mesh_id":     testMeshID,
		"instance_id": testTargetIID,
		"cell_name":   "ctx-cell",
		"cells":       []string{testTargetIID},
		"meshes":      []string{testMeshID},
		"landing":     map[string]any{"standalone": false, "mesh_id": testMeshID, "mesh_name": "ctx-mesh"},
		"token_id":    "tid-1",
	}
	rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
	if rc != 0 || doc["state"] != "approve_in_browser" {
		t.Fatalf("rc=%d doc=%v", rc, doc)
	}
	var errb bytes.Buffer
	prc := pollMainFrom(cli.Streams{Out: io.Discard, Err: &errb}, bytes.NewReader(env.spawned[0]))
	if prc != 0 {
		t.Fatalf("pollMainFrom rc=%d stderr=%q", prc, errb.String())
	}
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	ctxPath := filepath.Join(d, "modes", testTargetSID+".pending_ctx")
	raw, err := os.ReadFile(ctxPath)
	if err != nil {
		t.Fatalf("expected .pending_ctx at %q: %v", ctxPath, err)
	}
	want := cli.Format(ccplugin.TextHContext, "cell", "ctx-cell", "mesh", "ctx-mesh") + "\n"
	if string(raw) != want {
		t.Fatalf(".pending_ctx = %q, want %q", string(raw), want)
	}
}

func TestHelperSigCmdGrandchild(t *testing.T) {
	mode := os.Getenv("A4SX_TEST_SIGCMD_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "grandchild":
		time.Sleep(15 * time.Second)
		os.Exit(0)
	case "parent":
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		gc := exec.Command(exe, "-test.run=^TestHelperSigCmdGrandchild$")
		gc.Env = append(os.Environ(), "A4SX_TEST_SIGCMD_HELPER=grandchild")
		gc.Stdout = os.Stdout
		gc.Stderr = os.Stderr
		if err := gc.Start(); err != nil {
			os.Exit(3)
		}
		if pidFile := os.Getenv("A4SX_TEST_SIGCMD_PIDFILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(gc.Process.Pid)), 0o600)
		}
		time.Sleep(15 * time.Second)
		os.Exit(0)
	}
}

func TestRunSigCmdWaitDelayBoundsInheritedPipeGrandchild(t *testing.T) {
	if sigCmdWaitDelay <= 0 || sigCmdWaitDelay > 5*time.Second {
		t.Fatalf("default sigCmdWaitDelay = %v, want bounded (0, 5s]", sigCmdWaitDelay)
	}
	origDelay := sigCmdWaitDelay
	sigCmdWaitDelay = 200 * time.Millisecond
	t.Cleanup(func() { sigCmdWaitDelay = origDelay })

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	t.Cleanup(func() {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
			}
		}
	})

	start := time.Now()
	rc, _, err := runSigCmd(
		300*time.Millisecond,
		[]string{"A4SX_TEST_SIGCMD_HELPER=parent", "A4SX_TEST_SIGCMD_PIDFILE=" + pidFile},
		exe, "-test.run=^TestHelperSigCmdGrandchild$",
	)
	elapsed := time.Since(start)
	if err == nil || rc == 0 {
		t.Fatalf("expected non-nil error and non-zero rc on timeout+grandchild, got rc=%d err=%v", rc, err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("runSigCmd hung waiting for inherited-pipe grandchild: elapsed=%v", elapsed)
	}
}

func TestMacOSVersionNamedAndNativeRootsAndSigGate(t *testing.T) {
	t.Run("mac_native_roots_include_caskroom_and_desktop", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }
		roots := targetNativeRoots()
		has := map[string]bool{}
		for _, r := range roots {
			has[r] = true
		}
		for _, want := range []string{
			"/opt/homebrew/Caskroom/claude-code",
			"/usr/local/Caskroom/claude-code",
			filepath.Join(env.home, "Library", "Application Support", "Claude", "claude-code"),
			filepath.Join(env.home, "Library", "Application Support", "Claude", "claude-code-fixed"),
			filepath.Join(env.home, ".local", "share", "claude"),
		} {
			if !has[want] {
				t.Errorf("targetNativeRoots() missing %q (got %v)", want, roots)
			}
		}
		for _, disallowed := range []string{
			"/Applications/" + "Claude" + ".app",
			filepath.Join(env.home, "Applications", "Claude"+".app"),
		} {
			if has[disallowed] {
				t.Errorf("targetNativeRoots() must not include Claude Desktop bundle %q", disallowed)
			}
		}
	})

	t.Run("version_named_binary_sig_and_root_gated", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }

		verExe := writeFakeFile(t, filepath.Join(env.home, ".local", "share", "claude", "versions", "2.1.114"), []byte("MACHO"))
		verPre := writeFakeFile(t, filepath.Join(env.home, ".local", "share", "claude", "versions", "2.1.114-beta.1"), []byte("MACHO"))
		outsideVer := writeFakeFile(t, filepath.Join(env.home, "tmp", "2.1.114"), []byte("MACHO"))
		nestedVer := writeFakeFile(t, filepath.Join(env.home, ".local", "share", "claude", "versions", "sub", "2.1.114"), []byte("MACHO"))
		badName := writeFakeFile(t, filepath.Join(env.home, ".local", "share", "claude", "versions", "evil"), []byte("MACHO"))

		sigPass := true
		sigCalls := 0
		targetRunSigCmd = func(timeout time.Duration, extraEnv []string, name string, args ...string) (int, []byte, error) {
			sigCalls++
			if sigPass {
				return 0, nil, nil
			}
			return 1, []byte("code failed to satisfy specified code requirement(s)"), nil
		}

		if !targetExeIsClaude(verExe, []string{"claude"}) {
			t.Fatalf("signed ~/.local/share/claude/versions/2.1.114 must pass")
		}
		if sigCalls == 0 {
			t.Fatalf("version-named binary must invoke codesign verification")
		}
		if !targetExeIsClaude(verPre, []string{"claude"}) {
			t.Fatalf("signed prerelease ~/.local/share/claude/versions/2.1.114-beta.1 must pass")
		}

		// Unsigned / wrong Team ID -> fail closed.
		sigPass = false
		if targetExeIsClaude(verExe, []string{"claude"}) {
			t.Fatalf("unsigned ~/.local/share/claude/versions/2.1.114 must fail closed")
		}

		// Outside root / nested / non-semver -> fail closed even when sigPass=true.
		sigPass = true
		for _, bad := range []string{outsideVer, nestedVer, badName} {
			if targetExeIsClaude(bad, []string{"claude"}) {
				t.Errorf("unexpectedly accepted %q", bad)
			}
		}

		// Non-world-writable check on POSIX.
		if runtime.GOOS != "windows" {
			if err := os.Chmod(verExe, 0o777); err != nil {
				t.Fatal(err)
			}
			if targetExeIsClaude(verExe, []string{"claude"}) {
				t.Fatalf("world-writable version-named binary must fail closed")
			}
		}
	})

	t.Run("desktop_and_caskroom_roots_sig_gated", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }

		desktopExe := writeFakeFile(t, filepath.Join(env.home, "Library", "Application Support", "Claude", "claude-code", "2.1.114", "claude"), []byte("MACHO"))
		desktopFixedExe := writeFakeFile(t, filepath.Join(env.home, "Library", "Application Support", "Claude", "claude-code-fixed", "a", "claude"+".app", "Contents", "MacOS", "claude"), []byte("MACHO"))
		fakeHBRoot := filepath.Join(env.home, "fake-opt", "homebrew", "Caskroom", "claude-code")
		caskExe := writeFakeFile(t, filepath.Join(fakeHBRoot, "2.1.114", "claude"), []byte("MACHO"))

		origRoots := targetNativeRootsFn
		targetNativeRootsFn = func() []string {
			return append(origRoots(), fakeHBRoot)
		}

		sigPass := true
		targetRunSigCmd = func(timeout time.Duration, extraEnv []string, name string, args ...string) (int, []byte, error) {
			if sigPass {
				return 0, nil, nil
			}
			return 1, nil, nil
		}

		for _, exe := range []string{desktopExe, desktopFixedExe, caskExe} {
			if !targetExeIsClaude(exe, []string{"claude"}) {
				t.Errorf("signed macOS binary %q must pass", exe)
			}
		}
		// Explicitly refuse signed Claude Desktop Electron app binaries (both "Claude" and lowercase "claude"),
		// both under system /Applications and under ~/Applications.
		for _, binName := range []string{"Claude", "claude"} {
			sysAppExe := "/Applications/" + "Claude" + ".app/Contents/MacOS/" + binName
			if targetExeIsClaude(sysAppExe, []string{binName}) {
				t.Errorf("signed system Claude Desktop app binary %q must be refused", sysAppExe)
			}
			appExe := writeFakeFile(t, filepath.Join(env.home, "Applications", "Claude"+".app", "Contents", "MacOS", binName), []byte("MACHO"))
			if targetExeIsClaude(appExe, []string{binName}) {
				t.Errorf("signed Claude Desktop app binary %q must be refused", appExe)
			}
			_ = os.Remove(appExe)
		}
		sigPass = false
		for _, exe := range []string{desktopExe, desktopFixedExe, caskExe} {
			if targetExeIsClaude(exe, []string{"claude"}) {
				t.Errorf("unsigned macOS binary %q must fail closed", exe)
			}
		}
	})
}

func TestMacOSResolveTargetConfigFromEnvironAndStartedAt(t *testing.T) {
	const lstart = "Mon Dec 21 12:55:34 2026"
	baseMs := time.Date(2026, 12, 21, 12, 55, 34, 0, time.UTC).Unix() * 1000

	t.Run("custom_config_from_mac_environ_and_startedAt_end_to_end", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }
		targetVerifySig = func(string) bool { return true }

		customCfg := filepath.Join(env.home, "claude-desktop-cfg")
		verExe := writeFakeFile(t, filepath.Join(env.home, ".local", "share", "claude", "versions", "2.1.114"), []byte("MACHO"))
		writeSessionRec(t, customCfg, testTargetPID, map[string]any{
			"pid":       testTargetPID,
			"sessionId": testTargetSID,
			"cwd":       env.targetCwd,
			"startedAt": baseMs + 1200, // 1.2s after lstart; no procStart/procStartFt
		})
		env.procs[testTargetPID] = &cli.ProcFacts{
			Argv:  []string{"claude"},
			PPid:  1,
			Start: lstart,
			Mine:  true,
		}
		env.exes[testTargetPID] = verExe
		targetMacProcArgs = func(pid int) ([]byte, error) {
			return buildTestMacProcArgs2(
				1, verExe, 1,
				[]string{"claude"},
				[]string{
					"HOME=" + env.home,
					"XDG_STATE_HOME=" + env.home,
					"CLAUDE_CONFIG_DIR=" + customCfg,
				},
			), nil
		}

		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 0 || doc["state"] != "approve_in_browser" {
			t.Fatalf("rc=%d doc=%v", rc, doc)
		}
	})

	t.Run("startedAt_outside_skew_refused", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }
		targetVerifySig = func(string) bool { return true }

		customCfg := filepath.Join(env.home, "claude-desktop-cfg")
		verExe := writeFakeFile(t, filepath.Join(env.home, ".local", "share", "claude", "versions", "2.1.114"), []byte("MACHO"))
		writeSessionRec(t, customCfg, testTargetPID, map[string]any{
			"pid":       testTargetPID,
			"sessionId": testTargetSID,
			"cwd":       env.targetCwd,
			"startedAt": baseMs + 10_000, // 10s skew -> recycled PID
		})
		env.procs[testTargetPID] = &cli.ProcFacts{Argv: []string{"claude"}, PPid: 1, Start: lstart, Mine: true}
		env.exes[testTargetPID] = verExe
		targetMacProcArgs = func(pid int) ([]byte, error) {
			return buildTestMacProcArgs2(
				1, verExe, 1,
				[]string{"claude"},
				[]string{"HOME=" + env.home, "XDG_STATE_HOME=" + env.home, "CLAUDE_CONFIG_DIR=" + customCfg},
			), nil
		}

		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		want := cli.Format(textTargetNotLive, "pid", strconv.Itoa(testTargetPID))
		if rc != 1 || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), want)
		}
	})

	t.Run("unsafe_relative_config_dir_in_mac_environ_ignored", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsMac = func() bool { return true }
		targetMacProcArgs = func(pid int) ([]byte, error) {
			return buildTestMacProcArgs2(
				1, "/usr/local/bin/claude", 1,
				[]string{"claude"},
				[]string{"HOME=" + env.home, "CLAUDE_CONFIG_DIR=relative/path"},
			), nil
		}
		cfg, rec, errKind := resolveTargetConfigAndRecord(testTargetPID, lstart, "")
		if cfg != "" || rec != nil || errKind != "no_config" {
			t.Fatalf("got (%q, %v, %q), want (\"\", nil, \"no_config\")", cfg, rec, errKind)
		}
	})
}
