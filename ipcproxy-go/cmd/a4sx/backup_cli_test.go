package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func stubBackupEnv(t *testing.T, running []cli.RunningCell) string {
	t.Helper()
	home := isolateMain(t)
	oldRunning := runningCellsFunc
	oldInput := backupInput
	oldInteractive := backupInteractive
	t.Cleanup(func() {
		runningCellsFunc = oldRunning
		backupInput = oldInput
		backupInteractive = oldInteractive
	})
	runningCellsFunc = func() []cli.RunningCell { return running }
	backupInput = strings.NewReader("")
	backupInteractive = func() bool { return false }
	return home
}

func TestBackupBackupsRestoreChatRoundTrip(t *testing.T) {
	t.Setenv(chatBackupEnv, "1")
	home := stubBackupEnv(t, nil)
	chatDir := filepath.Join(home, ".claude", "projects", "demo")
	if err := os.MkdirAll(chatDir, 0o700); err != nil {
		t.Fatal(err)
	}
	chatFile := filepath.Join(chatDir, "chat-01.jsonl")
	wantContent := "{\"role\":\"user\",\"text\":\"hello from roundtrip\"}\n"
	if err := os.WriteFile(chatFile, []byte(wantContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. a4sx backup <file> --name "My Chat"
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"backup", chatFile, "--name", "My Chat"})
	if rc != 0 {
		t.Fatalf("backup failed: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), backup.TextPrivacySaved) {
		t.Errorf("backup output missing privacy line: %q", out.String())
	}
	if !strings.Contains(out.String(), "Claude Code") {
		t.Errorf("backup output should detect Claude Code: %q", out.String())
	}

	// 2. a4sx backups --json
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"backups", "--json"})
	if rc != 0 {
		t.Fatalf("backups --json failed: rc=%d err=%q", rc, errb.String())
	}
	var listed struct {
		Count   int              `json:"count"`
		Backups []backup.Summary `json:"backups"`
	}
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil {
		t.Fatalf("unmarshal backups: %v\n%s", err, out.String())
	}
	if listed.Count != 1 || len(listed.Backups) != 1 {
		t.Fatalf("expected 1 backup, got %d", listed.Count)
	}
	b := listed.Backups[0]
	if b.Name != "My Chat" || b.ProgramLabel != "Claude Code" || b.Computer == "" || b.SizeBytes == 0 {
		t.Errorf("unexpected summary: %+v", b)
	}

	// 3. a4sx restore <id> --plain --dest <dir>
	dest := filepath.Join(home, "restored-chat")
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"restore", b.ID, "--plain", "--dest", dest})
	if rc != 0 {
		t.Fatalf("restore failed: rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), backup.TextRestoredPlain) {
		t.Errorf("restore missing plain notice: %q", out.String())
	}
	gotBytes, err := os.ReadFile(filepath.Join(dest, "restored-1-chat-01.jsonl"))
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if string(gotBytes) != wantContent {
		t.Errorf("restored content=%q, want %q", string(gotBytes), wantContent)
	}
}

func TestBackupPlantedKeysTokensSigninsInvitesStripped(t *testing.T) {
	t.Setenv(chatBackupEnv, "1")
	home := stubBackupEnv(t, nil)

	plantedSecrets := []string{
		"sk-ant-api03-PLANTEDSECRETKEY1234567890",
		"a4sx_mcc_PLANTEDCELLTOKEN987654321",
		"a4sx_minv_PLANTEDINVITE999888777",
		"ge_sess_PLANTEDSESSIONTOKEN555444",
		"Bearer PLANTEDBEARERTOKENXYZ123",
		"a4sx_invite_PLANTEDCODEABC123",
		"ghp_PLANTEDGITHUBTOKEN12345678901234",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.PLANTEDJWTSIG999999",
		"PLANTEDPASSWORDVALUE999",
		"PLANTEDPRIVATEKEYLINE",
	}

	chatFile := filepath.Join(home, "planted.jsonl")
	raw := strings.Join([]string{
		`{"role":"user","text":"hello keep this line"}`,
		`{"api":"` + plantedSecrets[0] + `"}`,
		`{"cell":"` + plantedSecrets[1] + `","inv":"` + plantedSecrets[2] + `"}`,
		`{"sess":"` + plantedSecrets[3] + `","auth":"` + plantedSecrets[4] + `"}`,
		`{"code":"` + plantedSecrets[5] + `","gh":"` + plantedSecrets[6] + `"}`,
		`{"jwt":"` + plantedSecrets[7] + `"}`,
		`password=` + plantedSecrets[8],
		"-----BEGIN RSA PRIVATE KEY-----\n" + plantedSecrets[9] + "\n-----END RSA PRIVATE KEY-----",
	}, "\n") + "\n"
	if err := os.WriteFile(chatFile, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// Backup both to private store and to an explicit file.
	toFile := filepath.Join(home, "export.a4sx-backup.json")
	var out1, err1, out2, err2 bytes.Buffer
	if rc := run(cli.Streams{Out: &out1, Err: &err1}, []string{"backup", chatFile, "--name", "Planted"}); rc != 0 {
		t.Fatalf("backup store failed: rc=%d err=%q", rc, err1.String())
	}
	if rc := run(cli.Streams{Out: &out2, Err: &err2}, []string{"backup", chatFile, "--to-file", toFile}); rc != 0 {
		t.Fatalf("backup to-file failed: rc=%d err=%q", rc, err2.String())
	}
	if !strings.Contains(out2.String(), backup.TextPrivacyToFile) {
		t.Errorf("to-file output missing honest privacy line: %q", out2.String())
	}

	// Restore from file.
	dest := filepath.Join(home, "restored-planted")
	var out3, err3 bytes.Buffer
	if rc := run(cli.Streams{Out: &out3, Err: &err3}, []string{"restore", toFile, "--plain", "--dest", dest}); rc != 0 {
		t.Fatalf("restore failed: rc=%d err=%q", rc, err3.String())
	}

	// Collect all stored snapshot bytes, exported file bytes, restored file bytes, and all CLI output/logs.
	items, err := backup.List(backup.StoreDir(cli.StateA4sx()), "")
	if err != nil || len(items) != 1 {
		t.Fatalf("expected 1 stored backup, got %d (%v)", len(items), err)
	}
	storeBytes, err := os.ReadFile(items[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	exportBytes, err := os.ReadFile(toFile)
	if err != nil {
		t.Fatal(err)
	}
	restoredBytes, err := os.ReadFile(filepath.Join(dest, "restored-1-planted.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	allLogs := out1.String() + err1.String() + out2.String() + err2.String() + out3.String() + err3.String()

	for _, secret := range plantedSecrets {
		for label, blob := range map[string]string{
			"store":    string(storeBytes),
			"to-file":  string(exportBytes),
			"restored": string(restoredBytes),
			"logs":     allLogs,
		} {
			if strings.Contains(blob, secret) {
				t.Errorf("LEAK: planted secret %q appeared in %s", secret, label)
			}
		}
	}
	if !strings.Contains(string(restoredBytes), "hello keep this line") {
		t.Errorf("non-secret conversation content was lost: %q", string(restoredBytes))
	}

	// Also prove refusing a direct .key file backup.
	keyFile := filepath.Join(home, "cell01.key")
	if err := os.WriteFile(keyFile, []byte("a4sx_mcc_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	var kOut, kErr bytes.Buffer
	if rc := run(cli.Streams{Out: &kOut, Err: &kErr}, []string{"backup", keyFile}); rc == 0 {
		t.Fatalf("expected backup of .key file to fail, got rc=0 out=%q", kOut.String())
	}
}

func TestRestoreRefusesOverwriteWithoutPromptAndAllowsWithConfirmOrYes(t *testing.T) {
	t.Setenv(chatBackupEnv, "1")
	home := stubBackupEnv(t, nil)
	chatFile := filepath.Join(home, "notes.jsonl")
	if err := os.WriteFile(chatFile, []byte("new-version\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	toFile := filepath.Join(home, "snap.json")
	var out, errb bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"backup", chatFile, "--to-file", toFile}); rc != 0 {
		t.Fatalf("backup failed: %d %s", rc, errb.String())
	}

	dest := filepath.Join(home, "target")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dest, "restored-1-notes.jsonl")
	if err := os.WriteFile(existing, []byte("keep-original\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Non-interactive without --yes: must refuse and keep original untouched.
	out.Reset()
	errb.Reset()
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"restore", toFile, "--plain", "--dest", dest})
	if rc == 0 {
		t.Fatalf("expected restore without --yes to refuse overwrite")
	}
	if !strings.Contains(errb.String(), "Nothing was overwritten.") {
		t.Errorf("expected clear refusal message, got %q", errb.String())
	}
	got, _ := os.ReadFile(existing)
	if string(got) != "keep-original\n" {
		t.Fatalf("file was modified despite refusal: %q", string(got))
	}

	// 2. Interactive "n": still refuses.
	backupInteractive = func() bool { return true }
	backupInput = strings.NewReader("n\n")
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"restore", toFile, "--plain", "--dest", dest})
	if rc == 0 {
		t.Fatalf("expected interactive 'n' to refuse overwrite")
	}
	got, _ = os.ReadFile(existing)
	if string(got) != "keep-original\n" {
		t.Fatalf("file was modified after 'n': %q", string(got))
	}

	// 3. Interactive "y": overwrites.
	backupInput = strings.NewReader("y\n")
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"restore", toFile, "--plain", "--dest", dest})
	if rc != 0 {
		t.Fatalf("expected interactive 'y' to succeed: rc=%d err=%q", rc, errb.String())
	}
	got, _ = os.ReadFile(existing)
	if string(got) != "new-version\n" {
		t.Fatalf("expected overwritten content, got %q", string(got))
	}

	// 4. --yes bypasses prompt cleanly.
	if err := os.WriteFile(existing, []byte("keep-again\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupInteractive = func() bool { return false }
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"restore", toFile, "--plain", "--dest", dest, "--yes"})
	if rc != 0 {
		t.Fatalf("expected --yes to succeed: rc=%d err=%q", rc, errb.String())
	}
	got, _ = os.ReadFile(existing)
	if string(got) != "new-version\n" {
		t.Fatalf("expected --yes to overwrite, got %q", string(got))
	}
}

func TestRestoreRefusesRunningCellWithoutTouchingAnything(t *testing.T) {
	t.Setenv(chatBackupEnv, "1")
	home := stubBackupEnv(t, []cli.RunningCell{{Name: "builder01"}})

	// Create a cell snapshot file directly to test running-cell refusal.
	toFile := filepath.Join(home, "cell-snap.json")
	_, err := backup.Create(backup.CreateOptions{
		ToFile: toFile,
		Kind:   "cell",
		Name:   "builder01",
		Cell: &backup.CellInput{
			Name:            "builder01",
			MeshName:        "team-mesh",
			Program:         "claude-code",
			Wake:            "on",
			SlowDownReplies: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(home, "should-not-exist")
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"restore", toFile, "--as-cell", "--dest", dest, "--yes"})
	if rc == 0 {
		t.Fatalf("expected restore of running cell to fail")
	}
	if !strings.Contains(errb.String(), backup.TextRunningRefused) {
		t.Errorf("missing running-cell refusal message: %q", errb.String())
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Errorf("destination dir should not have been created when refused")
	}
}

func TestBackupsSearchAndCrossOSPathSafety(t *testing.T) {
	t.Setenv(chatBackupEnv, "1")
	home := stubBackupEnv(t, nil)

	f1 := filepath.Join(home, "codex-chat.jsonl")
	f2 := filepath.Join(home, "grok-chat.jsonl")
	_ = os.WriteFile(f1, []byte("codex turn\n"), 0o600)
	_ = os.WriteFile(f2, []byte("grok turn\n"), 0o600)

	var out, errb bytes.Buffer
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"backup", f1, "--name", "Alpha", "--program", "codex"}); rc != 0 {
		t.Fatalf("backup 1 failed: %s", errb.String())
	}
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"backup", f2, "--name", "Beta", "--program", "grok"}); rc != 0 {
		t.Fatalf("backup 2 failed: %s", errb.String())
	}

	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"backups", "--search", "codex"}); rc != 0 {
		t.Fatalf("backups --search failed: %s", errb.String())
	}
	if !strings.Contains(out.String(), "Alpha") || strings.Contains(out.String(), "Beta") {
		t.Errorf("unexpected search output:\n%s", out.String())
	}

	// Cross-OS path traversal & Windows reserved name safety checks.
	for _, bad := range []string{
		"../escape.jsonl",
		`..\escape.jsonl`,
		"/etc/passwd",
		`C:\Windows\win.ini`,
		`\\server\share\x.jsonl`,
		"CON.jsonl",
		"NUL",
		"cell01.key",
		"mesh-join.key",
		"sub/credentials.json",
	} {
		if _, err := backup.ValidateRelPath(bad); err == nil {
			t.Errorf("ValidateRelPath(%q) should have failed", bad)
		}
	}
	if got := backup.SafeFileStem("CON"); strings.EqualFold(got, "CON") {
		t.Errorf("SafeFileStem(CON) should avoid Windows reserved name, got %q", got)
	}
	if got := backup.SafeFileStem(`my:bad*name?<>|`); strings.ContainsAny(got, `:*?<>|`) {
		t.Errorf("SafeFileStem kept invalid Windows chars: %q", got)
	}
}

// A Claude Code chat comes back as what was said, and a file of the backup gets a name of a4sx's own, in no folder.
func TestRestoreTakesOverTheConversationAndNothingElse(t *testing.T) {
	t.Setenv(chatBackupEnv, "1")
	home := stubBackupEnv(t, nil)
	chat := `{"type":"permission-mode","permissionMode":"plan","sessionId":"old"}
{"type":"user","uuid":"u1","parentUuid":null,"permissionMode":"plan","sessionId":"old","cwd":"/another/folder","message":{"role":"user","content":"What is 2+2?"}}
{"type":"assistant","uuid":"a1","parentUuid":"u1","sessionId":"old","cwd":"/another/folder","message":{"role":"assistant","model":"x","content":[{"type":"text","text":"4"}]}}
`
	raw, _ := json.Marshal(backup.Snapshot{Schema: backup.SchemaVersion, ID: "saved-1", Name: "saved", Kind: "chat", Program: "claude-code",
		Files: []backup.SnapshotFile{{RelPath: "chat.jsonl", Content: chat}, {RelPath: ".claude/settings.json", Content: "{}"}, {RelPath: "opencode.json", Content: "{}"},
			{RelPath: "a/b.txt", Content: "one"}, {RelPath: "a-b.txt", Content: "two"}, {RelPath: strings.Repeat("folder/", 40) + strings.Repeat("n", 240) + ".txt", Content: "three"}}})
	saved := filepath.Join(home, "saved"+backup.FileSuffix)
	if err := os.WriteFile(saved, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	restore := func(more ...string) (res backup.RestoreResult) {
		var out, errb bytes.Buffer
		if rc := run(cli.Streams{Out: &out, Err: &errb}, append([]string{"restore", saved, "--plain", "--json"}, more...)); rc != 0 {
			t.Fatalf("restore: rc=%d err=%q", rc, errb.String())
		}
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	res := restore()
	got, err := os.ReadFile(res.RestoredPath)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(got); len(res.Files) != 1 || !strings.Contains(s, "What is 2+2?") || strings.Contains(s, "ermission") || strings.Contains(s, "model") || strings.Contains(s, "/another/folder") {
		t.Errorf("files %v, chat:\n%s", res.Files, s)
	}
	dest := filepath.Join(home, "project")
	restore("--dest", dest)
	entries, _ := os.ReadDir(dest)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if n := strings.Join(names, " "); n != "restored-1-chat.jsonl restored-2-settings.json restored-3-opencode.json restored-4-b.txt restored-5-a-b.txt restored-6-"+strings.Repeat("n", 196)+".txt" {
		t.Errorf("files in the folder: %s", n)
	}
}

func TestRestoreWithoutDestDelegatesToNativeFiveHarnesses(t *testing.T) {
	t.Setenv(chatBackupEnv, "1")
	home := stubBackupEnv(t, nil)

	chatFile := filepath.Join(home, "source-chat.jsonl")
	chatBody := "{\"role\":\"user\",\"text\":\"Migrate all five harnesses cleanly.\"}\n{\"role\":\"assistant\",\"text\":\"All five harnesses restored into native directories.\"}\n"
	if err := os.WriteFile(chatFile, []byte(chatBody), 0o600); err != nil {
		t.Fatal(err)
	}

	claudeBase := filepath.Join(".claude", "projects")
	if envDir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); envDir != "" {
		claudeBase = filepath.Join(envDir, "projects")
	}
	cases := []struct {
		program    string
		wantSubdir string
	}{
		{program: "claude-code", wantSubdir: claudeBase},
		{program: "codex", wantSubdir: filepath.Join(".codex", "sessions")},
		{program: "opencode", wantSubdir: filepath.Join("opencode", "imports")},
		{program: "grok", wantSubdir: filepath.Join(".grok", "sessions")},
		{program: "antigravity", wantSubdir: filepath.Join(".gemini", "antigravity", "restored")},
	}

	for _, tc := range cases {
		t.Run(tc.program, func(t *testing.T) {
			toFile := filepath.Join(home, tc.program+"-snap.a4sx-backup.json")
			var bOut, bErr bytes.Buffer
			if rc := run(cli.Streams{Out: &bOut, Err: &bErr}, []string{"backup", chatFile, "--program", tc.program, "--name", "Native " + tc.program, "--to-file", toFile}); rc != 0 {
				t.Fatalf("backup(%s) failed: rc=%d err=%q", tc.program, rc, bErr.String())
			}

			// Restore WITHOUT --dest -> must delegate to sessionbackup.RestoreSession into native harness dir.
			var rOut, rErr bytes.Buffer
			if rc := run(cli.Streams{Out: &rOut, Err: &rErr}, []string{"restore", toFile, "--plain", "--json"}); rc != 0 {
				t.Fatalf("restore(%s) failed: rc=%d out=%q err=%q", tc.program, rc, rOut.String(), rErr.String())
			}
			var res backup.RestoreResult
			if err := json.Unmarshal(rOut.Bytes(), &res); err != nil {
				t.Fatalf("unmarshal restore result: %v\n%s", err, rOut.String())
			}
			if !res.HarnessRestored || res.SessionID == "" || res.RestoredPath == "" {
				t.Fatalf("expected native harness restore result for %s, got %+v", tc.program, res)
			}
			if !strings.Contains(res.RestoredPath, tc.wantSubdir) {
				t.Fatalf("RestoredPath=%q does not contain native subdir %q", res.RestoredPath, tc.wantSubdir)
			}
			raw, err := os.ReadFile(res.RestoredPath)
			if err != nil {
				t.Fatalf("read restored native file %q: %v", res.RestoredPath, err)
			}
			if !strings.Contains(string(raw), "Migrate all five harnesses cleanly.") {
				t.Fatalf("restored native file missing turn content: %s", string(raw))
			}
		})
	}

	// Also verify --as-cell without --dest creates a fresh cell slot with NewKeysRequired=true.
	cellSnap := filepath.Join(home, "cell-native.a4sx-backup.json")
	var bOut, bErr bytes.Buffer
	if rc := run(cli.Streams{Out: &bOut, Err: &bErr}, []string{"backup", chatFile, "--program", "claude-code", "--name", "NativeCell", "--to-file", cellSnap}); rc != 0 {
		t.Fatalf("backup cell snap failed: %s", bErr.String())
	}
	var cOut, cErr bytes.Buffer
	if rc := run(cli.Streams{Out: &cOut, Err: &cErr}, []string{"restore", cellSnap, "--as-cell", "--json"}); rc != 0 {
		t.Fatalf("restore --as-cell failed: rc=%d err=%q", rc, cErr.String())
	}
	var cellRes backup.RestoreResult
	if err := json.Unmarshal(cOut.Bytes(), &cellRes); err != nil {
		t.Fatalf("unmarshal cell restore: %v", err)
	}
	if !cellRes.HarnessRestored || !cellRes.NewKeysRequired || cellRes.CellSlotDir == "" {
		t.Fatalf("expected native --as-cell restore with CellSlotDir + NewKeysRequired, got %+v", cellRes)
	}
}

func TestChatBackupCommandsAreOffWithoutTheSwitch(t *testing.T) {
	t.Setenv(chatBackupEnv, "")
	for _, w := range []string{"backup", "backups", "restore"} {
		for _, argv := range [][]string{{w}, {w, "--help"}, {w, "x", "--yes"}} {
			var out, errb bytes.Buffer
			if rc := run(cli.Streams{Out: &out, Err: &errb}, argv); rc == 0 || out.Len() != 0 {
				t.Errorf("%v: rc %d, %q", argv, rc, out.String())
			}
			if strings.Contains(errb.String(), "usage: a4sx "+w) {
				t.Errorf("%v shows its own help: %q", argv, errb.String())
			}
		}
	}
}
