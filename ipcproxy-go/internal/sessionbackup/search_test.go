package sessionbackup

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
)

func TestSearchFullTextMetadataAndContent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// 1. JSONL transcript.
	jsonlPath := filepath.Join(cat.SnapshotsDir(), "chat-jsonl.jsonl")
	jsonlBody := strings.Join([]string{
		`{"type":"session_meta","timestamp":"2026-12-20T09:00:00Z"}`,
		`{"role":"user","text":"Can we simplify the weekend grocery list?"}`,
		`{"role":"assistant","text":"Sure! Remember to pick up roasted hazelnuts and oat milk before noon."}`,
	}, "\n") + "\n"
	if err := os.WriteFile(jsonlPath, []byte(jsonlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	itemJSONL, err := cat.Upsert(SavedItem{
		Name:         "Weekend errands",
		Kind:         KindSession,
		Program:      ProgramClaudeCode,
		SavedAt:      now.Add(-48 * time.Hour),
		SizeBytes:    int64(len(jsonlBody)),
		ComputerName: "kitchen-laptop",
		SnapshotPath: jsonlPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Structured JSON ({"messages":[...]}).
	structPath := filepath.Join(cat.SnapshotsDir(), "chat-struct.json")
	structBody := `{"messages":[{"role":"user","content":[{"type":"text","text":"How should we name the quarterly budget folder?"}]},{"role":"assistant","content":"Use Q4-Travel-Reimbursements so accounting finds it quickly."}]}`
	if err := os.WriteFile(structPath, []byte(structBody), 0o600); err != nil {
		t.Fatal(err)
	}
	itemStruct, err := cat.Upsert(SavedItem{
		Name:         "Accounting notes",
		Kind:         KindSession,
		Program:      ProgramCodex,
		SavedAt:      now.Add(-24 * time.Hour),
		SizeBytes:    int64(len(structBody)),
		ComputerName: "office-desktop",
		SnapshotPath: structPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3. CLI a4sx.backup/1 envelope file.
	cliSnap := backup.Snapshot{
		Schema:       backup.SchemaVersion,
		ID:           "cli-snap-01",
		Name:         "Garden shed blueprint",
		Kind:         "chat",
		Program:      "opencode",
		ProgramLabel: ProgramOpenCode,
		CreatedAt:    now.Add(-12 * time.Hour).Format(time.RFC3339),
		Computer:     "workshop-pc",
		Files: []backup.SnapshotFile{
			{
				RelPath: "history/chat.jsonl",
				Content: "{\"role\":\"user\",\"text\":\"Measure cedar planks at 240 cm for the roof overhang.\"}\n",
				Size:    76,
			},
		},
	}
	cliBytes, err := json.Marshal(cliSnap)
	if err != nil {
		t.Fatal(err)
	}
	cliPath := filepath.Join(cat.SnapshotsDir(), "cli-snap-01"+backup.FileSuffix)
	if err := os.WriteFile(cliPath, cliBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	itemCLI, err := cat.Upsert(SavedItem{
		ID:           "cli-snap-01",
		Name:         "Garden shed blueprint",
		Kind:         KindSession,
		Program:      ProgramOpenCode,
		SavedAt:      now.Add(-12 * time.Hour),
		SizeBytes:    int64(len(cliBytes)),
		ComputerName: "workshop-pc",
		SnapshotPath: cliPath,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 4. Snapshot directory with history/ file.
	snapDir := filepath.Join(cat.SnapshotsDir(), "dir-snap-01")
	if err := os.MkdirAll(filepath.Join(snapDir, "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	dirHist := filepath.Join(snapDir, "history", "conversation.md")
	if err := os.WriteFile(dirHist, []byte("Notes from Tuesday.\nWe switched the espresso grinder setting to notch 14 for lighter roast beans.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	itemDir, err := cat.Upsert(SavedItem{
		Name:         "Coffee dial-in",
		Kind:         KindCell,
		Program:      ProgramAntigravity,
		SavedAt:      now.Add(-6 * time.Hour),
		SizeBytes:    128,
		ComputerName: "home-desktop",
		SnapshotPath: snapDir,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Empty query returns all 4 items in newest-first order.
	all, err := cat.SearchFullText("   ")
	if err != nil {
		t.Fatalf("SearchFullText empty: %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("expected 4 items for empty query, got %d", len(all))
	}

	// Metadata-only search.
	metaRes, err := cat.SearchFullText("kitchen-laptop")
	if err != nil {
		t.Fatalf("SearchFullText metadata: %v", err)
	}
	if len(metaRes) != 1 || metaRes[0].Item.ID != itemJSONL.ID || metaRes[0].MatchKind != MatchKindMetadata {
		t.Fatalf("unexpected metadata match: %+v", metaRes)
	}

	// Case-insensitive phrase search inside JSONL.
	jsonlRes, err := cat.SearchFullText("ROASTED HAZELNUTS AND OAT MILK")
	if err != nil {
		t.Fatalf("SearchFullText jsonl: %v", err)
	}
	if len(jsonlRes) != 1 || jsonlRes[0].Item.ID != itemJSONL.ID {
		t.Fatalf("expected itemJSONL match, got %+v", jsonlRes)
	}
	if jsonlRes[0].MatchKind != MatchKindContent || jsonlRes[0].MatchRole != "Assistant" {
		t.Fatalf("unexpected match kind/role: %+v", jsonlRes[0])
	}
	if !strings.Contains(jsonlRes[0].MatchSnippet, "roasted hazelnuts and oat milk") {
		t.Fatalf("snippet missing phrase: %q", jsonlRes[0].MatchSnippet)
	}

	// Case-insensitive substring inside structured JSON.
	structRes, err := cat.SearchFullText("q4-travel-reimbursements")
	if err != nil {
		t.Fatalf("SearchFullText struct: %v", err)
	}
	if len(structRes) != 1 || structRes[0].Item.ID != itemStruct.ID || structRes[0].MatchKind != MatchKindContent {
		t.Fatalf("unexpected struct match: %+v", structRes)
	}
	if !strings.Contains(structRes[0].MatchSnippet, "Q4-Travel-Reimbursements") {
		t.Fatalf("snippet missing phrase: %q", structRes[0].MatchSnippet)
	}

	// Search inside CLI backup envelope.
	cliRes, err := cat.SearchFullText("cedar planks at 240 cm")
	if err != nil {
		t.Fatalf("SearchFullText cli backup: %v", err)
	}
	if len(cliRes) != 1 || cliRes[0].Item.ID != itemCLI.ID || cliRes[0].MatchKind != MatchKindContent {
		t.Fatalf("unexpected cli backup match: %+v", cliRes)
	}

	// Search inside snapshot directory.
	dirRes, err := cat.SearchFullText("grinder setting to notch 14")
	if err != nil {
		t.Fatalf("SearchFullText snapshot dir: %v", err)
	}
	if len(dirRes) != 1 || dirRes[0].Item.ID != itemDir.ID || dirRes[0].MatchKind != MatchKindContent {
		t.Fatalf("unexpected snapshot dir match: %+v", dirRes)
	}

	// Match both metadata AND content.
	bothRes, err := cat.SearchFullText("accounting")
	if err != nil {
		t.Fatalf("SearchFullText both: %v", err)
	}
	if len(bothRes) != 1 || bothRes[0].Item.ID != itemStruct.ID || bothRes[0].MatchKind != MatchKindBoth {
		t.Fatalf("expected MatchKindBoth for itemStruct, got %+v", bothRes)
	}
	if !strings.Contains(bothRes[0].MatchSnippet, "accounting") {
		t.Fatalf("expected content snippet on MatchKindBoth, got %q", bothRes[0].MatchSnippet)
	}
}

func TestSearchFullTextSkipsLockedEncryptedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Catalog item marked Encrypted=true (even if file happens to contain plaintext, must NEVER read it).
	markedEncPath := filepath.Join(cat.SnapshotsDir(), "locked-marked.jsonl")
	if err := os.WriteFile(markedEncPath, []byte(`{"role":"user","text":"top-secret-zebra-phrase"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	encItem, err := cat.Upsert(SavedItem{
		Name:         "Locked tax vault",
		Kind:         KindSession,
		Program:      ProgramClaudeCode,
		ComputerName: "work-pc",
		SnapshotPath: markedEncPath,
		Encrypted:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. StorageKind=StorageEncryptedFile.
	storageEncPath := filepath.Join(cat.SnapshotsDir(), "storage-enc.jsonl")
	if err := os.WriteFile(storageEncPath, []byte(`{"role":"user","text":"top-secret-zebra-phrase"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Upsert(SavedItem{
		Name:         "Storage encrypted vault",
		Kind:         KindSession,
		Program:      ProgramCodex,
		ComputerName: "work-pc",
		SnapshotPath: storageEncPath,
		StorageKind:  StorageEncryptedFile,
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Unflagged .enc file + JSON encrypted envelope + binary ciphertext + missing file.
	encExtPath := filepath.Join(cat.SnapshotsDir(), "raw.a4sx-enc")
	if err := os.WriteFile(encExtPath, []byte("top-secret-zebra-phrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Upsert(SavedItem{
		Name:         "Raw enc extension",
		Kind:         KindSession,
		Program:      ProgramGrok,
		ComputerName: "work-pc",
		SnapshotPath: encExtPath,
	}); err != nil {
		t.Fatal(err)
	}

	jsonEncPath := filepath.Join(cat.SnapshotsDir(), "envelope.json")
	if err := os.WriteFile(jsonEncPath, []byte(`{"schema":"a4sx.encrypted/1","kdf":"argon2id","salt":"abc","nonce":"def","ciphertext":"top-secret-zebra-phrase"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Upsert(SavedItem{
		Name:         "Envelope encrypted",
		Kind:         KindSession,
		Program:      ProgramGrok,
		ComputerName: "work-pc",
		SnapshotPath: jsonEncPath,
	}); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(cat.SnapshotsDir(), "binary.dat")
	if err := os.WriteFile(binPath, []byte{0x00, 0x01, 0x02, 't', 'o', 'p', '-', 's', 'e', 'c', 'r', 'e', 't'}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Upsert(SavedItem{
		Name:         "Binary blob",
		Kind:         KindSession,
		Program:      ProgramGrok,
		ComputerName: "work-pc",
		SnapshotPath: binPath,
	}); err != nil {
		t.Fatal(err)
	}

	// Missing file and remote-only library item (no SnapshotPath).
	if _, err := cat.Upsert(SavedItem{
		Name:             "Missing local snapshot",
		Kind:             KindSession,
		Program:          ProgramClaudeCode,
		ComputerName:     "old-laptop",
		SnapshotPath:     filepath.Join(cat.SnapshotsDir(), "does-not-exist.jsonl"),
		ServerSnapshotID: "srv-remote-1",
		StorageKind:      StorageLibrary,
	}); err != nil {
		t.Fatal(err)
	}

	// Searching for the secret phrase inside locked/encrypted files must return 0 matches and nil error.
	res, err := cat.SearchFullText("top-secret-zebra-phrase")
	if err != nil {
		t.Fatalf("SearchFullText returned unexpected error on locked files: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("expected 0 matches from locked/encrypted files, got %+v", res)
	}

	// Searching by metadata name still finds the encrypted item cleanly (with empty snippet).
	byName, err := cat.SearchFullText("Locked tax vault")
	if err != nil {
		t.Fatalf("SearchFullText by metadata name: %v", err)
	}
	if len(byName) != 1 || byName[0].Item.ID != encItem.ID || byName[0].MatchKind != MatchKindMetadata || byName[0].MatchSnippet != "" {
		t.Fatalf("unexpected metadata-only result for encrypted item: %+v", byName)
	}
}

func TestSearchFullTextCleanScrubbedSnippetsNoRawJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	snapPath := filepath.Join(cat.SnapshotsDir(), "scrub.jsonl")
	longPrefix := strings.Repeat("We reviewed the deployment runbook carefully and verified every step with the team. ", 3)
	secretLine := `{"role":"user","timestamp":"2026-12-20T12:00:00Z","text":"Please rotate sk-ant-api03-SUPERSECRETKEY1234567890 after the canary passes."}`
	longLine := fmt.Sprintf(`{"role":"assistant","timestamp":"2026-12-20T12:01:00Z","text":%q}`, longPrefix+"The final canary verification window opens every Thursday at 14:00 UTC with automatic rollback enabled for all regional gateways and edge caches.")
	if err := os.WriteFile(snapPath, []byte(secretLine+"\n"+longLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Upsert(SavedItem{
		Name:         "Canary runbook",
		Kind:         KindSession,
		Program:      ProgramClaudeCode,
		ComputerName: "dev-box",
		SnapshotPath: snapPath,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. JSON structural keys ("timestamp", "role") must NOT match when absent from message text.
	keyRes, err := cat.SearchFullText("timestamp")
	if err != nil {
		t.Fatalf("SearchFullText json key: %v", err)
	}
	if len(keyRes) != 0 {
		t.Fatalf("expected 0 matches for raw JSON key 'timestamp', got %+v", keyRes)
	}

	// 2. Secrets are scrubbed BEFORE matching and snippet generation.
	secRes, err := cat.SearchFullText("SUPERSECRETKEY1234567890")
	if err != nil {
		t.Fatalf("SearchFullText secret: %v", err)
	}
	if len(secRes) != 0 {
		t.Fatalf("expected 0 matches for scrubbed secret token, got %+v", secRes)
	}

	canaryRes, err := cat.SearchFullText("after the canary passes")
	if err != nil {
		t.Fatalf("SearchFullText canary: %v", err)
	}
	if len(canaryRes) != 1 {
		t.Fatalf("expected 1 match, got %d", len(canaryRes))
	}
	snip := canaryRes[0].MatchSnippet
	if strings.Contains(snip, "SUPERSECRETKEY") || strings.Contains(snip, "sk-ant-") {
		t.Fatalf("secret leaked in MatchSnippet: %q", snip)
	}
	if !strings.Contains(snip, "<redacted>") {
		t.Fatalf("expected <redacted> in scrubbed snippet, got %q", snip)
	}
	for _, bad := range []string{`{"role"`, `"text":`, `"timestamp"`} {
		if strings.Contains(snip, bad) {
			t.Fatalf("raw JSON syntax %q leaked into MatchSnippet: %q", bad, snip)
		}
	}

	// 3. Long sentence snippet is cleanly bounded to maxSearchSnippetRunes (+ ellipsis).
	longRes, err := cat.SearchFullText("Thursday at 14:00 UTC")
	if err != nil {
		t.Fatalf("SearchFullText long: %v", err)
	}
	if len(longRes) != 1 {
		t.Fatalf("expected 1 match, got %d", len(longRes))
	}
	if !strings.Contains(longRes[0].MatchSnippet, "Thursday at 14:00 UTC") {
		t.Fatalf("long snippet missing matched phrase: %q", longRes[0].MatchSnippet)
	}
	if len([]rune(longRes[0].MatchSnippet)) > maxSearchSnippetRunes+2 {
		t.Fatalf("snippet too long (%d runes): %q", len([]rune(longRes[0].MatchSnippet)), longRes[0].MatchSnippet)
	}
}

func TestSearchFullTextLocalOnlyNoNetworkImports(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "search.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse search.go imports: %v", err)
	}
	forbidden := []string{"net", "net/http", "net/url", "crypto/tls"}
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		for _, bad := range forbidden {
			if path == bad || strings.HasPrefix(path, bad+"/") {
				t.Fatalf("search.go must be 100%% local-only, found forbidden network import %q", path)
			}
		}
	}
}

func TestSearch200SavedChatsUnderOneSecond(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "saved-sessions")
	cat := NewCatalog(dir)
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	const (
		totalChats     = 200
		targetIndex    = 137 // saved ~34 days ago (last month)
		targetSentence = "We agreed to keep the backup relay port pinned at 8443 until the spring audit finishes."
		searchPhrase   = "backup relay port pinned at 8443"
		turnsPerChat   = 30
	)

	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	programs := []string{ProgramClaudeCode, ProgramCodex, ProgramOpenCode, ProgramGrok, ProgramAntigravity}
	computers := []string{"work-laptop", "home-desktop", "studio-mac"}
	topics := []string{
		"database indexing and query latency",
		"release checklist and changelog polish",
		"CSS layout alignment on mobile viewports",
		"unit test fixtures for billing invoices",
		"onboarding copy for first-time desktop users",
		"keyboard shortcuts and accessibility focus rings",
	}

	items := make([]SavedItem, 0, totalChats)
	var targetID string

	for i := 0; i < totalChats; i++ {
		savedAt := now.Add(-time.Duration(i*6) * time.Hour) // spans ~50 days; idx 137 is ~34 days ago (last month)
		id := fmt.Sprintf("chat-%03d", i)
		snapPath := filepath.Join(cat.SnapshotsDir(), id+".jsonl")

		var sb strings.Builder
		sb.WriteString(fmt.Sprintf(`{"type":"session_meta","id":%q,"timestamp":%q}`+"\n", id, savedAt.Format(time.RFC3339)))
		topic := topics[i%len(topics)]
		for turn := 0; turn < turnsPerChat; turn++ {
			role := "user"
			if turn%2 == 1 {
				role = "assistant"
			}
			text := fmt.Sprintf(
				"Turn %d discussing %s for project milestone %d. We checked the local notes, compared two options, and kept the simpler approach so maintenance stays predictable.",
				turn+1, topic, i,
			)
			if i == targetIndex && turn == 18 {
				text = "After checking the firewall rules on both laptops, we made a firm call. " + targetSentence + " Let us revisit it in April."
			}
			line, err := json.Marshal(map[string]string{
				"role":      role,
				"timestamp": savedAt.Add(time.Duration(turn) * time.Minute).Format(time.RFC3339),
				"text":      text,
			})
			if err != nil {
				t.Fatal(err)
			}
			sb.Write(line)
			sb.WriteByte('\n')
		}

		body := sb.String()
		if err := os.WriteFile(snapPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write chat %d: %v", i, err)
		}

		// Mark 5% of chats (not the target) as locked encrypted files to verify graceful skipping at scale.
		encrypted := (i != targetIndex) && (i%20 == 0)
		item := SavedItem{
			ID:           id,
			Name:         fmt.Sprintf("Saved chat %03d", i),
			Kind:         KindSession,
			Program:      programs[i%len(programs)],
			SavedAt:      savedAt,
			SizeBytes:    int64(len(body)),
			ComputerName: computers[i%len(computers)],
			SnapshotPath: snapPath,
			Encrypted:    encrypted,
		}
		if i == targetIndex {
			targetID = id
		}
		items = append(items, item)
	}

	// Write catalog.json directly once so test setup is instant.
	doc := catalogDoc{
		Version: catalogSchemaVersion,
		Items:   sortItemsNewestFirst(items),
	}
	rawDoc, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cat.IndexPath(), rawDoc, 0o600); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	results, err := cat.SearchFullText(strings.ToUpper(searchPhrase))
	elapsed := time.Since(start)
	elapsedMs := float64(elapsed.Microseconds()) / 1000.0
	t.Logf("TestSearch200SavedChatsUnderOneSecond: searched %d saved chats on disk in %.2f ms", totalChats, elapsedMs)

	if err != nil {
		t.Fatalf("SearchFullText failed: %v", err)
	}
	if elapsed >= time.Second {
		t.Fatalf("200-chat full-text search took %.2f ms (must be < 1000 ms)", elapsedMs)
	}
	if len(results) != 1 {
		t.Fatalf("expected exactly 1 matching chat, got %d: %+v", len(results), results)
	}
	got := results[0]
	if got.Item.ID != targetID {
		t.Fatalf("matched wrong chat: got %s, want %s", got.Item.ID, targetID)
	}
	if got.MatchKind != MatchKindContent {
		t.Fatalf("expected MatchKindContent, got %q", got.MatchKind)
	}
	if got.MatchSnippet != targetSentence {
		t.Fatalf("unexpected MatchSnippet:\n got: %q\nwant: %q", got.MatchSnippet, targetSentence)
	}
	for _, bad := range []string{"{", "}", `"role"`, `"text"`} {
		if strings.Contains(got.MatchSnippet, bad) {
			t.Fatalf("raw JSON syntax %q leaked into MatchSnippet: %q", bad, got.MatchSnippet)
		}
	}
}
