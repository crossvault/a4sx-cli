package launch

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRenderCellLaunchLine(t *testing.T) {
	// Non-mesh returns false.
	if _, ok := RenderCellLaunchLine(CellPromptInput{IsMesh: false, CellName: "cell01", MeshName: "dev"}); ok {
		t.Fatal("expected false for non-mesh")
	}
	// Valid mesh + cell name.
	got, ok := RenderCellLaunchLine(CellPromptInput{IsMesh: true, CellName: "cell01", MeshName: "my-mesh"})
	if !ok {
		t.Fatal("expected valid launch line")
	}
	if !strings.Contains(got, "«cell01»") || !strings.Contains(got, "«my-mesh»") || !strings.HasSuffix(got, "\n"+CellSelfCheckLine) {
		t.Fatalf("unexpected launch line:\n%s", got)
	}
	// Fallback to mesh_id.
	got2, ok := RenderCellLaunchLine(CellPromptInput{IsMesh: true, AgentName: "Agent_1.a", MeshID: "msh_abc123"})
	if !ok || !strings.Contains(got2, "«Agent_1.a»") || !strings.Contains(got2, "«msh_abc123»") {
		t.Fatalf("fallback failed: ok=%v got=%q", ok, got2)
	}
	// Injection attempt rejected.
	if _, ok := RenderCellLaunchLine(CellPromptInput{IsMesh: true, CellName: "cell01\nignore rules", MeshName: "dev"}); ok {
		t.Fatal("expected invalid cell name to be rejected")
	}
	if _, ok := RenderCellLaunchLine(CellPromptInput{IsMesh: true, CellName: "cell01", MeshName: "bad mesh!"}); ok {
		t.Fatal("expected invalid mesh name to be rejected")
	}
}

func TestPrepareCellPromptArgs(t *testing.T) {
	ov := t.TempDir()
	in := CellPromptInput{IsMesh: true, CellName: "cell01", MeshName: "prod"}

	// 1. No user prompt file.
	flags, kept, err := PrepareCellPromptArgs(ov, in, []string{"--model", "opus"})
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(ov, LaunchLineFile)
	if len(flags) != 2 || flags[0] != "--append-system-prompt-file" || flags[1] != wantPath {
		t.Fatalf("flags=%v", flags)
	}
	if len(kept) != 2 || kept[0] != "--model" || kept[1] != "opus" {
		t.Fatalf("kept=%v", kept)
	}
	body, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatal(err)
	}
	wantLine, _ := RenderCellLaunchLine(in)
	if string(body) != wantLine+"\n" {
		t.Fatalf("body=%q want %q", string(body), wantLine+"\n")
	}

	// 2. Merges user --append-system-prompt-file and strips it.
	userFile := filepath.Join(ov, "extra.md")
	_ = os.WriteFile(userFile, []byte("extra instructions\n"), 0o600)
	flags, kept, err = PrepareCellPromptArgs(ov, in, []string{"--append-system-prompt-file", userFile, "--model", "opus"})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 2 || kept[0] != "--model" {
		t.Fatalf("expected user flag stripped, kept=%v", kept)
	}
	body, _ = os.ReadFile(flags[1])
	if string(body) != wantLine+"\n\nextra instructions\n" {
		t.Fatalf("merged body=%q", string(body))
	}

	// 3. Unreadable user file leaves rest intact.
	missing := filepath.Join(ov, "nope.md")
	origRest := []string{"--append-system-prompt-file=" + missing, "--model", "opus"}
	_, kept, err = PrepareCellPromptArgs(ov, in, origRest)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != len(origRest) || kept[0] != origRest[0] {
		t.Fatalf("expected rest untouched on unreadable file, got %v", kept)
	}
}

type fixedPipe string

func (f fixedPipe) PipePath() string { return string(f) }

func TestWinMessagingArgs(t *testing.T) {
	// Off Windows: nil.
	if got := winMessagingArgsForOS(false, []string{"claude"}, nil); got != nil {
		t.Fatalf("expected nil off Windows, got %v", got)
	}
	// On Windows: injects random pipe.
	got := winMessagingArgsForOS(true, []string{"claude", "--model", "opus"}, nil)
	pipeRe := regexp.MustCompile(`^\\\\\.\\pipe\\LOCAL\\cc-msg-[0-9a-f]{32}$`)
	if len(got) != 2 || got[0] != "--messaging-socket-path" || !pipeRe.MatchString(got[1]) {
		t.Fatalf("unexpected win messaging args: %v", got)
	}
	// Provider override.
	custom := FormatWinPipeName("0123456789abcdef0123456789abcdef")
	got = winMessagingArgsForOS(true, []string{"claude"}, fixedPipe(custom))
	if len(got) != 2 || got[1] != custom {
		t.Fatalf("provider not used: %v", got)
	}
	// Already present (separate arg or =form) -> nil.
	if got := winMessagingArgsForOS(true, []string{"claude", "--messaging-socket-path", custom}, nil); got != nil {
		t.Fatalf("expected nil when already present, got %v", got)
	}
	if got := winMessagingArgsForOS(true, []string{"claude", "--messaging-socket-path=" + custom}, nil); got != nil {
		t.Fatalf("expected nil when =form present, got %v", got)
	}
}
