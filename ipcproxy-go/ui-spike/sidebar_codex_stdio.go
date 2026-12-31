package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	sidebarCodexThreadsFilename = "sidebar-codex-threads.json"
	sidebarCodexCellKind        = "codex-stdio"
)

type codexStdioStarterSession interface {
	ThreadID() string
	Close() error
}

type codexStdioSessionEntry struct {
	session          codexStdioStarterSession
	meshID           string
	instanceID       string
	createdAtSnapSeq uint64
}

func stdioSessionMatches(storedMesh, storedInst, wantMesh, wantInst string) bool {
	sm := strings.TrimSpace(storedMesh)
	si := strings.TrimSpace(storedInst)
	wm := strings.TrimSpace(wantMesh)
	wi := strings.TrimSpace(wantInst)
	if sm != wm {
		return false
	}
	if si != wi {
		return false
	}
	return true
}

type sidebarCodexThreadEntry struct {
	ThreadID  string `json:"thread_id"`
	CodexHome string `json:"codex_home,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type sidebarCodexThreadsState struct {
	Threads map[string]sidebarCodexThreadEntry `json:"threads"`
}

type codexStdioScrubbingWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *codexStdioScrubbingWriter) Write(p []byte) (int, error) {
	if w.w == nil {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := io.WriteString(w.w, harness.ScrubCodexSecrets(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func readSidebarCodexThreads(dir string) sidebarCodexThreadsState {
	out := sidebarCodexThreadsState{Threads: map[string]sidebarCodexThreadEntry{}}
	if strings.TrimSpace(dir) == "" {
		return out
	}
	raw, err := readSmallRegularFile(filepath.Join(dir, sidebarCodexThreadsFilename), sidebarStateMaxBytes)
	if err != nil {
		return out
	}
	var st sidebarCodexThreadsState
	if err := json.Unmarshal(raw, &st); err != nil {
		return out
	}
	if st.Threads == nil {
		st.Threads = map[string]sidebarCodexThreadEntry{}
	}
	return st
}

func loadSidebarCodexThreadID(dir, cellName string) string {
	key := strings.TrimSpace(cellName)
	if key == "" {
		return ""
	}
	st := readSidebarCodexThreads(dir)
	return strings.TrimSpace(st.Threads[key].ThreadID)
}

func saveSidebarCodexThreadID(dir, cellName, threadID, codexHome string, now time.Time) error {
	key := strings.TrimSpace(cellName)
	tid := strings.TrimSpace(threadID)
	if strings.TrimSpace(dir) == "" || key == "" || tid == "" {
		return nil
	}
	st := readSidebarCodexThreads(dir)
	st.Threads[key] = sidebarCodexThreadEntry{
		ThreadID:  tid,
		CodexHome: strings.TrimSpace(codexHome),
		UpdatedAt: now.UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writePrivateAtomicJSON(filepath.Join(dir, sidebarCodexThreadsFilename), b)
}

func (u *UI) resolveCodexBinary() (string, error) {
	if u != nil && u.codexBinaryFn != nil {
		return u.codexBinaryFn()
	}
	candidates := []string{"codex"}
	if u.currentGOOS() == "windows" {
		candidates = []string{
			"codex.exe",
			"codex-x86_64-pc-windows-msvc.exe",
			"codex-aarch64-pc-windows-msvc.exe",
			"codex",
		}
	}
	for _, name := range candidates {
		path, err := exec.LookPath(name)
		if err == nil && strings.TrimSpace(path) != "" {
			return path, nil
		}
	}
	return "", errors.New("Codex CLI was not found on PATH.")
}

func (u *UI) strictCodexApprovalHandler(method string, params map[string]any) (any, map[string]any) {
	if u != nil && u.codexApprovalFn != nil {
		return u.codexApprovalFn(method, params)
	}
	// Fail-closed: never quietly allow a Codex approval/permission request.
	return nil, map[string]any{
		"code":    -32601,
		"message": "approval required: refused because no approval handler is configured",
	}
}

func (u *UI) startSidebarCodexStdioCell(ctx context.Context, req SidebarCellExecRequest) error {
	cellName := strings.TrimSpace(req.CellName)
	if err := status.ValidateCellName(cellName); err != nil {
		return err
	}
	binary, err := u.resolveCodexBinary()
	if err != nil {
		return errors.New(harness.ScrubCodexSecrets(err.Error()))
	}
	prefsDir := u.statePrefsDir()
	if strings.TrimSpace(prefsDir) == "" {
		return errors.New("state directory is unavailable for Codex stdio session")
	}
	codexHome := filepath.Join(prefsDir, "codex-cells", cellName)
	logDir := filepath.Join(codexHome, "logs")
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		workDir = codexHome
	}
	resumeThreadID := loadSidebarCodexThreadID(prefsDir, cellName)

	var stderr io.Writer = io.Discard
	if u != nil && u.codexStderr != nil {
		stderr = &codexStdioScrubbingWriter{w: u.codexStderr}
	}

	cfg := harness.CodexStdioConfig{
		Binary:         binary,
		CodexHome:      codexHome,
		LogDir:         logDir,
		Cwd:            workDir,
		ApprovalPolicy: "on-request",
		Sandbox:        "read-only",
		ThreadID:       resumeThreadID,
		OnApproval:     u.strictCodexApprovalHandler,
		Stderr:         stderr,
	}

	starter := func(c context.Context, sc harness.CodexStdioConfig) (codexStdioStarterSession, error) {
		return harness.StartCodexStdio(c, sc)
	}
	if u != nil && u.startCodexStdioFn != nil {
		starter = u.startCodexStdioFn
	}

	sess, err := starter(ctx, cfg)
	if err != nil {
		return errors.New(harness.ScrubCodexSecrets(err.Error()))
	}

	// Replace any existing active session for this cell cleanly.
	createdSeq := u.nextSnapSeq()
	u.codexSessionsMu.Lock()
	if u.codexSessions == nil {
		u.codexSessions = map[string]codexStdioSessionEntry{}
	}
	prev := u.codexSessions[cellName]
	u.codexSessions[cellName] = codexStdioSessionEntry{
		session:          sess,
		meshID:           strings.TrimSpace(req.MeshID),
		instanceID:       strings.TrimSpace(req.InstanceID),
		createdAtSnapSeq: createdSeq,
	}
	u.codexSessionsMu.Unlock()
	if prev.session != nil {
		_ = prev.session.Close()
	}

	// Persist thread ID per cell so stop + relaunch resumes the exact same thread.
	if tid := strings.TrimSpace(sess.ThreadID()); tid != "" {
		if saveErr := saveSidebarCodexThreadID(prefsDir, cellName, tid, codexHome, u.savedNow()); saveErr != nil {
			return errors.New(harness.ScrubCodexSecrets(saveErr.Error()))
		}
	}
	return nil
}

// stopSidebarCodexStdioCell closes an active Codex stdio session when its cell name,
// mesh ID, and instance ID match, while keeping its persisted thread ID so the next
// launch resumes the exact same thread.
func (u *UI) stopSidebarCodexStdioCell(cellName string, meshAndInst ...string) bool {
	if u == nil {
		return false
	}
	key := strings.TrimSpace(cellName)
	if key == "" {
		return false
	}
	wantMesh, wantInst := "", ""
	if len(meshAndInst) > 0 {
		wantMesh = meshAndInst[0]
	}
	if len(meshAndInst) > 1 {
		wantInst = meshAndInst[1]
	}
	u.codexSessionsMu.Lock()
	entry, ok := u.codexSessions[key]
	if ok && entry.session != nil && stdioSessionMatches(entry.meshID, entry.instanceID, wantMesh, wantInst) {
		delete(u.codexSessions, key)
	} else {
		ok = false
	}
	u.codexSessionsMu.Unlock()
	if !ok || entry.session == nil {
		return false
	}
	_ = entry.session.Close()
	return true
}
