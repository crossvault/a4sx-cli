package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	sidebarGrokSessionsFilename = "sidebar-grok-sessions.json"
	sidebarGrokCellKind         = "grok-stdio"
)

type grokStdioStarterSession interface {
	SessionID() string
	Close() error
}

type grokStdioSessionEntry struct {
	session          grokStdioStarterSession
	meshID           string
	instanceID       string
	createdAtSnapSeq uint64
}

type sidebarGrokSessionEntry struct {
	SessionID string `json:"session_id"`
	HomeDir   string `json:"home_dir,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type sidebarGrokSessionsState struct {
	Sessions map[string]sidebarGrokSessionEntry `json:"sessions"`
}

func readSidebarGrokSessions(dir string) sidebarGrokSessionsState {
	out := sidebarGrokSessionsState{Sessions: map[string]sidebarGrokSessionEntry{}}
	if strings.TrimSpace(dir) == "" {
		return out
	}
	raw, err := readSmallRegularFile(filepath.Join(dir, sidebarGrokSessionsFilename), sidebarStateMaxBytes)
	if err != nil {
		return out
	}
	var st sidebarGrokSessionsState
	if err := json.Unmarshal(raw, &st); err != nil {
		return out
	}
	if st.Sessions == nil {
		st.Sessions = map[string]sidebarGrokSessionEntry{}
	}
	return st
}

func loadSidebarGrokSessionID(dir, cellName string) string {
	key := strings.TrimSpace(cellName)
	if key == "" {
		return ""
	}
	st := readSidebarGrokSessions(dir)
	return strings.TrimSpace(st.Sessions[key].SessionID)
}

func saveSidebarGrokSessionID(dir, cellName, sessionID, homeDir string, now time.Time) error {
	key := strings.TrimSpace(cellName)
	sid := strings.TrimSpace(sessionID)
	if strings.TrimSpace(dir) == "" || key == "" || sid == "" {
		return nil
	}
	st := readSidebarGrokSessions(dir)
	st.Sessions[key] = sidebarGrokSessionEntry{
		SessionID: sid,
		HomeDir:   strings.TrimSpace(homeDir),
		UpdatedAt: now.UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writePrivateAtomicJSON(filepath.Join(dir, sidebarGrokSessionsFilename), b)
}

func (u *UI) resolveGrokBinary() (string, error) {
	if u != nil && u.grokBinaryFn != nil {
		return u.grokBinaryFn()
	}
	candidates := []string{"grok"}
	if u.currentGOOS() == "windows" {
		candidates = []string{"grok.exe", "grok"}
	}
	for _, name := range candidates {
		path, err := exec.LookPath(name)
		if err == nil && strings.TrimSpace(path) != "" {
			return path, nil
		}
	}
	return "", errors.New("Grok CLI was not found on PATH.")
}

func (u *UI) strictGrokApprovalHandler(method string, params map[string]any) (any, map[string]any) {
	if u != nil && u.grokApprovalFn != nil {
		return u.grokApprovalFn(method, params)
	}
	// Fail-closed: never quietly allow a Grok permission request.
	return nil, map[string]any{
		"code":    -32601,
		"message": "approval required: refused because no approval handler is configured",
	}
}

func (u *UI) startSidebarGrokStdioCell(ctx context.Context, req SidebarCellExecRequest) error {
	cellName := strings.TrimSpace(req.CellName)
	if err := status.ValidateCellName(cellName); err != nil {
		return err
	}
	binary, err := u.resolveGrokBinary()
	if err != nil {
		return errors.New(harness.ScrubSecrets(err.Error()))
	}
	prefsDir := u.statePrefsDir()
	if strings.TrimSpace(prefsDir) == "" {
		return errors.New("state directory is unavailable for Grok stdio session")
	}
	homeDir := filepath.Join(prefsDir, "grok-cells", cellName)
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		workDir = homeDir
	}
	resumeSessionID := loadSidebarGrokSessionID(prefsDir, cellName)

	var stderr io.Writer = io.Discard
	if u != nil && u.grokStderr != nil {
		stderr = harness.NewScrubbingWriter(u.grokStderr)
	}

	cfg := harness.GrokStdioConfig{
		Binary:     binary,
		HomeDir:    homeDir,
		Cwd:        workDir,
		SessionID:  resumeSessionID,
		OnApproval: u.strictGrokApprovalHandler,
		Stderr:     stderr,
	}

	starter := func(c context.Context, gc harness.GrokStdioConfig) (grokStdioStarterSession, error) {
		return harness.StartGrokStdio(c, gc)
	}
	if u != nil && u.startGrokStdioFn != nil {
		starter = u.startGrokStdioFn
	}

	sess, err := starter(ctx, cfg)
	if err != nil {
		return errors.New(harness.ScrubSecrets(err.Error()))
	}

	createdSeq := u.nextSnapSeq()
	u.grokSessionsMu.Lock()
	if u.grokSessions == nil {
		u.grokSessions = map[string]grokStdioSessionEntry{}
	}
	prev := u.grokSessions[cellName]
	u.grokSessions[cellName] = grokStdioSessionEntry{
		session:          sess,
		meshID:           strings.TrimSpace(req.MeshID),
		instanceID:       strings.TrimSpace(req.InstanceID),
		createdAtSnapSeq: createdSeq,
	}
	u.grokSessionsMu.Unlock()
	if prev.session != nil {
		_ = prev.session.Close()
	}

	if sid := strings.TrimSpace(sess.SessionID()); sid != "" {
		if saveErr := saveSidebarGrokSessionID(prefsDir, cellName, sid, homeDir, u.savedNow()); saveErr != nil {
			return errors.New(harness.ScrubSecrets(saveErr.Error()))
		}
	}
	return nil
}

// stopSidebarGrokStdioCell closes an active Grok ACP stdio session when its cell name,
// mesh ID, and instance ID match, while keeping its persisted session ID so the next
// launch resumes the exact same session.
func (u *UI) stopSidebarGrokStdioCell(cellName string, meshAndInst ...string) bool {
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
	u.grokSessionsMu.Lock()
	entry, ok := u.grokSessions[key]
	if ok && entry.session != nil && stdioSessionMatches(entry.meshID, entry.instanceID, wantMesh, wantInst) {
		delete(u.grokSessions, key)
	} else {
		ok = false
	}
	u.grokSessionsMu.Unlock()
	if !ok || entry.session == nil {
		return false
	}
	_ = entry.session.Close()
	return true
}
