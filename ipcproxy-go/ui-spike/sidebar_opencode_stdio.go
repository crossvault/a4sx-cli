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
	sidebarOpenCodeSessionsFilename = "sidebar-opencode-sessions.json"
	sidebarOpenCodeCellKind         = "opencode-stdio"
)

type openCodeStdioStarterSession interface {
	SessionID() string
	Close() error
}

type openCodeStdioSessionEntry struct {
	session          openCodeStdioStarterSession
	meshID           string
	instanceID       string
	createdAtSnapSeq uint64
}

type sidebarOpenCodeSessionEntry struct {
	SessionID string `json:"session_id"`
	HomeDir   string `json:"home_dir,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type sidebarOpenCodeSessionsState struct {
	Sessions map[string]sidebarOpenCodeSessionEntry `json:"sessions"`
}

func readSidebarOpenCodeSessions(dir string) sidebarOpenCodeSessionsState {
	out := sidebarOpenCodeSessionsState{Sessions: map[string]sidebarOpenCodeSessionEntry{}}
	if strings.TrimSpace(dir) == "" {
		return out
	}
	raw, err := readSmallRegularFile(filepath.Join(dir, sidebarOpenCodeSessionsFilename), sidebarStateMaxBytes)
	if err != nil {
		return out
	}
	var st sidebarOpenCodeSessionsState
	if err := json.Unmarshal(raw, &st); err != nil {
		return out
	}
	if st.Sessions == nil {
		st.Sessions = map[string]sidebarOpenCodeSessionEntry{}
	}
	return st
}

func loadSidebarOpenCodeSessionID(dir, cellName string) string {
	key := strings.TrimSpace(cellName)
	if key == "" {
		return ""
	}
	st := readSidebarOpenCodeSessions(dir)
	return strings.TrimSpace(st.Sessions[key].SessionID)
}

func saveSidebarOpenCodeSessionID(dir, cellName, sessionID, homeDir string, now time.Time) error {
	key := strings.TrimSpace(cellName)
	sid := strings.TrimSpace(sessionID)
	if strings.TrimSpace(dir) == "" || key == "" || sid == "" {
		return nil
	}
	st := readSidebarOpenCodeSessions(dir)
	st.Sessions[key] = sidebarOpenCodeSessionEntry{
		SessionID: sid,
		HomeDir:   strings.TrimSpace(homeDir),
		UpdatedAt: now.UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writePrivateAtomicJSON(filepath.Join(dir, sidebarOpenCodeSessionsFilename), b)
}

func (u *UI) resolveOpenCodeBinary() (string, error) {
	if u != nil && u.openCodeBinaryFn != nil {
		return u.openCodeBinaryFn()
	}
	candidates := []string{"opencode"}
	if u.currentGOOS() == "windows" {
		candidates = []string{"opencode.exe", "opencode"}
	}
	for _, name := range candidates {
		path, err := exec.LookPath(name)
		if err == nil && strings.TrimSpace(path) != "" {
			return path, nil
		}
	}
	return "", errors.New("OpenCode CLI was not found on PATH.")
}

func (u *UI) strictOpenCodeApprovalHandler(method string, params map[string]any) (any, map[string]any) {
	if u != nil && u.openCodeApprovalFn != nil {
		return u.openCodeApprovalFn(method, params)
	}
	// Fail-closed: never quietly allow an OpenCode permission request.
	return nil, map[string]any{
		"code":    -32601,
		"message": "approval required: refused because no approval handler is configured",
	}
}

func (u *UI) startSidebarOpenCodeStdioCell(ctx context.Context, req SidebarCellExecRequest) error {
	cellName := strings.TrimSpace(req.CellName)
	if err := status.ValidateCellName(cellName); err != nil {
		return err
	}
	binary, err := u.resolveOpenCodeBinary()
	if err != nil {
		return errors.New(harness.ScrubSecrets(err.Error()))
	}
	prefsDir := u.statePrefsDir()
	if strings.TrimSpace(prefsDir) == "" {
		return errors.New("state directory is unavailable for OpenCode stdio session")
	}
	homeDir := filepath.Join(prefsDir, "opencode-cells", cellName)
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		workDir = homeDir
	}
	resumeSessionID := loadSidebarOpenCodeSessionID(prefsDir, cellName)

	var stderr io.Writer = io.Discard
	if u != nil && u.openCodeStderr != nil {
		stderr = harness.NewScrubbingWriter(u.openCodeStderr)
	}

	cfg := harness.OpenCodeStdioConfig{
		Binary:     binary,
		HomeDir:    homeDir,
		Cwd:        workDir,
		SessionID:  resumeSessionID,
		OnApproval: u.strictOpenCodeApprovalHandler,
		Stderr:     stderr,
	}

	starter := func(c context.Context, oc harness.OpenCodeStdioConfig) (openCodeStdioStarterSession, error) {
		return harness.StartOpenCodeStdio(c, oc)
	}
	if u != nil && u.startOpenCodeStdioFn != nil {
		starter = u.startOpenCodeStdioFn
	}

	sess, err := starter(ctx, cfg)
	if err != nil {
		return errors.New(harness.ScrubSecrets(err.Error()))
	}

	createdSeq := u.nextSnapSeq()
	u.openCodeSessionsMu.Lock()
	if u.openCodeSessions == nil {
		u.openCodeSessions = map[string]openCodeStdioSessionEntry{}
	}
	prev := u.openCodeSessions[cellName]
	u.openCodeSessions[cellName] = openCodeStdioSessionEntry{
		session:          sess,
		meshID:           strings.TrimSpace(req.MeshID),
		instanceID:       strings.TrimSpace(req.InstanceID),
		createdAtSnapSeq: createdSeq,
	}
	u.openCodeSessionsMu.Unlock()
	if prev.session != nil {
		_ = prev.session.Close()
	}

	if sid := strings.TrimSpace(sess.SessionID()); sid != "" {
		if saveErr := saveSidebarOpenCodeSessionID(prefsDir, cellName, sid, homeDir, u.savedNow()); saveErr != nil {
			return errors.New(harness.ScrubSecrets(saveErr.Error()))
		}
	}
	return nil
}

// stopSidebarOpenCodeStdioCell closes an active OpenCode ACP stdio session when its
// cell name, mesh ID, and instance ID match, while keeping its persisted session ID
// so the next launch resumes the exact same session.
func (u *UI) stopSidebarOpenCodeStdioCell(cellName string, meshAndInst ...string) bool {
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
	u.openCodeSessionsMu.Lock()
	entry, ok := u.openCodeSessions[key]
	if ok && entry.session != nil && stdioSessionMatches(entry.meshID, entry.instanceID, wantMesh, wantInst) {
		delete(u.openCodeSessions, key)
	} else {
		ok = false
	}
	u.openCodeSessionsMu.Unlock()
	if !ok || entry.session == nil {
		return false
	}
	_ = entry.session.Close()
	return true
}
