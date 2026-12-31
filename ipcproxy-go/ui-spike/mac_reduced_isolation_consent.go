package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	macReducedIsolationConsentFilename = "mac-reduced-isolation-consent.json"
	macReducedIsolationFlag            = "--mesh-reduced-isolation"

	MacReducedIsolationConsentTitle = "Start this cell with reduced isolation?"
	MacReducedIsolationConsentBody  = "a4sx can't sandbox an agent on macOS yet. The agent in this cell runs as you, so it could read this cell's mesh key and your files. a4sx remembers your yes for this cell. You can take it back in the cell's menu."
)

var errMacReducedIsolationRequired = errors.New("mac_reduced_isolation_required")

type macReducedIsolationConsentEntry struct {
	Accepted   bool   `json:"accepted"`
	AcceptedAt string `json:"accepted_at,omitempty"`
}

type macReducedIsolationConsentState struct {
	Cells map[string]macReducedIsolationConsentEntry `json:"cells,omitempty"`
}

func isMacMeshCell(goos, meshID string) bool {
	m := strings.TrimSpace(meshID)
	return goos == "darwin" && m != "" && m != launch.StandaloneMeshDir
}

func macReducedIsolationCellKey(meshID, cellName string) (string, error) {
	m := strings.TrimSpace(meshID)
	c := strings.TrimSpace(cellName)
	if m == "" || m == launch.StandaloneMeshDir {
		return "", errors.New("mesh id is required")
	}
	if err := status.ValidateMeshID(m); err != nil {
		return "", err
	}
	if err := status.ValidateCellName(c); err != nil {
		return "", err
	}
	return m + "/" + c, nil
}

func insertFlagBeforeSeparator(args []string, flag string) []string {
	if slices.Contains(args, flag) {
		return args
	}
	sep := slices.Index(args, "--")
	if sep < 0 {
		return append(append([]string(nil), args...), flag)
	}
	out := make([]string, 0, len(args)+1)
	out = append(out, args[:sep]...)
	out = append(out, flag)
	out = append(out, args[sep:]...)
	return out
}

func readMacReducedIsolationConsent(dir string) macReducedIsolationConsentState {
	if strings.TrimSpace(dir) == "" {
		return macReducedIsolationConsentState{}
	}
	raw, err := readSmallRegularFile(filepath.Join(dir, macReducedIsolationConsentFilename), sidebarStateMaxBytes)
	if err != nil {
		return macReducedIsolationConsentState{}
	}
	var st macReducedIsolationConsentState
	if err := json.Unmarshal(raw, &st); err != nil {
		return macReducedIsolationConsentState{}
	}
	return st
}

func writeMacReducedIsolationConsent(dir string, st macReducedIsolationConsentState) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("state directory is empty")
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writePrivateAtomicJSON(filepath.Join(dir, macReducedIsolationConsentFilename), b)
}

func hasMacReducedIsolationConsentInDir(dir, meshID, cellName string) bool {
	key, err := macReducedIsolationCellKey(meshID, cellName)
	if err != nil {
		return false
	}
	st := readMacReducedIsolationConsent(dir)
	return st.Cells[key].Accepted
}

// HasMacReducedIsolationConsent reports whether the user has consented to pass
// --mesh-reduced-isolation when starting this mesh cell on macOS.
func (u *UI) HasMacReducedIsolationConsent(meshID, cellName string) bool {
	if u == nil {
		return false
	}
	u.sidebarConsentMu.Lock()
	defer u.sidebarConsentMu.Unlock()
	return hasMacReducedIsolationConsentInDir(u.statePrefsDir(), meshID, cellName)
}

// AcceptMacReducedIsolationConsent records per-cell consent to pass
// --mesh-reduced-isolation when starting this mesh cell on macOS.
func (u *UI) AcceptMacReducedIsolationConsent(meshID, cellName string) error {
	if u == nil {
		return errors.New("UI service unavailable")
	}
	key, err := macReducedIsolationCellKey(meshID, cellName)
	if err != nil {
		return err
	}
	u.sidebarConsentMu.Lock()
	defer u.sidebarConsentMu.Unlock()
	dir := u.statePrefsDir()
	st := readMacReducedIsolationConsent(dir)
	if st.Cells == nil {
		st.Cells = map[string]macReducedIsolationConsentEntry{}
	}
	st.Cells[key] = macReducedIsolationConsentEntry{
		Accepted:   true,
		AcceptedAt: u.savedNow().UTC().Format(time.RFC3339),
	}
	return writeMacReducedIsolationConsent(dir, st)
}

// RevokeMacReducedIsolationConsent removes previously granted per-cell consent
// for --mesh-reduced-isolation on macOS.
func (u *UI) RevokeMacReducedIsolationConsent(meshID, cellName string) error {
	if u == nil {
		return errors.New("UI service unavailable")
	}
	key, err := macReducedIsolationCellKey(meshID, cellName)
	if err != nil {
		return err
	}
	u.sidebarConsentMu.Lock()
	defer u.sidebarConsentMu.Unlock()
	dir := u.statePrefsDir()
	st := readMacReducedIsolationConsent(dir)
	if len(st.Cells) == 0 {
		return nil
	}
	delete(st.Cells, key)
	return writeMacReducedIsolationConsent(dir, st)
}

// ListMacReducedIsolationConsents returns sorted meshID/cellName keys that have
// active per-cell macOS reduced-isolation consent.
func (u *UI) ListMacReducedIsolationConsents() []string {
	if u == nil {
		return nil
	}
	u.sidebarConsentMu.Lock()
	defer u.sidebarConsentMu.Unlock()
	st := readMacReducedIsolationConsent(u.statePrefsDir())
	out := make([]string, 0, len(st.Cells))
	for k, v := range st.Cells {
		if v.Accepted {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func (u *UI) macReducedIsolationConsentSet() map[string]bool {
	if u == nil {
		return nil
	}
	u.sidebarConsentMu.Lock()
	defer u.sidebarConsentMu.Unlock()
	st := readMacReducedIsolationConsent(u.statePrefsDir())
	if len(st.Cells) == 0 {
		return nil
	}
	out := make(map[string]bool, len(st.Cells))
	for k, v := range st.Cells {
		if v.Accepted {
			out[k] = true
		}
	}
	return out
}
