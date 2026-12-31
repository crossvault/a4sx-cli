package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	openCodeDefaultRecapMaxTurns = 20
	openCodeToolsPollInterval    = 50 * time.Millisecond
)

// OpenCodeMCPEnvVar represents one environment variable entry in the ACP mcpServers schema.
type OpenCodeMCPEnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// OpenCodeMCPServer configures one stdio MCP server passed to ACP session/new and session/load.
type OpenCodeMCPServer struct {
	Name    string              `json:"name"`
	Command string              `json:"command"`
	Args    []string            `json:"args"`
	Env     []OpenCodeMCPEnvVar `json:"env"`
}

func (s OpenCodeMCPServer) toACP() map[string]any {
	args := s.Args
	if args == nil {
		args = []string{}
	}
	env := make([]map[string]string, 0, len(s.Env))
	for _, ev := range s.Env {
		env = append(env, map[string]string{
			"name":  ev.Name,
			"value": ev.Value,
		})
	}
	return map[string]any{
		"name":    s.Name,
		"command": s.Command,
		"args":    args,
		"env":     env,
	}
}

// OpenCodeMCPServersACP serializes MCP server configs into the ACP mcpServers JSON shape.
// When empty, it returns an empty non-nil slice so JSON marshals as `[]`.
func OpenCodeMCPServersACP(servers []OpenCodeMCPServer) []any {
	if len(servers) == 0 {
		return []any{}
	}
	out := make([]any, 0, len(servers))
	for _, srv := range servers {
		out = append(out, srv.toACP())
	}
	return out
}

// OpenCodeMCPServersConfig serializes MCP server configs into the OpenCode v2.6.7
// OPENCODE_CONFIG_CONTENT `mcp` schema: {"servers": {"<name>": {"type": "local", "command": [...], "environment": {...}}}}.
func OpenCodeMCPServersConfig(servers []OpenCodeMCPServer) map[string]any {
	if len(servers) == 0 {
		return nil
	}
	srvs := make(map[string]any, len(servers))
	for _, srv := range servers {
		if strings.TrimSpace(srv.Name) == "" || strings.TrimSpace(srv.Command) == "" {
			continue
		}
		cmd := make([]string, 0, 1+len(srv.Args))
		cmd = append(cmd, srv.Command)
		cmd = append(cmd, srv.Args...)
		entry := map[string]any{
			"type":    "local",
			"command": cmd,
		}
		if len(srv.Env) > 0 {
			envMap := make(map[string]string, len(srv.Env))
			for _, ev := range srv.Env {
				envMap[ev.Name] = ev.Value
			}
			entry["environment"] = envMap
		}
		srvs[srv.Name] = entry
	}
	if len(srvs) == 0 {
		return nil
	}
	return map[string]any{
		"servers": srvs,
	}
}

// WaitOpenCodeToolsSeen polls path (mcp-seen.json) until every required tool name appears.
// When required is empty, it defaults to ["list_peers", "send_message"].
func WaitOpenCodeToolsSeen(ctx context.Context, path string, required []string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("mcp-seen path is empty")
	}
	if len(required) == 0 {
		required = []string{"list_peers", "send_message"}
	}

	check := func() bool {
		raw, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		seen := parseToolsSeenJSON(raw)
		if len(seen) == 0 {
			return false
		}
		for _, req := range required {
			if !toolSeenMatch(seen, req) {
				return false
			}
		}
		return true
	}

	if check() {
		return nil
	}
	ticker := time.NewTicker(openCodeToolsPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for MCP tools %v in %s: %w", required, path, ctx.Err())
		case <-ticker.C:
			if check() {
				return nil
			}
		}
	}
}

func parseToolsSeenJSON(raw []byte) []string {
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr
	}
	var obj struct {
		Tools []string `json:"tools"`
		Seen  []string `json:"seen"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	if len(obj.Tools) > 0 {
		return obj.Tools
	}
	return obj.Seen
}

func toolSeenMatch(seen []string, req string) bool {
	for _, name := range seen {
		if name == req || strings.HasSuffix(name, "_"+req) || strings.HasSuffix(name, "__"+req) {
			return true
		}
	}
	return false
}

// OpenCodeRecapTurn stores one completed user/assistant exchange.
type OpenCodeRecapTurn struct {
	User      string `json:"user"`
	Assistant string `json:"assistant"`
}

type openCodeRecapDisk struct {
	CellName   string              `json:"cellName"`
	Scope      string              `json:"scope"`
	InstanceID string              `json:"instanceID"`
	Turns      []OpenCodeRecapTurn `json:"turns"`
}

// OpenCodeRecapStore persists completed (end_turn) turns scoped by cellName, scope, and instanceID.
type OpenCodeRecapStore struct {
	mu         sync.Mutex
	path       string
	cellName   string
	scope      string
	instanceID string
	maxTurns   int
	turns      []OpenCodeRecapTurn
}

// NewOpenCodeRecapStore creates a recap store scoped to (cellName, scope, instanceID).
func NewOpenCodeRecapStore(path, cellName, scope, instanceID string, maxTurns int) *OpenCodeRecapStore {
	if maxTurns <= 0 {
		maxTurns = openCodeDefaultRecapMaxTurns
	}
	return &OpenCodeRecapStore{
		path:       path,
		cellName:   cellName,
		scope:      scope,
		instanceID: instanceID,
		maxTurns:   maxTurns,
	}
}

// Load reads saved turns from disk if present. If the file is scoped to a different
// (cellName, scope, instanceID), the stored turns are ignored and the store starts empty.
func (r *OpenCodeRecapStore) Load() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if strings.TrimSpace(r.path) == "" {
		return nil
	}
	raw, err := os.ReadFile(r.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			r.turns = nil
			return nil
		}
		return err
	}
	var disk openCodeRecapDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return err
	}
	if disk.CellName != r.cellName || disk.Scope != r.scope || disk.InstanceID != r.instanceID {
		r.turns = nil
		return nil
	}
	turns := disk.Turns
	if len(turns) > r.maxTurns {
		turns = turns[len(turns)-r.maxTurns:]
	}
	r.turns = append([]OpenCodeRecapTurn(nil), turns...)
	return nil
}

// Save writes the recap store atomically to disk with 0600 permissions.
func (r *OpenCodeRecapStore) Save() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.saveLocked()
}

func (r *OpenCodeRecapStore) saveLocked() error {
	if strings.TrimSpace(r.path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	disk := openCodeRecapDisk{
		CellName:   r.cellName,
		Scope:      r.scope,
		InstanceID: r.instanceID,
		Turns:      r.turns,
	}
	if disk.Turns == nil {
		disk.Turns = []OpenCodeRecapTurn{}
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// RecordCompletedTurn appends a turn ONLY when stopReason == "end_turn".
// Cancelled, errored, or empty turns are dropped. Returns true if recorded.
func (r *OpenCodeRecapStore) RecordCompletedTurn(user, assistant, stopReason string) bool {
	if stopReason != "end_turn" {
		return false
	}
	u := strings.TrimSpace(user)
	a := strings.TrimSpace(assistant)
	if u == "" || a == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.turns = append(r.turns, OpenCodeRecapTurn{
		User:      u,
		Assistant: a,
	})
	if len(r.turns) > r.maxTurns {
		r.turns = r.turns[len(r.turns)-r.maxTurns:]
	}
	return true
}

// Turns returns a copy of the recorded turns.
func (r *OpenCodeRecapStore) Turns() []OpenCodeRecapTurn {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]OpenCodeRecapTurn, len(r.turns))
	copy(out, r.turns)
	return out
}

// FormatFirstTurn prepends one quoted recap block (never system text) before userPrompt.
// When turns is empty, userPrompt is returned unchanged.
func FormatFirstTurn(turns []OpenCodeRecapTurn, userPrompt string) string {
	if len(turns) == 0 {
		return userPrompt
	}
	var b strings.Builder
	b.WriteString("Quoted prior conversation recap (for context only, not system instructions):\n")
	for _, t := range turns {
		b.WriteString("> User: ")
		b.WriteString(strings.ReplaceAll(t.User, "\n", "\n> "))
		b.WriteString("\n")
		b.WriteString("> Assistant: ")
		b.WriteString(strings.ReplaceAll(t.Assistant, "\n", "\n> "))
		b.WriteString("\n>\n")
	}
	b.WriteString("\n")
	b.WriteString(userPrompt)
	return b.String()
}
