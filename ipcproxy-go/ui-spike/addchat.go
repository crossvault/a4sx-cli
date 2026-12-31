package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Test hooks for isolated add-a-chat unit tests.
var (
	discoverOpenChatsFn = status.DiscoverOpenChats
	addOpenChatFn       = func(r *status.ActionRunner, ctx context.Context, req status.AddChatRequest) status.AddChatResult {
		return status.AddOpenChat(ctx, r, req)
	}
)

// OpenChats returns live unattached local chats (Claude Code, Antigravity, and any other detected sessions)
// for the "+ Add a chat" modal.
func (u *UI) OpenChats() status.OpenChatsView {
	return discoverOpenChatsFn()
}

// cellNamesInMeshChecked returns the lowercase cell names known in meshID from the latest snapshot.
// It fails closed when the snapshot is missing or Errors["cells"] is non-empty.
func (u *UI) cellNamesInMeshChecked(meshID string) ([]string, error) {
	if u == nil {
		return nil, errors.New(status.TextCouldntCheckCellsRetry)
	}
	return status.CellNamesInMeshFromSnapshotChecked(u.Snapshot(), meshID)
}

// cellNamesInMesh returns the lowercase cell names known in meshID from the latest snapshot.
func (u *UI) cellNamesInMesh(meshID string) []string {
	if u == nil {
		return nil
	}
	return status.CellNamesInMeshFromSnapshot(u.Snapshot(), meshID)
}

func (u *UI) cellNameTakenInMesh(meshID, cellName string) bool {
	return status.CellNameExistsInList(u.cellNamesInMesh(meshID), cellName)
}

// AddOpenChat attaches an open local chat to meshID in one click and refreshes the snapshot on success.
func (u *UI) AddOpenChat(pid, sessionID, harness, meshID, cellName string) status.AddChatResult {
	if cName := strings.TrimSpace(cellName); cName != "" {
		existing, err := u.cellNamesInMeshChecked(meshID)
		if err != nil {
			prog, _ := status.ProgramDisplayName(harness)
			return status.AddChatResult{
				OK:       false,
				Status:   status.ActionStatusError,
				CellName: cName,
				MeshID:   strings.TrimSpace(meshID),
				Program:  prog,
				Summary:  status.TextCouldntCheckCellsRetry,
				Error:    status.TextCouldntCheckCellsRetry,
			}
		}
		if status.CellNameExistsInList(existing, cName) {
			prog, _ := status.ProgramDisplayName(harness)
			return status.AddChatResult{
				OK:       false,
				Status:   status.ActionStatusError,
				CellName: cName,
				MeshID:   strings.TrimSpace(meshID),
				Program:  prog,
				Summary:  status.TextCellNameTaken,
				Error:    status.TextCellNameTakenDetail,
			}
		}
	}
	ctx, done := u.beginActionCtx()
	defer done()
	res := addOpenChatFn(u.actionRunner(), ctx, status.AddChatRequest{
		PID:       pid,
		SessionID: sessionID,
		Harness:   harness,
		MeshID:    meshID,
		CellName:  cellName,
	})
	if res.OK {
		u.refresh()
	}
	return res
}

// CancelAddChat keeps a chat whose approval is still open from being added.
func (u *UI) CancelAddChat(harness, sessionID, verifyURL string) status.CancelAddChatResult {
	res := status.CancelAddChat(harness, sessionID, verifyURL)
	if res.Added {
		u.refresh()
	}
	return res
}

// AddChatHandler exposes the "+ Add a chat" open-chat discovery and attach endpoints over HTTP:
//   - GET  /open   -> JSON status.OpenChatsView
//   - POST /attach -> JSON status.AddChatResult
func (u *UI) AddChatHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeAddChatJSON(w, http.StatusOK, u.OpenChats())
	})
	mux.HandleFunc("/attach", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req status.AddChatRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if _, err := dec.Token(); err != io.EOF {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		res := u.AddOpenChat(req.PID, req.SessionID, req.Harness, req.MeshID, req.CellName)
		writeAddChatJSON(w, http.StatusOK, res)
	})
	return mux
}

func writeAddChatJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
