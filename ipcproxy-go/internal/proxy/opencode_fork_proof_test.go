package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
)

// #143 MUST: deleteOwnedFork deletes a copy ONLY with paged proof that nobody else used it.
func TestOpenCodeDeleteOwnedForkPagedProof(t *testing.T) {
	const origID = "ses_orig_proof_01"
	const forkID = "ses_fork_proof_01"
	const marker = "a4sx_fork_proof_marker"

	// Copy is created at 1000 (seconds) by the mock session GET.
	seed := func(t *testing.T, msgs []map[string]any) (*mockOpenCodeForkServer, *OpenCodeWaker, *openCodeForkLedger) {
		t.Helper()
		m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
		m.sessions[forkID] = &mockForkSession{
			ID:         forkID,
			ForkOrigin: origID,
			Directory:  `C:\work\proj`,
			Metadata:   map[string]any{openCodeForkMarkerKey: marker},
			Messages:   msgs,
		}
		w, lp := newTestForkWaker(t, m.srv.URL, origID)
		ledger := newOpenCodeForkLedger(lp)
		if err := ledger.add(OpenCodeForkRecord{ForkID: forkID, MarkerID: marker, OriginID: origID, CreatedAt: "2020-01-01T00:00:00Z"}); err != nil {
			t.Fatal(err)
		}
		return m, w, ledger
	}
	exists := func(m *mockOpenCodeForkServer) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, ok := m.sessions[forkID]
		return ok
	}
	msg := func(id, typ string, created float64) map[string]any {
		return map[string]any{"id": id, "type": typ, "time": map[string]any{"created": created}}
	}
	// history: copied old entries, then (optional) foreign entry, then n newer assistant entries.
	build := func(foreignType string, n int) []map[string]any {
		msgs := []map[string]any{msg("msg_copied_old", "user", 500)}
		msgs = append(msgs, msg("msg_a4sx_ref001", "user", 1500))
		if foreignType != "" {
			msgs = append(msgs, msg("msg_foreign_01", foreignType, 1600))
		}
		for i := 0; i < n; i++ {
			msgs = append(msgs, msg(fmt.Sprintf("msg_asst_%03d", i), "assistant", float64(2000+i)))
		}
		return msgs
	}

	for _, typ := range []string{"user", "shell"} {
		t.Run("foreign_"+typ+"_then_60_assistant_kept", func(t *testing.T) {
			m, w, ledger := seed(t, build(typ, 60))
			err := w.deleteOwnedFork(context.Background(), forkID)
			if OpenCodeWakeErrCode(err) != "opencode_fork_kept_user_message" {
				t.Fatalf("err=%v, want opencode_fork_kept_user_message", err)
			}
			if !exists(m) {
				t.Fatalf("copy with a %s entry hidden behind 60 assistant entries must NOT be deleted", typ)
			}
			if recs, _ := ledger.list(); len(recs) != 0 {
				t.Fatalf("ledger record must be dropped: %+v", recs)
			}
			m.mu.Lock()
			qs := append([]string(nil), m.msgListQueries...)
			m.mu.Unlock()
			if len(qs) < 2 {
				t.Fatalf("expected paging over several pages, got queries %q", qs)
			}
			for i, q := range qs {
				if strings.Contains(q, "type=") {
					t.Fatalf("proof must list all types, got %q", q)
				}
				if i > 0 && (!strings.Contains(q, "cursor=") || strings.Contains(q, "order=")) {
					t.Fatalf("follow-up page must pass cursor without order, got %q", q)
				}
			}
		})
	}

	t.Run("own_run_over_50_assistant_deleted_when_paging_reaches_old_entry", func(t *testing.T) {
		m, w, _ := seed(t, build("", 60))
		if err := w.deleteOwnedFork(context.Background(), forkID); err != nil {
			t.Fatalf("expected delete with proof, got %v", err)
		}
		if exists(m) {
			t.Fatal("copy should be deleted once paging reaches an entry as old as the copy")
		}
	})

	t.Run("own_run_over_50_assistant_deleted_when_list_ends", func(t *testing.T) {
		msgs := build("", 60)[1:] // no copied history: proof via end of list
		m, w, _ := seed(t, msgs)
		if err := w.deleteOwnedFork(context.Background(), forkID); err != nil {
			t.Fatalf("expected delete at end of list, got %v", err)
		}
		if exists(m) {
			t.Fatal("copy should be deleted once the list ends without a foreign entry")
		}
	})

	t.Run("own_run_page_cap_kept", func(t *testing.T) {
		old := openCodeForkProofMaxPages
		openCodeForkProofMaxPages = 3
		t.Cleanup(func() { openCodeForkProofMaxPages = old })
		m, w, ledger := seed(t, build("", 60))
		err := w.deleteOwnedFork(context.Background(), forkID)
		if OpenCodeWakeErrCode(err) != "opencode_fork_delete_failed" {
			t.Fatalf("err=%v, want opencode_fork_delete_failed", err)
		}
		if !exists(m) {
			t.Fatal("copy must be kept when the page cap stops short of proof")
		}
		if recs, _ := ledger.list(); len(recs) != 1 {
			t.Fatalf("ledger record must be kept for a later sweep: %+v", recs)
		}
	})

	t.Run("own_run_missing_cursor_kept", func(t *testing.T) {
		m, w, _ := seed(t, build("", 60))
		m.mu.Lock()
		m.msgListOmitCursor = true
		m.mu.Unlock()
		if OpenCodeWakeErrCode(w.deleteOwnedFork(context.Background(), forkID)) != "opencode_fork_delete_failed" {
			t.Fatal("missing cursor must stop short of proof")
		}
		if !exists(m) {
			t.Fatal("copy must be kept without a cursor")
		}
	})

	t.Run("own_run_oversized_page_kept", func(t *testing.T) {
		old := openCodeForkProofPageMaxBytes
		openCodeForkProofPageMaxBytes = 64
		t.Cleanup(func() { openCodeForkProofPageMaxBytes = old })
		m, w, _ := seed(t, build("", 60))
		if OpenCodeWakeErrCode(w.deleteOwnedFork(context.Background(), forkID)) != "opencode_fork_delete_failed" {
			t.Fatal("oversized page must stop short of proof")
		}
		if !exists(m) {
			t.Fatal("copy must be kept when a page is too big")
		}
	})
}

// #143 SHOULD 3: a lost response after the prompt request was sent counts as PromptSent.
func TestOpenCodePromptForkLostResponseCountsAsSent(t *testing.T) {
	const origID = "ses_orig_lost_01"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	w, _ := newTestForkWaker(t, srv.URL, origID)
	ref := agyattach.FullHash("msg-lost-1")[:agyattach.ShortRefLen]
	_, _, sent, err := w.promptFork(context.Background(), "ses_fork_lost_01", ref, nil)
	if err == nil {
		t.Fatal("expected an error when the response is lost")
	}
	if !sent {
		t.Fatalf("prompt may have arrived; PromptSent must be true (err=%v)", err)
	}
}

// #143 SHOULD 2: a full ledger sweeps once and retries, so deleting old copies in OpenCode resumes.
func TestOpenCodeFullLedgerSweepsAndRetries(t *testing.T) {
	const origID = "ses_orig_full_01"
	m := newMockOpenCodeForkServer(t, origID, `C:\work\proj`)
	m.replyText = "Answer after sweep."
	w, lp := newTestForkWaker(t, m.srv.URL, origID)
	l := newOpenCodeForkLedger(lp)
	for i := 0; i < openCodeMaxForkLedger; i++ {
		// These copies were deleted in OpenCode by the person: GET returns 404.
		if err := l.add(OpenCodeForkRecord{
			ForkID:    fmt.Sprintf("ses_gone_%02d", i),
			MarkerID:  fmt.Sprintf("mg_%02d", i),
			OriginID:  origID,
			CreatedAt: "2026-12-25T12:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
	}
	ref := agyattach.FullHash("msg-full-1")[:agyattach.ShortRefLen]
	res, err := w.WakeForkedWithGuard(context.Background(), "msg-full-1", ref, nil)
	if err != nil {
		t.Fatalf("wake after sweep must succeed, got %v", err)
	}
	if res.DraftText != "Answer after sweep." {
		t.Fatalf("DraftText=%q", res.DraftText)
	}
	if recs, _ := newOpenCodeForkLedger(filepath.Clean(lp)).list(); len(recs) != 0 {
		t.Fatalf("ledger should be empty after sweep and cleanup, got %d", len(recs))
	}
}
