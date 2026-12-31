package agyattach

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestAdversarialStoreCrossCellIsolationAndPurgeAllStores verifies that per-cell message stores
// never leak messages across cells under concurrent -race traffic and that PurgeAllStores
// cleanly wipes all stored messages so stale refs cannot be read post-uninstall/post-move.
func TestAdversarialStoreCrossCellIsolationAndPurgeAllStores(t *testing.T) {
	attachDir := t.TempDir()
	const (
		iidA = "ins_IsoCellA01"
		iidB = "ins_IsoCellB02"
	)
	storeA := NewStore(attachDir, iidA)
	storeB := NewStore(attachDir, iidB)

	const perCell = 24
	refsA := make([]string, perCell)
	refsB := make([]string, perCell)
	errs := make(chan error, perCell*2)

	var wg sync.WaitGroup
	for i := 0; i < perCell; i++ {
		i := i
		wg.Add(2)
		go func() {
			defer wg.Done()
			ref, err := storeA.Put(StoredMessage{
				MsgID: fmt.Sprintf("msg-A-%03d", i),
				From:  fmt.Sprintf("peer-alpha-%d", i%2),
				Body:  fmt.Sprintf("secret-for-A-%03d", i),
			})
			if err != nil {
				errs <- fmt.Errorf("storeA.Put(%d): %w", i, err)
				return
			}
			refsA[i] = ref
		}()
		go func() {
			defer wg.Done()
			ref, err := storeB.Put(StoredMessage{
				MsgID: fmt.Sprintf("msg-B-%03d", i),
				From:  fmt.Sprintf("peer-beta-%d", i%2),
				Body:  fmt.Sprintf("secret-for-B-%03d", i),
			})
			if err != nil {
				errs <- fmt.Errorf("storeB.Put(%d): %w", i, err)
				return
			}
			refsB[i] = ref
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Verify strict cross-cell isolation: no ref from A resolves in B and vice versa.
	for i := 0; i < perCell; i++ {
		msgA, err := storeA.ReadMessage(refsA[i])
		if err != nil || !strings.HasPrefix(msgA.Body, "secret-for-A-") {
			t.Fatalf("storeA.ReadMessage(%s) = (%+v, %v), want A secret", refsA[i], msgA, err)
		}
		if _, err := storeB.ReadMessage(refsA[i]); !errors.Is(err, ErrNoLongerAvailable) {
			t.Fatalf("cross-cell leak: storeB.ReadMessage(refA=%s) = %v, want ErrNoLongerAvailable", refsA[i], err)
		}

		msgB, err := storeB.ReadMessage(refsB[i])
		if err != nil || !strings.HasPrefix(msgB.Body, "secret-for-B-") {
			t.Fatalf("storeB.ReadMessage(%s) = (%+v, %v), want B secret", refsB[i], msgB, err)
		}
		if _, err := storeA.ReadMessage(refsB[i]); !errors.Is(err, ErrNoLongerAvailable) {
			t.Fatalf("cross-cell leak: storeA.ReadMessage(refB=%s) = %v, want ErrNoLongerAvailable", refsB[i], err)
		}
	}

	// Purging cell A must not disturb cell B.
	if err := storeA.Purge(); err != nil {
		t.Fatalf("storeA.Purge: %v", err)
	}
	if _, err := storeA.ReadMessage(refsA[0]); !errors.Is(err, ErrNoLongerAvailable) {
		t.Fatalf("storeA still readable after Purge: %v", err)
	}
	if _, err := storeB.ReadMessage(refsB[0]); err != nil {
		t.Fatalf("storeB damaged by storeA.Purge: %v", err)
	}

	// Re-populate A and run PurgeAllStores (simulating uninstall / full teardown).
	refA2, err := storeA.Put(StoredMessage{MsgID: "msg-A-after", From: "peer-alpha", Body: "ephemeral"})
	if err != nil {
		t.Fatalf("storeA re-put: %v", err)
	}
	if err := PurgeAllStores(attachDir); err != nil {
		t.Fatalf("PurgeAllStores: %v", err)
	}
	if _, err := storeA.ReadMessage(refA2); !errors.Is(err, ErrNoLongerAvailable) {
		t.Fatalf("storeA readable after PurgeAllStores: %v", err)
	}
	if _, err := storeB.ReadMessage(refsB[0]); !errors.Is(err, ErrNoLongerAvailable) {
		t.Fatalf("storeB readable after PurgeAllStores: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(attachDir, "cells")); err == nil && len(entries) != 0 {
		t.Fatalf("expected cells dir removed or empty after PurgeAllStores, got %d entries", len(entries))
	}
}

type recordingConcurrentRunner struct {
	mu      sync.Mutex
	records [][]string
}

func (r *recordingConcurrentRunner) RunOutput(_ context.Context, _ string, _ []string) ([]byte, error) {
	return []byte("Usage: agentapi send-message [--title=<title>] [--as-user [--model=<m>]] <recipient_id> <content>\n"), nil
}

func (r *recordingConcurrentRunner) StartAndWait(_ context.Context, _ string, args []string) (bool, error) {
	cp := append([]string(nil), args...)
	r.mu.Lock()
	r.records = append(r.records, cp)
	r.mu.Unlock()
	return true, nil
}

// TestAdversarialDeliveryTargetIsolation verifies concurrent pointer deliveries for two distinct
// conversations never cross-route conversation IDs or leak peer body into argv.
func TestAdversarialDeliveryTargetIsolation(t *testing.T) {
	const (
		convA = "1111aaaa-ec0f-4ed5-943e-5b407f6260a1"
		convB = "2222bbbb-ec0f-4ed5-943e-5b407f6260b2"
	)
	runner := &recordingConcurrentRunner{}
	var wg sync.WaitGroup
	errCh := make(chan error, 80)

	for i := 0; i < 40; i++ {
		i := i
		wg.Add(2)
		go func() {
			defer wg.Done()
			ref := ShortRef(fmt.Sprintf("convA-msg-%03d", i))
			args, err := BuildSendMessageArgs(convA, ref)
			if err != nil {
				errCh <- err
				return
			}
			if _, err := runner.StartAndWait(context.Background(), "/bin/language_server", args); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			ref := ShortRef(fmt.Sprintf("convB-msg-%03d", i))
			args, err := BuildSendMessageArgs(convB, ref)
			if err != nil {
				errCh <- err
				return
			}
			if _, err := runner.StartAndWait(context.Background(), "/bin/language_server", args); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	wantRefsA := map[string]bool{}
	wantRefsB := map[string]bool{}
	for i := 0; i < 40; i++ {
		wantRefsA[ShortRef(fmt.Sprintf("convA-msg-%03d", i))] = true
		wantRefsB[ShortRef(fmt.Sprintf("convB-msg-%03d", i))] = true
	}

	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.records) != 80 {
		t.Fatalf("recorded deliveries = %d, want 80", len(runner.records))
	}
	var countA, countB int
	for _, argv := range runner.records {
		if len(argv) != 5 {
			t.Fatalf("unexpected argv len %d: %q", len(argv), argv)
		}
		targetConv := argv[3]
		ptr := argv[4]
		switch targetConv {
		case convA:
			countA++
			matched := false
			for ref := range wantRefsA {
				if strings.Contains(ptr, ref) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("cross-routed pointer delivered to convA: %q", ptr)
			}
		case convB:
			countB++
			matched := false
			for ref := range wantRefsB {
				if strings.Contains(ptr, ref) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("cross-routed pointer delivered to convB: %q", ptr)
			}
		default:
			t.Fatalf("unexpected target conversation %q", targetConv)
		}
	}
	if countA != 40 || countB != 40 {
		t.Fatalf("delivery counts: convA=%d convB=%d, want 40 and 40", countA, countB)
	}
}
