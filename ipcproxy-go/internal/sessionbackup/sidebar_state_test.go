package sessionbackup

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuildSidebarTreeOwnerDrawingOrder(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	items := []SidebarItemInput{
		{
			ID:        "loose-old",
			Title:     "Quick note",
			UpdatedAt: base.Add(-2 * time.Hour),
		},
		{
			ID:            "proj-b-1",
			Title:         "API cleanup",
			ProjectFolder: "beta-app",
			UpdatedAt:     base.Add(-30 * time.Minute),
			HasUnread:     true,
		},
		{
			ID:            "proj-a-1",
			Title:         "Sidebar state",
			ProjectFolder: "agent-mdx",
			UpdatedAt:     base.Add(-5 * time.Minute),
			IsCell:        true,
			CellName:      "cell-sidebar",
			Program:       ProgramClaudeCode,
		},
		{
			ID:            "pin-second",
			Title:         "Release checklist",
			ProjectFolder: "ops",
			UpdatedAt:     base.Add(-1 * time.Hour),
		},
		{
			ID:            "pin-first",
			Title:         "Owner roadmap",
			ProjectFolder: "agent-mdx",
			UpdatedAt:     base.Add(-3 * time.Hour),
			HasUnread:     true,
			IsCell:        true,
			CellName:      "cell-owner",
		},
		{
			ID:        "loose-new",
			Title:     "Scratchpad",
			UpdatedAt: base.Add(-10 * time.Minute),
		},
	}

	state := NewSidebarState()
	state.Pin("pin-first")
	state.Pin("pin-second")

	tree := BuildSidebarTree(items, state, false)
	if tree.TotalItems != 6 {
		t.Fatalf("TotalItems = %d, want 6", tree.TotalItems)
	}
	if tree.ArchivedCount != 0 {
		t.Fatalf("ArchivedCount = %d, want 0", tree.ArchivedCount)
	}

	// The exact order of the drawing: Pinned -> Project folders (newest activity first) -> No folder.
	wantOrder := []struct {
		kind  string
		title string
	}{
		{SidebarSectionKindPinned, SidebarSectionTitlePinned},
		{SidebarSectionKindFolder, "agent-mdx"},
		{SidebarSectionKindFolder, "beta-app"},
		{SidebarSectionKindNoFolder, SidebarSectionTitleNoFolder},
	}
	if len(tree.Sections) != len(wantOrder) {
		t.Fatalf("len(Sections) = %d, want %d (%+v)", len(tree.Sections), len(wantOrder), tree.Sections)
	}
	for i, want := range wantOrder {
		got := tree.Sections[i]
		if got.Kind != want.kind || got.Title != want.title {
			t.Errorf("section[%d] = (%q, %q), want (%q, %q)", i, got.Kind, got.Title, want.kind, want.title)
		}
	}

	// Pinned preserves user pin order (pin-first before pin-second even though pin-second is newer).
	pinned := tree.Sections[0]
	if pinned.Collapsible {
		t.Errorf("Pinned section should not be collapsible")
	}
	if len(pinned.Items) != 2 || pinned.Items[0].ID != "pin-first" || pinned.Items[1].ID != "pin-second" {
		t.Fatalf("Pinned items = %+v, want [pin-first, pin-second]", pinned.Items)
	}
	if !pinned.Items[0].Pinned || !pinned.Items[0].HasUnread || !pinned.Items[0].IsCell || pinned.Items[0].CellName != "cell-owner" {
		t.Errorf("pin-first metadata not preserved: %+v", pinned.Items[0])
	}

	// Project folders are collapsible and preserve cell / unread flags.
	agentFolder := tree.Sections[1]
	if !agentFolder.Collapsible || agentFolder.Collapsed {
		t.Errorf("agent-mdx folder collapsible=%v collapsed=%v, want true/false", agentFolder.Collapsible, agentFolder.Collapsed)
	}
	if len(agentFolder.Items) != 1 || agentFolder.Items[0].ID != "proj-a-1" {
		t.Fatalf("agent-mdx items = %+v, want [proj-a-1]", agentFolder.Items)
	}
	if !agentFolder.Items[0].IsCell || agentFolder.Items[0].CellName != "cell-sidebar" {
		t.Errorf("proj-a-1 cell fields not preserved: %+v", agentFolder.Items[0])
	}

	// No folder is at the end, sorted newest first.
	noFolder := tree.Sections[3]
	if noFolder.Collapsible {
		t.Errorf("No folder section should not be collapsible")
	}
	if len(noFolder.Items) != 2 || noFolder.Items[0].ID != "loose-new" || noFolder.Items[1].ID != "loose-old" {
		t.Fatalf("No folder items = %+v, want [loose-new, loose-old]", noFolder.Items)
	}
}

func TestBuildSidebarTreeFolderTieBreakByName(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	items := []SidebarItemInput{
		{ID: "z", Title: "Z chat", ProjectFolder: "zebra", UpdatedAt: ts},
		{ID: "a", Title: "A chat", ProjectFolder: "Alpha", UpdatedAt: ts},
		{ID: "m", Title: "M chat", ProjectFolder: "middle", UpdatedAt: ts},
	}

	tree := BuildSidebarTree(items, NewSidebarState(), false)
	if len(tree.Sections) != 3 {
		t.Fatalf("len(Sections) = %d, want 3", len(tree.Sections))
	}
	got := []string{tree.Sections[0].Title, tree.Sections[1].Title, tree.Sections[2].Title}
	want := []string{"Alpha", "middle", "zebra"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("folder[%d] = %q, want %q (all=%v)", i, got[i], want[i], got)
		}
	}
}

func TestBuildSidebarTreeNestedChildrenAndBubbling(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	items := []SidebarItemInput{
		{
			ID:            "parent-old-folder",
			Title:         "Coordinator",
			ProjectFolder: "older-folder",
			UpdatedAt:     base.Add(-4 * time.Hour),
			IsCell:        true,
			CellName:      "coord-1",
		},
		{
			ID:            "child-recent",
			Title:         "Subagent task",
			ProjectFolder: "older-folder",
			ParentID:      "parent-old-folder",
			UpdatedAt:     base, // newest activity overall -> bubbles older-folder above newer-folder!
			HasUnread:     true,
			IsCell:        true,
			CellName:      "worker-1",
		},
		{
			ID:            "grandchild",
			Title:         "Leaf helper",
			ProjectFolder: "older-folder",
			ParentID:      "child-recent",
			UpdatedAt:     base.Add(-1 * time.Minute),
			HasUnread:     true,
		},
		{
			ID:            "other-folder-chat",
			Title:         "Other work",
			ProjectFolder: "newer-folder",
			UpdatedAt:     base.Add(-30 * time.Minute),
		},
		{
			ID:        "orphan-child",
			Title:     "Orphaned subchat",
			ParentID:  "nonexistent-parent",
			UpdatedAt: base.Add(-20 * time.Minute),
		},
		{
			ID:            "pinned-child",
			Title:         "Important child",
			ProjectFolder: "older-folder",
			ParentID:      "parent-old-folder",
			UpdatedAt:     base.Add(-2 * time.Hour),
		},
	}

	state := NewSidebarState()
	state.Pin("pinned-child")

	tree := BuildSidebarTree(items, state, false)
	if tree.TotalItems != 6 {
		t.Fatalf("TotalItems = %d, want 6", tree.TotalItems)
	}
	// Expected sections: Pinned, older-folder (bubbled by child-recent), newer-folder, No folder (orphan-child).
	if len(tree.Sections) != 4 {
		t.Fatalf("len(Sections) = %d, want 4", len(tree.Sections))
	}
	if tree.Sections[0].Kind != SidebarSectionKindPinned || len(tree.Sections[0].Items) != 1 || tree.Sections[0].Items[0].ID != "pinned-child" {
		t.Fatalf("Pinned section = %+v, want [pinned-child]", tree.Sections[0])
	}
	if tree.Sections[1].Title != "older-folder" || tree.Sections[2].Title != "newer-folder" {
		t.Fatalf("folder order = [%q, %q], want [older-folder, newer-folder]", tree.Sections[1].Title, tree.Sections[2].Title)
	}

	olderSec := tree.Sections[1]
	if olderSec.ItemCount != 3 {
		t.Errorf("older-folder ItemCount = %d, want 3 (parent + child + grandchild)", olderSec.ItemCount)
	}
	if len(olderSec.Items) != 1 {
		t.Fatalf("older-folder root items = %d, want 1", len(olderSec.Items))
	}
	parent := olderSec.Items[0]
	if parent.ID != "parent-old-folder" || !parent.IsCell || parent.CellName != "coord-1" {
		t.Fatalf("parent = %+v", parent)
	}
	if len(parent.Children) != 1 || parent.Children[0].ID != "child-recent" {
		t.Fatalf("parent.Children = %+v, want [child-recent]", parent.Children)
	}
	child := parent.Children[0]
	if !child.HasUnread || !child.IsCell || child.CellName != "worker-1" {
		t.Errorf("child metadata lost: %+v", child)
	}
	if len(child.Children) != 1 || child.Children[0].ID != "grandchild" || !child.Children[0].HasUnread {
		t.Errorf("grandchild not nested properly: %+v", child.Children)
	}

	// Orphan child promoted into No folder.
	noFolder := tree.Sections[3]
	if noFolder.Kind != SidebarSectionKindNoFolder || len(noFolder.Items) != 1 || noFolder.Items[0].ID != "orphan-child" {
		t.Errorf("No folder = %+v, want [orphan-child]", noFolder)
	}
}

func TestBuildSidebarTreeCycleSafety(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	items := []SidebarItemInput{
		{ID: "a", Title: "A", ParentID: "b", UpdatedAt: ts},
		{ID: "b", Title: "B", ParentID: "a", UpdatedAt: ts.Add(-time.Minute)},
		{ID: "self", Title: "Self", ParentID: "self", UpdatedAt: ts.Add(-2 * time.Minute)},
	}

	tree := BuildSidebarTree(items, NewSidebarState(), false)
	if tree.TotalItems != 3 {
		t.Fatalf("TotalItems = %d, want 3 (no items dropped on cycle)", tree.TotalItems)
	}
	if len(tree.Sections) != 1 || len(tree.Sections[0].Items) != 3 {
		t.Fatalf("expected all 3 cyclic/self-parent items promoted to top-level, got %+v", tree.Sections)
	}
}

func TestSidebarStateMutationsAndTreeEffects(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
	items := []SidebarItemInput{
		{ID: "c1", Title: "Original One", ProjectFolder: "alpha", UpdatedAt: base},
		{ID: "c2", Title: "Original Two", ProjectFolder: "alpha", UpdatedAt: base.Add(-time.Minute)},
		{ID: "c3", Title: "Original Three", ProjectFolder: "beta", UpdatedAt: base.Add(-2 * time.Minute)},
	}

	state := NewSidebarState()

	// Pin / Unpin.
	state.Pin("c2")
	state.Pin("c1")
	state.Pin("c2") // duplicate ignored
	if len(state.Pinned) != 2 || state.Pinned[0] != "c2" || state.Pinned[1] != "c1" {
		t.Fatalf("Pinned = %v, want [c2 c1]", state.Pinned)
	}
	state.Unpin("c2")
	if len(state.Pinned) != 1 || state.Pinned[0] != "c1" {
		t.Fatalf("after Unpin(c2), Pinned = %v, want [c1]", state.Pinned)
	}

	// Rename.
	state.Rename("c1", "Custom Pinned Title")
	state.Rename("c2", "Temp Name")
	state.Rename("c2", "") // clears custom rename

	// MoveToSection: move c2 from alpha to beta, and c3 from beta to No folder.
	state.MoveToSection("c2", "beta")
	state.MoveToSection("c3", "No folder")

	// ToggleFolderCollapsed.
	if collapsed := state.ToggleFolderCollapsed("beta"); !collapsed {
		t.Fatalf("first ToggleFolderCollapsed(beta) = false, want true")
	}

	tree := BuildSidebarTree(items, state, false)
	if len(tree.Sections) != 3 {
		t.Fatalf("len(Sections) = %d, want 3 (Pinned, beta, No folder)", len(tree.Sections))
	}

	// Pinned has c1 with custom title and preserved OriginalTitle.
	c1 := tree.Sections[0].Items[0]
	if c1.ID != "c1" || c1.Title != "Custom Pinned Title" || c1.OriginalTitle != "Original One" {
		t.Errorf("renamed c1 = %+v", c1)
	}

	// beta folder is collapsed and contains c2 with reverted original title.
	betaSec := tree.Sections[1]
	if betaSec.Kind != SidebarSectionKindFolder || betaSec.Title != "beta" || !betaSec.Collapsed {
		t.Errorf("beta section = %+v, want collapsed folder 'beta'", betaSec)
	}
	if len(betaSec.Items) != 1 || betaSec.Items[0].ID != "c2" || betaSec.Items[0].Title != "Original Two" || betaSec.Items[0].OriginalTitle != "" {
		t.Errorf("moved c2 = %+v", betaSec.Items)
	}

	// No folder contains c3.
	noFolderSec := tree.Sections[2]
	if noFolderSec.Kind != SidebarSectionKindNoFolder || len(noFolderSec.Items) != 1 || noFolderSec.Items[0].ID != "c3" {
		t.Errorf("No folder section = %+v, want [c3]", noFolderSec)
	}

	// Toggle collapsed back off.
	if collapsed := state.ToggleFolderCollapsed("beta"); collapsed {
		t.Fatalf("second ToggleFolderCollapsed(beta) = true, want false")
	}
	tree2 := BuildSidebarTree(items, state, false)
	if tree2.Sections[1].Collapsed {
		t.Errorf("beta section should now be expanded")
	}

	// Archive / Unarchive.
	state.Archive("c3")
	treeHidden := BuildSidebarTree(items, state, false)
	if treeHidden.TotalItems != 2 || treeHidden.ArchivedCount != 1 {
		t.Fatalf("archived hidden: TotalItems=%d ArchivedCount=%d, want 2/1", treeHidden.TotalItems, treeHidden.ArchivedCount)
	}
	if len(treeHidden.Sections) != 2 {
		t.Fatalf("archived hidden: len(Sections)=%d, want 2 (No folder omitted when empty)", len(treeHidden.Sections))
	}

	treeShown := BuildSidebarTree(items, state, true)
	if treeShown.TotalItems != 3 || treeShown.ArchivedCount != 1 {
		t.Fatalf("archived shown: TotalItems=%d ArchivedCount=%d, want 3/1", treeShown.TotalItems, treeShown.ArchivedCount)
	}
	if !treeShown.Sections[2].Items[0].Archived {
		t.Errorf("expected c3.Archived == true when includeArchived=true")
	}

	state.Unarchive("c3")
	treeRestored := BuildSidebarTree(items, state, false)
	if treeRestored.TotalItems != 3 || treeRestored.ArchivedCount != 0 {
		t.Fatalf("after Unarchive: TotalItems=%d ArchivedCount=%d, want 3/0", treeRestored.TotalItems, treeRestored.ArchivedCount)
	}
}

func TestSidebarStateStoreAtomicPersistence(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "nested", "sidebar-private")
	store := NewSidebarStateStore(dir)

	// Missing file loads cleanly as empty initialized state.
	initial, err := store.Load()
	if err != nil {
		t.Fatalf("Load missing file: %v", err)
	}
	if len(initial.Pinned) != 0 || initial.Renamed == nil || initial.SectionOverrides == nil || initial.CollapsedFolders == nil || initial.Archived == nil {
		t.Fatalf("unexpected initial state: %+v", initial)
	}

	// Persist mutations via store methods.
	if _, err := store.Pin("chat-1"); err != nil {
		t.Fatalf("Pin: %v", err)
	}
	if _, err := store.Pin("chat-2"); err != nil {
		t.Fatalf("Pin: %v", err)
	}
	if _, err := store.Unpin("chat-1"); err != nil {
		t.Fatalf("Unpin: %v", err)
	}
	if _, err := store.Rename("chat-2", "My Renamed Chat"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := store.MoveToSection("chat-3", "project-x"); err != nil {
		t.Fatalf("MoveToSection: %v", err)
	}
	if _, err := store.ToggleFolderCollapsed("project-x"); err != nil {
		t.Fatalf("ToggleFolderCollapsed: %v", err)
	}
	if _, err := store.Archive("chat-4"); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if _, err := store.Archive("chat-5"); err != nil {
		t.Fatalf("Archive: %v", err)
	}
	if _, err := store.Unarchive("chat-5"); err != nil {
		t.Fatalf("Unarchive: %v", err)
	}

	// Reload from a fresh store instance pointed at the same directory.
	reloaded, err := NewSidebarStateStore(dir).Load()
	if err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	if len(reloaded.Pinned) != 1 || reloaded.Pinned[0] != "chat-2" {
		t.Errorf("reloaded.Pinned = %v, want [chat-2]", reloaded.Pinned)
	}
	if reloaded.Renamed["chat-2"] != "My Renamed Chat" {
		t.Errorf("reloaded.Renamed = %v", reloaded.Renamed)
	}
	if reloaded.SectionOverrides["chat-3"] != "project-x" {
		t.Errorf("reloaded.SectionOverrides = %v", reloaded.SectionOverrides)
	}
	if !reloaded.CollapsedFolders["project-x"] {
		t.Errorf("reloaded.CollapsedFolders = %v", reloaded.CollapsedFolders)
	}
	if !reloaded.Archived["chat-4"] || reloaded.Archived["chat-5"] {
		t.Errorf("reloaded.Archived = %v", reloaded.Archived)
	}

	// Verify private permissions on Unix and no leftover .tmp files.
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("dir perm = %#o, want private (no group/other bits)", perm)
		}
		fileInfo, err := os.Stat(store.Path())
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("file perm = %#o, want private (no group/other bits)", perm)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("unexpected leftover temp file: %s", e.Name())
		}
	}
}

func TestSidebarStateStoreCorruptAndSymlinkRejected(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := NewSidebarStateStore(dir)
	if err := os.WriteFile(store.Path(), []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrCorruptSidebarState) {
		t.Fatalf("Load corrupt = %v, want ErrCorruptSidebarState", err)
	}

	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		target := filepath.Join(symDir, "target.json")
		if err := os.WriteFile(target, []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		symStore := NewSidebarStateStore(symDir)
		if err := os.Symlink(target, symStore.Path()); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := symStore.Load(); err == nil {
			t.Fatalf("expected symlink sidebar-state.json to be rejected by pf.OpenRegularRead")
		}
	}
}

func TestSidebarStateStoreConcurrentUpdates(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := NewSidebarStateStore(dir)

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := "chat-" + string(rune('a'+i))
			if _, err := store.Pin(id); err != nil {
				errs <- err
				return
			}
			if _, err := store.Rename(id, "Title "+id); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent update error: %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load after concurrent updates: %v", err)
	}
	if len(got.Pinned) != 8 || len(got.Renamed) != 8 {
		t.Fatalf("after 8 concurrent pin+rename: pinned=%d renamed=%d, want 8/8", len(got.Pinned), len(got.Renamed))
	}
}
