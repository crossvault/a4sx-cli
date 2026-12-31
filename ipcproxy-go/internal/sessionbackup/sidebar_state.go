package sessionbackup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	sidebarStateSchemaVersion = 1

	// SidebarStateFileName is the private JSON file storing local sidebar UI state.
	SidebarStateFileName = "sidebar-state.json"
	sidebarStateLockName = "sidebar-state.lock"

	// SidebarSectionKindPinned identifies the top Pinned section.
	SidebarSectionKindPinned = "pinned"
	// SidebarSectionKindFolder identifies a collapsible project folder section.
	SidebarSectionKindFolder = "folder"
	// SidebarSectionKindNoFolder identifies the trailing No folder section.
	SidebarSectionKindNoFolder = "no_folder"

	// SidebarSectionTitlePinned is the heading for the Pinned section.
	SidebarSectionTitlePinned = "Pinned"
	// SidebarSectionTitleNoFolder is the heading for the No folder section.
	SidebarSectionTitleNoFolder = "No folder"

	// SidebarOverrideNoFolder forces an item into the No folder section when set in SectionOverrides.
	SidebarOverrideNoFolder = "no_folder"
)

// ErrCorruptSidebarState is returned when sidebar-state.json cannot be parsed.
var ErrCorruptSidebarState = errors.New("corrupt sidebar state")

// SidebarState holds private local sidebar organization preferences for one user.
// All fields are local-only and never synchronized over the mesh automatically.
type SidebarState struct {
	Version          int               `json:"version,omitempty"`
	Pinned           []string          `json:"pinned,omitempty"`
	Renamed          map[string]string `json:"renamed,omitempty"`
	SectionOverrides map[string]string `json:"section_overrides,omitempty"`
	CollapsedFolders map[string]bool   `json:"collapsed_folders,omitempty"`
	Archived         map[string]bool   `json:"archived,omitempty"`
}

// NewSidebarState returns an initialized, empty SidebarState.
func NewSidebarState() SidebarState {
	return SidebarState{
		Version:          sidebarStateSchemaVersion,
		Pinned:           []string{},
		Renamed:          map[string]string{},
		SectionOverrides: map[string]string{},
		CollapsedFolders: map[string]bool{},
		Archived:         map[string]bool{},
	}
}

// Clone returns a deep copy of SidebarState with initialized maps and slices.
func (s SidebarState) Clone() SidebarState {
	out := NewSidebarState()
	if s.Version > 0 {
		out.Version = s.Version
	}
	if len(s.Pinned) > 0 {
		out.Pinned = make([]string, len(s.Pinned))
		copy(out.Pinned, s.Pinned)
	}
	for k, v := range s.Renamed {
		out.Renamed[k] = v
	}
	for k, v := range s.SectionOverrides {
		out.SectionOverrides[k] = v
	}
	for k, v := range s.CollapsedFolders {
		out.CollapsedFolders[k] = v
	}
	for k, v := range s.Archived {
		out.Archived[k] = v
	}
	return out
}

func (s *SidebarState) ensureInit() {
	if s.Version <= 0 {
		s.Version = sidebarStateSchemaVersion
	}
	if s.Pinned == nil {
		s.Pinned = []string{}
	}
	if s.Renamed == nil {
		s.Renamed = map[string]string{}
	}
	if s.SectionOverrides == nil {
		s.SectionOverrides = map[string]string{}
	}
	if s.CollapsedFolders == nil {
		s.CollapsedFolders = map[string]bool{}
	}
	if s.Archived == nil {
		s.Archived = map[string]bool{}
	}
}

func (s *SidebarState) normalize() {
	s.ensureInit()
	seen := make(map[string]struct{}, len(s.Pinned))
	cleanPinned := make([]string, 0, len(s.Pinned))
	for _, raw := range s.Pinned {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleanPinned = append(cleanPinned, id)
	}
	s.Pinned = cleanPinned

	cleanRenamed := make(map[string]string, len(s.Renamed))
	for rawID, rawTitle := range s.Renamed {
		id := strings.TrimSpace(rawID)
		title := strings.TrimSpace(rawTitle)
		if id == "" || title == "" {
			continue
		}
		cleanRenamed[id] = title
	}
	s.Renamed = cleanRenamed

	cleanOverrides := make(map[string]string, len(s.SectionOverrides))
	for rawID, rawSection := range s.SectionOverrides {
		id := strings.TrimSpace(rawID)
		section := strings.TrimSpace(rawSection)
		if id == "" || section == "" {
			continue
		}
		cleanOverrides[id] = section
	}
	s.SectionOverrides = cleanOverrides

	cleanCollapsed := make(map[string]bool, len(s.CollapsedFolders))
	for rawKey, collapsed := range s.CollapsedFolders {
		key := strings.TrimSpace(rawKey)
		if key == "" || !collapsed {
			continue
		}
		cleanCollapsed[key] = true
	}
	s.CollapsedFolders = cleanCollapsed

	cleanArchived := make(map[string]bool, len(s.Archived))
	for rawID, archived := range s.Archived {
		id := strings.TrimSpace(rawID)
		if id == "" || !archived {
			continue
		}
		cleanArchived[id] = true
	}
	s.Archived = cleanArchived
}

// Pin adds id to the Pinned list if not already present, preserving existing pin order.
func (s *SidebarState) Pin(id string) {
	s.ensureInit()
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	for _, existing := range s.Pinned {
		if existing == id {
			return
		}
	}
	s.Pinned = append(s.Pinned, id)
}

// Unpin removes id from the Pinned list, preserving relative order of other pinned items.
func (s *SidebarState) Unpin(id string) {
	s.ensureInit()
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	out := s.Pinned[:0]
	for _, existing := range s.Pinned {
		if existing != id {
			out = append(out, existing)
		}
	}
	s.Pinned = out
}

// Rename sets a custom display title for id. An empty title clears the custom rename.
func (s *SidebarState) Rename(id, title string) {
	s.ensureInit()
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	title = strings.TrimSpace(title)
	if title == "" {
		delete(s.Renamed, id)
		return
	}
	s.Renamed[id] = title
}

// MoveToSection overrides the project folder section for id.
// An empty section clears the override; SidebarOverrideNoFolder (or "No folder")
// moves the item to the trailing No folder section.
func (s *SidebarState) MoveToSection(id, section string) {
	s.ensureInit()
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	section = strings.TrimSpace(section)
	if section == "" {
		delete(s.SectionOverrides, id)
		return
	}
	if strings.EqualFold(section, SidebarSectionTitleNoFolder) || strings.EqualFold(section, SidebarOverrideNoFolder) {
		s.SectionOverrides[id] = SidebarOverrideNoFolder
		return
	}
	s.SectionOverrides[id] = section
}

// ToggleFolderCollapsed flips the collapsed state of folderKey and returns the new collapsed state.
func (s *SidebarState) ToggleFolderCollapsed(folderKey string) bool {
	s.ensureInit()
	folderKey = strings.TrimSpace(folderKey)
	if folderKey == "" {
		return false
	}
	if s.CollapsedFolders[folderKey] {
		delete(s.CollapsedFolders, folderKey)
		return false
	}
	s.CollapsedFolders[folderKey] = true
	return true
}

// Archive marks id as archived.
func (s *SidebarState) Archive(id string) {
	s.ensureInit()
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	s.Archived[id] = true
}

// Unarchive removes id from the archived set.
func (s *SidebarState) Unarchive(id string) {
	s.ensureInit()
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	delete(s.Archived, id)
}

// SidebarStateStore persists SidebarState atomically in a private directory as sidebar-state.json.
type SidebarStateStore struct {
	mu       sync.Mutex
	dir      string
	path     string
	lockPath string
}

// NewSidebarStateStore creates a private atomic store rooted at dir.
func NewSidebarStateStore(dir string) *SidebarStateStore {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	return &SidebarStateStore{
		dir:      cleanDir,
		path:     filepath.Join(cleanDir, SidebarStateFileName),
		lockPath: filepath.Join(cleanDir, sidebarStateLockName),
	}
}

// Path returns the full path to sidebar-state.json.
func (st *SidebarStateStore) Path() string {
	return st.path
}

// Load reads sidebar-state.json. When the file does not exist yet, an empty initialized
// SidebarState is returned with a nil error.
func (st *SidebarStateStore) Load() (SidebarState, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.loadUnlocked()
}

// Save atomically persists state to sidebar-state.json using pf.MakedirsPrivate and fsx.WritePrivateReplace.
func (st *SidebarStateStore) Save(state SidebarState) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.withLock(func() error {
		return st.saveUnlocked(state)
	})
}

// Update loads the current state under lock, applies fn, saves atomically, and returns the updated state.
func (st *SidebarStateStore) Update(fn func(*SidebarState)) (SidebarState, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	var updated SidebarState
	err := st.withLock(func() error {
		cur, err := st.loadUnlocked()
		if err != nil {
			return err
		}
		if fn != nil {
			fn(&cur)
		}
		cur.normalize()
		if err := st.saveUnlocked(cur); err != nil {
			return err
		}
		updated = cur.Clone()
		return nil
	})
	return updated, err
}

// Pin persists pinning id in sidebar-state.json.
func (st *SidebarStateStore) Pin(id string) (SidebarState, error) {
	return st.Update(func(s *SidebarState) { s.Pin(id) })
}

// Unpin persists unpinning id in sidebar-state.json.
func (st *SidebarStateStore) Unpin(id string) (SidebarState, error) {
	return st.Update(func(s *SidebarState) { s.Unpin(id) })
}

// Rename persists a custom title (or clears it when title is empty) in sidebar-state.json.
func (st *SidebarStateStore) Rename(id, title string) (SidebarState, error) {
	return st.Update(func(s *SidebarState) { s.Rename(id, title) })
}

// MoveToSection persists a section override for id in sidebar-state.json.
func (st *SidebarStateStore) MoveToSection(id, section string) (SidebarState, error) {
	return st.Update(func(s *SidebarState) { s.MoveToSection(id, section) })
}

// ToggleFolderCollapsed persists toggling folderKey's collapsed state in sidebar-state.json.
func (st *SidebarStateStore) ToggleFolderCollapsed(folderKey string) (SidebarState, error) {
	return st.Update(func(s *SidebarState) { s.ToggleFolderCollapsed(folderKey) })
}

// Archive persists archiving id in sidebar-state.json.
func (st *SidebarStateStore) Archive(id string) (SidebarState, error) {
	return st.Update(func(s *SidebarState) { s.Archive(id) })
}

// Unarchive persists unarchiving id in sidebar-state.json.
func (st *SidebarStateStore) Unarchive(id string) (SidebarState, error) {
	return st.Update(func(s *SidebarState) { s.Unarchive(id) })
}

func (st *SidebarStateStore) withLock(fn func() error) error {
	if err := pf.MakedirsPrivate(st.dir); err != nil {
		return fmt.Errorf("mkdir sidebar state: %w", err)
	}
	f, err := pf.OpenNoFollow(st.lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open sidebar lock: %w", err)
	}
	defer f.Close()

	deadline := time.Now().Add(lockTimeout)
	for {
		err = pf.LockNB(f.Fd())
		if err == nil {
			break
		}
		if !errors.Is(err, pf.ErrLocked) {
			return fmt.Errorf("lock sidebar state: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sidebar lock timeout: %w", pf.ErrLocked)
		}
		time.Sleep(lockRetryMin)
	}
	return fn()
}

func (st *SidebarStateStore) loadUnlocked() (SidebarState, error) {
	f, err := pf.OpenRegularRead(st.path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewSidebarState(), nil
		}
		return SidebarState{}, fmt.Errorf("open sidebar state: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(f)
	if err != nil {
		return SidebarState{}, fmt.Errorf("read sidebar state: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return NewSidebarState(), nil
	}
	var state SidebarState
	if err := json.Unmarshal(raw, &state); err != nil {
		return SidebarState{}, fmt.Errorf("%w: %v", ErrCorruptSidebarState, err)
	}
	state.normalize()
	return state, nil
}

func (st *SidebarStateStore) saveUnlocked(state SidebarState) error {
	if err := pf.MakedirsPrivate(st.dir); err != nil {
		return fmt.Errorf("mkdir sidebar state: %w", err)
	}
	state.normalize()
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sidebar state: %w", err)
	}
	raw = append(raw, '\n')
	suffix, err := newRandomID()
	if err != nil {
		suffix = strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	tmp := st.path + "." + strconv.Itoa(os.Getpid()) + "." + suffix + ".tmp"
	if err := fsx.WritePrivateReplace(tmp, st.path, string(raw)); err != nil {
		if IsNoSpaceError(err) {
			return noRoomWriteError(err)
		}
		return fmt.Errorf("write sidebar state: %w", err)
	}
	_ = syncDir(st.dir)
	return nil
}

// SidebarItemInput is the raw chat or cell input passed to BuildSidebarTree.
type SidebarItemInput struct {
	ID            string    `json:"id"`
	Title         string    `json:"title"`
	ProjectFolder string    `json:"project_folder,omitempty"`
	FolderKey     string    `json:"folder_key,omitempty"`
	ParentID      string    `json:"parent_id,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	HasUnread     bool      `json:"has_unread,omitempty"`
	IsCell        bool      `json:"is_cell,omitempty"`
	CellName      string    `json:"cell_name,omitempty"`
	Program       string    `json:"program,omitempty"`
	Status        string    `json:"status,omitempty"`
}

// SidebarNode is a rendered node in the sidebar tree, optionally containing indented child chats.
type SidebarNode struct {
	ID            string        `json:"id"`
	Title         string        `json:"title"`
	OriginalTitle string        `json:"original_title,omitempty"`
	ProjectFolder string        `json:"project_folder,omitempty"`
	FolderKey     string        `json:"folder_key,omitempty"`
	ParentID      string        `json:"parent_id,omitempty"`
	UpdatedAt     time.Time     `json:"updated_at,omitempty"`
	HasUnread     bool          `json:"has_unread,omitempty"`
	IsCell        bool          `json:"is_cell,omitempty"`
	CellName      string        `json:"cell_name,omitempty"`
	Program       string        `json:"program,omitempty"`
	Status        string        `json:"status,omitempty"`
	Pinned        bool          `json:"pinned,omitempty"`
	Archived      bool          `json:"archived,omitempty"`
	Children      []SidebarNode `json:"children,omitempty"`
}

// SidebarSection represents one top-level sidebar group in the order of the drawing:
// Pinned -> Project folders -> No folder.
type SidebarSection struct {
	Key         string        `json:"key"`
	Title       string        `json:"title"`
	Kind        string        `json:"kind"`
	Collapsible bool          `json:"collapsible,omitempty"`
	Collapsed   bool          `json:"collapsed,omitempty"`
	LatestAt    time.Time     `json:"latest_at,omitempty"`
	ItemCount   int           `json:"item_count"`
	Items       []SidebarNode `json:"items"`
}

// SidebarTree is the pure, deterministic sidebar structure returned by BuildSidebarTree.
type SidebarTree struct {
	Sections      []SidebarSection `json:"sections"`
	TotalItems    int              `json:"total_items"`
	ArchivedCount int              `json:"archived_count"`
}

// BuildSidebarTree constructs the deterministic sidebar tree in the exact order of the drawing:
//  1. Pinned (top, preserving user pin order)
//  2. Project folders (collapsible headings sorted by most recent activity, then name)
//  3. No folder (at the end)
//
// Child chats with ParentID are nested under their visible parent chat as Children,
// while HasUnread, IsCell, and CellName are preserved on every node.
func BuildSidebarTree(items []SidebarItemInput, state SidebarState, includeArchived bool) SidebarTree {
	normState := state.Clone()
	normState.normalize()

	pinnedRank := make(map[string]int, len(normState.Pinned))
	for i, id := range normState.Pinned {
		pinnedRank[id] = i
	}

	// Deduplicate items by trimmed ID (preferring newer UpdatedAt if duplicated).
	byID := make(map[string]SidebarItemInput, len(items))
	order := make([]string, 0, len(items))
	for _, raw := range items {
		id := strings.TrimSpace(raw.ID)
		if id == "" {
			continue
		}
		raw.ID = id
		raw.ParentID = strings.TrimSpace(raw.ParentID)
		if existing, ok := byID[id]; ok {
			if raw.UpdatedAt.After(existing.UpdatedAt) {
				byID[id] = raw
			}
			continue
		}
		byID[id] = raw
		order = append(order, id)
	}

	tree := SidebarTree{
		Sections: []SidebarSection{},
	}

	// Filter archived items and build base nodes.
	visible := make(map[string]*SidebarNode, len(order))
	folderTitles := make(map[string]string)
	for _, id := range order {
		in := byID[id]
		isArchived := normState.Archived[id]
		if isArchived {
			tree.ArchivedCount++
			if !includeArchived {
				continue
			}
		}

		_, isPinned := pinnedRank[id]
		title := strings.TrimSpace(in.Title)
		if looksLikeRawAnnotationTitle(title) {
			title = ""
		}
		originalTitle := ""
		if custom, ok := normState.Renamed[id]; ok && custom != "" {
			if title != "" && title != custom {
				originalTitle = title
			}
			title = custom
		}
		if title == "" {
			title = FormatFallbackChatTitle(in.UpdatedAt)
		}

		folderKey, folderTitle := resolveEffectiveFolder(in, normState.SectionOverrides[id])
		if folderKey != "" && folderTitle != "" {
			if _, exists := folderTitles[folderKey]; !exists {
				folderTitles[folderKey] = folderTitle
			}
		}

		parentID := in.ParentID
		if parentID == id {
			parentID = ""
		}

		visible[id] = &SidebarNode{
			ID:            id,
			Title:         title,
			OriginalTitle: originalTitle,
			ProjectFolder: folderTitle,
			FolderKey:     folderKey,
			ParentID:      parentID,
			UpdatedAt:     in.UpdatedAt,
			HasUnread:     in.HasUnread,
			IsCell:        in.IsCell,
			CellName:      strings.TrimSpace(in.CellName),
			Program:       strings.TrimSpace(in.Program),
			Status:        strings.TrimSpace(in.Status),
			Pinned:        isPinned,
			Archived:      isArchived,
		}
	}

	// Resolve parent-child nesting with cycle protection.
	// Explicitly pinned nodes always live in the top Pinned section rather than being hidden under an unpinned parent.
	childrenByParent := make(map[string][]string)
	rootIDs := make([]string, 0, len(visible))
	for _, id := range order {
		node, ok := visible[id]
		if !ok {
			continue
		}
		pid := node.ParentID
		if pid == "" || node.Pinned {
			rootIDs = append(rootIDs, id)
			continue
		}
		if _, parentVisible := visible[pid]; !parentVisible {
			rootIDs = append(rootIDs, id)
			continue
		}
		if createsParentCycle(id, pid, visible) {
			rootIDs = append(rootIDs, id)
			continue
		}
		childrenByParent[pid] = append(childrenByParent[pid], id)
	}

	// Materialize recursive SidebarNode trees and compute effective activity timestamps.
	effTime := make(map[string]time.Time, len(visible))
	var materialize func(id string) SidebarNode
	materialize = func(id string) SidebarNode {
		node := *visible[id]
		latest := node.UpdatedAt
		childIDs := childrenByParent[id]
		if len(childIDs) > 0 {
			kids := make([]SidebarNode, 0, len(childIDs))
			for _, cid := range childIDs {
				child := materialize(cid)
				if ct := effTime[cid]; ct.After(latest) {
					latest = ct
				}
				kids = append(kids, child)
			}
			sortSidebarNodes(kids, effTime)
			node.Children = kids
		}
		effTime[id] = latest
		return node
	}

	var pinnedNodes []SidebarNode
	type folderBucket struct {
		key      string
		title    string
		latestAt time.Time
		nodes    []SidebarNode
	}
	folderMap := make(map[string]*folderBucket)
	var noFolderNodes []SidebarNode

	for _, id := range rootIDs {
		node := materialize(id)
		if node.Pinned {
			pinnedNodes = append(pinnedNodes, node)
			continue
		}
		if node.FolderKey == "" {
			noFolderNodes = append(noFolderNodes, node)
			continue
		}
		b, ok := folderMap[node.FolderKey]
		if !ok {
			title := folderTitles[node.FolderKey]
			if title == "" {
				title = node.ProjectFolder
			}
			if title == "" {
				title = node.FolderKey
			}
			b = &folderBucket{
				key:   node.FolderKey,
				title: title,
			}
			folderMap[node.FolderKey] = b
		}
		b.nodes = append(b.nodes, node)
		if t := effTime[node.ID]; t.After(b.latestAt) {
			b.latestAt = t
		}
	}

	// Section 1: Pinned (top, ordered by user pin order).
	if len(pinnedNodes) > 0 {
		sort.SliceStable(pinnedNodes, func(i, j int) bool {
			ri := pinnedRank[pinnedNodes[i].ID]
			rj := pinnedRank[pinnedNodes[j].ID]
			if ri != rj {
				return ri < rj
			}
			return compareSidebarNodes(pinnedNodes[i], pinnedNodes[j], effTime)
		})
		latest := maxEffectiveTime(pinnedNodes, effTime)
		cnt := countSidebarNodes(pinnedNodes)
		tree.Sections = append(tree.Sections, SidebarSection{
			Key:         SidebarSectionKindPinned,
			Title:       SidebarSectionTitlePinned,
			Kind:        SidebarSectionKindPinned,
			Collapsible: false,
			Collapsed:   false,
			LatestAt:    latest,
			ItemCount:   cnt,
			Items:       pinnedNodes,
		})
		tree.TotalItems += cnt
	}

	// Section 2: Project folders (collapsible headings sorted by most recent activity, then name).
	if len(folderMap) > 0 {
		buckets := make([]*folderBucket, 0, len(folderMap))
		for _, b := range folderMap {
			sortSidebarNodes(b.nodes, effTime)
			buckets = append(buckets, b)
		}
		sort.Slice(buckets, func(i, j int) bool {
			if !buckets[i].latestAt.Equal(buckets[j].latestAt) {
				return buckets[i].latestAt.After(buckets[j].latestAt)
			}
			ti := strings.ToLower(buckets[i].title)
			tj := strings.ToLower(buckets[j].title)
			if ti != tj {
				return ti < tj
			}
			return buckets[i].key < buckets[j].key
		})
		for _, b := range buckets {
			collapsed := normState.CollapsedFolders[b.key] || normState.CollapsedFolders[b.title]
			cnt := countSidebarNodes(b.nodes)
			tree.Sections = append(tree.Sections, SidebarSection{
				Key:         b.key,
				Title:       b.title,
				Kind:        SidebarSectionKindFolder,
				Collapsible: true,
				Collapsed:   collapsed,
				LatestAt:    b.latestAt,
				ItemCount:   cnt,
				Items:       b.nodes,
			})
			tree.TotalItems += cnt
		}
	}

	// Section 3: No folder (at the end).
	if len(noFolderNodes) > 0 {
		sortSidebarNodes(noFolderNodes, effTime)
		latest := maxEffectiveTime(noFolderNodes, effTime)
		cnt := countSidebarNodes(noFolderNodes)
		tree.Sections = append(tree.Sections, SidebarSection{
			Key:         SidebarSectionKindNoFolder,
			Title:       SidebarSectionTitleNoFolder,
			Kind:        SidebarSectionKindNoFolder,
			Collapsible: false,
			Collapsed:   false,
			LatestAt:    latest,
			ItemCount:   cnt,
			Items:       noFolderNodes,
		})
		tree.TotalItems += cnt
	}

	return tree
}

func resolveEffectiveFolder(in SidebarItemInput, override string) (folderKey, folderTitle string) {
	override = strings.TrimSpace(override)
	if override != "" {
		if strings.EqualFold(override, SidebarOverrideNoFolder) || strings.EqualFold(override, SidebarSectionTitleNoFolder) {
			return "", ""
		}
		return override, override
	}
	key := strings.TrimSpace(in.FolderKey)
	title := strings.TrimSpace(in.ProjectFolder)
	if key == "" && title == "" {
		return "", ""
	}
	if key == "" {
		key = title
	}
	if title == "" {
		title = key
	}
	return key, title
}

func createsParentCycle(startID, parentID string, visible map[string]*SidebarNode) bool {
	seen := map[string]struct{}{startID: {}}
	cur := parentID
	for cur != "" {
		if _, dup := seen[cur]; dup {
			return true
		}
		seen[cur] = struct{}{}
		parent, ok := visible[cur]
		if !ok || parent.Pinned {
			return false
		}
		cur = parent.ParentID
	}
	return false
}

func sortSidebarNodes(nodes []SidebarNode, effTime map[string]time.Time) {
	sort.Slice(nodes, func(i, j int) bool {
		return compareSidebarNodes(nodes[i], nodes[j], effTime)
	})
}

func compareSidebarNodes(a, b SidebarNode, effTime map[string]time.Time) bool {
	ta := effTime[a.ID]
	tb := effTime[b.ID]
	if !ta.Equal(tb) {
		return ta.After(tb)
	}
	la := strings.ToLower(a.Title)
	lb := strings.ToLower(b.Title)
	if la != lb {
		return la < lb
	}
	return a.ID < b.ID
}

func maxEffectiveTime(nodes []SidebarNode, effTime map[string]time.Time) time.Time {
	var latest time.Time
	for _, n := range nodes {
		if t := effTime[n.ID]; t.After(latest) {
			latest = t
		}
	}
	return latest
}

func countSidebarNodes(nodes []SidebarNode) int {
	total := 0
	for _, n := range nodes {
		total++
		if len(n.Children) > 0 {
			total += countSidebarNodes(n.Children)
		}
	}
	return total
}
