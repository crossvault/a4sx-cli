// Package marketplace implements the public, free-only skill catalog client
// and atomic local skill installer for the a4sx Mesh desktop app (T9).
//
// Fixed product rules enforced in code:
//   - Strictly public and free items only.
//   - Zero buying, selling, payments, or session sharing.
//   - Nothing is overwritten or deleted without explicit confirmation.
package marketplace

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// User-facing safety, privacy, and delete strings (collected for review).
const (
	TextPrivacyBanner               = "Only public, free skills are shown. No buying, selling, or sharing of sessions."
	TextInstallPrivacyNote          = "Installing saves files only to your local skills folder on this computer. Nothing is uploaded or shared."
	TextPermissionsInstructionsOnly = "Instructions only (text/Markdown files). No runnable scripts included."
	TextPermissionsIncludesScripts  = "Includes script files. Review the file list before running any scripts."
	TextConfirmOverwriteFmt         = "%s is already installed (version %s). Replace the existing files on this computer?"
	TextConfirmUninstallFmt         = "Remove %s from this computer? This deletes its installed files from your local skills folder."
	TextRefusedNotPublicFree        = "Only public, free skills can be previewed or installed here. Paid, private, or session-sharing items are not available."
)

const (
	SourceDiscover    = "discover"
	SourceAgentSkills = "agent-skills"

	receiptFilename = ".a4sx-skill.json"

	maxFileBytes  = 5 << 20  // 5 MiB per file
	maxTotalBytes = 25 << 20 // 25 MiB per skill bundle
	maxBundleFile = 200
)

var (
	validIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	scriptExt = map[string]bool{
		".sh": true, ".bash": true, ".zsh": true,
		".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true,
		".ps1": true, ".bat": true, ".cmd": true, ".exe": true,
		".rb": true, ".pl": true, ".php": true, ".bin": true,
	}
)

// Client talks to the collector's public catalog/skill endpoints and manages
// locally installed skills in SkillsDir.
type Client struct {
	BaseURL    string
	SkillsDir  string
	HTTPClient *http.Client
	Now        func() time.Time
}

// NewClient constructs a marketplace client with safe defaults.
func NewClient(baseURL, skillsDir string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		SkillsDir:  strings.TrimSpace(skillsDir),
		HTTPClient: httpClient,
		Now:        func() time.Time { return time.Now().UTC() },
	}
}

// BrowseFilter controls search and category filtering.
type BrowseFilter struct {
	Query         string `json:"query"`
	Category      string `json:"category"`
	InstalledOnly bool   `json:"installed_only"`
}

// Item is a public, free skill/item shown in the Marketplace list.
type Item struct {
	ID               string   `json:"id"`
	Source           string   `json:"source"`
	Tenant           string   `json:"tenant,omitempty"`
	Kind             string   `json:"kind"`
	Title            string   `json:"title"`
	Description      string   `json:"description"`
	Summary          string   `json:"summary,omitempty"`
	Author           string   `json:"author"`
	Version          string   `json:"version"`
	Category         string   `json:"category"`
	Tags             []string `json:"tags,omitempty"`
	License          string   `json:"license,omitempty"`
	ContentHash      string   `json:"content_hash,omitempty"`
	Installed        bool     `json:"installed"`
	InstalledVersion string   `json:"installed_version,omitempty"`
}

// FileSpec describes one file that a skill installs.
type FileSpec struct {
	Path       string `json:"path"`
	SizeBytes  int    `json:"size_bytes,omitempty"`
	Executable bool   `json:"executable,omitempty"`
	Content    []byte `json:"-"`
}

// Preview is the pre-install inspection payload shown to the user before installing.
type Preview struct {
	Item               Item       `json:"item"`
	FullDescription    string     `json:"full_description"`
	PlainSummary       string     `json:"plain_summary"`
	Files              []FileSpec `json:"files"`
	PermissionsSummary string     `json:"permissions_summary"`
	PermissionsLevel   string     `json:"permissions_level"` // "instructions-only" | "includes-scripts"
	PrivacyNote        string     `json:"privacy_note"`
	InstallDir         string     `json:"install_dir"`
	AlreadyInstalled   bool       `json:"already_installed"`
	InstalledVersion   string     `json:"installed_version,omitempty"`
	Sample             string     `json:"sample,omitempty"`
}

// BrowseResult is returned to the UI for the Marketplace list view.
type BrowseResult struct {
	OK              bool     `json:"ok"`
	Items           []Item   `json:"items"`
	Categories      []string `json:"categories"`
	InstalledCount  int      `json:"installed_count"`
	TotalPublicFree int      `json:"total_public_free"`
	PrivacyNote     string   `json:"privacy_note"`
	ErrorMessage    string   `json:"error_message,omitempty"`
	ErrorDetail     string   `json:"error_detail,omitempty"`
}

// PreviewResult is returned to the UI when inspecting a single skill before install.
type PreviewResult struct {
	OK           bool     `json:"ok"`
	Preview      *Preview `json:"preview,omitempty"`
	ErrorMessage string   `json:"error_message,omitempty"`
	ErrorDetail  string   `json:"error_detail,omitempty"`
}

// InstallRequest specifies which public free item to install locally.
type InstallRequest struct {
	ID        string `json:"id"`
	Tenant    string `json:"tenant,omitempty"`
	Source    string `json:"source,omitempty"`
	Overwrite bool   `json:"overwrite"`
}

// InstallResult describes the outcome of an install attempt.
type InstallResult struct {
	OK                    bool     `json:"ok"`
	ID                    string   `json:"id,omitempty"`
	Title                 string   `json:"title,omitempty"`
	Version               string   `json:"version,omitempty"`
	InstallDir            string   `json:"install_dir,omitempty"`
	FilesWritten          []string `json:"files_written,omitempty"`
	AlreadyInstalled      bool     `json:"already_installed,omitempty"`
	NeedsConfirmOverwrite bool     `json:"needs_confirm_overwrite,omitempty"`
	ConfirmMessage        string   `json:"confirm_message,omitempty"`
	ExistingVersion       string   `json:"existing_version,omitempty"`
	Message               string   `json:"message,omitempty"`
	ErrorMessage          string   `json:"error_message,omitempty"`
	ErrorDetail           string   `json:"error_detail,omitempty"`
}

// UninstallResult describes the outcome of a local uninstall attempt.
type UninstallResult struct {
	OK                 bool   `json:"ok"`
	ID                 string `json:"id,omitempty"`
	Title              string `json:"title,omitempty"`
	NeedsConfirmDelete bool   `json:"needs_confirm_delete,omitempty"`
	ConfirmMessage     string `json:"confirm_message,omitempty"`
	Message            string `json:"message,omitempty"`
	ErrorMessage       string `json:"error_message,omitempty"`
	ErrorDetail        string `json:"error_detail,omitempty"`
}

// InstalledSkill is the local receipt stored in <SkillsDir>/<id>/.a4sx-skill.json.
type InstalledSkill struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Version     string   `json:"version"`
	Author      string   `json:"author,omitempty"`
	Source      string   `json:"source,omitempty"`
	InstalledAt string   `json:"installed_at"`
	InstallDir  string   `json:"install_dir,omitempty"`
	Files       []string `json:"files,omitempty"`
	ContentHash string   `json:"content_hash,omitempty"`
}

// InstalledResult lists locally installed skills.
type InstalledResult struct {
	OK           bool             `json:"ok"`
	Skills       []InstalledSkill `json:"skills"`
	SkillsDir    string           `json:"skills_dir"`
	ErrorMessage string           `json:"error_message,omitempty"`
	ErrorDetail  string           `json:"error_detail,omitempty"`
}

// --- Raw wire schemas of the server's answers ---

type rawDiscoverResponse struct {
	Query  string            `json:"query"`
	Items  []rawDiscoverItem `json:"items"`
	Total  int               `json:"total"`
	Facets *rawFacets        `json:"facets,omitempty"`
}

type rawDiscoverItemResponse struct {
	Item *rawDiscoverItem `json:"item"`
}

type rawFacets struct {
	Tags  map[string]int `json:"tags"`
	Kinds map[string]int `json:"kinds"`
	Free  *int           `json:"free,omitempty"`
}

type rawDiscoverAccess struct {
	Free            *bool  `json:"free,omitempty"`
	Mode            string `json:"mode,omitempty"`
	Visibility      string `json:"visibility,omitempty"`
	RequiresPayment bool   `json:"requires_payment,omitempty"`
	PriceCents      int    `json:"price_cents,omitempty"`
}

type rawDiscoverMember struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Version string `json:"version,omitempty"`
}

type rawOpenLicence struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	ShortID string `json:"short_id,omitempty"`
}

type rawDiscoverItem struct {
	Kind             string              `json:"kind"`
	ID               string              `json:"id"`
	Version          string              `json:"version"`
	Tenant           string              `json:"tenant"`
	Owner            string              `json:"owner"`
	AuthorHandle     string              `json:"author_handle"`
	Title            string              `json:"title"`
	Description      string              `json:"description"`
	Category         string              `json:"category"`
	Tags             []string            `json:"tags"`
	Preview          string              `json:"preview"`
	Abstract         string              `json:"abstract"`
	Sample           string              `json:"sample"`
	Price            float64             `json:"price"`
	PriceCents       int                 `json:"price_cents"`
	Currency         string              `json:"currency"`
	Sellable         bool                `json:"sellable"`
	Visibility       string              `json:"visibility"`
	Private          bool                `json:"private"`
	Staging          bool                `json:"staging"`
	DraftPreview     json.RawMessage     `json:"draft_preview"`
	HasSessionMember bool                `json:"has_session_member"`
	HasTranscript    bool                `json:"has_transcript"`
	Access           *rawDiscoverAccess  `json:"access"`
	Members          []rawDiscoverMember `json:"members"`
	OpenLicence      *rawOpenLicence     `json:"open_licence"`
	LatestRelease    *struct {
		Version string `json:"version"`
	} `json:"latest_release"`
}

type rawBundleResponse struct {
	Collection *struct {
		ID      string `json:"id"`
		Version string `json:"version"`
	} `json:"collection"`
	Members []struct {
		ID      string `json:"id"`
		Kind    string `json:"kind"`
		Version string `json:"version"`
		Error   string `json:"error"`
		Files   []struct {
			Path       string `json:"path"`
			ContentB64 string `json:"content_b64"`
			Content    string `json:"content"`
		} `json:"files"`
	} `json:"members"`
}

type rawAgentSkillsIndex struct {
	Skills []struct {
		SkillID     string   `json:"skill_id"`
		Latest      string   `json:"latest"`
		ContentHash string   `json:"content_hash"`
		Versions    []string `json:"versions"`
		ServedFrom  string   `json:"served_from"`
		Title       string   `json:"title,omitempty"`
		Description string   `json:"description,omitempty"`
		Author      string   `json:"author,omitempty"`
		Category    string   `json:"category,omitempty"`
		Tags        []string `json:"tags,omitempty"`
		Visibility  string   `json:"visibility,omitempty"`
		Private     bool     `json:"private,omitempty"`
		PriceCents  int      `json:"price_cents,omitempty"`
		Sellable    bool     `json:"sellable,omitempty"`
		Kind        string   `json:"kind,omitempty"`
	} `json:"skills"`
}

type rawAgentSkillManifest struct {
	SkillID     string `json:"skill_id"`
	Version     string `json:"version"`
	ContentHash string `json:"content_hash"`
	Entry       string `json:"entry"`
	ServedFrom  string `json:"served_from"`
	Files       []struct {
		Path string `json:"path"`
	} `json:"files"`
}

// IsAllowedPublicFree enforces the strict T9 rule:
// strictly public and free items only; zero paid, private, draft, or session-sharing items.
func IsAllowedPublicFree(raw rawDiscoverItem) bool {
	if !validIDRe.MatchString(strings.TrimSpace(raw.ID)) {
		return false
	}
	// Reject paid / sellable items.
	if raw.Price > 0 || raw.PriceCents > 0 || raw.Sellable {
		return false
	}
	if raw.Access != nil {
		if raw.Access.RequiresPayment || raw.Access.PriceCents > 0 {
			return false
		}
		if raw.Access.Free != nil && !*raw.Access.Free {
			return false
		}
		mode := strings.ToLower(strings.TrimSpace(raw.Access.Mode))
		if mode != "" && mode != "free" && mode != "public" && mode != "open" {
			return false
		}
		avis := strings.ToLower(strings.TrimSpace(raw.Access.Visibility))
		if avis != "" && avis != "public" {
			return false
		}
	}
	// Reject non-public / private / staging / draft items.
	if raw.Private || raw.Staging {
		return false
	}
	if vis := strings.ToLower(strings.TrimSpace(raw.Visibility)); vis != "" && vis != "public" {
		return false
	}
	if dp := strings.TrimSpace(string(raw.DraftPreview)); dp != "" && dp != "null" {
		return false
	}
	// Reject session-sharing items.
	kind := strings.ToLower(strings.TrimSpace(raw.Kind))
	if kind == "session" || kind == "transcript" {
		return false
	}
	if raw.HasSessionMember || raw.HasTranscript {
		return false
	}
	for _, m := range raw.Members {
		mk := strings.ToLower(strings.TrimSpace(m.Kind))
		if mk == "session" || mk == "transcript" {
			return false
		}
	}
	return true
}

// Browse fetches public, free skills/items, filters out anything paid, private,
// or session-sharing, annotates locally installed items, and applies search/category filters.
func (c *Client) Browse(ctx context.Context, filter BrowseFilter) BrowseResult {
	res := BrowseResult{
		Items:       []Item{},
		Categories:  []string{},
		PrivacyNote: TextPrivacyBanner,
	}
	installedMap := c.installedIndex()
	res.InstalledCount = len(installedMap)

	if c.BaseURL == "" {
		res.ErrorMessage = "Marketplace server URL is not configured."
		return res
	}

	var (
		allItems []Item
		seenIDs  = map[string]bool{}
		anyOK    bool
		lastErr  error
	)

	// 1. Fetch public agent skills from /agent-skills (if exposed by this collector).
	if skills, err := c.fetchAgentSkillsIndex(ctx); err == nil {
		anyOK = true
		for _, it := range skills {
			if seenIDs[it.ID] {
				continue
			}
			seenIDs[it.ID] = true
			allItems = append(allItems, it)
		}
	} else if !isOptionalEndpointError(err) {
		lastErr = err
	}

	// 2. Fetch public catalog items from /memory/discover.
	if disc, err := c.fetchDiscover(ctx, filter.Query, filter.Category); err == nil {
		anyOK = true
		for _, it := range disc {
			if seenIDs[it.ID] {
				continue
			}
			seenIDs[it.ID] = true
			allItems = append(allItems, it)
		}
	} else if !isOptionalEndpointError(err) {
		lastErr = err
	}

	if !anyOK && lastErr != nil {
		res.ErrorMessage = "Couldn't load the Marketplace catalog right now."
		res.ErrorDetail = lastErr.Error()
		return res
	}

	// Annotate installed state and build category list from all allowed public/free items.
	catSet := map[string]bool{}
	for i := range allItems {
		if rec, ok := installedMap[allItems[i].ID]; ok {
			allItems[i].Installed = true
			allItems[i].InstalledVersion = rec.Version
		}
		if allItems[i].Category != "" {
			catSet[allItems[i].Category] = true
		}
		for _, tag := range allItems[i].Tags {
			if t := strings.TrimSpace(tag); t != "" {
				catSet[t] = true
			}
		}
	}
	res.TotalPublicFree = len(allItems)

	for cat := range catSet {
		res.Categories = append(res.Categories, cat)
	}
	sort.Strings(res.Categories)

	// Apply local keyword, category, and installed-only filters consistently across sources.
	qLower := strings.ToLower(strings.TrimSpace(filter.Query))
	catLower := strings.ToLower(strings.TrimSpace(filter.Category))
	filtered := make([]Item, 0, len(allItems))
	for _, it := range allItems {
		if filter.InstalledOnly && !it.Installed {
			continue
		}
		if catLower != "" && catLower != "all" {
			if !matchesCategory(it, catLower) {
				continue
			}
		}
		if qLower != "" && !matchesQuery(it, qLower) {
			continue
		}
		filtered = append(filtered, it)
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i].Installed != filtered[j].Installed {
			return filtered[i].Installed
		}
		return strings.ToLower(filtered[i].Title) < strings.ToLower(filtered[j].Title)
	})

	res.OK = true
	res.Items = filtered
	return res
}

// Preview loads full details, files, and permissions for a single public, free item BEFORE installing.
func (c *Client) Preview(ctx context.Context, id, tenant, source string) PreviewResult {
	id = strings.TrimSpace(id)
	if !validIDRe.MatchString(id) {
		return PreviewResult{ErrorMessage: "Invalid skill identifier."}
	}
	if c.BaseURL == "" {
		return PreviewResult{ErrorMessage: "Marketplace server URL is not configured."}
	}

	item, files, fullDesc, sample, err := c.loadItemAndFiles(ctx, id, tenant, source, false)
	if err != nil {
		if errors.Is(err, errNotPublicFree) {
			return PreviewResult{ErrorMessage: TextRefusedNotPublicFree}
		}
		return PreviewResult{
			ErrorMessage: "Couldn't load preview for this skill.",
			ErrorDetail:  err.Error(),
		}
	}

	installedMap := c.installedIndex()
	if rec, ok := installedMap[item.ID]; ok {
		item.Installed = true
		item.InstalledVersion = rec.Version
	}

	hasScripts := false
	previewFiles := make([]FileSpec, 0, len(files))
	for _, f := range files {
		execFlag := isScriptPath(f.Path)
		if execFlag {
			hasScripts = true
		}
		previewFiles = append(previewFiles, FileSpec{
			Path:       f.Path,
			SizeBytes:  len(f.Content),
			Executable: execFlag,
		})
	}
	permLevel := "instructions-only"
	permSummary := TextPermissionsInstructionsOnly
	if hasScripts {
		permLevel = "includes-scripts"
		permSummary = TextPermissionsIncludesScripts
	}

	plainSummary := strings.TrimSpace(item.Summary)
	if plainSummary == "" {
		plainSummary = strings.TrimSpace(item.Description)
	}
	if plainSummary == "" {
		plainSummary = fmt.Sprintf("Public, free skill %q (%d file(s)).", item.Title, len(previewFiles))
	}

	installDir := ""
	if c.SkillsDir != "" {
		installDir = filepath.Join(c.SkillsDir, item.ID)
	}

	return PreviewResult{
		OK: true,
		Preview: &Preview{
			Item:               item,
			FullDescription:    fullDesc,
			PlainSummary:       plainSummary,
			Files:              previewFiles,
			PermissionsSummary: permSummary,
			PermissionsLevel:   permLevel,
			PrivacyNote:        TextInstallPrivacyNote,
			InstallDir:         installDir,
			AlreadyInstalled:   item.Installed,
			InstalledVersion:   item.InstalledVersion,
			Sample:             sample,
		},
	}
}

// Install atomically installs a public, free skill into SkillsDir/<id>.
// If the skill already exists and req.Overwrite is false, nothing is overwritten
// and NeedsConfirmOverwrite is returned.
func (c *Client) Install(ctx context.Context, req InstallRequest) InstallResult {
	id := strings.TrimSpace(req.ID)
	if !validIDRe.MatchString(id) {
		return InstallResult{ErrorMessage: "Invalid skill identifier."}
	}
	if c.BaseURL == "" {
		return InstallResult{ErrorMessage: "Marketplace server URL is not configured."}
	}
	if c.SkillsDir == "" {
		return InstallResult{ErrorMessage: "Local skills directory is not configured."}
	}
	if err := checkNoSymlinkPath(c.SkillsDir); err != nil {
		return InstallResult{
			ErrorMessage: "Local skills folder points to a link and cannot be used.",
			ErrorDetail:  err.Error(),
		}
	}

	// Re-verify public & free eligibility and fetch full file contents.
	item, files, _, _, err := c.loadItemAndFiles(ctx, id, req.Tenant, req.Source, true)
	if err != nil {
		if errors.Is(err, errNotPublicFree) {
			return InstallResult{ErrorMessage: TextRefusedNotPublicFree}
		}
		return InstallResult{
			ErrorMessage: "Couldn't download this skill for installation.",
			ErrorDetail:  err.Error(),
		}
	}
	if len(files) == 0 {
		return InstallResult{ErrorMessage: "This skill has no installable files."}
	}
	if len(files) > maxBundleFile {
		return InstallResult{ErrorMessage: fmt.Sprintf("Skill exceeds the maximum of %d files.", maxBundleFile)}
	}

	targetDir := filepath.Join(c.SkillsDir, item.ID)
	if err := checkNoSymlinkPath(targetDir); err != nil {
		return InstallResult{
			ErrorMessage: "Target skill folder points to a link and cannot be replaced.",
			ErrorDetail:  err.Error(),
		}
	}
	if existing, exists := c.readInstalledSkill(item.ID); exists && !req.Overwrite {
		title := item.Title
		if title == "" {
			title = item.ID
		}
		existingVer := existing.Version
		if existingVer == "" {
			existingVer = "unknown"
		}
		return InstallResult{
			OK:                    false,
			ID:                    item.ID,
			Title:                 title,
			Version:               item.Version,
			InstallDir:            targetDir,
			AlreadyInstalled:      true,
			NeedsConfirmOverwrite: true,
			ExistingVersion:       existingVer,
			ConfirmMessage:        fmt.Sprintf(TextConfirmOverwriteFmt, title, existingVer),
		}
	}

	if err := os.MkdirAll(c.SkillsDir, 0o700); err != nil {
		return InstallResult{
			ErrorMessage: "Couldn't prepare the local skills folder.",
			ErrorDetail:  err.Error(),
		}
	}

	// Validate all file paths and total size before touching disk.
	var totalBytes int
	cleanFiles := make([]FileSpec, 0, len(files))
	seenPaths := map[string]bool{}
	for _, f := range files {
		rel, err := sanitizeBundlePath(f.Path)
		if err != nil {
			return InstallResult{
				ErrorMessage: "Skill contains an unsafe file path and was not installed.",
				ErrorDetail:  err.Error(),
			}
		}
		if seenPaths[rel] {
			continue
		}
		seenPaths[rel] = true
		if len(f.Content) > maxFileBytes {
			return InstallResult{ErrorMessage: fmt.Sprintf("File %q exceeds the 5 MB limit.", rel)}
		}
		totalBytes += len(f.Content)
		if totalBytes > maxTotalBytes {
			return InstallResult{ErrorMessage: "Skill bundle exceeds the 25 MB size limit."}
		}
		cleanFiles = append(cleanFiles, FileSpec{
			Path:       rel,
			SizeBytes:  len(f.Content),
			Executable: isScriptPath(rel),
			Content:    f.Content,
		})
	}

	// Stage into a sibling temporary directory for atomic swap.
	tmpDir := filepath.Join(c.SkillsDir, fmt.Sprintf(".tmp-%s-%s", item.ID, randHex(6)))
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return InstallResult{
			ErrorMessage: "Couldn't create temporary staging folder.",
			ErrorDetail:  err.Error(),
		}
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	writtenPaths := make([]string, 0, len(cleanFiles))
	for _, f := range cleanFiles {
		dst := filepath.Join(tmpDir, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return InstallResult{
				ErrorMessage: "Couldn't write skill files.",
				ErrorDetail:  err.Error(),
			}
		}
		if err := os.WriteFile(dst, f.Content, 0o600); err != nil {
			return InstallResult{
				ErrorMessage: "Couldn't write skill files.",
				ErrorDetail:  err.Error(),
			}
		}
		writtenPaths = append(writtenPaths, f.Path)
	}
	sort.Strings(writtenPaths)

	receipt := InstalledSkill{
		ID:          item.ID,
		Title:       item.Title,
		Version:     item.Version,
		Author:      item.Author,
		Source:      item.Source,
		InstalledAt: c.now().Format(time.RFC3339),
		Files:       writtenPaths,
		ContentHash: item.ContentHash,
	}
	receiptBytes, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return InstallResult{ErrorMessage: "Couldn't encode skill metadata.", ErrorDetail: err.Error()}
	}
	if err := os.WriteFile(filepath.Join(tmpDir, receiptFilename), receiptBytes, 0o600); err != nil {
		return InstallResult{ErrorMessage: "Couldn't write skill metadata.", ErrorDetail: err.Error()}
	}

	// Atomic swap into targetDir with rollback if replacing an existing install.
	var backupDir string
	if _, statErr := os.Lstat(targetDir); statErr == nil {
		backupDir = filepath.Join(c.SkillsDir, fmt.Sprintf(".old-%s-%s", item.ID, randHex(6)))
		if err := os.Rename(targetDir, backupDir); err != nil {
			return InstallResult{
				ErrorMessage: "Couldn't replace the existing skill folder.",
				ErrorDetail:  err.Error(),
			}
		}
	}

	if err := os.Rename(tmpDir, targetDir); err != nil {
		if backupDir != "" {
			_ = os.Rename(backupDir, targetDir)
		}
		return InstallResult{
			ErrorMessage: "Couldn't finish installing the skill.",
			ErrorDetail:  err.Error(),
		}
	}
	cleanupTmp = false
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}

	return InstallResult{
		OK:           true,
		ID:           item.ID,
		Title:        item.Title,
		Version:      item.Version,
		InstallDir:   targetDir,
		FilesWritten: writtenPaths,
		Message:      fmt.Sprintf("Installed %s (%s).", item.Title, item.Version),
	}
}

// Uninstall removes a locally installed skill. Requires confirmed=true;
// otherwise returns NeedsConfirmDelete=true without deleting anything.
func (c *Client) Uninstall(id string, confirmed bool) UninstallResult {
	id = strings.TrimSpace(id)
	if !validIDRe.MatchString(id) {
		return UninstallResult{ErrorMessage: "Invalid skill identifier."}
	}
	if c.SkillsDir == "" {
		return UninstallResult{ErrorMessage: "Local skills directory is not configured."}
	}
	if err := checkNoSymlinkPath(c.SkillsDir); err != nil {
		return UninstallResult{
			ErrorMessage: "Local skills folder points to a link and cannot be modified.",
			ErrorDetail:  err.Error(),
		}
	}
	targetDir := filepath.Join(c.SkillsDir, id)
	if err := checkNoSymlinkPath(targetDir); err != nil {
		return UninstallResult{
			ErrorMessage: "Installed skill folder points to a link and will not be removed.",
			ErrorDetail:  err.Error(),
		}
	}
	rec, exists := c.readInstalledSkill(id)
	if !exists {
		return UninstallResult{ErrorMessage: "This skill is not installed on this computer."}
	}
	title := rec.Title
	if title == "" {
		title = id
	}
	if !confirmed {
		return UninstallResult{
			OK:                 false,
			ID:                 id,
			Title:              title,
			NeedsConfirmDelete: true,
			ConfirmMessage:     fmt.Sprintf(TextConfirmUninstallFmt, title),
		}
	}

	if err := os.RemoveAll(targetDir); err != nil {
		return UninstallResult{
			ErrorMessage: "Couldn't remove the installed skill folder.",
			ErrorDetail:  err.Error(),
		}
	}
	return UninstallResult{
		OK:      true,
		ID:      id,
		Title:   title,
		Message: fmt.Sprintf("Removed %s from this computer.", title),
	}
}

// ListInstalled returns all skills installed in SkillsDir.
func (c *Client) ListInstalled() InstalledResult {
	res := InstalledResult{
		OK:        true,
		Skills:    []InstalledSkill{},
		SkillsDir: c.SkillsDir,
	}
	if c.SkillsDir == "" {
		return res
	}
	if err := checkNoSymlinkPath(c.SkillsDir); err != nil {
		res.OK = false
		res.ErrorMessage = "Local skills folder points to a link and cannot be read."
		res.ErrorDetail = err.Error()
		return res
	}
	entries, err := os.ReadDir(c.SkillsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res
		}
		res.OK = false
		res.ErrorMessage = "Couldn't read the local skills folder."
		res.ErrorDetail = err.Error()
		return res
	}
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if !validIDRe.MatchString(e.Name()) {
			continue
		}
		if rec, ok := c.readInstalledSkill(e.Name()); ok {
			res.Skills = append(res.Skills, rec)
		}
	}
	sort.Slice(res.Skills, func(i, j int) bool {
		return strings.ToLower(res.Skills[i].Title) < strings.ToLower(res.Skills[j].Title)
	})
	return res
}

// --- Internal helpers ---

var errNotPublicFree = errors.New("item is not public and free")

type httpStatusError struct {
	Status int
	URL    string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d from %s", e.Status, e.URL)
}

func isOptionalEndpointError(err error) bool {
	var se *httpStatusError
	if errors.As(err, &se) {
		return se.Status == http.StatusNotFound ||
			se.Status == http.StatusUnauthorized ||
			se.Status == http.StatusForbidden ||
			se.Status == http.StatusServiceUnavailable
	}
	return false
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now().UTC()
}

func (c *Client) httpGet(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/markdown, text/plain, */*")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &httpStatusError{Status: resp.StatusCode, URL: rawURL}
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxTotalBytes+1))
}

func (c *Client) fetchDiscover(ctx context.Context, query, category string) ([]Item, error) {
	u, err := url.Parse(c.BaseURL + "/memory/discover")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if s := strings.TrimSpace(query); s != "" {
		q.Set("q", s)
	}
	if cat := strings.TrimSpace(category); cat != "" && !strings.EqualFold(cat, "all") {
		q.Set("tag", cat)
	}
	q.Set("limit", "100")
	u.RawQuery = q.Encode()

	body, err := c.httpGet(ctx, u.String())
	if err != nil {
		return nil, err
	}
	var resp rawDiscoverResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(resp.Items))
	for _, raw := range resp.Items {
		if !IsAllowedPublicFree(raw) {
			continue
		}
		out = append(out, discoverToItem(raw))
	}
	return out, nil
}

func (c *Client) fetchAgentSkillsIndex(ctx context.Context) ([]Item, error) {
	body, err := c.httpGet(ctx, c.BaseURL+"/agent-skills")
	if err != nil {
		return nil, err
	}
	var idx rawAgentSkillsIndex
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(idx.Skills))
	for _, s := range idx.Skills {
		rawCheck := rawDiscoverItem{
			ID:         s.SkillID,
			Kind:       s.Kind,
			Visibility: s.Visibility,
			Private:    s.Private,
			PriceCents: s.PriceCents,
			Sellable:   s.Sellable,
		}
		if !IsAllowedPublicFree(rawCheck) {
			continue
		}
		ver := strings.TrimSpace(s.Latest)
		if ver == "" && len(s.Versions) > 0 {
			ver = s.Versions[0]
		}
		if ver == "" {
			ver = "latest"
		}
		title := strings.TrimSpace(s.Title)
		if title == "" {
			title = s.SkillID
		}
		desc := strings.TrimSpace(s.Description)
		if desc == "" {
			desc = "Public skill bundle"
		}
		author := strings.TrimSpace(s.Author)
		if author == "" {
			author = "Community"
		}
		cat := strings.TrimSpace(s.Category)
		if cat == "" && len(s.Tags) > 0 {
			cat = s.Tags[0]
		}
		if cat == "" {
			cat = "Skills"
		}
		out = append(out, Item{
			ID:          s.SkillID,
			Source:      SourceAgentSkills,
			Kind:        "skill",
			Title:       title,
			Description: desc,
			Summary:     desc,
			Author:      author,
			Version:     ver,
			Category:    cat,
			Tags:        s.Tags,
			ContentHash: s.ContentHash,
		})
	}
	return out, nil
}

func (c *Client) loadItemAndFiles(ctx context.Context, id, tenant, source string, needAllContents bool) (Item, []FileSpec, string, string, error) {
	if source == SourceAgentSkills {
		return c.loadAgentSkill(ctx, id, needAllContents)
	}
	if source == SourceDiscover {
		return c.loadDiscoverItem(ctx, id, tenant, needAllContents)
	}
	// Auto-detect: try agent-skills first, then discover.
	if it, files, desc, sample, err := c.loadAgentSkill(ctx, id, needAllContents); err == nil {
		return it, files, desc, sample, nil
	}
	return c.loadDiscoverItem(ctx, id, tenant, needAllContents)
}

func (c *Client) loadAgentSkill(ctx context.Context, id string, needAllContents bool) (Item, []FileSpec, string, string, error) {
	manURL := fmt.Sprintf("%s/agent-skills/%s/latest", c.BaseURL, url.PathEscape(id))
	body, err := c.httpGet(ctx, manURL)
	if err != nil {
		return Item{}, nil, "", "", err
	}
	var man rawAgentSkillManifest
	if err := json.Unmarshal(body, &man); err != nil {
		return Item{}, nil, "", "", err
	}
	ver := strings.TrimSpace(man.Version)
	if ver == "" {
		ver = "latest"
	}
	item := Item{
		ID:          id,
		Source:      SourceAgentSkills,
		Kind:        "skill",
		Title:       id,
		Description: "Public skill bundle",
		Author:      "Community",
		Version:     ver,
		Category:    "Skills",
		ContentHash: man.ContentHash,
	}

	files := make([]FileSpec, 0, len(man.Files))
	var skillMD string
	for _, f := range man.Files {
		rel, err := sanitizeBundlePath(f.Path)
		if err != nil {
			return Item{}, nil, "", "", err
		}
		fs := FileSpec{Path: rel, Executable: isScriptPath(rel)}
		if needAllContents || strings.EqualFold(rel, "SKILL.md") || rel == man.Entry {
			fileURL := fmt.Sprintf("%s/agent-skills/%s/%s/%s", c.BaseURL, url.PathEscape(id), url.PathEscape(ver), escapePathSegments(rel))
			data, err := c.httpGet(ctx, fileURL)
			if err != nil {
				if needAllContents {
					return Item{}, nil, "", "", err
				}
			} else {
				fs.Content = data
				fs.SizeBytes = len(data)
				if strings.EqualFold(rel, "SKILL.md") || rel == man.Entry {
					skillMD = string(data)
				}
			}
		}
		files = append(files, fs)
	}

	fullDesc := item.Description
	if skillMD != "" {
		fm, mdBody := parseFrontMatter(skillMD)
		if v := fm["name"]; v != "" {
			item.Title = v
		}
		if v := fm["description"]; v != "" {
			item.Description = v
			item.Summary = v
		}
		if v := fm["author"]; v != "" {
			item.Author = v
		}
		if v := fm["category"]; v != "" {
			item.Category = v
		}
		if v := fm["license"]; v != "" {
			item.License = v
		}
		if trimmed := strings.TrimSpace(mdBody); trimmed != "" {
			fullDesc = trimmed
		} else if item.Description != "" {
			fullDesc = item.Description
		}
	}
	return item, files, fullDesc, "", nil
}

func (c *Client) loadDiscoverItem(ctx context.Context, id, tenant string, needAllContents bool) (Item, []FileSpec, string, string, error) {
	u, err := url.Parse(c.BaseURL + "/memory/discover/item")
	if err != nil {
		return Item{}, nil, "", "", err
	}
	q := u.Query()
	q.Set("id", id)
	if t := strings.TrimSpace(tenant); t != "" {
		q.Set("t", t)
	}
	u.RawQuery = q.Encode()

	body, err := c.httpGet(ctx, u.String())
	if err != nil {
		return Item{}, nil, "", "", err
	}
	var resp rawDiscoverItemResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return Item{}, nil, "", "", err
	}
	if resp.Item == nil {
		return Item{}, nil, "", "", errors.New("listing not found")
	}
	if !IsAllowedPublicFree(*resp.Item) {
		return Item{}, nil, "", "", errNotPublicFree
	}
	item := discoverToItem(*resp.Item)

	// Fetch bundle files from /memory/collections/{cid}/bundle when available.
	files, bundleErr := c.fetchCollectionBundle(ctx, item.ID, item.Tenant, item.Version)
	if bundleErr != nil {
		if errors.Is(bundleErr, errNotPublicFree) {
			return Item{}, nil, "", "", errNotPublicFree
		}
		if needAllContents {
			return Item{}, nil, "", "", bundleErr
		}
		// For preview when bundle endpoint requires auth or isn't present, synthesize a SKILL.md preview entry.
		files = []FileSpec{{Path: "SKILL.md"}}
	}

	fullDesc := strings.TrimSpace(resp.Item.Description)
	if resp.Item.Abstract != "" && len(resp.Item.Abstract) > len(fullDesc) {
		fullDesc = strings.TrimSpace(resp.Item.Abstract)
	}
	sample := strings.TrimSpace(resp.Item.Sample)
	if sample == "" {
		sample = strings.TrimSpace(resp.Item.Preview)
	}
	return item, files, fullDesc, sample, nil
}

func (c *Client) fetchCollectionBundle(ctx context.Context, cid, tenant, version string) ([]FileSpec, error) {
	u, err := url.Parse(fmt.Sprintf("%s/memory/collections/%s/bundle", c.BaseURL, url.PathEscape(cid)))
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if strings.TrimSpace(version) != "" {
		q.Set("version", version)
	}
	if strings.TrimSpace(tenant) != "" {
		q.Set("tenant", tenant)
	}
	u.RawQuery = q.Encode()

	body, err := c.httpGet(ctx, u.String())
	if err != nil {
		return nil, err
	}
	var bundle rawBundleResponse
	if err := json.Unmarshal(body, &bundle); err != nil {
		return nil, err
	}

	var files []FileSpec
	for _, m := range bundle.Members {
		mk := strings.ToLower(strings.TrimSpace(m.Kind))
		if mk == "session" || mk == "transcript" {
			return nil, errNotPublicFree
		}
		if m.Error == "payment_required" || m.Error == "license_revoked" {
			return nil, errNotPublicFree
		}
		for _, f := range m.Files {
			cleanFile, err := sanitizeBundlePath(f.Path)
			if err != nil {
				return nil, err
			}
			rel := cleanFile
			if len(bundle.Members) > 1 && m.ID != "" {
				if !validIDRe.MatchString(strings.TrimSpace(m.ID)) {
					return nil, fmt.Errorf("invalid bundle member id %q", m.ID)
				}
				if !strings.HasPrefix(rel, m.ID+"/") {
					rel = path.Join(m.ID, rel)
				}
			}
			clean, err := sanitizeBundlePath(rel)
			if err != nil {
				return nil, err
			}
			var data []byte
			if f.ContentB64 != "" {
				data, err = base64.StdEncoding.DecodeString(f.ContentB64)
				if err != nil {
					return nil, err
				}
			} else {
				data = []byte(f.Content)
			}
			files = append(files, FileSpec{
				Path:       clean,
				SizeBytes:  len(data),
				Executable: isScriptPath(clean),
				Content:    data,
			})
		}
	}
	return files, nil
}

func discoverToItem(raw rawDiscoverItem) Item {
	title := strings.TrimSpace(raw.Title)
	if title == "" {
		title = raw.ID
	}
	author := strings.TrimSpace(raw.AuthorHandle)
	if author != "" && !strings.HasPrefix(author, "@") {
		author = "@" + author
	}
	if author == "" {
		author = strings.TrimSpace(raw.Owner)
	}
	if author == "" {
		author = "Community"
	}
	ver := strings.TrimSpace(raw.Version)
	if ver == "" && raw.LatestRelease != nil {
		ver = strings.TrimSpace(raw.LatestRelease.Version)
	}
	if ver == "" {
		ver = "v1.0.0"
	}
	cat := strings.TrimSpace(raw.Category)
	if cat == "" && len(raw.Tags) > 0 {
		cat = strings.TrimSpace(raw.Tags[0])
	}
	if cat == "" {
		cat = "General"
	}
	lic := ""
	if raw.OpenLicence != nil {
		lic = strings.TrimSpace(raw.OpenLicence.Name)
		if lic == "" {
			lic = strings.TrimSpace(raw.OpenLicence.ShortID)
		}
	}
	summary := strings.TrimSpace(raw.Abstract)
	if summary == "" {
		summary = strings.TrimSpace(raw.Description)
	}
	return Item{
		ID:          strings.TrimSpace(raw.ID),
		Source:      SourceDiscover,
		Tenant:      strings.TrimSpace(raw.Tenant),
		Kind:        strings.TrimSpace(raw.Kind),
		Title:       title,
		Description: strings.TrimSpace(raw.Description),
		Summary:     summary,
		Author:      author,
		Version:     ver,
		Category:    cat,
		Tags:        raw.Tags,
		License:     lic,
	}
}

func (c *Client) installedIndex() map[string]InstalledSkill {
	out := map[string]InstalledSkill{}
	res := c.ListInstalled()
	for _, s := range res.Skills {
		out[s.ID] = s
	}
	return out
}

func (c *Client) readInstalledSkill(id string) (InstalledSkill, bool) {
	if c.SkillsDir == "" || !validIDRe.MatchString(id) {
		return InstalledSkill{}, false
	}
	if checkNoSymlinkPath(c.SkillsDir) != nil {
		return InstalledSkill{}, false
	}
	dir := filepath.Join(c.SkillsDir, id)
	if checkNoSymlinkPath(dir) != nil {
		return InstalledSkill{}, false
	}
	fi, err := os.Lstat(dir)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return InstalledSkill{}, false
	}
	receiptPath := filepath.Join(dir, receiptFilename)
	if data, err := readSafeRegularFile(receiptPath, maxFileBytes); err == nil {
		var rec InstalledSkill
		if json.Unmarshal(data, &rec) == nil {
			if rec.ID == "" {
				rec.ID = id
			}
			if rec.Title == "" {
				rec.Title = id
			}
			rec.InstallDir = dir
			return rec, true
		}
	}
	// Fallback: directory exists with files (e.g. manually placed SKILL.md).
	return InstalledSkill{
		ID:         id,
		Title:      id,
		Version:    "local",
		InstallDir: dir,
	}, true
}

func sanitizeBundlePath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("invalid NUL byte in path %q", raw)
	}
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if s == "" || strings.HasPrefix(s, "/") || strings.Contains(s, ":") {
		return "", fmt.Errorf("invalid relative path %q", raw)
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path escapes bundle root: %q", raw)
		}
		if strings.ContainsAny(seg, `<>:"|?*`) {
			return "", fmt.Errorf("invalid filename character in %q", raw)
		}
		upper := strings.ToUpper(seg)
		if dot := strings.IndexByte(upper, '.'); dot >= 0 {
			upper = upper[:dot]
		}
		if winReservedSkillNames[upper] {
			return "", fmt.Errorf("reserved Windows filename not allowed: %q", raw)
		}
	}
	cleaned := path.Clean(s)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("path escapes bundle root: %q", raw)
	}
	if cleaned == receiptFilename || strings.HasPrefix(cleaned, receiptFilename+"/") {
		return "", fmt.Errorf("reserved metadata path: %q", raw)
	}
	return cleaned, nil
}

func isScriptPath(rel string) bool {
	ext := strings.ToLower(path.Ext(rel))
	return scriptExt[ext]
}

func matchesCategory(it Item, catLower string) bool {
	if strings.EqualFold(it.Category, catLower) {
		return true
	}
	for _, t := range it.Tags {
		if strings.EqualFold(strings.TrimSpace(t), catLower) {
			return true
		}
	}
	return false
}

func matchesQuery(it Item, qLower string) bool {
	fields := []string{it.ID, it.Title, it.Description, it.Summary, it.Author, it.Category}
	fields = append(fields, it.Tags...)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), qLower) {
			return true
		}
	}
	return false
}

func parseFrontMatter(text string) (map[string]string, string) {
	fm := map[string]string{}
	if !strings.HasPrefix(text, "---") {
		return fm, text
	}
	rest := text[3:]
	if strings.HasPrefix(rest, "\r\n") {
		rest = rest[2:]
	} else if strings.HasPrefix(rest, "\n") {
		rest = rest[1:]
	} else {
		return fm, text
	}
	idx := strings.Index(rest, "\n---")
	if idx == -1 {
		return fm, text
	}
	header := rest[:idx]
	body := rest[idx+4:]
	for _, line := range strings.Split(header, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.Trim(strings.TrimSpace(v), "\"'")
		if k != "" && v != "" {
			fm[k] = v
		}
	}
	return fm, strings.TrimSpace(body)
}

func escapePathSegments(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
