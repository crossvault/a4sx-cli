package status

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// AccountCacheTTL is the default in-memory cache lifetime for detected subscription/router accounts and usage.
const AccountCacheTTL = 5 * time.Minute

const (
	ProviderAntigravity = "antigravity"
	ProviderClaudeCode  = "claude-code"
	ProviderCursor      = "cursor"
	ProviderA4SXRouter  = "a4sx-router"

	BillingSubscription = "subscription"
	BillingRouter       = "router"

	// Source labels distinguishing per-cell overlay config vs user-level default config.
	AccountSourceCellOverlay = "cell overlay"
	AccountSourceUserDefault = "default"
)

// AccountUsage describes one detected subscription or router-metered account (strictly non-secret display metadata).
type AccountUsage struct {
	Provider     string            `json:"provider"`
	BillingMode  string            `json:"billing_mode"`
	Account      string            `json:"account"`
	Plan         string            `json:"plan,omitempty"`
	Source       string            `json:"source,omitempty"`
	Cells        []string          `json:"cells"`
	Limits       []RateLimitWindow `json:"limits,omitempty"`
	UsageSummary string            `json:"usage_summary"`
	UpdatedAt    int64             `json:"updated_at"`
}

// CellAccountSummary surfaces a cell's mapped subscription account, friendly plan, and primary weekly limit window.
type CellAccountSummary struct {
	Provider     string            `json:"provider"`
	Account      string            `json:"account"`
	Plan         string            `json:"plan,omitempty"`
	Source       string            `json:"source,omitempty"`
	Weekly       *RateLimitWindow  `json:"weekly,omitempty"`
	Limits       []RateLimitWindow `json:"limits,omitempty"`
	UsageSummary string            `json:"usage_summary,omitempty"`
}

// AccountsSnapshot is the in-memory cached accounts & usage payload returned to the desktop UI.
type AccountsSnapshot struct {
	UpdatedAt       int64                         `json:"updated_at"`
	CacheTTLSeconds int                           `json:"cache_ttl_seconds"`
	Accounts        []AccountUsage                `json:"accounts"`
	CellLimits      map[string][]RateLimitWindow  `json:"cell_limits,omitempty"`
	CellAccounts    map[string]CellAccountSummary `json:"cell_accounts,omitempty"`
}

// claudeAccountInfo holds strictly allowlisted display fields parsed in memory from a Claude config file.
type claudeAccountInfo struct {
	EmailAddress     string
	OrganizationName string
	BillingType      string
	SubscriptionType string
	RateLimitTier    string
}

func (c claudeAccountInfo) empty() bool {
	return c.EmailAddress == "" && c.OrganizationName == "" && c.BillingType == "" &&
		c.SubscriptionType == "" && c.RateLimitTier == ""
}

func (c claudeAccountInfo) displayLabel() string {
	switch {
	case c.EmailAddress != "" && c.OrganizationName != "" && !strings.EqualFold(c.EmailAddress, c.OrganizationName):
		return c.EmailAddress + " · " + c.OrganizationName
	case c.EmailAddress != "":
		return c.EmailAddress
	case c.OrganizationName != "":
		return c.OrganizationName
	default:
		return "Claude Code"
	}
}

func (c claudeAccountInfo) planLabel() string {
	return formatClaudePlan(c.BillingType, c.SubscriptionType, c.RateLimitTier)
}

func formatClaudePlan(billingType, subscriptionType, rateLimitTier string) string {
	for _, raw := range []string{rateLimitTier, subscriptionType, billingType} {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			continue
		}
		switch {
		case strings.Contains(low, "max_20x") || strings.Contains(low, "20x"):
			return "Claude Max (20x)"
		case strings.Contains(low, "max_5x") || strings.Contains(low, "5x"):
			return "Claude Max (5x)"
		case strings.Contains(low, "ultra"):
			return "Claude Ultra"
		case strings.Contains(low, "max"):
			return "Claude Max"
		case strings.Contains(low, "pro"):
			return "Claude Pro"
		case strings.Contains(low, "team"):
			return "Claude Team"
		case strings.Contains(low, "enterprise"):
			return "Claude Enterprise"
		case strings.Contains(low, "stripe_subscription") || strings.Contains(low, "subscription"):
			return "Claude Subscription"
		}
	}
	for _, raw := range []string{rateLimitTier, subscriptionType, billingType} {
		s := strings.TrimSpace(raw)
		if s != "" {
			return strings.ReplaceAll(s, "_", " ")
		}
	}
	return ""
}

// DefaultAntigravityStoragePath returns the OS-standard path to Antigravity's app_storage.json.
func DefaultAntigravityStoragePath() string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(appData, "antigravity", "app_storage.json")
		}
		return filepath.Join(home, "AppData", "Roaming", "antigravity", "app_storage.json")
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "antigravity", "app_storage.json")
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			return filepath.Join(xdg, "antigravity", "app_storage.json")
		}
		return filepath.Join(home, ".config", "antigravity", "app_storage.json")
	}
}

// DefaultClaudeUserConfigPath returns the user-level Claude Code config path (~/.claude.json or $CLAUDE_CONFIG_DIR/.claude.json).
func DefaultClaudeUserConfigPath() string {
	if d := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); d != "" {
		return filepath.Join(d, ".claude.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".claude.json")
}

// AccountDetector discovers non-secret subscription/router account metadata on an in-memory 5-minute TTL cache.
// All path fields are injectable so isolated unit tests only ever read t.TempDir().
type AccountDetector struct {
	CLI                    Amdx
	RunCmd                 CommandRunner // optional override for tests (defaults to direct exec of CLI)
	AntigravityStoragePath string        // optional override for tests (defaults to DefaultAntigravityStoragePath)
	ClaudeUserConfigPath   string        // optional override for tests (defaults to DefaultClaudeUserConfigPath)
	A4SXDir                string        // optional override for tests (defaults to A4SX(); per-cell overlays live under harness/<cell>/claude/.claude.json)
	TTL                    time.Duration // defaults to AccountCacheTTL (5m)
	Now                    func() time.Time

	mu                   sync.Mutex
	hasCache             bool
	cachedAt             time.Time
	cachedAgyUser        string
	cachedClaudeUser     claudeAccountInfo
	cachedClaudeOverlays map[string]claudeAccountInfo
	cachedRateLimits     map[string][]RateLimitWindow
	cachedUsage          map[string]any
	cachedUsageOK        bool
}

// NewAccountDetector creates an AccountDetector backed by cli with an in-memory 5-minute cache TTL.
func NewAccountDetector(cli Amdx) *AccountDetector {
	return &AccountDetector{
		CLI: cli,
		TTL: AccountCacheTTL,
	}
}

func (d *AccountDetector) ttl() time.Duration {
	if d != nil && d.TTL > 0 {
		return d.TTL
	}
	return AccountCacheTTL
}

func (d *AccountDetector) now() time.Time {
	if d != nil && d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *AccountDetector) agyStoragePath() string {
	if d != nil && strings.TrimSpace(d.AntigravityStoragePath) != "" {
		return d.AntigravityStoragePath
	}
	return DefaultAntigravityStoragePath()
}

func (d *AccountDetector) claudeUserPath() string {
	if d != nil && strings.TrimSpace(d.ClaudeUserConfigPath) != "" {
		return d.ClaudeUserConfigPath
	}
	return DefaultClaudeUserConfigPath()
}

func (d *AccountDetector) a4sxDir() string {
	if d != nil && strings.TrimSpace(d.A4SXDir) != "" {
		return d.A4SXDir
	}
	return A4SX()
}

// Invalidate clears the in-memory cached account data so the next Get refreshes immediately.
func (d *AccountDetector) Invalidate() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.hasCache = false
	d.mu.Unlock()
}

// Get returns cached accounts & usage when within the 5-minute TTL, or refreshes from disk/CLI
// when forceRefresh is true or the cache has expired. Local cells from snap are mapped onto matching accounts.
func (d *AccountDetector) Get(ctx context.Context, snap *Snapshot, forceRefresh bool) AccountsSnapshot {
	now := d.now()
	ttl := d.ttl()

	d.mu.Lock()
	if !forceRefresh && d.hasCache && now.Sub(d.cachedAt) < ttl {
		agyUser := d.cachedAgyUser
		claudeUser := d.cachedClaudeUser
		claudeOverlays := cloneClaudeOverlays(d.cachedClaudeOverlays)
		fileLimits := cloneRateLimitMap(d.cachedRateLimits)
		usage := d.cachedUsage
		usageOK := d.cachedUsageOK
		updatedAt := d.cachedAt.Unix()
		d.mu.Unlock()
		return buildAccountsSnapshot(updatedAt, int(ttl.Seconds()), agyUser, claudeUser, claudeOverlays, fileLimits, usage, usageOK, snap)
	}
	d.mu.Unlock()

	agyUser := readAntigravityUsername(d.agyStoragePath())
	claudeUser := readClaudeAccount(d.claudeUserPath())
	claudeOverlays := readClaudeOverlayAccounts(d.a4sxDir(), snap)
	fileLimits := readAttachRateLimits(d.a4sxDir(), snap)
	usage, usageOK := d.fetchMeshUsage(ctx)

	d.mu.Lock()
	d.hasCache = true
	d.cachedAt = now
	d.cachedAgyUser = agyUser
	d.cachedClaudeUser = claudeUser
	d.cachedClaudeOverlays = cloneClaudeOverlays(claudeOverlays)
	d.cachedRateLimits = cloneRateLimitMap(fileLimits)
	d.cachedUsage = usage
	d.cachedUsageOK = usageOK
	updatedAt := d.cachedAt.Unix()
	d.mu.Unlock()

	return buildAccountsSnapshot(updatedAt, int(ttl.Seconds()), agyUser, claudeUser, claudeOverlays, fileLimits, usage, usageOK, snap)
}

func cloneRateLimitMap(in map[string][]RateLimitWindow) map[string][]RateLimitWindow {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]RateLimitWindow, len(in))
	for k, v := range in {
		cp := make([]RateLimitWindow, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

// readAttachRateLimits reads optional non-secret local rate-limit JSON files at
// <a4sxDir>/attach/rate-limits/<cell>.json (validated strictly with ValidateCellName).
func readAttachRateLimits(a4sxDir string, snap *Snapshot) map[string][]RateLimitWindow {
	if strings.TrimSpace(a4sxDir) == "" {
		return nil
	}
	dir := filepath.Join(a4sxDir, "attach", "rate-limits")
	candidates := map[string]bool{}
	_, _, _, allCells := groupCellsByHarness(snap)
	for _, c := range allCells {
		if isCellName(c) {
			candidates[c] = true
		}
	}
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			cell := strings.TrimSuffix(e.Name(), ".json")
			if isCellName(cell) {
				candidates[cell] = true
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	out := map[string][]RateLimitWindow{}
	for cell := range candidates {
		if wins := readCellRateLimitFile(dir, cell); len(wins) > 0 {
			out[cell] = wins
		}
	}
	return out
}

// readCellRateLimitFile parses one strictly validated <dir>/<cell>.json using a closed schema,
// discarding all unknown or sensitive fields immediately in memory.
func readCellRateLimitFile(dir, cell string) []RateLimitWindow {
	if !isCellName(cell) {
		return nil
	}
	var doc rawRateLimitObject
	if !decodeAllowlistedJSON(filepath.Join(dir, cell+".json"), 64<<10, &doc) {
		return nil
	}
	return buildRateLimitsFromObject(doc, "rate-limits.json")
}

func cloneClaudeOverlays(in map[string]claudeAccountInfo) map[string]claudeAccountInfo {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]claudeAccountInfo, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// agyStorageMinimal unmarshals ONLY the non-secret lastLoginUsername key (flat or nested) and discards all other fields.
type agyStorageMinimal struct {
	Flat string `json:"agy.onboarding.lastLoginUsername"`
	Agy  *struct {
		Onboarding *struct {
			LastLoginUsername string `json:"lastLoginUsername"`
		} `json:"onboarding"`
	} `json:"agy"`
}

func readAntigravityUsername(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	var doc agyStorageMinimal
	if !decodeAllowlistedJSON(path, 2<<20, &doc) {
		return ""
	}
	user := strings.TrimSpace(doc.Flat)
	if user == "" && doc.Agy != nil && doc.Agy.Onboarding != nil {
		user = strings.TrimSpace(doc.Agy.Onboarding.LastLoginUsername)
	}
	return cleanDisplayField(user)
}

// claudeConfigMinimal unmarshals ONLY allowlisted oauthAccount display fields
// in memory and immediately discards all other fields (projects, history, tokens, cookies, etc.).
type claudeConfigMinimal struct {
	OAuthAccount *struct {
		EmailAddress     string `json:"emailAddress"`
		OrganizationName string `json:"organizationName"`
		BillingType      string `json:"billingType"`
		SubscriptionType string `json:"subscriptionType"`
		RateLimitTier    string `json:"rateLimitTier"`
	} `json:"oauthAccount"`
}

func readClaudeAccount(path string) claudeAccountInfo {
	if strings.TrimSpace(path) == "" {
		return claudeAccountInfo{}
	}
	var doc claudeConfigMinimal
	if !decodeAllowlistedJSON(path, 16<<20, &doc) || doc.OAuthAccount == nil {
		return claudeAccountInfo{}
	}
	return claudeAccountInfo{
		EmailAddress:     cleanDisplayField(doc.OAuthAccount.EmailAddress),
		OrganizationName: cleanDisplayField(doc.OAuthAccount.OrganizationName),
		BillingType:      cleanDisplayField(doc.OAuthAccount.BillingType),
		SubscriptionType: cleanDisplayField(doc.OAuthAccount.SubscriptionType),
		RateLimitTier:    cleanDisplayField(doc.OAuthAccount.RateLimitTier),
	}
}

// readClaudeOverlayAccounts reads allowlisted display fields from each cell's isolated Claude overlay
// (<a4sxDir>/harness/<cell>/claude/.claude.json) strictly in memory.
func readClaudeOverlayAccounts(a4sxDir string, snap *Snapshot) map[string]claudeAccountInfo {
	if strings.TrimSpace(a4sxDir) == "" {
		return nil
	}
	candidates := map[string]bool{}
	_, claudeCells, _, _ := groupCellsByHarness(snap)
	for _, c := range claudeCells {
		if isCellName(c) {
			candidates[c] = true
		}
	}
	harnessRoot := filepath.Join(a4sxDir, "harness")
	if entries, err := os.ReadDir(harnessRoot); err == nil {
		for _, ent := range entries {
			if ent.IsDir() && isCellName(ent.Name()) {
				candidates[ent.Name()] = true
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	out := map[string]claudeAccountInfo{}
	for cell := range candidates {
		overlayPath := filepath.Join(harnessRoot, cell, "claude", ".claude.json")
		if info := readClaudeAccount(overlayPath); !info.empty() {
			out[cell] = info
		}
	}
	return out
}

// decodeAllowlistedJSON streams a bounded regular JSON file directly into a minimal allowlisted struct
// without retaining unmapped fields in memory or writing anything to disk.
func decodeAllowlistedJSON(path string, maxBytes int64, dst any) bool {
	if maxBytes <= 0 {
		return false
	}
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return true
}

func cleanDisplayField(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\r\n\t") {
		return ""
	}
	clean := SanitizeOutputWithLimit(s, 160)
	if clean == "" || strings.Contains(clean, "[REDACTED") {
		return ""
	}
	return clean
}

func (d *AccountDetector) fetchMeshUsage(ctx context.Context) (map[string]any, bool) {
	runner := &ActionRunner{
		CLI:            d.CLI,
		RunCmd:         d.RunCmd,
		DefaultTimeout: DefaultHostStatusTimeout,
	}
	out, err := runner.run(ctx, DefaultHostStatusTimeout, []string{"mesh", "usage", "--json"})
	if err != nil {
		return nil, false
	}
	parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout)
	if jsonErr != nil || len(parsed) == 0 {
		return nil, false
	}
	return parsed, true
}

func buildAccountsSnapshot(
	updatedAt int64,
	ttlSeconds int,
	agyUser string,
	claudeUser claudeAccountInfo,
	claudeOverlays map[string]claudeAccountInfo,
	fileLimits map[string][]RateLimitWindow,
	usage map[string]any,
	usageOK bool,
	snap *Snapshot,
) AccountsSnapshot {
	agyCells, claudeCells, cursorCells, allCells := groupCellsByHarness(snap)
	cellLimits := mergeCellRateLimits(fileLimits, snap)
	accounts := make([]AccountUsage, 0, 5)

	if agyUser != "" || len(agyCells) > 0 {
		acct := agyUser
		if acct == "" {
			acct = "Antigravity"
		}
		limits := aggregateCellLimits(agyCells, cellLimits)
		summary := UnavailableQuotaAntigravity
		if len(limits) > 0 {
			summary = summarizeRateLimits(limits)
		}
		accounts = append(accounts, AccountUsage{
			Provider:     ProviderAntigravity,
			BillingMode:  BillingSubscription,
			Account:      acct,
			Cells:        agyCells,
			Limits:       limits,
			UsageSummary: summary,
			UpdatedAt:    updatedAt,
		})
	}

	accounts = append(accounts, buildClaudeAccounts(updatedAt, claudeCells, claudeUser, claudeOverlays, cellLimits)...)

	if len(cursorCells) > 0 {
		limits := aggregateCellLimits(cursorCells, cellLimits)
		summary := UnavailableQuotaCursor
		if len(limits) > 0 {
			summary = summarizeRateLimits(limits)
		}
		accounts = append(accounts, AccountUsage{
			Provider:     ProviderCursor,
			BillingMode:  BillingSubscription,
			Account:      "Cursor",
			Cells:        cursorCells,
			Limits:       limits,
			UsageSummary: summary,
			UpdatedAt:    updatedAt,
		})
	}

	if usageOK {
		accounts = append(accounts, AccountUsage{
			Provider:     ProviderA4SXRouter,
			BillingMode:  BillingRouter,
			Account:      routerAccountLabel(snap),
			Plan:         routerPlanLabel(usage),
			Cells:        allCells,
			UsageSummary: formatRouterUsageSummary(usage),
			UpdatedAt:    updatedAt,
		})
	}

	cellAccounts := buildCellAccountSummaries(accounts, cellLimits)

	return AccountsSnapshot{
		UpdatedAt:       updatedAt,
		CacheTTLSeconds: ttlSeconds,
		Accounts:        accounts,
		CellLimits:      cellLimits,
		CellAccounts:    cellAccounts,
	}
}

func pickWeeklyWindow(limits []RateLimitWindow) *RateLimitWindow {
	if len(limits) == 0 {
		return nil
	}
	for i := range limits {
		low := strings.ToLower(limits[i].Label)
		if strings.Contains(low, "weekly") || strings.Contains(low, "7d") || strings.Contains(low, "seven") {
			w := limits[i]
			return &w
		}
	}
	w := limits[0]
	return &w
}

func buildCellAccountSummaries(accounts []AccountUsage, cellLimits map[string][]RateLimitWindow) map[string]CellAccountSummary {
	out := map[string]CellAccountSummary{}
	for _, a := range accounts {
		if a.Provider == ProviderA4SXRouter {
			continue
		}
		for _, cell := range a.Cells {
			if cell == "" {
				continue
			}
			var lims []RateLimitWindow
			if raw := cellLimits[cell]; len(raw) > 0 {
				lims = make([]RateLimitWindow, len(raw))
				copy(lims, raw)
			}
			summary := a.UsageSummary
			if len(lims) > 0 {
				summary = summarizeRateLimits(lims)
			}
			out[cell] = CellAccountSummary{
				Provider:     a.Provider,
				Account:      a.Account,
				Plan:         a.Plan,
				Source:       a.Source,
				Weekly:       pickWeeklyWindow(lims),
				Limits:       lims,
				UsageSummary: summary,
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeCellRateLimits(fileLimits map[string][]RateLimitWindow, snap *Snapshot) map[string][]RateLimitWindow {
	out := cloneRateLimitMap(fileLimits)
	if out == nil {
		out = map[string][]RateLimitWindow{}
	}
	if snap != nil {
		for cell, ps := range snap.Proxies {
			if len(ps.RateLimits) > 0 {
				cp := make([]RateLimitWindow, len(ps.RateLimits))
				copy(cp, ps.RateLimits)
				out[cell] = cp
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func aggregateCellLimits(cells []string, cellLimits map[string][]RateLimitWindow) []RateLimitWindow {
	if len(cells) == 0 || len(cellLimits) == 0 {
		return nil
	}
	byLabel := map[string]RateLimitWindow{}
	order := []string{}
	for _, c := range cells {
		for _, w := range cellLimits[c] {
			prev, exists := byLabel[w.Label]
			if !exists {
				byLabel[w.Label] = w
				order = append(order, w.Label)
			} else if w.RemainingPct < prev.RemainingPct {
				byLabel[w.Label] = w
			}
		}
	}
	if len(order) == 0 {
		return nil
	}
	out := make([]RateLimitWindow, 0, len(order))
	for _, lbl := range order {
		out = append(out, byLabel[lbl])
	}
	return out
}

func summarizeRateLimits(limits []RateLimitWindow) string {
	parts := make([]string, 0, len(limits))
	for _, w := range limits {
		parts = append(parts, fmt.Sprintf("%s: %.0f%% left", w.Label, w.RemainingPct))
	}
	return strings.Join(parts, " · ")
}

func buildClaudeAccounts(
	updatedAt int64,
	claudeCells []string,
	userDefault claudeAccountInfo,
	overlays map[string]claudeAccountInfo,
	cellLimits map[string][]RateLimitWindow,
) []AccountUsage {
	type groupKey struct {
		source string
		label  string
		plan   string
	}
	groups := map[groupKey][]string{}
	order := []groupKey{}
	add := func(k groupKey, cell string) {
		if _, exists := groups[k]; !exists {
			groups[k] = []string{}
			order = append(order, k)
		}
		if cell != "" {
			groups[k] = append(groups[k], cell)
		}
	}

	// Merge cells discovered from snapshot and cells with explicit Claude overlays.
	cellSet := map[string]bool{}
	for _, c := range claudeCells {
		cellSet[c] = true
	}
	for c := range overlays {
		cellSet[c] = true
	}
	sortedCells := make([]string, 0, len(cellSet))
	for c := range cellSet {
		sortedCells = append(sortedCells, c)
	}
	sort.Strings(sortedCells)

	usedDefault := false
	for _, cell := range sortedCells {
		if ov, ok := overlays[cell]; ok && !ov.empty() {
			add(groupKey{source: AccountSourceCellOverlay, label: ov.displayLabel(), plan: ov.planLabel()}, cell)
			continue
		}
		usedDefault = true
		if !userDefault.empty() {
			add(groupKey{source: AccountSourceUserDefault, label: userDefault.displayLabel(), plan: userDefault.planLabel()}, cell)
		} else {
			add(groupKey{source: "", label: "Claude Code", plan: ""}, cell)
		}
	}

	// If user-level ~/.claude.json has an account even when no local Claude cells are running yet, show it cleanly.
	if !usedDefault && !userDefault.empty() {
		add(groupKey{source: AccountSourceUserDefault, label: userDefault.displayLabel(), plan: userDefault.planLabel()}, "")
	}

	// Deterministic order: cell overlays first (sorted by account label), then user default.
	sort.Slice(order, func(i, j int) bool {
		if order[i].source != order[j].source {
			if order[i].source == AccountSourceCellOverlay {
				return true
			}
			if order[j].source == AccountSourceCellOverlay {
				return false
			}
		}
		if order[i].label != order[j].label {
			return order[i].label < order[j].label
		}
		return order[i].plan < order[j].plan
	})

	out := make([]AccountUsage, 0, len(order))
	for _, k := range order {
		cells := groups[k]
		sort.Strings(cells)
		limits := aggregateCellLimits(cells, cellLimits)
		summary := UnavailableQuotaClaude
		if len(limits) > 0 {
			summary = summarizeRateLimits(limits)
		}
		out = append(out, AccountUsage{
			Provider:     ProviderClaudeCode,
			BillingMode:  BillingSubscription,
			Account:      k.label,
			Plan:         k.plan,
			Source:       k.source,
			Cells:        cells,
			Limits:       limits,
			UsageSummary: summary,
			UpdatedAt:    updatedAt,
		})
	}
	return out
}

func groupCellsByHarness(snap *Snapshot) (agyCells, claudeCells, cursorCells, allCells []string) {
	agyCells = []string{}
	claudeCells = []string{}
	cursorCells = []string{}
	allCells = []string{}
	if snap == nil {
		return
	}

	harnessByCell := map[string]string{}
	seenCells := map[string]bool{}

	if meMap, ok := snap.Me.(map[string]any); ok {
		if list, ok := meMap["cells"].([]any); ok {
			for _, item := range list {
				if cm, ok := item.(map[string]any); ok {
					name, _ := cm["name"].(string)
					h, _ := cm["harness"].(string)
					if name != "" && h != "" {
						harnessByCell[name] = h
					}
				}
			}
		}
	}
	for _, s := range snap.Sessions {
		if s.Cell != "" {
			seenCells[s.Cell] = true
			if h := DetectHarnessFull(s.Harness, s.Entrypoint, false, "", s.Cell); h != "" {
				harnessByCell[s.Cell] = h
			}
		}
	}
	if cellsMap, ok := snap.Cells.(map[string]any); ok {
		if list, ok := cellsMap["cells"].([]any); ok {
			for _, item := range list {
				if cm, ok := item.(map[string]any); ok {
					if name, _ := cm["name"].(string); name != "" {
						seenCells[name] = true
						if h, _ := cm["harness"].(string); h != "" && harnessByCell[name] == "" {
							harnessByCell[name] = h
						}
					}
				}
			}
		}
	}
	for name, fl := range snap.Flows {
		if name != "" {
			seenCells[name] = true
			if h := DetectHarnessFull(fl.Harness, "", fl.AgyAttach, "", name); h != "" {
				harnessByCell[name] = h
			}
		}
	}
	for name, ps := range snap.Proxies {
		if name != "" {
			seenCells[name] = true
			if h := DetectHarnessFull(ps.Harness, "", ps.AgyAttach, "", name); h != "" {
				harnessByCell[name] = h
			}
		}
	}

	for name := range seenCells {
		allCells = append(allCells, name)
		h := strings.ToLower(strings.TrimSpace(DetectHarnessFull(harnessByCell[name], "", false, "", name)))
		switch {
		case IsAgyHarness(h):
			agyCells = append(agyCells, name)
		case IsCursorHarness(h):
			cursorCells = append(cursorCells, name)
		case h == "" || strings.HasPrefix(h, "claude") || h == "cli":
			claudeCells = append(claudeCells, name)
		}
	}
	sort.Strings(agyCells)
	sort.Strings(claudeCells)
	sort.Strings(cursorCells)
	sort.Strings(allCells)
	return
}

// routerAccountLabel is the account's name as a4sx reports it (`mesh me`), the same one the window shows (app.js, accountIdentity).
func routerAccountLabel(snap *Snapshot) string {
	if snap != nil {
		me, _ := snap.Me.(map[string]any)
		account := me["account"]
		if m, ok := account.(map[string]any); ok {
			account = ""
			for _, k := range []string{"display_name", "name", "email"} {
				if s, _ := m[k].(string); s != "" {
					account = s
					break
				}
			}
		}
		if s, _ := account.(string); strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return "a4sx account"
}

func routerPlanLabel(usage map[string]any) string {
	if mp, ok := usage["mesh_plan"].(map[string]any); ok {
		for _, k := range []string{"plan_name", "plan"} {
			if s, ok := mp[k].(string); ok {
				s = strings.TrimSpace(s)
				if s != "" && !strings.EqualFold(s, "unknown") {
					return s
				}
			}
		}
	}
	if s, ok := usage["plan"].(string); ok {
		s = strings.TrimSpace(s)
		if s != "" && !strings.EqualFold(s, "unknown") {
			return s
		}
	}
	return ""
}

func formatRouterUsageSummary(usage map[string]any) string {
	var parts []string
	if bt, ok := usage["bytes_today"].(map[string]any); ok {
		used, hasUsed := numField(bt, "used")
		limit, hasLimit := numField(bt, "limit")
		switch {
		case hasUsed && hasLimit && limit > 0:
			parts = append(parts, fmt.Sprintf("%s / %s relay today", formatBytes(used), formatBytes(limit)))
		case hasUsed:
			parts = append(parts, fmt.Sprintf("%s relay today", formatBytes(used)))
		}
	}
	if lk, ok := usage["links"].(map[string]any); ok {
		open, hasOpen := numField(lk, "open")
		limit, hasLimit := numField(lk, "limit")
		switch {
		case hasOpen && hasLimit && limit > 0:
			parts = append(parts, fmt.Sprintf("%d / %d links", int64(open), int64(limit)))
		case hasOpen:
			if int64(open) == 1 {
				parts = append(parts, "1 link open")
			} else {
				parts = append(parts, fmt.Sprintf("%d links open", int64(open)))
			}
		}
	}
	if rt, ok := usage["router"].(map[string]any); ok {
		if reqs, ok := numField(rt, "requests_today"); ok {
			if int64(reqs) == 1 {
				parts = append(parts, "1 request today")
			} else {
				parts = append(parts, fmt.Sprintf("%d requests today", int64(reqs)))
			}
		}
		if toks, ok := numField(rt, "tokens_today"); ok {
			parts = append(parts, fmt.Sprintf("%d tokens today", int64(toks)))
		}
	}
	if len(parts) == 0 {
		return TextConnectedToA4sxRouter
	}
	return strings.Join(parts, " · ")
}

func numField(m map[string]any, key string) (float64, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	default:
		return 0, false
	}
}

func formatBytes(n float64) string {
	if n < 0 {
		n = 0
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	for _, u := range units {
		if n < 1024 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%.0f B", n)
			}
			return fmt.Sprintf("%.1f %s", n, u)
		}
		n /= 1024
	}
	return fmt.Sprintf("%.1f TB", n)
}
