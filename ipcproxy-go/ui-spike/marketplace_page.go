package main

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/marketplace"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const marketplaceRequestTimeout = 15 * time.Second

// MarketplaceUIEnabled is the single compile-time switch gating the Marketplace
// page and all Marketplace RPCs. Strictly false (OFF) for 0.1.8; no environment
// variable or page call can turn it on.
const MarketplaceUIEnabled = false

// ErrMsgMarketplaceDisabled is returned by all Marketplace RPCs while
// MarketplaceUIEnabled is false.
const ErrMsgMarketplaceDisabled = "not available in this version"

func (u *UI) marketplaceClient() *marketplace.Client {
	baseURL := ""
	skillsDir := ""
	if u != nil {
		baseURL = strings.TrimSpace(u.marketplaceBaseURL)
		skillsDir = strings.TrimSpace(u.marketplaceSkillsDir)
	}
	if baseURL == "" {
		baseURL = status.SnapshotWebBaseURL(u.Snapshot())
	}
	if skillsDir == "" {
		skillsDir = filepath.Join(u.statePrefsDir(), "skills")
	}
	var httpClient = u.marketplaceHTTPClient
	return marketplace.NewClient(baseURL, skillsDir, httpClient)
}

// MarketplaceBrowse lists public, free skills/items filtered by keyword, category,
// and optional installed-only toggle. Paid, private, and session-sharing items are
// always excluded.
func (u *UI) MarketplaceBrowse(query, category string, installedOnly bool) marketplace.BrowseResult {
	if !MarketplaceUIEnabled {
		return marketplace.BrowseResult{OK: false, ErrorMessage: ErrMsgMarketplaceDisabled}
	}
	ctx, cancel := context.WithTimeout(context.Background(), marketplaceRequestTimeout)
	defer cancel()
	return u.marketplaceClient().Browse(ctx, marketplace.BrowseFilter{
		Query:         query,
		Category:      category,
		InstalledOnly: installedOnly,
	})
}

// MarketplacePreview loads description, author, version, files, and permissions
// for a single public, free skill BEFORE installing.
func (u *UI) MarketplacePreview(id, tenant, source string) marketplace.PreviewResult {
	if !MarketplaceUIEnabled {
		return marketplace.PreviewResult{OK: false, ErrorMessage: ErrMsgMarketplaceDisabled}
	}
	ctx, cancel := context.WithTimeout(context.Background(), marketplaceRequestTimeout)
	defer cancel()
	return u.marketplaceClient().Preview(ctx, id, tenant, source)
}

// MarketplaceInstall atomically installs a free public skill into the app's local
// skills directory. If the skill already exists and overwrite is false, nothing is
// overwritten and NeedsConfirmOverwrite is returned so the UI can ask first.
func (u *UI) MarketplaceInstall(id, tenant, source string, overwrite bool) marketplace.InstallResult {
	if !MarketplaceUIEnabled {
		return marketplace.InstallResult{OK: false, ErrorMessage: ErrMsgMarketplaceDisabled}
	}
	ctx, cancel := context.WithTimeout(context.Background(), marketplaceRequestTimeout)
	defer cancel()
	return u.marketplaceClient().Install(ctx, marketplace.InstallRequest{
		ID:        id,
		Tenant:    tenant,
		Source:    source,
		Overwrite: overwrite,
	})
}

// MarketplaceUninstall removes a locally installed skill after explicit confirmation.
// When confirmed is false, nothing is deleted and NeedsConfirmDelete is returned.
func (u *UI) MarketplaceUninstall(id string, confirmed bool) marketplace.UninstallResult {
	if !MarketplaceUIEnabled {
		return marketplace.UninstallResult{OK: false, ErrorMessage: ErrMsgMarketplaceDisabled}
	}
	return u.marketplaceClient().Uninstall(id, confirmed)
}

// MarketplaceInstalled returns the locally installed skills in the app's skills directory.
func (u *UI) MarketplaceInstalled() marketplace.InstalledResult {
	if !MarketplaceUIEnabled {
		return marketplace.InstalledResult{OK: false, ErrorMessage: ErrMsgMarketplaceDisabled}
	}
	return u.marketplaceClient().ListInstalled()
}
