package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
)

func newDisabledMarketplaceUI(t *testing.T) (*UI, string, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "must not be called", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	u := &UI{
		marketplaceBaseURL:    srv.URL,
		marketplaceSkillsDir:  dir,
		marketplaceHTTPClient: srv.Client(),
	}
	return u, dir, &hits
}

func assertNoFilesOrRequests(t *testing.T, dir string, hits *atomic.Int64) {
	t.Helper()
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests while marketplace is disabled, got %d", hits.Load())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty skills dir while marketplace is disabled, found %d entries", len(entries))
	}
}

func TestMarketplaceBrowseDisabled(t *testing.T) {
	u, dir, hits := newDisabledMarketplaceUI(t)
	res := u.MarketplaceBrowse("test", "", false)
	if res.OK || res.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Fatalf("got %+v, want OK=false ErrorMessage=%q", res, ErrMsgMarketplaceDisabled)
	}
	assertNoFilesOrRequests(t, dir, hits)
}

func TestMarketplacePreviewDisabled(t *testing.T) {
	u, dir, hits := newDisabledMarketplaceUI(t)
	res := u.MarketplacePreview("skill-1", "default", "public")
	if res.OK || res.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Fatalf("got %+v, want OK=false ErrorMessage=%q", res, ErrMsgMarketplaceDisabled)
	}
	assertNoFilesOrRequests(t, dir, hits)
}

func TestMarketplaceInstallDisabled(t *testing.T) {
	u, dir, hits := newDisabledMarketplaceUI(t)
	res := u.MarketplaceInstall("skill-1", "default", "public", true)
	if res.OK || res.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Fatalf("got %+v, want OK=false ErrorMessage=%q", res, ErrMsgMarketplaceDisabled)
	}
	assertNoFilesOrRequests(t, dir, hits)
}

func TestMarketplaceUninstallDisabled(t *testing.T) {
	u, dir, hits := newDisabledMarketplaceUI(t)
	res := u.MarketplaceUninstall("skill-1", true)
	if res.OK || res.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Fatalf("got %+v, want OK=false ErrorMessage=%q", res, ErrMsgMarketplaceDisabled)
	}
	assertNoFilesOrRequests(t, dir, hits)
}

func TestMarketplaceInstalledDisabled(t *testing.T) {
	u, dir, hits := newDisabledMarketplaceUI(t)
	res := u.MarketplaceInstalled()
	if res.OK || res.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Fatalf("got %+v, want OK=false ErrorMessage=%q", res, ErrMsgMarketplaceDisabled)
	}
	assertNoFilesOrRequests(t, dir, hits)
}
