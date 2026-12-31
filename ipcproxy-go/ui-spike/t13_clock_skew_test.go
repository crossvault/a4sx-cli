package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSavedServiceT13ClockSkewAndMalformedTimestamps(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	origLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = origLocal }()

	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	ui := &UI{
		prefsDir:   dir,
		savedNowFn: func() time.Time { return now },
	}
	cat := ui.savedCatalogRef()
	if err := os.MkdirAll(cat.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}

	raw := `{
  "version": 1,
  "items": [
    {
      "id": "bad-ts",
      "name": "Malformed saved item",
      "kind": "session",
      "program": "Codex",
      "saved_at": "not-a-date",
      "deletes_on": "Invalid Date",
      "oldest_version_at": "",
      "last_checked_at": "2026-99-99T00:00:00Z",
      "computer_name": "pc-a",
      "storage_kind": "library",
      "version_count": 5,
      "max_versions": 5,
      "offline": true,
      "versions": [
        {"version_id": "v2", "saved_at": "2036-12-26T10:00:00Z", "deletes_on": "not-valid"},
        {"version_id": "v1", "saved_at": "", "deletes_on": "1970-01-01T00:00:00Z"}
      ]
    },
    {
      "id": "epoch-item",
      "name": "Epoch zero item",
      "kind": "cell",
      "program": "Claude Code",
      "saved_at": "1970-01-01T00:00:00Z",
      "deletes_on": "2026-12-27T10:00:00Z",
      "computer_name": "pc-b",
      "storage_kind": "library",
      "version_count": 1,
      "max_versions": 5
    }
  ]
}`
	if err := os.WriteFile(cat.IndexPath(), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	clocks := []time.Time{
		now,
		now.AddDate(-5, 0, 0),
		now.AddDate(10, 0, 0),
		time.Unix(0, 0).UTC(),
		{},
		time.Date(10050, 1, 1, 0, 0, 0, 0, time.UTC),
	}

	for _, c := range clocks {
		now = c
		listed := ui.ListSaved("")
		if listed.Error != "" {
			t.Fatalf("ListSaved failed at clock=%v: %s", c, listed.Error)
		}
		if len(listed.Items) != 2 {
			t.Fatalf("expected 2 items at clock=%v, got %d", c, len(listed.Items))
		}
		for _, it := range listed.Items {
			for _, s := range []string{
				it.SavedAt,
				it.WhenLabel,
				it.ExactSavedAt,
				it.DeletesOn,
				it.OldestVersionAt,
				it.LastCheckedAt,
				it.Retention.CapacityWarning,
				it.Retention.DeletesOnLabel,
				it.Retention.LastCheckedLabel,
			} {
				low := strings.ToLower(s)
				if strings.Contains(low, "invalid date") || strings.Contains(low, "nan") || strings.Contains(s, "Deletes  unless") {
					t.Fatalf("unsafe view string %q at clock=%v on item %s", s, c, it.ID)
				}
			}
			for _, v := range it.Versions {
				if v.SavedAt != "" {
					if _, err := time.Parse(time.RFC3339, v.SavedAt); err != nil {
						t.Fatalf("version SavedAt %q invalid RFC3339: %v", v.SavedAt, err)
					}
				}
				if strings.Contains(v.DeletesOnLabel, "Deletes  unless") || strings.Contains(strings.ToLower(v.WhenLabel), "invalid date") {
					t.Fatalf("unsafe version view at clock=%v: %+v", c, v)
				}
			}
		}

		opened := ui.OpenSavedItem("bad-ts")
		if !opened.OK || opened.Item == nil {
			t.Fatalf("OpenSavedItem(bad-ts) failed at clock=%v: %+v", c, opened)
		}
		if opened.Item.WhenLabel != "Unknown time" {
			t.Fatalf("expected Unknown time for malformed SavedAt, got %q", opened.Item.WhenLabel)
		}
	}
}
