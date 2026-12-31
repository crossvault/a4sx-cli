package sessionbackup

import (
	"testing"
	"time"
)

func TestParseAntigravityAnnotationTitle(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "single line with last_user_view_time",
			raw:  `title:"Release checklist" last_user_view_time:{seconds:1735390000 nanos:123}`,
			want: "Release checklist",
		},
		{
			name: "escapes quote backslash newline tab cr",
			raw:  `title:"Say \"hi\" \\ line1\nline2\tend\r!" last_user_view_time:{seconds:1}`,
			want: `Say "hi" \ line1 line2 end !`,
		},
		{
			name: "octal utf8 umlaut",
			raw:  `title:"Pr\303\274fung \303\244\303\266\303\274" last_user_view_time:{seconds:2}`,
			want: "Prüfung äöü",
		},
		{
			name: "single quoted value",
			raw:  `title: 'Single \'quoted\' chat' last_user_view_time:{seconds:3}`,
			want: "Single 'quoted' chat",
		},
		{
			name: "title not first field on line",
			raw:  `last_user_view_time:{seconds:10} subtitle:"Ignore me" title:"Real title" extra:1`,
			want: "Real title",
		},
		{
			name: "unclosed quote returns empty",
			raw:  `title:"Unclosed chat last_user_view_time:{seconds:1}`,
			want: "",
		},
		{
			name: "unquoted raw metadata returns empty",
			raw:  `title: {seconds:1735390000} last_user_view_time:{seconds:2}`,
			want: "",
		},
		{
			name: "malformed escape returns empty",
			raw:  `title:"Bad \x41 escape"`,
			want: "",
		},
		{
			name: "subtitle only ignored",
			raw:  `subtitle:"Should not match"`,
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseAntigravityAnnotationTitle([]byte(tc.raw))
			if got != tc.want {
				t.Fatalf("parseAntigravityAnnotationTitle(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCachedRawAnnotationTitleSanitizedAndEmptyFallback(t *testing.T) {
	rawLeaked := `title:"Broken" last_user_view_time:{seconds:1735390000}`
	if !looksLikeRawAnnotationTitle(rawLeaked) {
		t.Fatalf("expected raw annotation string to be detected")
	}

	// Empty timestamp fallback uses "Untitled chat"; dated timestamp keeps "Chat of D Mon, HH:MM".
	if got := FormatFallbackChatTitle(time.Time{}); got != "Untitled chat" {
		t.Fatalf("FormatFallbackChatTitle(zero) = %q, want %q", got, "Untitled chat")
	}
	dated := time.Date(2026, 12, 24, 18, 12, 0, 0, time.UTC)
	if got := FormatFallbackChatTitle(dated); got != "Chat of 24 Dec, 18:12" {
		t.Fatalf("FormatFallbackChatTitle(dated) = %q, want %q", got, "Chat of 24 Dec, 18:12")
	}

	// BuildSidebarTree drops raw annotation titles in scanned input,
	// falls back to "Untitled chat" without a timestamp and "Chat of ..." with a timestamp,
	// and preserves a user's own custom rename even if it contains `title:"`.
	customName := `Fix title:"parsing" bug`
	state := SidebarState{
		Renamed: map[string]string{
			"chat-renamed": customName,
		},
	}
	tree := BuildSidebarTree([]SidebarItemInput{
		{ID: "chat-zero", Title: rawLeaked},
		{ID: "chat-dated", Title: rawLeaked, UpdatedAt: dated},
		{ID: "chat-renamed", Title: rawLeaked},
	}, state, false)
	if len(tree.Sections) != 1 || len(tree.Sections[0].Items) != 3 {
		t.Fatalf("unexpected tree layout: %+v", tree.Sections)
	}
	byID := make(map[string]string, 3)
	for _, it := range tree.Sections[0].Items {
		byID[it.ID] = it.Title
	}
	if got := byID["chat-zero"]; got != "Untitled chat" {
		t.Fatalf("zero-time sanitized title = %q, want %q", got, "Untitled chat")
	}
	if got := byID["chat-dated"]; got != "Chat of 24 Dec, 18:12" {
		t.Fatalf("dated sanitized title = %q, want %q", got, "Chat of 24 Dec, 18:12")
	}
	if got := byID["chat-renamed"]; got != customName {
		t.Fatalf("user renamed title = %q, want %q", got, customName)
	}

	// scanFileCache lookup also sanitizes stale raw titles.
	const fakePath = `D:\fake\chat-1.jsonl`
	mtime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	storeScanCache(fakePath, mtime, 42, SidebarChat{
		ID:        "123e4567-e89b-12d3-a456-426614174000",
		Title:     rawLeaked,
		UpdatedAt: time.Time{},
	})
	t.Cleanup(func() {
		scanFileCacheMu.Lock()
		delete(scanFileCache, fakePath)
		scanFileCacheMu.Unlock()
	})
	cached, ok := lookupScanCache(fakePath, mtime, 42)
	if !ok {
		t.Fatalf("expected cache hit")
	}
	if cached.Title != "Untitled chat" {
		t.Fatalf("cached sanitized title = %q, want %q", cached.Title, "Untitled chat")
	}
}
