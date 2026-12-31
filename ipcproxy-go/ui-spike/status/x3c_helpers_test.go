package status

import "testing"

func TestExtractInviteShareData(t *testing.T) {
	t.Run("json_fields", func(t *testing.T) {
		raw := `{"url":"https://a4sx.example/invite/abc","code":"a4sx_minv_0123456789abcdef","invite_id":"inv_12345"}`
		got := extractInviteShareData(raw)
		if got["url"] != "https://a4sx.example/invite/abc" || got["code"] != "a4sx_minv_0123456789abcdef" || got["invite_id"] != "inv_12345" {
			t.Fatalf("unexpected data: %#v", got)
		}
	})
	t.Run("text_without_link", func(t *testing.T) {
		raw := "Created invite inv_999. Open the mesh in your browser to see its link."
		got := extractInviteShareData(raw)
		if got["invite_id"] != "inv_999" {
			t.Fatalf("expected invite_id inv_999, got %#v", got)
		}
		if _, hasURL := got["url"]; hasURL {
			t.Fatalf("must not invent url: %#v", got)
		}
	})
	t.Run("non_https_ignored", func(t *testing.T) {
		raw := `{"url":"http://insecure.example/invite/abc"}`
		if got := extractInviteShareData(raw); got != nil {
			t.Fatalf("expected nil for non-https invite url, got %#v", got)
		}
	})
}

func TestFirstNonEmptyMeaningfulLine(t *testing.T) {
	in := "signing in to https://a4sx.example\nopen this url in your browser\nauthentication expired\n"
	if got := firstNonEmptyMeaningfulLine(in); got != "authentication expired" {
		t.Fatalf("got %q, want %q", got, "authentication expired")
	}
	onlyProgress := "signing in to http://127.0.0.1:18492\n"
	if got := firstNonEmptyMeaningfulLine(onlyProgress); got != "signing in to http://127.0.0.1:18492" {
		t.Fatalf("expected fallback to first line, got %q", got)
	}
}
