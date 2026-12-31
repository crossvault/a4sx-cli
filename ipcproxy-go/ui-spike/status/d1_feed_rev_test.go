package status

import "testing"

func TestFeedRevision(t *testing.T) {
	var nilFeed *Feed
	if got := nilFeed.Revision(); got != 0 {
		t.Fatalf("nil Feed.Revision() = %d, want 0", got)
	}

	f := NewFeedPaused(t.TempDir(), nil)
	if got := f.Revision(); got != 0 {
		t.Fatalf("initial Revision() = %d, want 0", got)
	}

	f.PollOnce()
	if got := f.Revision(); got != 1 {
		t.Fatalf("Revision() after first PollOnce = %d, want 1", got)
	}

	f.PollOnce()
	if got := f.Revision(); got != 2 {
		t.Fatalf("Revision() after second PollOnce = %d, want 2", got)
	}
}
