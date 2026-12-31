package launch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFolderIDOnWindows(t *testing.T) {
	base := resolvedFolder(t.TempDir())
	mine, away := filepath.Join(base, "mine"), filepath.Join(base, "away")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(mine, 0o700))
	r := StartRecord{Folder: mine, FolderID: FolderID(mine)}
	must(os.Rename(mine, away))
	if id := FolderID(away); id == "" || id != r.FolderID || FolderID(mine) != "" {
		t.Errorf("renamed: %q, was %q", id, r.FolderID)
	}
	must(os.Rename(away, mine))
	seen := map[string]bool{r.FolderID: true}
	for range 20 { // at once: for 15 seconds NTFS gives a new folder of this name the old one's creation time
		must(os.Remove(mine))
		must(os.Mkdir(mine, 0o700))
		id := FolderID(mine)
		if id == "" || seen[id] || r.SameFolder() {
			t.Fatalf("made again: %q, before: %v", id, seen)
		}
		seen[id] = true
	}
	r.FolderID = FolderID(mine)
	must(os.Rename(mine, away))
	must(createJunctionWin(mine, away))
	if FolderID(mine) != r.FolderID || r.SameFolder() {
		t.Errorf("a link in its place: %q, was %q, the same: %v", FolderID(mine), r.FolderID, r.SameFolder())
	}
	file := filepath.Join(base, "file")
	putFile(t, file, "x")
	if id := FolderID(file); id != "" {
		t.Errorf("a file: %q", id)
	}
}
