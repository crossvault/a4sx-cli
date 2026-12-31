package main

import "testing"

func TestSavedBackupRPCsRefuseWhenDisabled(t *testing.T) {
	if SavedBackupUIEnabled {
		t.Skip("SavedBackupUIEnabled is true; disabled-guard test only applies when OFF")
	}

	u := &UI{}
	const want = "not available in this version"

	if got := u.SetDailyAutoSave(true); got.Enabled || got.LastError != want || got.LastAutoSaveStatus != want {
		t.Fatalf("SetDailyAutoSave: got Enabled=%v LastError=%q LastAutoSaveStatus=%q, want disabled with %q", got.Enabled, got.LastError, got.LastAutoSaveStatus, want)
	}
	if got := u.ListSaved(""); got.Error != want {
		t.Fatalf("ListSaved: got Error=%q, want %q", got.Error, want)
	}
	if got := u.OpenSavedItem("any-id"); got.OK || got.Error != want {
		t.Fatalf("OpenSavedItem: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.RenameSavedItem("any-id", "new-name"); got.OK || got.Error != want {
		t.Fatalf("RenameSavedItem: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.DeleteSavedItem("any-id", true); got.OK || got.Error != want {
		t.Fatalf("DeleteSavedItem: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.BringBackSavedItem(SavedBringBackRequest{ID: "any-id", Mode: "cell", Confirmed: true}); got.OK || got.Error != want {
		t.Fatalf("BringBackSavedItem: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.CheckLiveCellStatus("any-id"); got.Checked || got.Running || got.Message != want {
		t.Fatalf("CheckLiveCellStatus: got Checked=%v Running=%v Message=%q, want false/false/%q", got.Checked, got.Running, got.Message, want)
	}
	if got := u.SaveCell("cell-a"); got.OK || got.Error != want {
		t.Fatalf("SaveCell: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.SaveChat("sess-1"); got.OK || got.Error != want {
		t.Fatalf("SaveChat: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.PreviewSaveRedaction("cell", "cell-a"); got.OK || got.Summary != want {
		t.Fatalf("PreviewSaveRedaction: got OK=%v Summary=%q, want false / %q", got.OK, got.Summary, want)
	}
	if got := u.SaveProtectedFile("cell", "cell-a", "pw", "out.a4sx-backup"); got.OK || got.Error != want {
		t.Fatalf("SaveProtectedFile: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.restoreProtectedFile("in.a4sx-backup", "pw", "dest"); got.OK || got.Error != want {
		t.Fatalf("RestoreProtectedFile: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.GetRestoreDialog("any-id"); got.OK || got.Error != want {
		t.Fatalf("GetRestoreDialog: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.PickRestoreFolder("C:\\"); got != "" {
		t.Fatalf("PickRestoreFolder: got %q, want empty string", got)
	}
	if got := u.SidebarGetVersions("chat-1"); got.Message != want {
		t.Fatalf("SidebarGetVersions: got Message=%q, want %q", got.Message, want)
	}
	if got := u.SidebarSaveNow("chat-1"); got.OK || got.Error != want {
		t.Fatalf("SidebarSaveNow: got OK=%v Error=%q, want false / %q", got.OK, got.Error, want)
	}
	if got := u.SidebarSetDailySave("chat-1", true); got.OK || got.Detail != want {
		t.Fatalf("SidebarSetDailySave: got OK=%v Detail=%q, want false / %q", got.OK, got.Detail, want)
	}
}
