package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

type boundMethodSpec struct {
	Switch string
	File   string
}

var boundMethodsTable = map[string]boundMethodSpec{
	"AcceptCellLaunchConsent":                 {Switch: "on", File: "sidebar_launch.go"},
	"AcceptMacReducedIsolationConsent":        {Switch: "on", File: "mac_reduced_isolation_consent.go"},
	"Accounts":                                {Switch: "on", File: "service.go"},
	"AddCellWizardEnabled":                    {Switch: "on", File: "add_cell_wizard.go"},
	"AddCellWizardHandler":                    {Switch: "on", File: "add_cell_wizard.go"},
	"AddChatHandler":                          {Switch: "on", File: "addchat.go"},
	"AddOpenChat":                             {Switch: "on", File: "addchat.go"},
	"AllowUntriedWakeVersion":                 {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"ApplyMeshPolicyFile":                     {Switch: "on", File: "w1e_service.go"},
	"ApproveGrokSend":                         {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"ApproveMeshCell":                         {Switch: "on", File: "service.go"},
	"ApproveMeshRequest":                      {Switch: "on", File: "service.go"},
	"AttachSessionToMesh":                     {Switch: "on", File: "service.go"},
	"AttachToMesh":                            {Switch: "on", File: "service.go"},
	"Autostart":                               {Switch: "on", File: "service.go"},
	"BackToLastGood":                          {Switch: "on", File: "service.go"},
	"BringBackSavedItem":                      {Switch: "SavedBackupUIEnabled=false", File: "saved_service.go"},
	"BuildSupportBundle":                      {Switch: "on", File: "support_service.go"},
	"CancelAddChat":                           {Switch: "on", File: "addchat.go"},
	"CancelLogin":                             {Switch: "on", File: "service.go"},
	"CancelPendingAction":                     {Switch: "on", File: "service.go"},
	"CancelProgramRestart":                    {Switch: "A4SX_APP_PROGRAMS_RESTART (unset/off)", File: "programs_restart_rpc.go"},
	"CellConversation":                        {Switch: "on", File: "conversation_ui.go"},
	"CellKeyLinks":                            {Switch: "on", File: "cellchat_ui.go"},
	"CellKeyPageStatus":                       {Switch: "on", File: "cellchat_ui.go"},
	"CellWakingEnabled":                       {Switch: "on", File: "w1c_service.go"},
	"CellsBack":                               {Switch: "on", File: "cellback.go"},
	"CheckForUpdates":                         {Switch: "on", File: "service.go"},
	"CheckLiveCellStatus":                     {Switch: "SavedBackupUIEnabled=false", File: "saved_service.go"},
	"CheckProgramConnection":                  {Switch: "on", File: "programs_settings.go"},
	"CloseCellsBefore":                        {Switch: "on", File: "cellsopen.go"},
	"ConnectAgain":                            {Switch: "on", File: "cellback.go"},
	"CreateCell":                              {Switch: "on", File: "service.go"},
	"CreateCellWithTTL":                       {Switch: "on", File: "service.go"},
	"CreateMesh":                              {Switch: "on", File: "service.go"},
	"CreateMeshInvite":                        {Switch: "on", File: "service.go"},
	"CreateMeshWithManifest":                  {Switch: "on", File: "w1d_service.go"},
	"CreateMeshWithOptions":                   {Switch: "on", File: "w1d_service.go"},
	"DailyAutoSaveStatus":                     {Switch: "SavedBackupUIEnabled=false", File: "save_action.go"},
	"DeleteSavedItem":                         {Switch: "SavedBackupUIEnabled=false", File: "saved_service.go"},
	"DeleteSidebarChat":                       {Switch: "on", File: "sidebar_launch.go"},
	"DeliverWakeNow":                          {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"DenyMeshCell":                            {Switch: "on", File: "service.go"},
	"DenyMeshRequest":                         {Switch: "on", File: "service.go"},
	"DetachCell":                              {Switch: "on", File: "service.go"},
	"DiagnoseCell":                            {Switch: "on", File: "service.go"},
	"DiagnoseCellJSON":                        {Switch: "on", File: "w1c_service.go"},
	"DiscardSupportBundle":                    {Switch: "on", File: "support_service.go"},
	"DiscardWakeDraft":                        {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"DisconnectProgram":                       {Switch: "on", File: "programs_settings.go"},
	"DismissCellWakePrompt":                   {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"DismissPendingProgramUpdate":             {Switch: "A4SX_APP_PROGRAMS_UPDATE (unset/off)", File: "programs_update_rpc.go"},
	"DismissReconnectNotice":                  {Switch: "on", File: "reconnect_watch.go"},
	"DismissRollbackNotice":                   {Switch: "on", File: "service.go"},
	"DismissUpdatedNotice":                    {Switch: "on", File: "service.go"},
	"ExperimentalUpdates":                     {Switch: "on", File: "service.go"},
	"ExperimentalUpdatesVisible":              {Switch: "on", File: "service.go"},
	"ExplainMeshTraffic":                      {Switch: "on", File: "service.go"},
	"ExplainMeshTrafficWithCap":               {Switch: "on", File: "service.go"},
	"ExportMeshPolicy":                        {Switch: "on", File: "w1e_service.go"},
	"ExecuteProgramRestart":                   {Switch: "A4SX_APP_PROGRAMS_RESTART (unset/off)", File: "programs_restart_rpc.go"},
	"ExecuteProgramUpdate":                    {Switch: "A4SX_APP_PROGRAMS_UPDATE (unset/off)", File: "programs_update_rpc.go"},
	"FixFolderPermissions":                    {Switch: "on", File: "service.go"},
	"FocusSession":                            {Switch: "on", File: "service.go"},
	"ForceEndProgramRestart":                  {Switch: "A4SX_APP_PROGRAMS_RESTART (unset/off)", File: "programs_restart_rpc.go"},
	"ForgetCell":                              {Switch: "on", File: "service.go"},
	"GetDailyAutoSaveStatus":                  {Switch: "SavedBackupUIEnabled=false", File: "save_action.go"},
	"GetInstalledPrograms":                    {Switch: "on", File: "programs_settings.go"},
	"GetMeshPolicy":                           {Switch: "on", File: "service.go"},
	"GetMeshPolicyEffective":                  {Switch: "on", File: "w1e_service.go"},
	"GetMeshPolicyMatrixForCell":              {Switch: "on", File: "w1e_service.go"},
	"GetMeshPolicyVersions":                   {Switch: "on", File: "w1c_service.go"},
	"GetMeshSettings":                         {Switch: "on", File: "service.go"},
	"GetMeshShow":                             {Switch: "on", File: "service.go"},
	"GetMeshUsage":                            {Switch: "on", File: "w1c_service.go"},
	"GetPendingProgramRestart":                {Switch: "A4SX_APP_PROGRAMS_RESTART (unset/off)", File: "programs_restart_rpc.go"},
	"GetPendingProgramUpdate":                 {Switch: "A4SX_APP_PROGRAMS_UPDATE (unset/off)", File: "programs_update_rpc.go"},
	"GetProgramsLiveStatus":                   {Switch: "on (off: A4SX_APP_PROGRAMS_LIVE=0)", File: "programs_live_rpc.go"},
	"GetReconnectStatus":                      {Switch: "on", File: "reconnect_watch.go"},
	"GetRestoreDialog":                        {Switch: "SavedBackupUIEnabled=false", File: "restore_dialog.go"},
	"GetSidebarTree":                          {Switch: "on", File: "sidebar_service.go"},
	"HasCellLaunchConsent":                    {Switch: "on", File: "sidebar_launch.go"},
	"HasMacReducedIsolationConsent":           {Switch: "on", File: "mac_reduced_isolation_consent.go"},
	"HostSetup":                               {Switch: "on", File: "service.go"},
	"HostStatus":                              {Switch: "on", File: "service.go"},
	"ImportMeshPolicyFlows":                   {Switch: "ImportFlowsUIEnabled=false", File: "w1e_service.go"},
	"Info":                                    {Switch: "on", File: "service.go"},
	"InstallAndEnableAutostart":               {Switch: "on", File: "service.go"},
	"InstallAndEnableAutostartAllowDowngrade": {Switch: "on", File: "service.go"},
	"InstallPlugin":                           {Switch: "on", File: "w1e_service.go"},
	"JoinMeshByInvite":                        {Switch: "on", File: "service.go"},
	"JoinMeshByWorkspace":                     {Switch: "on", File: "w1d_service.go"},
	"ListMacReducedIsolationConsents":         {Switch: "on", File: "mac_reduced_isolation_consent.go"},
	"LaunchChatAsCell":                        {Switch: "on", File: "sidebar_launch.go"},
	"ListLaunchProgramsForChat":               {Switch: "on", File: "sidebar_programs.go"},
	"ListMeshInvites":                         {Switch: "on", File: "service.go"},
	"ListMeshMembers":                         {Switch: "on", File: "service.go"},
	"ListMeshPeers":                           {Switch: "on", File: "service.go"},
	"ListMeshRequests":                        {Switch: "on", File: "service.go"},
	"ListMeshRequestsWithStatus":              {Switch: "on", File: "service.go"},
	"ListMeshes":                              {Switch: "on", File: "w1d_service.go"},
	"ListSaved":                               {Switch: "SavedBackupUIEnabled=false", File: "saved_service.go"},
	"Live":                                    {Switch: "on", File: "service.go"},
	"LoginStatus":                             {Switch: "on", File: "service.go"},
	"Logout":                                  {Switch: "on", File: "service.go"},
	"LogoutAll":                               {Switch: "on", File: "service.go"},
	"MarketplaceBrowse":                       {Switch: "MarketplaceUIEnabled=false", File: "marketplace_page.go"},
	"MarketplaceInstall":                      {Switch: "MarketplaceUIEnabled=false", File: "marketplace_page.go"},
	"MarketplaceInstalled":                    {Switch: "MarketplaceUIEnabled=false", File: "marketplace_page.go"},
	"MarketplacePreview":                      {Switch: "MarketplaceUIEnabled=false", File: "marketplace_page.go"},
	"MarketplaceUninstall":                    {Switch: "MarketplaceUIEnabled=false", File: "marketplace_page.go"},
	"NotifyAsked":                             {Switch: "on", File: "notify_hook.go"},
	"NotifyEnabled":                           {Switch: "on", File: "notify_hook.go"},
	"OpenAgain":                               {Switch: "on", File: "openagain_ui.go"},
	"OpenAgainNow":                            {Switch: "on", File: "openagain_ui.go"},
	"OpenCell":                                {Switch: "on", File: "cellopen.go"},
	"OpenCellKeyPage":                         {Switch: "on", File: "cellchat_ui.go"},
	"OpenCellStateFolder":                     {Switch: "on", File: "service.go"},
	"OpenChatPlain":                           {Switch: "on", File: "sidebar_launch.go"},
	"OpenChats":                               {Switch: "on", File: "addchat.go"},
	"OpenFolder":                              {Switch: "on", File: "service.go"},
	"OpenOSSettings":                          {Switch: "on", File: "service.go"},
	"OpenProgram":                             {Switch: "on", File: "programs_settings.go"},
	"OpenQuestionsKeyPage":                    {Switch: "on", File: "cellchat_ui.go"},
	"OpenSavedItem":                           {Switch: "SavedBackupUIEnabled=false", File: "saved_service.go"},
	"OpenStateFolder":                         {Switch: "on", File: "service.go"},
	"OpenURL":                                 {Switch: "on", File: "service.go"},
	"PickRestoreFolder":                       {Switch: "SavedBackupUIEnabled=false", File: "restore_dialog.go"},
	"PlanProgramAction":                       {Switch: "A4SX_PROGRAMS_INSTALL_UPDATE (unset/off)", File: "programs_install_update.go"},
	"PluginStatusAll":                         {Switch: "on", File: "w1c_service.go"},
	"PopNotice":                               {Switch: "on", File: "service.go"},
	"PopPendingNav":                           {Switch: "on", File: "service.go"},
	"PrepareProgramRestart":                   {Switch: "A4SX_APP_PROGRAMS_RESTART (unset/off)", File: "programs_restart_rpc.go"},
	"PrepareProgramUpdate":                    {Switch: "A4SX_APP_PROGRAMS_UPDATE (unset/off)", File: "programs_update_rpc.go"},
	"PreviewMeshInvite":                       {Switch: "on", File: "service.go"},
	"PreviewSaveRedaction":                    {Switch: "SavedBackupUIEnabled=false", File: "save_action.go"},
	"ReconnectCell":                           {Switch: "on", File: "reconnect_watch.go"},
	"RestartCell":                             {Switch: "on", File: "reconnect_watch.go"},
	"RecoverPendingProgramUpdates":            {Switch: "A4SX_APP_PROGRAMS_UPDATE (unset/off)", File: "programs_update_rpc.go"},
	"RevokeMacReducedIsolationConsent":        {Switch: "on", File: "mac_reduced_isolation_consent.go"},
	"Refresh":                                 {Switch: "on", File: "service.go"},
	"RefreshAccounts":                         {Switch: "on", File: "service.go"},
	"RefreshHostSetup":                        {Switch: "on", File: "service.go"},
	"RenameCell":                              {Switch: "on", File: "service.go"},
	"RenameSavedItem":                         {Switch: "SavedBackupUIEnabled=false", File: "saved_service.go"},
	"RepairCards":                             {Switch: "on", File: "service.go"},
	"RepairProgram":                           {Switch: "on", File: "programs_settings.go"},
	"RequestJoinMesh":                         {Switch: "on", File: "service.go"},
	"ResetCorruptCellsJSON":                   {Switch: "on", File: "service.go"},
	"ResetGrokReadBlock":                      {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"ResetMeshPolicy":                         {Switch: "on", File: "w1e_service.go"},
	"ResolvePendingProgramRestart":            {Switch: "A4SX_APP_PROGRAMS_RESTART (unset/off)", File: "programs_restart_rpc.go"},
	"RestartApp":                              {Switch: "on", File: "service.go"},
	"RevokeMeshCell":                          {Switch: "on", File: "service.go"},
	"RevokeMeshInvite":                        {Switch: "on", File: "service.go"},
	"RollbackMeshPolicy":                      {Switch: "on", File: "w1c_service.go"},
	"RollbackToPrevious":                      {Switch: "on", File: "service.go"},
	"RunConfirmedProgramAction":               {Switch: "A4SX_PROGRAMS_INSTALL_UPDATE (unset/off)", File: "programs_install_update.go"},
	"RunUpdate":                               {Switch: "on", File: "service.go"},
	"SaveCell":                                {Switch: "SavedBackupUIEnabled=false", File: "save_action.go"},
	"SaveChat":                                {Switch: "SavedBackupUIEnabled=false", File: "save_action.go"},
	"SaveOpenAgain":                           {Switch: "on", File: "openagain_ui.go"},
	"SaveProtectedFile":                       {Switch: "SavedBackupUIEnabled=false", File: "save_action.go"},
	"SaveSupportBundle":                       {Switch: "on", File: "support_service.go"},
	"SavedBackupEnabled":                      {Switch: "on", File: "save_action.go"},
	"SetAutostart":                            {Switch: "on", File: "service.go"},
	"SetCellAutoWake":                         {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"SetCellAutostart":                        {Switch: "on", File: "w1c_service.go"},
	"SetCellGrokPerm":                         {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"SetCellSlowDownReplies":                  {Switch: "CellWakingUIEnabled=false", File: "w1c_service.go"},
	"SetDailyAutoSave":                        {Switch: "SavedBackupUIEnabled=false", File: "save_action.go"},
	"SetExperimentalUpdates":                  {Switch: "on", File: "service.go"},
	"SetLoginAutostart":                       {Switch: "on", File: "service.go"},
	"SetMeshPolicyLoosenBy":                   {Switch: "on", File: "w1c_service.go"},
	"SetMeshPolicyMode":                       {Switch: "on", File: "w1e_service.go"},
	"SetMeshPolicyPreset":                     {Switch: "on", File: "service.go"},
	"SetMeshSettings":                         {Switch: "on", File: "service.go"},
	"SetMeshSettingsAdvanced":                 {Switch: "on", File: "w1c_service.go"},
	"SetMeshTrafficRule":                      {Switch: "on", File: "service.go"},
	"SetMeshTrafficRuleNoReplies":             {Switch: "on", File: "service.go"},
	"OldLayout":                               {Switch: "on", File: "layout4_flag.go"},
	"SetOldLayout":                            {Switch: "on", File: "layout4_flag.go"},
	"SetNotifyEnabled":                        {Switch: "on", File: "notify_hook.go"},
	"SetPendingNav":                           {Switch: "on", File: "service.go"},
	"SetProgramCustomFolder":                  {Switch: "on", File: "programs_settings.go"},
	"SetReconnectNoticesEnabled":              {Switch: "on", File: "reconnect_watch.go"},
	"SetStartHidden":                          {Switch: "on", File: "service.go"},
	"SetWatchdog":                             {Switch: "on", File: "service.go"},
	"ShowProgramSettingsFile":                 {Switch: "on", File: "programs_settings.go"},
	"SidebarChatArchive":                      {Switch: "on", File: "sidebar_service.go"},
	"SidebarChatDelete":                       {Switch: "on", File: "sidebar_service.go"},
	"SidebarChatMove":                         {Switch: "on", File: "sidebar_service.go"},
	"SidebarChatPin":                          {Switch: "on", File: "sidebar_service.go"},
	"SidebarChatRename":                       {Switch: "on", File: "sidebar_service.go"},
	"SidebarCopySupportDetails":               {Switch: "on", File: "sidebar_service.go"},
	"SidebarGetChatPreview":                   {Switch: "on", File: "sidebar_service.go"},
	"SidebarGetChatPreviewPage":               {Switch: "on", File: "sidebar_service.go"},
	"SidebarGetPrograms":                      {Switch: "on", File: "sidebar_service.go"},
	"SidebarGetVersions":                      {Switch: "on", File: "sidebar_service.go"},
	"SidebarLaunchAsCell":                     {Switch: "on", File: "sidebar_service.go"},
	"SidebarOpenPlain":                        {Switch: "on", File: "sidebar_service.go"},
	"SidebarResumeChatInPlace":                {Switch: "on", File: "sidebar_service.go"},
	"SidebarSaveNow":                          {Switch: "SavedBackupUIEnabled=false", File: "sidebar_service.go"},
	"SidebarSetAutoWake":                      {Switch: "CellWakingUIEnabled=false", File: "sidebar_service.go"},
	"SidebarSetDailySave":                     {Switch: "SavedBackupUIEnabled=false", File: "sidebar_service.go"},
	"SidebarStopCell":                         {Switch: "on", File: "sidebar_service.go"},
	"SidebarToggleFolder":                     {Switch: "on", File: "sidebar_service.go"},
	"Snapshot":                                {Switch: "on", File: "service.go"},
	"SnapshotAt":                              {Switch: "on", File: "service.go"},
	"StartCells":                              {Switch: "on", File: "service.go"},
	"StartHidden":                             {Switch: "on", File: "service.go"},
	"StartLogin":                              {Switch: "on", File: "service.go"},
	"StopCell":                                {Switch: "on", File: "service.go"},
	"StopCellInMesh":                          {Switch: "on", File: "service.go"},
	"StopCells":                               {Switch: "on", File: "service.go"},
	"TestMeshPolicy":                          {Switch: "on", File: "w1e_service.go"},
	"UninstallA4SX":                           {Switch: "on", File: "w1c_service.go"},
	"UninstallPlugin":                         {Switch: "on", File: "w1e_service.go"},
	"UpdateAndRestart":                        {Switch: "on", File: "service.go"},
	"UpdateAndRestartFromTray":                {Switch: "on", File: "service.go"},
	"UpdateProgress":                          {Switch: "on", File: "service.go"},
	"UpdateStatus":                            {Switch: "on", File: "service.go"},
	"WindowChrome":                            {Switch: "on", File: "service.go"},
	"WindowClose":                             {Switch: "on", File: "service.go"},
	"WindowMinimize":                          {Switch: "on", File: "service.go"},
	"WindowToggleMaximize":                    {Switch: "on", File: "service.go"},
	"WithdrawMeshRequest":                     {Switch: "on", File: "service.go"},
}

func TestBoundMethodsTableAndSwitches(t *testing.T) {
	t.Setenv("A4SX_PROGRAMS_INSTALL_UPDATE", "")
	t.Setenv("A4SX_APP_PROGRAMS_LIVE", "0")
	t.Setenv("A4SX_APP_PROGRAMS_RESTART", "")
	t.Setenv("A4SX_APP_PROGRAMS_UPDATE", "")
	stateDir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("LOCALAPPDATA", stateDir)
	t.Setenv("APPDATA", stateDir)

	const (
		validMeshID  = "msh_0123456789abcdef0123456789abcdef"
		validInsID   = "ins_0123456789abcdef0123456789abcdef"
		validDraftID = "drf_0123456789abcdef"
		validSHA256  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)

	cellsJSONPath := cli.CellsListPath()
	if err := os.MkdirAll(filepath.Dir(cellsJSONPath), 0o700); err != nil {
		t.Fatal(err)
	}
	origCells := []byte(fmt.Sprintf(`{"v":1,"cells":[{"name":"alpha","mesh_id":"%s","instance_id":"%s"}]}`, validMeshID, validInsID))
	if err := os.WriteFile(cellsJSONPath, origCells, 0o600); err != nil {
		t.Fatal(err)
	}

	rt := reflect.TypeOf(&UI{})
	actual := make(map[string]bool, rt.NumMethod())
	for i := 0; i < rt.NumMethod(); i++ {
		m := rt.Method(i)
		if m.IsExported() {
			actual[m.Name] = true
		}
	}
	for name := range actual {
		if _, ok := boundMethodsTable[name]; !ok {
			t.Errorf("exported *UI method %q is missing from boundMethodsTable", name)
		}
	}
	for name := range boundMethodsTable {
		if !actual[name] {
			t.Errorf("boundMethodsTable entry %q does not exist on *UI", name)
		}
	}

	emptyDir := t.TempDir()
	u := &UI{marketplaceSkillsDir: emptyDir}
	called := map[string]bool{}
	mark := func(n string) { called[n] = true }

	const wantDisabled = "not available in this version"
	const wantProgramsDisabled = "In-app install and update are disabled."

	// Marketplace (MarketplaceUIEnabled=false)
	mark("MarketplaceBrowse")
	if r := u.MarketplaceBrowse("q", "", false); r.OK || r.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Errorf("MarketplaceBrowse: got %+v, want OK=false ErrorMessage=%q", r, ErrMsgMarketplaceDisabled)
	}
	mark("MarketplacePreview")
	if r := u.MarketplacePreview("id", "t", "s"); r.OK || r.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Errorf("MarketplacePreview: got %+v, want OK=false ErrorMessage=%q", r, ErrMsgMarketplaceDisabled)
	}
	mark("MarketplaceInstall")
	if r := u.MarketplaceInstall("id", "t", "s", true); r.OK || r.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Errorf("MarketplaceInstall: got %+v, want OK=false ErrorMessage=%q", r, ErrMsgMarketplaceDisabled)
	}
	mark("MarketplaceUninstall")
	if r := u.MarketplaceUninstall("id", true); r.OK || r.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Errorf("MarketplaceUninstall: got %+v, want OK=false ErrorMessage=%q", r, ErrMsgMarketplaceDisabled)
	}
	mark("MarketplaceInstalled")
	if r := u.MarketplaceInstalled(); r.OK || r.ErrorMessage != ErrMsgMarketplaceDisabled {
		t.Errorf("MarketplaceInstalled: got %+v, want OK=false ErrorMessage=%q", r, ErrMsgMarketplaceDisabled)
	}

	// Saved / backup / restore (SavedBackupUIEnabled=false)
	mark("SetDailyAutoSave")
	if r := u.SetDailyAutoSave(true); r.Enabled || r.LastError != ErrMsgSavedBackupDisabled || r.LastAutoSaveStatus != ErrMsgSavedBackupDisabled {
		t.Errorf("SetDailyAutoSave: got %+v, want Enabled=false LastError=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("DailyAutoSaveStatus")
	if r := u.DailyAutoSaveStatus(); r.Enabled {
		t.Errorf("DailyAutoSaveStatus (reads only) unexpectedly enabled: %+v", r)
	}
	mark("GetDailyAutoSaveStatus")
	if r := u.GetDailyAutoSaveStatus(); r.Enabled {
		t.Errorf("GetDailyAutoSaveStatus (reads only) unexpectedly enabled: %+v", r)
	}
	mark("SaveCell")
	if r := u.SaveCell("alpha"); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("SaveCell: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("SaveChat")
	if r := u.SaveChat("sess"); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("SaveChat: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("PreviewSaveRedaction")
	if r := u.PreviewSaveRedaction("cell", "alpha"); r.OK || r.Summary != ErrMsgSavedBackupDisabled {
		t.Errorf("PreviewSaveRedaction: got %+v, want OK=false Summary=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("SaveProtectedFile")
	if r := u.SaveProtectedFile("cell", "alpha", "pw", filepath.Join(emptyDir, "x")); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("SaveProtectedFile: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("ListSaved")
	if r := u.ListSaved(""); r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("ListSaved: got %+v, want Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("OpenSavedItem")
	if r := u.OpenSavedItem("id"); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("OpenSavedItem: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("RenameSavedItem")
	if r := u.RenameSavedItem("id", "new"); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("RenameSavedItem: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("DeleteSavedItem")
	if r := u.DeleteSavedItem("id", true); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("DeleteSavedItem: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("BringBackSavedItem")
	if r := u.BringBackSavedItem(SavedBringBackRequest{ID: "id"}); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("BringBackSavedItem: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("CheckLiveCellStatus")
	if r := u.CheckLiveCellStatus("id"); r.Checked || r.Running || r.Reachable || r.Message != ErrMsgSavedBackupDisabled {
		t.Errorf("CheckLiveCellStatus: got %+v, want Checked=false Running=false Reachable=false Message=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("GetRestoreDialog")
	if r := u.GetRestoreDialog("id"); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("GetRestoreDialog: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("PickRestoreFolder")
	if r := u.PickRestoreFolder(emptyDir); r != "" {
		t.Errorf("PickRestoreFolder: got %q, want empty string", r)
	}
	mark("SidebarSaveNow")
	if r := u.SidebarSaveNow("chat-1"); r.OK || r.Error != ErrMsgSavedBackupDisabled {
		t.Errorf("SidebarSaveNow: got %+v, want OK=false Error=%q", r, ErrMsgSavedBackupDisabled)
	}
	mark("SidebarSetDailySave")
	if r := u.SidebarSetDailySave("chat-1", true); r.OK || r.Detail != ErrMsgSavedBackupDisabled {
		t.Errorf("SidebarSetDailySave: got %+v, want OK=false Detail=%q", r, ErrMsgSavedBackupDisabled)
	}

	// Cell waking & Grok perms (CellWakingUIEnabled=false)
	mark("SetCellAutoWake")
	if r := u.SetCellAutoWake("alpha", validMeshID, "on"); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("SetCellAutoWake: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("SetCellSlowDownReplies")
	if r := u.SetCellSlowDownReplies("alpha", validMeshID, "on"); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("SetCellSlowDownReplies: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("AllowUntriedWakeVersion")
	if r := u.AllowUntriedWakeVersion("alpha", validInsID, "1.0.7"); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("AllowUntriedWakeVersion: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("DeliverWakeNow")
	if r := u.DeliverWakeNow("alpha", validInsID, "beta"); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("DeliverWakeNow: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("DiscardWakeDraft")
	if r := u.DiscardWakeDraft("alpha", validInsID, validDraftID); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("DiscardWakeDraft: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("DismissCellWakePrompt")
	if r := u.DismissCellWakePrompt("alpha", validMeshID, validInsID); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("DismissCellWakePrompt: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("SidebarSetAutoWake")
	if r := u.SidebarSetAutoWake("chat-1", "auto"); r.OK || r.Detail != wantDisabled {
		t.Errorf("SidebarSetAutoWake: got %+v, want OK=false Detail=%q", r, wantDisabled)
	}
	mark("ApproveGrokSend")
	if r := u.ApproveGrokSend("alpha", validInsID, validDraftID, validSHA256); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("ApproveGrokSend: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("ResetGrokReadBlock")
	if r := u.ResetGrokReadBlock("alpha", validInsID); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("ResetGrokReadBlock: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}
	mark("SetCellGrokPerm")
	if r := u.SetCellGrokPerm("alpha", validInsID, validMeshID, true, true, false, true); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("SetCellGrokPerm: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}

	// Import observed flows (ImportFlowsUIEnabled=false)
	mark("ImportMeshPolicyFlows")
	if r := u.ImportMeshPolicyFlows(validMeshID); r.OK || !r.Unavailable || r.Summary != wantDisabled {
		t.Errorf("ImportMeshPolicyFlows: got %+v, want OK=false Unavailable=true Summary=%q", r, wantDisabled)
	}

	// Programs install/update (A4SX_PROGRAMS_INSTALL_UPDATE unset)
	mark("PlanProgramAction")
	if r := u.PlanProgramAction("codex", "install", ""); r.OK || r.Enabled || r.Error != wantProgramsDisabled {
		t.Errorf("PlanProgramAction: got %+v, want OK=false Enabled=false Error=%q", r, wantProgramsDisabled)
	}
	mark("RunConfirmedProgramAction")
	if r := u.RunConfirmedProgramAction("token-1"); r.OK || r.Summary != wantProgramsDisabled {
		t.Errorf("RunConfirmedProgramAction: got %+v, want OK=false Summary=%q", r, wantProgramsDisabled)
	}

	// More > Programs live scanner (A4SX_APP_PROGRAMS_LIVE=0)
	mark("GetProgramsLiveStatus")
	if r := u.GetProgramsLiveStatus(); r.Enabled || len(r.Programs) != 0 {
		t.Errorf("GetProgramsLiveStatus: got %+v, want Enabled=false with no programs", r)
	}

	// More > Programs safe Restart flow (A4SX_APP_PROGRAMS_RESTART unset)
	mark("PrepareProgramRestart")
	if r := u.PrepareProgramRestart("antigravity"); r.OK || r.Code != "disabled" {
		t.Errorf("PrepareProgramRestart: got %+v, want OK=false Code=disabled", r)
	}
	mark("ExecuteProgramRestart")
	if r := u.ExecuteProgramRestart("rpl_1", true); r.OK || r.Code != "disabled" {
		t.Errorf("ExecuteProgramRestart: got %+v, want OK=false Code=disabled", r)
	}
	mark("ForceEndProgramRestart")
	if r := u.ForceEndProgramRestart("fpl_1", true); r.OK || r.Code != "disabled" {
		t.Errorf("ForceEndProgramRestart: got %+v, want OK=false Code=disabled", r)
	}
	mark("CancelProgramRestart")
	if r := u.CancelProgramRestart("fpl_1"); r.OK || r.Code != "disabled" {
		t.Errorf("CancelProgramRestart: got %+v, want OK=false Code=disabled", r)
	}
	mark("GetPendingProgramRestart")
	if r := u.GetPendingProgramRestart(); r.OK || r.Code != "disabled" {
		t.Errorf("GetPendingProgramRestart: got %+v, want OK=false Code=disabled", r)
	}
	mark("ResolvePendingProgramRestart")
	if r := u.ResolvePendingProgramRestart("reopen"); r.OK || r.Code != "disabled" {
		t.Errorf("ResolvePendingProgramRestart: got %+v, want OK=false Code=disabled", r)
	}

	// More > Programs safe Update flow (A4SX_APP_PROGRAMS_UPDATE unset)
	mark("PrepareProgramUpdate")
	if r := u.PrepareProgramUpdate("claude-code"); r.OK || r.Code != "disabled" {
		t.Errorf("PrepareProgramUpdate: got %+v, want OK=false Code=disabled", r)
	}
	mark("ExecuteProgramUpdate")
	if r := u.ExecuteProgramUpdate("upl_1", true); r.OK || r.Code != "disabled" {
		t.Errorf("ExecuteProgramUpdate: got %+v, want OK=false Code=disabled", r)
	}
	mark("RecoverPendingProgramUpdates")
	if r := u.RecoverPendingProgramUpdates(); r.OK || r.Code != "disabled" {
		t.Errorf("RecoverPendingProgramUpdates: got %+v, want OK=false Code=disabled", r)
	}
	mark("GetPendingProgramUpdate")
	if r := u.GetPendingProgramUpdate(); r.Pending {
		t.Errorf("GetPendingProgramUpdate: got %+v, want Pending=false", r)
	}
	mark("DismissPendingProgramUpdate")
	if r := u.DismissPendingProgramUpdate(); r.OK || r.Code != "disabled" {
		t.Errorf("DismissPendingProgramUpdate: got %+v, want OK=false Code=disabled", r)
	}

	// Fail if ANY row with a switch was not actually invoked above.
	switchedCount := 0
	for name, spec := range boundMethodsTable {
		if spec.Switch != "on" {
			switchedCount++
			if !called[name] {
				t.Errorf("switched method %q (%s) was not called in TestBoundMethodsTableAndSwitches", name, spec.Switch)
			}
		}
	}
	t.Logf("verified %d/%d switched methods called", len(called), switchedCount)

	// Verify emptyDir and cli.CellsListPath() are completely untouched.
	if ents, err := os.ReadDir(emptyDir); err != nil || len(ents) != 0 {
		t.Fatalf("expected empty dir untouched, err=%v entries=%d", err, len(ents))
	}
	if gotCells, err := os.ReadFile(cellsJSONPath); err != nil || !bytes.Equal(gotCells, origCells) {
		t.Fatalf("expected %s untouched, err=%v got=%q", cellsJSONPath, err, string(gotCells))
	}

	// Optionally emit Markdown inventory.
	if outPath := os.Getenv("BOUND_METHODS_MD_OUT"); outPath != "" {
		var names []string
		for n := range boundMethodsTable {
			names = append(names, n)
		}
		sort.Strings(names)
		var sb strings.Builder
		sb.WriteString("# app-018 Bound Methods Inventory (`*UI`)\n\n")
		sb.WriteString(fmt.Sprintf("Total exported methods on `*UI`: **%d**\n\n", len(names)))
		sb.WriteString("| Method | File | Switch |\n")
		sb.WriteString("| --- | --- | --- |\n")
		for _, n := range names {
			s := boundMethodsTable[n]
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` |\n", n, s.File, s.Switch))
		}
		if err := os.WriteFile(outPath, []byte(sb.String()), 0o644); err != nil {
			t.Fatalf("write %s: %v", outPath, err)
		}
	}
}
