package harness

import "os"

// runStdioHelperIfRequested intercepts stdio test-helper subprocesses in TestMain
// before testiso.Main runs, so helpers do not spawn `go env` grandchildren or
// create nested temp roots inside t.TempDir() or /tmp.
func runStdioHelperIfRequested() bool {
	if mode := os.Getenv("CODEX_STDIO_HELPER_MODE"); mode != "" {
		runCodexStdioHelper(mode)
		return true
	}
	if mode := os.Getenv("GROK_STDIO_HELPER_MODE"); mode != "" {
		runGrokStdioHelper(mode)
		return true
	}
	if mode := os.Getenv("OPENCODE_STDIO_HELPER_MODE"); mode != "" {
		runOpenCodeStdioHelper(mode)
		return true
	}
	switch os.Getenv("STDIO_HELPER_MODE") {
	case "large_out_trailing_err":
		runStdioCoreLargeOutHelper()
		return true
	case "setsid_stderr_parent":
		runStdioCoreSetsidStderrParentHelper()
		return true
	case "setsid_stderr_sleeper":
		runStdioCoreSetsidStderrSleeperHelper()
		return true
	}
	return false
}
