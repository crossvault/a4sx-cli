package agyplugin

// SetAgyHostProbesForTest overrides the OS process probes used by ResolveVerifiedAgyHost and returns a restore func.
// Defined in a _test.go file so it is completely unreachable in production builds.
func SetAgyHostProbesForTest(getPPid func() int, ppid func(int) (int, error), exePath func(int) (string, error), procStart func(int) (string, error)) func() {
	oGet, oPPid, oExe, oStart := agyHostGetPPid, agyHostPPid, agyHostExePath, agyHostProcStart
	if getPPid != nil {
		agyHostGetPPid = getPPid
	}
	if ppid != nil {
		agyHostPPid = ppid
	}
	if exePath != nil {
		agyHostExePath = exePath
	}
	if procStart != nil {
		agyHostProcStart = procStart
	}
	return func() {
		agyHostGetPPid, agyHostPPid, agyHostExePath, agyHostProcStart = oGet, oPPid, oExe, oStart
	}
}
