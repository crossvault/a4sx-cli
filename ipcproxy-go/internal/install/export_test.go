package install

// SetExpectedWatchdogSHA256ForTest overrides the unexported build-time
// expectedWatchdogSHA256 for unit tests and returns a restore function.
// Strictly compiled only in test builds.
func SetExpectedWatchdogSHA256ForTest(hexSHA256 string) func() {
	prev := expectedWatchdogSHA256
	expectedWatchdogSHA256 = hexSHA256
	return func() {
		expectedWatchdogSHA256 = prev
	}
}
