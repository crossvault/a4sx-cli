//go:build !windows && !darwin && !linux

package agyattach

// DefaultBinaryPath returns empty on unsupported platforms where Antigravity push verification
// is not implemented.
func DefaultBinaryPath() string { return "" }

// Verify returns ErrPlatformUnsupported on unsupported platforms so push delivery stays OFF
// and falls back to pull via /v1/status + /v1/messages/<ref> (§41.J.2).
func (v *Verifier) Verify(path string) (*TrustResult, error) {
	if isWrapperExt(path) {
		return nil, ErrWrapperForbidden
	}
	return nil, ErrPlatformUnsupported
}
