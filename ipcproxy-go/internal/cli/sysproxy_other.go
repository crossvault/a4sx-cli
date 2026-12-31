//go:build !windows

package cli

func readSystemProxyConfig() (SystemProxyConfig, error) {
	return SystemProxyConfig{}, nil
}
