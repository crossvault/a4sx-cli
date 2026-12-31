//go:build windows

package cli

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const winInternetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// readSystemProxyConfig reads the per-user Windows proxy configuration from
// HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings.
// Strictly read-only and non-admin.
func readSystemProxyConfig() (SystemProxyConfig, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winInternetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return SystemProxyConfig{}, nil
		}
		return SystemProxyConfig{}, err
	}
	defer func() { _ = k.Close() }()

	var cfg SystemProxyConfig
	en, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return SystemProxyConfig{}, err
	}
	cfg.Enabled = err == nil && en != 0
	if cfg.Enabled {
		srv, _, err := k.GetStringValue("ProxyServer")
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return SystemProxyConfig{}, err
		}
		cfg.Server = strings.TrimSpace(srv)
		ov, _, err := k.GetStringValue("ProxyOverride")
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return SystemProxyConfig{}, err
		}
		cfg.Override = strings.TrimSpace(ov)
	}
	if pac, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
		cfg.AutoConfigURL = strings.TrimSpace(pac)
	}
	return cfg, nil
}
