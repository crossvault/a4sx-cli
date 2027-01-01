//go:build !windows

package status

// listStorePackages: Store packages exist on Windows only.
func listStorePackages() ([]string, error) { return nil, nil }

func storePackageTitle(string) string { return "" }
