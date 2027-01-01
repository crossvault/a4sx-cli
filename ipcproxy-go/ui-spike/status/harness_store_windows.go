//go:build windows

package status

import "golang.org/x/sys/windows/registry"

// windowsStorePackagesSubKey has one subkey per Store (MSIX) package of the current user, named after the
// package's full name. Reading it needs no admin rights.
const windowsStorePackagesSubKey = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`

// listStorePackages returns the full names of the current user's Store packages (key names only, no values).
func listStorePackages() ([]string, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, windowsStorePackagesSubKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadSubKeyNames(-1)
}

// storePackageTitle is the name that Windows shows for an installed package, "" when it isn't known.
func storePackageTitle(fullName string) string {
	k, err := registry.OpenKey(registry.CURRENT_USER, windowsStorePackagesSubKey+`\`+fullName, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	title, _, _ := k.GetStringValue("DisplayName")
	return title
}
