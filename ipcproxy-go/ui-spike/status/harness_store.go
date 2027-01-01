package status

import (
	"errors"
	"io/fs"
	"strconv"
	"strings"
)

// storePackage identifies a Microsoft Store (MSIX) package. The publisher hash is part of it, so another
// publisher's package with the same name doesn't count.
type storePackage struct {
	name      string
	publisher string
}

var (
	chatgptStorePackage       = storePackage{name: "OpenAI.ChatGPT-Desktop", publisher: "2p2nqsd0c76g0"}
	codexStorePackage         = storePackage{name: "OpenAI.Codex", publisher: "2p2nqsd0c76g0"}
	claudeDesktopStorePackage = storePackage{name: "Claude", publisher: "pzs8sxrjxfjjc"}
)

// storeVersion is a package version: always four numbers, each at most 65535.
type storeVersion [4]uint16

func parseStoreVersion(s string) (storeVersion, bool) {
	var v storeVersion
	parts := strings.Split(s, ".")
	if len(parts) != len(v) {
		return storeVersion{}, false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return storeVersion{}, false
		}
		v[i] = uint16(n)
	}
	return v, true
}

func (v storeVersion) less(o storeVersion) bool {
	for i := range v {
		if v[i] != o[i] {
			return v[i] < o[i]
		}
	}
	return false
}

func (v storeVersion) String() string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = strconv.Itoa(int(n))
	}
	return strings.Join(parts, ".")
}

// highestVersion is the highest version of p in a list of package full names
// (Name_Version_Architecture_ResourceId_PublisherHash; the ResourceId is mostly empty).
func (p storePackage) highestVersion(fullNames []string) (storeVersion, bool) {
	var best storeVersion
	found := false
	for _, full := range fullNames {
		f := strings.Split(full, "_")
		if len(f) != 5 || f[0] != p.name || f[4] != p.publisher {
			continue
		}
		v, ok := parseStoreVersion(f[1])
		if !ok {
			continue
		}
		if !found || best.less(v) {
			best, found = v, true
		}
	}
	return best, found
}

// isNowChatGPT: in 2026 OpenAI's Codex app became the new ChatGPT app. Its package kept the name OpenAI.Codex; what it is
// only its title says, the name in the Start menu.
func isNowChatGPT(title string) bool { return strings.EqualFold(strings.TrimSpace(title), "ChatGPT") }

// storePackage looks for the Store package of "chatgpt", "codex" or "claude-desktop" installed for the current user. It only
// looks at the packages' names and titles; nothing in a package is opened or started. Never found on other systems than Windows.
func (d *HarnessDetector) storePackage(id string) (StorePackage, bool) {
	if d.goos() != "windows" {
		return StorePackage{}, false
	}
	list, title := listStorePackages, storePackageTitle
	if d != nil && d.StorePackages != nil {
		list, title = d.StorePackages, func(string) string { return "" }
	}
	if d != nil && d.StorePackageTitle != nil {
		title = d.StorePackageTitle
	}
	pkg, found, err := storePackageIn(id, list, title)
	return pkg, found && err == nil
}

// StorePackage is an installed Microsoft Store package of the current user.
type StorePackage struct {
	Version    string
	FamilyName string
	FullName   string
	IsChatGPT  bool // the new ChatGPT app, which brings Codex with it
}

// StorePackageOf looks for the Store package of "chatgpt" or "codex" by name only; nothing is opened or started.
// The new ChatGPT app is found as both.
func StorePackageOf(id string) (StorePackage, bool, error) {
	return storePackageIn(id, listStorePackages, storePackageTitle)
}

func storePackageIn(id string, list func() ([]string, error), title func(fullName string) string) (StorePackage, bool, error) {
	p, ok := map[string]storePackage{"chatgpt": chatgptStorePackage, "codex": codexStorePackage, "claude-desktop": claudeDesktopStorePackage}[id]
	if !ok {
		return StorePackage{}, false, nil
	}
	names, err := list()
	if errors.Is(err, fs.ErrNotExist) { // no Store packages at all
		return StorePackage{}, false, nil
	}
	if err != nil {
		return StorePackage{}, false, err
	}
	if id != "claude-desktop" {
		if pkg, found := codexStorePackage.newest(names); found && isNowChatGPT(title(pkg.FullName)) {
			pkg.IsChatGPT = true
			return pkg, true, nil
		}
	}
	pkg, found := p.newest(names)
	return pkg, found, nil
}

func (p storePackage) newest(names []string) (StorePackage, bool) {
	best, found := p.highestVersion(names)
	if !found {
		return StorePackage{}, false
	}
	out := StorePackage{Version: best.String(), FamilyName: p.name + "_" + p.publisher}
	for _, full := range names {
		if v, ok := p.highestVersion([]string{full}); ok && v == best {
			out.FullName = full
		}
	}
	return out, true
}

// InCodexPackage reports whether a program's file is one of the Store package OpenAI.Codex, in any of its versions.
func InCodexPackage(exe string) bool {
	_, ok := codexStorePackage.highestVersion(strings.FieldsFunc(exe, func(r rune) bool { return r == '/' || r == '\\' }))
	return ok
}
