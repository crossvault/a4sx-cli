//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/ebitengine/purego"
)

type linuxGUILibSpec struct {
	sonames   []string
	debPkg    string
	fedoraPkg string
	archPkg   string
}

// dlopenLinuxLibFunc is swapped by unit tests so missing/present library states
// can be verified without mutating host libraries or loading GTK during tests.
var dlopenLinuxLibFunc = dlopenLinuxLib

// linuxOSReleaseFunc reads /etc/os-release (swappable in unit tests).
var linuxOSReleaseFunc = func() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	return string(b)
}

func detectLinuxDistroFamily(osRelease string) string {
	var id, idLike string
	for _, rawLine := range strings.Split(osRelease, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		}
	}
	tokens := append([]string{id}, strings.Fields(idLike)...)
	for _, tok := range tokens {
		switch tok {
		case "debian", "ubuntu", "linuxmint", "pop", "elementary", "kali", "raspbian":
			return "debian"
		case "fedora", "rhel", "centos", "rocky", "almalinux", "ol":
			return "fedora"
		case "arch", "manjaro", "endeavouros", "cachyos", "garuda":
			return "arch"
		}
	}
	return ""
}

func formatLinuxGUILibPackageHint(spec linuxGUILibSpec, family string) string {
	switch family {
	case "debian":
		if spec.debPkg != "" {
			return fmt.Sprintf("Debian/Ubuntu: %s", spec.debPkg)
		}
	case "fedora":
		if spec.fedoraPkg != "" {
			return fmt.Sprintf("Fedora: %s", spec.fedoraPkg)
		}
	case "arch":
		if spec.archPkg != "" {
			return fmt.Sprintf("Arch: %s", spec.archPkg)
		}
	}
	var parts []string
	if spec.debPkg != "" {
		parts = append(parts, fmt.Sprintf("Debian/Ubuntu: %s", spec.debPkg))
	}
	if spec.fedoraPkg != "" {
		parts = append(parts, fmt.Sprintf("Fedora: %s", spec.fedoraPkg))
	}
	if spec.archPkg != "" {
		parts = append(parts, fmt.Sprintf("Arch: %s", spec.archPkg))
	}
	return strings.Join(parts, ", ")
}

func detectWebView2Runtime() (string, bool) {
	return "", true
}

func showWebView2ErrorDialogNative(title, body string) {
	if strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return
	}
	exe, args, ok := buildLinuxRestartTimeoutAlertCommand(title, body, exec.LookPath)
	if !ok {
		return
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	_ = cmd.Run()
}

func dlopenLinuxLib(name string) error {
	handle, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return err
	}
	if handle == 0 {
		return fmt.Errorf("dlopen(%s) returned nil handle", name)
	}
	return nil
}

// probeLinuxGUILibs verifies that each required GTK/WebKitGTK shared library can
// be dlopen'd before calling Wails application.New(), returning a friendly install
// hint instead of letting Wails SIGSEGV inside gtk_get_major_version().
func probeLinuxGUILibs(stack string, specs []linuxGUILibSpec, installHint string, loadFn func(string) error) error {
	return probeLinuxGUILibsForDistro(stack, specs, installHint, detectLinuxDistroFamily(linuxOSReleaseFunc()), loadFn)
}

func probeLinuxGUILibsForDistro(stack string, specs []linuxGUILibSpec, installHint, distroFamily string, loadFn func(string) error) error {
	var missing []string
	for _, spec := range specs {
		loaded := false
		var lastErr error
		for _, soname := range spec.sonames {
			if err := loadFn(soname); err == nil {
				loaded = true
				break
			} else {
				lastErr = err
			}
		}
		if !loaded {
			primary := ""
			if len(spec.sonames) > 0 {
				primary = spec.sonames[0]
			}
			line := fmt.Sprintf("  %s", primary)
			if pkgHint := formatLinuxGUILibPackageHint(spec, distroFamily); pkgHint != "" {
				line = fmt.Sprintf("  %s (%s)", primary, pkgHint)
			}
			if lastErr != nil {
				line += fmt.Sprintf(" — %s", lastErr.Error())
			}
			missing = append(missing, line)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf(
		"%s requires %s libraries to open its desktop window, but the following could not be loaded:\n%s\n\nInstall them and try again:\n%s",
		appName, stack, strings.Join(missing, "\n"), installHint,
	)
}

func checkLinuxGUIRuntime() error {
	return probeLinuxGUILibs(linuxGUIStackName, linuxGUILibSpecs, linuxGUIInstallHint, dlopenLinuxLibFunc)
}
