//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"
)

func TestProbeLinuxGUILibs(t *testing.T) {
	specs := []linuxGUILibSpec{
		{sonames: []string{"libgtk-4.so.1", "libgtk-4.so"}, debPkg: "libgtk-4-1", fedoraPkg: "gtk4", archPkg: "gtk4"},
		{sonames: []string{"libwebkitgtk-6.0.so.4", "libwebkitgtk-6.0.so"}, debPkg: "libwebkitgtk-6.0-4", fedoraPkg: "webkitgtk6.0", archPkg: "webkitgtk-6.0"},
	}
	const hint = "  Debian/Ubuntu: sudo apt install libgtk-4-1 libwebkitgtk-6.0-4\n" +
		"  Fedora:        sudo dnf install gtk4 webkitgtk6.0\n" +
		"  Arch:          sudo pacman -S gtk4 webkitgtk-6.0"

	t.Run("all_present", func(t *testing.T) {
		var tried []string
		err := probeLinuxGUILibsForDistro("GTK4 and WebKitGTK 6.0", specs, hint, "debian", func(name string) error {
			tried = append(tried, name)
			return nil
		})
		if err != nil {
			t.Fatalf("expected nil error when all libs load, got: %v", err)
		}
		if len(tried) != 2 || tried[0] != "libgtk-4.so.1" || tried[1] != "libwebkitgtk-6.0.so.4" {
			t.Fatalf("unexpected soname probe order: %v", tried)
		}
	})

	t.Run("fallback_soname_succeeds", func(t *testing.T) {
		err := probeLinuxGUILibsForDistro("GTK4 and WebKitGTK 6.0", specs, hint, "debian", func(name string) error {
			if name == "libgtk-4.so.1" {
				return errors.New("not found")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("expected fallback soname libgtk-4.so to succeed, got: %v", err)
		}
	})

	t.Run("missing_libs_reports_friendly_hint_debian", func(t *testing.T) {
		err := probeLinuxGUILibsForDistro("GTK4 and WebKitGTK 6.0", specs, hint, "debian", func(name string) error {
			return errors.New("cannot open shared object file")
		})
		if err == nil {
			t.Fatal("expected error when GTK/WebKit libs are missing")
		}
		msg := err.Error()
		for _, want := range []string{
			"GTK4 and WebKitGTK 6.0",
			"libgtk-4.so.1 (Debian/Ubuntu: libgtk-4-1)",
			"libwebkitgtk-6.0.so.4 (Debian/Ubuntu: libwebkitgtk-6.0-4)",
			"sudo apt install libgtk-4-1 libwebkitgtk-6.0-4",
			"sudo dnf install gtk4 webkitgtk6.0",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("error message missing %q:\n%s", want, msg)
			}
		}
	})

	t.Run("missing_libs_reports_fedora_package_not_debian", func(t *testing.T) {
		err := probeLinuxGUILibsForDistro("GTK4 and WebKitGTK 6.0", specs, hint, "fedora", func(name string) error {
			return errors.New("cannot open shared object file")
		})
		if err == nil {
			t.Fatal("expected error when GTK/WebKit libs are missing")
		}
		msg := err.Error()
		if !strings.Contains(msg, "libgtk-4.so.1 (Fedora: gtk4)") {
			t.Errorf("expected Fedora package hint for gtk4:\n%s", msg)
		}
		if !strings.Contains(msg, "libwebkitgtk-6.0.so.4 (Fedora: webkitgtk6.0)") {
			t.Errorf("expected Fedora package hint for webkitgtk6.0:\n%s", msg)
		}
		if strings.Contains(msg, "Debian/Ubuntu package:") || strings.Contains(msg, "libgtk-4.so.1 (Debian/Ubuntu:") {
			t.Errorf("Fedora per-lib line must not hardcode Debian/Ubuntu:\n%s", msg)
		}
	})

	t.Run("missing_libs_reports_arch_package_not_debian", func(t *testing.T) {
		err := probeLinuxGUILibsForDistro("GTK4 and WebKitGTK 6.0", specs, hint, "arch", func(name string) error {
			return errors.New("cannot open shared object file")
		})
		if err == nil {
			t.Fatal("expected error when GTK/WebKit libs are missing")
		}
		msg := err.Error()
		if !strings.Contains(msg, "libgtk-4.so.1 (Arch: gtk4)") {
			t.Errorf("expected Arch package hint for gtk4:\n%s", msg)
		}
		if !strings.Contains(msg, "libwebkitgtk-6.0.so.4 (Arch: webkitgtk-6.0)") {
			t.Errorf("expected Arch package hint for webkitgtk-6.0:\n%s", msg)
		}
		if strings.Contains(msg, "Debian/Ubuntu package:") || strings.Contains(msg, "libgtk-4.so.1 (Debian/Ubuntu:") {
			t.Errorf("Arch per-lib line must not hardcode Debian/Ubuntu:\n%s", msg)
		}
	})

	t.Run("partial_missing_reports_only_missing_lib", func(t *testing.T) {
		err := probeLinuxGUILibsForDistro("GTK4 and WebKitGTK 6.0", specs, hint, "debian", func(name string) error {
			if strings.HasPrefix(name, "libwebkitgtk-") {
				return errors.New("missing webkit")
			}
			return nil
		})
		if err == nil {
			t.Fatal("expected error when webkit library is missing")
		}
		msg := err.Error()
		if !strings.Contains(msg, "libwebkitgtk-6.0.so.4") {
			t.Errorf("expected missing webkit soname in error:\n%s", msg)
		}
		if strings.Contains(msg, "  libgtk-4.so.1 (") {
			t.Errorf("did not expect loaded gtk library listed as missing:\n%s", msg)
		}
	})
}

func TestDetectLinuxDistroFamily(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\n", "debian"},
		{"fedora", "NAME=\"Fedora Linux\"\nID=fedora\n", "fedora"},
		{"rhel_like", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n", "fedora"},
		{"arch", "ID=arch\n", "arch"},
		{"manjaro", "ID=manjaro\nID_LIKE=arch\n", "arch"},
		{"unknown", "ID=alpine\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectLinuxDistroFamily(tc.raw); got != tc.want {
				t.Fatalf("detectLinuxDistroFamily(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCheckLinuxGUIRuntimeUsesInjectedLoader(t *testing.T) {
	prev := dlopenLinuxLibFunc
	defer func() { dlopenLinuxLibFunc = prev }()

	dlopenLinuxLibFunc = func(string) error { return nil }
	if err := checkLinuxGUIRuntime(); err != nil {
		t.Fatalf("expected nil with stub loader, got: %v", err)
	}

	dlopenLinuxLibFunc = func(string) error { return errors.New("missing") }
	err := checkLinuxGUIRuntime()
	if err == nil {
		t.Fatal("expected error when stub loader fails")
	}
	if !strings.Contains(err.Error(), linuxGUIStackName) {
		t.Errorf("expected stack name %q in error:\n%s", linuxGUIStackName, err.Error())
	}
	if !strings.Contains(err.Error(), "sudo apt install") {
		t.Errorf("expected apt install hint in error:\n%s", err.Error())
	}
}
