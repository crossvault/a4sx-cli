package status

import (
	"slices"
	"testing"
)

func TestSanitizeAppImageEnv(t *testing.T) {
	in := []string{
		"HOME=/home/alice",
		"PATH=/usr/bin:/bin",
		"DISPLAY=:0",
		"WAYLAND_DISPLAY=wayland-0",
		"APPIMAGE=/home/alice/Applications/a4sx-mesh-0.1.7-x86_64.AppImage",
		"APPDIR=/tmp/.mount_a4sx1234",
		"ARGV0=./a4sx-mesh-0.1.7-x86_64.AppImage",
		"OWD=/home/alice",
		"APPIMAGE_EXTRACT_AND_RUN=1",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"INVALID_NO_EQUALS",
	}
	want := []string{
		"HOME=/home/alice",
		"PATH=/usr/bin:/bin",
		"DISPLAY=:0",
		"WAYLAND_DISPLAY=wayland-0",
		"XDG_RUNTIME_DIR=/run/user/1000",
	}
	got := sanitizeAppImageEnv(in)
	if !slices.Equal(got, want) {
		t.Fatalf("sanitizeAppImageEnv = %v, want %v", got, want)
	}
}

func TestIsOurDesktopAutostartExeAppImageVariants(t *testing.T) {
	cases := []struct {
		exe  string
		want bool
	}{
		{"/usr/local/bin/a4sx-mesh", true},
		{"/home/alice/Applications/a4sx-mesh.AppImage", true},
		{"/home/alice/Applications/a4sx-mesh.appimage", true},
		{"/home/alice/Applications/a4sx-mesh-0.1.7-x86_64.AppImage", true},
		{"/home/alice/Applications/other-1.0.0-x86_64.AppImage", false},
		{"/home/alice/Applications/a4sx-mesh-helper", false},
		{"/home/alice/Applications/not-a4sx-mesh.AppImage", false},
	}
	for _, tc := range cases {
		if got := isOurDesktopAutostartExe(tc.exe); got != tc.want {
			t.Errorf("isOurDesktopAutostartExe(%q) = %v, want %v", tc.exe, got, tc.want)
		}
	}
}
