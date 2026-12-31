package install

import (
	"io/fs"
	"os"
	"testing"
	"time"
)

type fakeFileInfo struct {
	name string
	mode fs.FileMode
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 1024 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func TestResolveAppImagePath(t *testing.T) {
	regStat := func(string) (os.FileInfo, error) {
		return fakeFileInfo{name: "a4sx-mesh-0.1.6-x86_64.AppImage", mode: 0o755}, nil
	}
	symStat := func(string) (os.FileInfo, error) {
		return fakeFileInfo{name: "a4sx-mesh-0.1.6-x86_64.AppImage", mode: fs.ModeSymlink | 0o777}, nil
	}
	dirStat := func(string) (os.FileInfo, error) {
		return fakeFileInfo{name: "a4sx-mesh.AppDir", mode: fs.ModeDir | 0o755}, nil
	}
	missingStat := func(string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	}

	const (
		validImg  = "/home/alice/Applications/a4sx-mesh-0.1.6-x86_64.AppImage"
		validDir  = "/tmp/.mount_a4sx-abc123"
		validExec = "/tmp/.mount_a4sx-abc123/usr/bin/a4sx-mesh"
	)

	cases := []struct {
		name     string
		appImage string
		appDir   string
		execPath string
		goos     string
		lstat    func(string) (os.FileInfo, error)
		want     string
	}{
		{
			name:     "valid_linux_fuse_mount",
			appImage: validImg,
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     validImg,
		},
		{
			name:     "valid_linux_extract_and_run",
			appImage: validImg,
			appDir:   "/tmp/appimage_extracted_12345",
			execPath: "/tmp/appimage_extracted_12345/usr/bin/a4sx-mesh",
			goos:     "linux",
			lstat:    regStat,
			want:     validImg,
		},
		{
			name:     "cleans_redundant_slashes",
			appImage: "/home/alice//Applications/./a4sx-mesh-0.1.6-x86_64.AppImage",
			appDir:   validDir + "/",
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     validImg,
		},
		{
			name:     "unset_appimage",
			appImage: "",
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "whitespace_appimage",
			appImage: "   \t ",
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "relative_appimage",
			appImage: "./a4sx-mesh-0.1.6-x86_64.AppImage",
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "control_char_in_appimage",
			appImage: "/home/alice/a4sx\nmesh.AppImage",
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "empty_appdir_rejected",
			appImage: validImg,
			appDir:   "",
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "relative_appdir_rejected",
			appImage: validImg,
			appDir:   ".mount_a4sx",
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "root_appdir_rejected",
			appImage: validImg,
			appDir:   "/",
			execPath: validExec,
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "exec_outside_appdir_rejected",
			appImage: validImg,
			appDir:   validDir,
			execPath: "/usr/local/bin/a4sx-mesh",
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "appdir_prefix_boundary_rejected",
			appImage: validImg,
			appDir:   "/tmp/app",
			execPath: "/tmp/app2/usr/bin/a4sx-mesh",
			goos:     "linux",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "missing_appimage_file",
			appImage: validImg,
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    missingStat,
			want:     "",
		},
		{
			name:     "symlink_appimage_rejected",
			appImage: validImg,
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    symStat,
			want:     "",
		},
		{
			name:     "dir_appimage_rejected",
			appImage: validImg,
			appDir:   validDir,
			execPath: validExec,
			goos:     "linux",
			lstat:    dirStat,
			want:     "",
		},
		{
			name:     "windows_always_empty",
			appImage: validImg,
			appDir:   validDir,
			execPath: validExec,
			goos:     "windows",
			lstat:    regStat,
			want:     "",
		},
		{
			name:     "darwin_always_empty",
			appImage: validImg,
			appDir:   validDir,
			execPath: validExec,
			goos:     "darwin",
			lstat:    regStat,
			want:     "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveAppImagePath(tc.appImage, tc.appDir, tc.execPath, tc.goos, tc.lstat)
			if got != tc.want {
				t.Fatalf("resolveAppImagePath(%q, %q, %q, %q) = %q, want %q",
					tc.appImage, tc.appDir, tc.execPath, tc.goos, got, tc.want)
			}
		})
	}
}
