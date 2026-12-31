package install

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeTestSquarePNG(t *testing.T, dim int, c color.NRGBA) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, dim, dim))
	for y := 0; y < dim; y++ {
		for x := 0; x < dim; x++ {
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8((int(c.R) + x) % 256),
				G: uint8((int(c.G) + y) % 256),
				B: c.B,
				A: c.A,
			})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode(%d): %v", dim, err)
	}
	return buf.Bytes()
}

func assertValidXML(t *testing.T, raw []byte) {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				return
			}
			t.Fatalf("invalid XML: %v\n%s", err, string(raw))
		}
	}
}

func TestBuildInfoPlistXMLDeterministicAndValid(t *testing.T) {
	spec := BundleSpec{
		Version:   "0.854.0",
		IconFile:  "AppIcon.icns", // .icns suffix normalized to stem
		Copyright: "Copyright 2026 CrossVault & Partners <test>",
	}
	b1, err := BuildInfoPlistXML(spec)
	if err != nil {
		t.Fatalf("BuildInfoPlistXML #1: %v", err)
	}
	b2, err := BuildInfoPlistXML(spec)
	if err != nil {
		t.Fatalf("BuildInfoPlistXML #2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("BuildInfoPlistXML output is not deterministic")
	}
	assertValidXML(t, b1)

	text := string(b1)
	for _, want := range []string{
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
		"<key>CFBundleExecutable</key>\n\t<string>a4sx-mesh</string>",
		"<key>CFBundleIdentifier</key>\n\t<string>com.crossvault.a4sx.mesh</string>",
		"<key>CFBundleName</key>\n\t<string>a4sx Mesh</string>",
		"<key>CFBundleDisplayName</key>\n\t<string>a4sx Mesh</string>",
		"<key>CFBundlePackageType</key>\n\t<string>APPL</string>",
		"<key>CFBundleShortVersionString</key>\n\t<string>0.854.0</string>",
		"<key>CFBundleVersion</key>\n\t<string>0.854.0</string>",
		"<key>CFBundleIconFile</key>\n\t<string>AppIcon</string>",
		"<key>LSMinimumSystemVersion</key>\n\t<string>13.0</string>",
		"<key>LSUIElement</key>\n\t<false/>",
		"<key>NSHighResolutionCapable</key>\n\t<true/>",
		"<key>NSHumanReadableCopyright</key>\n\t<string>Copyright 2026 CrossVault &amp; Partners &lt;test&gt;</string>",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Info.plist missing %q\ngot:\n%s", want, text)
		}
	}

	// Explicit LSUIElement=true override.
	spec.LSUIElement = BoolPtr(true)
	b3, err := BuildInfoPlistXML(spec)
	if err != nil {
		t.Fatalf("BuildInfoPlistXML LSUIElement=true: %v", err)
	}
	if !strings.Contains(string(b3), "<key>LSUIElement</key>\n\t<true/>") {
		t.Fatalf("expected LSUIElement true, got:\n%s", string(b3))
	}
}

func TestBuildInfoPlistXMLRejectsInvalidSpecs(t *testing.T) {
	cases := []struct {
		name string
		spec BundleSpec
	}{
		{"bad_bundle_id_no_dot", BundleSpec{BundleID: "a4sx"}},
		{"bad_bundle_id_space", BundleSpec{BundleID: "com.crossvault.a4sx mesh"}},
		{"bad_bundle_id_double_dot", BundleSpec{BundleID: "com..crossvault.a4sx"}},
		{"bad_exec_slash", BundleSpec{Executable: "../evil"}},
		{"bad_exec_backslash", BundleSpec{Executable: `foo\bar`}},
		{"bad_name_ctrl", BundleSpec{BundleName: "a4sx\nMesh"}},
		{"bad_version_ctrl", BundleSpec{Version: "1.0\r\n"}},
		{"bad_icon_traversal", BundleSpec{IconFile: "../AppIcon"}},
	}
	for _, tc := range cases {
		if _, err := BuildInfoPlistXML(tc.spec); !errors.Is(err, ErrInvalidBundleSpec) {
			t.Errorf("%s: got err=%v, want ErrInvalidBundleSpec", tc.name, err)
		}
	}
}

func TestBuildICNSFromPNGAndPNGsDeterministicAndValid(t *testing.T) {
	src64 := makeTestSquarePNG(t, 64, color.NRGBA{R: 20, G: 180, B: 220, A: 255})
	icns1, err := BuildICNSFromPNG(src64)
	if err != nil {
		t.Fatalf("BuildICNSFromPNG #1: %v", err)
	}
	icns2, err := BuildICNSFromPNG(src64)
	if err != nil {
		t.Fatalf("BuildICNSFromPNG #2: %v", err)
	}
	if !bytes.Equal(icns1, icns2) {
		t.Fatal("BuildICNSFromPNG output is not deterministic")
	}

	chunks, err := ValidateICNS(icns1)
	if err != nil {
		t.Fatalf("ValidateICNS: %v", err)
	}
	want := []struct {
		tag string
		dim int
	}{
		{"ic07", 128},
		{"ic08", 256},
		{"ic09", 512},
		{"ic10", 1024},
	}
	if len(chunks) != len(want) {
		t.Fatalf("chunk count = %d, want %d (%+v)", len(chunks), len(want), chunks)
	}
	for i, w := range want {
		if chunks[i].Type != w.tag || chunks[i].Width != w.dim || chunks[i].Height != w.dim {
			t.Errorf("chunk[%d] = %+v, want %s %dx%d", i, chunks[i], w.tag, w.dim, w.dim)
		}
	}

	// Multi-PNG packaging preserves exact PNG bytes and sorts deterministically regardless of input order.
	p128 := makeTestSquarePNG(t, 128, color.NRGBA{R: 10, G: 20, B: 30, A: 255})
	p512 := makeTestSquarePNG(t, 512, color.NRGBA{R: 40, G: 50, B: 60, A: 255})
	m1, err := BuildICNSFromPNGs([][]byte{p512, p128})
	if err != nil {
		t.Fatalf("BuildICNSFromPNGs: %v", err)
	}
	m2, err := BuildICNSFromPNGs([][]byte{p128, p512})
	if err != nil {
		t.Fatalf("BuildICNSFromPNGs reversed: %v", err)
	}
	if !bytes.Equal(m1, m2) {
		t.Fatal("BuildICNSFromPNGs should be order-independent")
	}
	mChunks, err := ValidateICNS(m1)
	if err != nil {
		t.Fatalf("ValidateICNS multi: %v", err)
	}
	if len(mChunks) != 2 || mChunks[0].Type != "ic07" || mChunks[1].Type != "ic09" {
		t.Fatalf("unexpected multi chunks: %+v", mChunks)
	}
}

func TestICNSRejectsInvalidInputsAndCorruption(t *testing.T) {
	if _, err := BuildICNSFromPNG(nil); !errors.Is(err, ErrInvalidICNS) {
		t.Fatalf("nil PNG: got %v, want ErrInvalidICNS", err)
	}
	if _, err := BuildICNSFromPNG([]byte("not a png")); !errors.Is(err, ErrInvalidICNS) {
		t.Fatalf("garbage PNG: got %v, want ErrInvalidICNS", err)
	}
	// Non-square PNG rejected.
	rectImg := image.NewNRGBA(image.Rect(0, 0, 128, 64))
	var rectBuf bytes.Buffer
	_ = png.Encode(&rectBuf, rectImg)
	if _, err := BuildICNSFromPNG(rectBuf.Bytes()); !errors.Is(err, ErrInvalidICNS) {
		t.Fatalf("non-square PNG: got %v, want ErrInvalidICNS", err)
	}

	// Unsupported dimension for BuildICNSFromPNGs.
	p64 := makeTestSquarePNG(t, 64, color.NRGBA{R: 1, G: 2, B: 3, A: 255})
	if _, err := BuildICNSFromPNGs([][]byte{p64}); !errors.Is(err, ErrInvalidICNS) {
		t.Fatalf("64px BuildICNSFromPNGs: got %v, want ErrInvalidICNS", err)
	}
	// Duplicate dimension rejected.
	p128 := makeTestSquarePNG(t, 128, color.NRGBA{R: 1, G: 2, B: 3, A: 255})
	if _, err := BuildICNSFromPNGs([][]byte{p128, p128}); !errors.Is(err, ErrInvalidICNS) {
		t.Fatalf("duplicate 128px: got %v, want ErrInvalidICNS", err)
	}

	// Corrupted ICNS header / length rejected by ValidateICNS.
	valid, err := BuildICNSFromPNGs([][]byte{p128})
	if err != nil {
		t.Fatalf("BuildICNSFromPNGs: %v", err)
	}
	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 'X'
	if _, err := ValidateICNS(badMagic); !errors.Is(err, ErrInvalidICNS) {
		t.Fatalf("bad magic: got %v, want ErrInvalidICNS", err)
	}
	badLen := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badLen[4:8], uint32(len(badLen)+4))
	if _, err := ValidateICNS(badLen); !errors.Is(err, ErrInvalidICNS) {
		t.Fatalf("bad len: got %v, want ErrInvalidICNS", err)
	}
}

func TestBuildAppBundleFullLayoutAndOverwrite(t *testing.T) {
	tmp := t.TempDir()
	srcMesh := filepath.Join(tmp, "src-mesh")
	srcCLI := filepath.Join(tmp, "src-a4sx")
	srcProxy := filepath.Join(tmp, "src-proxy")
	for p, body := range map[string]string{
		srcMesh:  "fake-mesh-binary-v1",
		srcCLI:   "fake-a4sx-cli-v1",
		srcProxy: "fake-ipc-proxy-v1",
	} {
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	appsDir := filepath.Join(tmp, "Applications")
	iconPNG := makeTestSquarePNG(t, 64, color.NRGBA{R: 16, G: 128, B: 240, A: 255})

	res, err := BuildAppBundle(AppBundleOptions{
		DestDir: appsDir,
		Spec: BundleSpec{
			Version: "0.854.0",
		},
		MainBinary: srcMesh,
		HelperBinaries: map[string]string{
			"a4sx":           srcCLI,
			"a4sx-ipc-proxy": srcProxy,
		},
		IconPNG: iconPNG,
	})
	if err != nil {
		t.Fatalf("BuildAppBundle: %v", err)
	}

	wantBundle := filepath.Join(appsDir, DefaultMacAppDirName)
	if res.BundlePath != wantBundle {
		t.Fatalf("BundlePath = %q, want %q", res.BundlePath, wantBundle)
	}
	if _, err := os.Stat(res.InfoPlistPath); err != nil {
		t.Fatalf("Info.plist missing: %v", err)
	}
	pkgInfo, err := os.ReadFile(res.PkgInfoPath)
	if err != nil || string(pkgInfo) != "APPL????" {
		t.Fatalf("PkgInfo = %q (err=%v), want APPL????", string(pkgInfo), err)
	}
	if got, err := os.ReadFile(res.MainBinaryPath); err != nil || string(got) != "fake-mesh-binary-v1" {
		t.Fatalf("MainBinary = %q (err=%v)", string(got), err)
	}
	if got, err := os.ReadFile(res.HelperBinaryPaths["a4sx"]); err != nil || string(got) != "fake-a4sx-cli-v1" {
		t.Fatalf("a4sx helper = %q (err=%v)", string(got), err)
	}
	if got, err := os.ReadFile(res.HelperBinaryPaths["a4sx-ipc-proxy"]); err != nil || string(got) != "fake-ipc-proxy-v1" {
		t.Fatalf("a4sx-ipc-proxy helper = %q (err=%v)", string(got), err)
	}
	icnsRaw, err := os.ReadFile(res.IconPath)
	if err != nil {
		t.Fatalf("read AppIcon.icns: %v", err)
	}
	if _, err := ValidateICNS(icnsRaw); err != nil {
		t.Fatalf("AppIcon.icns invalid: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(res.MainBinaryPath)
		if err != nil || fi.Mode().Perm()&0o111 == 0 {
			t.Fatalf("main binary not executable: mode=%v err=%v", fi.Mode(), err)
		}
	}

	// Second build without Overwrite must fail cleanly.
	if _, err := BuildAppBundle(AppBundleOptions{
		DestDir:    appsDir,
		MainBinary: srcMesh,
	}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath without Overwrite, got %v", err)
	}

	// Overwrite replaces atomically with v2 content.
	if err := os.WriteFile(srcMesh, []byte("fake-mesh-binary-v2"), 0o755); err != nil {
		t.Fatalf("rewrite srcMesh: %v", err)
	}
	res2, err := BuildAppBundle(AppBundleOptions{
		DestDir:    appsDir,
		Spec:       BundleSpec{Version: "0.855.0"},
		MainBinary: srcMesh,
		HelperBinaries: map[string]string{
			"a4sx": srcCLI,
		},
		IconICNS:  icnsRaw,
		Overwrite: true,
	})
	if err != nil {
		t.Fatalf("BuildAppBundle Overwrite: %v", err)
	}
	if got, err := os.ReadFile(res2.MainBinaryPath); err != nil || string(got) != "fake-mesh-binary-v2" {
		t.Fatalf("overwritten MainBinary = %q (err=%v)", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(res2.BundlePath, "Contents", "MacOS", "a4sx-ipc-proxy")); !os.IsNotExist(err) {
		t.Fatalf("old helper binary should not remain after atomic bundle swap")
	}

	// Test CLI symlink creation (on Unix always; on Windows only if symlink privilege is available).
	cliLink := filepath.Join(tmp, "local-bin", "a4sx")
	res3, err := BuildAppBundle(AppBundleOptions{
		DestDir:        appsDir,
		Spec:           BundleSpec{Version: "0.855.0"},
		MainBinary:     srcMesh,
		HelperBinaries: map[string]string{"a4sx": srcCLI},
		CLISymlinkPath: cliLink,
		Overwrite:      true,
	})
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink assertion on Windows without symlink privilege: %v", err)
		} else {
			t.Fatalf("BuildAppBundle with CLISymlinkPath: %v", err)
		}
	} else {
		target, err := os.Readlink(res3.CLISymlinkPath)
		if err != nil {
			t.Fatalf("Readlink: %v", err)
		}
		if target != res3.HelperBinaryPaths["a4sx"] {
			t.Fatalf("CLISymlink target = %q, want %q", target, res3.HelperBinaryPaths["a4sx"])
		}
	}
}

func TestBuildAppBundleValidatedByPythonPackager(t *testing.T) {
	scriptPath := filepath.Clean(filepath.Join("..", "..", "..", "tools", "package_macos_app.py"))
	if _, err := os.Stat(scriptPath); err != nil {
		t.Skipf("python packager script not found at %s: %v", scriptPath, err)
	}
	pyBin := ""
	names := []string{"python3", "python", "/usr/bin/python3", "/usr/local/bin/python3"}
	if runtime.GOOS == "windows" {
		names = []string{"python", "python3"}
	}
	var cands []string
	for _, cand := range names {
		if strings.HasPrefix(cand, "/") {
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				cands = append(cands, cand)
			}
		} else if p, err := exec.LookPath(cand); err == nil {
			cands = append(cands, p)
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		for _, name := range names {
			if strings.HasPrefix(name, "/") {
				continue
			}
			exe := name
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(exe), ".exe") {
				exe += ".exe"
			}
			p := filepath.Join(dir, exe)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				cands = append(cands, p)
			}
		}
	}
	seen := make(map[string]bool, len(cands))
	for _, p := range cands {
		key := p
		if runtime.GOOS == "windows" {
			key = strings.ToLower(filepath.Clean(p))
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out, err := exec.Command(p, "-I", "-c", "import sys; print(sys.version_info[0])").Output()
		if err == nil && strings.TrimSpace(string(out)) == "3" {
			pyBin = p
			break
		}
	}
	if pyBin == "" {
		t.Skip("python3/python not found in PATH or /usr/bin/python3")
	}

	tmp := t.TempDir()
	srcMesh := filepath.Join(tmp, "a4sx-mesh")
	srcCLI := filepath.Join(tmp, "a4sx")
	if err := os.WriteFile(srcMesh, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write srcMesh: %v", err)
	}
	if err := os.WriteFile(srcCLI, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write srcCLI: %v", err)
	}

	res, err := BuildAppBundle(AppBundleOptions{
		DestDir: filepath.Join(tmp, "Applications"),
		Spec: BundleSpec{
			Version: "0.858.0",
		},
		MainBinary:     srcMesh,
		HelperBinaries: map[string]string{"a4sx": srcCLI},
		IconPNG:        makeTestSquarePNG(t, 256, color.NRGBA{R: 20, G: 110, B: 220, A: 255}),
	})
	if err != nil {
		t.Fatalf("BuildAppBundle: %v", err)
	}

	rawInfo, err := os.ReadFile(res.InfoPlistPath)
	if err != nil {
		t.Fatalf("read Info.plist: %v", err)
	}
	if !strings.Contains(string(rawInfo), "<key>CFBundleDevelopmentRegion</key>\n\t<string>en</string>") {
		t.Fatalf("Go Info.plist missing CFBundleDevelopmentRegion:\n%s", string(rawInfo))
	}

	cmd := exec.Command(pyBin, scriptPath, "--validate-bundle", res.BundlePath, "--json")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python --validate-bundle failed on Go-built .app: %v\noutput:\n%s", err, string(out))
	}
	var parsed struct {
		Valid        bool     `json:"valid"`
		BundleID     string   `json:"bundle_id"`
		ShortVersion string   `json:"short_version"`
		Helpers      []string `json:"helpers"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("parse python validator JSON: %v\nraw:\n%s", err, string(out))
	}
	if !parsed.Valid || parsed.BundleID != DefaultMacBundleID || parsed.ShortVersion != "0.858.0" {
		t.Fatalf("unexpected validation result: %+v", parsed)
	}
}
