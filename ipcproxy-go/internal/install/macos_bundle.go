package install

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const (
	// DefaultMacBundleName is the default macOS application display name.
	DefaultMacBundleName = "a4sx Mesh"

	// DefaultMacAppDirName is the default .app bundle directory name.
	DefaultMacAppDirName = "a4sx Mesh.app"

	// DefaultMacBundleID is the default reverse-DNS CFBundleIdentifier.
	DefaultMacBundleID = "com.crossvault.a4sx.mesh"

	// DefaultMacExecutable is the default CFBundleExecutable inside Contents/MacOS/.
	DefaultMacExecutable = "a4sx-mesh"

	// DefaultMacMinOSVersion is the default LSMinimumSystemVersion (macOS 13 Ventura+).
	DefaultMacMinOSVersion = "13.0"

	// DefaultMacIconFile is the default CFBundleIconFile stem (AppIcon -> AppIcon.icns).
	DefaultMacIconFile = "AppIcon"

	// DefaultMacVersion is the fallback CFBundleShortVersionString when omitted.
	DefaultMacVersion = "0.0.0"

	icnsMagic      = "icns"
	icnsHeaderSize = 8
	maxICNSBytes   = 64 << 20 // 64 MiB defensive upper bound
)

var (
	// ErrInvalidBundleSpec indicates an invalid macOS .app bundle or Info.plist specification.
	ErrInvalidBundleSpec = errors.New("invalid_bundle_spec")

	// ErrInvalidICNS indicates malformed PNG or ICNS input data.
	ErrInvalidICNS = errors.New("invalid_icns")
)

// BundleSpec configures Contents/Info.plist for a macOS .app bundle.
type BundleSpec struct {
	BundleName            string // CFBundleName; defaults to DefaultMacBundleName
	DisplayName           string // CFBundleDisplayName; defaults to BundleName
	BundleID              string // CFBundleIdentifier; defaults to DefaultMacBundleID
	Executable            string // CFBundleExecutable; defaults to DefaultMacExecutable
	Version               string // CFBundleShortVersionString; defaults to DefaultMacVersion
	BuildVersion          string // CFBundleVersion; defaults to Version
	MinSystemVersion      string // LSMinimumSystemVersion; defaults to DefaultMacMinOSVersion
	IconFile              string // CFBundleIconFile (stem without .icns); defaults to DefaultMacIconFile if icon provided
	LSUIElement           *bool  // menu-bar agent app (no Dock icon); nil defaults to false
	HighResolutionCapable *bool  // NSHighResolutionCapable; nil defaults to true
	Copyright             string // optional NSHumanReadableCopyright
}

// BoolPtr returns a pointer to v for optional boolean plist fields.
func BoolPtr(v bool) *bool { return &v }

// ICNSChunkInfo describes a parsed chunk inside an Apple .icns container.
type ICNSChunkInfo struct {
	Type   string
	Length uint32
	Width  int
	Height int
}

// AppBundleOptions configures pure-Go macOS .app bundle assembly.
type AppBundleOptions struct {
	DestDir        string            // parent directory receiving <AppDirName> (e.g. ~/Applications)
	AppDirName     string            // optional; defaults to "<BundleName>.app"
	Spec           BundleSpec        // Info.plist metadata
	MainBinary     string            // source executable copied to Contents/MacOS/<Executable>
	HelperBinaries map[string]string // optional extra binaries in Contents/MacOS/<name> (e.g. "a4sx", "a4sx-ipc-proxy")
	IconPNG        []byte            // optional single square PNG auto-scaled into ic07/ic08/ic09/ic10 .icns
	IconPNGs       [][]byte          // optional pre-sized PNGs (128/256/512/1024) packaged directly into .icns
	IconICNS       []byte            // optional prebuilt .icns bytes (validated before writing)
	CLISymlinkPath string            // optional symlink path (e.g. ~/.local/bin/a4sx) pointing to Contents/MacOS/a4sx
	Overwrite      bool              // atomically replace existing bundle via stage-and-swap
	onlyOwn        bool              // with Overwrite: replace only a bundle that a4sx built itself (macBundleAt)
}

// AppBundleResult summarizes the files created by BuildAppBundle.
type AppBundleResult struct {
	BundlePath        string
	InfoPlistPath     string
	PkgInfoPath       string
	MainBinaryPath    string
	HelperBinaryPaths map[string]string
	IconPath          string
	CLISymlinkPath    string
}

func validateReverseDNS(id string) bool {
	if id == "" || len(id) > 128 || hasControlChars(id) {
		return false
	}
	if strings.HasPrefix(id, ".") || strings.HasSuffix(id, ".") || strings.Contains(id, "..") {
		return false
	}
	parts := strings.Split(id, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

func validateSingleName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 128 || hasControlChars(name) {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	return true
}

func validatePlistText(s string) bool {
	return !hasControlChars(s) && !strings.ContainsRune(s, 0)
}

func normalizeBundleSpec(spec BundleSpec) (BundleSpec, error) {
	if spec.BundleName == "" {
		spec.BundleName = DefaultMacBundleName
	}
	if !validatePlistText(spec.BundleName) || strings.ContainsAny(spec.BundleName, `/\`) {
		return BundleSpec{}, fmt.Errorf("%w: bundle_name", ErrInvalidBundleSpec)
	}
	if spec.DisplayName == "" {
		spec.DisplayName = spec.BundleName
	}
	if !validatePlistText(spec.DisplayName) {
		return BundleSpec{}, fmt.Errorf("%w: display_name", ErrInvalidBundleSpec)
	}
	if spec.BundleID == "" {
		spec.BundleID = DefaultMacBundleID
	}
	if !validateReverseDNS(spec.BundleID) {
		return BundleSpec{}, fmt.Errorf("%w: bundle_id", ErrInvalidBundleSpec)
	}
	if spec.Executable == "" {
		spec.Executable = DefaultMacExecutable
	}
	if !validateSingleName(spec.Executable) {
		return BundleSpec{}, fmt.Errorf("%w: executable", ErrInvalidBundleSpec)
	}
	if spec.Version == "" {
		spec.Version = DefaultMacVersion
	}
	if !validatePlistText(spec.Version) {
		return BundleSpec{}, fmt.Errorf("%w: version", ErrInvalidBundleSpec)
	}
	if spec.BuildVersion == "" {
		spec.BuildVersion = spec.Version
	}
	if !validatePlistText(spec.BuildVersion) {
		return BundleSpec{}, fmt.Errorf("%w: build_version", ErrInvalidBundleSpec)
	}
	if spec.MinSystemVersion == "" {
		spec.MinSystemVersion = DefaultMacMinOSVersion
	}
	if !validatePlistText(spec.MinSystemVersion) {
		return BundleSpec{}, fmt.Errorf("%w: min_system_version", ErrInvalidBundleSpec)
	}
	if spec.IconFile != "" {
		stem := strings.TrimSuffix(spec.IconFile, ".icns")
		if !validateSingleName(stem) {
			return BundleSpec{}, fmt.Errorf("%w: icon_file", ErrInvalidBundleSpec)
		}
		spec.IconFile = stem
	}
	if spec.Copyright != "" && !validatePlistText(spec.Copyright) {
		return BundleSpec{}, fmt.Errorf("%w: copyright", ErrInvalidBundleSpec)
	}
	return spec, nil
}

func xmlEscapeString(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func writePlistHeader(b *bytes.Buffer) {
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n")
}

func writePlistKeyString(b *bytes.Buffer, indent, key, val string) error {
	ek, err := xmlEscapeString(key)
	if err != nil {
		return err
	}
	ev, err := xmlEscapeString(val)
	if err != nil {
		return err
	}
	fmt.Fprintf(b, "%s<key>%s</key>\n%s<string>%s</string>\n", indent, ek, indent, ev)
	return nil
}

func writePlistKeyBool(b *bytes.Buffer, indent, key string, val bool) error {
	ek, err := xmlEscapeString(key)
	if err != nil {
		return err
	}
	tag := "<false/>"
	if val {
		tag = "<true/>"
	}
	fmt.Fprintf(b, "%s<key>%s</key>\n%s%s\n", indent, ek, indent, tag)
	return nil
}

// BuildInfoPlistXML generates a deterministic Apple Property List 1.0 XML document for Contents/Info.plist.
func BuildInfoPlistXML(spec BundleSpec) ([]byte, error) {
	s, err := normalizeBundleSpec(spec)
	if err != nil {
		return nil, err
	}

	uiElement := false
	if s.LSUIElement != nil {
		uiElement = *s.LSUIElement
	}
	hiRes := true
	if s.HighResolutionCapable != nil {
		hiRes = *s.HighResolutionCapable
	}

	type kv struct {
		key  string
		kind string // "string" or "bool"
		str  string
		bval bool
	}
	entries := []kv{
		{key: "CFBundleDevelopmentRegion", kind: "string", str: "en"},
		{key: "CFBundleDisplayName", kind: "string", str: s.DisplayName},
		{key: "CFBundleExecutable", kind: "string", str: s.Executable},
		{key: "CFBundleIdentifier", kind: "string", str: s.BundleID},
		{key: "CFBundleInfoDictionaryVersion", kind: "string", str: "6.0"},
		{key: "CFBundleName", kind: "string", str: s.BundleName},
		{key: "CFBundlePackageType", kind: "string", str: "APPL"},
		{key: "CFBundleShortVersionString", kind: "string", str: s.Version},
		{key: "CFBundleVersion", kind: "string", str: s.BuildVersion},
		{key: "LSMinimumSystemVersion", kind: "string", str: s.MinSystemVersion},
		{key: "LSUIElement", kind: "bool", bval: uiElement},
		{key: "NSHighResolutionCapable", kind: "bool", bval: hiRes},
		{key: "NSPrincipalClass", kind: "string", str: "NSApplication"},
	}
	if s.IconFile != "" {
		entries = append(entries, kv{key: "CFBundleIconFile", kind: "string", str: s.IconFile})
	}
	if s.Copyright != "" {
		entries = append(entries, kv{key: "NSHumanReadableCopyright", kind: "string", str: s.Copyright})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].key < entries[j].key })

	var buf bytes.Buffer
	writePlistHeader(&buf)
	buf.WriteString("<dict>\n")
	for _, e := range entries {
		switch e.kind {
		case "string":
			if err := writePlistKeyString(&buf, "\t", e.key, e.str); err != nil {
				return nil, err
			}
		case "bool":
			if err := writePlistKeyBool(&buf, "\t", e.key, e.bval); err != nil {
				return nil, err
			}
		}
	}
	buf.WriteString("</dict>\n</plist>\n")
	return buf.Bytes(), nil
}

// icnsChunkTypeForDim maps standard PNG-in-ICNS square dimensions to their Apple OSType chunk tags.
func icnsChunkTypeForDim(dim int) (string, bool) {
	switch dim {
	case 128:
		return "ic07", true
	case 256:
		return "ic08", true
	case 512:
		return "ic09", true
	case 1024:
		return "ic10", true
	default:
		return "", false
	}
}

func icnsDimForChunkType(tag string) (int, bool) {
	switch tag {
	case "ic07":
		return 128, true
	case "ic08":
		return 256, true
	case "ic09":
		return 512, true
	case "ic10":
		return 1024, true
	default:
		return 0, false
	}
}

// BuildICNSFromPNGs packages one or more square PNG icons (128, 256, 512, or 1024 px) into a
// deterministic, valid Apple .icns file using PNG-in-ICNS chunks (ic07, ic08, ic09, ic10).
func BuildICNSFromPNGs(pngs [][]byte) ([]byte, error) {
	if len(pngs) == 0 {
		return nil, fmt.Errorf("%w: empty_input", ErrInvalidICNS)
	}
	type chunk struct {
		dim  int
		tag  string
		data []byte
	}
	seen := make(map[string]bool, len(pngs))
	chunks := make([]chunk, 0, len(pngs))
	total := uint64(icnsHeaderSize)

	for _, raw := range pngs {
		if len(raw) == 0 {
			return nil, fmt.Errorf("%w: empty_png", ErrInvalidICNS)
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid_png: %v", ErrInvalidICNS, err)
		}
		if cfg.Width != cfg.Height {
			return nil, fmt.Errorf("%w: non_square_%dx%d", ErrInvalidICNS, cfg.Width, cfg.Height)
		}
		tag, ok := icnsChunkTypeForDim(cfg.Width)
		if !ok {
			return nil, fmt.Errorf("%w: unsupported_dim_%d", ErrInvalidICNS, cfg.Width)
		}
		if seen[tag] {
			return nil, fmt.Errorf("%w: duplicate_chunk_%s", ErrInvalidICNS, tag)
		}
		seen[tag] = true
		chunkLen := uint64(icnsHeaderSize) + uint64(len(raw))
		total += chunkLen
		if total > maxICNSBytes {
			return nil, fmt.Errorf("%w: size_limit_exceeded", ErrInvalidICNS)
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		chunks = append(chunks, chunk{dim: cfg.Width, tag: tag, data: cp})
	}

	sort.Slice(chunks, func(i, j int) bool { return chunks[i].dim < chunks[j].dim })

	out := make([]byte, 0, total)
	out = append(out, icnsMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(total))
	for _, c := range chunks {
		out = append(out, c.tag...)
		out = binary.BigEndian.AppendUint32(out, uint32(icnsHeaderSize+len(c.data)))
		out = append(out, c.data...)
	}
	return out, nil
}

// BuildICNSFromPNG decodes a single square PNG image and produces a complete, deterministic .icns
// containing ic07 (128x128), ic08 (256x256), ic09 (512x512), and ic10 (1024x1024) PNG chunks.
func BuildICNSFromPNG(srcPNG []byte) ([]byte, error) {
	if len(srcPNG) == 0 {
		return nil, fmt.Errorf("%w: empty_png", ErrInvalidICNS)
	}
	img, err := png.Decode(bytes.NewReader(srcPNG))
	if err != nil {
		return nil, fmt.Errorf("%w: decode_png: %v", ErrInvalidICNS, err)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 || w != h {
		return nil, fmt.Errorf("%w: non_square_%dx%d", ErrInvalidICNS, w, h)
	}

	rgba := toNRGBA(img)
	dims := []int{128, 256, 512, 1024}
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	scaledPNGs := make([][]byte, 0, len(dims))
	for _, dim := range dims {
		var target *image.NRGBA
		if dim == w {
			target = rgba
		} else {
			target = resizeNRGBABilinear(rgba, dim, dim)
		}
		var buf bytes.Buffer
		if err := enc.Encode(&buf, target); err != nil {
			return nil, fmt.Errorf("%w: encode_png_%d: %v", ErrInvalidICNS, dim, err)
		}
		scaledPNGs = append(scaledPNGs, buf.Bytes())
	}
	return BuildICNSFromPNGs(scaledPNGs)
}

func toNRGBA(src image.Image) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dst.Set(x, y, color.NRGBAModel.Convert(src.At(b.Min.X+x, b.Min.Y+y)))
		}
	}
	return dst
}

// resizeNRGBABilinear performs deterministic pure-Go bilinear resampling of an NRGBA image.
func resizeNRGBABilinear(src *image.NRGBA, dstW, dstH int) *image.NRGBA {
	sb := src.Bounds()
	srcW, srcH := sb.Dx(), sb.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, dstW, dstH))
	if srcW == 0 || srcH == 0 || dstW == 0 || dstH == 0 {
		return dst
	}
	scaleX := float64(srcW) / float64(dstW)
	scaleY := float64(srcH) / float64(dstH)

	for dy := 0; dy < dstH; dy++ {
		sy := (float64(dy)+0.5)*scaleY - 0.5
		if sy < 0 {
			sy = 0
		}
		y0 := int(sy)
		y1 := y0 + 1
		if y0 >= srcH-1 {
			y0 = srcH - 1
			y1 = srcH - 1
		}
		wy := sy - float64(y0)
		if wy < 0 {
			wy = 0
		} else if wy > 1 {
			wy = 1
		}

		for dx := 0; dx < dstW; dx++ {
			sx := (float64(dx)+0.5)*scaleX - 0.5
			if sx < 0 {
				sx = 0
			}
			x0 := int(sx)
			x1 := x0 + 1
			if x0 >= srcW-1 {
				x0 = srcW - 1
				x1 = srcW - 1
			}
			wx := sx - float64(x0)
			if wx < 0 {
				wx = 0
			} else if wx > 1 {
				wx = 1
			}

			o00 := src.PixOffset(x0, y0)
			o10 := src.PixOffset(x1, y0)
			o01 := src.PixOffset(x0, y1)
			o11 := src.PixOffset(x1, y1)

			w00 := (1 - wx) * (1 - wy)
			w10 := wx * (1 - wy)
			w01 := (1 - wx) * wy
			w11 := wx * wy

			do := dst.PixOffset(dx, dy)
			for c := 0; c < 4; c++ {
				v := float64(src.Pix[o00+c])*w00 +
					float64(src.Pix[o10+c])*w10 +
					float64(src.Pix[o01+c])*w01 +
					float64(src.Pix[o11+c])*w11
				if v < 0 {
					v = 0
				} else if v > 255 {
					v = 255
				}
				dst.Pix[do+c] = uint8(v + 0.5)
			}
		}
	}
	return dst
}

// ValidateICNS parses and verifies an Apple .icns container and its embedded PNG chunks.
func ValidateICNS(data []byte) ([]ICNSChunkInfo, error) {
	if len(data) < icnsHeaderSize || len(data) > maxICNSBytes {
		return nil, fmt.Errorf("%w: bad_size_%d", ErrInvalidICNS, len(data))
	}
	if string(data[:4]) != icnsMagic {
		return nil, fmt.Errorf("%w: bad_magic", ErrInvalidICNS)
	}
	declaredLen := binary.BigEndian.Uint32(data[4:8])
	if int(declaredLen) != len(data) {
		return nil, fmt.Errorf("%w: length_mismatch_%d_vs_%d", ErrInvalidICNS, declaredLen, len(data))
	}

	var chunks []ICNSChunkInfo
	off := icnsHeaderSize
	for off < len(data) {
		if off+icnsHeaderSize > len(data) {
			return nil, fmt.Errorf("%w: truncated_chunk_header", ErrInvalidICNS)
		}
		tag := string(data[off : off+4])
		cLen := binary.BigEndian.Uint32(data[off+4 : off+8])
		if cLen < icnsHeaderSize || off+int(cLen) > len(data) {
			return nil, fmt.Errorf("%w: invalid_chunk_len_%s_%d", ErrInvalidICNS, tag, cLen)
		}
		payload := data[off+icnsHeaderSize : off+int(cLen)]
		info := ICNSChunkInfo{Type: tag, Length: cLen}
		if wantDim, isPNGChunk := icnsDimForChunkType(tag); isPNGChunk {
			cfg, err := png.DecodeConfig(bytes.NewReader(payload))
			if err != nil {
				return nil, fmt.Errorf("%w: chunk_%s_invalid_png: %v", ErrInvalidICNS, tag, err)
			}
			if cfg.Width != wantDim || cfg.Height != wantDim {
				return nil, fmt.Errorf("%w: chunk_%s_dim_%dx%d_want_%d", ErrInvalidICNS, tag, cfg.Width, cfg.Height, wantDim)
			}
			info.Width = cfg.Width
			info.Height = cfg.Height
		}
		chunks = append(chunks, info)
		off += int(cLen)
	}
	if len(chunks) == 0 {
		return nil, fmt.Errorf("%w: no_chunks", ErrInvalidICNS)
	}
	return chunks, nil
}

// BuildAppBundle constructs a macOS .app bundle purely in Go with atomic staging, deterministic
// Contents/Info.plist, Contents/PkgInfo, Contents/MacOS executables, optional Contents/Resources/AppIcon.icns,
// and optional CLI symlink (e.g. ~/.local/bin/a4sx -> Contents/MacOS/a4sx).
func BuildAppBundle(opts AppBundleOptions) (*AppBundleResult, error) {
	res, _, err := buildAppBundle(opts, false)
	return res, err
}

// beforeMacBundleSwap is for tests: something arrives at the bundle's place after the checks and right before the swap.
var beforeMacBundleSwap func()

func buildAppBundle(opts AppBundleOptions, keepBackup bool) (*AppBundleResult, string, error) {
	if opts.DestDir == "" {
		return nil, "", fmt.Errorf("%w: dest_dir", ErrInvalidBundleSpec)
	}
	if opts.MainBinary == "" {
		return nil, "", fmt.Errorf("%w: main_binary", ErrInvalidBundleSpec)
	}
	checkPathNotRealForTest("mac apps dir", opts.DestDir)
	checkPathNotRealForTest("mac cli symlink", opts.CLISymlinkPath)
	if err := validateSourceFile(opts.MainBinary); err != nil {
		return nil, "", err
	}

	// Determine icon data and default CFBundleIconFile before generating Info.plist.
	iconSources := 0
	if len(opts.IconPNG) > 0 {
		iconSources++
	}
	if len(opts.IconPNGs) > 0 {
		iconSources++
	}
	if len(opts.IconICNS) > 0 {
		iconSources++
	}
	if iconSources > 1 {
		return nil, "", fmt.Errorf("%w: multiple_icon_sources", ErrInvalidBundleSpec)
	}

	spec := opts.Spec
	if iconSources == 1 && spec.IconFile == "" {
		spec.IconFile = DefaultMacIconFile
	}
	spec, err := normalizeBundleSpec(spec)
	if err != nil {
		return nil, "", err
	}

	var icnsBytes []byte
	switch {
	case len(opts.IconPNG) > 0:
		icnsBytes, err = BuildICNSFromPNG(opts.IconPNG)
		if err != nil {
			return nil, "", err
		}
	case len(opts.IconPNGs) > 0:
		icnsBytes, err = BuildICNSFromPNGs(opts.IconPNGs)
		if err != nil {
			return nil, "", err
		}
	case len(opts.IconICNS) > 0:
		if _, err := ValidateICNS(opts.IconICNS); err != nil {
			return nil, "", err
		}
		icnsBytes = opts.IconICNS
	}

	// Validate helper binaries strictly before touching disk.
	helperNames := make([]string, 0, len(opts.HelperBinaries))
	for name, src := range opts.HelperBinaries {
		if !validateSingleName(name) || name == spec.Executable {
			return nil, "", fmt.Errorf("%w: helper_name_%q", ErrInvalidBundleSpec, name)
		}
		if err := validateSourceFile(src); err != nil {
			return nil, "", err
		}
		helperNames = append(helperNames, name)
	}
	sort.Strings(helperNames)

	appDirName := opts.AppDirName
	if appDirName == "" {
		appDirName = spec.BundleName + ".app"
	}
	if !validateSingleName(appDirName) || !strings.HasSuffix(appDirName, ".app") || appDirName == ".app" {
		return nil, "", fmt.Errorf("%w: app_dir_name", ErrInvalidBundleSpec)
	}

	plistBytes, err := BuildInfoPlistXML(spec)
	if err != nil {
		return nil, "", err
	}

	absDest, err := filepath.Abs(opts.DestDir)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if isReparseOrSymlink(absDest) {
		return nil, "", fmt.Errorf("%w: %s", ErrUnsafePath, absDest)
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return nil, "", err
	}

	finalBundle := filepath.Join(absDest, appDirName)
	if isReparseOrSymlink(finalBundle) {
		return nil, "", fmt.Errorf("%w: %s", ErrUnsafePath, finalBundle)
	}
	if _, statErr := os.Lstat(finalBundle); statErr == nil && !opts.Overwrite {
		return nil, "", fmt.Errorf("%w: destination_exists", ErrUnsafePath)
	}

	// Stage full .app tree in a private sibling temp dir so final rename is atomic.
	stageParent, err := os.MkdirTemp(absDest, ".a4sx-bundle-stage-*")
	if err != nil {
		return nil, "", err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageParent)
		}
	}()

	stageBundle := filepath.Join(stageParent, appDirName)
	contentsDir := filepath.Join(stageBundle, "Contents")
	macOSDir := filepath.Join(contentsDir, "MacOS")
	resourcesDir := filepath.Join(contentsDir, "Resources")

	for _, d := range []string{stageBundle, contentsDir, macOSDir, resourcesDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, "", err
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(d, 0o755); err != nil {
				return nil, "", err
			}
		}
	}

	if err := os.WriteFile(filepath.Join(contentsDir, "Info.plist"), plistBytes, 0o644); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(filepath.Join(contentsDir, "PkgInfo"), []byte("APPL????"), 0o644); err != nil {
		return nil, "", err
	}
	if err := copyBundleExecutable(opts.MainBinary, filepath.Join(macOSDir, spec.Executable)); err != nil {
		return nil, "", err
	}
	for _, name := range helperNames {
		if err := copyBundleExecutable(opts.HelperBinaries[name], filepath.Join(macOSDir, name)); err != nil {
			return nil, "", err
		}
	}
	if len(icnsBytes) > 0 {
		if err := os.WriteFile(filepath.Join(resourcesDir, spec.IconFile+".icns"), icnsBytes, 0o644); err != nil {
			return nil, "", err
		}
	}

	// Swap staged bundle into finalBundle atomically (with rollback on overwrite failure).
	if beforeMacBundleSwap != nil {
		beforeMacBundleSwap()
	}
	keptBackup := ""
	if _, statErr := os.Lstat(finalBundle); statErr == nil {
		backup, err := moveMacBundleAside(finalBundle, opts.onlyOwn)
		if err != nil {
			return nil, "", err
		}
		if err := os.Rename(stageBundle, finalBundle); err != nil {
			_ = os.Rename(backup, finalBundle)
			return nil, "", err
		}
		if keepBackup {
			keptBackup = backup
		} else {
			_ = os.RemoveAll(backup)
		}
		// Earlier versions kept their backup here. Anything else with that name isn't ours.
		if kind, err := macBundleAt(finalBundle + ".prev"); err == nil && kind == macBundleOwn {
			_ = os.RemoveAll(finalBundle + ".prev")
		}
	} else {
		if err := os.Rename(stageBundle, finalBundle); err != nil {
			return nil, "", err
		}
	}
	_ = os.RemoveAll(stageParent)
	cleanupStage = false

	res := &AppBundleResult{
		BundlePath:        finalBundle,
		InfoPlistPath:     filepath.Join(finalBundle, "Contents", "Info.plist"),
		PkgInfoPath:       filepath.Join(finalBundle, "Contents", "PkgInfo"),
		MainBinaryPath:    filepath.Join(finalBundle, "Contents", "MacOS", spec.Executable),
		HelperBinaryPaths: make(map[string]string, len(helperNames)),
	}
	for _, name := range helperNames {
		res.HelperBinaryPaths[name] = filepath.Join(finalBundle, "Contents", "MacOS", name)
	}
	if len(icnsBytes) > 0 {
		res.IconPath = filepath.Join(finalBundle, "Contents", "Resources", spec.IconFile+".icns")
	}

	if opts.CLISymlinkPath != "" {
		cliTarget, ok := res.HelperBinaryPaths["a4sx"]
		if !ok {
			if spec.Executable == "a4sx" {
				cliTarget = res.MainBinaryPath
			} else {
				if keptBackup != "" {
					_ = os.RemoveAll(keptBackup)
				}
				return nil, "", fmt.Errorf("%w: cli_symlink_requires_a4sx_binary", ErrInvalidBundleSpec)
			}
		}
		absLink, err := filepath.Abs(opts.CLISymlinkPath)
		if err != nil {
			if keptBackup != "" {
				_ = os.RemoveAll(keptBackup)
			}
			return nil, "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
		}
		if err := atomicReplaceSymlink(cliTarget, absLink); err != nil {
			if keptBackup != "" {
				_ = os.RemoveAll(keptBackup)
			}
			return nil, "", err
		}
		res.CLISymlinkPath = absLink
	}

	return res, keptBackup, nil
}

// moveMacBundleAside renames a bundle to a new name next to it, so that nothing that was there before is in the way or
// gets deleted. With onlyOwn it looks once more at what it moved: if that isn't a4sx's own bundle, because somebody put
// the desktop app there in the meantime, it goes back.
func moveMacBundleAside(bundlePath string, onlyOwn bool) (string, error) {
	aside, err := os.MkdirTemp(filepath.Dir(bundlePath), ".a4sx-bundle-old-*")
	if err != nil {
		return "", err
	}
	if err := os.Remove(aside); err != nil { // only its name is needed
		return "", err
	}
	if err := os.Rename(bundlePath, aside); err != nil {
		return "", err
	}
	if !onlyOwn {
		return aside, nil
	}
	if kind, err := macBundleAt(aside); err != nil || kind != macBundleOwn {
		if err := os.Rename(aside, bundlePath); err != nil {
			return "", fmt.Errorf("%w: %s is now %s: %v", ErrUnsafePath, bundlePath, aside, err)
		}
		return "", &MacBundleNotOursError{BundlePath: bundlePath}
	}
	return aside, nil
}

func copyBundleExecutable(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dstPath, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func atomicReplaceSymlink(target, linkPath string) error {
	linkDir := filepath.Dir(linkPath)
	if isReparseOrSymlink(linkDir) {
		return fmt.Errorf("%w: %s", ErrUnsafePath, linkDir)
	}
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		return err
	}
	// If destination exists and is NOT a symlink, refuse to clobber a real binary or dir.
	if fi, err := os.Lstat(linkPath); err == nil {
		if fi.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("%w: existing_non_symlink_%s", ErrUnsafePath, linkPath)
		}
	}
	tmpLink := linkPath + ".a4sx-tmp"
	_ = os.Remove(tmpLink)
	if err := os.Symlink(target, tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return err
	}
	return nil
}
