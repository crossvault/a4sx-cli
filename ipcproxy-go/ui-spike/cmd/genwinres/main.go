// Command genwinres generates a reproducible Windows PE/COFF resource object (.syso)
// containing a multi-size application icon (RT_ICON + RT_GROUP_ICON), VS_VERSION_INFO
// metadata (RT_VERSION), and a PerMonitorV2 DPI-aware XML manifest (RT_MANIFEST) using
// only the Go standard library (zero external windres/rsrc binaries required).
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      uint32 = 3
	rtGroupIcon uint32 = 14
	rtVersion   uint32 = 16
	rtManifest  uint32 = 24

	langENUS uint32 = 0x0409

	// COFF machine types.
	machineI386  uint16 = 0x014C
	machineAMD64 uint16 = 0x8664
	machineARM64 uint16 = 0xAA64

	// COFF relative-virtual-address relocation types for .rsrc data entries.
	relocI386Dir32NB   uint16 = 0x0007
	relocAMD64Addr32NB uint16 = 0x0003
	relocARM64Addr32NB uint16 = 0x0002

	// Section characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ.
	rsrcSectionFlags uint32 = 0x40000040
)

type config struct {
	Arch             string
	OutPath          string
	IconPath         string
	ICOOutPath       string
	FileVersion      string
	ProductVersion   string
	CompanyName      string
	ProductName      string
	FileDescription  string
	InternalName     string
	OriginalFilename string
	LegalCopyright   string
	AssemblyName     string
	IconGroupID      uint32
}

func defaultConfig() config {
	return config{
		Arch:             "amd64",
		OutPath:          "rsrc_windows_amd64.syso",
		IconPath:         "icon.png",
		FileVersion:      "0.850.0.0",
		ProductVersion:   "0.850.0",
		CompanyName:      "crossVault GmbH",
		ProductName:      "a4sx Mesh",
		FileDescription:  TextAppFileDescription,
		InternalName:     "a4sx-mesh",
		OriginalFilename: "a4sx-mesh.exe",
		LegalCopyright:   TextCopyrightCCrossVaultGmbH,
		AssemblyName:     "de.crossvault.a4sx.mesh",
		IconGroupID:      3, // matches Wails v3 IDI_ICON=3 and serves as lowest RT_GROUP_ICON ID for Explorer
	}
}

func main() {
	cfg := defaultConfig()
	var iconID uint
	flag.StringVar(&cfg.Arch, "arch", cfg.Arch, "target Windows GOARCH (amd64, arm64, 386)")
	flag.StringVar(&cfg.OutPath, "out", cfg.OutPath, "output .syso path")
	flag.StringVar(&cfg.IconPath, "icon", cfg.IconPath, "source PNG icon path")
	flag.StringVar(&cfg.ICOOutPath, "ico-out", "", "optional standalone .ico output path")
	flag.StringVar(&cfg.FileVersion, "version", cfg.FileVersion, "4-part file version (major.minor.patch.build)")
	flag.StringVar(&cfg.ProductVersion, "product-version", cfg.ProductVersion, "display product version")
	flag.StringVar(&cfg.CompanyName, "company", cfg.CompanyName, "CompanyName string")
	flag.StringVar(&cfg.ProductName, "product", cfg.ProductName, "ProductName string")
	flag.StringVar(&cfg.FileDescription, "description", cfg.FileDescription, "FileDescription string")
	flag.StringVar(&cfg.InternalName, "internal-name", cfg.InternalName, "InternalName string")
	flag.StringVar(&cfg.OriginalFilename, "original-filename", cfg.OriginalFilename, "OriginalFilename string")
	flag.StringVar(&cfg.LegalCopyright, "copyright", cfg.LegalCopyright, "LegalCopyright string")
	flag.StringVar(&cfg.AssemblyName, "assembly-name", cfg.AssemblyName, "manifest assemblyIdentity name")
	flag.UintVar(&iconID, "icon-id", uint(cfg.IconGroupID), "RT_GROUP_ICON resource ID")
	flag.Parse()
	cfg.IconGroupID = uint32(iconID)

	syso, ico, err := generate(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "genwinres: %v\n", err)
		os.Exit(1)
	}
	if err := writeAtomic(cfg.OutPath, syso); err != nil {
		fmt.Fprintf(os.Stderr, "genwinres: write %s: %v\n", cfg.OutPath, err)
		os.Exit(1)
	}
	if cfg.ICOOutPath != "" {
		if err := writeAtomic(cfg.ICOOutPath, ico); err != nil {
			fmt.Fprintf(os.Stderr, "genwinres: write %s: %v\n", cfg.ICOOutPath, err)
			os.Exit(1)
		}
	}
}

func writeAtomic(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

func generate(cfg config) (syso []byte, ico []byte, err error) {
	machine, relocType, err := archSpec(cfg.Arch)
	if err != nil {
		return nil, nil, err
	}
	ver, err := parseVersion4(cfg.FileVersion)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid -version %q: %w", cfg.FileVersion, err)
	}
	if cfg.ProductVersion == "" {
		cfg.ProductVersion = fmt.Sprintf("%d.%d.%d", ver[0], ver[1], ver[2])
	}
	pngBytes, err := os.ReadFile(cfg.IconPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read icon %s: %w", cfg.IconPath, err)
	}
	srcImg, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("decode icon PNG %s: %w", cfg.IconPath, err)
	}

	frames, err := buildIconFrames(srcImg, []int{16, 32, 48, 256})
	if err != nil {
		return nil, nil, fmt.Errorf("build icon frames: %w", err)
	}
	ico = encodeICOFile(frames)

	var items []resourceItem
	for i, f := range frames {
		items = append(items, resourceItem{
			Type: rtIcon,
			ID:   uint32(i + 1),
			Lang: langENUS,
			Data: f.data,
		})
	}
	items = append(items,
		resourceItem{
			Type: rtGroupIcon,
			ID:   cfg.IconGroupID,
			Lang: langENUS,
			Data: encodeGroupIconResource(frames),
		},
		resourceItem{
			Type: rtVersion,
			ID:   1,
			Lang: langENUS,
			Data: buildVersionInfo(ver, cfg),
		},
		resourceItem{
			Type: rtManifest,
			ID:   1,
			Lang: langENUS,
			Data: buildManifestXML(ver, cfg),
		},
	)

	rsrcData, relocOffsets := buildRsrcSection(items)
	syso = buildCOFFObject(machine, relocType, rsrcData, relocOffsets)
	return syso, ico, nil
}

func archSpec(arch string) (machine uint16, relocType uint16, err error) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64", "x86_64", "x64":
		return machineAMD64, relocAMD64Addr32NB, nil
	case "arm64", "aarch64":
		return machineARM64, relocARM64Addr32NB, nil
	case "386", "x86":
		return machineI386, relocI386Dir32NB, nil
	default:
		return 0, 0, fmt.Errorf("unsupported arch %q (want amd64, arm64, or 386)", arch)
	}
}

func parseVersion4(s string) ([4]uint16, error) {
	var out [4]uint16
	// Strip optional leading 'v' and any semver suffix (-rc1, +meta).
	clean := strings.TrimPrefix(strings.TrimSpace(s), "v")
	if idx := strings.IndexAny(clean, "-+"); idx >= 0 {
		clean = clean[:idx]
	}
	parts := strings.Split(clean, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return out, errors.New("expected 1..4 dot-separated uint16 components")
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return out, err
		}
		out[i] = uint16(n)
	}
	return out, nil
}

// --- Icon rendering & ICO/RT_ICON encoding ---

type iconFrame struct {
	size int
	data []byte
}

// renderLogoMark mirrors ui-spike/icon.go: turns the white background transparent,
// crops tightly to the mark, and supersamples cleanly to n x n.
func renderLogoMark(src image.Image, n int) *image.NRGBA {
	b := src.Bounds()
	ink := func(c color.Color) float64 {
		r, g, bl, a := c.RGBA()
		if a == 0 {
			return 0
		}
		lum := (float64(r) + float64(g) + float64(bl)) / 3 / 65535
		return math.Max(0, math.Min(1, (1-lum)*1.6)) * float64(a) / 65535
	}
	x0, y0, x1, y1 := b.Max.X, b.Max.Y, b.Min.X, b.Min.Y
	var sr, sg, sb, cnt float64
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := src.At(x, y)
			if ink(c) > 0.3 {
				x0, y0, x1, y1 = min(x0, x), min(y0, y), max(x1, x), max(y1, y)
				r, g, bl, _ := c.RGBA()
				sr, sg, sb, cnt = sr+float64(r>>8), sg+float64(g>>8), sb+float64(bl>>8), cnt+1
			}
		}
	}
	if cnt == 0 {
		x0, y0, x1, y1 = b.Min.X, b.Min.Y, b.Max.X-1, b.Max.Y-1
		sr, sg, sb, cnt = 35, 90, 210, 1
	}
	inkRGB := color.NRGBA{uint8(sr / cnt), uint8(sg / cnt), uint8(sb / cnt), 255}
	side := float64(max(x1-x0, y1-y0)) * 1.12
	cx, cy := float64(x0+x1)/2, float64(y0+y1)/2
	out := image.NewNRGBA(image.Rect(0, 0, n, n))
	const ss = 4
	for oy := 0; oy < n; oy++ {
		for ox := 0; ox < n; ox++ {
			acc := 0.0
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := int(cx - side/2 + (float64(ox)+(float64(sx)+0.5)/ss)*side/float64(n))
					py := int(cy - side/2 + (float64(oy)+(float64(sy)+0.5)/ss)*side/float64(n))
					if px >= b.Min.X && px < b.Max.X && py >= b.Min.Y && py < b.Max.Y {
						acc += ink(src.At(px, py))
					}
				}
			}
			c := inkRGB
			c.A = uint8(math.Round(255 * acc / (ss * ss)))
			out.SetNRGBA(ox, oy, c)
		}
	}
	return out
}

func buildIconFrames(src image.Image, sizes []int) ([]iconFrame, error) {
	frames := make([]iconFrame, 0, len(sizes))
	for _, s := range sizes {
		img := renderLogoMark(src, s)
		if s >= 256 {
			var buf bytes.Buffer
			if err := png.Encode(&buf, img); err != nil {
				return nil, err
			}
			frames = append(frames, iconFrame{size: s, data: buf.Bytes()})
		} else {
			frames = append(frames, iconFrame{size: s, data: encodeDIBIcon(img)})
		}
	}
	return frames, nil
}

// encodeDIBIcon encodes an NRGBA image as a standard 32-bit BGRA ICO DIB (BITMAPINFOHEADER +
// bottom-up BGRA XOR bitmap + bottom-up 1-bpp AND mask) for universal Win32 icon compatibility.
func encodeDIBIcon(img *image.NRGBA) []byte {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()
	xorSize := w * h * 4
	andStride := ((w + 31) / 32) * 4
	andSize := andStride * h

	var buf bytes.Buffer
	buf.Grow(40 + xorSize + andSize)
	// BITMAPINFOHEADER (40 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(40)) // biSize
	_ = binary.Write(&buf, binary.LittleEndian, int32(w))   // biWidth
	_ = binary.Write(&buf, binary.LittleEndian, int32(h*2)) // biHeight (XOR + AND)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))  // biPlanes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32)) // biBitCount
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))  // biCompression = BI_RGB
	_ = binary.Write(&buf, binary.LittleEndian, uint32(xorSize+andSize))
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))  // biXPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))  // biYPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // biClrUsed
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // biClrImportant

	// XOR bitmap: bottom-up BGRA
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			buf.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	// AND mask: bottom-up 1-bpp (1 = transparent where alpha == 0)
	row := make([]byte, andStride)
	for y := h - 1; y >= 0; y-- {
		clear(row)
		for x := 0; x < w; x++ {
			if img.NRGBAAt(x, y).A == 0 {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		buf.Write(row)
	}
	return buf.Bytes()
}

func iconDimByte(size int) uint8 {
	if size >= 256 {
		return 0
	}
	return uint8(size)
}

// encodeGroupIconResource builds the RT_GROUP_ICON payload (GRPICONDIR + 14-byte GRPICONDIRENTRYs).
func encodeGroupIconResource(frames []iconFrame) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // idReserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // idType = ICO
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(frames)))
	for i, f := range frames {
		dim := iconDimByte(f.size)
		_ = binary.Write(&buf, binary.LittleEndian, dim)        // bWidth
		_ = binary.Write(&buf, binary.LittleEndian, dim)        // bHeight
		_ = binary.Write(&buf, binary.LittleEndian, uint8(0))   // bColorCount
		_ = binary.Write(&buf, binary.LittleEndian, uint8(0))   // bReserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))  // wPlanes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32)) // wBitCount
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(f.data)))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1)) // nID -> RT_ICON
	}
	return buf.Bytes()
}

// encodeICOFile builds a standard standalone .ico file (ICONDIR + 16-byte ICONDIRENTRYs + payloads).
func encodeICOFile(frames []iconFrame) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(frames)))
	offset := uint32(6 + 16*len(frames))
	for _, f := range frames {
		dim := iconDimByte(f.size)
		_ = binary.Write(&buf, binary.LittleEndian, dim)
		_ = binary.Write(&buf, binary.LittleEndian, dim)
		_ = binary.Write(&buf, binary.LittleEndian, uint8(0))
		_ = binary.Write(&buf, binary.LittleEndian, uint8(0))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(f.data)))
		_ = binary.Write(&buf, binary.LittleEndian, offset)
		offset += uint32(len(f.data))
	}
	for _, f := range frames {
		buf.Write(f.data)
	}
	return buf.Bytes()
}

// --- VS_VERSION_INFO (RT_VERSION) ---

func utf16NullBytes(s string) ([]byte, uint16) {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	b := make([]byte, len(u)*2)
	for i, w := range u {
		binary.LittleEndian.PutUint16(b[i*2:], w)
	}
	return b, uint16(len(u))
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func encodeVersionBlock(key string, wType uint16, value []byte, valueLen uint16, children ...[]byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // placeholder wLength
	_ = binary.Write(&buf, binary.LittleEndian, valueLen)
	_ = binary.Write(&buf, binary.LittleEndian, wType)
	keyBytes, _ := utf16NullBytes(key)
	buf.Write(keyBytes)
	if len(value) > 0 || len(children) > 0 {
		pad4(&buf)
	}
	if len(value) > 0 {
		buf.Write(value)
	}
	for _, ch := range children {
		pad4(&buf)
		buf.Write(ch)
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(out)))
	return out
}

func buildVersionInfo(ver [4]uint16, cfg config) []byte {
	// VS_FIXEDFILEINFO (52 bytes)
	var fixed bytes.Buffer
	verMS := (uint32(ver[0]) << 16) | uint32(ver[1])
	verLS := (uint32(ver[2]) << 16) | uint32(ver[3])
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0xFEEF04BD)) // dwSignature
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00010000)) // dwStrucVersion
	_ = binary.Write(&fixed, binary.LittleEndian, verMS)              // dwFileVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, verLS)              // dwFileVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, verMS)              // dwProductVersionMS
	_ = binary.Write(&fixed, binary.LittleEndian, verLS)              // dwProductVersionLS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x0000003F)) // dwFileFlagsMask
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileFlags
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00040004)) // dwFileOS = VOS_NT_WINDOWS32
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00000001)) // dwFileType = VFT_APP
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileSubtype
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateMS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0))          // dwFileDateLS

	fileVerStr := fmt.Sprintf("%d.%d.%d.%d", ver[0], ver[1], ver[2], ver[3])
	kvPairs := [][2]string{
		{"CompanyName", cfg.CompanyName},
		{"FileDescription", cfg.FileDescription},
		{"FileVersion", fileVerStr},
		{"InternalName", cfg.InternalName},
		{"LegalCopyright", cfg.LegalCopyright},
		{"OriginalFilename", cfg.OriginalFilename},
		{"ProductName", cfg.ProductName},
		{"ProductVersion", cfg.ProductVersion},
	}
	var stringBlocks [][]byte
	for _, kv := range kvPairs {
		valBytes, valWords := utf16NullBytes(kv[1])
		stringBlocks = append(stringBlocks, encodeVersionBlock(kv[0], 1, valBytes, valWords))
	}
	stringTable := encodeVersionBlock("040904B0", 1, nil, 0, stringBlocks...)
	stringFileInfo := encodeVersionBlock("StringFileInfo", 1, nil, 0, stringTable)

	var trans bytes.Buffer
	_ = binary.Write(&trans, binary.LittleEndian, uint16(langENUS)) // US English
	_ = binary.Write(&trans, binary.LittleEndian, uint16(0x04B0))   // Unicode (CP 1200)
	varBlock := encodeVersionBlock("Translation", 0, trans.Bytes(), uint16(trans.Len()))
	varFileInfo := encodeVersionBlock("VarFileInfo", 1, nil, 0, varBlock)

	return encodeVersionBlock("VS_VERSION_INFO", 0, fixed.Bytes(), uint16(fixed.Len()), stringFileInfo, varFileInfo)
}

// --- Application Manifest (RT_MANIFEST) ---

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

func buildManifestXML(ver [4]uint16, cfg config) []byte {
	vStr := fmt.Sprintf("%d.%d.%d.%d", ver[0], ver[1], ver[2], ver[3])
	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="%s" processorArchitecture="*" name="%s" type="win32"/>
  <description>%s</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
      <supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
      <supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
`, vStr, xmlEscape(cfg.AssemblyName), xmlEscape(cfg.FileDescription))
	return []byte(xml)
}

// --- PE/COFF .rsrc section & .syso writer ---

type resourceItem struct {
	Type uint32
	ID   uint32
	Lang uint32
	Data []byte
}

func alignUp(n, align uint32) uint32 {
	if rem := n % align; rem != 0 {
		return n + (align - rem)
	}
	return n
}

func writeResourceDirHeader(buf *bytes.Buffer, idEntries int) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // Characteristics
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // TimeDateStamp (0 for reproducible builds)
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MajorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MinorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
	_ = binary.Write(buf, binary.LittleEndian, uint16(idEntries))
}

// buildRsrcSection constructs the 3-level PE resource directory (Type -> ID -> Lang),
// IMAGE_RESOURCE_DATA_ENTRY table, and 4-byte-aligned payloads, returning the raw .rsrc
// bytes and the section-relative offsets of each data entry's OffsetToData field.
func buildRsrcSection(in []resourceItem) ([]byte, []uint32) {
	items := append([]resourceItem(nil), in...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].Type != items[j].Type {
			return items[i].Type < items[j].Type
		}
		if items[i].ID != items[j].ID {
			return items[i].ID < items[j].ID
		}
		return items[i].Lang < items[j].Lang
	})

	type idNode struct {
		id     uint32
		leaves []resourceItem
	}
	type typeNode struct {
		typ uint32
		ids []idNode
	}

	var tree []typeNode
	for _, it := range items {
		if len(tree) == 0 || tree[len(tree)-1].typ != it.Type {
			tree = append(tree, typeNode{typ: it.Type})
		}
		tn := &tree[len(tree)-1]
		if len(tn.ids) == 0 || tn.ids[len(tn.ids)-1].id != it.ID {
			tn.ids = append(tn.ids, idNode{id: it.ID})
		}
		inNode := &tn.ids[len(tn.ids)-1]
		inNode.leaves = append(inNode.leaves, it)
	}

	// Compute deterministic offsets for all directories, data entries, and payloads.
	const (
		dirHdrSize   = 16
		dirEntrySize = 8
		dataEntSize  = 16
		highBit      = uint32(0x80000000)
	)

	off := uint32(dirHdrSize + len(tree)*dirEntrySize)
	typeDirOff := make([]uint32, len(tree))
	for i, tn := range tree {
		typeDirOff[i] = off
		off += uint32(dirHdrSize + len(tn.ids)*dirEntrySize)
	}
	idDirOff := make([][]uint32, len(tree))
	leafCount := 0
	for i, tn := range tree {
		idDirOff[i] = make([]uint32, len(tn.ids))
		for j, idn := range tn.ids {
			idDirOff[i][j] = off
			off += uint32(dirHdrSize + len(idn.leaves)*dirEntrySize)
			leafCount += len(idn.leaves)
		}
	}
	dataEntriesOff := off
	off += uint32(leafCount * dataEntSize)
	off = alignUp(off, 4)

	payloadOff := make([]uint32, 0, leafCount)
	var flatLeaves []resourceItem
	for _, tn := range tree {
		for _, idn := range tn.ids {
			for _, lf := range idn.leaves {
				payloadOff = append(payloadOff, off)
				flatLeaves = append(flatLeaves, lf)
				off = alignUp(off+uint32(len(lf.Data)), 4)
			}
		}
	}

	var buf bytes.Buffer
	buf.Grow(int(off))

	// Level 1: Root (Type) directory
	writeResourceDirHeader(&buf, len(tree))
	for i, tn := range tree {
		_ = binary.Write(&buf, binary.LittleEndian, tn.typ)
		_ = binary.Write(&buf, binary.LittleEndian, highBit|typeDirOff[i])
	}

	// Level 2: Name/ID directories
	for i, tn := range tree {
		writeResourceDirHeader(&buf, len(tn.ids))
		for j, idn := range tn.ids {
			_ = binary.Write(&buf, binary.LittleEndian, idn.id)
			_ = binary.Write(&buf, binary.LittleEndian, highBit|idDirOff[i][j])
		}
	}

	// Level 3: Language directories
	leafIdx := 0
	for _, tn := range tree {
		for _, idn := range tn.ids {
			writeResourceDirHeader(&buf, len(idn.leaves))
			for _, lf := range idn.leaves {
				_ = binary.Write(&buf, binary.LittleEndian, lf.Lang)
				_ = binary.Write(&buf, binary.LittleEndian, dataEntriesOff+uint32(leafIdx*dataEntSize))
				leafIdx++
			}
		}
	}

	// IMAGE_RESOURCE_DATA_ENTRY table + relocation offsets
	relocOffsets := make([]uint32, len(flatLeaves))
	for i, lf := range flatLeaves {
		relocOffsets[i] = uint32(buf.Len())
		_ = binary.Write(&buf, binary.LittleEndian, payloadOff[i])        // OffsetToData (relocated by linker)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(lf.Data))) // Size
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))            // CodePage
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0))            // Reserved
	}
	pad4(&buf)

	// Payloads
	for _, lf := range flatLeaves {
		buf.Write(lf.Data)
		pad4(&buf)
	}
	return buf.Bytes(), relocOffsets
}

// buildCOFFObject wraps a .rsrc section and its ADDR32NB relocations in a valid COFF .syso file.
func buildCOFFObject(machine, relocType uint16, rsrcData []byte, relocOffsets []uint32) []byte {
	const (
		coffHdrSize = 20
		secHdrSize  = 40
		relocSize   = 10
		symSize     = 18
	)
	rawOff := uint32(coffHdrSize + secHdrSize)
	relocOff := rawOff + uint32(len(rsrcData))
	symOff := relocOff + uint32(len(relocOffsets)*relocSize)

	var buf bytes.Buffer
	buf.Grow(int(symOff) + symSize + 4)

	// COFF File Header (20 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, machine)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // NumberOfSections
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // TimeDateStamp (reproducible)
	_ = binary.Write(&buf, binary.LittleEndian, symOff)    // PointerToSymbolTable
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1)) // NumberOfSymbols
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // SizeOfOptionalHeader
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // Characteristics

	// Section Header ".rsrc" (40 bytes)
	var name [8]byte
	copy(name[:], ".rsrc")
	buf.Write(name[:])
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                 // VirtualSize
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                 // VirtualAddress
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(rsrcData)))     // SizeOfRawData
	_ = binary.Write(&buf, binary.LittleEndian, rawOff)                    // PointerToRawData
	_ = binary.Write(&buf, binary.LittleEndian, relocOff)                  // PointerToRelocations
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                 // PointerToLinenumbers
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(relocOffsets))) // NumberOfRelocations
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))                 // NumberOfLinenumbers
	_ = binary.Write(&buf, binary.LittleEndian, rsrcSectionFlags)          // Characteristics

	// Raw .rsrc section bytes
	buf.Write(rsrcData)

	// COFF Relocations (each leaf's OffsetToData -> RVA relative to .rsrc symbol #0)
	for _, va := range relocOffsets {
		_ = binary.Write(&buf, binary.LittleEndian, va)        // VirtualAddress
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // SymbolTableIndex (.rsrc)
		_ = binary.Write(&buf, binary.LittleEndian, relocType) // Type
	}

	// COFF Symbol Table: 1 static section symbol for ".rsrc"
	buf.Write(name[:])
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&buf, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // Type
	_ = binary.Write(&buf, binary.LittleEndian, uint8(3))  // StorageClass = IMAGE_SYM_CLASS_STATIC
	_ = binary.Write(&buf, binary.LittleEndian, uint8(0))  // NumberOfAuxSymbols

	// Empty COFF String Table (4-byte length = 4)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(4))

	return buf.Bytes()
}
