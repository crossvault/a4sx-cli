package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateCLIReproducibleAndValidCOFF(t *testing.T) {
	for _, bin := range []struct {
		name, desc, orig string
	}{
		{"a4sx", "a4sx CLI", "a4sx.exe"},
		{"a4sx-ipc-proxy", "a4sx IPC Proxy", "a4sx-ipc-proxy.exe"},
	} {
		t.Run(bin.name, func(t *testing.T) {
			cfg := defaultConfig()
			cfg.FileVersion = "0.59.194"
			cfg.ProductVersion = "0.59.194"
			cfg.FileDescription = bin.desc
			cfg.InternalName = bin.name
			cfg.OriginalFilename = bin.orig
			cfg.AssemblyName = "de.crossvault." + bin.name

			syso1, ico1, err := generate(cfg)
			if err != nil {
				t.Fatalf("generate(1): %v", err)
			}
			syso2, ico2, err := generate(cfg)
			if err != nil {
				t.Fatalf("generate(2): %v", err)
			}
			if !bytes.Equal(syso1, syso2) {
				t.Fatalf("generated .syso is not bit-for-bit reproducible")
			}
			if ico1 != nil || ico2 != nil {
				t.Fatalf("expected nil ico when -icon is unset")
			}

			if len(syso1) < 60 {
				t.Fatalf("syso too short: %d bytes", len(syso1))
			}
			machine := binary.LittleEndian.Uint16(syso1[0:2])
			numSec := binary.LittleEndian.Uint16(syso1[2:4])
			ts := binary.LittleEndian.Uint32(syso1[4:8])
			numSyms := binary.LittleEndian.Uint32(syso1[12:16])
			if machine != machineAMD64 || numSec != 1 || ts != 0 || numSyms != 1 {
				t.Fatalf("unexpected COFF header: machine=0x%x sec=%d ts=%d syms=%d", machine, numSec, ts, numSyms)
			}
			secName := string(bytes.TrimRight(syso1[20:28], "\x00"))
			numRelocs := binary.LittleEndian.Uint16(syso1[52:54])
			// 1 RT_VERSION + 1 RT_MANIFEST = 2 leaves
			if secName != ".rsrc" || numRelocs != 2 {
				t.Fatalf("unexpected section header: name=%q relocs=%d", secName, numRelocs)
			}

			// Verify embedded UTF-16LE VersionInfo strings inside the .syso payload.
			for _, want := range []string{
				"VS_VERSION_INFO",
				"crossVault GmbH",
				"Copyright (c) crossVault GmbH",
				"a4sx",
				bin.desc,
				bin.name,
				bin.orig,
				"0.59.194.0",
				"0.59.194",
			} {
				wantBytes, _ := utf16NullBytes(want)
				if !bytes.Contains(syso1, wantBytes) {
					t.Fatalf(".syso missing UTF-16LE string %q", want)
				}
			}

			// Verify VS_FIXEDFILEINFO signature 0xFEEF04BD is present.
			if !bytes.Contains(syso1, []byte{0xBD, 0x04, 0xEF, 0xFE}) {
				t.Fatalf(".syso missing VS_FIXEDFILEINFO signature")
			}
		})
	}
}

func TestGenerateAllArchitectures(t *testing.T) {
	for _, tc := range []struct {
		arch    string
		machine uint16
	}{
		{"amd64", machineAMD64},
		{"arm64", machineARM64},
		{"386", machineI386},
	} {
		cfg := defaultConfig()
		cfg.Arch = tc.arch
		b, _, err := generate(cfg)
		if err != nil {
			t.Fatalf("generate(%s): %v", tc.arch, err)
		}
		if got := binary.LittleEndian.Uint16(b[0:2]); got != tc.machine {
			t.Fatalf("arch %s: machine=0x%x, want 0x%x", tc.arch, got, tc.machine)
		}
	}
}

func TestGenerateWithOptionalIcon(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	for y := 4; y < 28; y++ {
		for x := 4; x < 28; x++ {
			img.SetNRGBA(x, y, color.NRGBA{30, 80, 200, 255})
		}
	}
	iconPath := filepath.Join(t.TempDir(), "icon.png")
	f, err := os.Create(iconPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	cfg := defaultConfig()
	cfg.IconPath = iconPath
	cfg.GUI = true
	syso, ico, err := generate(cfg)
	if err != nil {
		t.Fatalf("generate with icon: %v", err)
	}
	// 4 RT_ICON + 1 RT_GROUP_ICON + 1 RT_VERSION + 1 RT_MANIFEST = 7 leaves
	if numRelocs := binary.LittleEndian.Uint16(syso[52:54]); numRelocs != 7 {
		t.Fatalf("relocs = %d, want 7", numRelocs)
	}
	if len(ico) < 6 || binary.LittleEndian.Uint16(ico[0:2]) != 0 || binary.LittleEndian.Uint16(ico[2:4]) != 1 || binary.LittleEndian.Uint16(ico[4:6]) != 4 {
		t.Fatalf("invalid ICO header")
	}
}

func TestManifestValidXML(t *testing.T) {
	for _, gui := range []bool{false, true} {
		cfg := defaultConfig()
		cfg.GUI = gui
		ver, err := parseVersion4("0.59.194")
		if err != nil {
			t.Fatal(err)
		}
		manifest := buildManifestXML(ver, cfg)
		var doc any
		if err := xml.Unmarshal(manifest, &doc); err != nil {
			t.Fatalf("gui=%v: manifest invalid XML: %v", gui, err)
		}
		ms := string(manifest)
		for _, want := range []string{`level="asInvoker"`, "longPathAware", "de.crossvault.a4sx"} {
			if !strings.Contains(ms, want) {
				t.Fatalf("gui=%v: manifest missing %q", gui, want)
			}
		}
		if gui && !strings.Contains(ms, "PerMonitorV2") {
			t.Fatalf("gui=true: manifest missing PerMonitorV2")
		}
		if !gui && strings.Contains(ms, "PerMonitorV2") {
			t.Fatalf("gui=false: CLI manifest should not include PerMonitorV2")
		}
	}
}
