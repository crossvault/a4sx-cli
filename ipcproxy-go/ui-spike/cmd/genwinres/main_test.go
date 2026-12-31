package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateReproducibleAndValidCOFF(t *testing.T) {
	cfg := defaultConfig()
	cfg.IconPath = filepath.Join("..", "..", "icon.png")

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
	if !bytes.Equal(ico1, ico2) {
		t.Fatalf("generated .ico is not bit-for-bit reproducible")
	}

	// Verify COFF header fields for amd64.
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
	// 4 RT_ICON + 1 RT_GROUP_ICON + 1 RT_VERSION + 1 RT_MANIFEST = 7 leaves
	if secName != ".rsrc" || numRelocs != 7 {
		t.Fatalf("unexpected section header: name=%q relocs=%d", secName, numRelocs)
	}

	// Verify arm64 and 386 architectures also generate valid COFF machine/reloc headers.
	for _, tc := range []struct {
		arch    string
		machine uint16
	}{
		{"arm64", machineARM64},
		{"386", machineI386},
	} {
		c2 := cfg
		c2.Arch = tc.arch
		b, _, err := generate(c2)
		if err != nil {
			t.Fatalf("generate(%s): %v", tc.arch, err)
		}
		if got := binary.LittleEndian.Uint16(b[0:2]); got != tc.machine {
			t.Fatalf("arch %s: machine=0x%x, want 0x%x", tc.arch, got, tc.machine)
		}
	}

	// Verify standalone ICO header (4 images: 16, 32, 48, 256).
	if binary.LittleEndian.Uint16(ico1[0:2]) != 0 || binary.LittleEndian.Uint16(ico1[2:4]) != 1 || binary.LittleEndian.Uint16(ico1[4:6]) != 4 {
		t.Fatalf("invalid ICO header: %x", ico1[:6])
	}

	// Verify Level-1 -> Level-2 .rsrc directory binds RT_GROUP_ICON (14) to ID 3 (Wails v3 IDI_ICON).
	rawOff := binary.LittleEndian.Uint32(syso1[40:44])
	rsrc := syso1[rawOff:]
	typeCount := int(binary.LittleEndian.Uint16(rsrc[14:16]))
	foundGroupIconID := uint32(0)
	for i := 0; i < typeCount; i++ {
		eOff := 16 + i*8
		typ := binary.LittleEndian.Uint32(rsrc[eOff : eOff+4])
		sub := binary.LittleEndian.Uint32(rsrc[eOff+4:eOff+8]) & 0x7fffffff
		if typ == rtGroupIcon {
			idCount := int(binary.LittleEndian.Uint16(rsrc[sub+14 : sub+16]))
			if idCount != 1 {
				t.Fatalf("RT_GROUP_ICON id count = %d, want 1", idCount)
			}
			foundGroupIconID = binary.LittleEndian.Uint32(rsrc[sub+16 : sub+20])
		}
	}
	if foundGroupIconID != 3 {
		t.Fatalf("RT_GROUP_ICON resource ID = %d, want 3 (Wails v3 IDI_ICON)", foundGroupIconID)
	}
}

func TestVersionInfoAndManifestContents(t *testing.T) {
	cfg := defaultConfig()
	ver, err := parseVersion4(cfg.FileVersion)
	if err != nil {
		t.Fatalf("parseVersion4: %v", err)
	}

	vi := buildVersionInfo(ver, cfg)
	// VS_FIXEDFILEINFO signature 0xFEEF04BD must appear in the version resource.
	sig := []byte{0xBD, 0x04, 0xEF, 0xFE}
	if !bytes.Contains(vi, sig) {
		t.Fatalf("VS_FIXEDFILEINFO signature missing")
	}
	// Check key UTF-16LE strings appear in VS_VERSION_INFO.
	for _, want := range []string{
		"VS_VERSION_INFO",
		"crossVault GmbH",
		"Copyright (c) crossVault GmbH",
		"a4sx Mesh",
		"a4sx-mesh",
		"a4sx-mesh.exe",
		"0.850.0.0",
	} {
		wantBytes, _ := utf16NullBytes(want)
		if !bytes.Contains(vi, wantBytes) {
			t.Fatalf("VS_VERSION_INFO missing UTF-16 string %q", want)
		}
	}
	spikeBytes, _ := utf16NullBytes("a4sx-ui-spike")
	if bytes.Contains(vi, spikeBytes) {
		t.Fatalf("VS_VERSION_INFO must not contain spike binary name")
	}

	manifest := buildManifestXML(ver, cfg)
	var doc any
	if err := xml.Unmarshal(manifest, &doc); err != nil {
		t.Fatalf("manifest is not valid XML: %v", err)
	}
	ms := string(manifest)
	for _, sub := range []string{"PerMonitorV2", `level="asInvoker"`, "de.crossvault.a4sx.mesh", "Microsoft.Windows.Common-Controls"} {
		if !strings.Contains(ms, sub) {
			t.Fatalf("manifest missing %q", sub)
		}
	}
	if strings.Contains(ms, "ui-spike") {
		t.Fatalf("manifest must not contain ui-spike")
	}
}
