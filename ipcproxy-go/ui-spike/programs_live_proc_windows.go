//go:build windows

package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

var (
	modPsapi                    = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemoryInfo    = modPsapi.NewProc("GetProcessMemoryInfo")
	modVersionDLL               = windows.NewLazySystemDLL("version.dll")
	procGetFileVersionInfoSizeW = modVersionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW     = modVersionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValueW          = modVersionDLL.NewProc("VerQueryValueW")
)

type processMemoryCountersEx struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

type vsFixedFileInfo struct {
	Signature        uint32
	StrucVersion     uint32
	FileVersionMS    uint32
	FileVersionLS    uint32
	ProductVersionMS uint32
	ProductVersionLS uint32
	FileFlagsMask    uint32
	FileFlags        uint32
	FileOS           uint32
	FileType         uint32
	FileSubtype      uint32
	FileDateMS       uint32
	FileDateLS       uint32
}

func defaultCurrentUserID() string {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	return tu.User.Sid.String()
}

func defaultListProcesses(ctx context.Context) ([]ProcSample, error) {
	mySID := defaultCurrentUserID()
	if mySID == "" {
		return nil, nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, err
	}

	var out []ProcSample
	for {
		if ctx != nil && ctx.Err() != nil {
			return out, ctx.Err()
		}
		pid := int(pe.ProcessID)
		if pid > 0 {
			if sample, ok := readWindowsProcSample(pid, int(pe.ParentProcessID), mySID); ok {
				out = append(out, sample)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out, nil
}

func readWindowsProcSample(pid, ppid int, mySID string) (ProcSample, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ProcSample{}, false
	}
	defer windows.CloseHandle(h)

	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return ProcSample{}, false
	}
	tu, err := tok.GetTokenUser()
	_ = tok.Close()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ProcSample{}, false
	}
	ownerSID := tu.User.Sid.String()
	if !strings.EqualFold(ownerSID, mySID) {
		return ProcSample{}, false
	}

	var exePath string
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil && size > 0 {
		exePath = windows.UTF16ToString(buf[:size])
	}

	var creation, exit, kernel, user windows.Filetime
	var startNano int64
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		startNano = creation.Nanoseconds()
	}

	var mem uint64
	var pmc processMemoryCountersEx
	pmc.CB = uint32(unsafe.Sizeof(pmc))
	if r1, _, _ := procGetProcessMemoryInfo.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pmc)),
		uintptr(pmc.CB),
	); r1 != 0 {
		mem = uint64(pmc.PrivateUsage)
	}

	return ProcSample{
		PID:               pid,
		ParentPID:         ppid,
		OwnerID:           ownerSID,
		StartTimeUnixNano: startNano,
		ExePath:           exePath,
		MemoryBytes:       mem,
		MemoryMetric:      "private",
	}, true
}

func defaultReadExeVersion(exePath string) (string, error) {
	p := strings.TrimSpace(exePath)
	if p == "" {
		return "", nil
	}
	pathPtr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	var handle uint32
	sz, _, _ := procGetFileVersionInfoSizeW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if sz == 0 {
		return "", nil
	}
	buf := make([]byte, sz)
	r1, _, _ := procGetFileVersionInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		0,
		sz,
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r1 == 0 {
		return "", nil
	}
	subBlock, _ := windows.UTF16PtrFromString(`\`)
	var valPtr *vsFixedFileInfo
	var valLen uint32
	r2, _, _ := procVerQueryValueW.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(subBlock)),
		uintptr(unsafe.Pointer(&valPtr)),
		uintptr(unsafe.Pointer(&valLen)),
	)
	if r2 == 0 || valPtr == nil || valLen < uint32(unsafe.Sizeof(vsFixedFileInfo{})) {
		runtime.KeepAlive(buf)
		return "", nil
	}
	info := *valPtr
	runtime.KeepAlive(buf)
	major := (info.FileVersionMS >> 16) & 0xffff
	minor := info.FileVersionMS & 0xffff
	patch := (info.FileVersionLS >> 16) & 0xffff
	build := info.FileVersionLS & 0xffff
	if major == 0 && minor == 0 && patch == 0 && build == 0 {
		return "", nil
	}
	if build > 0 {
		return fmt.Sprintf("%d.%d.%d.%d", major, minor, patch, build), nil
	}
	return fmt.Sprintf("%d.%d.%d", major, minor, patch), nil
}

// defaultReadWindowsAppx asks the user's own list of Store packages; no program is started for it. The new ChatGPT app is
// the package OpenAI.Codex, the older one OpenAI.ChatGPT-Desktop.
func defaultReadWindowsAppx(_ context.Context, pattern string) (ProgramMSIXInfo, bool, error) {
	if pattern != "*OpenAI*ChatGPT*" {
		return ProgramMSIXInfo{}, false, nil
	}
	pkg, found, err := status.StorePackageOf("chatgpt")
	if err != nil || !found {
		return ProgramMSIXInfo{}, false, err
	}
	info := ProgramMSIXInfo{Version: pkg.Version, PackageFamilyName: pkg.FamilyName}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		dir := filepath.Join(pf, "WindowsApps", pkg.FullName)
		if id := readAppxManifestAppID(dir); id != "" { // apps can be kept on another drive; then the folder stays unknown
			info.InstallLocation, info.AppID = dir, id
		}
	}
	return info, true, nil
}

func readAppxManifestAppID(installLocation string) string {
	if strings.TrimSpace(installLocation) == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(installLocation, "AppxManifest.xml"))
	if err != nil {
		return ""
	}
	var doc struct {
		Applications struct {
			Application []struct {
				ID string `xml:"Id,attr"`
			} `xml:"Application"`
		} `xml:"Applications"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return ""
	}
	for _, a := range doc.Applications.Application {
		if id := strings.TrimSpace(a.ID); id != "" {
			return id
		}
	}
	return ""
}
