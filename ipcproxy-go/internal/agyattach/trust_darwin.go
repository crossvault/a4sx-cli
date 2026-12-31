//go:build darwin

package agyattach

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const darwinCodesignTimeout = 10 * time.Second

// Test seams for macOS codesign verification and effective UID checks.
var (
	darwinEuidFn           = os.Geteuid
	darwinCodesignVerifyFn = runDarwinCodesignVerify
	darwinCodesignInfoFn   = runDarwinCodesignInfo
)

// darwinDefaultInstallRoots returns the allowlisted Antigravity install roots on macOS in
// resolution preference order.
func darwinDefaultInstallRoots() []string {
	roots := []string{"/Applications/Antigravity.app"}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		roots = append(roots,
			filepath.Join(home, "Applications", "Antigravity.app"),
			filepath.Join(home, ".antigravity-server"),
		)
	}
	return roots
}

// DefaultBinaryPath discovers the Antigravity language_server binary inside standard macOS
// Antigravity.app bundles or ~/.antigravity-server.
func DefaultBinaryPath() string {
	for _, root := range darwinDefaultInstallRoots() {
		if p := findDarwinBinaryInRoot(root); p != "" {
			return p
		}
	}
	return ""
}

func findDarwinBinaryInRoot(root string) string {
	if strings.TrimSpace(root) == "" {
		return ""
	}
	subDirs := []string{
		filepath.Join(root, "Contents", "Resources", "bin"),
		filepath.Join(root, "Contents", "Resources", "app", "extensions", "antigravity", "bin"),
		filepath.Join(root, "Contents", "Resources", "app", "bin"),
		filepath.Join(root, "bin"),
	}
	for _, dir := range subDirs {
		for _, name := range darwinLanguageServerCandidates {
			p := filepath.Join(dir, name)
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
				return p
			}
		}
		if p := pickLatestVersionDir(dir, darwinLanguageServerCandidates); p != "" {
			return p
		}
	}
	return ""
}

// Verify opens path with O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, confirms regular executable
// Mach-O binary not world-writable and owned by root or current euid, confirms canonical
// containment inside an allowed macOS Antigravity install root with inode-matched TOCTOU check,
// and verifies the Apple code signature is valid and signed by Google LLC under an allowlisted
// Apple Developer ID issuing CA.
func (v *Verifier) Verify(path string) (*TrustResult, error) {
	if strings.TrimSpace(path) == "" {
		return nil, ErrOutsideInstallRoot
	}
	if isWrapperExt(path) {
		return nil, ErrWrapperForbidden
	}
	if !IsLanguageServerBasenameForOS("darwin", path) {
		return nil, fmt.Errorf("%w: basename_not_allowed", ErrUntrustedBinary)
	}

	roots, err := v.canonicalDarwinInstallRoots()
	if err != nil {
		return nil, err
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedBinary, err)
	}
	f := os.NewFile(uintptr(fd), path)
	keepOpen := false
	defer func() {
		if !keepOpen {
			_ = f.Close()
		}
	}()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedBinary, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%w: not_regular", ErrUntrustedBinary)
	}
	perm := st.Mode & 0o7777
	if perm&0o111 == 0 {
		return nil, fmt.Errorf("%w: not_executable", ErrUntrustedBinary)
	}
	if perm&0o002 != 0 {
		return nil, fmt.Errorf("%w: world_writable", ErrUntrustedBinary)
	}
	euid := uint32(darwinEuidFn())
	if st.Uid != 0 && st.Uid != euid {
		return nil, fmt.Errorf("%w: untrusted_owner_uid=%d", ErrUntrustedBinary, st.Uid)
	}

	var magic [4]byte
	if n, err := f.ReadAt(magic[:], 0); err != nil || n < 4 || !isMachOMagic(magic[:]) {
		return nil, fmt.Errorf("%w: not_macho", ErrUntrustedBinary)
	}

	canonicalPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOutsideInstallRoot, err)
	}
	canonicalPath, err = filepath.Abs(canonicalPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOutsideInstallRoot, err)
	}
	if isWrapperExt(canonicalPath) {
		return nil, ErrWrapperForbidden
	}
	if !IsLanguageServerBasenameForOS("darwin", canonicalPath) {
		return nil, fmt.Errorf("%w: canonical_basename_not_allowed", ErrUntrustedBinary)
	}

	// TOCTOU guard: verify canonicalPath still refers to the exact (Dev, Ino) we opened.
	var lst unix.Stat_t
	if err := unix.Lstat(canonicalPath, &lst); err != nil || lst.Dev != st.Dev || lst.Ino != st.Ino {
		return nil, fmt.Errorf("%w: path_inode_mismatch", ErrUntrustedBinary)
	}

	matchedRoot := ""
	for _, r := range roots {
		if pathWithinRootCaseSensitive(canonicalPath, r) {
			matchedRoot = r
			break
		}
	}
	if matchedRoot == "" {
		return nil, fmt.Errorf("%w: %s", ErrOutsideInstallRoot, canonicalPath)
	}
	if err := verifyDarwinDirChainSafe(matchedRoot, filepath.Dir(canonicalPath), euid); err != nil {
		return nil, err
	}

	if err := darwinCodesignVerifyFn(canonicalPath); err != nil {
		return nil, err
	}
	infoOut, err := darwinCodesignInfoFn(canonicalPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrustedBinary, err)
	}
	authorities := parseDarwinCodesignAuthorities(infoOut)
	signerSubj, issuerCN, err := verifyDarwinAuthorities(authorities, v.darwinAllowedCAs())
	if err != nil {
		return nil, err
	}

	ident := FileIdentity{
		Volume:    uint32(st.Dev),
		IndexHigh: uint32(st.Ino >> 32),
		IndexLow:  uint32(st.Ino),
		SizeHigh:  uint32(uint64(st.Size) >> 32),
		SizeLow:   uint32(uint64(st.Size)),
		MtimeNano: st.Mtim.Nano(),
	}
	keepOpen = true
	return &TrustResult{
		Path:          canonicalPath,
		SignerSubject: signerSubj,
		IssuerCN:      issuerCN,
		Handle:        f,
		Identity:      ident,
	}, nil
}

func (v *Verifier) canonicalDarwinInstallRoots() ([]string, error) {
	var raw []string
	if v != nil && strings.TrimSpace(v.InstallRoot) != "" {
		raw = []string{v.InstallRoot}
	} else {
		raw = darwinDefaultInstallRoots()
	}
	var out []string
	for _, r := range raw {
		canon, err := filepath.EvalSymlinks(r)
		if err != nil {
			continue
		}
		abs, err := filepath.Abs(canon)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
			out = append(out, abs)
		}
	}
	if len(out) == 0 {
		return nil, ErrOutsideInstallRoot
	}
	return out, nil
}

func verifyDarwinDirChainSafe(root, dir string, euid uint32) error {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: %s", ErrOutsideInstallRoot, dir)
	}
	cur := root
	check := func(p string) error {
		fi, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUntrustedBinary, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%w: unsafe_dir=%s", ErrUntrustedBinary, p)
		}
		if fi.Mode().Perm()&0o002 != 0 {
			return fmt.Errorf("%w: world_writable_dir=%s", ErrUntrustedBinary, p)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if st.Uid != 0 && st.Uid != euid {
				return fmt.Errorf("%w: untrusted_dir_owner=%s", ErrUntrustedBinary, p)
			}
		}
		return nil
	}
	if err := check(cur); err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := check(cur); err != nil {
			return err
		}
	}
	return nil
}

func runDarwinCodesignVerify(canonicalPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), darwinCodesignTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "--verbose=2", "--", canonicalPath)
	cmd.Env = ScrubProxyEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		low := strings.ToLower(string(out))
		if strings.Contains(low, "revoked") {
			return ErrRevoked
		}
		return fmt.Errorf("%w: codesign verify failed: %v", ErrUntrustedBinary, err)
	}
	return nil
}

func runDarwinCodesignInfo(canonicalPath string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinCodesignTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "-dvv", "--", canonicalPath)
	cmd.Env = ScrubProxyEnv(os.Environ())
	return cmd.CombinedOutput()
}
