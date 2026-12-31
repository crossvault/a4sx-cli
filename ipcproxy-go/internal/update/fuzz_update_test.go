package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"path"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

const (
	fuzzMaxArchiveMembers           = 256
	fuzzMaxArchiveUncompressedBytes = int64(1 * 1024 * 1024) // 1 MiB cap during fuzzing to avoid OOM
)

var (
	fuzzBuildIDRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{8}$`)
	fuzzHex64RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)

	fuzzKeyOnce sync.Once
	fuzzPrivKey *rsa.PrivateKey
	fuzzTrust   release.TrustKey
	fuzzKeyErr  error
)

func getFuzzRSAKey(t testing.TB) (*rsa.PrivateKey, release.TrustKey) {
	t.Helper()
	fuzzKeyOnce.Do(func() {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			fuzzKeyErr = err
			return
		}
		fuzzPrivKey = priv
		fuzzTrust = release.TrustKey{
			KeyID: "fuzz-ephemeral-2026",
			Kty:   "RSA",
			Alg:   release.SigAlgRS256,
			N:     base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
			E:     base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
			Role:  "primary",
			Test:  true,
		}
	})
	if fuzzKeyErr != nil {
		t.Fatalf("rsa.GenerateKey: %v", fuzzKeyErr)
	}
	return fuzzPrivKey, fuzzTrust
}

func fuzzSign(t testing.TB, priv *rsa.PrivateKey, domain string, raw []byte) []byte {
	t.Helper()
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(raw)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h.Sum(nil))
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return release.EncodeSig(sig)
}

func fuzzBuildTarGzRaw(entries []tarEntry) []byte {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		body := e.body
		if tf != tar.TypeReg && tf != tar.TypeRegA {
			body = nil
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Linkname: e.linkname,
			Size:     int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			continue
		}
		if len(body) > 0 {
			_, _ = tw.Write(body)
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func assertArchiveInvariants(t *testing.T, data []byte, exeName string) {
	t.Helper()
	origMembers := maxArchiveMembers
	origBytes := maxArchiveUncompressedBytes
	maxArchiveMembers = fuzzMaxArchiveMembers
	maxArchiveUncompressedBytes = fuzzMaxArchiveUncompressedBytes
	defer func() {
		maxArchiveMembers = origMembers
		maxArchiveUncompressedBytes = origBytes
	}()

	streamMembers, streamBuildID, streamErr := validateTarGzStream(bytes.NewReader(data), exeName)
	memMembers, memBuildID, memErr := validateAndReadTarGz(data, exeName)

	if (streamErr == nil) != (memErr == nil) {
		t.Fatalf("stream/mem mismatch: streamErr=%v memErr=%v", streamErr, memErr)
	}
	if streamErr != nil {
		return
	}
	if streamBuildID != memBuildID {
		t.Fatalf("buildID mismatch: stream=%q mem=%q", streamBuildID, memBuildID)
	}
	if !fuzzBuildIDRE.MatchString(streamBuildID) {
		t.Fatalf("invalid buildID %q", streamBuildID)
	}
	if len(streamMembers) != len(memMembers) {
		t.Fatalf("member count mismatch: stream=%d mem=%d", len(streamMembers), len(memMembers))
	}
	if len(streamMembers) > fuzzMaxArchiveMembers {
		t.Fatalf("member limit exceeded: %d > %d", len(streamMembers), fuzzMaxArchiveMembers)
	}

	contentsDir := "_a4sx-" + streamBuildID
	watchdogName := watchdogNameForExe(exeName)
	seenFold := make(map[string]bool, len(memMembers))
	symlinksFold := make(map[string]bool)
	tops := make(map[string]bool)
	var totalBytes int64

	for i, m := range memMembers {
		sm := streamMembers[i]
		if sm.data != nil {
			t.Fatalf("stream mode retained payload for %q", sm.name)
		}
		if sm.name != m.name || sm.typeflag != m.typeflag || sm.mode != m.mode || sm.linkname != m.linkname {
			t.Fatalf("member[%d] metadata mismatch between stream and mem", i)
		}
		if m.name == "" || m.name == "." || strings.HasPrefix(m.name, "/") ||
			strings.Contains(m.name, "\\") || strings.Contains(m.name, ":") || strings.ContainsRune(m.name, '\x00') {
			t.Fatalf("accepted unsafe member path %q", m.name)
		}
		parts := strings.Split(m.name, "/")
		for _, p := range parts {
			if p == "" || p == "." || p == ".." {
				t.Fatalf("accepted unsafe path component in %q", m.name)
			}
		}
		prefix := ""
		for j := 0; j < len(parts)-1; j++ {
			if j == 0 {
				prefix = parts[0]
			} else {
				prefix += "/" + parts[j]
			}
			if symlinksFold[strings.ToLower(prefix)] {
				t.Fatalf("accepted member %q traversing earlier symlink parent (case-folded)", m.name)
			}
		}
		fold := strings.ToLower(m.name)
		if seenFold[fold] {
			t.Fatalf("accepted duplicate (case-folded) member %q", m.name)
		}
		seenFold[fold] = true

		if m.mode&0o7000 != 0 {
			t.Fatalf("accepted special mode bits %#o on %q", m.mode, m.name)
		}
		switch m.typeflag {
		case tar.TypeReg, tar.TypeRegA:
			totalBytes += int64(len(m.data))
			if totalBytes > fuzzMaxArchiveUncompressedBytes {
				t.Fatalf("uncompressed size cap exceeded: %d > %d", totalBytes, fuzzMaxArchiveUncompressedBytes)
			}
		case tar.TypeDir:
		case tar.TypeSymlink:
			if m.linkname == "" || strings.HasPrefix(m.linkname, "/") ||
				strings.Contains(m.linkname, "\\") || strings.ContainsRune(m.linkname, '\x00') {
				t.Fatalf("accepted unsafe symlink target %q on %q", m.linkname, m.name)
			}
			target := path.Clean(path.Join(path.Dir(m.name), m.linkname))
			if target == ".." || strings.HasPrefix(target, "../") || strings.HasPrefix(target, "/") {
				t.Fatalf("accepted escaping symlink target %q -> %q on %q", m.linkname, target, m.name)
			}
			symlinksFold[fold] = true
		default:
			t.Fatalf("accepted disallowed typeflag %d on %q", m.typeflag, m.name)
		}
		tops[parts[0]] = true
	}

	if !tops[exeName] || !tops[binNoticeName] || !tops[contentsDir] {
		t.Fatalf("missing required top-level entries: got=%v", tops)
	}
	wantTops := 3
	if tops[watchdogName] {
		wantTops = 4
	}
	if len(tops) != wantTops {
		t.Fatalf("unexpected top-level entries: got=%d want=%d", len(tops), wantTops)
	}
}

// FuzzScanTarGz fuzzes scanTarGz (both streaming and in-memory modes) on raw bytes.
func FuzzScanTarGz(f *testing.F) {
	validBuild := "_a4sx-0.60.0-abcdef01"
	validArchive := fuzzBuildTarGzRaw([]tarEntry{
		{name: "a4sx", mode: 0o755, body: []byte("bin")},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: validBuild + "/", typeflag: tar.TypeDir, mode: 0o755},
		{name: validBuild + "/data.txt", mode: 0o644, body: []byte("hello")},
	})
	validWithWatchdog := fuzzBuildTarGzRaw([]tarEntry{
		{name: "a4sx", mode: 0o755, body: []byte("bin")},
		{name: "a4sx-watchdog", mode: 0o755, body: []byte("wd")},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: validBuild + "/lib", mode: 0o644, body: []byte("lib")},
	})
	validWithSymlink := fuzzBuildTarGzRaw([]tarEntry{
		{name: "a4sx", mode: 0o755, body: []byte("bin")},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: validBuild + "/real.txt", mode: 0o644, body: []byte("ok")},
		{name: validBuild + "/link.txt", typeflag: tar.TypeSymlink, linkname: "real.txt"},
	})
	badTraversal := fuzzBuildTarGzRaw([]tarEntry{
		{name: "../evil", mode: 0o644, body: []byte("x")},
	})
	badAbs := fuzzBuildTarGzRaw([]tarEntry{
		{name: "/etc/passwd", mode: 0o644, body: []byte("x")},
	})
	badColon := fuzzBuildTarGzRaw([]tarEntry{
		{name: validBuild + "/a:stream", mode: 0o644, body: []byte("x")},
	})
	badHardlink := fuzzBuildTarGzRaw([]tarEntry{
		{name: "a4sx", mode: 0o755, body: []byte("bin")},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: validBuild + "/hl", typeflag: tar.TypeLink, linkname: "a4sx"},
	})
	badSetuid := fuzzBuildTarGzRaw([]tarEntry{
		{name: "a4sx", mode: 0o4755, body: []byte("bin")},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: validBuild + "/f", mode: 0o644, body: []byte("x")},
	})
	badEscapeLink := fuzzBuildTarGzRaw([]tarEntry{
		{name: "a4sx", mode: 0o755, body: []byte("bin")},
		{name: "NOTICE", mode: 0o644, body: []byte("notice")},
		{name: validBuild + "/esc", typeflag: tar.TypeSymlink, linkname: "../../etc/passwd"},
	})

	f.Add([]byte{}, "a4sx")
	f.Add([]byte("not-a-gzip"), "a4sx")
	f.Add(validArchive, "a4sx")
	f.Add(validWithWatchdog, "a4sx")
	f.Add(validWithSymlink, "a4sx")
	f.Add(badTraversal, "a4sx")
	f.Add(badAbs, "a4sx")
	f.Add(badColon, "a4sx")
	f.Add(badHardlink, "a4sx")
	f.Add(badSetuid, "a4sx")
	f.Add(badEscapeLink, "a4sx")

	f.Fuzz(func(t *testing.T, data []byte, exeName string) {
		if len(data) > 64*1024 {
			return
		}
		if exeName == "" {
			exeName = "a4sx"
		}
		assertArchiveInvariants(t, data, exeName)
	})
}

// FuzzScanTarGzEntries fuzzes scanTarGz using structured tar entries wrapped in valid gzip,
// so mutations directly exercise path, mode, duplicate, and symlink validation logic.
func FuzzScanTarGzEntries(f *testing.F) {
	dir := "_a4sx-0.60.0-abcdef01"
	f.Add(dir+"/a", "b", byte(tar.TypeReg), int64(0o644), dir+"/c", "a", byte(tar.TypeSymlink), int64(0o777))
	f.Add(dir+"/..", "", byte(tar.TypeReg), int64(0o644), dir+"/x", "../..", byte(tar.TypeSymlink), int64(0o777))
	f.Add("/abs", "", byte(tar.TypeReg), int64(0o644), dir+"/x", "/etc/passwd", byte(tar.TypeSymlink), int64(0o777))
	f.Add(dir+"/a:b", "", byte(tar.TypeReg), int64(0o644), dir+"/a\\b", "", byte(tar.TypeReg), int64(0o644))
	f.Add(dir+"/a\x00b", "", byte(tar.TypeReg), int64(0o644), dir+"/dup", "", byte(tar.TypeReg), int64(0o4755))
	f.Add(dir+"/hl", "a4sx", byte(tar.TypeLink), int64(0o644), dir+"/dev", "", byte(tar.TypeChar), int64(0o600))
	f.Add("./a4sx", "", byte(tar.TypeReg), int64(0o755), dir+"/sub", "", byte(tar.TypeDir), int64(0o755))
	f.Add(dir+"/sym", "real", byte(tar.TypeSymlink), int64(0o777), dir+"/sym/child", "", byte(tar.TypeReg), int64(0o644))
	f.Add(dir+"/sym", "..", byte(tar.TypeSymlink), int64(0o777), dir+"/m", "sym/../..", byte(tar.TypeSymlink), int64(0o777))
	f.Add(dir+"/f", "", byte(tar.TypeReg), int64(0o644), dir+"/F", "", byte(tar.TypeReg), int64(0o644))

	f.Fuzz(func(t *testing.T, name1, link1 string, tf1 byte, mode1 int64, name2, link2 string, tf2 byte, mode2 int64) {
		if len(name1) > 256 || len(link1) > 256 || len(name2) > 256 || len(link2) > 256 {
			return
		}
		entries := []tarEntry{
			{name: "a4sx", typeflag: tar.TypeReg, mode: 0o755, body: []byte("b")},
			{name: "NOTICE", typeflag: tar.TypeReg, mode: 0o644, body: []byte("n")},
			{name: dir + "/", typeflag: tar.TypeDir, mode: 0o755},
			{name: name1, typeflag: tf1, mode: mode1, linkname: link1, body: []byte("1")},
			{name: name2, typeflag: tf2, mode: mode2, linkname: link2, body: []byte("2")},
		}
		archive := fuzzBuildTarGzRaw(entries)
		assertArchiveInvariants(t, archive, "a4sx")
	})
}

// FuzzParseVersionResponse fuzzes parseVersionResponse and release semver validators.
func FuzzParseVersionResponse(f *testing.F) {
	seeds := [][]byte{
		[]byte(``),
		[]byte(`{}`),
		[]byte(`{"cli":"0.60.0"}`),
		[]byte(`{"cli":" 1.2.3 "}`),
		[]byte(`{"cli":"0.0.0"}`),
		[]byte(`{"cli":"01.2.3"}`),
		[]byte(`{"cli":"v1.2.3"}`),
		[]byte(`{"cli":"1.2.3-rc.1"}`),
		[]byte(`{"cli":"1.2.3+build.1"}`),
		[]byte(`{"cli":"9999999.0.0"}`),
		[]byte(`{"cli":"1.2.3","extra":1}`),
		[]byte(`{"cli":"1.2.3"}{"cli":"1.2.4"}`),
		[]byte(`{"cli":123}`),
		[]byte(`{"cli":"1.2.3\u0000"}`),
		[]byte(`{"cli":"1.2.3\r\n"}`),
		[]byte(`{"cli":"` + strings.Repeat("9", 600) + `"}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`{"cli":"0.60.0"}   trailing`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 4096 {
			return
		}
		if v, err := parseVersionResponse(raw); err == nil {
			if v == "" || v != strings.TrimSpace(v) {
				t.Fatalf("parseVersionResponse returned untrimmed/empty %q", v)
			}
			if len(v) > MaxVersionBytes {
				t.Fatalf("parseVersionResponse returned oversized version len=%d", len(v))
			}
			sv, serr := release.ParseSemver(v)
			if serr != nil {
				t.Fatalf("parseVersionResponse output %q failed ParseSemver: %v", v, serr)
			}
			if sv.String() != v {
				t.Fatalf("ParseSemver round-trip mismatch: %q -> %q", v, sv.String())
			}
			for i := 0; i < len(v); i++ {
				if v[i] < 0x20 || v[i] > 0x7e {
					t.Fatalf("parseVersionResponse accepted non-printable byte in %q", v)
				}
			}
		}

		s := string(raw)
		if sv, err := release.ParseSemver(s); err == nil {
			if sv.String() != s {
				t.Fatalf("ParseSemver round-trip mismatch: %q -> %q", s, sv.String())
			}
			if sv.Major < 0 || sv.Minor < 0 || sv.Patch < 0 {
				t.Fatalf("ParseSemver produced negative component: %+v", sv)
			}
		}
		if av, err := release.ParseAppVersion(s); err == nil {
			if len(s) == 0 || len(s) > release.MaxAppVersionLen {
				t.Fatalf("ParseAppVersion accepted out-of-bounds length %d", len(s))
			}
			if av.Raw != s {
				t.Fatalf("ParseAppVersion Raw mismatch: %q != %q", av.Raw, s)
			}
		}
		if err := release.ValidateReleaseVersion(s); err == nil {
			if s == "0.0.0" {
				t.Fatalf("ValidateReleaseVersion accepted 0.0.0")
			}
		}
		_ = release.CheckVersionPolicy(s, "0.60.0", false)
		_ = release.CheckVersionPolicy("0.60.0", s, true)
	})
}

// FuzzManifestJSONParsers fuzzes signed manifest verification, detached signature decoding,
// RSA JWK decoding, and desktop URL path validation.
func FuzzManifestJSONParsers(f *testing.F) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	validRel := []byte(`{"alg":"RS256","files":{"amdx.py":"` + shaA + `","ipc_proxy.py":"` + shaB + `"},"ipc_proxy_sha":"` + shaB + `","issued_at":"2026-12-20T00:00:00Z","key_id":"fuzz-ephemeral-2026","version":"0.60.0"}`)
	relSHA := sha256.Sum256(validRel)
	relSHAHex := hex.EncodeToString(relSHA[:])
	validBin := []byte(`{"alg":"RS256","binaries":{"linux-x64":{"sha256":"` + shaA + `","size":1234,"url_path":"/cli/0.60.0/a4sx-linux-x64.tar.gz"}},"issued_at":"2026-12-20T00:00:00Z","key_id":"fuzz-ephemeral-2026","release_manifest_sha256":"` + relSHAHex + `","version":"0.60.0"}`)
	validDesktopV1 := []byte(`{"alg":"RS256","artifacts":{"windows-x64-app-zip":{"sha256":"` + shaA + `","size":1234,"url_path":"/cli/0.60.0/app.zip"}},"issued_at":"2026-12-20T00:00:00Z","key_id":"fuzz-ephemeral-2026","release_manifest_sha256":"` + relSHAHex + `","schema_version":1,"version":"0.60.0"}`)
	validDesktopV2 := []byte(`{"alg":"RS256","app_version":"1.2.3","artifacts":{"windows-x64-app-zip":{"sha256":"` + shaA + `","size":1234,"url_path":"/cli/0.60.0/app.zip"}},"issued_at":"2026-12-20T00:00:00Z","key_id":"fuzz-ephemeral-2026","release_manifest_sha256":"` + relSHAHex + `","schema_version":2,"version":"0.60.0"}`)

	f.Add(validRel, []byte("AAAA"), validRel, "0.60.0")
	f.Add(validBin, []byte("AAAA"), validRel, "0.60.0")
	f.Add(validDesktopV1, []byte("AAAA"), validRel, "0.60.0")
	f.Add(validDesktopV2, []byte("AAAA"), validRel, "0.60.0")
	f.Add([]byte(`{"alg":"RS256","key_id":"fuzz-ephemeral-2026"}`), []byte("===="), []byte(`{}`), "0.60.0")
	f.Add([]byte(`[]`), []byte(""), []byte(""), "")
	f.Add([]byte(`{"version":"0.60.0"}`), []byte("abc-def_123\n"), validRel, "0.60.0")
	f.Add([]byte(`/cli/0.60.0/a4sx-linux-x64.tar.gz`), []byte("sig"), validRel, "0.60.0")
	f.Add([]byte(`/cli/0.60.0/../evil`), []byte("sig"), validRel, "0.60.0")
	f.Add([]byte(`/cli/0.60.0/a?b=c`), []byte("sig"), validRel, "0.60.0")
	f.Add([]byte(`/cli/0.60.0/a#frag`), []byte("sig"), validRel, "0.60.0")
	f.Add([]byte(`/cli/0.60.0/a\b`), []byte("sig"), validRel, "0.60.0")
	f.Add([]byte("https://evil.example/cli/0.60.0/app.zip"), []byte("sig"), validRel, "0.60.0")
	f.Add([]byte(`{"alg":"RS256","files":{"amdx.py":"`+shaA+`","ipc_proxy.py":"`+shaB+`"},"ipc_proxy_sha":"`+shaB+`","issued_at":"2026-12-20T00:00:00Z","key_id":"fuzz-ephemeral-2026","version":"0.60.0"} `), []byte("AAAA"), validRel, "0.60.0")

	f.Fuzz(func(t *testing.T, rawJSON, sigBytes, relRaw []byte, version string) {
		if len(rawJSON) > release.MaxManifestBytes+256 || len(sigBytes) > release.MaxManifestBytes+256 || len(relRaw) > release.MaxManifestBytes+256 {
			return
		}

		// Detached signature decoding invariants.
		if decoded, err := release.DecodeSig(sigBytes); err == nil {
			if len(decoded) == 0 {
				t.Fatalf("DecodeSig returned empty slice without error")
			}
			if len(sigBytes) > release.MaxManifestBytes {
				t.Fatalf("DecodeSig accepted oversized sig len=%d", len(sigBytes))
			}
		}

		// Desktop URL path validator invariants.
		urlPath := string(rawJSON)
		if release.ValidateDesktopURLPath(urlPath, version) {
			if _, err := release.ParseSemver(version); err != nil {
				t.Fatalf("ValidateDesktopURLPath accepted invalid version %q", version)
			}
			prefix := "/cli/" + version + "/"
			if !strings.HasPrefix(urlPath, prefix) || strings.Contains(urlPath, "..") ||
				strings.ContainsAny(urlPath, "\\?#:\x00\r\n") {
				t.Fatalf("ValidateDesktopURLPath accepted unsafe path %q for version %q", urlPath, version)
			}
		}

		// TrustKey RSA JWK decoding invariants.
		tk := release.TrustKey{
			KeyID: version,
			Kty:   "RSA",
			Alg:   release.SigAlgRS256,
			N:     string(rawJSON),
			E:     string(sigBytes),
		}
		if pub, err := tk.RSAPublicKey(); err == nil {
			if pub == nil || pub.N.BitLen() < release.MinRSABits || pub.E < 3 || pub.E%2 == 0 {
				t.Fatalf("RSAPublicKey returned weak/invalid key")
			}
		}

		// Production pinned-key verification path (must never panic, must refuse oversized or test keys).
		if !release.TestKeysAllowed() {
			_, dummyTrust := getFuzzRSAKey(t)
			if _, err := release.VerifyReleaseManifestAt(rawJSON, sigBytes, now, []release.TrustKey{dummyTrust}); !errors.Is(err, release.ErrTestKeyRefused) {
				t.Fatalf("expected ErrTestKeyRefused in prod build, got %v", err)
			}
			if _, err := release.VerifyBinariesManifestAt(rawJSON, sigBytes, relRaw, version, now, []release.TrustKey{dummyTrust}); err == nil {
				t.Fatalf("VerifyBinariesManifestAt succeeded with untrusted key in prod build")
			} else if len(relRaw) > 0 && len(relRaw) <= release.MaxManifestBytes {
				if _, perr := release.ParseSemver(version); perr == nil && !errors.Is(err, release.ErrTestKeyRefused) {
					t.Fatalf("expected ErrTestKeyRefused in prod build (binaries), got %v", err)
				}
			}
			if _, err := release.VerifyDesktopManifest(rawJSON, sigBytes, relRaw, version, now, release.WithDesktopTrustKeys([]release.TrustKey{dummyTrust})); !errors.Is(err, release.ErrTestKeyRefused) {
				t.Fatalf("expected ErrTestKeyRefused in prod build (desktop), got %v", err)
			}
			if len(rawJSON) > release.MaxManifestBytes {
				if _, err := release.VerifyReleaseManifestAt(rawJSON, sigBytes, now, nil); err == nil {
					t.Fatalf("accepted oversized release manifest len=%d", len(rawJSON))
				}
			}
			_, _ = release.VerifyReleaseManifestAt(rawJSON, sigBytes, now, nil)
			_, _ = release.VerifyBinariesManifestAt(rawJSON, sigBytes, relRaw, version, now, nil)
			_, _ = release.VerifyDesktopManifest(rawJSON, sigBytes, relRaw, version, now)
			return
		}

		// Testkeys build (-tags a4sx_testkeys): sign rawJSON so fuzzing reaches JSON parsers directly.
		priv, trust := getFuzzRSAKey(t)
		keys := []release.TrustKey{trust}
		relSig := fuzzSign(t, priv, release.ReleaseSigDomain, rawJSON)
		if m, err := release.VerifyReleaseManifestAt(rawJSON, relSig, now, keys); err == nil {
			if len(rawJSON) > release.MaxManifestBytes {
				t.Fatalf("VerifyReleaseManifestAt accepted oversized manifest len=%d", len(rawJSON))
			}
			if m.Alg != release.SigAlgRS256 || m.KeyID != trust.KeyID {
				t.Fatalf("release manifest alg/key_id mismatch: %+v", m)
			}
			if _, perr := release.ParseSemver(m.Version); perr != nil {
				t.Fatalf("release manifest invalid version %q", m.Version)
			}
			if !fuzzHex64RE.MatchString(m.IPCProxySHA) || len(m.Files) != 2 {
				t.Fatalf("release manifest invalid files/ipc_proxy_sha")
			}
		}

		binSig := fuzzSign(t, priv, release.BinariesSigDomain, rawJSON)
		if m, err := release.VerifyBinariesManifestAt(rawJSON, binSig, relRaw, version, now, keys); err == nil {
			if len(rawJSON) > release.MaxManifestBytes {
				t.Fatalf("VerifyBinariesManifestAt accepted oversized manifest len=%d", len(rawJSON))
			}
			if m.Version != version || len(m.Binaries) < 1 || len(m.Binaries) > release.MaxBinariesEntries {
				t.Fatalf("binaries manifest field bounds violated: ver=%q count=%d", m.Version, len(m.Binaries))
			}
			for k, art := range m.Binaries {
				if !fuzzHex64RE.MatchString(art.SHA256) || art.Size < 1 || art.Size > release.MaxArtifactBytes {
					t.Fatalf("binaries manifest invalid artifact %q: %+v", k, art)
				}
				if art.URLPath != release.ExpectedURLPath(m.Version, k) || strings.Contains(art.URLPath, "..") {
					t.Fatalf("binaries manifest unsafe url_path %q for %q", art.URLPath, k)
				}
			}
		}

		deskSig := fuzzSign(t, priv, release.DesktopSigDomain, rawJSON)
		if m, err := release.VerifyDesktopManifest(rawJSON, deskSig, relRaw, version, now, release.WithDesktopTrustKeys(keys)); err == nil {
			if len(rawJSON) > release.MaxManifestBytes {
				t.Fatalf("VerifyDesktopManifest accepted oversized manifest len=%d", len(rawJSON))
			}
			if len(m.Artifacts) < 1 || len(m.Artifacts) > release.MaxDesktopEntries {
				t.Fatalf("desktop manifest artifact count out of bounds: %d", len(m.Artifacts))
			}
			for k, art := range m.Artifacts {
				if !fuzzHex64RE.MatchString(art.SHA256) || art.Size < 1 || art.Size > release.MaxDesktopArtifactBytes {
					t.Fatalf("desktop manifest invalid artifact %q: %+v", k, art)
				}
				if !release.ValidateDesktopURLPath(art.URLPath, m.Version) {
					t.Fatalf("desktop manifest unsafe url_path %q", art.URLPath)
				}
			}
		}
	})
}

// FuzzValidateUpdateURL fuzzes ValidateBaseURL and normalizeCLIJournalVersion.
func FuzzValidateUpdateURL(f *testing.F) {
	seeds := []struct {
		raw           string
		allowInsecure bool
	}{
		{"", false},
		{"   ", false},
		{"https://example.com", false},
		{"https://example.com/", false},
		{"https://example.com:8443/prefix", false},
		{"https://example.com:8443/prefix/", false},
		{"http://example.com", false},
		{"http://example.com", true},
		{"ftp://example.com", false},
		{"file:///etc/passwd", false},
		{"javascript:alert(1)", false},
		{"//example.com", false},
		{"https://", false},
		{"https://user:pass@example.com", false},
		{"https://user@example.com", false},
		{"https://example.com?a=1", false},
		{"https://example.com#frag", false},
		{"https://example.com\r\nX-Test: 1", false},
		{"https://example.com\nHost: evil", false},
		{"https://example.com\x00", false},
		{"https://example.com\t", false},
		{"https://example.com\x7f", false},
		{"https://[invalid", false},
		{"HTTPS://EXAMPLE.COM", false},
	}
	for _, s := range seeds {
		f.Add(s.raw, s.allowInsecure)
	}

	f.Fuzz(func(t *testing.T, raw string, allowInsecure bool) {
		if len(raw) > 4096 {
			return
		}
		if u, err := ValidateBaseURL(raw, allowInsecure); err == nil {
			if u == nil {
				t.Fatalf("ValidateBaseURL returned nil URL with nil error for %q", raw)
			}
			scheme := strings.ToLower(u.Scheme)
			if scheme != "https" && !(scheme == "http" && allowInsecure && allowInsecureHTTPBuild) {
				t.Fatalf("ValidateBaseURL accepted disallowed scheme %q for %q (allowInsecure=%v)", u.Scheme, raw, allowInsecure)
			}
			if u.Host == "" {
				t.Fatalf("ValidateBaseURL accepted empty host for %q", raw)
			}
			if u.User != nil {
				t.Fatalf("ValidateBaseURL accepted userinfo for %q", raw)
			}
			if u.RawQuery != "" || u.Fragment != "" {
				t.Fatalf("ValidateBaseURL accepted query/fragment for %q", raw)
			}
			trimmed := strings.TrimSpace(raw)
			for i := 0; i < len(trimmed); i++ {
				if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
					t.Fatalf("ValidateBaseURL accepted control char %#x in trimmed %q (raw %q)", trimmed[i], trimmed, raw)
				}
			}
			rendered := u.String()
			for i := 0; i < len(rendered); i++ {
				if rendered[i] < 0x20 || rendered[i] == 0x7f {
					t.Fatalf("ValidateBaseURL returned control char %#x in %q (raw %q)", rendered[i], rendered, raw)
				}
			}
			if !utf8.ValidString(raw) {
				// Non-UTF-8 without control chars may still be accepted if percent-decoded,
				// but must not produce control chars or userinfo.
				_ = u.String()
			}
		}

		norm := normalizeCLIJournalVersion(raw)
		if norm == "" || strings.ContainsRune(norm, 0) || strings.ContainsAny(norm, " \t\r\n") {
			t.Fatalf("normalizeCLIJournalVersion returned unsafe value %q for %q", norm, raw)
		}
	})
}
