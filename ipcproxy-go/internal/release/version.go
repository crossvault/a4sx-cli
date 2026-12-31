package release

import (
	"fmt"
	"regexp"
	"strconv"
)

// semverRE matches cli/amdx.py _UPDATE_SEMVER_RE: strict X.Y.Z with no leading zeros.
var semverRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

// Semver is a strict Major.Minor.Patch version triple.
type Semver struct {
	Major int
	Minor int
	Patch int
}

// ParseSemver parses a strict X.Y.Z semver string.
func ParseSemver(v string) (Semver, error) {
	m := semverRE.FindStringSubmatch(v)
	if m == nil {
		return Semver{}, fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return Semver{}, fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	return Semver{Major: maj, Minor: min, Patch: pat}, nil
}

// Compare returns -1 if s < other, 0 if s == other, or +1 if s > other.
func (s Semver) Compare(other Semver) int {
	if s.Major != other.Major {
		if s.Major < other.Major {
			return -1
		}
		return 1
	}
	if s.Minor != other.Minor {
		if s.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if s.Patch != other.Patch {
		if s.Patch < other.Patch {
			return -1
		}
		return 1
	}
	return 0
}

// String formats s as "Major.Minor.Patch".
func (s Semver) String() string {
	return fmt.Sprintf("%d.%d.%d", s.Major, s.Minor, s.Patch)
}

// CompareSemver compares two strict X.Y.Z semver strings.
func CompareSemver(a, b string) (int, error) {
	sa, err := ParseSemver(a)
	if err != nil {
		return 0, err
	}
	sb, err := ParseSemver(b)
	if err != nil {
		return 0, err
	}
	return sa.Compare(sb), nil
}

// CheckVersionPolicy enforces ReleaseFloor and downgrade rules.
// target < ReleaseFloor is ALWAYS refused, even when allowDowngrade is true.
// target < current is refused unless allowDowngrade is true.
// Same-version reinstall (target == current) is allowed, matching Python's _update_version_gate.
func CheckVersionPolicy(current, target string, allowDowngrade bool) error {
	tgt, err := ParseSemver(target)
	if err != nil {
		return err
	}
	floor, err := ParseSemver(ReleaseFloor)
	if err != nil {
		return err
	}
	if tgt.Compare(floor) < 0 {
		return fmt.Errorf("%w: %s < %s", ErrBelowFloor, target, ReleaseFloor)
	}
	cur, err := ParseSemver(current)
	if err != nil {
		return err
	}
	cmp := tgt.Compare(cur)
	if cmp < 0 && !allowDowngrade {
		return fmt.Errorf("%w: %s < %s", ErrDowngrade, target, current)
	}
	return nil
}

// StampedVersionMarker is stamped at release build time via -ldflags
// `-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release.StampedVersionMarker=a4sx-release-stamp:<ver>`
// so build_ipc_proxy_go.sh can verify the built binary was genuinely stamped (distinct from cli.AmdxVersion).
var StampedVersionMarker = "a4sx-release-stamp:unstamped"

// ValidateReleaseVersion checks that v is a valid stamped release version.
// It rejects empty values, dev placeholders ("0.0.0-go", "0.0.0-dev"), "0.0.0",
// and any non-semver string.
func ValidateReleaseVersion(v string) error {
	sv, err := ParseSemver(v)
	if err != nil {
		return err
	}
	if sv.Major == 0 && sv.Minor == 0 && sv.Patch == 0 {
		return fmt.Errorf("%w: %q", ErrInvalidVersion, v)
	}
	return nil
}
