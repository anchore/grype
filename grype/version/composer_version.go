package version

import (
	"regexp"
	"strings"
)

// patchSuffixPattern matches Composer patch suffixes (e.g. "2.3.2-p1",
// "2.3.2-pl1", "2.3.2-patch1"). Composer normalizes these to a patch level
// above the base release (2.3.2-p1 becomes 2.3.2.0-patch1), so they must not
// be treated as SemVer pre-releases, which sort before the base release.
// This normalization is Composer-only: in other SemVer ecosystems (npm,
// NuGet, Hex, Pub, Swift, Conan, CocoaPods, Hackage) "1.0.0-p1" is a
// pre-release and sorts before "1.0.0".
var patchSuffixPattern = regexp.MustCompile(`(?i)^([vV]?\d+(?:\.\d+)*)-(?:p|pl|patch)(\d+)(\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// normalizePatchSuffix rewrites a patch suffix as an additional numeric
// segment after padding the base version to four segments, mirroring
// Composer's normalization: "2.3.2-p1" becomes "2.3.2.0.1", which sorts
// after "2.3.2" and before "2.3.3", with patch levels compared numerically.
func normalizePatchSuffix(raw string) string {
	m := patchSuffixPattern.FindStringSubmatch(raw)
	if m == nil {
		return raw
	}
	segments := strings.Split(trimLeadingV(m[1]), ".")
	for len(segments) < 4 {
		segments = append(segments, "0")
	}
	return strings.Join(append(segments, m[2]), ".") + m[3]
}

var _ Comparator = (*composerVersion)(nil)

// composerVersion compares Composer versions. Semver-like versions use
// semantic ordering plus Composer's patch-suffix normalization (see
// normalizePatchSuffix). Anything else (e.g. "2.8.RC1", "4.4.0_RC1",
// "1.x-dev", a "2024.92.x-dev" range bound, or a trailing letter as in
// "1.5.7c") falls back to the fuzzy comparison Composer packages used
// before ComposerFormat existed, when they were UnknownFormat. Without
// the fallback such versions either fail to parse -- dropping the match
// with only a debug log -- or, for trailing letters, are misread as
// semver pre-releases sorting before the base release.
type composerVersion struct {
	raw string
	// sem is the parsed semantic version, or nil when raw is not
	// semver-like and comparisons must use the fuzzy fallback.
	sem *semanticVersion
}

//nolint:unparam // signature matches the other version constructors in getComparator; parsing never fails because of the fuzzy fallback
func newComposerVersion(raw string) (composerVersion, error) {
	v := composerVersion{raw: raw}
	if pseudoSemverPattern.MatchString(raw) {
		if sem, err := parseSemanticVersion(raw, false, true); err == nil {
			v.sem = &sem
		}
	}
	return v, nil
}

func (v composerVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	if v.sem != nil && pseudoSemverPattern.MatchString(other.Raw) {
		if o, err := parseSemanticVersion(other.Raw, false, true); err == nil {
			return v.sem.obj.Compare(o.obj), nil
		}
	}

	// one or both sides are not semver-like: use the fuzzy comparison,
	// as Composer packages did when they were UnknownFormat
	fuzzy, err := newFuzzyVersion(v.raw)
	if err != nil {
		return 0, err
	}
	return fuzzy.Compare(other)
}
