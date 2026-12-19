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

// newComposerVersion parses a Composer version. It is semantic versioning
// plus Composer's patch-suffix normalization (see normalizePatchSuffix).
func newComposerVersion(raw string) (semanticVersion, error) {
	return parseSemanticVersion(raw, false, true)
}
