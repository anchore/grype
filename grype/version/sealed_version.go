package version

import (
	"cmp"
	"regexp"
	"strconv"
)

// sealedPattern matches a Seal Security sealed build: an upstream version with a sealed patch, public (spN)
// or private (spNpM), after the ecosystem's separator: `2.7.4+sp1` (Maven, PyPI, Packagist, Debian, RPM),
// `2.7.4-sp1` (npm, Go, NuGet), `2.7.4.0.1.sp1` (RubyGems), and `v2.7.4-sp1+incompatible` (Go).
var sealedPattern = regexp.MustCompile(`^(.+)[.+-]sp(\d+)(?:p(\d+))?(\+incompatible)?$`)

// sealedVersion is a sealed build: the upstream version it seals and its sealed patch
type sealedVersion struct {
	upstream       string
	patch, private int
}

func parseSealed(raw string) (sealedVersion, bool) {
	m := sealedPattern.FindStringSubmatch(raw)
	if m == nil {
		return sealedVersion{}, false
	}
	patch, err := strconv.Atoi(m[2])
	if err != nil {
		return sealedVersion{}, false
	}
	private := 0
	if m[3] != "" {
		if private, err = strconv.Atoi(m[3]); err != nil {
			return sealedVersion{}, false
		}
	}
	return sealedVersion{upstream: m[1] + m[4], patch: patch, private: private}, true
}

// compareSealed compares two sealed builds of one upstream version by their sealed patches, numerically:
// `sp2` < `sp2p1` < `sp10`. Each ecosystem's own comparison gets these wrong somewhere: semver and PEP 440
// compare the patch as a string (`sp10` < `sp2`), and semver ignores it entirely as build metadata
// (`3.0.23+sp1` == `3.0.23+sp2`). ok is false for any other pair, which the format compares as usual: a
// sealed build against its upstream version or another version.
func compareSealed(v, other *Version) (result int, ok bool) {
	a, ok := parseSealed(v.Raw)
	if !ok {
		return 0, false
	}
	b, ok := parseSealed(other.Raw)
	if !ok {
		return 0, false
	}
	upstream := NewWithConfig(a.upstream, v.Format, v.Config)
	if c, err := upstream.Compare(NewWithConfig(b.upstream, other.Format, other.Config)); err != nil || c != 0 {
		return 0, false
	}
	if c := cmp.Compare(a.patch, b.patch); c != 0 {
		return c, true
	}
	return cmp.Compare(a.private, b.private), true
}
