package version

import (
	"regexp"
	"strings"
)

var _ Comparator = (*echoVersion)(nil)

// echoBuildRe captures the two reserved build-metadata forms:
// "+echo.N" and "+echo.N.frntr.M".
var echoBuildRe = regexp.MustCompile(`\+(echo\.[0-9]+(?:\.frntr\.[0-9]+)?)$`)

// echoVersion compares Echo-patched builds of SemVer-versioned packages
// (npm, NuGet, and Go modules). SemVer excludes build metadata from precedence, so
// "3.1.9+echo.1" and "3.1.9+echo.2" compare equal under semantic rules and
// successive Echo builds of the same upstream version cannot be ordered.
// This comparator applies semantic ordering first and breaks ties by comparing
// the Echo metadata identifiers with node-semver build ordering. A version
// without Echo metadata sorts before every Echo build, including echo.0:
// 3.1.9 < 3.1.9+echo.0 < 3.1.9+echo.1 < 3.1.9+echo.1.frntr.1 < 3.1.10.
type echoVersion struct {
	semVer semanticVersion
	build  []string
}

func newEchoVersion(raw string) (echoVersion, error) {
	semVer, err := newSemanticVersion(normalizeEchoVersion(raw), false)
	if err != nil {
		return echoVersion{}, err
	}
	var build []string
	if m := echoBuildRe.FindStringSubmatch(raw); m != nil {
		build = strings.Split(m[1], ".")
		build[0] = strings.ToLower(build[0])
	}
	return echoVersion{semVer: semVer, build: build}, nil
}

func normalizeEchoVersion(raw string) string {
	normalized := raw
	if len(normalized) > 2 &&
		strings.HasPrefix(normalized, "go") &&
		normalized[2] >= '0' &&
		normalized[2] <= '9' {
		normalized = strings.TrimPrefix(normalized, "go")
	}

	// Go build info can contain multiple '+' separators (for example
	// "+incompatible+echo.1"). Normalize subsequent separators into legal
	// SemVer metadata fields, matching the native Go comparator.
	before, after, found := strings.Cut(normalized, "+")
	if found {
		normalized = before + "+" + strings.ReplaceAll(after, "+", ".")
	}
	return normalized
}

func (v echoVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	o, err := newEchoVersion(other.Raw)
	if err != nil {
		return 0, err
	}

	if result := v.semVer.obj.Compare(o.semVer.obj); result != 0 {
		return result, nil
	}
	return compareEchoBuild(v.build, o.build), nil
}

func compareEchoBuild(left, right []string) int {
	for i := 0; i < len(left) && i < len(right); i++ {
		if result := compareBuildIdentifier(left[i], right[i]); result != 0 {
			return result
		}
	}
	switch {
	case len(left) < len(right):
		return -1
	case len(left) > len(right):
		return 1
	default:
		return 0
	}
}

func compareBuildIdentifier(left, right string) int {
	leftNumeric := numericIdentifier(left)
	rightNumeric := numericIdentifier(right)

	switch {
	case leftNumeric && !rightNumeric:
		return -1
	case !leftNumeric && rightNumeric:
		return 1
	case leftNumeric:
		left = normalizeNumericIdentifier(left)
		right = normalizeNumericIdentifier(right)
		if len(left) < len(right) {
			return -1
		}
		if len(left) > len(right) {
			return 1
		}
	}

	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	default:
		return 0
	}
}

func numericIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func normalizeNumericIdentifier(value string) string {
	value = strings.TrimLeft(value, "0")
	if value == "" {
		return "0"
	}
	return value
}
