package version

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var _ Comparator = (*dartVersion)(nil)

// dartVersionPattern matches the complete Pub (Dart) version syntax as defined by pub_semver:
// major.minor.patch, an optional pre-release, and an optional build suffix.
var dartVersionPattern = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

type dartVersion struct {
	major int64
	minor int64
	patch int64
	pre   []string
	build []string
}

func newDartVersion(raw string) (dartVersion, error) {
	match := dartVersionPattern.FindStringSubmatch(raw)
	if match == nil {
		return dartVersion{}, invalidFormatError(DartFormat, raw, fmt.Errorf("could not parse %q as a Pub version", raw))
	}

	major, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil {
		return dartVersion{}, invalidFormatError(DartFormat, raw, err)
	}
	minor, err := strconv.ParseInt(match[2], 10, 64)
	if err != nil {
		return dartVersion{}, invalidFormatError(DartFormat, raw, err)
	}
	patch, err := strconv.ParseInt(match[3], 10, 64)
	if err != nil {
		return dartVersion{}, invalidFormatError(DartFormat, raw, err)
	}

	return dartVersion{
		major: major,
		minor: minor,
		patch: patch,
		pre:   splitDartIdentifiers(match[4]),
		build: splitDartIdentifiers(match[5]),
	}, nil
}

func splitDartIdentifiers(raw string) []string {
	if raw == "" {
		return nil
	}
	return strings.Split(raw, ".")
}

func (v dartVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	o, err := newDartVersion(other.Raw)
	if err != nil {
		return 0, err
	}

	// Pre-releases always come before the corresponding release, and builds always come after no
	// build string. Build metadata is ordered (unlike SemVer 2.0), see pub_semver's Version.compareTo.
	if c := compareInt64(v.major, o.major); c != 0 {
		return c, nil
	}
	if c := compareInt64(v.minor, o.minor); c != 0 {
		return c, nil
	}
	if c := compareInt64(v.patch, o.patch); c != 0 {
		return c, nil
	}
	if c := compareDartPresence(v.pre, o.pre, false); c != 0 {
		return c, nil
	}
	if c := compareDartLists(v.pre, o.pre); c != 0 {
		return c, nil
	}
	if c := compareDartPresence(v.build, o.build, true); c != 0 {
		return c, nil
	}
	return compareDartLists(v.build, o.build), nil
}

// compareDartPresence orders a missing identifier list against a present one. Pre-releases sort
// before releases (missing list is greater), while build metadata sorts after no build metadata
// (missing list is smaller). Returns 0 when both lists are empty or both are non-empty.
func compareDartPresence(a, b []string, missingIsSmaller bool) int {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	if len(a) == 0 {
		if missingIsSmaller {
			return -1
		}
		return 1
	}
	if len(b) == 0 {
		if missingIsSmaller {
			return 1
		}
		return -1
	}
	return 0
}

// compareDartLists compares dot-separated identifiers following pub_semver's rules: missing parts
// come first, numeric parts are compared numerically and sort before non-numeric parts, and
// non-numeric parts are compared lexicographically.
func compareDartLists(a, b []string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		if i >= len(a) {
			return -1
		}
		if i >= len(b) {
			return 1
		}
		if a[i] == b[i] {
			continue
		}

		aNum, aIsNum := dartIdentifierNumber(a[i])
		bNum, bIsNum := dartIdentifierNumber(b[i])
		switch {
		case aIsNum && bIsNum:
			if c := compareInt64(aNum, bNum); c != 0 {
				return c
			}
		case aIsNum:
			return -1
		case bIsNum:
			return 1
		default:
			return strings.Compare(a[i], b[i])
		}
	}
	return 0
}

func dartIdentifierNumber(part string) (int64, bool) {
	n, err := strconv.ParseInt(part, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func compareInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
