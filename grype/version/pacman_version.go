package version

import (
	"fmt"
	"reflect"
	"strings"
)

var _ Comparator = (*pacmanVersion)(nil)

type pacmanVersion struct {
	epoch   *int
	version string
	release string
}

func newPacmanVersion(raw string) (pacmanVersion, error) {
	epoch, remainingVersion, err := splitEpochFromVersion(raw)
	if err != nil {
		return pacmanVersion{}, err
	}

	// like pacman, the release starts after the last '-'
	version := remainingVersion
	var release string
	if i := strings.LastIndex(remainingVersion, "-"); i >= 0 {
		version, release = remainingVersion[:i], remainingVersion[i+1:]
	}

	return pacmanVersion{
		epoch:   epoch,
		version: version,
		release: release,
	}, nil
}

func (v pacmanVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	o, err := newPacmanVersion(other.Raw)
	if err != nil {
		return 0, err
	}

	return v.compare(o), nil
}

// Compare returns 0 if v == v2, -1 if v < v2, and +1 if v > v2.
// Pacman uses a similar scheme to RPM: epoch:version-release
// If epochs are NOT present and explicit in both versions then they are ignored for the comparison.
func (v pacmanVersion) compare(v2 pacmanVersion) int {
	if reflect.DeepEqual(v, v2) {
		return 0
	}

	// Only compare epochs if both are present and explicit
	if epochIsPresent(v.epoch) && epochIsPresent(v2.epoch) {
		epochResult := compareEpochs(*v.epoch, *v2.epoch)
		if epochResult != 0 {
			return epochResult
		}
	}

	ret := comparePacmanVersions(v.version, v2.version)
	if ret != 0 {
		return ret
	}

	// like pacman, compare the release only when both versions have one: 1.5 == 1.5-1
	if v.release == "" || v2.release == "" {
		return 0
	}

	return comparePacmanVersions(v.release, v2.release)
}

func (v pacmanVersion) String() string {
	version := ""
	if v.epoch != nil {
		version += fmt.Sprintf("%d:", *v.epoch)
	}
	version += v.version

	if v.release != "" {
		version += fmt.Sprintf("-%s", v.release)
	}
	return version
}

// comparePacmanVersions compares two version or release strings without the epoch,
// following rpmvercmp() in pacman's lib/libalpm/version.c.
// See https://gitlab.archlinux.org/pacman/pacman/-/blob/master/lib/libalpm/version.c
//
// It is derived from RPM's algorithm but differs from it, so it is kept apart from rpm_version.go:
//   - only ASCII letters and digits form segments; every other character, '~' included, is a separator
//   - when one version has more segments, a remaining alpha segment makes it older and a
//     remaining numeric segment makes it newer, so 1.0rc1 < 1.0 < 1.0.1 and 1 < 1.0
//   - when separators differ in length before a segment, the longer separator wins
func comparePacmanVersions(a, b string) int {
	if a == b {
		return 0
	}

	one, two := 0, 0
	for one < len(a) && two < len(b) {
		sep1, sep2 := one, two
		for one < len(a) && !isASCIIAlnum(a[one]) {
			one++
		}
		for two < len(b) && !isASCIIAlnum(b[two]) {
			two++
		}

		// if we ran to the end of either, we are finished with the loop
		if one == len(a) || two == len(b) {
			break
		}

		// if the separator lengths were different, we are also finished
		if one-sep1 != two-sep2 {
			if one-sep1 < two-sep2 {
				return -1
			}
			return 1
		}

		// grab the first completely alpha or completely numeric segment
		isNum := isASCIIDigit(a[one])
		end1, end2 := one, two
		if isNum {
			for end1 < len(a) && isASCIIDigit(a[end1]) {
				end1++
			}
			for end2 < len(b) && isASCIIDigit(b[end2]) {
				end2++
			}
		} else {
			for end1 < len(a) && isASCIIAlpha(a[end1]) {
				end1++
			}
			for end2 < len(b) && isASCIIAlpha(b[end2]) {
				end2++
			}
		}

		// the segments are of different types: numeric segments are always newer than alpha segments
		if end2 == two {
			if isNum {
				return 1
			}
			return -1
		}

		seg1, seg2 := a[one:end1], b[two:end2]
		if isNum {
			seg1 = strings.TrimLeft(seg1, "0")
			seg2 = strings.TrimLeft(seg2, "0")
			// the longer number wins without further comparison
			if len(seg1) != len(seg2) {
				if len(seg1) > len(seg2) {
					return 1
				}
				return -1
			}
		}

		if c := strings.Compare(seg1, seg2); c != 0 {
			return c
		}

		one, two = end1, end2
	}

	// all segments compared equal, only the separators were different
	if one == len(a) && two == len(b) {
		return 0
	}

	// a remaining alpha segment never beats an empty string:
	//   - if a is empty and b does not continue with a letter, b is newer
	//   - if a continues with a letter, b is newer
	//   - otherwise a is newer
	if (one == len(a) && !isASCIIAlpha(b[two])) || (one < len(a) && isASCIIAlpha(a[one])) {
		return -1
	}
	return 1
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isASCIIDigit(c) || isASCIIAlpha(c)
}
