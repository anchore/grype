package version

import (
	"regexp"
	"strings"

	hashiVer "github.com/anchore/go-version"
)

var _ Comparator = (*semanticVersion)(nil)

// semverPrereleaseNormalizer are meant to replace common pre-release suffixes with standard semver pre-release suffixes.
// this is primarily intended for to cover ruby packages such as activerecord and sprockets, which don't strictly
// follow semver, however, this can generally be applied to other cases using semver as well.
// note: this may result in missed matches for versioned betas
var semverPrereleaseNormalizer = strings.NewReplacer(".alpha", "-alpha", ".beta", "-beta", ".rc", "-rc")

type semanticVersion struct {
	obj *hashiVer.Version
}

var versionStartsWithV = regexp.MustCompile(`^[vV]\d+`)

// patchSuffixPattern matches Composer-style patch suffixes (e.g. "2.3.2-p1",
// "2.3.2-pl1", "2.3.2-patch1"). Composer normalizes these to a patch level
// above the base release (2.3.2-p1 becomes 2.3.2.0-patch1), so they must not
// be treated as SemVer pre-releases, which sort before the base release.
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

func newSemanticVersion(raw string, strict bool) (semanticVersion, error) {
	clean := normalizePatchSuffix(semverPrereleaseNormalizer.Replace(raw))

	var verObj *hashiVer.Version
	var err error
	if strict {
		// we still want v-prefix processing
		if versionStartsWithV.MatchString(clean) {
			clean = trimLeadingV(clean)
		}
		verObj, err = hashiVer.NewSemver(clean)
	} else {
		clean = trimLeadingV(clean)
		verObj, err = hashiVer.NewVersion(clean)
	}
	if err != nil {
		return semanticVersion{}, invalidFormatError(SemanticFormat, raw, err)
	}
	return semanticVersion{
		obj: verObj,
	}, nil
}

func (v semanticVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	o, err := newSemanticVersion(other.Raw, false)
	if err != nil {
		return 0, err
	}
	return v.obj.Compare(o.obj), nil
}
