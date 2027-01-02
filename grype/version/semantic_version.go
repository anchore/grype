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
	// composer applies Composer's patch-suffix normalization
	// (see normalizePatchSuffix); plain semantic versions do not.
	composer bool
}

var versionStartsWithV = regexp.MustCompile(`^[vV]\d+`)

func newSemanticVersion(raw string, strict bool) (semanticVersion, error) {
	return parseSemanticVersion(raw, strict, false)
}

func parseSemanticVersion(raw string, strict, composer bool) (semanticVersion, error) {
	clean := semverPrereleaseNormalizer.Replace(raw)
	if composer {
		clean = normalizePatchSuffix(clean)
	}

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
		format := SemanticFormat
		if composer {
			format = ComposerFormat
		}
		return semanticVersion{}, invalidFormatError(format, raw, err)
	}
	return semanticVersion{
		obj:      verObj,
		composer: composer,
	}, nil
}

func (v semanticVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	o, err := parseSemanticVersion(other.Raw, false, v.composer)
	if err != nil {
		return 0, err
	}
	return v.obj.Compare(o.obj), nil
}
