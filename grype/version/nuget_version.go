package version

import (
	"regexp"
	"strings"

	hashiVer "github.com/anchore/go-version"
)

type nugetVersion struct {
	obj *hashiVer.Version
}

var nugetZeroRevision = regexp.MustCompile(`^(\d+\.\d+\.\d+)\.0+($|[-+])`)

func newNuGetVersion(raw string) (nugetVersion, error) {
	// NuGet treats a zero fourth component as absent. Normalize it before
	// comparing so prereleases with different component counts are ordered too.
	clean := nugetZeroRevision.ReplaceAllString(strings.ToLower(raw), `${1}${2}`)
	obj, err := hashiVer.NewVersion(clean)
	if err != nil {
		return nugetVersion{}, invalidFormatError(NuGetFormat, raw, err)
	}
	return nugetVersion{obj: obj}, nil
}

func (v nugetVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}
	o, err := newNuGetVersion(other.Raw)
	if err != nil {
		return 0, err
	}
	return v.obj.Compare(o.obj), nil
}
