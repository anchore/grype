package version

import (
	"strings"
)

var _ Comparator = (*nugetVersion)(nil)

type nugetVersion struct {
	semanticVersion
}

func newNugetVersion(raw string) (nugetVersion, error) {
	semVer, err := newSemanticVersion(strings.ToLower(raw), false)
	if err != nil {
		return nugetVersion{}, invalidFormatError(NugetFormat, raw, err)
	}
	return nugetVersion{
		semanticVersion: semVer,
	}, nil
}

func (v nugetVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	o, err := newNugetVersion(other.Raw)
	if err != nil {
		return 0, err
	}

	return v.obj.Compare(o.obj), nil
}
