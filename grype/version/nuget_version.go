package version

import "strings"

var _ Comparator = (*nugetVersion)(nil)

// nugetVersion compares versions using NuGet rules. NuGetVersion uses
// case-insensitive string comparisons for pre-release components, so
// 1.0.0-alpha and 1.0.0-Alpha are equal (see
// https://learn.microsoft.com/en-us/nuget/concepts/package-versioning).
// Semantic Versioning instead compares pre-release labels in ASCII order,
// where uppercase sorts before lowercase, so NuGet versions cannot share
// the semantic comparator without ordering labels such as RC before beta.
// Lowercasing the whole version is safe here: the numeric core and the
// pre-release/build labels are the only components, and NuGet treats the
// labels case-insensitively.
type nugetVersion struct {
	semanticVersion
}

func newNugetVersion(raw string) (nugetVersion, error) {
	sv, err := newSemanticVersion(strings.ToLower(raw), false)
	if err != nil {
		return nugetVersion{}, invalidFormatError(NugetFormat, raw, err)
	}
	return nugetVersion{semanticVersion: sv}, nil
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
