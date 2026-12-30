package golang

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
)

// goPseudoVersion matches the three Go pseudo-version forms (https://go.dev/ref/mod#pseudo-versions):
//
//	vX.0.0-yyyymmddhhmmss-abcdefabcdef        no known base version
//	vX.Y.Z-pre.0.yyyymmddhhmmss-abcdefabcdef  base version is a pre-release
//	vX.Y.(Z+1)-0.yyyymmddhhmmss-abcdefabcdef  base version is a release
var goPseudoVersion = regexp.MustCompile(`^v?[0-9]+\.(0\.0-|\d+\.\d+-([^+]*\.)?0\.)[0-9]{14}-[0-9A-Za-z]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// goUnknownBasePseudoVersion matches only the vX.0.0-<timestamp>-<commit> form. go resolves a module to
// this form when there is no tag to anchor the commit to, so the version carries a commit date and a
// hash but no release it can be placed against. The other two pseudo-version forms embed a real base
// tag and keep their place in the module's release-version space.
var goUnknownBasePseudoVersion = regexp.MustCompile(`^v?[0-9]+\.0\.0-[0-9]{14}-[0-9A-Za-z]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// isUnknownBasePseudoVersion reports whether raw is a Go pseudo-version with no known base version.
func isUnknownBasePseudoVersion(raw string) bool {
	return goUnknownBasePseudoVersion.MatchString(raw)
}

// outsideReleaseSpace drops records that describe their affected range in release versions when the
// package version has no base version to place it in that space. Comparing the two asserts an ordering
// that the package's version cannot support: every release version sorts above a vX.0.0-<timestamp>
// pseudo-version, so every release-space range reports the package as vulnerable. Records that name an
// untagged commit, in their fix or anywhere in their range, still compare, since both sides are then
// untagged commits in the same space.
func outsideReleaseSpace() vulnerability.Criteria {
	return search.ByFunc(func(v vulnerability.Vulnerability) (bool, string, error) {
		if v.Fix.State != vulnerability.FixStateFixed {
			// no fix version means no release version to compare against
			return true, "", nil
		}
		if v.Constraint != nil && namesPseudoVersion(v.Constraint.Value()) {
			return true, "", nil
		}
		for _, fix := range v.Fix.Versions {
			// an empty fix version leaves nothing to judge the range by
			if fix == "" || goPseudoVersion.MatchString(fix) {
				return true, "", nil
			}
		}
		return false, "affected range is expressed in release versions and the package version has no base version", nil
	})
}

// namesPseudoVersion reports whether a range expression refers to an untagged commit anywhere in it.
func namesPseudoVersion(constraint string) bool {
	for _, field := range strings.FieldsFunc(constraint, func(r rune) bool {
		return !(r == '.' || r == '-' || r == '+' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r))
	}) {
		if goPseudoVersion.MatchString(field) {
			return true
		}
	}
	return false
}
