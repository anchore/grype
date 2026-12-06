// Package echo contains helpers for identifying Echo package versions.
package echo

import (
	"regexp"

	"github.com/anchore/syft/syft/pkg"
)

const (
	ProviderID              = "echo-osv"
	ecosystemPrefix         = "echo-"
	frontierEcosystemPrefix = "echo-frontier-"
)

// RegularBuildVersionPattern matches only regular Echo builds.
// FrontierBuildVersionPattern matches only Frontier builds. These are the two
// reserved forms:
//
//	+echo.N
//	+echo.N.frntr.M
//
// Search rules anchor match patterns automatically.
const (
	// SearchRules compile patterns case-insensitively, so the scoped flag keeps
	// both product markers exact.
	echoBuildPattern            = `\+(?-i:echo)\.([0-9]+)`
	frontierTailPattern         = `\.(?-i:frntr)\.([0-9]+)`
	buildSuffixPattern          = echoBuildPattern + `(?:` + frontierTailPattern + `)?`
	frontierBuildSuffixPattern  = echoBuildPattern + frontierTailPattern
	RegularBuildVersionPattern  = `.*` + echoBuildPattern
	FrontierBuildVersionPattern = `.*` + frontierBuildSuffixPattern
)

var (
	buildSuffix         = regexp.MustCompile(buildSuffixPattern + `$`)
	frontierBuildSuffix = regexp.MustCompile(frontierBuildSuffixPattern + `$`)
)

// IsBuild reports whether version identifies an Echo-patched build.
func IsBuild(version string) bool {
	return buildSuffix.MatchString(version)
}

// IsFrontierBuild reports whether version identifies a Frontier build.
func IsFrontierBuild(version string) bool {
	return frontierBuildSuffix.MatchString(version)
}

// BuildNumbers returns the numeric Echo build identifier and, for Frontier
// builds, its numeric Frontier identifier.
func BuildNumbers(version string) ([]string, bool) {
	matches := buildSuffix.FindStringSubmatch(version)
	if matches == nil {
		return nil, false
	}
	numbers := []string{matches[1]}
	if matches[2] != "" {
		numbers = append(numbers, matches[2])
	}
	return numbers, true
}

// BaseVersion removes the regular Echo or Frontier build suffix. The returned
// boolean is false when version is not one of the reserved build forms.
func BaseVersion(version string) (string, bool) {
	location := buildSuffix.FindStringIndex(version)
	if location == nil {
		return version, false
	}
	return version[:location[0]], true
}

// IsLanguagePackageType reports whether packageType is one of the language
// ecosystems whose Echo advisories are routed through SearchRules.
func IsLanguagePackageType(packageType pkg.Type) bool {
	switch packageType {
	case pkg.PythonPkg, pkg.NpmPkg, pkg.JavaPkg, pkg.DotnetPkg, pkg.GoModulePkg:
		return true
	default:
		return false
	}
}

// Ecosystem returns the private database ecosystem holding Echo advisory rows
// for a base language ecosystem.
func Ecosystem(base string) string {
	return ecosystemPrefix + base
}

// FrontierEcosystem returns the private database ecosystem holding
// Frontier-only advisory rows for a base language ecosystem.
func FrontierEcosystem(base string) string {
	return frontierEcosystemPrefix + base
}
