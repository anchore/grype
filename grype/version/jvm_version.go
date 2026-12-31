package version

import (
	"fmt"
	"regexp"
	"strings"

	hashiVer "github.com/anchore/go-version"
	"github.com/anchore/grype/internal"
	"github.com/anchore/grype/internal/log"
)

var _ interface {
	Comparator
} = (*jvmVersion)(nil)

var (
	preJep223VersionPattern = regexp.MustCompile(`^1\.(?P<major>\d+)(\.(?P<minor>\d+))?([_u-](update)?(_)?(?P<patch>\d+))?(-(?P<prerelease>[^-]+))?(-b(?P<build>\d+))?`)
	nonCompliantSemverIsh   = regexp.MustCompile(`^(?P<major>\d+)(\.(?P<minor>\d+)(\.(?P<patch>\d+)(?P<extra>(\.\d+)*))?)?([_u-](update)?(_)?(?P<update>\d+))?(-(?P<prerelease>[^-]+))?(-b(?P<build>\d+))?`)
)

type jvmVersion struct {
	isPreJep223 bool
	semVer      *hashiVer.Version
}

func newJvmVersion(raw string) (jvmVersion, error) {
	isPreJep233 := strings.HasPrefix(raw, "1.")

	if isPreJep233 {
		// convert the pre-JEP 223 version to semver
		raw = convertPreJep223Version(raw)
	} else {
		raw = convertNonCompliantSemver(raw)
	}
	verObj, err := hashiVer.NewVersion(raw)
	if err != nil {
		return jvmVersion{}, invalidFormatError(JVMFormat, raw, err)
	}

	return jvmVersion{
		isPreJep223: isPreJep233,
		semVer:      verObj,
	}, nil
}

func (v jvmVersion) Compare(other *Version) (int, error) {
	if other == nil {
		return -1, ErrNoVersionProvided
	}

	o, err := newJvmVersion(other.Raw)
	if err != nil {
		return 0, err
	}
	return v.compare(o), nil
}

func (v jvmVersion) compare(other jvmVersion) int {
	return v.semVer.Compare(other.semVer)
}

func convertNonCompliantSemver(version string) string {
	version, buildMetadata := splitBuildMetadata(version)
	// if there is -update as a prerelease, and the patch version is missing or 0, then we should parse the prerelease
	// info that has the update value and extract the version. This should be used as the patch version.

	// 8.0-update302 --> 8.0.302
	// 8.0-update302-b08 --> 8.0.302+8
	// 8.0-update_302-b08 --> 8.0.302+8
	// 25.0.5.0.3 --> 25.0.5.0.3 (JEP 322 allows a $PATCH element and further vendor-defined elements)

	matches := internal.MatchNamedCaptureGroups(nonCompliantSemverIsh, version)
	if len(matches) == 0 {
		log.WithFields("version", version).Trace("unable to convert pre-JEP 223 JVM version")
		return version
	}

	// extract relevant parts from the matches
	majorVersion := trim0sFromLeft(matches["major"])
	minorVersion := trim0sFromLeft(matches["minor"])
	patchVersion := trim0sFromLeft(matches["patch"])
	update := trim0sFromLeft(matches["update"])
	preRelease := trim0sFromLeft(matches["prerelease"])
	build := trim0sFromLeft(matches["build"])
	if build == "" {
		build = trim0sFromLeft(buildMetadata)
	}
	preRelease, build = normalizeLegacyBuild(preRelease, build)
	extra := extraSegments(matches["extra"])

	if (patchVersion == "" || patchVersion == "0") && update != "" {
		patchVersion = update
	}

	return buildSemVer(majorVersion, minorVersion, patchVersion, preRelease, build, extra...)
}

func convertPreJep223Version(version string) string {
	version, buildMetadata := splitBuildMetadata(version)
	// convert the following pre JEP 223 version strings to semvers
	// 1.8.0_302-b08 --> 8.0.302+8
	// 1.9.0-ea-b19  --> 9.0.0-ea+19
	// NOTE: this makes an assumption that the old update field is the patch version in semver...
	// this is NOT strictly in the spec, but for 1.8 this tends to be true (especially for temurin-based builds)
	version = strings.TrimSpace(version)

	matches := internal.MatchNamedCaptureGroups(preJep223VersionPattern, version)
	if len(matches) == 0 {
		log.WithFields("version", version).Trace("unable to convert pre-JEP 223 JVM version")
		return version
	}

	// extract relevant parts from the matches
	majorVersion := trim0sFromLeft(matches["major"])
	minorVersion := trim0sFromLeft(matches["minor"])
	patchVersion := trim0sFromLeft(matches["patch"])
	preRelease := trim0sFromLeft(matches["prerelease"])
	build := trim0sFromLeft(matches["build"])
	if build == "" {
		build = trim0sFromLeft(buildMetadata)
	}
	preRelease, build = normalizeLegacyBuild(preRelease, build)

	if patchVersion == "" {
		patchVersion = "0"
	}

	return buildSemVer(majorVersion, minorVersion, patchVersion, preRelease, build)
}

func splitBuildMetadata(version string) (string, string) {
	if index := strings.Index(version, "+"); index >= 0 {
		return version[:index], version[index+1:]
	}
	return version, ""
}

func normalizeLegacyBuild(preRelease, build string) (string, string) {
	if len(preRelease) > 1 && preRelease[0] == 'b' && isDigits(preRelease[1:]) {
		if build == "" {
			build = trim0sFromLeft(preRelease[1:])
		}
		return "", build
	}
	return preRelease, build
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// extraSegments splits the dot-separated elements after $UPDATE (e.g. ".0.3" in "25.0.5.0.3") into individual segments.
func extraSegments(raw string) []string {
	raw = strings.TrimPrefix(raw, ".")
	if raw == "" {
		return nil
	}
	segs := strings.Split(raw, ".")
	for i, seg := range segs {
		segs[i] = trim0sFromLeft(seg)
		if segs[i] == "" {
			segs[i] = "0"
		}
	}
	return segs
}

func buildSemVer(majorVersion, minorVersion, patchVersion, preRelease, build string, extra ...string) string {
	if minorVersion == "" {
		minorVersion = "0"
	}

	segs := []string{majorVersion, minorVersion}
	if patchVersion != "" {
		segs = append(segs, patchVersion)
		segs = append(segs, extra...)
	}

	var semver strings.Builder
	semver.WriteString(strings.Join(segs, "."))

	if preRelease != "" {
		fmt.Fprintf(&semver, "-%s", preRelease)
	}
	if build != "" {
		fmt.Fprintf(&semver, "+%s", build)
	}

	return semver.String()
}

func trim0sFromLeft(v string) string {
	if v == "" {
		return ""
	}
	trimmed := strings.TrimLeft(v, "0")
	if trimmed == "" {
		return "0"
	}
	return trimmed
}
