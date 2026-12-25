package dpkg

import (
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Debian builds its signed kernel images from linux-signed-<arch>, but files kernel CVEs under linux alone.
// The debian-signed-kernel fixture holds two linux records of Debian 12, fixed in 6.1.38-2 and 6.1.38-4, and one
// of linux-6.12, the source of the newer kernel Debian 12 also ships.
func TestMatcherDpkg_DebianSignedKernel(t *testing.T) {
	const (
		zenbleed = "CVE-2023-20593" // fixed in 6.1.38-2
		downfall = "CVE-2022-40982" // fixed in 6.1.38-4
		newer    = "CVE-2024-58074" // of linux-6.12, fixed in 6.12.115-2~deb12u1
	)

	tests := []struct {
		name            string
		pkgName         string
		pkgVersion      string
		arch            string
		upstream        string
		upstreamVersion string
		vulnerable      []string
		fixed           []string
	}{
		{
			// 6.1.38+1, the version of the source, sorts after 6.1.38-2, so comparing it would find nothing
			name:            "signed image older than both fixes",
			pkgName:         "linux-image-6.1.0-10-amd64",
			pkgVersion:      "6.1.38-1",
			arch:            "amd64",
			upstream:        "linux-signed-amd64",
			upstreamVersion: "6.1.38+1",
			vulnerable:      []string{zenbleed, downfall},
		},
		{
			name:            "signed image with one of the fixes",
			pkgName:         "linux-image-6.1.0-10-amd64",
			pkgVersion:      "6.1.38-2",
			arch:            "amd64",
			upstream:        "linux-signed-amd64",
			upstreamVersion: "6.1.38+2",
			vulnerable:      []string{downfall},
			fixed:           []string{zenbleed},
		},
		{
			name:            "signed image with both fixes",
			pkgName:         "linux-image-6.1.0-11-amd64",
			pkgVersion:      "6.1.38-4",
			arch:            "amd64",
			upstream:        "linux-signed-amd64",
			upstreamVersion: "6.1.38+4",
			fixed:           []string{zenbleed, downfall},
		},
		{
			name:            "signed image of another flavour and architecture",
			pkgName:         "linux-image-6.1.0-10-cloud-arm64",
			pkgVersion:      "6.1.38-1",
			arch:            "arm64",
			upstream:        "linux-signed-arm64",
			upstreamVersion: "6.1.38+1",
			vulnerable:      []string{zenbleed, downfall},
		},
		{
			name:            "signed image of a newer kernel, older than its fix",
			pkgName:         "linux-image-6.12.100+deb12-amd64",
			pkgVersion:      "6.12.100-1~deb12u1",
			arch:            "amd64",
			upstream:        "linux-signed-6.12-amd64",
			upstreamVersion: "6.12.100+1~deb12u1",
			vulnerable:      []string{newer},
		},
		{
			name:            "signed image of a newer kernel, with its fix",
			pkgName:         "linux-image-6.12.122+deb12-amd64",
			pkgVersion:      "6.12.122-1~deb12u1",
			arch:            "amd64",
			upstream:        "linux-signed-6.12-amd64",
			upstreamVersion: "6.12.122+1~deb12u1",
			fixed:           []string{newer},
		},
		{
			name:            "metapackage is not a kernel",
			pkgName:         "linux-image-amd64",
			pkgVersion:      "6.1.38-1",
			arch:            "amd64",
			upstream:        "linux-signed-amd64",
			upstreamVersion: "6.1.38+1",
		},
		{
			name:            "unsigned image is matched by its source",
			pkgName:         "linux-image-6.1.0-10-amd64-unsigned",
			pkgVersion:      "6.1.38-1",
			arch:            "amd64",
			upstream:        "linux",
			upstreamVersion: "6.1.38-1",
			vulnerable:      []string{zenbleed, downfall},
		},
		{
			name:            "image of an architecture without signed builds is matched once",
			pkgName:         "linux-image-6.1.0-10-armmp",
			pkgVersion:      "6.1.38-1",
			arch:            "armhf",
			upstream:        "linux",
			upstreamVersion: "6.1.38-1",
			vulnerable:      []string{zenbleed, downfall},
		},
		{
			name:            "headers metapackage of the signed source is not a kernel",
			pkgName:         "linux-headers-amd64",
			pkgVersion:      "6.1.38-1",
			arch:            "amd64",
			upstream:        "linux-signed-amd64",
			upstreamVersion: "6.1.38+1",
		},
	}

	dbtest.DBs(t, "debian-signed-kernel").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := NewDpkgMatcher(MatcherConfig{})

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				p := dbtest.NewPackage(tt.pkgName, tt.pkgVersion, syftPkg.DebPkg).
					WithDistro(dbtest.Debian12).
					WithArchitecture(tt.arch).
					WithUpstream(tt.upstream, tt.upstreamVersion).
					Build()

				findings := db.Match(t, matcher, p)

				if len(tt.vulnerable)+len(tt.fixed) == 0 {
					findings.IsEmpty()
					return
				}

				findings.OnlyHasVulnerabilities(tt.vulnerable...)
				for _, id := range tt.vulnerable {
					findings.SelectMatch(id).SelectDetailByType(match.ExactIndirectMatch).AsDistroSearch()
				}
				if len(tt.fixed) > 0 {
					findings.Ignores().SelectRelatedPackageIgnores("distro-fixed", tt.fixed...).ForPackage(p.ID)
				}
			})
		}
	})
}
