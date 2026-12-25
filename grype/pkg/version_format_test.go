package pkg

import (
	"fmt"
	"testing"

	"github.com/anchore/grype/grype/version"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestVersionFormat(t *testing.T) {
	tests := []struct {
		name   string
		p      Package
		format version.Format
	}{
		{
			name: "bitnami",
			p: Package{
				Type: syftPkg.BitnamiPkg,
			},
			format: version.BitnamiFormat,
		},
		{
			name: "deb",
			p: Package{
				Type: syftPkg.DebPkg,
			},
			format: version.DebFormat,
		},
		{
			name: "java jar",
			p: Package{
				Type: syftPkg.JavaPkg,
			},
			format: version.MavenFormat,
		},
		{
			name: "gem",
			p: Package{
				Type: syftPkg.GemPkg,
			},
			format: version.GemFormat,
		},
		{
			name: "php composer",
			p: Package{
				Type: syftPkg.PhpComposerPkg,
			},
			format: version.ComposerFormat,
		},
		{
			name: "alpm (arch linux)",
			p: Package{
				Type: syftPkg.AlpmPkg,
			},
			format: version.PacmanFormat,
		},
		{
			name: "jvm by metadata",
			p: Package{
				Metadata: JavaVMInstallationMetadata{},
			},
			format: version.JVMFormat,
		},
		{
			name: "jvm by type and name (jdk)",
			p: Package{
				Type: syftPkg.BinaryPkg,
				Name: "jdk",
			},
			format: version.JVMFormat,
		},
		{
			name: "jvm by type and name (openjdk)",
			p: Package{
				Type: syftPkg.BinaryPkg,
				Name: "openjdk",
			},
			format: version.JVMFormat,
		},
		{
			name: "jvm by type and name (jre)",
			p: Package{
				Type: syftPkg.BinaryPkg,
				Name: "jre",
			},
			format: version.JVMFormat,
		},
		{
			name: "jvm by type and name (java_se)",
			p: Package{
				Type: syftPkg.BinaryPkg,
				Name: "java_se",
			},
			format: version.JVMFormat,
		},
	}

	for _, test := range tests {
		name := fmt.Sprintf("pkgType[%s]->format[%s]", test.p.Type, test.format)
		t.Run(name, func(t *testing.T) {
			actual := VersionFormat(test.p)
			if actual != test.format {
				t.Errorf("mismatched pkgType->format mapping, pkgType='%s': '%s'!='%s'", test.p.Type, test.format, actual)
			}
		})
	}
}

// TestVersionFormat_ComposerPatchSuffix follows the matcher path: the package
// version gets its format from VersionFormat and the constraint gets
// ParseFormat(<type in the DB record>). Composer patch suffixes sort after
// the base release; other ecosystems keep SemVer pre-release ordering.
func TestVersionFormat_ComposerPatchSuffix(t *testing.T) {
	tests := []struct {
		name       string
		pkgType    syftPkg.Type
		dbType     string
		ver        string
		constraint string
		want       bool
	}{
		{name: "composer base version in -p1 range", pkgType: syftPkg.PhpComposerPkg, dbType: "composer", ver: "2.3.2", constraint: ">=2.3,<2.3.2-p1", want: true},
		{name: "composer base version in inclusive -p1 range", pkgType: syftPkg.PhpComposerPkg, dbType: "composer", ver: "4.0.5", constraint: ">=4.0.0,<=4.0.5-p1", want: true},
		{name: "composer patch release outside strict -p1 range", pkgType: syftPkg.PhpComposerPkg, dbType: "composer", ver: "2.3.2-p1", constraint: ">=2.3,<2.3.2-p1", want: false},
		{name: "npm patch suffix is a prerelease", pkgType: syftPkg.NpmPkg, dbType: "npm", ver: "1.0.0-p1", constraint: "<1.0.0", want: true},
		{name: "npm patch suffix prerelease below base release", pkgType: syftPkg.NpmPkg, dbType: "npm", ver: "1.0.0-p1", constraint: ">=1.0.0", want: false},
		{name: "npm base release not below patch suffix prerelease", pkgType: syftPkg.NpmPkg, dbType: "npm", ver: "1.0.0", constraint: "<1.0.0-p1", want: false},
		{name: "nuget patch suffix is a prerelease", pkgType: syftPkg.DotnetPkg, dbType: "nuget", ver: "1.0.0-p1", constraint: "<1.0.0", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			v := version.New(test.ver, VersionFormat(Package{Type: test.pkgType}))
			c, err := version.GetConstraint(test.constraint, version.ParseFormat(test.dbType))
			if err != nil {
				t.Fatalf("constraint %q: %v", test.constraint, err)
			}
			got, err := c.Satisfied(v)
			if err != nil {
				t.Fatalf("%s %q: %v", test.ver, test.constraint, err)
			}
			if got != test.want {
				t.Errorf("%s %s in %q: want %v, got %v", test.pkgType, test.ver, test.constraint, test.want, got)
			}
		})
	}
}
