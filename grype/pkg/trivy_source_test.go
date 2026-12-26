package pkg

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/cyclonedxxml"
	"github.com/anchore/syft/syft/format/syftjson"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestSyftSBOMProvider_TrivyCycloneDXSourcePackages(t *testing.T) { //nolint:funlen // table of trivy source-package cases
	applyChannel := getDistroChannelApplier(testFixChannels())
	pkgs, _, _, err := syftSBOMProvider("testdata/trivy-os-cyclonedx.json", ProviderConfig{}, applyChannel)
	require.NoError(t, err)

	byName := make(map[string]*Package, len(pkgs))
	for _, p := range pkgs {
		byName[p.Name] = p
	}

	tests := []struct {
		name      string
		pkgType   syftPkg.Type
		upstreams []UpstreamPackage
	}{
		{
			name:    "libc6",
			pkgType: syftPkg.DebPkg,
			upstreams: []UpstreamPackage{{
				Name:    "glibc",
				Version: "2.36-9+deb12u10",
			}},
		},
		{
			name:    "login",
			pkgType: syftPkg.DebPkg,
			upstreams: []UpstreamPackage{{
				Name:    "shadow",
				Version: "1:4.13+dfsg1-1+deb12u1",
			}},
		},
		{
			name:    "libcurl",
			pkgType: syftPkg.RpmPkg,
			upstreams: []UpstreamPackage{{
				Name:    "curl",
				Version: "1:7.76.1-23.el9_2.4",
			}},
		},
		{
			name:    "bash",
			pkgType: syftPkg.RpmPkg,
			upstreams: []UpstreamPackage{{
				Name:    "bash",
				Version: "5.1.8-9.el9",
			}},
		},
		{
			name:    "libcrypto3",
			pkgType: syftPkg.ApkPkg,
			upstreams: []UpstreamPackage{{
				Name:    "openssl",
				Version: "3.3.2-r4",
			}},
		},
		{
			name:      "hostname",
			pkgType:   syftPkg.DebPkg,
			upstreams: nil,
		},
		{
			name:      "lodash",
			pkgType:   syftPkg.NpmPkg,
			upstreams: nil,
		},
		{
			// Syft metadata already records the source package. Trivy properties must not replace it.
			name:    "libattr1",
			pkgType: syftPkg.DebPkg,
			upstreams: []UpstreamPackage{{
				Name:    "attr",
				Version: "1:2.4.47-2",
			}},
		},
		{
			// A purl upstream qualifier is the existing source of truth and wins over Trivy properties.
			name:    "adduser",
			pkgType: syftPkg.DebPkg,
			upstreams: []UpstreamPackage{{
				Name: "shadow",
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, ok := byName[tt.name]
			require.Truef(t, ok, "package %s not decoded", tt.name)
			assert.Equal(t, tt.pkgType, p.Type)
			assert.Equal(t, tt.upstreams, p.Upstreams)
		})
	}
}

func TestTrivySourceVersion(t *testing.T) {
	tests := []struct {
		name string
		src  trivySource
		want string
	}{
		{
			name: "deb version and release",
			src:  trivySource{version: "2.36", release: "9+deb12u10"},
			want: "2.36-9+deb12u10",
		},
		{
			name: "deb epoch",
			src:  trivySource{version: "4.13+dfsg1", release: "1+deb12u1", epoch: "1"},
			want: "1:4.13+dfsg1-1+deb12u1",
		},
		{
			name: "epoch zero is omitted",
			src:  trivySource{version: "2.36", release: "9", epoch: "0"},
			want: "2.36-9",
		},
		{
			name: "invalid epoch is omitted",
			src:  trivySource{version: "2.36", epoch: "nope"},
			want: "2.36",
		},
		{
			name: "rpm epoch version release",
			src:  trivySource{version: "7.76.1", release: "23.el9_2.4", epoch: "1"},
			want: "1:7.76.1-23.el9_2.4",
		},
		{
			name: "apk keeps the version string",
			src:  trivySource{version: "3.3.2-r4"},
			want: "3.3.2-r4",
		},
		{
			name: "name only",
			src:  trivySource{name: "openssl"},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, trivySourceVersion(tt.src))
		})
	}
}

func TestUpstreamFromTrivySource(t *testing.T) {
	src := trivySource{name: "glibc", version: "2.36", release: "9"}

	assert.Equal(t, []UpstreamPackage{{Name: "glibc", Version: "2.36-9"}}, upstreamFromTrivySource(syftPkg.DebPkg, src))
	assert.Nil(t, upstreamFromTrivySource(syftPkg.NpmPkg, src))
	assert.Nil(t, upstreamFromTrivySource(syftPkg.DebPkg, trivySource{version: "2.36"}))
}

func TestTrivySourcesFromReader(t *testing.T) {
	t.Run("xml", func(t *testing.T) {
		raw := `<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library">
      <name>libc6</name>
      <version>2.36-9+deb12u10</version>
      <purl>pkg:deb/debian/libc6@2.36-9+deb12u10</purl>
      <properties>
        <property name="aquasecurity:trivy:SrcName">glibc</property>
        <property name="aquasecurity:trivy:SrcVersion">2.36</property>
        <property name="aquasecurity:trivy:SrcRelease">9+deb12u10</property>
      </properties>
    </component>
  </components>
</bom>`
		sources := trivySourcesFromReader(strings.NewReader(raw), cyclonedxxml.ID)
		src, ok := sources.forPackage(syftPkg.Package{PURL: "pkg:deb/debian/libc6@2.36-9+deb12u10"})
		require.True(t, ok)
		assert.Equal(t, []UpstreamPackage{{Name: "glibc", Version: "2.36-9+deb12u10"}}, upstreamFromTrivySource(syftPkg.DebPkg, src))
	})

	t.Run("no purl matches name and version", func(t *testing.T) {
		raw := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "components": [{
    "type": "library",
    "name": "libcrypto3",
    "version": "3.3.2-r4",
    "properties": [
      {"name": "aquasecurity:trivy:SrcName", "value": "openssl"},
      {"name": "aquasecurity:trivy:SrcVersion", "value": "3.3.2-r4"}
    ]
  }]
}`
		sources := trivySourcesFromReader(strings.NewReader(raw), cyclonedxjson.ID)
		src, ok := sources.forPackage(syftPkg.Package{Name: "libcrypto3", Version: "3.3.2-r4"})
		require.True(t, ok)
		assert.Equal(t, "openssl", src.name)

		_, ok = sources.forPackage(syftPkg.Package{Name: "libcrypto3", Version: "other", PURL: "pkg:apk/alpine/libcrypto3@3.3.2-r4"})
		assert.False(t, ok)
	})

	t.Run("non cyclonedx", func(t *testing.T) {
		assert.Nil(t, trivySourcesFromReader(strings.NewReader(`{}`), syftjson.ID))
	})
}
