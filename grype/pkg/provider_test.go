package pkg

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/stereoscope/pkg/imagetest"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
)

func TestProvideBinaryOwnershipOverlap(t *testing.T) {
	s := withLinuxRelease(catalogWithOverlaps(
		[]string{"rpm:vendor-product@3.5.0-1", "binary:openssl@3.5.0", "python:helper@3.5.0"},
		[]string{"rpm:vendor-product@3.5.0-1 -> binary:openssl@3.5.0", "rpm:vendor-product@3.5.0-1 -> python:helper@3.5.0"},
	), "rhel")
	var buf bytes.Buffer
	require.NoError(t, syftjson.NewFormatEncoder().Encode(&buf, *s))
	path := filepath.Join(t.TempDir(), "sbom.json")
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	keep := syft.DefaultCreateSBOMConfig()
	keep.Relationships.ExcludeBinaryPackagesWithFileOwnershipOverlap = false
	for _, tt := range []struct {
		name string
		opts *syft.CreateSBOMConfig
		want []string
	}{
		{"no options", nil, []string{"vendor-product"}},
		{"default", syft.DefaultCreateSBOMConfig(), []string{"vendor-product"}},
		{"keep binaries", keep, []string{"vendor-product", "openssl"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := ProviderConfig{SyftProviderConfig: SyftProviderConfig{SBOMOptions: tt.opts}}
			fromPath, _, _, err := Provide("sbom:"+path, cfg)
			require.NoError(t, err)
			fromReader, _, _, err := ProvideFromReader(bytes.NewReader(buf.Bytes()), cfg)
			require.NoError(t, err)
			for _, packages := range [][]Package{fromPath, fromReader} {
				var names []string
				for _, p := range packages {
					names = append(names, p.Name)
				}
				assert.ElementsMatch(t, tt.want, names)
			}
		})
	}
}

func TestProviderLocationExcludes(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		excludes []string
		expected []string
		wantErr  assert.ErrorAssertionFunc
	}{
		{
			name:     "exclude everything",
			fixture:  "testdata/syft-spring.json",
			excludes: []string{"**"},
			expected: []string{},
		},
		{
			name:     "exclude specific real path match",
			fixture:  "testdata/syft-spring.json",
			excludes: []string{"**/tomcat*.jar"},
			expected: []string{"charsets"},
		},
		{
			name:     "include everything with no match",
			fixture:  "testdata/syft-spring.json",
			excludes: []string{"**/asdf*.jar"},
			expected: []string{"charsets", "tomcat-embed-el"},
		},
		{
			name:     "include everything with no excludes",
			fixture:  "testdata/syft-spring.json",
			excludes: []string{},
			expected: []string{"charsets", "tomcat-embed-el"},
		},
		{
			name:     "exclusions must not hide parsing error",
			fixture:  "testdata/bad-sbom.json",
			excludes: []string{"**/some-glob/*"},
			wantErr:  assert.Error,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sbomConfig := syft.DefaultCreateSBOMConfig().
				WithCatalogerSelection(cataloging.NewSelectionRequest().
					WithRemovals("rpm-db-cataloger"))
			cfg := ProviderConfig{
				SyftProviderConfig: SyftProviderConfig{
					Exclusions:  test.excludes,
					SBOMOptions: sbomConfig,
				},
			}
			if test.wantErr == nil {
				test.wantErr = assert.NoError
			}
			pkgs, _, _, err := Provide(test.fixture, cfg)
			test.wantErr(t, err)
			if err != nil {
				return
			}

			var pkgNames []string
			for _, pkg := range pkgs {
				pkgNames = append(pkgNames, pkg.Name)
			}

			assert.ElementsMatch(t, pkgNames, test.expected)
		})
	}
}

func TestProvideFromReader(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		expected []string
		wantErr  assert.ErrorAssertionFunc
	}{
		{
			name:     "reads packages from reader",
			fixture:  "testdata/syft-spring.json",
			expected: []string{"charsets", "tomcat-embed-el"},
		},
		{
			name:    "invalid SBOM returns error",
			fixture: "testdata/bad-sbom.json",
			wantErr: assert.Error,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f, err := os.Open(test.fixture)
			require.NoError(t, err)
			defer log.CloseAndLogError(f, test.fixture)

			if test.wantErr == nil {
				test.wantErr = assert.NoError
			}

			pkgs, _, _, err := ProvideFromReader(f, ProviderConfig{})
			test.wantErr(t, err)
			if err != nil {
				return
			}

			var pkgNames []string
			for _, pkg := range pkgs {
				pkgNames = append(pkgNames, pkg.Name)
			}

			assert.ElementsMatch(t, pkgNames, test.expected)
		})
	}
}

func TestSyftLocationExcludes(t *testing.T) {
	if runtime.GOOS == "windows" {
		// the docker image fixtures are linux images (FROM scratch), which windows docker cannot build
		t.Skip("linux docker image fixtures are not supported on windows")
	}
	tests := []struct {
		name     string
		fixture  string
		excludes []string
		expected []string
	}{
		{
			name:     "exclude everything",
			fixture:  "image-simple",
			excludes: []string{"**"},
			expected: []string{},
		},
		{
			name:     "exclude specific real path match",
			fixture:  "image-simple",
			excludes: []string{"**/nested/package.json"},
			expected: []string{"top-level-package"},
		},
		{
			name:     "include everything with no match",
			fixture:  "image-simple",
			excludes: []string{"**/asdf*.json"},
			expected: []string{"nested-package", "top-level-package"},
		},
		{
			name:     "include everything with no excludes",
			fixture:  "image-simple",
			excludes: []string{},
			expected: []string{"nested-package", "top-level-package"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			userInput := imagetest.GetFixtureImageTarPath(t, test.fixture)
			sbomConfig := syft.DefaultCreateSBOMConfig().
				WithCatalogerSelection(cataloging.NewSelectionRequest().
					WithRemovals("rpm-db-cataloger"))
			cfg := ProviderConfig{
				SyftProviderConfig: SyftProviderConfig{
					Exclusions:  test.excludes,
					SBOMOptions: sbomConfig,
				},
			}
			pkgs, _, _, err := Provide(userInput, cfg)

			assert.NoErrorf(t, err, "error calling Provide function")

			var pkgNames []string

			for _, pkg := range pkgs {
				pkgNames = append(pkgNames, pkg.Name)
			}

			assert.ElementsMatch(t, pkgNames, test.expected)
		})
	}
}

func Test_filterPackageExclusions(t *testing.T) {
	tests := []struct {
		name       string
		locations  [][]string
		exclusions []string
		expected   int
	}{
		{
			name:       "exclude nothing",
			locations:  [][]string{{"/foo", "/bar"}, {"/foo", "/bar"}},
			exclusions: []string{"/asdf/**"},
			expected:   2,
		},
		{
			name:       "exclude everything",
			locations:  [][]string{{"/foo", "/bar"}, {"/foo", "/bar"}},
			exclusions: []string{"**"},
			expected:   0,
		},
		{
			name:       "exclude based on all location match",
			locations:  [][]string{{"/foo1", "/bar1"}, {"/foo2", "/bar2"}},
			exclusions: []string{"/foo2", "/bar2"},
			expected:   1,
		},
		{
			name:       "don't exclude with single location match",
			locations:  [][]string{{"/foo1", "/bar1"}, {"/foo2", "/bar2"}},
			exclusions: []string{"/foo1", "/foo2"},
			expected:   2,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var packages []*Package
			for _, pkg := range test.locations {
				locations := file.NewLocationSet()
				for _, l := range pkg {
					locations.Add(
						file.NewVirtualLocation(l, l),
					)
				}
				packages = append(packages, &Package{Locations: locations})
			}
			filtered, err := filterPackageExclusions(packages, test.exclusions)

			assert.NoError(t, err)
			assert.Len(t, filtered, test.expected)
		})
	}
}

func Test_matchesLocation(t *testing.T) {
	tests := []struct {
		name        string
		realPath    string
		virtualPath string
		match       string
		expected    bool
	}{
		{
			name:        "doesn't match real",
			realPath:    "/asdf",
			virtualPath: "",
			match:       "/usr",
			expected:    false,
		},
		{
			name:        "doesn't match virtual",
			realPath:    "",
			virtualPath: "/asdf",
			match:       "/usr",
			expected:    false,
		},
		{
			name:        "does match real",
			realPath:    "/usr/foo",
			virtualPath: "",
			match:       "/usr/**",
			expected:    true,
		},
		{
			name:        "does match virtual",
			realPath:    "",
			virtualPath: "/usr/bar/oof.txt",
			match:       "/usr/**",
			expected:    true,
		},
		{
			name:        "does match file",
			realPath:    "",
			virtualPath: "/usr/bar/oof.txt",
			match:       "**/*.txt",
			expected:    true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matches, err := locationMatches(file.NewVirtualLocation(test.realPath, test.virtualPath), test.match)
			assert.NoError(t, err)
			assert.Equal(t, test.expected, matches)
		})
	}
}

func Test_getDistroChannelApplier(t *testing.T) {

	defaultOSGen := func() *distro.Distro {
		return distro.NewFromNameVersion("rhel", "8.4")
	}

	tests := []struct {
		name     string
		channels []distro.FixChannel
		distro   func() *distro.Distro
		want     []string
	}{
		{
			name:     "nil distro",
			channels: distro.DefaultFixChannels(),
			distro:   func() *distro.Distro { return nil },
			want:     nil,
		},
		{
			name:     "no matching channel",
			channels: distro.DefaultFixChannels(),
			distro: func() *distro.Distro {
				return distro.NewFromNameVersion("ubuntu", "20.04")
			},
			want: nil,
		},
		{
			name: "channel never enabled",
			channels: []distro.FixChannel{
				{
					Name:  "test-channel",
					IDs:   []string{"rhel"},
					Apply: distro.ChannelNeverEnabled,
				},
			},
			distro: defaultOSGen,
			want:   nil,
		},
		{
			name: "channel always enabled",
			channels: []distro.FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"rhel"},
					Apply: distro.ChannelAlwaysEnabled,
				},
			},
			distro: defaultOSGen,
			want:   []string{"eus"},
		},
		{
			name: "case insensitive matching",
			channels: []distro.FixChannel{
				{
					Name:  "eus",
					IDs:   []string{"RHEL"},
					Apply: distro.ChannelAlwaysEnabled,
				},
			},
			distro: defaultOSGen,
			want:   []string{"eus"},
		},
		{
			name: "multiple IDs in channel",
			channels: []distro.FixChannel{
				{
					Name:  "test-channel",
					IDs:   []string{"centos", "rhel", "fedora"},
					Apply: distro.ChannelAlwaysEnabled,
				},
			},
			distro: defaultOSGen,
			want:   []string{"test-channel"},
		},
		{
			name: "empty channel name skipped",
			channels: []distro.FixChannel{
				{
					Name:  "",
					IDs:   []string{"rhel"},
					Apply: distro.ChannelAlwaysEnabled,
				},
			},
			distro: defaultOSGen,
			want:   nil,
		},
		{
			// a distro with no configured channels means no channel is valid for it. Leaving a
			// requested channel in place would reach the OS specifier, match no record, and silently
			// report zero vulnerabilities.
			name:     "channel on a distro with no configured channels is cleared",
			channels: distro.DefaultFixChannels(),
			distro: func() *distro.Distro {
				return distro.NewFromNameVersion("debian", "11+esm")
			},
			want: nil,
		},
		{
			name:     "arbitrary channel on an unconfigured distro is cleared",
			channels: distro.DefaultFixChannels(),
			distro: func() *distro.Distro {
				return distro.NewFromNameVersion("alpine", "3.20+anything")
			},
			want: nil,
		},
		{
			// centos is not in the EUS channel's IDs, but it aliases toward RHEL data at search time,
			// so a surviving channel here yields a partial result set rather than an obvious zero
			name:     "eus on centos is cleared",
			channels: distro.DefaultFixChannels(),
			distro: func() *distro.Distro {
				return distro.NewFromNameVersion("centos", "9+eus")
			},
			want: nil,
		},
		{
			name:     "ubuntu esm on a codename survives",
			channels: distro.DefaultFixChannels(),
			distro: func() *distro.Distro {
				return distro.NewFromNameVersion("ubuntu", "jammy+esm")
			},
			want: []string{"esm"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			applier := getDistroChannelApplier(tt.channels)
			d := tt.distro()

			applier(d)

			if d != nil {
				assert.Equal(t, tt.want, d.Channels)
			}
		})
	}
}

func Test_applyChannelsToDistro(t *testing.T) {
	tests := []struct {
		name           string
		distro         func() *distro.Distro
		channels       distro.FixChannels
		expectedResult []string
	}{
		{
			name:   "always enabled channel adds new channel",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "8.4") },
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelAlwaysEnabled,
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			name: "always enabled channel keeps existing channel",
			distro: func() *distro.Distro {
				d := distro.NewFromNameVersion("rhel", "8.4")
				d.Channels = []string{"eus"}
				return d
			},
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelAlwaysEnabled,
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			name: "conditionally enabled channel keeps existing channel",
			distro: func() *distro.Distro {
				d := distro.NewFromNameVersion("rhel", "8.4")
				d.Channels = []string{"eus"}
				return d
			},
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelConditionallyEnabled,
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			name:   "conditionally enabled channel does not add missing channel",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "8.4") },
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelConditionallyEnabled,
				},
			},
			expectedResult: []string{},
		},
		{
			name: "never enabled channel removes existing channel",
			distro: func() *distro.Distro {
				d := distro.NewFromNameVersion("rhel", "8.4")
				d.Channels = []string{"eus"}
				return d
			},
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelNeverEnabled,
				},
			},
			expectedResult: []string{},
		},
		{
			name:   "never enabled channel with no existing channel",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "8.4") },
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelNeverEnabled,
				},
			},
			expectedResult: []string{},
		},
		{
			name:   "empty channel name is skipped",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "8.4") },
			channels: distro.FixChannels{
				{
					Name:  "",
					Apply: distro.ChannelAlwaysEnabled,
				},
				{
					Name:  "eus",
					Apply: distro.ChannelAlwaysEnabled,
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			name:   "version constraint allows channel",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "8.4") },
			channels: distro.FixChannels{
				{
					Name:     "eus",
					Apply:    distro.ChannelAlwaysEnabled,
					Versions: version.MustGetConstraint(">= 8.0", version.SemanticFormat),
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			name:   "version constraint blocks channel",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "7.9") },
			channels: distro.FixChannels{
				{
					Name:     "eus",
					Apply:    distro.ChannelAlwaysEnabled,
					Versions: version.MustGetConstraint(">= 8.0", version.SemanticFormat),
				},
			},
			expectedResult: []string{},
		},
		{
			name: "multiple channels with different behaviors",
			distro: func() *distro.Distro {
				d := distro.NewFromNameVersion("rhel", "8.4")
				d.Channels = []string{"eus", "optional"}
				return d
			},
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelConditionallyEnabled,
				},
				{
					Name:  "main",
					Apply: distro.ChannelAlwaysEnabled,
				},
				{
					Name:  "optional",
					Apply: distro.ChannelNeverEnabled,
				},
			},
			expectedResult: []string{"eus", "main"},
		},
		{
			name:   "invalid version string defaults to allowing channel",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "invalid-version") },
			channels: distro.FixChannels{
				{
					Name:     "eus",
					Apply:    distro.ChannelAlwaysEnabled,
					Versions: version.MustGetConstraint(">= 8.0", version.SemanticFormat),
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			// channel names are matched case-insensitively, consistent with the matchers; the
			// configured spelling wins so the search and the output both see "eus"
			name:   "requested channel matches configured name regardless of case",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "9+EUS") },
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelConditionallyEnabled,
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			name:   "requested channel with surrounding whitespace is matched",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "9+ eus ") },
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelConditionallyEnabled,
				},
			},
			expectedResult: []string{"eus"},
		},
		{
			name:   "unrecognized channel is dropped",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "9+bogus") },
			channels: distro.FixChannels{
				{
					Name:  "eus",
					Apply: distro.ChannelConditionallyEnabled,
				},
			},
			expectedResult: []string{},
		},
		{
			// a channel that is real but belongs to a different distro must not leak through
			name:   "channel from another distro is dropped",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("ubuntu", "16.04+eus") },
			channels: distro.FixChannels{
				{
					Name:  "esm",
					Apply: distro.ChannelConditionallyEnabled,
				},
			},
			expectedResult: []string{},
		},
		{
			// requesting a channel outside its version window drops it, rather than passing an
			// unsatisfiable channel into the search
			name:   "requested channel outside the version window is dropped",
			distro: func() *distro.Distro { return distro.NewFromNameVersion("rhel", "7+eus") },
			channels: distro.FixChannels{
				{
					Name:     "eus",
					Apply:    distro.ChannelConditionallyEnabled,
					Versions: version.MustGetConstraint(">= 8.0", version.SemanticFormat),
				},
			},
			expectedResult: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := tt.distro()

			applyChannelsToDistro(d, tt.channels)

			if d := cmp.Diff(tt.expectedResult, d.Channels, cmpopts.EquateEmpty()); d != "" {
				t.Errorf("applyChannelsToDistro() mismatch (-want +got):\n%s", d)
			}
		})
	}
}

func Test_shouldWarnMissingGoSymbols(t *testing.T) {
	goBinaryWithSymbols := Package{Metadata: GolangBinMetadata{Symbols: map[string][]string{"main": {"main"}}}}
	goBinaryWithoutSymbols := Package{Metadata: GolangBinMetadata{}}
	nonGoPackage := Package{}

	tests := []struct {
		name string
		pkgs []Package
		want bool
	}{
		{
			name: "no packages",
			want: false,
		},
		{
			name: "no go binary packages",
			pkgs: []Package{nonGoPackage},
			want: false,
		},
		{
			name: "at least one go binary carries symbols does not warn",
			pkgs: []Package{goBinaryWithoutSymbols, goBinaryWithSymbols, nonGoPackage},
			want: false,
		},
		{
			name: "go binaries present but none carry symbols warns",
			pkgs: []Package{goBinaryWithoutSymbols, goBinaryWithoutSymbols, nonGoPackage},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, shouldWarnMissingGoSymbols(tt.pkgs))
		})
	}
}
